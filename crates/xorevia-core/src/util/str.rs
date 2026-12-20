//! 字符串/字节小工具：ASCII 大小写比较、token 列表扫描、percent 编解码、整数写入。
//! 全部为纯函数，供 HTTP 解析器、URI、静态引擎共用。

use std::borrow::Cow;

use bytes::Bytes;

/// ASCII 大小写不敏感比较。
#[inline]
pub fn ascii_eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| x.eq_ignore_ascii_case(y))
}

/// HTTP OWS（RFC 9112 §5.6.1）：只有空格与水平制表符。
///
/// 不用 `u8::is_ascii_whitespace`：它把 `\n`/`\r` 也算空白，而这两个字节在头部值里
/// 意味着帧已损坏，不能当可忽略的填充吞掉。
#[inline]
pub fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// 去掉两端的 OWS（返回子切片，不分配）。
pub fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some((first, rest)) = s.split_first() {
        if is_ows(*first) {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = s.split_last() {
        if is_ows(*last) {
            s = rest;
        } else {
            break;
        }
    }
    s
}

/// 大小写不敏感比较 ASCII token，且**要求被比较的一侧整体是 ASCII**。
///
/// 为什么不直接用 `ascii_eq_ignore_case`：头部值是不可信输入，可能含非法 UTF-8。
/// 这里显式要求 `seg.is_ascii()`，把"脏字节"一律当成未知 token ——
/// 判定为不匹配是安全侧（宁可把 `Connection` 里的怪东西忽略，也不要凭半个
/// 非 ASCII 序列就认定客户端说了 `close`/`upgrade`），而且永不 panic。
#[inline]
pub fn ascii_token_eq(seg: &[u8], token: &[u8]) -> bool {
    seg.is_ascii() && ascii_eq_ignore_case(seg, token)
}

/// 逗号分隔列表（`Connection` 一类）中是否含给定 token。
///
/// 零分配：直接 `memchr` 定位逗号分段、就地比小写，
/// 取代早先"整值 `from_utf8_lossy` 再 `to_ascii_lowercase`"的每请求 1–2 次堆分配。
/// 分隔符只认 `,`（RFC 9110 §5.6.1 的 `#rule` 已废止，空白仅为 OWS）。
pub fn csv_has_token(raw: &[u8], token: &[u8]) -> bool {
    let mut rest = raw;
    loop {
        match memchr::memchr(b',', rest) {
            Some(i) => {
                if ascii_token_eq(trim_ows(&rest[..i]), token) {
                    return true;
                }
                rest = &rest[i + 1..];
            }
            None => return ascii_token_eq(trim_ows(rest), token),
        }
    }
}

/// 逗号分隔列表的**最后一个** token 是否等于给定值。
///
/// `Transfer-Encoding: gzip, chunked` 里只有最后一个编码决定报体框架，
/// 所以这里必须取尾段而非"包含"。
pub fn csv_last_token_is(raw: &[u8], token: &[u8]) -> bool {
    match memchr::memrchr(b',', raw) {
        Some(i) => ascii_token_eq(trim_ows(&raw[i + 1..]), token),
        None => ascii_token_eq(trim_ows(raw), token),
    }
}

/// UTF-8 安全转字符串，非法字节用 U+FFFD 替换。
#[inline]
pub fn lossy_utf8(bytes: &[u8]) -> Cow<'_, str> {
    String::from_utf8_lossy(bytes)
}

/// UTF-8 严格转字符串。
#[inline]
pub fn as_str(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes).ok()
}

/// 输入是否含 `%` 转义（用于跳过不必要的解码分配）。
#[inline]
pub fn has_percent(bytes: &[u8]) -> bool {
    memchr::memchr(b'%', bytes).is_some()
}

/// percent 解码为字节序列；无需解码时零拷贝返回。
pub fn percent_decode_bytes(input: &[u8]) -> Cow<'_, [u8]> {
    if !has_percent(input) {
        return Cow::Borrowed(input);
    }
    let mut out = Vec::with_capacity(input.len());
    percent_decode_bytes_into(input, false, &mut out);
    Cow::Owned(out)
}

/// percent 解码为字符串；非法 UTF-8 时用 U+FFFD 替换。
pub fn percent_decode_str(input: &[u8]) -> Cow<'_, str> {
    match percent_decode_bytes(input) {
        Cow::Borrowed(b) => match std::str::from_utf8(b) {
            Ok(s) => Cow::Borrowed(s),
            Err(_) => Cow::Owned(String::from_utf8_lossy(b).into_owned()),
        },
        Cow::Owned(v) => match String::from_utf8(v) {
            Ok(s) => Cow::Owned(s),
            Err(e) => Cow::Owned(String::from_utf8_lossy(e.as_bytes()).into_owned()),
        },
    }
}

/// percent 解码写入 `out`。`plus_as_space` 用于 `application/x-www-form-urlencoded`。
pub fn percent_decode_bytes_into(input: &[u8], plus_as_space: bool, out: &mut Vec<u8>) {
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'%' if i + 2 < input.len() => {
                let hi = hex_val(input[i + 1]);
                let lo = hex_val(input[i + 2]);
                match (hi, lo) {
                    (Some(h), Some(l)) => {
                        out.push(h * 16 + l);
                        i += 3;
                    }
                    // 非法转义：原样保留，容错真实世界的脏 URL
                    _ => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// 两位数一组的十进制查表：每做一次除法就产出两个字符。
///
/// 为什么不用"逐位除 10"：64 位除法是本函数唯一的成本，逐位写会让 20 位的
/// `u64::MAX` 做 20 次除法；两两分组只要 10 次。`u64::to_string` 内部走的是
/// 同一个思路，不这样做的话"自己渲染"反而比标准库慢。
const fn build_dec_pairs() -> [[u8; 2]; 100] {
    let mut t = [[0u8; 2]; 100];
    let mut i = 0usize;
    while i < 100 {
        t[i][0] = b'0' + (i / 10) as u8;
        t[i][1] = b'0' + (i % 10) as u8;
        i += 1;
    }
    t
}

static DEC_PAIRS: [[u8; 2]; 100] = build_dec_pairs();

/// 把十进制数字**右对齐**写进 `buf`，返回首个数字的下标。
#[inline]
fn decimal_into(n: u64, buf: &mut [u8; 20]) -> usize {
    let mut i = buf.len();
    let mut v = n;
    while v >= 100 {
        let rem = (v % 100) as usize;
        v /= 100;
        i -= 2;
        buf[i..i + 2].copy_from_slice(&DEC_PAIRS[rem]);
    }
    if v >= 10 {
        i -= 2;
        buf[i..i + 2].copy_from_slice(&DEC_PAIRS[v as usize]);
    } else {
        i -= 1;
        buf[i] = b'0' + v as u8;
    }
    i
}

/// 把 `n` 的十进制表示写进调用方提供的栈缓冲，返回有效数字切片（零分配）。
///
/// 与 `u64_to_bytes` 的分工：这里不分配，供"只需比较/查看数字"的热路径使用
/// （例如响应准备阶段判断已声明的 `Content-Length` 是否已经是规范值）。
#[inline]
pub(crate) fn u64_digits(n: u64, buf: &mut [u8; 20]) -> &[u8] {
    let i = decimal_into(n, buf);
    &buf[i..]
}

/// 把 `n` 的十进制表示追加到 `dst`，不使用堆分配。
pub fn push_u64(dst: &mut Vec<u8>, n: u64) {
    let mut buf = [0u8; 20];
    let i = decimal_into(n, &mut buf);
    dst.extend_from_slice(&buf[i..]);
}

/// 把 `n` 的十进制表示渲染成 `Bytes`：一次**定容刚好**的分配。
///
/// 为什么不用 `n.to_string()`：`to_string` 走 `format_args` 的动态参数机制，
/// 单位成本明显高于上面的除 10 循环（见 `http_kernel` 基准的对照用例），
/// 而 `Content-Length` 每个响应都要写一次。
pub fn u64_to_bytes(n: u64) -> Bytes {
    let mut buf = [0u8; 20];
    let i = decimal_into(n, &mut buf);
    Bytes::copy_from_slice(&buf[i..])
}

/// 把 `n` 的十进制表示（可带负号）渲染成 `Bytes`，供 `Retry-After` 一类整数值头部用。
pub fn i64_to_bytes(n: i64) -> Bytes {
    // 绝对值走 u64：`i64::MIN` 取反会溢出，`unsigned_abs` 不会
    let mut digits = [0u8; 20];
    let i = decimal_into(n.unsigned_abs(), &mut digits);
    let d = &digits[i..];
    let mut out = [0u8; 21];
    let off = if n < 0 {
        out[0] = b'-';
        1
    } else {
        0
    };
    out[off..off + d.len()].copy_from_slice(d);
    Bytes::copy_from_slice(&out[..off + d.len()])
}

/// 把 `n` 的十六进制表示（小写）追加到 `dst`，chunked 帧长度用。
pub fn push_hex_lower(dst: &mut Vec<u8>, n: u64) {
    if n == 0 {
        dst.push(b'0');
        return;
    }
    let mut buf = [0u8; 16];
    let mut i = buf.len();
    let mut v = n;
    while v > 0 {
        i -= 1;
        buf[i] = match (v & 0xf) as u8 {
            d @ 0..=9 => b'0' + d,
            d => b'a' + (d - 10),
        };
        v >>= 4;
    }
    dst.extend_from_slice(&buf[i..]);
}

/// 路径分段安全性检查：拒绝空段以外的 `.` / `..`。
///
/// 返回 `true` 表示该段可以安全用于文件系统拼接。
pub fn safe_path_segment(seg: &str) -> bool {
    if seg.is_empty() || seg == "." || seg == ".." {
        return false;
    }
    // 拒绝 Windows 备用数据流/设备名与盘符（`C:`、`con:`）
    if seg.contains(':') {
        return false;
    }
    // Windows 把 `\` 当路径分隔符：段里放行 `\` 等于把 `\\server\share`、`\Windows`
    // 这类带根形态原样交给 join（join 对带根参数是整体替换语义），而静态引擎的
    // 第一次 fs 调用发生在 canonicalize 包含性检查之前，探测/出网副作用发生在
    // 任何拒绝之前。Unix 上 `\` 是合法文件名字符，与 nginx 同口径只在 Windows 拒绝。
    #[cfg(target_os = "windows")]
    if seg.contains('\\') {
        return false;
    }
    !is_windows_device_name(seg)
}

/// Win32 设备名判定：不仅是 `CON` / `NUL`，`CON.txt` / `COM1.` / `COM1 `
/// 这些带扩展名或尾随点/空格的变体也会被系统静默归一成设备，交给
/// `std::fs` 打开的是控制台/串口/空设备而不是 root 下的普通文件。
/// 先取"去掉扩展名 + 去首尾空白"的主干再比对，逐个枚举变体是列不全的。
fn is_windows_device_name(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or("").trim().to_ascii_lowercase();
    if matches!(
        stem.as_str(),
        "aux" | "con" | "nul" | "prn" | "conin$" | "conout$"
    ) {
        return true;
    }
    let b = stem.as_bytes();
    b.len() == 4
        && (b.starts_with(b"com") || b.starts_with(b"lpt"))
        && (b'1'..=b'9').contains(&b[3])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_insensitive_compare() {
        assert!(ascii_eq_ignore_case(b"Content-Type", b"content-TYPE"));
        assert!(!ascii_eq_ignore_case(b"Content-Type", b"Content-Length"));
        assert!(!ascii_eq_ignore_case(b"abc", b"ab"));
    }

    #[test]
    fn windows_backslash_segments_are_rejected() {
        // Windows 把 `\` 当路径分隔符：放行 `a\b` 等于允许 `\\server\share` /
        // `\Windows` 经 PathBuf::join（带根参数是整体替换）变成根外路径，而静态
        // 引擎的第一次 fs 调用发生在包含性检查之前。Unix 上反斜杠是合法文件名。
        #[cfg(target_os = "windows")]
        {
            assert!(!safe_path_segment("a\\b"));
            assert!(!safe_path_segment("\\\\server\\share"));
            assert!(!safe_path_segment("\\Windows"));
        }
        #[cfg(not(target_os = "windows"))]
        assert!(safe_path_segment("a\\b"));
    }

    #[test]
    fn percent_decode_paths() {
        assert_eq!(percent_decode_bytes(b"/a/b.txt").as_ref(), b"/a/b.txt");
        assert_eq!(
            percent_decode_str(b"/%E4%B8%AD%E6%96%87/a%20b"),
            "/\u{4E2D}\u{6587}/a b"
        );
        // 非法转义原样保留
        assert_eq!(percent_decode_str(b"100%zz"), "100%zz");
        // 表单模式加号转空格
        let mut out = Vec::new();
        percent_decode_bytes_into(b"a+b", true, &mut out);
        assert_eq!(out, b"a b");
    }

    #[test]
    fn integer_rendering() {
        let mut v = Vec::new();
        push_u64(&mut v, 0);
        push_u64(&mut v, 1234567);
        assert_eq!(v, b"01234567");
        let mut h = Vec::new();
        push_hex_lower(&mut h, 0);
        push_hex_lower(&mut h, 255);
        push_hex_lower(&mut h, 0x1a2b);
        assert_eq!(h, b"0ff1a2b");
    }

    /// 数值渲染必须与 `to_string()` 逐字节一致：这是"编码器改用 `push_u64` 同源渲染
    /// 但客户端看到的头部没变"的闸门。两位数分组后位数边界尤其要扫（1/2/3…20 位）。
    #[test]
    fn integer_bytes_match_to_string() {
        let mut probe: Vec<u64> = (0u64..=2_000).collect();
        // 只到 10^18：再往上 `p * 5` 就会溢出 u64（测试里溢出是直接 panic，不是环绕）
        for e in 0..19 {
            let p = 10u64.pow(e);
            probe.extend_from_slice(&[p - 1, p, p + 1, p * 2 - 1, p * 2, p * 5]);
        }
        probe.push(10u64.pow(19));
        probe.push(10u64.pow(19) - 1);
        probe.push(u64::MAX);
        probe.push(u64::MAX - 1);
        for n in probe {
            assert_eq!(u64_to_bytes(n), Bytes::from(n.to_string()), "u64 {n}");
            let mut v = Vec::new();
            push_u64(&mut v, n);
            assert_eq!(v, n.to_string().into_bytes(), "push_u64 {n}");
        }
        for n in [0i64, 1, -1, 42, -42, -9, 100, -100, i64::MAX, i64::MIN] {
            assert_eq!(i64_to_bytes(n), Bytes::from(n.to_string()), "i64 {n}");
        }
    }

    #[test]
    fn ows_trim_is_http_strict() {
        assert_eq!(trim_ows(b"  chunked\t"), b"chunked");
        // \r/\n 不是 OWS：头部值里出现它们说明帧已损坏，不能当填充吞掉
        assert_eq!(trim_ows(b"\r\nchunked"), b"\r\nchunked");
        assert_eq!(trim_ows(b""), b"");
        assert_eq!(trim_ows(b"   "), b"");
    }

    #[test]
    fn csv_token_scans() {
        assert!(csv_has_token(b"a, b, c", b"b"));
        assert!(csv_has_token(b"A ,\tb", b"a"));
        assert!(!csv_has_token(b"ab, bc", b"b"));
        // 尾随逗号会产生一个空段：它算"存在空 token"（与旧的 `split(',').any(trim()==token)`
        // 逐字节一致）。当前没有调用方传空 token，但语义必须可预期。
        assert!(csv_has_token(b"a,", b"a"));
        assert!(csv_has_token(b"a,", b""));
        assert!(!csv_has_token(b"", b"a"));
        assert!(csv_has_token(b",a", b"a"));
        // 最后一个 token 判定（Transfer-Encoding 语义）
        assert!(csv_last_token_is(b"gzip, chunked", b"chunked"));
        assert!(!csv_last_token_is(b"chunked, gzip", b"chunked"));
        assert!(!csv_last_token_is(b"gzip, chunked,", b"chunked"));
        assert!(csv_last_token_is(b"  CHUNKED ", b"chunked"));
        // 非 ASCII 一律不匹配（不 panic、不猜）
        assert!(!csv_has_token(b"cl\xc3\xb3se", b"close"));
        assert!(!csv_last_token_is(b"\xff", b"chunked"));
    }

    #[test]
    fn path_segments_reject_traversal() {
        assert!(!safe_path_segment(".."));
        assert!(!safe_path_segment("."));
        assert!(!safe_path_segment(""));
        assert!(!safe_path_segment("con"));
        assert!(!safe_path_segment("C:foo"));
        assert!(safe_path_segment("index.html"));
        assert!(safe_path_segment("app.a1b2c3.js"));
    }

    #[test]
    fn windows_device_names_and_their_normalized_forms_are_rejected() {
        // 旧实现只列了 aux/con/nul/prn 四个，且不做 Win32 的"去扩展名 /
        // 去尾随点空格"归一：COM1 / CON.txt / NUL.log 都能落到文件系统上。
        for bad in [
            "CON", "con", "NUL", "AUX", "PRN", "COM1", "com9", "LPT1", "lpt9", "CON.txt",
            "COM1.", "COM1 ", "nul.log", "LPT2:txt",
        ] {
            assert!(!safe_path_segment(bad), "设备名变体必须拒绝: {bad:?}");
        }
        // 正常名字不能被误伤
        for ok in ["console.txt", "com0", "lpt", "index.html", "com10.log"] {
            assert!(safe_path_segment(ok), "正常文件名应放行: {ok:?}");
        }
    }
}
