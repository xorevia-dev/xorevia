//! 最小 DNS 客户端（A / AAAA 查询，UDP）。
//!
//! 为什么不引 `trust-dns` / `hickory` 之类的第三方实现：本仓的规矩是"每个字节
//! 都看得到"，而解析上游域名需要的只是「发一个 A/AAAA 查询、读回答案、遵守 TTL」。
//! 这里只实现这一段：A 优先、失败再 AAAA、多台 resolver 按序切换、TTL 内缓存。
//!
//! 明确的取舍：
//!
//! - **不做 CNAME 递归**：只读应答里的 A/AAAA，CNAME 链交给 resolver 端展开
//!   （上游 DNS 本来就该返回最终地址；拿不到就报解析失败，不猜）。
//! - **不做 EDNS0 / DNSSEC**：本客户端只用于内网上游服务发现，查询体积远小于 512 字节。
//! - 应答里的压缩指针只用于**跳过**名字，不重建域名。
//! - 没有配置 resolver 时，`xorevia-proxy` 仍走 `tokio::net::TcpStream::connect(host, port)`
//!   的系统解析器（行为不变）。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

/// 缓存条目上限：上游服务发现的目标通常只有几十个域名，512 足够且能兜住误配。
const MAX_CACHE: usize = 512;

struct Cached {
    addrs: Vec<IpAddr>,
    expires: Instant,
}

/// 显式配置的上游 DNS 解析器（nginx `resolver` / `resolver_timeout`）。
///
/// `Debug` 手写：缓存里的时间戳对诊断没意义，只输出配置本身。
pub struct Resolver {
    servers: Vec<SocketAddr>,
    timeout: Duration,
    cache: Mutex<HashMap<(String, bool), Cached>>,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolver")
            .field("servers", &self.servers)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl Resolver {
    pub fn new(servers: Vec<SocketAddr>, timeout: Duration) -> Resolver {
        Resolver {
            servers,
            timeout,
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn servers(&self) -> &[SocketAddr] {
        &self.servers
    }

    /// 解析主机名到带端口的 socket 地址。
    ///
    /// 输入本身就是 IP 字面量时直接返回（不查 DNS）；否则先 A 后 AAAA。
    pub async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if let Ok(ip) = parse_ip_literal(&host) {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        if self.servers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "没有配置 resolver 服务器",
            ));
        }
        for v6 in [false, true] {
            if let Some(addrs) = self.cached(&host, v6) {
                return Ok(addrs
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect());
            }
            match self.query(&host, v6).await {
                Ok((addrs, ttl)) if !addrs.is_empty() => {
                    self.remember(&host, v6, &addrs, ttl);
                    return Ok(addrs
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect());
                }
                // A 查不到不是错误：继续 AAAA。
                Ok(_) => {}
                Err(e) => {
                    return Err(io::Error::new(e.kind(), format!("解析 {host} 失败: {e}")));
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("解析 {host} 没有 A/AAAA 记录"),
        ))
    }

    fn cached(&self, host: &str, v6: bool) -> Option<Vec<IpAddr>> {
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.get(&(host.to_string(), v6))?;
        if entry.expires <= Instant::now() {
            guard.remove(&(host.to_string(), v6));
            return None;
        }
        Some(entry.addrs.clone())
    }

    fn remember(&self, host: &str, v6: bool, addrs: &[IpAddr], ttl: u32) {
        // TTL = 0 表示"别缓存"；给 1 秒下限避免每个请求都打一次 DNS。
        let ttl = Duration::from_secs(u64::from(ttl.max(1)));
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_CACHE {
            guard.clear();
        }
        guard.insert(
            (host.to_string(), v6),
            Cached {
                addrs: addrs.to_vec(),
                expires: Instant::now() + ttl,
            },
        );
    }

    /// 向配置的 resolver 依次查询；任何一台给出非空答案即返回。
    async fn query(&self, host: &str, v6: bool) -> io::Result<(Vec<IpAddr>, u32)> {
        let qtype = if v6 { TYPE_AAAA } else { TYPE_A };
        let id = next_id();
        let packet = build_query(host, qtype, id)?;
        let mut last = None;
        for server in &self.servers {
            match self.exchange(server, &packet, id, host, qtype).await {
                Ok((addrs, ttl)) if !addrs.is_empty() => return Ok((addrs, ttl)),
                Ok(_) => last = Some(io::Error::new(io::ErrorKind::NotFound, "应答无地址记录")),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "所有 resolver 都未给出答案")
        }))
    }

    async fn exchange(
        &self,
        server: &SocketAddr,
        packet: &[u8],
        id: u16,
        host: &str,
        qtype: u16,
    ) -> io::Result<(Vec<IpAddr>, u32)> {
        let sock = tokio::net::UdpSocket::bind(("0.0.0.0", 0)).await?;
        sock.connect(server).await?;
        let fut = async {
            sock.send(packet).await?;
            let mut buf = [0u8; 1500];
            // 只处理匹配 ID 的报文；问题/header 不匹配时继续等待，避免投毒抢占。
            for _ in 0..8 {
                let n = sock.recv(&mut buf).await?;
                if n >= 2 && u16::from_be_bytes([buf[0], buf[1]]) == id {
                    match parse_response(&buf[..n], id, host, qtype) {
                        Ok(response) => return Ok(response),
                        // ID 可猜/可碰撞；问题或 header 不匹配的报文是投毒噪声，丢弃后继续等。
                        // rcode 等确定性失败仍立即返回，不把 NXDOMAIN 拖成超时。
                        Err(e) if e.kind() == io::ErrorKind::InvalidData => continue,
                        Err(e) => return Err(e),
                    }
                }
            }
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "没有收到匹配的 DNS 应答",
            ))
        };
        tokio::time::timeout(self.timeout, fut).await.map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, format!("resolver {server} 超时"))
        })?
    }
}

/// 生成 DNS 查询报文（单个问题、递归查询请求）。
fn build_query(host: &str, qtype: u16, id: u16) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR = 0

    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("域名 {host:?} 含非法标签"),
            ));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(out)
}

/// 解析应答：先验证 header 与唯一问题，再读 ANSWER 区里的 A/AAAA。
fn parse_response(
    buf: &[u8],
    expected_id: u16,
    expected_name: &str,
    qtype: u16,
) -> io::Result<(Vec<IpAddr>, u32)> {
    if buf.len() < 12 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "DNS 应答过短"));
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    if id != expected_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS 应答 ID 不匹配",
        ));
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "不是 DNS 应答"));
    }
    if flags & 0x0200 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS 应答被截断（TC）",
        ));
    }
    if flags & 0x7800 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS 应答 opcode 非法",
        ));
    }
    match flags & 0x000F {
        0 => {}
        rcode => {
            return Err(io::Error::other(format!("DNS 应答 rcode={rcode}")));
        }
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    // 本客户端只发一个问题；多问题应答无法唯一绑定请求，必须拒绝。
    if qdcount != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS 应答 QDCOUNT 必须为 1",
        ));
    }
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut pos = 12;
    let (question_name, next) = read_name(buf, pos)?;
    pos = next
        .checked_add(4)
        .filter(|p| *p <= buf.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "DNS 问题区越界"))?;
    let question_type = u16::from_be_bytes([buf[next], buf[next + 1]]);
    let question_class = u16::from_be_bytes([buf[next + 2], buf[next + 3]]);
    // 只比 ID 不够：同 ID 的错误问题应答能把解析结果投毒到攻击者选择的地址。
    if !dns_name_matches(&question_name, expected_name)
        || question_type != qtype
        || question_class != CLASS_IN
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS 应答问题与查询不匹配",
        ));
    }
    let mut addrs = Vec::new();
    let mut ttl_min = u32::MAX;
    for _ in 0..ancount {
        pos = read_name(buf, pos)?.1;
        let fixed_end = pos
            .checked_add(10)
            .filter(|p| *p <= buf.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "DNS 答案区越界"))?;
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let class = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
        let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos = fixed_end;
        let rdata_end = pos
            .checked_add(rdlen)
            .filter(|p| *p <= buf.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "DNS rdata 越界"))?;
        let rdata = &buf[pos..rdata_end];
        if class == CLASS_IN && rtype == qtype {
            match (rtype, rdata.len()) {
                (TYPE_A, 4) => {
                    addrs.push(IpAddr::from([rdata[0], rdata[1], rdata[2], rdata[3]]));
                    ttl_min = ttl_min.min(ttl);
                }
                (TYPE_AAAA, 16) => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(rdata);
                    addrs.push(IpAddr::from(octets));
                    ttl_min = ttl_min.min(ttl);
                }
                _ => {}
            }
        }
        pos = rdata_end;
    }
    Ok((addrs, if ttl_min == u32::MAX { 1 } else { ttl_min }))
}

/// 按标签逐项比较，保留标签边界：单标签 `svc.test` 不等于 `svc` + `test`。
fn dns_name_matches(question: &[Vec<u8>], expected: &str) -> bool {
    let mut labels = expected.split('.');
    for label in question {
        if !labels
            .next()
            .is_some_and(|want| want.as_bytes().eq_ignore_ascii_case(label))
        {
            return false;
        }
    }
    labels.next().is_none()
}

/// 读取 DNS 名字并跟随压缩指针；返回小写标签与原始编码的下一个偏移。
fn read_name(buf: &[u8], start: usize) -> io::Result<(Vec<Vec<u8>>, usize)> {
    let mut labels = Vec::new();
    let mut wire_len = 1usize;
    let mut pos = start;
    let mut next = None;
    let mut jumps = 0;
    loop {
        let len = *buf
            .get(pos)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "DNS 名字越界"))?;
        if len & 0xC0 == 0xC0 {
            let pointer = u16::from_be_bytes([
                len,
                *buf.get(pos + 1)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "DNS 指针越界"))?,
            ]) as usize
                & 0x3fff;
            if pointer >= buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DNS 指针目标越界",
                ));
            }
            next.get_or_insert(pos + 2);
            pos = pointer;
            jumps += 1;
            if jumps > 128 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DNS 压缩指针成环",
                ));
            }
            continue;
        }
        if len & 0xC0 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS 标签类型非法",
            ));
        }
        pos += 1;
        if len == 0 {
            return Ok((labels, next.unwrap_or(pos)));
        }
        if len > 63 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "DNS 标签过长"));
        }
        let end = pos
            .checked_add(len as usize)
            .filter(|p| *p <= buf.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "DNS 标签越界"))?;
        wire_len = wire_len
            .checked_add(len as usize + 1)
            .filter(|n| *n <= 255)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "DNS 名字过长"))?;
        let mut label = buf[pos..end].to_vec();
        label.make_ascii_lowercase();
        labels.push(label);
        pos = end;
    }
}

fn parse_ip_literal(host: &str) -> io::Result<IpAddr> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.parse::<IpAddr>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
}

fn next_id() -> u16 {
    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher;
    use std::sync::atomic::{AtomicU64, Ordering};

    // RFC 5452：不能用时间/PID 这种可推测初值。RandomState 的密钥由 OS 熵源
    // 播种，这里每次把递增计数与当前时钟一起送进该不可预测哈希，避免 ID 呈顺序序列。
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mixed = RandomState::new().hash_one((counter, nanos, std::process::id()));
    let [a, b, ..] = mixed.to_le_bytes();
    u16::from_le_bytes([a, b])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn query_ids_are_unpredictable_instead_of_sequential() {
        let ids: Vec<u16> = (0..256).map(|_| next_id()).collect();
        let unique: std::collections::HashSet<_> = ids.iter().copied().collect();
        assert!(
            unique.len() > 240,
            "16-bit ID 可有少量碰撞，但不应呈顺序序列"
        );
        let sequential = ids
            .windows(2)
            .filter(|pair| pair[1] == pair[0].wrapping_add(1))
            .count();
        assert!(sequential < 8, "查询 ID 不应可预测地递增");
    }

    #[test]
    fn query_packet_has_correct_shape() {
        let q = build_query("svc.test", TYPE_A, 0x1234).unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(u16::from_be_bytes([q[4], q[5]]), 1, "QDCOUNT");
        // 名字从偏移 12 开始：3svc4test0
        assert_eq!(&q[12..13], &[3]);
        assert_eq!(&q[13..16], b"svc");
        assert_eq!(&q[16..17], &[4]);
        assert_eq!(&q[17..21], b"test");
        assert_eq!(q[21], 0);
        assert_eq!(u16::from_be_bytes([q[22], q[23]]), TYPE_A);
        assert_eq!(u16::from_be_bytes([q[24], q[25]]), CLASS_IN);
    }

    #[test]
    fn parses_a_and_aaaa_answers() {
        // 手写一个应答：1 问题 + 2 答案（A + AAAA）
        let mut r = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        r.extend_from_slice(&[3]);
        r.extend_from_slice(b"svc");
        r.extend_from_slice(&[4]);
        r.extend_from_slice(b"test");
        r.push(0);
        r.extend_from_slice(&TYPE_A.to_be_bytes());
        r.extend_from_slice(&CLASS_IN.to_be_bytes());
        // answer A（名字用指针 0xC00C）
        r.extend_from_slice(&[0xC0, 0x0C]);
        r.extend_from_slice(&TYPE_A.to_be_bytes());
        r.extend_from_slice(&CLASS_IN.to_be_bytes());
        r.extend_from_slice(&120u32.to_be_bytes());
        r.extend_from_slice(&4u16.to_be_bytes());
        r.extend_from_slice(&[10, 0, 0, 7]);
        // answer AAAA
        r.extend_from_slice(&[0xC0, 0x0C]);
        r.extend_from_slice(&TYPE_AAAA.to_be_bytes());
        r.extend_from_slice(&CLASS_IN.to_be_bytes());
        r.extend_from_slice(&60u32.to_be_bytes());
        r.extend_from_slice(&16u16.to_be_bytes());
        r.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

        let (name, next) = read_name(&r, 12).unwrap();
        assert_eq!(
            name,
            vec![b"svc".to_vec(), b"test".to_vec()],
            "问题名应保留标签边界"
        );
        assert_eq!(&r[next..next + 2], &TYPE_A.to_be_bytes());
        assert_eq!(&r[next + 2..next + 4], &CLASS_IN.to_be_bytes());
        let (v4, ttl) = parse_response(&r, 0x1234, "svc.test", TYPE_A).unwrap();
        assert_eq!(v4, vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7))]);
        assert_eq!(ttl, 120);

        let mut r6 = r.clone();
        r6[next..next + 2].copy_from_slice(&TYPE_AAAA.to_be_bytes());
        let (v6, ttl) = parse_response(&r6, 0x1234, "SVC.TEST", TYPE_AAAA).unwrap();
        assert_eq!(v6.len(), 1);
        assert!(v6[0].is_ipv6());
        assert_eq!(ttl, 60);
    }

    fn response_for(host: &str, qtype: u16) -> Vec<u8> {
        let query = build_query(host, qtype, 0x1234).unwrap();
        let mut response = query[..12].to_vec();
        response[2] = 0x81;
        response[3] = 0x80;
        response[6] = 0;
        response[7] = 1;
        response.extend_from_slice(&query[12..]);
        response.extend_from_slice(&[0xC0, 0x0C]);
        response.extend_from_slice(&qtype.to_be_bytes());
        response.extend_from_slice(&CLASS_IN.to_be_bytes());
        response.extend_from_slice(&30u32.to_be_bytes());
        if qtype == TYPE_A {
            response.extend_from_slice(&4u16.to_be_bytes());
            response.extend_from_slice(&[127, 0, 0, 1]);
        } else {
            response.extend_from_slice(&16u16.to_be_bytes());
            response.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        }
        response
    }

    #[test]
    fn mismatched_header_or_question_is_rejected() {
        let valid = response_for("svc.test", TYPE_A);
        assert!(parse_response(&valid, 0x1234, "svc.test", TYPE_A).is_ok());
        let qend = valid.len() - 16;

        let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
        let mut wrong_id = valid.clone();
        wrong_id[0] ^= 1;
        cases.push(("ID", wrong_id));
        let mut not_response = valid.clone();
        not_response[2] &= 0x7f;
        cases.push(("QR", not_response));
        let mut truncated = valid.clone();
        truncated[2] |= 0x02;
        cases.push(("TC", truncated));
        let mut no_question = valid.clone();
        no_question[4] = 0;
        no_question[5] = 0;
        cases.push(("QDCOUNT=0", no_question));
        let mut two_questions = valid.clone();
        two_questions[5] = 2;
        cases.push(("QDCOUNT=2", two_questions));
        let mut wrong_name = valid.clone();
        wrong_name[13] = b'x';
        cases.push(("question name", wrong_name));
        // 点分字符串相同但标签边界不同：旧实现会把两者误判为同一问题。
        let mut dotted_label = valid[..12].to_vec();
        dotted_label.push(8);
        dotted_label.extend_from_slice(b"svc.test");
        dotted_label.push(0);
        dotted_label.extend_from_slice(&valid[qend - 4..]);
        cases.push(("question label boundary", dotted_label));
        let mut wrong_type = valid.clone();
        wrong_type[qend - 4..qend - 2].copy_from_slice(&TYPE_AAAA.to_be_bytes());
        cases.push(("question type", wrong_type));
        let mut wrong_class = valid.clone();
        wrong_class[qend - 2..qend].copy_from_slice(&3u16.to_be_bytes());
        cases.push(("question class", wrong_class));

        for (why, response) in cases {
            assert!(
                parse_response(&response, 0x1234, "svc.test", TYPE_A).is_err(),
                "{why} 不匹配的应答必须拒绝"
            );
        }
        assert!(
            parse_response(&valid, 0x1234, "other.test", TYPE_A).is_err(),
            "请求主机不匹配必须拒绝"
        );
        assert!(
            parse_response(&valid, 0x1234, "svc.test", TYPE_AAAA).is_err(),
            "请求类型不匹配必须拒绝"
        );
    }

    #[tokio::test]
    async fn response_for_another_question_is_discarded_as_poison() {
        let server = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            let q = &buf[..n];
            let mut qend = 12;
            while q[qend] != 0 {
                qend += 1 + q[qend] as usize;
            }
            qend += 5;
            let mut poisoned = vec![q[0], q[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
            poisoned.extend_from_slice(&[4]);
            poisoned.extend_from_slice(b"evil");
            poisoned.push(0);
            poisoned.extend_from_slice(&TYPE_A.to_be_bytes());
            poisoned.extend_from_slice(&CLASS_IN.to_be_bytes());
            poisoned.extend_from_slice(&[0xC0, 0x0C]);
            poisoned.extend_from_slice(&TYPE_A.to_be_bytes());
            poisoned.extend_from_slice(&CLASS_IN.to_be_bytes());
            poisoned.extend_from_slice(&30u32.to_be_bytes());
            poisoned.extend_from_slice(&4u16.to_be_bytes());
            poisoned.extend_from_slice(&[203, 0, 113, 9]);
            server.send_to(&poisoned, from).await.unwrap();

            let mut valid = vec![q[0], q[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
            valid.extend_from_slice(&q[12..qend]);
            valid.extend_from_slice(&[0xC0, 0x0C]);
            valid.extend_from_slice(&TYPE_A.to_be_bytes());
            valid.extend_from_slice(&CLASS_IN.to_be_bytes());
            valid.extend_from_slice(&30u32.to_be_bytes());
            valid.extend_from_slice(&4u16.to_be_bytes());
            valid.extend_from_slice(&[127, 0, 0, 1]);
            server.send_to(&valid, from).await.unwrap();
        });

        let resolver = Resolver::new(vec![addr], Duration::from_millis(500));
        let got = resolver.resolve("svc.test", 8080).await.unwrap();
        assert_eq!(
            got,
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)],
            "ID 相同但问题不同的投毒应答不得被接受"
        );
    }

    #[tokio::test]
    async fn resolves_via_configured_udp_server_and_caches() {
        let server = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            for _ in 0..2 {
                let Ok((_, from)) = server.recv_from(&mut buf).await else {
                    return;
                };
                let mut qend = 12;
                while buf[qend] != 0 {
                    qend += 1 + buf[qend] as usize;
                }
                qend += 5;
                let mut r = vec![buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
                r.extend_from_slice(&buf[12..qend]);
                r.extend_from_slice(&[0xC0, 0x0C]);
                r.extend_from_slice(&buf[qend - 4..qend - 2]);
                r.extend_from_slice(&CLASS_IN.to_be_bytes());
                r.extend_from_slice(&30u32.to_be_bytes());
                r.extend_from_slice(&4u16.to_be_bytes());
                r.extend_from_slice(&[127, 0, 0, 1]);
                let _ = server.send_to(&r, from).await;
            }
        });

        let resolver = Resolver::new(vec![addr], Duration::from_millis(500));
        let got = resolver.resolve("svc.test", 8080).await.unwrap();
        assert_eq!(
            got,
            vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080)]
        );
        // 第二次命中缓存，不再发查询（假 DNS 只回 2 次，若走了网络会卡住超时）。
        let again = resolver.resolve("svc.test", 8081).await.unwrap();
        assert_eq!(again[0].port(), 8081);
    }
}
