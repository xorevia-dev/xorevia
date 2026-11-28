//! 静态资源引擎端到端：动态压缩与内存缓存的**表示隔离**（历史缺陷 B 的回归钉）。
//!
//! 只断言"线缆上看到的字节"：请求行/头由裸 `TcpStream` 手写，响应自行解析，
//! 绝不复用框架解析器，也不引入任何第三方 HTTP 客户端（AGENTS.md §6 测试规约）。
//!
//! 钉住的不变量：
//! - `Accept-Encoding: gzip` 的压缩产物带 `Content-Encoding: gzip` 与**弱** ETag（`W/`）；
//! - 同一 URL 随后不带 `Accept-Encoding` 的请求（缓存已被压缩请求弄热）必须拿到
//!   **原始字节**且没有任何 `Content-Encoding`——压缩字节不得挂到 identity 缓存键上；
//! - HEAD 与同一表示的 GET 头部逐字段一致（AGENTS.md §5 固定不变量）。
//!
//! 目录列表（`dir_listing`）追加钉住：
//! - 列表页列出**被请求的那个目录**（子目录不再是 404，也不得列成挂载根）；
//! - 生成型列表响应不得携带 `ETag` / `Last-Modified` / `Accept-Ranges`（目录 mtime
//!   当校验器会在内容变化时产生错误的 304）；
//! - 关闭列表时目录无索引必须 404，且绝不泄漏目录内容；
//! - 列表路径上的穿越（`/sub/../`、`%2e%2e`）不得逃出根目录（§5 固定不变量）；
//! - HEAD 于列表页与 GET 的 `Content-Length` 一致。

#![cfg(feature = "static-engine")]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use xorevia::Shutdown;
use xorevia::prelude::*;

const DEADLINE: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// 夹具
// ---------------------------------------------------------------------------

/// 端口交给**内核**分配（监听 `127.0.0.1:0`）。
///
/// 过去这里"先绑一个占位端口再放掉"，与服务器真正 bind 之间存在窗口，
/// 别的进程可能抢走同一个端口——Windows 上表现为偶发的
/// `ConnectionAborted`（os error 10053），而且只偶发：这类失败最难查。
/// 真正的地址在服务起来之后由 `App::bound_addresses()` 回读。
fn free_addr() -> SocketAddr {
    "127.0.0.1:0".parse().expect("监听地址")
}

async fn spawn(
    app: App<NoState>,
) -> (
    SocketAddr,
    Shutdown,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    set_level(Level::Error);
    let addr = free_addr();
    let app = app.listen(addr);
    let shutdown = app.shutdown();
    let probe = app.clone();
    let join = tokio::spawn(app.run());
    for _ in 0..200 {
        if let Some(actual) = probe.bound_addresses().first()
            && TcpStream::connect(*actual).await.is_ok()
        {
            return (*actual, shutdown, join);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("服务器未就绪");
}

/// 测试用压缩语料：高度重复的 JS，压缩必有正收益，且远小于 512KiB 内存上限。
#[cfg(feature = "compress")]
fn big_js() -> Vec<u8> {
    "export const row = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';\n"
        .repeat(80)
        .into_bytes()
}

/// 静态目录一律放 `target/` 下（已 gitignore），测试结束即删除。
fn fixture_root(name: &str) -> PathBuf {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/e2e-static")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建静态夹具目录");
    dir.canonicalize().expect("夹具路径规范化")
}

fn engine_app(root: PathBuf) -> App<NoState> {
    App::new().serve_engine(
        xorevia::static_files::ServeDir::new()
            .dir("/", root)
            .precompressed(false)
            .spa_mode(SpaMode::NotFound)
            .memory_cache(4 * 1024 * 1024)
            .dir_listing(false),
        "/",
    )
}

/// 启用目录列表、SPA 关闭（`NotFound`）的应用：目录无索引时应当列出而不是回退壳页。
fn listing_app(root: PathBuf) -> App<NoState> {
    App::new().serve_engine(
        xorevia::static_files::ServeDir::new()
            .dir("/", root)
            .precompressed(false)
            .spa_mode(SpaMode::NotFound)
            .dir_listing(true),
        "/",
    )
}

// ---------------------------------------------------------------------------
// 裸 HTTP/1.1 客户端（自写，不复用框架解析器）
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    // 以下两个辅助只服务于压缩断言链，`compress` 关闭时不参与编译（避免 dead_code）。
    #[cfg(feature = "compress")]
    fn content_length(&self) -> Option<u64> {
        self.header("content-length")
            .and_then(|v| v.trim().parse().ok())
    }
}

struct Conn {
    stream: TcpStream,
    buf: Vec<u8>,
    pos: usize,
}

impl Conn {
    async fn open(addr: SocketAddr) -> Conn {
        Conn {
            stream: TcpStream::connect(addr).await.expect("connect"),
            buf: Vec::new(),
            pos: 0,
        }
    }

    async fn send(&mut self, raw: &str) {
        self.stream.write_all(raw.as_bytes()).await.expect("写请求");
        self.stream.flush().await.expect("flush");
    }

    /// 只收头部（HEAD 场景：服务器不会写报体，绝不能等 body）。
    async fn recv_head(&mut self) -> (u16, Vec<(String, String)>) {
        let mut tmp = [0u8; 4096];
        let head_end = loop {
            if let Some(idx) = find_seq(&self.buf[self.pos..], b"\r\n\r\n") {
                break idx + 4;
            }
            let n = tokio::time::timeout(DEADLINE, self.stream.read(&mut tmp))
                .await
                .expect("读头部超时")
                .expect("读头部 IO");
            assert!(n > 0, "连接被提前关闭，头部未收齐");
            self.buf.extend_from_slice(&tmp[..n]);
        };
        let head = String::from_utf8_lossy(&self.buf[self.pos..self.pos + head_end]).into_owned();
        self.pos += head_end;
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let status: u16 = status_line
            .split(' ')
            .nth(1)
            .unwrap_or("0")
            .parse()
            .unwrap_or_else(|_| panic!("状态行非法: {status_line:?}"));
        let mut headers = Vec::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        (status, headers)
    }

    /// 完整响应：头部 + 报体（定长或 chunked；多区间响应是 chunked）。
    async fn recv(&mut self) -> Resp {
        let (status, headers) = self.recv_head().await;
        let chunked = headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        });
        let body = if status == 204 || status == 304 {
            Vec::new()
        } else if chunked {
            self.read_chunked_body().await
        } else {
            let n = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                .expect("非 chunked 响应必须带 Content-Length");
            self.read_exact_body(n).await
        };
        Resp {
            status,
            headers,
            body,
        }
    }

    /// 读一行（不含 CRLF）；chunked 的分块长度行与 0 块的尾部都靠它。
    async fn read_line(&mut self) -> String {
        let mut tmp = [0u8; 4096];
        loop {
            if let Some(idx) = find_seq(&self.buf[self.pos..], b"\r\n") {
                let line =
                    String::from_utf8_lossy(&self.buf[self.pos..self.pos + idx]).into_owned();
                self.pos += idx + 2;
                return line;
            }
            let n = tokio::time::timeout(DEADLINE, self.stream.read(&mut tmp))
                .await
                .expect("读行超时")
                .expect("读行 IO");
            assert!(n > 0, "连接被提前关闭，期望读到一行");
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn read_chunked_body(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let line = self.read_line().await;
            let size_text = line.split(';').next().unwrap_or("").trim();
            let size = usize::from_str_radix(size_text, 16)
                .unwrap_or_else(|_| panic!("非法 chunk 长度: {line:?}"));
            if size == 0 {
                // trailer 段以空行结束
                loop {
                    if self.read_line().await.is_empty() {
                        break;
                    }
                }
                return out;
            }
            out.extend_from_slice(&self.read_exact_body(size).await);
            assert_eq!(
                self.read_exact_body(2).await,
                b"\r\n",
                "chunk 必须以 CRLF 收尾"
            );
        }
    }

    async fn read_exact_body(&mut self, n: usize) -> Vec<u8> {
        let mut tmp = [0u8; 4096];
        loop {
            if self.buf.len() - self.pos >= n {
                let out = self.buf[self.pos..self.pos + n].to_vec();
                self.pos += n;
                return out;
            }
            let got = tokio::time::timeout(DEADLINE, self.stream.read(&mut tmp))
                .await
                .expect("读报体超时")
                .expect("读报体 IO");
            assert!(got > 0, "报体被截断：期望 {n} 字节");
            self.buf.extend_from_slice(&tmp[..got]);
        }
    }

    async fn get(&mut self, path: &str, accept_encoding: Option<&str>) -> Resp {
        let ae = accept_encoding
            .map(|v| format!("Accept-Encoding: {v}\r\n"))
            .unwrap_or_default();
        self.send(&format!("GET {path} HTTP/1.1\r\nHost: t\r\n{ae}\r\n"))
            .await;
        self.recv().await
    }
}

fn find_seq(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// 除 Date 外逐字段比较两组头部（Date 是按秒生成的响应时间戳，不参与表示一致性）。
#[cfg(feature = "compress")]
fn headers_equal_except_date(a: &[(String, String)], b: &[(String, String)]) -> bool {
    let norm = |hs: &[(String, String)]| {
        let mut v: Vec<(String, String)> = hs
            .iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("date"))
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();
        v.sort();
        v
    };
    norm(a) == norm(b)
}

// ---------------------------------------------------------------------------
// 端到端：压缩/identity 两个表示在同一台服务器（共享内存缓存）上互不污染
// ---------------------------------------------------------------------------

#[cfg(feature = "compress")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dynamic_compress_and_identity_never_share_cache_entry() {
    let raw = big_js();
    let root = fixture_root("compress_isolation");
    std::fs::write(root.join("big.js"), &raw).expect("写夹具文件");
    let (addr, sd, join) = spawn(engine_app(root.clone())).await;

    let mut c = Conn::open(addr).await;

    // ① 先拿 identity：原始字节进内存缓存（identity 键，无编码后缀）
    let g1 = c.get("/big.js", None).await;
    assert_eq!(g1.status, 200);
    assert!(
        g1.header("content-encoding").is_none(),
        "未声明 Accept-Encoding 不得被压缩（固定不变量）"
    );
    assert_eq!(g1.body, raw, "identity 表示必须逐字节等于磁盘原文");
    assert_eq!(g1.content_length(), Some(raw.len() as u64));
    let etag_id = g1.header("etag").expect("静态资源应带 ETag").to_string();
    assert!(
        !etag_id.starts_with("W/"),
        "identity 表示应带强 ETag: {etag_id}"
    );

    // ② 再协商 gzip：压缩产物 + Content-Encoding + 弱 ETag；不得命中 ①的 identity 条目
    let g2 = c.get("/big.js", Some("gzip")).await;
    assert_eq!(g2.status, 200);
    assert_eq!(
        g2.header("content-encoding"),
        Some("gzip"),
        "gzip 表示必须声明编码"
    );
    assert!(
        g2.body.starts_with(&[0x1f, 0x8b]),
        "报体应是 gzip 魔数开头的压缩字节"
    );
    assert_eq!(g2.content_length(), Some(g2.body.len() as u64));
    assert_ne!(g2.body, raw, "gzip 请求不得拿到 identity 字节");
    let etag_gz = g2
        .header("etag")
        .expect("gzip 表示也应带校验器")
        .to_string();
    assert!(
        etag_gz.starts_with("W/"),
        "转换表示的 ETag 必须弱化为 W/（强相等意味着逐字节相同）：{etag_gz}"
    );
    assert_eq!(
        etag_gz,
        format!("W/{etag_id}"),
        "弱化只加前缀，指纹仍是同一文件"
    );
    assert!(
        g2.header("vary")
            .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")),
        "协商过的响应必须 Vary: Accept-Encoding"
    );

    // ③ 关键回归：缓存已被 gzip 弄热，此时 identity 请求**绝不能**拿到 gzip 字节
    //    （历史缺陷 B：压缩字节挂在 identity 路径键上，无 Content-Encoding 直接发给客户端）
    let g3 = c.get("/big.js", None).await;
    assert_eq!(g3.status, 200);
    assert!(
        g3.header("content-encoding").is_none(),
        "identity 请求不得收到 Content-Encoding"
    );
    assert_eq!(
        g3.body, raw,
        "identity 请求必须拿到原始字节（缓存命中路径也不例外）"
    );
    assert_eq!(g3.header("etag").map(str::to_string), Some(etag_id.clone()));

    // ④ 再次 gzip：命中带编码后缀的缓存条目，头部仍必须带 Content-Encoding
    let g4 = c.get("/big.js", Some("gzip")).await;
    assert_eq!(
        g4.header("content-encoding"),
        Some("gzip"),
        "缓存命中也要补齐 Content-Encoding"
    );
    assert_eq!(
        g4.body, g2.body,
        "同一表示两次结果应逐字节一致（压缩确定性）"
    );
    assert_eq!(g4.header("etag").map(str::to_string), Some(etag_gz.clone()));

    // ⑤ HEAD 必须与同一表示的 GET 头部逐字段一致（§5 固定不变量），且不写报体
    c.send("HEAD /big.js HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let (h_status, h_headers) = c.recv_head().await;
    assert_eq!(h_status, 200);
    assert!(
        headers_equal_except_date(&h_headers, &g3.headers),
        "HEAD(identity) 头部应与 GET 一致：HEAD={h_headers:?} GET={:?}",
        g3.headers
    );

    c.send("HEAD /big.js HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\n\r\n")
        .await;
    let (hg_status, hg_headers) = c.recv_head().await;
    assert_eq!(hg_status, 200);
    assert!(
        headers_equal_except_date(&hg_headers, &g4.headers),
        "HEAD(gzip) 头部应与 GET 一致（含 Content-Encoding/弱 ETag）：HEAD={hg_headers:?} GET={:?}",
        g4.headers
    );

    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(feature = "compress")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn brotli_variant_is_keyed_separately_from_gzip() {
    let raw = big_js();
    let root = fixture_root("br_vs_gz");
    std::fs::write(root.join("app.js"), &raw).expect("写夹具文件");
    let (addr, sd, join) = spawn(engine_app(root.clone())).await;

    let mut c = Conn::open(addr).await;
    let gz = c.get("/app.js", Some("gzip")).await;
    let br = c.get("/app.js", Some("br")).await;
    assert_eq!(gz.header("content-encoding"), Some("gzip"));
    assert_eq!(
        br.header("content-encoding"),
        Some("br"),
        "br 优先级须与协商一致"
    );
    assert_ne!(gz.body, br.body, "两种编码的表示不得共用一个缓存条目");
    assert!(
        !br.body.starts_with(&[0x1f, 0x8b]),
        "br 响应不得是 gzip 字节"
    );

    // 弄热两种后缀键之后，identity 依然是原文
    let id = c.get("/app.js", None).await;
    assert!(id.header("content-encoding").is_none());
    assert_eq!(id.body, raw);

    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
    let _ = std::fs::remove_dir_all(&root);
}

/// 小文件（低于 min_compress_bytes）：即使声明 gzip 也不得压缩（阈值语义 + 不变量），
/// 且这类请求不产生任何带后缀键，大文件路径不受影响。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn under_threshold_is_not_compressed() {
    let root = fixture_root("under_threshold");
    std::fs::write(root.join("tiny.js"), b"export const a = 1;").expect("写夹具文件");
    let (addr, sd, join) = spawn(engine_app(root.clone())).await;

    let mut c = Conn::open(addr).await;
    let r = c.get("/tiny.js", Some("gzip")).await;
    assert_eq!(r.status, 200);
    assert!(
        r.header("content-encoding").is_none(),
        "低于阈值的小文件不应动态压缩，也不得声明编码"
    );
    assert_eq!(r.body, b"export const a = 1;");
    assert!(
        !r.header("etag").unwrap_or_default().starts_with("W/"),
        "未转换的表示保持强校验器"
    );

    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
    let _ = std::fs::remove_dir_all(&root);
}

// ---------------------------------------------------------------------------
// 端到端：目录列表（autoindex）列出被请求的目录
// ---------------------------------------------------------------------------

/// 子目录带尾斜杠且无索引文件 → 列出**子目录自身**的内容（修复"子目录 404"），
/// 绝不混入挂载根内容；链接为绝对路径指向被请求目录；生成页不携带文件校验器/Range 头；
/// 且 HEAD 与 GET 的 `Content-Length` 一致（§5 固定不变量）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listing_serves_the_requested_subdirectory() {
    let root = fixture_root("listing_sub");
    std::fs::write(root.join("root-sentinel.txt"), b"root").expect("写根哨兵");
    std::fs::create_dir_all(root.join("sub")).expect("建子目录");
    std::fs::write(root.join("sub").join("inside.txt"), b"hello").expect("写子文件");
    std::fs::create_dir_all(root.join("sub").join("nested")).expect("建孙目录");

    let (addr, sd, join) = spawn(listing_app(root.clone())).await;
    let mut c = Conn::open(addr).await;

    let g = c.get("/sub/", None).await;
    assert_eq!(g.status, 200, "子目录应被列出，而不是 404");
    let body = String::from_utf8_lossy(&g.body).into_owned();
    assert!(body.contains("inside.txt"), "应列出子目录文件: {body}");
    assert!(body.contains("nested/"), "子目录下的目录也应列出: {body}");
    assert!(
        !body.contains("root-sentinel.txt"),
        "绝不能把子目录列成挂载根: {body}"
    );
    assert_eq!(
        g.header("content-type"),
        Some("text/html; charset=utf-8"),
        "列表页 Content-Type 应为 text/html"
    );
    assert!(
        body.contains("Index of /sub/"),
        "标题应为实际请求路径: {body}"
    );
    assert!(
        body.contains("href=\"/sub/inside.txt\""),
        "链接应为指向被请求目录的绝对路径: {body}"
    );
    // 生成型列表不得携带任何文件校验器/Range 能力头（否则会产生错误的 304/206）。
    for h in ["etag", "last-modified", "accept-ranges"] {
        assert!(
            g.header(h).is_none(),
            "目录列表不得声明 {h}: {:?}",
            g.headers
        );
    }

    // HEAD 于列表页：头部 Content-Length 必须等于 GET（报体由连接层抑制，不手写 CL）。
    c.send("HEAD /sub/ HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let (hs, hh) = c.recv_head().await;
    assert_eq!(hs, 200);
    let head_cl = hh
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.clone());
    assert_eq!(
        head_cl.as_deref(),
        g.header("content-length"),
        "HEAD(列表) 的 Content-Length 必须与 GET 逐字段一致"
    );

    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
    let _ = std::fs::remove_dir_all(&root);
}

/// 目录缺尾斜杠仍必须 301 补斜杠（无回归）——列目录修复不得改动这一既有行为。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn directory_without_slash_still_gets_301() {
    let root = fixture_root("listing_301");
    std::fs::create_dir_all(root.join("sub")).expect("建子目录");
    std::fs::write(root.join("sub").join("x.txt"), b"x").expect("写子文件");

    let (addr, sd, join) = spawn(listing_app(root.clone())).await;
    let mut c = Conn::open(addr).await;

    c.send("GET /sub HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let r = c.recv().await;
    assert_eq!(r.status, 301, "目录缺尾斜杠必须 301");
    let loc = r.header("location").unwrap_or_default();
    assert!(loc.ends_with('/'), "301 的 Location 必须补尾斜杠: {loc}");
    assert!(loc.contains("sub"), "301 应指向被请求目录: {loc}");

    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
    let _ = std::fs::remove_dir_all(&root);
}

/// 关闭列表（默认）时：目录无索引必须 404，且绝不泄漏目录里的文件名。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn directory_without_index_is_404_when_listing_disabled() {
    let root = fixture_root("listing_off");
    std::fs::create_dir_all(root.join("sub")).expect("建子目录");
    std::fs::write(root.join("sub").join("secret.txt"), b"top-secret").expect("写机密文件名");

    // engine_app 的 dir_listing(false)：子目录与根目录都不得列出。
    let (addr, sd, join) = spawn(engine_app(root.clone())).await;
    let mut c = Conn::open(addr).await;

    let r = c.get("/sub/", None).await;
    assert_eq!(r.status, 404, "关闭列表时目录无索引必须 404");
    let body = String::from_utf8_lossy(&r.body).into_owned();
    assert!(
        !body.contains("secret.txt"),
        "关闭列表绝不能泄漏目录内容: {body}"
    );
    let r2 = c.get("/", None).await;
    assert_eq!(r2.status, 404, "关闭列表时挂载根无索引同样 404");

    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
    let _ = std::fs::remove_dir_all(&root);
}

/// 列表路径上的穿越（`/sub/../`、`%2e%2e`、`/../`）绝不能逃出根目录（§5 钉住的不变量）：
/// 既不能 200 列出上级目录，响应里也不能出现根外哨兵文件。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn traversal_on_listing_path_cannot_escape_root() {
    let root = fixture_root("listing_traversal");
    std::fs::create_dir_all(root.join("sub")).expect("建子目录");
    std::fs::write(root.join("sub").join("ok.txt"), b"ok").expect("写子文件");
    // 哨兵放夹具根的**上级**（target/e2e-static/）——真逃逸就会被列出来。
    let outside = root
        .parent()
        .expect("夹具应有上级目录")
        .join("listing-outside-sentinel.txt");
    std::fs::write(&outside, b"secret").expect("写根外哨兵");

    let (addr, sd, join) = spawn(listing_app(root.clone())).await;

    for path in [
        "/sub/../",
        "/%2e%2e/",
        "/../",
        "/sub/../../",
        "/%2e%2e%2f%2e%2e/",
    ] {
        // 每条路径独立连接：含点段的 URI 在**内核层**按语法非法拒绝
        //（400 + 读完即关闭，协议错误不复用连接），keep-alive 无法跨这些响应复用
        let mut c = Conn::open(addr).await;
        c.send(&format!("GET {path} HTTP/1.1\r\nHost: t\r\n\r\n"))
            .await;
        let r = c.recv().await;
        assert_ne!(r.status, 200, "{path} 不得被当作合法目录列出");
        let body = String::from_utf8_lossy(&r.body).into_owned();
        assert!(
            !body.contains("listing-outside-sentinel"),
            "{path} 泄漏了根外文件: {body}"
        );
        drop(c);
    }

    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_file(&outside);
}

// ---------------------------------------------------------------------------
// 端到端：已验证查询缓存（热命中）与失效
//
// 这一组是"热点路径改造"的对外契约：查询缓存改变了服务端**怎么**拿到字节，但不得改变
// 客户端看到的任何东西。断言全部走裸 socket，逐字段比对两次请求的头部与报体。
// ---------------------------------------------------------------------------

fn cl_of(r: &Resp) -> Option<u64> {
    r.header("content-length")
        .and_then(|v| v.trim().parse().ok())
}

/// 除 `Date` 外逐字段比较两组头部（顺序无关）。
fn fields_equal_except_date(a: &[(String, String)], b: &[(String, String)]) -> bool {
    let norm = |hs: &[(String, String)]| {
        let mut v: Vec<(String, String)> = hs
            .iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("date"))
            .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
            .collect();
        v.sort();
        v
    };
    norm(a) == norm(b)
}

/// 热命中必须与首次请求**逐字段一致**（头部来自条目里预生成的那份，不是重算的），
/// 且 `HEAD` 于热路径同样与 `GET` 一致（§5 固定不变量）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn warm_hit_is_field_identical_to_first_request() {
    let root = fixture_root("warm_identical");
    std::fs::write(root.join("warm.txt"), b"first version").expect("写夹具文件");

    let (addr, sd, join) = spawn(engine_app(root.clone())).await;
    let mut c = Conn::open(addr).await;

    let g1 = c.get("/warm.txt", None).await;
    assert_eq!(g1.status, 200);
    assert_eq!(g1.body, b"first version");
    let etag1 = g1.header("etag").expect("静态资源应带 ETag").to_string();

    let g2 = c.get("/warm.txt", None).await;
    assert_eq!(g2.status, 200);
    assert_eq!(g2.body, g1.body, "热命中不得改变出库字节");
    assert!(
        fields_equal_except_date(&g1.headers, &g2.headers),
        "热命中头部必须逐字段一致：{:?} vs {:?}",
        g1.headers,
        g2.headers
    );
    assert_eq!(
        g2.header("etag"),
        Some(etag1.as_str()),
        "校验器不得随请求漂移"
    );
    assert_eq!(cl_of(&g2), Some(g2.body.len() as u64));

    c.send("HEAD /warm.txt HTTP/1.1\r\nHost: t\r\n\r\n").await;
    let (hs, hh) = c.recv_head().await;
    assert_eq!(hs, 200);
    assert!(
        fields_equal_except_date(&hh, &g2.headers),
        "HEAD 必须与热命中 GET 逐字段一致：HEAD={hh:?} GET={:?}",
        g2.headers
    );

    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
    let _ = std::fs::remove_dir_all(&root);
}

/// 带外改写后，下一个请求必须看到新字节与新校验器。
///
/// 口径与指纹一致：`Fingerprint{size, mtime 秒}` 变了就立刻失效。同尺寸且同一秒内的
/// 改写**不**算变化 —— 原实现在内存条目已热的情况下同样按指纹相等继续供应缓存字节
/// （`entry.fp == fp` 判定），所以这不是本次改造引入的窗口，而是内核校验器的定义。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn out_of_band_rewrite_is_visible_on_next_request() {
    let root = fixture_root("warm_rewrite");
    std::fs::write(root.join("r.txt"), b"AAAA").expect("写初版");

    let (addr, sd, join) = spawn(engine_app(root.clone())).await;
    let mut c = Conn::open(addr).await;

    let g1 = c.get("/r.txt", None).await;
    assert_eq!(g1.body, b"AAAA");
    let etag1 = g1.header("etag").unwrap_or_default().to_string();

    // 尺寸变了 → 指纹变了 → 条目必须立即作废
    std::fs::write(root.join("r.txt"), b"BBBBBBBB").expect("改写（尺寸变化）");
    let g2 = c.get("/r.txt", None).await;
    assert_eq!(g2.body, b"BBBBBBBB", "指纹变了必须重建条目");
    assert_ne!(
        g2.header("etag"),
        Some(etag1.as_str()),
        "内容变了校验器必须跟着变"
    );
    assert_eq!(cl_of(&g2), Some(8));

    // 再改一次尺寸，确保"每次都按当前元数据判定"，而不是只在第一次有效
    std::fs::write(root.join("r.txt"), b"CCCCCCCCC").expect("改写（再次变化）");
    let g3 = c.get("/r.txt", None).await;
    assert_eq!(g3.body, b"CCCCCCCCC");
    assert_eq!(cl_of(&g3), Some(9));

    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
    let _ = std::fs::remove_dir_all(&root);
}

/// 新文件立即生效：未命中判定**不缓存**（否则"部署后新增页面"会被旧 404 挡住）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn newly_created_file_is_not_blocked_by_cached_miss() {
    let root = fixture_root("warm_new_file");
    let (addr, sd, join) = spawn(engine_app(root.clone())).await;
    let mut c = Conn::open(addr).await;

    let miss = c.get("/added.js", None).await;
    assert_eq!(miss.status, 404);
    std::fs::write(root.join("added.js"), b"console.log(1);").expect("后建文件");
    let hit = c.get("/added.js", None).await;
    assert_eq!(hit.status, 200, "缓存的负判定绝不能挡住新建文件");
    assert_eq!(hit.body, b"console.log(1);");

    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
    let _ = std::fs::remove_dir_all(&root);
}

/// 条目弄热之后的 Range 请求：206 的分片必须与文件字节逐字节一致，
/// `Content-Range` / `Content-Length` / `Accept-Ranges` / 416 全部保持原语义。
#[cfg(feature = "range")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn range_after_warm_hit_matches_file_bytes() {
    let root = fixture_root("warm_range");
    let content: Vec<u8> = (0u16..400).flat_map(|i| i.to_le_bytes()).collect(); // 800 字节可预测内容
    std::fs::write(root.join("data.bin"), &content).expect("写夹具文件");

    let (addr, sd, join) = spawn(engine_app(root.clone())).await;
    let mut c = Conn::open(addr).await;

    // 先弄热（全量 GET）
    let full = c.get("/data.bin", None).await;
    assert_eq!(full.status, 200);
    assert_eq!(full.body, content);

    c.send("GET /data.bin HTTP/1.1\r\nHost: t\r\nRange: bytes=10-40\r\n\r\n")
        .await;
    let part = c.recv().await;
    assert_eq!(part.status, 206, "热条目后 Range 仍要 206");
    assert_eq!(
        part.body,
        &content[10..41],
        "分片必须逐字节等于文件对应区间"
    );
    assert_eq!(part.header("content-range"), Some("bytes 10-40/800"));
    assert_eq!(cl_of(&part), Some(31));
    assert_eq!(part.header("accept-ranges"), Some("bytes"));
    assert!(
        part.header("content-encoding").is_none(),
        "未协商压缩的分片不得声明编码"
    );

    // 越界区间 → 416，且**不得**声明资源长度（连接层为空报体补的 `0` 不算）
    c.send("GET /data.bin HTTP/1.1\r\nHost: t\r\nRange: bytes=9000-\r\n\r\n")
        .await;
    let bad = c.recv().await;
    assert_eq!(bad.status, 416);
    assert_eq!(bad.header("content-range"), Some("bytes */800"));
    assert_eq!(
        bad.header("content-length"),
        Some("0"),
        "416 不得把文件长度当 Content-Length：{:?}",
        bad.headers
    );
    assert!(bad.body.is_empty());

    // 全量覆盖型区间降级为 200（与冷路径一致）
    c.send("GET /data.bin HTTP/1.1\r\nHost: t\r\nRange: bytes=0-\r\n\r\n")
        .await;
    let whole = c.recv().await;
    assert_eq!(whole.status, 200);
    assert_eq!(whole.body, content);

    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
    let _ = std::fs::remove_dir_all(&root);
}

/// 多区间必须按 `multipart/byteranges` 逐段返回，段内字节与文件一一对应。
#[cfg(feature = "range")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multipart_ranges_reassemble_exact_bytes() {
    let root = fixture_root("multipart_range");
    let content: Vec<u8> = (0u16..400).flat_map(|i| i.to_le_bytes()).collect(); // 800 字节
    std::fs::write(root.join("data.bin"), &content).expect("写夹具文件");

    let (addr, sd, join) = spawn(engine_app(root.clone())).await;
    let mut c = Conn::open(addr).await;

    let full = c.get("/data.bin", None).await;
    let ctype = full
        .header("content-type")
        .expect("文件必有 Content-Type")
        .to_string();

    c.send("GET /data.bin HTTP/1.1\r\nHost: t\r\nRange: bytes=0-9, 100-109\r\n\r\n")
        .await;
    let resp = c.recv().await;
    assert_eq!(resp.status, 206);
    let ct = resp.header("content-type").expect("multipart 必须声明边界");
    assert!(
        ct.starts_with("multipart/byteranges; boundary="),
        "实际 Content-Type: {ct}"
    );
    let boundary = ct.split("boundary=").nth(1).expect("boundary").to_string();
    assert_ne!(boundary, "0", "边界不能为空");
    assert!(
        resp.header("content-range").is_none(),
        "multipart 响应的顶层不得带 Content-Range"
    );
    assert!(
        resp.header("content-length").is_none(),
        "多段响应走 chunked，不声明总长度"
    );

    let mut expected = Vec::new();
    expected.extend_from_slice(
        format!("--{boundary}\r\nContent-Type: {ctype}\r\nContent-Range: bytes 0-9/800\r\n\r\n")
            .as_bytes(),
    );
    expected.extend_from_slice(&content[0..10]);
    expected.extend_from_slice(
        format!(
            "\r\n--{boundary}\r\nContent-Type: {ctype}\r\nContent-Range: bytes 100-109/800\r\n\r\n"
        )
        .as_bytes(),
    );
    expected.extend_from_slice(&content[100..110]);
    expected.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    assert_eq!(resp.body, expected, "多段字节必须逐字节可重组");

    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
    let _ = std::fs::remove_dir_all(&root);
}

/// 弄热的条目不得让 `If-None-Match` / `If-Modified-Since` 失效，304 也不得带
/// `Content-Length` / `Content-Encoding` / `Content-Type`（§5 固定不变量）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conditional_request_on_warm_entry_returns_bare_304() {
    let root = fixture_root("warm_conditional");
    std::fs::write(root.join("c.js"), b"export const c = 1;").expect("写夹具文件");

    let (addr, sd, join) = spawn(engine_app(root.clone())).await;
    let mut c = Conn::open(addr).await;

    let first = c.get("/c.js", None).await;
    let etag = first.header("etag").unwrap_or_default().to_string();
    let _ = c.get("/c.js", None).await; // 弄热

    c.send(format!("GET /c.js HTTP/1.1\r\nHost: t\r\nIf-None-Match: {etag}\r\n\r\n").as_str())
        .await;
    let (status, headers) = c.recv_head().await;
    assert_eq!(status, 304, "热条目必须正确回执 304");
    for h in ["content-length", "content-encoding", "content-type"] {
        assert!(
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(h))
                .is_none(),
            "304 不得带 {h}：{headers:?}"
        );
    }
    assert!(
        headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("etag") && v == &etag),
        "304 仍要回送同一个校验器：{headers:?}"
    );

    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
    let _ = std::fs::remove_dir_all(&root);
}

/// 预压缩变体在**同一台服务器**上被缓存后，identity 与变体表示互不串门，
/// 且变体的校验器/`Content-Type` 仍按变体文件本身生成（原实现的语义）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn precompressed_variant_after_warm_keeps_its_own_representation() {
    let root = fixture_root("warm_variant");
    std::fs::write(
        root.join("app.js"),
        b"console.log('identity payload that is long enough to matter');",
    )
    .expect("写原文");
    std::fs::write(root.join("app.js.br"), b"[gzip-ish br bytes]").expect("写变体");

    let engine = xorevia::static_files::ServeDir::new()
        .dir("/", root.clone())
        .precompressed(true)
        .spa_mode(SpaMode::NotFound)
        .memory_cache(4 * 1024 * 1024)
        .dir_listing(false);
    let (addr, sd, join) = spawn(App::new().serve_engine(engine, "/")).await;
    let mut c = Conn::open(addr).await;

    // 变体请求：`Content-Encoding: br`，且类型按 `.br` 文件（原实现就是取实际服务文件的扩展名）
    let v = c.get("/app.js", Some("br")).await;
    assert_eq!(v.status, 200);
    assert_eq!(v.header("content-encoding"), Some("br"));
    assert!(
        v.header("etag").unwrap_or_default().starts_with('"'),
        "变体原样发送 → 强校验器"
    );
    let v_etag = v.header("etag").unwrap_or_default().to_string();

    // 再来一次变体：命中条目，头部仍必须自洽
    let v2 = c.get("/app.js", Some("br")).await;
    assert_eq!(
        v2.header("content-encoding"),
        Some("br"),
        "热条目也必须带 Content-Encoding"
    );
    assert_eq!(v2.body, v.body);
    assert_eq!(v2.header("etag"), Some(v_etag.as_str()));

    // identity 请求绝不能拿到变体字节
    let id = c.get("/app.js", None).await;
    assert!(id.header("content-encoding").is_none());
    assert_ne!(id.body, v.body, "变体字节不得挂到 identity 表示上");
    assert!(id.body.starts_with(b"console.log"));
    assert_ne!(
        id.header("etag"),
        Some(v_etag.as_str()),
        "两个文件的校验器不同"
    );

    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn precompressed_variants_honor_accept_encoding_qvalues() {
    let root = fixture_root("variant_qvalues");
    std::fs::write(root.join("app.txt"), b"identity response body").expect("write identity");
    std::fs::write(root.join("app.txt.br"), b"BR-BYTES").expect("write br");
    std::fs::write(root.join("app.txt.gz"), b"GZIP-BYTES").expect("write gzip");

    let engine = xorevia::static_files::ServeDir::new()
        .dir("/", root.clone())
        .precompressed(true)
        .spa_mode(SpaMode::NotFound)
        .dir_listing(false);
    let (addr, sd, join) = spawn(App::new().serve_engine(engine, "/")).await;
    let mut c = Conn::open(addr).await;

    let gzip = c.get("/app.txt", Some("br;q=0.2, gzip;q=0.8")).await;
    assert_eq!(gzip.status, 200);
    assert_eq!(gzip.header("content-encoding"), Some("gzip"));
    assert_eq!(gzip.body, b"GZIP-BYTES");

    let wildcard_br = c.get("/app.txt", Some("gzip;q=0, *;q=1")).await;
    assert_eq!(wildcard_br.header("content-encoding"), Some("br"));
    assert_eq!(wildcard_br.body, b"BR-BYTES");

    let identity = c.get("/app.txt", Some("gzip;q=0, br;q=0")).await;
    assert_eq!(identity.status, 200);
    assert!(identity.header("content-encoding").is_none());
    assert_eq!(identity.body, b"identity response body");

    let none_acceptable = c.get("/app.txt", Some("*;q=0")).await;
    assert_eq!(none_acceptable.status, 406);

    drop(c);
    sd.trigger();
    join.await.expect("join").expect("server exits cleanly");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn directory_listing_honors_autoindex_sort_and_size_mode() {
    let root = fixture_root("autoindex_sort");
    std::fs::create_dir(root.join("zdir")).expect("mkdir");
    std::fs::write(root.join("small.txt"), b"x").expect("small");
    std::fs::write(root.join("large.txt"), vec![b'x'; 2048]).expect("large");
    std::fs::write(root.join("mid.txt"), vec![b'x'; 1536]).expect("mid");

    let engine = xorevia::static_files::ServeDir::new()
        .dir("/", root.clone())
        .dir_listing(true)
        .dir_exact_size(false)
        .spa_mode(SpaMode::NotFound);
    let (addr, sd, join) = spawn(App::new().serve_engine(engine, "/")).await;
    let mut c = Conn::open(addr).await;

    let resp = c.get("/?C=S;O=D", None).await;
    assert_eq!(resp.status, 200);
    let body = String::from_utf8_lossy(&resp.body);
    let dir_at = body.find("zdir/").expect("directory listed");
    let large_at = body.find("large.txt").expect("large listed");
    let mid_at = body.find("mid.txt").expect("mid listed");
    let small_at = body.find("small.txt").expect("small listed");
    assert!(dir_at < large_at, "目录组始终在前: {body}");
    assert!(
        large_at < mid_at && mid_at < small_at,
        "大小降序错误: {body}"
    );
    assert!(
        body.contains("2.0K"),
        "关闭 exact size 后应显示人类单位: {body}"
    );
    assert!(body.contains("1.5K"), "中等文件应显示 1.5K: {body}");

    drop(c);
    sd.trigger();
    join.await.expect("join").expect("server exits cleanly");
    let _ = std::fs::remove_dir_all(&root);
}

/// `try_files` 候选链与 `random_index` 的线缆行为：干净 URL 落静态页、回退项生效、
/// 随机目录每次重新抽签且永不抽到隐藏文件。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn try_files_and_random_index_over_the_wire() {
    let root = fixture_root("try_files_random");
    std::fs::write(root.join("index.html"), b"shell").expect("写壳页");
    std::fs::write(root.join("page.html"), b"page-body").expect("写页面");
    std::fs::write(root.join("a.txt"), b"aaa").expect("写 a");
    std::fs::write(root.join("b.txt"), b"bbb").expect("写 b");
    std::fs::write(root.join(".secret"), b"never").expect("写隐藏文件");

    let engine = xorevia::static_files::ServeDir::new()
        .dir("/", root.clone())
        .precompressed(false)
        .spa_mode(SpaMode::NotFound)
        .try_files(&["$uri", "$uri.html", "/index.html", "=404"])
        .expect("try_files 候选合法");
    let (addr, sd, join) = spawn(App::new().serve_engine(engine, "/")).await;
    let mut c = Conn::open(addr).await;

    // 第一个候选：普通文件
    let direct = c.get("/a.txt", None).await;
    assert_eq!(direct.status, 200);
    assert_eq!(direct.body, b"aaa");

    // 第三个候选：`$uri.html`（干净 URL → 静态页）
    let clean = c.get("/page", None).await;
    assert_eq!(clean.status, 200);
    assert_eq!(clean.body, b"page-body");

    // 字面回退项
    let deep = c.get("/deep/link", None).await;
    assert_eq!(deep.status, 200);
    assert_eq!(deep.body, b"shell");

    // 回退项是字面 `/index.html` 时，连带扩展名的缺失也回壳页 —— 这正是 nginx
    // `try_files $uri /index.html` 的行为（要保留 404 就把最后一项写成 `=404`），
    // 与 `spa_mode` 那条"带扩展名不回退"的启发式**不同**。
    let missing = c.get("/missing.js", None).await;
    assert_eq!(missing.status, 200, "最后一项是 /index.html，落回壳页");
    assert_eq!(missing.body, b"shell");
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");

    // --- random_index：每次请求重新抽，且只抽普通文件 -------------------------
    // 单独一个目录：random_index 先于 index 模块，混在根目录里会把 index.html 一起抽中
    std::fs::create_dir_all(root.join("rand")).expect("建随机目录");
    std::fs::write(root.join("rand/a.txt"), b"aaa").expect("写 rand a");
    std::fs::write(root.join("rand/b.txt"), b"bbb").expect("写 rand b");
    std::fs::write(root.join("rand/.secret"), b"never").expect("写隐藏文件");
    let random = xorevia::static_files::ServeDir::new()
        .dir("/", root.clone())
        .precompressed(false)
        .spa_mode(SpaMode::NotFound)
        .random_index(true);
    let (addr, sd, join) = spawn(App::new().serve_engine(random, "/")).await;
    let mut c = Conn::open(addr).await;
    let mut seen = std::collections::HashSet::new();
    for _ in 0..30 {
        let r = c.get("/rand/", None).await;
        assert_eq!(r.status, 200);
        assert!(
            r.body == b"aaa" || r.body == b"bbb",
            "只能抽到普通文件，实际 {:?}",
            String::from_utf8_lossy(&r.body)
        );
        seen.insert(r.body);
    }
    assert_eq!(seen.len(), 2, "30 次抽签必须覆盖两个文件");

    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
    let _ = std::fs::remove_dir_all(&root);
}

/// `try_files` 末项是字面 URI 且静态侧未命中：由 `App` 做内部跳转重新派发，
/// 因此能落到**动态路由**（nginx `try_files ... /fallback` 的语义）；
/// 目标自身再回退到同一 URI 时由 10 跳上限收口，绝不无限循环。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn try_files_last_uri_reaches_a_dynamic_route() {
    let root = fixture_root("try_files_fallback_route");
    std::fs::write(root.join("index.html"), b"shell").expect("写壳页");
    let engine = xorevia::static_files::ServeDir::new()
        .dir("/", root.clone())
        .precompressed(false)
        .spa_mode(SpaMode::NotFound)
        .try_files(&["$uri", "/app/shell"])
        .expect("try_files 候选合法");

    // 末项指向一条已注册的动态路由：内部 GET 必须命中它，而不是当成静态文件
    let app = App::new()
        .get(
            "/app/shell",
            move || async move { Response::text("from-route") },
        )
        .serve_engine(engine, "/");
    let (addr, sd, join) = spawn(app).await;
    let mut c = Conn::open(addr).await;
    let r = c.get("/missing/page", None).await;
    assert_eq!(r.status, 200, "末项 URI 必须内部跳转到动态路由");
    assert_eq!(r.body, b"from-route");
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");

    // 目标不存在任何处理者：内部跳转自己也会再触发回退，10 跳后收口成 404
    let engine = xorevia::static_files::ServeDir::new()
        .dir("/", root.clone())
        .precompressed(false)
        .spa_mode(SpaMode::NotFound)
        .try_files(&["$uri", "/nowhere"])
        .expect("try_files 候选合法");
    let (addr, sd, join) = spawn(App::new().serve_engine(engine, "/")).await;
    let mut c = Conn::open(addr).await;
    let r = c.get("/missing", None).await;
    assert_eq!(r.status, 404, "自指回退必须被跳数上限收口");
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
    let _ = std::fs::remove_dir_all(&root);
}

/// 13 C-187：`try_files` 内部跳转必须从**中间件链入口**重新过闸。
///
/// 旧实现 `inner.call` 直达路由器——第一个请求只烧掉一次配额，第二个请求
/// 仍能命中回退路由，限流/认证类闸门对 try_files 的回退目标形同虚设。
/// 修复后每一跳都重跑整条链：容量 2、零补充的限流下，第一个请求的外层
/// 过闸 + 内部跳转过闸恰好烧完配额，第二个请求的**外层**过闸必须 429。
#[cfg(feature = "rate-limit")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn try_files_internal_hop_reruns_the_middleware_gates() {
    use xorevia::middleware::rate_limit::RateLimit;

    let root = fixture_root("try_files_gate");
    std::fs::write(root.join("index.html"), b"shell").expect("写壳页");
    let engine = xorevia::static_files::ServeDir::new()
        .dir("/", root.clone())
        .precompressed(false)
        .spa_mode(SpaMode::NotFound)
        .try_files(&["$uri", "/app/data"])
        .expect("try_files 候选合法");

    let rl = RateLimit::per_key::<xorevia::NoState>(2, 0, |_| "gate".to_string());
    let app = App::new()
        .use_middleware(rl)
        .get("/app/data", || async move { Response::text("from-route") })
        .serve_engine(engine, "/");
    let (addr, sd, join) = spawn(app).await;
    let mut c = Conn::open(addr).await;
    let r1 = c.get("/missing/page", None).await;
    assert_eq!(
        r1.status, 200,
        "第一个请求：外层过闸 + 内部跳转过闸，恰好耗尽容量 2 的配额"
    );
    assert_eq!(r1.body, b"from-route");
    let r2 = c.get("/missing/other", None).await;
    assert_eq!(
        r2.status, 429,
        "第二个请求必须被限流——只有内部跳转重新过闸，配额才会被第一个请求打满"
    );
    drop(c);
    sd.trigger();
    join.await.expect("join").expect("服务器退出无 IO 错误");
    let _ = std::fs::remove_dir_all(&root);
}
