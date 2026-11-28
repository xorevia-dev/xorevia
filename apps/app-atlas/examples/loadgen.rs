//! 吞吐压测客户端（example，零新增依赖，全部走裸 `TcpStream`）。
//!
//! 为什么自写：`oha`/`wrk` 是外部二进制，装它要联网且不受本仓库版本控制；
//! 而本项目端到端测试本来就一律自写裸 socket 客户端（见 agent/10 测试规范），
//! 压测工具复用同一套约定，测出来的就是"框架真实被打到多少"。
//!
//! 用法：
//!
//! ```powershell
//! cargo run --release -p xorevia-app-atlas --example loadgen -- `
//!     --url http://127.0.0.1:8081/json -c 64 -d 10
//! ```
//!
//! 输出：RPS、平均/分位延迟、状态码分布、下行字节速率。`--rps` 限速用于观察稳态延迟，
//! `--warmup` 排除连接建立与页缓存未命中的影响。
//!
//! 服务端达到 `max_keepalive_requests`（默认 1000）会在最后一条响应上带 `Connection: close`：
//! 本工具据此**安静地换一条连接**，不记错误、不打日志。若把它当故障，每 1000 条请求就会
//! 往结果里掺一次"连接错误 + 20ms 退避"，发布出去的吞吐数字就永远偏低且不可复现。

use std::collections::HashMap;
use std::io::Error;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// 一次运行的参数。
struct Opt {
    host: String,
    port: u16,
    path: String,
    method: String,
    body: Option<Vec<u8>>,
    extra_headers: Vec<String>,
    conns: usize,
    duration: Duration,
    warmup: Duration,
    /// 每连接请求间隔（由 `--rps` 折算），`None` 表示不限速
    pace: Option<Duration>,
    no_keepalive: bool,
}

fn print_usage() {
    eprintln!(
        "用法: loadgen --url http://HOST:PORT/PATH [-c 64] [-d 10] [--warmup 2] [--rps N] \
         [--method GET] [--body TEXT] [--header \"K: V\"] [--no-keepalive]"
    );
}

/// 取下一个位置参数值。
fn next_value(argv: &[String], i: &mut usize, flag: &str) -> Result<String, String> {
    let v = argv
        .get(*i)
        .cloned()
        .ok_or_else(|| format!("{flag} 需要值"))?;
    *i += 1;
    Ok(v)
}

/// 极简参数解析（不引入 clap：工具类程序保持零依赖）。
fn parse_args(argv: &[String]) -> Result<Opt, String> {
    let mut url = None;
    let mut conns = 64usize;
    let mut secs = 10.0f64;
    let mut warmup = 2.0f64;
    let mut rps: Option<u64> = None;
    let mut method = "GET".to_string();
    let mut body: Option<Vec<u8>> = None;
    let mut headers = Vec::new();
    let mut no_keepalive = false;

    let mut i = 0usize;
    while i < argv.len() {
        let flag = argv[i].clone();
        i += 1;
        match flag.as_str() {
            "--url" => url = Some(next_value(argv, &mut i, "--url")?),
            "-c" | "--conns" => {
                conns = next_value(argv, &mut i, "-c")?
                    .parse()
                    .map_err(|e| format!("-c: {e}"))?
            }
            "-d" | "--duration" => {
                secs = next_value(argv, &mut i, "-d")?
                    .parse()
                    .map_err(|e| format!("-d: {e}"))?
            }
            "--warmup" => {
                warmup = next_value(argv, &mut i, "--warmup")?
                    .parse()
                    .map_err(|e| format!("--warmup: {e}"))?
            }
            "--rps" => {
                rps = Some(
                    next_value(argv, &mut i, "--rps")?
                        .parse()
                        .map_err(|e| format!("--rps: {e}"))?,
                )
            }
            "--method" => method = next_value(argv, &mut i, "--method")?,
            "--body" => body = Some(next_value(argv, &mut i, "--body")?.into_bytes()),
            "--header" => headers.push(next_value(argv, &mut i, "--header")?),
            "--no-keepalive" => no_keepalive = true,
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            other => return Err(format!("未知参数: {other}")),
        }
    }

    let url = url.ok_or("必须给 --url")?;
    let (host, port, path) = split_url(&url)?;
    // 限速折算成"每连接请求间隔"：避免全局令牌桶在空闲期堆积许可
    let pace = rps.map(|r| {
        let per_conn = (r.max(1) as f64) / (conns.max(1) as f64);
        Duration::from_secs_f64(1.0 / per_conn.max(0.001))
    });
    Ok(Opt {
        host,
        port,
        path,
        method,
        body,
        extra_headers: headers,
        conns: conns.max(1),
        duration: Duration::from_secs_f64(secs.max(0.1)),
        warmup: Duration::from_secs_f64(warmup.max(0.0)),
        pace,
        no_keepalive,
    })
}

fn split_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url.strip_prefix("http://").unwrap_or(url);
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse().map_err(|e| format!("端口非法: {e}"))?,
        ),
        None => (authority.to_string(), 80u16),
    };
    Ok((
        host,
        port,
        if path.is_empty() {
            "/".into()
        } else {
            path.to_string()
        },
    ))
}

/// 预构造请求原文（含 Content-Length 与连接复用声明）。
fn build_request(o: &Opt) -> Vec<u8> {
    let mut head = format!("{} {} HTTP/1.1\r\n", o.method, o.path);
    head.push_str(&format!("Host: {}:{}\r\n", o.host, o.port));
    head.push_str("User-Agent: xorevia-loadgen\r\nAccept: */*\r\n");
    for h in &o.extra_headers {
        head.push_str(h);
        head.push_str("\r\n");
    }
    match &o.body {
        Some(b) => head.push_str(&format!("Content-Length: {}\r\n", b.len())),
        None => {
            if o.method == "POST" || o.method == "PUT" {
                head.push_str("Content-Length: 0\r\n");
            }
        }
    }
    head.push_str(if o.no_keepalive {
        "Connection: close\r\n"
    } else {
        "Connection: keep-alive\r\n"
    });
    head.push_str("\r\n");

    let mut out = head.into_bytes();
    if let Some(b) = &o.body {
        out.extend_from_slice(b);
    }
    out
}

#[derive(Default)]
struct Stats {
    /// 单次请求耗时（微秒）
    lat: Vec<u64>,
    status: HashMap<u16, u64>,
    bytes: u64,
    errors: u64,
    /// 服务端主动收尾后换连接的次数：`Connection: close` 是正常协议行为，
    /// 把它混进 `errors` 会让发布的吞吐数字看起来带故障
    reconnects: u64,
}

/// 一次往返读到的响应摘要。
struct Reply {
    status: u16,
    /// 报体字节数
    body: usize,
    /// 响应声明了 `Connection: close`：服务端随时会收尾（默认每 `max_keepalive_requests = 1000`
    /// 条一次），本条连接不可再用
    server_closed: bool,
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let o = match parse_args(&argv) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("参数错误: {e}");
            print_usage();
            std::process::exit(2);
        }
    };
    let req = Arc::new(build_request(&o));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(o.conns.clamp(2, 32))
        .enable_all()
        .build()
        .expect("构建 tokio 运行时");
    rt.block_on(run(o, req));
}

async fn run(o: Opt, req: Arc<Vec<u8>>) {
    let start = Instant::now();
    let measure_from = start + o.warmup;
    let until = measure_from + o.duration;

    let mut tasks = Vec::with_capacity(o.conns);
    for _ in 0..o.conns {
        let req = req.clone();
        tasks.push(tokio::spawn(worker(
            o.host.clone(),
            o.port,
            o.no_keepalive,
            o.pace,
            req,
            measure_from,
            until,
        )));
    }

    let mut agg = Stats::default();
    for t in tasks {
        match t.await {
            Ok(s) => {
                agg.lat.extend(s.lat);
                for (k, v) in s.status {
                    *agg.status.entry(k).or_insert(0) += v;
                }
                agg.bytes += s.bytes;
                agg.errors += s.errors;
                agg.reconnects += s.reconnects;
            }
            Err(e) => {
                eprintln!("工作任务崩溃: {e}");
                agg.errors += 1;
            }
        }
    }
    report(&o, &agg);
}

/// 单连接循环：复用同一条连接持续发请求，到点结束。
async fn worker(
    host: String,
    port: u16,
    no_keepalive: bool,
    pace: Option<Duration>,
    req: Arc<Vec<u8>>,
    measure_from: Instant,
    until: Instant,
) -> Stats {
    let mut out = Stats::default();
    let mut buf: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut ticker = pace.map(|p| {
        let mut t = tokio::time::interval(p);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        t
    });

    while Instant::now() < until {
        // 连接建立耗时不计入延迟；失败退避重试
        let mut stream = match TcpStream::connect((host.as_str(), port)).await {
            Ok(s) => s,
            Err(_) => {
                out.errors += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);

        loop {
            if let Some(t) = &mut ticker {
                t.tick().await;
            }
            let t0 = Instant::now();
            match round_trip(&mut stream, &req, &mut buf).await {
                Ok(r) => {
                    if t0 >= measure_from {
                        out.lat.push(t0.elapsed().as_micros() as u64);
                        *out.status.entry(r.status).or_insert(0) += 1;
                        out.bytes += r.body as u64;
                    }
                    // 服务端宣告 `Connection: close`：这条连接已用完配额
                    // （默认每 1000 条请求一次，见 `ServerConfig::max_keepalive_requests`），
                    // 按协议干净收尾不是故障 → 只计数、不打日志、直接回外层换连接
                    if r.server_closed {
                        if !no_keepalive {
                            out.reconnects += 1;
                        }
                        break;
                    }
                }
                Err(e) => {
                    out.errors += 1;
                    eprintln!("连接错误: {e}");
                    break;
                }
            }
            if no_keepalive || Instant::now() >= until {
                break;
            }
        }
    }
    out
}

/// 发一个请求、读一个完整响应。
///
/// `buf` 是这条连接的接收缓冲，允许残留上一轮未消费的字节。
/// 返回的 [`Reply::server_closed`] 是"本条连接不能再复用"的唯一**正常**信号：
/// 达到 `max_keepalive_requests` 时服务端会在最后一条响应上带 `Connection: close`，
/// 调用方必须据此换连接，否则下一次写会撞上 EOF 并被记成一次错误。
async fn round_trip(stream: &mut TcpStream, req: &[u8], buf: &mut Vec<u8>) -> Result<Reply, Error> {
    stream.write_all(req).await?;
    stream.flush().await?;

    // 1) 攒到头部结束
    let head_end = loop {
        if let Some(pos) = find(buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 1 << 20 {
            return Err(Error::other("头部超大"));
        }
        if fill(stream, buf).await? == 0 {
            return Err(Error::other("对端在头部结束前关闭"));
        }
    };

    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.trim().parse::<u16>().ok())
        .unwrap_or(0);
    let lower = head.to_ascii_lowercase();
    let chunked = lower.contains("transfer-encoding: chunked");
    let clen = header_value(&head, "content-length").and_then(|v| v.parse::<usize>().ok());
    let close = lower.contains("connection: close");
    let bodiless = status < 200 || status == 204 || status == 304;

    // 2) 按报体框架读满一个响应
    let mut pos = head_end;
    let mut body = 0usize;
    if bodiless {
        // 1xx/204/304 无报体
    } else if chunked {
        loop {
            let line_end = loop {
                if let Some(p) = find(&buf[pos..], b"\r\n") {
                    break pos + p;
                }
                if fill(stream, buf).await? == 0 {
                    return Err(Error::other("chunk 长度行不完整"));
                }
            };
            let line = String::from_utf8_lossy(&buf[pos..line_end]).into_owned();
            let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| Error::other("chunk 长度行非法"))?;
            pos = line_end + 2;
            if size == 0 {
                // 最后一个 chunk 之后还有一个 CRLF（本工具不解析 trailer）
                while buf.len() < pos + 2 && fill(stream, buf).await? != 0 {}
                pos = pos.min(buf.len());
                break;
            }
            while buf.len() < pos + size + 2 {
                if fill(stream, buf).await? == 0 {
                    return Err(Error::other("chunk 数据不完整"));
                }
            }
            body += size;
            pos += size + 2;
        }
    } else if let Some(n) = clen {
        while buf.len() < pos + n {
            if fill(stream, buf).await? == 0 {
                return Err(Error::other("报体不完整"));
            }
        }
        body = n;
        pos += n;
    } else if close {
        // 以连接关闭界定报体：读到 EOF
        while fill(stream, buf).await? != 0 {}
        body = buf.len().saturating_sub(head_end);
        pos = buf.len();
    } else {
        return Err(Error::other("响应既无 Content-Length 也不是 chunked"));
    }

    buf.drain(..pos.min(buf.len()));
    Ok(Reply {
        status,
        body,
        server_closed: close,
    })
}

/// 追加读一次，返回本次读到的字节数（0 = 对端关闭）。
async fn fill(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<usize, Error> {
    let start = buf.len();
    buf.resize(start + 32768, 0);
    let n = stream.read(&mut buf[start..]).await?;
    buf.truncate(start + n);
    Ok(n)
}

fn header_value(head: &str, name: &str) -> Option<String> {
    for line in head.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn pct(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn report(o: &Opt, s: &Stats) {
    let mut lat = s.lat.clone();
    lat.sort_unstable();
    let secs = o.duration.as_secs_f64();
    let ok: u64 = s
        .status
        .iter()
        .filter(|(k, _)| **k >= 200 && **k < 300)
        .map(|(_, v)| *v)
        .sum();
    println!("目标            http://{}:{}{}", o.host, o.port, o.path);
    println!(
        "并发/时长         {} 连接 · {:.0}s（预热 {:.0}s）· {}",
        o.conns,
        secs,
        o.warmup.as_secs_f64(),
        if o.no_keepalive {
            "每请求新建连接"
        } else {
            "keep-alive 复用"
        }
    );
    println!(
        "完成请求          {}（2xx {}，错误 {}）",
        s.lat.len(),
        ok,
        s.errors
    );
    if s.reconnects > 0 {
        println!(
            "换连接            {} 次（服务端按 max_keepalive_requests 主动收尾，属正常协议行为）",
            s.reconnects
        );
    }
    println!(
        "吞吐              {:.0} req/s · {:.2} MiB/s 下行",
        s.lat.len() as f64 / secs,
        s.bytes as f64 / secs / 1048576.0
    );
    if !lat.is_empty() {
        let avg = lat.iter().sum::<u64>() as f64 / lat.len() as f64;
        println!(
            "延迟 (µs)         avg {avg:.0} · p50 {} · p90 {} · p99 {} · max {}",
            pct(&lat, 0.50),
            pct(&lat, 0.90),
            pct(&lat, 0.99),
            lat[lat.len() - 1]
        );
    }
    let mut codes: Vec<(u16, u64)> = s.status.iter().map(|(k, v)| (*k, *v)).collect();
    codes.sort_unstable();
    println!(
        "状态码            {}",
        codes
            .iter()
            .map(|(k, v)| format!("{k}:{v}"))
            .collect::<Vec<_>>()
            .join(" ")
    );
    if s.errors > 0 {
        eprintln!("注意：{} 次连接/读写出错，吞吐数字偏低", s.errors);
    }
}
