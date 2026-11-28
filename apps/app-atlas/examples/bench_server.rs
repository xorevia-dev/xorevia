//! 吞吐基准专用服务端（example）。
//!
//! 为什么单独做一个：`xorevia-server`（demo 全栈）默认挂了 `RateLimit::per_ip(120, 40)`，
//! 压测打到第二个请求批次就全是 429 —— 那测的是限流阈值，不是框架上限。
//! 本 example 用同一套框架装配一个**不带限流**的服务，路由覆盖三条典型路径：
//! 小 JSON、32 KiB 文本、静态文件（`web/`），`--governed` 再叠上压缩 + 访问日志，
//! 用来量化"治理中间件链"的代价。
//!
//! 用法：
//!
//! ```powershell
//! cargo run --release -p xorevia-app-atlas --example bench_server -- --addr 127.0.0.1:8081
//! # 另开终端
//! cargo run --release -p xorevia-app-atlas --example loadgen -- --url http://127.0.0.1:8081/json -c 64 -d 10
//! ```

use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::Duration;

use xorevia::prelude::*;

/// 32 KiB 文本模板：只生成一次，每请求克隆一份（克隆计入被测路径）。
fn big_text() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(|| "xorevia bench ".repeat(3276))
}

async fn json_ep() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "ok": true,
        "data": { "id": 7, "name": "bench", "tags": ["a", "b", "c"] },
    }))
}

async fn text_ep() -> Response {
    Response::text(big_text().to_owned())
}

async fn echo_ep(Payload(b): Payload) -> Response {
    Response::bytes(b)
}

async fn not_found_ep() -> Response {
    AppError::NotFoundMsg("路由未命中基准路径".into()).into_response()
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let mut addr = "127.0.0.1:8081".to_string();
    let mut threads = 0usize;
    let mut governed = false;
    // 两个「调优后」对照臂的开关，默认都不开：基准的 A 组必须跑默认装配，
    // 否则拿调优过的 Xorevia 去比默认的 nginx 就是假优势（见 target/bench-results/report.md）。
    // 只有 static-engine 打开时这两个值才被消费，故用 cfg 标注，避免裁剪构建出现 unused 告警。
    #[cfg(feature = "static-engine")]
    let mut trust_hashed = false;
    #[cfg(feature = "static-engine")]
    let mut revalidate_ms = 0u64;
    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--addr" => {
                i += 1;
                addr = argv
                    .get(i)
                    .cloned()
                    .unwrap_or_else(|| panic!("--addr 需要值"));
            }
            "--threads" => {
                i += 1;
                threads = argv
                    .get(i)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| panic!("--threads 需要数字"));
            }
            "--governed" => governed = true,
            #[cfg(feature = "static-engine")]
            "--trust-hashed" => trust_hashed = true,
            #[cfg(feature = "static-engine")]
            "--revalidate-ms" => {
                i += 1;
                revalidate_ms = argv
                    .get(i)
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| panic!("--revalidate-ms 需要数字"));
            }
            "-h" | "--help" => {
                eprintln!(
                    "用法: bench_server [--addr 127.0.0.1:8081] [--threads N] [--governed] \
                     [--trust-hashed] [--revalidate-ms N]"
                );
                eprintln!(
                    "  --trust-hashed    对内容哈希名资源跳过每请求指纹复核（默认关，调优对照臂用）"
                );
                eprintln!("  --revalidate-ms N 指纹复核窗口（0 = 每请求复核，默认）");
                return;
            }
            other => panic!("未知参数: {other}"),
        }
        i += 1;
    }

    let mut builder = Runtime::new();
    if threads > 0 {
        builder = builder.worker_threads(threads);
    }

    builder.run(async move {
        set_level(Level::Warn);
        let a: SocketAddr = addr.parse().expect("--addr 解析");

        let app = App::new()
            .configure(|c| {
                c.max_body_bytes = 8 * 1024 * 1024;
                c.max_connections = 50_000;
                c.read_timeout = Duration::from_secs(30);
                c.write_timeout = Duration::from_secs(30);
                c.keepalive_idle = Duration::from_secs(65);
                c.server_header = Some(format!("bench-server/{}", xorevia::VERSION));
            })
            .get("/json", json_ep)
            .get("/text", text_ep)
            .post("/echo", echo_ep)
            .get("/404", not_found_ep);

        // 治理链对比：与 demo 同样的顺序（日志在压缩之前），但不含限流。
        // 用 `let app = if ... { } else { app }` 的遮蔽写法：feature 关掉时整段消失，
        // 不留 `mut`（否则裁剪构建会出现 unused_mut 告警）。
        #[cfg(feature = "trace")]
        let app = if governed {
            app.use_middleware(xorevia::middleware::trace::TraceLog::builder()
                .slow_after(Duration::from_millis(500))
                .into_layer())
        } else {
            app
        };
        #[cfg(feature = "compress")]
        let app = if governed {
            app.use_middleware(
                xorevia::middleware::compression::Compression::builder()
                    .min_size(1024)
                    .quality(5)
                    .into_layer(),
            )
        } else {
            app
        };

        #[cfg(feature = "static-engine")]
        let app = app.serve_engine(
            xorevia::static_files::ServeDir::new()
                .dir("/", xorevia_app_shared::web_dir())
                .exclude_prefix("/api")
                .spa_mode(SpaMode::Index)
                .memory_cache(32 * 1024 * 1024)
                .max_memory_file(512 * 1024)
                .precompressed(true)
                .dir_listing(false)
                .trust_hashed_filenames(trust_hashed)
                .revalidate_after(Duration::from_millis(revalidate_ms)),
            "/",
        );

        // 打印装配口径：基准报告要能凭 stdout 确认"这一轮到底开没开调优开关"，
        // 否则事后无法判断某个数字属于 A 组（默认）还是 B 组（调优后）。
        #[cfg(feature = "static-engine")]
        println!(
            "bench_server 监听 {addr}（threads={}, governed={governed}, trust_hashed={trust_hashed}, \
             revalidate_ms={revalidate_ms}, features={:?}）",
            if threads > 0 {
                threads.to_string()
            } else {
                "default".into()
            },
            xorevia::enabled_features()
        );
        #[cfg(not(feature = "static-engine"))]
        println!(
            "bench_server 监听 {addr}（threads={}, governed={governed}, features={:?}）",
            if threads > 0 {
                threads.to_string()
            } else {
                "default".into()
            },
            xorevia::enabled_features()
        );
        if let Err(e) = app.listen(a).run().await {
            eprintln!("服务器退出: {e}");
            std::process::exit(1);
        }
    });
}
