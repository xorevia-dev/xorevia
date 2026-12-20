//! HTTP 内核基准（`harness = false`，自管计时）。
//!
//! 运行：`cargo bench -p xorevia --bench http_kernel`
//! 目标：量化"每个请求都要走的热路径"的单位成本，作为优化回归的锚点。
//! 不引入 criterion，保持依赖面最小（框架只有 tokio/bytes/memchr/serde）。

use std::hint::black_box;
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde::Deserialize;
use xorevia::http::encoder::{self, EncodeCtx};
use xorevia::http::headers::{HeaderMap, HeaderName, KnownHeader};
use xorevia::http::parser::{self, ParserLimits};
use xorevia::http::{Method, Response, Uri, Version};
use xorevia::util::query_de;
use xorevia::util::str as ustr;
use xorevia::util::{buf, clock};

/// 贴近真实的浏览器 GET 头部（含 percent 转义的中文查询串）。
const GET_HEAD: &[u8] =
    b"GET /api/users?page=2&limit=50&keyword=%E4%B8%AD%E6%96%87%E9%94%89%E5%90%8D HTTP/1.1\r\n\
Host: example.com\r\n\
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\n\
Accept: application/json, text/plain, */*\r\n\
Accept-Encoding: gzip, deflate, br\r\n\
Accept-Language: zh-CN,zh;q=0.9,en;q=0.8\r\n\
Connection: keep-alive\r\n\
Cookie: session=eyJ1aWQiOjJ9; theme=dark\r\n\
Referer: https://example.com/list?page=1\r\n\
X-Request-Id: 3f2a9c71-0000-4b12-9e33-1a2b3c4d5e6f\r\n\
Content-Length: 0\r\n\r\n";

/// 待反序列化的查询结构体。
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct Query {
    page: u32,
    limit: u32,
    keyword: String,
}

#[allow(clippy::needless_late_init)] // 指标按“解析 / 序列化”分组，先集中声明再逐段测量。
fn main() {
    println!("xorevia HTTP 内核基准");
    println!(
        "{:<40}{:>12}{:>13}{:>14}",
        "用例", "ns/op", "Mops/s", "MB/s"
    );
    println!("{}", "-".repeat(79));

    let limits = ParserLimits::default();
    let head_len = GET_HEAD.len();

    // 末尾"对拍汇总"要用的读数。全部取自**同一次运行**，因为跨轮波动实测 ±25%，
    // 只有同轮数字之比才能作为优化收益的证据。
    let legacy_token_ns: f64;
    let pooled_token_ns: f64;
    let ext_hash_ns: f64;
    let ext_vec_ns: f64;
    let alloc24_ns: f64;
    let alloc256_ns: f64;
    let format_date_ns: f64;
    let cached_date_ns: f64;
    let to_string_ns: f64;
    let u64_bytes_ns: f64;
    let cold_head_ns: f64;
    let warm_head_ns: f64;
    let prepare_ns: f64;

    // ---- 解析路径 ----
    run(
        "scan_head（定位 CRLFCRLF）",
        2_000_000,
        head_len,
        || match parser::scan_head(black_box(GET_HEAD), &limits) {
            parser::Scan::Found { head_len } => {
                black_box(head_len);
            }
            other => panic!("头部扫描异常: {other:?}"),
        },
    );

    run(
        "build_request（零拷贝全量解析）",
        1_000_000,
        head_len,
        || {
            let bytes = Bytes::from_static(GET_HEAD);
            let req = parser::build_request(bytes, &limits).expect("解析请求失败");
            black_box(req.method().clone());
            black_box(req.uri().path().len());
            black_box(req.headers().len());
        },
    );

    run(
        "build_request + plan_body（含报体规划）",
        1_000_000,
        head_len,
        || {
            let bytes = Bytes::from_static(GET_HEAD);
            let req = parser::build_request(bytes, &limits).expect("解析请求失败");
            let plan = parser::plan_body(req.headers()).expect("报体规划失败");
            black_box(std::mem::discriminant(&plan));
        },
    );

    // ---- Connection token 判定 / 每请求常量头部值 ----
    // 这两组用例（含裸 malloc 探针）**必须排在所有历史用例之后**，见文件末尾。
    // 原因：它们本身要反复 malloc/free（旧实现那条尤其每轮造两个 `String`），会改变
    // 进程堆的空闲链表与首次触碰的页，把后面同样重度分配的历史用例拖慢 2–3 倍。
    // 实测：同一份产品代码、仅用例顺序不同，`HeaderMap：10 个已知头写入`
    // 就从 2.4 µs 变成 8.2 µs —— 那是测量假象，不是回归，所以把它们挪到最后。

    // ---- URI / 字符串 ----
    let uri = Uri::parse(Bytes::from_static(
        b"/assets/%E4%B8%AD%E6%96%87/app.a1b2c3.js?page=2&limit=50&keyword=%E4%B8%AD%E6%96%87",
    ))
    .expect("URI 解析失败");

    run(
        "Uri::decoded_path（percent 解码）",
        3_000_000,
        40,
        || {
            black_box(uri.decoded_path().into_owned());
        },
    );

    run("Uri::query_pairs（键值迭代）", 1_000_000, 24, || {
        let mut n = 0usize;
        for (k, v) in uri.query_pairs() {
            n += k.len() + v.len();
        }
        black_box(n);
    });

    run(
        "Query 提取器全路径（解析 + 聚合 + 反序列化）",
        500_000,
        24,
        || {
            let owned: Vec<(String, String)> = uri
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            let refs: Vec<(&str, &str)> = owned
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let pairs = query_de::group_pairs(refs);
            let q: Query = query_de::from_pairs(&pairs).expect("query 反序列化失败");
            black_box(q.page + q.limit);
            black_box(q.keyword.len());
        },
    );

    // 复用缓冲区：只测整数格式化本身（不含堆分配）
    {
        let mut buf = Vec::with_capacity(32);
        run("push_u64（无分配十进制）", 10_000_000, 8, || {
            buf.clear();
            ustr::push_u64(&mut buf, black_box(1_234_567_890));
            black_box(buf.len());
        });
        run(
            "push_hex_lower（chunked 长度行）",
            10_000_000,
            4,
            || {
                buf.clear();
                ustr::push_hex_lower(&mut buf, black_box(0xfff_ffff));
                black_box(buf.len());
            },
        );
    }

    // ---- 头部表 ----
    run(
        "HeaderMap：10 个已知头写入 + 读取",
        1_000_000,
        head_len,
        || {
            let mut h = HeaderMap::new();
            for i in 0..10u8 {
                // 用静态串，避免把 String 分配的开销算进头部表本身
                let v: &[u8] = match i {
                    0 => b"nosniff",
                    1 => b"DENY",
                    _ => b"sameorigin",
                };
                h.insert(KnownHeader::XContentTypeOptions, v);
                h.insert(KnownHeader::AcceptEncoding, "gzip, deflate, br");
            }
            black_box(h.get(KnownHeader::AcceptEncoding).is_some());
            black_box(h.len());
        },
    );

    // 读侧渐进复杂度锚点：真实请求每轮要读十几次已知头部（连接层、中间件、编码器）。
    // 已知头部走 `HeaderMap::first` 槽位 → 每次读应与表长无关；
    // 若哪天退回线性扫描，这条用例会长得比表长成正比，一眼可见。
    {
        const READS: [KnownHeader; 12] = [
            KnownHeader::ContentLength,
            KnownHeader::TransferEncoding,
            KnownHeader::Connection,
            KnownHeader::Host,
            KnownHeader::UserAgent,
            KnownHeader::Accept,
            KnownHeader::AcceptEncoding,
            KnownHeader::AcceptLanguage,
            KnownHeader::Cookie,
            KnownHeader::Referer,
            KnownHeader::Origin,
            KnownHeader::CacheControl,
        ];
        let mut m = HeaderMap::with_capacity(READS.len());
        for (i, k) in READS.iter().enumerate() {
            m.append(*k, format!("v{i}").into_bytes());
        }
        run(
            "HeaderMap：12 次已知头读取（表长 12）",
            5_000_000,
            12 * 4,
            || {
                for k in READS {
                    black_box(m.get(k).is_some());
                }
            },
        );

        // 对照组：同一张表、同样 12 次读，但按自定义名（字符串）查 → 只能线性扫描。
        // 两条数字之比就是"槽位索引"带来的实际收益，也抵消机器噪声（同一次运行内比较）。
        let custom_names: Vec<String> = (0..12).map(|i| format!("x-h{i}")).collect();
        let mut cm = HeaderMap::with_capacity(12);
        for (i, n) in custom_names.iter().enumerate() {
            cm.append(
                HeaderName::from_raw(Bytes::from(n.clone())),
                format!("v{i}"),
            );
        }
        run(
            "HeaderMap：12 次自定义名读取（线性对照）",
            2_000_000,
            12 * 4,
            || {
                for n in &custom_names {
                    black_box(cm.get(n.as_str()).is_some());
                }
            },
        );
    }

    // ---- 序列化路径 ----
    let resp = || {
        Response::json_bytes(Bytes::from_static(
            "{\"ok\":true,\"data\":{\"id\":1,\"name\":\"张三\",\"role\":\"member\"}}".as_bytes(),
        ))
    };

    cold_head_ns = run(
        "encoder::build_head（状态行 + 头部）",
        2_000_000,
        120,
        || {
            let head = encoder::build_head(&resp(), Version::Http11);
            black_box(head.len());
        },
    );

    // 真实连接循环里 `build_head` 的缓冲取自线程池、写完由 `encoder::write` 归还；
    // 上面那条每次把缓冲丢弃（等于池被抽干后每请求一次 malloc），这条给出"池是热的"
    // 时的成本，两者之差就是池复用省下的分配。
    warm_head_ns = run(
        "encoder::build_head + 归还缓冲池",
        2_000_000,
        120,
        || {
            let head = encoder::build_head(&resp(), Version::Http11);
            black_box(head.len());
            buf::put_head_buf(head);
        },
    );

    prepare_ns = run(
        "encoder::prepare（框架决策 + 补头）",
        2_000_000,
        120,
        || {
            let mut r = resp();
            let ctx = EncodeCtx::new(&Method::Get, Version::Http11, true);
            let p = encoder::prepare(&mut r, &ctx);
            black_box(p.framing);
            black_box(p.must_close);
        },
    );

    // 头部较多时，`prepare` 会覆盖 Content-Length / Connection / Date；
    // 若 insert 为确认“是否多值”每次扫全表，这里会随头数线性变慢。
    {
        let mut crowded = resp();
        for (i, k) in [
            KnownHeader::AcceptRanges,
            KnownHeader::AccessControlRequestHeaders,
            KnownHeader::AccessControlRequestMethod,
            KnownHeader::Allow,
            KnownHeader::CacheControl,
            KnownHeader::ContentDisposition,
            KnownHeader::ContentEncoding,
            KnownHeader::ContentRange,
            KnownHeader::Etag,
            KnownHeader::KeepAlive,
            KnownHeader::LastModified,
            KnownHeader::Location,
            KnownHeader::Referer,
            KnownHeader::RetryAfter,
            KnownHeader::Trailer,
            KnownHeader::Vary,
            KnownHeader::XContentTypeOptions,
            KnownHeader::XRequestId,
            KnownHeader::XRateLimitLimit,
            KnownHeader::XRateLimitRemaining,
            KnownHeader::XRateLimitReset,
            KnownHeader::XXssProtection,
        ]
        .iter()
        .enumerate()
        {
            crowded.headers_mut().insert(*k, format!("v{i}"));
        }
        crowded
            .headers_mut()
            .insert(KnownHeader::Date, "Wed, 10 Dec 2026 00:00:00 GMT");
        run(
            "HeaderMap：22 头中覆盖既有 Date（位标记快路径）",
            5_000_000,
            4,
            || {
                black_box(
                    crowded
                        .headers_mut()
                        .insert(KnownHeader::Date, "Thu, 11 Dec 2026 00:00:00 GMT"),
                );
            },
        );
        run(
            "encoder::prepare（22 个既有响应头）",
            2_000_000,
            120,
            || {
                let ctx = EncodeCtx::new(&Method::Get, Version::Http11, true);
                let p = encoder::prepare(&mut crowded, &ctx);
                black_box(p.framing);
                black_box(p.must_close);
            },
        );
    }

    // 响应侧整条同步热路径（构造 → prepare → build_head → 归还缓冲）：
    // 一个最小 `/json` 请求里内核真正干的活。写出本身只是 memcpy + syscall，
    // 每请求的**分配**全在这三段里，所以计时也只圈这三段。
    {
        run(
            "整条响应路径（json 200：构造+prepare+build_head+归还）",
            1_000_000,
            120,
            || {
                let mut r = Response::json_bytes(Bytes::from_static(
                    "{\"ok\":true,\"data\":{\"id\":1,\"name\":\"张三\",\"role\":\"member\"}}"
                        .as_bytes(),
                ));
                let ctx = EncodeCtx::new(&Method::Get, Version::Http11, true);
                let p = encoder::prepare(&mut r, &ctx);
                let head = encoder::build_head(&r, Version::Http11);
                black_box(p.framing);
                black_box(head.len());
                buf::put_head_buf(head);
            },
        );
    }

    run(
        "i18n::translate（固定错误消息 + 完整回退链）",
        1_000_000,
        18,
        || {
            black_box(xorevia::i18n::translate(black_box("error.not_found")));
        },
    );

    run(
        "Uri::path_and_query 旧 format! 实现（同轮对照）",
        2_000_000,
        40,
        || {
            fn legacy(u: &xorevia::http::Uri) -> String {
                match u.query() {
                    Some(q) => format!("{}?{}", u.path(), q),
                    None => u.path().to_string(),
                }
            }
            black_box(legacy(black_box(&uri)));
        },
    );
    run(
        "Uri::path_and_query 预分配拼接（重定向串拼装）",
        2_000_000,
        40,
        || {
            black_box(uri.path_and_query());
        },
    );

    // ---- 静态资源索引（feature static-engine）----
    #[cfg(feature = "static-engine")]
    {
        use xorevia::static_files::mime_db;
        run(
            "mime_db::content_type_for（扩展名查表 + 精确拼接）",
            2_000_000,
            24,
            || {
                let o = mime_db::content_type_for(black_box("/assets/app.a1b2c3.js"), &[]);
                black_box(o);
            },
        );
        run(
            "mime_db::content_type_for（旧 format! 同轮对照）",
            2_000_000,
            24,
            || {
                fn legacy(path: &str) -> String {
                    let ext = mime_db::extension_of(path).unwrap_or("");
                    match mime_db::lookup(ext) {
                        Some(e) if e.text => format!("{}; charset=utf-8", e.mime),
                        Some(e) => e.mime.to_string(),
                        None => mime_db::DEFAULT_MIME.to_string(),
                    }
                }
                black_box(legacy(black_box("/assets/app.a1b2c3.js")));
            },
        );
        run(
            "mime_db::looks_hashed（哈希名判定）",
            2_000_000,
            24,
            || {
                black_box(mime_db::looks_hashed(black_box("/assets/style.9f8e7d.css")));
            },
        );
    }

    // ---- Connection token 判定（每请求两次：复用决策 + 升级决策）----
    // 排在最后：见上面 `---- Connection token 判定 / 每请求常量头部值 ----` 的说明。
    // 旧实现是 `String::from_utf8_lossy(v).to_ascii_lowercase()` 再 `split(',')`，
    // 每请求 1–2 次堆分配只为测一个 token。这里把**新旧两种实现放在同一次运行里对拍**，
    // 数字之比即收益，且不受跨轮波动影响。
    {
        let mut ch = HeaderMap::new();
        ch.append(KnownHeader::Connection, "keep-alive");
        ch.append(KnownHeader::AcceptEncoding, "gzip, deflate, br");
        ch.append(KnownHeader::ContentLength, "0");
        // 浏览器请求实际会带 `Connection: keep-alive`，`close` 判定为未命中
        let raw = ch.get(KnownHeader::Connection).unwrap().to_vec();

        fn legacy(raw: &[u8], token: &str) -> bool {
            let s = String::from_utf8_lossy(raw).to_ascii_lowercase();
            s.split(',').any(|p| p.trim() == token)
        }

        legacy_token_ns = run(
            "Connection token 旧实现（lossy + 小写化 + split）",
            3_000_000,
            raw.len(),
            || {
                black_box(legacy(black_box(&raw), "close"));
            },
        );
        pooled_token_ns = run(
            "HeaderMap::connection_has（零分配扫描）",
            3_000_000,
            raw.len(),
            || {
                black_box(ch.connection_has("close"));
            },
        );
        // 命中路径（连接要关闭时）
        let mut close_h = HeaderMap::new();
        close_h.append(KnownHeader::Connection, "close");
        run("connection_has(\"close\") 命中", 3_000_000, 5, || {
            black_box(close_h.connection_has("close"));
        });
        // 报体规划里的 chunked 判定（同样已从 lossy+小写化改为零分配扫描）
        let mut te = HeaderMap::new();
        te.append(KnownHeader::TransferEncoding, "gzip, chunked");
        run("is_chunked（末段 token 扫描）", 3_000_000, 13, || {
            black_box(te.is_chunked());
        });
        // 真实请求上的两次判定（keep_alive + is_upgrade），走的是调用点同一入口
        run(
            "keep_alive + is_upgrade（每请求两次判定）",
            1_000_000,
            head_len,
            || {
                let bytes = Bytes::from_static(GET_HEAD);
                let req = parser::build_request(bytes, &limits).expect("解析请求失败");
                black_box(req.keep_alive());
                black_box(req.is_upgrade());
            },
        );
    }

    // ---- 每请求类型映射（请求上下文的 `Extensions`）----
    // 每请求写 4~8 次、读十几次，条目数极少。这里把**改造前的 HashMap 后端**
    // 作为同轮对照：两条用例各建一个新容器（真实请求就是新容器），
    // 数字之比即收益，不受跨轮 ±25% 波动影响。也排在最后：两条都重度分配。
    {
        use std::any::{Any, TypeId};
        use std::collections::HashMap;

        use xorevia::util::extensions::Extensions;

        struct A(u64);
        struct B(u64);
        struct C(u64);
        struct D(u64);
        struct E(u64);
        struct F(u64);

        /// 改造前的实现（`HashMap<TypeId, Box<dyn Any>>`），仅作同轮对照。
        #[derive(Default)]
        struct HashExtensions {
            map: HashMap<TypeId, Box<dyn Any + Send + Sync>>,
        }

        impl HashExtensions {
            fn insert<T: Send + Sync + 'static>(&mut self, val: T) {
                self.map.insert(TypeId::of::<T>(), Box::new(val));
            }

            fn get<T: 'static>(&self) -> Option<&T> {
                self.map
                    .get(&TypeId::of::<T>())
                    .and_then(|b| b.downcast_ref::<T>())
            }

            fn remove<T: 'static>(&mut self) {
                self.map.remove(&TypeId::of::<T>());
            }
        }

        // 6 次写 + 8 次读 + 1 次删除：连接层（PeerInfo / TlsEstablished /
        // ProxyProtocolPeer）、中间件（请求 ID / 计时 / 登录用户）、路由
        // （命中位置 / 路径参数容器）的典型规模。
        let hash_ns = run("Extensions 旧实现（HashMap 后端，同轮对照）", 200_000, 48, || {
            let mut ext = HashExtensions::default();
            ext.insert(A(1));
            ext.insert(B(2));
            ext.insert(C(3));
            ext.insert(D(4));
            ext.insert(E(5));
            ext.insert(F(6));
            let mut acc = ext.get::<A>().map_or(0, |v| v.0);
            acc += ext.get::<B>().map_or(0, |v| v.0);
            acc += ext.get::<C>().map_or(0, |v| v.0);
            acc += ext.get::<D>().map_or(0, |v| v.0);
            acc += ext.get::<E>().map_or(0, |v| v.0);
            acc += ext.get::<F>().map_or(0, |v| v.0);
            acc += ext.get::<A>().map_or(0, |v| v.0);
            acc += ext.get::<D>().map_or(0, |v| v.0);
            ext.remove::<C>();
            black_box(acc);
        });
        ext_hash_ns = hash_ns;
        ext_vec_ns = run("Extensions（紧凑 Vec 后端，同轮）", 200_000, 48, || {
            let mut ext = Extensions::new();
            ext.insert(A(1));
            ext.insert(B(2));
            ext.insert(C(3));
            ext.insert(D(4));
            ext.insert(E(5));
            ext.insert(F(6));
            let mut acc = ext.get::<A>().map_or(0, |v| v.0);
            acc += ext.get::<B>().map_or(0, |v| v.0);
            acc += ext.get::<C>().map_or(0, |v| v.0);
            acc += ext.get::<D>().map_or(0, |v| v.0);
            acc += ext.get::<E>().map_or(0, |v| v.0);
            acc += ext.get::<F>().map_or(0, |v| v.0);
            acc += ext.get::<A>().map_or(0, |v| v.0);
            acc += ext.get::<D>().map_or(0, |v| v.0);
            ext.remove::<C>();
            black_box(acc);
        });
    }

    // ---- 每请求常量头部值 + 分配代价标尺 ----
    {
        // 裸 malloc 探针放在**全部历史用例之后**，只服务末尾的换算，不污染前面的数字
        alloc24_ns = run(
            "对照：一次 24 字节 Vec 分配 + 释放",
            3_000_000,
            24,
            || {
                let v: Vec<u8> = Vec::with_capacity(black_box(24));
                black_box(v);
            },
        );
        alloc256_ns = run(
            "对照：一次 256 字节 Vec 分配 + 释放",
            1_000_000,
            256,
            || {
                let v: Vec<u8> = Vec::with_capacity(black_box(256));
                black_box(v);
            },
        );

        let secs = clock::now_secs();
        format_date_ns = run(
            "clock::format_http_date（每请求现格式化）",
            1_000_000,
            29,
            || {
                black_box(clock::format_http_date(black_box(secs)));
            },
        );
        cached_date_ns = run(
            "clock::cached_date_now（秒级缓存 Bytes 克隆）",
            3_000_000,
            29,
            || {
                black_box(clock::cached_date_now());
            },
        );

        let n: u64 = 1_234_567;
        to_string_ns = run("对照：u64::to_string", 3_000_000, 7, || {
            black_box(black_box(n).to_string());
        });
        u64_bytes_ns = run("ustr::u64_to_bytes（定容刚好）", 3_000_000, 7, || {
            black_box(ustr::u64_to_bytes(black_box(n)));
        });
    }

    // ---- 对拍汇总（全部取同一次运行的读数）----
    // `alloc24_ns` 是"一次小对象 malloc + free"的实测代价，用来把 ns 差换算成分配数。
    // 但**换算只当量级参考**：`legacy` 这类纯分配用例的绝对值对堆状态很敏感
    // （同一份代码，仅因排在后面就测到 300 ns 而非常规的 66–70 ns），
    // 所以"省了几次分配"以代码清点为准，ns 只用来证明"确实变快了"。
    println!("\n对拍汇总（同轮数字）");
    println!("  一次 24B 分配代价 {alloc24_ns:.1} ns / 一次 256B 分配代价 {alloc256_ns:.1} ns");
    println!(
        "  Connection token：旧 {:.1} ns → 新 {:.1} ns（本轮比值 {:.1}×）；分配次数按代码清点为 1 次/调用 × 每请求 2 次调用 → 0 次",
        legacy_token_ns,
        pooled_token_ns,
        legacy_token_ns / pooled_token_ns.max(1.0)
    );
    println!(
        "  Date：每请求现格式化 {:.1} ns → 秒级缓存克隆 {:.1} ns（每响应省 1 次分配 + 1 次 256B 池缓冲外流）",
        format_date_ns, cached_date_ns
    );
    println!(
        "  数值头部值：to_string {:.1} ns → u64_to_bytes {:.1} ns（{:.2}×；分配次数不变，单次代价降低）",
        to_string_ns,
        u64_bytes_ns,
        to_string_ns / u64_bytes_ns.max(1.0)
    );
    println!(
        "  头部缓冲：丢弃（每请求一次 malloc）{:.1} ns → 归还池 {:.1} ns（差 ≈ {:.1} 次 256B 分配）",
        cold_head_ns,
        warm_head_ns,
        (cold_head_ns - warm_head_ns) / alloc256_ns.max(1.0)
    );
    println!(
        "  prepare：{:.1} ns（其中补头已不再触碰缓冲池、不再格式化日期）",
        prepare_ns
    );
    println!(
        "  Extensions：HashMap 后端 {:.1} ns → 紧凑 Vec 后端 {:.1} ns（{:.2}×，每请求 6 写 + 8 读 + 1 删；条目数不变、API 不变）",
        ext_hash_ns,
        ext_vec_ns,
        ext_hash_ns / ext_vec_ns.max(1.0)
    );

    println!("\n提示：MB/s 按\"单次操作触及的字节数\"估算，用于横向对比，不是网卡吞吐。");
}

/// 通用计时：预热 1/10 轮，取 `iters` 轮平均，返回 `ns/op`。
///
/// 返回数值是为了在末尾做"对拍汇总"：把省下的 ns 除以同一次运行里实测的
/// 单次 malloc 代价，就能把"少了几次分配"变成可复核的数字而不是口头估计。
fn run(name: &str, iters: u64, bytes_per_op: usize, mut f: impl FnMut()) -> f64 {
    let warmup = (iters / 10).max(1);
    for _ in 0..warmup {
        f();
    }
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let elapsed = start.elapsed().max(Duration::from_nanos(1));
    let secs = elapsed.as_secs_f64() / iters as f64;
    let ns = secs * 1e9;
    let mops = 1.0 / (secs * 1e6);
    let mbps = (bytes_per_op as f64) / (secs * 1e6);
    println!(
        "{:<40}{:>12.1}{:>13.2}{:>14.1}",
        name,
        ns,
        mops.min(9_999.99),
        mbps.min(999_999.9)
    );
    ns
}
