use super::*;
use crate::quic::StreamId;
use crate::varint::VarInt;
use xorevia_core::http::{Body, StatusCode};

/// 记录型传输：不碰网络，只记下"往哪条流发了什么"。
#[derive(Default)]
struct Fake {
    next_uni: u64,
    sent: Vec<(u64, Vec<u8>, bool)>,
    resets: Vec<(u64, u64)>,
    stops: Vec<(u64, u64)>,
}

impl Fake {
    fn new_server_uni() -> Fake {
        Fake {
            next_uni: 3, // 服务端单向流：3, 7, 11 ...
            ..Fake::default()
        }
    }
}

impl Transport for Fake {
    fn open_uni(&mut self) -> Option<u64> {
        let id = self.next_uni;
        self.next_uni += 4;
        Some(id)
    }

    fn send(&mut self, id: u64, data: &[u8], fin: bool) {
        self.sent.push((id, data.to_vec(), fin));
    }

    fn reset(&mut self, id: u64, code: u64) {
        self.resets.push((id, code));
    }

    fn stop(&mut self, id: u64, code: u64) {
        self.stops.push((id, code));
    }
}

fn fields(pairs: &[(&str, &str)]) -> Vec<Field> {
    pairs
        .iter()
        .map(|(n, v)| field(n.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect()
}

#[test]
fn method_outside_token_charset_is_rejected_before_it_reaches_the_upstream() {
    // ":method: GET /admin" 经代理会被原样写成 "GET /admin /public HTTP/1.1"，
    // 本地 ACL 却只看到 :path=/public；必须在摄入时就拒绝非 token 方法。
    let mut state = new_request_state();
    let err = state.apply_request_headers(
        client_bidi(0),
        fields(&[
            (":method", "GET /admin"),
            (":path", "/public"),
            (":scheme", "https"),
            (":authority", "example.com"),
        ]),
    );
    assert!(err.is_err(), "含空格的 :method 必须拒绝，不能转发给上游");
}

fn headers_frame(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut pairs = pairs.to_vec();
    if pairs.iter().any(|(name, _)| *name == ":scheme")
        && !pairs.iter().any(|(name, _)| *name == ":authority")
    {
        let at = pairs
            .iter()
            .position(|(name, _)| !name.starts_with(':'))
            .unwrap_or(pairs.len());
        pairs.insert(at, (":authority", "example.com"));
    }
    let section = Qpack::encode_section(&fields(&pairs));
    let mut out = Vec::new();
    h3frame::write_headers(&mut out, &section.bytes);
    out
}

fn decode_section(bytes: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut q = Qpack::new(0);
    q.decode_section(0, bytes)
        .expect("测试向量应当可解码")
        .fields
        .into_iter()
        .map(|f| (f.name, f.value))
        .collect()
}

fn client_bidi(seq: u64) -> u64 {
    StreamId::new(Side::Client, Dir::Bidi, seq).get()
}

fn client_uni(seq: u64) -> u64 {
    StreamId::new(Side::Client, Dir::Uni, seq).get()
}

#[test]
fn handshake_opens_control_and_qpack_streams_in_spec_order() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config::default());
    c.on_handshake(&mut q).expect("握手后应当能开流");

    // 三条单向流的 ID 应当是 3 / 7 / 11，且首字节分别是控制 0x00、编码器 0x02、解码器 0x03
    // （RFC 9114 §6.2.1 / RFC 9204 §4.2）
    assert_eq!(q.sent[0].0, 3);
    assert_eq!(q.sent[0].1[0], 0x00, "控制流类型");
    assert_eq!(q.sent[2].0, 7);
    assert_eq!(q.sent[2].1[0], 0x02, "QPACK 编码器流类型");
    assert_eq!(q.sent[3].0, 11);
    assert_eq!(q.sent[3].1[0], 0x03, "QPACK 解码器流类型");

    // 控制流的第二段是 SETTINGS 帧，且是 0x04
    let settings = &q.sent[1];
    assert_eq!(settings.0, 3);
    let payload = &settings.1;
    match h3frame::read(payload, 0).expect("应当是合法帧") {
        (h3frame::Frame::Settings(body), _) => {
            let s = h3frame::parse_settings(body).expect("SETTINGS 应当可解析");
            assert_eq!(s.qpack_max_table_capacity, Some(0));
            assert_eq!(s.qpack_blocked_streams, Some(0));
        }
        other => panic!("首帧应当是 SETTINGS，实际 {other:?}"),
    }
}

#[test]
fn request_headers_and_data_map_to_core_request() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config::default());
    c.on_handshake(&mut q).unwrap();

    let mut wire = headers_frame(&[
        (":method", "GET"),
        (":path", "/index.html?x=1"),
        (":scheme", "https"),
        (":authority", "example.com"),
        ("cookie", "a=1"),
        ("cookie", "b=2"),
        ("user-agent", "curl/8"),
    ]);
    let mut body_frame = Vec::new();
    h3frame::write_data(&mut body_frame, b"hello");
    wire.extend_from_slice(&body_frame);

    // 故意切成两半，验证跨 QUIC 事件的帧重组
    let id = client_bidi(0);
    let cut = wire.len() / 2;
    let e1 = c.on_stream(&mut q, id, &wire[..cut], false).unwrap();
    assert!(e1.is_empty(), "半帧不应产出请求");
    let e2 = c.on_stream(&mut q, id, &wire[cut..], true).unwrap();
    assert_eq!(e2.len(), 1);

    let Event::Request {
        id: rid,
        request,
        too_large,
    } = &e2[0]
    else {
        panic!("应当产出 Request");
    };
    assert_eq!(*rid, id);
    assert!(!*too_large);
    assert_eq!(request.method(), &Method::Get);
    assert_eq!(request.uri().path(), "/index.html");
    // :authority 映射成 host（与 h2/HTTP/1.1 路径一致）
    let host = request.headers().get("host").expect("host 必须存在");
    assert_eq!(host, b"example.com");
    // 多条 cookie 合并
    let cookie = request.headers().get("cookie").expect("cookie 必须存在");
    assert_eq!(cookie, b"a=1; b=2");
    assert_eq!(
        request.body().as_bytes(),
        Some(&b"hello"[..]),
        "DATA 应当进入报体"
    );
}

#[test]
fn trailers_are_folded_into_request_headers_like_h2() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config::default());
    c.on_handshake(&mut q).unwrap();

    let id = client_bidi(0);
    let mut wire = headers_frame(&[
        (":method", "POST"),
        (":path", "/upload"),
        (":scheme", "https"),
    ]);
    let mut data = Vec::new();
    h3frame::write_data(&mut data, b"abc");
    wire.extend_from_slice(&data);
    wire.extend_from_slice(&headers_frame(&[("x-checksum", "ok")]));

    let ev = c.on_stream(&mut q, id, &wire, true).unwrap();
    let Event::Request { request, .. } = &ev[0] else {
        panic!("应当产出 Request");
    };
    assert_eq!(
        request
            .headers()
            .get("x-checksum")
            .map(|v| v.as_ref().to_vec()),
        Some(b"ok".to_vec())
    );
}

#[test]
fn field_section_budget_counts_every_field_not_just_the_longest_name() {
    let mut q = Fake::new_server_uni();
    let cfg = H3Config {
        max_field_section_size: 128,
        ..H3Config::default()
    };
    let mut c = Connection::new(cfg);
    c.on_handshake(&mut q).unwrap();

    // 单个字段都很短，但 RFC 9114 口径（name+value+32）累加后超预算。
    let wire = headers_frame(&[
        (":method", "GET"),
        (":path", "/"),
        (":scheme", "https"),
        ("x", ""),
        ("y", ""),
    ]);
    let err = c
        .on_stream(&mut q, client_bidi(0), &wire, true)
        .expect_err("字段段总量超限必须被拒绝");
    assert!(matches!(
        err,
        H3Error::Stream {
            code: ErrorCode::H3_EXCESSIVE_LOAD,
            ..
        }
    ));
}

#[test]
fn trailers_reject_connection_specific_headers_like_initial_headers() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config::default());
    c.on_handshake(&mut q).unwrap();

    let mut wire = headers_frame(&[
        (":method", "POST"),
        (":path", "/upload"),
        (":scheme", "https"),
    ]);
    let mut data = Vec::new();
    h3frame::write_data(&mut data, b"abc");
    wire.extend_from_slice(&data);
    wire.extend_from_slice(&headers_frame(&[("connection", "close")]));

    let err = c
        .on_stream(&mut q, client_bidi(0), &wire, true)
        .expect_err("trailer 里的连接相关头必须被拒绝");
    assert!(matches!(
        err,
        H3Error::Stream {
            code: ErrorCode::H3_MESSAGE_ERROR,
            ..
        }
    ));
}

#[test]
fn data_before_headers_is_a_stream_error_not_a_connection_error() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config::default());
    c.on_handshake(&mut q).unwrap();

    let mut wire = Vec::new();
    h3frame::write_data(&mut wire, b"oops");
    let err = c
        .on_stream(&mut q, client_bidi(0), &wire, false)
        .expect_err("DATA 先到应当报错");
    assert_eq!(err.code(), ErrorCode::H3_FRAME_UNEXPECTED);
    assert_eq!(err.stream_id(), Some(client_bidi(0)));
}

#[test]
fn header_value_with_control_characters_is_a_stream_error() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config::default());
    c.on_handshake(&mut q).unwrap();

    // QPACK 字面量允许任意字节：值里藏 CRLF 会被代理的 encode_request_head
    // 原样写给 HTTP/1.1 上游（跨协议请求走私），必须整流拒绝
    let err = c
        .on_stream(
            &mut q,
            client_bidi(0),
            &headers_frame(&[
                (":method", "GET"),
                (":path", "/"),
                (":scheme", "https"),
                ("x-a", "v\r\nHost: evil.example\r\n\r\nGET /admin HTTP/1.1"),
            ]),
            true,
        )
        .expect_err("字段值带控制字符应当整流拒绝");
    assert_eq!(err.code(), ErrorCode::H3_MESSAGE_ERROR);
    assert_eq!(err.stream_id(), Some(client_bidi(0)));
}

#[test]
fn header_field_name_outside_token_charset_is_a_stream_error() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config::default());
    c.on_handshake(&mut q).unwrap();

    let err = c
        .on_stream(
            &mut q,
            client_bidi(0),
            &headers_frame(&[
                (":method", "GET"),
                (":path", "/"),
                (":scheme", "https"),
                ("x a", "v"),
            ]),
            true,
        )
        .expect_err("字段名含非 token 字符应当整流拒绝");
    assert_eq!(err.code(), ErrorCode::H3_MESSAGE_ERROR);
    assert_eq!(err.stream_id(), Some(client_bidi(0)));
}

#[test]
fn control_stream_without_settings_closes_the_connection() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config::default());
    c.on_handshake(&mut q).unwrap();

    let mut wire = Vec::new();
    h3frame::write_stream_type(&mut wire, stream_type::CONTROL);
    // 首帧是 GOAWAY 而不是 SETTINGS
    h3frame::write_goaway(&mut wire, 0);
    let err = c
        .on_stream(&mut q, client_uni(0), &wire, false)
        .expect_err("缺 SETTINGS 必须报错");
    assert_eq!(err.code(), ErrorCode::H3_MISSING_SETTINGS);
    assert_eq!(err.stream_id(), None, "这是连接级错误");
}

#[test]
fn goaway_rejects_new_request_streams() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config::default());
    c.on_handshake(&mut q).unwrap();

    let mut wire = Vec::new();
    h3frame::write_stream_type(&mut wire, stream_type::CONTROL);
    let mut settings = Vec::new();
    let mut w = SettingsWriter::new();
    w.set(h3frame::setting::MAX_FIELD_SECTION_SIZE, 4096)
        .unwrap();
    h3frame::write_settings(&mut settings, &w.finish());
    wire.extend_from_slice(&settings);
    h3frame::write_goaway(&mut wire, client_bidi(1));
    c.on_stream(&mut q, client_uni(0), &wire, false).unwrap();

    // GOAWAY 说"1 号之后不再接受"，2 号流应当被直接重置
    let id = client_bidi(1);
    let ev = c
        .on_stream(
            &mut q,
            id,
            &headers_frame(&[(":method", "GET"), (":path", "/"), (":scheme", "https")]),
            true,
        )
        .unwrap();
    assert!(ev.is_empty());
    assert_eq!(q.resets, vec![(id, ErrorCode::H3_REQUEST_REJECTED.0)]);
}

#[test]
fn response_is_encoded_with_qpack_static_table() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config::default());
    c.on_handshake(&mut q).unwrap();

    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header("x-test", "v")
        .header("connection", "keep-alive")
        .body(Body::Fixed(Bytes::from_static(b"hi")));
    let enc = c.encode_response(client_bidi(0), false, &mut resp).unwrap();

    let (frame, used) = h3frame::read(&enc.header_frame, 0).expect("应当是合法帧");
    assert_eq!(used, enc.header_frame.len());
    let h3frame::Frame::Headers(section) = frame else {
        panic!("应当是 HEADERS");
    };
    let fields = decode_section(section);
    assert!(fields.iter().any(|(n, v)| n == b":status" && v == b"200"));
    assert!(
        fields.iter().any(|(n, v)| n == b"x-test" && v == b"v"),
        "普通响应头应当保留"
    );
    assert!(
        !fields.iter().any(|(n, _)| n == b"connection"),
        "连接相关头必须被剥离"
    );
    assert_eq!(enc.body.as_bytes(), Some(&b"hi"[..]));
    assert!(!enc.end_on_head);
}

#[test]
fn head_response_ends_on_headers() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config::default());
    c.on_handshake(&mut q).unwrap();

    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .body(Body::Fixed(Bytes::from_static(b"ignored")));
    let enc = c.encode_response(client_bidi(0), true, &mut resp).unwrap();
    assert!(enc.end_on_head, "HEAD 请求应当把 FIN 标在头部帧上");
    assert_eq!(
        enc.body.as_bytes(),
        Some(&b"ignored"[..]),
        "报体由调用方丢弃"
    );
}

#[test]
fn trailer_only_response_does_not_end_on_headers() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config::default());
    c.on_handshake(&mut q).unwrap();

    // gRPC 的错误响应可以只有 trailers、没有报体：FIN 必须留给末尾 HEADERS
    let mut resp = Response::builder().status(StatusCode::OK).body(Body::Empty);
    resp.append_trailer("grpc-status", "5");
    let enc = c.encode_response(client_bidi(0), false, &mut resp).unwrap();
    assert!(!enc.end_on_head);
    assert!(enc.body.as_bytes().is_none_or(|b| b.is_empty()));
}

#[test]
fn response_trailers_round_trip() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config::default());
    c.on_handshake(&mut q).unwrap();

    let frame = c.encode_trailers(&[
        (b"grpc-status".to_vec(), b"0".to_vec()),
        (b"grpc-message".to_vec(), b"ok".to_vec()),
    ]);
    let (parsed, used) = h3frame::read(&frame, 0).expect("应当是合法帧");
    assert_eq!(used, frame.len());
    let h3frame::Frame::Headers(section) = parsed else {
        panic!("应当是 HEADERS");
    };
    let fields = decode_section(section);
    assert!(fields.iter().any(|(n, v)| n == b"grpc-status" && v == b"0"));
}

#[test]
fn oversize_body_is_flagged_for_413() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config {
        max_body_bytes: 4,
        ..H3Config::default()
    });
    c.on_handshake(&mut q).unwrap();

    let id = client_bidi(0);
    let mut wire = headers_frame(&[(":method", "POST"), (":path", "/"), (":scheme", "https")]);
    let mut data = Vec::new();
    h3frame::write_data(&mut data, b"123456789");
    wire.extend_from_slice(&data);
    let ev = c.on_stream(&mut q, id, &wire, true).unwrap();
    let Event::Request {
        too_large, request, ..
    } = &ev[0]
    else {
        panic!("应当产出 Request");
    };
    assert!(*too_large);
    assert!(
        request.body().as_bytes().is_none_or(|b| b.is_empty()),
        "超大报体不再保留"
    );
}

#[test]
fn large_request_body_is_streamed_before_fin() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config::default());
    c.on_handshake(&mut q).unwrap();

    let id = client_bidi(0);
    let head = headers_frame(&[
        (":method", "POST"),
        (":path", "/upload"),
        (":scheme", "https"),
    ]);
    // 只有头部：小包路径要等 FIN，不应产出事件
    assert!(c.on_stream(&mut q, id, &head, false).unwrap().is_empty());

    let total = 80 * 1024;
    let mut data = Vec::new();
    h3frame::write_data(&mut data, &vec![b'x'; total]);
    let ev = c.on_stream(&mut q, id, &data, false).unwrap();
    assert_eq!(ev.len(), 1, "超过 64KB 阈值应当立刻投递请求");
    let Event::Request {
        mut request,
        too_large,
        ..
    } = ev.into_iter().next().unwrap()
    else {
        panic!("应当产出 Request");
    };
    assert!(!too_large);
    let body = request.take_body();
    let Body::Stream { mut rx } = body else {
        panic!("大报体应当以 Body::Stream 交付");
    };
    // 请求尚未结束：已收到的分片全部在通道里（每片 16KB）
    let mut got = 0usize;
    while let Ok(chunk) = rx.try_recv() {
        got += chunk.expect("分片不应出错").len();
    }
    assert_eq!(got, total, "流式分片总字节数必须与发送端一致");

    // FIN 关闭通道：桌面剩余的尾巴为空，接收端得到 EOF
    assert!(c.on_stream(&mut q, id, &[], true).unwrap().is_empty());
    assert!(rx.try_recv().is_err(), "FIN 之后通道应当关闭");
}

#[test]
fn huge_data_frame_is_consumed_in_chunks_across_calls() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config::default());
    c.on_handshake(&mut q).unwrap();

    let id = client_bidi(0);
    let head = headers_frame(&[
        (":method", "POST"),
        (":path", "/upload"),
        (":scheme", "https"),
    ]);
    assert!(c.on_stream(&mut q, id, &head, false).unwrap().is_empty());

    let total = 100 * 1024;
    let mut wire = Vec::new();
    h3frame::write_data(&mut wire, &vec![b'y'; total]);
    let (first, second) = wire.split_at(wire.len() / 2);

    // 单个超长 DATA 帧分两次到达：前半段未过 64KB 阈值，不应投递
    assert!(c.on_stream(&mut q, id, first, false).unwrap().is_empty());
    let ev = c.on_stream(&mut q, id, second, false).unwrap();
    assert_eq!(ev.len(), 1, "跨过半阈值后应提前投递请求");
    let Event::Request { mut request, .. } = ev.into_iter().next().unwrap() else {
        panic!("应当产出 Request");
    };
    let Body::Stream { mut rx } = request.take_body() else {
        panic!("大报体应当以 Body::Stream 交付");
    };

    assert!(c.on_stream(&mut q, id, &[], true).unwrap().is_empty());
    let mut got = 0usize;
    while let Ok(chunk) = rx.try_recv() {
        got += chunk.expect("分片不应出错").len();
    }
    assert_eq!(got, total, "分片总字节数必须与发送端一致");
}

#[test]
fn declared_oversize_content_length_is_rejected_before_body() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config {
        max_body_bytes: 4,
        ..H3Config::default()
    });
    c.on_handshake(&mut q).unwrap();

    let id = client_bidi(0);
    let head = headers_frame(&[
        (":method", "POST"),
        (":path", "/"),
        (":scheme", "https"),
        ("content-length", "9"),
    ]);
    let ev = c.on_stream(&mut q, id, &head, false).unwrap();
    let Event::Request {
        too_large, request, ..
    } = &ev[0]
    else {
        panic!("声明超限应当提前投递 413");
    };
    assert!(*too_large);
    assert!(request.body().is_empty());
}

#[test]
fn oversize_body_sends_stop_sending_and_reset_stream_once() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config {
        max_body_bytes: 4,
        ..H3Config::default()
    });
    c.on_handshake(&mut q).unwrap();

    let id = client_bidi(0);
    // 走"报体流式到达"的超限路径（声明超限是另一条路径，见下一个用例）：
    // 必须先有 HEADERS，DATA 才有归属的请求流
    let head = headers_frame(&[(":method", "POST"), (":path", "/"), (":scheme", "https")]);
    c.on_stream(&mut q, id, &head, false).unwrap();
    assert!(q.stops.is_empty() && q.resets.is_empty());

    let mut data = Vec::new();
    h3frame::write_data(&mut data, b"123456789");
    c.on_stream(&mut q, id, &data, false).unwrap();
    // 超限判定的瞬间：STOP_SENDING 与 RESET_STREAM 各发一次，错误码都是
    // H3_REQUEST_REJECTED——只丢 DATA 帧挡不住对端继续上传（流控窗口随
    // 交付自动扩展，"解密-丢弃"没有背压）
    assert_eq!(q.stops, vec![(id, ErrorCode::H3_REQUEST_REJECTED.0)]);
    assert_eq!(q.resets, vec![(id, ErrorCode::H3_REQUEST_REJECTED.0)]);

    // 之后继续来的 DATA 只被丢弃，不再重复复位
    c.on_stream(&mut q, id, &data, false).unwrap();
    c.on_stream(&mut q, id, &data, true).unwrap();
    assert_eq!(q.stops.len(), 1, "复位与 STOP_SENDING 只做一次");
    assert_eq!(q.resets.len(), 1, "复位与 STOP_SENDING 只做一次");
}

#[test]
fn declared_oversize_content_length_stops_and_resets_the_stream() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config {
        max_body_bytes: 4,
        ..H3Config::default()
    });
    c.on_handshake(&mut q).unwrap();

    let id = client_bidi(0);
    let head = headers_frame(&[
        (":method", "POST"),
        (":path", "/"),
        (":scheme", "https"),
        ("content-length", "9"),
    ]);
    c.on_stream(&mut q, id, &head, false).unwrap();
    assert_eq!(q.stops, vec![(id, ErrorCode::H3_REQUEST_REJECTED.0)]);
    assert_eq!(q.resets, vec![(id, ErrorCode::H3_REQUEST_REJECTED.0)]);
}

/// 控制流声明 2^62 长度的帧后滴字节：缓冲涨到上限就必须报错关闭，
/// 不能随时间无界增长（QUIC 流控窗口随交付自动扩展，不设上限就是
/// 单连接内存线性吸血）。
#[test]
fn control_stream_declared_huge_frame_is_capped() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config::default());
    c.on_handshake(&mut q).unwrap();

    let id = client_uni(0);
    let mut wire = Vec::new();
    h3frame::write_stream_type(&mut wire, stream_type::CONTROL);
    let mut settings = Vec::new();
    h3frame::write_settings(&mut settings, &SettingsWriter::new().finish());
    wire.extend_from_slice(&settings);
    c.on_stream(&mut q, id, &wire, false).expect("SETTINGS 应当被接受");

    // 帧头：GOAWAY 类型 + 长度声明 2^62-1（最短编码 8 字节）→ 永远 Truncated
    let mut head = Vec::new();
    VarInt::new(h3frame::frame_type::GOAWAY)
        .expect("帧类型在范围内")
        .write_to(&mut head);
    VarInt::new((1u64 << 62) - 1)
        .expect("帧长在范围内")
        .write_to(&mut head);
    c.on_stream(&mut q, id, &head, false).expect("帧头本身不超限");

    // 滴字节：涨到 MAX_PENDING_FRAME_BYTES 之前必须一直成功
    let chunk = vec![0u8; 4096];
    let mut calls = 0usize;
    let result = loop {
        match c.on_stream(&mut q, id, &chunk, false) {
            Ok(_) => calls += 1,
            Err(e) => break e,
        }
        assert!(
            calls < 200,
            "缓冲在上限处必须报错，不能无界增长"
        );
    };
    assert_eq!(result.code(), ErrorCode::H3_EXCESSIVE_LOAD);
    assert_eq!(result.stream_id(), None, "控制流错误是连接级错误");
    // 报错时机与上限吻合：64KB SETTINGS 前文 + 4096×N ≥ 256KB
    assert!(calls >= 60 && calls <= 66, "实际调用次数 {calls}");
}

/// 请求流上同样的声明超长帧：缓冲到上限按流级错误关闭（H3_EXCESSIVE_LOAD），
/// 不拖累连接上的其它请求。
#[test]
fn request_stream_declared_huge_frame_is_capped() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config::default());
    c.on_handshake(&mut q).unwrap();

    let id = client_bidi(0);
    // HEADERS 帧头 + 声明 2^62-1 的长度
    let mut head = Vec::new();
    VarInt::new(h3frame::frame_type::HEADERS)
        .expect("帧类型在范围内")
        .write_to(&mut head);
    VarInt::new((1u64 << 62) - 1)
        .expect("帧长在范围内")
        .write_to(&mut head);
    c.on_stream(&mut q, id, &head, false).expect("帧头本身不超限");

    let chunk = vec![0u8; 4096];
    let mut calls = 0usize;
    let result = loop {
        match c.on_stream(&mut q, id, &chunk, false) {
            Ok(_) => calls += 1,
            Err(e) => break e,
        }
        assert!(calls < 200, "缓冲在上限处必须报错，不能无界增长");
    };
    assert_eq!(result.code(), ErrorCode::H3_EXCESSIVE_LOAD);
    assert_eq!(result.stream_id(), Some(id), "请求流错误是流级错误");
}

/// QPACK 编码器流的半条指令同样整体驻留缓冲，与控制流同一上限口径。
#[test]
fn qpack_encoder_stream_half_instruction_is_capped() {
    let mut q = Fake::new_server_uni();
    let mut c = Connection::new(H3Config::default());
    c.on_handshake(&mut q).unwrap();

    let id = client_uni(1);
    // 类型前缀 + 一条永远拼不完整的指令：0xbf（插入名字引用，6 位前缀全是
    // 1 → 需要续字节），随后一个占满 8 字节的变长整数被索引读取吞掉，
    // 指令在字符串字段之前戛然而止——扫描器永远等不到结束
    let mut head = vec![0x02u8]; // QPACK_ENCODER 流类型
    head.push(0xbf);
    VarInt::new((1u64 << 62) - 1)
        .expect("指令长度在范围内")
        .write_to(&mut head);
    c.on_stream(&mut q, id, &head, false).expect("前缀本身不超限");

    let chunk = vec![0u8; 4096];
    let mut calls = 0usize;
    let result = loop {
        match c.on_stream(&mut q, id, &chunk, false) {
            Ok(_) => calls += 1,
            Err(e) => break e,
        }
        assert!(calls < 200, "缓冲在上限处必须报错，不能无界增长");
    };
    assert_eq!(result.code(), ErrorCode::H3_EXCESSIVE_LOAD);
}

#[test]
fn alt_svc_matches_nginx_format() {
    assert_eq!(alt_svc_value(443, 86400), "h3=\":443\"; ma=86400");
    assert_eq!(ALT_SVC_H3, alt_svc_value(443, 86400));
}

#[test]
fn encoder_stream_scanner_stops_at_instruction_boundary() {
    // Set Capacity（001 + 5 位前缀）: 0x20 = 容量 0，是一条完整指令；
    // 0x3f 的 5 位前缀全是 1，表示需要续字节 —— 半条指令。
    let bytes = [0x20u8, 0x3f];
    assert_eq!(scan_encoder_stream(&bytes), 1, "不能把半条指令算成完整");
    assert_eq!(scan_encoder_stream(&[0x20, 0x20]), 2, "两条完整指令");
}
