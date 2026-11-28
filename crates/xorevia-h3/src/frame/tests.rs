//! 帧层的线上行为测试：边界规则才是重点，编码往返只是及格线。

use super::*;
use crate::frame::frame_type::*;

fn bytes(ty: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    VarInt::new(ty).unwrap().write_to(&mut out);
    VarInt::new(payload.len() as u64)
        .unwrap()
        .write_to(&mut out);
    out.extend_from_slice(payload);
    out
}

// ---------------------------------------------------------------- 登记表

#[test]
fn frame_types_match_the_rfc_registry() {
    // RFC 9114 Table 2：MAX_PUSH_ID 是 0x0d 而不是 0x08，凭记忆写必错
    assert_eq!(DATA, 0x00);
    assert_eq!(HEADERS, 0x01);
    assert_eq!(CANCEL_PUSH, 0x03);
    assert_eq!(SETTINGS, 0x04);
    assert_eq!(PUSH_PROMISE, 0x05);
    assert_eq!(GOAWAY, 0x07);
    assert_eq!(MAX_PUSH_ID, 0x0d);
    assert_eq!(LEGACY_FRAME_TYPES, [0x02, 0x06, 0x08, 0x09]);
    // 流类型：控制 0x00、推送 0x01、QPACK 编码器 0x02、解码器 0x03
    assert_eq!(stream_type::CONTROL, 0x00);
    assert_eq!(stream_type::PUSH, 0x01);
    assert_eq!(stream_type::QPACK_ENCODER, 0x02);
    assert_eq!(stream_type::QPACK_DECODER, 0x03);
    // 设置项：MAX_FIELD_SECTION_SIZE=0x06（不是 0x01），QPACK 两项 0x01 / 0x07
    assert_eq!(setting::MAX_FIELD_SECTION_SIZE, 0x06);
    assert_eq!(setting::QPACK_MAX_TABLE_CAPACITY, 0x01);
    assert_eq!(setting::QPACK_BLOCKED_STREAMS, 0x07);
    assert_eq!(LEGACY_SETTING_IDS, [0x00, 0x02, 0x03, 0x04, 0x05]);
}

#[test]
fn reserved_pattern_is_the_geometric_sequence() {
    // 0x1f·N + 0x21 → 0x21, 0x40, 0x5f, ...
    for v in [0x21u64, 0x40, 0x5f, 0x7e] {
        assert!(is_reserved_pattern(v), "{v:#x} 应当是保留形态");
    }
    for v in [0x0du64, 0x20, 0x22, 0x3f] {
        assert!(!is_reserved_pattern(v), "{v:#x} 不该被当成保留形态");
    }
}

// ---------------------------------------------------------------- 往返

#[test]
fn every_frame_round_trips() {
    let cases: Vec<(Vec<u8>, Frame<'_>)> = vec![
        (
            {
                let mut v = Vec::new();
                write_data(&mut v, b"hello");
                v
            },
            Frame::Data(b"hello"),
        ),
        (
            {
                let mut v = Vec::new();
                write_headers(&mut v, b"\x00\x00");
                v
            },
            Frame::Headers(b"\x00\x00"),
        ),
        (
            {
                let mut v = Vec::new();
                write_cancel_push(&mut v, 7);
                v
            },
            Frame::CancelPush(7),
        ),
        (
            {
                let mut v = Vec::new();
                write_goaway(&mut v, 4);
                v
            },
            Frame::Goaway(4),
        ),
        (
            {
                let mut v = Vec::new();
                write_max_push_id(&mut v, 3);
                v
            },
            Frame::MaxPushId(3),
        ),
        (
            {
                let mut v = Vec::new();
                write_push_promise(&mut v, 2, b"sec");
                v
            },
            Frame::PushPromise {
                push_id: 2,
                section: b"sec",
            },
        ),
    ];
    for (buf, want) in cases {
        let (got, used) = read(&buf, 0).expect("应当能解");
        assert_eq!(got, want, "{buf:x?}");
        assert_eq!(used, buf.len(), "消耗字节应当正好覆盖整帧");
    }
}

#[test]
fn frames_are_read_back_to_back_from_one_buffer() {
    let mut buf = Vec::new();
    write_data(&mut buf, b"a");
    write_headers(&mut buf, b"bb");
    write_goaway(&mut buf, 1);
    let mut at = 0;
    let mut kinds = Vec::new();
    while at < buf.len() {
        let (f, used) = read(&buf, at).expect("连续读");
        kinds.push(match f {
            Frame::Data(_) => "data",
            Frame::Headers(_) => "headers",
            Frame::Goaway(_) => "goaway",
            other => panic!("意外的帧 {other:?}"),
        });
        at += used;
    }
    assert_eq!(kinds, vec!["data", "headers", "goaway"]);
    assert_eq!(at, buf.len());
}

// ---------------------------------------------------------------- 边界规则

#[test]
fn payload_must_be_exactly_what_the_frame_declares() {
    // CANCEL_PUSH 只能装一个整数：多一字节就是帧错误，不能"剩下的下次算"
    let buf = bytes(CANCEL_PUSH, &[0x07, 0x00]);
    assert_eq!(
        read(&buf, 0).unwrap_err(),
        FrameError::BadFrame("CANCEL_PUSH")
    );
    // 载荷为空同样不合法
    assert_eq!(
        read(&bytes(GOAWAY, &[]), 0).unwrap_err(),
        FrameError::BadFrame("GOAWAY")
    );
    // 声明长度比剩余字节长 → 还没读完，而不是非法
    let mut short = Vec::new();
    VarInt::new(DATA).unwrap().write_to(&mut short);
    VarInt::new(10).unwrap().write_to(&mut short);
    short.extend_from_slice(b"abc");
    assert_eq!(read(&short, 0).unwrap_err(), FrameError::Truncated);
}

#[test]
fn non_minimal_type_or_length_is_rejected() {
    // Type=1 用两字节写（`40 01`）：规范要求最短编码，冗余编码会让帧边界产生歧义
    let buf = vec![0x40, 0x01, 0x00];
    assert_eq!(
        read(&buf, 0).unwrap_err(),
        FrameError::BadFrame("帧类型不是最短编码")
    );
    // Length 非最短同样拒绝
    let buf2 = vec![DATA as u8, 0x40, 0x00];
    assert_eq!(
        read(&buf2, 0).unwrap_err(),
        FrameError::BadFrame("帧长度不是最短编码")
    );
}

#[test]
fn legacy_frame_types_are_flagged_not_parsed_as_unknown() {
    // 0x06（HTTP/2 PADDING 的位置）在 HTTP/3 里是保留且 MUST NOT 发送
    let buf = bytes(0x06, b"xx");
    let (f, used) = read(&buf, 0).expect("解得出帧，但标记为非法遗留");
    assert_eq!(f, Frame::IllegalLegacy { ty: 0x06 });
    assert_eq!(used, buf.len());

    // 控制流与请求流都必须据此关连接
    let mut c = ControlStream::new();
    assert_eq!(c.accept(&f).unwrap_err(), ErrorCode::H3_FRAME_UNEXPECTED);
    assert_eq!(
        check_request_stream_frame(&f, true).unwrap_err(),
        ErrorCode::H3_FRAME_UNEXPECTED
    );
}

#[test]
fn genuinely_unknown_frame_types_are_ignored() {
    // 0x30 不在任何表里，也不是保留形态 → §9 要求忽略而不是崩
    let buf = bytes(0x30, b"junk");
    let (f, used) = read(&buf, 0).expect("未知帧应当被解出以便上层跳过");
    assert_eq!(
        f,
        Frame::Reserved {
            ty: 0x30,
            payload: b"junk"
        }
    );
    assert_eq!(used, buf.len());
    let c = ControlStream::new();
    // 但 SETTINGS 还没到位时，控制流上连"被忽略的帧"也算首帧不是 SETTINGS
    assert!(c.first_frame_was_not_settings(&f));
}

// ---------------------------------------------------------------- 控制流状态机

#[test]
fn control_stream_requires_settings_first_and_only_once() {
    // 参数区是 (标识符, 值) 两个 varint：0x06 是 MAX_FIELD_SECTION_SIZE，值 40 用单字节编码
    let settings = bytes(SETTINGS, &[0x06, 0x28]);

    let mut c = ControlStream::new();
    // 首帧不是 SETTINGS → H3_MISSING_SETTINGS
    let data = bytes(DATA, b"x");
    let f = read(&data, 0).expect("data 帧可解");
    assert_eq!(c.accept(&f.0).unwrap_err(), ErrorCode::H3_MISSING_SETTINGS);

    let sf = read(&settings, 0).expect("settings 帧可解");
    let ev = c.accept(&sf.0).expect("SETTINGS 应当被接受");
    match ev {
        ControlEvent::Settings(s) => assert_eq!(s.max_field_section_size, Some(40)),
        other => panic!("意外事件 {other:?}"),
    }
    assert!(!c.first_frame_was_not_settings(&sf.0));
    // 第二次 SETTINGS → H3_FRAME_UNEXPECTED
    assert_eq!(c.accept(&sf.0).unwrap_err(), ErrorCode::H3_FRAME_UNEXPECTED);
    // 之后 DATA 出现在控制流上 → 帧位置错误
    assert_eq!(c.accept(&f.0).unwrap_err(), ErrorCode::H3_FRAME_UNEXPECTED);
}

#[test]
fn settings_parsing_enforces_the_duplicate_and_reserved_rules() {
    // 合法：两项已知 + 一项保留形态（必须被忽略）。值都取单字节 varint 范围内的数
    let p = [0x01u8, 32, 0x06, 40, 0x21, 0x07];
    let s = parse_settings(&p).expect("可解析");
    assert_eq!(s.qpack_max_table_capacity, Some(32));
    assert_eq!(s.max_field_section_size, Some(40));
    assert_eq!(s.qpack_blocked_streams, None);
    assert_eq!(s.ignored, 1, "保留形态按规范必须被忽略而不是报错");

    // 未知标识符同样只忽略，不报错（§9 的互操作性测试点）
    assert_eq!(
        parse_settings(&[0x30, 0x01]).expect("未知项可解").ignored,
        1
    );

    // 重复标识符 → H3_SETTINGS_ERROR
    assert_eq!(
        parse_settings(&[0x06, 1, 0x06, 2]).unwrap_err(),
        ErrorCode::H3_SETTINGS_ERROR
    );
    // HTTP/2 遗留标识符 → H3_SETTINGS_ERROR
    assert_eq!(
        parse_settings(&[0x02, 1]).unwrap_err(),
        ErrorCode::H3_SETTINGS_ERROR
    );
    // 半截参数（只有标识符没有值）→ H3_SETTINGS_ERROR
    assert_eq!(
        parse_settings(&[0x06]).unwrap_err(),
        ErrorCode::H3_SETTINGS_ERROR
    );

    // SettingsWriter 不许发出违规内容
    let mut w = SettingsWriter::new();
    w.set(setting::QPACK_MAX_TABLE_CAPACITY, 32).expect("合法");
    assert_eq!(
        w.set(setting::QPACK_MAX_TABLE_CAPACITY, 8)
            .unwrap_err()
            .code(),
        ErrorCode::H3_SETTINGS_ERROR
    );
    assert_eq!(
        w.set(0x03, 1).unwrap_err().code(),
        ErrorCode::H3_SETTINGS_ERROR
    );
    assert_eq!(w.finish(), vec![0x01, 32]);
    // 参数区拼进 SETTINGS 帧后必须能原样解回
    let mut frame = Vec::new();
    write_settings(&mut frame, &w.finish());
    let (f, _) = read(&frame, 0).expect("可解");
    assert_eq!(f, Frame::Settings(&[0x01, 32]));
}

// ---------------------------------------------------------------- 请求流与 push

#[test]
fn request_stream_rejects_control_only_frames() {
    for (ty, payload) in [
        (SETTINGS, &[0u8][..]),
        (CANCEL_PUSH, &[0x01]),
        (GOAWAY, &[0x04]),
        (MAX_PUSH_ID, &[0x02]),
    ] {
        let buf = bytes(ty, payload);
        let f = read(&buf, 0).expect("帧本身可解");
        assert_eq!(
            check_request_stream_frame(&f.0, true).unwrap_err(),
            ErrorCode::H3_FRAME_UNEXPECTED,
            "类型 {ty:#x} 不该出现在请求流上"
        );
    }
    // PUSH_PROMISE 只许服务端发：客户端发出即被对端关连接
    let mut pp = Vec::new();
    write_push_promise(&mut pp, 1, b"s");
    let f = read(&pp, 0).expect("可解");
    assert!(check_request_stream_frame(&f.0, true).is_ok());
    assert_eq!(
        check_request_stream_frame(&f.0, false).unwrap_err(),
        ErrorCode::H3_FRAME_UNEXPECTED
    );
}

#[test]
fn push_is_closed_until_max_push_id_arrives_and_cannot_be_reduced() {
    let mut lim = PushLimits::new();
    assert!(!lim.allows(0), "没收到 MAX_PUSH_ID 前一个都不许推");
    lim.note_max(5).expect("首次设定");
    assert!(lim.allows(5));
    assert!(!lim.allows(6));
    // 下调上界 → H3_ID_ERROR，且原来的上界继续生效（不能被"降级"绕过）
    assert_eq!(lim.note_max(2).unwrap_err(), ErrorCode::H3_ID_ERROR);
    assert!(lim.allows(5));
}

#[test]
fn unidirectional_stream_type_prefix_round_trips() {
    for ty in [
        stream_type::CONTROL,
        stream_type::PUSH,
        stream_type::QPACK_ENCODER,
        stream_type::QPACK_DECODER,
    ] {
        let mut out = Vec::new();
        write_stream_type(&mut out, ty);
        let (got, used) = read_stream_type(&out, 0).expect("可解");
        assert_eq!((got, used), (ty, out.len()));
    }
    assert_eq!(read_stream_type(&[], 0).unwrap_err(), FrameError::Truncated);
}
