//! QPACK 的线上行为测试。
//!
//! 关键对拍全部取自 RFC 9204 附录 B 的**原始字节**（B.1/B.2/B.3/B.4），
//! 连"容量 220 编码成 `3f bd 01`"、"Required Insert Count 2 编码成 `03`"这类
//! 最容易写错的地方都由规范原文钉住，不是我们自己编的期望值。

use super::*;

fn field(name: &str, value: &str) -> Field {
    Field {
        name: name.as_bytes().to_vec(),
        value: value.as_bytes().to_vec(),
        never_indexed: false,
    }
}

fn hx(s: &str) -> Vec<u8> {
    let b: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..b.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&b[i..i + 2], 16).unwrap())
        .collect()
}

// ------------------------------------------------------------------ 静态表

#[test]
fn static_table_matches_rfc_anchors() {
    // QPACK 从 0 编号（HPACK 从 1），共 99 条；锚点取自 RFC 9204 附录 A
    assert_eq!(STATIC_TABLE.len(), 99);
    assert_eq!(STATIC_TABLE[0], se(":authority", ""));
    assert_eq!(STATIC_TABLE[1], se(":path", "/"));
    assert_eq!(STATIC_TABLE[17], se(":method", "GET"));
    assert_eq!(STATIC_TABLE[25], se(":status", "200"));
    assert_eq!(STATIC_TABLE[31], se("accept-encoding", "gzip, deflate, br"));
    assert_eq!(STATIC_TABLE[62], se("x-xss-protection", "1; mode=block"));
    assert_eq!(
        STATIC_TABLE[85],
        se(
            "content-security-policy",
            "script-src 'none'; object-src 'none'; base-uri 'none'"
        )
    );
    assert_eq!(STATIC_TABLE[98], se("x-frame-options", "sameorigin"));
    // 同一名字多条时，编码要挑最小索引（更短），所以"第一个"必须是它
    assert_eq!(static_name(b":method"), Some(15));
    assert_eq!(static_name(b":status"), Some(24));
    assert_eq!(static_exact(b":status", b"200"), Some(25));
    assert_eq!(static_exact(b":status", b"404"), Some(27));
}

// ------------------------------------------------------------------ 前缀整数

#[test]
fn prefixed_integers_follow_rfc_examples() {
    // RFC 9204 B.2：容量 220 用 5 位前缀 = `3f bd 01`
    let mut out = Vec::new();
    write_int(&mut out, 0b0010_0000, 5, 220);
    assert_eq!(out, hx("3f bd 01"));
    let (v, used) = read_int(&out, 0, 5).expect("可解");
    assert_eq!((v, used), (220, 3));

    // 127 用 7 位前缀：前缀填满（`7f`）后以 7 位组续写余数 0 → `7f 00`
    let mut out = Vec::new();
    write_int(&mut out, 0, 7, 127);
    assert_eq!(out, hx("7f 00"));
    assert_eq!(read_int(&out, 0, 7).expect("回读").0, 127);

    // 边界：恰好填满前缀 / 恰好不进位
    for (bits, edge) in [(5u32, 31u64), (6, 63), (7, 127), (8, 255)] {
        let mut out = Vec::new();
        write_int(&mut out, 0, bits, edge - 1);
        assert_eq!(out.len(), 1, "{} 位前缀应当一字节装下 {}", bits, edge - 1);
        assert_eq!(read_int(&out, 0, bits).expect("回读").0, edge - 1);
    }
}

#[test]
fn oversized_prefixed_integer_errors_instead_of_wrapping() {
    // 8 个续字节还要求继续 = 超出 62 位，静默回绕会解出"另一个合法头部"
    let mut buf = vec![0xff];
    buf.extend(std::iter::repeat_n(0xff, 10));
    assert_eq!(
        read_int(&buf, 0, 8).unwrap_err(),
        QpackError::IntegerTooLong
    );
    assert_eq!(
        read_int(&buf, 0, 8).unwrap_err().code(),
        "QPACK_DECOMPRESSION_FAILED"
    );
}

// ------------------------------------------------------------------ RFC 附录 B

#[test]
fn rfc_b1_literal_field_line_with_static_name_reference() {
    let mut q = Qpack::new(0);
    let bytes = hx("00 00 51 0b 2f 69 6e 64 65 78 2e 68 74 6d 6c");
    let got = q.decode_section(0, &bytes).expect("B.1 应当可解");
    assert_eq!(got.required_insert_count, 0);
    assert_eq!(got.base, 0);
    assert_eq!(got.fields.len(), 1);
    assert_eq!(got.fields[0], field(":path", "/index.html"));
    assert!(
        got.ack.is_none(),
        "Required Insert Count 为 0 不该发 Section Ack"
    );
    assert_eq!(q.table().inserted(), 0, "表示形式本身不得改动动态表");
}

#[test]
fn rfc_b2_capacity_inserts_then_post_base_section_and_ack() {
    let mut q = Qpack::new(220);
    let enc = hx("3f bd 01 \
         c0 0f 77 77 77 2e 65 78 61 6d 70 6c 65 2e 63 6f 6d \
         c1 0c 2f 73 61 6d 70 6c 65 2f 70 61 74 68");
    q.apply_encoder_stream(&enc)
        .expect("B.2 编码器指令应当可用");
    assert_eq!(q.table().capacity(), 220);
    assert_eq!(q.table().len(), 2);
    assert_eq!(
        q.table().size(),
        106,
        ":authority+www.example.com 与 :path+/sample/path 共 106 字节"
    );

    let bytes = hx("03 81 10 11");
    let got = q.decode_section(4, &bytes).expect("B.2 字段段应当可解");
    assert_eq!(
        got.required_insert_count, 2,
        "编码值 3 还原成 Required Insert Count 2"
    );
    assert_eq!(got.base, 0, "S=1、Delta Base=1 → Base = 2-1-1 = 0");
    assert_eq!(
        got.fields,
        vec![
            field(":authority", "www.example.com"),
            field(":path", "/sample/path")
        ]
    );
    assert_eq!(
        got.ack.expect("非零 RIC 必须回 ack"),
        hx("84"),
        "RFC B.2 解码流原文"
    );
    assert_eq!(got.referenced, vec![0, 1]);
    assert_eq!(q.pending_sections(), 1);
}

#[test]
fn rfc_b3_insert_with_literal_name_then_insert_count_increment() {
    let mut q = Qpack::new(220);
    // 先把 B.2 的两条建立起来，条目数与 RFC 的叙述一致
    q.apply_encoder_stream(&hx("3f bd 01 \
         c0 0f 77 77 77 2e 65 78 61 6d 70 6c 65 2e 63 6f 6d \
         c1 0c 2f 73 61 6d 70 6c 65 2f 70 61 74 68"))
        .expect("B.2");
    let before = q.table().inserted();
    q.apply_encoder_stream(&hx(
        "4a 63 75 73 74 6f 6d 2d 6b 65 79 0c 63 75 73 74 6f 6d 2d 76 61 6c 75 65",
    ))
    .expect("B.3 插入");
    assert_eq!(q.table().inserted(), before + 1);
    assert_eq!(q.table().size(), 160, "RFC B.3 标注 Size=160");
    let newest = q.table().get_encoder_relative(0).expect("最新条目");
    assert_eq!(
        (newest.name.as_slice(), newest.value.as_slice()),
        (b"custom-key".as_slice(), b"custom-value".as_slice())
    );

    // 解码流：`01` = Insert Count Increment(1)
    let (acks, known) = q.apply_decoder_stream(&hx("01"), 3).expect("B.3 解码指令");
    assert_eq!((acks, known), (0, 1));
}

#[test]
fn rfc_b4_duplicate_instruction_reinserts_by_relative_index() {
    let mut q = Qpack::new(220);
    q.apply_encoder_stream(&hx("3f bd 01 \
         c0 0f 77 77 77 2e 65 78 61 6d 70 6c 65 2e 63 6f 6d \
         c1 0c 2f 73 61 6d 70 6c 65 2f 70 61 74 68"))
        .expect("B.2");
    q.apply_encoder_stream(&hx(
        "4a 63 75 73 74 6f 6d 2d 6b 65 79 0c 63 75 73 74 6f 6d 2d 76 61 6c 75 65",
    ))
    .expect("B.3");
    // B.4：`02` = Duplicate（相对索引 2 = 最早那条 :authority）
    q.apply_encoder_stream(&hx("02")).expect("B.4 复制");
    assert_eq!(q.table().len(), 4);
    let oldest = q.table().get_encoder_relative(3).expect("最旧");
    assert_eq!(oldest.name, b":authority".to_vec());
    assert_eq!(q.table().inserted(), 4, "复制也是一次插入，绝对索引照增");
}

// ------------------------------------------------------------------ 编码器

#[test]
fn encoder_uses_static_table_only_and_round_trips() {
    let fields = vec![
        field(":method", "GET"),
        field(":path", "/api/users"),
        field(":scheme", "https"),
        field(":status", "200"),
        field("content-length", "123"),
        field("x-xorevia-custom", "v"),
        Field {
            name: b"cookie".to_vec(),
            value: b"a=1; b=2".to_vec(),
            never_indexed: true,
        },
    ];
    let enc = Qpack::encode_section(&fields);
    assert_eq!(&enc.bytes[..2], &[0x00, 0x00], "段头必须是 RIC=0、Base=0");
    assert!(
        enc.referenced.is_empty(),
        "编码器不写动态表就不该有任何引用"
    );

    let mut q = Qpack::new(0);
    let got = q.decode_section(0, &enc.bytes).expect("自解自码");
    assert_eq!(
        got.fields, fields,
        "N 位也要原样解回（cookie 的 never_indexed 不能丢）"
    );
    assert_eq!(q.table().inserted(), 0, "解码这些段不得改动动态表");

    // 精确匹配 → Indexed(T=1, idx=17) = `d1`；只匹配名字 → `0101 0100` = `54`
    let one = Qpack::encode_section(&[field(":method", "GET")]);
    assert_eq!(one.bytes, hx("00 00 d1"));
    let two = Qpack::encode_section(&[field("content-length", "123")]);
    // 值只有 3 字节但它仍然会走 Huffman（'1''2''3' 的码更短），所以这里不钉死字节，
    // 只断言"名字走静态表名字引用 + 值能原样解回"
    let mut q2 = Qpack::new(0);
    assert_eq!(
        q2.decode_section(0, &two.bytes).expect("自解自码").fields,
        vec![field("content-length", "123")]
    );
}

#[test]
fn encoder_prefers_the_shortest_static_representation() {
    // (:status,200) 在静态表 index 25 → Indexed(T=1) = `1100_0000 | 25` = `d9`
    let hit = Qpack::encode_section(&[field(":status", "200")]);
    assert_eq!(hit.bytes, hx("00 00 d9"));
    // (:status,418) 不在表里 → 名字引用：`01 N=0 T=1 idx(4+)`，418 的索引 24 越过 4 位前缀
    // → 首字节填满 `5f`，余数 9 续一字节，再跟 8 位前缀的值
    let miss = Qpack::encode_section(&[field(":status", "418")]);
    assert_eq!(miss.bytes, hx("00 00 5f 09 03 34 31 38"));
    let mut q = Qpack::new(0);
    assert_eq!(
        q.decode_section(0, &miss.bytes).expect("自解自码").fields,
        vec![field(":status", "418")]
    );
}

// ------------------------------------------------------------------ 必须失败的路径

#[test]
fn huffman_encoded_strings_decode() {
    // RFC 7541 附录 C.4.1 的 Huffman 结果：名字 "www.example.com" 用 H=1 发出来。
    // `001 N=0 H=1` + 3 位长度前缀：12 越过 7，所以首字节 `2f` 后跟续字节 `05`
    // （余数 12-7=5），随后是 12 字节 Huffman 位流，值留空（H=0 len=0）
    let section = hx("00 00 2f 05 f1 e3 c2 e5 f2 3a 6b a0 ab 90 f4 ff 00");
    let fields = Qpack::new(0)
        .decode_section(0, &section)
        .expect("合法 Huffman 必须能解")
        .fields;
    assert_eq!(fields, vec![field("www.example.com", "")]);
}

#[test]
fn huffman_round_trips_through_the_encoder() {
    // 编码器只在 Huffman 更短时才用 H=1；长 ASCII 名值必然命中这条路径
    let fields = vec![
        field("x-custom-compressible-name", "a-value-that-is-long-enough"),
        field("x-another", "1234567890"),
    ];
    let enc = Qpack::encode_section(&fields);
    assert!(
        enc.bytes
            .iter()
            .skip(2)
            .any(|b| b & 0x08 != 0 || b & 0x80 != 0),
        "长字符串应当走 Huffman 分支"
    );
    let decoded = Qpack::new(0)
        .decode_section(0, &enc.bytes)
        .expect("自解自码")
        .fields;
    assert_eq!(decoded, fields);
}

#[test]
fn invalid_huffman_is_rejected_not_guessed() {
    // 名字 H=1、长度 4、内容是全 1：解到 EOS（RFC 7541 §5.2 禁止）→ 解压失败
    let e = Qpack::new(0)
        .decode_section(0, &hx("00 00 2c ff ff ff fc 00"))
        .expect_err("EOS 不得出现在字符串里");
    assert!(matches!(e, QpackError::HuffmanInvalid(_)));
    assert_eq!(e.code(), "QPACK_DECOMPRESSION_FAILED");

    // 值 H=1、长度 1、0x18 是 'a' 的码 + 非 1 填充 → 非法
    let e2 = Qpack::new(0)
        .decode_section(0, &hx("00 00 21 61 81 18"))
        .expect_err("非法填充必须报错");
    assert!(matches!(e2, QpackError::HuffmanInvalid(_)));
}

#[test]
fn static_index_out_of_range_is_decompression_failed() {
    // 1 T=1，索引 99（表长 99，最大合法是 98）
    let e = Qpack::new(0)
        .decode_section(0, &hx("00 00 ff 24"))
        .expect_err("越界索引必须报错");
    assert_eq!(e, QpackError::StaticIndexOutOfRange(99));
    assert_eq!(e.code(), "QPACK_DECOMPRESSION_FAILED");
}

#[test]
fn zero_max_capacity_rejects_dynamic_references() {
    // 容量上限 0 时，非零 Required Insert Count 是不可可能的（§3.2.3）
    let e = Qpack::new(0)
        .decode_section(4, &hx("03 81 10"))
        .expect_err("无动态表却被引用");
    assert_eq!(e, QpackError::DynamicTableDisabled);

    // 上限 0 时编码器也不许插表
    let e2 = Qpack::new(0)
        .apply_encoder_stream(&hx("c0 00"))
        .expect_err("容量还没设起来就插入");
    assert_eq!(e2.code(), "QPACK_ENCODER_STREAM_ERROR");
}

#[test]
fn capacity_above_the_advertised_max_is_encoder_stream_error() {
    let mut q = Qpack::new(128);
    let e = q
        .apply_encoder_stream(&hx("3f bd 01"))
        .expect_err("220 > 128");
    assert_eq!(
        e,
        QpackError::CapacityTooLarge {
            capacity: 220,
            max: 128
        }
    );
    assert_eq!(e.code(), "QPACK_ENCODER_STREAM_ERROR");
}

#[test]
fn negative_base_is_rejected() {
    // S=1 且 Delta Base(2) >= Required Insert Count(2) → Base 会是负数
    let mut q = Qpack::new(220);
    q.apply_encoder_stream(&hx("3f bd 01 c0 01 61 c1 01 62"))
        .expect("建立两条：:authority=a 与 :path=b");
    assert_eq!(q.table().len(), 2);
    let e = q.decode_section(0, &hx("03 82 10")).expect_err("非法 Base");
    assert_eq!(e, QpackError::NegativeBase);
    assert_eq!(e.code(), "QPACK_DECOMPRESSION_FAILED");
}

#[test]
fn entry_larger_than_capacity_is_an_error_not_a_silent_drop() {
    let mut q = Qpack::new(64);
    // `3f 21` = Set Capacity 64（'001' + 5 位前缀，64 越过 31 → 余数 33 续一字节）
    q.apply_encoder_stream(&hx("3f 21 45 6e 61 6d 65 31 01 76"))
        .expect("容量 64，插入 name5/value1（38 字节）可容纳");
    assert_eq!(q.table().len(), 1);

    // 名字 40 字节 + 值 10 字节 + 32 = 82 > 64
    let mut big = hx("3f 21 5f 09");
    big.extend_from_slice(&[b'n'; 40]);
    big.push(0x0a);
    big.extend_from_slice(&[b'v'; 10]);
    let e = q
        .apply_encoder_stream(&big)
        .expect_err("装不下的条目必须报错");
    assert_eq!(
        e,
        QpackError::EntryTooLarge {
            entry: 82,
            capacity: 64
        }
    );
    assert_eq!(q.table().len(), 1, "失败的插入不得半途改动表内容");
    assert_eq!(q.table().size(), 38);
}

#[test]
fn unacknowledged_references_block_eviction_until_the_ack_arrives() {
    // §2.1.1 + §3.2.2：还被未确认段引用的条目不可逐出。这不是理论问题——
    // 一旦允许逐出，后续段对同一索引的引用就会指向已被丢弃的条目。
    let mut q = Qpack::new(220);
    q.apply_encoder_stream(&hx("3f bd 01 \
         c0 0f 77 77 77 2e 65 78 61 6d 70 6c 65 2e 63 6f 6d \
         c1 0c 2f 73 61 6d 70 6c 65 2f 70 61 74 68"))
        .expect("B.2 建立两条");
    let got = q.decode_section(4, &hx("03 81 10 11")).expect("B.2 字段段");
    assert_eq!(got.referenced, vec![0, 1]);

    // 缩到 40 字节：两条都被未确认的段引用住，逐出必须停下（表暂时超容是规范允许的方向）
    q.apply_encoder_stream(&hx("3f 09")).expect("容量 40");
    assert_eq!(q.table().len(), 2, "未确认前不得逐出被引用条目");
    assert!(q.table().size() > 40);

    // ack 到达后引用释放，同样的缩容就能真的逐出
    q.apply_decoder_stream(&got.ack.expect("有 ack"), q.table().inserted())
        .expect("ack 可解");
    assert_eq!(q.pending_sections(), 0, "确认后必须释放引用");
    q.apply_encoder_stream(&hx("3f 09")).expect("再次容量 40");
    assert!(q.table().len() < 2, "释放后应当能逐出");
}

#[test]
fn stream_cancellation_also_releases_references() {
    let mut q = Qpack::new(220);
    q.apply_encoder_stream(&hx(
        "3f bd 01 c0 0f 7777772e6578616d706c652e636f6d c1 0c 2f73616d706c652f70617468",
    ))
    .expect("两条");
    let got = q.decode_section(4, &hx("03 81 10 11")).expect("段");
    assert_eq!(q.pending_sections(), 1);
    // `44` = Stream Cancellation(stream 4)：'01' + 6 位前缀
    let (acks, known) = q
        .apply_decoder_stream(&hx("44"), q.table().inserted())
        .expect("可解");
    assert_eq!((acks, known), (0, 0), "取消不是确认，不该计入 ack 数");
    assert_eq!(
        q.pending_sections(),
        0,
        "取消后引用必须释放，否则条目永远卡住"
    );
    let _ = got;
}

#[test]
fn dynamic_reference_to_missing_entry_is_an_error() {
    // post-Base 指向空表：必须报错，不能"跳过这个头部"继续解（那会让请求悄悄少一个头）
    let e = Qpack::new(64)
        .decode_section(0, &hx("00 00 08 00 00"))
        .unwrap_err();
    assert_eq!(e.code(), "QPACK_DECOMPRESSION_FAILED");
    // 索引语境混用检查：字段段的 rel 相对 Base，Base 为 0 时任何 rel 都非法
    let e2 = Qpack::new(64)
        .decode_section(0, &hx("00 00 c0 00"))
        .unwrap_err();
    assert!(
        matches!(e2, QpackError::DynamicIndexOutOfRange(0)),
        "实际 {e2:?}"
    );
}

#[test]
fn truncated_input_is_distinguishable_from_illegal_input() {
    // 只读到半个字符串：应当是"还没读完"，不能当成对端违规而关连接
    let e = Qpack::new(0)
        .decode_section(0, &hx("00 00 51 0b 2f 69"))
        .unwrap_err();
    assert!(matches!(e, QpackError::Truncated { .. }), "实际 {e:?}");
    let e2 = Qpack::new(0).decode_section(0, &[]).unwrap_err();
    assert!(matches!(e2, QpackError::Truncated { .. }));
}
