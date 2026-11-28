//! QUIC 传输参数（RFC 9000 §7.4、§18）的编解码与边界校验。
//!
//! 参数 ID 是 62 位变长整数，**未知 ID 必须忽略**（含 GREASE 保留形态），
//! 但"同一个 ID 出现两次"是 `TRANSPORT_PARAMETER_ERROR`——不是"后一个覆盖前一个"。
//! 每个参数的长度必须与它内部的变长整数正好对齐：参数值后面多出的字节同样报错。

use crate::varint::{self, VarInt};

pub mod id {
    pub const ORIGINAL_DESTINATION_CONNECTION_ID: u64 = 0x00;
    pub const MAX_IDLE_TIMEOUT: u64 = 0x01;
    pub const STATELESS_RESET_TOKEN: u64 = 0x02;
    pub const MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
    pub const INITIAL_MAX_DATA: u64 = 0x04;
    pub const INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
    pub const INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
    pub const INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
    pub const INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
    pub const INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
    pub const ACK_DELAY_EXPONENT: u64 = 0x0a;
    pub const MAX_ACK_DELAY: u64 = 0x0b;
    pub const DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
    pub const PREFERRED_ADDRESS: u64 = 0x0d;
    pub const ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
    pub const INITIAL_SOURCE_CONNECTION_ID: u64 = 0x0f;
    pub const RETRY_SOURCE_CONNECTION_ID: u64 = 0x10;
}

/// `ack_delay_exponent` 的上限（§18.2）。
pub const MAX_ACK_DELAY_EXPONENT: u64 = 20;
/// `max_ack_delay` 的上限：`2^14 - 1` 毫秒（§18.2）。
pub const MAX_MAX_ACK_DELAY: u64 = (1 << 14) - 1;
/// 有效载荷的最小声明值（§18.2）。
pub const MIN_MAX_UDP_PAYLOAD: u64 = 1200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportParams {
    pub max_idle_timeout: u64,
    pub stateless_reset_token: Option<[u8; 16]>,
    pub max_udp_payload_size: u64,
    pub initial_max_data: u64,
    pub initial_max_stream_data_bidi_local: u64,
    pub initial_max_stream_data_bidi_remote: u64,
    pub initial_max_stream_data_uni: u64,
    pub initial_max_streams_bidi: u64,
    pub initial_max_streams_uni: u64,
    pub ack_delay_exponent: u64,
    pub max_ack_delay: u64,
    pub disable_active_migration: bool,
    pub active_connection_id_limit: u64,
    pub initial_source_connection_id: Option<Vec<u8>>,
    pub retry_source_connection_id: Option<Vec<u8>>,
    pub original_destination_connection_id: Option<Vec<u8>>,
}

impl Default for TransportParams {
    /// 规范给的缺省值。注意 `max_udp_payload_size` 缺省是 65527，不是 1200。
    fn default() -> Self {
        TransportParams {
            max_idle_timeout: 0,
            stateless_reset_token: None,
            max_udp_payload_size: 65527,
            initial_max_data: 0,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_bidi_remote: 0,
            initial_max_stream_data_uni: 0,
            initial_max_streams_bidi: 0,
            initial_max_streams_uni: 0,
            ack_delay_exponent: 3,
            max_ack_delay: 25,
            disable_active_migration: false,
            active_connection_id_limit: 2,
            initial_source_connection_id: None,
            retry_source_connection_id: None,
            original_destination_connection_id: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TpError {
    Truncated,
    Duplicate(u64),
    /// 参数值内部有多余字节，或长度字段与实际不符。
    BadLength(&'static str),
    /// 超出规范允许的范围（如 `max_ack_delay > 2^14-1`）。
    OutOfRange(&'static str),
}

impl std::fmt::Display for TpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TpError::Truncated => write!(f, "传输参数不完整"),
            TpError::Duplicate(id) => write!(f, "传输参数 {id:#x} 重复出现"),
            TpError::BadLength(m) => write!(f, "传输参数长度错误: {m}"),
            TpError::OutOfRange(m) => write!(f, "传输参数取值越界: {m}"),
        }
    }
}

impl std::error::Error for TpError {}

impl TransportParams {
    /// 服务端的常用取值：给客户端留出可用的双向流与单向流窗口。
    pub fn server_defaults(
        initial_max_data: u64,
        stream_window: u64,
        max_streams: u64,
        source_cid: Vec<u8>,
    ) -> TransportParams {
        TransportParams {
            initial_max_data,
            initial_max_stream_data_bidi_local: stream_window,
            initial_max_stream_data_bidi_remote: stream_window,
            initial_max_stream_data_uni: stream_window,
            initial_max_streams_bidi: max_streams,
            initial_max_streams_uni: max_streams,
            initial_source_connection_id: Some(source_cid),
            ..Default::default()
        }
    }

    pub fn parse(buf: &[u8]) -> Result<TransportParams, TpError> {
        let mut out = TransportParams::default();
        let mut seen = std::collections::BTreeSet::new();
        let mut at = 0usize;
        while at < buf.len() {
            let (id, id_len) = read_var(buf, at)?;
            let id = id.get();
            at += id_len;
            let (len, len_len) = read_var(buf, at)?;
            let len = len.get() as usize;
            at += len_len;
            let body = buf.get(at..at + len).ok_or(TpError::Truncated)?;
            at += len;
            if !seen.insert(id) {
                return Err(TpError::Duplicate(id));
            }
            match id {
                id::MAX_IDLE_TIMEOUT => {
                    out.max_idle_timeout = read_only_var(body, "max_idle_timeout")?
                }
                id::STATELESS_RESET_TOKEN => {
                    if body.len() != 16 {
                        return Err(TpError::BadLength("stateless_reset_token 必须是 16 字节"));
                    }
                    let mut t = [0u8; 16];
                    t.copy_from_slice(body);
                    out.stateless_reset_token = Some(t);
                }
                id::MAX_UDP_PAYLOAD_SIZE => {
                    let v = read_only_var(body, "max_udp_payload_size")?;
                    if v < MIN_MAX_UDP_PAYLOAD {
                        return Err(TpError::OutOfRange("max_udp_payload_size 小于 1200"));
                    }
                    out.max_udp_payload_size = v;
                }
                id::INITIAL_MAX_DATA => {
                    out.initial_max_data = read_only_var(body, "initial_max_data")?
                }
                id::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
                    out.initial_max_stream_data_bidi_local =
                        read_only_var(body, "initial_max_stream_data_bidi_local")?
                }
                id::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                    out.initial_max_stream_data_bidi_remote =
                        read_only_var(body, "initial_max_stream_data_bidi_remote")?
                }
                id::INITIAL_MAX_STREAM_DATA_UNI => {
                    out.initial_max_stream_data_uni =
                        read_only_var(body, "initial_max_stream_data_uni")?
                }
                id::INITIAL_MAX_STREAMS_BIDI => {
                    out.initial_max_streams_bidi = read_only_var(body, "initial_max_streams_bidi")?
                }
                id::INITIAL_MAX_STREAMS_UNI => {
                    out.initial_max_streams_uni = read_only_var(body, "initial_max_streams_uni")?
                }
                id::ACK_DELAY_EXPONENT => {
                    let v = read_only_var(body, "ack_delay_exponent")?;
                    if v > MAX_ACK_DELAY_EXPONENT {
                        return Err(TpError::OutOfRange("ack_delay_exponent 超过 20"));
                    }
                    out.ack_delay_exponent = v;
                }
                id::MAX_ACK_DELAY => {
                    let v = read_only_var(body, "max_ack_delay")?;
                    if v > MAX_MAX_ACK_DELAY {
                        return Err(TpError::OutOfRange("max_ack_delay 超过 2^14-1"));
                    }
                    out.max_ack_delay = v;
                }
                id::DISABLE_ACTIVE_MIGRATION => {
                    if !body.is_empty() {
                        return Err(TpError::BadLength("disable_active_migration 必须为空"));
                    }
                    out.disable_active_migration = true;
                }
                id::ACTIVE_CONNECTION_ID_LIMIT => {
                    let v = read_only_var(body, "active_connection_id_limit")?;
                    if v < 2 {
                        return Err(TpError::OutOfRange("active_connection_id_limit 至少为 2"));
                    }
                    out.active_connection_id_limit = v;
                }
                id::INITIAL_SOURCE_CONNECTION_ID => {
                    if body.len() > 20 {
                        return Err(TpError::OutOfRange(
                            "initial_source_connection_id 超过 20 字节",
                        ));
                    }
                    out.initial_source_connection_id = Some(body.to_vec());
                }
                id::RETRY_SOURCE_CONNECTION_ID => {
                    if body.len() > 20 {
                        return Err(TpError::OutOfRange(
                            "retry_source_connection_id 超过 20 字节",
                        ));
                    }
                    out.retry_source_connection_id = Some(body.to_vec());
                }
                id::ORIGINAL_DESTINATION_CONNECTION_ID => {
                    if body.len() > 20 {
                        return Err(TpError::OutOfRange(
                            "original_destination_connection_id 超过 20 字节",
                        ));
                    }
                    out.original_destination_connection_id = Some(body.to_vec());
                }
                id::PREFERRED_ADDRESS => {
                    // 首版不支持连接迁移的备用地址；收到就忽略内容（长度已校验）
                }
                _ => {
                    // 未知/保留（含 GREASE `0x1f*N+0x21`）：规范要求忽略
                }
            }
        }
        Ok(out)
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        put_var_param(out, id::MAX_IDLE_TIMEOUT, self.max_idle_timeout);
        if let Some(t) = self.stateless_reset_token {
            put_raw_param(out, id::STATELESS_RESET_TOKEN, &t);
        }
        put_var_param(out, id::MAX_UDP_PAYLOAD_SIZE, self.max_udp_payload_size);
        put_var_param(out, id::INITIAL_MAX_DATA, self.initial_max_data);
        put_var_param(
            out,
            id::INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
            self.initial_max_stream_data_bidi_local,
        );
        put_var_param(
            out,
            id::INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
            self.initial_max_stream_data_bidi_remote,
        );
        put_var_param(
            out,
            id::INITIAL_MAX_STREAM_DATA_UNI,
            self.initial_max_stream_data_uni,
        );
        put_var_param(
            out,
            id::INITIAL_MAX_STREAMS_BIDI,
            self.initial_max_streams_bidi,
        );
        put_var_param(
            out,
            id::INITIAL_MAX_STREAMS_UNI,
            self.initial_max_streams_uni,
        );
        put_var_param(out, id::ACK_DELAY_EXPONENT, self.ack_delay_exponent);
        put_var_param(out, id::MAX_ACK_DELAY, self.max_ack_delay);
        if self.disable_active_migration {
            put_raw_param(out, id::DISABLE_ACTIVE_MIGRATION, &[]);
        }
        put_var_param(
            out,
            id::ACTIVE_CONNECTION_ID_LIMIT,
            self.active_connection_id_limit,
        );
        if let Some(c) = &self.initial_source_connection_id {
            put_raw_param(out, id::INITIAL_SOURCE_CONNECTION_ID, c);
        }
        if let Some(c) = &self.retry_source_connection_id {
            put_raw_param(out, id::RETRY_SOURCE_CONNECTION_ID, c);
        }
        if let Some(c) = &self.original_destination_connection_id {
            put_raw_param(out, id::ORIGINAL_DESTINATION_CONNECTION_ID, c);
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }
}

fn put_var_param(out: &mut Vec<u8>, id: u64, value: u64) {
    VarInt::new(id).expect("ID 已登记").write_to(out);
    let v = VarInt::new(value).expect("调用方保证值在 62 位内");
    VarInt::new(v.encoded_len() as u64)
        .expect("长度")
        .write_to(out);
    v.write_to(out);
}

fn put_raw_param(out: &mut Vec<u8>, id: u64, value: &[u8]) {
    VarInt::new(id).expect("ID 已登记").write_to(out);
    VarInt::new(value.len() as u64).expect("长度").write_to(out);
    out.extend_from_slice(value);
}

fn read_var(buf: &[u8], at: usize) -> Result<(VarInt, usize), TpError> {
    varint::read(buf, at).map_err(|e| match e {
        varint::VarIntError::Truncated { .. } => TpError::Truncated,
        _ => TpError::BadLength("变长整数非法"),
    })
}

/// 读一个"参数值必须正好是一个变长整数"的字段。
fn read_only_var(body: &[u8], name: &'static str) -> Result<u64, TpError> {
    let (v, used) = varint::read(body, 0).map_err(|_| TpError::BadLength(name))?;
    if used != body.len() {
        return Err(TpError::BadLength(name));
    }
    Ok(v.get())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_preserves_all_fields() {
        let tp = TransportParams {
            max_idle_timeout: 30000,
            stateless_reset_token: Some([7u8; 16]),
            max_udp_payload_size: 1472,
            initial_max_data: 1 << 20,
            initial_max_stream_data_bidi_local: 4096,
            initial_max_stream_data_bidi_remote: 8192,
            initial_max_stream_data_uni: 2048,
            initial_max_streams_bidi: 100,
            initial_max_streams_uni: 50,
            ack_delay_exponent: 4,
            max_ack_delay: 100,
            disable_active_migration: true,
            active_connection_id_limit: 4,
            initial_source_connection_id: Some(b"scid".to_vec()),
            retry_source_connection_id: None,
            original_destination_connection_id: Some(b"odcid".to_vec()),
        };
        let bytes = tp.to_bytes();
        assert_eq!(TransportParams::parse(&bytes).unwrap(), tp);
    }

    #[test]
    fn defaults_match_the_rfc() {
        let tp = TransportParams::parse(&[]).unwrap();
        assert_eq!(tp.max_udp_payload_size, 65527);
        assert_eq!(tp.ack_delay_exponent, 3);
        assert_eq!(tp.max_ack_delay, 25);
        assert_eq!(tp.active_connection_id_limit, 2);
    }

    #[test]
    fn duplicate_parameter_is_rejected() {
        let mut b = Vec::new();
        put_var_param(&mut b, id::INITIAL_MAX_DATA, 1);
        put_var_param(&mut b, id::INITIAL_MAX_DATA, 2);
        assert_eq!(
            TransportParams::parse(&b).unwrap_err(),
            TpError::Duplicate(id::INITIAL_MAX_DATA)
        );
    }

    #[test]
    fn out_of_range_values_are_rejected() {
        for (id, value, want) in [
            (id::MAX_ACK_DELAY, MAX_MAX_ACK_DELAY + 1, "max_ack_delay"),
            (id::ACK_DELAY_EXPONENT, 21, "ack_delay_exponent"),
            (
                id::ACTIVE_CONNECTION_ID_LIMIT,
                1,
                "active_connection_id_limit",
            ),
            (id::MAX_UDP_PAYLOAD_SIZE, 1199, "max_udp_payload_size"),
        ] {
            let mut b = Vec::new();
            put_var_param(&mut b, id, value);
            assert!(
                matches!(TransportParams::parse(&b).unwrap_err(), TpError::OutOfRange(m) if m.contains(want)),
                "参数 {id:#x} 应当被拒绝"
            );
        }
    }

    #[test]
    fn unknown_ids_are_ignored_including_grease() {
        let mut b = Vec::new();
        // GREASE 形态：0x1f * N + 0x21
        put_var_param(&mut b, 0x1f * 3 + 0x21, 99);
        put_var_param(&mut b, 0x1234, 1);
        assert_eq!(
            TransportParams::parse(&b).unwrap(),
            TransportParams::default()
        );
    }

    #[test]
    fn trailing_bytes_inside_a_parameter_are_rejected() {
        let mut b = Vec::new();
        VarInt::new(id::INITIAL_MAX_DATA).unwrap().write_to(&mut b);
        // 长度 2，但值只有 1 个变长整数 + 多余字节
        VarInt::new(2).unwrap().write_to(&mut b);
        b.extend_from_slice(&[0x01, 0xff]);
        assert!(matches!(
            TransportParams::parse(&b).unwrap_err(),
            TpError::BadLength("initial_max_data")
        ));
    }
}
