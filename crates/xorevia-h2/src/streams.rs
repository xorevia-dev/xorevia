//! 流状态机与流控窗口（RFC 9113 §5.1 / §5.2 / §6.9）。
//!
//! 本模块只有状态与账本，不做 IO，也不决定"发哪个帧"：出错时返回
//! [`Violation`]，由连接循环翻译成 `RST_STREAM`（流级）或 `GOAWAY`（连接级）。
//! 这样"该重置一条流还是该关整条连接"的判断只写在一处，便于和 nginx 对齐。
//!
//! 与 nginx 的对应关系：
//! - 已关闭/不存在的流：对端再发 `DATA`/`HEADERS` → `STREAM_CLOSED`；
//!   对端再发 `WINDOW_UPDATE`/`RST_STREAM` → 静默忽略（nginx 也不当错误）。
//! - 并发流达到上限：新流直接 `REFUSED_STREAM`，并且**不建流**（客户端可重试）。
//! - `PRIORITY` 不参与调度：nginx 只校验长度后丢弃，本模块不消费任何优先级状态。
//! - 流控计数包含 `DATA` 帧的填充字节（RFC 9113 §6.9.1），所以调用方传**整帧负载长度**。

use std::collections::BTreeMap;

use crate::frame::code;

/// 2^31-1：所有窗口的上限。
pub const MAX_WINDOW: i64 = 0x7fff_ffff;

/// 服务器视角的流状态。`Idle`/`Closed` 不入表，因此这里只保留三个"活着"的状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// 双向都还能发帧。
    Open,
    /// 我方已发 `END_STREAM`，仍可接收对端数据。
    HalfClosedLocal,
    /// 对端已发 `END_STREAM`，仍可向我方发送响应。
    HalfClosedRemote,
}

impl State {
    /// 还能接收对端帧（DATA/HEADERS）。
    pub fn can_recv(self) -> bool {
        matches!(self, State::Open | State::HalfClosedLocal)
    }

    /// 还能向对端发帧。
    pub fn can_send(self) -> bool {
        matches!(self, State::Open | State::HalfClosedRemote)
    }

    fn recv_end_stream(self) -> Option<State> {
        match self {
            State::Open => Some(State::HalfClosedRemote),
            State::HalfClosedLocal => None, // 两边都结束了 → 关闭（从表里移除）
            State::HalfClosedRemote => Some(State::HalfClosedRemote), // 重复 END_STREAM 不合法，调用方已拦
        }
    }

    fn send_end_stream(self) -> Option<State> {
        match self {
            State::Open => Some(State::HalfClosedLocal),
            State::HalfClosedRemote => None, // 两边都结束了 → 关闭
            State::HalfClosedLocal => Some(State::HalfClosedLocal),
        }
    }
}

/// 协议违规：决定连接循环该发 `RST_STREAM` 还是 `GOAWAY`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    /// 连接级错误（`GOAWAY`）。
    Connection(u32),
    /// 流级错误（`RST_STREAM`），参数是 `(流 ID, 错误码)`。
    Stream(u32, u32),
}

impl Violation {
    pub fn code(self) -> u32 {
        match self {
            Violation::Connection(c) | Violation::Stream(_, c) => c,
        }
    }

    pub fn is_connection(self) -> bool {
        matches!(self, Violation::Connection(_))
    }

    pub fn stream_id(self) -> u32 {
        match self {
            Violation::Stream(id, _) => id,
            Violation::Connection(_) => 0,
        }
    }
}

/// 一条活着的流：状态 + 收发窗口。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stream {
    pub id: u32,
    pub state: State,
    /// 还能从对端接收多少字节（流级）。
    pub recv_window: i64,
    /// 还能向对端发送多少字节（流级）；可能因 `SETTINGS` 下调而为负。
    pub send_window: i64,
    /// h2c 升级来的流：请求头已经由 HTTP/1.1 收过，再收到 HEADERS 即协议错误。
    pub upgraded: bool,
}

/// 连接级窗口账本 + 流表。
#[derive(Debug)]
pub struct Streams {
    live: BTreeMap<u32, Stream>,
    /// 对端已使用过的最大流 ID（客户端流为奇数）。
    last_peer_id: u32,
    /// 已收到并处理的 `GOAWAY`：`(last_stream_id, error_code)`。
    peer_goaway: Option<(u32, u32)>,
    max_concurrent: u32,
    initial_recv: i64,
    initial_send: i64,
    /// 连接级接收窗口（初始固定 65535，只能靠 `WINDOW_UPDATE` 增加）。
    conn_recv: i64,
    /// 连接级接收窗口的上限（回补目标）。
    conn_recv_target: i64,
    /// 连接级发送窗口（对端 `WINDOW_UPDATE` 增加）。
    conn_send: i64,
}

impl Streams {
    /// `initial_recv` 是我方通告的 `SETTINGS_INITIAL_WINDOW_SIZE`；
    /// `initial_send` 是对端通告的初始窗口（未收到 `SETTINGS` 前为 65535）。
    pub fn new(max_concurrent: u32, initial_recv: u32, initial_send: u32) -> Streams {
        let conn_recv_target = 65_535;
        Streams {
            live: BTreeMap::new(),
            last_peer_id: 0,
            peer_goaway: None,
            max_concurrent,
            initial_recv: initial_recv as i64,
            initial_send: initial_send as i64,
            conn_recv: conn_recv_target,
            conn_recv_target,
            conn_send: initial_send as i64,
        }
    }

    pub fn len(&self) -> usize {
        self.live.len()
    }

    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    pub fn get(&self, id: u32) -> Option<&Stream> {
        self.live.get(&id)
    }

    pub fn last_peer_id(&self) -> u32 {
        self.last_peer_id
    }

    pub fn peer_goaway(&self) -> Option<(u32, u32)> {
        self.peer_goaway
    }

    pub fn conn_recv_remaining(&self) -> i64 {
        self.conn_recv
    }

    pub fn conn_send_remaining(&self) -> i64 {
        self.conn_send
    }

    pub fn max_concurrent(&self) -> u32 {
        self.max_concurrent
    }

    pub fn set_max_concurrent(&mut self, n: u32) {
        self.max_concurrent = n;
    }

    /// h2c 升级：HTTP/1.1 请求已占用流 1，头部已处理完毕，后续 DATA 仍可能到来。
    /// 这是**唯一**允许"跳过 idle 直接建流"的入口。
    pub fn open_upgraded(&mut self, id: u32, end_stream: bool) -> Result<(), Violation> {
        if id == 0 || id.is_multiple_of(2) {
            return Err(Violation::Connection(code::PROTOCOL_ERROR));
        }
        self.last_peer_id = self.last_peer_id.max(id);
        let state = if end_stream {
            State::HalfClosedRemote
        } else {
            State::Open
        };
        let mut stream = self.new_stream(id, state);
        stream.upgraded = true;
        if !end_stream {
            self.live.insert(id, stream);
        }
        Ok(())
    }

    fn new_stream(&self, id: u32, state: State) -> Stream {
        Stream {
            id,
            state,
            recv_window: self.initial_recv,
            send_window: self.initial_send,
            upgraded: false,
        }
    }

    /// 处理 `HEADERS`（新请求或尾部）。
    ///
    /// - 新流：校验奇数 ID、单调递增、并发上限；
    /// - 已有流：只允许作为 **trailers**，且必须带 `END_STREAM`（RFC 9113 §8.1）；
    /// - 已关闭/未开启的旧 ID：`STREAM_CLOSED`。
    pub fn recv_headers(&mut self, id: u32, end_stream: bool) -> Result<(), Violation> {
        if id == 0 || id.is_multiple_of(2) {
            return Err(Violation::Connection(code::PROTOCOL_ERROR));
        }
        if self.live.contains_key(&id) {
            let (state, upgraded) = {
                let s = self.live.get(&id).unwrap();
                (s.state, s.upgraded)
            };
            if upgraded {
                // 升级请求已经由 HTTP/1.1 完整收过，h2 侧再发 HEADERS 无处安放
                return Err(Violation::Stream(id, code::PROTOCOL_ERROR));
            }
            if !state.can_recv() {
                return Err(Violation::Stream(id, code::STREAM_CLOSED));
            }
            if !end_stream {
                // 请求头已经在前面收完，再来的 HEADERS 只能是 trailers，必须结束流
                return Err(Violation::Stream(id, code::PROTOCOL_ERROR));
            }
            self.end_remote(id);
            return Ok(());
        }
        if id <= self.last_peer_id {
            return Err(Violation::Stream(id, code::STREAM_CLOSED));
        }
        self.last_peer_id = id;
        if self.peer_goaway.is_some() {
            return Err(Violation::Stream(id, code::REFUSED_STREAM));
        }
        if self.live.len() as u32 >= self.max_concurrent {
            // 不建流：客户端看到 REFUSED_STREAM 可以安全重试
            return Err(Violation::Stream(id, code::REFUSED_STREAM));
        }
        let state = if end_stream {
            State::HalfClosedRemote
        } else {
            State::Open
        };
        self.live.insert(id, self.new_stream(id, state));
        Ok(())
    }

    /// 处理 `DATA`。`frame_len` 是**整帧负载长度**（含填充）。
    pub fn recv_data(
        &mut self,
        id: u32,
        frame_len: u32,
        end_stream: bool,
    ) -> Result<(), Violation> {
        let Some(s) = self.live.get_mut(&id) else {
            return Err(if id <= self.last_peer_id {
                Violation::Stream(id, code::STREAM_CLOSED)
            } else {
                Violation::Stream(id, code::PROTOCOL_ERROR)
            });
        };
        if !s.state.can_recv() {
            return Err(Violation::Stream(id, code::STREAM_CLOSED));
        }
        let n = frame_len as i64;
        if self.conn_recv < n {
            return Err(Violation::Connection(code::FLOW_CONTROL_ERROR));
        }
        if s.recv_window < n {
            return Err(Violation::Stream(id, code::FLOW_CONTROL_ERROR));
        }
        self.conn_recv -= n;
        s.recv_window -= n;
        if end_stream {
            self.end_remote(id);
        }
        Ok(())
    }

    /// 对端结束发送：`Open → HalfClosedRemote`，半关（本地）则整条流关闭并出表。
    fn end_remote(&mut self, id: u32) {
        let close = match self.live.get(&id) {
            Some(s) => match s.state.recv_end_stream() {
                Some(next) => {
                    self.live.get_mut(&id).unwrap().state = next;
                    false
                }
                None => true,
            },
            None => false,
        };
        if close {
            self.live.remove(&id);
        }
    }

    /// 数据已消费：把连接级/流级接收窗口补回目标值，返回需要发给对端的增量。
    ///
    /// 返回 `None` 表示该流已关闭，只需补连接级窗口。
    pub fn replenish_recv(&mut self, id: u32) -> (u32, Option<u32>) {
        let conn_inc = (self.conn_recv_target - self.conn_recv).max(0) as u32;
        self.conn_recv += conn_inc as i64;
        let stream_inc = self.live.get_mut(&id).map(|s| {
            let inc = (self.initial_recv - s.recv_window).max(0) as u32;
            s.recv_window += inc as i64;
            inc
        });
        (conn_inc, stream_inc)
    }

    /// 处理 `WINDOW_UPDATE`。流 0 是连接级。
    pub fn recv_window_update(&mut self, id: u32, increment: u32) -> Result<(), Violation> {
        let inc = increment as i64;
        if id == 0 {
            self.conn_send += inc;
            if self.conn_send > MAX_WINDOW {
                return Err(Violation::Connection(code::FLOW_CONTROL_ERROR));
            }
            return Ok(());
        }
        if let Some(s) = self.live.get_mut(&id) {
            s.send_window += inc;
            if s.send_window > MAX_WINDOW {
                return Err(Violation::Stream(id, code::FLOW_CONTROL_ERROR));
            }
            return Ok(());
        }
        if id <= self.last_peer_id {
            // 已关闭的流：忽略（客户端可能在 END_STREAM 之后才收到我们的数据）
            return Ok(());
        }
        // idle 流上的 WINDOW_UPDATE 是连接错误
        Err(Violation::Connection(code::PROTOCOL_ERROR))
    }

    /// 处理 `RST_STREAM`。
    pub fn recv_rst(&mut self, id: u32) -> Result<(), Violation> {
        if id == 0 {
            return Err(Violation::Connection(code::PROTOCOL_ERROR));
        }
        if self.live.remove(&id).is_some() {
            return Ok(());
        }
        if id <= self.last_peer_id {
            return Ok(()); // 已关闭：幂等忽略
        }
        // idle 流上的 RST_STREAM 是连接错误
        Err(Violation::Connection(code::PROTOCOL_ERROR))
    }

    /// 我方发出 `END_STREAM` 后调用。
    pub fn send_end(&mut self, id: u32) {
        if let Some(s) = self.live.get_mut(&id) {
            match s.state.send_end_stream() {
                Some(next) => s.state = next,
                None => {
                    self.live.remove(&id);
                }
            }
        }
    }

    /// 当前可发送字节数：连接窗口与流窗口取小，负窗口按 0 处理。
    pub fn send_allowance(&self, id: u32) -> i64 {
        let stream = self.live.get(&id).map(|s| s.send_window).unwrap_or(0);
        self.conn_send.min(stream).max(0)
    }

    /// 实际发送 `n` 字节后扣减窗口。
    pub fn take_send(&mut self, id: u32, n: usize) -> i64 {
        let n = n as i64;
        if let Some(s) = self.live.get_mut(&id) {
            s.send_window -= n;
        }
        self.conn_send -= n;
        self.conn_send
            .min(self.live.get(&id).map(|s| s.send_window).unwrap_or(0))
    }

    /// 对端 `SETTINGS_INITIAL_WINDOW_SIZE` 变化：所有活流同步平移。
    /// 允许出现负窗口（RFC 9113 §6.9.2），但超过上限即连接错误。
    pub fn apply_initial_send_window(&mut self, new: u32) -> Result<(), Violation> {
        let delta = new as i64 - self.initial_send;
        for s in self.live.values_mut() {
            s.send_window += delta;
            if s.send_window > MAX_WINDOW {
                return Err(Violation::Connection(code::FLOW_CONTROL_ERROR));
            }
        }
        self.initial_send = new as i64;
        Ok(())
    }

    /// 记录对端的 `GOAWAY`；此后再来的新流一律 `REFUSED_STREAM`。
    pub fn on_peer_goaway(&mut self, last_stream_id: u32, error_code: u32) {
        self.peer_goaway = Some((last_stream_id, error_code));
    }

    /// 对端 `GOAWAY` 声明未处理的流（ID 大于 `last_stream_id`）直接作废。
    pub fn drop_streams_above(&mut self, last_stream_id: u32) {
        self.live.retain(|id, _| *id <= last_stream_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn streams() -> Streams {
        Streams::new(100, 65_535, 65_535)
    }

    #[test]
    fn new_streams_must_be_odd_and_monotonic() {
        let mut s = streams();
        assert_eq!(
            s.recv_headers(2, false),
            Err(Violation::Connection(code::PROTOCOL_ERROR)),
            "客户端流必须是奇数"
        );
        assert_eq!(
            s.recv_headers(0, false),
            Err(Violation::Connection(code::PROTOCOL_ERROR))
        );
        assert!(s.recv_headers(1, false).is_ok());
        assert_eq!(
            s.recv_headers(1, false),
            Err(Violation::Stream(1, code::PROTOCOL_ERROR)),
            "同一流上的第二个非尾部 HEADERS 非法"
        );
        assert!(s.recv_headers(3, false).is_ok());
        s.recv_rst(1).unwrap();
        assert_eq!(
            s.recv_headers(1, true),
            Err(Violation::Stream(1, code::STREAM_CLOSED)),
            "旧 ID 不能再开新流"
        );
    }

    #[test]
    fn end_stream_moves_through_half_closed_states() {
        let mut s = streams();
        s.recv_headers(1, false).unwrap();
        assert_eq!(s.get(1).unwrap().state, State::Open);
        s.recv_data(1, 10, true).unwrap();
        assert_eq!(
            s.get(1).unwrap().state,
            State::HalfClosedRemote,
            "对端结束后我方仍可发响应"
        );
        s.send_end(1);
        assert!(s.get(1).is_none(), "双向都结束即关闭并出表");
    }

    #[test]
    fn trailers_must_end_the_stream() {
        let mut s = streams();
        s.recv_headers(1, false).unwrap();
        assert!(
            s.recv_headers(1, true).is_ok(),
            "trailers 带 END_STREAM 合法"
        );
        assert_eq!(s.get(1).unwrap().state, State::HalfClosedRemote);
    }

    #[test]
    fn data_after_end_stream_is_stream_closed() {
        let mut s = streams();
        s.recv_headers(1, true).unwrap(); // 空请求体
        assert_eq!(
            s.recv_data(1, 5, false),
            Err(Violation::Stream(1, code::STREAM_CLOSED))
        );
    }

    #[test]
    fn concurrency_limit_refuses_new_streams_without_creating_them() {
        let mut s = Streams::new(1, 65_535, 65_535);
        s.recv_headers(1, false).unwrap();
        assert_eq!(
            s.recv_headers(3, false),
            Err(Violation::Stream(3, code::REFUSED_STREAM)),
            "超限必须 REFUSED_STREAM（可重试），而不是 PROTOCOL_ERROR"
        );
        assert_eq!(s.len(), 1, "被拒绝的流不得建表");
        assert_eq!(s.last_peer_id(), 3);
    }

    #[test]
    fn receive_flow_control_is_counted_per_connection_and_per_stream() {
        let mut s = Streams::new(10, 65_535, 65_535);
        s.recv_headers(1, false).unwrap();
        s.recv_data(1, 40_000, false).unwrap();
        assert_eq!(s.conn_recv_remaining(), 65_535 - 40_000);
        assert_eq!(s.get(1).unwrap().recv_window, 65_535 - 40_000);
        // 连接窗口只剩 25_535：再收 30_000 必须先判连接级（否则其它流也被饿死）
        assert_eq!(
            s.recv_data(1, 30_000, false),
            Err(Violation::Connection(code::FLOW_CONTROL_ERROR)),
            "连接窗口耗尽必须关连接"
        );
    }

    #[test]
    fn consumed_data_is_replenished_with_window_updates() {
        let mut s = Streams::new(10, 65_535, 65_535);
        s.recv_headers(1, false).unwrap();
        s.recv_data(1, 1000, false).unwrap();
        let (conn, stream) = s.replenish_recv(1);
        assert_eq!(conn, 1000);
        assert_eq!(stream, Some(1000));
        assert_eq!(s.conn_recv_remaining(), 65_535);
        assert_eq!(s.get(1).unwrap().recv_window, 65_535);
    }

    #[test]
    fn send_windows_shrink_and_window_updates_grow_them() {
        let mut s = Streams::new(10, 65_535, 65_535);
        s.recv_headers(1, false).unwrap();
        assert_eq!(s.send_allowance(1), 65_535);
        s.take_send(1, 20_000);
        assert_eq!(s.send_allowance(1), 45_535);
        s.recv_window_update(1, 20_000).unwrap();
        assert_eq!(
            s.send_allowance(1),
            45_535,
            "只补流窗口不够：连接窗口仍然是瓶颈"
        );
        s.recv_window_update(0, 20_000).unwrap();
        assert_eq!(s.send_allowance(1), 65_535);
        s.recv_window_update(0, 1000).unwrap();
        assert_eq!(s.conn_send_remaining(), 66_535);
    }

    #[test]
    fn window_update_overflow_is_flow_control_error() {
        let mut s = streams();
        s.recv_headers(1, false).unwrap();
        assert_eq!(
            s.recv_window_update(0, 0x7fff_ffff),
            Err(Violation::Connection(code::FLOW_CONTROL_ERROR))
        );
        assert_eq!(
            s.recv_window_update(1, 0x7fff_ffff),
            Err(Violation::Stream(1, code::FLOW_CONTROL_ERROR))
        );
    }

    #[test]
    fn window_update_on_closed_stream_is_ignored_but_idle_is_fatal() {
        let mut s = streams();
        s.recv_headers(1, true).unwrap();
        s.send_end(1);
        assert!(s.get(1).is_none());
        assert!(
            s.recv_window_update(1, 100).is_ok(),
            "已关闭流上的 WINDOW_UPDATE 必须忽略"
        );
        assert_eq!(
            s.recv_window_update(5, 100),
            Err(Violation::Connection(code::PROTOCOL_ERROR)),
            "idle 流上的 WINDOW_UPDATE 是连接错误"
        );
    }

    #[test]
    fn rst_on_idle_is_fatal_but_on_closed_is_idempotent() {
        let mut s = streams();
        assert_eq!(
            s.recv_rst(3),
            Err(Violation::Connection(code::PROTOCOL_ERROR))
        );
        s.recv_headers(1, false).unwrap();
        s.recv_rst(1).unwrap();
        assert!(s.get(1).is_none(), "RST_STREAM 后流立即关闭");
        assert!(s.recv_rst(1).is_ok(), "重复 RST 必须被忽略");
    }

    #[test]
    fn settings_initial_window_change_shifts_all_live_streams() {
        let mut s = Streams::new(10, 65_535, 65_535);
        s.recv_headers(1, false).unwrap();
        s.take_send(1, 50_000);
        assert_eq!(s.send_allowance(1), 15_535);
        s.apply_initial_send_window(16_384).unwrap();
        assert_eq!(
            s.get(1).unwrap().send_window,
            -33_616,
            "窗口可以暂时为负（RFC 9113 §6.9.2）"
        );
        assert_eq!(
            s.send_allowance(1),
            0,
            "负窗口对外表现为 0（等 WINDOW_UPDATE 再继续）"
        );
        s.apply_initial_send_window(65_535).unwrap();
        assert_eq!(s.send_allowance(1), 15_535);
    }

    #[test]
    fn goaway_refuses_new_streams_and_drops_unprocessed_ones() {
        let mut s = streams();
        s.recv_headers(1, false).unwrap();
        s.recv_headers(3, false).unwrap();
        s.on_peer_goaway(1, code::NO_ERROR);
        s.drop_streams_above(1);
        assert!(s.get(1).is_some(), "last_stream_id 以内的流保留");
        assert!(s.get(3).is_none(), "大于 last_stream_id 的流作废");
        assert_eq!(
            s.recv_headers(5, false),
            Err(Violation::Stream(5, code::REFUSED_STREAM))
        );
    }

    #[test]
    fn upgrade_opens_stream_one_without_idle_handshake() {
        let mut s = streams();
        s.open_upgraded(1, false).unwrap();
        assert_eq!(s.get(1).unwrap().state, State::Open);
        assert_eq!(s.last_peer_id(), 1);
        assert_eq!(
            s.recv_headers(1, true),
            Err(Violation::Stream(1, code::PROTOCOL_ERROR)),
            "升级请求的头部已由 HTTP/1.1 处理，不能再收 HEADERS"
        );
    }
}
