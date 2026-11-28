//! stream upstream 分组与负载均衡。
//!
//! 对齐 nginx `stream { upstream { server ...; least_conn; ip_hash; hash ...; } }`：
//! - `weight` / `backup` / `down` / `max_conns` 的语义与 http 侧一致；
//! - 默认平滑加权轮询（smooth weighted round robin）；
//! - `least_conn` 按"连接数 / 权重"比较，和 nginx 的交叉乘法等价；
//! - `ip_hash` 取 IPv4 前三段的 CRC32（IPv6 用完整地址），与 nginx 同口径；
//! - `hash <var>` 使用整键 CRC32 后取模总权重；
//! - 被动健康检查：连接失败累计到 `max_fails` 后，冷却 `fail_timeout`。
//!
//! 与 nginx 的差异：没有主动健康检查、没有 `zone` 共享内存、`slow_start` 未实现；
//! `weight` 上限按 nginx 文档限制在 1..=1000。

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use xorevia_core::error::{AppError, Result};
use xorevia_core::util::addr::normalize_mapped;

/// 单台 upstream。
#[derive(Clone, Debug)]
pub struct ServerSpec {
    addr: String,
    weight: u32,
    backup: bool,
    down: bool,
    max_conns: usize,
    max_fails: Option<u32>,
    fail_timeout: Option<Duration>,
}

impl ServerSpec {
    /// `server 127.0.0.1:9000;`
    pub fn new(addr: impl Into<String>) -> ServerSpec {
        ServerSpec {
            addr: addr.into(),
            weight: 1,
            backup: false,
            down: false,
            max_conns: 0,
            max_fails: None,
            fail_timeout: None,
        }
    }

    /// `weight=N;`
    pub fn weight(mut self, weight: u32) -> ServerSpec {
        self.weight = weight;
        self
    }

    /// `backup;` 仅在主组全部不可用时启用。
    pub fn backup(mut self) -> ServerSpec {
        self.backup = true;
        self
    }

    /// `down;` 永久摘除。
    pub fn down(mut self) -> ServerSpec {
        self.down = true;
        self
    }

    /// `max_conns=N;` 0 = 不限。
    pub fn max_conns(mut self, max: usize) -> ServerSpec {
        self.max_conns = max;
        self
    }

    /// `max_fails=N;`（默认继承 upstream 级配置）
    pub fn max_fails(mut self, max_fails: u32) -> ServerSpec {
        self.max_fails = Some(max_fails);
        self
    }

    /// `fail_timeout=10s;`（默认继承 upstream 级配置）
    pub fn fail_timeout(mut self, timeout: Duration) -> ServerSpec {
        self.fail_timeout = Some(timeout);
        self
    }

    pub fn address(&self) -> &str {
        &self.addr
    }

    pub fn is_backup(&self) -> bool {
        self.backup
    }

    pub fn is_down(&self) -> bool {
        self.down
    }
}

/// 均衡策略。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Algorithm {
    /// 默认：平滑加权轮询
    RoundRobin,
    /// `least_conn`
    LeastConn,
    /// `ip_hash`
    IpHash,
    /// `hash <变量>`
    Hash(HashKey),
}

/// `hash` 的取值来源，在 pick 时求值。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HashKey {
    /// `$remote_addr`（前三段）
    RemoteAddr,
    /// `$ssl_preread_server_name`
    Sni,
    /// 常量键（测试/固定分流用）
    Value(String),
}

impl HashKey {
    fn evaluate(&self, peer: SocketAddr, sni: Option<&str>) -> Option<String> {
        match self {
            HashKey::RemoteAddr => Some(ip_hash_key(peer.ip())),
            HashKey::Sni => sni.map(str::to_string),
            HashKey::Value(v) => Some(v.clone()),
        }
    }
}

#[derive(Debug, Clone)]
struct ServerState {
    current_weight: i64,
    active: usize,
    fails: u32,
    down_until: Option<Instant>,
}

#[derive(Debug)]
struct Inner {
    name: String,
    servers: Vec<ServerSpec>,
    states: Mutex<Vec<ServerState>>,
    algorithm: Algorithm,
    max_fails: u32,
    fail_timeout: Duration,
}

impl Clone for Inner {
    fn clone(&self) -> Inner {
        Inner {
            name: self.name.clone(),
            servers: self.servers.clone(),
            states: Mutex::new(
                self.states
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone(),
            ),
            algorithm: self.algorithm.clone(),
            max_fails: self.max_fails,
            fail_timeout: self.fail_timeout,
        }
    }
}

/// upstream 分组（克隆只递增引用计数，可跨 listener 共享状态）。
#[derive(Clone, Debug)]
pub struct Upstream {
    inner: Arc<Inner>,
}

impl Upstream {
    /// `upstream backend { ... }`
    pub fn new(name: impl Into<String>) -> Upstream {
        Upstream {
            inner: Arc::new(Inner {
                name: name.into(),
                servers: Vec::new(),
                states: Mutex::new(Vec::new()),
                algorithm: Algorithm::RoundRobin,
                max_fails: 1,
                fail_timeout: Duration::from_secs(10),
            }),
        }
    }

    /// 单机 `proxy_pass host:port;` 的等价物。
    pub fn single(addr: impl Into<String>) -> Upstream {
        Upstream::new("proxy_pass").server(ServerSpec::new(addr))
    }

    /// 追加一台 server（构建器风格；与 `with_server` 等价）。
    pub fn server(self, spec: ServerSpec) -> Upstream {
        self.with_server(spec)
    }

    pub fn name(&self) -> &str {
        &self.inner.name
    }

    /// 追加一台 server（构建期调用）。
    pub fn with_server(mut self, spec: ServerSpec) -> Upstream {
        let inner = Arc::make_mut(&mut self.inner);
        inner
            .states
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(ServerState {
                current_weight: 0,
                active: 0,
                fails: 0,
                down_until: None,
            });
        inner.servers.push(spec);
        self
    }

    pub fn with_servers(mut self, specs: impl IntoIterator<Item = ServerSpec>) -> Upstream {
        for spec in specs {
            self = self.with_server(spec);
        }
        self
    }

    pub fn algorithm(mut self, algorithm: Algorithm) -> Upstream {
        Arc::make_mut(&mut self.inner).algorithm = algorithm;
        self
    }

    pub fn max_fails(mut self, max_fails: u32) -> Upstream {
        Arc::make_mut(&mut self.inner).max_fails = max_fails;
        self
    }

    pub fn fail_timeout(mut self, timeout: Duration) -> Upstream {
        Arc::make_mut(&mut self.inner).fail_timeout = timeout;
        self
    }

    pub fn validation(&self) -> Result<()> {
        if self.inner.servers.is_empty() {
            return Err(AppError::Internal(format!(
                "upstream {} 没有任何 server",
                self.inner.name
            )));
        }
        for spec in &self.inner.servers {
            if spec.addr.trim().is_empty() {
                return Err(AppError::Internal("upstream server 地址为空".into()));
            }
            if !(1..=1000).contains(&spec.weight) {
                return Err(AppError::Internal(format!(
                    "upstream server {} 的 weight 必须在 1..=1000（当前 {}）",
                    spec.addr, spec.weight
                )));
            }
            if spec.max_conns > 0 && spec.weight == 0 {
                return Err(AppError::Internal("max_conns 与 weight 组合非法".into()));
            }
        }
        if matches!(self.inner.algorithm, Algorithm::Hash(_)) && self.inner.max_fails == 0 {
            // nginx 允许 0，但 0 会让所有失败都立刻摘除；保持显式提示
        }
        Ok(())
    }

    /// 选一台可用 server；`None` = 无可用节点（stream 侧映射为 502/503）。
    pub fn pick(&self, peer: SocketAddr, sni: Option<&str>) -> Option<Pick> {
        let key = match &self.inner.algorithm {
            Algorithm::Hash(k) => k.evaluate(peer, sni),
            Algorithm::IpHash => Some(ip_hash_key(peer.ip())),
            _ => None,
        };

        let mut states = self
            .inner
            .states
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let now = Instant::now();
        for state in states.iter_mut() {
            if let Some(until) = state.down_until
                && until <= now
            {
                state.down_until = None;
                state.fails = 0;
            }
        }

        let servers = &self.inner.servers;
        let primary_available =
            (0..servers.len()).any(|i| !servers[i].backup && usable(i, servers, &states));
        let use_backup = !primary_available;

        let pool: Vec<usize> = (0..servers.len())
            .filter(|&i| servers[i].backup == use_backup && usable(i, servers, &states))
            .collect();
        if pool.is_empty() {
            return None;
        }

        let index = match &self.inner.algorithm {
            Algorithm::RoundRobin => smooth_round_robin(&pool, servers, &mut states),
            Algorithm::LeastConn => least_conn(&pool, servers, &mut states),
            Algorithm::IpHash | Algorithm::Hash(_) => hash_pick(key.as_deref(), &pool, servers),
        };

        states[index].active += 1;
        Some(Pick {
            inner: self.inner.clone(),
            index,
        })
    }

    pub fn active_conns(&self, index: usize) -> usize {
        self.inner
            .states
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(index)
            .map(|s| s.active)
            .unwrap_or(0)
    }

    pub fn total_active(&self) -> usize {
        self.inner
            .states
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|s| s.active)
            .sum()
    }

    pub fn servers(&self) -> &[ServerSpec] {
        &self.inner.servers
    }

    fn note_failure(&self, index: usize) {
        let mut states = self.inner.states.lock().unwrap_or_else(|p| p.into_inner());
        let Some(state) = states.get_mut(index) else {
            return;
        };
        let spec = &self.inner.servers[index];
        let max_fails = spec.max_fails.unwrap_or(self.inner.max_fails);
        state.fails = state.fails.saturating_add(1);
        if max_fails > 0 && state.fails >= max_fails {
            let timeout = spec.fail_timeout.unwrap_or(self.inner.fail_timeout);
            state.down_until = Some(Instant::now() + timeout);
            state.fails = 0;
        }
    }

    fn note_success(&self, index: usize) {
        let mut states = self.inner.states.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(state) = states.get_mut(index) {
            state.fails = 0;
        }
    }
}

/// 一次 pick 的租约；持有期间计入 `max_conns`，Drop 归还。
pub struct Pick {
    inner: Arc<Inner>,
    index: usize,
}

impl Pick {
    pub fn address(&self) -> &str {
        &self.inner.servers[self.index].addr
    }

    pub fn index(&self) -> usize {
        self.index
    }

    /// 连接/建会话失败 → 记一次被动失败。
    pub fn fail(&self) {
        Upstream {
            inner: self.inner.clone(),
        }
        .note_failure(self.index);
    }

    /// 成功建立连接 → 清空失败计数。
    pub fn succeed(&self) {
        Upstream {
            inner: self.inner.clone(),
        }
        .note_success(self.index);
    }
}

impl Drop for Pick {
    fn drop(&mut self) {
        let mut states = self.inner.states.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(state) = states.get_mut(self.index) {
            state.active = state.active.saturating_sub(1);
        }
    }
}

fn usable(index: usize, servers: &[ServerSpec], states: &[ServerState]) -> bool {
    let spec = &servers[index];
    let state = &states[index];
    if spec.down || state.down_until.is_some() {
        return false;
    }
    spec.max_conns == 0 || state.active < spec.max_conns
}

fn smooth_round_robin(pool: &[usize], servers: &[ServerSpec], states: &mut [ServerState]) -> usize {
    let mut total = 0i64;
    for &i in pool {
        states[i].current_weight += servers[i].weight as i64;
        total += servers[i].weight as i64;
    }
    let mut best = pool[0];
    for &i in pool {
        if states[i].current_weight > states[best].current_weight {
            best = i;
        }
    }
    states[best].current_weight -= total;
    best
}

fn least_conn(pool: &[usize], servers: &[ServerSpec], states: &mut [ServerState]) -> usize {
    let mut best = pool[0];
    for &i in pool.iter().skip(1) {
        // nginx: peer->conns * best->weight < best->conns * peer->weight
        let lhs = states[i].active as u64 * servers[best].weight as u64;
        let rhs = states[best].active as u64 * servers[i].weight as u64;
        if lhs < rhs || (lhs == rhs && servers[i].weight > servers[best].weight) {
            best = i;
        }
    }
    best
}

fn hash_pick(key: Option<&str>, pool: &[usize], servers: &[ServerSpec]) -> usize {
    let Some(key) = key else {
        return pool[0];
    };
    let total: u64 = pool.iter().map(|&i| servers[i].weight as u64).sum();
    if total == 0 {
        return pool[0];
    }
    let mut w = crc32(key.as_bytes()) as u64 % total;
    for &i in pool {
        let weight = servers[i].weight as u64;
        if w < weight {
            return i;
        }
        w -= weight;
    }
    pool[pool.len() - 1]
}

/// IPv4 取前三段；IPv6 取完整地址（与 nginx `ip_hash` 一致）。
pub fn ip_hash_key(ip: IpAddr) -> String {
    match normalize_mapped(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => v6.to_string(),
    }
}

/// zlib/nginx 同款 CRC32（IEEE 多项式）。
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn peer(ip: &str) -> SocketAddr {
        SocketAddr::new(ip.parse().unwrap(), 12345)
    }

    fn group(specs: Vec<ServerSpec>) -> Upstream {
        Upstream::new("t").with_servers(specs)
    }

    #[test]
    fn weighted_round_robin_matches_nginx_ratio() {
        let up = group(vec![
            ServerSpec::new("a:1").weight(2),
            ServerSpec::new("b:1").weight(1),
        ]);
        let mut counts = [0usize; 2];
        for _ in 0..6 {
            let pick = up.pick(peer("127.0.0.1"), None).unwrap();
            counts[pick.index()] += 1;
        }
        assert_eq!(counts, [4, 2], "2:1 权重应得到 4:2");
    }

    #[test]
    fn backup_only_when_primary_unavailable() {
        let up = group(vec![
            ServerSpec::new("primary:1").max_conns(1),
            ServerSpec::new("backup:1").backup(),
        ]);
        let first = up.pick(peer("127.0.0.1"), None).unwrap();
        assert_eq!(first.address(), "primary:1");
        let second = up.pick(peer("127.0.0.1"), None).unwrap();
        assert_eq!(second.address(), "backup:1", "主组满员后落到 backup");
    }

    #[test]
    fn down_server_is_skipped() {
        let up = group(vec![ServerSpec::new("a:1").down(), ServerSpec::new("b:1")]);
        for _ in 0..4 {
            assert_eq!(up.pick(peer("127.0.0.1"), None).unwrap().address(), "b:1");
        }
    }

    #[test]
    fn all_down_yields_none() {
        let up = group(vec![ServerSpec::new("a:1").down()]);
        assert!(up.pick(peer("127.0.0.1"), None).is_none());
    }

    #[test]
    fn max_conns_is_respected_and_released_on_drop() {
        let up = group(vec![
            ServerSpec::new("a:1").max_conns(1),
            ServerSpec::new("b:1").max_conns(1),
        ]);
        let a = up.pick(peer("127.0.0.1"), None).unwrap();
        let _b = up.pick(peer("127.0.0.1"), None).unwrap();
        assert!(up.pick(peer("127.0.0.1"), None).is_none());
        drop(a);
        assert!(up.pick(peer("127.0.0.1"), None).is_some());
    }

    #[test]
    fn least_conn_prefers_idle_server() {
        let up = group(vec![ServerSpec::new("busy:1"), ServerSpec::new("idle:1")])
            .algorithm(Algorithm::LeastConn);
        let hold = up.pick(peer("127.0.0.1"), None).unwrap();
        // 第一台被占住后，下一次必须选空闲那台
        let next = up.pick(peer("127.0.0.1"), None).unwrap();
        assert_ne!(hold.address(), next.address());
        assert_eq!(up.active_conns(hold.index()), 1);
    }

    #[test]
    fn ip_hash_is_stable_for_same_prefix() {
        let up = group(vec![
            ServerSpec::new("a:1"),
            ServerSpec::new("b:1"),
            ServerSpec::new("c:1"),
        ])
        .algorithm(Algorithm::IpHash);
        let p1 = peer("203.0.113.1");
        let first = up.pick(p1, None).unwrap().address().to_string();
        for _ in 0..5 {
            assert_eq!(up.pick(p1, None).unwrap().address(), first);
        }
        // 前三段相同、末段不同 → 同桶
        assert_eq!(
            up.pick(peer("203.0.113.99"), None).unwrap().address(),
            first
        );
    }

    #[test]
    fn hash_uses_sni_key() {
        let up = group(vec![
            ServerSpec::new("a:1"),
            ServerSpec::new("b:1"),
            ServerSpec::new("c:1"),
        ])
        .algorithm(Algorithm::Hash(HashKey::Sni));
        let a = up.pick(peer("127.0.0.1"), Some("api.example.com")).unwrap();
        let same = up.pick(peer("127.0.0.1"), Some("api.example.com")).unwrap();
        assert_eq!(a.address(), same.address());
    }

    #[test]
    fn failure_marks_server_down_for_fail_timeout() {
        let up = group(vec![
            ServerSpec::new("bad:1")
                .max_fails(2)
                .fail_timeout(Duration::from_millis(200)),
            ServerSpec::new("good:1")
                .max_fails(2)
                .fail_timeout(Duration::from_millis(200)),
        ]);
        // 轮询若干次，累计 bad 的失败直到达到 max_fails（平滑 RR 不保证连续命中）
        let mut bad_failures = 0;
        for _ in 0..20 {
            let pick = up.pick(peer("127.0.0.1"), None).unwrap();
            if pick.address() == "bad:1" {
                pick.fail();
                bad_failures += 1;
                if bad_failures >= 2 {
                    break;
                }
            } else {
                pick.succeed();
            }
        }
        assert_eq!(bad_failures, 2, "bad 应累计两次失败");
        // 冷却期内 bad 不再被选
        for _ in 0..6 {
            assert_eq!(
                up.pick(peer("127.0.0.1"), None).unwrap().address(),
                "good:1"
            );
        }
    }

    #[test]
    fn ip_hash_key_uses_prefix_for_v4_only() {
        assert_eq!(
            ip_hash_key(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
            "10.1.2"
        );
        assert_eq!(
            ip_hash_key("::ffff:10.1.2.3".parse().unwrap()),
            "10.1.2",
            "v4-mapped 必须归一"
        );
        assert!(ip_hash_key("2001:db8::1".parse().unwrap()).contains("2001:db8"));
    }

    #[test]
    fn crc32_matches_reference_vectors() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn invalid_weight_is_rejected() {
        let up = group(vec![ServerSpec::new("a:1").weight(0)]);
        assert!(up.validation().is_err());
        let up = group(vec![ServerSpec::new("a:1").weight(1001)]);
        assert!(up.validation().is_err());
        let up = Upstream::new("empty");
        assert!(up.validation().is_err());
    }
}
