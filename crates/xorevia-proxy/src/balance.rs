//! 多上游选择：平滑加权轮询 + 被动摘除 + 探活接口。
//!
//! 用 Nginx 的 smooth weighted round-robin：每轮把 `weight` 加到各节点的累加器上，
//! 取最大者并把总量从它身上减掉。这样权重 5/1/1 的三个上游会得到 `a a b a c a a`
//! 这种**分散**的次序，而不是先连着打五次 `a` —— 后者会让 `a` 在短时间内被自己压垮。
//!
//! 被动摘除（`max_failures` 次连续失败 → 冷却 `fail_timeout`）与主动探活分开：
//! 前者由真实流量的错误驱动，后者由 `Proxy::spawn_prober` 驱动，两者都只改
//! `down_until` 这一个状态位，所以不会出现"两套互相打架的健康判定"。

use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::chash::ConsistentRing;
use crate::error::ProxyError;
use crate::origin::Origin;

/// 上游选择算法（对齐 nginx 的 `upstream` 块）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    /// 平滑加权轮询（nginx 默认）。
    RoundRobin,
    /// 最少连接（nginx `least_conn`）：按 `in-flight / weight` 最小者，
    /// 全部空闲时用轮询次序决胜，避免"永远打第一台"。
    LeastConn,
    /// 键哈希（nginx `ip_hash` / `hash $key`）：同一个键恒定同一台上游。
    /// 键由调用方按 [`HashKey`] 计算；键为空时与 nginx 一样哈希空串（落点固定，
    /// 这是 `hash` 模块的既有语义，不是本项目新增的取舍）。
    Hash,
    /// 一致性哈希（nginx `hash $key consistent`，ketama 口径）：
    /// 加/减一台上游时**只有少量键**改投别的上游，其余保持不动。
    ///
    /// 与 [`Algorithm::Hash`] 的区别在后者是"权重取模"：上游列表一变，
    /// **几乎所有键**都会重新分布——对会话亲和、缓存命中是灾难。
    ConsistentHash,
}

impl Algorithm {
    /// 该算法是否需要请求侧的键。
    pub fn needs_key(self) -> bool {
        matches!(self, Algorithm::Hash | Algorithm::ConsistentHash)
    }
}

/// [`Algorithm::Hash`] 的键来源（nginx 里写 `hash $remote_addr` / `hash $uri` / `hash $http_x_key`）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum HashKey {
    /// 客户端地址：IPv4 取前三段（nginx `ip_hash` 的"class C"口径），IPv6 取整个地址。
    #[default]
    ClientIp,
    /// 请求路径（不含查询串，与 `$uri` 一致）。
    Uri,
    /// 任意请求头（`Header("x-key")` 对应 `hash $http_x_key`）。
    Header(String),
}

/// 均衡与摘除策略。
#[derive(Clone, Debug)]
pub struct BalancePolicy {
    /// 连续失败多少次判死。
    pub max_failures: u32,
    /// 判死后冷却多久重新参与轮询。
    pub fail_timeout: Duration,
    /// 所有上游都被摘除时，是否仍然按权重轮询（fail-open）。
    ///
    /// `true`：全摘除时照常发起请求（一次抖动不会把服务打成整段 503，Nginx 实际行为）；
    /// `false`：全摘除直接 503，让上游的故障明确暴露给客户端。
    pub use_all_when_everyone_down: bool,
    /// 选择算法。
    pub algorithm: Algorithm,
    /// `Algorithm::Hash` 的键来源（其它算法忽略）。
    pub hash_key: HashKey,
    /// 每个上游允许的并发连接数上限（nginx `max_conns`；`0` = 不限）。
    ///
    /// 达到上限的上游会被**跳过**（选下一台），而不是排队等待——nginx 开源版
    /// 就是这个行为（`queue` 等待队列是 nginx Plus 的功能）。
    /// 全部上游都满了 → 503（`ProxyError::NoUpstream`）。
    pub max_conns: u32,
}

impl Default for BalancePolicy {
    fn default() -> BalancePolicy {
        BalancePolicy {
            max_failures: 3,
            fail_timeout: Duration::from_secs(10),
            use_all_when_everyone_down: true,
            algorithm: Algorithm::RoundRobin,
            hash_key: HashKey::ClientIp,
            max_conns: 0,
        }
    }
}

/// 一个上游节点及其运行时状态。
#[derive(Clone, Debug)]
pub struct Server {
    pub origin: Origin,
    pub weight: u32,
    /// 会话 ID（nginx 的 `sid` = `md5(地址)` 的十六进制），供 `sticky cookie` 用。
    pub sid: crate::sticky::ServerId,
    current: i64,
    /// 在途请求数（`least_conn` 的唯一依据；由 [`Pick`] 的 Drop 归还）
    active: u64,
    /// 该上游允许的**并发连接数**上限（nginx `max_conns`；`0` = 不限）。
    ///
    /// 注意口径：nginx 的 `max_conns` 限的是**到上游的连接数**（含池里的空闲连接），
    /// 不是"在途请求数"。这里用 `active`（在途请求）近似——空闲连接数由连接池
    /// 单独管，两者不是一回事，差异写在 14 §4 的缺口列里。
    max_conns: u32,
    failures: u32,
    down_until: Option<Instant>,
    /// 逐台 `max_fails`（缺省回落组级策略）。
    max_failures: u32,
    /// 逐台 `fail_timeout`（缺省回落组级策略）。
    fail_timeout: Duration,
    /// nginx `server ... backup`：主组全部不可用时才启用。
    backup: bool,
    /// nginx `server ... down`：永久停用（不是临时冷却，探活也不能把它救回来）。
    disabled: bool,
}

impl Server {
    fn live(&self, now: Instant) -> bool {
        if self.disabled {
            return false;
        }
        match self.down_until {
            None => true,
            Some(until) => until <= now,
        }
    }

    /// 是否已达到并发连接上限（nginx `max_conns`；`0` = 不限）。
    fn saturated(&self) -> bool {
        self.max_conns > 0 && self.active >= self.max_conns as u64
    }
}

/// 上游健康快照（诊断端点与管理面板用）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerStatus {
    pub url: String,
    pub weight: u32,
    pub failures: u32,
    pub down: bool,
    /// 当前在途请求数（`least_conn` 的观测值）。
    pub active: u64,
    /// 并发连接数上限（nginx `max_conns`；`0` = 不限）。
    pub max_conns: u32,
    /// 是否是备用组（nginx `server ... backup`）。
    pub backup: bool,
    /// 是否被配置永久停用（nginx `server ... down`）。
    pub disabled: bool,
}

/// 上游集合与轮询状态。
#[derive(Debug)]
pub struct Balancer {
    servers: Mutex<Vec<Server>>,
    policy: BalancePolicy,
    /// 会话亲和（nginx `sticky cookie`）：按客户端带来的 ID 直接选中某台。
    ///
    /// `None` = 不启用；启用后 `pick_sticky(id)` 优先按 ID 选，
    /// 找不到（或那台不可用）时退回正常选路。
    sticky: Option<crate::sticky::StickyCookie>,
    /// 一致性哈希环（`hash $key consistent`）。
    ///
    /// 与 `servers` 分开存：环**只依赖上游地址与权重**，不随健康状态变化——
    /// 上游被摘除时是"从候选池里排除"，而不是"把环重算一遍"（重算会把
    /// 所有键重新洗一遍，`consistent` 的意义就没了）。
    ring: ConsistentRing,
}

impl Balancer {
    /// 由 `(Origin, weight)` 列表构造；空列表是配置错误。
    pub fn new(origins: Vec<(Origin, u32)>, policy: BalancePolicy) -> Result<Balancer, ProxyError> {
        if origins.is_empty() {
            return Err(ProxyError::BadOrigin("至少需要一个上游".into()));
        }
        let servers: Vec<Server> = origins
            .into_iter()
            .map(|(o, w)| Server {
                sid: crate::sticky::ServerId::of_address(&o.url()),
                origin: o,
                weight: w.max(1),
                current: 0,
                active: 0,
                max_conns: policy.max_conns,
                failures: 0,
                down_until: None,
                max_failures: policy.max_failures,
                fail_timeout: policy.fail_timeout,
                backup: false,
                disabled: false,
            })
            .collect();
        // 环上的标识用 nginx 的服务器串形式：`host` 或 `host:port`
        // （端口等于协议默认端口时不写端口，与 nginx 省略端口的写法一致）
        let targets: Vec<(u32, usize, String)> = servers
            .iter()
            .enumerate()
            .map(|(i, s)| (s.weight, i, ring_target(&s.origin)))
            .collect();
        let ring = ConsistentRing::build(&targets);
        Ok(Balancer {
            servers: Mutex::new(servers),
            policy,
            sticky: None,
            ring,
        })
    }

    pub fn policy(&self) -> BalancePolicy {
        self.policy.clone()
    }

    /// 应用逐台健康参数（`max_conns` / `max_fails` / `fail_timeout`，下标与 `urls()` 同序）。
    ///
    /// 未出现在列表里的上游沿用组级策略；nginx 的 `max_fails=0`（永不摘除）没有
    /// 对应旋钮，配置层已拒绝。
    pub fn with_server_health(self, settings: &[(usize, Option<u32>, u32, Duration)]) -> Balancer {
        {
            let mut guard = self.servers.lock().unwrap_or_else(|p| p.into_inner());
            for &(i, max_conns, max_failures, fail_timeout) in settings {
                if let Some(s) = guard.get_mut(i) {
                    if let Some(n) = max_conns {
                        s.max_conns = n;
                    }
                    s.max_failures = max_failures.max(1);
                    s.fail_timeout = fail_timeout;
                }
            }
        }
        self
    }

    /// 应用 nginx `server` 的 `backup` / `down` 标记（按下标，与 `urls()` 同序）。
    ///
    /// `down` 是**配置级永久停用**：被动摘除与主动探活都不能把它重新放回候选池；
    /// 它仍然占一个下标，`$upstream_addr` 与实际路由都不受影响。
    /// `backup` 只在**主组全部不可用**时启用；备用节点不进入一致性哈希环
    /// （否则常规流量会被哈希到备机，与 nginx 的 `backup` 语义相反）。
    pub fn with_server_flags(mut self, backup: &[usize], down: &[usize]) -> Balancer {
        {
            let mut guard = self.servers.lock().unwrap_or_else(|p| p.into_inner());
            for &i in backup {
                if let Some(s) = guard.get_mut(i) {
                    s.backup = true;
                }
            }
            for &i in down {
                if let Some(s) = guard.get_mut(i) {
                    s.disabled = true;
                }
            }
            // 备用节点移出环后，环上的 server 下标仍是真实下标（`build` 显式收 index）
            let targets: Vec<(u32, usize, String)> = guard
                .iter()
                .enumerate()
                .filter(|(_, s)| !s.backup)
                .map(|(i, s)| (s.weight, i, ring_target(&s.origin)))
                .collect();
            self.ring = ConsistentRing::build(&targets);
        }
        self
    }

    /// 开启会话亲和（nginx `sticky cookie`）。
    pub fn with_sticky(mut self, sticky: crate::sticky::StickyCookie) -> Balancer {
        self.sticky = Some(sticky);
        self
    }

    /// 会话亲和配置（`None` = 未启用）。
    pub fn sticky(&self) -> Option<&crate::sticky::StickyCookie> {
        self.sticky.as_ref()
    }

    /// 按会话 ID 选中某台上游（nginx `sticky cookie` 的查找）。
    ///
    /// 返回 `None` 表示"这个 ID 不认识"或"那台现在不可用"——
    /// 调用方应当**回退到正常选路**并清掉客户端带来的陈旧 Cookie。
    pub fn pick_sticky(&self, id: &str, now: Instant) -> Option<Pick<'_>> {
        let mut guard = self.lock();
        Self::revive(&mut guard, now);
        let index = guard
            .iter()
            .position(|s| s.sid.as_str() == id && s.live(now) && !s.saturated())?;
        // 备机只在主组全部不可用时才接受会话亲和；否则陈旧 Cookie 会把流量
        // 钉在一台本该闲置的备机上。
        if guard[index].backup
            && guard
                .iter()
                .any(|s| !s.backup && s.live(now) && !s.saturated())
        {
            return None;
        }
        guard[index].active += 1;
        drop(guard);
        Some(Pick {
            balancer: self,
            index,
        })
    }

    /// 某个上游的会话 ID（`sticky cookie` 的写入值）。
    pub fn server_id(&self, index: usize) -> Option<crate::sticky::ServerId> {
        self.lock().get(index).map(|s| s.sid.clone())
    }

    /// 选出一个上游并占住一个在途名额。
    ///
    /// 返回的 [`Pick`] 在 Drop 时归还在途计数（`least_conn` 依赖它）；调用方
    /// 只需让它活到本次上游交互结束。`key` 仅在 [`Algorithm::Hash`] 下参与判定，
    /// 其它算法忽略它。
    pub fn pick(&self, now: Instant, key: Option<&str>) -> Option<Pick<'_>> {
        let mut guard = self.servers.lock().unwrap_or_else(|p| p.into_inner());
        Self::revive(&mut guard, now);
        // `max_conns`：达到上限的上游**跳过**（nginx 开源版行为，不是排队）
        let live: Vec<usize> = (0..guard.len()).filter(|i| guard[*i].live(now)).collect();
        let usable: Vec<usize> = live
            .iter()
            .copied()
            .filter(|i| !guard[*i].saturated())
            .collect();
        // nginx `server ... backup`：主组还有可用节点时**绝不**把流量送到备机；
        // 主组全部不可用（摘除/配置 down/被 max_conns 挡住）才整组切到备用。
        let primary: Vec<usize> = usable
            .iter()
            .copied()
            .filter(|i| !guard[*i].backup)
            .collect();
        let backup: Vec<usize> = usable
            .iter()
            .copied()
            .filter(|i| guard[*i].backup)
            .collect();
        // fail-open 只在"上游全被摘除"时生效；**全被 `max_conns` 挡住不能兜底**——
        // 兜底等于无视运维设的上限，把压力原样推回上游（nginx 这里直接
        // `no live upstreams`）。配置级 `down` 的节点任何情况下都不参与兜底。
        let pool = if !primary.is_empty() {
            primary
        } else if !backup.is_empty() {
            backup
        } else if live.is_empty() && self.policy.use_all_when_everyone_down {
            (0..guard.len())
                .filter(|i| !guard[*i].disabled)
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        if pool.is_empty() {
            return None;
        }
        let chosen = match self.policy.algorithm {
            Algorithm::LeastConn => {
                // 与轮询同一套累加器：全空闲时它就是"下一台"，有负载时负载优先。
                // **减掉的是总权重**（不是自己的权重）：否则累加器只增不减，长跑之后
                // 平局的决胜会永久偏向同一台（不再是轮询），还会把 i64 慢慢推高。
                let total: i64 = pool.iter().map(|i| guard[*i].weight as i64).sum();
                for &i in &pool {
                    guard[i].current += guard[i].weight as i64;
                }
                let mut best = pool[0];
                for &i in pool.iter().skip(1) {
                    if Self::less_loaded(&guard[i], &guard[best]) {
                        best = i;
                    }
                }
                guard[best].current -= total;
                best
            }
            Algorithm::Hash => {
                // nginx 的普通 `hash $key`（不带 `consistent`）：
                //   hash = (crc32(KEY) >> 16) & 0x7fff
                //   acc += hash
                //   w = acc % total_weight，然后逐台按权重扣减
                // 落点与 nginx 一致（见 `nginx_plain_hash_matches_nginx_exactly`）。
                //
                // nginx 的两个前提在这里同样成立：键为空、或只有一台上游时，
                // 它**退回轮询**（`ngx_http_upstream_get_hash_peer` 的入口判定）。
                let key = key.unwrap_or("");
                if key.is_empty() || guard.len() < 2 {
                    let total: i64 = pool.iter().map(|i| guard[*i].weight as i64).sum();
                    for &i in &pool {
                        guard[i].current += guard[i].weight as i64;
                    }
                    let mut best = pool[0];
                    for &i in pool.iter().skip(1) {
                        if guard[i].current > guard[best].current {
                            best = i;
                        }
                    }
                    guard[best].current -= total;
                    best
                } else {
                    let total: u64 = pool.iter().map(|i| guard[*i].weight as u64).sum();
                    let acc = ((crc32(key.as_bytes()) >> 16) & 0x7fff) as u64;
                    let mut slot = acc % total.max(1);
                    let mut chosen = *pool.last().expect("pool 非空");
                    for &i in &pool {
                        let weight = guard[i].weight as u64;
                        if slot < weight {
                            chosen = i;
                            break;
                        }
                        slot -= weight;
                    }
                    chosen
                }
            }
            Algorithm::ConsistentHash => {
                // 环上的落点按**上游下标**给出；要把它映射回本轮的候选池
                // （被摘除的节点不在池里），再顺延到池内第一个可用节点。
                match self
                    .ring
                    .locate(key.unwrap_or(""))
                    .and_then(|point| self.ring.server_at(point))
                {
                    Some(server) => {
                        // 落点不在候选池（那台被摘除了）：顺时针往后找第一个在池里的
                        // ——与 nginx "peer 不可用就往下顺延" 的行为一致
                        let mut chosen = None;
                        for offset in 0..guard.len() {
                            let candidate = (server + offset) % guard.len();
                            if pool.contains(&candidate) {
                                chosen = Some(candidate);
                                break;
                            }
                        }
                        chosen.unwrap_or(pool[0])
                    }
                    None => {
                        // 环为空（所有上游权重都是 0）：退化成轮询，总比不选强
                        let total: i64 = pool.iter().map(|i| guard[*i].weight as i64).sum();
                        for &i in &pool {
                            guard[i].current += guard[i].weight as i64;
                        }
                        let mut best = pool[0];
                        for &i in pool.iter().skip(1) {
                            if guard[i].current > guard[best].current {
                                best = i;
                            }
                        }
                        guard[best].current -= total;
                        best
                    }
                }
            }
            Algorithm::RoundRobin => {
                let total: i64 = pool.iter().map(|i| guard[*i].weight as i64).sum();
                let mut best: Option<usize> = None;
                for &i in &pool {
                    guard[i].current += guard[i].weight as i64;
                    match best {
                        None => best = Some(i),
                        Some(b) if guard[i].current > guard[b].current => best = Some(i),
                        _ => {}
                    }
                }
                let chosen = best.expect("pool 非空时必然选出节点");
                guard[chosen].current -= total;
                chosen
            }
        };
        guard[chosen].active += 1;
        drop(guard);
        Some(Pick {
            balancer: self,
            index: chosen,
        })
    }

    /// `least_conn` 的比较：`active1 / weight1 < active2 / weight2`，交叉相乘避免浮点；
    /// 比值相等时用轮询累加器决胜（`current` 大的先发）。
    fn less_loaded(a: &Server, b: &Server) -> bool {
        let left = a.active.saturating_mul(b.weight as u64);
        let right = b.active.saturating_mul(a.weight as u64);
        if left != right {
            return left < right;
        }
        a.current > b.current
    }

    /// 归还一个在途名额（`Pick` 的 Drop 调它；重复调用不会把计数减成负数）。
    fn release(&self, index: usize) {
        let mut guard = self.lock();
        if let Some(server) = guard.get_mut(index) {
            server.active = server.active.saturating_sub(1);
        }
    }

    /// 请求成功：失败计数归零，摘除标记解除。
    pub fn note_success(&self, index: usize) {
        let mut guard = self.lock();
        if let Some(s) = guard.get_mut(index) {
            s.failures = 0;
            s.down_until = None;
        }
    }

    /// 请求失败：累计到阈值就进入冷却。
    pub fn note_failure(&self, index: usize, now: Instant) {
        let mut guard = self.lock();
        if let Some(s) = guard.get_mut(index) {
            s.failures += 1;
            if s.failures >= s.max_failures {
                s.down_until = Some(now + s.fail_timeout);
            }
        }
    }

    /// 主动探活写入健康结论。
    pub fn set_healthy(&self, index: usize, healthy: bool, now: Instant) {
        let mut guard = self.lock();
        if let Some(s) = guard.get_mut(index) {
            if healthy {
                s.failures = 0;
                s.down_until = None;
            } else {
                s.down_until = Some(now + s.fail_timeout);
            }
        }
    }

    /// 取某个下标的上游（`None` = 下标越界）。
    pub fn origin(&self, index: usize) -> Option<Origin> {
        self.lock().get(index).map(|s| s.origin.clone())
    }

    /// 选不出上游时的原因（`pick` 返回 `None` 才有意义）。
    ///
    /// "全被摘除"与"全达到 `max_conns`"是两回事：前者是上游坏了，后者是上游
    /// 忙不过来。nginx 两者都报 `no live upstreams`（502），Xorevia 的 503 口径见
    /// [`crate::error::ProxyError::NoUpstream`]。
    pub fn exhaustion(&self, now: Instant) -> Option<Exhaustion> {
        let guard = self.lock();
        if guard.is_empty() {
            return Some(Exhaustion::AllDown);
        }
        if guard.iter().any(|s| s.live(now) && !s.saturated()) {
            return None;
        }
        if guard.iter().any(|s| s.live(now)) {
            Some(Exhaustion::AllSaturated)
        } else {
            Some(Exhaustion::AllDown)
        }
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 上游地址（顺序与下标一致）。
    pub fn urls(&self) -> Vec<String> {
        self.lock().iter().map(|s| s.origin.url()).collect()
    }

    pub fn snapshot(&self, now: Instant) -> Vec<ServerStatus> {
        let mut guard = self.lock();
        Self::revive(&mut guard, now);
        guard
            .iter()
            .map(|s| ServerStatus {
                url: s.origin.url(),
                weight: s.weight,
                failures: s.failures,
                down: !s.live(now),
                active: s.active,
                max_conns: s.max_conns,
                backup: s.backup,
                disabled: s.disabled,
            })
            .collect()
    }

    /// 冷却到期的节点重新入列时把失败计数清零。
    ///
    /// 不清零的话它回来后一次失败就又被判死，等于恢复窗口形同虚设；
    /// `pick` 与 `snapshot` 都要做同一件事，否则"观测到的状态"会比"实际被选中的状态"更悲观。
    fn revive(servers: &mut [Server], now: Instant) {
        for s in servers {
            if let Some(until) = s.down_until
                && until <= now
            {
                s.down_until = None;
                s.failures = 0;
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Server>> {
        self.servers.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// 一致性哈希环上的服务器串：`host`，端口非默认时 `host:port`（与 nginx 一致）。
fn ring_target(origin: &Origin) -> String {
    if origin.port == origin.scheme.default_port() {
        origin.host.clone()
    } else {
        format!("{}:{}", origin.host, origin.port)
    }
}

/// 选不出上游的原因（诊断与错误文案用）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exhaustion {
    /// 全部上游都被摘除（连续失败达到阈值、还在冷却中）。
    AllDown,
    /// 全部上游都达到了 `max_conns` 上限。
    AllSaturated,
}

/// 一次上游选择的占位句柄：Drop 时归还在途计数。
///
/// 用 RAII 而不是"成功/失败各调一次归还"：请求被取消（客户端断开、超时整体
/// 丢弃 future）时那条路径根本不会执行，计数一旦泄漏，`least_conn` 会把那台
/// 上游永久当成"最忙"而不再选它 —— 这正是同类实现最常见的慢性故障。
pub struct Pick<'a> {
    balancer: &'a Balancer,
    index: usize,
}

impl Pick<'_> {
    pub fn index(&self) -> usize {
        self.index
    }
}

impl Drop for Pick<'_> {
    fn drop(&mut self) {
        self.balancer.release(self.index);
    }
}

/// CRC32（zlib 口径）——nginx 普通 `hash $key` 用的就是它。
///
/// 与 `chash` 模块里那份是同一个算法；这里单独放一份是因为普通 `hash` 与
/// 一致性哈希是两条独立的 nginx 路径（前者只看键，后者看环）。
fn crc32(data: &[u8]) -> u32 {
    !crc32_running(0xFFFF_FFFFu32, data)
}

/// CRC32 的"运行中"形式（返回未取反的中间值）。
fn crc32_running(crc: u32, data: &[u8]) -> u32 {
    let mut crc = crc;
    for byte in data {
        crc ^= *byte as u32;
        crc = (crc >> 8) ^ CRC32_TABLE[(crc & 0xff) as usize];
    }
    crc
}

/// CRC32 查表（8 位步进，256 项）。
static CRC32_TABLE: [u32; 256] = build_crc32_table();

const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                0xEDB8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin(s: &str) -> Origin {
        Origin::parse(s).expect("测试里的上游地址应当合法")
    }

    fn balancer(weights: &[(&str, u32)], policy: BalancePolicy) -> Balancer {
        let list = weights
            .iter()
            .map(|(u, w)| (origin(u), *w))
            .collect::<Vec<_>>();
        Balancer::new(list, policy).unwrap()
    }

    /// 测试里只关心"选中了谁"；真实的在途计数由 `Pick` 的 Drop 归还（见专用用例）。
    fn pick(b: &Balancer, now: Instant) -> Option<usize> {
        pick_with(b, now, None)
    }

    fn pick_with(b: &Balancer, now: Instant, key: Option<&str>) -> Option<usize> {
        b.pick(now, key).map(|p| p.index())
    }

    #[test]
    fn max_conns_skips_a_saturated_server() {
        let policy = BalancePolicy {
            max_conns: 1,
            ..BalancePolicy::default()
        };
        let b = balancer(&[("http://a:1", 1), ("http://b:1", 1)], policy);
        let now = Instant::now();
        // 第一台被占住（在途计数 1 = 上限 1）
        let first = b.pick(now, None).expect("有上游可选");
        assert_eq!(first.index(), 0);
        // 第二台没被占 → 选它
        let second = b.pick(now, None).expect("有上游可选");
        assert_eq!(second.index(), 1, "达到上限的上游要被跳过");
        // 两台都占满 → 选不出
        assert!(b.pick(now, None).is_none(), "全部饱和时选不出上游");
        assert_eq!(
            b.exhaustion(now),
            Some(Exhaustion::AllSaturated),
            "要能区分「全饱和」与「全被摘除」"
        );
        // 释放后恢复
        drop(first);
        drop(second);
        assert!(b.pick(now, None).is_some());
    }

    #[test]
    fn max_conns_zero_means_unlimited() {
        let b = balancer(&[("http://a:1", 1)], BalancePolicy::default());
        let now = Instant::now();
        let picks: Vec<_> = (0..50).map(|_| b.pick(now, None)).collect();
        assert!(
            picks.iter().all(|p| p.is_some()),
            "max_conns = 0 表示不限，上限不该生效"
        );
    }

    /// nginx `server ... backup`：主组可用时备机**一次都不该**被选中。
    #[test]
    fn backup_is_used_only_after_primary_group_fails() {
        let b = balancer(
            &[("http://a:1", 1), ("http://b:1", 1), ("http://backup:1", 1)],
            BalancePolicy::default(),
        )
        .with_server_flags(&[2], &[]);
        let now = Instant::now();

        for _ in 0..20 {
            let pick = b.pick(now, None).expect("主组可用");
            assert_ne!(pick.index(), 2, "主组可用时绝不能落到 backup");
        }

        // 主组两台都摘除（达到默认 3 次失败）→ 备机顶上
        for i in [0usize, 1] {
            for _ in 0..3 {
                b.note_failure(i, now);
            }
        }
        assert!(
            b.snapshot(now)[0].down && b.snapshot(now)[1].down,
            "主组应已摘除"
        );
        let pick = b.pick(now, None).expect("备机应当顶上");
        assert_eq!(pick.index(), 2, "主组全不可用时才用 backup");
    }

    /// nginx `server ... down`：配置级停用，任何算法与 fail-open 都不该选它。
    #[test]
    fn down_servers_are_never_selected_even_when_everyone_is_down() {
        let b = balancer(
            &[("http://dead:1", 1), ("http://live:1", 1)],
            BalancePolicy::default(),
        )
        .with_server_flags(&[], &[0]);
        let now = Instant::now();

        for _ in 0..10 {
            let pick = b.pick(now, None).expect("活着的那台可用");
            assert_eq!(pick.index(), 1, "down 的节点永远不参与选路");
        }
        assert!(
            b.snapshot(now)[0].disabled,
            "快照要能区分配置 down 与临时摘除"
        );

        // 把唯一活着的也摘掉：fail-open 只放回**临时摘除**的节点，
        // 配置级 `down` 的节点则永远不回来。
        for _ in 0..3 {
            b.note_failure(1, now);
        }
        let pick = b.pick(now, None).expect("fail-open 放回临时摘除的节点");
        assert_eq!(pick.index(), 1, "fail-open 不得放回配置 down 的节点");
        assert_eq!(b.exhaustion(now), Some(Exhaustion::AllDown));
    }

    /// **普通 `hash $key` 的落点与 nginx 一致**。
    ///
    /// nginx 的算法（`ngx_http_upstream_get_hash_peer`）：
    /// `hash = (crc32(KEY) >> 16) & 0x7fff`，`acc += hash`，
    /// `w = acc % total_weight`，再逐台按权重扣减。
    ///
    /// 参考值由该算法独立复算得到（上游 `a`/`b`/`c`/`d` 等权）。
    /// 一旦这里挂了，迁移时同一个键会落到不同的上游——会话亲和直接失效。
    #[test]
    fn nginx_plain_hash_matches_nginx_exactly() {
        let policy = BalancePolicy {
            algorithm: Algorithm::Hash,
            ..BalancePolicy::default()
        };
        let b = balancer(
            &[
                ("http://a:80", 1),
                ("http://b:80", 1),
                ("http://c:80", 1),
                ("http://d:80", 1),
            ],
            policy,
        );
        let now = Instant::now();
        let name_of = |index: usize| match index {
            0 => "a",
            1 => "b",
            2 => "c",
            3 => "d",
            _ => "?",
        };
        let expected: &[(&str, &str)] = &[
            ("client-0", "d"),
            ("client-1", "a"),
            ("client-2", "b"),
            ("client-3", "c"),
            ("client-4", "c"),
            ("client-5", "b"),
            ("client-6", "a"),
            ("client-7", "d"),
            ("client-8", "a"),
            ("client-9", "d"),
            ("client-10", "c"),
            ("client-11", "b"),
            ("client-12", "a"),
            ("client-13", "d"),
            ("client-14", "d"),
            ("client-15", "a"),
            ("client-16", "b"),
            ("client-17", "c"),
            ("client-18", "b"),
            ("client-19", "c"),
            ("client-20", "d"),
            ("client-21", "a"),
            ("client-22", "b"),
            ("client-23", "c"),
            ("client-24", "c"),
            ("client-25", "b"),
            ("client-26", "a"),
            ("client-27", "d"),
            ("client-28", "a"),
            ("client-29", "d"),
            ("client-30", "a"),
            ("client-31", "d"),
            ("client-32", "c"),
            ("client-33", "b"),
            ("client-34", "b"),
            ("client-35", "c"),
            ("client-36", "d"),
            ("client-37", "a"),
            ("client-38", "d"),
            ("client-39", "a"),
        ];
        for (key, want) in expected {
            let picked = pick_with(&b, now, Some(key)).expect("有上游可选");
            assert_eq!(name_of(picked), *want, "键 {key} 的落点必须与 nginx 一致");
        }
    }

    /// 键为空或只有一台上游时，nginx 退回轮询（`get_hash_peer` 的入口判定）。
    #[test]
    fn plain_hash_falls_back_to_round_robin_for_an_empty_key_or_a_single_server() {
        let policy = BalancePolicy {
            algorithm: Algorithm::Hash,
            ..BalancePolicy::default()
        };
        let single = balancer(&[("http://a:80", 1)], policy.clone());
        let now = Instant::now();
        assert_eq!(pick_with(&single, now, Some("k")), Some(0));

        let multi = balancer(&[("http://a:80", 1), ("http://b:80", 1)], policy);
        // 空键 → 轮询（两次应落到不同台）
        let first = pick_with(&multi, now, Some("")).expect("有上游可选");
        let second = pick_with(&multi, now, Some("")).expect("有上游可选");
        assert_ne!(first, second, "空键时 nginx 退回轮询");
    }

    #[test]
    fn consistent_hash_keeps_one_key_on_one_upstream() {
        let policy = BalancePolicy {
            algorithm: Algorithm::ConsistentHash,
            ..BalancePolicy::default()
        };
        let b = balancer(
            &[("http://a:1", 1), ("http://b:1", 1), ("http://c:1", 1)],
            policy,
        );
        let now = Instant::now();
        // 同一个键恒定落到同一台
        for i in 0..50 {
            let key = format!("key-{i}");
            let first = pick_with(&b, now, Some(&key)).unwrap();
            for _ in 0..3 {
                assert_eq!(
                    pick_with(&b, now, Some(&key)),
                    Some(first),
                    "键 {key} 必须恒定落点"
                );
            }
        }
        // 多键要散到多台上（不是全落一台）
        let mut seen = std::collections::HashSet::new();
        for i in 0..200 {
            seen.insert(pick_with(&b, now, Some(&format!("key-{i}"))).unwrap());
        }
        assert!(seen.len() >= 2, "多个键应散到多台上游: {seen:?}");
    }

    #[test]
    fn consistent_hash_skips_a_server_that_went_down() {
        let policy = BalancePolicy {
            algorithm: Algorithm::ConsistentHash,
            ..BalancePolicy::default()
        };
        let b = balancer(
            &[("http://a:1", 1), ("http://b:1", 1), ("http://c:1", 1)],
            policy,
        );
        let now = Instant::now();
        // 把 0 号摘掉
        for _ in 0..3 {
            b.note_failure(0, now);
        }
        for i in 0..50 {
            let picked = pick_with(&b, now, Some(&format!("k{i}"))).unwrap();
            assert_ne!(picked, 0, "被摘除的节点不该被选中");
        }
    }

    #[test]
    fn empty_upstream_list_is_a_configuration_error() {
        let e = Balancer::new(Vec::new(), BalancePolicy::default()).unwrap_err();
        assert!(matches!(e, ProxyError::BadOrigin(_)));
    }

    #[test]
    fn equal_weights_rotate_strictly() {
        let b = balancer(
            &[("http://a:1", 1), ("http://b:1", 1), ("http://c:1", 1)],
            BalancePolicy::default(),
        );
        let now = Instant::now();
        let seq: Vec<usize> = (0..6).map(|_| pick(&b, now).unwrap()).collect();
        assert_eq!(
            seq,
            vec![0, 1, 2, 0, 1, 2],
            "等权必须是严格轮转，否则观测不到第三台"
        );
    }

    #[test]
    fn weighted_traffic_is_spread_not_bunched() {
        // 5/1/1：一轮（7 次）里 5 次给 a，但不能连打 5 次把 a 自己压垮
        let b = balancer(
            &[("http://a:1", 5), ("http://b:1", 1), ("http://c:1", 1)],
            BalancePolicy::default(),
        );
        let now = Instant::now();
        let seq: Vec<usize> = (0..7).map(|_| pick(&b, now).unwrap()).collect();
        let counts = [
            seq.iter().filter(|&&i| i == 0).count(),
            seq.iter().filter(|&&i| i == 1).count(),
            seq.iter().filter(|&&i| i == 2).count(),
        ];
        assert_eq!(counts, [5, 1, 1], "一周期内的分配必须精确按权重: {seq:?}");
        assert!(
            seq.windows(3)
                .all(|w| !(w[0] == 0 && w[1] == 0 && w[2] == 0)),
            "出现连续三次 a 说明没有摊开: {seq:?}"
        );
        // 确定性：同样的起点应给出同样的次序（状态清零后重放）
        let b2 = balancer(
            &[("http://a:1", 5), ("http://b:1", 1), ("http://c:1", 1)],
            BalancePolicy::default(),
        );
        let seq2: Vec<usize> = (0..7).map(|_| pick(&b2, now).unwrap()).collect();
        assert_eq!(seq, seq2);
    }

    #[test]
    fn ejection_after_consecutive_failures_and_recovery() {
        let policy = BalancePolicy {
            max_failures: 2,
            fail_timeout: Duration::from_millis(50),
            use_all_when_everyone_down: false,
            ..BalancePolicy::default()
        };
        let b = balancer(&[("http://a:1", 1), ("http://b:1", 1)], policy);
        let now = Instant::now();
        b.note_failure(0, now);
        // 一次失败不判死
        assert_eq!(pick(&b, now), Some(0));
        b.note_failure(0, now);
        b.note_failure(0, now);
        assert_eq!(pick(&b, now), Some(1), "a 应已进入冷却");
        assert!(b.snapshot(now)[0].down);
        assert!(!b.snapshot(now)[1].down);
        // 冷却到期自动回归。注意轮询状态是延续的（累加器不会因回归而清零），
        // 所以这里断言"重新可被选中"，而不是赌下一个就是它
        let later = now + Duration::from_millis(60);
        assert!(!b.snapshot(later)[0].down, "冷却到期必须重新可被选中");
        assert_eq!(
            b.snapshot(later)[0].failures,
            0,
            "回归后失败计数不该一直留着"
        );
        let picks: Vec<usize> = (0..2).map(|_| pick(&b, later).unwrap()).collect();
        assert!(picks.contains(&0), "回归的上游必须重新分到流量: {picks:?}");
    }

    #[test]
    fn success_clears_the_record() {
        let b = balancer(
            &[("http://a:1", 1)],
            BalancePolicy {
                max_failures: 1,
                ..BalancePolicy::default()
            },
        );
        let now = Instant::now();
        b.note_failure(0, now);
        assert!(b.snapshot(now)[0].down);
        b.note_success(0);
        assert!(!b.snapshot(now)[0].down);
        assert_eq!(b.snapshot(now)[0].failures, 0);
    }

    #[test]
    fn all_down_behavior_follows_the_policy() {
        let now = Instant::now();
        let open = balancer(
            &[("http://a:1", 1), ("http://b:1", 1)],
            BalancePolicy {
                max_failures: 1,
                fail_timeout: Duration::from_secs(60),
                use_all_when_everyone_down: true,
                ..BalancePolicy::default()
            },
        );
        open.note_failure(0, now);
        open.note_failure(1, now);
        assert!(
            pick(&open, now).is_some(),
            "全摘除时 fail-open 仍要发请求，一次抖动不该打成整段 503"
        );

        let closed = balancer(
            &[("http://a:1", 1)],
            BalancePolicy {
                max_failures: 1,
                fail_timeout: Duration::from_secs(60),
                use_all_when_everyone_down: false,
                ..BalancePolicy::default()
            },
        );
        closed.note_failure(0, now);
        assert_eq!(
            pick(&closed, now),
            None,
            "fail-closed 时必须让调用方拿到 503"
        );
    }

    #[test]
    fn prober_can_force_health_conclusion() {
        let b = balancer(
            &[("http://a:1", 1), ("http://b:1", 1)],
            BalancePolicy::default(),
        );
        let now = Instant::now();
        b.set_healthy(1, false, now);
        assert!(b.snapshot(now)[1].down);
        assert_eq!(pick(&b, now), Some(0), "探活判定死的节点不该再被选中");
        b.set_healthy(1, true, now);
        assert!(!b.snapshot(now)[1].down);
        assert_eq!(
            b.urls(),
            vec!["http://a:1".to_string(), "http://b:1".to_string()]
        );
        assert_eq!(b.len(), 2);
        assert!(!b.is_empty());
    }

    // --- 2026-10-27 批次：least_conn / hash ---------------------------------

    #[test]
    fn least_conn_skips_the_busiest_upstream() {
        let policy = BalancePolicy {
            algorithm: Algorithm::LeastConn,
            ..BalancePolicy::default()
        };
        let b = balancer(&[("http://a:1", 1), ("http://b:1", 1)], policy);
        let now = Instant::now();

        let first = b.pick(now, None).expect("有空闲上游");
        assert_eq!(first.index(), 0, "全空闲时按轮询次序起手");
        let second = b.pick(now, None).expect("还有一台空闲");
        assert_eq!(second.index(), 1, "a 已有 1 个在途，下一票必须给 b");
        let third = b.pick(now, None).expect("两台都可选");
        assert_eq!(third.index(), 0, "两台同样忙时回到轮询次序");

        let snap = b.snapshot(now);
        assert_eq!((snap[0].active, snap[1].active), (2, 1));
        drop(second);
        assert_eq!(b.snapshot(now)[0].active, 2);
        drop(third);
        drop(first);
        let snap = b.snapshot(now);
        assert_eq!(
            (snap[0].active, snap[1].active),
            (0, 0),
            "Pick 的 Drop 必须把在途计数还干净"
        );
    }

    #[test]
    fn least_conn_respects_weights_when_equally_idle() {
        // 3:1 的两台上游，全空闲时应先给权重大的那台
        let policy = BalancePolicy {
            algorithm: Algorithm::LeastConn,
            ..BalancePolicy::default()
        };
        let b = balancer(&[("http://a:1", 3), ("http://b:1", 1)], policy);
        let now = Instant::now();
        let seq: Vec<usize> = (0..4).map(|_| pick(&b, now).unwrap()).collect();
        let a = seq.iter().filter(|&&i| i == 0).count();
        assert_eq!(a, 3, "一个周期内权重 3:1 的分配应是 3:1: {seq:?}");
    }

    #[test]
    fn hash_is_stable_per_key_and_spreads_keys() {
        let policy = BalancePolicy {
            algorithm: Algorithm::Hash,
            ..BalancePolicy::default()
        };
        let b = balancer(&[("http://a:1", 1), ("http://b:1", 1)], policy);
        let now = Instant::now();

        // 同一个键恒定同落点（会话粘性的全部意义）
        let home = pick_with(&b, now, Some("10.1.2")).expect("有上游");
        for _ in 0..20 {
            assert_eq!(pick_with(&b, now, Some("10.1.2")), Some(home));
        }

        // 不同键必须铺开到两台（否则就是"全都打第一台"的假哈希）
        let mut counts = [0usize; 2];
        for i in 0..200 {
            let key = format!("10.{}.{}.{}", i % 7, i % 13, i % 251);
            counts[pick_with(&b, now, Some(&key)).expect("有上游")] += 1;
        }
        assert!(
            counts[0] > 50 && counts[1] > 50,
            "200 个键应大致均分，实际 {counts:?}"
        );
    }

    #[test]
    fn hash_honours_weights_and_skips_dead_upstreams() {
        let policy = BalancePolicy {
            algorithm: Algorithm::Hash,
            max_failures: 1,
            ..BalancePolicy::default()
        };
        let b = balancer(&[("http://a:1", 3), ("http://b:1", 1)], policy);
        let now = Instant::now();
        let mut counts = [0usize; 2];
        for i in 0..400 {
            counts[pick_with(&b, now, Some(&format!("k{i}"))).expect("有上游")] += 1;
        }
        assert!(
            counts[0] > 200 && counts[1] > 40,
            "3:1 权重下 a 应当明显更多，实际 {counts:?}"
        );

        // 摘除 a 后所有键都必须落到 b（哈希不能"选到死节点"）
        b.note_failure(0, now);
        for i in 0..20 {
            assert_eq!(
                pick_with(&b, now, Some(&format!("k{i}"))),
                Some(1),
                "a 已被摘除，哈希只能落在 b"
            );
        }
    }
}
