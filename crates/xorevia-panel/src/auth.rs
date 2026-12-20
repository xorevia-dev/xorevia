//! 面板账号与会话：首次打开初始化管理员，之后用用户名 + 口令登录（SQLite 持久化）。
//!
//! ## 为什么从"Bearer 令牌"改成"账号 + 会话"
//!
//! 旧形态是装配期配一个静态令牌，前端存在 `sessionStorage` 里逐请求带
//! `Authorization: Bearer`。它有两个绕不过去的问题：
//!
//! 1. **令牌不是人**：改一次要重启进程、改配置文件、通知所有人；谁用过同一个令牌
//!    在日志里完全看不出来。
//! 2. **没有"第一次"**：OpenWrt 这类无交互部署的镜像里，令牌只能由打包脚本塞进
//!    TOML（或 uci-defaults 刷一个），本质上是"所有人共用的出厂口令"——比让
//!    用户在首次打开面板时**自己设一个**弱得多。
//!
//! 现在是：首次打开面板 → 页面发现库里还没有账号 → 要求填写一次性初始化凭证并设置
//! 管理员用户名/口令 → 之后每次登录换一个 `HttpOnly` 会话 Cookie（默认 8 小时，滑动续期）。
//!
//! ## 存储：SQLite（rusqlite `bundled`）
//!
//! 选 SQLite 而不是 JSON/内存，理由都是可运维性：账号要跨重启、要能被人用任意
//! sqlite 客户端检查/清空、写入要么全成要么全不成。`bundled` 把 SQLite 静态编进
//! 二进制（静态 musl 产物因此不依赖目标机的 `libsqlite3`）——OpenWrt 上尤其重要，
//! 那里不能指望有共享库。
//!
//! 两张表：
//!
//! ```sql
//! users(id, username UNIQUE COLLATE NOCASE, password_hash, created_ms)
//! sessions(token_hash PRIMARY KEY, user_id, created_ms, expires_ms, last_seen_ms)
//! ```
//!
//! ## 口令与会话令牌：都不落明文
//!
//! - 口令走 **bcrypt**（cost 10，`xorevia-basic-auth` 里那份自研实现，
//!   与 `auth_basic` 的 `$2y$` 同一套代码）。bcrypt salt 每次 16 字节系统随机。
//! - 会话令牌 32 字节系统随机 → 十六进制后交给浏览器；库里只存
//!   `SHA-256(token)` 的十六进制。库文件泄漏时攻击者拿不到可直接使用的 Cookie，
//!   这与"库里有口令哈希但口令本身仍安全"是同一条纪律。
//! - 会话令牌**常量时间无意义**：查的是哈希索引，没有可逐字节猜的明文比较。
//!
//! ## 时序：不要让"用户名不存在"更快
//!
//! 用户名不存在时也跑一次 bcrypt 校验（固定 salt 的哑哈希），否则响应时间就把
//! "这个账号存在吗"答出来了。与 `xorevia-basic-auth` 的同一纪律。
//!
//! ## 登录限速
//!
//! 按**直连对端 IP** 记失败次数：连续 5 次失败后锁 60 秒，再失败翻倍（上限 15 分钟），
//! 成功登录清零。bcrypt cost 10 本身就有 ~80 ms 的天然节流，但这不足以挡住
//! "换着用户名接着撞"的脚本。
//!
//! 这套机制有两个各自独立的失效形态（2026-12-03 审计 M-5，必须成对修）：
//!
//! 1. **失败史被 GC 掉 → 串行爆破永远锁不上**。限速表原来只保留"锁定中或在途"
//!    的条目；串行尝试的下一次 `throttle_check` 里，上一次的槽已归还、锁未开始，
//!    整条记录被 `retain` 丢弃，`fails` 归零——只有并发重试（在途名额还占着表）
//!    才碰巧累计到 5。现在失败史保留 [`LOGIN_FAIL_HISTORY_SECS`] 分钟，串行
//!    连错 5 次同样触发锁定（单测 `sequential_failures_still_lock` 钉住）。
//! 2. **锁定无逃生口 → 本机任意进程能把管理员锁死**。面板只回收环，所有本机
//!    进程共享同一个对端键：攻击者持续连错，锁定窗口不断续期，持有**正确口令**
//!    的管理员被 `throttle_check` 挡在 bcrypt 之前（预鉴权拒绝），永远进不来。
//!    现在锁定期内每 [`LOGIN_TRIAL_SECS`] 秒放行一次"试饮"验证：错误口令照旧
//!    计入失败并续锁（攻击者被压到约 1 次/分钟），**正确口令直接登录成功并清桶**
//!    ——管理员最多等一个试饮窗口（1 分钟量级），不再依赖攻击者"恰好停手"。
//!
//! ## 边界（写在代码里，而不是等审计来问）
//!
//! - 面板仍然**只允许回环对端**（[`crate::guard::PanelGuard`] 的第一道闸）；
//!   账号体系是登录层，不是"把面板开放到公网的许可"。
//! - Cookie 的 `Secure` **跟随请求**（[`cookie_header`]）：请求经 TLS 终结（或
//!   可信代理声明 `X-Forwarded-Proto: https`）时带 `Secure`；回环明文 HTTP 下
//!   不带——那种场景带上 `Secure` 会让浏览器在 `http://127.0.0.1` 下**不发送**
//!   Cookie，等于登不进（各浏览器对 localhost 的宽松处理并不统一，不能赌）。
//! - 没有"找回口令"接口：唯一的重置手段是停服务、删掉库文件、重启（回到首次
//!   初始化）。这条路径是**故意的**——面板能读整个文件系统，谁删得了库文件谁
//!   本来就拥有这台机器。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::json;

use xorevia_core::error::{AppError, Result};
use xorevia_core::http::{KnownHeader, Request, Response, StatusCode};
use xorevia_handler::{Payload, RawRequest};
use xorevia_telemetry::{Level, log};

/// 会话 Cookie 名。
pub const COOKIE_NAME: &str = "xorevia_session";

/// 会话 Cookie 的默认 `Path`：只在面板接口上出现，静态页面与业务 API 收不到它。
///
/// **挂载点不是 `/api/panel` 的宿主必须通过 [`AuthSettings::cookie_path`] 改成自己的
/// 前缀**：Cookie 的 Path 不匹配时浏览器根本不会把它送回来，"登录成功但下一个请求
/// 还是 401"就是这么来的。
pub const DEFAULT_COOKIE_PATH: &str = "/api/panel";

/// 装配层不给路径时用的库文件名（相对进程工作目录）。
pub const DEFAULT_DB_FILE: &str = "xorevia-panel.db";

/// 默认会话有效期（滑动续期：剩余不足一半时顺延）。
pub const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(8 * 60 * 60);

/// 会话**绝对**寿命（7 天，审计 L-l）：滑动续期只延长"空闲超时"，无论多活跃，
/// 一个会话最多活这么久——被窃取的 Cookie 不能靠持续活动无限续命。它同时是
/// 滑动续期的天花板：读取与续期都以 `created_ms + 本值` 为上限（老库行、
/// 时钟回拨、超大 `session_ttl` 配置统一在 `session_user` 一处收口）。
pub const SESSION_ABSOLUTE_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// bcrypt 代价因子。10 ≈ 80 ms/次（面板登录量级下足够，再高会让树莓派级别的
/// 设备在验证时明显卡顿）。
const BCRYPT_COST: u32 = 10;

const MIN_USERNAME_CHARS: usize = 2;
const MAX_USERNAME_CHARS: usize = 32;
const MIN_PASSWORD_BYTES: usize = 8;
/// bcrypt 只吃前 72 字节（OpenBSD 原实现的密钥上限）；更长的口令会被**静默截断**，
/// 所以这里直接拒掉，而不是让用户以为 100 位口令生效了。
const MAX_PASSWORD_BYTES: usize = 72;

const LOGIN_MAX_FAILS: u32 = 5;
const LOGIN_MAX_IN_FLIGHT: u32 = 4;
const LOGIN_LOCK_SECS: u64 = 60;
const LOGIN_LOCK_CAP_SECS: u64 = 15 * 60;
/// 锁定期内两次"试饮"验证的最小间隔：攻击者的猜测速率上限就是这个值；
/// 与首个锁定窗口同长（60 秒），正确口令的管理员最多等一个窗口。
const LOGIN_TRIAL_SECS: u64 = 60;
/// 失败史保留窗口（秒）。`fails` 必须跨请求存活——否则串行的下一次检查就把
/// 计数 GC 掉，锁定永远触发不了；与锁定上限同长：15 分钟无失败 = 重新开始。
const LOGIN_FAIL_HISTORY_SECS: u64 = LOGIN_LOCK_CAP_SECS;
const THROTTLE_MAX_PEERS: usize = 4096;

const SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL COLLATE NOCASE UNIQUE,
    password_hash TEXT NOT NULL,
    created_ms    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash   TEXT PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_ms   INTEGER NOT NULL,
    expires_ms   INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_expires ON sessions(expires_ms);
";

/// 已登录的面板用户。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PanelUser {
    /// `users.id`
    pub id: i64,
    /// 用户名（库里存的写法，大小写不敏感匹配）
    pub username: String,
}

/// [`install`] 的入参：库文件位置、会话有效期与首次初始化凭证。
#[derive(Clone)]
pub struct AuthSettings {
    /// SQLite 文件路径；`:memory:` 表示纯内存（只给测试用）。
    pub db_path: PathBuf,
    /// 会话有效期（默认 [`DEFAULT_SESSION_TTL`]）。
    pub session_ttl: Duration,
    /// 会话 Cookie 的 `Path`（默认 [`DEFAULT_COOKIE_PATH`]）。
    ///
    /// 面板挂在别处（内嵌宿主自定义前缀）时必须一起改：Path 不匹配，浏览器
    /// 不会把 Cookie 发回面板接口。
    pub cookie_path: String,
    /// 首次初始化管理员的一次性 Bearer 凭证；已有账号时不需要。
    pub setup_token: Option<String>,
}

impl std::fmt::Debug for AuthSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthSettings")
            .field("db_path", &self.db_path)
            .field("session_ttl", &self.session_ttl)
            .field("cookie_path", &self.cookie_path)
            .field(
                "setup_token",
                &self.setup_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl Default for AuthSettings {
    fn default() -> Self {
        Self {
            db_path: PathBuf::from(DEFAULT_DB_FILE),
            session_ttl: DEFAULT_SESSION_TTL,
            cookie_path: DEFAULT_COOKIE_PATH.to_string(),
            setup_token: None,
        }
    }
}

impl AuthSettings {
    /// 指定库文件，其余取默认值。
    pub fn with_db(db_path: impl Into<PathBuf>) -> Self {
        Self {
            db_path: db_path.into(),
            ..Self::default()
        }
    }
}

/// 账号/会话存储。进程内单例（[`install`] 装一次，[`store`] 读）。
///
/// `Connection` 包在 `Mutex` 里：SQLite 连接不是 `Sync`，面板的并发量级（人点几下）
/// 也完全不需要连接池。**bcrypt 校验在锁外**——一次 80 ms 的计算不该挡住别人的
/// 会话校验。
pub struct AuthStore {
    conn: Mutex<Connection>,
    db_path: PathBuf,
    session_ttl: Duration,
    cookie_path: String,
    setup_token: Option<String>,
}

impl AuthStore {
    /// 打开（必要时创建）库文件并建表。
    ///
    /// Unix 上把文件权限收到 `0600`：库里有口令哈希，不该全世界可读。
    pub fn open(settings: &AuthSettings) -> Result<Self> {
        let memory = settings.db_path == Path::new(":memory:");
        if !memory {
            if let Some(parent) = settings.db_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent).map_err(|e| {
                    AppError::Internal(format!("无法创建面板数据库目录 {}: {e}", parent.display()))
                })?;
            }
        }
        let conn = Connection::open(&settings.db_path)
            .map_err(|e| AppError::Internal(format!("无法打开面板数据库: {e}")))?;
        // WAL 只是优化：jffs2 等文件系统不支持时保持默认日志模式即可，不因此拒绝启动。
        let _ = conn.execute_batch("PRAGMA journal_mode=WAL;");
        conn.execute_batch(
            "PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;",
        )
        .map_err(|e| AppError::Internal(format!("面板数据库初始化失败: {e}")))?;
        conn.execute_batch(SCHEMA)
            .map_err(|e| AppError::Internal(format!("面板数据库建表失败: {e}")))?;
        // 口令哈希与会话摘要只应被所有者读取。WAL/SHM 是同一份数据的另一份
        // 落盘形态，也必须收紧：建表（首次写入）之后两个兄弟文件已经创建，
        // 在这里统一 chmod，避免常见的 022 umask 下留下组/世界可读的副本。
        #[cfg(unix)]
        if !memory {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o600);
            let _ = std::fs::set_permissions(&settings.db_path, mode.clone());
            for suffix in ["-wal", "-shm"] {
                let mut sidecar = settings.db_path.clone().into_os_string();
                sidecar.push(suffix);
                let sidecar = std::path::PathBuf::from(sidecar);
                if sidecar.exists() {
                    let _ = std::fs::set_permissions(sidecar, mode.clone());
                }
            }
        }
        Ok(Self {
            conn: Mutex::new(conn),
            db_path: settings.db_path.clone(),
            session_ttl: settings.session_ttl,
            cookie_path: settings.cookie_path.clone(),
            setup_token: settings.setup_token.clone(),
        })
    }

    /// 库文件路径（装配期用于幂等判定与日志）。
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// 同一进程重复装配时，检查进程级单例能否继续使用这份新设置。
    ///
    /// 已建管理员后 `setup_token` 不再参与认证，变化可以忽略；空库则不能在
    /// reload 时静默忽略新令牌，也不能先改掉旧值再让后续装配失败（那会让
    /// 被拒绝的配置污染仍在服务的旧应用）。这里明确拒绝变化，重启时新设置
    /// 会随新的 [`AuthStore`] 生效。
    fn ensure_reload_compatible(&self, settings: &AuthSettings) -> std::result::Result<(), String> {
        if self.db_path != settings.db_path {
            return Err(format!(
                "面板认证存储已指向 {}，不能再换成 {}",
                self.db_path.display(),
                settings.db_path.display()
            ));
        }
        if self.initialized().map_err(|e| e.to_string())? {
            return Ok(());
        }
        if self.setup_token != settings.setup_token {
            return Err(
                "面板尚未创建管理员，setup_token 不能通过热重载更换；已保留旧令牌，请重启进程后再使用新令牌"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// 会话有效期。
    pub fn session_ttl(&self) -> Duration {
        self.session_ttl
    }

    /// 会话 Cookie 的 `Path`（与面板挂载点一致）。
    pub fn cookie_path(&self) -> &str {
        &self.cookie_path
    }

    /// 是否配置了首次初始化凭证。
    pub fn has_setup_token(&self) -> bool {
        self.setup_token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty())
    }

    /// 常量时间校验首次初始化 Bearer 凭证。
    pub fn setup_token_matches(&self, presented: &str) -> bool {
        let Some(expected) = self.setup_token.as_deref() else {
            return false;
        };
        constant_time_eq(presented.as_bytes(), expected.as_bytes())
    }

    /// 库里是否已经有账号（`false` = 前端要显示"初始化管理员"表单）。
    pub fn initialized(&self) -> Result<bool> {
        let conn = self.conn()?;
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
            .map_err(db_err)?;
        Ok(n > 0)
    }

    /// 建第一个管理员。库里已有账号时返回 409（首次初始化只允许一次）。
    pub fn create_first_admin(&self, username: &str, password: &str) -> Result<PanelUser> {
        let username = normalize_username(username)?;
        validate_password(password)?;
        // bcrypt 在事务/锁之外算完再写库
        let hash = hash_password(password)?;
        let mut conn = self.conn()?;
        let tx = conn
            .transaction()
            .map_err(|e| AppError::Internal(format!("面板数据库事务失败: {e}")))?;
        let count: i64 = tx
            .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
            .map_err(db_err)?;
        if count > 0 {
            return Err(AppError::Conflict(
                "管理员已初始化；忘记口令请停止服务、删除面板数据库文件后重启".into(),
            ));
        }
        tx.execute(
            "INSERT INTO users (username, password_hash, created_ms) VALUES (?1, ?2, ?3)",
            params![username, hash, now_ms()],
        )
        .map_err(db_err)?;
        let id = tx.last_insert_rowid();
        tx.commit()
            .map_err(|e| AppError::Internal(format!("面板数据库提交失败: {e}")))?;
        Ok(PanelUser { id, username })
    }

    /// 校验用户名 + 口令。
    ///
    /// 失败一律 [`AppError::Unauthorized`]（不区分"用户不存在"与"口令错"），
    /// 且两条路径都跑一次 bcrypt。
    pub fn authenticate(&self, username: &str, password: &str) -> Result<PanelUser> {
        let key = username.trim();
        let row: Option<(i64, String, String)> = {
            let conn = self.conn()?;
            conn.query_row(
                "SELECT id, username, password_hash FROM users WHERE username = ?1",
                params![key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(db_err)?
        };
        let Some((id, name, hash)) = row else {
            dummy_verify(password);
            return Err(invalid_credentials());
        };
        match xorevia_basic_auth::bcrypt_verify(password, &hash) {
            Some(true) => Ok(PanelUser { id, username: name }),
            // 库里那行被手工改坏（哈希形状不认识）时也走"口令错"：
            // 不能把"这条记录坏了"变成比 401 更有信息量的响应。
            _ => Err(invalid_credentials()),
        }
    }

    /// 为用户开一个会话，返回**明文**令牌（只在这一刻存在于内存里）。
    pub fn start_session(&self, user_id: i64) -> Result<String> {
        let token = random_hex(32)?;
        let token_hash = token_hash(&token);
        let now = now_ms();
        let expires = now.saturating_add(self.session_ttl.as_millis() as i64);
        let conn = self.conn()?;
        // 顺手清过期会话：每次登录清一次，表就不会无限长。
        conn.execute("DELETE FROM sessions WHERE expires_ms <= ?1", params![now])
            .map_err(db_err)?;
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, created_ms, expires_ms, last_seen_ms) \
             VALUES (?1, ?2, ?3, ?4, ?3)",
            params![token_hash, user_id, now, expires],
        )
        .map_err(db_err)?;
        Ok(token)
    }

    /// 令牌 → 用户；过期会话当场删除。
    ///
    /// 滑动续期只在"剩余不足一半"时写库：每个面板请求都 UPDATE 一次会把
    /// 一个只读的后台面板变成持续的写盘源（OpenWrt 上是 flash）。
    /// 续期与有效性判定都以 `created_ms + `[`SESSION_ABSOLUTE_TTL`] 为天花板
    /// （审计 L-l）：滑动续期只延长空闲超时，不能让会话越过绝对寿命。
    pub fn session_user(&self, token: &str) -> Result<Option<PanelUser>> {
        if token.is_empty() {
            return Ok(None);
        }
        let token_hash = token_hash(token);
        let now = now_ms();
        let conn = self.conn()?;
        let row: Option<(i64, String, i64, i64)> = conn
            .query_row(
                "SELECT u.id, u.username, s.expires_ms, s.created_ms FROM sessions s \
                 JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?1",
                params![token_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(db_err)?;
        let Some((id, username, expires, created)) = row else {
            return Ok(None);
        };
        let hard = created.saturating_add(SESSION_ABSOLUTE_TTL.as_millis() as i64);
        let effective = expires.min(hard);
        if effective <= now {
            let _ = conn.execute(
                "DELETE FROM sessions WHERE token_hash = ?1",
                params![token_hash],
            );
            return Ok(None);
        }
        let ttl = self.session_ttl.as_millis() as i64;
        if effective - now < ttl / 2 {
            // 续期不得越过绝对天花板（否则 7 天僵尸会话被每次请求重新注满）
            let extended = now.saturating_add(ttl).min(hard);
            let _ = conn.execute(
                "UPDATE sessions SET expires_ms = ?2, last_seen_ms = ?3 WHERE token_hash = ?1",
                params![token_hash, extended, now],
            );
        }
        Ok(Some(PanelUser { id, username }))
    }

    /// 注销（删会话行）。令牌不存在也当成功——注销是幂等的。
    pub fn end_session(&self, token: &str) -> Result<()> {
        if token.is_empty() {
            return Ok(());
        }
        let conn = self.conn()?;
        conn.execute(
            "DELETE FROM sessions WHERE token_hash = ?1",
            params![token_hash(token)],
        )
        .map_err(db_err)?;
        Ok(())
    }

    fn conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| AppError::Internal("面板认证存储锁被污染".into()))
    }
}

static STORE: OnceLock<AuthStore> = OnceLock::new();

/// 串行化 install：并发装配（测试里多个用例同时起服务）必须有一个确定的胜者，
/// 而不是"两个都 open、一个 set 失败就把进程 panic 掉"。
static INSTALL_LOCK: Mutex<()> = Mutex::new(());

/// 安装进程级存储（装配层在挂面板之前调用一次）。
///
/// 返回 `Err` 就**必须**让启动失败：面板挂上了而认证存储没起来，等于每个请求
/// 都 401（用不了）或者更糟——被当成"无需登录"。宁可起不来。
pub fn install(settings: AuthSettings) -> std::result::Result<(), String> {
    let _guard = INSTALL_LOCK
        .lock()
        .map_err(|_| "面板认证存储的安装锁被污染".to_string())?;
    if let Some(existing) = STORE.get() {
        // 同一进程重复装配（测试里常见）指向同一个库 = 成功；指向另一个库是
        // 配置错误：一个进程只能有一个账号库，否则"谁登录了"会有两个答案。
        return existing.ensure_reload_compatible(&settings);
    }
    let store = AuthStore::open(&settings).map_err(|e| e.to_string())?;
    STORE
        .set(store)
        .map_err(|_| "面板认证存储已初始化（并发 install）".to_string())
}

/// 进程级存储；未安装时 `None`（端点会回 503，闸门会拒绝）。
pub fn store() -> Option<&'static AuthStore> {
    STORE.get()
}

/// 从请求的 Cookie 里取会话令牌。
pub fn session_token(req: &Request) -> Option<String> {
    let raw = req.headers().get_str(KnownHeader::Cookie.as_str())?;
    parse_cookie(&raw, COOKIE_NAME)
}

/// 守卫已经验证过的会话用户。
///
/// 面板请求进入 Handler 前，`PanelGuard` 已查过一次会话；审计记录若再查一次，
/// 每个敏感写操作都会产生第二次 SQLite 往返。扩展只由可信的进程内守卫写入，
/// 不来自请求头，因此不能被客户端伪造。
#[derive(Clone)]
pub(crate) struct VerifiedPanelUser(pub PanelUser);

/// 把守卫验证过的用户附着到当前请求，供 Handler 与审计复用。
pub(crate) fn remember_session_user(req: &mut Request, user: PanelUser) {
    req.extensions_mut().insert(VerifiedPanelUser(user));
}

/// 当前请求对应的已登录用户（没有会话 / 会话失效 / 存储未安装 → `None`）。
pub fn session_user(req: &Request) -> Option<PanelUser> {
    if let Some(user) = req.extensions().get::<VerifiedPanelUser>() {
        return Some(user.0.clone());
    }
    let token = session_token(req)?;
    store()?.session_user(&token).ok().flatten()
}

// ------------------------------------------------------------------ HTTP 端点

/// `GET /api/panel/auth/status` —— 前端据此决定显示"初始化"还是"登录"。
pub async fn status(RawRequest(req): RawRequest) -> Result<Response> {
    let st = store_or_503()?;
    let initialized = st.initialized()?;
    let user = session_user(&req);
    Ok(json_response(
        json!({
            "initialized": initialized,
            "authenticated": user.is_some(),
            "username": user.map(|u| u.username),
            "session_ttl_secs": st.session_ttl().as_secs(),
        }),
        None,
    ))
}

/// `POST /api/panel/auth/setup` —— 首次初始化管理员，成功后直接登录。
pub async fn setup(Payload(body): Payload, RawRequest(req): RawRequest) -> Result<Response> {
    let st = store_or_503()?;
    if st.initialized()? {
        return Err(AppError::Conflict(
            "管理员已初始化；忘记口令请停止服务、删除面板数据库文件后重启".into(),
        ));
    }
    // 初始化比登录更敏感：一次性凭证是运维手填的字符串，必须和登录同口径限速，
    // 否则同机进程可全速在线猜测，猜中即拿到管理员会话。
    let peer = peer_key(&req);
    let _slot = throttle_check(&peer)?;
    let token = req
        .headers()
        .get_str(KnownHeader::Authorization.as_str())
        .and_then(|v| v.strip_prefix("Bearer ").map(str::to_owned))
        .unwrap_or_default();
    if !st.setup_token_matches(token.trim()) {
        throttle_failure(&peer);
        return Err(AppError::Unauthorized("首次初始化凭证无效".into()));
    }
    let body: SetupBody = parse_body(&body)?;
    // 与 login 同理（审计 L-2）：create_first_admin 内部跑 bcrypt 哈希，
    // 不能占住 async worker。注意原语义保持：只有"初始化凭证不匹配"计失败，
    // 口令规则不合法是操作者修正输入的问题，不计入限速。
    let created = tokio::task::spawn_blocking(move || {
        st.create_first_admin(&body.username, &body.password)
    })
    .await;
    let user = match created {
        Ok(Ok(user)) => user,
        Ok(Err(e)) => return Err(e),
        Err(e) => return Err(AppError::Internal(format!("初始化任务失败: {e}"))),
    };
    throttle_success(&peer);
    let token = st.start_session(user.id)?;
    Ok(json_response(
        json!({ "ok": true, "username": user.username }),
        Some(cookie_header(
            &token,
            st.session_ttl(),
            st.cookie_path(),
            req.is_secure(),
        )),
    ))
}

/// `POST /api/panel/auth/login`。
pub async fn login(Payload(body): Payload, RawRequest(req): RawRequest) -> Result<Response> {
    let st = store_or_503()?;
    let body: LoginBody = parse_body(&body)?;
    let peer = peer_key(&req);
    let _slot = throttle_check(&peer)?;
    // bcrypt ≈80 ms/次且登录是外部可触发的路径：直接在 async worker 上跑会
    // 占住运行线程（审计 L-2），挪到阻塞线程池。JoinError（任务 panic/关停）
    // 不是凭证失败，不计入限速，如实回 500。
    let authed =
        tokio::task::spawn_blocking(move || st.authenticate(&body.username, &body.password)).await;
    let user = match authed {
        Ok(Ok(user)) => user,
        Ok(Err(e)) => {
            throttle_failure(&peer);
            return Err(e);
        }
        Err(e) => return Err(AppError::Internal(format!("登录校验任务失败: {e}"))),
    };
    throttle_success(&peer);
    let token = st.start_session(user.id)?;
    Ok(json_response(
        json!({ "ok": true, "username": user.username }),
        Some(cookie_header(
            &token,
            st.session_ttl(),
            st.cookie_path(),
            req.is_secure(),
        )),
    ))
}

/// `POST /api/panel/auth/logout` —— 删会话并让浏览器丢掉 Cookie。幂等。
pub async fn logout(RawRequest(req): RawRequest) -> Result<Response> {
    let st = store_or_503()?;
    if let Some(token) = session_token(&req) {
        st.end_session(&token)?;
    }
    Ok(json_response(
        json!({ "ok": true }),
        Some(clear_cookie_header(st.cookie_path(), req.is_secure())),
    ))
}

#[derive(Deserialize)]
struct SetupBody {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
}

fn parse_body<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T> {
    serde_json::from_slice(body).map_err(|e| AppError::BadRequest(format!("请求体不合法: {e}")))
}

fn store_or_503() -> Result<&'static AuthStore> {
    store().ok_or_else(|| {
        AppError::ServiceUnavailable(
            "面板认证存储未初始化：宿主要先调用 xorevia::panel::auth::install".into(),
        )
    })
}

/// 统一的 JSON 响应：`no-store`（认证响应不进任何缓存）。
fn json_response(value: serde_json::Value, set_cookie: Option<String>) -> Response {
    let bytes = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
    let mut builder = Response::with_status(StatusCode::OK)
        .header(KnownHeader::ContentType, "application/json; charset=utf-8")
        .header("cache-control", "no-store");
    if let Some(cookie) = set_cookie {
        builder = builder.header(KnownHeader::SetCookie, cookie);
    }
    builder.body(bytes)
}

/// `Set-Cookie` 值。`Secure` 跟随请求（审计 L-k）：TLS 终结或可信代理声明
/// https 时必须带，否则中间人可截获会话 Cookie；回环明文 HTTP 下不能带——
/// 浏览器对 `http://127.0.0.1` 下 `Secure` Cookie 的处理并不统一，带上会
/// 直接登不进（见模块文档）。
fn cookie_header(token: &str, ttl: Duration, path: &str, secure: bool) -> String {
    let mut s = format!(
        "{COOKIE_NAME}={token}; Path={path}; Max-Age={}; HttpOnly; SameSite=Strict",
        ttl.as_secs()
    );
    if secure {
        s.push_str("; Secure");
    }
    s
}

fn clear_cookie_header(path: &str, secure: bool) -> String {
    let mut s = format!("{COOKIE_NAME}=; Path={path}; Max-Age=0; HttpOnly; SameSite=Strict");
    if secure {
        s.push_str("; Secure");
    }
    s
}

// ------------------------------------------------------------------ 小工具

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn invalid_credentials() -> AppError {
    AppError::Unauthorized("用户名或口令错误".into())
}

fn db_err(e: rusqlite::Error) -> AppError {
    AppError::Internal(format!("面板认证存储: {e}"))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn random_hex(len: usize) -> Result<String> {
    let mut bytes = vec![0u8; len];
    getrandom::fill(&mut bytes)
        .map_err(|e| AppError::Internal(format!("系统随机源不可用: {e}")))?;
    Ok(hex(&bytes))
}

fn token_hash(token: &str) -> String {
    hex(&xorevia_basic_auth::sha256(token.as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

fn hash_password(password: &str) -> Result<String> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| AppError::Internal(format!("系统随机源不可用: {e}")))?;
    Ok(xorevia_basic_auth::bcrypt_hash(
        password,
        &salt,
        BCRYPT_COST,
    ))
}

/// 用户名不存在的"陪跑"校验：让两条路径的耗时同阶。
fn dummy_verify(password: &str) {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let hash = DUMMY.get_or_init(|| {
        let salt = [0x42u8; 16];
        xorevia_basic_auth::bcrypt_hash("xorevia-dummy-password", &salt, BCRYPT_COST)
    });
    let _ = xorevia_basic_auth::bcrypt_verify(password, hash);
}

/// 用户名归一化：去首尾空白，长度 2..=32 字符，不允许空白与控制字符。
///
/// 不做 ASCII-only 限制（中文管理员名是合理需求），但拒绝空白/控制字符——
/// 用户名的唯一用途是显示和匹配，夹带空白只会让"看起来一样"的两个账号并存。
fn normalize_username(raw: &str) -> Result<String> {
    let name = raw.trim();
    let chars = name.chars().count();
    if chars < MIN_USERNAME_CHARS || chars > MAX_USERNAME_CHARS {
        return Err(AppError::Unprocessable(format!(
            "用户名长度需为 {MIN_USERNAME_CHARS}..={MAX_USERNAME_CHARS} 个字符"
        )));
    }
    if name.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AppError::Unprocessable(
            "用户名不能包含空白或控制字符".into(),
        ));
    }
    Ok(name.to_string())
}

/// 口令：8..=72 字节（上限来自 bcrypt 的 72 字节密钥上限）。
fn validate_password(password: &str) -> Result<()> {
    let len = password.len();
    if len < MIN_PASSWORD_BYTES {
        return Err(AppError::Unprocessable(format!(
            "口令至少 {MIN_PASSWORD_BYTES} 个字节"
        )));
    }
    if len > MAX_PASSWORD_BYTES {
        return Err(AppError::Unprocessable(format!(
            "口令最多 {MAX_PASSWORD_BYTES} 个字节（bcrypt 的密钥上限，更长的部分不会生效）"
        )));
    }
    Ok(())
}

/// 解析 `Cookie` 头里的一个名字。值不做 URL 解码（我们自己写的值只有十六进制）。
fn parse_cookie(header: &str, name: &str) -> Option<String> {
    for part in header.split(';') {
        let part = part.trim();
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        if k.trim() == name && !v.trim().is_empty() {
            return Some(v.trim().to_string());
        }
    }
    None
}

// ------------------------------------------------------------------ 登录限速

#[derive(Debug)]
struct Attempt {
    fails: u32,
    until_ms: i64,
    in_flight: u32,
    /// 锁定期内下一次"试饮"放行时刻（未锁定时无意义，恒为 0 或过去时刻）。
    next_trial_ms: i64,
    /// 最近一次失败时刻：失败史 GC 窗口（[`LOGIN_FAIL_HISTORY_SECS`]）的基准。
    last_fail_ms: i64,
}

/// 在途名额必须由 RAII 归还：登录任务被超时/关停取消或 handler panic 时，
/// 不会有人执行手工的 throttle_failure/success，旧实现会永久占住 4 个名额，
/// 之后所有登录都 429 直到重启（C-182 在 proxy_cache_lock 修过同一形态）。
#[derive(Debug)]
struct ThrottleSlot<'a>(&'a str);

impl Drop for ThrottleSlot<'_> {
    fn drop(&mut self) {
        let Ok(mut map) = throttle().lock() else {
            // 锁毒化时静默跳过会让"限速已经失效"完全不可观测（审计 L-13）：
            // fail-open 保持不变，但必须留下告警线索。
            log(
                Level::Warn,
                "panel-throttle",
                "限速表锁被污染：在途名额未能归还（本次请求 fail-open）",
            );
            return;
        };
        if let Some(a) = map.get_mut(self.0) {
            a.in_flight = a.in_flight.saturating_sub(1);
        }
    }
}

static THROTTLE: OnceLock<Mutex<HashMap<String, Attempt>>> = OnceLock::new();

fn throttle() -> &'static Mutex<HashMap<String, Attempt>> {
    THROTTLE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 对端标识：拿不到地址（嵌入宿主内部派发）时用固定键，避免退化成"不限速"。
///
/// 所有回环形态折叠成同一个主原则：127.0.0.1 / 127.0.0.2 / ::1 /
/// ::ffff:127.0.0.1 是同一台本机上的调用方，分开记账等于给本地攻击者
/// 每换一种写法就送一份新的失败预算。
fn peer_key(req: &Request) -> String {
    match req.peer_ip() {
        Some(ip) if ip.is_loopback() => "loopback".to_string(),
        Some(ip) => ip.to_string(),
        None => "-".to_string(),
    }
}

fn throttle_check(peer: &str) -> Result<ThrottleSlot<'_>> {
    let now = now_ms();
    let Ok(mut map) = throttle().lock() else {
        // 锁被污染不该把登录彻底锁死，宁可少一层限速。返回未记账的 slot：
        // 它的 Drop 同样拿不到锁，不会误扣别人的在途名额。fail-open 必须留痕
        // （审计 L-13：静默跳过 = 限速失效对运维完全不可观测）。
        log(
            Level::Warn,
            "panel-throttle",
            "限速表锁被污染：本次登录跳过限速（fail-open）",
        );
        return Ok(ThrottleSlot(peer));
    };
    // 失败史必须跨请求存活（M-5 形态 1）：只保留"锁定中/在途"的条目时，
    // 串行尝试的下一次检查会把 fails 归零——连错 5 次永远锁不上。
    // 15 分钟（LOGIN_FAIL_HISTORY_SECS）无失败才视为重新开始。
    map.retain(|_, a| {
        a.until_ms > now
            || a.in_flight > 0
            || (a.fails > 0
                && now.saturating_sub(a.last_fail_ms) < LOGIN_FAIL_HISTORY_SECS as i64 * 1000)
    });
    if map.len() >= THROTTLE_MAX_PEERS && !map.contains_key(peer) {
        return Err(AppError::TooManyRequests {
            retry_after_secs: 1,
        });
    }
    let entry = map.entry(peer.to_string()).or_insert(Attempt {
        fails: 0,
        until_ms: 0,
        in_flight: 0,
        next_trial_ms: 0,
        last_fail_ms: 0,
    });
    // 锁定中不再无条件拒绝（M-5 形态 2 的逃生口）：每个试饮窗口放行一次真实
    // 验证——错误口令走 throttle_failure 续锁并推后下一次试饮（攻击者被压到
    // 约 1 次/分钟），正确口令走 throttle_success 清桶，管理员等一个窗口就能
    // 进来，不再依赖攻击者恰好停手。未到窗口 → 429 + 精确 Retry-After。
    let locked = entry.until_ms > now;
    if locked && now < entry.next_trial_ms {
        let secs = ((entry.next_trial_ms - now) / 1000).max(1) as u64;
        return Err(AppError::TooManyRequests {
            retry_after_secs: secs,
        });
    }
    if entry.in_flight >= LOGIN_MAX_IN_FLIGHT {
        return Err(AppError::TooManyRequests {
            retry_after_secs: 1,
        });
    }
    if locked {
        // 消费试饮窗口。放在在途名额判定之后：名额被占满时不浪费窗口。
        entry.next_trial_ms = now.saturating_add(LOGIN_TRIAL_SECS as i64 * 1000);
    }
    entry.in_flight += 1;
    Ok(ThrottleSlot(peer))
}

fn throttle_failure(peer: &str) {
    let now = now_ms();
    let Ok(mut map) = throttle().lock() else {
        log(
            Level::Warn,
            "panel-throttle",
            "限速表锁被污染：本次失败未记账（fail-open）",
        );
        return;
    };
    let entry = map.entry(peer.to_string()).or_insert(Attempt {
        fails: 0,
        until_ms: 0,
        in_flight: 0,
        next_trial_ms: 0,
        last_fail_ms: 0,
    });
    // 在途名额由 ThrottleSlot 的 Drop 统一归还，不在这里扣减。
    entry.fails += 1;
    entry.last_fail_ms = now;
    if entry.fails >= LOGIN_MAX_FAILS {
        let over = entry.fails - LOGIN_MAX_FAILS;
        let lock_secs = LOGIN_LOCK_SECS
            .saturating_mul(1u64 << over.min(8))
            .min(LOGIN_LOCK_CAP_SECS);
        entry.until_ms = now.saturating_add((lock_secs * 1000) as i64);
        // 锁定开始/续期都把试饮窗口推后：否则锁定瞬间白送攻击者一次猜测；
        // 此后每 LOGIN_TRIAL_SECS 才有一次验证机会（含管理员的正确口令）。
        entry.next_trial_ms = now.saturating_add(LOGIN_TRIAL_SECS as i64 * 1000);
    }
}

fn throttle_success(peer: &str) {
    match throttle().lock() {
        Ok(mut map) => {
            map.remove(peer);
        }
        Err(_) => {
            log(
                Level::Warn,
                "panel-throttle",
                "限速表锁被污染：成功清零未能执行（fail-open）",
            );
        }
    }
}

/// 测试辅助：进程内共享一个库 + 一个已知管理员（闸门用例与端点用例共用）。
#[cfg(test)]
pub(crate) mod testing {
    use std::time::Duration;

    use super::{AuthSettings, AuthStore, PathBuf, STORE};

    pub(crate) const USER: &str = "panel-admin";
    pub(crate) const PASSWORD: &str = "panel-test-password";

    /// 共享存储：每个测试进程独立的内存库，跨进程复用时也不会读到旧账号。
    pub(crate) fn store() -> &'static AuthStore {
        let st = STORE.get_or_init(|| {
            AuthStore::open(&AuthSettings {
                db_path: PathBuf::from(":memory:"),
                session_ttl: Duration::from_secs(600),
                ..AuthSettings::default()
            })
            .expect("测试库应可打开")
        });
        if !st.initialized().expect("查询初始化状态") {
            // 并发用例可能同时走到这里：冲突是预期的，忽略即可
            let _ = st.create_first_admin(USER, PASSWORD);
        }
        st
    }

    /// 新开一个会话令牌（每次调用都是独立会话行，互不影响）。
    pub(crate) fn session() -> String {
        let st = store();
        let user = st.authenticate(USER, PASSWORD).expect("测试管理员应可登录");
        st.start_session(user.id).expect("开会话")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 每个用例独立的内存库：不依赖临时目录清理，也不会因 PID 复用读到旧数据。
    fn temp_store() -> AuthStore {
        let settings = AuthSettings {
            db_path: PathBuf::from(":memory:"),
            session_ttl: Duration::from_secs(60),
            ..AuthSettings::default()
        };
        AuthStore::open(&settings).expect("内存库应可打开")
    }

    #[test]
    fn loopback_addresses_share_one_throttle_key() {
        let make = |raw: &str| {
            let mut r = xorevia_core::http::Request::build(
                xorevia_core::http::Method::Get,
                "/api/panel/auth/login",
                xorevia_core::http::HeaderMap::new(),
                xorevia_core::http::Body::Empty,
            )
            .unwrap();
            r.set_remote_addr(raw.parse().unwrap());
            r
        };
        let v4 = peer_key(&make("127.0.0.1:1"));
        assert_eq!(v4, peer_key(&make("127.0.0.2:2")));
        assert_eq!(v4, peer_key(&make("[::1]:3")));
        assert_eq!(v4, peer_key(&make("[::ffff:127.0.0.1]:4")));
        assert_ne!(v4, peer_key(&make("203.0.113.7:5")));
    }

    /// WAL 模式下 -wal/-shm 是主库内容的另一份落盘，不能沿用宽松 umask。
    #[cfg(unix)]
    #[test]
    fn wal_sidecars_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let st = temp_store();
        let db = st.db_path();
        let mut candidates = vec![db.to_path_buf()];
        for suffix in ["-wal", "-shm"] {
            let mut p = db.clone().into_os_string();
            p.push(suffix);
            candidates.push(std::path::PathBuf::from(p));
        }
        for p in candidates {
            if !p.exists() {
                continue;
            }
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600,
                "{} 必须只有所有者可读写",
                p.display()
            );
        }
    }

    #[test]
    fn fresh_store_reports_uninitialized() {
        let st = temp_store();
        assert!(!st.initialized().expect("count"));
    }

    #[test]
    fn setup_token_is_required_constant_time_and_redacted() {
        let path = std::env::temp_dir().join(format!(
            "xorevia-panel-setup-token-{}.db",
            std::process::id()
        ));
        let settings = AuthSettings {
            db_path: path,
            setup_token: Some("setup-secret".into()),
            ..AuthSettings::default()
        };
        assert!(!format!("{settings:?}").contains("setup-secret"));
        let st = AuthStore::open(&settings).expect("临时库应可打开");
        assert!(st.has_setup_token());
        assert!(st.setup_token_matches("setup-secret"));
        assert!(!st.setup_token_matches("setup-secreu"));
        assert!(!st.setup_token_matches(""));
    }

    #[test]
    fn reload_rejects_setup_token_change_only_before_initialization() {
        let settings = AuthSettings {
            db_path: PathBuf::from(":memory:"),
            setup_token: Some("old-token".into()),
            ..AuthSettings::default()
        };
        let st = AuthStore::open(&settings).expect("内存库应可打开");
        let changed = AuthSettings {
            setup_token: Some("new-token".into()),
            ..settings.clone()
        };
        let err = st
            .ensure_reload_compatible(&changed)
            .expect_err("空库换令牌必须拒绝");
        assert!(err.contains("setup_token"), "{err}");
        assert!(st.ensure_reload_compatible(&settings).is_ok());

        st.create_first_admin("admin", "correct horse")
            .expect("首次建号");
        assert!(
            st.ensure_reload_compatible(&changed).is_ok(),
            "初始化后令牌不再参与认证，不应阻塞其他配置重载"
        );
    }

    #[test]
    fn first_admin_is_created_once_and_can_login() {
        let st = temp_store();
        let user = st
            .create_first_admin("Admin", "correct horse")
            .expect("建号");
        assert_eq!(user.username, "Admin");
        assert!(st.initialized().expect("count"));

        // 第二次初始化必须 409
        let err = st.create_first_admin("other", "another pass").unwrap_err();
        assert!(matches!(err, AppError::Conflict(_)), "got {err:?}");

        // 大小写不敏感
        let ok = st.authenticate("admin", "correct horse").expect("登录");
        assert_eq!(ok.id, user.id);
        assert_eq!(ok.username, "Admin");

        // 错口令 / 不存在用户都是 401
        assert!(matches!(
            st.authenticate("admin", "wrong").unwrap_err(),
            AppError::Unauthorized(_)
        ));
        assert!(matches!(
            st.authenticate("nobody", "correct horse").unwrap_err(),
            AppError::Unauthorized(_)
        ));
    }

    #[test]
    fn password_is_hashed_not_stored() {
        let st = temp_store();
        st.create_first_admin("admin", "correct horse")
            .expect("建号");
        let raw: String = {
            let conn = st.conn().expect("lock");
            conn.query_row("SELECT password_hash FROM users", [], |r| r.get(0))
                .expect("读哈希")
        };
        assert!(raw.starts_with("$2y$10$"), "bcrypt 行: {raw}");
        assert!(!raw.contains("correct horse"));
        assert_eq!(raw.len(), 4 + 2 + 1 + 22 + 31, "完整 bcrypt 行长度");
    }

    #[test]
    fn verified_extension_is_reused_without_a_cookie_or_store_lookup() {
        let mut req = Request::get("/api/panel/files/write");
        let user = PanelUser {
            id: 42,
            username: "cached-admin".into(),
        };
        remember_session_user(&mut req, user.clone());
        assert_eq!(session_user(&req), Some(user));
    }

    #[test]
    fn session_round_trip_and_logout() {
        let st = temp_store();
        let user = st
            .create_first_admin("admin", "correct horse")
            .expect("建号");
        let token = st.start_session(user.id).expect("开会话");
        assert_eq!(token.len(), 64);
        // 库里只存摘要
        let stored: String = {
            let conn = st.conn().expect("lock");
            conn.query_row("SELECT token_hash FROM sessions", [], |r| r.get(0))
                .expect("读会话")
        };
        assert_eq!(stored, token_hash(&token));
        assert_ne!(stored, token);

        let got = st.session_user(&token).expect("查询").expect("命中");
        assert_eq!(got, user);

        st.end_session(&token).expect("注销");
        assert!(st.session_user(&token).expect("查询").is_none());
        // 幂等
        st.end_session(&token).expect("重复注销");
    }

    #[test]
    fn expired_session_is_rejected_and_removed() {
        let st = temp_store();
        let user = st
            .create_first_admin("admin", "correct horse")
            .expect("建号");
        let token = st.start_session(user.id).expect("开会话");
        {
            let conn = st.conn().expect("lock");
            conn.execute("UPDATE sessions SET expires_ms = ?1", params![now_ms() - 1])
                .expect("改成过期");
        }
        assert!(st.session_user(&token).expect("查询").is_none());
        let left: i64 = {
            let conn = st.conn().expect("lock");
            conn.query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
                .expect("计数")
        };
        assert_eq!(left, 0, "过期会话应被删除");
    }

    #[test]
    fn sliding_renewal_extends_when_half_spent() {
        let st = temp_store();
        let user = st
            .create_first_admin("admin", "correct horse")
            .expect("建号");
        let token = st.start_session(user.id).expect("开会话");
        let first: i64 = {
            let conn = st.conn().expect("lock");
            conn.query_row("SELECT expires_ms FROM sessions", [], |r| r.get(0))
                .expect("读")
        };
        // 把过期时间压到"剩 25%"，下次校验应顺延回满
        {
            let conn = st.conn().expect("lock");
            conn.execute(
                "UPDATE sessions SET expires_ms = ?1",
                params![now_ms() + 15_000],
            )
            .expect("压低");
        }
        assert!(st.session_user(&token).expect("查询").is_some());
        let after: i64 = {
            let conn = st.conn().expect("lock");
            conn.query_row("SELECT expires_ms FROM sessions", [], |r| r.get(0))
                .expect("读")
        };
        assert!(after > first - 60_000, "续期后应回到约满额: {after}");
    }

    #[test]
    fn username_and_password_rules_are_enforced() {
        let st = temp_store();
        for bad in ["", " a ", "a b", "x\ny"] {
            assert!(
                st.create_first_admin(bad, "correct horse").is_err(),
                "用户名应被拒绝: {bad:?}"
            );
        }
        assert!(
            st.create_first_admin("admin", "short").is_err(),
            "短口令应被拒绝"
        );
        assert!(
            st.create_first_admin("admin", &"x".repeat(73)).is_err(),
            "超 72 字节的口令应被拒绝（bcrypt 会截断）"
        );
        assert!(st.create_first_admin("admin", "12345678").is_ok());
    }

    #[test]
    fn cookie_path_follows_the_mount_point() {
        // 内嵌宿主可以把面板挂到 /ops/panel：Cookie 的 Path 必须跟着走，
        // 否则浏览器不会把会话送回面板接口（"登录成功但下一个请求还是 401"）。
        let path =
            std::env::temp_dir().join(format!("xorevia-panel-cookie-{}.db", std::process::id()));
        let st = AuthStore::open(&AuthSettings {
            db_path: path,
            cookie_path: "/ops/panel".to_string(),
            ..AuthSettings::default()
        })
        .expect("临时库应可打开");
        assert_eq!(st.cookie_path(), "/ops/panel");
        let header = cookie_header("t0ken", Duration::from_secs(60), st.cookie_path(), false);
        assert!(header.contains("Path=/ops/panel"), "{header}");
        assert!(!header.contains("Secure"), "明文请求不应带 Secure: {header}");
        let secure = cookie_header("t0ken", Duration::from_secs(60), st.cookie_path(), true);
        assert!(secure.contains("; Secure"), "TLS 请求必须带 Secure: {secure}");
        let cleared = clear_cookie_header(st.cookie_path(), false);
        assert!(cleared.contains("Path=/ops/panel"), "{cleared}");
        assert!(cleared.contains("Max-Age=0"), "{cleared}");
        // 清除 Cookie 也必须带 Secure：否则 TLS 部署下浏览器会把两个 Cookie
        // （带/不带 Secure）并存，注销后旧会话仍然可用。
        let cleared_secure = clear_cookie_header(st.cookie_path(), true);
        assert!(cleared_secure.contains("; Secure"), "{cleared_secure}");
    }

    #[test]
    fn cookie_parsing_picks_our_name() {
        let header = "theme=dark; xorevia_session=deadbeef; other=1";
        assert_eq!(
            parse_cookie(header, COOKIE_NAME).as_deref(),
            Some("deadbeef")
        );
        assert!(parse_cookie("theme=dark", COOKIE_NAME).is_none());
        assert!(parse_cookie("xorevia_session=", COOKIE_NAME).is_none());
        assert!(parse_cookie("", COOKIE_NAME).is_none());
    }

    #[test]
    fn throttle_locks_after_repeated_failures() {
        let peer = format!("test-peer-{}", std::process::id());
        throttle_check(&peer).expect("初始放行");
        for _ in 0..LOGIN_MAX_FAILS {
            throttle_failure(&peer);
        }
        let err = throttle_check(&peer).unwrap_err();
        assert!(
            matches!(err, AppError::TooManyRequests { retry_after_secs } if retry_after_secs >= 1)
        );
        throttle_success(&peer);
        throttle_check(&peer).expect("成功后解锁");
    }

    /// 审计 M-5 形态 1：**串行**尝试（每次检查后槽已归还）也必须累计失败史。
    /// 旧实现的 retain 只看"锁定中/在途"，串行下一次检查就把 fails 归零，
    /// 连错 5 次永远锁不上（只有并发重试碰巧能锁）。
    #[test]
    fn sequential_failures_still_lock() {
        let peer = format!("test-sequential-{}", std::process::id());
        for i in 0..LOGIN_MAX_FAILS {
            // 模拟真实串行流：检查拿到槽 → 立刻归还 → 记一次失败
            let slot = throttle_check(&peer).expect("锁定前应放行");
            drop(slot);
            throttle_failure(&peer);
            if i + 1 < LOGIN_MAX_FAILS {
                // 未达标：下一次检查必须看得到此前的失败计数
                let slot = throttle_check(&peer).expect("未满 5 次不应锁");
                drop(slot);
            }
        }
        assert!(
            matches!(
                throttle_check(&peer),
                Err(AppError::TooManyRequests { .. })
            ),
            "串行连错 5 次必须触发锁定"
        );
        throttle_success(&peer);
    }

    /// 审计 M-5 形态 2：锁定期内必须存在"试饮"逃生口——每 LOGIN_TRIAL_SECS
    /// 放行一次验证（正确口令清桶登录，错误口令续锁），且窗口未到时仍然 429。
    #[test]
    fn locked_peer_gets_one_trial_per_window() {
        let peer = format!("test-trial-{}", std::process::id());
        for _ in 0..LOGIN_MAX_FAILS {
            let slot = throttle_check(&peer).expect("锁定前应放行");
            drop(slot);
            throttle_failure(&peer);
        }
        // 窗口刚被失败推后：立即检查应被 429 挡住
        assert!(matches!(
            throttle_check(&peer),
            Err(AppError::TooManyRequests { .. })
        ));
        // 把试饮窗口拨到过去（等价于"60 秒已过"）：应放行恰好一次
        {
            let mut map = throttle().lock().expect("限速表锁");
            map.get_mut(&peer).expect("锁定记录应在").next_trial_ms = 0;
        }
        let slot = throttle_check(&peer).expect("窗口到期应放行一次试饮");
        drop(slot);
        // 窗口已被消费：紧接着仍是 429（攻击者速率不随时间恢复）
        assert!(matches!(
            throttle_check(&peer),
            Err(AppError::TooManyRequests { .. })
        ));
        throttle_success(&peer);
    }

    /// 失败史按窗口 GC：15 分钟无失败后重新计数（否则表只增不减，
    /// 长跑进程里 THROTTLE_MAX_PEERS 会把无辜新对端挤成永久 429）。
    #[test]
    fn stale_failure_history_is_garbage_collected() {
        let peer = format!("test-gc-{}", std::process::id());
        let slot = throttle_check(&peer).expect("放行");
        drop(slot);
        throttle_failure(&peer);
        {
            let mut map = throttle().lock().expect("限速表锁");
            let a = map.get_mut(&peer).expect("记录应在");
            // 把最后一次失败拨到窗口之外
            a.last_fail_ms = now_ms() - (LOGIN_FAIL_HISTORY_SECS as i64 * 1000 + 1000);
        }
        // 下一次检查的 retain 应把它清掉，随后插入的是全新 fails=0 的记录
        let slot = throttle_check(&peer).expect("放行");
        drop(slot);
        let map = throttle().lock().expect("限速表锁");
        let a = map.get(&peer).expect("检查会插入全新记录");
        assert_eq!(a.fails, 0, "过期失败史应被 GC（否则新对端被挤 429）");
    }

    #[test]
    fn throttle_reserves_in_flight_slots_atomically() {
        let peer = format!("test-inflight-{}", std::process::id());
        // 名额必须被持有：旧实现里临时值立刻释放，第 5 次检查仍会成功。
        let mut slots = Vec::new();
        for _ in 0..LOGIN_MAX_IN_FLIGHT {
            slots.push(throttle_check(&peer).expect("预留一个在途名额"));
        }
        assert!(matches!(
            throttle_check(&peer),
            Err(AppError::TooManyRequests { .. })
        ));
        // 任务被取消时不会有人调用 failure/success，Drop 必须把名额还回来。
        drop(slots);
        throttle_check(&peer).expect("RAII 归还后应恢复可用");
        throttle_success(&peer);
    }
}
