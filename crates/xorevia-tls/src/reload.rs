//! 证书 / 私钥热更新（证书 reload 感知）。
//!
//! nginx 的证书更新走 `nginx -s reload`（SIGHUP）：重新读配置、重建 SSL_CTX，
//! 老 worker 把手上的连接跑完再退场。本仓不做 master/worker，但可以做到**同语义
//! 的单进程版本**：监听套接字与 TLS 会话/缓存**保持不变**，只把"握手时用哪份
//! 证书/私钥"原子换掉。
//!
//! 实现的关键点：`rustls::ServerConfig` 交给 `TlsAcceptor` 后就冻结了，但
//! `ResolvesServerCert` 是 `Arc` 共享的、每握手调用一次。因此把解析器包一层
//! [`RotatingResolver`]，它每次握手读当前快照；换证书 = 换这个快照，**不需要**
//! 重建 `ServerConfig`——
//!
//! - 在途连接继续用握完手时的会话（已协商的证书不会因为新证书而改变）；
//! - 新连接看到新证书；
//! - 加载失败**保留旧证书**（`nginx` 在 reload 失败时同样继续用旧配置）；
//! - 会话缓存与 ticket 密钥不受影响（nginx 的 shared 缓存同样跨 reload 存活）。
//!
//! ## 两种"感知"方式
//!
//! 1. **显式重载**（对齐 nginx）：[`TlsAcceptor::reload_certificates`] /
//!    [`TlsAcceptor::reload_certificates_from_files`] / [`TlsAcceptor::reload_sni_certificate`]。
//!    上层收到 SIGHUP / 管理接口指令后调用一次即可。
//! 2. **文件轮询**（本仓便利项，非 nginx 行为）：[`TlsConfig::watch_cert_files`]，
//!    按 mtime + 长度判定变化，变了就重载。用它是因为本仓的单进程 reload 通道
//!    （`xorevia-rt::reload`）目前只换派发器，没有把 TLS 句柄暴露给配置加载器；
//!    轮询可以让"改了证书文件就生效"在没有任何额外接线时也成立。
//!
//! ## 边界
//!
//! - 只换证书与私钥。协议版本、套件、mTLS 校验根、ALPN、OCSP staple 都不随
//!   reload 改变（nginx 改这些同样需要重建配置；本框架要重建 `TlsAcceptor`）。
//! - 文件轮询只覆盖"经 `TlsConfig::from_files` / `add_sni_files` 登记过的路径"，
//!   以 PEM 字节方式配置的证书没有路径可轮询，只能用显式重载。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock, Weak};
use std::time::{Duration, SystemTime};

use rustls::crypto::CryptoProvider;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use xorevia_core::error::AppError;

use crate::{
    RejectResolver, SingleCertResolver, SniPair, SniResolver, normalize_sni, split_pem_certs,
};

/// 证书材料：DER 证书链 + PEM 私钥。
pub(crate) fn pair_from_parts(certs: &[Vec<u8>], key_pem: &[u8]) -> SniPair {
    SniPair {
        certs: certs.to_vec(),
        key: key_pem.to_vec(),
    }
}

/// 从 PEM 字节构造一份证书材料（证书必须是 DER 解析成功、私钥必须能加载）。
pub(crate) fn pair_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> xorevia_core::Result<SniPair> {
    Ok(SniPair {
        certs: split_pem_certs(cert_pem)?,
        key: key_pem.to_vec(),
    })
}

/// 按当前材料装配一份解析器。
///
/// 私钥加载失败会在这里暴露，调用方据此**不**提交新快照 —— 坏证书永远不会上线。
pub(crate) fn build_resolver(
    provider: Arc<CryptoProvider>,
    default: &SniPair,
    sni: &[(String, SniPair)],
    reject: bool,
) -> xorevia_core::Result<Arc<dyn ResolvesServerCert>> {
    if reject {
        return Ok(Arc::new(RejectResolver));
    }
    let base = crate::certified_key(provider.as_ref(), &default.certs, &default.key)?;
    if sni.is_empty() {
        return Ok(Arc::new(SingleCertResolver { key: base }));
    }
    Ok(Arc::new(SniResolver::new(sni, provider, Some(base))?))
}

/// 可原子替换的证书快照。
pub(crate) struct ReloadState {
    provider: Arc<CryptoProvider>,
    reject: bool,
    default: RwLock<SniPair>,
    sni: RwLock<Vec<(String, SniPair)>>,
    current: RwLock<Arc<dyn ResolvesServerCert>>,
}

impl ReloadState {
    pub(crate) fn new(
        provider: Arc<CryptoProvider>,
        default: SniPair,
        sni: &[(String, SniPair)],
        reject: bool,
    ) -> xorevia_core::Result<Arc<ReloadState>> {
        // 与 `SniResolver` 内部一致地规范化名字，避免诊断输出与实际匹配规则漂移
        let sni: Vec<(String, SniPair)> = sni
            .iter()
            .map(|(name, pair)| (normalize_sni(name), pair.clone()))
            .collect();
        let current = build_resolver(provider.clone(), &default, &sni, reject)?;
        Ok(Arc::new(ReloadState {
            provider,
            reject,
            default: RwLock::new(default),
            sni: RwLock::new(sni),
            current: RwLock::new(current),
        }))
    }

    /// 当前生效的解析器（握手期读）。
    pub(crate) fn current(&self) -> Arc<dyn ResolvesServerCert> {
        self.current
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// 换默认证书。先装配成功再提交，失败时旧证书继续服务。
    pub(crate) fn reload_default(&self, cert_pem: &[u8], key_pem: &[u8]) -> xorevia_core::Result<()> {
        let next = pair_from_pem(cert_pem, key_pem)?;
        let sni = self.sni.read().unwrap_or_else(|p| p.into_inner()).clone();
        let resolver = build_resolver(self.provider.clone(), &next, &sni, self.reject)?;
        *self.default.write().unwrap_or_else(|p| p.into_inner()) = next;
        *self.current.write().unwrap_or_else(|p| p.into_inner()) = resolver;
        Ok(())
    }

    /// 换（或新增）一个 SNI 证书。名字按 `SniResolver` 的规则规范化。
    pub(crate) fn reload_sni(
        &self,
        name: &str,
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> xorevia_core::Result<()> {
        let pair = pair_from_pem(cert_pem, key_pem)?;
        let name = normalize_sni(name);
        let mut sni = self.sni.read().unwrap_or_else(|p| p.into_inner()).clone();
        match sni.iter_mut().find(|(n, _)| *n == name) {
            Some(entry) => entry.1 = pair,
            None => sni.push((name, pair)),
        }
        let default = self
            .default
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let resolver = build_resolver(self.provider.clone(), &default, &sni, self.reject)?;
        *self.sni.write().unwrap_or_else(|p| p.into_inner()) = sni;
        *self.current.write().unwrap_or_else(|p| p.into_inner()) = resolver;
        Ok(())
    }

    /// 已配置的 SNI 名字（诊断用）。
    pub(crate) fn sni_names(&self) -> Vec<String> {
        self.sni
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(n, _)| n.clone())
            .collect()
    }
}

/// 握手期总是取"当前快照"的解析器。
pub(crate) struct RotatingResolver {
    state: Arc<ReloadState>,
}

impl RotatingResolver {
    pub(crate) fn new(state: Arc<ReloadState>) -> RotatingResolver {
        RotatingResolver { state }
    }
}

impl std::fmt::Debug for RotatingResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotatingResolver")
            .field("sni_names", &self.state.sni_names())
            .finish()
    }
}

impl ResolvesServerCert for RotatingResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // 只取一次快照：reload 发生在这一次之后也不会把同一次握手劈成两半
        self.state.current().resolve(client_hello)
    }
}

/// 轮询目标：`None` 名字 = 默认证书。
#[derive(Clone, Debug)]
pub(crate) struct WatchTarget {
    pub(crate) name: Option<String>,
    pub(crate) cert: PathBuf,
    pub(crate) key: PathBuf,
}

/// 文件指纹。用 mtime + 长度：原子替换（rename）会换 mtime；
/// 大小写在同一秒内替换也能靠长度区分，足以覆盖部署工具的实际行为。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Stamp {
    modified: Option<SystemTime>,
    len: u64,
}

fn stamp(path: &Path) -> Option<Stamp> {
    let meta = std::fs::metadata(path).ok()?;
    Some(Stamp {
        modified: meta.modified().ok(),
        len: meta.len(),
    })
}

/// 启动文件轮询任务。
///
/// 首次只记录指纹（不立刻重载，启动时已经加载过）；之后每次变化都重载，
/// 失败保留旧证书并在下一个周期重试（半写文件/`mv` 未完成都属于这种情况）。
pub(crate) fn spawn_cert_watch(
    state: Arc<ReloadState>,
    targets: Vec<WatchTarget>,
    interval: Duration,
) -> xorevia_core::Result<tokio::task::JoinHandle<()>> {
    if interval.is_zero() {
        return Err(AppError::Internal("证书文件轮询间隔必须大于 0".to_string()));
    }
    let handle = tokio::runtime::Handle::try_current().map_err(|_| {
        AppError::Internal("配置了证书文件轮询，但当前没有 Tokio 运行时".to_string())
    })?;

    let mut last: HashMap<usize, Option<(Stamp, Stamp)>> = HashMap::new();
    for (i, t) in targets.iter().enumerate() {
        last.insert(i, stamp(&t.cert).zip(stamp(&t.key)));
    }

    // 只保留 Weak：acceptor 被丢弃后轮询自然退出，不会泄漏任务
    let weak: Weak<ReloadState> = Arc::downgrade(&state);
    drop(state);

    Ok(handle.spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let Some(state) = weak.upgrade() else {
                return;
            };
            for (i, target) in targets.iter().enumerate() {
                let now = match (stamp(&target.cert), stamp(&target.key)) {
                    (Some(c), Some(k)) => (c, k),
                    // 文件暂时读不到（被删除/尚未写完）→ 下个周期再看
                    _ => continue,
                };
                // 首次没读到指纹：这次读到就当作变化
                let changed = last
                    .get(&i)
                    .and_then(|prev| prev.as_ref())
                    .is_none_or(|prev| *prev != now);
                if !changed {
                    continue;
                }
                let loaded = (|| -> xorevia_core::Result<()> {
                    let cert_pem = std::fs::read(&target.cert).map_err(|e| {
                        AppError::Internal(format!("读取证书失败 {}: {e}", target.cert.display()))
                    })?;
                    let key_pem = std::fs::read(&target.key).map_err(|e| {
                        AppError::Internal(format!("读取私钥失败 {}: {e}", target.key.display()))
                    })?;
                    match &target.name {
                        None => state.reload_default(&cert_pem, &key_pem),
                        Some(name) => state.reload_sni(name, &cert_pem, &key_pem),
                    }
                })();
                match loaded {
                    Ok(()) => {
                        last.insert(i, Some(now));
                        eprintln!(
                            "xorevia-tls: 已重载证书 {}（SNI={}）",
                            target.cert.display(),
                            target.name.as_deref().unwrap_or("<default>")
                        );
                    }
                    // 失败不更新指纹 → 下个周期继续重试；旧证书仍在服务
                    Err(e) => eprintln!(
                        "xorevia-tls: 证书重载失败（保留旧证书）{}: {e:?}",
                        target.cert.display()
                    ),
                }
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider() -> Arc<CryptoProvider> {
        Arc::new(rustls::crypto::ring::default_provider())
    }

    /// "看起来像证书"但不合法的 PEM：用于验证失败路径不提交快照。
    const BAD_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

    #[test]
    fn malformed_material_is_rejected() {
        let e = pair_from_pem(b"no pem here", b"x").expect_err("无证书必须报错");
        assert!(matches!(e, AppError::Internal(_)), "{e:?}");
        assert!(
            pair_from_pem(BAD_PEM, b"x").is_ok(),
            "DER 内容是占位，PEM 结构合法"
        );
    }

    #[test]
    fn failed_reload_keeps_previous_resolver() {
        let state = ReloadState::new(
            provider(),
            pair_from_parts(&[vec![0x30, 0x00]], b"not a key"),
            &[],
            true,
        )
        .expect("reject 模式不加载私钥");
        let before = state.current();
        // 非 reject 才走私钥加载；这里 reject 模式下坏 PEM 也应先在解析层失败
        let e = state
            .reload_default(b"garbage", b"junk")
            .expect_err("非法 PEM 必须报错");
        assert!(matches!(e, AppError::Internal(_)), "{e:?}");
        assert!(
            Arc::ptr_eq(&before, &state.current()),
            "重载失败必须保留旧解析器"
        );
    }

    #[test]
    fn zero_interval_is_rejected() {
        let state = ReloadState::new(
            provider(),
            pair_from_parts(&[vec![0x30, 0x00]], b"not a key"),
            &[],
            true,
        )
        .expect("reject 解析器");
        let e = spawn_cert_watch(state, Vec::new(), Duration::ZERO).expect_err("0 间隔必须报错");
        assert!(format!("{e:?}").contains("大于 0"), "{e:?}");
    }

    #[test]
    fn sni_names_are_normalized() {
        let state = ReloadState::new(
            provider(),
            pair_from_parts(&[vec![0x30, 0x00]], b"not a key"),
            &[(
                " API.Example.COM. ".to_string(),
                pair_from_parts(&[vec![0x30, 0x00]], b"k"),
            )],
            true,
        )
        .expect("reject 解析器");
        assert_eq!(
            state.sni_names(),
            vec!["api.example.com"],
            "构造时也要规范化"
        );
    }
}
