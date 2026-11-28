//! OCSP stapling。
//!
//! 对应 nginx 指令：
//! - `ssl_stapling on | off` —— 把证书签发者的 OCSP 响应放进 TLS `status_request`；
//! - `ssl_stapling_responder` / 后台刷新 —— 定期重新拉取 staple；
//! - `ssl_stapling_verify on | off` + `ssl_trusted_certificate` —— 见下。
//!
//! 实现方式：只做"把调用方提供的 DER 字节挂到 `CertifiedKey.ocsp` 上"，并在握手期
//! 通过 `ResolvesServerCert` 读取最新值。因此后台刷新只需替换共享槽里的字节，
//! **不需要重建 `ServerConfig`**：`ServerConfig` 一旦交给 `TlsAcceptor` 就冻结了，
//! 而解析器是 `Arc` 共享的。
//!
//! ## `ssl_stapling_verify` / `ssl_trusted_certificate`
//!
//! 已实现（见 `ocsp_verify` 模块）：解析 ASN.1 `OCSPResponse`、用
//! `ssl_trusted_certificate` 的 CA 验证响应签名与证书链（委托 responder 必须有
//! `id-kp-OCSPSigning`）、把 `CertID` 绑定到**本地这张证书**（serial +
//! `issuerNameHash` / `issuerKeyHash` 的 SHA-1 比对）、检查
//! `thisUpdate` / `nextUpdate` 新鲜度。
//!
//! 校验时机有两处，与 nginx 的"取到就校验"一致：
//!
//! 1. **启动期**：`TlsAcceptor` 装配时把已配置的 staple 全部过一遍，失败直接报错，
//!    不会带着一份非法 staple 起服务；
//! 2. **刷新期**：`OcspRefresh` 每次拿到新响应先验签，失败保留旧 staple。
//!
//! **不存在** `stapling_verify(true)` 却什么都不校验的空开关：打开后上面两项检查
//! 是硬性的。`CertID` 只支持 SHA-1 摘要（详见 `ocsp_verify` 的受控偏差清单）。

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock, Weak};
use std::time::Duration;

use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use xorevia_core::error::AppError;

use crate::ocsp_verify::{LeafBinding, Verifier};

/// OCSP 响应来源（后台刷新用）。
///
/// 调用方负责"拿一个合法的 OCSP 响应 DER"（例如用现成的 OCSP 客户端库，
/// 或在部署流水线里预先生成）。本框架只负责定时替换与握手期下发。
pub trait OcspFetcher: Send + Sync + 'static {
    /// 拉取一次 OCSP 响应 DER。返回 `Err` 时保留旧 staple。
    fn fetch(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + '_>>;
}

impl<F, Fut> OcspFetcher for F
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Vec<u8>, String>> + Send + 'static,
{
    fn fetch(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + '_>> {
        Box::pin(self())
    }
}

/// 后台刷新配置。
#[derive(Clone)]
pub struct OcspRefresh {
    pub(crate) interval: Duration,
    pub(crate) fetcher: Arc<dyn OcspFetcher>,
}

impl OcspRefresh {
    /// 每 `interval` 拉取一次。首次拉取在启动时立即执行。
    ///
    /// `interval` 必须大于 0；否则构造 `TlsAcceptor` 时报错（`tokio::time::interval` 不接受 0）。
    pub fn new(interval: Duration, fetcher: impl OcspFetcher) -> OcspRefresh {
        OcspRefresh {
            interval,
            fetcher: Arc::new(fetcher),
        }
    }
}

/// staple 共享槽：默认证书一份，按 SNI 名可另配。
#[derive(Clone, Debug)]
pub(crate) struct StapleStore {
    inner: Arc<StapleState>,
}

#[derive(Debug, Default)]
struct StapleState {
    default: RwLock<Option<Vec<u8>>>,
    named: RwLock<HashMap<String, Vec<u8>>>,
    /// 每份 staple 绑定的本地证书（`None` 键 = 默认证书）。
    bindings: RwLock<HashMap<Option<String>, LeafBinding>>,
    /// `ssl_stapling_verify on` 时装上；`None` = 不验签（nginx 默认）。
    verifier: RwLock<Option<Arc<Verifier>>>,
}

impl StapleStore {
    pub(crate) fn new() -> StapleStore {
        StapleStore {
            inner: Arc::new(StapleState::default()),
        }
    }

    /// 装上（或卸下）`ssl_stapling_verify` 的验签器。
    ///
    /// 装上的同时把**已有的** staple 全部重验一遍：启动期装配失败就让 `into_acceptor`
    /// 报错，不允许带着一份没验过的 staple 起服务。
    pub(crate) fn set_verifier(&self, verifier: Option<Arc<Verifier>>) -> Result<(), String> {
        *self
            .inner
            .verifier
            .write()
            .unwrap_or_else(|p| p.into_inner()) = verifier;
        let Some(verifier) = self.verifier() else {
            return Ok(());
        };
        let default = self
            .inner
            .default
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(der) = default {
            let binding = self
                .binding(None)
                .ok_or_else(|| "默认证书的 OCSP staple 缺少 CertID 绑定材料".to_string())?;
            verifier
                .verify(&der, &binding)
                .map_err(|e| format!("默认证书的 OCSP staple 验签失败: {e}"))?;
        }
        let named = self
            .inner
            .named
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        for (name, der) in named {
            let binding = self
                .binding(Some(&name))
                .ok_or_else(|| format!("SNI {name} 的 OCSP staple 缺少 CertID 绑定材料"))?;
            verifier
                .verify(&der, &binding)
                .map_err(|e| format!("SNI {name} 的 OCSP staple 验签失败: {e}"))?;
        }
        Ok(())
    }

    /// 记录默认证书的 `CertID` 绑定材料（装配时与证书热更新后各设一次）。
    pub(crate) fn set_default_binding(&self, binding: LeafBinding) {
        self.inner
            .bindings
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(None, binding);
    }

    /// 记录某个 SNI 证书的 `CertID` 绑定材料。
    pub(crate) fn set_named_binding(&self, name: &str, binding: LeafBinding) {
        self.inner
            .bindings
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(Some(crate::normalize_sni(name)), binding);
    }

    /// 已配置的 named staple 名称（装配 `CertID` 绑定用）。
    pub(crate) fn named_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .inner
            .named
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .cloned()
            .collect();
        names.sort();
        names
    }

    /// 取某份 staple 的绑定材料：SNI 精确命中优先，其次默认证书。
    pub(crate) fn binding(&self, sni: Option<&str>) -> Option<LeafBinding> {
        let bindings = self
            .inner
            .bindings
            .read()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(name) = sni
            && let Some(binding) = bindings.get(&Some(crate::normalize_sni(name)))
        {
            return Some(binding.clone());
        }
        bindings.get(&None).cloned()
    }

    pub(crate) fn verifier(&self) -> Option<Arc<Verifier>> {
        self.inner
            .verifier
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub(crate) fn set_default(&self, der: Vec<u8>) {
        *self
            .inner
            .default
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(der);
    }

    pub(crate) fn set_named(&self, name: &str, der: Vec<u8>) {
        self.inner
            .named
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(crate::normalize_sni(name), der);
    }

    /// 取某个名字**专门配置**的 staple（不回退默认）。
    ///
    /// `for_vhost` 派生独立端点时用：只把该 vhost 自己的 staple 带过去，
    /// 避免把默认证书的 staple 挂到另一张证书上。
    pub(crate) fn named_staple(&self, name: &str) -> Option<Vec<u8>> {
        self.inner
            .named
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&crate::normalize_sni(name))
            .cloned()
    }

    /// 取当前 staple：优先 SNI 精确匹配，其次默认证书。
    pub(crate) fn get(&self, sni: Option<&str>) -> Option<Vec<u8>> {
        if let Some(name) = sni {
            let named = self.inner.named.read().unwrap_or_else(|p| p.into_inner());
            if let Some(v) = named.get(&crate::normalize_sni(name)) {
                return Some(v.clone());
            }
        }
        self.inner
            .default
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn downgrade(&self) -> Weak<StapleState> {
        Arc::downgrade(&self.inner)
    }
}

/// 在任意解析器外面套一层"握手期取最新 staple"。
///
/// 每次命中只克隆一次 `CertifiedKey`（证书 `Vec` + `Arc<dyn SigningKey>`），
/// 不复制私钥材料，开销可接受；换来的是刷新时**不需要**替换 `ServerConfig`。
pub(crate) struct StaplingResolver {
    inner: Arc<dyn ResolvesServerCert>,
    store: StapleStore,
}

impl std::fmt::Debug for StaplingResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaplingResolver")
            .field("has_staple", &self.store.get(None).is_some())
            .finish()
    }
}

impl StaplingResolver {
    pub(crate) fn new(inner: Arc<dyn ResolvesServerCert>, store: StapleStore) -> StaplingResolver {
        StaplingResolver { inner, store }
    }
}

impl ResolvesServerCert for StaplingResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name().map(str::to_owned);
        let base = self.inner.resolve(client_hello)?;
        match self.store.get(sni.as_deref()) {
            None => Some(base),
            Some(staple) => {
                let mut key = (*base).clone();
                key.ocsp = Some(staple);
                Some(Arc::new(key))
            }
        }
    }
}

/// 启动后台刷新任务。
///
/// 任务通过 `Weak` 观察 `StapleStore`；acceptor 被丢弃后任务自然退出，不会泄漏。
pub(crate) fn spawn_refresh(store: StapleStore, refresh: OcspRefresh) -> xorevia_core::Result<()> {
    if refresh.interval.is_zero() {
        return Err(AppError::Internal("OCSP 刷新间隔必须大于 0".to_string()));
    }
    let handle = tokio::runtime::Handle::try_current().map_err(|_| {
        AppError::Internal("配置了 OCSP 后台刷新，但当前没有 Tokio 运行时".to_string())
    })?;
    let weak = store.downgrade();
    handle.spawn(async move {
        let mut ticker = tokio::time::interval(refresh.interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let Some(state) = weak.upgrade() else {
                return;
            };
            match refresh.fetcher.fetch().await {
                Ok(der) if !der.is_empty() => {
                    // `ssl_stapling_verify on` 时先验签再落槽：验不过就保留旧 staple，
                    // 绝不把一份没验过（或已过期、或不属于当前证书）的响应发给客户端。
                    if let Some(verifier) = store.verifier() {
                        let Some(binding) = store.binding(None) else {
                            eprintln!("xorevia-tls: OCSP 刷新缺少默认证书的绑定材料（保留旧 staple）");
                            continue;
                        };
                        if let Err(e) = verifier.verify(&der, &binding) {
                            eprintln!("xorevia-tls: OCSP 刷新响应验签失败（保留旧 staple）: {e}");
                            continue;
                        }
                    }
                    *state.default.write().unwrap_or_else(|p| p.into_inner()) = Some(der);
                }
                Ok(_) => eprintln!("xorevia-tls: OCSP 刷新返回空响应，保留旧 staple"),
                // 刷新失败必须保留旧 staple：清空会让正在使用的连接突然失去 staple
                Err(e) => eprintln!("xorevia-tls: OCSP 刷新失败（保留旧 staple）: {e}"),
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_and_named_staples() {
        let store = StapleStore::new();
        assert_eq!(store.get(None), None);
        store.set_default(vec![1, 2, 3]);
        assert_eq!(store.get(None), Some(vec![1, 2, 3]));
        assert_eq!(store.get(Some("api.example.com")), Some(vec![1, 2, 3]));

        store.set_named("API.Example.COM", vec![4, 5]);
        assert_eq!(
            store.get(Some("api.example.com")),
            Some(vec![4, 5]),
            "SNI 精确命中优先于默认"
        );
        assert_eq!(
            store.get(Some("other.example.com")),
            Some(vec![1, 2, 3]),
            "未命中回退默认"
        );
        assert_eq!(store.get(None), Some(vec![1, 2, 3]), "无 SNI 用默认");
    }

    #[test]
    fn store_is_shared_across_clones() {
        let store = StapleStore::new();
        let clone = store.clone();
        store.set_default(vec![7]);
        assert_eq!(clone.get(None), Some(vec![7]), "克隆必须共享同一槽");
    }

    #[test]
    fn zero_interval_is_rejected() {
        let store = StapleStore::new();
        let refresh = OcspRefresh::new(Duration::ZERO, || async { Ok(vec![1]) });
        let e = spawn_refresh(store, refresh).expect_err("0 间隔必须报错");
        assert!(format!("{e:?}").contains("大于 0"), "{e:?}");
    }

    #[test]
    fn refresh_updates_store_and_keeps_old_on_error() {
        let store = StapleStore::new();
        let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // 第三次及以后的拉取先阻塞，直到本测试确认"失败不清空"后再放行——
        // 否则慢机器上第 3 个 tick 可能抢在断言前把 store 改成 [2]（曾偶发红灯）。
        let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let c = counter.clone();
        let r = release.clone();
        let fetch = move || {
            let n = c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let blocked = r.clone();
            async move {
                match n {
                    0 => Ok(vec![1]),
                    1 => Err("网络错误".to_string()),
                    _ => {
                        while !blocked.load(std::sync::atomic::Ordering::SeqCst) {
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                        Ok(vec![2])
                    }
                }
            }
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime");
        let _guard = rt.enter();
        spawn_refresh(
            store.clone(),
            OcspRefresh::new(Duration::from_millis(20), fetch),
        )
        .expect("应当能启动刷新任务");

        rt.block_on(async {
            // 第一次 tick 立即执行。并行跑测试时调度会有抖动，按轮询等到条件成立，
            // 而不是赌一个固定 sleep（曾因 10ms 不够而偶发红灯）。
            wait_until(&counter, 1).await;
            assert_eq!(
                store.get(None),
                Some(vec![1]),
                "启动后应立即拉到首个 staple"
            );
            // 第二次失败 → 保留旧值（第 3 次拉取被 release 挡住，不会改写断言基准）
            wait_until(&counter, 2).await;
            assert_eq!(store.get(None), Some(vec![1]), "刷新失败不得清空 staple");
            // 放行后第三次成功 → 更新（计数在 fetch 之前自增，需轮询等写回）
            release.store(true, std::sync::atomic::Ordering::SeqCst);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while store.get(None) != Some(vec![2]) {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "第三次拉取成功后 staple 仍未更新"
                );
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });

        async fn wait_until(counter: &Arc<std::sync::atomic::AtomicUsize>, n: usize) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while counter.load(std::sync::atomic::Ordering::SeqCst) < n {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "等待第 {n} 次拉取超时"
                );
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            // 让"拉取完成后写回 store"也跑到：fetch 与写回在同一个任务里，
            // 计数自增发生在 fetch 之前，所以再让出一次调度
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}
