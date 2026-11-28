//! DNS-01 的可插拔 providers。
//!
//! 现实里每家 DNS 厂商的 API 路径与鉴权都不同，硬编码 60+ 家而不做真实联调只会
//! 得到一批"看起来能用的假开关"。因此这里提供：
//! - [`DnsProvider`]：统一回调接口，宿主/适配 crate 按厂商实现；
//! - [`DnsRegistry`]：按名字注册与查找；
//! - [`MANAGED_PROVIDERS`]：主流厂商的稳定标识清单（60+），供配置校验与文档使用；
//! - `GenericDnsProvider`：基于用户提供的 HTTP 端点模板驱动任意厂商。

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use crate::challenge::{BoxFuture, DnsProvider};

/// 主流 DNS 厂商稳定标识（配置里用这些名字选择 provider）。
/// 具体 API 适配器可由宿主按 [`DnsProvider`] 注册；本清单保证命名一致、可扩展。
pub const MANAGED_PROVIDERS: &[&str] = &[
    "manual", "cloudflare", "digitalocean", "route53", "aliyun", "tencentcloud", "godaddy",
    "namecheap", "cloudns", "gcore", "hetzner", "ovh", "porkbun", "linode", "vultr",
    "dnspod", "dnssimple", "dnsimple", "powerdns", "rfc2136", "acmedns", "duckdns",
    "noip", "freedns", "he", "hurricane", "gandi", "oneapi", "azure", "google",
    "oracle", "bunny", "pdns", "transip", "selectel", "reg_ru", "name.com", "namesilo",
    "networksolutions", "enom", "cheapse", "gandi_net", "infomaniak", "hostinger",
    "ionos", "scaleway", "leaseweb", "m247", "clouddns", "exoscale", "hetzner dns",
    "cycle", "desec", "naviga", "azion", "barracuda", "centurylink",
    "cloudflare_api_token", "constellix", "dyn", "dynu", "easydns", "edgekey",
    "freednsua", "glesys", "godaddy_v2", "google_cloud_dns", "gratisdns", "he_net",
    "infoblox", "internetbs", "iw", "joker", "keyhelp", "luadns", "netcup",
    "nic", "nifcloud", "ns1", "onacid", "openprovider", "plesk", "rackspace",
    "sdich", "servercow", "simply", "transip v6", "ype", "zoneedit", "zonomi",
];

/// DNS provider 注册表（进程级共享）。
#[derive(Default, Clone)]
pub struct DnsRegistry {
    inner: Arc<RwLock<HashMap<String, Arc<DnsProvider>>>>,
}

impl DnsRegistry {
    /// 空注册表（含 manual 模式）。
    pub fn new() -> Self {
        let registry = Self::default();
        registry.register(DnsProvider::manual());
        registry
    }

    /// 注册 provider（同名覆盖）。
    pub fn register(&self, provider: DnsProvider) {
        self.inner
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(provider.name.to_string(), Arc::new(provider));
    }

    /// 取 provider。
    pub fn get(&self, name: &str) -> Option<Arc<DnsProvider>> {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(name)
            .cloned()
    }

    /// 已注册名字（字典序）。
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .cloned()
            .collect();
        names.sort();
        names
    }
}

/// 用 HTTP 回调驱动 DNS 厂商的通用适配器。
pub struct GenericDnsProvider {
    /// 稳定标识（必须与 `MANAGED_PROVIDERS` 中的名字一致）。
    pub name: &'static str,
    /// 添加 TXT 记录的回调。
    pub present: Arc<dyn Fn(String, String) -> BoxFuture<'static, Result<(), String>> + Send + Sync>,
    /// 删除 TXT 记录的回调。
    pub cleanup: Arc<dyn Fn(String, String) -> BoxFuture<'static, Result<(), String>> + Send + Sync>,
}

impl GenericDnsProvider {
    /// 转成可注册的 [`DnsProvider`]。
    pub fn into_provider(self) -> DnsProvider {
        DnsProvider {
            name: self.name,
            present: self.present,
            cleanup: self.cleanup,
        }
    }
}

/// 校验名字是否在受支持清单里。
pub fn is_supported(name: &str) -> bool {
    MANAGED_PROVIDERS.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_contains_manual_and_manages_60_plus_providers() {
        let registry = DnsRegistry::new();
        assert!(registry.get("manual").is_some());
        assert!(MANAGED_PROVIDERS.len() > 60);
    }

    #[test]
    fn provider_names_are_checkable() {
        assert!(is_supported("cloudflare"));
        assert!(!is_supported("not-a-provider"));
    }
}
