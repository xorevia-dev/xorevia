//! # xorevia-geoip —— CIDR 国家表与 `geoip_*` 变量
//!
//! 提供 nginx geoip 模块的核心可观察能力：按客户端 IP 做 IPv4/IPv6 最长前缀匹配，
//! 输出国家代码、三字码、国家名与洲代码。
//!
//! 数据由调用方在启动期显式录入，**不解析 MaxMind `.mmdb`/GeoIP legacy 数据库**；
//! 需要商业库时请在业务层加载后调用 [`GeoIp::cidr`]。

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use xorevia_vars::{Facts, NamedSource};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeoIpError(pub String);

impl fmt::Display for GeoIpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GeoIP 配置错误: {}", self.0)
    }
}

impl std::error::Error for GeoIpError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Country {
    pub code: String,
    pub code3: String,
    pub name: String,
    pub continent: String,
}

#[derive(Clone, Debug)]
struct Entry {
    addr: IpAddr,
    prefix: u8,
    country: String,
}

#[derive(Clone, Debug, Default)]
pub struct GeoIp {
    entries: Vec<Entry>,
    countries: HashMap<String, Country>,
}

impl GeoIp {
    pub fn new() -> GeoIp {
        GeoIp::default()
    }

    pub fn country(
        mut self,
        code: &str,
        code3: &str,
        name: &str,
        continent: &str,
    ) -> Result<GeoIp, GeoIpError> {
        if code.len() != 2
            || !code.bytes().all(|b| b.is_ascii_uppercase())
            || continent.len() != 2
            || !continent.bytes().all(|b| b.is_ascii_uppercase())
        {
            return Err(GeoIpError(format!("非法国家/洲代码: {code}/{continent}")));
        }
        self.countries.insert(
            code.to_string(),
            Country {
                code: code.to_string(),
                code3: code3.to_ascii_uppercase(),
                name: name.to_string(),
                continent: continent.to_string(),
            },
        );
        Ok(self)
    }

    pub fn cidr(mut self, cidr: &str, country: &str) -> Result<GeoIp, GeoIpError> {
        if !self.countries.contains_key(country) {
            return Err(GeoIpError(format!("未定义国家代码 {country}")));
        }
        let (ip, prefix) = parse_cidr(cidr)?;
        self.entries.push(Entry {
            addr: ip,
            prefix,
            country: country.to_string(),
        });
        self.entries
            .sort_by_key(|entry| std::cmp::Reverse(entry.prefix));
        Ok(self)
    }

    fn lookup(&self, ip: IpAddr) -> Option<&Country> {
        let ip = match ip {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            ip => ip,
        };
        let found = self.entries.iter().find(|e| {
            std::mem::discriminant(&e.addr) == std::mem::discriminant(&ip)
                && prefix_matches(e.addr, ip, e.prefix)
        })?;
        self.countries.get(&found.country)
    }
}

impl NamedSource for GeoIp {
    fn names(&self) -> Vec<String> {
        vec![
            "geoip_country_code".into(),
            "geoip_country_code3".into(),
            "geoip_country_name".into(),
            "geoip_continent_code".into(),
        ]
    }

    fn value(&self, name: &str, facts: &Facts) -> Option<String> {
        let ip = IpAddr::from_str(&facts.remote_addr).ok()?;
        let country = self.lookup(ip)?;
        match name {
            "geoip_country_code" => Some(country.code.clone()),
            "geoip_country_code3" => Some(country.code3.clone()),
            "geoip_country_name" => Some(country.name.clone()),
            "geoip_continent_code" => Some(country.continent.clone()),
            _ => None,
        }
    }
}

fn parse_cidr(cidr: &str) -> Result<(IpAddr, u8), GeoIpError> {
    let (ip, prefix) = cidr
        .split_once('/')
        .ok_or_else(|| GeoIpError(format!("CIDR 缺少前缀长度: {cidr}")))?;
    let ip = IpAddr::from_str(ip.trim()).map_err(|e| GeoIpError(format!("非法 IP {ip:?}: {e}")))?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| GeoIpError(format!("非法前缀长度: {prefix}")))?;
    let width = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > width {
        return Err(GeoIpError(format!(
            "前缀长度 {prefix} 超出 {} 位",
            if ip.is_ipv4() { "IPv4" } else { "IPv6" }
        )));
    }
    Ok((ip, prefix))
}

fn prefix_matches(network: IpAddr, ip: IpAddr, prefix: u8) -> bool {
    match (network, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            u128::from(a) & mask == u128::from(b) & mask
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn geo() -> GeoIp {
        GeoIp::new()
            .country("US", "USA", "United States", "NA")
            .unwrap()
            .country("DE", "DEU", "Germany", "EU")
            .unwrap()
            .cidr("10.0.0.0/8", "US")
            .unwrap()
            .cidr("10.1.0.0/16", "DE")
            .unwrap()
            .cidr("2001:db8::/32", "DE")
            .unwrap()
    }

    fn facts(addr: &str) -> Facts {
        Facts {
            remote_addr: addr.into(),
            ..Facts::default()
        }
    }

    #[test]
    fn longest_prefix_wins() {
        let g = geo();
        assert_eq!(
            g.value("geoip_country_code", &facts("10.1.2.3")).as_deref(),
            Some("DE")
        );
        assert_eq!(
            g.value("geoip_country_code", &facts("10.2.2.3")).as_deref(),
            Some("US")
        );
        assert_eq!(
            g.value("geoip_country_name", &facts("10.2.2.3")).as_deref(),
            Some("United States")
        );
    }

    #[test]
    fn v6_and_mapped_v4_are_supported() {
        let g = geo();
        assert_eq!(
            g.value("geoip_country_code", &facts("2001:db8::1"))
                .as_deref(),
            Some("DE")
        );
        assert_eq!(
            g.value("geoip_country_code", &facts("::ffff:10.1.2.3"))
                .as_deref(),
            Some("DE")
        );
    }

    #[test]
    fn bad_cidr_is_rejected_not_clamped() {
        let g = GeoIp::new()
            .country("US", "USA", "United States", "NA")
            .unwrap();
        assert!(g.clone().cidr("10.0.0.0/33", "US").is_err());
        assert!(g.cidr("10.0.0.0/8", "ZZ").is_err());
    }
}
