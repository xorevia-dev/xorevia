//! Apache httpd.conf 子集翻译（feature `apache-conf`）。
//!
//! 与 nginx / Caddy 同口径：只翻译能落到 `StandaloneConfig` 真实旋钮的指令，
//! 其余（RewriteRule、Header、IfModule、认证细项等）启动期明确报错。
//!
//! | httpd.conf | 落点 |
//! |---|---|
//! | `Listen <addr|port>`、`<VirtualHost addr:port>` | `server.listen` |
//! | `ServerName <name>` | `server.server_name` |
//! | `DocumentRoot <path>` / `<Directory <path>>` | `[static]` |
//! | `LimitRequestBody <bytes>` | `server.max_body_bytes` |
//! | `SSLCertificateFile` / `SSLCertificateKeyFile` | `[tls]` |
//! | `ProxyPass [<path>] <url>` / `ProxyPassReverse` | `[[proxy.route]]` |
//! | `ErrorDocument <code> <path>` | `[error_page]` |
//! | `Include <file>` | 相对主配置目录展开（递归，循环报错） |

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::config::proxy::{LocationMatch, ProxyRoute, ProxySection};
use crate::config::{
    read_config_capped, ErrorPageRule, ErrorPageSection, StandaloneConfig, StaticSection,
    TlsSection,
};

/// 一条指令（块开始/结束以 `block: Some(...)` / `End` 表示）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    /// 普通指令。
    Directive { name: String, args: Vec<String>, line: usize },
    /// 块开始。
    Begin { name: String, args: Vec<String>, line: usize },
    /// 块结束。
    End { name: String, line: usize },
}

/// 文本入口（不展开 `Include`）。
pub fn translate(text: &str) -> Result<StandaloneConfig, String> {
    let entries = parse(text)?;
    let mut seen = HashSet::new();
    let cfg = translate_entries(&entries, &mut seen)?;
    cfg.validate(Path::new("<httpd.conf>"))?;
    Ok(cfg)
}

/// 文件入口；`Include` 相对主配置所在目录解析。
pub fn load_apache_conf(path: &Path) -> Result<StandaloneConfig, String> {
    let mut seen = HashSet::new();
    let entries = load_entries(path, path.parent().unwrap_or_else(|| Path::new(".")), &mut seen)?;
    let cfg = translate_entries(&entries, &mut seen)?;
    cfg.validate(path)?;
    Ok(cfg)
}

fn parse(text: &str) -> Result<Vec<Entry>, String> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let body = raw.split('#').next().unwrap_or("").trim();
        if body.is_empty() {
            continue;
        }
        let tokens: Vec<String> = body.split_whitespace().map(str::to_string).collect();
        let line = i + 1;
        if let Some(inner) = body.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            let parts: Vec<&str> = inner.split_whitespace().collect();
            let name = parts.first().copied().unwrap_or_default();
            if let Some(name) = name.strip_prefix('/') {
                out.push(Entry::End { name: name.to_string(), line });
            } else {
                out.push(Entry::Begin {
                    name: name.to_string(),
                    args: parts.iter().skip(1).map(|s| s.to_string()).collect(),
                    line,
                });
            }
        } else {
            out.push(Entry::Directive {
                name: tokens.first().cloned().unwrap_or_default(),
                args: tokens.iter().skip(1).cloned().collect(),
                line,
            });
        }
    }
    Ok(out)
}

fn load_entries(path: &Path, base: &Path, seen: &mut HashSet<PathBuf>) -> Result<Vec<Entry>, String> {
    let canonical = path
        .canonicalize()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !seen.insert(canonical.clone()) {
        return Err(format!("httpd.conf Include 循环: {}", path.display()));
    }
    // 与 TOML/nginx 同一道闸：读前量长度，超 8 MiB 直接拒绝——误把日志/数据
    // 文件当 httpd.conf 喂进来时不能在启动期一次性吃满内存（OOM 是 abort）。
    let raw = read_config_capped(&canonical, |e| format!("读取 {} 失败: {e}", path.display()))?;
    let mut out = Vec::new();
    for entry in parse(&raw)? {
        if let Entry::Directive { name, args, line } = &entry {
            if name == "Include" {
                let child = args.first().ok_or_else(|| format!("第 {line} 行: Include 需要文件名"))?;
                let child_path = if Path::new(child).is_absolute() {
                    PathBuf::from(child)
                } else {
                    base.join(child)
                };
                out.extend(load_entries(&child_path, base, seen)?);
                continue;
            }
        }
        out.push(entry);
    }
    Ok(out)
}

fn translate_entries(entries: &[Entry], _seen: &mut HashSet<PathBuf>) -> Result<StandaloneConfig, String> {
    let mut cfg = StandaloneConfig::default();
    let mut stack: Vec<String> = Vec::new();
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;
    let mut tls_listen: Vec<String> = Vec::new();

    for entry in entries {
        match entry {
            Entry::Begin { name, args, line } => {
                if !matches!(name.as_str(), "VirtualHost" | "Directory") {
                    return Err(unsupported(name, *line));
                }
                if name == "VirtualHost" {
                    for addr in args {
                        cfg.server.listen.push(normalize_addr(addr));
                        tls_listen.push(normalize_addr(addr));
                    }
                } else if let Some(path) = args.first() {
                    let static_cfg = cfg.r#static.get_or_insert_with(StaticSection::default);
                    static_cfg.enabled = true;
                    static_cfg.root = Some(PathBuf::from(path));
                }
                stack.push(name.clone());
            }
            Entry::End { name, line } => {
                match stack.last() {
                    Some(open) if open == name => {
                        stack.pop();
                    }
                    _ => return Err(format!("第 {line} 行: </{name}> 没有匹配的开始标签")),
                }
            }
            Entry::Directive { name, args, line } => {
                let one = || -> Result<&str, String> {
                    args.first().map(String::as_str).ok_or_else(|| {
                        format!("第 {line} 行: {name} 缺少参数")
                    })
                };
                match name.as_str() {
                    "Listen" => {
                        cfg.server.listen.push(normalize_addr(one()?));
                    }
                    "ServerName" => cfg.server.server_name = Some(one()?.to_string()),
                    "DocumentRoot" => {
                        let static_cfg = cfg.r#static.get_or_insert_with(StaticSection::default);
                        static_cfg.enabled = true;
                        static_cfg.root = Some(PathBuf::from(one()?));
                    }
                    "LimitRequestBody" => {
                        let raw = one()?;
                        cfg.server.max_body_bytes = Some(raw.parse::<usize>().map_err(|_| {
                            format!("第 {line} 行: LimitRequestBody 必须是裸字节数，得到 {raw}")
                        })?);
                    }
                    "SSLCertificateFile" => tls_cert = Some(PathBuf::from(one()?)),
                    "SSLCertificateKeyFile" => tls_key = Some(PathBuf::from(one()?)),
                    "ProxyPass" => {
                        if args.len() < 2 {
                            return Err(format!("第 {line} 行: ProxyPass 需要 <path> <url>"));
                        }
                        let proxy = cfg.proxy.get_or_insert_with(ProxySection::default);
                        proxy.routes.push(ProxyRoute {
                            location: args[0].clone(),
                            matcher: LocationMatch::Prefix,
                            proxy_pass: Some(args[1].clone()),
                            ..Default::default()
                        });
                    }
                    "ProxyPassReverse" => {
                        // 诚实性纪律（B-19）：这条指令改写上游响应里的
                        // Location/Refresh；`ProxyPass` 只改请求路径，二者不等价。
                        // 旧实现校验非空后静默丢弃，导入配置的运维会以为内部
                        // 主机名已被隐藏，实际仍原样发给客户端。本仓已有
                        // `proxy_redirect` 可做真正的响应Location改写，报错指路。
                        return Err(format!(
                            "第 {line} 行: ProxyPassReverse 暂不支持（请用 proxy_redirect 或路由级响应改写）"
                        ));
                    }
                    "ErrorDocument" => {
                        if args.len() < 2 {
                            return Err(format!("第 {line} 行: ErrorDocument 需要 <code> <path>"));
                        }
                        let status = args[0].parse::<u16>().map_err(|_| {
                            format!("第 {line} 行: ErrorDocument 状态码非法: {}", args[0])
                        })?;
                        let page = cfg.error_page.get_or_insert_with(ErrorPageSection::default);
                        page.rules.push(ErrorPageRule {
                            status,
                            path: args[1].clone(),
                            rewrite_status: None,
                        });
                    }
                    other => return Err(unsupported(other, *line)),
                }
            }
        }
    }
    if !stack.is_empty() {
        return Err(format!("块 <{}> 未闭合", stack.last().unwrap()));
    }
    if let (Some(cert), Some(key)) = (tls_cert, tls_key) {
        cfg.tls = Some(TlsSection {
            cert,
            key,
            listen: tls_listen,
            ..Default::default()
        });
    }
    Ok(cfg)
}

fn normalize_addr(raw: &str) -> String {
    // Apache 常见写法 `*:443` / `127.0.0.1:80` / 裸端口 `8080`。
    let raw = raw.strip_prefix("*:").map(|p| format!(":{p}")).unwrap_or_else(|| raw.to_string());
    if let Some(port) = raw.strip_prefix(':') {
        format!("0.0.0.0:{port}")
    } else if raw.contains(':') {
        raw
    } else {
        format!("0.0.0.0:{raw}")
    }
}

fn unsupported(name: &str, line: usize) -> String {
    format!(
        "第 {line} 行: Apache 指令 `{name}` 没有对应的真实旋钮；请用等价的受支持配置，或登记缺口后再启用"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_common_httpd_config() {
        let cfg = translate(
            "Listen 8080\nServerName example.test\nDocumentRoot /var/www\nProxyPass /backend/ http://127.0.0.1:9000/\n",
        )
        .unwrap();
        assert_eq!(cfg.server.listen, vec!["0.0.0.0:8080"]);
        assert_eq!(cfg.server.server_name.as_deref(), Some("example.test"));
        assert_eq!(cfg.proxy.unwrap().routes.len(), 1);
    }

    #[test]
    fn virtual_host_and_tls_round_trip() {
        let cfg = translate(
            "<VirtualHost *:443>\nSSLCertificateFile /c.pem\nSSLCertificateKeyFile /k.pem\n</VirtualHost>\n",
        )
        .unwrap();
        let tls = cfg.tls.unwrap();
        assert_eq!(tls.cert, PathBuf::from("/c.pem"));
        assert_eq!(tls.listen, vec!["0.0.0.0:443"]);
    }

    #[test]
    fn rewrite_rule_is_rejected() {
        let err = translate("RewriteRule ^/old /new [R=301]\n").unwrap_err();
        assert!(err.contains("RewriteRule"));
    }
}
