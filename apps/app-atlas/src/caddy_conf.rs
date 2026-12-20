//! Caddyfile 子集翻译（feature `caddy-conf`）。
//!
//! 与 `nginx_conf` 同一纪律：只翻译能落到 `StandaloneConfig` 真实旋钮的指令，
//! 其余（含 Caddy 的 matcher / 中间件链 / `import` 之外的扩展语法）一律启动期报错。
//! 这里不是 Caddy 兼容层，不制造"配置看着生效"的假象。
//!
//! | Caddyfile | 落点 |
//! |---|---|
//! | 站点地址 `:8080` / `localhost:8080` / `host` | `server.listen` |
//! | `bind <addr>` | `server.listen`（覆盖站点地址） |
//! | `root [*] <path>` / `file_server` | `[static]` |
//! | `reverse_proxy [<path>] <url>...` | `[[proxy.route]]` |
//! | `tls <cert> <key>` | `[tls]` |
//! | `import <file>` | 相对主配置目录展开（支持递归，循环报错） |

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::config::proxy::{LocationMatch, ProxyRoute, ProxySection};
use crate::config::{read_config_capped, StandaloneConfig, StaticSection, TlsSection};

/// 一条 Caddyfile 指令（已去掉注释与缩进）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub tokens: Vec<String>,
    pub line: usize,
}

/// 从文本加载并翻译（不展开 `import`；文件入口请用 [`load_caddyfile`]）。
pub fn translate(text: &str) -> Result<StandaloneConfig, String> {
    let lines = parse(text)?;
    let mut seen = HashSet::new();
    let cfg = translate_lines(&lines, &mut seen)?;
    cfg.validate(Path::new("<Caddyfile>"))?;
    Ok(cfg)
}

/// 从文件加载并翻译；`import` 相对主配置所在目录解析。
pub fn load_caddyfile(path: &Path) -> Result<StandaloneConfig, String> {
    let mut seen = HashSet::new();
    let lines = load_lines(path, path.parent().unwrap_or_else(|| Path::new(".")), &mut seen)?;
    let cfg = translate_lines(&lines, &mut seen)?;
    cfg.validate(path)?;
    Ok(cfg)
}

fn parse(text: &str) -> Result<Vec<Line>, String> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let body = raw.split('#').next().unwrap_or("").trim();
        if body.is_empty() {
            continue;
        }
        let mut tokens: Vec<String> = body.split_whitespace().map(str::to_string).collect();
        if tokens.last().map(String::as_str) == Some("{") {
            // 站点地址与 `{` 同行：只接受"地址 {"，其它块一律不支持。
            tokens.pop();
            if tokens.len() != 1 {
                return Err(format!("第 {} 行: 只支持站点地址后的 {{ }} 块", i + 1));
            }
        } else if tokens.iter().any(|t| t == "{" || t == "}") {
            if tokens.len() == 1 && tokens[0] == "}" {
                continue;
            }
            return Err(format!("第 {} 行: 只支持站点地址后的 {{ }} 块", i + 1));
        }
        if tokens.is_empty() {
            continue;
        }
        out.push(Line { tokens, line: i + 1 });
    }
    Ok(out)
}

fn load_lines(path: &Path, base: &Path, seen: &mut HashSet<PathBuf>) -> Result<Vec<Line>, String> {
    let canonical = path
        .canonicalize()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !seen.insert(canonical.clone()) {
        return Err(format!("Caddyfile import 循环: {}", path.display()));
    }
    // 与 TOML/nginx 同一道闸：读前量长度，超 8 MiB 直接拒绝——误把日志/数据
    // 文件当 Caddyfile 喂进来时不能在启动期一次性吃满内存（OOM 是 abort）。
    let raw = read_config_capped(&canonical, |e| format!("读取 {} 失败: {e}", path.display()))?;
    let mut out = Vec::new();
    for line in parse(&raw)? {
        if line.tokens.first().map(String::as_str) == Some("import") {
            let child = line
                .tokens
                .get(1)
                .ok_or_else(|| format!("第 {} 行: import 需要文件名", line.line))?;
            let child_path = if Path::new(child).is_absolute() {
                PathBuf::from(child)
            } else {
                base.join(child)
            };
            out.extend(load_lines(&child_path, base, seen)?);
        } else {
            out.push(line);
        }
    }
    Ok(out)
}

fn translate_lines(lines: &[Line], _seen: &mut HashSet<PathBuf>) -> Result<StandaloneConfig, String> {
    let mut cfg = StandaloneConfig::default();
    let mut addresses = Vec::new();
    for l in lines {
        let cmd = l.tokens[0].as_str();
        match cmd {
            // 站点地址行（不是指令）：第一个 token 是地址，可能一行多个。
            _ if is_address_line(&l.tokens) => {
                addresses.push(cmd.to_string());
            }
            "bind" => {
                cfg.server.listen = l.tokens[1..].iter().map(|s| normalize_addr(s)).collect();
            }
            "root" => {
                let path = l.tokens.last().ok_or_else(|| format!("第 {} 行: root 需要路径", l.line))?;
                let static_cfg = cfg.r#static.get_or_insert_with(StaticSection::default);
                static_cfg.enabled = true;
                static_cfg.root = Some(PathBuf::from(path));
            }
            "file_server" => {
                cfg.r#static.get_or_insert_with(StaticSection::default).enabled = true;
            }
            "reverse_proxy" => {
                let (matcher, targets) = match l.tokens.len() {
                    0 | 1 => return Err(format!("第 {} 行: reverse_proxy 需要上游地址", l.line)),
                    2 => ("/".to_string(), vec![l.tokens[1].clone()]),
                    _ => (l.tokens[1].clone(), l.tokens[2..].to_vec()),
                };
                let proxy = cfg.proxy.get_or_insert_with(ProxySection::default);
                for target in targets {
                    proxy.routes.push(ProxyRoute {
                        location: matcher.trim_end_matches('*').to_string(),
                        matcher: LocationMatch::Prefix,
                        proxy_pass: Some(target),
                        ..Default::default()
                    });
                }
            }
            "tls" => {
                if l.tokens.len() < 3 {
                    return Err(format!("第 {} 行: tls 需要 <cert> <key>", l.line));
                }
                let tls_cfg = cfg.tls.get_or_insert_with(TlsSection::default);
                tls_cfg.cert = PathBuf::from(&l.tokens[1]);
                tls_cfg.key = PathBuf::from(&l.tokens[2]);
                tls_cfg.listen = addresses.iter().map(|a| normalize_addr(a)).collect();
            }
            other => return Err(unsupported(other, l.line)),
        }
    }
    if cfg.server.listen.is_empty() && !addresses.is_empty() {
        cfg.server.listen = addresses.iter().map(|a| normalize_addr(a)).collect();
    }
    Ok(cfg)
}

/// 站点地址行：`:8080` / `host:port` / 主机名，或任意单 token 的非指令行。
fn is_address_line(tokens: &[String]) -> bool {
    if tokens.len() != 1 {
        return false;
    }
    let first = &tokens[0];
    if first.starts_with(':')
        || first.contains(':')
        || first.starts_with("http://")
        || first.starts_with("https://")
    {
        return true;
    }
    !matches!(
        first.as_str(),
        "bind" | "root" | "file_server" | "reverse_proxy" | "tls" | "import"
    )
}

fn normalize_addr(raw: &str) -> String {
    let addr = raw
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    if let Some(port) = addr.strip_prefix(':') {
        format!("0.0.0.0:{port}")
    } else if addr.contains(':') {
        addr.to_string()
    } else {
        format!("{addr}:80")
    }
}

fn unsupported(name: &str, line: usize) -> String {
    format!(
        "第 {line} 行: Caddy 指令 `{name}` 没有对应的真实旋钮；请用等价的受支持配置，或登记缺口后再启用"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_common_site_block() {
        let cfg = translate(
            ":8080 {\n  root * /var/www\n  file_server\n  reverse_proxy /backend/* http://127.0.0.1:9000\n}\n",
        )
        .unwrap();
        assert_eq!(cfg.server.listen, vec!["0.0.0.0:8080"]);
        assert_eq!(cfg.r#static.unwrap().root, Some(PathBuf::from("/var/www")));
        let proxy = cfg.proxy.unwrap();
        assert_eq!(proxy.routes.len(), 1);
        assert_eq!(proxy.routes[0].location, "/backend/");
    }

    #[test]
    fn unknown_directive_is_an_error() {
        let err = translate("localhost {\n  encode gzip\n}\n").unwrap_err();
        assert!(err.contains("encode"));
    }

    #[test]
    fn nested_block_is_rejected() {
        let err = translate("localhost {\n  handle /api {\n    respond 200\n  }\n}\n").unwrap_err();
        assert!(err.contains("{ }"));
    }
}
