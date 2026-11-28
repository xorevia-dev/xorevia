//! 路由树：段前缀树（静态 > 参数 > 通配 优先级）+ 方法表。
//!
//! 匹配过程：
//! 1. 按 `/` 切分请求路径（跳过空段，兼容 `//a`）；
//! 2. 每层优先精确匹配静态子节点，其次参数节点（`:id` / `{id}`），最后通配节点（`*rest`）；
//! 3. 命中且该节点注册了当前方法则返回处理器；若仅路径命中而方法不匹配，
//!    记录 `Allow` 集合用于 405；未命中则回落到 fallback（静态引擎/404）。
//!
//! 参数值为解码后的 `String`（每命中一个参数分配一次），避免自引用生命周期。

use xorevia_core::http::Method;
use xorevia_core::http::request::Params;
use xorevia_handler::ErasedHandler;

/// 方法路由表。
pub(crate) struct MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    pub(crate) routes: Vec<(Method, ErasedHandler<S>)>,
    /// `any(...)` 注册的兜底处理器
    pub(crate) any: Option<ErasedHandler<S>>,
}

impl<S: Clone + Send + Sync + 'static> MethodRouter<S> {
    pub(crate) fn new() -> MethodRouter<S> {
        MethodRouter {
            routes: Vec::new(),
            any: None,
        }
    }

    /// 选定处理器；`HEAD` 未注册时回落到 `GET`（RFC 9110）。
    pub(crate) fn pick(&self, method: &Method) -> Option<&ErasedHandler<S>> {
        for (m, h) in &self.routes {
            if m == method {
                return Some(h);
            }
        }
        if *method == Method::Head {
            for (m, h) in &self.routes {
                if *m == Method::Get {
                    return Some(h);
                }
            }
        }
        self.any.as_ref()
    }

    /// 该路径允许的方法集合（用于 405 的 `Allow` 头）。
    pub(crate) fn allowed(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = self
            .routes
            .iter()
            .filter_map(|(m, _)| standard_method_name(m))
            .collect();
        if self.any.is_some() && out.is_empty() {
            out = vec!["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];
        }
        // HEAD 可由 GET 派生
        if out.contains(&"GET") && !out.contains(&"HEAD") {
            out.push("HEAD");
        }
        if !out.contains(&"OPTIONS") {
            out.push("OPTIONS");
        }
        out
    }
}

fn standard_method_name(m: &Method) -> Option<&'static str> {
    Some(match m {
        Method::Get => "GET",
        Method::Post => "POST",
        Method::Put => "PUT",
        Method::Delete => "DELETE",
        Method::Head => "HEAD",
        Method::Options => "OPTIONS",
        Method::Patch => "PATCH",
        Method::Trace => "TRACE",
        Method::Connect => "CONNECT",
        Method::Extension(_) => return None,
    })
}

/// 路由模式段。
#[derive(Clone, Debug)]
pub(crate) enum PatternSeg {
    Static(Box<str>),
    Param(Box<str>),
    Wildcard(Box<str>),
}

/// 解析注册路径为模式段。支持 `/a/{id}`、`/a/:id`、`/a/*rest`。
pub(crate) fn parse_pattern(pattern: &str) -> Vec<PatternSeg> {
    let mut segs = Vec::new();
    for raw in pattern.split('/').filter(|s| !s.is_empty()) {
        if raw == "*" || raw.starts_with('*') {
            let name = raw.trim_start_matches('*');
            let name = if name.is_empty() { "rest" } else { name };
            segs.push(PatternSeg::Wildcard(name.into()));
        } else if let Some(name) = raw.strip_prefix(':') {
            segs.push(PatternSeg::Param(name.into()));
        } else if raw.starts_with('{') && raw.ends_with('}') {
            let name = &raw[1..raw.len() - 1];
            // 支持 `{id:u64}` 形式：仅取名字，类型仍由 Extractor 解析
            let name = name.split(':').next().unwrap_or(name);
            segs.push(PatternSeg::Param(name.into()));
        } else {
            segs.push(PatternSeg::Static(raw.into()));
        }
    }
    segs
}

/// 路由节点。
pub(crate) struct Node<S>
where
    S: Clone + Send + Sync + 'static,
{
    pub(crate) statics: Vec<(Box<str>, Node<S>)>,
    pub(crate) param: Option<ParamNode<S>>,
    pub(crate) wildcard: Option<WildcardNode<S>>,
    pub(crate) methods: Option<MethodRouter<S>>,
}

pub(crate) struct ParamNode<S>
where
    S: Clone + Send + Sync + 'static,
{
    pub(crate) name: Box<str>,
    pub(crate) child: Box<Node<S>>,
}

pub(crate) struct WildcardNode<S>
where
    S: Clone + Send + Sync + 'static,
{
    pub(crate) name: Box<str>,
    pub(crate) methods: MethodRouter<S>,
}

impl<S: Clone + Send + Sync + 'static> Default for Node<S> {
    fn default() -> Node<S> {
        Node {
            statics: Vec::new(),
            param: None,
            wildcard: None,
            methods: None,
        }
    }
}

/// 匹配结果。
pub(crate) enum Match<'a, S>
where
    S: Clone + Send + Sync + 'static,
{
    /// 命中处理器
    Handler(&'a ErasedHandler<S>),
    /// 路径命中但方法不匹配
    MethodNotAllowed { allow: Vec<&'static str> },
    /// 未命中
    None,
}

impl<S: Clone + Send + Sync + 'static> Node<S> {
    /// 插入一条路由。
    pub(crate) fn insert(
        &mut self,
        segs: &[PatternSeg],
        method: Method,
        any: bool,
        handler: ErasedHandler<S>,
    ) {
        if segs.is_empty() {
            let mr = self.methods.get_or_insert_with(MethodRouter::new);
            if any {
                mr.any = Some(handler);
            } else {
                mr.retain_route(&method);
                mr.routes.push((method, handler));
            }
            return;
        }
        match &segs[0] {
            PatternSeg::Static(name) => {
                if let Some((_, child)) = self.statics.iter_mut().find(|(n, _)| n == name) {
                    child.insert(&segs[1..], method, any, handler);
                } else {
                    let mut child = Node::default();
                    child.insert(&segs[1..], method, any, handler);
                    self.statics.push((name.clone(), child));
                }
            }
            PatternSeg::Param(name) => match &mut self.param {
                Some(p) if &p.name == name => p.child.insert(&segs[1..], method, any, handler),
                Some(p) => {
                    // 同名参数树共享；不同名也复用同一位置（后注册者覆盖同名检查）
                    p.child.insert(&segs[1..], method, any, handler);
                }
                None => {
                    let mut child = Node::default();
                    child.insert(&segs[1..], method, any, handler);
                    self.param = Some(ParamNode {
                        name: name.clone(),
                        child: Box::new(child),
                    });
                }
            },
            PatternSeg::Wildcard(name) => match &mut self.wildcard {
                Some(w) => {
                    if any {
                        w.methods.any = Some(handler);
                    } else {
                        w.methods.retain_route(&method);
                        w.methods.routes.push((method.clone(), handler));
                    }
                    let _ = name;
                }
                None => {
                    let mut mr = MethodRouter::new();
                    if any {
                        mr.any = Some(handler);
                    } else {
                        mr.routes.push((method, handler));
                    }
                    self.wildcard = Some(WildcardNode {
                        name: name.clone(),
                        methods: mr,
                    });
                }
            },
        }
    }

    /// 查找。`segs` 为请求路径的已解码分段。
    pub(crate) fn find<'a>(
        &'a self,
        segs: &[&str],
        method: &Method,
        params: &mut Params,
        out: &mut Match<'a, S>,
    ) -> bool {
        if segs.is_empty() {
            // 先试本节点的静态方法表
            if let Some(mr) = &self.methods
                && match_node(mr, method, out)
            {
                return true;
            }
            // `/*` 这类通配也应接住根路径（否则 `GET /` 无兜底可用）
            if let Some(w) = &self.wildcard {
                let mark = params.len();
                params.push(
                    std::borrow::Cow::Owned(w.name.to_string()),
                    std::borrow::Cow::Owned(String::new()),
                );
                if match_node(&w.methods, method, out) {
                    return true;
                }
                params.truncate(mark);
            }
            return false;
        }
        let seg = segs[0];

        // 1) 静态优先
        for (name, child) in &self.statics {
            if name.as_ref() == seg && child.find(&segs[1..], method, params, out) {
                return true;
            }
        }

        // 2) 参数节点
        if let Some(p) = &self.param {
            let mark = params.len();
            params.push(
                std::borrow::Cow::Owned(p.name.to_string()),
                std::borrow::Cow::Owned(seg.to_string()),
            );
            if p.child.find(&segs[1..], method, params, out) {
                return true;
            }
            params.truncate(mark);
        }

        // 3) 通配节点（捕获剩余全部路径段）
        if let Some(w) = &self.wildcard {
            let rest = segs.join("/");
            let mark = params.len();
            params.push(
                std::borrow::Cow::Owned(w.name.to_string()),
                std::borrow::Cow::Owned(rest),
            );
            if match_node(&w.methods, method, out) {
                return true;
            }
            params.truncate(mark);
        }

        false
    }
}

impl<S> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    /// 同方法旧路由覆盖。
    fn retain_route(&mut self, method: &Method) {
        self.routes.retain(|(m, _)| m != method);
    }
}

/// 命中判定。返回 `true` 表示已找到处理器；方法不匹配时返回 `false` 但记录 `Allow`，
/// 并终止后续回溯（与 axum/actix 一致：`405` 优先于更低优先级的通配/兜底）。
fn match_node<'a, S>(mr: &'a MethodRouter<S>, method: &Method, out: &mut Match<'a, S>) -> bool
where
    S: Clone + Send + Sync + 'static,
{
    if let Some(h) = mr.pick(method) {
        *out = Match::Handler(h);
        true
    } else if !mr.routes.is_empty() || mr.any.is_some() {
        *out = Match::MethodNotAllowed {
            allow: mr.allowed(),
        };
        // 路径已匹配、仅方法不对：不再向下层兑其他路由
        true
    } else {
        false
    }
}

/// 把请求路径切成已解码分段。
pub(crate) fn split_path_segments(decoded: &str) -> Vec<&str> {
    decoded.split('/').filter(|s| !s.is_empty()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use xorevia_core::http::Response;
    use xorevia_handler::shared;

    fn h(name: &'static str) -> ErasedHandler<()> {
        shared(move || async move { Response::text(name) })
    }

    #[test]
    fn parses_patterns() {
        let segs = parse_pattern("/api/user/{id}/posts/:pid");
        assert!(matches!(&segs[0], PatternSeg::Static(s) if &**s == "api"));
        assert!(matches!(&segs[1], PatternSeg::Static(s) if &**s == "user"));
        assert!(matches!(&segs[2], PatternSeg::Param(s) if &**s == "id"));
        assert!(matches!(&segs[3], PatternSeg::Static(s) if &**s == "posts"));
        assert!(matches!(&segs[4], PatternSeg::Param(s) if &**s == "pid"));
        let w = parse_pattern("/assets/*rest");
        assert!(matches!(&w[1], PatternSeg::Wildcard(s) if &**s == "rest"));
    }

    fn build() -> Node<()> {
        let mut root: Node<()> = Node::default();
        for (pat, name) in [
            ("/api/health", "health"),
            ("/api/user/{id}", "user_by_id"),
            ("/api/user/me", "user_me"),
            ("/api/users", "users"),
            ("/files/*rest", "files"),
        ] {
            root.insert(&parse_pattern(pat), Method::Get, false, h(name));
        }
        root
    }

    #[test]
    fn matches_static_before_param() {
        let root = build();
        let mut params = Params::new();
        let mut out = Match::None;
        let segs: Vec<&str> = split_path_segments("/api/user/me");
        assert!(root.find(&segs, &Method::Get, &mut params, &mut out));
        match out {
            Match::Handler(_) => {}
            _ => panic!("静态命中应得到处理器"),
        }
        assert!(params.is_empty(), "静态命中不应产生参数");
    }

    #[test]
    fn matches_param_and_collects_it() {
        let root = build();
        let mut params = Params::new();
        let mut out = Match::None;
        let segs = split_path_segments("/api/user/42");
        assert!(root.find(&segs, &Method::Get, &mut params, &mut out));
        assert_eq!(params.get("id"), Some("42"));
    }

    #[test]
    fn matches_wildcard_with_remainder() {
        let root = build();
        let mut params = Params::new();
        let mut out = Match::None;
        let segs = split_path_segments("/files/a/b/c.txt");
        assert!(root.find(&segs, &Method::Get, &mut params, &mut out));
        assert_eq!(params.get("rest"), Some("a/b/c.txt"));
    }

    #[test]
    fn unknown_path_misses() {
        let root = build();
        let mut params = Params::new();
        let mut out = Match::None;
        let segs = split_path_segments("/api/nope");
        assert!(!root.find(&segs, &Method::Get, &mut params, &mut out));
    }

    #[test]
    fn wrong_method_reports_allow() {
        let root = build();
        let mut params = Params::new();
        let mut out = Match::None;
        let segs = split_path_segments("/api/health");
        // 路径命中、方法不匹配：搜索终止并记录 405（不再穿透到更低优先级的路由）
        let hit = root.find(&segs, &Method::Post, &mut params, &mut out);
        assert!(hit, "方法不匹配也应终止回溯");
        assert!(matches!(out, Match::MethodNotAllowed { .. }));
        if let Match::MethodNotAllowed { allow } = &out {
            assert!(allow.contains(&"GET"));
            assert!(allow.contains(&"HEAD"));
            assert!(allow.contains(&"OPTIONS"));
        }
    }

    #[test]
    fn head_falls_back_to_get() {
        let root = build();
        let mut params = Params::new();
        let mut out = Match::None;
        let segs = split_path_segments("/api/users");
        assert!(root.find(&segs, &Method::Head, &mut params, &mut out));
    }

    #[test]
    fn reinsert_same_method_replaces() {
        let mut root: Node<()> = Node::default();
        let segs_pat = parse_pattern("/x");
        root.insert(&segs_pat, Method::Get, false, h("first"));
        root.insert(&segs_pat, Method::Get, false, h("second"));
        let mut params = Params::new();
        let mut out = Match::None;
        assert!(root.find(&["x"], &Method::Get, &mut params, &mut out));
        let resp = match out {
            Match::Handler(hh) => hh.call(xorevia_core::http::Request::get("/x"), ()),
            _ => panic!(),
        };
        let rt = futures_executor_block_on(resp);
        assert_eq!(body_text(&rt), "second");
    }

    #[test]
    fn any_route_catches_all_methods() {
        let mut root: Node<()> = Node::default();
        root.insert(&parse_pattern("/y"), Method::Get, true, h("any"));
        let mut params = Params::new();
        let mut out = Match::None;
        assert!(root.find(&["y"], &Method::Delete, &mut params, &mut out));
    }

    fn futures_executor_block_on<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        loop {
            match f.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(v) => return v,
                std::task::Poll::Pending => std::thread::sleep(std::time::Duration::from_millis(1)),
            }
        }
    }

    fn body_text(resp: &Response) -> String {
        match resp.body() {
            xorevia_core::http::Body::Fixed(b) => String::from_utf8_lossy(b).into_owned(),
            _ => String::new(),
        }
    }
}
