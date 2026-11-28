//! HTTP 方法。标准方法用枚举变体表示，未知方法保留原始字节。

use bytes::Bytes;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Method {
    Get,
    Post,
    Put,
    Delete,
    Head,
    Options,
    Patch,
    Trace,
    Connect,
    /// 其它自定义方法（保留原始 token，大小写敏感）
    Extension(Bytes),
}

impl Method {
    /// 由请求行 token 判定。
    pub fn from_token(token: &[u8]) -> Method {
        match token {
            b"GET" => Method::Get,
            b"POST" => Method::Post,
            b"PUT" => Method::Put,
            b"DELETE" => Method::Delete,
            b"HEAD" => Method::Head,
            b"OPTIONS" => Method::Options,
            b"PATCH" => Method::Patch,
            b"TRACE" => Method::Trace,
            b"CONNECT" => Method::Connect,
            other => Method::Extension(Bytes::copy_from_slice(other)),
        }
    }

    /// 零拷贝构造：自定义方法直接持有头部缓冲区切片。
    pub fn from_raw(raw: Bytes) -> Method {
        match raw.as_ref() {
            b"GET" => Method::Get,
            b"POST" => Method::Post,
            b"PUT" => Method::Put,
            b"DELETE" => Method::Delete,
            b"HEAD" => Method::Head,
            b"OPTIONS" => Method::Options,
            b"PATCH" => Method::Patch,
            b"TRACE" => Method::Trace,
            b"CONNECT" => Method::Connect,
            _ => Method::Extension(raw),
        }
    }

    /// 方法名的字节形式（用于日志与 `Allow` 头拼装）。
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Method::Get => b"GET",
            Method::Post => b"POST",
            Method::Put => b"PUT",
            Method::Delete => b"DELETE",
            Method::Head => b"HEAD",
            Method::Options => b"OPTIONS",
            Method::Patch => b"PATCH",
            Method::Trace => b"TRACE",
            Method::Connect => b"CONNECT",
            Method::Extension(b) => b.as_ref(),
        }
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_bytes()).unwrap_or("GET")
    }

    /// 是否语义上"安全"（不产生副作用），用于日志级别与缓存策略判定。
    pub fn is_safe(&self) -> bool {
        matches!(
            self,
            Method::Get | Method::Head | Method::Options | Method::Trace
        )
    }

    /// 是否允许携带请求体。
    pub fn may_have_body(&self) -> bool {
        !matches!(
            self,
            Method::Get | Method::Head | Method::Delete | Method::Trace | Method::Options
        )
    }
}

impl std::fmt::Display for Method {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PartialEq<str> for Method {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_roundtrip() {
        assert_eq!(Method::from_token(b"GET"), Method::Get);
        assert_eq!(
            Method::from_token(b"post"),
            Method::Extension(Bytes::from("post"))
        );
        assert_eq!(Method::Post.as_str(), "POST");
        assert!(Method::Get.is_safe());
        assert!(!Method::Post.is_safe());
        assert!(Method::Post.may_have_body());
        assert!(!Method::Head.may_have_body());
    }

    #[test]
    fn extension_preserves_case() {
        let m = Method::from_token(b"PURGE");
        assert_eq!(m.as_str(), "PURGE");
    }
}
