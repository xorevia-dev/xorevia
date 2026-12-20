//! 报体模型：请求体（有界缓冲）与响应体（定长 / 文件 / 流式）。
//!
//! - 请求体由服务端在读取阶段收敛为 `Fixed(Bytes)`，并受 `max_body_bytes` 保护，
//!   这样 Handler/Extractor 无需处理"半路断开的请求体"，也便于 `Json<T>` 多次取用；
//! - 响应体的 `File` 变体让静态资源以固定大小缓冲区分段写 socket，不整文件读入内存；
//! - `Stream` 变体走 `Transfer-Encoding: chunked`，由 `BodySender` 通道驱动（SSE/流式下载）。

use bytes::Bytes;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::mpsc;

/// 流式报体的一个分片（出错则终止连接，因为 chunked 已无法安全回退）。
pub type BodyChunk = Result<Bytes, io::Error>;

/// 流式报体发送端。
pub type BodySender = mpsc::Sender<BodyChunk>;

/// 文件报体：路径 + 起始偏移 + 长度（Range 命中时长度小于文件大小）。
#[derive(Debug)]
pub struct FileBody {
    pub path: Arc<PathBuf>,
    pub start: u64,
    pub len: u64,
    /// 文件字节之前先发送的前缀（FLV/MP4 伪流式的合成头）。默认空。
    ///
    /// 追加字段：既有 `FileBody::new` 构造出的前缀恒为空，行为不变。
    pub prefix: Bytes,
    /// 已完成路径/类型复核的打开句柄；静态文件响应使用它，避免写出前再次
    /// 按路径打开而被 symlink 替换。普通 `new`/`with_prefix` 调用方保持 None。
    pub file: Option<Arc<std::fs::File>>,
}

impl FileBody {
    pub fn new(path: impl AsRef<Path>, start: u64, len: u64) -> FileBody {
        FileBody {
            path: Arc::new(path.as_ref().to_path_buf()),
            start,
            len,
            prefix: Bytes::new(),
            file: None,
        }
    }

    /// 带前缀的文件报体：先写 `prefix`，再从 `start` 读 `len` 字节。
    ///
    /// 需要它与 `new` 分开，是因为内容长度必须同时计入前缀
    /// （nginx 的 FLV 响应就是 `Content-Length = 13 + (file_size - start)`）。
    pub fn with_prefix(
        path: impl AsRef<Path>,
        start: u64,
        len: u64,
        prefix: impl Into<Bytes>,
    ) -> FileBody {
        FileBody {
            path: Arc::new(path.as_ref().to_path_buf()),
            start,
            len,
            prefix: prefix.into(),
            file: None,
        }
    }

    /// 使用调用方已经复核并打开的文件句柄，写出时不再按路径重新打开。
    pub fn with_verified_file(
        path: impl AsRef<Path>,
        start: u64,
        len: u64,
        prefix: impl Into<Bytes>,
        file: std::fs::File,
    ) -> FileBody {
        FileBody {
            path: Arc::new(path.as_ref().to_path_buf()),
            start,
            len,
            prefix: prefix.into(),
            file: Some(Arc::new(file)),
        }
    }

    /// 打开用于发送的文件：优先复用已验证句柄，没有句柄时才按路径打开。
    ///
    /// H1/H2/H3 与内部物化路径必须共用这一入口。否则某一协议若重新按 `path`
    /// 打开，静态引擎在 canonicalize/对象身份检查之后防止的 symlink/junction
    /// 替换就仍可在该协议上生效。
    pub async fn open_for_send(&self) -> io::Result<tokio::fs::File> {
        match self.file.as_ref() {
            Some(file) => Ok(tokio::fs::File::from_std(file.try_clone()?)),
            None => tokio::fs::File::open(self.path.as_ref()).await,
        }
    }
}

/// 报体。
#[derive(Debug, Default)]
pub enum Body {
    /// 空报体。
    #[default]
    Empty,
    /// 已知完整字节。
    Fixed(Bytes),
    /// 文件分段发送。
    File(Arc<FileBody>),
    /// 流式（chunked 编码）。
    Stream { rx: mpsc::Receiver<BodyChunk> },
}

impl Body {
    pub fn empty() -> Body {
        Body::Empty
    }

    pub fn fixed(bytes: impl Into<Bytes>) -> Body {
        let b = bytes.into();
        if b.is_empty() {
            Body::Empty
        } else {
            Body::Fixed(b)
        }
    }

    pub fn file(path: impl AsRef<Path>, size: u64) -> Body {
        Body::File(Arc::new(FileBody::new(path, 0, size)))
    }

    pub fn file_range(path: impl AsRef<Path>, start: u64, len: u64) -> Body {
        Body::File(Arc::new(FileBody::new(path, start, len)))
    }

    /// 创建一条流式报体通道。`capacity` 为背压队列长度（分片数）。
    pub fn channel(capacity: usize) -> (BodySender, Body) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (tx, Body::Stream { rx })
    }

    /// 已知长度（`None` 表示需要 chunked）。
    pub fn content_length(&self) -> Option<u64> {
        match self {
            Body::Empty => Some(0),
            Body::Fixed(b) => Some(b.len() as u64),
            Body::File(f) => Some(f.prefix.len() as u64 + f.len),
            Body::Stream { .. } => None,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        matches!(self, Body::Empty)
    }

    #[inline]
    pub fn is_stream(&self) -> bool {
        matches!(self, Body::Stream { .. })
    }

    /// 取为字节：非 `Fixed` 时返回 `None`（流式/文件需要由服务端消费）。
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Body::Empty => Some(&[]),
            Body::Fixed(b) => Some(b.as_ref()),
            _ => None,
        }
    }

    /// 消费为字节；文件/流式报体读取上限由 `max` 保护。
    pub async fn into_bytes_async(self, max: usize) -> io::Result<Bytes> {
        match self {
            Body::Empty => Ok(Bytes::new()),
            Body::Fixed(b) => {
                if b.len() > max {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "fixed body exceeds limit",
                    ));
                }
                Ok(b)
            }
            Body::File(f) => {
                let len = usize::try_from(f.len).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "file body too large")
                })?;
                if len > max {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "file body exceeds limit",
                    ));
                }
                let mut file = f.open_for_send().await?;
                use tokio::io::{AsyncReadExt, AsyncSeekExt};
                if f.start > 0 {
                    file.seek(io::SeekFrom::Start(f.start)).await?;
                }
                let mut out = Vec::with_capacity(len);
                while out.len() < len {
                    let remaining = len - out.len();
                    let mut chunk = vec![0u8; remaining.min(16 * 1024)];
                    let n = file.read(&mut chunk).await?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "file body ended before declared length",
                        ));
                    }
                    out.extend_from_slice(&chunk[..n]);
                }
                Ok(Bytes::from(out))
            }
            Body::Stream { mut rx } => {
                let mut total = 0usize;
                let mut out: Vec<u8> = Vec::new();
                while let Some(chunk) = rx.recv().await {
                    let chunk = chunk?;
                    total += chunk.len();
                    if total > max {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "stream body exceeds limit",
                        ));
                    }
                    out.extend_from_slice(&chunk);
                }
                Ok(Bytes::from(out))
            }
        }
    }
}

impl From<()> for Body {
    fn from(_: ()) -> Body {
        Body::Empty
    }
}

impl From<Bytes> for Body {
    fn from(b: Bytes) -> Body {
        Body::fixed(b)
    }
}

impl From<Vec<u8>> for Body {
    fn from(v: Vec<u8>) -> Body {
        Body::fixed(Bytes::from(v))
    }
}

impl From<String> for Body {
    fn from(s: String) -> Body {
        Body::fixed(Bytes::from(s))
    }
}

impl From<&'static str> for Body {
    fn from(s: &'static str) -> Body {
        Body::fixed(Bytes::from_static(s.as_bytes()))
    }
}

impl From<&'static [u8]> for Body {
    fn from(s: &'static [u8]) -> Body {
        Body::fixed(Bytes::from_static(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_length_reporting() {
        assert_eq!(Body::Empty.content_length(), Some(0));
        assert_eq!(Body::fixed("abc").content_length(), Some(3));
        assert_eq!(Body::file("x", 1024).content_length(), Some(1024));
        let (_tx, rx_body) = Body::channel(4);
        assert_eq!(rx_body.content_length(), None);
        assert!(rx_body.is_stream());
    }

    #[test]
    fn empty_converts_to_empty_variant() {
        assert!(Body::fixed(String::new()).is_empty());
        assert!(matches!(Body::fixed(Bytes::new()), Body::Empty));
    }

    #[tokio::test]
    async fn fixed_and_file_bodies_are_bounded_by_declared_length() {
        let err = Body::fixed("1234").into_bytes_async(3).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let path = std::env::temp_dir().join(format!(
            "xorevia-body-audit-{}.bin",
            std::process::id()
        ));
        tokio::fs::write(&path, b"abcTAIL").await.unwrap();
        let got = Body::file_range(&path, 0, 3).into_bytes_async(3).await.unwrap();
        assert_eq!(&got[..], b"abc", "文件体不得越过声明的三个字节");
        let err = Body::file_range(&path, 0, 8).into_bytes_async(8).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        tokio::fs::remove_file(path).await.unwrap();
    }

    #[tokio::test]
    async fn verified_handle_is_used_after_the_path_disappears() {
        let path = std::env::temp_dir().join(format!(
            "xorevia-body-verified-{}-{}.bin",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, b"verified-bytes").unwrap();
        let opened = std::fs::File::open(&path).unwrap();
        let body = FileBody::with_verified_file(
            &path,
            0,
            14,
            Bytes::new(),
            opened,
        );
        std::fs::remove_file(&path).unwrap();

        let mut reopened = body.open_for_send().await.expect("句柄不依赖路径存在");
        use tokio::io::AsyncReadExt;
        let mut got = Vec::new();
        reopened.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"verified-bytes");
    }

    #[tokio::test]
    async fn stream_into_bytes_respects_limit() {
        let (tx, body) = Body::channel(4);
        tokio::spawn(async move {
            tx.send(Ok(Bytes::from_static(b"hello"))).await.unwrap();
            tx.send(Ok(Bytes::from_static(b" world"))).await.unwrap();
        });
        let got = body.into_bytes_async(1024).await.unwrap();
        assert_eq!(&got[..], b"hello world");

        let (tx, body) = Body::channel(4);
        tokio::spawn(async move {
            let _ = tx.send(Ok(Bytes::from_static(b"12345"))).await;
        });
        assert!(body.into_bytes_async(3).await.is_err());
    }
}
