//! 行式连接封装：读一行 / 写一行 / 字节计数 / STARTTLS 升级。
//!
//! 三种邮件协议的报文都是"CRLF 结尾的文本行"（IMAP 的 literal 除外，本 crate 不支持
//! literal，见 crate 文档的缺口清单），因此共用一个行读取器。读取器自带缓冲：
//! 认证成功后缓冲区里可能还剩客户端流水发送的字节，转发阶段必须原方向补发，
//! 否则会丢命令（这是邮件代理最常见的静默故障）。

use std::fmt;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::io::StreamIo;

/// 单条连接的读错误。`Protocol` 表示对端报文不合法，不是 IO 故障。
#[derive(Debug)]
pub(crate) enum ConnError {
    /// 写方向已经不可用（连接被我们关闭过）
    Closed,
    /// 超过 `timeout` 没有可读数据
    Timeout,
    Io(std::io::Error),
    /// 单行超过 `max_line_bytes`
    TooLong(usize),
    Protocol(String),
}

impl fmt::Display for ConnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConnError::Closed => write!(f, "连接已关闭"),
            ConnError::Timeout => write!(f, "读超时"),
            ConnError::Io(e) => write!(f, "IO 错误: {e}"),
            ConnError::TooLong(n) => write!(f, "单行超过上限（{n} 字节）"),
            ConnError::Protocol(msg) => write!(f, "协议错误: {msg}"),
        }
    }
}

impl From<std::io::Error> for ConnError {
    fn from(e: std::io::Error) -> Self {
        ConnError::Io(e)
    }
}

/// 行式连接。
pub(crate) struct Conn {
    io: Option<StreamIo>,
    /// 已读入但尚未被 `read_line` 消费的字节（可能是整行或半行）。
    buf: Vec<u8>,
    max_line: usize,
    pub(crate) bytes_in: u64,
    pub(crate) bytes_out: u64,
}

impl Conn {
    pub(crate) fn new(io: StreamIo, max_line: usize) -> Self {
        Conn {
            io: Some(io),
            buf: Vec::new(),
            max_line,
            bytes_in: 0,
            bytes_out: 0,
        }
    }

    /// 缓冲区的剩余字节（转发阶段需要按原方向补发）。
    pub(crate) fn pending(&self) -> &[u8] {
        &self.buf
    }

    pub(crate) fn take_pending(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }

    pub(crate) async fn write_all(
        &mut self,
        data: &[u8],
        timeout: Duration,
    ) -> Result<(), ConnError> {
        let io = self.io.as_mut().ok_or(ConnError::Closed)?;
        tokio::time::timeout(timeout, io.write_all(data))
            .await
            .map_err(|_| ConnError::Timeout)??;
        self.bytes_out += data.len() as u64;
        Ok(())
    }

    /// 写一行并补 CRLF。`line` 不应自带 CRLF（避免双写空行）。
    pub(crate) async fn write_line(
        &mut self,
        line: &str,
        timeout: Duration,
    ) -> Result<(), ConnError> {
        let mut data = Vec::with_capacity(line.len() + 2);
        data.extend_from_slice(line.as_bytes());
        data.extend_from_slice(b"\r\n");
        self.write_all(&data, timeout).await
    }

    /// 读一行（去掉行尾 CRLF）。连接在行首关闭时返回 [`ConnError::Closed`]。
    pub(crate) async fn read_line(&mut self, timeout: Duration) -> Result<String, ConnError> {
        match self.read_line_or_eof(timeout).await? {
            Some(line) => Ok(line),
            None => Err(ConnError::Closed),
        }
    }

    /// 读一行；连接在行首正常关闭返回 `None`。
    pub(crate) async fn read_line_or_eof(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<String>, ConnError> {
        loop {
            if let Some(pos) = self.buf.iter().position(|b| *b == b'\n') {
                let mut line: Vec<u8> = self.buf.drain(..=pos).collect();
                line.pop(); // '\n'
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
            }

            if self.buf.len() > self.max_line {
                return Err(ConnError::TooLong(self.buf.len()));
            }

            let io = self.io.as_mut().ok_or(ConnError::Closed)?;
            let mut chunk = [0u8; 4096];
            let n = tokio::time::timeout(timeout, io.read(&mut chunk))
                .await
                .map_err(|_| ConnError::Timeout)??;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                // 半行后断开：协议上不完整，必须报错而不是把半行当命令执行
                return Err(ConnError::Protocol("连接在行中间结束".into()));
            }
            self.bytes_in += n as u64;
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    /// 转发阶段读一块原始字节（不与行缓冲重复消费）。
    pub(crate) async fn read_chunk(&mut self, timeout: Duration) -> Result<Vec<u8>, ConnError> {
        if !self.buf.is_empty() {
            return Ok(self.take_pending());
        }
        let io = self.io.as_mut().ok_or(ConnError::Closed)?;
        let mut chunk = [0u8; 8192];
        let n = tokio::time::timeout(timeout, io.read(&mut chunk))
            .await
            .map_err(|_| ConnError::Timeout)??;
        if n == 0 {
            return Err(ConnError::Closed);
        }
        self.bytes_in += n as u64;
        Ok(chunk[..n].to_vec())
    }

    /// 在明文连接上完成 STARTTLS 握手。
    ///
    /// 若缓冲区还有未消费字节（客户端在 STARTTLS 之后立刻流水发数据），
    /// 这些字节属于明文，不能带进 TLS 会话，必须拒绝——这正是 STARTTLS
    /// 注入漏洞的成因。
    #[cfg(feature = "tls")]
    pub(crate) async fn upgrade_tls(
        &mut self,
        acceptor: &tokio_rustls::TlsAcceptor,
    ) -> Result<(), ConnError> {
        if !self.buf.is_empty() {
            return Err(ConnError::Protocol(
                "STARTTLS 前存在未消费的流水字节".into(),
            ));
        }
        let io = self.io.take().ok_or(ConnError::Closed)?;
        let tls = io.into_tls(acceptor).await.map_err(ConnError::Io)?;
        self.io = Some(tls);
        Ok(())
    }

    #[cfg(feature = "tls")]
    pub(crate) async fn upgrade_client_tls(
        &mut self,
        name: rustls::pki_types::ServerName<'static>,
        config: std::sync::Arc<rustls::ClientConfig>,
    ) -> Result<(), ConnError> {
        if !self.buf.is_empty() {
            return Err(ConnError::Protocol(
                "STARTTLS 前存在未消费的流水字节".into(),
            ));
        }
        let io = self.io.take().ok_or(ConnError::Closed)?;
        let connector = tokio_rustls::TlsConnector::from(config);
        let tls = io
            .into_client_tls(&connector, name)
            .await
            .map_err(ConnError::Io)?;
        self.io = Some(tls);
        Ok(())
    }
}
