//! Minimal, DoS-bounded HTTP/1.1 reader/writer over any `AsyncRead + AsyncWrite`
//! stream (TLS in production, duplex pipes in unit tests).
//!
//! Supports all WebDAV / CalDAV methods (`OPTIONS`, `GET`, `HEAD`, `PUT`,
//! `DELETE`, `PROPFIND`, `PROPPATCH`, `REPORT`, `MKCALENDAR`),
//! `Content-Length`, `Transfer-Encoding: chunked`, `Expect: 100-continue`, and
//! HTTP/1.1 persistent connections.

use std::io;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_REQUEST_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 16 * 1024;
const MAX_HEADERS: usize = 100;
const MAX_BODY_BYTES: usize = 10 * 1024 * 1024; // 10 MiB

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    /// Lowercased header names in arrival order.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub keep_alive: bool,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        let needle = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k == &needle)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn new(status: u16, reason: &'static str) -> Self {
        Self {
            status,
            reason,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn with_body(mut self, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        self.headers
            .push(("Content-Type".into(), content_type.to_owned()));
        self.body = body.into();
        self
    }

    pub fn text(status: u16, reason: &'static str, msg: impl Into<String>) -> Self {
        Self::new(status, reason).with_body("text/plain; charset=utf-8", msg.into().into_bytes())
    }
}

#[derive(Debug)]
pub enum ReadRequestError {
    Eof,
    BadRequest(&'static str),
    PayloadTooLarge,
    Io(io::Error),
}

impl From<io::Error> for ReadRequestError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Read one HTTP/1.1 request from `reader`. If the client sends
/// `Expect: 100-continue`, writes `100 Continue` to `writer` before reading
/// the body.
pub async fn read_request<R, W>(
    reader: &mut R,
    writer: &mut W,
) -> Result<HttpRequest, ReadRequestError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let request_line = match read_line_capped(reader, MAX_REQUEST_LINE_BYTES).await? {
        Some(line) => line,
        None => return Err(ReadRequestError::Eof),
    };
    let trimmed = request_line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.split_whitespace();
    let method = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(ReadRequestError::BadRequest("empty request line"))?
        .to_ascii_uppercase();
    let raw_target = parts
        .next()
        .ok_or(ReadRequestError::BadRequest("missing request target"))?;
    let version = parts
        .next()
        .ok_or(ReadRequestError::BadRequest("missing HTTP version"))?;
    if !version.starts_with("HTTP/1.") {
        return Err(ReadRequestError::BadRequest("unsupported HTTP version"));
    }

    let (raw_path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, q.to_owned()),
        None => (raw_target, String::new()),
    };
    let path = normalize_target_path(raw_path)?;

    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let line = match read_line_capped(reader, MAX_HEADER_LINE_BYTES).await? {
            Some(l) => l,
            None => return Err(ReadRequestError::BadRequest("unexpected EOF in headers")),
        };
        let stripped = line.trim_end_matches(['\r', '\n']);
        if stripped.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(ReadRequestError::BadRequest("too many headers"));
        }
        let Some((name, value)) = stripped.split_once(':') else {
            return Err(ReadRequestError::BadRequest("malformed header"));
        };
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }

    let expect_continue = headers
        .iter()
        .any(|(k, v)| k == "expect" && v.eq_ignore_ascii_case("100-continue"));
    if expect_continue {
        writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        writer.flush().await?;
    }

    let is_chunked = headers.iter().any(|(k, v)| {
        k == "transfer-encoding"
            && v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
    });
    let content_length = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .map(|(_, v)| {
            v.parse::<usize>()
                .map_err(|_| ReadRequestError::BadRequest("invalid Content-Length"))
        })
        .transpose()?;

    let body = if is_chunked {
        read_chunked_body(reader).await?
    } else if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            return Err(ReadRequestError::PayloadTooLarge);
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;
        buf
    } else {
        Vec::new()
    };

    let connection_header = headers
        .iter()
        .find(|(k, _)| k == "connection")
        .map(|(_, v)| v.to_ascii_lowercase());
    let keep_alive = match (version, connection_header.as_deref()) {
        (_, Some(c)) if c.split(',').any(|t| t.trim() == "close") => false,
        ("HTTP/1.1", _) => true,
        (_, Some(c)) if c.split(',').any(|t| t.trim() == "keep-alive") => true,
        _ => false,
    };

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
        keep_alive,
    })
}

pub async fn write_response<W>(
    writer: &mut W,
    response: &HttpResponse,
    head_only: bool,
    keep_alive: bool,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut head = format!("HTTP/1.1 {} {}\r\n", response.status, response.reason);
    let mut has_content_length = false;
    let mut has_connection = false;
    for (name, value) in &response.headers {
        if name.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        }
        if name.eq_ignore_ascii_case("connection") {
            has_connection = true;
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    if !has_content_length {
        head.push_str(&format!("Content-Length: {}\r\n", response.body.len()));
    }
    if !has_connection {
        head.push_str(if keep_alive {
            "Connection: keep-alive\r\n"
        } else {
            "Connection: close\r\n"
        });
    }
    head.push_str("\r\n");
    writer.write_all(head.as_bytes()).await?;
    if !head_only && !response.body.is_empty() {
        writer.write_all(&response.body).await?;
    }
    writer.flush().await
}

async fn read_line_capped<R>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, ReadRequestError>
where
    R: AsyncBufRead + Unpin,
{
    let mut raw = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if raw.is_empty() {
                return Ok(None);
            }
            return Ok(Some(String::from_utf8_lossy(&raw).into_owned()));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            raw.extend_from_slice(&available[..=pos]);
            reader.consume(pos + 1);
            if raw.len() > max_bytes {
                return Err(ReadRequestError::BadRequest("line too long"));
            }
            return Ok(Some(String::from_utf8_lossy(&raw).into_owned()));
        }
        let len = available.len();
        raw.extend_from_slice(available);
        reader.consume(len);
        if raw.len() > max_bytes {
            return Err(ReadRequestError::BadRequest("line too long"));
        }
    }
}

async fn read_chunked_body<R>(reader: &mut R) -> Result<Vec<u8>, ReadRequestError>
where
    R: AsyncBufRead + Unpin,
{
    let mut out = Vec::new();
    loop {
        let size_line = match read_line_capped(reader, MAX_HEADER_LINE_BYTES).await? {
            Some(l) => l,
            None => return Err(ReadRequestError::BadRequest("truncated chunked body")),
        };
        let size_hex = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ReadRequestError::BadRequest("invalid chunk size"))?;
        if chunk_size == 0 {
            // Drain trailer headers until the empty line.
            loop {
                match read_line_capped(reader, MAX_HEADER_LINE_BYTES).await? {
                    Some(l) if l.trim_end_matches(['\r', '\n']).is_empty() => break,
                    Some(_) => {}
                    None => break,
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_size) > MAX_BODY_BYTES {
            return Err(ReadRequestError::PayloadTooLarge);
        }
        let old_len = out.len();
        out.resize(old_len + chunk_size, 0);
        reader.read_exact(&mut out[old_len..]).await?;
        // Trailing CRLF after chunk payload.
        let _ = read_line_capped(reader, 4).await?;
    }
    Ok(out)
}

/// Normalize an HTTP request target (handles absolute-form URIs like
/// `https://127.0.0.1:5232/dav/` and rejects path traversal).
fn normalize_target_path(raw: &str) -> Result<String, ReadRequestError> {
    let path = if let Some(after_scheme) = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
    {
        match after_scheme.find('/') {
            Some(idx) => &after_scheme[idx..],
            None => "/",
        }
    } else if raw.starts_with('/') {
        raw
    } else if raw == "*" {
        "*"
    } else {
        return Err(ReadRequestError::BadRequest("invalid request path"));
    };
    if path.contains("..") {
        return Err(ReadRequestError::BadRequest("path traversal rejected"));
    }
    Ok(path.to_owned())
}

/// Decode percent-encoded UTF-8 URL path segments.
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Percent-encode a single URL path segment (RFC 3986 unreserved characters
/// kept verbatim).
pub fn percent_encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'@') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[tokio::test]
    async fn reads_chunked_propfind_and_expect_continue() {
        let raw = concat!(
            "PROPFIND /dav/calendars/ HTTP/1.1\r\n",
            "Host: 127.0.0.1:5232\r\n",
            "Depth: 1\r\n",
            "Expect: 100-continue\r\n",
            "Transfer-Encoding: chunked\r\n",
            "\r\n",
            "5\r\n",
            "hello\r\n",
            "6\r\n",
            " world\r\n",
            "0\r\n",
            "\r\n",
        );
        let mut reader = BufReader::new(raw.as_bytes());
        let mut sink = Vec::new();
        let req = read_request(&mut reader, &mut sink).await.unwrap();
        assert_eq!(req.method, "PROPFIND");
        assert_eq!(req.path, "/dav/calendars/");
        assert_eq!(req.header("depth"), Some("1"));
        assert_eq!(req.body, b"hello world");
        assert!(req.keep_alive);
        assert_eq!(sink, b"HTTP/1.1 100 Continue\r\n\r\n");
    }

    #[test]
    fn percent_encode_and_decode_roundtrip() {
        let s = "uid/with spaces & %20@example.com.ics";
        let enc = percent_encode_segment(s);
        assert!(!enc.contains('/'));
        assert!(!enc.contains(' '));
        assert_eq!(percent_decode(&enc), s);
    }
}
