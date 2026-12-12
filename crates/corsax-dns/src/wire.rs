//! DNS wire helpers: message validation, error responses, TCP-style
//! length-prefixed framing, and the small `HTTP`/1.1 subset `DoH` needs.

use std::fmt;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, ResponseCode};
use hickory_proto::serialize::binary::DecodeError;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::DnsError;

/// Length of the fixed DNS message header.
pub(crate) const HEADER_LEN: usize = 12;
/// Largest DNS message a length-prefixed transport (or UDP) may carry here.
pub(crate) const MAX_MESSAGE_BYTES: usize = u16::MAX as usize;
/// Largest `HTTP` header block accepted from a `DoH` upstream.
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
/// Read chunk size when draining a `DoH` `HTTP` response.
const HTTP_READ_CHUNK: usize = 8 * 1024;

/// Parses a client query into a structured message.
pub(crate) fn parse_message(bytes: &[u8]) -> Result<Message, DecodeError> {
    Message::from_vec(bytes)
}

/// Validates an upstream response against the query it answers.
///
/// # Errors
///
/// Returns `Err(reason)` when the bytes do not parse as a DNS response,
/// carry a different transaction ID, name a different opcode, echo a
/// different question section, or are not a response at all. A spoofed
/// packet (plain UDP has no authentication) must never be relayed.
pub(crate) fn validate_response(bytes: &[u8], query: &Message) -> Result<(), String> {
    let message =
        Message::from_vec(bytes).map_err(|error| format!("invalid DNS response: {error}"))?;
    if message.metadata.id != query.metadata.id {
        return Err(format!(
            "DNS response id {} does not match query id {}",
            message.metadata.id, query.metadata.id
        ));
    }
    if message.metadata.message_type != MessageType::Response {
        return Err("upstream payload is not a DNS response".to_owned());
    }
    if message.metadata.op_code != query.metadata.op_code {
        return Err("DNS response opcode does not match query".to_owned());
    }
    // Compare name/type/class explicitly rather than whole `Query`
    // values, so a compliant upstream that normalizes unrelated fields
    // (e.g. the DO bit) is not discarded.
    let question_of = |message: &Message| {
        message
            .queries
            .iter()
            .map(|q| (q.name().clone(), q.query_type(), q.query_class()))
            .collect::<Vec<_>>()
    };
    if question_of(&message) != question_of(query) {
        return Err("DNS response question does not match query".to_owned());
    }
    Ok(())
}

/// Builds an error response echoing the question section of `query`.
pub(crate) fn error_response(query: &Message, response_code: ResponseCode) -> Vec<u8> {
    let mut response = Message::new(
        query.metadata.id,
        MessageType::Response,
        query.metadata.op_code,
    );
    response.metadata = hickory_proto::op::Metadata::response_from_request(&query.metadata);
    response.metadata.response_code = response_code;
    response.metadata.recursion_available = true;
    response.queries.clone_from(&query.queries);
    response.edns = query.edns.as_ref().map(|_| {
        // Our own EDNS (version 0, no options), never an echo of the
        // client's: a client EDNS version we do not implement must not
        // leak into a FORMERR/SERVFAIL we generate.
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        edns
    });
    response
        .to_vec()
        .unwrap_or_else(|_| header_only_error(query.metadata.id, response_code))
}

/// Builds a header-only error response when no question can be echoed.
pub(crate) fn header_only_error(id: u16, response_code: ResponseCode) -> Vec<u8> {
    Message::error_msg(id, OpCode::Query, response_code)
        .to_vec()
        .unwrap_or_default()
}

/// Extracts the transaction ID from the first two bytes of a message.
pub(crate) fn message_id(bytes: &[u8]) -> Option<u16> {
    let [first, second, ..] = bytes else {
        return None;
    };
    Some(u16::from_be_bytes([*first, *second]))
}

/// Reads one length-prefixed DNS message, or `None` on a clean close.
pub(crate) async fn read_length_prefixed<R>(reader: &mut R) -> std::io::Result<Option<Vec<u8>>>
where
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 2];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let len = usize::from(u16::from_be_bytes(len_buf));
    let mut message = vec![0u8; len];
    reader.read_exact(&mut message).await?;
    Ok(Some(message))
}

/// Writes one length-prefixed DNS message.
///
/// # Errors
///
/// Returns an error when `message` exceeds the 16-bit framing length.
pub(crate) async fn write_length_prefixed<W>(writer: &mut W, message: &[u8]) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let len = u16::try_from(message.len()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "DNS message too large")
    })?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(message).await?;
    writer.flush().await
}

/// Builds a minimal `HTTP`/1.1 `POST` request carrying `dns_message` (RFC 8484).
pub(crate) fn build_doh_request(path: &str, host_header: &str, dns_message: &[u8]) -> Vec<u8> {
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        dns_message.len()
    )
    .into_bytes();
    request.extend_from_slice(dns_message);
    request
}

/// Formats a `Host` header value, bracketing IPv6 literals and adding a
/// non-default port.
pub(crate) fn host_header(host: &str, port: u16) -> String {
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == 443 {
        host
    } else {
        format!("{host}:{port}")
    }
}

/// Reads an `HTTP`/1.1 response and returns the decoded DNS body.
///
/// Handles `Content-Length` and `chunked` transfer framing, and returns
/// as soon as a complete body has arrived instead of depending on the
/// peer closing the stream cleanly (the request asks for
/// `Connection: close`, but a framed complete response is enough).
///
/// # Errors
///
/// The supplied `server` address is attached to every failure.
pub(crate) async fn read_doh_response<R>(
    reader: &mut R,
    server: std::net::SocketAddr,
) -> Result<Vec<u8>, DnsError>
where
    R: AsyncRead + Unpin,
{
    let upstream = |reason: String| DnsError::Upstream { server, reason };
    let mut raw = Vec::new();
    let mut chunk = [0u8; HTTP_READ_CHUNK];
    loop {
        let read = reader
            .read(&mut chunk)
            .await
            .map_err(|error| upstream(format!("reading DoH response: {error}")))?;
        if read == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..read]);
        if raw.len() > MAX_HTTP_HEADER_BYTES + MAX_MESSAGE_BYTES {
            return Err(upstream("DoH response exceeds maximum size".to_owned()));
        }
        if let Some(parsed) = parse_doh_response(&raw, server, false) {
            return parsed;
        }
    }
    parse_doh_response(&raw, server, true).unwrap_or_else(|| {
        Err(upstream(
            "DoH response ended before a complete HTTP response arrived".to_owned(),
        ))
    })
}

fn parse_doh_head(header_bytes: &[u8], server: std::net::SocketAddr) -> Result<DohHead, DnsError> {
    let upstream = |reason: String| DnsError::Upstream { server, reason };
    let header_text = String::from_utf8_lossy(header_bytes);
    let mut lines = header_text.lines();
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = match status_line
        .split_whitespace()
        .nth(1)
        .and_then(|token| token.parse().ok())
    {
        Some(status) => status,
        None => {
            return Err(upstream(format!(
                "malformed DoH status line: {status_line:?}"
            )));
        }
    };
    if status != 200 {
        return Err(upstream(format!("DoH upstream returned HTTP {status}")));
    }

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut seen_transfer_encoding = false;
    let mut seen_content_type = false;
    let mut content_type_ok = true;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(upstream(format!("malformed DoH header line: {line:?}")));
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                if content_length.is_some() {
                    return Err(upstream("duplicate Content-Length header".to_owned()));
                }
                content_length =
                    Some(value.parse::<usize>().map_err(|_| {
                        upstream(format!("invalid Content-Length header: {value:?}"))
                    })?);
            }
            "transfer-encoding" => {
                if seen_transfer_encoding {
                    return Err(upstream("duplicate Transfer-Encoding header".to_owned()));
                }
                seen_transfer_encoding = true;
                chunked = value.to_ascii_lowercase().contains("chunked");
            }
            "content-type" => {
                if seen_content_type {
                    return Err(upstream("duplicate Content-Type header".to_owned()));
                }
                seen_content_type = true;
                let media_type = value.split(';').next().unwrap_or_default().trim();
                content_type_ok = media_type.eq_ignore_ascii_case("application/dns-message");
            }
            _ => {}
        }
    }
    if !content_type_ok {
        return Err(upstream(
            "DoH response is not application/dns-message".to_owned(),
        ));
    }
    Ok(DohHead {
        content_length,
        chunked,
    })
}

#[derive(Debug)]
struct DohHead {
    content_length: Option<usize>,
    chunked: bool,
}

/// Parses buffered `DoH` response bytes.
///
/// Returns `None` when more bytes may complete the response (unless
/// `eof` is set, in which case incompleteness is an error), `Some(Ok)` for
/// a complete body, and `Some(Err)` for definitive failures.
fn parse_doh_response(
    raw: &[u8],
    server: std::net::SocketAddr,
    eof: bool,
) -> Option<Result<Vec<u8>, DnsError>> {
    let upstream = |reason: String| DnsError::Upstream { server, reason };
    let incomplete = |reason: &str| {
        if eof {
            Some(Err(upstream(reason.to_owned())))
        } else {
            None
        }
    };
    let Some(header_end) = find_header_end(raw) else {
        return if raw.len() > MAX_HTTP_HEADER_BYTES {
            Some(Err(upstream(
                "DoH response header exceeds maximum size".to_owned(),
            )))
        } else {
            incomplete("DoH response has no complete HTTP header")
        };
    };
    if header_end > MAX_HTTP_HEADER_BYTES {
        return Some(Err(upstream(
            "DoH response header exceeds maximum size".to_owned(),
        )));
    }
    let head = match parse_doh_head(&raw[..header_end], server) {
        Ok(head) => head,
        Err(error) => return Some(Err(error)),
    };
    let content_length = head.content_length;

    let body = &raw[header_end + 4..];
    if head.chunked {
        return match decode_chunked(body) {
            Ok(decoded) => Some(Ok(decoded)),
            // Truncation may just mean "not all bytes arrived yet"; every
            // other decode failure is definitive no matter what follows.
            Err(ChunkDecodeError::Truncated(_)) if !eof => None,
            Err(error) => Some(Err(upstream(error.to_string()))),
        };
    }
    match content_length {
        Some(len) if len > MAX_MESSAGE_BYTES => Some(Err(upstream(
            "DoH body exceeds maximum DNS message size".to_owned(),
        ))),
        Some(len) if body.len() >= len => Some(Ok(body[..len].to_vec())),
        Some(len) => {
            if eof {
                Some(Err(upstream(format!(
                    "DoH body truncated: have {} bytes, want {len}",
                    body.len()
                ))))
            } else {
                None
            }
        }
        None => {
            if eof {
                if body.len() > MAX_MESSAGE_BYTES {
                    Some(Err(upstream(
                        "DoH body exceeds maximum DNS message size".to_owned(),
                    )))
                } else {
                    Some(Ok(body.to_vec()))
                }
            } else {
                None
            }
        }
    }
}

pub(crate) fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Why chunked-body decoding failed.
///
/// `Truncated` means more bytes could complete the body (the caller
/// reading a stream treats it as "not yet" unless at EOF); `Invalid`
/// is definitive no matter what follows. Keeping this typed —
/// instead of matching on error strings across modules — makes the
/// truncated/definitive boundary a compile-time contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChunkDecodeError {
    /// The body ended mid-chunk; the detail names what is missing.
    Truncated(&'static str),
    /// The body is malformed in a way more bytes cannot cure.
    Invalid(String),
}

impl fmt::Display for ChunkDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated(detail) => formatter.write_str(detail),
            Self::Invalid(reason) => formatter.write_str(reason),
        }
    }
}

impl std::error::Error for ChunkDecodeError {}

pub(crate) fn decode_chunked(body: &[u8]) -> Result<Vec<u8>, ChunkDecodeError> {
    let mut decoded = Vec::new();
    let mut rest = body;
    loop {
        let line_end = find_crlf(rest).ok_or(ChunkDecodeError::Truncated(
            "chunked body missing chunk size line",
        ))?;
        let size_text = String::from_utf8_lossy(&rest[..line_end]);
        let size_text = size_text.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| ChunkDecodeError::Invalid(format!("invalid chunk size {size_text:?}")))?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Ok(decoded);
        }
        // Chunk sizes are peer-controlled: checked arithmetic so an
        // enormous size is an error, never an overflow panic. The
        // framing CRLF after the chunk data is mandatory too.
        let data_end = size
            .checked_add(2)
            .ok_or_else(|| ChunkDecodeError::Invalid("chunk size overflow".to_owned()))?;
        if rest.len() < data_end {
            return Err(ChunkDecodeError::Truncated("chunked body truncated"));
        }
        if &rest[size..data_end] != b"\r\n" {
            return Err(ChunkDecodeError::Invalid(
                "chunked body missing CRLF after chunk data".to_owned(),
            ));
        }
        if size > MAX_MESSAGE_BYTES - decoded.len() {
            return Err(ChunkDecodeError::Invalid(
                "chunked body exceeds maximum DNS message size".to_owned(),
            ));
        }
        decoded.extend_from_slice(&rest[..size]);
        rest = &rest[data_end..];
    }
}

fn find_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).position(|window| window == b"\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_size_overflow_is_an_error_not_a_panic() {
        assert_eq!(
            decode_chunked(b"ffffffffffffffff\r\nabc\r\n0\r\n\r\n"),
            Err(ChunkDecodeError::Invalid("chunk size overflow".to_owned()))
        );
        assert!(
            decode_chunked(b"3\r\nabcXX0\r\n\r\n").is_err(),
            "missing CRLF after chunk data"
        );
        assert!(decode_chunked(b"3\r\nabc").is_err(), "truncated chunk data");
    }

    #[test]
    fn doh_response_head_is_parsed_strictly() {
        let server: std::net::SocketAddr = "127.0.0.1:443".parse().expect("addr parses");
        let ok = parse_doh_response(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message; charset=x\r\nContent-Length: 3\r\n\r\nabc",
            server,
            true,
        );
        assert!(
            matches!(&ok, Some(Ok(body)) if body == b"abc"),
            "valid response must parse, got {ok:?}"
        );
        for raw in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\nabc",
            b"HTTP/1.1 200 OK\r\nContent-Length: 70000\r\n\r\nabc",
            b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message-evil\r\nContent-Length: 3\r\n\r\nabc",
            b"HTTP/1.1 200 OK\r\nBrokenHeaderLine\r\nContent-Length: 3\r\n\r\nabc",
            b"HTTP/1.1 500 Nope\r\nContent-Length: 3\r\n\r\nabc",
        ] {
            let parsed = parse_doh_response(raw, server, true);
            assert!(
                matches!(parsed, Some(Err(_))),
                "response must be rejected: {:?}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    #[test]
    fn chunked_decoding_handles_extensions_and_trailers() {
        let body = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: y\r\n\r\n";
        assert_eq!(decode_chunked(body).expect("valid chunks"), b"hello world");
        assert!(decode_chunked(b"zz\r\nnope\r\n").is_err());
    }

    #[test]
    fn host_header_formatting() {
        assert_eq!(host_header("dns.example.test", 443), "dns.example.test");
        assert_eq!(
            host_header("dns.example.test", 8443),
            "dns.example.test:8443"
        );
        assert_eq!(
            host_header("2606:4700:4700::1111", 443),
            "[2606:4700:4700::1111]"
        );
        assert_eq!(host_header("127.0.0.1", 8443), "127.0.0.1:8443");
    }

    #[tokio::test]
    async fn length_prefixed_roundtrip_and_clean_close() {
        let (mut client, mut server) = tokio::io::duplex(64);
        write_length_prefixed(&mut client, b"abc")
            .await
            .expect("write framed");
        let message = read_length_prefixed(&mut server)
            .await
            .expect("read framed")
            .expect("message present");
        assert_eq!(message, b"abc");
        drop(client);
        assert_eq!(
            read_length_prefixed(&mut server)
                .await
                .expect("clean close reads as None"),
            None
        );
    }
}
