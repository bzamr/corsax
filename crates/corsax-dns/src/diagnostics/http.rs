//! `HTTP` endpoint parsing and response decoding for exit-IP probes.
//!
//! This module knows nothing about probe paths or timeouts: it turns a
//! `URL` into a validated target and a raw byte stream into the body
//! carrying the reported address.

use std::net::IpAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::wire;

use super::types::DiagnosticsError;

/// Largest `HTTP` response (headers plus body) accepted from an
/// IP-echo endpoint. Echo answers are a few dozen bytes; the cap only
/// bounds a misbehaving or hostile endpoint.
const MAX_HTTP_RESPONSE_BYTES: usize = 64 * 1024;
/// Largest `HTTP` header block accepted from an IP-echo endpoint.
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
/// Read chunk size when draining an IP-echo `HTTP` response.
const HTTP_READ_CHUNK: usize = 8 * 1024;
/// Bytes of a response body quoted in parse-error messages.
const ERROR_PREVIEW_BYTES: usize = 64;

/// One parsed IP-echo `URL`. `host` keeps the bare host (IPv6 literals
/// without brackets); `path` always starts with `/` and carries any
/// query string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedUrl {
    /// Whether the scheme is `https`.
    pub(super) secure: bool,
    /// Host name or IP literal, without brackets or port.
    pub(super) host: String,
    /// Port, already defaulted from the scheme when absent.
    pub(super) port: u16,
    /// Path (default `/`) including any query string.
    pub(super) path: String,
}

/// Parses and validates one IP-echo `URL`.
///
/// # Errors
///
/// Returns [`DiagnosticsError::InvalidUrl`] for anything that is not a
/// whitespace-free `http://`/`https://` `URL` with a non-empty host, a
/// usable port, and no userinfo or fragment.
pub(super) fn parse_url(url: &str) -> Result<ParsedUrl, DiagnosticsError> {
    let invalid = |reason: &str| DiagnosticsError::InvalidUrl {
        url: url.to_owned(),
        reason: reason.to_owned(),
    };
    if url.is_empty()
        || url.trim() != url
        || url.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(invalid(
            "URL is empty or contains whitespace or control characters",
        ));
    }
    if url.contains('#') {
        return Err(invalid("URL fragment is not allowed"));
    }
    if url.contains('\\') {
        return Err(invalid("URL must not contain a backslash"));
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(invalid("URL must start with http:// or https://"));
    };
    let secure = if scheme.eq_ignore_ascii_case("http") {
        false
    } else if scheme.eq_ignore_ascii_case("https") {
        true
    } else {
        return Err(invalid("URL scheme must be http or https"));
    };
    if rest.is_empty() {
        return Err(invalid("URL has no host"));
    }
    let (authority, path) = match rest.find(['/', '?']) {
        Some(index) if rest[index..].starts_with('/') => (&rest[..index], rest[index..].to_owned()),
        Some(index) => (&rest[..index], format!("/{}", &rest[index..])),
        None => (rest, "/".to_owned()),
    };
    if authority.is_empty() {
        return Err(invalid("URL has no host"));
    }
    if authority.contains('@') {
        return Err(invalid("URL userinfo is not allowed"));
    }
    let (host, port) = crate::config::parse_host_port(authority, url).map_err(|error| {
        DiagnosticsError::InvalidUrl {
            url: url.to_owned(),
            reason: error.to_string(),
        }
    })?;
    if host.contains('%') {
        return Err(invalid(
            "URL host must not contain percent-encoding or a zone identifier",
        ));
    }
    let port = port.unwrap_or(if secure { 443 } else { 80 });
    Ok(ParsedUrl {
        secure,
        host,
        port,
        path,
    })
}

/// Writes one `HTTP` request and reads its whole response body.
///
/// # Errors
///
/// Returns [`DiagnosticsError::Io`] for write/read failures and the
/// response error from [`read_http_response`] otherwise.
pub(super) async fn http_exchange<S>(
    stream: &mut S,
    request: &[u8],
    url: &str,
) -> Result<Vec<u8>, DiagnosticsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(request)
        .await
        .map_err(|source| DiagnosticsError::Io {
            operation: "writing exit IP request".to_owned(),
            source,
        })?;
    stream
        .flush()
        .await
        .map_err(|source| DiagnosticsError::Io {
            operation: "writing exit IP request".to_owned(),
            source,
        })?;
    read_http_response(stream, url).await
}

/// Reads one `HTTP`/1.1 response and returns its decoded body.
///
/// Handles `Content-Length`, `chunked`, and close-delimited bodies,
/// returning as soon as a framed complete body has arrived (the
/// request asks for `Connection: close`, but a complete framed body
/// is enough). Non-`200` statuses are errors; redirects are not
/// followed.
///
/// # Errors
///
/// Returns [`DiagnosticsError::HttpStatus`] for a non-`200` status,
/// [`DiagnosticsError::ResponseTooLarge`] past the size caps,
/// [`DiagnosticsError::ParseExitIp`] for a malformed or truncated
/// response, and [`DiagnosticsError::Io`] for read failures.
async fn read_http_response<S>(stream: &mut S, url: &str) -> Result<Vec<u8>, DiagnosticsError>
where
    S: AsyncRead + Unpin,
{
    let mut raw = Vec::new();
    let mut chunk = [0u8; HTTP_READ_CHUNK];
    loop {
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|source| DiagnosticsError::Io {
                operation: "reading exit IP response".to_owned(),
                source,
            })?;
        if read == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..read]);
        if raw.len() > MAX_HTTP_RESPONSE_BYTES {
            return Err(DiagnosticsError::ResponseTooLarge {
                limit: MAX_HTTP_RESPONSE_BYTES,
            });
        }
        if let Some(parsed) = parse_http_response(&raw, url, false) {
            return parsed;
        }
    }
    parse_http_response(&raw, url, true).unwrap_or_else(|| {
        Err(DiagnosticsError::ParseExitIp {
            reason: "response ended before a complete HTTP response arrived".to_owned(),
        })
    })
}

/// Parses buffered `HTTP` response bytes.
///
/// Returns `None` when more bytes may complete the response (unless
/// `eof` is set, in which case incompleteness is an error), `Some(Ok)`
/// for a complete `200` body, and `Some(Err)` for definitive failures.
fn parse_http_response(
    raw: &[u8],
    url: &str,
    eof: bool,
) -> Option<Result<Vec<u8>, DiagnosticsError>> {
    let parse_error = |reason: String| Some(Err(DiagnosticsError::ParseExitIp { reason }));
    let incomplete = |reason: &str| {
        if eof {
            parse_error(reason.to_owned())
        } else {
            None
        }
    };
    let Some(header_end) = wire::find_header_end(raw) else {
        if raw.len() > MAX_HTTP_HEADER_BYTES {
            return Some(Err(DiagnosticsError::ResponseTooLarge {
                limit: MAX_HTTP_HEADER_BYTES,
            }));
        }
        return incomplete("response has no complete HTTP header");
    };
    if header_end > MAX_HTTP_HEADER_BYTES {
        return Some(Err(DiagnosticsError::ResponseTooLarge {
            limit: MAX_HTTP_HEADER_BYTES,
        }));
    }
    let header_text = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = header_text.lines();
    let status_line = lines.next().unwrap_or_default();
    let Some(status) = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|token| token.parse::<u16>().ok())
    else {
        return parse_error(format!(
            "malformed HTTP status line {:?}",
            preview(status_line, ERROR_PREVIEW_BYTES)
        ));
    };
    if status != 200 {
        return Some(Err(DiagnosticsError::HttpStatus {
            url: url.to_owned(),
            status,
        }));
    }
    let (content_length, chunked) = match parse_http_head(lines) {
        Ok(head) => head,
        Err(error) => return Some(Err(error)),
    };

    let body = &raw[header_end + 4..];
    if chunked {
        return match wire::decode_chunked(body) {
            Ok(decoded) if decoded.len() > MAX_HTTP_RESPONSE_BYTES => {
                Some(Err(DiagnosticsError::ResponseTooLarge {
                    limit: MAX_HTTP_RESPONSE_BYTES,
                }))
            }
            Ok(decoded) => Some(Ok(decoded)),
            // Truncation may just mean "not all bytes arrived yet";
            // every other decode failure is definitive.
            Err(wire::ChunkDecodeError::Truncated(_)) if !eof => None,
            Err(error) => parse_error(error.to_string()),
        };
    }
    match content_length {
        Some(len) if len > MAX_HTTP_RESPONSE_BYTES => {
            Some(Err(DiagnosticsError::ResponseTooLarge {
                limit: MAX_HTTP_RESPONSE_BYTES,
            }))
        }
        Some(len) if body.len() >= len => Some(Ok(body[..len].to_vec())),
        Some(len) => {
            if eof {
                parse_error(format!(
                    "response body truncated: have {} bytes, want {len}",
                    body.len()
                ))
            } else {
                None
            }
        }
        None => {
            if eof {
                Some(Ok(body.to_vec()))
            } else {
                None
            }
        }
    }
}

/// Parses the header lines after the status line into the framing
/// the body reader needs: an optional `Content-Length` and whether
/// the body is `chunked`.
///
/// # Errors
///
/// Returns [`DiagnosticsError::ParseExitIp`] for a malformed line or
/// a duplicate/invalid framing header.
fn parse_http_head<'a>(
    lines: impl Iterator<Item = &'a str>,
) -> Result<(Option<usize>, bool), DiagnosticsError> {
    let parse_error = |reason: String| DiagnosticsError::ParseExitIp { reason };
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut seen_transfer_encoding = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(parse_error(format!(
                "malformed HTTP header line {:?}",
                preview(line, ERROR_PREVIEW_BYTES)
            )));
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                if content_length.is_some() {
                    return Err(parse_error("duplicate Content-Length header".to_owned()));
                }
                let Some(parsed) = value.parse::<usize>().ok() else {
                    return Err(parse_error(format!(
                        "invalid Content-Length header {:?}",
                        preview(value, ERROR_PREVIEW_BYTES)
                    )));
                };
                content_length = Some(parsed);
            }
            "transfer-encoding" => {
                if seen_transfer_encoding {
                    return Err(parse_error("duplicate Transfer-Encoding header".to_owned()));
                }
                seen_transfer_encoding = true;
                chunked = value.to_ascii_lowercase().contains("chunked");
            }
            _ => {}
        }
    }
    Ok((content_length, chunked))
}

/// Truncates `text` to at most `max_chars` characters for error
/// previews, without ever splitting a UTF-8 boundary.
fn preview(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

/// Extracts the reported IP from an echo endpoint's response body.
///
/// Accepts a plain-text IP, a JSON object with a string `ip` field,
/// or `key=value` lines carrying an `ip=` entry; surrounding
/// whitespace is trimmed in every case.
///
/// # Errors
///
/// Returns [`DiagnosticsError::ParseExitIp`] when the body is not
/// UTF-8 or carries no usable IP in any of those shapes.
pub(super) fn parse_exit_ip_body(body: &[u8]) -> Result<IpAddr, DiagnosticsError> {
    let parse_error = |reason: String| DiagnosticsError::ParseExitIp { reason };
    let text = String::from_utf8(body.to_vec())
        .map_err(|_| parse_error("response body is not valid UTF-8".to_owned()))?;
    let trimmed = text.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(ip);
    }
    if trimmed.starts_with('{') {
        return parse_exit_ip_json(trimmed).map_err(parse_error);
    }
    for line in trimmed.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("ip") {
            let value = value.trim();
            if let Ok(ip) = value.parse::<IpAddr>() {
                return Ok(ip);
            }
            return Err(parse_error(format!(
                "ip= entry {:?} is not an IP address",
                preview(value, ERROR_PREVIEW_BYTES)
            )));
        }
    }
    Err(parse_error(format!(
        "response body is not an IP address: {:?}",
        preview(trimmed, ERROR_PREVIEW_BYTES)
    )))
}

/// Extracts the `ip` field from a JSON echo response.
///
/// # Errors
///
/// Returns a reason string when the body is invalid JSON, is not an
/// object, has no string `ip` field, or the field is not an IP.
fn parse_exit_ip_json(text: &str) -> Result<IpAddr, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|error| format!("invalid JSON response: {error}"))?;
    let Some(object) = value.as_object() else {
        return Err("JSON response is not an object".to_owned());
    };
    match object.get("ip") {
        Some(serde_json::Value::String(field)) => field.trim().parse::<IpAddr>().map_err(|_| {
            format!(
                "JSON ip field {:?} is not an IP address",
                preview(field, ERROR_PREVIEW_BYTES)
            )
        }),
        Some(_) => Err("JSON ip field is not a string".to_owned()),
        None => Err("JSON response has no ip field".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_url_defaults_ports_and_paths() {
        let parsed = parse_url("http://127.0.0.1:8080").expect("bare host parses");
        assert_eq!(
            parsed,
            ParsedUrl {
                secure: false,
                host: "127.0.0.1".to_owned(),
                port: 8080,
                path: "/".to_owned(),
            }
        );
        let parsed = parse_url("https://api.ipify.org?format=json").expect("query parses");
        assert!(parsed.secure);
        assert_eq!(parsed.host, "api.ipify.org");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.path, "/?format=json");
        let parsed = parse_url("HTTP://127.0.0.1/ip").expect("scheme case is insignificant");
        assert!(!parsed.secure);
        assert_eq!(parsed.port, 80);
        let parsed = parse_url("http://[2001:db8::1]/ip?x=1").expect("IPv6 host parses");
        assert_eq!(parsed.host, "2001:db8::1");
        assert_eq!(parsed.port, 80);
        assert_eq!(parsed.path, "/ip?x=1");
    }

    #[test]
    fn parse_url_rejects_unsafe_or_unsupported_shapes() {
        for url in [
            "",
            " api.ipify.org",
            "api.ipify.org",
            "ftp://127.0.0.1/ip",
            "http://",
            "http://user@127.0.0.1/ip",
            "http://127.0.0.1/ip#frag",
            "http://127.0.0.1:0/ip",
            "http://127.0.0.1:99999/ip",
            "http://127.0.0.1/ip with space",
            "http://exa mple.test/ip",
            "http://127.0.0.1\\ip",
            "http://%31%32%37.0.0.1/ip",
        ] {
            let error = parse_url(url).expect_err("URL should be rejected");
            assert!(
                matches!(error, DiagnosticsError::InvalidUrl { .. }),
                "URL {url:?} should give InvalidUrl, got {error:?}"
            );
        }
    }

    #[test]
    fn parse_exit_ip_body_accepts_plain_json_and_trace_shapes() {
        let plain: IpAddr = "203.0.113.7".parse().expect("fixture IP parses");
        assert_eq!(
            parse_exit_ip_body(b" 203.0.113.7\n").expect("plain IP parses"),
            plain
        );
        assert_eq!(
            parse_exit_ip_body(br#"{"ip":"198.51.100.9"}"#).expect("JSON IP parses"),
            "198.51.100.9".parse::<IpAddr>().expect("fixture IP parses")
        );
        assert_eq!(
            parse_exit_ip_body(b"fl=1f1\nip=2001:db8::5\nloc=NL\n").expect("trace IP parses"),
            "2001:db8::5".parse::<IpAddr>().expect("fixture IP parses")
        );
    }

    #[test]
    fn parse_exit_ip_body_rejects_unusable_bodies() {
        for body in [
            &b"<html>203.0.113.7</html>"[..],
            br#"{"address":"203.0.113.7"}"#,
            br#"{"ip":42}"#,
            br#"{"ip":"not-an-ip"}"#,
            b"ip=not-an-ip\n",
            b"",
        ] {
            let error = parse_exit_ip_body(body).expect_err("body should be rejected");
            assert!(
                matches!(error, DiagnosticsError::ParseExitIp { .. }),
                "body {:?} should give ParseExitIp, got {error:?}",
                String::from_utf8_lossy(body)
            );
        }
        let binary: &[u8] = b"\xff\xfe not utf8";
        assert!(matches!(
            parse_exit_ip_body(binary),
            Err(DiagnosticsError::ParseExitIp { .. })
        ));
    }
}
