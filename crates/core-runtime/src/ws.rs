//! RFC 6455 handshake for WebSocket transport listeners.

use std::io;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncWrite, AsyncWriteExt};

/// RFC 6455 §1.3 magic string the accept value is derived from.
const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// `Sec-WebSocket-Key` is base64 of exactly this many bytes.
const NONCE_LEN: usize = 24;

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn wants_upgrade(headers: &[(String, String)]) -> bool {
    header(headers, "upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

/// A handshake the upgrader refused: the status, the extra header the
/// reference adds, and the reason line it answers with.
#[derive(Debug, PartialEq, Eq)]
pub struct Rejection {
    pub status: u16,
    extra: &'static str,
    reason: &'static str,
}

const fn http_text(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        405 => "Method Not Allowed",
        426 => "Upgrade Required",
        505 => "HTTP Version Not Supported",
        _ => "",
    }
}

impl Rejection {
    /// The whole response, as `sagernet/ws` writes it after hijacking:
    /// Why the handshake was refused, for a log line.
    pub fn reason(&self) -> &'static str {
        self.reason
    }

    /// a plain-text head with the length of the reason, nothing else.
    pub fn response(&self) -> String {
        let reason = self.reason;
        format!(
            "HTTP/1.1 {} {}\r\nContent-Type: text/plain; charset=utf-8\r\n{}Content-Length: {}\r\n\r\n{reason}",
            self.status,
            http_text(self.status),
            self.extra,
            reason.len(),
        )
    }
}

/// Validate the handshake in the reference upgrader's order (`server.go`),
/// returning the client's key or the rejection it would send. HTTP version
/// and method are left to the request router, which answers them first.
pub fn validate(headers: &[(String, String)]) -> Result<String, Rejection> {
    if header(headers, "host").is_none_or(|host| host.is_empty()) {
        return Err(reject(400, "", "handshake error: bad \"Host\" header"));
    }
    if !wants_upgrade(headers) {
        return Err(reject(400, "", "handshake error: bad \"Upgrade\" header"));
    }
    let connection = header(headers, "connection").unwrap_or("");
    if connection != "Upgrade"
        && !connection
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
    {
        return Err(reject(
            400,
            "",
            "handshake error: bad \"Connection\" header",
        ));
    }
    let key = header(headers, "sec-websocket-key").unwrap_or("");
    if key.len() != NONCE_LEN {
        return Err(reject(
            400,
            "",
            "handshake error: bad \"Sec-WebSocket-Key\" header",
        ));
    }
    match header(headers, "sec-websocket-version") {
        Some("13") => Ok(key.to_string()),
        Some("") | None => Err(reject(
            400,
            "",
            "handshake error: bad \"Sec-WebSocket-Version\" header",
        )),
        // RFC 6455: an understood version must be offered back with a 426
        Some(_) => Err(reject(
            426,
            "Sec-WebSocket-Version: 13\r\n",
            "handshake error: bad \"Sec-WebSocket-Version\" header",
        )),
    }
}

const fn reject(status: u16, extra: &'static str, reason: &'static str) -> Rejection {
    Rejection {
        status,
        extra,
        reason,
    }
}

/// `Sec-WebSocket-Accept` for a client key (RFC 6455 §4.2.2).
fn accept_value(client_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(client_key.as_bytes());
    hasher.update(GUID.as_bytes());
    B64.encode(hasher.finalize())
}

/// The whole 101 response: only the upgrade headers, exactly as
/// `httpWriteResponseUpgrade` writes them — the CORS middleware's headers
/// are lost in Go when the connection is hijacked.
fn handshake_head(client_key: &str) -> String {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n\r\n",
        accept_value(client_key)
    )
}

/// Upgrade a plain or TLS transport stream.
pub async fn accept<W: AsyncWrite + Unpin>(stream: &mut W, client_key: &str) -> io::Result<()> {
    stream
        .write_all(handshake_head(client_key).as_bytes())
        .await
}
