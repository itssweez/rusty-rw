//! One authenticated, length-delimited JSON response from the supervisor.
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use socket2::{Domain, SockAddr, Socket, Type};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::time::{Duration, Instant};

const IDLE: Duration = Duration::from_secs(5);
const MAX_BODY: u64 = 1_000_000_000;

struct Transfer {
    socket: Socket,
    deadline: Instant,
}

impl Read for Transfer {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if Instant::now() >= self.deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.socket.read(buf)
    }
}

/// Blocking. Live requests run on the blocking pool, away from packet processing.
pub fn receive(id: &str) -> Result<Value> {
    let path = std::env::var("INTERNAL_SOCKET_PATH").context("node: missing socket")?;
    let token = std::env::var("TACHYON_SOCKET_TOKEN").context("node: missing token")?;
    ensure!(
        !path.is_empty() && token.len() == 64 && token.bytes().all(|b| b.is_ascii_alphanumeric()),
        "node: invalid socket settings"
    );
    ensure!(
        id == "startup"
            || (id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))),
        "node: invalid transfer id"
    );
    let mut socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    socket.connect_timeout(&SockAddr::unix(format!("\0{path}"))?, IDLE)?;
    socket.set_write_timeout(Some(IDLE))?;
    socket.set_read_timeout(Some(IDLE))?;
    write!(
        socket,
        "GET /internal/tachyon/{id} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    )?;
    response(Transfer {
        socket,
        deadline: Instant::now() + Duration::from_secs(110),
    })
}

fn response(stream: impl Read) -> Result<Value> {
    let mut reader = BufReader::new(stream);
    let mut head = reader.by_ref().take(8192);
    let mut line = String::new();
    head.read_line(&mut line)?;
    ensure!(line.starts_with("HTTP/1.1 200 "), "node: transfer rejected");
    let mut length = None;
    loop {
        line.clear();
        head.read_line(&mut line)?;
        if line == "\r\n" {
            break;
        }
        let (key, value) = line.split_once(':').context("node: invalid response")?;
        if key.eq_ignore_ascii_case("content-length") {
            ensure!(length.is_none(), "node: duplicate length");
            length = Some(
                value
                    .trim()
                    .parse::<u64>()
                    .context("node: invalid length")?,
            );
        } else {
            ensure!(
                !key.eq_ignore_ascii_case("transfer-encoding")
                    && !key.eq_ignore_ascii_case("content-encoding"),
                "node: unsupported response encoding"
            );
        }
    }
    let len = length.context("node: missing length")?;
    ensure!((1..=MAX_BODY).contains(&len), "node: invalid length");
    // Connection: close lets us detect even a trailing byte beyond Content-Length.
    let mut body = reader.take(len + 1);
    let value = super::read(&mut body)?;
    ensure!(body.limit() == 1, "node: response length mismatch");
    Ok(value)
}
