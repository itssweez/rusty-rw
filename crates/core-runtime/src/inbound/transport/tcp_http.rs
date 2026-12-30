//! Xray TCP HTTP consumes exactly one request head and prefixes the first
//! protocol write. The advertised transfer encoding does not frame the payload.
use super::{AnyStream, MAX_HEAD, PrefixStream, path_unescape, read_head_split};
use crate::{panel::fields, route::panel::string_list};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;

#[derive(Debug)]
pub(super) struct Header {
    paths: Vec<String>,
    status: Bytes,
    headers: Vec<(String, Vec<String>)>,
}

fn headers(raw: &Value, at: &str) -> Result<Vec<(String, Vec<String>)>> {
    let mut result = Vec::new();
    if let Some(headers) = raw.get("headers") {
        for (name, value) in headers.as_object().context("expected HTTP header map")? {
            http::HeaderName::try_from(name)
                .with_context(|| format!("{at}: invalid header name"))?;
            let values = string_list(value)?.context("missing HTTP header values")?;
            ensure!(
                !values.is_empty()
                    && values
                        .iter()
                        .all(|v| http::HeaderValue::try_from(v).is_ok()),
                "{at}: invalid HTTP header values"
            );
            result.push((name.clone(), values));
        }
    }
    Ok(result)
}

impl Header {
    pub(super) fn parse(value: &Value, at: &str) -> Result<Self> {
        let at = &format!("{at}.streamSettings.header");
        fields(value, &["type", "request", "response"], at)?;
        let empty = json!({});
        let req = value.get("request").unwrap_or(&empty);
        let res = value.get("response").unwrap_or(&empty);
        fields(req, &["method", "version", "path", "headers"], at)?;
        fields(res, &["version", "status", "reason", "headers"], at)?;
        // Xray only checks URL.Path on the server. Host and method configure the client.
        if let Some(method) = req.get("method") {
            http::Method::try_from(method.as_str().context("invalid HTTP method")?)?;
        }
        for item in [req, res] {
            ensure!(
                item.get("version").is_none_or(|v| v == "1.1" || v == "1.0"),
                "{at}: invalid HTTP version"
            );
        }
        headers(req, at)?;
        let mut paths = string_list(&req["path"])?.unwrap_or_default();
        if paths.is_empty() {
            paths.push("/".into());
        }
        ensure!(
            paths
                .iter()
                .all(|p| p.starts_with('/') && !p.contains(['\n', '\r', '\0'])),
            "{at}: invalid path"
        );
        let version = res["version"].as_str().unwrap_or("1.1");
        let code = res
            .get("status")
            .map_or(Some("200"), Value::as_str)
            .context("invalid HTTP status")?;
        http::StatusCode::from_bytes(code.as_bytes())?;
        let reason = res
            .get("reason")
            .map_or(Some("OK"), Value::as_str)
            .context("invalid HTTP reason")?;
        http::HeaderValue::try_from(reason)?;
        let mut status = format!("HTTP/{version} {code} {reason}\r\n");
        let headers = headers(res, at)?;
        if headers.is_empty() {
            status.push_str("Content-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\nPragma: no-cache\r\nCache-Control: private\r\n\r\n");
        }
        let size = headers
            .iter()
            .map(|(name, values)| {
                name.len() + 4 + values.iter().map(String::len).max().unwrap_or(0)
            })
            .sum::<usize>();
        ensure!(
            status.len() + size + 2 <= MAX_HEAD,
            "{at}: HTTP response too large"
        );
        Ok(Self {
            paths,
            status: status.into(),
            headers,
        })
    }

    fn response(&self) -> Bytes {
        if self.headers.is_empty() {
            return self.status.clone();
        }
        let mut response = self.status.to_vec();
        for (name, values) in &self.headers {
            let i = if values.len() == 1 {
                0
            } else {
                getrandom::u32().unwrap_or_default() as usize % values.len()
            };
            response.extend_from_slice(name.as_bytes());
            response.extend_from_slice(b": ");
            response.extend_from_slice(values[i].as_bytes());
            response.extend_from_slice(b"\r\n");
        }
        response.extend_from_slice(b"\r\n");
        response.into()
    }

    pub(super) async fn accept(&self, mut stream: AnyStream) -> Result<AnyStream> {
        let (head, prefix) = match read_head_split(&mut stream, MAX_HEAD).await {
            Ok((head, prefix)) if head.ends_with(b"\r\n\r\n") => (head, prefix),
            _ => return reject(stream, "400 Bad Request").await,
        };
        let Some(path) = request_path(&head) else {
            return reject(stream, "400 Bad Request").await;
        };
        if !self.paths.contains(&path) {
            return reject(stream, "404 Not Found").await;
        }
        Ok(Box::new(PrefixStream {
            prefix: prefix.into(),
            response: self.response(),
            inner: stream,
        }))
    }
}

fn request_path(head: &[u8]) -> Option<String> {
    let mut lines = std::str::from_utf8(head).ok()?.split("\r\n");
    let mut parts = lines.next()?.split(' ');
    http::Method::try_from(parts.next()?).ok()?;
    let uri = http::Uri::try_from(parts.next()?).ok()?;
    if !matches!(parts.next()?, "HTTP/1.1" | "HTTP/1.0") || parts.next().is_some() {
        return None;
    }
    for line in lines.take_while(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':')?;
        http::HeaderName::try_from(name).ok()?;
        http::HeaderValue::try_from(value).ok()?;
    }
    path_unescape(uri.path())
}

async fn reject(mut stream: AnyStream, status: &str) -> Result<AnyStream> {
    let reply = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nCache-Control: private\r\nContent-Length: 0\r\n\r\n"
    );
    stream.write_all(reply.as_bytes()).await?;
    stream.flush().await?;
    bail!("tcp HTTP: {status}")
}
