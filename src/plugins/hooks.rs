use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::{Component, Path};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use core_runtime::inbound::AnyStream;
use core_runtime::tls_client::TlsOptions;
use hyper::Uri;
use serde_json::{Value, json};
use tokio::net::TcpStream;

pub fn validate_url(url: &str) -> bool {
    webhook_uri(url).is_some()
}

fn webhook_uri(url: &str) -> Option<Uri> {
    let uri = url.parse::<Uri>().ok()?;
    let authority = uri.authority()?;
    let host = authority.host();
    let valid = matches!(uri.scheme_str(), Some("http" | "https"))
        && !host.is_empty()
        && !authority.as_str().contains('@')
        && (host == authority.as_str() || authority.port_u16().is_some());
    valid.then_some(uri)
}

pub fn validate(config: &Value) -> Result<()> {
    for (stage, action) in [("preStart", "cleanupSockets"), ("postStart", "webhook")] {
        let Some(section) = config.get(stage) else {
            continue;
        };
        ensure!(
            section.is_object(),
            "plugin.config.{stage}: expected object"
        );
        if let Some(enabled) = section.get("enabled") {
            ensure!(
                enabled.is_boolean(),
                "plugin.config.{stage}.enabled: expected boolean"
            );
        }
        let Some(options) = section.get(action) else {
            continue;
        };
        let at = format!("plugin.config.{stage}.{action}");
        ensure!(options.is_object(), "{at}: expected object");
        ensure!(
            options["enabled"].is_boolean(),
            "{at}.enabled: expected boolean"
        );
        if action == "webhook" {
            ensure!(
                options["url"].as_str().is_some_and(validate_url),
                "{at}.url: expected HTTP(S) URL"
            );
        } else {
            let files = options["files"]
                .as_array()
                .with_context(|| format!("{at}.files: expected array"))?;
            ensure!(files.len() <= 64, "{at}.files: at most 64 patterns");
            for (i, file) in files.iter().enumerate() {
                let path = file.as_str().unwrap_or_default().trim();
                ensure!(
                    path.starts_with('/')
                        && !path.contains('\0')
                        && !Path::new(path)
                            .components()
                            .any(|c| c == Component::ParentDir),
                    "{at}.files[{i}]: expected absolute path without NUL or '..'"
                );
            }
        }
    }
    Ok(())
}

pub fn pre_start(config: &Value) -> Result<()> {
    let pre = &config["preStart"];
    let cleanup = &pre["cleanupSockets"];
    if pre["enabled"] == true && cleanup["enabled"] == true {
        let files = cleanup["files"]
            .as_array()
            .context("plugin.config.preStart.cleanupSockets.files")?;
        for file in files {
            let pattern = file
                .as_str()
                .context("plugin.config.preStart.cleanupSockets.files[]")?
                .trim();
            // The Node plugin caps each glob at 256 entries, including non-sockets.
            let mut remaining = 256;
            // Linux sockaddr_un.sun_path holds 108 bytes. Even single-character
            // components cannot lead to a bound socket beyond this depth.
            const MAX_DEPTH: usize = 108 / 2;
            let components: Vec<_> = Path::new(pattern)
                .iter()
                .skip(1)
                .take(MAX_DEPTH + 1)
                .collect();
            if pattern.starts_with('/')
                && components.len() <= MAX_DEPTH
                && !components.contains(&std::ffi::OsStr::new(".."))
            {
                cleanup_sockets(Path::new("/"), &components, &mut remaining);
            }
        }
    }
    Ok(())
}

fn cleanup_sockets(path: &Path, parts: &[&std::ffi::OsStr], remaining: &mut usize) {
    if let Err(error) = visit(path, parts, remaining)
        && !matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        )
    {
        eprintln!("[PRE-START] Cleanup Sockets failed: {error}");
    }
}

fn visit(path: &Path, parts: &[&std::ffi::OsStr], remaining: &mut usize) -> io::Result<()> {
    let Some((name, tail)) = parts.split_first() else {
        let metadata = fs::symlink_metadata(path)?;
        *remaining -= 1;
        if metadata.file_type().is_socket() {
            fs::remove_file(path)?;
        }
        return Ok(());
    };

    // Pin each directory while visiting its children. A symlink in a wildcard
    // match or a renamed parent must not redirect cleanup to another directory.
    let dir = fs::File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_PATH)
        .open(path)?;
    let parent = Path::new("/proc/self/fd").join(dir.as_raw_fd().to_string());
    if !name.as_bytes().iter().any(|b| b"*?[".contains(b)) {
        cleanup_sockets(&parent.join(name), tail, remaining);
        return Ok(());
    }
    let pattern = CString::new(name.as_bytes())?;
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let candidate = CString::new(entry.file_name().as_bytes())?;
        // SAFETY: both NUL-terminated strings stay alive throughout fnmatch.
        if unsafe { libc::fnmatch(pattern.as_ptr(), candidate.as_ptr(), libc::FNM_PERIOD) } == 0 {
            cleanup_sockets(&entry.path(), tail, remaining);
            if *remaining == 0 {
                break;
            }
        }
    }
    Ok(())
}

pub fn post_enabled(config: &Value) -> bool {
    let post = &config["postStart"];
    post["enabled"] == true && post["webhook"]["enabled"] == true
}

pub async fn post_start(config: &Value, metadata: &Value) {
    if !post_enabled(config) {
        return;
    }
    let Some(url) = config["postStart"]["webhook"]["url"].as_str() else {
        return;
    };
    let empty = json!({});
    let data = json!({
        "scope": "service",
        "event": "service.core_started",
        "timestamp": format!("{:.3}", jiff::Timestamp::now()),
        "metadata": if metadata.is_null() { &empty } else { metadata },
    });
    if let Err(error) = webhook(url, &data).await {
        eprintln!("[POST-START] Webhook failed: {error}");
    }
}

pub async fn webhook(url: &str, data: &Value) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), send(url, data))
        .await
        .context("webhook timed out")?
}

async fn send(url: &str, data: &Value) -> Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let uri = webhook_uri(url).context("invalid webhook URL")?;
    let authority = uri.authority().context("missing webhook host")?;
    let host = authority.host().trim_matches(['[', ']']);
    let secure = uri.scheme_str() == Some("https");
    let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
    let socket = TcpStream::connect((host, port)).await?;
    let mut stream: AnyStream = if secure {
        let options = json!({"tls":{"enabled":true}});
        let tls = TlsOptions::from_outbound(options.as_object().unwrap(), host, "webhook")?
            .context("missing webhook TLS options")?;
        Box::new(tls.connect_with_defaults(socket, &[b"http/1.1"]).await?)
    } else {
        Box::new(socket)
    };

    let body = serde_json::to_vec(data)?;
    let target = uri.path_and_query().context("missing webhook path")?;
    let head = format!(
        "POST {target} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;

    // Only the status matters. Bound the line as in core-runtime's h1io and
    // drop the connection without buffering the body or forwarding metadata.
    let mut line = String::new();
    BufReader::new(stream)
        .take(8192)
        .read_line(&mut line)
        .await?;
    let mut words = line.split_ascii_whitespace();
    ensure!(
        line.ends_with('\n') && matches!(words.next(), Some("HTTP/1.0" | "HTTP/1.1")),
        "invalid HTTP response"
    );
    let code = hyper::StatusCode::from_bytes(words.next().unwrap_or_default().as_bytes())?;
    ensure!(code.is_success(), "HTTP {}", code.as_u16());
    Ok(())
}
