//! Private HTTP control channel for Remnanode, one request per abstract Unix connection.

use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use http::StatusCode;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixStream};
use tokio::task::JoinHandle;

use crate::clash_state;
use crate::route::{Outbound, Router};

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 64 * 1024;

struct NodeApi {
    authorization: String,
    revisions: Arc<crate::Revisions>,
    reloads: tokio::sync::mpsc::Sender<crate::ReloadRequest>,
    started: Instant,
}

pub(super) fn bind_node(
    config: &Value,
    reloads: tokio::sync::mpsc::Sender<crate::ReloadRequest>,
    router: Arc<Router>,
) -> anyhow::Result<JoinHandle<()>> {
    let name = config["socket"].as_str().context("node.api.socket")?;
    let secret = config["secret"].as_str().context("node.api.secret")?;
    anyhow::ensure!(!secret.is_empty(), "node.api.secret");
    let listener = UnixListener::bind_addr(&SocketAddr::from_abstract_name(name)?)?;
    listener.set_nonblocking(true)?;
    let listener = tokio::net::UnixListener::from_std(listener)?;
    let api = Arc::new(NodeApi {
        authorization: format!("Bearer {secret}"),
        revisions: Default::default(),
        reloads,
        started: Instant::now(),
    });
    Ok(tokio::spawn(async move {
        let clients = Arc::new(tokio::sync::Semaphore::new(64));
        loop {
            let Ok(permit) = Arc::clone(&clients).acquire_owned().await else {
                return;
            };
            match listener.accept().await {
                Ok((stream, _)) => {
                    let api = Arc::clone(&api);
                    let router = Arc::clone(&router);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let request = connection(stream, &api, &router);
                        let _ = tokio::time::timeout(Duration::from_secs(120), request).await;
                    });
                }
                Err(e) => crate::inbound::serve_stalled("node: accept", &e).await,
            }
        }
    }))
}

async fn connection(stream: UnixStream, api: &NodeApi, router: &Router) -> io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut head = String::new();
    let mut limited = (&mut reader).take(MAX_HEAD as u64);
    while !head.ends_with("\r\n\r\n") {
        if limited.read_line(&mut head).await? == 0 {
            return Ok(());
        }
    }

    let mut lines = head.lines();
    let mut parts = lines.next().unwrap_or_default().split_ascii_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let header = |name: &str| {
        lines.clone().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    };
    if header("authorization") != Some(api.authorization.as_str()) {
        return respond(
            reader.get_mut(),
            StatusCode::UNAUTHORIZED,
            &json!({"message":"Unauthorized"}),
        )
        .await;
    }
    let len = header("content-length").unwrap_or("0").parse::<usize>();
    let Some(len) = len.ok().filter(|&n| n <= MAX_BODY) else {
        return bad_request(reader.get_mut()).await;
    };
    if header("transfer-encoding").is_some() {
        return bad_request(reader.get_mut()).await;
    }
    let mut body = vec![0; len];
    reader.read_exact(&mut body).await?;
    let stream = reader.get_mut();
    let mut data = if body.is_empty() {
        Value::Null
    } else if let Ok(data) = serde_json::from_slice::<Value>(&body) {
        data
    } else {
        return bad_request(stream).await;
    };
    if method == "POST"
        && matches!(path, "/tachyon/kick" | "/tachyon/user-stats")
        && data.get("transfer").is_some()
    {
        let Ok(payload) = transfer(&data, false).await else {
            return bad_request(stream).await;
        };
        data = payload;
    }
    let query = parse_query(query);
    let param = |name: &str| {
        query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let response = match (method, path) {
        ("GET", "/tachyon/config-state") => json!({
            "pid": std::process::id(), "ready": true,
            "revision": api.revisions.accepted.load(Ordering::Acquire),
            "rejected": api.revisions.rejected.load(Ordering::Acquire),
        }),
        ("GET", "/tachyon/health") => {
            let (rss, vm) = process_memory();
            json!({"uptime_secs": api.started.elapsed().as_secs(), "memory": {"rss_bytes": rss, "vm_bytes": vm}})
        }
        ("GET", "/tachyon/stats") => {
            let stats = clash_state::stats(param("reset") == Some("1"), param("ack"));
            return respond(stream, StatusCode::OK, &stats).await;
        }
        ("GET", "/tachyon/user-ips") => {
            return respond(stream, StatusCode::OK, &clash_state::user_ips()).await;
        }
        ("GET", "/tachyon/flight") => clash_state::flight(
            param("stream"),
            param("after")
                .and_then(|v| v.parse().ok())
                .unwrap_or_default(),
            param("outbound"),
            param("limit").and_then(|v| v.parse().ok()).unwrap_or(256),
            param("include_blocked") == Some("1"),
        ),
        ("POST", "/tachyon/user-stats") => {
            let (Some(user), Some(ips)) = (data["user"].as_str(), data["ips"].as_bool()) else {
                return bad_request(stream).await;
            };
            clash_state::user_stats(user, ips)
        }
        ("POST", "/tachyon/kick") => {
            #[derive(serde::Deserialize)]
            #[serde(untagged, deny_unknown_fields)]
            enum Kick {
                Users {
                    users: std::collections::HashSet<String>,
                    #[serde(default)]
                    exclude_ips: Vec<std::net::IpAddr>,
                },
                Ips {
                    ips: std::collections::HashSet<std::net::IpAddr>,
                },
            }
            let closed = match serde_json::from_value::<Kick>(data) {
                Ok(Kick::Users { users, exclude_ips })
                    if !users.is_empty() && !users.contains("") =>
                {
                    clash_state::kick_users(&users, &exclude_ips)
                }
                Ok(Kick::Ips { ips }) if !ips.is_empty() => clash_state::kick_ips(&ips),
                _ => {
                    return bad_request(stream).await;
                }
            };
            json!({"closed": closed})
        }
        ("POST", "/tachyon/route-recheck") => recheck_routes(router).await,
        ("POST", "/tachyon/geodata") => return geodata(stream, router, data).await,
        ("POST", "/tachyon/users" | "/tachyon/torrent") | ("PUT", "/configs") => {
            // Reserve before parsing so concurrent mutations cannot each load a large payload.
            let Ok(slot) = api.reloads.try_reserve() else {
                return respond(
                    stream,
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({"message":"reload unavailable"}),
                )
                .await;
            };
            let Some(revision) = header("x-tachyon-revision")
                .and_then(|value| value.parse::<u64>().ok())
                .filter(|&n| n > api.revisions.issued.fetch_max(n, Ordering::Relaxed))
            else {
                return respond(
                    stream,
                    StatusCode::CONFLICT,
                    &json!({"message":"Body invalid"}),
                )
                .await;
            };
            let apply = path == "/configs";
            if apply || data.get("transfer").is_some() {
                data = match transfer(&data, apply).await {
                    Ok(value) => value,
                    Err(err) => {
                        api.revisions.rejected.store(revision, Ordering::Release);
                        return respond(
                            stream,
                            StatusCode::BAD_REQUEST,
                            &json!({"message":crate::panel::message(&err)}),
                        )
                        .await;
                    }
                };
            }
            let change = match path {
                "/tachyon/torrent" => crate::Reload::Torrent(data),
                "/tachyon/users" => crate::Reload::Users(data),
                _ => crate::Reload::Apply(data),
            };
            let (reply, result) = tokio::sync::oneshot::channel();
            slot.send(crate::ReloadRequest {
                revision,
                revisions: Arc::clone(&api.revisions),
                change,
                reply,
            });
            return match result.await {
                Ok(Ok(Some(message))) => {
                    respond(stream, StatusCode::BAD_REQUEST, &json!({"message":message})).await
                }
                Ok(Ok(None)) => {
                    stream
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await
                }
                _ => {
                    respond(
                        stream,
                        StatusCode::SERVICE_UNAVAILABLE,
                        &json!({"message":"reload failed"}),
                    )
                    .await
                }
            };
        }
        _ => {
            return respond(
                stream,
                StatusCode::NOT_FOUND,
                &json!({"message":"Body invalid"}),
            )
            .await;
        }
    };
    respond(stream, StatusCode::OK, &response).await
}

async fn geodata(stream: &mut UnixStream, router: &Router, data: Value) -> io::Result<()> {
    const MAX_ARCHIVE: usize = 128 * 1024 * 1024;
    static DOWNLOAD: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Download {
        file: String,
        etag: Option<String>,
    }

    let Ok(request) = serde_json::from_value::<Download>(data) else {
        return bad_request(stream).await;
    };
    let inner = router.inner();
    let Some(archives) = &inner.rule_sets().archives else {
        return bad_request(stream).await;
    };
    let Some(url) = archives.urls.get(&request.file) else {
        return bad_request(stream).await;
    };
    let valid_etag =
        |s: &str| (1..=4096).contains(&s.len()) && s.bytes().all(|b| (32..=126).contains(&b));
    let mut client = crate::http_client::HttpClient {
        detour: Some(archives.outbound.clone()),
        ..Default::default()
    };
    let conditional = request.etag.is_some();
    if let Some(etag) = request.etag {
        if !valid_etag(&etag) {
            return bad_request(stream).await;
        }
        client.headers.push(("If-None-Match".into(), etag));
    }
    let Ok(_permit) = DOWNLOAD.try_acquire() else {
        return respond(
            stream,
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({"message":"download busy"}),
        )
        .await;
    };
    let fetch = client.get_limited(&inner, url, &[], MAX_ARCHIVE);
    // The node keeps this one-request socket open until the response. A cancelled
    // refresh must release the only download slot, even while CONNECT is pending.
    let result = tokio::select! {
        _ = stream.read_u8() => return Ok(()),
        result = tokio::time::timeout(Duration::from_secs(60), fetch) => result,
    };
    if let Ok(Ok(response)) = result
        && router.check_route(&inner).is_ok()
    {
        if response.status == 304 && conditional {
            return stream
                .write_all(b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n")
                .await;
        }
        if response.status == 200
            && !response.body.is_empty()
            && response.header("content-encoding").is_none_or(|v| {
                v.eq_ignore_ascii_case("identity")
                    || (v.eq_ignore_ascii_case("gzip") && response.body.starts_with(&[0x1f, 0x8b]))
            })
        {
            let mut head = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n",
                response.body.len()
            );
            if let Some(etag) = response.header("etag").filter(|s| valid_etag(s)) {
                head.push_str(&format!("ETag: {etag}\r\n"));
            }
            head.push_str("\r\n");
            stream.write_all(head.as_bytes()).await?;
            return stream.write_all(&response.body).await;
        }
    }
    respond(
        stream,
        StatusCode::BAD_GATEWAY,
        &json!({"message":"download failed"}),
    )
    .await
}

fn transfer_id(data: &Value) -> anyhow::Result<&str> {
    let id = data["transfer"].as_str().context("missing transfer id")?;
    anyhow::ensure!(
        data.as_object().is_some_and(|o| o.len() == 1) && id.len() == 32,
        "invalid transfer id"
    );
    Ok(id)
}

async fn transfer(data: &Value, profile: bool) -> anyhow::Result<Value> {
    static READERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let id = transfer_id(data)?.to_owned();
    // Bound even detached reads when the requesting connection goes away.
    let permit = READERS.try_acquire()?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if profile {
            crate::panel::receive_profile(&id)
        } else {
            crate::panel::receive(&id)
        }
    })
    .await?
}

async fn recheck_routes(router: &Router) -> Value {
    let inner = router.inner();
    use crate::route::Decision;

    // Release the registry entries and journal writers before any asynchronous lookups.
    let checks: Vec<_> = clash_state::sessions()
        .into_iter()
        .filter_map(|entry| {
            let ctx = entry.meta.context.as_ref()?;
            let expected = match entry.meta.chains.first() {
                Some(tag) if ctx.dns_outbound.is_none() => {
                    inner.index_of(tag).and_then(|index| {
                        // Keep the member that actually handled this connection.
                        // Re-selecting a balancer here would advance its cursor.
                        let mut hops = entry.meta.chains.iter().skip(1);
                        let mut exit = match &inner.outbounds[index] {
                            Outbound::Urltest(_) => inner.index_of(hops.next()?)?,
                            _ => index,
                        };
                        if inner.freedom_redirect(exit, &ctx.destination) != ctx.freedom_redirect {
                            return None;
                        }
                        // Only consecutive Freedom hops carry the original destination.
                        // Revoke stale paths rather than checking a different final hop.
                        while matches!(
                            &inner.outbounds[exit],
                            Outbound::Direct(_) | Outbound::Freedom(_)
                        ) {
                            match (inner.detour_index(&inner.outbounds[exit]), hops.next()) {
                                (None, None) => break,
                                (Some(next), Some(tag))
                                    if inner.tag_of(next) == Some(tag.as_str()) =>
                                {
                                    exit = next
                                }
                                _ => return None,
                            }
                        }
                        match &inner.outbounds[exit] {
                            Outbound::Block(_) => None,
                            Outbound::Freedom(f) if !f.permits(ctx, entry.meta.peer) => None,
                            _ => Some(Decision::Outbound(index)),
                        }
                    })
                }
                _ => Some(Decision::HijackDns),
            };
            Some((entry.id, Arc::clone(ctx), expected))
        })
        .collect();
    let mut closed = 0;
    for (id, context, expected) in checks {
        let mut ctx = (*context).clone();
        ctx.dns_outbound = None;
        if let Ok(decision) = inner.route_walk::<TcpStream>(None, &mut ctx).await
            && Some(decision) == expected
            && ctx.dns_outbound == context.dns_outbound
        {
            continue;
        }
        // A later reload must not let an obsolete check close a valid session.
        let Ok(_current) = router.guard_route(&inner) else {
            break;
        };
        if clash_state::close(id) {
            closed += 1;
        }
    }
    let stale = router.check_route(&inner).is_err();
    json!({"stale": stale, "failed": 0, "closed": closed})
}

fn process_memory() -> (u64, u64) {
    if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page = if size > 0 { size as u64 } else { 4096 };
        let mut fields = statm
            .split_whitespace()
            .map(|n| n.parse::<u64>().unwrap_or_default() * page);
        let vm = fields.next().unwrap_or_default();
        let rss = fields.next().unwrap_or_default();
        return (rss, vm);
    }
    (0, 0)
}

fn parse_query(raw: &str) -> Vec<(String, String)> {
    raw.split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(part), String::new()),
        })
        .collect()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let Some(hex) = input.get(i + 1..i + 3)
                    && let Ok(v) = u8::from_str_radix(hex, 16)
                {
                    out.push(v);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn bad_request(stream: &mut UnixStream) -> io::Result<()> {
    respond(
        stream,
        StatusCode::BAD_REQUEST,
        &json!({"message":"Body invalid"}),
    )
    .await
}

async fn respond(
    stream: &mut UnixStream,
    status: StatusCode,
    body: &impl serde::Serialize,
) -> io::Result<()> {
    let body = serde_json::to_vec(body).map_err(io::Error::other)?;
    let head = format!(
        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&body).await
}
