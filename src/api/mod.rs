mod commands;
mod delivery;
use delivery::Delivery;

use std::io::{self, BufRead, BufReader, Read};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, Response, StatusCode, body::Incoming, header, server::conn::http1, service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::LazyConfigAcceptor;

use crate::{auth::Auth, config::Control};

// Match the panel's node parser, without reserving the limit per connection.
const BODY_LIMIT: usize = 1000 * 1024 * 1024;
type Reply = Response<Full<Bytes>>;

pub async fn serve(port: u16, auth: Auth, control: Control) -> Result<()> {
    let auth = Arc::new(auth);
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let listener = match TcpListener::bind(("::", port)).await {
        Err(err) if err.raw_os_error() == Some(libc::EAFNOSUPPORT) => {
            TcpListener::bind(("0.0.0.0", port)).await?
        }
        result => result?,
    };
    let mut clients = JoinSet::new();
    eprintln!("Rusty API listening on port {port}");
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = interrupt.recv() => break,
            Some(_) = clients.join_next() => {}
            socket = listener.accept() => match socket {
                Ok((socket, _)) => {
                    clients.spawn(connection(socket, auth.clone(), control.clone()));
                }
                Err(e) => core_runtime::inbound::serve_stalled("Rusty API accept", &e).await,
            },
        }
    }
    clients.shutdown().await;
    Ok(())
}

async fn connection(socket: TcpStream, auth: Arc<Auth>, control: Control) -> Result<()> {
    let tls = timeout(Duration::from_secs(10), async {
        let start = LazyConfigAcceptor::new(Default::default(), socket).await?;
        if !auth.valid_sni(start.client_hello().server_name()) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        start.into_stream(auth.acceptor.config().clone()).await
    })
    .await??;
    let delivery = Delivery::default();
    http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(61))
        .max_buf_size(65536)
        .serve_connection(
            TokioIo::new(delivery::Stream(tls, delivery.clone())),
            service_fn(|req| handle(req, &auth, &control, delivery.clone())),
        )
        .await?;
    Ok(())
}

fn reply(status: StatusCode, value: Value) -> Reply {
    encoded(status, value.to_string().into_bytes())
}

fn encoded(status: StatusCode, value: Vec<u8>) -> Reply {
    let mut response = Response::new(Full::new(Bytes::from(value)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    response
}

fn bad_request(status: StatusCode) -> Reply {
    reply(
        status,
        json!({
            "message": if status == StatusCode::BAD_REQUEST { "Invalid JSON" } else { "Invalid request body" },
            "statusCode":status.as_u16(), "error":status.canonical_reason()
        }),
    )
}

async fn handle(
    req: Request<Incoming>,
    auth: &Auth,
    control: &Control,
    delivery: Delivery,
) -> io::Result<Reply> {
    let (parts, body) = req.into_parts();
    let path = parts.uri.path();
    let mut headers = parts.headers.get_all(header::AUTHORIZATION).iter();
    let bearer = headers
        .next()
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if headers.next().is_some() || !commands::known(&parts.method, path) || !auth.authorized(bearer)
    {
        // Remnanode closes the socket on failed JWT or an unknown endpoint.
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Bound full bodies before buffering and decoding. Allow one application and one waiter.
    static STARTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let _upload = if path == "/node/xray/start" {
        let Ok(permit) = STARTS.try_acquire() else {
            return Ok(commands::failure(path, "A001"));
        };
        Some(permit)
    } else {
        None
    };
    let control = control.snapshot();
    let get = parts.method == hyper::Method::GET;
    if get {
        return Ok(commands::dispatch(path, true, Value::Null, &control, delivery).await);
    }
    let access = commands::changes_access(path);
    // Take the FIFO lock before spawning so a slow add cannot overtake a revoke.
    // Leave health, stop and profile uploads independent.
    static UPDATES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let guard = if access {
        Some(UPDATES.lock().await)
    } else {
        None
    };
    let handle_body = async move {
        let _guard = guard;
        let path = parts.uri.path();
        match read_body(parts.headers, body, commands::body_optional(path)).await {
            Ok(data) => commands::dispatch(path, false, data, &control, delivery).await,
            Err(status) => {
                if access {
                    let _ = control.suspend().await;
                }
                bad_request(status)
            }
        }
    };
    // Finish an authenticated change even if the HTTP peer stops reading.
    if access {
        Ok(tokio::spawn(handle_body).await?)
    } else {
        Ok(handle_body.await)
    }
}

async fn read_body(
    headers: hyper::HeaderMap,
    body: Incoming,
    allow_empty: bool,
) -> Result<Value, StatusCode> {
    let encoding = headers.get(header::CONTENT_ENCODING).cloned();
    if headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .is_some_and(|len| len > BODY_LIMIT as u64)
    {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let collected = timeout(
        Duration::from_secs(60),
        Limited::new(body, BODY_LIMIT).collect(),
    )
    .await
    .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
    .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    tokio::task::spawn_blocking(move || {
        let encoding = encoding.as_ref().map_or(&b"identity"[..], |v| v.as_bytes());
        decode(
            collected.aggregate().reader(),
            encoding,
            BODY_LIMIT,
            allow_empty,
        )
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
}

fn decode(
    input: impl Read,
    encoding: &[u8],
    limit: usize,
    allow_empty: bool,
) -> Result<Value, StatusCode> {
    let reader: Box<dyn Read + '_> = match encoding {
        b"identity" => Box::new(input),
        b"gzip" => Box::new(flate2::read::MultiGzDecoder::new(input)),
        b"deflate" => Box::new(flate2::read::ZlibDecoder::new(input)),
        b"br" => Box::new(brotli::Decompressor::new(input, 8192)),
        b"zstd" => Box::new(
            ruzstd::decoding::StreamingDecoder::new(input).map_err(|_| StatusCode::BAD_REQUEST)?,
        ),
        _ => return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE),
    };
    let mut limited = reader.take(limit as u64 + 1);
    let mut buffered = BufReader::new(&mut limited);
    if allow_empty
        && buffered
            .fill_buf()
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .is_empty()
    {
        return Ok(Value::Null);
    }
    let value = serde_json::from_reader(buffered);
    if limited.limit() == 0 {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    value.map_err(|_| StatusCode::BAD_REQUEST)
}
