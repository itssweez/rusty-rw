//! REALITY fallback uses only the certificate-verified socket. No redirects or fresh dials.
use crate::inbound::AnyStream;
use anyhow::{Result, ensure};
use core_config::validate::SpiderX;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::time::{sleep, timeout};

fn pick((low, high): (u16, u16)) -> u16 {
    if low == high {
        return low;
    }
    low + (getrandom::u32().unwrap_or_default() % u32::from(high - low + 1)) as u16
}

fn links(body: &[u8], origin: &str) -> Vec<String> {
    static HREF: LazyLock<regex::bytes::Regex> = LazyLock::new(|| {
        regex::bytes::Regex::new(r#"(?i)\bhref\s*=\s*["']([^"'\s]{1,2048})["']"#).unwrap()
    });
    HREF.captures_iter(body)
        .filter_map(|m| {
            let url = std::str::from_utf8(m.get(1)?.as_bytes()).ok()?;
            let path = url.strip_prefix(origin).unwrap_or(url);
            let path = path.split('#').next()?;
            (path.starts_with('/')
                && !path.starts_with("//")
                && !path.contains('\\')
                && path.parse::<http::uri::PathAndQuery>().is_ok())
            .then(|| path.to_owned())
        })
        .take(64)
        .collect()
}

async fn get(
    client: &h2::client::SendRequest<bytes::Bytes>,
    uri: &str,
    referer: Option<&str>,
    padding: u16,
) -> Result<Vec<u8>> {
    let mut request = http::Request::get(uri).version(http::Version::HTTP_2);
    if let Some(referer) = referer {
        request = request.header(http::header::REFERER, referer);
    }
    if padding > 0 {
        request = request.header(
            http::header::COOKIE,
            format!("padding={}", "0".repeat(padding.into())),
        );
    }
    let (response, _) = client
        .clone()
        .ready()
        .await?
        .send_request(request.body(())?, true)?;
    let mut stream = response.await?.into_body();
    let mut body = Vec::new();
    while let Some(data) = stream.data().await {
        let data = data?;
        ensure!(
            body.len() + data.len() <= 256 * 1024,
            "large fallback response"
        );
        body.extend_from_slice(&data);
        stream.flow_control().release_capacity(data.len())?;
    }
    Ok(body)
}

async fn visit(stream: AnyStream, host: &str, spider: Arc<SpiderX>) -> Result<()> {
    let (client, connection) = h2::client::handshake(stream).await?;
    let crawl = async {
        let origin = format!("https://{host}");
        let first = format!("{origin}{}", spider.path);
        let body = get(&client, &first, None, pick(spider.padding)).await?;
        let paths = Arc::new(links(&body, &origin));
        let mut jobs = tokio::task::JoinSet::new();
        for n in 0..pick(spider.concurrency) {
            let client = client.clone();
            let spider = spider.clone();
            let origin = origin.clone();
            let mut previous = first.clone();
            let mut paths = paths.clone();
            jobs.spawn(async move {
                for step in 0..pick(spider.times) {
                    if step > 0 {
                        sleep(Duration::from_millis(pick(spider.interval).into())).await;
                    }
                    let path = if paths.is_empty() {
                        &spider.path
                    } else {
                        &paths[usize::from(n + step) % paths.len()]
                    };
                    let uri = format!("{origin}{path}");
                    let Ok(body) = get(&client, &uri, Some(&previous), pick(spider.padding)).await
                    else {
                        break;
                    };
                    let next = links(&body, &origin);
                    if !next.is_empty() {
                        paths = Arc::new(next);
                    }
                    previous = uri;
                }
            });
        }
        while jobs.join_next().await.is_some() {}
        Ok(())
    };
    tokio::select! {
        result = connection => result.map_err(Into::into),
        result = crawl => result,
    }
}

// HTTP/1.1 has one response at a time on the verified socket.
async fn visit_http1(mut stream: AnyStream, host: &str, spider: &SpiderX) -> Result<()> {
    let count = pick(spider.concurrency) * pick(spider.times);
    let origin = format!("https://{host}");
    let mut previous = None;
    let mut path = spider.path.clone();
    for step in 0..=count {
        let mut get = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n");
        if let Some(referer) = &previous {
            get.push_str(&format!("Referer: {origin}{referer}\r\n"));
        }
        let padding = pick(spider.padding);
        if padding > 0 {
            get.push_str(&format!(
                "Cookie: padding={}\r\n",
                "0".repeat(padding.into())
            ));
        }
        if step == count {
            get.push_str("Connection: close\r\n");
        }
        get.push_str("\r\n");
        stream.write_all(get.as_bytes()).await?;
        stream.flush().await?;
        if step == count {
            break;
        }
        let reply = crate::http_client::read_response(&mut stream, 256 * 1024).await?;
        if !(200..300).contains(&reply.status)
            || reply
                .header("connection")
                .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")))
        {
            break;
        }
        let mut paths = links(&reply.body, &origin);
        if paths.is_empty() {
            break;
        }
        previous = Some(path);
        path = paths.swap_remove(usize::from(step) % paths.len());
        if step > 0 {
            sleep(Duration::from_millis(pick(spider.interval).into())).await;
        }
    }
    Ok(())
}

pub(super) async fn request(
    stream: AnyStream,
    host: &str,
    spider: &Arc<SpiderX>,
    alpn: Option<&[u8]>,
) -> Result<()> {
    host.parse::<http::uri::Authority>()?;
    let http2 = match alpn {
        Some(b"h2") => true,
        None | Some(b"http/1.1") => false,
        _ => return Ok(()),
    };
    let delay = pick(spider.delay);
    let single = spider.concurrency.1 == 0 && delay == 0;
    let host = host.to_owned();
    let spider = spider.clone();
    let walk = async move {
        if http2 {
            visit(stream, &host, spider).await
        } else {
            visit_http1(stream, &host, &spider).await
        }
    };
    if single {
        timeout(Duration::from_secs(2), walk).await??;
        return Ok(());
    }
    static LIMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(16);
    let permit = LIMIT.try_acquire()?;
    tokio::spawn(async move {
        let _permit = permit;
        let _ = timeout(Duration::from_secs(15), walk).await;
    });
    if delay > 0 {
        sleep(Duration::from_millis(delay.into())).await;
    }
    Ok(())
}
