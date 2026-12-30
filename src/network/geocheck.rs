use std::net::{IpAddr, Ipv6Addr};
use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio::time::timeout;

// Remnanode 3.4.6 allows one run, 45 seconds and 32 MiB of JSON including the SVG.
static SLOT: Semaphore = Semaphore::const_new(1);
const MAX_OUTPUT: usize = 32 * 1024 * 1024;

fn target(data: &Value) -> Result<Option<&str>, String> {
    let ip = data["ip"].as_str().unwrap_or_default().trim();
    if ip.is_empty() {
        return Ok(data["interface"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty()));
    }
    // node:net isIP also accepts IPv6 with a zone identifier.
    let scoped = ip.split_once('%').is_some_and(|(address, zone)| {
        address.parse::<Ipv6Addr>().is_ok()
            && !zone.is_empty()
            && zone
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':'))
    });
    if ip.parse::<IpAddr>().is_err() && !scoped {
        return Err(format!("Geocheck: \"{ip}\" is not a valid IP address."));
    }
    Ok(Some(ip))
}

fn report(bytes: &[u8]) -> anyhow::Result<Value> {
    let report: Value = serde_json::from_slice(bytes)?;
    let image = &report["image"];
    anyhow::ensure!(
        image["format"] == "svg"
            && image["media_type"] == "image/svg+xml"
            && image["encoding"] == "base64"
            && image["data"].as_str().is_some_and(|s| !s.is_empty()),
        "invalid geocheck image"
    );
    Ok(report)
}

async fn execute(bind: Option<&str>) -> anyhow::Result<Value> {
    let mut command = Command::new("/usr/local/bin/geocheck");
    if let Some(value) = bind {
        command.args(["--interface", value]);
    }
    let mut child = command
        .args(["--json", "--svg-base64", "--quiet"])
        .env_remove("SECRET_KEY")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut bytes = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .take(MAX_OUTPUT as u64 + 1)
        .read_to_end(&mut bytes)
        .await?;
    anyhow::ensure!(bytes.len() <= MAX_OUTPUT, "output too large");
    anyhow::ensure!(
        child.wait().await?.success(),
        "geocheck exited with an error"
    );
    tokio::task::spawn_blocking(move || report(&bytes)).await?
}

pub async fn run(data: &Value) -> Result<Value, String> {
    let bind = target(data)?;
    let _permit = SLOT
        .try_acquire()
        .map_err(|_| "Geocheck: a run is already in progress.")?;
    let via = bind.unwrap_or("default route");
    timeout(Duration::from_secs(45), execute(bind))
        .await
        .map_err(|_| format!("Geocheck via {via} exceeded 45000ms and was killed."))?
        .map_err(|e| format!("Geocheck via {via} failed: {e}"))
}
