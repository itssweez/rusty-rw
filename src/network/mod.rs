pub mod asn;
pub mod geocheck;

use std::fs;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

fn uptime() -> f64 {
    read("/proc/uptime")
        .split_whitespace()
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or_default()
}

fn bytes(source: &str, field: &str) -> Option<u64> {
    let value = source.lines().find_map(|line| line.strip_prefix(field))?;
    Some(value.split_whitespace().next()?.parse::<u64>().ok()? * 1024)
}

static STARTED: Mutex<Option<Instant>> = Mutex::new(None);
static INTERFACE: Mutex<Option<(String, Sample, Sample)>> = Mutex::new(None);

pub fn started() {
    *STARTED.lock().unwrap() = Some(Instant::now());
}

fn default_interface(routes: &str) -> Option<&str> {
    routes
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let name = fields.next()?;
            if fields.next()? != "00000000" {
                return None;
            }
            let metric = fields.nth(4)?.parse::<u32>().ok()?;
            Some((name, metric))
        })
        .min_by_key(|(_, metric)| *metric)
        .map(|(name, _)| name)
}

#[derive(Clone, Copy)]
struct Sample {
    time: Instant,
    rx: u64,
    tx: u64,
}

fn sample(devices: &str, name: &str) -> Option<Sample> {
    devices.lines().find_map(|line| {
        let (interface, values) = line.rsplit_once(':')?;
        if interface.trim() != name {
            return None;
        }
        let mut fields = values.split_whitespace();
        Some(Sample {
            time: Instant::now(),
            rx: fields.next()?.parse().ok()?,
            tx: fields.nth(7)?.parse().ok()?,
        })
    })
}

fn rate(name: &str, previous: Sample, current: Sample) -> Value {
    let elapsed = current.time.duration_since(previous.time).as_secs_f64();
    json!({
        "interface": name,
        "rxTotal": current.rx,
        "txTotal": current.tx,
        "rxBytesPerSec": current.rx.saturating_sub(previous.rx) as f64 / elapsed,
        "txBytesPerSec": current.tx.saturating_sub(previous.tx) as f64 / elapsed,
    })
}

// Remnanode samples the lowest-metric IPv4 default route once per second.
pub async fn poll() {
    let Ok(routes) = tokio::task::spawn_blocking(|| read("/proc/net/route")).await else {
        return;
    };
    let Some(name) = default_interface(&routes) else {
        return;
    };
    let mut previous = None;
    loop {
        let Ok(devices) = tokio::task::spawn_blocking(|| read("/proc/net/dev")).await else {
            return;
        };
        let current = sample(&devices, name);
        *INTERFACE.lock().unwrap() = previous.zip(current).map(|(a, b)| (name.to_owned(), a, b));
        previous = current;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

pub fn system(include_info: bool) -> Value {
    let memory = read("/proc/meminfo");
    let total = bytes(&memory, "MemTotal:").unwrap_or_default();
    let free = bytes(&memory, "MemAvailable:")
        .or_else(|| bytes(&memory, "MemFree:"))
        .unwrap_or_default();
    let load: Vec<f64> = read("/proc/loadavg")
        .split_whitespace()
        .take(3)
        .filter_map(|s| s.parse().ok())
        .collect();
    let mut system = json!({"stats": {
        "memoryFree": free,
        "memoryUsed": total.saturating_sub(free),
        "uptime": uptime(),
        "loadAvg": load,
        "interface": null,
    }});
    if !include_info && let Some((name, previous, current)) = INTERFACE.lock().unwrap().as_ref() {
        system["stats"]["interface"] = rate(name, *previous, *current);
    }
    if include_info {
        let cpu = read("/proc/cpuinfo");
        let model = cpu
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| matches!(key.trim(), "model name" | "Processor" | "Hardware"))
            .map_or("unknown", |(_, value)| value.trim());
        let mut interfaces: Vec<_> = if_addrs::get_if_addrs()
            .unwrap_or_default()
            .into_iter()
            .map(|addr| addr.name)
            .collect();
        interfaces.sort_unstable();
        interfaces.dedup();
        system["info"] = json!({
            "arch": if cfg!(target_arch = "aarch64") { "arm64" } else { "x64" },
            "cpus": cpu.lines().filter(|line| line.starts_with("processor")).count(),
            "cpuModel": model,
            "memoryTotal": total,
            "hostname": read("/proc/sys/kernel/hostname").trim(),
            "platform": "linux",
            "type": "Linux",
            "release": read("/proc/sys/kernel/osrelease").trim(),
            "version": read("/proc/sys/kernel/version").trim(),
            "networkInterfaces": interfaces,
        });
    }
    system
}

pub fn xray_info() -> Value {
    let status = read("/proc/self/status");
    let rss = bytes(&status, "VmRSS:").unwrap_or_default();
    let elapsed = STARTED
        .lock()
        .unwrap()
        .map_or(0, |start| start.elapsed().as_secs());
    json!({
        "uptime": elapsed,
        "alloc": rss,
        "sys": bytes(&status, "VmSize:").unwrap_or(rss),
        "numGoroutine": 0, "numGC": 0, "totalAlloc": 0, "mallocs": 0, "frees": 0,
        "liveObjects": 0, "pauseTotalNs": 0,
    })
}
