use std::fs;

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
    // Field 22 is the process start time in ticks. Field 2 can contain spaces and ')'.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let elapsed = read("/proc/self/stat")
        .rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().nth(19))
        .and_then(|start| start.parse::<f64>().ok())
        .filter(|_| ticks > 0)
        .map_or(0, |start| (uptime() - start / ticks as f64) as u64);
    json!({
        "uptime": elapsed,
        "alloc": rss,
        "sys": bytes(&status, "VmSize:").unwrap_or(rss),
        "numGoroutine": 0, "numGC": 0, "totalAlloc": 0, "mallocs": 0, "frees": 0,
        "liveObjects": 0, "pauseTotalNs": 0,
    })
}
