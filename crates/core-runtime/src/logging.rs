use regex::Regex;
use std::fmt;
use std::fs::File;
use std::io::{self, Write};
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{LazyLock, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
}

// Publish the level and address policy together on profile reload.
const DISABLED: u8 = 0x0f;
const MASK: u8 = 0x10;
const DNS: u8 = 0x20;
const ACCESS: u8 = 0x40;

impl Level {
    pub fn parse(raw: &str) -> Option<Level> {
        match raw {
            "trace" => Some(Level::Trace),
            "debug" => Some(Level::Debug),
            "info" => Some(Level::Info),
            "warn" | "warning" => Some(Level::Warn),
            "error" | "fatal" => Some(Level::Error),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Level::Trace => "TRACE",
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        }
    }
}

static CONFIG: AtomicU8 = AtomicU8::new(Level::Warn as u8);
static START: OnceLock<Instant> = OnceLock::new();

fn config(log: &serde_json::Value) -> u8 {
    if log["loglevel"] == "none" {
        return DISABLED;
    }
    let muted = |key: &str| matches!(log[key].as_str(), Some("none" | "/dev/null"));
    let mut flags = if muted("error") {
        DISABLED
    } else {
        log["loglevel"]
            .as_str()
            .and_then(Level::parse)
            .unwrap_or(Level::Warn) as u8
    };
    if !muted("access") {
        flags |= ACCESS;
        if log["dnsLog"] == true {
            flags |= DNS;
        }
    }
    if log["maskAddress"] == "half" {
        flags |= MASK;
    }
    flags
}

pub(crate) fn configure(log: &serde_json::Value) {
    CONFIG.store(config(log), Ordering::Relaxed);
}

fn mask_half(msg: &str) -> String {
    static V4: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:::ffff:)?([0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,3}\.[0-9]{1,3}").unwrap()
    });
    static V6: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)(?:[0-9a-f]{1,4}:[0-9a-f:]*:|::)[0-9a-f:]*").unwrap());
    let msg = V4.replace_all(msg, "$1.*.*");
    V6.replace_all(&msg, |m: &regex::Captures| match m[0].parse::<Ipv6Addr>() {
        Ok(ip) => format!("{}/32", Ipv6Addr::from(u128::from(ip) & (u128::MAX << 96))),
        Err(_) => m[0].to_owned(),
    })
    .into_owned()
}

static LOG: OnceLock<mpsc::Sender<String>> = OnceLock::new();

// Keep only the current 10 MiB, as in the original container.
const MAX_FILE: u64 = 10 * 1024 * 1024;

pub struct Writer(Option<thread::JoinHandle<()>>);

impl Drop for Writer {
    fn drop(&mut self) {
        let _ = LOG.get().unwrap().blocking_send(String::new());
        let _ = self.0.take().unwrap().join();
    }
}

pub fn start(mut file: File) -> io::Result<Writer> {
    let mut size = file.metadata()?.len();
    // Bound the queue to ~4 MiB of text even if the filesystem stalls.
    let (tx, mut rx) = mpsc::channel::<String>(1024);
    let worker = thread::Builder::new().name("xlogs".into()).spawn(move || {
        while let Some(line) = rx.blocking_recv() {
            if line.is_empty() {
                break;
            }
            let result = if size + line.len() as u64 > MAX_FILE {
                file.set_len(0).map(|()| size = 0)
            } else {
                Ok(())
            };
            if let Err(error) = result.and_then(|()| file.write_all(line.as_bytes())) {
                eprintln!("xlogs: {error}");
                // Drop pending diagnostics on a full disk without stalling shutdown.
                thread::sleep(Duration::from_secs(1));
                for _ in 0..rx.len() {
                    if rx.try_recv().is_ok_and(|pending| pending.is_empty()) {
                        return;
                    }
                }
                size = file.metadata().map_or(size, |m| m.len());
                continue;
            }
            size += line.len() as u64;
        }
    })?;
    LOG.set(tx)
        .map_err(|_| io::Error::other("log writer already started"))?;
    Ok(Writer(Some(worker)))
}

fn publish(format_line: impl FnOnce() -> String) {
    if let Some(slot) = LOG.get().and_then(|tx| tx.try_reserve().ok()) {
        let mut line = format_line();
        line.truncate(line.floor_char_boundary(4095));
        line.retain(|c| !c.is_control());
        line.push('\n');
        if line.capacity() > 4096 {
            line.shrink_to_fit();
        }
        slot.send(line);
    }
}

pub(crate) fn access(ctx: &crate::route::ConnContext, outbound: &str) {
    let flags = CONFIG.load(Ordering::Relaxed);
    if flags & ACCESS == 0 {
        return;
    }
    publish(|| {
        let mut line = format!(
            "ACCESS[{:04}] from {} accepted {}:{} [{} -> {}] email: {}",
            START.get_or_init(Instant::now).elapsed().as_secs(),
            ctx.source,
            ctx.network,
            ctx.destination,
            ctx.inbound.as_deref().unwrap_or(""),
            outbound,
            ctx.auth_user.as_deref().unwrap_or("")
        );
        if let Some(domain) = &ctx.domain {
            line.push_str(" domain: ");
            line.push_str(domain);
        }
        if flags & MASK != 0 {
            mask_half(&line)
        } else {
            line
        }
    });
}

fn write(flags: u8, label: &str, msg: fmt::Arguments) {
    let elapsed = START.get_or_init(Instant::now).elapsed().as_secs();
    let line = if flags & MASK != 0 {
        format!("{label}[{elapsed:04}] {}", mask_half(&msg.to_string()))
    } else {
        format!("{label}[{elapsed:04}] {msg}")
    };
    eprintln!("{line}");
    publish(|| line);
}

pub(crate) fn emit(level: Level, msg: fmt::Arguments) {
    let flags = CONFIG.load(Ordering::Relaxed);
    if level as u8 >= (flags & DISABLED) {
        write(flags, level.as_str(), msg);
    }
}

pub(crate) fn dns_enabled() -> bool {
    CONFIG.load(Ordering::Relaxed) & DNS != 0
}

pub(crate) fn dns(msg: fmt::Arguments) {
    let flags = CONFIG.load(Ordering::Relaxed);
    if flags & DNS != 0 {
        write(flags, "DNS", msg);
    }
}

pub fn trace(msg: fmt::Arguments) {
    emit(Level::Trace, msg);
}

pub fn debug(msg: fmt::Arguments) {
    emit(Level::Debug, msg);
}

pub fn info(msg: fmt::Arguments) {
    emit(Level::Info, msg);
}

pub fn warn(msg: fmt::Arguments) {
    emit(Level::Warn, msg);
}

pub fn error(msg: fmt::Arguments) {
    emit(Level::Error, msg);
}
