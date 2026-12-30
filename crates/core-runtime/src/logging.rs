use regex::Regex;
use std::fmt;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{LazyLock, OnceLock};
use std::time::Instant;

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
    if log["dnsLog"] == true && !muted("access") {
        flags |= DNS;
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

fn write(flags: u8, label: &str, msg: fmt::Arguments) {
    let elapsed = START.get_or_init(Instant::now).elapsed().as_secs();
    if flags & MASK != 0 {
        eprintln!("{label}[{elapsed:04}] {}", mask_half(&msg.to_string()));
    } else {
        eprintln!("{label}[{elapsed:04}] {msg}");
    }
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
