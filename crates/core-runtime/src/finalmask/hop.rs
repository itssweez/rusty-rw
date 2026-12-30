//! Xray's udphop selects an endpoint before dialing and may rotate it on a timer.
use crate::dns::transport::IpPrefix;
use crate::outbound::transport::xmux::IntRange;
use crate::panel::fields;
use crate::route::panel::{port_range, ranges};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Debug)]
pub(crate) struct UdpHop {
    pub(crate) local: bool,
    remote: bool,
    ips: Arc<[IpPrefix]>,
    ports: Arc<[(u16, u16)]>,
    timer: Option<Timer>,
}

#[derive(Clone, Debug)]
enum Timer {
    Seconds(IntRange),
    Legacy { min: Duration, jitter_ms: u64 },
}

impl UdpHop {
    pub(crate) fn parse(settings: &Value, source: Option<IpPrefix>, at: &str) -> Result<Self> {
        fields(
            settings,
            &["mode", "remoteIPs", "remotePorts", "interval"],
            at,
        )?;
        let mode = settings["mode"]
            .as_str()
            .with_context(|| format!("{at}.mode"))?;
        let (mut local, mut remote, mut once) = (false, false, false);
        for flag in mode.split(',') {
            match flag.to_ascii_lowercase().as_str() {
                "intervallocal" => local = true,
                "intervalremote" => remote = true,
                "perconnremote" => once = true,
                _ => bail!("{at}.mode"),
            }
        }

        let mut ips = Vec::new();
        if let Some(list) = settings.get("remoteIPs").filter(|v| !v.is_null()) {
            let list = list.as_array().with_context(|| format!("{at}.remoteIPs"))?;
            for (i, entry) in list.iter().enumerate() {
                let invalid = || format!("{at}.remoteIPs[{i}]: expected IP or CIDR");
                let raw = entry.as_str().with_context(invalid)?;
                let (ip, suffix) = if let Some((addr, zone)) = raw.split_once('%') {
                    // Xray's PrefixFrom drops the entire IPv6 zone, including any slash.
                    ensure!(!zone.is_empty(), "{}", invalid());
                    (IpAddr::V6(addr.parse().with_context(invalid)?), None)
                } else {
                    let (addr, suffix) = raw
                        .split_once('/')
                        .map_or((raw, None), |(a, b)| (a, Some(b)));
                    (addr.parse().with_context(invalid)?, suffix)
                };
                let mut bits = match suffix {
                    Some(s) if s.starts_with('+') || (s.len() > 1 && s.starts_with('0')) => {
                        bail!("{}", invalid())
                    }
                    Some(s) => s.parse::<u8>().with_context(invalid)?,
                    None if ip.is_ipv4() => 32,
                    None => 128,
                };
                let ip = if bits >= 96 && ip.is_ipv6() && ip.to_canonical().is_ipv4() {
                    bits -= 96;
                    ip.to_canonical()
                } else {
                    ip
                };
                ips.push(IpPrefix::new(ip, bits).with_context(invalid)?);
            }
        }
        if let Some(source) = source {
            let compatible = |ip: &IpPrefix| ip.is_v4() == source.is_v4();
            // Keep a full mismatch for bind to reject. An empty list would use the base host.
            if ips.iter().any(compatible) {
                ips.retain(compatible);
            }
        }
        let ports = match &settings["remotePorts"] {
            Value::Null => Vec::new(),
            Value::String(list) => {
                let at = &format!("{at}.remotePorts");
                let mut ports = Vec::new();
                let mut saw_zero = false;
                for entry in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    // A standalone port is a JSON integer. Range bounds are decimal strings.
                    ensure!(
                        entry == "0" || !entry.starts_with('0') || entry.contains('-'),
                        "{at}: invalid port"
                    );
                    let (lo, hi) = port_range(entry, at)?;
                    // Xray expands each range in order. A descending range contributes no ports.
                    saw_zero |= lo == 0;
                    let lo = lo.max(1);
                    if lo <= hi {
                        ports.push((lo, hi));
                    }
                }
                ensure!(!saw_zero || !ports.is_empty(), "{at}: invalid port");
                ports
            }
            v if v == 0 => Vec::new(),
            v => ranges(v, &format!("{at}.remotePorts"))?,
        };
        let (a, b) = super::signed_range(&settings["interval"], &format!("{at}.interval"))?;
        let interval = match (a.min(b), a.max(b)) {
            (0, 0) => IntRange(30, 30),
            (lo @ 5.., hi) => IntRange(lo as u64, hi as u64),
            _ => bail!("{at}.interval"),
        };

        // Local-only mode still validates its lists but never changes the destination.
        let rotate = remote && (!ips.is_empty() || !ports.is_empty());
        Ok(Self {
            local,
            remote: rotate,
            ips: if remote || once {
                ips.into()
            } else {
                Arc::default()
            },
            ports: if remote || once {
                ports.into()
            } else {
                Arc::default()
            },
            timer: (local || rotate).then_some(Timer::Seconds(interval)),
        })
    }

    pub(crate) fn ports(
        ranges: Vec<(u16, u16)>,
        interval: Duration,
        max: Option<Duration>,
    ) -> Self {
        let rotate = !interval.is_zero() && !ranges.is_empty();
        Self {
            local: false,
            remote: rotate,
            ips: Arc::default(),
            ports: ranges.into(),
            timer: rotate.then(|| Timer::Legacy {
                min: interval,
                jitter_ms: max.unwrap_or(interval).saturating_sub(interval).as_millis() as u64,
            }),
        }
    }

    pub(crate) fn initial_ip(&self) -> Option<IpAddr> {
        let ip = match self.ips.as_ref() {
            [] => return None,
            [only] => only,
            ips => &ips[getrandom::u64().unwrap_or_default() as usize % ips.len()],
        };
        Some(ip.random_addr().to_canonical())
    }

    // Weight each range by its number of ports without expanding the ranges.
    pub(crate) fn initial_port(&self, base: u16) -> u16 {
        match self.ports.as_ref() {
            [] => return base,
            [(start, end)] if start == end => return *start,
            _ => {}
        }
        let len = |&(start, end): &(u16, u16)| u64::from(end - start) + 1;
        let total: u64 = self.ports.iter().map(len).sum();
        let mut index = getrandom::u64().unwrap_or_default() % total;
        for range @ &(start, _) in self.ports.iter() {
            let count = len(range);
            if index < count {
                return start + index as u16;
            }
            index -= count;
        }
        unreachable!()
    }

    pub(crate) fn next_target(&self, mut current: SocketAddr) -> SocketAddr {
        if self.remote {
            if let Some(ip) = self.initial_ip() {
                current.set_ip(ip);
            }
            current.set_port(self.initial_port(current.port()));
        }
        current
    }

    pub(crate) fn interval(&self) -> Option<Duration> {
        match self.timer.as_ref()? {
            Timer::Seconds(range) => Some(Duration::from_secs(range.roll())),
            Timer::Legacy { min, jitter_ms: 0 } => Some(*min),
            Timer::Legacy { min, jitter_ms } => {
                Some(*min + Duration::from_millis(getrandom::u64().unwrap_or_default() % jitter_ms))
            }
        }
    }

    pub(crate) fn mixed_ips(&self) -> bool {
        self.remote && self.ips.iter().any(IpPrefix::is_v4) && self.ips.iter().any(|ip| !ip.is_v4())
    }

    pub(crate) fn accepts(&self, ip: IpAddr, original: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip == original.to_canonical() || self.remote && self.ips.iter().any(|p| p.contains(ip))
    }
}
