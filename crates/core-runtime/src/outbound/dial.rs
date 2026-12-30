//! The dialer options every outbound carries (`option.AbstractDialerOptions`).
//!
//! The reference applies these to the outbound's own sockets before it dials
//! (`common/dialer/default.go`). Ours read two of them, and only on the `direct`
//! outbound, so a `vless` outbound with a `routing_mark` or a `bind_interface`
//! dialled without them. This is the one place that applies them, for every
//! protocol, and it builds the socket with libc because half the options have
//! no socket2 setter (`IP_MTU_DISCOVER`, `IP_BIND_ADDRESS_NO_PORT`,
//! `TCP_FASTOPEN`).
//!
//! What the reference does, and what we do:
//!
//! * `bind_interface` (SO_BINDTODEVICE) and `routing_mark` (SO_MARK) — Linux
//!   only, and the reference says so at start rather than dialling without it.
//! * `inet4_bind_address` / `inet6_bind_address` bind before connecting.
//! * `bind_address_no_port` (IP_BIND_ADDRESS_NO_PORT) — Linux only.
//! * `disable_tcp_keep_alive`, `tcp_keep_alive`, `tcp_keep_alive_interval`.
//! * `tcp_fast_open` (listener queue size, TCP_FASTOPEN_CONNECT on Linux clients).
//! * `udp_fragment` is a *negative* default: without it the reference asks the
//!   kernel not to fragment (`IP_PMTUDISC_DONT`), so a plain config gets that.
//! * `connect_timeout` wraps the connect, `C.TCPConnectTimeout` by default.
//! * `reuse_addr` is a listener option in the reference, so it lands on inbounds.
//! * `tcp_multi_path` is `TCP_MPTCP_ENABLED` on Linux and nothing anywhere
//!   else, which is what Go's `SetMultipathTCP` does there.
//! * `domain_strategy` picks the resolve strategy for this outbound's server
//!   address and, with it, the family that gets the first attempt;
//!   `fallback_delay` is how long that first attempt gets before the other
//!   family starts (RFC 6555 fast fallback, sing's `DialParallel`).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::net::{TcpStream, UdpSocket};

use crate::inbound::{AnyStream, Target};
use crate::route::UdpDial;
use crate::tls_client::TlsOptions;

#[cfg(unix)]
use std::os::fd::{FromRawFd, RawFd};

/// The reference's `C.TCPConnectTimeout` when `connect_timeout` is absent.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// `sing/common/network.DefaultFallbackDelay`: how long the first address gets
/// before the other family starts.
const DEFAULT_FALLBACK_DELAY: Duration = Duration::from_millis(300);
/// `C.TCPKeepAliveInitial` and `C.TCPKeepAliveInterval`.
#[cfg_attr(not(unix), allow(dead_code))]
const KEEP_ALIVE_IDLE: Duration = Duration::from_secs(15);
#[cfg_attr(not(unix), allow(dead_code))]
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// `TCP_MPTCP_ENABLED`, Linux only (mptcp.h).
#[cfg(target_os = "linux")]
const TCP_MPTCP_ENABLED: libc::c_int = 42;

#[derive(Debug, Clone, Copy, PartialEq, serde::Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct HappyEyeballs {
    #[serde(rename = "prioritizeIPv6")]
    prioritize_ipv6: bool,
    interleave: u32,
    try_delay_ms: u64,
    max_concurrent_try: u32,
}

impl Default for HappyEyeballs {
    fn default() -> Self {
        Self {
            prioritize_ipv6: false,
            interleave: 1,
            try_delay_ms: 0,
            max_concurrent_try: 4,
        }
    }
}

impl HappyEyeballs {
    fn order(self, addrs: &[SocketAddr]) -> impl Iterator<Item = SocketAddr> {
        let mut v4 = addrs.iter().copied().filter(SocketAddr::is_ipv4);
        let mut v6 = addrs.iter().copied().filter(SocketAddr::is_ipv6);
        let mut next_v6 = self.prioritize_ipv6;
        let mut count = 0;
        std::iter::from_fn(move || {
            let addr = if next_v6 {
                v6.next().or_else(|| v4.next())
            } else {
                v4.next().or_else(|| v6.next())
            };
            count += 1;
            if count == self.interleave {
                next_v6 = !next_v6;
                count = 0;
            }
            addr
        })
    }

    async fn race<F, T>(self, addrs: &[SocketAddr], dial: impl Fn(SocketAddr) -> F) -> io::Result<T>
    where
        F: Future<Output = io::Result<T>> + Send + 'static,
        T: Send + 'static,
    {
        let mut pending = tokio::task::JoinSet::new();
        let mut addresses = self.order(addrs).peekable();
        let delay = Duration::from_millis(self.try_delay_ms);
        loop {
            if let Some(addr) = addresses.next() {
                pending.spawn(dial(addr));
            }
            // Start the next attempt immediately on failure. Dropping the set cancels losers.
            tokio::select! {
                result = pending.join_next() => match result.unwrap()? {
                    Ok(stream) => return Ok(stream),
                    Err(err) if pending.is_empty() && addresses.peek().is_none() => return Err(err),
                    Err(_) => {}
                },
                _ = tokio::time::sleep(delay),
                    if addresses.peek().is_some() && pending.len() < self.max_concurrent_try as usize => {}
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DialOptions {
    pub bind_interface: Option<String>,
    pub routing_mark: Option<u32>,
    pub inet4_bind_address: Option<IpAddr>,
    pub inet6_bind_address: Option<IpAddr>,
    pub bind_address_no_port: bool,
    pub reuse_addr: bool,
    pub disable_tcp_keep_alive: bool,
    pub tcp_keep_alive: Option<Duration>,
    pub tcp_keep_alive_interval: Option<Duration>,
    pub udp_fragment: bool,
    pub tcp_fast_open: Option<i32>,
    pub(crate) source_prefix: Option<crate::dns::transport::IpPrefix>,
    pub(crate) happy_eyeballs: Option<HappyEyeballs>,
    pub tcp_mss: Option<u16>,
    pub tcp_congestion: Option<std::sync::Arc<str>>,
    pub tcp_window_clamp: i32,
    pub tcp_user_timeout: i32,
    pub connect_timeout: Option<Duration>,
    /// `tcp_multi_path`: Linux MPTCP, one setsockopt before the connect.
    pub tcp_multi_path: bool,
    /// `domain_strategy` (deprecated in the reference, still honoured): the
    /// strategy for resolving this outbound's server address, which also says
    /// which address family is tried first.
    pub domain_strategy: Option<crate::dns::Strategy>,
    /// `fallback_delay`: how long the first address gets before the other
    /// family starts (RFC 6555).
    pub fallback_delay: Option<Duration>,
    /// Detour outbound tag to route or dial through.
    pub detour: Option<String>,
    pub(crate) hop: Option<crate::route::ProxyHop>,
    pub(crate) tcp_mask: Option<std::sync::Arc<crate::finalmask::TcpMask>>,
    /// The reference dials a resolved name in parallel unless something makes
    /// its own serial dialer necessary: `dialOptions.Detour == "" &&
    /// !options.TCPFastOpen`.
    pub parallel: bool,
}

impl DialOptions {
    /// Read the options off any outbound, inbound or endpoint object. The
    /// platform refusals are the reference's own words.
    pub fn parse(obj: &serde_json::Map<String, serde_json::Value>) -> anyhow::Result<Self> {
        let address = |key: &str| -> anyhow::Result<Option<IpAddr>> {
            let Some(value) = obj.get(key).filter(|value| !value.is_null()) else {
                return Ok(None);
            };
            let raw = value
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("{key}: must be a string"))?;
            let ip = raw
                .parse::<IpAddr>()
                .map_err(|_| anyhow::anyhow!("{key}: invalid address: {raw:?}"))?;
            if key.starts_with("inet4") != ip.is_ipv4() {
                anyhow::bail!("{key}: wrong address family: {raw:?}");
            }
            Ok(Some(ip))
        };
        let seconds = |key: &str| -> anyhow::Result<Option<Duration>> {
            let value = obj.get(key).filter(|value| !value.is_null());
            let Some(value) = value else {
                return Ok(None);
            };
            if !value.is_string() && !value.is_number() {
                anyhow::bail!("{key}: must be a duration string");
            }
            Ok(Some(crate::outbound::urltest::parse_duration(
                Some(value),
                Duration::ZERO,
                key,
            )?))
        };
        let flag = |key: &str| {
            obj.get(key)
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
        };

        let tcp_int = |key: &str| -> anyhow::Result<i32> {
            match obj.get(key) {
                None => Ok(0),
                Some(value) => value
                    .as_u64()
                    .and_then(|n| i32::try_from(n).ok())
                    .ok_or_else(|| anyhow::anyhow!("{key}: invalid TCP option")),
            }
        };
        let bind_interface = obj
            .get("bind_interface")
            .and_then(serde_json::Value::as_str)
            .filter(|iface| !iface.is_empty())
            .map(str::to_string);
        if bind_interface.is_some() && !cfg!(any(target_os = "linux", target_os = "macos", windows))
        {
            anyhow::bail!("`bind_interface` is only supported on Linux, macOS and Windows");
        }
        let routing_mark = match obj.get("routing_mark") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => {
                let mark = value
                    .as_u64()
                    .and_then(|mark| u32::try_from(mark).ok())
                    .ok_or_else(|| anyhow::anyhow!("routing_mark: invalid value"))?;
                if !cfg!(target_os = "linux") {
                    anyhow::bail!("`routing_mark` is only supported on Linux");
                }
                Some(mark)
            }
        };
        let tcp_fast_open = match obj.get("tcp_fast_open") {
            Some(serde_json::Value::Bool(true)) => Some(256),
            Some(v) if v.is_number() => Some(
                v.as_i64()
                    .and_then(|n| i32::try_from(n.max(0)).ok())
                    .ok_or_else(|| anyhow::anyhow!("tcp_fast_open: invalid queue length"))?,
            ),
            _ => None,
        };
        let bind_address_no_port = flag("bind_address_no_port");
        if bind_address_no_port && !cfg!(target_os = "linux") {
            anyhow::bail!("`bind_address_no_port` is only supported on Linux");
        }
        Ok(Self {
            bind_interface,
            routing_mark,
            inet4_bind_address: address("inet4_bind_address")?,
            inet6_bind_address: address("inet6_bind_address")?,
            bind_address_no_port,
            reuse_addr: flag("reuse_addr"),
            disable_tcp_keep_alive: flag("disable_tcp_keep_alive"),
            tcp_keep_alive: seconds("tcp_keep_alive")?,
            tcp_keep_alive_interval: seconds("tcp_keep_alive_interval")?,
            udp_fragment: flag("udp_fragment"),
            tcp_fast_open,
            source_prefix: None,
            happy_eyeballs: obj
                .get("happy_eyeballs")
                .map(<HappyEyeballs as serde::Deserialize>::deserialize)
                .transpose()?
                .filter(|h| h.try_delay_ms > 0 && h.max_concurrent_try > 0),
            tcp_mss: match obj.get("tcp_mss").filter(|v| !v.is_null()) {
                None => None,
                Some(value) => match value.as_u64() {
                    Some(mss @ 536..=65535) => Some(mss as u16),
                    _ => anyhow::bail!("tcp_mss must be between 536 and 65535"),
                },
            },
            tcp_congestion: obj
                .get("tcp_congestion")
                .and_then(|v| v.as_str())
                .map(Into::into),
            tcp_window_clamp: tcp_int("tcp_window_clamp")?,
            tcp_user_timeout: tcp_int("tcp_user_timeout")?,
            connect_timeout: seconds("connect_timeout")?,
            tcp_multi_path: flag("tcp_multi_path"),
            domain_strategy: match obj.get("domain_strategy") {
                None | Some(serde_json::Value::Null) => None,
                Some(value) => {
                    let raw = value
                        .as_str()
                        .ok_or_else(|| anyhow::anyhow!("domain_strategy: must be a string"))?;
                    if raw == "resolve_ip" {
                        Some(crate::dns::Strategy::AsIs)
                    } else if raw.is_empty() || raw == "as_is" {
                        None
                    } else {
                        Some(crate::dns::Strategy::parse(raw)?)
                    }
                }
            },
            fallback_delay: seconds("fallback_delay")?,
            detour: obj
                .get("detour")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            hop: None,
            tcp_mask: crate::finalmask::TcpMask::parse(obj.get("tcp_mask"))?,
            parallel: obj
                .get("detour")
                .and_then(serde_json::Value::as_str)
                .map(str::is_empty)
                .unwrap_or(true)
                && tcp_fast_open.unwrap_or_default() == 0,
        })
    }

    pub(crate) async fn proxy_target(&self, host: &str, port: u16) -> io::Result<Target> {
        if self.domain_strategy.is_some() {
            return self.resolve_first(host, port).await.map(Target::Ip);
        }
        if let Some(ip) = crate::dns::transport::is_ip_literal(host) {
            return Ok(Target::Ip(SocketAddr::new(ip, port)));
        }
        Ok(Target::Domain(host.to_owned(), port))
    }

    pub(super) async fn resolve_first(&self, host: &str, port: u16) -> io::Result<SocketAddr> {
        if let Some(ip) = crate::dns::transport::is_ip_literal(host) {
            return Ok(SocketAddr::new(ip, port));
        }
        resolve_with(host, port, self.domain_strategy)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| io::Error::other(format!("no address for {host}")))
    }

    pub(super) async fn connect_datagram(&self, target: &Target) -> io::Result<UdpSocket> {
        self.connect_udp_flow(target, None).await?.into_socket()
    }

    pub(super) async fn connect_udp_flow(
        &self,
        target: &Target,
        inbound: Option<&str>,
    ) -> io::Result<UdpDial> {
        if let Some(hop) = &self.hop {
            if let Target::Domain(host, port) = target
                && self.domain_strategy.is_some()
            {
                return hop
                    .connect_udp_flow(&self.proxy_target(host, *port).await?, inbound)
                    .await;
            }
            return hop.connect_udp_flow(target, inbound).await;
        }
        let addr = match target {
            Target::Ip(addr) => *addr,
            Target::Domain(host, port) => self.resolve_first(host, *port).await?,
        };
        connect_udp(addr, self).await.map(UdpDial::Socket)
    }

    pub(super) async fn frame_tcp(&self, stream: AnyStream) -> io::Result<AnyStream> {
        match self.tcp_mask.as_deref() {
            Some(mask) => mask.wrap(stream, false).await,
            None => Ok(stream),
        }
    }

    pub(super) async fn connect_stream(
        &self,
        host: &str,
        port: u16,
        tls: Option<&TlsOptions>,
        alpn: &[&[u8]],
    ) -> io::Result<AnyStream> {
        let dial = || async {
            if self.hop.is_some() || self.tcp_mask.is_some() {
                let stream = if let Some(hop) = &self.hop {
                    hop.connect(&self.proxy_target(host, port).await?, None)
                        .await?
                } else {
                    Box::new(connect_tcp(host, port, self).await?) as AnyStream
                };
                let stream = self.frame_tcp(stream).await?;
                return match tls {
                    Some(tls) => tls.establish(stream, alpn).await,
                    None => Ok(stream),
                };
            }
            let tcp = connect_tcp(host, port, self).await?;
            match tls {
                Some(tls) => tls.wrap_with_defaults(tcp, alpn).await,
                None => Ok(Box::new(tcp) as AnyStream),
            }
        };
        match (dial().await, tls) {
            (Err(e), Some(tls))
                if crate::tls_client::is_tls13_unsupported(&e) && tls.reality().is_none() =>
            {
                tls.mark_tls12(host, port);
                dial().await
            }
            (result, _) => result,
        }
    }

    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT)
    }

    /// `fallback_delay`, or the reference's `DefaultFallbackDelay`.
    fn fallback_delay(&self) -> Duration {
        self.fallback_delay
            .filter(|delay| !delay.is_zero())
            .unwrap_or(DEFAULT_FALLBACK_DELAY)
    }

    /// `None` disables keep-alive entirely, as `dialer.KeepAlive = -1` does.
    #[cfg_attr(not(unix), allow(dead_code))]
    fn keep_alive(&self) -> Option<(Duration, Duration)> {
        if self.disable_tcp_keep_alive {
            return None;
        }
        Some((
            self.tcp_keep_alive.unwrap_or(KEEP_ALIVE_IDLE),
            self.tcp_keep_alive_interval.unwrap_or(KEEP_ALIVE_INTERVAL),
        ))
    }

    /// True when there is nothing to set, so the plain async connect stays the
    /// one taken.
    pub fn is_empty(&self) -> bool {
        self.bind_interface.is_none()
            && self.routing_mark.is_none()
            && self.inet4_bind_address.is_none()
            && self.inet6_bind_address.is_none()
            && !self.bind_address_no_port
            && !self.reuse_addr
            && !self.disable_tcp_keep_alive
            && self.tcp_keep_alive.is_none()
            && self.tcp_keep_alive_interval.is_none()
            && !self.udp_fragment
            && self.tcp_mss.is_none()
            && self.tcp_congestion.is_none()
            && self.tcp_window_clamp == 0
            && self.tcp_user_timeout == 0
            && self.tcp_fast_open.is_none()
            && self.source_prefix.is_none()
            && !self.tcp_multi_path
            && self.domain_strategy.is_none()
            && self.fallback_delay.is_none()
            && self.connect_timeout.is_none()
    }

    /// The local address to bind before connecting, for this socket's family.
    pub(super) fn bind_address(&self, addr: &SocketAddr) -> Option<SocketAddr> {
        if let Some(source) = self.source_prefix {
            return Some(SocketAddr::new(source.random_addr(), 0));
        }
        let ip = match addr {
            SocketAddr::V4(_) => self.inet4_bind_address,
            SocketAddr::V6(_) => self.inet6_bind_address,
        }?;
        // If connecting to loopback (127.0.0.0/8, ::1), never bind to a non-loopback source address
        if addr.ip().is_loopback() && !ip.is_loopback() {
            return None;
        }
        Some(SocketAddr::new(ip, 0))
    }

    #[cfg(unix)]
    /// Everything that has to be set before the socket connects.
    pub(crate) fn apply(&self, fd: RawFd, addr: &SocketAddr, udp: bool) -> io::Result<()> {
        let is_loopback = addr.ip().is_loopback();
        if self.reuse_addr {
            set_bool(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR)?;
        }
        #[cfg(target_os = "linux")]
        {
            // The reference (common/dialer/default.go) never sets bind_interface or routing_mark
            // on loopback destinations: loopback traffic is local and binding to a physical interface
            // (e.g. wan/pppoe-wan) makes 127.0.0.0/8 return ENETUNREACH (e.g. local AdGuardHome).
            if !is_loopback {
                if let Some(mark) = self.routing_mark {
                    set_int(fd, libc::SOL_SOCKET, libc::SO_MARK, mark as libc::c_int)?;
                }
                if let Some(iface) = &self.bind_interface {
                    set_bytes(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_BINDTODEVICE,
                        iface.as_bytes(),
                    )?;
                }
            }
            if self.bind_address_no_port && !is_loopback {
                set_int(fd, libc::IPPROTO_IP, 24, 1)?;
            }
            if udp && !self.udp_fragment {
                set_int(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_MTU_DISCOVER,
                    libc::IP_PMTUDISC_DONT,
                )?;
            }
        }
        #[cfg(target_os = "linux")]
        if addr.is_ipv6() && udp && !self.udp_fragment {
            set_int(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                libc::IPV6_PMTUDISC_DONT,
            )?;
        }
        if !udp {
            match self.keep_alive() {
                None => set_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 0)?,
                Some((idle, interval)) => {
                    set_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1)?;
                    #[cfg(any(target_os = "macos", target_os = "ios"))]
                    const TCP_KEEPIDLE_OPT: libc::c_int = libc::TCP_KEEPALIVE;
                    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
                    const TCP_KEEPIDLE_OPT: libc::c_int = libc::TCP_KEEPIDLE;

                    set_int(
                        fd,
                        libc::IPPROTO_TCP,
                        TCP_KEEPIDLE_OPT,
                        idle.as_secs() as libc::c_int,
                    )?;
                    set_int(
                        fd,
                        libc::IPPROTO_TCP,
                        libc::TCP_KEEPINTVL,
                        interval.as_secs() as libc::c_int,
                    )?;
                }
            }
            if let Some(mss) = self.tcp_mss {
                set_int(fd, libc::IPPROTO_TCP, libc::TCP_MAXSEG, i32::from(mss))?;
            }
            #[cfg(target_os = "linux")]
            {
                if let Some(name) = &self.tcp_congestion {
                    set_bytes(fd, libc::IPPROTO_TCP, libc::TCP_CONGESTION, name.as_bytes())?;
                }
                if self.tcp_window_clamp != 0 {
                    set_int(
                        fd,
                        libc::IPPROTO_TCP,
                        libc::TCP_WINDOW_CLAMP,
                        self.tcp_window_clamp,
                    )?;
                }
                if self.tcp_user_timeout != 0 {
                    set_int(
                        fd,
                        libc::IPPROTO_TCP,
                        libc::TCP_USER_TIMEOUT,
                        self.tcp_user_timeout,
                    )?;
                }
            }
            // MPTCP is a Linux socket option and a no-op anywhere else, which
            // is all the reference asks for: Go's SetMultipathTCP is the same
            // setsockopt and it only exists there. A kernel without MPTCP
            // refuses the option with ENOPROTOOPT, and the reference ignores
            // that error, so a plain connect is what still happens.
            #[cfg(target_os = "linux")]
            if self.tcp_multi_path {
                match set_int(fd, libc::IPPROTO_TCP, TCP_MPTCP_ENABLED, 1) {
                    Ok(()) => {}
                    // a kernel without MPTCP says so (a locked-down one says
                    // EPERM), and the reference ignores that error: the dial
                    // goes on without multipath
                    Err(err)
                        if matches!(
                            err.raw_os_error(),
                            Some(libc::ENOPROTOOPT)
                                | Some(libc::EPROTONOSUPPORT)
                                | Some(libc::EPERM)
                        ) =>
                    {
                        crate::logging::debug(format_args!(
                            "tcp_multi_path: this kernel has no MPTCP, dialing without it: {err}"
                        ));
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        Ok(())
    }
}

// Never silently send from the default interface when sendThrough pins the other family.
pub(super) fn udp_source(remote: SocketAddr, source: Option<IpAddr>) -> io::Result<IpAddr> {
    if let Some(ip) = source.filter(|ip| !ip.is_unspecified()) {
        if ip.is_ipv4() != remote.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "sendThrough address family does not match the UDP destination",
            ));
        }
        return Ok(ip);
    }
    Ok(if remote.is_ipv4() {
        [0; 4].into()
    } else {
        [0; 8].into()
    })
}

pub(super) fn udp_socket(remote: SocketAddr, dual: bool) -> io::Result<socket2::Socket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(
        Domain::for_address(remote),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    if dual {
        sock.set_only_v6(false)?;
    }
    Ok(sock)
}

// Probe on profile load: the algorithm must be available to this process.
#[cfg(target_os = "linux")]
pub(crate) fn check_tcp_congestion(name: &str) -> io::Result<()> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::os::fd::AsRawFd;
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    set_bytes(
        socket.as_raw_fd(),
        libc::IPPROTO_TCP,
        libc::TCP_CONGESTION,
        name.as_bytes(),
    )
}

#[cfg(unix)]
pub(crate) fn set_int(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    let value = value.to_ne_bytes();
    set_bytes(fd, level, name, &value)
}

#[cfg(unix)]
fn set_bool(fd: RawFd, level: libc::c_int, name: libc::c_int) -> io::Result<()> {
    set_int(fd, level, name, 1)
}

#[cfg(unix)]
fn set_bytes(fd: RawFd, level: libc::c_int, name: libc::c_int, value: &[u8]) -> io::Result<()> {
    let result = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            value.as_ptr().cast(),
            value.len() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
#[cfg_attr(target_os = "linux", allow(dead_code))]
fn set_fd_nonblocking(fd: RawFd) -> io::Result<()> {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(unix)]
fn new_socket(addr: &SocketAddr, udp: bool) -> io::Result<RawFd> {
    let domain = if addr.is_ipv6() {
        libc::AF_INET6
    } else {
        libc::AF_INET
    };
    #[cfg(target_os = "linux")]
    let socket_type = if udp {
        libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC
    } else {
        libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC
    };
    #[cfg(not(target_os = "linux"))]
    let socket_type = if udp {
        libc::SOCK_DGRAM
    } else {
        libc::SOCK_STREAM
    };

    let fd = unsafe {
        libc::socket(
            domain,
            socket_type,
            if udp {
                libc::IPPROTO_UDP
            } else {
                libc::IPPROTO_TCP
            },
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(not(target_os = "linux"))]
    if let Err(err) = set_fd_nonblocking(fd) {
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok(fd)
}

/// A libc `sockaddr` for the address, written by hand: `socket2::SockAddr` is
/// a wrapper type on Linux, not a `sockaddr`, so it cannot be handed to
/// `bind`/`connect` directly.
#[cfg(unix)]
fn raw_addr(addr: &SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match addr {
        SocketAddr::V4(v4) => {
            // SAFETY: sockaddr_in is the first member-compatible layout of a
            // zeroed sockaddr_storage of at least its size
            let sin = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            std::mem::size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(v6) => {
            // SAFETY: as above, for the v6 layout
            let sin6 = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_scope_id = v6.scope_id();
            std::mem::size_of::<libc::sockaddr_in6>()
        }
    };
    (storage, len as libc::socklen_t)
}

#[cfg(unix)]
fn bind_local(fd: RawFd, addr: &SocketAddr) -> io::Result<()> {
    let (storage, len) = raw_addr(addr);
    // SAFETY: a zeroed sockaddr_storage of `len` bytes, valid for the family
    let ptr: *const libc::sockaddr = (&storage as *const libc::sockaddr_storage).cast();
    let result = unsafe { libc::bind(fd, ptr, len) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
fn connect_socket(fd: RawFd, addr: &SocketAddr) -> io::Result<()> {
    let (storage, len) = raw_addr(addr);
    // SAFETY: as above
    let ptr: *const libc::sockaddr = (&storage as *const libc::sockaddr_storage).cast();
    let result = unsafe { libc::connect(fd, ptr, len) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Resolve a name the way the reference's dialer does, then connect with every
/// option this outbound asked for.
pub async fn connect_tcp(host: &str, port: u16, options: &DialOptions) -> io::Result<TcpStream> {
    // resolution always goes through the dns service when one is installed,
    // options or not: that is the whole point of `route.default_domain_resolver`
    let addrs = resolve_with(host, port, options.domain_strategy).await?;
    if addrs.is_empty() {
        return Err(io::Error::other(format!("no address for {host}")));
    }
    connect_tcp_resolved(addrs, options).await
}

pub(super) async fn connect_tcp_resolved(
    addrs: Vec<SocketAddr>,
    options: &DialOptions,
) -> io::Result<TcpStream> {
    let prefer_ipv6 = options.domain_strategy == Some(crate::dns::Strategy::PreferIPv6);
    let parallel = options.parallel;
    let fallback_delay = options.fallback_delay();
    let dial_options = options.clone();
    let one = move |addr| {
        let options = dial_options.clone();
        async move { connect_one(addr, &options).await }
    };
    if addrs.len() > 1
        && options.domain_strategy.is_some()
        && options.detour.is_none()
        && let Some(happy) = options.happy_eyeballs
    {
        return happy.race(&addrs, one).await;
    }
    if parallel {
        return dial_fast_fallback(&addrs, prefer_ipv6, fallback_delay, one).await;
    }
    dial_serial(addrs, one).await
}

/// One address, one connect: the plain async connect when there is nothing to
/// set on the socket, and the socket-options path when there is.
async fn connect_one(addr: SocketAddr, options: &DialOptions) -> io::Result<TcpStream> {
    let stream = if options.is_empty() {
        match tokio::time::timeout(options.connect_timeout(), TcpStream::connect(addr)).await {
            Ok(result) => result?,
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "connect timeout")),
        }
    } else {
        dial_tcp(addr, options).await?
    };
    // the reference sets TCP_NODELAY on every dial; without it a small header
    // write waits out the peer's delayed ACK (a 40 ms stall per connection)
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Wait for a non-blocking socket whose handshake `dial_tcp` already started:
/// `writable()` returns once the handshake is over, and whatever error it left
/// behind is the reason if there was one. This is what makes a connect
/// cancellable, which a blocking `connect()` in a task is not.
#[cfg(unix)]
async fn finish_connect(std: std::net::TcpStream, timeout: Duration) -> io::Result<TcpStream> {
    let stream = TcpStream::from_std(std)?;
    let connect = async {
        stream.writable().await?;
        if let Some(err) = stream.take_error()? {
            return Err(err);
        }
        Ok(stream)
    };
    match tokio::time::timeout(timeout, connect).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "connect timeout")),
    }
}

/// The same, for an address already known: no resolution, no walking.
pub async fn connect_tcp_addr(addr: SocketAddr, options: &DialOptions) -> io::Result<TcpStream> {
    connect_one(addr, options).await
}

/// Every address a name resolves to: `route.default_domain_resolver` and the
/// `dns` section override the system lookup, and the list order is the strategy
/// the reference's `dialer` walks.
pub async fn resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    resolve_with(host, port, None).await
}

/// The same with the strategy the outbound asked for. The reference lets a
/// `domain_resolver` whose own `strategy` is not `as_is` win over a
/// `domain_strategy`; that field is not carried here yet, so a `domain_strategy`
/// on the object always wins.
pub async fn resolve_with(
    host: &str,
    port: u16,
    strategy: Option<crate::dns::Strategy>,
) -> io::Result<Vec<SocketAddr>> {
    if let Some(ip) = crate::dns::transport::is_ip_literal(host) {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let want = strategy.or_else(|| crate::dns::current().map(|service| service.strategy()));
    if let Some(service) = crate::dns::current() {
        let addrs = match crate::dns::default_domain_resolver() {
            Some(tag) => service.resolve_via_with(&tag, host, strategy).await?,
            None => service.resolve_with(host, strategy).await?,
        };
        return Ok(addrs
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect());
    }
    let addrs: Vec<IpAddr> = tokio::net::lookup_host((host, port))
        .await?
        .map(|addr| addr.ip())
        .collect();
    // the system resolver has no strategy of its own, so ordering and the
    // one-family cases are applied here
    let addrs = match want {
        None => addrs,
        Some(strategy) => match strategy {
            crate::dns::Strategy::AsIs => addrs,
            crate::dns::Strategy::IPv4Only => addrs.into_iter().filter(IpAddr::is_ipv4).collect(),
            crate::dns::Strategy::IPv6Only => addrs.into_iter().filter(IpAddr::is_ipv6).collect(),
            strategy => crate::dns::order_addresses(addrs, strategy),
        },
    };
    Ok(addrs
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

/// One address at a time, in order, until one connects (sing's `DialSerial`).
/// The list is owned because a racer holds it inside a spawned task, and a
/// borrow of the caller's slice would not be `Send`.
async fn dial_serial<F, Fut, T>(addrs: Vec<SocketAddr>, mut dial: F) -> io::Result<T>
where
    F: FnMut(SocketAddr) -> Fut + Send + 'static,
    Fut: Future<Output = io::Result<T>> + Send,
    T: Send + 'static,
{
    let mut last = None;
    for addr in addrs {
        match dial(addr).await {
            Ok(value) => return Ok(value),
            Err(err) => last = Some(err),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("no address to dial")))
}

/// RFC 6555 fast fallback over the two address families, which is sing's
/// `DialParallel`: the preferred family gets a head start of `fallback_delay`,
/// the other one starts after it, a first failure brings it forward at once,
/// and the first connection to come up is the one that wins. When both families
/// fail, the error the caller hears is the preferred family's, as it is there.
///
/// The dialer is a parameter so the race can be tested without a network that
/// answers half the time.
pub(crate) async fn dial_fast_fallback<F, Fut, T>(
    addrs: &[SocketAddr],
    prefer_ipv6: bool,
    fallback_delay: Duration,
    dial: F,
) -> io::Result<T>
where
    // one dialer per racer: Go hands the same Dialer to both, and it is safe to
    // call from several goroutines, which a clone is the Rust spelling of
    F: Fn(SocketAddr) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = io::Result<T>> + Send,
    T: Send + 'static,
{
    let (primaries, fallbacks): (Vec<SocketAddr>, Vec<SocketAddr>) = addrs
        .iter()
        .cloned()
        .partition(|addr| addr.is_ipv6() == prefer_ipv6);
    // one family only: nothing to race, and that is the reference's own check
    if primaries.is_empty() || fallbacks.is_empty() {
        return dial_serial(addrs.to_vec(), dial).await;
    }
    let mut fallbacks = Some(fallbacks);

    let (tx, mut rx) = tokio::sync::mpsc::channel::<(bool, io::Result<T>)>(2);
    // `tx` is borrowed for the whole race, which also keeps the channel open:
    // every racer reports before the loop can run out of results
    let start = |addrs: Option<Vec<SocketAddr>>,
                 primary: bool,
                 racers: &mut Vec<tokio::task::JoinHandle<()>>| {
        let Some(addrs) = addrs else {
            return;
        };
        let tx = tx.clone();
        let dial = dial.clone();
        racers.push(tokio::spawn(async move {
            let result = dial_serial(addrs, dial).await;
            let _ = tx.send((primary, result)).await;
        }));
    };

    let mut racers = Vec::new();
    start(Some(primaries), true, &mut racers);
    let mut primary: Option<io::Result<T>> = None;
    let mut fallback: Option<io::Result<T>> = None;
    let wait = tokio::time::sleep(fallback_delay);
    tokio::pin!(wait);
    let mut fallback_started = false;
    loop {
        tokio::select! {
            _ = &mut wait, if !fallback_started => {
                fallback_started = true;
                start(fallbacks.take(), false, &mut racers);
            }
            result = rx.recv() => {
                let Some((is_primary, result)) = result else {
                    break;
                };
                if result.is_ok() {
                    for racer in racers {
                        racer.abort();
                    }
                    return result;
                }
                if is_primary {
                    primary = Some(result);
                    // the head start is over: bring the other family forward
                    if !fallback_started {
                        fallback_started = true;
                        start(fallbacks.take(), false, &mut racers);
                    }
                } else {
                    fallback = Some(result);
                }
                // both are failures and both have reported: the preferred
                // family's error is what the caller hears
                if primary.is_some() && fallback.is_some() {
                    for racer in racers {
                        racer.abort();
                    }
                    // `take` only here: taking inside the `if let` pattern would
                    // drop the result whenever the other side has not reported,
                    // and the race would then wait for a result that was thrown
                    // away
                    return match primary.take() {
                        Some(result) => result,
                        None => Err(io::Error::other("dial race: no primary result")),
                    };
                }
            }
        }
    }
    match primary.or(fallback) {
        // unreachable: a success has already returned above
        Some(Ok(_)) => Err(io::Error::other("dial race reported no error")),
        Some(Err(err)) => Err(err),
        None => Err(io::Error::other("no address to dial")),
    }
}

/// No `setsockopt` to reach for here: `parse` already refused the options this
/// platform cannot carry, so the socket is the plain one.
#[cfg(not(unix))]
async fn dial_tcp(addr: SocketAddr, options: &DialOptions) -> io::Result<TcpStream> {
    match tokio::time::timeout(options.connect_timeout(), TcpStream::connect(addr)).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "connect timeout")),
    }
}

#[cfg(not(unix))]
pub async fn connect_udp(addr: SocketAddr, _options: &DialOptions) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(match addr {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    })
    .await?;
    socket.connect(addr).await?;
    Ok(socket)
}

#[cfg(unix)]
fn build_tcp_stream(addr: &SocketAddr, options: &DialOptions) -> io::Result<std::net::TcpStream> {
    let fd = new_socket(addr, false)?;
    if let Err(err) = options.apply(fd, addr, false).and_then(|()| {
        if let Some(queue) = options.tcp_fast_open {
            #[cfg(target_os = "linux")]
            set_int(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_FASTOPEN_CONNECT,
                i32::from(queue > 0),
            )?;
            #[cfg(not(target_os = "linux"))]
            set_int(fd, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, queue)?;
        }
        Ok(())
    }) {
        unsafe { libc::close(fd) };
        return Err(err);
    }
    if let Some(local) = options.bind_address(addr)
        && let Err(err) = bind_local(fd, &local)
    {
        unsafe { libc::close(fd) };
        return Err(err);
    }
    // the socket goes back non-blocking with the handshake already started:
    // `connect` on a non-blocking socket returns EINPROGRESS, and the reactor
    // reports it finished in `finish_connect`. That is what makes the connect
    // cancellable, which a blocking `connect` in here is not.
    match connect_socket(fd, addr) {
        Ok(()) => {}
        // EINPROGRESS is `ErrorKind::InProgress` on Linux and
        // `WouldBlock` elsewhere, so the errno is what we compare
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(code) if code == libc::EINPROGRESS || code == libc::EAGAIN || code == libc::EWOULDBLOCK
            ) => {}
        Err(err) => {
            unsafe { libc::close(fd) };
            return Err(err);
        }
    }
    // SAFETY: the socket is a fresh, owned fd
    let stream = unsafe { <std::net::TcpStream as FromRawFd>::from_raw_fd(fd) };
    stream.set_nonblocking(true)?;
    Ok(stream)
}

#[cfg(unix)]
async fn dial_tcp(addr: SocketAddr, options: &DialOptions) -> io::Result<TcpStream> {
    let timeout = options.connect_timeout();
    let std = build_tcp_stream(&addr, options)?;
    finish_connect(std, timeout).await
}

#[cfg(unix)]
fn build_udp_socket(addr: &SocketAddr, options: &DialOptions) -> io::Result<std::net::UdpSocket> {
    let fd = new_socket(addr, true)?;
    let finish = |fd| -> io::Result<std::net::UdpSocket> {
        // SAFETY: the socket is a fresh, connected, owned fd
        let socket = unsafe { <std::net::UdpSocket as FromRawFd>::from_raw_fd(fd) };
        socket.set_nonblocking(true)?;
        Ok(socket)
    };
    if let Err(err) = options.apply(fd, addr, true) {
        unsafe { libc::close(fd) };
        return Err(err);
    }
    if let Some(local) = options.bind_address(addr) {
        // no port to speak of yet: the local address, any port
        if let Err(err) = bind_local(fd, &local) {
            unsafe { libc::close(fd) };
            return Err(err);
        }
    }
    if let Err(err) = connect_socket(fd, addr) {
        unsafe { libc::close(fd) };
        return Err(err);
    }
    finish(fd)
}

#[cfg(unix)]
pub async fn connect_udp(addr: SocketAddr, options: &DialOptions) -> io::Result<UdpSocket> {
    if options.is_empty() {
        let socket = UdpSocket::bind(match addr {
            SocketAddr::V4(_) => "0.0.0.0:0",
            SocketAddr::V6(_) => "[::]:0",
        })
        .await?;
        socket.connect(addr).await?;
        return Ok(socket);
    }
    let std = build_udp_socket(&addr, options)?;
    UdpSocket::from_std(std)
}
