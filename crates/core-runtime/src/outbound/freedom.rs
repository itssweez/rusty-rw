//! Freedom destination checks and optional framing.
mod final_rules;

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use anyhow::{Result, bail, ensure};
use base64::{Engine, engine::general_purpose};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Sleep, sleep};

use super::{direct::Direct, transport::xmux::IntRange};
use crate::inbound::{AnyStream, Target};
use crate::panel::fields;
use crate::route::{TrackedDial, UdpDial};
pub(crate) use final_rules::prepare_rules;
use final_rules::{Decision, FinalRules};

pub struct Freedom {
    pub(crate) direct: Direct,
    redirect: Option<Target>,
    fragment: Option<Fragment>,
    noises: Vec<Noise>,
    rules: Option<Arc<FinalRules>>,
}

// An unspecified address or port zero keeps that part of the original target.
fn parse_redirect(value: &Value, at: &str) -> Result<Option<Target>> {
    if value.is_null() || value == "" {
        return Ok(None);
    }
    let invalid = || anyhow::anyhow!("{at}.settings.redirect: expected host:port");
    let (host, port) = value
        .as_str()
        .and_then(|s| s.rsplit_once(':'))
        .ok_or_else(invalid)?;
    ensure!(
        port.bytes().all(|b| b.is_ascii_digit()),
        "{at}.settings.redirect: invalid port"
    );
    let port = port.parse::<u16>().map_err(|_| invalid())?;
    let ip = if let Some(v6) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        IpAddr::V6(v6.parse().map_err(|_| invalid())?).to_canonical()
    } else if host.is_empty() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        if host.contains([':', '/', '[', ']', '\0']) || host.contains(char::is_whitespace) {
            return Err(invalid());
        }
        let Ok(ip) = host.parse() else {
            return Ok(Some(Target::Domain(host.to_owned(), port)));
        };
        ip
    };
    Ok((!ip.is_unspecified() || port != 0).then_some(Target::Ip((ip, port).into())))
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Fragment {
    packets: IntRange,
    length: IntRange,
    interval: IntRange,
    max_split: IntRange,
}

enum Packet {
    Fixed(Vec<u8>),
    Random(IntRange),
}

struct Noise {
    data: Packet,
    ipv6: Option<bool>,
    delay: IntRange,
}

fn range(v: &Value, at: &str, required: bool) -> Result<IntRange> {
    ensure!(
        v.is_string() || v.is_u64() || (!required && v.is_null()),
        "{at}: expected range"
    );
    let r = IntRange::parse(v, at).map_err(|_| anyhow::anyhow!("{at}: invalid range"))?;
    ensure!(r.1 <= i32::MAX as u64, "{at}: range too large");
    Ok(r)
}

impl Fragment {
    pub(crate) fn parse(v: &Value, at: &str) -> Result<Self> {
        fields(v, &["packets", "length", "interval", "maxSplit"], at)?;
        let packets = match v.get("packets") {
            None => IntRange(0, 0),
            Some(Value::String(s)) if s.is_empty() => IntRange(0, 0),
            Some(Value::String(s)) if s.eq_ignore_ascii_case("tlshello") => IntRange(0, 1),
            Some(s) => {
                let r = range(s, &format!("{at}.packets"), true)?;
                ensure!(r.0 > 0, "{at}.packets: starts at one");
                r
            }
        };
        let length = range(&v["length"], &format!("{at}.length"), true)?;
        ensure!(length.0 > 0, "{at}.length: expected positive length");
        Ok(Self {
            packets,
            length,
            interval: range(&v["interval"], &format!("{at}.interval"), true)?,
            max_split: range(&v["maxSplit"], &format!("{at}.maxSplit"), false)?,
        })
    }

    pub(crate) fn wrap(self, stream: AnyStream) -> AnyStream {
        Box::new(Fragments::new(stream, self))
    }
}

impl Noise {
    fn parse(v: &Value, at: &str) -> Result<Self> {
        fields(v, &["type", "packet", "applyTo", "delay"], at)?;
        let invalid = || anyhow::anyhow!("{at}.packet: invalid packet");
        let text = v["packet"].as_str().ok_or_else(invalid)?.trim();
        let data = match v["type"].as_str() {
            Some("rand") => {
                let length = range(&v["packet"], &format!("{at}.packet"), true)?;
                ensure!(
                    length.0 != 0 && length.1 <= 65507,
                    "{at}.packet: invalid UDP length"
                );
                Packet::Random(length)
            }
            Some("str") => Packet::Fixed(text.as_bytes().to_vec()),
            Some("hex") => {
                ensure!(
                    text.len().is_multiple_of(2) && text.is_ascii(),
                    "{at}.packet: invalid hex"
                );
                Packet::Fixed(
                    (0..text.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| invalid()))
                        .collect::<Result<_>>()?,
                )
            }
            Some("base64") => Packet::Fixed(
                general_purpose::URL_SAFE_NO_PAD
                    .decode(
                        text.trim_end_matches('=')
                            .replace('+', "-")
                            .replace('/', "_"),
                    )
                    .map_err(|_| invalid())?,
            ),
            _ => bail!("{at}.type: invalid noise type"),
        };
        ensure!(
            !matches!(&data,Packet::Fixed(bytes) if bytes.len()>65507),
            "{at}.packet: invalid UDP length"
        );
        let ipv6 = match v
            .get("applyTo")
            .map_or(Some(""), Value::as_str)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("" | "ip" | "all") => None,
            Some("ipv4") => Some(false),
            Some("ipv6") => Some(true),
            _ => bail!("{at}.applyTo: invalid address family"),
        };
        Ok(Self {
            data,
            ipv6,
            delay: range(&v["delay"], &format!("{at}.delay"), false)?,
        })
    }
}

impl Freedom {
    pub(crate) fn build(direct: Direct, v: &Value, at: &str) -> Result<Self> {
        let fragment = v
            .get("fragment")
            .map(|f| Fragment::parse(f, &format!("{at}.settings.fragment")))
            .transpose()?;
        let mut noises = Vec::new();
        if let Some(list) = v.get("noises") {
            let at = format!("{at}.settings.noises");
            for (i, n) in list
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("{at}: expected array"))?
                .iter()
                .enumerate()
            {
                noises.push(Noise::parse(n, &format!("{at}[{i}]"))?);
            }
        }
        Ok(Self {
            direct,
            redirect: parse_redirect(&v["redirect"], at)?,
            fragment,
            noises,
            rules: None,
        })
    }

    pub(crate) fn redirect(&self, target: &Target) -> Option<Target> {
        let redirect = self.redirect.as_ref()?;
        let port = match redirect.port() {
            0 => target.port(),
            port => port,
        };
        let address = match redirect {
            Target::Ip(addr) if addr.ip().is_unspecified() => target,
            _ => redirect,
        };
        Some(match address {
            Target::Ip(addr) => Target::Ip((addr.ip(), port).into()),
            Target::Domain(host, _) => Target::Domain(host.clone(), port),
        })
    }

    pub(crate) async fn connect(
        &self,
        target: &Target,
        tracked: Option<TrackedDial<'_>>,
    ) -> io::Result<AnyStream> {
        let redirected = self.redirect(target);
        let target = redirected.as_ref().unwrap_or(target);
        let inbound = tracked.as_ref().and_then(|(ctx, _)| ctx.inbound.as_deref());
        let stream = match self.check(target, inbound, "tcp").await? {
            Decision::Direct => self.direct.connect(target, tracked).await?,
            Decision::Resolved(addrs) => {
                let dial = &self.direct.dial;
                let tcp = super::dial::connect_tcp_resolved(addrs, dial).await?;
                if let Some((_, info)) = tracked {
                    info.peer = tcp.peer_addr().ok();
                }
                dial.frame_tcp(Box::new(tcp)).await?
            }
            Decision::Block(delay) => {
                if let Some((_, info)) = tracked {
                    info.blocked = true;
                }
                return Ok(super::block::delayed_close(delay, Default::default()));
            }
        };
        match self.fragment {
            Some(config) => Ok(config.wrap(stream)),
            None => Ok(stream),
        }
    }

    pub(crate) async fn connect_udp(
        &self,
        target: &Target,
        inbound: Option<&str>,
    ) -> io::Result<UdpDial> {
        let redirected = self.redirect(target);
        let target = redirected.as_ref().unwrap_or(target);
        let dial = match self.check(target, inbound, "udp").await? {
            Decision::Block(delay) => return Ok(UdpDial::Blocked(delay)),
            // VMess Mux.Cool runs finalRules even when the outbound idle limit is zero.
            _ if super::packet::udp_bridge_timeout().is_zero() => {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Decision::Direct => self.direct.connect_udp(target, inbound).await?,
            Decision::Resolved(addrs) => {
                self.direct
                    .connect_udp(&Target::Ip(addrs[0]), inbound)
                    .await?
            }
        };
        let UdpDial::Socket(socket) = dial else {
            return Ok(dial);
        };
        if target.port() == 53 || self.noises.is_empty() {
            return Ok(UdpDial::Socket(socket));
        }
        let ipv6 = match target {
            Target::Ip(addr) => addr.is_ipv6(),
            Target::Domain(..) => socket.peer_addr()?.is_ipv6(),
        };
        for noise in &self.noises {
            if noise.ipv6.is_some_and(|v| v != ipv6) {
                continue;
            }
            let mut random;
            let payload = match &noise.data {
                Packet::Fixed(bytes) => bytes,
                Packet::Random(length) => {
                    random = vec![0; length.roll() as usize];
                    getrandom::fill(&mut random)
                        .map_err(|_| io::Error::other("random UDP payload"))?;
                    &random
                }
            };
            socket.send(payload).await?;
            let delay = noise.delay.roll();
            if delay != 0 {
                sleep(Duration::from_millis(delay)).await;
            }
        }
        Ok(UdpDial::Socket(socket))
    }
}

// Only the five-byte TLS record header is rewritten. Partial writes keep the
// current split boundary, even when the underlying transport yields.
struct Fragments {
    stream: AnyStream,
    config: Fragment,
    packet: u64,
    remaining: usize,
    splits: u64,
    piece: usize,
    header: [u8; 5],
    header_offset: usize,
    pause: Option<Pin<Box<Sleep>>>,
}

impl Fragments {
    fn new(stream: AnyStream, config: Fragment) -> Self {
        Self {
            stream,
            config,
            packet: 0,
            remaining: 0,
            splits: 0,
            piece: 0,
            header: [0; 5],
            header_offset: 5,
            pause: None,
        }
    }
}

impl AsyncRead for Fragments {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Fragments {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(pause) = &mut s.pause {
            ready!(pause.as_mut().poll(cx));
            s.pause = None;
        }
        let packets = s.config.packets;
        if s.remaining == 0 && packets.1 != 0 && s.packet >= packets.1 {
            return Pin::new(&mut s.stream).poll_write(cx, buf);
        }
        let hello = packets == IntRange(0, 1);
        if s.remaining == 0 {
            s.packet += 1;
            if hello && s.packet == 1 && buf.len() > 5 && buf[0] == 22 {
                let size = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
                if size > 0 && size <= buf.len() - 5 {
                    s.header[..3].copy_from_slice(&buf[..3]);
                    s.remaining = size;
                    s.splits = s.config.max_split.limit();
                    return Poll::Ready(Ok(5));
                }
            }
            s.remaining = buf.len();
            s.splits = if !hello && (packets.0 == 0 || (packets.0..=packets.1).contains(&s.packet))
            {
                s.config.max_split.limit()
            } else {
                1
            };
        }
        if s.piece == 0 {
            s.piece = if s.splits == 1 {
                s.remaining
            } else {
                s.remaining.min(s.config.length.roll() as usize)
            };
            s.splits -= 1;
            if hello && s.header[0] == 22 && s.packet == 1 {
                s.header[3..].copy_from_slice(&(s.piece as u16).to_be_bytes());
                s.header_offset = 0;
            }
        }
        while s.header_offset < 5 {
            let n = ready!(Pin::new(&mut s.stream).poll_write(cx, &s.header[s.header_offset..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            s.header_offset += n;
        }
        let n = ready!(Pin::new(&mut s.stream).poll_write(cx, &buf[..s.piece.min(buf.len())]))?;
        s.remaining -= n;
        s.piece -= n;
        if s.piece == 0 && s.remaining != 0 {
            let delay = s.config.interval.roll();
            if delay != 0 {
                s.pause = Some(Box::pin(sleep(Duration::from_millis(delay))));
            }
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
