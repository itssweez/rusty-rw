//! CONNECT-IP (RFC 9484) client-side datapath: address/route capsules, TTL and
//! hop-limit compose, IPv4 header checksum, ICMP packet-too-big replies and
//! incoming datagram validation. Ported from the Go reference `connectip`
//! package (vendored from connect-ip-go, MIT), including the SPEC 022 #6
//! fix that recomputes the IPv4 checksum over the full IHL header so options
//! are covered.

use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::outbound::quic::{put_varint, read_varint};

pub(crate) const CAPSULE_ADDRESS_ASSIGN: u64 = 1;
pub(crate) const CAPSULE_ADDRESS_REQUEST: u64 = 2;
pub(crate) const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 3;

pub(crate) const IP_PROTO_ICMP: u8 = 1;
pub(crate) const IP_PROTO_ICMPV6: u8 = 58;

/// IPv6 minimum link MTU (RFC 8200); also the MTU quoted in ICMP packet-too-big
/// replies in both directions.
pub(crate) const MIN_MTU: u16 = 1280;

const IPV4_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Error {
    Empty,
    Truncated,
    UnknownIpVersion(u8),
    PacketTooShort(&'static str),
    InvalidHeaderLength(u8),
    TtlTooSmall(u8),
    HopLimitTooSmall(u8),
    SourceNotAllowed(IpAddr),
    DestinationNotAllowed { dst: IpAddr, proto: u8 },
    BadPrefixLength { bits: u8, max: u8 },
    NonZeroPrefixBits,
    StartAfterEnd,
    UnknownCapsule(u64),
    UnsupportedContextId(u64),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Empty => write!(f, "connect-ip: empty packet"),
            Error::Truncated => write!(f, "connect-ip: truncated"),
            Error::UnknownIpVersion(v) => write!(f, "connect-ip: unknown IP versions: {v}"),
            Error::PacketTooShort(what) => write!(f, "connect-ip: {what}"),
            Error::InvalidHeaderLength(n) => {
                write!(f, "connect-ip: invalid IPv4 header length: {n}")
            }
            Error::TtlTooSmall(t) => write!(f, "connect-ip: datagram TTL too small: {t}"),
            Error::HopLimitTooSmall(h) => {
                write!(f, "connect-ip: datagram Hop Limit too small: {h}")
            }
            Error::SourceNotAllowed(ip) => {
                write!(f, "connect-ip: datagram source address not allowed: {ip}")
            }
            Error::DestinationNotAllowed { dst, proto } => write!(
                f,
                "connect-ip: datagram destination address / protocol not allowed: {dst} (protocol: {proto})"
            ),
            Error::BadPrefixLength { bits, max } => write!(
                f,
                "connect-ip: prefix length {bits} exceeds IP address length ({max})"
            ),
            Error::NonZeroPrefixBits => write!(
                f,
                "connect-ip: lower bits not covered by prefix length are not all zero"
            ),
            Error::StartAfterEnd => write!(f, "connect-ip: start IP is greater than end IP"),
            Error::UnknownCapsule(t) => write!(f, "connect-ip: unknown capsule type: {t}"),
            Error::UnsupportedContextId(c) => {
                write!(f, "connect-ip: unsupported context ID: {c}")
            }
        }
    }
}

impl std::error::Error for Error {}

fn ip_version(b: &[u8]) -> u8 {
    b[0] >> 4
}

/// Fold the accumulated sum and take its one's complement.
fn finish_checksum(mut sum: u32) -> u16 {
    while sum >> 16 > 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// What goes *into* the field, as opposed to what a receiver computes.
///
/// RFC 1071 section 3: a computed zero is transmitted as all ones. Writing the
/// zero instead reads as "no checksum" to anything parsing a UDP header, and is
/// an invalid field in an IP header -- the exact bug the reference fixed in its
/// TUN stack in 1.14.2-lx.11. The arithmetic above is untouched on purpose: a
/// receiver still has to accept the zero, so only the two write sites map it.
fn transmit_checksum(value: u16) -> u16 {
    if value == 0 { 0xffff } else { value }
}

/// Recompute the IPv4 header checksum over `header` (the caller passes
/// `header[:IHL*4]`, so options are covered). The checksum field itself
/// (offset 10..12) is skipped. Mirrors Go `calculateIPv4Checksum`.
pub(crate) fn calculate_ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        if i != 10 {
            sum += u32::from(u16::from_be_bytes([header[i], header[i + 1]]));
        }
        i += 2;
    }
    transmit_checksum(finish_checksum(sum))
}

/// Ones-complement checksum (RFC 1071) over `buf`, big-endian word order,
/// trailing odd byte zero-padded on the right. Used for ICMP/ICMPv6.
fn ones_complement_checksum(buf: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < buf.len() {
        sum += u32::from(u16::from_be_bytes([buf[i], buf[i + 1]]));
        i += 2;
    }
    if i < buf.len() {
        sum += u32::from(buf[i]) << 8;
    }
    finish_checksum(sum)
}

/// Decrement TTL (v4) or hop limit (v6) in place and refresh the IPv4 header
/// checksum. Returns the reason the packet must be dropped instead.
pub(crate) fn decrement_hop_limit(b: &mut [u8]) -> Result<(), Error> {
    if b.is_empty() {
        return Err(Error::Empty);
    }
    match ip_version(b) {
        4 => {
            if b.len() < IPV4_HEADER_LEN {
                return Err(Error::PacketTooShort("IPv4 packet too short"));
            }
            let ihl = usize::from(b[0] & 0x0f) * 4;
            if ihl < IPV4_HEADER_LEN || ihl > b.len() {
                return Err(Error::InvalidHeaderLength(ihl as u8));
            }
            let ttl = b[8];
            if ttl <= 1 {
                return Err(Error::TtlTooSmall(ttl));
            }
            b[8] = ttl - 1;
            let csum = calculate_ipv4_checksum(&b[..ihl]);
            b[10..12].copy_from_slice(&csum.to_be_bytes());
        }
        6 => {
            if b.len() < IPV6_HEADER_LEN {
                return Err(Error::PacketTooShort("IPv6 packet too short"));
            }
            let hop = b[7];
            if hop <= 1 {
                return Err(Error::HopLimitTooSmall(hop));
            }
            b[7] = hop - 1;
        }
        v => return Err(Error::UnknownIpVersion(v)),
    }
    Ok(())
}

/// Compose the outgoing CONNECT-IP datagram payload: context ID 0 varint
/// followed by the (mutated) IP packet. Mutates `b` in place via
/// [`decrement_hop_limit`].
pub(crate) fn compose_datagram(b: &mut [u8]) -> Result<Vec<u8>, Error> {
    decrement_hop_limit(b)?;
    let mut out = Vec::with_capacity(1 + b.len());
    put_varint(&mut out, 0);
    out.extend_from_slice(b);
    Ok(out)
}

/// Snapshot of the datagram as the application sent it, capped at [`MIN_MTU`],
/// for quoting in an ICMP packet-too-big reply after compose mutated the
/// packet (SPEC 021 A3).
pub(crate) fn snapshot_head(b: &[u8]) -> Vec<u8> {
    let snap = b.len().min(usize::from(MIN_MTU));
    b[..snap].to_vec()
}

/// Strip the context ID varint from a received datagram payload and return the
/// IP packet. Only context ID 0 (IP payloads) is proxied.
pub(crate) fn parse_context_id(buf: &[u8]) -> Result<&[u8], Error> {
    let (ctx, n) = read_varint(buf).ok_or(Error::Truncated)?;
    if ctx != 0 {
        return Err(Error::UnsupportedContextId(ctx));
    }
    Ok(&buf[n..])
}

/// Build an ICMP packet-too-big reply quoting `orig` (the pre-mutation
/// snapshot): v4 destination-unreachable/code 4, v6 packet-too-big, `mtu`
/// carried in the body. Returns the complete reply IP packet.
pub(crate) fn compose_icmp_too_large(orig: &[u8], mtu: u16) -> Result<Vec<u8>, Error> {
    if orig.is_empty() {
        return Err(Error::Empty);
    }
    let mtu = u32::from(mtu);
    match ip_version(orig) {
        4 => {
            if orig.len() < IPV4_HEADER_LEN {
                return Err(Error::PacketTooShort("IPv4 packet too short"));
            }
            let quote_len = orig.len().min(IPV4_HEADER_LEN + 8);
            let mut icmp = Vec::with_capacity(8 + quote_len);
            icmp.extend_from_slice(&[3, 4, 0, 0]);
            icmp.extend_from_slice(&mtu.to_be_bytes());
            icmp.extend_from_slice(&orig[..quote_len]);
            let csum = transmit_checksum(ones_complement_checksum(&icmp));
            icmp[2..4].copy_from_slice(&csum.to_be_bytes());

            let mut header = [0u8; IPV4_HEADER_LEN];
            header[0] = 0x45;
            let ip_len = (IPV4_HEADER_LEN + icmp.len()) as u16;
            header[2..4].copy_from_slice(&ip_len.to_be_bytes());
            header[8] = 64;
            header[9] = IP_PROTO_ICMP;
            header[12..16].copy_from_slice(&orig[16..20]);
            header[16..20].copy_from_slice(&orig[12..16]);
            let csum = calculate_ipv4_checksum(&header);
            header[10..12].copy_from_slice(&csum.to_be_bytes());

            let mut out = Vec::with_capacity(header.len() + icmp.len());
            out.extend_from_slice(&header);
            out.extend_from_slice(&icmp);
            Ok(out)
        }
        6 => {
            if orig.len() < IPV6_HEADER_LEN {
                return Err(Error::PacketTooShort("IPv6 packet too short"));
            }
            // 1232 = MIN_MTU(1280) - IPv6 header(40) - ICMPv6 header(8): the
            // most quoted data that keeps the reply within the min IPv6 MTU.
            let quote_len = orig.len().min(1232);
            let mut icmp = Vec::with_capacity(8 + quote_len);
            icmp.extend_from_slice(&[2, 0, 0, 0]);
            icmp.extend_from_slice(&mtu.to_be_bytes());
            icmp.extend_from_slice(&orig[..quote_len]);

            let mut psh = [0u8; 40];
            psh[0..16].copy_from_slice(&orig[24..40]);
            psh[16..32].copy_from_slice(&orig[8..24]);
            psh[32..36].copy_from_slice(&(icmp.len() as u32).to_be_bytes());
            psh[39] = IP_PROTO_ICMPV6;
            let mut psh_msg = Vec::with_capacity(40 + icmp.len());
            psh_msg.extend_from_slice(&psh);
            psh_msg.extend_from_slice(&icmp);
            let csum = transmit_checksum(ones_complement_checksum(&psh_msg));
            icmp[2..4].copy_from_slice(&csum.to_be_bytes());

            let mut header = [0u8; IPV6_HEADER_LEN];
            header[0] = 6 << 4;
            header[4..6].copy_from_slice(&(icmp.len() as u16).to_be_bytes());
            header[6] = IP_PROTO_ICMPV6;
            header[7] = 64;
            header[8..24].copy_from_slice(&orig[24..40]);
            header[24..40].copy_from_slice(&orig[8..24]);

            let mut out = Vec::with_capacity(header.len() + icmp.len());
            out.extend_from_slice(&header);
            out.extend_from_slice(&icmp);
            Ok(out)
        }
        v => Err(Error::UnknownIpVersion(v)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Prefix {
    pub addr: IpAddr,
    pub len: u8,
}

impl Prefix {
    pub fn new(addr: IpAddr, len: u8) -> Self {
        Prefix { addr, len }
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        match (self.addr, addr) {
            (IpAddr::V4(net), IpAddr::V4(a)) => {
                let bits = self.len.min(32);
                if bits == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - bits);
                (u32::from(net) & mask) == (u32::from(a) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(a)) => {
                let bits = self.len.min(128);
                let net = u128::from(net);
                let a = u128::from(a);
                if bits == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - bits);
                (net & mask) == (a & mask)
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Route {
    pub start: IpAddr,
    pub end: IpAddr,
    /// Internet protocol number allowed for this range; 0 = all protocols.
    pub proto: u8,
}

impl Route {
    pub fn contains(&self, addr: IpAddr, proto: u8, is_icmp: bool) -> bool {
        match (self.start, self.end, addr) {
            (IpAddr::V4(s), IpAddr::V4(e), IpAddr::V4(a)) => {
                if u32::from(s) > u32::from(a) || u32::from(a) > u32::from(e) {
                    return false;
                }
            }
            (IpAddr::V6(s), IpAddr::V6(e), IpAddr::V6(a)) => {
                if u128::from(s) > u128::from(a) || u128::from(a) > u128::from(e) {
                    return false;
                }
            }
            _ => return false,
        }
        is_icmp || self.proto == 0 || self.proto == proto
    }
}

/// Validate an incoming proxied packet against the tunnel policy, mirroring Go
/// `handleIncomingProxiedPacket`: source against `peers` (when set),
/// destination against assigned addresses first, then advertised local routes.
pub(crate) fn validate_incoming(
    packet: &[u8],
    assigned: &[Prefix],
    routes: &[Route],
    peers: Option<&[Prefix]>,
) -> Result<(), Error> {
    if packet.is_empty() {
        return Err(Error::Empty);
    }
    let version = ip_version(packet);
    let (src, dst, proto) = match version {
        4 => {
            if packet.len() < IPV4_HEADER_LEN {
                return Err(Error::PacketTooShort("malformed datagram: too short"));
            }
            (
                IpAddr::from(<[u8; 4]>::try_from(&packet[12..16]).unwrap()),
                IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).unwrap()),
                packet[9],
            )
        }
        6 => {
            if packet.len() < IPV6_HEADER_LEN {
                return Err(Error::PacketTooShort("malformed datagram: too short"));
            }
            (
                IpAddr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap()),
                IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap()),
                packet[6],
            )
        }
        v => return Err(Error::UnknownIpVersion(v)),
    };

    if let Some(peers) = peers
        && !peers.iter().any(|p| p.contains(src))
    {
        return Err(Error::SourceNotAllowed(src));
    }

    let mut allowed = !assigned.is_empty() && assigned.iter().any(|p| p.contains(dst));
    if !allowed {
        let is_icmp =
            (version == 4 && proto == IP_PROTO_ICMP) || (version == 6 && proto == IP_PROTO_ICMPV6);
        allowed = routes.iter().any(|r| r.contains(dst, proto, is_icmp));
    }
    if !allowed {
        return Err(Error::DestinationNotAllowed { dst, proto });
    }
    Ok(())
}

/// Read one capsule (type varint, length varint, payload) from `rest`,
/// advancing it past the payload. Returns the raw payload slice.
pub(crate) fn read_capsule<'a>(rest: &mut &'a [u8]) -> Result<(u64, &'a [u8]), Error> {
    let (typ, n) = read_varint(rest).ok_or(Error::Truncated)?;
    let after_type = &rest[n..];
    let (len, n) = read_varint(after_type).ok_or(Error::Truncated)?;
    let payload_start = &after_type[n..];
    let len = usize::try_from(len).map_err(|_| Error::Truncated)?;
    if payload_start.len() < len {
        return Err(Error::Truncated);
    }
    *rest = &payload_start[len..];
    Ok((typ, &payload_start[..len]))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AssignedAddress {
    pub request_id: u64,
    pub addr: IpAddr,
    pub prefix_len: u8,
}

fn max_bits(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn parse_record_addr(payload: &[u8], pos: &mut usize) -> Result<AssignedAddress, Error> {
    let (request_id, n) = read_varint(&payload[*pos..]).ok_or(Error::Truncated)?;
    *pos += n;
    let ver = *payload.get(*pos).ok_or(Error::Truncated)?;
    *pos += 1;
    let addr_len = match ver {
        4 => 4,
        6 => 16,
        v => return Err(Error::UnknownIpVersion(v)),
    };
    let bytes = payload.get(*pos..*pos + addr_len).ok_or(Error::Truncated)?;
    *pos += addr_len;
    let addr = match ver {
        4 => IpAddr::from(<[u8; 4]>::try_from(bytes).unwrap()),
        _ => IpAddr::from(<[u8; 16]>::try_from(bytes).unwrap()),
    };
    let prefix_len = *payload.get(*pos).ok_or(Error::Truncated)?;
    *pos += 1;
    let max = max_bits(addr);
    if prefix_len > max {
        return Err(Error::BadPrefixLength {
            bits: prefix_len,
            max,
        });
    }
    let candidate = Prefix::new(addr, prefix_len);
    if candidate.masked() != addr {
        return Err(Error::NonZeroPrefixBits);
    }
    Ok(AssignedAddress {
        request_id,
        addr,
        prefix_len,
    })
}

impl Prefix {
    fn masked(&self) -> IpAddr {
        match self.addr {
            IpAddr::V4(a) => {
                let bits = self.len.min(32);
                let mask = if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits)
                };
                IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask))
            }
            IpAddr::V6(a) => {
                let bits = self.len.min(128);
                let mask = if bits == 0 {
                    0
                } else {
                    u128::MAX << (128 - bits)
                };
                IpAddr::V6(Ipv6Addr::from(u128::from(a) & mask))
            }
        }
    }
}

/// Parse the payload of an ADDRESS_ASSIGN capsule (RFC 9484 §2.2).
pub(crate) fn parse_address_assign(payload: &[u8]) -> Result<Vec<AssignedAddress>, Error> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < payload.len() {
        out.push(parse_record_addr(payload, &mut pos)?);
    }
    Ok(out)
}

/// Encode a full ADDRESS_ASSIGN capsule (type, length, entries). Used by the
/// round-trip tests and client-side assignment replies.
pub(crate) fn encode_address_assign(addrs: &[AssignedAddress]) -> Vec<u8> {
    let mut body = Vec::new();
    for a in addrs {
        put_varint(&mut body, a.request_id);
        match a.addr {
            IpAddr::V4(_) => body.push(4),
            IpAddr::V6(_) => body.push(6),
        }
        match a.addr {
            IpAddr::V4(v) => body.extend_from_slice(&v.octets()),
            IpAddr::V6(v) => body.extend_from_slice(&v.octets()),
        }
        body.push(a.prefix_len);
    }
    let mut out = Vec::new();
    put_varint(&mut out, CAPSULE_ADDRESS_ASSIGN);
    put_varint(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    out
}

/// Parse the payload of a ROUTE_ADVERTISEMENT capsule (RFC 9484 §2.3).
pub(crate) fn parse_route_advertisement(payload: &[u8]) -> Result<Vec<Route>, Error> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < payload.len() {
        let ver = *payload.get(pos).ok_or(Error::Truncated)?;
        pos += 1;
        let addr_len = match ver {
            4 => 4,
            6 => 16,
            v => return Err(Error::UnknownIpVersion(v)),
        };
        let start_bytes = payload.get(pos..pos + addr_len).ok_or(Error::Truncated)?;
        pos += addr_len;
        let end_bytes = payload.get(pos..pos + addr_len).ok_or(Error::Truncated)?;
        pos += addr_len;
        let proto = *payload.get(pos).ok_or(Error::Truncated)?;
        pos += 1;
        let (start, end) = match ver {
            4 => (
                IpAddr::from(<[u8; 4]>::try_from(start_bytes).unwrap()),
                IpAddr::from(<[u8; 4]>::try_from(end_bytes).unwrap()),
            ),
            _ => (
                IpAddr::from(<[u8; 16]>::try_from(start_bytes).unwrap()),
                IpAddr::from(<[u8; 16]>::try_from(end_bytes).unwrap()),
            ),
        };
        if route_start_after_end(start, end) {
            return Err(Error::StartAfterEnd);
        }
        out.push(Route { start, end, proto });
    }
    Ok(out)
}

fn route_start_after_end(start: IpAddr, end: IpAddr) -> bool {
    match (start, end) {
        (IpAddr::V4(s), IpAddr::V4(e)) => u32::from(s) > u32::from(e),
        (IpAddr::V6(s), IpAddr::V6(e)) => u128::from(s) > u128::from(e),
        (s, e) => s > e,
    }
}

/// Encode a full ROUTE_ADVERTISEMENT capsule (type, length, entries).
pub(crate) fn encode_route_advertisement(routes: &[Route]) -> Vec<u8> {
    let mut body = Vec::new();
    for r in routes {
        match r.start {
            IpAddr::V4(_) => body.push(4),
            IpAddr::V6(_) => body.push(6),
        }
        match (r.start, r.end) {
            (IpAddr::V4(s), IpAddr::V4(e)) => {
                body.extend_from_slice(&s.octets());
                body.extend_from_slice(&e.octets());
            }
            (IpAddr::V6(s), IpAddr::V6(e)) => {
                body.extend_from_slice(&s.octets());
                body.extend_from_slice(&e.octets());
            }
            _ => unreachable!("route family mismatch"),
        }
        body.push(r.proto);
    }
    let mut out = Vec::new();
    put_varint(&mut out, CAPSULE_ROUTE_ADVERTISEMENT);
    put_varint(&mut out, body.len() as u64);
    out.extend_from_slice(&body);
    out
}
