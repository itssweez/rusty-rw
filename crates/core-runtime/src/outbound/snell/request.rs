//! snell request/reply and address codecs (reference `request.go` +
//! `address.go`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::inbound::Target;

pub(crate) const REQUEST_VERSION: u8 = 0x01;
pub(crate) const CMD_PING: u8 = 0x00;
pub(crate) const CMD_CONNECT: u8 = 0x01;
pub(crate) const CMD_CONNECT_V2: u8 = 0x05;
pub(crate) const CMD_UDP: u8 = 0x06;

pub(crate) const REPLY_TUNNEL: u8 = 0x00;
pub(crate) const REPLY_ERROR: u8 = 0x02;

pub(crate) const UDP_FORWARD: u8 = 0x01;
pub(crate) const ADDRESS_TYPE_IPV4: u8 = 0x04;
pub(crate) const ADDRESS_TYPE_IPV6: u8 = 0x06;

fn socks_string(out: &mut Vec<u8>, value: &[u8]) -> io::Result<()> {
    let len = u8::try_from(value.len()).map_err(|_| io::Error::other("snell: host too long"))?;
    out.push(len);
    out.extend_from_slice(value);
    Ok(())
}

fn read_socks_string(buf: &[u8], pos: &mut usize) -> io::Result<Vec<u8>> {
    let len = *buf
        .get(*pos)
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "snell: short socks string"))?
        as usize;
    *pos += 1;
    let end = pos
        .checked_add(len)
        .filter(|end| *end <= buf.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "snell: short socks string"))?;
    let value = buf[*pos..end].to_vec();
    *pos = end;
    Ok(value)
}

/// CONNECT destinations are host strings even for literal IPs (reference
/// `WriteConnectAddress`).
fn target_host(target: &Target) -> String {
    match target {
        Target::Domain(host, _) => host.clone(),
        Target::Ip(addr) => addr.ip().to_string(),
    }
}

fn target_port(target: &Target) -> u16 {
    match target {
        Target::Domain(_, port) => *port,
        Target::Ip(addr) => addr.port(),
    }
}

/// `[0x01][cmd][id len][id][connect address?]` (reference `Request.Write`).
pub(crate) fn write_request(
    cmd: u8,
    client_id: &[u8],
    target: Option<&Target>,
) -> io::Result<Vec<u8>> {
    let id_len =
        u8::try_from(client_id.len()).map_err(|_| io::Error::other("snell: client id too long"))?;
    let mut out = Vec::with_capacity(3 + client_id.len() + 32);
    out.push(REQUEST_VERSION);
    out.push(cmd);
    out.push(id_len);
    out.extend_from_slice(client_id);
    match cmd {
        CMD_CONNECT | CMD_CONNECT_V2 => {
            let target = target.ok_or_else(|| io::Error::other("snell: missing destination"))?;
            socks_string(&mut out, target_host(target).as_bytes())?;
            out.extend_from_slice(&target_port(target).to_be_bytes());
        }
        CMD_PING | CMD_UDP => {}
        other => {
            return Err(io::Error::other(format!(
                "snell: unsupported command {other}"
            )));
        }
    }
    Ok(out)
}

/// Reply frame: `0x00` tunnel (remainder cached as first payload), `0x02`
/// error (code + socks string message, no trailing data), anything else is an
/// unexpected opcode (reference `reuse.ParseReply`).
pub(crate) fn parse_reply(record: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let (&reply, rest) = record
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "snell: empty reply"))?;
    match reply {
        REPLY_TUNNEL => Ok(if rest.is_empty() {
            None
        } else {
            Some(rest.to_vec())
        }),
        REPLY_ERROR => Err(parse_server_error(rest)),
        other => Err(io::Error::other(format!(
            "snell: unexpected reply opcode {other}"
        ))),
    }
}

/// Reference `ReadServerError`: `[code][socks message]`, trailing data rejected.
fn parse_server_error(rest: &[u8]) -> io::Error {
    let (code, body) = match rest.split_first() {
        Some(v) => v,
        None => return io::Error::other("snell: server error: empty reply"),
    };
    let mut pos = 0usize;
    let message = match read_socks_string(body, &mut pos) {
        Ok(message) => message,
        Err(_) => return io::Error::other("snell: server error: short message"),
    };
    if pos != body.len() {
        return io::Error::other("snell: server error reply has trailing data");
    }
    io::Error::other(format!(
        "snell: server error {code}: {}",
        String::from_utf8_lossy(&message)
    ))
}

/// UDP target address: literal IPs are prefixed with `0x00` + family byte
/// (reference `WriteUDPRequestAddress`).
pub(crate) fn write_udp_request_address(out: &mut Vec<u8>, target: &Target) -> io::Result<()> {
    match target {
        Target::Domain(host, port) => {
            socks_string(out, host.as_bytes())?;
            out.extend_from_slice(&port.to_be_bytes());
        }
        Target::Ip(addr) => {
            out.push(0x00);
            match addr.ip() {
                IpAddr::V4(v4) => {
                    out.push(ADDRESS_TYPE_IPV4);
                    out.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    out.push(ADDRESS_TYPE_IPV6);
                    out.extend_from_slice(&v6.octets());
                }
            }
            out.extend_from_slice(&addr.port().to_be_bytes());
        }
    }
    Ok(())
}

/// UDP response source: `[family][addr][port][payload]` (reference
/// `ReadUDPResponseAddress`); returns the source and the payload offset.
pub(crate) fn read_udp_response_address(buf: &[u8]) -> io::Result<(SocketAddr, usize)> {
    let (&family, rest) = buf
        .split_first()
        .ok_or_else(|| io::Error::other("snell: udp response too short"))?;
    match family {
        ADDRESS_TYPE_IPV4 => {
            if rest.len() < 6 {
                return Err(io::Error::other("snell: udp response too short"));
            }
            let ip = IpAddr::V4(Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]));
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Ok((SocketAddr::new(ip, port), 7))
        }
        ADDRESS_TYPE_IPV6 => {
            if rest.len() < 18 {
                return Err(io::Error::other("snell: udp response too short"));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[..16]);
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Ok((SocketAddr::new(ip, port), 19))
        }
        _ => Err(io::Error::other("snell: udp response address type")),
    }
}
