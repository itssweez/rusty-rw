//! UDP over TCP (sing `uot`) framing for Shadowsocks.
//!
//! Version 2 opens the tunnel to a reserved magic address, writes
//! `[is_connect][addr type][addr][port]` and then exchanges bare datagrams;
//! version 1 (legacy) sends datagrams without a request header.

use std::io;

use crate::inbound::Target;

/// uot v2 magic destination (version 0/2).
pub(crate) const UOT_MAGIC: &str = "sp.v2.udp-over-tcp.arpa";
/// uot v1 (legacy) magic destination.
pub(crate) const UOT_LEGACY_MAGIC: &str = "sp.udp-over-tcp.arpa";
/// uot v2, the version the reference defaults to.
pub(crate) const UOT_DEFAULT_VERSION: u8 = 2;

pub(crate) fn version(value: Option<&serde_json::Value>, at: &str) -> anyhow::Result<Option<u8>> {
    let Some(value) = value.filter(|v| **v == true || v["enabled"] == true) else {
        return Ok(None);
    };
    match &value["version"] {
        serde_json::Value::Null => Ok(Some(UOT_DEFAULT_VERSION)),
        version if version == 0 || version == 2 => Ok(Some(UOT_DEFAULT_VERSION)),
        version if version == 1 => Ok(Some(1)),
        version => anyhow::bail!("{at}: unknown udp over tcp protocol version: {version}"),
    }
}

/// Legacy UoT and v2 packet mode carry this address on every datagram.
pub(crate) fn put_target(out: &mut Vec<u8>, target: &Target) -> io::Result<()> {
    let at = out.len();
    super::packet::put_addr_port(out, target)?;
    out[at] = match target {
        Target::Ip(addr) => u8::from(addr.is_ipv6()),
        Target::Domain(..) => 2,
    };
    Ok(())
}
