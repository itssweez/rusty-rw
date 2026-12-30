//! sing UoT over the encrypted Shadowsocks byte stream. A Shadowsocks record
//! may contain several datagrams or just part of one.
use std::io;

use tokio::net::UdpSocket;
use tokio::time::Instant;

use super::{Shadowsocks, SsReader};
use crate::inbound::{AnyRead, Target};
use crate::outbound::{
    packet::{udp_bridge_timeout, wait_bridge_idle},
    proxy::encode_target,
    quic::udp_loopback_pair,
    uot::{UOT_LEGACY_MAGIC, UOT_MAGIC, put_target},
};

pub(super) async fn connect(
    client: &Shadowsocks,
    target: &Target,
    version: u8,
) -> io::Result<UdpSocket> {
    let (magic, mut frame) = match version {
        1 => {
            // Legacy AddrParser uses tags 0/1/2 without the is_connect byte.
            let mut addr = Vec::new();
            put_target(&mut addr, target)?;
            (UOT_LEGACY_MAGIC, addr)
        }
        2 => {
            // v2 uses a SOCKS address in the one-time connect request.
            let mut addr = encode_target(target)?;
            addr.insert(0, 1);
            (UOT_MAGIC, addr)
        }
        _ => return Err(io::Error::other("unsupported Shadowsocks UoT version")),
    };
    let (mut reader, mut writer) = client.connect(&Target::Domain(magic.into(), 0)).await?;
    let (local, peer) = udp_loopback_pair().await?;
    let timeout = udp_bridge_timeout();
    tokio::spawn(async move {
        let (activity, idle) = tokio::sync::watch::channel(Instant::now());
        let upload = async {
            let len_at = frame.len();
            let payload = len_at + 2;
            let mut start = 0;
            frame.resize(payload + u16::MAX as usize, 0);
            while let Ok(n) = peer.recv(&mut frame[payload..]).await {
                activity.send_replace(Instant::now());
                frame[len_at..payload].copy_from_slice(&(n as u16).to_be_bytes());
                if writer
                    .write_chunk(&frame[start..payload + n])
                    .await
                    .is_err()
                {
                    break;
                }
                if version == 2 {
                    start = len_at;
                }
            }
        };
        let download = async {
            let mut buf = vec![0; u16::MAX as usize];
            while let Ok(n) = read_packet(&mut reader, version, &mut buf).await {
                activity.send_replace(Instant::now());
                if peer.send(&buf[..n]).await.is_err() {
                    break;
                }
            }
        };
        tokio::select! {
            _ = upload => {},
            _ = download => {},
            _ = wait_bridge_idle(idle, timeout) => {}
        }
    });
    Ok(local)
}

async fn read_exact(reader: &mut SsReader<AnyRead>, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = reader.read(buf).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buf = &mut buf[n..];
    }
    Ok(())
}

async fn read_packet(
    reader: &mut SsReader<AnyRead>,
    version: u8,
    buf: &mut [u8],
) -> io::Result<usize> {
    if version == 1 {
        read_exact(reader, &mut buf[..1]).await?;
        let addr_len = match buf[0] {
            0 => 4,
            1 => 16,
            2 => {
                read_exact(reader, &mut buf[..1]).await?;
                usize::from(buf[0])
            }
            _ => return Err(io::Error::other("invalid UoT address type")),
        };
        read_exact(reader, &mut buf[..addr_len + 2]).await?;
    }
    let mut len = [0; 2];
    read_exact(reader, &mut len).await?;
    let n = usize::from(u16::from_be_bytes(len));
    read_exact(reader, &mut buf[..n]).await?;
    Ok(n)
}
