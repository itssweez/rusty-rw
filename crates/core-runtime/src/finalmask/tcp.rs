mod sudoku;

use super::{Item, sudoku::Sudoku};
use crate::inbound::AnyStream;
use crate::outbound::{freedom::Fragment, transport::xmux::IntRange};
use crate::panel::fields;
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Sequence = Vec<(Item, IntRange)>;

#[derive(PartialEq)]
enum Layer {
    Fragment(Fragment),
    Sudoku(Sudoku),
    Header {
        clients: Vec<Sequence>,
        servers: Vec<Sequence>,
    },
}

#[derive(PartialEq)]
pub(crate) struct TcpMask(Vec<Layer>);

impl std::fmt::Debug for TcpMask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpMask")
            .field("layers", &self.0.len())
            .finish()
    }
}

fn sequences(value: Option<&Value>, at: &str) -> Result<Vec<Sequence>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    value
        .as_array()
        .with_context(|| format!("{at}: expected sequences"))?
        .iter()
        .map(|sequence| {
            sequence
                .as_array()
                .with_context(|| format!("{at}: expected items"))?
                .iter()
                .map(|item| {
                    fields(item, &["type", "packet", "rand", "randRange", "delay"], at)?;
                    let delay = IntRange::parse(&item["delay"], at)?;
                    ensure!(delay.1 <= i32::MAX as u64, "{at}.delay");
                    Ok((Item::parse(item, false, 1460, at)?, delay))
                })
                .collect()
        })
        .collect()
}

impl TcpMask {
    pub(crate) fn parse(value: Option<&Value>) -> Result<Option<Arc<Self>>> {
        let Some(value) = value else { return Ok(None) };
        let list = value.as_array().context("finalmask.tcp")?;
        // Stream layers nest their poll_read and poll_write calls.
        ensure!(list.len() <= 32, "finalmask.tcp: too many layers");
        let mut layers = Vec::with_capacity(list.len());
        for (i, layer) in list.iter().enumerate().rev() {
            let at = &format!("finalmask.tcp[{i}]");
            fields(layer, &["type", "settings"], at)?;
            let v = &layer["settings"];
            layers.push(match layer["type"].as_str() {
                Some(name) if name.eq_ignore_ascii_case("sudoku") => {
                    Layer::Sudoku(Sudoku::parse(v, at)?)
                }
                Some("fragment") => {
                    let mut cfg =
                        fields(v, &["packets", "length", "delay", "maxSplit"], at)?.clone();
                    ensure!(
                        v.get("packets").is_none_or(Value::is_string),
                        "{at}.packets"
                    );
                    let delay = cfg.remove("delay").unwrap_or(0.into());
                    cfg.insert("interval".into(), delay);
                    Layer::Fragment(Fragment::parse(&Value::Object(cfg), at)?)
                }
                Some("header-custom") => {
                    fields(v, &["clients", "servers"], at)?;
                    let clients = sequences(v.get("clients"), at)?;
                    let servers = sequences(v.get("servers"), at)?;
                    ensure!(
                        clients.iter().chain(&servers).any(|s| !s.is_empty()),
                        "{at}: empty handshake"
                    );
                    Layer::Header { clients, servers }
                }
                _ => bail!("{at}.type"),
            });
        }
        Ok(Some(Arc::new(Self(layers))))
    }

    pub(crate) async fn wrap(&self, mut stream: AnyStream, server: bool) -> io::Result<AnyStream> {
        for layer in &self.0 {
            match layer {
                Layer::Fragment(fragment) => stream = fragment.wrap(stream),
                Layer::Sudoku(config) => stream = sudoku::wrap(stream, config, server),
                Layer::Header { clients, servers } => {
                    tokio::time::timeout(Duration::from_secs(10), async {
                        let mut buf = Vec::new();
                        for i in 0..clients.len().max(servers.len()) {
                            for (steps, write) in [(clients, !server), (servers, server)] {
                                let Some(sequence) = steps.get(i) else {
                                    continue;
                                };
                                for (item, delay) in sequence {
                                    buf.resize(item.size(), 0);
                                    if write {
                                        let delay = delay.roll();
                                        if delay > 0 {
                                            tokio::time::sleep(Duration::from_millis(delay)).await;
                                        }
                                        item.write(&mut buf)?;
                                        stream.write_all(&buf).await?;
                                    } else {
                                        stream.read_exact(&mut buf).await?;
                                        if let Item::Bytes(expected) = item
                                            && &buf != expected
                                        {
                                            return Err(io::Error::other(
                                                "FinalMask TCP header mismatch",
                                            ));
                                        }
                                    }
                                }
                                if write {
                                    stream.flush().await?;
                                }
                            }
                        }
                        Ok(())
                    })
                    .await??;
                }
            }
        }
        Ok(stream)
    }
}
