//! Measure how much disk the compact block filters (BIP158) of a chain take, from genesis
//! to the tip, to size the optional filter store.
//!
//! A bare Kyoto node with no wallet downloads every block header, filter header and filter
//! from genesis. Filters are counted and discarded; nothing is stored. At the end it prints
//! the bytes from each starting height to the tip: genesis, BIP16 (P2SH, 173,805), segwit v0
//! (481,824) and taproot (709,632). Those are mainnet heights: on signet and testnet4 every
//! soft fork is active from the start, so only genesis applies there.
//!
//! Usage: filter_sizes <mainnet|signet|testnet4> <out.csv>
//! Env: PEERS=ip1,ip2 = filter-serving peers to try first.
//!
//! The CSV holds one line per 1,000 heights: height, filters so far, filter bytes so far.

use std::collections::BTreeMap;
use std::env;
use std::io::Write;
use std::net::IpAddr;
use std::time::Instant;

use anyhow::{Result, anyhow};
use bip157::{Builder, Event, Info, Network, TrustedPeer};

/// Heights a wallet scan can start at, by the oldest script type it holds (mainnet).
const STARTS: [(&str, u32); 4] = [
    ("genesis", 0),
    ("bip16 (p2sh)", 173_805),
    ("segwit v0", 481_824),
    ("taproot (segwit v1)", 709_632),
];
/// Bytes a filter header takes (BIP157), and a block header.
const FILTER_HEADER_BYTES: u64 = 32;
const BLOCK_HEADER_BYTES: u64 = 80;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    let args: Vec<String> = env::args().collect();
    let (net, out) = match args.as_slice() {
        [_, net, out] => (net.as_str(), out.as_str()),
        _ => {
            return Err(anyhow!(
                "uso: filter_sizes <mainnet|signet|testnet4> <out.csv>"
            ));
        }
    };
    let network = match net {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "signet" => Network::Signet,
        "testnet4" => Network::Testnet4,
        other => return Err(anyhow!("red no soportada: {other}")),
    };

    let mut builder = Builder::new(network).retry_whitelist();
    for ip in env::var("PEERS")
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.is_empty())
    {
        let ip: IpAddr = ip.parse()?;
        builder = builder.add_peer(TrustedPeer::from_ip(ip));
    }
    let (node, client) = builder.build();
    tokio::spawn(async move { node.run().await });
    let bip157::Client {
        requester,
        mut info_rx,
        mut warn_rx,
        mut event_rx,
    } = client;
    tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(info) = info_rx.recv() => match info {
                    Info::RaceSettled { principal, filters_per_second, .. } => {
                        tracing::info!("peer de filtros: {principal:?} a {filters_per_second} filtros/s")
                    }
                    Info::PrincipalChanged { peer, filters_per_second } => {
                        tracing::info!("nuevo peer de filtros: {peer:?} a {filters_per_second} filtros/s")
                    }
                    _ => {}
                },
                Some(w) = warn_rx.recv() => tracing::debug!("{w}"),
                else => break,
            }
        }
    });

    let mut csv = std::io::BufWriter::new(std::fs::File::create(out)?);
    writeln!(csv, "height,filters,filter_bytes")?;
    let started = Instant::now();
    // Filter bytes below each starting height, recorded when the scan reaches it.
    let mut below: BTreeMap<u32, u64> = BTreeMap::new();
    let (mut count, mut bytes, mut last) = (0u64, 0u64, 0u32);
    while let Some(event) = event_rx.recv().await {
        match event {
            Event::IndexedFilter(filter) => {
                let height = filter.height();
                // Kyoto delivers no filter for genesis: the first one is height 1.
                for (_, start) in STARTS {
                    if height >= start {
                        below.entry(start).or_insert(bytes);
                    }
                }
                count += 1;
                bytes += filter.into_contents().len() as u64;
                last = height;
                if height % 1_000 == 0 {
                    writeln!(csv, "{height},{count},{bytes}")?;
                }
                if height % 50_000 == 0 {
                    tracing::info!(
                        "altura {height}: {count} filtros, {} MB, {} s",
                        bytes / 1_000_000,
                        started.elapsed().as_secs()
                    );
                }
            }
            Event::FiltersSynced(update) => {
                writeln!(csv, "{last},{count},{bytes}")?;
                csv.flush()?;
                let tip = update.tip.height;
                println!(
                    "red {net}, tip {tip}, {count} filtros en {} s",
                    started.elapsed().as_secs()
                );
                println!(
                    "desde | altura | bloques | filtros (MB) | cab. filtros (MB) | cab. bloques (MB) | total (MB)"
                );
                for (name, start) in STARTS {
                    // Every soft fork is active from genesis on the test networks.
                    if start > 0 && network != Network::Bitcoin {
                        continue;
                    }
                    let Some(&before) = below.get(&start) else {
                        continue;
                    };
                    let blocks = (tip - start + 1) as u64;
                    let f = bytes - before;
                    let fh = blocks * FILTER_HEADER_BYTES;
                    let bh = blocks * BLOCK_HEADER_BYTES;
                    let mb = |b: u64| b as f64 / 1e6;
                    println!(
                        "{name} | {start} | {blocks} | {:.1} | {:.1} | {:.1} | {:.1}",
                        mb(f),
                        mb(fh),
                        mb(bh),
                        mb(f + fh + bh)
                    );
                }
                let _ = requester.shutdown();
                return Ok(());
            }
            Event::ChainUpdate(_) => {}
        }
    }
    Err(anyhow!(
        "el nodo se detuvo antes de sincronizar los filtros"
    ))
}
