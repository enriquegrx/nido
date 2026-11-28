//! Kyoto pure-P2P sync benchmark (phase C2.1).
//!
//! Syncs a watch-only descriptor on signet using ONLY the P2P network (compact
//! block filters via public filter-serving peers) — no full node, no RPC. Reports
//! time, blocks downloaded, balance, tx heights, for docs/kyoto-sync-benchmarks.md.
//!
//! Usage: kyoto_sync "<multipath descriptor>" [label] [range]
//!   range            = scan range (the wallet lookahead), default 1000.
//! Env:
//!   PEERS=ip1,ip2    = trusted filter-serving peers (signet port 38333).
//!   DERIVE=N         = just print first N addresses per keychain, then exit.
//!   FROM_HEIGHT=h FROM_HASH=hash = recovery checkpoint at a birthday height.
//!   STATE_FILE=path  = persist wallet state; if it exists, RE-SYNC from the last
//!                      checkpoint (steady-state) instead of recovering.

use std::env;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use anyhow::{Result, anyhow};
use bdk_kyoto::builder::{Builder, BuilderExt};
use bdk_kyoto::{HashCheckpoint, Info, Receiver, SyncConfig, Warning};
use bdk_wallet::bitcoin::Network;
use bdk_wallet::chain::ChainPosition;
use bdk_wallet::{KeychainKind, Wallet};
use tokio::select;

async fn traces(
    mut info_sub: Receiver<Info>,
    mut warn_sub: Receiver<Warning>,
    blocks: Arc<AtomicU64>,
    t0: Instant,
) {
    loop {
        select! {
            info = info_sub.recv() => match info {
                Some(Info::FilterAdded(h)) => tracing::info!(
                    "[{:.1}s] filtro añadido hasta altura {}",
                    t0.elapsed().as_secs_f64(), h
                ),
                Some(Info::BlockReceived(_)) => { blocks.fetch_add(1, Ordering::Relaxed); }
                Some(_) => (),
                None => break,
            },
            warn = warn_sub.recv() => match warn {
                Some(w) => tracing::warn!("{w}"),
                None => break,
            },
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_target(false).init();

    let args: Vec<String> = env::args().collect();
    let desc = args
        .get(1)
        .expect("uso: kyoto_sync \"<descriptor>\" [label] [range]");
    let label = args.get(2).map(String::as_str).unwrap_or("Dx");
    let range: u32 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(1000);

    // Multipath `<0;1>` splits into /0 and /1; an already-split (/0/*) descriptor
    // becomes external as-is and change by swapping /0/* -> /1/*.
    let base = desc.split('#').next().unwrap();
    let (recv_s, change_s) = if base.contains("<0;1>") {
        (base.replace("<0;1>", "0"), base.replace("<0;1>", "1"))
    } else {
        (base.to_string(), base.replace("/0/*", "/1/*"))
    };
    let recv: &'static str = Box::leak(recv_s.into_boxed_str());
    let change: &'static str = Box::leak(change_s.into_boxed_str());
    let network = match env::var("NETWORK").as_deref() {
        Ok("regtest") => Network::Regtest,
        Ok("testnet") => Network::Testnet,
        Ok("testnet4") => Network::Testnet4,
        Ok("mainnet") | Ok("bitcoin") => Network::Bitcoin,
        _ => Network::Signet,
    };

    // DERIVE mode: print first N addresses per keychain (no sync) and exit.
    if let Ok(n) = env::var("DERIVE") {
        let n: u32 = n.parse().unwrap_or(10);
        let w = Wallet::create(recv, change)
            .network(network)
            .lookahead(range)
            .create_wallet_no_persist()?;
        for i in 0..n {
            println!(
                "ext {i} {}",
                w.peek_address(KeychainKind::External, i).address
            );
        }
        for i in 0..n {
            println!(
                "int {i} {}",
                w.peek_address(KeychainKind::Internal, i).address
            );
        }
        return Ok(());
    }

    let state_file = env::var("STATE_FILE").ok();
    let resume = state_file
        .as_deref()
        .map(|p| std::path::Path::new(p).exists())
        .unwrap_or(false);

    // Build or load the wallet.
    let mut wallet = if resume {
        let json = std::fs::read_to_string(state_file.as_ref().unwrap())?;
        let cs: bdk_wallet::ChangeSet = serde_json::from_str(&json)?;
        Wallet::load()
            .descriptor(KeychainKind::External, Some(recv))
            .descriptor(KeychainKind::Internal, Some(change))
            .load_wallet_no_persist(cs)?
            .ok_or_else(|| anyhow!("changeset vacio"))?
    } else {
        Wallet::create(recv, change)
            .network(network)
            .lookahead(range)
            .create_wallet_no_persist()?
    };

    // Trusted peers (signet discovery is sparse). Public filter-serving nodes.
    let mut builder = Builder::new(network);
    if let Ok(peers) = env::var("PEERS") {
        for p in peers.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let ip: IpAddr = p.parse().map_err(|_| anyhow!("PEER invalido: {p}"))?;
            builder = builder.add_peer(bdk_kyoto::TrustedPeer::from_ip(ip));
        }
    }

    // SyncConfig<P> has a different type per policy, so build the client inside
    // each branch (build_with_wallet is generic over the policy).
    let client = if resume {
        tracing::info!("=== {label}: RE-SYNC desde ultimo checkpoint ===");
        builder.build_with_wallet(&wallet, SyncConfig::sync_from_last_checkpoint().build())
    } else {
        let cp = match (env::var("FROM_HEIGHT"), env::var("FROM_HASH")) {
            (Ok(h), Ok(hash)) => {
                let h: u32 = h.parse()?;
                tracing::info!("=== {label}: recovery desde altura {h} (range={range}) ===");
                HashCheckpoint::try_from((h, hash.as_str()))
                    .map_err(|e| anyhow!("checkpoint invalido: {e}"))?
            }
            _ => {
                tracing::info!("=== {label}: recovery desde genesis (range={range}) ===");
                HashCheckpoint::from_genesis(network)
            }
        };
        builder.build_with_wallet(&wallet, SyncConfig::wallet_recovery_sync(cp).build())
    }
    .map_err(|e| anyhow!("build_with_wallet: {e:?}"))?;
    let (client, logging, mut update_subscriber) = client.subscribe();

    let blocks = Arc::new(AtomicU64::new(0));
    let t0 = Instant::now();
    {
        let b = blocks.clone();
        tokio::spawn(async move {
            traces(logging.info_subscriber, logging.warning_subscriber, b, t0).await
        });
    }

    let client = client.start();
    let _requester = client.requester();
    let update = update_subscriber.update().await?;
    let elapsed = t0.elapsed();
    wallet.apply_update(update)?;

    let mut heights: Vec<u32> = wallet
        .transactions()
        .filter_map(|tx| match tx.chain_position {
            ChainPosition::Confirmed { anchor, .. } => Some(anchor.block_id.height),
            _ => None,
        })
        .collect();
    heights.sort_unstable();

    tracing::info!("================ RESULTADO {label} ================");
    tracing::info!(
        "tiempo de sync: {:.1}s ({:.2} min)",
        elapsed.as_secs_f64(),
        elapsed.as_secs_f64() / 60.0
    );
    tracing::info!("tip local: altura {}", wallet.local_chain().tip().height());
    tracing::info!("bloques descargados: {}", blocks.load(Ordering::Relaxed));
    tracing::info!(
        "transacciones: {} | alturas: {:?}",
        wallet.transactions().count(),
        heights
    );
    tracing::info!("nacimiento (tx mas antigua): {:?}", heights.first());
    tracing::info!("balance: {:#}", wallet.balance().total());
    tracing::info!(
        "ultima dir revelada ext: {:?} | int: {:?}",
        wallet.derivation_index(KeychainKind::External),
        wallet.derivation_index(KeychainKind::Internal)
    );

    if let Some(sf) = state_file
        && let Some(cs) = wallet.take_staged()
    {
        std::fs::write(&sf, serde_json::to_string(&cs)?)?;
        tracing::info!("estado guardado en {sf}");
    }
    Ok(())
}
