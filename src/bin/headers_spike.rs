//! Two-phase sync prototype: headers first, then filters from a derived height.
//!
//! Phase 1 syncs ONLY block headers from genesis (`headers_only_sync`), so the start
//! height can be derived from the wallet birthday using the validated headers' own
//! timestamps — no hardcoded checkpoint table. Phase 2 calls `rescan_from(h)` so
//! filter headers and filters are fetched only after that height.
//!
//! Usage: headers_spike "<descriptor>" [range]
//! Env:
//!   PEERS=ip1,ip2   = trusted filter-serving peers.
//!   NETWORK=signet  = signet (default) | mainnet | testnet | testnet4 | regtest.
//!   BIRTHDAY=ts     = wallet birthday as unix time, or "now" (default "now").
//!   STATE_FILE=path = write the final ChangeSet here to measure its size.

use std::env;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use anyhow::{Result, anyhow};
use bdk_kyoto::builder::{Builder, BuilderExt};
use bdk_kyoto::{HashCheckpoint, Info, Receiver, Requester, SyncConfig, Warning};
use bdk_wallet::Wallet;
use bdk_wallet::bitcoin::Network;
use tokio::select;

/// Block timestamps may be off by a couple of hours; Core uses the same window
/// when rescanning from a timestamp.
const TIMESTAMP_WINDOW_SECS: i64 = 2 * 60 * 60;
/// "now" starts a few blocks behind the tip, in case a payment landed just before.
const NOW_DEPTH: u32 = 6;

#[derive(Default)]
struct Counters {
    in_phase2: AtomicBool,
    filters_phase1: AtomicU64,
    filters_phase2: AtomicU64,
    min_filter_phase2: AtomicU64,
    blocks: AtomicU64,
}

async fn traces(mut info_sub: Receiver<Info>, mut warn_sub: Receiver<Warning>, c: Arc<Counters>) {
    loop {
        select! {
            info = info_sub.recv() => match info {
                Some(Info::FilterAdded(h)) => {
                    if c.in_phase2.load(Ordering::Relaxed) {
                        c.filters_phase2.fetch_add(1, Ordering::Relaxed);
                        c.min_filter_phase2.fetch_min(h as u64, Ordering::Relaxed);
                    } else {
                        c.filters_phase1.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Some(Info::BlockReceived(_)) => { c.blocks.fetch_add(1, Ordering::Relaxed); }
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

/// Lowest height a script type can have funds at: it did not exist before activation.
/// Only mainnet has meaningful activation heights; test networks start with both active.
fn script_floor(desc: &str, network: Network) -> u32 {
    if network != Network::Bitcoin {
        return 0;
    }
    let d = desc.trim_start();
    if d.starts_with("tr(") {
        709_632
    } else if d.starts_with("wpkh(")
        || d.starts_with("wsh(")
        || d.starts_with("sh(wpkh(")
        || d.starts_with("sh(wsh(")
    {
        481_824
    } else {
        0
    }
}

/// Blocks kept near the tip when thinning, so a shallow reorg still finds a common point.
const TIP_KEEP: u32 = 10;

/// Keep only the checkpoints the wallet needs: genesis, the blocks its transactions
/// are anchored in, and the last few blocks. A header-chain update otherwise carries
/// one checkpoint per header (hundreds of thousands), which bloats the wallet's local
/// chain and its persisted ChangeSet.
fn thin_update(mut update: bdk_wallet::Update) -> Result<bdk_wallet::Update> {
    let Some(cp) = update.chain.take() else {
        return Ok(update);
    };
    let tip = cp.height();
    let anchors: std::collections::BTreeSet<u32> = update
        .tx_update
        .anchors
        .iter()
        .map(|(a, _)| a.block_id.height)
        .collect();
    let keep = cp
        .iter()
        .filter(|c| c.height() == 0 || c.height() + TIP_KEEP > tip || anchors.contains(&c.height()))
        .map(|c| c.block_id())
        .collect::<Vec<_>>();
    let thin = bdk_wallet::chain::CheckPoint::from_block_ids(keep.into_iter().rev())
        .map_err(|_| anyhow!("no se pudo adelgazar la cadena"))?;
    update.chain = Some(thin);
    Ok(update)
}

/// Highest height whose header time is <= `target`, by binary search over the
/// synced header chain. Header times are not strictly monotonic; the timestamp
/// window applied by the caller absorbs that.
async fn height_at_or_before(req: &Requester, tip: u32, target: i64) -> Result<u32> {
    let time_at = |h: u32| async move {
        req.get_header(h)
            .await
            .map_err(|e| anyhow!("get_header({h}): {e:?}"))?
            .map(|ih| ih.header.time as i64)
            .ok_or_else(|| anyhow!("no header at {h}"))
    };
    // The header chain starts strictly after the genesis checkpoint, so height 0 is
    // not retrievable: search from 1 and fall back to 0 if even block 1 is too late.
    if time_at(1).await? > target {
        return Ok(0);
    }
    let (mut lo, mut hi) = (1u32, tip);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        if time_at(mid).await? <= target {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Ok(lo)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_target(false).init();

    let args: Vec<String> = env::args().collect();
    let desc = args
        .get(1)
        .expect("uso: headers_spike \"<descriptor>\" [range]");
    let range: u32 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1000);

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
    let birthday = env::var("BIRTHDAY").unwrap_or_else(|_| "now".to_string());

    let mut wallet = Wallet::create(recv, change)
        .network(network)
        .lookahead(range)
        .create_wallet_no_persist()?;

    let mut builder = Builder::new(network);
    if let Ok(peers) = env::var("PEERS") {
        for p in peers.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let ip: IpAddr = p.parse().map_err(|_| anyhow!("PEER invalido: {p}"))?;
            builder = builder.add_peer(bdk_kyoto::TrustedPeer::from_ip(ip));
        }
    }
    // Open question 2: does build_with_wallet keep this flag in Recovery mode?
    let builder = builder.headers_only_sync();
    let client = builder
        .build_with_wallet(
            &wallet,
            SyncConfig::wallet_recovery_sync(HashCheckpoint::from_genesis(network)).build(),
        )
        .map_err(|e| anyhow!("build_with_wallet: {e:?}"))?;
    let (client, logging, mut update_subscriber) = client.subscribe();

    let c = Arc::new(Counters {
        min_filter_phase2: AtomicU64::new(u64::MAX),
        ..Default::default()
    });
    {
        let c = c.clone();
        tokio::spawn(async move {
            traces(logging.info_subscriber, logging.warning_subscriber, c).await
        });
    }
    let client = client.start();
    let requester = client.requester();

    // ---- Phase 1: headers only ----
    let t0 = Instant::now();
    let u1 = update_subscriber.update().await?;
    let t1 = t0.elapsed();
    let cp1 = u1
        .chain
        .clone()
        .ok_or_else(|| anyhow!("update sin cadena"))?;
    let tip = cp1.height();
    let cp1_len = cp1.iter().count();
    let txs1 = u1.tx_update.txs.len();
    // Not applied: it carries no transactions, only the whole header chain.
    drop(u1);
    tracing::info!(
        "FASE 1: {:.1}s | tip {tip} | filtros bajados {} | checkpoints en la update {cp1_len} | txs {txs1}",
        t1.as_secs_f64(),
        c.filters_phase1.load(Ordering::Relaxed)
    );

    // ---- Derive the start height ----
    let floor = script_floor(recv, network);
    let start = if birthday == "now" {
        tip.saturating_sub(NOW_DEPTH)
    } else {
        let ts: i64 = birthday
            .parse()
            .map_err(|_| anyhow!("BIRTHDAY invalido: {birthday}"))?;
        let h = height_at_or_before(&requester, tip, ts - TIMESTAMP_WINDOW_SECS).await?;
        h.max(floor)
    };
    let start_time = requester
        .get_header(start)
        .await
        .map_err(|e| anyhow!("get_header: {e:?}"))?
        .map(|ih| ih.header.time)
        .unwrap_or(0);
    tracing::info!(
        "birthday={birthday} suelo={floor} -> altura de inicio {start} (hora de su cabecera {start_time})"
    );

    // ---- Phase 2: filters after the derived height ----
    c.in_phase2.store(true, Ordering::Relaxed);
    let t2 = Instant::now();
    requester
        .rescan_from(start.saturating_sub(1))
        .map_err(|e| anyhow!("rescan_from: {e:?}"))?;
    let u2 = update_subscriber.update().await?;
    let t2 = t2.elapsed();
    let full_len = u2.chain.as_ref().map(|c| c.iter().count()).unwrap_or(0);
    let u2 = thin_update(u2)?;
    let thin_len = u2.chain.as_ref().map(|c| c.iter().count()).unwrap_or(0);
    tracing::info!("cadena de la update: {full_len} checkpoints -> {thin_len} tras adelgazar");
    wallet.apply_update(u2)?;

    let min_f = c.min_filter_phase2.load(Ordering::Relaxed);
    tracing::info!("================ RESULTADO ================");
    tracing::info!(
        "FASE 2: {:.1}s | filtros {} (el más bajo: {}) | bloques {}",
        t2.as_secs_f64(),
        c.filters_phase2.load(Ordering::Relaxed),
        if min_f == u64::MAX {
            "ninguno".to_string()
        } else {
            min_f.to_string()
        },
        c.blocks.load(Ordering::Relaxed)
    );
    tracing::info!(
        "transacciones: {} | balance: {} sats | checkpoints en la cadena local: {}",
        wallet.transactions().count(),
        wallet.balance().total().to_sat(),
        wallet.local_chain().iter_checkpoints().count()
    );
    if let Ok(sf) = env::var("STATE_FILE")
        && let Some(cs) = wallet.take_staged()
    {
        let json = serde_json::to_string(&cs)?;
        std::fs::write(&sf, &json)?;
        tracing::info!("ChangeSet: {} bytes en {sf}", json.len());
    }
    let _ = requester.shutdown();
    Ok(())
}
