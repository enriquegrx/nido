//! Kyoto pure-P2P sync benchmark (phase C2.1).
//!
//! Syncs a watch-only descriptor on signet using ONLY the P2P network (compact
//! block filters via public filter-serving peers) — no full node, no RPC. Times
//! the recovery scan from genesis and reports blocks downloaded, balance and tx
//! count, for the benchmark log (docs/kyoto-sync-benchmarks.md).
//!
//! Usage: kyoto_sync "<multipath descriptor>" [label] [used_scripts]
//! The multipath `<0;1>` descriptor is split into receive (`/0/*`) and change
//! (`/1/*`); any `#checksum` suffix is stripped (BDK recomputes it).

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use bdk_kyoto::builder::{Builder, BuilderExt};
use bdk_kyoto::{HashCheckpoint, Info, Receiver, SyncConfig, UnboundedReceiver, Warning};
use bdk_wallet::bitcoin::Network;
use bdk_wallet::{KeychainKind, Wallet};
use tokio::select;

async fn traces(
    mut info_sub: Receiver<Info>,
    mut warn_sub: UnboundedReceiver<Warning>,
    blocks: Arc<AtomicU64>,
    t0: Instant,
) {
    loop {
        select! {
            info = info_sub.recv() => match info {
                Some(Info::Progress(p)) => tracing::info!(
                    "[{:.1}s] chain_height={} filtros={:.1}%",
                    t0.elapsed().as_secs_f64(), p.chain_height(), p.percentage_complete()
                ),
                Some(Info::BlockReceived(b)) => {
                    blocks.fetch_add(1, Ordering::Relaxed);
                    tracing::info!("[{:.1}s] bloque descargado: {b}", t0.elapsed().as_secs_f64());
                }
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

    let args: Vec<String> = std::env::args().collect();
    let desc = args.get(1).expect("uso: kyoto_sync \"<descriptor>\" [label] [used_scripts]");
    let label = args.get(2).map(String::as_str).unwrap_or("Dx");
    let used_scripts: u32 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(1000);

    // Split the multipath descriptor and drop the checksum (BDK recomputes it).
    // Leak to 'static: Wallet::create holds the descriptor for the builder's
    // lifetime; this is a short-lived benchmark binary so the leak is harmless.
    let base = desc.split('#').next().unwrap();
    let recv: &'static str = Box::leak(base.replace("<0;1>", "0").into_boxed_str());
    let change: &'static str = Box::leak(base.replace("<0;1>", "1").into_boxed_str());

    let network = Network::Signet;
    let mut wallet = Wallet::create(recv, change)
        .network(network)
        .create_wallet_no_persist()?;

    let sync_config =
        SyncConfig::wallet_recovery_sync(HashCheckpoint::from_genesis(network), used_scripts).build();
    // Optional trusted peers via PEERS=ip1,ip2 (signet default P2P port 38333).
    // Used because signet peer discovery is sparse; these are PUBLIC filter-serving
    // signet nodes — Kyoto still does all filter matching and block downloads itself.
    let mut builder = Builder::new(network);
    if let Ok(peers) = std::env::var("PEERS") {
        for p in peers.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let ip: IpAddr = p.parse().map_err(|_| anyhow::anyhow!("PEER invalido: {p}"))?;
            tracing::info!("peer de confianza anadido: {ip}");
            builder = builder.add_peer(bdk_kyoto::TrustedPeer::from_ip(ip));
        }
    }
    let client = builder
        .build_with_wallet(&wallet, sync_config)
        .map_err(|e| anyhow::anyhow!("build_with_wallet: {e:?}"))?;
    let (client, logging, mut update_subscriber) = client.subscribe();

    let blocks = Arc::new(AtomicU64::new(0));
    let t0 = Instant::now();
    {
        let b = blocks.clone();
        tokio::spawn(async move {
            traces(logging.info_subscriber, logging.warning_subscriber, b, t0).await
        });
    }

    tracing::info!("=== {label}: recovery sync desde genesis (signet, used_scripts={used_scripts}) ===");
    let client = client.start();
    let _requester = client.requester();

    let update = update_subscriber.update().await?;
    let elapsed = t0.elapsed();
    wallet.apply_update(update)?;

    tracing::info!("================ RESULTADO {label} ================");
    tracing::info!("tiempo de sync (recovery desde genesis): {:.1}s", elapsed.as_secs_f64());
    tracing::info!("tip local: altura {}", wallet.local_chain().tip().height());
    tracing::info!("bloques descargados (coincidencias de filtro): {}", blocks.load(Ordering::Relaxed));
    tracing::info!("transacciones: {}", wallet.transactions().count());
    tracing::info!("balance: {:#}", wallet.balance().total());
    tracing::info!(
        "ultima direccion revelada ext: {:?} | int: {:?}",
        wallet.derivation_index(KeychainKind::External),
        wallet.derivation_index(KeychainKind::Internal)
    );
    Ok(())
}
