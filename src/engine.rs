//! Kyoto + BDK sync engine (phase C2.2).
//!
//! Wraps a `bdk_wallet::Wallet` synced over the P2P network with compact block
//! filters (`bdk_kyoto`). The sync runs in a background task behind a shared lock;
//! the RPC server reads wallet state (tip, scanning status, transactions, balance)
//! to answer Cormorant, and broadcasts via the Kyoto requester. No full node.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, Result};
use bdk_kyoto::builder::{Builder, BuilderExt};
use bdk_kyoto::{HashCheckpoint, Info, Requester, SyncConfig};
use bdk_wallet::bitcoin::{consensus, Address, BlockHash, Network, Transaction, Txid};
use bdk_wallet::chain::ChainPosition;
use bdk_wallet::Wallet;
use tokio::sync::Mutex;

/// One transaction as Cormorant's `listsinceblock`/`gettransaction` need it.
pub struct TxInfo {
    pub txid: Txid,
    pub height: Option<u32>,
    pub blockhash: Option<BlockHash>,
    pub confirmations: i64,
    pub amount_btc: f64, // net to the wallet (received - sent), signed
    pub category: &'static str, // "receive" or "send"
    pub address: Option<String>,
    pub parent_descs: Vec<String>,
    pub hex: String,
}

pub struct Engine {
    wallet: Arc<Mutex<Wallet>>,
    requester: Requester,
    network: Network,
    external: String,
    filters_done: Arc<AtomicBool>,
    update_applied: Arc<AtomicBool>,
    progress_milli: Arc<AtomicU64>, // percentage * 1000
    started: Instant,
}

impl Engine {
    /// Build the wallet from the external/change descriptors and start syncing
    /// from `start_cp` (a birthday checkpoint, or genesis) with the given scan range.
    pub fn start(
        external: &str,
        change: &str,
        network: Network,
        start_cp: HashCheckpoint,
        range: u32,
        peers: &[IpAddr],
    ) -> Result<Engine> {
        let ext: &'static str = Box::leak(external.to_string().into_boxed_str());
        let chg: &'static str = Box::leak(change.to_string().into_boxed_str());
        let wallet = Wallet::create(ext, chg)
            .network(network)
            .create_wallet_no_persist()?;

        let mut builder = Builder::new(network);
        for ip in peers {
            builder = builder.add_peer(bdk_kyoto::TrustedPeer::from_ip(*ip));
        }
        let client = builder
            .build_with_wallet(&wallet, SyncConfig::wallet_recovery_sync(start_cp, range).build())
            .map_err(|e| anyhow!("build_with_wallet: {e:?}"))?;
        let (client, logging, mut update_subscriber) = client.subscribe();

        let filters_done = Arc::new(AtomicBool::new(false));
        let update_applied = Arc::new(AtomicBool::new(false));
        let progress_milli = Arc::new(AtomicU64::new(0));
        let wallet = Arc::new(Mutex::new(wallet));

        // Progress task: track filter %, and mark filters_done at 100%.
        {
            let progress = progress_milli.clone();
            let filters_done = filters_done.clone();
            let mut info_sub = logging.info_subscriber;
            tokio::spawn(async move {
                while let Some(info) = info_sub.recv().await {
                    if let Info::Progress(p) = info {
                        let pct = p.percentage_complete();
                        progress.store((pct * 1000.0) as u64, Ordering::Relaxed);
                        if pct >= 100.0 {
                            filters_done.store(true, Ordering::Relaxed);
                        }
                    }
                }
            });
        }

        let client = client.start();
        let requester = client.requester();

        // Update task: apply each update and record that at least one landed.
        {
            let w = wallet.clone();
            let update_applied = update_applied.clone();
            tokio::spawn(async move {
                loop {
                    match update_subscriber.update().await {
                        Ok(update) => {
                            {
                                let mut g = w.lock().await;
                                let _ = g.apply_update(update);
                            }
                            update_applied.store(true, Ordering::Relaxed);
                        }
                        Err(_) => break,
                    }
                }
            });
        }

        Ok(Engine {
            wallet,
            requester,
            network,
            external: external.to_string(),
            filters_done,
            update_applied,
            progress_milli,
            started: Instant::now(),
        })
    }

    pub fn external(&self) -> &str {
        &self.external
    }

    /// Synced once the filter scan reached 100% AND at least one update landed.
    /// Deriving from both flags avoids the race where the completing (possibly
    /// empty) update and the 100% progress event arrive in either order.
    pub fn is_synced(&self) -> bool {
        self.filters_done.load(Ordering::Relaxed) && self.update_applied.load(Ordering::Relaxed)
    }

    pub fn progress(&self) -> f64 {
        self.progress_milli.load(Ordering::Relaxed) as f64 / 1000.0
    }

    pub fn elapsed_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    pub async fn tip(&self) -> (u32, BlockHash) {
        let w = self.wallet.lock().await;
        let cp = w.latest_checkpoint();
        (cp.height(), cp.hash())
    }

    pub async fn balance_sat(&self) -> u64 {
        self.wallet.lock().await.balance().total().to_sat()
    }

    /// Block hash at `height` if it is in the wallet's local chain, else None.
    pub async fn block_hash(&self, height: u32) -> Option<BlockHash> {
        let w = self.wallet.lock().await;
        w.local_chain().get(height).map(|cp| cp.hash())
    }

    /// All wallet transactions mapped to Cormorant's shape.
    pub async fn transactions(&self) -> Vec<TxInfo> {
        let w = self.wallet.lock().await;
        let tip = w.latest_checkpoint().height();
        let mut out = Vec::new();
        for wtx in w.transactions() {
            let tx = wtx.tx_node.tx.as_ref();
            out.push(tx_to_info(&w, tx, &wtx.chain_position, tip));
        }
        out
    }

    pub async fn transaction(&self, txid: Txid) -> Option<TxInfo> {
        let w = self.wallet.lock().await;
        let tip = w.latest_checkpoint().height();
        w.get_tx(txid)
            .map(|wtx| tx_to_info(&w, wtx.tx_node.tx.as_ref(), &wtx.chain_position, tip))
    }

    pub async fn broadcast(&self, tx: Transaction) -> Result<Txid> {
        let txid = tx.compute_txid();
        self.requester
            .submit_package(tx)
            .await
            .map_err(|e| anyhow!("submit_package: {e:?}"))?;
        Ok(txid)
    }

    /// Real block header for a hash, from Kyoto's synced header chain.
    pub async fn get_header(
        &self,
        hash: BlockHash,
    ) -> Option<(u32, bdk_wallet::bitcoin::block::Header)> {
        let height = self.requester.height_of_hash(hash).await.ok().flatten()?;
        let indexed = self.requester.get_header(height).await.ok().flatten()?;
        Some((height, indexed.header))
    }
}

fn tx_to_info(
    wallet: &Wallet,
    tx: &Transaction,
    pos: &ChainPosition<impl AnchorHeight>,
    tip: u32,
) -> TxInfo {
    let txid = tx.compute_txid();
    let (sent, received) = wallet.sent_and_received(tx);
    let net = received.to_sat() as i64 - sent.to_sat() as i64;
    let category = if net >= 0 { "receive" } else { "send" };

    // Address + parent descriptor: first output whose script is ours.
    let mut address = None;
    let mut parent_descs = Vec::new();
    for out in &tx.output {
        if wallet.is_mine(out.script_pubkey.clone()) {
            if address.is_none() {
                address = Address::from_script(&out.script_pubkey, wallet.network())
                    .ok()
                    .map(|a| a.to_string());
            }
            if let Some((kc, _)) = wallet.derivation_of_spk(out.script_pubkey.clone()) {
                let d = wallet.public_descriptor(kc).to_string();
                if !parent_descs.contains(&d) {
                    parent_descs.push(d);
                }
            }
        }
    }

    let (height, blockhash, confirmations) = match pos {
        ChainPosition::Confirmed { anchor, .. } => {
            let h = anchor.anchor_height();
            let bh = anchor.anchor_hash();
            (Some(h), Some(bh), (tip as i64 - h as i64 + 1).max(0))
        }
        _ => (None, None, 0),
    };

    TxInfo {
        txid,
        height,
        blockhash,
        confirmations,
        amount_btc: net as f64 / 100_000_000.0,
        category,
        address,
        parent_descs,
        hex: consensus::encode::serialize_hex(tx),
    }
}

/// Minimal trait so tx_to_info works over BDK's anchor type without naming it.
pub trait AnchorHeight {
    fn anchor_height(&self) -> u32;
    fn anchor_hash(&self) -> BlockHash;
}

impl AnchorHeight for bdk_wallet::chain::ConfirmationBlockTime {
    fn anchor_height(&self) -> u32 {
        self.block_id.height
    }
    fn anchor_hash(&self) -> BlockHash {
        self.block_id.hash
    }
}
