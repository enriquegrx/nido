//! Kyoto + BDK sync engine (phase C2.2).
//!
//! Wraps a `bdk_wallet::Wallet` synced over the P2P network with compact block
//! filters (`bdk_kyoto`). The sync runs in a background task behind a shared lock;
//! the RPC server reads wallet state (tip, scanning status, transactions, balance)
//! to answer Cormorant, and broadcasts via the Kyoto requester. No full node.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use bdk_kyoto::builder::{Builder, BuilderExt};
use bdk_kyoto::{HashCheckpoint, Info, Requester, SyncConfig};
use bdk_wallet::bitcoin::{consensus, Address, BlockHash, Network, ScriptBuf, Transaction, Txid};
use bdk_wallet::chain::ChainPosition;
use bdk_wallet::{KeychainKind, Wallet};
use bip157::GossipMonitorRequestBuilder;
use tokio::sync::Mutex;

/// Addresses per keychain whose scripts we watch for unconfirmed (mempool) payments.
const GOSSIP_LOOKAHEAD: usize = 100;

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

/// A mempool entry as Cormorant's `getmempoolentry` needs it (fields it consumes).
pub struct MempoolEntry {
    pub vsize: u64,
    pub weight: u64,
    pub fee_sat: u64,
    pub rbf: bool,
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

        // Scripts to watch for unconfirmed (mempool) payments via gossip (C3):
        // the first GOSSIP_LOOKAHEAD addresses of each keychain.
        let mut gossip_spks: Vec<ScriptBuf> = Vec::new();
        for kc in [KeychainKind::External, KeychainKind::Internal] {
            gossip_spks.extend(
                wallet
                    .unbounded_spk_iter(kc)
                    .take(GOSSIP_LOOKAHEAD)
                    .map(|(_, spk)| spk),
            );
        }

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

        // Mempool listener (C3): subscribe to transaction gossip and insert any
        // unconfirmed tx paying our scripts, so Cormorant sees it before a block.
        // `apply_unconfirmed_txs` filters out irrelevant txs, so stray gossip is safe.
        {
            let w = wallet.clone();
            let req = requester.clone();
            let gossip_req =
                GossipMonitorRequestBuilder::from_expected_output_scripts(gossip_spks).build();
            tokio::spawn(async move {
                match req.subscribe_to_gossip(gossip_req).await {
                    Ok(Some(mut rx)) => {
                        while let Some(tx) = rx.recv().await {
                            let seen = now_unix();
                            let mut g = w.lock().await;
                            g.apply_unconfirmed_txs(vec![(tx, seen)]);
                        }
                    }
                    // None: gossip already has a subscriber. Err: peers won't gossip.
                    _ => {}
                }
            });
        }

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

    /// Txids of transactions not yet confirmed (our mempool view), for getrawmempool.
    pub async fn unconfirmed_txids(&self) -> Vec<Txid> {
        let w = self.wallet.lock().await;
        w.transactions()
            .filter(|wtx| !matches!(&wtx.chain_position, ChainPosition::Confirmed { .. }))
            .map(|wtx| wtx.tx_node.txid)
            .collect()
    }

    /// Record a transaction as unconfirmed if it is relevant to this wallet.
    /// Irrelevant txs are filtered out by BDK, so calling on every engine is safe.
    pub async fn track_unconfirmed(&self, tx: Transaction) {
        let mut g = self.wallet.lock().await;
        g.apply_unconfirmed_txs(vec![(tx, now_unix())]);
    }

    /// Mempool entry for `txid` if it is in this wallet and unconfirmed, else None.
    pub async fn mempool_entry(&self, txid: Txid) -> Option<MempoolEntry> {
        let w = self.wallet.lock().await;
        let wtx = w.get_tx(txid)?;
        if matches!(&wtx.chain_position, ChainPosition::Confirmed { .. }) {
            return None;
        }
        let tx = wtx.tx_node.tx.as_ref();
        // Fee is known only when the inputs are ours (our own send); 0 otherwise.
        let fee_sat = w.calculate_fee(tx).map(|a| a.to_sat()).unwrap_or(0);
        // RBF-signaling if any input sequence is below 0xfffffffe (BIP125).
        let rbf = tx
            .input
            .iter()
            .any(|i| i.sequence.to_consensus_u32() < 0xffff_fffe);
        Some(MempoolEntry {
            vsize: tx.vsize() as u64,
            weight: tx.weight().to_wu(),
            fee_sat,
            rbf,
        })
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

/// Current UNIX time in seconds, used as `last_seen` when inserting mempool txs.
fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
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
