//! Kyoto + BDK sync engine (phase C2.2).
//!
//! Wraps a `bdk_wallet::Wallet` synced over the P2P network with compact block
//! filters (`bdk_kyoto`). The sync runs in a background task behind a shared lock;
//! the RPC server reads wallet state (tip, scanning status, transactions, balance)
//! to answer Cormorant, and broadcasts via the Kyoto requester. No full node.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use bdk_kyoto::builder::{Builder, BuilderExt};
use bdk_kyoto::{HashCheckpoint, Info, Requester, SyncConfig};
use bdk_wallet::bitcoin::hashes::{sha256, Hash};
use bdk_wallet::bitcoin::{consensus, Address, BlockHash, Network, ScriptBuf, Transaction, Txid};
use bdk_wallet::chain::{ChainPosition, Merge};
use bdk_wallet::{ChangeSet, KeychainKind, Wallet};
use bip157::chain::IndexedHeader;
use bip157::{GossipMonitorRequestBuilder, Socks5Proxy};

use crate::peer_book::{self, PeerBook};
use tokio::sync::Mutex;

/// Addresses per keychain whose scripts we watch for unconfirmed (mempool) payments.
const GOSSIP_LOOKAHEAD: usize = 100;
/// Book peers handed to Kyoto besides the one it starts with. Kyoto tries six for the
/// filters and falls back to random addresses once these run out, and most of those do
/// not serve filters: hand it enough known peers to replace the ones that drop.
const BOOK_PEERS: usize = 24;

/// One `listtransactions`-style entry: a single (output, category) pair, matching
/// Bitcoin Core. A send-with-change tx yields several entries (a `send` per output
/// plus a `receive` for each wallet-owned output, including change) — Cormorant
/// relies on the change's `receive` entry to recognise it as a returned output.
pub struct TxInfo {
    pub txid: Txid,
    pub height: Option<u32>,
    pub blockhash: Option<BlockHash>,
    pub confirmations: i64,
    pub amount_btc: f64, // this output's value: negative for `send`, positive for `receive`
    pub category: &'static str, // "receive" or "send"
    pub address: Option<String>,
    pub vout: u32,
    pub parent_descs: Vec<String>, // keychain descriptor, only on `receive` entries
    pub fee_btc: Option<f64>,      // negative tx fee, only on `send` entries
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
    update_applied: Arc<AtomicBool>,
    progress_milli: Arc<AtomicU64>, // percentage * 1000
    started: Instant,
    /// Height the recovery scan of this wallet started at (its birthday checkpoint).
    start_height: u32,
    /// Height this engine's Kyoto node started from: the birthday checkpoint for a
    /// recovery, the last checkpoint of a loaded state. Kyoto keeps every header
    /// above it in memory.
    node_from: u32,
    /// Set by `shutdown` so the update task stops persisting for a replaced engine.
    stopped: Arc<AtomicBool>,
}

impl Engine {
    /// Build the wallet from the external/change descriptors and start syncing
    /// from `start_cp` (a birthday checkpoint, or genesis) with the given scan range.
    pub fn start(
        external: &str,
        change: &str,
        network: Network,
        start_cp: HashCheckpoint,
        headers: Vec<IndexedHeader>,
        range: u32,
        peer_book: &Arc<PeerBook>,
        data_dir: Option<&Path>,
        socks5: Option<SocketAddr>,
    ) -> Result<Engine> {
        let ext: &'static str = Box::leak(external.to_string().into_boxed_str());
        let chg: &'static str = Box::leak(change.to_string().into_boxed_str());

        // Persist file for this descriptor pair, if a data dir is configured.
        let persist_path: Option<PathBuf> = data_dir.map(|dir| {
            let key = sha256::Hash::hash(ext.as_bytes()).to_string();
            dir.join(format!("{}.json", &key[..16]))
        });
        // A persisted state only covers history from the height its scan started at. If
        // the requested start is earlier (the user set an earlier birthday), discard it
        // and recover from the new start instead.
        let requested = start_cp.height;
        let persisted_start = persist_path.as_deref().and_then(read_start_height);
        let mut resume = persist_path.as_ref().map(|p| p.exists()).unwrap_or(false);
        if let Some(h) = persisted_start {
            if resume && needs_rescan(h, requested) {
                tracing::info!("birthday anterior ({requested} < {h}); descarto el estado y recupero");
                resume = false;
            }
        }

        // Load persisted state if present, else create fresh. `full_cs` keeps the
        // complete aggregate ChangeSet, rewritten on every update.
        let (mut wallet, mut full_cs, loaded) = if resume {
            let p = persist_path.as_ref().unwrap();
            match load_persisted(p, ext, chg) {
                Ok((w, cs)) => (w, cs, true),
                Err(e) => {
                    tracing::warn!("no se pudo cargar estado de {p:?}: {e}; recuperando de cero");
                    let w = Wallet::create(ext, chg).network(network).create_wallet_no_persist()?;
                    (w, ChangeSet::default(), false)
                }
            }
        } else {
            let w = Wallet::create(ext, chg).network(network).create_wallet_no_persist()?;
            (w, ChangeSet::default(), false)
        };
        // A fresh wallet's initial staged changeset is the aggregate base.
        if !loaded {
            if let Some(cs) = wallet.take_staged() {
                full_cs.merge(cs);
            }
        }
        // A loaded state keeps its original start; a state from before start heights were
        // recorded is assumed to cover the requested start.
        let start_height = if loaded { persisted_start.unwrap_or(requested) } else { requested };
        // Write the base state immediately so the file exists from the start.
        if let Some(p) = &persist_path {
            if let Some(dir) = p.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            if let Err(e) = persist_changeset(p, &full_cs) {
                tracing::warn!("no se pudo persistir estado inicial en {p:?}: {e}");
            }
            if let Err(e) = write_start_height(p, start_height) {
                tracing::warn!("no se pudo persistir la altura de inicio en {p:?}: {e}");
            }
        }

        // One peer downloads the filters. Kyoto first tries several and keeps the fastest:
        // hand it the fastest peers the book knows serve filters, so the trial starts with
        // them. Once every one was tried, it tries them again rather than random addresses,
        // most of which do not serve filters.
        let offer = peer_book.offer_filter_peers(1 + BOOK_PEERS);
        let mut builder = Builder::new(network)
            .retry_whitelist()
            .maximum_connection_time(peer_book::ROTATE_AFTER);
        for ip in &offer.peers {
            builder = builder.add_peer(bdk_kyoto::TrustedPeer::from_ip(*ip));
        }
        // Route the P2P sync (and the C3 gossip connection) through a SOCKS5 proxy
        // when configured — e.g. Tor at 127.0.0.1:9050 — so the user's IP is not
        // exposed to the filter-serving peers.
        if let Some(proxy) = socks5 {
            builder = builder.socks5_proxy(Socks5Proxy::new(proxy));
            tracing::info!("sync vía SOCKS5 en {proxy}");
        }
        // A loaded wallet catches up from its last checkpoint; a fresh one recovers.
        let node_from = if loaded { wallet.local_chain().tip().height() } else { start_cp.height };
        let client = if loaded {
            tracing::info!("estado cargado de disco; sync incremental desde el último checkpoint");
            builder.build_with_wallet(&wallet, SyncConfig::sync_from_last_checkpoint().build())
        } else if headers.is_empty() {
            builder
                .build_with_wallet(&wallet, SyncConfig::wallet_recovery_sync(start_cp, range).build())
        } else {
            // Nido already holds the headers: the node starts from them instead of
            // downloading them again.
            tracing::info!("el motor arranca con {} cabeceras de Nido", headers.len());
            builder.build_with_wallet_and_headers(
                &wallet,
                SyncConfig::wallet_recovery_sync(start_cp, range).build(),
                headers,
            )
        }
        .map_err(|e| {
            // No node will run, so free the sampled peer for other nodes.
            peer_book.release(offer.node);
            anyhow!("build_with_wallet: {e:?}")
        })?;
        let (client, logging, mut update_subscriber) = client.subscribe();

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

        // Progress task: bip157 0.8 reports granular events (no percentage). Track
        // the header-chain tip and the filter height only to expose a rough scan %
        // for the "scanning" display. Sync completion is NOT derived here: the
        // update() that returns is the reliable fully-synced signal (see is_synced),
        // whereas filter height vs a moving tip never settles once new blocks arrive.
        // It also keeps the filter speeds Kyoto measures in the book, so later engines try
        // the fastest peers first.
        {
            let progress = progress_milli.clone();
            let peer_book = peer_book.clone();
            let mut info_sub = logging.info_subscriber;
            tokio::spawn(async move {
                let mut target: u32 = 0;
                // Logged once, so a reconnect shows whether it rescans or resumes.
                let mut first_filter = true;
                while let Some(info) = info_sub.recv().await {
                    match info {
                        Info::NewChainHeight(h) => {
                            if h > target {
                                target = h;
                            }
                        }
                        Info::FilterAdded(h) => {
                            if first_filter {
                                first_filter = false;
                                tracing::info!("filtros desde la altura {h}");
                            }
                            if target > 0 {
                                let pct = scan_progress(h, node_from, target);
                                progress.store((pct * 1000.0) as u64, Ordering::Relaxed);
                            }
                        }
                        Info::PeerSpeed { peer, filters_per_second }
                        | Info::SlowPeerDropped { peer, filters_per_second } => {
                            peer_book.record_speed(peer, filters_per_second);
                        }
                        Info::RaceSettled { principal, filters_per_second, backups } => {
                            tracing::info!("peer de filtros elegido: {principal:?} a {filters_per_second} filtros/s");
                            peer_book.record_speed(principal, filters_per_second);
                            for (peer, filters_per_second) in backups {
                                peer_book.record_speed(peer, filters_per_second);
                            }
                        }
                        Info::RaceReopened { principal, filters_per_second } => {
                            tracing::info!("el peer de filtros {principal:?} bajó a {filters_per_second} filtros/s; pruebo otros");
                            peer_book.record_speed(principal, filters_per_second);
                        }
                        Info::PrincipalChanged { peer, filters_per_second } => {
                            tracing::info!("nuevo peer de filtros: {peer:?} a {filters_per_second} filtros/s");
                        }
                        _ => {}
                    }
                }
            });
        }

        let client = client.start();
        let requester = client.requester();
        tokio::spawn(peer_book::watch(peer_book.clone(), requester.clone(), offer));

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

        let stopped = Arc::new(AtomicBool::new(false));

        // Update task: apply each update, persist the aggregate state, and record
        // that at least one update landed.
        {
            let w = wallet.clone();
            let update_applied = update_applied.clone();
            let persist_path = persist_path.clone();
            let stopped = stopped.clone();
            tokio::spawn(async move {
                let mut full_cs = full_cs;
                loop {
                    match update_subscriber.update().await {
                        Ok(update) => {
                            {
                                let mut g = w.lock().await;
                                // Checked under the wallet lock, which shutdown() also takes,
                                // so a replaced engine never overwrites its successor's file.
                                if stopped.load(Ordering::Relaxed) {
                                    break;
                                }
                                let local: BTreeSet<u32> =
                                    g.local_chain().iter_checkpoints().map(|c| c.height()).collect();
                                let update = match thin_update(update, &local) {
                                    Ok(u) => u,
                                    Err(e) => {
                                        tracing::warn!("{e}; update descartada");
                                        continue;
                                    }
                                };
                                let _ = g.apply_update(update);
                                if let Some(delta) = g.take_staged() {
                                    full_cs.merge(delta);
                                    if let Some(p) = &persist_path {
                                        if let Err(e) = persist_changeset(p, &full_cs) {
                                            tracing::warn!("no se pudo persistir estado en {p:?}: {e}");
                                        }
                                    }
                                }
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
            update_applied,
            progress_milli,
            started: Instant::now(),
            start_height,
            node_from,
            stopped,
        })
    }

    pub fn node_from(&self) -> u32 {
        self.node_from
    }

    pub fn external(&self) -> &str {
        &self.external
    }

    pub fn start_height(&self) -> u32 {
        self.start_height
    }

    /// Stop this engine's Kyoto node and its persistence, so a new engine can take
    /// over the same descriptor pair (e.g. to rescan from an earlier birthday).
    pub async fn shutdown(&self) {
        {
            let _g = self.wallet.lock().await;
            self.stopped.store(true, Ordering::Relaxed);
        }
        let _ = self.requester.shutdown();
    }

    /// Synced once an update has landed. `update_subscriber.update()` returns only
    /// at `FiltersSynced`, AFTER the matched blocks are downloaded and applied, so
    /// the first returned update means the wallet is fully synced to the tip. This
    /// is robust against a tip that advances mid-scan (which a filter-height vs
    /// chain-height comparison never settles against).
    pub fn is_synced(&self) -> bool {
        self.update_applied.load(Ordering::Relaxed)
    }

    /// Report this engine as synced from the start: it replaces one that already was,
    /// and loads that engine's saved state, so wallets never see it scanning again.
    pub fn assume_synced(&self) {
        self.update_applied.store(true, Ordering::Relaxed);
        self.progress_milli.store(100_000, Ordering::Relaxed);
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

    /// Block hash at `height` from Kyoto's synced header chain, else from the wallet's
    /// local chain (which, being thinned, only holds a few heights), else None.
    pub async fn block_hash(&self, height: u32) -> Option<BlockHash> {
        if let Ok(Some(ih)) = self.requester.get_header(height).await {
            return Some(ih.header.block_hash());
        }
        let w = self.wallet.lock().await;
        w.local_chain().get(height).map(|cp| cp.hash())
    }

    /// All wallet transactions as per-output `listtransactions` entries.
    pub async fn transactions(&self) -> Vec<TxInfo> {
        let w = self.wallet.lock().await;
        let tip = w.latest_checkpoint().height();
        let mut out = Vec::new();
        for wtx in w.transactions() {
            let tx = wtx.tx_node.tx.as_ref();
            out.extend(tx_to_entries(&w, tx, &wtx.chain_position, tip));
        }
        out
    }

    /// The per-output entries for one transaction (empty if not in the wallet).
    pub async fn transaction(&self, txid: Txid) -> Vec<TxInfo> {
        let w = self.wallet.lock().await;
        let tip = w.latest_checkpoint().height();
        match w.get_tx(txid) {
            Some(wtx) => tx_to_entries(&w, wtx.tx_node.tx.as_ref(), &wtx.chain_position, tip),
            None => Vec::new(),
        }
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

/// Build the per-output `listtransactions` entries for a tx, matching Bitcoin Core.
///
/// When the wallet funded the tx (`is_send`), Core emits a `send` entry for every
/// output (external payments AND change), each carrying the fee. For every output
/// paying one of the wallet's own addresses it also emits a `receive` entry with the
/// keychain descriptor. A normal send-with-change therefore yields: one `send` per
/// output + one `receive` for the change — and that change `receive` is what lets
/// Cormorant recognise the change as returned to the wallet.
fn tx_to_entries(
    wallet: &Wallet,
    tx: &Transaction,
    pos: &ChainPosition<impl AnchorHeight>,
    tip: u32,
) -> Vec<TxInfo> {
    let txid = tx.compute_txid();
    let (sent, _received) = wallet.sent_and_received(tx);
    let is_send = sent.to_sat() > 0;

    let (height, blockhash, confirmations) = match pos {
        ChainPosition::Confirmed { anchor, .. } => {
            let h = anchor.anchor_height();
            let bh = anchor.anchor_hash();
            (Some(h), Some(bh), (tip as i64 - h as i64 + 1).max(0))
        }
        _ => (None, None, 0),
    };

    let hex = consensus::encode::serialize_hex(tx);
    // Fee is known only when the inputs are ours (our own send).
    let fee_btc = if is_send {
        wallet
            .calculate_fee(tx)
            .ok()
            .map(|a| -(a.to_sat() as f64) / 100_000_000.0)
    } else {
        None
    };

    let mut entries = Vec::new();
    for (vout, out) in tx.output.iter().enumerate() {
        let vout = vout as u32;
        let is_mine = wallet.is_mine(out.script_pubkey.clone());
        let address = Address::from_script(&out.script_pubkey, wallet.network())
            .ok()
            .map(|a| a.to_string());
        let value_btc = out.value.to_sat() as f64 / 100_000_000.0;

        if is_send {
            entries.push(TxInfo {
                txid,
                height,
                blockhash,
                confirmations,
                amount_btc: -value_btc,
                category: "send",
                address: address.clone(),
                vout,
                parent_descs: Vec::new(),
                fee_btc,
                hex: hex.clone(),
            });
        }

        if is_mine {
            let parent_descs = wallet
                .derivation_of_spk(out.script_pubkey.clone())
                .map(|(kc, _)| vec![wallet.public_descriptor(kc).to_string()])
                .unwrap_or_default();
            entries.push(TxInfo {
                txid,
                height,
                blockhash,
                confirmations,
                amount_btc: value_btc,
                category: "receive",
                address,
                vout,
                parent_descs,
                fee_btc: None,
                hex: hex.clone(),
            });
        }
    }

    entries
}

/// Load a wallet from a persisted ChangeSet JSON file, returning the wallet and the
/// aggregate ChangeSet it was built from (so the caller can keep extending it).
fn load_persisted(path: &Path, ext: &'static str, chg: &'static str) -> Result<(Wallet, ChangeSet)> {
    let json = std::fs::read_to_string(path)?;
    let cs: ChangeSet = serde_json::from_str(&json)?;
    let wallet = Wallet::load()
        .descriptor(KeychainKind::External, Some(ext))
        .descriptor(KeychainKind::Internal, Some(chg))
        .load_wallet_no_persist(cs.clone())
        .map_err(|e| anyhow!("load_wallet_no_persist: {e:?}"))?
        .ok_or_else(|| anyhow!("changeset vacío o incompatible con los descriptores"))?;
    Ok((wallet, cs))
}

/// Serialize the aggregate ChangeSet to the persist file (full rewrite).
fn persist_changeset(path: &Path, cs: &ChangeSet) -> Result<()> {
    std::fs::write(path, serde_json::to_string(cs)?)?;
    Ok(())
}

/// Blocks kept near the tip when thinning, so a shallow reorg still finds a common point.
const TIP_KEEP: u32 = 10;

/// Keep only the checkpoints the wallet needs: genesis, the blocks its transactions are
/// anchored in, the last `TIP_KEEP` blocks, and the heights its local chain already has
/// (so merging still detects a reorg at any of them). bdk_kyoto puts every synced header
/// in the update, which otherwise bloats the local chain and the persisted ChangeSet.
fn thin_update(mut update: bdk_wallet::Update, local_heights: &BTreeSet<u32>) -> Result<bdk_wallet::Update> {
    let Some(cp) = update.chain.take() else { return Ok(update) };
    let tip = cp.height();
    let anchors: BTreeSet<u32> = update.tx_update.anchors.iter().map(|(a, _)| a.block_id.height).collect();
    let keep: Vec<_> = cp
        .iter()
        .filter(|c| {
            let h = c.height();
            h == 0 || h + TIP_KEEP > tip || anchors.contains(&h) || local_heights.contains(&h)
        })
        .map(|c| c.block_id())
        .collect();
    let thin = bdk_wallet::chain::CheckPoint::from_block_ids(keep.into_iter().rev())
        .map_err(|_| anyhow!("no se pudo adelgazar la cadena"))?;
    update.chain = Some(thin);
    Ok(update)
}

/// Whether a wallet whose scan started at `current_start` must be rescanned to honour
/// a request to start at `requested_start`: only an earlier start uncovers new history.
pub fn needs_rescan(current_start: u32, requested_start: u32) -> bool {
    requested_start < current_start
}

/// Sidecar file next to the persisted ChangeSet that records the scan start height.
fn meta_path(path: &Path) -> PathBuf {
    path.with_extension("meta.json")
}

fn read_start_height(path: &Path) -> Option<u32> {
    let json = std::fs::read_to_string(meta_path(path)).ok()?;
    let v: serde_json::Value = serde_json::from_str(&json).ok()?;
    v.get("start_height")?.as_u64().map(|h| h as u32)
}

fn write_start_height(path: &Path, height: u32) -> Result<()> {
    std::fs::write(meta_path(path), serde_json::json!({ "start_height": height }).to_string())?;
    Ok(())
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

/// Percentage of the scan done when the filter at `height` was checked, over the
/// blocks from `from` (where this engine's node started) to `target` (the tip), so
/// a scan from an old birthday starts at 0 % instead of at `from / target`.
fn scan_progress(height: u32, from: u32, target: u32) -> f64 {
    if target <= from {
        return 100.0;
    }
    let done = height.saturating_sub(from) as f64 / (target - from) as f64;
    (done * 100.0).min(100.0)
}

#[cfg(test)]
mod tests {
    #[test]
    fn scan_progress_counts_only_the_scanned_range() {
        // A scan from the 2017 segwit floor to a tip near 973k.
        assert_eq!(scan_progress(481_824, 481_824, 973_628), 0.0);
        assert_eq!(scan_progress(727_726, 481_824, 973_628), 50.0);
        assert_eq!(scan_progress(973_628, 481_824, 973_628), 100.0);
        // From genesis it is the plain ratio.
        assert_eq!(scan_progress(250, 0, 1_000), 25.0);
        // A filter past the known tip, or one below the start, stays in range.
        assert_eq!(scan_progress(1_100, 0, 1_000), 100.0);
        assert_eq!(scan_progress(10, 100, 1_000), 0.0);
        // Nothing to scan (already at the tip).
        assert_eq!(scan_progress(500, 500, 500), 100.0);
    }

    use super::*;

    #[test]
    fn rescan_only_when_requested_start_is_earlier() {
        assert!(needs_rescan(320_000, 180_000), "earlier birthday must rescan");
        assert!(!needs_rescan(180_000, 180_000), "same start is already covered");
        assert!(!needs_rescan(180_000, 320_000), "later birthday is already covered");
    }

    #[test]
    fn start_height_meta_roundtrip() {
        let dir = std::env::temp_dir().join(format!("nido-meta-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("abcdef0123456789.json");
        assert_eq!(read_start_height(&p), None, "no meta file yet");
        write_start_height(&p, 240_000).unwrap();
        assert_eq!(read_start_height(&p), Some(240_000));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn block_id(h: u32) -> bdk_wallet::chain::BlockId {
        bdk_wallet::chain::BlockId { height: h, hash: BlockHash::hash(&h.to_le_bytes()) }
    }

    #[test]
    fn thin_update_keeps_genesis_anchors_tip_and_local_heights() {
        let cp = bdk_wallet::chain::CheckPoint::from_block_ids((0..=100).map(block_id)).unwrap();
        let mut update = bdk_wallet::Update { chain: Some(cp), ..Default::default() };
        let anchor = bdk_wallet::chain::ConfirmationBlockTime { block_id: block_id(40), confirmation_time: 0 };
        update.tx_update.anchors.insert((anchor, Txid::all_zeros()));
        let local: BTreeSet<u32> = [0, 50, 200].into_iter().collect();

        let thin = thin_update(update, &local).unwrap();

        let chain = thin.chain.expect("chain kept");
        let heights: Vec<u32> = chain.iter().map(|c| c.height()).collect::<Vec<_>>().into_iter().rev().collect();
        let mut expected = vec![0, 40, 50];
        expected.extend(91..=100);
        assert_eq!(heights, expected);
        assert_eq!(chain.get(40).unwrap().hash(), block_id(40).hash, "kept blocks keep their hash");
        assert_eq!(thin.tx_update.anchors.len(), 1, "transactions are untouched");
    }

    #[test]
    fn thin_update_without_chain_is_a_noop() {
        let thin = thin_update(bdk_wallet::Update::default(), &BTreeSet::new()).unwrap();
        assert!(thin.chain.is_none());
    }
}
