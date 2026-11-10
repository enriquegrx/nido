//! One wallet synced over the P2P network (phase C2.2).
//!
//! Wraps a `bdk_wallet::Wallet` that the shared scanner (`scanner.rs`) keeps up to date
//! with compact block filters. The RPC server reads its state (tip, scanning status,
//! transactions, balance) to answer Cormorant, and broadcasts through the scanner's node.
//! No full node.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Result};
use bdk_kyoto::{HashCheckpoint, Requester};
use bdk_wallet::bitcoin::hashes::{sha256, Hash};
use bdk_wallet::bitcoin::{consensus, Address, BlockHash, Network, ScriptBuf, Transaction, Txid};
use bdk_wallet::chain::{ChainPosition, Merge};
use bdk_wallet::{ChangeSet, KeychainKind, Wallet};

use tokio::sync::Mutex;

use crate::tor_p2p::TorP2p;
use crate::wallet_scan::WalletScan;

/// Addresses per keychain whose scripts we watch for unconfirmed (mempool) payments.
const GOSSIP_LOOKAHEAD: usize = 100;
/// Blocks a scan resumes below a saved tip, in case that tip was reorganized away.
const REORG_DEPTH: usize = 7;
/// Half-second waits for the shared node before a broadcast fails: up to 20 s.
const BROADCAST_WAIT_TRIES: u32 = 40;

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

/// What the wallets read from the shared scanner: its node, to fetch headers and
/// broadcast, and how far its scan got, to report progress.
#[derive(Default)]
pub struct ScanLink {
    requester: std::sync::RwLock<Option<Requester>>,
    filter_height: AtomicU32,
    chain_tip: AtomicU32,
    /// When the scan last moved on (UNIX seconds): a node started, a new filter, a block
    /// applied. 0 before the first node.
    moved_at: AtomicU64,
    /// Tor mode: transactions go out through Tor, never through the node's peers.
    tor: std::sync::OnceLock<Arc<TorP2p>>,
}

impl ScanLink {
    pub fn tor(&self) -> Option<&Arc<TorP2p>> {
        self.tor.get()
    }

    pub fn set_tor(&self, tor: Arc<TorP2p>) {
        let _ = self.tor.set(tor);
    }

    pub fn requester(&self) -> Option<Requester> {
        self.requester.read().unwrap().clone()
    }

    pub fn set_requester(&self, requester: Option<Requester>) {
        if requester.is_some() {
            self.moved();
        }
        *self.requester.write().unwrap() = requester;
    }

    pub fn set_filter_height(&self, height: u32) {
        if self.filter_height.swap(height, Ordering::Relaxed) != height {
            self.moved();
        }
    }

    /// The scan moved on (e.g. a block was applied).
    pub fn moved(&self) {
        self.moved_at.store(now_unix(), Ordering::Relaxed);
    }

    /// Seconds since the scan last moved on, once a node started.
    pub fn idle_secs(&self) -> Option<u64> {
        idle_secs(self.moved_at.load(Ordering::Relaxed), now_unix())
    }

    pub fn set_chain_tip(&self, height: u32) {
        self.chain_tip.fetch_max(height, Ordering::Relaxed);
    }
}

pub struct Engine {
    wallet: Arc<Mutex<Wallet>>,
    link: Arc<ScanLink>,
    network: Network,
    external: String,
    synced: AtomicBool,
    /// When the wallet was last checked up to the tip (UNIX seconds, 0 never): every block.
    synced_at: AtomicU64,
    started: Instant,
    /// Height the recovery scan of this wallet started at (its birthday checkpoint).
    start_height: u32,
    /// Where the scan of this wallet starts: the birthday checkpoint for a recovery,
    /// a few blocks below the last checkpoint of a loaded state or of a synced wallet.
    scan_from: std::sync::Mutex<HashCheckpoint>,
    /// Scripts checked while recovering: this many past the last revealed one.
    range: u32,
    /// Whether filters are checked against the whole recovery range, or only the
    /// lookahead of a wallet synced before.
    recovering: AtomicBool,
    persist: Option<Persist>,
    /// Set by `shutdown` so a replaced wallet stops applying and persisting updates.
    stopped: AtomicBool,
    gossip_spks: Vec<ScriptBuf>,
    /// The stretch below the shared scan this wallet still has to fill, if it joined late.
    gap: std::sync::Mutex<Option<Gap>>,
    /// Blocks downloaded for this wallet since Nido started, and how many of them held a
    /// transaction of it; the rest were false positives of the filters.
    blocks_fetched: AtomicU64,
    blocks_with_txs: AtomicU64,
    /// Blocks its filters matched that are still to download and apply, by pass: the
    /// balance changes only once they are all in.
    pending_shared: AtomicU64,
    pending_gap: AtomicU64,
    /// Of those, the ones already in, by pass, until the pass has them all.
    done_shared: AtomicU64,
    done_gap: AtomicU64,
}

/// The two passes that download blocks for a wallet: the shared scan, and its gap's fill.
#[derive(Clone, Copy)]
pub enum Pass {
    Shared,
    Gap,
}

/// History a wallet that joined the shared scan late still lacks: from its start up to
/// the height the shared scan was at when it joined.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Gap {
    pub from: u32,
    pub until: u32,
    /// Height of the last filter checked; `from` while waiting its turn.
    pub at: u32,
    pub running: bool,
    /// When the filling last moved on (UNIX seconds).
    pub moved_at: u64,
}

/// Where a wallet's scan stands, for the scan status RPC.
#[derive(Debug, PartialEq)]
pub enum ScanState {
    /// Checked by the shared scan, which has not reached the tip for it yet.
    Scanning { from: u32, height: u32, tip: u32 },
    /// Waiting for its turn to fill the stretch below the shared scan.
    Queued(Gap),
    /// Filling that stretch now.
    Filling(Gap),
    Synced { tip: u32 },
}

/// The file a wallet is saved to and the aggregate ChangeSet rewritten into it.
struct Persist {
    path: PathBuf,
    changes: std::sync::Mutex<ChangeSet>,
}

impl Engine {
    /// Build the wallet from the external/change descriptors, loading its saved state if
    /// there is one that covers `start_cp`, else recovering from `start_cp` (a birthday
    /// checkpoint, or genesis) with `range` scripts per keychain.
    pub fn open(
        external: &str,
        change: &str,
        network: Network,
        start_cp: HashCheckpoint,
        range: u32,
        data_dir: Option<&Path>,
        link: Arc<ScanLink>,
    ) -> Result<Engine> {
        let ext: &'static str = Box::leak(external.to_string().into_boxed_str());
        let chg: &'static str = Box::leak(change.to_string().into_boxed_str());

        // Persist file for this descriptor pair, if a data dir is configured.
        let persist_path: Option<PathBuf> = data_dir.map(|dir| dir.join(format!("{}.json", wallet_key(ext))));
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
        // A wallet saved while filling its stretch below the shared scan lacks part of
        // that stretch, and spends in later blocks of outputs from it: recover it again.
        if resume && persist_path.as_deref().is_some_and(read_gap_pending) {
            tracing::info!("relleno sin terminar en el estado guardado; recupero de cero");
            resume = false;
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
            if let Err(e) = write_meta(p, start_height, false) {
                tracing::warn!("no se pudo persistir la altura de inicio en {p:?}: {e}");
            }
        }
        // A loaded wallet catches up from its last checkpoint; a fresh one recovers.
        let scan_from = if loaded {
            tracing::info!("estado cargado de disco; sync incremental desde el último checkpoint");
            walk_back(&wallet)
        } else {
            start_cp
        };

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

        Ok(Engine {
            wallet: Arc::new(Mutex::new(wallet)),
            link,
            network,
            external: external.to_string(),
            synced: AtomicBool::new(false),
            synced_at: AtomicU64::new(0),
            started: Instant::now(),
            start_height,
            scan_from: std::sync::Mutex::new(scan_from),
            range,
            recovering: AtomicBool::new(!loaded),
            persist: persist_path.map(|path| Persist { path, changes: std::sync::Mutex::new(full_cs) }),
            stopped: AtomicBool::new(false),
            gossip_spks,
            gap: std::sync::Mutex::new(None),
            blocks_fetched: AtomicU64::new(0),
            blocks_with_txs: AtomicU64::new(0),
            pending_shared: AtomicU64::new(0),
            pending_gap: AtomicU64::new(0),
            done_shared: AtomicU64::new(0),
            done_gap: AtomicU64::new(0),
        })
    }

    pub fn external(&self) -> &str {
        &self.external
    }

    /// Short id of the wallet: the start of the hash of its external descriptor, which
    /// also names its saved state.
    pub fn id(&self) -> String {
        wallet_key(&self.external)
    }

    /// The files that keep this wallet's state in `data_dir`.
    pub fn files(&self, data_dir: &Path) -> [PathBuf; 2] {
        let path = data_dir.join(format!("{}.json", self.id()));
        [meta_path(&path), path]
    }

    /// The kind of script the wallet pays to, named as Sparrow names it.
    pub fn script_type(&self) -> &'static str {
        script_type(&self.external)
    }

    /// The wallet's first receive address, which the user can find in Sparrow too.
    pub async fn first_address(&self) -> String {
        self.wallet.lock().await.peek_address(KeychainKind::External, 0).address.to_string()
    }

    pub fn start_height(&self) -> u32 {
        self.start_height
    }

    /// Where the scan of this wallet starts.
    pub fn scan_from(&self) -> HashCheckpoint {
        *self.scan_from.lock().unwrap()
    }

    /// Whether filters are still checked against the whole recovery range.
    pub fn is_recovering(&self) -> bool {
        self.recovering.load(Ordering::Relaxed)
    }

    /// Scripts to watch for unconfirmed payments.
    pub fn gossip_spks(&self) -> &[ScriptBuf] {
        &self.gossip_spks
    }

    /// A scan of this wallet as it is now, checking the recovery range until the wallet
    /// was synced once, and its lookahead after.
    pub async fn scan(&self) -> WalletScan {
        let w = self.wallet.lock().await;
        if self.recovering.load(Ordering::Relaxed) {
            WalletScan::recovery(&w, self.range)
        } else {
            WalletScan::from_last_checkpoint(&w)
        }
    }

    /// A few blocks below the wallet's tip: where a node scanning for it starts next.
    pub async fn near_tip(&self) -> HashCheckpoint {
        walk_back(&*self.wallet.lock().await)
    }

    /// Resume the scan of a synced wallet a few blocks below its tip, checking only its
    /// lookahead from then on. Returns the new start.
    pub async fn resume_from_tip(&self) -> HashCheckpoint {
        let cp = walk_back(&*self.wallet.lock().await);
        self.recovering.store(false, Ordering::Relaxed);
        *self.scan_from.lock().unwrap() = cp;
        cp
    }

    /// Apply an update from the scanner and save the wallet. The first one means the
    /// wallet reached the tip: the scanner sends it once the filters up to the tip were
    /// checked and the matching blocks applied.
    pub async fn apply_update(&self, update: bdk_wallet::Update) {
        self.apply(update).await;
        self.synced.store(true, Ordering::Relaxed);
        self.synced_at.store(now_unix(), Ordering::Relaxed);
    }

    /// Seconds since the wallet was last checked up to the tip, while it is synced.
    pub fn synced_ago(&self) -> Option<u64> {
        synced_ago(self.is_synced(), self.synced_at.load(Ordering::Relaxed), now_unix())
    }

    async fn apply(&self, update: bdk_wallet::Update) {
        let mut g = self.wallet.lock().await;
        // Checked under the wallet lock, which shutdown() also takes, so a replaced
        // wallet never overwrites its successor's file.
        if self.stopped.load(Ordering::Relaxed) {
            return;
        }
        let local: BTreeSet<u32> = g.local_chain().iter_checkpoints().map(|c| c.height()).collect();
        let update = match thin_update(update, &local) {
            Ok(u) => u,
            Err(e) => {
                tracing::warn!("{e}; update descartada");
                return;
            }
        };
        let _ = g.apply_update(update);
        if let (Some(delta), Some(p)) = (g.take_staged(), &self.persist) {
            let mut full_cs = p.changes.lock().unwrap();
            full_cs.merge(delta);
            if let Err(e) = persist_changeset(&p.path, &full_cs) {
                tracing::warn!("no se pudo persistir estado en {:?}: {e}", p.path);
            }
        }
    }

    /// Record that the wallet joined the shared scan at `until`, above its start: the
    /// stretch from its start to there waits for its turn. Saved, so a restart before it is
    /// filled recovers the wallet again.
    pub fn begin_gap(&self, until: u32) -> Gap {
        let from = self.scan_from().height;
        let gap = Gap { from, until, at: from, running: false, moved_at: now_unix() };
        *self.gap.lock().unwrap() = Some(gap);
        self.save_meta(true);
        tracing::info!("wallet en cola para rellenar las alturas {from} a {until}");
        gap
    }

    pub fn gap(&self) -> Option<Gap> {
        *self.gap.lock().unwrap()
    }

    /// The filling of the gap starts over from its first height: its progress goes back too.
    pub fn gap_restart(&self) {
        if let Some(gap) = self.gap.lock().unwrap().as_mut() {
            gap.at = gap.from;
        }
    }

    /// The filling of the gap started, reached the filter at `at`, or applied a block.
    pub fn gap_progress(&self, at: u32) {
        if let Some(gap) = self.gap.lock().unwrap().as_mut() {
            gap.running = true;
            gap.at = gap.at.max(at);
            gap.moved_at = now_unix();
        }
    }

    /// Seconds since this wallet's scan last moved on, while it is being scanned or its gap
    /// filled: a long one means it is stuck. None while synced or waiting its turn.
    pub fn idle_secs(&self) -> Option<u64> {
        match self.gap() {
            Some(gap) if gap.running => idle_secs(gap.moved_at, now_unix()),
            Some(_) if self.synced.load(Ordering::Relaxed) => None,
            _ if self.is_synced() => None,
            _ => self.link.idle_secs(),
        }
    }

    /// Apply what the filling of the gap found. Its blocks lie below the wallet's tip, so
    /// they are anchored to the wallet's chain as it is now.
    pub async fn apply_gap(&self, mut update: bdk_wallet::Update) {
        {
            let w = self.wallet.lock().await;
            let mut cp = w.latest_checkpoint();
            for (anchor, _) in &update.tx_update.anchors {
                cp = cp.insert(anchor.block_id);
            }
            update.chain = Some(cp);
        }
        self.apply(update).await;
    }

    /// The gap is filled and the blocks above it applied again: the wallet is whole.
    pub fn end_gap(&self) {
        *self.gap.lock().unwrap() = None;
        self.save_meta(false);
        tracing::info!("relleno terminado");
    }

    fn save_meta(&self, gap_pending: bool) {
        // A replaced or removed wallet leaves its files to its successor, or gone.
        if self.stopped.load(Ordering::Relaxed) {
            return;
        }
        if let Some(p) = &self.persist {
            if let Err(e) = write_meta(&p.path, self.start_height, gap_pending) {
                tracing::warn!("no se pudo persistir la altura de inicio en {:?}: {e}", p.path);
            }
        }
    }

    /// Where this wallet's scan stands.
    pub async fn scan_state(&self) -> ScanState {
        match self.gap() {
            Some(gap) if gap.running => return ScanState::Filling(gap),
            // Its earlier blocks wait for their turn, whether the shared scan synced it yet or not.
            Some(gap) => return ScanState::Queued(gap),
            None => {}
        }
        if self.is_synced() {
            return ScanState::Synced { tip: self.tip().await.0 };
        }
        ScanState::Scanning {
            from: self.scan_from().height,
            height: self.link.filter_height.load(Ordering::Relaxed),
            tip: self.link.chain_tip.load(Ordering::Relaxed),
        }
    }

    /// Stop applying and persisting updates, so a new wallet can take over the same
    /// descriptor pair (e.g. to rescan from an earlier birthday).
    pub async fn shutdown(&self) {
        let _g = self.wallet.lock().await;
        self.stopped.store(true, Ordering::Relaxed);
    }

    /// Synced once an update has landed: the scanner sends one only after checking the
    /// filters up to the tip and applying the matched blocks. This is robust against a
    /// tip that advances mid-scan (which a filter-height vs chain-height comparison
    /// never settles against).
    pub fn is_synced(&self) -> bool {
        self.synced.load(Ordering::Relaxed) && self.gap().is_none()
    }

    pub fn progress(&self) -> f64 {
        if self.is_synced() {
            return 100.0;
        }
        if let Some(gap) = self.gap() {
            return scan_progress(gap.at, gap.from, gap.until);
        }
        let target = self.link.chain_tip.load(Ordering::Relaxed);
        let height = self.link.filter_height.load(Ordering::Relaxed);
        if target == 0 || height == 0 {
            return 0.0;
        }
        scan_progress(height, self.scan_from().height, target)
    }

    pub fn elapsed_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    /// Count a block downloaded for this wallet: `with_txs` if it held a transaction of it.
    pub fn count_block(&self, with_txs: bool) {
        self.blocks_fetched.fetch_add(1, Ordering::Relaxed);
        if with_txs {
            self.blocks_with_txs.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn pending(&self, pass: Pass) -> &AtomicU64 {
        match pass {
            Pass::Shared => &self.pending_shared,
            Pass::Gap => &self.pending_gap,
        }
    }

    fn done(&self, pass: Pass) -> &AtomicU64 {
        match pass {
            Pass::Shared => &self.done_shared,
            Pass::Gap => &self.done_gap,
        }
    }

    /// A filter of `pass` matched this wallet: its block is to download.
    pub fn block_matched(&self, pass: Pass) {
        self.pending(pass).fetch_add(1, Ordering::Relaxed);
    }

    /// A block `pass` was waiting for is in (or gone with a reorg).
    pub fn block_done(&self, pass: Pass) {
        match self.pending(pass).try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1)) {
            // The last one: the pass has its blocks, and the next pass counts from zero.
            Ok(1) => self.done(pass).store(0, Ordering::Relaxed),
            Ok(_) => {
                self.done(pass).fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {}
        }
    }

    /// The node of `pass` stopped with blocks still to download: the next one matches them again.
    pub fn blocks_dropped(&self, pass: Pass) {
        self.pending(pass).store(0, Ordering::Relaxed);
        self.done(pass).store(0, Ordering::Relaxed);
    }

    /// Blocks matched for this wallet that are still to download and apply.
    pub fn blocks_pending(&self) -> u64 {
        self.pending_shared.load(Ordering::Relaxed) + self.pending_gap.load(Ordering::Relaxed)
    }

    /// Blocks of the passes still running that are already in.
    pub fn blocks_done(&self) -> u64 {
        self.done_shared.load(Ordering::Relaxed) + self.done_gap.load(Ordering::Relaxed)
    }

    /// Blocks downloaded for this wallet since Nido started, and how many held its transactions.
    pub fn block_counts(&self) -> (u64, u64) {
        (self.blocks_fetched.load(Ordering::Relaxed), self.blocks_with_txs.load(Ordering::Relaxed))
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
        if let Some(requester) = self.link.requester() {
            if let Ok(Some(ih)) = requester.get_header(height).await {
                return Some(ih.header.block_hash());
            }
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
        if let Some(tor) = self.link.tor() {
            tor.send(&tx).await.map_err(|e| anyhow!("no se pudo enviar por Tor: {e}"))?;
            return Ok(txid);
        }
        // The shared node may be starting (it waits for the wallets Cormorant imports
        // together) or restarting: give it a moment instead of failing the send.
        let mut requester = self.link.requester();
        for _ in 0..BROADCAST_WAIT_TRIES {
            if requester.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            requester = self.link.requester();
        }
        let requester = requester.ok_or_else(|| anyhow!("el nodo aún no ha arrancado"))?;
        requester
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
        let requester = self.link.requester()?;
        let height = requester.height_of_hash(hash).await.ok().flatten()?;
        let indexed = requester.get_header(height).await.ok().flatten()?;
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

/// The script type of a descriptor, by its outermost functions.
fn script_type(descriptor: &str) -> &'static str {
    let d = descriptor.trim_start();
    if d.starts_with("wpkh(") {
        "Native Segwit (P2WPKH)"
    } else if d.starts_with("sh(wpkh(") {
        "Nested Segwit (P2SH-P2WPKH)"
    } else if d.starts_with("tr(") {
        "Taproot (P2TR)"
    } else if d.starts_with("pkh(") {
        "Legacy (P2PKH)"
    } else if d.starts_with("wsh(") {
        "Native Segwit (P2WSH)"
    } else if d.starts_with("sh(wsh(") {
        "Nested Segwit (P2SH-P2WSH)"
    } else if d.starts_with("sh(") {
        "Legacy (P2SH)"
    } else {
        "Other"
    }
}

/// The first 16 hex digits of the hash of an external descriptor.
fn wallet_key(external: &str) -> String {
    sha256::Hash::hash(external.as_bytes()).to_string()[..16].to_string()
}

/// Load a wallet from a persisted ChangeSet JSON file, returning the wallet and the
/// aggregate ChangeSet it was built from (so the caller can keep extending it).
fn load_persisted(path: &Path, ext: &'static str, chg: &'static str) -> Result<(Wallet, ChangeSet)> {
    let json = crate::vault::read_to_string(path)?;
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
    crate::vault::write(path, serde_json::to_string(cs)?)?;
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

/// A few blocks below the wallet's tip, in case that tip was reorganized away while the
/// wallet was not syncing.
fn walk_back(wallet: &Wallet) -> HashCheckpoint {
    let cp = wallet
        .latest_checkpoint()
        .iter()
        .take(REORG_DEPTH + 1)
        .last()
        .expect("a chain holds at least its tip");
    HashCheckpoint::new(cp.height(), cp.hash())
}

/// Sidecar file next to the persisted ChangeSet that records the scan start height.
fn meta_path(path: &Path) -> PathBuf {
    path.with_extension("meta.json")
}

fn read_meta(path: &Path) -> Option<serde_json::Value> {
    let json = crate::vault::read_to_string(&meta_path(path)).ok()?;
    serde_json::from_str(&json).ok()
}

fn read_start_height(path: &Path) -> Option<u32> {
    read_meta(path)?.get("start_height")?.as_u64().map(|h| h as u32)
}

/// Whether the wallet was saved while the stretch below the shared scan was unfilled.
fn read_gap_pending(path: &Path) -> bool {
    read_meta(path).and_then(|v| v.get("gap_pending")?.as_bool()).unwrap_or(false)
}

fn write_meta(path: &Path, start_height: u32, gap_pending: bool) -> Result<()> {
    let meta = serde_json::json!({ "start_height": start_height, "gap_pending": gap_pending });
    crate::vault::write(&meta_path(path), meta.to_string())?;
    Ok(())
}

/// Seconds from `moved_at` to `now`; None if it never moved.
fn idle_secs(moved_at: u64, now: u64) -> Option<u64> {
    (moved_at > 0).then(|| now.saturating_sub(moved_at))
}

/// Seconds from the last check up to the tip to `now`, for a synced wallet.
fn synced_ago(synced: bool, synced_at: u64, now: u64) -> Option<u64> {
    synced.then(|| idle_secs(synced_at, now)).flatten()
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
    fn the_idle_time_counts_from_the_last_move() {
        assert_eq!(idle_secs(0, 1_000), None, "no node yet");
        assert_eq!(idle_secs(900, 1_000), Some(100));
        assert_eq!(idle_secs(1_100, 1_000), Some(0), "a clock step back is not negative");
        let link = ScanLink::default();
        assert_eq!(link.idle_secs(), None);
        link.set_filter_height(10);
        assert_eq!(link.idle_secs(), Some(0));
        // The same height again is no progress.
        link.moved_at.store(1, Ordering::Relaxed);
        link.set_filter_height(10);
        assert!(link.idle_secs().unwrap() > 1_000);
        link.set_filter_height(11);
        assert_eq!(link.idle_secs(), Some(0));
    }

    #[test]
    fn a_wallet_reports_idle_time_only_while_scanned_or_filled() {
        use bdk_wallet::bitcoin::bip32::{Xpriv, Xpub};
        let secp = bdk_wallet::bitcoin::secp256k1::Secp256k1::new();
        let xpub = Xpub::from_priv(&secp, &Xpriv::new_master(Network::Regtest, &[7; 32]).unwrap());
        let link = Arc::new(ScanLink::default());
        let engine = Engine::open(
            &format!("wpkh({xpub}/0/*)"),
            &format!("wpkh({xpub}/1/*)"),
            Network::Regtest,
            HashCheckpoint::from_genesis(Network::Regtest),
            10,
            None,
            link.clone(),
        )
        .unwrap();
        let old = now_unix() - 500;

        // Scanned by the shared node: the node's idle time.
        link.moved_at.store(old, Ordering::Relaxed);
        assert!(engine.idle_secs().unwrap() >= 500);
        // Synced: none.
        engine.synced.store(true, Ordering::Relaxed);
        assert_eq!(engine.idle_secs(), None);
        // Waiting for its gap's turn, after the shared scan synced it: none.
        engine.begin_gap(100);
        assert_eq!(engine.idle_secs(), None);
        // Waiting for its turn while the shared scan still runs: the node's idle time.
        engine.synced.store(false, Ordering::Relaxed);
        assert!(engine.idle_secs().unwrap() >= 500);
        // Filling its gap: the gap's own idle time, not the node's.
        engine.gap_progress(1);
        assert!(engine.idle_secs().unwrap() < 500);
        engine.gap.lock().unwrap().as_mut().unwrap().moved_at = old - 100;
        assert!(engine.idle_secs().unwrap() >= 600);
    }

    fn test_engine() -> Engine {
        use bdk_wallet::bitcoin::bip32::{Xpriv, Xpub};
        let secp = bdk_wallet::bitcoin::secp256k1::Secp256k1::new();
        let xpub = Xpub::from_priv(&secp, &Xpriv::new_master(Network::Regtest, &[7; 32]).unwrap());
        Engine::open(
            &format!("wpkh({xpub}/0/*)"),
            &format!("wpkh({xpub}/1/*)"),
            Network::Regtest,
            HashCheckpoint::from_genesis(Network::Regtest),
            10,
            None,
            Arc::new(ScanLink::default()),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn a_wallet_waiting_for_its_gap_is_queued_synced_or_not() {
        let engine = test_engine();
        engine.begin_gap(100);
        // Joined while the shared scan still runs: it waits for its turn all the same.
        assert!(matches!(engine.scan_state().await, ScanState::Queued(_)));
        engine.synced.store(true, Ordering::Relaxed);
        assert!(matches!(engine.scan_state().await, ScanState::Queued(_)));
        engine.gap_progress(1);
        assert!(matches!(engine.scan_state().await, ScanState::Filling(_)));
    }

    #[test]
    fn a_gap_fill_that_starts_over_shows_its_progress_from_the_start_again() {
        let engine = test_engine();
        engine.begin_gap(100);
        engine.gap_progress(80);
        // A later try going on from where it was keeps its progress.
        engine.gap_progress(60);
        assert_eq!(engine.gap().unwrap().at, 80);
        engine.gap_restart();
        let gap = engine.gap().unwrap();
        assert_eq!(gap.at, gap.from, "not «filters checked» while they are checked again");
    }

    #[test]
    fn a_wallet_counts_the_blocks_it_still_waits_for() {
        let engine = test_engine();
        assert_eq!(engine.blocks_pending(), 0);
        for _ in 0..3 {
            engine.block_matched(Pass::Shared);
        }
        engine.block_matched(Pass::Gap);
        assert_eq!(engine.blocks_pending(), 4);
        engine.block_done(Pass::Shared);
        assert_eq!((engine.blocks_done(), engine.blocks_pending()), (1, 3));
        // A node that stops drops its blocks: they are matched again by the next one.
        engine.blocks_dropped(Pass::Shared);
        assert_eq!((engine.blocks_done(), engine.blocks_pending()), (0, 1));
        // The last block of a pass: it is done, and the next pass counts from zero.
        engine.block_done(Pass::Gap);
        assert_eq!((engine.blocks_done(), engine.blocks_pending()), (0, 0));
        engine.block_done(Pass::Gap);
        assert_eq!(engine.blocks_pending(), 0, "never below zero");
    }

    #[test]
    fn a_synced_wallet_tells_how_long_ago_it_was_checked() {
        assert_eq!(synced_ago(true, 1_000, 1_420), Some(420));
        assert_eq!(synced_ago(false, 1_000, 1_420), None, "not while it is being scanned");
        assert_eq!(synced_ago(true, 0, 1_420), None, "never checked");
        assert_eq!(synced_ago(true, 1_500, 1_420), Some(0), "a clock moved back");
    }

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
        write_meta(&p, 240_000, false).unwrap();
        assert_eq!(read_start_height(&p), Some(240_000));
        assert!(!read_gap_pending(&p));
        write_meta(&p, 240_000, true).unwrap();
        assert_eq!(read_start_height(&p), Some(240_000));
        assert!(read_gap_pending(&p), "a wallet saved mid-fill is recovered again");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn with_a_password_the_wallet_and_its_scan_height_are_saved_encrypted() {
        let dir = std::env::temp_dir().join(format!("nido-meta-cifrado-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = crate::vault::Vault::open(dir.clone(), vec![dir.clone()]);
        vault.set_password(Some("secreta"), None).unwrap();
        let p = dir.join("abcdef0123456789.json");
        write_meta(&p, 240_000, false).unwrap();
        persist_changeset(&p, &ChangeSet::default()).unwrap();
        for file in [p.clone(), meta_path(&p)] {
            let raw = String::from_utf8_lossy(&std::fs::read(&file).unwrap()).to_string();
            assert!(raw.starts_with("NIDO-CIFRADO-1") && !raw.contains("240000"), "{file:?}");
        }
        assert_eq!(read_start_height(&p), Some(240_000));
        let cs: ChangeSet = serde_json::from_str(&crate::vault::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(cs, ChangeSet::default());
        vault.forget().unwrap();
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
