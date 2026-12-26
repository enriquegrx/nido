//! One wallet synced over the P2P network (phase C2.2).
//!
//! Wraps a `bdk_wallet::Wallet` that the shared scanner (`scanner.rs`) keeps up to date
//! with compact block filters. The RPC server reads its state (tip, scanning status,
//! transactions, balance) to answer Cormorant, and broadcasts through the scanner's node.
//! No full node.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow};
use bdk_kyoto::{HashCheckpoint, Requester};
use bdk_wallet::bitcoin::hashes::{Hash, sha256};
use bdk_wallet::bitcoin::{Address, BlockHash, Network, Transaction, Txid, consensus};
use bdk_wallet::chain::{ChainPosition, ConfirmationBlockTime, Indexer, Merge};
use bdk_wallet::{ChangeSet, KeychainKind, Wallet};

use tokio::sync::Mutex;

use crate::tor_p2p::TorP2p;
use crate::wallet_scan::{DescriptorRange, ScanRanges, WalletScan};

#[cfg(test)]
pub(crate) const TEST_RANGES: ScanRanges = [DescriptorRange { start: 0, end: 9 }; 2];

/// Blocks a scan resumes below a saved tip, in case that tip was reorganized away.
const REORG_DEPTH: usize = 7;
/// Half-second waits for the shared node before a broadcast fails: up to 20 s.
const BROADCAST_WAIT_TRIES: u32 = 40;

/// A descriptor may also be followed by a second client. Count each output once,
/// preferring the spent observation if one account is still catching up.
#[derive(Default)]
pub(crate) struct CombinedOutputs {
    by_outpoint: HashMap<bdk_wallet::bitcoin::OutPoint, Option<u64>>,
    pub(crate) overlap: bool,
    spenders: HashMap<bdk_wallet::bitcoin::OutPoint, Txid>,
    confirmed: HashMap<Txid, (u32, BlockHash, u64)>,
    pub(crate) uncertain: bool,
}

impl CombinedOutputs {
    pub(crate) fn observe(&mut self, o: &bdk_wallet::LocalOutput) -> u64 {
        let value = (!o.is_spent).then(|| o.txout.value.to_sat());
        self.by_outpoint
            .entry(o.outpoint)
            .and_modify(|previous| {
                self.overlap = true;
                if value.is_none() {
                    *previous = None;
                }
            })
            .or_insert(value);
        value.unwrap_or_default()
    }

    /// Distinct clients may temporarily disagree on the canonical spend after
    /// a replacement or reorg. Do not present both sets of change as a balance.
    pub(crate) fn note_tx(&mut self, tx: &bdk_wallet::WalletTx<'_>) {
        let id = tx.tx_node.txid;
        for input in &tx.tx_node.tx.input {
            let prev = input.previous_output;
            if !prev.is_null() && self.spenders.insert(prev, id).is_some_and(|old| old != id) {
                self.uncertain = true;
            }
        }
        if let ChainPosition::Confirmed {
            anchor,
            transitively: None,
        } = tx.chain_position
        {
            let block = (
                anchor.block_id.height,
                anchor.block_id.hash,
                anchor.confirmation_time,
            );
            self.uncertain |= self
                .confirmed
                .insert(id, block)
                .is_some_and(|old| old != block);
        }
    }

    pub(crate) fn total(&self) -> u64 {
        self.by_outpoint.values().flatten().sum()
    }
}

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
    /// Wallet txs spending an input this one spends (Core's `walletconflicts`).
    pub walletconflicts: Vec<Txid>,
    /// For a tx out because an ancestor was replaced: what replaced it (Core's
    /// `mempoolconflicts`).
    pub mempoolconflicts: Vec<Txid>,
    /// Core's `trusted`, which it prints only for unconfirmed txs: None once confirmed.
    pub trusted: Option<bool>,
    /// Replaced: out of the wallet's view of the chain and mempool, kept only to be listed.
    pub replaced: bool,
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
    /// Without Tor mode, the Tor that only sends transactions: blocks still come in the clear.
    tx_tor: std::sync::OnceLock<Arc<TorP2p>>,
}

impl ScanLink {
    pub fn tor(&self) -> Option<&Arc<TorP2p>> {
        self.tor.get()
    }

    pub fn set_tor(&self, tor: Arc<TorP2p>) {
        let _ = self.tor.set(tor);
    }

    pub fn set_tx_tor(&self, tor: Arc<TorP2p>) {
        let _ = self.tx_tor.set(tor);
    }

    /// The Tor a transaction goes out through: Tor mode's, or the one kept for sending.
    /// None only when the user chose clearnet (or a proxy of their own, or regtest).
    pub fn sender(&self) -> Option<&Arc<TorP2p>> {
        self.tor.get().or_else(|| self.tx_tor.get())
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
    pub(crate) electrum_cache: Mutex<crate::electrum_wallet::Cache>,
    wallet_revision: AtomicU64,
    pub(crate) activity_recent: Mutex<Option<crate::activity_detail::HistoryCache>>,
    link: Arc<ScanLink>,
    external: String,
    synced: AtomicBool,
    sync_problem: std::sync::Mutex<Option<SyncProblem>>,
    /// When the wallet was last checked up to the tip (UNIX seconds, 0 never): every block.
    synced_at: AtomicU64,
    started: Instant,
    /// Height the recovery scan of this wallet started at (its birthday checkpoint).
    start_height: u32,
    /// Where the scan of this wallet starts: the birthday checkpoint for a recovery,
    /// a few blocks below the last checkpoint of a loaded state or of a synced wallet.
    scan_from: std::sync::Mutex<HashCheckpoint>,
    /// Inclusive imported intervals for the receive and change descriptor.
    ranges: ScanRanges,
    /// Whether the scanner is replaying wallet history from its birthday.
    recovering: AtomicBool,
    persist: Option<Persist>,
    /// Set by `shutdown` so a replaced wallet stops applying and persisting updates.
    stopped: AtomicBool,
    /// The descriptors, to load the saved wallet again when a checkpoint is written.
    descriptors: (&'static str, &'static str),
    /// The checkpoint saved on disk for the pass in progress, kept in the meta file.
    saved: std::sync::Mutex<Option<SavedScan>>,
    /// The checkpoint loaded when the wallet was opened, for the scanner to go on from.
    resume: std::sync::Mutex<Option<SavedScan>>,
    /// How long its first sync took, or the time spent on it in earlier runs of Nido.
    first_sync: std::sync::Mutex<FirstSync>,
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

/// How long the wallet's first sync took, for testers to compare without timing it: the
/// seconds Nido was running from the import until the wallet was whole the first time, and
/// whether it ran in Tor mode.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum FirstSync {
    /// Not synced a first time yet, after `secs` in Nido runs before this one.
    Pending {
        secs: u64,
    },
    Done {
        secs: u64,
        tor: bool,
    },
    /// Imported before Nido kept it.
    Unknown,
}

/// Where a pass that stopped before the tip left a wallet, saved now and then while the
/// filters are checked and when Nido shuts down, so a Nido started again goes on from there.
/// The wallet's transactions in the blocks already applied are in its saved state.
#[derive(Clone, Debug, PartialEq)]
pub struct SavedScan {
    /// The first filter not checked for the wallet.
    pub next: u32,
    /// The blocks its filters matched that were not applied yet, in order.
    pub blocks: Vec<BlockHash>,
    /// Where the pass started: the wallet starts there again if the checkpoint cannot be used.
    pub from: HashCheckpoint,
    /// Whether this pass is replaying wallet history.
    pub recovering: bool,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncProblem {
    InvalidChain,
    Persistence,
}

#[derive(Debug)]
pub enum UpdateError {
    Stopped,
    Invalid(anyhow::Error),
    Chain(bdk_wallet::chain::local_chain::CannotConnectError),
    Persistence(anyhow::Error),
}

/// Where a wallet's scan stands, for the scan status RPC.
#[derive(Debug, PartialEq)]
pub enum ScanState {
    Failed(SyncProblem),
    /// Checked by the shared scan, which has not reached the tip for it yet.
    Scanning {
        from: u32,
        height: u32,
        tip: u32,
    },
    /// Waiting for its turn to fill the stretch below the shared scan.
    Queued(Gap),
    /// Filling that stretch now.
    Filling(Gap),
    Synced {
        tip: u32,
    },
}

/// The file a wallet is saved to and the aggregate ChangeSet rewritten into it.
struct Persist {
    path: PathBuf,
    changes: std::sync::Mutex<ChangeSet>,
}

impl Engine {
    #[cfg(test)]
    pub fn open(
        external: &str,
        change: &str,
        network: Network,
        start_cp: HashCheckpoint,
        ranges: ScanRanges,
        data_dir: Option<&Path>,
        link: Arc<ScanLink>,
    ) -> Result<Engine> {
        Self::open_with_start(
            external, change, network, start_cp, ranges, None, data_dir, link,
        )
    }

    /// Build the wallet from the external/change descriptors, loading its saved state if
    /// there is one that covers `start_cp`, else recovering from `start_cp` (a birthday
    /// checkpoint, or genesis), checking the addresses in `ranges`. A saved state that
    /// checked fewer addresses than `ranges` is scanned again from its own start:
    /// `saved_start`, the checkpoint at that height, when `start_cp` is later.
    #[allow(clippy::too_many_arguments)]
    pub fn open_with_start(
        external: &str,
        change: &str,
        network: Network,
        start_cp: HashCheckpoint,
        ranges: ScanRanges,
        saved_start: Option<HashCheckpoint>,
        data_dir: Option<&Path>,
        link: Arc<ScanLink>,
    ) -> Result<Engine> {
        let ext: &'static str = Box::leak(external.to_string().into_boxed_str());
        let chg: &'static str = Box::leak(change.to_string().into_boxed_str());

        // Persist file for this descriptor pair, if a data dir is configured.
        let persist_path: Option<PathBuf> =
            data_dir.map(|dir| dir.join(format!("{}.json", wallet_key(ext))));
        // A persisted state only covers history from the height its scan started at. If
        // the requested start is earlier (the user set an earlier birthday), discard it
        // and recover from the new start instead.
        let persisted_start = persist_path.as_deref().and_then(read_start_height);
        let mut resume = persist_path.as_ref().is_some_and(|p| p.exists());
        let requested = start_cp.height;
        if persisted_start.is_some_and(|h| needs_rescan(h, requested)) {
            resume = false;
        }
        // A pass stopped halfway: the saved wallet holds what it applied, the checkpoint
        // where it was. Dropped with the state it belongs to.
        let checkpoint = if resume {
            persist_path.as_deref().and_then(read_checkpoint)
        } else {
            None
        };
        // One that cannot be read says the wallet was in a pass without saying where: recover it.
        if resume && checkpoint.is_none() && persist_path.as_deref().is_some_and(has_checkpoint) {
            tracing::info!("punto de control ilegible en el estado guardado; recupero de cero");
            resume = false;
        }
        // A wallet saved while filling its stretch below the shared scan lacks part of
        // that stretch, and spends in later blocks of outputs from it: recover it again, or go
        // on from the fill's checkpoint, checking every filter from there up to the tip.
        if resume && checkpoint.is_none() && persist_path.as_deref().is_some_and(read_gap_pending) {
            tracing::info!("relleno sin terminar en el estado guardado; recupero de cero");
            resume = false;
        }
        let saved = if resume { checkpoint } else { None };

        // Load persisted state if present, else create fresh. `full_cs` keeps the
        // complete aggregate ChangeSet, rewritten on every update.
        let (mut wallet, mut full_cs, loaded) = if resume {
            let p = persist_path.as_ref().unwrap();
            match load_persisted(p, ext, chg) {
                Ok((w, cs)) => (w, cs, true),
                Err(e) => {
                    tracing::warn!("no se pudo cargar estado de {p:?}: {e}; recuperando de cero");
                    let w = Wallet::create(ext, chg)
                        .network(network)
                        .create_wallet_no_persist()?;
                    (w, ChangeSet::default(), false)
                }
            }
        } else {
            let w = Wallet::create(ext, chg)
                .network(network)
                .create_wallet_no_persist()?;
            (w, ChangeSet::default(), false)
        };
        // A fresh wallet's initial staged changeset is the aggregate base.
        if !loaded && let Some(cs) = wallet.take_staged() {
            full_cs.merge(cs);
        }
        // A loaded state keeps its original start; a state from before start heights were
        // recorded is assumed to cover the requested start.
        let mut start_height = if loaded {
            persisted_start.unwrap_or(requested)
        } else {
            requested
        };
        // A 0.1.3 sidecar lacks range information. A malformed sidecar or range
        // does not prove coverage, so retain the graph and replay its filters.
        let covered = persist_path.as_deref().filter(|_| loaded).and_then(|path| {
            let meta = read_meta(path)?;
            match meta.get("ranges") {
                Some(ranges) => parse_ranges(ranges),
                None => Some(ranges_before_0_1_4(&wallet)),
            }
        });
        let replay = loaded && !covered.is_some_and(|c| crate::wallet_scan::covers(c, ranges));
        let ranges = covered.map_or(ranges, |c| crate::wallet_scan::union(c, ranges));
        let mut start_cp = start_cp;
        if replay {
            start_cp = if persisted_start.is_none() {
                crate::headers::floor_checkpoint(external, network)
            } else {
                replay_from(&wallet, start_cp, start_height, saved_start)
            };
            start_height = start_cp.height;
            tracing::info!(
                "más direcciones que las comprobadas; compruebo de nuevo desde la altura {start_height}"
            );
        }
        // A wallet that starts a recovery is marked as in a pass from the start, with nothing
        // checked yet: stopped before its first checkpoint, it recovers again, rather than
        // being loaded as a wallet synced before.
        let saved = match saved.filter(|_| loaded && !replay) {
            None if (!loaded || replay) && persist_path.is_some() => Some(SavedScan {
                next: start_cp.height,
                blocks: Vec::new(),
                from: start_cp,
                recovering: true,
            }),
            saved => saved,
        };
        // A fresh wallet starts timing its first sync; a loaded one goes on with what it saved.
        let first_sync = if loaded {
            persist_path
                .as_deref()
                .map_or(FirstSync::Unknown, read_first_sync)
        } else {
            FirstSync::Pending { secs: 0 }
        };
        // Only a checkpoint that checked something is gone on from.
        let resume_from = saved
            .clone()
            .filter(|s| s.next > s.from.height || !s.blocks.is_empty());
        // Write the base state immediately so the file exists from the start.
        if let Some(p) = &persist_path {
            if let Some(dir) = p.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            if let Err(e) = persist_changeset(p, &full_cs) {
                tracing::warn!("no se pudo persistir estado inicial en {p:?}: {e}");
            }
            if let Err(e) = write_meta(p, start_height, ranges, false, saved.as_ref(), first_sync) {
                tracing::warn!("no se pudo persistir la altura de inicio en {p:?}: {e}");
            }
        }
        // A loaded wallet catches up from its last checkpoint; a fresh one recovers.
        // A wallet saved halfway through a pass goes on with it, as it was scanned.
        let scan_from = match &saved {
            Some(s) if loaded && resume_from.is_some() => {
                tracing::info!(
                    "estado cargado de disco, con un punto de control del escaneo que iba por la mitad"
                );
                s.from
            }
            Some(s) if loaded => {
                tracing::info!(
                    "estado cargado de disco; su recuperación no llegó a la punta y empieza de nuevo"
                );
                s.from
            }
            Some(s) => s.from,
            None if loaded => {
                tracing::info!(
                    "estado cargado de disco; sync incremental desde el último checkpoint"
                );
                walk_back(&wallet)
            }
            None => start_cp,
        };
        let recovering = !loaded || replay || saved.as_ref().is_some_and(|s| s.recovering);

        Ok(Engine {
            wallet: Arc::new(Mutex::new(wallet)),
            electrum_cache: Mutex::default(),
            wallet_revision: AtomicU64::new(0),
            activity_recent: Mutex::default(),
            link,
            external: external.to_string(),
            synced: AtomicBool::new(false),
            sync_problem: std::sync::Mutex::new(None),
            synced_at: AtomicU64::new(0),
            started: Instant::now(),
            start_height,
            scan_from: std::sync::Mutex::new(scan_from),
            ranges,
            recovering: AtomicBool::new(recovering),
            persist: persist_path.map(|path| Persist {
                path,
                changes: std::sync::Mutex::new(full_cs),
            }),
            stopped: AtomicBool::new(false),
            descriptors: (ext, chg),
            saved: std::sync::Mutex::new(saved.clone()),
            resume: std::sync::Mutex::new(resume_from),
            first_sync: std::sync::Mutex::new(first_sync),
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
    pub fn files(&self, data_dir: &Path) -> [PathBuf; 4] {
        let path = data_dir.join(format!("{}.json", self.id()));
        let meta = meta_path(&path);
        // Half-written ones, left by a stop between a write and its rename, too.
        [tmp_path(&meta), tmp_path(&path), meta, path]
    }

    /// The kind of script the wallet pays to, named as Sparrow names it.
    pub fn script_type(&self) -> &'static str {
        script_type(&self.external)
    }

    /// The wallet's first receive address, which the user can find in Sparrow too.
    pub async fn first_address(&self) -> String {
        self.wallet
            .lock()
            .await
            .peek_address(KeychainKind::External, 0)
            .address
            .to_string()
    }

    pub fn start_height(&self) -> u32 {
        self.start_height
    }

    /// Where the scan of this wallet starts.
    pub fn scan_from(&self) -> HashCheckpoint {
        *self.scan_from.lock().unwrap()
    }

    /// Whether the wallet is still recovering its history.
    pub fn is_recovering(&self) -> bool {
        self.recovering.load(Ordering::Relaxed)
    }

    /// Include previously spent outputs as well, so a conflicting unconfirmed
    /// transaction is delivered even if it pays none of our scripts.
    pub async fn gossip_outpoints(&self) -> Vec<bdk_wallet::bitcoin::OutPoint> {
        self.wallet
            .lock()
            .await
            .list_output()
            .map(|o| o.outpoint)
            .collect()
    }

    pub fn change(&self) -> &str {
        self.descriptors.1
    }

    pub fn ranges(&self) -> ScanRanges {
        self.ranges
    }

    pub(crate) fn electrum_revision(&self) -> Option<u64> {
        (!self.stopped.load(Ordering::Acquire) && self.is_synced()).then(|| self.wallet_revision())
    }

    pub(crate) fn wallet_revision(&self) -> u64 {
        self.wallet_revision.load(Ordering::Acquire)
    }

    pub(crate) async fn read_wallet(&self) -> tokio::sync::MutexGuard<'_, Wallet> {
        self.wallet.lock().await
    }

    /// The current filter subscription may extend beyond the imported history interval.
    pub async fn watched_ranges(&self) -> ScanRanges {
        let wallet = self.wallet.lock().await;
        let index = wallet.spk_index();
        [KeychainKind::External, KeychainKind::Internal].map(|k| {
            let range = self.ranges[usize::from(k == KeychainKind::Internal)];
            range.watched(index.last_revealed_index(k), index.lookahead())
        })
    }

    /// Watch the imported interval during the first scan and on every subsequent sync.
    pub async fn scan(&self) -> WalletScan {
        let w = self.wallet.lock().await;
        WalletScan::new(&w, self.ranges)
    }

    /// A few blocks below the wallet's tip: where a node scanning for it starts next.
    pub async fn near_tip(&self) -> HashCheckpoint {
        walk_back(&*self.wallet.lock().await)
    }

    /// Resume the scan of a synced wallet a few blocks below its tip.
    pub async fn resume_from_tip(&self) -> HashCheckpoint {
        let cp = walk_back(&*self.wallet.lock().await);
        self.recovering.store(false, Ordering::Relaxed);
        *self.scan_from.lock().unwrap() = cp;
        cp
    }

    /// Apply an update from the scanner and save the wallet. The first one means the
    /// wallet reached the tip: the scanner sends it once the filters up to the tip were
    /// checked and the matching blocks applied.
    pub async fn apply_update(&self, update: bdk_wallet::Update) -> Result<(), UpdateError> {
        let mut wallet = self.wallet.lock().await;
        let result = self.apply(&mut wallet, update).and_then(|()| {
            if self.gap().is_none() {
                self.complete_pass(false)?;
            }
            Ok(())
        });
        self.record_result(&result);
        if result.is_ok() {
            self.synced.store(true, Ordering::Relaxed);
            self.synced_at.store(now_unix(), Ordering::Relaxed);
        }
        result
    }

    fn record_result(&self, result: &Result<(), UpdateError>) {
        let mut problem = self.sync_problem.lock().unwrap();
        *problem = match result {
            Ok(()) => None,
            Err(UpdateError::Stopped) => return,
            Err(UpdateError::Invalid(e)) => {
                tracing::warn!("actualización inválida: {e}");
                Some(SyncProblem::InvalidChain)
            }
            Err(UpdateError::Chain(e)) => {
                tracing::warn!("BDK rechazó la cadena: {e}");
                Some(SyncProblem::InvalidChain)
            }
            Err(UpdateError::Persistence(e)) => {
                tracing::warn!("no se pudo guardar la wallet: {e}");
                Some(SyncProblem::Persistence)
            }
        };
        if problem.is_some() {
            self.synced.store(false, Ordering::Relaxed);
        }
    }

    /// How long the first sync took, or has taken so far counting this run of Nido.
    pub fn first_sync_now(&self) -> FirstSync {
        match *self.first_sync.lock().unwrap() {
            FirstSync::Pending { secs } => FirstSync::Pending {
                secs: secs + self.started.elapsed().as_secs(),
            },
            other => other,
        }
    }

    // Publish completion only after the wallet state AND its checkpoint metadata are
    // committed. On a failed write the previous checkpoint stays usable for a retry.
    fn complete_pass(&self, finishing_gap: bool) -> Result<(), UpdateError> {
        if self.stopped.load(Ordering::Relaxed) {
            return Err(UpdateError::Stopped);
        }
        let previous = self.first_sync_now();
        let complete = match previous {
            FirstSync::Pending { secs } => FirstSync::Done {
                secs,
                tor: self.link.tor().is_some(),
            },
            other => other,
        };
        let mut saved = self.saved.lock().unwrap();
        if let Some(p) = &self.persist
            && (finishing_gap || saved.is_some() || previous != complete)
        {
            write_meta(
                &p.path,
                self.start_height,
                self.ranges,
                false,
                None,
                complete,
            )
            .map_err(UpdateError::Persistence)?;
        }
        *saved = None;
        *self.first_sync.lock().unwrap() = complete;
        if finishing_gap {
            *self.gap.lock().unwrap() = None;
        }
        Ok(())
    }

    /// The checkpoint the wallet was opened with, once: the scan goes on from it.
    pub fn take_resume(&self) -> Option<SavedScan> {
        self.resume.lock().unwrap().take()
    }

    /// Save where the pass is for this wallet: `found`, what the scan applied so far (on
    /// disk only; the wallet in memory changes at the end of the pass, as before), `next`, the
    /// first filter not checked, and `blocks`, matched and not applied yet. The wallet is
    /// written before the progress, each whole, so a stop between the two never makes it look
    /// further along than it is.
    pub async fn save_checkpoint(
        &self,
        found: bdk_wallet::Update,
        next: u32,
        blocks: Vec<BlockHash>,
    ) {
        let Some(p) = &self.persist else { return };
        let record = SavedScan {
            next,
            blocks,
            from: self.scan_from(),
            recovering: self.is_recovering(),
        };
        let result = self.write_checkpoint_wallet(found).await.and_then(|txs| {
            if self.stopped.load(Ordering::Relaxed) { return Ok(()); }
            write_meta(&p.path, self.start_height, self.ranges, self.gap().is_some(), Some(&record), self.first_sync_now())?;
            let pending = record.blocks.len();
            *self.saved.lock().unwrap() = Some(record);
            tracing::info!("punto de control guardado en {next}: {txs} transacciones, {pending} bloques pendientes");
            Ok(())
        });
        if let Err(e) = result {
            self.record_result(&Err(UpdateError::Persistence(e)));
        }
    }

    /// Write the saved wallet with `found` applied, and return how many transactions it holds.
    /// The first time in a pass, the meta first says the wallet is in one, with nothing
    /// checked yet: a wallet further along than its saved state is never loaded as synced.
    async fn write_checkpoint_wallet(&self, found: bdk_wallet::Update) -> Result<usize> {
        let _g = self.wallet.lock().await;
        if self.stopped.load(Ordering::Relaxed) {
            return Err(anyhow!("la wallet ya no está"));
        }
        let Some(p) = &self.persist else {
            return Err(anyhow!("sin directorio de datos"));
        };
        let marked = self.saved.lock().unwrap().is_some();
        if !marked {
            let from = self.scan_from();
            let start = SavedScan {
                next: from.height,
                blocks: Vec::new(),
                from,
                recovering: self.is_recovering(),
            };
            write_meta(
                &p.path,
                self.start_height,
                self.ranges,
                self.gap().is_some(),
                Some(&start),
                self.first_sync_now(),
            )?;
            *self.saved.lock().unwrap() = Some(start);
        }
        // Kept as what is saved from now on, though the wallet in memory does not have it yet:
        // a wallet saved meanwhile (the shared scan's update of one filling its gap) keeps it.
        let mut full_cs = p.changes.lock().unwrap();
        let (cs, txs) = with_update(&full_cs, self.descriptors, found)?;
        persist_changeset(&p.path, &cs)?;
        *full_cs = cs;
        Ok(txs)
    }

    /// Seconds since the wallet was last checked up to the tip, while it is synced.
    pub fn synced_ago(&self) -> Option<u64> {
        synced_ago(
            self.is_synced(),
            self.synced_at.load(Ordering::Relaxed),
            now_unix(),
        )
    }

    // The wallet lock also serializes shutdown with both publishing and persisting.
    fn apply(&self, wallet: &mut Wallet, update: bdk_wallet::Update) -> Result<(), UpdateError> {
        if self.stopped.load(Ordering::Relaxed) {
            return Err(UpdateError::Stopped);
        }
        let local: BTreeSet<u32> = wallet
            .local_chain()
            .iter_checkpoints()
            .map(|c| c.height())
            .collect();
        let update = thin_update(update, &local).map_err(UpdateError::Invalid)?;
        let changed = update
            .chain
            .as_ref()
            .is_some_and(|c| c.block_id() != wallet.latest_checkpoint().block_id())
            || !update.tx_update.is_empty()
            || update
                .last_active_indices
                .iter()
                .any(|(&k, &i)| wallet.derivation_index(k).is_none_or(|last| i > last));
        wallet.apply_update(update).map_err(UpdateError::Chain)?;
        if changed {
            self.wallet_revision.fetch_add(1, Ordering::Release);
        }
        let Some(p) = &self.persist else {
            return Ok(());
        };
        let mut changes = p.changes.lock().unwrap();
        if let Some(delta) = wallet.take_staged() {
            changes.merge(delta);
        }
        // Keep a valid in-memory update on write failure, along with its aggregate
        // changeset. A retry writes it even when BDK has no further staged changes.
        persist_changeset(&p.path, &changes).map_err(UpdateError::Persistence)
    }

    /// Record that the wallet joined the shared scan at `until`, above its start: the
    /// stretch from its start to there waits for its turn. Saved, so a restart before it is
    /// filled recovers the wallet again.
    pub fn begin_gap(&self, until: u32) -> Gap {
        let from = self.scan_from().height;
        let gap = Gap {
            from,
            until,
            at: from,
            running: false,
            moved_at: now_unix(),
        };
        *self.gap.lock().unwrap() = Some(gap);
        self.wallet_revision.fetch_add(1, Ordering::Release);
        self.save_meta();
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
    pub async fn apply_gap(&self, mut update: bdk_wallet::Update) -> Result<(), UpdateError> {
        let mut wallet = self.wallet.lock().await;
        let mut cp = wallet.latest_checkpoint();
        for (anchor, _) in &update.tx_update.anchors {
            cp = cp.insert(anchor.block_id);
        }
        update.chain = Some(cp);
        let result = self.apply(&mut wallet, update);
        self.record_result(&result);
        result
    }

    pub async fn end_gap(&self) -> Result<(), UpdateError> {
        let _wallet = self.wallet.lock().await;
        let result = self.complete_pass(true);
        self.record_result(&result);
        result
    }

    /// Save the meta as the wallet stands: its gap, if pending, and its checkpoint. False if
    /// it was not written.
    fn save_meta(&self) -> bool {
        // A replaced or removed wallet leaves its files to its successor, or gone.
        if self.stopped.load(Ordering::Relaxed) {
            return false;
        }
        let Some(p) = &self.persist else { return false };
        let saved = self.saved.lock().unwrap().clone();
        match write_meta(
            &p.path,
            self.start_height,
            self.ranges,
            self.gap().is_some(),
            saved.as_ref(),
            self.first_sync_now(),
        ) {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(
                    "no se pudo persistir la altura de inicio en {:?}: {e}",
                    p.path
                );
                false
            }
        }
    }

    pub fn sync_problem(&self) -> Option<SyncProblem> {
        *self.sync_problem.lock().unwrap()
    }

    /// Where this wallet's scan stands.
    pub async fn scan_state(&self) -> ScanState {
        if let Some(problem) = self.sync_problem() {
            return ScanState::Failed(problem);
        }
        match self.gap() {
            Some(gap) if gap.running => return ScanState::Filling(gap),
            // Its earlier blocks wait for their turn, whether the shared scan synced it yet or not.
            Some(gap) => return ScanState::Queued(gap),
            None => {}
        }
        if self.is_synced() {
            return ScanState::Synced {
                tip: self.tip().await.0,
            };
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
        self.synced.load(Ordering::Relaxed)
            && self.gap().is_none()
            && self.sync_problem.lock().unwrap().is_none()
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
        match self
            .pending(pass)
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
        {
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
        (
            self.blocks_fetched.load(Ordering::Relaxed),
            self.blocks_with_txs.load(Ordering::Relaxed),
        )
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
        if let Some(requester) = self.link.requester()
            && let Ok(Some(ih)) = requester.get_header(height).await
        {
            return Some(ih.header.block_hash());
        }
        let w = self.wallet.lock().await;
        w.local_chain().get(height).map(|cp| cp.hash())
    }

    /// All wallet transactions as per-output `listtransactions` entries: those in the
    /// wallet's view of the chain and mempool, and, as Core keeps them, those replaced.
    pub async fn transactions(&self) -> Vec<TxInfo> {
        let w = self.wallet.lock().await;
        let tip = w.latest_checkpoint().height();
        let canonical = canonical_confirmations(&w, tip);
        let mut out = Vec::new();
        for wtx in w.transactions() {
            out.extend(standing_entries(
                &w,
                wtx.tx_node.tx.as_ref(),
                Some(&wtx.chain_position),
                &canonical,
                tip,
            ));
        }
        for node in w.tx_graph().full_txs() {
            if !canonical.contains_key(&node.txid) && w.spk_index().is_tx_relevant(&node.tx) {
                out.extend(standing_entries(
                    &w,
                    node.tx.as_ref(),
                    None,
                    &canonical,
                    tip,
                ));
            }
        }
        out
    }

    /// The per-output entries for one transaction (empty if not in the wallet).
    pub async fn transaction(&self, txid: Txid) -> Vec<TxInfo> {
        let w = self.wallet.lock().await;
        let tip = w.latest_checkpoint().height();
        let canonical = canonical_confirmations(&w, tip);
        if let Some(wtx) = w.get_tx(txid) {
            return standing_entries(
                &w,
                wtx.tx_node.tx.as_ref(),
                Some(&wtx.chain_position),
                &canonical,
                tip,
            );
        }
        match w.tx_graph().get_tx(txid) {
            Some(tx) if w.spk_index().is_tx_relevant(&tx) => {
                standing_entries(&w, &tx, None, &canonical, tip)
            }
            _ => Vec::new(),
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
    /// A tx sent after one it conflicts with replaced it: it is seen later than that one,
    /// even within the same second, so the wallet's view keeps the replacement.
    pub async fn track_unconfirmed(&self, tx: Transaction) {
        self.track_gossip(tx, BTreeMap::new()).await;
    }

    pub async fn track_gossip(&self, tx: Transaction, indices: BTreeMap<KeychainKind, u32>) {
        let mut g = self.wallet.lock().await;
        let txid = tx.compute_txid();
        for (keychain, index) in indices {
            if g.derivation_index(keychain).is_none_or(|last| index > last) {
                self.wallet_revision.fetch_add(1, Ordering::Release);
            }
            drop(g.reveal_addresses_to(keychain, index));
        }
        if g.tx_graph()
            .get_tx_node(txid)
            .is_some_and(|n| n.last_seen.is_some())
        {
            return;
        }
        let graph = g.tx_graph();
        // BDK can select a parent through its most recently seen descendant.
        // Order the replacement after the whole branch it displaces.
        let seen = graph
            .walk_conflicts(&tx, |_, txid| Some(txid))
            .filter_map(|other| graph.get_tx_node(other)?.last_seen)
            .map(|last| last.saturating_add(1))
            .fold(now_unix(), u64::max);
        g.apply_unconfirmed_txs(vec![(tx, seen)]);
        if g.tx_graph().get_tx(txid).is_some() {
            self.wallet_revision.fetch_add(1, Ordering::Release);
        }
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
        if let Some(tor) = self.link.sender() {
            tor.send(&tx)
                .await
                .map_err(|e| anyhow!("no se pudo enviar por Tor: {e}"))?;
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

/// Confirmations at `tip` of a tx at `pos`: 0 while unconfirmed.
fn confirmations(pos: &ChainPosition<impl AnchorHeight>, tip: u32) -> i64 {
    match pos {
        ChainPosition::Confirmed { anchor, .. } => {
            (tip as i64 - anchor.anchor_height() as i64 + 1).max(0)
        }
        _ => 0,
    }
}

/// The wallet's view of the chain and mempool: its txs by txid, with their confirmations.
fn canonical_confirmations(w: &Wallet, tip: u32) -> HashMap<Txid, i64> {
    w.transactions()
        .map(|wtx| (wtx.tx_node.txid, confirmations(&wtx.chain_position, tip)))
        .collect()
}

/// Core's `walletconflicts`: the other wallet txs that spend an input of `tx`.
fn wallet_conflicts(w: &Wallet, tx: &Transaction) -> Vec<Txid> {
    let graph = w.tx_graph();
    let mut txids: Vec<Txid> = graph
        .direct_conflicts(tx)
        .map(|(_, other)| other)
        .filter(|other| {
            graph
                .get_tx(*other)
                .is_some_and(|o| w.spk_index().is_tx_relevant(&o))
        })
        .collect();
    txids.sort();
    txids.dedup();
    txids
}

/// For a tx out of the wallet's view: the txs in it that put it out, by spending an input
/// of it or of one of its ancestors.
pub(crate) fn replaced_by<T>(
    graph: &bdk_wallet::chain::TxGraph<ConfirmationBlockTime>,
    tx: &Transaction,
    canonical: &HashMap<Txid, T>,
) -> Vec<Txid> {
    let mut line: Vec<Arc<Transaction>> = vec![Arc::new(tx.clone())];
    line.extend(graph.walk_ancestors(tx.clone(), |_, ancestor| Some(ancestor)));
    let mut txids: Vec<Txid> = line
        .iter()
        .flat_map(|t| {
            graph
                .direct_conflicts(t)
                .map(|(_, other)| other)
                .collect::<Vec<_>>()
        })
        .filter(|other| canonical.contains_key(other))
        .collect();
    txids.sort();
    txids.dedup();
    txids
}

/// Core's `trusted` for an unconfirmed tx in the wallet's view: it spends only the
/// wallet's own outputs.
fn spends_only_ours(w: &Wallet, tx: &Transaction, canonical: &HashMap<Txid, i64>) -> bool {
    // As Core's CachedTxIsTrusted: every input spends the wallet's output of a wallet tx
    // that is confirmed or, unconfirmed, trusted itself.
    tx.input.iter().all(|i| {
        let parent = i.previous_output.txid;
        let ours = w
            .tx_graph()
            .get_txout(i.previous_output)
            .is_some_and(|o| w.is_mine(o.script_pubkey.clone()));
        ours && match canonical.get(&parent) {
            Some(&depth) if depth > 0 => true,
            Some(_) => w
                .tx_graph()
                .get_tx(parent)
                .is_some_and(|p| spends_only_ours(w, &p, canonical)),
            None => false,
        }
    })
}

/// The entries of a wallet tx with how it stands against the txs it conflicts with, as
/// Core lists them: `pos` is its place in the wallet's view, None if it is out of it.
///
/// A replaced tx keeps its entries, untrusted, with the txs it conflicts with, and with
/// minus the confirmations of the one that replaced it once that one confirms (Core shows
/// -1 at one). A tx out of the view that nothing replaced (never seen, or evicted) stays
/// out, as before. Cormorant drops from Sparrow a tx listed unconfirmed with conflicts and
/// not in the mempool, or listed with negative confirmations; one no longer listed it keeps.
fn standing_entries(
    w: &Wallet,
    tx: &Transaction,
    pos: Option<&ChainPosition<ConfirmationBlockTime>>,
    canonical: &HashMap<Txid, i64>,
    tip: u32,
) -> Vec<TxInfo> {
    let walletconflicts = wallet_conflicts(w, tx);
    let mut entries;
    match pos {
        Some(pos) => {
            entries = tx_to_entries(w, tx, pos, tip);
            let trusted = (!pos.is_confirmed()).then(|| spends_only_ours(w, tx, canonical));
            for e in &mut entries {
                e.walletconflicts = walletconflicts.clone();
                e.trusted = trusted;
            }
        }
        None => {
            let by = replaced_by(w.tx_graph(), tx, canonical);
            if by.is_empty() && walletconflicts.is_empty() {
                return Vec::new();
            }
            let depth = by
                .iter()
                .filter_map(|t| canonical.get(t))
                .copied()
                .max()
                .unwrap_or(0);
            // While the replacement is in the mempool Core names it here too, also when an
            // ancestor was the one replaced.
            let mempoolconflicts = if depth == 0 { by } else { Vec::new() };
            let unconfirmed = ChainPosition::<ConfirmationBlockTime>::Unconfirmed {
                first_seen: None,
                last_seen: None,
            };
            entries = tx_to_entries(w, tx, &unconfirmed, tip);
            for e in &mut entries {
                e.confirmations = -depth;
                e.walletconflicts = walletconflicts.clone();
                e.mempoolconflicts = mempoolconflicts.clone();
                e.trusted = Some(false);
                e.replaced = true;
            }
        }
    }
    entries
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

    let confirmations = confirmations(pos, tip);
    let (height, blockhash) = match pos {
        ChainPosition::Confirmed { anchor, .. } => {
            (Some(anchor.anchor_height()), Some(anchor.anchor_hash()))
        }
        _ => (None, None),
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
                walletconflicts: Vec::new(),
                mempoolconflicts: Vec::new(),
                trusted: None,
                replaced: false,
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
                walletconflicts: Vec::new(),
                mempoolconflicts: Vec::new(),
                trusted: None,
                replaced: false,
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
fn load_persisted(
    path: &Path,
    ext: &'static str,
    chg: &'static str,
) -> Result<(Wallet, ChangeSet)> {
    let json = crate::vault::read_to_string(path)?;
    let cs: ChangeSet = serde_json::from_str(&json)?;
    Ok((load_changeset(cs.clone(), ext, chg)?, cs))
}

fn load_changeset(cs: ChangeSet, ext: &'static str, chg: &'static str) -> Result<Wallet> {
    Wallet::load()
        .descriptor(KeychainKind::External, Some(ext))
        .descriptor(KeychainKind::Internal, Some(chg))
        .load_wallet_no_persist(cs)
        .map_err(|e| anyhow!("load_wallet_no_persist: {e:?}"))?
        .ok_or_else(|| anyhow!("changeset vacío o incompatible con los descriptores"))
}

/// The aggregate ChangeSet `cs` with `update` applied, and how many transactions it holds.
/// The blocks its transactions are in are anchored to the saved chain, as `apply_gap` does:
/// the wallet may have moved on since the scan began (a gap fill's, while the shared scan
/// applies new blocks).
fn with_update(
    cs: &ChangeSet,
    (ext, chg): (&'static str, &'static str),
    mut update: bdk_wallet::Update,
) -> Result<(ChangeSet, usize)> {
    let mut wallet = load_changeset(cs.clone(), ext, chg)?;
    let mut cp = wallet.latest_checkpoint();
    for (anchor, _) in &update.tx_update.anchors {
        cp = cp.insert(anchor.block_id);
    }
    update.chain = Some(cp);
    let local: BTreeSet<u32> = wallet
        .local_chain()
        .iter_checkpoints()
        .map(|c| c.height())
        .collect();
    wallet
        .apply_update(thin_update(update, &local)?)
        .map_err(|e| anyhow!("apply_update: {e:?}"))?;
    let mut cs = cs.clone();
    if let Some(delta) = wallet.take_staged() {
        cs.merge(delta);
    }
    Ok((cs, wallet.transactions().count()))
}

/// Serialize the aggregate ChangeSet to the persist file (full rewrite, whole or not at all).
fn persist_changeset(path: &Path, cs: &ChangeSet) -> Result<()> {
    crate::vault::write_atomically(&tmp_path(path), path, serde_json::to_string(cs)?)?;
    Ok(())
}

/// Where a file is written before it is renamed over `path`.
fn tmp_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    path.with_file_name(name)
}

/// Blocks kept near the tip when thinning, so a shallow reorg still finds a common point.
const TIP_KEEP: u32 = 10;

/// Keep only the checkpoints the wallet needs: genesis, the blocks its transactions are
/// anchored in, the last `TIP_KEEP` blocks, and the heights its local chain already has
/// (so merging still detects a reorg at any of them). bdk_kyoto puts every synced header
/// in the update, which otherwise bloats the local chain and the persisted ChangeSet.
fn thin_update(
    mut update: bdk_wallet::Update,
    local_heights: &BTreeSet<u32>,
) -> Result<bdk_wallet::Update> {
    let Some(cp) = update.chain.take() else {
        return Ok(update);
    };
    let tip = cp.height();
    let anchors: BTreeSet<u32> = update
        .tx_update
        .anchors
        .iter()
        .map(|(a, _)| a.block_id.height)
        .collect();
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
    read_meta(path)?
        .get("start_height")?
        .as_u64()
        .and_then(|h| u32::try_from(h).ok())
}

/// The start height saved for the wallet of `external` in `data_dir`, if it has a state.
pub fn saved_start_height(data_dir: &Path, external: &str) -> Option<u32> {
    read_start_height(&data_dir.join(format!("{}.json", wallet_key(external))))
}

/// The addresses of each keychain the saved state checked, if its meta says.
#[cfg(test)]
fn read_ranges(path: &Path) -> Option<ScanRanges> {
    parse_ranges(read_meta(path)?.get("ranges")?)
}

fn parse_ranges(ranges: &serde_json::Value) -> Option<ScanRanges> {
    // Earlier Nido desktop builds used [{start,end},{start,end}]. Read
    // both formats and normalize on the next atomic metadata write.
    if ranges.is_array() {
        let pair: ScanRanges = serde_json::from_value(ranges.clone()).ok()?;
        return pair
            .iter()
            .all(|r| r.start <= r.end && r.end <= DescriptorRange::MAX_INDEX)
            .then_some(pair);
    }
    let range = |key: &str| DescriptorRange::from_value(ranges.get(key)?).ok();
    Some([range("external")?, range("internal")?])
}

/// Addresses Nido 0.1.3 checked of each keychain, as a wallet it saved is taken to cover:
/// its recovery 1000 past the last revealed one (none, for a wallet it imported: 0 to 999),
/// and then the revealed ones and their lookahead. Taken as `[0, 1000]` at least, Core's
/// range for the 1000 Sparrow asks for, so the import of every Sparrow wallet does not
/// check them all again for one address.
fn ranges_before_0_1_4(wallet: &Wallet) -> ScanRanges {
    let index = wallet.spk_index();
    [KeychainKind::External, KeychainKind::Internal].map(|keychain| {
        let revealed = index
            .last_revealed_index(keychain)
            .map_or(0, |last| last.saturating_add(index.lookahead()));
        DescriptorRange {
            start: 0,
            end: revealed.clamp(DescriptorRange::DEFAULT.end, DescriptorRange::MAX_INDEX),
        }
    })
}

/// Where a loaded state is checked again from: its own start. `start_cp` if at it, else the
/// checkpoint at that height from the header chain; without it, the latest block at or
/// below it the wallet knows. Never later, which would leave history unchecked.
fn replay_from(
    wallet: &Wallet,
    start_cp: HashCheckpoint,
    start_height: u32,
    saved_start: Option<HashCheckpoint>,
) -> HashCheckpoint {
    if start_cp.height <= start_height {
        return start_cp;
    }
    if let Some(cp) = saved_start.filter(|cp| cp.height == start_height) {
        return cp;
    }
    let known = wallet
        .latest_checkpoint()
        .range(..=start_height)
        .next()
        .expect("a chain holds its genesis");
    tracing::warn!(
        "sin la cabecera de la altura {start_height}; compruebo desde la {}",
        known.height()
    );
    HashCheckpoint::new(known.height(), known.hash())
}

/// Whether the wallet was saved while the stretch below the shared scan was unfilled.
fn read_gap_pending(path: &Path) -> bool {
    read_meta(path)
        .and_then(|v| v.get("gap_pending")?.as_bool())
        .unwrap_or(false)
}

/// The checkpoint of a pass the wallet was saved in the middle of, if any.
fn read_checkpoint(path: &Path) -> Option<SavedScan> {
    let c = read_meta(path)?.get("checkpoint")?.clone();
    let height = |key: &str| c.get(key)?.as_u64().and_then(|h| u32::try_from(h).ok());
    let hash = |v: &serde_json::Value| BlockHash::from_str(v.as_str()?).ok();
    let blocks = c
        .get("blocks")?
        .as_array()?
        .iter()
        .map(hash)
        .collect::<Option<Vec<_>>>()?;
    Some(SavedScan {
        next: height("next")?,
        blocks,
        from: HashCheckpoint::new(height("from")?, hash(c.get("from_hash")?)?),
        recovering: c.get("recovering")?.as_bool()?,
    })
}

/// How long the wallet's first sync took, or the time spent on it so far, as its meta says.
fn read_first_sync(path: &Path) -> FirstSync {
    let Some(meta) = read_meta(path) else {
        return FirstSync::Unknown;
    };
    let secs = |v: &serde_json::Value| v.get("secs")?.as_u64();
    if let Some(done) = meta.get("first_sync")
        && let (Some(secs), Some(tor)) = (secs(done), done.get("tor").and_then(|t| t.as_bool()))
    {
        return FirstSync::Done { secs, tor };
    }
    match meta.get("sync_secs").and_then(|s| s.as_u64()) {
        Some(secs) => FirstSync::Pending { secs },
        None => FirstSync::Unknown,
    }
}

/// Whether the meta holds a checkpoint, readable or not.
fn has_checkpoint(path: &Path) -> bool {
    read_meta(path).is_some_and(|m| m.get("checkpoint").is_some())
}

/// Write the meta whole: its start height, whether its gap is pending, its checkpoint, and
/// how long its first sync took or has taken so far.
fn write_meta(
    path: &Path,
    start_height: u32,
    ranges: ScanRanges,
    gap_pending: bool,
    checkpoint: Option<&SavedScan>,
    first_sync: FirstSync,
) -> Result<()> {
    let mut meta = serde_json::json!({
        "start_height": start_height,
        "ranges": { "external": ranges[0].to_json(), "internal": ranges[1].to_json() },
        "gap_pending": gap_pending,
    });
    match first_sync {
        FirstSync::Pending { secs } => meta["sync_secs"] = serde_json::json!(secs),
        FirstSync::Done { secs, tor } => {
            meta["first_sync"] = serde_json::json!({ "secs": secs, "tor": tor })
        }
        FirstSync::Unknown => {}
    }
    if let Some(c) = checkpoint {
        meta["checkpoint"] = serde_json::json!({
            "next": c.next,
            "blocks": c.blocks.iter().map(|b| b.to_string()).collect::<Vec<_>>(),
            "from": c.from.height,
            "from_hash": c.from.hash.to_string(),
            "recovering": c.recovering,
        });
    }
    let meta_path = meta_path(path);
    crate::vault::write_atomically(&tmp_path(&meta_path), &meta_path, meta.to_string())?;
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
    fn a_transaction_goes_out_through_the_tor_of_tor_mode_or_the_one_kept_for_sending() {
        let tor_p2p = || {
            Arc::new(TorP2p::new(
                "127.0.0.1:9".parse().unwrap(),
                Network::Signet,
                Arc::new(crate::peer_book::PeerBook::open(None, vec![])),
            ))
        };
        let clear = ScanLink::default();
        assert!(
            clear.sender().is_none(),
            "clearnet chosen: through the node's peers"
        );
        let sending = ScanLink::default();
        let only_tx = tor_p2p();
        sending.set_tx_tor(only_tx.clone());
        assert!(
            sending.tor().is_none(),
            "blocks still come over the normal network"
        );
        assert!(
            Arc::ptr_eq(sending.sender().unwrap(), &only_tx),
            "transactions go through Tor"
        );
        let tor_mode = ScanLink::default();
        let all = tor_p2p();
        tor_mode.set_tor(all.clone());
        assert!(Arc::ptr_eq(tor_mode.sender().unwrap(), &all));
    }

    #[test]
    fn the_idle_time_counts_from_the_last_move() {
        assert_eq!(idle_secs(0, 1_000), None, "no node yet");
        assert_eq!(idle_secs(900, 1_000), Some(100));
        assert_eq!(
            idle_secs(1_100, 1_000),
            Some(0),
            "a clock step back is not negative"
        );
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
        let xpub = Xpub::from_priv(
            &secp,
            &Xpriv::new_master(Network::Regtest, &[7; 32]).unwrap(),
        );
        let link = Arc::new(ScanLink::default());
        let engine = Engine::open(
            &format!("wpkh({xpub}/0/*)"),
            &format!("wpkh({xpub}/1/*)"),
            Network::Regtest,
            HashCheckpoint::from_genesis(Network::Regtest),
            [DescriptorRange { start: 0, end: 9 }; 2],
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
        let xpub = Xpub::from_priv(
            &secp,
            &Xpriv::new_master(Network::Regtest, &[7; 32]).unwrap(),
        );
        Engine::open(
            &format!("wpkh({xpub}/0/*)"),
            &format!("wpkh({xpub}/1/*)"),
            Network::Regtest,
            HashCheckpoint::from_genesis(Network::Regtest),
            [DescriptorRange { start: 0, end: 9 }; 2],
            None,
            Arc::new(ScanLink::default()),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn gossip_reaches_the_imported_boundary_and_extends_the_lookahead() {
        use bdk_wallet::bitcoin::{
            Amount, OutPoint, Transaction, TxIn, TxOut, absolute, transaction,
        };
        let mut e = test_engine();
        e.ranges = [DescriptorRange { start: 0, end: 100 }; 2];
        let mut scan = e.scan().await;
        for i in [100, 101] {
            let script = e
                .wallet
                .lock()
                .await
                .peek_address(KeychainKind::External, i)
                .script_pubkey();
            assert!(scan.scripts().contains(&script));
            let tx = Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([1; 32]), i),
                    ..Default::default()
                }],
                output: vec![TxOut {
                    script_pubkey: script,
                    value: Amount::from_sat(10_000),
                }],
            };
            let point = OutPoint::new(tx.compute_txid(), 0);
            e.track_gossip(tx.clone(), scan.gossip_indices(&tx)).await;
            let [receive, change] = e.watched_ranges().await;
            assert!(receive.end > i);
            assert_eq!(change, e.ranges()[1], "only the receive subscription grew");
            assert!(e.gossip_outpoints().await.contains(&point));
            assert!(e.mempool_entry(point.txid).await.is_some());
        }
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
        assert_eq!(
            gap.at, gap.from,
            "not «filters checked» while they are checked again"
        );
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
        assert_eq!(
            synced_ago(false, 1_000, 1_420),
            None,
            "not while it is being scanned"
        );
        assert_eq!(synced_ago(true, 0, 1_420), None, "never checked");
        assert_eq!(
            synced_ago(true, 1_500, 1_420),
            Some(0),
            "a clock moved back"
        );
    }

    #[test]
    fn rescan_only_when_requested_start_is_earlier() {
        assert!(
            needs_rescan(320_000, 180_000),
            "earlier birthday must rescan"
        );
        assert!(
            !needs_rescan(180_000, 180_000),
            "same start is already covered"
        );
        assert!(
            !needs_rescan(180_000, 320_000),
            "later birthday is already covered"
        );
    }

    #[test]
    fn start_height_meta_roundtrip() {
        let dir = std::env::temp_dir().join(format!("nido-meta-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("abcdef0123456789.json");
        assert_eq!(read_start_height(&p), None, "no meta file yet");
        write_meta(
            &p,
            240_000,
            [DescriptorRange { start: 0, end: 9 }; 2],
            false,
            None,
            FirstSync::Unknown,
        )
        .unwrap();
        assert_eq!(read_start_height(&p), Some(240_000));
        assert!(!read_gap_pending(&p));
        write_meta(
            &p,
            240_000,
            [DescriptorRange { start: 0, end: 9 }; 2],
            true,
            None,
            FirstSync::Unknown,
        )
        .unwrap();
        assert_eq!(read_start_height(&p), Some(240_000));
        assert!(
            read_gap_pending(&p),
            "a wallet saved mid-fill is recovered again"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn with_a_password_the_wallet_and_its_scan_height_are_saved_encrypted() {
        let dir = std::env::temp_dir().join(format!("nido-meta-cifrado-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = crate::vault::Vault::open(dir.clone(), vec![dir.clone()]);
        vault.set_password(Some("secreta"), None).unwrap();
        let p = dir.join("abcdef0123456789.json");
        write_meta(
            &p,
            240_000,
            [DescriptorRange { start: 0, end: 9 }; 2],
            false,
            None,
            FirstSync::Unknown,
        )
        .unwrap();
        persist_changeset(&p, &ChangeSet::default()).unwrap();
        for file in [p.clone(), meta_path(&p)] {
            let raw = String::from_utf8_lossy(&std::fs::read(&file).unwrap()).to_string();
            assert!(
                raw.starts_with("NIDO-CIFRADO-1") && !raw.contains("240000"),
                "{file:?}"
            );
        }
        assert_eq!(read_start_height(&p), Some(240_000));
        let cs: ChangeSet =
            serde_json::from_str(&crate::vault::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(cs, ChangeSet::default());
        vault.forget().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn block_id(h: u32) -> bdk_wallet::chain::BlockId {
        bdk_wallet::chain::BlockId {
            height: h,
            hash: BlockHash::hash(&h.to_le_bytes()),
        }
    }

    #[test]
    fn thin_update_keeps_genesis_anchors_tip_and_local_heights() {
        let cp = bdk_wallet::chain::CheckPoint::from_block_ids((0..=100).map(block_id)).unwrap();
        let mut update = bdk_wallet::Update {
            chain: Some(cp),
            ..Default::default()
        };
        let anchor = bdk_wallet::chain::ConfirmationBlockTime {
            block_id: block_id(40),
            confirmation_time: 0,
        };
        update.tx_update.anchors.insert((anchor, Txid::all_zeros()));
        let local: BTreeSet<u32> = [0, 50, 200].into_iter().collect();

        let thin = thin_update(update, &local).unwrap();

        let chain = thin.chain.expect("chain kept");
        let heights: Vec<u32> = chain
            .iter()
            .map(|c| c.height())
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let mut expected = vec![0, 40, 50];
        expected.extend(91..=100);
        assert_eq!(heights, expected);
        assert_eq!(
            chain.get(40).unwrap().hash(),
            block_id(40).hash,
            "kept blocks keep their hash"
        );
        assert_eq!(
            thin.tx_update.anchors.len(),
            1,
            "transactions are untouched"
        );
    }

    #[tokio::test]
    async fn a_disconnected_update_keeps_the_last_valid_wallet_and_its_checkpoint() {
        let dir = temp_dir("rejected-update");
        let e = saved_engine(&dir);
        let path = &e.persist.as_ref().unwrap().path;
        let before = read_checkpoint(path).unwrap();
        let cp = bdk_wallet::chain::CheckPoint::new(block_id(5));
        let result = e
            .apply_update(bdk_wallet::Update {
                chain: Some(cp),
                ..Default::default()
            })
            .await;
        assert!(matches!(result, Err(UpdateError::Chain(_))));
        assert_eq!(e.tip().await.0, 0);
        assert_eq!(
            e.scan_state().await,
            ScanState::Failed(SyncProblem::InvalidChain)
        );
        assert!(!e.is_synced());
        assert_eq!(read_checkpoint(path), Some(before));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn persistence_failure_remains_visible_until_both_writes_succeed() {
        let dir = temp_dir("retry-update");
        let e = saved_engine(&dir);
        let path = &e.persist.as_ref().unwrap().path;
        let before = read_checkpoint(path).unwrap();
        for file in [path.clone(), meta_path(path)] {
            let blocked = tmp_path(&file);
            std::fs::create_dir(&blocked).unwrap();
            let result = e.apply_update(payment_at(&e, 0, 5).await).await;
            assert!(matches!(result, Err(UpdateError::Persistence(_))));
            assert_eq!(
                e.scan_state().await,
                ScanState::Failed(SyncProblem::Persistence)
            );
            assert!(!e.is_synced());
            assert_eq!(read_checkpoint(path), Some(before.clone()));
            assert_eq!(e.saved.lock().unwrap().as_ref(), Some(&before));
            std::fs::remove_dir(blocked).unwrap();
        }
        e.apply_update(bdk_wallet::Update::default()).await.unwrap();
        assert!(e.is_synced());
        assert_eq!(read_checkpoint(path), None);
        assert_eq!(saved_engine(&dir).balance_sat().await, 50_000);
        e.shutdown().await;
        assert!(matches!(
            e.apply_update(bdk_wallet::Update::default()).await,
            Err(UpdateError::Stopped)
        ));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_new_wallet_keeps_how_long_its_first_sync_took() {
        let dir = temp_dir("first-sync");
        let engine = saved_engine(&dir);
        assert!(matches!(engine.first_sync_now(), FirstSync::Pending { .. }));
        let found = payment_at(&engine, 0, 5).await;
        engine.apply_update(found).await.unwrap();
        let FirstSync::Done { secs, tor } = engine.first_sync_now() else {
            panic!("not recorded")
        };
        assert!(!tor, "Nido without Tor");
        // Kept as it was, not timed again by later syncs or after a restart.
        engine
            .apply_update(bdk_wallet::Update::default())
            .await
            .unwrap();
        assert_eq!(engine.first_sync_now(), FirstSync::Done { secs, tor });
        drop(engine);
        assert_eq!(
            saved_engine(&dir).first_sync_now(),
            FirstSync::Done { secs, tor }
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_first_sync_counts_the_time_of_earlier_runs_of_nido() {
        let dir = temp_dir("first-sync-runs");
        let engine = saved_engine(&dir);
        let path = engine.persist.as_ref().unwrap().path.clone();
        drop(engine);
        // Stopped after 100 s of a first sync that had not finished.
        write_meta(
            &path,
            0,
            [DescriptorRange { start: 0, end: 9 }; 2],
            false,
            None,
            FirstSync::Pending { secs: 100 },
        )
        .unwrap();
        let FirstSync::Pending { secs } = saved_engine(&dir).first_sync_now() else {
            panic!("not pending")
        };
        assert!((100..110).contains(&secs), "{secs}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_wallet_imported_before_nido_kept_it_shows_no_first_sync() {
        let dir = temp_dir("first-sync-old");
        let engine = saved_engine(&dir);
        let path = engine.persist.as_ref().unwrap().path.clone();
        drop(engine);
        // The meta as an earlier Nido wrote it.
        write_meta(
            &path,
            0,
            [DescriptorRange { start: 0, end: 9 }; 2],
            false,
            None,
            FirstSync::Unknown,
        )
        .unwrap();
        let engine = saved_engine(&dir);
        engine
            .apply_update(bdk_wallet::Update::default())
            .await
            .unwrap();
        assert_eq!(
            engine.first_sync_now(),
            FirstSync::Unknown,
            "a later sync is not its first"
        );
        assert!(read_meta(&path).unwrap().get("first_sync").is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A wallet saved in its own temp dir, recovering from genesis.
    fn saved_engine(dir: &Path) -> Engine {
        use bdk_wallet::bitcoin::bip32::{Xpriv, Xpub};
        let secp = bdk_wallet::bitcoin::secp256k1::Secp256k1::new();
        let xpub = Xpub::from_priv(
            &secp,
            &Xpriv::new_master(Network::Regtest, &[9; 32]).unwrap(),
        );
        Engine::open(
            &format!("wpkh({xpub}/0/*)"),
            &format!("wpkh({xpub}/1/*)"),
            Network::Regtest,
            HashCheckpoint::from_genesis(Network::Regtest),
            [DescriptorRange { start: 0, end: 9 }; 2],
            Some(dir),
            Arc::new(ScanLink::default()),
        )
        .unwrap()
    }

    /// The wallet of `saved_engine`, opened from `start` to check `ranges`.
    fn saved_engine_with(
        dir: &Path,
        start: HashCheckpoint,
        ranges: ScanRanges,
        saved_start: Option<HashCheckpoint>,
    ) -> Engine {
        use bdk_wallet::bitcoin::bip32::{Xpriv, Xpub};
        let secp = bdk_wallet::bitcoin::secp256k1::Secp256k1::new();
        let xpub = Xpub::from_priv(
            &secp,
            &Xpriv::new_master(Network::Regtest, &[9; 32]).unwrap(),
        );
        let (ext, chg) = (format!("wpkh({xpub}/0/*)"), format!("wpkh({xpub}/1/*)"));
        Engine::open_with_start(
            &ext,
            &chg,
            Network::Regtest,
            start,
            ranges,
            saved_start,
            Some(dir),
            Arc::new(ScanLink::default()),
        )
        .unwrap()
    }

    fn ranges_to(end: u32) -> ScanRanges {
        [DescriptorRange { start: 0, end }; 2]
    }

    #[tokio::test]
    async fn a_saved_wallet_asked_for_more_addresses_checks_them_again_from_its_own_start() {
        let dir = temp_dir("wider-range");
        let start = HashCheckpoint::new(40, BlockHash::hash(b"40"));
        let engine = saved_engine_with(&dir, start, TEST_RANGES, None);
        engine
            .apply_update(payment_at(&engine, 0, 50).await)
            .await
            .unwrap();
        drop(engine);

        // Imported again with "now", which resolves higher, and more addresses.
        let now = HashCheckpoint::new(200, BlockHash::hash(b"200"));
        let wider = saved_engine_with(&dir, now, ranges_to(20), Some(start));
        assert!(wider.is_recovering());
        assert_eq!(
            (wider.start_height(), wider.scan_from()),
            (40, start),
            "from its own start"
        );
        assert_eq!(wider.balance_sat().await, 50_000, "what it found stays");
        assert!(wider.take_resume().is_none());
        assert_eq!(wider.ranges(), ranges_to(20));
        let path = wider.persist.as_ref().unwrap().path.clone();
        assert_eq!(read_ranges(&path), Some(ranges_to(20)));
        drop(wider);
        // Stopped before the pass ends, it goes on recovering from there.
        let again = saved_engine_with(&dir, now, ranges_to(20), None);
        assert!(again.is_recovering());
        assert_eq!(again.scan_from(), start);
        again
            .apply_update(bdk_wallet::Update::default())
            .await
            .unwrap();
        drop(again);
        // Once it reached the tip, it is a wallet synced before, for those addresses.
        let done = saved_engine_with(&dir, now, ranges_to(20), None);
        assert!(!done.is_recovering());
        assert_eq!(done.scan_from(), done.near_tip().await);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn without_the_header_of_its_start_a_wallet_checks_again_from_a_block_below_it() {
        let dir = temp_dir("wider-range-no-header");
        let start = HashCheckpoint::new(40, BlockHash::hash(b"40"));
        let engine = saved_engine_with(&dir, start, TEST_RANGES, None);
        engine
            .apply_update(payment_at(&engine, 0, 50).await)
            .await
            .unwrap();
        drop(engine);
        let now = HashCheckpoint::new(200, BlockHash::hash(b"200"));
        let wider = saved_engine_with(&dir, now, ranges_to(20), None);
        assert!(wider.is_recovering());
        assert!(
            wider.scan_from().height <= 40,
            "never later than its start: {:?}",
            wider.scan_from()
        );
        assert_eq!(
            wider.scan_from(),
            HashCheckpoint::from_genesis(Network::Regtest),
            "the only block it knows below"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn the_mempool_is_watched_for_the_revealed_addresses_and_their_lookahead() {
        let engine = test_engine();
        let at = |e: &Engine, keychain, i: u32| {
            let e = e.wallet.try_lock().unwrap();
            e.peek_address(keychain, i).script_pubkey()
        };
        // A new wallet: its first 100 of each keychain, as before.
        let watched: std::collections::HashSet<_> =
            engine.scan().await.gossip_scripts().cloned().collect();
        for keychain in [KeychainKind::External, KeychainKind::Internal] {
            assert!(watched.contains(&at(&engine, keychain, 99)));
            assert!(!watched.contains(&at(&engine, keychain, 100)));
        }
        // Addresses revealed past them: watched with their lookahead.
        let used = bdk_wallet::Update {
            last_active_indices: [(KeychainKind::External, 150)].into(),
            ..Default::default()
        };
        engine.apply_update(used).await.unwrap();
        let watched: std::collections::HashSet<_> =
            engine.scan().await.gossip_scripts().cloned().collect();
        assert!(
            watched.contains(&at(&engine, KeychainKind::External, 175)),
            "150 and its lookahead of 25"
        );
        assert!(!watched.contains(&at(&engine, KeychainKind::External, 176)));
        assert!(watched.contains(&at(&engine, KeychainKind::Internal, 99)));
    }

    #[tokio::test]
    async fn a_wallet_saved_before_ranges_were_kept_covers_its_revealed_addresses_and_their_lookahead()
     {
        let dir = temp_dir("legacy-revealed");
        let engine = saved_engine(&dir);
        let used = bdk_wallet::Update {
            last_active_indices: [(KeychainKind::External, 1200)].into(),
            ..Default::default()
        };
        engine.apply_update(used).await.unwrap();
        let path = engine.persist.as_ref().unwrap().path.clone();
        drop(engine);
        // The meta as 0.1.3 wrote it.
        let mut meta = read_meta(&path).unwrap();
        meta.as_object_mut().unwrap().remove("ranges");
        std::fs::write(meta_path(&path), meta.to_string()).unwrap();

        let engine = saved_engine_with(
            &dir,
            HashCheckpoint::from_genesis(Network::Regtest),
            [DescriptorRange::DEFAULT; 2],
            None,
        );
        assert!(!engine.is_recovering(), "covered: not scanned again");
        assert_eq!(
            engine.ranges(),
            [
                DescriptorRange {
                    start: 0,
                    end: 1225
                },
                DescriptorRange::DEFAULT
            ]
        );
        assert_eq!(read_ranges(&path), Some(engine.ranges()), "written down");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_saved_wallet_asked_for_fewer_addresses_keeps_checking_all_it_did() {
        let dir = temp_dir("narrower-range");
        let engine = saved_engine_with(
            &dir,
            HashCheckpoint::from_genesis(Network::Regtest),
            ranges_to(20),
            None,
        );
        engine
            .apply_update(payment_at(&engine, 0, 50).await)
            .await
            .unwrap();
        drop(engine);
        let engine = saved_engine_with(
            &dir,
            HashCheckpoint::from_genesis(Network::Regtest),
            ranges_to(5),
            None,
        );
        assert!(!engine.is_recovering());
        assert_eq!(engine.ranges(), ranges_to(20));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("nido-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// What a scan of `engine` found: a payment to its address `index` in the block at `height`.
    async fn payment_at(engine: &Engine, index: u32, height: u32) -> bdk_wallet::Update {
        use bdk_wallet::bitcoin::{Amount, OutPoint, TxIn, TxOut, absolute, transaction};
        use bdk_wallet::chain::{ConfirmationBlockTime, TxUpdate};
        let w = engine.wallet.lock().await;
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: w
                    .peek_address(KeychainKind::External, index)
                    .script_pubkey(),
            }],
        };
        // As a scan builds it: from the wallet's tip, with the block inserted.
        let cp = w.latest_checkpoint().insert(block_id(height));
        let mut tx_update = TxUpdate::default();
        tx_update.anchors.insert((
            ConfirmationBlockTime {
                block_id: block_id(height),
                confirmation_time: 0,
            },
            tx.compute_txid(),
        ));
        tx_update.txs.push(Arc::new(tx));
        bdk_wallet::Update {
            tx_update,
            last_active_indices: [(KeychainKind::External, index)].into_iter().collect(),
            chain: Some(cp),
        }
    }

    #[tokio::test]
    async fn a_wallet_reopened_from_its_checkpoint_goes_on_from_there_still_recovering() {
        let dir = temp_dir("checkpoint");
        let engine = saved_engine(&dir);
        assert!(
            engine.take_resume().is_none(),
            "a new wallet has no checkpoint"
        );
        let pending = BlockHash::hash(b"pending");
        let found = payment_at(&engine, 0, 50).await;
        engine.save_checkpoint(found, 120, vec![pending]).await;
        // Only on disk: the wallet in memory changes at the end of the pass, as before.
        assert_eq!(engine.balance_sat().await, 0);
        drop(engine);

        let engine = saved_engine(&dir);
        let resume = engine.take_resume().expect("the checkpoint is loaded");
        assert_eq!(resume.next, 120);
        assert_eq!(resume.blocks, vec![pending]);
        assert_eq!(
            resume.from,
            HashCheckpoint::from_genesis(Network::Regtest),
            "where the pass started"
        );
        assert!(
            engine.is_recovering(),
            "its recovery range is checked until the tip"
        );
        assert_eq!(
            engine.scan_from(),
            resume.from,
            "without the checkpoint, the pass starts over"
        );
        assert_eq!(
            engine.balance_sat().await,
            50_000,
            "the transactions of the blocks applied"
        );
        assert!(engine.take_resume().is_none(), "handed to the scanner once");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn desktop_range_metadata_is_normalized_without_restarting_a_saved_scan() {
        let dir = temp_dir("desktop-ranges");
        let engine = saved_engine(&dir);
        engine
            .apply_update(payment_at(&engine, 0, 50).await)
            .await
            .unwrap();
        let path = engine.persist.as_ref().unwrap().path.clone();
        drop(engine);
        let mut meta = read_meta(&path).unwrap();
        meta["ranges"] = serde_json::json!(TEST_RANGES);
        std::fs::write(meta_path(&path), meta.to_string()).unwrap();
        let restored = saved_engine(&dir);
        assert!(!restored.is_recovering());
        assert_eq!(restored.balance_sat().await, 50_000);
        assert_eq!(
            read_meta(&path).unwrap()["ranges"]["external"],
            serde_json::json!([0, 9])
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn legacy_range_replays_from_birth_and_keeps_the_existing_balance() {
        let dir = temp_dir("replay-old-range");
        let engine = saved_engine(&dir);
        engine
            .apply_update(payment_at(&engine, 0, 50).await)
            .await
            .unwrap();
        let path = engine.persist.as_ref().unwrap().path.clone();
        drop(engine);
        let mut meta = read_meta(&path).unwrap();
        meta.as_object_mut().unwrap().remove("ranges");
        std::fs::write(meta_path(&path), meta.to_string()).unwrap();
        // The default 0.1.3 range is covered. Request one address past it.
        let restored = saved_engine_with(
            &dir,
            HashCheckpoint::from_genesis(Network::Regtest),
            ranges_to(1001),
            None,
        );
        assert_eq!(restored.balance_sat().await, 50_000);
        assert!(restored.is_recovering());
        assert_eq!(
            restored.scan_from(),
            HashCheckpoint::from_genesis(Network::Regtest)
        );
        assert!(restored.take_resume().is_none());
        restored
            .apply_update(bdk_wallet::Update::default())
            .await
            .unwrap();
        drop(restored);
        assert!(
            !saved_engine(&dir).is_recovering(),
            "range migration is performed once"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_wallet_saved_without_a_checkpoint_is_loaded_as_before() {
        let dir = temp_dir("no-checkpoint");
        let engine = saved_engine(&dir);
        engine
            .apply_update(payment_at(&engine, 0, 50).await)
            .await
            .unwrap();
        drop(engine);

        let engine = saved_engine(&dir);
        assert!(engine.take_resume().is_none());
        assert!(
            !engine.is_recovering(),
            "a wallet synced before resumes near its tip"
        );
        assert_eq!(
            engine.scan_from(),
            engine.near_tip().await,
            "it goes on from its last checkpoint"
        );
        assert_eq!(engine.balance_sat().await, 50_000);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn the_checkpoint_goes_once_the_wallet_reaches_the_tip() {
        let dir = temp_dir("checkpoint-done");
        let engine = saved_engine(&dir);
        engine
            .save_checkpoint(payment_at(&engine, 0, 50).await, 120, Vec::new())
            .await;
        engine
            .apply_update(payment_at(&engine, 0, 50).await)
            .await
            .unwrap();
        let path = dir.join(format!("{}.json", engine.id()));
        assert!(read_checkpoint(&path).is_none(), "the pass reached the tip");
        drop(engine);

        let engine = saved_engine(&dir);
        assert!(engine.take_resume().is_none());
        assert!(!engine.is_recovering());
        assert_eq!(engine.balance_sat().await, 50_000);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_crash_after_the_first_wallet_write_still_finds_the_wallet_in_its_pass() {
        let dir = temp_dir("checkpoint-crash");
        let engine = saved_engine(&dir);
        // The first save: the wallet is written, and Nido dies before its progress.
        let update = payment_at(&engine, 0, 50).await;
        engine.write_checkpoint_wallet(update).await.unwrap();
        drop(engine);

        let engine = saved_engine(&dir);
        let path = dir.join(format!("{}.json", engine.id()));
        let marker =
            read_checkpoint(&path).expect("the pass was marked before the wallet was written");
        assert_eq!(marker.next, marker.from.height, "nothing counts as checked");
        assert!(marker.blocks.is_empty());
        assert!(
            engine.take_resume().is_none(),
            "nothing to go on from: the pass starts over"
        );
        assert_eq!(engine.scan_from(), marker.from);
        assert!(
            engine.is_recovering(),
            "never loaded as a synced wallet that checks its lookahead only"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_wallet_with_its_gap_pending_and_no_checkpoint_recovers_from_zero() {
        let dir = temp_dir("gap-no-checkpoint");
        let engine = saved_engine(&dir);
        engine
            .apply_update(payment_at(&engine, 0, 50).await)
            .await
            .unwrap();
        engine.begin_gap(100);
        drop(engine);

        let engine = saved_engine(&dir);
        assert!(engine.take_resume().is_none());
        assert!(
            engine.is_recovering(),
            "as before: the gap is recovered again from the start"
        );
        assert_eq!(engine.balance_sat().await, 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_gap_fill_saved_halfway_goes_on_from_its_checkpoint() {
        let dir = temp_dir("gap-checkpoint");
        let engine = saved_engine(&dir);
        // Synced by the shared scan above its gap, then its gap fill found a payment at 50.
        engine
            .apply_update(payment_at(&engine, 1, 150).await)
            .await
            .unwrap();
        engine.begin_gap(100);
        engine
            .save_checkpoint(payment_at(&engine, 0, 50).await, 60, Vec::new())
            .await;
        // The shared scan applies a new block meanwhile: the gap's payment stays saved.
        engine
            .apply_update(payment_at(&engine, 2, 160).await)
            .await
            .unwrap();
        let path = dir.join(format!("{}.json", engine.id()));
        assert!(
            read_checkpoint(&path).is_some(),
            "the gap is still being filled"
        );
        drop(engine);

        let engine = saved_engine(&dir);
        let resume = engine.take_resume().expect("the gap fill's checkpoint");
        assert_eq!(resume.next, 60);
        assert!(engine.is_recovering());
        assert_eq!(
            engine.balance_sat().await,
            150_000,
            "the shared scan's payments and the gap's so far"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn the_checkpoint_goes_once_the_gap_is_filled() {
        let dir = temp_dir("gap-done");
        let engine = saved_engine(&dir);
        engine.begin_gap(100);
        engine
            .save_checkpoint(payment_at(&engine, 0, 50).await, 60, Vec::new())
            .await;
        engine.end_gap().await.unwrap();
        let path = dir.join(format!("{}.json", engine.id()));
        assert!(read_checkpoint(&path).is_none());
        assert!(!read_gap_pending(&path));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_new_wallet_stopped_before_its_first_checkpoint_recovers_from_its_start_again() {
        let dir = temp_dir("fresh-kill");
        let engine = saved_engine(&dir);
        let start = engine.scan_from();
        drop(engine);

        let engine = saved_engine(&dir);
        assert!(
            engine.is_recovering(),
            "never loaded as a synced wallet that checks its lookahead only"
        );
        assert_eq!(engine.scan_from(), start);
        assert!(
            engine.take_resume().is_none(),
            "nothing checked yet: no checkpoint to go on from"
        );
        // Its pass reaches the tip: from then on it is a wallet synced before.
        engine
            .apply_update(payment_at(&engine, 0, 50).await)
            .await
            .unwrap();
        drop(engine);
        let engine = saved_engine(&dir);
        assert!(!engine.is_recovering());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_checkpoint_that_cannot_be_read_recovers_the_wallet_from_its_start() {
        let dir = temp_dir("garbled-checkpoint");
        let engine = saved_engine(&dir);
        engine
            .apply_update(payment_at(&engine, 0, 50).await)
            .await
            .unwrap();
        let path = dir.join(format!("{}.json", engine.id()));
        drop(engine);
        let meta = serde_json::json!({ "start_height": 0, "gap_pending": false, "checkpoint": { "next": "x" } });
        std::fs::write(meta_path(&path), meta.to_string()).unwrap();

        let engine = saved_engine(&dir);
        assert!(
            engine.is_recovering(),
            "not loaded as synced with its lookahead only"
        );
        assert_eq!(
            engine.scan_from(),
            HashCheckpoint::from_genesis(Network::Regtest),
            "from its start"
        );
        assert!(engine.take_resume().is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn removing_a_wallet_takes_its_half_written_files_too() {
        let dir = temp_dir("files");
        let engine = saved_engine(&dir);
        let names: Vec<String> = engine
            .files(&dir)
            .iter()
            .map(|f| f.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        let id = engine.id();
        for name in [
            format!("{id}.json"),
            format!("{id}.meta.json"),
            format!("{id}.json.tmp"),
            format!("{id}.meta.json.tmp"),
        ] {
            assert!(names.contains(&name), "{name} in {names:?}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_wallet_and_its_meta_are_replaced_whole() {
        let dir = temp_dir("atomic");
        let p = dir.join("abcdef0123456789.json");
        persist_changeset(&p, &ChangeSet::default()).unwrap();
        let saved = SavedScan {
            next: 120,
            blocks: vec![BlockHash::hash(b"a"), BlockHash::hash(b"b")],
            from: HashCheckpoint::new(7, BlockHash::hash(b"from")),
            recovering: true,
        };
        write_meta(
            &p,
            5,
            [DescriptorRange { start: 0, end: 9 }; 2],
            false,
            Some(&saved),
            FirstSync::Unknown,
        )
        .unwrap();
        assert_eq!(read_checkpoint(&p), Some(saved));
        assert_eq!(read_start_height(&p), Some(5));
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(left.len(), 2, "no temp file left: {left:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn thin_update_without_chain_is_a_noop() {
        let thin = thin_update(bdk_wallet::Update::default(), &BTreeSet::new()).unwrap();
        assert!(thin.chain.is_none());
    }
}

/// Wallets with a replaced (RBF) send, for the tests of the engine and of the RPC methods.
#[cfg(test)]
pub(crate) mod rbf_support {
    use super::*;
    use bdk_wallet::bitcoin::{Amount, OutPoint, TxIn, TxOut, absolute, transaction};
    use bdk_wallet::chain::{BlockId, ConfirmationBlockTime, TxUpdate};

    pub fn block_id(h: u32) -> BlockId {
        BlockId {
            height: h,
            hash: BlockHash::hash(&h.to_le_bytes()),
        }
    }

    /// An engine on fixed regtest keys, with no node and no data dir.
    pub fn engine() -> Engine {
        use bdk_wallet::bitcoin::bip32::{Xpriv, Xpub};
        let secp = bdk_wallet::bitcoin::secp256k1::Secp256k1::new();
        let xpub = Xpub::from_priv(
            &secp,
            &Xpriv::new_master(Network::Regtest, &[9; 32]).unwrap(),
        );
        Engine::open(
            &format!("wpkh({xpub}/0/*)"),
            &format!("wpkh({xpub}/1/*)"),
            Network::Regtest,
            HashCheckpoint::from_genesis(Network::Regtest),
            [DescriptorRange { start: 0, end: 9 }; 2],
            None,
            Arc::new(ScanLink::default()),
        )
        .unwrap()
    }

    /// Confirm `tx` in the block at `height`, which becomes the wallet's tip.
    pub async fn confirm(engine: &Engine, tx: &Transaction, height: u32) {
        let mut w = engine.wallet.lock().await;
        let cp = w.latest_checkpoint().insert(block_id(height));
        let mut tx_update = TxUpdate::default();
        tx_update.anchors.insert((
            ConfirmationBlockTime {
                block_id: block_id(height),
                confirmation_time: 0,
            },
            tx.compute_txid(),
        ));
        tx_update.txs.push(Arc::new(tx.clone()));
        w.apply_update(bdk_wallet::Update {
            tx_update,
            chain: Some(cp),
            ..Default::default()
        })
        .unwrap();
    }

    /// A block at `height` with nothing of the wallet: it only moves the tip.
    pub async fn extend(engine: &Engine, height: u32) {
        let mut w = engine.wallet.lock().await;
        let cp = w.latest_checkpoint().insert(block_id(height));
        w.apply_update(bdk_wallet::Update {
            chain: Some(cp),
            ..Default::default()
        })
        .unwrap();
    }

    /// A payment of 50 000 sat to the wallet's first address, confirmed at `height`.
    pub async fn fund(engine: &Engine, height: u32) -> OutPoint {
        let spk = engine
            .wallet
            .lock()
            .await
            .peek_address(KeychainKind::External, 0)
            .script_pubkey();
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: spk,
            }],
        };
        confirm(engine, &tx, height).await;
        OutPoint::new(tx.compute_txid(), 0)
    }

    /// Sign a replaceable spend with the fixture's deterministic regtest key. BDK verifies
    /// the witness of wallet-owned inputs before adding an unconfirmed transaction.
    pub async fn spend(engine: &Engine, prev: OutPoint, fee: u64) -> Transaction {
        use bdk_wallet::bitcoin::{
            EcdsaSighashType, ScriptBuf, Sequence, Witness,
            bip32::{ChildNumber, Xpriv},
            ecdsa,
            secp256k1::{Message, Secp256k1},
            sighash::SighashCache,
        };
        let wallet = engine.wallet.lock().await;
        let change = wallet
            .peek_address(KeychainKind::Internal, 0)
            .script_pubkey();
        let prevout =
            wallet.get_tx(prev.txid).unwrap().tx_node.tx.output[prev.vout as usize].clone();
        let (keychain, index) = wallet
            .derivation_of_spk(prevout.script_pubkey.clone())
            .unwrap();
        let branch = match keychain {
            KeychainKind::External => 0,
            KeychainKind::Internal => 1,
        };
        let secp = Secp256k1::new();
        let key = Xpriv::new_master(Network::Regtest, &[9; 32])
            .unwrap()
            .derive_priv(
                &secp,
                &[
                    ChildNumber::from_normal_idx(branch).unwrap(),
                    ChildNumber::from_normal_idx(index).unwrap(),
                ],
            )
            .unwrap()
            .private_key;
        let available = prevout.value.to_sat() - fee;
        let payment = if available > 30_000 {
            30_000
        } else {
            available / 2
        };
        let mut tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: prev,
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..Default::default()
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(payment),
                    script_pubkey: ScriptBuf::from_hex(
                        "00140000000000000000000000000000000000000001",
                    )
                    .unwrap(),
                },
                TxOut {
                    value: Amount::from_sat(available - payment),
                    script_pubkey: change,
                },
            ],
        };
        let hash = SighashCache::new(&tx)
            .p2wpkh_signature_hash(
                0,
                &prevout.script_pubkey,
                prevout.value,
                EcdsaSighashType::All,
            )
            .unwrap();
        let sig = ecdsa::Signature::sighash_all(
            secp.sign_ecdsa(&Message::from_digest(hash.to_byte_array()), &key),
        );
        tx.input[0].witness = Witness::p2wpkh(&sig, &key.public_key(&secp));
        tx
    }

    /// `tx` seen unconfirmed at unix time `at`.
    pub async fn seen_at(engine: &Engine, tx: &Transaction, at: u64) {
        engine
            .wallet
            .lock()
            .await
            .apply_unconfirmed_txs(vec![(tx.clone(), at)]);
    }
}

#[cfg(test)]
mod rbf_tests {
    use super::rbf_support::*;
    use super::*;

    fn of(entries: &[TxInfo], txid: Txid) -> Vec<&TxInfo> {
        entries.iter().filter(|t| t.txid == txid).collect()
    }

    #[tokio::test]
    async fn a_replaced_send_is_listed_with_its_replacement_as_in_core() {
        let e = engine();
        let prev = fund(&e, 1).await;
        let a = spend(&e, prev, 1_000).await;
        let b = spend(&e, prev, 2_000).await;
        e.track_unconfirmed(a.clone()).await;
        e.track_unconfirmed(b.clone()).await;
        let (ta, tb) = (a.compute_txid(), b.compute_txid());

        let all = e.transactions().await;
        let replaced = of(&all, ta);
        assert!(
            !replaced.is_empty(),
            "the replaced send is still listed, as Core lists it"
        );
        for t in &replaced {
            assert_eq!(t.confirmations, 0);
            assert_eq!(t.walletconflicts, vec![tb]);
            assert_eq!(t.trusted, Some(false));
            assert!(t.replaced);
        }
        let replacement = of(&all, tb);
        assert!(!replacement.is_empty());
        for t in &replacement {
            assert_eq!(t.confirmations, 0);
            assert_eq!(t.walletconflicts, vec![ta]);
            assert_eq!(t.trusted, Some(true));
            assert!(!t.replaced);
        }
        // gettransaction of either.
        assert_eq!(
            e.transaction(ta)
                .await
                .first()
                .map(|t| t.walletconflicts.clone()),
            Some(vec![tb])
        );
        assert_eq!(
            e.transaction(tb)
                .await
                .first()
                .map(|t| t.walletconflicts.clone()),
            Some(vec![ta])
        );
        // The mempool only holds the replacement.
        assert!(e.mempool_entry(ta).await.is_none());
        assert!(e.mempool_entry(tb).await.is_some());
    }

    #[tokio::test]
    async fn once_the_replacement_confirms_the_replaced_send_goes_negative() {
        let e = engine();
        let prev = fund(&e, 1).await;
        let a = spend(&e, prev, 1_000).await;
        let b = spend(&e, prev, 2_000).await;
        e.track_unconfirmed(a.clone()).await;
        e.track_unconfirmed(b.clone()).await;
        confirm(&e, &b, 2).await;
        let (ta, tb) = (a.compute_txid(), b.compute_txid());

        let all = e.transactions().await;
        assert!(
            !of(&all, ta).is_empty(),
            "the replaced send is still listed"
        );
        for t in of(&all, ta) {
            assert_eq!(
                t.confirmations, -1,
                "Core: minus the confirmations of the replacement"
            );
            assert_eq!(t.trusted, Some(false));
            assert_eq!(t.walletconflicts, vec![tb]);
            assert!(t.blockhash.is_none());
        }
        for t in of(&all, tb) {
            assert_eq!(t.confirmations, 1);
            assert_eq!(
                t.trusted, None,
                "Core prints trusted only for unconfirmed txs"
            );
            assert_eq!(t.walletconflicts, vec![ta]);
        }
        extend(&e, 3).await;
        let all = e.transactions().await;
        assert!(of(&all, ta).iter().all(|t| t.confirmations == -2));
        assert_eq!(
            e.transaction(ta).await.first().map(|t| t.confirmations),
            Some(-2)
        );
    }

    #[tokio::test]
    async fn a_replacement_is_seen_after_both_the_original_and_its_child() {
        use bdk_wallet::bitcoin::OutPoint;

        let e = engine();
        let prev = fund(&e, 1).await;
        let a = spend(&e, prev, 1_000).await;
        let b = spend(&e, prev, 2_000).await;
        // Keep the clock below the fixture times. Looking only at A would give
        // B the same timestamp as A's child, leaving the winner up to txid order.
        let original_seen = now_unix() + 100;
        seen_at(&e, &a, original_seen).await;
        let child = spend(&e, OutPoint::new(a.compute_txid(), 1), 500).await;
        let child_seen = original_seen + 1;
        seen_at(&e, &child, child_seen).await;
        e.track_unconfirmed(b.clone()).await;
        let replacement_seen = e
            .wallet
            .lock()
            .await
            .tx_graph()
            .get_tx_node(b.compute_txid())
            .unwrap()
            .last_seen
            .unwrap();
        assert!(
            replacement_seen > child_seen,
            "the later replacement must win without a txid tie"
        );
        assert!(
            e.mempool_entry(b.compute_txid()).await.is_some(),
            "the later broadcast is the one in the mempool"
        );
        assert!(e.mempool_entry(a.compute_txid()).await.is_none());
        assert!(e.mempool_entry(child.compute_txid()).await.is_none());
    }

    #[tokio::test]
    async fn a_send_sent_after_the_one_it_replaces_wins_even_in_the_same_second() {
        let e = engine();
        let prev = fund(&e, 1).await;
        let a = spend(&e, prev, 1_000).await;
        let b = spend(&e, prev, 2_000).await;
        // The first one seen a little ahead of our clock (or in the same second).
        seen_at(&e, &a, now_unix() + 100).await;
        e.track_unconfirmed(b.clone()).await;
        assert!(
            e.mempool_entry(b.compute_txid()).await.is_some(),
            "the later broadcast is the one in the mempool"
        );
        assert!(e.mempool_entry(a.compute_txid()).await.is_none());
    }

    #[tokio::test]
    async fn a_send_is_trusted_only_if_every_unconfirmed_parent_is_trusted_as_in_core() {
        use bdk_wallet::bitcoin::{Amount, OutPoint, TxIn, TxOut, absolute, transaction};
        let e = engine();
        // An incoming payment still unconfirmed: its inputs are someone else's.
        let spk = e
            .wallet
            .lock()
            .await
            .peek_address(KeychainKind::External, 1)
            .script_pubkey();
        let foreign = OutPoint::new(Txid::from_byte_array([7; 32]), 0);
        let incoming = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: foreign,
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: spk,
            }],
        };
        seen_at(&e, &incoming, 100).await;
        let child = spend(&e, OutPoint::new(incoming.compute_txid(), 0), 1_000).await;
        e.track_unconfirmed(child.clone()).await;
        let all = e.transactions().await;
        assert!(
            of(&all, child.compute_txid())
                .iter()
                .all(|t| t.trusted == Some(false)),
            "spends an untrusted parent"
        );
        // Spending the wallet's own unconfirmed change keeps the trust of its parent.
        let prev = fund(&e, 1).await;
        let a = spend(&e, prev, 1_000).await;
        e.track_unconfirmed(a.clone()).await;
        let b = spend(&e, OutPoint::new(a.compute_txid(), 1), 1_000).await;
        e.track_unconfirmed(b.clone()).await;
        let all = e.transactions().await;
        assert!(
            of(&all, b.compute_txid())
                .iter()
                .all(|t| t.trusted == Some(true)),
            "parent is our trusted send"
        );
    }

    #[tokio::test]
    async fn a_wallet_without_replacements_lists_what_it_listed_before() {
        let e = engine();
        let prev = fund(&e, 1).await;
        let a = spend(&e, prev, 1_000).await;
        e.track_unconfirmed(a.clone()).await;
        let all = e.transactions().await;
        assert_eq!(all.len(), 4, "funding receive + 2 sends + change receive");
        assert!(
            all.iter().all(|t| t.walletconflicts.is_empty()
                && t.mempoolconflicts.is_empty()
                && !t.replaced)
        );
        assert!(
            of(&all, a.compute_txid())
                .iter()
                .all(|t| t.trusted == Some(true))
        );
        assert!(
            of(&all, prev.txid)
                .iter()
                .all(|t| t.trusted.is_none() && t.confirmations == 1)
        );
    }
}
