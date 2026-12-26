//! Start-height derivation from the block header chain.
//!
//! At startup Nido runs one Kyoto node that syncs ONLY block headers (no filter
//! headers, no filters). Headers are proof-of-work verified from genesis, so a
//! wallet birthday can be translated into a start height without trusting a
//! hardcoded checkpoint table or a node of our own. Each wallet engine then
//! recovers from the checkpoint derived here.

use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow};
use bdk_wallet::bitcoin::block::Header;
use bdk_wallet::bitcoin::{BlockHash, Network};
use bip157::chain::{BlockHeaderChanges, ChainState, IndexedHeader};
use bip157::{Builder, Client, Event, HashCheckpoint};

use crate::header_store::{self, HeaderStore};
use crate::peer_book::{self, PeerBook};
use tokio::sync::watch;

/// Block timestamps may be off by a couple of hours; Core uses the same window
/// when rescanning from a timestamp.
const TIMESTAMP_WINDOW_SECS: i64 = 2 * 60 * 60;
/// "now" starts a few blocks behind the tip, in case a payment landed just before.
const NOW_DEPTH: u32 = 6;

/// A wallet birthday as `importdescriptors` sends it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Birthday {
    Now,
    At(i64),
}

/// Lowest height a script type can have funds at: it did not exist before activation.
/// Only mainnet has meaningful activation heights; test networks start with both active.
pub fn script_floor(desc: &str, network: Network) -> u32 {
    if network != Network::Bitcoin {
        return 0;
    }
    let d = desc.trim_start();
    if d.starts_with("tr(") {
        709_632
    } else if ["wpkh(", "wsh(", "sh(wpkh(", "sh(wsh("]
        .iter()
        .any(|p| d.starts_with(p))
    {
        481_824
    } else {
        0
    }
}

/// Where a wallet starts when its birthday cannot be mapped to a height (no header chain):
/// the block before its address type existed, whose hash Kyoto knows, so nothing of it is
/// missed and nothing older is scanned. Legacy scripts and other networks: genesis.
pub fn floor_checkpoint(desc: &str, network: Network) -> HashCheckpoint {
    match script_floor(desc, network) {
        481_824 => HashCheckpoint::segwit_activation(),
        709_632 => HashCheckpoint::taproot_activation(),
        _ => HashCheckpoint::from_genesis(network),
    }
}

/// First height to scan for `birthday`: `tip - NOW_DEPTH` for "now"; otherwise the
/// last block whose median time past is <= birthday - 2 h, less `MEDIAN_LAG`, raised to
/// the script-type `floor`. `time_at(h)` returns the header time at height `h`.
///
/// Header times can go back (testnet4 has runs of them), so a search over them lands on
/// a different block for each tip, and a later start reads as an earlier birthday that
/// drops the saved wallet. The median time past never goes back.
pub async fn start_height<F, Fut>(
    birthday: Birthday,
    tip: u32,
    floor: u32,
    mut time_at: F,
) -> Result<u32>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<i64>>,
{
    let ts = match birthday {
        Birthday::Now => return Ok(tip.saturating_sub(NOW_DEPTH)),
        Birthday::At(ts) => ts,
    };
    let target = ts - TIMESTAMP_WINDOW_SECS;
    // Header times are not strictly monotonic; the window absorbs that.
    if tip == 0 || time_at(1).await? > target {
        return Ok(floor.min(tip));
    }
    let (mut lo, mut hi) = (1u32, tip);
    while lo < hi {
        let mid = lo + (hi - lo).div_ceil(2);
        let mut times = Vec::with_capacity(11);
        for h in mid.saturating_sub(10)..=mid {
            times.push(time_at(h).await? as u32);
        }
        if i64::from(median_time(times)) <= target {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    // Every block is older than the birthday: start at the tip, as for a wallet made now.
    let start = if lo == tip {
        tip
    } else {
        lo.saturating_sub(MEDIAN_LAG)
    };
    Ok(start.max(floor).min(tip))
}

/// Blocks the median of 11 header times trails the newest of them by: stepping back as
/// many puts the start where the header times would on a chain whose times only go up.
const MEDIAN_LAG: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SyncState {
    Syncing,
    Synced,
    Stale,
    Offline,
    Failed,
}

/// Headers kept below the oldest one a Kyoto node starts from, so it can follow a
/// reorg up to this deep.
const REORG_DEPTH: u32 = 100;
/// A node that downloaded more headers than this is restarted once synced, so Kyoto
/// drops the copies it accumulated (Nido reads them from its own store).
const COMPACT_AFTER: u32 = 10_000;

/// A tip older than this is treated as a peer that is behind, not as the chain tip.
const STALE_TIP_SECS: u64 = 3 * 60 * 60;

/// Whether a tip mined at `tip_time` can be the real chain tip at `now` (unix
/// seconds). Regtest chains sit idle, so their tip is always accepted.
fn tip_is_fresh(tip_time: u32, now: u64, network: Network) -> bool {
    network == Network::Regtest || now.saturating_sub(tip_time as u64) <= STALE_TIP_SECS
}

/// How long a stale tip may go without new headers before the node is replaced.
const STALE_GRACE: Duration = Duration::from_secs(5 * 60);
/// Nodes started with fresh peers before a stale tip is accepted as it is.
const STALE_RESTARTS: u32 = 3;
/// Pause before replacing a headers node that stopped, synced or not.
const RESTART_DELAY: Duration = Duration::from_secs(30);
/// Peers the headers node keeps once its first download is done, so a peer that is
/// behind is overtaken by the others.
const HEADER_PEERS: u8 = 3;
/// Stored headers a headers node downloads again instead of taking from the snapshot.
/// Kyoto 0.8 only accepts a reorg on a test network when it comes as an extension of its
/// own chain: a branch beside its tip keeps its first header's difficulty and is refused
/// at the next block with another one (the testnet4 orphan at 161156, 2026-11-13). Below
/// a tip that lost such a race, the winning branch arrives as an extension.
const REFETCH_DEPTH: u32 = 6;
/// Kyoto's text for that refusal (`HeaderSyncError::InvalidBits`).
const BRANCH_REFUSED: &str = "does not adhere to basic transition requirements";

/// Root of the snapshot a Kyoto node starts from: below the first header of the
/// PREVIOUS difficulty period, and at least `REORG_DEPTH` below the tip. Kyoto takes
/// the root without its difficulty and only learns the expected bits by computing a
/// retarget from headers it holds; with this root it computes the current period's
/// retarget while loading the snapshot, so every header above the tip has its bits
/// checked.
fn snapshot_root(tip: u32, network: Network) -> u32 {
    let period = network.params().difficulty_adjustment_interval() as u32;
    let previous_start = (tip / period * period).saturating_sub(period);
    previous_start
        .saturating_sub(1)
        .min(tip.saturating_sub(REORG_DEPTH))
}

type Store = Arc<RwLock<HeaderStore>>;

/// The verified header chain shared by all wallets, kept up to date by a
/// headers-only Kyoto node.
#[derive(Clone)]
pub struct HeaderChain {
    store: Store,
    network: Network,
    state: watch::Receiver<SyncState>,
}

impl HeaderChain {
    /// Start the headers node. With a `data_dir`, the chain is reloaded from disk
    /// (only the missing headers are downloaded) and every new header is saved.
    pub fn start(
        network: Network,
        peer_book: Arc<PeerBook>,
        socks5: Option<SocketAddr>,
        data_dir: Option<&Path>,
    ) -> HeaderChain {
        let store = match data_dir {
            Some(dir) => {
                let path = header_store::path_for(dir, network);
                let _ = std::fs::create_dir_all(dir);
                let t0 = std::time::Instant::now();
                match HeaderStore::open(&path, network) {
                    Ok(s) => {
                        if s.tip() > 0 {
                            tracing::info!(target: crate::logs::SAFE,
                                "cabeceras cargadas de disco hasta {} en {:.1} s",
                                s.tip(),
                                t0.elapsed().as_secs_f64()
                            );
                        }
                        s
                    }
                    Err(e) => {
                        tracing::warn!(target: crate::logs::SAFE, "no se guardarán las cabeceras en {path:?}: {e}");
                        HeaderStore::in_memory(network)
                    }
                }
            }
            None => HeaderStore::in_memory(network),
        };
        let store = Arc::new(RwLock::new(store));
        let (tx, state) = watch::channel(SyncState::Syncing);
        tokio::spawn(follow(network, peer_book, socks5, store.clone(), tx));
        HeaderChain {
            store,
            network,
            state,
        }
    }

    /// Checkpoint to recover a wallet from: the block just before its start height.
    /// Waits until the headers reach the tip. Without them, it starts where its address
    /// type begins (`floor_checkpoint`): slower than its birthday, but never misses history.
    pub async fn checkpoint_for(&self, birthday: Birthday, desc: &str) -> HashCheckpoint {
        let mut state = self.state.clone();
        let ready = state
            .wait_for(|s| *s != SyncState::Syncing)
            .await
            .map(|s| *s);
        let fallback = floor_checkpoint(desc, self.network);
        if !matches!(ready, Ok(SyncState::Synced)) || !self.is_synced() {
            tracing::warn!(
                "sin cadena de cabeceras; recupero desde la altura {}",
                fallback.height
            );
            return fallback;
        }
        match self.derive(birthday, desc).await {
            Ok(cp) => cp,
            Err(e) => {
                tracing::warn!(
                    "no se pudo calcular la altura de inicio: {e}; recupero desde la altura {}",
                    fallback.height
                );
                fallback
            }
        }
    }

    /// Headers from `height` to the tip, so a wallet engine starts from them instead of
    /// downloading them again. They start lower when `height` is in the last difficulty
    /// periods, so the engine checks the bits of every header above the tip (see
    /// `snapshot_root`). Empty while the headers are still downloading.
    pub async fn snapshot_from(&self, height: u32) -> Vec<IndexedHeader> {
        if !self.is_synced() {
            return Vec::new();
        }
        let store = self.read();
        let root = if crate::test_hooks::exact_snapshot() {
            height
        } else {
            snapshot_root(store.tip(), self.network)
        };
        store.snapshot(height.min(root))
    }

    /// Whether the chain reached the tip: only then does a node started from it hold its
    /// headers (`snapshot_from`).
    pub fn is_synced(&self) -> bool {
        self.status() == SyncState::Synced
    }

    fn status(&self) -> SyncState {
        if self.state.has_changed().is_err() {
            return SyncState::Failed;
        }
        let state = *self.state.borrow();
        if state == SyncState::Synced && !store_tip_is_fresh(&self.store, self.network) {
            SyncState::Stale
        } else {
            state
        }
    }

    pub fn pending_writes(&self) -> bool {
        self.read().pending_writes()
    }

    /// Consecutive headers from one view of the active chain. A disk read failure
    /// invalidates the whole response instead of silently skipping a height.
    pub fn header_range(&self, start: u32, count: u32) -> Option<Vec<Header>> {
        let store = self.read();
        (start..=store.tip())
            .take(count as usize)
            .map(|height| store.header_at(height))
            .collect()
    }

    pub fn tip_header(&self) -> Option<(u32, Header)> {
        let store = self.read();
        Some((store.tip(), store.header_at(store.tip())?))
    }

    /// Hash of the block at `height` in the header chain, if synced that far.
    pub async fn block_hash(&self, height: u32) -> Option<BlockHash> {
        Some(self.read().header_at(height)?.block_hash())
    }

    /// Height and header of the block with `hash`, plus the current tip height.
    pub async fn header(&self, hash: BlockHash) -> Option<(u32, Header, u32)> {
        let store = self.read();
        let height = store.height_of(hash)?;
        Some((height, store.header_at(height)?, store.tip()))
    }

    /// Height, hash and current sync state, including stale or unreachable tips.
    pub async fn tip(&self) -> (u32, BlockHash, SyncState) {
        let status = self.status();
        let store = self.read();
        let tip = store.tip();
        // header_at(0) is the genesis header, which is always present.
        let header = store
            .header_at(tip)
            .or_else(|| store.header_at(0))
            .expect("genesis header");
        let hash = header.block_hash();
        (tip, hash, status)
    }

    /// Time and median time past (median of the last 11 block times, as Core
    /// reports `mediantime`) of the block at `height`.
    pub async fn times(&self, height: u32) -> Option<(u32, u32)> {
        let store = self.read();
        let time = store.header_at(height)?.time;
        let times: Vec<u32> = (height.saturating_sub(10)..=height)
            .filter_map(|h| store.header_at(h).map(|hd| hd.time))
            .collect();
        Some((time, median_time(times)))
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, HeaderStore> {
        read(&self.store)
    }

    /// A chain holding `headers` above genesis, in `state`; the sender moves the state.
    #[cfg(test)]
    pub(crate) fn for_test(
        network: Network,
        headers: &[IndexedHeader],
        state: SyncState,
    ) -> (HeaderChain, watch::Sender<SyncState>) {
        let mut store = HeaderStore::in_memory(network);
        headers
            .iter()
            .for_each(|ih| store.stage(ih).expect("in memory"));
        let (tx, state) = watch::channel(state);
        (
            HeaderChain {
                store: Arc::new(RwLock::new(store)),
                network,
                state,
            },
            tx,
        )
    }

    async fn derive(&self, birthday: Birthday, desc: &str) -> Result<HashCheckpoint> {
        let tip = self.read().tip();
        let floor = script_floor(desc, self.network);
        let header_at = |h: u32| {
            self.read()
                .header_at(h)
                .ok_or_else(|| anyhow!("no hay cabecera en {h}"))
        };
        let start = start_height(birthday, tip, floor, |h| {
            let t = header_at(h).map(|hd| hd.time as i64);
            async move { t }
        })
        .await?;
        // Recovery scans the blocks after the checkpoint.
        let cp_height = start.saturating_sub(1);
        let cp = HashCheckpoint::new(cp_height, header_at(cp_height)?.block_hash());
        tracing::info!("birthday {birthday:?} (suelo {floor}) -> escaneo desde {start}");
        Ok(cp)
    }
}

/// Run headers-only Kyoto nodes that mirror every chain change into `store`. Each
/// node starts from a recent snapshot of the store; one that had to download many
/// headers is replaced once synced, so their copies in Kyoto are freed.
async fn follow(
    network: Network,
    peer_book: Arc<PeerBook>,
    socks5: Option<SocketAddr>,
    store: Store,
    tx: watch::Sender<SyncState>,
) {
    let mut stale_restarts = 0;
    loop {
        let (root, tip) = {
            let s = store.read().unwrap_or_else(|e| e.into_inner());
            (snapshot_root(s.tip(), network), s.tip())
        };
        let snapshot = read(&store).snapshot_to(root, tip.saturating_sub(REFETCH_DEPTH));
        let required = if network == Network::Regtest || peer_book.own_node.is_some() {
            1
        } else {
            HEADER_PEERS
        };
        // Each new node gets a fresh sample from the book.
        let offer = peer_book.offer(required as usize);
        let mut builder = Builder::new(network)
            .headers_only_sync()
            .required_peers(required)
            .maximum_connection_time(peer_book::ROTATE_AFTER)
            .chain_state(ChainState::Snapshot(snapshot));
        builder = peer_book.configure(builder, socks5, network, &offer);
        let (node, client) = builder.build();
        let Client {
            requester,
            mut info_rx,
            mut warn_rx,
            mut event_rx,
        } = client;
        let running = tokio::spawn(node.run());
        tokio::spawn(peer_book::watch(
            peer_book.clone(),
            requester.clone(),
            offer,
            false,
        ));
        // Drain the logging channels so the node never waits on them.
        tokio::spawn(async move { while info_rx.recv().await.is_some() {} });
        // A branch refused for its difficulty on a test network is the reorg Kyoto cannot
        // follow from its tip: replace the node, which starts `REFETCH_DEPTH` lower.
        let min_difficulty = network.params().allow_min_difficulty_blocks;
        let dialing_since = tokio::time::Instant::now();
        let mut retry_disk = tokio::time::interval(RESTART_DELAY);
        retry_disk.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut disk_failed = read(&store).pending_writes();
        // Replace this node once it stops: to free memory, or to find other peers.
        let mut replace = false;
        // Set when Kyoto reports synced but the tip looks stale, and moved forward
        // whenever headers arrive: wait for the other peers to bring the tip forward.
        let mut stale_since: Option<tokio::time::Instant> = None;
        loop {
            let deadline = stale_since.map(|t| t + STALE_GRACE);
            let event = tokio::select! {
                event = event_rx.recv() => match event {
                    Some(event) => event,
                    None => break,
                },
                _ = retry_disk.tick(), if disk_failed => {
                    let mut s = store.write().unwrap_or_else(|e| e.into_inner());
                    if s.flush().is_ok() {
                        tracing::info!(target: crate::logs::SAFE, "cabeceras guardadas de nuevo hasta {}", s.tip());
                        disk_failed = false;
                    }
                    continue;
                }
                Some(w) = warn_rx.recv() => {
                    tracing::debug!(target: crate::logs::SAFE, "cabeceras: {w}");
                    if let bip157::Warning::NeedConnections { connected, .. } = w {
                        let previous = *tx.borrow();
                        if connected == 0 && (previous == SyncState::Synced || dialing_since.elapsed() >= RESTART_DELAY) {
                            tx.send_replace(SyncState::Offline);
                        } else if connected > 0 && previous == SyncState::Offline {
                            tx.send_replace(SyncState::Syncing);
                        }
                    }
                    if min_difficulty && w.to_string().contains(BRANCH_REFUSED) {
                        replace = true;
                        let _ = requester.shutdown();
                        break;
                    }
                    continue;
                }
                _ = tokio::time::sleep_until(deadline.unwrap_or_else(tokio::time::Instant::now)), if deadline.is_some() => {
                    stale_since = None;
                    let minutes = STALE_GRACE.as_secs() / 60;
                    if stale_restarts < STALE_RESTARTS {
                        stale_restarts += 1;
                        tracing::warn!(target: crate::logs::SAFE,
                            "sin cabeceras nuevas en {minutes} min y la punta sigue atrasada; reinicio el nodo con otros peers ({stale_restarts}/{STALE_RESTARTS})"
                        );
                        replace = true;
                        let _ = requester.shutdown();
                        break;
                    }
                    tx.send_replace(SyncState::Stale);
                    tracing::warn!(target: crate::logs::SAFE, "ningún peer trae cabeceras más recientes; sigo esperando");
                    continue;
                }
            };
            let synced = *tx.borrow() == SyncState::Synced;
            match event {
                Event::ChainUpdate(changes) => {
                    // A header can arrive before another NeedConnections notification.
                    if matches!(*tx.borrow(), SyncState::Failed | SyncState::Offline) {
                        tx.send_replace(SyncState::Syncing);
                    }
                    let new = match &changes {
                        BlockHeaderChanges::Connected(_) => 1,
                        BlockHeaderChanges::Reorganized { accepted, .. } => accepted.len() as u64,
                        BlockHeaderChanges::ForkAdded(_) => 1,
                    };
                    crate::traffic::DOWNLOADED.add(new * crate::traffic::HEADER_BYTES);
                    {
                        let mut s = store.write().unwrap_or_else(|e| e.into_inner());
                        if let Err(e) = stage_changes(&mut s, changes) {
                            tracing::warn!(target: crate::logs::SAFE, "cadena local de cabeceras incompleta: {e}");
                            replace = true;
                            let _ = requester.shutdown();
                            break;
                        }
                        if !disk_failed && let Err(e) = s.flush() {
                            tracing::warn!(target: crate::logs::SAFE, "cabeceras sin guardar: {e}; se reintentará desde la última escritura");
                            disk_failed = true;
                        }
                    }
                    if stale_since.is_some() || *tx.borrow() == SyncState::Stale {
                        if store_tip_is_fresh(&store, network) {
                            stale_since = None;
                            if mark_synced(&store, &tx, tip) {
                                replace = true;
                                let _ = requester.shutdown();
                                break;
                            }
                        } else {
                            stale_since = Some(tokio::time::Instant::now());
                        }
                    }
                }
                Event::FiltersSynced(_) if !synced && stale_since.is_none() => {
                    if store_tip_is_fresh(&store, network) {
                        if mark_synced(&store, &tx, tip) {
                            replace = true;
                            let _ = requester.shutdown();
                            break;
                        }
                    } else {
                        let s = read(&store);
                        let age = now_secs()
                            .saturating_sub(s.header_at(s.tip()).map_or(0, |h| h.time as u64));
                        tracing::warn!(target: crate::logs::SAFE,
                            "la punta {} tiene {} h; espero a que otros peers traigan cabeceras más recientes",
                            s.tip(),
                            age / 3600
                        );
                        tx.send_replace(SyncState::Stale);
                        stale_since = Some(tokio::time::Instant::now());
                    }
                }
                _ => {}
            }
        }
        match running.await {
            Ok(Ok(())) if replace => {
                tx.send_replace(SyncState::Syncing);
                crate::mem::release_freed();
                continue;
            }
            Ok(Err(bip157::error::NodeError::NoReachablePeers)) | Ok(Ok(())) => {
                tx.send_replace(SyncState::Offline);
            }
            result => {
                tracing::warn!(target: crate::logs::SAFE, "nodo de cabeceras detenido: {result:?}");
                tx.send_replace(SyncState::Failed);
            }
        }
        tracing::warn!(target: crate::logs::SAFE, "la cadena de cabeceras no se sincronizó; lo intento de nuevo en {} s", RESTART_DELAY.as_secs());
        tokio::time::sleep(RESTART_DELAY).await;
    }
}

/// Median of block times; Core takes the middle element of the sorted window.
fn median_time(mut times: Vec<u32>) -> u32 {
    times.sort_unstable();
    times.get(times.len() / 2).copied().unwrap_or(0)
}

fn read(store: &Store) -> std::sync::RwLockReadGuard<'_, HeaderStore> {
    store.read().unwrap_or_else(|e| e.into_inner())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn store_tip_is_fresh(store: &Store, network: Network) -> bool {
    let s = read(store);
    s.header_at(s.tip())
        .is_some_and(|h| tip_is_fresh(h.time, now_secs(), network))
}

/// Publish that the headers reached the tip. Returns whether the node should be
/// replaced to free the headers it downloaded since `started_at` (the new node starts
/// from the store's tip, which holds them on disk or, until written, in memory).
fn mark_synced(store: &Store, tx: &watch::Sender<SyncState>, started_at: u32) -> bool {
    let tip = read(store).tip();
    tracing::info!(target: crate::logs::SAFE, "cabeceras sincronizadas hasta {tip}");
    let _ = tx.send(SyncState::Synced);
    let compact = tip.saturating_sub(started_at) > COMPACT_AFTER;
    if compact {
        tracing::info!(target: crate::logs::SAFE, "reinicio el nodo de cabeceras desde un checkpoint reciente para liberar memoria");
    }
    compact
}

/// Mirror one chain change into the store. A reorg's accepted headers start at the
/// fork point, so storing them in height order replaces the reorganized tail.
/// Stage the entire branch before attempting a disk write. A failed flush leaves
/// every staged header readable and does not prevent further chain updates.
fn stage_changes(store: &mut HeaderStore, changes: BlockHeaderChanges) -> Result<()> {
    match changes {
        BlockHeaderChanges::Connected(ih) => store.stage(&ih),
        BlockHeaderChanges::Reorganized { mut accepted, .. } => {
            accepted.sort_by_key(|ih| ih.height);
            accepted.iter().try_for_each(|ih| store.stage(ih))
        }
        BlockHeaderChanges::ForkAdded(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Header times: block h was mined at 1_000_000 + 600 * h.
    fn time(h: u32) -> i64 {
        1_000_000 + 600 * h as i64
    }

    async fn start(birthday: Birthday, tip: u32, floor: u32) -> u32 {
        start_height(birthday, tip, floor, |h| async move { Ok(time(h)) })
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn now_starts_six_blocks_before_the_tip() {
        assert_eq!(start(Birthday::Now, 1_000, 0).await, 994);
        assert_eq!(start(Birthday::Now, 3, 0).await, 0);
    }

    #[tokio::test]
    async fn birthday_maps_to_last_block_two_hours_earlier() {
        // Birthday at block 500's time: 2 h = 12 blocks earlier -> block 488.
        assert_eq!(start(Birthday::At(time(500)), 1_000, 0).await, 488);
        // Between blocks: still the last block at or before the target.
        assert_eq!(start(Birthday::At(time(500) + 299), 1_000, 0).await, 488);
    }

    #[tokio::test]
    async fn the_start_does_not_move_with_the_tip_when_header_times_go_back() {
        // Testnet4: runs of blocks 1201 s apart whose times then jump back. A start that
        // moves with the tip reads as an earlier birthday, and the saved wallet is dropped.
        let sawtooth = |h: u32| 1_000_000 + 600 * h as i64 + 1201 * (h % 7) as i64;
        let birthday = Birthday::At(sawtooth(500) + 2 * 60 * 60);
        let mut starts = Vec::new();
        for tip in 1_000..1_040 {
            starts.push(
                start_height(birthday, tip, 0, |h| async move { Ok(sawtooth(h)) })
                    .await
                    .unwrap(),
            );
        }
        starts.dedup();
        assert_eq!(starts.len(), 1, "starts {starts:?}");
    }

    #[tokio::test]
    async fn birthday_before_the_chain_starts_at_genesis() {
        assert_eq!(start(Birthday::At(0), 1_000, 0).await, 0);
    }

    #[tokio::test]
    async fn birthday_after_the_tip_starts_at_the_tip() {
        assert_eq!(start(Birthday::At(time(5_000)), 1_000, 0).await, 1_000);
    }

    #[tokio::test]
    async fn floor_raises_an_earlier_birthday_but_not_now() {
        assert_eq!(start(Birthday::At(time(100)), 1_000, 700).await, 700);
        assert_eq!(start(Birthday::At(0), 1_000, 700).await, 700);
        assert_eq!(
            start(Birthday::At(time(900)), 1_000, 700).await,
            888,
            "later birthday wins"
        );
        assert_eq!(
            start(Birthday::Now, 1_000, 999).await,
            994,
            "now is respected"
        );
    }

    #[test]
    fn median_time_is_the_middle_of_the_sorted_window() {
        assert_eq!(median_time(vec![5, 1, 9, 3, 7, 11, 2, 8, 4, 10, 6]), 6);
        assert_eq!(median_time(vec![30, 10, 20]), 20);
        // Fewer than 11 near genesis; an even count takes the upper middle, like Core.
        assert_eq!(median_time(vec![1, 4]), 4);
        assert_eq!(median_time(vec![7]), 7);
    }

    #[test]
    fn tip_is_fresh_within_three_hours_except_on_regtest() {
        let now = 1_800_000_000;
        assert!(tip_is_fresh(now as u32 - 600, now, Network::Bitcoin));
        assert!(tip_is_fresh(now as u32 - 3 * 3600, now, Network::Signet));
        assert!(!tip_is_fresh(
            now as u32 - 3 * 3600 - 1,
            now,
            Network::Bitcoin
        ));
        assert!(
            !tip_is_fresh(now as u32 - 83 * 86_400, now, Network::Bitcoin),
            "the stale peer of L9"
        );
        assert!(
            tip_is_fresh(now as u32 + 7_200, now, Network::Bitcoin),
            "clock skew ahead is fine"
        );
        assert!(tip_is_fresh(1_296_688_602, now, Network::Regtest));
    }

    #[test]
    fn snapshot_root_includes_a_whole_retarget_period_below_the_tip() {
        // The root sits below the previous period start (481 * 2016 = 969_696), so the
        // retarget at 971_712 is computed inside the snapshot and the tip's bits are known.
        assert_eq!(snapshot_root(973_614, Network::Bitcoin), 969_695);
        assert_eq!(snapshot_root(971_762, Network::Bitcoin), 969_695);
        assert_eq!(snapshot_root(971_711, Network::Bitcoin), 967_679);
        // Short chains start at genesis.
        assert_eq!(snapshot_root(50, Network::Bitcoin), 0);
        assert_eq!(snapshot_root(0, Network::Regtest), 0);
    }

    #[test]
    fn script_floor_by_type_on_mainnet_only() {
        assert_eq!(script_floor("tr(xpub/0/*)", Network::Bitcoin), 709_632);
        assert_eq!(script_floor("wpkh(xpub/0/*)", Network::Bitcoin), 481_824);
        assert_eq!(
            script_floor("sh(wpkh(xpub/0/*))", Network::Bitcoin),
            481_824
        );
        assert_eq!(
            script_floor("wsh(sortedmulti(2,a,b))", Network::Bitcoin),
            481_824
        );
        assert_eq!(script_floor("pkh(xpub/0/*)", Network::Bitcoin), 0);
        assert_eq!(script_floor("tr(tpub/0/*)", Network::Signet), 0);
    }

    #[test]
    fn without_headers_a_wallet_starts_at_its_address_type_never_lower() {
        let segwit = floor_checkpoint("wpkh([d34db33f/84h/0h/0h]xpub/0/*)#abc", Network::Bitcoin);
        assert_eq!(
            segwit,
            HashCheckpoint::segwit_activation(),
            "the block before 481,824"
        );
        assert_eq!(
            floor_checkpoint("sh(wpkh(xpub/0/*))", Network::Bitcoin).height,
            481_823
        );
        assert_eq!(
            floor_checkpoint("tr(xpub/0/*)", Network::Bitcoin),
            HashCheckpoint::taproot_activation()
        );
        assert_eq!(
            floor_checkpoint("pkh(xpub/0/*)", Network::Bitcoin),
            HashCheckpoint::from_genesis(Network::Bitcoin)
        );
        assert_eq!(
            floor_checkpoint("tr(tpub/0/*)", Network::Signet),
            HashCheckpoint::from_genesis(Network::Signet)
        );
    }

    #[tokio::test]
    async fn stale_and_disconnected_header_tasks_are_not_synced() {
        let (tx, state) = watch::channel(SyncState::Synced);
        let chain = HeaderChain {
            store: Arc::new(RwLock::new(HeaderStore::in_memory(Network::Bitcoin))),
            network: Network::Bitcoin,
            state,
        };
        assert_eq!(chain.tip().await.2, SyncState::Stale);
        assert!(!chain.is_synced());
        tx.send_replace(SyncState::Offline);
        assert_eq!(chain.tip().await.2, SyncState::Offline);
        drop(tx);
        assert_eq!(chain.tip().await.2, SyncState::Failed);
    }

    #[tokio::test]
    async fn electrum_chunks_stop_at_the_tip_and_reject_unknown_confirmation_heights() {
        use crate::electrum_chain;
        use bdk_wallet::bitcoin::{consensus::encode::serialize_hex, constants::genesis_block};

        let (_, status) = watch::channel(SyncState::Synced);
        let mut state =
            crate::state::AppState::new("regtest", "user", "password", vec![], None, None, None);
        state.headers = Some(HeaderChain {
            store: Arc::new(RwLock::new(HeaderStore::in_memory(Network::Regtest))),
            network: Network::Regtest,
            state: status,
        });
        let genesis = genesis_block(Network::Regtest);
        let hex = serialize_hex(&genesis.header);
        assert_eq!(
            electrum_chain::tip(&state).await.unwrap(),
            serde_json::json!({"height":0,"hex":hex})
        );
        assert_eq!(electrum_chain::header(&state, 0).unwrap(), hex);
        assert_eq!(
            electrum_chain::headers(&state, 0, u32::MAX).unwrap(),
            serde_json::json!({"count":1,"hex":hex,"max":2016})
        );
        for (start, count) in [(u32::MAX, u32::MAX), (0, 0), (1, 2)] {
            assert_eq!(
                electrum_chain::headers(&state, start, count).unwrap(),
                serde_json::json!({"count":0,"hex":"","max":2016})
            );
        }
        assert!(electrum_chain::header(&state, 1).is_err());
        let other_chain = genesis_block(Network::Signet).block_hash();
        let err = electrum_chain::Proofs::default()
            .merkle(&state, genesis.txdata[0].compute_txid(), 0, other_chain)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not on the active chain"));
    }

    #[test]
    fn headers_that_cannot_be_written_still_move_the_chain() {
        let dir = std::env::temp_dir().join(format!("nido-headers-save-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = header_store::path_for(&dir, Network::Regtest);
        let mut store = HeaderStore::open(&path, Network::Regtest).unwrap();
        let genesis =
            bdk_wallet::bitcoin::blockdata::constants::genesis_block(Network::Regtest).block_hash();
        let chain = header_store::test_chain(genesis, 1, 3, 1);
        chain.iter().for_each(|ih| store.stage(ih).unwrap());
        store.flush().unwrap();
        store.refuse_writes(&path);
        // A reorg from height 2, then a block on top: none reaches the disk.
        let branch = header_store::test_chain(chain[0].header.block_hash(), 2, 4, 2);
        let reorg = BlockHeaderChanges::Reorganized {
            accepted: branch[..3].iter().rev().copied().collect(),
            reorganized: chain[1..].to_vec(),
        };
        stage_changes(&mut store, reorg).unwrap();
        assert!(store.flush().is_err());
        stage_changes(&mut store, BlockHeaderChanges::Connected(branch[3])).unwrap();
        assert!(store.flush().is_err());
        assert_eq!(store.tip(), 5, "the chain moved on in memory");
        assert_eq!(store.header_at(5), Some(branch[3].header));
        assert_eq!(store.height_of(branch[0].header.block_hash()), Some(2));
        assert_eq!(store.height_of(chain[1].header.block_hash()), None);
        assert!(store.pending_writes());
        drop(store);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_header_chain_tells_offline_and_behind_apart_from_synced() {
        for state in [
            SyncState::Offline,
            SyncState::Syncing,
            SyncState::Synced,
            SyncState::Failed,
        ] {
            let (chain, _sender) = HeaderChain::for_test(Network::Regtest, &[], state);
            assert_eq!(chain.tip().await.2, state);
            assert_eq!(chain.is_synced(), state == SyncState::Synced);
        }
        let (behind, _sender) = HeaderChain::for_test(Network::Bitcoin, &[], SyncState::Synced);
        assert_eq!(behind.tip().await.2, SyncState::Stale);
        assert!(!behind.is_synced());
    }

    #[tokio::test]
    async fn a_header_chain_that_failed_starts_a_segwit_wallet_at_segwit() {
        let (tx, state) = watch::channel(SyncState::Failed);
        let chain = HeaderChain {
            store: Arc::new(RwLock::new(HeaderStore::in_memory(Network::Bitcoin))),
            network: Network::Bitcoin,
            state,
        };
        let cp = chain
            .checkpoint_for(Birthday::At(1_600_000_000), "wpkh(xpub/0/*)")
            .await;
        assert_eq!(cp, HashCheckpoint::segwit_activation());
        let cp = chain
            .checkpoint_for(Birthday::At(1_600_000_000), "pkh(xpub/0/*)")
            .await;
        assert_eq!(cp.height, 0, "legacy still from genesis");
        drop(tx);
    }
}
