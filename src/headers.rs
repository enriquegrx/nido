//! Start-height derivation from the block header chain.
//!
//! At startup Nido runs one Kyoto node that syncs ONLY block headers (no filter
//! headers, no filters). Headers are proof-of-work verified from genesis, so a
//! wallet birthday can be translated into a start height without trusting a
//! hardcoded checkpoint table or a node of our own. Each wallet engine then
//! recovers from the checkpoint derived here.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, RwLock};

use anyhow::{anyhow, Result};
use bdk_wallet::bitcoin::block::Header;
use bdk_wallet::bitcoin::{BlockHash, Network};
use bip157::chain::{BlockHeaderChanges, ChainState};
use bip157::{Builder, Client, Event, HashCheckpoint, Socks5Proxy, TrustedPeer};

use crate::header_store::{self, HeaderStore};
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
    } else if ["wpkh(", "wsh(", "sh(wpkh(", "sh(wsh("].iter().any(|p| d.starts_with(p)) {
        481_824
    } else {
        0
    }
}

/// First height to scan for `birthday`: `tip - NOW_DEPTH` for "now"; otherwise the
/// last block whose header time is <= birthday - 2 h, raised to the script-type
/// `floor`. `time_at(h)` returns the header time at height `h` (h >= 1).
pub async fn start_height<F, Fut>(birthday: Birthday, tip: u32, floor: u32, mut time_at: F) -> Result<u32>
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
        let mid = lo + (hi - lo + 1) / 2;
        if time_at(mid).await? <= target {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    Ok(lo.max(floor).min(tip))
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum SyncState {
    Syncing,
    Synced,
    Failed,
}

/// Headers kept below the oldest one a Kyoto node starts from, so it can follow a
/// reorg up to this deep.
const REORG_DEPTH: u32 = 100;
/// A node that downloaded more headers than this is restarted once synced, so Kyoto
/// drops the copies it accumulated (Nido reads them from its own store).
const COMPACT_AFTER: u32 = 10_000;

/// Root of the snapshot a Kyoto node starts from: below the first header of the
/// PREVIOUS difficulty period, and at least `REORG_DEPTH` below the tip. Kyoto takes
/// the root without its difficulty and only learns the expected bits by computing a
/// retarget from headers it holds; with this root it computes the current period's
/// retarget while loading the snapshot, so every header above the tip has its bits
/// checked.
fn snapshot_root(tip: u32, network: Network) -> u32 {
    let period = network.params().difficulty_adjustment_interval() as u32;
    let previous_start = (tip / period * period).saturating_sub(period);
    previous_start.saturating_sub(1).min(tip.saturating_sub(REORG_DEPTH))
}

type Store = Arc<RwLock<HeaderStore>>;

/// The verified header chain shared by all wallets, kept up to date by a
/// headers-only Kyoto node.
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
        peers: &[IpAddr],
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
                            tracing::info!(
                                "cabeceras cargadas de disco hasta {} en {:.1} s",
                                s.tip(),
                                t0.elapsed().as_secs_f64()
                            );
                        }
                        s
                    }
                    Err(e) => {
                        tracing::warn!("no se guardarán las cabeceras en {path:?}: {e}");
                        HeaderStore::in_memory(network)
                    }
                }
            }
            None => HeaderStore::in_memory(network),
        };
        let store = Arc::new(RwLock::new(store));
        let (tx, state) = watch::channel(SyncState::Syncing);
        tokio::spawn(follow(network, peers.to_vec(), socks5, store.clone(), tx));
        HeaderChain { store, network, state }
    }

    /// Checkpoint to recover a wallet from: the block just before its start height.
    /// Waits until the headers reach the tip. If the headers node has stopped, falls
    /// back to genesis, which is slow but never misses history.
    pub async fn checkpoint_for(&self, birthday: Birthday, desc: &str) -> HashCheckpoint {
        let mut state = self.state.clone();
        let ready = state.wait_for(|s| *s != SyncState::Syncing).await.map(|s| *s);
        if !matches!(ready, Ok(SyncState::Synced)) {
            tracing::warn!("sin cadena de cabeceras; recupero desde génesis");
            return HashCheckpoint::from_genesis(self.network);
        }
        match self.derive(birthday, desc).await {
            Ok(cp) => cp,
            Err(e) => {
                tracing::warn!("no se pudo calcular la altura de inicio: {e}; recupero desde génesis");
                HashCheckpoint::from_genesis(self.network)
            }
        }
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

    fn read(&self) -> std::sync::RwLockReadGuard<'_, HeaderStore> {
        self.store.read().unwrap_or_else(|e| e.into_inner())
    }

    async fn derive(&self, birthday: Birthday, desc: &str) -> Result<HashCheckpoint> {
        let tip = self.read().tip();
        let floor = script_floor(desc, self.network);
        let header_at = |h: u32| self.read().header_at(h).ok_or_else(|| anyhow!("no hay cabecera en {h}"));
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
    peers: Vec<IpAddr>,
    socks5: Option<SocketAddr>,
    store: Store,
    tx: watch::Sender<SyncState>,
) {
    loop {
        let (root, tip) = {
            let s = store.read().unwrap_or_else(|e| e.into_inner());
            (snapshot_root(s.tip(), network), s.tip())
        };
        let snapshot = store.read().unwrap_or_else(|e| e.into_inner()).snapshot(root);
        let mut builder = Builder::new(network).headers_only_sync().chain_state(ChainState::Snapshot(snapshot));
        for ip in &peers {
            builder = builder.add_peer(TrustedPeer::from_ip(*ip));
        }
        if let Some(proxy) = socks5 {
            builder = builder.socks5_proxy(Socks5Proxy::new(proxy));
        }
        let (node, client) = builder.build();
        let Client { requester, mut info_rx, mut warn_rx, mut event_rx } = client;
        let running = tokio::spawn(node.run());
        // Drain the logging channels so the node never waits on them.
        tokio::spawn(async move { while info_rx.recv().await.is_some() {} });
        tokio::spawn(async move {
            while let Some(w) = warn_rx.recv().await {
                tracing::debug!("cabeceras: {w}");
            }
        });

        let mut saving = true;
        let mut compact = false;
        while let Some(event) = event_rx.recv().await {
            match event {
                Event::ChainUpdate(changes) if saving => {
                    let mut s = store.write().unwrap_or_else(|e| e.into_inner());
                    if let Err(e) = save_changes(&mut s, changes) {
                        tracing::warn!("no se pudo guardar una cabecera: {e}; dejo de guardarlas");
                        saving = false;
                    }
                }
                Event::FiltersSynced(update) => {
                    if *tx.borrow() != SyncState::Synced {
                        tracing::info!("cabeceras sincronizadas hasta {}", update.tip.height);
                    }
                    let _ = tx.send(SyncState::Synced);
                    // Only while saving: the new node starts from the store's tip.
                    if saving && update.tip.height > tip + COMPACT_AFTER {
                        compact = true;
                        let _ = requester.shutdown();
                        break;
                    }
                }
                _ => {}
            }
        }
        match running.await {
            Ok(Ok(())) if compact => {
                tracing::info!("nodo de cabeceras reiniciado desde un checkpoint reciente para liberar memoria");
                continue;
            }
            Ok(Err(e)) => tracing::warn!("nodo de cabeceras detenido: {e:?}"),
            _ => {}
        }
        tx.send_if_modified(|s| {
            let was_synced = *s == SyncState::Synced;
            *s = SyncState::Failed;
            !was_synced
        });
        return;
    }
}

/// Mirror one chain change into the store. A reorg's accepted headers start at the
/// fork point, so storing them in height order replaces the reorganized tail.
fn save_changes(store: &mut HeaderStore, changes: BlockHeaderChanges) -> Result<()> {
    match changes {
        BlockHeaderChanges::Connected(ih) => store.put(&ih),
        BlockHeaderChanges::Reorganized { mut accepted, .. } => {
            accepted.sort_by_key(|ih| ih.height);
            accepted.iter().try_for_each(|ih| store.put(ih))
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
        start_height(birthday, tip, floor, |h| async move { Ok(time(h)) }).await.unwrap()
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
        assert_eq!(start(Birthday::At(time(900)), 1_000, 700).await, 888, "later birthday wins");
        assert_eq!(start(Birthday::Now, 1_000, 999).await, 994, "now is respected");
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
        assert_eq!(script_floor("sh(wpkh(xpub/0/*))", Network::Bitcoin), 481_824);
        assert_eq!(script_floor("wsh(sortedmulti(2,a,b))", Network::Bitcoin), 481_824);
        assert_eq!(script_floor("pkh(xpub/0/*)", Network::Bitcoin), 0);
        assert_eq!(script_floor("tr(tpub/0/*)", Network::Signet), 0);
    }
}
