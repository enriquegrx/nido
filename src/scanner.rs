//! The shared scanner: one Kyoto node checks every compact block filter against the
//! scripts of all the wallets, and applies the blocks they match to each wallet.
//!
//! Wallets join as Cormorant imports them. Those that join within `GATHER` of the first
//! one start a single node, from the lowest of their start heights. A wallet that joins a
//! running node is checked from the next filter on when it starts there or above; one that
//! starts below it restarts the node from its start, so it sees its whole history. Once
//! synced, a node that holds more than `COMPACT_AFTER` headers is restarted from the
//! wallets' tips to free them.

use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bdk_kyoto::bip157::tokio::sync::oneshot;
use bdk_kyoto::builder::Builder;
use bdk_kyoto::prefetch::Prefetch;
use bdk_kyoto::{HashCheckpoint, Info, Requester, TrustedPeer, WalletScan};
use bdk_wallet::bitcoin::{Network, ScriptBuf, Transaction};
use bip157::chain::{BlockHeaderChanges, ChainState};
use bip157::error::FetchBlockError;
use bip157::{Event, GossipMonitorRequestBuilder, IndexedBlock, IndexedFilter, Socks5Proxy, SyncUpdate};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::engine::{Engine, ScanLink};
use crate::headers::HeaderChain;
use crate::peer_book::{self, PeerBook};

/// How long the first wallet waits for others before the node starts. Cormorant imports
/// every open wallet one after another when it connects.
const GATHER: Duration = Duration::from_secs(2);
/// How long to wait before starting a node again after one stopped.
const RETRY_AFTER: Duration = Duration::from_secs(10);
/// Book peers handed to Kyoto besides the one it starts with. Kyoto tries six for the
/// filters and falls back to random addresses once these run out, and most of those do
/// not serve filters: hand it enough known peers to replace the ones that drop.
const BOOK_PEERS: usize = 24;
/// A synced node holding more headers than this is restarted from the wallets' tips,
/// so the headers (and block data) kept for the scan are freed.
const COMPACT_AFTER: u32 = 10_000;

type BlockReceiver = oneshot::Receiver<Result<IndexedBlock, FetchBlockError>>;

enum Command {
    Join(Arc<Engine>, Option<HeaderChain>),
    Leave(Arc<Engine>),
    Gossip(Transaction),
}

pub struct Scanner {
    tx: mpsc::UnboundedSender<Command>,
    link: Arc<ScanLink>,
    task: std::sync::Mutex<Option<Task>>,
}

impl Scanner {
    /// A scanner with no node yet: the first wallet that joins starts it.
    pub fn new(network: Network, peer_book: Arc<PeerBook>, socks5: Option<SocketAddr>) -> Scanner {
        let (tx, rx) = mpsc::unbounded_channel();
        let link = Arc::new(ScanLink::default());
        let task = Task {
            network,
            peer_book,
            socks5,
            headers: None,
            link: link.clone(),
            tx: tx.clone(),
            rx,
            slots: Vec::new(),
            next_id: 0,
            node: None,
            events: None,
            info: None,
            start_at: None,
        };
        Scanner { tx, link, task: std::sync::Mutex::new(Some(task)) }
    }

    pub fn link(&self) -> Arc<ScanLink> {
        self.link.clone()
    }

    /// Scan for this wallet too. `headers` lets a node start from Nido's header chain
    /// instead of downloading the headers again.
    pub fn join(&self, engine: Arc<Engine>, headers: Option<HeaderChain>) {
        if let Some(task) = self.task.lock().unwrap().take() {
            tokio::spawn(task.run());
        }
        let _ = self.tx.send(Command::Join(engine, headers));
    }

    /// Stop scanning for this wallet (it was replaced, e.g. to rescan from earlier).
    pub fn leave(&self, engine: Arc<Engine>) {
        let _ = self.tx.send(Command::Leave(engine));
    }
}

/// A wallet being scanned for.
struct Slot {
    id: u64,
    engine: Arc<Engine>,
    /// Height the scan of this wallet starts at: filters below it are not checked.
    from: u32,
    /// Kept from one sync to the next, as bdk_kyoto does: every block the chain gives the
    /// wallet goes through it, so its index knows the wallet's outputs.
    scan: WalletScan,
}

/// The running node and the scan in progress.
struct Node {
    requester: Requester,
    /// Height the node scans from.
    from: u32,
    /// Height of the next filter the node will deliver, once it delivered one.
    next_filter: Option<u32>,
    /// Blocks matched by a filter, applied when the filters reach the tip.
    blocks: Prefetch<BlockReceiver>,
    /// The wallets each of those blocks matched, in the same order.
    matched: VecDeque<Vec<u64>>,
    chain_events: Vec<BlockHeaderChanges>,
    /// Every wallet's scripts, checked first so most filters need one check.
    union: HashSet<ScriptBuf>,
    gossip: bool,
}

struct Task {
    network: Network,
    peer_book: Arc<PeerBook>,
    socks5: Option<SocketAddr>,
    headers: Option<HeaderChain>,
    link: Arc<ScanLink>,
    tx: mpsc::UnboundedSender<Command>,
    rx: mpsc::UnboundedReceiver<Command>,
    slots: Vec<Slot>,
    next_id: u64,
    node: Option<Node>,
    events: Option<mpsc::UnboundedReceiver<Event>>,
    info: Option<mpsc::Receiver<Info>>,
    /// When to start a node for the wallets waiting for one.
    start_at: Option<Instant>,
}

impl Task {
    async fn run(mut self) {
        loop {
            tokio::select! {
                command = self.rx.recv() => match command {
                    Some(command) => self.command(command).await,
                    None => return,
                },
                event = recv(&mut self.events) => match event {
                    Some(event) => self.event(event).await,
                    None => self.node_stopped(),
                },
                info = recv(&mut self.info) => match info {
                    Some(info) => self.info(info),
                    None => self.info = None,
                },
                _ = wait_until(self.start_at) => {
                    self.start_at = None;
                    self.start_node().await;
                }
            }
        }
    }

    async fn command(&mut self, command: Command) {
        match command {
            Command::Join(engine, headers) => {
                if headers.is_some() {
                    self.headers = headers;
                }
                self.join(engine).await;
            }
            Command::Leave(engine) => {
                self.slots.retain(|s| !Arc::ptr_eq(&s.engine, &engine));
                self.rebuild_union();
            }
            Command::Gossip(tx) => {
                // Each wallet keeps it only if it is relevant to it.
                for slot in &self.slots {
                    slot.engine.track_unconfirmed(tx.clone()).await;
                }
            }
        }
    }

    async fn join(&mut self, engine: Arc<Engine>) {
        if self.node.is_none() {
            // Wait a moment for the other wallets Cormorant is importing.
            self.start_at.get_or_insert_with(|| Instant::now() + GATHER);
        }
        let from = engine.scan_from().height;
        let scan = engine.scan().await;
        self.next_id += 1;
        self.slots.push(Slot { id: self.next_id, engine: engine.clone(), from, scan });
        let Some(node) = &self.node else { return };
        if starts_below(from, node.from, node.next_filter) {
            tracing::info!(
                "una wallet empieza en la altura {from}, por debajo del escaneo; reinicio el nodo desde ahí"
            );
            self.restart().await;
            return;
        }
        self.subscribe_gossip(engine.gossip_spks().to_vec());
        self.rebuild_union();
    }

    async fn start_node(&mut self) {
        let Some(start) = lowest_start(self.slots.iter().map(|s| s.engine.scan_from())) else {
            return;
        };
        // One peer downloads the filters. Kyoto first tries several and keeps the fastest:
        // hand it the fastest peers the book knows serve filters, so the trial starts with
        // them. Once every one was tried, it tries them again rather than random addresses,
        // most of which do not serve filters.
        let offer = self.peer_book.offer_filter_peers(1 + BOOK_PEERS);
        let mut builder = Builder::new(self.network)
            .retry_whitelist()
            .maximum_connection_time(peer_book::ROTATE_AFTER);
        for ip in &offer.peers {
            builder = builder.add_peer(TrustedPeer::from_ip(*ip));
        }
        // Route the P2P sync (and the C3 gossip connection) through a SOCKS5 proxy
        // when configured — e.g. Tor at 127.0.0.1:9050 — so the user's IP is not
        // exposed to the filter-serving peers.
        if let Some(proxy) = self.socks5 {
            builder = builder.socks5_proxy(Socks5Proxy::new(proxy));
            tracing::info!("sync vía SOCKS5 en {proxy}");
        }
        // A recovery starts from Nido's headers instead of downloading them again. A wallet
        // synced before resumes from its last checkpoint, a few blocks below the tip.
        let recovering = self.slots.iter().any(|s| s.from == start.height && s.engine.is_recovering());
        let headers = match (&self.headers, recovering) {
            (Some(chain), true) => chain.snapshot_from(start.height).await,
            _ => Vec::new(),
        };
        let holds_start =
            headers.iter().any(|h| h.height == start.height && h.header.block_hash() == start.hash);
        builder = if holds_start {
            tracing::info!("el nodo arranca con {} cabeceras de Nido", headers.len());
            builder.chain_state(ChainState::Snapshot(headers))
        } else {
            builder.chain_state(ChainState::Checkpoint(start))
        };
        let (node, client) = builder.build();
        tokio::spawn(async move {
            let _ = node.run().await;
        });
        let bip157::Client { requester, info_rx, warn_rx: _, event_rx } = client;
        tokio::spawn(peer_book::watch(self.peer_book.clone(), requester.clone(), offer));
        self.link.set_requester(Some(requester.clone()));
        self.events = Some(event_rx);
        self.info = Some(info_rx);
        self.node = Some(Node {
            requester,
            from: start.height,
            next_filter: None,
            blocks: Prefetch::new(),
            matched: VecDeque::new(),
            chain_events: Vec::new(),
            union: HashSet::new(),
            gossip: false,
        });
        self.rebuild_union();
        let spks = self.slots.iter().flat_map(|s| s.engine.gossip_spks().iter().cloned()).collect();
        self.subscribe_gossip(spks);
        tracing::info!(
            "nodo Kyoto compartido arrancado desde la altura {} para {} wallets",
            start.height,
            self.slots.len()
        );
    }

    /// Stop the node and start another from the wallets' current start heights.
    async fn restart(&mut self) {
        if let Some(node) = self.node.take() {
            let _ = node.requester.shutdown();
        }
        self.events = None;
        self.info = None;
        self.link.set_requester(None);
        self.start_node().await;
        crate::mem::release_freed_later();
    }

    fn node_stopped(&mut self) {
        tracing::warn!("el nodo Kyoto se detuvo; lo vuelvo a arrancar en {} s", RETRY_AFTER.as_secs());
        self.node = None;
        self.events = None;
        self.info = None;
        self.link.set_requester(None);
        self.start_at = Some(Instant::now() + RETRY_AFTER);
    }

    async fn event(&mut self, event: Event) {
        match event {
            Event::IndexedFilter(filter) => self.filter(filter),
            Event::ChainUpdate(change) => {
                if let Some(node) = &mut self.node {
                    node.chain_events.push(change);
                }
            }
            Event::FiltersSynced(update) => self.synced(update).await,
        }
    }

    fn filter(&mut self, filter: IndexedFilter) {
        let Some(node) = &mut self.node else { return };
        let height = filter.height();
        if node.next_filter.is_none() {
            // Logged once per node, so a reconnect shows whether it rescans or resumes.
            tracing::info!("filtros desde la altura {height}");
        }
        node.next_filter = Some(height + 1);
        self.link.set_filter_height(height);
        if !filter.contains_any(node.union.iter()) {
            return;
        }
        let ids: Vec<u64> = self
            .slots
            .iter()
            .filter(|s| height >= s.from && s.scan.matches(&filter))
            .map(|s| s.id)
            .collect();
        if ids.is_empty() {
            return;
        }
        let requester = &node.requester;
        node.blocks.push(filter.block_hash(), |hash| requester.request_block(hash).ok());
        node.matched.push_back(ids);
    }

    /// The filters reached the tip: apply the matched blocks in ascending height (a
    /// receive before the spend of it), then give every wallet its update.
    async fn synced(&mut self, update: SyncUpdate) {
        let Some(node) = &mut self.node else { return };
        loop {
            let requester = &node.requester;
            let Some((hash, pending)) = node.blocks.pop(|hash| requester.request_block(hash).ok())
            else {
                break;
            };
            let ids = node.matched.pop_front().unwrap_or_default();
            let fetched = match pending {
                Some(receiver) => receiver.await.unwrap_or(Err(FetchBlockError::RecvError)),
                None => requester.get_block(hash).await,
            };
            let block = match fetched {
                Ok(block) => block,
                // Reorganized out of the best chain after its filter matched: the blocks that
                // replace it have their own filters.
                Err(FetchBlockError::UnknownHash) => continue,
                Err(FetchBlockError::RecvError) if requester.is_running() => continue,
                Err(_) => {
                    self.node_stopped();
                    return;
                }
            };
            for slot in self.slots.iter_mut().filter(|s| ids.contains(&s.id)) {
                slot.scan.apply_block(&block);
            }
        }
        let events = std::mem::take(&mut node.chain_events);
        let node_from = node.from;
        for slot in &mut self.slots {
            for event in &events {
                slot.scan.apply_chain_event(event);
            }
            slot.scan.insert_synced(&update);
            let wallet_update = slot.scan.finish();
            slot.engine.apply_update(wallet_update).await;
        }
        self.rebuild_union();
        self.link.set_filter_height(update.tip.height);
        self.link.set_chain_tip(update.tip.height);
        if update.tip.height > node_from + COMPACT_AFTER {
            for slot in &mut self.slots {
                slot.from = slot.engine.resume_from_tip().await.height;
                slot.scan = slot.engine.scan().await;
            }
            tracing::info!("nodo reiniciado desde el último checkpoint de las wallets para liberar memoria");
            self.restart().await;
        }
    }

    fn info(&mut self, info: Info) {
        match info {
            Info::NewChainHeight(height) => self.link.set_chain_tip(height),
            Info::PeerSpeed { peer, filters_per_second }
            | Info::SlowPeerDropped { peer, filters_per_second } => {
                self.peer_book.record_speed(peer, filters_per_second);
            }
            Info::RaceSettled { principal, filters_per_second, backups } => {
                tracing::info!("peer de filtros elegido: {principal:?} a {filters_per_second} filtros/s");
                self.peer_book.record_speed(principal, filters_per_second);
                for (peer, filters_per_second) in backups {
                    self.peer_book.record_speed(peer, filters_per_second);
                }
            }
            Info::RaceReopened { principal, filters_per_second } => {
                tracing::info!("el peer de filtros {principal:?} bajó a {filters_per_second} filtros/s; pruebo otros");
                self.peer_book.record_speed(principal, filters_per_second);
            }
            Info::PrincipalChanged { peer, filters_per_second } => {
                tracing::info!("nuevo peer de filtros: {peer:?} a {filters_per_second} filtros/s");
            }
            _ => {}
        }
    }

    fn rebuild_union(&mut self) {
        if let Some(node) = &mut self.node {
            node.union = self.slots.iter().flat_map(|s| s.scan.scripts().iter().cloned()).collect();
        }
    }

    /// Watch the mempool for payments to these scripts. The node keeps one subscription:
    /// the first one receives the transactions, later ones add their scripts to it.
    fn subscribe_gossip(&mut self, spks: Vec<ScriptBuf>) {
        let Some(node) = &mut self.node else { return };
        let first = !node.gossip;
        node.gossip = true;
        let requester = node.requester.clone();
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let request = GossipMonitorRequestBuilder::from_expected_output_scripts(spks).build();
            match requester.subscribe_to_gossip(request).await {
                Ok(Some(mut rx)) if first => {
                    while let Some(gossiped) = rx.recv().await {
                        if tx.send(Command::Gossip(gossiped)).is_err() {
                            return;
                        }
                    }
                }
                // None: the scripts were added to the existing subscription. Err: peers won't gossip.
                _ => {}
            }
        });
    }
}

/// Whether a wallet starting at `from` needs a node that starts lower than the running
/// one: it scans from `node_from`, and has already delivered the filters below
/// `next_filter`.
fn starts_below(from: u32, node_from: u32, next_filter: Option<u32>) -> bool {
    from < next_filter.unwrap_or(node_from)
}

/// The lowest of the wallets' start checkpoints.
fn lowest_start(starts: impl Iterator<Item = HashCheckpoint>) -> Option<HashCheckpoint> {
    starts.min_by_key(|cp| cp.height)
}

async fn recv<T>(rx: &mut Option<impl Receive<T>>) -> Option<T> {
    match rx {
        Some(rx) => rx.receive().await,
        None => std::future::pending().await,
    }
}

async fn wait_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// The two kinds of channel the node talks through.
trait Receive<T> {
    async fn receive(&mut self) -> Option<T>;
}

impl<T> Receive<T> for mpsc::Receiver<T> {
    async fn receive(&mut self) -> Option<T> {
        self.recv().await
    }
}

impl<T> Receive<T> for mpsc::UnboundedReceiver<T> {
    async fn receive(&mut self) -> Option<T> {
        self.recv().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdk_wallet::bitcoin::hashes::Hash;
    use bdk_wallet::bitcoin::BlockHash;

    #[test]
    fn a_wallet_below_the_filters_already_delivered_needs_a_lower_node() {
        // The node scans from 600k and already delivered up to 652,999.
        assert!(starts_below(300_000, 600_000, Some(653_000)));
        assert!(starts_below(652_000, 600_000, Some(653_000)));
        assert!(!starts_below(653_000, 600_000, Some(653_000)));
        assert!(!starts_below(900_000, 600_000, Some(653_000)));
    }

    #[test]
    fn before_the_first_filter_the_node_start_decides() {
        assert!(starts_below(450_000, 600_000, None));
        assert!(!starts_below(600_000, 600_000, None));
        assert!(!starts_below(700_000, 600_000, None));
    }

    #[test]
    fn the_node_starts_at_the_lowest_wallet_start() {
        let cp = |h: u32| HashCheckpoint::new(h, BlockHash::hash(&h.to_le_bytes()));
        let lowest = lowest_start([cp(600_000), cp(300_000), cp(450_000)].into_iter()).unwrap();
        assert_eq!(lowest.height, 300_000);
        assert!(lowest_start(std::iter::empty()).is_none());
    }
}
