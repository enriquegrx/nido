//! The shared scanner: one Kyoto node checks every compact block filter against the
//! scripts of all the wallets, and applies the blocks they match to each wallet.
//!
//! Wallets join as Cormorant imports them. Those that join within `GATHER` of the first
//! one start a single node, from the lowest of their start heights. A wallet that joins a
//! running node is checked from the next filter on. When it starts below that filter, the
//! stretch from its start up to there (its gap) waits in a queue: once the shared scan
//! reaches the tip, up to `GAP_FILLS` other nodes fill them, each stopping at its end, and the
//! blocks the shared scan matched for that wallet meanwhile are applied again, so spends of
//! outputs received in the gap are not lost. Once synced, a node that holds more than
//! `COMPACT_AFTER` headers is restarted from the wallets' tips to free them.

use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bdk_kyoto::bip157::tokio::sync::oneshot;
use bdk_kyoto::builder::Builder;
use bdk_kyoto::{HashCheckpoint, Info, Requester};
use bdk_wallet::bitcoin::bip158::BlockFilter;
use bdk_wallet::bitcoin::{BlockHash, Network, OutPoint, ScriptBuf, Transaction};
use bip157::chain::{BlockHeaderChanges, ChainState};
use bip157::error::FetchBlockError;
use bip157::{
    Event, EventReceiver, GossipMonitorRequestBuilder, IndexedBlock, IndexedFilter, SyncUpdate,
};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::engine::{Engine, Gap, Pass, SavedScan, ScanLink};
use crate::filter_store::SharedStore;
use crate::headers::HeaderChain;
use crate::peer_book::{self, PeerBook};
use crate::prefetch::{self, Prefetch};
use crate::tor_p2p::TorP2p;
use crate::wallet_scan::WalletScan;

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
/// How long a matched block may take to arrive before it is asked for again, and after a
/// second wait, given up on.
const BLOCK_TIMEOUT: Duration = Duration::from_secs(2 * 60);
/// A node scanning toward the tip that goes this long without a new filter or block is
/// stopped and another started, with fresh peers. The slowest start seen on mainnet, with
/// no filter peer yet, took 3 min 20 s.
const STALL_AFTER: Duration = Duration::from_secs(5 * 60);
/// The same for a node with no filter peer yet: it is still looking for one (through Tor that
/// can take many minutes), and a new node would start looking again from nothing.
const SEARCH_STALL_AFTER: Duration = Duration::from_secs(20 * 60);
/// How often the shared node is checked for a stall.
const STALL_CHECK: Duration = Duration::from_secs(30);
/// Filters checked again below where a stopped pass was, in case those blocks were
/// reorganized before the next node started.
const RESUME_MARGIN: u32 = 6;
/// How often a pass on its way to the tip saves each wallet's checkpoint, so a Nido that stops
/// (or dies) goes on from there when it starts again.
const CHECKPOINT_EVERY: Duration = Duration::from_secs(2 * 60);
/// How long the first node waits for Nido's headers to reach the tip when a wallet has a
/// checkpoint to go on from: without them, the checkpoint cannot be used.
const HEADERS_WAIT: Duration = Duration::from_secs(60);
/// How long a shutdown waits for the scanner to save the checkpoints.
const SHUTDOWN_SAVE: Duration = Duration::from_secs(10);

/// Rounds a block that did not come is asked for in Tor mode, through other nodes and
/// circuits each time, before the node is restarted for it: with Tor, the circuit failed,
/// not the node, and a restart would drop every download in flight.
const TOR_ROUNDS: u32 = 3;
/// How many gaps are filled at once, each by a node of its own. Wallets imported together
/// into a running scan would otherwise wait for each other's whole scan in turn.
const GAP_FILLS: usize = 3;

type BlockReceiver = oneshot::Receiver<Result<IndexedBlock, FetchBlockError>>;

enum Command {
    Join(Arc<Engine>, Option<HeaderChain>),
    Leave(Arc<Engine>),
    Gossip(Transaction),
    /// The gap of this wallet was filled, or what its fill did before it stopped.
    GapDone(Arc<Engine>, Box<Result<bdk_wallet::Update, Box<GapCarry>>>),
    /// Start the next gap in the queue if none is being filled.
    NextGap,
    /// Try again to apply the shared scan's blocks to this wallet after its gap.
    Replay(Arc<Engine>),
    /// Save the checkpoints of the pass in progress, then answer: Nido is shutting down.
    Checkpoint(oneshot::Sender<()>),
}

// Keep pending work while a required tunnel is temporarily unavailable.
// A configured numeric loopback node can serve its filters locally.
#[cfg(target_os = "macos")]
pub(crate) fn waiting_for_tunnel(book: &PeerBook) -> bool {
    crate::macos_vpn::guard_waiting()
        && !book
            .own_node
            .iter()
            .chain(book.preferred.iter())
            .any(|node| matches!(node.target(), crate::tor::Target::Ip(a) if a.ip().is_loopback()))
}

/// Only watchdog retries, not normal peer rotations, restarts or manual actions.
#[derive(Default)]
struct Recovery(std::sync::Mutex<(u64, Option<Instant>)>);

impl Recovery {
    fn record(&self) {
        let mut status = self.0.lock().unwrap();
        status.0 = status.0.saturating_add(1);
        status.1 = Some(Instant::now());
    }
}

pub struct Scanner {
    #[cfg(target_os = "macos")]
    recovery: Arc<Recovery>,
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
            config: NodeConfig::new(network, peer_book, socks5, None, None),
            link: link.clone(),
            tx: tx.clone(),
            rx,
            slots: Vec::new(),
            next_id: 0,
            node: None,
            events: None,
            info: None,
            start_at: None,
            gaps: VecDeque::new(),
            filling: Vec::new(),
            scanned: false,
            carry: None,
            gap_carry: Vec::new(),
            held: false,
            headers_wait: None,
        };
        Scanner {
            #[cfg(target_os = "macos")]
            recovery: task.config.recovery.clone(),
            tx,
            link,
            task: std::sync::Mutex::new(Some(task)),
        }
    }

    /// Tor mode: matched blocks and sent transactions go through Tor. Set before the
    /// first wallet starts the scan.
    pub fn set_tor(&self, tor: Arc<TorP2p>) {
        self.link.set_tor(tor.clone());
        if let Some(task) = self.task.lock().unwrap().as_mut() {
            task.config.tor = Some(tor);
        }
    }

    /// Outside Tor mode, Tor for the transactions sent only; blocks stay as they are.
    pub fn set_tx_tor(&self, tor: Arc<TorP2p>) {
        self.link.set_tx_tor(tor);
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn recovery_status(
        &self,
        idle: Option<u64>,
        searching: bool,
        waiting: bool,
    ) -> serde_json::Value {
        let (retries, last) = *self.recovery.0.lock().unwrap();
        serde_json::json!({
            "idle_secs": idle, "stalled": !waiting && stalled(false, idle, !searching),
            "waiting_for_vpn": waiting, "retries": retries,
            "last_retry_secs": last.map(|time| time.elapsed().as_secs()),
        })
    }

    pub fn link(&self) -> Arc<ScanLink> {
        self.link.clone()
    }

    /// Fetch a previously matched block using the same route as the live scan.
    pub async fn wallet_block(&self, hash: BlockHash) -> Result<IndexedBlock, FetchBlockError> {
        let source = BlockSource {
            requester: self.link.requester().ok_or(FetchBlockError::SendError)?,
            tor: self.link.tor().cloned(),
        };
        source.get(hash).await
    }

    /// Fill gaps from the filters kept on disk when they cover them. Takes effect if set
    /// before the first wallet joins.
    pub fn set_filter_store(&self, store: SharedStore) {
        if let Some(task) = self.task.lock().unwrap().as_mut() {
            task.config.store = Some(store);
        }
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

    pub fn observe_transaction(&self, tx: Transaction) {
        let _ = self.tx.send(Command::Gossip(tx));
    }

    /// Save where the pass in progress is for each wallet, as Nido shuts down. Gives up after
    /// `SHUTDOWN_SAVE` (a block being awaited holds the scanner): the last periodic checkpoint
    /// stays.
    pub async fn save_checkpoints(&self) {
        if self.task.lock().unwrap().is_some() {
            return; // No wallet joined: nothing scanned.
        }
        let (done, saved) = oneshot::channel();
        if self.tx.send(Command::Checkpoint(done)).is_ok() {
            let _ = tokio::time::timeout(SHUTDOWN_SAVE, saved).await;
        }
    }
}

/// What every node is built from.
#[derive(Clone)]
pub struct NodeConfig {
    network: Network,
    peer_book: Arc<PeerBook>,
    socks5: Option<SocketAddr>,
    /// Tor mode: matched blocks come through Tor, never from the node's own peers.
    tor: Option<Arc<TorP2p>>,
    pub headers: Option<HeaderChain>,
    /// Filters kept on disk, read instead of downloaded when they cover a gap.
    store: Option<SharedStore>,
    /// How Nido, shutting down, asks the gap fill under way to save its checkpoint.
    gap_save: Arc<GapSave>,
    recovery: Arc<Recovery>,
}

/// A shutdown's request to the gap fills under way to save their checkpoints, and how many
/// of them did.
#[derive(Default)]
struct GapSave {
    asked: std::sync::atomic::AtomicBool,
    saved: std::sync::atomic::AtomicUsize,
}

/// A node just started: its requester and the channels it talks through.
pub struct Started {
    pub requester: Requester,
    pub source: BlockSource,
    pub events: EventReceiver,
    pub info: mpsc::Receiver<Info>,
}

impl NodeConfig {
    pub fn new(
        network: Network,
        peer_book: Arc<PeerBook>,
        socks5: Option<SocketAddr>,
        tor: Option<Arc<TorP2p>>,
        headers: Option<HeaderChain>,
    ) -> NodeConfig {
        NodeConfig {
            network,
            peer_book,
            socks5,
            tor,
            headers,
            store: None,
            gap_save: Arc::default(),
            recovery: Arc::default(),
        }
    }

    pub fn network(&self) -> Network {
        self.network
    }

    // An explicitly selected node or an isolated regtest can attest alone.
    // Public filters need agreement before the fastest peer serves the bytes.
    fn filter_header_quorum(&self) -> u8 {
        if self.peer_book.own_node.is_some() || self.network == Network::Regtest {
            1
        } else {
            2
        }
    }

    pub(crate) fn record_store_info(&self, info: Info) {
        record_info(&self.peer_book, &ScanLink::default(), info);
    }

    /// Record the peer speeds a node reports, until it stops.
    pub fn drain_info(&self, mut info: mpsc::Receiver<Info>) {
        let peer_book = self.peer_book.clone();
        tokio::spawn(async move {
            while let Some(i) = info.recv().await {
                // Only the shared scan keeps the chain tip.
                record_info(&peer_book, &ScanLink::default(), i);
            }
        });
    }

    /// Start a node that scans from `start`. With `snapshot`, it starts from Nido's
    /// header chain instead of downloading the headers again; with `headers_only`, it
    /// downloads no filters, to fetch blocks.
    pub async fn start(
        &self,
        start: HashCheckpoint,
        snapshot: bool,
        headers_only: bool,
    ) -> Started {
        // One peer downloads the filters. Kyoto first tries several and keeps the fastest:
        // hand it the fastest peers the book knows serve filters, so the trial starts with
        // them. Once every one was tried, it tries them again rather than random addresses,
        // most of which do not serve filters.
        let mut offer = self.peer_book.offer_filter_peers(1 + BOOK_PEERS);
        if self.socks5.is_some() && self.peer_book.own_node.is_none() {
            offer.through_proxy(self.peer_book.more_onions(&[], peer_book::MORE_ONIONS));
        }
        let mut builder = Builder::new(self.network)
            .filter_header_quorum(self.filter_header_quorum())
            .retry_whitelist()
            .maximum_connection_time(peer_book::ROTATE_AFTER);
        // Route the P2P sync (and the C3 gossip connection) through a SOCKS5 proxy
        // when configured — e.g. Tor at 127.0.0.1:9050, or Nido's own in Tor mode — so the
        // user's IP is not exposed to the filter-serving peers.
        builder = self
            .peer_book
            .configure(builder, self.socks5, self.network, &offer);
        if self.socks5.is_some() {
            tracing::info!(target: crate::logs::SAFE, "sync vía SOCKS5");
        }
        let headers = match (&self.headers, snapshot) {
            (Some(chain), true) => chain.snapshot_from(start.height).await,
            _ => Vec::new(),
        };
        let holds_start = headers
            .iter()
            .any(|h| h.height == start.height && h.header.block_hash() == start.hash);
        builder = if holds_start {
            tracing::info!(target: crate::logs::SAFE, "el nodo arranca con {} cabeceras de Nido", headers.len());
            builder.chain_state(ChainState::Snapshot(headers))
        } else {
            builder.chain_state(ChainState::Checkpoint(start))
        };
        if headers_only {
            builder = builder.headers_only_sync();
        }
        let (node, client) = builder.build();
        tokio::spawn(async move {
            if let Err(error) = node.run().await {
                tracing::warn!("se detuvo el nodo de filtros: {error}");
            }
        });
        let bip157::Client {
            requester,
            info_rx,
            mut warn_rx,
            event_rx,
        } = client;
        tokio::spawn(async move {
            while let Some(warning) = warn_rx.recv().await {
                // This channel may carry a transaction ID. Use the privacy-filtered log target.
                tracing::warn!("aviso del nodo de filtros: {warning:?}");
            }
        });
        tokio::spawn(peer_book::watch(
            self.peer_book.clone(),
            requester.clone(),
            offer,
            !headers_only,
        ));
        let source = BlockSource {
            requester: requester.clone(),
            tor: self.tor.clone(),
        };
        Started {
            requester,
            source,
            events: event_rx,
            info: info_rx,
        }
    }
}

/// A wallet being scanned for.
struct Slot {
    id: u64,
    engine: Arc<Engine>,
    /// Where a node starts for this wallet: its start, a few blocks below its tip once
    /// synced, or the height it joined at when it has a gap.
    start: HashCheckpoint,
    /// Height the scan of this wallet starts at: filters below it are not checked.
    from: u32,
    /// Kept from one sync to the next, as bdk_kyoto does: every block the chain gives the
    /// wallet goes through it, so its index knows the wallet's outputs.
    scan: WalletScan,
    /// While the wallet has a gap: the blocks applied to it since it joined, applied again
    /// once the gap is filled.
    replay: Option<Vec<BlockHash>>,
    /// How many of those were applied again, so a retry goes on from there.
    replayed: usize,
    /// The checkpoint the wallet was saved with halfway through a pass, until the first node
    /// goes on from it.
    saved: Option<SavedScan>,
    /// The scan went on from the wallet's checkpoint and has not reached the tip yet: filters
    /// below `from` count as checked only while a node goes on with this pass, which holds the
    /// checkpoint's pending blocks.
    went_on: bool,
}

/// The running node and the scan in progress.
struct Node {
    requester: Requester,
    source: BlockSource,
    /// Height the node scans from.
    from: u32,
    /// Height of the next filter the node will deliver, once it delivered one.
    next_filter: Option<u32>,
    /// Blocks matched by a filter, applied when the filters reach the tip.
    blocks: Prefetch<BlockReceiver>,
    /// The wallets each of those blocks matched, in the same order.
    matched: VecDeque<Vec<u64>>,
    chain_events: Vec<BlockHeaderChanges>,
    /// A superset of every wallet's scripts. The per-wallet filter check
    /// excludes mempool-only scripts before a block is fetched.
    union: HashSet<ScriptBuf>,
    gossip: mpsc::UnboundedSender<GossipChange>,
    gossip_outpoints: HashSet<OutPoint>,
    /// The last time the filters reached the tip, while no filter came after it.
    at_tip: Option<SyncUpdate>,
    /// The wallets in this node's pass: checked from their start, or from where they joined.
    slots: Vec<u64>,
    /// Filters below this height were checked by the node before this one.
    checked_below: u32,
    /// The blocks carried from that node lie below this one's headers, where it cannot ask
    /// for them: a node of their own, started below them, serves them until all are applied.
    fetcher: Option<BlockSource>,
    carried: HashSet<BlockHash>,
    /// Blocks applied while the filters were being checked, logged when they reach the tip
    /// or the node stops.
    applied_early: usize,
    /// When the wallets' checkpoints were last saved (or the node started).
    saved_at: Instant,
}

/// A pass stopped before the tip, for the next node to go on with: the filters below `next`
/// were checked for the wallets in `slots`, and `blocks` matched (with the wallets each
/// matched) but were not applied yet.
struct Carry {
    next: u32,
    slots: Vec<u64>,
    blocks: Vec<(BlockHash, Vec<u64>)>,
}

/// How the next node goes on with a carried pass: it starts at `start`, checks filters from
/// `checked_below` on, and applies `blocks` (height, hash, wallets) first.
struct Resumed {
    start: HashCheckpoint,
    checked_below: u32,
    blocks: Vec<(u32, BlockHash, Vec<u64>)>,
}

struct Task {
    config: NodeConfig,
    link: Arc<ScanLink>,
    tx: mpsc::UnboundedSender<Command>,
    rx: mpsc::UnboundedReceiver<Command>,
    slots: Vec<Slot>,
    next_id: u64,
    node: Option<Node>,
    events: Option<EventReceiver>,
    info: Option<mpsc::Receiver<Info>>,
    /// When to start a node for the wallets waiting for one.
    start_at: Option<Instant>,
    /// Wallets waiting to fill their gap, in the order they joined.
    gaps: VecDeque<Arc<Engine>>,
    /// The wallets whose gaps are being filled, at most `GAP_FILLS`.
    filling: Vec<Arc<Engine>>,
    /// Whether the shared scan reached the tip once. The gaps wait for it, and not again
    /// after a node restart: with Tor, a block that fails restarts the node, and the gap
    /// queued behind would wait for a whole new pass.
    scanned: bool,
    /// Where the next node goes on, after one stopped on its way to the tip.
    carry: Option<Carry>,
    /// What each gap fill that stopped did before, for its next try to go on from.
    gap_carry: Vec<GapCarry>,
    /// Test only: the shared scan stopped taking the node's events.
    held: bool,
    /// Until when the first node waits for Nido's headers, for a wallet's checkpoint.
    headers_wait: Option<Instant>,
}

/// What a gap fill that stopped before its end leaves for the next try: the wallet's
/// transactions in the blocks it applied, the first filter it did not check, and the
/// matched blocks it did not apply, in order.
pub struct GapCarry {
    engine: Arc<Engine>,
    scan: WalletScan,
    next: u32,
    blocks: Vec<BlockHash>,
}

/// How a gap fill goes on from the try before: from `start`, matching filters from
/// `checked_below` on, with the pending blocks asked for again.
struct GapResume {
    start: HashCheckpoint,
    checked_below: u32,
    scan: WalletScan,
    blocks: Vec<BlockHash>,
}

impl Task {
    async fn run(mut self) {
        let mut stall_check = tokio::time::interval(STALL_CHECK);
        stall_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = stall_check.tick() => {
                    self.check_stall().await;
                    // A gap whose turn came while nothing was there to start it.
                    self.next_gap();
                }
                command = self.rx.recv() => match command {
                    Some(command) => self.command(command).await,
                    None => return,
                },
                event = recv(&mut self.events), if !self.held => match event {
                    Some(event) => self.event(event).await,
                    None => self.node_stopped(),
                },
                info = recv(&mut self.info) => match info {
                    Some(info) => record_info(&self.config.peer_book, &self.link, info),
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
                    self.config.headers = headers;
                }
                self.join(engine).await;
            }
            Command::Leave(engine) => {
                self.slots.retain(|s| !Arc::ptr_eq(&s.engine, &engine));
                self.gaps.retain(|e| !Arc::ptr_eq(e, &engine));
                self.gap_carry.retain(|c| !Arc::ptr_eq(&c.engine, &engine));
                self.rebuild_union().await;
            }
            Command::Gossip(tx) => {
                // Each wallet keeps it only if it is relevant to it.
                for slot in &mut self.slots {
                    let indices = slot.scan.gossip_indices(&tx);
                    slot.engine.track_gossip(tx.clone(), indices).await;
                }
                self.rebuild_union().await;
            }
            Command::GapDone(engine, filled) => self.gap_done(engine, *filled).await,
            Command::NextGap => self.next_gap(),
            Command::Replay(engine) => self.replay(engine).await,
            Command::Checkpoint(done) => {
                self.save_checkpoints().await;
                // The gap fills run on their own: each saves at its next filter.
                if !self.filling.is_empty() {
                    let gap_save = self.config.gap_save.clone();
                    gap_save
                        .asked
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    let until = Instant::now() + SHUTDOWN_SAVE / 2;
                    while gap_save.saved.load(std::sync::atomic::Ordering::SeqCst)
                        < self.filling.len()
                        && Instant::now() < until
                    {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
                let _ = done.send(());
            }
        }
    }

    async fn join(&mut self, engine: Arc<Engine>) {
        if self.node.is_none() {
            // Wait a moment for the other wallets Cormorant is importing.
            self.start_at.get_or_insert_with(|| Instant::now() + GATHER);
        }
        let start = engine.scan_from();
        let scan = engine.scan().await;
        self.next_id += 1;
        // Only a node not started yet goes on from a wallet's checkpoint; a running one scans
        // it from where its pass started, as before.
        let saved = engine.take_resume();
        let mut slot = Slot {
            id: self.next_id,
            engine: engine.clone(),
            start,
            from: start.height,
            scan,
            replay: None,
            replayed: 0,
            saved: None,
            went_on: false,
        };
        let Some(node) = &mut self.node else {
            slot.saved = saved;
            self.slots.push(slot);
            return;
        };
        if saved.is_some() {
            tracing::info!(
                "el escaneo ya estaba en marcha; la wallet no puede seguir desde su punto de control"
            );
        }
        // Below `checked_below` a node that went on checks nothing, even for a new wallet.
        let mut retry_update = false;
        match node.next_filter.map(|next| next.max(node.checked_below)) {
            // Nothing scanned yet: starting the node lower costs nothing.
            None if start.height < node.from => {
                tracing::info!(
                    "una wallet empieza en la altura {}, por debajo del nodo; lo arranco desde ahí",
                    start.height
                );
                self.slots.push(slot);
                self.restart().await;
                return;
            }
            Some(next) if start.height < next => {
                // Checked from `next` on; the stretch below waits for its turn.
                let joined = match node.requester.get_header(next - 1).await {
                    Ok(Some(header)) => HashCheckpoint::new(next - 1, header.header.block_hash()),
                    _ => {
                        tracing::warn!(
                            "sin la cabecera {}; arranco el nodo desde la wallet",
                            next - 1
                        );
                        self.slots.push(slot);
                        self.restart().await;
                        return;
                    }
                };
                engine.begin_gap(next);
                slot.start = joined;
                slot.from = next;
                slot.replay = Some(Vec::new());
                self.gaps.push_back(engine.clone());
            }
            _ => {
                // At or above the next filter. A node already at the tip has nothing more to
                // check for it: it is synced now.
                if let Some(at_tip) = &node.at_tip {
                    slot.scan.insert_synced(at_tip);
                    let update = slot.scan.finish();
                    retry_update = engine.apply_update(update).await.is_err();
                }
            }
        }
        node.slots.push(slot.id);
        self.slots.push(slot);
        if retry_update {
            self.node_stopped();
            return;
        }
        self.rebuild_union().await;
        self.next_gap();
    }

    async fn start_node(&mut self) {
        // A wallet's checkpoint needs Nido's headers: wait a while for them to reach the tip.
        let synced = self.config.headers.as_ref().is_some_and(|h| h.is_synced());
        if !synced && self.config.headers.is_some() && self.slots.iter().any(|s| s.saved.is_some())
        {
            let until = *self
                .headers_wait
                .get_or_insert_with(|| Instant::now() + HEADERS_WAIT);
            if Instant::now() < until {
                self.start_at = Some(Instant::now() + Duration::from_secs(1));
                return;
            }
        }
        self.headers_wait = None;
        let earlier: Vec<u64> = self
            .slots
            .iter()
            .filter(|s| s.went_on)
            .map(|s| s.id)
            .collect();
        let checkpointed = self.go_on_from_checkpoints().await;
        if self.slots.is_empty() {
            return;
        }
        let resumed = match self.carry.take() {
            Some(carry) => self.resume(carry).await,
            None => None,
        };
        let mut resumed = resumed.map(|r| {
            let blocks: Vec<_> = r
                .blocks
                .into_iter()
                .map(|(height, hash, ids)| {
                    (
                        height,
                        hash,
                        ids.into_iter()
                            .filter(|id| self.slots.iter().any(|s| s.id == *id))
                            .collect::<Vec<u64>>(),
                    )
                })
                .filter(|(_, _, ids)| !ids.is_empty())
                .collect();
            Resumed { blocks, ..r }
        });
        // The carried blocks lie below the new node's headers: without a node that holds them
        // they would never come, so the scan starts over and finds them again.
        let fetcher = match resumed.as_ref().and_then(|r| r.blocks.first()) {
            Some((lowest, _, _)) => {
                let fetcher = self.start_fetcher(*lowest).await;
                if fetcher.is_none() {
                    tracing::info!(
                        "no se pudo arrancar un nodo para los bloques pendientes; el escaneo vuelve a empezar"
                    );
                    resumed = None;
                }
                fetcher
            }
            None => None,
        };
        let (start, checked_below, carried) = match resumed {
            Some(r) => (r.start, r.checked_below, r.blocks),
            None => {
                self.start_over_from_checkpoints(&earlier);
                let Some(lowest) = lowest_start(self.slots.iter().map(|s| s.start)) else {
                    return;
                };
                (lowest, 0, Vec::new())
            }
        };
        // A recovery starts from Nido's headers, and so does a pass that goes on. A wallet
        // synced before resumes from its last checkpoint, a few blocks below the tip, and
        // needs none.
        let from_headers = checked_below > 0
            || !checkpointed.is_empty()
            || self
                .slots
                .iter()
                .any(|s| s.start.height == start.height && s.engine.is_recovering());
        let started = self.config.start(start, from_headers, false).await;
        // A node started from Nido's headers reports no new chain height for them: the
        // header chain gives the tip the progress is measured against.
        if let Some(headers) = &self.config.headers {
            self.link.set_chain_tip(headers.tip().await.0);
        }
        self.link.set_requester(Some(started.requester.clone()));
        self.events = Some(started.events);
        self.info = Some(started.info);
        let mut blocks = started.source.prefetch();
        let mut matched = VecDeque::new();
        // The blocks wallets saved as pending in their checkpoints: above the node's start,
        // which goes below the lowest of them, so the node itself serves them.
        for (hash, id) in checkpointed {
            if let Some(slot) = self.slots.iter().find(|s| s.id == id) {
                slot.engine.block_matched(Pass::Shared);
            }
            blocks.push(hash, |hash| started.source.request(hash));
            matched.push_back(vec![id]);
        }
        let mut kept = HashSet::new();
        // The blocks the stopped node matched and did not apply, asked for again.
        for (_, hash, ids) in carried {
            for slot in self.slots.iter().filter(|s| ids.contains(&s.id)) {
                slot.engine.block_matched(Pass::Shared);
            }
            kept.insert(hash);
            blocks.push(hash, |hash| {
                source_for(&started.source, &fetcher, &kept, hash).request(hash)
            });
            matched.push_back(ids);
        }
        if checked_below > 0 {
            tracing::info!(
                "el escaneo sigue desde la altura {checked_below}, con {} bloques por aplicar",
                matched.len()
            );
        }
        let gossip = gossip_worker(started.requester.clone(), self.tx.clone());
        self.node = Some(Node {
            requester: started.requester,
            source: started.source,
            from: start.height,
            next_filter: None,
            blocks,
            matched,
            chain_events: Vec::new(),
            union: HashSet::new(),
            gossip,
            gossip_outpoints: HashSet::new(),
            at_tip: None,
            slots: self.slots.iter().map(|s| s.id).collect(),
            checked_below,
            fetcher,
            carried: kept,
            applied_early: 0,
            saved_at: Instant::now(),
        });
        self.rebuild_union().await;
        tracing::info!(
            "nodo Kyoto compartido arrancado desde la altura {} para {} wallets",
            start.height,
            self.slots.len()
        );
    }

    /// Where a node goes on after one stopped: a few blocks below the first filter not
    /// checked yet, so a reorg meanwhile is checked again, if every wallet's start allows it
    /// and Nido's headers hold that block. Of the carried blocks, those still on the chain
    /// below that point are kept; the others are found again, or were reorganized away.
    async fn resume(&self, carry: Carry) -> Option<Resumed> {
        // Blocks below the resumed node are asked for elsewhere only by a node started from
        // Nido's headers, which hold none until synced; and a wallet's replay asks the shared
        // node for blocks since it joined, which may lie below. Either way, start over.
        let headers = self.config.headers.as_ref().filter(|h| h.is_synced())?;
        if self.slots.iter().any(|s| s.replay.is_some()) {
            tracing::info!(
                "una wallet tiene bloques por volver a aplicar; el escaneo vuelve a empezar"
            );
            return None;
        }
        let next = carry.next.saturating_sub(RESUME_MARGIN).max(1);
        let slots = self.slots.iter().map(|s| (s.id, s.start.height));
        let Some(height) = resume_height(slots, next, &carry.slots) else {
            tracing::info!(
                "una wallet necesita filtros por debajo de {next}; el escaneo vuelve a empezar"
            );
            return None;
        };
        let hash = headers.block_hash(height).await?;
        let blocks = still_pending(headers, carry.blocks, next).await;
        Some(Resumed {
            start: HashCheckpoint::new(height, hash),
            checked_below: next,
            blocks,
        })
    }

    /// Wallets saved halfway through a pass go on from their checkpoints: each one's scan
    /// starts a few filters below the first it did not check, and below its lowest pending
    /// block, so the node holds the headers to ask for it. Returns those pending blocks, in
    /// order, with the wallet each is for. A checkpoint that cannot be used (Nido's headers
    /// not synced, a block missing) leaves the wallet to start its pass over.
    async fn go_on_from_checkpoints(&mut self) -> Vec<(BlockHash, u64)> {
        let mut pending = Vec::new();
        for i in 0..self.slots.len() {
            let Some(saved) = self.slots[i].saved.take() else {
                continue;
            };
            let Some((start, from, blocks)) = self.go_on_from(saved).await else {
                tracing::info!(
                    "no se puede usar el punto de control de la wallet; empieza de nuevo desde la altura {}",
                    self.slots[i].start.height
                );
                continue;
            };
            tracing::info!(
                "la wallet sigue desde su punto de control en la altura {from}, con {} bloques por aplicar",
                blocks.len()
            );
            let slot = &mut self.slots[i];
            slot.start = start;
            slot.from = from;
            slot.went_on = true;
            pending.extend(blocks.into_iter().map(|(_, hash, ())| (hash, slot.id)));
        }
        pending
    }

    /// A pass starting over drops the blocks carried from the node before, among them those of
    /// the checkpoints wallets went on from: each wallet in `went_on` (of an earlier node) checks
    /// every filter again from where its pass started, so none of those blocks is lost.
    fn start_over_from_checkpoints(&mut self, went_on: &[u64]) {
        for slot in self
            .slots
            .iter_mut()
            .filter(|s| s.went_on && went_on.contains(&s.id))
        {
            slot.start = slot.engine.scan_from();
            slot.from = slot.start.height;
            slot.went_on = false;
            tracing::info!(
                "la wallet vuelve a mirar sus filtros desde la altura {}: el escaneo empieza de nuevo sin los bloques de su punto de control",
                slot.start.height
            );
        }
    }

    /// Where a wallet's scan goes on from its checkpoint, as `resume` does for a pass the
    /// node before stopped: its start, the height filters are checked from, and its pending
    /// blocks below that, by height.
    async fn go_on_from(
        &self,
        saved: SavedScan,
    ) -> Option<(HashCheckpoint, u32, Vec<(u32, BlockHash, ())>)> {
        let headers = self.config.headers.as_ref().filter(|h| h.is_synced())?;
        let next = saved
            .next
            .saturating_sub(RESUME_MARGIN)
            .max(saved.from.height);
        let blocks = still_pending(
            headers,
            saved.blocks.into_iter().map(|b| (b, ())).collect(),
            next,
        )
        .await;
        let lowest = blocks.first().map_or(next, |(h, _, _)| (*h).min(next));
        let below = lowest.saturating_sub(1);
        let start = if below <= saved.from.height {
            saved.from
        } else {
            HashCheckpoint::new(below, headers.block_hash(below).await?)
        };
        Some((start, next, blocks))
    }

    /// Save each wallet's checkpoint while the pass is on its way to the tip: the first filter
    /// not checked, its matched blocks not applied yet, and what its scan applied. Not for a
    /// wallet synced in this run (its pass is short), nor one with a gap (its fill saves its
    /// own).
    async fn save_checkpoints(&mut self) {
        let Some(node) = &mut self.node else { return };
        node.saved_at = Instant::now();
        if node.at_tip.is_some() {
            return;
        }
        let next = node.next_filter.unwrap_or(0).max(node.checked_below);
        let pending: Vec<(BlockHash, Vec<u64>)> = node
            .blocks
            .hashes()
            .zip(node.matched.iter().cloned())
            .collect();
        for slot in &self.slots {
            if !node.slots.contains(&slot.id)
                || slot.replay.is_some()
                || slot.engine.is_synced()
                || next <= slot.from
            {
                continue;
            }
            let blocks = pending
                .iter()
                .filter(|(_, ids)| ids.contains(&slot.id))
                .map(|(hash, _)| *hash)
                .collect();
            slot.engine
                .save_checkpoint(slot.scan.snapshot(), next, blocks)
                .await;
        }
    }

    /// A headers-only node started from Nido's headers just below `height`, to ask for blocks
    /// from there up. None if the headers do not hold that block.
    async fn start_fetcher(&self, height: u32) -> Option<BlockSource> {
        if crate::test_hooks::no_fetcher() {
            tracing::warn!(target: crate::logs::SAFE, "prueba: el nodo aparte no arranca");
            return None;
        }
        let below = height.saturating_sub(1);
        let hash = self.config.headers.as_ref()?.block_hash(below).await?;
        let started = self
            .config
            .start(HashCheckpoint::new(below, hash), true, true)
            .await;
        self.config.drain_info(started.info);
        let mut events = started.events;
        tokio::spawn(async move { while events.recv().await.is_some() {} });
        tracing::info!(
            "los bloques pendientes se piden a un nodo aparte, desde la altura {height}"
        );
        Some(started.source)
    }

    /// Stop the node and start another, from where its scan was or the wallets' starts.
    async fn restart(&mut self) {
        self.stop_node();
        self.start_node().await;
        crate::mem::release_freed_later();
    }

    fn stop_node(&mut self) {
        if let Some(mut node) = self.node.take() {
            log_applied_early(&mut node);
            let _ = node.requester.shutdown();
            if let Some(fetcher) = &node.fetcher {
                let _ = fetcher.requester.shutdown();
            }
            // Stopped on its way to the tip: the next node goes on from here. One at the tip
            // has nothing pending, and the wallets' starts are near it.
            self.carry = node.at_tip.is_none().then(|| Carry {
                next: node
                    .next_filter
                    .unwrap_or(node.from + 1)
                    .max(node.checked_below),
                slots: node.slots,
                blocks: node
                    .blocks
                    .hashes()
                    .zip(node.matched.iter().cloned())
                    .collect(),
            });
        }
        for slot in &self.slots {
            slot.engine.blocks_dropped(Pass::Shared);
        }
        self.events = None;
        self.info = None;
        self.link.set_requester(None);
    }

    /// Kyoto can sit with a filter peer connected and nothing downloading; a new node gets
    /// new peers. It starts again from the wallets' start heights, like after a failed block.
    async fn check_stall(&mut self) {
        let Some(node) = &self.node else { return };
        if self.held {
            return;
        }
        let idle = self.link.idle_secs();
        // Only ask for the peers once it has gone the shorter limit.
        if !stalled(node.at_tip.is_some(), idle, true) {
            return;
        }
        #[cfg(target_os = "macos")]
        if waiting_for_tunnel(&self.config.peer_book) {
            return;
        }
        // The watchdog must not itself block commands or checkpoints if the
        // node stops answering. An unknown peer set gets the longer deadline.
        let info = tokio::time::timeout(Duration::from_secs(3), node.requester.peer_info()).await;
        let fed = match info {
            Ok(Ok(info)) => peer_book::has_filter_peer(&info),
            _ => false,
        };
        if stalled(node.at_tip.is_some(), idle, fed) {
            self.config.recovery.record();
            tracing::warn!(target: crate::logs::SAFE, "el nodo Kyoto compartido lleva {} s sin avanzar; lo arranco de nuevo", idle.unwrap_or(0));
            self.restart().await;
        }
    }

    fn node_stopped(&mut self) {
        tracing::warn!(target: crate::logs::SAFE, "el nodo Kyoto se detuvo; lo vuelvo a arrancar en {} s", RETRY_AFTER.as_secs());
        self.stop_node();
        self.start_at = Some(Instant::now() + RETRY_AFTER);
    }

    async fn event(&mut self, event: Event) {
        match event {
            Event::IndexedFilter(filter) => {
                count_filter(&filter);
                let height = filter.height();
                self.filter(filter);
                self.apply_ready();
                let due = self
                    .node
                    .as_ref()
                    .is_some_and(|n| n.saved_at.elapsed() >= CHECKPOINT_EVERY);
                if due || crate::test_hooks::checkpoint_at(height) {
                    self.save_checkpoints().await;
                }
                if crate::test_hooks::hold_at(height) {
                    tracing::warn!(target: crate::logs::SAFE, "prueba: el escaneo compartido se detiene en la altura {height}");
                    self.held = true;
                }
                if crate::test_hooks::restart_at(height) {
                    tracing::warn!(target: crate::logs::SAFE, "prueba: reinicio el nodo compartido en la altura {height}");
                    self.restart().await;
                }
            }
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
        node.at_tip = None;
        self.link.set_filter_height(height);
        // Checked before the restart: what it matched is already waiting to be applied.
        if height < node.checked_below || !filter.contains_any(node.union.iter()) {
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
        for slot in self.slots.iter().filter(|s| ids.contains(&s.id)) {
            slot.engine.block_matched(Pass::Shared);
        }
        let (source, fetcher, carried) = (&node.source, &node.fetcher, &node.carried);
        node.blocks.push(filter.block_hash(), |hash| {
            source_for(source, fetcher, carried, hash).request(hash)
        });
        node.matched.push_back(ids);
    }

    /// What a matched block came to: its transactions applied to the wallets that matched
    /// it. False when it failed and the node was stopped, to go on with another one.
    fn take_block(&mut self, hash: BlockHash, ids: Vec<u64>, fetched: Fetched) -> bool {
        let Some(node) = &mut self.node else {
            return false;
        };
        if matches!(fetched, Fetched::Block(_) | Fetched::Reorganized) {
            for slot in self.slots.iter().filter(|s| ids.contains(&s.id)) {
                slot.engine.block_done(Pass::Shared);
            }
            // The last carried block: the node that served them is not needed any more.
            if node.carried.remove(&hash)
                && node.carried.is_empty()
                && let Some(fetcher) = node.fetcher.take()
            {
                let _ = fetcher.requester.shutdown();
            }
        }
        let block = match fetched {
            Fetched::Block(block) => block,
            Fetched::Reorganized => return true,
            // Going on without it would lose the wallets' transactions in it: start the
            // node again, which asks for it and the blocks after it once more.
            Fetched::Failed => {
                tracing::warn!(
                    "no se pudo bajar el bloque {hash}; arranco el nodo de nuevo para no seguir sin él"
                );
                node.blocks.push_front(hash);
                node.matched.push_front(ids);
                self.node_stopped();
                return false;
            }
            Fetched::Stopped => {
                node.blocks.push_front(hash);
                node.matched.push_front(ids);
                self.node_stopped();
                return false;
            }
        };
        self.link.moved();
        for slot in self.slots.iter_mut().filter(|s| ids.contains(&s.id)) {
            slot.engine.count_block(slot.scan.apply_block(&block));
            if let Some(replay) = &mut slot.replay {
                replay.push(hash);
            }
        }
        true
    }

    /// Apply the matched blocks at the front of the queue whose downloads already came, in
    /// order, without waiting for the others: the window moves on while the filters are
    /// checked, and only the blocks still on their way wait for the end of the pass.
    fn apply_ready(&mut self) {
        if crate::test_hooks::late_apply() {
            return;
        }
        loop {
            let Some(node) = &mut self.node else { return };
            let (source, fetcher, carried) = (&node.source, &node.fetcher, &node.carried);
            let Some((hash, came)) = node.blocks.pop_ready(poll_block, |hash| {
                source_for(source, fetcher, carried, hash).request(hash)
            }) else {
                return;
            };
            let ids = node.matched.pop_front().unwrap_or_default();
            let fetched = if crate::test_hooks::fail_block(self.scanned) {
                tracing::warn!(target: crate::logs::SAFE, "prueba: el bloque falla");
                Fetched::Failed
            } else {
                match came {
                    Ok(block) => Fetched::Block(block),
                    Err(FetchBlockError::UnknownHash) => Fetched::Reorganized,
                    // Asked for again on the next match, or fetched with its retry at the end
                    // of the pass.
                    Err(_) => {
                        node.blocks.push_front(hash);
                        node.matched.push_front(ids);
                        return;
                    }
                }
            };
            if !self.take_block(hash, ids, fetched) {
                return;
            }
            if let Some(node) = &mut self.node {
                node.applied_early += 1;
            }
        }
    }

    /// The filters reached the tip: apply the matched blocks still waiting in ascending
    /// height (a receive before the spend of it), then give every wallet its update.
    async fn synced(&mut self, update: SyncUpdate) {
        loop {
            let Some(node) = &mut self.node else { return };
            let (source, fetcher, carried) = (&node.source, &node.fetcher, &node.carried);
            let Some((hash, pending)) = node
                .blocks
                .pop(|hash| source_for(source, fetcher, carried, hash).request(hash))
            else {
                break;
            };
            let source = source_for(source, fetcher, carried, hash).clone();
            let ids = node.matched.pop_front().unwrap_or_default();
            let fetched = if crate::test_hooks::fail_block(self.scanned) {
                tracing::warn!(target: crate::logs::SAFE, "prueba: el bloque falla");
                Fetched::Failed
            } else {
                fetch_block(&source, hash, pending).await
            };
            if !self.take_block(hash, ids, fetched) {
                return;
            }
        }
        let Some(node) = &mut self.node else { return };
        log_applied_early(node);
        let events = std::mem::take(&mut node.chain_events);
        let node_from = node.from;
        node.at_tip = Some(update.clone());
        self.scanned = true;
        let mut retry_update = false;
        for slot in &mut self.slots {
            slot.went_on = false;
            for event in &events {
                slot.scan.apply_chain_event(event);
            }
            slot.scan.insert_synced(&update);
            let wallet_update = slot.scan.finish();
            if slot.engine.apply_update(wallet_update).await.is_err() {
                slot.scan = slot.engine.scan().await;
                retry_update = true;
                continue;
            }
            // A later node starts near its tip instead of from its birthday again.
            if slot.replay.is_none() {
                slot.start = slot.engine.near_tip().await;
            }
        }
        if retry_update {
            self.node_stopped();
            return;
        }
        self.rebuild_union().await;
        self.link.set_filter_height(update.tip.height);
        self.link.set_chain_tip(update.tip.height);
        let all_synced = self.slots.iter().all(|s| s.engine.is_synced());
        if all_synced && self.filling.is_empty() && update.tip.height > node_from + COMPACT_AFTER {
            for slot in &mut self.slots {
                slot.start = slot.engine.resume_from_tip().await;
                slot.from = slot.start.height;
                slot.scan = slot.engine.scan().await;
            }
            tracing::info!(target: crate::logs::SAFE, "nodo reiniciado desde el último checkpoint de las wallets para liberar memoria");
            self.restart().await;
            return;
        }
        self.next_gap();
    }

    /// Fill the next gaps in the queue, up to `GAP_FILLS` at once, once the shared scan
    /// reached the tip a first time, so the gaps do not slow down the first scan of the
    /// wallets. A node restarted later (a failed block, a stall) does not hold them back again.
    fn next_gap(&mut self) {
        if !self.scanned {
            return;
        }
        while self.filling.len() < GAP_FILLS {
            let Some(engine) = self.gaps.pop_front() else {
                return;
            };
            self.filling.push(engine.clone());
            let carry = self
                .gap_carry
                .iter()
                .position(|c| Arc::ptr_eq(&c.engine, &engine))
                .map(|i| self.gap_carry.swap_remove(i));
            tokio::spawn(fill_gap(
                self.config.clone(),
                engine,
                carry,
                self.tx.clone(),
            ));
        }
    }

    async fn gap_done(
        &mut self,
        engine: Arc<Engine>,
        filled: Result<bdk_wallet::Update, Box<GapCarry>>,
    ) {
        self.filling.retain(|e| !Arc::ptr_eq(e, &engine));
        let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| Arc::ptr_eq(&s.engine, &engine))
        else {
            self.next_gap();
            return;
        };
        let update = match filled {
            Ok(update) => update,
            Err(carry) => {
                tracing::warn!(target: crate::logs::SAFE, "no se pudo rellenar; lo intento de nuevo en {} s", RETRY_AFTER.as_secs());
                self.gap_carry.retain(|c| !Arc::ptr_eq(&c.engine, &engine));
                self.gap_carry.push(*carry);
                self.gaps.push_front(engine);
                retry(&self.tx, Command::NextGap);
                return;
            }
        };
        if engine.apply_gap(update).await.is_err() {
            self.gaps.push_front(engine);
            retry(&self.tx, Command::NextGap);
            return;
        }
        slot.scan = engine.scan().await;
        self.replay(engine).await;
        self.next_gap();
    }

    /// Apply again the blocks the shared scan gave a wallet since it joined: their spends
    /// of outputs received in its gap were not known as the wallet's then. Tried again
    /// until every block is applied; meanwhile the wallet keeps its gap, saved as pending,
    /// so a restart recovers it rather than lose those spends.
    async fn replay(&mut self, engine: Arc<Engine>) {
        let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| Arc::ptr_eq(&s.engine, &engine))
        else {
            return;
        };
        let Some(node) = &self.node else {
            retry(&self.tx, Command::Replay(engine));
            return;
        };
        let replay = slot.replay.clone().unwrap_or_default();
        for hash in &replay[slot.replayed.min(replay.len())..] {
            match fetch(&node.source, *hash, None).await {
                Fetched::Block(block) => {
                    slot.scan.apply_block(&block);
                    slot.replayed += 1;
                }
                Fetched::Reorganized => slot.replayed += 1,
                Fetched::Failed | Fetched::Stopped => {
                    tracing::warn!(
                        "no se pudo volver a aplicar el bloque {hash}; lo intento de nuevo en {} s",
                        RETRY_AFTER.as_secs()
                    );
                    retry(&self.tx, Command::Replay(engine));
                    return;
                }
            }
        }
        if let Some(at_tip) = &node.at_tip {
            slot.scan.insert_synced(at_tip);
        }
        let wallet_update = slot.scan.finish();
        if engine.apply_update(wallet_update).await.is_err() || engine.end_gap().await.is_err() {
            slot.scan = engine.scan().await;
            slot.replayed = 0;
            retry(&self.tx, Command::Replay(engine));
            return;
        }
        slot.replay = None;
        slot.replayed = 0;
        slot.start = engine.near_tip().await;
        tracing::info!(
            "relleno aplicado; {} bloques del escaneo compartido aplicados de nuevo",
            replay.len()
        );
        self.rebuild_union().await;
    }

    async fn rebuild_union(&mut self) {
        let Some(node) = &mut self.node else { return };
        let scripts: HashSet<_> = self
            .slots
            .iter()
            .flat_map(|s| s.scan.gossip_scripts().cloned())
            .collect();
        let mut outpoints = HashSet::new();
        for slot in &self.slots {
            outpoints.extend(slot.engine.gossip_outpoints().await);
        }
        // Kyoto extends a subscription; explicitly replace it when a wallet leaves.
        let reset =
            !scripts.is_superset(&node.union) || !outpoints.is_superset(&node.gossip_outpoints);
        let added = unwatched(&node.union, &scripts, reset);
        let spent = if reset {
            outpoints.iter().copied().collect()
        } else {
            outpoints
                .difference(&node.gossip_outpoints)
                .copied()
                .collect()
        };
        let change = GossipChange {
            reset,
            scripts: added,
            outpoints: spent,
        };
        if change.reset || !change.scripts.is_empty() || !change.outpoints.is_empty() {
            let _ = node.gossip.send(change);
        }
        node.union = scripts;
        node.gossip_outpoints = outpoints;
    }
}

/// Kyoto extends an active subscription. A replacement needs the whole set again.
fn unwatched(
    watched: &HashSet<ScriptBuf>,
    wanted: &HashSet<ScriptBuf>,
    reset: bool,
) -> Vec<ScriptBuf> {
    if reset {
        wanted.iter().cloned().collect()
    } else {
        wanted.difference(watched).cloned().collect()
    }
}

struct GossipChange {
    reset: bool,
    scripts: Vec<ScriptBuf>,
    outpoints: Vec<OutPoint>,
}

// Keep subscription changes ordered off the scan loop: Kyoto can be waiting for that
// loop to consume events while the request to extend the local monitor is pending.
fn gossip_worker(
    requester: Requester,
    tx: mpsc::UnboundedSender<Command>,
) -> mpsc::UnboundedSender<GossipChange> {
    let (send, mut changes) = mpsc::unbounded_channel::<GossipChange>();
    tokio::spawn(async move {
        while let Some(change) = changes.recv().await {
            if change.reset && requester.unsubscribe_from_gossip().is_err() {
                break;
            }
            if change.scripts.is_empty() && change.outpoints.is_empty() {
                continue;
            }
            let request = GossipMonitorRequestBuilder::from_expected_output_scripts(change.scripts)
                .add_outpoints(change.outpoints)
                .build();
            match requester.subscribe_to_gossip(request).await {
                Ok(Some(mut rx)) => {
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        while let Some(transaction) = rx.recv().await {
                            if tx.send(Command::Gossip(transaction)).is_err() {
                                break;
                            }
                        }
                    });
                }
                Ok(None) => {}
                Err(_) => break,
            }
        }
    });
    send
}

/// Fill the gap of a wallet with a node of its own that scans from the wallet's start, or
/// from where the try before stopped, to the end of the gap, then report what it found to
/// the scanner.
async fn fill_gap(
    config: NodeConfig,
    engine: Arc<Engine>,
    carry: Option<GapCarry>,
    tx: mpsc::UnboundedSender<Command>,
) {
    let Some(gap) = engine.gap() else { return };
    let resumed = match carry {
        Some(carry) => resume_gap(&config, &engine, gap, carry).await,
        None => None,
    };
    if resumed.is_none() {
        engine.gap_restart();
    }
    let stored = config.store.as_ref().is_some_and(|store| {
        store
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|s| s.covers(first_filter(gap.from), gap.until))
    });
    if stored {
        let filled = fill_gap_from_store(&config, &engine, gap, resumed).await;
        let _ = tx.send(Command::GapDone(engine, Box::new(filled)));
        return;
    }
    let (start, from_headers) = match &resumed {
        Some(r) => (r.start, true),
        None => (engine.scan_from(), engine.is_recovering()),
    };
    let started = config.start(start, from_headers, false).await;
    let requester = started.requester;
    let source = started.source;
    let mut events = started.events;
    config.drain_info(started.info);
    engine.gap_progress(gap.from);
    tracing::info!("rellenando las alturas {} a {}", gap.from, gap.until);
    let mut blocks = source.prefetch();
    let (mut scan, checked_below) = match resumed {
        Some(r) => {
            for hash in r.blocks {
                engine.block_matched(Pass::Gap);
                blocks.push(hash, |hash| source.request(hash));
            }
            (r.scan, r.checked_below)
        }
        None => (engine.scan().await, 0),
    };
    let mut next = checked_below.max(first_filter(gap.from));
    let mut first = true;
    let mut stall_at = Instant::now() + STALL_AFTER;
    let mut checkpoint = GapCheckpointTimer {
        saved_at: Instant::now(),
        answered: false,
    };
    let reached_end = loop {
        let event = match tokio::time::timeout_at(stall_at, events.recv()).await {
            Ok(event) => event,
            #[cfg(target_os = "macos")]
            Err(_) if waiting_for_tunnel(&config.peer_book) => {
                stall_at = Instant::now() + STALL_CHECK;
                continue;
            }
            // Stuck like the shared node can be: fill the gap again with another node.
            Err(_) => {
                config.recovery.record();
                tracing::warn!(target: crate::logs::SAFE, "el relleno lleva {} s sin filtros nuevos; lo empiezo de nuevo", STALL_AFTER.as_secs());
                break false;
            }
        };
        match event {
            Some(Event::IndexedFilter(filter)) => {
                count_filter(&filter);
                stall_at = Instant::now() + STALL_AFTER;
                let height = filter.height();
                if first {
                    first = false;
                    tracing::info!("relleno: filtros desde la altura {height}");
                }
                if height >= gap.until {
                    break true;
                }
                engine.gap_progress(height);
                // Checked by the try before: what it matched comes with the carried blocks.
                if height >= checked_below && scan.matches(&filter) {
                    engine.block_matched(Pass::Gap);
                    blocks.push(filter.block_hash(), |hash| source.request(hash));
                }
                next = next.max(height + 1);
                if !apply_ready_gap(&mut blocks, &source, &mut scan, &engine) {
                    break false;
                }
                save_gap_checkpoint(
                    &config,
                    &engine,
                    &scan,
                    &blocks,
                    next,
                    height,
                    &mut checkpoint,
                )
                .await;
                if crate::test_hooks::gap_hold_at(height) {
                    tracing::warn!(target: crate::logs::SAFE, "prueba: el relleno se detiene en la altura {height}");
                    // Still saving its checkpoint when Nido shuts down.
                    loop {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        save_gap_checkpoint(
                            &config,
                            &engine,
                            &scan,
                            &blocks,
                            next,
                            height,
                            &mut checkpoint,
                        )
                        .await;
                    }
                }
            }
            // The gap ends at the tip.
            Some(Event::FiltersSynced(_)) => break true,
            Some(Event::ChainUpdate(_)) => {}
            None => break false,
        }
    };
    // The node goes on downloading filters past the gap until it stops: drop them as they
    // come, or they pile up in its unbounded channel while the gap's blocks download.
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    let mut complete = reached_end;
    if reached_end {
        next = gap.until;
        while let Some((hash, pending)) = blocks.pop(|hash| source.request(hash)) {
            let fetched = if crate::test_hooks::fail_gap_block() {
                tracing::warn!(target: crate::logs::SAFE, "prueba: el bloque del relleno falla");
                Fetched::Failed
            } else {
                fetch_block(&source, hash, pending).await
            };
            match fetched {
                Fetched::Block(block) => {
                    engine.count_block(scan.apply_block(&block));
                    engine.block_done(Pass::Gap);
                    engine.gap_progress(gap.from);
                }
                Fetched::Reorganized => engine.block_done(Pass::Gap),
                // A block of the gap that cannot be had: try the gap again, from here,
                // rather than go on without it.
                Fetched::Failed | Fetched::Stopped => {
                    blocks.push_front(hash);
                    complete = false;
                    break;
                }
            }
        }
    }
    let _ = requester.shutdown();
    crate::mem::release_freed_later();
    engine.blocks_dropped(Pass::Gap);
    let filled = if complete {
        Ok(scan.finish())
    } else {
        Err(Box::new(GapCarry {
            engine: engine.clone(),
            scan,
            next,
            blocks: blocks.hashes().collect(),
        }))
    };
    let _ = tx.send(Command::GapDone(engine, Box::new(filled)));
}

/// Where a gap fill goes on after a try that stopped: a few blocks below its first filter
/// not checked, so a reorg meanwhile is checked again, and from below its first pending
/// block, so the node holds the headers to ask for it. None, to start over, if Nido's
/// headers do not hold those blocks.
async fn resume_gap(
    config: &NodeConfig,
    engine: &Engine,
    gap: Gap,
    carry: GapCarry,
) -> Option<GapResume> {
    let headers = config.headers.as_ref().filter(|h| h.is_synced())?;
    let first = first_filter(gap.from);
    let next = carry.next.saturating_sub(RESUME_MARGIN).max(first);
    let mut blocks = Vec::new();
    let mut lowest = next;
    let mut gone = 0;
    for hash in carry.blocks {
        match headers.header(hash).await {
            Some((h, _, _)) => {
                lowest = lowest.min(h);
                blocks.push(hash);
            }
            None => gone += 1,
        }
    }
    if gone > 0 {
        tracing::warn!(
            "{gone} bloques pendientes del relleno ya no están en la cadena (reorganización); se descartan y se miran de nuevo los últimos {RESUME_MARGIN}"
        );
    }
    let below = lowest.saturating_sub(1);
    let start = if below <= engine.scan_from().height {
        engine.scan_from()
    } else {
        HashCheckpoint::new(below, headers.block_hash(below).await?)
    };
    tracing::info!(
        "el relleno sigue desde la altura {next}, con {} bloques por aplicar",
        blocks.len()
    );
    Some(GapResume {
        start,
        checked_below: next,
        scan: carry.scan,
        blocks,
    })
}

/// Fill a gap from the filters kept on disk: only its blocks come from the network, through
/// a node that downloads no filters.
async fn fill_gap_from_store(
    config: &NodeConfig,
    engine: &Arc<Engine>,
    gap: Gap,
    resumed: Option<GapResume>,
) -> Result<bdk_wallet::Update, Box<GapCarry>> {
    let first = first_filter(gap.from);
    let (mut scan, checked_below, carried) = match resumed {
        Some(r) => (r.scan, r.checked_below, r.blocks),
        None => (engine.scan().await, first, Vec::new()),
    };
    let (Some(store), Some(headers)) = (&config.store, &config.headers) else {
        return Err(Box::new(GapCarry {
            engine: engine.clone(),
            scan,
            next: checked_below,
            blocks: carried,
        }));
    };
    let started = config.start(engine.scan_from(), true, true).await;
    let requester = started.requester;
    let source = started.source;
    config.drain_info(started.info);
    let mut events = started.events;
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    engine.gap_progress(gap.from);
    tracing::info!(
        "relleno desde el almacén de filtros: alturas {} a {}",
        gap.from,
        gap.until
    );
    let mut blocks = source.prefetch();
    for hash in carried {
        engine.block_matched(Pass::Gap);
        blocks.push(hash, |hash| source.request(hash));
    }
    let mut complete = true;
    let mut next = gap.until;
    let mut checkpoint = GapCheckpointTimer {
        saved_at: Instant::now(),
        answered: false,
    };
    // Below `checked_below`, the try before checked them: what they matched is carried.
    for height in checked_below.max(first)..gap.until {
        let read = store.lock().unwrap().as_ref().map(|s| s.read(height));
        let content = match read {
            Some(Ok(content)) => Some(content),
            Some(Err(e)) => {
                // Drop the damaged filters, so the follower stores them again and the next
                // try of this gap, no longer covered, downloads them meanwhile.
                tracing::warn!("{e}; recorto el almacén desde ahí");
                if let Some(s) = store.lock().unwrap().as_mut()
                    && let Err(e) = s.truncate(height)
                {
                    tracing::warn!("no se pudo recortar el almacén en {height}: {e}");
                }
                None
            }
            None => None,
        };
        let hash = match content {
            Some(_) => headers.block_hash(height).await,
            None => None,
        };
        let (Some(content), Some(hash)) = (content, hash) else {
            complete = false;
            next = height;
            break;
        };
        let filter = BlockFilter::new(&content);
        // A filter that cannot be decoded is checked by its block instead.
        if filter
            .match_any(&hash, scan.scripts().iter().map(|s| s.as_bytes()))
            .unwrap_or(true)
        {
            engine.block_matched(Pass::Gap);
            blocks.push(hash, |hash| source.request(hash));
        }
        if !apply_ready_gap(&mut blocks, &source, &mut scan, engine) {
            complete = false;
            next = height + 1;
            break;
        }
        if height % 1_000 == 0 {
            engine.gap_progress(height);
        }
        save_gap_checkpoint(
            config,
            engine,
            &scan,
            &blocks,
            height + 1,
            height,
            &mut checkpoint,
        )
        .await;
    }
    while complete {
        let Some((hash, pending)) = blocks.pop(|hash| source.request(hash)) else {
            break;
        };
        let fetched = if crate::test_hooks::fail_gap_block() {
            tracing::warn!(target: crate::logs::SAFE, "prueba: el bloque del relleno falla");
            Fetched::Failed
        } else {
            fetch_block(&source, hash, pending).await
        };
        match fetched {
            Fetched::Block(block) => {
                engine.count_block(scan.apply_block(&block));
                engine.block_done(Pass::Gap);
                engine.gap_progress(gap.from);
            }
            Fetched::Reorganized => engine.block_done(Pass::Gap),
            Fetched::Failed | Fetched::Stopped => {
                blocks.push_front(hash);
                complete = false;
            }
        }
    }
    let _ = requester.shutdown();
    crate::mem::release_freed_later();
    engine.blocks_dropped(Pass::Gap);
    if complete {
        Ok(scan.finish())
    } else {
        Err(Box::new(GapCarry {
            engine: engine.clone(),
            scan,
            next,
            blocks: blocks.hashes().collect(),
        }))
    }
}

struct GapCheckpointTimer {
    saved_at: Instant,
    answered: bool,
}

/// Save the gap fill's checkpoint when one is due: every `CHECKPOINT_EVERY`, when Nido shuts
/// down, or at a test height. `next` is the first filter not checked; `height`, the last one.
/// Started again, the wallet goes on from there, checking every filter up to the tip, so the
/// spends of what the fill finds are found too.
async fn save_gap_checkpoint(
    config: &NodeConfig,
    engine: &Engine,
    scan: &WalletScan,
    blocks: &Prefetch<BlockReceiver>,
    next: u32,
    height: u32,
    checkpoint: &mut GapCheckpointTimer,
) {
    let asked = !checkpoint.answered
        && config
            .gap_save
            .asked
            .load(std::sync::atomic::Ordering::SeqCst);
    if !asked
        && checkpoint.saved_at.elapsed() < CHECKPOINT_EVERY
        && !crate::test_hooks::gap_checkpoint_at(height)
    {
        return;
    }
    engine
        .save_checkpoint(scan.snapshot(), next, blocks.hashes().collect())
        .await;
    checkpoint.saved_at = Instant::now();
    if asked {
        checkpoint.answered = true;
        config
            .gap_save
            .saved
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Apply the gap's matched blocks whose downloads already came, in order, without waiting
/// for the others, as the shared pass does. False when one failed: the fill stops there,
/// for its next try to go on from it.
fn apply_ready_gap(
    blocks: &mut Prefetch<BlockReceiver>,
    source: &BlockSource,
    scan: &mut WalletScan,
    engine: &Engine,
) -> bool {
    while let Some((hash, came)) = blocks.pop_ready(poll_block, |hash| source.request(hash)) {
        if crate::test_hooks::fail_gap_block() {
            tracing::warn!(target: crate::logs::SAFE, "prueba: el bloque del relleno falla");
            blocks.push_front(hash);
            return false;
        }
        match came {
            Ok(block) => {
                engine.count_block(scan.apply_block(&block));
                engine.block_done(Pass::Gap);
            }
            Err(FetchBlockError::UnknownHash) => engine.block_done(Pass::Gap),
            // Fetched with its retry once the gap's filters are checked.
            Err(_) => {
                blocks.push_front(hash);
                return true;
            }
        }
    }
    true
}

/// The first height with a filter from `from` on: there is none for genesis, whose outputs
/// cannot be spent.
fn first_filter(from: u32) -> u32 {
    from.max(1)
}

/// What fetching a matched block came to.
enum Fetched {
    Block(IndexedBlock),
    /// Reorganized out of the best chain after its filter matched: the blocks that replace
    /// it have their own filters.
    Reorganized,
    /// Failed twice while the node runs.
    Failed,
    /// The node stopped.
    Stopped,
}

/// Fetch a matched block, through its request if one was sent, asking once more if that
/// request was dropped (e.g. its peer disconnected) or the block did not come in
/// `BLOCK_TIMEOUT`. A node that stops serving blocks fails the fetch instead of holding
/// the scan forever.
/// How many blocks the node applied while its filters were checked, once its pass reaches
/// the tip or it stops.
fn log_applied_early(node: &mut Node) {
    if node.applied_early > 0 {
        tracing::info!(
            "{} bloques se aplicaron mientras se miraban los filtros",
            node.applied_early
        );
        node.applied_early = 0;
    }
}

/// Fetch a matched block and, in Tor mode, ask for it again while it fails, up to
/// [`TOR_ROUNDS`] in all.
async fn fetch_block(
    source: &BlockSource,
    hash: BlockHash,
    pending: Option<BlockReceiver>,
) -> Fetched {
    let first = fetch(source, hash, pending).await;
    let rounds = if source.tor.is_some() { TOR_ROUNDS } else { 1 };
    ask_again(rounds, first, || fetch(source, hash, None)).await
}

/// Ask again while `fetched` failed, up to `rounds` in all counting the first. A stopped
/// node is not asked again.
async fn ask_again<F, Fut>(rounds: u32, mut fetched: Fetched, mut again: F) -> Fetched
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Fetched>,
{
    for round in 2..=rounds {
        if !matches!(fetched, Fetched::Failed) {
            break;
        }
        tracing::warn!(target: crate::logs::SAFE, "un bloque no llegó por Tor; lo pido por otros nodos y circuitos ({round} de {rounds})");
        fetched = again().await;
    }
    fetched
}

/// What came for a block request, without waiting: none while it is on its way.
fn poll_block(receiver: &mut BlockReceiver) -> Option<Result<IndexedBlock, FetchBlockError>> {
    match receiver.try_recv() {
        Ok(came) => Some(came),
        Err(oneshot::error::TryRecvError::Empty) => None,
        Err(oneshot::error::TryRecvError::Closed) => Some(Err(FetchBlockError::RecvError)),
    }
}

async fn fetch(source: &BlockSource, hash: BlockHash, pending: Option<BlockReceiver>) -> Fetched {
    fetch_within(source, hash, pending, BLOCK_TIMEOUT).await
}

async fn fetch_within(
    source: &BlockSource,
    hash: BlockHash,
    pending: Option<BlockReceiver>,
    wait: Duration,
) -> Fetched {
    let requester = &source.requester;
    let first = match pending {
        Some(receiver) => {
            tokio::time::timeout(wait, async {
                receiver.await.unwrap_or(Err(FetchBlockError::RecvError))
            })
            .await
        }
        None => tokio::time::timeout(wait, source.get(hash)).await,
    };
    match first {
        Ok(Ok(block)) => return Fetched::Block(block),
        Ok(Err(FetchBlockError::UnknownHash)) => return Fetched::Reorganized,
        _ if !requester.is_running() => return Fetched::Stopped,
        _ => {}
    }
    match tokio::time::timeout(wait, source.get(hash)).await {
        Ok(Ok(block)) => Fetched::Block(block),
        Ok(Err(FetchBlockError::UnknownHash)) => Fetched::Reorganized,
        _ if !requester.is_running() => Fetched::Stopped,
        Ok(Err(e)) => {
            tracing::warn!("no se pudo bajar el bloque {hash}: {e:?}");
            Fetched::Failed
        }
        Err(_) => {
            tracing::warn!(
                "el bloque {hash} no llegó en {} s, dos veces",
                wait.as_secs()
            );
            Fetched::Failed
        }
    }
}

/// Where a node's matched blocks come from: the node's own peers or, in Tor mode, Tor.
#[derive(Clone)]
pub struct BlockSource {
    requester: Requester,
    tor: Option<Arc<TorP2p>>,
}

impl BlockSource {
    /// Ask for `hash` now, to await it later; none if the request could not be sent.
    fn request(&self, hash: BlockHash) -> Option<BlockReceiver> {
        let (tx, rx) = oneshot::channel();
        match self.tor.clone() {
            Some(tor) => {
                let requester = self.requester.clone();
                tokio::spawn(async move {
                    let _ = tx.send(counted(through_tor(&requester, &tor, hash).await));
                });
            }
            None => {
                let pending = self.requester.request_block(hash).ok()?;
                tokio::spawn(async move {
                    let came = pending.await.unwrap_or(Err(FetchBlockError::RecvError));
                    let _ = tx.send(counted(came));
                });
            }
        }
        Some(rx)
    }

    /// An empty list of matched blocks, requesting as many ahead as this source needs.
    fn prefetch(&self) -> Prefetch<BlockReceiver> {
        Prefetch::with_window(if self.tor.is_some() {
            prefetch::TOR_WINDOW
        } else {
            prefetch::WINDOW
        })
    }

    async fn get(&self, hash: BlockHash) -> Result<IndexedBlock, FetchBlockError> {
        counted(match &self.tor {
            Some(tor) => through_tor(&self.requester, tor, hash).await,
            None => self.requester.get_block(hash).await,
        })
    }
}

/// A block that came, added to what Nido downloaded.
fn counted(came: Result<IndexedBlock, FetchBlockError>) -> Result<IndexedBlock, FetchBlockError> {
    if let Ok(block) = &came {
        crate::traffic::DOWNLOADED.add(block.block.total_size() as u64);
    }
    came
}

/// A filter that came, added to what Nido downloaded.
pub fn count_filter(filter: &IndexedFilter) {
    crate::traffic::DOWNLOADED.add(filter.clone().into_contents().len() as u64);
}

/// A block through Tor, once the node's chain holds it: its height comes from there, and a
/// hash the chain does not hold was reorganized away, as when the node's peers serve it.
async fn through_tor(
    requester: &Requester,
    tor: &TorP2p,
    hash: BlockHash,
) -> Result<IndexedBlock, FetchBlockError> {
    let height = requester
        .height_of_hash(hash)
        .await
        .map_err(|_| FetchBlockError::SendError)?
        .ok_or(FetchBlockError::UnknownHash)?;
    let block = tor.block(hash).await.ok_or(FetchBlockError::RecvError)?;
    Ok(IndexedBlock { height, block })
}

/// Send `command` to the scanner after `RETRY_AFTER`.
fn retry(tx: &mpsc::UnboundedSender<Command>, command: Command) {
    let tx = tx.clone();
    tokio::spawn(async move {
        tokio::time::sleep(RETRY_AFTER).await;
        let _ = tx.send(command);
    });
}

fn record_info(peer_book: &PeerBook, link: &ScanLink, info: Info) {
    match info {
        Info::NewChainHeight(height) => link.set_chain_tip(height),
        // A new node checks the filter headers before its first filter: through Tor that
        // takes minutes, and it is progress, not a stall.
        Info::CFHeadersAdded(_) => link.moved(),
        Info::PeerSpeed {
            peer,
            filters_per_second,
        }
        | Info::SlowPeerDropped {
            peer,
            filters_per_second,
        } => {
            peer_book.record_speed(peer, filters_per_second);
        }
        Info::RaceSettled {
            principal,
            filters_per_second,
            backups,
        } => {
            tracing::info!(target: crate::logs::SAFE, "peer de filtros elegido a {filters_per_second} filtros/s");
            peer_book.record_speed(principal, filters_per_second);
            for (peer, filters_per_second) in backups {
                peer_book.record_speed(peer, filters_per_second);
            }
        }
        Info::RaceReopened {
            principal,
            filters_per_second,
        } => {
            tracing::info!(target: crate::logs::SAFE, "el peer de filtros bajó a {filters_per_second} filtros/s; pruebo otros");
            peer_book.record_speed(principal, filters_per_second);
        }
        Info::PrincipalChanged {
            peer: _,
            filters_per_second,
        } => {
            tracing::info!(target: crate::logs::SAFE, "nuevo peer de filtros a {filters_per_second} filtros/s");
        }
        _ => {}
    }
}

/// Whether a node is stuck: still scanning toward the tip and `STALL_AFTER` without moving
/// on, or `SEARCH_STALL_AFTER` while it has no filter peer (not `fed`). At the tip, no new
/// filter only means no new block.
fn stalled(at_tip: bool, idle_secs: Option<u64>, fed: bool) -> bool {
    let limit = if fed { STALL_AFTER } else { SEARCH_STALL_AFTER };
    !at_tip && idle_secs.is_some_and(|idle| idle >= limit.as_secs())
}

/// Where to ask for `hash`: a block carried from a stopped node, to the node started below
/// them; any other, to the shared node.
fn source_for<'a>(
    source: &'a BlockSource,
    fetcher: &'a Option<BlockSource>,
    carried: &HashSet<BlockHash>,
    hash: BlockHash,
) -> &'a BlockSource {
    match fetcher {
        Some(fetcher) if carried.contains(&hash) => fetcher,
        _ => source,
    }
}

/// The height a node starts at to go on with a pass that stopped: below `next`, the first
/// filter not checked for the wallets in the pass (`in_pass`). A wallet that came meanwhile
/// from lower down needs those filters again: then there is no going on (None).
fn resume_height(
    slots: impl Iterator<Item = (u64, u32)>,
    next: u32,
    in_pass: &[u64],
) -> Option<u32> {
    let floor = next.saturating_sub(1);
    let height = slots
        .map(|(id, start)| {
            if in_pass.contains(&id) {
                start.max(floor)
            } else {
                start
            }
        })
        .min()?;
    (height >= floor).then_some(height)
}

/// Of the pending `blocks` (with what goes with each), those still on Nido's header chain
/// below `below`, by height. A block at or above it is matched again by its filter; one off the
/// chain was reorganized away, and a payment in it comes back in the block that replaces it,
/// which the margin checks again only if the reorg is no deeper.
async fn still_pending<T>(
    headers: &HeaderChain,
    blocks: Vec<(BlockHash, T)>,
    below: u32,
) -> Vec<(u32, BlockHash, T)> {
    let mut kept = Vec::new();
    let mut gone = 0;
    for (hash, with) in blocks {
        match headers.header(hash).await {
            Some((h, _, _)) if h < below => kept.push((h, hash, with)),
            Some(_) => {}
            None => gone += 1,
        }
    }
    if gone > 0 {
        tracing::warn!(
            "{gone} bloques pendientes ya no están en la cadena (reorganización); se descartan y se miran de nuevo los últimos {RESUME_MARGIN}"
        );
    }
    kept.sort_by_key(|(h, _, _)| *h);
    kept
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

impl Receive<Event> for EventReceiver {
    async fn receive(&mut self) -> Option<Event> {
        self.recv().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdk_wallet::bitcoin::hashes::Hash;

    #[cfg(target_os = "macos")]
    #[test]
    fn recovery_health_separates_vpn_pauses_and_peer_search_from_stalls() {
        let book = Arc::new(PeerBook::open(None, vec![]));
        let scanner = Scanner::new(Network::Regtest, book, None);
        let idle = Some(STALL_AFTER.as_secs());
        let ordinary = scanner.recovery_status(idle, false, false);
        assert_eq!(ordinary["stalled"], true);
        assert_eq!(ordinary["retries"], 0);
        assert!(ordinary["last_retry_secs"].is_null());
        assert_eq!(scanner.recovery_status(idle, true, false)["stalled"], false);
        assert_eq!(scanner.recovery_status(idle, false, true)["stalled"], false);
        scanner
            .task
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .config
            .recovery
            .record();
        let recovered = scanner.recovery_status(None, false, false);
        assert_eq!(recovered["retries"], 1);
        assert_eq!(recovered["stalled"], false);
        assert!(recovered["last_retry_secs"].is_u64());
    }

    #[test]
    fn the_mempool_subscription_is_extended_with_the_scripts_not_watched_yet() {
        let spk = |n: u8| ScriptBuf::from_bytes(vec![0x00, 0x14, n]);
        let old = HashSet::from([spk(1), spk(2)]);
        let new = HashSet::from([spk(1), spk(2), spk(3)]);
        assert_eq!(unwatched(&HashSet::new(), &old, false).len(), 2);
        assert!(unwatched(&old, &old, false).is_empty());
        assert_eq!(unwatched(&old, &new, false), vec![spk(3)]);
        assert_eq!(unwatched(&new, &old, true).len(), 2);
    }

    #[test]
    fn a_node_is_stalled_only_while_scanning_toward_the_tip() {
        let limit = STALL_AFTER.as_secs();
        assert!(!stalled(false, None, true), "no node yet");
        assert!(!stalled(false, Some(limit - 1), true));
        assert!(stalled(false, Some(limit), true));
        assert!(
            !stalled(true, Some(limit * 10), true),
            "at the tip it waits for the next block"
        );
    }

    #[test]
    fn a_node_still_looking_for_a_filter_peer_is_given_longer() {
        let (limit, searching) = (STALL_AFTER.as_secs(), SEARCH_STALL_AFTER.as_secs());
        assert!(
            !stalled(false, Some(limit), false),
            "a new node would start looking again"
        );
        assert!(!stalled(false, Some(searching - 1), false));
        assert!(
            stalled(false, Some(searching), false),
            "a node stuck looking gets a fresh sample in the end"
        );
        assert!(!stalled(true, Some(searching * 10), false));
    }

    #[test]
    fn filter_headers_coming_in_count_as_progress() {
        // Before its first filter a node checks the filter headers of every block it will
        // scan; through Tor that alone can take longer than the stall limit.
        let link = ScanLink::default();
        record_info(
            &PeerBook::open(None, vec![]),
            &link,
            Info::CFHeadersAdded(772_000),
        );
        assert_eq!(link.idle_secs(), Some(0));
    }

    #[tokio::test]
    async fn a_block_that_did_not_come_is_asked_again_up_to_the_rounds_and_no_more() {
        use std::sync::atomic::{AtomicU32, Ordering};
        let tries = AtomicU32::new(0);
        // Fails twice, then comes (Reorganized stands for any answer that is not a failure).
        let flaky = || async {
            if tries.fetch_add(1, Ordering::SeqCst) < 1 {
                Fetched::Failed
            } else {
                Fetched::Reorganized
            }
        };
        assert!(matches!(
            ask_again(3, Fetched::Failed, flaky).await,
            Fetched::Reorganized
        ));
        assert_eq!(
            tries.load(Ordering::SeqCst),
            2,
            "the first failure, then two more tries"
        );

        tries.store(0, Ordering::SeqCst);
        let never = || async {
            tries.fetch_add(1, Ordering::SeqCst);
            Fetched::Failed
        };
        assert!(matches!(
            ask_again(3, Fetched::Failed, never).await,
            Fetched::Failed
        ));
        assert_eq!(
            tries.load(Ordering::SeqCst),
            2,
            "three rounds in all, counting the first"
        );

        // A stopped node is not asked again, and one round means no retry at all.
        tries.store(0, Ordering::SeqCst);
        assert!(matches!(
            ask_again(3, Fetched::Stopped, never).await,
            Fetched::Stopped
        ));
        assert!(matches!(
            ask_again(1, Fetched::Failed, never).await,
            Fetched::Failed
        ));
        assert_eq!(tries.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn after_a_restart_the_node_goes_on_from_where_the_scan_was() {
        // Wallets 1 and 2 were in the pass, checked below 500.
        assert_eq!(
            resume_height([(1, 100), (2, 300)].into_iter(), 500, &[1, 2]),
            Some(499)
        );
        // One already started higher keeps nothing lower.
        assert_eq!(
            resume_height([(1, 100), (2, 800)].into_iter(), 500, &[1, 2]),
            Some(499)
        );
        // A wallet that came meanwhile, from higher up: no need to go lower.
        assert_eq!(
            resume_height([(1, 100), (3, 700)].into_iter(), 500, &[1]),
            Some(499)
        );
        // One from lower down needs the filters again: no resume.
        assert_eq!(
            resume_height([(1, 100), (3, 50)].into_iter(), 500, &[1]),
            None
        );
        assert_eq!(resume_height(std::iter::empty(), 500, &[1]), None);
    }

    #[test]
    fn the_node_starts_at_the_lowest_wallet_start() {
        let cp = |h: u32| HashCheckpoint::new(h, BlockHash::hash(&h.to_le_bytes()));
        let lowest = lowest_start([cp(600_000), cp(300_000), cp(450_000)].into_iter()).unwrap();
        assert_eq!(lowest.height, 300_000);
        assert!(lowest_start(std::iter::empty()).is_none());
    }

    #[test]
    fn public_filter_scans_need_two_voters_even_with_preferred_peers() {
        let book = Arc::new(PeerBook::open(None, vec!["127.0.0.1".parse().unwrap()]));
        for network in [
            Network::Bitcoin,
            Network::Signet,
            Network::Testnet,
            Network::Testnet4,
        ] {
            assert_eq!(
                NodeConfig::new(network, book.clone(), None, None, None).filter_header_quorum(),
                2
            );
        }
        assert_eq!(
            NodeConfig::new(Network::Regtest, book, None, None, None).filter_header_quorum(),
            1
        );
        let own = crate::own_node::OwnNode {
            host: "localhost".into(),
            port: 8333,
        };
        let trusted = Arc::new(PeerBook::restricted(own));
        assert_eq!(
            NodeConfig::new(Network::Bitcoin, trusted, None, None, None).filter_header_quorum(),
            1
        );
    }

    #[tokio::test]
    async fn a_block_that_never_comes_fails_in_time() {
        // A node that is built but never run takes requests and answers none.
        let (_node, client) = Builder::new(Network::Regtest).build();
        let requester = client.requester;
        let hash = BlockHash::hash(b"never");
        let pending = requester.request_block(hash).ok();
        let wait = Duration::from_millis(50);
        let source = BlockSource {
            requester,
            tor: None,
        };
        let fetched = tokio::time::timeout(
            Duration::from_secs(5),
            fetch_within(&source, hash, pending, wait),
        )
        .await;
        assert!(matches!(fetched, Ok(Fetched::Failed)));
    }
}
