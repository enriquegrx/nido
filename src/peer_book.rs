//! Nido's own book of peers that served compact filters, after the "tried" table of
//! Bitcoin Core's `addrman`, at a smaller scale.
//!
//! Every Kyoto node (the headers node and each wallet engine) gets its own sample
//! from the book, at most one peer per network group. The sample is only as large as
//! the peers the node needs, so when Kyoto rotates a connection it picks from its own
//! address book (DNS seeds and `getaddr`), and the peers it finds land here through
//! `peer_info()`. Kyoto does not expose the addresses it learns from `getaddr`, so
//! besides the peers some node has connected to, the book holds the ones a probe at
//! startup verified (see `cbf_probe`). Wallet engines are offered only peers known to
//! serve compact filters; the headers node may use any. A node left with no filter peer
//! for a minute is given more of the book's, since Kyoto would otherwise dial random
//! addresses, most of which serve no filters.
//!
//! Stored as plain text, one peer per line: `ip last_seen failures [speed|cbf]`, with
//! the last time a node was connected to it (Unix seconds), the offers since then that
//! did not connect and, once Kyoto measured it, the compact filters per second it
//! served, or `cbf` for a peer known to serve filters but not measured. A bare IP (the
//! format of earlier versions) counts as seen now.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use bdk_wallet::bitcoin::Network;
use bdk_wallet::bitcoin::p2p::ServiceFlags;
use bdk_wallet::bitcoin::p2p::address::AddrV2;
use bip157::{Requester, TrustedPeer};

/// At most this many peers are kept.
pub const MAX_ENTRIES: usize = 256;
const DAY: u64 = 24 * 60 * 60;
/// A peer seen further than this in the future is dropped, as Core does.
const MAX_AHEAD: u64 = 10 * 60;
/// A peer not connected to for this long is dropped (Core's ADDRMAN_HORIZON).
const HORIZON: u64 = 30 * DAY;
/// A peer that failed this many offers in a row (Core's ADDRMAN_MAX_FAILURES)...
const MAX_FAILURES: u32 = 10;
/// ...and has not connected for this long (Core's ADDRMAN_MIN_FAIL) is dropped.
const MIN_FAIL: u64 = 7 * DAY;
/// Kyoto drops a connection this old and dials another, so peers rotate (its default
/// is 2 hours).
pub const ROTATE_AFTER: Duration = Duration::from_secs(45 * 60);
/// After this long, a sampled peer that is not connected counts as a failed offer.
/// Kyoto gives up on a peer within a few seconds.
const PROBE_AFTER: Duration = Duration::from_secs(60);
/// How often the connected peers are recorded.
const OBSERVE_EVERY: Duration = Duration::from_secs(2 * 60);
/// How often a node is checked for filter peers.
const CHECK_EVERY: Duration = Duration::from_secs(15);
/// A node with no filter peer for this long is given more peers from the book...
const STARVED_AFTER: Duration = Duration::from_secs(60);
/// ...this many at a time.
const MORE_PEERS: usize = 8;
/// Onion peers that serve filters given to a node through a proxy, at its start and each
/// time it starves.
pub const MORE_ONIONS: usize = 4;
/// At most this many onion peers are kept, in memory only.
const MAX_ONIONS: usize = 256;
/// Filters per second ranked for a peer never measured: an ordinary peer, so measured
/// faster ones go before it and slower ones after.
const UNMEASURED_SPEED: u32 = 500;

pub fn path_for(dir: &Path, network: Network) -> PathBuf {
    dir.join(format!("peers-{network}.txt"))
}

/// `peers` in the order to hand them to Kyoto's `add_peer`, so the first is tried first.
pub fn kyoto_order(peers: &[IpAddr]) -> Vec<IpAddr> {
    // Kyoto takes them with Vec::pop, last added first.
    peers.iter().rev().copied().collect()
}

/// An onion service peer: its public key and port.
pub type Onion = ([u8; 32], u16);

#[derive(Clone, Copy, Debug, PartialEq)]
struct Entry {
    last_seen: u64,
    failures: u32,
    /// Compact filters per second, from the last time Kyoto measured the peer.
    speed: Option<u32>,
    /// The peer announced compact filters (BIP157) when it last connected.
    filters: bool,
}

impl Entry {
    /// Core's `IsTerrible`, for the rules that apply to peers that once connected.
    fn is_terrible(&self, now: u64) -> bool {
        let unseen = now.saturating_sub(self.last_seen);
        self.last_seen > now + MAX_AHEAD
            || unseen > HORIZON
            || (self.failures >= MAX_FAILURES && unseen > MIN_FAIL)
    }
}

/// The peers to give one Kyoto node.
pub struct Offer {
    /// Identifies the node in the book while it runs.
    pub node: u64,
    /// For `add_peer`, in that order: configured peers are tried first.
    pub peers: Vec<IpAddr>,
    /// The sampled peer Kyoto dials first, if any; if it is not connected after a
    /// minute, the offer failed.
    probed: Vec<IpAddr>,
    /// Onion peers for `add_peer` after `peers`, so tried before them.
    pub onions: Vec<Onion>,
    /// The node goes through a proxy, so it can reach onion peers.
    proxied: bool,
}

impl Offer {
    /// The node goes through a proxy: `onions` go first, since an exit relay often cannot
    /// reach the IP peers, so the first IP not connecting no longer says it failed.
    pub fn through_proxy(&mut self, onions: Vec<Onion>) {
        if !onions.is_empty() {
            self.probed.clear();
        }
        self.onions = onions;
        self.proxied = true;
    }
}

/// A peer for Kyoto at `onion`, as announced in gossip: serving filters.
pub fn onion_peer((key, port): Onion) -> TrustedPeer {
    let services = ServiceFlags::NETWORK | ServiceFlags::WITNESS | ServiceFlags::COMPACT_FILTERS;
    TrustedPeer::new(AddrV2::TorV3(key), Some(port), services)
}

fn peer_label(address: &AddrV2) -> Option<String> {
    use safelog::DisplayRedacted;
    match address {
        AddrV2::TorV3(key) => Some(
            tor_hscrypto::pk::HsId::from(*key)
                .display_unredacted()
                .to_string(),
        ),
        _ => ip_of(address.clone()).map(|ip| ip.to_string()),
    }
}

pub struct PeerBook {
    pub own_node: Option<crate::own_node::OwnNode>,
    pub preferred: Option<crate::own_node::OwnNode>,
    path: Option<PathBuf>,
    /// From `--peers`: always offered first, never stored or sampled.
    configured: Vec<IpAddr>,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    entries: HashMap<IpAddr, Entry>,
    /// Peers each running node is connected to (or was offered, until it connects).
    in_use: HashMap<u64, Vec<IpAddr>>,
    /// Peers each running node last reported connected, for the interface.
    connected: HashMap<u64, Vec<AddrV2>>,
    #[cfg(target_os = "macos")]
    observations: crate::health::Observed,
    /// Whether each running node that downloads filters has a filter peer now.
    fed: HashMap<u64, bool>,
    /// Onion peers that announced filters in some peer's gossip. Not stored: the file keeps
    /// IPs, and Tails forgets it anyway.
    onions: Vec<Onion>,
    next_node: u64,
}

impl PeerBook {
    /// Load the book from `path` (none: keep it in memory only). A missing or
    /// unreadable file is an empty book; unparseable lines are skipped.
    pub fn open(path: Option<PathBuf>, configured: Vec<IpAddr>) -> PeerBook {
        let now = unix_now();
        let mut entries = HashMap::new();
        if let Some(text) = path
            .as_deref()
            .and_then(|p| std::fs::read_to_string(p).ok())
        {
            for line in text.lines() {
                if let Some((ip, entry)) = parse_line(line, now)
                    && !entry.is_terrible(now)
                    && !configured.contains(&ip)
                {
                    entries.insert(ip, entry);
                }
            }
        }
        let book = PeerBook {
            own_node: None,
            preferred: None,
            path,
            configured,
            inner: Mutex::new(Inner {
                entries,
                ..Default::default()
            }),
        };
        book.lock().trim(now);
        book
    }

    pub fn restricted(node: crate::own_node::OwnNode) -> Self {
        Self {
            own_node: Some(node),
            ..Self::open(None, Vec::new())
        }
    }

    /// Both the headers node and all scanner nodes use the same dial policy.
    pub fn configure(
        &self,
        builder: bip157::Builder,
        proxy: Option<std::net::SocketAddr>,
        network: Network,
        offer: &Offer,
    ) -> bip157::Builder {
        // Only a numeric, exclusive loopback endpoint can bypass SOCKS:
        // whitelist_only() below disables Kyoto's DNS and fallback peers.
        #[cfg(target_os = "macos")]
        let vpn = match &self.own_node {
            Some(node) => crate::macos_vpn::peer_proxy(&node.target()),
            None => crate::macos_vpn::proxy(),
        };
        #[cfg(not(target_os = "macos"))]
        let vpn = None;
        self.configure_route(builder, proxy, network, offer, vpn)
    }

    fn configure_route(
        &self,
        builder: bip157::Builder,
        proxy: Option<std::net::SocketAddr>,
        network: Network,
        offer: &Offer,
        vpn: Option<std::net::SocketAddr>,
    ) -> bip157::Builder {
        // Kyoto also resolves DNS seeds and configured hostnames through
        // SOCKS. Keep the VPN hop separate from Tor and its onion peer policy.
        let builder = match (proxy, vpn) {
            (None, Some(vpn)) => builder.socks5_proxy(bip157::Socks5Proxy::new(vpn)),
            _ => builder,
        };
        if let Some(node) = &self.own_node {
            let builder = match proxy {
                Some(proxy) => crate::tor::with_proxy(builder, proxy),
                None => builder,
            };
            return builder
                .required_peers(1)
                .add_peer(node.peer())
                .whitelist_only()
                .retry_whitelist();
        }
        let mut builder = crate::tor::through(builder, proxy, network);
        for ip in &offer.peers {
            builder = builder.add_peer(TrustedPeer::from_ip(*ip));
        }
        for onion in &offer.onions {
            builder = builder.add_peer(onion_peer(*onion));
        }
        // Kyoto tries the most recently added endpoint first. Discovery, Tor and
        // agreement with other providers retain the automatic-mode policy.
        if let Some(node) = &self.preferred {
            builder = builder.add_peer(node.peer());
        }
        builder
    }

    /// Peers for a node that needs `required` connections: the configured ones,
    /// then a sample of the book with at most one peer per network group, none in
    /// the group of a configured peer, preferring peers no other node uses.
    pub fn offer(&self, required: usize) -> Offer {
        self.offer_from(required, false)
    }

    /// Like `offer`, sampling only peers known to serve compact filters: a node that
    /// downloads filters drops every other peer.
    pub fn offer_filter_peers(&self, required: usize) -> Offer {
        self.offer_from(required, true)
    }

    fn offer_from(&self, required: usize, filters_only: bool) -> Offer {
        let mut inner = self.lock();
        let node = inner.next_node;
        inner.next_node += 1;
        let wanted = required.saturating_sub(self.configured.len()).max(1);
        let sample = inner.sample(wanted, &self.configured, unix_now(), filters_only);
        inner.in_use.insert(node, sample.clone());
        let try_order: Vec<IpAddr> = self.configured.iter().chain(&sample).copied().collect();
        // Kyoto dials one peer while behind on headers, and the rest only once
        // synced, so only the first is sure to be tried within the probe.
        let probed = try_order
            .iter()
            .take(1)
            .filter(|ip| sample.contains(ip))
            .copied()
            .collect();
        Offer {
            node,
            peers: kyoto_order(&try_order),
            probed,
            onions: Vec::new(),
            proxied: false,
        }
    }

    /// Up to `n` more peers known to serve compact filters for `node`, none of the ones
    /// in `offered`, in `add_peer` order.
    pub fn more_filter_peers(&self, node: u64, offered: &[IpAddr], n: usize) -> Vec<IpAddr> {
        let mut inner = self.lock();
        let sample: Vec<IpAddr> = inner
            .sample(n + offered.len(), &self.configured, unix_now(), true)
            .into_iter()
            .filter(|ip| !offered.contains(ip))
            .take(n)
            .collect();
        inner.in_use.entry(node).or_default().extend(&sample);
        kyoto_order(&sample)
    }

    /// Record the peers `node` is connected to now.
    pub fn observe(&self, node: u64, connected: &[IpAddr]) {
        let now = unix_now();
        let mut inner = self.lock();
        for ip in connected {
            if self.configured.contains(ip) {
                continue;
            }
            match inner.entries.get_mut(ip) {
                Some(e) => {
                    e.last_seen = now;
                    e.failures = 0;
                }
                None => {
                    inner.entries.insert(
                        *ip,
                        Entry {
                            last_seen: now,
                            failures: 0,
                            speed: None,
                            filters: false,
                        },
                    );
                    tracing::info!(target: crate::logs::SAFE, "peer nuevo en la libreta: {ip} ({} en total)", inner.entries.len());
                }
            }
        }
        inner.in_use.insert(node, connected.to_vec());
        inner.trim(now);
        self.save(&inner);
    }

    /// `peers` announced compact filters, to Kyoto or to a probe.
    pub fn serves_filters(&self, peers: &[IpAddr]) {
        let now = unix_now();
        let mut inner = self.lock();
        for ip in peers {
            if self.configured.contains(ip) {
                continue;
            }
            let entry = inner.entries.entry(*ip).or_insert(Entry {
                last_seen: now,
                failures: 0,
                speed: None,
                filters: true,
            });
            entry.last_seen = now;
            entry.failures = 0;
            entry.filters = true;
        }
        inner.trim(now);
        self.save(&inner);
    }

    /// How many peers in the book serve compact filters.
    pub fn filter_peers(&self) -> usize {
        let now = unix_now();
        self.lock()
            .entries
            .values()
            .filter(|e| e.filters && !e.is_terrible(now))
            .count()
    }

    /// Count a failed offer for each of `peers`.
    fn missed(&self, peers: &[IpAddr]) {
        if peers.is_empty() {
            return;
        }
        let now = unix_now();
        let mut inner = self.lock();
        for ip in peers {
            if let Some(e) = inner.entries.get_mut(ip) {
                e.failures += 1;
            }
        }
        inner.trim(now);
        self.save(&inner);
    }

    /// Kyoto measured `addr` serving `filters_per_second`; later offers start with the
    /// fastest peers.
    pub fn record_speed(&self, addr: AddrV2, filters_per_second: u32) {
        let Some(ip) = ip_of(addr) else { return };
        if self.configured.contains(&ip) {
            return;
        }
        let now = unix_now();
        let mut inner = self.lock();
        let entry = inner.entries.entry(ip).or_insert(Entry {
            last_seen: now,
            failures: 0,
            speed: None,
            filters: true,
        });
        entry.speed = Some(filters_per_second);
        entry.filters = true;
        inner.trim(now);
        self.save(&inner);
    }

    #[cfg(test)]
    fn speed(&self, ip: IpAddr) -> Option<u32> {
        self.lock().entries.get(&ip).and_then(|e| e.speed)
    }

    /// `node` stopped: its peers are free for other nodes.
    pub fn release(&self, node: u64) {
        let mut inner = self.lock();
        inner.in_use.remove(&node);
        inner.connected.remove(&node);
        #[cfg(target_os = "macos")]
        Self::observe_times(&mut inner);
        inner.fed.remove(&node);
    }

    /// Onion peers that announced filters, without repeats, up to `MAX_ONIONS`.
    pub fn add_onions(&self, onions: &[Onion]) {
        let mut inner = self.lock();
        for onion in onions {
            if inner.onions.len() < MAX_ONIONS && !inner.onions.contains(onion) {
                inner.onions.push(*onion);
            }
        }
    }

    /// Onion peers kept.
    pub fn onions(&self) -> usize {
        self.lock().onions.len()
    }

    /// Up to `n` onion peers that serve filters at random, none of the ones in `offered`.
    pub fn more_onions(&self, offered: &[Onion], n: usize) -> Vec<Onion> {
        let fresh = self
            .lock()
            .onions
            .iter()
            .filter(|o| !offered.contains(o))
            .copied()
            .collect();
        crate::tor::pick(fresh, n)
    }

    /// Whether `node`, which downloads filters, has a filter peer now.
    pub fn set_fed(&self, node: u64, fed: bool) {
        self.lock().fed.insert(node, fed);
    }

    /// Some node that downloads filters has none to download them from: it is still looking.
    pub fn searching(&self) -> bool {
        self.lock().fed.values().any(|fed| !fed)
    }

    /// `node` is connected to `peers` now, onion ones too; cheap, kept in memory only.
    pub fn set_connected(&self, node: u64, peers: &[AddrV2]) {
        let peers = peers.iter().map(|addr| match ip_of(addr.clone()) {
            Some(IpAddr::V4(v4)) => AddrV2::Ipv4(v4),
            Some(IpAddr::V6(v6)) => AddrV2::Ipv6(v6),
            None => addr.clone(),
        });
        let mut inner = self.lock();
        inner.connected.insert(node, peers.collect());
        #[cfg(target_os = "macos")]
        Self::observe_times(&mut inner);
    }

    #[cfg(target_os = "macos")]
    fn observe_times(inner: &mut Inner) {
        inner
            .observations
            .record(inner.connected.values().flatten());
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn observed_times(&self) -> Vec<(String, u64, u32)> {
        let inner = self.lock();
        let all: std::collections::HashSet<&AddrV2> = inner.connected.values().flatten().collect();
        all.into_iter()
            .filter_map(|addr| {
                let (secs, reconnects) = inner.observations.get(addr)?;
                Some((peer_label(addr)?, secs, reconnects))
            })
            .collect()
    }

    /// Distinct peers the running nodes are connected to.
    pub fn connected(&self) -> usize {
        let inner = self.lock();
        let all: std::collections::HashSet<&AddrV2> = inner.connected.values().flatten().collect();
        all.len()
    }

    pub fn connections(&self) -> Vec<serde_json::Value> {
        let inner = self.lock();
        let mut rows = std::collections::BTreeMap::new();
        for (node, peers) in &inner.connected {
            for address in peers {
                let ip = ip_of(address.clone());
                let Some(name) = peer_label(address) else {
                    continue;
                };
                let entry = ip.and_then(|ip| inner.entries.get(&ip));
                let roles = rows
                    .entry(name)
                    .or_insert_with(|| (false, false, entry.and_then(|e| e.speed)));
                if inner.fed.contains_key(node) {
                    roles.1 = true;
                } else {
                    roles.0 = true;
                }
            }
        }
        drop(inner);
        let geoip = tor_geoip::GeoipDb::new_embedded();
        rows.into_iter()
            .map(|(address, (headers, filters, speed))| {
                let country = address
                    .parse::<IpAddr>()
                    .ok()
                    .and_then(|ip| geoip.lookup_country_code(ip))
                    .map(ToString::to_string)
                    .filter(|code| {
                        code.len() == 2
                            && code != "ZZ"
                            && code.bytes().all(|c| c.is_ascii_uppercase())
                    });
                serde_json::json!({
                    "address": address, "headers": headers, "filters": filters,
                    "filters_per_second": speed, "country": country,
                })
            })
            .collect()
    }

    /// Up to `n` peers to ask for blocks through Tor: none a node is connected to or was
    /// offered, so the peers that serve the filters never see the block requests too.
    pub fn block_peers(&self, n: usize) -> Vec<IpAddr> {
        let inner = self.lock();
        let mut taken: Vec<IpAddr> = inner
            .connected
            .values()
            .flatten()
            .filter_map(|a| ip_of(a.clone()))
            .collect();
        taken.extend(inner.in_use.values().flatten());
        inner
            .sample(n + taken.len(), &self.configured, unix_now(), false)
            .into_iter()
            .filter(|ip| !taken.contains(ip))
            .take(n)
            .collect()
    }

    /// Peers kept in the book (configured ones are not).
    pub fn known(&self) -> usize {
        self.lock().entries.len()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().entries.len()
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn save(&self, inner: &Inner) {
        let Some(path) = &self.path else { return };
        let mut lines: Vec<(&IpAddr, &Entry)> = inner.entries.iter().collect();
        lines.sort_by(|a, b| b.1.last_seen.cmp(&a.1.last_seen).then(a.0.cmp(b.0)));
        let text: String = lines
            .iter()
            // A measured speed implies filters; "cbf" marks filters without a speed.
            .map(|(ip, e)| match (e.speed, e.filters) {
                (Some(speed), _) => format!("{ip} {} {} {speed}\n", e.last_seen, e.failures),
                (None, true) => format!("{ip} {} {} cbf\n", e.last_seen, e.failures),
                (None, false) => format!("{ip} {} {}\n", e.last_seen, e.failures),
            })
            .collect();
        if let Err(e) = write_atomically(path, &text) {
            tracing::warn!(target: crate::logs::SAFE, "no se pudieron guardar los peers en {path:?}: {e}");
        }
    }
}

impl Inner {
    fn sample(&self, n: usize, configured: &[IpAddr], now: u64, filters_only: bool) -> Vec<IpAddr> {
        let busy = |ip: &IpAddr| self.in_use.values().any(|v| v.contains(ip));
        // Fastest first, peers never measured as ordinary ones, ties in random order;
        // peers in use by another node last.
        let random = RandomState::new();
        let mut candidates: Vec<(IpAddr, u32)> = self
            .entries
            .iter()
            .filter(|(ip, e)| {
                !e.is_terrible(now) && !configured.contains(ip) && (e.filters || !filters_only)
            })
            .map(|(ip, e)| (*ip, e.speed.unwrap_or(UNMEASURED_SPEED)))
            .collect();
        candidates
            .sort_by_key(|(ip, speed)| (busy(ip), std::cmp::Reverse(*speed), random.hash_one(ip)));
        let candidates = candidates.into_iter().map(|(ip, _)| ip);
        let mut groups: Vec<Vec<u8>> = configured.iter().map(net_group).collect();
        let mut out = Vec::new();
        for ip in candidates {
            if out.len() == n {
                break;
            }
            let group = net_group(&ip);
            if !groups.contains(&group) {
                groups.push(group);
                out.push(ip);
            }
        }
        out
    }

    /// Drop terrible peers, then the least recently seen beyond `MAX_ENTRIES`.
    fn trim(&mut self, now: u64) {
        self.entries.retain(|_, e| !e.is_terrible(now));
        if self.entries.len() > MAX_ENTRIES {
            let mut by_age: Vec<(IpAddr, u64)> = self
                .entries
                .iter()
                .map(|(ip, e)| (*ip, e.last_seen))
                .collect();
            by_age.sort_by_key(|(_, seen)| *seen);
            let excess = self.entries.len() - MAX_ENTRIES;
            for (ip, _) in by_age.into_iter().take(excess) {
                self.entries.remove(&ip);
            }
        }
    }
}

/// While the node behind `requester` runs, record its peers in `book`, and count a
/// failed offer for the sampled peers it did not connect to. A node that downloads
/// `filters` also tells the book whether it has a filter peer.
pub async fn watch(book: Arc<PeerBook>, requester: Requester, offer: Offer, filters: bool) {
    if book.own_node.is_none() {
        tokio::time::sleep(PROBE_AFTER).await;
    }
    let mut first = true;
    let mut offered = offer.peers.clone();
    let mut offered_onions = offer.onions.clone();
    let mut observed: Option<tokio::time::Instant> = None;
    let mut starved_since: Option<tokio::time::Instant> = None;
    // peer_info fails once the node stops.
    while let Ok(mut info) = requester.peer_info().await {
        if book.own_node.is_some() {
            // A dial in progress also appears in Kyoto's table. Count the endpoint only
            // after the peer has announced the services this scan requires.
            info.retain(|(_, flags)| {
                flags.has(ServiceFlags::NETWORK | ServiceFlags::COMPACT_FILTERS)
            });
        }
        let now = tokio::time::Instant::now();
        let (fed, serving) = filter_peers(&info);
        if filters {
            book.set_fed(offer.node, fed);
        }
        // Kyoto drops every peer that serves no filters, and once the peers it was given
        // are gone it dials random addresses, most of which serve none: a node left with
        // no filter peer gets more of the book's, and through a proxy more onion ones
        // (the book has none without one).
        if book.own_node.is_none() && starved(&mut starved_since, fed, now) {
            let more = book.more_filter_peers(offer.node, &offered, MORE_PEERS);
            let onions = if offer.proxied {
                book.more_onions(&offered_onions, MORE_ONIONS)
            } else {
                Vec::new()
            };
            if !more.is_empty() || !onions.is_empty() {
                tracing::info!(target: crate::logs::SAFE,
                    "un nodo sin peers de filtros desde hace {} s; le doy {} de la libreta y {} .onion",
                    STARVED_AFTER.as_secs(), more.len(), onions.len()
                );
            }
            for ip in &more {
                let _ = requester.add_peer(TrustedPeer::from_ip(*ip));
            }
            for onion in &onions {
                let _ = requester.add_peer(onion_peer(*onion));
            }
            offered.extend(more);
            offered_onions.extend(onions);
        }
        book.set_connected(
            offer.node,
            &info
                .iter()
                .map(|(addr, _)| addr.clone())
                .collect::<Vec<_>>(),
        );
        let connected: Vec<IpAddr> = info
            .into_iter()
            .filter_map(|(addr, _)| ip_of(addr))
            .collect();
        if observed.is_none_or(|at| now.duration_since(at) >= OBSERVE_EVERY) {
            if first {
                let missed: Vec<IpAddr> = offer
                    .probed
                    .iter()
                    .filter(|ip| !connected.contains(ip))
                    .copied()
                    .collect();
                book.missed(&missed);
                first = false;
            }
            book.observe(offer.node, &connected);
            book.serves_filters(&serving);
            observed = Some(now);
        }
        tokio::time::sleep(CHECK_EVERY).await;
    }
    book.release(offer.node);
}

/// Whether a node has gone `STARVED_AFTER` with no filter peer since `since`, the first check
/// without one. Once it has, the wait starts again, so it gets more peers at most once each
/// `STARVED_AFTER`.
fn starved(
    since: &mut Option<tokio::time::Instant>,
    has_filter_peers: bool,
    now: tokio::time::Instant,
) -> bool {
    if has_filter_peers {
        *since = None;
        return false;
    }
    if now.duration_since(*since.get_or_insert(now)) < STARVED_AFTER {
        return false;
    }
    *since = Some(now);
    true
}

/// Whether any of a node's peers (`peer_info`) serves filters, onion ones included.
pub fn has_filter_peer(info: &[(AddrV2, ServiceFlags)]) -> bool {
    filter_peers(info).0
}

/// Whether any peer serves filters, onion ones included, and the IPs of those that do: the
/// book keeps IPs only.
fn filter_peers(info: &[(AddrV2, ServiceFlags)]) -> (bool, Vec<IpAddr>) {
    let serving = info
        .iter()
        .filter(|(_, services)| services.has(ServiceFlags::COMPACT_FILTERS));
    let fed = serving.clone().next().is_some();
    (
        fed,
        serving
            .filter_map(|(addr, _)| ip_of(addr.clone()))
            .collect(),
    )
}

fn ip_of(addr: AddrV2) -> Option<IpAddr> {
    match addr {
        AddrV2::Ipv4(ip) => Some(IpAddr::V4(ip)),
        // An IPv4 peer reported as IPv4-mapped IPv6 is stored as IPv4, once.
        AddrV2::Ipv6(ip) => Some(IpAddr::V6(ip).to_canonical()),
        _ => None,
    }
}

/// The /16 of an IPv4 address or the /32 of an IPv6 one, as Core groups peers
/// without an asmap.
fn net_group(ip: &IpAddr) -> Vec<u8> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => vec![4, v4.octets()[0], v4.octets()[1]],
        IpAddr::V6(v6) => [&[6u8][..], &v6.octets()[..4]].concat(),
    }
}

fn parse_line(line: &str, now: u64) -> Option<(IpAddr, Entry)> {
    let mut parts = line.split_whitespace();
    let ip = parts.next()?.parse().ok()?;
    let entry = match (parts.next(), parts.next()) {
        (None, _) => Entry {
            last_seen: now,
            failures: 0,
            speed: None,
            filters: false,
        },
        (Some(seen), Some(failures)) => {
            let (speed, filters) = match parts.next() {
                Some("cbf") => (None, true),
                Some(speed) => (Some(speed.parse().ok()?), true),
                None => (None, false),
            };
            Entry {
                last_seen: seen.parse().ok()?,
                failures: failures.parse().ok()?,
                speed,
                filters,
            }
        }
        (Some(_), None) => return None,
    };
    Some((ip, entry))
}

fn write_atomically(path: &Path, text: &str) -> Result<()> {
    // Write a sibling file and rename it, so a crash never leaves half a book.
    let tmp = path.with_extension("txt.tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_vpn_kyoto_uses_the_guard_for_automatic_peers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let network = Network::Regtest;
        let guard = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let book = PeerBook::open(None, ips(&["127.0.0.1"]));
        let (node, client) = book
            .configure_route(
                bip157::Builder::new(network)
                    .headers_only_sync()
                    .required_peers(1),
                None,
                network,
                &book.offer(1),
                Some(guard.local_addr().unwrap()),
            )
            .build();
        let running = tokio::spawn(node.run());
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut client, _) = guard.accept().await.unwrap();
            let mut hello = [0; 3];
            client.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello, [5, 1, 0]);
            client.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 8];
            client.read_exact(&mut request).await.unwrap();
            assert_eq!(request, [5, 1, 0, 1, 127, 0, 0, 1]);
            assert_eq!(client.read_u16().await.unwrap(), 18444);
        })
        .await
        .unwrap();
        let _ = client.requester.shutdown();
        running.abort();
    }

    #[tokio::test]
    async fn restricted_node_only_retries_the_selected_address_and_port() {
        use std::net::SocketAddr;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let network = Network::Regtest;
        let target: SocketAddr = "127.0.0.1:29319".parse().unwrap();
        let book = PeerBook::restricted(crate::own_node::OwnNode {
            host: target.ip().to_string(),
            port: target.port(),
        });
        let mut offer = PeerBook::open(None, ips(&["127.0.0.2"])).offer(2);
        offer.through_proxy(vec![([7; 32], 18444)]);
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let builder = book.configure(
            bip157::Builder::new(network),
            Some(proxy.local_addr().unwrap()),
            network,
            &offer,
        );
        let (node, client) = builder.build();
        let running = tokio::spawn(node.run());

        tokio::time::timeout(Duration::from_secs(12), async {
            // The first tunnel opens and drops. On the following attempts the proxy
            // reports connection refused. It never forwards traffic to a real peer.
            for reply in [0, 5, 5] {
                let (mut stream, _) = proxy.accept().await.unwrap();
                let mut greeting = [0; 3];
                stream.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                stream.write_all(&[5, 0]).await.unwrap();
                let mut header = [0; 4];
                stream.read_exact(&mut header).await.unwrap();
                assert_eq!(
                    header,
                    [5, 1, 0, 1],
                    "expected SOCKS CONNECT to the selected IPv4 node"
                );
                let mut ip = [0; 4];
                stream.read_exact(&mut ip).await.unwrap();
                let port = stream.read_u16().await.unwrap();
                assert_eq!(SocketAddr::from((ip, port)), target);
                stream
                    .write_all(&[5, reply, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
            }
        })
        .await
        .expect("the restricted node must reconnect after disconnect and refusal");

        client.requester.shutdown().unwrap();
        tokio::time::timeout(Duration::from_secs(2), running)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Scratch {
            let dir =
                std::env::temp_dir().join(format!("nido-peers-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Scratch(dir)
        }

        fn path(&self) -> PathBuf {
            path_for(&self.0, Network::Bitcoin)
        }

        fn book(&self, configured: &[&str]) -> PeerBook {
            PeerBook::open(Some(self.path()), ips(configured))
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn addrs(v: &[&str]) -> Vec<AddrV2> {
        ips(v)
            .into_iter()
            .map(|ip| match ip {
                IpAddr::V4(v4) => AddrV2::Ipv4(v4),
                IpAddr::V6(v6) => AddrV2::Ipv6(v6),
            })
            .collect()
    }

    fn ips(v: &[&str]) -> Vec<IpAddr> {
        v.iter().map(|s| s.parse().unwrap()).collect()
    }

    fn sorted(mut v: Vec<IpAddr>) -> Vec<IpAddr> {
        v.sort();
        v
    }

    /// Every peer the book would ever sample, taking one per offer until none is left.
    fn all_sampled(book: &PeerBook) -> Vec<IpAddr> {
        let mut out = Vec::new();
        loop {
            let offer = book.offer(1);
            match offer.peers.first() {
                Some(ip) if !out.contains(ip) && !book.configured.contains(ip) => out.push(*ip),
                // Each offer keeps its peer busy, so the next prefers another.
                _ => return sorted(out),
            }
        }
    }

    #[test]
    fn kyoto_tries_the_first_peer_first() {
        // Kyoto takes its configured peers with Vec::pop, last added first.
        let mut whitelist = kyoto_order(&ips(&["1.1.1.1", "2.2.2.2", "3.3.3.3"]));
        let tried: Vec<IpAddr> = std::iter::from_fn(|| whitelist.pop()).collect();
        assert_eq!(tried, ips(&["1.1.1.1", "2.2.2.2", "3.3.3.3"]));
    }

    #[test]
    fn observed_peers_are_saved_and_load_back() {
        let dir = Scratch::new("roundtrip");
        let book = dir.book(&[]);
        let offer = book.offer(3);
        book.observe(offer.node, &ips(&["1.2.3.4", "2001:db8::1", "5.6.7.8"]));
        let again = dir.book(&[]);
        assert_eq!(again.len(), 3);
        assert_eq!(
            all_sampled(&again),
            sorted(ips(&["1.2.3.4", "2001:db8::1", "5.6.7.8"]))
        );
    }

    #[test]
    fn connected_counts_each_peer_once_until_its_node_stops() {
        let dir = Scratch::new("connected");
        let book = dir.book(&["9.9.9.9"]);
        let a = book.offer(2);
        let b = book.offer(2);
        // Offered peers do not count until a node reports it is connected to them.
        assert_eq!(book.connected(), 0);
        book.set_connected(a.node, &addrs(&["9.9.9.9", "1.2.3.4"]));
        let onion = AddrV2::TorV3([7; 32]);
        let mapped = AddrV2::Ipv6("::ffff:9.9.9.9".parse().unwrap());
        book.set_connected(
            b.node,
            &[addrs(&["5.6.7.8"]), vec![onion.clone(), mapped]].concat(),
        );
        assert_eq!(
            book.connected(),
            4,
            "an onion peer counts, an IPv4-mapped one is the same peer"
        );
        book.observe(a.node, &ips(&["9.9.9.9", "1.2.3.4"]));
        assert_eq!(book.known(), 1);
        book.release(a.node);
        assert_eq!(book.connected(), 3);
    }

    #[test]
    fn an_onion_peer_that_serves_filters_counts_as_one() {
        let filters = ServiceFlags::NETWORK | ServiceFlags::COMPACT_FILTERS;
        let onion = (AddrV2::TorV3([7; 32]), filters);
        let plain = (
            AddrV2::Ipv4("5.6.7.8".parse().unwrap()),
            ServiceFlags::NETWORK,
        );
        let served = (AddrV2::Ipv4("1.2.3.4".parse().unwrap()), filters);
        assert_eq!(
            filter_peers(&[onion.clone(), plain.clone()]),
            (true, vec![]),
            "fed by an onion: not starved"
        );
        assert_eq!(filter_peers(std::slice::from_ref(&plain)), (false, vec![]));
        assert_eq!(
            filter_peers(&[onion, plain, served]),
            (true, ips(&["1.2.3.4"])),
            "the book keeps IPs"
        );
    }

    #[test]
    fn onion_peers_from_gossip_are_kept_once_and_offered_once_per_node() {
        let dir = Scratch::new("onions");
        let book = dir.book(&[]);
        let (a, b) = (([7; 32], 8333), ([8; 32], 8333));
        book.add_onions(&[a, b]);
        book.add_onions(&[a]);
        assert_eq!(book.onions(), 2);
        let mut first = book.more_onions(&[], 4);
        first.sort();
        assert_eq!(first, vec![a, b]);
        assert_eq!(
            book.more_onions(&[a], 4),
            vec![b],
            "none offered twice to a node"
        );
        assert_eq!(
            dir.book(&[]).onions(),
            0,
            "kept in memory only: the file holds IPs"
        );
    }

    #[test]
    fn through_a_proxy_onion_peers_go_first_and_the_first_ip_is_not_judged() {
        let dir = Scratch::new("proxied");
        let book = dir.book(&[]);
        book.observe(book.offer(1).node, &ips(&["1.2.3.4"]));
        book.serves_filters(&ips(&["1.2.3.4"]));
        let mut offer = book.offer_filter_peers(1);
        offer.through_proxy(vec![([7; 32], 8333)]);
        assert_eq!(offer.onions, vec![([7; 32], 8333)]);
        assert!(
            offer.probed.is_empty(),
            "Kyoto dials the onion first, so the IP missing says nothing"
        );
        let mut plain = book.offer_filter_peers(1);
        plain.through_proxy(Vec::new());
        assert_eq!(
            plain.probed,
            ips(&["1.2.3.4"]),
            "no onion yet: the IP is dialed first as before"
        );
    }

    #[test]
    fn the_book_is_searching_while_a_filter_node_has_no_filter_peer() {
        let dir = Scratch::new("searching");
        let book = dir.book(&[]);
        assert!(!book.searching(), "no node yet");
        let (a, b) = (book.offer(1).node, book.offer(1).node);
        book.set_fed(a, true);
        assert!(!book.searching());
        book.set_fed(b, false);
        assert!(book.searching());
        book.release(b);
        assert!(!book.searching(), "a node that stopped no longer counts");
    }

    #[test]
    fn a_file_from_an_earlier_version_still_loads() {
        // One IP per line, as peer_store wrote it; bad lines are skipped.
        let dir = Scratch::new("old");
        std::fs::write(dir.path(), "1.2.3.4\nnot an ip\n\n 5.6.7.8 \n").unwrap();
        let book = dir.book(&[]);
        assert_eq!(all_sampled(&book), ips(&["1.2.3.4", "5.6.7.8"]));
        // Loaded peers count as seen now, so the next save keeps them.
        book.observe(book.offer(1).node, &[]);
        assert_eq!(dir.book(&[]).len(), 2);
    }

    #[test]
    fn peers_are_dropped_by_cores_rules() {
        let dir = Scratch::new("terrible");
        let now = unix_now();
        let text = format!(
            "1.0.0.1 {} 0\n1.1.0.1 {} 0\n1.2.0.1 {} 10\n1.3.0.1 {} 10\n1.4.0.1 {} 9\n",
            now - 31 * DAY, // not seen in 30 days: dropped
            now - 29 * DAY, // kept
            now - 8 * DAY,  // 10 failures and not seen in 7 days: dropped
            now - DAY,      // 10 failures but seen recently: kept
            now - 8 * DAY,  // 9 failures: kept, until one more
        );
        std::fs::write(dir.path(), text).unwrap();
        let book = dir.book(&[]);
        assert_eq!(all_sampled(&book), ips(&["1.1.0.1", "1.3.0.1", "1.4.0.1"]));
        book.missed(&ips(&["1.4.0.1"]));
        assert_eq!(all_sampled(&dir.book(&[])), ips(&["1.1.0.1", "1.3.0.1"]));
    }

    #[test]
    fn a_connection_clears_the_failures() {
        let dir = Scratch::new("clear");
        std::fs::write(dir.path(), format!("1.4.0.1 {} 9\n", unix_now() - 8 * DAY)).unwrap();
        let book = dir.book(&[]);
        book.observe(book.offer(1).node, &ips(&["1.4.0.1"]));
        book.missed(&ips(&["1.4.0.1"]));
        assert_eq!(dir.book(&[]).len(), 1);
    }

    #[test]
    fn the_book_keeps_at_most_max_entries_most_recent_first() {
        let dir = Scratch::new("cap");
        let now = unix_now();
        let text: String = (0..MAX_ENTRIES + 10)
            .map(|i| format!("10.{}.{}.1 {} 0\n", i / 256, i % 256, now - i as u64))
            .collect();
        std::fs::write(dir.path(), text).unwrap();
        let book = dir.book(&[]);
        assert_eq!(book.len(), MAX_ENTRIES);
        book.observe(book.offer(1).node, &[]);
        let saved = std::fs::read_to_string(dir.path()).unwrap();
        assert_eq!(saved.lines().count(), MAX_ENTRIES);
        // The 10 oldest went.
        assert!(!saved.contains(&format!("10.1.{}.1 ", MAX_ENTRIES + 9 - 256)));
        assert!(saved.starts_with("10.0.0.1 "));
    }

    #[test]
    fn configured_peers_go_first_and_are_not_stored() {
        let dir = Scratch::new("configured");
        let book = dir.book(&["9.9.9.9", "8.8.8.8"]);
        let offer = book.offer(1);
        book.observe(offer.node, &ips(&["9.9.9.9", "1.2.3.4"]));
        let offer = book.offer(3);
        // add_peer order: Kyoto pops 9.9.9.9 first, then 8.8.8.8, then the sample.
        assert_eq!(offer.peers, ips(&["1.2.3.4", "8.8.8.8", "9.9.9.9"]));
        // Kyoto dials a configured peer first, so the sample cannot fail this offer.
        assert!(offer.probed.is_empty());
        assert_eq!(
            std::fs::read_to_string(dir.path()).unwrap().lines().count(),
            1
        );
    }

    #[test]
    fn a_sample_takes_one_peer_per_network_group() {
        let dir = Scratch::new("groups");
        let book = dir.book(&["7.7.0.1"]);
        let offer = book.offer(1);
        book.observe(
            offer.node,
            &ips(&[
                "1.1.0.1",
                "1.1.200.2",
                "2.2.0.1",
                "7.7.9.9",
                "2001:db8:1::1",
                "2001:db8:2::1",
                "3.3.0.1",
            ]),
        );
        book.release(offer.node);
        let sample: Vec<IpAddr> = book
            .offer(10)
            .peers
            .into_iter()
            .filter(|ip| *ip != ips(&["7.7.0.1"])[0])
            .collect();
        let groups: Vec<Vec<u8>> = sample.iter().map(net_group).collect();
        // 1.1/16 counts once, 7.7/16 is the configured peer's, the IPv6 pair share a /32.
        assert_eq!(sample.len(), 4, "{sample:?}");
        for (i, g) in groups.iter().enumerate() {
            assert!(!groups[..i].contains(g), "{sample:?}");
        }
        assert!(!sample.contains(&ips(&["7.7.9.9"])[0]));
    }

    #[test]
    fn each_node_prefers_peers_no_other_node_uses() {
        let dir = Scratch::new("in-use");
        let book = dir.book(&[]);
        let seed = book.offer(1);
        book.observe(seed.node, &ips(&["1.0.0.1", "2.0.0.1", "3.0.0.1"]));
        book.release(seed.node);
        let a = book.offer(1);
        let b = book.offer(1);
        let c = book.offer(1);
        let taken = sorted([&a, &b, &c].iter().flat_map(|o| o.peers.clone()).collect());
        assert_eq!(taken, ips(&["1.0.0.1", "2.0.0.1", "3.0.0.1"]));
        // Once a node stops, its peer is free again.
        book.release(a.node);
        assert_eq!(book.offer(1).peers, a.peers);
    }

    #[test]
    fn only_the_peer_kyoto_dials_first_can_fail_its_offer() {
        // While behind on headers Kyoto dials a single peer, so the rest of the sample
        // may sit untried for longer than the probe.
        let dir = Scratch::new("probed");
        let book = dir.book(&[]);
        let seed = book.offer(1);
        book.observe(seed.node, &ips(&["1.0.0.1", "2.0.0.1", "3.0.0.1"]));
        let offer = book.offer(3);
        assert_eq!(offer.peers.len(), 3);
        assert_eq!(offer.probed, vec![*offer.peers.last().unwrap()]);
    }

    #[test]
    fn a_peer_seen_in_the_future_is_dropped() {
        // Core's IsTerrible: more than 10 minutes ahead means a bad clock or a bad file.
        let dir = Scratch::new("future");
        let now = unix_now();
        std::fs::write(
            dir.path(),
            format!("1.0.0.1 {} 0\n2.0.0.1 {} 0\n", now + 11 * 60, now + 60),
        )
        .unwrap();
        assert_eq!(all_sampled(&dir.book(&[])), ips(&["2.0.0.1"]));
    }

    #[test]
    fn an_ipv4_mapped_peer_is_stored_as_ipv4() {
        let mapped = "::ffff:1.2.3.4".parse::<std::net::Ipv6Addr>().unwrap();
        assert_eq!(ip_of(AddrV2::Ipv6(mapped)), Some(ips(&["1.2.3.4"])[0]));
        let v6 = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap();
        assert_eq!(ip_of(AddrV2::Ipv6(v6)), Some(IpAddr::V6(v6)));
    }

    fn v4(s: &str) -> AddrV2 {
        AddrV2::Ipv4(s.parse().unwrap())
    }

    #[test]
    fn a_measured_speed_is_saved_and_loads_back() {
        let dir = Scratch::new("speed");
        let book = dir.book(&[]);
        book.record_speed(v4("1.2.3.4"), 2600);
        let saved = std::fs::read_to_string(dir.path()).unwrap();
        assert!(saved.starts_with("1.2.3.4 "), "{saved}");
        assert!(saved.trim_end().ends_with(" 0 2600"), "{saved}");
        assert_eq!(dir.book(&[]).speed(ips(&["1.2.3.4"])[0]), Some(2600));
    }

    #[test]
    fn a_peer_known_to_serve_filters_is_saved_and_loads_back() {
        let dir = Scratch::new("filters");
        let book = dir.book(&[]);
        book.serves_filters(&ips(&["1.2.3.4"]));
        let saved = std::fs::read_to_string(dir.path()).unwrap();
        assert!(saved.trim_end().ends_with(" 0 cbf"), "{saved}");
        assert_eq!(dir.book(&[]).filter_peers(), 1);
    }

    #[test]
    fn the_engine_is_offered_only_peers_that_serve_filters() {
        let dir = Scratch::new("filters-offer");
        let book = dir.book(&[]);
        let seed = book.offer(1);
        book.observe(seed.node, &ips(&["1.0.0.1", "2.0.0.1", "3.0.0.1"]));
        book.release(seed.node);
        book.serves_filters(&ips(&["2.0.0.1"]));
        // A measured speed means the peer served filters.
        book.record_speed(v4("3.0.0.1"), 900);
        assert_eq!(
            sorted(book.offer_filter_peers(5).peers),
            ips(&["2.0.0.1", "3.0.0.1"])
        );
        // The header node may use any peer.
        book.release(1);
        assert_eq!(all_sampled(&book), ips(&["1.0.0.1", "2.0.0.1", "3.0.0.1"]));
    }

    #[test]
    fn offers_start_with_the_fastest_known_peers_and_end_with_the_slow_ones() {
        let dir = Scratch::new("fastest");
        let book = dir.book(&[]);
        let seed = book.offer(1);
        book.observe(
            seed.node,
            &ips(&["1.0.0.1", "2.0.0.1", "3.0.0.1", "4.0.0.1"]),
        );
        book.release(seed.node);
        book.record_speed(v4("1.0.0.1"), 40);
        book.record_speed(v4("2.0.0.1"), 2600);
        book.record_speed(v4("3.0.0.1"), 900);
        // 4.0.0.1 was never measured: it goes before the slow peer.
        let offer = book.offer(4);
        let tried: Vec<IpAddr> = offer.peers.into_iter().rev().collect();
        assert_eq!(tried, ips(&["2.0.0.1", "3.0.0.1", "4.0.0.1", "1.0.0.1"]));
    }

    #[test]
    fn a_node_is_starved_after_a_minute_with_no_filter_peer_then_again_a_minute_later() {
        let t0 = tokio::time::Instant::now();
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        let mut since = None;
        assert!(!starved(&mut since, false, at(0)), "the wait starts");
        assert!(!starved(&mut since, false, at(45)));
        assert!(starved(&mut since, false, at(60)), "a minute with none");
        assert!(!starved(&mut since, false, at(75)), "the wait starts again");
        assert!(starved(&mut since, false, at(120)));
        // A filter peer resets the wait.
        assert!(!starved(&mut since, true, at(130)));
        assert!(!starved(&mut since, false, at(135)));
        assert!(!starved(&mut since, false, at(190)));
        assert!(starved(&mut since, false, at(195)));
    }

    #[test]
    fn a_node_short_of_filter_peers_gets_ones_it_was_not_offered() {
        let dir = Scratch::new("more");
        let book = dir.book(&[]);
        let seed = book.offer(1);
        let all = ips(&["1.0.0.1", "2.0.0.1", "3.0.0.1", "4.0.0.1", "5.0.0.1"]);
        book.observe(seed.node, &all);
        book.release(seed.node);
        // 5.0.0.1 serves no filters.
        book.serves_filters(&all[..4]);
        let offer = book.offer_filter_peers(2);
        let more = book.more_filter_peers(offer.node, &offer.peers, 8);
        let mut both = [offer.peers.clone(), more.clone()].concat();
        both.sort();
        assert_eq!(both, all[..4].to_vec());
        // Nothing is left to give it.
        assert!(book.more_filter_peers(offer.node, &both, 8).is_empty());
    }

    #[test]
    fn an_empty_book_offers_only_the_configured_peers() {
        let book = PeerBook::open(None, ips(&["9.9.9.9"]));
        let offer = book.offer(3);
        assert_eq!(offer.peers, ips(&["9.9.9.9"]));
        assert!(offer.probed.is_empty());
    }
}
