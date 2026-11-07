//! Find peers that serve compact filters (BIP157) before the wallet engine needs them.
//!
//! Most addresses on the network serve no filters, and a Kyoto node that runs out of known
//! filter peers spends minutes dialing random ones. While the headers sync, Nido asks the DNS
//! seeds for addresses that announce filters, opens a version handshake with each, and saves
//! the ones that really announce them in the peer book.
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bdk_wallet::bitcoin::consensus::{deserialize_partial, serialize};
use bdk_wallet::bitcoin::p2p::address::Address;
use bdk_wallet::bitcoin::p2p::message::{NetworkMessage, RawNetworkMessage};
use bdk_wallet::bitcoin::p2p::message_network::VersionMessage;
use bdk_wallet::bitcoin::p2p::{Magic, ServiceFlags};
use bdk_wallet::bitcoin::Network;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::peer_book::PeerBook;

/// Stop probing once the book holds this many filter peers.
pub const TARGET: usize = 32;
/// Handshakes in flight at once.
const PARALLEL: usize = 16;
/// Time for the TCP connection and for the peer's version message, each.
const STEP_TIMEOUT: Duration = Duration::from_secs(4);
// A version message is a few hundred bytes; anything bigger is not one.
const MAX_PAYLOAD: usize = 4_096;
// Header of a P2P message: magic, command, payload length, checksum.
const HEADER_LEN: usize = 24;
/// Seeds that answer `x49.<seed>` with peers announcing NETWORK, WITNESS and
/// COMPACT_FILTERS (0x49).
const MAINNET_SEEDS: &[&str] = &[
    "seed.bitcoin.sipa.be",
    "dnsseed.bluematt.me",
    "seed.btc.petertodd.net",
    "seed.bitcoin.sprovoost.nl",
    "dnsseed.emzy.de",
    "seed.bitcoin.wiz.biz",
    "seed.mainnet.achownodes.xyz",
];

/// Fill `book` with filter peers from the DNS seeds, up to `TARGET`. Only mainnet has
/// seeds that filter by service.
pub async fn discover(book: Arc<PeerBook>, network: Network) {
    if network != Network::Bitcoin || book.filter_peers() >= TARGET {
        return;
    }
    let candidates = seed_candidates(MAINNET_SEEDS).await;
    let total = candidates.len();
    tracing::info!(target: crate::logs::SAFE, "sondeo de peers con filtros: {total} candidatas de las semillas DNS");
    let found = probe_into(&book, candidates, network, TARGET).await;
    tracing::info!(target: crate::logs::SAFE, 
        "sondeo de peers con filtros: {found} de {total} candidatas verificadas ({} en la libreta)",
        book.filter_peers()
    );
}

// Addresses the seeds give for peers announcing filters, without repeats.
async fn seed_candidates(seeds: &[&str]) -> Vec<SocketAddr> {
    let mut lookups = JoinSet::new();
    for seed in seeds {
        let host = format!("x49.{seed}");
        lookups.spawn(async move {
            let lookup = tokio::net::lookup_host((host, 8333));
            match tokio::time::timeout(STEP_TIMEOUT, lookup).await {
                Ok(Ok(addrs)) => addrs.collect::<Vec<_>>(),
                _ => Vec::new(),
            }
        });
    }
    let mut out: Vec<SocketAddr> = Vec::new();
    while let Some(result) = lookups.join_next().await {
        for addr in result.unwrap_or_default() {
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

// Probe `candidates`, PARALLEL at a time, and save the filter peers in `book` until it
// holds `target` of them. Returns how many were verified.
async fn probe_into(book: &PeerBook, candidates: Vec<SocketAddr>, network: Network, target: usize) -> usize {
    let mut pending = candidates.into_iter();
    let mut running = JoinSet::new();
    let mut found = 0;
    loop {
        while running.len() < PARALLEL && book.filter_peers() < target {
            let Some(addr) = pending.next() else { break };
            running.spawn(async move { (addr, serves_filters(addr, network).await) });
        }
        let Some(done) = running.join_next().await else { break };
        if let Ok((addr, true)) = done {
            book.serves_filters(&[addr.ip()]);
            found += 1;
        }
    }
    found
}

/// Does the peer at `addr` announce compact filters in its version message?
pub async fn serves_filters(addr: SocketAddr, network: Network) -> bool {
    match version_of(addr, network).await {
        Some(version) => version.services.has(ServiceFlags::COMPACT_FILTERS),
        None => false,
    }
}

// Open a connection, send our version and read the peer's.
async fn version_of(addr: SocketAddr, network: Network) -> Option<VersionMessage> {
    let mut stream = tokio::time::timeout(STEP_TIMEOUT, TcpStream::connect(addr)).await.ok()?.ok()?;
    let magic = Magic::from(network);
    let ours = RawNetworkMessage::new(magic, NetworkMessage::Version(our_version(addr)));
    stream.write_all(&serialize(&ours)).await.ok()?;
    tokio::time::timeout(STEP_TIMEOUT, read_version(&mut stream, magic)).await.ok()?
}

fn our_version(peer: SocketAddr) -> VersionMessage {
    let unspecified = SocketAddr::new(IpAddr::from([0, 0, 0, 0]), 0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut version = VersionMessage::new(
        ServiceFlags::NONE,
        now,
        Address::new(&peer, ServiceFlags::NONE),
        Address::new(&unspecified, ServiceFlags::NONE),
        rand_nonce(),
        "/nido:0.1/".to_string(),
        0,
    );
    version.relay = false;
    version
}

// The first message of a peer is its version.
async fn read_version(stream: &mut TcpStream, magic: Magic) -> Option<VersionMessage> {
    let mut header = [0u8; HEADER_LEN];
    stream.read_exact(&mut header).await.ok()?;
    let len = u32::from_le_bytes(header[16..20].try_into().ok()?) as usize;
    if len > MAX_PAYLOAD {
        return None;
    }
    let mut message = header.to_vec();
    message.resize(HEADER_LEN + len, 0);
    stream.read_exact(&mut message[HEADER_LEN..]).await.ok()?;
    let (raw, _) = deserialize_partial::<RawNetworkMessage>(&message).ok()?;
    if *raw.magic() != magic {
        return None;
    }
    match raw.payload() {
        NetworkMessage::Version(version) => Some(version.clone()),
        _ => None,
    }
}

fn rand_nonce() -> u64 {
    use std::hash::{BuildHasher, RandomState};
    RandomState::new().hash_one(std::time::Instant::now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    // A peer on localhost that answers any connection with a version announcing `services`,
    // or stays silent with `None`.
    async fn fake_peer(services: Option<ServiceFlags>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let Some(services) = services else {
                    // Hold the connection open without a word.
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        while stream.read(&mut buf).await.map(|n| n > 0).unwrap_or(false) {}
                    });
                    continue;
                };
                let mut version = our_version(addr);
                version.services = services;
                let raw = RawNetworkMessage::new(Magic::from(Network::Bitcoin), NetworkMessage::Version(version));
                let _ = stream.write_all(&serialize(&raw)).await;
                // Keep reading until the prober hangs up, as a real peer: closing with its
                // version still unread makes Windows reset the connection, and the reset
                // can discard our reply before the prober reads it.
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while stream.read(&mut buf).await.map(|n| n > 0).unwrap_or(false) {}
                });
            }
        });
        addr
    }

    fn filters() -> ServiceFlags {
        ServiceFlags::NETWORK | ServiceFlags::WITNESS | ServiceFlags::COMPACT_FILTERS
    }

    #[tokio::test]
    async fn a_peer_announcing_compact_filters_serves_them() {
        assert!(serves_filters(fake_peer(Some(filters())).await, Network::Bitcoin).await);
    }

    #[tokio::test]
    async fn a_peer_without_compact_filters_does_not_serve_them() {
        let addr = fake_peer(Some(ServiceFlags::NETWORK | ServiceFlags::WITNESS)).await;
        assert!(!serves_filters(addr, Network::Bitcoin).await);
    }

    #[tokio::test]
    async fn a_silent_peer_fails_the_probe_in_time() {
        let addr = fake_peer(None).await;
        let probe = tokio::time::timeout(STEP_TIMEOUT * 2, serves_filters(addr, Network::Bitcoin));
        assert_eq!(probe.await, Ok(false));
    }

    #[tokio::test]
    async fn a_peer_of_another_network_does_not_count() {
        assert!(!serves_filters(fake_peer(Some(filters())).await, Network::Testnet).await);
    }

    #[tokio::test]
    async fn verified_peers_go_to_the_book_until_the_target() {
        let book = PeerBook::open(None, Vec::new());
        let mut candidates = Vec::new();
        for _ in 0..3 {
            candidates.push(fake_peer(Some(ServiceFlags::NETWORK)).await);
            candidates.push(fake_peer(Some(filters())).await);
        }
        // Every fake peer is 127.0.0.1, so the book holds one entry however many verify.
        assert!(probe_into(&book, candidates, Network::Bitcoin, 1).await >= 1);
        assert_eq!(book.filter_peers(), 1);
    }
}
