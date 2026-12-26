//! Find peers that serve compact filters (BIP157) before the wallet engine needs them.
//!
//! Most addresses on the network serve no filters, and a Kyoto node that runs out of known
//! filter peers spends minutes dialing random ones. While the headers sync, Nido asks the DNS
//! seeds for addresses that announce filters, opens a version handshake with each, and saves
//! the ones that really announce them in the peer book. Behind the user's SOCKS5 proxy the
//! seeds' DNS lookup would go around it, so Nido asks Core's onion peers for addresses
//! instead, and probes through the proxy.
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bdk_wallet::bitcoin::Network;
use bdk_wallet::bitcoin::consensus::{deserialize_partial, serialize};
use bdk_wallet::bitcoin::p2p::address::{AddrV2, AddrV2Message, Address};
use bdk_wallet::bitcoin::p2p::message::{NetworkMessage, RawNetworkMessage};
use bdk_wallet::bitcoin::p2p::message_network::VersionMessage;
use bdk_wallet::bitcoin::p2p::{Magic, ServiceFlags};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::peer_book::{Onion, PeerBook};
use crate::tor::Target;

/// Stop probing once the book holds this many filter peers.
pub const TARGET: usize = 32;
/// Handshakes in flight at once.
const PARALLEL: usize = 16;
/// Time for the TCP connection and for the peer's version message, each.
const STEP_TIMEOUT: Duration = Duration::from_secs(4);
/// The same through a proxy: Tor builds a circuit before it connects.
const PROXY_STEP_TIMEOUT: Duration = Duration::from_secs(30);
/// Onion peers asked for addresses behind a proxy.
const GOSSIP_PEERS: usize = 8;
// An addr message holds up to 1000 entries of about 30 bytes.
const MAX_ADDR_PAYLOAD: usize = 64 * 1_024;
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

/// Fill `book` with filter peers, up to `TARGET`: from the DNS seeds, or through `proxy`
/// from the gossip of onion peers, which also gives the onion peers that serve filters (kept
/// whatever the book holds: through Tor, IP peers often refuse the exit relay). Only mainnet
/// has seeds that filter by service.
pub async fn discover(book: Arc<PeerBook>, network: Network, proxy: Option<SocketAddr>) {
    if network != Network::Bitcoin || (proxy.is_none() && book.filter_peers() >= TARGET) {
        return;
    }
    let (candidates, source) = match proxy {
        None => (seed_candidates(MAINNET_SEEDS).await, "las semillas DNS"),
        Some(_) => {
            let found = gossip_candidates(network, proxy).await;
            book.add_onions(&found.onions);
            tracing::info!(target: crate::logs::SAFE, "{} nodos .onion con filtros en la libreta", book.onions());
            (found.ips, "nodos .onion")
        }
    };
    if book.filter_peers() >= TARGET {
        return;
    }
    let total = candidates.len();
    tracing::info!(target: crate::logs::SAFE, "sondeo de peers con filtros: {total} candidatas de {source}");
    let found = probe_into(&book, candidates, network, proxy, TARGET).await;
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
            #[cfg(target_os = "macos")]
            if crate::macos_vpn::required() {
                return crate::macos_vpn::resolve_seed(&host).await;
            }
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

/// The addresses a peer's gossip gives that announce filters.
#[derive(Debug, Default, PartialEq)]
struct Gossip {
    /// On the network's port: the book keeps IPs, and Kyoto dials that port.
    ips: Vec<SocketAddr>,
    /// Onion services, reached inside Tor with no exit relay, which often blocks peers.
    onions: Vec<Onion>,
}

// Ask GOSSIP_PEERS of Core's onion peers, at once, for addresses that announce filters.
async fn gossip_candidates(network: Network, proxy: Option<SocketAddr>) -> Gossip {
    let mut asks = JoinSet::new();
    for peer in crate::tor::pick(crate::tor::onion_names(network), GOSSIP_PEERS) {
        asks.spawn(gossip(peer, network, proxy));
    }
    let mut out = Gossip::default();
    while let Some(result) = asks.join_next().await {
        let found = result.unwrap_or_default();
        for addr in found.ips {
            if !out.ips.contains(&addr) {
                out.ips.push(addr);
            }
        }
        for onion in found.onions {
            if !out.onions.contains(&onion) {
                out.onions.push(onion);
            }
        }
    }
    out.ips = crate::tor::pick(out.ips, usize::MAX);
    out
}

// Complete the handshake with `peer`, asking for addresses in addrv2 (the only format that
// carries onion ones), send getaddr and keep the addresses of its answer that announce filters.
async fn gossip(peer: Target, network: Network, proxy: Option<SocketAddr>) -> Gossip {
    let ask = async {
        let mut stream = dial(&peer, proxy).await?;
        let magic = Magic::from(network);
        let send = |m: NetworkMessage| serialize(&RawNetworkMessage::new(magic, m));
        stream
            .write_all(&send(NetworkMessage::Version(our_version(peer_addr(
                &peer,
            )))))
            .await
            .ok()?;
        let mut asked = false;
        loop {
            let Some(message) = read_message(&mut stream, magic, MAX_ADDR_PAYLOAD).await? else {
                continue;
            };
            match message {
                // BIP155: sendaddrv2 goes before the verack, or the peer ignores it.
                NetworkMessage::Version(_) => {
                    let reply = [
                        send(NetworkMessage::SendAddrV2),
                        send(NetworkMessage::Verack),
                    ]
                    .concat();
                    stream.write_all(&reply).await.ok()?
                }
                NetworkMessage::Verack if !asked => {
                    asked = true;
                    stream
                        .write_all(&send(NetworkMessage::GetAddr))
                        .await
                        .ok()?
                }
                NetworkMessage::Ping(nonce) => stream
                    .write_all(&send(NetworkMessage::Pong(nonce)))
                    .await
                    .ok()?,
                // A single entry is the peer announcing itself, not the answer.
                NetworkMessage::Addr(list) if list.len() > 1 => {
                    return Some(
                        list.into_iter()
                            .filter_map(|(_, a)| v2_of(a))
                            .collect::<Vec<_>>(),
                    );
                }
                NetworkMessage::AddrV2(list) if list.len() > 1 => return Some(list),
                _ => {}
            }
        }
    };
    let port = crate::tor_p2p::p2p_port(network);
    let list = tokio::time::timeout(step_timeout(proxy) * 4, ask)
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let mut out = Gossip::default();
    let serving =
        |s: ServiceFlags| s.has(ServiceFlags::COMPACT_FILTERS) && s.has(ServiceFlags::WITNESS);
    for entry in list.into_iter().filter(|e| serving(e.services)) {
        match entry.addr {
            AddrV2::TorV3(key) => out.onions.push((key, entry.port)),
            _ => match entry.socket_addr() {
                Ok(addr) if addr.port() == port => out.ips.push(addr),
                _ => {}
            },
        }
    }
    out
}

// An addr (v1) entry in the addrv2 shape, for a peer that ignored sendaddrv2.
fn v2_of(entry: Address) -> Option<AddrV2Message> {
    let addr = entry.socket_addr().ok()?;
    let ip = match addr.ip() {
        IpAddr::V4(v4) => AddrV2::Ipv4(v4),
        IpAddr::V6(v6) => AddrV2::Ipv6(v6),
    };
    Some(AddrV2Message {
        time: 0,
        services: entry.services,
        addr: ip,
        port: addr.port(),
    })
}

fn step_timeout(proxy: Option<SocketAddr>) -> Duration {
    if proxy.is_some() {
        PROXY_STEP_TIMEOUT
    } else {
        STEP_TIMEOUT
    }
}

fn peer_addr(peer: &Target) -> SocketAddr {
    match peer {
        Target::Ip(addr) => *addr,
        Target::Name(..) => SocketAddr::new(IpAddr::from([0, 0, 0, 0]), 0),
    }
}

// Connect directly or let the SOCKS5 proxy resolve the destination.
async fn dial(peer: &Target, proxy: Option<SocketAddr>) -> Option<TcpStream> {
    #[cfg(target_os = "macos")]
    let proxy = proxy.or_else(|| crate::macos_vpn::peer_proxy(peer));
    let connect = async {
        match (proxy, peer) {
            (None, Target::Ip(addr)) => TcpStream::connect(addr).await.ok(),
            (None, Target::Name(name, port)) => {
                TcpStream::connect((name.as_str(), *port)).await.ok()
            }
            (Some(proxy), peer) => {
                let mut stream = TcpStream::connect(proxy).await.ok()?;
                crate::tor_p2p::socks_connect(&mut stream, peer)
                    .await
                    .ok()?;
                Some(stream)
            }
        }
    };
    tokio::time::timeout(step_timeout(proxy), connect)
        .await
        .ok()?
}

// Probe `candidates`, PARALLEL at a time, and save the filter peers in `book` until it
// holds `target` of them. Returns how many were verified.
async fn probe_into(
    book: &PeerBook,
    candidates: Vec<SocketAddr>,
    network: Network,
    proxy: Option<SocketAddr>,
    target: usize,
) -> usize {
    let mut pending = candidates.into_iter();
    let mut running = JoinSet::new();
    let mut found = 0;
    loop {
        while running.len() < PARALLEL && book.filter_peers() < target {
            let Some(addr) = pending.next() else { break };
            running.spawn(async move { (addr, announces_filters(addr, network, proxy).await) });
        }
        let Some(done) = running.join_next().await else {
            break;
        };
        if let Ok((addr, true)) = done {
            book.serves_filters(&[addr.ip()]);
            found += 1;
        }
    }
    found
}

/// Does the peer at `addr` announce compact filters in its version message?
#[cfg(test)]
pub async fn serves_filters(addr: SocketAddr, network: Network) -> bool {
    announces_filters(addr, network, None).await
}

async fn announces_filters(addr: SocketAddr, network: Network, proxy: Option<SocketAddr>) -> bool {
    match version_of(addr, network, proxy).await {
        Some(version) => version.services.has(ServiceFlags::COMPACT_FILTERS),
        None => false,
    }
}

// Open a connection, send our version and read the peer's.
async fn version_of(
    addr: SocketAddr,
    network: Network,
    proxy: Option<SocketAddr>,
) -> Option<VersionMessage> {
    version_at(&Target::Ip(addr), network, proxy).await
}

pub async fn version_at(
    target: &Target,
    network: Network,
    proxy: Option<SocketAddr>,
) -> Option<VersionMessage> {
    let mut stream = dial(target, proxy).await?;
    let addr = peer_addr(target);
    let magic = Magic::from(network);
    let ours = RawNetworkMessage::new(magic, NetworkMessage::Version(our_version(addr)));
    stream.write_all(&serialize(&ours)).await.ok()?;
    match tokio::time::timeout(
        step_timeout(proxy),
        read_message(&mut stream, magic, MAX_PAYLOAD),
    )
    .await
    .ok()??
    {
        Some(NetworkMessage::Version(version)) => Some(version),
        _ => None,
    }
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

// The next message of a peer, if its payload is at most `max` bytes; `Some(None)` for one the
// library cannot parse (old peers still send `alert`), which is skipped, not fatal.
async fn read_message(
    stream: &mut TcpStream,
    magic: Magic,
    max: usize,
) -> Option<Option<NetworkMessage>> {
    let mut header = [0u8; HEADER_LEN];
    stream.read_exact(&mut header).await.ok()?;
    let len = u32::from_le_bytes(header[16..20].try_into().ok()?) as usize;
    if len > max {
        return None;
    }
    let mut message = header.to_vec();
    message.resize(HEADER_LEN + len, 0);
    stream.read_exact(&mut message[HEADER_LEN..]).await.ok()?;
    if header[..4] != magic.to_bytes() {
        return None;
    }
    match deserialize_partial::<RawNetworkMessage>(&message) {
        Ok((raw, _)) => Some(Some(raw.payload().clone())),
        Err(_) => Some(None),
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
                let raw = RawNetworkMessage::new(
                    Magic::from(Network::Bitcoin),
                    NetworkMessage::Version(version),
                );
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

    // A peer that completes the handshake and answers `getaddr` with `entries`.
    async fn gossiping_peer(entries: Vec<(SocketAddr, ServiceFlags)>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let magic = Magic::from(Network::Bitcoin);
            let send = |m: NetworkMessage| serialize(&RawNetworkMessage::new(magic, m));
            while let Some(Some(message)) = read_message(&mut stream, magic, MAX_ADDR_PAYLOAD).await
            {
                let reply = match message {
                    // Old peers still send `alert`, which the library does not parse.
                    NetworkMessage::Version(_) => [
                        send(NetworkMessage::Version(our_version(addr))),
                        unparsable_alert(magic),
                        send(NetworkMessage::Verack),
                    ]
                    .concat(),
                    NetworkMessage::GetAddr => {
                        let list = entries
                            .iter()
                            .map(|(a, s)| (0, Address::new(a, *s)))
                            .collect();
                        send(NetworkMessage::Addr(list))
                    }
                    _ => continue,
                };
                let _ = stream.write_all(&reply).await;
            }
        });
        addr
    }

    // An `alert` message whose payload the library rejects, framed with a valid checksum.
    fn unparsable_alert(magic: Magic) -> Vec<u8> {
        use bdk_wallet::bitcoin::hashes::{Hash, sha256d};
        let payload = [1u8, 2, 3];
        let mut out = magic.to_bytes().to_vec();
        let mut command = [0u8; 12];
        command[..5].copy_from_slice(b"alert");
        out.extend(command);
        out.extend((payload.len() as u32).to_le_bytes());
        out.extend(&sha256d::Hash::hash(&payload).to_byte_array()[..4]);
        out.extend(payload);
        out
    }

    // A SOCKS5 proxy without password that forwards to IP targets; counts the CONNECTs.
    async fn fake_proxy() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connects = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = connects.clone();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let count = count.clone();
                tokio::spawn(async move {
                    let mut greeting = [0u8; 3];
                    client.read_exact(&mut greeting).await.ok()?;
                    client.write_all(&[5, 0]).await.ok()?;
                    let mut head = [0u8; 4];
                    client.read_exact(&mut head).await.ok()?;
                    let mut ip = [0u8; 4];
                    let mut port = [0u8; 2];
                    client.read_exact(&mut ip).await.ok()?;
                    client.read_exact(&mut port).await.ok()?;
                    let target = SocketAddr::from((ip, u16::from_be_bytes(port)));
                    let mut upstream = TcpStream::connect(target).await.ok()?;
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    client
                        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                        .await
                        .ok()?;
                    tokio::io::copy_bidirectional(&mut client, &mut upstream)
                        .await
                        .ok()
                });
            }
        });
        (addr, connects)
    }

    #[tokio::test]
    async fn a_peer_s_gossip_gives_the_addresses_that_announce_filters() {
        let with: SocketAddr = "1.2.3.4:8333".parse().unwrap();
        let without: SocketAddr = "5.6.7.8:8333".parse().unwrap();
        let other_port: SocketAddr = "9.9.9.9:18333".parse().unwrap();
        let peer = gossiping_peer(vec![
            (with, filters()),
            (without, ServiceFlags::NETWORK),
            (other_port, filters()),
        ])
        .await;
        assert_eq!(
            gossip(Target::Ip(peer), Network::Bitcoin, None).await,
            Gossip {
                ips: vec![with],
                onions: vec![]
            }
        );
    }

    // A peer that answers `getaddr` in addrv2, as Core does once asked with `sendaddrv2`
    // before the verack; without it, the onion entries could not be sent at all.
    async fn addrv2_peer(entries: Vec<(AddrV2, u16, ServiceFlags)>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let magic = Magic::from(Network::Bitcoin);
            let send = |m: NetworkMessage| serialize(&RawNetworkMessage::new(magic, m));
            let mut v2 = false;
            while let Some(Some(message)) = read_message(&mut stream, magic, MAX_ADDR_PAYLOAD).await
            {
                let reply = match message {
                    NetworkMessage::Version(_) => [
                        send(NetworkMessage::Version(our_version(addr))),
                        send(NetworkMessage::Verack),
                    ]
                    .concat(),
                    NetworkMessage::SendAddrV2 => {
                        v2 = true;
                        continue;
                    }
                    NetworkMessage::GetAddr if v2 => {
                        let list = entries
                            .iter()
                            .map(|(a, port, services)| AddrV2Message {
                                time: 0,
                                services: *services,
                                addr: a.clone(),
                                port: *port,
                            })
                            .collect();
                        send(NetworkMessage::AddrV2(list))
                    }
                    _ => continue,
                };
                let _ = stream.write_all(&reply).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn a_peer_s_gossip_gives_the_onion_peers_that_announce_filters() {
        let ip = AddrV2::Ipv4("1.2.3.4".parse().unwrap());
        let peer = addrv2_peer(vec![
            (AddrV2::TorV3([7; 32]), 8333, filters()),
            (
                AddrV2::TorV3([8; 32]),
                8333,
                ServiceFlags::NETWORK | ServiceFlags::WITNESS,
            ),
            (ip, 8333, filters()),
        ])
        .await;
        let found = gossip(Target::Ip(peer), Network::Bitcoin, None).await;
        assert_eq!(
            found,
            Gossip {
                ips: vec!["1.2.3.4:8333".parse().unwrap()],
                onions: vec![([7; 32], 8333)]
            }
        );
    }

    #[tokio::test]
    async fn behind_a_proxy_the_probe_goes_through_it() {
        let (proxy, connects) = fake_proxy().await;
        let peer = fake_peer(Some(filters())).await;
        let book = PeerBook::open(None, Vec::new());
        assert_eq!(
            probe_into(&book, vec![peer], Network::Bitcoin, Some(proxy), 1).await,
            1
        );
        assert_eq!(connects.load(std::sync::atomic::Ordering::SeqCst), 1);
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
        assert!(probe_into(&book, candidates, Network::Bitcoin, None, 1).await >= 1);
        assert_eq!(book.filter_peers(), 1);
    }
}
