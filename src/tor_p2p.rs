//! Blocks and transactions through Tor, while the rest of the sync goes in the clear.
//!
//! In Tor mode the headers and the compact filters come over clearnet: every light client
//! downloads the same ones, so they tell a peer nothing about the wallet. What does tell is
//! which blocks it asks for and the transactions it sends. Those go through Nido's Tor proxy,
//! each over a connection (and so a circuit) of its own, to peers other than the ones serving
//! the filters and after a random wait, so no peer can tie them to this computer by its
//! address or by timing. Without Tor ready they do not go at all: never in the clear.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bdk_wallet::bitcoin::consensus::{deserialize_partial, serialize};
use bdk_wallet::bitcoin::p2p::address::Address;
use bdk_wallet::bitcoin::p2p::message::{NetworkMessage, RawNetworkMessage};
use bdk_wallet::bitcoin::p2p::message_blockdata::Inventory;
use bdk_wallet::bitcoin::p2p::message_network::VersionMessage;
use bdk_wallet::bitcoin::p2p::{Magic, ServiceFlags};
use bdk_wallet::bitcoin::{Block, BlockHash, Network, Transaction};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::peer_book::PeerBook;
use crate::tor::{self, Target};

/// Peers tried for one block before giving up.
const ATTEMPTS: usize = 4;
/// Peers each transaction is sent to, each through its own circuit.
const SEND_TO: usize = 2;
/// One peer's time to be reached through Tor and finish the handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(45);
/// One peer's time to send a block once asked: up to 4 MB through a Tor circuit.
const BLOCK_TIMEOUT: Duration = Duration::from_secs(90);
/// Longest random wait before asking for a block, so a request does not follow the filter
/// that matched it at a fixed delay.
const MAX_DELAY_MS: u64 = 4_000;
const HEADER_LEN: usize = 24;
/// How long an onion peer Tor could not reach is left out. Many in Core's list are gone, and
/// each try at one costs seconds of a block's download.
const UNREACHABLE_FOR: Duration = Duration::from_secs(60 * 60);
/// Bitcoin Core's limit for one message; a block at the weight limit fits.
const MAX_PAYLOAD: usize = 4_000_000;
/// The messages this side acts on; any other is skipped.
const ACTED_ON: [&[u8]; 7] = [
    b"version",
    b"verack",
    b"ping",
    b"pong",
    b"block",
    b"notfound",
    b"tx",
];

/// Asks peers for blocks and sends them transactions through Nido's Tor proxy.
pub struct TorP2p {
    proxy: SocketAddr,
    network: Network,
    peer_book: Arc<PeerBook>,
    max_delay_ms: u64,
    /// Onion peers Tor could not reach, and when: left out for [`UNREACHABLE_FOR`].
    unreachable: Mutex<HashMap<Target, Instant>>,
}

impl TorP2p {
    pub fn new(proxy: SocketAddr, network: Network, peer_book: Arc<PeerBook>) -> TorP2p {
        TorP2p {
            proxy,
            network,
            peer_book,
            max_delay_ms: MAX_DELAY_MS,
            unreachable: Mutex::new(HashMap::new()),
        }
    }

    /// The block `hash`, checked against its merkle root and witness commitment, from the
    /// first of `ATTEMPTS` peers that sends it; none if none does.
    pub async fn block(&self, hash: BlockHash) -> Option<Block> {
        tokio::time::sleep(Duration::from_millis(tor::random_below(
            self.max_delay_ms + 1,
        )))
        .await;
        for peer in self.peers(ATTEMPTS) {
            match self.block_from(&peer, hash).await {
                Ok(block) => return Some(block),
                Err(e) => tracing::debug!("el bloque {hash} no llegó por Tor desde {peer:?}: {e}"),
            }
        }
        tracing::warn!("no se pudo bajar el bloque {hash} por Tor de {ATTEMPTS} nodos");
        None
    }

    async fn block_from(&self, peer: &Target, hash: BlockHash) -> io::Result<Block> {
        self.connect(peer, ServiceFlags::NETWORK, false)
            .await?
            .block(hash)
            .await
    }

    /// Send `tx` to `SEND_TO` peers, each through its own circuit; done once one has it.
    pub async fn send(&self, tx: &Transaction) -> io::Result<()> {
        // Two isolated circuits per round. After a successful relay give its
        // companion a short grace period, never start more rounds or detach work.
        let peers = self.peers(ATTEMPTS + SEND_TO);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        let mut last = io::Error::other("no hay nodos a los que enviarla");
        for pair in peers.chunks(SEND_TO) {
            let Some(second) = pair.get(1) else {
                return tokio::time::timeout_at(deadline, self.send_to(&pair[0], tx))
                    .await
                    .map_err(io::Error::other)?;
            };
            let a = self.send_to(&pair[0], tx);
            let b = self.send_to(second, tx);
            tokio::pin!(a, b);
            let (first, remaining) = tokio::select! {_=tokio::time::sleep_until(deadline)=>return Err(io::Error::new(io::ErrorKind::TimedOut,"Tor relay status unknown")),r=&mut a=>(r,b),r=&mut b=>(r,a)};
            if first.is_ok() {
                let _ = tokio::time::timeout(Duration::from_secs(2), remaining).await;
                return Ok(());
            }
            match tokio::time::timeout_at(deadline, remaining)
                .await
                .map_err(io::Error::other)?
            {
                Ok(()) => return Ok(()),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    async fn send_to(&self, peer: &Target, tx: &Transaction) -> io::Result<()> {
        let mut conn = self.connect(peer, ServiceFlags::NONE, true).await?;
        conn.send(NetworkMessage::Tx(tx.clone())).await?;
        // A peer handles messages in order: its pong says it has read the transaction.
        let nonce = tor::random_below(u64::MAX);
        conn.send(NetworkMessage::Ping(nonce)).await?;
        let pong = async {
            loop {
                match conn.receive().await? {
                    NetworkMessage::Pong(n) if n == nonce => return Ok(()),
                    NetworkMessage::Ping(n) => conn.send(NetworkMessage::Pong(n)).await?,
                    _ => {}
                }
            }
        };
        tokio::time::timeout(CONNECT_TIMEOUT, pong)
            .await
            .map_err(|_| timed_out())?
    }

    /// Up to `n` peers, the book's and Core's onion ones alternating, a book peer first: it
    /// is more likely to be up, and through an exit relay it answers in a third of the time an
    /// onion takes (mainnet A/B, 2026-11-10); an onion peer is reached without an exit relay.
    fn peers(&self, n: usize) -> Vec<Target> {
        let onions = reachable(
            tor::onion_names(self.network),
            &self.unreachable.lock().unwrap(),
            Instant::now(),
        );
        let onions = tor::pick(onions, n);
        let port = p2p_port(self.network);
        let ips = self
            .peer_book
            .block_peers(n)
            .into_iter()
            .map(|ip: IpAddr| Target::Ip(SocketAddr::new(ip, port)));
        let mut out = Vec::with_capacity(2 * n);
        let mut ips = ips.peekable();
        for onion in onions {
            out.extend(ips.next());
            out.push(onion);
        }
        out.extend(ips);
        out.truncate(n);
        out
    }

    /// A connection to `peer` through the proxy, past the version handshake, to a peer that
    /// offers `services`.
    async fn connect(
        &self,
        peer: &Target,
        services: ServiceFlags,
        relay: bool,
    ) -> io::Result<Conn> {
        let conn = Conn::open(self.network, peer, Some(self.proxy), services, relay).await;
        self.reached(peer, conn.is_ok());
        conn
    }

    /// Note whether `peer` was reached: an onion that was not is left out for a while.
    fn reached(&self, peer: &Target, ok: bool) {
        if !matches!(peer, Target::Name(..)) {
            return;
        }
        let mut unreachable = self.unreachable.lock().unwrap();
        if ok {
            unreachable.remove(peer);
        } else {
            unreachable.insert(peer.clone(), Instant::now());
        }
    }
}

/// Of `all`, the peers not found unreachable in the last [`UNREACHABLE_FOR`]; all of them if
/// none is left, rather than no onion at all.
fn reachable(
    all: Vec<Target>,
    unreachable: &HashMap<Target, Instant>,
    now: Instant,
) -> Vec<Target> {
    let fresh = |t: &Target| {
        unreachable
            .get(t)
            .is_none_or(|at| now.duration_since(*at) >= UNREACHABLE_FOR)
    };
    if all.iter().any(fresh) {
        all.into_iter().filter(|t| fresh(t)).collect()
    } else {
        all
    }
}

/// Fetch a historical block from an explicitly selected peer with the configured
/// transport. This uses the same version handshake and commitment checks as Tor.
pub async fn block_from_peer(
    network: Network,
    peer: &Target,
    proxy: Option<SocketAddr>,
    hash: BlockHash,
) -> io::Result<Block> {
    // A selected pruned node can still serve the block if it has retained it.
    Conn::open(network, peer, proxy, ServiceFlags::NONE, false)
        .await?
        .block(hash)
        .await
}

struct Conn {
    stream: TcpStream,
    magic: Magic,
}

impl Conn {
    async fn open(
        network: Network,
        peer: &Target,
        proxy: Option<SocketAddr>,
        services: ServiceFlags,
        relay: bool,
    ) -> io::Result<Self> {
        #[cfg(target_os = "macos")]
        let proxy = proxy.or_else(|| crate::macos_vpn::peer_proxy(peer));
        let open = async {
            let stream = match (proxy, peer) {
                (Some(proxy), _) => {
                    let mut stream = TcpStream::connect(proxy).await?;
                    socks_connect(&mut stream, peer).await?;
                    stream
                }
                (None, Target::Ip(addr)) => TcpStream::connect(addr).await?,
                (None, Target::Name(name, port))
                    if !name.to_ascii_lowercase().ends_with(".onion") =>
                {
                    TcpStream::connect((name.as_str(), *port)).await?
                }
                (None, Target::Name(_, _)) => {
                    return Err(io::Error::other("onion peer requires Tor"));
                }
            };
            let mut conn = Self {
                stream,
                magic: Magic::from(network),
            };
            conn.send(NetworkMessage::Version(our_version(relay)))
                .await?;
            let (mut theirs, mut acked) = (false, false);
            while !(theirs && acked) {
                match conn.receive().await? {
                    NetworkMessage::Version(v) if !v.services.has(services) => {
                        return Err(io::Error::other("no ofrece los servicios que hacen falta"));
                    }
                    NetworkMessage::Version(_) => {
                        conn.send(NetworkMessage::Verack).await?;
                        theirs = true;
                    }
                    NetworkMessage::Verack => acked = true,
                    NetworkMessage::Ping(nonce) => conn.send(NetworkMessage::Pong(nonce)).await?,
                    _ => {}
                }
            }
            Ok(conn)
        };
        tokio::time::timeout(CONNECT_TIMEOUT, open)
            .await
            .map_err(|_| timed_out())?
    }

    async fn block(&mut self, hash: BlockHash) -> io::Result<Block> {
        self.send(NetworkMessage::GetData(vec![Inventory::WitnessBlock(hash)]))
            .await?;
        let reply = async {
            loop {
                match self.receive().await? {
                    NetworkMessage::Block(block) => return checked(block, hash),
                    NetworkMessage::NotFound(_) => {
                        return Err(io::Error::other("no tiene el bloque"));
                    }
                    NetworkMessage::Ping(nonce) => self.send(NetworkMessage::Pong(nonce)).await?,
                    _ => {}
                }
            }
        };
        tokio::time::timeout(BLOCK_TIMEOUT, reply)
            .await
            .map_err(|_| timed_out())?
    }

    async fn send(&mut self, message: NetworkMessage) -> io::Result<()> {
        self.stream
            .write_all(&serialize(&RawNetworkMessage::new(self.magic, message)))
            .await
    }

    /// The next message this side acts on. The others are skipped unread: newer peers add
    /// fields that an older decoder refuses (a sendcmpct with extra bytes, say).
    async fn receive(&mut self) -> io::Result<NetworkMessage> {
        loop {
            let message = self.read_frame().await?;
            let command = message[4..16].split(|b| *b == 0).next().unwrap_or_default();
            if ACTED_ON.contains(&command) {
                return self.decode(&message);
            }
        }
    }

    /// One whole message, header and payload, undecoded.
    async fn read_frame(&mut self) -> io::Result<Vec<u8>> {
        let mut header = [0u8; HEADER_LEN];
        self.stream.read_exact(&mut header).await?;
        let len = u32::from_le_bytes(header[16..20].try_into().expect("4 bytes")) as usize;
        if len > MAX_PAYLOAD {
            return Err(io::Error::other("mensaje demasiado grande"));
        }
        let mut message = header.to_vec();
        message.resize(HEADER_LEN + len, 0);
        self.stream.read_exact(&mut message[HEADER_LEN..]).await?;
        Ok(message)
    }

    fn decode(&self, message: &[u8]) -> io::Result<NetworkMessage> {
        let (raw, _) =
            deserialize_partial::<RawNetworkMessage>(message).map_err(io::Error::other)?;
        if *raw.magic() != self.magic {
            return Err(io::Error::other("mensaje de otra red"));
        }
        Ok(raw.into_payload())
    }
}

/// The block, if it is the one asked for and its transactions are the ones its header commits to.
fn checked(block: Block, hash: BlockHash) -> io::Result<Block> {
    if block.block_hash() != hash {
        return Err(io::Error::other("mandó otro bloque"));
    }
    if !block.check_merkle_root() || !block.check_witness_commitment() {
        return Err(io::Error::other("el bloque no cuadra con su cabecera"));
    }
    Ok(block)
}

/// A version message that says nothing about this computer: no address, no services.
fn our_version(relay: bool) -> VersionMessage {
    let nowhere = SocketAddr::new(IpAddr::from([0, 0, 0, 0]), 0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut version = VersionMessage::new(
        ServiceFlags::NONE,
        now,
        Address::new(&nowhere, ServiceFlags::NONE),
        Address::new(&nowhere, ServiceFlags::NONE),
        tor::random_below(u64::MAX),
        "/nido:0.1/".to_string(),
        0,
    );
    version.relay = relay;
    version
}

pub fn p2p_port(network: Network) -> u16 {
    match network {
        Network::Bitcoin => 8333,
        Network::Testnet4 => 48333,
        Network::Signet => 38333,
        Network::Regtest => 18444,
        _ => 18333,
    }
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "sin respuesta a tiempo")
}

/// Ask the SOCKS5 proxy on `stream` to connect to `target`.
pub async fn socks_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    target: &Target,
) -> io::Result<()> {
    stream.write_all(&[5, 1, 0]).await?;
    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice).await?;
    if choice != [5, 0] {
        return Err(io::Error::other(
            "el proxy no acepta conexiones sin contraseña",
        ));
    }
    let mut request = vec![5, 1, 0];
    match target {
        Target::Ip(SocketAddr::V4(a)) => {
            request.push(1);
            request.extend(a.ip().octets());
            request.extend(a.port().to_be_bytes());
        }
        Target::Ip(SocketAddr::V6(a)) => {
            request.push(4);
            request.extend(a.ip().octets());
            request.extend(a.port().to_be_bytes());
        }
        Target::Name(name, port) => {
            request.push(3);
            request.push(name.len() as u8);
            request.extend(name.as_bytes());
            request.extend(port.to_be_bytes());
        }
    }
    stream.write_all(&request).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[1] != 0 {
        return Err(io::Error::other(format!(
            "Tor no llegó al nodo (respuesta SOCKS {})",
            head[1]
        )));
    }
    let address = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            len[0] as usize
        }
        _ => return Err(io::Error::other("respuesta SOCKS desconocida")),
    };
    let mut bound = vec![0u8; address + 2];
    stream.read_exact(&mut bound).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use bdk_wallet::bitcoin::constants::genesis_block;
    use bip157::AddrV2;
    use tokio::net::TcpListener;

    use crate::tor::{Exit, Opened, serve};

    /// A Tor that reaches every target at one local peer, recording what it was asked; or,
    /// when `down`, reaches nothing.
    struct ToPeer {
        peer: SocketAddr,
        asked: Mutex<Vec<Target>>,
        down: bool,
    }

    impl Exit for ToPeer {
        type Stream = TcpStream;
        async fn connect(&self, target: Target) -> io::Result<TcpStream> {
            if self.down {
                return Err(io::Error::other("Tor is not running"));
            }
            self.asked.lock().unwrap().push(target);
            TcpStream::connect(self.peer).await
        }
        async fn resolve(&self, _: &str) -> io::Result<Vec<IpAddr>> {
            Err(io::Error::other("not asked"))
        }
    }

    /// A Bitcoin peer that serves `block` to whoever asks for any block, and keeps the
    /// transactions it is sent.
    async fn peer(block: Block) -> (SocketAddr, Arc<Mutex<Vec<Transaction>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let kept = received.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (block, kept) = (block.clone(), kept.clone());
                tokio::spawn(async move {
                    let mut conn = Conn {
                        stream,
                        magic: Magic::from(Network::Regtest),
                    };
                    // A peer reads every message.
                    while let Ok(frame) = conn.read_frame().await {
                        let Ok(message) = conn.decode(&frame) else {
                            continue;
                        };
                        let reply = match message {
                            NetworkMessage::Version(_) => {
                                let mut ours = our_version(false);
                                ours.services = ServiceFlags::NETWORK;
                                conn.send(NetworkMessage::Version(ours)).await.ok();
                                // As newer peers do: a message with more than an older
                                // decoder expects, here a sendcmpct with a byte too many.
                                conn.stream
                                    .write_all(&raw_message(b"sendcmpct", &[0; 10]))
                                    .await
                                    .ok();
                                NetworkMessage::Verack
                            }
                            NetworkMessage::GetData(_) => NetworkMessage::Block(block.clone()),
                            NetworkMessage::Tx(tx) => {
                                kept.lock().unwrap().push(tx);
                                continue;
                            }
                            NetworkMessage::Ping(n) => NetworkMessage::Pong(n),
                            _ => continue,
                        };
                        conn.send(reply).await.ok();
                    }
                });
            }
        });
        (addr, received)
    }

    /// Nido's Tor proxy over `exit`, and a TorP2p through it that knows `ips`, the first of
    /// them connected to a node as its filter peer.
    async fn through(exit: Arc<ToPeer>, ips: &[&str]) -> TorP2p {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, exit, Arc::new(Opened::default())));
        let book = Arc::new(PeerBook::open(None, vec![]));
        let ips: Vec<IpAddr> = ips.iter().map(|ip| ip.parse().unwrap()).collect();
        book.serves_filters(&ips);
        if let Some(IpAddr::V4(filter_peer)) = ips.first() {
            book.set_connected(0, &[AddrV2::Ipv4(*filter_peer)]);
        }
        TorP2p {
            max_delay_ms: 0,
            ..TorP2p::new(proxy, Network::Regtest, book)
        }
    }

    fn raw_message(command: &[u8], payload: &[u8]) -> Vec<u8> {
        use bdk_wallet::bitcoin::hashes::{Hash, sha256d};
        let mut out = Magic::from(Network::Regtest).to_bytes().to_vec();
        let mut name = [0u8; 12];
        name[..command.len()].copy_from_slice(command);
        out.extend(name);
        out.extend((payload.len() as u32).to_le_bytes());
        out.extend(&sha256d::Hash::hash(payload).to_byte_array()[..4]);
        out.extend(payload);
        out
    }

    fn exit(peer: SocketAddr, down: bool) -> Arc<ToPeer> {
        Arc::new(ToPeer {
            peer,
            asked: Mutex::new(Vec::new()),
            down,
        })
    }

    fn a_transaction() -> Transaction {
        genesis_block(Network::Regtest).txdata[0].clone()
    }

    #[tokio::test]
    async fn historical_blocks_keep_the_selected_endpoint_and_transport() {
        let block = genesis_block(Network::Regtest);
        let hash = block.block_hash();
        let (addr, _) = peer(block.clone()).await;
        let local = Target::Ip(addr);
        assert_eq!(
            block_from_peer(Network::Regtest, &local, None, hash)
                .await
                .unwrap(),
            block
        );

        let route = exit(addr, false);
        let tor = through(route.clone(), &[]).await;
        let onion = Target::Name("example.onion".into(), 37890);
        assert_eq!(
            block_from_peer(Network::Regtest, &onion, Some(tor.proxy), hash)
                .await
                .unwrap(),
            block,
        );
        assert_eq!(*route.asked.lock().unwrap(), vec![onion.clone()]);
        assert!(
            block_from_peer(Network::Regtest, &onion, None, hash)
                .await
                .is_err()
        );

        let offline = through(exit(addr, true), &[]).await;
        // The reachable local endpoint must not be tried directly if the proxy fails.
        assert!(
            block_from_peer(Network::Regtest, &local, Some(offline.proxy), hash)
                .await
                .is_err()
        );
    }

    #[test]
    fn an_onion_that_could_not_be_reached_is_left_out_for_a_while() {
        let onion = |n: u8| Target::Name(format!("{n}.onion"), 8333);
        let all = vec![onion(1), onion(2), onion(3)];
        let now = Instant::now();
        let mut unreachable = HashMap::new();
        unreachable.insert(onion(2), now - Duration::from_secs(60));
        // Failed a while ago, past the pause: tried again.
        unreachable.insert(onion(3), now - UNREACHABLE_FOR - Duration::from_secs(1));
        assert_eq!(
            reachable(all.clone(), &unreachable, now),
            vec![onion(1), onion(3)]
        );
        // None left: all of them, rather than no onion at all.
        let every = all.iter().map(|o| (o.clone(), now)).collect();
        assert_eq!(reachable(all.clone(), &every, now), all);
    }

    #[test]
    fn a_book_peer_is_asked_first_and_onions_alternate_after_it() {
        let book = PeerBook::open(None, vec![]);
        book.record_speed(AddrV2::Ipv4([1, 2, 3, 4].into()), 1);
        book.record_speed(AddrV2::Ipv4([5, 6, 7, 8].into()), 1);
        let tor = TorP2p::new(
            "127.0.0.1:9".parse().unwrap(),
            Network::Bitcoin,
            Arc::new(book),
        );
        let kinds: Vec<bool> = tor
            .peers(4)
            .iter()
            .map(|t| matches!(t, Target::Ip(_)))
            .collect();
        assert_eq!(kinds, vec![true, false, true, false]);
    }

    #[tokio::test]
    async fn an_onion_peer_is_marked_unreachable_when_tor_cannot_reach_it_and_cleared_when_it_answers()
     {
        let tor = TorP2p::new(
            "127.0.0.1:9".parse().unwrap(),
            Network::Regtest,
            Arc::new(PeerBook::open(None, vec![])),
        );
        let onion = Target::Name("x.onion".into(), 8333);
        tor.reached(&onion, false);
        assert!(tor.unreachable.lock().unwrap().contains_key(&onion));
        tor.reached(&onion, true);
        assert!(!tor.unreachable.lock().unwrap().contains_key(&onion));
        // An IP peer is the book's to judge.
        tor.reached(&Target::Ip("1.2.3.4:8333".parse().unwrap()), false);
        assert!(tor.unreachable.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_block_comes_through_tor_from_a_peer_that_does_not_serve_the_filters() {
        let genesis = genesis_block(Network::Regtest);
        let (addr, _) = peer(genesis.clone()).await;
        let exit = exit(addr, false);
        let tor = through(exit.clone(), &["198.51.100.1", "203.0.113.2"]).await;
        assert_eq!(tor.block(genesis.block_hash()).await, Some(genesis));
        let asked = exit.asked.lock().unwrap().clone();
        assert_eq!(
            asked,
            vec![Target::Ip("203.0.113.2:18444".parse().unwrap())],
            "never the filter peer"
        );
    }

    #[tokio::test]
    async fn a_block_that_is_not_the_one_asked_for_is_refused() {
        let (addr, _) = peer(genesis_block(Network::Bitcoin)).await;
        let exit = exit(addr, false);
        let tor = through(exit.clone(), &["198.51.100.1", "203.0.113.2", "192.0.2.3"]).await;
        assert_eq!(
            tor.block(genesis_block(Network::Regtest).block_hash())
                .await,
            None
        );
        assert_eq!(
            exit.asked.lock().unwrap().len(),
            2,
            "every peer but the filter peer was tried"
        );
    }

    #[tokio::test]
    async fn a_transaction_goes_out_through_tor_to_two_peers() {
        let (addr, received) = peer(genesis_block(Network::Regtest)).await;
        let exit = exit(addr, false);
        let tor = through(
            exit.clone(),
            &["198.51.100.1", "203.0.113.2", "192.0.2.3", "100.64.0.4"],
        )
        .await;
        tor.send(&a_transaction()).await.unwrap();
        assert_eq!(
            *received.lock().unwrap(),
            vec![a_transaction(), a_transaction()]
        );
        let asked = exit.asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 2, "one circuit per peer");
        assert!(!asked.contains(&Target::Ip("198.51.100.1:18444".parse().unwrap())));
    }

    #[tokio::test]
    async fn without_tor_no_block_is_asked_for_and_no_transaction_goes_out() {
        let (addr, received) = peer(genesis_block(Network::Regtest)).await;
        let tor = through(
            exit(addr, true),
            &["198.51.100.1", "203.0.113.2", "192.0.2.3"],
        )
        .await;
        assert_eq!(
            tor.block(genesis_block(Network::Regtest).block_hash())
                .await,
            None
        );
        assert!(tor.send(&a_transaction()).await.is_err());
        assert!(received.lock().unwrap().is_empty());
    }
}
