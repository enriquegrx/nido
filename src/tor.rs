//! Tor inside Nido. In Tor mode the blocks the wallets ask for and the transactions they send
//! go through Arti, the Tor written in Rust, which Nido runs itself: there is nothing to install
//! apart (see `tor_p2p`). Nido serves a SOCKS5 proxy on loopback that hands each request to
//! Arti: CONNECT to an IP, a name or a .onion, and Tor's RESOLVE (0xF0) for the DNS seeds, so
//! no name is ever looked up outside Tor; kyoto uses it too behind `--socks5`. Each SOCKS
//! connection gets a circuit of its own, as Core does with -proxyrandomize: two peers cannot be
//! linked by their exit. Without Tor ready there is no connection at all, never a way around it.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bdk_wallet::bitcoin::Network;
use bip157::AddrV2;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch as signal;

#[cfg(target_os = "macos")]
use crate::macos_vpn::TorRuntime;
#[cfg(not(target_os = "macos"))]
use tor_rtcompat::PreferredRuntime as TorRuntime;

const VERSION: u8 = 5;
const NO_AUTH: u8 = 0;
const NO_METHOD: u8 = 0xFF;
const CMD_CONNECT: u8 = 1;
const CMD_RESOLVE: u8 = 0xF0;
const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_IPV6: u8 = 4;
const REP_OK: u8 = 0;
const REP_HOST_UNREACHABLE: u8 = 4;
const REP_COMMAND_NOT_SUPPORTED: u8 = 7;
const REP_ADDRESS_NOT_SUPPORTED: u8 = 8;

/// Where a CONNECT goes: an IP learned from the network or a name (a seed, a .onion), which
/// Tor resolves at the exit.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Target {
    Ip(SocketAddr),
    Name(String, u16),
}

impl Target {
    fn is_onion(&self) -> bool {
        matches!(self, Target::Name(name, _) if name.trim_end_matches('.')
            .rsplit_once('.').is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case("onion")))
    }
}

/// Only aggregate active streams. Never retain relay/peer addresses or a history of routes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum StreamRoute {
    Onion,
    Exit(Option<String>),
}

#[derive(Default, serde::Serialize)]
pub struct ActiveRoutes {
    onion: usize,
    unknown_exit: usize,
    exit_countries: BTreeMap<String, usize>,
}

/// Connections the proxy opened, by what they reached: shown in the interface.
#[derive(Default)]
pub struct Opened {
    pub onion: AtomicU64,
    pub ip: AtomicU64,
    pub name: AtomicU64,
    active: Mutex<BTreeMap<StreamRoute, usize>>,
}

impl Opened {
    fn connected(&self, target: &Target, route: StreamRoute) -> ActiveStream<'_> {
        let n = match target {
            Target::Ip(_) => &self.ip,
            Target::Name(..) if target.is_onion() => &self.onion,
            Target::Name(..) => &self.name,
        };
        n.fetch_add(1, Ordering::Relaxed);
        *self
            .active
            .lock()
            .expect("Tor routes")
            .entry(route.clone())
            .or_default() += 1;
        ActiveStream {
            opened: self,
            route,
        }
    }

    pub fn active_routes(&self) -> ActiveRoutes {
        let mut result = ActiveRoutes::default();
        for (route, count) in self.active.lock().expect("Tor routes").iter() {
            match route {
                StreamRoute::Onion => result.onion = *count,
                StreamRoute::Exit(None) => result.unknown_exit = *count,
                StreamRoute::Exit(Some(code)) => {
                    result.exit_countries.insert(code.clone(), *count);
                }
            }
        }
        result
    }
}

struct ActiveStream<'a> {
    opened: &'a Opened,
    route: StreamRoute,
}

impl Drop for ActiveStream<'_> {
    fn drop(&mut self) {
        let mut active = self.opened.active.lock().expect("Tor routes");
        let count = active.get_mut(&self.route).expect("registered Tor stream");
        *count -= 1;
        if *count == 0 {
            active.remove(&self.route);
        }
    }
}

/// What the proxy needs from Tor. Each `connect` is a circuit of its own.
pub trait Exit: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    fn connect(&self, target: Target) -> impl Future<Output = io::Result<Self::Stream>> + Send;
    fn exit_country(&self, _stream: &Self::Stream) -> Option<String> {
        None
    }
    fn resolve(&self, name: &str) -> impl Future<Output = io::Result<Vec<IpAddr>>> + Send;
}

/// Serve SOCKS5 on `listener` until the task is dropped, one task per connection.
pub async fn serve<E: Exit>(listener: TcpListener, exit: Arc<E>, opened: Arc<Opened>) {
    serve_gated(listener, exit, opened, None).await;
}

/// A watch change invalidates every stream created during the previous
/// generation, even when the new tunnel already reports ready again.
async fn serve_gated<E: Exit>(
    listener: TcpListener,
    exit: Arc<E>,
    opened: Arc<Opened>,
    ready: Option<signal::Receiver<bool>>,
) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            // Out of file descriptors, say: wait instead of spinning.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let (exit, opened) = (exit.clone(), opened.clone());
        let mut grant = ready.clone();
        if let Some(rx) = &mut grant
            && (!*rx.borrow_and_update() || rx.has_changed().is_err())
        {
            continue;
        }
        tokio::spawn(async move {
            let connection = handle(stream, &*exit, &opened);
            if let Some(mut grant) = grant {
                tokio::select! {
                    biased;
                    _ = grant.changed() => (),
                    _ = connection => (),
                }
            } else if let Err(e) = connection.await {
                tracing::debug!("socks: {e}");
            }
        });
    }
}

pub(crate) async fn handle<E: Exit>(
    mut client: TcpStream,
    exit: &E,
    opened: &Opened,
) -> io::Result<()> {
    // Greeting: kyoto offers no authentication; nothing else is accepted.
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    if head[0] != VERSION {
        return Err(io::Error::other("not SOCKS5"));
    }
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&NO_AUTH) {
        client.write_all(&[VERSION, NO_METHOD]).await?;
        return Err(io::Error::other("no acceptable method"));
    }
    client.write_all(&[VERSION, NO_AUTH]).await?;

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != VERSION {
        return Err(io::Error::other("not SOCKS5"));
    }
    let target = match req[3] {
        ATYP_IPV4 => {
            let mut b = [0u8; 6];
            client.read_exact(&mut b).await?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            Target::Ip(SocketAddr::new(ip.into(), u16::from_be_bytes([b[4], b[5]])))
        }
        ATYP_IPV6 => {
            let mut b = [0u8; 18];
            client.read_exact(&mut b).await?;
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&b[..16]).expect("16 bytes"));
            Target::Ip(SocketAddr::new(
                ip.into(),
                u16::from_be_bytes([b[16], b[17]]),
            ))
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut b = vec![0u8; len[0] as usize + 2];
            client.read_exact(&mut b).await?;
            let port = u16::from_be_bytes([b[b.len() - 2], b[b.len() - 1]]);
            b.truncate(b.len() - 2);
            let name = String::from_utf8(b).map_err(|_| io::Error::other("name not UTF-8"))?;
            Target::Name(name, port)
        }
        _ => return reply(&mut client, REP_ADDRESS_NOT_SUPPORTED, None).await,
    };
    match (req[1], target) {
        (CMD_CONNECT, target) => match exit.connect(target.clone()).await {
            Ok(mut tor) => {
                // An onion circuit ends inside Tor. Its final hop is not an exit relay.
                let route = if target.is_onion() {
                    StreamRoute::Onion
                } else {
                    StreamRoute::Exit(exit.exit_country(&tor))
                };
                let _active = opened.connected(&target, route);
                reply(&mut client, REP_OK, None).await?;
                tokio::io::copy_bidirectional(&mut client, &mut tor).await?;
                Ok(())
            }
            Err(e) => {
                reply(&mut client, REP_HOST_UNREACHABLE, None).await?;
                Err(e)
            }
        },
        (CMD_RESOLVE, Target::Name(name, _)) => match exit.resolve(&name).await {
            Ok(ips) if !ips.is_empty() => {
                // Kyoto takes one address per name; an IPv4 one reaches more peers.
                let ip = ips.iter().find(|ip| ip.is_ipv4()).unwrap_or(&ips[0]);
                reply(&mut client, REP_OK, Some(*ip)).await
            }
            Ok(_) => reply(&mut client, REP_HOST_UNREACHABLE, None).await,
            Err(e) => {
                reply(&mut client, REP_HOST_UNREACHABLE, None).await?;
                Err(e)
            }
        },
        (CMD_RESOLVE, _) => reply(&mut client, REP_ADDRESS_NOT_SUPPORTED, None).await,
        _ => reply(&mut client, REP_COMMAND_NOT_SUPPORTED, None).await,
    }
}

/// A SOCKS5 reply; the bound address is the resolved one for RESOLVE, unspecified otherwise.
async fn reply(client: &mut TcpStream, code: u8, ip: Option<IpAddr>) -> io::Result<()> {
    let mut out = vec![VERSION, code, 0];
    match ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)) {
        IpAddr::V4(v4) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&[0, 0]);
    client.write_all(&out).await?;
    if code != REP_OK {
        client.shutdown().await.ok();
    }
    Ok(())
}

/// How far Tor is, for the interface.
#[derive(Clone, Debug, PartialEq)]
pub enum Status {
    /// Bootstrapping: the fraction done, 0 to 1.
    Starting(f32),
    Ready,
    Failed(String),
}

/// Arti as the proxy's exit.
pub struct Arti {
    client: Arc<arti_client::TorClient<TorRuntime>>,
}

impl Exit for Arti {
    type Stream = arti_client::DataStream;

    async fn connect(&self, target: Target) -> io::Result<Self::Stream> {
        let mut prefs = arti_client::StreamPrefs::new();
        prefs.new_isolation_group();
        let addr = match target {
            // An address learned from peers or from a seed resolved by Tor, never locally.
            Target::Ip(sa) => arti_client::TorAddr::dangerously_from(sa),
            Target::Name(name, port) => arti_client::TorAddr::from((name.as_str(), port)),
        }
        .map_err(io::Error::other)?;
        self.client
            .connect_with_prefs(addr, &prefs)
            .await
            .map_err(io::Error::other)
    }

    fn exit_country(&self, stream: &Self::Stream) -> Option<String> {
        use tor_linkspec::HasAddrs;
        use tor_proto::client::stream::ClientStreamCtrl;

        // This stream's tunnel, never a freshly requested circuit or the Bitcoin peer.
        let exit = stream
            .client_stream_ctrl()?
            .tunnel()?
            .last_hop_info()
            .ok()??;
        let db = tor_geoip::GeoipDb::new_embedded();
        let code = db.lookup_country_code_multi(exit.addrs().map(|addr| addr.ip()))?;
        code.get()
            .bytes()
            .all(|c| c.is_ascii_uppercase())
            .then(|| code.to_string())
    }

    async fn resolve(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        let mut prefs = arti_client::StreamPrefs::new();
        prefs.new_isolation_group();
        self.client
            .resolve_with_prefs(name, &prefs)
            .await
            .map_err(io::Error::other)
    }
}

/// Tor running for Nido: its SOCKS5 proxy for kyoto and its status for the interface.
pub struct Tor {
    pub proxy: SocketAddr,
    client: Option<Arc<arti_client::TorClient<TorRuntime>>>,
    status: Arc<Mutex<Status>>,
    pub opened: Arc<Opened>,
    ready: Option<signal::Receiver<bool>>,
}

impl Tor {
    /// Start Arti with its state in `dir` (kept between runs, so later starts are quicker) and
    /// the proxy on a free loopback port. Returns at once; Arti bootstraps in the background
    /// and every connection waits for it. If Arti cannot even start, the proxy still serves,
    /// refusing every connection, and the status says why: Nido never goes on without Tor.
    pub async fn start(dir: &Path, blocked: bool) -> io::Result<Tor> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let proxy = listener.local_addr()?;
        let status = Arc::new(Mutex::new(Status::Starting(0.0)));
        let opened = Arc::new(Opened::default());
        #[cfg(target_os = "macos")]
        let mut ready: Option<signal::Receiver<bool>> = None;
        #[cfg(not(target_os = "macos"))]
        let ready: Option<signal::Receiver<bool>> = None;
        let result = if blocked {
            // A network switch may reveal an incompatible saved node. Do
            // not delegate a private hostname to an exit or select a peer
            // other than the one the operator marked exclusive.
            Err(anyhow::anyhow!(
                "Fortaleza requiere el modo automático o un nodo onion"
            ))
        } else {
            arti(dir)
        };
        let client = match result {
            Ok(client) => {
                let exit = Arc::new(Arti {
                    client: client.clone(),
                });
                #[cfg(target_os = "macos")]
                if crate::macos_vpn::fortress() {
                    let (tx, rx) = signal::channel(false);
                    ready = Some(rx);
                    tokio::spawn(reconnect(client.clone(), status.clone(), tx));
                }
                if let Some(rx) = &ready {
                    tokio::spawn(serve_gated(
                        listener,
                        exit,
                        opened.clone(),
                        Some(rx.clone()),
                    ));
                } else {
                    tokio::spawn(watch(client.clone(), status.clone()));
                    tokio::spawn(serve(listener, exit, opened.clone()));
                }
                Some(client)
            }
            Err(e) => {
                tracing::warn!(target: crate::logs::SAFE, "Tor no ha podido arrancar: {e}");
                *status.lock().expect("tor status") = Status::Failed(e.to_string());
                tokio::spawn(serve(listener, Arc::new(Closed), opened.clone()));
                None
            }
        };
        Ok(Tor {
            proxy,
            client,
            status,
            opened,
            ready,
        })
    }

    pub(crate) async fn wait_ready(&self) -> bool {
        if let Some(mut ready) = self.ready.clone() {
            return ready.wait_for(|r| *r).await.is_ok();
        }
        self.client.is_some()
    }

    /// A Tor in a given state, for tests of what is shown of it.
    #[cfg(test)]
    pub fn fake(status: Status) -> Tor {
        Tor {
            proxy: SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
            client: None,
            status: Arc::new(Mutex::new(status)),
            opened: Arc::default(),
            ready: None,
        }
    }

    pub fn status(&self) -> Status {
        let initial = self.status.lock().expect("tor status").clone();
        let Some(client) = &self.client else {
            return initial;
        };
        if let Some(ready) = &self.ready
            && (!*ready.borrow() || ready.has_changed().is_err())
        {
            return match initial {
                Status::Failed(_) => initial,
                _ => Status::Starting(client.bootstrap_status().as_frac().min(0.99)),
            };
        }
        let live = client.bootstrap_status();
        if live.ready_for_traffic() {
            Status::Ready
        } else if matches!(initial, Status::Failed(_)) {
            initial
        } else {
            Status::Starting(live.as_frac())
        }
    }
}

fn arti(dir: &Path) -> anyhow::Result<Arc<arti_client::TorClient<TorRuntime>>> {
    use arti_client::config::TorClientConfigBuilder;
    // Arti's TLS (to the relays) leaves the choice of crypto to the application: ring, the one
    // already built in. Installed once; a second time is refused, and that is fine.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let config =
        TorClientConfigBuilder::from_directories(dir.join("state"), dir.join("cache")).build()?;
    let runtime = tor_rtcompat::PreferredRuntime::current()?;
    #[cfg(target_os = "macos")]
    let runtime = crate::macos_vpn::tor_runtime(runtime);
    Ok(arti_client::TorClient::with_runtime(runtime)
        .config(config)
        .create_unbootstrapped()?)
}

/// The exit when Arti could not start: nothing goes anywhere.
struct Closed;

impl Exit for Closed {
    type Stream = TcpStream;
    async fn connect(&self, _: Target) -> io::Result<TcpStream> {
        Err(io::Error::other("Tor is not running"))
    }
    async fn resolve(&self, _: &str) -> io::Result<Vec<IpAddr>> {
        Err(io::Error::other("Tor is not running"))
    }
}

/// Over a proxy a peer is reached through a Tor circuit first, which takes seconds (an onion
/// service, tens of them): kyoto's defaults (2 s to connect, 5 s for an answer) would give
/// up on most peers. Every node Nido builds goes through here, so none misses the proxy.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(45);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(20);

/// Onion peers each node gets on top of the ones it already has, as Core starts with
/// -onlynet=onion: reached end to end inside Tor, with no exit relay and no DNS seed between.
const ONION_PEERS: usize = 4;

/// Configure the SOCKS transport and its deadlines independently of peer selection.
pub fn with_proxy(builder: bip157::Builder, proxy: SocketAddr) -> bip157::Builder {
    builder
        .socks5_proxy(bip157::Socks5Proxy::new(proxy))
        .handshake_timeout(HANDSHAKE_TIMEOUT)
        .response_timeout(RESPONSE_TIMEOUT)
}

/// Through the proxy, a node also gets a few of Core's onion peers. Added before the peers
/// the caller adds next, so Kyoto, which takes the last added first, tries those (known to
/// serve filters) first and these before asking the DNS seeds.
pub fn through(
    builder: bip157::Builder,
    proxy: Option<SocketAddr>,
    network: Network,
) -> bip157::Builder {
    let Some(proxy) = proxy else { return builder };
    let mut builder = with_proxy(builder, proxy);
    for (key, port) in pick_onions(network, ONION_PEERS) {
        // Services unknown: Kyoto checks them in the handshake, and most serve no filters.
        builder = builder.add_peer(bip157::TrustedPeer::new(
            AddrV2::TorV3(key),
            Some(port),
            bip157::ServiceFlags::NONE,
        ));
    }
    builder
}

/// The onion peers Core ships for `network` (from its contrib/seeds), as key and port.
pub fn fixed_onions(network: Network) -> Vec<([u8; 32], u16)> {
    onion_lines(network).filter_map(decode_onion).collect()
}

/// The same peers as names, the way a SOCKS CONNECT reaches them.
pub fn onion_names(network: Network) -> Vec<Target> {
    onion_lines(network)
        .filter(|l| decode_onion(l).is_some())
        .filter_map(|l| {
            let (host, port) = l.trim().rsplit_once(':')?;
            Some(Target::Name(host.to_string(), port.parse().ok()?))
        })
        .collect()
}

fn onion_lines(network: Network) -> impl Iterator<Item = &'static str> {
    let list = match network {
        Network::Bitcoin => include_str!("onion_seeds/mainnet.txt"),
        Network::Testnet4 => include_str!("onion_seeds/testnet4.txt"),
        Network::Signet => include_str!("onion_seeds/signet.txt"),
        _ => "",
    };
    list.lines().filter(|l| !l.starts_with('#'))
}

fn pick_onions(network: Network, n: usize) -> Vec<([u8; 32], u16)> {
    pick(fixed_onions(network), n)
}

/// `n` of `all` at random, none twice.
pub fn pick<T>(mut all: Vec<T>, n: usize) -> Vec<T> {
    let mut picked = Vec::with_capacity(n.min(all.len()));
    while picked.len() < n && !all.is_empty() {
        picked.push(all.swap_remove(random_below(all.len() as u64) as usize));
    }
    picked
}

/// A random number below `n` (above 0).
pub fn random_below(n: u64) -> u64 {
    let mut r = [0u8; 8];
    getrandom::fill(&mut r).expect("randomness");
    u64::from_le_bytes(r) % n
}

/// `<56 base32 characters>.onion:<port>`, an onion v3 address: its 32-byte public key.
fn decode_onion(line: &str) -> Option<([u8; 32], u16)> {
    let (host, port) = line.trim().rsplit_once(':')?;
    let name = host.strip_suffix(".onion").filter(|n| n.len() == 56)?;
    let mut bits: u64 = 0;
    let mut held = 0;
    let mut bytes = Vec::with_capacity(35);
    for c in name.bytes() {
        let v = match c {
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        bits = (bits << 5) | v as u64;
        held += 5;
        if held >= 8 {
            held -= 8;
            bytes.push((bits >> held) as u8);
        }
    }
    // Public key, two checksum bytes, and version 3.
    if bytes.len() != 35 || bytes[34] != 3 {
        return None;
    }
    Some((bytes[..32].try_into().ok()?, port.parse().ok()?))
}

/// Run before the wallet is unlocked. Every observed tunnel generation
/// requires a successful bootstrap. Arti's directory bootstrap is idempotent;
/// the kernel-bound relay connections are revoked separately by the VPN guard.
#[cfg(target_os = "macos")]
async fn reconnect(
    client: Arc<arti_client::TorClient<TorRuntime>>,
    status: Arc<Mutex<Status>>,
    ready: signal::Sender<bool>,
) {
    let mut tunnel = crate::macos_vpn::tunnel_changes();
    loop {
        ready.send_replace(false);
        *status.lock().expect("tor status") = Status::Starting(0.0);
        if tunnel.wait_for(Option::is_some).await.is_err() || tunnel.has_changed().is_err() {
            return;
        }
        let bootstrap = async {
            let mut delay = Duration::from_secs(2);
            loop {
                match client.bootstrap().await {
                    Ok(()) => {
                        *status.lock().expect("tor status") = Status::Ready;
                        ready.send_replace(true);
                        std::future::pending::<()>().await;
                    }
                    Err(_) => {
                        *status.lock().expect("tor status") =
                            Status::Failed("Tor no está listo. Reintentando".to_owned());
                        tokio::time::sleep(delay).await;
                        delay = (delay * 2).min(Duration::from_secs(60));
                        *status.lock().expect("tor status") = Status::Starting(0.0);
                    }
                }
            }
        };
        tokio::select! {
            biased;
            _ = tunnel.changed() => (),
            _ = bootstrap => (),
        }
    }
}

async fn watch(client: Arc<arti_client::TorClient<TorRuntime>>, status: Arc<Mutex<Status>>) {
    #[cfg(target_os = "macos")]
    crate::macos_vpn::wait_until_connected().await;
    let done = match client.bootstrap().await {
        Ok(()) => {
            tracing::info!(target: crate::logs::SAFE, "Tor listo: los bloques de las wallets y las transacciones salen por Tor");
            Status::Ready
        }
        Err(e) => {
            tracing::warn!(target: crate::logs::SAFE, "Tor no ha podido arrancar: {e}");
            Status::Failed(e.to_string())
        }
    };
    *status.lock().expect("tor status") = done;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picking_more_than_there_are_returns_them_all_shuffled() {
        let mut all = pick(vec![1, 2, 3], usize::MAX);
        all.sort();
        assert_eq!(all, vec![1, 2, 3]);
    }
    use std::sync::Mutex as StdMutex;

    /// An exit that records what it was asked and connects to a local echo server.
    #[derive(Default)]
    struct Fake {
        asked: StdMutex<Vec<String>>,
        echo: Option<SocketAddr>,
        country: Option<&'static str>,
        connect_delay: Duration,
        fail: bool,
    }

    impl Exit for Fake {
        type Stream = TcpStream;
        async fn connect(&self, target: Target) -> io::Result<TcpStream> {
            self.asked
                .lock()
                .unwrap()
                .push(format!("connect {target:?}"));
            if self.fail {
                return Err(io::Error::other("no circuit"));
            }
            tokio::time::sleep(self.connect_delay).await;
            TcpStream::connect(self.echo.unwrap()).await
        }
        fn exit_country(&self, _stream: &TcpStream) -> Option<String> {
            self.country.map(str::to_owned)
        }
        async fn resolve(&self, name: &str) -> io::Result<Vec<IpAddr>> {
            self.asked.lock().unwrap().push(format!("resolve {name}"));
            Ok(vec![
                "2001:db8::1".parse().unwrap(),
                "203.0.113.7".parse().unwrap(),
            ])
        }
    }

    async fn echo() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    tokio::io::copy(&mut r, &mut w).await.ok();
                });
            }
        });
        addr
    }

    async fn proxy(exit: Fake) -> (SocketAddr, Arc<Fake>, Arc<Opened>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (exit, opened) = (Arc::new(exit), Arc::new(Opened::default()));
        tokio::spawn(serve(l, exit.clone(), opened.clone()));
        (addr, exit, opened)
    }

    /// Kyoto's own request bytes: greeting, then the command.
    async fn ask(proxy: SocketAddr, request: &[u8]) -> (TcpStream, Vec<u8>) {
        let mut s = TcpStream::connect(proxy).await.unwrap();
        s.write_all(&[5, 1, 0]).await.unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await.unwrap();
        assert_eq!(g, [5, 0], "no authentication");
        s.write_all(request).await.unwrap();
        let mut r = vec![0u8; 10];
        s.read_exact(&mut r[..4]).await.unwrap();
        let rest = if r[3] == ATYP_IPV6 { 18 } else { 6 };
        r.resize(4 + rest, 0);
        s.read_exact(&mut r[4..]).await.unwrap();
        (s, r)
    }

    #[tokio::test]
    async fn fortress_gate_blocks_early_peers_and_revokes_old_tunnel_streams() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let exit = Arc::new(Fake {
                echo: Some(echo().await),
                ..Fake::default()
            });
            let (ready, permit) = signal::channel(false);
            let worker = tokio::spawn(serve_gated(
                listener,
                exit.clone(),
                Arc::default(),
                Some(permit),
            ));
            let dial = || async {
                let mut stream = TcpStream::connect(addr).await?;
                let target = Target::Ip("192.0.2.1:8333".parse().unwrap());
                crate::tor_p2p::socks_connect(&mut stream, &target).await?;
                Ok::<_, io::Error>(stream)
            };
            assert!(dial().await.is_err());
            assert!(exit.asked.lock().unwrap().is_empty());
            ready.send_replace(true);
            let mut first = dial().await.unwrap();
            first.write_u8(91).await.unwrap();
            assert_eq!(first.read_u8().await.unwrap(), 91);
            ready.send_replace(false);
            ready.send_replace(true);
            assert!(first.read_u8().await.is_err());
            let mut second = dial().await.unwrap();
            drop(ready);
            assert!(second.read_u8().await.is_err());
            assert!(dial().await.is_err());
            worker.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn exclusive_peer_reaches_its_bitcoin_node_over_a_slow_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let (proxy, exit, _) = proxy(Fake {
            echo: Some(peer_addr),
            connect_delay: Duration::from_secs(3),
            ..Fake::default()
        })
        .await;
        let book = crate::peer_book::PeerBook::restricted(crate::own_node::OwnNode {
            host: peer_addr.ip().to_string(),
            port: peer_addr.port(),
        });
        let builder = bip157::Builder::new(Network::Regtest).headers_only_sync();
        let (node, client) = book
            .configure(builder, Some(proxy), Network::Regtest, &book.offer(1))
            .build();
        let running = tokio::spawn(node.run());

        let mut header = [0; 16];
        tokio::time::timeout(Duration::from_secs(15), async {
            let (mut conn, _) = listener.accept().await?;
            conn.read_exact(&mut header).await
        })
        .await
        .expect("the exclusive peer should receive a Bitcoin version message")
        .expect("the connection closed before Bitcoin version");
        assert_eq!(&header[4..], b"version\0\0\0\0\0");
        assert_eq!(
            *exit.asked.lock().unwrap(),
            [format!("connect Ip({peer_addr})")]
        );
        client.requester.shutdown().unwrap();
        running.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_connection_to_an_ip_or_an_onion_goes_through_the_exit() {
        let (proxy, exit, opened) = proxy(Fake {
            echo: Some(echo().await),
            country: Some("DE"),
            ..Fake::default()
        })
        .await;
        let (mut s, r) = ask(proxy, &[5, 1, 0, 1, 198, 51, 100, 4, 0x20, 0x8d]).await;
        assert_eq!(r[..2], [5, 0]);
        s.write_all(b"version").await.unwrap();
        let mut back = [0u8; 7];
        s.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"version", "bytes flow both ways");

        let onion = "x".repeat(56) + ".onion";
        let mut req = vec![5, 1, 0, 3, onion.len() as u8];
        req.extend_from_slice(onion.as_bytes());
        req.extend_from_slice(&8333u16.to_be_bytes());
        let (onion_stream, r) = ask(proxy, &req).await;
        assert_eq!(r[..2], [5, 0]);
        assert_eq!(
            *exit.asked.lock().unwrap(),
            vec![
                "connect Ip(198.51.100.4:8333)".to_string(),
                format!("connect Name(\"{onion}\", 8333)"),
            ]
        );
        let n = |c: &AtomicU64| c.load(Ordering::Relaxed);
        assert_eq!(
            (n(&opened.ip), n(&opened.onion), n(&opened.name)),
            (1, 1, 0),
            "counted by kind"
        );
        assert_eq!(
            opened.active_routes().exit_countries,
            BTreeMap::from([("DE".into(), 1)])
        );
        assert_eq!(opened.active_routes().onion, 1);
        drop(s);
        drop(onion_stream);
        tokio::time::timeout(Duration::from_secs(3), async {
            while !opened.active.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a closed stream must remove its route");
        assert_eq!(n(&opened.ip), 1, "the lifetime counter is independent");
    }

    #[test]
    fn simultaneous_exit_countries_and_unknown_routes_are_counted_independently() {
        let opened = Opened::default();
        let target = Target::Ip("192.0.2.1:8333".parse().unwrap());
        let _fr = opened.connected(&target, StreamRoute::Exit(Some("FR".into())));
        let _de = opened.connected(&target, StreamRoute::Exit(Some("DE".into())));
        let other_de = opened.connected(&target, StreamRoute::Exit(Some("DE".into())));
        let _unknown = opened.connected(&target, StreamRoute::Exit(None));
        assert_eq!(opened.active_routes().exit_countries["DE"], 2);
        drop(other_de);
        let active = opened.active_routes();
        assert_eq!(
            active.exit_countries,
            BTreeMap::from([("DE".into(), 1), ("FR".into(), 1)])
        );
        assert_eq!(active.unknown_exit, 1);
        assert!(Target::Name("test.ONION.".into(), 80).is_onion());
    }

    #[tokio::test]
    async fn without_a_circuit_the_peer_gets_no_connection() {
        let (proxy, _, opened) = proxy(Fake {
            fail: true,
            ..Fake::default()
        })
        .await;
        let (mut s, r) = ask(proxy, &[5, 1, 0, 1, 198, 51, 100, 4, 0x20, 0x8d]).await;
        assert_eq!(r[1], REP_HOST_UNREACHABLE);
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "closed, nothing else");
        assert_eq!(
            opened.ip.load(Ordering::Relaxed),
            0,
            "a failed one is not counted"
        );
    }

    #[tokio::test]
    async fn a_seed_name_is_resolved_by_the_exit_and_answered_as_kyoto_expects() {
        let (proxy, exit, _) = proxy(Fake::default()).await;
        let name = b"seed.bitcoin.sprovoost.nl";
        let mut req = vec![5, CMD_RESOLVE, 0, 3, name.len() as u8];
        req.extend_from_slice(name);
        req.extend_from_slice(&[0, 0]);
        let (_s, r) = ask(proxy, &req).await;
        assert_eq!(
            r,
            [5, 0, 0, 1, 203, 0, 113, 7, 0, 0],
            "the IPv4 answer first"
        );
        assert_eq!(
            *exit.asked.lock().unwrap(),
            vec!["resolve seed.bitcoin.sprovoost.nl".to_string()]
        );
    }

    #[tokio::test]
    async fn anything_else_is_refused() {
        let (proxy, exit, _) = proxy(Fake::default()).await;
        // BIND, and RESOLVE of an IP: neither goes anywhere.
        let (_s, r) = ask(proxy, &[5, 2, 0, 1, 198, 51, 100, 4, 0, 1]).await;
        assert_eq!(r[1], REP_COMMAND_NOT_SUPPORTED);
        let (_s, r) = ask(proxy, &[5, CMD_RESOLVE, 0, 1, 198, 51, 100, 4, 0, 0]).await;
        assert_eq!(r[1], REP_ADDRESS_NOT_SUPPORTED);
        // A client that wants a password is turned away at the greeting.
        let mut s = TcpStream::connect(proxy).await.unwrap();
        s.write_all(&[5, 1, 2]).await.unwrap();
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await.unwrap();
        assert_eq!(g, [5, NO_METHOD]);
        assert!(exit.asked.lock().unwrap().is_empty());
    }

    #[test]
    fn an_onion_address_turns_into_the_key_kyoto_dials() {
        let (key, port) =
            decode_onion("25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid.onion:38333")
                .unwrap();
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        );
        assert_eq!(port, 38333);
        for wrong in [
            "25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sid.onion",
            "25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5si.onion:8333",
            "25njqamcweflpvkl73j4szahhihoc4xt3ktcgjnpaingr5yhkenl5sia.onion:8333",
            "1.2.3.4:8333",
        ] {
            assert_eq!(decode_onion(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn every_network_has_cores_onion_peers_to_start_from() {
        use bdk_wallet::bitcoin::Network;
        for (network, at_least) in [
            (Network::Bitcoin, 500),
            (Network::Testnet4, 70),
            (Network::Signet, 70),
        ] {
            let all = fixed_onions(network);
            assert!(all.len() >= at_least, "{network}: {}", all.len());
            let port = match network {
                Network::Bitcoin => 8333,
                Network::Testnet4 => 48333,
                _ => 38333,
            };
            assert!(all.iter().all(|(_, p)| *p == port), "{network}");
        }
        assert!(fixed_onions(Network::Regtest).is_empty());
        let picked = pick_onions(Network::Signet, 4);
        assert_eq!(picked.len(), 4);
        assert!(
            picked
                .iter()
                .all(|o| fixed_onions(Network::Signet).contains(o))
        );
        let mut unique = picked.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), 4, "no peer twice");
    }
}
