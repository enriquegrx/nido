//! Tor inside Nido. In Tor mode every connection to the Bitcoin network goes through Arti, the
//! Tor written in Rust, which Nido runs itself: there is nothing to install apart. Kyoto only
//! speaks SOCKS5, so Nido serves a SOCKS5 proxy on loopback that hands each request to Arti:
//! CONNECT to an IP, a name or a .onion, and Tor's RESOLVE (0xF0) for the DNS seeds, so no name
//! is ever looked up outside Tor. Each SOCKS connection gets a circuit of its own, as Core does
//! with -proxyrandomize: two peers cannot be linked by their exit. Without Tor ready there is
//! no connection at all, never a way around it.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Ip(SocketAddr),
    Name(String, u16),
}

/// What the proxy needs from Tor. Each `connect` is a circuit of its own.
pub trait Exit: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;
    fn connect(&self, target: Target) -> impl Future<Output = io::Result<Self::Stream>> + Send;
    fn resolve(&self, name: &str) -> impl Future<Output = io::Result<Vec<IpAddr>>> + Send;
}

/// Serve SOCKS5 on `listener` until the task is dropped, one task per connection.
pub async fn serve<E: Exit>(listener: TcpListener, exit: Arc<E>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else { continue };
        let exit = exit.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(stream, &*exit).await {
                tracing::debug!("socks: {e}");
            }
        });
    }
}

async fn handle<E: Exit>(mut client: TcpStream, exit: &E) -> io::Result<()> {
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
            Target::Ip(SocketAddr::new(ip.into(), u16::from_be_bytes([b[16], b[17]])))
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
        (CMD_CONNECT, target) => match exit.connect(target).await {
            Ok(mut tor) => {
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
    client: Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>>,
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
        self.client.connect_with_prefs(addr, &prefs).await.map_err(io::Error::other)
    }

    async fn resolve(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        let mut prefs = arti_client::StreamPrefs::new();
        prefs.new_isolation_group();
        self.client.resolve_with_prefs(name, &prefs).await.map_err(io::Error::other)
    }
}

/// Tor running for Nido: its SOCKS5 proxy for kyoto and its status for the interface.
pub struct Tor {
    pub proxy: SocketAddr,
    status: Arc<Mutex<Status>>,
}

impl Tor {
    /// Start Arti with its state in `dir` (kept between runs, so later starts are quicker) and
    /// the proxy on a free loopback port. Returns at once; Arti bootstraps in the background
    /// and every connection waits for it. If Arti cannot even start, the proxy still serves,
    /// refusing every connection, and the status says why: Nido never goes on without Tor.
    pub async fn start(dir: &Path) -> io::Result<Tor> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let proxy = listener.local_addr()?;
        let status = Arc::new(Mutex::new(Status::Starting(0.0)));
        match arti(dir) {
            Ok(client) => {
                tokio::spawn(watch(client.clone(), status.clone()));
                tokio::spawn(serve(listener, Arc::new(Arti { client })));
            }
            Err(e) => {
                tracing::warn!(target: crate::logs::SAFE, "Tor no ha podido arrancar: {e}");
                *status.lock().expect("tor status") = Status::Failed(e.to_string());
                tokio::spawn(serve(listener, Arc::new(Closed)));
            }
        }
        Ok(Tor { proxy, status })
    }

    /// A Tor in a given state, for tests of what is shown of it.
    #[cfg(test)]
    pub fn fake(status: Status) -> Tor {
        Tor { proxy: SocketAddr::from((Ipv4Addr::LOCALHOST, 9)), status: Arc::new(Mutex::new(status)) }
    }

    pub fn status(&self) -> Status {
        self.status.lock().expect("tor status").clone()
    }
}

fn arti(dir: &Path) -> anyhow::Result<Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>>> {
    use arti_client::config::TorClientConfigBuilder;
    // Arti's TLS (to the relays) leaves the choice of crypto to the application: ring, the one
    // already built in. Installed once; a second time is refused, and that is fine.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let config = TorClientConfigBuilder::from_directories(dir.join("state"), dir.join("cache")).build()?;
    let runtime = tor_rtcompat::PreferredRuntime::current()?;
    Ok(arti_client::TorClient::with_runtime(runtime).config(config).create_unbootstrapped()?)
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

pub fn through(builder: bip157::Builder, proxy: Option<SocketAddr>) -> bip157::Builder {
    match proxy {
        Some(proxy) => builder
            .socks5_proxy(bip157::Socks5Proxy::new(proxy))
            .handshake_timeout(HANDSHAKE_TIMEOUT)
            .response_timeout(RESPONSE_TIMEOUT),
        None => builder,
    }
}

async fn watch(client: Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>>, status: Arc<Mutex<Status>>) {
    use futures::StreamExt;
    let mut events = client.bootstrap_events();
    let progress = status.clone();
    tokio::spawn(async move {
        while let Some(event) = events.next().await {
            let mut s = progress.lock().expect("tor status");
            if matches!(*s, Status::Starting(_)) {
                *s = Status::Starting(event.as_frac());
            }
        }
    });
    let done = match client.bootstrap().await {
        Ok(()) => {
            tracing::info!(target: crate::logs::SAFE, "Tor listo: Nido se conecta a la red solo a través de Tor");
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
    use std::sync::Mutex as StdMutex;

    /// An exit that records what it was asked and connects to a local echo server.
    #[derive(Default)]
    struct Fake {
        asked: StdMutex<Vec<String>>,
        echo: Option<SocketAddr>,
        fail: bool,
    }

    impl Exit for Fake {
        type Stream = TcpStream;
        async fn connect(&self, target: Target) -> io::Result<TcpStream> {
            self.asked.lock().unwrap().push(format!("connect {target:?}"));
            if self.fail {
                return Err(io::Error::other("no circuit"));
            }
            TcpStream::connect(self.echo.unwrap()).await
        }
        async fn resolve(&self, name: &str) -> io::Result<Vec<IpAddr>> {
            self.asked.lock().unwrap().push(format!("resolve {name}"));
            Ok(vec!["2001:db8::1".parse().unwrap(), "203.0.113.7".parse().unwrap()])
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

    async fn proxy(exit: Fake) -> (SocketAddr, Arc<Fake>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let exit = Arc::new(exit);
        tokio::spawn(serve(l, exit.clone()));
        (addr, exit)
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
    async fn a_connection_to_an_ip_or_an_onion_goes_through_the_exit() {
        let (proxy, exit) = proxy(Fake { echo: Some(echo().await), ..Fake::default() }).await;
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
        let (_s, r) = ask(proxy, &req).await;
        assert_eq!(r[..2], [5, 0]);
        assert_eq!(*exit.asked.lock().unwrap(), vec![
            "connect Ip(198.51.100.4:8333)".to_string(),
            format!("connect Name(\"{onion}\", 8333)"),
        ]);
    }

    #[tokio::test]
    async fn without_a_circuit_the_peer_gets_no_connection() {
        let (proxy, _) = proxy(Fake { fail: true, ..Fake::default() }).await;
        let (mut s, r) = ask(proxy, &[5, 1, 0, 1, 198, 51, 100, 4, 0x20, 0x8d]).await;
        assert_eq!(r[1], REP_HOST_UNREACHABLE);
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "closed, nothing else");
    }

    #[tokio::test]
    async fn a_seed_name_is_resolved_by_the_exit_and_answered_as_kyoto_expects() {
        let (proxy, exit) = proxy(Fake::default()).await;
        let name = b"seed.bitcoin.sprovoost.nl";
        let mut req = vec![5, CMD_RESOLVE, 0, 3, name.len() as u8];
        req.extend_from_slice(name);
        req.extend_from_slice(&[0, 0]);
        let (_s, r) = ask(proxy, &req).await;
        assert_eq!(r, [5, 0, 0, 1, 203, 0, 113, 7, 0, 0], "the IPv4 answer first");
        assert_eq!(*exit.asked.lock().unwrap(), vec!["resolve seed.bitcoin.sprovoost.nl".to_string()]);
    }

    #[tokio::test]
    async fn anything_else_is_refused() {
        let (proxy, exit) = proxy(Fake::default()).await;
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
}
