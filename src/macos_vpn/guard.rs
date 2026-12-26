//! One immutable outbound policy per process. While required, all direct dials
//! (including Arti's) target the same loopback listener even if the VPN is down.
//! The monitor only grants/revokes sessions. Per-socket kernel bindings prevent
//! a route change between samples from sending a packet via the default route.
use super::{Service, dns, observe};
use crate::tor::{self, Exit, Opened, Target};
use socket2::SockRef;
use std::ffi::CString;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::watch;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Tunnel {
    pub(super) service: Service,
    pub(super) name: String,
    pub(super) index: NonZeroU32,
    pub(super) sources: Vec<IpAddr>,
    pub(super) dns: Option<IpAddr>,
}

pub(super) fn index(name: &str) -> Option<NonZeroU32> {
    let name = CString::new(name).ok()?;
    // SAFETY: CString supplies a live, NUL-terminated interface name.
    NonZeroU32::new(unsafe { libc::if_nametoindex(name.as_ptr()) })
}

type Current = watch::Receiver<Option<Arc<Tunnel>>>;

struct Guard {
    proxy: SocketAddr,
    current: Current,
    preferred_local: OnceLock<SocketAddr>,
    tor: OnceLock<SocketAddr>,
    relay_key: Option<[u8; 32]>,
}

static GUARD: OnceLock<Guard> = OnceLock::new();

pub(crate) fn required() -> bool {
    GUARD.get().is_some()
}

pub(crate) fn proxy() -> Option<SocketAddr> {
    let guard = GUARD.get()?;
    // In fortress there is exactly one Bitcoin path. The lower-level relay
    // socket belongs exclusively to Arti, never to the peer fallback.
    Some(if super::fortress() {
        *guard
            .tor
            .get()
            .expect("Tor listener before any Bitcoin connections")
    } else {
        guard.proxy
    })
}

pub(crate) fn install_tor(proxy: SocketAddr) {
    let guard = GUARD.get().expect("VPN before Tor");
    assert!(proxy.ip().is_loopback() && proxy != guard.proxy);
    guard.tor.set(proxy).expect("one immutable Tor listener");
}

pub(super) fn relay_proxy() -> Option<SocketAddr> {
    Some(GUARD.get()?.proxy)
}

pub(super) fn relay_key() -> Option<[u8; 32]> {
    GUARD.get()?.relay_key
}

/// A new lease is required for every VPN generation, even when the new
/// interface happens to have the same provider or address as the old one.
pub(crate) fn tunnel_changes() -> watch::Receiver<Option<Arc<super::Tunnel>>> {
    GUARD.get().expect("VPN activated").current.clone()
}

/// Numeric loopback needs no resolver and can never be routed off the host.
/// A pre-existing Tor proxy is always preferred, even for a loopback peer.
pub(crate) fn peer_proxy(peer: &Target) -> Option<SocketAddr> {
    if !super::fortress() && matches!(peer, Target::Ip(addr) if addr.ip().is_loopback()) {
        return None;
    }
    proxy()
}

/// Kyoto uses one connector for a preferred node and the public fallback peers.
/// Admit just that local socket through its connector. The chosen endpoint is
/// immutable until restart and never comes from gossip or DNS.
pub(crate) fn allow_preferred(node: &crate::own_node::OwnNode) {
    if let Some(guard) = GUARD.get()
        && let Target::Ip(addr) = node.target()
        && addr.ip().is_loopback()
        && addr.port() != 0
    {
        let _ = guard.preferred_local.set(addr);
    }
}

pub(crate) async fn wait_until_connected() {
    if let Some(guard) = GUARD.get() {
        let mut current = guard.current.clone();
        let _ = current.wait_for(Option::is_some).await;
    }
}

pub(super) fn current() -> Option<Arc<Tunnel>> {
    let monitor = &GUARD.get()?.current;
    monitor.has_changed().ok()?;
    monitor.borrow().clone()
}

pub(crate) async fn start(external: Option<SocketAddr>, local: SocketAddr) -> io::Result<()> {
    if external.is_some() {
        return Err(io::Error::other(
            "desactiva el proxy SOCKS5 externo, que no puede limitarse a la VPN elegida",
        ));
    }
    if !local.ip().is_loopback() {
        return Err(io::Error::other("el RPC requiere loopback"));
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let (tx, current) = watch::channel(None);
    let relay_key = if super::fortress() {
        let mut key = [0; 32];
        getrandom::fill(&mut key).map_err(|_| io::Error::other("VPN relay setup"))?;
        Some(key)
    } else {
        None
    };
    GUARD
        .set(Guard {
            proxy: listener.local_addr()?,
            current: current.clone(),
            preferred_local: OnceLock::new(),
            tor: OnceLock::new(),
            relay_key,
        })
        .map_err(|_| io::Error::other("bloqueo de VPN ya iniciado"))?;
    tokio::spawn(monitor(tx));
    tokio::spawn(serve(listener, current, relay_key));
    Ok(())
}

async fn monitor(tx: watch::Sender<Option<Arc<Tunnel>>>) {
    loop {
        // A stalled system tool must revoke the old grant. Keep at most one
        // outstanding query even if the command never returns.
        let mut sample = tokio::task::spawn_blocking(observe);
        let next = match tokio::time::timeout(Duration::from_secs(3), &mut sample).await {
            Ok(Ok(Ok(tunnel))) => Some(Arc::new(tunnel)),
            Err(_) => {
                tx.send_replace(None);
                let _ = sample.await;
                None
            }
            _ => None,
        };
        tx.send_if_modified(|old| {
            if *old == next {
                return false;
            }
            *old = next;
            true
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn serve<E: Exit>(
    listener: TcpListener,
    current: watch::Receiver<Option<Arc<E>>>,
    key: Option<[u8; 32]>,
) {
    let opened = Arc::new(Opened::default());
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let mut grant = current.clone();
        let Some(tunnel) = grant.borrow_and_update().clone() else {
            // No pending queue to release after the user's VPN state changes.
            continue;
        };
        let opened = opened.clone();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = grant.changed() => (),
                _ = async {
                    let mut stream = stream;
                    if let Some(expected) = key {
                        use tokio::io::AsyncReadExt;
                        let mut supplied = [0; 32];
                        if !matches!(tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut supplied)).await, Ok(Ok(_))) || supplied != expected {
                            return;
                        }
                    }
                    let _ = tor::handle(stream, &*tunnel, &opened).await;
                } => (),
            }
        });
    }
}

/// CBF discovery wants the complete result set, unlike Kyoto's single SOCKS RESOLVE.
pub(crate) async fn resolve_seed(host: &str) -> Vec<SocketAddr> {
    if super::fortress() {
        return Vec::new();
    }
    let Some(guard) = GUARD.get() else {
        return Vec::new();
    };
    let mut grant = guard.current.clone();
    if grant.wait_for(Option::is_some).await.is_err() {
        return Vec::new();
    }
    let Some(tunnel) = grant.borrow_and_update().clone() else {
        return Vec::new();
    };
    tokio::select! {
        biased;
        _ = grant.changed() => Vec::new(),
        ips = tunnel.resolve(host) => ips.unwrap_or_default().into_iter()
            .map(|ip| SocketAddr::new(ip, 8333)).collect(),
    }
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "VPN no disponible para este destino",
    )
}

impl Tunnel {
    // Bind both the interface and one of its actual source addresses before SYN.
    // Always use a socket of the correct family, never an IPv4-mapped IPv6 address.
    fn socket(&self, dest: IpAddr) -> io::Result<TcpSocket> {
        if index(&self.name) != Some(self.index) || dest != dest.to_canonical() {
            return Err(denied());
        }
        let source = self
            .sources
            .iter()
            .find(|src| src.is_ipv4() == dest.is_ipv4())
            .ok_or_else(denied)?;
        let socket = if dest.is_ipv4() {
            let socket = TcpSocket::new_v4()?;
            SockRef::from(&socket).bind_device_by_index_v4(Some(self.index))?;
            socket
        } else {
            let socket = TcpSocket::new_v6()?;
            let options = SockRef::from(&socket);
            options.set_only_v6(true)?;
            options.bind_device_by_index_v6(Some(self.index))?;
            socket
        };
        socket.bind(SocketAddr::new(*source, 0))?;
        Ok(socket)
    }

    pub(super) async fn dial(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        if addr.ip().is_unspecified() || addr.ip().is_loopback() || addr.ip().is_multicast() {
            return Err(denied());
        }
        let socket = self.socket(addr.ip())?;
        let stream = socket.connect(addr).await?;
        if index(&self.name) != Some(self.index)
            || !self.sources.contains(&stream.local_addr()?.ip())
        {
            return Err(denied());
        }
        Ok(stream)
    }
}

impl Tunnel {
    async fn connect_peer(
        &self,
        target: Target,
        preferred_local: Option<SocketAddr>,
    ) -> io::Result<TcpStream> {
        let addr = match target {
            Target::Ip(addr) if addr.ip().is_loopback() && preferred_local == Some(addr) => {
                return TcpStream::connect(addr).await;
            }
            Target::Ip(addr) => addr,
            Target::Name(name, port) => {
                let ip = self
                    .resolve(&name)
                    .await?
                    .into_iter()
                    .next()
                    .ok_or_else(denied)?;
                SocketAddr::new(ip, port)
            }
        };
        self.dial(addr).await
    }
}

impl Exit for Tunnel {
    type Stream = TcpStream;

    async fn connect(&self, target: Target) -> io::Result<TcpStream> {
        let preferred = GUARD.get().and_then(|g| g.preferred_local.get()).copied();
        tokio::time::timeout(
            Duration::from_secs(15),
            self.connect_peer(target, preferred),
        )
        .await?
    }

    async fn resolve(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        if super::fortress() {
            return Err(denied());
        }
        tokio::time::timeout(Duration::from_secs(4), dns::lookup(self, name)).await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    #[tokio::test]
    async fn incompatible_external_proxy_or_rpc_never_starts_monitor() {
        let local = "127.0.0.1:9050".parse().unwrap();
        assert!(start(Some(local), local).await.is_err());
        assert!(start(None, "0.0.0.0:8335".parse().unwrap()).await.is_err());
    }

    fn local_tunnel() -> Tunnel {
        Tunnel {
            service: Service::Proton("test".into()),
            name: "lo0".into(),
            index: index("lo0").unwrap(),
            sources: vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()],
            dns: None,
        }
    }

    #[tokio::test]
    async fn only_the_preferred_local_endpoint_is_available_to_kyoto() {
        let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = local.local_addr().unwrap();
        let wrong = other.local_addr().unwrap();
        let tunnel = local_tunnel();
        assert!(tunnel.connect_peer(Target::Ip(addr), None).await.is_err());
        assert!(
            tunnel
                .connect_peer(Target::Ip(wrong), Some(addr))
                .await
                .is_err()
        );
        assert!(
            tunnel
                .connect_peer(Target::Ip(addr), Some(addr))
                .await
                .is_ok()
        );
        assert!(
            timeout(Duration::from_millis(100), other.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn kernel_scope_is_applied_before_connect_for_both_ip_families() {
        let mut tunnel = local_tunnel();
        for (ip, level, option) in [
            ("127.0.0.1", libc::IPPROTO_IP, libc::IP_BOUND_IF),
            ("::1", libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF),
        ] {
            let addr = ip.parse::<IpAddr>().unwrap();
            let socket = tunnel.socket(addr).unwrap();
            assert_eq!(socket.local_addr().unwrap().ip(), addr);
            let mut scope = 0u32;
            let mut len = std::mem::size_of_val(&scope) as libc::socklen_t;
            // SAFETY: socket is alive, scope and len are writable and correctly sized.
            let rc = unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    level,
                    option,
                    std::ptr::addr_of_mut!(scope).cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0);
            assert_eq!(scope, tunnel.index.get());
        }
        assert!(tunnel.socket("::ffff:127.0.0.1".parse().unwrap()).is_err());
        tunnel.sources.truncate(1);
        assert!(tunnel.socket("::1".parse().unwrap()).is_err());
        tunnel.index = NonZeroU32::new(u32::MAX).unwrap();
        assert!(tunnel.socket("127.0.0.1".parse().unwrap()).is_err());
        assert!(tunnel.resolve("seed.example").await.is_err());
    }

    // Only the fake transport is allowed to send data, exclusively to loopback.
    struct LocalExit(SocketAddr);

    impl Exit for LocalExit {
        type Stream = TcpStream;
        async fn connect(&self, _: Target) -> io::Result<TcpStream> {
            TcpStream::connect(self.0).await
        }
        async fn resolve(&self, _: &str) -> io::Result<Vec<IpAddr>> {
            Err(denied())
        }
    }

    async fn via(proxy: SocketAddr) -> io::Result<TcpStream> {
        let mut stream = TcpStream::connect(proxy).await?;
        let target = Target::Ip("192.0.2.1:8333".parse().unwrap());
        crate::tor_p2p::socks_connect(&mut stream, &target).await?;
        Ok(stream)
    }

    #[tokio::test]
    async fn fortress_relay_does_not_expose_a_plain_vpn_proxy_to_other_clients() {
        timeout(Duration::from_secs(5), async {
            let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (_tx, current) =
                watch::channel(Some(Arc::new(LocalExit(peer.local_addr().unwrap()))));
            let server = tokio::spawn(serve(listener, current, Some([17; 32])));
            let dial = |key| async move {
                let mut stream = TcpStream::connect(addr).await?;
                stream.write_all(&[key; 32]).await?;
                let target = Target::Ip("192.0.2.1:8333".parse().unwrap());
                crate::tor_p2p::socks_connect(&mut stream, &target).await
            };
            assert!(dial(99).await.is_err());
            assert!(
                timeout(Duration::from_millis(100), peer.accept())
                    .await
                    .is_err()
            );
            dial(17).await.unwrap();
            peer.accept().await.unwrap();
            server.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn startup_reconnect_change_drop_and_monitor_failure_revoke_streams() {
        timeout(Duration::from_secs(5), async {
            let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let permit = || Some(Arc::new(LocalExit(peer.local_addr().unwrap())));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy = listener.local_addr().unwrap();
            let (tx, current) = watch::channel(None);
            let server = tokio::spawn(serve(listener, current, None));
            assert!(via(proxy).await.is_err());
            tx.send_replace(permit());
            for change in [true, false] {
                let mut stream = via(proxy).await.unwrap();
                let (mut upstream, _) = peer.accept().await.unwrap();
                stream.write_all(&[7]).await.unwrap();
                assert_eq!(upstream.read_u8().await.unwrap(), 7);
                tx.send_replace(if change { permit() } else { None });
                assert!(stream.read_u8().await.is_err());
                assert!(upstream.read_u8().await.is_err());
            }
            assert!(via(proxy).await.is_err());
            tx.send_replace(permit());
            let mut stream = via(proxy).await.unwrap();
            drop(tx);
            assert!(stream.read_u8().await.is_err());
            assert!(via(proxy).await.is_err());
            server.abort();
        })
        .await
        .unwrap();
    }
}
