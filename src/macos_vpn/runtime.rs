//! Arti opens TCP connections to guards, fallback directories and bridges through
//! NetStreamProvider, independently of Kyoto's Bitcoin connections. Intercept
//! these sockets *under* Arti, so the existing Tor privacy choices are unchanged.
use async_trait::async_trait;
use std::io;
use std::net::SocketAddr;
use tor_rtcompat::{CompoundRuntime, NetStreamProvider, PreferredRuntime as Rt, UdpProvider};

pub(crate) type TorRuntime = CompoundRuntime<Rt, Rt, Rt, Transport, Rt, Rt, Transport>;

#[derive(Clone)]
pub(crate) struct Transport {
    runtime: Rt,
    vpn: Option<SocketAddr>,
}

pub(crate) fn tor_runtime(rt: Rt) -> TorRuntime {
    let net = Transport {
        runtime: rt.clone(),
        vpn: super::guard::relay_proxy(),
    };
    CompoundRuntime::new(
        rt.clone(),
        rt.clone(),
        rt.clone(),
        net.clone(),
        rt.clone(),
        rt,
        net,
    )
}

#[async_trait]
impl NetStreamProvider for Transport {
    type Stream = <Rt as NetStreamProvider>::Stream;
    type Listener = <Rt as NetStreamProvider>::Listener;
    type ConnectOptions = <Rt as NetStreamProvider>::ConnectOptions;
    type ListenOptions = <Rt as NetStreamProvider>::ListenOptions;

    async fn connect(
        &self,
        addr: &SocketAddr,
        options: &Self::ConnectOptions,
    ) -> io::Result<Self::Stream> {
        let Some(proxy) = self.vpn else {
            return self.runtime.connect(addr, options).await;
        };
        let mut stream = tokio::net::TcpStream::connect(proxy).await?;
        if let Some(key) = super::guard::relay_key() {
            use tokio::io::AsyncWriteExt;
            stream.write_all(&key).await?;
        }
        crate::tor_p2p::socks_connect(&mut stream, &crate::tor::Target::Ip(*addr)).await?;
        Ok(stream.into())
    }

    async fn listen(
        &self,
        addr: &SocketAddr,
        options: &Self::ListenOptions,
    ) -> io::Result<Self::Listener> {
        if self.vpn.is_some() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.runtime.listen(addr, options).await
    }
}

#[async_trait]
impl UdpProvider for Transport {
    type UdpSocket = <Rt as UdpProvider>::UdpSocket;

    async fn bind(&self, addr: &SocketAddr) -> io::Result<Self::UdpSocket> {
        if self.vpn.is_some() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.runtime.bind(addr).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn arti_uses_the_guard_even_when_the_target_is_directly_reachable() {
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let vpn = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rt = Transport {
            runtime: Rt::current().unwrap(),
            vpn: Some(vpn.local_addr().unwrap()),
        };
        let addr = relay.local_addr().unwrap();
        let reject = async {
            let (mut conn, _) = vpn.accept().await.unwrap();
            let mut greet = [0; 3];
            conn.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [5, 1, 0]);
        };
        timeout(Duration::from_secs(3), async {
            let opts = Default::default();
            let (result, _) = tokio::join!(rt.connect(&addr, &opts), reject);
            assert!(result.is_err());
            assert!(rt.bind(&addr).await.is_err());
            assert!(rt.listen(&addr, &Default::default()).await.is_err());
            assert!(
                timeout(Duration::from_millis(100), relay.accept())
                    .await
                    .is_err()
            );
        })
        .await
        .unwrap();
    }
}
