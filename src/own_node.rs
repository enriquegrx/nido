//! The desktop's per-network Bitcoin P2P destination.
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Mutex;

use bdk_wallet::bitcoin::Network;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnNode {
    pub host: String,
    pub port: u16,
}

impl OwnNode {
    pub fn validate(&self) -> io::Result<()> {
        let valid_host = self.host.parse::<IpAddr>().is_ok()
            || (self.host.len() <= 253
                && self.host.split('.').all(|part| {
                    !part.is_empty()
                        && part.len() <= 63
                        && !part.starts_with('-')
                        && !part.ends_with('-')
                        && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                }));
        if !valid_host || self.port == 0 || self.host.to_ascii_lowercase().ends_with(".onion") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Introduce una IP o un nombre de red local y un puerto P2P entre 1 y 65535",
            ));
        }
        Ok(())
    }

    pub fn target(&self) -> crate::tor::Target {
        match self.host.parse::<IpAddr>() {
            Ok(ip) => crate::tor::Target::Ip(SocketAddr::new(ip, self.port)),
            Err(_) => crate::tor::Target::Name(self.host.clone(), self.port),
        }
    }

    pub fn peer(&self) -> bip157::TrustedPeer {
        match self.target() {
            crate::tor::Target::Ip(addr) => bip157::TrustedPeer::from_socket_addr(addr),
            crate::tor::Target::Name(host, port) => bip157::TrustedPeer::from_hostname(host, port),
        }
    }
}

pub fn default_port(network: Network) -> u16 {
    match network {
        Network::Bitcoin => 8333,
        Network::Testnet => 18333,
        Network::Testnet4 => 48333,
        Network::Signet => 38333,
        Network::Regtest => 18444,
    }
}

const FILE: &str = "nodo-propio.json";

pub fn load(dir: &Path) -> io::Result<Option<OwnNode>> {
    let bytes = match std::fs::read(dir.join(FILE)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    let node: Option<OwnNode> = serde_json::from_slice(&bytes)?;
    if let Some(n) = &node {
        n.validate()?;
    }
    Ok(node)
}

pub fn save(dir: &Path, node: Option<&OwnNode>) -> io::Result<()> {
    static WRITER: Mutex<()> = Mutex::new(());
    let _guard = WRITER.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(n) = node {
        n.validate()?;
    }
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!("{FILE}.{}.tmp", std::process::id()));
    let mut out = std::fs::File::create(&tmp)?;
    out.write_all(&serde_json::to_vec(&node)?)?;
    out.sync_all()?;
    drop(out);
    std::fs::rename(tmp, dir.join(FILE))?;
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_survives_restart_and_corruption_never_enables_discovery() {
        let dir = std::env::temp_dir().join(format!("nido-node-choice-{}", std::process::id()));
        assert_eq!(load(&dir).unwrap(), None);
        let node = OwnNode {
            host: "bitcoin.local".into(),
            port: 28333,
        };
        save(&dir, Some(&node)).unwrap();
        assert_eq!(load(&dir).unwrap().as_ref(), Some(&node));
        assert_eq!(node.peer().port(), Some(28333));
        std::fs::write(dir.join(FILE), b"{").unwrap();
        assert!(load(&dir).is_err());
        save(&dir, None).unwrap();
        assert_eq!(load(&dir).unwrap(), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn endpoint_validation_accepts_ipv6_but_rejects_rpc_urls_and_invalid_ports() {
        for (host, port, valid) in [
            ("::1", 18444, true),
            ("127.0.0.1", 8333, true),
            ("http://my-node/", 8332, false),
            ("", 8333, false),
            ("localhost", 0, false),
        ] {
            assert_eq!(
                OwnNode {
                    host: host.into(),
                    port
                }
                .validate()
                .is_ok(),
                valid
            );
        }
    }
}
