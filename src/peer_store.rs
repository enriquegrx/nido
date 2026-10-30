//! Peers that served compact filters in a previous run, so a restart can connect
//! to them first instead of asking the DNS seeds again.
//!
//! Plain text, one IP address per line. They are only a starting point: the nodes
//! still look for more peers and check the tip they report (see `headers`).

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::Result;
use bdk_wallet::bitcoin::Network;

/// At most this many peers are remembered.
pub const MAX_PEERS: usize = 8;

pub fn path_for(dir: &Path, network: Network) -> PathBuf {
    dir.join(format!("peers-{network}.txt"))
}

/// The remembered peers; none if the file is missing. Unparseable lines are skipped.
pub fn load(path: &Path) -> Vec<IpAddr> {
    std::fs::read_to_string(path)
        .map(|text| text.lines().filter_map(|l| l.trim().parse().ok()).collect())
        .unwrap_or_default()
}

/// Remember `peers` (the first `MAX_PEERS` distinct ones), replacing what was stored.
pub fn save(path: &Path, peers: &[IpAddr]) -> Result<()> {
    let distinct = merge(&[], peers);
    let text: String = distinct.iter().take(MAX_PEERS).map(|ip| format!("{ip}\n")).collect();
    // Write a sibling file and rename it, so a crash never leaves half a list.
    let tmp = path.with_extension("txt.tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// `configured` first, then the remembered peers not already in it.
pub fn merge(configured: &[IpAddr], remembered: &[IpAddr]) -> Vec<IpAddr> {
    let mut out = configured.to_vec();
    for ip in remembered {
        if !out.contains(ip) {
            out.push(*ip);
        }
    }
    out
}

/// `peers` in the order to hand them to Kyoto's `add_peer`, so the first is tried first.
pub fn kyoto_order(peers: &[IpAddr]) -> Vec<IpAddr> {
    // Kyoto takes them with Vec::pop, last added first.
    peers.iter().rev().copied().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Scratch {
            let dir = std::env::temp_dir().join(format!("nido-peers-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Scratch(dir)
        }

        fn path(&self) -> PathBuf {
            path_for(&self.0, Network::Bitcoin)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn ips(v: &[&str]) -> Vec<IpAddr> {
        v.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn saved_peers_load_back_in_order() {
        let dir = Scratch::new("roundtrip");
        let peers = ips(&["1.2.3.4", "2001:db8::1", "5.6.7.8"]);
        save(&dir.path(), &peers).unwrap();
        assert_eq!(load(&dir.path()), peers);
    }

    #[test]
    fn missing_or_garbled_file_loads_what_parses() {
        let dir = Scratch::new("garbled");
        assert!(load(&dir.path()).is_empty());
        std::fs::write(dir.path(), "1.2.3.4\nnot an ip\n\n 5.6.7.8 \n").unwrap();
        assert_eq!(load(&dir.path()), ips(&["1.2.3.4", "5.6.7.8"]));
    }

    #[test]
    fn save_keeps_at_most_max_peers_and_replaces_the_file() {
        let dir = Scratch::new("cap");
        let many: Vec<IpAddr> = (1..=20).map(|i| format!("10.0.0.{i}").parse().unwrap()).collect();
        save(&dir.path(), &many).unwrap();
        assert_eq!(load(&dir.path()), many[..MAX_PEERS].to_vec());
        save(&dir.path(), &ips(&["9.9.9.9"])).unwrap();
        assert_eq!(load(&dir.path()), ips(&["9.9.9.9"]));
    }

    #[test]
    fn save_drops_duplicate_peers() {
        // Kyoto may hold several connections to the same node.
        let dir = Scratch::new("dups");
        save(&dir.path(), &ips(&["1.2.3.4", "1.2.3.4", "5.6.7.8", "1.2.3.4"])).unwrap();
        assert_eq!(load(&dir.path()), ips(&["1.2.3.4", "5.6.7.8"]));
    }

    #[test]
    fn configured_peers_come_first_without_duplicates() {
        let merged = merge(&ips(&["1.1.1.1", "2.2.2.2"]), &ips(&["2.2.2.2", "3.3.3.3"]));
        assert_eq!(merged, ips(&["1.1.1.1", "2.2.2.2", "3.3.3.3"]));
    }

    #[test]
    fn kyoto_tries_the_first_peer_first() {
        // Kyoto takes its configured peers with Vec::pop, last added first.
        let mut whitelist = kyoto_order(&ips(&["1.1.1.1", "2.2.2.2", "3.3.3.3"]));
        let tried: Vec<IpAddr> = std::iter::from_fn(|| whitelist.pop()).collect();
        assert_eq!(tried, ips(&["1.1.1.1", "2.2.2.2", "3.3.3.3"]));
    }
}
