//! Server state: configured auth/network, the pooled watch-only wallets' imported
//! descriptors (for listdescriptors + lifecycle), and the live Kyoto+BDK engine
//! (phase C2.2) that actually syncs over P2P and backs the read RPCs.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Instant;

use bdk_wallet::bitcoin::Network;
use serde_json::Value;
use tokio::sync::RwLock;

use crate::engine::Engine;
use crate::headers::HeaderChain;
use crate::peer_book::{self, PeerBook};
use crate::scanner::Scanner;

/// Regtest genesis block hash (height 0), as returned by `getblockhash 0`.
const REGTEST_GENESIS: &str = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";

pub struct AppState {
    pub network: String,
    pub network_kind: Network,
    pub rpc_user: String,
    pub rpc_password: String,
    /// Peers to give each Kyoto node: the `--peers` ones first, then a sample of
    /// those that served filters before.
    pub peer_book: Arc<PeerBook>,
    /// Optional birthday checkpoint (height, blockhash) to bound the recovery scan.
    pub birthday: Option<(u32, String)>,
    /// Optional data directory for persisting each wallet's ChangeSet (opt-in).
    pub data_dir: Option<PathBuf>,
    /// Optional SOCKS5 proxy (e.g. Tor 127.0.0.1:9050) to route the P2P sync.
    pub socks5: Option<SocketAddr>,
    /// Headers-only node that turns birthdays into start checkpoints. None in unit
    /// tests (no network), where every wallet recovers from genesis.
    pub headers: Option<HeaderChain>,
    start: Instant,
    /// wallet name -> imported descriptor objects (for listdescriptors + lifecycle).
    wallets: Mutex<HashMap<String, Vec<Value>>>,
    /// Live wallets, one per descriptor pair (Cormorant pools many Sparrow wallets into
    /// one Core wallet; each gets its own BDK wallet).
    pub engines: Arc<RwLock<Vec<Arc<Engine>>>>,
    /// The one Kyoto node that scans the filters for every wallet.
    pub scanner: Scanner,
    /// Filters kept on disk, with --filter-store.
    pub filter_store: Option<crate::filter_store::SharedStore>,
    /// Names the user gave the wallets in Nido.
    pub names: crate::wallet_names::WalletNames,
}

/// The network named by `--network`; anything unknown is regtest.
pub fn network_kind(network: &str) -> Network {
    match network {
        "mainnet" | "bitcoin" => Network::Bitcoin,
        "testnet" | "testnet3" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "signet" => Network::Signet,
        _ => Network::Regtest,
    }
}

impl AppState {
    pub fn new(
        network: &str,
        user: &str,
        pass: &str,
        peers: Vec<IpAddr>,
        birthday: Option<(u32, String)>,
        data_dir: Option<PathBuf>,
        socks5: Option<SocketAddr>,
    ) -> Self {
        let network_kind = network_kind(network);
        let peer_book = Arc::new(PeerBook::open(
            data_dir.as_deref().map(|dir| peer_book::path_for(dir, network_kind)),
            peers,
        ));
        Self {
            network: network.to_string(),
            network_kind,
            rpc_user: user.to_string(),
            rpc_password: pass.to_string(),
            scanner: Scanner::new(network_kind, peer_book.clone(), socks5),
            filter_store: None,
            names: crate::wallet_names::WalletNames::open(data_dir.as_deref()),
            peer_book,
            birthday,
            data_dir,
            socks5,
            headers: None,
            start: Instant::now(),
            wallets: Mutex::new(HashMap::new()),
            engines: Arc::new(RwLock::new(Vec::new())),
        }
    }

    pub fn uptime_secs(&self) -> u64 {
        self.start.elapsed().as_secs()
    }

    /// Fallback chain tip when no engine is running (skeleton behaviour).
    pub fn stub_tip(&self) -> (u64, String) {
        (0, REGTEST_GENESIS.to_string())
    }

    pub fn stub_block_hash(&self, height: u64) -> String {
        if height == 0 {
            REGTEST_GENESIS.to_string()
        } else {
            format!("{height:064x}")
        }
    }

    pub fn list_wallets(&self) -> Vec<String> {
        self.wallets.lock().unwrap().keys().cloned().collect()
    }

    pub fn wallet_exists(&self, name: &str) -> bool {
        self.wallets.lock().unwrap().contains_key(name)
    }

    pub fn create_wallet(&self, name: &str) {
        self.wallets.lock().unwrap().entry(name.to_string()).or_default();
    }

    pub fn descriptors(&self, name: &str) -> Vec<Value> {
        self.wallets.lock().unwrap().get(name).cloned().unwrap_or_default()
    }

    /// Record imported descriptors. Re-importing a descriptor already present (Sparrow
    /// does this to request a rescan from an earlier birthday) replaces its entry, so
    /// listdescriptors reports the latest timestamp instead of a duplicate.
    pub fn import_descriptors(&self, name: &str, descs: Vec<Value>) {
        let mut wallets = self.wallets.lock().unwrap();
        let list = wallets.entry(name.to_string()).or_default();
        for d in descs {
            match list.iter().position(|e| e.get("desc") == d.get("desc")) {
                Some(pos) => list[pos] = d,
                None => list.push(d),
            }
        }
    }
}

