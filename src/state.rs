//! In-memory server state for the skeleton: configured auth, reported network and
//! the pooled watch-only wallets (name -> imported descriptors), mirroring how
//! Cormorant pools every Sparrow wallet into one Core wallet named "cormorant".

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use serde_json::Value;

/// Regtest genesis block hash (height 0), as returned by `getblockhash 0`.
const REGTEST_GENESIS: &str = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";

pub struct AppState {
    pub network: String,
    pub rpc_user: String,
    pub rpc_password: String,
    start: Instant,
    /// wallet name -> list of imported descriptor objects.
    wallets: Mutex<HashMap<String, Vec<Value>>>,
}

impl AppState {
    pub fn new(network: &str, user: &str, pass: &str) -> Self {
        Self {
            network: network.to_string(),
            rpc_user: user.to_string(),
            rpc_password: pass.to_string(),
            start: Instant::now(),
            wallets: Mutex::new(HashMap::new()),
        }
    }

    pub fn uptime_secs(&self) -> u64 {
        self.start.elapsed().as_secs()
    }

    /// Chain tip (height, hash). Skeleton has no chain yet, so it reports genesis.
    pub fn tip(&self) -> (u64, String) {
        (0, REGTEST_GENESIS.to_string())
    }

    /// Placeholder height -> hash mapping (deterministic, not a real chain).
    pub fn block_hash(&self, height: u64) -> String {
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

    /// Append descriptors to the wallet's pool (creating the wallet if needed).
    pub fn import_descriptors(&self, name: &str, descs: Vec<Value>) {
        self.wallets
            .lock()
            .unwrap()
            .entry(name.to_string())
            .or_default()
            .extend(descs);
    }
}

/// Deterministic placeholder txid for the skeleton's `sendrawtransaction`.
/// NOT a real transaction hash — replaced once the engine broadcasts for real.
pub fn fake_txid(raw_hex: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    raw_hex.hash(&mut h);
    let a = h.finish();
    format!("{a:016x}{:048x}", 0u64)
}
