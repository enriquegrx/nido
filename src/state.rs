//! Server state: configured auth/network, the pooled watch-only wallets' imported
//! descriptors (for listdescriptors + lifecycle), and the live Kyoto+BDK engine
//! (phase C2.2) that actually syncs over P2P and backs the read RPCs.

use std::collections::HashMap;
#[cfg(test)]
use std::net::IpAddr;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Instant;

use bdk_wallet::bitcoin::Network;
use serde_json::{Value, json};
use tokio::sync::RwLock;

use crate::engine::Engine;
use crate::headers::HeaderChain;
#[cfg(test)]
use crate::peer_book;
use crate::peer_book::PeerBook;
use crate::scanner::Scanner;

pub struct AppState {
    #[cfg(target_os = "macos")]
    pub controls: Option<crate::desktop_controls::Controls>,
    #[cfg(target_os = "macos")]
    pub clients: crate::client_gate::Clients,
    pub network: String,
    pub network_kind: Network,
    pub rpc_user: String,
    pub core_fees: crate::core_fees::FeeSource,
    pub activity: crate::activity::Activity,
    pub electrum: crate::electrum::Bridge,
    /// Changed at run time from the app's interface (setrpcpassword).
    pub rpc_password: std::sync::RwLock<String>,
    /// The app's folder that keeps the password when its interface may change it: the app
    /// with no password given on the command line or in NIDO_RPC_PASSWORD.
    pub password_dir: Option<PathBuf>,
    pub node_settings_dir: Option<PathBuf>,
    pub node_settings: Mutex<crate::own_node::Settings>,
    /// Peers to give each Kyoto node: the `--peers` ones first, then a sample of
    /// those that served filters before.
    pub peer_book: Arc<PeerBook>,
    /// Optional birthday checkpoint (height, blockhash) to bound the recovery scan.
    pub birthday: Option<(u32, String)>,
    /// Optional data directory for persisting each wallet's ChangeSet (opt-in).
    pub data_dir: Option<PathBuf>,
    /// Optional SOCKS5 proxy (e.g. Tor 127.0.0.1:9050) to route the P2P sync. In Tor mode,
    /// the one Nido serves for its own Tor.
    pub socks5: Option<SocketAddr>,
    /// Nido's own Tor, in Tor mode (`--tor`, or the app's choice).
    pub tor: Option<Arc<crate::tor::Tor>>,
    /// Embedded Tor carrying all Bitcoin traffic (exclusive node or fortress).
    pub strict_tor: Option<Arc<crate::tor::Tor>>,
    /// Without Tor mode, Nido's own Tor for the transactions sent only (unless the user
    /// chose clearnet with `--tx-clearnet` or in the app, gave a proxy, or is on regtest).
    pub tx_tor: Option<Arc<crate::tor::Tor>>,
    /// The system's own Tor, on Tails or Whonix: the app offers it as a Tor level.
    pub system_tor: Option<crate::desktop::SystemTor>,
    /// On Tails, whether its Persistent Folder keeps the app's data across reboots.
    pub tails: Option<crate::desktop::TailsStorage>,
    /// Set with the restart when the app's data moves into Tails' Persistent Folder (the path).
    pub move_to: Mutex<Option<PathBuf>>,
    /// Headers-only node that turns birthdays into start checkpoints. None in unit
    /// tests (no network), where every wallet recovers from genesis.
    pub headers: Option<HeaderChain>,
    start: Instant,
    /// Arrival of the last successful external Core request. No client identifiers or history.
    last_rpc: Mutex<Option<Instant>>,
    /// wallet name -> imported descriptor objects (for listdescriptors + lifecycle).
    catalog_loaded: std::sync::OnceLock<()>,
    wallets: Mutex<HashMap<String, Vec<Value>>>,
    /// Live wallets, one per descriptor pair (Cormorant pools many Sparrow wallets into
    /// one Core wallet; each gets its own BDK wallet).
    pub engines: Arc<RwLock<Vec<Arc<Engine>>>>,
    /// The one Kyoto node that scans the filters for every wallet.
    pub scanner: Scanner,
    /// Switches the filters kept on disk on and off; there is none without --data-dir.
    pub filter_store: Option<Arc<crate::filter_store::Control>>,
    /// Names the user gave the wallets in Nido.
    pub names: crate::wallet_names::WalletNames,
    /// Notified by the `stop` RPC; the server finishes its replies and exits.
    pub shutdown: tokio::sync::Notify,
    /// The desktop app's secret (`--ui-token`): `GET /?token=` trades it for a session
    /// cookie, because its window cannot show the browser's login prompt. Empty is none.
    pub ui_token: Option<String>,
    /// Set when Nido runs as the desktop app and its network was not fixed on the command
    /// line: then the interface may switch it.
    pub desktop: Option<Desktop>,
    /// Set with the shutdown when Nido must come back up, on the network just chosen.
    pub restart: std::sync::atomic::AtomicBool,
    /// The optional encryption of the wallets' files; there is none without --data-dir.
    pub vault: Option<crate::vault::Vault>,
    /// Notified when the wallets are unlocked, or forgotten: they can be restored.
    pub unlocked: tokio::sync::Notify,
}

/// The desktop app's side of Nido.
pub struct Desktop {
    /// The user folder that holds every network's data and the chosen network.
    pub base: PathBuf,
    /// Started by the app with its own window, which starts Nido again itself.
    pub supervised: bool,
}

impl Desktop {
    pub fn rpc_port(&self, network: &str) -> u16 {
        if self.supervised {
            crate::desktop::preferred_rpc_port(&self.base, network)
        } else {
            crate::desktop::default_port(network)
        }
    }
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
    #[cfg(test)]
    pub fn new(
        network: &str,
        user: &str,
        pass: &str,
        peers: Vec<IpAddr>,
        birthday: Option<(u32, String)>,
        data_dir: Option<PathBuf>,
        socks5: Option<SocketAddr>,
    ) -> Self {
        let book = PeerBook::open(
            data_dir
                .as_deref()
                .map(|dir| peer_book::path_for(dir, network_kind(network))),
            peers,
        );
        Self::with_peer_book(network, user, pass, book, birthday, data_dir, socks5)
    }

    pub fn with_peer_book(
        network: &str,
        user: &str,
        pass: &str,
        book: PeerBook,
        birthday: Option<(u32, String)>,
        data_dir: Option<PathBuf>,
        socks5: Option<SocketAddr>,
    ) -> Self {
        let network_kind = network_kind(network);
        let peer_book = Arc::new(book);
        Self {
            network: network.to_string(),
            network_kind,
            rpc_user: user.to_string(),
            core_fees: crate::core_fees::FeeSource::new(network_kind, data_dir.as_deref()),
            activity: crate::activity::Activity::default(),
            electrum: crate::electrum::Bridge::new(network_kind, data_dir.as_deref()),
            rpc_password: std::sync::RwLock::new(pass.to_string()),
            password_dir: None,
            node_settings_dir: None,
            node_settings: Mutex::default(),
            scanner: Scanner::new(network_kind, peer_book.clone(), socks5),
            filter_store: None,
            shutdown: tokio::sync::Notify::new(),
            ui_token: None,
            desktop: None,
            #[cfg(target_os = "macos")]
            controls: None,
            #[cfg(target_os = "macos")]
            clients: crate::client_gate::Clients::default(),
            restart: std::sync::atomic::AtomicBool::new(false),
            tor: None,
            strict_tor: None,
            tx_tor: None,
            system_tor: None,
            tails: None,
            move_to: Mutex::new(None),
            vault: None,
            unlocked: tokio::sync::Notify::new(),
            names: crate::wallet_names::WalletNames::open(data_dir.as_deref()),
            peer_book,
            birthday,
            data_dir,
            socks5,
            headers: None,
            start: Instant::now(),
            last_rpc: Mutex::default(),
            catalog_loaded: Default::default(),
            wallets: Mutex::new(HashMap::new()),
            engines: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Encrypt the wallets' files with `vault`, unlocked at once if a restarting Nido left its
    /// key for `secret`. The names are read again: before the vault they could not be.
    pub fn set_vault(&mut self, vault: crate::vault::Vault, secret: Option<&str>) {
        vault.take_over(secret);
        self.vault = Some(vault);
        self.names.reload();
    }

    /// The wallets are encrypted and still waiting for their password.
    pub fn locked(&self) -> bool {
        self.vault.as_ref().is_some_and(|v| v.locked())
    }

    /// Wait until the wallets can be read: right away unless they are locked.
    pub async fn wait_unlocked(&self) {
        while self.locked() {
            self.unlocked.notified().await;
        }
    }

    pub fn uptime_secs(&self) -> u64 {
        self.start.elapsed().as_secs()
    }

    pub(crate) fn record_rpc(&self, received: Instant) {
        // A slow import can finish after a more recent request.
        let mut last = self.last_rpc.lock().unwrap();
        *last = (*last).max(Some(received));
    }

    pub(crate) fn rpc_age_secs(&self) -> Option<u64> {
        self.last_rpc.lock().unwrap().map(|t| t.elapsed().as_secs())
    }

    pub(crate) fn electrum_paired(&self) -> bool {
        self.wallets
            .lock()
            .unwrap()
            .get(crate::electrum_account::WALLET)
            .is_some_and(|entries| {
                entries
                    .iter()
                    .any(|entry| crate::electrum::enrolled_descriptor(entry).is_some())
            })
    }

    pub fn list_wallets(&self) -> Vec<String> {
        self.wallets.lock().unwrap().keys().cloned().collect()
    }

    pub fn wallet_exists(&self, name: &str) -> bool {
        self.wallets.lock().unwrap().contains_key(name)
    }

    pub fn create_wallet(&self, name: &str) -> std::io::Result<()> {
        self.ensure_catalog()?;
        let mut current = self.wallets.lock().unwrap();
        let mut wallets = current.clone();
        wallets.entry(name.to_string()).or_default();
        self.write_wallets(&wallets)?;
        *current = wallets;
        Ok(())
    }

    pub fn descriptors(&self, name: &str) -> Vec<Value> {
        self.wallets
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .unwrap_or_default()
    }

    /// Remove the given descriptors (compared as `canonical_desc`) from every Core wallet.
    pub fn forget_descriptors(&self, descs: &[&str]) -> std::io::Result<()> {
        let gone: Vec<String> = descs.iter().map(|d| canonical_desc(d)).collect();
        self.ensure_catalog()?;
        let mut current = self.wallets.lock().unwrap();
        let mut wallets = current.clone();
        for list in wallets.values_mut() {
            list.retain(|e| {
                !gone.contains(&canonical_desc(
                    e.get("desc").and_then(Value::as_str).unwrap_or(""),
                ))
            });
        }
        self.write_wallets(&wallets)?;
        *current = wallets;
        Ok(())
    }

    /// Give the given descriptors (compared as `canonical_desc`) the birthday `timestamp`
    /// in every Core wallet, and return their entries as they are now.
    pub fn set_birthday(&self, descs: &[&str], timestamp: i64) -> std::io::Result<Vec<Value>> {
        let wanted: Vec<String> = descs.iter().map(|d| canonical_desc(d)).collect();
        self.ensure_catalog()?;
        let mut current = self.wallets.lock().unwrap();
        let mut wallets = current.clone();
        let mut changed = Vec::new();
        for entry in wallets.values_mut().flatten() {
            if wanted.contains(&canonical_desc(
                entry.get("desc").and_then(Value::as_str).unwrap_or(""),
            )) {
                entry["timestamp"] = json!(timestamp);
                changed.push(entry.clone());
            }
        }
        self.write_wallets(&wallets)?;
        *current = wallets;
        Ok(changed)
    }

    /// Widen a loaded pair in every Core wallet that owns it. Validate all copies
    /// before publishing any changes so concurrent imports cannot lose coverage.
    pub fn expand_ranges(
        &self,
        external: &str,
        ranges: crate::wallet_scan::ScanRanges,
    ) -> std::io::Result<Vec<Value>> {
        use crate::wallet_scan::DescriptorRange;
        use std::io::{Error, ErrorKind};

        let change = canonical_desc(&external.replace("/0/*", "/1/*"));
        self.ensure_catalog()?;
        let mut wallets = self.wallets.lock().unwrap();
        let mut next = wallets.clone();
        let mut entries = Vec::new();
        let mut found = [false; 2];
        for e in next.values_mut().flatten() {
            let Some(desc) = e["desc"].as_str() else {
                continue;
            };
            let side = if e["internal"] != true && desc == external {
                0
            } else if e["internal"] == true && canonical_desc(desc) == change {
                1
            } else {
                continue;
            };
            let old = DescriptorRange::from_entry(e)
                .map_err(|reason| Error::new(ErrorKind::InvalidData, reason))?;
            if !ranges[side].covers(old) {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "An existing range cannot be reduced",
                ));
            }
            found[side] = true;
            e["range"] = json!([ranges[side].start, ranges[side].end]);
            entries.push(e.clone());
        }
        if !found.into_iter().all(|present| present) {
            return Err(Error::new(
                ErrorKind::NotFound,
                "This wallet is no longer imported",
            ));
        }
        self.write_wallets(&next)?;
        *wallets = next;
        Ok(entries)
    }

    /// The descriptors imported into every Core wallet.
    pub fn all_descriptors(&self) -> Vec<Value> {
        self.wallets
            .lock()
            .unwrap()
            .values()
            .flatten()
            .cloned()
            .collect()
    }

    /// Re-importing a branch keeps its earliest birthday and the union of its ranges.
    pub fn import_descriptors(&self, name: &str, descs: Vec<Value>) -> std::io::Result<()> {
        use crate::wallet_scan::DescriptorRange;
        self.ensure_catalog()?;
        let mut wallets = self.wallets.lock().unwrap();
        let mut next = wallets.clone();
        let list = next.entry(name.to_string()).or_default();
        for mut d in descs {
            let matching: Vec<_> = list
                .iter()
                .enumerate()
                .filter_map(|(i, e)| same_import_branch(e, &d).then_some(i))
                .collect();
            let Some((&pos, duplicates)) = matching.split_first() else {
                list.push(d);
                continue;
            };
            // Earlier versions could keep several spellings of a change descriptor.
            // Keep the first, which is the one the persisted BDK wallet opened.
            d["desc"] = list[pos]["desc"].clone();
            for &i in &matching {
                let previous = &list[i];
                if name == crate::electrum_account::WALLET && previous["nido_electrum"] == true {
                    d["nido_electrum"] = Value::Bool(true);
                }
                if (d.get("range").is_some() || previous.get("range").is_some())
                    && let (Ok(old), Ok(new)) = (
                        DescriptorRange::from_entry(previous),
                        DescriptorRange::from_entry(&d),
                    )
                {
                    d["range"] = old.union(new).to_json();
                }
                if let Some(ts) = previous["timestamp"].as_i64()
                    && d["timestamp"].as_i64().is_none_or(|t| ts < t)
                {
                    d["timestamp"] = json!(ts);
                }
            }
            list[pos] = d;
            for &i in duplicates.iter().rev() {
                list.remove(i);
            }
        }
        self.write_wallets(&next)?;
        *wallets = next;
        Ok(())
    }

    /// The Core wallets and their imported descriptors, as `create_wallet` and
    /// `import_descriptors` left them before the last stop. Like Core's wallets loaded on
    /// startup, Sparrow finds them loaded when it reconnects.
    pub fn restore_wallets(&self) -> Vec<(String, Vec<Value>)> {
        if self.wallets_path().is_none() {
            return Vec::new();
        }
        if self.ensure_catalog().is_err() {
            tracing::warn!("wallet catalog unavailable; writes blocked");
            return Vec::new();
        }
        self.wallets.lock().unwrap().clone().into_iter().collect()
    }

    // Serialize the first read with mutations, including early RPC calls after unlock.
    pub(crate) fn ensure_catalog(&self) -> std::io::Result<()> {
        if self.catalog_loaded.get().is_some() {
            return Ok(());
        }
        let mut wallets = self.wallets.lock().unwrap();
        if self.catalog_loaded.get().is_some() {
            return Ok(());
        }
        if let Some(path) = self.wallets_path() {
            match std::fs::symlink_metadata(&path) {
                Ok(_) => {
                    let data = crate::vault::read_to_string(&path)?;
                    *wallets = serde_json::from_str(&data).map_err(std::io::Error::other)?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        let _ = self.catalog_loaded.set(());
        Ok(())
    }
    fn wallets_path(&self) -> Option<PathBuf> {
        self.data_dir
            .as_ref()
            .map(|dir| dir.join("core-wallets.json"))
    }

    fn write_wallets(&self, wallets: &HashMap<String, Vec<Value>>) -> std::io::Result<()> {
        let Some(path) = self.wallets_path() else {
            return Ok(());
        };
        let json = serde_json::to_string(wallets).map_err(std::io::Error::other)?;
        crate::vault::write_atomically(&path.with_extension("json.tmp"), &path, json)
    }
}

/// Match imports the same way when storing them and when starting a rescan.
/// The exact receive descriptor identifies the persisted wallet. Its change
/// branch can arrive with a checksum or with reordered sortedmulti keys.
pub(crate) fn same_import_branch(a: &Value, b: &Value) -> bool {
    let internal = a["internal"] == true;
    if internal != (b["internal"] == true) {
        return false;
    }
    let (Some(left), Some(right)) = (a["desc"].as_str(), b["desc"].as_str()) else {
        return false;
    };
    left == right
        || (internal && left.contains("/1/*") && canonical_desc(left) == canonical_desc(right))
}

/// `desc` without its checksum and with the keys of every `sortedmulti` sorted, so two
/// descriptors that differ only in the order of those keys compare equal: Sparrow saves a
/// multisig's change descriptor with its keys in another order than the receive one.
pub fn canonical_desc(desc: &str) -> String {
    let mut rest = desc.split('#').next().unwrap_or("");
    let mut out = String::new();
    while let Some(start) = rest.find("sortedmulti(") {
        let args_at = start + "sortedmulti(".len();
        out.push_str(&rest[..args_at]);
        rest = &rest[args_at..];
        let Some(end) = rest.find(')') else { break };
        let mut args: Vec<&str> = rest[..end].split(',').collect();
        if args.len() > 1 {
            args[1..].sort_unstable();
        }
        out.push_str(&args.join(","));
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equivalent_change_reimports_merge_ranges_and_keep_pairing_and_birthday() {
        let state = AppState::new("regtest", "u", "p", vec![], None, None, None);
        let wallet = crate::electrum_account::WALLET;
        let receive = json!({"desc":"wsh(sortedmulti(2,A/0/*,B/0/*))","internal":false,"range":3});
        let change = "wsh(sortedmulti(2,A/1/*,B/1/*))";
        let alternate = "wsh(sortedmulti(2,B/1/*,A/1/*))#checksum";
        let first = json!({"desc":change,"internal":true,"range":[4,8],"timestamp":100,"nido_electrum":true});
        let second = json!({"desc":alternate,"internal":true,"range":[6,12],"timestamp":"now"});
        let mut other_branch = second.clone();
        other_branch["internal"] = json!(false);
        assert!(!same_import_branch(&first, &other_branch));
        // Simulate an older wallet with two copies of the same change branch.
        state.wallets.lock().unwrap().insert(
            wallet.to_string(),
            vec![receive.clone(), first, second.clone()],
        );
        let mut wider = second;
        wider["range"] = json!([2, 5]);
        wider["timestamp"] = json!(200);
        state.import_descriptors(wallet, vec![wider]).unwrap();
        let entries = state.descriptors(wallet);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0], receive);
        assert_eq!(entries[1]["desc"], change);
        assert_eq!(entries[1]["range"], json!([2, 12]));
        assert_eq!(entries[1]["timestamp"], 100);
        assert_eq!(entries[1]["nido_electrum"], true);
    }

    #[test]
    fn a_range_update_preserves_only_previously_paired_electrum_descriptors() {
        let state = AppState::new("regtest", "u", "p", vec![], None, None, None);
        let wallet = crate::electrum_account::WALLET;
        let previous = json!({"desc":"existing","internal":false,"range":10});
        let paired = json!({"desc":"paired","internal":false,"range":10,"nido_electrum":true});
        state
            .import_descriptors(wallet, vec![previous.clone(), paired])
            .unwrap();
        state
            .import_descriptors(
                wallet,
                vec![
                    previous,
                    json!({"desc":"paired","internal":false,"range":20}),
                ],
            )
            .unwrap();
        let entries = state.descriptors(wallet);
        assert!(entries[0].get("nido_electrum").is_none());
        assert_eq!(entries[1]["nido_electrum"], true);
        assert_eq!(entries[1]["range"], json!([0, 20]));
    }

    #[test]
    fn with_a_password_the_imported_descriptors_are_saved_encrypted() {
        let dir = std::env::temp_dir().join(format!("nido-state-cifrado-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let vault = crate::vault::Vault::open(dir.clone(), vec![dir.clone()]);
        vault.set_password(Some("secreta"), None).unwrap();
        let desc = serde_json::json!({"desc": "wpkh(xpub-de-prueba/0/*)", "internal": false});
        AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None)
            .import_descriptors("cormorant", vec![desc.clone()])
            .unwrap();
        let raw = String::from_utf8_lossy(&std::fs::read(dir.join("core-wallets.json")).unwrap())
            .to_string();
        assert!(!raw.contains("xpub-de-prueba") && !raw.contains("cormorant"));

        let _locked = crate::vault::Vault::open(dir.clone(), vec![dir.clone()]);
        let again = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        assert!(
            again.restore_wallets().is_empty(),
            "locked: nothing to restore"
        );
        vault.unlock("secreta").unwrap();
        assert_eq!(
            again.restore_wallets(),
            vec![("cormorant".to_string(), vec![desc])]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn after_a_network_switch_the_wallet_names_are_still_there() {
        let dir = std::env::temp_dir().join(format!("nido-state-nombres-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut before = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        before.set_vault(
            crate::vault::Vault::open(dir.clone(), vec![dir.clone()]),
            None,
        );
        before.names.set("aaaaaaaaaaaaaaaa", "Ahorros").unwrap();
        before
            .vault
            .as_ref()
            .unwrap()
            .set_password(Some("secreta"), None)
            .unwrap();
        before.vault.as_ref().unwrap().hand_over("token").unwrap();

        // The Nido that replaces it, as main builds it: a new process, where nothing is open yet.
        let _new_process = crate::vault::Vault::open(dir.clone(), vec![dir.clone()]);
        let mut after = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        after.set_vault(
            crate::vault::Vault::open(dir.clone(), vec![dir.clone()]),
            Some("token"),
        );
        assert!(!after.locked());
        assert_eq!(
            after.names.get("aaaaaaaaaaaaaaaa"),
            Some("Ahorros".to_string())
        );
        after.names.set("bbbbbbbbbbbbbbbb", "Diario").unwrap();
        after.set_vault(
            crate::vault::Vault::open(dir.clone(), vec![dir.clone()]),
            None,
        );
        after.vault.as_ref().unwrap().unlock("secreta").unwrap();
        after.names.reload();
        assert_eq!(
            after.names.get("aaaaaaaaaaaaaaaa"),
            Some("Ahorros".to_string()),
            "a rename keeps the others"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
