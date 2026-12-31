//! Native operations allowed only from the unlocked desktop. No shell, user
//! paths, generic URLs, wallet contents or credentials cross this boundary.
#[path = "filter_audit.rs"]
mod filter_audit;
use super::{error, login};
use crate::{health, methods::RpcError, state::AppState};
use bdk_wallet::{
    bitcoin::{Address, BlockHash},
    chain::ChainPosition,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{
    LazyLock, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

unsafe extern "C" {
    fn nido_address_qr(bytes: *const u8, len: usize, buf: *mut u8, cap: usize) -> i32;
}
fn qr(text: &str, network: bdk_wallet::bitcoin::Network) -> Result<Value, RpcError> {
    if text.len() > 100
        || text
            .parse::<Address<_>>()
            .ok()
            .and_then(|a| a.require_network(network).ok())
            .is_none()
    {
        return Err(error("address"));
    }
    let mut buf = vec![0u8; 96 * 96];
    // SAFETY: immutable address bytes and separate output both outlive the synchronous call.
    let side = unsafe { nido_address_qr(text.as_ptr(), text.len(), buf.as_mut_ptr(), buf.len()) };
    if !(21..=96).contains(&side) {
        return Err(error("qr"));
    }
    buf.truncate((side * side) as usize);
    Ok(json!({"side":side,"bits":buf.iter().map(|&x|if x==1{'1'}else{'0'}).collect::<String>()}))
}

#[derive(Default, Serialize, Deserialize, Clone, Copy)]
struct Day {
    bytes: u64,
    storage: Option<u64>,
    #[serde(default)]
    filter_height: Option<u64>,
    at: u64,
}
#[derive(Default)]
struct Ledger {
    days: BTreeMap<String, Day>,
    last: Option<u64>,
    saved: bool,
    changes: VecDeque<(u64, String)>,
}
static HISTORY: LazyLock<Mutex<Ledger>> = LazyLock::new(Default::default);
static POWER: AtomicBool = AtomicBool::new(false);
pub(super) fn low_power() -> bool {
    POWER.load(Ordering::Relaxed)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn today(t: u64) -> String {
    let t = t as libc::time_t;
    // SAFETY: localtime_r writes to the provided stack buffer on success.
    let mut a = unsafe { std::mem::zeroed::<libc::tm>() };
    if unsafe { libc::localtime_r(&t, &mut a) }.is_null() {
        return "19700101".to_string();
    }
    format!("{:04}{:02}{:02}", a.tm_year + 1900, a.tm_mon + 1, a.tm_mday)
}
fn history_file(state: &AppState) -> Option<PathBuf> {
    let d = state.desktop.as_ref()?;
    Some(d.base.join(format!("usage-{}.json", state.network_kind)))
}
impl Ledger {
    fn observe(&mut self, time: u64, day: &str, total: u64, disk: Option<u64>) {
        let diff = total.saturating_sub(self.last.unwrap_or_default());
        self.last = Some(total);
        let entry = self.days.entry(day.to_owned()).or_default();
        entry.bytes = entry.bytes.saturating_add(diff);
        if disk.is_some() {
            entry.at = time;
            entry.storage = disk;
        }
        while self.days.len() > 62 {
            self.days.pop_first();
        }
    }
    fn report(&self, day: &str) -> Value {
        let month = self
            .days
            .iter()
            .filter(|(k, _)| k.starts_with(&day[..6]))
            .map(|(_, r)| r.bytes)
            .fold(0u64, u64::saturating_add);
        let mut points = self.days.values().rev().filter(|d| d.storage.is_some());
        let delta = points.next().and_then(|last| {
            let first = points.take(7).last()?;
            let span = last.at.checked_sub(first.at)?;
            if span < 86400 {
                return None;
            }
            Some(
                ((last.storage? as f64 - first.storage? as f64) * 86400. / span as f64).round()
                    as i64,
            )
        });
        json!({"day":self.days.get(day).map_or(0,|x|x.bytes),"month":month,"growth":delta,
            "days":self.days,"since":self.days.keys().next(),"saved":self.saved,"changes":self.changes})
    }
    fn save(&self, path: &Path) -> std::io::Result<()> {
        let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        let result = serde_json::to_writer(&mut f, &self.days)
            .map_err(std::io::Error::other)
            .and_then(|_| f.flush())
            .and_then(|_| fs::rename(&tmp, path));
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result
    }
}
pub(super) fn restore(state: &AppState) -> u8 {
    let Some(path) = history_file(state) else {
        return 0;
    };
    let mut h = HISTORY.lock().unwrap_or_else(|e| e.into_inner());
    if path.exists()
        && path
            .symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.len() < 32768)
        && let Some(data) = fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<BTreeMap<String, Day>>(&b).ok())
    {
        crate::boot_report::put(
            "last_filters",
            json!(data.values().rev().find_map(|day| day.filter_height)),
        );
        h.days = data
            .into_iter()
            .filter(|(k, _)| k.len() == 8 && k.bytes().all(|c| c.is_ascii_digit()))
            .collect();
    }

    let boot = crate::boot_report::report();
    let code = resume_code(&boot);
    h.event("started");
    match code {
        1 => h.event("resumed"),
        2 => h.event("difference"),
        3 => h.event("read_error"),
        _ => (),
    }
    code
}
fn resume_code(boot: &Value) -> u8 {
    if boot["filter_error"] == true {
        return 3;
    }
    match (boot["filters"].as_u64(), boot["last_filters"].as_u64()) {
        (Some(tip), Some(last)) if last > 0 => {
            if tip >= last {
                1
            } else {
                2
            }
        }
        _ => 0,
    }
}
impl Ledger {
    fn event(&mut self, code: &'static str) {
        if self.changes.len() >= 40 {
            self.changes.pop_front();
        }
        self.changes.push_back((now(), code.into()));
    }
}
#[test]
fn resume_requires_recorded_height_and_readable_store() {
    assert_eq!(resume_code(&json!({"filters":42})), 0);
    assert_eq!(resume_code(&json!({"filters":42,"last_filters":42})), 1);
    assert_eq!(resume_code(&json!({"filters":41,"last_filters":42})), 2);
    assert_eq!(
        resume_code(&json!({"filters":42,"last_filters":42,"filter_error":true})),
        3
    );
}
fn account(state: &AppState, disk: Option<u64>, write: bool) -> Value {
    let Some(path) = history_file(state) else {
        return Value::Null;
    };
    let mut h = HISTORY.lock().unwrap_or_else(|e| e.into_inner());
    let t = now();
    let day = today(t);
    let total = crate::traffic::DOWNLOADED.read().0;
    h.observe(t, &day, total, disk);
    if let Some(height) = state
        .filter_store
        .as_ref()
        .and_then(|c| c.store().lock().ok()?.as_ref()?.tip())
        && let Some(entry) = h.days.get_mut(&day)
    {
        entry.filter_height = Some(height.into());
    }
    if write {
        h.saved = h.save(&path).is_ok();
    }
    h.report(&day)
}
pub(super) fn flush(state: &AppState) {
    if let Some(store) = &state.filter_store {
        filter_audit::request(store.store(), false);
    }
    if state.controls.is_some() {
        account(state, None, true);
    }
}
pub(super) fn start(weak: Weak<AppState>) {
    tokio::spawn(async move {
        let mut tick = 0;
        let mut previous = (String::new(), String::new(), None);
        loop {
            let Some(state) = weak.upgrade() else {
                break;
            };
            let tor =
                crate::methods::tor_info(&state)["transport"]["state"].as_str() == Some("ready");
            let mut last = previous.clone();
            if let Ok(next) = tokio::task::spawn_blocking(move || {
                let m = crate::mac_metrics::snapshot();
                POWER.store(
                    m["on_battery"] == true
                        || m["low_power"] == true
                        || matches!(m["thermal"].as_str(), Some("serious" | "critical")),
                    Ordering::Relaxed,
                );
                let vpn = crate::macos_vpn::status();
                let mode = if vpn["outside"].as_u64().unwrap_or(0) > 0 {
                    "outside"
                } else if vpn["blocked"] == true {
                    "blocked"
                } else if vpn["unknown"].as_u64().unwrap_or(0) > 0 {
                    "unknown"
                } else {
                    vpn["state"].as_str().unwrap_or("unknown")
                };
                {
                    let mut h = HISTORY.lock().unwrap_or_else(|e| e.into_inner());
                    let interface = vpn["interface"].as_str().unwrap_or("");
                    if !interface.is_empty() {
                        if !last.1.is_empty() && last.1 != interface {
                            h.event("interface");
                        }
                        last.1 = interface.to_owned();
                    }
                    let mode = if mode == "connected"
                        && vpn["tunnel"].as_u64().unwrap_or(0) > 0
                        && vpn["outside"] == 0
                        && vpn["unknown"] == 0
                    {
                        "verified"
                    } else {
                        mode
                    };
                    if last.0 != mode {
                        h.event(match mode {
                            "verified" => "verified",
                            "connected" => "connected",
                            "outside" => "outside",
                            "blocked" => "blocked",
                            "disconnected" => "disconnected",
                            _ => "unknown",
                        });
                        last.0 = mode.into();
                    }
                    if last.2 != Some(tor) {
                        if tor {
                            h.event("tor_ready")
                        } else if last.2.is_some() {
                            h.event("tor_lost")
                        }
                        last.2 = Some(tor);
                    }
                }
                if tick % 6 == 0 {
                    let disk = if tick % 90 == 0 {
                        state
                            .data_dir
                            .as_deref()
                            .and_then(health::storage)
                            .and_then(|s| s["total"].as_u64())
                    } else {
                        None
                    };
                    account(&state, disk, true);
                }
                last
            })
            .await
            {
                previous = next
            }
            tick = (tick + 1) % 90;
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    });
}

fn running(name: &str) -> Option<bool> {
    // SAFETY: geteuid takes no parameters.
    let uid = unsafe { libc::geteuid() }.to_string();
    match Command::new("/usr/bin/pgrep")
        .args(["-u", &uid, "-x", name])
        .output()
        .ok()?
        .status
        .code()?
    {
        0 => Some(true),
        1 => Some(false),
        _ => None,
    }
}
fn links_ok(name: &str, mount: &Path) -> bool {
    let Some(home) = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    else {
        return false;
    };
    let dir = home.join(format!(".{name}/wallets"));
    if let Ok(link) = fs::canonicalize(&dir)
        && link.starts_with(mount)
        && link.is_dir()
    {
        return true;
    }
    if name != "sparrow" || !dir.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return false;
    }
    let Ok(items) = fs::read_dir(dir) else {
        return false;
    };
    let mut found = false;
    for file in items {
        let Ok(file) = file else {
            return false;
        };
        let path = file.path();
        if path.extension().is_none_or(|e| e != "db") {
            continue;
        }
        if !path.is_symlink()
            || !path
                .canonicalize()
                .is_ok_and(|p| p.starts_with(mount) && p.is_file())
        {
            return false;
        }
        found = true;
    }
    found
}
fn mount(name: &str) -> Option<(&'static str, &'static str, &'static str)> {
    match name {
        "sparrow" => Some((
            "/Volumes/Sparrow Vault",
            "Sparrow",
            "/Applications/Sparrow.app",
        )),
        "electrum" => Some((
            "/Volumes/Electrum Vault",
            "run_electrum",
            "/Applications/Electrum.app",
        )),
        _ => None,
    }
}
fn app_running(exe: &str) -> Option<bool> {
    let primary = running(exe)?;
    if primary || exe != "run_electrum" {
        return Some(primary);
    }
    running("Electrum")
}
pub(super) fn wallet_linked(name: &str) -> bool {
    mount(name).is_some_and(|(path, _, _)| {
        links_ok(name, Path::new(path)) && health::mounted_vaults()[name] == true
    })
}
fn vault_info() -> Value {
    let mounted = health::mounted_vaults();
    let mut obj = json!({"agent":running("VaultLock"),"mounted":mounted});
    for name in ["sparrow", "electrum"] {
        let (root, exe, app) = mount(name).unwrap();
        obj[name] = json!({"open":app_running(exe),"installed":Path::new(app).is_dir(),
            "linked":mounted[name]==true && links_ok(name,Path::new(root))});
    }
    obj
}
fn vault_action(name: &str, action: &str) -> Result<Value, RpcError> {
    let mut cmd = Command::new("/usr/bin/open");
    if name == "cryptomator" && action == "open" {
        cmd.arg("/Applications/Cryptomator.app");
    } else {
        let (root, exe, app) = mount(name).ok_or_else(|| error("vault"))?;
        if health::mounted_vaults()[name] != true {
            return Err(error("mount"));
        }
        match action {
            "open" if links_ok(name, Path::new(root)) => {
                cmd.arg(app);
            }
            "unmount" if app_running(exe) == Some(false) => {
                cmd = Command::new("/usr/sbin/diskutil");
                cmd.args(["unmount", root]);
            }
            _ => return Err(error("vault_busy")),
        }
        if health::mounted_vaults()[name] != true {
            return Err(error("mount"));
        }
    }
    if !cmd.output().is_ok_and(|o| o.status.success()) {
        return Err(error("vault_busy"));
    }
    if action == "unmount" && health::mounted_vaults()[name] != false {
        return Err(error("vault_busy"));
    }
    Ok(json!(true))
}
fn audit_dir(path: &Path) -> Option<bool> {
    let md = path.symlink_metadata().ok()?;
    // SAFETY: geteuid has no preconditions.
    Some(md.is_dir() && md.uid() == unsafe { libc::geteuid() } && md.mode() & 0o077 == 0)
}
pub(super) async fn dispatch(
    state: &AppState,
    method: &str,
    params: &Value,
    stale: impl Fn() -> bool,
) -> Result<Value, RpcError> {
    match method {
        "nidomonitor" if params[0] == "repair_filters" => {
            if stale() || crate::tray_status::discreet() {
                return Err(error("locked"));
            }
            let height = params[1]
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| error("settings"))?;
            let control = state
                .filter_store
                .clone()
                .ok_or_else(|| error("settings"))?;
            filter_audit::repair(control, height)
                .await
                .map_err(|_| error("repair"))
        }
        "nidomonitor" if params[0] == "verify" => {
            if stale() {
                return Err(error("locked"));
            }
            let start = params[1].as_bool().ok_or_else(|| error("settings"))?;
            let store = state
                .filter_store
                .as_ref()
                .ok_or_else(|| error("settings"))?
                .store();
            filter_audit::request(store, start);
            Ok(filter_audit::status())
        }
        "nidomonitor" => {
            let base = state
                .desktop
                .as_ref()
                .ok_or_else(|| error("settings"))?
                .base
                .clone();
            let data = state.data_dir.clone();
            let traffic = account(state, None, false);
            let configured = state.vault.as_ref().is_some_and(|v| v.session_open());
            tokio::task::spawn_blocking(move||{
                let updates=crate::signed_updates::status();
                json!({"travel":crate::travel::status(),"audit":filter_audit::status(),"resources":crate::mac_metrics::snapshot(),"usage":traffic,"vaults":vault_info(),
                    "login":login(None).ok(),"protected":configured,"private_dir":audit_dir(&base),
                    "private_data":data.as_deref().and_then(audit_dir),"updates":updates["state"]})
            }).await.map_err(|_|error("monitor"))
        }
        "nidoqr" => {
            let t = params[0]
                .as_str()
                .filter(|s| s.len() <= 100)
                .ok_or_else(|| error("address"))?
                .to_owned();
            let network = state.network_kind;
            tokio::task::spawn_blocking(move || qr(&t, network))
                .await
                .map_err(|_| error("qr"))?
        }
        "nidovault" => {
            let controls = state.controls.as_ref().ok_or_else(|| error("settings"))?;
            let _guard = controls
                .configuration
                .try_lock()
                .map_err(|_| error("busy"))?;
            let name = params[0]
                .as_str()
                .filter(|s| s.len() < 16)
                .ok_or_else(|| error("vault"))?
                .to_owned();
            let action = params[1]
                .as_str()
                .filter(|s| s.len() < 16)
                .ok_or_else(|| error("vault"))?
                .to_owned();
            if stale() {
                return Err(error("locked"));
            }
            tokio::task::spawn_blocking(move || vault_action(&name, &action))
                .await
                .map_err(|_| error("vault"))?
        }
        "nidoblock" => {
            let hash = params[0]
                .as_str()
                .and_then(|s| s.parse::<BlockHash>().ok())
                .ok_or_else(|| error("block"))?;
            let mut ids = BTreeSet::new();
            for e in state.engines.read().await.clone() {
                let wallet = e.read_wallet().await;
                for tx in wallet.transactions() {
                    if let ChainPosition::Confirmed {
                        anchor,
                        transitively: None,
                    } = tx.chain_position
                        && anchor.block_id.hash == hash
                    {
                        ids.insert(tx.tx_node.txid);
                    }
                }
            }
            Ok(json!(ids))
        }
        _ => Err(error("method")),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aggregate_restart_and_rollover() {
        let mut ledger = Ledger::default();
        ledger.observe(1, "20261031", 12, Some(300));
        ledger.observe(2, "20261031", 23, None);
        ledger.last = None;
        ledger.observe(86401, "20261101", 7, Some(340));
        let report = ledger.report("20261101");
        assert_eq!(report["month"], 7);
        assert_eq!(ledger.report("20261031")["day"], 23);
        assert_eq!(report["growth"], 40);
        for n in 0..100 {
            ledger.observe(n, &format!("2027{n:04}"), n, None);
        }
        assert_eq!(ledger.days.len(), 62);
    }
    #[test]
    fn vault_allowlist() {
        assert!(mount("../sparrow").is_none());
        assert!(vault_action("unknown", "open").is_err());
        assert!(vault_action("cryptomator", "unmount").is_err());
    }
    #[test]
    fn local_qr_validates_network() {
        use bdk_wallet::bitcoin::Network;
        let s = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
        assert!(qr(s, Network::Signet).is_err());
        assert!(qr("https://example.invalid", Network::Bitcoin).is_err());
        let q = qr(s, Network::Bitcoin).unwrap();
        let n = q["side"].as_u64().unwrap() as usize;
        assert_eq!(q["bits"].as_str().unwrap().len(), n * n);
    }
}
