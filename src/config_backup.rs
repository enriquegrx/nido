//! Portable settings only. Keep the password independent of the wallet vault.
//! The envelope uses the existing vault primitives with a separate salt & domain.
//! Import is a preview, never a list of file names to write or commands to run.
use super::{B64, COST, derive, open, seal};
use crate::{desktop, own_node, state::AppState};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use zeroize::Zeroizing;

const PREFIX: &[u8] = b"NIDO-PREFERENCES-1\n";
const LIMIT: usize = 49152;
const SALT_LEN: usize = 16;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    network: String,
    language: Option<String>,
    zoom: f64,
    provider: String,
    vpn: bool,
    minutes: u64,
    economy: bool,
    autosleep: bool,
    notifications: bool,
    tor: bool,
    tx_tor: bool,
    rpc_port: u16,
    electrum: bool,
    electrum_port: u16,
    nodes: own_node::Settings,
}
impl Settings {
    fn valid(&self) -> bool {
        desktop::NETWORKS.contains(&self.network.as_str())
            && self
                .language
                .as_deref()
                .is_none_or(|s| desktop::LANGUAGES.contains(&s))
            && desktop::ZOOM_RANGE.contains(&self.zoom)
            && matches!(self.provider.as_str(), "proton" | "mullvad")
            && matches!(self.minutes, 0 | 1 | 3 | 5 | 10 | 15 | 30)
            && self.rpc_port > 0
            && self.electrum_port > 0
            && self.nodes.validate().is_ok()
    }
}
fn encode(settings: &Settings, pw: &str) -> Option<Vec<u8>> {
    if !settings.valid() {
        return None;
    }
    let plain = Zeroizing::new(serde_json::to_vec(settings).ok()?);
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).ok()?;
    let key = derive(pw, &[PREFIX, &salt].concat(), COST).ok()?;
    let out = [PREFIX, &salt, &seal(&key, &plain)].concat();
    (out.len() <= LIMIT).then_some(out)
}
fn decode(bytes: &[u8], pw: &str) -> Option<Settings> {
    if bytes.len() > LIMIT {
        return None;
    }
    let (salt, data) = bytes
        .strip_prefix(PREFIX)?
        .split_first_chunk::<SALT_LEN>()?;
    let key = derive(pw, &[PREFIX, salt].concat(), COST).ok()?;
    let plain = Zeroizing::new(open(&key, data).ok()?);
    let prefs: Settings = serde_json::from_slice(&plain).ok()?;
    prefs.valid().then_some(prefs)
}
fn write_copy(dir: &Path, data: &[u8]) -> Option<String> {
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).ok()?;
    let name = format!("Nido-{:016x}.nido", u64::from_be_bytes(suffix));
    let path = dir.join(&name);
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW_ANY)
        .open(&path)
        .ok()?;
    if file.write_all(data).and_then(|_| file.sync_all()).is_err() {
        let _ = std::fs::remove_file(path);
        return None;
    }
    Some(name)
}
static BUSY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
pub(crate) async fn process(state: &AppState, prefs: Value, args: &Value) -> Option<Value> {
    let permit = BUSY.try_lock().ok()?;
    let pw = Zeroizing::new(args.get(1)?.as_str()?.to_owned());
    if pw.chars().count() < 12 || pw.len() > 1024 {
        return None;
    }
    let electrum = state.electrum.info().await;
    let desktop = state.desktop.as_ref()?;
    let v = Settings {
        network: state.network.clone(),
        language: desktop::saved_language(&desktop.base),
        zoom: desktop::saved_zoom(&desktop.base),
        provider: prefs["provider"].as_str()?.to_owned(),
        vpn: prefs["vpn"].as_bool()?,
        minutes: prefs["minutes"].as_u64()?,
        autosleep: prefs["autosleep"].as_bool().unwrap_or(true),
        economy: prefs["economy"].as_bool()?,
        notifications: prefs["notifications"].as_bool().unwrap_or(false),
        tor: desktop::saved_tor(&desktop.base),
        tx_tor: desktop::saved_tx_tor(&desktop.base),
        rpc_port: desktop.rpc_port(&state.network),
        electrum: electrum["enabled"].as_bool()?,
        electrum_port: u16::try_from(electrum["port"].as_u64()?).ok()?,
        nodes: state.node_settings.lock().ok()?.clone(),
    };
    let input = match args.get(0)?.as_str()? {
        "save" => None,
        "review" => {
            let s = args.get(2)?.as_str()?;
            if s.len() > LIMIT * 2 {
                return None;
            }
            Some(B64.decode(s).ok()?)
        }
        _ => return None,
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if let Some(data) = input {
            let settings = decode(&data, &pw)?;
            comparison(settings, &v)
        } else {
            let dir = desktop::downloads_dir(|k| std::env::var(k).ok())?;
            let data = encode(&v, &pw)?;
            decode(&data, &pw)?;
            Some(json!({"file":write_copy(&dir,&data)?}))
        }
    })
    .await
    .ok()
    .flatten()
}

fn comparison(settings: Settings, active: &Settings) -> Option<Value> {
    // Return only field names for the running profile, never its node addresses.
    let saved = serde_json::to_value(settings).ok()?;
    let current = serde_json::to_value(active).ok()?;
    let changed: Vec<_> = saved
        .as_object()?
        .iter()
        .filter_map(|(key, value)| (current[key] != *value).then_some(key))
        .collect();
    Some(json!({"settings":saved,"changed":changed}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protected_settings_are_portable_not_wallet_secrets() {
        let prefs = Settings {
            network: "signet".into(),
            language: None,
            zoom: 1.,
            provider: "mullvad".into(),
            vpn: true,
            minutes: 3,
            economy: true,
            autosleep: true,
            notifications: false,
            tor: true,
            tx_tor: true,
            rpc_port: 38335,
            electrum: true,
            electrum_port: 50001,
            nodes: Default::default(),
        };
        let password = "local-test-passphrase";
        let mut bytes = encode(&prefs, password).unwrap();
        assert_ne!(bytes, encode(&prefs, password).unwrap());
        assert!(!bytes.windows(7).any(|s| s == b"mullvad"));
        let mut copy = decode(&bytes, password).unwrap();
        assert_eq!(copy.provider, "mullvad");
        assert_eq!(
            comparison(decode(&bytes, password).unwrap(), &prefs).unwrap()["changed"],
            json!([])
        );
        copy.rpc_port = 38337;
        copy.vpn = false;
        let result = comparison(copy, &prefs).unwrap();
        assert_eq!(result["changed"], json!(["rpc_port", "vpn"]));
        assert_eq!(prefs.rpc_port, 38335);
        let mut copy = decode(&bytes, password).unwrap();
        copy.minutes = 99;
        assert!(encode(&copy, password).is_none());
        assert!(decode(&bytes, "wrong").is_none());
        *bytes.last_mut().unwrap() ^= 1;
        assert!(decode(&bytes, password).is_none());
        assert!(decode(&bytes[..20], password).is_none());
    }
}
