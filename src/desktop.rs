//! Nido as a desktop app: opening its interface in the default browser, and where it
//! keeps its data when started from Nido.app or Nido.exe.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The networks the app switches between, in the order its interface offers them.
pub const NETWORKS: [&str; 3] = ["mainnet", "testnet4", "signet"];

/// The app's network until the user picks another.
pub const DEFAULT_NETWORK: &str = "mainnet";

/// Where the app keeps the network chosen in its interface, under its user folder.
const CHOSEN_NETWORK: &str = "red";

/// Nido's own port on `network`, next to Bitcoin Core's (8332, 48332, 38332, 18332, 18443)
/// but never on it: someone trying Nido may have Core running on the same machine.
pub fn default_port(network: &str) -> u16 {
    match network {
        "mainnet" | "bitcoin" => 8335,
        "testnet4" => 48335,
        "signet" => 38335,
        "testnet" | "testnet3" => 18335,
        _ => 18445,
    }
}

/// Keep the RPC address usable by wallets after a desktop port collision.
pub fn preferred_rpc_port(base: &Path, network: &str) -> u16 {
    std::fs::read_to_string(base.join(format!("rpc-port-{network}")))
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&port| port >= 1024)
        .unwrap_or_else(|| default_port(network))
}

pub fn save_rpc_port(base: &Path, network: &str, port: u16) -> std::io::Result<()> {
    let path = base.join(format!("rpc-port-{network}"));
    let temp = path.with_extension("tmp");
    std::fs::write(&temp, format!("{port}\n"))?;
    std::fs::rename(temp, path)
}

/// The app's per-user folder, as each system expects: Application Support on macOS, the
/// local (not roaming: the filters are large) AppData on Windows, the XDG data dir
/// elsewhere. `env` reads an environment variable.
pub fn base_dir(env: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    Some(if cfg!(target_os = "macos") {
        PathBuf::from(env("HOME")?).join("Library/Application Support/Nido")
    } else if cfg!(windows) {
        PathBuf::from(env("LOCALAPPDATA")?).join("Nido")
    } else {
        match env("XDG_DATA_HOME").filter(|d| !d.is_empty()) {
            Some(d) => PathBuf::from(d).join("nido"),
            None => PathBuf::from(env("HOME")?).join(".local/share/nido"),
        }
    })
}

/// The user's Downloads folder, where the app saves what the page downloads: the window
/// downloads nothing by itself. `env` reads an environment variable.
pub fn downloads_dir(env: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let home = if cfg!(windows) {
        env("USERPROFILE")
    } else {
        env("HOME")
    };
    Some(PathBuf::from(home?).join("Downloads"))
}

/// The per-user folder for `network`'s data: each network keeps its own.
#[cfg(test)]
pub fn data_dir(network: &str, env: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    Some(base_dir(env)?.join(network))
}

/// The network chosen in the app's interface, if it is one the app offers.
pub fn saved_network(base: &Path) -> Option<String> {
    let saved = std::fs::read_to_string(base.join(CHOSEN_NETWORK)).ok()?;
    let saved = saved.trim();
    NETWORKS.contains(&saved).then(|| saved.to_string())
}

pub fn save_network(base: &Path, network: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(base)?;
    std::fs::write(base.join(CHOSEN_NETWORK), format!("{network}\n"))
}

/// Where the app keeps the size of its interface: one for every network, whose ports differ.
const ZOOM: &str = "zoom";
pub const ZOOM_RANGE: std::ops::RangeInclusive<f64> = 0.5..=3.0;

/// The size chosen in the app's interface, 1 until one is.
pub fn saved_zoom(base: &Path) -> f64 {
    let saved = std::fs::read_to_string(base.join(ZOOM))
        .ok()
        .and_then(|z| z.trim().parse().ok());
    saved.filter(|z| ZOOM_RANGE.contains(z)).unwrap_or(1.0)
}

pub fn save_zoom(base: &Path, zoom: f64) -> std::io::Result<()> {
    std::fs::create_dir_all(base)?;
    std::fs::write(base.join(ZOOM), format!("{zoom}\n"))
}

/// Where the app keeps the language of its interface: one for every network, as each one
/// has its own port and so its own browser storage.
const LANGUAGE: &str = "idioma";

/// The languages of the interface.
pub const LANGUAGES: [&str; 2] = ["es", "en"];

/// The language chosen in the app's interface, if one was.
pub fn saved_language(base: &Path) -> Option<String> {
    let saved = std::fs::read_to_string(base.join(LANGUAGE)).ok()?;
    LANGUAGES
        .contains(&saved.trim())
        .then(|| saved.trim().to_string())
}

pub fn save_language(base: &Path, language: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(base)?;
    std::fs::write(base.join(LANGUAGE), format!("{language}\n"))
}

pub const LAYOUTS: [&str; 4] = [
    "original",
    "wallets-first",
    "classic-terminal",
    "node-monitor",
];

pub fn saved_layout(base: &Path) -> &'static str {
    let layout = std::fs::read_to_string(base.join("interfaz")).unwrap_or_default();
    LAYOUTS
        .into_iter()
        .find(|value| *value == layout.trim())
        .unwrap_or("original")
}

pub fn save_layout(base: &Path, layout: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(base)?;
    let unique = getrandom::u64().map_err(std::io::Error::other)?;
    let tmp = base.join(format!("interfaz-{unique:016x}.tmp"));
    let result =
        crate::vault::write_plain_atomically(&tmp, &base.join("interfaz"), layout.as_bytes());
    if result.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    result
}

/// Where the app keeps whether it starts with Tor: one choice for every network.
const TOR: &str = "tor";

/// Whether the app starts with Tor: yes until the user chooses blocks in the clear, and a
/// choice it cannot read keeps Tor on: better no connection than one without Tor.
pub fn saved_tor(base: &Path) -> bool {
    std::fs::read_to_string(base.join(TOR)).map_or(true, |saved| saved.trim() != "0")
}

/// The folder of Nido's own Tor (Arti's state and cache) under `home`.
/// Not "tor": that is the file of the choice to use it, in the same folder.
pub fn tor_dir(home: &Path) -> PathBuf {
    home.join("arti")
}

/// Whether the user ever chose a Tor level in the app: until then, the first start offers it.
pub fn tor_level_chosen(base: &Path) -> bool {
    [TOR, TX_TOR, SYSTEM_TOR]
        .iter()
        .any(|f| base.join(f).exists())
}

pub fn save_tor(base: &Path, on: bool) -> std::io::Result<()> {
    std::fs::create_dir_all(base)?;
    std::fs::write(base.join(TOR), if on { "1\n" } else { "0\n" })
}

/// Where the app keeps whether, without Tor mode, transactions still go out through Tor.
const TX_TOR: &str = "tx-tor";

/// Whether transactions go out through Tor outside Tor mode. Through Tor until the user
/// chooses clearnet; a choice it cannot read keeps Tor: better no send than one without it.
pub fn saved_tx_tor(base: &Path) -> bool {
    match std::fs::read_to_string(base.join(TX_TOR)) {
        Ok(saved) => saved.trim() != "0",
        Err(_) => true,
    }
}

pub fn save_tx_tor(base: &Path, on: bool) -> std::io::Result<()> {
    std::fs::create_dir_all(base)?;
    std::fs::write(base.join(TX_TOR), if on { "1\n" } else { "0\n" })
}

/// A system that already sends everything through its own Tor, and that Tor's SOCKS5 proxy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemTor {
    pub name: &'static str,
    pub proxy: SocketAddr,
}

fn is_tails(root: &Path) -> bool {
    let os_release = std::fs::read_to_string(root.join("etc/os-release")).unwrap_or_default();
    os_release.contains("TAILS_PRODUCT_NAME") || root.join("etc/amnesia/version").exists()
}

/// What Tails keeps of Nido's folder across reboots: only what is in the Persistent Folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TailsStorage {
    /// Nido already keeps its data in the Persistent Folder.
    Persistent,
    /// The Persistent Folder (the path) is there: Nido can move its data into it.
    Available(PathBuf),
    /// No Persistent Folder: everything Nido keeps goes away at the next reboot.
    Missing,
}

/// The Persistent Folder, `~/Persistent`, while the Persistent Storage is unlocked: before
/// that, or without the Persistent Folder feature, writing there would still go to memory.
fn persistent_folder(root: &Path, home: &Path) -> Option<PathBuf> {
    let folder = home.join("Persistent");
    (root.join("live/persistence/TailsData_unlocked").is_dir() && folder.is_dir()).then_some(folder)
}

/// On Tails, Nido's folder in the Persistent Folder, once the user moved it there. A folder
/// chosen with XDG_DATA_HOME wins.
pub fn persistent_base(root: &Path, env: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    if env("XDG_DATA_HOME").is_some_and(|d| !d.is_empty()) || !is_tails(root) {
        return None;
    }
    let dir = persistent_folder(root, Path::new(&env("HOME")?))?.join("nido");
    dir.is_dir().then_some(dir)
}

/// Whether Tails keeps `base` across reboots, when Nido runs on Tails.
pub fn tails_storage(root: &Path, home: &Path, base: &Path) -> Option<TailsStorage> {
    if !is_tails(root) {
        return None;
    }
    let folder = persistent_folder(root, home);
    Some(match folder {
        Some(f) if base == f.join("nido") => TailsStorage::Persistent,
        Some(f) => TailsStorage::Available(f),
        None => TailsStorage::Missing,
    })
}

/// Copy everything in `base` to `persistent`/nido. It is copied beside first and renamed at
/// the end, so a copy cut halfway never becomes the folder the next start picks.
pub fn move_into(base: &Path, persistent: &Path) -> std::io::Result<PathBuf> {
    let target = persistent.join("nido");
    let partial = persistent.join("nido.partial");
    let _ = std::fs::remove_dir_all(&partial);
    copy_tree(base, &partial)?;
    std::fs::rename(&partial, &target)?;
    Ok(target)
}

// Folders keep their permissions (Tor refuses a folder others can read); anything that is
// neither a file nor a folder (sockets, links) stays behind.
fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    std::fs::set_permissions(to, std::fs::metadata(from)?.permissions())?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            copy_tree(&entry.path(), &to.join(entry.file_name()))?;
        } else if kind.is_file() {
            std::fs::copy(entry.path(), to.join(entry.file_name()))?;
        }
    }
    Ok(())
}

/// The system's own Tor, when Nido runs under `root` on Tails or on a Whonix Workstation.
/// Tails: the system-wide SocksPort 9050 (tails.net, design/stream_isolation). Whonix:
/// the Gateway's port for custom applications, 9153; on Qubes-Whonix the Gateway is the
/// address qubesdb gives (whonix.org/wiki/Stream_Isolation).
pub fn system_tor(root: &Path) -> Option<SystemTor> {
    if is_tails(root) {
        return Some(SystemTor {
            name: "Tails",
            proxy: SocketAddr::from(([127, 0, 0, 1], 9050)),
        });
    }
    if !root
        .join("usr/share/anon-ws-base-files/workstation")
        .exists()
    {
        return None;
    }
    let gateway = match root.join("usr/share/qubes/marker-vm").exists() {
        true => qubes_gateway()?,
        false => IpAddr::from([10, 152, 152, 10]),
    };
    Some(SystemTor {
        name: "Whonix",
        proxy: SocketAddr::new(gateway, 9153),
    })
}

fn qubes_gateway() -> Option<IpAddr> {
    let out = Command::new("qubesdb-read")
        .arg("/qubes-gateway")
        .output()
        .ok()?;
    String::from_utf8(out.stdout).ok()?.trim().parse().ok()
}

/// Where the app keeps the choice of the system's Tor: the proxy it uses.
const SYSTEM_TOR: &str = "tor-sistema";

/// The system's Tor proxy, when the user chose it in the app.
pub fn saved_system_proxy(base: &Path) -> Option<SocketAddr> {
    std::fs::read_to_string(base.join(SYSTEM_TOR))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Keep the system's Tor proxy as the app's choice, or forget it with `None`.
pub fn save_system_proxy(base: &Path, proxy: Option<SocketAddr>) -> std::io::Result<()> {
    match proxy {
        Some(proxy) => {
            std::fs::create_dir_all(base)?;
            std::fs::write(base.join(SYSTEM_TOR), format!("{proxy}\n"))
        }
        None => match std::fs::remove_file(base.join(SYSTEM_TOR)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        },
    }
}

/// Where the app keeps the RPC password set in its interface.
const PASSWORD: &str = "clave";

/// The RPC password set in the app's interface, if any.
pub fn saved_password(base: &Path) -> Option<String> {
    std::fs::read_to_string(base.join(PASSWORD))
        .ok()
        .filter(|p| !p.is_empty())
}

/// Keep the password readable by the user alone, replacing the old one in one step. The
/// temporary file is always new (a leftover could have looser permissions) and never stays.
pub fn save_password(base: &Path, password: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(base)?;
    let tmp = base.join(format!("{PASSWORD}.nueva"));
    let _ = std::fs::remove_file(&tmp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options
        .open(&tmp)
        .and_then(|mut f| std::io::Write::write_all(&mut f, password.as_bytes()))
        .and_then(|_| std::fs::rename(&tmp, base.join(PASSWORD)));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// A fresh install gets its own random RPC password, kept like one set in the interface. An
/// install from before, with a network folder already there, keeps the old default: its
/// Sparrow already uses it. None also when the password cannot be kept, so every start
/// agrees on one password.
pub fn first_password(base: &Path) -> Option<String> {
    // regtest and testnet: early builds of the app kept their data there.
    if legacy_password(base) {
        return None;
    }
    let password = random_password();
    save_password(base, &password).ok()?;
    Some(password)
}

pub fn legacy_password(base: &Path) -> bool {
    NETWORKS
        .iter()
        .chain(&["regtest", "testnet"])
        .any(|network| base.join(network).is_dir())
}

/// 24 letters and digits, about 143 bits.
fn random_password() -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::new();
    while out.len() < 24 {
        let mut byte = [0u8];
        getrandom::fill(&mut byte).expect("no randomness for a password");
        // 248 = 4 * 62: drop the rest so every character is equally likely.
        if byte[0] < 248 {
            out.push(CHARS[(byte[0] % 62) as usize] as char);
        }
    }
    out
}

/// The address a browser on this machine reaches Nido at: a wildcard listen host is
/// reached through loopback, and an IPv6 host needs brackets.
pub fn url(listen_host: &str, port: u16) -> String {
    let host = match listen_host {
        "" | "0.0.0.0" => "127.0.0.1".to_string(),
        "::" => "[::1]".to_string(),
        h if h.contains(':') => format!("[{h}]"),
        h => h.to_string(),
    };
    format!("http://{host}:{port}/")
}

/// Ask the operating system to open `url`. A machine without a desktop just logs why.
pub fn open(url: &str) {
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(windows)]
    let mut cmd = {
        let mut c = Command::new("rundll32");
        c.args(["url.dll,FileProtocolHandler", url]);
        c
    };
    #[cfg(not(any(target_os = "macos", windows)))]
    let mut cmd = {
        let mut c = Command::new("xdg-open");
        c.arg(url);
        c
    };
    match cmd.spawn() {
        // Reap it so it does not linger as a zombie.
        Ok(mut child) => drop(std::thread::spawn(move || child.wait())),
        Err(e) => {
            tracing::warn!(target: crate::logs::SAFE, "no se pudo abrir el navegador en {url}: {e}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wildcard_host_is_opened_through_loopback() {
        assert_eq!(url("0.0.0.0", 8332), "http://127.0.0.1:8332/");
        assert_eq!(url("::", 8332), "http://[::1]:8332/");
    }

    #[test]
    fn the_data_goes_in_the_users_folder_for_the_system() {
        let env = |k: &str| match k {
            "HOME" => Some("/home/ana".to_string()),
            "LOCALAPPDATA" => Some(r"C:\Users\ana\AppData\Local".to_string()),
            _ => None,
        };
        let dir = data_dir("mainnet", env).unwrap();
        if cfg!(target_os = "macos") {
            assert_eq!(
                dir,
                PathBuf::from("/home/ana/Library/Application Support/Nido/mainnet")
            );
        } else if cfg!(windows) {
            assert_eq!(
                dir,
                PathBuf::from(r"C:\Users\ana\AppData\Local")
                    .join("Nido")
                    .join("mainnet")
            );
        } else {
            assert_eq!(dir, PathBuf::from("/home/ana/.local/share/nido/mainnet"));
            let xdg = |k: &str| (k == "XDG_DATA_HOME").then(|| "/data".to_string());
            assert_eq!(
                data_dir("signet", xdg).unwrap(),
                PathBuf::from("/data/nido/signet")
            );
        }
        assert_eq!(data_dir("mainnet", |_| None), None);
    }

    #[test]
    fn each_network_has_its_own_port_never_one_of_cores() {
        assert_eq!(default_port("mainnet"), 8335);
        assert_eq!(default_port("testnet4"), 48335);
        assert_eq!(default_port("signet"), 38335);
        assert_eq!(default_port("testnet"), 18335);
        assert_eq!(default_port("regtest"), 18445);
        let core = [
            8332, 48332, 38332, 18332, 18443, 8333, 48333, 38333, 18333, 18444,
        ];
        for net in ["mainnet", "testnet4", "signet", "testnet", "regtest"] {
            assert!(!core.contains(&default_port(net)), "{net}");
        }
    }

    #[test]
    fn the_chosen_network_is_remembered_and_only_a_known_one() {
        let base = std::env::temp_dir().join(format!("nido-red-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(saved_network(&base), None);
        save_network(&base, "signet").unwrap();
        assert_eq!(saved_network(&base).as_deref(), Some("signet"));
        std::fs::write(base.join("red"), "regtest\n").unwrap();
        assert_eq!(
            saved_network(&base),
            None,
            "only the app's networks are taken"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn downloads_go_in_the_users_downloads_folder() {
        let home = |k: &str| (k == "HOME" || k == "USERPROFILE").then(|| "/home/ana".to_string());
        assert_eq!(
            downloads_dir(home),
            Some(PathBuf::from("/home/ana/Downloads"))
        );
        assert_eq!(downloads_dir(|_| None), None);
    }

    #[test]
    fn tors_folder_and_the_choice_to_use_it_live_side_by_side() {
        let base = std::env::temp_dir().join(format!("nido-tor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            saved_tor(&base),
            "nothing chosen: blocks and transactions through Tor"
        );
        save_tor(&base, true).unwrap();
        std::fs::create_dir_all(tor_dir(&base)).expect("Tor's folder, with the choice saved");
        assert!(saved_tor(&base));
        save_tor(&base, false).unwrap();
        assert!(!saved_tor(&base), "the choice can still change");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_tor_level_counts_as_chosen_once_any_of_its_choices_is_saved() {
        let base = std::env::temp_dir().join(format!("nido-tor-chosen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        assert!(!tor_level_chosen(&base), "a new install has not chosen");
        save_tx_tor(&base, true).unwrap();
        assert!(
            tor_level_chosen(&base),
            "transactions through Tor, blocks in the clear"
        );
        std::fs::remove_file(base.join(TX_TOR)).unwrap();
        save_tor(&base, false).unwrap();
        assert!(tor_level_chosen(&base));
        std::fs::remove_file(base.join(TOR)).unwrap();
        save_system_proxy(&base, Some("127.0.0.1:9050".parse().unwrap())).unwrap();
        assert!(tor_level_chosen(&base), "the system's Tor");
        std::fs::remove_dir_all(&base).unwrap();
    }

    // A fake filesystem root with `files` (path under the root, contents).
    fn root_with(name: &str, files: &[(&str, &str)]) -> PathBuf {
        let root = std::env::temp_dir().join(format!("nido-root-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (path, contents) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        root
    }

    #[test]
    fn tails_is_found_by_its_os_release_and_uses_its_tor_on_9050() {
        let root = root_with(
            "tails",
            &[(
                "etc/os-release",
                "NAME=\"Tails\"\nTAILS_PRODUCT_NAME=\"Tails\"\n",
            )],
        );
        let found = system_tor(&root).expect("Tails");
        assert_eq!(
            (found.name, found.proxy),
            ("Tails", "127.0.0.1:9050".parse().unwrap())
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    // A Tails root and its home: with the Persistent Storage unlocked and the Persistent
    // Folder on when `persistent`.
    fn tails_with(name: &str, persistent: bool) -> (PathBuf, PathBuf) {
        let root = root_with(
            name,
            &[("etc/os-release", "TAILS_PRODUCT_NAME=\"Tails\"\n")],
        );
        let home = root.join("home/amnesia");
        std::fs::create_dir_all(&home).unwrap();
        if persistent {
            std::fs::create_dir_all(root.join("live/persistence/TailsData_unlocked")).unwrap();
            std::fs::create_dir_all(home.join("Persistent")).unwrap();
        }
        (root, home)
    }

    #[test]
    fn on_tails_the_persistent_folder_is_offered_and_used_once_nido_moved_there() {
        let (root, home) = tails_with("persist", true);
        let env = |k: &str| (k == "HOME").then(|| home.to_string_lossy().into_owned());
        let ram = home.join(".local/share/nido");
        assert_eq!(persistent_base(&root, env), None, "not moved yet");
        assert_eq!(
            tails_storage(&root, &home, &ram),
            Some(TailsStorage::Available(home.join("Persistent")))
        );

        std::fs::create_dir_all(ram.join("mainnet/tor")).unwrap();
        std::fs::write(ram.join("rpc-password"), "secreto\n").unwrap();
        std::fs::write(ram.join("mainnet/headers"), [7u8; 80]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                ram.join("mainnet/tor"),
                std::fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
        std::fs::create_dir_all(home.join("Persistent/nido.partial/viejo")).unwrap();
        let moved = move_into(&ram, &home.join("Persistent")).unwrap();

        assert_eq!(moved, home.join("Persistent/nido"));
        assert_eq!(
            std::fs::read_to_string(moved.join("rpc-password")).unwrap(),
            "secreto\n",
            "Sparrow's password goes too"
        );
        assert_eq!(
            std::fs::read(moved.join("mainnet/headers")).unwrap(),
            vec![7u8; 80]
        );
        assert!(
            !moved.join("viejo").exists(),
            "a copy cut halfway before is not mixed in"
        );
        assert!(!home.join("Persistent/nido.partial").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(moved.join("mainnet/tor"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700, "Tor's folder stays private");
        }
        assert_eq!(persistent_base(&root, env), Some(moved.clone()));
        assert_eq!(
            tails_storage(&root, &home, &moved),
            Some(TailsStorage::Persistent)
        );
        let elsewhere = |k: &str| match k {
            "HOME" => Some(home.to_string_lossy().into_owned()),
            "XDG_DATA_HOME" => Some("/media/usb".to_string()),
            _ => None,
        };
        assert_eq!(
            persistent_base(&root, elsewhere),
            None,
            "a folder chosen by hand wins"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn on_tails_without_a_persistent_folder_nido_says_its_data_goes_at_reboot() {
        let (root, home) = tails_with("ram", false);
        // A Persistent folder in memory, with the storage still locked, is not persistent.
        std::fs::create_dir_all(home.join("Persistent/nido")).unwrap();
        let env = |k: &str| (k == "HOME").then(|| home.to_string_lossy().into_owned());
        assert_eq!(persistent_base(&root, env), None);
        assert_eq!(
            tails_storage(&root, &home, &home.join(".local/share/nido")),
            Some(TailsStorage::Missing)
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn outside_tails_nothing_changes_where_nido_keeps_its_data() {
        let root = root_with("no-tails", &[("etc/os-release", "ID=debian\n")]);
        let home = root.join("home/ana");
        std::fs::create_dir_all(home.join("Persistent/nido")).unwrap();
        std::fs::create_dir_all(root.join("live/persistence/TailsData_unlocked")).unwrap();
        let env = |k: &str| (k == "HOME").then(|| home.to_string_lossy().into_owned());
        assert_eq!(persistent_base(&root, env), None);
        assert_eq!(
            tails_storage(&root, &home, &home.join(".local/share/nido")),
            None
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_whonix_workstation_is_found_by_its_marker_and_uses_the_gateways_port_for_apps() {
        let root = root_with(
            "whonix",
            &[("usr/share/anon-ws-base-files/workstation", "")],
        );
        let found = system_tor(&root).expect("Whonix");
        assert_eq!(
            (found.name, found.proxy),
            ("Whonix", "10.152.152.10:9153".parse().unwrap())
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn any_other_system_has_no_tor_of_its_own() {
        let root = root_with(
            "debian",
            &[("etc/os-release", "NAME=\"Debian GNU/Linux\"\nID=debian\n")],
        );
        assert!(system_tor(&root).is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_choice_of_the_systems_tor_keeps_its_proxy_until_another_level_is_chosen() {
        let base = std::env::temp_dir().join(format!("nido-systor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(saved_system_proxy(&base), None);
        let proxy: std::net::SocketAddr = "127.0.0.1:9050".parse().unwrap();
        save_system_proxy(&base, Some(proxy)).unwrap();
        assert_eq!(saved_system_proxy(&base), Some(proxy));
        save_system_proxy(&base, None).unwrap();
        assert_eq!(saved_system_proxy(&base), None);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn transactions_go_through_tor_until_the_user_chooses_clearnet() {
        let base = std::env::temp_dir().join(format!("nido-tx-tor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        assert!(saved_tx_tor(&base), "nothing chosen: through Tor");
        save_tx_tor(&base, false).unwrap();
        assert!(!saved_tx_tor(&base));
        save_tx_tor(&base, true).unwrap();
        assert!(saved_tx_tor(&base));
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_password_is_kept_for_the_user_alone() {
        let base = std::env::temp_dir().join(format!("nido-clave-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(saved_password(&base), None);
        // A leftover temporary file with looser permissions is not reused.
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("clave.nueva"), "vieja").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                base.join("clave.nueva"),
                std::fs::Permissions::from_mode(0o644),
            )
            .unwrap();
        }
        save_password(&base, "otra clave").unwrap();
        assert_eq!(saved_password(&base).as_deref(), Some("otra clave"));
        assert!(!base.join("clave.nueva").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(base.join("clave"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // A failed save leaves nothing behind and keeps the old one.
        std::fs::remove_file(base.join("clave")).unwrap();
        std::fs::create_dir(base.join("clave")).unwrap();
        assert!(save_password(&base, "tercera").is_err());
        assert!(!base.join("clave.nueva").exists());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_concrete_host_is_opened_as_given() {
        assert_eq!(url("127.0.0.1", 8332), "http://127.0.0.1:8332/");
        assert_eq!(url("192.0.2.1", 38332), "http://192.0.2.1:38332/");
        assert_eq!(url("fd7a::1", 8332), "http://[fd7a::1]:8332/");
    }
}
