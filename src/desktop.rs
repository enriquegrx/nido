//! Nido as a desktop app: opening its interface in the default browser, and where it
//! keeps its data when started from Nido.app or Nido.exe.

use std::path::PathBuf;
use std::process::Command;

/// The per-user folder for `network`'s data, as each system expects: Application Support
/// on macOS, the local (not roaming: the filters are large) AppData on Windows, the XDG
/// data dir elsewhere. `env` reads an environment variable.
pub fn data_dir(network: &str, env: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let base = if cfg!(target_os = "macos") {
        PathBuf::from(env("HOME")?).join("Library/Application Support/Nido")
    } else if cfg!(windows) {
        PathBuf::from(env("LOCALAPPDATA")?).join("Nido")
    } else {
        match env("XDG_DATA_HOME").filter(|d| !d.is_empty()) {
            Some(d) => PathBuf::from(d).join("nido"),
            None => PathBuf::from(env("HOME")?).join(".local/share/nido"),
        }
    };
    Some(base.join(network))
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
        Err(e) => tracing::warn!("no se pudo abrir el navegador en {url}: {e}"),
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
            assert_eq!(dir, PathBuf::from("/home/ana/Library/Application Support/Nido/mainnet"));
        } else if cfg!(windows) {
            assert_eq!(dir, PathBuf::from(r"C:\Users\ana\AppData\Local").join("Nido").join("mainnet"));
        } else {
            assert_eq!(dir, PathBuf::from("/home/ana/.local/share/nido/mainnet"));
            let xdg = |k: &str| (k == "XDG_DATA_HOME").then(|| "/data".to_string());
            assert_eq!(data_dir("signet", xdg).unwrap(), PathBuf::from("/data/nido/signet"));
        }
        assert_eq!(data_dir("mainnet", |_| None), None);
    }

    #[test]
    fn a_concrete_host_is_opened_as_given() {
        assert_eq!(url("127.0.0.1", 8332), "http://127.0.0.1:8332/");
        assert_eq!(url("192.0.2.1", 38332), "http://192.0.2.1:38332/");
        assert_eq!(url("fd7a::1", 8332), "http://[fd7a::1]:8332/");
    }
}
