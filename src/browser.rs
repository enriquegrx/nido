//! Opening Nido's interface in the default browser when it is started by hand.

use std::process::Command;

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
    fn a_concrete_host_is_opened_as_given() {
        assert_eq!(url("127.0.0.1", 8332), "http://127.0.0.1:8332/");
        assert_eq!(url("192.0.2.1", 38332), "http://192.0.2.1:38332/");
        assert_eq!(url("fd7a::1", 8332), "http://[fd7a::1]:8332/");
    }
}
