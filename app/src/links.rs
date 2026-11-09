//! The window shows only Nido. The few web pages its interface links to, such as who makes
//! Nido, open in the system's browser instead of replacing Nido in the window.

use std::process::Command;

/// The sites the interface links to.
const SITES: [&str; 2] = ["semillabitcoin.com", "www.semillabitcoin.com"];

/// Whether `url` is one of the interface's links, to open in the browser: https, to one of
/// `SITES` exactly, and nothing else in the address that could send it elsewhere.
pub fn outside(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    SITES.contains(&host)
}

/// Open `url` in the system's browser.
pub fn open(url: &str) {
    let mut cmd = if cfg!(target_os = "macos") {
        Command::new("open")
    } else if cfg!(windows) {
        let mut cmd = Command::new("rundll32");
        cmd.arg("url.dll,FileProtocolHandler");
        cmd
    } else {
        Command::new("xdg-open")
    };
    let _ = cmd.arg(url).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_interfaces_links_open_in_the_browser() {
        assert!(outside("https://semillabitcoin.com"));
        assert!(outside("https://semillabitcoin.com/"));
        assert!(outside("https://www.semillabitcoin.com/nido?x=1#y"));
    }

    #[test]
    fn nido_and_anything_else_stay_in_the_window() {
        for url in [
            "http://127.0.0.1:8335/",
            "tauri://localhost/index.html",
            "http://semillabitcoin.com/",
            "https://semillabitcoin.com.example.org/",
            "https://semillabitcoin.com@example.org/",
            "https://semillabitcoin.com:8443/",
            "https://example.org/semillabitcoin.com",
            "file:///etc/passwd",
        ] {
            assert!(!outside(url), "{url}");
        }
    }
}
