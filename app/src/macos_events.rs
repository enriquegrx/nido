//! Dedicated stdin pipe from the app to its own child. No file, network endpoint
//! or ambient listener can unlock the UI. Never wait for the child on AppKit.
use super::{Nido, WINDOW};
use std::io::Write;
use std::sync::{mpsc, Arc, OnceLock};
use tauri::{AppHandle, Manager};

extern "C" {
    fn nido_register_events(send: extern "C" fn(u8));
    fn nido_request_notices();
    fn nido_notice(kind: u8, english: u8);
}

static EVENTS: OnceLock<mpsc::Sender<u8>> = OnceLock::new();

pub(super) extern "C" fn event(code: u8) {
    if matches!(code, b'L' | b'K') {
        super::macos_tray::redact();
    }
    if let Some(tx) = EVENTS.get() {
        let _ = tx.send(code);
    }
}

pub(super) fn listen(nido: Arc<Nido>) {
    let (tx, rx) = mpsc::channel();
    if EVENTS.set(tx).is_err() {
        return;
    }
    std::thread::spawn(move || {
        for code in rx {
            if let Ok(mut child) = nido.child.lock() {
                if let Some(pipe) = child.as_mut().and_then(|c| c.stdin.as_mut()) {
                    let _ = pipe.write_all(&[code]);
                }
            }
        }
    });
    // SAFETY: event is a static callback and setup runs on AppKit's main thread.
    unsafe { nido_register_events(event) }
}

fn alert(line: &str) -> Option<(u8, u8)> {
    let (language, name) = line.strip_prefix("NIDO_NOTICE ")?.split_once(' ')?;
    let language = match language {
        "es" => 0,
        "en" => 1,
        _ => return None,
    };
    let kind = match name {
        "vpn_down" => 0,
        "vpn_up" => 1,
        "tor_down" => 2,
        "peers_lost" => 3,
        "scan_done" => 4,
        "update" => 5,
        "receipt" => 6,
        "ready" => 7,
        "filters" => 8,
        _ => return None,
    };
    Some((kind, language))
}

pub(super) fn handle(app: &AppHandle, line: &str) {
    if matches!(line, "NIDO_REDACT" | "NIDO_WINDOW_LOCKED") {
        super::macos_tray::redact();
    }
    if line == "NIDO_GUARD_WALLETS" {
        super::quit::wallets_only();
    } else if line == "NIDO_QUIT_CLIENTS" {
        super::quit::begin(app);
    } else if line == "NIDO_WINDOW_LOCKED" {
        if let Some(window) = app.get_webview_window(WINDOW) {
            // The sidecar has already locked this session. Clear even a dormant
            // page before the old contents could become visible again.
            let _ = window.hide();
            let _ = window
                .eval("document.documentElement.classList.add('screen-secure');location.reload()");
        }
    } else if line == "NIDO_REFRESH_STATUS" {
        if let Some(window) = app.get_webview_window(WINDOW) {
            let _ = window.eval("window.dispatchEvent(new Event('nido-resume'))");
        }
    } else if line == "NIDO_REQUEST_NOTICES" {
        // SAFETY: takes no pointers. The app forwards the permission asynchronously.
        unsafe { nido_request_notices() };
    } else if let Some((kind, english)) = alert(line) {
        // SAFETY: only enum discriminants ever cross this boundary.
        unsafe { nido_notice(kind, english) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_known_events_and_languages_can_be_displayed() {
        assert_eq!(alert("NIDO_NOTICE es scan_done"), Some((4, 0)));
        assert_eq!(alert("NIDO_NOTICE en vpn_up"), Some((1, 1)));
        assert_eq!(alert("NIDO_NOTICE en receipt"), Some((6, 1)));
        assert_eq!(alert("NIDO_NOTICE es ready"), Some((7, 0)));
        for msg in [
            "NIDO_NOTICE en receipt 200000",
            "NIDO_NOTICE en vpn_up address",
            "NIDO_NOTICE xx vpn_down",
            "NIDO_NOTICE es unknown",
            "NIDO_NOTICE es update\n",
        ] {
            assert!(alert(msg).is_none());
        }
    }
}
