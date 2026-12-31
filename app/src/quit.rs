//! Only an explicit desktop quit enters this sequence. Never signal processes by PID.
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static BUSY: AtomicBool = AtomicBool::new(false);
extern "C" {
    fn nido_client_step(vault: i32, request: i32) -> i32;
    fn nido_quit_warning();
}

fn close(mut step: impl FnMut(bool, bool) -> i32, mut wait: impl FnMut()) -> bool {
    for vault in [false, true] {
        let mut status = step(vault, true);
        for _ in 0..80 {
            if status != 1 {
                break;
            }
            wait();
            status = step(vault, false);
        }
        if status != 0 {
            return false;
        }
    }
    true
}

/// Use only the normal wallet request. Never force exit or unmount a vault.
pub(super) fn wallets_only() {
    std::thread::spawn(|| {
        if !BUSY.load(Ordering::SeqCst) {
            unsafe {
                nido_client_step(0, 1);
            }
        }
    });
}

pub(super) fn begin(app: &tauri::AppHandle) {
    if BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    super::macos_events::event(b'Q');
    let app = app.clone();
    std::thread::spawn(move || {
        // SAFETY: fixed integer flags, AppKit calls dispatched to the main queue.
        if !close(
            |vault, request| unsafe { nido_client_step(vault.into(), request.into()) },
            || std::thread::sleep(Duration::from_millis(250)),
        ) {
            unsafe { nido_quit_warning() };
        }
        app.exit(0);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn both_wallets_must_finish_first() {
        let mut calls = vec![];
        assert!(close(
            |vault, request| {
                calls.push((vault, request));
                i32::from(request)
            },
            || {}
        ));
        assert_eq!(
            calls,
            [(false, true), (false, false), (true, true), (true, false)]
        );
    }
    #[test]
    fn cancelled_wallet_or_timeout_never_touches_vault() {
        for result in [-1, 1] {
            assert!(!close(
                |vault, _| {
                    assert!(!vault);
                    result
                },
                || {}
            ));
        }
    }
    #[test]
    fn no_launch_when_absent_and_busy_vault_warns() {
        assert!(close(|_, _| 0, || panic!()));
        assert!(!close(|vault, _| if vault { -1 } else { 0 }, || panic!()));
    }
}
