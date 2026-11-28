//! Faults the scenarios cause, read from the environment in debug builds only: a release
//! build never reads these variables.
//! - `NIDO_TEST_RESTART_AT=<h>`: the shared node is restarted once when its filters reach
//!   height h, as a stall restarts it.
//! - `NIDO_TEST_FAIL_BLOCK=first|after-sync`: the first matched block applied (or the first
//!   once the shared scan reached the tip) fails once, as a block that never comes does.
//! - `NIDO_TEST_FAIL_GAP_BLOCK=1`: the first matched block a gap fill applies fails once, as
//!   a block that never comes does.
//! - `NIDO_TEST_EXACT_SNAPSHOT=1`: a node started from Nido's headers holds them from its
//!   start up only, as on mainnet, where an old start is far below the snapshot root; on
//!   regtest the root is genesis and every node would hold every header.
//! - `NIDO_TEST_CHECKPOINT_AT=<h>`: the shared scan saves the wallets' checkpoints once when
//!   its filters reach height h, as it does every few minutes.
//! - `NIDO_TEST_HOLD_AT=<h>`: the shared scan stops taking the node's events once its filters
//!   reach height h, so Nido can be stopped halfway through a pass.
//! - `NIDO_TEST_GAP_CHECKPOINT_AT=<h>`, `NIDO_TEST_GAP_HOLD_AT=<h>`: the same for a gap fill,
//!   whose task then waits forever, answering only a shutdown's request to save.
//! - `NIDO_TEST_LATE_APPLY=1`: the shared scan applies its matched blocks only once its
//!   filters reach the tip, so a checkpoint finds them still pending.
//! - `NIDO_TEST_NO_FETCHER=1`: the node that asks for blocks carried past a restart does not
//!   start, as when Nido's headers lack the block below them.

#[cfg(debug_assertions)]
use std::sync::OnceLock;
#[cfg(debug_assertions)]
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(debug_assertions)]
fn value(cell: &'static OnceLock<Option<String>>, var: &str) -> Option<&'static str> {
    cell.get_or_init(|| std::env::var(var).ok()).as_deref()
}

/// Whether to restart the shared node now that its filters reached `height`.
pub fn restart_at(height: u32) -> bool {
    #[cfg(debug_assertions)]
    {
        static VALUE: OnceLock<Option<String>> = OnceLock::new();
        static FIRED: AtomicBool = AtomicBool::new(false);
        let due =
            value(&VALUE, "NIDO_TEST_RESTART_AT").and_then(|v| v.parse().ok()) == Some(height);
        due && !FIRED.swap(true, Ordering::SeqCst)
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = height;
        false
    }
}

/// Whether the block about to be applied fails; `scanned`: the shared scan reached the tip.
pub fn fail_block(scanned: bool) -> bool {
    #[cfg(debug_assertions)]
    {
        static VALUE: OnceLock<Option<String>> = OnceLock::new();
        static FIRED: AtomicBool = AtomicBool::new(false);
        let due = match value(&VALUE, "NIDO_TEST_FAIL_BLOCK") {
            Some("first") => true,
            Some("after-sync") => scanned,
            _ => false,
        };
        due && !FIRED.swap(true, Ordering::SeqCst)
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = scanned;
        false
    }
}

/// Whether a node's header snapshot starts exactly at its start height.
pub fn exact_snapshot() -> bool {
    #[cfg(debug_assertions)]
    {
        static VALUE: OnceLock<Option<String>> = OnceLock::new();
        value(&VALUE, "NIDO_TEST_EXACT_SNAPSHOT") == Some("1")
    }
    #[cfg(not(debug_assertions))]
    {
        false
    }
}

/// Whether the node for carried blocks fails to start.
pub fn no_fetcher() -> bool {
    #[cfg(debug_assertions)]
    {
        static VALUE: OnceLock<Option<String>> = OnceLock::new();
        value(&VALUE, "NIDO_TEST_NO_FETCHER") == Some("1")
    }
    #[cfg(not(debug_assertions))]
    {
        false
    }
}

/// Whether the gap block about to be applied fails.
pub fn fail_gap_block() -> bool {
    #[cfg(debug_assertions)]
    {
        static VALUE: OnceLock<Option<String>> = OnceLock::new();
        static FIRED: AtomicBool = AtomicBool::new(false);
        value(&VALUE, "NIDO_TEST_FAIL_GAP_BLOCK") == Some("1")
            && !FIRED.swap(true, Ordering::SeqCst)
    }
    #[cfg(not(debug_assertions))]
    {
        false
    }
}

/// Whether to save the checkpoints now that the shared scan's filters reached `height`.
pub fn checkpoint_at(height: u32) -> bool {
    #[cfg(debug_assertions)]
    {
        static VALUE: OnceLock<Option<String>> = OnceLock::new();
        static FIRED: AtomicBool = AtomicBool::new(false);
        let due =
            value(&VALUE, "NIDO_TEST_CHECKPOINT_AT").and_then(|v| v.parse().ok()) == Some(height);
        due && !FIRED.swap(true, Ordering::SeqCst)
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = height;
        false
    }
}

/// Whether the shared scan stops here, its filters having reached `height`.
pub fn hold_at(height: u32) -> bool {
    #[cfg(debug_assertions)]
    {
        static VALUE: OnceLock<Option<String>> = OnceLock::new();
        static FIRED: AtomicBool = AtomicBool::new(false);
        let due = value(&VALUE, "NIDO_TEST_HOLD_AT").and_then(|v| v.parse().ok()) == Some(height);
        due && !FIRED.swap(true, Ordering::SeqCst)
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = height;
        false
    }
}

/// Whether the shared scan leaves its matched blocks for the end of the pass.
pub fn late_apply() -> bool {
    #[cfg(debug_assertions)]
    {
        static VALUE: OnceLock<Option<String>> = OnceLock::new();
        value(&VALUE, "NIDO_TEST_LATE_APPLY") == Some("1")
    }
    #[cfg(not(debug_assertions))]
    {
        false
    }
}

/// Whether a gap fill saves its checkpoint now that its filters reached `height`.
pub fn gap_checkpoint_at(height: u32) -> bool {
    #[cfg(debug_assertions)]
    {
        static VALUE: OnceLock<Option<String>> = OnceLock::new();
        static FIRED: AtomicBool = AtomicBool::new(false);
        let due = value(&VALUE, "NIDO_TEST_GAP_CHECKPOINT_AT").and_then(|v| v.parse().ok())
            == Some(height);
        due && !FIRED.swap(true, Ordering::SeqCst)
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = height;
        false
    }
}

/// Whether a gap fill stops here, its filters having reached `height`.
pub fn gap_hold_at(height: u32) -> bool {
    #[cfg(debug_assertions)]
    {
        static VALUE: OnceLock<Option<String>> = OnceLock::new();
        static FIRED: AtomicBool = AtomicBool::new(false);
        let due =
            value(&VALUE, "NIDO_TEST_GAP_HOLD_AT").and_then(|v| v.parse().ok()) == Some(height);
        due && !FIRED.swap(true, Ordering::SeqCst)
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = height;
        false
    }
}
