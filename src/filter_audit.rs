//! Read-only audit of a fixed prefix, without keeping the store locked between filters.
use crate::filter_store::SharedStore;
use serde_json::{Value, json};
use std::sync::Mutex;

#[derive(Clone, Copy)]
struct Audit {
    phase: &'static str,
    checked: u32,
    total: u32,
    height: Option<u32>,
}
static AUDIT: Mutex<Audit> = Mutex::new(Audit {
    phase: "idle",
    checked: 0,
    total: 0,
    height: None,
});

pub(super) fn status() -> Value {
    let a = *AUDIT.lock().unwrap();
    json!({"phase":a.phase,"checked":a.checked,"total":a.total,"height":a.height})
}
/// Claim a verified failure before stopping the writer. Finish even if the
/// requesting window is closed while the backup is in progress.
pub(super) async fn repair(
    control: std::sync::Arc<crate::filter_store::Control>,
    height: u32,
) -> anyhow::Result<Value> {
    {
        let mut a = AUDIT.lock().unwrap();
        anyhow::ensure!(
            a.phase == "failed" && a.height == Some(height),
            "audit required"
        );
        a.phase = "repairing";
    }
    tokio::spawn(async move {
        let report = control.repair_damaged_tail(height).await;
        let mut a = AUDIT.lock().unwrap();
        a.phase = if report.is_ok() { "repaired" } else { "failed" };
        report.map(|r| r.to_json())
    })
    .await?
}

pub(super) fn request(store: SharedStore, start: bool) {
    let mut a = AUDIT.lock().unwrap();
    if !start {
        if a.phase == "running" {
            a.phase = "stopping";
        }
        return;
    }
    if matches!(a.phase, "running" | "stopping" | "repairing") {
        return;
    }
    *a = Audit {
        phase: "running",
        checked: 0,
        total: 0,
        height: None,
    };
    drop(a);
    tokio::task::spawn_blocking(move || {
        let result = verify(&store, &AUDIT);
        let mut a = AUDIT.lock().unwrap();
        a.phase = if a.phase == "stopping" {
            "cancelled"
        } else {
            result
        };
    });
}

fn verify(store: &SharedStore, state: &Mutex<Audit>) -> &'static str {
    let (first, last, anchor) = {
        let guard = store.lock().unwrap();
        let Some(s) = guard.as_ref() else {
            return "empty";
        };
        let Some(last) = s.tip() else { return "empty" };
        let Some(anchor) = s.header(last) else {
            return "failed";
        };
        (s.start(), last, anchor)
    };
    state.lock().unwrap().total = last - first + 1;
    for h in first..=last {
        if h == first || h % 32 == 0 {
            if state.lock().unwrap().phase == "stopping" {
                return "cancelled";
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let guard = store.lock().unwrap();
        let Some(s) = guard.as_ref() else {
            return "changed";
        };
        if s.start() != first || s.tip().is_none_or(|tip| tip < last) {
            return "changed";
        }
        if s.read(h).is_err() {
            state.lock().unwrap().height = Some(h);
            return "failed";
        }
        if h == last && s.header(last) != Some(anchor) {
            return "changed";
        }
        drop(guard);
        state.lock().unwrap().checked = h - first + 1;
    }
    "verified"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter_store::FilterStore;
    use bdk_wallet::bitcoin::{bip158::FilterHeader, hashes::Hash};
    use std::sync::Arc;
    #[test]
    fn audit_finds_damage_without_repairing_it() {
        let dir = std::env::temp_dir().join(format!(
            "nido-check-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let mut s = FilterStore::open(&dir, 1, FilterHeader::all_zeros()).unwrap();
        s.append(1, &[1, 2, 3]).unwrap();
        let store = Arc::new(Mutex::new(Some(s)));
        let a = Mutex::new(*AUDIT.lock().unwrap());
        assert_eq!(verify(&store, &a), "verified");
        let file = dir.join("filters.dat");
        std::fs::write(&file, [3, 2, 1]).unwrap();
        assert_eq!(verify(&store, &a), "failed");
        assert_eq!(a.lock().unwrap().height, Some(1));
        assert_eq!(std::fs::read(file).unwrap(), [3, 2, 1]);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
