//! Minimal, one-way heartbeat to the macOS supervisor, even if WebKit is suspended.
//! Keep the wire format an allowlist. Never send the full RPC response to stdout.
use crate::{headers::SyncState, methods, state::AppState};
use serde_json::{Value, json};
use std::io::Write;
use std::sync::Weak;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use tokio::time::{Duration, MissedTickBehavior};

// Default closed before the first desktop handshake and after any restart.
static DISCREET: AtomicBool = AtomicBool::new(true);
pub(crate) fn discreet() -> bool {
    DISCREET.load(Ordering::SeqCst)
}
pub(crate) fn set_discreet(value: bool) {
    if !DISCREET.swap(value, Ordering::SeqCst) && value {
        let _ = writeln!(std::io::stdout().lock(), "NIDO_REDACT");
    }
}

fn health(headers: SyncState, problem: bool, busy: bool, tor: &str) -> &'static str {
    if problem || headers == SyncState::Failed {
        "error"
    } else if tor == "failed" || matches!(headers, SyncState::Offline | SyncState::Stale) {
        "offline"
    } else if busy || tor == "starting" || headers == SyncState::Syncing {
        "syncing"
    } else {
        "synced"
    }
}

/// Transition memory only. Do not retain wallet data or addresses. A weak
/// handle distinguishes an actual end of scan from removal of the wallet.
#[derive(Default)]
struct Alerts {
    vpn: Option<bool>,
    tor_ready: bool,
    tor_wait: u8,
    had_peers: bool,
    lost_samples: u8,
    scanning: Vec<Weak<crate::engine::Engine>>,
    update: Option<String>,
    ready_sent: bool,
    filter_pending: bool,
    eta: Eta,
    upload: Upload,
}

// Compare only sockets present in both samples. No network identifiers leave the service.
#[derive(Default)]
struct Upload(Option<(Instant, std::collections::HashMap<u64, u64>)>);
impl Upload {
    fn sample(&mut self, now: Instant, counters: &[[u64; 2]]) -> Option<u64> {
        let next = counters
            .iter()
            .copied()
            .filter(|row| row[0] != 0)
            .map(|[key, bytes]| (key, bytes))
            .collect();
        let (then, old) = self.0.replace((now, next))?;
        let seconds = now.saturating_duration_since(then).as_secs_f64();
        if !(1.0..=20.0).contains(&seconds) {
            return None;
        }
        let bytes = counters
            .iter()
            .filter_map(|[key, total]| total.checked_sub(*old.get(key)?))
            .reduce(u64::saturating_add)?;
        Some((bytes as f64 / seconds).round() as u64)
    }
    fn rate(&mut self) -> Option<u64> {
        unsafe extern "C" {
            fn nido_tx(rows: *mut [u64; 2], capacity: i32) -> i32;
        }
        let mut rows = [[0u64; 2]; 512];
        // SAFETY: Tx is two consecutive uint64_t fields. The C function takes the row count.
        let count = unsafe { nido_tx(rows.as_mut_ptr(), rows.len() as i32) };
        self.sample(Instant::now(), rows.get(..usize::try_from(count).ok()?)?)
    }
}
#[test]
fn upload_uses_matching_sockets_and_discards_sleep() {
    let now = Instant::now();
    let mut up = Upload::default();
    assert_eq!(up.sample(now, &[[1, 30], [2, 50]]), None);
    assert_eq!(
        up.sample(now + Duration::from_secs(6), &[[1, 90], [3, 500]]),
        Some(10)
    );
    assert_eq!(up.sample(now + Duration::from_secs(90), &[[1, 400]]), None);
}
/// Measured filter speed in blocks per second. Only the previous tip and time
/// are retained; there is no estimate until two real samples exist.
#[derive(Default)]
struct Eta {
    last: Option<(Instant, u64)>,
    speed: Option<f64>,
}

impl Eta {
    fn clear(&mut self) {
        *self = Self::default();
    }

    fn observe(&mut self, now: Instant, tip: u64, end: u64) -> Option<u64> {
        if let Some((then, old)) = self.last {
            let secs = now.saturating_duration_since(then).as_secs_f64();
            if tip < old {
                self.clear();
            } else if secs >= 5.0 {
                let sample = (tip - old) as f64 / secs;
                self.speed = Some(self.speed.map_or(sample, |s| s * 0.7 + sample * 0.3));
            } else {
                return self.estimate(tip, end);
            }
        }
        self.last = Some((now, tip));
        self.estimate(tip, end)
    }

    fn estimate(&self, tip: u64, end: u64) -> Option<u64> {
        let speed = self.speed.filter(|s| s.is_finite() && *s > 0.0)?;
        let secs = end.saturating_sub(tip) as f64 / speed;
        (secs.is_finite() && secs < 30.0 * 86_400.0).then(|| secs.ceil() as u64)
    }
}

impl Alerts {
    /// Forget notification transitions but keep the measured filter speed.
    fn reset(&mut self) {
        let eta = std::mem::take(&mut self.eta);
        *self = Self {
            eta,
            upload: std::mem::take(&mut self.upload),
            ..Self::default()
        };
    }

    // At most one ready notification per start. Ordinary peer rotation,
    // a reconnection or starting a rescan should not generate another.
    fn ready(&mut self, synced: bool, peers: usize, vpn: &Value, route: &str, tor: &str) -> bool {
        let strict = vpn["fortress"] == true;
        if self.ready_sent
            || !synced
            || peers == 0
            || matches!(route, "blocked" | "outside" | "changing")
            || ((strict || vpn["required"] == true) && route != "connected")
            || (strict && tor != "ready")
            || matches!(tor, "failed" | "starting")
        {
            return false;
        }
        self.ready_sent = true;
        true
    }

    fn events(
        &mut self,
        vpn: &str,
        tor: &str,
        peers: usize,
        scan_done: bool,
        update: Option<&str>,
    ) -> Vec<&'static str> {
        let mut events = Vec::new();
        let connected = match vpn {
            "connected" | "outside" => Some(true),
            "disconnected" | "blocked" | "not_configured" => Some(false),
            _ => None,
        };
        if let Some(active) = connected
            && let Some(previous) = self.vpn.replace(active)
            && previous != active
        {
            events.push(if active { "vpn_up" } else { "vpn_down" });
        }
        if tor == "ready" {
            self.tor_ready = true;
            self.tor_wait = 0;
        } else if self.tor_ready && matches!(tor, "failed" | "starting") {
            // Arti may return to bootstrapping when its circuits are disrupted.
            self.tor_wait += 1;
            if tor == "failed" || self.tor_wait >= 3 {
                self.tor_ready = false;
                events.push("tor_down");
            }
        }
        if peers > 0 {
            self.had_peers = true;
            self.lost_samples = 0;
        } else if self.had_peers {
            self.lost_samples += 1;
            // Do not announce a routine rotation between peers.
            if self.lost_samples >= 3 {
                self.had_peers = false;
                events.push("peers_lost");
            }
        }
        if scan_done {
            events.push("scan_done");
        }
        if let Some(version) = update
            && self.update.as_deref() != Some(version)
        {
            self.update = Some(version.into());
            events.push("update");
        }
        events
    }

    fn observe_scans(&mut self, engines: &[std::sync::Arc<crate::engine::Engine>]) -> bool {
        let mut done = false;
        let mut scanning = Vec::new();
        for engine in engines {
            let weak = std::sync::Arc::downgrade(engine);
            if engine.is_synced() {
                done |= self.scanning.iter().any(|old| old.ptr_eq(&weak));
            } else if engine.sync_problem().is_none() {
                scanning.push(weak);
            }
        }
        self.scanning = scanning;
        done
    }
}

async fn snapshot(state: &AppState, alerts: &mut Alerts) -> Value {
    let language = state
        .desktop
        .as_ref()
        .and_then(|d| crate::desktop::saved_language(&d.base));
    let language = if language.as_deref() == Some("en") {
        "en"
    } else {
        "es"
    };
    let locked = || json!({"state": "locked", "language": language});
    if state.locked() && !state.controls.as_ref().is_some_and(|c| c.notifications()) {
        *alerts = Alerts::default();
        return locked();
    }
    let vpn = tokio::task::spawn_blocking(crate::macos_vpn::status)
        .await
        .unwrap_or_default();
    let route = match vpn["state"].as_str() {
        _ if vpn["blocked"] == true => "blocked",
        Some("connected") if vpn["outside"].as_u64().unwrap_or(0) > 0 => "outside",
        Some(s) => s,
        None => "unknown",
    };
    let info = methods::tor_info(state);
    let tor = match info["transport"]["state"].as_str() {
        Some("unobservable") => "external",
        Some(s) => s,
        None => "off",
    };
    // Before the first password, only monitor public network state and
    // verified updates. Do not query wallets, RPC or Electrum in this path.
    let cold = state.locked();
    let engines = if cold {
        Vec::new()
    } else {
        state.engines.read().await.clone()
    };
    let (height, status, pending) = match &state.headers {
        Some(h) => {
            let (height, _, status) = h.tip().await;
            (height, status, h.pending_writes())
        }
        None => (0, SyncState::Offline, false),
    };
    let mut busy = pending || state.peer_book.searching();
    let mut problem = false;
    for engine in &engines {
        problem |= engine.sync_problem().is_some();
        busy |= !engine.is_synced() || engine.tip().await.0 > height;
    }
    let peers = state.peer_book.connected();
    let health = health(status, problem, busy, tor);
    if let Some(controls) = &state.controls {
        if controls.notifications() {
            let done = alerts.observe_scans(&engines);
            let status = crate::signed_updates::status();
            let version = status["version"]
                .as_str()
                .filter(|_| status["state"] == "ready");
            let mut events = alerts.events(route, tor, peers, done, version);
            if alerts.ready(health == "synced", peers, &vpn, route, tor) {
                events.push("ready");
            }
            if !cold
                && crate::portfolio::new_receipt(state).await
                && !controls.window_locked(state)
                && !DISCREET.load(Ordering::SeqCst)
            {
                events.push("receipt");
            }
            for name in events {
                let _ = writeln!(std::io::stdout().lock(), "NIDO_NOTICE {language} {name}");
            }
        } else {
            alerts.reset();
        }
    }
    let private = || {
        state.locked()
            || state
                .controls
                .as_ref()
                .is_some_and(|c| c.window_locked(state))
    };
    if cold || private() {
        alerts.upload = Upload::default();
        alerts.eta.clear();
        return locked();
    }
    let can_lock = state.vault.as_ref().is_some_and(|v| v.session_open());
    if DISCREET.load(Ordering::SeqCst) {
        alerts.upload = Upload::default();
        alerts.eta.clear();
        return json!({"state": health, "language":language, "discreet":true, "can_lock":can_lock});
    }
    let bridge = state.electrum.info().await;
    let flags: Vec<String> = state
        .peer_book
        .connections()
        .into_iter()
        .filter_map(|row| row["country"].as_str().map(str::to_owned))
        .filter(|s| s.len() == 2 && s.bytes().all(|c| c.is_ascii_uppercase()))
        .take(8)
        .collect();
    let resources = tokio::task::spawn_blocking(crate::mac_metrics::snapshot)
        .await
        .unwrap_or_default();
    let (downloaded, rate) = crate::traffic::DOWNLOADED.read();
    if private() {
        return locked();
    }
    let filters = state
        .filter_store
        .as_ref()
        .map(|s| s.snapshot())
        .unwrap_or_default();
    let mut store = Value::Null;
    if filters["enabled"] == true && filters["changing"] != true {
        let start = filters["start"]
            .as_u64()
            .or_else(|| filters["from"].as_u64())
            .unwrap_or(1)
            .max(1);
        let tip = filters["tip"].as_u64().unwrap_or(0);
        let end = u64::from(height);
        let valid = status == SyncState::Synced && end >= start && tip <= end;
        let pct = valid.then(|| (tip + 1).saturating_sub(start) * 1000 / (end + 1 - start));
        let done =
            valid && tip == end && filters["progress"]["phase"] == "synced" && route != "blocked";
        if done
            && alerts.filter_pending
            && state.controls.as_ref().is_some_and(|c| c.notifications())
            && !private()
        {
            let _ = writeln!(std::io::stdout().lock(), "NIDO_NOTICE {language} filters");
        }
        alerts.filter_pending = !done && valid && tip < end;
        // Only from measured progress while filters actually advance.
        let eta = if valid && !done && filters["paused"] != true && route != "blocked" {
            alerts.eta.observe(Instant::now(), tip, end)
        } else {
            alerts.eta.clear();
            None
        };
        store = json!({"manual":filters["manual_paused"],"reason":filters["pause_reason"],"paused":filters["paused"],"pct":pct,"bytes":filters["filter_bytes"],
            "rate":filters["progress"]["bytes_per_sec"],"done":done,"eta_secs":eta});
    } else {
        alerts.filter_pending = false;
        alerts.eta.clear();
    }
    let clients = methods::client_status(state);
    json!({
        "state": health, "discreet": false, "can_lock": can_lock,
        "panel":state.controls.as_ref().map(|c|c.panel_flags()),"store":store, "height":height, "flags":flags, "peer_count":peers, "resources":resources,
        "downloaded": downloaded, "rate":rate, "upload_rate":alerts.upload.rate(),
        "vpn_verified":route=="connected" && vpn["tunnel"].as_u64().unwrap_or(0)>0 && vpn["outside"]==0 && vpn["unknown"]==0,
        "vpn_launch": crate::macos_vpn::quick::feedback(route=="connected"),
        "language": language, "vpn": route, "vpn_provider": crate::macos_vpn::provider(), "tor": tor,
        "rpc_age_secs": clients["rpc_age_secs"],
        "electrum_enabled": bridge["enabled"],
        "electrum_sessions": clients["electrum_sessions"],
        "electrum_pending": clients["electrum_pending"],
        "electrum_paired": clients["electrum_paired"],
    })
}

pub async fn publish(state: Weak<AppState>) {
    let wake = crate::desktop_controls::host_events(state.clone());
    let mut alerts = Alerts::default();
    let mut timer = tokio::time::interval(Duration::from_secs(6));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = timer.tick() => (),
            _ = wake.notified() => {
                // Invalidate the pre-sleep VPN route sample. Do not reuse a
                // stale "ready" answer if the Mac awoke on a different network.
                let _ = tokio::task::spawn_blocking(crate::macos_vpn::invalidate_sample).await;
                // Ask the desktop for a new read-only sample after invalidation.
                let _ = writeln!(std::io::stdout().lock(), "NIDO_REFRESH_STATUS");
                timer.reset();
            }
        }
        let Some(state) = state.upgrade() else {
            break;
        };
        let mut report = snapshot(&state, &mut alerts).await;
        let mut stdout = std::io::stdout().lock();
        // A privacy change may have crossed a slow measurement. Never
        // re-publish details behind a subsequent redaction message.
        if DISCREET.load(Ordering::SeqCst) && report["discreet"] == false {
            report = json!({"state":report["state"],"language":report["language"],
                "discreet":true,"can_lock":report["can_lock"]});
        }
        if writeln!(stdout, "NIDO_STATUS {report}").is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ready_once_and_only_with_required_transports() {
        let mut alerts = Alerts::default();
        let vpn = json!({"required":true,"fortress":true});
        assert!(!alerts.ready(true, 0, &vpn, "connected", "ready"));
        assert!(!alerts.ready(false, 2, &vpn, "connected", "ready"));
        assert!(!alerts.ready(true, 2, &vpn, "unknown", "ready"));
        assert!(!alerts.ready(true, 2, &vpn, "connected", "external"));
        assert!(alerts.ready(true, 2, &vpn, "connected", "ready"));
        assert!(!alerts.ready(true, 2, &vpn, "connected", "ready"));
    }

    #[test]
    fn notifications_follow_transitions_without_leaking_details() {
        let mut alerts = Alerts::default();
        assert!(
            alerts
                .events("connected", "ready", 5, false, None)
                .is_empty()
        );
        assert!(
            alerts
                .events("changing", "starting", 0, false, None)
                .is_empty()
        );
        assert_eq!(
            alerts.events("blocked", "failed", 0, false, None),
            ["vpn_down", "tor_down"]
        );
        assert_eq!(
            alerts.events("blocked", "failed", 0, false, None),
            ["peers_lost"]
        );
        assert!(
            alerts
                .events("disconnected", "failed", 0, false, None)
                .is_empty()
        );
        assert_eq!(
            alerts.events("connected", "ready", 2, true, Some("1.2.1")),
            ["vpn_up", "scan_done", "update"]
        );
        assert!(
            alerts
                .events("connected", "ready", 2, false, Some("1.2.1"))
                .is_empty()
        );
        assert_eq!(
            alerts.events("connected", "ready", 2, false, Some("1.2.2")),
            ["update"]
        );
    }

    #[test]
    fn no_wallets_needed_for_connection_and_verified_update_events() {
        let mut a = Alerts::default();
        let done = a.observe_scans(&[]);
        assert!(!done);
        assert_eq!(
            a.events("connected", "ready", 2, done, Some("1.2.1")),
            ["update"]
        );
        assert_eq!(
            a.events("blocked", "failed", 0, done, None),
            ["vpn_down", "tor_down"]
        );
        assert!(a.events("blocked", "failed", 0, done, None).is_empty());
        assert_eq!(a.events("blocked", "failed", 0, done, None), ["peers_lost"]);
    }

    #[test]
    fn tor_restarting_after_a_drop_is_not_normal_bootstrapping() {
        let mut a = Alerts::default();
        for _ in 0..4 {
            assert!(a.events("unknown", "starting", 0, false, None).is_empty());
        }
        let _ = a.events("unknown", "ready", 0, false, None);
        for _ in 0..2 {
            assert!(a.events("unknown", "starting", 0, false, None).is_empty());
        }
        assert_eq!(
            a.events("unknown", "starting", 0, false, None),
            ["tor_down"]
        );
        assert!(a.events("unknown", "failed", 0, false, None).is_empty());
    }
    #[test]
    fn eta_requires_measured_progress() {
        let mut eta = Eta::default();
        let t = Instant::now();
        assert_eq!(eta.observe(t, 100, 1100), None);
        assert_eq!(eta.observe(t + Duration::from_secs(2), 150, 1100), None);
        assert_eq!(
            eta.observe(t + Duration::from_secs(10), 200, 1100),
            Some(90)
        );
        let slower = eta.observe(t + Duration::from_secs(20), 200, 1100);
        assert!(slower.is_some_and(|s| s > 90));
        assert_eq!(eta.observe(t + Duration::from_secs(30), 50, 1100), None);
        let mut stalled = Eta::default();
        stalled.observe(t, 10, 20);
        assert_eq!(stalled.observe(t + Duration::from_secs(6), 10, 20), None);
        let mut alerts = Alerts {
            ready_sent: true,
            ..Alerts::default()
        };
        alerts.eta.speed = Some(1.0);
        alerts.reset();
        assert!(!alerts.ready_sent && alerts.eta.speed.is_some());
    }

    #[test]
    fn only_a_current_idle_node_is_green() {
        use SyncState::*;
        assert_eq!(health(Synced, false, false, "off"), "synced");
        assert_eq!(health(Synced, false, true, "ready"), "syncing");
        assert_eq!(health(Synced, false, false, "starting"), "syncing");
        assert_eq!(health(Synced, true, false, "ready"), "error");
        assert_eq!(health(Synced, false, false, "failed"), "offline");
        assert_eq!(health(Failed, false, true, "ready"), "error");
        for state in [Offline, Stale] {
            assert_eq!(health(state, false, true, "ready"), "offline");
        }
    }
}
