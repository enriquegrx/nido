//! Travel mode (macOS): hold the filter store's download on low battery or Low Power Mode,
//! on an expensive or constrained network, or outside an allowed window of local time.
//!
//! The preferences come from `Controls::travel_prefs`; the device signals from `travel.m`
//! (IOKit and Network.framework). Only booleans and the battery percentage are read: no
//! interface names, networks, addresses or hardware identifiers. The pause is the store's
//! automatic one, so the user's own pause is never touched.
//!
//! Conditions are evaluated on a timer and whenever the network path, the power source or
//! Low Power Mode changes, also while the screen is locked.

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{LazyLock, Weak};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::Notify;
use tokio::time::MissedTickBehavior;

use crate::filter_store::AutoPause;
use crate::state::AppState;

/// Longest wait between two evaluations, which bounds how late a window edge is noticed.
const PERIOD: Duration = Duration::from_secs(30);
/// On battery at or below this percentage counts as low battery.
const LOW_BATTERY_PCT: i32 = 20;
const DAY_MINUTES: u16 = 24 * 60;

#[derive(Default, Clone, Copy, Debug)]
#[repr(C)]
struct Sample {
    path_known: i32,
    path_satisfied: i32,
    expensive: i32,
    constrained: i32,
    battery: i32,
    on_battery: i32,
    low_power: i32,
    warning: i32,
}

unsafe extern "C" {
    fn nido_travel_start(changed: extern "C" fn());
    fn nido_travel_sample(out: *mut Sample);
}

static STARTED: AtomicBool = AtomicBool::new(false);
/// The last reason applied (`AutoPause as u8`, 0 for none).
static REASON: AtomicU8 = AtomicU8::new(0);
static WAKE: LazyLock<Notify> = LazyLock::new(Notify::new);

extern "C" fn changed() {
    // Keeps a permit when the loop is busy, so no change is lost.
    WAKE.notify_one();
}

fn sample() -> Sample {
    let mut s = Sample::default();
    // SAFETY: NidoTravel in travel.m matches this C layout and is written synchronously.
    unsafe { nido_travel_sample(&mut s) };
    s
}

impl Sample {
    fn battery_low(&self) -> bool {
        self.low_power != 0
            || self.warning != 0
            || (self.on_battery == 1 && (0..=LOW_BATTERY_PCT).contains(&self.battery))
    }

    /// An expensive (cellular, hotspot) or constrained (Low Data Mode) path. Offline is not
    /// limited: the download waits by itself.
    fn network_limited(&self) -> bool {
        self.path_known != 0
            && self.path_satisfied != 0
            && (self.expensive != 0 || self.constrained != 0)
    }
}

/// Whether `minute` of the local day falls in `[start, end)`, wrapping past midnight. Equal
/// edges mean no restriction.
fn allowed(start: u16, end: u16, minute: u16) -> bool {
    let (start, end, minute) = (start % DAY_MINUTES, end % DAY_MINUTES, minute % DAY_MINUTES);
    match start.cmp(&end) {
        std::cmp::Ordering::Equal => true,
        std::cmp::Ordering::Less => (start..end).contains(&minute),
        std::cmp::Ordering::Greater => minute >= start || minute < end,
    }
}

/// Why travel mode holds the download, from `(battery, network, start, end)` preferences.
fn decide(prefs: (bool, bool, u16, u16), s: &Sample, minute: u16) -> Option<AutoPause> {
    let (battery, network, start, end) = prefs;
    if battery && s.battery_low() {
        Some(AutoPause::Battery)
    } else if network && (s.path_known == 0 || s.network_limited()) {
        Some(AutoPause::Network)
    } else if !allowed(start, end, minute) {
        Some(AutoPause::Schedule)
    } else {
        None
    }
}

/// Minute of the local day, read again each time so time zone changes are followed.
fn local_minute() -> u16 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as libc::time_t;
    // SAFETY: localtime_r writes only to the provided stack buffer.
    let mut tm = unsafe { std::mem::zeroed::<libc::tm>() };
    if unsafe { libc::localtime_r(&now, &mut tm) }.is_null() {
        return 0;
    }
    (tm.tm_hour * 60 + tm.tm_min).clamp(0, DAY_MINUTES as i32 - 1) as u16
}

async fn evaluate(state: &AppState) {
    let prefs = state.controls.as_ref().map(|c| c.travel_prefs());
    let reason = prefs.and_then(|p| decide(p, &sample(), local_minute()));
    let code = reason.map_or(0, |r| r as u8);
    if REASON.swap(code, Ordering::SeqCst) != code {
        let label = reason.map_or("ninguna", AutoPause::as_str);
        tracing::info!(target: crate::logs::SAFE, "modo viaje: pausa automática {label}");
    }
    if let Some(store) = &state.filter_store {
        store.set_auto_paused(reason).await;
    }
}

// Apply the schedule before the first follower can start. Wait for the first
// network classification if the user requested limited-network protection.
pub(crate) async fn prime(store: &crate::filter_store::Control, prefs: (bool, bool, u16, u16)) {
    // SAFETY: dispatch_once installs a process-lifetime callback.
    unsafe { nido_travel_start(changed) };
    store
        .set_auto_paused(decide(prefs, &sample(), local_minute()))
        .await;
}

/// Start evaluating travel mode for `state`, once. Stops when the state is dropped.
pub(crate) fn start(state: Weak<AppState>) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        tracing::warn!(target: crate::logs::SAFE, "modo viaje: sin entorno asíncrono");
        return;
    };
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    // SAFETY: `changed` is a plain function that lives for the whole program.
    unsafe { nido_travel_start(changed) };
    runtime.spawn(async move {
        let mut timer = tokio::time::interval(PERIOD);
        timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = timer.tick() => (),
                _ = WAKE.notified() => timer.reset(),
            }
            let Some(state) = state.upgrade() else {
                break;
            };
            evaluate(&state).await;
        }
        STARTED.store(false, Ordering::SeqCst);
    });
}

/// Evaluate again now, for instance after the preferences change.
pub(crate) fn refresh() {
    WAKE.notify_one();
}

/// Network and battery as travel mode sees them, and the reason it applied last.
pub(crate) fn status() -> Value {
    let s = sample();
    let known = s.path_known != 0;
    let reason = AutoPause::from_u8(REASON.load(Ordering::SeqCst));
    json!({
        "active": STARTED.load(Ordering::SeqCst),
        "pause_reason": reason.map(AutoPause::as_str),
        "network": {
            "known": known,
            "available": known.then_some(s.path_satisfied != 0),
            "expensive": known.then_some(s.expensive != 0),
            "constrained": known.then_some(s.constrained != 0),
            "limited": s.network_limited(),
        },
        "battery": {
            "present": s.on_battery >= 0 || s.battery >= 0,
            "pct": (0..=100).contains(&s.battery).then_some(s.battery),
            "on_battery": (s.on_battery >= 0).then_some(s.on_battery != 0),
            "low_power": s.low_power != 0,
            "low": s.battery_low(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device() -> Sample {
        Sample {
            path_known: 1,
            path_satisfied: 1,
            battery: 80,
            on_battery: 0,
            ..Default::default()
        }
    }

    #[test]
    fn the_window_wraps_past_midnight_and_equal_edges_allow_all() {
        assert!(allowed(0, 0, 700) && allowed(600, 600, 0));
        assert!(allowed(540, 1020, 540) && allowed(540, 1020, 1019));
        assert!(!allowed(540, 1020, 1020) && !allowed(540, 1020, 100));
        // 22:00 to 06:00.
        assert!(allowed(1320, 360, 1320) && allowed(1320, 360, 0) && allowed(1320, 360, 359));
        assert!(!allowed(1320, 360, 360) && !allowed(1320, 360, 720));
        // Out of range edges are read modulo a day.
        assert!(allowed(1440, 0, 5));
    }

    #[test]
    fn battery_counts_only_on_battery_or_with_low_power_mode() {
        let mut s = device();
        s.battery = 10;
        assert!(!s.battery_low(), "plugged in");
        s.on_battery = 1;
        assert!(s.battery_low());
        s.battery = 21;
        assert!(!s.battery_low());
        s.low_power = 1;
        assert!(s.battery_low());
        let desktop = Sample {
            battery: -1,
            on_battery: -1,
            ..device()
        };
        assert!(!desktop.battery_low(), "no battery is never low");
    }

    #[test]
    fn expensive_or_constrained_paths_are_limited_unless_unknown_or_offline() {
        let mut s = device();
        assert!(!s.network_limited());
        s.expensive = 1;
        assert!(s.network_limited());
        s.expensive = 0;
        s.constrained = 1;
        assert!(s.network_limited());
        s.path_satisfied = 0;
        assert!(!s.network_limited());
        let unknown = Sample {
            path_known: 0,
            expensive: 1,
            ..device()
        };
        assert!(!unknown.network_limited());
    }

    #[test]
    fn preferences_choose_what_pauses_and_battery_goes_first() {
        let mut s = device();
        s.on_battery = 1;
        s.battery = 5;
        s.expensive = 1;
        assert_eq!(decide((true, true, 0, 0), &s, 0), Some(AutoPause::Battery));
        assert_eq!(decide((false, true, 0, 0), &s, 0), Some(AutoPause::Network));
        assert_eq!(decide((false, false, 0, 0), &s, 0), None);
        assert_eq!(
            decide((false, false, 60, 120), &s, 0),
            Some(AutoPause::Schedule)
        );
        assert_eq!(decide((false, false, 60, 120), &s, 90), None);
    }

    #[test]
    fn status_reports_only_booleans_and_a_percentage() {
        let v = status();
        assert!(v["network"]["known"].is_boolean());
        assert!(v["battery"]["low_power"].is_boolean());
        assert!(v["battery"]["pct"].is_null() || v["battery"]["pct"].as_u64().unwrap() <= 100);
        let keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys.len(), 4, "{keys:?}");
        assert!(local_minute() < DAY_MINUTES);
    }
}
