//! Cached local process counters and macOS power signals. CPU is expressed
//! as in Activity Monitor: one full logical core is 100%. No process lists.
use serde_json::{Value, json};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Default, Clone, Copy)]
#[repr(C)]
struct Metrics {
    cpu_ns: u64,
    ram_bytes: u64,
    battery: i32,
    on_battery: i32,
    charging: i32,
    thermal: i32,
    low_power: i32,
    sampled: i32,
}
unsafe extern "C" {
    fn nido_mac_metrics(out: *mut Metrics);
}

fn cpu(previous: Metrics, current: Metrics, elapsed: Duration) -> Option<f64> {
    if previous.sampled == 0 || current.sampled != previous.sampled || elapsed.is_zero() {
        return None;
    }
    let spent = current.cpu_ns.checked_sub(previous.cpu_ns)?;
    Some((spent as f64 * 1000.0 / elapsed.as_nanos() as f64).round() / 10.0)
}

struct Sample {
    time: Instant,
    counters: Metrics,
    result: Value,
}
static LAST: Mutex<Option<Sample>> = Mutex::new(None);

pub(crate) fn snapshot() -> Value {
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if let Some(old) = &*last
        && now.duration_since(old.time) < Duration::from_secs(2)
    {
        return old.result.clone();
    }
    let mut m = Metrics::default();
    // SAFETY: NidoMetrics in touch_id.m matches this C layout and only
    // writes to this stack allocation synchronously.
    unsafe { nido_mac_metrics(&mut m) };
    let cpu = last
        .as_ref()
        .and_then(|old| cpu(old.counters, m, now.duration_since(old.time)));
    let thermal = match m.thermal {
        0 => "nominal",
        1 => "fair",
        2 => "serious",
        3 => "critical",
        _ => "unknown",
    };
    let result = json!({
        "cpu_pct": cpu, "ram_bytes": (m.sampled > 0).then_some(m.ram_bytes),
        "battery_pct": (0..=100).contains(&m.battery).then_some(m.battery),
        "on_battery": (m.on_battery >= 0).then_some(m.on_battery != 0),
        "charging": (m.charging >= 0).then_some(m.charging != 0),
        "thermal": thermal, "low_power": m.low_power != 0
    });
    *last = Some(Sample {
        time: now,
        counters: m,
        result: result.clone(),
    });
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn new_baseline_on_counter_reset_or_change_in_processes() {
        let start = Metrics {
            sampled: 2,
            cpu_ns: 7,
            ..Default::default()
        };
        let end = Metrics {
            cpu_ns: 3_000_000_007,
            ..start
        };
        let period = Duration::from_secs(2);
        assert_eq!(cpu(start, end, period), Some(150.0));
        assert_eq!(cpu(end, start, period), None);
        assert_eq!(
            cpu(
                Metrics {
                    sampled: 1,
                    ..start
                },
                end,
                period
            ),
            None
        );
    }

    #[test]
    fn native_sample_is_cached_and_never_uses_a_sentinel_percentage() {
        let first = snapshot();
        assert_eq!(first, snapshot());
        assert!(first["battery_pct"].is_null() || first["battery_pct"].as_u64().unwrap() <= 100);
        assert!(first["low_power"].is_boolean());
    }
}
