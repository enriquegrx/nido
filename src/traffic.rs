//! What Nido downloaded from the Bitcoin network since it started: the headers, filters and
//! blocks its Kyoto nodes and its Tor connections hand over. The P2P protocol around them,
//! the filter headers and Tor's own traffic are not counted, so it is a bit less than what
//! went through the network.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

/// Seconds the speed is averaged over.
const WINDOW: u64 = 10;

/// Every byte counted since Nido started.
pub static DOWNLOADED: LazyLock<Traffic> = LazyLock::new(|| Traffic::new(Instant::now()));

/// A block header's size.
pub const HEADER_BYTES: u64 = 80;

pub struct Traffic {
    start: Instant,
    total: AtomicU64,
    /// Bytes counted in each of the last seconds, as (second since start, bytes).
    seconds: Mutex<[(u64, u64); WINDOW as usize]>,
}

impl Traffic {
    pub(crate) fn new(start: Instant) -> Self {
        Self {
            start,
            total: AtomicU64::new(0),
            seconds: Mutex::new([(u64::MAX, 0); WINDOW as usize]),
        }
    }

    pub fn add(&self, bytes: u64) {
        self.add_at(bytes, Instant::now());
    }

    fn add_at(&self, bytes: u64, now: Instant) {
        self.total.fetch_add(bytes, Ordering::Relaxed);
        let second = now.saturating_duration_since(self.start).as_secs();
        let mut seconds = self.seconds.lock().unwrap_or_else(|e| e.into_inner());
        let slot = &mut seconds[(second % WINDOW) as usize];
        if slot.0 != second {
            *slot = (second, 0);
        }
        slot.1 += bytes;
    }

    /// Bytes counted so far, and bytes per second over the last [`WINDOW`] seconds.
    pub fn read(&self) -> (u64, u64) {
        self.read_at(Instant::now())
    }

    fn read_at(&self, now: Instant) -> (u64, u64) {
        let second = now.saturating_duration_since(self.start).as_secs();
        let seconds = self.seconds.lock().unwrap_or_else(|e| e.into_inner());
        let recent: u64 = seconds
            .iter()
            .filter(|(s, _)| *s != u64::MAX && s + WINDOW > second)
            .map(|(_, b)| b)
            .sum();
        (self.total.load(Ordering::Relaxed), recent / WINDOW)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn counts_every_byte_and_averages_the_last_seconds() {
        let start = Instant::now();
        let t = Traffic::new(start);
        assert_eq!(t.read_at(start), (0, 0));
        t.add_at(4_000, start);
        t.add_at(6_000, start + Duration::from_millis(5_500));
        assert_eq!(t.read_at(start + Duration::from_secs(6)), (10_000, 1_000));
    }

    #[test]
    fn the_speed_falls_to_zero_when_nothing_comes() {
        let start = Instant::now();
        let t = Traffic::new(start);
        t.add_at(50_000, start);
        assert_eq!(t.read_at(start + Duration::from_secs(9)), (50_000, 5_000));
        assert_eq!(
            t.read_at(start + Duration::from_secs(10)),
            (50_000, 0),
            "older than the window"
        );
        // A second that comes round again in the ring starts from zero.
        t.add_at(1_000, start + Duration::from_secs(20));
        assert_eq!(t.read_at(start + Duration::from_secs(20)), (51_000, 100));
    }
}
