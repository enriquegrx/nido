//! Optional responses on top of the existing mandatory tunnel policy.
use super::{AppState, Duration, Instant, Weak};
#[derive(Default)]
struct Outage {
    armed: bool,
    since: Option<Instant>,
    tries: u8,
    requested: bool,
}
impl Outage {
    fn tick(&mut self, now: Instant, blocked: bool, close: bool) -> (bool, bool) {
        if !blocked {
            *self = Self {
                armed: true,
                ..Default::default()
            };
            return (false, false);
        }
        if !self.armed {
            return (false, false);
        }
        let elapsed = now.duration_since(*self.since.get_or_insert(now)).as_secs();
        let retry = self.tries < 3 && elapsed >= 5 + 45 * u64::from(self.tries);
        if retry {
            self.tries += 1;
        }
        let quit = close && !self.requested && elapsed >= 120;
        self.requested |= quit;
        (retry, quit)
    }
}

pub(super) async fn watch(state: Weak<AppState>) {
    let mut outage = Outage::default();
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let Some(s) = state.upgrade() else { break };
        let Some(c) = &s.controls else { break };
        let prefs = c.screen.lock().unwrap().prefs;
        if !prefs.vpn_guard || !crate::macos_vpn::required() {
            outage = Outage::default();
            continue;
        }
        let (retry, quit) = outage.tick(
            Instant::now(),
            crate::macos_vpn::guard_waiting(),
            prefs.guard_close,
        );
        if retry {
            crate::macos_vpn::quick::request();
        }
        if quit && crate::macos_vpn::guard_waiting() {
            super::startup::cancel();
            println!("NIDO_GUARD_WALLETS");
        }
    }
}

#[test]
fn outage_requires_a_previous_connection_and_rearms_after_recovery() {
    let t = Instant::now();
    let mut o = Outage::default();
    let mut run = |n, b| o.tick(t + Duration::from_secs(n), b, true);
    assert_eq!(run(200, true), (false, false));
    run(210, false);
    run(211, true);
    assert_eq!(run(216, true), (true, false));
    assert_eq!(run(261, true), (true, false));
    assert_eq!(run(306, true), (true, false));
    assert_eq!(run(331, true), (false, true));
    assert_eq!(run(332, true), (false, false));
    run(333, false);
    run(335, true);
    assert_eq!(run(341, true), (true, false));
}
