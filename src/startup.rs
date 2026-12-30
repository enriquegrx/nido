//! Coordinated first-open session on macOS. Opens only known clients installed at
//! fixed paths, after checking their bundle identifier and Developer ID signature.
//! No shell, no arguments for the clients, no passwords and no launch retries.
//! External wallets are opened only on mainnet with the default local ports.
use super::{Controls, Prefs};
use crate::state::AppState;
use bdk_wallet::bitcoin::Network;
use serde_json::{Value, json};
use std::io::Read;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};
use std::sync::Weak;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

/// Ports the external wallets expect on mainnet. Any other port means a collision
/// or a custom profile, so a wallet could reach another service.
const MAINNET_RPC: u16 = 8337;
const MAINNET_ELECTRUM: u16 = 50007;
/// Never open a client long after the session started, including time asleep.
const DEADLINE: Duration = Duration::from_secs(20 * 60);
const POLL: Duration = Duration::from_secs(2);
const MANUAL_PAUSE: Duration = Duration::from_secs(10);
/// Developer ID Application certificate issued under Apple's root.
const DEVELOPER_ID: &str = "=anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists";

static CLOSING: AtomicBool = AtomicBool::new(false);
pub(super) fn cancel() {
    CLOSING.store(true, Ordering::SeqCst);
}

static STARTED: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum App {
    Crypto = 0,
    Sparrow = 1,
    Electrum = 2,
}

impl App {
    const ALL: [App; 3] = [App::Crypto, App::Sparrow, App::Electrum];

    fn key(self) -> &'static str {
        match self {
            App::Crypto => "crypto",
            App::Sparrow => "sparrow",
            App::Electrum => "electrum",
        }
    }
    fn path(self) -> &'static str {
        match self {
            App::Crypto => "/Applications/Cryptomator.app",
            App::Sparrow => "/Applications/Sparrow.app",
            App::Electrum => "/Applications/Electrum.app",
        }
    }
    /// The same bundle identifiers the coordinated quit uses.
    fn identifier(self) -> &'static str {
        match self {
            App::Crypto => "org.cryptomator",
            App::Sparrow => "com.sparrowwallet.sparrow",
            App::Electrum => "Electrum",
        }
    }
    /// Key in `health::mounted_vaults`.
    fn vault(self) -> Option<&'static str> {
        match self {
            App::Crypto => None,
            App::Sparrow => Some("sparrow"),
            App::Electrum => Some("electrum"),
        }
    }
    fn wanted(self, prefs: &Prefs) -> bool {
        match self {
            App::Crypto => prefs.startup_crypto,
            App::Sparrow => prefs.startup_sparrow,
            App::Electrum => prefs.startup_electrum,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(super) enum Phase {
    /// No coordinated session in this process.
    #[default]
    Idle,
    /// Not selected for this session.
    Off,
    Waiting(&'static str),
    Opening,
    Opened,
    /// Final: network, port, missing, identity or failed.
    Blocked(&'static str),
    /// Final: the deadline passed while waiting for the given condition.
    Expired(&'static str),
}

impl Phase {
    fn finished(self) -> bool {
        matches!(self, Phase::Opened | Phase::Blocked(_) | Phase::Expired(_))
    }
    fn describe(self) -> (&'static str, Option<&'static str>) {
        match self {
            Phase::Idle => ("idle", None),
            Phase::Off => ("off", None),
            Phase::Waiting(r) => ("waiting", Some(r)),
            Phase::Opening => ("opening", None),
            Phase::Opened => ("opened", None),
            Phase::Blocked(r) => ("blocked", Some(r)),
            Phase::Expired(r) => ("expired", Some(r)),
        }
    }
}

#[derive(Default)]
pub(super) struct Board {
    phases: [Phase; 3],
    active: bool,
    manual: Option<Instant>,
}

impl Board {
    fn info(&self, installed: [bool; 3]) -> Value {
        let mut out = json!({"active": self.active});
        for app in App::ALL {
            let (state, reason) = self.phases[app as usize].describe();
            out[app.key()] =
                json!({"state": state, "reason": reason, "installed": installed[app as usize]});
        }
        out
    }

    /// Apps still to evaluate. Launched or blocked apps are never retried.
    fn pending(&mut self, prefs: &Prefs, expired: bool) -> Vec<App> {
        let mut out = vec![];
        for app in App::ALL {
            let phase = &mut self.phases[app as usize];
            if phase.finished() || *phase == Phase::Opening {
                continue;
            }
            if !app.wanted(prefs) {
                *phase = Phase::Off;
            } else if expired {
                *phase = match *phase {
                    Phase::Waiting(reason) => Phase::Expired(reason),
                    _ => Phase::Expired("session"),
                };
            } else {
                out.push(app);
            }
        }
        self.active = !out.is_empty();
        out
    }

    fn claim(&mut self, app: App) -> bool {
        let phase = &mut self.phases[app as usize];
        if phase.finished() || *phase == Phase::Opening {
            return false;
        }
        *phase = Phase::Opening;
        true
    }

    /// Record a waiting reason. Never overrides an attempt in flight or a final result.
    fn update(&mut self, app: App, next: Phase) -> bool {
        let phase = &mut self.phases[app as usize];
        if phase.finished() || *phase == Phase::Opening || *phase == next {
            return false;
        }
        *phase = next;
        true
    }

    fn settle(&mut self, app: App, outcome: Phase) {
        self.phases[app as usize] = outcome;
    }
}

pub(super) fn info(controls: &Controls) -> Value {
    let installed = App::ALL.map(installed);
    controls.startup.lock().unwrap().info(installed)
}

/// Observations taken once per round. Ports and network are fixed for the process.
#[derive(Clone, Copy, Debug)]
struct Gates {
    session: bool,
    vpn: bool,
    /// None when Tor is not selected or the user does not wait for it.
    tor: Option<bool>,
    mainnet: bool,
    rpc_default: bool,
    rpc_up: bool,
    rpc_access: bool,
    electrum_default: bool,
    electrum_up: bool,
    electrum_access: bool,
}

fn gate(app: App, g: &Gates) -> Result<(), Phase> {
    use Phase::{Blocked, Waiting};
    match app {
        App::Crypto => {
            return if g.session {
                Ok(())
            } else {
                Err(Waiting("session"))
            };
        }
        _ if !g.mainnet => return Err(Blocked("network")),
        App::Sparrow if !g.rpc_default => return Err(Blocked("port")),
        App::Electrum if !g.electrum_default => return Err(Blocked("port")),
        _ => {}
    }
    if !g.session {
        return Err(Waiting("session"));
    }
    if !g.vpn {
        return Err(Waiting("vpn"));
    }
    if g.tor == Some(false) {
        return Err(Waiting("tor"));
    }
    match app {
        App::Sparrow if !g.rpc_up => Err(Waiting("rpc")),
        App::Sparrow if !g.rpc_access => Err(Waiting("access")),
        App::Electrum if !g.electrum_up => Err(Waiting("electrum")),
        App::Electrum if !g.electrum_access => Err(Waiting("access")),
        _ => Ok(()),
    }
}

fn vault_ready(app: App, required: bool, vaults: &Value) -> bool {
    !required || app.vault().is_none_or(|key| vaults[key] == true)
}

fn session_open(state: &AppState, controls: &Controls) -> bool {
    !state.locked() && !controls.window_locked(state)
}

async fn observe(state: &AppState, controls: &Controls, prefs: &Prefs) -> Gates {
    let access = state.clients.info();
    let tor = prefs.startup_tor.then(|| {
        state
            .strict_tor
            .as_ref()
            .or(state.tor.as_ref())
            .is_some_and(|tor| matches!(tor.status(), crate::tor::Status::Ready))
    });
    Gates {
        session: session_open(state, controls),
        vpn: !crate::macos_vpn::guard_waiting(),
        tor,
        mainnet: state.network_kind == Network::Bitcoin,
        rpc_default: state
            .desktop
            .as_ref()
            .is_some_and(|d| d.rpc_port(&state.network) == MAINNET_RPC),
        rpc_up: false,
        rpc_access: state.clients.rpc_allowed(true),
        electrum_default: state.electrum.port == MAINNET_ELECTRUM,
        electrum_up: state.electrum.info().await["enabled"] == true,
        electrum_access: access["enabled"] != true || access["electrum"] == true,
    }
}

async fn reachable(port: u16) -> bool {
    matches!(
        tokio::time::timeout(
            Duration::from_secs(2),
            tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port)),
        )
        .await,
        Ok(Ok(_))
    )
}

fn installed(app: App) -> bool {
    // symlink_metadata: a link in /Applications is not the fixed bundle.
    std::fs::symlink_metadata(app.path()).is_ok_and(|m| m.is_dir())
}

fn identifier_matches(output: &str, expected: &str) -> bool {
    output.strip_suffix('\n').unwrap_or(output) == expected
}

fn run(program: &str, args: &[&str], limit: Duration) -> Option<String> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let reader = child.stdout.take().map(|stdout| {
        std::thread::spawn(move || {
            let mut text = String::new();
            stdout
                .take(65_536)
                .read_to_string(&mut text)
                .ok()
                .map(|_| text)
        })
    });
    let end = Instant::now() + limit;
    let success = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(40)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    let text = reader.and_then(|r| r.join().ok().flatten());
    success.then_some(text).flatten()
}

/// Blocking. Fixed bundle path, Info.plist identifier, then the signature that seals it.
fn prepare(app: App) -> Result<(), Phase> {
    if !installed(app) {
        return Err(Phase::Blocked("missing"));
    }
    let plist = format!("{}/Contents/Info.plist", app.path());
    let team = match app {
        App::Sparrow => "UPLVMSK9D7",
        App::Electrum => "L6P37P7P56",
        App::Crypto => "YZQJQUHA3L",
    };
    let requirement = format!(
        r#"{DEVELOPER_ID} and certificate leaf[subject.OU] = "{team}" and identifier "{}""#,
        app.identifier()
    );
    let identified = std::fs::symlink_metadata(&plist).is_ok_and(|m| m.is_file())
        && run(
            "/usr/bin/plutil",
            &["-extract", "CFBundleIdentifier", "raw", "-o", "-", &plist],
            Duration::from_secs(5),
        )
        .is_some_and(|out| identifier_matches(&out, app.identifier()))
        && run(
            "/usr/bin/codesign",
            &["--verify", "--strict", "-R", &requirement, app.path()],
            Duration::from_secs(90),
        )
        .is_some();
    if identified {
        Ok(())
    } else {
        Err(Phase::Blocked("identity"))
    }
}

/// Blocking. One attempt only: any error is final.
fn open(app: App) -> Phase {
    if CLOSING.load(Ordering::SeqCst) {
        return Phase::Off;
    }
    match run(
        "/usr/bin/open",
        &["-a", app.path()],
        Duration::from_secs(15),
    ) {
        Some(_) => Phase::Opened,
        None => Phase::Blocked("failed"),
    }
}

fn report(app: App, phase: Phase) {
    let (state, reason) = phase.describe();
    tracing::info!(target: crate::logs::SAFE, "Arranque coordinado: {} {state} {}", app.key(), reason.unwrap_or(""));
}

/// Started from `host_events` once per process, and only on the supervisor's first open.
pub(super) fn begin(state: Weak<AppState>, runtime: &tokio::runtime::Handle) {
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    runtime.spawn(coordinate(state));
}

async fn coordinate(state: Weak<AppState>) {
    let since = (Instant::now(), SystemTime::now());
    let mut rpc_seen = false;
    let mut selection = None;
    loop {
        {
            let Some(state) = state.upgrade() else { return };
            let Some(controls) = state.controls.as_ref() else {
                return;
            };
            if CLOSING.load(Ordering::SeqCst) {
                return;
            }
            let mut prefs = controls.screen.lock().unwrap().prefs;
            // A newly enabled launch takes effect on the next explicit start only.
            let initial = selection.get_or_insert(prefs);
            initial.startup_crypto &= prefs.startup_crypto;
            initial.startup_sparrow &= prefs.startup_sparrow;
            initial.startup_electrum &= prefs.startup_electrum;
            prefs.startup_crypto = initial.startup_crypto;
            prefs.startup_sparrow = initial.startup_sparrow;
            prefs.startup_electrum = initial.startup_electrum;
            let expired =
                since.0.elapsed() >= DEADLINE || !since.1.elapsed().is_ok_and(|age| age < DEADLINE);
            let pending = controls.startup.lock().unwrap().pending(&prefs, expired);
            if pending.is_empty() {
                return;
            }
            let mut gates = observe(&state, controls, &prefs).await;
            // The listener stays bound for the whole process: one success is enough.
            if !rpc_seen
                && pending.contains(&App::Sparrow)
                && gates.mainnet
                && gates.rpc_default
                && gates.session
            {
                rpc_seen = reachable(MAINNET_RPC).await;
            }
            gates.rpc_up = rpc_seen;
            let vaults = if prefs.require_vaults && pending.iter().any(|a| a.vault().is_some()) {
                tokio::task::spawn_blocking(crate::health::mounted_vaults)
                    .await
                    .unwrap_or(Value::Null)
            } else {
                Value::Null
            };
            for app in pending {
                let phase = match gate(app, &gates) {
                    Err(phase) => phase,
                    Ok(()) if !vault_ready(app, prefs.require_vaults, &vaults) => {
                        Phase::Waiting("vault")
                    }
                    Ok(()) => {
                        if !controls.startup.lock().unwrap().claim(app) {
                            continue;
                        }

                        let outcome = match tokio::task::spawn_blocking(move || prepare(app))
                            .await
                            .unwrap_or(Err(Phase::Blocked("identity")))
                        {
                            Err(phase) => phase,
                            Ok(())
                                if since.0.elapsed() >= DEADLINE
                                    || !since.1.elapsed().is_ok_and(|age| age < DEADLINE) =>
                            {
                                Phase::Expired("session")
                            }
                            Ok(()) => {
                                // The signature check can take seconds. Re-read all launch gates.
                                let current = controls.screen.lock().unwrap().prefs;
                                let mut latest = observe(&state, controls, &current).await;
                                latest.rpc_up = rpc_seen;
                                if !app.wanted(&current) || state.restart.load(Ordering::SeqCst) {
                                    Phase::Off
                                } else if let Err(phase) = gate(app, &latest) {
                                    phase
                                } else {
                                    let shared = state.clone();
                                    tokio::task::spawn_blocking(move || {
                                        if let Some(key) = app.vault()
                                            && current.require_vaults
                                        {
                                            if !vault_ready(
                                                app,
                                                true,
                                                &crate::health::mounted_vaults(),
                                            ) {
                                                return Phase::Waiting("vault");
                                            }
                                            if !super::operations::wallet_linked(key) {
                                                return Phase::Waiting("link");
                                            }
                                        }
                                        let Some(ctrl) = shared.controls.as_ref() else {
                                            return Phase::Off;
                                        };
                                        let now = ctrl.screen.lock().unwrap().prefs;
                                        if !app.wanted(&now)
                                            || now.require_vaults != current.require_vaults
                                            || now.startup_tor != current.startup_tor
                                            || !session_open(&shared, ctrl)
                                        {
                                            return Phase::Waiting("session");
                                        }
                                        if app.vault().is_some()
                                            && crate::macos_vpn::guard_waiting()
                                        {
                                            return Phase::Waiting("vpn");
                                        }
                                        open(app)
                                    })
                                    .await
                                    .unwrap_or(Phase::Blocked("failed"))
                                }
                            }
                        };
                        controls.startup.lock().unwrap().settle(app, outcome);
                        report(app, outcome);
                        continue;
                    }
                };
                if controls.startup.lock().unwrap().update(app, phase) && phase.finished() {
                    report(app, phase);
                }
            }
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Explicit request from the unlocked window. Not a retry of the coordinated launch.
pub(super) async fn open_crypto(controls: &Controls) -> Result<Value, &'static str> {
    {
        let mut board = controls.startup.lock().unwrap();
        if board.manual.is_some_and(|t| t.elapsed() < MANUAL_PAUSE)
            || board.phases[App::Crypto as usize] == Phase::Opening
        {
            return Err("busy");
        }
        board.manual = Some(Instant::now());
        board.settle(App::Crypto, Phase::Opening);
    }
    let outcome = tokio::task::spawn_blocking(|| match prepare(App::Crypto) {
        Ok(()) => open(App::Crypto),
        Err(phase) => phase,
    })
    .await
    .unwrap_or(Phase::Blocked("failed"));
    controls
        .startup
        .lock()
        .unwrap()
        .settle(App::Crypto, outcome);
    report(App::Crypto, outcome);
    match outcome {
        Phase::Opened => Ok(json!({"opened": true})),
        Phase::Blocked(reason) => Err(reason),
        _ => Err("failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clear() -> Gates {
        Gates {
            session: true,
            vpn: true,
            tor: None,
            mainnet: true,
            rpc_default: true,
            rpc_up: true,
            rpc_access: true,
            electrum_default: true,
            electrum_up: true,
            electrum_access: true,
        }
    }

    fn all_on() -> Prefs {
        Prefs {
            startup_sparrow: true,
            startup_electrum: true,
            startup_crypto: true,
            ..Prefs::default()
        }
    }

    #[test]
    fn previous_preferences_keep_launches_opt_in_and_safety_checks_on() {
        let prefs: Prefs = serde_json::from_str(r#"{"minutes":5,"touch":true}"#).unwrap();
        assert!(!prefs.startup_sparrow && !prefs.startup_electrum && !prefs.startup_crypto);
        assert!(prefs.require_vaults && prefs.startup_tor && prefs.touch);
        let d = Prefs::default();
        assert!(!d.startup_sparrow && !d.startup_electrum && !d.startup_crypto);
        assert!(d.require_vaults && d.startup_tor);
    }

    #[test]
    fn fixed_ports_match_the_servers_defaults() {
        assert_eq!(crate::desktop::default_port("mainnet"), MAINNET_RPC);
        assert_eq!(
            crate::electrum::Bridge::new(Network::Bitcoin, None).port,
            MAINNET_ELECTRUM
        );
    }

    #[test]
    fn wallets_never_open_outside_mainnet_or_on_alternative_ports() {
        let mut g = clear();
        g.mainnet = false;
        g.session = false;
        assert_eq!(gate(App::Sparrow, &g), Err(Phase::Blocked("network")));
        assert_eq!(gate(App::Electrum, &g), Err(Phase::Blocked("network")));
        // Cryptomator is not a wallet.
        assert_eq!(gate(App::Crypto, &g), Err(Phase::Waiting("session")));
        g.session = true;
        assert_eq!(gate(App::Crypto, &g), Ok(()));
        let mut g = clear();
        g.rpc_default = false;
        assert_eq!(gate(App::Sparrow, &g), Err(Phase::Blocked("port")));
        assert_eq!(gate(App::Electrum, &g), Ok(()));
        let mut g = clear();
        g.electrum_default = false;
        assert_eq!(gate(App::Electrum, &g), Err(Phase::Blocked("port")));
        assert_eq!(gate(App::Sparrow, &g), Ok(()));
    }

    #[test]
    fn wallets_wait_for_session_vpn_tor_and_their_server_in_order() {
        let mut g = clear();
        g.session = false;
        g.vpn = false;
        g.tor = Some(false);
        g.rpc_up = false;
        g.electrum_up = false;
        g.rpc_access = false;
        g.electrum_access = false;
        let mut steps = vec![];
        loop {
            let pair = (gate(App::Sparrow, &g), gate(App::Electrum, &g));
            steps.push(pair);
            match pair {
                (Err(Phase::Waiting("session")), _) => g.session = true,
                (Err(Phase::Waiting("vpn")), _) => g.vpn = true,
                (Err(Phase::Waiting("tor")), _) => g.tor = Some(true),
                (Err(Phase::Waiting("rpc")), _) => g.rpc_up = true,
                (Err(Phase::Waiting("access")), _) => g.rpc_access = true,
                (Ok(()), Err(Phase::Waiting("electrum"))) => g.electrum_up = true,
                (Ok(()), Err(Phase::Waiting("access"))) => g.electrum_access = true,
                (Ok(()), Ok(())) => break,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(steps.len(), 8);
        // Tor not selected or not awaited.
        let mut g = clear();
        g.tor = None;
        assert_eq!(gate(App::Sparrow, &g), Ok(()));
    }

    #[test]
    fn vaults_must_be_mounted_by_the_owner_only_when_required() {
        let vaults = json!({"sparrow": true, "electrum": null});
        assert!(vault_ready(App::Sparrow, true, &vaults));
        assert!(!vault_ready(App::Electrum, true, &vaults));
        assert!(!vault_ready(App::Sparrow, true, &json!({"sparrow": false})));
        assert!(!vault_ready(App::Sparrow, true, &Value::Null));
        assert!(vault_ready(App::Electrum, false, &Value::Null));
        assert!(vault_ready(App::Crypto, true, &Value::Null));
    }

    #[test]
    fn launches_are_claimed_once_and_never_retried() {
        let mut board = Board::default();
        let prefs = all_on();
        assert_eq!(board.pending(&prefs, false), App::ALL.to_vec());
        assert!(board.active);
        assert!(board.claim(App::Sparrow));
        assert!(!board.claim(App::Sparrow));
        assert!(!board.update(App::Sparrow, Phase::Waiting("vpn")));
        board.settle(App::Sparrow, Phase::Blocked("failed"));
        assert!(!board.claim(App::Sparrow));
        assert!(!board.update(App::Sparrow, Phase::Waiting("vpn")));
        assert_eq!(
            board.pending(&prefs, false),
            vec![App::Crypto, App::Electrum]
        );
        // A verification that found no vault is not a launch: it waits again.
        assert!(board.claim(App::Electrum));
        board.settle(App::Electrum, Phase::Waiting("vault"));
        assert!(board.claim(App::Electrum));
        board.settle(App::Electrum, Phase::Opened);
        assert!(board.update(App::Crypto, Phase::Waiting("session")));
        assert!(!board.update(App::Crypto, Phase::Waiting("session")));
        assert_eq!(board.pending(&prefs, false), vec![App::Crypto]);
        // Preferences turned off stop waiting apps but keep final results.
        let off = Prefs::default();
        assert!(board.pending(&off, false).is_empty());
        assert!(!board.active);
        assert_eq!(
            board.phases,
            [Phase::Off, Phase::Blocked("failed"), Phase::Opened]
        );
    }

    #[test]
    fn the_deadline_reports_what_was_missing() {
        let mut board = Board::default();
        let prefs = all_on();
        board.pending(&prefs, false);
        board.update(App::Sparrow, Phase::Waiting("vault"));
        board.update(App::Electrum, Phase::Waiting("tor"));
        assert!(board.claim(App::Crypto));
        assert!(board.pending(&prefs, true).is_empty());
        assert_eq!(
            board.phases,
            [
                Phase::Opening,
                Phase::Expired("vault"),
                Phase::Expired("tor")
            ]
        );
        let info = board.info([true, false, true]);
        assert_eq!(info["active"], false);
        assert_eq!(
            info["sparrow"],
            json!({"state":"expired","reason":"vault","installed":false})
        );
        assert_eq!(
            info["crypto"],
            json!({"state":"opening","reason":null,"installed":true})
        );
        let idle = Board::default().info([false; 3]);
        assert_eq!(idle["electrum"]["state"], "idle");
    }

    #[test]
    fn bundle_identifier_must_match_exactly() {
        assert!(identifier_matches("org.cryptomator\n", "org.cryptomator"));
        assert!(identifier_matches("Electrum", "Electrum"));
        for wrong in [
            "org.cryptomator.evil\n",
            "Electrum2\n",
            " Electrum\n",
            "Electrum\n\n",
            "",
        ] {
            assert!(!identifier_matches(wrong, "Electrum"));
            assert!(!identifier_matches(wrong, "org.cryptomator"));
        }
    }

    #[test]
    fn only_fixed_application_paths_and_known_identifiers() {
        for app in App::ALL {
            assert!(app.path().starts_with("/Applications/") && app.path().ends_with(".app"));
            assert!(!app.path().contains(".."));
        }
        assert_eq!(App::Sparrow.identifier(), "com.sparrowwallet.sparrow");
        assert_eq!(App::Electrum.identifier(), "Electrum");
        assert_eq!(App::Crypto.identifier(), "org.cryptomator");
        assert_eq!(App::Crypto.vault(), None);
    }

    #[test]
    fn commands_run_without_a_shell_and_report_failure() {
        assert_eq!(
            run("/bin/echo", &["a;b", "$HOME"], Duration::from_secs(5)).as_deref(),
            Some("a;b $HOME\n")
        );
        assert!(run("/usr/bin/false", &[], Duration::from_secs(5)).is_none());
        assert!(run("/bin/sleep", &["5"], Duration::from_millis(200)).is_none());
        assert!(run("/nonexistent/nido", &[], Duration::from_secs(1)).is_none());
    }
}
