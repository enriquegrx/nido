//! macOS-only controls authenticated with the desktop session cookie, never with
//! a wallet client's RPC password. Locking this session leaves Core and Electrum alone.
use crate::{
    methods::{self, RpcError},
    state::AppState,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, Weak};
use std::time::{Duration, Instant, SystemTime};

#[path = "operations.rs"]
mod operations;
#[path = "startup.rs"]
mod startup;
pub(crate) fn restore(state: &AppState) -> u8 {
    operations::restore(state)
}
pub(crate) fn flush(state: &AppState) {
    installer::clean();
    operations::flush(state);
}

const LABEL: &str = "io.github.enriquegrx.nidoplusplus.login";
const AGENT: &[u8] = include_bytes!("nido-login.plist");
const MINUTES: [u64; 7] = [0, 1, 3, 5, 10, 15, 30];

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(default)]
struct Prefs {
    minutes: u64,
    touch: bool,
    economy: bool,
    battery: bool,
    autosleep: bool,
    notifications: bool,
    travel_battery: bool,
    travel_network: bool,
    widget: bool,
    show_resources: bool,
    show_clients: bool,
    show_vaults: bool,
    travel_hours: [u16; 2],
    vpn_auto: bool,
    vpn_guard: bool,
    guard_close: bool,
    // Coordinated first open. Launches are opt-in, safety checks are on by default.
    startup_sparrow: bool,
    startup_electrum: bool,
    startup_crypto: bool,
    require_vaults: bool,
    startup_tor: bool,
}
impl Default for Prefs {
    fn default() -> Self {
        Self {
            minutes: 5,
            touch: false,
            economy: true,
            battery: true,
            autosleep: true,
            notifications: false,
            travel_battery: false,
            travel_network: false,
            widget: false,
            show_resources: true,
            show_clients: true,
            show_vaults: true,
            travel_hours: [0; 2],
            vpn_auto: false,
            vpn_guard: false,
            guard_close: false,
            startup_sparrow: false,
            startup_electrum: false,
            startup_crypto: false,
            require_vaults: true,
            startup_tor: true,
        }
    }
}

// Shared only with the authenticated desktop, never with RPC clients or the tray.
#[derive(Clone, Copy)]
struct CloseSample {
    instant: Instant,
    wall: SystemTime,
    seconds: u64,
    pending: usize,
    scanning: Option<bool>,
}

#[derive(Default)]
struct RecentClose {
    visible: bool,
    last: Option<CloseSample>,
}

impl RecentClose {
    fn visibility(&mut self, visible: bool) {
        self.visible = visible;
        if !visible {
            self.last = None;
        }
    }

    fn expire(&mut self) {
        let lifetime = Duration::from_secs(600);
        // Wall time includes sleep. A backwards clock also discards the sample.
        if self.last.is_some_and(|s| {
            s.instant.elapsed() >= lifetime || !s.wall.elapsed().is_ok_and(|age| age < lifetime)
        }) {
            self.last = None;
        }
    }

    fn info(&mut self) -> Value {
        self.expire();
        let Some(CloseSample {
            instant: _,
            wall,
            seconds,
            pending,
            scanning,
        }) = self.last
        else {
            return Value::Null;
        };
        json!({"at": wall.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs(),
               "seconds": seconds, "pending": pending, "scanning": scanning})
    }
}

struct Screen {
    recent: RecentClose,
    prefs: Prefs,
    activity: Instant,
    wall: SystemTime,
    locked: bool,
    lock_epoch: u64,
}
impl Screen {
    fn active(&mut self) {
        self.activity = Instant::now();
        self.wall = SystemTime::now();
    }
    fn system_lock(&mut self, encrypted: bool) -> bool {
        if !self.prefs.autosleep || !encrypted {
            return false;
        }
        // A Touch ID or password attempt started before lid close cannot
        // finish unlocking the session after the computer wakes.
        self.recent.visibility(false);
        self.lock_epoch = self.lock_epoch.wrapping_add(1);
        !std::mem::replace(&mut self.locked, true)
    }

    fn expired(&mut self, encrypted: bool) -> bool {
        if !encrypted {
            self.locked = false;
            self.active();
        } else if self.prefs.minutes > 0 {
            let idle = Duration::from_secs(self.prefs.minutes * 60);
            // The wall clock includes time spent asleep on a laptop.
            if !self.locked
                && (self.activity.elapsed() >= idle || self.wall.elapsed().is_ok_and(|t| t >= idle))
            {
                self.recent.visibility(false);
                self.lock_epoch = self.lock_epoch.wrapping_add(1);
                self.locked = true;
                crate::tray_status::set_discreet(true);
            }
        }
        self.locked
    }
}

mod connect;
mod guardian;
mod installer;
pub struct Controls {
    connect: Mutex<Option<connect::Session>>,
    screen: Mutex<Screen>,
    prompts: tokio::sync::Mutex<()>,
    settings_epoch: std::sync::atomic::AtomicU64,
    configuration: tokio::sync::Mutex<()>,
    prefs_file: PathBuf,
    touch_available: bool,
    permission: Mutex<Option<tokio::sync::oneshot::Sender<bool>>>,
    startup: Mutex<startup::Board>,
}

unsafe extern "C" {
    fn nido_touch_id(prompt: i32) -> i32;
}

fn biometric(prompt: i32) -> bool {
    // SAFETY: the Objective-C wrapper is synchronous, takes no pointers, and runs in
    // an autorelease pool. A fresh LAContext is created for every explicit action.
    unsafe { nido_touch_id(prompt) == 1 }
}

impl Controls {
    pub(crate) fn closed_electrum(&self, seconds: u64, pending: usize, scanning: Option<bool>) {
        let mut screen = self.screen.lock().unwrap();
        if screen.recent.visible && !screen.locked && pending > 0 {
            screen.recent.last = Some(CloseSample {
                instant: Instant::now(),
                wall: SystemTime::now(),
                seconds,
                pending,
                scanning,
            });
        }
    }
    pub(crate) fn clear_electrum(&self) {
        self.screen.lock().unwrap().recent.last = None;
    }

    pub fn new(base: &Path) -> Self {
        let prefs_file = base.join("interface.json");
        let prefs = fs::read(&prefs_file)
            .ok()
            .and_then(|b| serde_json::from_slice::<Prefs>(&b).ok())
            .filter(|p| MINUTES.contains(&p.minutes))
            .unwrap_or_default();
        Self {
            prefs_file,
            connect: Mutex::new(None),
            screen: Mutex::new(Screen {
                prefs,
                activity: Instant::now(),
                wall: SystemTime::now(),
                locked: false,
                lock_epoch: 0,
                recent: RecentClose::default(),
            }),
            prompts: Default::default(),
            settings_epoch: Default::default(),
            configuration: tokio::sync::Mutex::new(()),
            permission: Mutex::new(None),
            startup: Mutex::default(),
            touch_available: !cfg!(test) && biometric(0),
        }
    }

    pub(crate) fn panel_flags(&self) -> u8 {
        let p = self.screen.lock().unwrap().prefs;
        u8::from(p.widget)
            | (u8::from(!p.show_resources) << 1)
            | (u8::from(!p.show_clients) << 2)
            | (u8::from(!p.show_vaults) << 3)
    }
    pub(crate) fn travel_prefs(&self) -> (bool, bool, u16, u16) {
        let p = self.screen.lock().unwrap().prefs;
        (
            p.travel_battery,
            p.travel_network,
            p.travel_hours[0],
            p.travel_hours[1],
        )
    }
    pub(crate) fn vpn_auto(&self) -> bool {
        self.screen.lock().unwrap().prefs.vpn_auto
    }

    fn detail(&self) -> Value {
        // Never hold the screen lock while taking the startup board.
        let startup = startup::info(self);
        let screen = self.screen.lock().unwrap();
        json!({
            "startup_sparrow": screen.prefs.startup_sparrow,
            "startup_electrum": screen.prefs.startup_electrum,
            "startup_crypto": screen.prefs.startup_crypto,
            "require_vaults": screen.prefs.require_vaults,
            "startup_tor": screen.prefs.startup_tor,
            "startup": startup,
            "minutes": screen.prefs.minutes,
            "touch": screen.prefs.touch,
            "touch_available": self.touch_available,
            "economy": screen.prefs.economy,
            "battery": screen.prefs.battery,
            "fortress": crate::macos_vpn::fortress(),
            "autosleep": screen.prefs.autosleep,
            "notifications": screen.prefs.notifications,
            "travel_battery": screen.prefs.travel_battery,
            "travel_network": screen.prefs.travel_network,
            "widget": screen.prefs.widget,
            "show_resources": screen.prefs.show_resources,
            "show_clients": screen.prefs.show_clients,
            "show_vaults": screen.prefs.show_vaults,
            "travel_hours": screen.prefs.travel_hours,
            "vpn_auto": screen.prefs.vpn_auto,
            "vpn_guard": screen.prefs.vpn_guard,
            "guard_close": screen.prefs.guard_close,
            "vpn_apps": crate::macos_vpn::available(),
            "vpn": crate::macos_vpn::required(),
            "provider": crate::macos_vpn::provider(),
        })
    }

    pub(super) fn notifications(&self) -> bool {
        self.screen.lock().unwrap().prefs.notifications
    }

    pub(super) fn window_locked(&self, state: &AppState) -> bool {
        let encrypted = state.vault.as_ref().is_some_and(|v| v.session_open());
        let mut screen = self.screen.lock().unwrap();
        screen.recent.expire();
        screen.expired(encrypted)
    }

    async fn request_permission(&self) -> Result<(), RpcError> {
        if std::env::var_os("NIDO_MAC_EVENTS").is_none() {
            return Err(error("notifications"));
        }
        let (sender, receiver) = tokio::sync::oneshot::channel();
        *self.permission.lock().unwrap() = Some(sender);
        let sent = writeln!(io::stdout().lock(), "NIDO_REQUEST_NOTICES").is_ok();
        let granted = sent
            && matches!(
                tokio::time::timeout(Duration::from_secs(60), receiver).await,
                Ok(Ok(true))
            );
        self.permission.lock().unwrap().take();
        granted.then_some(()).ok_or_else(|| error("notifications"))
    }

    fn save(&self, prefs: Prefs) -> Result<(), RpcError> {
        let bytes = serde_json::to_vec(&prefs).map_err(|_| error("settings"))?;
        let tmp = self
            .prefs_file
            .with_extension(format!("tmp-{}", std::process::id()));
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|_| error("settings"))?;
        let result = f
            .write_all(&bytes)
            .and_then(|_| f.sync_all())
            .and_then(|_| fs::rename(&tmp, &self.prefs_file));
        if result.is_err() {
            let _ = fs::remove_file(tmp);
            return Err(error("settings"));
        }
        let mut screen = self.screen.lock().unwrap();
        screen.prefs = prefs;
        screen.active();
        Ok(())
    }
}

// Only the desktop supervisor sets up this private pipe. The protocol is a
// strict allowlist. No event can make a locked session accessible.
pub(super) fn host_events(state: Weak<AppState>) -> std::sync::Arc<tokio::sync::Notify> {
    let wake = std::sync::Arc::new(tokio::sync::Notify::new());
    if std::env::var_os("NIDO_MAC_EVENTS").is_none() {
        return wake;
    }
    let runtime = tokio::runtime::Handle::current();
    tokio::spawn(guardian::watch(state.clone()));
    operations::start(state.clone());
    crate::travel::start(state.clone());
    // Only the supervisor's first child: restarts and network switches never relaunch clients.
    if std::env::var_os("NIDO_FIRST_OPEN").is_some() {
        startup::begin(state.clone(), &runtime);
    }
    let signal = wake.clone();
    std::thread::spawn(move || {
        for event in io::stdin().lock().bytes().map_while(Result::ok) {
            let Some(state) = state.upgrade() else {
                break;
            };
            let Some(controls) = &state.controls else {
                break;
            };
            match event {
                b'Q' => startup::cancel(),
                b'L' | b'W' => {
                    let encrypted = state.vault.as_ref().is_some_and(|v| v.session_open());
                    if controls.screen.lock().unwrap().system_lock(encrypted) {
                        crate::tray_status::set_discreet(true);
                        let _ = writeln!(io::stdout().lock(), "NIDO_WINDOW_LOCKED");
                    }
                    if event == b'W' {
                        signal.notify_one();
                    }
                }
                b'P' | b'R'
                    if !state.locked()
                        && !controls.window_locked(&state)
                        && !crate::tray_status::discreet() =>
                {
                    if let Some(store) = &state.filter_store {
                        let store = store.clone();
                        let signal = signal.clone();
                        runtime.spawn(async move {
                            let _ = store.set_paused(event == b'P').await;
                            signal.notify_one();
                        });
                    }
                }
                b'V' if !state.locked()
                    && !controls.window_locked(&state)
                    && !crate::tray_status::discreet() =>
                {
                    crate::macos_vpn::quick::request();
                }
                b'K' => {
                    let mut screen = controls.screen.lock().unwrap();
                    if state.vault.as_ref().is_some_and(|v| v.session_open()) {
                        screen.recent.visibility(false);
                        screen.lock_epoch = screen.lock_epoch.wrapping_add(1);
                        screen.locked = true;
                        drop(screen);
                        crate::tray_status::set_discreet(true);
                        let _ = writeln!(io::stdout().lock(), "NIDO_WINDOW_LOCKED");
                        signal.notify_one();
                    }
                }
                b'Y' | b'N' => {
                    if let Some(reply) = controls.permission.lock().unwrap().take() {
                        let _ = reply.send(event == b'Y');
                    }
                }
                _ => {}
            }
        }
    });
    wake
}

fn error(code: &'static str) -> RpcError {
    RpcError::new(-8, code)
}
fn flag(value: &Value) -> Result<bool, RpcError> {
    value.as_bool().ok_or_else(|| error("settings"))
}

fn agent_path() -> io::Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| io::Error::other("home"))?;
    Ok(home
        .join("Library/LaunchAgents")
        .join(format!("{LABEL}.plist")))
}

fn installed() -> bool {
    std::env::current_exe()
        .is_ok_and(|p| p == Path::new("/Applications/NIDO ++.app/Contents/MacOS/nido"))
}
fn owns_agent(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Ok(m) if m.is_file() && m.len() == AGENT.len() as u64 && fs::read(path)? == AGENT => {
            Ok(true)
        }
        _ => Err(io::Error::other("another login item uses this label")),
    }
}
fn launch(args: &[&str]) -> bool {
    Command::new("/bin/launchctl")
        .args(args)
        .output()
        .is_ok_and(|v| v.status.success())
}
fn login(change: Option<bool>) -> Result<Value, RpcError> {
    if !installed() {
        return Ok(json!({"login":false,"loaded":false,"installed":false}));
    }
    apply_login(change, agent_path().map_err(|_| error("login"))?, launch)
}

fn apply_login(
    change: Option<bool>,
    path: PathBuf,
    launch: impl Fn(&[&str]) -> bool,
) -> Result<Value, RpcError> {
    let path_s = path.to_str().ok_or_else(|| error("login"))?;
    // SAFETY: getuid() has no preconditions or arguments.
    let domain = format!("gui/{}", unsafe { libc::getuid() });
    let job = format!("{domain}/{LABEL}");
    let exists = owns_agent(&path).map_err(|_| error("foreign"))?;
    let loaded = launch(&["print", &job]);
    if !exists && loaded {
        return Err(error("foreign"));
    }
    if change == Some(true) {
        if !exists {
            fs::create_dir_all(path.parent().unwrap()).map_err(|_| error("login"))?;
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)
                .map_err(|_| error("login"))?;
            if file.write_all(AGENT).and_then(|_| file.sync_all()).is_err() {
                let _ = fs::remove_file(&path);
                return Err(error("login"));
            }
        }
        if !loaded && !launch(&["bootstrap", &domain, path_s]) && !launch(&["print", &job]) {
            if !exists && owns_agent(&path).unwrap_or(false) {
                let _ = fs::remove_file(&path);
            }
            return Err(error("login"));
        }
    } else if change == Some(false) && exists {
        if loaded && !launch(&["bootout", &job]) {
            return Err(error("login"));
        }
        if owns_agent(&path).map_err(|_| error("foreign"))? {
            fs::remove_file(&path).map_err(|_| error("login"))?;
        }
    }
    let saved = owns_agent(&path).map_err(|_| error("foreign"))?;
    let running = if change.is_some() {
        launch(&["print", &job])
    } else {
        loaded
    };
    Ok(json!({"login":saved,"loaded":running,"installed":true}))
}

async fn touch(prompt: i32) -> Result<(), RpcError> {
    if tokio::task::spawn_blocking(move || biometric(prompt))
        .await
        .unwrap_or(false)
    {
        Ok(())
    } else {
        Err(error("biometric"))
    }
}

pub async fn dispatch(
    state: &AppState,
    wallet: Option<&str>,
    method: &str,
    params: &Value,
) -> Result<Value, RpcError> {
    let controls = state.controls.as_ref().unwrap();
    let encrypted = state.vault.as_ref().is_some_and(|v| v.session_open());
    let (locked, epoch) = {
        let mut screen = controls.screen.lock().unwrap();
        (screen.expired(encrypted), screen.lock_epoch)
    };
    // Only the authenticated window can request the supervisor's coordinated quit.
    // RPC stop, internal restarts and emergency exit never touch other applications.
    if method == "nidoquit" && std::env::var_os("NIDO_MAC_EVENTS").is_some() {
        startup::cancel();
        writeln!(io::stdout().lock(), "NIDO_QUIT_CLIENTS").map_err(|_| error("settings"))?;
        return Ok(json!(true));
    }
    if locked || state.locked() {
        controls.connect.lock().unwrap().take();
    }
    if locked {
        match method {
            "getappinfo" | "screenactivity" | "lockscreen" => {
                return Ok(json!({"screen_locked":true,"controls":controls.detail(),
                "version":env!("CARGO_PKG_VERSION"),"built_at":env!("NIDO_BUILD_EPOCH"),"revision":env!("NIDO_REVISION")}));
            }
            "unlockscreen" => {
                let _guard = controls
                    .configuration
                    .try_lock()
                    .map_err(|_| error("busy"))?;
                if !encrypted {
                    return Err(error("locked"));
                }
                if params[0] == "touch" {
                    if !controls.screen.lock().unwrap().prefs.touch {
                        return Err(error("biometric"));
                    }
                    touch(2).await?;
                } else {
                    let password = zeroize::Zeroizing::new(
                        params[1]
                            .as_str()
                            .ok_or_else(|| error("password"))?
                            .to_owned(),
                    );
                    state
                        .vault
                        .as_ref()
                        .ok_or_else(|| error("password"))?
                        .password_operation(move |v| v.verify_screen_password(&password))
                        .await
                        .map_err(|_| error("password"))?;
                }
                let mut screen = controls.screen.lock().unwrap();
                if screen.lock_epoch != epoch {
                    return Err(error("locked"));
                }
                screen.active();
                screen.locked = false;
                return Ok(json!(true));
            }
            "stop" => {}
            _ => return Err(RpcError::new(-32045, "screen_locked")),
        }
    }
    if state.locked() {
        controls.clear_electrum();
        return methods::dispatch(state, wallet, method, params).await;
    }
    // Slow reads started by the old view may finish after a lock or even a
    // subsequent unlock. Never release those results to the old request.
    let stale = || {
        let encrypted = state.vault.as_ref().is_some_and(|v| v.session_open());
        let mut screen = controls.screen.lock().unwrap();
        screen.expired(encrypted) || screen.lock_epoch != epoch
    };
    match method {
        "nidoconnect" if params[0] == "installer" => {
            if stale() || crate::tray_status::discreet() {
                return Err(error("locked"));
            }
            installer::reveal()?;
            Ok(json!(true))
        }
        "nidoconnect" => {
            let result = connect::dispatch(state, params, epoch).await?;
            if stale() {
                return Err(error("locked"));
            }
            Ok(result)
        }
        "nidodiscreet" => {
            let mode = flag(&params[0])?;
            let mut s = controls.screen.lock().unwrap();
            if s.expired(encrypted) || s.lock_epoch != epoch {
                return Err(error("locked"));
            }
            s.recent.visibility(!mode);
            if mode {
                controls.connect.lock().unwrap().take();
            }
            crate::tray_status::set_discreet(mode);
            Ok(json!(true))
        }
        "nidoportfolio" | "nidomonitor" | "nidovault" | "nidoqr" | "nidoblock" => {
            let value = if method == "nidoportfolio" {
                crate::portfolio::dispatch(state, params, stale).await?
            } else {
                operations::dispatch(state, method, params, stale).await?
            };
            if stale() {
                return Err(RpcError::new(-32045, "screen_locked"));
            }
            Ok(value)
        }
        "nidohealth" => {
            let value = crate::health::snapshot(state).await;
            if stale() {
                return Err(RpcError::new(-32045, "screen_locked"));
            }
            Ok(value)
        }
        "nidobackup" => {
            let value = crate::vault::config_backup::process(state, controls.detail(), params)
                .await
                .ok_or_else(|| error("backup"))?;
            if stale() {
                return Err(RpcError::new(-32045, "screen_locked"));
            }
            Ok(value)
        }
        "getappinfo" => {
            let mut info = methods::dispatch(state, wallet, method, params).await?;
            if stale() {
                return Ok(json!({"screen_locked":true,"controls":controls.detail(),
                "version":env!("CARGO_PKG_VERSION"),"built_at":env!("NIDO_BUILD_EPOCH"),"revision":env!("NIDO_REVISION")}));
            }
            info["electrum_close"] = controls.screen.lock().unwrap().recent.info();
            info["coordinated_quit"] = json!(std::env::var_os("NIDO_MAC_EVENTS").is_some());
            if !state.locked() && !crate::tray_status::discreet() {
                info["boot"] = crate::boot_report::report();
            }
            info["controls"] = controls.detail();
            info["client_policy"] = state.clients.info();
            info["fortress_compatible"] = json!(crate::macos_vpn::compatible(state));
            info["low_power"] = json!(operations::low_power());
            Ok(info)
        }
        "screenactivity" => {
            controls.screen.lock().unwrap().active();
            Ok(json!({"screen_locked":false}))
        }
        "lockscreen" if encrypted => {
            {
                let mut screen = controls.screen.lock().unwrap();
                screen.recent.visibility(false);
                screen.lock_epoch = screen.lock_epoch.wrapping_add(1);
                screen.locked = true;
            }
            crate::tray_status::set_discreet(true);
            Ok(json!({"screen_locked":true,"controls":controls.detail()}))
        }
        "unlockscreen" => Ok(json!(true)),
        "desktopsettings" => {
            use std::sync::atomic::Ordering::SeqCst;
            let key = params[0].as_str().unwrap_or("");
            let value = &params[1];
            let generation = controls.settings_epoch.load(SeqCst);
            if (key == "notifications" || (key == "touch" && encrypted)) && flag(value)? {
                let _prompt = controls.prompts.try_lock().map_err(|_| error("busy"))?;
                if key == "touch" {
                    touch(1).await?;
                } else {
                    controls.request_permission().await?;
                }
            }

            let _guard = controls
                .configuration
                .try_lock()
                .map_err(|_| error("busy"))?;
            if stale() || controls.settings_epoch.load(SeqCst) != generation {
                return Err(error("busy"));
            }
            let mut prefs = controls.screen.lock().unwrap().prefs;
            match key {
                "vpn_refresh" | "vpn_connect" => {
                    if crate::tray_status::discreet() {
                        return Err(error("locked"));
                    }
                    if key == "vpn_connect" {
                        crate::macos_vpn::quick::request();
                    }
                    if !crate::macos_vpn::refresh_sample() {
                        return Err(error("vpn"));
                    }
                    return Ok(json!(true));
                }
                "login" | "readlogin" => {
                    let change = if key == "login" {
                        Some(flag(value)?)
                    } else {
                        None
                    };
                    return tokio::task::spawn_blocking(move || login(change))
                        .await
                        .map_err(|_| error("login"))?;
                }
                "travel_battery" => prefs.travel_battery = flag(value)?,
                "travel_network" => prefs.travel_network = flag(value)?,
                "widget" => prefs.widget = flag(value)?,
                "show_resources" => prefs.show_resources = flag(value)?,
                "show_clients" => prefs.show_clients = flag(value)?,
                "show_vaults" => prefs.show_vaults = flag(value)?,
                "travel_hours" => {
                    let hours = serde_json::from_value::<[u16; 2]>(value.clone())
                        .map_err(|_| error("settings"))?;
                    if hours.iter().any(|&v| v >= 1440) {
                        return Err(error("settings"));
                    }
                    prefs.travel_hours = hours;
                }
                "vpn_auto" => prefs.vpn_auto = flag(value)?,
                "vpn_guard" => {
                    prefs.vpn_guard = flag(value)?;
                    if prefs.vpn_guard && !crate::macos_vpn::required() {
                        return Err(error("vpn"));
                    }
                    if !prefs.vpn_guard {
                        prefs.guard_close = false;
                    }
                }
                "guard_close" => {
                    prefs.guard_close = flag(value)?;
                    if prefs.guard_close && !prefs.vpn_guard {
                        return Err(error("vpn"));
                    }
                }
                "startup_sparrow" => prefs.startup_sparrow = flag(value)?,
                "startup_electrum" => prefs.startup_electrum = flag(value)?,
                "startup_crypto" => prefs.startup_crypto = flag(value)?,
                "require_vaults" => prefs.require_vaults = flag(value)?,
                "startup_tor" => prefs.startup_tor = flag(value)?,
                "open_crypto" => {
                    if !flag(value)? {
                        return Err(error("settings"));
                    }
                    return startup::open_crypto(controls).await.map_err(error);
                }
                "economy" => prefs.economy = flag(value)?,
                "battery" => prefs.battery = flag(value)?,
                "client_lock" | "allow_rpc" | "allow_electrum" => {
                    let base = &state
                        .desktop
                        .as_ref()
                        .ok_or_else(|| error("settings"))?
                        .base;
                    let policy = state
                        .clients
                        .set(base, key, flag(value)?)
                        .map_err(|_| error("settings"))?;
                    if key != "allow_rpc" {
                        controls.clear_electrum();
                    }
                    return Ok(policy);
                }
                "fortress" | "autonomous" => {
                    let enable = flag(value)?;
                    if enable && !crate::macos_vpn::compatible(state) {
                        return Err(error("fortress"));
                    }
                    let base = &state
                        .desktop
                        .as_ref()
                        .ok_or_else(|| error("settings"))?
                        .base;
                    let mut rollback = false;
                    if key == "autonomous" {
                        if !installed() || !enable {
                            return Err(error("login"));
                        }
                        rollback = tokio::task::spawn_blocking(|| -> Result<bool, RpcError> {
                            let prior = login(None)?;
                            let saved = login(Some(true))?;
                            if saved["loaded"] != true {
                                return Err(error("login"));
                            }
                            Ok(prior["login"] != true)
                        })
                        .await
                        .map_err(|_| error("login"))??;
                    }
                    if enable == crate::macos_vpn::fortress() {
                        return Ok(controls.detail());
                    }
                    if stale() || crate::macos_vpn::save_fortress(base, enable).is_err() {
                        if rollback {
                            let _ = login(Some(false));
                        }
                        return Err(error("fortress"));
                    }
                    state
                        .restart
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    state.shutdown.notify_one();
                    return Ok(json!({"restarting":true}));
                }
                "autosleep" if encrypted => prefs.autosleep = flag(value)?,
                "notifications" => {
                    prefs.notifications = flag(value)?;
                }
                "minutes" if encrypted => {
                    prefs.minutes = value
                        .as_u64()
                        .filter(|n| MINUTES.contains(n))
                        .ok_or_else(|| error("settings"))?;
                }
                "touch" if encrypted => {
                    prefs.touch = flag(value)?;
                }
                "vpn" | "provider" => {
                    let enable = if key == "vpn" {
                        flag(value)?
                    } else {
                        crate::macos_vpn::required()
                    };
                    if !enable && crate::macos_vpn::fortress() {
                        return Err(error("fortress"));
                    }
                    let selected = if key == "provider" {
                        value
                            .as_str()
                            .filter(|v| matches!(*v, "proton" | "mullvad"))
                            .ok_or_else(|| error("vpn"))?
                    } else {
                        crate::macos_vpn::provider()
                    };
                    if enable && state.socks5.is_some() && state.strict_tor.is_none() {
                        return Err(error("proxy"));
                    }
                    let base = &state
                        .desktop
                        .as_ref()
                        .ok_or_else(|| error("settings"))?
                        .base;
                    if enable != crate::macos_vpn::required()
                        || selected != crate::macos_vpn::provider()
                    {
                        crate::macos_vpn::save_policy(base, selected, enable)
                            .map_err(|_| error("vpn"))?;
                        state
                            .restart
                            .store(true, std::sync::atomic::Ordering::SeqCst);
                        state.shutdown.notify_one();
                        return Ok(json!({"restarting":true}));
                    }
                    return Ok(controls.detail());
                }
                "updates" => return Ok(crate::signed_updates::status()),
                "install" => return Ok(crate::signed_updates::set_install_on_quit(flag(value)?)),
                "automatic" => return Ok(crate::signed_updates::set_automatic(flag(value)?)),
                "check" => return Ok(crate::signed_updates::check()),
                "reveal" => return Ok(crate::signed_updates::reveal()),
                _ => return Err(error("settings")),
            }
            controls.save(prefs)?;
            crate::travel::refresh();
            controls.settings_epoch.fetch_add(1, SeqCst);
            Ok(controls.detail())
        }
        _ => {
            let _changing = if matches!(method, "setwalletspassword" | "forgetwallets") {
                Some(
                    controls
                        .configuration
                        .try_lock()
                        .map_err(|_| error("busy"))?,
                )
            } else {
                None
            };
            let result = methods::dispatch(state, wallet, method, params).await;
            // Keep the real outcome for mutations so a send or import is never
            // retried because of a lock. Discard old read results and errors.
            if (method.starts_with("get")
                || method.starts_with("list")
                || matches!(
                    method,
                    "previewelectrumaccount"
                        | "exportjson"
                        | "testownnode"
                        | "estimatesmartfee"
                        | "uptime"
                ))
                && stale()
            {
                return Err(RpcError::new(-32045, "screen_locked"));
            }
            if result.is_ok() && matches!(method, "setwalletspassword" | "forgetwallets") {
                controls.clear_electrum();
                let mut prefs = controls.screen.lock().unwrap().prefs;
                controls
                    .settings_epoch
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // Never report a successful password change as failed just because a
                // separate display preference could not be saved.
                prefs.touch = false;
                if controls.save(prefs).is_err() {
                    controls.screen.lock().unwrap().prefs.touch = false;
                    tracing::warn!("No se pudo actualizar la preferencia de Touch ID");
                }
            }
            result
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn closing_details_expire_and_do_not_survive_privacy_or_screen_lock() {
        let c = Controls::new(Path::new("/dev/null"));
        let read = || c.screen.lock().unwrap().recent.info();
        c.closed_electrum(42, 2, Some(true));
        assert!(read().is_null());
        c.screen.lock().unwrap().recent.visibility(true);
        c.closed_electrum(42, 2, Some(true));
        assert_eq!(read()["pending"], 2);
        c.screen.lock().unwrap().recent.last.as_mut().unwrap().wall -= Duration::from_secs(600);
        assert!(read().is_null());
        c.closed_electrum(42, 2, Some(true));
        c.screen.lock().unwrap().recent.visibility(false);
        c.screen.lock().unwrap().recent.visibility(true);
        assert!(read().is_null());
        c.closed_electrum(42, 2, Some(true));
        assert!(c.screen.lock().unwrap().system_lock(true));
        assert!(read().is_null());
    }

    #[tokio::test]
    async fn stale_read_is_discarded_after_lock_even_if_already_unlocked() {
        let mut state = AppState::new("signet", "test", "test", vec![], None, None, None);
        state.controls = Some(Controls::new(Path::new("/dev/null")));
        let guard = state.engines.write().await;
        let pending = dispatch(&state, None, "getscanstatus", &Value::Null);
        tokio::pin!(pending);
        // Poll once while the engine list is busy.
        tokio::select! {
            biased;
            _ = &mut pending => panic!("read did not wait for the busy engine list"),
            _ = std::future::ready(()) => (),
        }
        let controls = state.controls.as_ref().unwrap();
        {
            let mut screen = controls.screen.lock().unwrap();
            assert!(screen.system_lock(true));
            screen.locked = false;
        }
        drop(guard);
        assert_eq!(pending.await.unwrap_err().code, -32045);
        assert_eq!(
            dispatch(&state, None, "getscanstatus", &Value::Null)
                .await
                .unwrap(),
            json!([])
        );
    }

    #[test]
    fn idle_lock_requires_encryption_and_does_not_clear_on_activity() {
        let mut screen = Screen {
            prefs: Prefs::default(),
            locked: false,
            lock_epoch: 0,
            recent: RecentClose::default(),
            activity: Instant::now(),
            wall: SystemTime::now(),
        };
        screen.wall -= Duration::from_secs(301);
        assert!(screen.expired(true));
        screen.active();
        assert!(screen.expired(true));
        assert!(!screen.expired(false));
        screen.prefs.minutes = 0;
        screen.wall -= Duration::from_secs(6000);
        assert!(!screen.expired(true));
    }
    #[test]
    fn v11_preferences_preserve_user_choices_and_keep_notices_opt_in() {
        let prefs: Prefs =
            serde_json::from_str(r#"{"touch":true,"minutes":0,"economy":false}"#).unwrap();
        assert!(prefs.touch && !prefs.economy && prefs.autosleep && !prefs.notifications);
        assert_eq!(prefs.minutes, 0);
        let mut screen = Screen {
            prefs,
            locked: false,
            lock_epoch: 0,
            recent: RecentClose::default(),
            activity: Instant::now(),
            wall: SystemTime::now(),
        };
        assert!(!screen.system_lock(false));
        assert!(screen.system_lock(true));
        screen.active();
        assert!(screen.expired(true));
        assert!(!screen.system_lock(true));
        assert_eq!(screen.lock_epoch, 2);
        screen.locked = false;
        screen.prefs.autosleep = false;
        assert!(!screen.system_lock(true));
        assert!(!screen.expired(true));
    }

    #[test]
    fn login_does_not_replace_other_items_or_symlinks() {
        let path = std::env::temp_dir().join(format!("nido-agent-test-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let item = path.join("login.plist");
        assert!(!owns_agent(&item).unwrap());
        assert!(apply_login(Some(true), item.clone(), |_| false).is_err());
        assert!(!item.exists());
        fs::write(&item, AGENT).unwrap();
        assert!(apply_login(Some(true), item.clone(), |_| false).is_err());
        assert!(owns_agent(&item).unwrap());
        let loaded = std::cell::Cell::new(false);
        let fake = |args: &[&str]| match args[0] {
            "bootstrap" => {
                loaded.set(true);
                true
            }
            "bootout" => {
                loaded.set(false);
                true
            }
            "print" => loaded.get(),
            _ => false,
        };
        let status = apply_login(Some(true), item.clone(), fake).unwrap();
        assert_eq!(status["loaded"], true);
        assert_eq!(status["login"], true);
        let status = apply_login(Some(false), item.clone(), fake).unwrap();
        assert_eq!(status["login"], false);
        assert!(!item.exists());
        fs::write(&item, AGENT).unwrap();
        let link = path.join("link");
        std::os::unix::fs::symlink(&item, &link).unwrap();
        assert!(owns_agent(&link).is_err());
        fs::write(&item, "unrelated").unwrap();
        assert!(owns_agent(&item).is_err());
        fs::remove_dir_all(path).unwrap();
    }
}
