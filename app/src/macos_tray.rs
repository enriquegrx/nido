//! Native macOS menu bar. Only the supervisor writes to it. The sidecar's stdout
//! reader sends short, allowlisted summaries and never waits on the UI thread.

use serde_json::Value;
use std::ffi::{c_char, CString};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};

extern "C" {
    fn nido_mini_update(json: *const c_char);
    fn nido_mini_toggle(action: extern "C" fn(u8));
    fn nido_mini_hide();
}

static APP: OnceLock<AppHandle> = OnceLock::new();
static GENERATION: AtomicUsize = AtomicUsize::new(0);

pub(super) fn redact() {
    // Drop a queued pre-lock report, even if the webview is asleep.
    GENERATION.fetch_add(1, Ordering::SeqCst);
    // SAFETY: AppKit handles the actual hide on its main queue.
    unsafe { nido_mini_hide() };
}

extern "C" fn panel_action(action: u8) {
    let Some(app) = APP.get() else { return };
    match action {
        b'V' | b'P' | b'R' => super::macos_events::event(action),
        b'O' => super::show_window(app),
        b'K' => super::macos_events::event(b'K'),
        b'S' => super::quit::begin(app),
        b'E' => {
            if let Some(window) = app.get_webview_window(super::WINDOW) {
                let _ = window.hide();
            }
            super::macos_events::event(b'K');
            // Exit runs the same authenticated, graceful stop as the menu.
            app.exit(0);
        }
        _ => {}
    }
}

fn flag(value: &Value) -> Option<String> {
    let code = value.as_str()?;
    if code.len() != 2 || code == "ZZ" || !code.bytes().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    code.bytes()
        .map(|b| char::from_u32(0x1f1e6 + u32::from(b - b'A')))
        .collect()
}

fn bytes(value: &Value) -> String {
    let Some(n) = value.as_u64() else {
        return "—".into();
    };
    let mut size = n as f64;
    let mut unit = "B";
    for next in ["KB", "MB", "GB", "TB"] {
        if size < 1000.0 {
            break;
        }
        size /= 1000.0;
        unit = next;
    }
    if unit == "B" {
        format!("{n} B")
    } else {
        format!("{size:.1} {unit}")
    }
}

// The sidecar normally reports every six seconds. Don't show stale green status
// indefinitely if it hangs or its output pipe breaks.
const STALE: Duration = Duration::from_secs(24);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Badge {
    Ready,
    Busy,
    Alert,
    Locked,
}

impl Badge {
    fn icon(self) -> Image<'static> {
        // AppKit scales the artwork down to 22 pt. Keep the bird and the upper-right ++ visible and
        // outline the badge for contrast on both light and dark menu bars.
        let nest = tauri::include_image!("./icons/128x128.png");
        let mut pixels = nest.rgba().to_vec();
        let ink = [26, 33, 43, 255];
        let white = [255, 255, 255, 255];
        for (i, pixel) in pixels.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let x = (i % 128) as i32 - 29;
            let y = (i / 128) as i32 - 31;
            let distance = x * x + y * y;
            let color = match distance {
                d if d > 28 * 28 => continue,
                d if d > 25 * 25 => white,
                d if d > 21 * 21 => ink,
                _ => match self {
                    Badge::Ready => [47, 219, 120, 255],
                    Badge::Busy => [255, 184, 35, 255],
                    Badge::Alert if x.abs() <= 12 && y.abs() <= 3 => white,
                    Badge::Alert => [239, 57, 55, 255],
                    Badge::Locked => {
                        let arc = x * x + (y + 6) * (y + 6);
                        let shackle = y <= -6 && (16..=100).contains(&arc)
                            || (-6..=0).contains(&y) && (4..=10).contains(&x.abs());
                        if shackle || (x.abs() <= 13 && (-2..=13).contains(&y)) {
                            ink
                        } else {
                            white
                        }
                    }
                },
            };
            pixel.copy_from_slice(&color);
        }
        Image::new_owned(pixels, 128, 128)
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct Report {
    english: bool,
    badge: Badge,
    title: String,
    rows: [String; 4],
    details: Option<[String; 4]>,
    can_lock: bool,
    panel: u8,
    store: Option<(String, bool, Option<u64>)>,
    vpn_note: &'static str,
    vpn_action: Option<&'static str>,
    /// Measured download rate for the session-only sparkline. Details only.
    rate: Option<u64>,
    /// Sidecar estimate from measured filter progress, only while filters
    /// advance. mini.m smooths it and shows it only after enough samples.
    eta: Option<u64>,
    /// Allowlisted tones for the Tor and VPN rows: 0 ok, 1 pending, 2 alert, 3 neutral.
    tones: [u8; 2],
    generation: usize,
}

impl Report {
    fn empty(english: bool, badge: Badge, es: &str, en: &str) -> Self {
        Self {
            english,
            badge,
            generation: GENERATION.load(Ordering::SeqCst),
            can_lock: false,
            panel: 0,
            store: None,
            vpn_note: "",
            vpn_action: None,
            rate: None,
            eta: None,
            tones: [3, 3],
            details: None,
            title: format!("NIDO ++ · {}", if english { en } else { es }),
            rows: ["RPC", "Electrum", "Tor", "VPN"].map(|name| format!("{name} · —")),
        }
    }

    pub(super) fn parse(json: &str) -> Option<Self> {
        let data: Value = serde_json::from_str(json).ok()?;
        let english = data["language"] == "en";
        let text = |es: &'static str, en: &'static str| if english { en } else { es };
        let mut report = match data["state"].as_str()? {
            "locked" => Self::empty(english, Badge::Locked, "Bloqueado", "Locked"),
            "syncing" => Self::empty(english, Badge::Busy, "Sincronizando…", "Syncing…"),
            "synced" => Self::empty(english, Badge::Ready, "Sincronizado", "Synced"),
            "error" => Self::empty(
                english,
                Badge::Alert,
                "Error de sincronización",
                "Sync error",
            ),
            "offline" => Self::empty(english, Badge::Alert, "Sin conexión", "Offline"),
            "starting" => Self::empty(english, Badge::Busy, "Iniciando…", "Starting…"),
            _ => return None,
        };
        if report.badge == Badge::Locked {
            return Some(report);
        }
        report.can_lock = data["can_lock"] == true;
        if data["discreet"] == true {
            report.title = format!("NIDO ++ · {}", text("Modo discreto", "Discreet mode"));
            return Some(report);
        }
        if data["discreet"] == false {
            let peers = data["peer_count"].as_u64().unwrap_or(0);
            let flags = data["flags"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(flag)
                .take(8)
                .collect::<Vec<_>>()
                .join(" ");
            let height = data["height"]
                .as_u64()
                .map(|h| h.to_string())
                .unwrap_or("—".into());
            let cpu = data["resources"]["cpu_pct"]
                .as_f64()
                .filter(|n| (0.0..100_000.0).contains(n))
                .map(|v| format!("{v:.1}%"))
                .unwrap_or("—".into());
            report.panel = data["panel"]
                .as_u64()
                .filter(|v| *v <= 15)
                .unwrap_or_default() as u8;
            let store = &data["store"];
            if let Some(paused) = store["paused"].as_bool() {
                let pct = store["pct"].as_u64().filter(|v| *v <= 1000);
                let label = if paused && store["manual"] == false {
                    match store["reason"].as_str() {
                        Some("battery") => text("Batería", "Battery"),
                        Some("schedule") => text("Horario", "Schedule"),
                        _ => text("Red limitada", "Limited network"),
                    }
                } else if paused {
                    text("Pausa", "Paused")
                } else if data["vpn"] == "blocked" {
                    "VPN"
                } else if store["done"] == true {
                    text("Al día", "Synced")
                } else {
                    text("Filtros", "Filters")
                };
                let progress = pct
                    .map(|v| format!(" {:.1}%", v as f64 / 10.))
                    .unwrap_or_default();
                let active = !(paused || store["done"] == true || data["vpn"] == "blocked");
                let speed = if active {
                    format!(" · {}/s", bytes(&store["rate"]))
                } else {
                    String::new()
                };
                // Only when the sidecar measured real progress. The panel
                // averages it over several samples before showing it.
                report.eta = store["eta_secs"].as_u64().filter(|_| active);
                report.store = Some((
                    format!("{label}{progress} · {}{speed}", bytes(&store["bytes"])),
                    store["manual"].as_bool().unwrap_or(paused),
                    pct,
                ));
            }
            report.rate = data["rate"].as_u64();
            report.details = Some([
                format!("{} · {height}", text("Bloque", "Block")),
                format!("{peers} {}   {flags}", text("nodos", "peers")),
                format!(
                    "↓ {}/s  ↑ {}  ·  {} {}",
                    bytes(&data["rate"]),
                    data["upload_rate"]
                        .as_u64()
                        .map(|_| format!("{}/s", bytes(&data["upload_rate"])))
                        .unwrap_or_else(|| "—".into()),
                    text("Sesión", "Session"),
                    bytes(&data["downloaded"])
                ),
                format!(
                    "CPU  {cpu}    ·    RAM  {}",
                    bytes(&data["resources"]["ram_bytes"])
                ),
            ]);
        }
        // RPC records requests, not persistent sessions, and does not reliably
        // identify the client. Use the same one-minute window as the app.
        let rpc = match data["rpc_age_secs"].as_u64() {
            Some(0..=59) => text("actividad reciente", "recent activity").to_owned(),
            Some(secs) => {
                let age = if secs < 3600 {
                    format!("{} min", secs / 60)
                } else {
                    format!("{} h", secs / 3600)
                };
                if english {
                    format!("last request {age} ago")
                } else {
                    format!("última petición hace {age}")
                }
            }
            None if data.get("rpc_age_secs") == Some(&Value::Null) => {
                text("sin actividad", "no activity").to_owned()
            }
            None => "—".to_owned(),
        };
        let enabled = data["electrum_enabled"].as_bool();
        let count = data["electrum_sessions"].as_u64();
        let mut sessions = match (enabled, count) {
            (Some(false), _) => text("desactivado", "off").to_owned(),
            (Some(true), Some(0)) if data["electrum_paired"] == false => {
                text("sin emparejar", "not paired").to_owned()
            }
            (Some(true), Some(0)) => text("sin sesiones", "no sessions").to_owned(),
            (Some(true), Some(1)) => text("1 sesión", "1 session").to_owned(),
            (Some(true), Some(n)) => format!("{n} {}", text("sesiones", "sessions")),
            _ => "—".to_owned(),
        };
        if enabled == Some(true) && count.unwrap_or(0) > 0 {
            if data["electrum_pending"].as_u64().unwrap_or(0) > 0 {
                sessions.push_str(text(" · en espera", " · waiting"));
            } else if data["electrum_paired"] == false {
                sessions.push_str(text(" · sin emparejar", " · not paired"));
            }
        }
        let tor = match data["tor"].as_str() {
            Some("ready") => text("listo", "ready"),
            Some("starting") => text("iniciando…", "starting…"),
            Some("failed") => text("error de conexión", "connection failed"),
            Some("off") => text("desactivado", "off"),
            Some("external") => text("proxy externo sin verificar", "unverified external proxy"),
            _ => "—",
        };
        let provider = if data["vpn_provider"] == "mullvad" {
            "Mullvad VPN"
        } else {
            "Proton VPN"
        };
        let vpn = match data["vpn"].as_str() {
            Some("blocked") => text("tráfico en pausa", "traffic paused"),
            Some("connected") if data["vpn_verified"] == true => {
                text("rutas verificadas", "routes verified")
            }
            Some("connected") => text("sin verificar", "unverified"),
            Some("disconnected") => text("desconectado", "disconnected"),
            Some("changing") => text("cambiando…", "changing…"),
            Some("not_configured") => text("sin configurar", "not configured"),
            Some("outside") => text("rutas fuera del túnel", "routes outside tunnel"),
            _ => text("sin verificar", "unverified"),
        };
        report.tones = [
            match data["tor"].as_str() {
                Some("ready") => 0,
                Some("starting" | "external") => 1,
                Some("failed") => 2,
                _ => 3,
            },
            match data["vpn"].as_str() {
                Some("connected") if data["vpn_verified"] == true => 0,
                Some("connected") => 1,
                Some("changing" | "disconnected" | "unknown") => 1,
                Some("blocked" | "outside") => 2,
                _ => 3,
            },
        ];
        if report.details.is_some()
            && matches!(
                data["vpn"].as_str(),
                Some("blocked" | "disconnected" | "not_configured" | "unknown")
            )
        {
            report.vpn_action = match data["vpn_provider"].as_str() {
                Some("proton") => Some(text("Abrir Proton VPN", "Open Proton VPN")),
                Some("mullvad") => Some(text("Conectar Mullvad", "Connect Mullvad")),
                _ => None,
            };
        }
        let action_note = match data["vpn_launch"].as_str() {
            Some("busy") => text("VPN activa o en transición", "VPN active or changing"),
            Some("missing") => text("app no instalada", "app not installed"),
            Some("failed") => text("revisa la aplicación", "check the app"),
            Some("starting" | "requested") => text("verificando…", "checking…"),
            Some("opened") => text("revisa Conexión rápida", "check Quick Connect"),
            Some("check") => text("conecta desde la app", "connect in the app"),
            _ => "",
        };
        if !action_note.is_empty() && report.vpn_action.is_some() {
            report.vpn_note = action_note;
        }
        report.rows = [
            format!("RPC · {rpc}"),
            format!("Electrum · {sessions}"),
            format!("Tor · {tor}"),
            format!("{provider} · {vpn}"),
        ];
        if data["tor"] == "failed" || data["vpn"] == "outside" || data["vpn"] == "blocked" {
            report.badge = Badge::Alert;
        }
        Some(report)
    }

    fn update_panel(&self) {
        let detail = self.details.clone().unwrap_or_default();
        let badge = match self.badge {
            Badge::Ready => 0,
            Badge::Busy => 1,
            Badge::Alert => 2,
            Badge::Locked => 3,
        };
        let labels = std::iter::once(self.title.trim_start_matches("NIDO ++ · "))
            .chain(detail.iter().chain(&self.rows).map(String::as_str))
            .collect::<Vec<_>>();
        let data = serde_json::json!({
            "en": self.english, "can_lock": self.can_lock, "badge": badge,
            "panel":self.panel,"store":self.store,"version":env!("CARGO_PKG_VERSION"),"vpn_note":self.vpn_note, "vpn_action":self.vpn_action, "details": self.details.is_some(), "labels": labels,
            "rate": self.rate.filter(|_| self.details.is_some()),
            "eta_secs": self.eta.filter(|_| self.details.is_some()),
            "tones": self.tones,
        });
        if let Ok(json) = CString::new(data.to_string()) {
            // SAFETY: mini.m copies this JSON synchronously. No untrusted
            // free-form text is ever passed to the native presentation.
            unsafe { nido_mini_update(json.as_ptr()) };
        }
    }

    fn tooltip(&self) -> String {
        if self.badge == Badge::Locked {
            self.title.clone()
        } else {
            format!("{}\n{}\n{}", self.title, self.rows[2], self.rows[3])
        }
    }
}

pub(super) struct Tray {
    icon: TrayIcon,
    header: PredefinedMenuItem<tauri::Wry>,
    rows: [MenuItem<tauri::Wry>; 4],
    open: MenuItem<tauri::Wry>,
    quit: MenuItem<tauri::Wry>,
    current: Report,
    last_report: Option<Instant>,
}

impl Tray {
    pub(super) fn new(app: &tauri::App) -> tauri::Result<Self> {
        let current = Report::empty(false, Badge::Busy, "Iniciando…", "Starting…");
        let header = PredefinedMenuItem::section_header(app, &current.title)?;
        let row = |index: usize| MenuItem::new(app, &current.rows[index], false, None::<&str>);
        let rows = [row(0)?, row(1)?, row(2)?, row(3)?];
        let separator = PredefinedMenuItem::separator(app)?;
        let open = MenuItem::with_id(app, "tray-open", "Abrir NIDO ++", true, None::<&str>)?;
        let quit = MenuItem::with_id(app, "tray-quit", "Apagar NIDO ++", true, None::<&str>)?;
        let menu = Menu::with_items(
            app,
            &[
                &header, &rows[0], &rows[1], &rows[2], &rows[3], &separator, &open, &quit,
            ],
        )?;
        let _ = APP.set(app.handle().clone());
        current.update_panel();
        let icon = TrayIconBuilder::new()
            .icon(current.badge.icon())
            .tooltip(current.tooltip())
            .menu(&menu)
            .show_menu_on_left_click(false)
            .on_tray_icon_event(|_, event| {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
                {
                    // SAFETY: panel_action lives for the lifetime of the app.
                    unsafe { nido_mini_toggle(panel_action) };
                }
            })
            .on_menu_event(|app, event| match event.id.as_ref() {
                "tray-open" => super::show_window(app),
                "tray-quit" => super::quit::begin(app),
                _ => {}
            })
            .build(app)?;
        Ok(Self {
            icon,
            header,
            rows,
            open,
            quit,
            current,
            last_report: None,
        })
    }

    pub(super) fn starting(&mut self) -> (SyncSender<Report>, Receiver<Report>) {
        self.last_report = Some(Instant::now());
        self.show(Report::empty(
            self.current.english,
            Badge::Busy,
            "Iniciando…",
            "Starting…",
        ));
        mpsc::sync_channel(1)
    }

    pub(super) fn stopped(&mut self) {
        self.last_report = None;
        self.show(Report::empty(
            self.current.english,
            Badge::Alert,
            "Detenido",
            "Stopped",
        ));
    }

    pub(super) fn refresh(&mut self, reports: &Receiver<Report>) {
        let generation = GENERATION.load(Ordering::SeqCst);
        if self.current.generation != generation {
            self.show(Report::empty(
                self.current.english,
                Badge::Locked,
                "Bloqueado",
                "Locked",
            ));
        }
        if let Ok(report) = reports.try_recv() {
            if report.generation != GENERATION.load(Ordering::SeqCst) {
                return;
            }
            self.last_report = Some(Instant::now());
            self.show(report);
        } else if self.last_report.is_some_and(|t| t.elapsed() >= STALE) {
            self.last_report = None;
            self.show(Report::empty(
                self.current.english,
                Badge::Alert,
                "Sin respuesta",
                "No response",
            ));
        }
    }

    fn show(&mut self, report: Report) {
        if self.current == report {
            return;
        }
        if self.current.badge != report.badge {
            let _ = self.icon.set_icon(Some(report.badge.icon()));
        }
        if self.current.title != report.title {
            let _ = self.header.set_text(&report.title);
        }
        if self.current.english != report.english {
            let (open, quit) = if report.english {
                ("Open NIDO ++", "Shut Down NIDO ++")
            } else {
                ("Abrir NIDO ++", "Apagar NIDO ++")
            };
            let _ = self.open.set_text(open);
            let _ = self.quit.set_text(quit);
        }
        for (i, row) in self.rows.iter().enumerate() {
            if self.current.rows[i] != report.rows[i] {
                let _ = row.set_text(&report.rows[i]);
            }
        }
        if self.current.tooltip() != report.tooltip() {
            let _ = self.icon.set_tooltip(Some(report.tooltip()));
        }
        if report.generation == GENERATION.load(Ordering::SeqCst) {
            report.update_panel();
        }
        self.current = report;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn filter_controls_require_visible_details() {
        let mut sample = serde_json::json!({"state":"syncing","discreet":false,
          "store":{"paused":true,"pct":752,"bytes":1000000,"rate":42}});
        let report = Report::parse(&sample.to_string()).unwrap();
        let (label, paused, pct) = report.store.unwrap();
        assert!(paused && label.contains("75.2%") && !label.contains("/s"));
        assert_eq!(pct, Some(752));
        sample["discreet"] = true.into();
        assert!(Report::parse(&sample.to_string()).unwrap().store.is_none());
        sample["state"] = "locked".into();
        sample["discreet"] = false.into();
        assert!(Report::parse(&sample.to_string()).unwrap().store.is_none());
    }

    #[test]
    fn eta_and_rate_only_from_measured_visible_data() {
        let mut sample = json!({"state":"syncing","discreet":false,"rate":5000,
          "store":{"paused":false,"pct":500,"bytes":1000,"rate":42,"eta_secs":125}});
        let parse = |s: &Value| Report::parse(&s.to_string()).unwrap();
        let report = parse(&sample);
        assert_eq!(report.eta, Some(125));
        assert!(report.store.unwrap().0.contains("42 B/s"));
        assert_eq!(report.rate, Some(5000));
        sample["store"]["eta_secs"] = Value::Null;
        assert_eq!(parse(&sample).eta, None);
        sample["store"]["eta_secs"] = json!(125);
        sample["store"]["paused"] = json!(true);
        assert_eq!(parse(&sample).eta, None);
        sample["store"]["paused"] = json!(false);
        sample["vpn"] = json!("blocked");
        assert_eq!(parse(&sample).eta, None);
        sample["discreet"] = json!(true);
        let private = parse(&sample);
        assert_eq!((private.rate, private.eta), (None, None));
    }

    #[test]
    fn tor_and_vpn_tones_are_allowlisted() {
        let tones = |tor: &str, vpn: &str| {
            Report::parse(&json!({"state":"synced","tor":tor,"vpn":vpn}).to_string())
                .unwrap()
                .tones
        };
        assert_eq!(tones("ready", "connected"), [0, 1]);
        assert_eq!(tones("external", "changing"), [1, 1]);
        assert_eq!(tones("failed", "outside"), [2, 2]);
        assert_eq!(tones("off", "not_configured"), [3, 3]);
        assert_eq!(tones("unexpected", "unexpected"), [3, 3]);
    }

    #[test]
    fn small_panel_exposes_only_approved_data_and_respects_privacy() {
        let mut sample = json!({"state":"synced", "height":933011, "peer_count":3, "flags":["ES", "aX", "ZZ", "US", "1.2.3.4"],
            "can_lock": true, "discreet":false, "rate":12000,"downloaded":2400000,
            "resources":{"cpu_pct":11.9,"ram_bytes":111000000},"vpn":"connected"});
        let report = Report::parse(&sample.to_string()).unwrap();
        let fields = report.details.unwrap();
        assert_eq!(fields[0], "Bloque · 933011");
        assert_eq!(fields[1], "3 nodos   🇪🇸 🇺🇸");
        assert!(fields[2].contains("12.0 KB/s") && fields[2].contains("↑ —"));
        assert!(fields[3].contains("11.9%"));
        sample["upload_rate"] = json!(4500);
        sample["vpn_verified"] = json!(true);
        let measured = Report::parse(&sample.to_string()).unwrap();
        assert_eq!(measured.tones[1], 0);
        assert!(measured.details.unwrap()[2].contains("↑ 4.5 KB/s"));
        sample["discreet"] = json!(true);
        let private = Report::parse(&sample.to_string()).unwrap();
        assert!(private.details.is_none() && private.can_lock);
        assert!(private.rows.iter().all(|r| r.ends_with('—')));
        sample["state"] = json!("locked");
        sample["discreet"] = json!(false);
        let locked = Report::parse(&sample.to_string()).unwrap();
        assert!(locked.details.is_none() && !locked.can_lock);
    }

    #[test]
    fn quick_action_only_for_visible_inactive_provider() {
        let mut sample =
            json!({"state":"synced","discreet":false,"vpn":"blocked","vpn_provider":"proton"});
        let action = |s: &Value| Report::parse(&s.to_string()).unwrap().vpn_action;
        assert_eq!(action(&sample), Some("Abrir Proton VPN"));
        sample["vpn_provider"] = json!("mullvad");
        assert_eq!(action(&sample), Some("Conectar Mullvad"));
        for state in ["connected", "outside", "changing"] {
            sample["vpn"] = json!(state);
            assert_eq!(action(&sample), None);
        }
        sample["vpn"] = json!("disconnected");
        sample["discreet"] = json!(true);
        assert_eq!(action(&sample), None);
        sample["discreet"] = json!(false);
        sample["state"] = json!("locked");
        assert_eq!(action(&sample), None);
    }

    #[test]
    fn paused_mullvad_is_distinct_from_proton() {
        let paused =
            Report::parse(r#"{"state":"synced","vpn":"blocked","vpn_provider":"mullvad"}"#)
                .unwrap();
        assert_eq!(paused.rows[3], "Mullvad VPN · tráfico en pausa");
        assert!(paused.badge == Badge::Alert);
    }

    #[test]
    fn client_activity_does_not_identify_wallets_or_rpc_clients() {
        let mut sample = json!({
            "state": "synced", "language": "es", "rpc_age_secs": 12,
            "electrum_enabled": true, "electrum_sessions": 1, "electrum_pending": 3,
            "tor": "ready", "vpn": "connected", "extra": "never display this",
        });
        let report = Report::parse(&sample.to_string()).unwrap();
        assert_eq!(report.badge, Badge::Ready);
        assert_eq!(report.rows[0], "RPC · actividad reciente");
        assert_eq!(report.rows[1], "Electrum · 1 sesión · en espera");
        assert!(!report.tooltip().contains("never display this"));

        sample["language"] = json!("en");
        sample["rpc_age_secs"] = json!(120);
        sample["electrum_sessions"] = json!(0);
        sample["electrum_paired"] = json!(false);
        sample["vpn"] = json!("outside");
        let report = Report::parse(&sample.to_string()).unwrap();
        assert_eq!(report.badge, Badge::Alert);
        assert_eq!(report.rows[0], "RPC · last request 2 min ago");
        assert_eq!(report.rows[1], "Electrum · not paired");
        assert!(report.tooltip().contains("outside tunnel"));

        sample["state"] = json!("locked");
        let locked = Report::parse(&sample.to_string()).unwrap();
        assert_eq!(locked.badge, Badge::Locked);
        assert_eq!(locked.tooltip(), "NIDO ++ · Locked");
        assert!(locked.rows.iter().all(|row| row.ends_with('—')));
    }

    #[test]
    fn unknown_input_is_never_used_as_a_native_label() {
        assert!(Report::parse("incomplete").is_none());
        assert!(Report::parse(r#"{"state":"unexpected"}"#).is_none());
        let report = Report::parse(
            r#"{"state":"syncing","rpc_age_secs":null,"tor":"unexpected","vpn":"unexpected"}"#,
        )
        .unwrap();
        assert_eq!(report.badge, Badge::Busy);
        assert_eq!(report.rows[0], "RPC · sin actividad");
        assert!(!report.tooltip().contains("unexpected"));
    }
}
