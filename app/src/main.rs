//! Nido in its own window. It starts the `nido` binary that ships next to it (Tauri's
//! sidecar) behind the scenes, with a one-time secret, and shows its interface in a window
//! that opens it with that secret: the window has no login prompt of its own.
//!
//! Closing the window shuts Nido down except on macOS, where it hides the window and
//! keeps Nido running in the menu bar. Quitting the app or using "Apagar NIDO ++" shuts it
//! down. If Nido is shut down from its interface the app quits with it. When the interface
//! switches network, Nido exits asking to be started again, and the window follows it.
//!
//! On Linux there is no tray icon: GNOME shows none without an extension, and with the window
//! closing Nido there is nothing for it to open. Run as an AppImage, it adds itself to the
//! applications menu (see `appimage`).

// No console window next to the app on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(target_os = "linux")]
mod appimage;
mod links;
#[cfg(target_os = "macos")]
mod macos_events;
#[cfg(target_os = "macos")]
mod macos_tray;
#[cfg(target_os = "macos")]
mod quit;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use tauri::menu::{Menu, MenuItem};
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, RunEvent, Url, WebviewUrl, WebviewWindowBuilder, WindowEvent};

const WINDOW: &str = "main";

// Tauri serves the bundled startup page on a local protocol. WebView2 maps it to HTTP.
const RECOVERY_PAGE: &str = if cfg!(windows) {
    "http://tauri.localhost/"
} else {
    "tauri://localhost/"
};

/// Nido's exit code for "start me again": the interface switched network.
const RESTART_CODE: i32 = 3;

/// The running nido, the address it announced, and the secret its window opens it with.
struct Nido {
    child: Mutex<Option<Child>>,
    url: Mutex<Option<Url>>,
    token: String,
}

fn new_token() -> String {
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).expect("no randomness for the window's secret");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Start the bundled nido as the app, on the network chosen in its interface, and wait for
/// the address it announces once it listens. None when it exits first (its port is taken).
fn start(
    app: &AppHandle,
    nido: &Nido,
    #[cfg(target_os = "macos")] status: mpsc::SyncSender<macos_tray::Report>,
) -> Option<Url> {
    // The previous listener can already belong to another process during a restart.
    *nido.url.lock().unwrap() = None;
    let exe = std::env::current_exe().ok()?;
    let mut cmd = Command::new(
        exe.parent()?
            .join(format!("nido{}", std::env::consts::EXE_SUFFIX)),
    );
    cmd.args(["--app", "--no-browser"])
        .env("NIDO_UI_TOKEN", &nido.token)
        .env("NIDO_SUPERVISED", "1")
        .env("NIDO_STARTUP_PROGRESS", "1")
        .stdout(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(target_os = "macos")]
    {
        static FIRST: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
        cmd.stdin(Stdio::piped())
            .env("NIDO_MAC_EVENTS", "1")
            .env_remove("NIDO_FIRST_OPEN");
        if FIRST.swap(false, std::sync::atomic::Ordering::SeqCst) {
            cmd.env("NIDO_FIRST_OPEN", "1");
        }
    }
    let mut child = cmd.spawn().ok()?;
    let stdout = child.stdout.take()?;
    *nido.child.lock().unwrap() = Some(child);

    let (tx, rx) = mpsc::channel();
    let (timing_tx, timing_rx) = mpsc::channel();
    let shell = app.clone();
    let app = app.clone();
    std::thread::spawn(move || {
        let mut resume = 0u8;
        let mut timings = [None; 5];
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            #[cfg(target_os = "macos")]
            if let Some(json) = line.strip_prefix("NIDO_STATUS ") {
                if let Some(report) = macos_tray::Report::parse(json) {
                    // Never block the URL or confirmation notices on a menu update.
                    let _ = status.try_send(report);
                }
                continue;
            }
            #[cfg(target_os = "macos")]
            if line.starts_with("NIDO_") {
                macos_events::handle(&app, &line);
            }
            if let Some(progress) = line.strip_prefix("NIDO_STAGE ") {
                let values = progress
                    .split_once(' ')
                    .and_then(|(a, b)| Some((a.parse::<u8>().ok()?, b.parse::<u64>().ok()?)));
                if let Some((step @ 1..=5, elapsed)) = values {
                    timings[step as usize - 1] = Some(elapsed);
                    if let Some(splash) = app.get_webview_window("loading") {
                        let _ = splash.eval(format!("window.phase?.({step},{elapsed})"));
                    }
                }
                continue;
            }
            if let Some(code) = line.strip_prefix("NIDO_RESUME ") {
                resume = code.parse::<u8>().unwrap_or_default();
                continue;
            }
            if line == "NIDO_HTTP_READY" {
                let _ = timing_tx.send((timings, resume));
                let _ = tx.send(None);
            } else if let Some(url) = line.strip_prefix("NIDO_URL ") {
                let _ = tx.send(Some(url.trim().to_string()));
            } else if line == "NIDO_CONFIRMATION_NOTICE" {
                if let Some(window) = app.get_webview_window(WINDOW) {
                    if !window.is_focused().unwrap_or(true) {
                        let _ = window
                            .request_user_attention(Some(tauri::UserAttentionType::Informational));
                    }
                }
            }
        }
    });
    // Keep the address for clean shutdown, but never navigate while the
    // service is still verifying the local header chain.
    let mut deadline = Instant::now() + Duration::from_secs(30);
    let mut announced = None;
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(Some(raw)) if announced.is_none() => {
                let url = sidecar_url(&raw)?;
                *nido.url.lock().unwrap() = Some(url.clone());
                announced = Some(url);
                deadline = Instant::now() + Duration::from_secs(120);
            }
            Ok(None) => {
                if let Ok((steps, resume)) = timing_rx.try_recv() {
                    if let Some(complete) = steps.into_iter().collect::<Option<Vec<_>>>() {
                        present_timings(&shell, &complete, resume);
                    }
                }
                return announced;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => (),
            _ => return None,
        }
        if exit_code(nido).is_some() {
            return None;
        }
    }
    None
}

/// The supervised sidecar binds to loopback and announces its listener through its own pipe.
fn sidecar_url(announcement: &str) -> Option<Url> {
    let url = Url::parse(announcement).ok()?;
    (url.scheme() == "http"
        && matches!(url.host_str(), Some("127.0.0.1" | "[::1]"))
        && url.port().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none())
    .then_some(url)
}

#[cfg(test)]
#[test]
fn only_a_loopback_listener_can_receive_the_window_token() {
    for url in ["http://127.0.0.1:38337/", "http://[::1]:49152/"] {
        assert!(sidecar_url(url).is_some(), "{url}");
    }
    for url in [
        "http://example.org:38337/",
        "http://127.0.0.1.example.org:38337/",
        "http://user@127.0.0.1:38337/",
        "http://127.0.0.1:38337/other",
        RECOVERY_PAGE,
    ] {
        assert!(sidecar_url(url).is_none(), "{url}");
    }
}

/// Nido's exit code once it has exited (-1 without one), None while it runs.
fn exit_code(nido: &Nido) -> Option<i32> {
    match nido.child.lock().unwrap().as_mut() {
        Some(child) => match child.try_wait() {
            Ok(None) => None,
            Ok(Some(status)) => Some(status.code().unwrap_or(-1)),
            Err(_) => Some(-1),
        },
        None => Some(-1),
    }
}

/// The address the window opens: Nido's own, with the secret that logs it in.
fn window_url(nido: &Nido, url: &Url) -> Url {
    let mut url = url.clone();
    url.set_query(Some(&format!("token={}", nido.token)));
    url
}

/// Ask nido to stop as its own interface does, through the RPC with the window's session.
fn ask_to_stop(nido: &Nido) {
    let Some(url) = nido.url.lock().unwrap().clone() else {
        return;
    };
    let Some(addr) = url
        .socket_addrs(|| None)
        .ok()
        .and_then(|a| a.into_iter().next())
    else {
        return;
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else {
        return;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let body = r#"{"jsonrpc":"1.0","id":"app","method":"stop","params":[]}"#;
    let request = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nCookie: nidoplusplus_ui={}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        nido.token,
        body.len()
    );
    if stream.write_all(request.as_bytes()).is_ok() {
        let _ = stream.read_to_end(&mut Vec::new());
    }
}

/// Stop nido and wait for it; a nido that does not stop in time is killed.
fn shut_down(nido: &Nido) {
    if exit_code(nido).is_none() {
        ask_to_stop(nido);
        let start = Instant::now();
        while exit_code(nido).is_none() && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    reap_child(nido);
}

fn reap_child(nido: &Nido) {
    if let Some(mut child) = nido.child.lock().unwrap().take() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
fn show_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(WINDOW) {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

// Only the app's macOS login launch requests a hidden window. This affects
// presentation only. The sidecar still performs its normal vault checks.
#[cfg(target_os = "macos")]
fn start_hidden(args: impl Iterator<Item = std::ffi::OsString>) -> bool {
    args.skip(1).any(|arg| arg == "--start-hidden")
}

#[cfg(target_os = "macos")]
#[test]
fn login_flag_is_explicit() {
    let hidden = |args: &[&str]| start_hidden(args.iter().map(std::ffi::OsString::from));
    assert!(!hidden(&["nido-app"]));
    assert!(!hidden(&["nido-app", "--start-hidden=false"]));
    assert!(hidden(&["nido-app", "-psn_0_1", "--start-hidden"]));
}

// The sidecar may finish before WebKit has loaded the local page. Replay all
// five numeric measurements and start the dwell time only after rendering.
static TIMINGS_PAINTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
fn present_timings(app: &AppHandle, steps: &[u64], resume: u8) {
    use std::sync::atomic::Ordering;
    if start_hidden(std::env::args_os()) || app.get_webview_window(WINDOW).is_some() {
        return;
    }
    TIMINGS_PAINTED.store(false, Ordering::Release);
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Some(splash) = app.get_webview_window("loading") {
            let _ = splash.eval(format!("window.finishBoot?.({steps:?},{resume})"));
        }
        std::thread::sleep(Duration::from_millis(60));
        if TIMINGS_PAINTED.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(1500));
            break;
        }
    }
}

/// Point the window at `url`, opening it the first time.
fn point_window(app: &AppHandle, url: Url, retry: &mpsc::SyncSender<()>) {
    let handle = app.clone();
    let retry = retry.clone();
    let _ = app.run_on_main_thread(move || {
        // Keep the app's first session navigation independent of the local
        // splash origin. WebKit must receive the Strict cookie on loopback.
        let loading = url.path() == "/loading.html";
        if loading && handle.get_webview_window(WINDOW).is_some() {
            return;
        }
        let label = if loading { "loading" } else { WINDOW };
        if let Some(window) = handle.get_webview_window(label) {
            let _ = window.navigate(url);
            return;
        }
        let retry_url = Url::parse(RECOVERY_PAGE).unwrap().join("retry").unwrap();
        let builder = WebviewWindowBuilder::new(&handle, label, WebviewUrl::External(url));
        #[cfg(target_os = "macos")]
        let builder = if start_hidden(std::env::args_os()) {
            builder.visible(false).focused(false)
        } else {
            builder
        };
        let built = builder
            .title("NIDO ++")
            .background_color(tauri::window::Color(14, 17, 23, 255))
            .inner_size(1280.0, 820.0)
            .min_inner_size(720.0, 480.0)
            .on_navigation(move |url| {
                if loading && url.path() == "/timings-painted" {
                    TIMINGS_PAINTED.store(true, std::sync::atomic::Ordering::Release);
                    return false;
                }
                if url == &retry_url {
                    // Only a supervisor waiting on its startup error page accepts a retry.
                    let _ = retry.try_send(());
                    return false;
                }
                if links::outside(url.as_str()) {
                    links::open(url.as_str());
                    return false;
                }
                true
            })
            .build();
        if !loading {
            if let Some(splash) = handle.get_webview_window("loading") {
                if built.is_ok() {
                    let _ = splash.destroy();
                } else {
                    let _ = splash.navigate(Url::parse(RECOVERY_PAGE).unwrap());
                }
            }
        }
    });
}

/// Start nido, show it, and follow it: start it again when it switches network, and quit
/// with it when it is shut down from its interface.
fn run_nido(
    app: AppHandle,
    nido: Arc<Nido>,
    #[cfg(target_os = "macos")] mut tray: macos_tray::Tray,
) {
    let (retry, requested) = mpsc::sync_channel(0);
    loop {
        let splash = Url::parse(RECOVERY_PAGE)
            .unwrap()
            .join("loading.html")
            .unwrap();
        point_window(&app, splash, &retry);
        // A fresh channel per child prevents a late report from a previous network.
        #[cfg(target_os = "macos")]
        let (status, reports) = tray.starting();
        if let Some(url) = start(
            &app,
            &nido,
            #[cfg(target_os = "macos")]
            status,
        ) {
            point_window(&app, window_url(&nido, &url), &retry);
            let code = loop {
                #[cfg(target_os = "macos")]
                tray.refresh(&reports);
                std::thread::sleep(Duration::from_millis(500));
                if let Some(code) = exit_code(&nido) {
                    break code;
                }
            };
            if code == RESTART_CODE {
                continue;
            }
            if code == 0 {
                app.exit(0);
                return;
            }
        }
        #[cfg(target_os = "macos")]
        tray.stopped();
        *nido.url.lock().unwrap() = None;
        reap_child(&nido);
        point_window(&app, Url::parse(RECOVERY_PAGE).unwrap(), &retry);
        if requested.recv().is_err() {
            return;
        }
    }
}

fn main() {
    // WebKitGTK paints a blank window with some Wayland and NVIDIA drivers; set before GTK starts.
    #[cfg(target_os = "linux")]
    if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
        std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
    }
    // Run as an AppImage, it adds itself to the applications menu.
    #[cfg(target_os = "linux")]
    if let Some(appimage) = std::env::var_os("APPIMAGE") {
        let data_home = appimage::data_home(|k| std::env::var(k).ok());
        if let Some(Err(e)) =
            data_home.map(|d| appimage::integrate(std::path::Path::new(&appimage), &d))
        {
            eprintln!("could not add Nido to the applications menu: {e}");
        }
    }
    let nido = Arc::new(Nido {
        child: Mutex::new(None),
        url: Mutex::new(None),
        token: new_token(),
    });

    let app = tauri::Builder::default()
        .manage(nido.clone())
        .setup(move |app| {
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            tray(app)?;
            #[cfg(target_os = "macos")]
            let tray = macos_tray::Tray::new(app)?;
            #[cfg(target_os = "macos")]
            macos_events::listen(nido.clone());
            let handle = app.handle().clone();
            let nido = nido.clone();
            std::thread::spawn(move || {
                run_nido(
                    handle,
                    nido,
                    #[cfg(target_os = "macos")]
                    tray,
                )
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                #[cfg(target_os = "macos")]
                if matches!(window.label(), WINDOW | "loading") && window.hide().is_ok() {
                    api.prevent_close();
                    return;
                }
                #[cfg(not(target_os = "macos"))]
                let _ = api;
                window.app_handle().exit(0);
            }
        })
        .build(tauri::generate_context!())
        .expect("cannot start the Nido app");

    app.run(|app, event| match event {
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => show_window(app),
        #[cfg(target_os = "macos")]
        RunEvent::ExitRequested {
            code: None, api, ..
        } => {
            api.prevent_exit();
            quit::begin(app);
        }
        RunEvent::Exit => shut_down(&app.state::<Arc<Nido>>()),
        _ => {}
    });
}

/// The tray icon's menu: open the window, or shut Nido down.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn tray(app: &tauri::App) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Abrir NIDO ++", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Apagar NIDO ++", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &quit])?;
    let mut tray = TrayIconBuilder::new()
        .tooltip("NIDO ++")
        .menu(&menu)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => show_window(app),
            "quit" => app.exit(0),
            _ => {}
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    Ok(())
}
