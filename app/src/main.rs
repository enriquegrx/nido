//! Nido in its own window. It starts the `nido` binary that ships next to it (Tauri's
//! sidecar) behind the scenes, with a one-time secret, and shows its interface in a window
//! that opens it with that secret: the window has no login prompt of its own.
//!
//! Closing the window only hides it: Sparrow keeps using Nido. The tray icon opens it again
//! or shuts Nido down; quitting the app shuts Nido down too, and if Nido is shut down from
//! its interface the app quits with it.

// No console window next to the app on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tauri::menu::{Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, RunEvent, Url, WebviewUrl, WebviewWindowBuilder, WindowEvent};

const PORT: u16 = 8332;
const WINDOW: &str = "main";

/// The running nido, and the secret its window opens it with.
struct Nido {
    child: Mutex<Option<Child>>,
    token: String,
}

fn addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], PORT))
}

fn new_token() -> String {
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).expect("no randomness for the window's secret");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Start the bundled nido as the mainnet app, without its own browser tab.
fn spawn_nido(token: &str) -> std::io::Result<Child> {
    let exe = std::env::current_exe()?;
    let dir = exe.parent().expect("the app lives in a folder");
    let mut cmd = Command::new(dir.join(format!("nido{}", std::env::consts::EXE_SUFFIX)));
    cmd.args(["--app", "--no-browser", "--network", "mainnet"]).env("NIDO_UI_TOKEN", token);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.spawn()
}

/// Wait until our nido listens. False when it exits first: the port belongs to someone else.
fn wait_until_listening(nido: &Nido) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(250));
        let exited = match nido.child.lock().unwrap().as_mut() {
            Some(child) => !matches!(child.try_wait(), Ok(None)),
            None => true,
        };
        if exited {
            return false;
        }
        if TcpStream::connect_timeout(&addr(), Duration::from_millis(500)).is_ok() {
            return true;
        }
    }
    false
}

/// Ask nido to stop as its own interface does, through the RPC with the window's session.
fn ask_to_stop(token: &str) {
    let Ok(mut stream) = TcpStream::connect_timeout(&addr(), Duration::from_secs(2)) else {
        return;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let body = r#"{"jsonrpc":"1.0","id":"app","method":"stop","params":[]}"#;
    let request = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nCookie: nido_ui={token}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    if stream.write_all(request.as_bytes()).is_ok() {
        let _ = stream.read_to_end(&mut Vec::new());
    }
}

/// Stop nido and wait for it; a nido that does not stop in time is killed.
fn shut_down(nido: &Nido) {
    let Some(mut child) = nido.child.lock().unwrap().take() else {
        return;
    };
    if matches!(child.try_wait(), Ok(None)) {
        ask_to_stop(&nido.token);
        let start = Instant::now();
        while matches!(child.try_wait(), Ok(None)) && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = child.kill();
    }
    let _ = child.wait();
}

fn show_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(WINDOW) {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn open_window(app: &AppHandle, url: WebviewUrl) -> tauri::Result<()> {
    WebviewWindowBuilder::new(app, WINDOW, url)
        .title("Nido")
        .inner_size(1280.0, 820.0)
        .min_inner_size(720.0, 480.0)
        .build()?;
    Ok(())
}

fn main() {
    let token = new_token();
    let nido = Arc::new(Nido { child: Mutex::new(spawn_nido(&token).ok()), token });

    let app = tauri::Builder::default()
        .manage(nido.clone())
        .setup(move |app| {
            let handle = app.handle().clone();
            let open = MenuItem::with_id(app, "open", "Abrir Nido", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Apagar Nido", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &quit])?;
            let mut tray = TrayIconBuilder::new().tooltip("Nido").menu(&menu).on_menu_event(
                |app, event| match event.id.as_ref() {
                    "open" => show_window(app),
                    "quit" => app.exit(0),
                    _ => {}
                },
            );
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.build(app)?;

            // Wait for nido off the main thread, then open its interface with the secret.
            let nido = nido.clone();
            std::thread::spawn(move || {
                if !wait_until_listening(&nido) {
                    let _ = handle.run_on_main_thread({
                        let handle = handle.clone();
                        move || {
                            let _ = open_window(&handle, WebviewUrl::App("index.html".into()));
                        }
                    });
                    return;
                }
                let url = Url::parse(&format!("http://127.0.0.1:{PORT}/?token={}", nido.token))
                    .expect("a valid address");
                let _ = handle.run_on_main_thread({
                    let handle = handle.clone();
                    move || {
                        let _ = open_window(&handle, WebviewUrl::External(url));
                    }
                });
                // Shut down from its interface: the app goes with it.
                loop {
                    std::thread::sleep(Duration::from_millis(500));
                    let exited = match nido.child.lock().unwrap().as_mut() {
                        Some(child) => !matches!(child.try_wait(), Ok(None)),
                        None => return,
                    };
                    if exited {
                        handle.exit(0);
                        return;
                    }
                }
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing hides it: Sparrow still needs Nido. The tray quits.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .build(tauri::generate_context!())
        .expect("cannot start the Nido app");

    app.run(|app, event| match event {
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => show_window(app),
        RunEvent::Exit => shut_down(&app.state::<Arc<Nido>>()),
        _ => {}
    });
}
