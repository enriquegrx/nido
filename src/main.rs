//! neutrino — Bitcoin Core RPC emulator for Sparrow Wallet (CBF bridge skeleton).
//!
//! Phase C1: a JSON-RPC HTTP server that speaks enough of the Bitcoin Core RPC
//! surface (as captured in `docs/cormorant-rpc-spec.md`) for Sparrow/Cormorant to
//! connect, create its watch-only wallet and import descriptors. The real engine
//! (Kyoto + BDK) and the mempool listener come in later layers.

// Nido.exe, the Windows app, runs without a console window.
#![cfg_attr(all(windows, feature = "app"), windows_subsystem = "windows")]

mod desktop;
mod cbf_probe;
mod engine;
mod filter_store;
mod header_store;
mod headers;
mod mem;
mod methods;
mod peer_book;
mod prefetch;
mod rpc;
mod scanner;
mod state;
mod ui;
mod wallet_names;
mod wallet_scan;

use std::io::IsTerminal;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use axum::{
    routing::{get, post},
    Router,
};
use clap::Parser;

use state::AppState;

#[derive(Parser, Debug)]
#[command(name = "nido", version, about = "Nido: the Bitcoin Core RPC for Sparrow over compact block filters (BIP157/158)")]
struct Args {
    #[arg(long, default_value = "127.0.0.1")]
    listen_host: String,
    #[arg(long, default_value_t = 8332)]
    listen_port: u16,
    #[arg(long, default_value = "nido")]
    rpc_user: String,
    /// Also read from NIDO_RPC_PASSWORD, which keeps it out of the process list.
    #[arg(long, env = "NIDO_RPC_PASSWORD", hide_env_values = true, default_value = "nido")]
    rpc_password: String,
    /// Do not open the interface in the browser. It only opens when Nido is started from
    /// a terminal or with --app, never as a service.
    #[arg(long)]
    no_browser: bool,
    /// Run as the desktop app (what Nido.app and Nido.exe do): open the interface in the
    /// browser, keep the data and the log (nido.log) in the user's folder unless
    /// --data-dir says otherwise, and if Nido is already running just open its tab.
    #[arg(long)]
    app: bool,
    /// Secret the desktop app (Nido with its own window) passes so its window opens the
    /// interface without a login prompt: `GET /?token=<it>` answers with a session cookie.
    /// Not needed otherwise. Also read from NIDO_UI_TOKEN, which keeps it out of `ps`.
    #[arg(long, env = "NIDO_UI_TOKEN", hide_env_values = true)]
    ui_token: Option<String>,
    /// Bitcoin network reported to the client (mainnet | regtest | signet | testnet)
    #[arg(long, default_value = "regtest")]
    network: String,
    /// Comma-separated trusted filter-serving peer IPs, tried first by every Kyoto node
    /// (in this order) before the peers remembered in the data dir.
    #[arg(long, default_value = "")]
    peers: String,
    /// Birthday checkpoint height to bound the recovery scan (with --birthday-hash).
    #[arg(long)]
    birthday_height: Option<u32>,
    /// Birthday checkpoint block hash (with --birthday-height).
    #[arg(long)]
    birthday_hash: Option<String>,
    /// Directory to persist each wallet's state (ChangeSet), the block header chain and
    /// the peers that served filters. Omit to disable persistence.
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// SOCKS5 proxy to route the P2P sync through (Tor default: 127.0.0.1:9050).
    #[arg(long)]
    socks5: Option<SocketAddr>,
    /// Keep the compact block filters and their headers on disk (in <data-dir>/filtros),
    /// from --filter-store-from up to the tip, so a wallet that joins later scans them
    /// there and only downloads its blocks. Needs --data-dir; mainnet takes about 13 GB
    /// from genesis, 11 GB from segwit and 6 GB from taproot. It can also be switched on and
    /// off from the interface (setfilterstore), and stays as left across restarts.
    #[arg(long, requires = "data_dir")]
    filter_store: bool,
    /// Height the filter store starts at (default: genesis).
    #[arg(long, default_value_t = 0, requires = "filter_store")]
    filter_store_from: u32,
}

/// The app keeps its data in the user's folder for the system unless told where.
fn with_app_defaults(mut args: Args, env: impl Fn(&str) -> Option<String>) -> Args {
    if args.app && args.data_dir.is_none() {
        args.data_dir = desktop::data_dir(&args.network, env);
    }
    args
}

/// Started by hand (a terminal, the app): show the interface. Never under a service
/// manager, which has no terminal.
fn opens_browser(args: &Args, terminal: bool) -> bool {
    !args.no_browser && (args.app || terminal)
}

/// The app has no terminal to log to: it writes nido.log in its data dir instead.
fn init_logging(args: &Args) {
    let file = match (&args.data_dir, args.app) {
        (Some(dir), true) => std::fs::create_dir_all(dir)
            .and_then(|_| std::fs::OpenOptions::new().create(true).append(true).open(dir.join("nido.log")))
            .ok(),
        _ => None,
    };
    match file {
        Some(f) => tracing_subscriber::fmt()
            .with_target(false)
            .with_ansi(false)
            .with_writer(std::sync::Mutex::new(f))
            .init(),
        None => tracing_subscriber::fmt().with_target(false).init(),
    }
}

#[tokio::main]
async fn main() {
    // Nido.exe is opened by double click, with no arguments: it is the mainnet app.
    let args = if cfg!(feature = "app") && std::env::args_os().len() == 1 {
        Args::parse_from(["nido", "--app", "--network", "mainnet"])
    } else {
        Args::parse()
    };
    let args = with_app_defaults(args, |k| std::env::var(k).ok());
    init_logging(&args);

    let configured: Vec<IpAddr> = args
        .peers
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    let birthday = match (args.birthday_height, args.birthday_hash.clone()) {
        (Some(h), Some(hash)) => Some((h, hash)),
        _ => None,
    };
    // Bind first: loading the stored headers takes a few seconds, and clients that
    // connect meanwhile wait in the accept backlog instead of being refused.
    let addr = format!("{}:{}", args.listen_host, args.listen_port);
    let url = desktop::url(&args.listen_host, args.listen_port);
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(listener) => listener,
        // Opened again while running: show the running one instead of failing.
        Err(e) if args.app && e.kind() == std::io::ErrorKind::AddrInUse => {
            tracing::info!("Nido ya está en marcha en {addr}: abro su pestaña");
            if !args.no_browser {
                desktop::open(&url);
            }
            return;
        }
        Err(e) => panic!("cannot bind {addr}: {e}"),
    };

    let mut state = AppState::new(
        &args.network,
        &args.rpc_user,
        &args.rpc_password,
        configured,
        birthday,
        args.data_dir.clone(),
        args.socks5,
    );
    state.ui_token = args.ui_token.clone();
    // Sync block headers from startup, before any wallet connects, so birthdays can
    // be turned into start heights from the chain itself.
    state.headers = Some(headers::HeaderChain::start(
        state.network_kind,
        state.peer_book.clone(),
        state.socks5,
        state.data_dir.as_deref(),
    ));
    // With a data dir the filter store can be switched on, from the interface too; the
    // scanner reads it whenever it covers a gap.
    if let Some(data_dir) = args.data_dir.clone() {
        let config = scanner::NodeConfig::new(
            state.network_kind,
            state.peer_book.clone(),
            state.socks5,
            state.headers.clone(),
        );
        let control = filter_store::Control::new(&data_dir, config);
        state.scanner.set_filter_store(control.store());
        let from = match args.filter_store {
            true => Some(args.filter_store_from),
            false => filter_store::Control::saved_from(&data_dir),
        };
        if let Some(from) = from {
            if let Err(e) = control.enable(from).await {
                tracing::warn!("no se pudo encender el almacén de filtros: {e}");
            }
        }
        state.filter_store = Some(control);
    }
    // Meanwhile, look for peers that serve compact filters, so the wallet engine never
    // runs out of them. Probes connect directly: never behind a proxy.
    if state.socks5.is_none() {
        tokio::spawn(cbf_probe::discover(state.peer_book.clone(), state.network_kind));
    }
    let state = Arc::new(state);
    // Wallets imported before the last stop start scanning again, as Core loads its wallets.
    tokio::spawn({
        let state = state.clone();
        async move { methods::restore_wallets(&state).await }
    });

    let app = Router::new()
        .route("/", post(rpc::handle_root).get(ui::index))
        .route("/logo.png", get(ui::logo))
        .route("/favicon.png", get(ui::favicon))
        .route("/wallet/{wallet}", post(rpc::handle_wallet))
        .with_state(state.clone());

    tracing::info!("neutrino RPC emulator listening on http://{addr} (network={})", args.network);
    if opens_browser(&args, std::io::stdout().is_terminal()) {
        desktop::open(&url);
    }
    axum::serve(listener, app)
        .with_graceful_shutdown(async move { state.shutdown.notified().await })
        .await
        .expect("server error");
    tracing::info!("Nido apagado desde su interfaz o con el RPC stop");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_mode_keeps_the_data_in_the_users_folder_and_opens_the_browser() {
        let args = Args::try_parse_from(["nido", "--app", "--network", "mainnet"]).unwrap();
        let args = with_app_defaults(args, |k| (k == "HOME").then(|| "/home/ana".to_string()));
        assert!(args.app);
        assert_eq!(args.data_dir, desktop::data_dir("mainnet", |k| (k == "HOME").then(|| "/home/ana".to_string())));
        assert!(opens_browser(&args, false), "the app opens it even without a terminal");

        let explicit = Args::try_parse_from(["nido", "--app", "--data-dir", "/srv/nido"]).unwrap();
        let explicit = with_app_defaults(explicit, |_| Some("/home/ana".to_string()));
        assert_eq!(explicit.data_dir, Some(PathBuf::from("/srv/nido")));
    }

    #[test]
    fn without_app_mode_only_a_terminal_opens_the_browser() {
        let args = with_app_defaults(Args::try_parse_from(["nido"]).unwrap(), |_| Some("/h".to_string()));
        assert_eq!(args.data_dir, None, "a plain start keeps nothing unless asked");
        assert!(opens_browser(&args, true));
        assert!(!opens_browser(&args, false));
        let quiet = Args::try_parse_from(["nido", "--app", "--no-browser"]).unwrap();
        assert!(!opens_browser(&quiet, true));
    }
}
