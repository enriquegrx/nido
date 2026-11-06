//! neutrino — Bitcoin Core RPC emulator for Sparrow Wallet (CBF bridge skeleton).
//!
//! Phase C1: a JSON-RPC HTTP server that speaks enough of the Bitcoin Core RPC
//! surface (as captured in `docs/cormorant-rpc-spec.md`) for Sparrow/Cormorant to
//! connect, create its watch-only wallet and import descriptors. The real engine
//! (Kyoto + BDK) and the mempool listener come in later layers.

mod browser;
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
    /// a terminal or by double click, never as a service.
    #[arg(long)]
    no_browser: bool,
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

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_target(false).init();
    let args = Args::parse();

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
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .unwrap_or_else(|e| panic!("cannot bind {addr}: {e}"));

    let mut state = AppState::new(
        &args.network,
        &args.rpc_user,
        &args.rpc_password,
        configured,
        birthday,
        args.data_dir.clone(),
        args.socks5,
    );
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
    // Started by hand (double click, a terminal): show the interface. Never under a
    // service manager, which has no terminal.
    if !args.no_browser && std::io::stdout().is_terminal() {
        browser::open(&browser::url(&args.listen_host, args.listen_port));
    }
    axum::serve(listener, app)
        .with_graceful_shutdown(async move { state.shutdown.notified().await })
        .await
        .expect("server error");
    tracing::info!("Nido apagado desde su interfaz o con el RPC stop");
}
