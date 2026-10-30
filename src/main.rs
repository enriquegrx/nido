//! neutrino — Bitcoin Core RPC emulator for Sparrow Wallet (CBF bridge skeleton).
//!
//! Phase C1: a JSON-RPC HTTP server that speaks enough of the Bitcoin Core RPC
//! surface (as captured in `docs/cormorant-rpc-spec.md`) for Sparrow/Cormorant to
//! connect, create its watch-only wallet and import descriptors. The real engine
//! (Kyoto + BDK) and the mempool listener come in later layers.

mod engine;
mod header_store;
mod headers;
mod mem;
mod methods;
mod peer_book;
mod peer_store;
mod rpc;
mod state;

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use axum::{routing::post, Router};
use clap::Parser;

use state::AppState;

#[derive(Parser, Debug)]
#[command(name = "neutrino", about = "Bitcoin Core RPC emulator for Sparrow (CBF bridge skeleton)")]
struct Args {
    #[arg(long, default_value = "127.0.0.1")]
    listen_host: String,
    #[arg(long, default_value_t = 8332)]
    listen_port: u16,
    #[arg(long, default_value = "neutrino")]
    rpc_user: String,
    #[arg(long, default_value = "neutrino")]
    rpc_password: String,
    /// Bitcoin network reported to the client (mainnet | regtest | signet | testnet)
    #[arg(long, default_value = "regtest")]
    network: String,
    /// Comma-separated trusted filter-serving peer IPs for Kyoto (signet).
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
    // Peers that served filters last time go after the configured ones, so a restart
    // need not ask the DNS seeds again.
    let peers = match &args.data_dir {
        Some(dir) => {
            let remembered = peer_store::load(&peer_store::path_for(dir, state::network_kind(&args.network)));
            peer_store::merge(&configured, &remembered)
        }
        None => configured,
    };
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
        peers,
        birthday,
        args.data_dir.clone(),
        args.socks5,
    );
    // Sync block headers from startup, before any wallet connects, so birthdays can
    // be turned into start heights from the chain itself.
    state.headers = Some(headers::HeaderChain::start(
        state.network_kind,
        &state.peers,
        state.socks5,
        state.data_dir.as_deref(),
    ));
    let state = Arc::new(state);

    let app = Router::new()
        .route("/", post(rpc::handle_root))
        .route("/wallet/{wallet}", post(rpc::handle_wallet))
        .with_state(state);

    tracing::info!("neutrino RPC emulator listening on http://{addr} (network={})", args.network);
    axum::serve(listener, app).await.expect("server error");
}
