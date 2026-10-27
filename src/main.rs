//! neutrino — Bitcoin Core RPC emulator for Sparrow Wallet (CBF bridge skeleton).
//!
//! Phase C1: a JSON-RPC HTTP server that speaks enough of the Bitcoin Core RPC
//! surface (as captured in `docs/cormorant-rpc-spec.md`) for Sparrow/Cormorant to
//! connect, create its watch-only wallet and import descriptors. The real engine
//! (Kyoto + BDK) and the mempool listener come in later layers.

mod methods;
mod rpc;
mod state;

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
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_target(false).init();
    let args = Args::parse();

    let state = Arc::new(AppState::new(&args.network, &args.rpc_user, &args.rpc_password));

    let app = Router::new()
        .route("/", post(rpc::handle_root))
        .route("/wallet/{wallet}", post(rpc::handle_wallet))
        .with_state(state);

    let addr = format!("{}:{}", args.listen_host, args.listen_port);
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .unwrap_or_else(|e| panic!("cannot bind {addr}: {e}"));

    tracing::info!("neutrino RPC emulator listening on http://{addr} (network={})", args.network);
    axum::serve(listener, app).await.expect("server error");
}
