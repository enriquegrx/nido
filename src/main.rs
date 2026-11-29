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
mod data_lock;
mod engine;
mod filter_store;
mod header_store;
mod headers;
mod logs;
mod mem;
mod methods;
mod peer_book;
mod prefetch;
mod rpc;
mod scanner;
mod state;
mod test_hooks;
mod tor;
mod tor_p2p;
mod traffic;
mod ui;
mod vault;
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
    /// Default: Nido's own port for the network, never one of Bitcoin Core's, so both can
    /// run on one machine: 8335 mainnet, 48335 testnet4, 38335 signet, 18335 testnet,
    /// 18445 regtest.
    #[arg(long)]
    listen_port: Option<u16>,
    #[arg(long, default_value = "nido")]
    rpc_user: String,
    /// Also read from NIDO_RPC_PASSWORD, which keeps it out of the process list. Default:
    /// nido; with --app, the one kept by the app (random on a fresh install), which its
    /// interface can change.
    #[arg(long, env = "NIDO_RPC_PASSWORD", hide_env_values = true)]
    rpc_password: Option<String>,
    /// Do not open the interface in the browser. It only opens when Nido is started from
    /// a terminal or with --app, never as a service.
    #[arg(long)]
    no_browser: bool,
    /// Run as the desktop app (what Nido.app and Nido.exe do): open the interface in the
    /// browser, keep the data and the log (nido.log) in the user's folder unless
    /// --data-dir says otherwise, and if Nido is already running just open its tab. Without
    /// --network and --listen-port it runs on the network chosen in its interface (mainnet
    /// at first), which can switch between mainnet, testnet4 and signet.
    #[arg(long)]
    app: bool,
    /// Secret the desktop app (Nido with its own window) passes so its window opens the
    /// interface without a login prompt: `GET /?token=<it>` answers with a session cookie.
    /// Not needed otherwise. Also read from NIDO_UI_TOKEN, which keeps it out of `ps`.
    #[arg(long, env = "NIDO_UI_TOKEN", hide_env_values = true)]
    ui_token: Option<String>,
    /// Bitcoin network reported to the client (mainnet | testnet4 | signet | testnet |
    /// regtest). Default: regtest; with --app, the one chosen in the interface.
    #[arg(long)]
    network: Option<String>,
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
    #[arg(long, conflicts_with = "tor")]
    socks5: Option<SocketAddr>,
    /// Ask for the wallets' blocks and send transactions only through Tor, which Nido runs
    /// itself (Arti), each over a circuit of its own: no peer can tie them to this
    /// computer's IP, and without Tor they do not go at all. Headers and filters, the same
    /// for every light client, still come over the normal network. Tor's state is kept in
    /// <app folder or data dir>/arti (with neither, in the temp dir). The app turns it on
    /// from its interface (settor) and keeps the choice for every network.
    #[arg(long)]
    tor: bool,
    /// Without Tor mode, transactions still go out only through Nido's own Tor (without it
    /// ready, they do not go at all). With this flag they go to the node's peers in the
    /// clear instead, and those peers see this computer's IP as the one that sent them.
    /// The app chooses it in its interface (settxtor). Ignored with --socks5 (the proxy
    /// carries them) and on regtest (local nodes, out of reach of a Tor exit).
    #[arg(long, conflicts_with = "tor")]
    tx_clearnet: bool,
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
    /// The app's user folder, when running as the app.
    #[arg(skip)]
    base: Option<PathBuf>,
    /// The interface may switch the network: the app, with neither fixed on the command line.
    #[arg(skip)]
    switchable: bool,
    /// The app's folder keeping the password its interface may change (none given here).
    #[arg(skip)]
    password_dir: Option<PathBuf>,
}

impl Args {
    /// Whether Nido runs its own Tor just to send transactions, outside Tor mode.
    fn tx_tor(&self) -> bool {
        !self.tor
            && self.socks5.is_none()
            && !self.tx_clearnet
            && state::network_kind(self.network()) != bdk_wallet::bitcoin::Network::Regtest
    }

    fn network(&self) -> &str {
        self.network.as_deref().unwrap_or("regtest")
    }

    fn password(&self) -> &str {
        self.rpc_password.as_deref().unwrap_or("nido")
    }

    fn port(&self) -> u16 {
        self.listen_port.unwrap_or_else(|| desktop::default_port(self.network()))
    }
}

/// Exit code that asks the app with its own window to start Nido again (a network switch).
const RESTART_CODE: i32 = 3;

/// The arguments Nido starts again with after a switch: the same ones, and no new tab (the
/// interface moves the one it has). Each restart must parse: clap refuses a repeated flag.
fn restart_args(argv: &[std::ffi::OsString]) -> Vec<std::ffi::OsString> {
    let mut args = argv[1..].to_vec();
    if !args.iter().any(|a| a == "--no-browser") {
        args.push("--no-browser".into());
    }
    args
}

/// What the app decides when the command line does not: the network chosen in its
/// interface, and the user's folder for the data, one per network.
fn with_app_defaults(mut args: Args, env: impl Fn(&str) -> Option<String>) -> Args {
    if !args.app {
        return args;
    }
    // On Tails, the Persistent Folder once the user moved Nido there: the rest goes at reboot.
    let base = desktop::persistent_base(std::path::Path::new("/"), &env).or_else(|| desktop::base_dir(&env));
    if args.network.is_none() {
        let saved = base.as_deref().and_then(desktop::saved_network);
        args.network = Some(saved.unwrap_or_else(|| desktop::DEFAULT_NETWORK.to_string()));
        args.switchable = args.listen_port.is_none() && base.is_some();
    }
    if args.data_dir.is_none() {
        args.data_dir = base.as_ref().map(|b| b.join(args.network()));
    }
    if args.rpc_password.is_none() {
        args.rpc_password = base.as_deref().and_then(|b| desktop::saved_password(b).or_else(|| desktop::first_password(b)));
        args.password_dir = base.clone();
    }
    // A proxy given on the command line wins over the app's saved choice. The system's Tor
    // (Tails, Whonix), when chosen, is a proxy too.
    if args.socks5.is_none() {
        args.socks5 = base.as_deref().and_then(desktop::saved_system_proxy);
    }
    args.tor |= args.socks5.is_none() && base.as_deref().is_some_and(desktop::saved_tor);
    args.tx_clearnet |= !args.tor && base.as_deref().is_some_and(|b| !desktop::saved_tx_tor(b));
    args.base = base;
    args
}

/// Started by hand (a terminal, the app): show the interface. Never under a service
/// manager, which has no terminal.
fn opens_browser(args: &Args, terminal: bool) -> bool {
    !args.no_browser && (args.app || terminal)
}

/// Set for the Nido that one switching network starts: it waits for that one to let go.
const RESTARTED: &str = "NIDO_RESTARTED";

/// Hold the dirs this Nido writes for it alone: the app's folder, which covers every network
/// and the password, and the data dir when it lies outside. Another Nido holding one is an
/// error that says so; until `wait` passes, it is waited for.
fn hold_data(args: &Args, wait: std::time::Duration) -> Result<Vec<std::fs::File>, String> {
    let mut dirs: Vec<&std::path::Path> = args.base.iter().map(PathBuf::as_path).collect();
    if let Some(data) = args.data_dir.as_deref().filter(|d| !args.base.as_ref().is_some_and(|b| d.starts_with(b))) {
        dirs.push(data);
    }
    let until = std::time::Instant::now() + wait;
    dirs.into_iter()
        .map(|dir| loop {
            match data_lock::acquire(dir) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && std::time::Instant::now() < until => {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    break Err(format!("Ya hay otro Nido en marcha con los datos de {}: ciérralo antes de abrir este.", dir.display()));
                }
                Err(e) => break Err(format!("Nido no puede usar los datos de {}: {e}", dir.display())),
                Ok(file) => break Ok(file),
            }
        })
        .collect()
}

fn new_secret() -> String {
    let mut bytes = [0u8; 24];
    getrandom::fill(&mut bytes).expect("no randomness for a secret");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::main]
async fn main() {
    // Nido.exe is opened by double click, with no arguments: it is the app.
    let argv: Vec<std::ffi::OsString> = if cfg!(feature = "app") && std::env::args_os().len() == 1 {
        vec!["nido".into(), "--app".into()]
    } else {
        std::env::args_os().collect()
    };
    let args = with_app_defaults(Args::parse_from(&argv), |k| std::env::var(k).ok());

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
    let addr = format!("{}:{}", args.listen_host, args.port());
    let url = desktop::url(&args.listen_host, args.port());
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(listener) => listener,
        // Opened again while running: show the running one instead of failing.
        // Its data is not touched: not even its log.
        Err(e) if args.app && e.kind() == std::io::ErrorKind::AddrInUse => {
            eprintln!("Nido ya está en marcha en {addr}: abro su pestaña");
            if !args.no_browser {
                desktop::open(&url);
            }
            return;
        }
        Err(e) => panic!("cannot bind {addr}: {e}"),
    };
    // Then the data, before anything is read or written there: a second Nido on another port
    // leaves without touching it. The one a network switch starts waits for the one before.
    let wait = std::time::Duration::from_secs(if std::env::var_os(RESTARTED).is_some() { 10 } else { 0 });
    let _held = hold_data(&args, wait).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });
    logs::init(args.data_dir.as_deref(), args.app);

    // The app with its own window waits for this line to know where to point its window.
    if args.app {
        println!("NIDO_URL {url}");
    }

    // Tor mode: Nido's own Tor and its proxy, up before any wallet scans, so the blocks a
    // wallet asks for and the transactions it sends go through it from the first one on.
    // Outside Tor mode, the same Tor carries only the transactions sent, unless the user
    // chose clearnet for them.
    let own_tor = match args.tor || args.tx_tor() {
        true => {
            let home = args.base.clone().or_else(|| args.data_dir.clone());
            let dir = desktop::tor_dir(&home.unwrap_or_else(std::env::temp_dir));
            let tor = tor::Tor::start(&dir).await.unwrap_or_else(|e| panic!("cannot serve Tor's proxy: {e}"));
            Some(Arc::new(tor))
        }
        false => None,
    };
    if args.tor {
        tracing::info!(target: crate::logs::SAFE, "modo Tor: los bloques de las wallets y las transacciones salen solo por Tor");
    } else if args.tx_tor() {
        tracing::info!(target: crate::logs::SAFE, "las transacciones salen solo por Tor; los bloques, por la red normal");
    } else if args.tx_clearnet && args.socks5.is_none() && args.network() != "regtest" {
        tracing::warn!(target: crate::logs::SAFE, "transacciones sin Tor: los nodos que las reciben ven la IP de este ordenador");
    }
    let (tor, tx_tor) = if args.tor { (own_tor, None) } else { (None, own_tor) };
    let mut state = AppState::new(
        args.network(),
        &args.rpc_user,
        args.password(),
        configured,
        birthday,
        args.data_dir.clone(),
        args.socks5,
    );
    // Headers and filters, the same for every light client, come in the clear; the blocks
    // that matched and the transactions sent, which tell what the wallet holds, only by Tor.
    let tor_p2p = tor.as_ref().map(|t| Arc::new(tor_p2p::TorP2p::new(t.proxy, state.network_kind, state.peer_book.clone())));
    if let Some(tor_p2p) = &tor_p2p {
        state.scanner.set_tor(tor_p2p.clone());
    }
    if let Some(t) = &tx_tor {
        state.scanner.set_tx_tor(Arc::new(tor_p2p::TorP2p::new(t.proxy, state.network_kind, state.peer_book.clone())));
    }
    state.tor = tor;
    state.tx_tor = tx_tor;
    state.ui_token = args.ui_token.clone();
    state.password_dir = args.password_dir.clone();
    let supervised = std::env::var_os("NIDO_SUPERVISED").is_some();
    if let (true, Some(base)) = (args.switchable, args.base.clone()) {
        state.desktop = Some(state::Desktop { base, supervised });
        state.system_tor = desktop::system_tor(std::path::Path::new("/"));
        if let (Some(home), Some(base)) = (std::env::var_os("HOME"), &args.base) {
            state.tails = desktop::tails_storage(std::path::Path::new("/"), std::path::Path::new(&home), base);
        }
    }
    // The app keeps one password for the wallets of every network; Nido alone, for its data dir.
    if let Some(data_dir) = args.data_dir.clone() {
        let mut dirs: Vec<_> = match &args.base {
            Some(base) => desktop::NETWORKS.iter().map(|n| base.join(n)).collect(),
            None => Vec::new(),
        };
        if !dirs.contains(&data_dir) {
            dirs.push(data_dir.clone());
        }
        let vault = vault::Vault::open(args.base.clone().unwrap_or(data_dir), dirs);
        if vault.encrypted() {
            logs::keep_safe();
        }
        // Back from a network switch: the Nido before left the key, so no password again.
        let secret = state.ui_token.clone();
        state.set_vault(vault, secret.as_deref());
    }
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
            tor_p2p.clone(),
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
                tracing::warn!(target: crate::logs::SAFE, "no se pudo encender el almacén de filtros: {e}");
            }
        }
        state.filter_store = Some(control);
    }
    // Meanwhile, look for peers that serve compact filters, so the wallet engine never
    // runs out of them. Behind a proxy, the probes go through it.
    tokio::spawn(cbf_probe::discover(state.peer_book.clone(), state.network_kind, state.socks5));
    let state = Arc::new(state);
    // Wallets imported before the last stop start scanning again, as Core loads its wallets:
    // encrypted ones, once their password is given.
    tokio::spawn({
        let state = state.clone();
        async move {
            state.wait_unlocked().await;
            methods::restore_wallets(&state).await
        }
    });

    let app = Router::new()
        .route("/", post(rpc::handle_root).get(ui::index))
        .route("/logo.png", get(ui::logo))
        .route("/logo-vacio.png", get(ui::empty_logo))
        .route("/favicon.png", get(ui::favicon))
        .route("/wallet/{wallet}", post(rpc::handle_wallet))
        .with_state(state.clone());

    tracing::info!(target: crate::logs::SAFE, "neutrino RPC emulator listening on http://{addr} (network={})", args.network());
    if opens_browser(&args, std::io::stdout().is_terminal()) {
        desktop::open(&url);
    }
    let stopping = state.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move { stopping.shutdown.notified().await })
        .await
        .expect("server error");
    // A recovery stopped halfway goes on from here when Nido starts again.
    state.scanner.save_checkpoints().await;
    let restart = state.restart.load(std::sync::atomic::Ordering::SeqCst);
    // Leave now: background work (header sync, peer probes) would otherwise keep the
    // process, and its writes, alive for a while, next to the Nido that replaces it. The
    // stores already survive a stop in the middle of a write.
    if !restart {
        tracing::info!(target: crate::logs::SAFE, "Nido apagado desde su interfaz o con el RPC stop");
        std::process::exit(0);
    }
    tracing::info!(target: crate::logs::SAFE, "Nido se reinicia en la red elegida");
    // The Nido that replaces this one opens the wallets with the key it leaves, encrypted with
    // a secret the two of them alone hold: the window's, or a new one passed down.
    let secret = state.ui_token.clone().filter(|t| !t.is_empty()).unwrap_or_else(new_secret);
    if let Some(vault) = &state.vault {
        if let Err(e) = vault.hand_over(&secret) {
            tracing::warn!(target: crate::logs::SAFE, "no se pudo pasar la clave de las wallets al nuevo Nido: {e}");
        }
    }
    // Into Tails' Persistent Folder: the next start finds it there and keeps using it.
    let move_to = state.move_to.lock().unwrap().take();
    if let (Some(persistent), Some(base)) = (move_to, &args.base) {
        match desktop::move_into(base, &persistent) {
            Ok(dir) => tracing::info!(target: crate::logs::SAFE, "datos de Nido copiados a la carpeta persistente: {}", dir.display()),
            Err(e) => tracing::warn!(target: crate::logs::SAFE, "no se pudieron copiar los datos a la carpeta persistente: {e}"),
        }
    }
    if supervised {
        // The app with its own window starts it again and points its window there.
        std::process::exit(RESTART_CODE);
    }
    // On its own (Nido.app, Nido.exe): start again the same way, on the chosen network.
    // The interface moves its tab to the new address itself.
    let exe = std::env::current_exe().expect("nido's own path");
    if let Err(e) = std::process::Command::new(exe).args(restart_args(&argv)).env("NIDO_UI_TOKEN", &secret).env(RESTARTED, "1").spawn() {
        tracing::warn!(target: crate::logs::SAFE, "no se pudo volver a arrancar Nido: {e}");
    }
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_nido_with_the_same_data_is_told_and_another_dir_is_free() {
        let root = std::env::temp_dir().join(format!("nido-datos-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let with = |dir: &str| Args::try_parse_from(["nido", "--data-dir", root.join(dir).to_str().unwrap()]).unwrap();
        let first = hold_data(&with("a"), std::time::Duration::ZERO).unwrap();
        let err = hold_data(&with("a"), std::time::Duration::from_millis(300)).unwrap_err();
        assert_eq!(err, format!("Ya hay otro Nido en marcha con los datos de {}: ciérralo antes de abrir este.", root.join("a").display()));
        let other = hold_data(&with("b"), std::time::Duration::ZERO).expect("another data dir is free");
        drop(first);
        hold_data(&with("a"), std::time::Duration::ZERO).expect("free once the first is gone");

        // The app holds its folder, which covers every network's data and the password.
        let mut app = with("app/mainnet");
        app.base = Some(root.join("app"));
        let held = hold_data(&app, std::time::Duration::ZERO).unwrap();
        assert_eq!(held.len(), 1);
        assert!(root.join("app").join(data_lock::NAME).exists());
        let mut signet = with("app/signet");
        signet.base = Some(root.join("app"));
        assert!(hold_data(&signet, std::time::Duration::ZERO).is_err(), "the same folder on another network");
        drop((held, other));
        std::fs::remove_dir_all(&root).unwrap();
    }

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
    fn the_app_starts_on_the_network_chosen_in_its_interface() {
        let root = std::env::temp_dir().join(format!("nido-main-red-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let env = |k: &str| match k {
            "HOME" | "LOCALAPPDATA" => Some(root.to_string_lossy().into_owned()),
            "XDG_DATA_HOME" => Some(root.to_string_lossy().into_owned()),
            _ => None,
        };
        let base = desktop::base_dir(env).unwrap();

        let first = with_app_defaults(Args::try_parse_from(["nido", "--app"]).unwrap(), env);
        assert_eq!((first.network(), first.port(), first.switchable), ("mainnet", 8335, true));

        desktop::save_network(&base, "signet").unwrap();
        let args = with_app_defaults(Args::try_parse_from(["nido", "--app"]).unwrap(), env);
        assert_eq!((args.network(), args.port(), args.switchable), ("signet", 38335, true));
        assert_eq!(args.data_dir, Some(base.join("signet")));

        // Fixed on the command line: the interface may not switch it.
        let fixed = with_app_defaults(Args::try_parse_from(["nido", "--app", "--network", "mainnet"]).unwrap(), env);
        assert_eq!((fixed.network(), fixed.switchable), ("mainnet", false));
        let port = with_app_defaults(Args::try_parse_from(["nido", "--app", "--listen-port", "9000"]).unwrap(), env);
        assert_eq!((port.network(), port.port(), port.switchable), ("signet", 9000, false));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_app_uses_the_password_set_in_its_interface_unless_given() {
        let root = std::env::temp_dir().join(format!("nido-main-clave-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let env = |k: &str| match k {
            "HOME" | "LOCALAPPDATA" | "XDG_DATA_HOME" => Some(root.to_string_lossy().into_owned()),
            _ => None,
        };
        let base = desktop::base_dir(env).unwrap();
        let first = with_app_defaults(Args::try_parse_from(["nido", "--app"]).unwrap(), env);
        assert_eq!(first.password_dir.clone(), Some(base.clone()));
        assert_ne!(first.password(), "nido", "a first start gets its own password");
        assert!(first.password().len() >= 20 && first.password().chars().all(|c| c.is_ascii_alphanumeric()));
        assert_eq!(desktop::saved_password(&base).as_deref(), Some(first.password()), "and keeps it");
        let again = with_app_defaults(Args::try_parse_from(["nido", "--app"]).unwrap(), env);
        assert_eq!(again.password(), first.password(), "the same on the next start");
        std::fs::remove_dir_all(&root).unwrap();
        let other = with_app_defaults(Args::try_parse_from(["nido", "--app"]).unwrap(), env);
        assert_ne!(other.password(), first.password(), "each install its own");

        desktop::save_password(&base, "otra").unwrap();
        let saved = with_app_defaults(Args::try_parse_from(["nido", "--app"]).unwrap(), env);
        assert_eq!(saved.password(), "otra");

        let given = with_app_defaults(Args::try_parse_from(["nido", "--app", "--rpc-password", "dada"]).unwrap(), env);
        assert_eq!((given.password(), given.password_dir.clone()), ("dada", None));
        let plain = with_app_defaults(Args::try_parse_from(["nido"]).unwrap(), env);
        assert_eq!((plain.password(), plain.password_dir.clone()), ("nido", None));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_app_installed_before_keeps_the_password_sparrow_has() {
        let root = std::env::temp_dir().join(format!("nido-main-antes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let env = |k: &str| match k {
            "HOME" | "LOCALAPPDATA" | "XDG_DATA_HOME" => Some(root.to_string_lossy().into_owned()),
            _ => None,
        };
        let base = desktop::base_dir(env).unwrap();
        for old in ["signet", "regtest"] {
            std::fs::create_dir_all(base.join(old)).unwrap();
            let args = with_app_defaults(Args::try_parse_from(["nido", "--app"]).unwrap(), env);
            assert_eq!(args.password(), "nido", "{old}");
            assert_eq!(desktop::saved_password(&base), None, "nothing written for it");
            std::fs::remove_dir_all(base.join(old)).unwrap();
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn tor_mode_comes_from_the_flag_or_the_apps_saved_choice() {
        let root = std::env::temp_dir().join(format!("nido-main-tor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let env = |k: &str| match k {
            "HOME" | "LOCALAPPDATA" | "XDG_DATA_HOME" => Some(root.to_string_lossy().into_owned()),
            _ => None,
        };
        let base = desktop::base_dir(env).unwrap();
        let tor = |argv: &[&str]| with_app_defaults(Args::try_parse_from(argv).unwrap(), env).tor;
        assert!(tor(&["nido", "--app"]), "on until the user chooses blocks in the clear");
        desktop::save_tor(&base, true).unwrap();
        assert!(tor(&["nido", "--app"]), "the app starts with Tor once chosen");
        assert!(!tor(&["nido"]), "the app's choice is the app's");
        assert!(tor(&["nido", "--tor"]), "by hand, with the flag");
        desktop::save_tor(&base, false).unwrap();
        assert!(!tor(&["nido", "--app"]));
        // A choice it cannot read keeps Tor on: better no connection than one without Tor.
        std::fs::write(base.join("tor"), [0xff, 0xfe]).unwrap();
        assert!(tor(&["nido", "--app"]));
        assert!(Args::try_parse_from(["nido", "--tor", "--socks5", "127.0.0.1:9050"]).is_err(), "one proxy or the other");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_systems_tor_chosen_in_the_app_is_the_proxy_unless_the_command_line_gives_one() {
        let root = std::env::temp_dir().join(format!("nido-main-systor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let env = |k: &str| match k {
            "HOME" | "LOCALAPPDATA" | "XDG_DATA_HOME" => Some(root.to_string_lossy().into_owned()),
            _ => None,
        };
        let base = desktop::base_dir(env).unwrap();
        let args = |argv: &[&str]| with_app_defaults(Args::try_parse_from(argv).unwrap(), env);
        let tails: SocketAddr = "127.0.0.1:9050".parse().unwrap();
        desktop::save_tor(&base, true).unwrap();
        desktop::save_system_proxy(&base, Some(tails)).unwrap();
        let app = args(&["nido", "--app"]);
        assert_eq!(app.socks5, Some(tails));
        assert!(!app.tor, "Nido's own Tor stays off: the system's carries everything");
        assert!(!app.tx_tor(), "the system's Tor carries the transactions too");
        assert_eq!(args(&["nido"]).socks5, None, "the app's choice is the app's");
        let other: SocketAddr = "127.0.0.1:19050".parse().unwrap();
        assert_eq!(args(&["nido", "--app", "--socks5", "127.0.0.1:19050"]).socks5, Some(other));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn transactions_go_out_through_tor_unless_the_user_chose_clearnet() {
        let root = std::env::temp_dir().join(format!("nido-main-tx-tor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let env = |k: &str| match k {
            "HOME" | "LOCALAPPDATA" | "XDG_DATA_HOME" => Some(root.to_string_lossy().into_owned()),
            _ => None,
        };
        let base = desktop::base_dir(env).unwrap();
        let tx_tor = |argv: &[&str]| with_app_defaults(Args::try_parse_from(argv).unwrap(), env).tx_tor();
        assert!(tx_tor(&["nido", "--network", "signet"]), "in clearnet, transactions still go out through Tor");
        assert!(!tx_tor(&["nido", "--network", "signet", "--tx-clearnet"]), "unless asked for clearnet");
        assert!(!tx_tor(&["nido", "--network", "signet", "--tor"]), "Tor mode sends them through its own Tor");
        assert!(!tx_tor(&["nido", "--network", "signet", "--socks5", "127.0.0.1:9050"]), "the user's proxy carries them");
        assert!(!tx_tor(&["nido"]), "regtest nodes are local: no Tor exit reaches them");
        assert!(!tx_tor(&["nido", "--app", "--network", "signet"]), "nothing chosen: the app's Tor mode carries them");
        desktop::save_tor(&base, false).unwrap();
        assert!(tx_tor(&["nido", "--app", "--network", "signet"]), "blocks in the clear: transactions through Tor until chosen otherwise");
        desktop::save_tx_tor(&base, false).unwrap();
        assert!(!tx_tor(&["nido", "--app", "--network", "signet"]), "the app's choice of clearnet");
        assert!(tx_tor(&["nido", "--network", "signet"]), "the app's choice is the app's");
        desktop::save_tx_tor(&base, true).unwrap();
        assert!(tx_tor(&["nido", "--app", "--network", "signet"]));
        // A choice it cannot read keeps Tor: better no send than one without Tor.
        std::fs::write(base.join("tx-tor"), [0xff, 0xfe]).unwrap();
        assert!(tx_tor(&["nido", "--app", "--network", "signet"]));
        assert!(Args::try_parse_from(["nido", "--tor", "--tx-clearnet"]).is_err(), "Tor mode sends only through Tor");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_plain_start_listens_on_nidos_port_for_its_network() {
        let port = |argv: &[&str]| with_app_defaults(Args::try_parse_from(argv).unwrap(), |_| None).port();
        assert_eq!(port(&["nido"]), 18445, "regtest");
        assert_eq!(port(&["nido", "--network", "mainnet"]), 8335);
        assert_eq!(port(&["nido", "--network", "signet"]), 38335);
        assert_eq!(port(&["nido", "--network", "testnet4"]), 48335);
        assert_eq!(port(&["nido", "--network", "signet", "--listen-port", "8332"]), 8332);
        let plain = with_app_defaults(Args::try_parse_from(["nido"]).unwrap(), |_| None);
        assert_eq!((plain.network(), plain.switchable), ("regtest", false));
    }

    #[test]
    fn nido_starts_again_with_its_arguments_and_without_a_new_tab_each_time() {
        let mut argv: Vec<std::ffi::OsString> = vec!["nido".into(), "--app".into()];
        for _ in 0..3 {
            let next = restart_args(&argv);
            assert_eq!(next, ["--app", "--no-browser"]);
            let parsed = Args::try_parse_from(std::iter::once("nido".into()).chain(next.clone())).unwrap();
            assert!(parsed.app && parsed.no_browser);
            argv = std::iter::once("nido".into()).chain(next).collect();
        }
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
