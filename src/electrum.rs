//! Optional personal Electrum endpoint. Only enrolled watch-only accounts are visible.
//! The HTTP control plane remains separate and authenticated.
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bdk_wallet::bitcoin::{Network, Txid, blockdata::constants::genesis_block};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{interval, timeout};

use crate::electrum_chain::{self, Proofs};
use crate::electrum_wallet::Snapshot;
use crate::state::{AppState, canonical_desc};

const MAX_FRAME: usize = 1_000_000;
const MAX_BATCH: usize = 128;
const MAX_SUBSCRIPTIONS: usize = 4096;

pub struct Bridge {
    pub port: u16,
    preference: Option<PathBuf>,
    state: OnceLock<Weak<AppState>>,
    server: Mutex<Option<JoinHandle<()>>>,
    sessions: AtomicUsize,
    pending: AtomicUsize,
}

impl Bridge {
    pub fn new(network: Network, directory: Option<&Path>) -> Self {
        let port = match network {
            Network::Bitcoin => 50007,
            Network::Testnet => 51007,
            Network::Testnet4 => 62007,
            Network::Signet => 60607,
            _ => 60007,
        };
        Self {
            port,
            preference: directory.map(|p| p.join("electrum-enabled")),
            state: OnceLock::new(),
            server: Mutex::default(),
            sessions: AtomicUsize::default(),
            pending: AtomicUsize::default(),
        }
    }

    pub async fn startup(&self, state: &Arc<AppState>, explicit: bool) -> Result<()> {
        self.state
            .set(Arc::downgrade(state))
            .map_err(|_| anyhow!("Electrum already initialized"))?;
        let saved = self
            .preference
            .as_ref()
            .map(|p| p.try_exists())
            .transpose()?
            .unwrap_or(false);
        self.set_enabled(explicit || saved, false).await
    }

    pub async fn info(&self) -> Value {
        json!({"enabled": self.server.lock().await.as_ref().is_some_and(|job| !job.is_finished()), "port": self.port})
    }

    pub(crate) fn client_counts(&self) -> (usize, usize) {
        let sessions = self.sessions.load(Ordering::Relaxed);
        let pending = self.pending.load(Ordering::Relaxed);
        (sessions, if sessions == 0 { 0 } else { pending })
    }

    pub async fn set_enabled(&self, enabled: bool, persist: bool) -> Result<()> {
        let mut server = self.server.lock().await;
        let running = server.as_ref().is_some_and(|job| !job.is_finished());
        let new = if enabled && !running {
            let state = self
                .state
                .get()
                .and_then(Weak::upgrade)
                .context("Nido is still starting")?;
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, self.port))
                .await
                .with_context(|| {
                    format!("Puerto Electrum 127.0.0.1:{} no disponible", self.port)
                })?;
            Some((listener, state))
        } else {
            None
        };
        if persist && let Some(path) = &self.preference {
            if enabled {
                // Presence alone is the preference. The existing network directory is locked by Nido.
                std::fs::write(path, b"1\n")?;
            } else if let Err(error) = std::fs::remove_file(path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                return Err(error.into());
            }
        }
        if let Some((listener, state)) = new {
            *server = Some(tokio::spawn(serve(listener, state)));
        } else if !enabled && let Some(job) = server.take() {
            job.abort();
            let _ = job.await;
            #[cfg(target_os = "macos")]
            if let Some(state) = self.state.get().and_then(Weak::upgrade)
                && let Some(controls) = &state.controls
            {
                controls.clear_electrum();
            }
        }
        Ok(())
    }
}

async fn serve(listener: TcpListener, state: Arc<AppState>) {
    let mut sessions = JoinSet::new();
    let proofs = Arc::new(Proofs::default());
    let mut retry = Duration::ZERO;
    loop {
        tokio::select! {
            Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
            accepted = listener.accept() => {
                let stream = match accepted {
                    Ok((stream, _)) => { retry = Duration::ZERO; stream }
                    Err(e) if matches!(e.kind(), ErrorKind::InvalidInput | ErrorKind::Unsupported | ErrorKind::NotConnected) => {
                        tracing::warn!(target: crate::logs::SAFE, "Se cerró el puerto local de Electrum: {e}");
                        break;
                    }
                    Err(e) => {
                        if retry.is_zero() {
                            tracing::warn!(target: crate::logs::SAFE, "No se pudo aceptar una conexión Electrum, reintentando: {e}");
                        }
                        retry = (retry * 2).clamp(Duration::from_millis(100), Duration::from_secs(2));
                        tokio::time::sleep(retry).await;
                        continue;
                    }
                };
                if sessions.len() < 8 {
                    let state = state.clone();
                    let proofs = proofs.clone();
                    #[cfg(target_os = "macos")]
                    let Some(revoked) = state.clients.electrum_lease() else {
                        continue;
                    };
                    sessions.spawn(async move {
                        let serve = session(stream, &state, &proofs);
                        #[cfg(target_os = "macos")]
                        tokio::select! {
                            biased;
                            _ = revoked => (),
                            _ = serve => (),
                        }
                        #[cfg(not(target_os = "macos"))]
                        let _ = serve.await;
                    });
                }
            }
        }
    }
}

// A negotiated session and each outstanding subscribe request own their count.
// Dropping the server's JoinSet also cancels sessions in the middle of an await.
struct Counted<'a>(&'a AtomicUsize);

impl<'a> Counted<'a> {
    fn new(count: &'a AtomicUsize) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        Self(count)
    }
}

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct Session<'a> {
    header: Option<Value>,
    scripts: BTreeMap<String, Value>,
    // Individual subscribe requests wait for pairing or recovery while the
    // same connection continues serving its other wallets and block headers.
    pending: Vec<PendingSubscription<'a>>,
    negotiated: Option<Counted<'a>>,
    close: bool,
}

struct PendingSubscription<'a> {
    hash: String,
    id: Value,
    // Only opt-in clients can distinguish this interim result from a real status.
    renewable: bool,
    // Cleared on unsubscribe, even before the next notification tick sends its reply.
    waiting: Option<Counted<'a>>,
}

#[derive(Debug)]
struct Waiting(&'static str);

impl std::fmt::Display for Waiting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Waiting {}

#[derive(Default)]
struct Accounts {
    ready: Vec<Arc<Snapshot>>,
    waiting: bool,
    failed: Option<&'static str>,
}

impl Accounts {
    fn missing(&self, reason: &'static str) -> anyhow::Error {
        if let Some(e) = self.failed {
            anyhow!(e)
        } else if self.waiting {
            Waiting(crate::electrum_wallet::SYNCING).into()
        } else {
            anyhow!(reason)
        }
    }

    // Electrum shares one connection across wallets. A subscription error
    // disconnects all of them. A null result would instead assert empty history.
    // Only defer valid individual subscriptions, under the existing session cap.
    fn subscription(&self, hash: &str) -> Result<&Snapshot> {
        if self.failed.is_some() {
            return self.script(hash);
        }
        self.script(hash)
            .map_err(|_| Waiting("Check Electrum pairing and address ranges").into())
    }

    fn script(&self, hash: &str) -> Result<&Snapshot> {
        self.ready
            .iter()
            .find(|s| s.tracks(hash))
            .map(Arc::as_ref)
            .ok_or_else(|| self.missing("Script outside the enrolled watch-only account or range"))
    }
}

pub(crate) fn enrolled_descriptor(entry: &Value) -> Option<&str> {
    if entry["nido_electrum"] == true && entry["internal"] != true {
        entry["desc"].as_str()
    } else {
        None
    }
}

/// Use the same enrollment criterion for the protocol and the UI. A Core
/// wallet name alone is not proof of explicit enrollment.
pub(crate) fn enrolled_accounts(state: &AppState) -> std::collections::HashSet<String> {
    state
        .descriptors(crate::electrum_account::WALLET)
        .iter()
        .filter_map(enrolled_descriptor)
        .map(canonical_desc)
        .collect()
}

async fn accounts(state: &AppState, proofs: &Proofs) -> Result<Accounts> {
    if state.locked() {
        return Err(Waiting("Unlock the wallets in Nido").into());
    }
    let enrolled = enrolled_accounts(state);
    let engines: Vec<_> = state
        .engines
        .read()
        .await
        .iter()
        .filter(|e| enrolled.contains(&canonical_desc(e.external())))
        .cloned()
        .collect();
    if enrolled.is_empty() {
        return Err(Waiting("Import the Electrum master public key in Nido").into());
    }
    let mut result = Accounts {
        waiting: engines.len() != enrolled.len(),
        ..Accounts::default()
    };
    for engine in engines {
        match Snapshot::load(&engine, state, proofs).await {
            Ok(snapshot) => result.ready.push(snapshot),
            Err(crate::electrum_wallet::SYNCING) => result.waiting = true,
            Err(error) => result.failed = Some(error),
        }
    }
    if state.locked() {
        return Err(Waiting("Unlock the wallets in Nido").into());
    }
    Ok(result)
}

fn num(v: &Value) -> Result<u32> {
    v.as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .context("Invalid height or count")
}

fn version(value: &Value) -> Option<(u32, u32, u32)> {
    let mut parts = value.as_str()?.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().map(str::parse).transpose().ok()?.unwrap_or(0);
    parts.next().is_none().then_some((major, minor, patch))
}

fn negotiate(params: &Value) -> Result<()> {
    let requested = &params[1];
    let range = match requested.as_array() {
        Some(a) if a.len() == 2 => [&a[0], &a[1]],
        Some(_) => bail!("Invalid Electrum version range"),
        None => [requested, requested],
    };
    let supported = (1, 4, 0);
    if version(range[0]).is_none_or(|v| v > supported)
        || version(range[1]).is_none_or(|v| v < supported)
    {
        bail!("Nido supports Electrum 1.4");
    }
    Ok(())
}

impl<'a> Session<'a> {
    async fn call(
        &mut self,
        state: &'a AppState,
        proofs: &Proofs,
        method: &str,
        args: &Value,
    ) -> Result<Value> {
        if self.negotiated.is_none() || method == "server.version" {
            // The first request alone negotiates the protocol. Any error here
            // is sent before closing the socket, including incompatible ranges.
            self.close = true;
            if method != "server.version" {
                bail!("Send server.version first");
            }
            if self.negotiated.is_some() {
                bail!("Electrum protocol already negotiated");
            }
            negotiate(args)?;
            self.negotiated = Some(Counted::new(&state.electrum.sessions));
            self.close = false;
            return Ok(json!([
                concat!("NIDO ++ ", env!("CARGO_PKG_VERSION")),
                "1.4"
            ]));
        }
        if !args.is_array() {
            bail!("Expected positional parameters");
        }
        match method {
            "server.ping" => Ok(Value::Null),
            "server.banner" => Ok(json!("NIDO ++ · based on NIDO by Semilla Bitcoin")),
            "server.donation_address" => Ok(json!("")),
            "server.add_peer" => Ok(json!(false)),
            "server.peers.subscribe" | "mempool.get_fee_histogram" => Ok(json!([])),
            "server.features" => Ok(json!({
                "genesis_hash": genesis_block(state.network_kind).block_hash(),
                "nido_wait_v1":state.network_kind == Network::Regtest,
                "hosts": {"127.0.0.1":{"tcp_port":state.electrum.port}},
                "protocol_min":"1.4", "protocol_max":"1.4", "hash_function":"sha256",
                "server_version":concat!("NIDO ++ ",env!("CARGO_PKG_VERSION")), "pruning":Value::Null
            })),
            "blockchain.relayfee" => Ok(json!(0.00001)),
            "blockchain.estimatefee" => {
                let target = args
                    .get(0)
                    .and_then(crate::core_fees::target)
                    .filter(|_| args.as_array().is_some_and(|p| p.len() == 1))
                    .context("Expected one confirmation target between 1 and 1008 blocks")?;
                let quote = state
                    .core_fees
                    .estimate(target, crate::core_fees::Mode::Economical)
                    .await;
                Ok(quote.get("feerate").cloned().unwrap_or(json!(-1)))
            }
            "blockchain.headers.subscribe" => {
                let tip = electrum_chain::tip(state).await?;
                self.header = Some(tip.clone());
                Ok(tip)
            }
            "blockchain.block.header" | "blockchain.block.headers" => {
                let batch = method.ends_with("headers");
                let cp_arg = if batch { 2 } else { 1 };
                if args.get(cp_arg).is_some_and(|c| c.as_u64() != Some(0)) {
                    bail!("Header checkpoint proofs are unavailable");
                }
                if batch {
                    electrum_chain::headers(state, num(&args[0])?, num(&args[1])?)
                } else {
                    electrum_chain::header(state, num(&args[0])?)
                }
            }
            "blockchain.scripthash.unsubscribe" => {
                let hash = args[0].as_str().context("Expected a script hash")?;
                let mut removed = self.scripts.remove(hash).is_some();
                for pending in &mut self.pending {
                    if pending.hash == hash && pending.waiting.take().is_some() {
                        removed = true;
                    }
                }
                Ok(json!(removed))
            }
            "blockchain.scripthash.subscribe"
            | "blockchain.scripthash.get_history"
            | "blockchain.scripthash.get_balance"
            | "blockchain.scripthash.get_mempool"
            | "blockchain.scripthash.listunspent" => {
                let hash = args[0].as_str().context("Expected a script hash")?;
                if hash.len() != 64 || !hash.bytes().all(|c| c.is_ascii_hexdigit()) {
                    bail!("Invalid script hash");
                }
                let subscribe = method.ends_with(".subscribe");
                if subscribe
                    && self.scripts.len() + self.pending.len() >= MAX_SUBSCRIPTIONS
                    && !self.scripts.contains_key(hash)
                {
                    bail!("Subscription limit reached");
                }
                let accounts = accounts(state, proofs).await?;
                let snapshot = if subscribe {
                    accounts.subscription(hash)?
                } else {
                    accounts.script(hash)?
                };
                let answer = snapshot.query(hash, method).map_err(|e| anyhow!(e))?;
                if subscribe {
                    self.scripts.insert(hash.to_owned(), answer.clone());
                }
                Ok(answer)
            }
            "blockchain.transaction.get" | "blockchain.transaction.get_merkle" => {
                let txid: Txid = args[0]
                    .as_str()
                    .context("Expected a transaction ID")?
                    .parse()?;
                let accounts = accounts(state, proofs).await?;
                if method.ends_with(".get") {
                    if args.get(1).is_some_and(|v| v != false) {
                        bail!("Verbose transaction retrieval is unavailable");
                    }
                    return accounts
                        .ready
                        .iter()
                        .find_map(|s| s.raw_tx(&txid))
                        .map(Value::String)
                        .ok_or_else(|| accounts.missing("Unknown wallet transaction"));
                }
                let (height, block) = accounts
                    .ready
                    .iter()
                    .find_map(|s| s.confirmed_at(&txid))
                    .ok_or_else(|| accounts.missing("Unconfirmed or unknown wallet transaction"))?;
                if let Some(requested) = args.get(1)
                    && num(requested)? != height
                {
                    bail!("Transaction height does not match");
                }
                proofs.merkle(state, txid, height, block).await
            }
            "blockchain.transaction.broadcast" => {
                let accounts = accounts(state, proofs).await?;
                if accounts.ready.is_empty() {
                    return Err(accounts.missing("No paired wallet available"));
                }
                let hex = args[0].as_str().context("Expected a signed transaction")?;
                crate::activity::broadcast(state, hex, crate::activity::Origin::Electrum)
                    .await
                    .map_err(|e| anyhow!(e.message))
            }
            _ => bail!("Method not found"),
        }
    }

    async fn request(
        &mut self,
        state: &'a AppState,
        proofs: &Proofs,
        req: &Value,
        individual: bool,
    ) -> Option<Value> {
        let id = req.get("id");
        let method = req["method"].as_str();
        if !req.is_object() || method.is_none() {
            self.close |= self.negotiated.is_none();
            return Some(
                json!({"jsonrpc":"2.0","id":Value::Null,"error":{"code":-32600,"message":"Invalid request"}}),
            );
        }
        let empty = json!([]);
        let result = self
            .call(state, proofs, method?, req.get("params").unwrap_or(&empty))
            .await;
        let id = id?;
        Some(match result {
            Ok(value) => json!({"jsonrpc":"2.0","id":id,"result":value}),
            Err(err) => {
                if individual
                    && method == Some("blockchain.scripthash.subscribe")
                    && err.is::<Waiting>()
                    && let Some(hash) = req["params"][0].as_str()
                    && (id.is_number() || id.as_str().is_some_and(|s| s.len() <= 128))
                    && self.pending.len() + self.scripts.len() < MAX_SUBSCRIPTIONS
                {
                    self.pending.push(PendingSubscription {
                        hash: hash.to_owned(),
                        id: id.clone(),
                        renewable: state.network_kind == Network::Regtest
                            && req["params"][1] == "nido_wait_v1",
                        waiting: Some(Counted::new(&state.electrum.pending)),
                    });
                    return None;
                }
                let message = err.to_string();
                let code = if message == "Method not found" {
                    -32601
                } else {
                    1
                };
                json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
            }
        })
    }

    async fn notifications(&mut self, state: &AppState, proofs: &Proofs) -> Result<Vec<Value>> {
        let mut messages = Vec::new();
        if let Some(old) = &mut self.header {
            let tip = electrum_chain::tip(state).await?;
            if tip != *old {
                *old = tip.clone();
                messages.push(
                    json!({"jsonrpc":"2.0","method":"blockchain.headers.subscribe","params":[tip]}),
                );
            }
        }
        self.pending.retain(|sub| {
            if sub.waiting.is_none() {
                messages.push(json!({"jsonrpc":"2.0","id":sub.id,"error":{"code":1,"message":"Subscription cancelled"}}));
            }
            // Renew at the next notification tick (3s). Holding many requests
            // longer drives down aiorpcx concurrency and starves other wallets.
            // Run even while locked or before the first account is enrolled.
            // A legacy request must never receive this extension or a false null.
            if sub.waiting.is_some() && sub.renewable {
                messages.push(json!({"jsonrpc":"2.0","id":sub.id,"result":{"nido_wait_v1":true}}));
                return false;
            }
            sub.waiting.is_some()
        });
        if !self.scripts.is_empty() || !self.pending.is_empty() {
            let accounts = match accounts(state, proofs).await {
                Ok(accounts) => accounts,
                Err(err) if err.is::<Waiting>() && self.scripts.is_empty() => return Ok(messages),
                Err(err) => return Err(err),
            };
            // Only reuse statuses refreshed in this session and this tick.
            let mut waiting = std::collections::BTreeSet::new();
            for (hash, old) in &mut self.scripts {
                let snapshot = match accounts.script(hash) {
                    Ok(snapshot) => snapshot,
                    Err(err) if err.is::<Waiting>() => {
                        if !self.pending.is_empty() {
                            waiting.insert(hash.clone());
                        }
                        continue;
                    }
                    Err(err) => return Err(err),
                };
                let status = snapshot
                    .query(hash, "blockchain.scripthash.subscribe")
                    .map_err(|e| anyhow!(e))?;
                if status != *old {
                    *old = status.clone();
                    messages.push(json!({"jsonrpc":"2.0","method":"blockchain.scripthash.subscribe","params":[hash,status]}));
                }
            }
            for sub in std::mem::take(&mut self.pending) {
                if waiting.contains(&sub.hash) {
                    self.pending.push(sub);
                    continue;
                }
                if let Some(status) = self.scripts.get(&sub.hash) {
                    messages.push(json!({"jsonrpc":"2.0","id":sub.id,"result":status}));
                    continue;
                }
                let result = accounts.subscription(&sub.hash).and_then(|s| {
                    s.query(&sub.hash, "blockchain.scripthash.subscribe")
                        .map_err(|e| anyhow!(e))
                });
                match result {
                    Ok(status) => {
                        self.scripts.insert(sub.hash, status.clone());
                        messages.push(json!({"jsonrpc":"2.0","id":sub.id,"result":status}));
                    }
                    Err(err) if err.is::<Waiting>() => {
                        waiting.insert(sub.hash.clone());
                        self.pending.push(sub);
                    },
                    Err(err) => messages.push(json!({"jsonrpc":"2.0","id":sub.id,"error":{"code":1,"message":err.to_string()}})),
                }
            }
        }
        Ok(messages)
    }
}

async fn send(stream: &mut tokio::net::tcp::OwnedWriteHalf, value: Value) -> Result<()> {
    let mut bytes = serde_json::to_vec(&value)?;
    bytes.push(b'\n');
    timeout(Duration::from_secs(30), stream.write_all(&bytes)).await??;
    Ok(())
}

#[cfg(target_os = "macos")]
fn note_close(state: &AppState, session: &Session<'_>, elapsed: Duration) {
    let Some(controls) = &state.controls else {
        return;
    };
    let pending = session
        .pending
        .iter()
        .filter(|s| s.waiting.is_some())
        .count();
    if pending == 0 || state.locked() {
        return;
    }
    let paired = enrolled_accounts(state);
    let scanning = state.engines.try_read().ok().map(|engines| {
        engines.iter().any(|e| {
            paired.contains(&canonical_desc(e.external()))
                && e.sync_problem().is_none()
                && e.gap().map_or_else(|| !e.is_synced(), |gap| gap.running)
        })
    });
    controls.closed_electrum(elapsed.as_secs(), pending, scanning);
}

async fn session(stream: TcpStream, state: &AppState, proofs: &Proofs) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader);
    let mut active = Session::default();
    let mut frame = Vec::new();
    let opened = tokio::time::Instant::now();
    let mut tick = interval(Duration::from_secs(3));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let chunk = tokio::select! {
            result = reader.fill_buf() => result,
            _ = tick.tick() => {
                if active.negotiated.is_none() && opened.elapsed() > Duration::from_secs(30) {
                    return Ok(());
                }
                for message in active.notifications(state, proofs).await? {
                    send(&mut writer, message).await?;
                }
                continue;
            }
        };
        // Observe transport closure only. Revocation and server shutdown cancel
        // this future and must not be reported as a remote disconnection.
        let chunk = match chunk {
            Ok(bytes) if !bytes.is_empty() => bytes,
            end => {
                #[cfg(target_os = "macos")]
                note_close(state, &active, opened.elapsed());
                return end.map(|_| ()).map_err(Into::into);
            }
        };
        let newline = chunk.iter().position(|&b| b == b'\n');
        let count = newline.unwrap_or(chunk.len());
        if frame.len() + count > MAX_FRAME {
            bail!("Electrum request too large");
        }
        frame.extend_from_slice(&chunk[..count]);
        reader.consume(count + usize::from(newline.is_some()));
        if newline.is_none() {
            continue;
        }

        let input = serde_json::from_slice::<Value>(&frame);
        frame.clear();
        let request = match input {
            Ok(value) => value,
            Err(_) => {
                send(&mut writer, json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}})).await?;
                return Ok(());
            }
        };
        if let Some(items) = request.as_array() {
            if items.is_empty() || items.len() > MAX_BATCH {
                bail!("Invalid batch size");
            }
            let mut replies = Vec::new();
            let mut size = 0;
            for item in items {
                if let Some(reply) = active.request(state, proofs, item, false).await {
                    size += serde_json::to_vec(&reply)?.len();
                    if size > 8_000_000 {
                        bail!("Batch response too large");
                    }
                    replies.push(reply);
                }
                if active.close {
                    break;
                }
            }
            if !replies.is_empty() {
                send(&mut writer, Value::Array(replies)).await?;
            }
        } else if let Some(reply) = active.request(state, proofs, &request, true).await {
            send(&mut writer, reply).await?;
        }
        if active.close {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod fee_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncBufReadExt;

    #[test]
    fn agrees_only_on_supported_versions() {
        assert!(negotiate(&json!(["electrum", ["1.4", "1.6"]])).is_ok());
        assert!(negotiate(&json!(["electrum", "1.4"])).is_ok());
        assert!(negotiate(&json!(["electrum", "1.4.0"])).is_ok());
        for incompatible in [
            json!(["1.5", "1.6"]),
            json!("1.3"),
            json!("1.40"),
            json!(["1.4"]),
            Value::Null,
        ] {
            assert!(negotiate(&json!(["client", incompatible])).is_err());
        }
    }

    #[tokio::test]
    async fn a_failed_or_repeated_handshake_closes_the_connection() {
        let state = Arc::new(AppState::new(
            "regtest",
            "nido",
            "test",
            vec![],
            None,
            None,
            None,
        ));
        let handshake =
            |version: &str| json!({"id":1,"method":"server.version","params":["test",version]});
        for requests in [
            vec![handshake("1.6")],
            vec![handshake("1.4"), handshake("1.4")],
            vec![json!({"id":1,"method":"server.ping","params":[]})],
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let keep = tokio::spawn(serve(listener, state.clone()));
            let (read, mut write) = TcpStream::connect(addr).await.unwrap().into_split();
            let mut lines = BufReader::new(read).lines();
            let count = requests.len();
            for (index, req) in requests.into_iter().enumerate() {
                write
                    .write_all(format!("{req}\n").as_bytes())
                    .await
                    .unwrap();
                let reply: Value =
                    serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
                assert_eq!(reply.get("error").is_some(), index + 1 == count);
            }
            assert!(
                timeout(Duration::from_secs(2), lines.next_line())
                    .await
                    .unwrap()
                    .unwrap()
                    .is_none()
            );
            keep.abort();
            let _ = keep.await;
            assert_eq!(state.electrum.client_counts(), (0, 0));
        }
    }

    #[tokio::test]
    async fn renewable_subscriptions_are_experimental_only() {
        for network in ["mainnet", "signet", "testnet4"] {
            let state = AppState::new(network, "nido", "test", vec![], None, None, None);
            let mut session = Session::default();
            let proofs = Proofs::default();
            session
                .call(&state, &proofs, "server.version", &json!(["test", "1.4"]))
                .await
                .unwrap();
            let features = session
                .call(&state, &proofs, "server.features", &json!([]))
                .await
                .unwrap();
            assert_eq!(features["nido_wait_v1"], false);
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn transport_close_reports_only_the_pending_requests_on_that_socket() {
        use crate::desktop_controls::{Controls, dispatch};
        let mut state = AppState::new("regtest", "nido", "test", vec![], None, None, None);
        state.controls = Some(Controls::new(Path::new("/dev/null")));
        let state = Arc::new(state);
        dispatch(&state, None, "nidodiscreet", &json!([false]))
            .await
            .unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        for count in [0, 1] {
            let mut socket = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (incoming, _) = listener.accept().await.unwrap();
            let service = state.clone();
            let task =
                tokio::spawn(async move { session(incoming, &service, &Proofs::default()).await });
            let hello = json!({"id":1,"method":"server.version","params":["client","1.4"]});
            socket
                .write_all(format!("{hello}\n").as_bytes())
                .await
                .unwrap();
            if count > 0 {
                let sub = json!({"id":2,"method":"blockchain.scripthash.subscribe","params":["ab".repeat(32)]});
                socket
                    .write_all(format!("{sub}\n").as_bytes())
                    .await
                    .unwrap();
            }
            socket.shutdown().await.unwrap();
            timeout(Duration::from_secs(3), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let info = dispatch(&state, None, "getappinfo", &json!([]))
                .await
                .unwrap();
            let event = &info["electrum_close"];
            if count == 0 {
                assert!(event.is_null());
            } else {
                assert_eq!(event["pending"], 1);
                assert_eq!(event["scanning"], false);
                assert_eq!(event.as_object().unwrap().len(), 4);
                assert!(event["at"].is_u64() && event["seconds"].is_u64());
                assert!(
                    crate::methods::dispatch(&state, None, "getappinfo", &json!([]))
                        .await
                        .unwrap()
                        .get("electrum_close")
                        .is_none()
                );
            }
            assert_eq!(state.electrum.client_counts(), (0, 0));
        }
    }

    #[tokio::test]
    async fn a_ready_wallet_stays_subscribed_while_another_wallet_recovers() {
        use crate::engine::{Engine, ScanLink, rbf_support};
        use crate::wallet_scan::DescriptorRange;
        use bdk_wallet::bitcoin::{
            bip32::{Xpriv, Xpub},
            hashes::{Hash, sha256},
            secp256k1::Secp256k1,
        };

        let state = AppState::new("regtest", "nido", "test", vec![], None, None, None);
        let first = Arc::new(rbf_support::engine());
        let key = Xpub::from_priv(
            &Secp256k1::new(),
            &Xpriv::new_master(Network::Regtest, &[8; 32]).unwrap(),
        );
        let second = Arc::new(
            Engine::open(
                &format!("wpkh({key}/0/*)"),
                &format!("wpkh({key}/1/*)"),
                Network::Regtest,
                bip157::HashCheckpoint::from_genesis(Network::Regtest),
                [DescriptorRange { start: 0, end: 9 }; 2],
                None,
                Arc::new(ScanLink::default()),
            )
            .unwrap(),
        );
        async fn first_hash(engine: &Engine) -> String {
            let wallet = engine.read_wallet().await;
            let script = wallet
                .peek_address(bdk_wallet::KeychainKind::External, 0)
                .script_pubkey();
            let mut digest = sha256::Hash::hash(script.as_bytes()).to_byte_array();
            digest.reverse();
            sha256::Hash::from_byte_array(digest).to_string()
        }
        let (a, b) = (first_hash(&first).await, first_hash(&second).await);
        let wallet = crate::electrum_account::WALLET;
        state.create_wallet(wallet).unwrap();
        assert!(!state.electrum_paired());
        state
            .import_descriptors(
                wallet,
                [first.clone(), second.clone()]
                    .iter()
                    .map(|e| json!({"desc":e.external(), "nido_electrum":true}))
                    .collect(),
            )
            .unwrap();
        assert!(state.electrum_paired());
        first
            .apply_update(bdk_wallet::Update::default())
            .await
            .unwrap();
        state.engines.write().await.push(first.clone());

        let mut session = Session::default();
        let proofs = Proofs::default();
        session
            .call(&state, &proofs, "server.version", &json!(["test", "1.4"]))
            .await
            .unwrap();
        let subscribe = |id, hash: &str| json!({"id":id,"method":"blockchain.scripthash.subscribe","params":[hash]});
        assert!(
            session
                .request(&state, &proofs, &subscribe(1, &a), true)
                .await
                .unwrap()["result"]
                .is_null()
        );
        assert!(session.scripts.contains_key(&a));
        // The second descriptor already exists but its engine has not even started.
        assert!(
            session
                .request(&state, &proofs, &subscribe(2, &b), true)
                .await
                .is_none()
        );
        let batch = session
            .request(&state, &proofs, &subscribe(3, &b), false)
            .await
            .unwrap();
        assert!(batch["error"].is_object());
        assert_eq!(session.pending.len(), 1);
        assert_eq!(state.electrum.client_counts(), (1, 1));
        let cancel_hash = "55".repeat(32);
        assert!(
            session
                .request(&state, &proofs, &subscribe(6, &cancel_hash), true)
                .await
                .is_none()
        );
        assert_eq!(state.electrum.client_counts(), (1, 2));
        assert_eq!(
            session
                .call(
                    &state,
                    &proofs,
                    "blockchain.scripthash.unsubscribe",
                    &json!([cancel_hash])
                )
                .await
                .unwrap(),
            true
        );
        assert_eq!(state.electrum.client_counts(), (1, 1));
        let cancelled = session.notifications(&state, &proofs).await.unwrap();
        assert_eq!(cancelled.len(), 1);
        assert_eq!(cancelled[0]["id"], 6);
        assert!(cancelled[0]["error"].is_object());

        // Duplicate requests must each get a reply, even for empty history.
        assert!(
            session
                .request(&state, &proofs, &subscribe(8, &b), true)
                .await
                .is_none()
        );
        assert_eq!(state.electrum.client_counts(), (1, 2));
        // The second account is recovering; a payment to the first still notifies.
        state.engines.write().await.push(second.clone());
        rbf_support::fund(&first, 7).await;
        let next = first
            .read_wallet()
            .await
            .latest_checkpoint()
            .insert(rbf_support::block_id(8));
        first
            .apply_update(bdk_wallet::Update {
                chain: Some(next),
                ..Default::default()
            })
            .await
            .unwrap();
        let messages = session.notifications(&state, &proofs).await.unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0]["params"][0], a);
        assert!(messages[0]["params"][1].is_string());
        assert!(!session.close);

        second
            .apply_update(bdk_wallet::Update::default())
            .await
            .unwrap();
        let messages = session.notifications(&state, &proofs).await.unwrap();
        assert_eq!(
            messages,
            vec![
                json!({"jsonrpc":"2.0","id":2,"result":null}),
                json!({"jsonrpc":"2.0","id":8,"result":null})
            ]
        );
        assert!(session.scripts.contains_key(&b));
        assert!(session.pending.is_empty());
        assert_eq!(state.electrum.client_counts(), (1, 0));

        // Electrum can share one socket between wallets or open a second
        // session. The subscriptions belong to each session independently.
        let mut other = Session::default();
        other
            .call(&state, &proofs, "server.version", &json!(["test2", "1.4"]))
            .await
            .unwrap();
        assert_eq!(state.electrum.client_counts(), (2, 0));
        let response = other
            .request(&state, &proofs, &subscribe(1, &b), true)
            .await
            .unwrap();
        assert_eq!(response["result"], Value::Null);
        assert!(other.scripts.contains_key(&b));
        assert!(!other.scripts.contains_key(&a));
        drop(other);
        assert_eq!(state.electrum.client_counts(), (1, 0));
        assert!(session.scripts.contains_key(&a) && session.scripts.contains_key(&b));
        let unknown = session
            .request(&state, &proofs, &subscribe(4, &"00".repeat(32)), true)
            .await;
        assert!(unknown.is_none());
        assert_eq!(state.electrum.client_counts(), (1, 1));
        assert!(
            session
                .notifications(&state, &proofs)
                .await
                .unwrap()
                .iter()
                .all(|m| m["id"] != 4)
        );
        assert_eq!(session.pending.len(), 1);
        // No real wait: expire only the explicitly opted-in request, leaving
        // the adjacent legacy request pending on this same connection.
        let features = session
            .call(&state, &proofs, "server.features", &json!([]))
            .await
            .unwrap();
        assert_eq!(features["nido_wait_v1"], true);
        let mut extended = subscribe(7, &"11".repeat(32));
        extended["params"]
            .as_array_mut()
            .unwrap()
            .push(json!("nido_wait_v1"));
        assert!(
            session
                .request(&state, &proofs, &extended, true)
                .await
                .is_none()
        );
        assert_eq!(state.electrum.client_counts(), (1, 2));
        assert!(!session.pending[0].renewable);
        assert!(session.pending[1].renewable);
        let replies = session.notifications(&state, &proofs).await.unwrap();
        assert_eq!(
            replies,
            vec![json!({"jsonrpc":"2.0","id":7,"result":{"nido_wait_v1":true}})]
        );
        assert_eq!(state.electrum.client_counts(), (1, 1));
        assert_eq!(session.pending[0].id, 4);
        assert!(
            session
                .notifications(&state, &proofs)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            session
                .call(
                    &state,
                    &proofs,
                    "blockchain.scripthash.get_history",
                    &json!(["00".repeat(32)])
                )
                .await
                .is_err()
        );
        assert!(
            session
                .request(&state, &proofs, &subscribe(5, "invalid"), true)
                .await
                .unwrap()["error"]
                .is_object()
        );
        assert!(
            session
                .request(&state, &proofs, &subscribe(6, &"00".repeat(32)), false)
                .await
                .unwrap()["error"]
                .is_object()
        );
        assert!(session.scripts.contains_key(&a) && session.scripts.contains_key(&b));
        assert!(!session.close);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn client_lock_closes_idle_electrum_and_never_uses_the_claimed_application_name() {
        let dir = std::env::temp_dir().join(format!("nido-client-electrum-{}", std::process::id()));
        timeout(Duration::from_secs(5), async {
            let state = Arc::new(AppState::new(
                "regtest",
                "nido",
                "test",
                vec![],
                None,
                None,
                None,
            ));
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(serve(listener, state.clone()));
            state.clients.set(&dir, "client_lock", true).unwrap();
            let mut denied = BufReader::new(TcpStream::connect(addr).await.unwrap()).lines();
            assert!(matches!(denied.next_line().await, Ok(None) | Err(_)));
            state.clients.set(&dir, "allow_electrum", true).unwrap();
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream
                .write_all(
                    b"{\"id\":1,\"method\":\"server.version\",\"params\":[\"Electrum\",\"1.4\"]}\n",
                )
                .await
                .unwrap();
            let mut allowed = BufReader::new(stream).lines();
            let greeting = allowed.next_line().await.unwrap().unwrap();
            assert!(serde_json::from_str::<Value>(&greeting).unwrap()["result"].is_array());
            assert_eq!(state.electrum.client_counts(), (1, 0));
            state.clients.set(&dir, "allow_electrum", false).unwrap();
            state.clients.set(&dir, "allow_electrum", true).unwrap();
            assert!(matches!(allowed.next_line().await, Ok(None) | Err(_)));
            assert_eq!(state.electrum.client_counts(), (0, 0));
            task.abort();
        })
        .await
        .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn local_listener_is_opt_in_and_excludes_the_admin_rpc() {
        let mut state = AppState::new("regtest", "nido", "test", vec![], None, None, None);
        // Reserve an ephemeral port once. Binding to 0 keeps parallel tests independent.
        state.electrum.port = 0;
        let state = Arc::new(state);
        state.electrum.startup(&state, false).await.unwrap();
        assert_eq!(state.electrum.info().await["enabled"], false);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let keep = tokio::spawn(serve(listener, state.clone()));
        let stream = TcpStream::connect(addr).await.unwrap();
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        assert_eq!(state.electrum.client_counts(), (0, 0));
        for (id, method, params, field) in [
            (
                2,
                "server.version",
                json!(["Electrum", ["1.4", "1.6"]]),
                "result",
            ),
            (3, "getrpcauth", json!([]), "error"),
            (4, "stop", json!([]), "error"),
            (
                5,
                "blockchain.scripthash.get_balance",
                json!(["00".repeat(32)]),
                "error",
            ),
        ] {
            let line =
                json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}).to_string() + "\n";
            write.write_all(line.as_bytes()).await.unwrap();
            let answer: Value =
                serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(answer["id"], id);
            assert!(answer.get(field).is_some());
            if id == 2 {
                assert_eq!(answer["result"][1], "1.4");
                assert_eq!(state.electrum.client_counts(), (1, 0));
            }
        }
        // A ping proves the server consumed the pending request without replying to it.
        let subscribe =
            json!({"id":6,"method":"blockchain.scripthash.subscribe","params":["ab".repeat(32)]});
        let ping = json!({"id":7,"method":"server.ping","params":[]});
        write
            .write_all(format!("{subscribe}\n{ping}\n").as_bytes())
            .await
            .unwrap();
        let answer: Value =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(answer["id"], 7);
        assert_eq!(state.electrum.client_counts(), (1, 1));
        keep.abort();
        let _ = keep.await;
        timeout(Duration::from_secs(2), async {
            while state.electrum.client_counts() != (0, 0) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        state.electrum.set_enabled(true, false).await.unwrap();
        assert_eq!(state.electrum.info().await["enabled"], true);
        state.electrum.set_enabled(false, false).await.unwrap();
        assert_eq!(state.electrum.info().await["enabled"], false);
    }
}
