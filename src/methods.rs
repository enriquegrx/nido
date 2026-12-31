//! Dispatch for the emulated Bitcoin Core RPC methods.
//!
//! Cormorant pools every Sparrow wallet into one Core wallet, so importdescriptors
//! can carry several descriptor pairs over time. Each pair gets its own BDK wallet (a BDK
//! wallet has only external+change keychains), and one shared Kyoto node scans for all of
//! them; the read methods aggregate across all wallets, and `parent_descs` lets Sparrow
//! route each tx back to its wallet. Response shapes follow docs/cormorant-rpc-spec.md (verified, paso 2).

use std::collections::{BTreeMap, HashMap};
use std::str::FromStr;
use std::sync::Arc;

use bdk_kyoto::HashCheckpoint;
use bdk_wallet::bitcoin::{
    BlockHash, Network, Transaction, Txid, block::Header, blockdata::constants::genesis_block,
    consensus,
};
use serde_json::{Value, json};

use crate::engine::{Engine, ScanState, SyncProblem, TxInfo};
use crate::headers::{Birthday, SyncState};
use crate::state::{AppState, canonical_desc};
use crate::wallet_scan::DescriptorRange;

#[derive(Debug)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl RpcError {
    pub(crate) fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn no_wallet() -> Self {
        Self::new(-18, "Requested wallet does not exist or is not loaded")
    }
}

fn param_str(params: &Value, idx: usize) -> &str {
    params.get(idx).and_then(Value::as_str).unwrap_or_default()
}

fn sats_to_btc(sats: u64) -> f64 {
    sats as f64 / 100_000_000.0
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn require_wallet<'a>(state: &AppState, wallet: Option<&'a str>) -> Result<&'a str, RpcError> {
    let w = wallet.ok_or_else(RpcError::no_wallet)?;
    if state.wallet_exists(w) {
        Ok(w)
    } else {
        Err(RpcError::no_wallet())
    }
}

async fn engines(state: &AppState) -> Vec<Arc<Engine>> {
    state.engines.read().await.clone()
}

/// The tip Sparrow is told: the highest of the header chain and the wallets. A wallet scanned
/// again starts below it (at the genesis block until its first update), and a lower tip is a
/// reorg to Sparrow, which then drops the wallet's history.
async fn reported_tip(state: &AppState, engs: &[Arc<Engine>]) -> (u32, BlockHash) {
    let mut best = match &state.headers {
        Some(headers) => {
            let (h, hash, _) = headers.tip().await;
            Some((h, hash))
        }
        None => None,
    };
    for e in engs {
        let tip = e.tip().await;
        if best.is_none_or(|(h, _)| tip.0 > h) {
            best = Some(tip);
        }
    }
    best.unwrap_or_else(|| (0, genesis_block(state.network_kind).block_hash()))
}

/// Core's error for a parameter of the wrong JSON type.
fn type_error(value: Option<&Value>, expected: &str) -> RpcError {
    let got = match value {
        None | Some(Value::Null) => "null",
        Some(Value::Bool(_)) => "bool",
        Some(Value::Number(_)) => "number",
        Some(Value::String(_)) => "string",
        Some(Value::Array(_)) => "array",
        Some(Value::Object(_)) => "object",
    };
    RpcError::new(
        -3,
        format!("JSON value of type {got} is not of expected type {expected}"),
    )
}

/// The block height in `params[0]`; Core's "out of range" when it cannot be one.
fn param_height(params: &Value) -> Result<u32, RpcError> {
    let value = params.get(0);
    if !value.is_some_and(Value::is_number) {
        return Err(type_error(value, "number"));
    }
    value
        .and_then(Value::as_u64)
        .and_then(|h| u32::try_from(h).ok())
        .ok_or_else(|| RpcError::new(-8, "Block height out of range"))
}

/// The block hash in `params[0]`, with Core's errors for one that is not a hash.
fn param_block_hash(params: &Value) -> Result<BlockHash, RpcError> {
    let value = params.get(0);
    let text = value
        .and_then(Value::as_str)
        .ok_or_else(|| type_error(value, "string"))?;
    if text.len() > 64 {
        // Do not reflect arbitrary long input, e.g. a pasted descriptor or extended key.
        return Err(RpcError::new(
            -8,
            format!("blockhash must be of length 64 (not {})", text.len()),
        ));
    }
    if text.len() != 64 {
        return Err(RpcError::new(
            -8,
            format!(
                "blockhash must be of length 64 (not {}, for '{text}')",
                text.len()
            ),
        ));
    }
    BlockHash::from_str(text).map_err(|_| {
        RpcError::new(
            -8,
            format!("blockhash must be hexadecimal string (not '{text}')"),
        )
    })
}

/// Hash of the block at `height` in the header chain or a wallet's chain. Genesis is
/// always known: it is the selected network's.
async fn block_hash_at(state: &AppState, height: u32) -> Option<BlockHash> {
    if height == 0 {
        return Some(genesis_block(state.network_kind).block_hash());
    }
    if let Some(headers) = &state.headers
        && let Some(hash) = headers.block_hash(height).await
    {
        return Some(hash);
    }
    for wallet in engines(state).await {
        if let Some(hash) = wallet.block_hash(height).await {
            return Some(hash);
        }
    }
    None
}

async fn lookup_header(state: &AppState, hash: BlockHash) -> Result<(u32, Header, u32), RpcError> {
    if let Some(headers) = &state.headers
        && let Some(info) = headers.header(hash).await
    {
        return Ok(info);
    }
    let wallets = engines(state).await;
    let genesis = genesis_block(state.network_kind).header;
    if hash == genesis.block_hash() {
        let tip = reported_tip(state, &wallets).await.0;
        return Ok((0, genesis, tip));
    }
    for wallet in wallets {
        if let Some((height, h)) = wallet.get_header(hash).await
            && h.block_hash() == hash
        {
            return Ok((height, h, wallet.tip().await.0.max(height)));
        }
    }
    Err(RpcError::new(-5, "Block not found"))
}

/// One listsinceblock entry. Matches Core: `parent_descs` only on `receive` entries
/// (absent on sends, so Cormorant's descriptor filter keeps them), `fee` only on sends.
/// A mempool entry as Core gives it, with the fields Cormorant reads.
fn mempool_entry_json(txid: Txid, m: &crate::engine::MempoolEntry) -> Value {
    let base = sats_to_btc(m.fee_sat);
    json!({
        "vsize": m.vsize,
        "weight": m.weight,
        "time": now_secs(),
        "height": 0,
        "descendantcount": 1,
        "descendantsize": m.vsize,
        "ancestorcount": 1,
        "ancestorsize": m.vsize,
        "wtxid": txid.to_string(),
        "fees": {
            "base": base, "modified": base,
            "ancestor": base, "descendant": base,
        },
        "depends": [],
        "spentby": [],
        "bip125-replaceable": m.rbf,
        "unbroadcast": false,
    })
}

/// The decoded fields of a transaction Cormorant reads from a verbose answer.
fn decoded_tx(hex: &str) -> Option<Value> {
    let tx: Transaction = consensus::encode::deserialize_hex(hex).ok()?;
    Some(json!({
        "txid": tx.compute_txid().to_string(),
        "hash": tx.compute_wtxid().to_string(),
        "version": tx.version.0,
        "size": tx.total_size(),
        "vsize": tx.vsize(),
        "weight": tx.weight().to_wu(),
        "locktime": tx.lock_time.to_consensus_u32(),
    }))
}

/// The time of the block at `height` from the header chain; now for an unconfirmed one.
async fn block_time(state: &AppState, height: Option<u32>) -> u64 {
    match (height, &state.headers) {
        (Some(h), Some(headers)) => headers
            .times(h)
            .await
            .map_or_else(now_secs, |(time, _)| u64::from(time)),
        _ => now_secs(),
    }
}

/// Core's `blockindex`, the position of each confirmed transaction in its block, as an order:
/// Nido does not keep the real position, so within a block each wallet transaction comes
/// after those it spends (as in the block) and otherwise by txid. Cormorant orders an
/// address's history by it, and Sparrow expects a receive before the spend of it.
fn block_indexes(txs: &[TxInfo]) -> HashMap<Txid, u32> {
    let mut by_height: BTreeMap<u32, BTreeMap<Txid, Vec<Txid>>> = BTreeMap::new();
    for t in txs {
        let Some(height) = t.height else { continue };
        let block = by_height.entry(height).or_default();
        if block.contains_key(&t.txid) {
            continue;
        }
        let parents = consensus::encode::deserialize_hex::<Transaction>(&t.hex)
            .map(|tx| tx.input.iter().map(|i| i.previous_output.txid).collect())
            .unwrap_or_default();
        block.insert(t.txid, parents);
    }
    let mut indexes = HashMap::new();
    for block in by_height.values() {
        let mut placed: Vec<Txid> = Vec::new();
        while placed.len() < block.len() {
            let before = placed.len();
            for (txid, parents) in block {
                let ready = !placed.contains(txid)
                    && parents
                        .iter()
                        .all(|p| !block.contains_key(p) || placed.contains(p));
                if ready {
                    placed.push(*txid);
                }
            }
            if placed.len() == before {
                // A cycle cannot happen in a valid block; keep the rest by txid.
                placed.extend(
                    block
                        .keys()
                        .filter(|t| !placed.contains(t))
                        .copied()
                        .collect::<Vec<_>>(),
                );
            }
        }
        for (i, txid) in placed.into_iter().enumerate() {
            indexes.insert(txid, i as u32 + 1);
        }
    }
    indexes
}

/// An amount as Core prints it: a spend of nothing is 0, not -0.
fn btc(amount: f64) -> f64 {
    if amount == 0.0 { 0.0 } else { amount }
}

fn txids(list: &[Txid]) -> Vec<String> {
    list.iter().map(Txid::to_string).collect()
}

/// Whether Core lists this entry: a receive of a tx replaced by a confirmed one (negative
/// confirmations) it leaves out, and keeps only the sends.
fn core_lists(t: &TxInfo) -> bool {
    t.confirmations >= 0 || t.category != "receive"
}

fn tx_json(t: &TxInfo, blockindex: Option<u32>) -> Value {
    let mut v = json!({
        "category": t.category,
        "amount": btc(t.amount_btc),
        "vout": t.vout,
        "confirmations": t.confirmations,
        "txid": t.txid.to_string(),
        "blockhash": t.blockhash.map(|h| h.to_string()),
        "blockheight": t.height,
        "walletconflicts": txids(&t.walletconflicts),
        "mempoolconflicts": txids(&t.mempoolconflicts),
    });
    if let Some(trusted) = t.trusted {
        v["trusted"] = json!(trusted);
    }
    // Core leaves it out for an output with no address, such as OP_RETURN.
    if let Some(address) = &t.address {
        v["address"] = json!(address);
    }
    if let Some(index) = blockindex {
        v["blockindex"] = json!(index);
    }
    if !t.parent_descs.is_empty() {
        v["parent_descs"] = json!(t.parent_descs);
    }
    if let Some(fee) = t.fee_btc {
        v["fee"] = json!(fee);
    }
    v
}

/// Find the ranged (`/*`) descriptor for the external or change keychain.
fn extract_desc(entries: &[Value], internal: bool) -> Option<String> {
    entries
        .iter()
        .find(|e| {
            let is_int = e.get("internal").and_then(Value::as_bool).unwrap_or(false);
            let desc = e.get("desc").and_then(Value::as_str).unwrap_or("");
            is_int == internal && desc.contains("/*") && !desc.starts_with("addr(")
        })
        .and_then(|e| e.get("desc").and_then(Value::as_str))
        .map(str::to_string)
}

/// Earliest birthday across the import entries: any numeric timestamp beats "now".
fn birthday(entries: &[Value]) -> Option<Birthday> {
    let stamps = entries.iter().filter_map(|e| e.get("timestamp"));
    let earliest = stamps.clone().filter_map(Value::as_i64).min();
    match earliest {
        Some(ts) => Some(Birthday::At(ts)),
        None if stamps.into_iter().any(|v| v.as_str() == Some("now")) => Some(Birthday::Now),
        None => None,
    }
}

/// The master fingerprint in a descriptor's key origin (`[73c5da0a/84h/0h/0h]xpub…`), the
/// one wallets show for a seed; none without an origin, as a bare xpub does not carry it.
fn fingerprint_of(desc: &str) -> Option<String> {
    let origin = desc.split_once('[')?.1.split_once(']')?.0;
    let fingerprint = origin.split('/').next()?;
    (fingerprint.len() == 8 && fingerprint.chars().all(|c| c.is_ascii_hexdigit()))
        .then(|| fingerprint.to_ascii_lowercase())
}

/// The anonymous log of this Nido's data dir, with the user's folder written `~`.
fn anonymous_log(state: &AppState) -> String {
    let homes: Vec<String> = ["HOME", "USERPROFILE"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .collect();
    let homes: Vec<&str> = homes.iter().map(String::as_str).collect();
    state
        .data_dir
        .as_deref()
        .map_or_else(String::new, |dir| crate::logs::anonymous(dir, &homes))
}

/// Save `text` in `dir` as `name`, a plain file name, or as `name` with -2, -3… before its
/// extension if that file exists: nothing is replaced.
fn save_download(
    dir: &std::path::Path,
    name: &str,
    text: &str,
) -> std::io::Result<std::path::PathBuf> {
    let plain = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    if !plain || stem.is_empty() || name.contains("..") {
        return Err(std::io::Error::other(format!("not a file name: {name:?}")));
    }
    std::fs::create_dir_all(dir)?;
    for n in 1.. {
        let file = if n == 1 {
            name.to_string()
        } else {
            format!("{stem}-{n}.{ext}")
        };
        let path = dir.join(file);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        match options.open(&path) {
            Ok(mut out) => {
                return std::io::Write::write_all(&mut out, text.as_bytes()).map(|_| path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

/// Where a scan of all the history a wallet can have starts: the height its address type
/// was activated on mainnet (segwit 481824, taproot 709632), with a timestamp a day before
/// it to import as its birthday. Legacy addresses and other chains: their start.
fn full_scan_from(desc: &str, network: Network) -> (u32, i64) {
    match crate::headers::script_floor(desc, network) {
        481_824 => (481_824, 1_503_446_400),
        709_632 => (709_632, 1_636_761_600),
        _ => (0, 0),
    }
}

/// The seed and account of a single-key descriptor's account xpub (depth 3, m/purpose'/coin'/N'):
/// its parent fingerprint is the same for every account of one seed and script type.
fn account_of(desc: &str) -> Option<(bdk_wallet::bitcoin::bip32::Fingerprint, u32)> {
    let key = desc.rsplit('(').next()?.split('/').next()?;
    let key = key.rsplit(']').next()?;
    let xpub = bdk_wallet::bitcoin::bip32::Xpub::from_str(key).ok()?;
    match xpub.child_number {
        bdk_wallet::bitcoin::bip32::ChildNumber::Hardened { index } if xpub.depth == 3 => {
            Some((xpub.parent_fingerprint, index))
        }
        _ => None,
    }
}

/// The birthday of an imported pair. Sparrow imports an account it adds (N > 0) with "now",
/// since it gives added accounts no birth date: it takes the earliest date of another account
/// of the same seed already imported, so its past is scanned without a manual rescan.
fn pair_birthday(state: &AppState, entries: &[Value]) -> Option<Birthday> {
    let own = birthday(entries);
    if own != Some(Birthday::Now) {
        return own;
    }
    let Some((seed, n)) = extract_desc(entries, false).as_deref().and_then(account_of) else {
        return own;
    };
    if n == 0 {
        return own;
    }
    let stored = state.all_descriptors();
    let siblings = stored.iter().filter(|e| {
        let desc = e.get("desc").and_then(Value::as_str).unwrap_or("");
        account_of(desc).is_some_and(|(s, m)| s == seed && m != n)
    });
    siblings
        .filter_map(|e| e.get("timestamp").and_then(Value::as_i64))
        .min()
        .map(Birthday::At)
        .or(own)
}

/// Checkpoint to start the recovery scan: CLI override wins (demo/testing), else
/// derived from the birthday with the header chain, else where its address type begins.
async fn compute_checkpoint(state: &AppState, entries: &[Value], external: &str) -> HashCheckpoint {
    if let Some((h, hash)) = &state.birthday
        && let Ok(cp) = HashCheckpoint::try_from((*h, hash.as_str()))
    {
        return cp;
    }
    match (pair_birthday(state, entries), &state.headers) {
        (Some(b), Some(headers)) => headers.checkpoint_for(b, external).await,
        _ => crate::headers::floor_checkpoint(external, state.network_kind),
    }
}

/// Load the Core wallets saved before the last stop and start an engine for each wallet
/// imported into them, from its saved state: Sparrow, reconnecting, finds them as Core
/// leaves them, loaded and scanning.
pub async fn restore_wallets(state: &AppState) {
    let mut failures = 0usize;
    for (name, entries) in state.restore_wallets() {
        let pairs = descriptor_pairs(&entries);
        tracing::info!(
            "wallet {name} recuperada del disco con {} wallets",
            pairs.len()
        );
        let wanted = pairs.len();
        for pair in pairs {
            if let Err(e) = maybe_start_engine(state, &pair).await {
                failures += 1;
                tracing::warn!(target: crate::logs::SAFE, "una wallet no arrancó: {}", without_keys(&e.message));
            }
        }
        // Said in the anonymous log too: a wallet that does not come back is otherwise seen
        // nowhere once the wallets are encrypted.
        let running = state.engines.read().await.len();
        if running < wanted {
            tracing::warn!(target: crate::logs::SAFE, "solo {running} de {wanted} wallets guardadas arrancaron; el motivo está en nido.log si las wallets no están cifradas");
        } else {
            tracing::info!(target: crate::logs::SAFE, "{wanted} wallets guardadas arrancadas");
        }
    }
    crate::boot_report::put("restore_failures", json!(failures));
}

/// `text` with every key, fingerprint or other long base58 or hex word replaced by `…`, so an
/// error that quotes a descriptor can go to the anonymous log.
fn without_keys(text: &str) -> String {
    let mut out = String::new();
    let mut word = String::new();
    let flush = |word: &mut String, out: &mut String| {
        let key = word.len() >= 20 || (word.len() >= 8 && word.chars().any(|c| c.is_ascii_digit()));
        out.push_str(if key { "…" } else { word.as_str() });
        word.clear();
    };
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            word.push(c);
        } else {
            flush(&mut word, &mut out);
            out.push(c);
        }
    }
    flush(&mut word, &mut out);
    out
}

/// Validate every request before any user-supplied descriptor is persisted. Sparrow also
/// includes an inactive addr() descriptor as metadata alongside the two ranged keychains.
fn validate_import(entry: &Value, network: Network) -> Result<(), RpcError> {
    use bdk_wallet::descriptor::{IntoWalletDescriptor, calc_checksum};
    let desc = entry
        .get("desc")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::new(-8, "Descriptor not found."))?;
    match entry.get("timestamp") {
        Some(t) if t == "now" || t.as_i64().is_some_and(|ts| ts >= 0) => {}
        Some(t) if !t.is_number() => {
            return Err(RpcError::new(
                -3,
                "Expected number or \"now\" timestamp value for key",
            ));
        }
        _ => {
            return Err(RpcError::new(
                -8,
                "timestamp must be a non-negative UNIX time or now",
            ));
        }
    }
    for flag in ["active", "internal"] {
        if entry.get(flag).is_some_and(|v| !v.is_boolean()) {
            return Err(RpcError::new(
                -3,
                format!("JSON value of {flag} is not a boolean as expected"),
            ));
        }
    }
    if desc.starts_with("addr(") {
        let (body, checksum) = desc
            .split_once('#')
            .map_or((desc, None), |(d, c)| (d, Some(c)));
        let address = body
            .strip_prefix("addr(")
            .and_then(|s| s.strip_suffix(')'))
            .and_then(|a| a.parse::<bdk_wallet::bitcoin::Address<_>>().ok());
        if !address.is_some_and(|a| a.is_valid_for_network(network)) {
            return Err(RpcError::new(
                -5,
                "Invalid address for this network in addr() descriptor",
            ));
        }
        if checksum.is_some_and(|c| calc_checksum(body).ok().as_deref() != Some(c)) {
            return Err(RpcError::new(
                -5,
                "Provided checksum does not match computed checksum",
            ));
        }
        if entry.get("range").is_some() {
            return Err(RpcError::new(
                -8,
                "Range should not be specified for an un-ranged descriptor",
            ));
        }
        if entry["active"] == true {
            return Err(RpcError::new(-8, "Active descriptors must be ranged"));
        }
        return Ok(());
    }
    DescriptorRange::from_entry(entry).map_err(|e| RpcError::new(-8, e))?;
    let invalid = || {
        RpcError::new(
            -5,
            "Expected a watch-only receive/change descriptor valid for this network",
        )
    };
    let secp = bdk_wallet::bitcoin::secp256k1::Secp256k1::new();
    let (parsed, keys) = desc
        .into_wallet_descriptor(&secp, network.into())
        .map_err(|_| invalid())?;
    let suffix = if entry["internal"] == true {
        "/1/*"
    } else {
        "/0/*"
    };
    if !keys.is_empty() {
        return Err(RpcError::new(
            -4,
            "Cannot import private keys to a wallet with private keys disabled",
        ));
    }
    if !parsed.has_wildcard() || !desc.contains(suffix) {
        return Err(invalid());
    }
    // Use the same descriptor checks as the actual wallet, including the miniscript
    // sanity checks and restrictions on hardened children and multipath descriptors.
    bdk_wallet::Wallet::create_single(parsed)
        .network(network)
        .lookahead(1)
        .create_wallet_no_persist()
        .map_err(|_| invalid())?;
    Ok(())
}

/// The imported entries as external and change pairs, one per Sparrow wallet: the change
/// descriptor is the external one with `/1/*` for `/0/*`, keys of a `sortedmulti` in any order.
fn descriptor_pairs(entries: &[Value]) -> Vec<Vec<Value>> {
    let desc = |e: &Value| {
        e.get("desc")
            .and_then(Value::as_str)
            .unwrap_or("")
            .split('#')
            .next()
            .unwrap_or("")
            .to_string()
    };
    let internal = |e: &Value| e.get("internal").and_then(Value::as_bool).unwrap_or(false);
    entries
        .iter()
        .filter(|e| !internal(e) && desc(e).contains("/0/*"))
        .filter_map(|ext| {
            let wanted = canonical_desc(&desc(ext).replace("/0/*", "/1/*"));
            let change = entries
                .iter()
                .find(|e| internal(e) && canonical_desc(&desc(e)) == wanted)?;
            Some(vec![ext.clone(), change.clone()])
        })
        .collect()
}

/// Add a wallet for the imported descriptor pair to the shared scan, unless one already
/// exists for this external descriptor (dedup across repeated imports / multiple wallets).
/// A re-import with an earlier birthday (Sparrow's "Scan for previous transactions?")
/// replaces the wallet with one that recovers from the earlier checkpoint.
async fn maybe_start_engine(state: &AppState, entries: &[Value]) -> Result<(), RpcError> {
    let (Some(external), Some(change)) =
        (extract_desc(entries, false), extract_desc(entries, true))
    else {
        return Err(RpcError::new(-4, "Missing external/change descriptor pair"));
    };
    let interval = |desc: &str| {
        entries
            .iter()
            .find(|e| e["desc"] == desc)
            .and_then(|e| DescriptorRange::from_entry(e).ok())
            .ok_or_else(|| RpcError::new(-8, "Invalid saved descriptor range"))
    };
    let mut ranges = [interval(&external)?, interval(&change)?];

    // Waits for the header chain to reach the tip; Cormorant sets no read timeout
    // on importdescriptors, as Core's import also blocks while it rescans.
    let mut cp = compute_checkpoint(state, entries, &external).await;
    // A re-import with "now" can resolve higher than the original birthday.
    // Prefer a verified hash at that birthday over the wallet's sparse history.
    let saved_height = state
        .data_dir
        .as_deref()
        .and_then(|dir| crate::engine::saved_start_height(dir, &external));
    let saved_start = match (saved_height, &state.headers) {
        (Some(h), Some(headers)) if h < cp.height => headers
            .block_hash(h)
            .await
            .map(|hash| HashCheckpoint::new(h, hash)),
        _ => None,
    };

    // One write lock for check + replace + add, so concurrent imports of the same
    // descriptor cannot add two wallets.
    let mut guard = state.engines.write().await;
    // Removed (removewallet) while this import waited for the lock: it stays removed.
    let kept = state
        .all_descriptors()
        .iter()
        .any(|e| e.get("desc").and_then(Value::as_str) == Some(external.as_str()));
    if !kept {
        return Err(RpcError::no_wallet());
    }
    if let Some(pos) = guard.iter().position(|e| e.external() == external) {
        let current = guard[pos].start_height();
        let old_ranges = guard[pos].ranges();
        let wider = !crate::wallet_scan::covers(old_ranges, ranges);
        if !crate::engine::needs_rescan(current, cp.height) && !wider {
            return Ok(());
        }
        ranges = crate::wallet_scan::union(old_ranges, ranges);
        // An in-memory wallet has no saved checkpoint for open_with_start to load.
        if cp.height > current && saved_height.is_none() {
            let verified = match &state.headers {
                Some(headers) => headers.block_hash(current).await,
                None => None,
            };
            let hash = verified.or_else(|| {
                let start = guard[pos].scan_from();
                (start.height == current).then_some(start.hash)
            });
            cp = hash
                .map(|hash| HashCheckpoint::new(current, hash))
                .unwrap_or_else(|| crate::headers::floor_checkpoint(&external, state.network_kind));
        }
        tracing::info!(
            "re-escaneo pedido: altura de inicio {current} -> {}",
            cp.height
        );
        let old = guard.remove(pos);
        old.shutdown().await;
        state.scanner.leave(old);
    }

    match Engine::open_with_start(
        &external,
        &change,
        state.network_kind,
        cp,
        ranges,
        saved_start,
        state.data_dir.as_deref(),
        state.scanner.link(),
    ) {
        Ok(eng) => {
            let eng = Arc::new(eng);
            guard.push(eng.clone());
            state.scanner.join(eng, state.headers.clone());
            tracing::info!("motor Kyoto arrancado ({} en total)", guard.len());
            Ok(())
        }
        Err(e) => Err(RpcError::new(
            -4,
            format!("Wallet could not start: {}", without_keys(&e.to_string())),
        )),
    }
}

fn filter_store_info(state: &AppState) -> Value {
    let Some(control) = &state.filter_store else {
        return json!({ "enabled": false, "available": false });
    };
    control.snapshot()
}

/// A public support snapshot. Build it from typed status and explicit counters;
/// the node, wallet and log RPCs also carry identifying data and are never serialized here.
async fn integrity_diagnostic(state: &AppState) -> Value {
    let (height, status, writes_pending) = match &state.headers {
        Some(chain) => {
            let (height, _, status) = chain.tip().await;
            (Some(height), status, Some(chain.pending_writes()))
        }
        None => (None, SyncState::Offline, None),
    };
    #[derive(Default, serde::Serialize)]
    struct ScanCounts {
        synced: usize,
        scanning: usize,
        queued: usize,
        filling: usize,
        invalid_chain: usize,
        persistence_error: usize,
    }
    let mut scans = ScanCounts::default();
    for engine in engines(state).await {
        let count = match engine.scan_state().await {
            ScanState::Synced { .. } => &mut scans.synced,
            ScanState::Scanning { .. } => &mut scans.scanning,
            ScanState::Queued(_) => &mut scans.queued,
            ScanState::Filling(_) => &mut scans.filling,
            ScanState::Failed(SyncProblem::InvalidChain) => &mut scans.invalid_chain,
            ScanState::Failed(SyncProblem::Persistence) => &mut scans.persistence_error,
        };
        *count += 1;
    }
    let node_mode = if state.peer_book.own_node.is_some() {
        "exclusive"
    } else if state.peer_book.preferred.is_some() {
        "preferred"
    } else {
        "automatic"
    };
    let filters = filter_store_info(state);
    json!({
        "schema_version": 1,
        "nido_version": env!("CARGO_PKG_VERSION"),
        "network": state.network_kind,
        "headers": { "height": height, "state": status, "writes_pending": writes_pending },
        "filter_store": { "enabled": filters["enabled"], "tip_height": filters["tip"] },
        "connection": { "node_mode": node_mode, "tor_mode": tor_level(state) },
        "wallet_scan_counts": scans,
    })
}

/// File in the data dir with the most it ever took: bytes and UNIX seconds, one line.
const DISK_PEAK_FILE: &str = "disco-max";

/// What `dir` takes by kind, and the most it ever took, updated when exceeded. Nido keeps no
/// blocks: it reads the ones a filter matched and drops them.
fn disk_usage(dir: &std::path::Path) -> Value {
    let (mut headers, mut filters, mut wallets, mut other) = (0, 0, 0, 0);
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let size = match entry.file_type() {
            Ok(t) if t.is_dir() => dir_size(&entry.path()),
            Ok(t) if t.is_file() => entry.metadata().map_or(0, |m| m.len()),
            _ => 0,
        };
        match name.as_str() {
            "filtros" => filters += size,
            n if n.starts_with("headers-") => headers += size,
            n if n.ends_with(".json") => wallets += size,
            _ => other += size,
        }
    }
    let bytes = headers + filters + wallets + other;
    let path = dir.join(DISK_PEAK_FILE);
    let saved = std::fs::read_to_string(&path).ok().and_then(|text| {
        let mut parts = text.split_whitespace().map(str::parse::<u64>);
        Some((parts.next()?.ok()?, parts.next()?.ok()?))
    });
    let peak = match saved {
        Some((peak, at)) if peak >= bytes => (peak, at),
        _ => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let _ = std::fs::write(&path, format!("{bytes} {now}\n"));
            (bytes, now)
        }
    };
    json!({
        "bytes": bytes,
        "parts": { "headers": headers, "filters": filters, "blocks": 0, "wallets": wallets, "other": other },
        "peak": { "bytes": peak.0, "at": peak.1 },
    })
}

/// Bytes of every file under `dir`; what cannot be read counts as nothing.
fn dir_size(dir: &std::path::Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| match entry.file_type() {
            Ok(t) if t.is_dir() => dir_size(&entry.path()),
            Ok(t) if t.is_file() => entry.metadata().map_or(0, |m| m.len()),
            _ => 0,
        })
        .sum()
}

/// What the interface's lock screen asks a locked Nido: everything else waits for the password.
const ALLOWED_WHILE_LOCKED: [&str; 5] = [
    "getappinfo",
    "unlockwallets",
    "forgetwallets",
    "setzoom",
    "stop",
];

/// Memory-only activity, shared by the interface and the desktop menu. A locked
/// instance never reveals pairing, pending subscriptions or past RPC activity.
pub(crate) fn client_status(state: &AppState) -> Value {
    let locked = state.locked();
    let (sessions, pending) = if locked {
        (0, 0)
    } else {
        state.electrum.client_counts()
    };
    json!({
        "rpc_age_secs": if locked { None } else { state.rpc_age_secs() },
        "electrum_sessions": sessions,
        "electrum_pending": pending,
        "electrum_paired": !locked && state.electrum_paired(),
    })
}

/// Tor as the interface shows it: whether this run uses it, whether the app starts with it,
/// and how far it is.
pub(crate) fn tor_info(state: &AppState) -> Value {
    let mut info = tor_settings(state);
    let embedded = state
        .strict_tor
        .as_ref()
        .or(state.tor.as_ref())
        .or(state.tx_tor.as_ref());
    let (source, status) = match embedded {
        Some(tor) => {
            let status = match tor.status() {
                crate::tor::Status::Starting(_) => "starting",
                crate::tor::Status::Ready => "ready",
                crate::tor::Status::Failed(_) => "failed",
            };
            ("arti", status)
        }
        None if state.socks5.is_some() => ("external_proxy", "unobservable"),
        None => ("off", "off"),
    };
    let mut transport = json!({"source": source, "state": status});
    if !state.locked() {
        let active = embedded
            .map(|tor| tor.opened.active_routes())
            .unwrap_or_default();
        transport["active"] = json!(active);
    }
    info["transport"] = transport;
    info
}

fn tor_settings(state: &AppState) -> Value {
    #[cfg(target_os = "macos")]
    if crate::macos_vpn::fortress() {
        let mut info = json!({"enabled": true, "saved": true, "proxy": true,
            "chosen": true, "level": "fortress", "saved_level": "fortress"});
        if let Some(tor) = &state.strict_tor {
            add_status(&mut info, tor);
            if !state.locked() {
                let n =
                    |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
                info["opened"] = json!({"onion": n(&tor.opened.onion), "ip": n(&tor.opened.ip), "name": n(&tor.opened.name)});
            }
        }
        return info;
    }
    if state.peer_book.own_node.is_some() {
        return json!({"enabled": false, "chosen": true, "level": "own_node", "proxy": state.socks5.is_some()});
    }
    let saved = state
        .desktop
        .as_ref()
        .is_some_and(|d| crate::desktop::saved_tor(&d.base));
    // Outside the app, the command line chose: there is nothing to offer.
    let chosen = state
        .desktop
        .as_ref()
        .is_none_or(|d| crate::desktop::tor_level_chosen(&d.base));
    let level = tor_level(state);
    let saved_level = match &state.desktop {
        Some(d) if crate::desktop::saved_system_proxy(&d.base).is_some() => "system",
        Some(d) if crate::desktop::saved_tor(&d.base) => "all",
        Some(d) if crate::desktop::saved_tx_tor(&d.base) => "tx",
        Some(_) => "clearnet",
        None => level,
    };
    let Some(tor) = &state.tor else {
        let mut info = json!({"enabled": false, "saved": saved, "proxy": state.socks5.is_some(),
            "level": level, "saved_level": saved_level, "chosen": chosen});
        if let Some(system) = &state.system_tor {
            info["system"] = json!({"name": system.name, "proxy": system.proxy.to_string()});
        }
        // Outside Tor mode: whether the transactions sent go through Tor, and how far it is.
        // With the user's own proxy, it carries them: there is nothing to choose.
        if state.tx_tor.is_some()
            || (state.socks5.is_none() && state.network_kind != Network::Regtest)
        {
            let tx_saved = match &state.desktop {
                Some(d) => crate::desktop::saved_tx_tor(&d.base),
                None => state.tx_tor.is_some(),
            };
            let mut tx = json!({"tor": state.tx_tor.is_some(), "saved": tx_saved});
            if let Some(tx_tor) = &state.tx_tor {
                add_status(&mut tx, tx_tor);
            }
            info["tx"] = tx;
        }
        return info;
    };
    let n = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
    let opened = json!({"onion": n(&tor.opened.onion), "ip": n(&tor.opened.ip), "name": n(&tor.opened.name)});
    let mut info = json!({"enabled": true, "saved": saved, "opened": opened, "level": level, "saved_level": saved_level, "chosen": chosen});
    if let Some(system) = &state.system_tor {
        info["system"] = json!({"name": system.name, "proxy": system.proxy.to_string()});
    }
    // Where the transactions will go if Tor mode is turned off: the app's saved choice.
    if let Some(d) = &state.desktop {
        info["tx_saved"] = json!(crate::desktop::saved_tx_tor(&d.base));
    }
    add_status(&mut info, tor);
    info
}

/// What goes through Tor in this run: "all" (blocks and transactions), "tx" (transactions
/// only), "clearnet" (nothing), "system" (everything through the Tor of Tails or Whonix,
/// chosen in the app) or "proxy" (everything through the user's --socks5).
fn tor_level(state: &AppState) -> &'static str {
    #[cfg(target_os = "macos")]
    if crate::macos_vpn::fortress() {
        return "fortress";
    }
    let system = state
        .desktop
        .as_ref()
        .and_then(|d| crate::desktop::saved_system_proxy(&d.base));
    if state.socks5.is_some() && state.socks5 == system {
        "system"
    } else if state.tor.is_some() {
        "all"
    } else if state.tx_tor.is_some() {
        "tx"
    } else if state.socks5.is_some() {
        "proxy"
    } else {
        "clearnet"
    }
}

/// How far Nido's own Tor is: starting (with its progress), ready or failed (with why).
fn add_status(info: &mut Value, tor: &crate::tor::Tor) {
    match tor.status() {
        crate::tor::Status::Starting(done) => {
            info["state"] = json!("starting");
            info["progress"] = json!((done as f64 * 100.0).round() / 100.0);
        }
        crate::tor::Status::Ready => info["state"] = json!("ready"),
        crate::tor::Status::Failed(e) => {
            info["state"] = json!("failed");
            info["error"] = json!(e);
        }
    }
}

pub async fn dispatch(
    state: &AppState,
    wallet: Option<&str>,
    method: &str,
    params: &Value,
) -> Result<Value, RpcError> {
    // Encrypted wallets wait for their password: until then only the interface's lock screen
    // is served. Sparrow shows the message when it cannot connect.
    if state.locked() && !ALLOWED_WHILE_LOCKED.contains(&method) {
        return Err(RpcError::new(
            -28,
            "Nido is locked: open it and enter the password of its wallets",
        ));
    }
    if matches!(
        method,
        "listwallets"
            | "loadwallet"
            | "createwallet"
            | "getwalletinfo"
            | "listdescriptors"
            | "importdescriptors"
            | "removewallet"
    ) {
        state
            .ensure_catalog()
            .map_err(|_| RpcError::new(-4, "Wallet catalog unavailable or not writable"))?;
    }
    match method {
        // --- node / handshake ---
        "getnetworkinfo" => {
            let connected = if state.peer_book.own_node.is_some() {
                state.peer_book.connected()
            } else {
                1
            };
            Ok(json!({
                "version": 310100,
                // Sparrow prints it under "Server Banner" when testing the connection, wrapped to
                // its box: one paragraph, with no line breaks of ours.
                "subversion": concat!(
                    "/Nido:", env!("CARGO_PKG_VERSION"), "/\n",
                    "Consulta tu saldo y tus transacciones sin dar tus direcciones a ningún servidor: ",
                    "Nido baja de la red de Bitcoin los filtros compactos de bloques (BIP 157/158) y ",
                    "solo los bloques que pueden ser tuyos. Tus claves nunca salen de Sparrow. ",
                    "Nido es un proyecto de Semilla Bitcoin: semillabitcoin.com"
                ),
                "protocolversion": 70016,
                "localrelay": true,
                "networkactive": true,
                "connections": connected,
                "connections_in": 0,
                "connections_out": connected,
                "networks": [],
                "relayfee": 0.00001000,
                "incrementalfee": 0.00001000,
                "warnings": [],
            }))
        }
        "getblockchaininfo" => {
            let engs = engines(state).await;
            let (best_h, best_hash) = reported_tip(state, &engs).await;
            let genesis = genesis_block(state.network_kind).header;
            let (header_height, status, pending) = match &state.headers {
                Some(headers) => {
                    let (height, _, status) = headers.tip().await;
                    (height, status, headers.pending_writes())
                }
                None => (0, SyncState::Offline, false),
            };
            let times = match &state.headers {
                Some(headers) => headers.times(best_h).await,
                None if best_h == 0 => Some((genesis.time, genesis.time)),
                None => None,
            };
            let mut ready = status == SyncState::Synced && header_height >= best_h;
            let mut progress = if ready {
                1.0
            } else {
                chain_progress(
                    times.map_or(genesis.time, |t| t.0),
                    genesis.time,
                    now_secs(),
                )
            };
            for wallet in &engs {
                if !wallet.is_synced() {
                    ready = false;
                    progress = progress.min(wallet.progress() / 100.0);
                }
            }
            let mut warnings = Vec::new();
            match status {
                SyncState::Stale => warnings.push("Last verified header is stale"),
                SyncState::Offline => warnings.push("Header peers disconnected"),
                SyncState::Failed => warnings.push("Header synchronization failed"),
                _ => {}
            }
            if pending {
                warnings.push("Header changes are in memory pending a disk write");
            }
            for reason in [SyncProblem::InvalidChain, SyncProblem::Persistence] {
                if engs
                    .iter()
                    .any(|wallet| wallet.sync_problem() == Some(reason))
                {
                    warnings.push(match reason {
                        SyncProblem::InvalidChain => "Wallet chain update rejected",
                        SyncProblem::Persistence => "Wallet update pending a disk write",
                    });
                }
            }
            let mut info = json!({
                "chain": state.network, "blocks": best_h, "headers": header_height.max(best_h),
                "bestblockhash": best_hash, "header_status": status, "header_writes_pending": pending,
                "verificationprogress": if ready { 1.0 } else { progress.min(0.999) },
                "initialblockdownload": !ready, "pruned": false, "warnings": warnings,
            });
            if let Some((time, median)) = times {
                info["time"] = json!(time);
                info["mediantime"] = json!(median);
            }
            if let Ok((_, header, _)) = lookup_header(state, best_hash).await {
                info["difficulty"] = json!(header.target().difficulty_float());
            }
            Ok(info)
        }
        // Nido's own: where the scan of each wallet stands, for a graphical client.
        "getconfirmationwatches" => Ok(crate::activity::watches::list(
            state,
            params[0].as_bool().unwrap_or(false),
        )),
        "setconfirmationwatch" => crate::activity::watches::set(state, params).await,
        "gettransactionactivity" => crate::activity::list(state).await,
        "gettransactionactivitydetail" => crate::activity::detail(state, params).await,
        "getscanstatus" => {
            let mut out = Vec::new();
            let paired = crate::electrum::enrolled_accounts(state);
            let stored = state.all_descriptors();
            let accounts = engines(state).await;
            let single = accounts.len() == 1;
            let mut combined = crate::engine::CombinedOutputs::default();
            let mut seeds = HashMap::<String, crate::engine::CombinedOutputs>::new();
            for e in accounts {
                let mut v = match e.scan_state().await {
                    ScanState::Failed(reason) => json!({"state":"error", "reason": reason}),
                    ScanState::Scanning { from, height, tip } => {
                        json!({ "state": "scanning", "from": from, "height": height, "tip": tip })
                    }
                    ScanState::Queued(gap) => {
                        json!({ "state": "queued", "from": gap.from, "to": gap.until })
                    }
                    ScanState::Filling(gap) => {
                        json!({ "state": "filling", "from": gap.from, "to": gap.until, "height": gap.at })
                    }
                    ScanState::Synced { tip } => json!({ "state": "synced", "tip": tip }),
                };
                let id = e.id();
                v["name"] = json!(state.names.get(&id));
                v["type"] = json!(e.script_type());
                v["first_address"] = json!(e.first_address().await);
                v["electrum"] = json!(paired.contains(&canonical_desc(e.external())));
                // Use the canonical BDK graph directly. A status poll need not
                // serialize every transaction or build per-output RPC entries.
                let account = account_of(e.external());
                let (balance, txs) = if single {
                    (
                        e.balance_sat().await,
                        e.read_wallet().await.transactions().count(),
                    )
                } else {
                    let mut group =
                        account.map(|(seed, _)| seeds.entry(seed.to_string()).or_default());
                    let wallet = e.read_wallet().await;
                    let mut balance = 0;
                    for o in wallet.list_output() {
                        balance += combined.observe(&o);
                        if let Some(seed) = group.as_deref_mut() {
                            seed.observe(&o);
                        }
                    }
                    let mut txs = 0;
                    for tx in wallet.transactions() {
                        combined.note_tx(&tx);
                        if let Some(seed) = group.as_deref_mut() {
                            seed.note_tx(&tx);
                        }
                        txs += 1;
                    }
                    (balance, txs)
                };
                v["balance_sat"] = json!(balance);
                v["txs"] = json!(txs);
                let (fetched, with_txs) = e.block_counts();
                v["blocks_fetched"] = json!(fetched);
                v["blocks_with_txs"] = json!(with_txs);
                v["blocks_pending"] = json!(e.blocks_pending());
                v["blocks_done"] = json!(e.blocks_done());
                v["wallet"] = json!(id);
                v["fingerprint"] = json!(fingerprint_of(e.external()));
                v["start"] = json!(e.start_height());
                let [receive, change] = e.ranges();
                v["ranges"] = json!({ "receive": receive, "change": change });
                let [receive, change] = e.watched_ranges().await;
                v["watched_ranges"] = json!({ "receive": receive, "change": change });
                v["range_max"] = json!(DescriptorRange::MAX_INDEX);
                v["full_from"] = json!(full_scan_from(e.external(), state.network_kind).0);
                // Imported with "now" (Sparrow had no birth date for it): Nido looks only for
                // new payments, and the page says so in case the wallet already had funds.
                let plain = |d: &str| d.split('#').next().unwrap_or("").to_string();
                let own: Vec<Value> = stored
                    .iter()
                    .filter(|d| {
                        d.get("desc").and_then(Value::as_str).map(plain)
                            == Some(plain(e.external()))
                    })
                    .cloned()
                    .collect();
                v["since_now"] = json!(
                    state.birthday.is_none() && pair_birthday(state, &own) == Some(Birthday::Now)
                );
                // The accounts of one seed share `seed`, so the page shows them as one wallet.
                if let Some((seed, n)) = account {
                    v["seed"] = json!(seed.to_string());
                    v["account"] = json!(n);
                }
                if let Some(idle) = e.idle_secs() {
                    v["idle_secs"] = json!(idle);
                    #[cfg(target_os = "macos")]
                    if idle >= 60 && matches!(v["state"].as_str(), Some("scanning" | "filling")) {
                        v["recovery"] = state.scanner.recovery_status(
                            Some(idle),
                            state.peer_book.searching(),
                            crate::scanner::waiting_for_tunnel(&state.peer_book),
                        );
                    }
                }
                // How long its first sync took, for testers to share: the time Nido ran.
                if let crate::engine::FirstSync::Done { secs, tor } = e.first_sync_now() {
                    v["first_sync"] = json!({ "secs": secs, "tor": tor });
                }
                if let Some(ago) = e.synced_ago() {
                    v["synced_ago"] = json!(ago);
                }
                // Do not round the last few filters up to a completed pass.
                v["progress"] = json!((e.progress() * 100.0).floor() / 10_000.0);
                out.push(v);
            }
            let total = if single {
                out[0]["balance_sat"].clone()
            } else {
                json!(combined.total())
            };
            let seed_totals = seeds
                .into_iter()
                .map(|(key, group)| (key, (group.total(), group.uncertain)))
                .collect::<HashMap<_, _>>();
            for wallet in &mut out {
                if let Some(&(sat, uncertain)) =
                    wallet["seed"].as_str().and_then(|id| seed_totals.get(id))
                {
                    wallet["seed_balance_sat"] = if uncertain { Value::Null } else { json!(sat) };
                    wallet["seed_uncertain"] = json!(uncertain);
                }
                wallet["combined_uncertain"] = json!(combined.uncertain);
                wallet["combined_balance_sat"] = if combined.uncertain {
                    Value::Null
                } else {
                    total.clone()
                };
                wallet["combined_overlap"] = json!(combined.overlap);
            }
            Ok(json!(out))
        }
        // Nido's own: give a wallet (by its id in getscanstatus) a name to tell it apart.
        "setwalletname" => {
            let id = param_str(params, 0);
            if !engines(state).await.iter().any(|e| e.id() == id) {
                return Err(RpcError::new(
                    -18,
                    "Unknown wallet: use an id from getscanstatus",
                ));
            }
            let name = params.get(1).and_then(Value::as_str).unwrap_or("");
            let kept = state
                .names
                .set(id, name)
                .map_err(|e| RpcError::new(-8, e.to_string()))?;
            Ok(json!({ "wallet": id, "name": kept }))
        }
        // Widen the existing watch-only pair and replay its history through the same
        // path as a Sparrow re-import. Keep the birthday, previous transactions and id.
        "expandwalletranges" => {
            let id = param_str(params, 0);
            let engine = engines(state)
                .await
                .into_iter()
                .find(|e| e.id() == id)
                .ok_or_else(|| {
                    RpcError::new(-18, "Unknown wallet: use an id from getscanstatus")
                })?;
            let range =
                |i: usize| DescriptorRange::parse(&params[i]).map_err(|e| RpcError::new(-8, e));
            let requested = [range(1)?, range(2)?];
            let old = engine.ranges();
            if requested == old || !requested.iter().zip(old).all(|(new, old)| new.covers(old)) {
                return Err(RpcError::new(
                    -8,
                    "Expand at least one range and keep both existing intervals",
                ));
            }
            let entries = state
                .expand_ranges(engine.external(), requested)
                .map_err(|e| {
                    let code = match e.kind() {
                        std::io::ErrorKind::InvalidInput => -8,
                        std::io::ErrorKind::NotFound => -18,
                        _ => -4,
                    };
                    RpcError::new(code, e.to_string())
                })?;
            maybe_start_engine(state, &entries).await?;
            Ok(json!({ "wallet": id }))
        }
        // Nido's own: scan a wallet (by its id in getscanstatus) again from where its address
        // type starts, as Sparrow's re-import with an earlier birthday does. Its descriptors
        // keep that birthday, so a restart or Sparrow's next import do not undo it.
        "rescanwallet" => {
            let id = param_str(params, 0);
            let Some(engine) = engines(state).await.into_iter().find(|e| e.id() == id) else {
                return Err(RpcError::new(
                    -18,
                    "Unknown wallet: use an id from getscanstatus",
                ));
            };
            let external = engine.external().to_string();
            let (_, birthday) = full_scan_from(&external, state.network_kind);
            let entries = state
                .set_birthday(&[&external, &external.replace("/0/*", "/1/*")], birthday)
                .map_err(|_| RpcError::new(-4, "Wallet catalog unavailable or not writable"))?;
            let Some(pair) = descriptor_pairs(&entries).into_iter().next() else {
                return Err(RpcError::new(
                    -4,
                    "This wallet cannot be scanned again: import it again from Sparrow",
                ));
            };
            // Forced: what Nido saved of the wallet goes, so it is scanned again even from
            // the start it already had.
            if params.get(1).and_then(Value::as_bool) == Some(true) {
                drop(engine);
                let mut guard = state.engines.write().await;
                if let Some(pos) = guard.iter().position(|e| e.id() == id) {
                    let old = guard.remove(pos);
                    old.shutdown().await;
                    state.scanner.leave(old.clone());
                    if let Some(dir) = &state.data_dir {
                        for file in old.files(dir) {
                            match std::fs::remove_file(&file) {
                                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                                    return Err(RpcError::new(
                                        -1,
                                        format!("{}: {e}", file.display()),
                                    ));
                                }
                                _ => {}
                            }
                        }
                    }
                    tracing::info!(target: crate::logs::SAFE, "re-escaneo forzado de una wallet");
                }
            }
            maybe_start_engine(state, &pair).await?;
            let from = engines(state)
                .await
                .iter()
                .find(|e| e.id() == id)
                .map(|e| e.start_height());
            Ok(json!({ "wallet": id, "from": from }))
        }
        // A web page downloads the JSON or copies it. The desktop WebView asks the
        // service to write the same JSON in Downloads, under a fixed file name.
        "exportjson" => {
            let (filename, data) = match param_str(params, 0) {
                "integrity" => ("nido-integridad.json", integrity_diagnostic(state).await),
                "node-settings" if state.node_settings_dir.is_some() => {
                    let settings = state.node_settings.lock().unwrap();
                    (
                        "nido-nodos-personal.json",
                        json!({
                            "schema_version": 1, "network": state.network_kind,
                            "exclusive": settings.exclusive, "preferred": settings.preferred, "saved": settings.saved
                        }),
                    )
                }
                _ => return Err(RpcError::new(-8, "Unknown or unavailable export")),
            };
            if params.get(1).and_then(Value::as_bool) != Some(true) {
                return Ok(data);
            }
            if !state.desktop.as_ref().is_some_and(|d| d.supervised) {
                return Err(RpcError::new(-8, "Download the JSON from the page"));
            }
            let dir = crate::desktop::downloads_dir(|k| std::env::var(k).ok())
                .ok_or_else(|| RpcError::new(-1, "No Downloads folder"))?;
            let text = serde_json::to_string_pretty(&data)
                .map_err(|e| RpcError::new(-1, e.to_string()))?;
            let path = save_download(&dir, filename, &text)
                .map_err(|e| RpcError::new(-1, e.to_string()))?;
            Ok(json!({ "path": path }))
        }
        // Nido's own: the anonymous log, for the page to download.
        "getlogs" => Ok(json!({ "text": anonymous_log(state) })),
        // Nido's own: save the anonymous log in Downloads as the given file name. Only for the
        // app's window, which downloads nothing by itself.
        "savelogs" => {
            if !state.desktop.as_ref().is_some_and(|d| d.supervised) {
                return Err(RpcError::new(
                    -8,
                    "Only Nido's app saves the log: download it from the page",
                ));
            }
            let dir = crate::desktop::downloads_dir(|k| std::env::var(k).ok())
                .ok_or_else(|| RpcError::new(-1, "No Downloads folder"))?;
            let path = save_download(&dir, param_str(params, 0), &anonymous_log(state))
                .map_err(|e| RpcError::new(-1, e.to_string()))?;
            Ok(json!({ "path": path }))
        }
        // Nido's own: forget a wallet (by its id in getscanstatus), its scan, saved state, name
        // and imported descriptors. Sparrow imports it again if it still has it open.
        "removewallet" => {
            let id = param_str(params, 0);
            // Held to the end: an import of the same wallet meanwhile cannot lose its files.
            let mut guard = state.engines.write().await;
            let Some(pos) = guard.iter().position(|e| e.id() == id) else {
                return Err(RpcError::new(
                    -18,
                    "Unknown wallet: use an id from getscanstatus",
                ));
            };
            // Its descriptors first: if a file cannot be deleted, it still does not come back.
            let external = guard[pos].external().split('#').next().unwrap_or("");
            state
                .forget_descriptors(&[external, &external.replace("/0/*", "/1/*")])
                .map_err(|_| RpcError::new(-4, "Wallet catalog unavailable or not writable"))?;
            let old = guard.remove(pos);
            state.activity.clear();
            old.shutdown().await;
            state.scanner.leave(old.clone());
            state
                .names
                .forget(id)
                .map_err(|e| RpcError::new(-1, e.to_string()))?;
            if let Some(dir) = &state.data_dir {
                for file in old.files(dir) {
                    match std::fs::remove_file(&file) {
                        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                            return Err(RpcError::new(-1, format!("{}: {e}", file.display())));
                        }
                        _ => {}
                    }
                }
            }
            tracing::info!(target: crate::logs::SAFE, "wallet olvidada; quedan {}", guard.len());
            Ok(json!(true))
        }
        // Nido's own: the P2P peers, for a graphical client. `searching`: a node that
        // downloads filters has no peer to download them from yet; `proxy`: through one.
        "getpeerstatus" => {
            let peers = json!({
                "connected": state.peer_book.connected(),
                "known": state.peer_book.known(),
                "connections": state.peer_book.connections(),
                "filter_peers": state.peer_book.filter_peers(),
                "onion_filter_peers": state.peer_book.onions(),
                "searching": state.peer_book.searching(),
                "proxy": state.socks5.is_some(),
            });
            #[cfg(target_os = "macos")]
            let mut peers = peers;
            #[cfg(target_os = "macos")]
            if state.desktop.is_some() {
                let mut vpn = tokio::task::spawn_blocking(crate::macos_vpn::status)
                    .await
                    .unwrap_or_else(|_| json!({"state": "unknown"}));
                // Return only destinations already exposed in the peer list, not Tor relay IPs.
                let destinations = vpn.as_object_mut().and_then(|v| v.remove("destinations"));
                if let (Some(destinations), Some(connections)) =
                    (destinations, peers["connections"].as_array_mut())
                {
                    for connection in connections {
                        if let Some(route) = connection["address"]
                            .as_str()
                            .and_then(|ip| destinations.get(ip))
                        {
                            connection["vpn_route"] = route.clone();
                        }
                    }
                }
                peers["vpn"] = vpn;
            }
            Ok(peers)
        }
        // Nido's own: what it downloaded from the network since it started, and how fast
        // over the last seconds, in bytes and bytes per second.
        "getdownloadinfo" => {
            let (bytes, rate) = crate::traffic::DOWNLOADED.read();
            Ok(json!({ "bytes": bytes, "rate": rate }))
        }
        // Nido's own: what the data dir takes on disk (headers, wallets, peers, filters).
        // Nido's own: what the data dir takes on disk, by kind, and the most it ever took.
        "getdiskusage" => {
            let Some(dir) = state.data_dir.clone() else {
                return Ok(json!({ "data_dir": null, "bytes": 0 }));
            };
            let shown = dir.display().to_string();
            let usage = tokio::task::spawn_blocking(move || disk_usage(&dir))
                .await
                .unwrap_or(Value::Null);
            let mut usage = if usage.is_null() {
                json!({ "bytes": 0 })
            } else {
                usage
            };
            usage["data_dir"] = json!(shown);
            Ok(usage)
        }
        "getfilterstoreinfo" => Ok(filter_store_info(state)),
        // Nido's own: keep the filters on disk from a height on (`true`, height), or stop and
        // delete them (`false`).
        "setfilterstore" => {
            let Some(control) = &state.filter_store else {
                return Err(RpcError::new(
                    -8,
                    "Nido runs without --data-dir: there is nowhere to keep the filters",
                ));
            };
            let enabled = params
                .get(0)
                .and_then(Value::as_bool)
                .ok_or_else(|| RpcError::new(-8, "Expected true or false"))?;
            if enabled {
                let from = match params.get(1) {
                    None => 0,
                    Some(height) => height
                        .as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .ok_or_else(|| RpcError::new(-8, "Invalid filter start height"))?,
                };
                control
                    .enable(from)
                    .await
                    .map_err(|e| RpcError::new(-1, e.to_string()))?;
            } else {
                control.disable().await;
            }
            Ok(filter_store_info(state))
        }
        // Nido's own: pause (`true`) or resume (`false`) the filter download for this session,
        // keeping every filter stored as it is. Without a parameter it pauses.
        "setfilterpause" => {
            let Some(control) = &state.filter_store else {
                return Err(RpcError::new(
                    -8,
                    "Nido runs without --data-dir: there is no filter store",
                ));
            };
            let paused = match params.get(0) {
                None => true,
                Some(v) => v
                    .as_bool()
                    .ok_or_else(|| RpcError::new(-8, "Expected true or false"))?,
            };
            control
                .set_paused(paused)
                .await
                .map_err(|_| RpcError::new(-8, "The filter store is off"))?;
            Ok(filter_store_info(state))
        }
        "getwalletinfo" => {
            let w = require_wallet(state, wallet)?;
            let engs = engines(state).await;
            let scanning = if engs.iter().any(|e| !e.is_synced()) {
                let prog = engs
                    .iter()
                    .filter(|e| !e.is_synced())
                    .map(|e| e.progress())
                    .fold(100.0_f64, f64::min);
                let dur = engs.iter().map(|e| e.elapsed_secs()).max().unwrap_or(0);
                json!({"duration": dur, "progress": prog / 100.0})
            } else {
                json!(false)
            };
            Ok(json!({"walletname": w, "scanning": scanning}))
        }
        "uptime" => Ok(json!(state.uptime_secs())),
        // For the connect tab: only an authenticated caller gets here, so it already knows them.
        "getrpcauth" => {
            Ok(json!({"user": state.rpc_user, "password": *state.rpc_password.read().unwrap()}))
        }
        // The app's interface sets a new password; it holds from the next request on.
        "setrpcpassword" => {
            let Some(dir) = &state.password_dir else {
                return Err(RpcError::new(
                    -8,
                    "Only the desktop app changes the password; here --rpc-password or NIDO_RPC_PASSWORD fixes it",
                ));
            };
            let password = params.get(0).and_then(Value::as_str).unwrap_or_default();
            if password.is_empty() || password.trim() != password {
                return Err(RpcError::new(
                    -8,
                    "The password cannot be empty or start or end with spaces",
                ));
            }
            // Held across the save: two changes at once cannot leave file and memory apart.
            let mut live = state.rpc_password.write().unwrap();
            crate::desktop::save_password(dir, password)
                .map_err(|e| RpcError::new(-1, e.to_string()))?;
            *live = password.to_string();
            Ok(json!(true))
        }
        "setownnode" | "testownnode" | "editnodebook" => {
            let dir = state.node_settings_dir.as_deref().ok_or_else(|| {
                RpcError::new(
                    -8,
                    "La selección del nodo requiere la aplicación de escritorio",
                )
            })?;
            let value = params
                .get(0)
                .ok_or_else(|| RpcError::new(-8, "Falta el nodo o null para el modo automático"))?;
            let node: Option<crate::own_node::OwnNode> = serde_json::from_value(value.clone())
                .map_err(|e| RpcError::new(-8, e.to_string()))?;
            if let Some(node) = &node {
                node.validate()
                    .map_err(|e| RpcError::new(-8, e.to_string()))?;
            }
            if method == "testownnode" {
                let node =
                    node.ok_or_else(|| RpcError::new(-8, "Introduce el nodo que quieres probar"))?;
                let started = std::time::Instant::now();
                let proxy = if node.is_onion() {
                    Some(
                        state
                            .socks5
                            .or_else(|| {
                                state
                                    .tor
                                    .as_ref()
                                    .or(state.tx_tor.as_ref())
                                    .map(|tor| tor.proxy)
                            })
                            .ok_or_else(|| {
                                RpcError::new(-8, "Activa Tor para probar una dirección onion")
                            })?,
                    )
                } else {
                    state.socks5
                };
                let version =
                    crate::cbf_probe::version_at(&node.target(), state.network_kind, proxy)
                        .await
                        .ok_or_else(|| {
                            RpcError::new(-1, "El nodo no respondió al saludo P2P de esta red")
                        })?;
                use bdk_wallet::bitcoin::p2p::ServiceFlags;
                let required =
                    ServiceFlags::NETWORK | ServiceFlags::WITNESS | ServiceFlags::COMPACT_FILTERS;
                return Ok(
                    json!({"compatible": version.version >= 70016 && version.services.has(required),
                    "height": version.start_height, "latency_ms": started.elapsed().as_millis()}),
                );
            }
            let mut live = state.node_settings.lock().unwrap();
            let mut next = live.clone();
            if method == "editnodebook" {
                let node = node.ok_or_else(|| RpcError::new(-8, "Introduce un nodo"))?;
                match params.get(1).and_then(Value::as_str) {
                    Some("add") if !next.saved.contains(&node) => next.saved.push(node),
                    Some("add") => {}
                    Some("remove") => next.saved.retain(|entry| entry != &node),
                    Some("replace") => {
                        let old =
                            serde_json::from_value::<crate::own_node::OwnNode>(params[2].clone())
                                .map_err(|_| {
                                RpcError::new(-8, "Selecciona el nodo que quieres editar")
                            })?;
                        let i =
                            next.saved.iter().position(|n| n == &old).ok_or_else(|| {
                                RpcError::new(-8, "El nodo ya no está en la lista")
                            })?;
                        if node != old && next.saved.contains(&node) {
                            return Err(RpcError::new(-8, "Ese nodo ya está en la lista"));
                        }
                        next.saved[i] = node;
                    }
                    _ => return Err(RpcError::new(-8, "Acción de lista desconocida")),
                }
            } else {
                let mode = params
                    .get(1)
                    .and_then(Value::as_str)
                    .unwrap_or(if node.is_some() { "own" } else { "auto" });
                (next.exclusive, next.preferred) = match (mode, node) {
                    ("own", Some(n)) => (Some(n), None),
                    ("preferred", Some(n)) if n.is_onion() && state.socks5.is_none() => {
                        return Err(RpcError::new(
                            -8,
                            "Un nodo onion preferido requiere un proxy SOCKS5 para cabeceras y filtros",
                        ));
                    }
                    ("preferred", Some(n)) => (None, Some(n)),
                    ("auto", None) => (None, None),
                    _ => return Err(RpcError::new(-8, "Modo y destino incompatibles")),
                };
            }
            next.validate()
                .map_err(|e| RpcError::new(-8, e.to_string()))?;
            let restarting = next.exclusive != state.peer_book.own_node
                || next.preferred != state.peer_book.preferred;
            if next != *live {
                crate::own_node::save(dir, &next).map_err(|e| RpcError::new(-1, e.to_string()))?;
                *live = next;
            }
            if restarting {
                state
                    .restart
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                state.shutdown.notify_one();
            }
            Ok(json!({"restarting": restarting}))
        }
        "setelectrumbridge" => {
            let enabled = params
                .get(0)
                .and_then(Value::as_bool)
                .ok_or_else(|| RpcError::new(-8, "Expected a boolean"))?;
            state
                .electrum
                .set_enabled(enabled, true)
                .await
                .map_err(|e| RpcError::new(-1, e.to_string()))?;
            Ok(state.electrum.info().await)
        }
        "previewelectrumaccount" => crate::electrum_account::preview(state, params),
        "importelectrumaccount" => crate::electrum_account::import(state, params).await,
        "getappinfo" => {
            let ports: serde_json::Map<String, Value> = crate::desktop::NETWORKS
                .iter()
                .map(|n| {
                    let port = state.desktop.as_ref().map_or_else(
                        || crate::desktop::default_port(n),
                        |desktop| desktop.rpc_port(n),
                    );
                    (n.to_string(), json!(port))
                })
                .collect();
            use crate::vault::Encryption;
            let encryption = state
                .vault
                .as_ref()
                .map_or(Encryption::Off, |v| v.encryption());
            Ok(json!({
                // Shown in the top bar, so a screenshot tells which version a tester runs.
                "version": env!("CARGO_PKG_VERSION"),
                "built_at": env!("NIDO_BUILD_EPOCH"),
                "revision": env!("NIDO_REVISION"),
                "switchable": state.desktop.is_some(),
                "has_confirmation_watches": !state.locked() && crate::activity::watches::active(state),
                "electrum": state.electrum.info().await,
                "clients": client_status(state),
                "node_editable": state.node_settings_dir.is_some(),
                "node": state.peer_book.own_node,
                "preferred_node": state.peer_book.preferred,
                "saved_nodes": state.node_settings.lock().unwrap().saved.clone(),
                "p2p_port": crate::own_node::default_port(state.network_kind),
                "password_changeable": state.password_dir.is_some(),
                "supervised": state.desktop.as_ref().is_some_and(|d| d.supervised),
                "network": state.network,
                "networks": crate::desktop::NETWORKS,
                "ports": ports,
                "encryptable": state.vault.is_some(),
                "encrypted": encryption == Encryption::Complete,
                "encryptionpending": encryption == Encryption::Pending,
                "locked": state.locked(),
                // The app's window offers a password while the wallets have none, until skipped.
                "offerpassword": state.desktop.as_ref().is_some_and(|d| d.supervised)
                    && encryption == Encryption::Off && state.vault.as_ref().is_some_and(|v| !v.skipped()),
                "plainwallets": state.vault.as_ref().is_some_and(|v| v.plain_wallets()),
                "zoom": state.desktop.as_ref().map_or(1.0, |d| crate::desktop::saved_zoom(&d.base)),
                "language": state.desktop.as_ref().and_then(|d| crate::desktop::saved_language(&d.base)),
                "tor": tor_info(state),
                // On Tails: whether its Persistent Folder keeps Nido's data across reboots.
                "tails": state.tails.as_ref().map(|t| match t {
                    crate::desktop::TailsStorage::Persistent => "persistent",
                    crate::desktop::TailsStorage::Available(_) => "available",
                    crate::desktop::TailsStorage::Missing => "missing",
                }),
            }))
        }
        // On Tails, move the app's data into the Persistent Folder and start again from there.
        "usepersistent" => {
            let Some(crate::desktop::TailsStorage::Available(folder)) = &state.tails else {
                return Err(RpcError::new(
                    -8,
                    "Only the app on Tails, with the Persistent Folder on, moves its data there",
                ));
            };
            *state.move_to.lock().unwrap() = Some(folder.clone());
            state
                .restart
                .store(true, std::sync::atomic::Ordering::SeqCst);
            state.shutdown.notify_one();
            Ok(json!({"restarting": true}))
        }
        // Whether the app starts with Tor, kept for every network: Nido starts again with it.
        "settor" => {
            let Some(desktop) = &state.desktop else {
                return Err(RpcError::new(
                    -8,
                    "Only the desktop app keeps Tor on between starts: start Nido with --tor",
                ));
            };
            let Some(on) = params.get(0).and_then(Value::as_bool) else {
                return Err(RpcError::new(-8, "Tor is on with true and off with false"));
            };
            crate::desktop::save_tor(&desktop.base, on)
                .map_err(|e| RpcError::new(-1, e.to_string()))?;
            let restarting = on != state.tor.is_some();
            if restarting {
                state
                    .restart
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                state.shutdown.notify_one();
            }
            Ok(json!({"tor": on, "restarting": restarting}))
        }
        // The app's Tor level, kept for every network: clearnet, transactions through Tor
        // (the default), or blocks and transactions through Tor. Nido starts again with it.
        "settorlevel" => {
            let Some(desktop) = &state.desktop else {
                return Err(RpcError::new(
                    -8,
                    "Only the desktop app keeps the Tor level between starts: start Nido with --tor or --tx-clearnet",
                ));
            };
            let level = match params.get(0).and_then(Value::as_str) {
                Some(l @ ("clearnet" | "tx" | "all")) => l,
                // The Tor of Tails or Whonix, which already carries everything.
                Some("system") if state.system_tor.is_some() => "system",
                Some("system") => {
                    return Err(RpcError::new(
                        -8,
                        "The system's Tor is only offered on Tails and Whonix",
                    ));
                }
                _ => return Err(RpcError::new(-8, "The Tor level is clearnet, tx or all")),
            };
            let system = state
                .system_tor
                .as_ref()
                .filter(|_| level == "system")
                .map(|s| s.proxy);
            // This run's level, before the choice below changes what it reads.
            let current = tor_level(state);
            let saved = crate::desktop::save_system_proxy(&desktop.base, system)
                .and_then(|_| crate::desktop::save_tor(&desktop.base, level == "all"))
                .and_then(|_| crate::desktop::save_tx_tor(&desktop.base, level != "clearnet"));
            saved.map_err(|e| RpcError::new(-1, e.to_string()))?;
            // What this start will run: regtest has no Tor for transactions (local nodes),
            // and the user's proxy wins over any level.
            let next = if level == "tx" && state.network_kind == Network::Regtest {
                "clearnet"
            } else {
                level
            };
            let restarting = (state.socks5.is_none() || current == "system") && next != current;
            if restarting {
                state
                    .restart
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                state.shutdown.notify_one();
            }
            Ok(json!({"level": level, "restarting": restarting}))
        }
        // Outside Tor mode, whether the transactions sent go through Tor, kept for every
        // network: Nido starts again to start or stop its Tor.
        "settxtor" => {
            let Some(desktop) = &state.desktop else {
                return Err(RpcError::new(
                    -8,
                    "Only the desktop app keeps this choice between starts: start Nido with --tx-clearnet",
                ));
            };
            let Some(on) = params.get(0).and_then(Value::as_bool) else {
                return Err(RpcError::new(
                    -8,
                    "Transactions go through Tor with true and through clearnet with false",
                ));
            };
            crate::desktop::save_tx_tor(&desktop.base, on)
                .map_err(|e| RpcError::new(-1, e.to_string()))?;
            // In Tor mode everything goes through Tor: the choice waits for clearnet.
            // On regtest it has no Tor to start: its nodes are local.
            let restarting = state.tor.is_none()
                && state.socks5.is_none()
                && state.network_kind != Network::Regtest
                && on != state.tx_tor.is_some();
            if restarting {
                state
                    .restart
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                state.shutdown.notify_one();
            }
            Ok(json!({"tor": on, "restarting": restarting}))
        }
        // The size of the app's interface, kept for every network.
        "setzoom" => {
            let Some(desktop) = &state.desktop else {
                return Err(RpcError::new(
                    -8,
                    "Only the desktop app keeps the size of its interface",
                ));
            };
            let zoom = params
                .get(0)
                .and_then(Value::as_f64)
                .filter(|z| crate::desktop::ZOOM_RANGE.contains(z));
            let Some(zoom) = zoom else {
                return Err(RpcError::new(-8, "The size goes from 0.5 to 3"));
            };
            crate::desktop::save_zoom(&desktop.base, zoom)
                .map_err(|e| RpcError::new(-1, e.to_string()))?;
            Ok(json!(zoom))
        }
        // Nido's own: the app keeps the language of its interface for every network.
        "setlanguage" => {
            let Some(desktop) = &state.desktop else {
                return Err(RpcError::new(
                    -8,
                    "Only the desktop app keeps the language of its interface",
                ));
            };
            let language = params
                .get(0)
                .and_then(Value::as_str)
                .filter(|l| crate::desktop::LANGUAGES.contains(l));
            let Some(language) = language else {
                return Err(RpcError::new(-8, "The language is es or en"));
            };
            crate::desktop::save_language(&desktop.base, language)
                .map_err(|e| RpcError::new(-1, e.to_string()))?;
            Ok(json!(language))
        }
        // The password of the wallets' files. Wrong is Core's "incorrect passphrase".
        "unlockwallets" => {
            let Some(vault) = state
                .vault
                .as_ref()
                .filter(|v| v.locked() || v.encryption() == crate::vault::Encryption::Pending)
            else {
                return Ok(json!(true));
            };
            let password = params.get(0).and_then(Value::as_str).unwrap_or_default();
            let password = zeroize::Zeroizing::new(password.to_owned());
            vault
                .password_operation(move |vault| vault.unlock(&password))
                .await
                .map_err(|e| match e.is::<crate::vault::WrongPassword>() {
                    true => RpcError::new(-14, "The password is not right"),
                    false => RpcError::new(-1, format!("{e:#}")),
                })?;
            state.names.reload();
            state.unlocked.notify_one();
            Ok(json!(true))
        }
        // Encrypt the wallets with a new password, change it, or decrypt them with an empty one.
        "setwalletspassword" => {
            let Some(vault) = &state.vault else {
                return Err(RpcError::new(
                    -8,
                    "Nido runs without --data-dir: there are no wallet files to encrypt",
                ));
            };
            let new = params
                .get(0)
                .and_then(Value::as_str)
                .filter(|p| !p.is_empty());
            let current = params.get(1).and_then(Value::as_str);
            let encrypted = new.is_some();
            let new = new.map(|p| zeroize::Zeroizing::new(p.to_owned()));
            let current = current.map(|p| zeroize::Zeroizing::new(p.to_owned()));
            vault
                .password_operation(move |vault| {
                    vault.set_password(
                        new.as_deref().map(String::as_str),
                        current.as_deref().map(String::as_str),
                    )
                })
                .await
                .map_err(|e| match e.is::<crate::vault::WrongPassword>() {
                    true => RpcError::new(-14, "The current password is not right"),
                    false => RpcError::new(-1, format!("{e:#}")),
                })?;
            Ok(json!({"encrypted": encrypted}))
        }
        // "Ahora no" in the app's window: no password, and it is not offered again.
        "skipwalletspassword" => {
            let Some(vault) = &state.vault else {
                return Err(RpcError::new(
                    -8,
                    "Nido runs without --data-dir: there are no wallet files to encrypt",
                ));
            };
            vault.skip().map_err(|e| RpcError::new(-1, e.to_string()))?;
            Ok(json!(true))
        }
        // Forgotten password: delete the wallets' files and start again without them.
        "forgetwallets" => {
            let Some(vault) = state.vault.as_ref().filter(|_| state.locked()) else {
                return Err(RpcError::new(
                    -8,
                    "Only locked wallets are forgotten: unlocked, remove their password instead",
                ));
            };
            vault
                .forget()
                .map_err(|e| RpcError::new(-1, e.to_string()))?;
            state.activity.clear();
            state.names.reload();
            state.unlocked.notify_one();
            Ok(json!(true))
        }
        // Remember the network and restart on it; the app (or Nido itself) starts it again.
        "setnetwork" => {
            let Some(desktop) = &state.desktop else {
                return Err(RpcError::new(
                    -8,
                    "Only the desktop app switches networks; here --network fixes it",
                ));
            };
            let network = params.get(0).and_then(Value::as_str).unwrap_or_default();
            if !crate::desktop::NETWORKS.contains(&network) {
                return Err(RpcError::new(
                    -8,
                    format!("Unknown network for the app: {network}"),
                ));
            }
            let port = desktop.rpc_port(network);
            if network == state.network {
                return Ok(json!({"network": network, "port": port, "restarting": false}));
            }
            crate::desktop::save_network(&desktop.base, network)
                .map_err(|e| RpcError::new(-1, e.to_string()))?;
            state
                .restart
                .store(true, std::sync::atomic::Ordering::SeqCst);
            state.shutdown.notify_one();
            Ok(json!({"network": network, "port": port, "restarting": true}))
        }
        // As Core: reply first, then stop. A clean exit, so systemd does not restart it.
        "stop" => {
            state.shutdown.notify_one();
            Ok(json!("Nido stopping"))
        }
        "getblockhash" => {
            let hash = block_hash_at(state, param_height(params)?)
                .await
                .ok_or_else(|| RpcError::new(-8, "Block height out of range"))?;
            Ok(json!(hash))
        }
        "getblockheader" => {
            let hash = param_block_hash(params)?;
            let verbose = match params.get(1) {
                None | Some(Value::Null) => true,
                Some(v) => v.as_bool().ok_or_else(|| type_error(Some(v), "bool"))?,
            };
            let (height, h, tip) = lookup_header(state, hash).await?;
            if !verbose {
                return Ok(json!(consensus::encode::serialize_hex(&h)));
            }
            let mut result = json!({
                "hash": hash, "confirmations": tip.saturating_sub(height) + 1, "height": height,
                "version": h.version.to_consensus(), "versionHex": format!("{:08x}", h.version.to_consensus()),
                "merkleroot": h.merkle_root, "time": h.time, "nonce": h.nonce,
                "bits": format!("{:08x}", h.bits.to_consensus()), "difficulty": h.target().difficulty_float(),
            });
            if height == 0 {
                result["nTx"] = json!(genesis_block(state.network_kind).txdata.len());
                result["mediantime"] = json!(h.time);
                result["chainwork"] = json!(format!("{:064x}", h.work()));
            } else {
                result["previousblockhash"] = json!(h.prev_blockhash);
            }
            if let Some(headers) = &state.headers
                && let Some((_, median)) = headers.times(height).await
            {
                result["mediantime"] = json!(median);
            }
            if height < tip
                && let Some(next) = block_hash_at(state, height + 1).await
            {
                result["nextblockhash"] = json!(next);
            }
            Ok(result)
        }
        "getblockstats" => {
            let hash = match params.get(0) {
                Some(Value::String(_)) => param_block_hash(params)?,
                value => {
                    let height = value
                        .and_then(Value::as_i64)
                        .ok_or_else(|| type_error(value, "number"))?;
                    if height < 0 {
                        return Err(RpcError::new(
                            -8,
                            format!("Target block height {height} is negative"),
                        ));
                    }
                    let found = match u32::try_from(height) {
                        Ok(h) => block_hash_at(state, h).await,
                        Err(_) => None,
                    };
                    let Some(hash) = found else {
                        let tip = reported_tip(state, &engines(state).await).await.0;
                        if height <= i64::from(tip) {
                            return Err(RpcError::new(-5, "Block not found"));
                        }
                        return Err(RpcError::new(
                            -8,
                            format!("Target block height {height} after current tip {tip}"),
                        ));
                    };
                    hash
                }
            };
            let (height, h, _) = lookup_header(state, hash).await?;
            let unavailable = || RpcError::new(-1, "Block not available (pruned data)");
            let fields = match params.get(1) {
                None | Some(Value::Null) => return Err(unavailable()),
                Some(fields) => fields
                    .as_array()
                    .ok_or_else(|| RpcError::new(-3, "Expected an array of statistic names"))?,
            };
            if fields.is_empty() {
                return Err(unavailable());
            }
            let mut data = json!({});
            for field in fields {
                let name = field
                    .as_str()
                    .ok_or_else(|| RpcError::new(-3, "Expected a statistic name"))?;
                data[name] = match name {
                    "height" => json!(height),
                    "blockhash" => json!(hash),
                    "time" => json!(h.time),
                    "mediantime" if height == 0 => json!(h.time),
                    "mediantime" => json!(match &state.headers {
                        Some(headers) => headers.times(height).await.ok_or_else(unavailable)?.1,
                        None => return Err(unavailable()),
                    }),
                    _ => return Err(unavailable()),
                };
            }
            Ok(data)
        }

        // --- wallet lifecycle ---
        "listwallets" => Ok(json!(state.list_wallets())),
        "loadwallet" => {
            let name = param_str(params, 0);
            if state.wallet_exists(name) {
                Ok(json!({"name": name, "warnings": []}))
            } else {
                Err(RpcError::new(
                    -18,
                    format!(
                        "Wallet file verification failed. Failed to load database path '{name}'. Path does not exist."
                    ),
                ))
            }
        }
        "createwallet" => {
            let name = param_str(params, 0);
            state
                .create_wallet(name)
                .map_err(|_| RpcError::new(-4, "Wallet catalog unavailable or not writable"))?;
            Ok(json!({"name": name, "warnings": []}))
        }
        "listdescriptors" => {
            let w = require_wallet(state, wallet)?;
            // Core returns `range` as [start, end] (array) and `timestamp` as a number;
            // Cormorant fails to deserialize if `range` is a bare integer.
            let engs = engines(state).await;
            let descs: Vec<Value> = state
                .descriptors(w)
                .iter()
                .map(|e| {
                    let mut info = json!({
                        "desc": e.get("desc").cloned().unwrap_or(Value::Null),
                        "timestamp": e.get("timestamp").and_then(Value::as_u64).unwrap_or(0),
                        "active": e.get("active").and_then(Value::as_bool).unwrap_or(false),
                        "internal": e.get("internal").and_then(Value::as_bool).unwrap_or(false),
                    });
                    if let Some(desc) = e["desc"].as_str().filter(|d| d.contains("/*"))
                        && let Ok(imported) = DescriptorRange::from_entry(e)
                    {
                        let watched = engs.iter().find_map(|eng| {
                            if eng.external() == desc {
                                Some(eng.ranges()[0])
                            } else if eng.change() == desc {
                                Some(eng.ranges()[1])
                            } else {
                                None
                            }
                        });
                        let range = watched.map_or(imported, |r| r.union(imported));
                        info["range"] = range.to_json();
                        info["next"] = json!(range.start);
                    }
                    info
                })
                .collect();
            Ok(json!({"wallet_name": w, "descriptors": descs}))
        }
        "importdescriptors" => {
            let w = require_wallet(state, wallet)?;
            let entries = params
                .get(0)
                .and_then(Value::as_array)
                .ok_or_else(|| RpcError::new(-8, "Expected an array of descriptor requests"))?;
            let mut valid = Vec::new();
            let mut results = Vec::with_capacity(entries.len());
            for entry in entries {
                match validate_import(entry, state.network_kind) {
                    Ok(()) => {
                        valid.push(entry.clone());
                        let warning = if entry["desc"]
                            .as_str()
                            .is_some_and(|d| d.starts_with("addr("))
                        {
                            "Stored as an auxiliary Sparrow address. Standalone address scanning is unsupported."
                        } else {
                            "Descriptor stored. Scanning starts when its matching receive/change descriptor is imported."
                        };
                        results.push(json!({"success": true, "warnings": [warning]}));
                    }
                    Err(e) => results.push(
                        json!({"success": false, "error": {"code": e.code, "message": e.message}}),
                    ),
                }
            }
            if !valid.is_empty() {
                state
                    .import_descriptors(w, valid)
                    .map_err(|e| RpcError::new(-4, format!("Could not save descriptors: {e}")))?;
            }
            // Include descriptors saved by earlier calls. Sparrow can import receive
            // and change separately, or widen only one side of an existing pair.
            let mut scanned_pair = false;
            for pair in descriptor_pairs(&state.descriptors(w)) {
                let affected: Vec<_> = entries
                    .iter()
                    .enumerate()
                    .filter(|(i, e)| {
                        results[*i]["success"] == true
                            && pair.iter().any(|p| crate::state::same_import_branch(p, e))
                    })
                    .map(|(i, _)| i)
                    .collect();
                if affected.is_empty() {
                    continue;
                }
                let status = match maybe_start_engine(state, &pair).await {
                    Ok(()) => {
                        scanned_pair = true;
                        json!({"success": true})
                    }
                    Err(e) => {
                        json!({"success": false, "error": {"code": e.code, "message": e.message}})
                    }
                };
                for i in affected {
                    results[i] = status.clone();
                }
            }
            // Sparrow sends inactive addr() metadata with the ranged account.
            // Keep the standalone warning unless an account opened in this batch.
            if scanned_pair {
                for (entry, result) in entries.iter().zip(&mut results) {
                    if result["success"] == true
                        && entry["desc"]
                            .as_str()
                            .is_some_and(|d| d.starts_with("addr("))
                    {
                        *result = json!({"success": true});
                    }
                }
            }
            Ok(Value::Array(results))
        }

        // --- sync / history (aggregated across all engines) ---
        "listsinceblock" => {
            require_wallet(state, wallet)?;
            let engs = engines(state).await;
            if engs.is_empty() {
                let (_, hash) = reported_tip(state, &engs).await;
                return Ok(json!({"transactions": [], "removed": [], "lastblock": hash}));
            }
            let mut txs = Vec::new();
            let lastblock = reported_tip(state, &engs).await.1.to_string();
            for e in &engs {
                let wallet_txs = e.transactions().await;
                let indexes = block_indexes(&wallet_txs);
                for t in wallet_txs.iter().filter(|t| core_lists(t)) {
                    txs.push(tx_json(t, indexes.get(&t.txid).copied()));
                }
            }
            Ok(json!({"transactions": txs, "removed": [], "lastblock": lastblock}))
        }
        "gettransaction" => {
            require_wallet(state, wallet)?;
            let txid = Txid::from_str(param_str(params, 0))
                .map_err(|_| RpcError::new(-5, "Invalid or non-wallet transaction id"))?;
            for e in engines(state).await {
                let entries = e.transaction(txid).await;
                if let Some(first) = entries.first() {
                    // Net amount to the wallet: the change's send/receive entries cancel,
                    // leaving the external payment (or the received total for a receive).
                    let amount: f64 = entries.iter().map(|t| t.amount_btc).sum();
                    let fee = entries.iter().find_map(|t| t.fee_btc);
                    let details: Vec<Value> = entries
                        .iter()
                        .filter(|t| core_lists(t))
                        .map(|t| {
                            let mut d = json!({
                                "category": t.category,
                                "amount": btc(t.amount_btc),
                                "vout": t.vout,
                            });
                            if let Some(address) = &t.address {
                                d["address"] = json!(address);
                            }
                            if !t.parent_descs.is_empty() {
                                d["parent_descs"] = json!(t.parent_descs);
                            }
                            d
                        })
                        .collect();
                    let mut v = json!({
                        "amount": btc(amount),
                        "confirmations": first.confirmations,
                        "txid": txid.to_string(),
                        "blockhash": first.blockhash.map(|h| h.to_string()),
                        "blockheight": first.height,
                        "details": details,
                        "hex": first.hex,
                        "walletconflicts": txids(&first.walletconflicts),
                        "mempoolconflicts": txids(&first.mempoolconflicts),
                    });
                    if let Some(trusted) = first.trusted {
                        v["trusted"] = json!(trusted);
                    }
                    if let Some(f) = fee {
                        v["fee"] = json!(f);
                    }
                    if first.height.is_some()
                        && let Some(index) = block_indexes(&e.transactions().await).get(&txid)
                    {
                        v["blockindex"] = json!(index);
                    }
                    let time = block_time(state, first.height).await;
                    v["time"] = json!(time);
                    v["timereceived"] = json!(time);
                    if first.height.is_some() {
                        v["blocktime"] = json!(time);
                    }
                    // [txid, include_watchonly, verbose]
                    if params.get(2).and_then(Value::as_bool).unwrap_or(false) {
                        v["decoded"] = decoded_tx(&first.hex).unwrap_or(Value::Null);
                    }
                    return Ok(v);
                }
            }
            Err(RpcError::new(-5, "Invalid or non-wallet transaction id"))
        }

        // --- mempool / fees (C3: unconfirmed txs tracked via Kyoto gossip) ---
        "getcorefees" => Ok(state.core_fees.info().await),
        "setcorefees" => {
            let config = params
                .get(0)
                .ok_or_else(|| RpcError::new(-8, "Expected settings or null to disable"))?;
            let settings = serde_json::from_value(config.clone()).map_err(|_| {
                RpcError::new(
                    -8,
                    "Expected a loopback IP:port and an optional cookie path",
                )
            })?;
            state
                .core_fees
                .configure(settings)
                .await
                .map_err(|e| RpcError::new(-8, e))?;
            Ok(state.core_fees.info().await)
        }
        "estimatesmartfee" => {
            let (target, mode) = crate::core_fees::estimate_params(params)
                .map_err(|message| RpcError::new(-8, message))?;
            Ok(state.core_fees.estimate(target, mode).await)
        }
        "getmempoolinfo" => {
            let mut size = 0u64;
            for e in engines(state).await {
                size += e.unconfirmed_txids().await.len() as u64;
            }
            Ok(json!({
                "loaded": true, "size": size, "bytes": 0, "usage": 0, "maxmempool": 300000000,
                "mempoolminfee": 0.00001000, "minrelaytxfee": 0.00001000,
                "incrementalrelayfee": 0.00001000, "unbroadcastcount": 0, "fullrbf": true,
            }))
        }
        "getrawmempool" => {
            // [verbose]: like Core, an object of entries by txid instead of a list of txids.
            let verbose = params.get(0).and_then(Value::as_bool).unwrap_or(false);
            let mut ids: Vec<Txid> = Vec::new();
            let mut entries = serde_json::Map::new();
            for e in engines(state).await {
                for txid in e.unconfirmed_txids().await {
                    if ids.contains(&txid) {
                        continue;
                    }
                    ids.push(txid);
                    if verbose && let Some(m) = e.mempool_entry(txid).await {
                        entries.insert(txid.to_string(), mempool_entry_json(txid, &m));
                    }
                }
            }
            if verbose {
                Ok(Value::Object(entries))
            } else {
                Ok(json!(ids.iter().map(|t| t.to_string()).collect::<Vec<_>>()))
            }
        }
        // Like Core without -txindex: only the wallet's transactions (and those in its mempool).
        "getrawtransaction" => {
            let txid = Txid::from_str(param_str(params, 0))
                .map_err(|_| RpcError::new(-8, "parameter 1 must be hexadecimal string"))?;
            let verbose = match params.get(1) {
                Some(Value::Bool(b)) => *b,
                Some(Value::Number(n)) => n.as_u64().is_some_and(|n| n > 0),
                _ => false,
            };
            for e in engines(state).await {
                let entries = e.transaction(txid).await;
                // A replaced tx is out of the mempool: Core without txindex has no raw tx for it.
                let Some(first) = entries.first().filter(|t| !t.replaced) else {
                    continue;
                };
                if !verbose {
                    return Ok(json!(first.hex));
                }
                let mut v = decoded_tx(&first.hex).unwrap_or_else(|| json!({}));
                let time = block_time(state, first.height).await;
                v["hex"] = json!(first.hex);
                v["confirmations"] = json!(first.confirmations.max(0));
                v["time"] = json!(time);
                if let Some(hash) = first.blockhash {
                    v["blockhash"] = json!(hash.to_string());
                    v["blocktime"] = json!(time);
                }
                return Ok(v);
            }
            Err(RpcError::new(
                -5,
                "No such mempool or blockchain transaction. Use gettransaction for wallet transactions.",
            ))
        }
        "getmempoolentry" => {
            let txid = Txid::from_str(param_str(params, 0))
                .map_err(|_| RpcError::new(-8, "parameter 1 must be hexadecimal string"))?;
            let mut found = None;
            for e in engines(state).await {
                if let Some(m) = e.mempool_entry(txid).await {
                    found = Some(m);
                    break;
                }
            }
            match found {
                Some(m) => Ok(mempool_entry_json(txid, &m)),
                None => Err(RpcError::new(-5, "Transaction not in mempool")),
            }
        }

        // --- broadcast ---
        "sendrawtransaction" => {
            crate::activity::broadcast(
                state,
                param_str(params, 0),
                crate::activity::Origin::CoreRpc,
            )
            .await
        }

        other => Err(RpcError::new(-32601, format!("Method not found: {other}"))),
    }
}

pub(crate) async fn broadcast_signed(state: &AppState, tx: Transaction) -> Result<Value, RpcError> {
    // A transaction that goes through Tor never goes without it: say why it did not go.
    if let Some(tor) = state.tor.as_ref().or(state.tx_tor.as_ref()) {
        match tor.status() {
            crate::tor::Status::Starting(done) => {
                return Err(RpcError::new(
                    -25,
                    format!(
                        "Tor aún está arrancando ({} %): la transacción no ha salido. Vuelve a enviarla en un momento.",
                        (done * 100.0).round()
                    ),
                ));
            }
            crate::tor::Status::Failed(e) => {
                return Err(RpcError::new(
                    -25,
                    format!(
                        "Tor no ha podido arrancar ({e}): la transacción no ha salido. Revisa la conexión y reinicia Nido."
                    ),
                ));
            }
            crate::tor::Status::Ready => {}
        }
    }
    let engs = engines(state).await;
    // Only an engine's node talks to peers: without one the tx would go nowhere, so
    // say so (Core's -9, not connected) rather than return a txid that was never sent.
    let Some(e) = engs.first() else {
        return Err(RpcError::new(
            -9,
            "Nido no está conectado a la red: importa una wallet para arrancar el motor antes de enviar",
        ));
    };
    let txid = e
        .broadcast(tx.clone())
        .await
        .map_err(|e| RpcError::new(-25, format!("broadcast failed: {e}")))?;
    // Track our own send as unconfirmed so getmempoolentry sees it at once;
    // each engine keeps it only if it is relevant to that wallet.
    for eng in &engs {
        eng.track_unconfirmed(tx.clone()).await;
    }
    state.scanner.observe_transaction(tx);
    Ok(json!(txid.to_string()))
}

/// Share of the chain's history covered by a tip mined at `tip_time`, from 0 to 1:
/// how far it is from genesis towards `now` (unix seconds).
fn chain_progress(tip_time: u32, genesis_time: u32, now: u64) -> f64 {
    let span = now.saturating_sub(genesis_time as u64);
    if span == 0 {
        return 1.0;
    }
    (tip_time.saturating_sub(genesis_time) as f64 / span as f64).min(1.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AppState;
    use std::net::SocketAddr;

    #[test]
    fn chain_progress_is_the_share_of_time_since_genesis() {
        assert_eq!(chain_progress(1_000, 1_000, 2_000), 0.0);
        assert_eq!(chain_progress(1_500, 1_000, 2_000), 0.5);
        assert_eq!(chain_progress(2_000, 1_000, 2_000), 1.0);
        // A tip ahead of the local clock, or no time since genesis, is complete.
        assert_eq!(chain_progress(2_500, 1_000, 2_000), 1.0);
        assert_eq!(chain_progress(1_000, 1_000, 1_000), 1.0);
    }

    #[test]
    fn birthday_takes_the_earliest_timestamp_over_now() {
        assert_eq!(
            birthday(&[json!({"timestamp": "now"})]),
            Some(Birthday::Now)
        );
        assert_eq!(
            birthday(&[
                json!({"timestamp": "now"}),
                json!({"timestamp": 1739948014})
            ]),
            Some(Birthday::At(1739948014))
        );
        assert_eq!(
            birthday(&[
                json!({"timestamp": 1800000000}),
                json!({"timestamp": 1739948014})
            ]),
            Some(Birthday::At(1739948014))
        );
        assert_eq!(birthday(&[json!({"timestamp": 0})]), Some(Birthday::At(0)));
        assert_eq!(birthday(&[json!({"desc": "x"})]), None);
    }

    #[tokio::test]
    async fn a_saved_peer_can_be_edited_and_preferred_without_becoming_exclusive() {
        let dir = vault_dir("saved-peers");
        let mut server = state();
        server.node_settings_dir = Some(dir.clone());
        let first = json!({"host": "bitcoin.local", "port": 18444});
        let second = json!({"host": "bitcoin.local", "port": 28444});
        let server = &server;
        let call = |method, args| async move { dispatch(server, None, method, &args).await };
        call("editnodebook", json!([first, "add"])).await.unwrap();
        call("editnodebook", json!([second, "replace", first]))
            .await
            .unwrap();
        let info = call("getappinfo", json!([])).await.unwrap();
        assert_eq!(info["saved_nodes"], json!([second]));
        assert!(!server.restart.load(std::sync::atomic::Ordering::SeqCst));
        let result = call("setownnode", json!([second, "preferred"]))
            .await
            .unwrap();
        assert_eq!(result["restarting"], true);
        let saved = crate::own_node::load(&dir).unwrap();
        assert!(saved.exclusive.is_none());
        assert_eq!(saved.preferred.unwrap().port, 28444);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn state() -> AppState {
        AppState::new("regtest", "u", "p", vec![], None, None, None)
    }

    /// A regtest Nido whose header chain holds `n` headers above genesis, in `sync`.
    fn with_headers(
        n: u32,
        sync: SyncState,
    ) -> (
        AppState,
        Vec<bip157::chain::IndexedHeader>,
        tokio::sync::watch::Sender<SyncState>,
    ) {
        let genesis = genesis_block(Network::Regtest).block_hash();
        let chain = crate::header_store::test_chain(genesis, 1, n, 1);
        let (headers, tx) = crate::headers::HeaderChain::for_test(Network::Regtest, &chain, sync);
        let mut s = state();
        s.headers = Some(headers);
        (s, chain, tx)
    }

    async fn rpc_err(s: &AppState, method: &str, params: Value) -> (i64, String) {
        let e = dispatch(s, None, method, &params).await.unwrap_err();
        (e.code, e.message)
    }

    #[tokio::test]
    async fn without_peers_getblockchaininfo_does_not_claim_a_finished_sync() {
        let genesis = genesis_block(Network::Regtest).block_hash().to_string();
        let (offline, _, _tx) = with_headers(0, SyncState::Offline);
        for s in [&offline, &state()] {
            let info = dispatch(s, None, "getblockchaininfo", &json!([]))
                .await
                .unwrap();
            assert_eq!(info["blocks"], json!(0));
            assert_eq!(info["bestblockhash"], json!(genesis));
            assert_eq!(info["initialblockdownload"], json!(true));
            assert_eq!(info["verificationprogress"], json!(0.0));
            assert_eq!(info["header_status"], json!("offline"));
        }
    }

    #[tokio::test]
    async fn a_header_chain_left_behind_says_so() {
        // Mainnet at genesis, marked synced: a tip years old is not a finished sync.
        let (headers, _tx) =
            crate::headers::HeaderChain::for_test(Network::Bitcoin, &[], SyncState::Synced);
        let mut s = AppState::new("mainnet", "u", "p", vec![], None, None, None);
        s.headers = Some(headers);
        let info = dispatch(&s, None, "getblockchaininfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["header_status"], json!("stale"));
        assert_eq!(
            info["initialblockdownload"],
            json!(true),
            "older than a day, as Core"
        );
        assert!(info["verificationprogress"].as_f64().unwrap() < 0.01);
    }

    #[tokio::test]
    async fn a_synced_header_chain_still_reports_a_finished_sync() {
        let (s, chain, _tx) = with_headers(5, SyncState::Synced);
        let info = dispatch(&s, None, "getblockchaininfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["blocks"], json!(5));
        assert_eq!(info["headers"], json!(5));
        assert_eq!(
            info["bestblockhash"],
            json!(chain[4].header.block_hash().to_string())
        );
        assert_eq!(info["initialblockdownload"], json!(false));
        assert_eq!(info["verificationprogress"], json!(1.0));
        assert_eq!(info["header_status"], json!("synced"));
        assert_eq!(info["warnings"], json!([]));
    }

    #[tokio::test]
    async fn block_queries_answer_core_errors_for_blocks_nido_does_not_know() {
        let s = state();
        let out = |m: &str| (-8, m.to_string());
        assert_eq!(
            rpc_err(&s, "getblockhash", json!([1])).await,
            out("Block height out of range")
        );
        assert_eq!(
            rpc_err(&s, "getblockhash", json!([-1])).await,
            out("Block height out of range")
        );
        assert_eq!(rpc_err(&s, "getblockhash", json!(["1"])).await.0, -3);
        let unknown = "01".repeat(32);
        assert_eq!(
            rpc_err(&s, "getblockheader", json!([unknown])).await,
            (-5, "Block not found".to_string())
        );
        assert_eq!(
            rpc_err(&s, "getblockheader", json!([unknown, false])).await,
            (-5, "Block not found".to_string())
        );
        assert_eq!(
            rpc_err(&s, "getblockheader", json!(["bad"])).await,
            out("blockhash must be of length 64 (not 3, for 'bad')")
        );
        let not_hex = "zz".repeat(32);
        assert_eq!(
            rpc_err(&s, "getblockheader", json!([not_hex])).await,
            out(&format!(
                "blockhash must be hexadecimal string (not '{not_hex}')"
            ))
        );
        assert_eq!(
            rpc_err(&s, "getblockstats", json!([1])).await,
            out("Target block height 1 after current tip 0")
        );
        assert_eq!(
            rpc_err(&s, "getblockstats", json!([-1])).await,
            out("Target block height -1 is negative")
        );
        assert_eq!(
            rpc_err(&s, "getblockstats", json!([unknown])).await,
            (-5, "Block not found".to_string())
        );
        // What Sparrow asks for (every statistic) needs the block's transactions, which a
        // light client does not have: a pruned Core says the same, and Sparrow skips it.
        let pruned = (-1, "Block not available (pruned data)".to_string());
        assert_eq!(rpc_err(&s, "getblockstats", json!([0])).await, pruned);
        assert_eq!(
            rpc_err(&s, "getblockstats", json!([0, ["height", "avgfeerate"]])).await,
            pruned
        );
    }

    #[tokio::test]
    async fn the_genesis_block_is_the_selected_network_s() {
        for name in ["mainnet", "signet", "testnet4", "regtest"] {
            let s = AppState::new(name, "u", "p", vec![], None, None, None);
            let genesis = genesis_block(s.network_kind);
            let hash = genesis.block_hash().to_string();
            assert_eq!(
                dispatch(&s, None, "getblockhash", &json!([0]))
                    .await
                    .unwrap(),
                json!(hash),
                "{name}"
            );
            let h = dispatch(&s, None, "getblockheader", &json!([hash]))
                .await
                .unwrap();
            assert_eq!(
                (
                    h["height"].clone(),
                    h["time"].clone(),
                    h["confirmations"].clone()
                ),
                (json!(0), json!(genesis.header.time), json!(1)),
                "{name}"
            );
            assert_eq!(h["hash"], json!(hash));
            assert!(
                h.get("previousblockhash").is_none(),
                "Core leaves it out at genesis"
            );
            assert_eq!(
                dispatch(&s, None, "getblockheader", &json!([hash, false]))
                    .await
                    .unwrap(),
                json!(consensus::encode::serialize_hex(&genesis.header))
            );
            let stats = dispatch(
                &s,
                None,
                "getblockstats",
                &json!([0, ["height", "blockhash", "time", "mediantime"]]),
            )
            .await
            .unwrap();
            assert_eq!(
                stats,
                json!({"height": 0, "blockhash": hash, "time": genesis.header.time, "mediantime": genesis.header.time})
            );
        }
    }

    #[tokio::test]
    async fn block_queries_sparrow_sends_still_answer_from_the_header_chain() {
        let (s, chain, _tx) = with_headers(5, SyncState::Synced);
        let hash = |h: u32| chain[h as usize - 1].header.block_hash().to_string();
        // As in captures/cormorant.jsonl: getblockhash [h], getblockheader [hash] and [hash, false].
        assert_eq!(
            dispatch(&s, None, "getblockhash", &json!([3]))
                .await
                .unwrap(),
            json!(hash(3))
        );
        assert_eq!(
            dispatch(&s, None, "getblockhash", &json!([5]))
                .await
                .unwrap(),
            json!(hash(5))
        );
        assert_eq!(
            rpc_err(&s, "getblockhash", json!([6])).await,
            (-8, "Block height out of range".to_string())
        );
        let h = dispatch(&s, None, "getblockheader", &json!([hash(3)]))
            .await
            .unwrap();
        let header = chain[2].header;
        assert_eq!(h["hash"], json!(hash(3)));
        assert_eq!(h["height"], json!(3));
        assert_eq!(h["confirmations"], json!(3));
        assert_eq!(h["previousblockhash"], json!(hash(2)));
        assert_eq!(h["nextblockhash"], json!(hash(4)));
        assert_eq!(h["time"], json!(header.time));
        assert_eq!(
            h["mediantime"],
            json!(chain[1].header.time),
            "median of genesis and blocks 1-3"
        );
        assert_eq!(h["merkleroot"], json!(header.merkle_root.to_string()));
        assert_eq!(h["bits"], json!("207fffff"));
        assert!(h.get("nextblockhash").is_some());
        let tip = dispatch(&s, None, "getblockheader", &json!([hash(5)]))
            .await
            .unwrap();
        assert!(tip.get("nextblockhash").is_none());
        assert_eq!(tip["confirmations"], json!(1));
        assert_eq!(
            dispatch(&s, None, "getblockheader", &json!([hash(3), false]))
                .await
                .unwrap(),
            json!(consensus::encode::serialize_hex(&header))
        );
        let stats = dispatch(
            &s,
            None,
            "getblockstats",
            &json!([hash(4), ["blockhash", "height", "time"]]),
        )
        .await
        .unwrap();
        assert_eq!(
            stats,
            json!({"height": 4, "blockhash": hash(4), "time": chain[3].header.time})
        );
        assert_eq!(
            rpc_err(&s, "getblockstats", json!([6])).await,
            (-8, "Target block height 6 after current tip 5".to_string())
        );
    }

    // External-only descriptors: maybe_start_engine won't start a real sync (needs
    // external+change), so these tests touch no network.
    fn ext_only() -> Value {
        json!([[{"desc":"wpkh(tpubDDMzuftV5wjCfAa9hgkVbqMDeFNiaqF2XGEdMkSak6Cis2PtB6Dsuz9LmzcixXgm7bDaeazF1t6SVaLQb2aeNVr9ZzHe1yRt9e4SLojDu4G/0/*)","active":true,"internal":false,"timestamp":0,"range":1000}]])
    }

    #[tokio::test]
    async fn wallet_scoped_methods_need_the_wallet() {
        let s = state();
        let e = dispatch(&s, Some("cormorant"), "listsinceblock", &json!([]))
            .await
            .unwrap_err();
        assert_eq!(e.code, -18);
        dispatch(&s, Some("cormorant"), "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        let r = dispatch(
            &s,
            Some("cormorant"),
            "listsinceblock",
            &json!([null, 1, true, true, true]),
        )
        .await
        .unwrap();
        assert!(r.get("transactions").is_some());
    }

    #[tokio::test]
    async fn sendrawtransaction_without_an_engine_fails_instead_of_faking_a_txid() {
        let tx = &bdk_wallet::bitcoin::constants::genesis_block(Network::Regtest).txdata[0];
        let hex = consensus::encode::serialize_hex(tx);
        let e = dispatch(&state(), None, "sendrawtransaction", &json!([hex]))
            .await
            .unwrap_err();
        assert_eq!(e.code, -9);
        assert!(e.message.contains("importa una wallet"), "{}", e.message);
    }

    #[tokio::test]
    async fn sendrawtransaction_rejects_bad_hex_without_an_engine() {
        let e = dispatch(&state(), None, "sendrawtransaction", &json!(["zz"]))
            .await
            .unwrap_err();
        assert_eq!(e.code, -22);
    }

    #[tokio::test]
    async fn loadwallet_missing_is_minus18() {
        let e = dispatch(
            &state(),
            Some("cormorant"),
            "loadwallet",
            &json!(["cormorant", true]),
        )
        .await
        .unwrap_err();
        assert_eq!(e.code, -18);
    }

    #[tokio::test]
    async fn listdescriptors_range_is_an_array() {
        let s = state();
        dispatch(&s, Some("cormorant"), "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        dispatch(&s, Some("cormorant"), "importdescriptors", &ext_only())
            .await
            .unwrap();
        let r = dispatch(&s, Some("cormorant"), "listdescriptors", &json!([false]))
            .await
            .unwrap();
        assert!(
            r["descriptors"][0]["range"].is_array(),
            "range debe ser array"
        );
    }

    fn ext_only_with(desc: &str, ts: Value) -> Value {
        json!([[{"desc": desc, "active":true, "internal":false, "timestamp": ts, "range":1000}]])
    }

    const DESC_A: &str = "wpkh(tpubDDMzuftV5wjCfAa9hgkVbqMDeFNiaqF2XGEdMkSak6Cis2PtB6Dsuz9LmzcixXgm7bDaeazF1t6SVaLQb2aeNVr9ZzHe1yRt9e4SLojDu4G/0/*)";
    const DESC_B: &str = "wpkh(tpubDCkwqDKE5SnauJCXvZUUWYATRi6q2JFs3kTobbVdTFpEh2v5GaUWyf1uPAmHnDMG3jYQ3JCPgbwzAvqYj7BHaDChRVF4nq6wqk14P92LpPo/0/*)";

    #[test]
    fn the_core_wallet_and_its_descriptors_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("nido-core-wallets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let entries = vec![
            json!({"desc": "wpkh(X/0/*)#aaaa", "active": true, "internal": false, "timestamp": 5, "range": 1000}),
            json!({"desc": "wpkh(X/1/*)#bbbb", "active": false, "internal": true, "timestamp": 5, "range": 1000}),
        ];
        let before = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        before.create_wallet("cormorant").unwrap();
        before
            .import_descriptors("cormorant", entries.clone())
            .unwrap();
        drop(before);

        let after = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        assert!(
            !after.wallet_exists("cormorant"),
            "only restored on startup"
        );
        assert_eq!(
            after.restore_wallets(),
            vec![("cormorant".to_string(), entries.clone())]
        );
        assert!(after.wallet_exists("cormorant"));
        assert_eq!(after.descriptors("cormorant"), entries);
        std::fs::remove_dir_all(&dir).unwrap();

        // Without a data dir nothing is saved or restored.
        let memory = AppState::new("regtest", "u", "p", vec![], None, None, None);
        memory.create_wallet("cormorant").unwrap();
        assert!(memory.restore_wallets().is_empty());
    }

    /// External and change descriptors of account `n` of `seed`, as Sparrow imports them.
    fn account(seed: u8, n: u32, ts: Value) -> Vec<Value> {
        use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
        let secp = bdk_wallet::bitcoin::secp256k1::Secp256k1::new();
        let master = Xpriv::new_master(Network::Testnet, &[seed; 32]).unwrap();
        let path = DerivationPath::from_str(&format!("m/84'/1'/{n}'")).unwrap();
        let xpub = Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).unwrap());
        vec![
            json!({"desc": format!("wpkh({xpub}/0/*)"), "active": true, "internal": false, "timestamp": ts, "range": 1000}),
            json!({"desc": format!("wpkh({xpub}/1/*)"), "active": true, "internal": true, "timestamp": ts, "range": 1000}),
        ]
    }

    /// The script at `index` of a ranged descriptor.
    fn script_at(desc: &Value, index: u32) -> bdk_wallet::bitcoin::ScriptBuf {
        let desc = desc.as_str().unwrap().to_string();
        let w = bdk_wallet::Wallet::create_single(desc)
            .network(Network::Regtest)
            .create_wallet_no_persist()
            .unwrap();
        w.peek_address(bdk_wallet::KeychainKind::External, index)
            .script_pubkey()
    }

    #[tokio::test]
    async fn the_range_sparrow_asks_for_is_scanned_with_its_end_included() {
        let s = state();
        dispatch(&s, None, "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        let mut pair = account(7, 0, json!(0));
        pair[0]["range"] = json!(1500);
        pair[1]["range"] = json!([0, 1000]);
        dispatch(&s, Some("cormorant"), "importdescriptors", &json!([pair]))
            .await
            .unwrap();
        let engine = engines(&s).await[0].clone();
        let scripts = engine.scan().await.scripts().clone();
        for i in [0, 1000, 1500] {
            assert!(
                scripts.contains(&script_at(&pair[0]["desc"], i)),
                "receive {i}"
            );
        }
        assert!(
            !scripts.contains(&script_at(&pair[0]["desc"], 1501)),
            "nothing past its end"
        );
        assert!(
            scripts.contains(&script_at(&pair[1]["desc"], 1000)),
            "change 1000, as Core's [0,1000]"
        );
        assert!(!scripts.contains(&script_at(&pair[1]["desc"], 1001)));
        // Once synced, later blocks are checked against the same addresses.
        engine.resume_from_tip().await;
        let scripts = engine.scan().await.scripts().clone();
        assert!(
            scripts.contains(&script_at(&pair[0]["desc"], 1500)),
            "still watched once synced"
        );
        assert!(scripts.contains(&script_at(&pair[1]["desc"], 1000)));
        // And listdescriptors says so, as Core: [start, end], end included.
        let list = dispatch(&s, Some("cormorant"), "listdescriptors", &json!([false]))
            .await
            .unwrap();
        assert_eq!(list["descriptors"][0]["range"], json!([0, 1500]));
        assert_eq!(list["descriptors"][1]["range"], json!([0, 1000]));
    }

    #[tokio::test]
    async fn every_import_sparrow_sent_is_accepted_whole() {
        // Taken from captures/cormorant*.jsonl: single key with an addr() entry, taproot,
        // and a sortedmulti multisig whose change keys come in another order.
        let imports: Vec<Value> =
            serde_json::from_str(include_str!("fixtures/sparrow-imports.json")).unwrap();
        assert_eq!(imports.len(), 5);
        for import in imports {
            let s = state();
            dispatch(&s, None, "createwallet", &json!(["cormorant"]))
                .await
                .unwrap();
            let r = dispatch(&s, Some("cormorant"), "importdescriptors", &json!([import]))
                .await
                .unwrap();
            let n = import.as_array().unwrap().len();
            assert_eq!(
                r,
                Value::Array(vec![json!({"success": true}); n]),
                "{import}"
            );
            assert_eq!(s.descriptors("cormorant").len(), n, "all of them kept");
            assert_eq!(engines(&s).await.len(), 1, "its wallet scans: {import}");
        }
    }

    #[tokio::test]
    async fn an_import_answers_for_each_entry_and_keeps_only_those_nido_can_open() {
        use bdk_wallet::bitcoin::bip32::Xpriv;
        let s = state();
        dispatch(&s, None, "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        let pair = account(7, 0, json!(0));
        let entry = |desc: String| json!({"desc": desc, "active": true, "internal": false, "timestamp": 0, "range": 1000});
        let mut wrong_range = account(8, 0, json!(0))[0].clone();
        wrong_range["range"] = json!([18, 10]);
        let private = Xpriv::new_master(Network::Testnet, &[9; 32]).unwrap();
        let mainnet = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
        let batch = json!([[
            pair[0],
            entry("wpkh(tpubnot-a-key/0/*)".to_string()),
            wrong_range,
            entry(format!("wpkh({private}/0/*)")),
            entry(format!("wpkh({mainnet}/0/*)")),
            json!({"desc": "addr(bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq)", "timestamp": 0, "internal": true}),
            json!({"desc": "wpkh(tpubnot-a-key/0/*)", "timestamp": "yesterday"}),
            pair[1],
        ]]);
        let r = dispatch(&s, Some("cormorant"), "importdescriptors", &batch)
            .await
            .unwrap();
        let codes: Vec<Value> = r
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["error"]["code"].clone())
            .collect();
        let ok: Vec<Value> = r
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["success"].clone())
            .collect();
        assert_eq!(
            ok,
            vec![
                json!(true),
                json!(false),
                json!(false),
                json!(false),
                json!(false),
                json!(false),
                json!(false),
                json!(true)
            ],
            "{r}"
        );
        assert_eq!(
            codes,
            vec![
                Value::Null,
                json!(-5),
                json!(-8),
                json!(-4),
                json!(-5),
                json!(-5),
                json!(-3),
                Value::Null
            ],
            "{r}"
        );
        assert!(
            r[2]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("begin after end"),
            "{r}"
        );
        // Only the good ones are kept, and their wallet scans.
        assert_eq!(s.descriptors("cormorant"), pair);
        assert_eq!(engines(&s).await.len(), 1);
        // A secret key is not repeated back.
        assert!(!r.to_string().contains(&private.to_string()));
    }

    #[tokio::test]
    async fn a_range_given_as_start_and_end_is_reported_as_given() {
        let s = state();
        dispatch(&s, None, "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        let mut pair = account(7, 0, json!(0));
        pair[0]["range"] = json!([0, 4000]);
        dispatch(&s, Some("cormorant"), "importdescriptors", &json!([pair]))
            .await
            .unwrap();
        let list = dispatch(&s, Some("cormorant"), "listdescriptors", &json!([false]))
            .await
            .unwrap();
        assert_eq!(
            list["descriptors"][0]["range"],
            json!([0, 4000]),
            "Whirlpool postmix"
        );
        assert_eq!(list["descriptors"][1]["range"], json!([0, 1000]));
        let scripts = engines(&s).await[0].scan().await.scripts().clone();
        assert!(scripts.contains(&script_at(&pair[0]["desc"], 4000)));
    }

    #[tokio::test]
    async fn a_wider_range_scans_the_wallet_again_from_its_start_and_a_narrower_one_keeps_it() {
        let dir = vault_dir("rango-mayor");
        let mut s = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        let start = HashCheckpoint::new(
            393,
            <BlockHash as bdk_wallet::bitcoin::hashes::Hash>::hash(b"start"),
        );
        s.birthday = Some((393, start.hash.to_string()));
        dispatch(&s, None, "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        let mut pair = account(7, 0, json!("now"));
        dispatch(&s, Some("cormorant"), "importdescriptors", &json!([pair]))
            .await
            .unwrap();
        let first = engines(&s).await[0].clone();
        first.resume_from_tip().await;
        first
            .apply_update(bdk_wallet::Update::default())
            .await
            .unwrap();
        assert!(!first.is_recovering());

        pair[0]["range"] = json!(1500);
        dispatch(&s, Some("cormorant"), "importdescriptors", &json!([pair]))
            .await
            .unwrap();
        let wider = engines(&s).await[0].clone();
        assert!(
            !Arc::ptr_eq(&first, &wider),
            "scanned again for the wider range"
        );
        assert!(wider.is_recovering());
        assert_eq!(
            (wider.start_height(), wider.scan_from()),
            (393, start),
            "from its own start"
        );
        assert!(
            wider
                .scan()
                .await
                .scripts()
                .contains(&script_at(&pair[0]["desc"], 1500))
        );

        // A narrower one later keeps the wallet, and what is watched.
        pair[0]["range"] = json!(1200);
        dispatch(&s, Some("cormorant"), "importdescriptors", &json!([pair]))
            .await
            .unwrap();
        assert!(
            Arc::ptr_eq(&wider, &engines(&s).await[0]),
            "not scanned again"
        );
        let list = dispatch(&s, Some("cormorant"), "listdescriptors", &json!([false]))
            .await
            .unwrap();
        assert_eq!(list["descriptors"][0]["range"], json!([0, 1500]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A data dir with what Nido 0.1.3 saved of a wallet imported with "now" at height 393
    /// of a regtest chain, synced up to 406 with a payment of 0.5 BTC: its meta has no ranges.
    /// The state opened on it takes "now" as the tip of then, 406, as with a header chain.
    fn nido_on_0_1_3_files(dir: &std::path::Path) -> AppState {
        let mut s = AppState::new(
            "regtest",
            "u",
            "p",
            vec![],
            None,
            Some(dir.to_path_buf()),
            None,
        );
        s.birthday = Some((
            406,
            "6788da7ac5196fcd870ec721a53e57e6121b712a94d78cdcad96ccf5c2e6c42c".to_string(),
        ));
        s
    }

    fn data_dir_of_0_1_3(name: &str) -> std::path::PathBuf {
        let dir = vault_dir(name);
        for (file, text) in [
            (
                "core-wallets.json",
                include_str!("fixtures/wallet-0.1.3/core-wallets.json"),
            ),
            (
                "ebcdc434e5bab150.json",
                include_str!("fixtures/wallet-0.1.3/ebcdc434e5bab150.json"),
            ),
            (
                "ebcdc434e5bab150.meta.json",
                include_str!("fixtures/wallet-0.1.3/ebcdc434e5bab150.meta.json"),
            ),
        ] {
            std::fs::write(dir.join(file), text).unwrap();
        }
        dir
    }

    #[tokio::test]
    async fn a_wallet_saved_by_0_1_3_comes_back_synced_without_scanning_again() {
        let dir = data_dir_of_0_1_3("de-0.1.3");
        let s = nido_on_0_1_3_files(&dir);
        restore_wallets(&s).await;
        let engine = engines(&s).await[0].clone();
        assert_eq!(engine.id(), "ebcdc434e5bab150");
        assert!(!engine.is_recovering(), "not scanned again");
        assert!(engine.take_resume().is_none());
        assert_eq!(engine.start_height(), 393);
        assert_eq!(
            engine.scan_from(),
            engine.near_tip().await,
            "it goes on from its tip"
        );
        assert_eq!(engine.balance_sat().await, 50_000_000);
        // 0.1.3 checked 1000 addresses of each keychain: that is what it is known to cover.
        assert_eq!(
            engine.ranges(),
            [DescriptorRange {
                start: 0,
                end: 1000
            }; 2]
        );
        let meta: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join("ebcdc434e5bab150.meta.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            meta["ranges"],
            json!({"external": [0, 1000], "internal": [0, 1000]}),
            "{meta}"
        );
        assert_eq!(meta["start_height"], json!(393));

        // Sparrow imports it again as it always does, with 1000: the same wallet goes on.
        let pair = s.descriptors("cormorant");
        let mut again = pair.clone();
        for e in &mut again {
            e["range"] = json!(1000);
        }
        dispatch(&s, Some("cormorant"), "importdescriptors", &json!([again]))
            .await
            .unwrap();
        assert!(
            Arc::ptr_eq(&engine, &engines(&s).await[0]),
            "not scanned again"
        );
        let list = dispatch(&s, Some("cormorant"), "listdescriptors", &json!([false]))
            .await
            .unwrap();
        assert_eq!(list["descriptors"][0]["range"], json!([0, 1000]));
        drop((engine, s));

        // Restarted, it is a wallet saved with its ranges, as any other.
        let s = nido_on_0_1_3_files(&dir);
        restore_wallets(&s).await;
        assert!(!engines(&s).await[0].is_recovering());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_wallet_saved_by_0_1_3_asked_for_more_addresses_is_scanned_from_its_start() {
        let dir = data_dir_of_0_1_3("de-0.1.3-mas");
        let s = nido_on_0_1_3_files(&dir);
        restore_wallets(&s).await;
        let mut pair = s.descriptors("cormorant");
        pair[0]["range"] = json!(1500);
        dispatch(&s, Some("cormorant"), "importdescriptors", &json!([pair]))
            .await
            .unwrap();
        let wider = engines(&s).await[0].clone();
        assert!(wider.is_recovering());
        let hash_393 =
            BlockHash::from_str("2ffc079aa72053cac548b8ac19a955ed1e5036871612784320e1bf40f6fed1c6")
                .unwrap();
        // From where it started, never from where its address type starts (genesis here).
        assert_eq!(wider.scan_from(), HashCheckpoint::new(393, hash_393));
        assert_eq!(wider.start_height(), 393);
        assert_eq!(wider.balance_sat().await, 50_000_000, "what it found stays");
        assert_eq!(
            wider.ranges(),
            [
                DescriptorRange {
                    start: 0,
                    end: 1500
                },
                DescriptorRange {
                    start: 0,
                    end: 1000
                }
            ]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_wider_range_for_one_keychain_alone_scans_its_wallet_again() {
        let s = state();
        dispatch(&s, None, "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        let mut pair = account(7, 0, json!(0));
        dispatch(&s, Some("cormorant"), "importdescriptors", &json!([pair]))
            .await
            .unwrap();
        let first = engines(&s).await[0].clone();
        pair[0]["range"] = json!([0, 1500]);
        let r = dispatch(
            &s,
            Some("cormorant"),
            "importdescriptors",
            &json!([[pair[0]]]),
        )
        .await
        .unwrap();
        assert_eq!(r, json!([{"success": true}]));
        let wider = engines(&s).await[0].clone();
        assert!(!Arc::ptr_eq(&first, &wider), "its wallet is scanned again");
        assert_eq!(
            wider.ranges(),
            [
                DescriptorRange {
                    start: 0,
                    end: 1500
                },
                DescriptorRange::DEFAULT
            ]
        );
        assert_eq!(engines(&s).await.len(), 1);
    }

    #[tokio::test]
    async fn the_range_comes_back_after_a_restart_without_scanning_again() {
        let dir = vault_dir("rango-reinicio");
        let s = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        dispatch(&s, None, "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        let mut pair = account(7, 0, json!(0));
        pair[0]["range"] = json!(1500);
        dispatch(&s, Some("cormorant"), "importdescriptors", &json!([pair]))
            .await
            .unwrap();
        let engine = engines(&s).await[0].clone();
        engine.resume_from_tip().await;
        engine
            .apply_update(bdk_wallet::Update::default())
            .await
            .unwrap();
        let meta: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join(format!("{}.meta.json", engine.id()))).unwrap(),
        )
        .unwrap();
        assert_eq!(
            meta["ranges"],
            json!({"external": [0, 1500], "internal": [0, 1000]}),
            "{meta}"
        );
        drop((engine, s));

        let again = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        restore_wallets(&again).await;
        let back = engines(&again).await[0].clone();
        assert!(!back.is_recovering(), "synced before: not scanned again");
        assert!(
            back.scan()
                .await
                .scripts()
                .contains(&script_at(&pair[0]["desc"], 1500))
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn import_reports_each_invalid_request_and_only_persists_valid_entries() {
        let dir = vault_dir("invalid-import");
        let s = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        s.create_wallet("cormorant").unwrap();
        let pair = account(7, 0, json!(0));
        let mut bad_range = pair[1].clone();
        bad_range["range"] = json!([18, 10]);
        let invalid = json!({"desc": "wpkh(invalid/1/*)", "internal": true, "timestamp": 0});
        let imported = dispatch(
            &s,
            Some("cormorant"),
            "importdescriptors",
            &json!([[pair[0], invalid, bad_range]]),
        )
        .await
        .unwrap();
        assert_eq!(imported[0]["success"], true);
        assert!(imported[0]["warnings"].is_array(), "waiting for change");
        assert_eq!(imported[1]["error"]["code"], -5);
        assert_eq!(imported[2]["error"]["code"], -8);
        assert_eq!(s.restore_wallets()[0].1, vec![pair[0].clone()]);
        let imported = dispatch(
            &s,
            Some("cormorant"),
            "importdescriptors",
            &json!([[pair[1]]]),
        )
        .await
        .unwrap();
        assert_eq!(imported, json!([{"success": true}]));
        assert_eq!(
            engines(&s).await.len(),
            1,
            "change can arrive in a separate call"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn reimporting_only_change_with_a_checksum_restarts_the_same_wallet() {
        let s = state();
        s.create_wallet("cormorant").unwrap();
        let mut pair = account(7, 0, json!(0));
        pair[0]["range"] = json!(4);
        pair[1]["range"] = json!(5);
        dispatch(&s, Some("cormorant"), "importdescriptors", &json!([pair]))
            .await
            .unwrap();
        let initial = engines(&s).await[0].clone();
        let mut change = pair[1].clone();
        let desc = initial.change();
        let checksum = bdk_wallet::descriptor::calc_checksum(desc).unwrap();
        change["desc"] = json!(format!("{desc}#{checksum}"));
        change["range"] = json!([2, 35]);
        let result = dispatch(
            &s,
            Some("cormorant"),
            "importdescriptors",
            &json!([[change]]),
        )
        .await
        .unwrap();
        assert_eq!(result, json!([{"success": true}]));
        assert_eq!(s.descriptors("cormorant").len(), 2);
        let active = engines(&s).await;
        assert_eq!(active.len(), 1);
        let wider = &active[0];
        assert!(!Arc::ptr_eq(&initial, wider));
        assert_eq!(wider.id(), initial.id());
        assert_eq!(wider.change(), desc);
        assert_eq!(wider.ranges()[0], initial.ranges()[0]);
        assert_eq!(wider.ranges()[1].to_json(), json!([0, 35]));
        assert!(
            wider
                .scan()
                .await
                .scripts()
                .contains(&script_at(&pair[1]["desc"], 35))
        );
    }

    #[tokio::test]
    async fn reimport_widens_one_keychain_without_shrinking_it_later() {
        let s = state();
        s.create_wallet("cormorant").unwrap();
        let mut pair = account(7, 0, json!(0));
        pair[0]["range"] = json!([2, 3]);
        pair[1]["range"] = json!(0);
        dispatch(&s, Some("cormorant"), "importdescriptors", &json!([pair]))
            .await
            .unwrap();
        let initial = engines(&s).await[0].clone();
        assert_eq!(initial.scan().await.scripts().len(), 3);
        pair[0]["range"] = json!([1, 5]);
        dispatch(
            &s,
            Some("cormorant"),
            "importdescriptors",
            &json!([[pair[0]]]),
        )
        .await
        .unwrap();
        let widened = engines(&s).await[0].clone();
        assert!(!Arc::ptr_eq(&initial, &widened));
        assert_eq!(widened.scan().await.scripts().len(), 6);
        widened.resume_from_tip().await;
        assert_eq!(
            widened.scan().await.scripts().len(),
            6,
            "future blocks use the same interval"
        );
        pair[0]["range"] = json!([2, 4]);
        dispatch(
            &s,
            Some("cormorant"),
            "importdescriptors",
            &json!([[pair[0]]]),
        )
        .await
        .unwrap();
        let list = dispatch(&s, Some("cormorant"), "listdescriptors", &json!([]))
            .await
            .unwrap();
        assert_eq!(list["descriptors"][0]["range"], json!([1, 5]));
        assert_eq!(list["descriptors"][1]["range"], json!([0, 0]));
        assert!(Arc::ptr_eq(&widened, &engines(&s).await[0]));
    }

    #[tokio::test]
    async fn one_import_of_several_accounts_scans_each_of_them() {
        let s = state();
        dispatch(&s, None, "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        let both: Vec<Value> = [account(7, 0, json!(0)), account(7, 1, json!("now"))].concat();
        dispatch(&s, Some("cormorant"), "importdescriptors", &json!([both]))
            .await
            .unwrap();
        let status = dispatch(&s, None, "getscanstatus", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            status.as_array().unwrap().len(),
            2,
            "account 1 is not left out: {status}"
        );
    }

    #[tokio::test]
    async fn a_wallet_imported_without_a_birth_date_says_so() {
        let s = state();
        dispatch(&s, None, "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        let both: Vec<Value> = [
            account(7, 0, json!("now")),
            account(8, 0, json!(1_600_000_000)),
        ]
        .concat();
        dispatch(&s, Some("cormorant"), "importdescriptors", &json!([both]))
            .await
            .unwrap();
        let status = dispatch(&s, None, "getscanstatus", &json!([]))
            .await
            .unwrap();
        let since_now = |seed: u8| {
            let desc = account(seed, 0, json!(0))[0]["desc"].clone();
            let id = engines_now(&s, &desc);
            status
                .as_array()
                .unwrap()
                .iter()
                .find(|w| w["wallet"] == json!(id))
                .unwrap()["since_now"]
                .clone()
        };
        assert_eq!(since_now(7), json!(true), "imported with now: {status}");
        assert_eq!(since_now(8), json!(false), "imported with a date: {status}");
    }

    fn engines_now(s: &AppState, desc: &Value) -> String {
        s.engines
            .try_read()
            .unwrap()
            .iter()
            .find(|e| e.external() == desc)
            .unwrap()
            .id()
            .to_string()
    }

    #[tokio::test]
    async fn the_accounts_of_one_seed_say_so_to_be_shown_together() {
        let s = state();
        dispatch(&s, None, "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        let all: Vec<Value> = [
            account(7, 0, json!(0)),
            account(7, 1, json!(0)),
            account(8, 0, json!(0)),
        ]
        .concat();
        dispatch(&s, Some("cormorant"), "importdescriptors", &json!([all]))
            .await
            .unwrap();
        let status = dispatch(&s, None, "getscanstatus", &json!([]))
            .await
            .unwrap();
        let engines = engines(&s).await;
        let of = |seed: u8, n: u32| {
            let desc = account(seed, n, json!(0))[0]["desc"].clone();
            let id = engines.iter().find(|e| e.external() == desc).unwrap().id();
            let w = status
                .as_array()
                .unwrap()
                .iter()
                .find(|w| w["wallet"] == json!(id))
                .unwrap();
            (w["seed"].clone(), w["account"].clone())
        };
        let (seed0, n0) = of(7, 0);
        let (seed1, n1) = of(7, 1);
        let (other, _) = of(8, 0);
        assert!(
            seed0.is_string() && seed0 == seed1 && seed0 != other,
            "{status}"
        );
        assert_eq!((n0, n1), (json!(0), json!(1)));
    }

    #[tokio::test]
    async fn contraste_catalogo_danado() {
        let dir = vault_dir("contraste-danado");
        let p = dir.join("core-wallets.json");
        std::fs::write(&p, b"{").unwrap();
        let s = AppState::new("regtest", "u", "p", vec![], None, Some(dir), None);
        assert!(s.restore_wallets().is_empty());
        assert!(
            dispatch(&s, None, "createwallet", &json!(["cormorant"]))
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&p).unwrap(), b"{");
    }
    #[tokio::test]
    async fn contraste_alta_antes_de_restaurar() {
        let dir = vault_dir("contraste-temprano");
        let open = || AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        let x = open();
        x.import_descriptors("cormorant", account(7, 0, json!(0)))
            .unwrap();
        assert!(!open().restore_wallets()[0].1.is_empty());
        let y = open();
        dispatch(&y, None, "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        assert!(!y.restore_wallets()[0].1.is_empty());
    }
    #[tokio::test]
    async fn contraste_borrado_no_persistido() {
        let dir = vault_dir("contraste-borrado");
        let open = || AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        let s = open();
        dispatch(&s, None, "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        let acct = account(7, 0, json!(0));
        dispatch(&s, Some("cormorant"), "importdescriptors", &json!([acct]))
            .await
            .unwrap();
        let id = engines(&s).await[0].id();
        let data = std::fs::read(dir.join("core-wallets.json")).unwrap();
        std::fs::create_dir(dir.join("core-wallets.json.tmp")).unwrap();
        assert!(
            dispatch(&s, None, "removewallet", &json!([id]))
                .await
                .is_err()
        );
        assert_eq!(engines(&s).await.len(), 1);
        assert!(s.set_birthday(&[], 0).is_err());
        assert!(!s.descriptors("cormorant").is_empty());
        assert_eq!(data, std::fs::read(dir.join("core-wallets.json")).unwrap());
        assert!(!open().restore_wallets()[0].1.is_empty());
    }
    #[tokio::test]
    async fn a_removed_wallet_is_forgotten_and_the_others_stay() {
        let dir = vault_dir("borrar");
        let s = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        dispatch(&s, None, "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        let (gone, kept) = (account(7, 0, json!(0)), account(8, 0, json!(0)));
        let both: Vec<Value> = [gone.clone(), kept.clone()].concat();
        dispatch(&s, Some("cormorant"), "importdescriptors", &json!([both]))
            .await
            .unwrap();
        let ids: Vec<String> = engines(&s).await.iter().map(|e| e.id()).collect();
        let old = engines(&s)
            .await
            .into_iter()
            .find(|e| e.external() == gone[0]["desc"])
            .unwrap();
        let id = old.id();
        for file in [format!("{id}.json"), format!("{id}.meta.json")] {
            std::fs::write(dir.join(file), "{}").unwrap();
        }
        dispatch(&s, None, "setwalletname", &json!([id, "Ahorros"]))
            .await
            .unwrap();

        let unknown = dispatch(&s, None, "removewallet", &json!(["0000000000000000"]))
            .await
            .unwrap_err();
        assert_eq!(
            (unknown.code, unknown.message.as_str()),
            (-18, "Unknown wallet: use an id from getscanstatus")
        );
        assert_eq!(engines(&s).await.len(), 2, "an unknown id removes nothing");

        assert_eq!(
            dispatch(&s, None, "removewallet", &json!([id]))
                .await
                .unwrap(),
            json!(true)
        );
        let status = dispatch(&s, None, "getscanstatus", &json!([]))
            .await
            .unwrap();
        let left: Vec<&str> = status
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["wallet"].as_str().unwrap())
            .collect();
        assert_eq!(
            left,
            ids.iter()
                .filter(|i| **i != id)
                .map(String::as_str)
                .collect::<Vec<_>>()
        );
        assert!(
            !dir.join(format!("{id}.json")).exists()
                && !dir.join(format!("{id}.meta.json")).exists()
        );
        let _ = old.end_gap().await;
        assert!(
            !dir.join(format!("{id}.meta.json")).exists(),
            "a scan still finishing writes nothing back"
        );
        assert_eq!(s.names.get(&id), None);
        let descs = dispatch(&s, Some("cormorant"), "listdescriptors", &json!([false]))
            .await
            .unwrap();
        let descs: Vec<&str> = descs["descriptors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["desc"].as_str().unwrap())
            .collect();
        let bare = |e: &Value| e["desc"].as_str().unwrap().to_string();
        assert!(
            descs.iter().all(|d| !d.starts_with(&bare(&gone[0])[..20])),
            "{descs:?}"
        );
        assert_eq!(descs.len(), 2, "the other wallet's pair stays: {descs:?}");

        // Not back after a restart.
        let again = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        restore_wallets(&again).await;
        assert_eq!(
            engines(&again)
                .await
                .iter()
                .map(|e| e.id())
                .collect::<Vec<_>>(),
            vec![ids.into_iter().find(|i| *i != id).unwrap()]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// External and change descriptors of a 2-of-2 segwit multisig of `seeds`, as Sparrow
    /// imports them: keys without origin, `sortedmulti`, birthday "now".
    fn multisig(seeds: [u8; 2]) -> Vec<Value> {
        multisig_of(2, &seeds, json!("now"))
    }

    /// A `threshold`-of-`seeds.len()` segwit multisig with birthday `ts`, as Sparrow imports it.
    fn multisig_of(threshold: usize, seeds: &[u8], ts: Value) -> Vec<Value> {
        use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
        let secp = bdk_wallet::bitcoin::secp256k1::Secp256k1::new();
        let path = DerivationPath::from_str("m/48'/1'/0'/2'").unwrap();
        let keys: Vec<String> = seeds
            .iter()
            .map(|seed| {
                let master = Xpriv::new_master(Network::Testnet, &[*seed; 32]).unwrap();
                Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).unwrap()).to_string()
            })
            .collect();
        let desc = |chain: u8| {
            let keys: Vec<String> = keys.iter().map(|k| format!("{k}/{chain}/*")).collect();
            format!("wsh(sortedmulti({threshold},{}))", keys.join(","))
        };
        vec![
            json!({"desc": desc(0), "active": true, "internal": false, "timestamp": ts, "range": 1000}),
            json!({"desc": desc(1), "active": false, "internal": true, "timestamp": ts, "range": 1000}),
        ]
    }

    #[test]
    fn an_error_for_the_anonymous_log_loses_its_keys() {
        let e = "invalid descriptor wsh(sortedmulti(2,[9eeaa76d/48h/1h/0h/2h]tpubDEXoxETWAcvDKWX6Phty/0/*)): bad key";
        assert_eq!(
            without_keys(e),
            "invalid descriptor wsh(sortedmulti(2,[…/48h/1h/0h/2h]…/0/*)): bad key"
        );
    }

    #[tokio::test]
    async fn multisig_wallets_come_back_after_a_restart_without_sparrow() {
        let dir = vault_dir("multisig-restart");
        let s = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        dispatch(&s, None, "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        let big: Vec<u8> = (10..24).collect();
        let imports = [
            account(7, 0, json!(0)),
            account(8, 0, json!(0)),
            multisig([1, 2]),
            multisig_of(12, &big, json!(1652306400)),
            multisig_of(2, &[30, 31, 32], json!(1668726000)),
        ];
        for import in imports {
            dispatch(&s, Some("cormorant"), "importdescriptors", &json!([import]))
                .await
                .unwrap();
        }
        let mut ids: Vec<String> = engines(&s).await.iter().map(|e| e.id()).collect();
        assert_eq!(ids.len(), 5);
        drop(s);

        let again = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        restore_wallets(&again).await;
        let mut back: Vec<String> = engines(&again).await.iter().map(|e| e.id()).collect();
        ids.sort();
        back.sort();
        assert_eq!(back, ids, "every wallet is back, the multisig ones too");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `pair` with the keys of its change descriptor in reverse order: Sparrow saves a
    /// multisig's change descriptor with its keys in another order than the receive one.
    fn change_keys_reordered(mut pair: Vec<Value>) -> Vec<Value> {
        let desc = pair[1]["desc"].as_str().unwrap().to_string();
        let (head, rest) = desc.split_once("sortedmulti(").unwrap();
        let inner = rest.trim_end_matches("))");
        let (threshold, keys) = inner.split_once(',').unwrap();
        let mut keys: Vec<&str> = keys.split(',').collect();
        keys.reverse();
        pair[1]["desc"] = json!(format!(
            "{head}sortedmulti({threshold},{}))",
            keys.join(",")
        ));
        assert_ne!(pair[1]["desc"].as_str().unwrap(), desc);
        pair
    }

    #[tokio::test]
    async fn a_multisig_whose_change_keys_come_in_another_order_comes_back_and_goes_away() {
        let dir = vault_dir("multisig-orden");
        let s = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        dispatch(&s, None, "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        let big: Vec<u8> = (10..24).collect();
        for import in [
            change_keys_reordered(multisig_of(12, &big, json!(1652306400))),
            change_keys_reordered(multisig([1, 2])),
        ] {
            dispatch(&s, Some("cormorant"), "importdescriptors", &json!([import]))
                .await
                .unwrap();
        }
        let mut ids: Vec<String> = engines(&s).await.iter().map(|e| e.id()).collect();
        assert_eq!(ids.len(), 2);
        drop(s);

        let again = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        restore_wallets(&again).await;
        let mut back: Vec<String> = engines(&again).await.iter().map(|e| e.id()).collect();
        ids.sort();
        back.sort();
        assert_eq!(back, ids, "both multisigs are back");

        dispatch(&again, None, "removewallet", &json!([ids[0]]))
            .await
            .unwrap();
        assert_eq!(
            again.all_descriptors().len(),
            2,
            "its change descriptor goes away too"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn encrypted_multisig_wallets_come_back_after_a_restart() {
        for password_first in [true, false] {
            let dir = vault_dir(if password_first {
                "multisig-cifradas-antes"
            } else {
                "multisig-cifradas-despues"
            });
            let s = encryptable(&dir);
            if password_first {
                dispatch(&s, None, "setwalletspassword", &json!(["secreta"]))
                    .await
                    .unwrap();
            }
            dispatch(&s, None, "createwallet", &json!(["cormorant"]))
                .await
                .unwrap();
            for import in [
                account(7, 0, json!(0)),
                account(8, 0, json!(0)),
                multisig([1, 2]),
                multisig([3, 4]),
            ] {
                dispatch(&s, Some("cormorant"), "importdescriptors", &json!([import]))
                    .await
                    .unwrap();
            }
            if !password_first {
                dispatch(&s, None, "setwalletspassword", &json!(["secreta"]))
                    .await
                    .unwrap();
            }
            let mut ids: Vec<String> = engines(&s).await.iter().map(|e| e.id()).collect();
            drop(s);

            let again = encryptable(&dir);
            dispatch(&again, None, "unlockwallets", &json!(["secreta"]))
                .await
                .unwrap();
            restore_wallets(&again).await;
            let mut back: Vec<String> = engines(&again).await.iter().map(|e| e.id()).collect();
            ids.sort();
            back.sort();
            assert_eq!(back, ids, "password first: {password_first}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    #[tokio::test]
    async fn an_import_waiting_behind_a_removal_does_not_start_the_wallet_again() {
        let s = Arc::new(state());
        dispatch(&s, None, "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        let pair = account(7, 0, json!(0));
        dispatch(
            &s,
            Some("cormorant"),
            "importdescriptors",
            &json!([pair.clone()]),
        )
        .await
        .unwrap();
        let id = engines(&s).await[0].id();

        let held = s.engines.write().await;
        let remove = tokio::spawn({
            let s = s.clone();
            let id = id.clone();
            async move { dispatch(&s, None, "removewallet", &json!([id])).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let import = tokio::spawn({
            let s = s.clone();
            async move { dispatch(&s, Some("cormorant"), "importdescriptors", &json!([pair])).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        drop(held);
        remove.await.unwrap().unwrap();
        import.await.unwrap().unwrap();

        let descs = s.descriptors("cormorant");
        let scanning = engines(&s).await.len();
        assert_eq!(
            (scanning, descs.len()),
            (0, 0),
            "removed: neither scanned nor kept half"
        );
    }

    #[test]
    fn an_account_added_later_takes_the_birthday_of_its_seed() {
        let s = state();
        s.create_wallet("cormorant").unwrap();
        s.import_descriptors(
            "cormorant",
            [
                account(7, 0, json!(1739948014)),
                account(9, 0, json!(1600000000)),
            ]
            .concat(),
        )
        .unwrap();

        let one = account(7, 1, json!("now"));
        s.import_descriptors("cormorant", one.clone()).unwrap();
        assert_eq!(
            pair_birthday(&s, &one),
            Some(Birthday::At(1739948014)),
            "account 0 of the same seed"
        );

        let other = account(8, 1, json!("now"));
        assert_eq!(
            pair_birthday(&s, &other),
            Some(Birthday::Now),
            "no account of its seed"
        );
        let zero = account(7, 0, json!("now"));
        assert_eq!(
            pair_birthday(&s, &zero),
            Some(Birthday::Now),
            "account 0 asked for now"
        );
        let dated = account(7, 1, json!(1800000000));
        assert_eq!(
            pair_birthday(&s, &dated),
            Some(Birthday::At(1800000000)),
            "a date Sparrow gives wins"
        );
    }

    #[test]
    fn imported_entries_pair_each_external_descriptor_with_its_change() {
        let e = |desc: &str, internal: bool| json!({"desc": desc, "internal": internal});
        let entries = vec![
            e("wpkh(A/0/*)#1111", false),
            e("wpkh(A/1/*)#2222", true),
            e("addr(bc1qxyz)#3333", true),
            e("tr(B/0/*)#4444", false),
            e("tr(B/1/*)#5555", true),
            e("wpkh(C/0/*)#6666", false),
        ];
        let pairs = descriptor_pairs(&entries);
        assert_eq!(
            pairs,
            vec![
                vec![entries[0].clone(), entries[1].clone()],
                vec![entries[3].clone(), entries[4].clone()]
            ]
        );
    }

    #[tokio::test]
    async fn offline_chain_does_not_advertise_a_complete_sync() {
        let info = dispatch(&state(), None, "getblockchaininfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["initialblockdownload"], true);
        assert_eq!(info["header_status"], "offline");
        assert!(info["verificationprogress"].as_f64().unwrap() < 1.0);
        assert!(!info["warnings"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn block_rpcs_only_return_data_from_the_selected_chain() {
        for name in ["mainnet", "signet", "testnet4", "regtest"] {
            let s = AppState::new(name, "u", "p", vec![], None, None, None);
            let genesis = genesis_block(s.network_kind);
            let hash = json!(genesis.block_hash());
            assert_eq!(
                dispatch(&s, None, "getblockhash", &json!([0]))
                    .await
                    .unwrap(),
                hash
            );
            let header = dispatch(&s, None, "getblockheader", &json!([hash]))
                .await
                .unwrap();
            assert_eq!(header["time"], json!(genesis.header.time));
            assert_eq!(
                dispatch(&s, None, "getblockheader", &json!([hash, false]))
                    .await
                    .unwrap(),
                consensus::encode::serialize_hex(&genesis.header)
            );
            assert!(header.get("previousblockhash").is_none());
            assert_eq!(
                dispatch(
                    &s,
                    None,
                    "getblockstats",
                    &json!([hash, ["height", "blockhash"]])
                )
                .await
                .unwrap(),
                json!({"height":0,"blockhash":hash})
            );
            assert!(
                dispatch(&s, None, "getblockstats", &json!([0]))
                    .await
                    .is_err()
            );
            for height in [json!(-1), json!(1), json!(4294967296_u64)] {
                assert_eq!(
                    dispatch(&s, None, "getblockhash", &json!([height]))
                        .await
                        .unwrap_err()
                        .code,
                    -8
                );
            }
            for (text, code) in [("bad".to_owned(), -8), ("01".repeat(32), -5)] {
                assert_eq!(
                    dispatch(&s, None, "getblockheader", &json!([text]))
                        .await
                        .unwrap_err()
                        .code,
                    code
                );
            }
        }
    }

    #[tokio::test]
    async fn getrawmempool_verbose_is_an_object_and_unknown_txs_are_not_found() {
        let s = state();
        assert_eq!(
            dispatch(&s, None, "getrawmempool", &json!([]))
                .await
                .unwrap(),
            json!([])
        );
        assert_eq!(
            dispatch(&s, None, "getrawmempool", &json!([true]))
                .await
                .unwrap(),
            json!({})
        );
        let txid = "8a9cc9253407b3f5842a3a7bd1308f9ae84a79c51126af48abe5ec16284c8cdf";
        let err = dispatch(&s, None, "getrawtransaction", &json!([txid, true]))
            .await
            .unwrap_err();
        assert_eq!(err.code, -5);
    }

    fn info(tx: &Transaction, height: Option<u32>) -> TxInfo {
        TxInfo {
            txid: tx.compute_txid(),
            height,
            blockhash: None,
            confirmations: 1,
            amount_btc: -0.0,
            category: "send",
            address: None,
            vout: 0,
            parent_descs: Vec::new(),
            fee_btc: None,
            hex: consensus::encode::serialize_hex(tx),
            walletconflicts: Vec::new(),
            mempoolconflicts: Vec::new(),
            trusted: None,
            replaced: false,
        }
    }

    #[test]
    fn within_a_block_a_spend_comes_after_the_transaction_it_spends() {
        use bdk_wallet::bitcoin::{
            Amount, OutPoint, ScriptBuf, TxIn, TxOut, absolute, transaction,
        };
        let tx = |prev: OutPoint, lock: u32| Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::from_consensus(lock),
            input: vec![TxIn {
                previous_output: prev,
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let parent = tx(OutPoint::null(), 1);
        // A child whose txid sorts before its parent's, so txid order alone would be wrong.
        let child = (0..)
            .map(|lock| tx(OutPoint::new(parent.compute_txid(), 0), lock))
            .find(|c| c.compute_txid() < parent.compute_txid())
            .unwrap();
        let other = tx(OutPoint::null(), 2);
        let txs = vec![
            info(&child, Some(10)),
            info(&parent, Some(10)),
            info(&other, Some(11)),
            info(&other, Some(11)),
        ];
        let idx = block_indexes(&txs);
        assert!(idx[&parent.compute_txid()] < idx[&child.compute_txid()]);
        assert_eq!(idx[&other.compute_txid()], 1, "each block counts from 1");
        let unconfirmed = block_indexes(&[info(&parent, None)]);
        assert!(unconfirmed.is_empty());

        // An OP_RETURN spend: no address, and an amount of 0 rather than -0.
        let v = tx_json(&txs[0], Some(2));
        assert!(v.get("address").is_none());
        assert_eq!(v["amount"].to_string(), "0.0");
        assert_eq!(v["blockindex"], json!(2));
    }

    #[test]
    fn a_verbose_transaction_carries_the_decoded_fields_cormorant_reads() {
        use bdk_wallet::bitcoin::{
            Amount, OutPoint, ScriptBuf, TxIn, TxOut, absolute, transaction,
        };
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::from_consensus(800_000),
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let d = decoded_tx(&consensus::encode::serialize_hex(&tx)).unwrap();
        assert_eq!(d["txid"], json!(tx.compute_txid().to_string()));
        assert_eq!(d["hash"], json!(tx.compute_wtxid().to_string()));
        assert_eq!(d["version"], json!(2));
        assert_eq!(d["locktime"], json!(800_000));
        assert_eq!(d["size"], json!(tx.total_size()));
        assert!(decoded_tx("zz").is_none());
    }

    #[test]
    fn the_fingerprint_is_the_one_in_the_key_origin() {
        let key = DESC_A.trim_start_matches("wpkh(");
        assert_eq!(
            fingerprint_of(&format!("wpkh([73C5DA0A/84h/1h/0h]{key}")).as_deref(),
            Some("73c5da0a")
        );
        assert_eq!(
            fingerprint_of(&format!("wpkh([73c5da0a]{key}")).as_deref(),
            Some("73c5da0a")
        );
        assert_eq!(fingerprint_of(DESC_A), None);
        assert_eq!(
            fingerprint_of("wpkh([zz/84h]xpub)"),
            None,
            "not a fingerprint"
        );
    }

    #[tokio::test]
    async fn integrity_export_only_contains_public_status_and_aggregate_scan_counts() {
        use crate::own_node::OwnNode;
        let directory = vault_dir("private-diagnostic");
        let node = OwnNode {
            host: "private-host.example".into(),
            port: 19444,
        };
        let mut state = AppState::with_peer_book(
            "regtest",
            "secret-user",
            "secret-password",
            crate::peer_book::PeerBook::restricted(node.clone()),
            None,
            Some(directory.clone()),
            Some("127.0.0.1:39050".parse().unwrap()),
        );
        state.node_settings_dir = Some(directory.clone());
        *state.node_settings.lock().unwrap() = crate::own_node::Settings {
            exclusive: Some(node.clone()),
            preferred: None,
            saved: vec![node.clone()],
        };
        state.create_wallet("private-wallet-name").unwrap();
        let mut descriptors = account(12, 0, json!(125));
        for d in &mut descriptors {
            d["range"] = json!(4);
        }
        dispatch(
            &state,
            Some("private-wallet-name"),
            "importdescriptors",
            &json!([descriptors]),
        )
        .await
        .unwrap();
        let engine = engines(&state).await.pop().unwrap();
        engine.begin_gap(173);
        let status = dispatch(&state, None, "exportjson", &json!(["integrity"]))
            .await
            .unwrap();
        assert_eq!(
            status,
            json!({
                "schema_version": 1, "nido_version": env!("CARGO_PKG_VERSION"), "network": "regtest",
                "headers": {"height": null, "state":"offline", "writes_pending":null},
                "filter_store": {"enabled":false,"tip_height":null},
                "connection":{"node_mode":"exclusive", "tor_mode":"proxy"},
                "wallet_scan_counts":{"synced":0,"scanning":0,"queued":1,"filling":0,"invalid_chain":0,"persistence_error":0}
            })
        );
        let personal = dispatch(&state, None, "exportjson", &json!(["node-settings"]))
            .await
            .unwrap();
        assert_eq!(
            personal,
            json!({
                "schema_version":1, "network":"regtest", "exclusive": node, "preferred":null, "saved":[node]
            })
        );
        assert_eq!(
            dispatch(&state, None, "exportjson", &json!(["integrity", true]))
                .await
                .unwrap_err()
                .code,
            -8
        );
        assert_eq!(
            dispatch(&state, None, "exportjson", &json!(["logs"]))
                .await
                .unwrap_err()
                .code,
            -8
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn the_page_gets_the_anonymous_log_and_only_the_app_saves_it() {
        let dir = vault_dir("registro");
        std::fs::write(
            dir.join("registro.log"),
            "cabeceras sincronizadas hasta 900000\n",
        )
        .unwrap();
        let s = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        let logs = dispatch(&s, None, "getlogs", &json!([])).await.unwrap();
        assert_eq!(
            logs,
            json!({ "text": "cabeceras sincronizadas hasta 900000\n" })
        );
        let refused = dispatch(&s, None, "savelogs", &json!(["nido-registro.log"]))
            .await
            .unwrap_err();
        assert_eq!(
            (refused.code, refused.message.as_str()),
            (
                -8,
                "Only Nido's app saves the log: download it from the page"
            )
        );
        let none = AppState::new("regtest", "u", "p", vec![], None, None, None);
        assert_eq!(
            dispatch(&none, None, "getlogs", &json!([])).await.unwrap(),
            json!({ "text": "" })
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_saved_log_never_replaces_a_file_nor_leaves_its_folder() {
        let dir = vault_dir("descargas");
        let first = save_download(&dir, "nido-registro-2026-11-09.log", "uno").unwrap();
        let second = save_download(&dir, "nido-registro-2026-11-09.log", "dos").unwrap();
        assert_eq!(first, dir.join("nido-registro-2026-11-09.log"));
        assert_eq!(second, dir.join("nido-registro-2026-11-09-2.log"));
        assert_eq!(std::fs::read_to_string(&first).unwrap(), "uno");
        assert_eq!(std::fs::read_to_string(&second).unwrap(), "dos");
        for name in ["../fuera.log", "a/b.log", "", ".log"] {
            assert!(save_download(&dir, name, "x").is_err(), "{name}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_full_scan_starts_where_the_address_type_could_first_be_paid() {
        let main = Network::Bitcoin;
        assert_eq!(
            full_scan_from("wpkh(X/0/*)", main),
            (481_824, 1_503_446_400)
        );
        assert_eq!(
            full_scan_from("sh(wpkh(X/0/*))", main),
            (481_824, 1_503_446_400)
        );
        assert_eq!(
            full_scan_from("wsh(multi(2,X/0/*,Y/0/*))", main),
            (481_824, 1_503_446_400)
        );
        assert_eq!(full_scan_from("tr(X/0/*)", main), (709_632, 1_636_761_600));
        assert_eq!(
            full_scan_from("pkh(X/0/*)", main),
            (0, 0),
            "legacy: from the start of the chain"
        );
        assert_eq!(
            full_scan_from("wpkh(X/0/*)", Network::Signet),
            (0, 0),
            "other chains: from their start"
        );
    }

    #[tokio::test]
    async fn gui_range_expansion_replays_from_the_birthday_and_survives_restart() {
        let dir = vault_dir("gui-range");
        let s = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        let mut pair = account(9, 0, json!(12345));
        pair[0]["range"] = json!([4, 10]);
        pair[1]["range"] = json!([3, 8]);
        for owner in ["first", "second"] {
            s.create_wallet(owner).unwrap();
            dispatch(&s, Some(owner), "importdescriptors", &json!([pair]))
                .await
                .unwrap();
        }
        let engine = engines(&s).await[0].clone();
        let id = engine.id();
        let status = dispatch(&s, None, "getscanstatus", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            status[0]["ranges"]["receive"],
            json!({"start": 4, "end": 10})
        );
        assert_eq!(status[0]["ranges"]["change"], json!({"start": 3, "end": 8}));
        assert_eq!(status[0]["watched_ranges"], status[0]["ranges"]);
        assert_eq!(status[0]["range_max"], 999_999);
        assert!(!status.to_string().contains("tpub"));

        for invalid in [
            json!([id, [5, 15], [3, 8]]),
            json!([id, [0, 15], [3, 7]]),
            json!([id, [4, 10], [3, 8]]),
            json!([id, 1_000_000, [3, 9]]),
            json!([id, null, [3, 9]]),
        ] {
            assert_eq!(
                dispatch(&s, None, "expandwalletranges", &invalid)
                    .await
                    .unwrap_err()
                    .code,
                -8
            );
            assert_eq!(s.descriptors("first"), pair);
            assert!(Arc::ptr_eq(&engine, &engines(&s).await[0]));
        }

        let result = dispatch(
            &s,
            None,
            "expandwalletranges",
            &json!([id, [0, 15], [3, 8]]),
        )
        .await
        .unwrap();
        assert_eq!(result, json!({"wallet": id}));
        let expanded = engines(&s).await[0].clone();
        assert!(!Arc::ptr_eq(&engine, &expanded));
        assert_eq!(expanded.scan_from().height, engine.start_height());
        assert!(expanded.is_recovering());
        pair[0]["range"] = json!([0, 15]);
        for owner in ["first", "second"] {
            assert_eq!(s.descriptors(owner), pair);
        }
        drop(s);
        let reopened = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        restore_wallets(&reopened).await;
        let status = dispatch(&reopened, None, "getscanstatus", &json!([]))
            .await
            .unwrap();
        assert_eq!(status[0]["wallet"], id);
        assert_eq!(status[0]["start"], engine.start_height());
        assert_eq!(
            status[0]["ranges"]["receive"],
            json!({"start": 0, "end": 15})
        );
        assert_eq!(status[0]["ranges"]["change"], json!({"start": 3, "end": 8}));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_wallet_is_scanned_again_from_where_its_address_type_starts() {
        let dir = vault_dir("reescanear");
        let s = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        dispatch(&s, None, "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        dispatch(
            &s,
            Some("cormorant"),
            "importdescriptors",
            &json!([account(7, 0, json!("now"))]),
        )
        .await
        .unwrap();
        let id = engines(&s).await[0].id();
        let status = dispatch(&s, None, "getscanstatus", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            (&status[0]["start"], &status[0]["full_from"]),
            (&json!(0), &json!(0)),
            "{status}"
        );

        let unknown = dispatch(&s, None, "rescanwallet", &json!(["0000000000000000"]))
            .await
            .unwrap_err();
        assert_eq!(
            (unknown.code, unknown.message.as_str()),
            (-18, "Unknown wallet: use an id from getscanstatus")
        );

        let r = dispatch(&s, None, "rescanwallet", &json!([id]))
            .await
            .unwrap();
        assert_eq!(r, json!({ "wallet": id, "from": 0 }));
        // The earlier birthday is kept with its descriptors, so a restart scans from it too.
        let descs = dispatch(&s, Some("cormorant"), "listdescriptors", &json!([false]))
            .await
            .unwrap();
        let stamps: Vec<&Value> = descs["descriptors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| &d["timestamp"])
            .collect();
        assert_eq!(stamps, vec![&json!(0), &json!(0)]);
        assert_eq!(engines(&s).await.len(), 1, "still one wallet");

        // Already from there, a plain request keeps the wallet and what it found.
        let before = engines(&s).await[0].clone();
        dispatch(&s, None, "rescanwallet", &json!([id]))
            .await
            .unwrap();
        assert!(
            Arc::ptr_eq(&before, &engines(&s).await[0]),
            "same wallet, not scanned again"
        );
        // Forced, it drops what Nido saved of it and scans it again from the same start.
        let r = dispatch(&s, None, "rescanwallet", &json!([id, true]))
            .await
            .unwrap();
        assert_eq!(r, json!({ "wallet": id, "from": 0 }));
        let after = engines(&s).await;
        assert_eq!(after.len(), 1, "still one wallet");
        assert!(!Arc::ptr_eq(&before, &after[0]), "a new scan of the wallet");
        assert_eq!(after[0].id(), id);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn without_a_header_chain_a_segwit_wallet_starts_at_segwit() {
        let s = AppState::new("mainnet", "u", "p", vec![], None, None, None);
        assert!(s.headers.is_none());
        let entries = [json!({"desc": "wpkh(xpub/0/*)", "timestamp": 1_600_000_000})];
        let cp = compute_checkpoint(&s, &entries, "wpkh(xpub/0/*)").await;
        assert_eq!(cp, HashCheckpoint::segwit_activation());
        let cp = compute_checkpoint(&s, &[json!({"desc": "tr(xpub/0/*)"})], "tr(xpub/0/*)").await;
        assert_eq!(
            cp,
            HashCheckpoint::taproot_activation(),
            "no birthday either"
        );
        let cp = compute_checkpoint(&s, &[json!({"desc": "pkh(xpub/0/*)"})], "pkh(xpub/0/*)").await;
        assert_eq!(cp.height, 0);
    }

    #[tokio::test]
    async fn a_wallet_gets_a_name_shown_with_its_type_and_first_address() {
        let s = state();
        let engine = Engine::open(
            DESC_A,
            &DESC_A.replace("/0/*", "/1/*"),
            Network::Regtest,
            HashCheckpoint::from_genesis(Network::Regtest),
            [DescriptorRange { start: 0, end: 9 }; 2],
            None,
            s.scanner.link(),
        )
        .unwrap();
        let id = engine.id();
        let first = engine.first_address().await;
        s.engines.write().await.push(Arc::new(engine));

        let status = dispatch(&s, None, "getscanstatus", &json!([]))
            .await
            .unwrap();
        assert_eq!(status[0]["name"], Value::Null);
        assert_eq!(status[0]["type"], json!("Native Segwit (P2WPKH)"));
        assert_eq!(status[0]["first_address"], json!(first));
        assert_eq!(
            status[0]["fingerprint"],
            Value::Null,
            "no key origin, no fingerprint"
        );
        assert!(first.starts_with("bcrt1q"), "{first}");
        assert_eq!(status[0]["balance_sat"], json!(0));
        assert_eq!(status[0]["txs"], json!(0));
        assert_eq!(status[0]["blocks_fetched"], json!(0));
        assert_eq!(status[0]["blocks_with_txs"], json!(0));

        let set = dispatch(&s, None, "setwalletname", &json!([id, " Abandon about "]))
            .await
            .unwrap();
        assert_eq!(set, json!({"wallet": id, "name": "Abandon about"}));
        let status = dispatch(&s, None, "getscanstatus", &json!([]))
            .await
            .unwrap();
        assert_eq!(status[0]["name"], json!("Abandon about"));

        let unknown = dispatch(&s, None, "setwalletname", &json!(["0000", "x"]))
            .await
            .unwrap_err();
        assert_eq!(unknown.code, -18);
        let long = dispatch(&s, None, "setwalletname", &json!([id, "n".repeat(65)]))
            .await
            .unwrap_err();
        assert_eq!(long.code, -8);
        let cleared = dispatch(&s, None, "setwalletname", &json!([id, ""]))
            .await
            .unwrap();
        assert_eq!(cleared["name"], Value::Null);
    }

    #[tokio::test]
    async fn rpc_auth_returns_the_credentials_sparrow_needs() {
        let auth = dispatch(&state(), None, "getrpcauth", &json!([]))
            .await
            .unwrap();
        assert_eq!(auth, json!({"user": "u", "password": "p"}));
    }

    #[tokio::test]
    async fn stop_answers_like_core_and_asks_the_server_to_shut_down() {
        let s = state();
        let reply = dispatch(&s, None, "stop", &json!([])).await.unwrap();
        assert_eq!(reply, json!("Nido stopping"));
        tokio::time::timeout(std::time::Duration::from_secs(1), s.shutdown.notified())
            .await
            .expect("stop must signal the shutdown");
    }

    fn basic(creds: &str) -> axum::http::HeaderMap {
        use base64::Engine;
        let mut h = axum::http::HeaderMap::new();
        let b64 = base64::engine::general_purpose::STANDARD.encode(creds);
        h.insert("authorization", format!("Basic {b64}").parse().unwrap());
        h
    }

    #[tokio::test]
    async fn outside_the_app_the_password_is_fixed() {
        let err = dispatch(&state(), None, "setrpcpassword", &json!(["nueva"]))
            .await
            .unwrap_err();
        assert_eq!(err.code, -8);
        let info = dispatch(&state(), None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["password_changeable"], json!(false));
        assert!(crate::rpc::authorized(&state(), &basic("u:p")));
    }

    #[tokio::test]
    async fn the_app_info_says_which_version_runs_even_while_locked() {
        let info = dispatch(&state(), None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["version"], json!(env!("CARGO_PKG_VERSION")));
        assert!(ALLOWED_WHILE_LOCKED.contains(&"getappinfo"));
    }

    #[tokio::test]
    async fn the_app_changes_the_password_at_once_and_keeps_it() {
        let base = std::env::temp_dir().join(format!("nido-setpass-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut s = AppState::new("mainnet", "u", "p", vec![], None, None, None);
        s.password_dir = Some(base.clone());
        let s = Arc::new(s);
        let info = dispatch(&s, None, "getappinfo", &json!([])).await.unwrap();
        assert_eq!(info["password_changeable"], json!(true));

        for bad in [
            json!([""]),
            json!(["  "]),
            json!([" lead"]),
            json!(["trail "]),
            json!([]),
            json!([7]),
        ] {
            let err = dispatch(&s, None, "setrpcpassword", &bad)
                .await
                .unwrap_err();
            assert_eq!(err.code, -8, "{bad}");
        }
        assert!(
            crate::rpc::authorized(&s, &basic("u:p")),
            "a refused change keeps the old one"
        );
        assert_eq!(crate::desktop::saved_password(&base), None);

        dispatch(&s, None, "setrpcpassword", &json!(["nueva clave"]))
            .await
            .unwrap();
        assert!(crate::rpc::authorized(&s, &basic("u:nueva clave")));
        assert!(!crate::rpc::authorized(&s, &basic("u:p")));
        assert_eq!(
            crate::desktop::saved_password(&base).as_deref(),
            Some("nueva clave")
        );
        let auth = dispatch(&s, None, "getrpcauth", &json!([])).await.unwrap();
        assert_eq!(auth["password"], json!("nueva clave"));
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[tokio::test]
    async fn outside_the_app_the_network_is_fixed() {
        let info = dispatch(&state(), None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["switchable"], json!(false));
        assert_eq!(info["network"], json!("regtest"));
        let err = dispatch(&state(), None, "setnetwork", &json!(["signet"]))
            .await
            .unwrap_err();
        assert_eq!(err.code, -8);
    }

    #[tokio::test]
    async fn on_tails_the_app_moves_its_data_to_the_persistent_folder_and_restarts() {
        let info = dispatch(&state(), None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            info["tails"],
            json!(null),
            "outside Tails nothing is offered"
        );
        let err = dispatch(&state(), None, "usepersistent", &json!([]))
            .await
            .unwrap_err();
        assert_eq!(err.code, -8);

        let mut s = AppState::new("mainnet", "u", "p", vec![], None, None, None);
        s.tails = Some(crate::desktop::TailsStorage::Missing);
        let s = Arc::new(s);
        let info = dispatch(&s, None, "getappinfo", &json!([])).await.unwrap();
        assert_eq!(info["tails"], json!("missing"));
        let err = dispatch(&s, None, "usepersistent", &json!([]))
            .await
            .unwrap_err();
        assert_eq!(err.code, -8, "no Persistent Folder to move to");
        assert!(!s.restart.load(std::sync::atomic::Ordering::SeqCst));

        let folder = std::path::PathBuf::from("/home/amnesia/Persistent");
        let mut s = AppState::new("mainnet", "u", "p", vec![], None, None, None);
        s.tails = Some(crate::desktop::TailsStorage::Available(folder.clone()));
        let s = Arc::new(s);
        let info = dispatch(&s, None, "getappinfo", &json!([])).await.unwrap();
        assert_eq!(info["tails"], json!("available"));
        let reply = dispatch(&s, None, "usepersistent", &json!([]))
            .await
            .unwrap();
        assert_eq!(reply, json!({"restarting": true}));
        assert_eq!(*s.move_to.lock().unwrap(), Some(folder));
        assert!(s.restart.load(std::sync::atomic::Ordering::SeqCst));
        tokio::time::timeout(std::time::Duration::from_secs(1), s.shutdown.notified())
            .await
            .expect("moving restarts Nido");

        let mut s = AppState::new("mainnet", "u", "p", vec![], None, None, None);
        s.tails = Some(crate::desktop::TailsStorage::Persistent);
        let info = dispatch(&Arc::new(s), None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["tails"], json!("persistent"));
    }

    #[tokio::test]
    async fn the_app_switches_network_by_remembering_it_and_restarting() {
        let base = std::env::temp_dir().join(format!("nido-switch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut s = AppState::new("mainnet", "u", "p", vec![], None, None, None);
        s.desktop = Some(crate::state::Desktop {
            base: base.clone(),
            supervised: true,
        });
        let s = Arc::new(s);

        let info = dispatch(&s, None, "getappinfo", &json!([])).await.unwrap();
        assert_eq!(info["switchable"], json!(true));
        assert_eq!(info["supervised"], json!(true));
        assert_eq!(info["networks"], json!(["mainnet", "testnet4", "signet"]));
        assert_eq!(info["ports"]["signet"], json!(38337));

        let unknown = dispatch(&s, None, "setnetwork", &json!(["regtest"]))
            .await
            .unwrap_err();
        assert_eq!(unknown.code, -8);
        let same = dispatch(&s, None, "setnetwork", &json!(["mainnet"]))
            .await
            .unwrap();
        assert_eq!(same["restarting"], json!(false));
        assert!(!s.restart.load(std::sync::atomic::Ordering::SeqCst));

        let reply = dispatch(&s, None, "setnetwork", &json!(["signet"]))
            .await
            .unwrap();
        assert_eq!(
            reply,
            json!({"network": "signet", "port": 38337, "restarting": true})
        );
        assert_eq!(
            crate::desktop::saved_network(&base).as_deref(),
            Some("signet")
        );
        assert!(s.restart.load(std::sync::atomic::Ordering::SeqCst));
        tokio::time::timeout(std::time::Duration::from_secs(1), s.shutdown.notified())
            .await
            .expect("switching restarts Nido");
        std::fs::remove_dir_all(&base).unwrap();
    }

    fn encryptable(dir: &std::path::Path) -> AppState {
        let mut s = AppState::new(
            "regtest",
            "u",
            "p",
            vec![],
            None,
            Some(dir.to_path_buf()),
            None,
        );
        s.vault = Some(crate::vault::Vault::open(
            dir.to_path_buf(),
            vec![dir.to_path_buf()],
        ));
        s.names.reload();
        s
    }

    fn vault_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("nido-cifrado-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn without_a_data_dir_there_is_nothing_to_encrypt() {
        let s = state();
        let info = dispatch(&s, None, "getappinfo", &json!([])).await.unwrap();
        assert_eq!(
            (
                info["encryptable"].clone(),
                info["encrypted"].clone(),
                info["locked"].clone()
            ),
            (json!(false), json!(false), json!(false))
        );
        let err = dispatch(&s, None, "setwalletspassword", &json!(["secreta"]))
            .await
            .unwrap_err();
        assert_eq!(err.code, -8);
        assert_eq!(
            dispatch(&s, None, "listwallets", &json!([])).await.unwrap(),
            json!([])
        );
    }

    #[tokio::test]
    async fn encrypted_wallets_wait_for_their_password_and_sparrow_is_told_why() {
        let dir = vault_dir("espera");
        std::fs::write(
            dir.join("nido.log"),
            "rellenando las alturas 840000 a 840100",
        )
        .unwrap();
        let s = encryptable(&dir);
        s.create_wallet("cormorant").unwrap();
        s.names.set("0123456789abcdef", "Ahorros").unwrap();
        let reply = dispatch(&s, None, "setwalletspassword", &json!(["secreta"]))
            .await
            .unwrap();
        assert_eq!(reply, json!({"encrypted": true}));
        let info = dispatch(&s, None, "getappinfo", &json!([])).await.unwrap();
        assert_eq!(info["encrypted"], true);
        assert_eq!(info["encryptionpending"], false);
        assert!(
            !dir.join("nido.log").exists(),
            "the log told the heights scanned"
        );
        let raw = String::from_utf8_lossy(&std::fs::read(dir.join("core-wallets.json")).unwrap())
            .to_string();
        assert!(!raw.contains("cormorant"));

        // Opened again.
        let mut s = encryptable(&dir);
        s.tor = Some(Arc::new(crate::tor::Tor::fake(crate::tor::Status::Ready)));
        let info = dispatch(&s, None, "getappinfo", &json!([])).await.unwrap();
        assert_eq!(
            (info["encrypted"].clone(), info["locked"].clone()),
            (json!(true), json!(true))
        );
        assert_eq!(
            info["tor"]["transport"],
            json!({"source": "arti", "state": "ready"})
        );
        for method in [
            "getblockchaininfo",
            "listwallets",
            "getnetworkinfo",
            "gettransactionactivity",
            "gettransactionactivitydetail",
            "getconfirmationwatches",
            "setconfirmationwatch",
            "setwalletspassword",
        ] {
            let err = dispatch(&s, None, method, &json!([])).await.unwrap_err();
            assert_eq!(
                (err.code, err.message.contains("locked")),
                (-28, true),
                "{method}"
            );
        }
        assert_eq!(s.restore_wallets(), vec![], "nothing read while locked");
        let wrong = dispatch(&s, None, "unlockwallets", &json!(["mala"]))
            .await
            .unwrap_err();
        assert_eq!(wrong.code, -14);
        assert!(s.locked());

        assert_eq!(
            dispatch(&s, None, "unlockwallets", &json!(["secreta"]))
                .await
                .unwrap(),
            json!(true)
        );
        assert!(!s.locked());
        assert_eq!(tor_info(&s)["transport"], empty_transport("arti", "ready"));
        tokio::time::timeout(std::time::Duration::from_secs(1), s.wait_unlocked())
            .await
            .expect("restoring starts");
        assert_eq!(s.restore_wallets(), vec![("cormorant".to_string(), vec![])]);
        assert_eq!(s.names.get("0123456789abcdef"), Some("Ahorros".to_string()));
        assert_eq!(
            dispatch(&s, None, "listwallets", &json!([])).await.unwrap(),
            json!(["cormorant"])
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn failed_wallet_encryption_is_reported_and_resumes_with_the_original_password() {
        let dir = vault_dir("cifrado-pendiente");
        let state = encryptable(&dir);
        state.create_wallet("ahorros").unwrap();
        let wallets = dir.join("core-wallets.json");
        let before = std::fs::read(&wallets).unwrap();
        let obstruction = dir.join("core-wallets.json.nuevo");
        std::fs::create_dir(&obstruction).unwrap();

        let error = dispatch(&state, None, "setwalletspassword", &json!(["secreta"]))
            .await
            .unwrap_err();
        assert_eq!(error.code, -1);
        let info = dispatch(&state, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["encrypted"], false);
        assert_eq!(info["encryptionpending"], true);
        assert_eq!(std::fs::read(&wallets).unwrap(), before);
        // The current session keeps protecting new writes while a file is still pending.
        crate::vault::write(&dir.join("wallet-names.json"), b"{}").unwrap();
        assert_ne!(std::fs::read(dir.join("wallet-names.json")).unwrap(), b"{}");
        assert_eq!(
            dispatch(&state, None, "unlockwallets", &json!(["wrong"]))
                .await
                .unwrap_err()
                .code,
            -14
        );

        let state = encryptable(&dir);
        assert!(state.locked());
        assert!(crate::vault::read(&wallets).is_err());
        assert_eq!(
            dispatch(&state, None, "getappinfo", &json!([]))
                .await
                .unwrap()["encryptionpending"],
            true
        );
        assert!(
            dispatch(&state, None, "unlockwallets", &json!(["secreta"]))
                .await
                .is_err()
        );
        assert!(state.locked());
        std::fs::remove_dir(&obstruction).unwrap();
        dispatch(&state, None, "unlockwallets", &json!(["secreta"]))
            .await
            .unwrap();
        assert_eq!(crate::vault::read(&wallets).unwrap(), before);
        assert_ne!(std::fs::read(&wallets).unwrap(), before);
        let info = dispatch(&state, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["encrypted"], true);
        assert_eq!(info["encryptionpending"], false);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn wallet_encryption_retries_removing_private_logs_before_reporting_success() {
        let dir = vault_dir("registro-pendiente");
        let state = encryptable(&dir);
        state.create_wallet("ahorros").unwrap();
        let log = dir.join("nido.log");
        std::fs::create_dir(&log).unwrap();
        assert!(
            dispatch(&state, None, "setwalletspassword", &json!(["secreta"]))
                .await
                .is_err()
        );
        let info = dispatch(&state, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["encrypted"], false);
        assert_eq!(info["encryptionpending"], true);
        std::fs::remove_dir(&log).unwrap();
        std::fs::write(&log, "old private log").unwrap();
        dispatch(&state, None, "unlockwallets", &json!(["secreta"]))
            .await
            .unwrap();
        assert!(!log.exists());
        assert_eq!(
            dispatch(&state, None, "getappinfo", &json!([]))
                .await
                .unwrap()["encrypted"],
            true
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn the_wallets_password_changes_and_goes_with_the_current_one() {
        let dir = vault_dir("cambio");
        let s = encryptable(&dir);
        s.create_wallet("cormorant").unwrap();
        dispatch(&s, None, "setwalletspassword", &json!(["vieja"]))
            .await
            .unwrap();
        let wrong = dispatch(&s, None, "setwalletspassword", &json!(["nueva", "mala"]))
            .await
            .unwrap_err();
        assert_eq!(wrong.code, -14);
        dispatch(&s, None, "setwalletspassword", &json!(["nueva", "vieja"]))
            .await
            .unwrap();

        let s = encryptable(&dir);
        assert_eq!(
            dispatch(&s, None, "unlockwallets", &json!(["vieja"]))
                .await
                .unwrap_err()
                .code,
            -14
        );
        dispatch(&s, None, "unlockwallets", &json!(["nueva"]))
            .await
            .unwrap();
        let reply = dispatch(&s, None, "setwalletspassword", &json!(["", "nueva"]))
            .await
            .unwrap();
        assert_eq!(reply, json!({"encrypted": false}));
        assert!(
            std::fs::read_to_string(dir.join("core-wallets.json"))
                .unwrap()
                .contains("cormorant")
        );
        let s = encryptable(&dir);
        assert!(!s.locked());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_forgotten_password_deletes_the_wallets_and_starts_again() {
        let dir = vault_dir("olvido");
        let s = encryptable(&dir);
        s.create_wallet("cormorant").unwrap();
        s.names.set("0123456789abcdef", "Ahorros").unwrap();
        dispatch(&s, None, "setwalletspassword", &json!(["secreta"]))
            .await
            .unwrap();
        let unlocked = dispatch(&s, None, "forgetwallets", &json!([]))
            .await
            .unwrap_err();
        assert_eq!(unlocked.code, -8, "open wallets are not deleted by mistake");

        let s = encryptable(&dir);
        assert_eq!(
            dispatch(&s, None, "forgetwallets", &json!([]))
                .await
                .unwrap(),
            json!(true)
        );
        assert!(!s.locked());
        let info = dispatch(&s, None, "getappinfo", &json!([])).await.unwrap();
        assert_eq!(info["encrypted"], json!(false));
        assert!(!dir.join("core-wallets.json").exists() && !dir.join("wallet-names.json").exists());
        assert_eq!(s.names.get("0123456789abcdef"), None);
        assert_eq!(
            dispatch(&s, None, "listwallets", &json!([])).await.unwrap(),
            json!([])
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn offer(info: &Value) -> (Value, Value) {
        (info["offerpassword"].clone(), info["plainwallets"].clone())
    }

    #[tokio::test]
    async fn the_desktop_app_offers_a_password_until_it_is_skipped() {
        let dir = vault_dir("oferta");
        let app = || {
            let mut s = encryptable(&dir);
            s.desktop = Some(crate::state::Desktop {
                base: dir.clone(),
                supervised: true,
            });
            s
        };
        let s = app();
        let info = dispatch(&s, None, "getappinfo", &json!([])).await.unwrap();
        assert_eq!(
            offer(&info),
            (json!(true), json!(false)),
            "first opened: nothing in plain text yet"
        );
        s.create_wallet("cormorant").unwrap();
        let info = dispatch(&s, None, "getappinfo", &json!([])).await.unwrap();
        assert_eq!(
            offer(&info),
            (json!(true), json!(true)),
            "wallets kept in plain text"
        );

        assert_eq!(
            dispatch(&s, None, "skipwalletspassword", &json!([]))
                .await
                .unwrap(),
            json!(true)
        );
        let info = dispatch(&app(), None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            info["offerpassword"],
            json!(false),
            "not offered again once skipped"
        );
        assert_eq!(info["encrypted"], json!(false), "skipping sets no password");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn the_password_is_not_offered_again_once_set_or_removed() {
        let dir = vault_dir("oferta-puesta");
        let mut s = encryptable(&dir);
        s.desktop = Some(crate::state::Desktop {
            base: dir.clone(),
            supervised: true,
        });
        dispatch(&s, None, "setwalletspassword", &json!(["secreta"]))
            .await
            .unwrap();
        let info = dispatch(&s, None, "getappinfo", &json!([])).await.unwrap();
        assert_eq!(offer(&info), (json!(false), json!(false)));
        dispatch(&s, None, "setwalletspassword", &json!(["", "secreta"]))
            .await
            .unwrap();
        let info = dispatch(&s, None, "getappinfo", &json!([])).await.unwrap();
        assert_eq!(
            (info["encrypted"].clone(), info["offerpassword"].clone()),
            (json!(false), json!(false))
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn the_app_keeps_the_size_of_its_interface_for_every_network() {
        let dir = vault_dir("zoom");
        let app = |network: &str| {
            let mut s = AppState::new(
                network,
                "u",
                "p",
                vec![],
                None,
                Some(dir.join(network)),
                None,
            );
            s.desktop = Some(crate::state::Desktop {
                base: dir.clone(),
                supervised: true,
            });
            s
        };
        let info = dispatch(&app("signet"), None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["zoom"], json!(1.0), "normal size until one is chosen");
        assert_eq!(
            dispatch(&app("signet"), None, "setzoom", &json!([1.4]))
                .await
                .unwrap(),
            json!(1.4)
        );
        let info = dispatch(&app("bitcoin"), None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["zoom"], json!(1.4), "the same size on another network");

        for wrong in [json!([0.2]), json!([4]), json!(["grande"]), json!([])] {
            let e = dispatch(&app("signet"), None, "setzoom", &wrong)
                .await
                .unwrap_err();
            assert_eq!(
                (e.code, e.message.as_str()),
                (-8, "The size goes from 0.5 to 3"),
                "{wrong}"
            );
        }
        let info = dispatch(&app("signet"), None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["zoom"], json!(1.4), "a wrong size changes nothing");

        let service = dispatch(&state(), None, "setzoom", &json!([1.4]))
            .await
            .unwrap_err();
        assert_eq!(service.code, -8, "only the desktop app keeps it");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn the_app_keeps_its_language_for_every_network() {
        let dir = vault_dir("idioma");
        let app = |network: &str| {
            let mut s = AppState::new(
                network,
                "u",
                "p",
                vec![],
                None,
                Some(dir.join(network)),
                None,
            );
            s.desktop = Some(crate::state::Desktop {
                base: dir.clone(),
                supervised: true,
            });
            s
        };
        let info = dispatch(&app("signet"), None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["language"], json!(null), "none until one is chosen");
        assert_eq!(
            dispatch(&app("signet"), None, "setlanguage", &json!(["en"]))
                .await
                .unwrap(),
            json!("en")
        );
        let info = dispatch(&app("bitcoin"), None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            info["language"],
            json!("en"),
            "the same language on another network"
        );

        for wrong in [json!(["fr"]), json!([1]), json!([])] {
            let e = dispatch(&app("signet"), None, "setlanguage", &wrong)
                .await
                .unwrap_err();
            assert_eq!(
                (e.code, e.message.as_str()),
                (-8, "The language is es or en"),
                "{wrong}"
            );
        }
        let info = dispatch(&app("signet"), None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            info["language"],
            json!("en"),
            "a wrong language changes nothing"
        );

        let service = dispatch(&state(), None, "setlanguage", &json!(["en"]))
            .await
            .unwrap_err();
        assert_eq!(service.code, -8, "only the desktop app keeps it");
        assert_eq!(
            dispatch(&state(), None, "getappinfo", &json!([]))
                .await
                .unwrap()["language"],
            json!(null)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn empty_transport(source: &str, status: &str) -> Value {
        json!({"source": source, "state": status,
               "active": {"onion": 0, "unknown_exit": 0, "exit_countries": {}}})
    }

    #[test]
    fn a_configured_proxy_is_distinct_from_nidos_own_live_tor() {
        let mut app = state();
        app.socks5 = Some("127.0.0.1:9050".parse().unwrap());
        assert_eq!(
            tor_info(&app)["transport"],
            empty_transport("external_proxy", "unobservable")
        );
        app.strict_tor = Some(Arc::new(crate::tor::Tor::fake(crate::tor::Status::Ready)));
        assert_eq!(
            tor_info(&app)["transport"],
            empty_transport("arti", "ready")
        );
    }

    #[tokio::test]
    async fn the_app_turns_tor_on_for_its_next_start_on_every_network() {
        let dir = vault_dir("tor");
        let app = |network: &str, tor: Option<crate::tor::Status>| {
            let mut s = AppState::new(
                network,
                "u",
                "p",
                vec![],
                None,
                Some(dir.join(network)),
                None,
            );
            s.desktop = Some(crate::state::Desktop {
                base: dir.clone(),
                supervised: true,
            });
            s.tor = tor.map(|status| Arc::new(crate::tor::Tor::fake(status)));
            s
        };
        let info = dispatch(&app("signet", None), None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            info["tor"],
            json!({"transport": empty_transport("off", "off"), "enabled": false, "saved": true, "proxy": false, "level": "clearnet", "saved_level": "all", "chosen": false, "tx": {"tor": false, "saved": true}})
        );

        let off = app("signet", None);
        let on = dispatch(&off, None, "settor", &json!([true]))
            .await
            .unwrap();
        assert_eq!(on, json!({"tor": true, "restarting": true}));
        assert!(
            off.restart.load(std::sync::atomic::Ordering::SeqCst),
            "it starts again with Tor"
        );
        let info = dispatch(&app("bitcoin", None), None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["tor"]["saved"], json!(true), "kept for every network");
        let mut proxied = app("signet", None);
        proxied.socks5 = Some("127.0.0.1:9050".parse().unwrap());
        let info = dispatch(&proxied, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["tor"]["proxy"], json!(true), "--socks5: not direct");
        assert!(
            info["tor"].get("tx").is_none(),
            "--socks5: the proxy carries the transactions"
        );

        let starting = app("signet", Some(crate::tor::Status::Starting(0.25)));
        let info = dispatch(&starting, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            info["tor"],
            json!({"transport": empty_transport("arti", "starting"), "enabled": true, "saved": true, "tx_saved": true, "level": "all", "saved_level": "all", "chosen": true, "opened": {"onion": 0, "ip": 0, "name": 0}, "state": "starting", "progress": 0.25})
        );
        let same = dispatch(&starting, None, "settor", &json!([true]))
            .await
            .unwrap();
        assert_eq!(
            same,
            json!({"tor": true, "restarting": false}),
            "already with Tor: no restart"
        );
        let failed = app("signet", Some(crate::tor::Status::Failed("sin red".into())));
        let info = dispatch(&failed, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            info["tor"],
            json!({"transport": empty_transport("arti", "failed"), "enabled": true, "saved": true, "tx_saved": true, "level": "all", "saved_level": "all", "chosen": true, "opened": {"onion": 0, "ip": 0, "name": 0}, "state": "failed", "error": "sin red"})
        );
        let ready = app("signet", Some(crate::tor::Status::Ready));
        let info = dispatch(&ready, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["tor"]["state"], json!("ready"));
        assert_eq!(
            dispatch(&ready, None, "settor", &json!([false]))
                .await
                .unwrap(),
            json!({"tor": false, "restarting": true}),
            "and off again"
        );

        for wrong in [json!(["sí"]), json!([1]), json!([])] {
            let e = dispatch(&ready, None, "settor", &wrong).await.unwrap_err();
            assert_eq!(
                (e.code, e.message.as_str()),
                (-8, "Tor is on with true and off with false"),
                "{wrong}"
            );
        }
        let service = dispatch(&state(), None, "settor", &json!([true]))
            .await
            .unwrap_err();
        assert_eq!(
            (service.code, service.message.as_str()),
            (
                -8,
                "Only the desktop app keeps Tor on between starts: start Nido with --tor"
            )
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn in_clearnet_transactions_go_through_tor_unless_the_app_chooses_otherwise() {
        let dir = vault_dir("tx-tor");
        let app = |tx_tor: Option<crate::tor::Status>| {
            let mut s = AppState::new(
                "signet",
                "u",
                "p",
                vec![],
                None,
                Some(dir.join("signet")),
                None,
            );
            s.desktop = Some(crate::state::Desktop {
                base: dir.clone(),
                supervised: true,
            });
            s.tx_tor = tx_tor.map(|status| Arc::new(crate::tor::Tor::fake(status)));
            s
        };
        let starting = app(Some(crate::tor::Status::Starting(0.5)));
        let info = dispatch(&starting, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            info["tor"],
            json!({"transport": empty_transport("arti", "starting"), "enabled": false, "saved": true, "proxy": false, "level": "tx", "saved_level": "all", "chosen": false, "tx": {"tor": true, "saved": true, "state": "starting", "progress": 0.5}})
        );
        let failed = app(Some(crate::tor::Status::Failed("sin red".into())));
        let info = dispatch(&failed, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            info["tor"]["tx"],
            json!({"tor": true, "saved": true, "state": "failed", "error": "sin red"})
        );

        let off = dispatch(&starting, None, "settxtor", &json!([false]))
            .await
            .unwrap();
        assert_eq!(off, json!({"tor": false, "restarting": true}));
        assert!(
            starting.restart.load(std::sync::atomic::Ordering::SeqCst),
            "it starts again without Tor for them"
        );
        let clear = app(None);
        let info = dispatch(&clear, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            info["tor"]["tx"],
            json!({"tor": false, "saved": false}),
            "kept, and shown"
        );
        let same = dispatch(&clear, None, "settxtor", &json!([false]))
            .await
            .unwrap();
        assert_eq!(same, json!({"tor": false, "restarting": false}));
        let back = dispatch(&clear, None, "settxtor", &json!([true]))
            .await
            .unwrap();
        assert_eq!(
            back,
            json!({"tor": true, "restarting": true}),
            "and through Tor again"
        );

        let mut tor_mode = app(None);
        tor_mode.tor = Some(Arc::new(crate::tor::Tor::fake(crate::tor::Status::Ready)));
        let info = dispatch(&tor_mode, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert!(
            info["tor"].get("tx").is_none(),
            "Tor mode sends everything through Tor: no choice to show"
        );
        let kept = dispatch(&tor_mode, None, "settxtor", &json!([false]))
            .await
            .unwrap();
        assert_eq!(
            kept,
            json!({"tor": false, "restarting": false}),
            "kept for when Tor mode is off"
        );
        let info = dispatch(&tor_mode, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            info["tor"]["tx_saved"],
            json!(false),
            "so leaving Tor mode can say where they will go"
        );

        for wrong in [json!(["no"]), json!([0]), json!([])] {
            let e = dispatch(&clear, None, "settxtor", &wrong)
                .await
                .unwrap_err();
            assert_eq!(
                (e.code, e.message.as_str()),
                (
                    -8,
                    "Transactions go through Tor with true and through clearnet with false"
                ),
                "{wrong}"
            );
        }
        let mut regtest = AppState::new(
            "regtest",
            "u",
            "p",
            vec![],
            None,
            Some(dir.join("regtest")),
            None,
        );
        regtest.desktop = Some(crate::state::Desktop {
            base: dir.clone(),
            supervised: true,
        });
        let info = dispatch(&regtest, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert!(
            info["tor"].get("tx").is_none(),
            "regtest: local nodes, no Tor for them"
        );
        let r = dispatch(&regtest, None, "settxtor", &json!([true]))
            .await
            .unwrap();
        assert_eq!(r, json!({"tor": true, "restarting": false}));

        let tx = &bdk_wallet::bitcoin::constants::genesis_block(Network::Regtest).txdata[0];
        let hex = consensus::encode::serialize_hex(tx);
        let e = dispatch(&starting, None, "sendrawtransaction", &json!([hex]))
            .await
            .unwrap_err();
        assert_eq!(
            (e.code, e.message.as_str()),
            (
                -25,
                "Tor aún está arrancando (50 %): la transacción no ha salido. Vuelve a enviarla en un momento."
            )
        );
        let e = dispatch(&failed, None, "sendrawtransaction", &json!([hex]))
            .await
            .unwrap_err();
        assert_eq!(
            (e.code, e.message.as_str()),
            (
                -25,
                "Tor no ha podido arrancar (sin red): la transacción no ha salido. Revisa la conexión y reinicia Nido."
            )
        );
        let e = dispatch(&clear, None, "sendrawtransaction", &json!([hex]))
            .await
            .unwrap_err();
        assert_eq!(e.code, -9, "clearnet: no Tor to wait for");

        let by_hand = AppState::new("signet", "u", "p", vec![], None, None, None);
        let info = dispatch(&by_hand, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            info["tor"]["tx"],
            json!({"tor": false, "saved": false}),
            "--tx-clearnet by hand: warned too"
        );

        let service = dispatch(&state(), None, "settxtor", &json!([false]))
            .await
            .unwrap_err();
        assert_eq!(
            (service.code, service.message.as_str()),
            (
                -8,
                "Only the desktop app keeps this choice between starts: start Nido with --tx-clearnet"
            )
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn the_app_chooses_one_of_three_tor_levels_and_starts_in_the_middle_one() {
        let dir = vault_dir("tor-level");
        let app = |tor: bool, tx_tor: bool| {
            let mut s = AppState::new(
                "signet",
                "u",
                "p",
                vec![],
                None,
                Some(dir.join("signet")),
                None,
            );
            s.desktop = Some(crate::state::Desktop {
                base: dir.clone(),
                supervised: true,
            });
            let fake = || Arc::new(crate::tor::Tor::fake(crate::tor::Status::Ready));
            s.tor = tor.then(fake);
            s.tx_tor = tx_tor.then(fake);
            s
        };
        let level = |info: &Value| {
            (
                info["tor"]["level"].clone(),
                info["tor"]["saved_level"].clone(),
            )
        };
        let middle = app(false, true);
        let info = dispatch(&middle, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            level(&info),
            (json!("tx"), json!("all")),
            "nothing chosen: the next start goes all through Tor"
        );
        assert_eq!(
            info["tor"]["chosen"],
            json!(false),
            "the first start offers the choice"
        );

        let r = dispatch(&middle, None, "settorlevel", &json!(["all"]))
            .await
            .unwrap();
        assert_eq!(r, json!({"level": "all", "restarting": true}));
        assert!(middle.restart.load(std::sync::atomic::Ordering::SeqCst));
        assert!(
            crate::desktop::saved_tor(&dir),
            "blocks and transactions through Tor"
        );
        let all = app(true, false);
        let info = dispatch(&all, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(level(&info), (json!("all"), json!("all")));
        assert_eq!(
            info["tor"]["chosen"],
            json!(true),
            "chosen: not offered again"
        );

        let r = dispatch(&all, None, "settorlevel", &json!(["clearnet"]))
            .await
            .unwrap();
        assert_eq!(r, json!({"level": "clearnet", "restarting": true}));
        assert!(
            !crate::desktop::saved_tor(&dir) && !crate::desktop::saved_tx_tor(&dir),
            "nothing through Tor"
        );
        let clear = app(false, false);
        let info = dispatch(&clear, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(level(&info), (json!("clearnet"), json!("clearnet")));
        let same = dispatch(&clear, None, "settorlevel", &json!(["clearnet"]))
            .await
            .unwrap();
        assert_eq!(same, json!({"level": "clearnet", "restarting": false}));

        let r = dispatch(&clear, None, "settorlevel", &json!(["tx"]))
            .await
            .unwrap();
        assert_eq!(r, json!({"level": "tx", "restarting": true}));
        assert!(
            !crate::desktop::saved_tor(&dir) && crate::desktop::saved_tx_tor(&dir),
            "back in the middle"
        );

        let mut proxied = app(false, false);
        proxied.socks5 = Some("127.0.0.1:9050".parse().unwrap());
        let info = dispatch(&proxied, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            info["tor"]["level"],
            json!("proxy"),
            "--socks5: the proxy carries everything"
        );
        let r = dispatch(&proxied, None, "settorlevel", &json!(["all"]))
            .await
            .unwrap();
        assert_eq!(
            r,
            json!({"level": "all", "restarting": false}),
            "kept for a start without the proxy"
        );

        for wrong in [json!(["tor"]), json!([2]), json!([])] {
            let e = dispatch(&clear, None, "settorlevel", &wrong)
                .await
                .unwrap_err();
            assert_eq!(
                (e.code, e.message.as_str()),
                (-8, "The Tor level is clearnet, tx or all"),
                "{wrong}"
            );
        }
        let service = dispatch(&state(), None, "settorlevel", &json!(["all"]))
            .await
            .unwrap_err();
        assert_eq!(
            (service.code, service.message.as_str()),
            (
                -8,
                "Only the desktop app keeps the Tor level between starts: start Nido with --tor or --tx-clearnet"
            )
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn on_tails_or_whonix_the_app_offers_the_systems_tor_as_a_fourth_level() {
        let dir = vault_dir("system-tor");
        let tails = crate::desktop::SystemTor {
            name: "Tails",
            proxy: "127.0.0.1:9050".parse().unwrap(),
        };
        let app = |system: Option<&crate::desktop::SystemTor>, proxy: Option<SocketAddr>| {
            let mut s = AppState::new(
                "signet",
                "u",
                "p",
                vec![],
                None,
                Some(dir.join("signet")),
                proxy,
            );
            s.desktop = Some(crate::state::Desktop {
                base: dir.clone(),
                supervised: true,
            });
            s.system_tor = system.cloned();
            if proxy.is_none() {
                s.tx_tor = Some(Arc::new(crate::tor::Tor::fake(crate::tor::Status::Ready)));
            }
            s
        };
        let on_tails = app(Some(&tails), None);
        let info = dispatch(&on_tails, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            info["tor"]["system"],
            json!({"name": "Tails", "proxy": "127.0.0.1:9050"})
        );
        assert_eq!(
            info["tor"]["level"],
            json!("tx"),
            "offered, not taken until chosen"
        );

        let r = dispatch(&on_tails, None, "settorlevel", &json!(["system"]))
            .await
            .unwrap();
        assert_eq!(r, json!({"level": "system", "restarting": true}));
        assert_eq!(crate::desktop::saved_system_proxy(&dir), Some(tails.proxy));
        assert!(!crate::desktop::saved_tor(&dir), "Nido's own Tor stays off");

        let through = app(Some(&tails), Some(tails.proxy));
        let info = dispatch(&through, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            (&info["tor"]["level"], &info["tor"]["saved_level"]),
            (&json!("system"), &json!("system"))
        );
        let r = dispatch(&through, None, "settorlevel", &json!(["tx"]))
            .await
            .unwrap();
        assert_eq!(
            r,
            json!({"level": "tx", "restarting": true}),
            "leaving the system's Tor starts again"
        );
        assert_eq!(crate::desktop::saved_system_proxy(&dir), None);

        let elsewhere = app(None, None);
        let info = dispatch(&elsewhere, None, "getappinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["tor"]["system"], Value::Null);
        let e = dispatch(&elsewhere, None, "settorlevel", &json!(["system"]))
            .await
            .unwrap_err();
        assert_eq!(
            (e.code, e.message.as_str()),
            (-8, "The system's Tor is only offered on Tails and Whonix")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn without_the_desktop_app_no_password_is_offered() {
        let dir = vault_dir("oferta-servicio");
        let s = encryptable(&dir);
        let info = dispatch(&s, None, "getappinfo", &json!([])).await.unwrap();
        assert_eq!(
            (info["encryptable"].clone(), info["offerpassword"].clone()),
            (json!(true), json!(false))
        );
        let mut s = encryptable(&dir);
        s.desktop = Some(crate::state::Desktop {
            base: dir.clone(),
            supervised: false,
        });
        let info = dispatch(&s, None, "getappinfo", &json!([])).await.unwrap();
        assert_eq!(
            info["offerpassword"],
            json!(false),
            "Nido in a browser tab, not the app's window"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_locked_nido_still_stops() {
        let dir = vault_dir("apagar");
        let s = encryptable(&dir);
        dispatch(&s, None, "setwalletspassword", &json!(["secreta"]))
            .await
            .unwrap();
        let s = encryptable(&dir);
        assert!(s.locked());
        assert_eq!(
            dispatch(&s, None, "stop", &json!([])).await.unwrap(),
            json!("Nido stopping")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn download_info_reports_what_came_from_the_network() {
        crate::traffic::DOWNLOADED.add(1_000);
        let info = dispatch(&state(), None, "getdownloadinfo", &json!([]))
            .await
            .unwrap();
        // Other tests download too: at least what this one added.
        assert!(info["bytes"].as_u64().unwrap() >= 1_000, "{info}");
        assert!(info["rate"].as_u64().unwrap() >= 100, "{info}");
    }

    #[tokio::test]
    async fn disk_usage_adds_up_every_file_in_the_data_dir() {
        let none = dispatch(&state(), None, "getdiskusage", &json!([]))
            .await
            .unwrap();
        assert_eq!(none, json!({"data_dir": null, "bytes": 0}));

        let dir = std::env::temp_dir().join(format!("nido-disk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("filtros")).unwrap();
        std::fs::write(dir.join("headers-bitcoin.dat"), [0u8; 300]).unwrap();
        std::fs::write(dir.join("filtros").join("filters.dat"), [0u8; 1200]).unwrap();
        std::fs::write(dir.join("5a30f0f5f8686ee0.json"), [0u8; 40]).unwrap();
        std::fs::write(dir.join("wallet-names.json"), [0u8; 2]).unwrap();
        std::fs::write(dir.join("peers-bitcoin.txt"), [0u8; 7]).unwrap();
        let s = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        let usage = dispatch(&s, None, "getdiskusage", &json!([]))
            .await
            .unwrap();
        assert_eq!(usage["bytes"], json!(1549));
        assert_eq!(usage["data_dir"], json!(dir.display().to_string()));
        assert_eq!(
            usage["parts"],
            json!({"headers": 300, "filters": 1200, "blocks": 0, "wallets": 42, "other": 7})
        );
        assert_eq!(usage["peak"]["bytes"], json!(1549));

        // The peak is kept on disk and stays when the data dir shrinks.
        std::fs::remove_file(dir.join("filtros").join("filters.dat")).unwrap();
        let s = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        let usage = dispatch(&s, None, "getdiskusage", &json!([]))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(usage["parts"]["filters"], json!(0));
        assert_eq!(usage["peak"]["bytes"], json!(1549));
        assert!(usage["peak"]["at"].as_u64().unwrap() > 1_700_000_000);
    }

    #[tokio::test]
    async fn the_filter_store_is_switched_on_and_off_over_rpc() {
        let without = dispatch(&state(), None, "setfilterstore", &json!([true, 0]))
            .await
            .unwrap_err();
        assert_eq!(without.code, -8);

        let dir = std::env::temp_dir().join(format!("nido-setstore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut s = state();
        let config = crate::scanner::NodeConfig::new(
            Network::Regtest,
            s.peer_book.clone(),
            None,
            None,
            None,
        );
        s.filter_store = Some(crate::filter_store::Control::new(&dir, config));
        let off = dispatch(&s, None, "getfilterstoreinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            (&off["enabled"], &off["available"], &off["paused"]),
            (&json!(false), &json!(true), &json!(false))
        );
        assert!(off.get("free_bytes").is_some());
        let on = dispatch(&s, None, "setfilterstore", &json!([true, 709_632]))
            .await
            .unwrap();
        assert_eq!(
            (
                on["enabled"].clone(),
                on["from"].clone(),
                on["paused"].clone()
            ),
            (json!(true), json!(709_632), json!(false))
        );
        let off = dispatch(&s, None, "setfilterstore", &json!([false]))
            .await
            .unwrap();
        assert_eq!(
            (&off["enabled"], &off["available"]),
            (&json!(false), &json!(true))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_filter_download_is_paused_and_resumed_over_rpc() {
        let without = dispatch(&state(), None, "setfilterpause", &json!([true]))
            .await
            .unwrap_err();
        assert_eq!(without.code, -8);

        let dir = std::env::temp_dir().join(format!("nido-pausestore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut s = state();
        let config = crate::scanner::NodeConfig::new(
            Network::Regtest,
            s.peer_book.clone(),
            None,
            None,
            None,
        );
        s.filter_store = Some(crate::filter_store::Control::new(&dir, config));
        let off = dispatch(&s, None, "setfilterpause", &json!([true]))
            .await
            .unwrap_err();
        assert_eq!(off.code, -8, "nothing to pause while the store is off");
        let bad = dispatch(&s, None, "setfilterpause", &json!(["yes"]))
            .await
            .unwrap_err();
        assert_eq!(bad.code, -8);

        dispatch(&s, None, "setfilterstore", &json!([true, 100]))
            .await
            .unwrap();
        let paused = dispatch(&s, None, "setfilterpause", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            (&paused["enabled"], &paused["paused"], &paused["from"]),
            (&json!(true), &json!(true), &json!(100))
        );
        assert_eq!(paused["progress"]["phase"], json!("paused"));
        let info = dispatch(&s, None, "getfilterstoreinfo", &json!([]))
            .await
            .unwrap();
        assert_eq!(info["paused"], json!(true));
        assert!(info.get("free_bytes").is_some());
        let resumed = dispatch(&s, None, "setfilterpause", &json!([false]))
            .await
            .unwrap();
        assert_eq!(
            (&resumed["enabled"], &resumed["paused"]),
            (&json!(true), &json!(false))
        );
        dispatch(&s, None, "setfilterstore", &json!([false]))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn peer_status_reports_connected_and_known_peers() {
        let s = state();
        let offer = s.peer_book.offer(1);
        s.peer_book.set_connected(
            offer.node,
            &[bip157::AddrV2::Ipv4("1.2.3.4".parse().unwrap())],
        );
        s.peer_book
            .observe(offer.node, &["1.2.3.4".parse().unwrap()]);
        let status = dispatch(&s, None, "getpeerstatus", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            status,
            json!({"connected": 1, "known": 1, "filter_peers": 0, "onion_filter_peers": 0, "searching": false, "proxy": false, "connections": [{"address": "1.2.3.4", "country": "AU", "filters": false, "filters_per_second": null, "headers": true}]})
        );
    }

    #[tokio::test]
    async fn peer_status_says_when_a_node_is_still_looking_for_filter_peers_through_a_proxy() {
        let mut s = state();
        s.socks5 = Some("127.0.0.1:9050".parse().unwrap());
        let offer = s.peer_book.offer_filter_peers(1);
        s.peer_book.set_fed(offer.node, false);
        s.peer_book.add_onions(&[([7; 32], 8333)]);
        let status = dispatch(&s, None, "getpeerstatus", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            (
                &status["searching"],
                &status["proxy"],
                &status["onion_filter_peers"]
            ),
            (&json!(true), &json!(true), &json!(1))
        );
    }

    // Sparrow's "Scan for previous transactions?" re-imports the SAME descriptor with an
    // earlier birthday; listdescriptors must then report that one entry with the new date.
    #[tokio::test]
    async fn reimport_same_descriptor_replaces_its_entry() {
        let s = state();
        dispatch(&s, Some("cormorant"), "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        dispatch(
            &s,
            Some("cormorant"),
            "importdescriptors",
            &ext_only_with(DESC_A, json!("now")),
        )
        .await
        .unwrap();
        dispatch(
            &s,
            Some("cormorant"),
            "importdescriptors",
            &ext_only_with(DESC_A, json!(1739948014)),
        )
        .await
        .unwrap();
        let r = dispatch(&s, Some("cormorant"), "listdescriptors", &json!([false]))
            .await
            .unwrap();
        let descs = r["descriptors"].as_array().unwrap();
        assert_eq!(descs.len(), 1, "same descriptor must not be duplicated");
        assert_eq!(descs[0]["timestamp"], json!(1739948014));
    }

    // Previous behaviour still holds: different descriptors accumulate in the pooled wallet.
    #[tokio::test]
    async fn import_of_different_descriptors_accumulates() {
        let s = state();
        dispatch(&s, Some("cormorant"), "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        dispatch(
            &s,
            Some("cormorant"),
            "importdescriptors",
            &ext_only_with(DESC_A, json!(0)),
        )
        .await
        .unwrap();
        dispatch(
            &s,
            Some("cormorant"),
            "importdescriptors",
            &ext_only_with(DESC_B, json!(0)),
        )
        .await
        .unwrap();
        let r = dispatch(&s, Some("cormorant"), "listdescriptors", &json!([false]))
            .await
            .unwrap();
        assert_eq!(r["descriptors"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn node_level_methods_work_without_wallet() {
        let s = state();
        let r = dispatch(&s, None, "getnetworkinfo", &json!([]))
            .await
            .unwrap();
        assert!(r["version"].as_u64().unwrap() >= 240000); // Cormorant exige v24+
        // Sparrow shows the subversion under "Server Banner" when testing the connection.
        let banner = r["subversion"].as_str().unwrap();
        let (agent, about) = banner
            .split_once('\n')
            .expect("the agent, then what Nido is");
        assert_eq!(agent, format!("/Nido:{}/", env!("CARGO_PKG_VERSION")));
        assert!(
            about.contains("BIP 157/158") && about.contains("Sparrow"),
            "{about}"
        );
        assert!(
            about.ends_with("Nido es un proyecto de Semilla Bitcoin: semillabitcoin.com"),
            "who makes it: {about}"
        );
        // Sparrow wraps it to its box: a line break of ours would leave a short line behind.
        assert!(!about.contains('\n'), "one paragraph: {about:?}");
        let e = dispatch(&s, None, "nosuchmethod", &json!([]))
            .await
            .unwrap_err();
        assert_eq!(e.code, -32601);
    }

    /// A Nido with one wallet that sent `a` and replaced it with `b`, as Cormorant sees it.
    async fn replaced_send() -> (AppState, Arc<Engine>, Transaction, Transaction) {
        use crate::engine::rbf_support::*;
        let s = state();
        s.create_wallet("cormorant").unwrap();
        let e = Arc::new(engine());
        let prev = fund(&e, 1).await;
        let a = spend(&e, prev, 1_000).await;
        let b = spend(&e, prev, 2_000).await;
        e.track_unconfirmed(a.clone()).await;
        e.track_unconfirmed(b.clone()).await;
        s.engines.write().await.push(e.clone());
        (s, e, a, b)
    }

    fn listed(r: &Value, tx: &Transaction) -> Vec<Value> {
        let txid = tx.compute_txid().to_string();
        r["transactions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|t| t["txid"] == json!(txid))
            .cloned()
            .collect()
    }

    #[tokio::test]
    async fn listsinceblock_shows_a_replaced_send_beside_its_replacement_as_core_does() {
        let (s, _e, a, b) = replaced_send().await;
        let (ta, tb) = (a.compute_txid().to_string(), b.compute_txid().to_string());
        let r = dispatch(
            &s,
            Some("cormorant"),
            "listsinceblock",
            &json!([null, 1, true, true, true]),
        )
        .await
        .unwrap();
        assert_eq!(r["removed"], json!([]));
        let replaced = listed(&r, &a);
        assert!(!replaced.is_empty(), "{r}");
        for t in &replaced {
            assert_eq!(t["confirmations"], json!(0));
            assert_eq!(t["trusted"], json!(false));
            assert_eq!(t["walletconflicts"], json!([tb]));
            // Core names the replacement in both while it is in the mempool.
            assert_eq!(t["mempoolconflicts"], json!([tb]));
            assert!(t.get("replaced_by_txid").is_none());
        }
        let replacement = listed(&r, &b);
        assert!(!replacement.is_empty());
        for t in &replacement {
            assert_eq!(t["trusted"], json!(true));
            assert_eq!(t["walletconflicts"], json!([ta]));
        }
        // What Cormorant asks next: the replaced one is not in the mempool, the other is.
        let err = dispatch(&s, Some("cormorant"), "getmempoolentry", &json!([ta]))
            .await
            .unwrap_err();
        assert_eq!(err.code, -5);
        dispatch(&s, Some("cormorant"), "getmempoolentry", &json!([tb]))
            .await
            .unwrap();
        let tx = dispatch(
            &s,
            Some("cormorant"),
            "gettransaction",
            &json!([ta, true, false]),
        )
        .await
        .unwrap();
        assert_eq!(tx["confirmations"], json!(0));
        assert_eq!(tx["trusted"], json!(false));
        assert_eq!(tx["walletconflicts"], json!([tb]));
        let tx = dispatch(
            &s,
            Some("cormorant"),
            "gettransaction",
            &json!([tb, true, false]),
        )
        .await
        .unwrap();
        assert_eq!(tx["trusted"], json!(true));
        assert_eq!(tx["walletconflicts"], json!([ta]));
    }

    #[tokio::test]
    async fn once_the_replacement_confirms_the_replaced_send_is_listed_at_minus_one() {
        let (s, e, a, b) = replaced_send().await;
        crate::engine::rbf_support::confirm(&e, &b, 2).await;
        let (ta, tb) = (a.compute_txid().to_string(), b.compute_txid().to_string());
        let r = dispatch(
            &s,
            Some("cormorant"),
            "listsinceblock",
            &json!([null, 1, true, true, true]),
        )
        .await
        .unwrap();
        let replaced = listed(&r, &a);
        // Core lists only its sends: a receive of it at a negative depth is left out.
        assert!(
            !replaced.is_empty() && replaced.iter().all(|t| t["category"] == json!("send")),
            "{r}"
        );
        for t in &replaced {
            assert_eq!(t["confirmations"], json!(-1));
            assert_eq!(t["trusted"], json!(false));
            assert_eq!(t["walletconflicts"], json!([tb]));
            assert!(t.get("blockhash").is_none_or(Value::is_null));
        }
        for t in &listed(&r, &b) {
            assert_eq!(t["confirmations"], json!(1));
            assert!(
                t.get("trusted").is_none(),
                "Core prints trusted only unconfirmed"
            );
            assert_eq!(t["walletconflicts"], json!([ta]));
        }
        let tx = dispatch(
            &s,
            Some("cormorant"),
            "gettransaction",
            &json!([ta, true, false]),
        )
        .await
        .unwrap();
        assert_eq!(tx["confirmations"], json!(-1));
        assert_eq!(tx["walletconflicts"], json!([tb]));
        assert!(
            tx["details"]
                .as_array()
                .unwrap()
                .iter()
                .all(|d| d["category"] == json!("send"))
        );
    }

    #[tokio::test]
    async fn getrawtransaction_still_does_not_find_a_replaced_send_as_before() {
        let (s, _e, a, b) = replaced_send().await;
        let err = dispatch(
            &s,
            None,
            "getrawtransaction",
            &json!([a.compute_txid().to_string(), true]),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, -5, "Core without txindex does not have it either");
        assert!(
            dispatch(
                &s,
                None,
                "getrawtransaction",
                &json!([b.compute_txid().to_string()])
            )
            .await
            .is_ok()
        );
    }

    #[tokio::test]
    async fn the_page_counts_a_replaced_send_once() {
        let (s, _e, _a, _b) = replaced_send().await;
        let status = dispatch(&s, None, "getscanstatus", &json!([]))
            .await
            .unwrap();
        assert_eq!(
            status[0]["txs"],
            json!(2),
            "the funding and the replacement"
        );
    }
}
