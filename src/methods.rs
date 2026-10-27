//! Dispatch for the emulated Bitcoin Core RPC methods.
//!
//! When the Kyoto+BDK engine is running (started on importdescriptors), the read
//! methods are served from the synced wallet state. Before that, skeleton
//! behaviour applies. Response shapes and consumed fields follow
//! docs/cormorant-rpc-spec.md (verified against Cormorant's source, paso 2).

use std::str::FromStr;
use std::sync::Arc;

use bdk_kyoto::HashCheckpoint;
use bdk_wallet::bitcoin::{consensus, BlockHash, Transaction, Txid};
use serde_json::{json, Value};

use crate::engine::{Engine, TxInfo};
use crate::state::{fake_txid, AppState};

#[derive(Debug)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

impl RpcError {
    fn new(code: i64, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }

    fn no_wallet() -> Self {
        Self::new(-18, "Requested wallet does not exist or is not loaded")
    }
}

fn param_u64(params: &Value, idx: usize) -> u64 {
    params.get(idx).and_then(Value::as_u64).unwrap_or(0)
}

fn param_str<'a>(params: &'a Value, idx: usize) -> &'a str {
    params.get(idx).and_then(Value::as_str).unwrap_or_default()
}

fn require_wallet<'a>(state: &AppState, wallet: Option<&'a str>) -> Result<&'a str, RpcError> {
    let w = wallet.ok_or_else(RpcError::no_wallet)?;
    if state.wallet_exists(w) {
        Ok(w)
    } else {
        Err(RpcError::no_wallet())
    }
}

async fn engine(state: &AppState) -> Option<Arc<Engine>> {
    state.engine.read().await.clone()
}

/// listsinceblock / gettransaction tx entry.
fn tx_json(t: &TxInfo) -> Value {
    json!({
        "address": t.address,
        "parent_descs": t.parent_descs,
        "category": t.category,
        "amount": t.amount_btc,
        "vout": 0,
        "confirmations": t.confirmations,
        "txid": t.txid.to_string(),
        "blockhash": t.blockhash.map(|h| h.to_string()),
        "blockheight": t.height,
        "walletconflicts": [],
        "mempoolconflicts": [],
    })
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

/// Start the engine from the imported descriptors, if not already running.
async fn maybe_start_engine(state: &AppState, entries: &[Value]) {
    if state.engine.read().await.is_some() {
        return;
    }
    let (Some(external), Some(change)) = (extract_desc(entries, false), extract_desc(entries, true))
    else {
        tracing::warn!("importdescriptors sin descriptores externo+cambio rangeados; motor no arrancado");
        return;
    };

    let cp = match &state.birthday {
        Some((h, hash)) => match HashCheckpoint::try_from((*h, hash.as_str())) {
            Ok(cp) => cp,
            Err(e) => {
                tracing::error!("checkpoint de nacimiento invalido: {e}; usando genesis");
                HashCheckpoint::from_genesis(state.network_kind)
            }
        },
        None => HashCheckpoint::from_genesis(state.network_kind),
    };

    match Engine::start(&external, &change, state.network_kind, cp, 1000, &state.peers) {
        Ok(eng) => {
            tracing::info!("motor Kyoto arrancado (external={external})");
            *state.engine.write().await = Some(Arc::new(eng));
        }
        Err(e) => tracing::error!("no se pudo arrancar el motor: {e}"),
    }
}

pub async fn dispatch(
    state: &AppState,
    wallet: Option<&str>,
    method: &str,
    params: &Value,
) -> Result<Value, RpcError> {
    match method {
        // --- node / handshake ---
        "getnetworkinfo" => Ok(json!({
            "version": 310100,
            "subversion": "/Satoshi:31.1.0/",
            "protocolversion": 70016,
            "localrelay": true,
            "networkactive": true,
            "connections": 1,
            "connections_in": 0,
            "connections_out": 1,
            "networks": [],
            "relayfee": 0.00001000,
            "incrementalfee": 0.00001000,
            "warnings": [],
        })),
        "getblockchaininfo" => {
            if let Some(eng) = engine(state).await {
                let (h, hash) = eng.tip().await;
                let synced = eng.is_synced();
                Ok(json!({
                    "chain": state.network,
                    "blocks": h,
                    "headers": h,
                    "bestblockhash": hash.to_string(),
                    "difficulty": 1,
                    "time": 1296688602,
                    "mediantime": 1296688602,
                    "verificationprogress": if synced { 1.0 } else { eng.progress() / 100.0 },
                    "initialblockdownload": !synced,
                    "pruned": false,
                    "size_on_disk": 0,
                    "warnings": [],
                }))
            } else {
                let (h, hash) = state.stub_tip();
                Ok(json!({
                    "chain": state.network, "blocks": h, "headers": h, "bestblockhash": hash,
                    "difficulty": 4.656542373906925e-10, "time": 1296688602, "mediantime": 1296688602,
                    "verificationprogress": 1.0, "initialblockdownload": false, "pruned": false,
                    "size_on_disk": 0, "warnings": [],
                }))
            }
        }
        "getwalletinfo" => {
            let w = require_wallet(state, wallet)?;
            let scanning = match engine(state).await {
                Some(eng) if !eng.is_synced() => json!({
                    "duration": eng.elapsed_secs(),
                    "progress": eng.progress() / 100.0,
                }),
                _ => json!(false),
            };
            Ok(json!({"walletname": w, "scanning": scanning}))
        }
        "uptime" => Ok(json!(state.uptime_secs())),
        "getblockhash" => {
            let height = param_u64(params, 0);
            if let Some(eng) = engine(state).await {
                if let Some(h) = eng.block_hash(height as u32).await {
                    return Ok(json!(h.to_string()));
                }
            }
            Ok(json!(state.stub_block_hash(height)))
        }
        "getblockheader" => {
            let hash_str = param_str(params, 0);
            let verbose = params.get(1).and_then(Value::as_bool).unwrap_or(true);
            if let Some(eng) = engine(state).await {
                if let Ok(hash) = BlockHash::from_str(hash_str) {
                    if let Some((height, h)) = eng.get_header(hash).await {
                        let (tip_h, _) = eng.tip().await;
                        if !verbose {
                            return Ok(json!(consensus::encode::serialize_hex(&h)));
                        }
                        return Ok(json!({
                            "hash": hash_str,
                            "confirmations": (tip_h as i64 - height as i64 + 1).max(0),
                            "height": height,
                            "version": h.version.to_consensus(),
                            "versionHex": format!("{:08x}", h.version.to_consensus()),
                            "merkleroot": h.merkle_root.to_string(),
                            "time": h.time,
                            "mediantime": h.time,
                            "nonce": h.nonce,
                            "bits": format!("{:08x}", h.bits.to_consensus()),
                            "previousblockhash": h.prev_blockhash.to_string(),
                            "nTx": 0,
                        }));
                    }
                }
            }
            // Fallback (no engine / unknown hash): genesis-ish stub.
            Ok(json!({
                "hash": hash_str,
                "confirmations": 1, "height": 0, "version": 1, "versionHex": "00000001",
                "merkleroot": "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
                "time": 1296688602, "mediantime": 1296688602, "nonce": 2, "bits": "207fffff",
                "difficulty": 4.656542373906925e-10,
                "chainwork": "0000000000000000000000000000000000000000000000000000000000000002",
                "nTx": 1,
            }))
        }
        "getblockstats" => Ok(json!({
            "height": param_u64(params, 0),
            "blockhash": state.stub_block_hash(param_u64(params, 0)),
            "avgfeerate": 0,
            "feerate_percentiles": [0, 0, 0, 0, 0],
        })),

        // --- wallet lifecycle ---
        "listwallets" => Ok(json!(state.list_wallets())),
        "loadwallet" => {
            let name = param_str(params, 0);
            if state.wallet_exists(name) {
                Ok(json!({"name": name, "warnings": []}))
            } else {
                Err(RpcError::new(
                    -18,
                    format!("Wallet file verification failed. Failed to load database path '{name}'. Path does not exist."),
                ))
            }
        }
        "createwallet" => {
            let name = param_str(params, 0);
            state.create_wallet(name);
            Ok(json!({"name": name, "warnings": []}))
        }
        "listdescriptors" => {
            let w = require_wallet(state, wallet)?;
            // Core returns `range` as [start, end] (array) and `timestamp` as a number;
            // Cormorant fails to deserialize if `range` is a bare integer.
            let descs: Vec<Value> = state
                .descriptors(w)
                .iter()
                .map(|e| {
                    let range = e.get("range").and_then(Value::as_u64).unwrap_or(1000);
                    json!({
                        "desc": e.get("desc").cloned().unwrap_or(Value::Null),
                        "timestamp": e.get("timestamp").and_then(Value::as_u64).unwrap_or(0),
                        "active": e.get("active").and_then(Value::as_bool).unwrap_or(false),
                        "internal": e.get("internal").and_then(Value::as_bool).unwrap_or(false),
                        "range": [0, range],
                        "next": 0,
                    })
                })
                .collect();
            Ok(json!({"wallet_name": w, "descriptors": descs}))
        }
        "importdescriptors" => {
            let w = require_wallet(state, wallet)?;
            let entries = params.get(0).and_then(Value::as_array).cloned().unwrap_or_default();
            let count = entries.len();
            state.import_descriptors(w, entries.clone());
            maybe_start_engine(state, &entries).await;
            Ok(Value::Array((0..count).map(|_| json!({"success": true})).collect()))
        }

        // --- sync / history ---
        "listsinceblock" => {
            require_wallet(state, wallet)?;
            if let Some(eng) = engine(state).await {
                let (_, tip_hash) = eng.tip().await;
                let txs: Vec<Value> = eng.transactions().await.iter().map(tx_json).collect();
                Ok(json!({"transactions": txs, "removed": [], "lastblock": tip_hash.to_string()}))
            } else {
                let (_, hash) = state.stub_tip();
                Ok(json!({"transactions": [], "removed": [], "lastblock": hash}))
            }
        }
        "gettransaction" => {
            require_wallet(state, wallet)?;
            let txid = Txid::from_str(param_str(params, 0))
                .map_err(|_| RpcError::new(-5, "Invalid or non-wallet transaction id"))?;
            if let Some(eng) = engine(state).await {
                if let Some(info) = eng.transaction(txid).await {
                    let mut v = tx_json(&info);
                    v["details"] = json!([{
                        "address": info.address,
                        "parent_descs": info.parent_descs,
                        "category": info.category,
                        "amount": info.amount_btc,
                        "vout": 0,
                    }]);
                    v["hex"] = json!(info.hex);
                    return Ok(v);
                }
            }
            Err(RpcError::new(-5, "Invalid or non-wallet transaction id"))
        }

        // --- mempool / fees (mempool is C3; empty for now) ---
        "estimatesmartfee" => Ok(json!({
            "errors": ["Insufficient data or no feerate found"],
            "blocks": 0,
        })),
        "getmempoolinfo" => Ok(json!({
            "loaded": true, "size": 0, "bytes": 0, "usage": 0, "maxmempool": 300000000,
            "mempoolminfee": 0.00001000, "minrelaytxfee": 0.00001000,
            "incrementalrelayfee": 0.00001000, "unbroadcastcount": 0, "fullrbf": true,
        })),
        "getrawmempool" => Ok(json!([])),
        "getmempoolentry" => Err(RpcError::new(-5, "Transaction not in mempool")),

        // --- broadcast ---
        "sendrawtransaction" => {
            let hex = param_str(params, 0);
            if let Some(eng) = engine(state).await {
                let tx: Transaction = consensus::encode::deserialize_hex(hex)
                    .map_err(|e| RpcError::new(-22, format!("TX decode failed: {e}")))?;
                let txid = eng
                    .broadcast(tx)
                    .await
                    .map_err(|e| RpcError::new(-25, format!("broadcast failed: {e}")))?;
                Ok(json!(txid.to_string()))
            } else {
                Ok(json!(fake_txid(hex)))
            }
        }

        other => Err(RpcError::new(-32601, format!("Method not found: {other}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AppState;

    fn state() -> AppState {
        AppState::new("regtest", "u", "p", vec![], None)
    }

    // External-only descriptors: maybe_start_engine won't start a real sync (needs
    // external+change), so these tests touch no network.
    fn ext_only() -> Value {
        json!([[{"desc":"wpkh(tpubDDMzuftV5wjCfAa9hgkVbqMDeFNiaqF2XGEdMkSak6Cis2PtB6Dsuz9LmzcixXgm7bDaeazF1t6SVaLQb2aeNVr9ZzHe1yRt9e4SLojDu4G/0/*)","active":true,"internal":false,"timestamp":0,"range":1000}]])
    }

    #[tokio::test]
    async fn wallet_scoped_methods_need_the_wallet() {
        let s = state();
        // Before createwallet, wallet-scoped calls are -18 (not a silent empty).
        let e = dispatch(&s, Some("cormorant"), "listsinceblock", &json!([]))
            .await
            .unwrap_err();
        assert_eq!(e.code, -18);
        dispatch(&s, Some("cormorant"), "createwallet", &json!(["cormorant"]))
            .await
            .unwrap();
        let r = dispatch(&s, Some("cormorant"), "listsinceblock", &json!([null, 1, true, true, true]))
            .await
            .unwrap();
        assert!(r.get("transactions").is_some());
    }

    #[tokio::test]
    async fn loadwallet_missing_is_minus18() {
        let e = dispatch(&state(), Some("cormorant"), "loadwallet", &json!(["cormorant", true]))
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
        assert!(r["descriptors"][0]["range"].is_array(), "range debe ser array");
    }

    #[tokio::test]
    async fn node_level_methods_work_without_wallet() {
        let s = state();
        let r = dispatch(&s, None, "getnetworkinfo", &json!([])).await.unwrap();
        assert!(r["version"].as_u64().unwrap() >= 240000); // Cormorant exige v24+
        let e = dispatch(&s, None, "nosuchmethod", &json!([])).await.unwrap_err();
        assert_eq!(e.code, -32601);
    }
}
