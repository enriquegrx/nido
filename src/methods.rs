//! Dispatch for the emulated Bitcoin Core RPC methods.
//!
//! These are skeleton stubs: response shapes mirror what Cormorant received in the
//! captured traffic (`docs/cormorant-rpc-spec.md`) so Sparrow can complete its
//! handshake and wallet setup. They return empty/placeholder data until the
//! Kyoto + BDK engine is wired in.

use serde_json::{json, Value};

use crate::state::{fake_txid, AppState};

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

/// Wallet-scoped methods require the wallet to exist (created/loaded), exactly
/// like Bitcoin Core: otherwise they return -18. Returning success here (as the
/// first skeleton did) makes Cormorant believe the wallet already exists and skip
/// `createwallet`, so the engine never gets the create signal.
fn require_wallet<'a>(state: &AppState, wallet: Option<&'a str>) -> Result<&'a str, RpcError> {
    let w = wallet.ok_or_else(RpcError::no_wallet)?;
    if state.wallet_exists(w) {
        Ok(w)
    } else {
        Err(RpcError::no_wallet())
    }
}

pub fn dispatch(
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
            "connections": 0,
            "connections_in": 0,
            "connections_out": 0,
            "networks": [],
            "relayfee": 0.00001000,
            "incrementalfee": 0.00001000,
            "warnings": [],
        })),
        "getblockchaininfo" => {
            let (height, hash) = state.tip();
            Ok(json!({
                "chain": state.network,
                "blocks": height,
                "headers": height,
                "bestblockhash": hash,
                "difficulty": 4.656542373906925e-10,
                "time": 1296688602,
                "mediantime": 1296688602,
                "verificationprogress": 1.0,
                "initialblockdownload": false,
                "pruned": false,
                "size_on_disk": 0,
                "warnings": [],
            }))
        }
        "uptime" => Ok(json!(state.uptime_secs())),
        "getblockhash" => Ok(json!(state.block_hash(param_u64(params, 0)))),
        // Verbose header for the regtest genesis block (height 0 only in the
        // skeleton). Fields per step-2 analysis: height, version, merkleroot,
        // time, nonce, bits, previousblockhash. Genesis has no previousblockhash.
        "getblockheader" => Ok(json!({
            "hash": param_str(params, 0),
            "confirmations": 1,
            "height": 0,
            "version": 1,
            "versionHex": "00000001",
            "merkleroot": "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
            "time": 1296688602,
            "mediantime": 1296688602,
            "nonce": 2,
            "bits": "207fffff",
            "difficulty": 4.656542373906925e-10,
            "chainwork": "0000000000000000000000000000000000000000000000000000000000000002",
            "nTx": 1,
        })),
        "getblockstats" => Ok(json!({
            "height": param_u64(params, 0),
            "blockhash": state.block_hash(param_u64(params, 0)),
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
            Ok(json!({"wallet_name": w, "descriptors": state.descriptors(w)}))
        }
        "importdescriptors" => {
            let w = require_wallet(state, wallet)?;
            let entries = params.get(0).and_then(Value::as_array).cloned().unwrap_or_default();
            let count = entries.len();
            state.import_descriptors(w, entries);
            Ok(Value::Array((0..count).map(|_| json!({"success": true})).collect()))
        }

        // --- sync / history ---
        "listsinceblock" => {
            require_wallet(state, wallet)?;
            let (_, hash) = state.tip();
            Ok(json!({"transactions": [], "removed": [], "lastblock": hash}))
        }
        "gettransaction" => {
            require_wallet(state, wallet)?;
            Err(RpcError::new(-5, "Invalid or non-wallet transaction id"))
        }

        // --- mempool / fees ---
        "estimatesmartfee" => Ok(json!({
            "errors": ["Insufficient data or no feerate found"],
            "blocks": 0,
        })),
        "getmempoolinfo" => Ok(json!({
            "loaded": true,
            "size": 0,
            "bytes": 0,
            "usage": 0,
            "maxmempool": 300000000,
            "mempoolminfee": 0.00001000,
            "minrelaytxfee": 0.00001000,
            "incrementalrelayfee": 0.00001000,
            "unbroadcastcount": 0,
            "fullrbf": true,
        })),
        "getrawmempool" => Ok(json!([])),
        "getmempoolentry" => Err(RpcError::new(-5, "Transaction not in mempool")),

        // --- broadcast ---
        "sendrawtransaction" => Ok(json!(fake_txid(param_str(params, 0)))),

        other => Err(RpcError::new(-32601, format!("Method not found: {other}"))),
    }
}
