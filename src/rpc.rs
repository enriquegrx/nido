//! HTTP + JSON-RPC plumbing: Basic auth, path-aware handlers (`/` and
//! `/wallet/<name>`), and single/batch request dispatch.

use std::sync::Arc;

use axum::{
    Json,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

use crate::methods;
use crate::state::AppState;

/// Accept only the configured endpoint, an address on the listener, or an explicit proxy authority.
pub fn accepts_host(
    authority: &axum::http::uri::Authority,
    bound: std::net::SocketAddr,
    bind_name: &str,
    allowed: &[axum::http::uri::Authority],
) -> bool {
    if authority.as_str().contains('@') {
        return false;
    }
    if allowed.contains(authority) {
        return true;
    }
    if authority.port_u16().unwrap_or(80) != bound.port() {
        return false;
    }
    let host = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if host.eq_ignore_ascii_case(bind_name) {
        return true;
    }
    if host.eq_ignore_ascii_case("localhost") {
        return bound.ip().is_loopback() || bound.ip().is_unspecified();
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip == bound.ip() || bound.ip().is_unspecified())
}

pub async fn handle_root(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle(state, None, headers, body).await
}

pub async fn handle_wallet(
    State(state): State<Arc<AppState>>,
    Path(wallet): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle(state, Some(wallet), headers, body).await
}

async fn handle(
    state: Arc<AppState>,
    wallet: Option<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !same_origin(&headers) {
        return (StatusCode::FORBIDDEN, "403 Forbidden").into_response();
    }
    if !authorized(&state, &headers) {
        return (StatusCode::UNAUTHORIZED, "401 Unauthorized").into_response();
    }

    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return Json(json!({
                "error": {"code": -32700, "message": "Parse error"},
                "id": Value::Null,
                "jsonrpc": "2.0",
            }))
            .into_response();
        }
    };

    // A wallet's HTTP connections are short lived. Record only the time of its Core RPC
    // traffic. Ignore the dashboard and Nido's own health and admin methods.
    let external = !headers.contains_key("origin")
        && !headers.contains_key("sec-fetch-mode")
        && !headers.contains_key("x-nido-ui")
        && !has_session(&state, &headers);
    if external && !state.locked() {
        let requests = parsed
            .as_array()
            .map_or(std::slice::from_ref(&parsed), Vec::as_slice);
        if requests.iter().any(is_core_client_request) {
            *state.last_core_rpc.lock().unwrap() = Some(std::time::Instant::now());
        }
    }

    // Run the request in its own task: if the client disconnects (e.g. gives up on an
    // importdescriptors that waits for the header chain), the work still completes.
    let work = tokio::spawn(async move {
        match parsed {
            Value::Array(batch) => {
                let mut out = Vec::with_capacity(batch.len());
                for req in &batch {
                    out.push(handle_one(&state, wallet.as_deref(), req).await);
                }
                Value::Array(out)
            }
            single => handle_one(&state, wallet.as_deref(), &single).await,
        }
    });
    match work.await {
        Ok(response) => Json(response).into_response(),
        Err(e) => {
            tracing::error!("la petición falló: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "500 Internal Server Error",
            )
                .into_response()
        }
    }
}

fn is_core_client_request(req: &Value) -> bool {
    matches!(
        req["method"].as_str(),
        Some(
            "getnetworkinfo"
                | "getblockchaininfo"
                | "getblockhash"
                | "getblockheader"
                | "getblockstats"
                | "listwallets"
                | "getwalletinfo"
                | "loadwallet"
                | "createwallet"
                | "listdescriptors"
                | "importdescriptors"
                | "listsinceblock"
                | "gettransaction"
                | "estimatesmartfee"
                | "getmempoolinfo"
                | "getrawmempool"
                | "getrawtransaction"
                | "getmempoolentry"
                | "sendrawtransaction"
        )
    )
}

async fn handle_one(state: &AppState, wallet: Option<&str>, req: &Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let params = req.get("params").cloned().unwrap_or_else(|| json!([]));

    match methods::dispatch(state, wallet, method, &params).await {
        Ok(result) => {
            match crate::logs::tells_wallets() {
                true => tracing::info!(wallet = ?wallet, "{method} -> ok"),
                false => tracing::info!(target: crate::logs::RPC, "{method} -> ok"),
            }
            json!({"result": result, "error": Value::Null, "id": id, "jsonrpc": "2.0"})
        }
        Err(e) => {
            // The message can quote an address or a descriptor: not in a safe log.
            match crate::logs::tells_wallets() {
                true => {
                    tracing::warn!(wallet = ?wallet, "{method} -> error {} {}", e.code, e.message)
                }
                false => tracing::warn!(target: crate::logs::RPC, "{method} -> error {}", e.code),
            }
            // Bitcoin Core OMITS "result" on errors (keys: error, id, jsonrpc).
            json!({
                "error": {"code": e.code, "message": e.message},
                "id": id,
                "jsonrpc": "2.0",
            })
        }
    }
}

/// A browser sends `Origin` on every cross-site POST, and would attach the Basic credentials it
/// keeps for the web interface: refuse any origin but Nido's own page. RPC clients such as
/// Sparrow send no `Origin`.
fn same_origin(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get("origin") else {
        return true;
    };
    let host = headers.get("host").and_then(|h| h.to_str().ok());
    let origin_host = origin
        .to_str()
        .ok()
        .and_then(|o| o.split_once("://"))
        .map(|(_, rest)| rest);
    host.is_some() && origin_host == host
}

/// The cookie that carries the desktop app's session (see `AppState::ui_token`).
pub const SESSION_COOKIE: &str = "nido_ui";

/// The configured app token, when there is one: an empty one opens nothing.
pub fn ui_token(state: &AppState) -> Option<&str> {
    state.ui_token.as_deref().filter(|t| !t.is_empty())
}

fn has_session(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(token) = ui_token(state) else {
        return false;
    };
    headers
        .get_all("cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .any(|(name, value)| name == SESSION_COOKIE && value == token)
}

pub fn authorized(state: &AppState, headers: &HeaderMap) -> bool {
    use base64::Engine;

    if has_session(state, headers) {
        return true;
    }

    let Some(header) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(b64) = header.strip_prefix("Basic ") else {
        return false;
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64) else {
        return false;
    };
    let Ok(creds) = String::from_utf8(decoded) else {
        return false;
    };
    creds == format!("{}:{}", state.rpc_user, state.rpc_password.read().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_listener_addresses_and_configured_proxy() {
        let bind = "[::1]:8335".parse().unwrap();
        let allowed = ["nido.example:443".parse().unwrap()];
        for h in ["[::1]:8335", "localhost:8335", "nido.example:443"] {
            assert!(accepts_host(&h.parse().unwrap(), bind, "::1", &allowed));
        }
        for h in ["localhost:8332", "other.example:8335", "nido.example:8000"] {
            assert!(!accepts_host(&h.parse().unwrap(), bind, "::1", &allowed));
        }
    }

    use base64::Engine;

    fn state() -> Arc<AppState> {
        Arc::new(AppState::new("regtest", "u", "p", vec![], None, None, None))
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        let b64 = base64::engine::general_purpose::STANDARD.encode("u:p");
        h.insert("authorization", format!("Basic {b64}").parse().unwrap());
        for (k, v) in pairs {
            h.insert(*k, v.parse().unwrap());
        }
        h
    }

    async fn call(h: HeaderMap) -> (StatusCode, Value) {
        let body = Bytes::from_static(br#"{"id":1,"method":"uptime","params":[]}"#);
        let r = handle_root(State(state()), h, body).await;
        let status = r.status();
        let bytes = axum::body::to_bytes(r.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[tokio::test]
    async fn the_apps_session_cookie_also_authorizes_the_rpc() {
        let mut s = AppState::new("regtest", "u", "p", vec![], None, None, None);
        s.ui_token = Some("t0k3n".to_string());
        let mut h = HeaderMap::new();
        h.insert("cookie", "nido_ui=t0k3n".parse().unwrap());
        let body = Bytes::from_static(br#"{"id":1,"method":"uptime","params":[]}"#);
        let r = handle_root(State(Arc::new(s)), h, body).await;
        assert_eq!(r.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_locked_nido_answers_only_its_lock_screen_in_batches_and_wallet_paths_too() {
        let dir = std::env::temp_dir().join(format!("nido-rpc-bloqueado-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        crate::vault::Vault::open(dir.clone(), vec![dir.clone()])
            .set_password(Some("secreta"), None)
            .unwrap();
        let mut s = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        s.set_vault(
            crate::vault::Vault::open(dir.clone(), vec![dir.clone()]),
            None,
        );
        let s = Arc::new(s);
        let batch = Bytes::from_static(
            br#"[{"id":1,"method":"getappinfo","params":[]},{"id":2,"method":"getblockchaininfo","params":[]}]"#,
        );
        let r = handle_root(State(s.clone()), headers(&[]), batch).await;
        let bytes = axum::body::to_bytes(r.into_body(), usize::MAX)
            .await
            .unwrap();
        let replies: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(replies[0]["result"]["locked"], json!(true));
        assert_eq!(
            replies[1]["error"]["code"],
            json!(-28),
            "a batch hides nothing"
        );
        let body = Bytes::from_static(br#"{"id":1,"method":"getwalletinfo","params":[]}"#);
        let r = handle_wallet(State(s), Path("cormorant".to_string()), headers(&[]), body).await;
        let bytes = axum::body::to_bytes(r.into_body(), usize::MAX)
            .await
            .unwrap();
        let reply: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(reply["error"]["code"], json!(-28));
        assert!(
            reply["error"]["message"]
                .as_str()
                .unwrap()
                .contains("locked"),
            "Sparrow shows why"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn client_presence_counts_external_core_rpc_but_excludes_nidos_own_requests() {
        let mut s = AppState::new("regtest", "u", "p", vec![], None, None, None);
        s.ui_token = Some("session-test".to_owned());
        let state = Arc::new(s);
        let wallet_query = Bytes::from_static(br#"{"id":1,"method":"listwallets","params":[]}"#);
        for h in [
            headers(&[("x-nido-ui", "1")]),
            headers(&[("cookie", "nido_ui=session-test")]),
            headers(&[("host", "localhost"), ("origin", "http://localhost")]),
            headers(&[("sec-fetch-mode", "same-origin")]),
            HeaderMap::new(),
        ] {
            handle_root(State(state.clone()), h, wallet_query.clone()).await;
        }
        let status = Bytes::from_static(
            br#"[{"id":1,"method":"getappinfo"},{"id":2,"method":"uptime"},{"id":3,"method":"getpeerstatus"}]"#,
        );
        handle_root(State(state.clone()), headers(&[]), status).await;
        assert!(state.electrum.info(&state).await["last_core_rpc_seconds"].is_null());
        let batch = Bytes::from_static(
            br#"[{"id":1,"method":"getappinfo"},{"id":2,"method":"listwallets"}]"#,
        );
        handle_wallet(
            State(state.clone()),
            Path("cormorant".into()),
            headers(&[]),
            batch,
        )
        .await;
        assert!(state.electrum.info(&state).await["last_core_rpc_seconds"].is_u64());
        *state.last_core_rpc.lock().unwrap() =
            Some(std::time::Instant::now() - std::time::Duration::from_secs(15));
        handle_root(
            State(state.clone()),
            headers(&[("x-nido-ui", "1")]),
            wallet_query,
        )
        .await;
        assert!(
            state.electrum.info(&state).await["last_core_rpc_seconds"]
                .as_u64()
                .unwrap()
                >= 15
        );
    }

    #[tokio::test]
    async fn a_request_from_another_site_is_refused() {
        let (status, _) = call(headers(&[
            ("host", "100.1.2.3:8332"),
            ("origin", "https://evil.example"),
        ]))
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call(headers(&[("origin", "http://100.1.2.3:8332")])).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "an Origin without a Host is refused too"
        );
    }

    #[tokio::test]
    async fn nido_own_page_and_clients_without_origin_are_served() {
        let (status, body) = call(headers(&[
            ("host", "100.1.2.3:8332"),
            ("origin", "http://100.1.2.3:8332"),
        ]))
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["result"].is_u64());
        let (status, body) = call(headers(&[("host", "100.1.2.3:8332")])).await;
        assert_eq!(status, StatusCode::OK, "Sparrow sends no Origin");
        assert!(body["result"].is_u64());
    }
}
