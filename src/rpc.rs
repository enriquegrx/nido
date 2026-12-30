//! HTTP + JSON-RPC plumbing: Basic auth, path-aware handlers (`/` and
//! `/wallet/<name>`), and single/batch request dispatch.

use std::sync::Arc;
use std::time::Instant;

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
    let desktop_session = has_session(&state, &headers);
    let external = external_client(&headers).then(Instant::now);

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

    // Run the request in its own task: if the client disconnects (e.g. gives up on an
    // importdescriptors that waits for the header chain), the work still completes.
    let work = tokio::spawn(async move {
        match parsed {
            Value::Array(batch) => {
                let mut out = Vec::with_capacity(batch.len());
                for req in &batch {
                    out.push(
                        handle_one(&state, wallet.as_deref(), req, external, desktop_session).await,
                    );
                }
                Value::Array(out)
            }
            single => {
                handle_one(
                    &state,
                    wallet.as_deref(),
                    &single,
                    external,
                    desktop_session,
                )
                .await
            }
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

// The web interface polls Core methods too, including uptime and getblockchaininfo.
// Classify requests for the indicator only. Authentication is independent of these hints.
fn external_client(headers: &HeaderMap) -> bool {
    !headers.keys().any(|name| {
        matches!(name.as_str(), "cookie" | "origin" | "referer")
            || name.as_str().starts_with("sec-fetch-")
            || name.as_str().starts_with("sec-ch-ua")
    }) && !headers.get_all("user-agent").iter().any(|value| {
        let agent = value.to_str().unwrap_or_default().to_ascii_lowercase();
        [
            "mozilla/",
            "applewebkit/",
            "chrome/",
            "firefox/",
            "safari/",
            "opera/",
        ]
        .into_iter()
        .any(|token| agent.contains(token))
    })
}

// Keep Nido's own control methods (including getappinfo) out of the activity signal
// even if a monitor calls them over Basic auth without any browser headers.
fn core_method(method: &str) -> bool {
    matches!(
        method,
        "getnetworkinfo"
            | "getblockchaininfo"
            | "uptime"
            | "getblockhash"
            | "getblockheader"
            | "getblockstats"
            | "listwallets"
            | "loadwallet"
            | "createwallet"
            | "getwalletinfo"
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
}

async fn handle_one(
    state: &AppState,
    wallet: Option<&str>,
    req: &Value,
    external: Option<Instant>,
    desktop_session: bool,
) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let params = req.get("params").cloned().unwrap_or_else(|| json!([]));

    #[cfg(target_os = "macos")]
    let reply = if !desktop_session && !state.clients.rpc_allowed(core_method(method)) {
        // Re-check each item, even in a batch accepted before revocation.
        Err(methods::RpcError::new(-32046, "local_client_denied"))
    } else if crate::macos_vpn::fortress()
        && matches!(
            method,
            "settor" | "settxtor" | "settorlevel" | "setownnode" | "testownnode" | "editnodebook"
        )
    {
        Err(methods::RpcError::new(-32047, "fortress"))
    } else if desktop_session && state.controls.is_some() {
        crate::desktop_controls::dispatch(state, wallet, method, &params).await
    } else {
        methods::dispatch(state, wallet, method, &params).await
    };
    #[cfg(not(target_os = "macos"))]
    let reply = {
        let _ = desktop_session;
        methods::dispatch(state, wallet, method, &params).await
    };
    match reply {
        Ok(result) => {
            if let Some(received) = external
                && core_method(method)
                && req.get("jsonrpc").is_none_or(|v| v == "1.0" || v == "2.0")
                && (id.is_null() || id.is_number() || id.is_string())
                && (params.is_array() || params.is_object() || params.is_null())
            {
                state.record_rpc(received);
            }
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
pub const SESSION_COOKIE: &str = "nidoplusplus_ui";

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

    #[cfg(target_os = "macos")]
    if !state.clients.rpc_allowed(true) {
        return false;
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
        let bind = "[::1]:8337".parse().unwrap();
        let allowed = ["nido.example:443".parse().unwrap()];
        for h in ["[::1]:8337", "localhost:8337", "nido.example:443"] {
            assert!(accepts_host(&h.parse().unwrap(), bind, "::1", &allowed));
        }
        for h in ["localhost:8332", "other.example:8337", "nido.example:8000"] {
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

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn client_lock_blocks_basic_auth_administration_and_checks_every_batch_item() {
        let dir = std::env::temp_dir().join(format!("nido-client-rpc-{}", std::process::id()));
        let mut state = AppState::new("regtest", "u", "p", vec![], None, None, None);
        state.ui_token = Some("session-test".into());
        let state = Arc::new(state);
        state.clients.set(&dir, "client_lock", true).unwrap();
        let fake = headers(&[
            ("cookie", "nidoplusplus_ui=fake"),
            ("user-agent", "Sparrow"),
        ]);
        assert!(!authorized(&state, &fake));
        assert!(authorized(
            &state,
            &headers(&[("cookie", "nidoplusplus_ui=session-test")])
        ));
        state.clients.set(&dir, "allow_rpc", true).unwrap();
        let r = handle_root(
            State(state.clone()),
            fake,
            Bytes::from_static(
                br#"[{"method":"uptime"},{"method":"getrpcauth"},{"method":"stop"}]"#,
            ),
        )
        .await;
        let bytes = axum::body::to_bytes(r.into_body(), usize::MAX)
            .await
            .unwrap();
        let reply: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(reply[0]["result"].is_number());
        assert_eq!(reply[1]["error"]["code"], -32046);
        assert_eq!(reply[2]["error"]["code"], -32046);
        state.clients.set(&dir, "allow_rpc", false).unwrap();
        assert!(!authorized(&state, &headers(&[])));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn desktop_lock_is_enforced_by_rpc_without_disconnecting_clients() {
        let dir = std::env::temp_dir().join(format!("nido-screen-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let data = dir.join("regtest");
        std::fs::create_dir(&data).unwrap();
        let mut s = AppState::new("regtest", "u", "p", vec![], None, Some(data.clone()), None);
        let vault = crate::vault::Vault::open(dir.clone(), vec![data.clone()]);
        vault.set_password(Some("test-password"), None).unwrap();
        s.vault = Some(vault);
        s.ui_token = Some("session-test".into());
        s.controls = Some(crate::desktop_controls::Controls::new(&dir));
        let state = Arc::new(s);
        let call = |desktop: bool, method: &'static str, params: Value| {
            let state = state.clone();
            async move {
                let mut h = headers(&[]);
                if desktop {
                    h.remove("authorization");
                    h.insert("cookie", "nidoplusplus_ui=session-test".parse().unwrap());
                }
                let body =
                    Bytes::from(json!({"method":method, "id":1, "params":params}).to_string());
                let response = handle_root(State(state), h, body).await;
                let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                    .await
                    .unwrap();
                serde_json::from_slice::<Value>(&bytes).unwrap()
            }
        };
        assert!(
            !call(false, "desktopsettings", json!(["vpn_auto", true])).await["error"].is_null()
        );
        for enabled in [true, false] {
            assert_eq!(
                call(true, "desktopsettings", json!(["vpn_auto", enabled])).await["result"]["vpn_auto"],
                enabled
            );
        }
        assert!(!call(false, "desktopsettings", json!(["minutes", 0])).await["error"].is_null());
        assert_eq!(
            call(true, "desktopsettings", json!(["minutes", 3])).await["result"]["minutes"],
            3
        );
        assert!(call(true, "desktopsettings", json!(["minutes", 2])).await["result"].is_null());
        assert_eq!(
            call(true, "lockscreen", json!([])).await["result"]["screen_locked"],
            true
        );
        assert_eq!(
            call(true, "getappinfo", json!([])).await["result"]["screen_locked"],
            true
        );
        assert_eq!(
            call(true, "getscanstatus", json!([])).await["error"]["code"],
            -32045
        );
        assert_eq!(
            call(true, "screenactivity", json!([])).await["result"]["screen_locked"],
            true
        );
        assert!(call(false, "getblockchaininfo", json!([])).await["error"].is_null());
        assert!(!state.locked());
        assert!(call(true, "unlockscreen", json!(["touch"])).await["result"].is_null());
        assert!(
            call(true, "unlockscreen", json!(["password", "incorrect"])).await["result"].is_null()
        );
        assert_eq!(
            call(true, "unlockscreen", json!(["password", "test-password"])).await["result"],
            true
        );
        assert!(call(true, "getscanstatus", json!([])).await["error"].is_null());
        assert!(
            !std::fs::read_to_string(dir.join("interface.json"))
                .unwrap()
                .contains("test-password")
        );
        drop(state);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn the_apps_session_cookie_also_authorizes_the_rpc() {
        let mut s = AppState::new("regtest", "u", "p", vec![], None, None, None);
        s.ui_token = Some("t0k3n".to_string());
        let mut h = HeaderMap::new();
        h.insert("cookie", "nidoplusplus_ui=t0k3n".parse().unwrap());
        let body = Bytes::from_static(br#"{"id":1,"method":"uptime","params":[]}"#);
        let s = Arc::new(s);
        let r = handle_root(State(s.clone()), h, body).await;
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(s.rpc_age_secs(), None);
    }

    #[tokio::test]
    async fn only_successful_external_core_calls_mark_rpc_activity() {
        let s = state();
        let body = Bytes::from_static(br#"{"id":1,"method":"uptime","params":[]}"#);
        for h in [
            HeaderMap::new(),
            headers(&[("host", "localhost"), ("origin", "http://localhost")]),
            headers(&[("cookie", "other=value")]),
            headers(&[("referer", "http://localhost/")]),
            headers(&[("sec-fetch-site", "same-origin")]),
            headers(&[("user-agent", "Mozilla/5.0")]),
        ] {
            let _ = handle_root(State(s.clone()), h, body.clone()).await;
            assert_eq!(s.rpc_age_secs(), None);
        }
        for request in [
            "{",
            r#"{"method":"unknown"}"#,
            r#"{"method":"uptime","jsonrpc":0}"#,
            r#"{"method":"uptime","id":false}"#,
            r#"{"method":"uptime","params":false}"#,
            r#"{"method":"loadwallet","params":["unknown"]}"#,
            r#"[{"method":"getappinfo"},{"method":"getrpcauth"}]"#,
        ] {
            let _ = handle_root(State(s.clone()), headers(&[]), Bytes::from(request)).await;
            assert_eq!(s.rpc_age_secs(), None);
        }
        s.create_wallet("cormorant").unwrap();
        let batch = Bytes::from_static(
            br#"[{"id":1,"method":"getwalletinfo"},{"id":2,"method":"getappinfo"}]"#,
        );
        let reply = handle_wallet(State(s), Path("cormorant".into()), headers(&[]), batch).await;
        let bytes = axum::body::to_bytes(reply.into_body(), usize::MAX)
            .await
            .unwrap();
        let replies: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(replies[1]["result"]["clients"]["rpc_age_secs"].is_u64());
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
        s.record_rpc(Instant::now());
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
            replies[0]["result"]["clients"],
            json!({
                "rpc_age_secs": null,
                "electrum_sessions": 0,
                "electrum_pending": 0,
                "electrum_paired": false,
            })
        );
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
