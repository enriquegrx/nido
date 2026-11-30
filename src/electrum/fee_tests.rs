use super::*;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::methods::dispatch;

#[derive(Default)]
struct MockCore {
    // Atomic counters also verify that cached and disabled requests stay local to Nido.
    batches: AtomicUsize,
    chain: std::sync::Mutex<String>,
    auth: std::sync::Mutex<String>,
    error: std::sync::Mutex<Value>,
}

async fn reply(
    State(core): State<Arc<MockCore>>,
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    if headers.get("authorization").and_then(|h| h.to_str().ok())
        != Some(core.auth.lock().unwrap().as_str())
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let error = core.error.lock().unwrap().clone();
    if request["method"] == "getblockchaininfo" {
        if error["code"] == -28 {
            return Ok(Json(json!({"jsonrpc":"2.0","id":"chain","error":error})));
        }
        let chain = core.chain.lock().unwrap().clone();
        return Ok(Json(
            json!({"jsonrpc":"2.0","id":"chain","result":{"chain":chain}}),
        ));
    }
    let batch = request.as_array().ok_or(StatusCode::BAD_REQUEST)?;
    core.batches.fetch_add(1, Ordering::Relaxed);
    let mut replies = Vec::new();
    for item in batch.iter().rev() {
        assert_eq!(item["method"], "estimatesmartfee");
        if !error.is_null() {
            replies.push(json!({"jsonrpc":"2.0","id":item["id"],"error":error}));
            continue;
        }
        let target = item["params"][0].as_u64().unwrap();
        let result = match (target, item["params"][1].as_str().unwrap()) {
            (2, "economical") => json!({"blocks":3, "feerate":0.00004}),
            (2, "conservative") => json!({"blocks":2, "feerate":0.00007}),
            (6, "economical") => json!({"blocks":6, "feerate":0.00002}),
            (12, "economical") => json!({"blocks":12, "errors":["Insufficient data"]}),
            _ => return Err(StatusCode::BAD_REQUEST),
        };
        replies.push(json!({"jsonrpc":"2.0","id":item["id"], "result":result}));
    }
    Ok(Json(json!(replies)))
}

#[tokio::test]
async fn core_fees_serve_rpc_and_electrum_from_one_local_estimator() {
    use base64::Engine as _;
    let dir = std::env::temp_dir().join(format!("nido-fee-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let cookie = dir.join(".cookie");
    let token = "__cookie__:ephemeral-example";
    std::fs::write(&cookie, format!("{token}\n")).unwrap();
    let core = Arc::new(MockCore::default());
    *core.chain.lock().unwrap() = "regtest".into();
    *core.auth.lock().unwrap() = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(token)
    );
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let settings = json!({"endpoint":listener.local_addr().unwrap(), "cookie":cookie});
    let router = Router::new()
        .route("/", post(reply))
        .with_state(core.clone());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let state = Arc::new(AppState::new(
        "regtest",
        "nido",
        "test",
        vec![],
        None,
        Some(dir.clone()),
        None,
    ));
    let send = |method, params| {
        let state = state.clone();
        async move { dispatch(&state, None, method, &params).await }
    };
    assert_eq!(
        send("getcorefees", json!([])).await.unwrap()["problem"],
        "disabled"
    );
    for bad in [
        json!({"endpoint":"192.168.1.4:8332"}),
        json!({"endpoint":"127.0.0.1:0"}),
        json!({"endpoint":"127.0.0.1:8332","cookie":"relative/.cookie"}),
        json!({"endpoint":"127.0.0.1:8332","password":"disallowed"}),
    ] {
        assert_eq!(
            send("setcorefees", json!([bad])).await.unwrap_err().code,
            -8
        );
    }
    assert_eq!(core.batches.load(Ordering::Relaxed), 0);
    let config = send("setcorefees", json!([settings])).await.unwrap();
    assert!(config["problem"].is_null());
    for extra in [
        json!([2, "UNSET", {}, 0]),
        json!({"conf_target":2,"estimate_mod":"conservative"}),
    ] {
        assert_eq!(send("estimatesmartfee", extra).await.unwrap_err().code, -8);
    }
    assert_eq!(
        config["estimates"],
        json!([
            {"target":2,"blocks":3,"btc_kvb":0.00004},
            {"target":6,"blocks":6,"btc_kvb":0.00002},
            {"target":12,"blocks":12,"btc_kvb":null}
        ])
    );
    assert_eq!(
        send("estimatesmartfee", json!([2])).await.unwrap(),
        json!({"blocks":3,"feerate":0.00004})
    );
    assert_eq!(
        send("estimatesmartfee", json!([12])).await.unwrap()["blocks"],
        12
    );
    assert_eq!(
        send("estimatesmartfee", json!([0])).await.unwrap_err().code,
        -8
    );
    assert_eq!(
        send("estimatesmartfee", json!([2, "unrecognised"]))
            .await
            .unwrap_err()
            .code,
        -8
    );
    assert_eq!(core.batches.load(Ordering::Relaxed), 1);
    assert_eq!(
        send(
            "estimatesmartfee",
            json!([2,"UNSET",{"verbosity":1,"fee_rate_estimator":"auto"}])
        )
        .await
        .unwrap()["feerate"],
        0.00004
    );
    assert_eq!(
        send("estimatesmartfee", json!([2,"economical",{"verbosity":2}]))
            .await
            .unwrap_err()
            .code,
        -8
    );
    let exported = send("exportjson", json!(["integrity"]))
        .await
        .unwrap()
        .to_string();
    for private in [
        token,
        cookie.to_str().unwrap(),
        settings["endpoint"].as_str().unwrap(),
    ] {
        assert!(!exported.contains(private));
    }
    assert_eq!(
        send(
            "estimatesmartfee",
            json!({"conf_target":2,"estimate_mode":"CONSERVATIVE"})
        )
        .await
        .unwrap()["feerate"],
        0.00007
    );
    assert_eq!(core.batches.load(Ordering::Relaxed), 2);
    assert!(
        !std::fs::read_to_string(dir.join("core-fees-regtest.json"))
            .unwrap()
            .contains(token)
    );
    let restarted = crate::core_fees::FeeSource::new(Network::Regtest, Some(&dir));
    assert_eq!(restarted.info().await["settings"], settings);

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bridge = tokio::spawn(serve(listener, state.clone(), Arc::default()));
    let (read, mut write) = TcpStream::connect(addr).await.unwrap().into_split();
    let mut lines = BufReader::new(read).lines();
    for (method, params, answer) in [
        ("server.version", json!(["test", "1.4"]), None),
        ("blockchain.estimatefee", json!([2]), Some(json!(0.00004))),
        ("blockchain.estimatefee", json!([12]), Some(json!(-1))),
    ] {
        write
            .write_all(format!("{}\n", json!({"id":1,"method":method,"params":params})).as_bytes())
            .await
            .unwrap();
        let result: Value =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert!(result.get("error").is_none());
        if let Some(expected) = answer {
            assert_eq!(result["result"], expected);
        }
    }
    for (error, status) in [
        (
            json!({"code":-28,"message":"private upstream text"}),
            "core_starting",
        ),
        (
            json!({"code":-32603,"message":"Fee estimation disabled"}),
            "estimator_disabled",
        ),
        (
            json!({"code":-32603,"message":"private upstream text"}),
            "invalid_reply",
        ),
    ] {
        *core.error.lock().unwrap() = error;
        let info = send("setcorefees", json!([settings])).await.unwrap();
        assert_eq!(info["problem"], status);
        assert!(!info.to_string().contains("private upstream text"));
        write
            .write_all(b"{\"id\":1,\"method\":\"blockchain.estimatefee\",\"params\":[2]}\n")
            .await
            .unwrap();
        let result: Value =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(result["result"], -1);
    }
    *core.error.lock().unwrap() = Value::Null;
    *core.chain.lock().unwrap() = "signet".into();
    assert_eq!(
        send("setcorefees", json!([settings])).await.unwrap()["problem"],
        "wrong_network"
    );
    std::fs::write(&cookie, "__cookie__:rotated").unwrap();
    assert_eq!(
        send("setcorefees", json!([settings])).await.unwrap()["problem"],
        "credentials"
    );
    assert_eq!(
        send("setcorefees", json!([null])).await.unwrap()["problem"],
        "disabled"
    );
    assert!(
        crate::core_fees::FeeSource::new(Network::Regtest, Some(&dir))
            .info()
            .await["settings"]
            .is_null()
    );
    server.abort();
    bridge.abort();
    std::fs::remove_dir_all(dir).unwrap();
}
