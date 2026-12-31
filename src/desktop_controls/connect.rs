use super::{AppState, RpcError, error};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, sync::oneshot};

/// Proposal received over UDP, pending validation by the desktop poll.
struct Received {
    data: Vec<u8>,
    v2: bool,
    nonce: [u8; 12],
    peer: SocketAddr,
    socket: UdpSocket,
}

pub(super) struct Session {
    epoch: u64,
    port: u16,
    started: Instant,
    secret: [u8; 32],
    receiver: oneshot::Receiver<Received>,
}
const TTL: Duration = Duration::from_secs(90);
/// Upper bound for sending the encrypted acknowledgement. Never blocks the poll.
const ACK_TIMEOUT: Duration = Duration::from_secs(2);
const AAD_V1: &[u8] = b"NIDO++ Connect v1";
const AAD_V2: &[u8] = b"NIDO++ Connect v2";
const AAD_ACK: &[u8] = b"NIDO++ Connect v2 ack";
const ACK: &[u8] = b"ok";

fn cipher(secret: &[u8; 32]) -> Option<LessSafeKey> {
    Some(LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, secret).ok()?,
    ))
}

/// Opens a v2 packet, falling back to v1 (plugin 0.1.0). Returns the plaintext and whether it is v2.
fn open(key: &LessSafeKey, packet: &[u8]) -> Option<(Vec<u8>, bool)> {
    if !(29..=512).contains(&packet.len()) {
        return None;
    }
    let (nonce, data) = packet.split_at(12);
    [(AAD_V2, true), (AAD_V1, false)]
        .into_iter()
        .find_map(|(aad, v2)| {
            // ring leaves the buffer unspecified on failure: decrypt a fresh copy per attempt.
            let mut buf = data.to_vec();
            key.open_in_place(
                Nonce::try_assume_unique_for_key(nonce).ok()?,
                Aad::from(aad),
                &mut buf,
            )
            .ok()
            .map(|p| (p.to_vec(), v2))
        })
}

/// Encrypted receipt bound to the request nonce. Sent only after validation.
fn seal_ack(key: &LessSafeKey, request_nonce: &[u8; 12]) -> Option<Vec<u8>> {
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).ok()?;
    let mut data = ACK.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from([AAD_ACK, &request_nonce[..]].concat()),
        &mut data,
    )
    .ok()?;
    Some([&nonce[..], &data].concat())
}

fn valid_version(version: &str) -> bool {
    version.len() <= 16
        && version.split('.').count() == 3
        && version
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// Returns `[key, kind, plugin_version]` when network, type and first address match.
fn validate(state: &AppState, data: &[u8], v2: bool) -> Option<Value> {
    let mut fields: Vec<String> = serde_json::from_slice(data).ok()?;
    let version = match (v2, fields.len()) {
        (false, 4) => "0.1.0".to_owned(),
        (true, 5) => fields.pop()?,
        _ => return None,
    };
    if !valid_version(&version) || (v2 && version == "0.1.0") {
        return None;
    }
    let [key, kind, address, network]: [String; 4] = fields.try_into().ok()?;
    if network != state.network || !matches!(kind.as_str(), "p2pkh" | "p2wpkh" | "p2wpkh-p2sh") {
        return None;
    }
    let params = json!([key, kind]);
    let result = crate::electrum_account::preview(state, &params).ok()?;
    (result["address"] == address && result["type"] == kind).then(|| json!([key, kind, version]))
}

pub(super) async fn dispatch(
    state: &AppState,
    params: &Value,
    epoch: u64,
) -> Result<Value, RpcError> {
    let slot = &state.controls.as_ref().unwrap().connect;
    let fail = || error("connect");
    if crate::tray_status::discreet() || state.electrum.info().await["enabled"] != true {
        slot.lock().unwrap().take();
        return Err(fail());
    }
    if params[0] == "begin" {
        let socket = UdpSocket::bind("127.0.0.1:0").await.map_err(|_| fail())?;
        let port = socket.local_addr().map_err(|_| fail())?.port();
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).map_err(|_| fail())?;
        let key = cipher(&secret).ok_or_else(fail)?;
        let (mut sender, receiver) = oneshot::channel();
        *slot.lock().unwrap() = Some(Session {
            epoch,
            port,
            started: Instant::now(),
            secret,
            receiver,
        });
        tokio::spawn(async move {
            let mut packet = [0u8; 513];
            let deadline = tokio::time::sleep(TTL);
            tokio::pin!(deadline);
            let received = loop {
                tokio::select! {
                    _ = &mut deadline => break None,
                    _ = sender.closed() => break None,
                    result = socket.recv_from(&mut packet) => {
                        let Ok((n, peer)) = result else { break None };
                        if peer.ip().is_loopback() && let Some((data, v2)) = open(&key, &packet[..n]) {
                            let mut nonce = [0u8; 12];
                            nonce.copy_from_slice(&packet[..12]);
                            break Some((data, v2, nonce, peer));
                        }
                    }
                }
            };
            if let Some((data, v2, nonce, peer)) = received {
                // The socket travels with the proposal so the poll can answer the same peer.
                let _ = sender.send(Received {
                    data,
                    v2,
                    nonce,
                    peer,
                    socket,
                });
            }
        });
        return Ok(json!([
            port,
            format!("{port}.{}", URL_SAFE_NO_PAD.encode(secret))
        ]));
    }
    let (secret, result) = {
        let mut guard = slot.lock().unwrap();
        let s = guard.as_mut().ok_or_else(fail)?;
        if params[1] != s.port {
            return Err(fail());
        }
        if params[0] == "cancel" {
            guard.take();
            return Ok(Value::Null);
        }
        if params[0] != "poll" || s.epoch != epoch || s.started.elapsed() >= TTL {
            guard.take();
            return Err(fail());
        }
        let result = s.receiver.try_recv();
        if matches!(result, Err(oneshot::error::TryRecvError::Empty)) {
            return Ok(Value::Null);
        }
        let secret = s.secret;
        guard.take();
        (secret, result)
    };
    let received = result.map_err(|_| fail())?;
    // Network, type and first address are checked before any receipt is sent.
    let offer = validate(state, &received.data, received.v2).ok_or_else(fail)?;
    if received.v2 {
        let ack = cipher(&secret)
            .and_then(|key| seal_ack(&key, &received.nonce))
            .ok_or_else(fail)?;
        let _ =
            tokio::time::timeout(ACK_TIMEOUT, received.socket.send_to(&ack, received.peer)).await;
    }
    Ok(offer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdk_wallet::bitcoin::{
        bip32::{Xpriv, Xpub},
        secp256k1::Secp256k1,
    };

    #[tokio::test]
    async fn connect_checks_account_and_network() {
        let state = AppState::new("regtest", "u", "p", vec![], None, None, None);
        let private = Xpriv::new_master(state.network_kind, &[12; 32]).unwrap();
        let key = Xpub::from_priv(&Secp256k1::new(), &private).to_string();
        let params = json!([key, "p2pkh"]);
        let address = crate::electrum_account::preview(&state, &params).unwrap()["address"].clone();
        for (addr, network, expected) in [
            (address.clone(), "regtest", true),
            (address.clone(), "signet", false),
            (json!("wrong"), "regtest", false),
        ] {
            // 0.1.0 compatibility: four fields, no receipt.
            let v1 = json!([key, "p2pkh", addr, network]).to_string();
            assert_eq!(validate(&state, v1.as_bytes(), false).is_some(), expected);
            assert!(validate(&state, v1.as_bytes(), true).is_none());
            let v2 = json!([key, "p2pkh", addr, network, "0.2.0"]).to_string();
            assert_eq!(validate(&state, v2.as_bytes(), true).is_some(), expected);
            assert!(validate(&state, v2.as_bytes(), false).is_none());
        }
        let v1 = json!([key, "p2pkh", address, "regtest"]).to_string();
        assert_eq!(validate(&state, v1.as_bytes(), false).unwrap()[2], "0.1.0");
        let v2 = json!([key, "p2pkh", address, "regtest", "0.2.0"]).to_string();
        assert_eq!(
            validate(&state, v2.as_bytes(), true).unwrap(),
            json!([key, "p2pkh", "0.2.0"])
        );
        for bad in ["0.1.0", "x.y.z", "0.2", "0.2.0.1", "1234567890.0.0000"] {
            let data = json!([key, "p2pkh", address, "regtest", bad]).to_string();
            assert!(validate(&state, data.as_bytes(), true).is_none(), "{bad}");
        }
    }

    #[test]
    fn connect_open_versions_and_ack() {
        let key = cipher(&[7; 32]).unwrap();
        for (aad, v2) in [(AAD_V1, false), (AAD_V2, true)] {
            let nonce = [3u8; 12];
            let mut data = b"[]".to_vec();
            key.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut data,
            )
            .unwrap();
            let packet = [&nonce[..], &data].concat();
            assert_eq!(open(&key, &packet), Some((b"[]".to_vec(), v2)));
            assert!(open(&cipher(&[8; 32]).unwrap(), &packet).is_none());
        }
        let ack = seal_ack(&key, &[3; 12]).unwrap();
        let (nonce, sealed) = ack.split_at(12);
        let try_open = |request: [u8; 12]| {
            let mut buf = sealed.to_vec();
            key.open_in_place(
                Nonce::try_assume_unique_for_key(nonce).unwrap(),
                Aad::from([AAD_ACK, &request[..]].concat()),
                &mut buf,
            )
            .map(|p| p.to_vec())
            .ok()
        };
        assert_eq!(try_open([3; 12]).as_deref(), Some(ACK));
        assert!(try_open([4; 12]).is_none());
    }

    #[tokio::test]
    #[ignore = "requires Python cryptography and local UDP"]
    async fn connect_python_interop() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut child = std::process::Command::new("python3")
            .arg("-B")
            .arg("compat/electrum/test_connect.py")
            .arg(socket.local_addr().unwrap().port().to_string())
            .spawn()
            .unwrap();
        let mut buf = [0u8; 513];
        let (n, peer) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let key = |v| cipher(&[v; 32]).unwrap();
        assert!(open(&key(1), &buf[..n]).is_none());
        let (data, v2) = open(&key(0), &buf[..n]).unwrap();
        assert!(v2);
        assert_eq!(
            serde_json::from_slice::<Value>(&data).unwrap(),
            json!([
                "xpub".to_owned() + &"1".repeat(107),
                "p2pkh",
                "synthetic",
                "mainnet",
                "0.2.0"
            ])
        );
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&buf[..12]);
        // A receipt for another request must be rejected before the valid one is accepted.
        socket
            .send_to(&seal_ack(&key(0), &[9; 12]).unwrap(), peer)
            .await
            .unwrap();
        socket
            .send_to(&seal_ack(&key(0), &nonce).unwrap(), peer)
            .await
            .unwrap();
        assert!(child.wait().unwrap().success());
    }
}

#[cfg(test)]
#[tokio::test]
#[ignore = "requires isolated Electrum 4.9 Qt, plugin ZIP and regtest port"]
async fn real_electrum_qt() {
    use std::{
        io::{BufRead, BufReader, Write},
        process::{Command, Stdio},
        sync::Arc,
    };
    let dir = std::env::temp_dir().join(format!("connect-qt-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut state = AppState::new("regtest", "u", "p", vec![], None, None, None);
    state.controls = Some(super::Controls::new(&dir));
    let state = Arc::new(state);
    state.electrum.startup(&state, true).await.unwrap();
    let call = |method: &'static str, params: Value| {
        let state = state.clone();
        async move {
            super::dispatch(&state, None, method, &params)
                .await
                .unwrap()
        }
    };
    call("nidodiscreet", json!([true])).await;
    assert!(
        super::dispatch(&state, None, "nidoconnect", &json!(["begin"]))
            .await
            .is_err()
    );
    call("nidodiscreet", json!([false])).await;
    let cancelled = call("nidoconnect", json!(["begin"])).await;
    call("nidoconnect", json!(["cancel", cancelled[0]])).await;
    assert!(
        super::dispatch(&state, None, "nidoconnect", &json!(["poll", cancelled[0]]))
            .await
            .is_err()
    );
    let mut child = Command::new(std::env::var("ELECTRUM_PYTHON").unwrap())
        .args(["-Bu", "compat/electrum/real_connect.py"])
        .arg(std::env::var("CONNECT_ZIP").unwrap())
        .env("QT_QPA_PLATFORM", "offscreen")
        .env("PYTHONPATH", std::env::var("ELECTRUM_SRC").unwrap())
        .env("HOME", &dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut expect = |s: &str| assert!(lines.next().unwrap().unwrap() == s);
    expect("ZIP OK");
    for kind in ["p2wpkh", "p2pkh"] {
        expect("MENU OK");
        let session = call("nidoconnect", json!(["begin"])).await;
        writeln!(
            child.stdin.as_mut().unwrap(),
            "{}",
            session[1].as_str().unwrap()
        )
        .unwrap();
        expect("SENT");
        let params = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let p = call("nidoconnect", json!(["poll", session[0]])).await;
                if !p.is_null() {
                    break p;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
        assert!(
            super::dispatch(&state, None, "nidoconnect", &json!(["poll", session[0]]))
                .await
                .is_err()
        );
        assert!(params[1] == kind);
        assert!(params[2] == "0.2.0");
        expect("ACK OK");
        let params = json!([params[0], params[1]]);
        assert!(call("previewelectrumaccount", params.clone()).await["type"] == kind);
        for duplicate in [false, true] {
            assert_eq!(
                call("importelectrumaccount", params.clone()).await["already_paired"],
                duplicate
            );
        }
        println!("{kind} verified, imported and duplicate detected");
    }
    assert!(child.wait().unwrap().success());
    state.electrum.set_enabled(false, false).await.unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}
