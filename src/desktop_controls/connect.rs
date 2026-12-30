use super::{AppState, RpcError, error};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use tokio::{net::UdpSocket, sync::oneshot};

pub(super) struct Session {
    epoch: u64,
    port: u16,
    started: Instant,
    receiver: oneshot::Receiver<Vec<u8>>,
}
const TTL: Duration = Duration::from_secs(90);
fn open(key: &LessSafeKey, packet: &mut [u8]) -> Option<Vec<u8>> {
    if !(29..=512).contains(&packet.len()) {
        return None;
    }
    let (nonce, data) = packet.split_at_mut(12);
    key.open_in_place(
        Nonce::try_assume_unique_for_key(nonce).ok()?,
        Aad::from(b"NIDO++ Connect v1"),
        data,
    )
    .ok()
    .map(|p| p.to_vec())
}

fn validate(state: &AppState, data: &[u8]) -> Option<Value> {
    let [key, kind, address, network]: [String; 4] = serde_json::from_slice(data).ok()?;
    if network != state.network || !matches!(kind.as_str(), "p2pkh" | "p2wpkh" | "p2wpkh-p2sh") {
        return None;
    }
    let params = json!([key, kind]);
    let result = crate::electrum_account::preview(state, &params).ok()?;
    (result["address"] == address && result["type"] == kind).then_some(params)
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
        let key =
            LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &secret).map_err(|_| fail())?);
        let (mut sender, receiver) = oneshot::channel();
        *slot.lock().unwrap() = Some(Session {
            epoch,
            port,
            started: Instant::now(),
            receiver,
        });
        tokio::spawn(async move {
            let mut packet = [0u8; 513];
            let deadline = tokio::time::sleep(TTL);
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    _ = sender.closed() => break,
                    result = socket.recv_from(&mut packet) => {
                        let Ok((n, peer)) = result else { break };
                        if peer.ip().is_loopback() && let Some(data) = open(&key, &mut packet[..n]) {
                            let _ = sender.send(data);
                            break;
                        }
                    }
                }
            }
        });
        return Ok(json!([
            port,
            format!("{port}.{}", URL_SAFE_NO_PAD.encode(secret))
        ]));
    }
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
    guard.take();
    drop(guard);
    validate(state, &result.map_err(|_| fail())?).ok_or_else(fail)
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
            (address, "signet", false),
            (json!("wrong"), "regtest", false),
        ] {
            let data = json!([key, "p2pkh", addr, network]).to_string();
            assert_eq!(validate(&state, data.as_bytes()).is_some(), expected);
        }
    }

    #[tokio::test]
    #[ignore = "requires Python cryptography and local UDP"]
    async fn connect_python_interop() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let status = std::process::Command::new("python3")
            .arg("-B")
            .arg("compat/electrum/test_connect.py")
            .arg(socket.local_addr().unwrap().port().to_string())
            .status()
            .unwrap();
        assert!(status.success());
        let mut buf = [0u8; 513];
        let n = tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let key = |v| LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &[v; 32]).unwrap());
        let mut invalid = buf;
        assert!(open(&key(1), &mut invalid[..n]).is_none());
        let data = open(&key(0), &mut buf[..n]).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&data).unwrap(),
            json!([
                "xpub".to_owned() + &"1".repeat(107),
                "p2pkh",
                "synthetic",
                "mainnet"
            ])
        );
    }
}
