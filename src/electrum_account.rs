//! Translate an Electrum single-signature master public key into the two
//! watch-only descriptors used by Nido's existing wallet scanner.
use bdk_wallet::bitcoin::{Network, base58, bip32::Xpub};
use serde_json::{Value, json};

use crate::methods::{RpcError, dispatch};
use crate::state::AppState;
use crate::wallet_scan::DescriptorRange;

pub const WALLET: &str = "electrum";
const XPUB: u32 = 0x0488_b21e;
const TPUB: u32 = 0x0435_87cf;

#[derive(Clone, Copy, PartialEq, Eq)]
enum AddressType {
    Legacy,
    Nested,
    Native,
}

impl AddressType {
    fn name(self) -> &'static str {
        match self {
            Self::Legacy => "p2pkh",
            Self::Nested => "p2wpkh-p2sh",
            Self::Native => "p2wpkh",
        }
    }

    fn wrap(self, key: &str) -> String {
        match self {
            Self::Legacy => format!("pkh({key})"),
            Self::Nested => format!("sh(wpkh({key}))"),
            Self::Native => format!("wpkh({key})"),
        }
    }
}

fn descriptors(params: &Value, network: Network) -> Result<(AddressType, [Value; 2]), RpcError> {
    let invalid = || {
        RpcError::new(
            -8,
            "Expected an Electrum single-signature master public key",
        )
    };
    let args = params.as_array().ok_or_else(invalid)?;
    if !(1..=2).contains(&args.len()) {
        return Err(invalid());
    }
    let text = args[0].as_str().ok_or_else(invalid)?.trim();
    if text.len() != 111 {
        return Err(invalid());
    }
    let mut data = base58::decode_check(text).map_err(|_| invalid())?;
    if data.len() != 78 {
        return Err(invalid());
    }
    // SLIP-0132 identifies both the Bitcoin network family and the script type.
    // Uppercase multisig and private-key version bytes are deliberately absent.
    let version = u32::from_be_bytes(data[..4].try_into().expect("four version bytes"));
    let (standard, inferred) = match version {
        XPUB | TPUB => (version, AddressType::Legacy),
        0x049d_7cb2 => (XPUB, AddressType::Nested),
        0x04b2_4746 => (XPUB, AddressType::Native),
        0x044a_5262 => (TPUB, AddressType::Nested),
        0x045f_1cf6 => (TPUB, AddressType::Native),
        _ => return Err(invalid()),
    };
    if (standard == XPUB) != (network == Network::Bitcoin) {
        return Err(RpcError::new(
            -8,
            "Public key belongs to another Bitcoin network",
        ));
    }
    let kind = match args.get(1) {
        None => inferred,
        Some(kind) => [
            AddressType::Legacy,
            AddressType::Nested,
            AddressType::Native,
        ]
        .into_iter()
        .find(|candidate| kind.as_str() == Some(candidate.name()))
        .ok_or_else(|| RpcError::new(-8, "Unsupported Electrum address type"))?,
    };
    if version != standard && inferred != kind {
        return Err(RpcError::new(
            -8,
            "Address type conflicts with the Electrum public-key prefix",
        ));
    }
    data[..4].copy_from_slice(&standard.to_be_bytes());
    let public = Xpub::decode(&data).map_err(|_| invalid())?;
    let range = DescriptorRange::DEFAULT;
    let pair = [0, 1].map(|branch| {
        json!({
            "desc": kind.wrap(&format!("{public}/{branch}/*")),
            "active": true, "internal": branch == 1, "timestamp": 0, "nido_electrum": true,
            "range": [range.start, range.end]
        })
    });
    Ok((kind, pair))
}

pub async fn import(state: &AppState, params: &Value) -> Result<Value, RpcError> {
    let (kind, pair) = descriptors(params, state.network_kind)?;
    if !state.wallet_exists(WALLET) {
        Box::pin(dispatch(state, None, "createwallet", &json!([WALLET]))).await?;
    }
    let statuses = Box::pin(dispatch(
        state,
        Some(WALLET),
        "importdescriptors",
        &json!([pair]),
    ))
    .await?;
    let statuses = statuses
        .as_array()
        .filter(|entries| entries.len() == 2)
        .ok_or_else(|| RpcError::new(-4, "Incomplete result for the two account branches"))?;
    for status in statuses {
        if status["success"] != true {
            return Err(RpcError::new(
                status["error"]["code"].as_i64().unwrap_or(-4),
                "Could not start the watch-only scan. Check the node and retry the import.",
            ));
        }
    }
    Ok(json!({"wallet": WALLET, "type": kind.name()}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdk_wallet::bitcoin::{
        Address, CompressedPublicKey,
        bip32::{ChildNumber, DerivationPath, Xpriv},
        secp256k1::Secp256k1,
    };
    use bdk_wallet::{KeychainKind, Wallet};

    fn keys(network: Network) -> (Xpriv, Xpub) {
        let prv = Xpriv::new_master(network, &[12; 32]).unwrap();
        (prv, Xpub::from_priv(&Secp256k1::new(), &prv))
    }

    fn encode(public: Xpub, version: u32) -> String {
        let mut raw = public.encode();
        raw[..4].copy_from_slice(&version.to_be_bytes());
        base58::encode_check(&raw)
    }

    #[test]
    fn electrum_xpub_variants_watch_both_standard_branches() {
        let secp = Secp256k1::new();
        for (network, versions) in [
            (Network::Bitcoin, [XPUB, 0x049d_7cb2, 0x04b2_4746]),
            (Network::Regtest, [TPUB, 0x044a_5262, 0x045f_1cf6]),
        ] {
            let (_, public) = keys(network);
            for variant in versions {
                let (kind, pair) = descriptors(&json!([encode(public, variant)]), network).unwrap();
                let wallet = Wallet::create(
                    pair[0]["desc"].as_str().unwrap().to_owned(),
                    pair[1]["desc"].as_str().unwrap().to_owned(),
                )
                .network(network)
                .create_wallet_no_persist()
                .unwrap();
                for (branch, chain) in [(0, KeychainKind::External), (1, KeychainKind::Internal)] {
                    let path = DerivationPath::from(vec![
                        ChildNumber::from_normal_idx(branch).unwrap(),
                        ChildNumber::from_normal_idx(5).unwrap(),
                    ]);
                    let child =
                        CompressedPublicKey(public.derive_pub(&secp, &path).unwrap().public_key);
                    let expected = match kind {
                        AddressType::Legacy => Address::p2pkh(child, network),
                        AddressType::Nested => Address::p2shwpkh(&child, network),
                        AddressType::Native => Address::p2wpkh(&child, network),
                    };
                    assert_eq!(wallet.peek_address(chain, 5).address, expected);
                }
            }
        }
    }

    #[tokio::test]
    async fn pairing_is_idempotent_and_scoped_to_electrum() {
        let s = AppState::new("regtest", "u", "p", vec![], None, None, None);
        let key = keys(Network::Regtest).1;
        let args = json!([key.to_string(), "p2wpkh"]);
        s.create_wallet("cormorant");
        for _ in 0..2 {
            assert_eq!(import(&s, &args).await.unwrap()["type"], "p2wpkh");
        }
        let saved = s.descriptors(WALLET);
        assert_eq!(saved.len(), 2);
        assert!(saved.iter().all(|d| d["nido_electrum"] == true
            && d["timestamp"] == 0
            && d["desc"].as_str().unwrap().starts_with("wpkh(")));
        assert!(s.descriptors("cormorant").is_empty());
    }

    #[test]
    fn rejects_private_multisig_wrong_network_bad_checksum_and_conflicting_type() {
        let (private, public) = keys(Network::Bitcoin);
        let mut invalid_checksum = public.to_string();
        let last = invalid_checksum.pop().unwrap();
        invalid_checksum.push(if last == '1' { '2' } else { '1' });
        for bad in [
            json!([private.to_string()]),
            json!([encode(public, 0x02aa_7ed3)]),
            json!([keys(Network::Regtest).1.to_string()]),
            json!([invalid_checksum]),
            json!([encode(public, 0x04b2_4746), "p2pkh"]),
            json!([public.to_string(), "p2tr"]),
            json!([public.to_string(), null]),
        ] {
            assert!(descriptors(&bad, Network::Bitcoin).is_err());
        }
    }
}
