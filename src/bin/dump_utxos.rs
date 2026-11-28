//! Diagnostic: load a persisted wallet ChangeSet and print its unspent UTXOs, to
//! compare neutrino's view against the node's `scantxoutset`. Read-only, no network.
//! Usage: dump_utxos <changeset.json> <external_desc> <change_desc>

use std::env;

use anyhow::{Result, anyhow};
use bdk_wallet::chain::ChainPosition;
use bdk_wallet::{ChangeSet, KeychainKind, Wallet};

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    let file = args
        .get(1)
        .ok_or_else(|| anyhow!("uso: dump_utxos <changeset.json> <ext> <chg>"))?;
    let ext: &'static str = Box::leak(
        args.get(2)
            .ok_or_else(|| anyhow!("falta ext"))?
            .clone()
            .into_boxed_str(),
    );
    let chg: &'static str = Box::leak(
        args.get(3)
            .ok_or_else(|| anyhow!("falta chg"))?
            .clone()
            .into_boxed_str(),
    );

    let json = std::fs::read_to_string(file)?;
    let cs: ChangeSet = serde_json::from_str(&json)?;
    let wallet = Wallet::load()
        .descriptor(KeychainKind::External, Some(ext))
        .descriptor(KeychainKind::Internal, Some(chg))
        .load_wallet_no_persist(cs)
        .map_err(|e| anyhow!("load: {e:?}"))?
        .ok_or_else(|| anyhow!("descriptores no coinciden con el changeset"))?;

    let b = wallet.balance();
    println!(
        "# balance total={} conf={} trusted_pending={} untrusted_pending={} immature={}",
        b.total().to_sat(),
        b.confirmed.to_sat(),
        b.trusted_pending.to_sat(),
        b.untrusted_pending.to_sat(),
        b.immature.to_sat()
    );

    let mut utxos: Vec<_> = wallet.list_unspent().collect();
    utxos.sort_by_key(|u| match &u.chain_position {
        ChainPosition::Confirmed { anchor, .. } => anchor.block_id.height,
        _ => u32::MAX,
    });
    println!("# utxos={}", utxos.len());
    println!("# height\tsats\toutpoint\tkeychain\tindex\tstate");
    for u in &utxos {
        let (h, state) = match &u.chain_position {
            ChainPosition::Confirmed { anchor, .. } => (anchor.block_id.height as i64, "conf"),
            _ => (-1, "UNCONF"),
        };
        println!(
            "{}\t{}\t{}:{}\t{:?}\t{}\t{}",
            h,
            u.txout.value.to_sat(),
            u.outpoint.txid,
            u.outpoint.vout,
            u.keychain,
            u.derivation_index,
            state
        );
    }
    Ok(())
}
