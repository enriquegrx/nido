//! Hardcoded per-network header checkpoints `(block_time, height, block_hash)` used
//! to bound the Kyoto recovery scan from a wallet's birthday timestamp WITHOUT a
//! node or block explorer. This is a per-release maintenance item, the same way
//! Bitcoin Core and BDK ship checkpoints. Entries are sorted ascending by time.

use bdk_wallet::bitcoin::Network;

const SIGNET: &[(i64, u32, &str)] = &[
    (1658421183, 100000, "0000008753108390007b3f5c26e5d924191567e147876b84489b0c0cf133a0bf"),
    (1706331472, 180000, "0000000870f15246ba23c16e370a7ffb1fc8a3dcf8cb4492882ed4b0e3d4cd26"),
    (1742365182, 240000, "0000008103f982b7125a841eddc06102c288c318203f0146c1f48f4c5fa63cdd"),
    (1770163902, 290000, "0000000577f2741bb30cd9d39d6d71b023afbeb9764f6260786a97969d5c9ac0"),
    (1788098687, 320000, "0000000740ae66b284da84387dcfa14d7b1385b0bad482005ba4e770ea6c4b95"),
];

fn table(network: Network) -> &'static [(i64, u32, &'static str)] {
    match network {
        Network::Signet => SIGNET,
        // Regtest/testnet/mainnet: no table yet -> callers fall back to genesis.
        _ => &[],
    }
}

/// Latest checkpoint at or before `timestamp` (so the scan starts at or before the
/// wallet birthday), or `None` to scan from genesis.
pub fn checkpoint_for(network: Network, timestamp: i64) -> Option<(u32, &'static str)> {
    table(network)
        .iter()
        .rev()
        .find(|(t, _, _)| *t <= timestamp)
        .map(|(_, h, hash)| (*h, *hash))
}
