//! The scan of one wallet while the shared scanner drives the node: it checks filters
//! against the wallet's scripts and turns the blocks they match into an [`Update`].
//!
//! Official bdk_kyoto drives the node itself (`UpdateSubscriber`) and keeps this part
//! private, so Nido holds its own copy: the same steps bdk_kyoto takes for each event.

use std::collections::HashSet;

use bdk_wallet::chain::keychain_txout::KeychainTxOutIndex;
use bdk_wallet::chain::{BlockId, CheckPoint, ConfirmationBlockTime, IndexedTxGraph, TxUpdate};
use bdk_wallet::{KeychainKind, Update, Wallet};
use bip157::chain::BlockHeaderChanges;
use bip157::{IndexedBlock, IndexedFilter, ScriptBuf, SyncUpdate};

/// It starts from a copy of the wallet's index, so build a new one from the wallet before
/// applying blocks that may spend outputs the wallet learnt since the last one.
#[derive(Debug)]
pub struct WalletScan {
    // Changes to the wallet's local chain.
    cp: CheckPoint,
    // Transaction graph the matched blocks are applied to.
    graph: IndexedTxGraph<ConfirmationBlockTime, KeychainTxOutIndex<KeychainKind>>,
    scripts: HashSet<ScriptBuf>,
}

impl WalletScan {
    /// Scan for a wallet being recovered: every script up to `used_script_index` past the last
    /// revealed one of each keychain.
    pub fn recovery(wallet: &Wallet, used_script_index: u32) -> Self {
        let mut scan = Self::from_wallet(wallet);
        scan.extend_index_for_recovery(used_script_index);
        scan.scripts = scan.peek_scripts(used_script_index);
        scan
    }

    /// Scan for a wallet synced before: its revealed scripts plus its lookahead.
    pub fn from_last_checkpoint(wallet: &Wallet) -> Self {
        let mut scan = Self::from_wallet(wallet);
        scan.scripts = scan.peek_scripts(scan.graph.index.lookahead());
        scan
    }

    fn from_wallet(wallet: &Wallet) -> Self {
        Self {
            cp: wallet.latest_checkpoint(),
            graph: IndexedTxGraph::new(wallet.spk_index().clone()),
            scripts: HashSet::new(),
        }
    }

    /// The scripts filters are checked against.
    pub fn scripts(&self) -> &HashSet<ScriptBuf> {
        &self.scripts
    }

    /// Whether the filter may hold a transaction of the wallet.
    pub fn matches(&self, filter: &IndexedFilter) -> bool {
        filter.contains_any(self.scripts.iter())
    }

    /// Follow a change to the chain of headers.
    pub fn apply_chain_event(&mut self, event: &BlockHeaderChanges) {
        match event {
            BlockHeaderChanges::Connected(at) => {
                self.insert_blocks(&[BlockId { hash: at.block_hash(), height: at.height }]);
            }
            BlockHeaderChanges::Reorganized { accepted, reorganized: _ } => {
                for header in accepted {
                    self.insert_blocks(&[BlockId { hash: header.block_hash(), height: header.height }]);
                }
            }
            _ => (),
        }
    }

    /// Add the wallet's transactions in a block. Apply blocks in ascending height, so a receive
    /// is known before the spend of it.
    /// Returns whether the block held a transaction of the wallet; if not, its filter
    /// matched by chance (a false positive).
    pub fn apply_block(&mut self, block: &IndexedBlock) -> bool {
        let height = block.height;
        let block = &block.block;
        // The update must hold every block a transaction is anchored to, also when the node
        // reported no header as connected (a node started from a snapshot of headers).
        self.insert_blocks(&[BlockId { height, hash: block.block_hash() }]);
        !self.graph.apply_block_relevant(block, height).tx_graph.txs.is_empty()
    }

    /// Record the tip and recent headers of a finished sync.
    pub fn insert_synced(&mut self, update: &SyncUpdate) {
        let synced: Vec<BlockId> = update
            .recent_history
            .iter()
            .map(|(height, header)| BlockId { height: *height, hash: header.block_hash() })
            .chain(std::iter::once(BlockId { height: update.tip.height, hash: update.tip.hash }))
            .collect();
        self.insert_blocks(&synced);
    }

    /// The update for the wallet. The scripts grow to cover the lookahead past the scripts the
    /// applied blocks revealed.
    pub fn finish(&mut self) -> Update {
        let tx_update = TxUpdate::from(self.graph.graph().clone());
        let graph = std::mem::take(&mut self.graph);
        let last_active_indices = graph.index.last_used_indices();
        self.graph = IndexedTxGraph::new(graph.index);
        self.scripts.extend(self.peek_scripts(self.graph.index.lookahead()));
        Update { tx_update, last_active_indices, chain: Some(self.cp.clone()) }
    }

    /// What the scan applied so far, as an update, leaving the scan as it is: what a
    /// checkpoint saves of the wallet halfway through a pass.
    pub fn snapshot(&self) -> Update {
        Update {
            tx_update: TxUpdate::from(self.graph.graph().clone()),
            last_active_indices: self.graph.index.last_used_indices(),
            chain: Some(self.cp.clone()),
        }
    }

    fn insert_blocks(&mut self, blocks: &[BlockId]) {
        for block_id in blocks {
            self.cp = self.cp.clone().insert(*block_id);
        }
    }

    // Derive the scripts a recovery checks filters against into the index, when they go beyond
    // the wallet's lookahead. Otherwise blocks matched by those scripts would be applied without
    // their transactions. Covers the same range as `peek_scripts`.
    fn extend_index_for_recovery(&mut self, to_index: u32) {
        let index = &mut self.graph.index;
        for keychain in [KeychainKind::External, KeychainKind::Internal] {
            let last_revealed = index.last_revealed_index(keychain).unwrap_or(0);
            if let Some(target) = last_revealed.saturating_add(to_index).checked_sub(1) {
                let _ = index.lookahead_to_target(keychain, target);
            }
        }
    }

    // The scripts of each keychain up to `to_index` past its last revealed one, computed once
    // instead of for each filter.
    fn peek_scripts(&self, to_index: u32) -> HashSet<ScriptBuf> {
        let index = &self.graph.index;
        let last_revealed = index.last_revealed_indices();
        let mut scripts = HashSet::new();
        for keychain in [KeychainKind::External, KeychainKind::Internal] {
            let Some(iter) = index.unbounded_spk_iter(keychain) else { continue };
            let bound = (last_revealed.get(&keychain).copied().unwrap_or(0) + to_index) as usize;
            scripts.extend(iter.take(bound).map(|(_, script)| script));
        }
        scripts
    }
}

#[cfg(test)]
mod tests {
    use bdk_wallet::bitcoin::bip32::{Xpriv, Xpub};
    use bdk_wallet::bitcoin::secp256k1::Secp256k1;
    use bdk_wallet::bitcoin::Network;

    use super::*;

    fn wallet(lookahead: u32) -> Wallet {
        let xpub = Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(Network::Regtest, &[3; 32]).unwrap());
        Wallet::create(format!("wpkh({xpub}/0/*)"), format!("wpkh({xpub}/1/*)"))
            .network(Network::Regtest)
            .lookahead(lookahead)
            .create_wallet_no_persist()
            .unwrap()
    }

    #[test]
    fn a_recovery_checks_its_range_and_a_synced_wallet_its_lookahead() {
        let w = wallet(25);
        assert_eq!(WalletScan::recovery(&w, 100).scripts().len(), 200, "100 per keychain");
        assert_eq!(WalletScan::from_last_checkpoint(&w).scripts().len(), 50, "25 per keychain");
        // The recovery range is derived into the index, so its matches are not dropped.
        let scan = WalletScan::recovery(&w, 100);
        let last = w.peek_address(KeychainKind::External, 99).script_pubkey();
        assert!(scan.scripts().contains(&last));
        assert!(scan.graph.index.index_of_spk(last).is_some());
    }

    fn block_paying(script: ScriptBuf) -> IndexedBlock {
        use bdk_wallet::bitcoin::{
            absolute, block, transaction, Amount, Block, BlockHash, CompactTarget, OutPoint, Transaction,
            TxIn, TxMerkleNode, TxOut,
        };
        use bdk_wallet::bitcoin::hashes::Hash;
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn { previous_output: OutPoint::null(), ..Default::default() }],
            output: vec![TxOut { value: Amount::from_sat(5_000), script_pubkey: script }],
        };
        let header = block::Header {
            version: block::Version::TWO,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 0,
            bits: CompactTarget::from_consensus(0x207fffff),
            nonce: 0,
        };
        IndexedBlock { height: 1, block: Block { header, txdata: vec![tx] } }
    }

    #[test]
    fn applying_a_block_says_whether_it_held_a_transaction_of_the_wallet() {
        let w = wallet(25);
        let mut scan = WalletScan::from_last_checkpoint(&w);
        let mine = w.peek_address(KeychainKind::External, 3).script_pubkey();
        assert!(scan.apply_block(&block_paying(mine)), "a payment to the wallet");
        let mut scan = WalletScan::from_last_checkpoint(&w);
        let theirs = ScriptBuf::new_op_return([7u8; 20]);
        assert!(!scan.apply_block(&block_paying(theirs)), "a false positive of the filter");
    }

    #[test]
    fn finishing_keeps_the_chain_and_the_scripts() {
        let w = wallet(25);
        let mut scan = WalletScan::from_last_checkpoint(&w);
        let update = scan.finish();
        assert_eq!(update.chain.map(|cp| cp.height()), Some(w.latest_checkpoint().height()));
        assert!(update.tx_update.txs.is_empty());
        assert_eq!(scan.scripts().len(), 50);
    }
}
