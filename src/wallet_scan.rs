//! The scan of one wallet while the shared scanner drives the node: it checks filters
//! against the wallet's scripts and turns the blocks they match into an [`Update`].
//!
//! Official bdk_kyoto drives the node itself (`UpdateSubscriber`) and keeps this part
//! private, so Nido holds its own copy: the same steps bdk_kyoto takes for each event.

use std::collections::{BTreeMap, HashSet};

use bdk_wallet::chain::keychain_txout::KeychainTxOutIndex;
use bdk_wallet::chain::{BlockId, CheckPoint, ConfirmationBlockTime, IndexedTxGraph, TxUpdate};
use bdk_wallet::{KeychainKind, Update, Wallet};
use bip157::chain::BlockHeaderChanges;
use bip157::{IndexedBlock, IndexedFilter, ScriptBuf, SyncUpdate};

/// The inclusive derivation interval accepted by the import RPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DescriptorRange {
    pub start: u32,
    pub end: u32,
}

impl DescriptorRange {
    pub const MAX_INDEX: u32 = 999_999;
    pub const DEFAULT: Self = Self {
        start: 0,
        end: 1000,
    };

    pub fn from_entry(entry: &serde_json::Value) -> Result<Self, &'static str> {
        let Some(value) = entry.get("range") else {
            return Ok(Self::DEFAULT);
        };
        Self::parse(value)
    }

    pub fn parse(value: &serde_json::Value) -> Result<Self, &'static str> {
        let number = |n: &serde_json::Value| n.as_u64().and_then(|v| u32::try_from(v).ok());
        let (start, end) = match value.as_array().map(Vec::as_slice) {
            Some([a, b]) => (number(a), number(b)),
            None => (Some(0), number(value)),
            _ => (None, None),
        };
        // BDK derives a contiguous index through the upper bound. Limit that allocation
        // even for a narrow requested range starting at a very high child index.
        match (start, end) {
            (Some(start), Some(end)) if start <= end && end <= Self::MAX_INDEX => {
                Ok(Self { start, end })
            }
            _ => {
                Err("range must be an end index or [start, end], with 0 <= start <= end < 1000000")
            }
        }
    }

    pub fn watched(self, last_revealed: Option<u32>, lookahead: u32) -> Self {
        let end = last_revealed.map_or(self.end, |i| {
            self.end.max(i.saturating_add(lookahead).min(0x7fff_ffff))
        });
        Self { end, ..self }
    }

    pub fn covers(self, other: Self) -> bool {
        self.start <= other.start && self.end >= other.end
    }

    pub fn union(self, other: Self) -> Self {
        Self {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }
}

pub type ScanRanges = [DescriptorRange; 2];

/// It starts from a copy of the wallet's index, so build a new one from the wallet before
/// applying blocks that may spend outputs the wallet learnt since the last one.
#[derive(Debug)]
pub struct WalletScan {
    // Changes to the wallet's local chain.
    cp: CheckPoint,
    // Transaction graph the matched blocks are applied to.
    graph: IndexedTxGraph<ConfirmationBlockTime, KeychainTxOutIndex<KeychainKind>>,
    scripts: HashSet<ScriptBuf>,
    ranges: ScanRanges,
}

impl WalletScan {
    /// Imported intervals remain watched after recovery, including incremental scans.
    pub fn new(wallet: &Wallet, ranges: ScanRanges) -> Self {
        let mut scan = Self {
            cp: wallet.latest_checkpoint(),
            graph: IndexedTxGraph::new(wallet.spk_index().clone()),
            scripts: HashSet::new(),
            ranges,
        };
        scan.refresh_scripts();
        scan
    }

    /// The scripts filters are checked against.
    pub fn scripts(&self) -> &HashSet<ScriptBuf> {
        &self.scripts
    }

    /// Reveal outputs announced by gossip in the already watched range. Keep the
    /// in-flight filter scan and the live wallet on the same derivation indices.
    pub fn gossip_indices(
        &mut self,
        tx: &bdk_wallet::bitcoin::Transaction,
    ) -> BTreeMap<KeychainKind, u32> {
        let mut hits = BTreeMap::<KeychainKind, u32>::new();
        for out in &tx.output {
            if !self.scripts.contains(&out.script_pubkey) {
                continue;
            }
            if let Some(&(kc, child)) = self.graph.index.index_of_spk(out.script_pubkey.clone()) {
                hits.entry(kc)
                    .and_modify(|i| *i = (*i).max(child))
                    .or_insert(child);
            }
        }
        if hits.iter().any(|(kc, child)| {
            self.graph
                .index
                .last_revealed_index(*kc)
                .is_none_or(|i| i < *child)
        }) {
            let _ = self.graph.index.reveal_to_target_multi(&hits);
            self.refresh_scripts();
        }
        hits
    }

    /// Whether the filter may hold a transaction of the wallet.
    pub fn matches(&self, filter: &IndexedFilter) -> bool {
        filter.contains_any(self.scripts.iter())
    }

    /// Follow a change to the chain of headers.
    pub fn apply_chain_event(&mut self, event: &BlockHeaderChanges) {
        match event {
            BlockHeaderChanges::Connected(at) => {
                self.insert_blocks(&[BlockId {
                    hash: at.block_hash(),
                    height: at.height,
                }]);
            }
            BlockHeaderChanges::Reorganized {
                accepted,
                reorganized: _,
            } => {
                for header in accepted {
                    self.insert_blocks(&[BlockId {
                        hash: header.block_hash(),
                        height: header.height,
                    }]);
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
        self.insert_blocks(&[BlockId {
            height,
            hash: block.block_hash(),
        }]);
        !self
            .graph
            .apply_block_relevant(block, height)
            .tx_graph
            .txs
            .is_empty()
    }

    /// Record the tip and recent headers of a finished sync.
    pub fn insert_synced(&mut self, update: &SyncUpdate) {
        let synced: Vec<BlockId> = update
            .recent_history
            .iter()
            .map(|(height, header)| BlockId {
                height: *height,
                hash: header.block_hash(),
            })
            .chain(std::iter::once(BlockId {
                height: update.tip.height,
                hash: update.tip.hash,
            }))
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
        self.refresh_scripts();
        Update {
            tx_update,
            last_active_indices,
            chain: Some(self.cp.clone()),
        }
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

    // Index and match the same scripts. BDK must know the script before applying a
    // matching block, or the transaction can be dropped even when its filter matched.
    fn refresh_scripts(&mut self) {
        let index = &mut self.graph.index;
        for (keychain, range) in [KeychainKind::External, KeychainKind::Internal]
            .into_iter()
            .zip(self.ranges)
        {
            let end = range
                .watched(index.last_revealed_index(keychain), index.lookahead())
                .end;
            let _ = index.lookahead_to_target(keychain, end);
            self.scripts
                .extend((range.start..=end).filter_map(|i| index.spk_at_index(keychain, i)));
        }
    }
}

#[cfg(test)]
mod tests {
    use bdk_wallet::bitcoin::Network;
    use bdk_wallet::bitcoin::bip32::{Xpriv, Xpub};
    use bdk_wallet::bitcoin::secp256k1::Secp256k1;

    use super::*;

    fn wallet(lookahead: u32) -> Wallet {
        let xpub = Xpub::from_priv(
            &Secp256k1::new(),
            &Xpriv::new_master(Network::Regtest, &[3; 32]).unwrap(),
        );
        Wallet::create(format!("wpkh({xpub}/0/*)"), format!("wpkh({xpub}/1/*)"))
            .network(Network::Regtest)
            .lookahead(lookahead)
            .create_wallet_no_persist()
            .unwrap()
    }

    #[test]
    fn a_scan_derives_the_entire_imported_range_into_its_index() {
        let w = wallet(25);
        assert_eq!(
            WalletScan::new(&w, [DescriptorRange { start: 0, end: 99 }; 2])
                .scripts()
                .len(),
            200,
            "100 per keychain"
        );
        assert_eq!(
            WalletScan::new(&w, [DescriptorRange { start: 0, end: 24 }; 2])
                .scripts()
                .len(),
            50,
            "25 per keychain"
        );
        // The recovery range is derived into the index, so its matches are not dropped.
        let scan = WalletScan::new(&w, [DescriptorRange { start: 0, end: 99 }; 2]);
        let last = w.peek_address(KeychainKind::External, 99).script_pubkey();
        assert!(scan.scripts().contains(&last));
        assert!(scan.graph.index.index_of_spk(last).is_some());
    }

    fn block_paying(script: ScriptBuf) -> IndexedBlock {
        use bdk_wallet::bitcoin::hashes::Hash;
        use bdk_wallet::bitcoin::{
            Amount, Block, BlockHash, CompactTarget, OutPoint, Transaction, TxIn, TxMerkleNode,
            TxOut, absolute, block, transaction,
        };
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(5_000),
                script_pubkey: script,
            }],
        };
        let header = block::Header {
            version: block::Version::TWO,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 0,
            bits: CompactTarget::from_consensus(0x207fffff),
            nonce: 0,
        };
        IndexedBlock {
            height: 1,
            block: Block {
                header,
                txdata: vec![tx],
            },
        }
    }

    #[test]
    fn payment_at_the_last_imported_child_is_kept_by_the_wallet() {
        let mut w = wallet(25);
        let receive = DescriptorRange {
            start: 1499,
            end: 1500,
        };
        let change = DescriptorRange { start: 8, end: 8 };
        let mut scan = WalletScan::new(&w, [receive, change]);
        assert_eq!(scan.scripts().len(), 3);
        let last = w.peek_address(KeychainKind::External, 1500).script_pubkey();
        assert!(scan.scripts().contains(&last));
        assert!(scan.apply_block(&block_paying(last)));
        w.apply_update(scan.finish()).unwrap();
        assert_eq!(w.balance().total().to_sat(), 5000);
        assert_eq!(w.transactions().count(), 1);
    }

    #[test]
    fn applying_a_block_says_whether_it_held_a_transaction_of_the_wallet() {
        let w = wallet(25);
        let mut scan = WalletScan::new(&w, [DescriptorRange { start: 0, end: 24 }; 2]);
        let mine = w.peek_address(KeychainKind::External, 3).script_pubkey();
        assert!(
            scan.apply_block(&block_paying(mine)),
            "a payment to the wallet"
        );
        let mut scan = WalletScan::new(&w, [DescriptorRange { start: 0, end: 24 }; 2]);
        let theirs = ScriptBuf::new_op_return([7u8; 20]);
        assert!(
            !scan.apply_block(&block_paying(theirs)),
            "a false positive of the filter"
        );
    }

    #[test]
    fn finishing_keeps_the_chain_and_the_scripts() {
        let w = wallet(25);
        let mut scan = WalletScan::new(&w, [DescriptorRange { start: 0, end: 24 }; 2]);
        let update = scan.finish();
        assert_eq!(
            update.chain.map(|cp| cp.height()),
            Some(w.latest_checkpoint().height())
        );
        assert!(update.tx_update.txs.is_empty());
        assert_eq!(scan.scripts().len(), 50);
    }
}
