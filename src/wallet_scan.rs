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
        match entry.get("range") {
            None | Some(serde_json::Value::Null) => Ok(Self::DEFAULT),
            Some(value) => Self::from_value(value),
        }
    }

    /// A number `N` (`[0, N]`) or `[start, end]`.
    pub fn from_value(value: &serde_json::Value) -> Result<Self, &'static str> {
        let index = |v: &serde_json::Value| -> Result<u32, &'static str> {
            if v.as_i64().is_some_and(|n| n < 0) {
                return Err("Range should be greater or equal than 0");
            }
            let n = v
                .as_u64()
                .ok_or("Range must be specified as end or as [begin,end]")?;
            u32::try_from(n)
                .ok()
                .filter(|n| *n <= Self::MAX_INDEX)
                .ok_or("Range is too large")
        };
        let (start, end) = match value.as_array().map(Vec::as_slice) {
            Some([a, b]) => (index(a)?, index(b)?),
            Some(_) => return Err("Range must be specified as end or as [begin,end]"),
            None => (0, index(value)?),
        };
        if start > end {
            return Err("Range specified as [begin,end] must not have begin after end");
        }
        Ok(Self { start, end })
    }

    pub fn parse(value: &serde_json::Value) -> Result<Self, &'static str> {
        Self::from_value(value)
    }

    pub fn to_json(self) -> serde_json::Value {
        serde_json::json!([self.start, self.end])
    }

    pub fn watched(self, last_revealed: Option<u32>, lookahead: u32) -> Self {
        // A narrow historical interval stays precise until the keychain
        // reveals addresses. Live mempool coverage can already extend farther.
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

/// Whether `covered` holds both ranges of `wanted`.
pub fn covers(covered: ScanRanges, wanted: ScanRanges) -> bool {
    covered[0].covers(wanted[0]) && covered[1].covers(wanted[1])
}

pub fn union(a: ScanRanges, b: ScanRanges) -> ScanRanges {
    [a[0].union(b[0]), a[1].union(b[1])]
}

/// It starts from a copy of the wallet's index, so build a new one from the wallet before
/// applying blocks that may spend outputs the wallet learnt since the last one.
#[derive(Debug)]
pub struct WalletScan {
    // Changes to the wallet's local chain.
    cp: CheckPoint,
    // Transaction graph the matched blocks are applied to.
    graph: IndexedTxGraph<ConfirmationBlockTime, KeychainTxOutIndex<KeychainKind>>,
    scripts: HashSet<ScriptBuf>,
    // Mempool-only lookahead for narrow imports, separate from historical matching.
    gossip_extra: HashSet<ScriptBuf>,
    ranges: ScanRanges,
}

impl WalletScan {
    /// Imported intervals remain watched after recovery, including incremental scans.
    pub fn new(wallet: &Wallet, ranges: ScanRanges) -> Self {
        let mut scan = Self {
            cp: wallet.latest_checkpoint(),
            graph: IndexedTxGraph::new(wallet.spk_index().clone()),
            scripts: HashSet::new(),
            gossip_extra: HashSet::new(),
            ranges,
        };
        scan.refresh_scripts();
        scan
    }

    /// The scripts filters are checked against.
    pub fn scripts(&self) -> &HashSet<ScriptBuf> {
        &self.scripts
    }

    /// Every imported address, plus at least 100 addresses of each branch
    /// and all revealed scripts with their lookahead, even before the range.
    pub fn gossip_scripts(&self) -> impl Iterator<Item = &ScriptBuf> {
        self.scripts.iter().chain(&self.gossip_extra)
    }

    /// Reveal outputs announced by gossip in the already watched range. Keep the
    /// in-flight filter scan and the live wallet on the same derivation indices.
    pub fn gossip_indices(
        &mut self,
        tx: &bdk_wallet::bitcoin::Transaction,
    ) -> BTreeMap<KeychainKind, u32> {
        let mut hits = BTreeMap::<KeychainKind, u32>::new();
        for out in &tx.output {
            if !self.scripts.contains(&out.script_pubkey)
                && !self.gossip_extra.contains(&out.script_pubkey)
            {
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
        self.gossip_extra.clear();
        for (keychain, range) in [KeychainKind::External, KeychainKind::Internal]
            .into_iter()
            .zip(self.ranges)
        {
            let end = range
                .watched(index.last_revealed_index(keychain), index.lookahead())
                .end;
            let gossip_end = index.last_revealed_index(keychain).map_or(99, |i| {
                i.saturating_add(index.lookahead()).clamp(99, 0x7fff_ffff)
            });
            let _ = index.lookahead_to_target(keychain, end.max(gossip_end));
            let extra = (0..range.start.min(gossip_end + 1)).chain(end + 1..=gossip_end);
            self.gossip_extra
                .extend(extra.filter_map(|i| index.spk_at_index(keychain, i)));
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

    fn range(start: u32, end: u32) -> ScanRanges {
        [DescriptorRange { start, end }; 2]
    }

    #[test]
    fn a_scan_checks_the_whole_range_with_its_end_and_derives_it_into_its_index() {
        let w = wallet(25);
        assert_eq!(
            WalletScan::new(&w, range(0, 99)).scripts().len(),
            200,
            "100 per keychain"
        );
        assert_eq!(
            WalletScan::new(&w, range(0, 1000)).scripts().len(),
            2002,
            "[0,1000] holds 1000"
        );
        let narrow = WalletScan::new(&w, range(0, 5));
        assert_eq!(narrow.scripts().len(), 12, "exact inclusive history");
        assert_eq!(
            narrow.gossip_scripts().count(),
            200,
            "100 per keychain in the mempool"
        );
        // The range is derived into the index, so its matches are not dropped.
        let scan = WalletScan::new(&w, range(0, 1000));
        let last = w.peek_address(KeychainKind::External, 1000).script_pubkey();
        assert!(scan.scripts().contains(&last));
        assert!(scan.graph.index.index_of_spk(last).is_some());
        let past = w.peek_address(KeychainKind::External, 1001).script_pubkey();
        assert!(!scan.scripts().contains(&past));
    }

    #[test]
    fn a_payment_to_the_last_address_of_the_range_is_kept() {
        let mut w = wallet(25);
        let mut scan = WalletScan::new(
            &w,
            [
                DescriptorRange {
                    start: 0,
                    end: 1500,
                },
                DescriptorRange::DEFAULT,
            ],
        );
        let last = w.peek_address(KeychainKind::External, 1500).script_pubkey();
        assert!(scan.apply_block(&block_paying(last)));
        w.apply_update(scan.finish()).unwrap();
        assert_eq!(w.balance().total().to_sat(), 5_000);
        // The addresses revealed by it and their lookahead are checked from then on.
        let next = w.peek_address(KeychainKind::External, 1525).script_pubkey();
        assert!(scan.scripts().contains(&next));
    }

    #[test]
    fn a_range_is_read_as_core_reads_it() {
        let entry = |range: serde_json::Value| serde_json::json!({"desc": "x", "range": range});
        let of = |range| DescriptorRange::from_entry(&entry(range));
        assert_eq!(
            of(serde_json::json!(1000)),
            Ok(DescriptorRange {
                start: 0,
                end: 1000
            })
        );
        assert_eq!(
            of(serde_json::json!([5, 4000])),
            Ok(DescriptorRange {
                start: 5,
                end: 4000
            })
        );
        assert_eq!(
            DescriptorRange::from_entry(&serde_json::json!({"desc": "x"})),
            Ok(DescriptorRange::DEFAULT)
        );
        assert!(of(serde_json::json!([18, 10])).is_err());
        assert!(of(serde_json::json!(-1)).is_err());
        assert!(of(serde_json::json!([0, 1, 2])).is_err());
        assert!(of(serde_json::json!("1000")).is_err());
        assert!(
            of(serde_json::json!(1_000_000)).is_err(),
            "too large to derive"
        );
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
