//! An Electrum view of one explicitly paired watch-only wallet.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;

use bdk_wallet::bitcoin::hashes::{Hash, sha256};
use bdk_wallet::bitcoin::{BlockHash, OutPoint, Script, Transaction, TxOut, Txid, consensus};
use bdk_wallet::chain::{ChainPosition, SpkIterator};
use bdk_wallet::{KeychainKind, Wallet};
use serde_json::{Value, json};

use crate::electrum_chain::Proofs;
use crate::engine::Engine;
use crate::state::AppState;

type ScriptHash = [u8; 32];
pub(crate) const SYNCING: &str = "Paired wallet is not synchronized";
const UNKNOWN: &str = "Script is outside the paired wallet's scanned range";

fn script_hash(script: &Script) -> ScriptHash {
    let mut bytes = sha256::Hash::hash(script.as_bytes()).to_byte_array();
    bytes.reverse();
    bytes
}

fn parse_hash(s: &str) -> Option<ScriptHash> {
    Some(sha256::Hash::from_str(s).ok()?.to_byte_array())
}

#[derive(Default)]
pub struct Cache {
    /// Each keychain's scanned derivations only need hashing once per engine.
    covered_end: [Option<u32>; 2],
    scripts: Arc<HashSet<ScriptHash>>,
    last: Option<(u64, Arc<Snapshot>)>,
}

struct Record {
    tx: Arc<Transaction>,
    block: Option<(u32, BlockHash)>,
    height: i64,
    position: usize,
    fee: Option<u64>,
}

struct WalletTx {
    txid: Txid,
    record: Record,
    prevouts: Vec<TxOut>,
}

impl WalletTx {
    fn collect(wallet: &Wallet) -> Result<Vec<Self>, &'static str> {
        wallet
            .transactions()
            // A transaction seen only on a discarded fork cannot establish a
            // mempool balance. Gossip can reintroduce it with a new last_seen.
            .filter(|entry| {
                !matches!(
                    entry.chain_position,
                    ChainPosition::Unconfirmed {
                        last_seen: None,
                        ..
                    }
                )
            })
            .map(|entry| {
                let block = match entry.chain_position {
                    ChainPosition::Confirmed {
                        anchor,
                        transitively: None,
                    } => Some((anchor.block_id.height, anchor.block_id.hash)),
                    // The descendant's block is not a proof of the parent's own height.
                    ChainPosition::Confirmed { .. } => return Err(SYNCING),
                    ChainPosition::Unconfirmed { .. } => None,
                };
                let tx = entry.tx_node.tx;
                let prevouts = tx
                    .input
                    .iter()
                    .filter_map(|i| wallet.tx_graph().get_txout(i.previous_output).cloned())
                    .collect();
                let fee = if block.is_none() {
                    wallet.calculate_fee(&tx).ok().map(|a| a.to_sat())
                } else {
                    None
                };
                Ok(Self {
                    txid: entry.tx_node.txid,
                    record: Record {
                        tx,
                        height: block.map_or(0, |(h, _)| i64::from(h)),
                        block,
                        fee,
                        position: 0,
                    },
                    prevouts,
                })
            })
            .collect()
    }
}

#[derive(Default)]
struct Activity {
    txids: Vec<Txid>,
    coins: Vec<(OutPoint, u64)>,
    confirmed: i64,
    unconfirmed: i64,
    status: Option<String>,
}

pub struct Snapshot {
    scripts: Arc<HashSet<ScriptHash>>,
    records: HashMap<Txid, Record>,
    active: HashMap<ScriptHash, Activity>,
    tip: (u32, BlockHash),
}

impl Snapshot {
    pub async fn load(
        engine: &Arc<Engine>,
        state: &AppState,
        proofs: &Proofs,
    ) -> Result<Arc<Self>, &'static str> {
        if state.locked() {
            return Err("Paired wallet is locked");
        }
        let mut cache = engine.electrum_cache.lock().await;
        let rev = engine.electrum_revision().ok_or(SYNCING)?;
        if let Some((old, snapshot)) = &cache.last
            && *old == rev
        {
            snapshot.check_tip(state).await?;
            return Ok(snapshot.clone());
        }
        // Release the wallet before any derivation or block downloads. A concurrent
        // change invalidates this generation before it can be published.
        let wallet = engine.electrum_wallet().await;
        let tip = wallet.latest_checkpoint().block_id();
        let txs = WalletTx::collect(&wallet)?;
        let mut extend = Vec::new();
        for (i, keychain) in [KeychainKind::External, KeychainKind::Internal]
            .into_iter()
            .enumerate()
        {
            let index = wallet.spk_index();
            let watched =
                engine.ranges()[i].watched(index.last_revealed_index(keychain), index.lookahead());
            let from = cache.covered_end[i].map_or(watched.start, |n| n + 1);
            if from <= watched.end {
                extend.push((
                    i,
                    wallet.public_descriptor(keychain).clone(),
                    from..=watched.end,
                ));
            }
        }
        drop(wallet);
        if !extend.is_empty() {
            let additions = tokio::task::spawn_blocking(move || {
                extend
                    .into_iter()
                    .map(|(i, descriptor, range)| {
                        let end = *range.end();
                        let hashes: Vec<_> = SpkIterator::new_with_range(descriptor, range)
                            .map(|(_, spk)| script_hash(&spk))
                            .collect();
                        (i, end, hashes)
                    })
                    .collect::<Vec<_>>()
            })
            .await
            .map_err(|_| "Could not derive paired wallet scripts")?;
            for (i, end, hashes) in additions {
                Arc::make_mut(&mut cache.scripts).extend(hashes);
                cache.covered_end[i] = Some(end);
            }
        }
        let mut snapshot = Self::assemble(cache.scripts.clone(), txs, (tip.height, tip.hash));
        snapshot.check_tip(state).await?;
        // BDK retains real anchors but not transaction offsets within the block.
        // Only histories with a tie need the block to determine their protocol order.
        for ((height, block), ids) in snapshot.position_ties() {
            let ids: Vec<_> = ids.into_iter().collect();
            let positions = proofs
                .positions(state, height, block, &ids)
                .await
                .map_err(|_| "Cannot verify transaction order in the active block")?;
            for (id, pos) in ids.iter().zip(positions) {
                snapshot.records.get_mut(id).unwrap().position = pos;
            }
        }
        snapshot.finish();
        if state.locked() || engine.electrum_revision() != Some(rev) {
            return Err(SYNCING);
        }
        snapshot.check_tip(state).await?;
        let snapshot = Arc::new(snapshot);
        cache.last = Some((rev, snapshot.clone()));
        Ok(snapshot)
    }

    async fn check_tip(&self, state: &AppState) -> Result<(), &'static str> {
        if let Some(headers) = &state.headers {
            let (height, hash, _) = headers.tip().await;
            if self.tip != (height, hash) {
                return Err(SYNCING);
            }
        }
        Ok(())
    }

    fn assemble(
        scripts: Arc<HashSet<ScriptHash>>,
        txs: Vec<WalletTx>,
        tip: (u32, BlockHash),
    ) -> Self {
        let unconfirmed: HashSet<_> = txs
            .iter()
            .filter(|r| r.record.block.is_none())
            .map(|r| r.txid)
            .collect();
        let spent: HashSet<_> = txs
            .iter()
            .flat_map(|r| r.record.tx.input.iter().map(|i| i.previous_output))
            .collect();
        let mut snapshot = Self {
            scripts,
            records: HashMap::new(),
            active: HashMap::new(),
            tip,
        };
        for WalletTx {
            txid,
            mut record,
            prevouts,
        } in txs
        {
            if record.block.is_none()
                && record
                    .tx
                    .input
                    .iter()
                    .any(|i| unconfirmed.contains(&i.previous_output.txid))
            {
                record.height = -1;
            }
            let mut changes: HashMap<ScriptHash, i64> = HashMap::new();
            for prev in prevouts {
                let hash = script_hash(&prev.script_pubkey);
                if snapshot.scripts.contains(&hash) {
                    *changes.entry(hash).or_default() -= prev.value.to_sat() as i64;
                }
            }
            for (vout, output) in record.tx.output.iter().enumerate() {
                let hash = script_hash(&output.script_pubkey);
                if !snapshot.scripts.contains(&hash) {
                    continue;
                }
                *changes.entry(hash).or_default() += output.value.to_sat() as i64;
                let op = OutPoint::new(txid, vout as u32);
                if !spent.contains(&op) {
                    snapshot
                        .active
                        .entry(hash)
                        .or_default()
                        .coins
                        .push((op, output.value.to_sat()));
                }
            }
            if changes.is_empty() {
                continue;
            }
            for (hash, delta) in changes {
                let a = snapshot.active.entry(hash).or_default();
                a.txids.push(txid);
                if record.block.is_some() {
                    a.confirmed += delta;
                } else {
                    a.unconfirmed += delta;
                }
            }
            snapshot.records.insert(txid, record);
        }
        snapshot
    }

    fn position_ties(&self) -> BTreeMap<(u32, BlockHash), BTreeSet<Txid>> {
        let mut ties = BTreeMap::<_, BTreeSet<_>>::new();
        for a in self.active.values() {
            let mut first = HashMap::new();
            for id in &a.txids {
                if let Some(block) = self.records[id].block
                    && let Some(previous) = first.insert(block, *id)
                {
                    ties.entry(block).or_default().extend([previous, *id]);
                }
            }
        }
        ties
    }

    fn finish(&mut self) {
        for a in self.active.values_mut() {
            // Parents with confirmed inputs precede other mempool transactions.
            let order = |id: &Txid| {
                let r = &self.records[id];
                (r.block.is_none(), r.height.unsigned_abs(), r.position, *id)
            };
            a.txids.sort_unstable_by_key(order);
            a.coins
                .sort_unstable_by_key(|(op, _)| (order(&op.txid), op.vout));
            let mut digest = sha256::Hash::engine();
            use std::io::Write;
            for id in &a.txids {
                write!(digest, "{id}:{}:", self.records[id].height).expect("hash writer");
            }
            a.status = Some(sha256::Hash::from_engine(digest).to_string());
        }
    }

    pub fn tracks(&self, hash: &str) -> bool {
        parse_hash(hash).is_some_and(|h| self.scripts.contains(&h))
    }

    pub fn raw_tx(&self, txid: &Txid) -> Option<String> {
        Some(consensus::encode::serialize_hex(
            &*self.records.get(txid)?.tx,
        ))
    }

    pub fn confirmed_at(&self, txid: &Txid) -> Option<(u32, BlockHash)> {
        self.records.get(txid)?.block
    }

    pub fn query(&self, hash: &str, method: &str) -> Result<Value, &'static str> {
        let key = parse_hash(hash)
            .filter(|h| self.scripts.contains(h))
            .ok_or(UNKNOWN)?;
        let empty = Activity::default();
        let a = self.active.get(&key).unwrap_or(&empty);
        Ok(match method {
            "blockchain.scripthash.subscribe" => json!(a.status),
            "blockchain.scripthash.get_balance" => json!({"confirmed":a.confirmed, "unconfirmed":a.unconfirmed}),
            "blockchain.scripthash.listunspent" => Value::Array(a.coins.iter().map(|(op, value)| {
                json!({"tx_hash":op.txid, "tx_pos":op.vout, "value":value, "height":self.records[&op.txid].height.max(0)})
            }).collect()),
            "blockchain.scripthash.get_history" | "blockchain.scripthash.get_mempool" => {
                let mempool = method.ends_with(".get_mempool");
                Value::Array(a.txids.iter().filter_map(|id| {
                    let tx = &self.records[id];
                    if mempool && tx.block.is_some() { return None }
                    let mut entry = json!({"tx_hash":id, "height":tx.height});
                    if let Some(fee) = tx.fee { entry["fee"] = json!(fee); }
                    Some(entry)
                }).collect())
            }
            _ => return Err("Unknown script method"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::rbf_support;

    fn regtest() -> AppState {
        AppState::new("regtest", "nido", "test", vec![], None, None, None)
    }

    async fn hash_at(engine: &Engine, keychain: KeychainKind, child: u32) -> String {
        let wallet = engine.electrum_wallet().await;
        let wire = script_hash(&wallet.peek_address(keychain, child).script_pubkey());
        sha256::Hash::from_byte_array(wire).to_string()
    }

    #[test]
    fn scripthash_matches_the_electrum_protocol_genesis_vector() {
        use bdk_wallet::bitcoin::{Address, Network};
        let addr = Address::from_str("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
            .unwrap()
            .require_network(Network::Bitcoin)
            .unwrap();
        assert_eq!(
            script_hash(&addr.script_pubkey()),
            parse_hash("8b01df4e368ea28f8dc0423bcf7a4923e3a12d307c875e47a0cfbf90b5c39161").unwrap()
        );
    }

    #[tokio::test]
    async fn orphaned_payment_without_mempool_observation_leaves_the_history() {
        let engine = Arc::new(rbf_support::engine());
        let (state, proofs) = (regtest(), Proofs::default());
        let receive = hash_at(&engine, KeychainKind::External, 0).await;
        let prev = rbf_support::fund(&engine, 7).await;
        engine
            .apply_update(bdk_wallet::Update::default())
            .await
            .unwrap();
        let first = Snapshot::load(&engine, &state, &proofs).await.unwrap();
        assert!(first.confirmed_at(&prev.txid).is_some());
        let genesis = engine
            .electrum_wallet()
            .await
            .latest_checkpoint()
            .get(0)
            .unwrap();
        let replacement = bdk_wallet::chain::BlockId {
            height: 7,
            hash: BlockHash::hash(b"other branch"),
        };
        engine
            .apply_update(bdk_wallet::Update {
                chain: Some(genesis.insert(replacement)),
                ..Default::default()
            })
            .await
            .unwrap();
        let next = Snapshot::load(&engine, &state, &proofs).await.unwrap();
        assert!(next.raw_tx(&prev.txid).is_none());
        assert_eq!(
            next.query(&receive, "blockchain.scripthash.subscribe"),
            Ok(Value::Null)
        );
        assert_eq!(
            next.query(&receive, "blockchain.scripthash.get_balance")
                .unwrap(),
            json!({"confirmed": 0, "unconfirmed": 0})
        );
    }

    #[tokio::test]
    async fn distinguishes_unknown_pending_unused_and_replaced() {
        let engine = Arc::new(rbf_support::engine());
        let state = regtest();
        let proofs = Proofs::default();
        let receive = hash_at(&engine, KeychainKind::External, 0).await;
        let unused = hash_at(&engine, KeychainKind::Internal, 5).await;
        let outside = hash_at(&engine, KeychainKind::External, 500).await;
        assert!(Snapshot::load(&engine, &state, &proofs).await.is_err());
        let prev = rbf_support::fund(&engine, 7).await;
        engine
            .apply_update(bdk_wallet::Update::default())
            .await
            .unwrap();
        let snap = Snapshot::load(&engine, &state, &proofs).await.unwrap();
        assert!(snap.tracks(&unused));
        assert_eq!(
            snap.query(&unused, "blockchain.scripthash.subscribe"),
            Ok(Value::Null)
        );
        assert!(
            snap.query(&outside, "blockchain.scripthash.get_balance")
                .is_err()
        );
        assert_eq!(
            snap.query(&receive, "blockchain.scripthash.get_balance")
                .unwrap(),
            json!({"confirmed":50000,"unconfirmed":0})
        );
        assert_eq!(
            snap.query(&receive, "blockchain.scripthash.listunspent")
                .unwrap(),
            json!([{"tx_hash":prev.txid,"height":7,"tx_pos":0,"value":50_000}])
        );
        assert_eq!(
            snap.confirmed_at(&prev.txid),
            Some((7, rbf_support::block_id(7).hash))
        );
        let again = Snapshot::load(&engine, &state, &proofs).await.unwrap();
        assert!(Arc::ptr_eq(&snap, &again));

        let spend = rbf_support::spend(&engine, prev, 1_000).await;
        let first = spend.compute_txid();
        engine.track_unconfirmed(spend).await;
        let snap = Snapshot::load(&engine, &state, &proofs).await.unwrap();
        assert!(snap.raw_tx(&first).is_some());
        let replacement = rbf_support::spend(&engine, prev, 2_000).await;
        let second = replacement.compute_txid();
        engine.track_unconfirmed(replacement).await;
        let snap = Snapshot::load(&engine, &state, &proofs).await.unwrap();
        assert!(snap.raw_tx(&first).is_none());
        let hist = snap
            .query(&receive, "blockchain.scripthash.get_history")
            .unwrap();
        assert_eq!(
            hist,
            json!([{"tx_hash":prev.txid,"height":7},{"tx_hash":second,"height":0,"fee":2000}])
        );
        let status =
            sha256::Hash::hash(format!("{}:7:{second}:0:", prev.txid).as_bytes()).to_string();
        assert_eq!(
            snap.query(&receive, "blockchain.scripthash.subscribe")
                .unwrap(),
            json!(status)
        );
        assert_eq!(
            snap.query(&receive, "blockchain.scripthash.get_balance")
                .unwrap(),
            json!({"confirmed":50000,"unconfirmed":-50000})
        );
        assert_eq!(
            snap.query(&receive, "blockchain.scripthash.listunspent")
                .unwrap(),
            json!([])
        );
        engine.shutdown().await;
        assert!(Snapshot::load(&engine, &state, &proofs).await.is_err());
    }
}
