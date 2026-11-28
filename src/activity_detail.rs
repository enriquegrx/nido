//! Read-only transaction activity from locally available wallet graphs and the session.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use bdk_wallet::KeychainKind;
use bdk_wallet::bitcoin::{
    Address, Amount, BlockHash, OutPoint, ScriptBuf, Transaction, TxOut, Txid,
};
use bdk_wallet::chain::{
    ChainPosition, CheckPoint, ConfirmationBlockTime, TxGraph, TxUpdate, local_chain::LocalChain,
};
use serde_json::{Value, json};

use crate::activity::MAX_EVENTS;
use crate::engine::{Engine, replaced_by};
use crate::state::AppState;

#[derive(Clone, Copy, Default)]
enum Observation {
    Confirmed {
        height: u32,
        block: BlockHash,
        at: u64,
        tip: u32,
    },
    Unconfirmed(u64),
    Replaced(u64),
    #[default]
    Unknown,
}

impl Observation {
    fn from_position(pos: &ChainPosition<ConfirmationBlockTime>, tip: u32) -> Self {
        match pos {
            ChainPosition::Confirmed {
                anchor,
                transitively: None,
            } => Self::Confirmed {
                height: anchor.block_id.height,
                block: anchor.block_id.hash,
                at: anchor.confirmation_time,
                tip,
            },
            ChainPosition::Unconfirmed {
                last_seen: Some(seen),
                ..
            } => Self::Unconfirmed(*seen),
            // A descendant can prove that an ancestor was mined, but cannot
            // establish the ancestor's height, number of confirmations or time.
            _ => Self::Unknown,
        }
    }

    fn time(self) -> Option<u64> {
        match self {
            Self::Confirmed { at, .. } | Self::Unconfirmed(at) | Self::Replaced(at) => Some(at),
            Self::Unknown => None,
        }
    }

    fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Confirmed { tip: a, .. }, Self::Confirmed { tip: b, .. }) if b > a => other,
            (Self::Confirmed { .. }, _) => self,
            (_, Self::Confirmed { .. }) => other,
            (Self::Replaced(_), _) => self,
            (_, Self::Replaced(_)) => other,
            (Self::Unconfirmed(a), Self::Unconfirmed(b)) => Self::Unconfirmed(a.max(b)),
            (Self::Unknown, _) => other,
            _ => self,
        }
    }

    async fn checked(self, state: &AppState) -> Self {
        if let (
            Self::Confirmed {
                height, block, at, ..
            },
            Some(headers),
        ) = (self, &state.headers)
        {
            let Some((tip, _)) = headers.tip_header() else {
                return Self::Unknown;
            };
            if headers.block_hash(height).await == Some(block) && tip >= height {
                return Self::Confirmed {
                    height,
                    block,
                    at,
                    tip,
                };
            }
            return Self::Unknown;
        }
        self
    }

    fn write(self, result: &mut Value) {
        let (name, height, confirmations) = match self {
            Self::Confirmed { height, tip, .. } => {
                ("confirmed", Some(height), Some(u64::from(tip - height) + 1))
            }
            Self::Unconfirmed(_) => ("unconfirmed", None, Some(0)),
            Self::Replaced(_) => ("replaced", None, None),
            Self::Unknown => ("unknown", None, None),
        };
        result["status"] = json!(name);
        result["height"] = json!(height);
        result["confirmations"] = json!(confirmations);
        result["timestamp"] = json!(self.time());
    }
}

// Bound each visit to the mutable BDK wallet, including when the history is large.
const PAGE: usize = 32;

#[derive(Default)]
struct Ownership {
    // A script may be monitored by overlapping descriptors in several accounts.
    keys: BTreeMap<String, KeychainKind>,
}

impl Ownership {
    fn write(&self, row: &mut Value) {
        row["wallet"] = json!(if self.keys.len() == 1 {
            self.keys.keys().next()
        } else {
            None
        });
        if self.keys.len() > 1 {
            row["wallets"] = json!(self.keys.keys().collect::<Vec<_>>());
        }
    }

    fn role(&self, recognized_external: bool) -> &'static str {
        let mut kinds = self.keys.values();
        match kinds.next() {
            Some(k) if kinds.any(|other| other != k) => "unknown",
            Some(KeychainKind::Internal) => "change",
            Some(KeychainKind::External) => "receive",
            None if recognized_external => "external",
            None => "unknown",
        }
    }
}

fn sum_amounts(values: impl Iterator<Item = Option<u64>>) -> Option<u64> {
    values.into_iter().try_fold(0_u64, |total, n| {
        total
            .checked_add(n?)
            .filter(|s| *s <= Amount::MAX_MONEY.to_sat())
    })
}

pub async fn detail(
    state: &AppState,
    tx: &Transaction,
    parents: &HashMap<Txid, Arc<Transaction>>,
) -> Value {
    if state.locked() {
        return Value::Null;
    }
    let engines = state.engines.read().await.clone();
    let txid = tx.compute_txid();
    let mut inputs: HashMap<OutPoint, Option<TxOut>> = tx
        .input
        .iter()
        .map(|i| i.previous_output)
        .filter(|op| !op.is_null())
        .map(|op| (op, None))
        .collect();
    let mut known = Observation::Unknown;
    let mut replacements = Replacements::default();
    for engine in &engines {
        let mut pending = inputs.iter_mut().peekable();
        while pending.peek().is_some() {
            let wallet = engine.read_wallet().await;
            for (op, value) in pending.by_ref().take(PAGE) {
                if value.is_none() {
                    *value = wallet.tx_graph().get_txout(*op).cloned();
                }
            }
            drop(wallet);
            tokio::task::yield_now().await;
        }
        let tracked = engine.read_wallet().await.tx_graph().get_tx(txid).is_some();
        if tracked {
            let history = wallet_history(engine, &HashSet::from([txid])).await;
            if let Some(row) = history.iter().find(|r| r.txid == txid) {
                known = known.combine(row.observation);
                replacements.merge(&row.replacements);
            }
        }
    }
    let mut valid_parents = HashMap::new();
    for (op, value) in &mut inputs {
        if value.is_none()
            && let Some(parent) = parents.get(&op.txid)
            && *valid_parents
                .entry(op.txid)
                .or_insert_with(|| parent.compute_txid() == op.txid)
        {
            *value = parent.output.get(op.vout as usize).cloned();
        }
    }

    let mut scripts: HashMap<ScriptBuf, Ownership> = tx
        .output
        .iter()
        .chain(inputs.values().flatten())
        .map(|o| (o.script_pubkey.clone(), Ownership::default()))
        .collect();
    for engine in &engines {
        let id = engine.id();
        let mut pending = scripts.iter_mut().peekable();
        while pending.peek().is_some() {
            let wallet = engine.read_wallet().await;
            for (script, ownership) in pending.by_ref().take(PAGE) {
                if let Some((branch, _)) = wallet.derivation_of_spk(script.clone()) {
                    ownership.keys.insert(id.clone(), branch);
                }
            }
            drop(wallet);
            tokio::task::yield_now().await;
        }
    }

    let address = |out: &TxOut| {
        Address::from_script(&out.script_pubkey, state.network_kind)
            .ok()
            .map(|a| a.to_string())
    };
    let vin: Vec<_> = tx.input.iter().map(|i| {
        let op = i.previous_output;
        let prev = inputs.get(&op).and_then(Option::as_ref);
        let mut row = json!({"txid":(!op.is_null()).then_some(op.txid), "vout":(!op.is_null()).then_some(op.vout),
            "coinbase":tx.is_coinbase(), "address":prev.and_then(address), "value_sat":prev.map(|o|o.value.to_sat()), "wallet":null});
        if let Some(out) = prev { scripts[&out.script_pubkey].write(&mut row); }
        row
    }).collect();
    let vout: Vec<_> = tx
        .output
        .iter()
        .enumerate()
        .map(|(n, out)| {
            let addr = address(out);
            let owner = &scripts[&out.script_pubkey];
            let role = owner.role(addr.is_some() && !engines.is_empty());
            let mut row = json!({"n":n,"address":addr,"value_sat":out.value.to_sat(),"role":role});
            owner.write(&mut row);
            row
        })
        .collect();
    // Duplicate or coinbase inputs cannot establish a miner fee from prevouts.
    let fee_sat = if inputs.len() == tx.input.len() && !inputs.is_empty() && !tx.output.is_empty() {
        sum_amounts(
            inputs
                .values()
                .map(|o| o.as_ref().map(|prev| prev.value.to_sat())),
        )
        .zip(sum_amounts(
            tx.output.iter().map(|o| Some(o.value.to_sat())),
        ))
        .and_then(|(incoming, outgoing)| incoming.checked_sub(outgoing))
    } else {
        None
    };
    let mut result = json!({"txid":txid, "network":state.network, "vsize":tx.vsize(),
        "fee_sat":fee_sat, "fee_rate_sat_vb":fee_sat.map(|f| f as f64 / tx.vsize() as f64), "vin":vin, "vout":vout});
    let observed = known.checked(state).await;
    observed.write(&mut result);
    result["replaced_by"] = if matches!(observed, Observation::Replaced(_)) {
        json!(replacements.replaced_by)
    } else {
        json!([])
    };
    result["replaces"] = if matches!(
        observed,
        Observation::Confirmed { .. } | Observation::Unconfirmed(_)
    ) {
        json!(replacements.replaces)
    } else {
        json!([])
    };
    if state.locked() { Value::Null } else { result }
}

pub async fn wallet_tx(state: &AppState, txid: Txid) -> Option<Arc<Transaction>> {
    if state.locked() {
        return None;
    }
    let engines = state.engines.read().await.clone();
    for engine in engines {
        let Some(tx) = engine.read_wallet().await.tx_graph().get_tx(txid) else {
            continue;
        };
        let points: Vec<_> = tx
            .input
            .iter()
            .map(|i| i.previous_output)
            .chain((0..tx.output.len()).map(|n| OutPoint::new(txid, n as u32)))
            .collect();
        for page in points.chunks(PAGE) {
            let wallet = engine.read_wallet().await;
            if page
                .iter()
                .any(|&op| wallet.spk_index().txout(op).is_some())
                && !state.locked()
            {
                return Some(tx);
            }
            drop(wallet);
            tokio::task::yield_now().await;
        }
    }
    None
}

#[derive(Clone, Default)]
struct Replacements {
    replaces: BTreeSet<Txid>,
    replaced_by: BTreeSet<Txid>,
}

impl Replacements {
    fn merge(&mut self, other: &Self) {
        self.replaces.extend(&other.replaces);
        self.replaced_by.extend(&other.replaced_by);
    }
}

#[derive(Clone)]
pub(crate) struct Recent {
    txid: Txid,
    observation: Observation,
    replacements: Replacements,
    spent: BTreeMap<OutPoint, u64>,
    received: BTreeMap<OutPoint, u64>,
    input_count: usize,
    output_count: usize,
    wallets: BTreeSet<String>,
}

impl Recent {
    fn from_coins(
        coins: &HashMap<OutPoint, u64>,
        id: &str,
        txid: Txid,
        tx: &Transaction,
        observation: Observation,
    ) -> Self {
        let spent = tx
            .input
            .iter()
            .filter_map(|i| Some((i.previous_output, *coins.get(&i.previous_output)?)))
            .collect();
        let received = tx
            .output
            .iter()
            .enumerate()
            .filter_map(|(n, _)| {
                let op = OutPoint::new(txid, n as u32);
                Some((op, *coins.get(&op)?))
            })
            .collect();
        Self {
            txid,
            observation,
            replacements: Replacements::default(),
            spent,
            received,
            input_count: tx.input.len(),
            output_count: tx.output.len(),
            wallets: BTreeSet::from([id.to_owned()]),
        }
    }

    fn merge(&mut self, other: &Self) {
        self.spent.extend(&other.spent);
        self.received.extend(&other.received);
        self.wallets.extend(other.wallets.iter().cloned());
        self.replacements.merge(&other.replacements);
        self.observation = self.observation.combine(other.observation);
    }

    async fn json(self, state: &AppState) -> Value {
        let spent = sum_amounts(self.spent.values().copied().map(Some));
        let received = sum_amounts(self.received.values().copied().map(Some));
        let net_sat = received.zip(spent).map(|(r, s)| r as i64 - s as i64);
        let direction = match net_sat {
            Some(_)
                if !self.spent.is_empty()
                    && self.spent.len() == self.input_count
                    && self.received.len() == self.output_count =>
            {
                "self"
            }
            Some(n) if n < 0 => "sent",
            Some(n) if n > 0 => "received",
            _ => "unknown",
        };
        let mut result = json!({"txid":self.txid, "net_sat":net_sat, "direction":direction,"wallets":self.wallets});
        self.observation.checked(state).await.write(&mut result);
        result
    }
}

/// Data needed for the canonical wallet history. The live wallet supplies
/// shared transaction references and indexed lookups. The private copy is
/// temporary and discarded after the worker produces its bounded result.
struct HistoryView {
    tip: CheckPoint,
    coins: HashMap<OutPoint, u64>,
    relevant: HashSet<Txid>,
    update: TxUpdate<ConfirmationBlockTime>,
}

impl HistoryView {
    async fn capture(engine: &Engine, revision: u64) -> Option<Self> {
        use std::ops::Bound::{Excluded, Unbounded};

        let tip = engine.read_wallet().await.latest_checkpoint();
        let mut coins = HashMap::new();
        let mut relevant = HashSet::new();
        let mut cursor = None;
        loop {
            let wallet = engine.read_wallet().await;
            if engine.wallet_revision() != revision {
                return None;
            }
            let index = wallet.spk_index();
            let page: Vec<_> = index
                .outpoints()
                .range((cursor.map_or(Unbounded, Excluded), Unbounded))
                .take(PAGE)
                .filter_map(|&item| {
                    let op = item.1;
                    let value = index.txout(op)?.1.value.to_sat();
                    let spenders: Vec<_> =
                        wallet.tx_graph().outspends(op).iter().copied().collect();
                    Some((item, value, spenders))
                })
                .collect();
            drop(wallet);
            if page.is_empty() {
                break;
            }
            for (item, value, spenders) in page {
                cursor = Some(item);
                coins.insert(item.1, value);
                relevant.insert(item.1.txid);
                relevant.extend(spenders);
            }
            tokio::task::yield_now().await;
        }
        // BDK's canonicalization also considers conflicting spends and the
        // ancestors or descendants that can anchor or replace a tracked tx.
        let mut pending: Vec<_> = relevant.iter().copied().collect();
        let mut queued = relevant.clone();
        let mut update = TxUpdate::default();
        while !pending.is_empty() {
            let batch = pending.split_off(pending.len().saturating_sub(PAGE));
            let mut inspect = Vec::new();
            {
                let wallet = engine.read_wallet().await;
                if engine.wallet_revision() != revision {
                    return None;
                }
                let graph = wallet.tx_graph();
                for id in batch {
                    let Some(node) = graph.get_tx_node(id) else {
                        continue;
                    };
                    inspect.push((
                        id,
                        node.tx,
                        node.anchors.clone(),
                        node.first_seen,
                        node.last_seen,
                        graph.get_last_evicted(id),
                    ));
                }
            }
            for (id, tx, anchors, first_seen, last_seen, last_evicted) in inspect {
                update.anchors.extend(anchors.into_iter().map(|a| (a, id)));
                update
                    .seen_ats
                    .extend(first_seen.into_iter().chain(last_seen).map(|t| (id, t)));
                if let Some(t) = last_evicted {
                    update.evicted_ats.insert((id, t));
                }
                let points: Vec<_> = tx
                    .input
                    .iter()
                    .map(|i| i.previous_output)
                    .chain((0..tx.output.len()).map(|n| OutPoint::new(id, n as u32)))
                    .filter(|op| !op.is_null())
                    .collect();
                for page in points.chunks(PAGE) {
                    let wallet = engine.read_wallet().await;
                    if engine.wallet_revision() != revision {
                        return None;
                    }
                    let graph = wallet.tx_graph();
                    let mut related = Vec::new();
                    for &op in page {
                        related.push(op.txid);
                        related.extend(graph.outspends(op).iter().copied());
                    }
                    drop(wallet);
                    for other in related {
                        if queued.insert(other) {
                            pending.push(other);
                        }
                    }
                    tokio::task::yield_now().await;
                }
                update.txs.push(tx);
            }
        }
        Some(Self {
            tip,
            coins,
            relevant,
            update,
        })
    }

    fn summarize(self, id: &str, extra: &HashSet<Txid>) -> Vec<Recent> {
        let tip = self.tip.height();
        let Ok(chain) = LocalChain::from_tip(self.tip) else {
            return Vec::new();
        };
        let mut graph = TxGraph::default();
        let _ = graph.apply_update(self.update);
        let mut canonical = HashMap::new();
        let mut latest = BTreeMap::new();
        let mut requested = HashMap::new();
        let mut retain = |id: Txid, tx: Arc<Transaction>, obs: Observation| {
            if let Some(time) = obs.time() {
                if extra.contains(&id) {
                    requested.insert(id, (tx.clone(), obs));
                }
                latest.insert((time, id), (tx, obs));
                if latest.len() > MAX_EVENTS {
                    latest.pop_first();
                }
            }
        };
        for t in graph.list_canonical_txs(&chain, chain.tip().block_id(), Default::default()) {
            let observed = Observation::from_position(&t.chain_position, tip);
            canonical.insert(t.tx_node.txid, observed);
            if self.relevant.contains(&t.tx_node.txid) {
                retain(t.tx_node.txid, t.tx_node.tx, observed);
            }
        }
        let mut links = HashMap::<Txid, Replacements>::new();
        for t in graph.full_txs() {
            let Some(seen) = t.last_seen else { continue };
            if !self.relevant.contains(&t.txid) || canonical.contains_key(&t.txid) {
                continue;
            }
            // A direct replacement consumes an identical outpoint. A child removed
            // because its parent lost a conflict is not a fee replacement for the child.
            let mut direct = false;
            for (vin, winner) in graph.direct_conflicts(&t.tx) {
                if t.tx.input[vin].previous_output.is_null()
                    || !matches!(
                        canonical.get(&winner),
                        Some(Observation::Confirmed { .. } | Observation::Unconfirmed(_))
                    )
                {
                    continue;
                }
                direct = true;
                if self.relevant.contains(&winner) {
                    links.entry(t.txid).or_default().replaced_by.insert(winner);
                    links.entry(winner).or_default().replaces.insert(t.txid);
                }
            }
            if direct || !replaced_by(&graph, &t.tx, &canonical).is_empty() {
                retain(t.txid, t.tx, Observation::Replaced(seen));
            }
        }
        for ((_, id), row) in latest {
            requested.insert(id, row);
        }
        requested
            .into_iter()
            .map(|(txid, (tx, obs))| {
                let mut row = Recent::from_coins(&self.coins, id, txid, &tx, obs);
                if let Some(relations) = links.remove(&txid) {
                    row.replacements = relations;
                }
                row
            })
            .collect()
    }
}

pub(crate) struct HistoryCache {
    revision: u64,
    extra: HashSet<Txid>,
    rows: Arc<Vec<Recent>>,
}

async fn wallet_history(engine: &Engine, extra: &HashSet<Txid>) -> Arc<Vec<Recent>> {
    // This lock belongs solely to readers of Activity. Sending and scanning do
    // not acquire it. Cancelled reads leave the last complete cache intact.
    let mut cache = engine.activity_recent.lock().await;
    for _ in 0..2 {
        let revision = engine.wallet_revision();
        if let Some(saved) = &mut *cache
            && saved.revision == revision
        {
            let missing: Vec<Txid> = extra
                .iter()
                .copied()
                .filter(|id| !saved.extra.contains(id) && !saved.rows.iter().any(|r| r.txid == *id))
                .collect();
            let mut needs_history = false;
            for page in missing.chunks(PAGE) {
                let wallet = engine.read_wallet().await;
                if page
                    .iter()
                    .any(|&id| wallet.tx_graph().get_tx(id).is_some())
                {
                    needs_history = true;
                    break;
                }
            }
            if !needs_history && engine.wallet_revision() == revision {
                // An unrelated submission can appear in the bounded session log
                // without changing this wallet. No canonical history pass is needed.
                saved.extra.clone_from(extra);
                return saved.rows.clone();
            }
        }
        let Some(view) = HistoryView::capture(engine, revision).await else {
            continue;
        };
        let id = engine.id();
        let ids = extra.clone();
        let rows = tokio::task::spawn_blocking(move || view.summarize(&id, &ids)).await;
        if let Ok(rows) = rows
            && engine.wallet_revision() == revision
        {
            let rows = Arc::new(rows);
            *cache = Some(HistoryCache {
                revision,
                extra: extra.clone(),
                rows: rows.clone(),
            });
            return rows;
        }
    }
    Arc::default()
}

pub async fn recent(state: &AppState, limit: usize, extra: &HashSet<Txid>) -> Vec<Value> {
    if state.locked() || (limit == 0 && extra.is_empty()) {
        return Vec::new();
    }
    let engines = state.engines.read().await.clone();
    let mut merged: HashMap<Txid, Recent> = HashMap::new();
    for engine in engines {
        let history = wallet_history(&engine, extra).await;
        for row in history.iter() {
            merged
                .entry(row.txid)
                .and_modify(|r| r.merge(row))
                .or_insert_with(|| row.clone());
        }
    }
    let mut latest = merged.into_values().collect::<Vec<_>>();
    latest.sort_unstable_by_key(|r| std::cmp::Reverse((r.observation.time(), r.txid)));
    let mut result = Vec::new();
    for (rank, row) in latest.into_iter().enumerate() {
        if rank < limit.min(MAX_EVENTS) || extra.contains(&row.txid) {
            result.push(row.json(state).await);
        }
    }
    if state.locked() { Vec::new() } else { result }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::rbf_support;
    use bdk_wallet::bitcoin::{TxIn, absolute, transaction};

    fn empty_state() -> AppState {
        AppState::new("regtest", "test", "test", vec![], None, None, None)
    }

    #[tokio::test]
    async fn resolves_watch_only_inputs_confirmations_and_actual_change() {
        let state = empty_state();
        let engine = Arc::new(rbf_support::engine());
        state.engines.write().await.push(engine.clone());
        let prev = rbf_support::fund(&engine, 7).await;
        let tx = rbf_support::spend(&engine, prev, 1_000).await;
        engine.track_unconfirmed(tx.clone()).await;
        let d = detail(&state, &tx, &HashMap::new()).await;
        assert_eq!(d["status"], "unconfirmed");
        assert_eq!(d["confirmations"], 0);
        assert_eq!(d["fee_sat"], 1000);
        assert_eq!(d["fee_rate_sat_vb"], json!(1000. / tx.vsize() as f64));
        assert_eq!(d["vin"][0]["value_sat"], 50_000);
        assert_eq!(d["vin"][0]["wallet"], engine.id());
        assert_eq!(d["vout"][0]["role"], "external");
        assert_eq!(d["vout"][1]["role"], "change");
        assert_eq!(d["vout"][1]["wallet"], engine.id());
        let incoming = wallet_tx(&state, prev.txid).await.unwrap();
        let received = detail(&state, &incoming, &HashMap::new()).await;
        assert_eq!(received["status"], "confirmed");
        assert_eq!(received["height"], 7);
        assert_eq!(received["vout"][0]["role"], "receive");
        assert!(received["fee_sat"].is_null());
        assert!(received["vin"][0]["txid"].is_null());
    }

    fn make_tx(inputs: &[OutPoint], value: u64) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: inputs
                .iter()
                .map(|op| TxIn {
                    previous_output: *op,
                    ..Default::default()
                })
                .collect(),
            output: vec![TxOut {
                script_pubkey: ScriptBuf::from_bytes(vec![0x6a]),
                value: Amount::from_sat(value),
            }],
        }
    }

    #[tokio::test]
    async fn incomplete_invalid_duplicate_and_nonstandard_outputs_never_invent_fees() {
        let state = empty_state();
        let previous = Arc::new(make_tx(&[OutPoint::null()], 80));
        let parent = previous.compute_txid();
        let op = OutPoint::new(parent, 0);
        let parents = HashMap::from([(parent, previous)]);
        let valid = detail(&state, &make_tx(&[op], 53), &parents).await;
        assert_eq!(valid["fee_sat"], 27);
        assert!(valid["vin"][0]["address"].is_null());
        assert_eq!(valid["vin"][0]["value_sat"], 80);
        assert_eq!(valid["vout"][0]["role"], "unknown");
        assert_eq!(valid["status"], "unknown");
        for tx in [
            make_tx(&[op], 81),
            make_tx(&[op, op], 5),
            make_tx(&[OutPoint::new(parent, 2)], 1),
            make_tx(&[OutPoint::null()], 20),
        ] {
            let d = detail(&state, &tx, &parents).await;
            assert!(d["fee_sat"].is_null());
            assert!(d["fee_rate_sat_vb"].is_null());
        }
        let incomplete = detail(&state, &make_tx(&[op], 10), &HashMap::new()).await;
        assert!(incomplete["vin"][0]["value_sat"].is_null());
        assert!(incomplete["fee_sat"].is_null());
    }

    #[tokio::test]
    async fn journal_entry_outside_the_page_and_concurrent_wallet_write() {
        let state = empty_state();
        let engine = Arc::new(rbf_support::engine());
        state.engines.write().await.push(engine.clone());
        let script = engine
            .read_wallet()
            .await
            .peek_address(KeychainKind::External, 0)
            .script_pubkey();
        let mut ids = BTreeSet::new();
        for n in 1..=(MAX_EVENTS as u64 + 4) {
            let mut tx = make_tx(&[OutPoint::null()], n);
            tx.output[0].script_pubkey = script.clone();
            ids.insert(tx.compute_txid());
            rbf_support::confirm(&engine, &tx, 2).await;
        }
        let extras = HashSet::new();
        let mut reading = std::pin::pin!(recent(&state, MAX_EVENTS, &extras));
        // The first poll yields while the history is unfinished; a writer can
        // immediately acquire the same live BDK lock in that window.
        assert!(futures::poll!(&mut reading).is_pending());
        assert!(futures::poll!(std::pin::pin!(engine.read_wallet())).is_ready());
        let rows = reading.await;
        let oldest = *ids.first().unwrap();
        assert_eq!(rows.len(), MAX_EVENTS);
        assert!(!rows.iter().any(|r| r["txid"] == json!(oldest)));
        let extra = HashSet::from([oldest]);
        let with_old = recent(&state, MAX_EVENTS, &extra).await;
        assert_eq!(with_old.len(), MAX_EVENTS + 1);
        let row = with_old
            .iter()
            .find(|r| r["txid"] == json!(oldest))
            .unwrap();
        assert_eq!(row["status"], "confirmed");
        assert_eq!(row["direction"], "received");
        assert!(row["net_sat"].as_i64().unwrap() > 0);
        assert_eq!(recent(&state, 0, &extra).await.len(), 1);
    }

    #[tokio::test]
    async fn replacement_links_follow_current_direct_spenders_in_both_directions() {
        let state = empty_state();
        let engine = Arc::new(rbf_support::engine());
        state.engines.write().await.push(engine.clone());
        let prev = rbf_support::fund(&engine, 10).await;
        let original = rbf_support::spend(&engine, prev, 1_000).await;
        let a = original.compute_txid();
        engine.track_unconfirmed(original.clone()).await;
        let parents = HashMap::new();
        let initial = detail(&state, &original, &parents).await;
        assert_eq!(initial["replaced_by"], json!([]));
        assert_eq!(initial["replaces"], json!([]));

        let child = rbf_support::spend(&engine, OutPoint::new(a, 1), 500).await;
        engine.track_unconfirmed(child.clone()).await;
        let b_tx = rbf_support::spend(&engine, prev, 2_000).await;
        let b = b_tx.compute_txid();
        engine.track_unconfirmed(b_tx.clone()).await;
        let old = detail(&state, &original, &parents).await;
        let active = detail(&state, &b_tx, &parents).await;
        assert_eq!(old["replaced_by"], json!([b]));
        assert_eq!(old["replaces"], json!([]));
        assert_eq!(active["replaces"], json!([a]));
        assert_eq!(active["replaced_by"], json!([]));
        for id in [a, b] {
            assert_eq!(wallet_tx(&state, id).await.unwrap().compute_txid(), id);
        }
        let invalidated_child = detail(&state, &child, &parents).await;
        assert_eq!(invalidated_child["status"], "replaced");
        assert_eq!(invalidated_child["replaced_by"], json!([]));

        let c_tx = rbf_support::spend(&engine, prev, 4_000).await;
        let c = c_tx.compute_txid();
        engine.track_unconfirmed(c_tx.clone()).await;
        let replaced = [a, b].into_iter().collect::<BTreeSet<_>>();
        assert_eq!(
            detail(&state, &original, &parents).await["replaced_by"],
            json!([c])
        );
        assert_eq!(
            detail(&state, &b_tx, &parents).await["replaced_by"],
            json!([c])
        );
        assert_eq!(
            detail(&state, &c_tx, &parents).await["replaces"],
            json!(replaced)
        );

        let mined = rbf_support::block_id(11);
        let anchor = ConfirmationBlockTime {
            block_id: mined,
            confirmation_time: 10,
        };
        let cp = engine.read_wallet().await.latest_checkpoint().insert(mined);
        let mut tx_update = TxUpdate::default();
        tx_update.anchors.insert((anchor, c));
        tx_update.txs.push(Arc::new(c_tx.clone()));
        engine
            .apply_update(bdk_wallet::Update {
                tx_update,
                chain: Some(cp),
                ..Default::default()
            })
            .await
            .unwrap();
        let confirmed = detail(&state, &c_tx, &parents).await;
        assert_eq!(confirmed["status"], "confirmed");
        assert_eq!(confirmed["replaces"], json!(replaced));
        assert_eq!(
            detail(&state, &original, &parents).await["replaced_by"],
            json!([c])
        );
    }

    #[tokio::test]
    async fn recent_wallet_rows_are_distinct_across_accounts_and_reflect_replacements() {
        let state = empty_state();
        let engine = Arc::new(rbf_support::engine());
        let funded = rbf_support::fund(&engine, 10).await;
        // Several registrations may describe the same coins. Never sum the coin twice.
        let other = Arc::new(rbf_support::engine());
        assert_eq!(rbf_support::fund(&other, 10).await, funded);
        state.engines.write().await.extend([engine.clone(), other]);
        let initial = recent(&state, 20, &HashSet::new()).await;
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0]["net_sat"], 50000);
        assert_eq!(initial[0]["direction"], "received");
        let spend = rbf_support::spend(&engine, funded, 1_000).await;
        engine.track_unconfirmed(spend.clone()).await;
        let new = rbf_support::spend(&engine, funded, 2_000).await;
        engine.track_unconfirmed(new.clone()).await;
        let rows = recent(&state, 1000, &HashSet::new()).await;
        let find = |id: Txid| rows.iter().find(|r| r["txid"] == json!(id)).unwrap();
        assert_eq!(find(spend.compute_txid())["status"], "replaced");
        assert_eq!(find(new.compute_txid())["status"], "unconfirmed");
        assert_eq!(find(new.compute_txid())["direction"], "sent");
        assert_eq!(recent(&state, 1, &HashSet::new()).await.len(), 1);
        assert!(recent(&state, 0, &HashSet::new()).await.is_empty());
    }
}
