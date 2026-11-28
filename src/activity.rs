//! Read-only activity for this network and process. RPC submission never waits on
//! a UI client, a network lookup, disk I/O or transaction analysis.
use std::collections::{BTreeMap, HashMap, VecDeque};

#[path = "activity_watch.rs"]
pub(crate) mod watches;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bdk_wallet::bitcoin::{Transaction, Txid};
use serde_json::{Value, json};

use crate::{activity_detail, methods::RpcError, state::AppState};

pub const MAX_EVENTS: usize = 100;
const MAX_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy)]
pub enum Origin {
    Electrum,
    CoreRpc,
}

impl Origin {
    fn name(self) -> &'static str {
        match self {
            Self::Electrum => "electrum",
            Self::CoreRpc => "core_rpc",
        }
    }
}

#[derive(Clone, Copy)]
struct Attempt {
    id: u64,
    origin: Origin,
    time: u64,
    state: &'static str,
}

#[derive(Clone)]
struct Event {
    txid: Txid,
    tx: Arc<Transaction>,
    primary: Attempt,
    last: Attempt,
    bytes: usize,
}

struct Ticket {
    epoch: u64,
    txid: Txid,
    tx: Arc<Transaction>,
    attempt: Attempt,
    bytes: usize,
}

#[derive(Default)]
struct Journal {
    epoch: u64,
    sequence: u64,
    bytes: usize,
    events: VecDeque<Event>,
    watches: BTreeMap<Txid, watches::Watch>,
}

impl Journal {
    fn trim(&mut self) {
        while self.events.len() > MAX_EVENTS || self.bytes > MAX_BYTES {
            let old = self
                .events
                .pop_back()
                .expect("a nonempty journal exceeds its limits");
            self.bytes -= old.bytes;
        }
    }
}

#[derive(Default)]
pub struct Activity {
    journal: Mutex<Journal>,
    watch_changed: tokio::sync::Notify,
}

impl Activity {
    fn journal(&self) -> std::sync::MutexGuard<'_, Journal> {
        self.journal.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn begin(&self, tx: Arc<Transaction>, origin: Origin) -> Ticket {
        let txid = tx.compute_txid();
        let bytes = tx.total_size();
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut journal = self.journal();
        journal.sequence = journal.sequence.wrapping_add(1);
        let attempt = Attempt {
            id: journal.sequence,
            origin,
            time,
            state: "relaying",
        };
        let ticket = Ticket {
            epoch: journal.epoch,
            txid,
            tx: tx.clone(),
            attempt,
            bytes,
        };
        if bytes > MAX_BYTES {
            return ticket;
        }
        let previous = journal
            .events
            .iter()
            .position(|r| r.txid == txid)
            .and_then(|pos| journal.events.remove(pos));
        if let Some(row) = &previous {
            journal.bytes -= row.bytes;
        }
        // Keep a successful submission and its exact witness when the same txid is retried.
        let mut event = previous
            .filter(|r| r.primary.state == "relayed")
            .unwrap_or(Event {
                txid,
                tx,
                primary: attempt,
                last: attempt,
                bytes,
            });
        event.last = attempt;
        journal.bytes += event.bytes;
        journal.events.push_front(event);
        journal.trim();
        ticket
    }

    fn finish(&self, ticket: Ticket, success: bool) {
        let mut journal = self.journal();
        if journal.epoch != ticket.epoch {
            return;
        }
        let Some(event) = journal.events.iter_mut().find(|r| r.txid == ticket.txid) else {
            return;
        };
        let result = if success { "relayed" } else { "failed" };
        if event.last.id == ticket.attempt.id {
            event.last.state = result;
        }
        if event.primary.id == ticket.attempt.id {
            event.primary.state = result;
        } else if success
            && (event.primary.state != "relayed" || ticket.attempt.id > event.primary.id)
        {
            let old = event.bytes;
            event.primary = Attempt {
                state: result,
                ..ticket.attempt
            };
            event.tx = ticket.tx;
            event.bytes = ticket.bytes;
            journal.bytes = journal.bytes - old + ticket.bytes;
            journal.trim();
        }
    }

    pub fn clear(&self) {
        let mut journal = self.journal();
        journal.epoch = journal.epoch.wrapping_add(1);
        journal.events.clear();
        journal.watches.clear();
        journal.bytes = 0;
    }

    fn snapshot(&self) -> (u64, Vec<Event>) {
        let journal = self.journal();
        (journal.epoch, journal.events.iter().cloned().collect())
    }

    fn ensure_access(&self, state: &AppState, epoch: u64) -> Result<(), RpcError> {
        if state.locked() || self.journal().epoch != epoch {
            return Err(RpcError::new(-28, "Wallet activity is unavailable"));
        }
        Ok(())
    }
}

/// Both submission endpoints use the normal broadcaster. The observer records
/// only protocol, transaction and outcome. No credentials or RPC arguments are logged.
pub async fn broadcast(state: &AppState, hex: &str, origin: Origin) -> Result<Value, RpcError> {
    let tx: Transaction = bdk_wallet::bitcoin::consensus::encode::deserialize_hex(hex)
        .map_err(|e| RpcError::new(-22, format!("TX decode failed: {e}")))?;
    let tx = Arc::new(tx);
    let ticket = state.activity.begin(tx.clone(), origin);
    let result = crate::methods::broadcast_signed(state, Arc::unwrap_or_clone(tx)).await;
    state.activity.finish(ticket, result.is_ok());
    result
}

fn row(event: &Event, wallet: Option<&Value>) -> Value {
    let observed = wallet.and_then(|w| w["status"].as_str());
    let status = match observed {
        Some(status @ ("confirmed" | "replaced" | "unconfirmed")) => status,
        _ => event.primary.state,
    };
    let mut result = json!({"txid":event.txid, "origin":event.primary.origin.name(), "state":status,
        "time":event.primary.time, "confirmations":wallet.map(|w|&w["confirmations"]),
        "direction":wallet.map(|w|&w["direction"]), "net_sat":wallet.map(|w|&w["net_sat"])});
    if event.primary.id != event.last.id || (event.last.state == "failed" && status != "failed") {
        result["last_attempt"] = json!({"origin":event.last.origin.name(),"time":event.last.time,"state":event.last.state});
    }
    result
}

pub async fn list(state: &AppState) -> Result<Value, RpcError> {
    let (epoch, events) = state.activity.snapshot();
    let submitted = events.iter().map(|event| event.txid).collect();
    let mut saved: HashMap<String, Value> = activity_detail::recent(state, MAX_EVENTS, &submitted)
        .await
        .into_iter()
        .filter_map(|w| Some((w["txid"].as_str()?.to_owned(), w)))
        .collect();
    let mut rows: Vec<_> = events
        .iter()
        .map(|e| row(e, saved.remove(&e.txid.to_string()).as_ref()))
        .collect();
    rows.extend(saved.into_values().map(|w| json!({"txid":w["txid"],"origin":"wallet","state":w["status"],
        "time":w["timestamp"],"confirmations":w["confirmations"],"direction":w["direction"],"net_sat":w["net_sat"]})));
    rows.sort_by(|a, b| {
        b["time"]
            .as_u64()
            .cmp(&a["time"].as_u64())
            .then_with(|| a["txid"].as_str().cmp(&b["txid"].as_str()))
    });
    rows.truncate(MAX_EVENTS);
    state.activity.ensure_access(state, epoch)?;
    Ok(json!({"network":state.network,"events":rows}))
}

pub async fn detail(state: &AppState, params: &Value) -> Result<Value, RpcError> {
    let txid: Txid = params[0]
        .as_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| RpcError::new(-8, "Expected a transaction ID"))?;
    let (epoch, events) = state.activity.snapshot();
    let event = events.iter().find(|e| e.txid == txid);
    let tx = match event {
        Some(e) => e.tx.clone(),
        None => activity_detail::wallet_tx(state, txid)
            .await
            .ok_or_else(|| RpcError::new(-5, "Unknown wallet transaction"))?,
    };
    let parents: HashMap<_, _> = events.iter().map(|e| (e.txid, e.tx.clone())).collect();
    let mut value = activity_detail::detail(state, &tx, &parents).await;
    if let Some(event) = event {
        let fields = row(event, Some(&value));
        for key in ["origin", "state", "time", "last_attempt"] {
            value[key] = fields[key].clone();
        }
    } else {
        value["origin"] = json!("wallet");
        value["state"] = value["status"].clone();
        value["time"] = value["timestamp"].clone();
    }
    state.activity.ensure_access(state, epoch)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdk_wallet::bitcoin::{Network, blockdata::constants::genesis_block};

    #[test]
    fn overlapping_attempts_are_deduplicated_and_forgetting_discards_old_completions() {
        let tx = Arc::new(genesis_block(Network::Regtest).txdata[0].clone());
        let activity = Activity::default();
        let first = activity.begin(tx.clone(), Origin::Electrum);
        let mut variant = tx.as_ref().clone();
        variant.input[0].witness.push([42u8]);
        assert_eq!(variant.compute_txid(), tx.compute_txid());
        assert_ne!(variant.compute_wtxid(), tx.compute_wtxid());
        let second = activity.begin(Arc::new(variant), Origin::CoreRpc);
        activity.finish(first, true);
        activity.finish(second, false);
        let (_, events) = activity.snapshot();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].primary.state, "relayed");
        assert_eq!(events[0].primary.origin.name(), "electrum");
        assert_eq!(events[0].tx.compute_wtxid(), tx.compute_wtxid());
        let summary = row(&events[0], None);
        assert_eq!(summary["last_attempt"]["state"], "failed");
        assert_eq!(summary["last_attempt"]["origin"], "core_rpc");
        let stale = activity.begin(tx.clone(), Origin::CoreRpc);
        activity.clear();
        let new = activity.begin(tx, Origin::Electrum);
        activity.finish(stale, true);
        activity.finish(new, false);
        let (_, events) = activity.snapshot();
        assert_eq!(events[0].primary.state, "failed");
        assert_eq!(events[0].primary.origin.name(), "electrum");
    }
}
