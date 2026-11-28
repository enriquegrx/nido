//! Session-only, one-shot confirmation alerts. The monitor sleeps when no payment needs
//! attention. Closing the service or forgetting a wallet clears the watches.
use super::{AppState, RpcError, activity_detail};
use bdk_wallet::bitcoin::Txid;
use serde::Serialize;
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc, time::Duration};

const MAX_WATCHES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Pending,
    Reached,
    Replaced,
}

#[derive(Clone, Serialize)]
pub(super) struct Watch {
    txid: Txid,
    target: u32,
    status: Status,
    id: u64,
}

pub fn active(state: &AppState) -> bool {
    !state.activity.journal().watches.is_empty()
}

pub fn list(state: &AppState, summary: bool) -> Value {
    let journal = state.activity.journal();
    if state.locked() {
        return json!({"network":state.network,"watches":[]});
    }
    let rows: Vec<_> = journal
        .watches
        .values()
        .map(|w| {
            if summary {
                json!({"id":w.id,"status":w.status})
            } else {
                json!(w)
            }
        })
        .collect();
    json!({"network":state.network, "watches": rows})
}

pub async fn set(state: &AppState, params: &Value) -> Result<Value, RpcError> {
    let args = params.as_array().filter(|p| p.len() == 2).ok_or_else(|| {
        RpcError::new(
            -8,
            "Expected a transaction ID and a confirmation target, or null to dismiss",
        )
    })?;
    let txid: Txid = args[0]
        .as_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| RpcError::new(-8, "Expected a transaction ID"))?;
    if args[1].is_null() {
        state.activity.journal().watches.remove(&txid);
        return Ok(list(state, false));
    }
    let target = args[1]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .filter(|&n| n > 0)
        .ok_or_else(|| RpcError::new(-8, "Expected a positive whole number of confirmations"))?;
    let (epoch, in_journal) = {
        let journal = state.activity.journal();
        (
            journal.epoch,
            journal.events.iter().any(|event| event.txid == txid),
        )
    };
    if !in_journal && activity_detail::wallet_tx(state, txid).await.is_none() {
        return Err(RpcError::new(-5, "Unknown wallet transaction"));
    }
    {
        let mut journal = state.activity.journal();
        if state.locked() || journal.epoch != epoch {
            return Err(RpcError::new(-28, "Wallet activity is unavailable"));
        }
        if journal
            .watches
            .get(&txid)
            .is_none_or(|w| w.target != target)
        {
            if journal.watches.len() >= MAX_WATCHES && !journal.watches.contains_key(&txid) {
                return Err(RpcError::new(
                    -8,
                    "Dismiss an existing confirmation alert first (maximum 32)",
                ));
            }
            journal.sequence = journal.sequence.wrapping_add(1);
            let watch = Watch {
                txid,
                target,
                status: Status::Pending,
                id: journal.sequence,
            };
            journal.watches.insert(txid, watch);
        }
    }
    state.activity.watch_changed.notify_one();
    Ok(list(state, false))
}

// Only a confirmation on the checked chain satisfies the target. A replacement ends
// the original watch with a distinct notice; its own confirmations belong to its own TXID.
async fn check(state: &AppState) -> bool {
    let pending: HashMap<_, _> = {
        let journal = state.activity.journal();
        journal
            .watches
            .values()
            .filter(|w| w.status == Status::Pending)
            .map(|w| (w.txid, w.id))
            .collect()
    };
    if pending.is_empty() || state.locked() {
        return false;
    }
    let ids = pending.keys().copied().collect();
    let rows = activity_detail::recent(state, 0, &ids).await;
    let mut journal = state.activity.journal();
    if state.locked() {
        return false;
    }
    let mut changed = false;
    for row in rows {
        let Some(txid) = row["txid"].as_str().and_then(|s| s.parse::<Txid>().ok()) else {
            continue;
        };
        let Some(w) = journal.watches.get_mut(&txid) else {
            continue;
        };
        if pending.get(&txid) != Some(&w.id) || w.status != Status::Pending {
            continue;
        }
        match row["status"].as_str() {
            Some("confirmed")
                if row["confirmations"]
                    .as_u64()
                    .is_some_and(|n| n >= u64::from(w.target)) =>
            {
                w.status = Status::Reached
            }
            Some("replaced") => w.status = Status::Replaced,
            _ => continue,
        };
        changed = true;
    }
    changed
}

pub async fn monitor(state: Arc<AppState>) {
    loop {
        let pending = state
            .activity
            .journal()
            .watches
            .values()
            .any(|w| w.status == Status::Pending);
        if !pending {
            state.activity.watch_changed.notified().await;
            continue;
        }
        if check(&state).await && state.desktop.as_ref().is_some_and(|d| d.supervised) {
            // The desktop gets only a fixed wake-up signal, never wallet details.
            println!("NIDO_CONFIRMATION_NOTICE");
        }
        tokio::select! {
            _=tokio::time::sleep(Duration::from_secs(5)) => (),
            _=state.activity.watch_changed.notified()=>(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::rbf_support;

    #[tokio::test]
    async fn watches_are_one_shot_and_wallet_deletion_clears_them() {
        let state = AppState::new("regtest", "test", "test", vec![], None, None, None);
        let engine = Arc::new(rbf_support::engine());
        state.engines.write().await.push(engine.clone());
        let deposit = rbf_support::fund(&engine, 1).await;
        let original = rbf_support::spend(&engine, deposit, 1000).await;
        let txid = original.compute_txid();
        assert!(set(&state, &json!([txid, 1])).await.is_err());
        engine.track_unconfirmed(original).await;
        for bad in [
            json!(0),
            json!(-1),
            json!(2.1),
            json!("1"),
            json!(4_294_967_296_u64),
        ] {
            assert!(set(&state, &json!([txid, bad])).await.is_err());
        }
        let first = set(&state, &json!([txid, 1])).await.unwrap();
        assert_eq!(set(&state, &json!([txid, 1])).await.unwrap(), first);
        assert!(!check(&state).await);
        engine
            .track_unconfirmed(rbf_support::spend(&engine, deposit, 2000).await)
            .await;
        assert!(check(&state).await);
        assert!(!check(&state).await);
        let minimal = list(&state, true);
        assert_eq!(minimal["watches"][0]["status"], "replaced");
        assert!(minimal["watches"][0].get("txid").is_none());
        assert!(minimal["watches"][0].get("target").is_none());
        assert_eq!(
            set(&state, &json!([txid, null])).await.unwrap()["watches"],
            json!([])
        );
        set(&state, &json!([deposit.txid, 1])).await.unwrap();
        assert!(check(&state).await);
        assert_eq!(list(&state, false)["watches"][0]["status"], "reached");
        assert!(!check(&state).await);
        state.activity.clear();
        assert!(!active(&state));
    }
}
