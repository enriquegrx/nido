//! On-demand, watch-only portfolio from canonical local wallet graphs. Only the
//! authenticated desktop can call this module. No descriptors or addresses leave it.
use crate::{
    engine::{CombinedOutputs, Engine},
    methods::RpcError,
    state::AppState,
};
use bdk_wallet::{
    KeychainKind,
    bitcoin::{OutPoint, Txid},
    chain::ChainPosition,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    sync::{Arc, Weak},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Default, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(default, deny_unknown_fields)]
struct Profile {
    label: String,
    device: String,
    color: u8,
    icon: u8,
    notify: bool,
    minimum: u64,
}

fn invalid() -> RpcError {
    RpcError::new(-8, "portfolio_request")
}
impl Profile {
    fn parse(value: Value) -> Result<Self, RpcError> {
        let mut p: Self = serde_json::from_value(value).map_err(|_| invalid())?;
        for s in [&mut p.label, &mut p.device] {
            *s = s.trim().to_owned();
            if s.chars().count() > 40
                || s.chars().any(|c| {
                    c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
                })
            {
                return Err(invalid());
            }
        }
        if p.color >= 6 || p.icon >= 6 || p.minimum > 2_100_000_000_000_000 {
            return Err(invalid());
        }
        Ok(p)
    }

    fn load(state: &AppState, id: &str) -> Self {
        state
            .names
            .get(&format!("portfolio:{id}"))
            .and_then(|s| Self::parse(serde_json::from_str(&s).ok()?).ok())
            .unwrap_or_default()
    }
}

// One baseline per engine, discarded when removed, rescanned, or disabled.
// Only a positive net payment counts, never the change in a send.
#[derive(Default)]
pub(crate) struct Receipts(HashMap<String, Watch>);
struct Watch {
    engine: Weak<Engine>,
    minimum: u64,
    revision: u64,
    seen: HashSet<Txid>,
}
impl Watch {
    async fn observe(&mut self, engine: &Arc<Engine>, revision: u64) -> bool {
        let baseline = self.engine.ptr_eq(&Arc::downgrade(engine));
        if baseline && self.revision == revision {
            return false;
        }
        let wallet = engine.read_wallet().await;
        let mut received = false;
        for tx in wallet.transactions() {
            if !matches!(
                tx.chain_position,
                ChainPosition::Confirmed {
                    transitively: None,
                    ..
                }
            ) || !self.seen.insert(tx.tx_node.txid)
                || !baseline
            {
                continue;
            }
            let (sent, paid) = wallet.sent_and_received(&tx.tx_node.tx);
            if paid.to_sat().saturating_sub(sent.to_sat()) >= self.minimum.max(1) {
                received = true
            }
        }
        self.revision = revision;
        self.engine = Arc::downgrade(engine);
        received
    }
}
pub(crate) async fn new_receipt(state: &AppState) -> bool {
    if state.locked() {
        return false;
    }
    let engines = state.engines.read().await.clone();
    let mut previous = state.names.receipts.lock().await;
    let mut next = HashMap::new();
    let mut changed = false;
    for engine in engines {
        let id = engine.id();
        let profile = Profile::load(state, &id);
        if !profile.notify {
            continue;
        }
        let mut watch = previous
            .0
            .remove(&id)
            .filter(|old| {
                old.minimum == profile.minimum && old.engine.ptr_eq(&Arc::downgrade(&engine))
            })
            .unwrap_or_else(|| Watch {
                engine: Weak::new(),
                revision: 0,
                minimum: profile.minimum,
                seen: HashSet::new(),
            });
        if let Some(revision) = engine.electrum_revision() {
            changed |= watch.observe(&engine, revision).await;
        } else if watch.engine.upgrade().is_none() {
            continue;
        }
        next.insert(id, watch);
    }
    previous.0 = next;
    changed
}

#[derive(Default)]
struct Movement {
    anchor: Option<(u64, u32)>,
    credit: u64,
    inputs: Vec<OutPoint>,
}

#[derive(Default)]
struct Ledger {
    outputs: HashMap<OutPoint, u64>,
    transactions: HashMap<Txid, Movement>,
    balance: CombinedOutputs,
    uncertain: bool,
}

#[derive(Default, Serialize)]
struct Day {
    day: u64,
    delta: i64,
    count: u64,
    sat: i64,
}

#[derive(Default)]
struct History {
    rows: Vec<(u64, u32, Txid, i64)>,
    days: Vec<Day>,
    pending: i64,
    uncertain: bool,
}
impl Ledger {
    #[cfg(test)]
    fn observe(&mut self, wallet: &bdk_wallet::Wallet) {
        for o in wallet.list_output() {
            self.note_output(&o);
        }
        self.note_transactions(wallet);
    }

    fn note_output(&mut self, o: &bdk_wallet::LocalOutput) {
        self.balance.observe(o);
        let sat = o.txout.value.to_sat();
        if self.outputs.insert(o.outpoint, sat).is_none() {
            self.transactions.entry(o.outpoint.txid).or_default().credit += sat;
        }
    }

    fn note_transactions(&mut self, wallet: &bdk_wallet::Wallet) {
        // Resolve debits only after building the full ownership index. Thus an
        // internal transfer between accounts includes its fee exactly once.
        for tx in wallet.transactions() {
            self.balance.note_tx(&tx);
            let movement = self.transactions.entry(tx.tx_node.txid).or_default();
            if movement.inputs.is_empty() {
                movement.inputs = tx
                    .tx_node
                    .tx
                    .input
                    .iter()
                    .map(|i| i.previous_output)
                    .collect();
            }
            if let ChainPosition::Confirmed {
                anchor,
                transitively: None,
            } = tx.chain_position
            {
                let stamp = (anchor.confirmation_time, anchor.block_id.height);
                self.uncertain |= movement.anchor.is_some_and(|old| old != stamp);
                movement.anchor = Some(stamp);
            }
        }
    }

    fn finish(self) -> History {
        let mut result = History {
            uncertain: self.uncertain || self.balance.uncertain,
            ..Default::default()
        };
        let mut days = BTreeMap::<u64, Day>::new();
        let mut debited = HashSet::new();
        for (id, m) in self.transactions {
            let mut delta = m.credit as i64;
            let mut ours = m.credit > 0;
            for out in m.inputs {
                if let Some(value) = self.outputs.get(&out) {
                    ours = true;
                    if !debited.insert(out) {
                        result.uncertain = true;
                    }
                    delta -= *value as i64;
                }
            }
            if !ours {
                continue;
            }
            if let Some((at, height)) = m.anchor {
                result.rows.push((at, height, id, delta));
                let day = at / 86400;
                let entry = days.entry(day).or_default();
                entry.day = day;
                entry.delta += delta;
                entry.count += 1;
            } else {
                result.pending += delta
            }
        }
        result.rows.sort_unstable();
        let mut running = 0;
        for mut d in days.into_values() {
            running += d.delta;
            d.sat = running;
            result.days.push(d);
        }
        result.uncertain |= running + result.pending != self.balance.total() as i64;
        result
    }
}

/// Human-readable UTC, including during local daylight-saving changes.
fn utc_stamp(seconds: u64) -> io::Result<String> {
    let time: libc::time_t = seconds.try_into().map_err(|_| io::ErrorKind::InvalidData)?;
    let mut buffer = std::mem::MaybeUninit::<libc::tm>::uninit();
    // SAFETY: gmtime_r writes a caller-owned tm on success. Never read an error result.
    let tm = unsafe {
        if libc::gmtime_r(&time, buffer.as_mut_ptr()).is_null() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        buffer.assume_init()
    };
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    ))
}

// CSV and SpreadsheetML contain no user-supplied strings or formulas. Keep
// satoshi amounts above Excel's 15-digit precision limit as text in XML.
fn write_report(mut out: impl Write, history: &History, excel: bool) -> io::Result<()> {
    if excel {
        writeln!(
            out,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<?mso-application progid="Excel.Sheet"?>
<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">"#
        )?;
    }
    let columns = ["Time (UTC)", "Block height", "TXID", "Net (sat)"];
    // Multiple sheets keep each one under Excel 2003's row limit.
    for (sheet, records) in history.rows.chunks(65000).enumerate() {
        if excel {
            writeln!(
                out,
                r#"<Worksheet ss:Name="Nido {}"><Table><Column ss:Width="146"/><Column ss:Width="84"/><Column ss:Width="418"/><Column ss:Width="130"/><Row>"#,
                sheet + 1
            )?;
            for name in columns {
                write!(out, r#"<Cell><Data ss:Type="String">{name}</Data></Cell>"#)?
            }
            writeln!(out, "</Row>")?;
        } else if sheet == 0 {
            writeln!(out, "{}", columns.join(","))?
        }
        for (at, height, txid, delta) in records {
            let timestamp = utc_stamp(*at)?;
            if excel {
                let kind = if delta.unsigned_abs() >= 1_000_000_000_000_000 {
                    "String"
                } else {
                    "Number"
                };
                writeln!(
                    out,
                    r#"<Row><Cell><Data ss:Type="String">{timestamp}</Data></Cell><Cell><Data ss:Type="Number">{height}</Data></Cell><Cell><Data ss:Type="String">{txid}</Data></Cell><Cell><Data ss:Type="{kind}">{delta}</Data></Cell></Row>"#
                )?;
            } else {
                writeln!(out, "{timestamp},{height},{txid},{delta}")?
            }
        }
        if excel {
            writeln!(out, "</Table></Worksheet>")?
        }
    }
    if excel {
        writeln!(out, "</Workbook>")?
    }
    out.flush()
}
fn export(history: &History, excel: bool) -> io::Result<String> {
    let dir = crate::desktop::downloads_dir(|key| std::env::var(key).ok())
        .ok_or(io::ErrorKind::NotFound)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let filename = format!("Nido-{now}.{}", if excel { "xml" } else { "csv" });
    let dest = dir.join(&filename);
    let mut file = std::fs::File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW_ANY)
        .open(&dest)?;
    if let Err(e) =
        write_report(io::BufWriter::new(&mut file), history, excel).and_then(|_| file.sync_all())
    {
        let _ = std::fs::remove_file(dest);
        return Err(e);
    }
    Ok(filename)
}

pub(crate) async fn dispatch(
    state: &AppState,
    params: &Value,
    stale: impl Fn() -> bool,
) -> Result<Value, RpcError> {
    let check = || {
        if stale() || state.locked() {
            Err(RpcError::new(-32045, "screen_locked"))
        } else {
            Ok(())
        }
    };
    check()?;
    let op = params[0].as_str().ok_or_else(invalid)?;
    let scope = if op == "view" && params[1].is_null() {
        ""
    } else {
        params[1].as_str().ok_or_else(invalid)?
    };
    let encrypted = state.vault.as_ref().is_some_and(|v| v.session_open());
    if op == "save" {
        let profile = Profile::parse(params[2].clone())?;
        let guard = state.engines.read().await;
        check()?;
        if !state.vault.as_ref().is_some_and(|v| v.session_open())
            || !guard.iter().any(|e| e.id() == scope)
        {
            return Err(invalid());
        }
        let content = if profile == Profile::default() {
            String::new()
        } else {
            serde_json::to_string(&profile).map_err(|_| invalid())?
        };
        state
            .names
            .set_portfolio(scope, &content)
            .map_err(|_| invalid())?;
        return Ok(json!(true));
    }
    let engines = state.engines.read().await.clone();
    if !matches!(op, "view" | "csv" | "xml")
        || (!scope.is_empty() && !engines.iter().any(|e| e.id() == scope))
    {
        return Err(invalid());
    }
    let mut rows = Vec::new();
    let mut ledger = Ledger::default();
    let mut scripts = HashMap::new();
    let mut owners = HashMap::new();
    let mut duplicate = HashSet::new();
    let mut shared = HashSet::new();
    let mut tip = None;
    let mut partial = false;
    let mut revisions = Vec::new();
    for engine in &engines {
        let id = engine.id();
        let wallet = engine.read_wallet().await;
        let script = wallet
            .peek_address(KeychainKind::External, 0)
            .script_pubkey();
        if let Some(prev) = scripts.insert(script, id.clone()) {
            duplicate.insert(prev);
            duplicate.insert(id.clone());
        }
        let mut sat = 0;
        let included = scope.is_empty() || scope == id;
        for o in wallet.list_output() {
            if let Some(prev) = owners.insert(o.outpoint, rows.len()) {
                shared.insert(engines[prev].id());
                shared.insert(id.clone());
            }
            if included {
                ledger.note_output(&o);
            }
            if !o.is_spent {
                sat += o.txout.value.to_sat()
            }
        }
        let synced = engine.is_synced();
        if included {
            revisions.push((engine, engine.wallet_revision()));
            let head = wallet.latest_checkpoint().block_id();
            partial |= !synced || tip.replace(head).is_some_and(|old| old != head);
            ledger.note_transactions(&wallet);
        }
        rows.push(json!({"id":id,"sat":sat,"synced":synced,"profile":Profile::load(state,&id)}));
    }
    let sat = ledger.balance.total();
    let history = ledger.finish();
    check()?;
    let current = state.engines.read().await;
    if current.len() != engines.len()
        || !current.iter().zip(&engines).all(|(a, b)| Arc::ptr_eq(a, b))
    {
        return Err(invalid());
    }
    partial |= revisions
        .iter()
        .any(|(e, rev)| e.wallet_revision() != *rev || !e.is_synced());
    if op == "view" {
        return Ok(
            json!({"wallets":rows,"duplicate":duplicate,"shared":shared,"sat":sat,"partial":partial,"uncertain":history.uncertain,"pending":history.pending,"days":history.days,"encrypted":encrypted}),
        );
    }
    if history.rows.is_empty() || history.uncertain || partial {
        return Err(invalid());
    }
    check()?;
    export(&history, op == "xml")
        .map(|name| json!(name))
        .map_err(|_| RpcError::new(-1, "portfolio_export"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::rbf_support::{confirm, engine, fund, spend};

    fn app() -> AppState {
        AppState::new("regtest", "u", "p", vec![], None, None, None)
    }

    #[tokio::test]
    async fn two_clients_share_outputs_even_while_catching_up() {
        let s = app();
        let a = Arc::new(engine());
        let b = Arc::new(engine());
        let prev = fund(&a, 7).await;
        fund(&b, 7).await;
        s.engines.write().await.extend([a.clone(), b]);
        let p = dispatch(&s, &json!(["view", ""]), || false).await.unwrap();
        assert_eq!(p["sat"], 50000);
        assert_eq!(p["days"][0]["count"], 1);
        assert_eq!(p["days"][0]["delta"], 50000);
        assert!(p["duplicate"].as_array().unwrap().contains(&json!(a.id())));
        assert!(p["shared"].as_array().unwrap().contains(&json!(a.id())));
        let tx = spend(&a, prev, 1000).await;
        confirm(&a, &tx, 8).await;
        let p = dispatch(&s, &json!(["view"]), || false).await.unwrap();
        assert_eq!(p["sat"], 19_000);
        assert_eq!(p["days"][0]["count"], 2);
        assert_eq!(p["days"][0]["sat"], 19_000);
        assert_eq!(p["partial"], true);
        let status = crate::methods::dispatch(&s, None, "getscanstatus", &json!([]))
            .await
            .unwrap();
        assert_eq!(status[0]["combined_balance_sat"], 19_000);
        assert_eq!(status[1]["combined_overlap"], true);
        assert!(dispatch(&s, &json!(["csv", ""]), || false).await.is_err());
    }

    #[tokio::test]
    async fn replaced_sends_and_change_do_not_inflate_history_or_notify() {
        let a = Arc::new(engine());
        let mut watch = Watch {
            engine: Weak::new(),
            revision: 0,
            minimum: 50000,
            seen: HashSet::new(),
        };
        assert!(!watch.observe(&a, 0).await);
        let prev = fund(&a, 8).await;
        assert!(watch.observe(&a, 1).await);
        assert!(!watch.observe(&a, 2).await);
        let first = spend(&a, prev, 1000).await;
        let second = spend(&a, prev, 2000).await;
        a.track_unconfirmed(first).await;
        a.track_unconfirmed(second.clone()).await;
        let mut ledger = Ledger::default();
        ledger.observe(&*a.read_wallet().await);
        assert_eq!(ledger.balance.total(), 18_000);
        let history = ledger.finish();
        assert_eq!(history.rows.len(), 1);
        assert_eq!(history.pending, -32_000);
        assert!(!history.uncertain);
        watch.minimum = 0;
        confirm(&a, &second, 9).await;
        assert!(!watch.observe(&a, 3).await);
        let mut after = Ledger::default();
        after.observe(&*a.read_wallet().await);
        let confirmed = after.finish();
        assert_eq!(confirmed.rows.len(), 2);
        assert_eq!(confirmed.pending, 0);
        assert_eq!(confirmed.days[0].sat, 18_000);
        for xml in [false, true] {
            let mut out = Vec::new();
            write_report(&mut out, &confirmed, xml).unwrap();
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains("-32000"));
            assert!(text.contains("1970-01-01T00:00:00Z"));
            assert!(text.contains(&second.compute_txid().to_string()));
            assert_eq!(text.contains("</Workbook>"), xml);
            assert!(!text.contains(&a.first_address().await));
        }
    }

    #[tokio::test]
    async fn conflicting_mempools_suppress_the_combined_balance() {
        let s = app();
        let a = Arc::new(engine());
        let b = Arc::new(engine());
        let prev = fund(&a, 7).await;
        fund(&b, 7).await;
        a.track_unconfirmed(spend(&a, prev, 1000).await).await;
        b.track_unconfirmed(spend(&b, prev, 2000).await).await;
        s.engines.write().await.extend([a, b]);
        let summary = crate::methods::dispatch(&s, None, "getscanstatus", &json!([]))
            .await
            .unwrap();
        assert_eq!(summary[0]["combined_uncertain"], true);
        assert!(summary[0]["combined_balance_sat"].is_null());
        let portfolio = dispatch(&s, &json!(["view", ""]), || false).await.unwrap();
        assert_eq!(portfolio["uncertain"], true);
    }

    #[tokio::test]
    async fn moving_funds_between_accounts_only_costs_the_fee() {
        use bdk_wallet::bitcoin::{
            Amount, Network, Transaction, TxIn, TxOut, absolute, transaction,
        };
        let state = app();
        let a = Arc::new(engine());
        let b = Arc::new(
            Engine::open(
                &a.external().replace("/0/*", "/2/*"),
                &a.external().replace("/0/*", "/3/*"),
                Network::Regtest,
                bdk_kyoto::HashCheckpoint::from_genesis(Network::Regtest),
                a.ranges(),
                None,
                Arc::new(crate::engine::ScanLink::default()),
            )
            .unwrap(),
        );
        let prev = fund(&a, 7).await;
        // An already-confirmed transaction graph, not broadcast or signed.
        let recipient = b
            .read_wallet()
            .await
            .peek_address(KeychainKind::External, 0)
            .script_pubkey();
        let change = a
            .read_wallet()
            .await
            .peek_address(KeychainKind::Internal, 0)
            .script_pubkey();
        let movement = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: prev,
                ..Default::default()
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(30_000),
                    script_pubkey: recipient,
                },
                TxOut {
                    value: Amount::from_sat(19_000),
                    script_pubkey: change,
                },
            ],
        };
        confirm(&a, &movement, 8).await;
        confirm(&b, &movement, 8).await;
        // Exercise the receiving account first: no order dependency on input ownership.
        state.engines.write().await.extend([b.clone(), a.clone()]);
        let total = dispatch(&state, &json!(["view", ""]), || false)
            .await
            .unwrap();
        assert_eq!(total["sat"], 49_000);
        assert_eq!(total["days"][0]["sat"], 49_000);
        assert_eq!(total["days"][0]["count"], 2);
        assert_eq!(total["shared"], json!([]));
        assert_eq!(total["uncertain"], false);
        for (engine, amount) in [(a, 19_000), (b, 30_000)] {
            let one = dispatch(&state, &json!(["view", engine.id()]), || false)
                .await
                .unwrap();
            assert_eq!(one["sat"], amount);
            assert_eq!(one["days"][0]["sat"], amount);
        }
    }

    #[tokio::test]
    async fn no_profile_in_plaintext_or_without_session() {
        let s = app();
        let e = Arc::new(engine());
        s.engines.write().await.push(e.clone());
        let cmd = json!(["save",e.id(),{"label":"Segunda cuenta"}]);
        assert!(dispatch(&s, &cmd, || false).await.is_err());
        assert!(dispatch(&s, &json!(["view"]), || true).await.is_err());
        assert!(
            crate::methods::dispatch(&s, None, "nidoportfolio", &cmd)
                .await
                .is_err()
        );
        assert!(Profile::parse(json!({"label":"xxx\nxxx"})).is_err());
        assert!(Profile::parse(json!({"color":6})).is_err());
        assert!(Profile::parse(json!({"minimum":-1})).is_err());
        assert!(Profile::parse(json!({"unknown":1})).is_err());
        let dir = std::env::temp_dir().join(format!("nido-portfolio-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let mut s = AppState::new("regtest", "u", "p", vec![], None, Some(dir.clone()), None);
        let v = crate::vault::Vault::open(dir.clone(), vec![dir.clone()]);
        v.set_password(Some("test123"), None).unwrap();
        s.vault = Some(v);
        s.engines.write().await.push(e.clone());
        dispatch(&s, &cmd, || false).await.unwrap();
        s.names.reload();
        assert_eq!(Profile::load(&s, &e.id()).label, "Segunda cuenta");
        assert!(
            !String::from_utf8_lossy(&std::fs::read(dir.join("wallet-names.json")).unwrap())
                .contains("Segunda cuenta")
        );
        s.names.forget(&e.id()).unwrap();
        s.names.reload();
        assert_eq!(Profile::load(&s, &e.id()), Profile::default());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
