//! Process-local startup diagnostics. Never persist wallet identifiers or amounts.
use serde_json::{Value, json};
use std::sync::Mutex;
use std::time::Instant;

static REPORT: Mutex<Option<Value>> = Mutex::new(None);
pub(crate) struct Boot {
    since: Instant,
    progress: bool,
}
impl Boot {
    pub(crate) fn new() -> Self {
        *REPORT.lock().unwrap() = Some(json!({"ms":[]}));
        Self {
            since: Instant::now(),
            progress: std::env::var_os("NIDO_STARTUP_PROGRESS").is_some(),
        }
    }
    pub(crate) fn stage(&mut self) {
        let ms = self.since.elapsed().as_millis() as u64;
        self.since = Instant::now();
        let mut r = REPORT.lock().unwrap();
        let steps = r.as_mut().unwrap()["ms"].as_array_mut().unwrap();
        steps.push(json!(ms));
        if self.progress {
            println!("NIDO_STAGE {} {ms}", steps.len());
        }
    }
}
pub(crate) fn put(field: &str, value: Value) {
    if let Some(report) = REPORT.lock().unwrap().as_mut() {
        report[field] = value;
    }
}
#[cfg(target_os = "macos")]
pub(crate) fn report() -> Value {
    REPORT.lock().unwrap().clone().unwrap_or_default()
}
