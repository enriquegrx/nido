//! Reveal only the plugin packaged at build time. Electrum owns authorization.
use super::{RpcError, error};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

static ACTIVE: Mutex<Option<PathBuf>> = Mutex::new(None);
const ZIP: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/connect.zip"));

pub(super) fn clean() {
    if let Some(path) = ACTIVE.lock().unwrap().take() {
        remove(&path);
    }
}
fn remove(path: &std::path::Path) {
    let _ = fs::remove_file(path);
    if let Some(parent) = path.parent() {
        let _ = fs::remove_dir(parent);
    }
}

pub(super) fn reveal() -> Result<(), RpcError> {
    let fail = || error("installer");
    let mut slot = ACTIVE.lock().unwrap();
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| fail())?;
    let dir = std::env::temp_dir().join(format!("nido-connect-{:032x}", u128::from_be_bytes(id)));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|_| fail())?;
    let path = dir.join("nido-connect-0.2.0.zip");
    let shown = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut file| file.write_all(ZIP))
        .and_then(|_| {
            std::process::Command::new("/usr/bin/open")
                .arg("-R")
                .arg(&path)
                .status()
        });
    if !shown.is_ok_and(|s| s.success()) {
        remove(&path);
        return Err(fail());
    }
    if let Some(old) = slot.replace(path.clone()) {
        remove(&old)
    }
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(600)).await;
        let mut slot = ACTIVE.lock().unwrap();
        if slot.as_ref() == Some(&path) {
            remove(&path);
            *slot = None;
        }
    });
    Ok(())
}
