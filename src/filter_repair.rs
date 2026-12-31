//! Manual repair of a damaged tail of the filter store, once an audit found the first filter
//! that does not match its header.
//!
//! Only the store's own files in `filtros/` change: wallets, accounts and the block header
//! chain are never touched. The repair
//!
//! - holds the store's switch (`running`) and stops its node first, so no download writes
//!   while it works, and starts it again afterwards unless the download is paused;
//! - refuses unless the anchor on disk is the one the store continues, the height asked for
//!   fails now and the one below it reads correctly (the kept part ends on a good filter);
//! - copies the originals (`meta.json`, `index.dat`, `headers.dat` whole and `filters.dat`
//!   from the damaged filter on) to `filtros/reparaciones/<altura>-<segundos>/`, reads the
//!   copies back and refuses if any of that fails or there is no room for it;
//! - only then cuts the store below the damaged height. The node downloads it again.
//!
//! The kept part of `filters.dat` is not rewritten, so the original files are that part plus
//! `filters.tail`. Copies are never removed here; the user deletes them when no longer needed.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Value, json};

use super::{Control, FilterStore, Phase, SharedStore, free_bytes};

/// Folder, inside the store's, that keeps the copies made before each repair.
pub(crate) const REPAIRS_DIR: &str = "reparaciones";
/// Name of the copied part of `filters.dat`, from the damaged filter to its end.
const FILTERS_TAIL: &str = "filters.tail";
/// Room left free on the disk after the copy.
const FREE_MARGIN: u64 = 64 * 1024 * 1024;

/// What a repair did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairReport {
    /// First damaged height: it and the ones above were removed.
    pub damaged: u32,
    pub start: u32,
    pub tip_before: u32,
    /// Last filter kept, none if the store was left empty above its anchor.
    pub tip_after: Option<u32>,
    pub removed: u32,
    /// Bytes copied before cutting.
    pub backup_bytes: u64,
    /// Folder of the copy.
    pub backup: PathBuf,
}

impl RepairReport {
    /// For the RPC: the copy is named by its folder only, never by its full path.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn to_json(&self) -> Value {
        let name = self
            .backup
            .file_name()
            .map(|n| n.to_string_lossy().into_owned());
        json!({"damaged":self.damaged,"start":self.start,"tip_before":self.tip_before,
            "tip_after":self.tip_after,"removed":self.removed,"backup_bytes":self.backup_bytes,
            "backup":name,"backup_dir":REPAIRS_DIR})
    }
}

impl Control {
    /// Remove the filters from `damaged` up, after copying the originals, so the node
    /// downloads them again. `damaged` is the height an audit reported as failed. Fails,
    /// changing nothing, while the store is off, when `damaged` reads correctly now, when the
    /// filter below it fails too, when the anchor on disk is missing or differs, or when the
    /// copy cannot be made and checked. The download stops during the repair and continues
    /// afterwards, unless it is paused.
    #[cfg_attr(not(test), allow(dead_code))]
    pub async fn repair_damaged_tail(&self, damaged: u32) -> Result<RepairReport> {
        let mut running = self.running.lock().await;
        let Some(run) = running.as_mut() else {
            bail!("el almacén de filtros está apagado");
        };
        // No download may write while the files are copied and cut.
        if let Some(follower) = run.follower.take() {
            follower.stop_and_wait().await;
        }
        run.progress.lock().unwrap().set(Phase::Checking, None);
        let (store, dir) = (self.store.clone(), self.dir.clone());
        let result = tokio::task::spawn_blocking(move || repair(&store, &dir, damaged))
            .await
            .map_err(|e| anyhow!("la reparación se interrumpió: {e}"))
            .and_then(|r| r);
        let tip = self
            .store
            .lock()
            .unwrap()
            .as_ref()
            .and_then(FilterStore::tip);
        let phase = if self.paused() {
            Phase::Paused
        } else {
            Phase::Checking
        };
        run.progress.lock().unwrap().set(phase, tip);
        // Whatever happened, the download goes back to what the pauses ask for.
        self.settle(run).await;
        match &result {
            Ok(r) => tracing::info!(target: crate::logs::SAFE,
                "almacén de filtros reparado: quito {} filtros desde la altura {}, copia en {}/{}",
                r.removed, r.damaged, REPAIRS_DIR,
                r.backup.file_name().map(|n| n.to_string_lossy()).unwrap_or_default()),
            Err(e) => tracing::warn!(target: crate::logs::SAFE,
                "almacén de filtros: reparación rechazada en la altura {damaged}: {e}"),
        }
        result
    }
}

/// Check, copy and cut, with the store locked; see `Control::repair_damaged_tail`.
fn repair(store: &SharedStore, dir: &Path, damaged: u32) -> Result<RepairReport> {
    let mut guard = store.lock().unwrap();
    let Some(s) = guard.as_mut() else {
        bail!("el almacén de filtros está vacío: no hay nada que reparar");
    };
    match FilterStore::metadata(dir) {
        Ok(Some((start, anchor))) if start == s.start && anchor == s.anchor => {}
        Ok(_) => bail!("sin ancla válida en disco: no reparo"),
        Err(e) => bail!("sin ancla legible ({e}): no reparo"),
    }
    let Some(tip) = s.tip() else {
        bail!("el almacén de filtros está vacío: no hay nada que reparar");
    };
    if damaged < s.start || damaged > tip {
        bail!(
            "la altura {damaged} está fuera del almacén ({}..={tip})",
            s.start
        );
    }
    if s.read(damaged).is_ok() {
        bail!("el filtro de la altura {damaged} está bien: vuelve a auditar antes de reparar");
    }
    if damaged > s.start && s.read(damaged - 1).is_err() {
        bail!(
            "el filtro de la altura {} también falla: vuelve a auditar antes de reparar",
            damaged - 1
        );
    }
    let keep = damaged - s.start;
    let offset = if keep == 0 { 0 } else { s.end_of(keep - 1)? };
    if offset > s.filters_len {
        bail!("índice dañado bajo la altura {damaged}: no reparo");
    }
    s.sync()?;
    let manifest = json!({"version":1,"start":s.start,"anchor":s.anchor.to_string(),
        "damaged":damaged,"tip":tip,"filters_offset":offset,"filters_len":s.filters_len});
    let (backup, backup_bytes) = copy_originals(dir, damaged, offset, &manifest)?;
    s.truncate(damaged)?;
    s.sync()?;
    Ok(RepairReport {
        damaged,
        start: s.start,
        tip_before: tip,
        tip_after: s.tip(),
        removed: tip - damaged + 1,
        backup_bytes,
        backup,
    })
}

/// Copy the originals a repair changes into a new folder, check the copies and return it with
/// the bytes copied. A failed copy is removed and nothing else changes.
fn copy_originals(
    dir: &Path,
    damaged: u32,
    offset: u64,
    manifest: &Value,
) -> Result<(PathBuf, u64)> {
    let len = |name: &str| -> Result<u64> {
        Ok(std::fs::metadata(dir.join(name))
            .with_context(|| format!("no se pudo leer {name}"))?
            .len())
    };
    let tail = len("filters.dat")?
        .checked_sub(offset)
        .ok_or_else(|| anyhow!("filters.dat es más corto que su índice"))?;
    let needed = tail + len("index.dat")? + len("headers.dat")? + len("meta.json")?;
    if let Some(free) = free_bytes(dir)
        && free < needed.saturating_add(FREE_MARGIN)
    {
        bail!("sin espacio para copiar {needed} bytes antes de reparar: no reparo");
    }
    let root = dir.join(REPAIRS_DIR);
    std::fs::create_dir_all(&root).context("no se pudo crear la carpeta de copias: no reparo")?;
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let target = root.join(format!("{damaged}-{secs}"));
    // `create_dir` fails if it exists: a copy is never overwritten.
    std::fs::create_dir(&target).context("no se pudo crear la copia: no reparo")?;
    let copied = (|| -> Result<u64> {
        let mut total = 0;
        for name in ["meta.json", "index.dat", "headers.dat"] {
            total += copy_range(&dir.join(name), &target.join(name), 0)?;
        }
        total += copy_range(&dir.join("filters.dat"), &target.join(FILTERS_TAIL), offset)?;
        // Last: a manifest means the copy is complete.
        let mut m = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(target.join("manifest.json"))?;
        m.write_all(manifest.to_string().as_bytes())?;
        m.sync_all()?;
        Ok(total)
    })();
    match copied {
        Ok(total) => Ok((target, total)),
        Err(e) => {
            let _ = std::fs::remove_dir_all(&target);
            Err(e.context("no se pudo copiar los originales: no reparo"))
        }
    }
}

/// Copy `src` from `from` to its end into a new `dst`, flush it and read both back to
/// compare them.
fn copy_range(src: &Path, dst: &Path, from: u64) -> Result<u64> {
    let mut input = File::open(src)?;
    let expected = input
        .metadata()?
        .len()
        .checked_sub(from)
        .ok_or_else(|| anyhow!("archivo más corto de lo esperado"))?;
    input.seek(SeekFrom::Start(from))?;
    let mut output = OpenOptions::new().write(true).create_new(true).open(dst)?;
    let copied = std::io::copy(&mut (&mut input).take(expected), &mut output)?;
    output.sync_all()?;
    drop(output);
    if copied != expected {
        bail!("copia incompleta");
    }
    let mut back = File::open(dst)?;
    if back.metadata()?.len() != expected {
        bail!("copia incompleta");
    }
    input.seek(SeekFrom::Start(from))?;
    let (mut a, mut b) = (vec![0u8; 1 << 20], vec![0u8; 1 << 20]);
    let mut left = expected;
    while left > 0 {
        let n = left.min(a.len() as u64) as usize;
        input.read_exact(&mut a[..n])?;
        back.read_exact(&mut b[..n])?;
        if a[..n] != b[..n] {
            bail!("la copia no coincide con el original");
        }
        left -= n as u64;
    }
    Ok(expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter_store::meta_json;
    use crate::header_store::write_at;
    use crate::scanner::NodeConfig;
    use bdk_wallet::bitcoin::Network;
    use bdk_wallet::bitcoin::bip158::FilterHeader;
    use bdk_wallet::bitcoin::hashes::Hash;
    use std::sync::Arc;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nido-reparar-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn filter(n: u8) -> Vec<u8> {
        vec![n; 10 + n as usize]
    }

    fn anchor() -> FilterHeader {
        FilterHeader::from_byte_array([7; 32])
    }

    fn control(data_dir: &Path) -> Arc<Control> {
        let book = Arc::new(crate::peer_book::PeerBook::open(None, vec![]));
        let config = NodeConfig::new(Network::Regtest, book, None, None, None);
        Control::new(data_dir, config)
    }

    /// Switch the store at `<d>/filtros` on from 5 with filters 5..=9, the one at 7 damaged.
    async fn damaged(d: &Path) -> Arc<Control> {
        let c = control(d);
        c.enable(5).await.unwrap();
        let mut s = FilterStore::open(&d.join("filtros"), 5, anchor()).unwrap();
        for h in 5..10 {
            s.append(h, &filter(h as u8)).unwrap();
        }
        let begin = s.end_of(1).unwrap();
        write_at(&s.filters, &[0xff], begin + 1).unwrap();
        assert!(s.read(7).is_err() && s.read(6).is_ok());
        *c.store().lock().unwrap() = Some(s);
        c
    }

    fn data(d: &Path) -> [Vec<u8>; 3] {
        ["filters.dat", "index.dat", "headers.dat"]
            .map(|n| std::fs::read(d.join("filtros").join(n)).unwrap())
    }

    async fn follows(c: &Control) -> bool {
        c.running.lock().await.as_ref().unwrap().follower.is_some()
    }

    #[tokio::test]
    async fn a_damaged_tail_is_copied_then_cut_and_downloaded_again() {
        let d = dir("ok");
        let c = damaged(&d).await;
        let before = data(&d);
        let meta = std::fs::read(d.join("filtros/meta.json")).unwrap();
        let offset = c
            .store()
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .end_of(1)
            .unwrap();

        let r = c.repair_damaged_tail(7).await.unwrap();
        assert_eq!(
            (r.damaged, r.tip_before, r.tip_after, r.removed),
            (7, 9, Some(6), 3)
        );
        // The download continues after the repair.
        assert!(follows(&c).await);
        {
            let guard = c.store();
            let guard = guard.lock().unwrap();
            let s = guard.as_ref().unwrap();
            assert_eq!(
                (s.read(5).unwrap(), s.read(6).unwrap()),
                (filter(5), filter(6))
            );
            assert_eq!(s.next_height(), 7);
        }
        // The originals are in the copy: the kept part plus the tail rebuild filters.dat.
        let b = &r.backup;
        assert!(b.starts_with(d.join("filtros").join(REPAIRS_DIR)));
        assert_eq!(std::fs::read(b.join("meta.json")).unwrap(), meta);
        assert_eq!(std::fs::read(b.join("index.dat")).unwrap(), before[1]);
        assert_eq!(std::fs::read(b.join("headers.dat")).unwrap(), before[2]);
        assert_eq!(
            std::fs::read(b.join(FILTERS_TAIL)).unwrap(),
            before[0][offset as usize..]
        );
        assert!(b.join("manifest.json").exists());
        assert_eq!(
            r.to_json()["backup"],
            json!(b.file_name().unwrap().to_str().unwrap())
        );
        // The anchor was not touched, and a second repair has nothing to do.
        assert_eq!(std::fs::read(d.join("filtros/meta.json")).unwrap(), meta);
        assert!(c.repair_damaged_tail(7).await.is_err());
        c.disable().await;
        assert!(b.join(FILTERS_TAIL).exists(), "copies outlive the store");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn a_repair_is_refused_without_changing_anything() {
        let d = dir("refused");
        assert!(
            control(&d).repair_damaged_tail(7).await.is_err(),
            "store off"
        );
        let c = damaged(&d).await;
        let before = data(&d);
        let meta_path = d.join("filtros/meta.json");
        let meta = std::fs::read(&meta_path).unwrap();

        // A healthy filter, or one outside the store.
        for h in [6, 8, 4, 10] {
            assert!(c.repair_damaged_tail(h).await.is_err(), "{h}");
        }
        // Without its anchor, or with another one.
        std::fs::write(
            &meta_path,
            meta_json(5, FilterHeader::from_byte_array([9; 32])),
        )
        .unwrap();
        let err = c.repair_damaged_tail(7).await.unwrap_err().to_string();
        assert!(err.contains("ancla"), "{err}");
        std::fs::remove_file(&meta_path).unwrap();
        assert!(c.repair_damaged_tail(7).await.is_err());
        std::fs::write(&meta_path, &meta).unwrap();
        // Without a copy.
        std::fs::write(d.join("filtros").join(REPAIRS_DIR), b"").unwrap();
        let err = c.repair_damaged_tail(7).await.unwrap_err().to_string();
        assert!(err.contains("copia"), "{err}");
        assert_eq!(data(&d), before);
        assert_eq!(c.store().lock().unwrap().as_ref().unwrap().tip(), Some(9));
        // A refused repair restarts the download too.
        assert!(follows(&c).await);

        // Paused, the repair works and the download stays paused.
        std::fs::remove_file(d.join("filtros").join(REPAIRS_DIR)).unwrap();
        c.set_paused(true).await.unwrap();
        c.repair_damaged_tail(7).await.unwrap();
        assert!(!follows(&c).await);
        assert_eq!(c.snapshot()["progress"]["phase"], json!("paused"));
        assert_eq!(c.snapshot()["tip"], json!(6));
        c.disable().await;
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn damage_at_the_first_filter_keeps_only_the_anchor() {
        let d = dir("first");
        let c = control(&d);
        c.enable(5).await.unwrap();
        let mut s = FilterStore::open(&d.join("filtros"), 5, anchor()).unwrap();
        s.append(5, &filter(5)).unwrap();
        s.append(6, &filter(6)).unwrap();
        write_at(&s.filters, &[0xff], 0).unwrap();
        *c.store().lock().unwrap() = Some(s);
        let r = c.repair_damaged_tail(5).await.unwrap();
        assert_eq!((r.tip_after, r.removed), (None, 2));
        {
            let guard = c.store();
            let guard = guard.lock().unwrap();
            let s = guard.as_ref().unwrap();
            assert_eq!((s.next_height(), s.header(4)), (5, Some(anchor())));
        }
        c.disable().await;
        let _ = std::fs::remove_dir_all(&d);
    }
}
