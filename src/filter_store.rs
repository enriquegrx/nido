//! Compact block filters and their BIP157 headers kept on disk (the optional filter store).
//!
//! A user with disk to spare keeps every filter from a starting height, so a wallet that
//! joins later finds its history in them and only downloads its blocks. Three files, one
//! entry per height from `start`:
//!
//! - `filters.dat`: the filters, one after another;
//! - `index.dat`: where each filter ends in `filters.dat` (8 bytes, little endian);
//! - `headers.dat`: the filter header of each height (32 bytes).
//!
//! `meta.json` holds `start` and the filter header below it, which anchors the chain. A
//! filter is written before its header and its index entry, and the index entry last, so an
//! interrupted write leaves an incomplete tail that `open` cuts off. Every filter read is
//! checked against its stored header, so a corrupted file is noticed instead of used.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use bdk_kyoto::HashCheckpoint;
use bdk_wallet::bitcoin::Network;
use bdk_wallet::bitcoin::bip158::{self, BlockFilter, FilterHeader};
use bdk_wallet::bitcoin::constants::genesis_block;
use bdk_wallet::bitcoin::hashes::Hash;
use bip157::Event;
use bip157::chain::BlockHeaderChanges;

use crate::header_store::{read_at, write_at};
use crate::scanner::NodeConfig;

#[path = "filter_repair.rs"]
mod repair;

const INDEX_BYTES: u64 = 8;
const HEADER_BYTES: u64 = 32;
/// Filters written between two syncs of the files to disk, and between two progress lines.
const SYNC_EVERY: u32 = 10_000;
/// Blocks dropped below a filter header that does not match the node's, to go back to a
/// height both agree on (a reorganization while Nido was off).
const MISMATCH_BACKOFF: u32 = 144;
/// Wait before starting the node again after it stopped.
const RETRY_AFTER: Duration = Duration::from_secs(10);

/// The store, once its first filter is known, shared between the node that fills it and
/// the wallets that read it.
pub type SharedStore = Arc<Mutex<Option<FilterStore>>>;

/// Name of the file, in the store's directory, that keeps the height it was switched on
/// from; there is none while it is off.
const SWITCH_FILE: &str = "desde";

/// Switches the store on and off while Nido runs. The scanner always holds its `store`,
/// empty while it is off, so turning it on needs no restart.
pub struct Control {
    dir: PathBuf,
    config: NodeConfig,
    store: SharedStore,
    running: tokio::sync::Mutex<Option<Running>>,
    /// The user paused the download for this session: the stored filters stay as they are
    /// and wallets keep reading them, but no node fills the store. Not remembered across
    /// starts. Only `set_paused` changes it, so an automatic pause never overwrites it.
    paused: AtomicBool,
    /// Why travel mode holds the download (`AutoPause as u8`, 0 for none). Written only
    /// while `running` is locked, so it and the follower change together.
    auto: AtomicU8,
}

/// Why travel mode pauses the download on its own, apart from the user's pause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutoPause {
    Battery = 1,
    Network = 2,
    Schedule = 3,
}

impl AutoPause {
    pub fn as_str(self) -> &'static str {
        match self {
            AutoPause::Battery => "battery",
            AutoPause::Network => "network",
            AutoPause::Schedule => "schedule",
        }
    }

    pub(crate) fn from_u8(n: u8) -> Option<Self> {
        match n {
            1 => Some(AutoPause::Battery),
            2 => Some(AutoPause::Network),
            3 => Some(AutoPause::Schedule),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Paused,
    WaitingHeaders,
    Peers,
    Headers,
    FilterHeaders,
    Writing,
    Checking,
    Synced,
    Retry,
}

struct Progress {
    started: Instant,
    last: Instant,
    phase: Phase,
    height: Option<u32>,
    retries: u64,
    writes: crate::traffic::Traffic,
}

impl Progress {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            started: now,
            last: now,
            phase: Phase::WaitingHeaders,
            height: None,
            retries: 0,
            writes: crate::traffic::Traffic::new(now),
        }
    }

    fn set(&mut self, phase: Phase, height: Option<u32>) {
        if self.phase != phase || self.height != height {
            self.last = Instant::now();
            self.phase = phase;
            self.height = height;
        }
    }

    fn observe(&mut self, info: &bdk_kyoto::Info) {
        use bdk_kyoto::Info;
        // The info channel can lag behind indexed filters. A late batch must
        // never turn a completed write back into an initial header download.
        match (self.phase, info) {
            (Phase::Peers | Phase::Headers, Info::NewChainHeight(h)) => {
                self.set(Phase::Headers, Some(*h))
            }
            (Phase::Peers | Phase::Headers | Phase::FilterHeaders, Info::CFHeadersAdded(h)) => {
                self.set(Phase::FilterHeaders, Some(*h))
            }
            _ => (),
        }
    }

    fn written(&mut self, height: u32, bytes: u64) {
        self.writes.add(bytes);
        self.set(Phase::Writing, Some(height));
    }

    fn report(&self) -> serde_json::Value {
        let phase = match self.phase {
            Phase::Paused => "paused",
            Phase::WaitingHeaders => "waiting_headers",
            Phase::Peers => "peers",
            Phase::Headers => "headers",
            Phase::FilterHeaders => "filter_headers",
            Phase::Writing => "writing",
            Phase::Checking => "checking",
            Phase::Synced => "synced",
            Phase::Retry => "retry",
        };
        serde_json::json!({"phase":phase,"height":self.height,"elapsed_secs":self.started.elapsed().as_secs(),
            "idle_secs":self.last.elapsed().as_secs(),"bytes_per_sec":self.writes.read().1,"retries":self.retries})
    }
}

type SharedProgress = Arc<Mutex<Progress>>;

struct Running {
    progress: SharedProgress,
    from: u32,
    /// The node that fills the store; none while paused.
    follower: Option<Follower>,
}

struct Follower {
    stop: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Control {
    /// The control of the store in `<data_dir>/filtros`, off until `enable`.
    pub fn new(data_dir: &Path, config: NodeConfig) -> Arc<Control> {
        Arc::new(Control {
            dir: data_dir.join("filtros"),
            config,
            store: Arc::new(Mutex::new(None)),
            running: tokio::sync::Mutex::new(None),
            paused: AtomicBool::new(false),
            auto: AtomicU8::new(0),
        })
    }

    /// Start the node that fills the store from `from` (or where the store got to).
    fn spawn_follower(&self, progress: &SharedProgress, from: u32) -> Follower {
        let (stop, stopped) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(follow(
            progress.clone(),
            self.config.clone(),
            self.store.clone(),
            self.dir.clone(),
            from,
            stopped,
        ));
        Follower { stop, task }
    }

    /// Whether the download is held, by the user or by travel mode.
    pub fn paused(&self) -> bool {
        self.manual_paused() || self.auto_paused().is_some()
    }

    /// Whether the user paused the download for this session.
    pub fn manual_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    /// Why travel mode holds the download, if it does.
    pub fn auto_paused(&self) -> Option<AutoPause> {
        AutoPause::from_u8(self.auto.load(Ordering::SeqCst))
    }

    /// Why the download is held: the user's pause first, then travel mode's.
    pub fn pause_reason(&self) -> Option<&'static str> {
        if self.manual_paused() {
            return Some("manual");
        }
        self.auto_paused().map(AutoPause::as_str)
    }

    /// Pause (`true`) or resume (`false`) the download for this session. Pausing stops the
    /// store's node between two filters and flushes what was written; nothing stored is
    /// removed or rewritten, and wallets keep reading it. Resuming continues from the last
    /// stored filter, unless travel mode still holds it. Fails while the store is off.
    pub async fn set_paused(&self, paused: bool) -> Result<()> {
        let mut running = self.running.lock().await;
        let Some(run) = running.as_mut() else {
            bail!("el almacén de filtros está apagado");
        };
        self.paused.store(paused, Ordering::SeqCst);
        self.settle(run).await;
        Ok(())
    }

    /// Hold (`Some`) or release (`None`) the download for travel mode. The user's pause is
    /// kept as it is: releasing resumes only if the user did not pause. Recorded while the
    /// store is off too, so switching it on honours it.
    #[cfg(any(target_os = "macos", test))]
    pub async fn set_auto_paused(&self, reason: Option<AutoPause>) {
        let code = reason.map_or(0, |r| r as u8);
        // Compared under the lock, so the last caller always wins.
        let mut running = self.running.lock().await;
        if self.auto.swap(code, Ordering::SeqCst) == code {
            return;
        }
        if let Some(run) = running.as_mut() {
            self.settle(run).await;
        }
    }

    /// Start or stop the follower to match the effective pause. Call with `running` locked.
    async fn settle(&self, run: &mut Running) {
        match (self.paused(), run.follower.take()) {
            (true, Some(follower)) => {
                follower.stop_and_wait().await;
                if let Some(s) = self.store.lock().unwrap().as_ref()
                    && let Err(e) = s.sync()
                {
                    tracing::warn!(target: crate::logs::SAFE, "almacén de filtros: no se pudo volcar a disco al pausar: {e}");
                }
                let tip = self
                    .store
                    .lock()
                    .unwrap()
                    .as_ref()
                    .and_then(FilterStore::tip);
                run.progress.lock().unwrap().set(Phase::Paused, tip);
                let reason = self.pause_reason().unwrap_or("manual");
                tracing::info!(target: crate::logs::SAFE, "descarga de filtros pausada ({reason})");
            }
            (true, None) => {}
            (false, Some(follower)) => run.follower = Some(follower),
            (false, None) => {
                run.follower = Some(self.spawn_follower(&run.progress, run.from));
                tracing::info!(target: crate::logs::SAFE, "descarga de filtros reanudada");
            }
        }
    }

    /// The height the store in `<data_dir>/filtros` was switched on from, if it is on.
    pub fn saved_from(data_dir: &Path) -> Option<u32> {
        std::fs::read_to_string(data_dir.join("filtros").join(SWITCH_FILE))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    pub fn store(&self) -> SharedStore {
        self.store.clone()
    }

    /// The height the store keeps filters from, while it is on.
    #[cfg(test)]
    pub fn from(&self) -> Option<u32> {
        self.running
            .try_lock()
            .ok()
            .and_then(|r| r.as_ref().map(|r| r.from))
    }

    pub(crate) fn snapshot(&self) -> serde_json::Value {
        use serde_json::json;
        let free = free_bytes(&self.dir);
        let pause = || (self.paused(), self.manual_paused(), self.pause_reason());
        let Ok(running) = self.running.try_lock() else {
            let (paused, manual, reason) = pause();
            return json!({"available":true,"changing":true,"paused":paused,"manual_paused":manual,
                "pause_reason":reason,"free_bytes":free});
        };
        // Both pauses change only under `running`, so they match the follower read here.
        let (paused, manual, reason) = pause();
        let Some(run) = running.as_ref() else {
            return json!({"enabled":false,"available":true,"paused":false,"manual_paused":false,
                "pause_reason":null,"free_bytes":free,"open_error":Self::saved_from(self.dir.parent().unwrap()).is_some()});
        };
        let store = self.store.lock().unwrap();
        let data = store.as_ref();
        let progress = run.progress.lock().unwrap().report();
        json!({"available":true,"enabled":true,"paused":paused,"manual_paused":manual,
            "pause_reason":reason,"free_bytes":free,"from":run.from,
            "start":data.map(FilterStore::start),"tip":data.and_then(FilterStore::tip),
            "filter_bytes":data.map_or(0,FilterStore::filter_bytes),"progress":progress})
    }

    /// Keep the filters from `from` on: open what is stored, follow the chain from there, and
    /// remember it for the next start. Switched on from another height, it starts again.
    pub async fn enable(&self, from: u32) -> Result<()> {
        let mut running = self.running.lock().await;
        if running.as_ref().is_some_and(|r| r.from == from) {
            return Ok(());
        }
        if let Some(r) = running.take() {
            r.stop_and_wait().await;
        }
        std::fs::create_dir_all(&self.dir)?;
        let store = FilterStore::open_from(&self.dir, from)?;
        std::fs::write(self.dir.join(SWITCH_FILE), from.to_string())?;
        let tip = store.as_ref().and_then(FilterStore::tip);
        *self.store.lock().unwrap() = store;
        let progress = Arc::new(Mutex::new(Progress::new()));
        // A pause asked for in this session, or by travel mode, holds until released.
        let follower = if self.paused() {
            progress.lock().unwrap().set(Phase::Paused, tip);
            None
        } else {
            Some(self.spawn_follower(&progress, from))
        };
        *running = Some(Running {
            from,
            follower,
            progress,
        });
        tracing::info!("almacén de filtros encendido desde la altura {from}");
        Ok(())
    }

    /// Stop keeping filters and delete the ones stored. The user's pause ends with them;
    /// travel mode's follows the device's conditions and stays.
    pub async fn disable(&self) {
        let mut running = self.running.lock().await;
        if let Some(r) = running.take() {
            r.stop_and_wait().await;
        }
        self.paused.store(false, Ordering::SeqCst);
        *self.store.lock().unwrap() = None;
        FilterStore::remove(&self.dir);
        let _ = std::fs::remove_file(self.dir.join(SWITCH_FILE));
        tracing::info!(target: crate::logs::SAFE, "almacén de filtros apagado y borrado");
    }
}

impl Running {
    async fn stop_and_wait(self) {
        if let Some(follower) = self.follower {
            follower.stop_and_wait().await;
        }
    }
}

impl Follower {
    async fn stop_and_wait(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

/// Bytes free for an unprivileged user on the disk that holds `dir`, or of its closest
/// existing parent while it does not exist yet. None where it cannot be asked.
pub fn free_bytes(dir: &Path) -> Option<u64> {
    let existing = dir.ancestors().find(|p| p.exists())?;
    disk_free(existing)
}

#[cfg(any(target_os = "macos", all(target_os = "linux", target_env = "gnu")))]
#[allow(clippy::unnecessary_cast)]
fn disk_free(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: statfs contains only integer fields; the path is NUL-terminated and outlives
    // the call, and `out` is a valid, writable statfs.
    let mut out = unsafe { std::mem::zeroed::<libc::statfs>() };
    if unsafe { libc::statfs(path.as_ptr(), &mut out) } != 0 {
        return None;
    }
    Some((out.f_bavail as u64).saturating_mul(out.f_bsize as u64))
}

#[cfg(not(any(target_os = "macos", all(target_os = "linux", target_env = "gnu"))))]
fn disk_free(_path: &Path) -> Option<u64> {
    None
}

pub struct FilterStore {
    dir: PathBuf,
    /// Height of the first filter.
    start: u32,
    /// Filter header of the height below `start`.
    anchor: FilterHeader,
    /// Filters stored.
    count: u32,
    filters: File,
    index: File,
    headers: File,
    /// Bytes of `filters.dat` in use.
    filters_len: u64,
    /// Header of the last filter stored, `anchor` while empty.
    last_header: FilterHeader,
}

impl FilterStore {
    /// Open the store in `dir`, or start one there whose first filter is at `start` and
    /// whose chain of headers continues `anchor`, the filter header at `start - 1`. An
    /// existing store keeps its own start; one that starts above `start` is emptied and
    /// started again lower.
    pub fn open(dir: &Path, start: u32, anchor: FilterHeader) -> Result<FilterStore> {
        std::fs::create_dir_all(dir).with_context(|| format!("no se pudo crear {dir:?}"))?;
        let meta_path = dir.join("meta.json");
        let existing = Self::metadata(dir)?;
        let (start, anchor) = match existing {
            Some((s, a)) if s <= start => (s, a),
            _ => {
                for name in ["filters.dat", "index.dat", "headers.dat"] {
                    let _ = std::fs::remove_file(dir.join(name));
                }
                std::fs::write(&meta_path, meta_json(start, anchor))?;
                (start, anchor)
            }
        };
        let file = |name: &str| -> Result<File> {
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(dir.join(name))
                .with_context(|| format!("no se pudo abrir {name} en {dir:?}"))
        };
        let (filters, index, headers) = (
            file("filters.dat")?,
            file("index.dat")?,
            file("headers.dat")?,
        );
        let mut store = FilterStore {
            dir: dir.to_path_buf(),
            start,
            anchor,
            count: 0,
            filters,
            index,
            headers,
            filters_len: 0,
            last_header: anchor,
        };
        store.recover()?;
        Ok(store)
    }

    // A read error or a missing component must never look like a new store.
    fn metadata(dir: &Path) -> Result<Option<(u32, FilterHeader)>> {
        let files = ["filters.dat", "index.dat", "headers.dat"];
        let metadata = match std::fs::read_to_string(dir.join("meta.json")) {
            Ok(raw) => Some(parse_meta(&raw).context("metadatos de filtros dañados")?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        for file in files {
            if dir.join(file).try_exists()? != metadata.is_some() {
                bail!("almacén de filtros incompleto, se conservan los archivos");
            }
        }
        Ok(metadata)
    }

    /// Open the store in `dir` if one was started there.
    pub fn open_existing(dir: &Path) -> Result<Option<FilterStore>> {
        let Some((start, anchor)) = Self::metadata(dir)? else {
            return Ok(None);
        };
        Self::open(dir, start, anchor).map(Some)
    }

    /// Delete the store in `dir`.
    pub fn remove(dir: &Path) {
        for name in ["meta.json", "filters.dat", "index.dat", "headers.dat"] {
            let _ = std::fs::remove_file(dir.join(name));
        }
    }

    /// Open the store in `dir` for filters from `from` on. A store that starts above `from`
    /// cannot fill gaps below its start: it is emptied, and the follower starts it again at
    /// `from`. Kyoto delivers no filter for genesis, so `from` 0 means height 1.
    pub fn open_from(dir: &Path, from: u32) -> Result<Option<FilterStore>> {
        let from = from.max(1);
        match Self::open_existing(dir)? {
            Some(store) if store.start > from => {
                tracing::info!(
                    "el almacén de filtros empieza en la altura {}, por encima de {from}: lo vacío y empiezo de nuevo",
                    store.start
                );
                drop(store);
                Self::remove(dir);
                Ok(None)
            }
            store => Ok(store),
        }
    }

    /// Keep the entries whose filter, header and index entry were all written, and cut the
    /// files to them.
    fn recover(&mut self) -> Result<()> {
        let indexed = (self.index.metadata()?.len() / INDEX_BYTES) as u32;
        let headed = (self.headers.metadata()?.len() / HEADER_BYTES) as u32;
        let mut count = indexed.min(headed);
        let filters_len = self.filters.metadata()?.len();
        while count > 0 && self.end_of(count - 1)? > filters_len {
            count -= 1;
        }
        self.cut(count)
    }

    pub fn start(&self) -> u32 {
        self.start
    }

    /// Height the next filter must have.
    pub fn next_height(&self) -> u32 {
        self.start + self.count
    }

    /// Height of the last filter stored.
    pub fn tip(&self) -> Option<u32> {
        (self.count > 0).then(|| self.start + self.count - 1)
    }

    /// Whether every filter from `from` to `until` (excluded) is stored.
    pub fn covers(&self, from: u32, until: u32) -> bool {
        from >= self.start && until <= self.next_height()
    }

    /// Bytes the filters take on disk.
    pub fn filter_bytes(&self) -> u64 {
        self.filters_len
    }

    /// The filter header at `height`: the anchor below the first filter, else the stored one.
    pub fn header(&self, height: u32) -> Option<FilterHeader> {
        if height.checked_add(1) == Some(self.start) {
            return Some(self.anchor);
        }
        if height < self.start || height >= self.next_height() {
            return None;
        }
        let mut buf = [0u8; HEADER_BYTES as usize];
        read_at(
            &self.headers,
            &mut buf,
            (height - self.start) as u64 * HEADER_BYTES,
        )
        .ok()?;
        Some(FilterHeader::from_byte_array(buf))
    }

    /// Store the filter of the next height and return its header.
    pub fn append(&mut self, height: u32, content: &[u8]) -> Result<FilterHeader> {
        if height != self.next_height() {
            bail!(
                "filtro de la altura {height} cuando el almacén espera la {}",
                self.next_height()
            );
        }
        let header = BlockFilter::new(content).filter_header(&self.last_header);
        write_at(&self.filters, content, self.filters_len)?;
        let end = self.filters_len + content.len() as u64;
        let at = self.count as u64;
        write_at(&self.headers, header.as_byte_array(), at * HEADER_BYTES)?;
        // Last: an index entry means the filter and its header are complete.
        write_at(&self.index, &end.to_le_bytes(), at * INDEX_BYTES)?;
        self.filters_len = end;
        self.count += 1;
        self.last_header = header;
        Ok(header)
    }

    /// Drop the filters from `height` up, e.g. those of blocks a reorganization replaced.
    pub fn truncate(&mut self, height: u32) -> Result<()> {
        if height < self.next_height() {
            self.cut(height.saturating_sub(self.start))?;
        }
        Ok(())
    }

    /// Make sure the files are on disk.
    pub fn sync(&self) -> Result<()> {
        self.filters.sync_data()?;
        self.headers.sync_data()?;
        self.index.sync_data()?;
        Ok(())
    }

    /// The filter at `height`, checked against its stored header and the one below it.
    pub fn read(&self, height: u32) -> Result<Vec<u8>> {
        if !self.covers(height, height + 1) {
            bail!("el almacén no tiene el filtro de la altura {height}");
        }
        let i = height - self.start;
        let begin = if i == 0 { 0 } else { self.end_of(i - 1)? };
        let end = self.end_of(i)?;
        // A damaged index could point anywhere: refuse it instead of allocating from it.
        if end < begin || end > self.filters_len || end - begin > 16 * 1024 * 1024 {
            bail!(
                "índice dañado en la altura {height}: almacén dañado en {:?}",
                self.dir
            );
        }
        let mut content = vec![0u8; (end - begin) as usize];
        read_at(&self.filters, &mut content, begin)?;
        let prev = match height.checked_sub(1) {
            Some(below) => self
                .header(below)
                .ok_or_else(|| anyhow!("sin cabecera bajo {height}"))?,
            None => self.anchor,
        };
        let stored = self
            .header(height)
            .ok_or_else(|| anyhow!("sin cabecera en {height}"))?;
        if BlockFilter::new(&content).filter_header(&prev) != stored {
            bail!(
                "el filtro de la altura {height} no coincide con su cabecera: almacén dañado en {:?}",
                self.dir
            );
        }
        Ok(content)
    }

    fn end_of(&self, i: u32) -> Result<u64> {
        let mut buf = [0u8; INDEX_BYTES as usize];
        read_at(&self.index, &mut buf, i as u64 * INDEX_BYTES)?;
        Ok(u64::from_le_bytes(buf))
    }

    /// Keep the first `count` entries.
    fn cut(&mut self, count: u32) -> Result<()> {
        // Everything the new end needs is read before any file changes, so a failed read
        // leaves the store as it was.
        let filters_len = if count == 0 {
            0
        } else {
            self.end_of(count - 1)?
        };
        let last_header = match count {
            0 => self.anchor,
            _ => {
                let mut buf = [0u8; HEADER_BYTES as usize];
                read_at(&self.headers, &mut buf, (count - 1) as u64 * HEADER_BYTES).map_err(
                    |e| {
                        anyhow!(
                            "no se pudo leer la cabecera {} del almacén: {e}",
                            self.start + count - 1
                        )
                    },
                )?;
                FilterHeader::from_byte_array(buf)
            }
        };
        self.index.set_len(count as u64 * INDEX_BYTES)?;
        self.headers.set_len(count as u64 * HEADER_BYTES)?;
        self.filters.set_len(filters_len)?;
        self.count = count;
        self.filters_len = filters_len;
        self.last_header = last_header;
        Ok(())
    }
}

/// Fill the store with a node of its own, from `from` (or where the store got to) up to the
/// tip, then keep following the tip. Its filter headers are checked against the node's,
/// which it checked against several peers: where the node starts, and at every tip. Ends,
/// with its node stopped, once `stop` turns true.
async fn follow(
    progress: SharedProgress,
    config: NodeConfig,
    store: SharedStore,
    dir: PathBuf,
    from: u32,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    // Kyoto delivers no filter for genesis: the first one is at height 1.
    let from = from.max(1);
    while !*stop.borrow() {
        let next = store
            .lock()
            .unwrap()
            .as_ref()
            .map_or(from, |s| s.next_height());
        if let Err(e) = follow_once(&config, &store, &dir, next, &mut stop, &progress).await {
            let mut p = progress.lock().unwrap();
            p.retries += 1;
            if p.phase != Phase::WaitingHeaders {
                p.set(Phase::Retry, None);
            }
            tracing::warn!(target: crate::logs::SAFE, "almacén de filtros: {e}; vuelvo a arrancar su nodo en {} s", RETRY_AFTER.as_secs());
        } else {
            // follow_once already consumed the stop signal. Only errors retry.
            return;
        }
        tokio::select! {
            _ = tokio::time::sleep(RETRY_AFTER) => {}
            _ = stop.changed() => return,
        }
    }
}

/// Run one node that delivers the filters from `next` on, until it stops, disagrees with
/// the store, or `stop` turns true.
async fn follow_once(
    config: &NodeConfig,
    store: &SharedStore,
    dir: &Path,
    next: u32,
    stop: &mut tokio::sync::watch::Receiver<bool>,
    progress: &SharedProgress,
) -> Result<()> {
    progress.lock().unwrap().set(Phase::WaitingHeaders, None);
    let headers = config
        .headers
        .as_ref()
        .ok_or_else(|| anyhow!("sin cadena de cabeceras"))?;
    // The node holds the filter header of every height above the one it starts at: start
    // it two below `next`, so it holds the one under `next` that the store continues. Below
    // height 2 that is genesis, whose filter header is computed here.
    let (start_at, anchor) = match next {
        0 | 1 => (0, Some(genesis_filter_header(config.network()))),
        _ => (next - 2, None),
    };
    let hash = headers
        .block_hash(start_at)
        .await
        .ok_or_else(|| anyhow!("cabeceras aún bajando"))?;
    progress.lock().unwrap().set(Phase::Peers, None);
    let started = config
        .start(HashCheckpoint::new(start_at, hash), false, false)
        .await;
    let requester = started.requester.clone();
    // Bound the observer to this attempt so a retry cannot inherit old events.
    let mut info = started.info;
    let observe = async {
        while let Some(event) = info.recv().await {
            progress.lock().unwrap().observe(&event);
            config.record_store_info(event);
        }
        std::future::pending::<()>().await;
    };
    tracing::info!(target: crate::logs::SAFE, "almacén de filtros: nodo desde la altura {next}");
    // Whatever ends the run, its node stops with it.
    let result = tokio::select! {
        _ = observe => unreachable!(),
        result = fill(store, dir, next, anchor, &started.requester, started.events,progress) => result,
        _ = stop.changed() => Ok(()),
    };
    let _ = requester.shutdown();
    result
}

/// Store the filters a node delivers from `next` on; see `follow_once`.
async fn fill(
    store: &SharedStore,
    dir: &Path,
    next: u32,
    anchor: Option<FilterHeader>,
    requester: &bdk_kyoto::Requester,
    mut events: bip157::EventReceiver,
    progress: &SharedProgress,
) -> Result<()> {
    let mut checked = false;
    loop {
        let Some(event) = events.recv().await else {
            return Err(anyhow!("el nodo se detuvo"));
        };
        match event {
            Event::IndexedFilter(filter) => {
                if !checked {
                    // The store must continue the chain of filter headers the node holds.
                    checked = true;
                    let theirs = match anchor {
                        Some(anchor) => Some(anchor),
                        None => requester.get_filter_header(next - 1).await?,
                    };
                    let Some(theirs) = theirs else {
                        break Err(anyhow!(
                            "el nodo no tiene la cabecera de filtro {}",
                            next - 1
                        ));
                    };
                    continue_chain(&mut store.lock().unwrap(), dir, next, theirs)?;
                }
                let height = filter.height();
                let mut guard = store.lock().unwrap();
                let Some(s) = guard.as_mut() else {
                    break Err(anyhow!("el almacén se cerró"));
                };
                if height < s.next_height() {
                    continue;
                }
                if height > s.next_height() {
                    break Err(anyhow!(
                        "falta el filtro {} (llegó el {height})",
                        s.next_height()
                    ));
                }
                let contents = filter.into_contents();
                crate::traffic::DOWNLOADED.add(contents.len() as u64);
                s.append(height, &contents)?;
                progress
                    .lock()
                    .unwrap()
                    .written(height, contents.len() as u64);
                if height % SYNC_EVERY == 0 {
                    s.sync()?;
                    tracing::info!(target: crate::logs::SAFE, "almacén de filtros en la altura {height}, {} MB", s.filter_bytes() / 1_000_000);
                }
            }
            Event::ChainUpdate(BlockHeaderChanges::Reorganized { reorganized, .. }) => {
                if let Some(lowest) = reorganized.iter().map(|h| h.height).min()
                    && let Some(s) = store.lock().unwrap().as_mut()
                {
                    s.truncate(lowest)?;
                    progress.lock().unwrap().set(Phase::Checking, s.tip());
                }
            }
            Event::ChainUpdate(_) => {}
            Event::FiltersSynced(update) => {
                let tip = update.tip.height;
                progress.lock().unwrap().set(Phase::Checking, Some(tip));
                let theirs = requester.get_filter_header(tip).await?;
                let mut guard = store.lock().unwrap();
                let Some(s) = guard.as_mut() else { continue };
                s.sync()?;
                if s.tip() == Some(tip) && s.header(tip) != theirs {
                    let back = tip.saturating_sub(MISMATCH_BACKOFF);
                    s.truncate(back)?;
                    break Err(anyhow!(
                        "la cabecera de filtro del tip {tip} no coincide con la del nodo; recorto a {back}"
                    ));
                }
                if s.tip() == Some(tip) && theirs.is_some() {
                    progress.lock().unwrap().set(Phase::Synced, Some(tip));
                }
                tracing::info!(target: crate::logs::SAFE, "almacén de filtros al día en la altura {tip}, {} MB", s.filter_bytes() / 1_000_000);
            }
        }
    }
}

/// Make sure the store continues `theirs`, the node's filter header at `next - 1`, opening it
/// at `next` if there is none. If it disagrees, cut it `MISMATCH_BACKOFF` filters back, or
/// start it again when even its anchor disagrees, and fail so the follower starts over.
fn continue_chain(
    slot: &mut Option<FilterStore>,
    dir: &Path,
    next: u32,
    theirs: FilterHeader,
) -> Result<()> {
    match slot.as_mut() {
        None => {
            *slot = Some(FilterStore::open(dir, next, theirs)?);
            tracing::info!(target: crate::logs::SAFE, "almacén de filtros empezado en la altura {next}");
        }
        Some(s) if s.header(next - 1) != Some(theirs) => {
            let back = (next - 1).saturating_sub(MISMATCH_BACKOFF);
            if back < s.start() {
                // Even its anchor disagrees: start the store again.
                *slot = None;
                FilterStore::remove(dir);
                bail!(
                    "la cabecera ancla del almacén no coincide con la del nodo; lo empiezo de nuevo"
                );
            }
            s.truncate(back)?;
            bail!(
                "la cabecera de filtro {} no coincide con la del nodo; recorto a {back}",
                next - 1
            );
        }
        Some(_) => {}
    }
    Ok(())
}

/// The BIP157 filter header of the genesis block: its basic filter (its coinbase input has
/// no previous script) chained to the all-zero header.
fn genesis_filter_header(network: Network) -> FilterHeader {
    let genesis = genesis_block(network);
    let filter = BlockFilter::new_script_filter(&genesis, |_| {
        Err::<bdk_wallet::bitcoin::ScriptBuf, _>(bip158::Error::UtxoMissing(Default::default()))
    })
    .expect("genesis spends no previous output");
    filter.filter_header(&FilterHeader::all_zeros())
}

fn meta_json(start: u32, anchor: FilterHeader) -> String {
    serde_json::json!({ "start": start, "anchor": anchor.to_string() }).to_string()
}

fn parse_meta(json: &str) -> Option<(u32, FilterHeader)> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let start = v.get("start")?.as_u64()? as u32;
    let anchor = v.get("anchor")?.as_str()?.parse().ok()?;
    Some((start, anchor))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nido-filtros-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn header_events_do_not_count_as_written_filters() {
        let mut p = Progress::new();
        p.set(Phase::Peers, None);
        p.observe(&bdk_kyoto::Info::NewChainHeight(840000));
        assert_eq!(p.report()["phase"], "headers");
        p.observe(&bdk_kyoto::Info::CFHeadersAdded(10000));
        assert_eq!(p.report()["phase"], "filter_headers");
        assert_eq!(p.report()["bytes_per_sec"], 0);
        p.written(1, 10000);
        p.observe(&bdk_kyoto::Info::CFHeadersAdded(12000));
        assert_eq!(p.report()["phase"], "writing");
        assert_eq!(p.report()["bytes_per_sec"], 1000);
        p.set(Phase::Synced, Some(12));
        p.observe(&bdk_kyoto::Info::NewChainHeight(13));
        assert_eq!(p.report()["phase"], "synced");
    }

    fn filter(n: u8) -> Vec<u8> {
        vec![n; 10 + n as usize]
    }

    fn anchor() -> FilterHeader {
        FilterHeader::from_byte_array([7; 32])
    }

    fn control(data_dir: &Path) -> Arc<Control> {
        let book = Arc::new(crate::peer_book::PeerBook::open(None, vec![]));
        // Without a header chain the follower cannot start a node: it only retries.
        let config = NodeConfig::new(Network::Regtest, book, None, None, None);
        Control::new(data_dir, config)
    }

    #[tokio::test]
    async fn the_store_is_switched_on_and_off_and_remembered() {
        let d = dir("control");
        let c = control(&d);
        assert_eq!(c.from(), None);
        c.enable(481_824).await.unwrap();
        assert_eq!(c.from(), Some(481_824));
        // A later Nido finds it switched on, from the same height.
        assert_eq!(Control::saved_from(&d), Some(481_824));

        // Some filters were stored; switching off stops the follower and deletes them.
        *c.store().lock().unwrap() =
            Some(FilterStore::open(&d.join("filtros"), 481_824, anchor()).unwrap());
        c.disable().await;
        assert_eq!(c.from(), None);
        assert!(c.store().lock().unwrap().is_none());
        assert_eq!(Control::saved_from(&d), None);
        assert!(!d.join("filtros").join("filters.dat").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn damaged_metadata_never_replaces_downloads() {
        let d = dir("metadata_guard");
        let folder = d.join("filtros");
        let mut store = FilterStore::open(&folder, 1, anchor()).unwrap();
        store.append(1, &filter(1)).unwrap();
        drop(store);
        let before = std::fs::read(folder.join("filters.dat")).unwrap();
        let c = control(&d);
        std::fs::write(folder.join("meta.json"), "{").unwrap();
        assert!(c.enable(0).await.is_err());
        std::fs::remove_file(folder.join("meta.json")).unwrap();
        assert!(c.enable(0).await.is_err());
        assert_eq!(before, std::fs::read(folder.join("filters.dat")).unwrap());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[tokio::test]
    async fn a_paused_download_keeps_the_stored_filters_and_resumes() {
        use serde_json::json;
        let d = dir("pause");
        let c = control(&d);
        assert!(
            c.set_paused(true).await.is_err(),
            "nothing to pause while off"
        );
        assert!(!c.paused());
        c.enable(5).await.unwrap();
        let mut store = FilterStore::open(&d.join("filtros"), 5, anchor()).unwrap();
        store.append(5, &filter(1)).unwrap();
        let h6 = store.append(6, &filter(2)).unwrap();
        *c.store().lock().unwrap() = Some(store);
        let files = |d: &Path| {
            ["meta.json", "filters.dat", "index.dat", "headers.dat"]
                .map(|n| std::fs::read(d.join("filtros").join(n)).unwrap())
        };
        let before = files(&d);

        c.set_paused(true).await.unwrap();
        assert!(c.paused());
        assert!(c.running.lock().await.as_ref().unwrap().follower.is_none());
        let info = c.snapshot();
        assert_eq!(
            (
                &info["enabled"],
                &info["paused"],
                &info["tip"],
                &info["progress"]["phase"]
            ),
            (&json!(true), &json!(true), &json!(6), &json!("paused"))
        );
        // Nothing stored changed, and wallets still read it.
        assert_eq!(files(&d), before);
        assert_eq!(
            c.store().lock().unwrap().as_ref().unwrap().read(6).unwrap(),
            filter(2)
        );
        c.set_paused(true).await.unwrap();
        assert_eq!(files(&d), before, "pausing twice changes nothing");

        // Switched on from another height that keeps the store: still paused, same data.
        c.enable(10).await.unwrap();
        assert!(c.paused());
        assert!(c.running.lock().await.as_ref().unwrap().follower.is_none());
        assert_eq!(c.snapshot()["progress"]["phase"], json!("paused"));
        assert_eq!(files(&d), before);
        assert_eq!(
            c.store().lock().unwrap().as_ref().unwrap().header(6),
            Some(h6)
        );

        // Resumed: a follower runs again from where the store got to.
        c.set_paused(false).await.unwrap();
        assert!(!c.paused());
        assert!(c.running.lock().await.as_ref().unwrap().follower.is_some());
        assert_eq!(c.snapshot()["paused"], json!(false));
        c.set_paused(false).await.unwrap();
        assert_eq!(c.store().lock().unwrap().as_ref().unwrap().tip(), Some(6));

        // A pause does not outlive the store.
        c.set_paused(true).await.unwrap();
        c.disable().await;
        assert!(!c.paused());
        assert!(c.set_paused(false).await.is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn travel_pauses_never_overwrite_the_users_pause() {
        use serde_json::json;
        let d = dir("auto_pause");
        let c = control(&d);
        async fn follows(c: &Control) -> bool {
            c.running.lock().await.as_ref().unwrap().follower.is_some()
        }
        fn state(c: &Control) -> (serde_json::Value, serde_json::Value, serde_json::Value) {
            let s = c.snapshot();
            (
                s["paused"].clone(),
                s["manual_paused"].clone(),
                s["pause_reason"].clone(),
            )
        }

        // Asked while off: recorded, and the store starts held.
        c.set_auto_paused(Some(AutoPause::Battery)).await;
        assert_eq!(state(&c), (json!(false), json!(false), json!(null)));
        c.enable(5).await.unwrap();
        assert!(!follows(&c).await);
        assert_eq!(state(&c), (json!(true), json!(false), json!("battery")));
        assert_eq!(c.snapshot()["progress"]["phase"], json!("paused"));

        // The reason changes without starting the node.
        c.set_auto_paused(Some(AutoPause::Network)).await;
        assert!(!follows(&c).await);
        assert_eq!(state(&c), (json!(true), json!(false), json!("network")));

        // Released: the download continues.
        c.set_auto_paused(None).await;
        assert!(follows(&c).await);
        assert_eq!(state(&c), (json!(false), json!(false), json!(null)));

        // The user's pause wins and outlives travel mode.
        c.set_paused(true).await.unwrap();
        c.set_auto_paused(Some(AutoPause::Schedule)).await;
        assert_eq!(state(&c), (json!(true), json!(true), json!("manual")));
        c.set_auto_paused(None).await;
        assert!(
            !follows(&c).await,
            "releasing travel mode keeps the user's pause"
        );
        assert_eq!(state(&c), (json!(true), json!(true), json!("manual")));

        // Resumed by the user while travel mode holds: stays held until it releases.
        c.set_auto_paused(Some(AutoPause::Battery)).await;
        c.set_paused(false).await.unwrap();
        assert!(!follows(&c).await);
        assert_eq!(state(&c), (json!(true), json!(false), json!("battery")));
        c.set_auto_paused(None).await;
        assert!(follows(&c).await);

        // Concurrent changes settle on a state that matches the follower.
        let c2 = c.clone();
        tokio::join!(c.set_auto_paused(Some(AutoPause::Schedule)), async move {
            c2.set_paused(true).await.unwrap();
            c2.set_paused(false).await.unwrap();
        });
        assert!(!follows(&c).await);
        assert_eq!(state(&c), (json!(true), json!(false), json!("schedule")));

        c.disable().await;
        assert_eq!(c.auto_paused(), Some(AutoPause::Schedule));
        assert!(!c.manual_paused());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(any(target_os = "macos", all(target_os = "linux", target_env = "gnu")))]
    #[test]
    fn free_space_is_read_from_the_closest_existing_folder() {
        let d = dir("free");
        assert!(free_bytes(&d.join("aún/no/existe")).is_some_and(|n| n > 0));
        let c = control(&d);
        assert!(c.snapshot()["free_bytes"].as_u64().is_some_and(|n| n > 0));
    }

    #[test]
    fn filters_come_back_as_stored_with_their_bip157_headers() {
        let d = dir("roundtrip");
        let mut store = FilterStore::open(&d, 100, anchor()).unwrap();
        assert_eq!((store.tip(), store.next_height()), (None, 100));
        let h100 = store.append(100, &filter(1)).unwrap();
        let h101 = store.append(101, &filter(2)).unwrap();
        assert_eq!(h100, BlockFilter::new(&filter(1)).filter_header(&anchor()));
        assert_eq!(h101, BlockFilter::new(&filter(2)).filter_header(&h100));
        assert_eq!(store.read(100).unwrap(), filter(1));
        assert_eq!(store.read(101).unwrap(), filter(2));
        assert_eq!(
            (store.header(99), store.header(101)),
            (Some(anchor()), Some(h101))
        );
        assert_eq!(store.tip(), Some(101));
        assert!(store.covers(100, 102) && !store.covers(99, 101) && !store.covers(100, 103));
        assert!(
            store.append(103, &filter(3)).is_err(),
            "heights go one after another"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_reopened_store_continues_where_it_was() {
        let d = dir("reopen");
        let mut store = FilterStore::open(&d, 5, anchor()).unwrap();
        store.append(5, &filter(1)).unwrap();
        let h6 = store.append(6, &filter(2)).unwrap();
        drop(store);
        // A later start keeps the existing, lower one.
        let mut store = FilterStore::open(&d, 50, anchor()).unwrap();
        assert_eq!((store.start(), store.tip()), (5, Some(6)));
        assert_eq!(
            store.append(7, &filter(3)).unwrap(),
            BlockFilter::new(&filter(3)).filter_header(&h6)
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_lower_start_empties_the_store() {
        let d = dir("lower");
        let mut store = FilterStore::open(&d, 5, anchor()).unwrap();
        store.append(5, &filter(1)).unwrap();
        drop(store);
        let store = FilterStore::open(&d, 2, anchor()).unwrap();
        assert_eq!((store.start(), store.tip()), (2, None));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_store_above_the_requested_start_is_started_again() {
        let d = dir("from");
        let mut store = FilterStore::open(&d, 500, anchor()).unwrap();
        store.append(500, &filter(1)).unwrap();
        drop(store);
        // Asked to start at 100 now: the store from 500 cannot fill gaps below it.
        assert!(FilterStore::open_from(&d, 100).unwrap().is_none());
        assert!(!d.join("meta.json").exists(), "the old store is gone");
        // One that already starts low enough is kept.
        let mut store = FilterStore::open(&d, 50, anchor()).unwrap();
        store.append(50, &filter(1)).unwrap();
        drop(store);
        let kept = FilterStore::open_from(&d, 100).unwrap().expect("kept");
        assert_eq!((kept.start(), kept.tip()), (50, Some(50)));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_interrupted_write_is_cut_off_on_open() {
        let d = dir("torn");
        let mut store = FilterStore::open(&d, 0, anchor()).unwrap();
        store.append(0, &filter(1)).unwrap();
        store.append(1, &filter(2)).unwrap();
        drop(store);
        // The last filter lost its tail before its index entry reached the disk.
        let f = OpenOptions::new()
            .write(true)
            .open(d.join("filters.dat"))
            .unwrap();
        let len = f.metadata().unwrap().len();
        f.set_len(len - 3).unwrap();
        let mut store = FilterStore::open(&d, 0, anchor()).unwrap();
        assert_eq!(store.tip(), Some(0));
        assert_eq!(store.read(0).unwrap(), filter(1));
        store.append(1, &filter(9)).unwrap();
        assert_eq!(store.read(1).unwrap(), filter(9));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_reorganization_drops_the_replaced_filters() {
        let d = dir("reorg");
        let mut store = FilterStore::open(&d, 10, anchor()).unwrap();
        for h in 10..15 {
            store.append(h, &filter(h as u8)).unwrap();
        }
        store.truncate(13).unwrap();
        assert_eq!(store.tip(), Some(12));
        store.append(13, &filter(99)).unwrap();
        assert_eq!(store.read(13).unwrap(), filter(99));
        store.truncate(3).unwrap();
        assert_eq!(store.tip(), None);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_damaged_index_is_refused_not_followed() {
        let d = dir("index");
        let mut store = FilterStore::open(&d, 1, anchor()).unwrap();
        store.append(1, &filter(1)).unwrap();
        store.append(2, &filter(2)).unwrap();
        // The second entry ends before the first one does.
        write_at(&store.index, &1u64.to_le_bytes(), INDEX_BYTES).unwrap();
        let err = store.read(2).unwrap_err().to_string();
        assert!(err.contains("índice dañado"), "{err}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_store_that_disagrees_with_the_node_is_cut_back_or_started_again() {
        let d = dir("chain");
        let mut slot = None;
        // No store yet: it opens at `next`, anchored on the node's header.
        continue_chain(&mut slot, &d, 10, anchor()).unwrap();
        let s = slot.as_mut().unwrap();
        assert_eq!((s.start(), s.tip()), (10, None));
        let mut last = anchor();
        for h in 10..400 {
            last = s.append(h, &filter(h as u8)).unwrap();
        }
        // It continues the node's chain: kept as it is.
        continue_chain(&mut slot, &d, 400, last).unwrap();
        assert_eq!(slot.as_ref().unwrap().tip(), Some(399));
        // A header above the anchor disagrees: cut MISMATCH_BACKOFF filters back.
        let other = FilterHeader::from_byte_array([9; 32]);
        let err = continue_chain(&mut slot, &d, 400, other)
            .unwrap_err()
            .to_string();
        assert!(err.contains("recorto a 255"), "{err}");
        assert_eq!(slot.as_ref().unwrap().tip(), Some(254));
        // Within MISMATCH_BACKOFF of the start, even the anchor is in doubt: start again.
        let err = continue_chain(&mut slot, &d, 100, other)
            .unwrap_err()
            .to_string();
        assert!(err.contains("lo empiezo de nuevo"), "{err}");
        assert!(slot.is_none() && !d.join("meta.json").exists());
        continue_chain(&mut slot, &d, 100, other).unwrap();
        assert_eq!(slot.as_ref().unwrap().start(), 100);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_damaged_filter_cut_off_keeps_the_ones_below_and_is_stored_again() {
        let d = dir("damaged-cut");
        let mut store = FilterStore::open(&d, 0, anchor()).unwrap();
        store.append(0, &filter(1)).unwrap();
        let end0 = store.end_of(0).unwrap();
        store.append(1, &filter(2)).unwrap();
        store.append(2, &filter(3)).unwrap();
        write_at(&store.filters, &[0xff], end0 + 2).unwrap();
        assert!(store.read(1).is_err());
        // What the gap fill does with a damaged filter.
        store.truncate(1).unwrap();
        assert_eq!(store.tip(), Some(0));
        assert_eq!(store.read(0).unwrap(), filter(1));
        store.append(1, &filter(2)).unwrap();
        assert_eq!(store.read(1).unwrap(), filter(2));
        drop(store);
        let store = FilterStore::open(&d, 0, anchor()).unwrap();
        assert_eq!((store.tip(), store.read(1).unwrap()), (Some(1), filter(2)));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_damaged_filter_is_refused() {
        let d = dir("damaged");
        let mut store = FilterStore::open(&d, 0, anchor()).unwrap();
        store.append(0, &filter(1)).unwrap();
        write_at(&store.filters, &[0xff], 2).unwrap();
        let err = store.read(0).unwrap_err().to_string();
        assert!(err.contains("no coincide con su cabecera"), "{err}");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
