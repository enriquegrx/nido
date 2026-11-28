//! Nido's log: nido.log in the app's data dir, stdout otherwise.
//!
//! Once the wallets are encrypted the log keeps only the lines that say nothing about them, so it
//! can be shared to report a problem. A line says something about the wallets when it tells the
//! heights they start or are filled from, the blocks fetched for them (fetched because they paid
//! the wallets), their descriptors, ids or names, or an RPC error message. Lines that say nothing
//! are logged with `target: crate::logs::SAFE`; every other line is dropped.
//!
//! The `SAFE` lines also go, with or without a password, to registro.log in the data dir: the
//! anonymous log the page downloads.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use tracing_subscriber::filter::{LevelFilter, dynamic_filter_fn};
use tracing_subscriber::prelude::*;

/// Target of the lines kept with the wallets encrypted.
pub const SAFE: &str = "nido::safe";
/// Target of the RPC calls logged with the wallets encrypted: kept in nido.log but not in the
/// anonymous log, where the time of a `sendrawtransaction` would tell when a transaction was sent.
pub const RPC: &str = "nido::rpc";

/// The log file, when there is one, and where it is.
static FILE: Mutex<Option<(PathBuf, File)>> = Mutex::new(None);
/// Set while the wallets are encrypted: only the `SAFE` lines are logged.
static SAFE_ONLY: AtomicBool = AtomicBool::new(false);

const NAME: &str = "nido.log";

/// The anonymous log in the data dir: the `SAFE` lines only, with or without a password on the
/// wallets, so it can always be downloaded to report a problem.
const ANON: &str = "registro.log";
/// The anonymous log before the last time it filled up.
const ANON_OLD: &str = "registro.1.log";
/// Bytes after which the anonymous log starts again, its old lines kept in `ANON_OLD`.
const ANON_MAX: u64 = 2 * 1024 * 1024;

static ANON_FILE: Mutex<Option<Anon>> = Mutex::new(None);

/// The anonymous log being written, started again in a new file once it holds `max` bytes.
struct Anon {
    dir: PathBuf,
    file: Option<File>,
    size: u64,
    max: u64,
}

impl Anon {
    fn open(dir: &Path, max: u64) -> Option<Self> {
        let file = open(&dir.join(ANON))?;
        let size = file.metadata().map_or(0, |m| m.len());
        Some(Self {
            dir: dir.to_path_buf(),
            file: Some(file),
            size,
            max,
        })
    }
}

impl std::io::Write for Anon {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.size >= self.max {
            // Closed before it is renamed: Windows renames no open file.
            self.file = None;
            match std::fs::rename(self.dir.join(ANON), self.dir.join(ANON_OLD)) {
                // Deleted meanwhile: nothing to keep, it starts again.
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            self.size = 0;
        }
        if self.file.is_none() {
            self.file = open(&self.dir.join(ANON));
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("registro.log"))?;
        let n = file.write(buf)?;
        self.size += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.as_mut().map_or(Ok(()), |file| file.flush())
    }
}

struct AnonWriter;

impl std::io::Write for AnonWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match ANON_FILE.lock().unwrap().as_mut() {
            Some(anon) => anon.write(buf),
            None => Ok(buf.len()),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        ANON_FILE
            .lock()
            .unwrap()
            .as_mut()
            .map_or(Ok(()), |anon| anon.flush())
    }
}

/// The fmt layer of the anonymous log: only the `SAFE` lines, whatever the password.
fn anon_layer<S, W>(writer: W) -> impl tracing_subscriber::Layer<S>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    W: for<'w> tracing_subscriber::fmt::MakeWriter<'w> + 'static,
{
    tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_ansi(false)
        .with_writer(writer)
        .with_filter(LevelFilter::INFO)
        .with_filter(tracing_subscriber::filter::filter_fn(|meta| {
            meta.target() == SAFE
        }))
}

/// The anonymous log of `dir`, oldest line first, with each of the user's folders `homes`
/// written `~`: a path in a line would otherwise tell the user's name.
pub fn anonymous(dir: &Path, homes: &[&str]) -> String {
    let mut text: String = [ANON_OLD, ANON]
        .iter()
        .filter_map(|name| std::fs::read_to_string(dir.join(name)).ok())
        .collect();
    for home in homes.iter().filter(|h| h.len() > 1) {
        // Paths are logged quoted too, where each \ of a Windows folder is doubled.
        text = text
            .replace(&home.replace('\\', "\\\\"), "~")
            .replace(home, "~");
    }
    text
}

struct Writer;

impl std::io::Write for Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match FILE.lock().unwrap().as_mut() {
            Some((_, file)) => file.write(buf),
            None => std::io::stdout().write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match FILE.lock().unwrap().as_mut() {
            Some((_, file)) => file.flush(),
            None => std::io::stdout().flush(),
        }
    }
}

fn open(path: &Path) -> Option<File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .ok()
}

/// The fmt layer of the log, writing to `writer` and dropping the lines that are not `SAFE`
/// while `safe_only` is set.
fn layer<S, W>(
    writer: W,
    ansi: bool,
    safe_only: &'static AtomicBool,
) -> impl tracing_subscriber::Layer<S>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    W: for<'w> tracing_subscriber::fmt::MakeWriter<'w> + 'static,
{
    tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_ansi(ansi)
        .with_writer(writer)
        .with_filter(LevelFilter::INFO)
        // Dynamic: a plain filter_fn keeps each line's first answer, and `safe_only` changes.
        .with_filter(dynamic_filter_fn(move |meta, _| {
            !safe_only.load(Ordering::Relaxed) || meta.target() == SAFE || meta.target() == RPC
        }))
}

/// The app has no terminal to log to: it writes nido.log in its data dir instead.
pub fn init(data_dir: Option<&Path>, app: bool) {
    let file = match (data_dir, app) {
        (Some(dir), true) => std::fs::create_dir_all(dir).ok().and_then(|_| {
            let path = dir.join(NAME);
            open(&path).map(|file| (path, file))
        }),
        _ => None,
    };
    let ansi = file.is_none();
    *FILE.lock().unwrap() = file;
    *ANON_FILE.lock().unwrap() = data_dir.and_then(|dir| {
        std::fs::create_dir_all(dir)
            .ok()
            .and_then(|_| Anon::open(dir, ANON_MAX))
    });
    tracing_subscriber::registry()
        .with(layer(|| Writer, ansi, &SAFE_ONLY))
        .with(anon_layer(|| AnonWriter))
        .init();
}

fn set(flag: &AtomicBool, safe_only: bool) {
    flag.store(safe_only, Ordering::Relaxed);
}

/// Whether the log keeps lines about the wallets: not while they are encrypted.
pub fn tells_wallets() -> bool {
    !SAFE_ONLY.load(Ordering::Relaxed)
}

/// Opened with the wallets already encrypted: the log already says nothing about them.
pub fn keep_safe() {
    set(&SAFE_ONLY, true);
}

/// The wallets were just encrypted: from now on log only the `SAFE` lines, and delete the logs
/// of `dirs`, which told about the wallets, starting the open one again empty.
pub fn keep_safe_and_forget(dirs: &[PathBuf]) -> std::io::Result<()> {
    let mut file = FILE.lock().unwrap();
    set(&SAFE_ONLY, true);
    // Closed before it is deleted: Windows deletes no open file.
    let path = file.take().map(|(path, _)| path);
    let removed = dirs
        .iter()
        .try_for_each(|dir| match std::fs::remove_file(dir.join(NAME)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        });
    *file = path.and_then(|path| open(&path).map(|f| (path, f)));
    removed
}

/// The wallets' password was removed: the log tells about them again.
pub fn tell_wallets() {
    set(&SAFE_ONLY, false);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Buffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn logged(safe_only: &'static AtomicBool) -> String {
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber =
            tracing_subscriber::registry().with(layer(move || writer.clone(), false, safe_only));
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: SAFE, "cabeceras sincronizadas hasta 900000");
            tracing::info!("rellenando las alturas 840000 a 840100");
            tracing::debug!(target: SAFE, "cabeceras: detalle");
            tracing::info!(target: RPC, "getscanstatus -> ok");
        });

        String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap()
    }

    #[test]
    fn with_the_wallets_encrypted_only_the_safe_lines_are_logged() {
        static SAFE_ONLY: AtomicBool = AtomicBool::new(true);
        let out = logged(&SAFE_ONLY);
        assert!(
            out.contains("cabeceras sincronizadas hasta 900000"),
            "{out}"
        );
        assert!(!out.contains("840000"), "{out}");
        assert!(!out.contains("nido::safe"), "no targets in the log: {out}");
        assert!(
            out.contains("getscanstatus -> ok"),
            "the RPC calls stay in nido.log: {out}"
        );
    }

    fn wallet_line() {
        tracing::info!("rellenando las alturas 840000 a 840100");
    }

    #[test]
    fn a_line_logged_before_the_password_is_dropped_after_it_and_back_once_removed() {
        static SAFE_ONLY: AtomicBool = AtomicBool::new(false);
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber =
            tracing_subscriber::registry().with(layer(move || writer.clone(), false, &SAFE_ONLY));
        let count = || {
            String::from_utf8(buffer.0.lock().unwrap().clone())
                .unwrap()
                .matches("840000")
                .count()
        };
        tracing::subscriber::with_default(subscriber, || {
            wallet_line();
            assert_eq!(count(), 1);
            set(&SAFE_ONLY, true);
            wallet_line();
            assert_eq!(count(), 1, "the same line, once the wallets are encrypted");
            set(&SAFE_ONLY, false);
            wallet_line();
            assert_eq!(count(), 2, "and again once the password is removed");
        });
    }

    #[test]
    fn the_anonymous_log_keeps_only_the_safe_lines_with_or_without_a_password() {
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::registry().with(anon_layer(move || writer.clone()));
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: SAFE, "cabeceras sincronizadas hasta 900000");
            tracing::info!("rellenando las alturas 840000 a 840100");
            tracing::debug!(target: SAFE, "cabeceras: detalle");
            tracing::info!(target: RPC, "sendrawtransaction -> ok");
        });
        let out = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        assert!(
            out.contains("cabeceras sincronizadas hasta 900000"),
            "{out}"
        );
        assert!(
            !out.contains("840000") && !out.contains("detalle") && !out.contains("nido::safe"),
            "{out}"
        );
        // When a transaction was sent can be told from when it was relayed: not in a shared log.
        assert!(!out.contains("sendrawtransaction"), "no RPC calls: {out}");
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("nido-registro-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_anonymous_log_keeps_the_last_two_files_only() {
        use std::io::Write;
        let dir = scratch("rota");
        let mut anon = Anon::open(&dir, 10).unwrap();
        anon.write_all(b"primera 12345\n").unwrap();
        anon.write_all(b"segunda\n").unwrap();
        anon.write_all(b"tercera 12345\n").unwrap();
        anon.write_all(b"cuarta\n").unwrap();
        // Full at 10 bytes: «primera» fills the first file, «segunda» and «tercera» the second.
        assert_eq!(
            anonymous(&dir, &[]),
            "segunda\ntercera 12345\ncuarta\n",
            "the oldest file goes, the order stays"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_log_deleted_while_nido_runs_starts_again() {
        use std::io::Write;
        let dir = scratch("borrado");
        let mut anon = Anon::open(&dir, 10).unwrap();
        anon.write_all(b"primera 12345\n").unwrap();
        std::fs::remove_file(dir.join(ANON)).unwrap();
        anon.write_all(b"segunda\n").unwrap();
        assert_eq!(anonymous(&dir, &[]), "segunda\n");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_downloaded_log_names_no_user_folder() {
        let dir = scratch("casa");
        std::fs::write(
            dir.join(ANON_OLD),
            "almacén de filtros en \"C:\\\\Users\\\\ana\\\\Nido\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.join(ANON),
            "no se pudieron guardar los peers en \"/Users/ana/Nido\"\n",
        )
        .unwrap();
        assert_eq!(
            anonymous(&dir, &["/Users/ana"]),
            "almacén de filtros en \"C:\\\\Users\\\\ana\\\\Nido\"\nno se pudieron guardar los peers en \"~/Nido\"\n"
        );
        assert_eq!(
            anonymous(&dir, &["C:\\Users\\ana"]),
            "almacén de filtros en \"~\\\\Nido\"\nno se pudieron guardar los peers en \"/Users/ana/Nido\"\n"
        );
        // Windows with HOME set too (Git Bash): both folders are written ~.
        assert_eq!(
            anonymous(&dir, &["/c/Users/ana", "/Users/ana", "C:\\Users\\ana"]),
            "almacén de filtros en \"~\\\\Nido\"\nno se pudieron guardar los peers en \"~/Nido\"\n"
        );
        assert_eq!(
            anonymous(&scratch("vacia"), &["/Users/ana"]),
            "",
            "nothing logged yet"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn without_a_password_every_line_is_logged_as_before() {
        static SAFE_ONLY: AtomicBool = AtomicBool::new(false);
        let out = logged(&SAFE_ONLY);
        assert!(
            out.contains("cabeceras sincronizadas hasta 900000"),
            "{out}"
        );
        assert!(
            out.contains("rellenando las alturas 840000 a 840100"),
            "{out}"
        );
        assert!(
            !out.contains("detalle"),
            "debug lines stay out, as before: {out}"
        );
    }
}
