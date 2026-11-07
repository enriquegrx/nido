//! Nido's log: nido.log in the app's data dir, stdout otherwise.
//!
//! Once the wallets are encrypted the log keeps only the lines that say nothing about them, so it
//! can be shared to report a problem. A line says something about the wallets when it tells the
//! heights they start or are filled from, the blocks fetched for them (fetched because they paid
//! the wallets), their descriptors, ids or names, or an RPC error message. Lines that say nothing
//! are logged with `target: crate::logs::SAFE`; every other line is dropped.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use tracing_subscriber::filter::{dynamic_filter_fn, LevelFilter};
use tracing_subscriber::prelude::*;

/// Target of the lines kept with the wallets encrypted.
pub const SAFE: &str = "nido::safe";

/// The log file, when there is one, and where it is.
static FILE: Mutex<Option<(PathBuf, File)>> = Mutex::new(None);
/// Set while the wallets are encrypted: only the `SAFE` lines are logged.
static SAFE_ONLY: AtomicBool = AtomicBool::new(false);

const NAME: &str = "nido.log";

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
    std::fs::OpenOptions::new().create(true).append(true).open(path).ok()
}

/// The fmt layer of the log, writing to `writer` and dropping the lines that are not `SAFE`
/// while `safe_only` is set.
fn layer<S, W>(writer: W, ansi: bool, safe_only: &'static AtomicBool) -> impl tracing_subscriber::Layer<S>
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
        .with_filter(dynamic_filter_fn(move |meta, _| !safe_only.load(Ordering::Relaxed) || meta.target() == SAFE))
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
    tracing_subscriber::registry().with(layer(|| Writer, ansi, &SAFE_ONLY)).init();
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
pub fn keep_safe_and_forget(dirs: &[PathBuf]) {
    let mut file = FILE.lock().unwrap();
    set(&SAFE_ONLY, true);
    // Closed before it is deleted: Windows deletes no open file.
    let path = file.take().map(|(path, _)| path);
    for dir in dirs {
        let _ = std::fs::remove_file(dir.join(NAME));
    }
    *file = path.and_then(|path| open(&path).map(|f| (path, f)));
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
        let subscriber = tracing_subscriber::registry().with(layer(move || writer.clone(), false, safe_only));
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: SAFE, "cabeceras sincronizadas hasta 900000");
            tracing::info!("rellenando las alturas 840000 a 840100");
            tracing::debug!(target: SAFE, "cabeceras: detalle");
        });
        let out = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        out
    }

    #[test]
    fn with_the_wallets_encrypted_only_the_safe_lines_are_logged() {
        static SAFE_ONLY: AtomicBool = AtomicBool::new(true);
        let out = logged(&SAFE_ONLY);
        assert!(out.contains("cabeceras sincronizadas hasta 900000"), "{out}");
        assert!(!out.contains("840000"), "{out}");
        assert!(!out.contains("nido::safe"), "no targets in the log: {out}");
    }

    fn wallet_line() {
        tracing::info!("rellenando las alturas 840000 a 840100");
    }

    #[test]
    fn a_line_logged_before_the_password_is_dropped_after_it_and_back_once_removed() {
        static SAFE_ONLY: AtomicBool = AtomicBool::new(false);
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::registry().with(layer(move || writer.clone(), false, &SAFE_ONLY));
        let count = || String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap().matches("840000").count();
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
    fn without_a_password_every_line_is_logged_as_before() {
        static SAFE_ONLY: AtomicBool = AtomicBool::new(false);
        let out = logged(&SAFE_ONLY);
        assert!(out.contains("cabeceras sincronizadas hasta 900000"), "{out}");
        assert!(out.contains("rellenando las alturas 840000 a 840100"), "{out}");
        assert!(!out.contains("detalle"), "debug lines stay out, as before: {out}");
    }
}
