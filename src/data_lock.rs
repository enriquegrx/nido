//! One Nido per data dir: two of them writing the same headers, filters and wallets would undo
//! each other's work. The lock is the system's, on a file that stays in the dir, so it goes
//! away with the process that holds it, a crash included.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::Path;

/// The file in the dir that holds the lock. Empty, and never removed: two Nidos must always
/// lock the same one.
pub const NAME: &str = ".nido.lock";

/// Hold `dir` for this process until the file returned is dropped. Another process holding it
/// is [`io::ErrorKind::WouldBlock`].
pub fn acquire(dir: &Path) -> io::Result<File> {
    std::fs::create_dir_all(dir)?;
    let file = OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(NAME))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(io::Error::new(io::ErrorKind::WouldBlock, "held by another Nido")),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("nido-cerrojo-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn a_data_dir_is_held_by_one_nido_at_a_time() {
        let (a, b) = (dir("a"), dir("b"));
        let held = acquire(&a).unwrap();
        assert!(a.join(NAME).exists());
        assert_eq!(acquire(&a).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        let other = acquire(&b).expect("another dir is free");
        drop(held);
        let again = acquire(&a).expect("released with its holder");
        drop((again, other));
        std::fs::remove_dir_all(&a).unwrap();
        std::fs::remove_dir_all(&b).unwrap();
    }
}
