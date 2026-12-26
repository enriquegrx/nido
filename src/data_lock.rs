//! Cross-process ownership of each directory Nido writes. The lock file remains in place
//! so two contenders can never lock different inodes for the same dataset.
use std::fs::{DirBuilder, File, OpenOptions};
use std::io;
use std::path::Path;

/// The file in the dir that holds the lock. Empty, and never removed: two Nidos must always
/// lock the same one.
pub const NAME: &str = ".nido.lock";

/// Hold `dir` for this process until the file returned is dropped. Another process holding it
/// is [`io::ErrorKind::WouldBlock`].
pub fn acquire(dir: &Path) -> io::Result<File> {
    let mut dirs = DirBuilder::new();
    dirs.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut dirs, 0o700);
    dirs.create(dir)?;
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(dir.join(NAME))?;
    file.try_lock().map_err(|error| match error {
        std::fs::TryLockError::WouldBlock => io::Error::new(
            io::ErrorKind::WouldBlock,
            format!("Otra instancia de Nido está usando {}", dir.display()),
        ),
        std::fs::TryLockError::Error(error) => error,
    })?;
    Ok(file)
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
