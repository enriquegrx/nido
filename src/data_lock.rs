//! Cross-process ownership of each directory Nido writes. The lock file remains in place
//! so two contenders can never lock different inodes for the same dataset.
use std::fs::{DirBuilder, File, OpenOptions};
use std::io;
use std::path::Path;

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
    let file = options.open(dir.join(".nido.lock"))?;
    file.try_lock().map_err(|error| match error {
        std::fs::TryLockError::WouldBlock => io::Error::new(
            io::ErrorKind::WouldBlock,
            format!("Otra instancia de Nido está usando {}", dir.display()),
        ),
        std::fs::TryLockError::Error(error) => error,
    })?;
    Ok(file)
}
