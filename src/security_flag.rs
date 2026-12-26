//! Opt-in restrictions. Only a missing preference or an explicit zero is off.
//! A torn, unreadable or linked record must not silently lower protection.
use std::fs;
use std::io::{self, Write};
use std::path::Path;

pub(crate) fn enabled(base: &Path, name: &str) -> bool {
    let path = base.join(name);
    match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Ok(meta) if meta.is_file() && meta.len() == 2 => {
            !matches!(fs::read(path).as_deref(), Ok(b"0\n"))
        }
        _ => true,
    }
}

pub(crate) fn save(base: &Path, name: &str, enabled: bool) -> io::Result<()> {
    fs::create_dir_all(base)?;
    let tmp = base.join(format!(".{name}.{}.tmp", std::process::id()));
    let mut out = fs::File::create_new(&tmp)?;
    let write = || {
        out.write_all(if enabled { b"1\n" } else { b"0\n" })?;
        out.sync_all()?;
        drop(out);
        fs::rename(&tmp, base.join(name))?;
        fs::File::open(base)?.sync_all()
    };
    write().inspect_err(|_| {
        let _ = fs::remove_file(tmp);
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_valid_explicit_opt_out_or_absence_relaxes_a_restriction() {
        let path = std::env::temp_dir().join(format!("nido-protection-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        assert!(!enabled(&path, "lock"));
        save(&path, "lock", true).unwrap();
        assert!(enabled(&path, "lock"));
        save(&path, "lock", false).unwrap();
        assert!(!enabled(&path, "lock"));
        for malformed in [b"".as_slice(), b"0", b"false", b"0 ", b"\0\n"] {
            fs::write(path.join("lock"), malformed).unwrap();
            assert!(enabled(&path, "lock"));
        }
        std::os::unix::fs::symlink("missing", path.join("link")).unwrap();
        assert!(enabled(&path, "link"));
        fs::remove_dir_all(path).unwrap();
    }
}
