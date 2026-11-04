//! Names users give their wallets in Nido, so they can tell them apart. Sparrow never
//! sends its own wallet names: every wallet reaches Nido as descriptors only.
//!
//! Kept in `<data-dir>/wallet-names.json` as `{ "<wallet id>": "<name>" }`; only in memory
//! without a data dir.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{bail, Result};

/// Longest name accepted, in characters.
pub const MAX_NAME_CHARS: usize = 64;

pub struct WalletNames {
    path: Option<PathBuf>,
    names: Mutex<BTreeMap<String, String>>,
}

impl WalletNames {
    /// The names saved in `dir`, if there is one. An unreadable file starts empty.
    pub fn open(dir: Option<&Path>) -> WalletNames {
        let path = dir.map(|dir| dir.join("wallet-names.json"));
        let names = path
            .as_deref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|json| match serde_json::from_str(&json) {
                Ok(names) => Some(names),
                Err(e) => {
                    tracing::warn!("no se pudieron leer los nombres de las wallets: {e}");
                    None
                }
            })
            .unwrap_or_default();
        WalletNames { path, names: Mutex::new(names) }
    }

    pub fn get(&self, wallet: &str) -> Option<String> {
        self.names.lock().unwrap().get(wallet).cloned()
    }

    /// Give `wallet` a name, or take it away with an empty one, and save the names. Leading and
    /// trailing spaces are dropped. Returns the name kept.
    pub fn set(&self, wallet: &str, name: &str) -> Result<Option<String>> {
        let name = name.trim();
        if name.chars().count() > MAX_NAME_CHARS {
            bail!("el nombre tiene más de {MAX_NAME_CHARS} caracteres");
        }
        let mut names = self.names.lock().unwrap();
        let previous = names.clone();
        if name.is_empty() {
            names.remove(wallet);
        } else {
            names.insert(wallet.to_string(), name.to_string());
        }
        if let Some(path) = &self.path {
            let saved = serde_json::to_string_pretty(&*names)
                .map_err(anyhow::Error::from)
                .and_then(|json| write_atomically(path, &json));
            if let Err(e) = saved {
                *names = previous;
                bail!("no se pudo guardar el nombre: {e}");
            }
        }
        Ok(names.get(wallet).cloned())
    }
}

/// Write `contents` to a file beside `path` first, then rename it, so a crash never leaves
/// a half-written file.
fn write_atomically(path: &Path, contents: &str) -> Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, contents)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nido-names-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_name_is_kept_across_restarts_and_removed_when_empty() {
        let d = dir("keep");
        let names = WalletNames::open(Some(&d));
        assert_eq!(names.set("abc", "  Ahorros  ").unwrap(), Some("Ahorros".to_string()));
        assert_eq!(WalletNames::open(Some(&d)).get("abc"), Some("Ahorros".to_string()));
        assert_eq!(names.set("abc", "").unwrap(), None);
        assert_eq!(WalletNames::open(Some(&d)).get("abc"), None);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_name_too_long_is_refused_and_the_old_one_stays() {
        let names = WalletNames::open(None);
        names.set("abc", "Diario").unwrap();
        let long = "n".repeat(MAX_NAME_CHARS + 1);
        assert!(names.set("abc", &long).is_err());
        assert_eq!(names.get("abc"), Some("Diario".to_string()));
        assert!(names.set("abc", &"ñ".repeat(MAX_NAME_CHARS)).is_ok(), "characters, not bytes");
    }

    #[test]
    fn an_unreadable_file_starts_without_names() {
        let d = dir("bad");
        std::fs::write(d.join("wallet-names.json"), "{no es json").unwrap();
        assert_eq!(WalletNames::open(Some(&d)).get("abc"), None);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
