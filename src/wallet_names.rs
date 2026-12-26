//! Names users give their wallets in Nido, so they can tell them apart. Sparrow never
//! sends its own wallet names: every wallet reaches Nido as descriptors only.
//!
//! Kept in `<data-dir>/wallet-names.json` as `{ "<wallet id>": "<name>" }`; only in memory
//! without a data dir. Portfolio preferences use a distinct `portfolio:<id>` key so
//! existing unlock, password changes, atomic writes and forget operations cover both.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Result, bail};

/// Longest name accepted, in characters.
pub const MAX_NAME_CHARS: usize = 64;

pub struct WalletNames {
    path: Option<PathBuf>,
    names: Mutex<BTreeMap<String, String>>,
    #[cfg(target_os = "macos")]
    pub(crate) receipts: tokio::sync::Mutex<crate::portfolio::Receipts>,
}

impl WalletNames {
    /// The names saved in `dir`, if there is one. An unreadable file starts empty.
    pub fn open(dir: Option<&Path>) -> WalletNames {
        let path = dir.map(|dir| dir.join("wallet-names.json"));
        let names = load(path.as_deref());
        WalletNames {
            path,
            names: Mutex::new(names),
            #[cfg(target_os = "macos")]
            receipts: Default::default(),
        }
    }

    /// Read the names again: once the wallets are unlocked, or after they were forgotten.
    pub fn reload(&self) {
        *self.names.lock().unwrap() = load(self.path.as_deref());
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
        self.store(wallet, name, false)
    }

    pub fn forget(&self, wallet: &str) -> Result<Option<String>> {
        self.store(wallet, "", true)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn set_portfolio(&self, wallet: &str, data: &str) -> Result<()> {
        self.store(&format!("portfolio:{wallet}"), data, false)?;
        Ok(())
    }

    fn store(&self, wallet: &str, name: &str, forget: bool) -> Result<Option<String>> {
        let mut names = self.names.lock().unwrap();
        let previous = names.clone();
        if forget {
            names.remove(&format!("portfolio:{wallet}"));
        }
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

fn load(path: Option<&Path>) -> BTreeMap<String, String> {
    path.and_then(|p| crate::vault::read_to_string(p).ok())
        .and_then(|json| match serde_json::from_str(&json) {
            Ok(names) => Some(names),
            Err(e) => {
                tracing::warn!("no se pudieron leer los nombres de las wallets: {e}");
                None
            }
        })
        .unwrap_or_default()
}

/// Write `contents` to a file beside `path` first, then rename it, so a crash never leaves
/// a half-written file.
fn write_atomically(path: &Path, contents: &str) -> Result<()> {
    let tmp = path.with_extension("json.tmp");
    crate::vault::write_atomically(&tmp, path, contents)?;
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
        assert_eq!(
            names.set("abc", "  Ahorros  ").unwrap(),
            Some("Ahorros".to_string())
        );
        assert_eq!(
            WalletNames::open(Some(&d)).get("abc"),
            Some("Ahorros".to_string())
        );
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
        assert!(
            names.set("abc", &"ñ".repeat(MAX_NAME_CHARS)).is_ok(),
            "characters, not bytes"
        );
    }

    #[test]
    fn with_a_password_names_are_saved_encrypted_and_read_once_unlocked() {
        let d = dir("cifrado");
        let vault = crate::vault::Vault::open(d.clone(), vec![d.clone()]);
        vault.set_password(Some("secreta"), None).unwrap();
        WalletNames::open(Some(&d)).set("abc", "Ahorros").unwrap();
        assert!(
            !String::from_utf8_lossy(&std::fs::read(d.join("wallet-names.json")).unwrap())
                .contains("Ahorros")
        );

        let vault = crate::vault::Vault::open(d.clone(), vec![d.clone()]);
        let names = WalletNames::open(Some(&d));
        assert_eq!(names.get("abc"), None, "locked: no names yet");
        assert!(
            names.set("abc", "Otra").is_err(),
            "nothing written while locked"
        );
        vault.unlock("secreta").unwrap();
        names.reload();
        assert_eq!(names.get("abc"), Some("Ahorros".to_string()));
        vault.forget().unwrap();
        names.reload();
        assert_eq!(names.get("abc"), None);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_unreadable_file_starts_without_names() {
        let d = dir("bad");
        std::fs::write(d.join("wallet-names.json"), "{no es json").unwrap();
        assert_eq!(WalletNames::open(Some(&d)).get("abc"), None);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
