//! Optional encryption of what Nido keeps about the wallets: their descriptors, the
//! transactions and addresses found, the heights they were scanned from and the names given
//! to them. Headers, filters and peers are public and stay as they are.
//!
//! A random data key encrypts the files with XChaCha20-Poly1305. The user's password, through
//! Argon2id, only wraps that key in `cifrado.json`, so changing the password rewrites that one
//! file. An encrypted file starts with [`MAGIC`] and a file without it is read as it is: a stop
//! in the middle of encrypting or decrypting leaves nothing unreadable, and the next unlock
//! finishes the job.

#[cfg(target_os = "macos")]
#[path = "config_backup.rs"]
pub(crate) mod config_backup;

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use anyhow::{Context, Result, anyhow, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use bdk_wallet::bitcoin::hashes::{Hash, sha256};
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The file in the vault's home that holds the wrapped data key.
pub const CONFIG: &str = "cifrado.json";
/// The data key a restarting Nido leaves for the one that replaces it.
const SESSION: &str = "sesion";
/// Left without a password on purpose: the app stops offering one.
const SKIPPED: &str = "sin-contrasena";
const MAGIC: &[u8] = b"NIDO-CIFRADO-1\n";
const NONCE: usize = 24;
/// What the data key encrypts in the config, to tell the right key from a wrong one.
const CHECK: &[u8] = b"nido";

/// Argon2id cost: memory in KiB, passes and lanes. Tests use the smallest to stay fast.
#[cfg(not(test))]
const COST: (u32, u32, u32) = (64 * 1024, 3, 1);
#[cfg(test)]
const COST: (u32, u32, u32) = (8, 1, 1);

type Key = Zeroizing<[u8; 32]>;

#[derive(Clone)]
enum Lock {
    /// Encrypted and still waiting for the password: its wallet files are neither read nor
    /// written.
    Shut,
    Open(Key),
}

/// The lock of every data dir with encrypted wallets. Reads and writes hold it shared; turning
/// files encrypted or plain holds it alone, so no write slips in between.
static LOCKS: RwLock<BTreeMap<PathBuf, Lock>> = RwLock::new(BTreeMap::new());

#[derive(Serialize, Deserialize)]
struct Config {
    version: u32,
    /// A durable marker until wallet files and old private logs have been processed.
    #[serde(default = "unverified_conversion")]
    pending: bool,
    m_kib: u32,
    t: u32,
    p: u32,
    salt: String,
    /// The data key, encrypted with the key derived from the password.
    key: String,
    /// CHECK, encrypted with the data key.
    check: String,
}

// Previous versions never recorded whether conversion and log removal finished.
fn unverified_conversion() -> bool {
    true
}

/// The password given does not open the wallets.
#[derive(Debug)]
pub struct WrongPassword;

impl std::fmt::Display for WrongPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("wrong password")
    }
}

impl std::error::Error for WrongPassword {}

fn locked() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Nido is locked: its password is needed",
    )
}

/// A data dir's file, decrypted when it is encrypted.
pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    let locks = LOCKS.read().unwrap();
    let lock = path.parent().and_then(|dir| locks.get(dir));
    if matches!(lock, Some(Lock::Shut)) {
        return Err(locked());
    }
    let data = std::fs::read(path)?;
    if !data.starts_with(MAGIC) {
        return Ok(data);
    }
    match lock {
        Some(Lock::Open(key)) => open(key, &data),
        _ => Err(locked()),
    }
}

pub fn read_to_string(path: &Path) -> io::Result<String> {
    String::from_utf8(read(path)?).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Write a data dir's file, encrypted when the dir's wallets are. Nido itself writes through
/// [`write_atomically`].
#[cfg(test)]
pub fn write(path: &Path, contents: impl AsRef<[u8]>) -> io::Result<()> {
    let locks = LOCKS.read().unwrap();
    match path.parent().and_then(|dir| locks.get(dir)) {
        Some(Lock::Open(key)) => std::fs::write(path, seal(key, contents.as_ref())),
        Some(Lock::Shut) => Err(locked()),
        None => std::fs::write(path, contents),
    }
}

fn private_replacement(path: &Path) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Also tighten a temporary file left by an earlier version.
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Write a data dir's file through `tmp`, encrypted when the dir's wallets are, then rename
/// it over `path`, both under the lock: a change of password never finds the file between
/// the two, and a stop between them leaves the old file whole.
pub fn write_atomically(tmp: &Path, path: &Path, contents: impl AsRef<[u8]>) -> io::Result<()> {
    let locks = LOCKS.read().unwrap();
    let sealed;
    let bytes = match path.parent().and_then(|dir| locks.get(dir)) {
        Some(Lock::Open(key)) => {
            sealed = seal(key, contents.as_ref());
            &sealed[..]
        }
        Some(Lock::Shut) => return Err(locked()),
        None => contents.as_ref(),
    };
    let mut file = private_replacement(tmp)?;
    io::Write::write_all(&mut file, bytes)?;
    // On disk before the rename, and the rename before the next write: a power cut keeps the
    // order of the writes, as it does a stop.
    file.sync_all()?;
    std::fs::rename(tmp, path)?;
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

fn seal(key: &Key, plain: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; NONCE];
    getrandom::fill(&mut nonce).expect("no randomness to encrypt with");
    let sealed = XChaCha20Poly1305::new((&**key).into())
        .encrypt((&nonce).into(), plain)
        .expect("encrypting in memory does not fail");
    [MAGIC, &nonce, &sealed].concat()
}

fn open(key: &Key, data: &[u8]) -> io::Result<Vec<u8>> {
    let damaged = || io::Error::new(io::ErrorKind::InvalidData, "wrong key or damaged file");
    let rest = data.strip_prefix(MAGIC).ok_or_else(damaged)?;
    let (nonce, sealed) = rest.split_first_chunk::<NONCE>().ok_or_else(damaged)?;
    XChaCha20Poly1305::new((&**key).into())
        .decrypt(nonce.into(), sealed)
        .map_err(|_| damaged())
}

fn open_key(key: &Key, data: &[u8]) -> Option<Key> {
    let plain = Zeroizing::new(open(key, data).ok()?);
    let mut out = Zeroizing::new([0u8; 32]);
    (plain.len() == 32).then(|| out.copy_from_slice(&plain))?;
    Some(out)
}

fn random_key() -> Key {
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut key[..]).expect("no randomness for a key");
    key
}

fn derive(password: &str, salt: &[u8], (m, t, p): (u32, u32, u32)) -> Result<Key> {
    let params = Params::new(m, t, p, Some(32)).map_err(|e| anyhow!("argon2: {e}"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut key[..])
        .map_err(|e| anyhow!("argon2: {e}"))?;
    Ok(key)
}

/// The key a restarting Nido hands the data key over with: from a secret only the two of them
/// hold, the app's window token.
fn session_key(secret: &str) -> Key {
    Zeroizing::new(sha256::Hash::hash(format!("nido-sesion:{secret}").as_bytes()).to_byte_array())
}

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// Whether a data dir's file speaks of the wallets, a leftover of a half-done write included.
pub(crate) fn is_wallet_file(mut name: &str) -> bool {
    // Converting a temporary wallet file can itself be interrupted.
    while let Some(base) = name
        .strip_suffix(".tmp")
        .or_else(|| name.strip_suffix(".nuevo"))
    {
        name = base;
    }
    if matches!(name, "core-wallets.json" | "wallet-names.json") {
        return true;
    }
    let id = name
        .strip_suffix(".meta.json")
        .or_else(|| name.strip_suffix(".json"));
    id.is_some_and(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The wallet files of `dir`; none when it does not exist (a network never opened). A dir
/// that cannot be listed is an error: its files are not known to be encrypted.
fn wallet_files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        // The app covers every network, including those never opened.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(is_wallet_file) {
            files.push(entry.path());
        }
    }
    // Process a leftover replacement before its original, which reuses that pathname.
    files.sort_unstable_by(|a, b| b.cmp(a));
    Ok(files)
}

/// Plain wallet data can remain after an interrupted migration even if
/// an older config omitted the pending marker. Read at most the file prefix.
/// A missing file or an empty/partial envelope is not evidence of plain text.
fn is_plain(path: &Path) -> bool {
    use std::io::Read;
    let read = || -> io::Result<bool> {
        let metadata = std::fs::symlink_metadata(path)?;
        if metadata.is_dir() {
            return Ok(false);
        }
        if !metadata.is_file() {
            return Ok(true);
        }
        let mut head = Vec::new();
        std::fs::File::open(path)?
            .take(MAGIC.len() as u64)
            .read_to_end(&mut head)?;
        Ok(!MAGIC.starts_with(&head))
    };
    read().unwrap_or_else(|e| e.kind() != io::ErrorKind::NotFound)
}

/// Write beside `path` first, then rename it over, so a stop never leaves half a file.
fn replace(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".nuevo");
    let tmp = path.with_file_name(name);
    let mut file = private_replacement(&tmp)?;
    io::Write::write_all(&mut file, contents)?;
    // On disk before the rename: a power cut never leaves the key's file empty.
    file.sync_all()?;
    std::fs::rename(&tmp, path)?;
    #[cfg(unix)]
    std::fs::File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all()?;
    Ok(())
}

/// Turn every wallet file of `dirs` encrypted with `to`, or plain without it. Encrypted files
/// are opened with `from`. Called with the locks held alone.
fn convert(dirs: &[PathBuf], from: Option<&Key>, to: Option<&Key>) -> Result<()> {
    // Enumerate all networks before modifying any file. In particular,
    // a directory error must not leave the others partially decrypted.
    let files = dirs
        .iter()
        .map(|dir| wallet_files(dir))
        .collect::<io::Result<Vec<_>>>()?;
    for path in files.into_iter().flatten() {
        if !std::fs::symlink_metadata(&path)?.is_file() {
            bail!("Not a regular wallet file: {path:?}");
        }
        let data = std::fs::read(&path)?;
        let sealed = data.starts_with(MAGIC);
        let out = match (sealed, from, to) {
            (true, _, Some(_)) | (false, _, None) => continue,
            (false, _, Some(to)) => seal(to, &data),
            (true, Some(from), None) => Zeroizing::new(open(from, &data)?).to_vec(),
            (true, None, None) => bail!("{path:?} is encrypted and there is no key to open it"),
        };
        replace(&path, &out)?;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Encryption {
    Off,
    Pending,
    Complete,
}

/// The encryption of the wallets of one Nido: one password for every data dir it covers.
#[derive(Clone)]
pub struct Vault {
    /// Where `cifrado.json` lives: the app's folder, for every network, or `--data-dir`.
    home: PathBuf,
    /// The data dirs whose wallet files it covers.
    dirs: Vec<PathBuf>,
}

impl Vault {
    /// Hash passwords and convert wallet files off the async runtime. Keep at most one
    /// operation active, even if a caller disconnects while its operation is running.
    pub async fn password_operation(
        &self,
        operation: impl FnOnce(Vault) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
        let permit = SLOTS.acquire().await?;
        let vault = self.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            operation(vault)
        })
        .await?
    }

    /// The vault of `dirs`, shut when its wallets are encrypted.
    pub fn open(home: PathBuf, dirs: Vec<PathBuf>) -> Vault {
        let vault = Vault { home, dirs };
        if vault.has_password() {
            vault.set(Some(Lock::Shut));
        }
        vault
    }

    pub fn encryption(&self) -> Encryption {
        match self.config() {
            Ok(None) => Encryption::Off,
            Ok(Some(config)) if !config.pending && !self.has_plain_files() => Encryption::Complete,
            // Until the config can be read, do not claim that conversion completed.
            _ => Encryption::Pending,
        }
    }

    /// An unreadable directory or file cannot be reported as encrypted.
    fn has_plain_files(&self) -> bool {
        self.dirs
            .iter()
            .any(|dir| wallet_files(dir).map_or(true, |files| files.iter().any(|p| is_plain(p))))
    }

    pub fn has_password(&self) -> bool {
        self.home.join(CONFIG).exists()
    }

    /// Left without a password on purpose, when it was offered or by removing it.
    pub fn skipped(&self) -> bool {
        self.home.join(SKIPPED).exists()
    }

    pub fn skip(&self) -> io::Result<()> {
        std::fs::create_dir_all(&self.home)?;
        std::fs::write(self.home.join(SKIPPED), "")
    }

    /// Not encrypted, with wallet files already written in plain text.
    pub fn plain_wallets(&self) -> bool {
        !self.has_password()
            && self
                .dirs
                .iter()
                .any(|dir| wallet_files(dir).map_or(true, |files| !files.is_empty()))
    }

    /// Encrypted and still waiting for the password.
    pub fn locked(&self) -> bool {
        let locks = LOCKS.read().unwrap();
        self.dirs
            .iter()
            .any(|dir| matches!(locks.get(dir), Some(Lock::Shut)))
    }

    #[cfg(target_os = "macos")]
    pub fn session_open(&self) -> bool {
        let locks = LOCKS.read().unwrap();
        !self.dirs.is_empty()
            && self
                .dirs
                .iter()
                .all(|dir| matches!(locks.get(dir), Some(Lock::Open(_))))
    }

    fn set(&self, lock: Option<Lock>) {
        let mut locks = LOCKS.write().unwrap();
        for dir in &self.dirs {
            match &lock {
                Some(lock) => locks.insert(dir.clone(), lock.clone()),
                None => locks.remove(dir),
            };
        }
    }

    fn config(&self) -> Result<Option<Config>> {
        match std::fs::read_to_string(self.home.join(CONFIG)) {
            Ok(json) => Ok(Some(serde_json::from_str(&json)?)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// The data key `password` unwraps, if it is the right one.
    fn data_key(config: &Config, password: &str) -> Result<Option<Key>> {
        let salt = B64.decode(&config.salt)?;
        let wrapping = derive(password, &salt, (config.m_kib, config.t, config.p))?;
        Ok(open_key(&wrapping, &B64.decode(&config.key)?))
    }

    fn checks(config: &Config, key: &Key) -> bool {
        B64.decode(&config.check)
            .is_ok_and(|check| open(key, &check).is_ok_and(|c| c == CHECK))
    }

    fn wrapped_config(password: &str, key: &Key, pending: bool) -> Result<Config> {
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).expect("no randomness for a salt");
        let (m_kib, t, p) = COST;
        Ok(Config {
            version: 1,
            pending,
            m_kib,
            t,
            p,
            salt: B64.encode(salt),
            key: B64.encode(seal(&derive(password, &salt, COST)?, &key[..])),
            check: B64.encode(seal(key, CHECK)),
        })
    }

    fn write_config(&self, config: &Config) -> Result<()> {
        std::fs::create_dir_all(&self.home)?;
        replace(
            &self.home.join(CONFIG),
            serde_json::to_string_pretty(config)?.as_bytes(),
        )?;
        Ok(())
    }

    /// Finish an interrupted conversion before reporting success. The wrapped key is already
    /// durable. An active session keeps writing with it; a new session stays shut on failure.
    fn finish_encryption(&self, config: &mut Config, key: &Key) -> Result<()> {
        if let Err(e) = convert(&self.dirs, Some(key), Some(key)) {
            if !config.pending {
                // Record a failure discovered when checking a previously completed conversion.
                config.pending = true;
                self.write_config(config)?;
            }
            return Err(e.context("Wallet file encryption is incomplete"));
        }
        if config.pending {
            crate::logs::keep_safe_and_forget(&self.dirs)
                .context("Wallet encryption is incomplete: could not remove old wallet logs")?;
            config.pending = false;
            self.write_config(config)?;
        }
        Ok(())
    }

    fn unlock_with(
        &self,
        locks: &mut BTreeMap<PathBuf, Lock>,
        mut config: Config,
        key: Key,
    ) -> Result<()> {
        self.finish_encryption(&mut config, &key)?;
        for dir in &self.dirs {
            locks.insert(dir.clone(), Lock::Open(key.clone()));
        }
        Ok(())
    }

    /// Reauthenticate the desktop only. Never change wallet keys, files or scan state.
    #[cfg(target_os = "macos")]
    pub fn verify_screen_password(&self, password: &str) -> Result<()> {
        let config = self.config()?.ok_or(WrongPassword)?;
        Self::data_key(&config, password)?
            .filter(|key| Self::checks(&config, key))
            .ok_or(WrongPassword)?;
        Ok(())
    }

    /// Open the wallets with the user's password. Wrong is an error.
    pub fn unlock(&self, password: &str) -> Result<()> {
        let mut locks = LOCKS.write().unwrap();
        let Some(config) = self.config()? else {
            return Ok(());
        };
        let key = Self::data_key(&config, password)?
            .filter(|k| Self::checks(&config, k))
            .ok_or(WrongPassword)?;
        self.unlock_with(&mut locks, config, key)
    }

    /// Encrypt the wallets with `new`, change their password, or decrypt them with `None`.
    /// Encrypted wallets need their `current` password, and must be unlocked.
    pub fn set_password(&self, new: Option<&str>, current: Option<&str>) -> Result<()> {
        let mut locks = LOCKS.write().unwrap();
        let Some(mut config) = self.config()? else {
            let Some(new) = new else { return Ok(()) };
            let key = random_key();
            let mut config = Self::wrapped_config(new, &key, true)?;
            // The config first: files encrypted without it would be lost.
            self.write_config(&config)?;
            crate::logs::keep_safe();
            for dir in &self.dirs {
                locks.insert(dir.clone(), Lock::Open(key.clone()));
            }
            return self.finish_encryption(&mut config, &key);
        };
        if self
            .dirs
            .iter()
            .any(|dir| matches!(locks.get(dir), Some(Lock::Shut)))
        {
            bail!("Nido is locked: unlock it first");
        }
        let key = Self::data_key(&config, current.unwrap_or_default())?
            .filter(|k| Self::checks(&config, k))
            .ok_or(WrongPassword)?;
        match new {
            Some(new) => {
                // Recheck the files before changing the password, including
                // those restored after a previously successful conversion.
                if config.pending || self.has_plain_files() {
                    self.finish_encryption(&mut config, &key)?;
                }
                self.write_config(&Self::wrapped_config(new, &key, false)?)
            }
            None => {
                config.pending = true;
                self.write_config(&config)?;
                // The files first: plain ones are read with or without the config.
                convert(&self.dirs, Some(&key), None)?;
                self.skip()?;
                std::fs::remove_file(self.home.join(CONFIG))?;
                for dir in &self.dirs {
                    locks.remove(dir);
                }
                crate::logs::tell_wallets();
                Ok(())
            }
        }
    }

    /// Delete every wallet file and the password: Nido starts again with no wallets.
    pub fn forget(&self) -> Result<()> {
        let mut locks = LOCKS.write().unwrap();
        for dir in &self.dirs {
            for path in wallet_files(dir)? {
                std::fs::remove_file(path)?;
            }
        }
        for name in [CONFIG, SESSION] {
            match std::fs::remove_file(self.home.join(name)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }
        for dir in &self.dirs {
            locks.remove(dir);
        }
        Ok(())
    }

    /// Leave the data key, encrypted with `secret`, for the Nido that replaces this one.
    pub fn hand_over(&self, secret: &str) -> Result<()> {
        if secret.is_empty() {
            bail!("an empty secret would hand the key to anyone");
        }
        let locks = LOCKS.read().unwrap();
        let Some(Lock::Open(key)) = self.dirs.first().and_then(|dir| locks.get(dir)) else {
            return Ok(());
        };
        replace(
            &self.home.join(SESSION),
            &seal(&session_key(secret), &key[..]),
        )?;
        Ok(())
    }

    /// Unlock with the data key the previous Nido left, if `secret` opens it. It is used
    /// once: without the secret it is only thrown away.
    pub fn take_over(&self, secret: Option<&str>) -> bool {
        let mut locks = LOCKS.write().unwrap();
        let path = self.home.join(SESSION);
        let Ok(data) = std::fs::read(&path) else {
            return false;
        };
        let _ = std::fs::remove_file(&path);
        let Some(secret) = secret.filter(|s| !s.is_empty()) else {
            return false;
        };
        let Ok(Some(config)) = self.config() else {
            return false;
        };
        match open_key(&session_key(secret), &data).filter(|k| Self::checks(&config, k)) {
            Some(key) => {
                if let Err(e) = self.unlock_with(&mut locks, config, key) {
                    tracing::warn!("no se pudo completar el cifrado de las wallets: {e:#}");
                    return false;
                }
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test's folder, removed when the test ends.
    struct Home(PathBuf);

    impl std::ops::Deref for Home {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn dir() -> Home {
        let mut name = [0u8; 8];
        getrandom::fill(&mut name).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "nido-vault-{}",
            B64.encode(name).replace(['/', '+', '='], "")
        ));
        std::fs::create_dir_all(dir.join("mainnet")).unwrap();
        std::fs::create_dir_all(dir.join("signet")).unwrap();
        Home(dir)
    }

    fn vault(home: &Path) -> Vault {
        Vault::open(
            home.to_path_buf(),
            vec![home.join("mainnet"), home.join("signet")],
        )
    }

    const DESC: &str = "wpkh([d34db33f/84h/0h/0h]xpub-de-prueba/0/*)";

    const FIXTURE_CONFIG: &str = r#"{
  "version": 1,
  "m_kib": 8,
  "t": 1,
  "p": 1,
  "salt": "8QOc4lyKe8R3YX6kvjl2ZQ==",
  "key": "TklETy1DSUZSQURPLTEKPemVh4XQCi2jeKEwpNSdO8dMyQViOk4VEBVQ4QRvISaobSkkk31jFc+AG3Ut9RvXraVb67Zp89m7NWLeS2ggN/XoZ4uBEEEp",
  "check": "TklETy1DSUZSQURPLTEKRud3aHNwQQNGostqHw+3Wm2SSOmc8yzFvFkC8e3Hb4Waw/Ws4c1awOm5G1U="
}"#;
    const FIXTURE_WALLETS: &str = "TklETy1DSUZSQURPLTEKnmmsJtrAmrNR/5ucjznenUi/RDqoFKczl/Xo4WU69gmLbY8Hqj6NAyPl7Y2nanTEWRsaqWyJBSXoENKrtop4m4LU0V6w8pdETO42YVAlkc1dit1u";

    fn has_plain(home: &Path, needle: &str) -> bool {
        ["mainnet", "signet"]
            .iter()
            .flat_map(|n| wallet_files(&home.join(n)).unwrap())
            .any(|p| String::from_utf8_lossy(&std::fs::read(p).unwrap()).contains(needle))
    }

    #[test]
    fn a_password_encrypts_every_wallet_file_and_leaves_the_rest() {
        let home = dir();
        let wallets = home.join("mainnet/core-wallets.json");
        std::fs::write(
            &wallets,
            format!("{{\"cormorant\":[{{\"desc\":\"{DESC}\"}}]}}"),
        )
        .unwrap();
        std::fs::write(home.join("signet/0123456789abcdef.json"), DESC).unwrap();
        std::fs::write(
            home.join("signet/0123456789abcdef.meta.json"),
            "{\"start_height\":840000}",
        )
        .unwrap();
        std::fs::write(
            home.join("mainnet/wallet-names.json"),
            "{\"a\":\"ahorros\"}",
        )
        .unwrap();
        std::fs::write(home.join("mainnet/headers-bitcoin.dat"), "cabeceras").unwrap();

        let v = vault(&home);
        assert!(!v.has_password());
        v.set_password(Some("secreta"), None).unwrap();
        assert!(v.has_password() && !v.locked());
        #[cfg(unix)]
        for file in [home.join(CONFIG), wallets.clone()] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600,
                "{file:?}"
            );
        }
        assert!(
            !has_plain(&home, "xpub-de-prueba")
                && !has_plain(&home, "840000")
                && !has_plain(&home, "ahorros")
        );
        assert_eq!(
            std::fs::read_to_string(home.join("mainnet/headers-bitcoin.dat")).unwrap(),
            "cabeceras"
        );
        // Unlocked, Nido still reads them, and what it writes is encrypted.
        assert!(read_to_string(&wallets).unwrap().contains(DESC));
        write(&wallets, "{\"otra\":[]}").unwrap();
        assert!(!String::from_utf8_lossy(&std::fs::read(&wallets).unwrap()).contains("otra"));
        assert_eq!(read_to_string(&wallets).unwrap(), "{\"otra\":[]}");
    }

    #[test]
    fn a_new_start_is_locked_until_the_right_password() {
        let home = dir();
        let wallets = home.join("mainnet/core-wallets.json");
        std::fs::write(&wallets, DESC).unwrap();
        vault(&home).set_password(Some("secreta"), None).unwrap();

        let v = vault(&home);
        assert!(v.locked());
        assert_eq!(
            read(&wallets).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            write(&wallets, "x").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied,
            "nothing written plain"
        );
        assert!(v.unlock("otra").is_err());
        assert!(v.locked());
        v.unlock("secreta").unwrap();
        assert!(!v.locked());
        assert_eq!(read_to_string(&wallets).unwrap(), DESC);
    }

    #[test]
    fn changing_the_password_keeps_the_files_and_the_old_one_stops_working() {
        let home = dir();
        let wallets = home.join("signet/core-wallets.json");
        std::fs::write(&wallets, DESC).unwrap();
        let v = vault(&home);
        v.set_password(Some("vieja"), None).unwrap();
        let before = std::fs::read(&wallets).unwrap();
        assert!(
            v.set_password(Some("nueva"), Some("mala")).is_err(),
            "the current one is needed"
        );
        v.set_password(Some("nueva"), Some("vieja")).unwrap();
        assert_eq!(
            std::fs::read(&wallets).unwrap(),
            before,
            "only cifrado.json changes"
        );

        let v = vault(&home);
        assert!(v.unlock("vieja").is_err());
        v.unlock("nueva").unwrap();
        assert_eq!(read_to_string(&wallets).unwrap(), DESC);
    }

    #[test]
    fn removing_the_password_decrypts_every_file() {
        let home = dir();
        let wallets = home.join("mainnet/core-wallets.json");
        std::fs::write(&wallets, DESC).unwrap();
        let v = vault(&home);
        v.set_password(Some("secreta"), None).unwrap();
        v.set_password(None, Some("secreta")).unwrap();
        assert!(!v.has_password() && !v.locked());
        assert_eq!(std::fs::read_to_string(&wallets).unwrap(), DESC);
        assert!(!vault(&home).locked());
    }

    #[test]
    fn forgetting_deletes_the_wallets_and_the_password() {
        let home = dir();
        std::fs::write(home.join("mainnet/core-wallets.json"), DESC).unwrap();
        std::fs::write(home.join("signet/0123456789abcdef.json"), DESC).unwrap();
        std::fs::write(home.join("mainnet/peers-bitcoin.txt"), "1.2.3.4").unwrap();
        vault(&home).set_password(Some("secreta"), None).unwrap();

        let v = vault(&home);
        v.forget().unwrap();
        assert!(!v.has_password() && !v.locked());
        assert!(
            wallet_files(&home.join("mainnet")).unwrap().is_empty()
                && wallet_files(&home.join("signet")).unwrap().is_empty()
        );
        assert!(
            home.join("mainnet/peers-bitcoin.txt").exists(),
            "public data stays"
        );
        write(&home.join("mainnet/core-wallets.json"), "{}").unwrap();
        assert_eq!(
            std::fs::read_to_string(home.join("mainnet/core-wallets.json")).unwrap(),
            "{}"
        );
    }

    #[test]
    fn reads_the_v1_envelope_written_by_nido_013_beta() {
        // Generated by the original 0.1.3-beta code with a synthetic wallet and production KDF costs.
        let home = dir();
        let config = serde_json::json!({
            "version": 1, "m_kib": 65536, "t": 3, "p": 1,
            "salt": "8ncrvpVBCJtOiQGh25CvIQ==",
            "key": "TklETy1DSUZSQURPLTEK5bpS/lBD3BIvTD2LnSPIwf+xv0flLhOgvNctpwmlyY4zxbQnGwY0PSw/c93zaC3bt76OiUN0aXVHc0JUiZMokT8hkQwej11f",
            "check": "TklETy1DSUZSQURPLTEKCCQ0/qjb1p4e1c/nlDDtmoqkYu/eKFh80rjeoiOsoO4brLPQ3TPf/AwjshE="
        });
        std::fs::write(home.join(CONFIG), serde_json::to_vec(&config).unwrap()).unwrap();
        let wallet = home.join("mainnet/core-wallets.json");
        let data = B64.decode("TklETy1DSUZSQURPLTEKnQsAmX0ai4CtgFKqkKxA2NwH0AP0+UinqCRcwDYdRX/XOZqO+qlc51W5QsqBqtH3Hq2BF8QvJ2vNAJCbFvc46A==").unwrap();
        std::fs::write(&wallet, &data).unwrap();

        let vault = vault(&home);
        vault.unlock("nido-fixture-compatibility").unwrap();
        assert_eq!(
            read_to_string(&wallet).unwrap(),
            r#"{"legacy-watch-only":[]}"#
        );
        assert_eq!(std::fs::read(wallet).unwrap(), data);
    }

    #[test]
    fn an_older_config_is_checked_once_before_claiming_encryption_completed() {
        let home = dir();
        let wallets = home.join("signet/core-wallets.json");
        let path = home.join(CONFIG);
        vault(&home).set_password(Some("secreta"), None).unwrap();
        let mut old: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        old.as_object_mut().unwrap().remove("pending");
        std::fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
        std::fs::write(&wallets, DESC).unwrap();
        std::fs::write(home.join("mainnet/nido.log"), "private").unwrap();

        let v = vault(&home);
        assert!(matches!(v.encryption(), Encryption::Pending));
        v.unlock("secreta").unwrap();
        assert!(matches!(v.encryption(), Encryption::Complete));
        assert_eq!(read_to_string(&wallets).unwrap(), DESC);
        assert!(!has_plain(&home, "xpub-de-prueba"));
        assert!(!home.join("mainnet/nido.log").exists());
    }

    #[test]
    fn an_interrupted_encryption_is_finished_on_unlock() {
        let home = dir();
        let wallets = home.join("mainnet/core-wallets.json");
        vault(&home).set_password(Some("secreta"), None).unwrap();
        // As if Nido stopped between writing the config and encrypting this file.
        std::fs::write(&wallets, DESC).unwrap();
        let v = vault(&home);
        v.unlock("secreta").unwrap();
        assert!(!has_plain(&home, "xpub-de-prueba"));
        assert_eq!(read_to_string(&wallets).unwrap(), DESC);
    }

    #[test]
    fn a_failed_encryption_is_an_error_and_is_finished_on_the_next_unlock() {
        let home = dir();
        let wallets = home.join("mainnet/core-wallets.json");
        std::fs::write(&wallets, DESC).unwrap();
        // Where the encrypted copy is written first: a folder, so writing it fails.
        let obstruction = home.join("mainnet/core-wallets.json.nuevo");
        std::fs::create_dir(&obstruction).unwrap();

        let v = vault(&home);
        let err = v.set_password(Some("secreta"), None).unwrap_err();
        assert!(
            err.to_string().contains("encryption is incomplete"),
            "{err}"
        );
        assert!(v.has_password() && v.encryption() == Encryption::Pending && !v.locked());
        assert_eq!(
            std::fs::read_to_string(&wallets).unwrap(),
            DESC,
            "still plain"
        );
        assert!(v.unlock("secreta").is_err(), "still failing");
        assert!(
            v.set_password(Some("otra"), Some("secreta")).is_err(),
            "nor changed while a file is plain"
        );

        let v = vault(&home);
        assert!(v.locked() && v.encryption() == Encryption::Pending);
        // Keep 1.5's stronger guarantee: a newly started process stays locked
        // until the original password finishes conversion and log cleanup.
        assert!(v.unlock("secreta").is_err());
        assert!(v.locked() && v.encryption() == Encryption::Pending);
        std::fs::remove_dir(&obstruction).unwrap();
        let v = vault(&home);
        v.unlock("secreta").unwrap();
        assert!(v.encryption() == Encryption::Complete);
        assert!(!has_plain(&home, "xpub-de-prueba"));
        assert_eq!(read_to_string(&wallets).unwrap(), DESC);
    }

    #[test]
    fn plain_and_encrypted_files_are_told_apart() {
        let home = dir();
        let file = home.join("mainnet/core-wallets.json");
        for (contents, plain) in [
            (&b""[..], false),
            (DESC.as_bytes(), true),
            (&MAGIC[..4], false),
            (MAGIC, false),
        ] {
            std::fs::write(&file, contents).unwrap();
            assert_eq!(
                is_plain(&file),
                plain,
                "{:?}",
                String::from_utf8_lossy(contents)
            );
        }
        assert!(
            !is_plain(&home.join("mainnet")),
            "a folder holds nothing plain"
        );
        assert!(!is_plain(&home.join("mainnet/missing.json")));
    }

    /// A vault in the format of Nido 0.1.3 (version 1), with the tests' Argon2 cost: password
    /// "secreta", and `core-wallets.json` holding DESC. It must keep opening.
    #[test]
    fn a_vault_of_version_1_still_opens() {
        let home = dir();
        std::fs::write(home.join(CONFIG), FIXTURE_CONFIG).unwrap();
        let wallets = home.join("mainnet/core-wallets.json");
        std::fs::write(&wallets, B64.decode(FIXTURE_WALLETS).unwrap()).unwrap();
        let v = vault(&home);
        // A v1 config without the durable marker is checked once at unlock.
        assert!(v.locked() && v.encryption() == Encryption::Pending);
        assert!(v.unlock("otra").is_err());
        v.unlock("secreta").unwrap();
        assert!(v.encryption() == Encryption::Complete);
        assert_eq!(read_to_string(&wallets).unwrap(), DESC);
    }

    #[test]
    fn a_completed_vault_rechecks_restored_files_before_a_password_change() {
        let home = dir();
        let wallet = home.join("mainnet/core-wallets.json");
        let v = vault(&home);
        v.set_password(Some("secreta"), None).unwrap();
        assert!(v.encryption() == Encryption::Complete);
        std::fs::write(&wallet, DESC).unwrap();
        assert!(v.encryption() == Encryption::Pending);
        v.set_password(Some("otra"), Some("secreta")).unwrap();
        assert!(v.encryption() == Encryption::Complete);
        assert!(std::fs::read(&wallet).unwrap().starts_with(MAGIC));
        let v = vault(&home);
        v.unlock("otra").unwrap();
        assert_eq!(read_to_string(&wallet).unwrap(), DESC);
    }

    #[test]
    fn a_restart_hands_the_key_over_once_and_only_with_the_secret() {
        let home = dir();
        let wallets = home.join("mainnet/core-wallets.json");
        std::fs::write(&wallets, DESC).unwrap();
        let v = vault(&home);
        v.set_password(Some("secreta"), None).unwrap();
        v.hand_over("token-de-la-ventana").unwrap();
        assert!(!String::from_utf8_lossy(&std::fs::read(home.join(SESSION)).unwrap()).is_empty());

        let next = vault(&home);
        assert!(!next.take_over(Some("otro-token")));
        assert!(next.locked());
        assert!(
            !home.join(SESSION).exists(),
            "a wrong secret uses it up too"
        );

        v.unlock("secreta").unwrap();
        v.hand_over("token-de-la-ventana").unwrap();
        let next = vault(&home);
        assert!(next.take_over(Some("token-de-la-ventana")));
        assert!(!next.locked());
        assert_eq!(read_to_string(&wallets).unwrap(), DESC);
        assert!(!home.join(SESSION).exists());
    }

    #[test]
    fn wallet_files_are_told_apart() {
        for name in [
            "core-wallets.json",
            "core-wallets.json.tmp",
            "wallet-names.json",
            "0123456789abcdef.json",
            "0123456789abcdef.meta.json",
            "0123456789abcdef.json.nuevo",
            "0123456789abcdef.json.tmp.nuevo",
        ] {
            assert!(is_wallet_file(name), "{name}");
        }
        for name in [
            "headers-bitcoin.dat",
            "peers-bitcoin.txt",
            "nido.log",
            "filtros",
            "clave",
            "meta.json",
            "0123.json",
        ] {
            assert!(!is_wallet_file(name), "{name}");
        }
    }
}
