//! macOS desktop only. Download and reveal verified ZIPs. Installing on
//! a clean quit is a separate opt-in and never launches downloaded code.
mod install;
use ring::{digest, signature};
use serde::Deserialize;
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

const CURRENT: &str = env!("CARGO_PKG_VERSION");
const LOCAL: &str = "/Users/Shared/nidoplusplus-updates";
const MANIFEST: &str = "manifest.json";
const MAX_MANIFEST: u64 = 4096;
const MAX_ZIP: u64 = 256 * 1024 * 1024;
const ARCH: &str = if cfg!(target_arch = "aarch64") {
    "arm64"
} else {
    "x86_64"
};
type Result<T> = std::result::Result<T, &'static str>;

fn pinned_key(value: Option<&str>) -> Result<[u8; 32]> {
    let key = hex(value.ok_or("config")?).map_err(|_| "config")?;
    if key == [0; 32] {
        return Err("config");
    }
    Ok(key)
}

fn hex<const N: usize>(s: &str) -> Result<[u8; N]> {
    if s.len() != 2 * N
        || !s
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("invalid");
    }
    let mut bytes = [0; N];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| "invalid")?;
    }
    Ok(bytes)
}

// Only stable, canonical versions. These strings are also used as filename components.
fn version(text: &str) -> Result<[u32; 3]> {
    let mut parts = text.split('.');
    let mut out = [0; 3];
    for part in &mut out {
        let n = parts.next().ok_or("invalid")?;
        *part = n.parse().map_err(|_| "invalid")?;
        if part.to_string() != n {
            return Err("invalid");
        }
    }
    parts.next().is_none().then_some(out).ok_or("invalid")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    message: String,
    signature: String,
}

#[derive(Deserialize, Debug, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
struct Release {
    format: String,
    version: String,
    arch: String,
    size: u64,
    sha256: String,
}

impl Release {
    fn verify(key: &[u8; 32], bytes: &[u8]) -> Result<Self> {
        let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| "invalid")?;
        signature::UnparsedPublicKey::new(&signature::ED25519, key)
            .verify(
                envelope.message.as_bytes(),
                &hex::<64>(&envelope.signature)?,
            )
            .map_err(|_| "invalid")?;
        let release: Self = serde_json::from_str(&envelope.message).map_err(|_| "invalid")?;
        if release.format != "nidoplusplus-macos-zip-v1"
            || !(release.arch == ARCH || release.arch == "universal")
            || !(1..=MAX_ZIP).contains(&release.size)
        {
            return Err("invalid");
        }
        version(&release.version)?;
        hex::<32>(&release.sha256)?;
        Ok(release)
    }

    fn filename(&self) -> String {
        format!("nidoplusplus-{}-{}.zip", self.version, self.arch)
    }

    fn verify_zip(&self, path: &Path) -> Result<()> {
        let mut file = regular(path, self.size).map_err(|_| "invalid")?;
        let mut hash = digest::Context::new(&digest::SHA256);
        let mut buf = [0u8; 64 * 1024];
        let mut size = 0;
        loop {
            let n = file.read(&mut buf).map_err(|_| "storage")?;
            if n == 0 {
                break;
            }
            size += n as u64;
            if size > self.size {
                return Err("invalid");
            }
            hash.update(&buf[..n]);
        }
        if size != self.size || hash.finish().as_ref() != hex::<32>(&self.sha256)? {
            return Err("invalid");
        }
        Ok(())
    }
}

// A different account may write in /Users/Shared. Avoid FIFOs and symlinks,
// including symlinks in path components. Enforce the limit again while reading.
fn regular(path: &Path, max: u64) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > max {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

fn copy_limited(input: impl Read, out: &mut impl Write, limit: u64) -> Result<()> {
    let n = io::copy(&mut input.take(limit + 1), out).map_err(|_| "storage")?;
    (n <= limit).then_some(()).ok_or("invalid")
}

fn read_optional(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    match regular(path, limit) {
        Ok(f) => copy_limited(f, &mut bytes, limit)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("storage"),
    }
    Ok(Some(bytes))
}

// Exclusive creation, owner-only permissions and atomic promotion. Interrupted
// downloads have a separate extension and can never be offered to Finder.
fn atomic(path: &Path, write: impl FnOnce(&mut File, &Path) -> Result<()>) -> Result<()> {
    let temp = path.with_extension("part");
    let _ = fs::remove_file(&temp);
    let mut f = File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW_ANY)
        .open(&temp)
        .map_err(|_| "storage")?;
    let result = write(&mut f, &temp)
        .and_then(|_| f.sync_all().map_err(|_| "storage"))
        .and_then(|_| fs::rename(&temp, path).map_err(|_| "storage"));
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

enum Source {
    Local(PathBuf),
    Https(&'static str),
}

impl Source {
    fn configured(feed: Option<&'static str>) -> Result<Self> {
        let Some(url) = feed else {
            return Ok(Self::Local(LOCAL.into()));
        };
        let uri = url.parse::<axum::http::Uri>().map_err(|_| "config")?;
        if !url.starts_with("https://")
            || uri.host().is_none_or(str::is_empty)
            || url.ends_with('/')
            || url.contains(['@', '#', '?', '\\', '%'])
            || uri.path().split('/').any(|p| matches!(p, "." | ".."))
        {
            return Err("config");
        }
        Ok(Self::Https(url))
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Local(_) => "local",
            Self::Https(
                "https://raw.githubusercontent.com/enriquegrx/nido/updates-macos-arm64",
            ) => "github",
            Self::Https(_) => "https",
        }
    }

    fn fetch(&self, filename: &str, limit: u64, out: &mut impl Write) -> Result<()> {
        match self {
            Self::Local(dir) => {
                let input = regular(&dir.join(filename), limit).map_err(|_| "invalid")?;
                copy_limited(input, out, limit)
            }
            Self::Https(base) => {
                if crate::macos_vpn::required() {
                    return Err("vpn");
                }
                // Disable curlrc, proxies, redirects and URL globbing. Neither
                // the manifest nor an RPC request gets to choose a URL.
                let mut child = Command::new("/usr/bin/curl")
                    .env_clear()
                    .args([
                        "-q",
                        "--silent",
                        "--fail",
                        "--globoff",
                        "--proto",
                        "=https",
                        "--location",
                        "--max-redirs",
                        "0",
                        "--connect-timeout",
                        "10",
                        "--max-time",
                        "180",
                        "--max-filesize",
                        &limit.to_string(),
                        "--url",
                        &format!("{base}/{filename}"),
                    ])
                    .stdin(Stdio::null())
                    .stderr(Stdio::null())
                    .stdout(Stdio::piped())
                    .spawn()
                    .map_err(|_| "network")?;
                let result = copy_limited(child.stdout.take().unwrap(), out, limit);
                if result.is_err() {
                    let _ = child.kill();
                }
                let status = child.wait().map_err(|_| "network")?;
                result?;
                status.success().then_some(()).ok_or("network")
            }
        }
    }
}

struct Config {
    key: [u8; 32],
    source: Source,
    cache: PathBuf,
}

impl Config {
    fn load() -> Result<Self> {
        let key = pinned_key(option_env!("NIDOPLUSPLUS_UPDATE_PUBLIC_KEY"))?;
        let source = Source::configured(option_env!("NIDOPLUSPLUS_UPDATE_FEED"))?;
        let base = crate::desktop::base_dir(|k| std::env::var(k).ok()).ok_or("storage")?;
        if !base.is_absolute() {
            return Err("storage");
        }
        let mut cache = base;
        for component in ["Updates", source.name()] {
            cache.push(component);
            match fs::DirBuilder::new().mode(0o700).create(&cache) {
                Ok(()) => (),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                Err(_) => return Err("storage"),
            }
            let info = fs::symlink_metadata(&cache).map_err(|_| "storage")?;
            // SAFETY: geteuid has no arguments or preconditions.
            if !info.is_dir()
                || info.mode() & 0o077 != 0
                || info.uid() != unsafe { libc::geteuid() }
            {
                return Err("storage");
            }
        }
        Ok(Self { key, source, cache })
    }

    fn accepted(&self) -> Result<Option<Release>> {
        read_optional(&self.cache.join(MANIFEST), MAX_MANIFEST)?
            .map(|bytes| Release::verify(&self.key, &bytes))
            .transpose()
    }

    fn check(&self) -> Result<Phase> {
        let previous = self.accepted()?;
        let data = match &self.source {
            Source::Local(dir) => {
                let Some(data) = read_optional(&dir.join(MANIFEST), MAX_MANIFEST)? else {
                    if let Some(release) = previous
                        && version(&release.version)? > version(CURRENT)?
                    {
                        release.verify_zip(&self.cache.join(release.filename()))?;
                        return Ok(Phase::Ready(release));
                    }
                    return Ok(Phase::Idle);
                };
                data
            }
            Source::Https(_) => {
                let mut data = Vec::new();
                self.source.fetch(MANIFEST, MAX_MANIFEST, &mut data)?;
                data
            }
        };
        let next = Release::verify(&self.key, &data)?;
        let number = version(&next.version)?;
        // Also reject replays below the newest staged release, even if it
        // has not been installed yet. A version always denotes the same bytes.
        if number < version(CURRENT)? {
            return Err("invalid");
        }
        if let Some(last) = &previous
            && last != &next
            && version(&last.version)? >= number
        {
            return Err("invalid");
        }
        if number == version(CURRENT)? {
            return Ok(Phase::Current);
        }
        let name = next.filename();
        let package = self.cache.join(&name);
        if next.verify_zip(&package).is_err() {
            atomic(&package, |file, temp| {
                self.source.fetch(&name, next.size, file)?;
                next.verify_zip(temp)
            })?;
        }
        if previous.as_ref() != Some(&next) {
            atomic(&self.cache.join(MANIFEST), |f, _| {
                f.write_all(&data).map_err(|_| "storage")
            })?;
            if let Some(last) = previous {
                // Both names come from verified manifests in our private cache.
                let _ = fs::remove_file(self.cache.join(last.filename()));
            }
        }
        Ok(Phase::Ready(next))
    }

    fn verified_package(&self, selected: &Release) -> Result<PathBuf> {
        if self.accepted()?.as_ref() != Some(selected)
            || version(&selected.version)? <= version(CURRENT)?
        {
            return Err("invalid");
        }
        let path = self.cache.join(selected.filename());
        selected.verify_zip(&path)?;
        Ok(path)
    }

    fn reveal(&self, selected: Release) -> Result<Phase> {
        let path = self.verified_package(&selected)?;
        if !Command::new("/usr/bin/open")
            .args(["-R"])
            .arg(path)
            .env_clear()
            .status()
            .is_ok_and(|s| s.success())
        {
            return Err("finder");
        }
        Ok(Phase::Ready(selected))
    }
}

enum Phase {
    Idle,
    Checking,
    Current,
    Ready(Release),
    Error(&'static str),
}

struct State {
    automatic: bool,
    install_on_quit: bool,
    phase: Phase,
}

struct Updates {
    config: Config,
    state: Mutex<State>,
}

static UPDATES: OnceLock<Result<Updates>> = OnceLock::new();

pub fn start() {
    let loaded = Config::load().and_then(|config| {
        let automatic = match read_optional(&config.cache.join("automatic"), 1)?.as_deref() {
            Some(b"1") => true,
            Some(b"0") => false,
            None => matches!(config.source, Source::Local(_)),
            _ => return Err("storage"),
        };
        let install_on_quit = install::available()
            && matches!(read_optional(&config.cache.join("install-on-quit"), 1), Ok(Some(v)) if v == b"1");
        Ok(Updates {
            config,
            state: Mutex::new(State {
                automatic,
                install_on_quit,
                phase: Phase::Idle,
            }),
        })
    });
    if UPDATES.set(loaded).is_err() {
        return;
    }
    let Some(Ok(updates)) = UPDATES.get() else {
        return;
    };
    let hours = if matches!(updates.config.source, Source::Local(_)) {
        1
    } else {
        12
    };
    tokio::spawn(async move {
        loop {
            if updates.state.lock().unwrap().automatic {
                check();
            }
            tokio::time::sleep(Duration::from_secs(hours * 3600)).await;
        }
    });
}

pub fn status() -> Value {
    let Some(Ok(updates)) = UPDATES.get() else {
        return json!({"state": "unconfigured", "current": CURRENT, "version": null,
            "automatic": false, "install_available": false, "install_on_quit": false, "channel": null, "error": UPDATES.get().and_then(|r| r.as_ref().err())});
    };
    let state = updates.state.lock().unwrap();
    let (phase, version, error) = match &state.phase {
        Phase::Idle => ("idle", None, None),
        Phase::Checking => ("checking", None, None),
        Phase::Current => ("current", None, None),
        Phase::Ready(r) => ("ready", Some(&r.version), None),
        Phase::Error(e) => ("error", None, Some(e)),
    };
    let available = install::available();
    json!({"state": phase, "current": CURRENT, "version": version,
           "install_available": available, "install_on_quit": available && state.install_on_quit,
           "automatic": state.automatic, "channel": updates.config.source.name(), "error": error})
}

pub fn set_automatic(enabled: bool) -> Value {
    set_preference(false, enabled)
}

pub fn set_install_on_quit(enabled: bool) -> Value {
    if enabled && !install::available() {
        return status();
    }
    set_preference(true, enabled)
}

fn set_preference(install: bool, enabled: bool) -> Value {
    if let Some(Ok(updates)) = UPDATES.get() {
        let mut state = updates.state.lock().unwrap();
        let name = if install {
            "install-on-quit"
        } else {
            "automatic"
        };
        let saved = atomic(&updates.config.cache.join(name), |f, _| {
            f.write_all(if enabled { b"1" } else { b"0" })
                .map_err(|_| "storage")
        });
        match saved {
            Ok(()) if install => state.install_on_quit = enabled,
            Ok(()) => state.automatic = enabled,
            Err(e) => {
                drop(state);
                let mut value = status();
                value["state"] = json!("error");
                value["error"] = json!(e);
                return value;
            }
        }
    }
    if enabled && !install {
        check()
    } else {
        status()
    }
}

pub fn on_clean_exit() {
    let Some(Ok(updates)) = UPDATES.get() else {
        return;
    };
    let Ok(state) = updates.state.lock() else {
        return;
    };
    let Phase::Ready(release) = &state.phase else {
        return;
    };
    if state.install_on_quit
        && matches!(read_optional(&updates.config.cache.join("install-on-quit"), 1), Ok(Some(v)) if v == b"1")
        && install::apply(&updates.config, release).is_err()
    {
        tracing::warn!(target: crate::logs::SAFE, "No se pudo instalar la actualización de Nido al salir. El ZIP sigue disponible.");
    }
}

pub fn check() -> Value {
    schedule(false)
}
pub fn reveal() -> Value {
    schedule(true)
}

fn schedule(reveal: bool) -> Value {
    if let Some(Ok(updates)) = UPDATES.get() {
        let mut state = updates.state.lock().unwrap();
        if !matches!(state.phase, Phase::Checking)
            && (!reveal || matches!(state.phase, Phase::Ready(_)))
        {
            let selected = match &state.phase {
                Phase::Ready(r) if reveal => Some(r.clone()),
                _ => None,
            };
            state.phase = Phase::Checking;
            tokio::task::spawn_blocking(move || {
                let result = match selected {
                    Some(r) => updates.config.reveal(r),
                    None => updates.config.check(),
                };
                updates.state.lock().unwrap().phase = result.unwrap_or_else(Phase::Error);
            });
        }
    }
    status()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn keypair() -> Ed25519KeyPair {
        let doc = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap()
    }

    fn encode(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn message(version: &str, data: &[u8]) -> Value {
        json!({
            "format": "nidoplusplus-macos-zip-v1", "version": version, "arch": ARCH, "size": data.len(),
            "sha256": encode(digest::digest(&digest::SHA256, data).as_ref())
        })
    }

    fn sign(pair: &Ed25519KeyPair, release: Value) -> Vec<u8> {
        let text = release.to_string();
        json!({"message": text, "signature": encode(pair.sign(text.as_bytes()).as_ref())})
            .to_string()
            .into_bytes()
    }

    #[test]
    fn only_a_trusted_signature_over_the_exact_message_is_accepted() {
        let pair = keypair();
        let key = pair.public_key().as_ref().try_into().unwrap();
        let release = message("1.2.3", b"archive");
        let bytes = sign(&pair, release.clone());
        assert_eq!(
            Release::verify(&key, &bytes).unwrap().filename(),
            format!("nidoplusplus-1.2.3-{ARCH}.zip")
        );
        assert!(Release::verify(&key, &sign(&keypair(), release)).is_err());
        let changed = String::from_utf8(bytes).unwrap().replace("1.2.3", "1.2.4");
        assert!(Release::verify(&key, changed.as_bytes()).is_err());
        assert!(Release::verify(&key, br#"{"message":"x","signature":""}"#).is_err());
    }

    #[test]
    fn even_a_signed_manifest_cannot_choose_paths_targets_or_unbounded_sizes() {
        let pair = keypair();
        let key = pair.public_key().as_ref().try_into().unwrap();
        for (field, value) in [
            ("arch", json!("windows")),
            ("version", json!("../bad")),
            ("version", json!("01.1.0")),
            ("version", json!("1.2.0-beta")),
            ("version", json!("1.2.0.4")),
            ("format", json!("other-app")),
            ("size", json!(0)),
            ("size", json!(MAX_ZIP + 1)),
            ("sha256", json!("00")),
            ("url", json!("https://example.invalid")),
        ] {
            let mut release = message("1.2.3", b"ok");
            release[field] = value;
            assert!(Release::verify(&key, &sign(&pair, release)).is_err());
        }
        assert!(version("1.10.0").unwrap() > version("1.9.9").unwrap());
    }

    #[test]
    fn github_channel_is_pinned_to_the_project() {
        let base = Source::configured(Some(
            "https://raw.githubusercontent.com/enriquegrx/nido/updates-macos-arm64",
        ))
        .unwrap();
        assert_eq!(base.name(), "github");
        assert_eq!(
            Source::configured(Some("https://raw.githubusercontent.com/other/nido/main"))
                .unwrap()
                .name(),
            "https"
        );
    }
    #[test]
    fn no_remote_channel_unless_explicitly_configured_for_https() {
        for key in [
            None,
            Some(""),
            Some("not a key"),
            Some("00".repeat(32).as_str()),
        ] {
            assert!(pinned_key(key).is_err());
        }
        let pair = keypair();
        assert_eq!(
            pinned_key(Some(&encode(pair.public_key().as_ref()))).unwrap(),
            pair.public_key().as_ref()
        );
        assert!(matches!(Source::configured(None), Ok(Source::Local(_))));
        for url in [
            "",
            "http://example.org",
            "https://a@b",
            "file:///tmp/x",
            "https://example.org?q=1",
            "https://example.org/a/../b",
            "https://a/#z",
        ] {
            assert!(Source::configured(Some(url)).is_err(), "{url}");
        }
        assert!(matches!(
            Source::configured(Some("https://example.org/nido")),
            Ok(Source::Https(_))
        ));
    }

    #[test]
    fn local_channel_rechecks_staging_and_rejects_replays_and_links() {
        let pair = keypair();
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("nido-test-{}", encode(pair.public_key().as_ref())));
        let source = root.join("source");
        let cache = root.join("cache");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir(&cache).unwrap();
        let cfg = Config {
            key: pair.public_key().as_ref().try_into().unwrap(),
            source: Source::Local(source.clone()),
            cache: cache.clone(),
        };
        let publish = |v, bytes: &[u8]| {
            fs::write(source.join(MANIFEST), sign(&pair, message(v, bytes))).unwrap();
        };
        assert!(matches!(cfg.check(), Ok(Phase::Idle)));
        publish(CURRENT, b"current");
        assert!(matches!(cfg.check(), Ok(Phase::Current)));
        publish("0.0.1", b"old");
        assert!(matches!(cfg.check(), Err("invalid")));

        let v = format!("{}.0.0", version(CURRENT).unwrap()[0] + 1);
        publish(&v, b"good");
        let name = format!("nidoplusplus-{v}-{ARCH}.zip");
        fs::write(source.join(&name), b"evil").unwrap();
        assert!(matches!(cfg.check(), Err("invalid")));
        assert!(!cache.join(&name).exists());
        assert!(!cache.join(MANIFEST).exists());

        fs::write(source.join("other"), b"good").unwrap();
        fs::remove_file(source.join(&name)).unwrap();
        std::os::unix::fs::symlink("other", source.join(&name)).unwrap();
        assert!(matches!(cfg.check(), Err("invalid")));
        fs::remove_file(source.join(&name)).unwrap();
        fs::write(source.join(&name), b"good/too-large").unwrap();
        assert!(matches!(cfg.check(), Err("invalid")));
        assert!(!cache.join(&name).exists());

        fs::write(source.join(&name), b"good").unwrap();
        let Ok(Phase::Ready(selected)) = cfg.check() else {
            panic!("verified package missing")
        };
        assert_eq!(fs::read(cache.join(&name)).unwrap(), b"good");
        assert_eq!(
            fs::metadata(cache.join(&name)).unwrap().mode() & 0o777,
            0o600
        );
        fs::write(cache.join(&name), b"evil").unwrap();
        assert!(matches!(cfg.reveal(selected), Err("invalid")));
        assert!(matches!(cfg.check(), Ok(Phase::Ready(_))));
        fs::remove_file(source.join(MANIFEST)).unwrap();
        assert!(matches!(cfg.check(), Ok(Phase::Ready(_))));
        publish(&v, b"new!");
        assert!(matches!(cfg.check(), Err("invalid")));
        publish(CURRENT, b"current");
        assert!(matches!(cfg.check(), Err("invalid")));
        fs::remove_dir_all(root).unwrap();
    }
}
