//! Install only on explicit opt-in and clean desktop shutdown. Never launch
//! the downloaded bundle. Keep the old bundle on the other side of the swap.
use super::{Config, Release, Result, copy_limited, regular};
use std::ffi::CString;
use std::fs::{self, File};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const APP_ID: &str = "io.github.enriquegrx.nidoplusplus";
const SERVICE: &str = "Contents/MacOS/nido";
const HOST: &str = "Contents/MacOS/nido-app";

fn native(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| "install")
}

#[derive(PartialEq)]
struct Target {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

fn target() -> Option<Target> {
    let exe = std::env::current_exe().ok()?;
    let bundle = exe.ancestors().nth(3)?;
    let parent = bundle.parent()?;
    let home = PathBuf::from(std::env::var_os("HOME")?);
    if !home.is_absolute()
        || (bundle != Path::new("/Applications/NIDO ++.app")
            && bundle != home.join("Applications/NIDO ++.app"))
        || exe != bundle.join(SERVICE)
        || exe.canonicalize().ok()? != exe
    {
        return None;
    }
    let app = fs::symlink_metadata(bundle).ok()?;
    let dir = fs::symlink_metadata(parent).ok()?;
    let name = native(parent).ok()?;
    // SAFETY: geteuid has no preconditions and name is a live NUL-terminated path.
    let uid = unsafe { libc::geteuid() };
    if uid == 0
        || !app.is_dir()
        || app.uid() != uid
        || app.mode() & 0o022 != 0
        || !dir.is_dir()
        || dir.mode() & 0o002 != 0
        || (dir.uid() != 0 && dir.uid() != uid)
        || unsafe { libc::access(name.as_ptr(), libc::W_OK | libc::X_OK) } != 0
    {
        return None;
    }
    Some(Target {
        path: bundle.to_owned(),
        dev: app.dev(),
        ino: app.ino(),
    })
}

pub(super) fn available() -> bool {
    target().is_some()
}

// ps -A includes other sessions. Ask for executable names, never arguments.
// Require both exact paths and PIDs. An incomplete listing is not permission.
fn only_this_pair(list: &str, bundle: &Path, service: u32, host: u32) -> bool {
    let mut found = (false, false, false);
    for line in list.lines() {
        let Some((pid, command)) = line.trim_start().split_once(char::is_whitespace) else {
            return false;
        };
        let Ok(pid) = pid.parse::<u32>() else {
            return false;
        };
        let path = Path::new(command.trim());
        if pid == 1 {
            found.0 = true;
        }
        if pid == service && path == bundle.join(SERVICE) {
            found.1 = true;
        } else if pid == host && path == bundle.join(HOST) {
            found.2 = true;
        } else if path
            .file_name()
            .is_some_and(|s| s == "nido" || s == "nido-app")
        {
            return false;
        }
    }
    found == (true, true, true)
}

fn no_other_sessions(bundle: &Path) -> bool {
    let Ok(output) = Command::new("/bin/ps")
        .env_clear()
        .args(["-Aww", "-o", "pid=,comm="])
        .output()
    else {
        return false;
    };
    // SAFETY: getppid has no arguments or preconditions.
    let host = unsafe { libc::getppid() } as u32;
    output.status.success()
        && host > 1
        && std::str::from_utf8(&output.stdout)
            .is_ok_and(|s| only_this_pair(s, bundle, std::process::id(), host))
}

fn command(program: &str, args: &[&str], paths: &[&Path]) -> Result<Vec<u8>> {
    let output = Command::new(program)
        .env_clear()
        .args(args)
        .args(paths)
        .stdin(Stdio::null())
        .output()
        .map_err(|_| "install")?;
    output
        .status
        .success()
        .then_some(output.stdout)
        .ok_or("install")
}

fn verify_bundle(app: &Path, version: &str) -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    for name in [
        "",
        "Contents",
        "Contents/MacOS",
        SERVICE,
        HOST,
        "Contents/Info.plist",
    ] {
        let path = app.join(name);
        let info = fs::symlink_metadata(&path).map_err(|_| "invalid")?;
        let binary = matches!(name, SERVICE | HOST);
        let directory = matches!(name, "" | "Contents" | "Contents/MacOS");
        if path.canonicalize().map_err(|_| "invalid")? != path
            || info.uid() != uid
            || info.mode() & 0o022 != 0
            || (binary && info.mode() & 0o100 == 0)
            || (directory && !info.is_dir())
            || (!directory && !info.is_file())
        {
            return Err("invalid");
        }
    }
    command(
        "/usr/bin/codesign",
        &["--verify", "--deep", "--strict", "--all-architectures"],
        &[app],
    )?;
    for (field, expected) in [
        ("CFBundleIdentifier", APP_ID),
        ("CFBundleShortVersionString", version),
        ("CFBundleExecutable", "nido-app"),
        ("CFBundlePackageType", "APPL"),
    ] {
        let output = command(
            "/usr/libexec/PlistBuddy",
            &["-c", &format!("Print :{field}")],
            &[&app.join("Contents/Info.plist")],
        )?;
        if std::str::from_utf8(&output).map_err(|_| "invalid")?.trim() != expected {
            return Err("invalid");
        }
    }
    Ok(())
}

fn prepare(work: &Path, source: &Path, release: &Release) -> Result<PathBuf> {
    // A user could have replaced the Finder-visible ZIP. Only extract a fresh,
    // rehashed copy inside this installation's private staging directory.
    let zip = work.join("update.zip");
    let mut file = File::options()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&zip)
        .map_err(|_| "storage")?;
    copy_limited(
        regular(source, release.size).map_err(|_| "invalid")?,
        &mut file,
        release.size,
    )?;
    file.sync_all().map_err(|_| "storage")?;
    drop(file);
    release.verify_zip(&zip)?;
    command("/usr/bin/ditto", &["-x", "-k"], &[&zip, work])?;
    fs::remove_file(zip).map_err(|_| "storage")?;
    let app = work.join("NIDO ++.app");
    verify_bundle(&app, &release.version)?;
    Ok(app)
}

fn swap(old: &Path, new: &Path) -> Result<()> {
    let (a, b) = (native(old)?, native(new)?);
    // SAFETY: both paths are live C strings. RENAME_SWAP is one filesystem
    // transaction. Never emulate it by deleting the installed app first.
    if unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP) } != 0 {
        return Err("install");
    }
    Ok(())
}

pub(super) fn apply(config: &Config, release: &Release) -> Result<()> {
    let current = target().ok_or("install")?;
    if !no_other_sessions(&current.path) {
        return Err("install");
    }
    verify_bundle(&current.path, super::CURRENT)?;
    let source = config.verified_package(release)?;
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| "storage")?;
    let backup = format!(
        ".nidoplusplus-anterior-{}-{:032x}",
        super::CURRENT,
        u128::from_be_bytes(nonce)
    );
    let work = current.path.with_file_name(backup);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&work)
        .map_err(|_| "storage")?;
    let result = prepare(&work, &source, release).and_then(|next| {
        if target().as_ref() != Some(&current) || !no_other_sessions(&current.path) {
            return Err("install");
        }
        swap(&current.path, &next)
    });
    if result.is_err() {
        let _ = fs::remove_dir_all(work);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_shutting_down_pair_can_occupy_the_bundle() {
        let app = Path::new("/Users/Test Name/Applications/NIDO ++.app");
        let list = format!(
            "1 /sbin/launchd\n 40 {}/{}\n 41 {}/{}\n",
            app.display(),
            HOST,
            app.display(),
            SERVICE
        );
        assert!(only_this_pair(&list, app, 41, 40));
        assert!(!only_this_pair(&list, app, 41, 45));
        assert!(!only_this_pair(
            &format!("{list}99 /Applications/NIDO ++.app/{SERVICE}"),
            app,
            41,
            40
        ));
        assert!(!only_this_pair(&format!("{list}99 nido-app"), app, 41, 40));
        assert!(!only_this_pair("", app, 41, 40));
    }

    #[test]
    fn swap_preserves_the_original_and_never_removes_it_on_failure() {
        let root = std::env::temp_dir().join(format!("nido-swap-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let old = root.join("NIDO ++.app");
        let new = root.join(".previous/NIDO ++.app");
        fs::create_dir(&old).unwrap();
        fs::write(old.join("marker"), "old").unwrap();
        assert!(swap(&old, &new).is_err());
        assert_eq!(fs::read(old.join("marker")).unwrap(), b"old");
        fs::create_dir_all(&new).unwrap();
        fs::write(new.join("marker"), "new").unwrap();
        swap(&old, &new).unwrap();
        assert_eq!(fs::read(old.join("marker")).unwrap(), b"new");
        assert_eq!(fs::read(new.join("marker")).unwrap(), b"old");
        fs::remove_dir_all(root).unwrap();
    }
}
