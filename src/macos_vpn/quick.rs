//! One explicit desktop request. Never change routing policy or disconnect a tunnel.
use super::{Provider, mullvad, policy};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const PROTON: &str = "/Applications/ProtonVPN.app";
const SIGNER: &str = r#"=anchor apple generic and identifier "ch.protonvpn.mac" and certificate leaf[subject.OU] = "J6S6Q257EK""#;
static LAST: Mutex<Option<(Instant, &'static str)>> = Mutex::new(None);

pub(super) fn installed(provider: Provider) -> bool {
    match provider {
        Provider::Proton => Path::new(PROTON).is_dir(),
        Provider::Mullvad => {
            Path::new("/Applications/Mullvad VPN.app/Contents/Resources/mullvad").is_file()
        }
        Provider::Invalid => false,
    }
}

fn run(path: &str, args: &[&str]) -> Result<String, &'static str> {
    let mut child = Command::new(path)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "failed")?;
    let stdout = child.stdout.take().ok_or("failed")?;
    let reader = std::thread::spawn(move || {
        use std::io::Read;
        let mut text = String::new();
        stdout
            .take(2_000_001)
            .read_to_string(&mut text)
            .map_err(|_| "failed")?;
        if text.len() > 2_000_000 {
            return Err("failed");
        }
        Ok(text)
    });
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(s)) if s.success() => break,
            Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(40)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("failed");
            }
        }
    }
    reader.join().map_err(|_| "failed")?
}

fn busy(services: &str, routes: &str) -> bool {
    services
        .lines()
        .any(|l| !l.contains("(*=enabled)") && l.contains('(') && !l.contains("(Disconnected)"))
        || routes.lines().any(|l| {
            let mut fields = l.split_whitespace();
            let destination = fields.next();
            let _gateway = fields.next();
            // macOS keeps scoped defaults for dormant utun devices (flag I).
            let flags = fields.next().unwrap_or_default();
            !flags.contains('I')
                && matches!(
                    destination,
                    Some("default" | "0/1" | "128.0/1" | "128/1" | "::/1" | "8000::/1")
                )
                && fields
                    .any(|f| f.starts_with("utun") || f.starts_with("ppp") || f.starts_with("tun"))
        })
}

fn launch() -> Result<&'static str, &'static str> {
    let selected = policy::selected();
    if !installed(selected) {
        return Err("missing");
    }
    if selected == Provider::Proton {
        if !std::fs::symlink_metadata(PROTON).is_ok_and(|m| m.is_dir()) {
            return Err("failed");
        }
        run("/usr/bin/codesign", &["--verify", "-R", SIGNER, PROTON])?;
    }
    let services = run("/usr/sbin/scutil", &["--nc", "list"])?;
    let routes = run("/usr/sbin/netstat", &["-rn"])?;
    if busy(&services, &routes) {
        return Err("busy");
    }
    if installed(Provider::Mullvad) {
        match mullvad::connected() {
            Err("disconnected") => (),
            Ok(_) | Err("changing") => return Err("busy"),
            _ if selected == Provider::Mullvad => return Err("failed"),
            _ => (), // Proton still requires the independent service and routing checks.
        }
    }
    match selected {
        Provider::Proton => {
            run("/usr/bin/open", &[PROTON])?;
            Ok("opened")
        }
        Provider::Mullvad => {
            mullvad::connect()?;
            Ok("requested")
        }
        Provider::Invalid => Err("failed"),
    }
}

pub(crate) fn request() {
    let Ok(mut last) = LAST.lock() else { return };
    if last.is_some_and(|(at, status)| {
        at.elapsed() < Duration::from_secs(if status == "starting" { 30 } else { 15 })
    }) {
        return;
    }
    let started = Instant::now();
    *last = Some((started, "starting"));
    drop(last);
    std::thread::spawn(move || {
        let status = launch().unwrap_or_else(|e| e);
        if let Ok(mut last) = LAST.lock()
            && last.is_some_and(|(at, _)| at == started)
        {
            *last = Some((Instant::now(), status));
        }
        super::invalidate_sample();
    });
}

pub(crate) fn feedback(connected: bool) -> &'static str {
    let Ok(mut last) = LAST.lock() else { return "" };
    let Some((at, status)) = *last else { return "" };
    if status == "starting" && at.elapsed() >= Duration::from_secs(30) {
        *last = None;
        return "failed";
    }
    if connected || at.elapsed() > Duration::from_secs(90) {
        if status != "starting" {
            *last = None;
        }
        return "";
    }
    if at.elapsed() >= Duration::from_secs(25) && matches!(status, "opened" | "requested") {
        "check"
    } else {
        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserve_foreign_tunnels_and_transitions() {
        for s in [
            "* (Connected) VPN",
            "* (Connecting) VPN",
            "* (Disconnecting) VPN",
        ] {
            assert!(busy(s, ""));
        }
        for r in [
            "default link#12 UCS utun2",
            "0/1 link#8 UCS utun7",
            "::/1 via UCS utun3",
        ] {
            assert!(busy("", r));
        }
        assert!(!busy(
            "Available network connection services in the current set (*=enabled)\n* (Disconnected) VPN",
            "default link#7 UCS en0\ndefault fe80::%utun0 UGcIg utun0"
        ));
        assert!(!installed(Provider::Invalid));
    }
}
