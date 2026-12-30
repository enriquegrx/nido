//! The official macOS installer links /usr/local/bin/mullvad into the app.
//! Use the bundled executable directly. Never search PATH, open the account,
//! collect the relay location / public IP.
use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::BuildHasher;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use serde::Deserialize;

const BUNDLE: &str = "/Applications/Mullvad VPN.app";
const CLI: &str = "/Applications/Mullvad VPN.app/Contents/Resources/mullvad";
const REQUIREMENT: &str = r#"=anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = "CKG9MXH72F""#;

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    device: u64,
    inode: u64,
    size: u64,
    changed: (i64, i64),
}

fn protected(uid: u32, mode: u32) -> bool {
    uid == 0 && mode & 0o6022 == 0 && mode & 0o111 != 0
}

fn cli_identity() -> Result<FileIdentity, &'static str> {
    let path = Path::new(CLI);
    // Check each component inside the bundle, with no symlink traversal.
    for dir in path
        .ancestors()
        .skip(1)
        .take_while(|p| p.starts_with(BUNDLE))
    {
        let info = fs::symlink_metadata(dir).map_err(|_| "not_configured")?;
        if !info.is_dir() || !protected(info.uid(), info.mode()) {
            return Err("unknown");
        }
    }
    let file = fs::symlink_metadata(path).map_err(|_| "not_configured")?;
    if !file.is_file() || !protected(file.uid(), file.mode()) {
        return Err("unknown");
    }
    Ok(FileIdentity {
        device: file.dev(),
        inode: file.ino(),
        size: file.len(),
        changed: (file.ctime(), file.ctime_nsec()),
    })
}

fn verify_cli() -> Result<FileIdentity, &'static str> {
    // Revalidate after an app update, permission change or executable replacement.
    static GOOD: Mutex<Option<FileIdentity>> = Mutex::new(None);
    let file = cli_identity()?;
    let mut verified = GOOD.lock().map_err(|_| "unknown")?;
    if *verified != Some(file) {
        let check = Command::new("/usr/bin/codesign")
            .env_clear()
            .args(["--verify", "--strict", "-R", REQUIREMENT, CLI])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| "unknown")?;
        if !check.success() || cli_identity()? != file {
            return Err("unknown");
        }
        *verified = Some(file);
    }
    Ok(file)
}

// Only deserialize the connected tunnel metadata. In particular,
// details.location.ipv4 is a public exit IP, NOT a local source address.
#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Report {
    Connected {
        details: Details,
    },
    Disconnected,
    Connecting,
    Disconnecting,
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize)]
struct Details {
    endpoint: Endpoint,
}

#[derive(Deserialize)]
struct Endpoint {
    tunnel_interface: String,
    address: SocketAddr,
    // Older versions include this for OpenVPN and WireGuard. Current
    // WireGuard-only versions omit it entirely.
    #[serde(default)]
    tunnel_type: Option<String>,
}

fn parse(data: &[u8]) -> Result<(u64, String), &'static str> {
    let endpoint = match serde_json::from_slice::<Report>(data).map_err(|_| "unknown")? {
        Report::Connected { details } => details.endpoint,
        Report::Disconnected => return Err("disconnected"),
        Report::Connecting | Report::Disconnecting => return Err("changing"),
        Report::Unknown => return Err("unknown"),
    };
    if !super::is_utun(&endpoint.tunnel_interface)
        || endpoint
            .tunnel_type
            .as_deref()
            .is_some_and(|kind| !kind.eq_ignore_ascii_case("wireguard"))
        || endpoint.address.port() == 0
        || endpoint.address.ip().is_unspecified()
        || endpoint.address.ip().is_multicast()
        || endpoint.address.ip().to_canonical().is_loopback()
    {
        return Err("unknown");
    }
    // A server change can reuse the same utun and local IP. Keep only a
    // process-local change token, never the relay IP, in the monitor.
    static TOKENS: LazyLock<RandomState> = LazyLock::new(RandomState::new);
    Ok((TOKENS.hash_one(endpoint.address), endpoint.tunnel_interface))
}

fn read_cli(args: &[&str]) -> Result<zeroize::Zeroizing<Vec<u8>>, &'static str> {
    let identity = verify_cli()?;
    let mut child = Command::new(CLI)
        .env_clear()
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "unknown")?;
    // A single state record fits in one pipe. A stalled or excessively
    // verbose client must also fail closed when just viewing the status.
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match child.try_wait() {
            Ok(Some(exit)) if exit.success() => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("unknown");
            }
        }
    }
    let data = zeroize::Zeroizing::new(child.wait_with_output().map_err(|_| "unknown")?.stdout);
    if data.len() > 16 * 1024 || cli_identity()? != identity {
        return Err("unknown");
    }
    Ok(data)
}

pub(super) fn connect() -> Result<(), &'static str> {
    read_cli(&["connect"]).map(|_| ())
}

pub(super) fn connected() -> Result<(u64, String), &'static str> {
    parse(&read_cli(&["status", "--json"])?)
}

/// Mullvad on macOS applies DNS settings to multiple services or a local
/// forwarder. Do not copy an unscoped system resolver. Read the selected
/// resolver directly from the same verified daemon, then use Tunnel::dial.
pub(super) fn resolver() -> Option<IpAddr> {
    let data = read_cli(&["dns", "get"]).ok()?;
    parse_resolver(std::str::from_utf8(&data).ok()?)
}

fn parse_resolver(data: &str) -> Option<IpAddr> {
    let mut fields = data.lines();
    match fields.next()? {
        "Custom DNS: no" => {
            // Same filter bits as mullvad-daemon/src/dns.rs. Reject a newer
            // unknown option rather than dropping the user's content filters.
            let mut bits = 0u8;
            for (i, label) in [
                "Block ads",
                "Block trackers",
                "Block malware",
                "Block adult content",
                "Block gambling",
                "Block social media",
            ]
            .iter()
            .enumerate()
            {
                match fields.next()?.split_once(": ")? {
                    (key, "false") if key == *label => (),
                    (key, "true") if key == *label => bits |= 1 << i,
                    _ => return None,
                }
            }
            if fields.next().is_some() {
                return None;
            }
            Some(IpAddr::from(if bits == 0 {
                [10, 64, 0, 1]
            } else {
                [100, 64, 0, bits]
            }))
        }
        "Custom DNS: yes" if fields.next()? == "Servers:" => {
            let ip = fields.next()?.parse::<IpAddr>().ok()?;
            if ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unspecified()
                || ip.to_canonical() != ip
                || matches!(ip, IpAddr::V4(v) if v.is_private() || v.is_link_local() || v.is_broadcast())
                || matches!(ip, IpAddr::V6(v) if v.is_unique_local() || v.is_unicast_link_local())
            {
                return None;
            }
            Some(ip)
        }
        _ => None,
    }
}

/// The CLI identifies the local interface explicitly. Only accept that
/// interface when up, point-to-point, and carrying a WireGuard source address.
pub(super) fn addresses(name: &str, config: &str) -> Option<Vec<IpAddr>> {
    let header = config
        .lines()
        .next()?
        .strip_prefix(name)?
        .strip_prefix(": flags=")?;
    let flags = header.split_once('<')?.1.split_once('>')?.0;
    for required in ["UP", "POINTOPOINT", "RUNNING"] {
        if !flags.split(',').any(|flag| flag == required) {
            return None;
        }
    }
    let mut sources = super::sources(config);
    sources.retain(|ip| match ip {
        IpAddr::V4(v4) => v4.octets()[0] == 10,
        IpAddr::V6(v6) => v6.segments()[..4] == [0xfc00, 0xbbbb, 0xbbbb, 0xbb01],
    });
    (!sources.is_empty()).then_some(sources)
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = r#"{
        "state":"connected",
        "details":{
            "endpoint":{"address":"192.0.2.9:51820","protocol":"udp","tunnel_interface":"utun17"},
            "location":{"ipv4":"203.0.113.1","hostname":"example"},
            "feature_indicators":[]
        }
    }"#;
    const CONFIG: &str = "utun17: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n\
        inet 10.64.9.9 --> 10.64.9.9 netmask 0xffffffff\n\
        inet6 fe80::1%utun17 prefixlen 64\n\
        inet6 fc00:bbbb:bbbb:bb01::42 prefixlen 128";

    #[test]
    fn use_the_selected_mullvad_dns_and_preserve_filters_without_local_fallback() {
        let defaults = "Custom DNS: no\nBlock ads: false\nBlock trackers: false\n\
            Block malware: false\nBlock adult content: false\nBlock gambling: false\n\
            Block social media: false\n";
        assert_eq!(parse_resolver(defaults), Some(IpAddr::from([10, 64, 0, 1])));
        let filtered = defaults
            .replace("ads: false", "ads: true")
            .replace("malware: false", "malware: true");
        assert_eq!(
            parse_resolver(&filtered),
            Some(IpAddr::from([100, 64, 0, 5]))
        );
        assert_eq!(parse_resolver(&format!("{defaults}Unknown: true")), None);
        assert_eq!(parse_resolver("Custom DNS: no"), None);
        for invalid in [
            "::1",
            "127.0.0.1",
            "192.168.1.1",
            "::ffff:127.0.0.1",
            "server",
        ] {
            assert_eq!(
                parse_resolver(&format!("Custom DNS: yes\nServers:\n{invalid}")),
                None
            );
        }
        assert_eq!(
            parse_resolver("Custom DNS: yes\nServers:\n192.0.2.1"),
            Some(IpAddr::from([192, 0, 2, 1]))
        );
    }

    #[test]
    fn only_a_protected_root_owned_executable_is_eligible_for_signature_check() {
        assert!(protected(0, 0o100755));
        assert!(protected(0, 0o040755));
        assert!(!protected(501, 0o100755));
        for mode in [0o100775, 0o100757, 0o100644, 0o104755, 0o102755] {
            assert!(!protected(0, mode));
        }
    }

    #[test]
    fn interface_and_server_identity_come_from_the_connected_endpoint_only() {
        let (token, interface) = parse(STATUS.as_bytes()).unwrap();
        assert_eq!(interface, "utun17");
        let changed_exit = STATUS.replace("203.0.113.1", "203.0.113.2");
        assert_eq!(parse(changed_exit.as_bytes()).unwrap().0, token);
        let switched_server = STATUS.replace("192.0.2.9", "192.0.2.10");
        assert_ne!(parse(switched_server.as_bytes()).unwrap().0, token);
        let legacy = STATUS.replace("\"protocol\"", "\"tunnel_type\":\"wireguard\",\"protocol\"");
        assert_eq!(parse(legacy.as_bytes()).unwrap().1, interface);
        assert!(parse(legacy.replace("wireguard", "openvpn").as_bytes()).is_err());
    }

    #[test]
    fn no_other_vpn_when_disconnected_ambiguous_or_unavailable() {
        for (state, expected) in [
            ("disconnected", "disconnected"),
            ("connecting", "changing"),
            ("disconnecting", "changing"),
            ("error", "unknown"),
            ("other", "unknown"),
        ] {
            let input = STATUS.replace("connected", state);
            assert_eq!(parse(input.as_bytes()), Err(expected));
        }
        for bad in ["en0", "lo0", "utun", "utun-1", "utun9\nutun10", "utun12/.."] {
            assert!(parse(STATUS.replace("utun17", bad).as_bytes()).is_err());
        }
        for bad in [
            STATUS.replace("\"utun17\"", "null"),
            STATUS.replace("tunnel_interface", "other"),
            STATUS.replace("192.0.2.9", "127.0.0.1"),
            STATUS.replace("\"utun17\"", "\"utun9\",\"tunnel_interface\":\"utun10\""),
            format!("Warning: logged out\n{STATUS}"),
            format!("{STATUS}\n{STATUS}"),
        ] {
            assert!(parse(bad.as_bytes()).is_err());
        }
        assert!(super::super::selected_interface(super::super::Provider::Invalid).is_err());
    }

    #[test]
    fn require_the_exact_active_tunnel_and_use_only_its_local_wireguard_ips() {
        let ips = addresses("utun17", CONFIG).unwrap();
        assert_eq!(
            ips,
            [
                "10.64.9.9".parse::<IpAddr>().unwrap(),
                "fc00:bbbb:bbbb:bb01::42".parse::<IpAddr>().unwrap(),
            ]
        );
        assert_eq!(addresses("utun1", CONFIG), None);
        for bad in ["UP", "POINTOPOINT", "RUNNING"] {
            assert!(addresses("utun17", &CONFIG.replace(bad, "DOWN")).is_none());
        }
        let stale = CONFIG
            .replace("10.64.9.9", "192.0.2.4")
            .replace("fc00:bbbb", "2001:db8");
        assert!(addresses("utun17", &stale).is_none());
    }
}
