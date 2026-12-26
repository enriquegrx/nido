//! Local diagnostics for the unlocked macOS window. Never query external services,
//! open a wallet, send a packet, force a mount or read process arguments.
use crate::state::AppState;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// A second click cannot spawn another process while one sample is in flight.
static SAMPLING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

pub(crate) async fn snapshot(state: &AppState) -> Value {
    let Some(desktop) = &state.desktop else {
        return Value::Null;
    };
    let Ok(permit) = SAMPLING.try_acquire() else {
        return Value::Null;
    };
    let data = state.data_dir.clone();
    let rpc = desktop.rpc_port(&state.network);
    let electrum = state.electrum.port;
    let book = state.peer_book.clone();
    let scan = {
        let engines = state.engines.read().await;
        let idle = engines
            .iter()
            .filter(|e| e.sync_problem().is_none())
            .filter_map(|e| e.idle_secs())
            .max();
        state.scanner.recovery_status(
            idle,
            state.peer_book.searching(),
            crate::scanner::waiting_for_tunnel(&book),
        )
    };
    let local = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let vpn = vpn_summary(crate::macos_vpn::status());
        let storage = data.as_deref().and_then(storage);
        let table = socket_table();
        let pid = std::process::id();
        let apps = table
            .as_deref()
            .and_then(|s| app_names(s, rpc, electrum, pid));
        let loopback_only = table.as_deref().and_then(|s| listeners_on_loopback(s, pid));
        let vaults = mounted_vaults();
        let rtts = measured_rtts();
        let peers = book
            .observed_times()
            .into_iter()
            .map(|(name, up, reconnects)| {
                let latency = name.parse::<IpAddr>().ok().and_then(|ip| rtts.get(&ip));
                (
                    name,
                    json!({"latency_ms":latency, "up_secs":up, "reconnects":reconnects}),
                )
            })
            .collect::<BTreeMap<_, _>>();
        json!({"vpn":vpn,"storage":storage,"apps":apps,"vaults":vaults,"peers":peers,"scan":scan,
               "loopback_only":loopback_only})
    });
    tokio::time::timeout(Duration::from_secs(8), local)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(Value::Null)
}

// Do not return guard IPs, DNS resolver addresses or any other socket endpoint.
// Peers are already listed in getpeerstatus with individual routes.
fn vpn_summary(mut sample: Value) -> Value {
    if let Some(fields) = sample.as_object_mut() {
        fields.retain(|field, _| {
            matches!(
                field.as_str(),
                "state"
                    | "provider"
                    | "interface"
                    | "required"
                    | "fortress"
                    | "blocked"
                    | "policy_invalid"
                    | "vpn_dns"
                    | "tunnel"
                    | "outside"
                    | "unknown"
            )
        });
    }
    sample
}

/// Logical lengths on the selected network only. Record an incomplete reading as
/// such rather than following links or descending into any unrelated directory.
pub(crate) fn storage(root: &Path) -> Option<Value> {
    if !root.symlink_metadata().ok()?.is_dir() {
        return None;
    }
    let mut totals = [0u64; 5];
    let mut partial = false;
    let mut dirs = vec![(root.to_owned(), None)];
    let mut budget = 8192usize;
    while let Some((dir, kind)) = dirs.pop() {
        let Ok(list) = std::fs::read_dir(&dir) else {
            partial = true;
            continue;
        };
        for item in list {
            if budget == 0 {
                partial = true;
                break;
            }
            budget -= 1;
            let Ok(item) = item else {
                partial = true;
                continue;
            };
            let Ok(m) = item.metadata() else {
                partial = true;
                continue;
            };
            let os_name = item.file_name();
            let name = os_name.to_str().unwrap_or("");
            if m.is_dir() && kind.is_none() {
                let index = match name {
                    "filtros" => 1,
                    "blocks" | "bloques" => 2,
                    _ => {
                        partial = true;
                        continue;
                    }
                };
                dirs.push((item.path(), Some(index)));
                continue;
            }
            if !m.is_file() {
                partial = true;
                continue;
            }
            let i = kind.unwrap_or_else(|| {
                if name.starts_with("headers-") {
                    0
                } else if crate::vault::is_wallet_file(name) {
                    3
                } else {
                    4
                }
            });
            totals[i] = totals[i].saturating_add(m.len());
        }
    }
    let [headers, filters, blocks, wallets, other] = totals;
    let total = totals.into_iter().fold(0u64, u64::saturating_add);
    Some(
        json!({"headers":headers,"filters":filters,"blocks":blocks,"wallets":wallets,
                "other":other,"total":total,"partial":partial}),
    )
}

fn c_bytes(input: &[libc::c_char]) -> Vec<u8> {
    input
        .iter()
        .take_while(|&&v| v != 0)
        .map(|&v| v as u8)
        .collect()
}
fn vault_state(mounts: &[libc::statfs], name: &[u8], uid: u32) -> Option<bool> {
    let Some(m) = mounts.iter().find(|m| c_bytes(&m.f_mntonname) == name) else {
        return Some(false);
    };
    // A name collision or another user mounting a volume is not proof of access.
    (m.f_owner == uid && c_bytes(&m.f_fstypename) == b"cryptomatorfs").then_some(true)
}
pub(crate) fn mounted_vaults() -> Value {
    // SAFETY: statfs is a C structure of plain integers. getfsstat takes the
    // size of the writable vector in bytes. MNT_NOWAIT avoids touching volumes.
    let mut mounts = vec![unsafe { std::mem::zeroed::<libc::statfs>() }; 512];
    let n = unsafe {
        libc::getfsstat(
            mounts.as_mut_ptr(),
            std::mem::size_of_val(mounts.as_slice()) as i32,
            libc::MNT_NOWAIT,
        )
    };
    if n <= 0 || n as usize >= mounts.len() {
        return json!({"sparrow":null,"electrum":null});
    }
    mounts.truncate(n as usize);
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    json!({"sparrow":vault_state(&mounts,b"/Volumes/Sparrow Vault",uid),
        "electrum":vault_state(&mounts,b"/Volumes/Electrum Vault",uid)})
}

fn socket_table() -> Option<String> {
    // -n prevents netstat from resolving addresses or service names.
    let mut child = Command::new("/usr/sbin/netstat")
        .args(["-anvW", "-p", "tcp"])
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let result = (|| {
        use std::os::fd::AsRawFd;
        let mut pipe = child.stdout.take()?;
        // SAFETY: pipe is owned by this task and held until the read finishes.
        if unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
            return None;
        }
        let mut out = vec![];
        let mut buffer = [0; 16384];
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(2) && out.len() < 4 * 1024 * 1024 {
            match pipe.read(&mut buffer) {
                Ok(0) => {
                    if let Some(status) = child.try_wait().ok()? {
                        return status
                            .success()
                            .then(|| String::from_utf8_lossy(&out).into_owned());
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Ok(n) => out.extend_from_slice(&buffer[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(_) => return None,
            }
        }
        None
    })();
    if result.is_none() {
        let _ = child.kill();
    }
    let _ = child.wait();
    result
}

fn address(text: &str) -> Option<SocketAddr> {
    let (ip, port) = text.rsplit_once('.')?;
    let ip = ip.parse::<IpAddr>().ok()?.to_canonical();
    ip.is_loopback()
        .then_some(SocketAddr::new(ip, port.parse().ok()?))
}

/// Only audit this process's TCP listeners, including ephemeral proxies.
/// Unknown ownership or an unreadable local endpoint cannot give an all-clear.
/// A confirmed non-local bind always wins, even in a partially readable table.
fn listeners_on_loopback(table: &str, pid: u32) -> Option<bool> {
    let mut observed = false;
    let mut uncertain = false;
    for line in table.lines() {
        let mut fields = line.split_whitespace();
        let Some(proto) = fields.next().filter(|v| v.starts_with("tcp")) else {
            continue;
        };
        let local = fields.nth(2);
        if fields.nth(1) != Some("LISTEN") {
            continue;
        }
        let owner = fields
            .nth(4)
            .and_then(|token| token.rsplit_once(':'))
            .and_then(|(_, n)| n.parse::<u32>().ok());
        match owner {
            Some(owner) if owner != pid => continue,
            None => {
                uncertain = true;
                continue;
            }
            _ => {}
        }
        let Some((host, port)) = local.and_then(|s| s.rsplit_once('.')) else {
            uncertain = true;
            continue;
        };
        if !matches!(proto, "tcp4" | "tcp6" | "tcp46") || !port.parse::<u16>().is_ok_and(|n| n != 0)
        {
            uncertain = true;
            continue;
        }
        if host == "*" {
            return Some(false);
        }
        let host = host.split_once('%').map_or(host, |(ip, _)| ip);
        let Ok(ip) = host.parse::<IpAddr>() else {
            uncertain = true;
            continue;
        };
        if !ip.to_canonical().is_loopback() {
            return Some(false);
        }
        if (proto == "tcp4" && ip.is_ipv6()) || (proto == "tcp6" && ip.is_ipv4()) {
            uncertain = true;
            continue;
        }
        observed = true;
    }
    (observed && !uncertain).then_some(true)
}

/// Exact reverse four-tuples against an ESTABLISHED connection *owned by this
/// process*, so an unrelated service on a configured port cannot be mislabelled.
fn app_names(table: &str, rpc: u16, electrum: u16, pid: u32) -> Option<Value> {
    let mut ours = BTreeSet::new();
    let mut clients = vec![];
    let mut supported = false;
    for line in table.lines() {
        let mut fields = line.split_whitespace();
        if !matches!(fields.next(), Some("tcp4" | "tcp6")) {
            continue;
        }
        let (Some(a), Some(b), Some(state)) = (fields.nth(2), fields.next(), fields.next()) else {
            continue;
        };
        let Some((name, process)) = fields.nth(4).and_then(|s| s.rsplit_once(':')) else {
            continue;
        };
        let Ok(owner) = process.parse::<u32>() else {
            continue;
        };
        if owner == pid {
            supported = true
        }
        if state != "ESTABLISHED" {
            continue;
        }
        let (Some(local), Some(remote)) = (address(a), address(b)) else {
            continue;
        };
        if owner == pid && [rpc, electrum].contains(&local.port()) {
            ours.insert((remote, local));
        } else if owner != pid && [rpc, electrum].contains(&remote.port()) {
            // Short kernel process names only. Avoid passing unexpected raw fields to the view.
            let name = if (1..=64).contains(&name.len())
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-+".contains(&c))
            {
                name
            } else {
                "?"
            };
            clients.push((local, remote, name));
        }
    }
    if !supported {
        return None;
    }
    let mut apps = [BTreeSet::new(), BTreeSet::new()];
    for (local, remote, name) in clients {
        if ours.contains(&(local, remote)) {
            apps[usize::from(remote.port() == electrum)].insert(name);
        }
    }
    Some(json!({"rpc":apps[0],"electrum":apps[1]}))
}

/// Use only the kernel's own RTT sample. No additional pings to a peer, including
/// when traffic is relayed via a SOCKS proxy or a .onion address.
fn measured_rtts() -> BTreeMap<IpAddr, u32> {
    let mut out = BTreeMap::new();
    let mut fds = vec![
        libc::proc_fdinfo {
            proc_fd: -1,
            proc_fdtype: 0
        };
        2048
    ];
    // SAFETY: writable, correctly aligned array sized in bytes, own PID only.
    let n = unsafe {
        libc::proc_pidinfo(
            std::process::id() as i32,
            libc::PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr().cast(),
            std::mem::size_of_val(fds.as_slice()) as i32,
        )
    };
    if n <= 0 {
        return out;
    }
    for item in fds.iter().take(n as usize / size_of::<libc::proc_fdinfo>()) {
        if item.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
            continue;
        }
        if let Some((addr, ms)) = sample_rtt(item.proc_fd) {
            // Multiple connections to one IP can have different latency. Omit
            // ambiguous results instead of showing the fastest socket.
            out.entry(addr)
                .and_modify(|previous| *previous = 0)
                .or_insert(ms);
        }
    }
    out.retain(|_, ms| *ms != 0);
    out
}
fn destination(fd: i32) -> Option<SocketAddr> {
    // SAFETY: getpeername initializes the storage with its real family/length.
    // The syscall returns an error if the descriptor was closed during collection.
    let (_, address) = unsafe {
        socket2::SockAddr::try_init(|a, n| {
            if libc::getpeername(fd, a.cast(), n) == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        })
    }
    .ok()?;
    address.as_socket()
}
fn sample_rtt(fd: i32) -> Option<(IpAddr, u32)> {
    let dst = destination(fd)?;
    let ip = dst.ip().to_canonical();
    if ip.is_loopback() {
        return None;
    }
    // SAFETY: getsockopt receives writable storage and byte count. Only the integer
    // fields of tcp_connection_info are inspected. No ownership of the FD is taken.
    let mut info = unsafe { std::mem::zeroed::<libc::tcp_connection_info>() };
    let mut len = size_of::<libc::tcp_connection_info>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CONNECTION_INFO,
            (&mut info as *mut libc::tcp_connection_info).cast(),
            &mut len,
        )
    };
    if rc != 0
        || (len as usize)
            < std::mem::offset_of!(libc::tcp_connection_info, tcpi_srtt) + size_of::<u32>()
        || destination(fd) != Some(dst)
    {
        return None;
    }
    let ms = info.tcpi_srtt;
    (ms > 0).then_some((ip, ms))
}

use bdk_wallet::bitcoin::p2p::address::AddrV2;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};

/// Retain only per-process salted hashes between observations. Losing a second
/// connection to the same peer does not end its first observed session.
#[derive(Default)]
pub(crate) struct Observed {
    salt: RandomState,
    active: HashMap<u64, (Instant, u32)>,
    recent: HashMap<u64, (Instant, u32)>,
}
impl Observed {
    pub(crate) fn record<'a>(&mut self, peers: impl Iterator<Item = &'a AddrV2>) {
        let now = Instant::now();
        let seen: HashSet<_> = peers.map(|addr| self.salt.hash_one(addr)).collect();
        self.active.retain(|key, &mut (_, count)| {
            if seen.contains(key) {
                return true;
            }
            self.recent.insert(*key, (now, count));
            false
        });
        self.recent
            .retain(|_, entry| entry.0.elapsed() < Duration::from_secs(3600));
        for key in seen {
            self.active.entry(key).or_insert_with(|| {
                let n = self
                    .recent
                    .remove(&key)
                    .map_or(0, |(_, n)| n.saturating_add(1));
                (now, n)
            });
        }
        while self.recent.len() > 256 {
            let oldest = *self
                .recent
                .iter()
                .min_by_key(|(_, entry)| entry.0)
                .unwrap()
                .0;
            self.recent.remove(&oldest);
        }
    }

    pub(crate) fn get(&self, addr: &AddrV2) -> Option<(u64, u32)> {
        self.active
            .get(&self.salt.hash_one(addr))
            .map(|(t, n)| (t.elapsed().as_secs(), *n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn snapshot_omits_destinations_and_nonpublic_vpn_data() {
        let state = vpn_summary(
            json!({"provider":"mullvad","vpn_dns":true,"required":true,"outside":1,
            "destinations":{"198.51.100.2":"outside"},"resolver":"198.51.100.3"}),
        );
        assert_eq!(
            state,
            json!({"provider":"mullvad","vpn_dns":true,"required":true,"outside":1})
        );
    }

    #[test]
    fn listener_audit_covers_every_own_port_and_excludes_other_processes_and_connections() {
        let table = "tcp4 0 0 127.0.0.1.8335 *.* LISTEN 1 2 3 4 nido:25 0
tcp6 0 0 ::1.50001 *.* LISTEN 1 2 3 4 nido:25 0
tcp6 0 0 ::ffff:127.0.0.1.49152 *.* LISTEN 1 2 3 4 nido:25 0
tcp4 0 0 198.51.100.2.49153 192.0.2.1.8333 ESTABLISHED 1 2 3 4 nido:25 0
tcp46 0 0 *.8335 *.* LISTEN 1 2 3 4 nido:99 0";
        assert_eq!(listeners_on_loopback(table, 25), Some(true));
        assert_eq!(listeners_on_loopback(table, 99), Some(false));
        assert_eq!(listeners_on_loopback(table, 30), None);
        for (family, host) in [
            ("tcp4", "*"),
            ("tcp46", "*"),
            ("tcp4", "0.0.0.0"),
            ("tcp6", "::"),
            ("tcp4", "192.0.2.1"),
            ("tcp6", "fe80::2%en0"),
        ] {
            let exposed =
                format!("{table}\n{family} 0 0 {host}.51234 *.* LISTEN 1 2 3 4 nido:25 0");
            assert_eq!(listeners_on_loopback(&exposed, 25), Some(false));
        }
    }

    #[test]
    fn listener_audit_never_assumes_safety_without_a_reliable_sample() {
        let local = "tcp4 0 0 127.0.0.1.8335 *.* LISTEN 1 2 3 4 nido:25 0";
        assert_eq!(listeners_on_loopback("", 25), None);
        assert_eq!(
            listeners_on_loopback(&local.replace("LISTEN", "ESTABLISHED"), 25),
            None
        );
        for bad in [
            local.replace("nido:25", "unreadable"),
            local.replace("tcp4", "tcp9"),
            local.replace("127.0.0.1", "unknown"),
            local.replace(".8335", ".bad"),
            "tcp4 0 0 *.8335 *.* LISTEN".into(),
        ] {
            let partial = format!("{local}\n{bad}");
            assert_eq!(listeners_on_loopback(&partial, 25), None);
            let exposed = format!("{partial}\ntcp6 0 0 *.49152 *.* LISTEN 1 2 3 4 nido:25 0");
            assert_eq!(listeners_on_loopback(&exposed, 25), Some(false));
        }
    }

    #[test]
    fn only_our_active_loopback_clients_are_reported_without_pids_or_addresses() {
        let table = "tcp4 0 0 127.0.0.1.49151 127.0.0.1.8335 ESTABLISHED 1 2 3 4 Sparrow:45 0
tcp4 0 0 127.0.0.1.8335 127.0.0.1.49151 ESTABLISHED 1 2 3 4 nido:25 0
tcp4 0 0 127.0.0.1.49152 127.0.0.1.8335 ESTABLISHED 1 2 3 4 other:41 0
tcp4 0 0 127.0.0.1.8335 127.0.0.1.49152 ESTABLISHED 1 2 3 4 nido:99 0
tcp6 0 0 ::1.49153 ::1.50001 ESTABLISHED 1 2 3 4 run_electrum:47 0
tcp6 0 0 ::1.50001 ::1.49153 ESTABLISHED 1 2 3 4 nido:25 0
tcp4 0 0 198.51.100.3.49154 127.0.0.1.8335 ESTABLISHED 1 2 3 4 ignore:81 0
tcp4 0 0 127.0.0.1.8335 198.51.100.3.49154 ESTABLISHED 1 2 3 4 nido:25 0";
        assert_eq!(
            app_names(table, 8335, 50001, 25).unwrap(),
            json!({"rpc":["Sparrow"],"electrum":["run_electrum"]})
        );
        assert_eq!(app_names(table, 8335, 50001, 27), None);
    }

    #[test]
    fn disk_usage_does_not_follow_links_or_reveal_names() {
        let dir = std::env::temp_dir().join(format!(
            "nido-health-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&dir).unwrap();
        fs::create_dir(dir.join("filtros")).unwrap();
        fs::write(dir.join("filtros/filters.dat"), [1; 120]).unwrap();
        fs::write(dir.join("headers-bitcoin.dat"), [0; 25]).unwrap();
        fs::write(dir.join("0123456789abcdef.meta.json"), [7; 12]).unwrap();
        fs::write(dir.join("settings.json"), [4; 3]).unwrap();
        std::os::unix::fs::symlink(dir.join("settings.json"), dir.join("fake")).unwrap();
        let data = storage(&dir).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            data,
            json!({"filters":120,"headers":25,"wallets":12,"other":3,"blocks":0,"total":160,"partial":true})
        );
    }

    #[test]
    fn vault_availability_requires_matching_owner_path_and_fskit_type() {
        // SAFETY: statfs contains only integer fields, no pointers or references.
        let mut m = unsafe { std::mem::zeroed::<libc::statfs>() };
        m.f_owner = 502;
        let name = b"/Volumes/Sparrow Vault";
        for (dst, src) in m.f_mntonname.iter_mut().zip(name) {
            *dst = *src as _
        }
        assert_eq!(vault_state(&[m], name, 502), None);
        for (dst, src) in m.f_fstypename.iter_mut().zip(b"cryptomatorfs") {
            *dst = *src as _
        }
        assert_eq!(vault_state(&[m], name, 502), Some(true));
        assert_eq!(vault_state(&[m], name, 505), None);
        assert_eq!(vault_state(&[m], b"/Volumes/Sparrow", 502), Some(false));
        assert_eq!(
            vault_state(&[m], b"/Volumes/Electrum Vault", 502),
            Some(false)
        );
    }

    #[test]
    fn reconnect_count_is_shared_between_parallel_nodes() {
        let book = crate::peer_book::PeerBook::open(None, vec![]);
        let ip = AddrV2::Ipv4("192.0.2.1".parse().unwrap());
        book.set_connected(1, std::slice::from_ref(&ip));
        book.set_connected(2, std::slice::from_ref(&ip));
        book.release(1);
        assert_eq!(book.observed_times()[0].2, 0);
        book.release(2);
        assert!(book.observed_times().is_empty());
        book.set_connected(3, &[ip]);
        assert_eq!(book.observed_times()[0].2, 1);
    }
}
