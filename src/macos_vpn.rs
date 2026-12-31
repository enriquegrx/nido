//! Observe the selected desktop VPN and optionally require its interface for outbound traffic.
mod dns;
mod guard;
mod mullvad;
mod policy;
pub(crate) mod quick;
mod runtime;
pub(crate) fn available() -> Value {
    json!({"proton":quick::installed(Provider::Proton),"mullvad":quick::installed(Provider::Mullvad)})
}

pub(crate) use guard::Tunnel;
pub(crate) use guard::{
    allow_preferred, install_tor, peer_proxy, proxy, required, resolve_seed, start, tunnel_changes,
    wait_until_connected,
};
use policy::Provider;
pub(crate) use policy::{
    configure_provider, fortress, provider, save_fortress, save_policy, saved_required,
};
pub(crate) use runtime::{TorRuntime, tor_runtime};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

static SAMPLE: Mutex<Option<(Instant, Value)>> = Mutex::new(None);

pub(crate) fn invalidate_sample() {
    if let Ok(mut sample) = SAMPLE.lock() {
        *sample = None;
    }
}

/// Fast policy check for scanner recovery. Never probes the network.
pub(crate) fn guard_waiting() -> bool {
    required() && guard::current().is_none()
}

pub(crate) fn compatible(state: &crate::state::AppState) -> bool {
    (state.socks5.is_none() || state.strict_tor.is_some())
        && compatible_nodes(&state.node_settings.lock().unwrap())
}

pub(crate) fn compatible_nodes(nodes: &crate::own_node::Settings) -> bool {
    nodes
        .exclusive
        .iter()
        .chain(&nodes.preferred)
        .all(|n| n.is_onion())
}

pub fn status() -> Value {
    let mut value = cached_sample();
    let tunnel = guard::current();
    // The route census is cached, the socket policy is live. Do not mix
    // counters from an older interface with the current permission.
    if let Some(active) = &tunnel {
        if value["interface"].as_str() != Some(active.name.as_str()) {
            value = json!({"state": "connected", "interface": active.name});
        }
    } else if required() && value["state"] == "connected" {
        value = json!({"state": "changing"});
    }
    value["provider"] = json!(provider());
    if policy::selected() == Provider::Invalid {
        value["policy_invalid"] = json!(true);
    }
    value["required"] = json!(required());
    value["fortress"] = json!(fortress());
    value["blocked"] = json!(required() && tunnel.is_none());
    if let Some(tunnel) = tunnel
        && !fortress()
    {
        value["vpn_dns"] = json!(tunnel.dns.is_some());
    }
    value
}

fn cached_sample() -> Value {
    let Ok(mut cache) = SAMPLE.lock() else {
        return json!({"state": "unknown"});
    };
    if let Some((at, value)) = cache.as_ref()
        && at.elapsed() < Duration::from_secs(5)
    {
        return value.clone();
    }
    let value = sample();
    *cache = Some((Instant::now(), value.clone()));
    value
}

fn output(command: &str, args: &[&str]) -> Option<String> {
    let result = Command::new(command).args(args).output().ok()?;
    result.status.success().then_some(())?;
    String::from_utf8(result.stdout).ok()
}

fn proton_id(services: &str) -> Result<&str, &'static str> {
    let mut profiles = services
        .lines()
        .filter(|line| line.trim_end().ends_with("[VPN:ch.protonvpn.mac]"));
    let first = profiles.next().ok_or("not_configured")?;
    // Multiple profiles are common after a protocol change. Only select a
    // service unambiguously marked connected, and confirm its status below.
    let mut active = std::iter::once(first)
        .chain(profiles.clone())
        .filter(|s| s.contains("(Connected)"));
    let service = match (active.next(), active.next(), profiles.next()) {
        (Some(line), None, _) => line,
        (None, None, None) => first,
        _ => return Err("unknown"),
    };
    service
        .split_whitespace()
        .find(|word| {
            word.len() == 36
                && word.bytes().enumerate().all(|(i, c)| {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        c == b'-'
                    } else {
                        c.is_ascii_hexdigit()
                    }
                })
        })
        .ok_or("unknown")
}

fn is_utun(name: &str) -> bool {
    name.strip_prefix("utun").is_some_and(|n| {
        !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()) && n.parse::<u32>().is_ok()
    })
}

fn connected_interface(status: &str) -> Result<&str, &'static str> {
    match status.lines().next() {
        Some("Connected") => (),
        Some("Disconnected") => return Err("disconnected"),
        Some("Connecting" | "Disconnecting") => return Err("changing"),
        _ => return Err("unknown"),
    }
    let names: HashSet<_> = status
        .lines()
        .filter_map(|line| line.trim().strip_prefix("InterfaceName : "))
        .collect();
    if names.len() != 1 {
        return Err("changing");
    }
    names
        .into_iter()
        .find(|name| is_utun(name))
        .ok_or("changing")
}

fn sources(config: &str) -> Vec<IpAddr> {
    let mut addresses: Vec<IpAddr> = config.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        if !matches!(fields.next(), Some("inet" | "inet6")) {
            return None;
        }
        let addr: IpAddr = fields.next()?.split('%').next()?.parse().ok()?;
        if addr.is_loopback() || addr.is_unspecified() || addr.is_multicast()
            || matches!(addr, IpAddr::V6(v6) if v6.is_unicast_link_local() || v6.to_ipv4_mapped().is_some())
        {
            return None;
        }
        Some(addr)
    }).collect();
    addresses.sort_unstable();
    addresses
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Service {
    Proton(String),
    Mullvad(u64),
}

fn selected_interface(selected: Provider) -> Result<(Service, String), &'static str> {
    match selected {
        Provider::Proton => {
            let services = output("/usr/sbin/scutil", &["--nc", "list"]).ok_or("unknown")?;
            let id = proton_id(&services)?;
            let status = output("/usr/sbin/scutil", &["--nc", "status", id]).ok_or("unknown")?;
            Ok((
                Service::Proton(id.to_owned()),
                connected_interface(&status)?.to_owned(),
            ))
        }
        Provider::Mullvad => {
            let (token, interface) = mullvad::connected()?;
            Ok((Service::Mullvad(token), interface))
        }
        Provider::Invalid => Err("unknown"),
    }
}

fn unchanged(service: &Service, name: &str) -> bool {
    match service {
        Service::Proton(id) => output("/usr/sbin/scutil", &["--nc", "status", id])
            .is_some_and(|value| connected_interface(&value) == Ok(name)),
        Service::Mullvad(token) => mullvad::connected()
            .is_ok_and(|(current, interface)| current == *token && interface == name),
    }
}

fn observe() -> Result<Tunnel, &'static str> {
    let (service, name) = selected_interface(policy::selected())?;
    let index = guard::index(&name).ok_or("changing")?;
    let config = output("/sbin/ifconfig", &[&name]).ok_or("unknown")?;
    let sources = match &service {
        Service::Proton(_) => sources(&config),
        Service::Mullvad(_) => mullvad::addresses(&name, &config).ok_or("changing")?,
    };
    if sources.is_empty() {
        return Err("changing");
    }
    let dns = if required() && !fortress() {
        match &service {
            Service::Proton(_) => output("/usr/sbin/scutil", &["--dns"])
                .and_then(|config| dns::scoped(&config, &name, index.get())),
            Service::Mullvad(_) => mullvad::resolver(),
        }
    } else {
        None
    };
    if !unchanged(&service, &name) || guard::index(&name) != Some(index) {
        return Err("changing");
    }
    Ok(Tunnel {
        service,
        name,
        index,
        sources,
        dns,
    })
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RouteRow {
    family: u8,
    local: [u8; 16],
    remote: [u8; 16],
}
unsafe extern "C" {
    fn nido_tcp_routes(rows: *mut RouteRow, capacity: i32) -> i32;
}

fn own_routes() -> Option<Vec<(IpAddr, IpAddr)>> {
    let mut rows = vec![RouteRow::default(); 1024];
    // SAFETY: the C function only writes up to the supplied capacity of repr(C) rows.
    let count = unsafe { nido_tcp_routes(rows.as_mut_ptr(), rows.len() as i32) };
    let used = rows.get(..usize::try_from(count).ok()?)?;
    used.iter()
        .map(|r| {
            let address = |bytes: [u8; 16]| match r.family {
                4 => Some(IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]])),
                6 => Some(IpAddr::from(bytes).to_canonical()),
                _ => None,
            };
            Some((address(r.local)?, address(r.remote)?))
        })
        .collect()
}

fn sample() -> Value {
    let tunnel = match observe() {
        Ok(tunnel) => tunnel,
        Err(state) => return json!({"state": state}),
    };
    let interface = tunnel.name.as_str();
    let addresses = &tunnel.sources;
    let state = "connected";
    let Some(sockets) = own_routes().or_else(own_routes) else {
        return json!({"state":state,"interface":interface,"route_error":"socket_snapshot"});
    };
    let mut routes = HashMap::new();
    let mut destinations = BTreeMap::new();
    let mut counts = [0; 3];
    for (local, remote) in sockets {
        if remote.is_loopback() {
            continue;
        }
        let route = routes.entry(remote).or_insert_with(|| {
            let family = if remote.is_ipv4() { "-inet" } else { "-inet6" };
            output("/sbin/route", &["-n", "get", family, &remote.to_string()]).and_then(|value| {
                value.lines().find_map(|line| {
                    line.trim()
                        .strip_prefix("interface:")
                        .map(|name| name.trim().to_owned())
                })
            })
        });
        let tunnel_address = addresses.contains(&local);
        let index = match route.as_deref() {
            Some(name) if name == interface && tunnel_address => 0,
            Some(name) if name != interface && !tunnel_address => 1,
            _ => 2,
        };
        counts[index] += 1;
        let label = ["tunnel", "outside", "unknown"][index];
        destinations
            .entry(remote.to_string())
            .and_modify(|previous| {
                if *previous != label {
                    *previous = "unknown";
                }
            })
            .or_insert(label);
    }
    // Discard the route sample if the VPN reconnected or changed interface while we read it.
    if !unchanged(&tunnel.service, interface) || guard::index(interface) != Some(tunnel.index) {
        return json!({"state": "changing"});
    }
    json!({
        "state": state, "interface": interface, "destinations": destinations,
        "tunnel": counts[0], "outside": counts[1], "unknown": counts[2],
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn native_snapshot_includes_this_process_tcp_connections() {
        use std::net::{TcpListener, TcpStream};
        for host in ["127.0.0.1", "::1"] {
            let addr = host.parse::<IpAddr>().unwrap();
            let listener = TcpListener::bind((addr, 0)).unwrap();
            let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let _server = listener.accept().unwrap();
            assert!((0..10).any(|_| own_routes().is_some_and(|r| r.contains(&(addr, addr)))));
        }
    }
    use super::*;

    #[test]
    fn ambiguous_or_unverified_proton_connections_are_unavailable() {
        let id = "01234567-89AB-CDEF-0123-456789ABCDEF";
        let profile = format!("* (Connected) {id} VPN \"ProtonVPN\" [VPN:ch.protonvpn.mac]");
        assert_eq!(proton_id(&profile), Ok(id));
        assert!(proton_id(&profile.replace("ch.protonvpn.mac", "other")).is_err());
        assert!(proton_id(&format!("{profile}\n{profile}")).is_err());
        assert!(proton_id(&profile.replace(id, "invalid")).is_err());
        for status in [
            "Disconnected\nInterfaceName : utun0",
            "Disconnecting\nInterfaceName : utun1",
            "Connecting\nInterfaceName : utun2",
            "Connected\nInterfaceName : en0",
            "Connected\nInterfaceName : utun",
            "Connected\nInterfaceName : utun2\nInterfaceName : utun3",
            "Connected",
        ] {
            assert!(connected_interface(status).is_err());
        }
        assert_eq!(
            connected_interface("Connected\n InterfaceName : utun42"),
            Ok("utun42")
        );
        let addresses = sources(" inet6 fe80::1%utun3 prefixlen 64\n inet 10.2.0.2 --> 10.2.0.2");
        assert_eq!(addresses, vec!["10.2.0.2".parse::<IpAddr>().unwrap()]);
    }
}
