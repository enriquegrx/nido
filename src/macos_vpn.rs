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
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::process::{Command, Stdio};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

/// A sample younger than this is served without asking for another.
const FRESH: Duration = Duration::from_secs(5);
/// Older samples are never served, even if the sampler is stuck.
const MAX_AGE: Duration = Duration::from_secs(30);
/// Minimum spacing between the starts of two samples.
const MIN_INTERVAL: Duration = Duration::from_secs(1);
/// Bounds for the `route` lookups of one sample (one process at a time).
const MAX_ROUTE_LOOKUPS: usize = 64;
const ROUTE_TIMEOUT: Duration = Duration::from_secs(2);
const SAMPLE_BUDGET: Duration = Duration::from_secs(10);

/// The interface generation a sample was taken on.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Identity {
    name: String,
    index: NonZeroU32,
}

#[derive(Debug, Clone)]
struct Sample {
    /// When the observation started: its age is never underestimated.
    at: Instant,
    value: Value,
    tunnel: Option<Identity>,
}

/// Shared state between `status()` (reader) and the single sampling thread.
/// The lock is never held while sampling.
struct Cache {
    generation: u64,
    sample: Option<Sample>,
    requested: bool,
    last_start: Option<Instant>,
}

impl Cache {
    const fn new() -> Self {
        Self {
            generation: 0,
            sample: None,
            requested: false,
            last_start: None,
        }
    }

    /// Repeated requests coalesce into one pending sample.
    fn request(&mut self) {
        self.requested = true;
    }

    /// Forget the current sample and any sample already in flight.
    fn invalidate(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.sample = None;
        self.requested = true;
    }

    /// Time the worker must still wait before starting, if requested at all.
    fn wait(&self, now: Instant) -> Option<Duration> {
        if !self.requested {
            return None;
        }
        Some(self.last_start.map_or(Duration::ZERO, |t| {
            MIN_INTERVAL.saturating_sub(now.saturating_duration_since(t))
        }))
    }

    fn begin(&mut self, now: Instant) -> Option<u64> {
        (self.wait(now)? == Duration::ZERO).then_some(())?;
        self.requested = false;
        self.last_start = Some(now);
        Some(self.generation)
    }

    /// A result from an invalidated generation is discarded, never resurrected.
    fn finish(&mut self, generation: u64, sample: Sample) -> bool {
        if generation != self.generation || self.sample.as_ref().is_some_and(|s| s.at > sample.at) {
            return false;
        }
        self.sample = Some(sample);
        true
    }

    fn read(&self, now: Instant) -> Option<(Value, Option<Identity>, Duration)> {
        let sample = self.sample.as_ref()?;
        let age = now.saturating_duration_since(sample.at);
        (age <= MAX_AGE).then(|| (sample.value.clone(), sample.tunnel.clone(), age))
    }
}

static CACHE: Mutex<Cache> = Mutex::new(Cache::new());
static WAKE: Condvar = Condvar::new();
static WORKER: OnceLock<bool> = OnceLock::new();

fn cache() -> MutexGuard<'static, Cache> {
    CACHE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Wake the single sampling thread, starting it once. False if unavailable.
fn wake_worker() -> bool {
    let running = *WORKER.get_or_init(|| {
        std::thread::Builder::new()
            .name("nido-vpn-sample".into())
            .spawn(worker)
            .is_ok()
    });
    if running {
        WAKE.notify_one();
    }
    running
}

fn worker() {
    let mut guard = cache();
    loop {
        let now = Instant::now();
        match guard.wait(now) {
            None => guard = WAKE.wait(guard).unwrap_or_else(|e| e.into_inner()),
            Some(delay) if !delay.is_zero() => {
                guard = WAKE
                    .wait_timeout(guard, delay)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
            Some(_) => {
                let Some(generation) = guard.begin(now) else {
                    continue;
                };
                drop(guard);
                let (value, tunnel) = std::panic::catch_unwind(sample)
                    .unwrap_or_else(|_| (json!({"state": "unknown"}), None));
                guard = cache();
                guard.finish(
                    generation,
                    Sample {
                        at: now,
                        value,
                        tunnel,
                    },
                );
            }
        }
    }
}

/// Ask for a new sample without waiting for it. Requests made while a sample
/// is running coalesce: at most one sampling thread and one `route` process.
pub(crate) fn refresh_sample() -> bool {
    cache().request();
    wake_worker()
}

/// Drop the current sample (e.g. after sleep) and any result still in flight.
pub(crate) fn invalidate_sample() {
    cache().invalidate();
    wake_worker();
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

/// Never blocks on system tools: returns the cached census (with
/// `sample_age_ms`) and asks the background thread for a new one if needed.
pub fn status() -> Value {
    let tunnel = guard::current();
    let cached = cache().read(Instant::now());
    let (mut value, refresh) = view(cached, tunnel.as_deref(), required(), guard::index);
    if refresh && !refresh_sample() {
        value = json!({"state": "unknown"});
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

/// The route census is cached, the socket policy and interface indexes are
/// live. Never mix counters from another interface generation with the
/// current one. Returns the value and whether a new sample is needed.
fn view(
    cached: Option<(Value, Option<Identity>, Duration)>,
    active: Option<&Tunnel>,
    required: bool,
    live: impl Fn(&str) -> Option<NonZeroU32>,
) -> (Value, bool) {
    let pending = || json!({"state": "changing", "sampling": true});
    let Some((mut value, identity, age)) = cached else {
        return (pending(), true);
    };
    if let Some(active) = active {
        if identity
            .as_ref()
            .is_none_or(|id| id.name != active.name || id.index != active.index)
        {
            return (
                json!({"state": "connected", "interface": active.name, "sampling": true}),
                true,
            );
        }
    } else if required && value["state"] == "connected" {
        return (json!({"state": "changing"}), true);
    }
    // The interface vanished or was recreated (same name, new index) after the sample.
    if let Some(id) = &identity
        && live(&id.name) != Some(id.index)
    {
        return (pending(), true);
    }
    value["sample_age_ms"] = json!(u64::try_from(age.as_millis()).unwrap_or(u64::MAX));
    (value, age >= FRESH)
}

/// Like `output`, but kills the process after `limit` and reads at most 64 KiB.
fn bounded_output(command: &str, args: &[&str], limit: Duration) -> Option<String> {
    let mut child = Command::new(command)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                let mut out = String::new();
                child
                    .stdout
                    .take()?
                    .take(64 * 1024)
                    .read_to_string(&mut out)
                    .ok()?;
                return Some(out);
            }
            Ok(Some(_)) => return None,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn route_interface(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        line.trim()
            .strip_prefix("interface:")
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty())
    })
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
    lport: u16,
    rport: u16,
}
unsafe extern "C" {
    fn nido_tcp_routes(rows: *mut RouteRow, capacity: i32) -> i32;
}

/// One of our established TCP sockets. Ports only tell sockets apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Socket {
    local: SocketAddr,
    remote: SocketAddr,
}

fn own_routes() -> Option<Vec<Socket>> {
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
            Some(Socket {
                local: SocketAddr::new(address(r.local)?, r.lport),
                remote: SocketAddr::new(address(r.remote)?, r.rport),
            })
        })
        .collect()
}

/// Classify only sockets present in both snapshots, taken before and after
/// the route lookups: a socket closed meanwhile is never counted.
fn census(
    before: &[Socket],
    after: &[Socket],
    interface: &str,
    sources: &[IpAddr],
    routes: &HashMap<IpAddr, Option<String>>,
) -> Value {
    let initial: HashSet<_> = before.iter().collect();
    let mut seen = HashSet::new();
    let mut destinations = BTreeMap::new();
    let mut counts = [0u64; 3];
    for socket in after {
        let remote = socket.remote.ip();
        if remote.is_loopback() || !seen.insert(socket) {
            continue;
        }
        let tunnel_address = sources.contains(&socket.local.ip());
        let index = match routes
            .get(&remote)
            .filter(|_| initial.contains(socket))
            .and_then(Option::as_deref)
        {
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
    json!({
        "state": "connected", "interface": interface, "destinations": destinations,
        "tunnel": counts[0], "outside": counts[1], "unknown": counts[2],
    })
}

/// Runs only on the sampling thread.
fn sample() -> (Value, Option<Identity>) {
    let tunnel = match observe() {
        Ok(tunnel) => tunnel,
        Err(state) => return (json!({"state": state}), None),
    };
    let interface = tunnel.name.as_str();
    let identity = Identity {
        name: tunnel.name.clone(),
        index: tunnel.index,
    };
    let snapshot_error =
        || json!({"state":"connected","interface":interface,"route_error":"socket_snapshot"});
    let Some(before) = own_routes().or_else(own_routes) else {
        return (snapshot_error(), Some(identity));
    };
    // One `route` process at a time, bounded in number and duration. A
    // destination left without a route is counted as unknown, never as tunnel.
    let deadline = Instant::now() + SAMPLE_BUDGET;
    let mut routes = HashMap::new();
    for remote in before.iter().map(|s| s.remote.ip()) {
        if remote.is_loopback() || routes.contains_key(&remote) {
            continue;
        }
        let route = (routes.len() < MAX_ROUTE_LOOKUPS && Instant::now() < deadline)
            .then(|| {
                let family = if remote.is_ipv4() { "-inet" } else { "-inet6" };
                let args = ["-n", "get", family, &remote.to_string()];
                bounded_output("/sbin/route", &args, ROUTE_TIMEOUT)
            })
            .flatten()
            .as_deref()
            .and_then(route_interface);
        routes.insert(remote, route);
    }
    let Some(after) = own_routes().or_else(own_routes) else {
        return (snapshot_error(), Some(identity));
    };
    // Discard the route sample if the VPN reconnected or changed interface while we read it.
    if !unchanged(&tunnel.service, interface) || guard::index(interface) != Some(tunnel.index) {
        return (json!({"state": "changing"}), None);
    }
    (
        census(&before, &after, interface, &tunnel.sources, &routes),
        Some(identity),
    )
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
            let pair = Socket {
                local: _client.local_addr().unwrap(),
                remote: _client.peer_addr().unwrap(),
            };
            assert!((0..10).any(|_| own_routes().is_some_and(|r| r.contains(&pair))));
            drop((_client, _server));
            assert!((0..10).any(|_| own_routes().is_some_and(|r| !r.contains(&pair))));
        }
    }

    #[test]
    fn closing_sockets_during_snapshots_do_not_fail_the_census() {
        use std::net::{TcpListener, TcpStream};
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let churn = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let addr = listener.local_addr().unwrap();
                // Bounded so TIME_WAIT never exhausts the ephemeral ports.
                for _ in 0..2000 {
                    if stop.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    let client = TcpStream::connect(addr).unwrap();
                    let server = listener.accept().unwrap();
                    drop((client, server));
                    // Reuse descriptor numbers for non-sockets as well.
                    let _ = std::fs::File::open("/dev/null");
                }
            })
        };
        let ok = (0..200).filter(|_| own_routes().is_some()).count();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        churn.join().unwrap();
        assert_eq!(ok, 200);
    }
    use super::*;

    fn id(name: &str, index: u32) -> Identity {
        Identity {
            name: name.into(),
            index: NonZeroU32::new(index).unwrap(),
        }
    }

    fn connected(name: &str, index: u32) -> Sample {
        Sample {
            at: Instant::now(),
            value: json!({"state": "connected", "interface": name, "tunnel": 1, "outside": 0, "unknown": 0}),
            tunnel: Some(id(name, index)),
        }
    }

    #[test]
    fn invalidation_discards_samples_in_flight_and_requests_coalesce() {
        let mut cache = Cache::new();
        let t0 = Instant::now();
        assert_eq!(cache.begin(t0), None, "nothing requested");
        cache.request();
        cache.request();
        let generation = cache.begin(t0).unwrap();
        assert_eq!(cache.begin(t0), None, "two requests, one sample");
        // Invalidated while sampling: the old result is never stored.
        cache.invalidate();
        assert!(!cache.finish(generation, connected("utun3", 9)));
        assert!(cache.read(t0).is_none());
        // The invalidation itself asks for a new sample, after MIN_INTERVAL.
        assert_eq!(cache.wait(t0), Some(MIN_INTERVAL));
        assert_eq!(cache.begin(t0), None);
        let next = cache.begin(t0 + MIN_INTERVAL).unwrap();
        assert!(cache.finish(next, connected("utun3", 9)));
        assert!(cache.read(Instant::now()).is_some());
        // A later invalidation clears it, and an old generation cannot return.
        cache.invalidate();
        assert!(!cache.finish(next, connected("utun3", 9)));
        assert!(cache.read(Instant::now()).is_none());
    }

    #[test]
    fn samples_age_and_expire() {
        let mut cache = Cache::new();
        cache.request();
        let generation = cache.begin(Instant::now()).unwrap();
        let sample = connected("utun3", 9);
        let at = sample.at;
        assert!(cache.finish(generation, sample));
        let live = |_: &str| NonZeroU32::new(9);
        let (value, refresh) = view(
            cache.read(at + Duration::from_millis(1500)),
            None,
            false,
            live,
        );
        assert_eq!(value["sample_age_ms"], 1500);
        assert_eq!(value["tunnel"], 1);
        assert!(!refresh);
        let (value, refresh) = view(cache.read(at + FRESH), None, false, live);
        assert_eq!(value["sample_age_ms"], 5000);
        assert!(refresh, "served while a new one is taken");
        assert!(
            cache
                .read(at + MAX_AGE + Duration::from_millis(1))
                .is_none()
        );
        let (value, refresh) = view(None, None, false, live);
        assert_eq!(value, json!({"state": "changing", "sampling": true}));
        assert!(refresh);
    }

    #[test]
    fn interface_changes_never_reuse_old_counters() {
        let sample = connected("utun3", 9);
        let cached = || Some((sample.value.clone(), sample.tunnel.clone(), Duration::ZERO));
        let tunnel = |name: &str, index: u32| Tunnel {
            service: Service::Proton("test".into()),
            name: name.into(),
            index: NonZeroU32::new(index).unwrap(),
            sources: Vec::new(),
            dns: None,
        };
        let live = |_: &str| NonZeroU32::new(9);
        // Same generation: the census is kept.
        let (value, refresh) = view(cached(), Some(&tunnel("utun3", 9)), true, live);
        assert_eq!(value["tunnel"], 1);
        assert!(!refresh);
        // Same name recreated with a new index, or another interface.
        for active in [tunnel("utun3", 10), tunnel("utun4", 9)] {
            let (value, refresh) = view(cached(), Some(&active), true, live);
            assert!(value.get("tunnel").is_none() && value.get("outside").is_none());
            assert_eq!(value["interface"], active.name.as_str());
            assert!(refresh);
        }
        // Guard revoked while required.
        let (value, refresh) = view(cached(), None, true, live);
        assert_eq!(value, json!({"state": "changing"}));
        assert!(refresh);
        // Observe-only: the interface vanished or was recreated after the sample.
        for live in [None, NonZeroU32::new(10)] {
            let (value, refresh) = view(cached(), None, false, move |_: &str| live);
            assert_eq!(value, json!({"state": "changing", "sampling": true}));
            assert!(refresh);
        }
    }

    #[test]
    fn sockets_closed_between_snapshots_are_not_counted() {
        let socket = |local: &str, remote: &str| Socket {
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
        };
        let inside = socket("10.2.0.2:50000", "192.0.2.1:8333");
        let closed = socket("192.168.1.5:50001", "192.0.2.2:8333");
        let new = socket("192.168.1.5:50002", "192.0.2.3:8333");
        let reused = socket("192.168.1.5:50003", "192.0.2.1:8333");
        let local = socket("127.0.0.1:50004", "127.0.0.1:8332");
        let sources: [IpAddr; 1] = ["10.2.0.2".parse().unwrap()];
        let routes: HashMap<IpAddr, Option<String>> = [
            ("192.0.2.1", Some("utun3")),
            ("192.0.2.2", Some("en0")),
            ("192.0.2.4", None),
        ]
        .into_iter()
        .map(|(ip, name)| (ip.parse().unwrap(), name.map(str::to_owned)))
        .collect();
        let value = census(
            &[inside, closed, reused, local, inside],
            &[inside, new, local],
            "utun3",
            &sources,
            &routes,
        );
        assert_eq!(value["tunnel"], 1);
        assert_eq!(value["outside"], 0, "a closed outside socket is not a leak");
        assert_eq!(value["unknown"], 1);
        assert_eq!(
            value["destinations"],
            json!({"192.0.2.1": "tunnel","192.0.2.3":"unknown"})
        );
        // A surviving socket without a verified route is unknown, never tunnel.
        let unrouted = socket("10.2.0.2:50005", "192.0.2.4:8333");
        let value = census(&[unrouted], &[unrouted], "utun3", &sources, &routes);
        assert_eq!(
            (value["tunnel"].as_u64(), value["unknown"].as_u64()),
            (Some(0), Some(1))
        );
        let value = census(&[closed], &[closed], "utun3", &sources, &routes);
        assert_eq!(value["outside"], 1);
    }

    #[test]
    fn route_output_and_bounded_processes() {
        let route = "   route to: 192.0.2.1\n  interface: utun3\n      flags: <UP>";
        assert_eq!(route_interface(route).as_deref(), Some("utun3"));
        assert_eq!(route_interface("  interface: \n"), None);
        assert_eq!(route_interface("route: writing to routing socket"), None);
        assert_eq!(
            bounded_output("/bin/echo", &["interface: lo0"], ROUTE_TIMEOUT).as_deref(),
            Some("interface: lo0\n")
        );
        assert_eq!(bounded_output("/usr/bin/false", &[], ROUTE_TIMEOUT), None);
        let started = Instant::now();
        assert_eq!(
            bounded_output("/bin/sleep", &["5"], Duration::from_millis(100)),
            None
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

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
