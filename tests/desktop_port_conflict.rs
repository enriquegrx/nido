// The desktop supervisor must only send its session token to its own child's listener.
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(15);

struct Profile(PathBuf);

impl Drop for Profile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Server {
    fn start(home: &Path, token: &str, bridge: u16) -> (Self, u16) {
        let mut server = Self(
            Command::new(env!("CARGO_BIN_EXE_neutrino"))
                .args([
                    "--app",
                    "--no-browser",
                    "--peers",
                    "127.0.0.1",
                    "--tx-clearnet",
                    "--electrum-port",
                ])
                .arg(bridge.to_string())
                .env("HOME", home)
                .env("LOCALAPPDATA", home)
                .env("XDG_DATA_HOME", home)
                .env("NIDO_UI_TOKEN", token)
                .env("NIDO_SUPERVISED", "1")
                .env_remove("NIDO_RPC_PASSWORD")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .spawn()
                .expect("start Nido"),
        );
        let stdout = server.0.stdout.take().unwrap();
        let (send, recv) = mpsc::channel();
        std::thread::spawn(move || {
            let mut announced = None;
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Some(port) = line
                    .strip_prefix("NIDO_URL http://127.0.0.1:")
                    .and_then(|s| s.strip_suffix('/'))
                {
                    assert!(announced.is_none());
                    announced = Some(port.parse::<u16>().unwrap());
                } else if line == "NIDO_HTTP_READY" {
                    let _ = send.send(announced.take().expect("URL before readiness"));
                }
            }
        });
        let port = recv
            .recv_timeout(TIMEOUT)
            .expect("sidecar should announce its own URL and finish initialization");
        (server, port)
    }

    fn expect_exit(&mut self, code: i32) {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert_eq!(status.code(), Some(code));
                return;
            }
            assert!(Instant::now() < deadline, "sidecar did not exit");
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

// An already occupied port requires the same fallback. Never talk to its owner.
fn occupy(port: u16) -> Option<TcpListener> {
    match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
        Ok(listener) => {
            listener.set_nonblocking(true).unwrap();
            Some(listener)
        }
        Err(e) if e.kind() == ErrorKind::AddrInUse => None,
        Err(e) => panic!("cannot reserve test port: {e}"),
    }
}

fn http(port: u16, request: &str) -> String {
    let mut stream =
        TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), TIMEOUT).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

fn rpc(port: u16, token: &str, method: &str, params: Value) -> Value {
    let body = json!({"jsonrpc":"2.0", "id":1, "method":method, "params":params}).to_string();
    let origin = format!("127.0.0.1:{port}");
    let request = format!(
        "POST / HTTP/1.0\r\nHost: {origin}\r\nOrigin: http://{origin}\r\nContent-Type: application/json\r\nCookie: nidoplusplus_ui={token}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let response = http(port, &request);
    assert!(
        response.lines().next().unwrap().contains(" 200 "),
        "RPC {method} requires an authenticated same-origin request"
    );
    let reply: Value = serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert!(reply["error"].is_null(), "RPC {method}: {}", reply["error"]);
    reply["result"].clone()
}

#[test]
fn supervised_port_conflict_preserves_controls_and_network_preferences() {
    let busy = [occupy(48337), occupy(38337)];
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).unwrap();
    let token: String = random.iter().map(|v| format!("{v:02x}")).collect();
    let profile = Profile(
        std::env::temp_dir().join(format!("nido-supervisor-{:x}", getrandom::u64().unwrap())),
    );
    let base = if cfg!(target_os = "macos") {
        profile.0.join("Library/Application Support/NIDO ++")
    } else if cfg!(windows) {
        profile.0.join("NIDO ++")
    } else {
        profile.0.join("nidoplusplus")
    };
    std::fs::create_dir_all(&base).unwrap();
    std::fs::write(base.join("red"), "testnet4\n").unwrap();
    let bridge = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut first_port = 0;
    for (round, (network, standard, next)) in [
        ("testnet4", 48337, "signet"),
        ("signet", 38337, "testnet4"),
        ("testnet4", 48337, "testnet4"),
    ]
    .into_iter()
    .enumerate()
    {
        let (mut sidecar, port) = Server::start(&profile.0, &token, bridge);
        assert_ne!(
            port, standard,
            "never send the session token to the busy port"
        );
        let session = http(
            port,
            &format!("GET /?token={token} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        assert!(session.lines().next().unwrap().contains(" 303 "));
        assert!(
            session
                .to_ascii_lowercase()
                .contains(&format!("set-cookie: nidoplusplus_ui={token};"))
        );
        let info = rpc(port, &token, "getappinfo", json!([]));
        assert_eq!(info["switchable"], true);
        assert_eq!(info["network"], network);
        assert_eq!(info["ports"][network], port);
        assert_eq!(
            rpc(port, &token, "setnetwork", json!([network]))["port"],
            port
        );
        if round == 0 {
            first_port = port;
            assert_eq!(rpc(port, &token, "setlanguage", json!(["en"])), "en");
            assert_eq!(
                rpc(port, &token, "setelectrumbridge", json!([false]))["enabled"],
                false
            );
            assert_eq!(
                rpc(port, &token, "setelectrumbridge", json!([true]))["enabled"],
                true
            );
            assert!(TcpStream::connect((Ipv4Addr::LOCALHOST, bridge)).is_ok());
        } else {
            assert_eq!(info["language"], "en");
        }
        if network == next {
            assert_eq!(
                port, first_port,
                "reuse this profile's port after two switches"
            );
            rpc(port, &token, "stop", json!([]));
            sidecar.expect_exit(0);
        } else {
            assert_eq!(
                rpc(port, &token, "setnetwork", json!([next]))["restarting"],
                true
            );
            sidecar.expect_exit(3);
            assert_eq!(
                std::fs::read_to_string(base.join("red")).unwrap().trim(),
                next
            );
        }
    }
    for listener in busy.iter().flatten() {
        assert_eq!(listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    }
}
