//! Opt-in fee estimates from the operator's Bitcoin Core RPC. Credentials are read at
//! request time so Core can rotate its cookie; they never enter the saved settings or UI.
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use bdk_wallet::bitcoin::Network;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

const TARGETS: [u16; 3] = [2, 6, 12];
const TTL: Duration = Duration::from_secs(60);
const FAILURE_TTL: Duration = Duration::from_secs(10);

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    endpoint: SocketAddr,
    /// A null path uses process environment variables instead.
    cookie: Option<PathBuf>,
}

impl Settings {
    fn validate(&self) -> Result<(), &'static str> {
        if !self.endpoint.ip().is_loopback() || self.endpoint.port() == 0 {
            return Err("Core RPC requires a loopback IP address and port");
        }
        if let Some(p) = &self.cookie {
            if !p.is_absolute() || p.file_name().is_none_or(|f| f != ".cookie") {
                return Err("Use the absolute path to the Bitcoin Core .cookie file");
            }
            #[cfg(windows)]
            if !matches!(p.components().next(), Some(std::path::Component::Prefix(prefix)) if matches!(prefix.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)))
            {
                return Err("Use a local drive for the Bitcoin Core cookie");
            }
        }
        Ok(())
    }

    fn authorization(&self) -> Result<header::HeaderValue, Problem> {
        let credentials = match &self.cookie {
            Some(path) => {
                let metadata = std::fs::metadata(path).map_err(|_| Problem::Credentials)?;
                if !metadata.is_file() || metadata.len() > 4096 {
                    return Err(Problem::Credentials);
                }
                let mut value = Zeroizing::new(String::new());
                std::fs::File::open(path)
                    .and_then(|f| f.take(4097).read_to_string(&mut value))
                    .map_err(|_| Problem::Credentials)?;
                let len = value.trim_end_matches(['\n', '\r']).len();
                value.truncate(len);
                if value.len() > 4096
                    || !value
                        .strip_prefix("__cookie__:")
                        .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_graphic()))
                {
                    return Err(Problem::Credentials);
                }
                value
            }
            None => {
                let user = std::env::var("NIDO_CORE_RPC_USER").map_err(|_| Problem::Credentials)?;
                let password = Zeroizing::new(
                    std::env::var("NIDO_CORE_RPC_PASSWORD").map_err(|_| Problem::Credentials)?,
                );
                if user.is_empty() || user.contains(':') || password.is_empty() {
                    return Err(Problem::Credentials);
                }
                Zeroizing::new(format!("{user}:{}", password.as_str()))
            }
        };
        let mut value = Zeroizing::new(String::from("Basic "));
        base64::engine::general_purpose::STANDARD.encode_string(credentials.as_bytes(), &mut value);
        let mut auth =
            header::HeaderValue::from_bytes(value.as_bytes()).map_err(|_| Problem::Credentials)?;
        auth.set_sensitive(true);
        Ok(auth)
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Problem {
    Disabled,
    Configuration,
    Credentials,
    Unreachable,
    WrongNetwork,
    CoreStarting,
    EstimatorDisabled,
    InvalidReply,
    InsufficientData,
}

impl Problem {
    fn message(self) -> &'static str {
        match self {
            Self::Disabled => "Core fee estimates are disabled",
            Self::Configuration => "Invalid saved Core fee configuration",
            Self::Credentials => "Core RPC credentials unavailable or refused",
            Self::Unreachable => "Core RPC unavailable or timed out",
            Self::WrongNetwork => "The Core RPC endpoint is on another Bitcoin network",
            Self::CoreStarting => "Bitcoin Core is starting",
            Self::EstimatorDisabled => "Fee estimation disabled in Bitcoin Core",
            Self::InvalidReply => "Invalid Bitcoin Core RPC reply",
            Self::InsufficientData => "Insufficient data or no feerate found",
        }
    }
}

fn rpc_result(reply: &Value) -> Result<&Value, Problem> {
    let error = &reply["error"];
    if error.is_null() {
        return reply.get("result").ok_or(Problem::InvalidReply);
    }
    Err(match error["code"].as_i64() {
        Some(-28) => Problem::CoreStarting,
        Some(-32603) if error["message"] == "Fee estimation disabled" => Problem::EstimatorDisabled,
        _ => Problem::InvalidReply,
    })
}

#[derive(Clone, Copy)]
struct Estimate {
    rate: Option<f64>,
    blocks: u16,
}

#[derive(Clone, Copy, Hash, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Economical,
    Conservative,
}

impl Mode {
    pub fn parse(value: Option<&Value>) -> Option<Self> {
        let mode = match value {
            None | Some(Value::Null) => return Some(Self::Economical),
            Some(v) => v.as_str()?,
        };
        if mode.eq_ignore_ascii_case("economical") || mode.eq_ignore_ascii_case("unset") {
            Some(Self::Economical)
        } else if mode.eq_ignore_ascii_case("conservative") {
            Some(Self::Conservative)
        } else {
            None
        }
    }
}

pub fn target(value: &Value) -> Option<u16> {
    value
        .as_u64()
        .and_then(|n| (1..=1008).contains(&n).then_some(n as u16))
}

pub fn estimate_params(params: &Value) -> Result<(u16, Mode), &'static str> {
    let (blocks, mode, options) = match params {
        Value::Array(a) if a.len() <= 3 => (a.first(), a.get(1), a.get(2)),
        Value::Object(map)
            if map
                .keys()
                .all(|k| matches!(k.as_str(), "conf_target" | "estimate_mode" | "options")) =>
        {
            (
                map.get("conf_target"),
                map.get("estimate_mode"),
                map.get("options"),
            )
        }
        _ => return Err("Expected conf_target, optional estimate_mode and optional options"),
    };
    let blocks = blocks
        .and_then(target)
        .ok_or("Expected a confirmation target between 1 and 1008 blocks")?;
    let mode =
        Mode::parse(mode).ok_or("Expected unset, economical or conservative estimate mode")?;
    if let Some(options) = options.filter(|v| !v.is_null()) {
        let fields = options
            .as_object()
            .ok_or("Expected a fee estimator options object")?;
        let defaults = fields.iter().all(|(key, value)| match key.as_str() {
            "verbosity" => value.as_u64() == Some(1),
            "fee_rate_estimator" => value.as_str() == Some("auto"),
            _ => false,
        });
        if !defaults {
            return Err("Nido supports the default fee estimator and verbosity 1");
        }
    }
    Ok((blocks, mode))
}

struct State {
    settings: Option<Settings>,
    config_error: bool,
    cache: HashMap<(u16, Mode), (Instant, Estimate)>,
    failure: Option<(Instant, Problem)>,
}

pub struct FeeSource {
    network: Network,
    file: Option<PathBuf>,
    state: Mutex<State>,
}

impl FeeSource {
    pub fn new(network: Network, dir: Option<&Path>) -> Self {
        let file = dir.map(|p| p.join(format!("core-fees-{}.json", network.to_core_arg())));
        let settings =
            file.as_ref()
                .map(|p| match std::fs::read(p) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                    bytes => serde_json::from_slice::<Option<Settings>>(&bytes?)
                        .map_err(io::Error::other),
                })
                .transpose()
                .map(Option::flatten);
        let config_error = settings.is_err()
            || settings
                .as_ref()
                .ok()
                .and_then(Option::as_ref)
                .is_some_and(|s| s.validate().is_err());
        let state = State {
            settings: if config_error {
                None
            } else {
                settings.ok().flatten()
            },
            config_error,
            cache: HashMap::new(),
            failure: None,
        };
        Self {
            network,
            file,
            state: Mutex::new(state),
        }
    }

    pub async fn configure(&self, settings: Option<Settings>) -> Result<(), String> {
        if let Some(cfg) = &settings {
            cfg.validate()?;
        }
        let mut state = self.state.lock().await;
        if let Some(file) = &self.file {
            let save = || -> io::Result<()> {
                if let Some(parent) = file.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let tmp = file.with_extension("tmp");
                let mut options = std::fs::OpenOptions::new();
                options.create(true).write(true).truncate(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
                let mut f = options.open(&tmp)?;
                f.write_all(&serde_json::to_vec(&settings)?)?;
                f.sync_all()?;
                drop(f);
                std::fs::rename(&tmp, file)
            };
            save().map_err(|_| "Could not save the Core fee configuration")?;
        }
        *state = State {
            settings,
            config_error: false,
            cache: HashMap::new(),
            failure: None,
        };
        Ok(())
    }

    async fn update(&self, state: &mut State, targets: &[u16], mode: Mode) -> Result<(), Problem> {
        if state.config_error {
            return Err(Problem::Configuration);
        }
        let settings = state.settings.as_ref().ok_or(Problem::Disabled)?;
        if let Some((at, problem)) = state.failure
            && at.elapsed() < FAILURE_TTL
        {
            return Err(problem);
        }
        let missing: Vec<_> = targets
            .iter()
            .copied()
            .filter(|target| {
                state
                    .cache
                    .get(&(*target, mode))
                    .is_none_or(|(at, _)| at.elapsed() >= TTL)
            })
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        let request = async {
            let credentials = settings.clone();
            let auth = tokio::task::spawn_blocking(move || credentials.authorization())
                .await
                .map_err(|_| Problem::Credentials)??;
            // A separate chain query also stops an accidental connection back into Nido
            // before it can recurse into this same estimator.
            let chain = post(
                settings.endpoint,
                &auth,
                json!({"jsonrpc":"2.0","id":"chain","method":"getblockchaininfo","params":[]}),
            )
            .await?;
            if chain["id"] != "chain" {
                return Err(Problem::InvalidReply);
            }
            let info = rpc_result(&chain)?;
            if info["chain"].as_str().is_none() || info.get("header_status").is_some() {
                return Err(Problem::InvalidReply);
            }
            if info["chain"] != self.network.to_core_arg() {
                return Err(Problem::WrongNetwork);
            }
            let batch: Vec<Value> = missing.iter().map(|n| json!({"jsonrpc":"2.0","id":n,"method":"estimatesmartfee","params":[n,mode]})).collect();
            let reply = post(settings.endpoint, &auth, Value::Array(batch)).await?;
            let responses = reply
                .as_array()
                .filter(|r| r.len() == missing.len())
                .ok_or(Problem::InvalidReply)?;
            let mut estimates = Vec::with_capacity(missing.len());
            for n in &missing {
                let resp = responses
                    .iter()
                    .find(|r| r["id"].as_u64() == Some(u64::from(*n)))
                    .ok_or(Problem::InvalidReply)?;
                let result = rpc_result(resp)?;
                let blocks = result["blocks"]
                    .as_u64()
                    .and_then(|b| u16::try_from(b).ok())
                    .ok_or(Problem::InvalidReply)?;
                let rate = match result.get("feerate") {
                    Some(rate) => Some(
                        rate.as_f64()
                            .filter(|n| n.is_finite() && *n >= 0.)
                            .ok_or(Problem::InvalidReply)?,
                    ),
                    None if result["errors"].as_array().is_some_and(|a| !a.is_empty()) => None,
                    _ => return Err(Problem::InvalidReply),
                };
                estimates.push((*n, Estimate { rate, blocks }));
            }
            Ok(estimates)
        };
        let result = tokio::time::timeout(Duration::from_secs(4), request)
            .await
            .unwrap_or(Err(Problem::Unreachable));
        match result {
            Ok(estimates) => {
                let now = Instant::now();
                state.failure = None;
                for (target, estimate) in estimates {
                    state.cache.insert((target, mode), (now, estimate));
                }
                Ok(())
            }
            Err(problem) => {
                state.cache.clear();
                state.failure = Some((Instant::now(), problem));
                Err(problem)
            }
        }
    }

    /// Core and Electrum both use BTC per 1,000 virtual bytes on the wire.
    pub async fn estimate(&self, target: u16, mode: Mode) -> Value {
        let mut state = self.state.lock().await;
        match self.update(&mut state, &[target], mode).await {
            Ok(()) => {
                let value = state.cache[&(target, mode)].1;
                match value.rate {
                    Some(rate) => json!({"blocks":value.blocks,"feerate":rate}),
                    None => {
                        json!({"blocks":value.blocks,"errors":[Problem::InsufficientData.message()]})
                    }
                }
            }
            Err(problem) => json!({"errors":[problem.message()], "blocks":0}),
        }
    }

    pub async fn info(&self) -> Value {
        let mut state = self.state.lock().await;
        let error = self
            .update(&mut state, &TARGETS, Mode::Economical)
            .await
            .err();
        let estimates:Vec<Value>=TARGETS.iter().map(|target|{
            let value=state.cache.get(&(*target,Mode::Economical)).map(|(_,e)| *e);
            json!({"target":target,"blocks":value.map(|e| e.blocks),"btc_kvb":value.and_then(|e| e.rate)})
        }).collect();
        let port = match self.network {
            Network::Bitcoin => 8332,
            Network::Testnet => 18332,
            Network::Testnet4 => 48332,
            Network::Signet => 38332,
            _ => 18443,
        };
        json!({"settings":state.settings, "default_endpoint":format!("127.0.0.1:{port}"),"persistent":self.file.is_some(),"problem":error,"estimates":estimates})
    }
}

async fn post(
    endpoint: SocketAddr,
    authorization: &header::HeaderValue,
    payload: Value,
) -> Result<Value, Problem> {
    let stream = TcpStream::connect(endpoint)
        .await
        .map_err(|_| Problem::Unreachable)?;
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| Problem::Unreachable)?;
    let request = Request::post("/")
        .header(header::HOST, endpoint.to_string())
        .header(header::AUTHORIZATION, authorization.clone())
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONNECTION, "close")
        .body(Body::from(payload.to_string()))
        .map_err(|_| Problem::InvalidReply)?;
    let exchange = async move {
        let reply = sender
            .send_request(request)
            .await
            .map_err(|_| Problem::Unreachable)?;
        if matches!(
            reply.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ) {
            return Err(Problem::Credentials);
        }
        if !reply.status().is_success() {
            return Err(Problem::InvalidReply);
        }
        let body = to_bytes(Body::new(reply.into_body()), 128 * 1024)
            .await
            .map_err(|_| Problem::InvalidReply)?;
        serde_json::from_slice(&body).map_err(|_| Problem::InvalidReply)
    };
    tokio::pin!(exchange);
    tokio::select! {
        result=&mut exchange => result,
        _=connection => exchange.await,
    }
}
