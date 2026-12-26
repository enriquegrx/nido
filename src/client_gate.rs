//! Local access is explicitly per protocol, not inferred from user agents or
//! Electrum client names. Only the restriction persists. Grants are per run.
use serde_json::{Value, json};
use std::io;
use std::path::Path;
use tokio::sync::watch;

const SETTING: &str = "local-client-lock";

#[derive(Clone, Copy, Default)]
struct Access {
    enabled: bool,
    rpc: bool,
    electrum: bool,
    generation: u64,
}

pub(crate) struct Clients(watch::Sender<Access>);

impl Default for Clients {
    fn default() -> Self {
        Self(watch::Sender::new(Access::default()))
    }
}

impl Clients {
    pub(crate) fn load(base: &Path) -> Self {
        Self(watch::Sender::new(Access {
            enabled: crate::security_flag::enabled(base, SETTING),
            ..Access::default()
        }))
    }

    pub(crate) fn info(&self) -> Value {
        let a = *self.0.borrow();
        json!({"enabled":a.enabled, "rpc":a.rpc, "electrum":a.electrum})
    }

    /// The caller holds the unlocked desktop's configuration mutex.
    pub(crate) fn set(&self, base: &Path, key: &str, value: bool) -> io::Result<Value> {
        let mut next = *self.0.borrow();
        match key {
            "client_lock" => {
                crate::security_flag::save(base, SETTING, value)?;
                if next.enabled == value {
                    return Ok(self.info());
                }
                next.enabled = value;
                next.rpc = false;
                next.electrum = false;
                next.generation = next.generation.wrapping_add(1);
            }
            "allow_rpc" if next.enabled => next.rpc = value,
            "allow_electrum" if next.enabled => {
                if next.electrum != value {
                    next.generation = next.generation.wrapping_add(1);
                }
                next.electrum = value;
            }
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        }
        self.0.send_replace(next);
        Ok(self.info())
    }

    pub(crate) fn rpc_allowed(&self, core: bool) -> bool {
        let a = *self.0.borrow();
        !a.enabled || (a.rpc && core)
    }

    /// Subscribe before authorizing a socket. A revoke followed immediately by
    /// another grant must close the original session, including idle clients.
    pub(crate) fn electrum_lease(&self) -> Option<impl Future<Output = ()> + use<>> {
        let mut changes = self.0.subscribe();
        let initial = *changes.borrow_and_update();
        if initial.enabled && !initial.electrum {
            return None;
        }
        Some(async move {
            let _ = changes
                .wait_for(|a| a.generation != initial.generation)
                .await;
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn grants_are_independent_revocable_and_never_saved() {
        let path = std::env::temp_dir().join(format!("nido-clients-{}", std::process::id()));
        let gate = Clients::load(&path);
        let before = gate.electrum_lease().unwrap();
        assert!(gate.rpc_allowed(false));
        assert!(gate.set(&path, "allow_rpc", true).is_err());
        gate.set(&path, "client_lock", true).unwrap();
        assert!(!gate.rpc_allowed(true));
        assert!(gate.electrum_lease().is_none());
        gate.set(&path, "allow_electrum", true).unwrap();
        let mut lease = Box::pin(gate.electrum_lease().unwrap());
        gate.set(&path, "allow_rpc", true).unwrap();
        assert!(gate.rpc_allowed(true));
        assert!(!gate.rpc_allowed(false));
        assert!(futures::poll!(&mut lease).is_pending());
        let next = Clients::load(&path);
        assert!(next.electrum_lease().is_none());
        assert!(!next.rpc_allowed(true));
        gate.set(&path, "allow_electrum", false).unwrap();
        gate.set(&path, "allow_electrum", true).unwrap();
        assert!(futures::poll!(Box::pin(before)).is_ready());
        assert!(futures::poll!(lease).is_ready());
        assert!(gate.rpc_allowed(true));
        gate.set(&path, "client_lock", false).unwrap();
        assert!(Clients::load(&path).rpc_allowed(false));
        std::fs::remove_dir_all(path).unwrap();
    }
}
