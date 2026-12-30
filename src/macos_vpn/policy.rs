//! Keep the provider and lock in the same atomic record. Legacy files selected
//! Proton, with 1 or 0 followed by a newline. A damaged record selects neither
//! provider and denies all non-local traffic until repaired in Settings.
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::sync::OnceLock;

const FORTRESS_SETTING: &str = "vpn-tor-required";
static FORTRESS: OnceLock<bool> = OnceLock::new();
const SETTING: &str = "proton-vpn-required";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Provider {
    Proton,
    Mullvad,
    Invalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Policy {
    selected: Provider,
    required: bool,
}

const INVALID: Policy = Policy {
    selected: Provider::Invalid,
    required: true,
};
const DEFAULT: Policy = Policy {
    selected: Provider::Proton,
    required: false,
};
static POLICY: OnceLock<Policy> = OnceLock::new();

fn read_policy(base: &Path) -> Policy {
    let path = base.join(SETTING);
    match fs::symlink_metadata(&path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return DEFAULT,
        Ok(meta) if meta.is_file() && meta.len() <= 16 => (),
        _ => return INVALID,
    }
    match fs::read(path).as_deref() {
        Ok(b"0\n") => DEFAULT,
        Ok(b"1\n") => Policy {
            selected: Provider::Proton,
            required: true,
        },
        Ok(b"mullvad 0\n") => Policy {
            selected: Provider::Mullvad,
            required: false,
        },
        Ok(b"mullvad 1\n") => Policy {
            selected: Provider::Mullvad,
            required: true,
        },
        _ => INVALID,
    }
}

/// Called once under the profile lock, before any networking task starts.
pub(crate) fn configure_provider(base: &Path) {
    POLICY.get_or_init(|| {
        let mut p = read_policy(base);
        if p == DEFAULT
            && matches!(base.join(SETTING).try_exists(), Ok(false))
            && !super::quick::installed(Provider::Proton)
            && super::quick::installed(Provider::Mullvad)
        {
            p.selected = Provider::Mullvad;
        }
        p
    });
    FORTRESS.get_or_init(|| crate::security_flag::enabled(base, FORTRESS_SETTING));
}

pub(super) fn selected() -> Provider {
    POLICY.get().unwrap_or(&DEFAULT).selected
}

pub(crate) fn provider() -> &'static str {
    match selected() {
        Provider::Mullvad => "mullvad",
        // The UI can offer Proton for repair. Observation must match selected(),
        // never this label, so invalid records cannot authorize any provider.
        Provider::Proton | Provider::Invalid => "proton",
    }
}

pub(crate) fn saved_required(base: &Path) -> bool {
    POLICY
        .get()
        .copied()
        .unwrap_or_else(|| read_policy(base))
        .required
        || FORTRESS
            .get()
            .copied()
            .unwrap_or_else(|| crate::security_flag::enabled(base, FORTRESS_SETTING))
}

pub(crate) fn fortress() -> bool {
    FORTRESS.get().copied().unwrap_or(false)
}

pub(crate) fn save_fortress(base: &Path, enabled: bool) -> io::Result<()> {
    crate::security_flag::save(base, FORTRESS_SETTING, enabled)
}

pub(crate) fn save_policy(base: &Path, provider: &str, required: bool) -> io::Result<()> {
    // Fortress is an overlay. A provider change must not change the user's
    // normal VPN preference when they later leave fortress.
    let required = if fortress() {
        if !required {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        read_policy(base).required
    } else {
        required
    };
    let bytes: &[u8] = match (provider, required) {
        ("proton", true) => b"1\n",
        ("proton", false) => b"0\n",
        ("mullvad", true) => b"mullvad 1\n",
        ("mullvad", false) => b"mullvad 0\n",
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    fs::create_dir_all(base)?;
    let tmp = base.join(format!(".{SETTING}.{}.tmp", std::process::id()));
    let mut out = fs::File::create_new(&tmp)?;
    let save = || {
        out.write_all(bytes)?;
        out.sync_all()?;
        drop(out);
        fs::rename(&tmp, base.join(SETTING))?;
        fs::File::open(base)?.sync_all()
    };
    save().inspect_err(|_| {
        let _ = fs::remove_file(tmp);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_preferences_and_both_providers_round_trip_as_one_record() {
        let path = std::env::temp_dir().join(format!("nido-policy-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        assert_eq!(read_policy(&path), DEFAULT);
        for (name, selected, required, text) in [
            ("proton", Provider::Proton, true, "1\n"),
            ("proton", Provider::Proton, false, "0\n"),
            ("mullvad", Provider::Mullvad, false, "mullvad 0\n"),
            ("mullvad", Provider::Mullvad, true, "mullvad 1\n"),
        ] {
            save_policy(&path, name, required).unwrap();
            assert_eq!(fs::read_to_string(path.join(SETTING)).unwrap(), text);
            assert_eq!(read_policy(&path), Policy { selected, required });
        }
        assert!(save_policy(&path, "other", false).is_err());
        assert_eq!(
            read_policy(&path),
            Policy {
                selected: Provider::Mullvad,
                required: true
            }
        );
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn fortress_overlays_the_normal_preference_and_rejects_malformed_opt_out() {
        let path = std::env::temp_dir().join(format!("nido-fortress-{}", std::process::id()));
        save_policy(&path, "mullvad", false).unwrap();
        assert!(!saved_required(&path));
        save_fortress(&path, true).unwrap();
        assert!(saved_required(&path));
        assert_eq!(
            read_policy(&path),
            Policy {
                selected: Provider::Mullvad,
                required: false
            }
        );
        save_fortress(&path, false).unwrap();
        assert!(!saved_required(&path));
        fs::write(path.join(FORTRESS_SETTING), b"").unwrap();
        assert!(saved_required(&path));
        save_policy(&path, "proton", true).unwrap();
        save_fortress(&path, false).unwrap();
        assert!(saved_required(&path));
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn unreadable_or_malformed_policy_blocks_both_providers() {
        let path = std::env::temp_dir().join(format!("nido-bad-policy-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        for malformed in [
            b"".as_slice(),
            b"\xff",
            b"false",
            b"0",
            b"mullvad",
            b"unknown 0\n",
        ] {
            fs::write(path.join(SETTING), malformed).unwrap();
            assert_eq!(read_policy(&path), INVALID);
            assert!(read_policy(&path).required);
        }
        fs::rename(path.join(SETTING), path.join("existing")).unwrap();
        std::os::unix::fs::symlink("missing", path.join(SETTING)).unwrap();
        assert_eq!(read_policy(&path), INVALID);
        save_policy(&path, "mullvad", true).unwrap();
        assert_eq!(read_policy(&path).selected, Provider::Mullvad);
        fs::remove_dir_all(path).unwrap();
    }
}
