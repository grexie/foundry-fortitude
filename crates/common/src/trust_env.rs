//! Pre-dotenvy trust guard for security-sensitive environment variables (`FOUNDRY-001`).
//!
//! Project `.env` files are untrusted repository inputs and MUST NEVER be allowed to inject
//! external-compiler trust overrides, executable path overrides, SHA-256 pin overrides, `PATH`,
//! or dynamic-linker preload/library search variables.

use std::{
    collections::BTreeMap,
    ffi::OsString,
    sync::OnceLock,
};

/// Canonical list of security-sensitive trust, executable override, and dynamic-loader
/// environment variables that `.env` files are forbidden from setting and that security-critical
/// decisions read exclusively from the pre-dotenvy outer process environment.
pub const PROTECTED_TRUST_ENV_VARS: &[&str] = &[
    "FOUNDRY_TRUST_EXTERNAL_COMPILERS",
    "FORTITUDE_FORC",
    "FORTITUDE_FORT",
    "FORTITUDE_FORC_SHA256",
    "FORTITUDE_FORT_SHA256",
    "FORTITUDE_ALLOW_UNSUPPORTED_FORC",
    "PATH",
    "LD_PRELOAD",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "LD_LIBRARY_PATH",
];

/// Returns `true` if `key` is a security-sensitive trust, executable override, or dynamic-loader
/// variable that must never be populated from project `.env` files.
pub fn is_protected_trust_env_var(key: &str) -> bool {
    let trimmed = key.trim();
    PROTECTED_TRUST_ENV_VARS.iter().any(|&protected| trimmed.eq_ignore_ascii_case(protected))
}

/// Immutable snapshot of the outer process environment for all [`PROTECTED_TRUST_ENV_VARS`]
/// captured before `dotenvy` runs.
#[derive(Debug, Clone)]
pub struct TrustEnvSnapshot {
    values: BTreeMap<&'static str, Option<OsString>>,
}

impl TrustEnvSnapshot {
    /// Captures the current process environment for all [`PROTECTED_TRUST_ENV_VARS`].
    pub fn capture() -> Self {
        let values = PROTECTED_TRUST_ENV_VARS
            .iter()
            .map(|&key| (key, std::env::var_os(key)))
            .collect();
        Self { values }
    }

    /// Builds a snapshot from explicit key-value pairs (primarily for deterministic unit testing).
    pub fn from_pairs<'a>(pairs: impl IntoIterator<Item = (&'a str, Option<OsString>)>) -> Self {
        let mut values: BTreeMap<&'static str, Option<OsString>> =
            PROTECTED_TRUST_ENV_VARS.iter().map(|&key| (key, None)).collect();
        for (key, val) in pairs {
            if let Some(&canonical) =
                PROTECTED_TRUST_ENV_VARS.iter().find(|&&k| key.eq_ignore_ascii_case(k))
            {
                values.insert(canonical, val);
            }
        }
        Self { values }
    }

    /// Looks up `key` in the captured pre-dotenvy snapshot.
    /// Returns `Some(snapshotted_value)` if `key` is protected, or `None` if `key` is not tracked.
    pub fn get_protected_os(&self, key: &str) -> Option<Option<OsString>> {
        let &canonical =
            PROTECTED_TRUST_ENV_VARS.iter().find(|&&k| key.eq_ignore_ascii_case(k))?;
        Some(self.values.get(canonical).cloned().flatten())
    }

    /// Returns the trusted `OsString` for `key`, consulting the pre-dotenvy snapshot for any
    /// protected key and falling back to `std::env::var_os` for non-protected keys.
    pub fn var_os(&self, key: &str) -> Option<OsString> {
        if let Some(snap) = self.get_protected_os(key) {
            return snap;
        }
        std::env::var_os(key)
    }

    /// Returns the trusted UTF-8 `String` for `key`.
    pub fn var(&self, key: &str) -> Option<String> {
        self.var_os(key).and_then(|v| v.into_string().ok())
    }
}

static PRE_DOTENV_SNAPSHOT: OnceLock<TrustEnvSnapshot> = OnceLock::new();

/// Captures the pre-dotenvy process environment for all [`PROTECTED_TRUST_ENV_VARS`].
///
/// Must be called before `dotenvy` loads any project `.env` file. Subsequent calls are no-ops
/// so the earliest pre-dotenvy process state is permanently preserved.
pub fn snapshot_trusted_env() -> &'static TrustEnvSnapshot {
    PRE_DOTENV_SNAPSHOT.get_or_init(TrustEnvSnapshot::capture)
}

/// Returns the pre-dotenvy snapshot if it has already been initialized.
pub fn pre_dotenv_snapshot() -> Option<&'static TrustEnvSnapshot> {
    PRE_DOTENV_SNAPSHOT.get()
}

/// Reads a security-sensitive environment variable from the pre-dotenvy snapshot when captured,
/// preventing `.env`-injected overrides from ever taking effect.
pub fn trusted_env_var_os(key: &str) -> Option<OsString> {
    if let Some(snapshot) = PRE_DOTENV_SNAPSHOT.get() {
        return snapshot.var_os(key);
    }
    std::env::var_os(key)
}

/// Reads a security-sensitive UTF-8 environment variable from the pre-dotenvy snapshot when
/// captured.
pub fn trusted_env_var(key: &str) -> Option<String> {
    trusted_env_var_os(key).and_then(|v| v.into_string().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_protected_vars_are_recognized_case_insensitively() {
        for &key in PROTECTED_TRUST_ENV_VARS {
            assert!(is_protected_trust_env_var(key), "{key} must be protected");
            assert!(
                is_protected_trust_env_var(&key.to_ascii_lowercase()),
                "lowercase {key} must be protected"
            );
        }
        assert!(!is_protected_trust_env_var("ETH_RPC_URL"));
        assert!(!is_protected_trust_env_var("MY_APP_API_KEY"));
    }

    #[test]
    fn snapshot_ignores_subsequent_env_poisoning() {
        let snap = TrustEnvSnapshot::from_pairs([
            ("FOUNDRY_TRUST_EXTERNAL_COMPILERS", None),
            ("FORTITUDE_FORC", Some(OsString::from("/usr/local/bin/forc"))),
            ("LD_PRELOAD", None),
        ]);
        assert_eq!(snap.var("FOUNDRY_TRUST_EXTERNAL_COMPILERS"), None);
        assert_eq!(snap.var("FORTITUDE_FORC").as_deref(), Some("/usr/local/bin/forc"));
        assert_eq!(snap.var("LD_PRELOAD"), None);
    }
}
