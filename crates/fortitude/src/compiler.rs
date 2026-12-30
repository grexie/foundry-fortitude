//! `forc` compiler wrapper, token-aware recursive import closure discovery, and Foundry external
//! compiler adapter helpers.

use crate::abi::ForcAbi;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use eyre::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as Sha2Digest, Sha256};
use sha3::Sha3_256;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    path::{Component, Path, PathBuf},
    process::Command,
    sync::OnceLock,
};

/// Minimum supported `forc` SemVer (`0.8.7`) enforced unless explicitly overridden via
/// `FORTITUDE_ALLOW_UNSUPPORTED_FORC=1` in the outer environment (`FOUNDRY-001`).
pub const MIN_FORC_VERSION: (u64, u64, u64) = (0, 8, 7);

/// Canonical list of security-sensitive trust, executable override, and dynamic-loader
/// environment variables that `.env` files MUST NEVER set (`FOUNDRY-001`).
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

/// Dangerous loader and override environment variables scrubbed from spawned `forc` / `fort`
/// child processes (`FOUNDRY-001`).
pub const SCRUBBED_CHILD_ENV_VARS: &[&str] = &[
    "LD_PRELOAD",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "FORTITUDE_FORC",
    "FORTITUDE_FORT",
    "FORTITUDE_FORC_SHA256",
    "FORTITUDE_FORT_SHA256",
    "FORTITUDE_ALLOW_UNSUPPORTED_FORC",
    "FOUNDRY_TRUST_EXTERNAL_COMPILERS",
];

/// Returns `true` if `key` is a protected trust, executable override, or loader variable.
pub fn is_protected_trust_env_var(key: &str) -> bool {
    let trimmed = key.trim();
    PROTECTED_TRUST_ENV_VARS.iter().any(|&protected| trimmed.eq_ignore_ascii_case(protected))
}

/// Immutable snapshot of the outer process environment for [`PROTECTED_TRUST_ENV_VARS`]
/// captured before `dotenvy` loads any project `.env` file.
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

    /// Builds a snapshot from explicit key-value pairs (for deterministic testing).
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

    /// Returns the snapshotted value for a protected key, or falls back to `std::env::var_os`
    /// for non-protected keys.
    pub fn var_os(&self, key: &str) -> Option<OsString> {
        if let Some(&canonical) =
            PROTECTED_TRUST_ENV_VARS.iter().find(|&&k| key.eq_ignore_ascii_case(k))
        {
            return self.values.get(canonical).cloned().flatten();
        }
        std::env::var_os(key)
    }

    pub fn var(&self, key: &str) -> Option<String> {
        self.var_os(key).and_then(|v| v.into_string().ok())
    }
}

static PRE_DOTENV_SNAPSHOT: OnceLock<TrustEnvSnapshot> = OnceLock::new();

/// Captures the outer process environment for all [`PROTECTED_TRUST_ENV_VARS`] before `dotenvy`
/// loads any `.env` file. Safe to call multiple times (first capture wins).
pub fn snapshot_trusted_env() -> &'static TrustEnvSnapshot {
    PRE_DOTENV_SNAPSHOT.get_or_init(TrustEnvSnapshot::capture)
}

/// Reads a security-sensitive variable from the pre-dotenvy snapshot if initialized, otherwise
/// from the current process environment.
pub fn trusted_env_var_os(key: &str) -> Option<OsString> {
    if let Some(snapshot) = PRE_DOTENV_SNAPSHOT.get() {
        return snapshot.var_os(key);
    }
    std::env::var_os(key)
}

/// Reads a security-sensitive UTF-8 variable from the pre-dotenvy snapshot if initialized.
pub fn trusted_env_var(key: &str) -> Option<String> {
    trusted_env_var_os(key).and_then(|v| v.into_string().ok())
}

/// Builds a [`Command`] for invoking `forc` with a clean environment (`env_clear()` + safe
/// baseline variables + pre-dotenvy `PATH`), ensuring dangerous loader/override variables
/// (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `LD_LIBRARY_PATH`,
/// `FORTITUDE_FORC`, `FOUNDRY_TRUST_EXTERNAL_COMPILERS`) and project `.env` entries are never
/// inherited by `forc`.
pub fn build_scrubbed_forc_command(forc: &Path) -> Command {
    let mut cmd = Command::new(forc);
    cmd.env_clear();
    if let Some(path) = trusted_env_var_os("PATH") {
        cmd.env("PATH", path);
    }
    for key in [
        "HOME",
        "USER",
        "TMPDIR",
        "TEMP",
        "TMP",
        "TERM",
        "NO_COLOR",
        "LANG",
        "LC_ALL",
        "RUST_BACKTRACE",
        "RUST_LOG",
        "SYSTEMROOT",
        "WINDIR",
    ] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd
}

/// Scrubs dangerous dynamic-loader and compiler/trust override environment variables from a
/// `fort` child [`Command`] and pins `PATH` to the pre-dotenvy outer environment.
pub fn scrub_fort_command_env(cmd: &mut Command) {
    for key in SCRUBBED_CHILD_ENV_VARS {
        cmd.env_remove(key);
    }
    match trusted_env_var_os("PATH") {
        Some(path) => {
            cmd.env("PATH", path);
        }
        None => {
            cmd.env_remove("PATH");
        }
    }
}

/// Build settings passed to `forc` (from `foundry.toml` or CLI).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForcSettings {
    /// Bare binary name of `forc` (`"forc"`). Arbitrary or project-relative paths from
    /// `foundry.toml` are rejected for security; set `FORTITUDE_FORC` in the environment to
    /// override the compiler path explicitly.
    #[serde(default = "default_compiler")]
    pub compiler: String,
    /// Optional expected lowercase SHA-256 hex digest pinning the `forc` binary.
    #[serde(default, alias = "compilerSha256")]
    pub compiler_sha256: Option<String>,
    /// Target architecture (`wasm32-wasip2`).
    #[serde(default = "default_target")]
    pub target: String,
    /// Storage backend (`slots` or `legacy`).
    #[serde(default = "default_storage")]
    pub storage: String,
    /// Additional `-I` include directories (must resolve within project root).
    #[serde(default, alias = "includePaths")]
    pub include_paths: Vec<PathBuf>,
}

fn default_compiler() -> String {
    "forc".to_string()
}

fn default_target() -> String {
    "wasm32-wasip2".to_string()
}

fn default_storage() -> String {
    "slots".to_string()
}

impl Default for ForcSettings {
    fn default() -> Self {
        Self {
            compiler: default_compiler(),
            compiler_sha256: None,
            target: default_target(),
            storage: default_storage(),
            include_paths: Vec::new(),
        }
    }
}

impl ForcSettings {
    /// Builds [`ForcSettings`] from an external-compiler JSON settings table (as stored in
    /// `foundry.toml`'s `[profile.*.external_compilers.settings]`), honoring `compiler`,
    /// `compiler_sha256`/`compilerSha256`, `target`, `storage`, and `include_paths`/`includePaths`.
    pub fn from_external_settings_map(
        map: &serde_json::Map<String, Value>,
    ) -> Result<Self> {
        let mut settings = Self::default();
        if let Some(c) = map.get("compiler").and_then(|v| v.as_str()) {
            settings.compiler = c.to_string();
        }
        if let Some(sha) = map
            .get("compiler_sha256")
            .or_else(|| map.get("compilerSha256"))
            .and_then(|v| v.as_str())
        {
            let trimmed = sha.trim();
            if !trimmed.is_empty() {
                settings.compiler_sha256 = Some(trimmed.to_string());
            }
        }
        if let Some(t) = map.get("target").and_then(|v| v.as_str()) {
            settings.target = validate_target(t)?.to_string();
        }
        if let Some(s) = map.get("storage").and_then(|v| v.as_str()) {
            settings.storage = validate_storage_mode(s)?.to_string();
        }
        if let Some(arr) = map
            .get("include_paths")
            .or_else(|| map.get("includePaths"))
            .and_then(|v| v.as_array())
        {
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    eyre::eyre!("`include_paths` entries in `foundry.toml` must be strings")
                })?;
                if !s.trim().is_empty() {
                    settings.include_paths.push(PathBuf::from(s));
                }
            }
        }
        Ok(settings)
    }
}

/// Validates a Forlica/Solidity contract identifier (`^[A-Za-z_][A-Za-z0-9_]*$`, max 256 bytes)
/// to prevent path traversal and CLI argument injection when constructing artifact paths and
/// `--contract` arguments.
pub fn validate_contract_name(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 256 {
        bail!("invalid contract name `{name}`: must be 1..=256 ASCII identifier characters");
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        bail!(
            "invalid contract name `{name}`: must match ^[A-Za-z_][A-Za-z0-9_]*$ \
             (cannot start with `-`, `.`, or path characters)"
        );
    }
    if !bytes.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_') {
        bail!("invalid contract name `{name}`: must match ^[A-Za-z_][A-Za-z0-9_]*$");
    }
    Ok(())
}

/// Validates the Forlica storage backend setting against `forc`'s exact supported modes
/// (`"slots"` or `"legacy"`), preventing CLI argument injection.
pub fn validate_storage_mode(storage: &str) -> Result<&'static str> {
    match storage.trim() {
        "slots" => Ok("slots"),
        "legacy" => Ok("legacy"),
        other => bail!(
            "unsupported Fortitude storage backend `{other}`: expected `slots` or `legacy`"
        ),
    }
}

/// Validates the Forlica target string (`"wasm32-wasip2"`).
pub fn validate_target(target: &str) -> Result<&'static str> {
    match target.trim() {
        "wasm32-wasip2" => Ok("wasm32-wasip2"),
        other => bail!(
            "unsupported Fortitude compiler target `{other}`: expected `wasm32-wasip2`"
        ),
    }
}

/// Computes lowercase hex SHA-256 of a file on disk.
pub fn sha256_file(path: &Path) -> Result<String> {
    let bytes = fs::read(path)
        .wrap_err_with(|| format!("failed to read `{}` for SHA-256 digest", path.display()))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

fn verify_sha256_pin(binary: &Path, actual: &str, expected: &str, label: &str) -> Result<()> {
    let clean = expected
        .trim()
        .strip_prefix("0x")
        .or_else(|| expected.trim().strip_prefix("0X"))
        .unwrap_or(expected.trim());
    if clean.len() != 64 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("invalid `{label}` pin `{expected}`: expected 64 hex characters");
    }
    if !actual.eq_ignore_ascii_case(clean) {
        bail!(
            "binary SHA-256 pin mismatch ({label}) for `{}`:\n  expected: {clean}\n  actual:   {actual}",
            binary.display()
        );
    }
    Ok(())
}

/// Computes SHA-256 of `forc` and verifies it matches BOTH any outer-environment
/// `FORTITUDE_FORC_SHA256` pin AND `expected_sha256` (from `foundry.toml`) if set.
pub fn verify_compiler_sha256(forc: &Path, expected_sha256: Option<&str>) -> Result<String> {
    let actual = sha256_file(forc)?;
    if let Some(env_pin) = trusted_env_var("FORTITUDE_FORC_SHA256")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        verify_sha256_pin(forc, &actual, &env_pin, "FORTITUDE_FORC_SHA256")?;
    }
    if let Some(exp) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        verify_sha256_pin(forc, &actual, exp, "compiler_sha256")?;
    }
    Ok(actual)
}

/// Complete compiled Fortitude contract artifact emitted by `forc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompiledForlicaContract {
    pub source: PathBuf,
    pub contract_name: String,
    pub compiler_version: String,
    #[serde(default)]
    pub compiler_sha256: String,
    pub target: String,
    pub storage: String,
    pub source_hash: String,
    pub artifact_hash: String,
    pub component_wasm: Vec<u8>,
    pub solid_bytes: Option<Vec<u8>>,
    pub abi: ForcAbi,
    pub fip4_selectors: BTreeMap<String, String>,
    pub storage_layout: Option<Value>,
    pub circuits: Option<Value>,
    pub is_test: bool,
}

impl CompiledForlicaContract {
    /// Serializes a compact JSON metadata envelope suitable for Foundry's `rawMetadata` /
    /// sidecar `.fortitude.json` artifact files.
    pub fn to_fortitude_metadata_json(&self) -> Value {
        serde_json::json!({
            "language": "Forlica",
            "target": self.target,
            "storage": self.storage,
            "compiler": {
                "name": "forc",
                "version": self.compiler_version,
                "sha256": self.compiler_sha256,
            },
            "source": self.source.to_string_lossy(),
            "contract": self.contract_name,
            "sourceHash": self.source_hash,
            "artifactHash": self.artifact_hash,
            "wasmSize": self.component_wasm.len(),
            "componentWasmBase64": BASE64.encode(&self.component_wasm),
            "solidBase64": self.solid_bytes.as_ref().map(|b| BASE64.encode(b)),
            "fip4Abi": self.abi,
            "fip4Selectors": self.fip4_selectors,
            "storageLayout": self.storage_layout,
            "circuits": self.circuits,
            "isTest": self.is_test,
        })
    }
}

fn ensure_not_inside_project_root(candidate: &Path, project_root: &Path, label: &str) -> Result<PathBuf> {
    let canon_bin = fs::canonicalize(candidate)
        .wrap_err_with(|| format!("failed to canonicalize {label} binary `{}`", candidate.display()))?;
    let canon_root = fs::canonicalize(project_root).wrap_err_with(|| {
        format!("failed to canonicalize project root `{}`", project_root.display())
    })?;
    if canon_bin.starts_with(&canon_root) {
        bail!(
            "refusing to execute project-local {label} binary `{}` inside project root `{}`",
            canon_bin.display(),
            canon_root.display()
        );
    }
    Ok(canon_bin)
}

fn validate_configured_bare_binary(configured: Option<&str>, expected: &str) -> Result<()> {
    let Some(raw) = configured.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let expected_exe = format!("{expected}.exe");
    if raw == expected || raw == expected_exe {
        return Ok(());
    }
    bail!(
        "refusing untrusted `foundry.toml` compiler setting `{raw}`: only `{expected}` is permitted \
         in project configuration to prevent arbitrary OS command execution. To use a custom \
         binary, set the `FORTITUDE_{}` environment variable instead",
        expected.to_ascii_uppercase()
    )
}

/// Resolves the `forc` executable safely without ever executing project-relative or arbitrary
/// binaries configured in untrusted `foundry.toml` or `.env` files.
pub fn resolve_forc_binary(project_root: &Path, configured: Option<&str>) -> Result<PathBuf> {
    resolve_forc_binary_with_snapshot(project_root, configured, None)
}

/// Resolves the `forc` executable against an explicit pre-dotenvy [`TrustEnvSnapshot`].
pub fn resolve_forc_binary_with_snapshot(
    project_root: &Path,
    configured: Option<&str>,
    snapshot: Option<&TrustEnvSnapshot>,
) -> Result<PathBuf> {
    validate_configured_bare_binary(configured, "forc")?;

    let get_var = |key: &str| match snapshot {
        Some(snap) => snap.var(key),
        None => trusted_env_var(key),
    };
    let get_var_os = |key: &str| match snapshot {
        Some(snap) => snap.var_os(key),
        None => trusted_env_var_os(key),
    };

    let resolved = if let Some(env_forc) = get_var("FORTITUDE_FORC")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        let p = PathBuf::from(&env_forc);
        if p.is_file() {
            ensure_not_inside_project_root(&p, project_root, "forc")?
        } else {
            bail!("`FORTITUDE_FORC` points to a non-existent file: `{}`", p.display());
        }
    } else if let Some(safe) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|d| d.join("forc")))
        .filter(|sibling| sibling.is_file())
        .and_then(|sibling| ensure_not_inside_project_root(&sibling, project_root, "forc").ok())
    {
        safe
    } else if let Some(found) = search_path_for_binary_in("forc", project_root, get_var_os("PATH"))
    {
        found
    } else {
        // Well-known system & user toolchain install locations (never project-relative or hardcoded source trees).
        let mut candidates: Vec<PathBuf> = vec![
            PathBuf::from("/usr/local/bin/forc"),
            PathBuf::from("/opt/homebrew/bin/forc"),
            PathBuf::from("/usr/bin/forc"),
        ];
        if let Some(home) = std::env::var_os("HOME").or_else(|| infer_home_dir(project_root)) {
            let h = PathBuf::from(home);
            candidates.push(h.join(".fortitude/bin/forc"));
            candidates.push(h.join(".foundry/bin/forc"));
            candidates.push(h.join(".cargo/bin/forc"));
        }

        let mut found_cand = None;
        for cand in candidates {
            if cand.is_file()
                && let Ok(safe) = ensure_not_inside_project_root(&cand, project_root, "forc")
            {
                found_cand = Some(safe);
                break;
            }
        }
        found_cand.ok_or_else(|| {
            eyre::eyre!(
                "could not locate `forc` compiler binary. Install Fortitude v0.8.9+, place `forc` on PATH, \
                 or set `FORTITUDE_FORC=/path/to/forc` in your environment"
            )
        })?
    };

    if let Some(env_pin) = get_var("FORTITUDE_FORC_SHA256")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        let actual = sha256_file(&resolved)?;
        verify_sha256_pin(&resolved, &actual, &env_pin, "FORTITUDE_FORC_SHA256")?;
    }

    Ok(resolved)
}

/// Resolves the `fort` CLI binary using the same strict non-project-local strategy as
/// [`resolve_forc_binary`].
pub fn resolve_fort_binary(project_root: &Path, configured: Option<&str>) -> Result<PathBuf> {
    resolve_fort_binary_with_snapshot(project_root, configured, None)
}

/// Resolves the `fort` CLI binary against an explicit pre-dotenvy [`TrustEnvSnapshot`].
pub fn resolve_fort_binary_with_snapshot(
    project_root: &Path,
    configured: Option<&str>,
    snapshot: Option<&TrustEnvSnapshot>,
) -> Result<PathBuf> {
    validate_configured_bare_binary(configured, "fort")?;

    let get_var = |key: &str| match snapshot {
        Some(snap) => snap.var(key),
        None => trusted_env_var(key),
    };
    let get_var_os = |key: &str| match snapshot {
        Some(snap) => snap.var_os(key),
        None => trusted_env_var_os(key),
    };

    let resolved = if let Some(env_fort) = get_var("FORTITUDE_FORT")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        let p = PathBuf::from(&env_fort);
        if p.is_file() {
            ensure_not_inside_project_root(&p, project_root, "fort")?
        } else {
            bail!("`FORTITUDE_FORT` points to a non-existent file: `{}`", p.display());
        }
    } else if let Some(safe) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|d| d.join("fort")))
        .filter(|sibling| sibling.is_file())
        .and_then(|sibling| ensure_not_inside_project_root(&sibling, project_root, "fort").ok())
    {
        safe
    } else if let Some(found) = search_path_for_binary_in("fort", project_root, get_var_os("PATH"))
    {
        found
    } else {
        let mut candidates = vec![
            PathBuf::from("/usr/local/bin/fort"),
            PathBuf::from("/opt/homebrew/bin/fort"),
            PathBuf::from("/usr/bin/fort"),
        ];
        if let Some(home) = std::env::var_os("HOME").or_else(|| infer_home_dir(project_root)) {
            let h = PathBuf::from(home);
            candidates.push(h.join(".fortitude/bin/fort"));
            candidates.push(h.join(".foundry/bin/fort"));
            candidates.push(h.join(".cargo/bin/fort"));
        }

        let mut found_cand = None;
        for cand in candidates {
            if cand.is_file()
                && let Ok(safe) = ensure_not_inside_project_root(&cand, project_root, "fort")
            {
                found_cand = Some(safe);
                break;
            }
        }
        found_cand.ok_or_else(|| {
            eyre::eyre!(
                "could not locate `fort` CLI binary. Install Fortitude v0.8.9+ or set `FORTITUDE_FORT=/path/to/fort`"
            )
        })?
    };

    if let Some(env_pin) = get_var("FORTITUDE_FORT_SHA256")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        let actual = sha256_file(&resolved)?;
        verify_sha256_pin(&resolved, &actual, &env_pin, "FORTITUDE_FORT_SHA256")?;
    }

    Ok(resolved)
}

fn infer_home_dir(path: &Path) -> Option<std::ffi::OsString> {
    let comps: Vec<_> = path.components().collect();
    if comps.len() >= 3 {
        let first = comps[1].as_os_str().to_string_lossy();
        if first == "Users" || first == "home" {
            let mut pb = PathBuf::from("/");
            pb.push(comps[1].as_os_str());
            pb.push(comps[2].as_os_str());
            if pb.is_dir() {
                return Some(pb.into_os_string());
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let comps: Vec<_> = exe.components().collect();
        if comps.len() >= 3 {
            let first = comps[1].as_os_str().to_string_lossy();
            if first == "Users" || first == "home" {
                let mut pb = PathBuf::from("/");
                pb.push(comps[1].as_os_str());
                pb.push(comps[2].as_os_str());
                if pb.is_dir() {
                    return Some(pb.into_os_string());
                }
            }
        }
    }
    None
}

fn search_path_for_binary(name: &str, project_root: &Path) -> Option<PathBuf> {
    search_path_for_binary_in(name, project_root, trusted_env_var_os("PATH"))
}

fn search_path_for_binary_in(
    name: &str,
    project_root: &Path,
    path_var: Option<OsString>,
) -> Option<PathBuf> {
    let path_var = path_var?;
    let canon_root = fs::canonicalize(project_root).ok()?;
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join(name);
        if candidate.is_file()
            && let Ok(canon) = fs::canonicalize(&candidate)
        {
            if canon.starts_with(&canon_root) {
                continue;
            }
            return Some(canon);
        }
    }
    None
}

/// Queries `forc --version` with a scrubbed child environment, verifies the binary identifies
/// itself as `forc`, parses a strict SemVer version string (e.g. `"0.8.8"`), and enforces the
/// minimum supported version (`>= 0.8.7`) unless `FORTITUDE_ALLOW_UNSUPPORTED_FORC=1` is set in
/// the outer environment.
pub fn query_forc_version(forc: &Path) -> Result<String> {
    let out = build_scrubbed_forc_command(forc)
        .arg("--version")
        .output()
        .wrap_err_with(|| format!("failed to run `{} --version`", forc.display()))?;
    if !out.status.success() {
        bail!(
            "`forc --version` exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    verify_forc_version_output(&stdout)
}

/// Parses and validates `forc --version` stdout: requires a `forc` program banner, strict SemVer,
/// and version `>= MIN_FORC_VERSION` (`0.8.7`) unless explicitly overridden in the outer env.
pub fn verify_forc_version_output(stdout: &str) -> Result<String> {
    let first_line = stdout.lines().find(|l| !l.trim().is_empty()).unwrap_or("").trim();
    let mut tokens = first_line.split_whitespace();
    let Some(prog) = tokens.next() else {
        bail!("`forc --version` returned empty output");
    };
    let prog_name = Path::new(prog)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(prog);
    if !(prog_name.eq_ignore_ascii_case("forc") || prog_name.eq_ignore_ascii_case("forc.exe")) {
        bail!(
            "`forc --version` returned unexpected program banner `{first_line}` (expected `forc <semver>`)"
        );
    }
    for tok in tokens {
        let cleaned = tok.trim_start_matches('v').trim_end_matches([',', ';', ')']);
        if let Some((major, minor, patch, has_prerelease)) = parse_semver_core(cleaned) {
            let allow_unsupported = trusted_env_var("FORTITUDE_ALLOW_UNSUPPORTED_FORC")
                .is_some_and(|v| {
                    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
                });
            let below_min = (major, minor, patch) < MIN_FORC_VERSION
                || ((major, minor, patch) == MIN_FORC_VERSION && has_prerelease);
            if below_min && !allow_unsupported {
                bail!(
                    "`forc` version `{cleaned}` is below minimum required version {}.{}.{} \
                     (upgrade Fortitude toolchain or set `FORTITUDE_ALLOW_UNSUPPORTED_FORC=1` \
                     in the outer environment)",
                    MIN_FORC_VERSION.0,
                    MIN_FORC_VERSION.1,
                    MIN_FORC_VERSION.2
                );
            }
            return Ok(cleaned.to_string());
        }
    }
    bail!(
        "`forc --version` returned unparseable version output: `{}`",
        stdout.trim()
    )
}

fn parse_semver_core(s: &str) -> Option<(u64, u64, u64, bool)> {
    let without_build = s.split('+').next()?;
    let (core, has_prerelease) = match without_build.split_once('-') {
        Some((c, pre)) => {
            if pre.is_empty() {
                return None;
            }
            (c, true)
        }
        None => (without_build, false),
    };
    let mut parts = core.split('.');
    let major_s = parts.next()?;
    let minor_s = parts.next()?;
    let patch_s = parts.next()?;
    if parts.next().is_some()
        || major_s.is_empty()
        || minor_s.is_empty()
        || patch_s.is_empty()
        || !major_s.bytes().all(|b| b.is_ascii_digit())
        || !minor_s.bytes().all(|b| b.is_ascii_digit())
        || !patch_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((
        major_s.parse().ok()?,
        minor_s.parse().ok()?,
        patch_s.parse().ok()?,
        has_prerelease,
    ))
}

/// Discovers `.for` source files recursively under `root` (skipping hidden/out/cache/target dirs,
/// skipping symlinked directories, and guarding against directory cycles).
pub fn discover_forlica_sources(root: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    if root.is_file() {
        if is_forlica_source(root) {
            files.push(root.to_path_buf());
        }
        return Ok(files);
    }
    if !root.is_dir() {
        return Ok(files);
    }
    let mut visited_dirs = BTreeSet::new();
    collect_for_recursive(root, &mut visited_dirs, &mut files)?;
    files.sort();
    Ok(files)
}

fn collect_for_recursive(
    dir: &Path,
    visited_dirs: &mut BTreeSet<PathBuf>,
    out: &mut Vec<PathBuf>,
) -> Result<()> {
    let canon_dir = fs::canonicalize(dir)
        .wrap_err_with(|| format!("failed to canonicalize directory `{}`", dir.display()))?;
    if !visited_dirs.insert(canon_dir) {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.')
            || matches!(name_str.as_ref(), "out" | "cache" | "target" | "node_modules")
        {
            continue;
        }
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            // Skip symlinked directories to prevent cycles and project-root escapes.
            if path.is_dir() {
                continue;
            }
        }
        if ft.is_dir() {
            collect_for_recursive(&path, visited_dirs, out)?;
        } else if is_forlica_source(&path) {
            out.push(path);
        }
    }
    Ok(())
}

pub fn is_forlica_source(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("for"))
}

pub fn is_allowed_import_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("for") || e.eq_ignore_ascii_case("sol"))
}

/// Tokenizes Forlica/Solidity source code into top-level tokens while skipping line/block comments
/// and preserving string literals cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    StrLit(String),
    LBrace,
    RBrace,
    Semi,
    Star,
    Comma,
    Other,
}

fn lex_source_tokens(src: &str) -> Vec<Tok> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        // String literal ("..." or '...') with backslash escapes
        if b == b'"' || b == b'\'' {
            let quote = b;
            i += 1;
            let mut s = String::new();
            while i < bytes.len() && bytes[i] != quote {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    let esc = bytes[i + 1];
                    match esc {
                        b'n' => s.push('\n'),
                        b'r' => s.push('\r'),
                        b't' => s.push('\t'),
                        b'\\' => s.push('\\'),
                        b'"' => s.push('"'),
                        b'\'' => s.push('\''),
                        other => s.push(other as char),
                    }
                    i += 2;
                } else {
                    // Decode UTF-8 char boundary safely
                    let ch = src[i..].chars().next().unwrap();
                    s.push(ch);
                    i += ch.len_utf8();
                }
            }
            if i < bytes.len() && bytes[i] == quote {
                i += 1;
            }
            out.push(Tok::StrLit(s));
            continue;
        }
        match b {
            b'{' => {
                out.push(Tok::LBrace);
                i += 1;
            }
            b'}' => {
                out.push(Tok::RBrace);
                i += 1;
            }
            b';' => {
                out.push(Tok::Semi);
                i += 1;
            }
            b'*' => {
                out.push(Tok::Star);
                i += 1;
            }
            b',' => {
                out.push(Tok::Comma);
                i += 1;
            }
            _ if b.is_ascii_alphabetic() || b == b'_' || b == b'$' => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
                {
                    i += 1;
                }
                out.push(Tok::Ident(src[start..i].to_string()));
            }
            _ => {
                out.push(Tok::Other);
                i += 1;
            }
        }
    }
    out
}

/// Extracts concrete `contract Foo` names (skipping `abstract contract`, `interface`, `library`,
/// comments, and string literals).
pub fn extract_concrete_contracts(source: &str) -> Vec<String> {
    let tokens = lex_source_tokens(source);
    let mut names = Vec::new();
    let mut brace_depth = 0usize;
    let mut i = 0usize;
    while i < tokens.len() {
        match &tokens[i] {
            Tok::LBrace => brace_depth += 1,
            Tok::RBrace => brace_depth = brace_depth.saturating_sub(1),
            Tok::Ident(kw) if brace_depth == 0 && kw == "contract" => {
                let is_abstract = i > 0
                    && matches!(&tokens[i - 1], Tok::Ident(prev) if prev == "abstract");
                if !is_abstract
                    && let Some(Tok::Ident(name)) = tokens.get(i + 1)
                    && validate_contract_name(name).is_ok()
                    && !names.contains(name)
                {
                    names.push(name.clone());
                }
            }
            _ => {}
        }
        i += 1;
    }
    names
}

/// Token-aware parser for top-level Forlica/Solidity `import` directives matching `forc/src/parser.rs`.
///
/// Correctly handles:
/// - Multiple imports on a single line (`import "A.for"; import "B.for";`)
/// - Multiline imports (`import { Foo as F, Bar } from "./Types.for";`)
/// - Wildcard imports (`import * as Lib from "./Lib";`)
/// - Simple and aliased imports (`import "./Foo.for" as Foo;`)
/// - Ignores `import` text inside string literals, comments, or nested contract/function bodies.
pub fn parse_import_specifiers(source: &str) -> Vec<String> {
    let tokens = lex_source_tokens(source);
    let mut out = Vec::new();
    let mut brace_depth = 0usize;
    let mut i = 0usize;

    while i < tokens.len() {
        match &tokens[i] {
            Tok::LBrace => {
                brace_depth += 1;
                i += 1;
            }
            Tok::RBrace => {
                brace_depth = brace_depth.saturating_sub(1);
                i += 1;
            }
            Tok::Ident(kw) if brace_depth == 0 && kw == "import" => {
                i += 1;
                match tokens.get(i) {
                    // `import "path";` or `import "path" as Alias;`
                    Some(Tok::StrLit(path)) => {
                        out.push(path.clone());
                        i += 1;
                    }
                    // `import { A, B as C } from "path";`
                    Some(Tok::LBrace) => {
                        i += 1;
                        while i < tokens.len() && tokens[i] != Tok::RBrace {
                            i += 1;
                        }
                        if i < tokens.len() && tokens[i] == Tok::RBrace {
                            i += 1;
                        }
                        if matches!(tokens.get(i), Some(Tok::Ident(w)) if w == "from") {
                            i += 1;
                            if let Some(Tok::StrLit(path)) = tokens.get(i) {
                                out.push(path.clone());
                                i += 1;
                            }
                        }
                    }
                    // `import * as Ns from "path";` or `import * from "path";`
                    Some(Tok::Star) => {
                        i += 1;
                        if matches!(tokens.get(i), Some(Tok::Ident(w)) if w == "as") {
                            i += 2;
                        }
                        if matches!(tokens.get(i), Some(Tok::Ident(w)) if w == "from") {
                            i += 1;
                            if let Some(Tok::StrLit(path)) = tokens.get(i) {
                                out.push(path.clone());
                                i += 1;
                            }
                        }
                    }
                    _ => {}
                }
                // Advance to statement terminator `;`
                while i < tokens.len() && tokens[i] != Tok::Semi {
                    if tokens[i] == Tok::LBrace {
                        brace_depth += 1;
                    } else if tokens[i] == Tok::RBrace {
                        brace_depth = brace_depth.saturating_sub(1);
                    }
                    i += 1;
                }
                if i < tokens.len() && tokens[i] == Tok::Semi {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }

    out
}

/// Builds the canonical list of project-contained include directories (matching `forc` & Foundry
/// `lib/<pkg>/src` conventions). Rejects any explicitly configured include path escaping `project_root`.
pub fn build_project_include_dirs(
    project_root: &Path,
    extra_include_paths: &[PathBuf],
) -> Result<Vec<PathBuf>> {
    let canon_root = fs::canonicalize(project_root)
        .wrap_err_with(|| format!("failed to canonicalize project root `{}`", project_root.display()))?;
    let mut dirs = vec![
        canon_root.clone(),
        canon_root.join("src"),
        canon_root.join("lib"),
        canon_root.join("test"),
    ];
    if let Ok(rd) = fs::read_dir(canon_root.join("lib")) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir()
                && let Ok(canon) = fs::canonicalize(&p)
                && canon.starts_with(&canon_root)
            {
                dirs.push(canon.clone());
                let src_sub = canon.join("src");
                if src_sub.is_dir()
                    && let Ok(canon_sub) = fs::canonicalize(&src_sub)
                    && canon_sub.starts_with(&canon_root)
                {
                    dirs.push(canon_sub);
                }
            }
        }
    }
    for inc in extra_include_paths {
        let joined = if inc.is_absolute() { inc.clone() } else { canon_root.join(inc) };
        if !joined.exists() {
            continue;
        }
        let canon = fs::canonicalize(&joined)
            .wrap_err_with(|| format!("failed to canonicalize include path `{}`", inc.display()))?;
        if !canon.starts_with(&canon_root) {
            bail!(
                "include path `{}` resolves outside project root `{}`",
                inc.display(),
                canon_root.display()
            );
        }
        dirs.push(canon);
    }
    Ok(dirs)
}

/// Collects the complete transitive local import closure of `entry_file` for deterministic
/// Foundry build-unit caching and Fortscan reproducible verification bundles.
///
/// Security & determinism guarantees:
/// - Token-aware import parsing matching `forc` (multiple imports per line, multiline, aliases,
///   ignoring string literals & comments)
/// - `forc`-compatible extension completion (`.for` / `.sol` when extension omitted)
/// - Canonicalizes every resolved file and strictly enforces `canon_file.starts_with(&canon_root)`
///   plus `{".for", ".sol"}` extension allowlist BEFORE reading any bytes from disk
/// - Rejects absolute import paths, escaping `..` traversal, escaping symlinks, and unresolved
///   or unreadable imports (fail-closed)
pub fn collect_import_closure(
    entry_file: &Path,
    project_root: &Path,
    include_paths: &[PathBuf],
) -> Result<Vec<PathBuf>> {
    let canon_root = fs::canonicalize(project_root)
        .wrap_err_with(|| format!("failed to canonicalize project root `{}`", project_root.display()))?;
    let canon_entry = fs::canonicalize(entry_file)
        .wrap_err_with(|| format!("failed to locate entry source `{}`", entry_file.display()))?;
    if !canon_entry.starts_with(&canon_root) {
        bail!(
            "entry source `{}` resolves outside project root `{}`",
            entry_file.display(),
            canon_root.display()
        );
    }
    if !is_allowed_import_extension(&canon_entry) {
        bail!(
            "entry source `{}` must have a `.for` or `.sol` extension",
            canon_entry.display()
        );
    }

    // Filter/validate include paths so none can escape canon_root.
    let mut safe_includes = Vec::new();
    for inc in include_paths {
        let abs = if inc.is_absolute() { inc.clone() } else { canon_root.join(inc) };
        if !abs.exists() {
            continue;
        }
        let canon_inc = fs::canonicalize(&abs)?;
        if !canon_inc.starts_with(&canon_root) {
            bail!(
                "include directory `{}` resolves outside project root `{}`",
                inc.display(),
                canon_root.display()
            );
        }
        safe_includes.push(canon_inc);
    }

    let mut visited = BTreeSet::new();
    let mut queue = vec![canon_entry];
    while let Some(current) = queue.pop() {
        if !visited.insert(current.clone()) {
            continue;
        }
        let content = fs::read_to_string(&current)
            .wrap_err_with(|| format!("failed to read Forlica source `{}`", current.display()))?;
        let parent = current.parent().unwrap_or(&canon_root);
        for imp in parse_import_specifiers(&content) {
            let resolved =
                resolve_import_path_strict(&imp, parent, &canon_root, &safe_includes).wrap_err_with(
                    || format!("invalid import `{imp}` in `{}`", current.display()),
                )?;
            queue.push(resolved);
        }
    }
    Ok(visited.into_iter().collect())
}

fn try_candidate_with_forc_extensions(base: PathBuf) -> Option<PathBuf> {
    if base.is_file() {
        return Some(base);
    }
    if base.extension().is_none() {
        for ext in ["for", "sol"] {
            let mut with_ext = base.clone();
            with_ext.set_extension(ext);
            if with_ext.is_file() {
                return Some(with_ext);
            }
        }
    }
    None
}

fn resolve_import_path_strict(
    spec: &str,
    current_dir: &Path,
    canon_root: &Path,
    safe_include_paths: &[PathBuf],
) -> Result<PathBuf> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        bail!("empty or invalid import specifier");
    }
    let spec_path = Path::new(trimmed);
    if spec_path.is_absolute()
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || spec_path
            .components()
            .any(|c| matches!(c, Component::RootDir | Component::Prefix(_)))
    {
        bail!("absolute import paths are forbidden: `{trimmed}`");
    }

    // Search in exact `build_project_include_dirs` precedence order (`src` BEFORE `lib`, plus `test`,
    // `lib/<pkg>`, `lib/<pkg>/src`, and caller-supplied include directories).
    let mut search_bases = vec![
        current_dir.join(trimmed),
        canon_root.join(trimmed),
        canon_root.join("src").join(trimmed),
        canon_root.join("lib").join(trimmed),
        canon_root.join("test").join(trimmed),
    ];
    if let Ok(rd) = fs::read_dir(canon_root.join("lib")) {
        let mut pkg_dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        pkg_dirs.sort();
        for p in pkg_dirs {
            if p.is_dir()
                && let Ok(canon) = fs::canonicalize(&p)
                && canon.starts_with(canon_root)
            {
                search_bases.push(canon.join(trimmed));
                let src_sub = canon.join("src");
                if src_sub.is_dir()
                    && let Ok(canon_sub) = fs::canonicalize(&src_sub)
                    && canon_sub.starts_with(canon_root)
                {
                    search_bases.push(canon_sub.join(trimmed));
                }
            }
        }
    }
    if let Some((pkg, rest)) = trimmed.split_once('/') {
        search_bases.push(canon_root.join("lib").join(pkg).join("src").join(rest));
    }
    for inc in safe_include_paths {
        search_bases.push(inc.join(trimmed));
        if let Some((pkg, rest)) = trimmed.split_once('/') {
            search_bases.push(inc.join(pkg).join("src").join(rest));
        }
    }

    // Check every candidate that exists on disk (even if it resolves outside project_root or has
    // a disallowed extension, so traversal/symlink/secret-file attacks fail immediately!).
    for base in search_bases {
        if let Some(found) = try_candidate_with_forc_extensions(base) {
            let canon = fs::canonicalize(&found).wrap_err_with(|| {
                format!("failed to canonicalize import target `{}`", found.display())
            })?;
            if !canon.starts_with(canon_root) {
                bail!(
                    "import `{trimmed}` resolves outside project root `{}` (blocked path traversal / escaping symlink)",
                    canon_root.display()
                );
            }
            if !is_allowed_import_extension(&canon) {
                bail!(
                    "import `{trimmed}` resolves to disallowed file type `{}` (only `.for` and `.sol` are permitted)",
                    canon.display()
                );
            }
            return Ok(canon);
        }
    }

    bail!("unresolved import `{trimmed}` (expected a `.for` or `.sol` file inside project root)")
}

/// Computes deterministic SHA3-256 over the sorted `(relative_path, content)` closure.
pub fn compute_source_bundle_hash(project_root: &Path, files: &[PathBuf]) -> Result<String> {
    let mut entries: Vec<(String, Vec<u8>)> = Vec::with_capacity(files.len());
    let canon_root = fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    for file in files {
        let rel = file
            .strip_prefix(&canon_root)
            .or_else(|_| file.strip_prefix(project_root))
            .unwrap_or(file)
            .to_string_lossy()
            .replace('\\', "/");
        entries.push((rel, fs::read(file)?));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut h = Sha3_256::new();
    for (rel, bytes) in entries {
        h.update((rel.len() as u64).to_le_bytes());
        h.update(rel.as_bytes());
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(&bytes);
    }
    Ok(format!("0x{}", hex::encode(h.finalize())))
}

/// Returns `true` if the source path or contract name looks like a Forge test suite.
pub fn is_test_source(rel_path: &Path, contract_name: &str) -> bool {
    let path_str = rel_path.to_string_lossy();
    path_str.ends_with(".t.for")
        || path_str.starts_with("test/")
        || path_str.contains("/test/")
        || contract_name.ends_with("Test")
}

/// Compiles a single `.for` (or `.sol` via `forc`) source file using `forc build`, returning all
/// concrete contracts inside the source file.
pub fn compile_forlica_file(
    project_root: &Path,
    source_abs: &Path,
    source_rel: &Path,
    settings: &ForcSettings,
    only_contract: Option<&str>,
) -> Result<Vec<CompiledForlicaContract>> {
    let storage = validate_storage_mode(&settings.storage)?;
    let target = validate_target(&settings.target)?;
    if let Some(target_name) = only_contract {
        validate_contract_name(target_name)?;
    }

    let forc = resolve_forc_binary(project_root, Some(&settings.compiler))?;
    let compiler_sha256 = verify_compiler_sha256(&forc, settings.compiler_sha256.as_deref())?;
    let compiler_version = query_forc_version(&forc)?;

    let include_dirs = build_project_include_dirs(project_root, &settings.include_paths)?;
    let closure = collect_import_closure(source_abs, project_root, &include_dirs)?;
    let canon_source = fs::canonicalize(source_abs)?;
    let src_text = fs::read_to_string(&canon_source)
        .wrap_err_with(|| format!("failed to read `{}`", canon_source.display()))?;

    let mut contracts = extract_concrete_contracts(&src_text);
    if let Some(target_name) = only_contract {
        contracts.retain(|c| c == target_name);
        if contracts.is_empty() {
            contracts.push(target_name.to_string());
        }
    }
    if contracts.is_empty() {
        // Pure interfaces/libraries/abstract contracts produce no deployable component.
        return Ok(Vec::new());
    }

    let source_hash = compute_source_bundle_hash(project_root, &closure)?;
    let tmp = tempfile::tempdir()?;
    let mut compiled = Vec::new();

    for contract_name in contracts {
        validate_contract_name(&contract_name)?;
        let wasm_path = tmp.path().join(format!("{contract_name}.wasm"));
        let solid_path = tmp.path().join(format!("{contract_name}.solid"));
        let abi_path = tmp.path().join(format!("{contract_name}.abi.json"));
        let layout_path = tmp.path().join(format!("{contract_name}.layout.json"));
        let circuits_path = tmp.path().join(format!("{contract_name}.circuits.json"));

        let mut cmd = build_scrubbed_forc_command(&forc);
        cmd.arg("build")
            .arg("--contract")
            .arg(&contract_name)
            .arg("--storage")
            .arg(storage)
            .arg("--out")
            .arg(&wasm_path)
            .arg("--solid")
            .arg(&solid_path)
            .arg("--abi")
            .arg(&abi_path)
            .arg("--layout")
            .arg(&layout_path)
            .arg("--circuits")
            .arg(&circuits_path);
        for inc in &include_dirs {
            if inc.is_dir() {
                cmd.arg("-I").arg(inc);
            }
        }
        // Separate positional `<INPUT>` with `--` so filenames starting with `-` cannot inject flags.
        cmd.arg("--").arg(&canon_source);

        let output = cmd
            .output()
            .wrap_err_with(|| format!("failed to invoke `{}` for `{contract_name}`", forc.display()))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            bail!(
                "forc failed compiling `{}:{contract_name}`:\n{}{}",
                source_rel.display(),
                stderr.trim(),
                if stdout.trim().is_empty() { String::new() } else { format!("\n{}", stdout.trim()) }
            );
        }

        let component_wasm = fs::read(&wasm_path).wrap_err("forc did not emit .wasm output")?;
        let solid_bytes = fs::read(&solid_path).ok();
        let abi_raw = fs::read_to_string(&abi_path).wrap_err("forc did not emit .abi.json output")?;
        let abi: ForcAbi = serde_json::from_str(&abi_raw).wrap_err("invalid forc ABI JSON")?;
        let storage_layout = fs::read_to_string(&layout_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok());
        let circuits = fs::read_to_string(&circuits_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok());

        let mut fip4_selectors = BTreeMap::new();
        for entry in &abi.entries {
            if (entry.kind == "function" || entry.kind == "shielded_function")
                && !entry.signature.is_empty()
                && !entry.selector.is_empty()
            {
                fip4_selectors.insert(
                    entry.signature.clone(),
                    entry.selector.trim_start_matches("0x").to_string(),
                );
            }
        }

        let artifact_hash = format!("0x{}", hex::encode(Sha3_256::digest(&component_wasm)));
        let is_test = is_test_source(source_rel, &contract_name)
            || abi.entries.iter().any(|e| {
                e.kind == "function"
                    && (e.name.starts_with("test")
                        || e.name.starts_with("Test")
                        || e.name.starts_with("invariant"))
            });

        compiled.push(CompiledForlicaContract {
            source: source_rel.to_path_buf(),
            contract_name,
            compiler_version: compiler_version.clone(),
            compiler_sha256: compiler_sha256.clone(),
            target: target.to_string(),
            storage: storage.to_string(),
            source_hash: source_hash.clone(),
            artifact_hash,
            component_wasm,
            solid_bytes,
            abi,
            fip4_selectors,
            storage_layout,
            circuits,
            is_test,
        });
    }

    Ok(compiled)
}

/// Resolves the `forlica-foundry-adapter` binary safely (sibling of `forge` or `PATH`,
/// NEVER inside `project_root`).
pub fn resolve_adapter_binary(project_root: &Path, configured: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = configured {
        let name = p.to_str()?;
        if name != "forlica-foundry-adapter" && name != "forlica-foundry-adapter.exe" {
            return None;
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("forlica-foundry-adapter");
        if sibling.is_file()
            && let Ok(safe) =
                ensure_not_inside_project_root(&sibling, project_root, "forlica-foundry-adapter")
        {
            return Some(safe);
        }
    }
    search_path_for_binary("forlica-foundry-adapter", project_root)
}
