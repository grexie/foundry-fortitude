//! `forc` compiler wrapper, recursive import closure discovery, and Foundry external compiler
//! adapter helpers.

use crate::abi::ForcAbi;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use eyre::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha3::{Digest, Sha3_256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

/// Build settings passed to `forc` (from `foundry.toml` or CLI).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForcSettings {
    /// Path or binary name of `forc`.
    #[serde(default = "default_compiler")]
    pub compiler: String,
    /// Target architecture (`wasm32-wasip2`).
    #[serde(default = "default_target")]
    pub target: String,
    /// Storage backend (`slots` or `kv`).
    #[serde(default = "default_storage")]
    pub storage: String,
    /// Additional `-I` include directories.
    #[serde(default)]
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
            target: default_target(),
            storage: default_storage(),
            include_paths: Vec::new(),
        }
    }
}

/// Complete compiled Fortitude contract artifact emitted by `forc`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompiledForlicaContract {
    pub source: PathBuf,
    pub contract_name: String,
    pub compiler_version: String,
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

/// Resolves the `forc` executable even when spawned under `env_clear()` by Foundry's external
/// compiler adapter protocol.
pub fn resolve_forc_binary(project_root: &Path, configured: Option<&str>) -> Result<PathBuf> {
    if let Some(cfg) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(cfg);
        if p.is_absolute() && p.is_file() {
            return Ok(p);
        }
        let rel = project_root.join(&p);
        if rel.is_file() {
            return Ok(rel);
        }
        if let Some(found) = search_path_for_binary(cfg) {
            return Ok(found);
        }
    }

    if let Ok(env_forc) = std::env::var("FORTITUDE_FORC") {
        let p = PathBuf::from(env_forc);
        if p.is_file() {
            return Ok(p);
        }
    }

    // Sibling of current executable (e.g. `forge` or `forlica-foundry-adapter` installed alongside `forc`).
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("forc");
        if sibling.is_file() {
            return Ok(sibling);
        }
        // Workspace sibling check (`.../foundry-fortitude/target/debug/bin` -> `.../fort/target/release/forc`).
        for ancestor in dir.ancestors().take(5) {
            let ws_rel = ancestor.join("fort/target/release/forc");
            if ws_rel.is_file() {
                return Ok(ws_rel);
            }
        }
    }

    if let Some(found) = search_path_for_binary("forc") {
        return Ok(found);
    }

    // Well-known fallback locations when running under Foundry's `env_clear()`.
    let mut candidates: Vec<PathBuf> = vec![
        PathBuf::from("/usr/local/bin/forc"),
        PathBuf::from("/opt/homebrew/bin/forc"),
        PathBuf::from("/usr/bin/forc"),
    ];
    if let Some(home) = std::env::var_os("HOME").or_else(|| {
        // Under env_clear(), derive home from current_exe or project_root when under /Users/<user> or /home/<user>.
        infer_home_dir(project_root)
    }) {
        let h = PathBuf::from(home);
        candidates.push(h.join(".fortitude/bin/forc"));
        candidates.push(h.join(".foundry/bin/forc"));
        candidates.push(h.join(".cargo/bin/forc"));
        candidates.push(h.join("src/grexie/fort/target/release/forc"));
        candidates.push(h.join("src/grexie/fort/target/debug/forc"));
    }

    for cand in candidates {
        if cand.is_file() {
            return Ok(cand);
        }
    }

    bail!(
        "could not locate `forc` compiler binary. Install Fortitude v0.8.4+, place `forc` on PATH, \
         or set `settings.compiler = \"/path/to/forc\"` in foundry.toml"
    )
}

/// Resolves the `fort` CLI binary using the same strategy as [`resolve_forc_binary`].
pub fn resolve_fort_binary(project_root: &Path, configured: Option<&str>) -> Result<PathBuf> {
    if let Some(cfg) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(cfg);
        if p.is_absolute() && p.is_file() {
            return Ok(p);
        }
        let rel = project_root.join(&p);
        if rel.is_file() {
            return Ok(rel);
        }
        if let Some(found) = search_path_for_binary(cfg) {
            return Ok(found);
        }
    }
    if let Ok(env_fort) = std::env::var("FORTITUDE_FORT") {
        let p = PathBuf::from(env_fort);
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("fort");
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    if let Some(found) = search_path_for_binary("fort") {
        return Ok(found);
    }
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
        candidates.push(h.join("src/grexie/fort/target/release/fort"));
        candidates.push(h.join("src/grexie/fort/target/debug/fort"));
    }
    for cand in candidates {
        if cand.is_file() {
            return Ok(cand);
        }
    }
    bail!(
        "could not locate `fort` CLI binary. Install Fortitude v0.8.4+ or set `FORTITUDE_FORT=/path/to/fort`"
    )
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

fn search_path_for_binary(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Queries `forc --version` and parses a SemVer version string (e.g. `"0.8.4"`).
pub fn query_forc_version(forc: &Path) -> Result<String> {
    let out = Command::new(forc)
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
    let ver = stdout
        .split_whitespace()
        .last()
        .unwrap_or("0.8.4")
        .trim_start_matches('v')
        .to_string();
    Ok(ver)
}

/// Discovers `.for` source files recursively under `root` (skipping hidden/out/cache/target dirs).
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
    collect_for_recursive(root, &mut files)?;
    files.sort();
    Ok(files)
}

fn collect_for_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with('.') || matches!(name_str.as_ref(), "out" | "cache" | "target" | "node_modules") {
            continue;
        }
        if path.is_dir() {
            collect_for_recursive(&path, out)?;
        } else if is_forlica_source(&path) {
            out.push(path);
        }
    }
    Ok(())
}

pub fn is_forlica_source(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("for"))
}

/// Extracts concrete `contract Foo` names (skipping `abstract contract`, `interface`, `library`).
pub fn extract_concrete_contracts(source: &str) -> Vec<String> {
    let mut names = Vec::new();
    let stripped = strip_comments(source);
    let mut tokens = stripped.split_whitespace().peekable();
    let mut prev = String::new();
    while let Some(tok) = tokens.next() {
        if tok == "contract" && prev != "abstract" {
            if let Some(next) = tokens.next() {
                let name: String = next
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() && !names.contains(&name) {
                    names.push(name);
                }
            }
        }
        prev = tok.to_string();
    }
    names
}

/// Collects the complete transitive local import closure of `entry_file` for deterministic
/// Foundry build-unit caching and Fortscan reproducible verification bundles.
pub fn collect_import_closure(
    entry_file: &Path,
    project_root: &Path,
    include_paths: &[PathBuf],
) -> Result<Vec<PathBuf>> {
    let mut visited = BTreeSet::new();
    let mut queue = vec![entry_file.to_path_buf()];
    while let Some(current) = queue.pop() {
        let canon = fs::canonicalize(&current).unwrap_or(current.clone());
        if !visited.insert(canon.clone()) {
            continue;
        }
        let Ok(content) = fs::read_to_string(&canon) else {
            continue;
        };
        let parent = canon.parent().unwrap_or(project_root);
        for imp in parse_import_specifiers(&content) {
            if let Some(resolved) = resolve_import_path(&imp, parent, project_root, include_paths) {
                queue.push(resolved);
            }
        }
    }
    Ok(visited.into_iter().collect())
}

fn parse_import_specifiers(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in strip_comments(source).lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("import ") && !trimmed.starts_with("import\"") {
            continue;
        }
        if let Some(start) = trimmed.find('"')
            && let Some(end_rel) = trimmed[start + 1..].find('"')
        {
            out.push(trimmed[start + 1..start + 1 + end_rel].to_string());
        } else if let Some(start) = trimmed.find('\'')
            && let Some(end_rel) = trimmed[start + 1..].find('\'')
        {
            out.push(trimmed[start + 1..start + 1 + end_rel].to_string());
        }
    }
    out
}

fn resolve_import_path(
    spec: &str,
    current_dir: &Path,
    project_root: &Path,
    include_paths: &[PathBuf],
) -> Option<PathBuf> {
    let mut candidates = vec![
        current_dir.join(spec),
        project_root.join(spec),
        project_root.join("lib").join(spec),
        project_root.join("src").join(spec),
    ];
    // Support standard Foundry remapping convention e.g. `fort-std/Test.for` -> `lib/fort-std/src/Test.for`
    if let Some((pkg, rest)) = spec.split_once('/') {
        candidates.push(project_root.join("lib").join(pkg).join("src").join(rest));
    }
    for inc in include_paths {
        candidates.push(inc.join(spec));
        if let Some((pkg, rest)) = spec.split_once('/') {
            candidates.push(inc.join(pkg).join("src").join(rest));
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn strip_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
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
    let forc = resolve_forc_binary(project_root, Some(&settings.compiler))?;
    let compiler_version = query_forc_version(&forc)?;
    let src_text = fs::read_to_string(source_abs)
        .wrap_err_with(|| format!("failed to read `{}`", source_abs.display()))?;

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

    let mut include_dirs: Vec<PathBuf> = vec![
        project_root.to_path_buf(),
        project_root.join("src"),
        project_root.join("lib"),
        project_root.join("test"),
    ];
    // Add `lib/<pkg>/src` automatically so `import "fort-std/Test.for";` works cleanly.
    if let Ok(rd) = fs::read_dir(project_root.join("lib")) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                include_dirs.push(p.clone());
                let src_sub = p.join("src");
                if src_sub.is_dir() {
                    include_dirs.push(src_sub);
                }
            }
        }
    }
    include_dirs.extend(settings.include_paths.iter().cloned());

    let closure = collect_import_closure(source_abs, project_root, &include_dirs)?;
    let source_hash = compute_source_bundle_hash(project_root, &closure)?;
    let tmp = tempfile::tempdir()?;
    let mut compiled = Vec::new();

    for contract_name in contracts {
        let wasm_path = tmp.path().join(format!("{contract_name}.wasm"));
        let solid_path = tmp.path().join(format!("{contract_name}.solid"));
        let abi_path = tmp.path().join(format!("{contract_name}.abi.json"));
        let layout_path = tmp.path().join(format!("{contract_name}.layout.json"));
        let circuits_path = tmp.path().join(format!("{contract_name}.circuits.json"));

        let mut cmd = Command::new(&forc);
        cmd.arg("build")
            .arg(source_abs)
            .arg("--contract")
            .arg(&contract_name)
            .arg("--storage")
            .arg(&settings.storage)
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
            if entry.kind == "function" && !entry.signature.is_empty() && !entry.selector.is_empty() {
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
                    && (e.name.starts_with("test") || e.name.starts_with("invariant"))
            });

        compiled.push(CompiledForlicaContract {
            source: source_rel.to_path_buf(),
            contract_name,
            compiler_version: compiler_version.clone(),
            target: settings.target.clone(),
            storage: settings.storage.clone(),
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

/// Resolves the `forlica-foundry-adapter` binary (configured path, sibling of `forge`, or `PATH`).
pub fn resolve_adapter_binary(project_root: &Path, configured: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = configured {
        let full = if p.is_absolute() { p.to_path_buf() } else { project_root.join(p) };
        if full.is_file() {
            return Some(full);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("forlica-foundry-adapter");
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    search_path_for_binary("forlica-foundry-adapter")
}
