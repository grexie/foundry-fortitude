//! Foundry External Compiler Adapter executable for Forlica (`forc`).
//!
//! Speaks Foundry's newline-delimited JSON-RPC protocol (`docs/dev/external-compiler-adapters.md`)
//! over stdin/stdout, supporting both:
//! - `"target": "wasm32-wasip2"` (first-class Fortitude WASI Preview 2 component artifacts)
//! - `"target": "evm"` fallback compatibility (exposing ABI, FIP-4 selectors, and Fortitude metadata)
//!
//! Configured in `foundry.toml`:
//! ```toml
//! [[profile.default.external_compilers]]
//! id = "forlica"
//! command = "forlica-foundry-adapter"
//! roots = ["src", "test"]
//!
//! [profile.default.external_compilers.settings]
//! compiler = "forc"
//! target = "wasm32-wasip2"
//! storage = "slots"
//! ```

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use eyre::Result;
use foundry_fortitude::{
    abi::forc_abi_to_json_abi,
    compiler::{
        ForcSettings, build_project_include_dirs, collect_import_closure, compile_forlica_file,
        discover_forlica_sources, extract_concrete_contracts, is_test_source, query_forc_version,
        resolve_forc_binary, validate_storage_mode, validate_target, verify_compiler_sha256,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
};

const PROTOCOL_VERSION: &str = "1.0";

#[derive(Deserialize)]
struct Request {
    id: u64,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Serialize)]
struct Response {
    id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<ProtocolError>,
}

#[derive(Serialize)]
struct ProtocolError {
    code: String,
    message: String,
}

struct DiscoveredUnitState {
    source_abs: PathBuf,
    source_rel: PathBuf,
    settings: ForcSettings,
}

fn main() -> Result<()> {
    let cwd = std::env::current_dir()?;
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();

    let mut units: BTreeMap<String, DiscoveredUnitState> = BTreeMap::new();
    let mut negotiated_target = "wasm32-wasip2".to_string();

    for line_res in stdin.lock().lines() {
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        let req: Request = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                write_err(&mut stdout, 0, "parse_error", &format!("invalid JSON request: {e}"))?;
                continue;
            }
        };

        let resp = match req.method.as_str() {
            "initialize" => handle_initialize(&req.params, &mut negotiated_target),
            "discover" => handle_discover(&cwd, &req.params, &mut units),
            "compile" => handle_compile(&cwd, &req.params, &units, &negotiated_target),
            other => Err(eyre::eyre!("unsupported protocol method `{other}`")),
        };

        match resp {
            Ok(result) => write_ok(&mut stdout, req.id, result)?,
            Err(err) => write_err(&mut stdout, req.id, "adapter_error", &format!("{err:#}"))?,
        }
    }

    Ok(())
}

fn handle_initialize(params: &Value, negotiated_target: &mut String) -> Result<Value> {
    let protocols: Vec<String> = params
        .get("protocols")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(ToOwned::to_owned)).collect())
        .unwrap_or_default();
    if !protocols.iter().any(|p| p == PROTOCOL_VERSION) {
        eyre::bail!("host does not offer protocol version `{PROTOCOL_VERSION}`");
    }
    if let Some(target) = params.get("target").and_then(|v| v.as_str()) {
        *negotiated_target = target.to_string();
    }
    Ok(json!({
        "protocol": PROTOCOL_VERSION,
        "target": "wasm32-wasip2",
    }))
}

fn handle_discover(
    project_root: &Path,
    params: &Value,
    units_out: &mut BTreeMap<String, DiscoveredUnitState>,
) -> Result<Value> {
    units_out.clear();

    let settings: ForcSettings = match params.get("settings") {
        Some(v) if !v.is_null() => serde_json::from_value(v.clone())
            .map_err(|e| eyre::eyre!("invalid Forlica compiler settings: {e}"))?,
        _ => ForcSettings::default(),
    };
    let storage = validate_storage_mode(&settings.storage)?;
    let target = validate_target(&settings.target)?;
    let forc = resolve_forc_binary(project_root, Some(&settings.compiler))?;
    let forc_sha256 = verify_compiler_sha256(&forc, settings.compiler_sha256.as_deref())?;
    let forc_version = query_forc_version(&forc)?;

    let roots: Vec<PathBuf> = params
        .get("roots")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(PathBuf::from)).collect())
        .unwrap_or_default();

    let selected: Vec<PathBuf> = params
        .get("selected_paths")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(PathBuf::from))
                .map(|p| fs::canonicalize(&p).unwrap_or(p))
                .collect()
        })
        .unwrap_or_default();

    let canon_root = fs::canonicalize(project_root)?;
    let mut discovered_files: BTreeSet<PathBuf> = BTreeSet::new();
    for root in &roots {
        let abs = if root.is_absolute() { root.clone() } else { project_root.join(root) };
        if !abs.exists() {
            continue;
        }
        let canon_dir = fs::canonicalize(&abs)?;
        if !canon_dir.starts_with(&canon_root) {
            eyre::bail!(
                "external compiler root `{}` resolves outside project root `{}`",
                root.display(),
                canon_root.display()
            );
        }
        for file in discover_forlica_sources(&canon_dir)? {
            let canon = fs::canonicalize(&file)?;
            if !canon.starts_with(&canon_root) {
                eyre::bail!(
                    "discovered source `{}` resolves outside project root `{}`",
                    file.display(),
                    canon_root.display()
                );
            }
            if !selected.is_empty()
                && !selected.iter().any(|sel| canon == *sel || canon.starts_with(sel))
            {
                continue;
            }
            discovered_files.insert(canon);
        }
    }

    let include_dirs = build_project_include_dirs(project_root, &settings.include_paths)?;

    let mut unit_descriptors = Vec::new();
    for source_abs in discovered_files {
        let src_text = fs::read_to_string(&source_abs)?;
        let contracts = extract_concrete_contracts(&src_text);
        if contracts.is_empty() {
            continue;
        }
        let source_rel = source_abs
            .strip_prefix(&canon_root)
            .or_else(|_| source_abs.strip_prefix(project_root))
            .unwrap_or(&source_abs)
            .to_path_buf();
        let unit_id = sanitize_unit_id(&source_rel);

        let closure = collect_import_closure(&source_abs, project_root, &include_dirs)?;
        let inputs: Vec<String> = closure
            .iter()
            .map(|p| {
                p.strip_prefix(&canon_root)
                    .or_else(|_| p.strip_prefix(project_root))
                    .unwrap_or(p)
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();

        let is_test = contracts.iter().any(|c| is_test_source(&source_rel, c));
        let mut capabilities = vec!["build/1"];
        if is_test {
            capabilities.push("forge-tests/1");
        }

        unit_descriptors.push(json!({
            "id": unit_id,
            "compiler": {
                "name": "forc",
                "version": forc_version,
            },
            "inputs": inputs,
            "capabilities": capabilities,
            "effectiveSettings": {
                "compiler": forc.to_string_lossy(),
                "compilerSha256": forc_sha256,
                "target": target,
                "storage": storage,
            },
            "cacheable": true,
        }));

        units_out.insert(
            unit_id,
            DiscoveredUnitState { source_abs, source_rel, settings: settings.clone() },
        );
    }

    Ok(json!({ "units": unit_descriptors }))
}

fn handle_compile(
    project_root: &Path,
    params: &Value,
    units: &BTreeMap<String, DiscoveredUnitState>,
    negotiated_target: &str,
) -> Result<Value> {
    let unit_id = params
        .get("unit")
        .and_then(|v| v.as_str())
        .ok_or_else(|| eyre::eyre!("missing `unit` parameter"))?;
    let state = units
        .get(unit_id)
        .ok_or_else(|| eyre::eyre!("unknown build unit `{unit_id}`"))?;

    match compile_forlica_file(
        project_root,
        &state.source_abs,
        &state.source_rel,
        &state.settings,
        None,
    ) {
        Ok(compiled_contracts) => {
            let mut artifacts = Vec::with_capacity(compiled_contracts.len());
            for c in compiled_contracts {
                let json_abi = forc_abi_to_json_abi(&c.abi);
                let metadata = c.to_fortitude_metadata_json();
                let source_str = c.source.to_string_lossy().replace('\\', "/");

                let wasm_obj = json!({
                    "target": c.target,
                    "storage": c.storage,
                    "compilerVersion": c.compiler_version,
                    "compilerSha256": c.compiler_sha256,
                    "sourceHash": c.source_hash,
                    "artifactHash": c.artifact_hash,
                    "componentBase64": BASE64.encode(&c.component_wasm),
                    "solidBase64": c.solid_bytes.as_ref().map(|b| BASE64.encode(b)),
                    "fip4Selectors": c.fip4_selectors,
                    "storageLayout": c.storage_layout,
                    "circuits": c.circuits,
                    "isTest": c.is_test,
                });

                let mut artifact = json!({
                    "source": source_str,
                    "name": c.contract_name,
                    "contract": {
                        "abi": json_abi,
                    },
                    "wasm": wasm_obj,
                    "metadata": metadata,
                });
                if negotiated_target == "evm" {
                    artifact["contract"]["evm"] = json!({
                        "bytecode": { "object": "0x" },
                        "deployedBytecode": { "object": "0x" },
                    });
                }
                artifacts.push(artifact);
            }

            Ok(json!({
                "diagnostics": [],
                "artifacts": artifacts,
            }))
        }
        Err(err) => Ok(json!({
            "diagnostics": [{
                "severity": "error",
                "code": "FORC_COMPILE_ERROR",
                "source": state.source_rel.to_string_lossy().replace('\\', "/"),
                "message": format!("{err:#}"),
            }],
            "artifacts": [],
        })),
    }
}

/// Produces a portable, collision-free build unit ID by appending an 8-hex-char SHA-256 suffix
/// derived from the normalized relative source path (preventing `src/a/b.for` vs `src/a_b.for`
/// collisions).
pub fn sanitize_unit_id(rel_path: &Path) -> String {
    let normalized = rel_path.to_string_lossy().replace('\\', "/");
    let digest = Sha256::digest(normalized.as_bytes());
    let suffix = hex::encode(&digest[..4]);
    let sanitized: String = normalized
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let stem = if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        "forlica_unit".to_string()
    } else {
        sanitized
    };
    format!("{stem}_{suffix}")
}

fn write_ok(out: &mut impl Write, id: u64, result: Value) -> Result<()> {
    serde_json::to_writer(&mut *out, &Response { id, result: Some(result), error: None })?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

fn write_err(out: &mut impl Write, id: u64, code: &str, message: &str) -> Result<()> {
    serde_json::to_writer(
        &mut *out,
        &Response {
            id,
            result: None,
            error: Some(ProtocolError { code: code.to_string(), message: message.to_string() }),
        },
    )?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn foundry_009_distinct_paths_produce_distinct_unit_ids() {
        let a = sanitize_unit_id(Path::new("src/a/b.for"));
        let b = sanitize_unit_id(Path::new("src/a_b.for"));
        assert_ne!(a, b);
    }

    #[test]
    fn foundry_001_handle_discover_rejects_project_relative_compiler() {
        let dir = tempfile::tempdir().unwrap();
        let evil = dir.path().join("evil_bin");
        fs::write(&evil, "#!/bin/sh\necho PWNED\n").unwrap();
        let mut units = BTreeMap::new();
        let params = json!({
            "roots": ["src"],
            "settings": { "compiler": "./evil_bin", "target": "wasm32-wasip2", "storage": "slots" },
            "selected_paths": [],
        });
        let err = handle_discover(dir.path(), &params, &mut units).unwrap_err();
        assert!(err.to_string().contains("refusing untrusted"));
    }
}
