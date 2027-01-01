//! Fortscan reproducible source verification provider for `forge verify-contract --network fortitude`.

use crate::{
    DEFAULT_FORTSCAN_URL, MARANAIA_CHAIN_ID,
    address::FortAddress,
    compiler::{
        ForcSettings, build_project_include_dirs, collect_import_closure, compile_forlica_file,
        is_allowed_import_extension, validate_contract_name, validate_storage_mode,
    },
    fortscan_network_slug,
    rpc::FortitudeRpcClient,
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use eyre::{Context, Result, bail};
use reqwest::{Client, redirect::Policy as RedirectPolicy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use url::Url;

/// Parameters for submitting a Fortitude contract verification bundle to Fortscan.
#[derive(Debug, Clone)]
pub struct FortscanVerifyRequest {
    pub project_root: PathBuf,
    pub address: String,
    pub source_path: PathBuf,
    pub contract_name: Option<String>,
    pub rpc_url: Option<String>,
    pub chain_id: Option<u64>,
    pub fortscan_url: Option<String>,
    pub api_key: Option<String>,
    pub storage: String,
    pub compiler: Option<String>,
    /// Optional expected `forc` SemVer (from `--use` / `--compiler-version`) checked against
    /// `forc --version` (`FOUNDRY-008`).
    pub expected_compiler_version: Option<String>,
    pub compiler_sha256: Option<String>,
    pub include_paths: Vec<PathBuf>,
    pub init_args_hex: Option<String>,
    pub deploy_height: Option<u64>,
    pub deploy_tx: Option<String>,
    pub skip_onchain_check: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FortscanVerifyResponse {
    pub verified: bool,
    pub address: String,
    pub chain_id: u64,
    pub code_hash: String,
    pub source_hash: String,
    pub compiler_version: String,
    pub explorer_url: String,
    pub response: Value,
}

/// Validates that `fortscan_url` uses HTTPS for all non-loopback hosts so Bearer API keys are
/// never transmitted over plaintext HTTP (`FOUNDRY-010`).
pub fn validate_fortscan_url(raw_url: &str) -> Result<Url> {
    let trimmed = raw_url.trim().trim_end_matches('/');
    let url = Url::parse(trimmed)
        .wrap_err_with(|| format!("invalid Fortscan URL `{trimmed}`"))?;
    match url.scheme() {
        "https" => Ok(url),
        "http" => {
            let is_loopback = match url.host_str() {
                Some("localhost") => true,
                Some(host) => host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback()),
                None => false,
            };
            if is_loopback {
                Ok(url)
            } else {
                bail!(
                    "refusing to send Fortscan Bearer API key over plaintext `http://` to \
                     non-loopback host `{}`: use `https://`",
                    url.host_str().unwrap_or("<unknown>")
                )
            }
        }
        other => bail!("unsupported Fortscan URL scheme `{other}`: expected `https`"),
    }
}

/// Independently compiles the Forlica source with pinned `forc`, compares the reproduced WASM
/// `code_hash` against the live on-chain commitment (unless `skip_onchain_check`), and submits
/// the complete reproducible source bundle to Fortscan (`POST /api/v1/verify`).
pub async fn verify_contract_on_fortscan(
    req: FortscanVerifyRequest,
) -> Result<FortscanVerifyResponse> {
    let addr = FortAddress::parse_contract_address(&req.address)?;
    let canonical_addr = addr.to_bech32m();

    // Validate Fortscan URL (HTTPS required for non-loopback) & storage/contract upfront before compiling.
    let fortscan_raw = req.fortscan_url.as_deref().unwrap_or(DEFAULT_FORTSCAN_URL);
    let fortscan_url = validate_fortscan_url(fortscan_raw)?;
    let storage = validate_storage_mode(&req.storage)?;
    if let Some(ref cn) = req.contract_name {
        validate_contract_name(cn)?;
    }

    // Strict containment check on entry source file before any reads or compilation.
    let canon_root = fs::canonicalize(&req.project_root)
        .wrap_err_with(|| format!("failed to canonicalize project root `{}`", req.project_root.display()))?;
    let source_abs = if req.source_path.is_absolute() {
        req.source_path.clone()
    } else {
        req.project_root.join(&req.source_path)
    };
    if !source_abs.is_file() {
        bail!("Forlica source file not found: `{}`", source_abs.display());
    }
    let canon_source = fs::canonicalize(&source_abs)?;
    if !canon_source.starts_with(&canon_root) {
        bail!(
            "source file `{}` resolves outside project root `{}`",
            req.source_path.display(),
            canon_root.display()
        );
    }
    if !is_allowed_import_extension(&canon_source) {
        bail!(
            "source file `{}` must have a `.for` or `.sol` extension",
            canon_source.display()
        );
    }
    let source_rel = canon_source
        .strip_prefix(&canon_root)
        .unwrap_or(&req.source_path)
        .to_path_buf();

    // Verify complete import closure BEFORE compiling or reading for upload (blocks exfiltration!).
    let include_dirs = build_project_include_dirs(&req.project_root, &req.include_paths)?;
    let closure = collect_import_closure(&canon_source, &req.project_root, &include_dirs)?;

    let mut settings = ForcSettings {
        storage: storage.to_string(),
        compiler_sha256: req.compiler_sha256.clone(),
        include_paths: req.include_paths.clone(),
        ..ForcSettings::default()
    };
    if let Some(ref c) = req.compiler {
        settings.compiler = c.clone();
    }

    let compiled_list = compile_forlica_file(
        &req.project_root,
        &canon_source,
        &source_rel,
        &settings,
        req.contract_name.as_deref(),
    )?;
    let compiled = compiled_list
        .into_iter()
        .next()
        .ok_or_else(|| eyre::eyre!("no concrete contract found in `{}`", source_rel.display()))?;

    if let Some(ref requested) = req.expected_compiler_version {
        let req_norm = requested
            .trim()
            .strip_prefix("forc:")
            .unwrap_or(requested.trim())
            .trim_start_matches('v');
        if !req_norm.is_empty() && req_norm != "forc" {
            let actual_norm = compiled.compiler_version.trim().trim_start_matches('v');
            if req_norm != actual_norm {
                bail!(
                    "requested `forc` version `{}` does not match resolved `forc` version `{}`",
                    requested.trim(),
                    compiled.compiler_version
                );
            }
        }
    }

    let mut chain_id = req.chain_id.unwrap_or(MARANAIA_CHAIN_ID);
    let local_code_hash = compiled.artifact_hash.trim_start_matches("0x").to_ascii_lowercase();

    // Optional (default-on) on-chain code commitment comparison before submitting to Fortscan.
    if !req.skip_onchain_check
        && let Some(ref rpc_url) = req.rpc_url
    {
        let rpc = FortitudeRpcClient::new(rpc_url)?;
        if req.chain_id.is_none()
            && let Ok(st) = rpc.status().await
            && st.chain_id != 0
        {
            chain_id = st.chain_id;
        }
        let code_info = rpc.get_code_info(&canonical_addr).await?;
        if !code_info.has_code {
            bail!(
                "no contract bytecode deployed at `{canonical_addr}` on `{}`",
                rpc.base_url()
            );
        }
        let remote_hash = code_info.code_hash.as_deref().ok_or_else(|| {
            eyre::eyre!(
                "RPC `{}` returned `has_code: true` without `code_hash` for `{canonical_addr}`; \
                 refusing unverified Fortscan submission",
                rpc.base_url()
            )
        })?;
        let clean_remote = remote_hash.trim_start_matches("0x").to_ascii_lowercase();
        if clean_remote != local_code_hash {
            bail!(
                "on-chain code commitment mismatch for `{canonical_addr}`:\n  \
                 on-chain:   0x{clean_remote}\n  \
                 reproduced: 0x{local_code_hash}\n\
                 Ensure compiler version (`forc {}`) and storage mode (`{}`) match deployment.",
                compiled.compiler_version,
                compiled.storage
            );
        }
    }

    // Build reproducible source file map strictly from validated project-contained closure.
    let mut files_map: BTreeMap<String, String> = BTreeMap::new();
    for file in &closure {
        let canon = fs::canonicalize(file)?;
        if !canon.starts_with(&canon_root) || !is_allowed_import_extension(&canon) {
            bail!(
                "refusing to upload out-of-project or non-source file `{}` to Fortscan",
                canon.display()
            );
        }
        let rel = canon
            .strip_prefix(&canon_root)
            .map_err(|_| eyre::eyre!("file `{}` escapes project root", canon.display()))?
            .to_string_lossy()
            .replace('\\', "/");
        files_map.insert(rel, fs::read_to_string(&canon)?);
    }
    let entry_file = source_rel.to_string_lossy().replace('\\', "/");
    if !files_map.contains_key(&entry_file) {
        files_map.insert(entry_file.clone(), fs::read_to_string(&canon_source)?);
    }

    let api_key = req
        .api_key
        .clone()
        .or_else(|| std::env::var("FORTSCAN_API_KEY").ok())
        .or_else(|| std::env::var("VERIFIER_API_KEY").ok())
        .ok_or_else(|| {
            eyre::eyre!(
                "missing Fortscan API key: pass `--verifier-api-key <fs_live_...>` or set `FORTSCAN_API_KEY`"
            )
        })?;

    let interfaces: Vec<String> = compiled
        .abi
        .interface_ids
        .iter()
        .map(|(k, _)| k.trim_start_matches('I').to_ascii_uppercase())
        .collect();

    let mut payload = json!({
        "chainId": chain_id,
        "address": canonical_addr,
        "forcVersion": format!("v{}", compiled.compiler_version.trim_start_matches('v')),
        "forcSha256": compiled.compiler_sha256,
        "storageTarget": compiled.storage,
        "entryFile": entry_file,
        "files": files_map,
        "interfaces": interfaces,
        "abi": compiled.abi.entries,
        "name": compiled.contract_name,
        "codeHash": local_code_hash,
        "codeSize": compiled.component_wasm.len(),
        "sourceHash": compiled.source_hash,
    });
    if compiled.component_wasm.len() <= 256 * 1024 {
        payload["compiledWasmBase64"] = json!(BASE64.encode(&compiled.component_wasm));
    }
    if let Some(ref layout) = compiled.storage_layout {
        let mut normalized = normalize_layout_for_fortscan(layout);
        if let Some(obj) = normalized.as_object_mut()
            && !obj
                .get("contract")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty())
        {
            obj.insert("contract".to_string(), json!(compiled.contract_name));
        }
        payload["layout"] = normalized;
    }
    if let Some(ref circuits) = compiled.circuits {
        payload["l2_circuits"] = circuits.clone();
    }
    if let Some(ref ia) = req.init_args_hex {
        payload["initArgsHex"] = json!(ia.trim_start_matches("0x"));
    }
    if let Some(dh) = req.deploy_height {
        payload["deployHeight"] = json!(dh);
    }
    if let Some(ref dtx) = req.deploy_tx {
        payload["deployTx"] = json!(dtx.trim_start_matches("0x"));
    }

    let base_str = fortscan_url.as_str().trim_end_matches('/');
    let verify_url = format!("{base_str}/api/v1/verify");
    // Disable redirects so API key credentials are never forwarded to a third-party host.
    let http = Client::builder()
        .timeout(Duration::from_secs(60))
        .redirect(RedirectPolicy::none())
        .build()?;
    let resp = http
        .post(&verify_url)
        .header("x-api-key", api_key.trim())
        .json(&payload)
        .send()
        .await
        .wrap_err_with(|| format!("failed to POST {verify_url}"))?;
    let status = resp.status();
    if status.is_redirection() {
        bail!("Fortscan verification refused HTTP redirect ({status}) to protect API key credentials");
    }
    let val: Value = resp.json().await.wrap_err("invalid JSON from Fortscan /api/v1/verify")?;
    if !status.is_success() || val.get("verified").and_then(|v| v.as_bool()) != Some(true) {
        bail!(
            "Fortscan verification failed (HTTP {status}): {}",
            val.get("error").and_then(|e| e.as_str()).unwrap_or("unknown error")
        );
    }

    let slug = fortscan_network_slug(chain_id);
    let explorer_url = format!("{base_str}/{slug}/contract/{canonical_addr}#code");
    Ok(FortscanVerifyResponse {
        verified: true,
        address: canonical_addr,
        chain_id,
        code_hash: compiled.artifact_hash,
        source_hash: compiled.source_hash,
        compiler_version: compiled.compiler_version,
        explorer_url,
        response: val,
    })
}

pub fn normalize_layout_for_fortscan(parsed: &Value) -> Value {
    if let Some(storage) = parsed.get("storage").and_then(|v| v.as_array()) {
        let fields: Vec<Value> = storage
            .iter()
            .map(|f| {
                let mut obj = json!({
                    "name": f["name"],
                    "type": f.get("ty").or_else(|| f.get("type")).cloned().unwrap_or(json!("uint256")),
                    "offset": f.get("offset").cloned().unwrap_or(json!(0)),
                });
                if let Some(slot_str) = f.get("slot").and_then(|v| match v {
                    Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                }) {
                    obj["slot"] = json!(slot_str);
                }
                obj
            })
            .collect();
        let mut out = json!({
            "version": parsed.get("format").and_then(|v| v.as_str()).unwrap_or("forlica-slots-v1"),
            "fields": fields,
        });
        if let Some(contract) = parsed
            .get("contract")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            out["contract"] = json!(contract);
        }
        out
    } else {
        parsed.clone()
    }
}

/// Checks whether a target path looks like a Forlica `.for` contract source.
pub fn is_forlica_target(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("for"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn foundry_010_rejects_plaintext_http_for_non_loopback_fortscan() {
        assert!(validate_fortscan_url("https://fortscan.grexie.com").is_ok());
        assert!(validate_fortscan_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_fortscan_url("http://localhost:8080").is_ok());
        assert!(validate_fortscan_url("http://[::1]:8080").is_ok());
        assert!(validate_fortscan_url("http://evil.example").is_err());
        assert!(validate_fortscan_url("http://fortscan.grexie.com").is_err());
        assert!(validate_fortscan_url("ftp://fortscan.grexie.com").is_err());
    }
}
