//! Fortitude RPC client & `fort` CLI wallet/deployment bridge.
//!
//! Used by `forge create --network fortitude`, `cast call`, `cast send`, `cast receipt`,
//! and `forge verify-contract --network fortitude`.

use crate::{
    MARANAIA_CHAIN_ID,
    abi::{ParsedSignature, decode_returns, encode_args, encode_call},
    address::FortAddress,
    compiler::{CompiledForlicaContract, resolve_fort_binary},
    resolve_rpc_url,
};
use eyre::{Context, Result, bail};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

/// HTTP client speaking the native Fortitude REST & JSON-RPC node API.
#[derive(Clone, Debug)]
pub struct FortitudeRpcClient {
    base_url: String,
    http: Client,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FortStatus {
    #[serde(default)]
    pub chain_id: u64,
    #[serde(default)]
    pub height: u64,
    #[serde(default)]
    pub finalized_height: u64,
    #[serde(default)]
    pub state_root: String,
    #[serde(default)]
    pub protocol_version: Option<u64>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub min_sdk_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FortCallResponse {
    pub output_hex: String,
    #[serde(default)]
    pub caller_tag_hex: String,
    #[serde(default)]
    pub height: u64,
    #[serde(default)]
    pub state_root: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FortCodeInfo {
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub has_code: bool,
    #[serde(default)]
    pub code_hash: Option<String>,
    #[serde(default)]
    pub code_size: Option<usize>,
    #[serde(default)]
    pub height: u64,
}

impl FortitudeRpcClient {
    pub fn new(rpc_url_or_alias: &str) -> Result<Self> {
        let resolved = resolve_rpc_url(rpc_url_or_alias);
        let http = Client::builder().timeout(Duration::from_secs(30)).build()?;
        Ok(Self { base_url: resolved.trim_end_matches('/').to_string(), http })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Fetches `/status` from the Fortitude RPC endpoint.
    pub async fn status(&self) -> Result<FortStatus> {
        let url = format!("{}/status", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .wrap_err_with(|| format!("failed to reach Fortitude RPC at {url}"))?;
        let status = resp.status();
        let body: Value = resp.json().await.wrap_err("invalid JSON from /status")?;
        if !status.is_success() {
            bail!("Fortitude RPC /status HTTP {status}: {body}");
        }
        Ok(serde_json::from_value(body)?)
    }

    /// Executes a read-only `POST /call` against a deployed Fortitude contract.
    pub async fn call_readonly(
        &self,
        to: &str,
        data: &[u8],
        caller_tag: Option<&str>,
        height: Option<u64>,
    ) -> Result<FortCallResponse> {
        let url = format!("{}/call", self.base_url);
        let mut body = json!({
            "to": to,
            "data_hex": hex::encode(data),
        });
        if let Some(tag) = caller_tag {
            body["caller_tag_hex"] = json!(tag.trim_start_matches("0x"));
        }
        if let Some(h) = height {
            body["height"] = json!(h);
        }
        let resp = self
            .http
            .post(&url)
            .json(&body)
            .send()
            .await
            .wrap_err_with(|| format!("failed to POST {url}"))?;
        let status = resp.status();
        let val: Value = resp.json().await.wrap_err("invalid JSON from /call")?;
        if !status.is_success() {
            let msg = val.get("error").and_then(|e| e.as_str()).unwrap_or("contract call failed");
            bail!("Fortitude RPC /call failed (HTTP {status}): {msg}");
        }
        Ok(serde_json::from_value(val)?)
    }

    /// Fetches on-chain code commitment metadata from `GET /code/<address>`.
    pub async fn get_code_info(&self, address: &str) -> Result<FortCodeInfo> {
        let url = format!("{}/code/{}", self.base_url, address.trim());
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .wrap_err_with(|| format!("failed to GET {url}"))?;
        let status = resp.status();
        let val: Value = resp.json().await.wrap_err("invalid JSON from /code")?;
        if !status.is_success() {
            bail!(
                "Fortitude RPC /code failed (HTTP {status}): {}",
                val.get("error").and_then(|e| e.as_str()).unwrap_or("unknown error")
            );
        }
        // Normalize both `code_hash` / `codeHash` and `has_code` / `code_len` shapes across node versions.
        let code_hash = val
            .get("code_hash")
            .or_else(|| val.get("codeHash"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let code_size = val
            .get("code_size")
            .or_else(|| val.get("codeSize"))
            .or_else(|| val.get("code_len"))
            .and_then(|v| v.as_u64())
            .map(|n| n as usize);
        let has_code = val
            .get("has_code")
            .or_else(|| val.get("hasCode"))
            .and_then(|v| v.as_bool())
            .unwrap_or_else(|| code_hash.is_some());
        Ok(FortCodeInfo {
            address: address.trim().to_string(),
            has_code,
            code_hash,
            code_size,
            height: val.get("height").and_then(|v| v.as_u64()).unwrap_or(0),
        })
    }

    /// Fetches a transaction receipt from `GET /receipt/<tx_hash>`.
    pub async fn get_receipt(&self, tx_hash: &str) -> Result<Value> {
        let clean = tx_hash.trim().trim_start_matches("0x").trim_start_matches("0X");
        let url = format!("{}/receipt/{clean}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .wrap_err_with(|| format!("failed to GET {url}"))?;
        let status = resp.status();
        let val: Value = resp.json().await.wrap_err("invalid JSON from /receipt")?;
        if !status.is_success() {
            bail!(
                "Fortitude RPC /receipt/{clean} failed (HTTP {status}): {}",
                val.get("error").and_then(|e| e.as_str()).unwrap_or("receipt not found")
            );
        }
        Ok(val)
    }

    /// Fetches a storage slot from `GET /storage/<address>/<slot_hex>`.
    pub async fn get_storage(&self, address: &str, slot_hex: &str) -> Result<Value> {
        let clean_slot = slot_hex.trim().trim_start_matches("0x");
        let url = format!("{}/storage/{}/{clean_slot}", self.base_url, address.trim());
        let resp = self.http.get(&url).send().await?;
        let status = resp.status();
        let val: Value = resp.json().await?;
        if !status.is_success() {
            bail!("Fortitude RPC /storage failed (HTTP {status}): {val}");
        }
        Ok(val)
    }
}

/// Executes a typed `cast call` against a Fortitude contract (`fort1...`), decoding return values
/// according to the supplied signature (e.g. `"totalSupply()(uint256)"`).
pub async fn cast_call_fortitude(
    rpc_url: &str,
    to: &str,
    sig_or_data: Option<&str>,
    args: &[String],
    caller_tag: Option<&str>,
    height: Option<u64>,
) -> Result<(Vec<u8>, Option<Vec<String>>)> {
    let client = FortitudeRpcClient::new(rpc_url)?;
    let (payload, return_types) = match sig_or_data {
        Some(raw) if raw.starts_with("0x") || raw.starts_with("0X") => {
            let bytes = hex::decode(raw.trim_start_matches("0x").trim_start_matches("0X"))
                .wrap_err("invalid hex calldata")?;
            (bytes, None)
        }
        Some(sig_str) => {
            let sig = ParsedSignature::parse(sig_str)?;
            let encoded = encode_call(&sig, args)?;
            let ret = if sig.outputs.is_empty() { None } else { Some(sig.outputs) };
            (encoded, ret)
        }
        None => (Vec::new(), None),
    };

    let resp = client.call_readonly(to, &payload, caller_tag, height).await?;
    let raw_out = hex::decode(resp.output_hex.trim_start_matches("0x"))
        .wrap_err("invalid output_hex from Fortitude RPC")?;
    let decoded = match return_types {
        Some(types) if !raw_out.is_empty() => Some(decode_returns(&types, &raw_out)?),
        _ => None,
    };
    Ok((raw_out, decoded))
}

/// Parameters for `forge create --network fortitude`.
#[derive(Debug, Clone)]
pub struct FortDeployRequest {
    pub project_root: PathBuf,
    pub rpc_url: String,
    pub wallet: Option<String>,
    pub contract: CompiledForlicaContract,
    pub constructor_args: Vec<String>,
    pub deploy_salt: Option<String>,
    pub gas_limit: Option<u64>,
    pub fee: Option<u64>,
    pub creator_init: bool,
    pub broadcast: bool,
    pub verify: bool,
    pub fortscan_url: Option<String>,
    pub fortscan_api_key: Option<String>,
}

/// Result returned by a Fortitude deployment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FortDeployResult {
    pub contract_name: String,
    pub deployed_to: Option<String>,
    pub tx_hash: Option<String>,
    pub code_hash: String,
    pub wasm_size: usize,
    pub init_calldata_hex: Option<String>,
    pub rpc_url: String,
    pub chain_id: u64,
    pub raw_output: String,
}

/// Resolves a wallet name (`deployer` -> `~/.fortitude/wallets/deployer.json` or `./deployer.json`)
/// or direct path.
pub fn resolve_wallet_path(project_root: &Path, wallet: &str) -> PathBuf {
    let direct = PathBuf::from(wallet);
    if direct.is_file() {
        return direct;
    }
    let rel = project_root.join(wallet);
    if rel.is_file() {
        return rel;
    }
    if let Some(home) = std::env::var_os("HOME") {
        let h = PathBuf::from(home);
        for candidate in [
            h.join(".fortitude/wallets").join(format!("{wallet}.json")),
            h.join(".fortitude/wallets").join(wallet),
            h.join(".fortitude").join(format!("{wallet}.json")),
        ] {
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    direct
}

/// Deploys a compiled Forlica contract to a Fortitude network (local Anvil devnet via HTTP `/deploy`,
/// or live Maranaia/Mainnet via the native `fort deploy` SDK/CLI).
pub async fn deploy_fortitude_contract(req: FortDeployRequest) -> Result<FortDeployResult> {
    let rpc_url = resolve_rpc_url(&req.rpc_url);
    let client = FortitudeRpcClient::new(&rpc_url)?;
    let status = client.status().await.ok();
    let chain_id = status.as_ref().map(|s| s.chain_id).filter(|&id| id != 0).unwrap_or(MARANAIA_CHAIN_ID);

    // Encode constructor / init calldata using FIP-4 if constructor params exist.
    let ctor_entry = req.contract.abi.entries.iter().find(|e| e.kind == "constructor");
    let init_calldata = if let Some(ctor) = ctor_entry {
        if !ctor.inputs.is_empty() || !req.constructor_args.is_empty() {
            let types: Vec<String> = ctor.inputs.iter().map(|p| p.ty.clone()).collect();
            let mut payload = vec![0u8, 0, 0, 0];
            payload.extend_from_slice(&encode_args(&types, &req.constructor_args)?);
            Some(payload)
        } else {
            None
        }
    } else if !req.constructor_args.is_empty() {
        bail!("constructor arguments supplied, but `{}` has no constructor", req.contract.contract_name);
    } else {
        None
    };

    let init_calldata_hex = init_calldata.as_ref().map(|b| format!("0x{}", hex::encode(b)));

    if !req.broadcast {
        return Ok(FortDeployResult {
            contract_name: req.contract.contract_name.clone(),
            deployed_to: None,
            tx_hash: None,
            code_hash: req.contract.artifact_hash.clone(),
            wasm_size: req.contract.component_wasm.len(),
            init_calldata_hex,
            rpc_url,
            chain_id,
            raw_output: "dry-run only (pass --broadcast to deploy on-chain)".to_string(),
        });
    }

    // Fast path for local `anvil --network fortitude` devnet exposing `POST /deploy`.
    if rpc_url.starts_with("http://127.0.0.1") || rpc_url.starts_with("http://localhost") {
        let local_url = format!("{}/deploy", rpc_url.trim_end_matches('/'));
        let mut body = json!({
            "wasm_hex": hex::encode(&req.contract.component_wasm),
            "creator_init": req.creator_init || init_calldata.is_some(),
        });
        if let Some(ref ic) = init_calldata {
            body["init_calldata_hex"] = json!(hex::encode(ic));
        }
        if let Some(ref salt) = req.deploy_salt {
            body["salt_hex"] = json!(salt.trim_start_matches("0x"));
        }
        if let Ok(resp) = Client::new().post(&local_url).json(&body).send().await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<Value>().await
        {
            return Ok(FortDeployResult {
                contract_name: req.contract.contract_name.clone(),
                deployed_to: val.get("address").and_then(|v| v.as_str()).map(ToOwned::to_owned),
                tx_hash: val.get("tx_hash").and_then(|v| v.as_str()).map(ToOwned::to_owned),
                code_hash: req.contract.artifact_hash.clone(),
                wasm_size: req.contract.component_wasm.len(),
                init_calldata_hex,
                rpc_url,
                chain_id,
                raw_output: serde_json::to_string_pretty(&val)?,
            });
        }
    }

    // Live network deployment via native `fort deploy` (post-quantum ML-DSA-65 + shielded STARK proofs).
    let fort = resolve_fort_binary(&req.project_root, None)?;
    let wallet_arg = req
        .wallet
        .as_deref()
        .or_else(|| std::env::var("FORT_WALLET").ok().as_deref().map(|_| ""))
        .map(str::to_owned)
        .or_else(|| std::env::var("FORT_WALLET").ok())
        .ok_or_else(|| {
            eyre::eyre!(
                "missing Fortitude wallet for broadcast: pass `--wallet <name|path>` or set `FORT_WALLET`"
            )
        })?;
    let wallet_path = resolve_wallet_path(&req.project_root, &wallet_arg);

    let tmp = tempfile::tempdir()?;
    let wasm_path = tmp.path().join(format!("{}.wasm", req.contract.contract_name));
    std::fs::write(&wasm_path, &req.contract.component_wasm)?;

    let mut cmd = Command::new(&fort);
    cmd.arg("deploy")
        .arg("--rpc")
        .arg(&rpc_url)
        .arg("--wallet")
        .arg(&wallet_path)
        .arg("--contract")
        .arg(&wasm_path);
    if req.creator_init || init_calldata.is_some() {
        cmd.arg("--creator-init");
    }
    if let Some(ref ic) = init_calldata {
        cmd.arg("--init-calldata").arg(hex::encode(ic));
    }
    if let Some(ref salt) = req.deploy_salt {
        cmd.arg("--deploy-salt").arg(salt.trim_start_matches("0x"));
    }
    if let Some(gas) = req.gas_limit {
        cmd.arg("--gas-limit").arg(gas.to_string());
    }
    if let Some(fee) = req.fee {
        cmd.arg("--fee").arg(fee.to_string());
    }
    if let Some(ref circuits) = req.contract.circuits {
        let circuits_path = tmp.path().join(format!("{}.circuits.json", req.contract.contract_name));
        std::fs::write(&circuits_path, serde_json::to_vec_pretty(circuits)?)?;
        cmd.arg("--circuits").arg(&circuits_path);
    }

    let out = cmd.output().wrap_err("failed to execute `fort deploy`")?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if !out.status.success() {
        bail!("`fort deploy` failed ({}):\n{}\n{}", out.status, stderr.trim(), stdout.trim());
    }

    let combined = format!("{stdout}\n{stderr}");
    let deployed_to = extract_fort1_address(&combined);
    let tx_hash = extract_tx_hash(&combined);

    Ok(FortDeployResult {
        contract_name: req.contract.contract_name.clone(),
        deployed_to,
        tx_hash,
        code_hash: req.contract.artifact_hash.clone(),
        wasm_size: req.contract.component_wasm.len(),
        init_calldata_hex,
        rpc_url,
        chain_id,
        raw_output: stdout,
    })
}

/// Sends a state-mutating shielded transaction to a Fortitude contract (`cast send`).
pub async fn cast_send_fortitude(
    project_root: &Path,
    rpc_url: &str,
    wallet: Option<&str>,
    to: &str,
    sig_or_data: Option<&str>,
    args: &[String],
    scoped: bool,
    gas_limit: Option<u64>,
) -> Result<String> {
    let resolved_rpc = resolve_rpc_url(rpc_url);
    let payload = match sig_or_data {
        Some(raw) if raw.starts_with("0x") || raw.starts_with("0X") => {
            hex::decode(raw.trim_start_matches("0x").trim_start_matches("0X"))?
        }
        Some(sig_str) => {
            let sig = ParsedSignature::parse(sig_str)?;
            encode_call(&sig, args)?
        }
        None => Vec::new(),
    };

    // Fast path for local `anvil --network fortitude` devnet exposing `POST /tx`.
    if resolved_rpc.starts_with("http://127.0.0.1") || resolved_rpc.starts_with("http://localhost") {
        let local_url = format!("{}/tx", resolved_rpc.trim_end_matches('/'));
        let body = json!({
            "to": to,
            "data_hex": hex::encode(&payload),
            "caller_tag_hex": wallet.unwrap_or(""),
        });
        if let Ok(resp) = Client::new().post(&local_url).json(&body).send().await
            && resp.status().is_success()
            && let Ok(val) = resp.json::<Value>().await
        {
            return Ok(serde_json::to_string_pretty(&val)?);
        }
    }

    let fort = resolve_fort_binary(project_root, None)?;
    let wallet_arg = wallet
        .map(ToOwned::to_owned)
        .or_else(|| std::env::var("FORT_WALLET").ok())
        .ok_or_else(|| {
            eyre::eyre!("missing Fortitude wallet: pass `--wallet <name|path>` or set `FORT_WALLET`")
        })?;
    let wallet_path = resolve_wallet_path(project_root, &wallet_arg);

    let mut cmd = Command::new(&fort);
    cmd.arg("call")
        .arg("--rpc")
        .arg(&resolved_rpc)
        .arg("--wallet")
        .arg(&wallet_path)
        .arg("--to")
        .arg(to)
        .arg("--data")
        .arg(hex::encode(&payload));
    if scoped {
        cmd.arg("--scoped");
    }
    if let Some(gas) = gas_limit {
        cmd.arg("--gas-limit").arg(gas.to_string());
    }
    let out = cmd.output().wrap_err("failed to execute `fort call`")?;
    if !out.status.success() {
        bail!(
            "`fort call` failed ({}):\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn extract_fort1_address(text: &str) -> Option<String> {
    for tok in text.split(|c: char| !(c.is_ascii_alphanumeric())) {
        if tok.starts_with("fort1") && FortAddress::is_fort_bech32(tok) {
            return Some(tok.to_string());
        }
    }
    None
}

fn extract_tx_hash(text: &str) -> Option<String> {
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("tx") || lower.contains("hash") {
            for tok in line.split(|c: char| !c.is_ascii_hexdigit() && c != 'x' && c != 'X') {
                let clean = tok.trim_start_matches("0x").trim_start_matches("0X");
                if clean.len() == 64 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Some(format!("0x{clean}"));
                }
            }
        }
    }
    None
}
