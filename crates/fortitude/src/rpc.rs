//! Fortitude RPC client & `fort` CLI wallet/deployment bridge.
//!
//! Used by `forge create --network fortitude`, `cast call`, `cast send`, `cast receipt`,
//! and `forge verify-contract --network fortitude`.

use crate::{
    MARANAIA_CHAIN_ID,
    abi::{ParsedSignature, decode_returns, encode_args, encode_call, encode_call_for_contract},
    address::{FortAddress, Tag40},
    compiler::{
        CompiledForlicaContract, resolve_fort_binary, scrub_fort_command_env,
        validate_contract_name, validate_storage_mode,
    },
    resolve_rpc_url,
};
use eyre::{Context, Result, bail};
use reqwest::{Client, redirect::Policy as RedirectPolicy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
use url::Url;

/// Canonical `FIP-100` (`fixed-fort-v1`) fee constants in atomic 10^-18 FORT units (`FOUNDRY-005`).
pub const FIP100_DEPLOY_BASE_FEE: u128 = 250_000_000_000;
pub const FIP100_DEPLOY_PER_BYTE_FEE: u128 = 1_000_000;
pub const FIP100_CALL_BASE_FEE: u128 = 100_000_000_000;
pub const FIP100_SIMPLE_CALL_FUEL: u64 = 100_000;
pub const FORT_CALL_DEFAULT_GAS_LIMIT: u64 = 2_000_000;
/// Default gas limit for the follow-up creator `init` transaction (`fort-cli` parity).
pub const DEFAULT_DEPLOY_INIT_GAS_LIMIT: u64 = 5_000_000;
/// Exact `FIP-100` base fee floor (`5_000_000_000_000` atomic units) for the follow-up creator
/// `init` transaction whenever `init_calldata.is_some()` (`FOUNDRY-003`).
pub const DEFAULT_DEPLOY_INIT_FEE: u128 = FIP100_CALL_BASE_FEE
    * (DEFAULT_DEPLOY_INIT_GAS_LIMIT as u128 / FIP100_SIMPLE_CALL_FUEL as u128);

/// Computes the exact `FIP-100` (`fixed-fort-v1`) minimum deploy fee
/// (`250B + 1M * effective_code_bytes`, adding 40 bytes for the `FORTDEP1` creator-init header
/// when `creator_init` is active).
#[inline]
pub fn fip100_min_deploy_fee(code_bytes: usize, creator_init: bool) -> u128 {
    let eff_bytes = code_bytes.saturating_add(if creator_init { 40 } else { 0 });
    FIP100_DEPLOY_BASE_FEE
        .saturating_add(FIP100_DEPLOY_PER_BYTE_FEE.saturating_mul(eff_bytes as u128))
}

/// Computes the minimum spendable shielded note balance required before broadcasting Step 1 of a
/// contract deployment (`FOUNDRY-003`): adds [`DEFAULT_DEPLOY_INIT_FEE`] whenever constructor
/// `init` calldata will be submitted in Step 2 so uninitialized contracts are never stranded.
#[inline]
pub fn fip100_required_deploy_note_balance(deploy_fee: u128, has_init_calldata: bool) -> u128 {
    if has_init_calldata {
        deploy_fee.saturating_add(DEFAULT_DEPLOY_INIT_FEE)
    } else {
        deploy_fee
    }
}

/// Computes the exact `FIP-100` (`fixed-fort-v1`) minimum contract-call fee
/// (`100B * max(fuel_limit, 100_000) / 100_000`).
#[inline]
pub fn fip100_min_call_fee(gas_limit: Option<u64>) -> u128 {
    let eff_gas = gas_limit
        .unwrap_or(FORT_CALL_DEFAULT_GAS_LIMIT)
        .max(FIP100_SIMPLE_CALL_FUEL);
    FIP100_CALL_BASE_FEE
        .saturating_mul(u128::from(eff_gas))
        .div_ceil(u128::from(FIP100_SIMPLE_CALL_FUEL))
}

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
    /// `true` when connected to a local `anvil --network fortitude` simulation devnet.
    #[serde(default)]
    pub simulation: bool,
    #[serde(default)]
    pub consensus_mode: Option<String>,
    #[serde(default)]
    pub finality_verified: Option<bool>,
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

/// Validates that an RPC URL uses `http://` or `https://`, contains no embedded credentials,
/// and cannot inject CLI flags.
pub fn validate_rpc_url(raw: &str) -> Result<String> {
    let resolved = resolve_rpc_url(raw);
    let url = Url::parse(&resolved)
        .wrap_err_with(|| format!("invalid Fortitude RPC URL `{resolved}`"))?;
    if !matches!(url.scheme(), "http" | "https") {
        bail!("unsupported Fortitude RPC URL scheme `{}`: expected http or https", url.scheme());
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("Fortitude RPC URL must not contain embedded userinfo credentials");
    }
    Ok(resolved.trim_end_matches('/').to_string())
}

/// Returns `true` iff `raw_url` targets a local loopback host (`localhost`, `127.0.0.0/8`, `::1`).
/// Used to restrict unauthenticated `simulation: true` Anvil fast-paths (`FOUNDRY-003`).
pub fn is_loopback_url(raw_url: &str) -> bool {
    let Ok(url) = Url::parse(raw_url.trim()) else {
        return false;
    };
    match url.host_str() {
        Some(h) if h.eq_ignore_ascii_case("localhost") => true,
        Some(h) => h
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback()),
        None => false,
    }
}

fn hardened_http_client(timeout_secs: u64) -> Result<Client> {
    Ok(Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(RedirectPolicy::none())
        .build()?)
}

/// Validates a 32-byte deploy salt hex string (64 hex chars, optional `0x` prefix).
pub fn validate_deploy_salt_hex(raw: &str) -> Result<String> {
    let clean = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());
    if clean.len() != 64 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("invalid `--deploy-salt`: expected exactly 64 hex characters (32 bytes)");
    }
    Ok(clean.to_ascii_lowercase())
}

fn sanitize_cli_path(path: &Path) -> String {
    let s = path.to_string_lossy();
    if s.starts_with('-') {
        format!("./{s}")
    } else {
        s.into_owned()
    }
}

impl FortitudeRpcClient {
    pub fn new(rpc_url_or_alias: &str) -> Result<Self> {
        let base_url = validate_rpc_url(rpc_url_or_alias)?;
        let http = hardened_http_client(30)?;
        Ok(Self { base_url, http })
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
        let target = FortAddress::parse_contract_address(to)?.to_bech32m();
        let url = format!("{}/call", self.base_url);
        let mut body = json!({
            "to": target,
            "data_hex": hex::encode(data),
        });
        if let Some(tag) = caller_tag {
            let trimmed = tag.trim();
            let raw_hex = if Tag40::is_tag40_base36(trimmed) {
                hex::encode(Tag40::parse_strict(trimmed)?.raw())
            } else {
                trimmed.trim_start_matches("0x").trim_start_matches("0X").to_string()
            };
            body["caller_tag_hex"] = json!(raw_hex);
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
        let target = FortAddress::parse_contract_address(address)?.to_bech32m();
        let url = format!("{}/code/{target}", self.base_url);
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
            address: target,
            has_code,
            code_hash,
            code_size,
            height: val.get("height").and_then(|v| v.as_u64()).unwrap_or(0),
        })
    }

    /// Fetches a transaction receipt from `GET /receipt/<tx_hash>`.
    pub async fn get_receipt(&self, tx_hash: &str) -> Result<Value> {
        let clean = tx_hash.trim().trim_start_matches("0x").trim_start_matches("0X");
        if clean.len() != 64 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("invalid transaction hash `{tx_hash}`: expected 64 hex characters");
        }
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
        let target = FortAddress::parse_contract_address(address)?.to_bech32m();
        let clean_slot = slot_hex.trim().trim_start_matches("0x").trim_start_matches("0X");
        if clean_slot.len() != 64 || !clean_slot.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("invalid storage slot `{slot_hex}`: expected 64 hex characters");
        }
        let url = format!("{}/storage/{target}/{clean_slot}", self.base_url);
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
    /// Optional explicit `--chain-id` override; when `None`, `/status` MUST succeed with a
    /// non-zero `chain_id` (fail-closed, never silently defaulting to Maranaia, `FOUNDRY-004`).
    pub chain_id: Option<u64>,
    pub wallet: Option<String>,
    pub leaf_index: Option<u64>,
    pub contract: CompiledForlicaContract,
    pub constructor_args: Vec<String>,
    pub deploy_salt: Option<String>,
    pub gas_limit: Option<u64>,
    pub fee: Option<u128>,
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

/// Resolves the Fortitude wallet selector from an explicit CLI option or the `FORT_WALLET`
/// environment variable.
pub fn resolve_wallet_arg(explicit: Option<&str>) -> Result<String> {
    if let Some(w) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(w.to_string());
    }
    if let Ok(env_w) = std::env::var("FORT_WALLET") {
        let trimmed = env_w.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    bail!(
        "missing Fortitude wallet for broadcast: pass `--wallet <name|path>` or set `FORT_WALLET`"
    )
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

/// Constructs validated CLI arguments for `fort scan` matching `fort-cli`'s exact clap parser,
/// always passing `--chain-id <chain_id>` and `--check-spent` so spent notes are excluded
/// (`FOUNDRY-002`).
pub fn build_fort_scan_args(
    wallet_path: &Path,
    rpc_url: &str,
    chain_id: u64,
) -> Result<Vec<String>> {
    let validated_rpc = validate_rpc_url(rpc_url)?;
    if chain_id == 0 {
        bail!("invalid chain_id `0` for `fort scan`");
    }
    Ok(vec![
        "scan".to_string(),
        "--wallet".to_string(),
        sanitize_cli_path(wallet_path),
        "--rpc".to_string(),
        validated_rpc,
        "--chain-id".to_string(),
        chain_id.to_string(),
        "--check-spent".to_string(),
    ])
}

/// Parses `fort scan --check-spent` output (structured JSON if emitted, or canonical
/// `leaf=<u64> value=<u128> cm=<hex> spent=<bool>` lines) and selects the largest **explicitly
/// unspent** (`spent=false`) note with value `>= min_value`.
///
/// Fails closed: notes marked `spent=true` or lacking an explicit `spent=false` indicator are
/// never selected (`FOUNDRY-002`).
pub fn parse_spendable_leaf_index(stdout: &str, min_value: u128) -> Option<u64> {
    let trimmed = stdout.trim();
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
    {
        let arr_opt = val
            .as_array()
            .or_else(|| val.get("notes").and_then(|v| v.as_array()));
        if let Some(notes) = arr_opt {
            let mut best: Option<(u64, u128)> = None;
            for note in notes {
                let Some(spent) = note.get("spent").and_then(|v| v.as_bool()) else {
                    continue;
                };
                if spent {
                    continue;
                }
                let leaf = note
                    .get("leaf_index")
                    .or_else(|| note.get("leaf"))
                    .and_then(|v| v.as_u64());
                let amount = note.get("value").and_then(|v| {
                    v.as_u64()
                        .map(u128::from)
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u128>().ok()))
                });
                if let (Some(leaf), Some(val)) = (leaf, amount)
                    && val >= min_value
                    && best.is_none_or(|(_, best_val)| val > best_val)
                {
                    best = Some((leaf, val));
                }
            }
            return best.map(|(leaf, _)| leaf);
        }
    }

    let mut best: Option<(u64, u128)> = None;
    for line in stdout.lines() {
        let mut leaf_opt = None;
        let mut val_opt = None;
        let mut spent_opt: Option<bool> = None;
        for tok in line.split_whitespace() {
            if let Some(v) = tok.strip_prefix("leaf=") {
                leaf_opt = v.parse::<u64>().ok();
            } else if let Some(v) = tok.strip_prefix("value=") {
                val_opt = v.parse::<u128>().ok();
            } else if let Some(v) = tok.strip_prefix("spent=") {
                spent_opt = match v.to_ascii_lowercase().as_str() {
                    "false" => Some(false),
                    "true" => Some(true),
                    _ => None,
                };
            }
        }
        if spent_opt != Some(false) {
            continue;
        }
        if let (Some(leaf), Some(val)) = (leaf_opt, val_opt)
            && val >= min_value
            && best.is_none_or(|(_, best_val)| val > best_val)
        {
            best = Some((leaf, val));
        }
    }
    best.map(|(leaf, _)| leaf)
}

/// Discovers an unspent spendable note `leaf_index` via
/// `fort scan --wallet <wallet> --rpc <rpc> --chain-id <chain_id> --check-spent` when
/// `--leaf-index` / `FORT_LEAF_INDEX` is not explicitly provided.
pub fn discover_spendable_leaf_index(
    fort_bin: &Path,
    wallet_path: &Path,
    rpc_url: &str,
    chain_id: u64,
    min_value: u128,
) -> Result<u64> {
    let argv = build_fort_scan_args(wallet_path, rpc_url, chain_id)?;
    let mut cmd = Command::new(fort_bin);
    scrub_fort_command_env(&mut cmd);
    let out = cmd
        .args(&argv)
        .output()
        .wrap_err("failed to invoke `fort scan` for automatic --leaf-index discovery")?;
    if !out.status.success() {
        bail!(
            "`fort scan` failed while discovering spendable note (--leaf-index): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_spendable_leaf_index(&stdout, min_value).ok_or_else(|| {
        eyre::eyre!(
            "no unspent shielded note with balance >= {min_value} base units found via \
             `fort scan --chain-id {chain_id} --check-spent`; fund wallet `{}` or pass \
             `--leaf-index <N>` explicitly",
            wallet_path.display()
        )
    })
}

/// Encodes constructor / `init` (`0x00000000`) calldata for a compiled Forlica contract.
/// Correctly initializes BOTH parameterized AND zero-argument constructors (`Grok FOUNDRY-002`).
pub fn encode_init_calldata(
    contract: &CompiledForlicaContract,
    constructor_args: &[String],
) -> Result<Option<Vec<u8>>> {
    let ctor_entry = contract.abi.entries.iter().find(|e| e.kind == "constructor");
    if let Some(ctor) = ctor_entry {
        let types: Vec<String> = ctor.inputs.iter().map(|p| p.ty.clone()).collect();
        let mut payload = vec![0u8, 0, 0, 0];
        payload.extend_from_slice(&encode_args(&types, constructor_args)?);
        Ok(Some(payload))
    } else if !constructor_args.is_empty() {
        bail!(
            "constructor arguments supplied, but `{}` has no constructor",
            contract.contract_name
        );
    } else {
        Ok(None)
    }
}

/// Constructs validated CLI arguments for `fort deploy` matching `fort-cli`'s exact clap parser.
/// Always passes constructor `init` calldata via a `0600` `--init-calldata-file` rather than
/// raw hex in `argv` (`FOUNDRY-005`).
#[allow(clippy::too_many_arguments)]
pub fn build_fort_deploy_args(
    rpc_url: &str,
    wallet_path: &Path,
    wasm_path: &Path,
    leaf_index: u64,
    chain_id: u64,
    storage: &str,
    creator_init: bool,
    init_calldata_file: Option<&Path>,
    deploy_salt: Option<&str>,
    gas_limit: Option<u64>,
    fee: Option<u128>,
    circuits_path: Option<&Path>,
) -> Result<Vec<String>> {
    let valid_rpc = validate_rpc_url(rpc_url)?;
    let valid_storage = validate_storage_mode(storage)?;
    let mut args = vec![
        "deploy".to_string(),
        "--rpc".to_string(),
        valid_rpc,
        "--wallet".to_string(),
        sanitize_cli_path(wallet_path),
        "--contract".to_string(),
        sanitize_cli_path(wasm_path),
        "--leaf-index".to_string(),
        leaf_index.to_string(),
        "--chain-id".to_string(),
        chain_id.to_string(),
        "--storage".to_string(),
        valid_storage.to_string(),
    ];
    if creator_init || init_calldata_file.is_some() {
        args.push("--creator-init".to_string());
    }
    if let Some(init_file) = init_calldata_file {
        args.push("--init-calldata-file".to_string());
        args.push(sanitize_cli_path(init_file));
    }
    if let Some(salt) = deploy_salt {
        let valid_salt = validate_deploy_salt_hex(salt)?;
        args.push("--deploy-salt".to_string());
        args.push(valid_salt);
    }
    if let Some(gas) = gas_limit {
        args.push("--gas-limit".to_string());
        args.push(gas.to_string());
    }
    if let Some(f) = fee {
        args.push("--fee".to_string());
        args.push(f.to_string());
    }
    if let Some(cp) = circuits_path {
        args.push("--circuits".to_string());
        args.push(sanitize_cli_path(cp));
    }
    Ok(args)
}

/// Constructs validated CLI arguments for `fort call` matching `fort-cli`'s exact clap parser.
/// Always passes calldata via `--payload-file` (0600 temp file) rather than CLI argv (`FOUNDRY-010`).
#[allow(clippy::too_many_arguments)]
pub fn build_fort_call_args(
    rpc_url: &str,
    wallet_path: &Path,
    contract_addr: &str,
    leaf_index: u64,
    payload_file: &Path,
    value: u128,
    scoped: bool,
    fee: Option<u128>,
    gas_limit: Option<u64>,
    chain_id: Option<u64>,
) -> Result<Vec<String>> {
    let valid_rpc = validate_rpc_url(rpc_url)?;
    let canonical_contract = FortAddress::parse_contract_address(contract_addr)?.to_bech32m();
    let mut args = vec![
        "call".to_string(),
        "--rpc".to_string(),
        valid_rpc,
        "--wallet".to_string(),
        sanitize_cli_path(wallet_path),
        "--contract".to_string(),
        canonical_contract,
        "--leaf-index".to_string(),
        leaf_index.to_string(),
        "--payload-file".to_string(),
        sanitize_cli_path(payload_file),
    ];
    if value > 0 {
        args.push("--value".to_string());
        args.push(value.to_string());
    }
    if scoped {
        args.push("--scoped".to_string());
    }
    if let Some(f) = fee {
        args.push("--fee".to_string());
        args.push(f.to_string());
    }
    if let Some(gas) = gas_limit {
        args.push("--gas-limit".to_string());
        args.push(gas.to_string());
    }
    if let Some(cid) = chain_id {
        args.push("--chain-id".to_string());
        args.push(cid.to_string());
    }
    Ok(args)
}

/// Writes sensitive calldata to a `0600` file on Unix so shielded payloads never appear in `ps`/argv.
fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)?;
        Ok(())
    }
}

/// Resolves the target `chain_id` fail-closed (`FOUNDRY-004`): uses `/status`'s non-zero
/// `chain_id` when available, otherwise requires an explicit non-zero `--chain-id` and refuses to
/// silently fall back to [`MARANAIA_CHAIN_ID`].
fn resolve_chain_id_fail_closed(
    status: &Result<FortStatus>,
    explicit_chain_id: Option<u64>,
    rpc_url: &str,
) -> Result<u64> {
    let explicit = explicit_chain_id.filter(|&id| id != 0);
    match status {
        Ok(st) if st.chain_id != 0 => Ok(st.chain_id),
        Ok(_) => explicit.ok_or_else(|| {
            eyre::eyre!(
                "Fortitude RPC `{rpc_url}/status` returned chain_id 0 and no `--chain-id` was \
                 specified; refusing to silently fall back to Maranaia ({MARANAIA_CHAIN_ID})"
            )
        }),
        Err(err) => explicit.ok_or_else(|| {
            eyre::eyre!(
                "failed to query `{rpc_url}/status` for chain_id ({err}) and no `--chain-id` was \
                 specified; refusing to silently fall back to Maranaia ({MARANAIA_CHAIN_ID})"
            )
        }),
    }
}

/// Deploys a compiled Forlica contract to a Fortitude network (local Anvil devnet via HTTP `/deploy`,
/// or live Maranaia/Mainnet via the native `fort deploy` SDK/CLI).
pub async fn deploy_fortitude_contract(req: FortDeployRequest) -> Result<FortDeployResult> {
    validate_contract_name(&req.contract.contract_name)?;
    let valid_storage = validate_storage_mode(&req.contract.storage)?;
    let rpc_url = validate_rpc_url(&req.rpc_url)?;
    let client = FortitudeRpcClient::new(&rpc_url)?;
    let status_res = client.status().await;
    let chain_id = resolve_chain_id_fail_closed(&status_res, req.chain_id, &rpc_url)?;
    let status = status_res.ok();

    let init_calldata = encode_init_calldata(&req.contract, &req.constructor_args)?;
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

    // Fast path ONLY for local loopback `anvil --network fortitude` simulation devnet
    // (`status.simulation == true` AND `is_loopback_url(&rpc_url)`, `FOUNDRY-003`).
    if status.as_ref().is_some_and(|s| s.simulation) {
        if !is_loopback_url(&rpc_url) {
            bail!(
                "refusing unauthenticated `simulation: true` deploy fast-path on non-loopback RPC \
                 `{rpc_url}` (potential RPC simulation spoofing)"
            );
        }
        let local_url = format!("{}/deploy", rpc_url.trim_end_matches('/'));
        let mut body = json!({
            "wasm_hex": hex::encode(&req.contract.component_wasm),
            "creator_init": req.creator_init || init_calldata.is_some(),
        });
        if let Some(ref ic) = init_calldata {
            body["init_calldata_hex"] = json!(hex::encode(ic));
        }
        if let Some(ref salt) = req.deploy_salt {
            body["salt_hex"] = json!(validate_deploy_salt_hex(salt)?);
        }
        let http = hardened_http_client(30)?;
        let resp = http.post(&local_url).json(&body).send().await?;
        let http_status = resp.status();
        let val: Value = resp.json().await?;
        if !http_status.is_success() {
            bail!(
                "local Anvil /deploy failed (HTTP {http_status}): {}",
                val.get("error").and_then(|e| e.as_str()).unwrap_or("unknown error")
            );
        }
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

    // Live network deployment via native `fort deploy` (post-quantum ML-DSA-65 + shielded STARK proofs).
    let fort = resolve_fort_binary(&req.project_root, None)?;
    let wallet_arg = resolve_wallet_arg(req.wallet.as_deref())?;
    let wallet_path = resolve_wallet_path(&req.project_root, &wallet_arg);

    let effective_creator_init = req.creator_init || init_calldata.is_some();
    let effective_fee = req.fee.unwrap_or_else(|| {
        fip100_min_deploy_fee(req.contract.component_wasm.len(), effective_creator_init)
    });
    // FOUNDRY-003: include `DEFAULT_DEPLOY_INIT_FEE` in pre-flight note selection whenever
    // constructor `init_calldata` is present so Step 1 is never broadcast if Step 2 would run dry.
    let required_note_balance =
        fip100_required_deploy_note_balance(effective_fee, init_calldata.is_some());
    let leaf_index = match req.leaf_index.or_else(|| {
        std::env::var("FORT_LEAF_INDEX").ok().and_then(|s| s.trim().parse::<u64>().ok())
    }) {
        Some(idx) => idx,
        None => discover_spendable_leaf_index(
            &fort,
            &wallet_path,
            &rpc_url,
            chain_id,
            required_note_balance,
        )?,
    };

    let tmp = tempfile::tempdir()?;
    let wasm_path = tmp.path().join(format!("{}.wasm", req.contract.contract_name));
    std::fs::write(&wasm_path, &req.contract.component_wasm)?;
    let init_calldata_file = if let Some(ref ic) = init_calldata {
        if ic.len() < 4 || ic[..4] != [0, 0, 0, 0] {
            bail!("init calldata must start with 4-byte FIP-4 init selector 0x00000000");
        }
        let p = tmp.path().join("init_calldata.bin");
        write_restricted_file(&p, ic)?;
        Some(p)
    } else {
        None
    };
    let circuits_path = if let Some(ref circuits) = req.contract.circuits {
        let p = tmp.path().join(format!("{}.circuits.json", req.contract.contract_name));
        std::fs::write(&p, serde_json::to_vec_pretty(circuits)?)?;
        Some(p)
    } else {
        None
    };

    let argv = build_fort_deploy_args(
        &rpc_url,
        &wallet_path,
        &wasm_path,
        leaf_index,
        chain_id,
        valid_storage,
        req.creator_init,
        init_calldata_file.as_deref(),
        req.deploy_salt.as_deref(),
        req.gas_limit,
        Some(effective_fee),
        circuits_path.as_deref(),
    )?;

    let mut cmd = Command::new(&fort);
    scrub_fort_command_env(&mut cmd);
    let out = cmd.args(&argv).output().wrap_err("failed to execute `fort deploy`")?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if !out.status.success() {
        bail!("`fort deploy` failed ({}):\n{}\n{}", out.status, stderr.trim(), stdout.trim());
    }

    let deployed_to = extract_fort1_address(&stdout).or_else(|| extract_fort1_address(&stderr));
    let tx_hash = extract_tx_hash(&stdout).or_else(|| extract_tx_hash(&stderr));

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
#[allow(clippy::too_many_arguments)]
pub async fn cast_send_fortitude(
    project_root: &Path,
    rpc_url: &str,
    chain_id: Option<u64>,
    wallet: Option<&str>,
    leaf_index: Option<u64>,
    to: &str,
    sig_or_data: Option<&str>,
    args: &[String],
    scoped: bool,
    gas_limit: Option<u64>,
) -> Result<String> {
    let resolved_rpc = validate_rpc_url(rpc_url)?;
    let target_addr = FortAddress::parse_contract_address(to)?;
    let canonical_to = target_addr.to_bech32m();
    let client = FortitudeRpcClient::new(&resolved_rpc)?;
    let status_res = client.status().await;

    let known_chain_id = status_res
        .as_ref()
        .ok()
        .map(|s| s.chain_id)
        .filter(|&id| id != 0)
        .or_else(|| chain_id.filter(|&id| id != 0));

    let payload = match sig_or_data {
        Some(raw) if raw.starts_with("0x") || raw.starts_with("0X") => {
            hex::decode(raw.trim_start_matches("0x").trim_start_matches("0X"))?
        }
        Some(sig_str) => {
            let sig = ParsedSignature::parse(sig_str)?;
            if let Some(cid) = known_chain_id {
                encode_call_for_contract(&sig, args, cid, target_addr)?
            } else {
                encode_call(&sig, args)?
            }
        }
        None => Vec::new(),
    };

    // Fast path ONLY for local loopback `anvil --network fortitude` simulation devnet
    // (`status.simulation == true` AND `is_loopback_url(&resolved_rpc)`, `FOUNDRY-003`).
    if status_res.as_ref().is_ok_and(|s| s.simulation) {
        if !is_loopback_url(&resolved_rpc) {
            bail!(
                "refusing unauthenticated `simulation: true` tx fast-path on non-loopback RPC \
                 `{resolved_rpc}` (potential RPC simulation spoofing)"
            );
        }
        let local_url = format!("{}/tx", resolved_rpc.trim_end_matches('/'));
        let mut body = json!({
            "to": canonical_to,
            "data_hex": hex::encode(&payload),
        });
        // Never transmit raw `--wallet` filesystem paths; only forward explicit `fort1`/`0x` addresses.
        if let Some(caller_addr) = wallet.and_then(|w| FortAddress::parse_contract_address(w).ok()) {
            body["caller_tag_hex"] = json!(caller_addr.to_bech32m());
        }
        let http = hardened_http_client(30)?;
        let resp = http.post(&local_url).json(&body).send().await?;
        let http_status = resp.status();
        let val: Value = resp.json().await?;
        if !http_status.is_success() {
            bail!(
                "local Anvil /tx failed (HTTP {http_status}): {}",
                val.get("error").and_then(|e| e.as_str()).unwrap_or("unknown error")
            );
        }
        return Ok(serde_json::to_string_pretty(&val)?);
    }

    let fort = resolve_fort_binary(project_root, None)?;
    let wallet_arg = resolve_wallet_arg(wallet)?;
    let wallet_path = resolve_wallet_path(project_root, &wallet_arg);
    let chain_id = resolve_chain_id_fail_closed(&status_res, chain_id, &resolved_rpc)?;

    let effective_fee = fip100_min_call_fee(gas_limit);
    let resolved_leaf = match leaf_index.or_else(|| {
        std::env::var("FORT_LEAF_INDEX").ok().and_then(|s| s.trim().parse::<u64>().ok())
    }) {
        Some(idx) => idx,
        None => {
            discover_spendable_leaf_index(&fort, &wallet_path, &resolved_rpc, chain_id, effective_fee)?
        }
    };

    let tmp = tempfile::tempdir()?;
    let payload_file = tmp.path().join("calldata.bin");
    write_restricted_file(&payload_file, &payload)?;

    let argv = build_fort_call_args(
        &resolved_rpc,
        &wallet_path,
        &canonical_to,
        resolved_leaf,
        &payload_file,
        0,
        scoped,
        Some(effective_fee),
        gas_limit,
        Some(chain_id),
    )?;

    let mut cmd = Command::new(&fort);
    scrub_fort_command_env(&mut cmd);
    let out = cmd.args(&argv).output().wrap_err("failed to execute `fort call`")?;
    if !out.status.success() {
        bail!(
            "`fort call` failed ({}):\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Returns `true` iff `s` is an exact canonical 63-character lowercase Bech32m Fortitude
/// address (`fort1[a-z0-9]{58}`) with a valid checksum and 32-byte payload.
pub fn is_strict_fort1_address(s: &str) -> bool {
    s.len() == 63
        && s.starts_with("fort1")
        && s[5..].bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && FortAddress::from_bech32m(s).is_ok()
}

/// Validates an exact 32-byte (64-hex-char, optional `0x` prefix) transaction hash.
pub fn parse_strict_tx_hash(s: &str) -> Option<String> {
    let trimmed = s.trim().trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';' | ')' | '('));
    let clean = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(format!("0x{}", clean.to_ascii_lowercase()))
    } else {
        None
    }
}

fn extract_embedded_json_objects(text: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let mut stream = serde_json::Deserializer::from_str(&text[i..]).into_iter::<Value>();
            if let Some(Ok(val)) = stream.next() {
                if val.is_object() {
                    out.push(val);
                }
                i += stream.byte_offset().max(1);
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Extracts a validated canonical `fort1[a-z0-9]{58}` contract address from `fort deploy` output,
/// preferring structured JSON fields (`deployed_contract`, `contract_address`, `address`) and
/// explicit labeled lines (`Contract address: ...`) over loose scraping (`FOUNDRY-002`).
pub fn extract_fort1_address(text: &str) -> Option<String> {
    for obj in extract_embedded_json_objects(text) {
        for key in ["deployed_contract", "contract_address", "address"] {
            if let Some(s) = obj.get(key).and_then(|v| v.as_str()).map(str::trim)
                && is_strict_fort1_address(s)
            {
                return Some(s.to_string());
            }
        }
    }

    for line in text.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        for prefix in ["contract address:", "deployed_contract:", "deployed to:", "contract:"] {
            if lower.starts_with(prefix) {
                let rest = trimmed[prefix.len()..].trim();
                if let Some(tok) = rest.split_whitespace().next() {
                    let clean = tok.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';'));
                    if is_strict_fort1_address(clean) {
                        return Some(clean.to_string());
                    }
                }
            }
        }
    }

    for tok in text.split_whitespace() {
        if tok.contains("://") {
            continue;
        }
        let clean = tok.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']'));
        if is_strict_fort1_address(clean) {
            return Some(clean.to_string());
        }
    }
    None
}

/// Extracts a validated 64-hex transaction hash from `fort deploy` output, strictly checking
/// structured JSON fields (`tx_hash`, `txHash`, `transaction_hash`, `transactionHash`) and
/// explicit labeled lines — never scraping unrelated 64-hex fields such as `code_hash`
/// (`FOUNDRY-002`).
pub fn extract_tx_hash(text: &str) -> Option<String> {
    for obj in extract_embedded_json_objects(text) {
        for key in ["tx_hash", "txHash", "transaction_hash", "transactionHash"] {
            if let Some(s) = obj.get(key).and_then(|v| v.as_str())
                && let Some(hash) = parse_strict_tx_hash(s)
            {
                return Some(hash);
            }
        }
    }

    for line in text.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        for prefix in [
            "tx_hash:",
            "tx hash:",
            "transaction_hash:",
            "transaction hash:",
            "tx:",
            "waiting for deploy tx ",
        ] {
            if lower.starts_with(prefix) {
                let rest = trimmed[prefix.len()..].trim();
                if let Some(tok) = rest.split_whitespace().next()
                    && let Some(hash) = parse_strict_tx_hash(tok)
                {
                    return Some(hash);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::{ForcAbi, ForcAbiEntry};
    use std::collections::BTreeMap;

    #[test]
    fn foundry_007_fort_deploy_and_call_argv_match_fort_cli() {
        let contract_addr = FortAddress([0x55u8; 32]).to_bech32m();
        let deploy_args = build_fort_deploy_args(
            "https://rpc.testnet-maranaia.fortitude.grexie.com",
            Path::new("/tmp/wallet.json"),
            Path::new("/tmp/Counter.wasm"),
            7,
            4314,
            "slots",
            true,
            Some(Path::new("/tmp/init_calldata.bin")),
            Some(&"11".repeat(32)),
            Some(5_000_000),
            Some(300_000_000_000),
            None,
        )
        .unwrap();
        assert_eq!(deploy_args[0], "deploy");
        assert!(deploy_args.windows(2).any(|w| w == ["--leaf-index", "7"]));
        assert!(deploy_args.windows(2).any(|w| w == ["--storage", "slots"]));
        assert!(deploy_args.contains(&"--creator-init".to_string()));
        assert!(deploy_args.windows(2).any(|w| w == ["--init-calldata-file", "/tmp/init_calldata.bin"]));
        assert!(!deploy_args.contains(&"--init-calldata".to_string()));

        let call_args = build_fort_call_args(
            "https://rpc.testnet-maranaia.fortitude.grexie.com",
            Path::new("/tmp/deployer.json"),
            &contract_addr,
            7,
            Path::new("/tmp/calldata.bin"),
            0,
            true,
            None,
            Some(2_000_000),
            Some(4314),
        )
        .unwrap();
        assert_eq!(call_args[0], "call");
        assert!(call_args.windows(2).any(|w| w == ["--contract", &contract_addr]));
        assert!(call_args.windows(2).any(|w| w == ["--leaf-index", "7"]));
        assert!(call_args.windows(2).any(|w| w == ["--payload-file", "/tmp/calldata.bin"]));
        assert!(!call_args.contains(&"--to".to_string()));
        assert!(!call_args.contains(&"--data".to_string()));
        assert!(!call_args.contains(&"--payload-hex".to_string()));
    }

    #[test]
    fn grok_foundry_002_zero_arg_constructor_produces_init_selector() {
        let compiled = CompiledForlicaContract {
            source: PathBuf::from("src/ZeroCtor.for"),
            contract_name: "ZeroCtor".to_string(),
            compiler_version: "0.8.4".to_string(),
            compiler_sha256: "00".repeat(32),
            target: "wasm32-wasip2".to_string(),
            storage: "slots".to_string(),
            source_hash: "0x00".to_string(),
            artifact_hash: "0x00".to_string(),
            component_wasm: vec![],
            solid_bytes: None,
            abi: ForcAbi {
                contract: "ZeroCtor".to_string(),
                compiler: "forc".to_string(),
                entries: vec![ForcAbiEntry {
                    kind: "constructor".to_string(),
                    name: "init".to_string(),
                    signature: "init()".to_string(),
                    selector: "0x00000000".to_string(),
                    inputs: vec![],
                    outputs: vec![],
                    mutability: "mutable".to_string(),
                    shielded: false,
                }],
                interface_ids: vec![],
            },
            fip4_selectors: BTreeMap::new(),
            storage_layout: None,
            circuits: None,
            is_test: false,
        };
        let init = encode_init_calldata(&compiled, &[]).unwrap();
        assert_eq!(init, Some(vec![0, 0, 0, 0]));
    }

    #[test]
    fn foundry_004_rejects_flag_injection_in_rpc_and_salt() {
        assert!(validate_rpc_url("--evil-flag").is_err());
        assert!(validate_deploy_salt_hex("--verify").is_err());
        assert!(validate_deploy_salt_hex("1234").is_err());
        assert!(validate_deploy_salt_hex(&format!("0x{}", "ab".repeat(32))).is_ok());
    }
}
