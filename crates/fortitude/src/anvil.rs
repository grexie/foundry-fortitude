//! Anvil-compatible local Fortitude network (`anvil --network fortitude`).
//!
//! Serves the native Fortitude REST & JSON-RPC surface (`/healthz`, `/status`, `/call`, `/deploy`,
//! `/tx`, `/code/:address`, `/receipt/:hash`, `/storage/:address/:slot`, `/nullifier/:hex`, and
//! `POST /` / `POST /rpc` JSON-RPC including `fort_call`, `fort_chainId`, `fort_blockNumber`,
//! `fort_advanceEpoch`, `fort_dealShielded`, `fort_stateRoot`) backed by [`FortitudeVm`].
//!
//! **Simulation notice:** Anvil simulates instant local block progression without BFT quorum
//! certificates (`simulation: true` in `/status`). Settlement- and finality-dependent tests must
//! run against an isolated `fort node` validator cluster.

use crate::{
    MARANAIA_CHAIN_ID,
    address::FortAddress,
    cheatcodes::{BLOCKS_PER_EPOCH, MS_PER_BLOCK},
    crypto::MAX_DELEGATE_PAYLOAD_BYTES,
    vm::{CallFrame, DEFAULT_TEST_FUEL, ExecOutcome, FortitudeVm, WorldState},
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path as AxumPath, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use eyre::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha3::{Digest, Sha3_256};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};

/// Unified Protocol & Release identity for Anvil banner and `/status` (`Codex FOUNDRY-01`).
pub const ANVIL_PROTOCOL_VERSION: u32 = 18;
pub const ANVIL_VERSION: &str = "0.9.5";
pub const ANVIL_MIN_SDK_VERSION: &str = "0.9.5";

/// Base units per 1 FORT (`10^18`, matching Fortitude's 18-decimal native currency).
pub const FORT_BASE_UNITS_PER_FORT: u128 = 1_000_000_000_000_000_000;

/// Mainnet consensus contract deployment bytecode size limit (128 KiB on Protocol V18).
pub const MAX_DEPLOY_CODE_BYTES: usize = 131_072;

/// Hard cap on HTTP request body size for local Anvil endpoints (2 MiB).
pub const MAX_ANVIL_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Maximum epochs allowed in a single `fort_advanceEpoch` RPC call.
const MAX_ADVANCE_EPOCH_DELTA: u64 = 100_000;

/// Maximum receipts retained in memory by local Anvil devnet.
const MAX_RETAINED_RECEIPTS: usize = 10_000;

/// Startup options for `anvil --network fortitude`.
#[derive(Debug, Clone)]
pub struct FortAnvilConfig {
    pub host: IpAddr,
    pub port: u16,
    pub chain_id: u64,
    pub accounts: u64,
    pub balance: u64,
    pub silent: bool,
}

impl Default for FortAnvilConfig {
    fn default() -> Self {
        Self {
            host: IpAddr::from([127, 0, 0, 1]),
            port: 8545,
            chain_id: MARANAIA_CHAIN_ID,
            accounts: 10,
            balance: 10_000,
            silent: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalReceipt {
    pub tx_hash: String,
    pub status: String,
    pub block_height: u64,
    pub fuel_used: u64,
    pub deployed_contract: Option<String>,
    pub output_hex: Option<String>,
    pub revert_reason: Option<String>,
    pub events: Vec<Value>,
}

#[derive(Clone)]
struct DevnetState {
    chain_id: u64,
    vm: FortitudeVm,
    world: Arc<Mutex<WorldState>>,
    receipts: Arc<Mutex<BTreeMap<String, LocalReceipt>>>,
    dev_accounts: Vec<FortAddress>,
}

/// Derives deterministic local devnet `fort1...` accounts matching Anvil ergonomics.
pub fn derive_dev_accounts(count: u64) -> Vec<FortAddress> {
    let clamped = count.clamp(1, 1_000);
    (0..clamped)
        .map(|i| {
            let mut h = Sha3_256::new();
            h.update(b"FOUNDRY_FORTITUDE_ANVIL_ACCOUNT_V1");
            h.update(i.to_le_bytes());
            FortAddress(h.finalize().into())
        })
        .collect()
}

/// Builds the Axum router and initialized [`WorldState`] for `anvil --network fortitude`.
pub fn build_fortitude_anvil_router(
    cfg: &FortAnvilConfig,
) -> Result<(Router, Arc<Mutex<WorldState>>, Vec<FortAddress>)> {
    let vm = FortitudeVm::new()?;
    let mut world = WorldState::new();
    world.chain_id = cfg.chain_id;
    world.genesis_hash = crate::default_genesis_hash(cfg.chain_id);
    let dev_accounts = derive_dev_accounts(cfg.accounts.max(1));
    let initial_base_units = (cfg.balance as u128).saturating_mul(FORT_BASE_UNITS_PER_FORT);
    for acct in &dev_accounts {
        world.cheatcodes.shielded_balances.insert(acct.0, initial_base_units);
    }

    let world_arc = Arc::new(Mutex::new(world));
    let state = DevnetState {
        chain_id: cfg.chain_id,
        vm,
        world: world_arc.clone(),
        receipts: Arc::new(Mutex::new(BTreeMap::new())),
        dev_accounts: dev_accounts.clone(),
    };

    let app = Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/status", get(handle_status))
        .route("/call", post(handle_call))
        .route("/deploy", post(handle_deploy))
        .route("/tx", post(handle_tx))
        .route("/code/{address}", get(handle_code))
        .route("/receipt/{tx_hash}", get(handle_receipt))
        .route("/storage/{address}/{slot}", get(handle_storage))
        .route("/nullifier/{hash}", get(handle_nullifier))
        .route("/deferred", get(handle_deferred))
        .route("/", post(handle_json_rpc))
        .route("/rpc", post(handle_json_rpc))
        .layer(DefaultBodyLimit::max(MAX_ANVIL_BODY_BYTES))
        .with_state(state);

    Ok((app, world_arc, dev_accounts))
}

/// Formats the startup banner lines using the shared [`ANVIL_PROTOCOL_VERSION`] and
/// [`ANVIL_VERSION`] capability declaration (`Codex FOUNDRY-01`).
pub fn anvil_banner_lines(
    cfg: &FortAnvilConfig,
    dev_accounts: &[FortAddress],
    bound: SocketAddr,
) -> Vec<String> {
    let mut lines = vec![
        String::new(),
        "                             _   _".to_string(),
        "                            (_) | |".to_string(),
        "      __ _   _ __   __   __  _  | |  (Fortitude WASI Preview 2)".to_string(),
        "     / _` | | '_ \\  \\ \\ / / | | | |".to_string(),
        "    | (_| | | | | |  \\ V /  | | | |".to_string(),
        "     \\__,_| |_| |_|   \\_/   |_| |_|".to_string(),
        String::new(),
        format!("    Version:    v{}", ANVIL_VERSION),
        format!("    Chain ID:   {} (Fortitude Local Simulation Devnet)", cfg.chain_id),
        format!(
            "    Protocol:   V{} (WASI Preview 2 / FIP-4 tag40 / FIP-114 / FIP-115 / FIP-117 Deferred / FIP-118 ML-KEM-1024)",
            ANVIL_PROTOCOL_VERSION
        ),
        "    Mode:       simulation=true (instant local progress; no BFT quorum certificates)".to_string(),
        format!("    Available Shielded Dev Accounts ({} FORT each):", cfg.balance),
    ];
    for (i, a) in dev_accounts.iter().enumerate() {
        lines.push(format!("    ({i}) {} (tag32: {})", a.to_bech32m(), a.to_hex_prefixed()));
    }
    lines.push(format!("\nListening on http://{bound}"));
    lines
}

/// Builds the canonical `/status` JSON payload using the shared [`ANVIL_PROTOCOL_VERSION`] and
/// [`ANVIL_VERSION`] capability declaration (`Codex FOUNDRY-01`).
pub fn anvil_status_json(chain_id: u64, w: &WorldState) -> Value {
    let root = hex::encode(w.compute_state_root());
    json!({
        "network": "fortitude",
        "chain_id": chain_id,
        "genesis_hash": hex::encode(w.genesis_hash),
        "simulation": true,
        "consensus_mode": "local_simulation",
        "finality_verified": false,
        "simulation_notice": "Local Anvil devnet simulates instant progress without BFT quorum certificates; use an isolated `fort node` cluster for finality/settlement tests.",
        "height": w.cheatcodes.block_height,
        "finalized_height": w.cheatcodes.block_height,
        "epoch": w.cheatcodes.epoch,
        "timestamp_ms": w.cheatcodes.block_timestamp_ms,
        "state_root": root,
        "protocol_version": ANVIL_PROTOCOL_VERSION,
        "version": ANVIL_VERSION,
        "min_sdk_version": ANVIL_MIN_SDK_VERSION,
        "shielded_digest_version": 4,
        "pending_deferred": w.deferred_executions.len(),
    })
}

/// Runs the local Fortitude Anvil server until Ctrl-C / shutdown signal.
pub async fn run_fortitude_anvil(cfg: FortAnvilConfig) -> Result<()> {
    let (app, _world, dev_accounts) = build_fortitude_anvil_router(&cfg)?;

    let addr = SocketAddr::new(cfg.host, cfg.port);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;

    if !cfg.silent {
        for line in anvil_banner_lines(&cfg, &dev_accounts, bound) {
            println!("{line}");
        }
    }

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

async fn handle_healthz() -> impl IntoResponse {
    Json(json!({ "status": "ok", "network": "fortitude", "version": ANVIL_VERSION, "simulation": true }))
}

async fn handle_status(State(st): State<DevnetState>) -> impl IntoResponse {
    let w = st.world.lock().unwrap();
    Json(anvil_status_json(st.chain_id, &w))
}

async fn handle_call(State(st): State<DevnetState>, Json(v): Json<Value>) -> impl IntoResponse {
    let Some(to_s) = v.get("to").and_then(|x| x.as_str()) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "missing `to` address" })));
    };
    let Ok(to) = FortAddress::parse_contract_address(to_s) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid `to` address" })));
    };
    let data_hex = v.get("data_hex").or_else(|| v.get("data")).and_then(|x| x.as_str()).unwrap_or("");
    let Ok(payload) = hex::decode(data_hex.trim_start_matches("0x")) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid `data_hex`" })));
    };
    if payload.len() > MAX_DELEGATE_PAYLOAD_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({ "error": format!("calldata exceeds {MAX_DELEGATE_PAYLOAD_BYTES} bytes") })),
        );
    }
    let caller_tag = match v
        .get("caller_tag_hex")
        .or_else(|| v.get("caller_tag"))
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => {
            if crate::address::Tag40::is_tag40_base36(s) {
                match crate::address::Tag40::parse_strict(s) {
                    Ok(t) => t.raw(),
                    Err(_) => {
                        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid `caller_tag_hex`" })));
                    }
                }
            } else {
                match FortAddress::parse_contract_address(s) {
                    Ok(a) => a.0,
                    Err(_) => {
                        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid `caller_tag_hex`" })));
                    }
                }
            }
        }
        None => [0u8; 32],
    };

    // Execute read-only against a cloned snapshot so `/call` never mutates devnet state.
    let snapshot = Arc::new(Mutex::new(st.world.lock().unwrap().clone()));
    let res = st
        .vm
        .execute_call(
            snapshot,
            CallFrame {
                contract_address: to.0,
                caller_tag,
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            payload,
            DEFAULT_TEST_FUEL,
        )
        .await;

    let (height, state_root) = {
        let w = st.world.lock().unwrap();
        (w.cheatcodes.block_height, hex::encode(w.compute_state_root()))
    };
    match res {
        Ok(ExecOutcome::Success { output, .. }) => (
            StatusCode::OK,
            Json(json!({
                "output_hex": hex::encode(output),
                "caller_tag_hex": hex::encode(caller_tag),
                "height": height,
                "state_root": state_root,
                "simulation": true,
            })),
        ),
        Ok(ExecOutcome::Reverted { reason, .. }) => {
            (StatusCode::BAD_REQUEST, Json(json!({ "error": reason })))
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))),
    }
}

async fn handle_deploy(State(st): State<DevnetState>, Json(v): Json<Value>) -> impl IntoResponse {
    let Some(wasm_hex) = v.get("wasm_hex").and_then(|x| x.as_str()) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "missing `wasm_hex`" })));
    };
    let clean_hex = wasm_hex.trim().trim_start_matches("0x").trim_start_matches("0X");
    if clean_hex.len() > MAX_DEPLOY_CODE_BYTES * 2 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "contract bytecode exceeds consensus limit of {MAX_DEPLOY_CODE_BYTES} bytes"
                )
            })),
        );
    }
    let Ok(wasm) = hex::decode(clean_hex) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid `wasm_hex`" })));
    };
    if wasm.len() > MAX_DEPLOY_CODE_BYTES {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!(
                    "contract bytecode ({} bytes) exceeds consensus limit of {MAX_DEPLOY_CODE_BYTES} bytes",
                    wasm.len()
                )
            })),
        );
    }
    let creator = match v
        .get("caller_tag_hex")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => match FortAddress::parse_contract_address(s) {
            Ok(a) => a.0,
            Err(_) => {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid `caller_tag_hex`" })));
            }
        },
        None => st.dev_accounts[0].0,
    };

    let explicit_salt = match v
        .get("salt_hex")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => {
            let clean = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
            let Ok(bytes) = hex::decode(clean) else {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid `salt_hex`" })));
            };
            let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) else {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": "`salt_hex` must be exactly 32 bytes" })));
            };
            Some(arr)
        }
        None => None,
    };

    let init_payload = match v
        .get("init_calldata_hex")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => {
            let clean = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
            let Ok(bytes) = hex::decode(clean) else {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid `init_calldata_hex`" })));
            };
            if bytes.len() > MAX_DELEGATE_PAYLOAD_BYTES {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": format!("init_calldata exceeds {MAX_DELEGATE_PAYLOAD_BYTES} bytes") })),
                );
            }
            if bytes.len() < 4 || bytes[..4] != crate::crypto::INIT_SELECTOR {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "init_calldata must start with 4-byte FIP-4 init selector 0x00000000" })),
                );
            }
            Some(bytes)
        }
        None => None,
    };
    let creator_init = v.get("creator_init").and_then(|x| x.as_bool()).unwrap_or(false);

    // Advance block and run Phase 0 deferred executions before deploying, then snapshot so init
    // revert rolls back deployed bytecode & state atomically (FOUNDRY-004, FOUNDRY-007).
    let height = {
        let mut w = st.world.lock().unwrap();
        w.cheatcodes.block_height += 1;
        w.cheatcodes.block_timestamp_ms += MS_PER_BLOCK;
        w.cheatcodes.block_height
    };
    let _ = st.vm.process_due_deferred(st.world.clone()).await;

    let pre_deploy_snap = st.world.lock().unwrap().clone();
    let salt = explicit_salt.unwrap_or_else(|| {
        let mut w = st.world.lock().unwrap();
        w.deploy_nonce += 1;
        let mut s = [0u8; 32];
        s[..8].copy_from_slice(&w.deploy_nonce.to_le_bytes());
        s
    });

    match st
        .vm
        .deploy_contract_with_creator_init(
            st.world.clone(),
            creator,
            salt,
            wasm,
            init_payload,
            creator_init,
            DEFAULT_TEST_FUEL,
        )
        .await
    {
        Ok((addr, code_hash, init_out)) => {
            if let Some(ExecOutcome::Reverted { reason, .. }) = init_out {
                *st.world.lock().unwrap() = pre_deploy_snap;
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": format!("constructor init reverted: {reason}"),
                        "status": "reverted",
                        "revert_reason": reason,
                        "simulation": true,
                    })),
                );
            }
            let tx_hash_bytes: [u8; 32] = Sha3_256::new()
                .chain_update(b"LOCAL_DEPLOY_TX")
                .chain_update(addr.0)
                .chain_update(height.to_le_bytes())
                .finalize()
                .into();
            let tx_hash = hex::encode(tx_hash_bytes);
            let (status, fuel_used, revert_reason) = match init_out {
                Some(ExecOutcome::Success { fuel_used, .. }) => ("success".to_string(), fuel_used, None),
                Some(ExecOutcome::Reverted { .. }) => unreachable!(),
                None => ("success".to_string(), 0, None),
            };
            let receipt = LocalReceipt {
                tx_hash: format!("0x{tx_hash}"),
                status: status.clone(),
                block_height: height,
                fuel_used,
                deployed_contract: Some(addr.to_bech32m()),
                output_hex: None,
                revert_reason: revert_reason.clone(),
                events: Vec::new(),
            };
            insert_bounded_receipt(&st.receipts, tx_hash.clone(), receipt);
            (
                StatusCode::OK,
                Json(json!({
                    "address": addr.to_bech32m(),
                    "code_hash": hex::encode(code_hash),
                    "tx_hash": format!("0x{tx_hash}"),
                    "block_height": height,
                    "status": status,
                    "revert_reason": revert_reason,
                    "simulation": true,
                })),
            )
        }
        Err(e) => {
            *st.world.lock().unwrap() = pre_deploy_snap;
            (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() })))
        }
    }
}

async fn handle_tx(State(st): State<DevnetState>, Json(v): Json<Value>) -> impl IntoResponse {
    let Some(to_s) = v.get("to").and_then(|x| x.as_str()) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "missing `to` address" })));
    };
    let Ok(to) = FortAddress::parse_contract_address(to_s) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid `to` address" })));
    };
    let data_hex = v.get("data_hex").or_else(|| v.get("data")).and_then(|x| x.as_str()).unwrap_or("");
    let Ok(payload) = hex::decode(data_hex.trim_start_matches("0x")) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid `data_hex`" })));
    };
    if payload.len() > MAX_DELEGATE_PAYLOAD_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({ "error": format!("calldata exceeds {MAX_DELEGATE_PAYLOAD_BYTES} bytes") })),
        );
    }
    let caller_tag = match v
        .get("caller_tag_hex")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(s) => match FortAddress::parse_contract_address(s) {
            Ok(a) => a.0,
            Err(_) => {
                return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid `caller_tag_hex`" })));
            }
        },
        None => st.dev_accounts[0].0,
    };

    // Phase 0: Advance block and execute due deferred timers BEFORE user tx (`FOUNDRY-004`).
    let height = {
        let mut w = st.world.lock().unwrap();
        w.cheatcodes.block_height += 1;
        w.cheatcodes.block_timestamp_ms += MS_PER_BLOCK;
        w.cheatcodes.block_height
    };
    let _ = st.vm.process_due_deferred(st.world.clone()).await;

    let tx_hash_bytes: [u8; 32] = Sha3_256::new()
        .chain_update(b"LOCAL_CALL_TX")
        .chain_update(to.0)
        .chain_update(&payload)
        .chain_update(height.to_le_bytes())
        .finalize()
        .into();
    let tx_hash = hex::encode(tx_hash_bytes);

    st.world.lock().unwrap().tx_hash = tx_hash_bytes;
    let outcome = st
        .vm
        .execute_call(
            st.world.clone(),
            CallFrame {
                contract_address: to.0,
                caller_tag,
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            payload.clone(),
            DEFAULT_TEST_FUEL,
        )
        .await;
    st.world.lock().unwrap().tx_hash = [0u8; 32];

    match outcome {
        Ok(ExecOutcome::Success { output, fuel_used, events }) => {
            let ev_json: Vec<Value> = events
                .into_iter()
                .map(|(em, raw)| json!({ "emitter": FortAddress(em).to_bech32m(), "data_hex": hex::encode(raw) }))
                .collect();
            let receipt = LocalReceipt {
                tx_hash: format!("0x{tx_hash}"),
                status: "success".to_string(),
                block_height: height,
                fuel_used,
                deployed_contract: None,
                output_hex: Some(hex::encode(&output)),
                revert_reason: None,
                events: ev_json,
            };
            insert_bounded_receipt(&st.receipts, tx_hash, receipt.clone());
            (StatusCode::OK, Json(serde_json::to_value(receipt).unwrap()))
        }
        Ok(ExecOutcome::Reverted { reason, fuel_used }) => {
            let receipt = LocalReceipt {
                tx_hash: format!("0x{tx_hash}"),
                status: "reverted".to_string(),
                block_height: height,
                fuel_used,
                deployed_contract: None,
                output_hex: None,
                revert_reason: Some(reason),
                events: Vec::new(),
            };
            insert_bounded_receipt(&st.receipts, tx_hash, receipt.clone());
            (StatusCode::OK, Json(serde_json::to_value(receipt).unwrap()))
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))),
    }
}

fn insert_bounded_receipt(
    receipts: &Arc<Mutex<BTreeMap<String, LocalReceipt>>>,
    tx_hash: String,
    receipt: LocalReceipt,
) {
    let mut map = receipts.lock().unwrap();
    if map.len() >= MAX_RETAINED_RECEIPTS
        && let Some(first_key) = map.keys().next().cloned()
    {
        map.remove(&first_key);
    }
    map.insert(tx_hash, receipt);
}

async fn handle_code(
    State(st): State<DevnetState>,
    AxumPath(address): AxumPath<String>,
) -> impl IntoResponse {
    let Ok(addr) = FortAddress::parse_contract_address(&address) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid address" })));
    };
    let w = st.world.lock().unwrap();
    let code_hash = w.accounts.get(&addr.0).copied();
    let code_size = code_hash.and_then(|h| w.code.get(&h).map(Vec::len));
    (
        StatusCode::OK,
        Json(json!({
            "address": addr.to_bech32m(),
            "has_code": code_hash.is_some(),
            "code_hash": code_hash.map(hex::encode),
            "code_size": code_size,
            "height": w.cheatcodes.block_height,
        })),
    )
}

async fn handle_receipt(
    State(st): State<DevnetState>,
    AxumPath(tx_hash): AxumPath<String>,
) -> impl IntoResponse {
    let clean = tx_hash.trim_start_matches("0x").to_ascii_lowercase();
    let map = st.receipts.lock().unwrap();
    match map.get(&clean) {
        Some(r) => (StatusCode::OK, Json(serde_json::to_value(r).unwrap())),
        None => (StatusCode::NOT_FOUND, Json(json!({ "error": "receipt not found" }))),
    }
}

async fn handle_storage(
    State(st): State<DevnetState>,
    AxumPath((address, slot)): AxumPath<(String, String)>,
) -> impl IntoResponse {
    let Ok(addr) = FortAddress::parse_contract_address(&address) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid address" })));
    };
    let Ok(slot_bytes) = hex::decode(slot.trim_start_matches("0x")) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid slot hex" })));
    };
    let Ok(key) = <[u8; 32]>::try_from(slot_bytes.as_slice()) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "slot must be exactly 32 bytes" })));
    };
    let w = st.world.lock().unwrap();
    let val_opt = w.slots.get(&(addr.0, key)).copied();
    let height = w.cheatcodes.block_height;
    let state_root = hex::encode(w.compute_state_root());
    (
        StatusCode::OK,
        Json(json!({
            "value_hex": val_opt.map(hex::encode),
            "height": height,
            "state_root": state_root,
        })),
    )
}

async fn handle_nullifier(
    State(st): State<DevnetState>,
    AxumPath(hash): AxumPath<String>,
) -> impl IntoResponse {
    let Ok(bytes) = hex::decode(hash.trim_start_matches("0x")) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid nullifier hex" })));
    };
    let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "nullifier must be 32 bytes" })));
    };
    let spent = st.world.lock().unwrap().cheatcodes.spent_nullifiers.contains(&arr);
    (StatusCode::OK, Json(json!({ "nullifier": hex::encode(arr), "spent": spent })))
}

async fn handle_deferred(State(st): State<DevnetState>) -> impl IntoResponse {
    let w = st.world.lock().unwrap();
    let entries: Vec<Value> = w
        .deferred_executions
        .values()
        .take(64)
        .map(|e| {
            json!({
                "defer_id": hex::encode(e.defer_id),
                "target_slot": e.target_slot,
                "seq": e.seq,
                "scheduled_timestamp_ms": e.scheduled_timestamp_ms,
                "effective_contract": FortAddress(e.effective_contract).to_bech32m(),
                "has_guard": e.guard_opcode.is_some(),
                "gas_limit": e.gas_limit,
                "prepaid_fort": e.prepaid_fort.to_string(),
                "scheduled_height": e.scheduled_height,
            })
        })
        .collect();
    (
        StatusCode::OK,
        Json(json!({
            "next_seq": w.deferred_next_seq,
            "pending_count": w.deferred_executions.len(),
            "escrow_total": w.deferred_escrow_total.to_string(),
            "entries": entries,
        })),
    )
}

async fn handle_json_rpc(State(st): State<DevnetState>, Json(req): Json<Value>) -> impl IntoResponse {
    let id = req.get("id").cloned().unwrap_or(json!(1));
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(json!([]));

    let result = match method {
        "fort_chainId" | "eth_chainId" => Ok(json!(st.chain_id)),
        "fort_blockNumber" | "eth_blockNumber" => {
            Ok(json!(st.world.lock().unwrap().cheatcodes.block_height))
        }
        "fort_stateRoot" => {
            Ok(json!(format!("0x{}", hex::encode(st.world.lock().unwrap().compute_state_root()))))
        }
        "fort_advanceEpoch" => {
            let delta =
                params.as_array().and_then(|a| a.first()).and_then(|v| v.as_u64()).unwrap_or(1);
            if delta > MAX_ADVANCE_EPOCH_DELTA {
                Err(format!(
                    "fort_advanceEpoch delta {delta} exceeds cap {MAX_ADVANCE_EPOCH_DELTA}"
                ))
            } else {
                {
                    let mut w = st.world.lock().unwrap();
                    w.cheatcodes.epoch = w.cheatcodes.epoch.saturating_add(delta);
                    let blocks = delta.saturating_mul(BLOCKS_PER_EPOCH);
                    w.cheatcodes.block_height = w.cheatcodes.block_height.saturating_add(blocks);
                    w.cheatcodes.block_timestamp_ms = w
                        .cheatcodes
                        .block_timestamp_ms
                        .saturating_add(blocks.saturating_mul(MS_PER_BLOCK));
                }
                let deferred_executed = st.vm.process_due_deferred(st.world.clone()).await.unwrap_or(0);
                let w = st.world.lock().unwrap();
                Ok(json!({
                    "epoch": w.cheatcodes.epoch,
                    "height": w.cheatcodes.block_height,
                    "deferred_executed": deferred_executed,
                    "simulation": true,
                }))
            }
        }
        "fort_dealShielded" => {
            let arr = params.as_array();
            let acct_s = arr.and_then(|a| a.first()).and_then(|v| v.as_str()).unwrap_or("");
            let amt_opt = arr.and_then(|a| a.get(1)).and_then(|v| {
                v.as_u64()
                    .map(|u| u as u128)
                    .or_else(|| v.as_str().and_then(|s| s.parse::<u128>().ok()))
            });
            match (FortAddress::parse_contract_address(acct_s), amt_opt) {
                (Ok(addr), Some(amt)) => {
                    st.world.lock().unwrap().cheatcodes.shielded_balances.insert(addr.0, amt);
                    Ok(json!({ "account": addr.to_bech32m(), "balance": amt.to_string() }))
                }
                (Err(e), _) => Err(e.to_string()),
                (_, None) => Err("invalid amount parameter".to_string()),
            }
        }
        "anvil_nodeInfo" => Ok(json!({
            "network": "fortitude",
            "simulation": true,
            "consensusMode": "local_simulation",
            "finalityVerified": false,
            "chainId": st.chain_id,
            "currentBlockNumber": st.world.lock().unwrap().cheatcodes.block_height,
        })),
        _ => Err(format!("unsupported JSON-RPC method `{method}`")),
    };

    match result {
        Ok(res) => Json(json!({ "jsonrpc": "2.0", "id": id, "result": res })),
        Err(msg) => Json(json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": msg } })),
    }
}
