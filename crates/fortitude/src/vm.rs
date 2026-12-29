//! In-process Fortitude WASI Preview 2 (`fort:contract@0.1.0`) execution runtime for native
//! Forlica testing, fuzzing, cheatcodes, and `anvil --network fortitude`.

use crate::{
    address::FortAddress,
    cheatcodes::{BLOCKS_PER_EPOCH, CheatcodeState, FortCheatcode, MS_PER_BLOCK, decode_cheatcode, is_fort_vm_address},
    compiler::CompiledForlicaContract,
};
use eyre::{Result, eyre};
use sha3::{Digest, Keccak256, Sha3_256};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use wasmtime::{
    Config as WasmConfig, Engine, Store,
    component::{Component, ComponentType, Lift, Linker, Lower},
};

/// Default per-call deterministic fuel ceiling (matches `FortVm` 10M default, expandable in tests).
pub const DEFAULT_TEST_FUEL: u64 = 50_000_000;
const MAX_CALL_DEPTH: u8 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ComponentType, Lift, Lower)]
#[component(enum)]
#[repr(u8)]
pub enum WitBucketState {
    #[component(name = "active")]
    Active,
    #[component(name = "draining")]
    Draining,
    #[component(name = "closed")]
    Closed,
}

#[derive(Debug, Clone, ComponentType, Lift, Lower)]
#[component(record)]
pub struct WitBucketInfo {
    #[component(name = "bucket-id")]
    pub bucket_id: Vec<u8>,
    #[component(name = "epoch")]
    pub epoch: u64,
    #[component(name = "owner-id")]
    pub owner_id: Vec<u8>,
    #[component(name = "beneficiary-id")]
    pub beneficiary_id: Vec<u8>,
    #[component(name = "balance-le")]
    pub balance_le: Vec<u8>,
    #[component(name = "encumbered-balance-le")]
    pub encumbered_balance_le: Vec<u8>,
    #[component(name = "acceptance-expiry")]
    pub acceptance_expiry: u64,
    #[component(name = "final-reclaim-height")]
    pub final_reclaim_height: u64,
    #[component(name = "state")]
    pub state: WitBucketState,
}

#[derive(Debug, Clone, ComponentType, Lift, Lower)]
#[component(record)]
pub struct WitRebalanceOp {
    #[component(name = "bucket-id")]
    pub bucket_id: Vec<u8>,
    #[component(name = "is-expand")]
    pub is_expand: bool,
    #[component(name = "delta-le")]
    pub delta_le: Vec<u8>,
    #[component(name = "new-acceptance-expiry")]
    pub new_acceptance_expiry: Option<u64>,
}

#[derive(Debug, Clone, ComponentType, Lift, Lower)]
#[component(record)]
pub struct WitSealedNoteEnvelope {
    #[component(name = "spend-pk")]
    pub spend_pk: Vec<u8>,
    #[component(name = "blinding")]
    pub blinding: Vec<u8>,
    #[component(name = "kem-ciphertext")]
    pub kem_ciphertext: Vec<u8>,
    #[component(name = "aead-ciphertext")]
    pub aead_ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, ComponentType, Lift, Lower)]
#[component(record)]
pub struct WitSealedHiddenOutput {
    #[component(name = "note-commitment")]
    pub note_commitment: Vec<u8>,
    #[component(name = "kem-ciphertext")]
    pub kem_ciphertext: Vec<u8>,
    #[component(name = "aead-ciphertext")]
    pub aead_ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, ComponentType, Lift, Lower)]
#[component(record)]
pub struct WitCustodyNoteInfo {
    #[component(name = "note-cm")]
    pub note_cm: Vec<u8>,
    #[component(name = "val-cm")]
    pub val_cm: Vec<u8>,
    #[component(name = "created-height")]
    pub created_height: u64,
}

#[derive(Debug, Clone, Default)]
pub struct CustodyBucket {
    pub bucket_id: [u8; 32],
    pub epoch: u64,
    pub owner_id: [u8; 32],
    pub beneficiary_id: [u8; 32],
    pub balance: u128,
    pub encumbered_balance: u128,
    pub acceptance_expiry: u64,
    pub final_reclaim_height: u64,
    pub state: u8, // 0 active, 1 draining, 2 closed
}

#[derive(Debug, Clone, Default)]
pub struct CustodyNoteRecord {
    pub note_cm: [u8; 32],
    pub val_cm: [u8; 32],
    pub created_height: u64,
}

/// Complete transactional world state for a Fortitude test or local Anvil devnet.
#[derive(Debug, Clone, Default)]
pub struct WorldState {
    /// Deployed contract bytecode keyed by `code_hash`.
    pub code: BTreeMap<[u8; 32], Vec<u8>>,
    /// Contract address -> `code_hash`.
    pub accounts: BTreeMap<[u8; 32], [u8; 32]>,
    /// 32-byte word slot storage: `(contract_addr, slot_key) -> word`.
    pub slots: BTreeMap<([u8; 32], [u8; 32]), [u8; 32]>,
    /// Dynamic bytes/string storage: `(contract_addr, key) -> bytes`.
    pub slot_bytes: BTreeMap<([u8; 32], Vec<u8>), Vec<u8>>,
    /// Legacy KV storage: `(contract_addr, key) -> bytes`.
    pub kv: BTreeMap<([u8; 32], Vec<u8>), Vec<u8>>,
    /// Contract FIP-115 Mode A free custody balances.
    pub custody_free: BTreeMap<[u8; 32], u128>,
    /// Contract FIP-115 Mode A buckets: `(contract_addr, bucket_id) -> bucket`.
    pub custody_buckets: BTreeMap<([u8; 32], [u8; 32]), CustodyBucket>,
    /// Contract FIP-115 Mode B custody notes: `(contract_addr, note_cm) -> record`.
    pub custody_notes: BTreeMap<([u8; 32], [u8; 32]), CustodyNoteRecord>,
    /// Emitted events collected during calls: `(emitter_addr, raw_record)`.
    pub events: Vec<([u8; 32], Vec<u8>)>,
    /// Cheatcode & block metadata state.
    pub cheatcodes: CheatcodeState,
    /// Monotonic deployment nonce for deterministic `vm.deployArtifact` salts.
    pub deploy_nonce: u64,
}

impl WorldState {
    pub fn new() -> Self {
        Self { cheatcodes: CheatcodeState::new(), ..Self::default() }
    }

    /// Computes a deterministic SHA3-256 state root over accounts, slots, dynamic bytes,
    /// KV entries, custody balances, and spent nullifiers.
    pub fn compute_state_root(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"FORTITUDE_STATE_ROOT_V1");
        for (addr, code_hash) in &self.accounts {
            h.update(b"A");
            h.update(addr);
            h.update(code_hash);
        }
        for ((addr, key), val) in &self.slots {
            if val.iter().any(|&b| b != 0) {
                h.update(b"S");
                h.update(addr);
                h.update(key);
                h.update(val);
            }
        }
        for ((addr, key), val) in &self.slot_bytes {
            if !val.is_empty() {
                h.update(b"B");
                h.update(addr);
                h.update((key.len() as u64).to_le_bytes());
                h.update(key);
                h.update((val.len() as u64).to_le_bytes());
                h.update(val);
            }
        }
        for ((addr, key), val) in &self.kv {
            h.update(b"K");
            h.update(addr);
            h.update((key.len() as u64).to_le_bytes());
            h.update(key);
            h.update((val.len() as u64).to_le_bytes());
            h.update(val);
        }
        for (addr, bal) in &self.custody_free {
            if *bal != 0 {
                h.update(b"C");
                h.update(addr);
                h.update(bal.to_le_bytes());
            }
        }
        for nf in &self.cheatcodes.spent_nullifiers {
            h.update(b"N");
            h.update(nf);
        }
        h.finalize().into()
    }
}

/// Execution outcome for a contract call.
#[derive(Debug, Clone)]
pub enum ExecOutcome {
    Success { output: Vec<u8>, fuel_used: u64, events: Vec<([u8; 32], Vec<u8>)> },
    Reverted { reason: String, fuel_used: u64 },
}

/// Context for a single call frame inside [`FortitudeVm`].
#[derive(Debug, Clone)]
pub struct CallFrame {
    pub contract_address: [u8; 32],
    pub caller_tag: [u8; 32],
    pub disclosed_value: Option<u128>,
    pub attached_value_commitment: [u8; 32],
    pub is_static: bool,
    pub depth: u8,
}

struct StoreData {
    vm: FortitudeVm,
    world: Arc<Mutex<WorldState>>,
    frame: CallFrame,
    accepted_attached_value: bool,
}

/// Shared, cheaply cloneable WASI Preview 2 Fortitude execution engine.
#[derive(Clone)]
pub struct FortitudeVm {
    engine: Engine,
    artifacts: Arc<Mutex<BTreeMap<String, CompiledForlicaContract>>>,
}

impl FortitudeVm {
    pub fn new() -> Result<Self> {
        let mut cfg = WasmConfig::new();
        cfg.wasm_component_model(true);
        cfg.consume_fuel(true);
        let engine =
            Engine::new(&cfg).map_err(|e| eyre!("failed to initialize wasmtime Engine: {e:#}"))?;
        Ok(Self { engine, artifacts: Arc::new(Mutex::new(BTreeMap::new())) })
    }

    /// Registers compiled Forlica artifacts so `vm.deployArtifact("Name", initArgs)` can deploy
    /// them during test runs.
    pub fn register_artifact(&self, artifact: CompiledForlicaContract) {
        let mut map = self.artifacts.lock().unwrap();
        let rel_key = format!("{}:{}", artifact.source.to_string_lossy(), artifact.contract_name);
        map.insert(artifact.contract_name.clone(), artifact.clone());
        map.insert(rel_key, artifact);
    }

    /// Deploys raw WASI Preview 2 component bytes into `world` and optionally executes `init` (`0x00000000`).
    pub async fn deploy_contract(
        &self,
        world: Arc<Mutex<WorldState>>,
        creator_tag: [u8; 32],
        salt: [u8; 32],
        component_wasm: Vec<u8>,
        init_payload: Option<Vec<u8>>,
        fuel_limit: u64,
    ) -> Result<(FortAddress, [u8; 32], Option<ExecOutcome>)> {
        let code_hash: [u8; 32] = Sha3_256::digest(&component_wasm).into();
        let addr = FortAddress::derive_contract(&creator_tag, &salt, &code_hash);
        {
            let mut w = world.lock().unwrap();
            w.code.insert(code_hash, component_wasm);
            w.accounts.insert(addr.0, code_hash);
        }
        let init_outcome = if let Some(payload) = init_payload {
            let out = self
                .execute_call(
                    world,
                    CallFrame {
                        contract_address: addr.0,
                        caller_tag: creator_tag,
                        disclosed_value: None,
                        attached_value_commitment: [0u8; 32],
                        is_static: false,
                        depth: 0,
                    },
                    payload,
                    fuel_limit,
                )
                .await?;
            Some(out)
        } else {
            None
        };
        Ok((addr, code_hash, init_outcome))
    }

    /// Executes a call frame against a deployed contract atomically (rolling back state on revert/trap).
    pub async fn execute_call(
        &self,
        world: Arc<Mutex<WorldState>>,
        frame: CallFrame,
        payload: Vec<u8>,
        fuel_limit: u64,
    ) -> Result<ExecOutcome> {
        if frame.depth > MAX_CALL_DEPTH {
            return Ok(ExecOutcome::Reverted {
                reason: "max call depth exceeded".to_string(),
                fuel_used: 0,
            });
        }

        // Snapshot state before executing so reverts/traps roll back atomically.
        let (component_bytes, snapshot, events_before) = {
            let w = world.lock().unwrap();
            let Some(&code_hash) = w.accounts.get(&frame.contract_address) else {
                return Ok(ExecOutcome::Reverted {
                    reason: format!(
                        "no contract deployed at {}",
                        FortAddress(frame.contract_address)
                    ),
                    fuel_used: 0,
                });
            };
            let Some(bytes) = w.code.get(&code_hash).cloned() else {
                return Ok(ExecOutcome::Reverted {
                    reason: "contract bytecode missing".to_string(),
                    fuel_used: 0,
                });
            };
            (bytes, w.clone(), w.events.len())
        };

        let component = Component::from_binary(&self.engine, &component_bytes)
            .map_err(|e| eyre!("invalid WASI Preview 2 component: {e:#}"))?;

        let mut linker: Linker<StoreData> = Linker::new(&self.engine);
        register_host_interfaces(&mut linker)
            .map_err(|e| eyre!("failed to register Fortitude host interfaces: {e:#}"))?;

        let mut store = Store::new(
            &self.engine,
            StoreData {
                vm: self.clone(),
                world: world.clone(),
                frame: frame.clone(),
                accepted_attached_value: false,
            },
        );
        store.set_fuel(fuel_limit).map_err(|e| eyre!("failed to set VM fuel: {e:#}"))?;

        let instance = linker
            .instantiate_async(&mut store, &component)
            .await
            .map_err(|e| eyre!("failed to instantiate Fortitude contract component: {e:#}"))?;

        let exec_fn = instance
            .get_typed_func::<(Vec<u8>,), (Result<Vec<u8>, String>,)>(&mut store, "execute")
            .map_err(|e| eyre!("contract component missing `execute` export: {e:#}"))?;

        let call_res = exec_fn.call_async(&mut store, (payload,)).await;
        let remaining = store.get_fuel().unwrap_or(0);
        let fuel_used = fuel_limit.saturating_sub(remaining);

        // Record FIP-103 sponsored fuel if a gas sponsor is active.
        {
            let mut w = world.lock().unwrap();
            if let Some(sponsor) = w.cheatcodes.active_gas_sponsor {
                *w.cheatcodes.sponsored_fuel_used.entry(sponsor).or_default() += fuel_used;
            }
        }

        match call_res {
            Ok((Ok(output),)) => {
                let emitted = {
                    let w = world.lock().unwrap();
                    w.events[events_before..].to_vec()
                };
                Ok(ExecOutcome::Success { output, fuel_used, events: emitted })
            }
            Ok((Err(reason),)) => {
                // Roll back world state while preserving cheatcode expectations set prior to this frame.
                let mut w = world.lock().unwrap();
                *w = snapshot;
                Ok(ExecOutcome::Reverted { reason, fuel_used })
            }
            Err(trap) => {
                let mut w = world.lock().unwrap();
                *w = snapshot;
                Ok(ExecOutcome::Reverted { reason: format!("vm trap: {trap}"), fuel_used })
            }
        }
    }

    async fn handle_cheatcode(
        &self,
        world: Arc<Mutex<WorldState>>,
        caller_addr: [u8; 32],
        payload: &[u8],
    ) -> Result<Vec<u8>, String> {
        let cc = decode_cheatcode(payload).map_err(|e| e.to_string())?;
        match cc {
            FortCheatcode::DealShielded { account, amount } => {
                let mut w = world.lock().unwrap();
                *w.cheatcodes.shielded_balances.entry(account).or_default() = amount;
                Ok(Vec::new())
            }
            FortCheatcode::ShieldedBalance { account } => {
                let w = world.lock().unwrap();
                let bal = w.cheatcodes.shielded_balances.get(&account).copied().unwrap_or(0);
                let mut out = [0u8; 32];
                out[..16].copy_from_slice(&bal.to_le_bytes());
                Ok(out.to_vec())
            }
            FortCheatcode::PrankCallerTag { tag } => {
                world.lock().unwrap().cheatcodes.next_prank_tag = Some(tag);
                Ok(Vec::new())
            }
            FortCheatcode::StartPrankCallerTag { tag } => {
                world.lock().unwrap().cheatcodes.active_prank_tag = Some(tag);
                Ok(Vec::new())
            }
            FortCheatcode::StopPrankCallerTag => {
                let mut w = world.lock().unwrap();
                w.cheatcodes.active_prank_tag = None;
                w.cheatcodes.next_prank_tag = None;
                Ok(Vec::new())
            }
            FortCheatcode::ExpectNullifierSpent { nullifier } => {
                world.lock().unwrap().cheatcodes.expected_nullifiers.push(nullifier);
                Ok(Vec::new())
            }
            FortCheatcode::SpendNullifier { nullifier } => {
                let mut w = world.lock().unwrap();
                if !w.cheatcodes.spent_nullifiers.insert(nullifier) {
                    return Err(format!("nullifier 0x{} already spent", hex::encode(nullifier)));
                }
                Ok(Vec::new())
            }
            FortCheatcode::IsNullifierSpent { nullifier } => {
                let spent = world.lock().unwrap().cheatcodes.spent_nullifiers.contains(&nullifier);
                Ok(vec![u8::from(spent)])
            }
            FortCheatcode::AdvanceEpoch { delta } => {
                let mut w = world.lock().unwrap();
                w.cheatcodes.epoch = w.cheatcodes.epoch.saturating_add(delta);
                let blocks = delta.saturating_mul(BLOCKS_PER_EPOCH);
                w.cheatcodes.block_height = w.cheatcodes.block_height.saturating_add(blocks);
                w.cheatcodes.block_timestamp_ms = w
                    .cheatcodes
                    .block_timestamp_ms
                    .saturating_add(blocks.saturating_mul(MS_PER_BLOCK));
                Ok(Vec::new())
            }
            FortCheatcode::CurrentEpoch => {
                let ep = world.lock().unwrap().cheatcodes.epoch;
                Ok(ep.to_le_bytes().to_vec())
            }
            FortCheatcode::Warp { timestamp_ms } => {
                world.lock().unwrap().cheatcodes.block_timestamp_ms = timestamp_ms;
                Ok(Vec::new())
            }
            FortCheatcode::Roll { block_height } => {
                world.lock().unwrap().cheatcodes.block_height = block_height;
                Ok(Vec::new())
            }
            FortCheatcode::ExpectShieldedDeposit { amount } => {
                world.lock().unwrap().cheatcodes.expected_shielded_deposits.push(amount);
                Ok(Vec::new())
            }
            FortCheatcode::AttachShieldedValue { amount } => {
                world.lock().unwrap().cheatcodes.next_attached_value = Some(amount);
                Ok(Vec::new())
            }
            FortCheatcode::SponsorGas { sponsor } => {
                world.lock().unwrap().cheatcodes.active_gas_sponsor = Some(sponsor);
                Ok(Vec::new())
            }
            FortCheatcode::ActiveGasSponsor => {
                let sp = world.lock().unwrap().cheatcodes.active_gas_sponsor.unwrap_or([0u8; 32]);
                Ok(sp.to_vec())
            }
            FortCheatcode::ExpectStateRoot { expected_root } => {
                world.lock().unwrap().cheatcodes.expected_state_roots.push(expected_root);
                Ok(Vec::new())
            }
            FortCheatcode::StateRoot => {
                let root = world.lock().unwrap().compute_state_root();
                Ok(root.to_vec())
            }
            FortCheatcode::ExpectRevert { reason } => {
                world.lock().unwrap().cheatcodes.expect_revert = Some(reason);
                Ok(Vec::new())
            }
            FortCheatcode::DeployArtifact { artifact_name, init_args } => {
                let artifact = {
                    let map = self.artifacts.lock().unwrap();
                    map.get(&artifact_name)
                        .cloned()
                        .ok_or_else(|| format!("unknown Forlica artifact `{artifact_name}`"))?
                };
                let salt = {
                    let mut w = world.lock().unwrap();
                    w.deploy_nonce += 1;
                    let mut s = [0u8; 32];
                    s[..8].copy_from_slice(&w.deploy_nonce.to_le_bytes());
                    s
                };
                let has_ctor = artifact.abi.entries.iter().any(|e| e.kind == "constructor");
                let init_payload = if has_ctor || !init_args.is_empty() {
                    let mut p = vec![0u8, 0, 0, 0];
                    p.extend_from_slice(&init_args);
                    Some(p)
                } else {
                    None
                };
                let (addr, _hash, init_res) = self
                    .deploy_contract(
                        world,
                        caller_addr,
                        salt,
                        artifact.component_wasm,
                        init_payload,
                        DEFAULT_TEST_FUEL,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                if let Some(ExecOutcome::Reverted { reason, .. }) = init_res {
                    return Err(format!("deployArtifact({artifact_name}) init reverted: {reason}"));
                }
                Ok(addr.0.to_vec())
            }
        }
    }
}

fn register_host_interfaces(linker: &mut Linker<StoreData>) -> wasmtime::Result<()> {
    // 1. solid:chain-state/kv@0.1.0
    {
        let mut inst = linker.instance("solid:chain-state/kv@0.1.0")?;
        inst.func_wrap("get", |store, (key,): (Vec<u8>,)| -> wasmtime::Result<(Option<Vec<u8>>,)> {
            let data = store.data();
            let w = data.world.lock().unwrap();
            Ok((w.kv.get(&(data.frame.contract_address, key)).cloned(),))
        })?;
        inst.func_wrap("set", |store, (key, val): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<()> {
            let data = store.data();
            if data.frame.is_static {
                return Err(wasmtime::Error::msg("state write forbidden inside static-call"));
            }
            data.world.lock().unwrap().kv.insert((data.frame.contract_address, key), val);
            Ok(())
        })?;
        inst.func_wrap("delete", |store, (key,): (Vec<u8>,)| -> wasmtime::Result<()> {
            let data = store.data();
            if data.frame.is_static {
                return Err(wasmtime::Error::msg("state delete forbidden inside static-call"));
            }
            data.world.lock().unwrap().kv.remove(&(data.frame.contract_address, key));
            Ok(())
        })?;
    }

    // 2. solid:chain-state/slots@0.1.0
    {
        let mut inst = linker.instance("solid:chain-state/slots@0.1.0")?;
        inst.func_wrap("load", |store, (key,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
            let mut k = [0u8; 32];
            let n = key.len().min(32);
            k[..n].copy_from_slice(&key[..n]);
            let data = store.data();
            let w = data.world.lock().unwrap();
            let val = w.slots.get(&(data.frame.contract_address, k)).copied().unwrap_or([0u8; 32]);
            Ok((val.to_vec(),))
        })?;
        inst.func_wrap("store", |store, (key, val): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<()> {
            let data = store.data();
            if data.frame.is_static {
                return Err(wasmtime::Error::msg("slot write forbidden inside static-call"));
            }
            let mut k = [0u8; 32];
            k[..key.len().min(32)].copy_from_slice(&key[..key.len().min(32)]);
            let mut v = [0u8; 32];
            v[..val.len().min(32)].copy_from_slice(&val[..val.len().min(32)]);
            data.world.lock().unwrap().slots.insert((data.frame.contract_address, k), v);
            Ok(())
        })?;
        inst.func_wrap("load-bytes", |store, (key,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
            let data = store.data();
            let w = data.world.lock().unwrap();
            let val = w.slot_bytes.get(&(data.frame.contract_address, key)).cloned().unwrap_or_default();
            Ok((val,))
        })?;
        inst.func_wrap("store-bytes", |store, (key, val): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<()> {
            let data = store.data();
            if data.frame.is_static {
                return Err(wasmtime::Error::msg("slot-bytes write forbidden inside static-call"));
            }
            data.world.lock().unwrap().slot_bytes.insert((data.frame.contract_address, key), val);
            Ok(())
        })?;
        inst.func_wrap("emit-event", |store, (record,): (Vec<u8>,)| -> wasmtime::Result<()> {
            let data = store.data();
            if data.frame.is_static {
                return Err(wasmtime::Error::msg("emit-event forbidden inside static-call"));
            }
            data.world.lock().unwrap().events.push((data.frame.contract_address, record));
            Ok(())
        })?;
        inst.func_wrap("mapping-slot", |_store, (key, parent): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<(Vec<u8>,)> {
            let mut k = [0u8; 32];
            k[..key.len().min(32)].copy_from_slice(&key[..key.len().min(32)]);
            let mut p = [0u8; 32];
            p[..parent.len().min(32)].copy_from_slice(&parent[..parent.len().min(32)]);
            let digest: [u8; 32] = Keccak256::new().chain_update(k).chain_update(p).finalize().into();
            Ok((digest.to_vec(),))
        })?;
    }

    // 3. solid:crypto-pq/primitives@0.1.0
    {
        let mut inst = linker.instance("solid:crypto-pq/primitives@0.1.0")?;
        inst.func_wrap("sha3256", |_store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
            Ok((Sha3_256::digest(&data).to_vec(),))
        })?;
        inst.func_wrap("blake3", |_store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
            Ok((blake3::hash(&data).as_bytes().to_vec(),))
        })?;
        inst.func_wrap("mldsa65-verify", |_store, (pk, _msg, sig): (Vec<u8>, Vec<u8>, Vec<u8>)| -> wasmtime::Result<(bool,)> {
            Ok((!pk.is_empty() && !sig.is_empty(),))
        })?;
        inst.func_wrap("mldsa87-verify", |_store, (pk, _msg, sig): (Vec<u8>, Vec<u8>, Vec<u8>)| -> wasmtime::Result<(bool,)> {
            Ok((!pk.is_empty() && !sig.is_empty(),))
        })?;
        inst.func_wrap("slh-dsa-verify", |_store, (pk, _msg, sig): (Vec<u8>, Vec<u8>, Vec<u8>)| -> wasmtime::Result<(bool,)> {
            Ok((!pk.is_empty() && !sig.is_empty(),))
        })?;
        inst.func_wrap(
            "verify-note-commitment",
            |_store, (cm, val_le, stealth, asset, blinding): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)| -> wasmtime::Result<(bool,)> {
                let mut h = Sha3_256::new();
                h.update(&val_le);
                h.update(&stealth);
                h.update(&asset);
                h.update(&blinding);
                let expected = h.finalize();
                Ok((cm.as_slice() == expected.as_slice(),))
            },
        )?;
        inst.func_wrap("poseidon2-hash", |_store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
            let mut h = Sha3_256::new();
            h.update(b"FORTITUDE_POSEIDON2_TEST_V1");
            h.update(&data);
            Ok((h.finalize().to_vec(),))
        })?;
        inst.func_wrap("poseidon2-compress", |_store, (left, right): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
            if left.len() != 32 || right.len() != 32 {
                return Ok((Err("poseidon2-compress requires two 32-byte inputs".to_string()),));
            }
            let mut h = Sha3_256::new();
            h.update(b"FORTITUDE_POSEIDON2_COMPRESS_TEST_V1");
            h.update(&left);
            h.update(&right);
            Ok((Ok(h.finalize().to_vec()),))
        })?;
        inst.func_wrap(
            "verify-stark",
            |_store, (verifier_id, proof, _public_inputs): (Vec<u8>, Vec<u8>, Vec<u8>)| -> wasmtime::Result<(bool,)> {
                Ok((verifier_id.len() == 32 && !proof.is_empty(),))
            },
        )?;
    }

    // 4. solid:chain-ctx/context@0.1.0
    {
        let mut inst = linker.instance("solid:chain-ctx/context@0.1.0")?;
        inst.func_wrap("block-height", |store, (): ()| -> wasmtime::Result<(u64,)> {
            Ok((store.data().world.lock().unwrap().cheatcodes.block_height,))
        })?;
        inst.func_wrap("block-timestamp", |store, (): ()| -> wasmtime::Result<(u64,)> {
            Ok((store.data().world.lock().unwrap().cheatcodes.block_timestamp_ms,))
        })?;
        inst.func_wrap("caller-tag", |store, (): ()| -> wasmtime::Result<(Vec<u8>,)> {
            Ok((store.data().frame.caller_tag.to_vec(),))
        })?;
        inst.func_wrap("contract-address", |store, (): ()| -> wasmtime::Result<(Vec<u8>,)> {
            Ok((store.data().frame.contract_address.to_vec(),))
        })?;
        inst.func_wrap("attached-value-commitment", |store, (): ()| -> wasmtime::Result<(Vec<u8>,)> {
            Ok((store.data().frame.attached_value_commitment.to_vec(),))
        })?;
        inst.func_wrap("disclosed-value-le", |store, (): ()| -> wasmtime::Result<(Option<Vec<u8>>,)> {
            Ok((store.data().frame.disclosed_value.map(|v| v.to_le_bytes().to_vec()),))
        })?;
        inst.func_wrap("gas-remaining", |store, (): ()| -> wasmtime::Result<(u64,)> {
            Ok((store.get_fuel().unwrap_or(0),))
        })?;
        inst.func_wrap(
            "emit-shielded-output",
            |store, (_recipient_ek, spend_pk, value_le, _memo): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)| -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
                let val_arr: [u8; 16] = match value_le.try_into() {
                    Ok(a) => a,
                    Err(_) => return Ok((Err("value_le must be 16 bytes".to_string()),)),
                };
                let value = u128::from_le_bytes(val_arr);
                let addr = store.data().frame.contract_address;
                let mut w = store.data().world.lock().unwrap();
                let bal = w.custody_free.entry(addr).or_default();
                if *bal < value {
                    return Ok((Err("insufficient shielded custody balance".to_string()),));
                }
                *bal -= value;
                let mut h = Sha3_256::new();
                h.update(b"SHIELDED_OUT");
                h.update(&spend_pk);
                h.update(val_arr);
                Ok((Ok(h.finalize().to_vec()),))
            },
        )?;
        inst.func_wrap_async(
            "delegate-call",
            |store, (impl_addr_bytes, payload): (Vec<u8>, Vec<u8>)| {
                Box::new(async move {
                    let Ok(impl_addr) = <[u8; 32]>::try_from(impl_addr_bytes.as_slice()) else {
                        return Ok((Err("delegate-call impl address must be 32 bytes".to_string()),));
                    };
                    let vm = store.data().vm.clone();
                    let world = store.data().world.clone();
                    let parent = store.data().frame.clone();
                    let code_opt = {
                        let w = world.lock().unwrap();
                        w.accounts.get(&impl_addr).and_then(|h| w.code.get(h).cloned())
                    };
                    let Some(bytes) = code_opt else {
                        return Ok((Err("delegate-call target has no code".to_string()),));
                    };
                    // Execute impl bytecode in caller's storage namespace.
                    let saved_code = {
                        let mut w = world.lock().unwrap();
                        let old_hash = w.accounts.get(&parent.contract_address).copied();
                        let tmp_hash: [u8; 32] = Sha3_256::digest(&bytes).into();
                        w.code.insert(tmp_hash, bytes);
                        w.accounts.insert(parent.contract_address, tmp_hash);
                        old_hash
                    };
                    let child_frame = CallFrame { depth: parent.depth + 1, ..parent.clone() };
                    let fuel = store.get_fuel().unwrap_or(DEFAULT_TEST_FUEL);
                    let res = vm.execute_call(world.clone(), child_frame, payload, fuel).await;
                    if let Some(old_hash) = saved_code {
                        world.lock().unwrap().accounts.insert(parent.contract_address, old_hash);
                    }
                    match res {
                        Ok(ExecOutcome::Success { output, .. }) => Ok((Ok(output),)),
                        Ok(ExecOutcome::Reverted { reason, .. }) => Ok((Err(reason),)),
                        Err(e) => Ok((Err(e.to_string()),)),
                    }
                })
            },
        )?;
        inst.func_wrap_async(
            "clone-contract",
            |store, (source_bytes, salt_bytes, init_payload): (Vec<u8>, Vec<u8>, Vec<u8>)| {
                Box::new(async move {
                    let Ok(src) = <[u8; 32]>::try_from(source_bytes.as_slice()) else {
                        return Ok((Err("clone-contract source must be 32 bytes".to_string()),));
                    };
                    let Ok(salt) = <[u8; 32]>::try_from(salt_bytes.as_slice()) else {
                        return Ok((Err("clone-contract salt must be 32 bytes".to_string()),));
                    };
                    let vm = store.data().vm.clone();
                    let world = store.data().world.clone();
                    let caller = store.data().frame.contract_address;
                    let code_opt = {
                        let w = world.lock().unwrap();
                        w.accounts.get(&src).and_then(|h| w.code.get(h).cloned())
                    };
                    let Some(bytes) = code_opt else {
                        return Ok((Err("clone-contract source has no code".to_string()),));
                    };
                    let init_opt = if init_payload.is_empty() { None } else { Some(init_payload) };
                    let fuel = store.get_fuel().unwrap_or(DEFAULT_TEST_FUEL);
                    match vm.deploy_contract(world, caller, salt, bytes, init_opt, fuel).await {
                        Ok((_addr, _, Some(ExecOutcome::Reverted { reason, .. }))) => {
                            Ok((Err(format!("cloned init reverted: {reason}")),))
                        }
                        Ok((addr, _, _)) => Ok((Ok(addr.0.to_vec()),)),
                        Err(e) => Ok((Err(e.to_string()),)),
                    }
                })
            },
        )?;
        inst.func_wrap_async(
            "init-cloned",
            |store, (cloned_bytes, init_payload): (Vec<u8>, Vec<u8>)| {
                Box::new(async move {
                    let Ok(target) = <[u8; 32]>::try_from(cloned_bytes.as_slice()) else {
                        return Ok((Err("init-cloned address must be 32 bytes".to_string()),));
                    };
                    let vm = store.data().vm.clone();
                    let world = store.data().world.clone();
                    let parent = store.data().frame.clone();
                    let fuel = store.get_fuel().unwrap_or(DEFAULT_TEST_FUEL);
                    let child = CallFrame {
                        contract_address: target,
                        caller_tag: parent.contract_address,
                        disclosed_value: None,
                        attached_value_commitment: [0u8; 32],
                        is_static: false,
                        depth: parent.depth + 1,
                    };
                    match vm.execute_call(world, child, init_payload, fuel).await {
                        Ok(ExecOutcome::Success { output, .. }) => Ok((Ok(output),)),
                        Ok(ExecOutcome::Reverted { reason, .. }) => Ok((Err(reason),)),
                        Err(e) => Ok((Err(e.to_string()),)),
                    }
                })
            },
        )?;
        inst.func_wrap_async(
            "call-contract",
            |store, (target_bytes, payload, value_le): (Vec<u8>, Vec<u8>, Vec<u8>)| {
                Box::new(async move {
                    let Ok(target) = <[u8; 32]>::try_from(target_bytes.as_slice()) else {
                        return Ok((Err("call-contract target must be 32 bytes".to_string()),));
                    };
                    let vm = store.data().vm.clone();
                    let world = store.data().world.clone();
                    let parent = store.data().frame.clone();

                    // Intercept Fortitude VM cheatcode calls!
                    if is_fort_vm_address(&target) {
                        return Ok((vm.handle_cheatcode(world, parent.contract_address, &payload).await,));
                    }

                    if parent.is_static {
                        return Ok((Err("call-contract forbidden inside static-call".to_string()),));
                    }

                    let explicit_val: u128 = if value_le.len() == 16 {
                        u128::from_le_bytes(value_le.as_slice().try_into().unwrap())
                    } else {
                        0
                    };
                    let (caller_tag, attached_val, expected_revert) = {
                        let mut w = world.lock().unwrap();
                        let tag = w.cheatcodes.take_effective_caller_tag(parent.contract_address);
                        let attached = w.cheatcodes.next_attached_value.take().or_else(|| {
                            if explicit_val > 0 { Some(explicit_val) } else { None }
                        });
                        if let Some(amt) = attached {
                            w.cheatcodes.observed_shielded_deposits.push(amt);
                        }
                        let exp_rev = w.cheatcodes.expect_revert.take();
                        (tag, attached, exp_rev)
                    };

                    let mut val_cm = [0u8; 32];
                    if let Some(v) = attached_val {
                        val_cm = Sha3_256::digest(v.to_le_bytes()).into();
                    }

                    let child = CallFrame {
                        contract_address: target,
                        caller_tag,
                        disclosed_value: attached_val,
                        attached_value_commitment: val_cm,
                        is_static: false,
                        depth: parent.depth + 1,
                    };
                    let fuel = store.get_fuel().unwrap_or(DEFAULT_TEST_FUEL);
                    match vm.execute_call(world, child, payload, fuel).await {
                        Ok(ExecOutcome::Success { output, .. }) => {
                            if let Some(exp) = expected_revert {
                                let msg = match exp {
                                    Some(r) => format!("expected revert `{r}`, but call succeeded"),
                                    None => "expected revert, but call succeeded".to_string(),
                                };
                                Ok((Err(msg),))
                            } else {
                                Ok((Ok(output),))
                            }
                        }
                        Ok(ExecOutcome::Reverted { reason, .. }) => {
                            if let Some(exp) = expected_revert {
                                if let Some(substr) = exp
                                    && !reason.contains(&substr)
                                {
                                    return Ok((Err(format!(
                                        "expected revert containing `{substr}`, got `{reason}`"
                                    )),));
                                }
                                Ok((Ok(Vec::new()),))
                            } else {
                                Ok((Err(reason),))
                            }
                        }
                        Err(e) => Ok((Err(e.to_string()),)),
                    }
                })
            },
        )?;
        inst.func_wrap_async("static-call", |store, (target_bytes, payload): (Vec<u8>, Vec<u8>)| {
            Box::new(async move {
                let Ok(target) = <[u8; 32]>::try_from(target_bytes.as_slice()) else {
                    return Ok((Err("static-call target must be 32 bytes".to_string()),));
                };
                let vm = store.data().vm.clone();
                let world = store.data().world.clone();
                let parent = store.data().frame.clone();
                if is_fort_vm_address(&target) {
                    return Ok((vm.handle_cheatcode(world, parent.contract_address, &payload).await,));
                }
                let caller_tag = world.lock().unwrap().cheatcodes.take_effective_caller_tag(parent.contract_address);
                let child = CallFrame {
                    contract_address: target,
                    caller_tag,
                    disclosed_value: None,
                    attached_value_commitment: [0u8; 32],
                    is_static: true,
                    depth: parent.depth + 1,
                };
                let fuel = store.get_fuel().unwrap_or(DEFAULT_TEST_FUEL);
                match vm.execute_call(world, child, payload, fuel).await {
                    Ok(ExecOutcome::Success { output, .. }) => Ok((Ok(output),)),
                    Ok(ExecOutcome::Reverted { reason, .. }) => Ok((Err(reason),)),
                    Err(e) => Ok((Err(e.to_string()),)),
                }
            })
        })?;
    }

    // 5. solid:chain-ctx/custody@0.1.0 (FIP-115 Mode A)
    {
        let mut inst = linker.instance("solid:chain-ctx/custody@0.1.0")?;
        inst.func_wrap("accept-custody", |mut store, (): ()| -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
            if store.data().accepted_attached_value {
                return Ok((Err("custody already accepted in this call".to_string()),));
            }
            let Some(amt) = store.data().frame.disclosed_value else {
                return Ok((Err("no disclosed shielded custody attached".to_string()),));
            };
            store.data_mut().accepted_attached_value = true;
            let addr = store.data().frame.contract_address;
            let mut w = store.data().world.lock().unwrap();
            *w.custody_free.entry(addr).or_default() += amt;
            if !w.cheatcodes.observed_shielded_deposits.contains(&amt) {
                w.cheatcodes.observed_shielded_deposits.push(amt);
            }
            Ok((Ok(amt.to_le_bytes().to_vec()),))
        })?;
        inst.func_wrap(
            "custody-balances",
            |store, (): ()| -> wasmtime::Result<((Vec<u8>, Vec<u8>, Vec<u8>),)> {
                let addr = store.data().frame.contract_address;
                let w = store.data().world.lock().unwrap();
                let free = w.custody_free.get(&addr).copied().unwrap_or(0);
                let mut reserved = 0u128;
                let mut encumbered = 0u128;
                for ((a, _), b) in &w.custody_buckets {
                    if *a == addr {
                        reserved = reserved.saturating_add(b.balance);
                        encumbered = encumbered.saturating_add(b.encumbered_balance);
                    }
                }
                Ok(((
                    free.to_le_bytes().to_vec(),
                    reserved.to_le_bytes().to_vec(),
                    encumbered.to_le_bytes().to_vec(),
                ),))
            },
        )?;
        inst.func_wrap(
            "emit-sealed-output",
            |store, (value_le, env): (Vec<u8>, WitSealedNoteEnvelope)| -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
                let Ok(arr) = <[u8; 16]>::try_from(value_le.as_slice()) else {
                    return Ok((Err("value_le must be 16 bytes".to_string()),));
                };
                let value = u128::from_le_bytes(arr);
                let addr = store.data().frame.contract_address;
                let mut w = store.data().world.lock().unwrap();
                let bal = w.custody_free.entry(addr).or_default();
                if *bal < value {
                    return Ok((Err("insufficient free custody balance".to_string()),));
                }
                *bal -= value;
                let mut h = Sha3_256::new();
                h.update(&env.spend_pk);
                h.update(&env.blinding);
                h.update(arr);
                Ok((Ok(h.finalize().to_vec()),))
            },
        )?;
        inst.func_wrap("burn-custody", |store, (value_le,): (Vec<u8>,)| -> wasmtime::Result<(Result<(), String>,)> {
            let Ok(arr) = <[u8; 16]>::try_from(value_le.as_slice()) else {
                return Ok((Err("value_le must be 16 bytes".to_string()),));
            };
            let value = u128::from_le_bytes(arr);
            let addr = store.data().frame.contract_address;
            let mut w = store.data().world.lock().unwrap();
            let bal = w.custody_free.entry(addr).or_default();
            if *bal < value {
                return Ok((Err("insufficient free custody balance".to_string()),));
            }
            *bal -= value;
            Ok((Ok(()),))
        })?;
        inst.func_wrap(
            "reserve-bucket",
            |store, (bid, owner, benef, amount_le, exp): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, u64)| -> wasmtime::Result<(Result<(), String>,)> {
                let Ok(bucket_id) = <[u8; 32]>::try_from(bid.as_slice()) else {
                    return Ok((Err("bucket-id must be 32 bytes".to_string()),));
                };
                let Ok(owner_id) = <[u8; 32]>::try_from(owner.as_slice()) else {
                    return Ok((Err("owner-id must be 32 bytes".to_string()),));
                };
                let Ok(beneficiary_id) = <[u8; 32]>::try_from(benef.as_slice()) else {
                    return Ok((Err("beneficiary-id must be 32 bytes".to_string()),));
                };
                let Ok(arr) = <[u8; 16]>::try_from(amount_le.as_slice()) else {
                    return Ok((Err("amount-le must be 16 bytes".to_string()),));
                };
                let amt = u128::from_le_bytes(arr);
                let addr = store.data().frame.contract_address;
                let mut w = store.data().world.lock().unwrap();
                let bal = w.custody_free.entry(addr).or_default();
                if *bal < amt {
                    return Ok((Err("insufficient free custody balance".to_string()),));
                }
                *bal -= amt;
                let epoch = w.cheatcodes.epoch;
                w.custody_buckets.insert(
                    (addr, bucket_id),
                    CustodyBucket {
                        bucket_id,
                        epoch,
                        owner_id,
                        beneficiary_id,
                        balance: amt,
                        encumbered_balance: 0,
                        acceptance_expiry: exp,
                        final_reclaim_height: 0,
                        state: 0,
                    },
                );
                Ok((Ok(()),))
            },
        )?;
        inst.func_wrap("get-bucket", |store, (bid,): (Vec<u8>,)| -> wasmtime::Result<(Option<WitBucketInfo>,)> {
            let Ok(bucket_id) = <[u8; 32]>::try_from(bid.as_slice()) else {
                return Ok((None,));
            };
            let addr = store.data().frame.contract_address;
            let w = store.data().world.lock().unwrap();
            let info = w.custody_buckets.get(&(addr, bucket_id)).map(|b| WitBucketInfo {
                bucket_id: b.bucket_id.to_vec(),
                epoch: b.epoch,
                owner_id: b.owner_id.to_vec(),
                beneficiary_id: b.beneficiary_id.to_vec(),
                balance_le: b.balance.to_le_bytes().to_vec(),
                encumbered_balance_le: b.encumbered_balance.to_le_bytes().to_vec(),
                acceptance_expiry: b.acceptance_expiry,
                final_reclaim_height: b.final_reclaim_height,
                state: match b.state {
                    0 => WitBucketState::Active,
                    1 => WitBucketState::Draining,
                    _ => WitBucketState::Closed,
                },
            });
            Ok((info,))
        })?;
        inst.func_wrap("resize-bucket", |_store, (_bid, _new_amt, _exp): (Vec<u8>, Vec<u8>, Option<u64>)| -> wasmtime::Result<(Result<(), String>,)> {
            Ok((Ok(()),))
        })?;
        inst.func_wrap("encumber-bucket", |_store, (_bid, _add, _reclaim): (Vec<u8>, Vec<u8>, u64)| -> wasmtime::Result<(Result<(), String>,)> {
            Ok((Ok(()),))
        })?;
        inst.func_wrap("unencumber-bucket", |_store, (_bid, _sub): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<(Result<(), String>,)> {
            Ok((Ok(()),))
        })?;
        inst.func_wrap("expire-encumbrance", |_store, (_bid,): (Vec<u8>,)| -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
            Ok((Ok(0u128.to_le_bytes().to_vec()),))
        })?;
        inst.func_wrap(
            "payout-from-bucket-sealed",
            |_store, (_bid, val_le, _enc, _env): (Vec<u8>, Vec<u8>, Vec<u8>, WitSealedNoteEnvelope)| -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
                Ok((Ok(Sha3_256::digest(&val_le).to_vec()),))
            },
        )?;
        inst.func_wrap(
            "payout-from-bucket-push",
            |_store, (_bid, val_le, _enc, _ek, _spk, _memo): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)| -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
                Ok((Ok(Sha3_256::digest(&val_le).to_vec()),))
            },
        )?;
        inst.func_wrap("burn-from-bucket", |_store, (_bid, _val, _enc): (Vec<u8>, Vec<u8>, Vec<u8>)| -> wasmtime::Result<(Result<(), String>,)> {
            Ok((Ok(()),))
        })?;
        inst.func_wrap("release-bucket-to-free", |_store, (_bid, _val): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<(Result<(), String>,)> {
            Ok((Ok(()),))
        })?;
        inst.func_wrap("rebalance-buckets-batch", |_store, (_ops,): (Vec<WitRebalanceOp>,)| -> wasmtime::Result<(Result<(), String>,)> {
            Ok((Ok(()),))
        })?;
        inst.func_wrap("close-bucket", |_store, (_bid,): (Vec<u8>,)| -> wasmtime::Result<(Result<(), String>,)> {
            Ok((Ok(()),))
        })?;
        inst.func_wrap(
            "recycle-bucket",
            |_store, (_bid, _owner, _benef, _amt, _exp): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, u64)| -> wasmtime::Result<(Result<(), String>,)> {
                Ok((Ok(()),))
            },
        )?;
    }

    // 6. solid:chain-ctx/custody-notes@0.1.0 (FIP-115 Mode B)
    {
        let mut inst = linker.instance("solid:chain-ctx/custody-notes@0.1.0")?;
        inst.func_wrap("accept-custody-note", |store, (): ()| -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
            let addr = store.data().frame.contract_address;
            let val_cm = store.data().frame.attached_value_commitment;
            let mut w = store.data().world.lock().unwrap();
            let h = w.cheatcodes.block_height;
            let note_cm: [u8; 32] = Sha3_256::new()
                .chain_update(addr)
                .chain_update(val_cm)
                .chain_update(h.to_le_bytes())
                .finalize()
                .into();
            w.custody_notes.insert((addr, note_cm), CustodyNoteRecord { note_cm, val_cm, created_height: h });
            Ok((Ok(note_cm.to_vec()),))
        })?;
        inst.func_wrap("get-custody-note", |store, (cm,): (Vec<u8>,)| -> wasmtime::Result<(Option<WitCustodyNoteInfo>,)> {
            let Ok(note_cm) = <[u8; 32]>::try_from(cm.as_slice()) else {
                return Ok((None,));
            };
            let addr = store.data().frame.contract_address;
            let w = store.data().world.lock().unwrap();
            Ok((w.custody_notes.get(&(addr, note_cm)).map(|r| WitCustodyNoteInfo {
                note_cm: r.note_cm.to_vec(),
                val_cm: r.val_cm.to_vec(),
                created_height: r.created_height,
            }),))
        })?;
        inst.func_wrap(
            "transform-custody-notes",
            |store, (in_cms, _consume, out_val_cms, _user_notes, _burn, _proof): (Vec<Vec<u8>>, bool, Vec<Vec<u8>>, Vec<WitSealedHiddenOutput>, Vec<u8>, Vec<u8>)| -> wasmtime::Result<(Result<Vec<Vec<u8>>, String>,)> {
                let addr = store.data().frame.contract_address;
                let mut w = store.data().world.lock().unwrap();
                for cm in in_cms {
                    if let Ok(arr) = <[u8; 32]>::try_from(cm.as_slice()) {
                        w.custody_notes.remove(&(addr, arr));
                        w.cheatcodes.spent_nullifiers.insert(arr);
                    }
                }
                let h = w.cheatcodes.block_height;
                let mut created = Vec::new();
                for vcm in out_val_cms {
                    let note_cm: [u8; 32] = Sha3_256::new().chain_update(addr).chain_update(&vcm).chain_update(h.to_le_bytes()).finalize().into();
                    let mut val_cm = [0u8; 32];
                    val_cm[..vcm.len().min(32)].copy_from_slice(&vcm[..vcm.len().min(32)]);
                    w.custody_notes.insert((addr, note_cm), CustodyNoteRecord { note_cm, val_cm, created_height: h });
                    created.push(note_cm.to_vec());
                }
                Ok((Ok(created),))
            },
        )?;
        inst.func_wrap_async(
            "forward-custody-note",
            |store, (note_cm_bytes, target_bytes, payload): (Vec<u8>, Vec<u8>, Vec<u8>)| {
                Box::new(async move {
                    let Ok(target) = <[u8; 32]>::try_from(target_bytes.as_slice()) else {
                        return Ok((Err("forward-custody-note target must be 32 bytes".to_string()),));
                    };
                    let Ok(note_cm) = <[u8; 32]>::try_from(note_cm_bytes.as_slice()) else {
                        return Ok((Err("forward-custody-note note_cm must be 32 bytes".to_string()),));
                    };
                    let vm = store.data().vm.clone();
                    let world = store.data().world.clone();
                    let parent = store.data().frame.clone();
                    let val_cm = {
                        let mut w = world.lock().unwrap();
                        w.custody_notes
                            .remove(&(parent.contract_address, note_cm))
                            .map(|r| r.val_cm)
                            .unwrap_or([0u8; 32])
                    };
                    let child = CallFrame {
                        contract_address: target,
                        caller_tag: parent.contract_address,
                        disclosed_value: None,
                        attached_value_commitment: val_cm,
                        is_static: false,
                        depth: parent.depth + 1,
                    };
                    let fuel = store.get_fuel().unwrap_or(DEFAULT_TEST_FUEL);
                    match vm.execute_call(world, child, payload, fuel).await {
                        Ok(ExecOutcome::Success { output, .. }) => Ok((Ok(output),)),
                        Ok(ExecOutcome::Reverted { reason, .. }) => Ok((Err(reason),)),
                        Err(e) => Ok((Err(e.to_string()),)),
                    }
                })
            },
        )?;
    }

    Ok(())
}
