//! In-process Fortitude WASI Preview 2 (`fort:contract@0.1.0`) execution runtime for native
//! Forlica testing, fuzzing, cheatcodes, and `anvil --network fortitude`.
//!
//! Aligned with production `fort-vm`, `fort-state`, `fort-crypto`, and `fort-zk`:
//! - Real NIST FIPS 204/205 post-quantum signature verifiers (`ml-dsa-65`, `ml-dsa-87`, `slh-dsa`)
//! - Real KoalaBear + Poseidon2-16 hashing, Merkle compression, and note commitments
//! - Real Plonky3 STARK verification (`verify-stark` Leaf + FIP-114 L2 & Mode B `CustodyTransformAir`)
//! - Full FIP-115 Mode A & Mode B host custody and bucket state machine with conservation invariants
//! - Strict `is_static` enforcement across every mutating storage, event, call, and custody hostcall
//! - Exact EIP-2200/2929 slot gas, `PqFuelSchedule`, `StateFuelSchedule`, and child-to-parent fuel debiting
//! - Protocol V12 creator/copier-only `0x00000000` init guards and non-mutating `delegate-call`

use crate::{
    address::{FortAddress, derive_tag40, verify_tag40},
    cheatcodes::{
        BLOCKS_PER_EPOCH, CheatcodeState, FortCheatcode, MS_PER_BLOCK, decode_cheatcode,
        is_fort_vm_address,
    },
    compiler::CompiledForlicaContract,
    crypto::{
        CANONICAL_SEALED_AEAD_BYTES, FUEL_CUSTODY_MUTATE, FUEL_CUSTODY_NOTE_ACCEPT,
        FUEL_CUSTODY_NOTE_READ, FUEL_CUSTODY_PUSH_PAYOUT, FUEL_CUSTODY_READ,
        FUEL_CUSTODY_REBALANCE_BASE, FUEL_CUSTODY_REBALANCE_PER_OP, FUEL_CUSTODY_RESERVE_NEW,
        FUEL_CUSTODY_RESIZE_RECYCLE, FUEL_CUSTODY_SEALED_PAYOUT, FUEL_CUSTODY_TRANSFORM_BASE,
        FUEL_CUSTODY_TRANSFORM_PER_KIB, INIT_SELECTOR, KEM_ALG_ML_KEM_1024,
        MAX_BUCKETS_PER_CONTRACT, MAX_CRYPTO_INPUT_BYTES, MAX_DELEGATE_PAYLOAD_BYTES,
        MAX_EXTENSION_WINDOW, MAX_MEMO_BYTES, MAX_PUBKEY_BYTES, MAX_REBALANCE_OPS,
        MAX_RETURN_DATA_BYTES, MAX_SEALED_AEAD_BYTES, MAX_SIG_BYTES, MAX_STARK_PROOF_BYTES,
        MAX_STORAGE_KEY_BYTES, MAX_STORAGE_VALUE_BYTES, MIN_BUCKET_AMOUNT, ML_KEM_1024_EK_BYTES,
        NATIVE_FORT_ASSET_ID, PqFuelSchedule, SEALED_EK_HEADER_BYTES, SEALED_KEM_HEADER_CT_BYTES,
        SigAlg, StateFuelSchedule, compute_note_commitment, derive_and_validate_stealth_pk_hash,
        derive_wallet_caller_tag, encapsulate_mlkem1024_deterministic, host_copy_fuel,
        is_l1_sponsor_registry, sha3_256, validate_koala_spend_pk, verify_signature,
    },
    zk::{
        CustodyTransformPublic, L2_STMT_MAGIC, L2_STMT_MAGIC_V2,
        MAX_CUSTODY_TRANSFORM_PROOF_BYTES, compute_custody_transform_context_hash_v3_raw,
        hash_bytes_to_koala_bytes32, koala_leaf_verifier_id, koala_merkle_hash_bytes32_strict,
        peek_l2_proof_weight, try_koala_compute_custody_note_commitment_bytes,
        verify_custody_transform, verify_host_stark_with_l2_and_context,
    },
};
use eyre::{Result, eyre};
use sha3::{Digest, Keccak256, Sha3_256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
};
use wasmtime::{
    Config as WasmConfig, Engine, Store, StoreContextMut, Trap,
    component::{Component, ComponentType, Lift, Linker, Lower},
};

/// Default per-call deterministic fuel ceiling (matches consensus `FortVm` 10M default).
pub const DEFAULT_TEST_FUEL: u64 = 10_000_000;
const MAX_CALL_DEPTH: u8 = 8;

/// Two-byte zero prefix identifying a child-contract event envelope `[0x00, 0x00] || emitter[32] || record`
/// matching `fort-vm/src/slots.rs::CHILD_EVENT_MAGIC`.
pub const CHILD_EVENT_MAGIC: [u8; 2] = [0x00, 0x00];

const ZERO_WORD: [u8; 32] = [0u8; 32];
const SLOT_COLD: u64 = 2_100;
const SLOT_WARM: u64 = 100;
const SLOT_SET: u64 = 20_000;
const SLOT_RESET: u64 = 5_000 - SLOT_COLD;
const SLOT_CLEAR: i64 = 4_800;
const CLONE_CONTRACT_BASE_FUEL: u64 = 32_000;
const MAX_CLONES_PER_TX: usize = 64;
const MAX_EVENTS_PER_TX: usize = 64;
const MAX_EVENT_BYTES_PER_TX: usize = 4_096;

// FIP-117: Protocol V15 Native Deferred Execution consensus constants.
const DEFERRED_SLOT_MS: u64 = 1_000;
const MAX_DEFERRED_PER_SLOT: usize = 32;
const MAX_DEFERRED_GAS_PER_SLOT: u64 = 16_000_000;
const MAX_DEFERRED_PER_BLOCK: usize = 64;
const MAX_DEFERRED_GAS_PER_BLOCK: u64 = 32_000_000;
const MAX_DEFERRED_GLOBAL: usize = 65_536;
const MAX_DEFERRED_PER_CONTRACT: usize = 256;
const MAX_DEFERRED_HORIZON_SLOTS: u64 = 31_536_000;
const MAX_DEFERRED_OVERFLOW_SLOTS: u64 = 60;
const DEFERRED_HORIZON_FUEL_PER_HOUR: u64 = 500;
const DEFERRED_OCCUPANCY_CONGESTION_START_PCT: usize = 25;
const DEFERRED_OCCUPANCY_FUEL_QUAD_UNIT: u64 = 1_000;
const MAX_DEFERRED_PARAMS_BYTES: usize = 4_096;
const MIN_DEFERRED_GAS_LIMIT: u64 = 50_000;
const DEFAULT_DEFERRED_GAS_LIMIT: u64 = 500_000;
const MAX_DEFERRED_GAS_LIMIT: u64 = 8_000_000;
const DEFERRED_SCHEDULE_OVERHEAD_FUEL: u64 = 25_000;
const DEFERRED_FEE_PER_FUEL: u128 = 1_000_000;
const MAX_DEFERRED_INLINE_DEPTH: u8 = 4;
const FUEL_DEFERRED_IN_CONTEXT: u64 = 200;
const FUEL_DEFERRED_ENTER_OPCODE: u64 = 1_000;
const FUEL_DEFERRED_INLINE_DISPATCH: u64 = 5_000;

#[inline]
fn deferred_scheduling_surcharge_fuel(delta_slots: u64, total_pending: usize) -> u64 {
    let horizon_hours = delta_slots / 3_600;
    let horizon_fuel = horizon_hours.saturating_mul(DEFERRED_HORIZON_FUEL_PER_HOUR);
    let occ_pct = total_pending.saturating_mul(100) / MAX_DEFERRED_GLOBAL.max(1);
    let excess_pct = occ_pct.saturating_sub(DEFERRED_OCCUPANCY_CONGESTION_START_PCT) as u64;
    let occupancy_fuel = excess_pct
        .saturating_mul(excess_pct)
        .saturating_mul(DEFERRED_OCCUPANCY_FUEL_QUAD_UNIT);
    horizon_fuel.saturating_add(occupancy_fuel)
}

/// Consensus-committed FIP-117 deferred execution entry stored in [`WorldState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredExecution {
    pub defer_id: [u8; 32],
    pub target_slot: u64,
    pub seq: u64,
    pub scheduled_timestamp_ms: u64,
    pub effective_contract: [u8; 32],
    pub guard_opcode: Option<u32>,
    pub body_opcode: u32,
    pub parameters: Vec<u8>,
    pub gas_limit: u64,
    pub prepaid_fort: u128,
    pub scheduled_height: u64,
    /// `DEFERRED-001` Option 1 (`V17`): `true` iff scheduled as a nested timer from contract
    /// custody (`deferred_phase_funding`); wallet/sponsor-funded timers burn 100% on settlement.
    pub funded_from_custody: bool,
    /// `DEFERRED-001` (`V17`): `true` for V17+ entries whose state-root commitment binds
    /// `funded_from_custody` (`v2` entry commitment parity with `fort-state`).
    pub v17_entry: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct DeferredFrameCtx {
    in_deferred_context: bool,
    deferred_phase_funding: bool,
    deferred_authorized_opcode: Option<u32>,
    deferred_opcode_entered: bool,
    deferred_inline_depth: u8,
    in_cloned_init: bool,
    deferred_origin_hash: [u8; 32],
}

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

/// Host-owned per-contract FIP-115 Mode A aggregate custody state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContractCustodyState {
    pub custody_balance: u128,
    pub reserved_total: u128,
    pub active_bucket_count: u32,
}

impl ContractCustodyState {
    pub fn free_balance(&self) -> std::result::Result<u128, String> {
        self.custody_balance
            .checked_sub(self.reserved_total)
            .ok_or_else(|| "corrupt custody state: reserved_total > custody_balance".to_string())
    }

    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.reserved_total > self.custody_balance {
            return Err(format!(
                "custody invariant violated: reserved_total ({}) > custody_balance ({})",
                self.reserved_total, self.custody_balance
            ));
        }
        if self.active_bucket_count > MAX_BUCKETS_PER_CONTRACT {
            return Err(format!(
                "custody active_bucket_count {} exceeds cap {MAX_BUCKETS_PER_CONTRACT}",
                self.active_bucket_count
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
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

impl CustodyBucket {
    pub fn effective_state(&self, block_height: u64) -> WitBucketState {
        match self.state {
            2 => WitBucketState::Closed,
            1 => WitBucketState::Draining,
            _ => {
                if block_height >= self.acceptance_expiry {
                    WitBucketState::Draining
                } else {
                    WitBucketState::Active
                }
            }
        }
    }

    pub fn unencumbered_balance(&self) -> std::result::Result<u128, String> {
        self.balance
            .checked_sub(self.encumbered_balance)
            .ok_or_else(|| "corrupt bucket: encumbered_balance > balance".to_string())
    }

    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.epoch < 1 {
            return Err("bucket epoch must be >= 1".to_string());
        }
        if self.encumbered_balance > self.balance {
            return Err(format!(
                "bucket encumbered_balance ({}) > balance ({})",
                self.encumbered_balance, self.balance
            ));
        }
        if self.final_reclaim_height < self.acceptance_expiry {
            return Err("bucket final_reclaim_height < acceptance_expiry".to_string());
        }
        if self.final_reclaim_height > self.acceptance_expiry.saturating_add(MAX_EXTENSION_WINDOW) {
            return Err("bucket final_reclaim_height exceeds MAX_EXTENSION_WINDOW".to_string());
        }
        if self.state == 2 && (self.balance != 0 || self.encumbered_balance != 0) {
            return Err("closed bucket must have zero balance and encumbered_balance".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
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
    /// Protocol V12 pending creator/copier initialization lock: `contract_addr -> creator_tag`.
    pub pending_creator_init: BTreeMap<[u8; 32], [u8; 32]>,
    /// 32-byte word slot storage: `(contract_addr, slot_key) -> word` (includes FIP-4 `load-bytes`/`store-bytes`).
    pub slots: BTreeMap<([u8; 32], [u8; 32]), [u8; 32]>,
    /// Legacy KV storage: `(contract_addr, key) -> bytes`.
    pub kv: BTreeMap<([u8; 32], Vec<u8>), Vec<u8>>,
    /// Contract FIP-115 Mode A custody accounting.
    pub custody_states: BTreeMap<[u8; 32], ContractCustodyState>,
    /// Contract FIP-115 Mode A buckets: `(contract_addr, bucket_id) -> bucket`.
    pub custody_buckets: BTreeMap<([u8; 32], [u8; 32]), CustodyBucket>,
    /// Contract FIP-115 Mode B custody notes: `(contract_addr, note_cm) -> record`.
    pub custody_notes: BTreeMap<([u8; 32], [u8; 32]), CustodyNoteRecord>,
    /// Permanently spent Mode B custody note commitments.
    pub spent_custody_notes: BTreeSet<[u8; 32]>,
    /// Total native FORT burned via FIP-115 Mode A `burn-custody` / `burn-from-bucket`.
    pub custody_burned: u128,
    /// Total native FORT burned via FIP-115 Mode B `transform-custody-notes`.
    pub mode_b_custody_burned: u128,
    /// Monotonic shielded payout sequence counter for deterministic push payouts.
    pub emit_seq: u32,
    /// Emitted events collected during calls: `(emitter_addr, stored_record)`.
    pub events: Vec<([u8; 32], Vec<u8>)>,
    /// Cheatcode & block metadata state.
    pub cheatcodes: CheatcodeState,
    /// Chain ID bound into `FTL2ST02`/`FTL2PF02` (`ZK-010`) and Mode B `FTCSTY01` (`FOUNDRY-002`).
    pub chain_id: u64,
    /// Genesis hash bound into Mode B `FTCSTY01` (`compute_custody_transform_context_hash_v3_raw`, `FOUNDRY-002`).
    pub genesis_hash: [u8; 32],
    /// Current transaction hash bound into `derive_defer_id` (`FOUNDRY-004`).
    pub tx_hash: [u8; 32],
    /// Monotonic deployment nonce for deterministic `vm.deployArtifact` salts.
    pub deploy_nonce: u64,
    /// Pending FIP-117 deferred executions keyed by `(target_slot, seq)`.
    pub deferred_executions: BTreeMap<(u64, u64), DeferredExecution>,
    /// Monotonic global FIP-117 deferred sequence counter.
    pub deferred_next_seq: u64,
    /// Total prepaid FORT currently held in FIP-117 deferred escrow.
    pub deferred_escrow_total: u128,
    /// Total prepaid FORT burned by FIP-117 settlement (`DEFERRED-001` Option 1) & cancellation.
    pub deferred_fee_burned: u128,
}

impl WorldState {
    pub fn new() -> Self {
        Self {
            cheatcodes: CheatcodeState::new(),
            chain_id: crate::MARANAIA_CHAIN_ID,
            genesis_hash: crate::default_genesis_hash(crate::MARANAIA_CHAIN_ID),
            ..Self::default()
        }
    }

    /// Returns `(custody_balance, reserved_total, free_balance)` for `addr`.
    pub fn custody_balances(&self, addr: &[u8; 32]) -> std::result::Result<(u128, u128, u128), String> {
        let cs = self.custody_states.get(addr).cloned().unwrap_or_default();
        let free = cs.free_balance()?;
        Ok((cs.custody_balance, cs.reserved_total, free))
    }

    /// Credits free custody balance to `addr` (e.g., for test setup or accepted deposits).
    pub fn credit_custody(&mut self, addr: [u8; 32], amount: u128) -> std::result::Result<(), String> {
        let cs = self.custody_states.entry(addr).or_default();
        cs.custody_balance = cs
            .custody_balance
            .checked_add(amount)
            .ok_or_else(|| "custody_balance overflow".to_string())?;
        cs.validate()
    }

    /// Computes a deterministic SHA3-256 state root over accounts, slots, KV entries,
    /// custody states/buckets/notes, and spent nullifiers.
    pub fn compute_state_root(&self) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(b"FORTITUDE_STATE_ROOT_V2");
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
        for ((addr, key), val) in &self.kv {
            h.update(b"K");
            h.update(addr);
            h.update((key.len() as u64).to_le_bytes());
            h.update(key);
            h.update((val.len() as u64).to_le_bytes());
            h.update(val);
        }
        for (addr, cs) in &self.custody_states {
            if cs.custody_balance != 0 || cs.reserved_total != 0 || cs.active_bucket_count != 0 {
                h.update(b"C");
                h.update(addr);
                h.update(cs.custody_balance.to_le_bytes());
                h.update(cs.reserved_total.to_le_bytes());
                h.update(cs.active_bucket_count.to_le_bytes());
            }
        }
        for ((addr, bid), b) in &self.custody_buckets {
            h.update(b"B");
            h.update(addr);
            h.update(bid);
            h.update(b.epoch.to_le_bytes());
            h.update(b.balance.to_le_bytes());
            h.update(b.encumbered_balance.to_le_bytes());
            h.update([b.state]);
        }
        for ((addr, cm), rec) in &self.custody_notes {
            h.update(b"M");
            h.update(addr);
            h.update(cm);
            h.update(rec.val_cm);
        }
        for nf in &self.cheatcodes.spent_nullifiers {
            h.update(b"N");
            h.update(nf);
        }
        if !self.deferred_executions.is_empty()
            || self.deferred_next_seq > 0
            || self.deferred_escrow_total > 0
        {
            h.update(b"D");
            h.update(self.deferred_next_seq.to_le_bytes());
            h.update(self.deferred_escrow_total.to_le_bytes());
            for ((slot, seq), e) in &self.deferred_executions {
                h.update(slot.to_le_bytes());
                h.update(seq.to_le_bytes());
                h.update(e.defer_id);
                h.update(e.effective_contract);
                h.update(e.body_opcode.to_le_bytes());
                h.update(e.gas_limit.to_le_bytes());
                h.update(e.prepaid_fort.to_le_bytes());
                if e.v17_entry {
                    h.update(b"v2");
                    h.update([u8::from(e.funded_from_custody)]);
                }
            }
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

const MAX_TRANSIENT_SLOTS: usize = 4_096;

#[derive(Debug, Clone, Default)]
struct SlotJournal {
    original: BTreeMap<([u8; 32], [u8; 32]), [u8; 32]>,
    /// EIP-1153 transaction-local transient storage (`FORLICA-002`) scoped per `(contract, slot)`.
    transient: BTreeMap<([u8; 32], [u8; 32]), [u8; 32]>,
    credits: i64,
    deferred_prepaid_fuel: u64,
    deferred_surcharge_fuel: u64,
    root_contract: Option<[u8; 32]>,
    event_count: usize,
    event_bytes: usize,
    cloned_count: usize,
}

impl SlotJournal {
    fn with_root(root: [u8; 32]) -> Self {
        Self { root_contract: Some(root), ..Self::default() }
    }

    /// EIP-3529 refund capped at 20% of execution fuel (excluding deferred prepaid & surcharge fuel).
    fn refund(&self, gross: u64) -> u64 {
        let eligible = gross
            .saturating_sub(self.deferred_prepaid_fuel)
            .saturating_sub(self.deferred_surcharge_fuel);
        (self.credits.max(0) as u64).min(eligible / 5)
    }

    fn merge_warm_slots_from(&mut self, other: &SlotJournal) {
        for (&k, &v) in &other.original {
            self.original.entry(k).or_insert(v);
        }
    }
}

#[inline]
fn eip150_child_fuel(remaining: u64, gas_cap: Option<u64>) -> u64 {
    let max_forward = remaining.saturating_sub(remaining / 64);
    match gas_cap {
        Some(cap) => max_forward.min(cap),
        None => max_forward,
    }
}

/// Shared per-call attachment consumption flags.
///
/// Passed by shared `Arc<Mutex<_>>` across `delegate-call` (with savepoint/rollback on revert) so
/// a contract and its delegate-called implementation can never double-accept the same attached
/// Mode A value or Mode B `CustodyNote`, matching `fort-vm`.
#[derive(Debug, Clone, Copy, Default)]
struct AttachmentConsumption {
    accepted_attached_value: bool,
    custody_note_consumed: bool,
}

struct StoreData {
    vm: FortitudeVm,
    world: Arc<Mutex<WorldState>>,
    frame: CallFrame,
    is_init_frame: bool,
    has_mode_b_deposit: bool,
    attachment: Arc<Mutex<AttachmentConsumption>>,
    deferred: DeferredFrameCtx,
    out_of_fuel: bool,
    slot_journal: Arc<Mutex<SlotJournal>>,
    pq_fuel: PqFuelSchedule,
    state_fuel: StateFuelSchedule,
}

struct InternalExecResult {
    outcome: ExecOutcome,
    out_of_fuel: bool,
    accepted_attached_value: bool,
    custody_note_consumed: bool,
}

/// Restores contract/custody world state from `snapshot` while preserving consumed one-shot
/// cheatcodes (`expect_revert`, `next_prank_*`, `next_attached_value`) so a reverting child call
/// under `vm.expectRevert()` never resurrects already-consumed cheatcodes.
fn restore_world_preserving_consumed_cheatcodes(
    world: &Arc<Mutex<WorldState>>,
    mut snapshot: WorldState,
) {
    let mut w = world.lock().unwrap();
    snapshot.cheatcodes.expect_revert = w.cheatcodes.expect_revert.clone();
    snapshot.cheatcodes.next_prank_tag = w.cheatcodes.next_prank_tag;
    snapshot.cheatcodes.next_prank_wallet_seed = w.cheatcodes.next_prank_wallet_seed;
    snapshot.cheatcodes.next_attached_value = w.cheatcodes.next_attached_value;
    snapshot.cheatcodes.active_prank_tag = w.cheatcodes.active_prank_tag;
    snapshot.cheatcodes.active_prank_tag_target = w.cheatcodes.active_prank_tag_target;
    snapshot.cheatcodes.active_prank_wallet_seed = w.cheatcodes.active_prank_wallet_seed;
    *w = snapshot;
}

/// Wraps a child-contract event with `[0x00, 0x00] || emitter[32]` unless already wrapped.
pub fn wrap_child_event(emitter: [u8; 32], record: Vec<u8>) -> Vec<u8> {
    if record.len() >= 34
        && record[0] == CHILD_EVENT_MAGIC[0]
        && record[1] == CHILD_EVENT_MAGIC[1]
    {
        return record;
    }
    let mut wrapped = Vec::with_capacity(2 + 32 + record.len());
    wrapped.extend_from_slice(&CHILD_EVENT_MAGIC);
    wrapped.extend_from_slice(&emitter);
    wrapped.extend_from_slice(&record);
    wrapped
}

/// Unwraps a child-contract event envelope if present.
pub fn unwrap_event_emitter(raw: &[u8]) -> (Option<[u8; 32]>, &[u8]) {
    if raw.len() >= 34 && raw[0] == CHILD_EVENT_MAGIC[0] && raw[1] == CHILD_EVENT_MAGIC[1] {
        let mut addr = [0u8; 32];
        addr.copy_from_slice(&raw[2..34]);
        (Some(addr), &raw[34..])
    } else {
        (None, raw)
    }
}

fn consume_host_fuel(
    store: &mut StoreContextMut<'_, StoreData>,
    cost: u64,
) -> wasmtime::Result<()> {
    let rem = store.get_fuel()?;
    if rem < cost {
        let _ = store.set_fuel(0);
        store.data_mut().out_of_fuel = true;
        return Err(wasmtime::Error::from(Trap::OutOfFuel));
    }
    store.set_fuel(rem - cost)?;
    Ok(())
}

fn guard_fixed_slice(
    store: &mut StoreContextMut<'_, StoreData>,
    raw: &[u8],
    label: &str,
) -> wasmtime::Result<()> {
    if raw.len() > 64 {
        let _ = consume_host_fuel(store, host_copy_fuel(raw.len()));
        return Err(wasmtime::Error::msg(format!(
            "{label} length {} exceeds host fixed-argument cap (64 bytes)",
            raw.len()
        )));
    }
    Ok(())
}

#[inline]
fn ensure_not_static(frame: &CallFrame, op: &str) -> std::result::Result<(), String> {
    if frame.is_static {
        return Err(format!("static-call: {op} forbidden in read-only context"));
    }
    Ok(())
}

fn parse_bytes32(raw: &[u8], label: &str) -> std::result::Result<[u8; 32], String> {
    raw.try_into()
        .map_err(|_| format!("{label} must be 32 bytes, got {}", raw.len()))
}

fn parse_u128_le(raw: &[u8], label: &str) -> std::result::Result<u128, String> {
    let arr: [u8; 16] = raw
        .try_into()
        .map_err(|_| format!("{label} must be 16-byte u128 LE, got {}", raw.len()))?;
    Ok(u128::from_le_bytes(arr))
}

fn word(data: Vec<u8>) -> wasmtime::Result<[u8; 32]> {
    data.try_into()
        .map_err(|_| wasmtime::Error::msg("expected a 32-byte slot word"))
}

fn slot_transition(original: [u8; 32], current: [u8; 32], new: [u8; 32]) -> (u64, i64) {
    if current == new {
        return (SLOT_WARM, 0);
    }
    if current == original {
        return if original == ZERO_WORD {
            (SLOT_SET, 0)
        } else {
            (SLOT_RESET, if new == ZERO_WORD { SLOT_CLEAR } else { 0 })
        };
    }
    let mut refund = 0i64;
    if original != ZERO_WORD {
        if current == ZERO_WORD {
            refund -= SLOT_CLEAR;
        }
        if new == ZERO_WORD {
            refund += SLOT_CLEAR;
        }
    }
    if original == new {
        refund += (if original == ZERO_WORD { SLOT_SET } else { SLOT_RESET } - SLOT_WARM) as i64;
    }
    (SLOT_WARM, refund)
}

fn byte_length(head: [u8; 32]) -> wasmtime::Result<usize> {
    if head[31] & 1 == 0 && head[31] < 64 {
        let len = (head[31] / 2) as usize;
        if head[len..31].iter().any(|&b| b != 0) {
            return Err(wasmtime::Error::msg("invalid FIP-4 short bytes non-zero padding"));
        }
        return Ok(len);
    }
    let n = u32::from_be_bytes(head[28..].try_into().unwrap()) >> 1;
    if head[31] & 1 == 1 && head[..28] == [0; 28] && (32..=65_535).contains(&n) {
        return Ok(n as usize);
    }
    Err(wasmtime::Error::msg("invalid FIP-4 bytes header"))
}

fn increment_word(at: &mut [u8; 32]) {
    for byte in at.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

fn read_slot_metered(
    store: &mut StoreContextMut<'_, StoreData>,
    key: [u8; 32],
    write: bool,
) -> wasmtime::Result<([u8; 32], [u8; 32])> {
    let contract = store.data().frame.contract_address;
    let slot_key = (contract, key);
    let cold = !store.data().slot_journal.lock().unwrap().original.contains_key(&slot_key);
    consume_host_fuel(
        store,
        if cold {
            SLOT_COLD
        } else if write {
            0
        } else {
            SLOT_WARM
        },
    )?;
    if write && store.data().frame.is_static {
        return Err(wasmtime::Error::msg("static-call: storage write forbidden in read-only context"));
    }
    let current = store
        .data()
        .world
        .lock()
        .unwrap()
        .slots
        .get(&slot_key)
        .copied()
        .unwrap_or(ZERO_WORD);
    let mut j = store.data().slot_journal.lock().unwrap();
    let original = *j.original.entry(slot_key).or_insert(current);
    Ok((original, current))
}

fn write_slot_metered(
    store: &mut StoreContextMut<'_, StoreData>,
    key: [u8; 32],
    new: [u8; 32],
) -> wasmtime::Result<()> {
    consume_host_fuel(store, 0)?;
    if store.data().frame.is_static {
        return Err(wasmtime::Error::msg("static-call: storage write forbidden in read-only context"));
    }
    if store.get_fuel()? <= 2_300 {
        return consume_host_fuel(store, 2_301);
    }
    let (original, current) = read_slot_metered(store, key, true)?;
    let (charge, refund) = slot_transition(original, current, new);
    consume_host_fuel(store, charge)?;
    if new == current {
        return Ok(());
    }
    let contract = store.data().frame.contract_address;
    {
        let mut w = store.data().world.lock().unwrap();
        if new == ZERO_WORD {
            w.slots.remove(&(contract, key));
        } else {
            w.slots.insert((contract, key), new);
        }
    }
    store.data().slot_journal.lock().unwrap().credits += refund;
    Ok(())
}

fn apply_expect_revert(
    expected_revert: Option<Option<String>>,
    res: std::result::Result<Vec<u8>, String>,
) -> std::result::Result<Vec<u8>, String> {
    match (expected_revert, res) {
        (None, r) => r,
        (Some(exp), Ok(_)) => {
            let msg = match exp {
                Some(r) => format!("expected revert `{r}`, but call succeeded"),
                None => "expected revert, but call succeeded".to_string(),
            };
            Err(msg)
        }
        (Some(exp), Err(reason)) => {
            if let Some(substr) = exp
                && !reason.contains(&substr)
            {
                return Err(format!("expected revert containing `{substr}`, got `{reason}`"));
            }
            Ok(Vec::new())
        }
    }
}

fn truncate_error_reason(mut msg: String) -> String {
    if msg.len() > 1_024 {
        let mut end = 1_024;
        while !msg.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        msg.truncate(end);
    }
    msg
}

fn verify_and_build_sealed_note_cm(
    value: u128,
    env: &WitSealedNoteEnvelope,
) -> std::result::Result<[u8; 32], String> {
    let spend_pk = parse_bytes32(&env.spend_pk, "envelope.spend-pk")?;
    validate_koala_spend_pk(&spend_pk)?;
    let blinding = parse_bytes32(&env.blinding, "envelope.blinding")?;
    if env.kem_ciphertext.len() != SEALED_KEM_HEADER_CT_BYTES {
        return Err(format!(
            "envelope.kem-ciphertext must be {SEALED_KEM_HEADER_CT_BYTES} bytes (kem_alg=0x02 || mlkem1024_ct[1568]), got {}",
            env.kem_ciphertext.len()
        ));
    }
    if env.kem_ciphertext[0] != KEM_ALG_ML_KEM_1024 {
        return Err(format!(
            "FIP-118: envelope kem_alg 0x{:02x} != active ML-KEM-1024 (0x{KEM_ALG_ML_KEM_1024:02x})",
            env.kem_ciphertext[0]
        ));
    }
    if env.aead_ciphertext.len() != CANONICAL_SEALED_AEAD_BYTES
        || env.aead_ciphertext.len() > MAX_SEALED_AEAD_BYTES
    {
        return Err(format!(
            "envelope.aead-ciphertext must be {CANONICAL_SEALED_AEAD_BYTES} bytes (tag4 || mac32 || ct144), got {}",
            env.aead_ciphertext.len()
        ));
    }
    Ok(compute_note_commitment(value, &spend_pk, &NATIVE_FORT_ASSET_ID, &blinding))
}

#[allow(clippy::too_many_arguments)]
fn build_deterministic_push_note_cm(
    value: u128,
    tx_hash: [u8; 32],
    contract_addr: [u8; 32],
    seq: u32,
    recipient_ek: &[u8],
    spend_pk_bytes: &[u8],
    memo: &[u8],
    kem_domain: &[u8],
    blind_domain: &[u8],
) -> std::result::Result<[u8; 32], String> {
    let spend_pk = parse_bytes32(spend_pk_bytes, "spend-pk")?;
    validate_koala_spend_pk(&spend_pk)?;
    let viewing_ek = if recipient_ek.len() == SEALED_EK_HEADER_BYTES {
        if recipient_ek[0] != KEM_ALG_ML_KEM_1024 {
            return Err(format!(
                "FIP-118: recipient-ek kem_alg 0x{:02x} != active ML-KEM-1024 (0x{KEM_ALG_ML_KEM_1024:02x})",
                recipient_ek[0]
            ));
        }
        &recipient_ek[1..]
    } else if recipient_ek.len() == ML_KEM_1024_EK_BYTES {
        recipient_ek
    } else {
        return Err(format!(
            "recipient-ek must be {ML_KEM_1024_EK_BYTES}-byte ML-KEM-1024 key (or {SEALED_EK_HEADER_BYTES}-byte tagged 0x02 || ek), got {}",
            recipient_ek.len()
        ));
    };
    if memo.len() > MAX_MEMO_BYTES {
        return Err(format!("memo exceeds {MAX_MEMO_BYTES} bytes (got {})", memo.len()));
    }
    let mut kem_buf = Vec::with_capacity(kem_domain.len() + 1 + 32 + 32 + 4);
    kem_buf.extend_from_slice(kem_domain);
    kem_buf.push(KEM_ALG_ML_KEM_1024);
    kem_buf.extend_from_slice(&tx_hash);
    kem_buf.extend_from_slice(&contract_addr);
    kem_buf.extend_from_slice(&seq.to_le_bytes());
    let kem_seed = sha3_256(&kem_buf);

    let mut blind_buf = Vec::with_capacity(blind_domain.len() + 1 + 32 + 32 + 4);
    blind_buf.extend_from_slice(blind_domain);
    blind_buf.push(KEM_ALG_ML_KEM_1024);
    blind_buf.extend_from_slice(&tx_hash);
    blind_buf.extend_from_slice(&contract_addr);
    blind_buf.extend_from_slice(&seq.to_le_bytes());
    let blinding = sha3_256(&blind_buf);

    let (_kem_ct, shared_secret) = encapsulate_mlkem1024_deterministic(viewing_ek, &kem_seed)?;
    let stealth_pk_hash = derive_and_validate_stealth_pk_hash(&spend_pk, &shared_secret, &blinding)?;
    Ok(compute_note_commitment(value, &stealth_pk_hash, &NATIVE_FORT_ASSET_ID, &blinding))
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
        self.deploy_contract_with_creator_init(
            world,
            creator_tag,
            salt,
            component_wasm,
            init_payload,
            false,
            fuel_limit,
        )
        .await
    }

    /// Deploys raw WASI Preview 2 component bytes with explicit Protocol V12 `creator_init`
    /// enforcement (`FOUNDRY-007`).
    #[allow(clippy::too_many_arguments)]
    pub async fn deploy_contract_with_creator_init(
        &self,
        world: Arc<Mutex<WorldState>>,
        creator_tag: [u8; 32],
        salt: [u8; 32],
        component_wasm: Vec<u8>,
        init_payload: Option<Vec<u8>>,
        creator_init: bool,
        fuel_limit: u64,
    ) -> Result<(FortAddress, [u8; 32], Option<ExecOutcome>)> {
        let code_hash: [u8; 32] = Sha3_256::digest(&component_wasm).into();
        let addr = FortAddress::derive_contract(&creator_tag, &salt, &code_hash);
        {
            let mut w = world.lock().unwrap();
            w.code.insert(code_hash, component_wasm);
            w.accounts.insert(addr.0, code_hash);
            if creator_init || init_payload.is_some() {
                w.pending_creator_init.insert(addr.0, creator_tag);
            }
        }
        let init_outcome = if let Some(payload) = init_payload {
            let journal = Arc::new(Mutex::new(SlotJournal::with_root(addr.0)));
            let attachment = Arc::new(Mutex::new(AttachmentConsumption::default()));
            let res = self
                .execute_frame_internal(
                    world.clone(),
                    CallFrame {
                        contract_address: addr.0,
                        caller_tag: creator_tag,
                        disclosed_value: None,
                        attached_value_commitment: [0u8; 32],
                        is_static: false,
                        depth: 0,
                    },
                    addr.0,
                    true,
                    false,
                    payload,
                    fuel_limit,
                    journal,
                    attachment,
                    DeferredFrameCtx::default(),
                )
                .await?;
            if matches!(res.outcome, ExecOutcome::Success { .. }) {
                world.lock().unwrap().pending_creator_init.remove(&addr.0);
            }
            Some(res.outcome)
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
        let code_address = frame.contract_address;
        let is_init_frame = payload.len() >= 4 && payload[..4] == INIT_SELECTOR;
        let origin_hash = {
            let w = world.lock().unwrap();
            if is_init_frame {
                match w.pending_creator_init.get(&frame.contract_address) {
                    Some(&expected_creator) if expected_creator == frame.caller_tag => {}
                    Some(_) => {
                        return Ok(ExecOutcome::Reverted {
                            reason: "init (0x00000000) restricted to contract creator".to_string(),
                            fuel_used: 0,
                        });
                    }
                    None => {
                        return Ok(ExecOutcome::Reverted {
                            reason: "init (0x00000000) blocked: contract is not awaiting creator initialization".to_string(),
                            fuel_used: 0,
                        });
                    }
                }
            } else if w.pending_creator_init.contains_key(&frame.contract_address) {
                return Ok(ExecOutcome::Reverted {
                    reason: "contract awaiting creator init (0x00000000)".to_string(),
                    fuel_used: 0,
                });
            }
            if w.tx_hash != [0u8; 32] {
                w.tx_hash
            } else {
                let mut h = Sha3_256::new();
                h.update(b"LOCAL_TX_ORIGIN_V1");
                h.update(frame.contract_address);
                h.update(frame.caller_tag);
                h.update(&payload);
                h.update(w.cheatcodes.block_height.to_le_bytes());
                h.finalize().into()
            }
        };
        let journal = Arc::new(Mutex::new(SlotJournal::with_root(frame.contract_address)));
        let attachment = Arc::new(Mutex::new(AttachmentConsumption::default()));
        let res = self
            .execute_frame_internal(
                world.clone(),
                frame.clone(),
                code_address,
                is_init_frame,
                false,
                payload,
                fuel_limit,
                journal,
                attachment,
                DeferredFrameCtx {
                    deferred_origin_hash: origin_hash,
                    ..DeferredFrameCtx::default()
                },
            )
            .await?;
        if is_init_frame && matches!(res.outcome, ExecOutcome::Success { .. }) {
            world.lock().unwrap().pending_creator_init.remove(&frame.contract_address);
        }
        Ok(res.outcome)
    }

    /// Executes up to one block's bounded batch (`MAX_DEFERRED_PER_BLOCK` / `MAX_DEFERRED_GAS_PER_BLOCK`)
    /// of due FIP-117 deferred executions (`target_slot <= block_timestamp_ms / 1_000`) in strict
    /// deterministic `(target_slot, seq)` order.
    pub async fn process_due_deferred(&self, world: Arc<Mutex<WorldState>>) -> Result<usize> {
        // Save and temporarily clear interactive test cheatcodes (pranks, expectRevert, attached value)
        // so Phase 0 deferred executions never accidentally inherit ambient test pranks (FIP-117-09).
        let saved_cheatcodes = {
            let mut w = world.lock().unwrap();
            let saved = (
                w.cheatcodes.expect_revert.take(),
                w.cheatcodes.active_prank_wallet_seed.take(),
                w.cheatcodes.next_prank_wallet_seed.take(),
                w.cheatcodes.active_prank_tag.take(),
                w.cheatcodes.active_prank_tag_target.take(),
                w.cheatcodes.next_prank_tag.take(),
                w.cheatcodes.next_attached_value.take(),
                w.cheatcodes.active_gas_sponsor.take(),
            );
            saved
        };
        let result = self.process_due_deferred_inner(world.clone()).await;
        {
            let mut w = world.lock().unwrap();
            w.cheatcodes.expect_revert = saved_cheatcodes.0;
            w.cheatcodes.active_prank_wallet_seed = saved_cheatcodes.1;
            w.cheatcodes.next_prank_wallet_seed = saved_cheatcodes.2;
            w.cheatcodes.active_prank_tag = saved_cheatcodes.3;
            w.cheatcodes.active_prank_tag_target = saved_cheatcodes.4;
            w.cheatcodes.next_prank_tag = saved_cheatcodes.5;
            w.cheatcodes.next_attached_value = saved_cheatcodes.6;
            w.cheatcodes.active_gas_sponsor = saved_cheatcodes.7;
        }
        result
    }

    async fn process_due_deferred_inner(&self, world: Arc<Mutex<WorldState>>) -> Result<usize> {
        let due_slot = world.lock().unwrap().cheatcodes.block_timestamp_ms / DEFERRED_SLOT_MS;
        let due_entries: Vec<DeferredExecution> = {
            let w = world.lock().unwrap();
            let mut out = Vec::new();
            let mut gas_acc = 0u64;
            for (&(slot, _seq), entry) in w.deferred_executions.iter() {
                if slot > due_slot {
                    break;
                }
                if out.len() >= MAX_DEFERRED_PER_BLOCK {
                    break;
                }
                if !out.is_empty()
                    && gas_acc.saturating_add(entry.gas_limit) > MAX_DEFERRED_GAS_PER_BLOCK
                {
                    break;
                }
                gas_acc = gas_acc.saturating_add(entry.gas_limit);
                out.push(entry.clone());
            }
            out
        };

        let processed = due_entries.len();
        for entry in due_entries {
            // Exact-once consumption before execution (even on guard=false, revert, trap, or OOF).
            {
                let mut w = world.lock().unwrap();
                w.deferred_executions.remove(&(entry.target_slot, entry.seq));
                w.deferred_escrow_total = w
                    .deferred_escrow_total
                    .saturating_sub(entry.prepaid_fort);
            }

            let mut remaining_fuel = entry.gas_limit;
            let mut total_fuel = 0u64;
            let mut run_body = true;

            if let Some(g_op) = entry.guard_opcode {
                let mut g_payload = Vec::with_capacity(4 + entry.parameters.len());
                g_payload.extend_from_slice(&g_op.to_be_bytes());
                g_payload.extend_from_slice(&entry.parameters);
                let snap = world.lock().unwrap().clone();
                let g_frame = CallFrame {
                    contract_address: entry.effective_contract,
                    caller_tag: entry.effective_contract,
                    disclosed_value: None,
                    attached_value_commitment: [0u8; 32],
                    is_static: true,
                    depth: 0,
                };
                let g_res = Box::pin(self.execute_frame_internal(
                    world.clone(),
                    g_frame,
                    entry.effective_contract,
                    false,
                    false,
                    g_payload,
                    remaining_fuel,
                    Arc::new(Mutex::new(SlotJournal::with_root(entry.effective_contract))),
                    Arc::new(Mutex::new(AttachmentConsumption::default())),
                    DeferredFrameCtx {
                        in_deferred_context: true,
                        deferred_phase_funding: true,
                        deferred_authorized_opcode: Some(g_op),
                        deferred_opcode_entered: false,
                        deferred_inline_depth: 0,
                        in_cloned_init: false,
                        deferred_origin_hash: entry.defer_id,
                    },
                ))
                .await?;
                // Guard is strictly read-only; restore snapshot unconditionally.
                restore_world_preserving_consumed_cheatcodes(&world, snap);
                let g_ret_copy = host_copy_fuel(match &g_res.outcome {
                    ExecOutcome::Success { output, .. } => output.len(),
                    ExecOutcome::Reverted { reason, .. } => reason.len(),
                });
                let g_fuel = match &g_res.outcome {
                    ExecOutcome::Success { fuel_used, .. }
                    | ExecOutcome::Reverted { fuel_used, .. } => *fuel_used,
                }
                .saturating_add(g_ret_copy);
                let g_copy_oof = g_fuel > remaining_fuel;
                total_fuel = total_fuel.saturating_add(g_fuel).min(entry.gas_limit);
                remaining_fuel = remaining_fuel.saturating_sub(g_fuel);
                run_body = !g_res.out_of_fuel
                    && !g_copy_oof
                    && matches!(g_res.outcome, ExecOutcome::Success { ref output, .. } if output.as_slice() == [1u8]);
            }

            if run_body && remaining_fuel > 0 {
                let mut b_payload = Vec::with_capacity(4 + entry.parameters.len());
                b_payload.extend_from_slice(&entry.body_opcode.to_be_bytes());
                b_payload.extend_from_slice(&entry.parameters);
                let b_frame = CallFrame {
                    contract_address: entry.effective_contract,
                    caller_tag: entry.effective_contract,
                    disclosed_value: None,
                    attached_value_commitment: [0u8; 32],
                    is_static: false,
                    depth: 0,
                };
                let b_res = Box::pin(self.execute_frame_internal(
                    world.clone(),
                    b_frame,
                    entry.effective_contract,
                    false,
                    false,
                    b_payload,
                    remaining_fuel,
                    Arc::new(Mutex::new(SlotJournal::with_root(entry.effective_contract))),
                    Arc::new(Mutex::new(AttachmentConsumption::default())),
                    DeferredFrameCtx {
                        in_deferred_context: true,
                        deferred_phase_funding: true,
                        deferred_authorized_opcode: Some(entry.body_opcode),
                        deferred_opcode_entered: false,
                        deferred_inline_depth: 0,
                        in_cloned_init: false,
                        deferred_origin_hash: entry.defer_id,
                    },
                ))
                .await?;
                let b_fuel = match &b_res.outcome {
                    ExecOutcome::Success { fuel_used, .. }
                    | ExecOutcome::Reverted { fuel_used, .. } => *fuel_used,
                };
                total_fuel = total_fuel.saturating_add(b_fuel);
            }

            // DEFERRED-001 Option 1 (V17): Burn 100% of unused prepaid FORT on wallet/sponsor-funded
            // timers; refund unused remainder to contract FIP-115 custody ONLY for nested timers
            // funded from contract custody (`funded_from_custody == true`).
            let fuel_used = total_fuel.min(entry.gas_limit);
            let used_fort = (fuel_used as u128)
                .saturating_mul(DEFERRED_FEE_PER_FUEL)
                .min(entry.prepaid_fort);
            let unused_fort = entry.prepaid_fort.saturating_sub(used_fort);
            let mut w = world.lock().unwrap();
            if entry.funded_from_custody && unused_fort > 0 && w.accounts.contains_key(&entry.effective_contract) {
                let _ = w.credit_custody(entry.effective_contract, unused_fort);
                w.deferred_fee_burned = w.deferred_fee_burned.saturating_add(used_fort);
            } else {
                w.deferred_fee_burned = w.deferred_fee_burned.saturating_add(entry.prepaid_fort);
            }
        }
        Ok(processed)
    }

    /// Executes a call frame with explicit `has_mode_b_deposit` flag for FIP-115 Mode B tests.
    pub async fn execute_call_mode_b(
        &self,
        world: Arc<Mutex<WorldState>>,
        frame: CallFrame,
        payload: Vec<u8>,
        fuel_limit: u64,
    ) -> Result<ExecOutcome> {
        let code_address = frame.contract_address;
        let journal = Arc::new(Mutex::new(SlotJournal::with_root(frame.contract_address)));
        let attachment = Arc::new(Mutex::new(AttachmentConsumption::default()));
        let res = self
            .execute_frame_internal(
                world,
                frame,
                code_address,
                false,
                true,
                payload,
                fuel_limit,
                journal,
                attachment,
                DeferredFrameCtx::default(),
            )
            .await?;
        Ok(res.outcome)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_frame_internal(
        &self,
        world: Arc<Mutex<WorldState>>,
        frame: CallFrame,
        code_address: [u8; 32],
        is_init_frame: bool,
        has_mode_b_deposit: bool,
        payload: Vec<u8>,
        fuel_limit: u64,
        slot_journal: Arc<Mutex<SlotJournal>>,
        attachment: Arc<Mutex<AttachmentConsumption>>,
        deferred: DeferredFrameCtx,
    ) -> Result<InternalExecResult> {
        if frame.depth > MAX_CALL_DEPTH {
            return Ok(InternalExecResult {
                outcome: ExecOutcome::Reverted {
                    reason: "max call depth exceeded".to_string(),
                    fuel_used: 0,
                },
                out_of_fuel: false,
                accepted_attached_value: false,
                custody_note_consumed: false,
            });
        }

        let (component_bytes, snapshot, journal_snapshot, attachment_snapshot, events_before) = {
            let w = world.lock().unwrap();
            let Some(&code_hash) = w.accounts.get(&code_address) else {
                return Ok(InternalExecResult {
                    outcome: ExecOutcome::Reverted {
                        reason: format!("no contract deployed at {}", FortAddress(code_address)),
                        fuel_used: 0,
                    },
                    out_of_fuel: false,
                    accepted_attached_value: false,
                    custody_note_consumed: false,
                });
            };
            let Some(bytes) = w.code.get(&code_hash).cloned() else {
                return Ok(InternalExecResult {
                    outcome: ExecOutcome::Reverted {
                        reason: "contract bytecode missing".to_string(),
                        fuel_used: 0,
                    },
                    out_of_fuel: false,
                    accepted_attached_value: false,
                    custody_note_consumed: false,
                });
            };
            let js = slot_journal.lock().unwrap().clone();
            let att_snap = *attachment.lock().unwrap();
            (bytes, w.clone(), js, att_snap, w.events.len())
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
                is_init_frame,
                has_mode_b_deposit,
                attachment: attachment.clone(),
                deferred,
                out_of_fuel: false,
                slot_journal: slot_journal.clone(),
                pq_fuel: PqFuelSchedule::default(),
                state_fuel: StateFuelSchedule::default(),
            },
        );
        store.set_fuel(fuel_limit).map_err(|e| eyre!("failed to set VM fuel: {e:#}"))?;

        let instance = linker
            .instantiate_async(&mut store, &component)
            .await
            .map_err(|e| eyre!("failed to instantiate Fortitude contract component: {e:#}"))?;

        let exec_fn = instance
            .get_typed_func::<(Vec<u8>,), (std::result::Result<Vec<u8>, String>,)>(
                &mut store, "execute",
            )
            .map_err(|e| eyre!("contract component missing `execute` export: {e:#}"))?;

        let call_res = exec_fn.call_async(&mut store, (payload,)).await;
        let remaining = store.get_fuel().unwrap_or(0);
        let fuel_used = fuel_limit.saturating_sub(remaining);
        let hit_oof = store.data().out_of_fuel
            || matches!(
                &call_res,
                Err(e) if e.chain().any(|c| c.downcast_ref::<Trap>() == Some(&Trap::OutOfFuel))
                    || format!("{e:#}").contains("all fuel consumed")
            );

        match call_res {
            Ok((Ok(output),)) => {
                if output.len() > MAX_RETURN_DATA_BYTES {
                    let copy_fuel = host_copy_fuel(output.len());
                    let total_used = fuel_used.saturating_add(copy_fuel).min(fuel_limit);
                    let copy_oof = fuel_used.saturating_add(copy_fuel) > fuel_limit;
                    if frame.depth == 0 {
                        let mut w = world.lock().unwrap();
                        if let Some(sponsor) = w.cheatcodes.active_gas_sponsor {
                            *w.cheatcodes.sponsored_fuel_used.entry(sponsor).or_default() += total_used;
                        }
                    }
                    restore_world_preserving_consumed_cheatcodes(&world, snapshot);
                    *slot_journal.lock().unwrap() = journal_snapshot;
                    *attachment.lock().unwrap() = attachment_snapshot;
                    return Ok(InternalExecResult {
                        outcome: ExecOutcome::Reverted {
                            reason: if copy_oof {
                                "out of fuel".to_string()
                            } else {
                                format!(
                                    "return data {} exceeds limit {MAX_RETURN_DATA_BYTES}",
                                    output.len()
                                )
                            },
                            fuel_used: total_used,
                        },
                        out_of_fuel: copy_oof,
                        accepted_attached_value: false,
                        custody_note_consumed: false,
                    });
                }
                let net_fuel = if frame.depth == 0 {
                    let refund = slot_journal.lock().unwrap().refund(fuel_used);
                    fuel_used.saturating_sub(refund)
                } else {
                    fuel_used
                };
                if frame.depth == 0 {
                    let mut w = world.lock().unwrap();
                    if let Some(sponsor) = w.cheatcodes.active_gas_sponsor {
                        *w.cheatcodes.sponsored_fuel_used.entry(sponsor).or_default() += net_fuel;
                    }
                }
                let emitted = {
                    let w = world.lock().unwrap();
                    w.events[events_before..].to_vec()
                };
                let att_final = *attachment.lock().unwrap();
                Ok(InternalExecResult {
                    outcome: ExecOutcome::Success { output, fuel_used: net_fuel, events: emitted },
                    out_of_fuel: false,
                    accepted_attached_value: att_final.accepted_attached_value,
                    custody_note_consumed: att_final.custody_note_consumed,
                })
            }
            Ok((Err(reason),)) => {
                if frame.depth == 0 {
                    let mut w = world.lock().unwrap();
                    if let Some(sponsor) = w.cheatcodes.active_gas_sponsor {
                        *w.cheatcodes.sponsored_fuel_used.entry(sponsor).or_default() += fuel_used;
                    }
                }
                restore_world_preserving_consumed_cheatcodes(&world, snapshot);
                *slot_journal.lock().unwrap() = journal_snapshot;
                *attachment.lock().unwrap() = attachment_snapshot;
                Ok(InternalExecResult {
                    outcome: ExecOutcome::Reverted { reason, fuel_used },
                    out_of_fuel: false,
                    accepted_attached_value: false,
                    custody_note_consumed: false,
                })
            }
            Err(trap) => {
                if frame.depth == 0 {
                    let mut w = world.lock().unwrap();
                    if let Some(sponsor) = w.cheatcodes.active_gas_sponsor {
                        *w.cheatcodes.sponsored_fuel_used.entry(sponsor).or_default() += fuel_used;
                    }
                }
                restore_world_preserving_consumed_cheatcodes(&world, snapshot);
                *slot_journal.lock().unwrap() = journal_snapshot;
                *attachment.lock().unwrap() = attachment_snapshot;
                let reason = if hit_oof {
                    "out of fuel".to_string()
                } else {
                    format!("vm trap: {trap:#}")
                };
                Ok(InternalExecResult {
                    outcome: ExecOutcome::Reverted { reason, fuel_used },
                    out_of_fuel: hit_oof,
                    accepted_attached_value: false,
                    custody_note_consumed: false,
                })
            }
        }
    }

    async fn handle_cheatcode(
        &self,
        world: Arc<Mutex<WorldState>>,
        caller_addr: [u8; 32],
        payload: &[u8],
    ) -> std::result::Result<Vec<u8>, String> {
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
            FortCheatcode::PrankWallet { seed } => {
                let mut w = world.lock().unwrap();
                w.cheatcodes.next_prank_wallet_seed = Some(seed);
                Ok(Vec::new())
            }
            FortCheatcode::StartPrankWallet { seed } => {
                let mut w = world.lock().unwrap();
                w.cheatcodes.active_prank_wallet_seed = Some(seed);
                w.cheatcodes.active_prank_tag = None;
                w.cheatcodes.active_prank_tag_target = None;
                Ok(Vec::new())
            }
            FortCheatcode::StopPrankWallet => {
                let mut w = world.lock().unwrap();
                w.cheatcodes.active_prank_wallet_seed = None;
                w.cheatcodes.next_prank_wallet_seed = None;
                Ok(Vec::new())
            }
            FortCheatcode::DeriveCallerTag { seed, target_contract } => {
                let tag = derive_wallet_caller_tag(&seed, &target_contract, None);
                Ok(tag.to_vec())
            }
            FortCheatcode::DeriveCallerTag40 { seed, target_contract } => {
                let raw = derive_wallet_caller_tag(&seed, &target_contract, None);
                let chain_id = world.lock().unwrap().chain_id;
                let tag40 = derive_tag40(raw, chain_id, FortAddress(target_contract));
                Ok(tag40.to_vec())
            }
            FortCheatcode::PrankCallerTag { tag } => {
                world.lock().unwrap().cheatcodes.next_prank_tag = Some(tag);
                Ok(Vec::new())
            }
            FortCheatcode::StartPrankCallerTag { tag } => {
                let mut w = world.lock().unwrap();
                w.cheatcodes.active_prank_tag = Some(tag);
                w.cheatcodes.active_prank_tag_target = None;
                w.cheatcodes.active_prank_wallet_seed = None;
                Ok(Vec::new())
            }
            FortCheatcode::StopPrankCallerTag => {
                let mut w = world.lock().unwrap();
                w.cheatcodes.active_prank_tag = None;
                w.cheatcodes.active_prank_tag_target = None;
                w.cheatcodes.next_prank_tag = None;
                w.cheatcodes.active_prank_wallet_seed = None;
                w.cheatcodes.next_prank_wallet_seed = None;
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
                {
                    let mut w = world.lock().unwrap();
                    w.cheatcodes.epoch = w.cheatcodes.epoch.saturating_add(delta);
                    let blocks = delta.saturating_mul(BLOCKS_PER_EPOCH);
                    w.cheatcodes.block_height = w.cheatcodes.block_height.saturating_add(blocks);
                    w.cheatcodes.block_timestamp_ms = w
                        .cheatcodes
                        .block_timestamp_ms
                        .saturating_add(blocks.saturating_mul(MS_PER_BLOCK));
                }
                Box::pin(self.process_due_deferred(world))
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(Vec::new())
            }
            FortCheatcode::CurrentEpoch => {
                let ep = world.lock().unwrap().cheatcodes.epoch;
                Ok(ep.to_le_bytes().to_vec())
            }
            FortCheatcode::Warp { timestamp_ms } => {
                world.lock().unwrap().cheatcodes.block_timestamp_ms = timestamp_ms;
                Box::pin(self.process_due_deferred(world))
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(Vec::new())
            }
            FortCheatcode::Roll { block_height } => {
                world.lock().unwrap().cheatcodes.block_height = block_height;
                Ok(Vec::new())
            }
            FortCheatcode::ProcessDeferred => {
                let count = Box::pin(self.process_due_deferred(world))
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((count as u64).to_le_bytes().to_vec())
            }
            FortCheatcode::PendingDeferredCount => {
                let count = world.lock().unwrap().deferred_executions.len() as u64;
                Ok(count.to_le_bytes().to_vec())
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
                    let mut p = INIT_SELECTOR.to_vec();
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
        inst.func_wrap(
            "get",
            |mut store, (key,): (Vec<u8>,)| -> wasmtime::Result<(Option<Vec<u8>>,)> {
                if key.len() > MAX_STORAGE_KEY_BYTES {
                    return Err(wasmtime::Error::msg(format!(
                        "storage key length {} exceeds limit {MAX_STORAGE_KEY_BYTES}",
                        key.len()
                    )));
                }
                let base_cost = store.data().state_fuel.read_cost(key.len(), 0);
                consume_host_fuel(&mut store, base_cost)?;
                let val = {
                    let data = store.data();
                    let w = data.world.lock().unwrap();
                    w.kv.get(&(data.frame.contract_address, key)).cloned()
                };
                if let Some(ref v) = val {
                    let extra = (v.len() as u64).saturating_mul(store.data().state_fuel.read_per_byte);
                    consume_host_fuel(&mut store, extra)?;
                }
                Ok((val,))
            },
        )?;
        inst.func_wrap(
            "set",
            |mut store, (key, val): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<()> {
                if key.len() > MAX_STORAGE_KEY_BYTES {
                    return Err(wasmtime::Error::msg(format!(
                        "storage key length {} exceeds limit {MAX_STORAGE_KEY_BYTES}",
                        key.len()
                    )));
                }
                if val.len() > MAX_STORAGE_VALUE_BYTES {
                    return Err(wasmtime::Error::msg(format!(
                        "storage value length {} exceeds limit {MAX_STORAGE_VALUE_BYTES}",
                        val.len()
                    )));
                }
                let cost = store.data().state_fuel.write_cost(key.len(), val.len());
                consume_host_fuel(&mut store, cost)?;
                if store.data().frame.is_static {
                    return Err(wasmtime::Error::msg(
                        "static-call: kv write forbidden in read-only context",
                    ));
                }
                let addr = store.data().frame.contract_address;
                store.data().world.lock().unwrap().kv.insert((addr, key), val);
                Ok(())
            },
        )?;
        inst.func_wrap("delete", |mut store, (key,): (Vec<u8>,)| -> wasmtime::Result<()> {
            if key.len() > MAX_STORAGE_KEY_BYTES {
                return Err(wasmtime::Error::msg(format!(
                    "storage key length {} exceeds limit {MAX_STORAGE_KEY_BYTES}",
                    key.len()
                )));
            }
            let cost = store.data().state_fuel.delete_base;
            consume_host_fuel(&mut store, cost)?;
            if store.data().frame.is_static {
                return Err(wasmtime::Error::msg(
                    "static-call: kv delete forbidden in read-only context",
                ));
            }
            let addr = store.data().frame.contract_address;
            store.data().world.lock().unwrap().kv.remove(&(addr, key));
            Ok(())
        })?;
    }

    // 2. solid:chain-state/slots@0.1.0 (matches fort-vm/src/slots.rs)
    {
        let mut inst = linker.instance("solid:chain-state/slots@0.1.0")?;
        inst.func_wrap(
            "load",
            |mut store, (key,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
                let k = word(key)?;
                let (_, current) = read_slot_metered(&mut store, k, false)?;
                Ok((current.to_vec(),))
            },
        )?;
        inst.func_wrap(
            "store",
            |mut store, (key, val): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<()> {
                let k = word(key)?;
                let v = word(val)?;
                write_slot_metered(&mut store, k, v)
            },
        )?;
        inst.func_wrap(
            "tload",
            |mut store, (key,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
                consume_host_fuel(&mut store, 100)?;
                let k = word(key)?;
                let contract = store.data().frame.contract_address;
                let val = store
                    .data()
                    .slot_journal
                    .lock()
                    .unwrap()
                    .transient
                    .get(&(contract, k))
                    .copied()
                    .unwrap_or(ZERO_WORD);
                Ok((val.to_vec(),))
            },
        )?;
        inst.func_wrap(
            "tstore",
            |mut store, (key, val): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<()> {
                consume_host_fuel(&mut store, 100)?;
                if store.data().frame.is_static {
                    return Err(wasmtime::Error::msg(
                        "static-call: transient storage write forbidden in read-only context",
                    ));
                }
                if store.get_fuel().unwrap_or(0) <= 2_300 {
                    return consume_host_fuel(&mut store, 2_301);
                }
                let k = word(key)?;
                let new = word(val)?;
                let contract = store.data().frame.contract_address;
                let mut j = store.data().slot_journal.lock().unwrap();
                if new == ZERO_WORD {
                    j.transient.remove(&(contract, k));
                } else {
                    if !j.transient.contains_key(&(contract, k))
                        && j.transient.len() >= MAX_TRANSIENT_SLOTS
                    {
                        return Err(wasmtime::Error::msg("transient storage slot limit exceeded"));
                    }
                    j.transient.insert((contract, k), new);
                }
                Ok(())
            },
        )?;
        inst.func_wrap(
            "load-bytes",
            |mut store, (key,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
                let key = word(key)?;
                let (_, head) = read_slot_metered(&mut store, key, false)?;
                let len = byte_length(head)?;
                if len <= 31 {
                    return Ok((head[..len].to_vec(),));
                }
                consume_host_fuel(&mut store, 36)?;
                let mut at: [u8; 32] = Keccak256::digest(key).into();
                let mut data = Vec::with_capacity(len);
                while data.len() < len {
                    let (_, chunk) = read_slot_metered(&mut store, at, false)?;
                    let take = 32.min(len - data.len());
                    data.extend_from_slice(&chunk[..take]);
                    increment_word(&mut at);
                }
                Ok((data,))
            },
        )?;
        inst.func_wrap(
            "store-bytes",
            |mut store, (key, data): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<()> {
                let key = word(key)?;
                let n = data.len();
                if n > u16::MAX as usize {
                    return Err(wasmtime::Error::msg("FIP-4 bytes too long"));
                }
                if store.data().frame.is_static {
                    return Err(wasmtime::Error::msg(
                        "static-call: storage write forbidden in read-only context",
                    ));
                }
                if store.get_fuel().unwrap_or(0) <= 2_300 {
                    store.data_mut().out_of_fuel = true;
                    return Err(wasmtime::Error::from(Trap::OutOfFuel));
                }
                let old = byte_length(read_slot_metered(&mut store, key, true)?.1)?;
                let mut head = ZERO_WORD;
                if n <= 31 {
                    head[..n].copy_from_slice(&data);
                    head[31] = (n * 2) as u8;
                } else {
                    head[28..].copy_from_slice(&(2 * n as u32 + 1).to_be_bytes());
                }
                write_slot_metered(&mut store, key, head)?;
                if old.max(n) >= 32 {
                    consume_host_fuel(&mut store, 36)?;
                    let mut at: [u8; 32] = Keccak256::digest(key).into();
                    for i in (0..old.max(n)).step_by(32) {
                        let mut chunk = ZERO_WORD;
                        if n >= 32 && i < n {
                            let count = 32.min(n - i);
                            chunk[..count].copy_from_slice(&data[i..i + count]);
                        }
                        write_slot_metered(&mut store, at, chunk)?;
                        increment_word(&mut at);
                    }
                }
                Ok(())
            },
        )?;
        inst.func_wrap("emit-event", |mut store, (record,): (Vec<u8>,)| -> wasmtime::Result<()> {
            consume_host_fuel(&mut store, 375u64.saturating_add(8u64.saturating_mul(record.len() as u64)))?;
            if store.data().frame.is_static {
                return Err(wasmtime::Error::msg(
                    "static-call: emit-event forbidden in read-only context",
                ));
            }
            if record.is_empty() {
                return Err(wasmtime::Error::msg("receipt event limit"));
            }
            let emitter = store.data().frame.contract_address;
            let stored = {
                let mut j = store.data().slot_journal.lock().unwrap();
                let stored = if j.root_contract.is_some_and(|root| root != emitter) {
                    wrap_child_event(emitter, record)
                } else {
                    record
                };
                if j.event_count >= MAX_EVENTS_PER_TX
                    || stored.len() > MAX_EVENT_BYTES_PER_TX.saturating_sub(j.event_bytes)
                {
                    return Err(wasmtime::Error::msg("receipt event limit"));
                }
                j.event_count += 1;
                j.event_bytes += stored.len();
                stored
            };
            store.data().world.lock().unwrap().events.push((emitter, stored));
            Ok(())
        })?;
        inst.func_wrap(
            "mapping-slot",
            |mut store, (key, parent): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<(Vec<u8>,)> {
                consume_host_fuel(&mut store, 42)?;
                let k = word(key)?;
                let p = word(parent)?;
                let digest: [u8; 32] =
                    Keccak256::new().chain_update(k).chain_update(p).finalize().into();
                Ok((digest.to_vec(),))
            },
        )?;
    }

    // 3. solid:crypto-pq/primitives@0.1.0 (REAL NIST PQ + KoalaBear Poseidon2 + Plonky3 STARKs!)
    {
        let mut inst = linker.instance("solid:crypto-pq/primitives@0.1.0")?;
        inst.func_wrap(
            "sha3256",
            |mut store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
                if data.len() > MAX_CRYPTO_INPUT_BYTES {
                    return Err(wasmtime::Error::msg(format!(
                        "sha3256 input size {} exceeds limit {MAX_CRYPTO_INPUT_BYTES}",
                        data.len()
                    )));
                }
                let cost = store.data().pq_fuel.sha3_256_cost(data.len());
                consume_host_fuel(&mut store, cost)?;
                Ok((Sha3_256::digest(&data).to_vec(),))
            },
        )?;
        inst.func_wrap(
            "blake3",
            |mut store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
                if data.len() > MAX_CRYPTO_INPUT_BYTES {
                    return Err(wasmtime::Error::msg(format!(
                        "blake3 input size {} exceeds limit {MAX_CRYPTO_INPUT_BYTES}",
                        data.len()
                    )));
                }
                let cost = store.data().pq_fuel.blake3_cost(data.len());
                consume_host_fuel(&mut store, cost)?;
                Ok((blake3::hash(&data).as_bytes().to_vec(),))
            },
        )?;
        inst.func_wrap(
            "mldsa65-verify",
            |mut store, (pk, msg, sig): (Vec<u8>, Vec<u8>, Vec<u8>)| -> wasmtime::Result<(bool,)> {
                if pk.len() > MAX_PUBKEY_BYTES
                    || msg.len() > MAX_CRYPTO_INPUT_BYTES
                    || sig.len() > MAX_SIG_BYTES
                {
                    return Err(wasmtime::Error::msg(
                        "mldsa65-verify input exceeds host size limits",
                    ));
                }
                let cost = store
                    .data()
                    .pq_fuel
                    .ml_dsa_65_verify
                    .saturating_add(store.data().pq_fuel.sha3_256_cost(msg.len()));
                consume_host_fuel(&mut store, cost)?;
                Ok((verify_signature(SigAlg::MlDsa65, &pk, &msg, &sig),))
            },
        )?;
        inst.func_wrap(
            "mldsa87-verify",
            |mut store, (pk, msg, sig): (Vec<u8>, Vec<u8>, Vec<u8>)| -> wasmtime::Result<(bool,)> {
                if pk.len() > MAX_PUBKEY_BYTES
                    || msg.len() > MAX_CRYPTO_INPUT_BYTES
                    || sig.len() > MAX_SIG_BYTES
                {
                    return Err(wasmtime::Error::msg(
                        "mldsa87-verify input exceeds host size limits",
                    ));
                }
                let cost = store
                    .data()
                    .pq_fuel
                    .ml_dsa_87_verify
                    .saturating_add(store.data().pq_fuel.sha3_256_cost(msg.len()));
                consume_host_fuel(&mut store, cost)?;
                Ok((verify_signature(SigAlg::MlDsa87, &pk, &msg, &sig),))
            },
        )?;
        inst.func_wrap(
            "slh-dsa-verify",
            |mut store, (pk, msg, sig): (Vec<u8>, Vec<u8>, Vec<u8>)| -> wasmtime::Result<(bool,)> {
                if pk.len() > MAX_PUBKEY_BYTES
                    || msg.len() > MAX_CRYPTO_INPUT_BYTES
                    || sig.len() > MAX_SIG_BYTES
                {
                    return Err(wasmtime::Error::msg(
                        "slh-dsa-verify input exceeds host size limits",
                    ));
                }
                let cost = store
                    .data()
                    .pq_fuel
                    .slh_dsa_verify
                    .saturating_add(store.data().pq_fuel.sha3_256_cost(msg.len()));
                consume_host_fuel(&mut store, cost)?;
                Ok((verify_signature(SigAlg::SlhDsaShake128f, &pk, &msg, &sig),))
            },
        )?;
        inst.func_wrap(
            "verify-note-commitment",
            |mut store,
             (cm, val_le, stealth, asset, blinding): (
                Vec<u8>,
                Vec<u8>,
                Vec<u8>,
                Vec<u8>,
                Vec<u8>,
            )|
             -> wasmtime::Result<(bool,)> {
                if cm.len() > 32
                    || val_le.len() > 16
                    || stealth.len() > 32
                    || asset.len() > 32
                    || blinding.len() > 32
                {
                    return Err(wasmtime::Error::msg(
                        "verify-note-commitment input exceeds host size limits",
                    ));
                }
                let total_bytes = cm
                    .len()
                    .saturating_add(val_le.len())
                    .saturating_add(stealth.len())
                    .saturating_add(asset.len())
                    .saturating_add(blinding.len());
                let cost = store
                    .data()
                    .pq_fuel
                    .verify_note_commitment
                    .saturating_add(host_copy_fuel(total_bytes));
                consume_host_fuel(&mut store, cost)?;
                let ok = (|| -> Option<bool> {
                    let cm_arr: [u8; 32] = cm.try_into().ok()?;
                    let val = u128::from_le_bytes(val_le.try_into().ok()?);
                    let stealth_arr: [u8; 32] = stealth.try_into().ok()?;
                    let asset_arr: [u8; 32] = asset.try_into().ok()?;
                    let blind_arr: [u8; 32] = blinding.try_into().ok()?;
                    Some(
                        compute_note_commitment(val, &stealth_arr, &asset_arr, &blind_arr)
                            == cm_arr,
                    )
                })()
                .unwrap_or(false);
                Ok((ok,))
            },
        )?;
        inst.func_wrap(
            "poseidon2-hash",
            |mut store, (data,): (Vec<u8>,)| -> wasmtime::Result<(Vec<u8>,)> {
                if data.len() > MAX_CRYPTO_INPUT_BYTES {
                    return Err(wasmtime::Error::msg(format!(
                        "poseidon2-hash input size {} exceeds limit {MAX_CRYPTO_INPUT_BYTES}",
                        data.len()
                    )));
                }
                let cost = store.data().pq_fuel.poseidon2_hash_cost(data.len());
                consume_host_fuel(&mut store, cost)?;
                Ok((hash_bytes_to_koala_bytes32(&data).to_vec(),))
            },
        )?;
        inst.func_wrap(
            "poseidon2-compress",
            |mut store,
             (left, right): (Vec<u8>, Vec<u8>)|
             -> wasmtime::Result<(std::result::Result<Vec<u8>, String>,)> {
                if left.len() > 32 || right.len() > 32 {
                    return Err(wasmtime::Error::msg(
                        "poseidon2-compress input exceeds 32-byte host size limit",
                    ));
                }
                let total_bytes = left.len().saturating_add(right.len());
                let cost = store
                    .data()
                    .pq_fuel
                    .poseidon2_compress_cost()
                    .saturating_add(host_copy_fuel(total_bytes));
                consume_host_fuel(&mut store, cost)?;
                let Ok(l) = <[u8; 32]>::try_from(left) else {
                    return Ok((Err("left must be 32 bytes".to_string()),));
                };
                let Ok(r) = <[u8; 32]>::try_from(right) else {
                    return Ok((Err("right must be 32 bytes".to_string()),));
                };
                match koala_merkle_hash_bytes32_strict(&l, &r) {
                    Ok(out) => Ok((Ok(out.to_vec()),)),
                    Err(e) => Ok((Err(e),)),
                }
            },
        )?;
        inst.func_wrap(
            "verify-stark",
            |mut store,
             (verifier_id, proof, public_inputs): (Vec<u8>, Vec<u8>, Vec<u8>)|
             -> wasmtime::Result<(bool,)> {
                if verifier_id.len() > 32
                    || proof.len() > MAX_STARK_PROOF_BYTES
                    || public_inputs.len() > MAX_CRYPTO_INPUT_BYTES
                {
                    return Err(wasmtime::Error::msg(
                        "verify-stark input exceeds host size limits",
                    ));
                }
                let total_bytes = verifier_id
                    .len()
                    .saturating_add(proof.len())
                    .saturating_add(public_inputs.len());
                if verifier_id.len() != 32 {
                    consume_host_fuel(
                        &mut store,
                        50u64.saturating_add(host_copy_fuel(total_bytes)),
                    )?;
                    return Ok((false,));
                }
                let vid: [u8; 32] = verifier_id.try_into().expect("checked 32 bytes");
                let is_l2_stmt = vid != koala_leaf_verifier_id()
                    && (public_inputs.starts_with(L2_STMT_MAGIC)
                        || public_inputs.starts_with(L2_STMT_MAGIC_V2));
                let fuel = if is_l2_stmt {
                    let weight = peek_l2_proof_weight(&public_inputs).unwrap_or(1);
                    store
                        .data()
                        .pq_fuel
                        .verify_l2_stark_cost(weight, proof.len().saturating_add(public_inputs.len()))
                } else {
                    store
                        .data()
                        .pq_fuel
                        .verify_stark_cost(proof.len().saturating_add(public_inputs.len()))
                };
                consume_host_fuel(&mut store, fuel)?;
                let chain_id = store.data().world.lock().unwrap().chain_id;
                let contract_addr = store.data().frame.contract_address;
                Ok((verify_host_stark_with_l2_and_context(
                    &vid,
                    &proof,
                    &public_inputs,
                    true,
                    chain_id,
                    &contract_addr,
                    true,
                ),))
            },
        )?;
    }

    // 4. solid:chain-ctx/context@0.1.0
    {
        let mut inst = linker.instance("solid:chain-ctx/context@0.1.0")?;
        inst.func_wrap("block-height", |mut store, (): ()| -> wasmtime::Result<(u64,)> {
            consume_host_fuel(&mut store, 50)?;
            Ok((store.data().world.lock().unwrap().cheatcodes.block_height,))
        })?;
        inst.func_wrap("block-timestamp", |mut store, (): ()| -> wasmtime::Result<(u64,)> {
            consume_host_fuel(&mut store, 50)?;
            Ok((store.data().world.lock().unwrap().cheatcodes.block_timestamp_ms,))
        })?;
        inst.func_wrap("caller-tag", |mut store, (): ()| -> wasmtime::Result<(Vec<u8>,)> {
            consume_host_fuel(&mut store, 50)?;
            Ok((store.data().frame.caller_tag.to_vec(),))
        })?;
        inst.func_wrap("caller-tag40", |mut store, (): ()| -> wasmtime::Result<(Vec<u8>,)> {
            consume_host_fuel(&mut store, 100)?;
            let raw = store.data().frame.caller_tag;
            let contract_addr = FortAddress(store.data().frame.contract_address);
            let chain_id = store.data().world.lock().unwrap().chain_id;
            Ok((derive_tag40(raw, chain_id, contract_addr).to_vec(),))
        })?;
        inst.func_wrap(
            "verify-tag40",
            |mut store, (tag, target_contract): (Vec<u8>, Vec<u8>)| -> wasmtime::Result<(bool,)> {
                let upfront = host_copy_fuel(tag.len().saturating_add(target_contract.len()));
                consume_host_fuel(&mut store, upfront.saturating_add(100))?;
                let Ok(tag40): std::result::Result<[u8; 40], _> = tag.try_into() else {
                    return Ok((false,));
                };
                let target = if target_contract.is_empty() {
                    FortAddress(store.data().frame.contract_address)
                } else if let Ok(arr) = <[u8; 32]>::try_from(target_contract) {
                    FortAddress(arr)
                } else {
                    return Ok((false,));
                };
                let chain_id = store.data().world.lock().unwrap().chain_id;
                Ok((verify_tag40(&tag40, chain_id, target),))
            },
        )?;
        inst.func_wrap(
            "derive-tag40",
            |mut store,
             (raw_tag, target_contract): (Vec<u8>, Vec<u8>)|
             -> wasmtime::Result<(Vec<u8>,)> {
                let upfront = host_copy_fuel(raw_tag.len().saturating_add(target_contract.len()));
                consume_host_fuel(&mut store, upfront.saturating_add(100))?;
                let raw32: [u8; 32] = raw_tag.try_into().map_err(|_| {
                    wasmtime::Error::msg("derive-tag40: raw-tag must be exactly 32 bytes")
                })?;
                let target = if target_contract.is_empty() {
                    FortAddress(store.data().frame.contract_address)
                } else if let Ok(arr) = <[u8; 32]>::try_from(target_contract) {
                    FortAddress(arr)
                } else {
                    return Err(wasmtime::Error::msg(
                        "derive-tag40: target-contract must be empty or 32 bytes",
                    ));
                };
                let chain_id = store.data().world.lock().unwrap().chain_id;
                Ok((derive_tag40(raw32, chain_id, target).to_vec(),))
            },
        )?;
        inst.func_wrap("contract-address", |mut store, (): ()| -> wasmtime::Result<(Vec<u8>,)> {
            consume_host_fuel(&mut store, 50)?;
            Ok((store.data().frame.contract_address.to_vec(),))
        })?;
        inst.func_wrap(
            "attached-value-commitment",
            |mut store, (): ()| -> wasmtime::Result<(Vec<u8>,)> {
                consume_host_fuel(&mut store, 50)?;
                Ok((store.data().frame.attached_value_commitment.to_vec(),))
            },
        )?;
        inst.func_wrap(
            "disclosed-value-le",
            |mut store, (): ()| -> wasmtime::Result<(Option<Vec<u8>>,)> {
                consume_host_fuel(&mut store, 50)?;
                Ok((store.data().frame.disclosed_value.map(|v| v.to_le_bytes().to_vec()),))
            },
        )?;
        inst.func_wrap("gas-remaining", |mut store, (): ()| -> wasmtime::Result<(u64,)> {
            consume_host_fuel(&mut store, 50)?;
            Ok((store.get_fuel().unwrap_or(0),))
        })?;
        inst.func_wrap("chain-id", |mut store, (): ()| -> wasmtime::Result<(u64,)> {
            consume_host_fuel(&mut store, 50)?;
            Ok((store.data().world.lock().unwrap().chain_id,))
        })?;
        inst.func_wrap(
            "emit-shielded-output",
            |mut store,
             (recipient_ek, spend_pk, value_le, memo): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)|
             -> wasmtime::Result<(std::result::Result<Vec<u8>, String>,)> {
                if recipient_ek.len() > MAX_PUBKEY_BYTES
                    || spend_pk.len() > 32
                    || value_le.len() > 16
                    || memo.len() > MAX_MEMO_BYTES
                {
                    return Err(wasmtime::Error::msg(
                        "emit-shielded-output input exceeds host size limits",
                    ));
                }
                let total_bytes = recipient_ek
                    .len()
                    .saturating_add(spend_pk.len())
                    .saturating_add(value_le.len())
                    .saturating_add(memo.len());
                let cost = store
                    .data()
                    .state_fuel
                    .emit_note_cost
                    .saturating_add(host_copy_fuel(total_bytes));
                consume_host_fuel(&mut store, cost)?;
                if let Err(e) = ensure_not_static(&store.data().frame, "emit-shielded-output") {
                    return Ok((Err(e),));
                }
                let value = match parse_u128_le(&value_le, "value-le") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                if value == 0 {
                    return Ok((Err("shielded payout value must be > 0".to_string()),));
                }
                let addr = store.data().frame.contract_address;
                let (tx_hash, seq) = {
                    let w = store.data().world.lock().unwrap();
                    let (_, _, free) = match w.custody_balances(&addr) {
                        Ok(b) => b,
                        Err(e) => return Ok((Err(e),)),
                    };
                    if value > free {
                        return Ok((Err(format!(
                            "insufficient free custody balance: requested {value}, free {free}"
                        )),));
                    }
                    (w.tx_hash, w.emit_seq)
                };
                let cm = match build_deterministic_push_note_cm(
                    value,
                    tx_hash,
                    addr,
                    seq,
                    &recipient_ek,
                    &spend_pk,
                    &memo,
                    b"fort:emit:kem:v2:",
                    b"fort:emit:blind:v2:",
                ) {
                    Ok(c) => c,
                    Err(e) => return Ok((Err(e),)),
                };
                let mut w = store.data().world.lock().unwrap();
                let cs = w.custody_states.entry(addr).or_default();
                cs.custody_balance = cs.custody_balance.saturating_sub(value);
                w.emit_seq = w.emit_seq.wrapping_add(1);
                Ok((Ok(cm.to_vec()),))
            },
        )?;
        inst.func_wrap_async(
            "delegate-call",
            |store, (impl_addr_bytes, payload): (Vec<u8>, Vec<u8>)| {
                Box::new(exec_delegate_call_vm(store, impl_addr_bytes, payload, None))
            },
        )?;
        inst.func_wrap_async(
            "delegate-call-gas",
            |store, (impl_addr_bytes, payload, gas_cap): (Vec<u8>, Vec<u8>, u64)| {
                Box::new(exec_delegate_call_vm(store, impl_addr_bytes, payload, Some(gas_cap)))
            },
        )?;
        inst.func_wrap_async(
            "clone-contract",
            |mut store, (source_bytes, salt_bytes, init_payload): (Vec<u8>, Vec<u8>, Vec<u8>)| {
                Box::new(async move {
                    if source_bytes.len() > 32
                        || salt_bytes.len() > 32
                        || init_payload.len() > MAX_DELEGATE_PAYLOAD_BYTES
                    {
                        return Err(wasmtime::Error::msg(
                            "clone-contract input exceeds host size limits",
                        ));
                    }
                    let total_bytes = source_bytes
                        .len()
                        .saturating_add(salt_bytes.len())
                        .saturating_add(init_payload.len());
                    let base_fuel = CLONE_CONTRACT_BASE_FUEL
                        .max(store.data().pq_fuel.delegate_call_base)
                        .saturating_add(host_copy_fuel(total_bytes));
                    consume_host_fuel(&mut store, base_fuel)?;

                    let vm = store.data().vm.clone();
                    let world = store.data().world.clone();
                    let parent = store.data().frame.clone();
                    let slot_journal = store.data().slot_journal.clone();
                    let expected_revert = world.lock().unwrap().cheatcodes.expect_revert.take();

                    if let Err(e) = ensure_not_static(&parent, "clone-contract") {
                        return Ok((apply_expect_revert(expected_revert, Err(e)),));
                    }
                    if store.data().deferred.in_cloned_init {
                        return Ok((apply_expect_revert(
                            expected_revert,
                            Err("clone-contract is forbidden inside cloned init frame".to_string()),
                        ),));
                    }
                    let Ok(src) = <[u8; 32]>::try_from(source_bytes.as_slice()) else {
                        return Ok((apply_expect_revert(
                            expected_revert,
                            Err("clone-contract source must be 32 bytes".to_string()),
                        ),));
                    };
                    let Ok(salt) = <[u8; 32]>::try_from(salt_bytes.as_slice()) else {
                        return Ok((apply_expect_revert(
                            expected_revert,
                            Err("clone-contract salt must be 32 bytes".to_string()),
                        ),));
                    };
                    if src == ZERO_WORD {
                        return Ok((apply_expect_revert(
                            expected_revert,
                            Err("cannot clone code from zero address".to_string()),
                        ),));
                    }
                    if parent.depth >= MAX_CALL_DEPTH {
                        return Ok((apply_expect_revert(
                            expected_revert,
                            Err(format!("clone-contract depth limit {MAX_CALL_DEPTH} exceeded")),
                        ),));
                    }
                    if slot_journal.lock().unwrap().cloned_count >= MAX_CLONES_PER_TX {
                        return Ok((apply_expect_revert(
                            expected_revert,
                            Err(format!("clone-contract per-tx limit ({MAX_CLONES_PER_TX}) exceeded")),
                        ),));
                    }
                    let caller = parent.contract_address;
                    let (code_hash, new_addr) = {
                        let w = world.lock().unwrap();
                        let Some(&code_hash) = w.accounts.get(&src) else {
                            return Ok((apply_expect_revert(
                                expected_revert,
                                Err("clone-contract source has no code".to_string()),
                            ),));
                        };
                        if !w.code.contains_key(&code_hash) {
                            return Ok((apply_expect_revert(
                                expected_revert,
                                Err("clone-contract source code bytes missing".to_string()),
                            ),));
                        }
                        let new_addr = FortAddress::derive_contract(&caller, &salt, &code_hash);
                        if w.accounts.contains_key(&new_addr.0) {
                            return Ok((apply_expect_revert(
                                expected_revert,
                                Err("cloned contract address already deployed".to_string()),
                            ),));
                        }
                        (code_hash, new_addr)
                    };

                    if init_payload.is_empty() {
                        let mut w = world.lock().unwrap();
                        w.accounts.insert(new_addr.0, code_hash);
                        w.pending_creator_init.insert(new_addr.0, caller);
                        slot_journal.lock().unwrap().cloned_count += 1;
                        return Ok((apply_expect_revert(expected_revert, Ok(new_addr.0.to_vec())),));
                    }

                    if init_payload.len() < 4 || init_payload[..4] != INIT_SELECTOR {
                        return Ok((apply_expect_revert(
                            expected_revert,
                            Err("clone-contract init_payload must start with reserved init opcode 0x00000000".to_string()),
                        ),));
                    }

                    let pre_snapshot = world.lock().unwrap().clone();
                    {
                        let mut w = world.lock().unwrap();
                        w.accounts.insert(new_addr.0, code_hash);
                    }
                    let remaining_fuel = store.get_fuel().unwrap_or(0);
                    let child_gas = eip150_child_fuel(remaining_fuel, None);
                    let child_frame = CallFrame {
                        contract_address: new_addr.0,
                        caller_tag: caller,
                        disclosed_value: None,
                        attached_value_commitment: [0u8; 32],
                        is_static: false,
                        depth: parent.depth + 1,
                    };
                    let child_deferred = DeferredFrameCtx {
                        in_deferred_context: false,
                        deferred_phase_funding: false,
                        deferred_authorized_opcode: None,
                        deferred_opcode_entered: false,
                        deferred_inline_depth: store.data().deferred.deferred_inline_depth,
                        in_cloned_init: true,
                        deferred_origin_hash: store.data().deferred.deferred_origin_hash,
                    };
                    let res = vm
                        .execute_frame_internal(
                            world.clone(),
                            child_frame,
                            new_addr.0,
                            true,
                            false,
                            init_payload,
                            child_gas,
                            slot_journal.clone(),
                            Arc::new(Mutex::new(AttachmentConsumption::default())),
                            child_deferred,
                        )
                        .await
                        .map_err(|e| wasmtime::Error::msg(e.to_string()))?;

                    if res.out_of_fuel {
                        let child_used = match &res.outcome {
                            ExecOutcome::Success { fuel_used, .. }
                            | ExecOutcome::Reverted { fuel_used, .. } => *fuel_used,
                        };
                        restore_world_preserving_consumed_cheatcodes(&world, pre_snapshot);
                        consume_host_fuel(&mut store, child_used)?;
                        return Ok((apply_expect_revert(expected_revert, Err("out of fuel".to_string())),));
                    }
                    let (child_res, child_fuel) = match res.outcome {
                        ExecOutcome::Success { fuel_used, .. } => {
                            slot_journal.lock().unwrap().cloned_count += 1;
                            (Ok(new_addr.0.to_vec()), fuel_used)
                        }
                        ExecOutcome::Reverted { reason, fuel_used } => {
                            restore_world_preserving_consumed_cheatcodes(&world, pre_snapshot);
                            (Err(truncate_error_reason(reason)), fuel_used)
                        }
                    };
                    consume_host_fuel(&mut store, child_fuel)?;
                    Ok((apply_expect_revert(expected_revert, child_res),))
                })
            },
        )?;
        inst.func_wrap_async(
            "init-cloned",
            |mut store, (cloned_bytes, init_payload): (Vec<u8>, Vec<u8>)| {
                Box::new(async move {
                    if cloned_bytes.len() > 32 || init_payload.len() > MAX_DELEGATE_PAYLOAD_BYTES {
                        return Err(wasmtime::Error::msg(
                            "init-cloned input exceeds host size limits",
                        ));
                    }
                    let total_bytes = cloned_bytes.len().saturating_add(init_payload.len());
                    let base_fuel = store
                        .data()
                        .pq_fuel
                        .delegate_call_base
                        .saturating_add(host_copy_fuel(total_bytes));
                    consume_host_fuel(&mut store, base_fuel)?;

                    let vm = store.data().vm.clone();
                    let world = store.data().world.clone();
                    let parent = store.data().frame.clone();
                    let slot_journal = store.data().slot_journal.clone();
                    let expected_revert = world.lock().unwrap().cheatcodes.expect_revert.take();

                    if let Err(e) = ensure_not_static(&parent, "init-cloned") {
                        return Ok((apply_expect_revert(expected_revert, Err(e)),));
                    }
                    if store.data().deferred.in_cloned_init {
                        return Ok((apply_expect_revert(
                            expected_revert,
                            Err("init-cloned is forbidden inside cloned init frame".to_string()),
                        ),));
                    }
                    if init_payload.len() < 4 || init_payload[..4] != INIT_SELECTOR {
                        return Ok((apply_expect_revert(
                            expected_revert,
                            Err("init-cloned payload must start with reserved init opcode 0x00000000".to_string()),
                        ),));
                    }
                    let Ok(target) = <[u8; 32]>::try_from(cloned_bytes.as_slice()) else {
                        return Ok((apply_expect_revert(
                            expected_revert,
                            Err("init-cloned address must be 32 bytes".to_string()),
                        ),));
                    };
                    if parent.depth >= MAX_CALL_DEPTH {
                        return Ok((apply_expect_revert(
                            expected_revert,
                            Err(format!("init-cloned depth limit {MAX_CALL_DEPTH} exceeded")),
                        ),));
                    }
                    {
                        let w = world.lock().unwrap();
                        let Some(&expected_copier) = w.pending_creator_init.get(&target) else {
                            return Ok((apply_expect_revert(
                                expected_revert,
                                Err("contract is not awaiting copier initialization".to_string()),
                            ),));
                        };
                        if expected_copier != parent.contract_address {
                            return Ok((apply_expect_revert(
                                expected_revert,
                                Err("init for a copied contract may only be called by the copying contract".to_string()),
                            ),));
                        }
                    }

                    let remaining_fuel = store.get_fuel().unwrap_or(0);
                    let child_gas = eip150_child_fuel(remaining_fuel, None);
                    let child = CallFrame {
                        contract_address: target,
                        caller_tag: parent.contract_address,
                        disclosed_value: None,
                        attached_value_commitment: [0u8; 32],
                        is_static: false,
                        depth: parent.depth + 1,
                    };
                    let child_deferred = DeferredFrameCtx {
                        in_deferred_context: false,
                        deferred_phase_funding: false,
                        deferred_authorized_opcode: None,
                        deferred_opcode_entered: false,
                        deferred_inline_depth: store.data().deferred.deferred_inline_depth,
                        in_cloned_init: true,
                        deferred_origin_hash: store.data().deferred.deferred_origin_hash,
                    };
                    let res = vm
                        .execute_frame_internal(
                            world.clone(),
                            child,
                            target,
                            true,
                            false,
                            init_payload,
                            child_gas,
                            slot_journal,
                            Arc::new(Mutex::new(AttachmentConsumption::default())),
                            child_deferred,
                        )
                        .await
                        .map_err(|e| wasmtime::Error::msg(e.to_string()))?;

                    if res.out_of_fuel {
                        let child_used = match &res.outcome {
                            ExecOutcome::Success { fuel_used, .. }
                            | ExecOutcome::Reverted { fuel_used, .. } => *fuel_used,
                        };
                        consume_host_fuel(
                            &mut store,
                            child_used.saturating_add(host_copy_fuel("out of fuel".len())),
                        )?;
                        return Ok((apply_expect_revert(expected_revert, Err("out of fuel".to_string())),));
                    }
                    let (child_res, child_fuel, ret_len) = match res.outcome {
                        ExecOutcome::Success { output, fuel_used, .. } => {
                            world.lock().unwrap().pending_creator_init.remove(&target);
                            let n = output.len();
                            (Ok(output), fuel_used, n)
                        }
                        ExecOutcome::Reverted { reason, fuel_used } => {
                            let r = truncate_error_reason(reason);
                            let n = r.len();
                            (Err(r), fuel_used, n)
                        }
                    };
                    consume_host_fuel(
                        &mut store,
                        child_fuel.saturating_add(host_copy_fuel(ret_len)),
                    )?;
                    Ok((apply_expect_revert(expected_revert, child_res),))
                })
            },
        )?;
        inst.func_wrap_async(
            "call-contract",
            |store, (target_bytes, payload, value_le): (Vec<u8>, Vec<u8>, Vec<u8>)| {
                Box::new(exec_call_contract_vm(store, target_bytes, payload, value_le, None))
            },
        )?;
        inst.func_wrap_async(
            "call-contract-gas",
            |store, (target_bytes, payload, value_le, gas_cap): (Vec<u8>, Vec<u8>, Vec<u8>, u64)| {
                Box::new(exec_call_contract_vm(
                    store,
                    target_bytes,
                    payload,
                    value_le,
                    Some(gas_cap),
                ))
            },
        )?;
        inst.func_wrap_async(
            "static-call",
            |store, (target_bytes, payload): (Vec<u8>, Vec<u8>)| {
                Box::new(exec_static_call_vm(store, target_bytes, payload, None))
            },
        )?;
        inst.func_wrap_async(
            "static-call-gas",
            |store, (target_bytes, payload, gas_cap): (Vec<u8>, Vec<u8>, u64)| {
                Box::new(exec_static_call_vm(store, target_bytes, payload, Some(gas_cap)))
            },
        )?;
    }

    // 5. solid:chain-ctx/custody@0.1.0 (FIP-115 Mode A — ALL 17 hostcalls, full invariants & static checks!)
    {
        let mut inst = linker.instance("solid:chain-ctx/custody@0.1.0")?;

        // 1. accept-custody() -> result<list<u8>, string>
        inst.func_wrap(
            "accept-custody",
            |mut store, (): ()| -> wasmtime::Result<(std::result::Result<Vec<u8>, String>,)> {
                consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
                if let Err(e) = ensure_not_static(&store.data().frame, "accept-custody") {
                    return Ok((Err(e),));
                }
                {
                    let att = store.data().attachment.lock().unwrap();
                    if att.accepted_attached_value {
                        return Ok((Err("custody already accepted in this call".to_string()),));
                    }
                    if att.custody_note_consumed {
                        return Ok((Err(
                            "attached value already consumed as FIP-115 Mode B CustodyNote".to_string(),
                        ),));
                    }
                }
                let amt = store.data().frame.disclosed_value.unwrap_or(0);
                let addr = store.data().frame.contract_address;
                {
                    let mut w = store.data().world.lock().unwrap();
                    if let Err(e) = w.credit_custody(addr, amt) {
                        return Ok((Err(e),));
                    }
                    if amt > 0 && !w.cheatcodes.observed_shielded_deposits.contains(&amt) {
                        w.cheatcodes.observed_shielded_deposits.push(amt);
                    }
                }
                store.data().attachment.lock().unwrap().accepted_attached_value = true;
                Ok((Ok(amt.to_le_bytes().to_vec()),))
            },
        )?;

        // 2. custody-balances() -> tuple<list<u8>, list<u8>, list<u8>> = (total, reserved, free)
        inst.func_wrap(
            "custody-balances",
            |mut store, (): ()| -> wasmtime::Result<((Vec<u8>, Vec<u8>, Vec<u8>),)> {
                consume_host_fuel(&mut store, FUEL_CUSTODY_READ)?;
                let addr = store.data().frame.contract_address;
                let w = store.data().world.lock().unwrap();
                let (total, reserved, free) = w
                    .custody_balances(&addr)
                    .map_err(wasmtime::Error::msg)?;
                Ok(((
                    total.to_le_bytes().to_vec(),
                    reserved.to_le_bytes().to_vec(),
                    free.to_le_bytes().to_vec(),
                ),))
            },
        )?;

        // 3. emit-sealed-output(value-le, envelope) -> result<list<u8>, string>
        inst.func_wrap(
            "emit-sealed-output",
            |mut store,
             (value_le, env): (Vec<u8>, WitSealedNoteEnvelope)|
             -> wasmtime::Result<(std::result::Result<Vec<u8>, String>,)> {
                let bytes = value_le
                    .len()
                    .saturating_add(env.spend_pk.len())
                    .saturating_add(env.blinding.len())
                    .saturating_add(env.kem_ciphertext.len())
                    .saturating_add(env.aead_ciphertext.len());
                consume_host_fuel(
                    &mut store,
                    FUEL_CUSTODY_SEALED_PAYOUT.saturating_add(host_copy_fuel(bytes)),
                )?;
                if let Err(e) = ensure_not_static(&store.data().frame, "emit-sealed-output") {
                    return Ok((Err(e),));
                }
                let value = match parse_u128_le(&value_le, "value-le") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                if value == 0 {
                    return Ok((Err("payout value must be > 0".to_string()),));
                }
                let cm = match verify_and_build_sealed_note_cm(value, &env) {
                    Ok(c) => c,
                    Err(e) => return Ok((Err(e),)),
                };
                let addr = store.data().frame.contract_address;
                let mut w = store.data().world.lock().unwrap();
                let (_, _, free) = match w.custody_balances(&addr) {
                    Ok(b) => b,
                    Err(e) => return Ok((Err(e),)),
                };
                if value > free {
                    return Ok((Err(format!(
                        "insufficient free_balance for shielded payout: requested {value}, free {free}"
                    )),));
                }
                let cs = w.custody_states.entry(addr).or_default();
                cs.custody_balance -= value;
                w.emit_seq = w.emit_seq.wrapping_add(1);
                Ok((Ok(cm.to_vec()),))
            },
        )?;

        // 4. burn-custody(value-le) -> result<_, string>
        inst.func_wrap(
            "burn-custody",
            |mut store, (value_le,): (Vec<u8>,)| -> wasmtime::Result<(std::result::Result<(), String>,)> {
                guard_fixed_slice(&mut store, &value_le, "value-le")?;
                consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
                if let Err(e) = ensure_not_static(&store.data().frame, "burn-custody") {
                    return Ok((Err(e),));
                }
                let value = match parse_u128_le(&value_le, "value-le") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                if value == 0 {
                    return Ok((Err("burn-custody value must be > 0".to_string()),));
                }
                let addr = store.data().frame.contract_address;
                let mut w = store.data().world.lock().unwrap();
                let (_, _, free) = match w.custody_balances(&addr) {
                    Ok(b) => b,
                    Err(e) => return Ok((Err(e),)),
                };
                if value > free {
                    return Ok((Err(format!(
                        "insufficient free_balance for burn-custody: requested {value}, free {free}"
                    )),));
                }
                let cs = w.custody_states.entry(addr).or_default();
                cs.custody_balance -= value;
                w.custody_burned = w.custody_burned.saturating_add(value);
                Ok((Ok(()),))
            },
        )?;

        // 5. reserve-bucket(...) -> result<u64, string>
        inst.func_wrap(
            "reserve-bucket",
            |mut store,
             (bid, owner, benef, amount_le, exp): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, u64)|
             -> wasmtime::Result<(std::result::Result<u64, String>,)> {
                guard_fixed_slice(&mut store, &bid, "bucket-id")?;
                guard_fixed_slice(&mut store, &owner, "owner-id")?;
                guard_fixed_slice(&mut store, &benef, "beneficiary-id")?;
                guard_fixed_slice(&mut store, &amount_le, "amount-le")?;
                consume_host_fuel(&mut store, FUEL_CUSTODY_RESERVE_NEW)?;
                if let Err(e) = ensure_not_static(&store.data().frame, "reserve-bucket") {
                    return Ok((Err(e),));
                }
                let bucket_id = match parse_bytes32(&bid, "bucket-id") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let owner_id = match parse_bytes32(&owner, "owner-id") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let beneficiary_id = match parse_bytes32(&benef, "beneficiary-id") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let amt = match parse_u128_le(&amount_le, "amount-le") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                if amt < MIN_BUCKET_AMOUNT {
                    return Ok((Err(format!(
                        "bucket amount {amt} below MIN_BUCKET_AMOUNT {MIN_BUCKET_AMOUNT}"
                    )),));
                }
                let addr = store.data().frame.contract_address;
                let mut w = store.data().world.lock().unwrap();
                let h = w.cheatcodes.block_height;
                if exp <= h {
                    return Ok((Err(format!(
                        "acceptance_expiry ({exp}) must be strictly greater than current block_height ({h})"
                    )),));
                }
                if w.custody_buckets.contains_key(&(addr, bucket_id)) {
                    return Ok((Err(
                        "bucket already exists; use recycle-bucket after close-bucket".to_string(),
                    ),));
                }
                let (_, _, free) = match w.custody_balances(&addr) {
                    Ok(b) => b,
                    Err(e) => return Ok((Err(e),)),
                };
                if amt > free {
                    return Ok((Err(format!(
                        "insufficient free_balance for reserve-bucket: requested {amt}, free {free}"
                    )),));
                }
                let cs = w.custody_states.entry(addr).or_default();
                if cs.active_bucket_count >= MAX_BUCKETS_PER_CONTRACT {
                    return Ok((Err(format!(
                        "contract active_bucket_count reached MAX_BUCKETS_PER_CONTRACT ({MAX_BUCKETS_PER_CONTRACT})"
                    )),));
                }
                cs.reserved_total = cs.reserved_total.saturating_add(amt);
                cs.active_bucket_count += 1;
                let bucket = CustodyBucket {
                    bucket_id,
                    epoch: 1,
                    owner_id,
                    beneficiary_id,
                    balance: amt,
                    encumbered_balance: 0,
                    acceptance_expiry: exp,
                    final_reclaim_height: exp,
                    state: 0,
                };
                if let Err(e) = bucket.validate() {
                    return Ok((Err(e),));
                }
                w.custody_buckets.insert((addr, bucket_id), bucket);
                Ok((Ok(1),))
            },
        )?;

        // 6. get-bucket(bucket-id) -> option<bucket-info>
        inst.func_wrap(
            "get-bucket",
            |mut store, (bid,): (Vec<u8>,)| -> wasmtime::Result<(Option<WitBucketInfo>,)> {
                guard_fixed_slice(&mut store, &bid, "bucket-id")?;
                consume_host_fuel(&mut store, FUEL_CUSTODY_READ)?;
                let Ok(bucket_id) = parse_bytes32(&bid, "bucket-id") else {
                    return Ok((None,));
                };
                let addr = store.data().frame.contract_address;
                let w = store.data().world.lock().unwrap();
                let h = w.cheatcodes.block_height;
                let info = w.custody_buckets.get(&(addr, bucket_id)).map(|b| WitBucketInfo {
                    bucket_id: b.bucket_id.to_vec(),
                    epoch: b.epoch,
                    owner_id: b.owner_id.to_vec(),
                    beneficiary_id: b.beneficiary_id.to_vec(),
                    balance_le: b.balance.to_le_bytes().to_vec(),
                    encumbered_balance_le: b.encumbered_balance.to_le_bytes().to_vec(),
                    acceptance_expiry: b.acceptance_expiry,
                    final_reclaim_height: b.final_reclaim_height,
                    state: b.effective_state(h),
                });
                Ok((info,))
            },
        )?;

        // 7. resize-bucket(bucket-id, new-amount-le, new-acceptance-expiry) -> result<_, string>
        inst.func_wrap(
            "resize-bucket",
            |mut store,
             (bid, new_amt_le, new_exp): (Vec<u8>, Vec<u8>, Option<u64>)|
             -> wasmtime::Result<(std::result::Result<(), String>,)> {
                guard_fixed_slice(&mut store, &bid, "bucket-id")?;
                guard_fixed_slice(&mut store, &new_amt_le, "new-amount-le")?;
                consume_host_fuel(&mut store, FUEL_CUSTODY_RESIZE_RECYCLE)?;
                if let Err(e) = ensure_not_static(&store.data().frame, "resize-bucket") {
                    return Ok((Err(e),));
                }
                let bucket_id = match parse_bytes32(&bid, "bucket-id") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let new_amount = match parse_u128_le(&new_amt_le, "new-amount-le") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let addr = store.data().frame.contract_address;
                let mut w = store.data().world.lock().unwrap();
                let h = w.cheatcodes.block_height;
                Ok((resize_bucket_in_world(&mut w, addr, bucket_id, new_amount, new_exp, h),))
            },
        )?;

        // 8. encumber-bucket(bucket-id, add-encumbered-le, new-final-reclaim) -> result<_, string>
        inst.func_wrap(
            "encumber-bucket",
            |mut store,
             (bid, add_enc_le, new_reclaim): (Vec<u8>, Vec<u8>, u64)|
             -> wasmtime::Result<(std::result::Result<(), String>,)> {
                guard_fixed_slice(&mut store, &bid, "bucket-id")?;
                guard_fixed_slice(&mut store, &add_enc_le, "add-encumbered-le")?;
                consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
                if let Err(e) = ensure_not_static(&store.data().frame, "encumber-bucket") {
                    return Ok((Err(e),));
                }
                let bucket_id = match parse_bytes32(&bid, "bucket-id") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let add_enc = match parse_u128_le(&add_enc_le, "add-encumbered-le") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let addr = store.data().frame.contract_address;
                let mut w = store.data().world.lock().unwrap();
                let h = w.cheatcodes.block_height;
                let Some(mut bucket) = w.custody_buckets.get(&(addr, bucket_id)).cloned() else {
                    return Ok((Err("bucket not found".to_string()),));
                };
                if bucket.state == 2 {
                    return Ok((Err("cannot encumber Closed bucket".to_string()),));
                }
                if bucket.encumbered_balance > 0 && h >= bucket.final_reclaim_height {
                    return Ok((Err(format!(
                        "cannot encumber bucket at or after terminal final_reclaim_height ({h} >= {})",
                        bucket.final_reclaim_height
                    )),));
                }
                if add_enc == 0 && new_reclaim <= bucket.final_reclaim_height {
                    return Ok((Err(
                        "encumber-bucket must add encumbrance or advance final_reclaim_height"
                            .to_string(),
                    ),));
                }
                if new_reclaim < bucket.final_reclaim_height {
                    return Ok((Err("new_final_reclaim must be >= current".to_string()),));
                }
                if new_reclaim <= h {
                    return Ok((Err("new_final_reclaim must exceed current block_height".to_string()),));
                }
                let max_reclaim = bucket.acceptance_expiry.saturating_add(MAX_EXTENSION_WINDOW);
                if new_reclaim > max_reclaim {
                    return Ok((Err(format!(
                        "new_final_reclaim ({new_reclaim}) exceeds MAX_EXTENSION_WINDOW ceiling ({max_reclaim})"
                    )),));
                }
                let Some(next_enc) = bucket.encumbered_balance.checked_add(add_enc) else {
                    return Ok((Err("encumbered_balance overflow".to_string()),));
                };
                if next_enc > bucket.balance {
                    return Ok((Err(format!(
                        "encumbered_balance ({next_enc}) cannot exceed bucket balance ({})",
                        bucket.balance
                    )),));
                }
                bucket.encumbered_balance = next_enc;
                bucket.final_reclaim_height = new_reclaim;
                if let Err(e) = bucket.validate() {
                    return Ok((Err(e),));
                }
                w.custody_buckets.insert((addr, bucket_id), bucket);
                Ok((Ok(()),))
            },
        )?;

        // 9. unencumber-bucket(bucket-id, sub-encumbered-le) -> result<_, string>
        inst.func_wrap(
            "unencumber-bucket",
            |mut store,
             (bid, sub_enc_le): (Vec<u8>, Vec<u8>)|
             -> wasmtime::Result<(std::result::Result<(), String>,)> {
                guard_fixed_slice(&mut store, &bid, "bucket-id")?;
                guard_fixed_slice(&mut store, &sub_enc_le, "sub-encumbered-le")?;
                consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
                if let Err(e) = ensure_not_static(&store.data().frame, "unencumber-bucket") {
                    return Ok((Err(e),));
                }
                let bucket_id = match parse_bytes32(&bid, "bucket-id") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let sub_enc = match parse_u128_le(&sub_enc_le, "sub-encumbered-le") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let addr = store.data().frame.contract_address;
                let mut w = store.data().world.lock().unwrap();
                let Some(mut bucket) = w.custody_buckets.get(&(addr, bucket_id)).cloned() else {
                    return Ok((Err("bucket not found".to_string()),));
                };
                if bucket.state == 2 {
                    return Ok((Err("cannot unencumber Closed bucket".to_string()),));
                }
                let Some(next) = bucket.encumbered_balance.checked_sub(sub_enc) else {
                    return Ok((Err("sub_encumbered exceeds encumbered_balance".to_string()),));
                };
                bucket.encumbered_balance = next;
                if let Err(e) = bucket.validate() {
                    return Ok((Err(e),));
                }
                w.custody_buckets.insert((addr, bucket_id), bucket);
                Ok((Ok(()),))
            },
        )?;

        // 10. expire-encumbrance(bucket-id) -> result<list<u8>, string>
        inst.func_wrap(
            "expire-encumbrance",
            |mut store, (bid,): (Vec<u8>,)| -> wasmtime::Result<(std::result::Result<Vec<u8>, String>,)> {
                guard_fixed_slice(&mut store, &bid, "bucket-id")?;
                consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
                if let Err(e) = ensure_not_static(&store.data().frame, "expire-encumbrance") {
                    return Ok((Err(e),));
                }
                let bucket_id = match parse_bytes32(&bid, "bucket-id") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let addr = store.data().frame.contract_address;
                let mut w = store.data().world.lock().unwrap();
                let h = w.cheatcodes.block_height;
                let Some(mut bucket) = w.custody_buckets.get(&(addr, bucket_id)).cloned() else {
                    return Ok((Err("bucket not found".to_string()),));
                };
                if bucket.state == 2 {
                    return Ok((Err("cannot expire encumbrance on Closed bucket".to_string()),));
                }
                if h < bucket.final_reclaim_height {
                    return Ok((Err(format!(
                        "final_reclaim_height not reached: current {h} < {}",
                        bucket.final_reclaim_height
                    )),));
                }
                let cleared = bucket.encumbered_balance;
                bucket.encumbered_balance = 0;
                bucket.state = 1; // Draining
                if let Err(e) = bucket.validate() {
                    return Ok((Err(e),));
                }
                w.custody_buckets.insert((addr, bucket_id), bucket);
                Ok((Ok(cleared.to_le_bytes().to_vec()),))
            },
        )?;

        // 11. payout-from-bucket-sealed(bucket-id, value-le, from-encumbered-le, envelope) -> result<list<u8>, string>
        inst.func_wrap(
            "payout-from-bucket-sealed",
            |mut store,
             (bid, val_le, from_enc_le, env): (
                Vec<u8>,
                Vec<u8>,
                Vec<u8>,
                WitSealedNoteEnvelope,
            )|
             -> wasmtime::Result<(std::result::Result<Vec<u8>, String>,)> {
                let bytes = bid
                    .len()
                    .saturating_add(val_le.len())
                    .saturating_add(from_enc_le.len())
                    .saturating_add(env.spend_pk.len())
                    .saturating_add(env.blinding.len())
                    .saturating_add(env.kem_ciphertext.len())
                    .saturating_add(env.aead_ciphertext.len());
                consume_host_fuel(
                    &mut store,
                    FUEL_CUSTODY_SEALED_PAYOUT.saturating_add(host_copy_fuel(bytes)),
                )?;
                if let Err(e) = ensure_not_static(&store.data().frame, "payout-from-bucket-sealed")
                {
                    return Ok((Err(e),));
                }
                let bucket_id = match parse_bytes32(&bid, "bucket-id") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let value = match parse_u128_le(&val_le, "value-le") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let from_enc = match parse_u128_le(&from_enc_le, "from-encumbered-le") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let cm = match verify_and_build_sealed_note_cm(value, &env) {
                    Ok(c) => c,
                    Err(e) => return Ok((Err(e),)),
                };
                let addr = store.data().frame.contract_address;
                let mut w = store.data().world.lock().unwrap();
                match debit_bucket_for_payout_or_burn(&mut w, addr, bucket_id, value, from_enc, false) {
                    Ok(()) => {
                        w.emit_seq = w.emit_seq.wrapping_add(1);
                        Ok((Ok(cm.to_vec()),))
                    }
                    Err(e) => Ok((Err(e),)),
                }
            },
        )?;

        // 12. payout-from-bucket-push(bucket-id, value-le, from-encumbered-le, recipient-ek, spend-pk, memo) -> result<list<u8>, string>
        inst.func_wrap(
            "payout-from-bucket-push",
            |mut store,
             (bid, val_le, from_enc_le, ek, spk, memo): (
                Vec<u8>,
                Vec<u8>,
                Vec<u8>,
                Vec<u8>,
                Vec<u8>,
                Vec<u8>,
            )|
             -> wasmtime::Result<(std::result::Result<Vec<u8>, String>,)> {
                let bytes = bid
                    .len()
                    .saturating_add(val_le.len())
                    .saturating_add(from_enc_le.len())
                    .saturating_add(ek.len())
                    .saturating_add(spk.len())
                    .saturating_add(memo.len());
                consume_host_fuel(
                    &mut store,
                    FUEL_CUSTODY_PUSH_PAYOUT.saturating_add(host_copy_fuel(bytes)),
                )?;
                if let Err(e) = ensure_not_static(&store.data().frame, "payout-from-bucket-push") {
                    return Ok((Err(e),));
                }
                let bucket_id = match parse_bytes32(&bid, "bucket-id") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let value = match parse_u128_le(&val_le, "value-le") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let from_enc = match parse_u128_le(&from_enc_le, "from-encumbered-le") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let addr = store.data().frame.contract_address;
                let (tx_hash, seq) = {
                    let w = store.data().world.lock().unwrap();
                    (w.tx_hash, w.emit_seq)
                };
                let cm = match build_deterministic_push_note_cm(
                    value,
                    tx_hash,
                    addr,
                    seq,
                    &ek,
                    &spk,
                    &memo,
                    b"fort:fip115:push:kem:v2:",
                    b"fort:fip115:push:blind:v2:",
                ) {
                    Ok(c) => c,
                    Err(e) => return Ok((Err(e),)),
                };
                let mut w = store.data().world.lock().unwrap();
                match debit_bucket_for_payout_or_burn(&mut w, addr, bucket_id, value, from_enc, false) {
                    Ok(()) => {
                        w.emit_seq = w.emit_seq.wrapping_add(1);
                        Ok((Ok(cm.to_vec()),))
                    }
                    Err(e) => Ok((Err(e),)),
                }
            },
        )?;

        // 13. burn-from-bucket(bucket-id, value-le, from-encumbered-le) -> result<_, string>
        inst.func_wrap(
            "burn-from-bucket",
            |mut store,
             (bid, val_le, from_enc_le): (Vec<u8>, Vec<u8>, Vec<u8>)|
             -> wasmtime::Result<(std::result::Result<(), String>,)> {
                guard_fixed_slice(&mut store, &bid, "bucket-id")?;
                guard_fixed_slice(&mut store, &val_le, "value-le")?;
                guard_fixed_slice(&mut store, &from_enc_le, "from-encumbered-le")?;
                consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
                if let Err(e) = ensure_not_static(&store.data().frame, "burn-from-bucket") {
                    return Ok((Err(e),));
                }
                let bucket_id = match parse_bytes32(&bid, "bucket-id") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let value = match parse_u128_le(&val_le, "value-le") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let from_enc = match parse_u128_le(&from_enc_le, "from-encumbered-le") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let addr = store.data().frame.contract_address;
                let mut w = store.data().world.lock().unwrap();
                Ok((debit_bucket_for_payout_or_burn(&mut w, addr, bucket_id, value, from_enc, true),))
            },
        )?;

        // 14. release-bucket-to-free(bucket-id, value-le) -> result<_, string>
        inst.func_wrap(
            "release-bucket-to-free",
            |mut store,
             (bid, val_le): (Vec<u8>, Vec<u8>)|
             -> wasmtime::Result<(std::result::Result<(), String>,)> {
                guard_fixed_slice(&mut store, &bid, "bucket-id")?;
                guard_fixed_slice(&mut store, &val_le, "value-le")?;
                consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
                if let Err(e) = ensure_not_static(&store.data().frame, "release-bucket-to-free") {
                    return Ok((Err(e),));
                }
                let bucket_id = match parse_bytes32(&bid, "bucket-id") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let value = match parse_u128_le(&val_le, "value-le") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                if value == 0 {
                    return Ok((Err("release value must be > 0".to_string()),));
                }
                let addr = store.data().frame.contract_address;
                let mut w = store.data().world.lock().unwrap();
                let Some(mut bucket) = w.custody_buckets.get(&(addr, bucket_id)).cloned() else {
                    return Ok((Err("bucket not found".to_string()),));
                };
                if bucket.state == 2 {
                    return Ok((Err("cannot release Closed bucket".to_string()),));
                }
                let unencumbered = match bucket.unencumbered_balance() {
                    Ok(u) => u,
                    Err(e) => return Ok((Err(e),)),
                };
                if value > unencumbered {
                    return Ok((Err(format!(
                        "release amount ({value}) exceeds unencumbered balance ({unencumbered})"
                    )),));
                }
                bucket.balance -= value;
                if let Err(e) = bucket.validate() {
                    return Ok((Err(e),));
                }
                let cs = w.custody_states.entry(addr).or_default();
                let Some(next_res) = cs.reserved_total.checked_sub(value) else {
                    return Ok((Err("reserved_total underflow".to_string()),));
                };
                cs.reserved_total = next_res;
                w.custody_buckets.insert((addr, bucket_id), bucket);
                Ok((Ok(()),))
            },
        )?;

        // 15. rebalance-buckets-batch(ops) -> result<_, string>
        inst.func_wrap(
            "rebalance-buckets-batch",
            |mut store,
             (ops,): (Vec<WitRebalanceOp>,)|
             -> wasmtime::Result<(std::result::Result<(), String>,)> {
                if ops.len() > MAX_REBALANCE_OPS {
                    let extra_bytes: usize = ops
                        .len()
                        .saturating_mul(std::mem::size_of::<WitRebalanceOp>())
                        .saturating_add(
                            ops.iter()
                                .map(|o| o.bucket_id.len().saturating_add(o.delta_le.len()))
                                .fold(0usize, usize::saturating_add),
                        );
                    consume_host_fuel(
                        &mut store,
                        FUEL_CUSTODY_REBALANCE_BASE.saturating_add(host_copy_fuel(extra_bytes)),
                    )?;
                    return Err(wasmtime::Error::msg(format!(
                        "rebalance-buckets-batch op count {} exceeds MAX_REBALANCE_OPS ({MAX_REBALANCE_OPS})",
                        ops.len()
                    )));
                }
                for op in &ops {
                    guard_fixed_slice(&mut store, &op.bucket_id, "op.bucket-id")?;
                    guard_fixed_slice(&mut store, &op.delta_le, "op.delta-le")?;
                }
                let fuel = FUEL_CUSTODY_REBALANCE_BASE
                    .saturating_add((ops.len() as u64).saturating_mul(FUEL_CUSTODY_REBALANCE_PER_OP));
                consume_host_fuel(&mut store, fuel)?;
                if let Err(e) = ensure_not_static(&store.data().frame, "rebalance-buckets-batch") {
                    return Ok((Err(e),));
                }
                if ops.is_empty() {
                    return Ok((Err("rebalance-buckets-batch requires >= 1 op".to_string()),));
                }
                let mut parsed = Vec::with_capacity(ops.len());
                let mut seen = BTreeSet::new();
                for op in ops {
                    let bid = match parse_bytes32(&op.bucket_id, "op.bucket-id") {
                        Ok(v) => v,
                        Err(e) => return Ok((Err(e),)),
                    };
                    let delta = match parse_u128_le(&op.delta_le, "op.delta-le") {
                        Ok(v) => v,
                        Err(e) => return Ok((Err(e),)),
                    };
                    if delta == 0 {
                        return Ok((Err("rebalance op delta must be > 0".to_string()),));
                    }
                    if !seen.insert(bid) {
                        return Ok((Err("duplicate bucket_id in rebalance-buckets-batch".to_string()),));
                    }
                    parsed.push((bid, op.is_expand, delta, op.new_acceptance_expiry));
                }
                let addr = store.data().frame.contract_address;
                let mut w = store.data().world.lock().unwrap();
                let h = w.cheatcodes.block_height;
                let cp = w.clone();
                let res: std::result::Result<(), String> = (|| {
                    for &(bid, is_expand, delta, exp) in parsed.iter().filter(|o| !o.1) {
                        let _ = is_expand;
                        let cur = w
                            .custody_buckets
                            .get(&(addr, bid))
                            .ok_or_else(|| "rebalance bucket not found".to_string())?
                            .balance;
                        let next = cur
                            .checked_sub(delta)
                            .ok_or_else(|| "rebalance contraction underflow".to_string())?;
                        resize_bucket_in_world(&mut w, addr, bid, next, exp, h)?;
                    }
                    for &(bid, is_expand, delta, exp) in parsed.iter().filter(|o| o.1) {
                        let _ = is_expand;
                        let cur = w
                            .custody_buckets
                            .get(&(addr, bid))
                            .ok_or_else(|| "rebalance bucket not found".to_string())?
                            .balance;
                        let next = cur
                            .checked_add(delta)
                            .ok_or_else(|| "rebalance expansion overflow".to_string())?;
                        resize_bucket_in_world(&mut w, addr, bid, next, exp, h)?;
                    }
                    Ok(())
                })();
                if res.is_err() {
                    *w = cp;
                }
                Ok((res,))
            },
        )?;

        // 16. close-bucket(bucket-id) -> result<_, string>
        inst.func_wrap(
            "close-bucket",
            |mut store, (bid,): (Vec<u8>,)| -> wasmtime::Result<(std::result::Result<(), String>,)> {
                guard_fixed_slice(&mut store, &bid, "bucket-id")?;
                consume_host_fuel(&mut store, FUEL_CUSTODY_MUTATE)?;
                if let Err(e) = ensure_not_static(&store.data().frame, "close-bucket") {
                    return Ok((Err(e),));
                }
                let bucket_id = match parse_bytes32(&bid, "bucket-id") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let addr = store.data().frame.contract_address;
                let mut w = store.data().world.lock().unwrap();
                let Some(mut bucket) = w.custody_buckets.get(&(addr, bucket_id)).cloned() else {
                    return Ok((Err("bucket not found".to_string()),));
                };
                if bucket.state == 2 {
                    return Ok((Err("bucket is already Closed".to_string()),));
                }
                if bucket.balance != 0 || bucket.encumbered_balance != 0 {
                    return Ok((Err(format!(
                        "cannot close bucket with non-zero balance ({}) or encumbered_balance ({})",
                        bucket.balance, bucket.encumbered_balance
                    )),));
                }
                let cs = w.custody_states.entry(addr).or_default();
                let Some(next_cnt) = cs.active_bucket_count.checked_sub(1) else {
                    return Ok((Err("active_bucket_count underflow".to_string()),));
                };
                cs.active_bucket_count = next_cnt;
                bucket.state = 2; // Closed
                if let Err(e) = bucket.validate() {
                    return Ok((Err(e),));
                }
                w.custody_buckets.insert((addr, bucket_id), bucket);
                Ok((Ok(()),))
            },
        )?;

        // 17. recycle-bucket(...) -> result<u64, string>
        inst.func_wrap(
            "recycle-bucket",
            |mut store,
             (bid, owner, benef, amt_le, exp): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, u64)|
             -> wasmtime::Result<(std::result::Result<u64, String>,)> {
                guard_fixed_slice(&mut store, &bid, "bucket-id")?;
                guard_fixed_slice(&mut store, &owner, "owner-id")?;
                guard_fixed_slice(&mut store, &benef, "beneficiary-id")?;
                guard_fixed_slice(&mut store, &amt_le, "amount-le")?;
                consume_host_fuel(&mut store, FUEL_CUSTODY_RESIZE_RECYCLE)?;
                if let Err(e) = ensure_not_static(&store.data().frame, "recycle-bucket") {
                    return Ok((Err(e),));
                }
                let bucket_id = match parse_bytes32(&bid, "bucket-id") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let owner_id = match parse_bytes32(&owner, "owner-id") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let beneficiary_id = match parse_bytes32(&benef, "beneficiary-id") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                let amt = match parse_u128_le(&amt_le, "amount-le") {
                    Ok(v) => v,
                    Err(e) => return Ok((Err(e),)),
                };
                if amt < MIN_BUCKET_AMOUNT {
                    return Ok((Err(format!(
                        "recycled bucket amount {amt} below MIN_BUCKET_AMOUNT {MIN_BUCKET_AMOUNT}"
                    )),));
                }
                let addr = store.data().frame.contract_address;
                let mut w = store.data().world.lock().unwrap();
                let h = w.cheatcodes.block_height;
                if exp <= h {
                    return Ok((Err(format!(
                        "acceptance_expiry ({exp}) must be strictly greater than block_height ({h})"
                    )),));
                }
                let Some(prev) = w.custody_buckets.get(&(addr, bucket_id)).cloned() else {
                    return Ok((Err("cannot recycle non-existent bucket".to_string()),));
                };
                if prev.state != 2 || prev.balance != 0 || prev.encumbered_balance != 0 {
                    return Ok((Err(
                        "bucket must be Closed with zero balance before recycle-bucket".to_string(),
                    ),));
                }
                let Some(next_epoch) = prev.epoch.checked_add(1) else {
                    return Ok((Err("bucket epoch overflow".to_string()),));
                };
                let (_, _, free) = match w.custody_balances(&addr) {
                    Ok(b) => b,
                    Err(e) => return Ok((Err(e),)),
                };
                if amt > free {
                    return Ok((Err(format!(
                        "insufficient free_balance for recycle-bucket: requested {amt}, free {free}"
                    )),));
                }
                let cs = w.custody_states.entry(addr).or_default();
                if cs.active_bucket_count >= MAX_BUCKETS_PER_CONTRACT {
                    return Ok((Err(format!(
                        "contract active_bucket_count reached MAX_BUCKETS_PER_CONTRACT ({MAX_BUCKETS_PER_CONTRACT})"
                    )),));
                }
                cs.reserved_total = cs.reserved_total.saturating_add(amt);
                cs.active_bucket_count += 1;
                let recycled = CustodyBucket {
                    bucket_id,
                    epoch: next_epoch,
                    owner_id,
                    beneficiary_id,
                    balance: amt,
                    encumbered_balance: 0,
                    acceptance_expiry: exp,
                    final_reclaim_height: exp,
                    state: 0,
                };
                if let Err(e) = recycled.validate() {
                    return Ok((Err(e),));
                }
                w.custody_buckets.insert((addr, bucket_id), recycled);
                Ok((Ok(next_epoch),))
            },
        )?;
    }

    // 6. solid:chain-ctx/custody-notes@0.1.0 (FIP-115 Mode B — real KoalaBear & CustodyTransformAir STARK verification!)
    {
        let mut inst = linker.instance("solid:chain-ctx/custody-notes@0.1.0")?;

        inst.func_wrap(
            "accept-custody-note",
            |mut store, (): ()| -> wasmtime::Result<(std::result::Result<Vec<u8>, String>,)> {
                consume_host_fuel(&mut store, FUEL_CUSTODY_NOTE_ACCEPT)?;
                if let Err(e) = ensure_not_static(&store.data().frame, "accept-custody-note") {
                    return Ok((Err(e),));
                }
                {
                    let att = store.data().attachment.lock().unwrap();
                    if att.accepted_attached_value {
                        return Ok((Err(
                            "attached value already accepted via Mode A accept-custody()".to_string(),
                        ),));
                    }
                    if att.custody_note_consumed {
                        return Ok((Err(
                            "attached value commitment already consumed in this call".to_string(),
                        ),));
                    }
                }
                if !store.data().has_mode_b_deposit {
                    return Ok((Err(
                        "no hidden Mode B attached_value_commitment on this frame".to_string(),
                    ),));
                }
                let addr = store.data().frame.contract_address;
                let val_cm = store.data().frame.attached_value_commitment;
                let note_cm = match try_koala_compute_custody_note_commitment_bytes(&addr, &val_cm) {
                    Ok(cm) => cm,
                    Err(e) => return Ok((Err(e),)),
                };
                {
                    let mut w = store.data().world.lock().unwrap();
                    if w.spent_custody_notes.contains(&note_cm) {
                        return Ok((Err("Mode B CustodyNote commitment already spent".to_string()),));
                    }
                    if w.custody_notes.contains_key(&(addr, note_cm)) {
                        return Ok((Err("Mode B CustodyNote commitment already exists".to_string()),));
                    }
                    let h = w.cheatcodes.block_height;
                    w.custody_notes.insert(
                        (addr, note_cm),
                        CustodyNoteRecord { note_cm, val_cm, created_height: h },
                    );
                }
                store.data().attachment.lock().unwrap().custody_note_consumed = true;
                Ok((Ok(note_cm.to_vec()),))
            },
        )?;

        inst.func_wrap(
            "get-custody-note",
            |mut store, (cm,): (Vec<u8>,)| -> wasmtime::Result<(Option<WitCustodyNoteInfo>,)> {
                guard_fixed_slice(&mut store, &cm, "note-cm")?;
                consume_host_fuel(&mut store, FUEL_CUSTODY_NOTE_READ)?;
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
            },
        )?;

        inst.func_wrap(
            "transform-custody-notes",
            |mut store,
             (in_cms_raw, consume_attached, out_val_cms_raw, out_user_notes_raw, burn_le, proof): (
                Vec<Vec<u8>>,
                bool,
                Vec<Vec<u8>>,
                Vec<WitSealedHiddenOutput>,
                Vec<u8>,
                Vec<u8>,
            )|
             -> wasmtime::Result<(std::result::Result<Vec<Vec<u8>>, String>,)> {
                let total_arg_bytes: usize = proof
                    .len()
                    .saturating_add(burn_le.len())
                    .saturating_add(in_cms_raw.iter().map(|v| v.len().saturating_add(8)).sum::<usize>())
                    .saturating_add(out_val_cms_raw.iter().map(|v| v.len().saturating_add(8)).sum::<usize>())
                    .saturating_add(
                        out_user_notes_raw
                            .iter()
                            .map(|u| {
                                u.note_commitment
                                    .len()
                                    .saturating_add(u.kem_ciphertext.len())
                                    .saturating_add(u.aead_ciphertext.len())
                                    .saturating_add(32)
                            })
                            .sum::<usize>(),
                    );
                let proof_kib = (proof.len() as u64).div_ceil(1024);
                let fuel = FUEL_CUSTODY_TRANSFORM_BASE
                    .saturating_add(proof_kib.saturating_mul(FUEL_CUSTODY_TRANSFORM_PER_KIB))
                    .saturating_add(host_copy_fuel(total_arg_bytes));
                consume_host_fuel(&mut store, fuel)?;

                if proof.len() > MAX_CUSTODY_TRANSFORM_PROOF_BYTES {
                    return Err(wasmtime::Error::msg(format!(
                        "transform-custody-notes proof {} exceeds limit {MAX_CUSTODY_TRANSFORM_PROOF_BYTES}",
                        proof.len()
                    )));
                }
                if let Err(e) = ensure_not_static(&store.data().frame, "transform-custody-notes") {
                    return Ok((Err(e),));
                }
                if in_cms_raw.len() > 2
                    || out_val_cms_raw.len() > 2
                    || out_user_notes_raw.len() > 2
                {
                    return Ok((Err(
                        "transform-custody-notes supports at most 2 input notes, 2 output custody notes, and 2 user notes"
                            .to_string(),
                    ),));
                }

                let mut in_cms = Vec::with_capacity(in_cms_raw.len());
                for (i, raw) in in_cms_raw.iter().enumerate() {
                    match parse_bytes32(raw, &format!("in-note-cms[{i}]")) {
                        Ok(cm) => in_cms.push(cm),
                        Err(e) => return Ok((Err(e),)),
                    }
                }
                let mut out_val_cms = Vec::with_capacity(out_val_cms_raw.len());
                for (i, raw) in out_val_cms_raw.iter().enumerate() {
                    match parse_bytes32(raw, &format!("out-val-cms[{i}]")) {
                        Ok(vc) => out_val_cms.push(vc),
                        Err(e) => return Ok((Err(e),)),
                    }
                }
                let burn_amount = if burn_le.is_empty() {
                    0u128
                } else {
                    match parse_u128_le(&burn_le, "burn-amount-le") {
                        Ok(v) => v,
                        Err(e) => return Ok((Err(e),)),
                    }
                };

                if in_cms.len() == 2 && in_cms[0] == in_cms[1] {
                    return Ok((Err("duplicate input CustodyNote commitment".to_string()),));
                }
                let addr = store.data().frame.contract_address;
                let att_val_cm = if consume_attached {
                    {
                        let att = store.data().attachment.lock().unwrap();
                        if att.accepted_attached_value {
                            return Ok((Err(
                                "attached value already accepted via Mode A accept-custody()".to_string(),
                            ),));
                        }
                        if att.custody_note_consumed {
                            return Ok((Err(
                                "attached CustodyNote already consumed in this frame".to_string(),
                            ),));
                        }
                    }
                    if !store.data().has_mode_b_deposit {
                        return Ok((Err(
                            "consume_attached=true but no hidden Mode B attached_value_commitment on frame"
                                .to_string(),
                        ),));
                    }
                    Some(store.data().frame.attached_value_commitment)
                } else {
                    None
                };

                // Pre-check inputs exist & are unspent BEFORE expensive STARK verification.
                let (block_height, chain_id, genesis_hash) = {
                    let w = store.data().world.lock().unwrap();
                    for cm in &in_cms {
                        if w.spent_custody_notes.contains(cm) {
                            return Ok((Err("input CustodyNote already spent".to_string()),));
                        }
                        if !w.custody_notes.contains_key(&(addr, *cm)) {
                            return Ok((Err("input CustodyNote not found".to_string()),));
                        }
                    }
                    (w.cheatcodes.block_height, w.chain_id, w.genesis_hash)
                };

                let (pub_in, _out_user_notes) = match parse_and_verify_mode_b_transform(
                    chain_id,
                    &genesis_hash,
                    &addr,
                    &in_cms,
                    att_val_cm,
                    &out_val_cms,
                    &out_user_notes_raw,
                    burn_amount,
                    &proof,
                ) {
                    Ok(res) => res,
                    Err(e) => return Ok((Err(e),)),
                };

                let out_note_cms = pub_in.out_note_cms_bytes();
                {
                    let mut w = store.data().world.lock().unwrap();
                    let cp = w.clone();
                    let apply_res: std::result::Result<(), String> = (|| {
                        for cm in &in_cms {
                            w.custody_notes.remove(&(addr, *cm));
                            w.spent_custody_notes.insert(*cm);
                            w.cheatcodes.spent_nullifiers.insert(*cm);
                        }
                        for (&note_cm, &val_cm) in out_note_cms.iter().zip(out_val_cms.iter()) {
                            if w.spent_custody_notes.contains(&note_cm) {
                                return Err("output CustodyNote commitment already spent".to_string());
                            }
                            if w.custody_notes.contains_key(&(addr, note_cm)) {
                                return Err("duplicate output CustodyNote commitment".to_string());
                            }
                            w.custody_notes.insert(
                                (addr, note_cm),
                                CustodyNoteRecord {
                                    note_cm,
                                    val_cm,
                                    created_height: block_height,
                                },
                            );
                        }
                        w.mode_b_custody_burned = w.mode_b_custody_burned.saturating_add(burn_amount);
                        Ok(())
                    })();
                    if let Err(e) = apply_res {
                        *w = cp;
                        return Ok((Err(e),));
                    }
                }
                if consume_attached {
                    store.data().attachment.lock().unwrap().custody_note_consumed = true;
                }
                Ok((Ok(out_note_cms.into_iter().map(|c| c.to_vec()).collect()),))
            },
        )?;

        inst.func_wrap_async(
            "forward-custody-note",
            |mut store, (note_cm_bytes, target_bytes, payload): (Vec<u8>, Vec<u8>, Vec<u8>)| {
                Box::new(async move {
                    let total_arg_bytes = note_cm_bytes
                        .len()
                        .saturating_add(target_bytes.len())
                        .saturating_add(payload.len());
                    consume_host_fuel(
                        &mut store,
                        FUEL_CUSTODY_NOTE_ACCEPT
                            .saturating_add(2_600)
                            .saturating_add(host_copy_fuel(total_arg_bytes)),
                    )?;

                    let vm = store.data().vm.clone();
                    let world = store.data().world.clone();
                    let parent = store.data().frame.clone();
                    let slot_journal = store.data().slot_journal.clone();
                    let expected_revert = world.lock().unwrap().cheatcodes.expect_revert.take();

                    if let Err(e) = ensure_not_static(&parent, "forward-custody-note") {
                        return Ok((apply_expect_revert(expected_revert, Err(e)),));
                    }
                    if store.data().deferred.in_cloned_init {
                        return Ok((apply_expect_revert(
                            expected_revert,
                            Err("forward-custody-note is forbidden inside cloned init frame".to_string()),
                        ),));
                    }
                    if parent.depth >= MAX_CALL_DEPTH {
                        return Ok((apply_expect_revert(
                            expected_revert,
                            Err(format!(
                                "forward-custody-note nesting depth exceeds MAX_CALL_DEPTH ({MAX_CALL_DEPTH})"
                            )),
                        ),));
                    }
                    if payload.len() > MAX_DELEGATE_PAYLOAD_BYTES {
                        return Ok((apply_expect_revert(
                            expected_revert,
                            Err(format!(
                                "forward-custody-note payload {} exceeds limit {MAX_DELEGATE_PAYLOAD_BYTES}",
                                payload.len()
                            )),
                        ),));
                    }
                    if payload.len() >= 4 && payload[..4] == INIT_SELECTOR {
                        return Ok((apply_expect_revert(
                            expected_revert,
                            Err("forward-custody-note cannot invoke reserved init opcode 0x00000000".to_string()),
                        ),));
                    }
                    let Ok(target) = <[u8; 32]>::try_from(target_bytes.as_slice()) else {
                        return Ok((apply_expect_revert(
                            expected_revert,
                            Err("forward-custody-note target must be 32 bytes".to_string()),
                        ),));
                    };
                    let Ok(note_cm) = <[u8; 32]>::try_from(note_cm_bytes.as_slice()) else {
                        return Ok((apply_expect_revert(
                            expected_revert,
                            Err("forward-custody-note note_cm must be 32 bytes".to_string()),
                        ),));
                    };

                    let pre_snapshot = world.lock().unwrap().clone();
                    let pre_journal_snapshot = slot_journal.lock().unwrap().clone();
                    let val_cm = {
                        let mut w = world.lock().unwrap();
                        if w.pending_creator_init.contains_key(&target) {
                            return Ok((apply_expect_revert(
                                expected_revert,
                                Err("forward-custody-note target is awaiting creator initialization".to_string()),
                            ),));
                        }
                        if !w.accounts.contains_key(&target) {
                            return Ok((apply_expect_revert(
                                expected_revert,
                                Err("forward-custody-note target has no deployed code".to_string()),
                            ),));
                        }
                        if w.spent_custody_notes.contains(&note_cm) {
                            return Ok((apply_expect_revert(
                                expected_revert,
                                Err("Mode B CustodyNote already spent".to_string()),
                            ),));
                        }
                        let Some(rec) = w.custody_notes.remove(&(parent.contract_address, note_cm)) else {
                            return Ok((apply_expect_revert(
                                expected_revert,
                                Err("Mode B CustodyNote not found for active contract".to_string()),
                            ),));
                        };
                        w.spent_custody_notes.insert(note_cm);
                        rec.val_cm
                    };

                    let child = CallFrame {
                        contract_address: target,
                        caller_tag: parent.contract_address,
                        disclosed_value: None,
                        attached_value_commitment: val_cm,
                        is_static: false,
                        depth: parent.depth + 1,
                    };
                    let remaining_fuel = store.get_fuel().unwrap_or(0);
                    let child_gas = eip150_child_fuel(remaining_fuel, None);
                    let child_deferred = DeferredFrameCtx {
                        in_deferred_context: false,
                        deferred_phase_funding: store.data().deferred.deferred_phase_funding,
                        deferred_authorized_opcode: None,
                        deferred_opcode_entered: false,
                        deferred_inline_depth: store.data().deferred.deferred_inline_depth,
                        in_cloned_init: false,
                        deferred_origin_hash: store.data().deferred.deferred_origin_hash,
                    };
                    let res = vm
                        .execute_frame_internal(
                            world.clone(),
                            child,
                            target,
                            false,
                            true,
                            payload,
                            child_gas,
                            slot_journal.clone(),
                            Arc::new(Mutex::new(AttachmentConsumption::default())),
                            child_deferred,
                        )
                        .await
                        .map_err(|e| wasmtime::Error::msg(e.to_string()))?;

                    if res.out_of_fuel {
                        let child_used = match &res.outcome {
                            ExecOutcome::Success { fuel_used, .. }
                            | ExecOutcome::Reverted { fuel_used, .. } => *fuel_used,
                        };
                        restore_world_preserving_consumed_cheatcodes(&world, pre_snapshot);
                        *slot_journal.lock().unwrap() = pre_journal_snapshot;
                        consume_host_fuel(
                            &mut store,
                            child_used.saturating_add(host_copy_fuel("out of fuel".len())),
                        )?;
                        return Ok((apply_expect_revert(expected_revert, Err("out of fuel".to_string())),));
                    }
                    let (child_res, child_fuel, ret_len) = match res.outcome {
                        ExecOutcome::Success { output, fuel_used, .. } => {
                            if !res.custody_note_consumed {
                                restore_world_preserving_consumed_cheatcodes(&world, pre_snapshot);
                                *slot_journal.lock().unwrap() = pre_journal_snapshot;
                                let r = truncate_error_reason(
                                    "forward-custody-note reverted: callee did not consume forwarded CustodyNote".to_string(),
                                );
                                let n = r.len();
                                (Err(r), fuel_used, n)
                            } else {
                                let n = output.len();
                                (Ok(output), fuel_used, n)
                            }
                        }
                        ExecOutcome::Reverted { reason, fuel_used } => {
                            restore_world_preserving_consumed_cheatcodes(&world, pre_snapshot);
                            *slot_journal.lock().unwrap() = pre_journal_snapshot;
                            let r = truncate_error_reason(reason);
                            let n = r.len();
                            (Err(r), fuel_used, n)
                        }
                    };
                    consume_host_fuel(
                        &mut store,
                        child_fuel.saturating_add(host_copy_fuel(ret_len)),
                    )?;
                    Ok((apply_expect_revert(expected_revert, child_res),))
                })
            },
        )?;
    }

    // 7. solid:chain-ctx/deferred@0.1.0 (FIP-117 Protocol V15 Native Deferred Execution)
    {
        let mut inst = linker.instance("solid:chain-ctx/deferred@0.1.0")?;
        inst.func_wrap(
            "in-deferred-context",
            |mut store, (): ()| -> wasmtime::Result<(bool,)> {
                consume_host_fuel(&mut store, FUEL_DEFERRED_IN_CONTEXT)?;
                Ok((store.data().deferred.in_deferred_context,))
            },
        )?;
        inst.func_wrap(
            "enter-deferred-opcode",
            |mut store, (opcode,): (u32,)| -> wasmtime::Result<(bool,)> {
                consume_host_fuel(&mut store, FUEL_DEFERRED_ENTER_OPCODE)?;
                let d = &mut store.data_mut().deferred;
                if d.in_deferred_context
                    && !d.deferred_opcode_entered
                    && d.deferred_authorized_opcode == Some(opcode)
                {
                    d.deferred_opcode_entered = true;
                    Ok((true,))
                } else {
                    Ok((false,))
                }
            },
        )?;
        inst.func_wrap(
            "cancel-deferred",
            |mut store, (defer_id_bytes,): (Vec<u8>,)| -> wasmtime::Result<(std::result::Result<bool, String>,)> {
                consume_host_fuel(
                    &mut store,
                    5_000u64.saturating_add(host_copy_fuel(defer_id_bytes.len())),
                )?;
                let parent = store.data().frame.clone();
                if parent.is_static {
                    return Err(wasmtime::Error::msg(
                        "read-only write violation: cancel-deferred forbidden in static/guard context",
                    ));
                }
                if defer_id_bytes.len() != 32 {
                    return Ok((Err(format!(
                        "FIP-117: cancel-deferred expects 32-byte defer_id, got {} bytes",
                        defer_id_bytes.len()
                    )),));
                }
                let mut id = [0u8; 32];
                id.copy_from_slice(&defer_id_bytes);
                let eff = parent.contract_address;
                let world = store.data().world.clone();
                let in_cloned_init = store.data().deferred.in_cloned_init;
                Ok((Ok(cancel_deferred_in_world(&world, eff, id, in_cloned_init)),))
            },
        )?;
        inst.func_wrap(
            "is-deferred-pending",
            |mut store, (defer_id_bytes,): (Vec<u8>,)| -> wasmtime::Result<(bool,)> {
                consume_host_fuel(
                    &mut store,
                    1_500u64.saturating_add(host_copy_fuel(defer_id_bytes.len())),
                )?;
                if defer_id_bytes.len() != 32 {
                    return Ok((false,));
                }
                let mut id = [0u8; 32];
                id.copy_from_slice(&defer_id_bytes);
                if id == [0u8; 32] {
                    return Ok((false,));
                }
                let eff = store.data().frame.contract_address;
                let world = store.data().world.clone();
                let w = world.lock().unwrap();
                let pending = w
                    .deferred_executions
                    .values()
                    .any(|e| e.defer_id == id && e.effective_contract == eff);
                Ok((pending,))
            },
        )?;
        inst.func_wrap_async(
            "deferred",
            |store,
             (timestamp, guard_opcode, body_opcode, parameters, gas_limit): (
                u64,
                Option<u32>,
                u32,
                Vec<u8>,
                u64,
            )| {
                Box::new(exec_deferred_vm(
                    store,
                    timestamp,
                    guard_opcode,
                    body_opcode,
                    parameters,
                    gas_limit,
                ))
            },
        )?;
    }

    Ok(())
}

fn cancel_deferred_in_world(
    world: &Arc<Mutex<WorldState>>,
    eff: [u8; 32],
    id: [u8; 32],
    in_cloned_init: bool,
) -> bool {
    if id == [0u8; 32] || in_cloned_init {
        return false;
    }
    let mut w = world.lock().unwrap();
    let found_key = w
        .deferred_executions
        .iter()
        .find(|(_, e)| e.defer_id == id)
        .map(|(&k, e)| (k, e.effective_contract, e.prepaid_fort));
    let Some((key, owner, prepaid)) = found_key else {
        return false;
    };
    if owner != eff {
        return false;
    }
    w.deferred_executions.remove(&key);
    w.deferred_escrow_total = w.deferred_escrow_total.saturating_sub(prepaid);
    w.deferred_fee_burned = w.deferred_fee_burned.saturating_add(prepaid);
    true
}

async fn exec_deferred_vm(
    mut store: StoreContextMut<'_, StoreData>,
    timestamp: u64,
    guard_opcode: Option<u32>,
    body_opcode: u32,
    parameters: Vec<u8>,
    gas_limit: u64,
) -> wasmtime::Result<(std::result::Result<Vec<u8>, String>,)> {
    consume_host_fuel(&mut store, 50u64.saturating_add(host_copy_fuel(parameters.len())))?;
    let parent = store.data().frame.clone();
    if parent.is_static {
        return Err(wasmtime::Error::msg(
            "read-only write violation: deferred forbidden in static/guard context",
        ));
    }
    if parameters.len() > MAX_DEFERRED_PARAMS_BYTES {
        return Ok((Err(format!(
            "FIP-117: deferred parameters ({}) exceed limit ({MAX_DEFERRED_PARAMS_BYTES})",
            parameters.len()
        )),));
    }
    if store.data().deferred.in_cloned_init {
        return Ok((Err(
            "FIP-117: deferred scheduling forbidden inside cloned-init context".to_string(),
        ),));
    }
    if body_opcode == 0 {
        return Ok((Err("FIP-117: deferred body_opcode must be non-zero".to_string()),));
    }
    if guard_opcode == Some(0) {
        return Ok((Err("FIP-117: deferred guard_opcode must be non-zero".to_string()),));
    }
    if guard_opcode == Some(body_opcode) {
        return Ok((Err(
            "FIP-117: deferred guard_opcode and body_opcode must be distinct".to_string(),
        ),));
    }

    let vm = store.data().vm.clone();
    let world = store.data().world.clone();
    let slot_journal = store.data().slot_journal.clone();
    let deferred_ctx = store.data().deferred;
    let (now_ms, cur_height, chain_id) = {
        let w = world.lock().unwrap();
        (w.cheatcodes.block_timestamp_ms, w.cheatcodes.block_height, w.chain_id)
    };

    // Case 1: Inline execution (`timestamp <= block.timestamp`)
    if timestamp <= now_ms {
        if gas_limit > 0 && !(MIN_DEFERRED_GAS_LIMIT..=MAX_DEFERRED_GAS_LIMIT).contains(&gas_limit) {
            return Ok((Err(format!(
                "FIP-117: deferred gas_limit ({gas_limit}) outside [{MIN_DEFERRED_GAS_LIMIT}, {MAX_DEFERRED_GAS_LIMIT}]"
            )),));
        }
        consume_host_fuel(&mut store, FUEL_DEFERRED_INLINE_DISPATCH)?;
        if deferred_ctx.deferred_inline_depth >= MAX_DEFERRED_INLINE_DEPTH {
            return Ok((Err(format!(
                "FIP-117: max inline defer depth ({MAX_DEFERRED_INLINE_DEPTH}) exceeded"
            )),));
        }
        if parent.depth >= MAX_CALL_DEPTH {
            return Ok((Err(format!(
                "FIP-117: call depth limit ({MAX_CALL_DEPTH}) exceeded for inline defer"
            )),));
        }
        let eff = parent.contract_address;
        let outer_remaining_fuel = store.get_fuel().unwrap_or(0);
        let capped_by_gas_limit = gas_limit > 0 && gas_limit < outer_remaining_fuel;
        let inline_budget = if gas_limit > 0 {
            outer_remaining_fuel.min(gas_limit)
        } else {
            outer_remaining_fuel
        };
        let mut remaining_fuel = inline_budget;
        let mut total_child_fuel = 0u64;

        if let Some(g_op) = guard_opcode {
            let mut g_payload = Vec::with_capacity(4 + parameters.len());
            g_payload.extend_from_slice(&g_op.to_be_bytes());
            g_payload.extend_from_slice(&parameters);
            let snap = world.lock().unwrap().clone();
            let g_frame = CallFrame {
                contract_address: eff,
                caller_tag: eff,
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: parent.depth + 1,
            };
            let guard_journal = Arc::new(Mutex::new(slot_journal.lock().unwrap().clone()));
            let g_res = Box::pin(vm.execute_frame_internal(
                world.clone(),
                g_frame,
                eff,
                false,
                false,
                g_payload,
                remaining_fuel,
                guard_journal,
                Arc::new(Mutex::new(AttachmentConsumption::default())),
                DeferredFrameCtx {
                    in_deferred_context: true,
                    deferred_phase_funding: deferred_ctx.deferred_phase_funding,
                    deferred_authorized_opcode: Some(g_op),
                    deferred_opcode_entered: false,
                    deferred_inline_depth: deferred_ctx.deferred_inline_depth + 1,
                    in_cloned_init: false,
                    deferred_origin_hash: deferred_ctx.deferred_origin_hash,
                },
            ))
            .await
            .map_err(|e| wasmtime::Error::msg(e.to_string()))?;
            restore_world_preserving_consumed_cheatcodes(&world, snap);
            let g_ret_copy = host_copy_fuel(match &g_res.outcome {
                ExecOutcome::Success { output, .. } => output.len(),
                ExecOutcome::Reverted { reason, .. } => reason.len(),
            });
            let g_fuel = match &g_res.outcome {
                ExecOutcome::Success { fuel_used, .. }
                | ExecOutcome::Reverted { fuel_used, .. } => *fuel_used,
            }
            .saturating_add(g_ret_copy);
            let g_copy_oof = g_fuel > remaining_fuel;
            total_child_fuel = total_child_fuel.saturating_add(g_fuel);
            remaining_fuel = remaining_fuel.saturating_sub(g_fuel);
            if g_res.out_of_fuel || g_copy_oof {
                if capped_by_gas_limit {
                    consume_host_fuel(&mut store, total_child_fuel.min(inline_budget))?;
                    return Ok((Err(format!(
                        "FIP-117: inline deferred execution out of fuel (gas_limit {gas_limit})"
                    )),));
                }
                let rem = store.get_fuel().unwrap_or(0);
                let _ = consume_host_fuel(&mut store, rem.saturating_add(1));
                return Err(wasmtime::Error::from(Trap::OutOfFuel));
            }
            let guard_passed = matches!(g_res.outcome, ExecOutcome::Success { ref output, .. } if output.as_slice() == [1u8]);
            if !guard_passed {
                consume_host_fuel(&mut store, total_child_fuel)?;
                return Ok((Ok(Vec::new()),));
            }
            if remaining_fuel == 0 {
                if capped_by_gas_limit {
                    consume_host_fuel(&mut store, total_child_fuel.min(inline_budget))?;
                    return Ok((Err(format!(
                        "FIP-117: inline deferred execution out of fuel (gas_limit {gas_limit})"
                    )),));
                }
                let rem = store.get_fuel().unwrap_or(0);
                let _ = consume_host_fuel(&mut store, rem.saturating_add(1));
                return Err(wasmtime::Error::from(Trap::OutOfFuel));
            }
        }

        let mut b_payload = Vec::with_capacity(4 + parameters.len());
        b_payload.extend_from_slice(&body_opcode.to_be_bytes());
        b_payload.extend_from_slice(&parameters);
        let b_frame = CallFrame {
            contract_address: eff,
            caller_tag: eff,
            disclosed_value: None,
            attached_value_commitment: [0u8; 32],
            is_static: false,
            depth: parent.depth + 1,
        };
        let b_res = Box::pin(vm.execute_frame_internal(
            world.clone(),
            b_frame,
            eff,
            false,
            false,
            b_payload,
            remaining_fuel,
            slot_journal.clone(),
            Arc::new(Mutex::new(AttachmentConsumption::default())),
            DeferredFrameCtx {
                in_deferred_context: true,
                deferred_phase_funding: deferred_ctx.deferred_phase_funding,
                deferred_authorized_opcode: Some(body_opcode),
                deferred_opcode_entered: false,
                deferred_inline_depth: deferred_ctx.deferred_inline_depth + 1,
                in_cloned_init: false,
                deferred_origin_hash: deferred_ctx.deferred_origin_hash,
            },
        ))
        .await
        .map_err(|e| wasmtime::Error::msg(e.to_string()))?;
        let b_ret_copy = host_copy_fuel(match &b_res.outcome {
            ExecOutcome::Success { output, .. } => output.len(),
            ExecOutcome::Reverted { reason, .. } => reason.len(),
        });
        let b_fuel = match &b_res.outcome {
            ExecOutcome::Success { fuel_used, .. }
            | ExecOutcome::Reverted { fuel_used, .. } => *fuel_used,
        }
        .saturating_add(b_ret_copy);
        let b_copy_oof = b_fuel > remaining_fuel;
        total_child_fuel = total_child_fuel.saturating_add(b_fuel);
        if b_res.out_of_fuel || b_copy_oof {
            if capped_by_gas_limit {
                consume_host_fuel(&mut store, total_child_fuel.min(inline_budget))?;
                return Ok((Err(format!(
                    "FIP-117: inline deferred execution out of fuel (gas_limit {gas_limit})"
                )),));
            }
            let rem = store.get_fuel().unwrap_or(0);
            let _ = consume_host_fuel(&mut store, rem.saturating_add(1));
            return Err(wasmtime::Error::from(Trap::OutOfFuel));
        }
        return match b_res.outcome {
            ExecOutcome::Success { .. } => {
                consume_host_fuel(&mut store, total_child_fuel)?;
                Ok((Ok(Vec::new()),))
            }
            ExecOutcome::Reverted { reason, .. } => {
                consume_host_fuel(&mut store, total_child_fuel)?;
                Ok((Err(truncate_error_reason(reason)),))
            }
        };
    }

    // Case 2: Future consensus-committed scheduling (`timestamp > block.timestamp`)
    // MONETARY-008: Ban future `defer` in FIP-103 sponsored calls and in nested cross-contract callees.
    if !deferred_ctx.deferred_phase_funding
        && world.lock().unwrap().cheatcodes.active_gas_sponsor.is_some()
    {
        return Ok((Err(
            "MONETARY-008: FIP-117 deferred execution cannot be scheduled in a FIP-103 sponsored transaction"
                .to_string(),
        ),));
    }
    if slot_journal
        .lock()
        .unwrap()
        .root_contract
        .is_some_and(|root| root != parent.contract_address)
    {
        return Ok((Err(
            "MONETARY-008: future deferred execution is restricted to the root contract scope (nested cross-contract callees cannot siphon outer gas or self-fund from custody)"
                .to_string(),
        ),));
    }

    let eff_gas = if gas_limit == 0 {
        DEFAULT_DEFERRED_GAS_LIMIT
    } else {
        gas_limit
    };
    if !(MIN_DEFERRED_GAS_LIMIT..=MAX_DEFERRED_GAS_LIMIT).contains(&eff_gas) {
        return Ok((Err(format!(
            "FIP-117: deferred gas_limit ({eff_gas}) outside [{MIN_DEFERRED_GAS_LIMIT}, {MAX_DEFERRED_GAS_LIMIT}]"
        )),));
    }

    consume_host_fuel(&mut store, DEFERRED_SCHEDULE_OVERHEAD_FUEL)?;

    let prepaid_fort = (eff_gas as u128).saturating_mul(DEFERRED_FEE_PER_FUEL);
    let current_slot = now_ms / DEFERRED_SLOT_MS;
    let base_target_slot = timestamp.div_ceil(DEFERRED_SLOT_MS).max(current_slot + 1);
    if base_target_slot > current_slot.saturating_add(MAX_DEFERRED_HORIZON_SLOTS) {
        return Ok((Err(format!(
            "FIP-117: target_slot ({base_target_slot}) exceeds max scheduling horizon"
        )),));
    }

    let eff = parent.contract_address;
    let (target_slot, surcharge_fuel) = {
        let w = world.lock().unwrap();
        let mut chosen_slot = None;
        for spill in 0..=MAX_DEFERRED_OVERFLOW_SLOTS {
            let Some(candidate_slot) = base_target_slot.checked_add(spill) else {
                break;
            };
            if candidate_slot > current_slot.saturating_add(MAX_DEFERRED_HORIZON_SLOTS) {
                break;
            }
            let (slot_count, slot_gas) = w
                .deferred_executions
                .range((candidate_slot, 0)..=(candidate_slot, u64::MAX))
                .fold((0usize, 0u64), |(c, g), (_, e)| (c + 1, g.saturating_add(e.gas_limit)));
            if slot_count < MAX_DEFERRED_PER_SLOT
                && slot_gas.saturating_add(eff_gas) <= MAX_DEFERRED_GAS_PER_SLOT
            {
                chosen_slot = Some(candidate_slot);
                break;
            }
        }
        let Some(target_slot) = chosen_slot else {
            return Ok((Err("FIP-117: deferred slot capacity full".to_string()),));
        };
        if w.deferred_executions.len() >= MAX_DEFERRED_GLOBAL {
            return Ok((Err("FIP-117: global pending deferred cap exceeded".to_string()),));
        }
        let contract_count = w
            .deferred_executions
            .values()
            .filter(|e| e.effective_contract == eff)
            .count();
        if contract_count >= MAX_DEFERRED_PER_CONTRACT {
            return Ok((Err("FIP-117: per-contract pending deferred cap exceeded".to_string()),));
        }
        let total_pending = w.deferred_executions.len().saturating_add(1);
        let surcharge_fuel = deferred_scheduling_surcharge_fuel(
            target_slot.saturating_sub(current_slot),
            total_pending,
        );
        (target_slot, surcharge_fuel)
    };

    let fuel_needed = if deferred_ctx.deferred_phase_funding {
        surcharge_fuel
    } else {
        surcharge_fuel.saturating_add(eff_gas)
    };
    if store.get_fuel().unwrap_or(0) < fuel_needed {
        consume_host_fuel(&mut store, fuel_needed)?;
    }

    let defer_id = {
        let mut w = world.lock().unwrap();
        if deferred_ctx.deferred_phase_funding {
            let (_, _, free) = match w.custody_balances(&eff) {
                Ok(b) => b,
                Err(e) => return Ok((Err(e),)),
            };
            if free < prepaid_fort {
                return Ok((Err(format!(
                    "FIP-117: insufficient contract free custody balance for nested defer: need {prepaid_fort}, have {free}"
                )),));
            }
            let cs = w.custody_states.entry(eff).or_default();
            cs.custody_balance -= prepaid_fort;
        }

        let seq = w.deferred_next_seq;
        w.deferred_next_seq = w.deferred_next_seq.saturating_add(1);
        let origin_hash = if deferred_ctx.deferred_origin_hash != [0u8; 32] {
            deferred_ctx.deferred_origin_hash
        } else {
            w.tx_hash
        };
        let mut id_pre = Vec::with_capacity(96);
        id_pre.extend_from_slice(b"fort:fip117:id:v1:");
        id_pre.extend_from_slice(&chain_id.to_le_bytes());
        id_pre.extend_from_slice(&origin_hash);
        id_pre.extend_from_slice(&eff);
        id_pre.extend_from_slice(&seq.to_le_bytes());
        let defer_id = sha3_256(&id_pre);

        w.deferred_escrow_total = w.deferred_escrow_total.saturating_add(prepaid_fort);
        w.deferred_executions.insert(
            (target_slot, seq),
            DeferredExecution {
                defer_id,
                target_slot,
                seq,
                scheduled_timestamp_ms: timestamp,
                effective_contract: eff,
                guard_opcode,
                body_opcode,
                parameters,
                gas_limit: eff_gas,
                prepaid_fort,
                scheduled_height: cur_height,
                funded_from_custody: deferred_ctx.deferred_phase_funding,
                v17_entry: true,
            },
        );
        defer_id
    };
    consume_host_fuel(&mut store, fuel_needed)?;
    {
        let mut j = slot_journal.lock().unwrap();
        j.deferred_surcharge_fuel = j.deferred_surcharge_fuel.saturating_add(surcharge_fuel);
        if !deferred_ctx.deferred_phase_funding {
            j.deferred_prepaid_fuel = j.deferred_prepaid_fuel.saturating_add(eff_gas);
        }
    }
    Ok((Ok(defer_id.to_vec()),))
}

async fn exec_delegate_call_vm(
    mut store: StoreContextMut<'_, StoreData>,
    impl_addr_bytes: Vec<u8>,
    payload: Vec<u8>,
    gas_cap: Option<u64>,
) -> wasmtime::Result<(std::result::Result<Vec<u8>, String>,)> {
    if impl_addr_bytes.len() > 32 || payload.len() > MAX_DELEGATE_PAYLOAD_BYTES {
        return Err(wasmtime::Error::msg(
            "delegate-call input exceeds host size limits",
        ));
    }
    let total_bytes = impl_addr_bytes.len().saturating_add(payload.len());
    let base_fuel = store
        .data()
        .pq_fuel
        .delegate_call_base
        .saturating_add(host_copy_fuel(total_bytes));
    consume_host_fuel(&mut store, base_fuel)?;

    let Ok(impl_addr) = <[u8; 32]>::try_from(impl_addr_bytes.as_slice()) else {
        return Ok((Err("delegate-call impl address must be 32 bytes".to_string()),));
    };
    let vm = store.data().vm.clone();
    let world = store.data().world.clone();
    let parent = store.data().frame.clone();
    let parent_is_init = store.data().is_init_frame;
    let parent_has_mode_b = store.data().has_mode_b_deposit;
    let slot_journal = store.data().slot_journal.clone();
    let attachment = store.data().attachment.clone();
    let expected_revert = world.lock().unwrap().cheatcodes.expect_revert.take();

    if parent.depth >= MAX_CALL_DEPTH {
        return Ok((apply_expect_revert(
            expected_revert,
            Err(format!("delegate-call depth limit {MAX_CALL_DEPTH} exceeded")),
        ),));
    }
    if !parent_is_init && payload.len() >= 4 && payload[..4] == INIT_SELECTOR {
        return Ok((apply_expect_revert(
            expected_revert,
            Err("delegate-call cannot invoke reserved init opcode 0x00000000 outside an authorized init frame".to_string()),
        ),));
    }
    let has_code = {
        let w = world.lock().unwrap();
        w.accounts.get(&impl_addr).and_then(|h| w.code.get(h)).is_some()
    };
    if !has_code {
        return Ok((apply_expect_revert(
            expected_revert,
            Err("delegate-call target has no deployed code".to_string()),
        ),));
    }

    let child_deferred = {
        let d = &mut store.data_mut().deferred;
        let passthrough_op = if d.in_deferred_context && !d.deferred_opcode_entered {
            match d.deferred_authorized_opcode {
                Some(op) if payload.len() >= 4 && payload[..4] == op.to_be_bytes() => {
                    d.deferred_opcode_entered = true;
                    Some(op)
                }
                _ => None,
            }
        } else {
            None
        };
        DeferredFrameCtx {
            in_deferred_context: passthrough_op.is_some(),
            deferred_phase_funding: d.deferred_phase_funding,
            deferred_authorized_opcode: passthrough_op,
            deferred_opcode_entered: false,
            deferred_inline_depth: d.deferred_inline_depth,
            in_cloned_init: d.in_cloned_init,
            deferred_origin_hash: d.deferred_origin_hash,
        }
    };
    let child_frame = CallFrame { depth: parent.depth + 1, ..parent };
    let remaining_fuel = store.get_fuel().unwrap_or(0);
    let child_gas = eip150_child_fuel(remaining_fuel, gas_cap);
    let res = vm
        .execute_frame_internal(
            world,
            child_frame,
            impl_addr,
            parent_is_init,
            parent_has_mode_b,
            payload,
            child_gas,
            slot_journal,
            attachment,
            child_deferred,
        )
        .await
        .map_err(|e| wasmtime::Error::msg(e.to_string()))?;

    let child_fuel = match &res.outcome {
        ExecOutcome::Success { fuel_used, .. } | ExecOutcome::Reverted { fuel_used, .. } => *fuel_used,
    };
    if res.out_of_fuel {
        consume_host_fuel(
            &mut store,
            child_fuel.saturating_add(host_copy_fuel("out of fuel".len())),
        )?;
        return Ok((apply_expect_revert(expected_revert, Err("out of fuel".to_string())),));
    }
    let (child_res, ret_len) = match res.outcome {
        ExecOutcome::Success { output, .. } => {
            let n = output.len();
            (Ok(output), n)
        }
        ExecOutcome::Reverted { reason, .. } => {
            let full_len = reason.len();
            (Err(truncate_error_reason(reason)), full_len)
        }
    };
    consume_host_fuel(&mut store, child_fuel.saturating_add(host_copy_fuel(ret_len)))?;
    Ok((apply_expect_revert(expected_revert, child_res),))
}

async fn exec_call_contract_vm(
    mut store: StoreContextMut<'_, StoreData>,
    target_bytes: Vec<u8>,
    payload: Vec<u8>,
    value_le: Vec<u8>,
    gas_cap: Option<u64>,
) -> wasmtime::Result<(std::result::Result<Vec<u8>, String>,)> {
    let Ok(target) = <[u8; 32]>::try_from(target_bytes.as_slice()) else {
        let copy_cost = host_copy_fuel(
            target_bytes.len().saturating_add(payload.len()).saturating_add(value_le.len()),
        );
        consume_host_fuel(&mut store, copy_cost)?;
        return Ok((Err("call-contract target must be 32 bytes".to_string()),));
    };
    let vm = store.data().vm.clone();
    let world = store.data().world.clone();
    let parent = store.data().frame.clone();
    let slot_journal = store.data().slot_journal.clone();

    if is_fort_vm_address(&target) {
        return Ok((vm.handle_cheatcode(world, parent.contract_address, &payload).await,));
    }

    let base_fuel = store.data().pq_fuel.delegate_call_base.saturating_add(host_copy_fuel(
        target_bytes.len().saturating_add(payload.len()).saturating_add(value_le.len()),
    ));
    consume_host_fuel(&mut store, base_fuel)?;

    let expected_revert = world.lock().unwrap().cheatcodes.expect_revert.take();

    if let Err(e) = ensure_not_static(&parent, "call-contract") {
        return Ok((apply_expect_revert(expected_revert, Err(e)),));
    }
    if store.data().deferred.in_cloned_init {
        return Ok((apply_expect_revert(
            expected_revert,
            Err("call-contract is forbidden inside cloned init frame".to_string()),
        ),));
    }
    if parent.depth >= MAX_CALL_DEPTH {
        return Ok((apply_expect_revert(
            expected_revert,
            Err(format!("call-contract nesting depth exceeds MAX_CALL_DEPTH ({MAX_CALL_DEPTH})")),
        ),));
    }
    if payload.len() > MAX_DELEGATE_PAYLOAD_BYTES {
        return Ok((apply_expect_revert(
            expected_revert,
            Err(format!(
                "call-contract payload {} exceeds limit {MAX_DELEGATE_PAYLOAD_BYTES}",
                payload.len()
            )),
        ),));
    }
    if payload.len() >= 4 && payload[..4] == INIT_SELECTOR {
        return Ok((apply_expect_revert(
            expected_revert,
            Err("call-contract cannot invoke reserved init opcode 0x00000000".to_string()),
        ),));
    }
    let explicit_val: u128 = if value_le.is_empty() {
        0
    } else if let Ok(v_arr) = <[u8; 16]>::try_from(value_le.as_slice()) {
        u128::from_le_bytes(v_arr)
    } else {
        return Ok((apply_expect_revert(
            expected_revert,
            Err("call-contract value_le must be empty or 16 bytes (u128 LE)".to_string()),
        ),));
    };

    // Protocol V18 (`v0.9.5`): `FORTCODE` read-only code-hash query on `L1_SPONSOR_REG`
    // (`b"FORTCODE" || addr[32]` -> 32-byte `code_hash` or `[0u8; 32]`), matching
    // `fort-vm/src/host.rs`.
    if is_l1_sponsor_registry(&target) {
        if payload.len() == 40 && payload.starts_with(b"FORTCODE") {
            if explicit_val != 0 {
                return Ok((apply_expect_revert(
                    expected_revert,
                    Err("FORTCODE code-hash query must not attach value".to_string()),
                ),));
            }
            let read_fuel = store.data().state_fuel.read_cost(32, 32);
            consume_host_fuel(&mut store, read_fuel)?;
            let mut query_addr = [0u8; 32];
            query_addr.copy_from_slice(&payload[8..40]);
            let code_hash = world
                .lock()
                .unwrap()
                .accounts
                .get(&query_addr)
                .copied()
                .unwrap_or([0u8; 32]);
            return Ok((apply_expect_revert(expected_revert, Ok(code_hash.to_vec())),));
        }
        return Ok((apply_expect_revert(
            expected_revert,
            Err("unknown L1 sponsor registry opcode".to_string()),
        ),));
    }

    let (caller_tag, attached_val, pre_debit_snapshot, pre_journal_snapshot) = {
        let mut w = world.lock().unwrap();
        if w.pending_creator_init.contains_key(&target) {
            return Ok((apply_expect_revert(
                expected_revert,
                Err("call-contract target is awaiting creator initialization".to_string()),
            ),));
        }
        if !w.accounts.contains_key(&target) {
            return Ok((apply_expect_revert(
                expected_revert,
                Err("call-contract target has no deployed code".to_string()),
            ),));
        }
        let tag = match w.cheatcodes.take_effective_caller_tag(parent.contract_address, target) {
            Ok(t) => t,
            Err(e) => return Ok((apply_expect_revert(expected_revert, Err(e)),)),
        };
        let cheat_attached = w.cheatcodes.next_attached_value.take();
        let snap = w.clone();
        let j_snap = slot_journal.lock().unwrap().clone();

        if explicit_val > 0 {
            let (_, _, free) = match w.custody_balances(&parent.contract_address) {
                Ok(b) => b,
                Err(e) => return Ok((apply_expect_revert(expected_revert, Err(e)),)),
            };
            if explicit_val > free {
                return Ok((apply_expect_revert(
                    expected_revert,
                    Err(format!(
                        "insufficient free custody balance for call-contract forward: requested {explicit_val}, free {free}"
                    )),
                ),));
            }
            let cs = w.custody_states.entry(parent.contract_address).or_default();
            cs.custody_balance -= explicit_val;
            w.cheatcodes.observed_shielded_deposits.push(explicit_val);
            (tag, Some(explicit_val), snap, j_snap)
        } else {
            if let Some(amt) = cheat_attached {
                w.cheatcodes.observed_shielded_deposits.push(amt);
            }
            (tag, cheat_attached, snap, j_snap)
        }
    };

    let mut val_cm = [0u8; 32];
    if let Some(v) = attached_val {
        val_cm = crate::zk::koala_compute_value_commitment_bytes(v, &sha3_256(&v.to_le_bytes()));
    }

    let child = CallFrame {
        contract_address: target,
        caller_tag,
        disclosed_value: attached_val,
        attached_value_commitment: val_cm,
        is_static: false,
        depth: parent.depth + 1,
    };
    let child_deferred = DeferredFrameCtx {
        in_deferred_context: false,
        deferred_phase_funding: store.data().deferred.deferred_phase_funding,
        deferred_authorized_opcode: None,
        deferred_opcode_entered: false,
        deferred_inline_depth: store.data().deferred.deferred_inline_depth,
        in_cloned_init: false,
        deferred_origin_hash: store.data().deferred.deferred_origin_hash,
    };
    let remaining_fuel = store.get_fuel().unwrap_or(0);
    let child_gas = eip150_child_fuel(remaining_fuel, gas_cap);
    let promoted_root = parent.depth == 0
        && target != parent.contract_address
        && world.lock().unwrap().cheatcodes.test_harness_addr == Some(parent.contract_address);
    let prev_root_contract = if promoted_root {
        let mut j = slot_journal.lock().unwrap();
        let prev = j.root_contract;
        j.root_contract = Some(target);
        Some(prev)
    } else {
        None
    };
    let res = vm
        .execute_frame_internal(
            world.clone(),
            child,
            target,
            false,
            false,
            payload,
            child_gas,
            slot_journal.clone(),
            Arc::new(Mutex::new(AttachmentConsumption::default())),
            child_deferred,
        )
        .await
        .map_err(|e| wasmtime::Error::msg(e.to_string()))?;
    if let Some(prev) = prev_root_contract {
        slot_journal.lock().unwrap().root_contract = prev;
    }

    let child_fuel = match &res.outcome {
        ExecOutcome::Success { fuel_used, .. } | ExecOutcome::Reverted { fuel_used, .. } => *fuel_used,
    };
    if res.out_of_fuel {
        restore_world_preserving_consumed_cheatcodes(&world, pre_debit_snapshot);
        *slot_journal.lock().unwrap() = pre_journal_snapshot;
        consume_host_fuel(
            &mut store,
            child_fuel.saturating_add(host_copy_fuel("out of fuel".len())),
        )?;
        return Ok((apply_expect_revert(expected_revert, Err("out of fuel".to_string())),));
    }
    let (child_res, ret_len) = match res.outcome {
        ExecOutcome::Success { output, .. } => {
            if explicit_val > 0 && !res.accepted_attached_value {
                restore_world_preserving_consumed_cheatcodes(&world, pre_debit_snapshot);
                *slot_journal.lock().unwrap() = pre_journal_snapshot;
                let r = "call-contract with value > 0 reverted: callee did not call accept-custody()".to_string();
                let n = r.len();
                (Err(truncate_error_reason(r)), n)
            } else {
                let n = output.len();
                (Ok(output), n)
            }
        }
        ExecOutcome::Reverted { reason, .. } => {
            restore_world_preserving_consumed_cheatcodes(&world, pre_debit_snapshot);
            *slot_journal.lock().unwrap() = pre_journal_snapshot;
            let full_len = reason.len();
            (Err(truncate_error_reason(reason)), full_len)
        }
    };
    consume_host_fuel(&mut store, child_fuel.saturating_add(host_copy_fuel(ret_len)))?;
    Ok((apply_expect_revert(expected_revert, child_res),))
}

async fn exec_static_call_vm(
    mut store: StoreContextMut<'_, StoreData>,
    target_bytes: Vec<u8>,
    payload: Vec<u8>,
    gas_cap: Option<u64>,
) -> wasmtime::Result<(std::result::Result<Vec<u8>, String>,)> {
    let Ok(target) = <[u8; 32]>::try_from(target_bytes.as_slice()) else {
        let copy_cost = host_copy_fuel(target_bytes.len().saturating_add(payload.len()));
        consume_host_fuel(&mut store, copy_cost)?;
        return Ok((Err("static-call target must be 32 bytes".to_string()),));
    };
    let vm = store.data().vm.clone();
    let world = store.data().world.clone();
    let parent = store.data().frame.clone();
    let parent_journal = store.data().slot_journal.clone();

    if is_fort_vm_address(&target) {
        return Ok((vm.handle_cheatcode(world, parent.contract_address, &payload).await,));
    }

    let base_fuel = store.data().pq_fuel.delegate_call_base.saturating_add(host_copy_fuel(
        payload.len().saturating_add(target_bytes.len()),
    ));
    consume_host_fuel(&mut store, base_fuel)?;

    let expected_revert = world.lock().unwrap().cheatcodes.expect_revert.take();

    if parent.depth >= MAX_CALL_DEPTH {
        return Ok((apply_expect_revert(
            expected_revert,
            Err(format!("static-call nesting depth exceeds MAX_CALL_DEPTH ({MAX_CALL_DEPTH})")),
        ),));
    }
    if payload.len() > MAX_DELEGATE_PAYLOAD_BYTES {
        return Ok((apply_expect_revert(
            expected_revert,
            Err(format!(
                "static-call payload {} exceeds limit {MAX_DELEGATE_PAYLOAD_BYTES}",
                payload.len()
            )),
        ),));
    }
    if payload.len() >= 4 && payload[..4] == INIT_SELECTOR {
        return Ok((apply_expect_revert(
            expected_revert,
            Err("static-call cannot invoke reserved init opcode 0x00000000".to_string()),
        ),));
    }

    // Protocol V18 (`v0.9.5`): `FORTCODE` read-only code-hash query on `L1_SPONSOR_REG`
    // (`b"FORTCODE" || addr[32]` -> 32-byte `code_hash` or `[0u8; 32]`), matching
    // `fort-vm/src/host.rs`.
    if is_l1_sponsor_registry(&target) {
        if payload.len() == 40 && payload.starts_with(b"FORTCODE") {
            let read_fuel = store.data().state_fuel.read_cost(32, 32);
            consume_host_fuel(&mut store, read_fuel)?;
            let mut query_addr = [0u8; 32];
            query_addr.copy_from_slice(&payload[8..40]);
            let code_hash = world
                .lock()
                .unwrap()
                .accounts
                .get(&query_addr)
                .copied()
                .unwrap_or([0u8; 32]);
            return Ok((apply_expect_revert(expected_revert, Ok(code_hash.to_vec())),));
        }
        return Ok((apply_expect_revert(
            expected_revert,
            Err(
                "static-call: L1 sponsor registry mutation forbidden in read-only context"
                    .to_string(),
            ),
        ),));
    }

    let caller_tag = {
        let mut w = world.lock().unwrap();
        if w.pending_creator_init.contains_key(&target) {
            return Ok((apply_expect_revert(
                expected_revert,
                Err("static-call target is awaiting creator initialization".to_string()),
            ),));
        }
        if !w.accounts.contains_key(&target) {
            return Ok((apply_expect_revert(
                expected_revert,
                Err("static-call target has no deployed code".to_string()),
            ),));
        }
        match w.cheatcodes.take_effective_caller_tag(parent.contract_address, target) {
            Ok(t) => t,
            Err(e) => return Ok((apply_expect_revert(expected_revert, Err(e)),)),
        }
    };

    let child = CallFrame {
        contract_address: target,
        caller_tag,
        disclosed_value: None,
        attached_value_commitment: [0u8; 32],
        is_static: true,
        depth: parent.depth + 1,
    };
    let child_deferred = DeferredFrameCtx {
        in_deferred_context: false,
        deferred_phase_funding: store.data().deferred.deferred_phase_funding,
        deferred_authorized_opcode: None,
        deferred_opcode_entered: false,
        deferred_inline_depth: store.data().deferred.deferred_inline_depth,
        in_cloned_init: false,
        deferred_origin_hash: store.data().deferred.deferred_origin_hash,
    };
    let child_journal = Arc::new(Mutex::new(parent_journal.lock().unwrap().clone()));
    let remaining_fuel = store.get_fuel().unwrap_or(0);
    let child_gas = eip150_child_fuel(remaining_fuel, gas_cap);
    let res = vm
        .execute_frame_internal(
            world,
            child,
            target,
            false,
            false,
            payload,
            child_gas,
            child_journal.clone(),
            Arc::new(Mutex::new(AttachmentConsumption::default())),
            child_deferred,
        )
        .await
        .map_err(|e| wasmtime::Error::msg(e.to_string()))?;

    let child_fuel = match &res.outcome {
        ExecOutcome::Success { fuel_used, .. } | ExecOutcome::Reverted { fuel_used, .. } => *fuel_used,
    };
    if res.out_of_fuel {
        consume_host_fuel(
            &mut store,
            child_fuel.saturating_add(host_copy_fuel("out of fuel".len())),
        )?;
        return Ok((apply_expect_revert(expected_revert, Err("out of fuel".to_string())),));
    }
    let (child_res, ret_len) = match res.outcome {
        ExecOutcome::Success { output, .. } => {
            parent_journal.lock().unwrap().merge_warm_slots_from(&child_journal.lock().unwrap());
            let n = output.len();
            (Ok(output), n)
        }
        ExecOutcome::Reverted { reason, .. } => {
            let full_len = reason.len();
            (Err(truncate_error_reason(reason)), full_len)
        }
    };
    consume_host_fuel(&mut store, child_fuel.saturating_add(host_copy_fuel(ret_len)))?;
    Ok((apply_expect_revert(expected_revert, child_res),))
}

fn resize_bucket_in_world(
    w: &mut WorldState,
    addr: [u8; 32],
    bucket_id: [u8; 32],
    new_amount: u128,
    new_exp: Option<u64>,
    block_height: u64,
) -> std::result::Result<(), String> {
    let Some(mut bucket) = w.custody_buckets.get(&(addr, bucket_id)).cloned() else {
        return Err("bucket not found".to_string());
    };
    if bucket.state == 2 {
        return Err("cannot resize Closed bucket".to_string());
    }
    if let Some(next_exp) = new_exp {
        if next_exp < bucket.acceptance_expiry {
            return Err(format!(
                "new_acceptance_expiry ({next_exp}) cannot decrease below {}",
                bucket.acceptance_expiry
            ));
        }
        bucket.acceptance_expiry = next_exp;
        if bucket.final_reclaim_height < next_exp {
            bucket.final_reclaim_height = next_exp;
        }
        if next_exp > block_height && bucket.state == 1 {
            bucket.state = 0; // Active
        }
    }
    if new_amount > bucket.balance {
        let delta = new_amount - bucket.balance;
        let (_, _, free) = w.custody_balances(&addr)?;
        if delta > free {
            return Err(format!(
                "insufficient free_balance for bucket expansion: requested {delta}, free {free}"
            ));
        }
        let cs = w.custody_states.entry(addr).or_default();
        cs.reserved_total = cs
            .reserved_total
            .checked_add(delta)
            .ok_or_else(|| "reserved_total overflow".to_string())?;
        bucket.balance = new_amount;
    } else if new_amount < bucket.balance {
        let delta = bucket.balance - new_amount;
        let unencumbered = bucket.unencumbered_balance()?;
        if delta > unencumbered {
            return Err(format!(
                "contraction {delta} exceeds unencumbered balance {unencumbered}"
            ));
        }
        let cs = w.custody_states.entry(addr).or_default();
        cs.reserved_total = cs
            .reserved_total
            .checked_sub(delta)
            .ok_or_else(|| "reserved_total underflow".to_string())?;
        bucket.balance = new_amount;
    }
    bucket.validate()?;
    w.custody_buckets.insert((addr, bucket_id), bucket);
    Ok(())
}

fn debit_bucket_for_payout_or_burn(
    w: &mut WorldState,
    addr: [u8; 32],
    bucket_id: [u8; 32],
    value: u128,
    from_encumbered: u128,
    is_burn: bool,
) -> std::result::Result<(), String> {
    if value == 0 {
        return Err("bucket payout/burn value must be > 0".to_string());
    }
    if from_encumbered > value {
        return Err(format!(
            "from_encumbered ({from_encumbered}) cannot exceed value ({value})"
        ));
    }
    let Some(mut bucket) = w.custody_buckets.get(&(addr, bucket_id)).cloned() else {
        return Err("bucket not found".to_string());
    };
    if bucket.state == 2 {
        return Err("cannot debit Closed bucket".to_string());
    }
    if from_encumbered > bucket.encumbered_balance {
        return Err(format!(
            "from_encumbered ({from_encumbered}) exceeds bucket encumbered_balance ({})",
            bucket.encumbered_balance
        ));
    }
    let from_unencumbered = value - from_encumbered;
    let unencumbered = bucket.unencumbered_balance()?;
    if from_unencumbered > unencumbered {
        return Err(format!(
            "unencumbered debit ({from_unencumbered}) exceeds bucket unencumbered balance ({unencumbered})"
        ));
    }
    bucket.balance = bucket
        .balance
        .checked_sub(value)
        .ok_or_else(|| "bucket balance underflow".to_string())?;
    bucket.encumbered_balance = bucket
        .encumbered_balance
        .checked_sub(from_encumbered)
        .ok_or_else(|| "bucket encumbered_balance underflow".to_string())?;
    bucket.validate()?;

    let cs = w.custody_states.entry(addr).or_default();
    cs.reserved_total = cs
        .reserved_total
        .checked_sub(value)
        .ok_or_else(|| "reserved_total underflow".to_string())?;
    cs.custody_balance = cs
        .custody_balance
        .checked_sub(value)
        .ok_or_else(|| "custody_balance underflow".to_string())?;
    cs.validate()?;
    if is_burn {
        w.custody_burned = w.custody_burned.saturating_add(value);
    }
    w.custody_buckets.insert((addr, bucket_id), bucket);
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn parse_and_verify_mode_b_transform(
    chain_id: u64,
    genesis_hash: &[u8; 32],
    addr: &[u8; 32],
    in_cms: &[[u8; 32]],
    att_val_cm: Option<[u8; 32]>,
    out_val_cms: &[[u8; 32]],
    out_user_notes_raw: &[WitSealedHiddenOutput],
    burn_amount: u128,
    proof: &[u8],
) -> std::result::Result<
    (CustodyTransformPublic, Vec<([u8; 32], u8, Vec<u8>, [u8; 4], [u8; 32], Vec<u8>)>),
    String,
> {
    let mut user_cms = Vec::with_capacity(out_user_notes_raw.len());
    let mut out_user_notes = Vec::with_capacity(out_user_notes_raw.len());
    for uo in out_user_notes_raw {
        let cm = parse_bytes32(&uo.note_commitment, "out-user-note.note-commitment")?;
        if uo.kem_ciphertext.len() != SEALED_KEM_HEADER_CT_BYTES {
            return Err(format!(
                "out-user-note.kem-ciphertext must be {SEALED_KEM_HEADER_CT_BYTES} bytes (kem_alg=0x02 || mlkem1024_ct[1568]), got {}",
                uo.kem_ciphertext.len()
            ));
        }
        let kem_alg = uo.kem_ciphertext[0];
        if kem_alg != KEM_ALG_ML_KEM_1024 {
            return Err(format!(
                "FIP-118: out-user-note kem_alg 0x{:02x} != active ML-KEM-1024 (0x{KEM_ALG_ML_KEM_1024:02x})",
                kem_alg
            ));
        }
        if uo.aead_ciphertext.len() != CANONICAL_SEALED_AEAD_BYTES
            || uo.aead_ciphertext.len() > MAX_SEALED_AEAD_BYTES
        {
            return Err(format!(
                "out-user-note.aead-ciphertext must be {CANONICAL_SEALED_AEAD_BYTES} bytes, got {}",
                uo.aead_ciphertext.len()
            ));
        }
        let ephem: [u8; 4] = uo.aead_ciphertext[0..4].try_into().unwrap();
        let mac: [u8; 32] = uo.aead_ciphertext[4..36].try_into().unwrap();
        let ct = uo.aead_ciphertext[36..].to_vec();
        user_cms.push(cm);
        out_user_notes.push((cm, kem_alg, uo.kem_ciphertext[1..].to_vec(), ephem, mac, ct));
    }

    // REAL Plonky3 `CustodyTransformAir` (`FTCSTY01`) STARK proof verification (Protocol V17+ `ctx:v3:` absorbing `kem_alg`, `FOUNDRY-002`)!
    let raw_envelopes: Vec<([u8; 32], u8, &[u8], [u8; 4], [u8; 32], &[u8])> = out_user_notes
        .iter()
        .map(|(cm, kem_alg, kem_ct, ephem, mac, ct)| {
            (*cm, *kem_alg, kem_ct.as_slice(), *ephem, *mac, ct.as_slice())
        })
        .collect();
    let ctx_hash = compute_custody_transform_context_hash_v3_raw(
        chain_id,
        genesis_hash,
        addr,
        in_cms,
        att_val_cm.is_some(),
        out_val_cms,
        &raw_envelopes,
        burn_amount,
    )?;
    let pub_in = CustodyTransformPublic::from_host_bytes(
        addr,
        in_cms,
        att_val_cm,
        out_val_cms,
        &user_cms,
        burn_amount,
        &ctx_hash,
    )?;
    verify_custody_transform(proof, &pub_in)?;
    Ok((pub_in, out_user_notes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cheatcodes::FORT_VM_ADDRESS;

    #[test]
    fn constants_match_production_consensus() {
        assert_eq!(DEFAULT_TEST_FUEL, 10_000_000);
        assert_eq!(MS_PER_BLOCK, 300);
        assert_eq!(FORT_VM_ADDRESS, sha3_256(b"fort:foundry:vm:v1:"));
    }

    #[test]
    fn fip115_mode_a_bucket_lifecycle_and_conservation() {
        let mut w = WorldState::new();
        let addr = [0x11u8; 32];
        let bid = [0x22u8; 32];
        w.custody_states.insert(
            addr,
            ContractCustodyState {
                custody_balance: 1_000,
                reserved_total: 400,
                active_bucket_count: 1,
            },
        );
        w.custody_buckets.insert(
            (addr, bid),
            CustodyBucket {
                bucket_id: bid,
                epoch: 1,
                owner_id: [0x33u8; 32],
                beneficiary_id: [0x44u8; 32],
                balance: 400,
                encumbered_balance: 150,
                acceptance_expiry: 100,
                final_reclaim_height: 200,
                state: 0,
            },
        );

        // Expand bucket by 200 from free custody (free: 600 -> 400, reserved: 400 -> 600).
        resize_bucket_in_world(&mut w, addr, bid, 600, None, 10).unwrap();
        assert_eq!(w.custody_states[&addr].reserved_total, 600);
        assert_eq!(w.custody_states[&addr].free_balance().unwrap(), 400);
        assert_eq!(w.custody_buckets[&(addr, bid)].balance, 600);

        // Cannot contract below encumbered balance (150).
        assert!(resize_bucket_in_world(&mut w, addr, bid, 100, None, 10).is_err());

        // Cannot expand beyond free custody (free = 400, trying to add 500).
        assert!(resize_bucket_in_world(&mut w, addr, bid, 1_100, None, 10).is_err());

        // Debit bucket for burn: 200 total (100 from encumbered, 100 from unencumbered).
        debit_bucket_for_payout_or_burn(&mut w, addr, bid, 200, 100, true).unwrap();
        assert_eq!(w.custody_states[&addr].custody_balance, 800);
        assert_eq!(w.custody_states[&addr].reserved_total, 400);
        assert_eq!(w.custody_states[&addr].free_balance().unwrap(), 400);
        assert_eq!(w.custody_buckets[&(addr, bid)].balance, 400);
        assert_eq!(w.custody_buckets[&(addr, bid)].encumbered_balance, 50);
        assert_eq!(w.custody_burned, 200);
    }

    #[test]
    fn foundry_002_vm_mode_b_transform_requires_v3_context_and_mlkem1024() {
        use crate::zk::{
            CustodyNoteWitness, CustodyTransformWitness, CustodyUserOutputWitness,
            compute_custody_transform_context_hash_v2_raw, derive_custody_transform_public,
            koala_compute_custody_note_commitment, koala_compute_note_commitment,
            koala_compute_value_commitment, koala_digest_to_bytes32,
            koala_target_contract_to_digest, prove_custody_transform,
        };
        use p3_field::PrimeCharacteristicRing;
        use p3_koala_bear::KoalaBear as F;

        let w = WorldState::new();
        let addr = [0x42u8; 32];
        let in_blinding = [F::from_u32(11); 8];
        let out_blinding = [F::from_u32(22); 8];
        let user_owner = [F::from_u32(33); 8];
        let user_blinding = [F::from_u32(44); 8];
        let cw = CustodyTransformWitness {
            in_notes: [
                CustodyNoteWitness { active: true, value: 10_000, blinding: in_blinding },
                CustodyNoteWitness::default(),
            ],
            attached: CustodyNoteWitness::default(),
            out_notes: [
                CustodyNoteWitness { active: true, value: 6_000, blinding: out_blinding },
                CustodyNoteWitness::default(),
            ],
            user_outputs: [
                CustodyUserOutputWitness {
                    active: true,
                    owner_pk: user_owner,
                    value: 4_000,
                    blinding: user_blinding,
                },
                CustodyUserOutputWitness::default(),
            ],
            burn_amount: 0,
        };
        let native = [F::ZERO; 8];
        let c_dig = koala_target_contract_to_digest(&addr);
        let in_cm = koala_digest_to_bytes32(&koala_compute_custody_note_commitment(
            &c_dig,
            &koala_compute_value_commitment(&native, 10_000, &in_blinding),
        ));
        let out_val_cm =
            koala_digest_to_bytes32(&koala_compute_value_commitment(&native, 6_000, &out_blinding));
        let user_cm = koala_digest_to_bytes32(&koala_compute_note_commitment(
            4_000,
            &user_owner,
            &native,
            &user_blinding,
        ));

        let raw_kem_ct = vec![0x71u8; 1568];
        let mut header_kem_ct = Vec::with_capacity(SEALED_KEM_HEADER_CT_BYTES);
        header_kem_ct.push(KEM_ALG_ML_KEM_1024);
        header_kem_ct.extend_from_slice(&raw_kem_ct);

        let ephem = [0x10, 0x20, 0x30, 0x40];
        let mac = [0x88u8; 32];
        let ct = vec![0x99u8; 144];
        let mut aead_ct = Vec::with_capacity(CANONICAL_SEALED_AEAD_BYTES);
        aead_ct.extend_from_slice(&ephem);
        aead_ct.extend_from_slice(&mac);
        aead_ct.extend_from_slice(&ct);

        let uo = WitSealedHiddenOutput {
            note_commitment: user_cm.to_vec(),
            kem_ciphertext: header_kem_ct,
            aead_ciphertext: aead_ct.clone(),
        };

        // 1. Valid V17 `ctx:v3:` proof with `kem_alg = 0x02` MUST succeed.
        let ctx_v3 = compute_custody_transform_context_hash_v3_raw(
            w.chain_id,
            &w.genesis_hash,
            &addr,
            &[in_cm],
            false,
            &[out_val_cm],
            &[(user_cm, KEM_ALG_ML_KEM_1024, &raw_kem_ct, ephem, mac, &ct)],
            0,
        )
        .unwrap();
        let pub_v3 = derive_custody_transform_public(&cw, &addr, &ctx_v3);
        let proof_v3 = prove_custody_transform(&cw, &pub_v3, [0x7Au8; 32]).unwrap();
        parse_and_verify_mode_b_transform(
            w.chain_id,
            &w.genesis_hash,
            &addr,
            &[in_cm],
            None,
            &[out_val_cm],
            &[uo.clone()],
            0,
            &proof_v3,
        )
        .expect("FOUNDRY-002: V17 ctx:v3: Mode B transform must verify in VM");

        // 2. Retired V15/V16 `ctx:v2:` proof MUST be rejected by the V17 VM!
        let ctx_v2 = compute_custody_transform_context_hash_v2_raw(
            w.chain_id,
            &w.genesis_hash,
            &addr,
            &[in_cm],
            false,
            &[out_val_cm],
            &[(user_cm, &raw_kem_ct, ephem, mac, &ct)],
            0,
        )
        .unwrap();
        let pub_v2 = derive_custody_transform_public(&cw, &addr, &ctx_v2);
        let proof_v2 = prove_custody_transform(&cw, &pub_v2, [0x7Bu8; 32]).unwrap();
        assert!(
            parse_and_verify_mode_b_transform(
                w.chain_id,
                &w.genesis_hash,
                &addr,
                &[in_cm],
                None,
                &[out_val_cm],
                &[uo],
                0,
                &proof_v2,
            )
            .is_err(),
            "FOUNDRY-002: retired ctx:v2: Mode B proof MUST be rejected in V17 VM"
        );

        // 3. Retired `kem_alg = 0x01` MUST be rejected upfront!
        let mut bad_kem_ct = Vec::with_capacity(SEALED_KEM_HEADER_CT_BYTES);
        bad_kem_ct.push(0x01);
        bad_kem_ct.extend_from_slice(&raw_kem_ct);
        let bad_uo = WitSealedHiddenOutput {
            note_commitment: user_cm.to_vec(),
            kem_ciphertext: bad_kem_ct,
            aead_ciphertext: aead_ct,
        };
        let err = parse_and_verify_mode_b_transform(
            w.chain_id,
            &w.genesis_hash,
            &addr,
            &[in_cm],
            None,
            &[out_val_cm],
            &[bad_uo],
            0,
            &proof_v3,
        )
        .unwrap_err();
        assert!(err.contains("FIP-118"), "expected FIP-118 kem_alg error, got: {err}");
    }

    #[test]
    fn foundry_004_state_root_binds_funded_from_custody_for_v17_entries() {
        let mut w_wallet = WorldState::new();
        let mut w_custody = WorldState::new();
        let mut entry = DeferredExecution {
            defer_id: [0x11u8; 32],
            target_slot: 100,
            seq: 1,
            scheduled_timestamp_ms: 100_000,
            effective_contract: [0x22u8; 32],
            guard_opcode: None,
            body_opcode: 7,
            parameters: vec![],
            gas_limit: 300_000,
            prepaid_fort: 300_000_000_000,
            scheduled_height: 1,
            funded_from_custody: false,
            v17_entry: true,
        };
        w_wallet.deferred_executions.insert((100, 1), entry.clone());
        entry.funded_from_custody = true;
        w_custody.deferred_executions.insert((100, 1), entry);

        assert_ne!(
            w_wallet.compute_state_root(),
            w_custody.compute_state_root(),
            "FOUNDRY-004: v17_entry == true MUST bind funded_from_custody into compute_state_root"
        );

        // Pre-V17 entries (`v17_entry == false`) preserve legacy commitment regardless of flag.
        let mut w_legacy_a = WorldState::new();
        let mut w_legacy_b = WorldState::new();
        let mut legacy = DeferredExecution {
            defer_id: [0x11u8; 32],
            target_slot: 100,
            seq: 1,
            scheduled_timestamp_ms: 100_000,
            effective_contract: [0x22u8; 32],
            guard_opcode: None,
            body_opcode: 7,
            parameters: vec![],
            gas_limit: 300_000,
            prepaid_fort: 300_000_000_000,
            scheduled_height: 1,
            funded_from_custody: false,
            v17_entry: false,
        };
        w_legacy_a.deferred_executions.insert((100, 1), legacy.clone());
        legacy.funded_from_custody = true;
        w_legacy_b.deferred_executions.insert((100, 1), legacy);
        assert_eq!(w_legacy_a.compute_state_root(), w_legacy_b.compute_state_root());
    }

    #[test]
    fn foundry_004_cancel_deferred_blocked_in_cloned_init() {
        let mut w = WorldState::new();
        let owner = [0x22u8; 32];
        let defer_id = [0x99u8; 32];
        let entry = DeferredExecution {
            defer_id,
            target_slot: 100,
            seq: 1,
            scheduled_timestamp_ms: 100_000,
            effective_contract: owner,
            guard_opcode: None,
            body_opcode: 7,
            parameters: vec![],
            gas_limit: 300_000,
            prepaid_fort: 300_000_000_000,
            scheduled_height: 1,
            funded_from_custody: false,
            v17_entry: true,
        };
        w.deferred_executions.insert((100, 1), entry);
        w.deferred_escrow_total = 300_000_000_000;
        let world = Arc::new(Mutex::new(w));

        // Inside `in_cloned_init`, `cancel-deferred` MUST return `false` and leave the entry intact!
        assert!(
            !cancel_deferred_in_world(&world, owner, defer_id, true),
            "FOUNDRY-004: cancel-deferred MUST return false when in_cloned_init is true"
        );
        assert_eq!(world.lock().unwrap().deferred_executions.len(), 1);
        assert_eq!(world.lock().unwrap().deferred_escrow_total, 300_000_000_000);
        assert_eq!(world.lock().unwrap().deferred_fee_burned, 0);

        // Outside `in_cloned_init`, the owner CAN cancel and burns the prepaid fee.
        assert!(cancel_deferred_in_world(&world, owner, defer_id, false));
        assert!(world.lock().unwrap().deferred_executions.is_empty());
        assert_eq!(world.lock().unwrap().deferred_escrow_total, 0);
        assert_eq!(world.lock().unwrap().deferred_fee_burned, 300_000_000_000);
    }

    #[test]
    fn expect_revert_helper_enforces_exact_substring_and_failure() {
        assert!(apply_expect_revert(Some(None), Ok(vec![])).is_err());
        assert!(apply_expect_revert(Some(None), Err("boom".into())).is_ok());
        assert!(apply_expect_revert(Some(Some("boom".into())), Err("big boom".into())).is_ok());
        assert!(apply_expect_revert(Some(Some("expected".into())), Err("other".into())).is_err());
    }
}

