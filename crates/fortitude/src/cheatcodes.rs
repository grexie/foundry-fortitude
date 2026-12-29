//! Fortitude-specific Foundry cheatcodes (`IVm`) intercepted at [`FORT_VM_ADDRESS`].
//!
//! Exposed to `.t.for` test contracts via `lib/fort-std/src/Test.for`:
//! - `vm.dealShielded(tag32 account, uint256 amount)`
//! - `vm.prankCallerTag(tag32 tag)`
//! - `vm.startPrankCallerTag(tag32 tag)` / `vm.stopPrankCallerTag()`
//! - `vm.expectNullifierSpent(bytes32 nullifier)` / `vm.spendNullifier(bytes32 nullifier)`
//! - `vm.advanceEpoch(uint64 epochs)`
//! - `vm.expectShieldedDeposit(uint256 amount)`
//! - `vm.sponsorGas(tag32 sponsor)`
//! - `vm.expectStateRoot(bytes32 expectedRoot)` / `vm.stateRoot() -> bytes32`
//! - `vm.expectRevert()` / `vm.expectRevert(string reason)`
//! - `vm.warp(uint64 timestampMs)` / `vm.roll(uint64 blockHeight)`
//! - `vm.deployArtifact(string pathOrName, bytes initArgs) -> tag32`

use crate::abi::fip4_selector;
use eyre::{Result, bail};
use std::collections::{BTreeMap, BTreeSet};

/// Canonical 32-byte Fortitude Cheatcode VM address (Ethereum `HEVM_ADDRESS` left-padded to 32 bytes):
/// `0x0000000000000000000000007109709ecfa91a80626ff3989d68f67f5b1dd12d`.
pub const FORT_VM_ADDRESS: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x71, 0x09, 0x70, 0x9e, 0xcf, 0xa9, 0x1a, 0x80, 0x62, 0x6f, 0xf3, 0x98,
    0x9d, 0x68, 0xf6, 0x7f, 0x5b, 0x1d, 0xd1, 0x2d,
];

/// Little-endian representation produced when `forc` lowers `tag32(0x0000...7109709e...5b1dd12d)`.
pub const FORT_VM_ADDRESS_LE: [u8; 32] = [
    0x2d, 0xd1, 0x1d, 0x5b, 0x7f, 0xf6, 0x68, 0x9d, 0x98, 0xf3, 0x6f, 0x62,
    0x80, 0x1a, 0xa9, 0xcf, 0x9e, 0x70, 0x09, 0x71, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Returns `true` if `addr` identifies the Fortitude Foundry Cheatcode VM.
#[inline]
pub fn is_fort_vm_address(addr: &[u8; 32]) -> bool {
    *addr == FORT_VM_ADDRESS || *addr == FORT_VM_ADDRESS_LE
}

/// Blocks per consensus epoch in Fortitude test execution (matches Maranaia default epoch length).
pub const BLOCKS_PER_EPOCH: u64 = 1_000;

/// Milliseconds per block in Fortitude test execution.
pub const MS_PER_BLOCK: u64 = 2_000;

/// Live cheatcode state attached to a Fortitude test VM execution.
#[derive(Debug, Clone, Default)]
pub struct CheatcodeState {
    /// Shielded FORT balances credited via `vm.dealShielded(tag, amount)` (and spent on deposits).
    pub shielded_balances: BTreeMap<[u8; 32], u128>,
    /// Pending attached shielded deposit value for the next call (`dealShielded` / `expectShieldedDeposit`).
    pub next_attached_value: Option<u128>,
    /// One-shot caller tag prank for the next external call.
    pub next_prank_tag: Option<[u8; 32]>,
    /// Persistent caller tag prank active until `stopPrankCallerTag()`.
    pub active_prank_tag: Option<[u8; 32]>,
    /// Nullifiers spent during this test run (via `spendNullifier`, shielded mapping nullification, or notes).
    pub spent_nullifiers: BTreeSet<[u8; 32]>,
    /// Nullifiers expected to be spent before the test completes.
    pub expected_nullifiers: Vec<[u8; 32]>,
    /// Shielded deposit amounts expected to be observed (either via `accept-custody` or attached shielded value).
    pub expected_shielded_deposits: Vec<u128>,
    /// Shielded deposit amounts observed during execution.
    pub observed_shielded_deposits: Vec<u128>,
    /// Active FIP-103 gas sponsor tag set via `vm.sponsorGas(sponsor)`.
    pub active_gas_sponsor: Option<[u8; 32]>,
    /// Gas/fuel sponsored so far per sponsor tag.
    pub sponsored_fuel_used: BTreeMap<[u8; 32], u64>,
    /// Expected state root assertions queued via `vm.expectStateRoot(expectedRoot)`.
    pub expected_state_roots: Vec<[u8; 32]>,
    /// Pending `vm.expectRevert` expectation for the next external call.
    pub expect_revert: Option<Option<String>>,
    /// Current consensus epoch counter.
    pub epoch: u64,
    /// Current block height.
    pub block_height: u64,
    /// Current deterministic block timestamp (ms since Unix epoch).
    pub block_timestamp_ms: u64,
}

impl CheatcodeState {
    pub fn new() -> Self {
        Self {
            epoch: 0,
            block_height: 1,
            block_timestamp_ms: 1_800_000_000_000,
            ..Self::default()
        }
    }

    /// Resolves and consumes one-shot prank if present, falling back to persistent prank or `default_tag`.
    pub fn take_effective_caller_tag(&mut self, default_tag: [u8; 32]) -> [u8; 32] {
        if let Some(one_shot) = self.next_prank_tag.take() {
            return one_shot;
        }
        self.active_prank_tag.unwrap_or(default_tag)
    }

    /// Verifies all deferred post-test expectations (`expectNullifierSpent`, `expectShieldedDeposit`,
    /// `expectStateRoot`) against the final VM state.
    pub fn verify_postconditions(&self, final_state_root: [u8; 32]) -> Result<()> {
        for nf in &self.expected_nullifiers {
            if !self.spent_nullifiers.contains(nf) {
                bail!("cheatcode failed: expected nullifier 0x{} to be spent", hex::encode(nf));
            }
        }
        for expected_amt in &self.expected_shielded_deposits {
            if !self.observed_shielded_deposits.contains(expected_amt) {
                bail!(
                    "cheatcode failed: expected shielded deposit of {expected_amt} base units, \
                     observed {:?}",
                    self.observed_shielded_deposits
                );
            }
        }
        for expected_root in &self.expected_state_roots {
            if *expected_root != final_state_root {
                bail!(
                    "cheatcode failed: expected state root 0x{}, got 0x{}",
                    hex::encode(expected_root),
                    hex::encode(final_state_root)
                );
            }
        }
        if let Some(reason) = &self.expect_revert {
            match reason {
                Some(r) => bail!("cheatcode failed: expected revert `{r}`, but no call reverted"),
                None => bail!("cheatcode failed: expected revert, but no call reverted"),
            }
        }
        Ok(())
    }
}

/// Decoded cheatcode invocation from a FIP-4 call targeting [`FORT_VM_ADDRESS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FortCheatcode {
    DealShielded { account: [u8; 32], amount: u128 },
    ShieldedBalance { account: [u8; 32] },
    PrankCallerTag { tag: [u8; 32] },
    StartPrankCallerTag { tag: [u8; 32] },
    StopPrankCallerTag,
    ExpectNullifierSpent { nullifier: [u8; 32] },
    SpendNullifier { nullifier: [u8; 32] },
    IsNullifierSpent { nullifier: [u8; 32] },
    AdvanceEpoch { delta: u64 },
    CurrentEpoch,
    Warp { timestamp_ms: u64 },
    Roll { block_height: u64 },
    ExpectShieldedDeposit { amount: u128 },
    AttachShieldedValue { amount: u128 },
    SponsorGas { sponsor: [u8; 32] },
    ActiveGasSponsor,
    ExpectStateRoot { expected_root: [u8; 32] },
    StateRoot,
    ExpectRevert { reason: Option<String> },
    DeployArtifact { artifact_name: String, init_args: Vec<u8> },
}

fn read_bytes32(data: &[u8], offset: usize) -> Result<[u8; 32]> {
    if data.len() < offset + 32 {
        bail!("cheatcode payload too short for bytes32 at offset {offset}");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&data[offset..offset + 32]);
    Ok(out)
}

fn read_u64_le(data: &[u8], offset: usize) -> Result<u64> {
    if data.len() < offset + 8 {
        bail!("cheatcode payload too short for uint64 at offset {offset}");
    }
    Ok(u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap()))
}

fn read_u128_from_u256_le(data: &[u8], offset: usize) -> Result<u128> {
    if data.len() < offset + 32 {
        bail!("cheatcode payload too short for uint256 at offset {offset}");
    }
    if data[offset + 16..offset + 32].iter().any(|&b| b != 0) {
        bail!("shielded amount overflows u128");
    }
    Ok(u128::from_le_bytes(data[offset..offset + 16].try_into().unwrap()))
}

fn read_fip4_bytes(data: &[u8], offset: &mut usize) -> Result<Vec<u8>> {
    if data.len() < *offset + 2 {
        bail!("cheatcode payload too short for FIP-4 length prefix at offset {}", *offset);
    }
    let len = u16::from_le_bytes([data[*offset], data[*offset + 1]]) as usize;
    *offset += 2;
    if data.len() < *offset + len {
        bail!("cheatcode payload truncated: expected {len} bytes");
    }
    let out = data[*offset..*offset + len].to_vec();
    *offset += len;
    Ok(out)
}

/// Decodes a raw FIP-4 calldata buffer targeting [`FORT_VM_ADDRESS`] into a [`FortCheatcode`].
pub fn decode_cheatcode(payload: &[u8]) -> Result<FortCheatcode> {
    if payload.len() < 4 {
        bail!("cheatcode call missing 4-byte FIP-4 selector");
    }
    let sel: [u8; 4] = payload[..4].try_into().unwrap();
    let args = &payload[4..];

    // Support both `tag32` and `address` canonical selector aliases for developer ergonomics.
    if sel == fip4_selector("dealShielded(tag32,uint256)")
        || sel == fip4_selector("dealShielded(address,uint256)")
    {
        return Ok(FortCheatcode::DealShielded {
            account: read_bytes32(args, 0)?,
            amount: read_u128_from_u256_le(args, 32)?,
        });
    }
    if sel == fip4_selector("shieldedBalance(tag32)")
        || sel == fip4_selector("shieldedBalance(address)")
    {
        return Ok(FortCheatcode::ShieldedBalance { account: read_bytes32(args, 0)? });
    }
    if sel == fip4_selector("prankCallerTag(tag32)")
        || sel == fip4_selector("prankCallerTag(bytes32)")
    {
        return Ok(FortCheatcode::PrankCallerTag { tag: read_bytes32(args, 0)? });
    }
    if sel == fip4_selector("startPrankCallerTag(tag32)")
        || sel == fip4_selector("startPrankCallerTag(bytes32)")
    {
        return Ok(FortCheatcode::StartPrankCallerTag { tag: read_bytes32(args, 0)? });
    }
    if sel == fip4_selector("stopPrankCallerTag()") {
        return Ok(FortCheatcode::StopPrankCallerTag);
    }
    if sel == fip4_selector("expectNullifierSpent(bytes32)") {
        return Ok(FortCheatcode::ExpectNullifierSpent { nullifier: read_bytes32(args, 0)? });
    }
    if sel == fip4_selector("spendNullifier(bytes32)") {
        return Ok(FortCheatcode::SpendNullifier { nullifier: read_bytes32(args, 0)? });
    }
    if sel == fip4_selector("isNullifierSpent(bytes32)") {
        return Ok(FortCheatcode::IsNullifierSpent { nullifier: read_bytes32(args, 0)? });
    }
    if sel == fip4_selector("advanceEpoch(u64)") || sel == fip4_selector("advanceEpoch(uint64)") {
        return Ok(FortCheatcode::AdvanceEpoch { delta: read_u64_le(args, 0)? });
    }
    if sel == fip4_selector("advanceEpoch(uint256)") {
        let v = read_u128_from_u256_le(args, 0)?;
        return Ok(FortCheatcode::AdvanceEpoch { delta: v as u64 });
    }
    if sel == fip4_selector("currentEpoch()") {
        return Ok(FortCheatcode::CurrentEpoch);
    }
    if sel == fip4_selector("warp(u64)") || sel == fip4_selector("warp(uint64)") {
        return Ok(FortCheatcode::Warp { timestamp_ms: read_u64_le(args, 0)? });
    }
    if sel == fip4_selector("warp(uint256)") {
        return Ok(FortCheatcode::Warp { timestamp_ms: read_u128_from_u256_le(args, 0)? as u64 });
    }
    if sel == fip4_selector("roll(u64)") || sel == fip4_selector("roll(uint64)") {
        return Ok(FortCheatcode::Roll { block_height: read_u64_le(args, 0)? });
    }
    if sel == fip4_selector("roll(uint256)") {
        return Ok(FortCheatcode::Roll { block_height: read_u128_from_u256_le(args, 0)? as u64 });
    }
    if sel == fip4_selector("expectShieldedDeposit(uint256)") {
        return Ok(FortCheatcode::ExpectShieldedDeposit {
            amount: read_u128_from_u256_le(args, 0)?,
        });
    }
    if sel == fip4_selector("attachShieldedValue(uint256)") {
        return Ok(FortCheatcode::AttachShieldedValue {
            amount: read_u128_from_u256_le(args, 0)?,
        });
    }
    if sel == fip4_selector("sponsorGas(tag32)") || sel == fip4_selector("sponsorGas(address)") {
        return Ok(FortCheatcode::SponsorGas { sponsor: read_bytes32(args, 0)? });
    }
    if sel == fip4_selector("activeGasSponsor()") {
        return Ok(FortCheatcode::ActiveGasSponsor);
    }
    if sel == fip4_selector("expectStateRoot(bytes32)") {
        return Ok(FortCheatcode::ExpectStateRoot { expected_root: read_bytes32(args, 0)? });
    }
    if sel == fip4_selector("stateRoot()") {
        return Ok(FortCheatcode::StateRoot);
    }
    if sel == fip4_selector("expectRevert()") {
        return Ok(FortCheatcode::ExpectRevert { reason: None });
    }
    if sel == fip4_selector("expectRevert(string)")
        || sel == fip4_selector("expectRevertWithReason(string)")
    {
        let mut cursor = 0;
        let raw = read_fip4_bytes(args, &mut cursor)?;
        return Ok(FortCheatcode::ExpectRevert {
            reason: Some(String::from_utf8_lossy(&raw).into_owned()),
        });
    }
    if sel == fip4_selector("deployArtifact(string,bytes)") {
        let mut cursor = 0;
        let name_bytes = read_fip4_bytes(args, &mut cursor)?;
        let init_args = read_fip4_bytes(args, &mut cursor)?;
        return Ok(FortCheatcode::DeployArtifact {
            artifact_name: String::from_utf8_lossy(&name_bytes).into_owned(),
            init_args,
        });
    }

    bail!("unknown Fortitude VM cheatcode selector 0x{}", hex::encode(sel))
}
