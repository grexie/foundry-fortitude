//! Production NIST post-quantum signature verification (ML-DSA-65, ML-DSA-87, SLH-DSA-SHAKE-128f),
//! KoalaBear Poseidon2 note commitments, wallet-scoped `caller_tag` derivation, and host fuel
//! schedules matching `fort-crypto` and `fort-vm`.

use crate::zk::{
    KOALABEAR_MODULUS, koala_compute_note_commitment_bytes, koala_derive_caller_tag_bytes,
    koala_derive_spend_pk_bytes, try_koala_derive_stealth_pk_hash_bytes,
};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa65, MlDsa87, Signature as MlDsaSig,
    SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::{EncapsulationKey, MlKem1024};
use sha3::{
    Digest, Sha3_256, Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use slh_dsa::{
    Shake128f, Signature as SlhSig, SigningKey as SlhSigningKey, VerifyingKey as SlhVerifyingKey,
};
use zeroize::Zeroizing;

/// Canonical Fortitude post-quantum signature context (matches `fort_crypto::FORT_SIG_CONTEXT`).
pub const FORT_SIG_CONTEXT: &[u8] = b"fort:sig:v1";

/// Native FORT asset ID (`[0u8; 32]`).
pub const NATIVE_FORT_ASSET_ID: [u8; 32] = [0u8; 32];

/// Reserved FIP-4 constructor / `init` selector (`0x00000000`, Protocol V12).
pub const INIT_SELECTOR: [u8; 4] = [0x00, 0x00, 0x00, 0x00];

/// Exact FIPS 203 ML-KEM-1024 encapsulation key and ciphertext sizes (`FIP-118`, Protocol V16+).
pub const KEM_ALG_ML_KEM_1024: u8 = 0x02;
pub const ML_KEM_1024_EK_BYTES: usize = 1_568;
pub const ML_KEM_1024_CT_BYTES: usize = 1_568;
/// Canonical `FIP-115`/`FIP-118` custody KEM envelope size: `kem_alg(1 = 0x02) || mlkem1024_ct(1568)`.
pub const SEALED_KEM_HEADER_CT_BYTES: usize = 1 + ML_KEM_1024_CT_BYTES;
/// Canonical `FIP-118` tagged encapsulation key size: `kem_alg(1 = 0x02) || mlkem1024_ek(1568)`.
pub const SEALED_EK_HEADER_BYTES: usize = 1 + ML_KEM_1024_EK_BYTES;
/// Legacy FIPS 203 ML-KEM-768 encapsulation key and ciphertext sizes (pre-FIP-118).
pub const ML_KEM_768_EK_BYTES: usize = 1_184;
pub const ML_KEM_768_CT_BYTES: usize = 1_088;
/// Canonical fixed-size `EncryptedNote` AEAD framing: `ephemeral_tag(4) || mac(32) || ciphertext(144)`.
pub const CANONICAL_SEALED_AEAD_BYTES: usize = 4 + 32 + 144;
pub const MAX_SEALED_AEAD_BYTES: usize = 512;

/// Host size limits matching `fort-vm/src/host.rs`.
pub const MAX_STORAGE_KEY_BYTES: usize = 256;
pub const MAX_STORAGE_VALUE_BYTES: usize = 65_536;
pub const MAX_RETURN_DATA_BYTES: usize = 65_536;
pub const MAX_CRYPTO_INPUT_BYTES: usize = 65_536;
pub const MAX_STARK_PROOF_BYTES: usize = 512 * 1024 + 256;
pub const MAX_PUBKEY_BYTES: usize = 4_096;
pub const MAX_SIG_BYTES: usize = 20_000;
pub const MAX_MEMO_BYTES: usize = 64;
/// Protocol V18 `delegate-call` payload cap (512 KiB), matching
/// `fort-vm/src/proxy.rs::MAX_DELEGATE_PAYLOAD_BYTES_V18`.
pub const MAX_DELEGATE_PAYLOAD_BYTES: usize = 524_288;

/// Canonical Layer 1 `FIP-103` native Sponsor Registry & V18 `FORTCODE` precompile address
/// (`SHA3-256("fort:fip103:sponsor-registry:v1:")`), matching
/// `fort_state::fip103_sponsor_registry_address`.
pub fn l1_sponsor_registry_address() -> [u8; 32] {
    sha3_256(b"fort:fip103:sponsor-registry:v1:")
}

/// Returns `true` iff `addr` is the canonical Layer 1 `FIP-103` native Sponsor Registry precompile.
#[inline]
pub fn is_l1_sponsor_registry(addr: &[u8; 32]) -> bool {
    *addr == l1_sponsor_registry_address()
}

/// Supported NIST post-quantum signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigAlg {
    MlDsa65,
    MlDsa87,
    SlhDsaShake128f,
}

/// Computes SHA3-256 digest (32 bytes).
#[inline]
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, data);
    h.finalize().into()
}

/// Computes SHAKE256 extendable output of `out_len` bytes.
pub fn shake256_xof(seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut hasher = Shake256::default();
    hasher.update(seed);
    let mut reader = hasher.finalize_xof();
    let mut out = vec![0u8; out_len];
    reader.read(&mut out);
    out
}

/// Verifies a real NIST post-quantum signature (FIPS 204 ML-DSA-65 / ML-DSA-87 or
/// FIPS 205 SLH-DSA-SHAKE-128f) under `FORT_SIG_CONTEXT`, matching `fort_crypto::verify_signature`.
pub fn verify_signature(alg: SigAlg, pubkey: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match alg {
        SigAlg::MlDsa65 => {
            let Ok(enc_pk) = EncodedVerifyingKey::<MlDsa65>::try_from(pubkey) else {
                return false;
            };
            let Ok(enc_sig) = EncodedSignature::<MlDsa65>::try_from(sig) else {
                return false;
            };
            let Some(parsed_sig) = MlDsaSig::<MlDsa65>::decode(&enc_sig) else {
                return false;
            };
            let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&enc_pk);
            vk.verify_with_context(msg, FORT_SIG_CONTEXT, &parsed_sig)
        }
        SigAlg::MlDsa87 => {
            let Ok(enc_pk) = EncodedVerifyingKey::<MlDsa87>::try_from(pubkey) else {
                return false;
            };
            let Ok(enc_sig) = EncodedSignature::<MlDsa87>::try_from(sig) else {
                return false;
            };
            let Some(parsed_sig) = MlDsaSig::<MlDsa87>::decode(&enc_sig) else {
                return false;
            };
            let vk = MlDsaVerifyingKey::<MlDsa87>::decode(&enc_pk);
            vk.verify_with_context(msg, FORT_SIG_CONTEXT, &parsed_sig)
        }
        SigAlg::SlhDsaShake128f => {
            let Ok(vk) = SlhVerifyingKey::<Shake128f>::try_from(pubkey) else {
                return false;
            };
            let Ok(parsed_sig) = SlhSig::<Shake128f>::try_from(sig) else {
                return false;
            };
            vk.try_verify_with_context(msg, FORT_SIG_CONTEXT, &parsed_sig).is_ok()
        }
    }
}

/// Deterministically generates `(pubkey, signature)` from a seed for testing & fixtures.
pub fn sign_deterministic_from_seed(alg: SigAlg, seed: &[u8], msg: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    match alg {
        SigAlg::MlDsa65 => {
            let seed_arr = Zeroizing::new(<[u8; 32]>::try_from(seed).ok()?);
            let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&(*seed_arr).into());
            let pk = sk.verifying_key().encode().to_vec();
            let sig = sk.expanded_key().sign_deterministic(msg, FORT_SIG_CONTEXT).ok()?;
            Some((pk, sig.encode().to_vec()))
        }
        SigAlg::MlDsa87 => {
            let seed_arr = Zeroizing::new(<[u8; 32]>::try_from(seed).ok()?);
            let sk = MlDsaSigningKey::<MlDsa87>::from_seed(&(*seed_arr).into());
            let pk = sk.verifying_key().encode().to_vec();
            let sig = sk.expanded_key().sign_deterministic(msg, FORT_SIG_CONTEXT).ok()?;
            Some((pk, sig.encode().to_vec()))
        }
        SigAlg::SlhDsaShake128f => {
            if seed.len() != 48 {
                return None;
            }
            let sk = SlhSigningKey::<Shake128f>::slh_keygen_internal(
                &seed[0..16],
                &seed[16..32],
                &seed[32..48],
            );
            let pk = sk.verifying_key().to_bytes().to_vec();
            let sig = sk.try_sign_with_context(msg, FORT_SIG_CONTEXT, None).ok()?;
            Some((pk, sig.to_bytes().to_vec()))
        }
    }
}

/// Computes the canonical KoalaBear Poseidon2 shielded note commitment matching
/// `fort_crypto::compute_note_commitment`.
#[inline]
pub fn compute_note_commitment(
    value: u128,
    stealth_pk_hash: &[u8; 32],
    asset_id: &[u8; 32],
    blinding: &[u8; 32],
) -> [u8; 32] {
    koala_compute_note_commitment_bytes(value, stealth_pk_hash, asset_id, blinding)
}

/// Derives the contract-scoped `caller_tag` for a shielded wallet master seed against
/// `contract_addr`, matching `ShieldedWallet::from_master_seed(seed).derive_caller_tag(contract, None)`.
pub fn derive_wallet_caller_tag(
    master_seed: &[u8; 32],
    contract_addr: &[u8; 32],
    unlinkable_salt: Option<&[u8; 32]>,
) -> [u8; 32] {
    let expanded = Zeroizing::new(shake256_xof(master_seed, 32));
    let mut spend_key = Zeroizing::new([0u8; 32]);
    spend_key.copy_from_slice(&expanded[0..32]);
    koala_derive_caller_tag_bytes(&spend_key, contract_addr, unlinkable_salt)
}

/// Derives the canonical KoalaBear `spend_pk` for a wallet master seed.
pub fn derive_wallet_spend_pk(master_seed: &[u8; 32]) -> [u8; 32] {
    let expanded = Zeroizing::new(shake256_xof(master_seed, 32));
    let mut spend_key = Zeroizing::new([0u8; 32]);
    spend_key.copy_from_slice(&expanded[0..32]);
    koala_derive_spend_pk_bytes(&spend_key)
}

/// Validates that a 32-byte `spend_pk` is non-zero and every 4-byte LE limb is strictly
/// `< KOALABEAR_MODULUS`.
pub fn validate_koala_spend_pk(spend_pk: &[u8; 32]) -> Result<(), String> {
    if spend_pk.iter().all(|&b| b == 0) {
        return Err("spend_pk cannot be all-zero".to_string());
    }
    for chunk in spend_pk.chunks_exact(4) {
        let limb = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if limb >= KOALABEAR_MODULUS {
            return Err("spend_pk contains non-canonical KoalaBear limb".to_string());
        }
    }
    Ok(())
}

/// Validates that `ek_bytes` is a canonical FIPS 203 ML-KEM-1024 encapsulation key (including
/// the 12-bit NTT coefficient `< 3329` check).
pub fn validate_mlkem1024_ek(ek_bytes: &[u8]) -> Result<(), String> {
    let key_arr = ml_kem::Key::<EncapsulationKey<MlKem1024>>::try_from(ek_bytes)
        .map_err(|_| format!("invalid ML-KEM-1024 encapsulation key length: {}", ek_bytes.len()))?;
    EncapsulationKey::<MlKem1024>::new(&key_arr)
        .map_err(|_| "invalid ML-KEM-1024 encapsulation key (FIPS 203 modulus check failed)".to_string())?;
    Ok(())
}

/// Deterministically encapsulates a 32-byte shared secret to a canonical FIPS 203 ML-KEM-1024
/// `ek_bytes` from an explicit 32-byte seed `m` (`ML-KEM.Encaps_internal`), matching
/// `fort_crypto::KemKeypair::encapsulate_deterministic_with_alg(KemAlg::MlKem1024, ...)`.
pub fn encapsulate_mlkem1024_deterministic(
    ek_bytes: &[u8],
    seed: &[u8; 32],
) -> Result<(Vec<u8>, [u8; 32]), String> {
    let key_arr = ml_kem::Key::<EncapsulationKey<MlKem1024>>::try_from(ek_bytes)
        .map_err(|_| format!("invalid ML-KEM-1024 encapsulation key length: {}", ek_bytes.len()))?;
    let ek = EncapsulationKey::<MlKem1024>::new(&key_arr)
        .map_err(|_| "invalid ML-KEM-1024 encapsulation key (FIPS 203 modulus check failed)".to_string())?;
    let m = ml_kem::B32::from(*seed);
    let (ct, ss) = ek.encapsulate_deterministic(&m);
    let ss_arr: [u8; 32] = ss
        .as_slice()
        .try_into()
        .map_err(|_| "unexpected ML-KEM-1024 shared secret size".to_string())?;
    Ok((ct.to_vec(), ss_arr))
}

/// Derives `stealth_pk_hash` from `(spend_pk, shared_secret, blinding)` and verifies it is
/// strictly distinct from `spend_pk` (`PQ-005`).
pub fn derive_and_validate_stealth_pk_hash(
    spend_pk: &[u8; 32],
    shared_secret: &[u8; 32],
    blinding: &[u8; 32],
) -> Result<[u8; 32], String> {
    let stealth_pk_hash = try_koala_derive_stealth_pk_hash_bytes(spend_pk, shared_secret, blinding)?;
    if stealth_pk_hash == *spend_pk {
        return Err("PQ-005: stealth_pk_hash must be distinct from raw recipient spend_pk".to_string());
    }
    Ok(stealth_pk_hash)
}

/// Deterministic context hash binding a Mode B `CustodyTransformAir` (`FTCSTY01`) proof,
/// matching `fort-vm/src/custody.rs::compute_custody_transform_context_hash`.
pub fn compute_custody_transform_context_hash(
    contract: &[u8; 32],
    in_cms: &[[u8; 32]],
    consume_attached: bool,
    out_val_cms: &[[u8; 32]],
    out_user_notes: &[([u8; 32], Vec<u8>, [u8; 4], [u8; 32], Vec<u8>)],
    burn_amount: u128,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"fort:fip115:modeb:ctx:v1:");
    buf.extend_from_slice(contract);
    buf.push(in_cms.len() as u8);
    for cm in in_cms {
        buf.extend_from_slice(cm);
    }
    buf.push(if consume_attached { 1 } else { 0 });
    buf.push(out_val_cms.len() as u8);
    for vc in out_val_cms {
        buf.extend_from_slice(vc);
    }
    buf.push(out_user_notes.len() as u8);
    for (cm, kem_ct, ephem, mac, ct) in out_user_notes {
        buf.extend_from_slice(cm);
        buf.extend_from_slice(&(kem_ct.len() as u16).to_le_bytes());
        buf.extend_from_slice(kem_ct);
        buf.extend_from_slice(ephem);
        buf.extend_from_slice(mac);
        buf.extend_from_slice(&(ct.len() as u16).to_le_bytes());
        buf.extend_from_slice(ct);
    }
    buf.extend_from_slice(&burn_amount.to_le_bytes());
    sha3_256(&buf)
}

/// Production PQ & host call fuel schedule matching `fort_crypto::PqFuelSchedule`.
#[derive(Debug, Clone)]
pub struct PqFuelSchedule {
    pub sha3_256_base: u64,
    pub sha3_256_per_kib: u64,
    pub blake3_base: u64,
    pub blake3_per_kib: u64,
    pub ml_dsa_65_verify: u64,
    pub ml_dsa_87_verify: u64,
    pub slh_dsa_verify: u64,
    pub verify_note_commitment: u64,
    pub poseidon2_base: u64,
    pub poseidon2_per_perm: u64,
    pub verify_stark_base: u64,
    pub verify_stark_per_kib: u64,
    pub verify_l2_per_weight: u64,
    pub delegate_call_base: u64,
}

impl Default for PqFuelSchedule {
    fn default() -> Self {
        Self {
            sha3_256_base: 400,
            sha3_256_per_kib: 120,
            blake3_base: 250,
            blake3_per_kib: 60,
            ml_dsa_65_verify: 18_000,
            ml_dsa_87_verify: 28_000,
            slh_dsa_verify: 85_000,
            verify_note_commitment: 600,
            poseidon2_base: 180,
            poseidon2_per_perm: 90,
            verify_stark_base: 65_000,
            verify_stark_per_kib: 500,
            verify_l2_per_weight: 15_000,
            delegate_call_base: 2_600,
        }
    }
}

impl PqFuelSchedule {
    pub fn sha3_256_cost(&self, len: usize) -> u64 {
        let kib = len.div_ceil(1024) as u64;
        self.sha3_256_base.saturating_add(kib.saturating_mul(self.sha3_256_per_kib))
    }

    pub fn blake3_cost(&self, len: usize) -> u64 {
        let kib = len.div_ceil(1024) as u64;
        self.blake3_base.saturating_add(kib.saturating_mul(self.blake3_per_kib))
    }

    pub fn poseidon2_hash_cost(&self, len: usize) -> u64 {
        let felts = 2usize.saturating_add(len.div_ceil(3));
        let perms = felts.div_ceil(8).max(1) as u64;
        self.poseidon2_base.saturating_add(perms.saturating_mul(self.poseidon2_per_perm))
    }

    pub fn poseidon2_compress_cost(&self) -> u64 {
        self.poseidon2_base.saturating_add(self.poseidon2_per_perm)
    }

    pub fn verify_stark_cost(&self, total_bytes: usize) -> u64 {
        let kib = total_bytes.div_ceil(1024) as u64;
        self.verify_stark_base.saturating_add(kib.saturating_mul(self.verify_stark_per_kib))
    }

    pub fn verify_l2_stark_cost(&self, proof_weight: u16, total_bytes: usize) -> u64 {
        let weight = u64::from(proof_weight.max(1));
        self.verify_stark_cost(total_bytes)
            .saturating_add(weight.saturating_mul(self.verify_l2_per_weight))
    }
}

/// Deterministic per-byte host copy fuel matching `fort-vm/src/host.rs::host_copy_fuel`.
#[inline]
pub fn host_copy_fuel(total_bytes: usize) -> u64 {
    (total_bytes as u64).div_ceil(32).saturating_mul(16)
}

/// Production KV & note emission fuel schedule matching `fort_state::StateFuelSchedule`.
#[derive(Debug, Clone)]
pub struct StateFuelSchedule {
    pub read_base: u64,
    pub read_per_byte: u64,
    pub write_base: u64,
    pub write_per_byte: u64,
    pub delete_base: u64,
    pub emit_note_cost: u64,
}

impl Default for StateFuelSchedule {
    fn default() -> Self {
        Self {
            read_base: 800,
            read_per_byte: 4,
            write_base: 5_000,
            write_per_byte: 30,
            delete_base: 2_500,
            emit_note_cost: 50_000,
        }
    }
}

impl StateFuelSchedule {
    pub fn read_cost(&self, key_len: usize, val_len: usize) -> u64 {
        self.read_base
            .saturating_add((key_len.saturating_add(val_len) as u64).saturating_mul(self.read_per_byte))
    }

    pub fn write_cost(&self, key_len: usize, val_len: usize) -> u64 {
        self.write_base
            .saturating_add((key_len.saturating_add(val_len) as u64).saturating_mul(self.write_per_byte))
    }
}

/// FIP-115 custody & bucket constants and fuel weights matching `fort-state/src/custody.rs`.
pub const MAX_EXTENSION_WINDOW: u64 = 2_016_000;
pub const MAX_REBALANCE_OPS: usize = 64;
pub const MAX_BUCKETS_PER_CONTRACT: u32 = 4_096;
pub const MIN_BUCKET_AMOUNT: u128 = 1_000_000_000_000;
pub const FUEL_CUSTODY_READ: u64 = 2_000;
pub const FUEL_CUSTODY_MUTATE: u64 = 5_000;
pub const FUEL_CUSTODY_RESIZE_RECYCLE: u64 = 10_000;
pub const FUEL_CUSTODY_RESERVE_NEW: u64 = 25_000;
pub const FUEL_CUSTODY_REBALANCE_BASE: u64 = 5_000;
pub const FUEL_CUSTODY_REBALANCE_PER_OP: u64 = 8_000;
pub const FUEL_CUSTODY_SEALED_PAYOUT: u64 = 15_000;
pub const FUEL_CUSTODY_PUSH_PAYOUT: u64 = 50_000;
pub const FUEL_CUSTODY_NOTE_READ: u64 = 2_000;
pub const FUEL_CUSTODY_NOTE_ACCEPT: u64 = 5_000;
pub const FUEL_CUSTODY_TRANSFORM_BASE: u64 = 75_000;
pub const FUEL_CUSTODY_TRANSFORM_PER_KIB: u64 = 500;
