//! Production KoalaBear (`p = 2^31 - 2^24 + 1`) + Poseidon2-16 + Plonky3 FRI ZK-STARK
//! primitives, leaf verifier, FIP-114 Level 2 programmable circuit verifier (`FTL2ST01` +
//! domain-bound `FTL2ST02`/`FTL2PF02`), and FIP-115 Mode B `CustodyTransformAir` verifier —
//! bit-for-bit aligned with `fort-zk` Protocol V17 (`q = 54`, Mode B `ctx:v3:`).

#![allow(
    clippy::all,
    clippy::nursery,
    clippy::pedantic,
    dead_code,
    unused_imports,
    unused_variables
)]

#[allow(unused_imports)]
use p3_maybe_rayon as _;

pub mod air;
pub mod custody_air;
pub mod hash;
pub mod l2;
pub mod prover;

pub use air::{
    KoalaOutputNote, KoalaPublic, KoalaSpendInput, KoalaWitness, derive_koala_public,
    validate_koala_witness,
};
pub use custody_air::{
    CUSTODY_CONTEXT_DOMAIN_V2, CUSTODY_CONTEXT_DOMAIN_V3, CUSTODY_LOG_ROWS, CUSTODY_PROOF_MAGIC,
    CUSTODY_PUB_N, CUSTODY_ROWS, CustodyNoteWitness, CustodyTransformAir, CustodyTransformPublic,
    CustodyTransformWitness, CustodyUserOutputWitness, MAX_CUSTODY_TRANSFORM_PROOF_BYTES,
    compute_custody_transform_context_hash_v2_raw, compute_custody_transform_context_hash_v3_raw,
    custody_transform_verifier_id, custody_transform_verifier_id_for_protocol,
    decode_custody_transform_proof, derive_custody_transform_public,
    encode_custody_transform_proof, prove_custody_transform, prove_custody_transform_for_protocol,
    validate_custody_transform_witness, verify_custody_transform,
    verify_custody_transform_for_protocol,
};
pub use hash::{
    DOM_BYTES_HASH, DOM_CALLER_TAG, DOM_CUSTODY_NOTE, DOM_NOTE_CM, DOM_NULLIFIER, DOM_SPEND_PK,
    DOM_STEALTH_PK, DOM_TAG_CTX, DOM_VAL_CM, KOALA_TREE_DEPTH, KOALABEAR_MODULUS, KoalaDigest,
    bytes32_to_koala_hashed, bytes32_to_koala_strict, hash_bytes_to_koala,
    hash_bytes_to_koala_bytes32, koala_asset_id_to_digest, koala_compute_custody_note_commitment,
    koala_compute_note_commitment, koala_compute_note_commitment_bytes, koala_compute_nullifier,
    koala_compute_nullifier_bytes, koala_compute_value_commitment,
    koala_compute_value_commitment_bytes, koala_compute_value_commitment_for_asset_bytes,
    koala_derive_caller_tag, koala_derive_caller_tag_bytes, koala_derive_spend_pk,
    koala_derive_spend_pk_bytes, koala_derive_stealth_pk_hash, koala_derive_stealth_pk_hash_bytes,
    koala_derive_stealth_tweak, koala_digest_to_bytes32, koala_empty_note_tree_root_bytes,
    koala_empty_subtree_hashes, koala_merkle_hash_bytes32, koala_merkle_hash_bytes32_strict,
    koala_tag_salt_to_digest, koala_target_contract_to_digest, limbs5_pad8, limbs5_to_u128,
    p2_merkle, p2_sponge, p2_sponge_felts_v2, p2_sponge_v2, poseidon2_16_permute,
    try_koala_compute_custody_note_commitment_bytes, try_koala_compute_note_commitment_bytes,
    try_koala_compute_nullifier_bytes, try_koala_derive_stealth_pk_hash_bytes,
    try_limbs5_to_u128, u128_to_limbs5,
};
pub use l2::{
    CALLER_TAG_AUTH_PROGRAM_NAME, CompiledL2Circuit, DigestSrc, FieldAluOp, Fip114L2Air,
    Fip114L2Descriptor, Fip114L2Witness, Fip114Op, Fip114Program, L2_CAP_ROOTS, L2_DESC_MAGIC,
    L2_DESCRIPTOR_BYTES, L2_PROOF_MAGIC, L2_PROOF_MAGIC_V2, L2_STMT_MAGIC, L2_STMT_MAGIC_V2,
    MAX_L2_LOG_ROWS, MAX_L2_OPS, MAX_L2_PROOF_BYTES, MAX_L2_PUBLIC_BLOCKS, MAX_L2_REGS,
    MAX_L2_SPONGE_INPUTS, MAX_L2_VALS, MIN_L2_LOG_ROWS, caller_tag_auth_l2_program,
    compile_l2_program, compile_l2_program_for_protocol, compiled_caller_tag_auth_circuit,
    compute_l2_domain_context, decode_l2_descriptor, decode_l2_proof, decode_l2_proof_v2,
    decode_l2_statement_envelope, decode_l2_statement_envelope_v2, encode_l2_descriptor,
    encode_l2_proof, encode_l2_proof_v2, encode_l2_statement_envelope,
    encode_l2_statement_envelope_v2, l2_descriptor_verifier_id, l2_proof_weight,
    peek_l2_proof_weight, prove_fip114_l2, prove_fip114_l2_for_protocol, prove_fip114_l2_v2,
    prove_fip114_l2_v2_for_protocol, prove_koala_caller_tag_auth,
    prove_koala_caller_tag_auth_for_protocol, verify_fip114_l2_cold,
    verify_fip114_l2_cold_for_protocol, verify_fip114_l2_cold_v2,
    verify_fip114_l2_cold_v2_for_protocol, verify_koala_caller_tag_auth,
    verify_koala_caller_tag_auth_for_protocol,
};
pub use prover::{
    ChaCha12Rng, KOALA_LEAF_MAGIC, LEAF_COMMIT_POW_BITS, LEAF_LOG_BLOWUP, LEAF_NUM_QUERIES,
    LEAF_NUM_QUERIES_V16, LEAF_POW_BITS, LeafCfg, LeafProof, MAX_KOALA_LEAF_BYTES,
    STANDALONE_BATCH_POW_BITS, STANDALONE_OOD_POW_BITS, decode_koala_leaf_proof,
    encode_koala_leaf_proof, koala_leaf_preprocessed_vk, koala_leaf_verifier_id,
    koala_leaf_verifier_id_for_protocol, make_leaf_config, make_leaf_config_for_protocol,
    make_standalone_stark_config, make_standalone_stark_config_for_protocol,
    prove_koala_shielded_leaf, prove_koala_shielded_leaf_for_protocol, verify_koala_shielded_leaf,
    verify_koala_shielded_leaf_for_protocol,
};

/// `FIP-114` Level 1/2 host STARK verification entry point with automatic `(chain_id,
/// contract_address)` domain-context binding (`FTL2ST02` / `FTL2PF02`, `ZK-010`, Protocol V15+),
/// matching `fort-zk::koala::verify_host_stark_with_l2_and_context`.
///
/// Fails closed (returns `false`) on any invalid verifier ID, tampered proof, or tampered public
/// inputs — never stubs verification to `true`.
pub fn verify_host_stark_with_l2_and_context(
    verifier_id: &[u8; 32],
    proof: &[u8],
    public_inputs: &[u8],
    enable_l2: bool,
    chain_id: u64,
    contract_address: &[u8; 32],
    require_l2_v2: bool,
) -> bool {
    if enable_l2 && public_inputs.starts_with(L2_STMT_MAGIC_V2) {
        return verify_fip114_l2_cold_v2(
            verifier_id,
            proof,
            public_inputs,
            chain_id,
            contract_address,
        )
        .is_ok();
    }
    if enable_l2 && public_inputs.starts_with(L2_STMT_MAGIC) {
        if require_l2_v2 {
            return false;
        }
        return verify_fip114_l2_cold(verifier_id, proof, public_inputs).is_ok();
    }
    verify_host_stark_with_l2(verifier_id, proof, public_inputs, false)
}

/// `FIP-114` Level 1 & Level 2 host STARK verifier (`solid:crypto-pq/primitives::verify-stark`),
/// backward-compatible V8–V14 signature matching `fort-zk::koala::verify_host_stark_with_l2`.
pub fn verify_host_stark_with_l2(
    verifier_id: &[u8; 32],
    proof: &[u8],
    public_inputs: &[u8],
    enable_l2: bool,
) -> bool {
    if *verifier_id == koala_leaf_verifier_id() {
        let Ok(pub_in) = KoalaPublic::from_bytes(public_inputs) else {
            return false;
        };
        return verify_koala_shielded_leaf(proof, &pub_in).is_ok();
    }
    if enable_l2 && public_inputs.starts_with(L2_STMT_MAGIC) {
        return verify_fip114_l2_cold(verifier_id, proof, public_inputs).is_ok();
    }
    false
}
