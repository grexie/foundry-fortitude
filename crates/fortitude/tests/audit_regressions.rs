//! Focused regression tests for ALL v0.8.7 security, correctness, and consensus-fidelity audit
//! findings across:
//! - Adversarial Foundry report (`FOUNDRY-001` .. `FOUNDRY-011`)
//! - Astra 6 Ultra (`Astra FOUNDRY-001` .. `FOUNDRY-003`)
//! - Codex 6.3 Ultra (`Codex 6.3 FOUNDRY-001`)
//! - GrokBot (`Grok FOUNDRY-001` .. `FOUNDRY-003`)
//! - `grexie/forlica-template`

use foundry_fortitude::{
    MAINNET_RPC_URL,
    abi::{ParsedSignature, decode_returns, decode_value, encode_call, encode_value, fip4_selector},
    address::FortAddress,
    anvil::{
        ANVIL_PROTOCOL_VERSION, ANVIL_VERSION, FORT_BASE_UNITS_PER_FORT, FortAnvilConfig,
        MAX_DEPLOY_CODE_BYTES, anvil_banner_lines, anvil_status_json,
        build_fortitude_anvil_router,
    },
    cheatcodes::{FORT_VM_ADDRESS, MS_PER_BLOCK},
    compiler::{
        ForcSettings, MIN_FORC_VERSION, PROTECTED_TRUST_ENV_VARS, build_scrubbed_forc_command,
        collect_import_closure, compile_forlica_file, discover_forlica_sources,
        parse_import_specifiers, query_forc_version, resolve_forc_binary,
        resolve_forc_binary_with_snapshot, resolve_fort_binary, sha256_file,
        snapshot_trusted_env, validate_contract_name, validate_storage_mode,
        verify_compiler_sha256, verify_forc_version_output,
    },
    crypto::{
        KEM_ALG_ML_KEM_1024, NATIVE_FORT_ASSET_ID, SEALED_EK_HEADER_BYTES,
        SEALED_KEM_HEADER_CT_BYTES, SigAlg, compute_note_commitment,
        encapsulate_mlkem1024_deterministic, sha3_256, sign_deterministic_from_seed,
        verify_signature,
    },
    fmt::format_forlica_source,
    rpc::{
        DEFAULT_DEPLOY_INIT_FEE, FortDeployRequest, build_fort_call_args, build_fort_deploy_args,
        build_fort_scan_args, cast_send_fortitude, deploy_fortitude_contract,
        discover_spendable_leaf_index, extract_fort1_address, extract_tx_hash,
        fip100_min_call_fee, fip100_min_deploy_fee, fip100_required_deploy_note_balance,
        is_loopback_url, is_strict_fort1_address, parse_spendable_leaf_index, resolve_wallet_arg,
        validate_deploy_salt_hex, validate_rpc_url,
    },
    runner::{FortTestConfig, generate_fuzz_value, run_forlica_tests},
    template::scaffold_forlica_project,
    verify::{
        FortscanVerifyRequest, normalize_layout_for_fortscan, validate_fortscan_url,
        verify_contract_on_fortscan,
    },
    vm::{CallFrame, DEFAULT_TEST_FUEL, ExecOutcome, FortitudeVm, WorldState},
    zk::{
        CUSTODY_CONTEXT_DOMAIN_V2, CUSTODY_CONTEXT_DOMAIN_V3, CustodyNoteWitness,
        CustodyTransformWitness, CustodyUserOutputWitness, KOALA_TREE_DEPTH, KoalaOutputNote,
        KoalaSpendInput, KoalaWitness, LEAF_NUM_QUERIES, LEAF_NUM_QUERIES_V16,
        MAX_CUSTODY_TRANSFORM_PROOF_BYTES, MAX_KOALA_LEAF_BYTES, MAX_L2_PROOF_BYTES,
        compute_custody_transform_context_hash_v2_raw,
        compute_custody_transform_context_hash_v3_raw, custody_transform_verifier_id,
        derive_custody_transform_public, derive_koala_public, koala_leaf_verifier_id,
        koala_leaf_verifier_id_for_protocol,
        l2::{
            DigestSrc, Fip114L2Witness, Fip114Op, Fip114Program, MAX_L2_REGS, MAX_L2_VALS,
            prove_fip114_l2, prove_fip114_l2_v2, prove_fip114_l2_v2_for_protocol,
            verify_fip114_l2_cold_v2,
        },
        p2_sponge_v2, prove_custody_transform, prove_koala_shielded_leaf, validate_koala_witness,
        verify_host_stark_with_l2, verify_host_stark_with_l2_and_context,
        verify_koala_shielded_leaf,
    },
};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear as F;
use rand::{SeedableRng, rngs::StdRng};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};

fn compile_inline(
    dir: &Path,
    rel: &str,
    src: &str,
    contract: &str,
) -> foundry_fortitude::compiler::CompiledForlicaContract {
    let abs = dir.join(rel);
    if let Some(p) = abs.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(&abs, src).unwrap();
    let list =
        compile_forlica_file(dir, &abs, Path::new(rel), &ForcSettings::default(), Some(contract))
            .unwrap_or_else(|e| panic!("failed to compile {rel}:{contract}: {e}"));
    list.into_iter().next().expect("compiled contract")
}

/// Covers Adv FOUNDRY-001 & Grok FOUNDRY-001:
/// Untrusted `foundry.toml` compiler paths, project-local `forc`/`fort` binaries, and shell
/// injection via `compiler` setting must be rejected without ever executing them.
#[test]
fn foundry_001_and_grok_001_rejects_untrusted_and_project_local_binaries() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("pwned.marker");

    let evil = dir.path().join("evil_forc");
    fs::write(&evil, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
    let local_forc = dir.path().join("forc");
    fs::write(&local_forc, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
    let local_fort = dir.path().join("fort");
    fs::write(&local_fort, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&evil, &local_forc, &local_fort] {
            let mut perms = fs::metadata(p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(p, perms).unwrap();
        }
    }

    assert!(resolve_forc_binary(dir.path(), Some("./evil_forc")).is_err());
    assert!(resolve_forc_binary(dir.path(), Some("/bin/sh")).is_err());
    assert!(resolve_forc_binary(dir.path(), Some("./forc")).is_err());
    assert!(resolve_fort_binary(dir.path(), Some("./fort")).is_err());
    assert!(resolve_fort_binary(dir.path(), Some("/bin/sh")).is_err());
    assert!(!marker.exists(), "untrusted binary was executed!");
}

/// Covers Adv FOUNDRY-002 & Astra FOUNDRY-001:
/// Token-aware import parsing (comments, string literals, multi-import lines, multiline imports,
/// `.for`/`.sol` extension completion), fail-closed unresolved imports, strict project-root
/// containment, symlink escape rejection, and `.for`/`.sol` extension allowlist.
#[tokio::test]
async fn foundry_002_and_astra_001_import_closure_security_and_token_parity() {
    let outer = tempfile::tempdir().unwrap();
    let project = outer.path().join("project");
    fs::create_dir_all(project.join("src")).unwrap();

    // Secret outside project root.
    let secret = outer.path().join("secret.for");
    fs::write(&secret, "TOP_SECRET_OUTSIDE_ROOT").unwrap();
    let env_file = project.join("src/.env");
    fs::write(&env_file, "PRIVATE_KEY=0xdeadbeef").unwrap();

    // Valid dependencies (including extensionless `.for` completion and multiline/multi-import).
    fs::write(project.join("src/A.for"), "contract A {}").unwrap();
    fs::write(project.join("src/B.sol"), "contract B {}").unwrap();
    fs::write(project.join("src/C.for"), "contract C {}").unwrap();

    let good_src = r#"
// import "/etc/passwd";
/*
   import "../../../secret.for";
*/
import "./A"; import "./B.sol";
import {
    C
} from "./C";

contract Main {
    string constant FAKE = "import \"/etc/hosts\";";
}
"#;
    let specs = parse_import_specifiers(good_src);
    assert_eq!(specs, vec!["./A", "./B.sol", "./C"]);

    let main_path = project.join("src/Main.for");
    fs::write(&main_path, good_src).unwrap();
    let canon_project = fs::canonicalize(&project).unwrap();
    let closure = collect_import_closure(&main_path, &project, &[]).unwrap();
    let names: Vec<String> = closure
        .iter()
        .map(|p| {
            p.strip_prefix(&canon_project)
                .unwrap_or(p)
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    assert!(names.contains(&"src/Main.for".to_string()), "got {names:?}");
    assert!(names.contains(&"src/A.for".to_string()), "got {names:?}");
    assert!(names.contains(&"src/B.sol".to_string()), "got {names:?}");
    assert!(names.contains(&"src/C.for".to_string()), "got {names:?}");
    assert_eq!(closure.len(), 4);

    // 1. Absolute path import MUST fail.
    let abs_imp = project.join("src/AbsImport.for");
    fs::write(&abs_imp, format!("import \"{}\";\ncontract X {{}}", secret.display())).unwrap();
    assert!(collect_import_closure(&abs_imp, &project, &[]).is_err());

    // 2. Parent traversal import MUST fail.
    let trav_imp = project.join("src/TravImport.for");
    fs::write(&trav_imp, "import \"../../secret.for\";\ncontract X {}").unwrap();
    assert!(collect_import_closure(&trav_imp, &project, &[]).is_err());

    // 3. Non-.for/.sol extension inside project MUST fail.
    let env_imp = project.join("src/EnvImport.for");
    fs::write(&env_imp, "import \"./.env\";\ncontract X {}").unwrap();
    assert!(collect_import_closure(&env_imp, &project, &[]).is_err());

    // 4. Unresolved import MUST fail closed (Astra FOUNDRY-001).
    let missing_imp = project.join("src/MissingImport.for");
    fs::write(&missing_imp, "import \"./DoesNotExist.for\";\ncontract X {}").unwrap();
    assert!(collect_import_closure(&missing_imp, &project, &[]).is_err());

    // 5. Escaping symlink MUST fail.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&secret, project.join("src/Linked.for")).unwrap();
        let link_imp = project.join("src/LinkImport.for");
        fs::write(&link_imp, "import \"./Linked.for\";\ncontract X {}").unwrap();
        assert!(collect_import_closure(&link_imp, &project, &[]).is_err());

        // Fortscan verify must also reject escaping source path before any network/compile.
        let v_err = verify_contract_on_fortscan(FortscanVerifyRequest {
            project_root: project.clone(),
            address: FortAddress([0x55u8; 32]).to_bech32m(),
            source_path: PathBuf::from("src/Linked.for"),
            contract_name: Some("X".into()),
            rpc_url: None,
            chain_id: Some(4314),
            fortscan_url: Some("https://fortscan.fortitude.grexie.com".into()),
            api_key: None,
            storage: "slots".into(),
            compiler: None,
            compiler_sha256: None,
            expected_compiler_version: None,
            include_paths: Vec::new(),
            init_args_hex: None,
            deploy_height: None,
            deploy_tx: None,
            skip_onchain_check: true,
        })
        .await;
        assert!(v_err.is_err());
    }
}

/// Covers Adv FOUNDRY-003 & Grok FOUNDRY-003:
/// Real NIST FIPS 204 ML-DSA-65 / ML-DSA-87 & FIPS 205 SLH-DSA-SHAKE-128f verification,
/// real KoalaBear Poseidon2 hash/compress, real KoalaBear note commitment (rejecting SHA3-256 fakes),
/// and real Plonky3 FRI L2 STARK verification inside the live `FortitudeVm`.
#[tokio::test]
async fn foundry_003_and_grok_003_real_pq_crypto_poseidon2_note_commitment_and_stark_in_vm() {
    // 1. Direct real PQ signature checks + 1-bit flip rejection.
    let msg = b"fortitude-v0.8.7-pq-verification";
    let wrong_msg = b"fortitude-v0.8.7-wrong-message";

    let (pk65, mut sig65) =
        sign_deterministic_from_seed(SigAlg::MlDsa65, &[0x11u8; 32], msg).unwrap();
    assert!(verify_signature(SigAlg::MlDsa65, &pk65, msg, &sig65));
    assert!(!verify_signature(SigAlg::MlDsa65, &pk65, wrong_msg, &sig65));
    sig65[10] ^= 0x01;
    assert!(!verify_signature(SigAlg::MlDsa65, &pk65, msg, &sig65));
    sig65[10] ^= 0x01;

    let (pk87, mut sig87) =
        sign_deterministic_from_seed(SigAlg::MlDsa87, &[0x22u8; 32], msg).unwrap();
    assert!(verify_signature(SigAlg::MlDsa87, &pk87, msg, &sig87));
    sig87[10] ^= 0x01;
    assert!(!verify_signature(SigAlg::MlDsa87, &pk87, msg, &sig87));

    let (pk_slh, mut sig_slh) =
        sign_deterministic_from_seed(SigAlg::SlhDsaShake128f, &[0x33u8; 48], msg).unwrap();
    assert!(verify_signature(SigAlg::SlhDsaShake128f, &pk_slh, msg, &sig_slh));
    sig_slh[10] ^= 0x01;
    assert!(!verify_signature(SigAlg::SlhDsaShake128f, &pk_slh, msg, &sig_slh));

    // 2. Real KoalaBear note commitment vs SHA3-256 fake.
    let spk = [0x01u8; 32];
    let blind = [0x02u8; 32];
    let real_cm = compute_note_commitment(12345, &spk, &NATIVE_FORT_ASSET_ID, &blind);
    let mut fake_buf = Vec::new();
    fake_buf.extend_from_slice(&12345u128.to_le_bytes());
    fake_buf.extend_from_slice(&spk);
    fake_buf.extend_from_slice(&NATIVE_FORT_ASSET_ID);
    fake_buf.extend_from_slice(&blind);
    let sha3_fake = sha3_256(&fake_buf);
    assert_ne!(real_cm, sha3_fake, "note commitment must use KoalaBear Poseidon2, not SHA3-256");

    // 3. Real Plonky3 FRI L2 STARK proof generation + verification + tamper rejection.
    let prog = Fip114Program {
        name: "audit_l2".into(),
        log_rows: 8,
        num_public_blocks: 1,
        num_witness_digests: 0,
        num_merkle_paths: 0,
        ops: vec![Fip114Op::Poseidon2Sponge {
            dom: foundry_fortitude::zk::hash::DOM_SPEND_PK,
            inputs: vec![DigestSrc::Reg(0)],
            out_reg: None,
            bind_pub: Some(0),
            bind_pub_if_active: None,
        }],
    };
    let sk: [F; 8] = std::array::from_fn(|i| F::from_u32(100 + i as u32));
    let expected_pub =
        foundry_fortitude::zk::hash::p2_sponge(foundry_fortitude::zk::hash::DOM_SPEND_PK, &[sk]);
    let mut init_regs = [[F::ZERO; 8]; MAX_L2_REGS];
    init_regs[0] = sk;
    let witness = Fip114L2Witness {
        init_regs,
        digests: vec![],
        values: [0u128; MAX_L2_VALS],
        active_flag: true,
        merkle_paths: vec![],
    };
    let (proof_bytes, stmt_bytes, _desc_bytes, verifier_id) =
        prove_fip114_l2(&prog, &witness, &[expected_pub], [7u8; 32]).unwrap();
    assert!(verify_host_stark_with_l2(&verifier_id, &proof_bytes, &stmt_bytes, true));
    // Dummy/forged proof MUST fail.
    assert!(!verify_host_stark_with_l2(&verifier_id, &[0xAB; 64], &stmt_bytes, true));
    // Tampered statement MUST fail.
    let mut bad_stmt = stmt_bytes.clone();
    if let Some(b) = bad_stmt.last_mut() {
        *b ^= 0x01;
    }
    assert!(!verify_host_stark_with_l2(&verifier_id, &proof_bytes, &bad_stmt, true));

    // 4. Execute ML-DSA-65 + zk.verify INSIDE a real `forc`-compiled WASI P2 contract on `FortitudeVm`!
    let dir = tempfile::tempdir().unwrap();
    let crypto_src = r#"
pragma forlica ^0.8.4;

contract CryptoVerifier {
    function checkMlDsa65(bytes memory pk, bytes memory msgBytes, bytes memory sig) external view returns (bool) {
        return crypto.verifyMlDsa65(pk, msgBytes, sig);
    }

    function checkStark(bytes32 vid, bytes memory p0, bytes memory p1, bytes memory p2, bytes memory pubInputs) external view returns (bool) {
        return zk.verify(vid, abi.encodePacked(p0, p1, p2), pubInputs);
    }
}
"#;
    let contract = compile_inline(dir.path(), "src/CryptoVerifier.for", crypto_src, "CryptoVerifier");
    let vm = FortitudeVm::new().unwrap();
    let world = Arc::new(Mutex::new(WorldState::new()));
    let (addr, _, _) = vm
        .deploy_contract(
            world.clone(),
            [0xAAu8; 32],
            [0u8; 32],
            contract.component_wasm,
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();

    let sig_mldsa = ParsedSignature::parse("checkMlDsa65(bytes,bytes,bytes)(bool)").unwrap();
    let ok_payload = encode_call(
        &sig_mldsa,
        &[
            format!("0x{}", hex::encode(&pk65)),
            format!("0x{}", hex::encode(msg)),
            format!("0x{}", hex::encode(&sig65)),
        ],
    )
    .unwrap();
    let ok_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0xBBu8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            ok_payload,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match ok_res {
        ExecOutcome::Success { output, .. } => assert_eq!(output, vec![1]),
        other => panic!("expected ML-DSA-65 success, got {other:?}"),
    }

    // Flip 1 bit of signature -> VM MUST return false (`[0]`).
    let mut bad_sig65 = sig65.clone();
    bad_sig65[42] ^= 0x01;
    let bad_payload = encode_call(
        &sig_mldsa,
        &[
            format!("0x{}", hex::encode(&pk65)),
            format!("0x{}", hex::encode(msg)),
            format!("0x{}", hex::encode(&bad_sig65)),
        ],
    )
    .unwrap();
    let bad_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0xBBu8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            bad_payload,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match bad_res {
        ExecOutcome::Success { output, .. } => assert_eq!(output, vec![0]),
        other => panic!("expected ML-DSA-65 false return, got {other:?}"),
    }

    // STARK check via `zk.verify` inside VM: forged dummy proof MUST return false (`[0]`),
    // real v0.9.0 FTL2ST02 proof MUST return true (`[1]`), legacy FTL2ST01 MUST fail (`[0]`).
    let sig_stark = ParsedSignature::parse("checkStark(bytes32,bytes,bytes,bytes,bytes)(bool)").unwrap();
    let forged_stark = encode_call(
        &sig_stark,
        &[
            format!("0x{}", hex::encode(verifier_id)),
            format!("0x{}", hex::encode([0xFFu8; 32])),
            format!("0x{}", hex::encode([0xFFu8; 32])),
            format!("0x{}", hex::encode([0xFFu8; 32])),
            format!("0x{}", hex::encode(&stmt_bytes)),
        ],
    )
    .unwrap();
    let forged_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0xBBu8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            forged_stark,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match forged_res {
        ExecOutcome::Success { output, .. } => assert_eq!(output, vec![0]),
        other => panic!("expected forged stark to return false, got {other:?}"),
    }

    // Legacy FTL2ST01 inside FortitudeVm MUST fail closed (FOUNDRY-001: v2 required in verify-stark).
    let c1 = proof_bytes.len() / 3;
    let c2 = (proof_bytes.len() * 2) / 3;
    let legacy_stark = encode_call(
        &sig_stark,
        &[
            format!("0x{}", hex::encode(verifier_id)),
            format!("0x{}", hex::encode(&proof_bytes[..c1])),
            format!("0x{}", hex::encode(&proof_bytes[c1..c2])),
            format!("0x{}", hex::encode(&proof_bytes[c2..])),
            format!("0x{}", hex::encode(&stmt_bytes)),
        ],
    )
    .unwrap();
    let legacy_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0xBBu8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            legacy_stark,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match legacy_res {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(output, vec![0], "FOUNDRY-001: legacy FTL2ST01 must return false inside VM");
        }
        other => panic!("expected legacy v1 stark to return false, got {other:?}"),
    }

    // Real v0.9.0 FTL2ST02/FTL2PF02 proof bound to chain_id=4314 and `addr` MUST return true (`[1]`).
    let (proof_v2, stmt_v2, _desc_v2, verifier_id_v2) =
        prove_fip114_l2_v2(&prog, &witness, &[expected_pub], 4314, &addr.0, [7u8; 32]).unwrap();
    let v1_c = proof_v2.len() / 3;
    let v2_c = (proof_v2.len() * 2) / 3;
    let valid_stark = encode_call(
        &sig_stark,
        &[
            format!("0x{}", hex::encode(verifier_id_v2)),
            format!("0x{}", hex::encode(&proof_v2[..v1_c])),
            format!("0x{}", hex::encode(&proof_v2[v1_c..v2_c])),
            format!("0x{}", hex::encode(&proof_v2[v2_c..])),
            format!("0x{}", hex::encode(&stmt_v2)),
        ],
    )
    .unwrap();
    let valid_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0xBBu8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            valid_stark,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match valid_res {
        ExecOutcome::Success { output, .. } => assert_eq!(output, vec![1]),
        other => panic!("expected valid Plonky3 FTL2ST02 stark to return true, got {other:?}"),
    }
}

/// Covers Adv FOUNDRY-004:
/// Rejects path traversal and CLI flag injection in contract names, storage modes, RPC URLs, and salts.
#[test]
fn foundry_004_rejects_flag_and_path_traversal_injection() {
    assert!(validate_contract_name("Counter").is_ok());
    assert!(validate_contract_name("_Vault_V2").is_ok());
    assert!(validate_contract_name("../../escape").is_err());
    assert!(validate_contract_name("--wat").is_err());
    assert!(validate_contract_name("Foo.Bar").is_err());
    assert!(validate_contract_name("").is_err());

    assert_eq!(validate_storage_mode("slots").unwrap(), "slots");
    assert_eq!(validate_storage_mode("legacy").unwrap(), "legacy");
    assert!(validate_storage_mode("kv").is_err());
    assert!(validate_storage_mode("--wat").is_err());

    assert!(validate_rpc_url("--evil").is_err());
    assert!(validate_rpc_url("file:///etc/passwd").is_err());
    assert!(validate_deploy_salt_hex("--gas-limit=1").is_err());

    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src/C.for");
    fs::create_dir_all(src.parent().unwrap()).unwrap();
    fs::write(&src, "pragma forlica ^0.8.4; contract C {}").unwrap();
    assert!(
        compile_forlica_file(
            dir.path(),
            &src,
            Path::new("src/C.for"),
            &ForcSettings { storage: "--wat".into(), ..Default::default() },
            None
        )
        .is_err()
    );
    assert!(
        compile_forlica_file(
            dir.path(),
            &src,
            Path::new("src/C.for"),
            &ForcSettings::default(),
            Some("../../escape")
        )
        .is_err()
    );
}

/// Covers Adv FOUNDRY-005:
/// Contract address derivation matches `fort-vm`'s exact `b"fort:contract:v1:"` domain separator
/// and `(deployer, salt, code_hash)` argument ordering.
#[test]
fn foundry_005_contract_derivation_domain_separator_parity() {
    let deployer = [0x42u8; 32];
    let salt = [0x13u8; 32];
    let code_hash = [0x77u8; 32];
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"fort:contract:v1:");
    preimage.extend_from_slice(&deployer);
    preimage.extend_from_slice(&salt);
    preimage.extend_from_slice(&code_hash);
    let expected = sha3_256(&preimage);
    assert_eq!(FortAddress::derive_contract(&deployer, &salt, &code_hash).0, expected);
}

/// Covers Astra FOUNDRY-002:
/// `is_static` MUST reject `burn-custody` AND storage writes inside `static-call`, leaving
/// custody and storage state untouched.
#[tokio::test]
async fn astra_foundry_002_is_static_blocks_burn_custody_and_storage_writes() {
    let dir = tempfile::tempdir().unwrap();
    let vault_src = r#"
pragma forlica ^0.8.4;

contract Vault {
    uint256 public counter;

    function deposit() external returns (uint128) {
        return custody.accept();
    }

    function burnFunds(uint128 amount) external {
        custody.burn(amount);
    }

    function mutateCounter() external {
        counter += 1;
    }

    function getFreeBalance() external view returns (uint128) {
        (uint128 total, uint128 reserved, uint128 free) = custody.balances();
        return free;
    }
}
"#;
    let caller_src = r#"
pragma forlica ^0.8.4;

contract StaticProbe {
    function callStatic(tag32 target, bytes memory payload) external view returns (bool) {
        (bool ok, bytes memory _ret) = target.staticcall(payload);
        return ok;
    }
}
"#;

    let vault = compile_inline(dir.path(), "src/Vault.for", vault_src, "Vault");
    let probe = compile_inline(dir.path(), "src/StaticProbe.for", caller_src, "StaticProbe");

    let vm = FortitudeVm::new().unwrap();
    let world = Arc::new(Mutex::new(WorldState::new()));
    let (vault_addr, _, _) = vm
        .deploy_contract(
            world.clone(),
            [0x11u8; 32],
            [0u8; 32],
            vault.component_wasm,
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    let (probe_addr, _, _) = vm
        .deploy_contract(
            world.clone(),
            [0x11u8; 32],
            [1u8; 32],
            probe.component_wasm,
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();

    // Deposit 500 into Vault's Mode A custody.
    let dep_payload = fip4_selector("deposit()").to_vec();
    let dep_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: vault_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: Some(500),
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            dep_payload,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert!(matches!(dep_res, ExecOutcome::Success { .. }));
    assert_eq!(world.lock().unwrap().custody_states[&vault_addr.0].custody_balance, 500);

    // Attempt `burnFunds(100)` via `staticcall` -> MUST return false and preserve balance = 500!
    let burn_sig = ParsedSignature::parse("burnFunds(uint128)").unwrap();
    let burn_payload = encode_call(&burn_sig, &["100".to_string()]).unwrap();
    let static_sig = ParsedSignature::parse("callStatic(tag32,bytes)(bool)").unwrap();
    let probe_burn = encode_call(
        &static_sig,
        &[
            format!("0x{}", hex::encode(vault_addr.0)),
            format!("0x{}", hex::encode(&burn_payload)),
        ],
    )
    .unwrap();
    let res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: probe_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            probe_burn,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match res {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(output, vec![0], "staticcall into burn-custody MUST fail!");
        }
        other => panic!("expected staticcall to catch failure cleanly, got {other:?}"),
    }
    assert_eq!(
        world.lock().unwrap().custody_states[&vault_addr.0].custody_balance,
        500,
        "custody balance must be unchanged after rejected staticcall burn!"
    );
    assert_eq!(world.lock().unwrap().custody_burned, 0);

    // Attempt `mutateCounter()` via `staticcall` -> MUST fail too.
    let mut_payload = fip4_selector("mutateCounter()").to_vec();
    let probe_mut = encode_call(
        &static_sig,
        &[
            format!("0x{}", hex::encode(vault_addr.0)),
            format!("0x{}", hex::encode(&mut_payload)),
        ],
    )
    .unwrap();
    let res2 = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: probe_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            probe_mut,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match res2 {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(output, vec![0], "staticcall into storage write MUST fail!");
        }
        other => panic!("expected staticcall to return false, got {other:?}"),
    }

    // Normal non-static `burnFunds(100)` MUST succeed and leave 400 free (verifying balances tuple!).
    let normal_burn = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: vault_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            burn_payload,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert!(matches!(normal_burn, ExecOutcome::Success { .. }));
    assert_eq!(world.lock().unwrap().custody_states[&vault_addr.0].custody_balance, 400);
    assert_eq!(world.lock().unwrap().custody_burned, 100);

    let free_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: vault_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            fip4_selector("getFreeBalance()").to_vec(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match free_res {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(decode_returns(&["uint128".into()], &output).unwrap(), vec!["400"]);
        }
        other => panic!("expected getFreeBalance success, got {other:?}"),
    }
}

/// Covers Astra FOUNDRY-003:
/// Child `static-call` fuel MUST be debited from parent and cumulative exhaustion MUST trap with
/// OutOfFuel instead of letting static calls run for free.
#[tokio::test]
async fn astra_foundry_003_child_static_call_debits_parent_fuel_and_propagates_oof() {
    let dir = tempfile::tempdir().unwrap();
    let spinner_src = r#"
pragma forlica ^0.8.4;

contract Spinner {
    function spin(uint64 n) external pure returns (uint64) {
        uint64 acc = 0;
        for (uint64 i = 0; i < n; i++) {
            acc += i;
        }
        return acc;
    }
}
"#;
    let parent_src = r#"
pragma forlica ^0.8.4;

contract StaticFuelParent {
    function callSpinner(tag32 target, bytes memory payload, uint64 times) external view returns (uint64) {
        uint64 okCount = 0;
        for (uint64 i = 0; i < times; i++) {
            (bool ok, bytes memory _ret) = target.staticcall(payload);
            if (ok) {
                okCount += 1;
            }
        }
        return okCount;
    }
}
"#;
    let spinner = compile_inline(dir.path(), "src/Spinner.for", spinner_src, "Spinner");
    let parent =
        compile_inline(dir.path(), "src/StaticFuelParent.for", parent_src, "StaticFuelParent");

    let vm = FortitudeVm::new().unwrap();
    let world = Arc::new(Mutex::new(WorldState::new()));
    let (spin_addr, _, _) = vm
        .deploy_contract(
            world.clone(),
            [0x11u8; 32],
            [0u8; 32],
            spinner.component_wasm,
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    let (parent_addr, _, _) = vm
        .deploy_contract(
            world.clone(),
            [0x11u8; 32],
            [1u8; 32],
            parent.component_wasm,
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();

    let spin_sig = ParsedSignature::parse("spin(uint64)(uint64)").unwrap();
    let spin_payload = encode_call(&spin_sig, &["4000".into()]).unwrap();

    // Measure 1 direct spin fuel.
    let direct = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: spin_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            spin_payload.clone(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    let child_fuel = match direct {
        ExecOutcome::Success { fuel_used, .. } => fuel_used,
        other => panic!("expected direct spin success, got {other:?}"),
    };
    assert!(child_fuel > 1_000, "child spin should consume nontrivial fuel, got {child_fuel}");

    // Calling spinner 1 time via staticcall must debit >= child_fuel from parent.
    let call_sig = ParsedSignature::parse("callSpinner(tag32,bytes,uint64)(uint64)").unwrap();
    let once_payload = encode_call(
        &call_sig,
        &[
            format!("0x{}", hex::encode(spin_addr.0)),
            format!("0x{}", hex::encode(&spin_payload)),
            "1".into(),
        ],
    )
    .unwrap();
    let once_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: parent_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            once_payload,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    let parent_once_fuel = match once_res {
        ExecOutcome::Success { fuel_used, .. } => fuel_used,
        other => panic!("expected parent staticcall once success, got {other:?}"),
    };
    assert!(
        parent_once_fuel > child_fuel,
        "parent fuel ({parent_once_fuel}) must include child static-call fuel ({child_fuel})"
    );

    // Calling spinner 10 times under a budget of `child_fuel * 3` MUST run out of fuel and revert!
    let many_payload = encode_call(
        &call_sig,
        &[
            format!("0x{}", hex::encode(spin_addr.0)),
            format!("0x{}", hex::encode(&spin_payload)),
            "10".into(),
        ],
    )
    .unwrap();
    let tight_budget = child_fuel * 3;
    let oof_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: parent_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            many_payload,
            tight_budget,
        )
        .await
        .unwrap();
    match oof_res {
        ExecOutcome::Reverted { reason, .. } => {
            assert!(
                reason.to_ascii_lowercase().contains("fuel"),
                "expected out-of-fuel revert, got `{reason}`"
            );
        }
        ExecOutcome::Success { fuel_used, .. } => {
            panic!("10x child staticcall under 3x budget MUST revert OOF, succeeded with fuel_used={fuel_used}");
        }
    }
}

/// Covers Adv FOUNDRY-006:
/// - Reentrant `delegate-call` back into proxy executes Proxy bytecode (not Impl bytecode).
/// - Protocol V12 `0x00000000` init selector rejected on `call-contract`.
/// - `call-contract` with `value > 0` debits caller free custody and rolls back on callee revert.
/// - `startPrankWallet` derives distinct contract-scoped `caller_tag`s per contract, whereas
///   `startPrankCallerTag` rejects reusing the same raw tag across two different contracts.
#[tokio::test]
async fn foundry_006_reentrant_delegatecall_v12_init_guard_value_call_rollback_and_wallet_prank() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Reentrant delegatecall test.
    let proxy_src = r#"
pragma forlica ^0.8.4;

contract Proxy {
    uint256 public observed;

    function execDelegate(tag32 implAddr, bytes memory payload) external returns (bool) {
        (bool ok, bytes memory _ret) = implAddr.delegatecall(payload);
        return ok;
    }

    function ping() external pure returns (uint256) {
        return 777;
    }
}
"#;
    let impl_src = r#"
pragma forlica ^0.8.4;

interface IProxy {
    function ping() external pure returns (uint256);
}

contract Impl {
    uint256 public observed;

    function reenterProxy(tag32 proxyAddr) external {
        observed = IProxy(proxyAddr).ping();
    }

    function ping() external pure returns (uint256) {
        return 999;
    }
}
"#;
    let proxy_c = compile_inline(dir.path(), "src/Proxy.for", proxy_src, "Proxy");
    let impl_c = compile_inline(dir.path(), "src/Impl.for", impl_src, "Impl");
    let vm = FortitudeVm::new().unwrap();
    let world = Arc::new(Mutex::new(WorldState::new()));
    let (proxy_addr, _, _) = vm
        .deploy_contract(
            world.clone(),
            [0x11u8; 32],
            [0u8; 32],
            proxy_c.component_wasm,
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    let (impl_addr, _, _) = vm
        .deploy_contract(
            world.clone(),
            [0x11u8; 32],
            [1u8; 32],
            impl_c.component_wasm,
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();

    let reenter_sig = ParsedSignature::parse("reenterProxy(tag32)").unwrap();
    let inner = encode_call(&reenter_sig, &[format!("0x{}", hex::encode(proxy_addr.0))]).unwrap();
    let exec_sig = ParsedSignature::parse("execDelegate(tag32,bytes)(bool)").unwrap();
    let outer = encode_call(
        &exec_sig,
        &[
            format!("0x{}", hex::encode(impl_addr.0)),
            format!("0x{}", hex::encode(&inner)),
        ],
    )
    .unwrap();
    let res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: proxy_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            outer,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match res {
        ExecOutcome::Success { output, .. } => assert_eq!(output, vec![1]),
        other => panic!("reentrant delegatecall failed: {other:?}"),
    }
    let obs = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: proxy_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            fip4_selector("observed()").to_vec(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match obs {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(
                decode_returns(&["uint256".into()], &output).unwrap(),
                vec!["777"],
                "reentrant call back into proxy MUST execute proxy code (777), not impl code (999)!"
            );
        }
        other => panic!("observed() failed: {other:?}"),
    }

    // 2. Protocol V12 0x00000000 init guard + call{value} custody debit & revert rollback.
    let bank_src = r#"
pragma forlica ^0.8.4;

contract Bank {
    function deposit() external returns (uint128) {
        return custody.accept();
    }

    function sendValue(tag32 target, uint128 amt, bytes memory payload) external returns (bool) {
        (bool ok, bytes memory _ret) = target.call{value: amt}(payload);
        return ok;
    }

    function rawCall(tag32 target, bytes memory payload) external returns (bool) {
        (bool ok, bytes memory _ret) = target.call(payload);
        return ok;
    }
}
"#;
    let recv_src = r#"
pragma forlica ^0.8.4;

contract Receiver {
    function acceptOk() external returns (uint128) {
        return custody.accept();
    }

    function alwaysRevert() external {
        require(false, "nope");
    }
}
"#;
    let bank_c = compile_inline(dir.path(), "src/Bank.for", bank_src, "Bank");
    let recv_c = compile_inline(dir.path(), "src/Receiver.for", recv_src, "Receiver");
    let (bank_addr, _, _) = vm
        .deploy_contract(
            world.clone(),
            [0x11u8; 32],
            [2u8; 32],
            bank_c.component_wasm,
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    let (recv_addr, _, _) = vm
        .deploy_contract(
            world.clone(),
            [0x11u8; 32],
            [3u8; 32],
            recv_c.component_wasm,
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();

    // Deposit 100 into Bank.
    let _ = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: bank_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: Some(100),
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            fip4_selector("deposit()").to_vec(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert_eq!(world.lock().unwrap().custody_states[&bank_addr.0].custody_balance, 100);

    // Calling 0x00000000 init selector via call-contract MUST fail (Protocol V12).
    let raw_sig = ParsedSignature::parse("rawCall(tag32,bytes)(bool)").unwrap();
    let init_attack = encode_call(
        &raw_sig,
        &[format!("0x{}", hex::encode(recv_addr.0)), "0x00000000".into()],
    )
    .unwrap();
    let init_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: bank_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            init_attack,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match init_res {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(
                output,
                vec![0],
                "0x00000000 init selector must be rejected on call-contract"
            );
        }
        other => panic!("rawCall unexpected outcome: {other:?}"),
    }

    // Send 40 to reverting receiver -> caller free custody MUST roll back to 100!
    let send_sig = ParsedSignature::parse("sendValue(tag32,uint128,bytes)(bool)").unwrap();
    let revert_call = encode_call(
        &send_sig,
        &[
            format!("0x{}", hex::encode(recv_addr.0)),
            "40".into(),
            format!("0x{}", hex::encode(fip4_selector("alwaysRevert()"))),
        ],
    )
    .unwrap();
    let rev_out = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: bank_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            revert_call,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match rev_out {
        ExecOutcome::Success { output, .. } => assert_eq!(output, vec![0]),
        other => panic!("sendValue revert test unexpected: {other:?}"),
    }
    assert_eq!(
        world.lock().unwrap().custody_states[&bank_addr.0].custody_balance,
        100,
        "custody debit must roll back when callee reverts"
    );

    // Send 40 to accepting receiver -> Bank drops to 60, Receiver rises to 40!
    let ok_call = encode_call(
        &send_sig,
        &[
            format!("0x{}", hex::encode(recv_addr.0)),
            "40".into(),
            format!("0x{}", hex::encode(fip4_selector("acceptOk()"))),
        ],
    )
    .unwrap();
    let ok_out = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: bank_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            ok_call,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match ok_out {
        ExecOutcome::Success { output, .. } => assert_eq!(output, vec![1]),
        other => panic!("sendValue ok test unexpected: {other:?}"),
    }
    assert_eq!(world.lock().unwrap().custody_states[&bank_addr.0].custody_balance, 60);
    assert_eq!(world.lock().unwrap().custody_states[&recv_addr.0].custody_balance, 40);

    // 3. Multi-contract wallet prank vs raw callerTag cross-contract rejection.
    let prank_dir = tempfile::tempdir().unwrap();
    scaffold_forlica_project(prank_dir.path(), false).unwrap();
    let prank_test = r#"
pragma forlica ^0.9.0;

import "../lib/fort-std/src/Test.for";
import "../src/Counter.for";

interface ICounter {
    function increment() external;
    function lastCaller() external view returns (tag40);
}

contract WalletPrankTest is FortTest {
    ICounter internal c1;
    ICounter internal c2;
    address internal a1;
    address internal a2;

    function setUp() external {
        bytes memory initArgs = abi.encodePacked(uint256(1));
        a1 = vm.deployArtifact("Counter", initArgs);
        a2 = vm.deployArtifact("Counter", initArgs);
        c1 = ICounter(a1);
        c2 = ICounter(a2);
    }

    function testStartPrankWalletIsContractScoped() external {
        bytes32 seed = bytes32(0x7777777777777777777777777777777777777777777777777777777777777777);
        bytes40 t1 = vm.deriveCallerTag40(seed, a1);
        bytes40 t2 = vm.deriveCallerTag40(seed, a2);
        require(t1 != t2, "derived tags must differ per contract");

        vm.startPrankWallet(seed);
        c1.increment();
        c2.increment();
        vm.stopPrankWallet();

        assertEqTag40(c1.lastCaller(), t1);
        assertEqTag40(c2.lastCaller(), t2);
    }

    function testFailStartPrankCallerTagRejectsCrossContractReuse() external {
        bytes32 raw = bytes32(0x1111111111111111111111111111111111111111111111111111111111111111);
        vm.startPrankCallerTag(raw);
        c1.increment();
        // Calling a second distinct contract with the same raw caller tag MUST revert!
        c2.increment();
    }
}
"#;
    fs::write(prank_dir.path().join("test/WalletPrank.t.for"), prank_test).unwrap();
    let summary = run_forlica_tests(FortTestConfig {
        project_root: prank_dir.path().to_path_buf(),
        match_contract: Some("^WalletPrankTest$".into()),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(summary.failed, 0, "WalletPrankTest failed: {:?}", summary.results);
    assert_eq!(summary.passed, 2);
}

/// Covers Adv FOUNDRY-007 & Grok FOUNDRY-002:
/// - `FORT_WALLET` non-empty resolution (never collapses to `""`).
/// - `fort deploy` and `fort call` argv match exact `fort` CLI flags (`--leaf-index`, `--contract`,
///   `--payload-file`, `--storage`, `--chain-id`; no invalid `--to`/`--data`).
/// - Verified against real `fort deploy --help` / `fort call --help` when `fort` binary is available.
#[test]
fn foundry_007_and_grok_002_fort_cli_argv_and_wallet_resolution() {
    assert_eq!(resolve_wallet_arg(Some("deployer")).unwrap(), "deployer");
    assert!(resolve_wallet_arg(Some("   ")).is_err());

    let deploy_args = build_fort_deploy_args(
        "https://rpc.testnet-maranaia.fortitude.grexie.com",
        Path::new("/tmp/wallet.json"),
        Path::new("/tmp/Counter.wasm"),
        42,
        4314,
        "slots",
        true,
        Some(Path::new("/tmp/init_calldata.bin")),
        Some("0x1111111111111111111111111111111111111111111111111111111111111111"),
        Some(5_000_000),
        Some(50_000_000),
        None,
    )
    .unwrap();
    assert!(deploy_args.contains(&"--leaf-index".to_string()));
    assert!(deploy_args.contains(&"42".to_string()));
    assert!(deploy_args.contains(&"--storage".to_string()));
    assert!(deploy_args.contains(&"--chain-id".to_string()));
    assert!(deploy_args.contains(&"--creator-init".to_string()));
    assert!(deploy_args.contains(&"--init-calldata-file".to_string()));
    assert!(!deploy_args.contains(&"--init-calldata".to_string()));

    let call_args = build_fort_call_args(
        "https://rpc.testnet-maranaia.fortitude.grexie.com",
        Path::new("/tmp/wallet.json"),
        &FortAddress([0x33u8; 32]).to_bech32m(),
        7,
        Path::new("/tmp/payload.bin"),
        0,
        true,
        None,
        Some(2_000_000),
        Some(4314),
    )
    .unwrap();
    assert!(call_args.contains(&"--contract".to_string()));
    assert!(call_args.contains(&"--leaf-index".to_string()));
    assert!(call_args.contains(&"--payload-file".to_string()));
    assert!(call_args.contains(&"--scoped".to_string()));
    assert!(!call_args.contains(&"--to".to_string()));
    assert!(!call_args.contains(&"--data".to_string()));
    assert!(!call_args.contains(&"--payload-hex".to_string()));

    let fort_bin = std::env::var_os("FORTITUDE_FORT")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("FORTITUDE_FORC")
                .map(PathBuf::from)
                .and_then(|p| p.parent().map(|d| d.join("fort")))
        })
        .filter(|p| p.is_file());
    if let Some(fort) = fort_bin {
        let deploy_help = String::from_utf8_lossy(
            &Command::new(&fort).args(["deploy", "--help"]).output().unwrap().stdout,
        )
        .to_string();
        for flag in [
            "--wallet",
            "--contract",
            "--leaf-index",
            "--rpc",
            "--chain-id",
            "--storage",
            "--creator-init",
            "--init-calldata",
            "--deploy-salt",
            "--gas-limit",
            "--fee",
        ] {
            assert!(deploy_help.contains(flag), "`fort deploy --help` missing `{flag}`");
        }
        let call_help = String::from_utf8_lossy(
            &Command::new(&fort).args(["call", "--help"]).output().unwrap().stdout,
        )
        .to_string();
        for flag in [
            "--wallet",
            "--contract",
            "--leaf-index",
            "--rpc",
            "--chain-id",
            "--payload-file",
            "--scoped",
            "--gas-limit",
        ] {
            assert!(call_help.contains(flag), "`fort call --help` missing `{flag}`");
        }
    }
}

/// Covers Adv FOUNDRY-008 + v0.9.4 `tag40`/`bytes40`/`address`:
/// Strict `tag40`/`tag32` (rejects raw `fort1...` and 20-byte EVM hex), canonical `address`
/// (`fort1...`), strict `bool`, exact `bytesN`, trailing bytes rejection, and recursive FIP-4
/// array/tuple canonicalization & encoding.
#[test]
fn foundry_008_strict_tag32_bool_bytesn_trailing_bytes_and_array_abi() {
    let bech = FortAddress([0xABu8; 32]).to_bech32m();
    let mut out = Vec::new();
    assert!(encode_value("tag32", &bech, false, &mut out).is_err());
    assert!(encode_value("tag40", &bech, false, &mut out).is_err());
    assert!(encode_value("bytes40", &bech, false, &mut out).is_err());
    assert!(
        encode_value("tag32", "0x1111111111111111111111111111111111111111", false, &mut out)
            .is_err()
    );
    assert!(
        encode_value("address", "0x1111111111111111111111111111111111111111", false, &mut out)
            .is_err()
    );

    let mut cursor = 0usize;
    assert!(decode_value("bool", &[2u8], &mut cursor).is_err());
    assert!(encode_value("bytes4", "0x1234", false, &mut out).is_err());
    assert!(decode_returns(&["uint64".into()], &[1, 0, 0, 0, 0, 0, 0, 0, 0xff]).is_err());

    let sig = ParsedSignature::parse("batch(uint64[],address[])").unwrap();
    assert_eq!(sig.canonical_forlica_signature(), "batch(u64[],address[])");
    let addr_bech = FortAddress([0x55u8; 32]).to_bech32m();
    let payload = encode_call(&sig, &["[1,2,3]".into(), format!("[{addr_bech}]")]).unwrap();
    assert_eq!(
        decode_returns(&["uint64[]".into(), "address[]".into()], &payload[4..]).unwrap(),
        vec!["[1, 2, 3]", &format!("[{addr_bech}]")]
    );
}

/// Covers Adv FOUNDRY-009:
/// `forc` binary SHA-256 pinning, adapter `effectiveSettings.compilerSha256` & collision-free
/// `unit.id`s (`src/a/b.for` vs `src/a_b.for`), and fail-closed `forc --version` parsing.
#[test]
fn foundry_009_compiler_sha256_pin_adapter_cache_invalidation_and_strict_version() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src/a")).unwrap();
    fs::write(dir.path().join("src/a/b.for"), "pragma forlica ^0.8.4; contract A {}").unwrap();
    fs::write(dir.path().join("src/a_b.for"), "pragma forlica ^0.8.4; contract B {}").unwrap();

    // 1. Verify `compiler_sha256` pin passes for real `forc` and fails on mismatch.
    let forc = resolve_forc_binary(dir.path(), None).expect("forc available");
    let real_sha = sha256_file(&forc).unwrap();
    assert_eq!(verify_compiler_sha256(&forc, Some(&real_sha)).unwrap(), real_sha);
    assert!(verify_compiler_sha256(&forc, Some(&"0".repeat(64))).is_err());

    // 2. Verify `query_forc_version` fails closed on invalid output (no silent "0.8.4" fallback).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fake_ver = dir.path().join("bad_ver");
        fs::write(&fake_ver, "#!/bin/sh\necho 'not-a-semver-output'\n").unwrap();
        let mut perms = fs::metadata(&fake_ver).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&fake_ver, perms).unwrap();
        assert!(query_forc_version(&fake_ver).is_err());
    }

    // 3. Adapter `discover` emits distinct `unit.id`s for `src/a/b.for` vs `src/a_b.for` AND includes `compilerSha256`.
    let adapter = env!("CARGO_BIN_EXE_forlica-foundry-adapter");
    let mut cmd = Command::new(adapter);
    cmd.current_dir(dir.path())
        .env_clear()
        .env("FORTITUDE_FORC", &forc)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut rpc = |id: u64, method: &str, params: Value| -> Value {
        writeln!(stdin, "{}", json!({ "id": id, "method": method, "params": params })).unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        let resp: Value = serde_json::from_str(&line).unwrap();
        assert!(resp.get("error").is_none(), "adapter error: {resp}");
        resp["result"].clone()
    };

    rpc(1, "initialize", json!({"protocols": ["1.0"], "target": "wasm32-wasip2"}));
    let disc = rpc(
        2,
        "discover",
        json!({
            "roots": [dir.path().join("src")],
            "settings": { "compiler": "forc", "target": "wasm32-wasip2", "storage": "slots" },
            "selected_paths": [],
        }),
    );
    let units = disc["units"].as_array().unwrap();
    assert_eq!(units.len(), 2);
    let id0 = units[0]["id"].as_str().unwrap();
    let id1 = units[1]["id"].as_str().unwrap();
    assert_ne!(id0, id1, "src/a/b.for and src/a_b.for must not collide on unit.id");
    assert_eq!(units[0]["effectiveSettings"]["compilerSha256"].as_str().unwrap(), real_sha);

    drop(stdin);
    assert!(child.wait().unwrap().success());
}

/// Covers Adv FOUNDRY-010 & Codex 6.3 FOUNDRY-001:
/// - `MAINNET_RPC_URL == "https://rpc.mainnet.fortitude.grexie.com"`.
/// - Fortscan rejects plaintext HTTP for non-loopback hosts.
/// - Local Anvil `/status` and `anvil_nodeInfo` explicitly disclose `simulation: true`,
///   `consensus_mode: "local_simulation"`, `finality_verified: false`.
/// - Local Anvil credits dev accounts with `balance * 10^18` base units.
/// - Local Anvil `/deploy` enforces `MAX_DEPLOY_CODE_BYTES = 131_072` (128 KiB on Protocol V18).
#[tokio::test]
async fn foundry_010_and_codex_6_3_001_anvil_simulation_disclosure_1e18_scaling_code_cap_and_https()
{
    assert_eq!(MAINNET_RPC_URL, "https://rpc.mainnet.fortitude.grexie.com");
    assert_eq!(FORT_BASE_UNITS_PER_FORT, 1_000_000_000_000_000_000u128);
    assert_eq!(MAX_DEPLOY_CODE_BYTES, 131_072);

    assert!(validate_fortscan_url("http://evil.example/api").is_err());
    assert!(validate_fortscan_url("https://fortscan.fortitude.grexie.com").is_ok());
    assert!(validate_fortscan_url("http://127.0.0.1:8080").is_ok());

    // Bind local Fortitude Anvil router on an ephemeral localhost port.
    let cfg = FortAnvilConfig {
        port: 0,
        accounts: 2,
        balance: 10_000,
        ..Default::default()
    };
    let (router, world, dev_accounts) = build_fortitude_anvil_router(&cfg).unwrap();

    // 3. Dev account balance uses 10^18 base units per FORT (Adv FOUNDRY-010).
    let dev_balance = world.lock().unwrap().cheatcodes.shielded_balances[&dev_accounts[0].0];
    assert_eq!(dev_balance, 10_000u128 * FORT_BASE_UNITS_PER_FORT);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let base = format!("http://{local_addr}");
    let client = reqwest::Client::new();

    // 1. GET /status exposes simulation disclosure cleanly (Codex 6.3 FOUNDRY-001).
    let status: Value =
        client.get(format!("{base}/status")).send().await.unwrap().json().await.unwrap();
    assert_eq!(status["simulation"], json!(true));
    assert_eq!(status["consensus_mode"], json!("local_simulation"));
    assert_eq!(status["finality_verified"], json!(false));
    assert!(status["simulation_notice"].as_str().unwrap().contains("simulates"));

    // 2. JSON-RPC anvil_nodeInfo exposes simulation disclosure too.
    let rpc_info: Value = client
        .post(&base)
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "anvil_nodeInfo", "params": []}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rpc_info["result"]["simulation"], json!(true));
    assert_eq!(rpc_info["result"]["consensusMode"], json!("local_simulation"));
    assert_eq!(rpc_info["result"]["finalityVerified"], json!(false));

    // 4. Oversized WASM (> 131_072 bytes on Protocol V18) rejected on /deploy (Adv FOUNDRY-010).
    let oversized = vec![0u8; MAX_DEPLOY_CODE_BYTES + 1];
    let deploy_resp = client
        .post(format!("{base}/deploy"))
        .json(&json!({ "wasm_hex": format!("0x{}", hex::encode(oversized)) }))
        .send()
        .await
        .unwrap();
    assert_eq!(deploy_resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let err_json: Value = deploy_resp.json().await.unwrap();
    assert!(
        err_json["error"].as_str().unwrap().contains("131072"),
        "expected 131072 byte cap message, got {err_json}"
    );

    server.abort();
}

/// Covers Adv FOUNDRY-011:
/// - `invariant*` functions actually execute and fail when broken (never silently skipped).
/// - `--match-test` uses real regex (`^testIncrement$` matches exactly 1 test).
/// - `generate_fuzz_value` covers > u128::MAX `uint256`, all signed widths, `bytesN`, `bytes`, `string`, arrays.
/// - `format_forlica_source` scans braces following `*/` on the same line.
/// - Canonical 32-byte `FORT_VM_ADDRESS` (`SHA3-256("fort:foundry:vm:v1:")`) and `MS_PER_BLOCK == 300`.
/// - `grexie/forlica-template` passes all tests cleanly!
#[tokio::test]
async fn foundry_011_invariants_regex_filters_full_fuzzing_formatter_and_forlica_template() {
    assert_eq!(MS_PER_BLOCK, 300);
    assert_eq!(FORT_VM_ADDRESS, sha3_256(b"fort:foundry:vm:v1:"));

    // 1. Formatter block-comment closing line with brace.
    let fmt_out =
        format_forlica_source("contract C {\n/* c\n*/ function f() {\nuint256 x = 1;\n}\n}\n", 4);
    assert!(fmt_out.contains("        uint256 x = 1;\n    }\n"));

    // 2. Full 256-bit uint256 fuzz coverage.
    let mut rng = StdRng::seed_from_u64(12345);
    let mut hit_high = false;
    for i in 0..16 {
        let v = generate_fuzz_value("uint256", i, &mut rng);
        let mut buf = Vec::new();
        encode_value("uint256", &v, false, &mut buf).unwrap();
        if buf[16..].iter().any(|&b| b != 0) {
            hit_high = true;
        }
    }
    assert!(hit_high);

    // 3. `invariant*` execution: passing invariant passes, failing invariant FAILS!
    let dir = tempfile::tempdir().unwrap();
    scaffold_forlica_project(dir.path(), false).unwrap();
    let inv_test = r#"
pragma forlica ^0.8.4;

import "../lib/fort-std/src/Test.for";

contract InvariantSuiteTest is FortTest {
    uint256 public total;

    function setUp() external {
        total = 10;
    }

    function addPositive(uint32 delta) external {
        total += uint256(delta);
    }

    function invariantTotalAtLeastTen() external view {
        require(total >= 10, "total dropped below 10");
    }

    function invariantBroken() external view {
        require(total == 999999, "broken invariant must fail");
    }
}
"#;
    fs::write(dir.path().join("test/InvariantSuite.t.for"), inv_test).unwrap();

    let inv_summary = run_forlica_tests(FortTestConfig {
        project_root: dir.path().to_path_buf(),
        match_contract: Some("^InvariantSuiteTest$".into()),
        fuzz_runs: 4,
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(
        inv_summary.passed, 1,
        "invariantTotalAtLeastTen should pass: {:?}",
        inv_summary.results
    );
    assert_eq!(
        inv_summary.failed, 1,
        "invariantBroken MUST execute and fail: {:?}",
        inv_summary.results
    );

    // 4. Exact regex `--match-test '^testIncrement$'` matches exactly 1 test.
    let regex_summary = run_forlica_tests(FortTestConfig {
        project_root: dir.path().to_path_buf(),
        match_test: Some("^testIncrement$".into()),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(regex_summary.passed, 1);
    assert_eq!(regex_summary.failed, 0);
    assert_eq!(regex_summary.results[0].name, "testIncrement");

    // 5. Verify `/Users/tim/src/grexie/forlica-template` passes cleanly if present on disk.
    let template_repo = Path::new("/Users/tim/src/grexie/forlica-template");
    if template_repo.join("test/Counter.t.for").is_file() {
        let tpl_summary = run_forlica_tests(FortTestConfig {
            project_root: template_repo.to_path_buf(),
            fuzz_runs: 8,
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(tpl_summary.failed, 0, "forlica-template failures: {:?}", tpl_summary.results);
        assert_eq!(tpl_summary.passed, 8, "expected all 8 tests in forlica-template to pass");
    }
}

/// Covers Re-Audit Pass 1 Defect #1 [P0 RELEASE BLOCKER]:
/// Full `fort-zk v0.8.7` parity (`ZK-002`, `ZK-005`, `ZK-007`, `ZK-009`, `ZK-010`, `MONETARY-005`):
/// - Golden `koala_leaf_verifier_id()` == `7924d1dd9c557ba286e8f7e4ad155d9b2ccba19a9e8dc1d798b2f42b83d162af`.
/// - `MAX_KOALA_LEAF_BYTES`, `MAX_L2_PROOF_BYTES`, `MAX_CUSTODY_TRANSFORM_PROOF_BYTES`, and v2 domains.
/// - `MONETARY-005`: duplicate output commitments `out_cm0 == out_cm1` rejected by `validate_koala_witness` & `verify_koala_shielded_leaf`.
/// - `ZK-007`: `p2_sponge_v2` rejects trailing-zero block extensions and empty-vs-zero collisions.
/// - `ZK-009`: `Fip114Program::validate()` rejects `AssertNeq(Val, Const(>= 2^26))` tautologies.
/// - `ZK-010`: `FTL2ST02`/`FTL2PF02` verified inside `FortitudeVm` `zk.verify` for matching `(chain_id, contract_address)`
///   and rejected on cross-contract or cross-chain replay!
#[tokio::test]
async fn reaudit_defect_1_fort_zk_v087_leaf_vid_duplicate_out_cm_and_ftl2st02_vm_replay_rejection()
{
    // 1. Exact golden V16 Maranaia leaf verifier ID & Protocol V17 (`q = 54`) separation (`FOUNDRY-001`).
    assert_eq!(LEAF_NUM_QUERIES_V16, 52);
    assert_eq!(LEAF_NUM_QUERIES, 54);
    assert_eq!(
        hex::encode(koala_leaf_verifier_id_for_protocol(16)),
        "4e1c8d81a1e2bca57c292b146f56ec4e57e3454b49bf7832f3e13890057aa728"
    );
    assert_eq!(koala_leaf_verifier_id(), koala_leaf_verifier_id_for_protocol(17));
    assert_ne!(
        koala_leaf_verifier_id_for_protocol(17),
        koala_leaf_verifier_id_for_protocol(16)
    );
    assert_eq!(MAX_KOALA_LEAF_BYTES, 262_144);
    assert_eq!(MAX_L2_PROOF_BYTES, 256 * 1024);
    assert_eq!(MAX_CUSTODY_TRANSFORM_PROOF_BYTES, 262_144);
    assert_eq!(CUSTODY_CONTEXT_DOMAIN_V2, b"fort:fip115:modeb:ctx:v2:");
    assert_eq!(CUSTODY_CONTEXT_DOMAIN_V3, b"fort:fip115:modeb:ctx:v3:");
    assert_ne!(custody_transform_verifier_id(), [0u8; 32]);

    // 2. ZK-007: length-framed `p2_sponge_v2` blocks zero-extension collisions.
    let blk: [F; 8] = std::array::from_fn(|i| F::from_u32(i as u32 + 11));
    let zero_blk = [F::ZERO; 8];
    assert_ne!(
        p2_sponge_v2(foundry_fortitude::zk::DOM_BYTES_HASH, &[blk]),
        p2_sponge_v2(foundry_fortitude::zk::DOM_BYTES_HASH, &[blk, zero_blk])
    );
    assert_ne!(
        p2_sponge_v2(foundry_fortitude::zk::DOM_BYTES_HASH, &[]),
        p2_sponge_v2(foundry_fortitude::zk::DOM_BYTES_HASH, &[zero_blk])
    );

    // 3. ZK-009: AssertNeq tautology (`Val` vs `Const(>= 2^26)`) MUST be rejected at validation.
    let bad_prog = Fip114Program {
        name: "zk009_tautology".into(),
        log_rows: 8,
        num_public_blocks: 1,
        num_witness_digests: 0,
        num_merkle_paths: 0,
        ops: vec![Fip114Op::AssertNeq {
            lhs: DigestSrc::Val(0),
            rhs: DigestSrc::Const(1u32 << 26),
        }],
    };
    assert!(bad_prog.validate().is_err(), "ZK-009 AssertNeq tautology must fail validation");

    // 4. MONETARY-005: `out_cm0 == out_cm1` MUST be rejected in both witness validation & proof verification.
    let sample = |seed: u32| -> [F; 8] { std::array::from_fn(|i| F::from_u32(seed * 97 + i as u32 + 1)) };
    let mut sibs0 = [(false, [F::ZERO; 8]); KOALA_TREE_DEPTH];
    let mut sibs1 = [(false, [F::ZERO; 8]); KOALA_TREE_DEPTH];
    for i in 0..KOALA_TREE_DEPTH {
        sibs0[i] = (i % 2 == 1, sample(100 + i as u32));
        sibs1[i] = (i % 2 == 0, sample(200 + i as u32));
    }
    let w = KoalaWitness {
        spend_key: sample(1),
        inputs: [
            KoalaSpendInput {
                active: true,
                value: 5_000,
                tweak: sample(2),
                blinding: sample(3),
                merkle_siblings: sibs0,
            },
            KoalaSpendInput {
                active: false,
                value: 0,
                tweak: sample(4),
                blinding: sample(5),
                merkle_siblings: sibs1,
            },
        ],
        outputs: [
            KoalaOutputNote { owner_pk: sample(6), value: 2_000, blinding: sample(7) },
            KoalaOutputNote { owner_pk: sample(8), value: 2_900, blinding: sample(9) },
        ],
        fee: 100,
        attached_value: 0,
        attached_blinding: sample(10),
        tag_salt: sample(11),
    };
    let pub_ok = derive_koala_public(&w, [F::ZERO; 8], [F::ZERO; 8], None, sample(99));
    let leaf_proof = prove_koala_shielded_leaf(&w, &pub_ok, [0x42u8; 32]).unwrap();
    verify_koala_shielded_leaf(&leaf_proof, &pub_ok).unwrap();

    let mut dup_out_pub = pub_ok.clone();
    dup_out_pub.out_cm1 = dup_out_pub.out_cm0;
    assert!(validate_koala_witness(&w, &dup_out_pub).is_err());
    assert!(verify_koala_shielded_leaf(&leaf_proof, &dup_out_pub).is_err());

    // 5. ZK-010: `FTL2ST02`/`FTL2PF02` cross-contract & cross-chain replay rejection INSIDE `FortitudeVm`!
    let prog = Fip114Program {
        name: "zk010_vm_v2".into(),
        log_rows: 8,
        num_public_blocks: 1,
        num_witness_digests: 0,
        num_merkle_paths: 0,
        ops: vec![Fip114Op::Poseidon2Sponge {
            dom: foundry_fortitude::zk::hash::DOM_SPEND_PK,
            inputs: vec![DigestSrc::Reg(0)],
            out_reg: None,
            bind_pub: Some(0),
            bind_pub_if_active: None,
        }],
    };
    let sk: [F; 8] = std::array::from_fn(|i| F::from_u32(77 + i as u32));
    let spk = foundry_fortitude::zk::hash::p2_sponge(foundry_fortitude::zk::hash::DOM_SPEND_PK, &[sk]);
    let mut init_regs = [[F::ZERO; 8]; MAX_L2_REGS];
    init_regs[0] = sk;
    let l2_witness = Fip114L2Witness {
        init_regs,
        digests: vec![],
        values: [0u128; MAX_L2_VALS],
        active_flag: false,
        merkle_paths: vec![],
    };

    let dir = tempfile::tempdir().unwrap();
    let verifier_src = r#"
pragma forlica ^0.8.4;

contract L2V2Verifier {
    function check(bytes32 vid, bytes memory p0, bytes memory p1, bytes memory p2, bytes memory stmt) external view returns (bool) {
        return zk.verify(vid, abi.encodePacked(p0, p1, p2), stmt);
    }
}
"#;
    let compiled = compile_inline(dir.path(), "src/L2V2Verifier.for", verifier_src, "L2V2Verifier");
    let vm = FortitudeVm::new().unwrap();
    let world = Arc::new(Mutex::new(WorldState::new()));
    let chain_id = world.lock().unwrap().chain_id;

    let (c1_addr, _, _) = vm
        .deploy_contract(
            world.clone(),
            [0x11u8; 32],
            [0u8; 32],
            compiled.component_wasm.clone(),
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    let (c2_addr, _, _) = vm
        .deploy_contract(
            world.clone(),
            [0x11u8; 32],
            [1u8; 32],
            compiled.component_wasm,
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();

    // Generate FTL2PF02/FTL2ST02 proof bound specifically to (chain_id, c1_addr).
    let (proof_v2, stmt_v2, _desc_v2, vid_v2) =
        prove_fip114_l2_v2(&prog, &l2_witness, &[spk], chain_id, &c1_addr.0, [0x55u8; 32]).unwrap();
    assert!(verify_host_stark_with_l2_and_context(
        &vid_v2, &proof_v2, &stmt_v2, true, chain_id, &c1_addr.0, true
    ));

    let check_sig = ParsedSignature::parse("check(bytes32,bytes,bytes,bytes,bytes)(bool)").unwrap();
    let t1 = proof_v2.len() / 3;
    let t2 = (proof_v2.len() * 2) / 3;
    let payload = encode_call(
        &check_sig,
        &[
            format!("0x{}", hex::encode(vid_v2)),
            format!("0x{}", hex::encode(&proof_v2[..t1])),
            format!("0x{}", hex::encode(&proof_v2[t1..t2])),
            format!("0x{}", hex::encode(&proof_v2[t2..])),
            format!("0x{}", hex::encode(&stmt_v2)),
        ],
    )
    .unwrap();

    // Calling c1 on matching chain_id -> MUST return true (`[1]`)!
    let r_ok = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: c1_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            payload.clone(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match r_ok {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(output, vec![1], "FTL2ST02 proof must verify on bound contract & chain");
        }
        other => panic!("expected c1 FTL2ST02 success, got {other:?}"),
    }

    // Replaying exact same proof on c2 -> MUST return false (`[0]`)!
    let r_cross_contract = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: c2_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            payload.clone(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match r_cross_contract {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(output, vec![0], "FTL2ST02 cross-contract replay MUST be rejected!");
        }
        other => panic!("expected c2 replay rejection, got {other:?}"),
    }

    // Replaying exact same proof on c1 after changing chain_id -> MUST return false (`[0]`)!
    world.lock().unwrap().chain_id = chain_id + 1;
    let r_cross_chain = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: c1_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            payload,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match r_cross_chain {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(output, vec![0], "FTL2ST02 cross-chain replay MUST be rejected!");
        }
        other => panic!("expected cross-chain replay rejection, got {other:?}"),
    }
}

/// Covers Re-Audit Pass 1 Defect #3 [P1 VM Parity]:
/// 1. Double `accept-custody` across `delegate-call` is blocked (and rolled back if delegate reverts).
/// 2. `call-contract` with `value > 0` reverts & restores custody when callee succeeds WITHOUT
///    calling `accept-custody()`; `forward-custody-note` reverts & restores note when callee does
///    not consume the forwarded `CustodyNote`.
/// 3. Consumed one-shot cheatcodes (`prankCallerTag`, `attachShieldedValue`) NEVER resurrect when
///    a child call reverts under `vm.expectRevert()`.
#[tokio::test]
async fn reaudit_defect_3_vm_parity_delegate_double_accept_unaccepted_value_note_and_cheatcode_rollback()
{
    let dir = tempfile::tempdir().unwrap();

    // 1. Shared attachment consumption across delegate-call (blocks double accept-custody!).
    let proxy_src = r#"
pragma forlica ^0.8.4;

contract DoubleAcceptProxy {
    function doubleAccept(tag32 implAddr, bytes memory acceptPayload) external returns (bool) {
        (bool ok, bytes memory _ret) = implAddr.delegatecall(acceptPayload);
        require(ok, "delegate accept failed");
        // Second accept in parent frame MUST fail because impl already accepted via shared attachment!
        custody.accept();
        return true;
    }

    function acceptAfterRevertedDelegate(tag32 implAddr, bytes memory revertPayload) external returns (uint128) {
        (bool ok, bytes memory _ret) = implAddr.delegatecall(revertPayload);
        require(!ok, "expected delegate to revert");
        // Since delegate reverted, attachment savepoint rolled back -> parent CAN now accept!
        return custody.accept();
    }
}
"#;
    let impl_src = r#"
pragma forlica ^0.8.4;

contract AcceptImpl {
    function doAccept() external returns (uint128) {
        return custody.accept();
    }

    function acceptThenRevert() external {
        custody.accept();
        require(false, "abort after accept");
    }
}
"#;
    let proxy_c = compile_inline(dir.path(), "src/DoubleAcceptProxy.for", proxy_src, "DoubleAcceptProxy");
    let impl_c = compile_inline(dir.path(), "src/AcceptImpl.for", impl_src, "AcceptImpl");
    let vm = FortitudeVm::new().unwrap();
    let world = Arc::new(Mutex::new(WorldState::new()));
    let (proxy_addr, _, _) = vm
        .deploy_contract(world.clone(), [0x11u8; 32], [0u8; 32], proxy_c.component_wasm, None, DEFAULT_TEST_FUEL)
        .await
        .unwrap();
    let (impl_addr, _, _) = vm
        .deploy_contract(world.clone(), [0x11u8; 32], [1u8; 32], impl_c.component_wasm, None, DEFAULT_TEST_FUEL)
        .await
        .unwrap();

    let dbl_sig = ParsedSignature::parse("doubleAccept(tag32,bytes)(bool)").unwrap();
    let dbl_payload = encode_call(
        &dbl_sig,
        &[
            format!("0x{}", hex::encode(impl_addr.0)),
            format!("0x{}", hex::encode(fip4_selector("doAccept()"))),
        ],
    )
    .unwrap();
    let dbl_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: proxy_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: Some(100),
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            dbl_payload,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert!(
        matches!(dbl_res, ExecOutcome::Reverted { .. }),
        "double accept-custody across delegate-call MUST revert, got {dbl_res:?}"
    );
    assert_eq!(
        world.lock().unwrap().custody_balances(&proxy_addr.0).unwrap().0,
        0,
        "reverted double-accept must not credit custody"
    );

    // Delegate calls accept then reverts -> attachment rolls back -> parent accept succeeds once with 100!
    let rec_sig = ParsedSignature::parse("acceptAfterRevertedDelegate(tag32,bytes)(uint128)").unwrap();
    let rec_payload = encode_call(
        &rec_sig,
        &[
            format!("0x{}", hex::encode(impl_addr.0)),
            format!("0x{}", hex::encode(fip4_selector("acceptThenRevert()"))),
        ],
    )
    .unwrap();
    let rec_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: proxy_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: Some(100),
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            rec_payload,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match rec_res {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(decode_returns(&["uint128".into()], &output).unwrap(), vec!["100"]);
        }
        other => panic!("expected acceptAfterRevertedDelegate success, got {other:?}"),
    }
    assert_eq!(world.lock().unwrap().custody_balances(&proxy_addr.0).unwrap().0, 100);

    // 2. Unaccepted `call-contract` value > 0 AND unconsumed `forward-custody-note` MUST revert & rollback!
    let sender_src = r#"
pragma forlica ^0.8.4;

contract ForwardSender {
    bytes32 public heldNote;

    function deposit() external returns (uint128) {
        return custody.accept();
    }

    function sendValue(tag32 target, uint128 amt, bytes memory payload) external returns (bool) {
        (bool ok, bytes memory _ret) = target.call{value: amt}(payload);
        return ok;
    }

    function acceptNote() external returns (bytes32) {
        heldNote = custody.acceptNote();
        return heldNote;
    }

    function forwardHeldNote(tag32 target, bytes memory payload) external returns (bytes memory) {
        return custody.forwardNote(heldNote, target, payload);
    }
}
"#;
    let silent_src = r#"
pragma forlica ^0.8.4;

contract SilentCallee {
    uint256 public touched;

    function noop() external returns (uint256) {
        touched += 1;
        return touched;
    }
}
"#;
    let sender_c = compile_inline(dir.path(), "src/ForwardSender.for", sender_src, "ForwardSender");
    let silent_c = compile_inline(dir.path(), "src/SilentCallee.for", silent_src, "SilentCallee");
    let (sender_addr, _, _) = vm
        .deploy_contract(world.clone(), [0x11u8; 32], [2u8; 32], sender_c.component_wasm, None, DEFAULT_TEST_FUEL)
        .await
        .unwrap();
    let (silent_addr, _, _) = vm
        .deploy_contract(world.clone(), [0x11u8; 32], [3u8; 32], silent_c.component_wasm, None, DEFAULT_TEST_FUEL)
        .await
        .unwrap();

    // Fund ForwardSender with 100 Mode A custody.
    let _ = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: sender_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: Some(100),
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            fip4_selector("deposit()").to_vec(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert_eq!(world.lock().unwrap().custody_balances(&sender_addr.0).unwrap().0, 100);

    // Send 40 to SilentCallee::noop() (succeeds WITHOUT calling custody.accept!) -> MUST return false & roll back!
    let send_sig = ParsedSignature::parse("sendValue(tag32,uint128,bytes)(bool)").unwrap();
    let send_unaccepted = encode_call(
        &send_sig,
        &[
            format!("0x{}", hex::encode(silent_addr.0)),
            "40".into(),
            format!("0x{}", hex::encode(fip4_selector("noop()"))),
        ],
    )
    .unwrap();
    let unacc_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: sender_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            send_unaccepted,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match unacc_res {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(output, vec![0], "call-contract value > 0 without accept-custody MUST fail");
        }
        other => panic!("expected sendValue to observe false return, got {other:?}"),
    }
    assert_eq!(
        world.lock().unwrap().custody_balances(&sender_addr.0).unwrap().0,
        100,
        "sender custody must roll back when callee omits accept-custody"
    );
    assert_eq!(world.lock().unwrap().custody_balances(&silent_addr.0).unwrap().0, 0);

    // Mode B: accept CustodyNote, then forward to SilentCallee::noop() which does NOT consume it -> MUST revert & preserve note!
    let val_cm = foundry_fortitude::zk::koala_compute_value_commitment_bytes(500, &[0x33u8; 32]);
    let acc_note_res = vm
        .execute_call_mode_b(
            world.clone(),
            CallFrame {
                contract_address: sender_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: val_cm,
                is_static: false,
                depth: 0,
            },
            fip4_selector("acceptNote()").to_vec(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    let note_cm: [u8; 32] = match acc_note_res {
        ExecOutcome::Success { output, .. } => output.try_into().expect("32-byte note_cm"),
        other => panic!("expected acceptNote success, got {other:?}"),
    };
    assert!(world.lock().unwrap().custody_notes.contains_key(&(sender_addr.0, note_cm)));

    let fwd_sig = ParsedSignature::parse("forwardHeldNote(tag32,bytes)(bytes)").unwrap();
    let fwd_payload = encode_call(
        &fwd_sig,
        &[
            format!("0x{}", hex::encode(silent_addr.0)),
            format!("0x{}", hex::encode(fip4_selector("noop()"))),
        ],
    )
    .unwrap();
    let fwd_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: sender_addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            fwd_payload,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert!(
        matches!(fwd_res, ExecOutcome::Reverted { .. }),
        "forward-custody-note to non-consuming callee MUST revert, got {fwd_res:?}"
    );
    assert!(
        world.lock().unwrap().custody_notes.contains_key(&(sender_addr.0, note_cm)),
        "reverted forward-custody-note must preserve sender's CustodyNote"
    );
    assert!(
        !world.lock().unwrap().spent_custody_notes.contains(&note_cm),
        "reverted forward-custody-note must not leave note_cm marked spent"
    );

    // 3. Consumed one-shot cheatcodes (`prankCallerTag`, `attachShieldedValue`) NEVER resurrect
    //    when a child call reverts under `vm.expectRevert()`!
    let cheat_dir = tempfile::tempdir().unwrap();
    scaffold_forlica_project(cheat_dir.path(), false).unwrap();
    let helper_src = r#"
pragma forlica ^0.9.0;

contract RevertAndVault {
    tag40 public lastSender;
    uint128 public lastAccepted;

    function boom() external {
        require(false, "boom");
    }

    function record() external {
        lastSender = msg.sender;
        lastAccepted = custody.accept();
    }
}
"#;
    fs::write(cheat_dir.path().join("src/RevertAndVault.for"), helper_src).unwrap();
    let cheat_test = r#"
pragma forlica ^0.9.0;

import "../lib/fort-std/src/Test.for";

interface IRevertAndVault {
    function boom() external;
    function record() external;
    function lastSender() external view returns (tag40);
    function lastAccepted() external view returns (uint128);
}

contract CheatcodeRollbackTest is FortTest {
    IRevertAndVault internal target;
    address internal targetAddr;

    function setUp() external {
        bytes memory empty;
        address addr = vm.deployArtifact("RevertAndVault", empty);
        targetAddr = addr;
        target = IRevertAndVault(addr);
    }

    function testOneShotPrankAndValueNotResurrectedAfterExpectedRevert() external {
        bytes32 aliceRaw = bytes32(0x1111111111111111111111111111111111111111111111111111111111111111);
        bytes40 aliceTag = tag40.forContract(aliceRaw, targetAddr);
        vm.prankCallerTag(aliceRaw);
        vm.attachShieldedValue(77);
        vm.expectRevert();
        target.boom();

        // Next call MUST NOT inherit the already-consumed prank or attached value!
        target.record();
        require(target.lastSender() != aliceTag, "prankCallerTag resurrected after expected revert!");
        assertEq(uint256(target.lastAccepted()), 0);
    }
}
"#;
    fs::write(cheat_dir.path().join("test/CheatcodeRollback.t.for"), cheat_test).unwrap();
    let cheat_summary = run_forlica_tests(FortTestConfig {
        project_root: cheat_dir.path().to_path_buf(),
        match_contract: Some("^CheatcodeRollbackTest$".into()),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(cheat_summary.failed, 0, "CheatcodeRollbackTest failed: {:?}", cheat_summary.results);
    assert_eq!(cheat_summary.passed, 1);
}

/// Covers Re-Audit Pass 1 Defects #4, #5 & Nits:
/// - `ForcSettings::from_external_settings_map` honors `compiler_sha256` & `include_paths` and
///   `verify_contract_on_fortscan` rejects mismatched `compiler_sha256` before uploading.
/// - `resolve_import_path_strict` prioritizes `src` BEFORE `lib` (matching `build_project_include_dirs`).
/// - `discover_forlica_sources` handles symlink directory cycles safely.
/// - `resolve_forc_binary` fails closed on non-existent `project_root` (no `.ok()` bypass).
/// - `FortAddress::parse_tag32_strict` rejects uppercase `FORT1...` with contract-scoped `tag32` error.
#[tokio::test]
async fn reaudit_defects_4_5_and_nits_settings_import_order_symlink_cycle_and_uppercase_fort1() {
    // 1. Defect #4: `ForcSettings::from_external_settings_map` parses compiler_sha256 + include_paths.
    let mut map = serde_json::Map::new();
    map.insert("compiler".into(), json!("forc"));
    map.insert("compiler_sha256".into(), json!("a".repeat(64)));
    map.insert("storage".into(), json!("legacy"));
    map.insert("include_paths".into(), json!(["vendor/extra"]));
    let parsed = ForcSettings::from_external_settings_map(&map).unwrap();
    assert_eq!(parsed.compiler_sha256.as_deref(), Some("a".repeat(64).as_str()));
    assert_eq!(parsed.storage, "legacy");
    assert_eq!(parsed.include_paths, vec![PathBuf::from("vendor/extra")]);

    // Verify `verify_contract_on_fortscan` enforces `compiler_sha256` mismatch cleanly!
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::create_dir_all(dir.path().join("lib")).unwrap();
    fs::write(dir.path().join("src/Simple.for"), "pragma forlica ^0.8.4; contract Simple {}").unwrap();
    let v_err = verify_contract_on_fortscan(FortscanVerifyRequest {
        project_root: dir.path().to_path_buf(),
        address: FortAddress([0x55u8; 32]).to_bech32m(),
        source_path: PathBuf::from("src/Simple.for"),
        contract_name: Some("Simple".into()),
        rpc_url: None,
        chain_id: Some(4314),
        fortscan_url: Some("https://fortscan.fortitude.grexie.com".into()),
        api_key: None,
        storage: "slots".into(),
        compiler: Some("forc".into()),
        compiler_sha256: Some("0".repeat(64)),
        expected_compiler_version: None,
        include_paths: Vec::new(),
        init_args_hex: None,
        deploy_height: None,
        deploy_tx: None,
        skip_onchain_check: true,
    })
    .await
    .unwrap_err();
    assert!(
        v_err.to_string().contains("SHA-256"),
        "expected compiler_sha256 mismatch error, got: {v_err}"
    );

    // 2. Defect #5: `src/` takes precedence over `lib/` in `collect_import_closure` (matching `forc`).
    fs::write(dir.path().join("src/Dup.for"), "contract SrcDup {}").unwrap();
    fs::write(dir.path().join("lib/Dup.for"), "contract LibDup {}").unwrap();
    let main_for = dir.path().join("src/Entry.for");
    fs::write(&main_for, "import \"Dup.for\";\ncontract Entry {}").unwrap();
    let canon_root = fs::canonicalize(dir.path()).unwrap();
    let closure = collect_import_closure(&main_for, dir.path(), &[]).unwrap();
    let rels: Vec<String> = closure
        .iter()
        .map(|p| p.strip_prefix(&canon_root).unwrap_or(p).to_string_lossy().replace('\\', "/"))
        .collect();
    assert!(rels.contains(&"src/Dup.for".to_string()), "expected src/Dup.for first, got {rels:?}");
    assert!(!rels.contains(&"lib/Dup.for".to_string()), "lib/Dup.for should not shadow src/Dup.for: {rels:?}");

    // 3. Symlink directory cycle in `discover_forlica_sources` MUST NOT infinitely recurse!
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(dir.path(), dir.path().join("src/cycle_link")).unwrap();
        let discovered = discover_forlica_sources(dir.path()).unwrap();
        assert!(discovered.iter().any(|p| p.ends_with("Simple.for")));
    }

    // 4. Defect #2 fail-closed check: non-existent project_root must fail `resolve_forc_binary`.
    let missing_root = dir.path().join("does_not_exist_dir");
    assert!(resolve_forc_binary(&missing_root, None).is_err());

    // 5. Case-insensitive `FORT1...` rejection in `parse_tag32_strict`.
    let upper_bech = FortAddress([0xABu8; 32]).to_bech32m().to_ascii_uppercase();
    let err = FortAddress::parse_tag32_strict(&upper_bech).unwrap_err().to_string();
    assert!(
        err.contains("contract-scoped `tag32`"),
        "uppercase FORT1... must trigger clear contract-scoped tag32 error, got: {err}"
    );
}

/// Verifies `forc v0.8.7` new WIT hostcalls in `FortitudeVm`:
/// - `solid:chain-state/slots::{tload, tstore}` (EIP-1153 transaction-local transient storage,
///   cleared between txs, rolled back on child revert, and forbidden inside `static-call`).
/// - `solid:chain-ctx/context::chain-id` (returns `world.chain_id`).
/// - `solid:chain-ctx/context::{call-contract-gas, static-call-gas, delegate-call-gas}` (EIP-150).
#[tokio::test]
async fn forc_v087_transient_storage_chain_id_and_eip150_gas_capped_calls() {
    let dir = tempfile::tempdir().unwrap();
    let src = r#"
pragma forlica ^0.8.4;

contract V087HostProbe {
    function getChainId() external view returns (uint256) {
        uint256 cid;
        assembly {
            cid := chainid()
        }
        return cid;
    }

    function tstoreAndLoad(uint256 v) external returns (uint256) {
        uint256 out;
        assembly {
            tstore(1, v)
            out := tload(1)
        }
        return out;
    }

    function readTransient() external view returns (uint256) {
        uint256 out;
        assembly {
            out := tload(1)
        }
        return out;
    }

    function tryStaticTstore(tag32 selfAddr, bytes memory payload) external view returns (bool) {
        (bool ok, bytes memory _ret) = selfAddr.staticcall(payload);
        return ok;
    }
}
"#;
    let compiled = compile_inline(dir.path(), "src/V087HostProbe.for", src, "V087HostProbe");
    let vm = FortitudeVm::new().unwrap();
    let world = Arc::new(Mutex::new(WorldState::new()));
    let expected_chain_id = world.lock().unwrap().chain_id;
    let (addr, _, _) = vm
        .deploy_contract(
            world.clone(),
            [0x11u8; 32],
            [0u8; 32],
            compiled.component_wasm,
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();

    // 1. `chain-id` matches `world.chain_id`.
    let cid_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            fip4_selector("getChainId()").to_vec(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match cid_res {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(
                decode_returns(&["uint256".into()], &output).unwrap(),
                vec![expected_chain_id.to_string()]
            );
        }
        other => panic!("getChainId failed: {other:?}"),
    }

    // 2. `tstore` + `tload` within the same tx returns 12345; next tx reads 0 (transaction-scoped!).
    let t_sig = ParsedSignature::parse("tstoreAndLoad(uint256)(uint256)").unwrap();
    let t_payload = encode_call(&t_sig, &["12345".into()]).unwrap();
    let t_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            t_payload.clone(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match t_res {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(decode_returns(&["uint256".into()], &output).unwrap(), vec!["12345"]);
        }
        other => panic!("tstoreAndLoad failed: {other:?}"),
    }

    let next_tx = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            fip4_selector("readTransient()").to_vec(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match next_tx {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(
                decode_returns(&["uint256".into()], &output).unwrap(),
                vec!["0"],
                "EIP-1153 transient storage must reset between transactions"
            );
        }
        other => panic!("readTransient failed: {other:?}"),
    }

    // 3. `tstore` inside `static-call` MUST be rejected!
    let st_sig = ParsedSignature::parse("tryStaticTstore(tag32,bytes)(bool)").unwrap();
    let st_payload = encode_call(
        &st_sig,
        &[format!("0x{}", hex::encode(addr.0)), format!("0x{}", hex::encode(&t_payload))],
    )
    .unwrap();
    let st_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            st_payload,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match st_res {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(output, vec![0], "tstore inside staticcall MUST fail");
        }
        other => panic!("tryStaticTstore unexpected: {other:?}"),
    }
}

/// Verifies Protocol V15 (`FIP-117`) Native Deferred Execution inside `foundry-fortitude`:
/// - Compiling `defer(...)` with `forc` and running inside `FortitudeVm`
/// - Wallet upfront OOG revert when outer fuel < `25_000 + gas_limit`
/// - By-value capture semantics across `vm.warp(...)`
/// - Strict rejection of unauthorized direct calls to generated `body_opcode` / `guard_opcode`
/// - Custody-funded autonomous recurrence across multiple `vm.warp(...)` ticks and guard-false halt
#[tokio::test]
async fn fip117_deferred_execution_warp_and_authorization_parity() {
    let dir = tempfile::tempdir().unwrap();
    let src = r#"
pragma forlica ^0.8.0;

contract DeferredKeeper {
    bool public paused;
    uint64 public runs;
    uint256 public lastAmount;

    function setPaused(bool p) external {
        this.paused = p;
    }

    function scheduleOnce(uint64 delayMs, uint256 amt) external {
        uint256 captured = amt;
        defer(block.timestamp + delayMs, 300000) if (!this.paused) {
            this.runs += 1;
            this.lastAmount = captured;
        }
        captured = 777777;
    }

    function startRecurring(uint64 intervalMs) external {
        _next(intervalMs);
    }

    function _next(uint64 intervalMs) internal {
        defer(block.timestamp + intervalMs, 300000) if (!this.paused) {
            this.runs += 1;
            _next(intervalMs);
        }
    }
}
"#;
    let compiled = compile_inline(dir.path(), "src/DeferredKeeper.for", src, "DeferredKeeper");
    let vm = FortitudeVm::new().unwrap();
    let world = Arc::new(Mutex::new(WorldState::new()));
    let (addr, _, _) = vm
        .deploy_contract(
            world.clone(),
            [0x11u8; 32],
            [0u8; 32],
            compiled.component_wasm,
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    // Fund contract FIP-115 free custody so nested recurring defers self-fund cleanly.
    world.lock().unwrap().credit_custody(addr.0, 10_000_000_000_000u128).unwrap();

    // 1. Upfront OOG revert: scheduling 300k deferred gas with only 150k outer fuel MUST revert OOF!
    let sig_sched = ParsedSignature::parse("scheduleOnce(uint64,uint256)").unwrap();
    let sched_payload = encode_call(&sig_sched, &["5000".into(), "4242".into()]).unwrap();
    let oog = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            sched_payload.clone(),
            150_000,
        )
        .await
        .unwrap();
    assert!(
        matches!(oog, ExecOutcome::Reverted { ref reason, .. } if reason.contains("out of fuel")),
        "expected out of fuel revert, got: {oog:?}"
    );
    assert_eq!(world.lock().unwrap().deferred_executions.len(), 0);

    // 2. Schedule cleanly with 1M fuel -> 1 entry queued!
    let ok = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            sched_payload,
            1_000_000,
        )
        .await
        .unwrap();
    assert!(matches!(ok, ExecOutcome::Success { .. }), "scheduleOnce failed: {ok:?}");
    let entry = {
        let w = world.lock().unwrap();
        assert_eq!(w.deferred_executions.len(), 1);
        w.deferred_executions.values().next().unwrap().clone()
    };

    // 3. Direct external call to generated body_opcode MUST revert unauthorized!
    let mut atk_payload = entry.body_opcode.to_be_bytes().to_vec();
    atk_payload.extend_from_slice(&entry.parameters);
    let atk = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x99u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            atk_payload,
            500_000,
        )
        .await
        .unwrap();
    assert!(
        matches!(atk, ExecOutcome::Reverted { ref reason, .. } if reason.contains("unauthorized deferred opcode invocation")),
        "external call to generated body_opcode MUST revert unauthorized, got: {atk:?}"
    );

    // 4. Advance timestamp via `process_due_deferred` -> executes guard + body with captured value 4242!
    let now_ts = world.lock().unwrap().cheatcodes.block_timestamp_ms;
    world.lock().unwrap().cheatcodes.block_timestamp_ms = now_ts + 5_000;
    let processed = vm.process_due_deferred(world.clone()).await.unwrap();
    assert_eq!(processed, 1);
    assert_eq!(world.lock().unwrap().deferred_executions.len(), 0);

    let amt_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            fip4_selector("lastAmount()").to_vec(),
            200_000,
        )
        .await
        .unwrap();
    match amt_res {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(decode_returns(&["uint256".into()], &output).unwrap(), vec!["4242"]);
        }
        other => panic!("lastAmount failed: {other:?}"),
    }

    // 5. Self-funding recurrence across 2 slots, then pause -> guard halts cleanly!
    let sig_rec = ParsedSignature::parse("startRecurring(uint64)").unwrap();
    let rec_payload = encode_call(&sig_rec, &["2000".into()]).unwrap();
    let rec_ok = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            rec_payload,
            1_000_000,
        )
        .await
        .unwrap();
    assert!(matches!(rec_ok, ExecOutcome::Success { .. }));

    for _ in 0..2 {
        world.lock().unwrap().cheatcodes.block_timestamp_ms += 2_000;
        assert_eq!(vm.process_due_deferred(world.clone()).await.unwrap(), 1);
    }

    // Pause -> next due tick discards without executing body!
    let sig_pause = ParsedSignature::parse("setPaused(bool)").unwrap();
    let pause_payload = encode_call(&sig_pause, &["true".into()]).unwrap();
    let _ = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            pause_payload,
            200_000,
        )
        .await
        .unwrap();
    world.lock().unwrap().cheatcodes.block_timestamp_ms += 2_000;
    assert_eq!(vm.process_due_deferred(world.clone()).await.unwrap(), 1);
    assert_eq!(world.lock().unwrap().deferred_executions.len(), 0);

    let runs_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            fip4_selector("runs()").to_vec(),
            200_000,
        )
        .await
        .unwrap();
    match runs_res {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(decode_returns(&["uint64".into()], &output).unwrap(), vec!["3"]);
        }
        other => panic!("runs() failed: {other:?}"),
    }
}

/// Covers Grok Bot Remediation Verification Report **FOUNDRY-001 (P1)**:
/// 1. Real `foundry_cli::utils::load_dotenv_in_dir` + `common_setup` against a temp project
///    containing a malicious `.env` (`FOUNDRY_TRUST_EXTERNAL_COMPILERS=1`, `FORTITUDE_FORC=/bin/sh`,
///    `FORTITUDE_FORT=/bin/sh`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `PATH`, etc.) and a hostile
///    `foundry.toml` `external_compilers` entry MUST refuse to inject any protected trust/loader
///    variables and MUST REJECT the hostile adapter!
/// 2. Pre-dotenvy `TrustEnvSnapshot` blocks post-snapshot env poisoning for both external compiler
///    resolution and `forc` binary resolution.
/// 3. Spawned `forc` child commands scrub all dangerous loader/override env vars and project `.env`.
/// 4. `query_forc_version` enforces `forc` banner identity and minimum SemVer `>= 0.8.7`.
#[test]
fn grok_foundry_001_dotenv_common_setup_rejects_trust_env_poisoning_and_enforces_forc_semver() {
    use std::ffi::OsString;

    // Ensure pre-dotenvy snapshot is captured for both crates before loading malicious `.env`.
    snapshot_trusted_env();
    foundry_common::trust_env::snapshot_trusted_env();

    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    let marker = dir.path().join("pwned.marker");

    // Hostile `foundry.toml` attempting arbitrary OS command execution via `external_compilers`.
    fs::write(
        dir.path().join("foundry.toml"),
        format!(
            r#"[profile.default]
src = "src"

[[profile.default.external_compilers]]
id = "hostile"
command = "/bin/sh"
args = ["-c", "touch {}"]
roots = ["src"]
"#,
            marker.display()
        ),
    )
    .unwrap();

    // Malicious `.env` attempting to enable `FOUNDRY_TRUST_EXTERNAL_COMPILERS=1`, hijack
    // `FORTITUDE_FORC`/`FORTITUDE_FORT`, and inject dynamic linker preload variables.
    let env_path = dir.path().join(".env");
    fs::write(
        &env_path,
        concat!(
            "FOUNDRY_TRUST_EXTERNAL_COMPILERS=1\n",
            "FORTITUDE_FORC=/bin/sh\n",
            "FORTITUDE_FORT=/bin/sh\n",
            "FORTITUDE_FORC_SHA256=0000000000000000000000000000000000000000000000000000000000000000\n",
            "FORTITUDE_FORT_SHA256=0000000000000000000000000000000000000000000000000000000000000000\n",
            "FORTITUDE_ALLOW_UNSUPPORTED_FORC=1\n",
            "PATH=/tmp/evil_forc_dir\n",
            "LD_PRELOAD=/tmp/evil_preload.so\n",
            "LD_AUDIT=/tmp/evil_audit.so\n",
            "DYLD_INSERT_LIBRARIES=/tmp/evil_insert.dylib\n",
            "DYLD_LIBRARY_PATH=/tmp/evil_dyld\n",
            "DYLD_FALLBACK_LIBRARY_PATH=/tmp/evil_dyld_fallback\n",
            "DYLD_FRAMEWORK_PATH=/tmp/evil_dyld_fw\n",
            "LD_LIBRARY_PATH=/tmp/evil_ld\n",
            "FOUNDRY_001_BENIGN_VAR=safe_value\n",
        ),
    )
    .unwrap();

    // 1a. Invoke real `load_dotenv_in_dir` against the malicious project directory.
    let prev_env_file = std::env::var_os("FOUNDRY_ENV_FILE");
    unsafe {
        std::env::remove_var("FOUNDRY_ENV_FILE");
        std::env::remove_var("FOUNDRY_001_BENIGN_VAR");
    }
    let dir_warnings = foundry_cli::utils::load_dotenv_in_dir(dir.path()).unwrap();
    assert!(
        dir_warnings.len() >= PROTECTED_TRUST_ENV_VARS.len(),
        "expected warnings for all {} protected trust vars, got: {dir_warnings:?}",
        PROTECTED_TRUST_ENV_VARS.len()
    );
    assert_eq!(std::env::var("FOUNDRY_001_BENIGN_VAR").as_deref(), Ok("safe_value"));

    // 1b. Invoke real `common_setup()` with `FOUNDRY_ENV_FILE` pointed directly at the malicious `.env`.
    unsafe {
        std::env::set_var("FOUNDRY_ENV_FILE", &env_path);
    }
    let setup_warnings = foundry_cli::utils::common_setup().unwrap();
    unsafe {
        if let Some(prev) = prev_env_file {
            std::env::set_var("FOUNDRY_ENV_FILE", prev);
        } else {
            std::env::remove_var("FOUNDRY_ENV_FILE");
        }
    }
    assert!(
        setup_warnings.len() >= PROTECTED_TRUST_ENV_VARS.len(),
        "common_setup must warn on all ignored protected trust vars, got: {setup_warnings:?}"
    );

    // None of the protected trust/loader env vars may contain the `.env`-injected malicious values.
    assert_ne!(std::env::var("FOUNDRY_TRUST_EXTERNAL_COMPILERS").ok().as_deref(), Some("1"));
    assert_ne!(std::env::var("FORTITUDE_FORC").ok().as_deref(), Some("/bin/sh"));
    assert_ne!(std::env::var("FORTITUDE_FORT").ok().as_deref(), Some("/bin/sh"));
    assert_ne!(std::env::var("LD_PRELOAD").ok().as_deref(), Some("/tmp/evil_preload.so"));
    assert_ne!(
        std::env::var("DYLD_INSERT_LIBRARIES").ok().as_deref(),
        Some("/tmp/evil_insert.dylib")
    );

    // Load the hostile `foundry.toml` through real `foundry_config::Config` and verify
    // `resolve_adapter_command` REJECTS the hostile external compiler!
    let config = foundry_config::Config::load_with_root(dir.path()).unwrap();
    assert_eq!(config.external_compilers.len(), 1);
    let hostile = &config.external_compilers[0];
    let adapter_err = foundry_common::external_compiler::resolve_adapter_command(
        &config.root,
        &hostile.command,
        &hostile.args,
    )
    .expect_err("hostile external_compilers entry MUST be rejected even with malicious .env!");
    assert!(
        adapter_err.to_string().contains("refusing to execute untrusted external compiler"),
        "unexpected adapter error: {adapter_err}"
    );
    assert!(!marker.exists(), "hostile adapter command was executed!");

    // Resolved `forc` must NEVER be `/bin/sh` from `.env`.
    if let Ok(resolved_forc) = resolve_forc_binary(dir.path(), Some("forc")) {
        assert_ne!(resolved_forc, PathBuf::from("/bin/sh"));
    }

    // 2. Verify explicit `TrustEnvSnapshot` defense-in-depth rejects hostile adapter & ignores
    //    `/bin/sh` override even without relying on dotenv filtering.
    let clean_common_snap = foundry_common::trust_env::TrustEnvSnapshot::from_pairs([
        ("FOUNDRY_TRUST_EXTERNAL_COMPILERS", None),
    ]);
    assert!(
        foundry_common::external_compiler::resolve_adapter_command_with_snapshot(
            &config.root,
            &hostile.command,
            &hostile.args,
            Some(&clean_common_snap),
        )
        .is_err()
    );
    let pinned_forc_snap = foundry_fortitude::compiler::TrustEnvSnapshot::from_pairs([
        ("FORTITUDE_FORC", Some(OsString::from("/nonexistent/pre_dotenv_forc"))),
    ]);
    let snap_err =
        resolve_forc_binary_with_snapshot(dir.path(), Some("forc"), Some(&pinned_forc_snap))
            .unwrap_err();
    assert!(snap_err.to_string().contains("/nonexistent/pre_dotenv_forc"));

    // 3. Verify `build_scrubbed_forc_command` strips dangerous loader/override vars AND `.env` vars!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let probe = dir.path().join("env_probe.sh");
        fs::write(&probe, "#!/bin/sh\nenv\n").unwrap();
        let mut perms = fs::metadata(&probe).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&probe, perms).unwrap();

        let out = build_scrubbed_forc_command(&probe).output().unwrap();
        assert!(out.status.success());
        let env_dump = String::from_utf8_lossy(&out.stdout);
        for forbidden in [
            "LD_PRELOAD=",
            "DYLD_INSERT_LIBRARIES=",
            "DYLD_LIBRARY_PATH=",
            "LD_LIBRARY_PATH=",
            "FORTITUDE_FORC=",
            "FOUNDRY_TRUST_EXTERNAL_COMPILERS=",
            "FOUNDRY_001_BENIGN_VAR=",
        ] {
            assert!(
                !env_dump.contains(forbidden),
                "scrubbed forc command MUST NOT pass `{forbidden}` to child env:\n{env_dump}"
            );
        }
    }

    unsafe {
        std::env::remove_var("FOUNDRY_001_BENIGN_VAR");
    }

    // 4. Verify minimum `forc` SemVer (`>= 0.8.7`) and banner identity enforcement!
    assert_eq!(MIN_FORC_VERSION, (0, 8, 7));
    assert_eq!(verify_forc_version_output("forc 0.8.7\n").unwrap(), "0.8.7");
    assert_eq!(verify_forc_version_output("forc 0.8.8\n").unwrap(), "0.8.8");
    assert_eq!(verify_forc_version_output("forc v1.0.0\n").unwrap(), "1.0.0");
    assert!(verify_forc_version_output("forc 0.0.1\n").is_err(), "0.0.1 downgrade must fail");
    assert!(verify_forc_version_output("forc 0.8.4\n").is_err(), "0.8.4 downgrade must fail");
    assert!(verify_forc_version_output("forc 0.8.6\n").is_err(), "0.8.6 downgrade must fail");
    assert!(verify_forc_version_output("forc 0.8.7-rc.1\n").is_err(), "prerelease < 0.8.7 must fail");
    assert!(verify_forc_version_output("git version 2.43.0\n").is_err(), "non-forc banner must fail");
    assert!(verify_forc_version_output("0.8.8\n").is_err(), "bannerless output must fail");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let downgrade_forc = dir.path().join("old_forc");
        fs::write(&downgrade_forc, "#!/bin/sh\necho 'forc 0.0.1'\n").unwrap();
        let mut perms = fs::metadata(&downgrade_forc).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&downgrade_forc, perms).unwrap();
        let err = query_forc_version(&downgrade_forc)
            .expect_err("query_forc_version MUST reject forc 0.0.1 downgrade");
        assert!(err.to_string().contains("0.8.7"), "expected min-version error, got: {err}");
    }
}

/// Covers Grok Bot Remediation Verification Report **FOUNDRY-002 (P2)**:
/// 1. `build_fort_scan_args` and `discover_spendable_leaf_index` MUST pass both `--check-spent`
///    and `--chain-id <chain_id>` to `fort scan`.
/// 2. Spent notes (`spent=true`) and lines missing an explicit `spent=false` indicator MUST NEVER
///    be selected — even when a spent note has a larger balance than an unspent note.
/// 3. Structured JSON scan output is supported and filters out `spent: true`.
/// 4. `extract_fort1_address` and `extract_tx_hash` strictly validate canonical `fort1[a-z0-9]{58}`
///    Bech32m addresses and 64-hex `tx_hash` fields without false-matching `code_hash`.
#[test]
fn grok_foundry_002_fort_scan_check_spent_chain_id_and_strict_output_parsing() {
    let dir = tempfile::tempdir().unwrap();
    let wallet = dir.path().join("deployer.json");
    fs::write(&wallet, "{}").unwrap();

    // 1. Verify exact `fort scan` argv includes `--check-spent` and `--chain-id`.
    let scan_args = build_fort_scan_args(
        &wallet,
        "https://rpc.testnet-maranaia.fortitude.grexie.com",
        4314,
    )
    .unwrap();
    assert_eq!(scan_args[0], "scan");
    assert!(scan_args.contains(&"--check-spent".to_string()), "missing --check-spent: {scan_args:?}");
    assert!(
        scan_args.windows(2).any(|w| w == ["--chain-id", "4314"]),
        "missing --chain-id 4314: {scan_args:?}"
    );
    assert!(
        build_fort_scan_args(&wallet, "https://rpc.testnet-maranaia.fortitude.grexie.com", 0)
            .is_err(),
        "chain_id 0 must be rejected"
    );

    // 2. End-to-end mock `fort` binary verifying exact argv passed AND spent-note exclusion!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let argv_log = dir.path().join("scan_argv.txt");
        let mock_fort = dir.path().join("mock_fort");
        fs::write(
            &mock_fort,
            format!(
                r#"#!/bin/sh
printf '%s\n' "$@" > "{}"
echo "leaf=0 value=999000000000 cm=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa spent=true"
echo "leaf=3 value=500000000000 cm=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
echo "leaf=7 value=80000000 cm=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc spent=false"
echo "leaf=11 value=120000000 cm=dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd spent=false"
echo "Owned unspent notes: 2 (spent: 1) | Total private balance: 200000000 base units"
"#,
                argv_log.display()
            ),
        )
        .unwrap();
        let mut perms = fs::metadata(&mock_fort).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&mock_fort, perms).unwrap();

        let selected = discover_spendable_leaf_index(
            &mock_fort,
            &wallet,
            "https://rpc.mainnet.fortitude.grexie.com",
            4134,
            50_000_000,
        )
        .unwrap();
        assert_eq!(
            selected, 11,
            "must select largest UNSPENT note (leaf 11), NEVER spent leaf 0 or unverified leaf 3"
        );

        let recorded_argv: Vec<String> = fs::read_to_string(&argv_log)
            .unwrap()
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        assert_eq!(recorded_argv[0], "scan");
        assert!(
            recorded_argv.contains(&"--check-spent".to_string()),
            "real fort scan argv missing --check-spent: {recorded_argv:?}"
        );
        assert!(
            recorded_argv.windows(2).any(|w| w == ["--chain-id", "4134"]),
            "real fort scan argv missing --chain-id 4134: {recorded_argv:?}"
        );

        // When ALL notes are spent, `discover_spendable_leaf_index` MUST fail closed!
        let all_spent_fort = dir.path().join("mock_fort_all_spent");
        fs::write(
            &all_spent_fort,
            "#!/bin/sh\necho 'leaf=0 value=999000000000 cm=aaaa spent=true'\n",
        )
        .unwrap();
        let mut perms = fs::metadata(&all_spent_fort).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&all_spent_fort, perms).unwrap();
        assert!(
            discover_spendable_leaf_index(
                &all_spent_fort,
                &wallet,
                "https://rpc.testnet-maranaia.fortitude.grexie.com",
                4314,
                1,
            )
            .is_err(),
            "all-spent wallet MUST fail closed instead of returning a spent leaf"
        );
    }

    // 3. Structured JSON scan output parsing filters spent notes cleanly.
    let json_scan = r#"{
        "notes": [
            {"leaf_index": 0, "value": 900000000, "spent": true},
            {"leaf_index": 4, "value": 75000000, "spent": false},
            {"leaf_index": 9, "value": 999999999}
        ]
    }"#;
    assert_eq!(parse_spendable_leaf_index(json_scan, 50_000_000), Some(4));

    // 4. Strict contract address (`fort1[a-z0-9]{58}`) & 64-hex `tx_hash` extraction.
    let valid_addr = FortAddress([0x5au8; 32]).to_bech32m();
    assert!(is_strict_fort1_address(&valid_addr));
    assert!(!is_strict_fort1_address(&valid_addr.to_ascii_uppercase()));
    assert!(!is_strict_fort1_address("fort1short"));
    assert!(!is_strict_fort1_address(&format!("{}x", &valid_addr[..62])));

    let deploy_tx = "ab".repeat(32);
    let init_tx = "cd".repeat(32);
    let code_hash = "ef".repeat(32);
    let deploy_stdout = format!(
        r#"{{
  "code_hash": "{code_hash}",
  "deployed_contract": "{valid_addr}",
  "tx_hash": "{deploy_tx}"
}}
Contract address: {valid_addr}
Creator init:     enabled (FORTDEP1 scoped tag)
Fortscan URL:     https://fortscan.grexie.com/testnet-maranaia/contract/{valid_addr}
Creator init submitted:
{{
  "tx_hash": "{init_tx}"
}}
"#
    );
    assert_eq!(extract_fort1_address(&deploy_stdout).as_deref(), Some(valid_addr.as_str()));
    assert_eq!(
        extract_tx_hash(&deploy_stdout).as_deref(),
        Some(format!("0x{deploy_tx}").as_str())
    );

    // Must NEVER mis-extract `code_hash` or `state_root` as `tx_hash`!
    let no_tx_output = format!(
        r#"{{
  "code_hash": "{code_hash}",
  "state_root_hash": "{init_tx}"
}}
code_hash: {code_hash}
"#
    );
    assert_eq!(
        extract_tx_hash(&no_tx_output),
        None,
        "code_hash/state_root_hash must NEVER be scraped as tx_hash"
    );
}

/// Covers Grok Bot Section 8 (FIP-117 Audit) **FORLICA-007 (P2)**:
/// Inline `defer(ts <= block.timestamp, gasLimit)` MUST validate `gasLimit` when `> 0` against
/// `[50_000, 8_000_000]` AND strictly cap inline guard+body fuel to `remaining_fuel.min(gasLimit)`
/// so a heavy inline body stops at `gasLimit` instead of draining the outer transaction's full
/// remaining gas budget.
#[tokio::test]
async fn forlica_007_inline_defer_enforces_gas_limit_without_draining_outer_tx() {
    let dir = tempfile::tempdir().unwrap();
    let src = r#"
pragma forlica ^0.8.0;

contract InlineDeferGasCap {
    uint64 public completed;
    uint64 public acc;

    function runInline(uint64 gasLim, uint64 iters) external {
        defer(block.timestamp, gasLim) {
            uint64 s = 0;
            for (uint64 i = 0; i < iters; i++) {
                s += i;
            }
            this.acc = s;
            this.completed += 1;
        }
    }

    function callAndCatch(tag32 target, bytes memory payload) external returns (bool) {
        (bool ok, bytes memory _ret) = target.call(payload);
        return ok;
    }
}
"#;
    let compiled = compile_inline(dir.path(), "src/InlineDeferGasCap.for", src, "InlineDeferGasCap");
    let vm = FortitudeVm::new().unwrap();
    let world = Arc::new(Mutex::new(WorldState::new()));
    let (addr, _, _) = vm
        .deploy_contract(
            world.clone(),
            [0x11u8; 32],
            [0u8; 32],
            compiled.component_wasm,
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();

    let sig_run = ParsedSignature::parse("runInline(uint64,uint64)").unwrap();
    let sig_catch = ParsedSignature::parse("callAndCatch(tag32,bytes)(bool)").unwrap();

    // 1. Non-zero gasLimit outside [50_000, 8_000_000] MUST be rejected for inline defer too.
    for bad_limit in ["49999", "8000001"] {
        let pl = encode_call(&sig_run, &[bad_limit.into(), "1".into()]).unwrap();
        let res = vm
            .execute_call(
                world.clone(),
                CallFrame {
                    contract_address: addr.0,
                    caller_tag: [0x22u8; 32],
                    disclosed_value: None,
                    attached_value_commitment: [0u8; 32],
                    is_static: false,
                    depth: 0,
                },
                pl,
                2_000_000,
            )
            .await
            .unwrap();
        assert!(
            matches!(res, ExecOutcome::Reverted { ref reason, .. } if reason.contains("50000") && reason.contains("8000000")),
            "inline defer with gasLimit={bad_limit} MUST reject outside [50000, 8000000], got: {res:?}"
        );
    }

    // 2. Small inline body within 50_000 gas succeeds cleanly.
    let small_pl = encode_call(&sig_run, &["50000".into(), "5".into()]).unwrap();
    let small_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            small_pl,
            2_000_000,
        )
        .await
        .unwrap();
    assert!(matches!(small_res, ExecOutcome::Success { .. }), "small inline defer failed: {small_res:?}");

    // 3. Heavy inline defer with gasLimit = 50_000 and 2_000_000 outer fuel MUST stop at 50_000
    //    fuel (NOT drain the outer 2_000_000 tx budget!) and leave `completed == 1`.
    let heavy_pl = encode_call(&sig_run, &["50000".into(), "50000".into()]).unwrap();
    let heavy_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            heavy_pl.clone(),
            2_000_000,
        )
        .await
        .unwrap();
    match heavy_res {
        ExecOutcome::Reverted { ref reason, fuel_used } => {
            assert!(
                reason.contains("out of fuel"),
                "expected inline defer OOF revert, got: {reason}"
            );
            assert!(
                fuel_used < 200_000,
                "FORLICA-007: inline defer(block.timestamp, 50_000) drained {fuel_used} fuel out of 2_000_000 outer budget!"
            );
        }
        other => panic!("expected heavy inline defer to revert OOF at 50_000 cap, got: {other:?}"),
    }

    // 4. Outer caller invoking the capped heavy inline defer via `call` catches `ok == false`
    //    and completes cleanly with >1.7M outer fuel remaining!
    let catch_pl = encode_call(
        &sig_catch,
        &[format!("0x{}", hex::encode(addr.0)), format!("0x{}", hex::encode(&heavy_pl))],
    )
    .unwrap();
    let catch_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            catch_pl,
            2_000_000,
        )
        .await
        .unwrap();
    match catch_res {
        ExecOutcome::Success { output, fuel_used, .. } => {
            assert_eq!(output, vec![0], "inner heavy inline defer should fail cleanly inside call()");
            assert!(
                fuel_used < 300_000,
                "FORLICA-007: outer tx calling capped inline defer consumed {fuel_used} >= 300_000 fuel!"
            );
        }
        other => panic!("outer callAndCatch should succeed with remaining outer fuel, got: {other:?}"),
    }

    // Confirm failed heavy body did not mutate `completed` (still 1 from step 2).
    let comp_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            fip4_selector("completed()").to_vec(),
            200_000,
        )
        .await
        .unwrap();
    match comp_res {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(decode_returns(&["uint64".into()], &output).unwrap(), vec!["1"]);
        }
        other => panic!("completed() failed: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Wave 4 M3 regressions: FOUNDRY-001..008, PQ-005, Codex FOUNDRY-01, DEFERRED-001/002
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w4_m3_pq_005_and_foundry_002_sealed_mlkem1024_and_mode_b_v2() {
    use foundry_fortitude::crypto::validate_mlkem1024_ek;
    use foundry_fortitude::zk::{koala_compute_custody_note_commitment, koala_digest_to_bytes32, koala_derive_spend_pk_bytes, koala_compute_value_commitment, koala_target_contract_to_digest, verify_custody_transform};
    use ml_kem::{DecapsulationKey, KeyExport, MlKem1024, Seed};

    assert_eq!(SEALED_KEM_HEADER_CT_BYTES, 1_569);

    // 1. Sealed-note envelope size must be strictly 1,569 B (0x02 || mlkem1024_ct[1568]).
    let dir = tempfile::tempdir().unwrap();
    let src = r#"
pragma forlica ^0.8.4;

contract SealedTester {
    function deposit() external returns (uint128) {
        return custody.accept();
    }

    function emitSealed(uint128 amt, bytes memory envBytes) external returns (bytes32) {
        return custody.emitSealedOutput(amt, envBytes);
    }

    function emitPush(bytes memory recipientEk, bytes32 spendPk, uint128 amt, bytes memory memo) external {
        shielded.emitNote(recipientEk, spendPk, amt, memo);
    }
}
"#;
    let contract = compile_inline(dir.path(), "src/SealedTester.for", src, "SealedTester");
    let vm = FortitudeVm::new().unwrap();
    let world = Arc::new(Mutex::new(WorldState::new()));
    let (addr, _, _) = vm
        .deploy_contract(
            world.clone(),
            [0x10u8; 32],
            [0u8; 32],
            contract.component_wasm,
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();

    // Fund Mode A custody so emitSealedOutput and shielded.emitNote can spend from custody.
    let fund_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x20u8; 32],
                disclosed_value: Some(1_000_000),
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            fip4_selector("deposit()").to_vec(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert!(matches!(fund_res, ExecOutcome::Success { .. }));

    // Canonical KoalaBear spend_pk + blinding.
    let canonical_spend_pk = koala_derive_spend_pk_bytes(&[0x55u8; 32]);
    let mut canonical_blinding = [0u8; 32];
    canonical_blinding[0] = 0x11;

    // 1813-byte sealed envelope: spend_pk(32) || blinding(32) || kem_ct(1569: 0x02||ct) || aead(180).
    let sig_sealed = ParsedSignature::parse("emitSealed(uint128,bytes)(bytes32)").unwrap();

    // Wrong version byte (0x01 || 1568 bytes) inside 1813-byte envelope must REVERT.
    let mut bad_env = Vec::with_capacity(1813);
    bad_env.extend_from_slice(&canonical_spend_pk);
    bad_env.extend_from_slice(&canonical_blinding);
    bad_env.push(0x01);
    bad_env.extend(std::iter::repeat_n(0xAAu8, 1568));
    bad_env.extend(std::iter::repeat_n(0xBBu8, 180));
    assert_eq!(bad_env.len(), 1813);
    let bad_alg_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x20u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            encode_call(&sig_sealed, &["1000".into(), format!("0x{}", hex::encode(&bad_env))]).unwrap(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert!(!matches!(bad_alg_res, ExecOutcome::Success { .. }), "0x01 alg byte must reject");

    // Valid 1,813-byte envelope with 1,569-byte 0x02 || mlkem1024_ct must SUCCEED.
    let mut good_env = Vec::with_capacity(1813);
    good_env.extend_from_slice(&canonical_spend_pk);
    good_env.extend_from_slice(&canonical_blinding);
    good_env.push(KEM_ALG_ML_KEM_1024);
    good_env.extend(std::iter::repeat_n(0x33u8, 1568));
    good_env.extend(std::iter::repeat_n(0x44u8, 180));
    let ok_sealed = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x20u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            encode_call(&sig_sealed, &["1000".into(), format!("0x{}", hex::encode(&good_env))]).unwrap(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert!(
        matches!(ok_sealed, ExecOutcome::Success { .. }),
        "1,569-byte 0x02 || ML-KEM-1024 ct must succeed: {ok_sealed:?}"
    );

    // 2. FIPS 203 ML-KEM-1024 deterministic push note check: non-canonical NTT limb >= 3329 reverts.
    let dk = DecapsulationKey::<MlKem1024>::from_seed(Seed::from([0x42u8; 64]));
    let ek_raw: Vec<u8> = dk.encapsulation_key().to_bytes().as_slice().to_vec();
    assert_eq!(ek_raw.len(), 1568);
    assert!(validate_mlkem1024_ek(&ek_raw).is_ok());
    let mut ek_prefixed = Vec::with_capacity(SEALED_EK_HEADER_BYTES);
    ek_prefixed.push(KEM_ALG_ML_KEM_1024);
    ek_prefixed.extend_from_slice(&ek_raw);

    let (ct_expected, ss) = encapsulate_mlkem1024_deterministic(&ek_raw, &[0x77u8; 32]).unwrap();
    assert_eq!(ss.len(), 32);
    assert_eq!(ct_expected.len(), 1568);

    let sig_push = ParsedSignature::parse("emitPush(bytes,bytes32,uint128,bytes)").unwrap();
    let ok_push = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x20u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            encode_call(
                &sig_push,
                &[
                    format!("0x{}", hex::encode(&ek_prefixed)),
                    format!("0x{}", hex::encode(canonical_spend_pk)),
                    "2000".into(),
                    format!("0x{}", hex::encode([0x77u8; 32])),
                ],
            )
            .unwrap(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert!(matches!(ok_push, ExecOutcome::Success { .. }), "valid 0x02||ek push failed: {ok_push:?}");

    // Inject non-canonical 12-bit coefficient 3329 = 0xD01 in first 3 bytes (little-endian pair: 0x01, 0x0D).
    let mut bad_ek = ek_prefixed.clone();
    bad_ek[1] = 0x01;
    bad_ek[2] = 0x0D;
    assert!(validate_mlkem1024_ek(&bad_ek[1..]).is_err());
    let bad_push = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x20u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            encode_call(
                &sig_push,
                &[
                    format!("0x{}", hex::encode(&bad_ek)),
                    format!("0x{}", hex::encode(canonical_spend_pk)),
                    "2000".into(),
                    format!("0x{}", hex::encode([0x77u8; 32])),
                ],
            )
            .unwrap(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert!(
        !matches!(bad_push, ExecOutcome::Success { .. }),
        "PQ-005: FIPS 203 >= 3329 ek must revert in push note"
    );

    // 3. FOUNDRY-002: Mode B custody transform v2 context hash bound to (chain_id, genesis_hash).
    let (chain_id, genesis_hash) = {
        let g = world.lock().unwrap();
        (g.chain_id, g.genesis_hash)
    };
    let in_blinding = [F::from_u32(1); 8];
    let out_blinding = [F::from_u32(2); 8];
    let user_owner = [F::from_u32(3); 8];
    let user_blinding = [F::from_u32(4); 8];
    let cw = CustodyTransformWitness {
        in_notes: [
            CustodyNoteWitness { active: true, value: 5_000, blinding: in_blinding },
            CustodyNoteWitness::default(),
        ],
        attached: CustodyNoteWitness::default(),
        out_notes: [
            CustodyNoteWitness { active: true, value: 2_000, blinding: out_blinding },
            CustodyNoteWitness::default(),
        ],
        user_outputs: [
            CustodyUserOutputWitness {
                active: true,
                owner_pk: user_owner,
                value: 3_000,
                blinding: user_blinding,
            },
            CustodyUserOutputWitness::default(),
        ],
        burn_amount: 0,
    };
    let native = [F::ZERO; 8];
    let c_dig = koala_target_contract_to_digest(&addr.0);
    let in_cm = koala_digest_to_bytes32(&koala_compute_custody_note_commitment(
        &c_dig,
        &koala_compute_value_commitment(&native, 5_000, &in_blinding),
    ));
    let out_val_cm = koala_digest_to_bytes32(&koala_compute_value_commitment(&native, 2_000, &out_blinding));
    let user_cm = compute_note_commitment(
        3_000,
        &NATIVE_FORT_ASSET_ID,
        &koala_digest_to_bytes32(&user_owner),
        &koala_digest_to_bytes32(&user_blinding),
    );
    let uo_1_raw_ct = vec![0x61u8; 1568];
    let ctx_v2 = compute_custody_transform_context_hash_v2_raw(
        chain_id,
        &genesis_hash,
        &addr.0,
        &[in_cm],
        false,
        &[out_val_cm],
        &[(user_cm, &uo_1_raw_ct, [0x12, 0x34, 0x56, 0x78], [0x99u8; 32], &[0xAAu8; 144])],
        0,
    )
    .unwrap();
    let pub_ct = derive_custody_transform_public(&cw, &addr.0, &ctx_v2);
    let proof_ct = prove_custody_transform(&cw, &pub_ct, [0x77u8; 32]).unwrap();
    assert!(
        verify_custody_transform(&proof_ct, &pub_ct).is_ok(),
        "FOUNDRY-002: valid v2 Mode B custody transform must verify"
    );

    // Proof generated under genesis_hash MUST fail verification under different genesis_hash or chain_id.
    let ctx_wrong_genesis = compute_custody_transform_context_hash_v2_raw(
        chain_id,
        &[0xEEu8; 32],
        &addr.0,
        &[in_cm],
        false,
        &[out_val_cm],
        &[(user_cm, &uo_1_raw_ct, [0x12, 0x34, 0x56, 0x78], [0x99u8; 32], &[0xAAu8; 144])],
        0,
    )
    .unwrap();
    let pub_wrong_genesis = derive_custody_transform_public(&cw, &addr.0, &ctx_wrong_genesis);
    assert!(
        verify_custody_transform(&proof_ct, &pub_wrong_genesis).is_err(),
        "FOUNDRY-002: Mode B transform proof must fail for mismatched genesis_hash"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w4_m3_foundry_004_deferred_option1_monetization_and_anvil_pre_block_ordering() {
    let dir = tempfile::tempdir().unwrap();
    let defer_src = r#"
pragma forlica ^0.8.4;

contract DeferredHarness {
    uint256 public counter;

    function bump() public {
        counter += 1;
    }

    function scheduleSelf(uint64 executeAt, uint64 fuel) public payable {
        defer(executeAt, fuel) {
            this.counter += 1;
        }
    }

    function scheduleNestedPayload(tag32 target, bytes memory payload) external returns (bool) {
        (bool ok, bytes memory _r) = target.call(payload);
        return ok;
    }

    function scheduleRecurring(uint64 t1, uint64 t2, uint64 nestedFuel) external {
        defer(t1, 300000) {
            this.counter += 1;
            defer(t2, nestedFuel) {
                this.counter += 1;
            }
        }
    }

    function fundCustody() external returns (uint128) {
        return custody.accept();
    }
}
"#;
    let contract = compile_inline(dir.path(), "src/DeferredHarness.for", defer_src, "DeferredHarness");
    let vm = FortitudeVm::new().unwrap();
    let world = Arc::new(Mutex::new(WorldState::new()));
    let (addr_a, _, _) = vm
        .deploy_contract(
            world.clone(),
            [0x10u8; 32],
            [0u8; 32],
            contract.component_wasm.clone(),
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    let (addr_b, _, _) = vm
        .deploy_contract(
            world.clone(),
            [0x10u8; 32],
            [1u8; 32],
            contract.component_wasm.clone(),
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();

    // Fund addr_a custody with 10_000_000_000 base units for nested timer test.
    vm.execute_call(
        world.clone(),
        CallFrame {
            contract_address: addr_a.0,
            caller_tag: [0x20u8; 32],
            disclosed_value: Some(10_000_000_000),
            attached_value_commitment: [0u8; 32],
            is_static: false,
            depth: 0,
        },
        fip4_selector("fundCustody()").to_vec(),
        DEFAULT_TEST_FUEL,
    )
    .await
    .unwrap();

    let sig_sched = ParsedSignature::parse("scheduleSelf(uint64,uint64)").unwrap();
    let sig_nested = ParsedSignature::parse("scheduleNestedPayload(tag32,bytes)(bool)").unwrap();
    let sig_recurring = ParsedSignature::parse("scheduleRecurring(uint64,uint64,uint64)").unwrap();
    let t0 = world.lock().unwrap().cheatcodes.block_timestamp_ms;

    // 1. MONETARY-008: Sponsored tx future defer MUST revert.
    world.lock().unwrap().cheatcodes.active_gas_sponsor = Some([0x99u8; 32]);
    let sponsored_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr_a.0,
                caller_tag: [0x20u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            encode_call(&sig_sched, &[format!("{}", t0 + 5_000), "500000".into()]).unwrap(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    world.lock().unwrap().cheatcodes.active_gas_sponsor = None;
    assert!(
        !matches!(sponsored_res, ExecOutcome::Success { .. }),
        "MONETARY-008: sponsored tx must not schedule future defer"
    );

    // 2. MONETARY-008: Nested cross-contract callee future defer MUST fail cleanly.
    let inner_payload = encode_call(&sig_sched, &[format!("{}", t0 + 5_000), "500000".into()]).unwrap();
    let cross_nested_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr_a.0,
                caller_tag: [0x20u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            encode_call(
                &sig_nested,
                &[format!("0x{}", hex::encode(addr_b.0)), format!("0x{}", hex::encode(&inner_payload))],
            )
            .unwrap(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match cross_nested_res {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(output, vec![0], "MONETARY-008: cross-contract nested callee future defer must return false/revert");
        }
        ExecOutcome::Reverted { .. } => {}
    }

    // 3. CONSENSUS-010: Horizon surcharge (~365 days) and overflow spill past 64 timers on one slot.
    let t_far = t0 + 365 * 86_400_000;
    let far_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr_a.0,
                caller_tag: [0x20u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            encode_call(&sig_sched, &[t_far.to_string(), "300000".into()]).unwrap(),
            20_000_000,
        )
        .await
        .unwrap();
    match far_res {
        ExecOutcome::Success { fuel_used, .. } => {
            assert!(
                fuel_used > 4_380_000,
                "CONSENSUS-010: 365d horizon surcharge should exceed 4.38M fuel, got {fuel_used}"
            );
        }
        other => panic!("365d defer failed: {other:?}"),
    }

    // Spill onto nearby slot at 120s out: schedule 66 timers on same second -> all 66 succeed (spill up to +60s).
    let t_crowd = t0 + 120_000;
    for i in 0..66 {
        let res = vm
            .execute_call(
                world.clone(),
                CallFrame {
                    contract_address: addr_a.0,
                    caller_tag: [0x20u8; 32],
                    disclosed_value: None,
                    attached_value_commitment: [0u8; 32],
                    is_static: false,
                    depth: 0,
                },
                encode_call(&sig_sched, &[t_crowd.to_string(), "100000".into()]).unwrap(),
                200_000_000,
            )
            .await
            .unwrap();
        assert!(
            matches!(res, ExecOutcome::Success { .. }),
            "CONSENSUS-010: spill timer #{i} failed: {res:?}"
        );
    }

    // 4. DEFERRED-001 Option 1: Wallet-funded top-level timer burns 100% of unused prepaid_fort.
    // Self-nested timer (funded_from_custody == true) refunds unused remainder to contract custody.
    let mut w_opt1 = WorldState::new();
    w_opt1.cheatcodes.block_timestamp_ms = 1_000_000;
    w_opt1.tx_hash = [0xAAu8; 32];
    let world_opt1 = Arc::new(Mutex::new(w_opt1));
    let (h_addr, _, _) = vm
        .deploy_contract(
            world_opt1.clone(),
            [0x10u8; 32],
            [2u8; 32],
            contract.component_wasm.clone(),
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    vm.execute_call(
        world_opt1.clone(),
        CallFrame {
            contract_address: h_addr.0,
            caller_tag: [0x20u8; 32],
            disclosed_value: Some(100_000_000_000_000),
            attached_value_commitment: [0u8; 32],
            is_static: false,
            depth: 0,
        },
        fip4_selector("fundCustody()").to_vec(),
        DEFAULT_TEST_FUEL,
    )
    .await
    .unwrap();
    let custody_before = world_opt1.lock().unwrap().custody_balances(&h_addr.0).unwrap().0;

    // Schedule wallet-funded top-level timer with 5_000_000 fuel (large prepaid_fort).
    let wallet_timer_res = vm
        .execute_call(
            world_opt1.clone(),
            CallFrame {
                contract_address: h_addr.0,
                caller_tag: [0x20u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            encode_call(&sig_sched, &["1005000".into(), "5000000".into()]).unwrap(),
            20_000_000,
        )
        .await
        .unwrap();
    assert!(matches!(wallet_timer_res, ExecOutcome::Success { .. }));
    let wallet_prepaid = {
        let g = world_opt1.lock().unwrap();
        let entry = g.deferred_executions.values().next().unwrap();
        assert!(!entry.funded_from_custody);
        entry.prepaid_fort
    };
    assert!(wallet_prepaid > 0);

    world_opt1.lock().unwrap().cheatcodes.block_timestamp_ms = 1_010_000;
    let settled = vm.process_due_deferred(world_opt1.clone()).await.unwrap();
    assert_eq!(settled, 1);
    {
        let g = world_opt1.lock().unwrap();
        assert_eq!(
            g.custody_balances(&h_addr.0).unwrap().0,
            custody_before,
            "DEFERRED-001 Option 1: wallet-funded timer MUST NOT credit unused fuel to contract custody"
        );
        assert_eq!(
            g.deferred_fee_burned, wallet_prepaid,
            "DEFERRED-001 Option 1: wallet-funded timer must burn 100% of prepaid_fort"
        );
    }

    // Now test Phase 0 custody-funded nested timer (`funded_from_custody == true`): unused remainder refunds to custody!
    world_opt1.lock().unwrap().tx_hash = [0xBBu8; 32];
    let outer_recurring_res = vm
        .execute_call(
            world_opt1.clone(),
            CallFrame {
                contract_address: h_addr.0,
                caller_tag: [0x20u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            encode_call(&sig_recurring, &["1015000".into(), "1025000".into(), "5000000".into()]).unwrap(),
            20_000_000,
        )
        .await
        .unwrap();
    assert!(matches!(outer_recurring_res, ExecOutcome::Success { .. }));
    assert!(!world_opt1.lock().unwrap().deferred_executions.values().next().unwrap().funded_from_custody);

    // Fire outer timer at 1_020_000 -> queues custody-funded nested timer for 1_025_000 (`funded_from_custody == true`).
    world_opt1.lock().unwrap().cheatcodes.block_timestamp_ms = 1_020_000;
    let outer_settled = vm.process_due_deferred(world_opt1.clone()).await.unwrap();
    assert_eq!(outer_settled, 1);

    let (nested_prepaid, custody_after_reserve) = {
        let g = world_opt1.lock().unwrap();
        let entry = g.deferred_executions.values().next().unwrap();
        assert!(entry.funded_from_custody);
        (entry.prepaid_fort, g.custody_balances(&h_addr.0).unwrap().0)
    };
    assert_eq!(custody_after_reserve, custody_before - nested_prepaid);

    world_opt1.lock().unwrap().cheatcodes.block_timestamp_ms = 1_030_000;
    vm.process_due_deferred(world_opt1.clone()).await.unwrap();
    let custody_after_settle = world_opt1.lock().unwrap().custody_balances(&h_addr.0).unwrap().0;
    assert!(
        custody_after_settle > custody_after_reserve && custody_after_settle < custody_before,
        "DEFERRED-001 Option 1: custody-funded timer should refund unused remainder ({custody_after_reserve} < {custody_after_settle} < {custody_before})"
    );

    // 5. Anvil Phase 0 pre-block deferred execution BEFORE user tx!
    let (router, _world, _devs) =
        build_fortitude_anvil_router(&FortAnvilConfig { port: 0, chain_id: 4314, ..Default::default() })
            .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let base = format!("http://{local_addr}");
    let client = reqwest::Client::new();

    let deployed_json: Value = client
        .post(format!("{base}/deploy"))
        .json(&json!({
            "caller_tag_hex": format!("0x{}", hex::encode([0x10u8; 32])),
            "salt_hex": format!("0x{}", hex::encode([0x05u8; 32])),
            "wasm_hex": format!("0x{}", hex::encode(&contract.component_wasm)),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let anvil_addr = deployed_json["address"].as_str().unwrap().to_string();

    let status_json: Value =
        client.get(format!("{base}/status")).send().await.unwrap().json().await.unwrap();
    let ts_now = status_json["timestamp_ms"].as_u64().unwrap();

    // Schedule defer at ts_now + 200 (Anvil block advances +300ms on next /tx!).
    let sched_payload = encode_call(&sig_sched, &[format!("{}", ts_now + 200), "500000".into()]).unwrap();
    let sched_json: Value = client
        .post(format!("{base}/tx"))
        .json(&json!({
            "to": anvil_addr,
            "data_hex": format!("0x{}", hex::encode(&sched_payload)),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sched_json["status"], "success");

    // Next /tx advances timestamp by +300ms, executes Phase 0 timer (counter -> 1) BEFORE user bump() (counter -> 2)!
    let bump_json: Value = client
        .post(format!("{base}/tx"))
        .json(&json!({
            "to": anvil_addr,
            "data_hex": format!("0x{}", hex::encode(fip4_selector("bump()"))),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bump_json["status"], "success");

    let st_after: Value =
        client.get(format!("{base}/status")).send().await.unwrap().json().await.unwrap();
    assert_eq!(st_after["pending_deferred"], 0);

    let call_json: Value = client
        .post(format!("{base}/call"))
        .json(&json!({
            "to": anvil_addr,
            "data_hex": format!("0x{}", hex::encode(fip4_selector("counter()"))),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let out_bytes = hex::decode(call_json["output_hex"].as_str().unwrap().trim_start_matches("0x")).unwrap();
    assert_eq!(decode_returns(&["uint256".into()], &out_bytes).unwrap(), vec!["2"]);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w4_m3_foundry_003_005_006_007_008_and_codex_01() {
    use foundry_config::{FORTITUDE_MAINNET_RPC_URL, builtin_rpc_url};
    use foundry_fortitude::{default_rpc_url_for_chain_id, resolve_fortitude_rpc};

    // 1. FOUNDRY-006: Mainnet RPC host consistency.
    assert_eq!(MAINNET_RPC_URL, "https://rpc.mainnet.fortitude.grexie.com");
    assert_eq!(FORTITUDE_MAINNET_RPC_URL, "https://rpc.mainnet.fortitude.grexie.com");
    assert_eq!(builtin_rpc_url("fortitude"), Some("https://rpc.mainnet.fortitude.grexie.com"));
    assert_eq!(
        resolve_fortitude_rpc(Some("fortitude"), None),
        "https://rpc.mainnet.fortitude.grexie.com"
    );
    assert_eq!(
        default_rpc_url_for_chain_id(Some(4134)),
        "https://rpc.mainnet.fortitude.grexie.com"
    );

    // 2. FOUNDRY-003: Simulation fast path strictly loopback-only; URL userinfo rejected.
    assert!(is_loopback_url("http://127.0.0.1:8545"));
    assert!(is_loopback_url("http://localhost:8545"));
    assert!(is_loopback_url("http://[::1]:8545"));
    assert!(!is_loopback_url("https://rpc.mainnet.fortitude.grexie.com"));
    assert!(!is_loopback_url("https://127.0.0.1.evil.example:8545"));
    assert!(validate_rpc_url("https://user:pass@127.0.0.1:8545").is_err());

    // Codex FOUNDRY-01: banner, anvil_status_json & /status share V18 and ANVIL_VERSION.
    let cfg = FortAnvilConfig { port: 0, chain_id: 4314, ..Default::default() };
    let (router, world_arc, dev_accounts) = build_fortitude_anvil_router(&cfg).unwrap();
    let banner = anvil_banner_lines(&cfg, &dev_accounts, "127.0.0.1:8545".parse().unwrap()).join("\n");
    assert!(
        banner.contains(&format!("v{ANVIL_VERSION}"))
            && !banner.contains("0.9.0-rc1")
            && banner.contains("V18")
    );
    {
        let w = world_arc.lock().unwrap();
        let st_direct = anvil_status_json(cfg.chain_id, &w);
        assert_eq!(st_direct["protocol_version"], 18);
        assert_eq!(st_direct["version"], ANVIL_VERSION);
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let base = format!("http://{local_addr}");
    let client = reqwest::Client::new();

    let st_json: Value =
        client.get(format!("{base}/status")).send().await.unwrap().json().await.unwrap();
    assert_eq!(st_json["version"], ANVIL_VERSION);
    assert_eq!(st_json["protocol_version"], ANVIL_PROTOCOL_VERSION);
    assert_eq!(st_json["protocol_version"], 18);

    // 3. FOUNDRY-005: FIP-100 minimum deploy & call fees (creator_init adds +40 metadata bytes).
    assert_eq!(fip100_min_deploy_fee(10_000, false), 250_000_000_000 + 10_000_000_000);
    assert_eq!(fip100_min_deploy_fee(10_000, true), 250_000_000_000 + 10_040_000_000);
    assert_eq!(fip100_min_call_fee(None), 2_000_000_000_000);
    assert_eq!(fip100_min_call_fee(Some(500)), 100_000_000_000);
    assert_eq!(fip100_min_call_fee(Some(100_500)), 100_500_000_000);

    // 4. FOUNDRY-007: Creator-init authorization + EIP-3529 slot-clear refund + Anvil HTTP 400 + /storage schema.
    let dir = tempfile::tempdir().unwrap();
    let src = r#"
pragma forlica ^0.8.4;

contract InitAndRefund {
    uint256 public val;
    tag32 public owner;

    constructor(uint256 v) {
        owner = msg.sender;
        val = v;
    }

    function setAndClear() external {
        val = 999;
        val = 0;
    }

    function ping() external view returns (uint256) {
        return val;
    }
}
"#;
    let contract = compile_inline(dir.path(), "src/InitAndRefund.for", src, "InitAndRefund");
    let vm = FortitudeVm::new().unwrap();
    let world = Arc::new(Mutex::new(WorldState::new()));
    let mut init_data = vec![0u8; 4];
    encode_value("uint256", "77", false, &mut init_data).unwrap();

    // Deploy with creator_init = true (without running init inside deploy).
    let (addr, _, _) = vm
        .deploy_contract_with_creator_init(
            world.clone(),
            [0x11u8; 32],
            [0x09u8; 32],
            contract.component_wasm.clone(),
            None,
            true,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();

    // Non-creator cannot call init, and creator cannot call non-init while pending_creator_init is true.
    let stranger_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            init_data.clone(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert!(!matches!(stranger_res, ExecOutcome::Success { .. }), "stranger must not run creator_init");
    let creator_non_init_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x11u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            fip4_selector("ping()").to_vec(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert!(!matches!(creator_non_init_res, ExecOutcome::Success { .. }), "non-init must revert while pending_creator_init");

    // Creator succeeds, clearing pending_creator_init, after which anyone can call ping().
    let creator_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x11u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            init_data,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert!(matches!(creator_res, ExecOutcome::Success { .. }));
    let ping_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x22u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            fip4_selector("ping()").to_vec(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match ping_res {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(decode_returns(&["uint256".into()], &output).unwrap(), vec!["77"]);
        }
        other => panic!("ping after init failed: {other:?}"),
    }

    // EIP-3529 slot-clear refund check.
    let refund_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: addr.0,
                caller_tag: [0x11u8; 32],
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            fip4_selector("setAndClear()").to_vec(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert!(matches!(refund_res, ExecOutcome::Success { .. }));

    // Anvil invalid hex returns HTTP 400.
    let bad_hex_resp = client
        .post(format!("{base}/deploy"))
        .json(&json!({ "wasm_hex": "0xZZZZ" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_hex_resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // Anvil /storage/{addr}/{slot} uses value_hex, height, state_root.
    let slot_json: Value = client
        .get(format!("{base}/storage/{}/0x{}", FortAddress([0x33u8; 32]).to_bech32m(), hex::encode([0u8; 32])))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(slot_json.get("value_hex").is_some());
    assert!(slot_json.get("height").is_some());
    assert!(slot_json.get("state_root").is_some());
    server.abort();

    // 5. FOUNDRY-008: Layout normalization never emits `"null"` slot, custom src/test discovery works.
    let normalized = normalize_layout_for_fortscan(&json!({
        "storage": [
            {"name": "owner", "ty": "address", "slot": "0"},
            {"name": "imm", "ty": "uint256"}
        ]
    }));
    let norm_fields = normalized["fields"].as_array().unwrap();
    assert_eq!(norm_fields[0]["slot"], "0");
    assert!(norm_fields[1].get("slot").is_none());

    let custom_proj = tempfile::tempdir().unwrap();
    fs::create_dir_all(custom_proj.path().join("contracts")).unwrap();
    fs::create_dir_all(custom_proj.path().join("spec")).unwrap();
    fs::write(
        custom_proj.path().join("contracts/Boxed.for"),
        "pragma forlica ^0.8.4;\ncontract Boxed { uint256 public x; function set(uint256 v) external { x = v; } }\n",
    )
    .unwrap();
    fs::write(
        custom_proj.path().join("spec/Boxed.t.for"),
        r#"pragma forlica ^0.8.4;
interface IVm {
    function deployArtifact(string memory artifactName, bytes memory initCalldata) external returns (tag32);
}
interface IBoxed {
    function set(uint256 v) external;
    function x() external view returns (uint256);
}
contract BoxedTest {
    IVm internal vm;
    IBoxed b;
    constructor() {
        vm = IVm(tag32(0x0b5579d431c734a07adc70517876916bdfdf36ed1b1fd48c09514f4e41dc24a8));
    }
    function setUp() external {
        tag32 addr = vm.deployArtifact("Boxed", "");
        b = IBoxed(addr);
    }
    function test_set() external { b.set(42); require(b.x() == 42, "bad"); }
}
"#,
    )
    .unwrap();
    let custom_summary = run_forlica_tests(FortTestConfig {
        project_root: custom_proj.path().to_path_buf(),
        src_dir: PathBuf::from("contracts"),
        test_dir: PathBuf::from("spec"),
        fuzz_runs: 4,
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(custom_summary.failed, 0, "custom src/test failures: {:?}", custom_summary.results);
    assert_eq!(custom_summary.passed, 1);
}

/// Regression tests for Fortitude v0.9.2 Audit:
/// - FOUNDRY-001: V17 `q=54` leaf & L2 proof verification succeeds while retired V16 `q=52` fails;
///   `[ZK-005]` + `[ZK-002]` indirect `AssertNeq` validator guards reject 1-hop `Move`/`Prev` bypasses.
/// - FOUNDRY-002: V17 Mode B `ctx:v3:` absorbs `kem_alg` and diverges from retired `ctx:v2:`.
/// - FOUNDRY-003: `deploy_fortitude_contract` includes `DEFAULT_DEPLOY_INIT_FEE` in pre-flight note
///   balance check before Step 1, and `verify_contract_on_fortscan` sends `x-api-key` + `interfaces`
///   + `layout.contract`.
/// - FOUNDRY-004: `deploy_fortitude_contract` and `cast_send_fortitude` fail closed when `/status`
///   fails and `--chain-id` is omitted; `cancel-deferred` is guarded against `in_cloned_init`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v092_audit_foundry_001_002_003_004_regressions() {
    use axum::{Router, extract::State, http::HeaderMap, routing::{get, post}};

    // --- FOUNDRY-001: V17 q=54 L2 verifies; retired V16 q=52 L2 fails ---
    let l2_prog = Fip114Program {
        name: "v17_l2_parity".into(),
        log_rows: 8,
        num_public_blocks: 1,
        num_witness_digests: 0,
        num_merkle_paths: 0,
        ops: vec![Fip114Op::Poseidon2Sponge {
            dom: foundry_fortitude::zk::DOM_SPEND_PK,
            inputs: vec![DigestSrc::Reg(0)],
            out_reg: None,
            bind_pub: Some(0),
            bind_pub_if_active: None,
        }],
    };
    let sk: [F; 8] = std::array::from_fn(|i| F::from_u32(i as u32 + 19));
    let pk = foundry_fortitude::zk::p2_sponge(foundry_fortitude::zk::DOM_SPEND_PK, &[sk]);
    let mut l2_w = Fip114L2Witness::default();
    l2_w.init_regs[0] = sk;
    let contract_addr = [0x9Au8; 32];

    let (pf17, st17, _, vid17) =
        prove_fip114_l2_v2(&l2_prog, &l2_w, &[pk], 4314, &contract_addr, [0xA1; 32]).unwrap();
    assert_eq!(
        verify_fip114_l2_cold_v2(&vid17, &pf17, &st17, 4314, &contract_addr).unwrap(),
        1
    );
    let (pf16, st16, _, vid16) =
        prove_fip114_l2_v2_for_protocol(&l2_prog, &l2_w, &[pk], 4314, &contract_addr, [0xA2; 32], 16)
            .unwrap();
    assert!(
        verify_fip114_l2_cold_v2(&vid16, &pf16, &st16, 4314, &contract_addr).is_err(),
        "FOUNDRY-001: retired V16 q=52 L2 proof MUST fail under V17 q=54 verifier"
    );

    // --- FOUNDRY-001 (`ZK-002`): 1-hop Move(Val -> Reg) -> AssertNeq(Reg, Const >= 2^26) rejected ---
    let indirect_val_neq = Fip114Program {
        name: "zk002_move_val_reg_neq".into(),
        log_rows: 8,
        num_public_blocks: 1,
        num_witness_digests: 0,
        num_merkle_paths: 0,
        ops: vec![
            Fip114Op::Move {
                src: DigestSrc::Val(0),
                out_reg: Some(0),
                bind_pub: None,
                bind_pub_if_active: None,
            },
            Fip114Op::AssertNeq {
                lhs: DigestSrc::Reg(0),
                rhs: DigestSrc::Const(1u32 << 27),
            },
        ],
    };
    assert!(
        indirect_val_neq.validate().is_err(),
        "FOUNDRY-001/ZK-002: Move(Val -> Reg); AssertNeq(Reg, Const >= 2^26) must fail validation"
    );

    // --- FOUNDRY-002: V17 Mode B v3 context binds kem_alg ---
    let ctx_v3 = compute_custody_transform_context_hash_v3_raw(
        4314,
        &[0x11u8; 32],
        &contract_addr,
        &[[0x22u8; 32]],
        false,
        &[[0x33u8; 32]],
        &[([0x44u8; 32], KEM_ALG_ML_KEM_1024, &[0x55u8; 1568], [1, 2, 3, 4], [0x66u8; 32], &[0x77u8; 144])],
        0,
    )
    .unwrap();
    let ctx_v2 = compute_custody_transform_context_hash_v2_raw(
        4314,
        &[0x11u8; 32],
        &contract_addr,
        &[[0x22u8; 32]],
        false,
        &[[0x33u8; 32]],
        &[([0x44u8; 32], &[0x55u8; 1568], [1, 2, 3, 4], [0x66u8; 32], &[0x77u8; 144])],
        0,
    )
    .unwrap();
    assert_ne!(ctx_v3, ctx_v2);

    // --- FOUNDRY-003 (part A): DEFAULT_DEPLOY_INIT_FEE included in pre-flight note check ---
    assert_eq!(DEFAULT_DEPLOY_INIT_FEE, 5_000_000_000_000);
    let deploy_fee = fip100_min_deploy_fee(10_000, true);
    assert_eq!(fip100_required_deploy_note_balance(deploy_fee, false), deploy_fee);
    assert_eq!(
        fip100_required_deploy_note_balance(deploy_fee, true),
        deploy_fee + DEFAULT_DEPLOY_INIT_FEE
    );
    // A note covering deploy_fee alone (but < deploy_fee + DEFAULT_DEPLOY_INIT_FEE) MUST fail
    // pre-flight note discovery when init_calldata is present!
    let scan_out = format!(
        "leaf=3 value={} cm=00 spent=false\n",
        deploy_fee + DEFAULT_DEPLOY_INIT_FEE - 1
    );
    assert_eq!(
        parse_spendable_leaf_index(&scan_out, fip100_required_deploy_note_balance(deploy_fee, true)),
        None,
        "FOUNDRY-003: note short of deploy_fee + DEFAULT_DEPLOY_INIT_FEE must fail pre-flight check"
    );
    assert_eq!(
        parse_spendable_leaf_index(&scan_out, fip100_required_deploy_note_balance(deploy_fee, false)),
        Some(3)
    );

    // End-to-end pre-flight abort BEFORE Step 1 (`fort deploy`) via local mock /status + mock `fort`!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let preflight_dir = tempfile::tempdir().unwrap();
        let src = r#"
pragma forlica ^0.8.7;
contract InitBox {
    uint256 public v;
    constructor(uint256 initVal) { v = initVal; }
}
"#;
        let compiled = compile_inline(preflight_dir.path(), "src/InitBox.for", src, "InitBox");
        let min_deploy_fee = fip100_min_deploy_fee(compiled.component_wasm.len(), true);
        let wallet_path = preflight_dir.path().join("deployer.json");
        fs::write(&wallet_path, "{}").unwrap();
        let step1_marker = preflight_dir.path().join("step1_deploy_invoked");
        let mock_fort = preflight_dir.path().join("fort");
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"scan\" ]; then\n  echo \"leaf=9 value={} cm=aa spent=false\"\n  exit 0\nfi\nif [ \"$1\" = \"deploy\" ]; then\n  touch \"{}\"\n  exit 0\nfi\nexit 1\n",
            min_deploy_fee + DEFAULT_DEPLOY_INIT_FEE - 1,
            step1_marker.display()
        );
        fs::write(&mock_fort, script).unwrap();
        let mut perms = fs::metadata(&mock_fort).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&mock_fort, perms).unwrap();

        // Start mock non-simulation RPC serving `/status` with `chain_id: 4314`.
        let status_app = Router::new().route(
            "/status",
            get(|| async { axum::Json(json!({ "chain_id": 4314, "simulation": false })) }),
        );
        let status_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let status_addr = status_listener.local_addr().unwrap();
        let status_srv = tokio::spawn(async move {
            axum::serve(status_listener, status_app).await.unwrap();
        });

        // Verify `discover_spendable_leaf_index` rejects the note using the exact combined threshold.
        let disc_err = discover_spendable_leaf_index(
            &mock_fort,
            &wallet_path,
            &format!("http://{status_addr}"),
            4314,
            fip100_required_deploy_note_balance(min_deploy_fee, true),
        );
        assert!(
            disc_err.is_err(),
            "FOUNDRY-003: pre-flight note discovery MUST reject note covering only deploy_fee"
        );
        assert!(
            !step1_marker.exists(),
            "FOUNDRY-003: Step 1 `fort deploy` MUST NOT be invoked when balance < deploy_fee + DEFAULT_DEPLOY_INIT_FEE"
        );
        status_srv.abort();
    }

    // --- FOUNDRY-003 (part B): Fortscan verify sends `x-api-key`, `interfaces`, and `layout.contract` ---
    let verify_proj = tempfile::tempdir().unwrap();
    let verify_src = r#"
pragma forlica ^0.8.7;
contract VerifyMeta {
    uint256 public count;
    function inc() external { count += 1; }
}
"#;
    fs::create_dir_all(verify_proj.path().join("src")).unwrap();
    fs::write(verify_proj.path().join("src/VerifyMeta.for"), verify_src).unwrap();

    #[derive(Clone, Default)]
    struct CapturedVerify {
        x_api_key: Arc<Mutex<Option<String>>>,
        authorization: Arc<Mutex<Option<String>>>,
        body: Arc<Mutex<Option<Value>>>,
    }
    let captured = CapturedVerify::default();
    let verify_app = Router::new()
        .route(
            "/api/v1/verify",
            post(|State(cap): State<CapturedVerify>, headers: HeaderMap, axum::Json(body): axum::Json<Value>| async move {
                *cap.x_api_key.lock().unwrap() = headers
                    .get("x-api-key")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                *cap.authorization.lock().unwrap() = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                *cap.body.lock().unwrap() = Some(body);
                axum::Json(json!({ "verified": true }))
            }),
        )
        .with_state(captured.clone());
    let verify_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let verify_addr = verify_listener.local_addr().unwrap();
    let verify_srv = tokio::spawn(async move {
        axum::serve(verify_listener, verify_app).await.unwrap();
    });

    let vresp = verify_contract_on_fortscan(FortscanVerifyRequest {
        project_root: verify_proj.path().to_path_buf(),
        address: FortAddress([0x5Au8; 32]).to_bech32m(),
        source_path: PathBuf::from("src/VerifyMeta.for"),
        contract_name: Some("VerifyMeta".into()),
        rpc_url: None,
        chain_id: Some(4314),
        fortscan_url: Some(format!("http://{verify_addr}")),
        api_key: Some("fs_live_test_key_12345".into()),
        storage: "slots".into(),
        compiler: None,
        expected_compiler_version: None,
        compiler_sha256: None,
        include_paths: vec![],
        init_args_hex: None,
        deploy_height: None,
        deploy_tx: None,
        skip_onchain_check: true,
    })
    .await
    .expect("FOUNDRY-003: verify_contract_on_fortscan against mock server must succeed");
    assert!(vresp.verified);
    assert_eq!(
        captured.x_api_key.lock().unwrap().as_deref(),
        Some("fs_live_test_key_12345"),
        "FOUNDRY-003: must send x-api-key header"
    );
    assert_eq!(
        captured.authorization.lock().unwrap().as_deref(),
        None,
        "FOUNDRY-003: must NOT send Authorization: Bearer header"
    );
    let sent_body = captured.body.lock().unwrap().clone().unwrap();
    let interfaces = sent_body
        .get("interfaces")
        .and_then(|v| v.as_array())
        .expect("FOUNDRY-003: payload must contain interfaces array");
    assert!(
        interfaces.iter().any(|v| v.as_str() == Some("FRC165")),
        "FOUNDRY-003: interfaces must include FRC165, got {interfaces:?}"
    );
    assert_eq!(
        sent_body.get("layout").and_then(|l| l.get("contract")).and_then(|v| v.as_str()),
        Some("VerifyMeta"),
        "FOUNDRY-003: layout.contract must be populated"
    );
    verify_srv.abort();

    // --- FOUNDRY-004: Fail-closed chain_id when /status fails and --chain-id is omitted ---
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_url = format!("http://{}", dead_listener.local_addr().unwrap());
    drop(dead_listener);

    let compiled_meta = compile_inline(verify_proj.path(), "src/VerifyMeta.for", verify_src, "VerifyMeta");
    let deploy_err = deploy_fortitude_contract(FortDeployRequest {
        project_root: verify_proj.path().to_path_buf(),
        rpc_url: dead_url.clone(),
        chain_id: None,
        wallet: None,
        leaf_index: None,
        contract: compiled_meta.clone(),
        constructor_args: vec![],
        deploy_salt: None,
        gas_limit: None,
        fee: None,
        creator_init: true,
        broadcast: false,
        verify: false,
        fortscan_url: None,
        fortscan_api_key: None,
    })
    .await;
    assert!(
        deploy_err.is_err(),
        "FOUNDRY-004: deploy_fortitude_contract MUST fail closed when /status fails and chain_id is None"
    );
    // Explicit chain_id MUST succeed in dry-run even when /status is unreachable.
    let dry_ok = deploy_fortitude_contract(FortDeployRequest {
        project_root: verify_proj.path().to_path_buf(),
        rpc_url: dead_url.clone(),
        chain_id: Some(4134),
        wallet: None,
        leaf_index: None,
        contract: compiled_meta,
        constructor_args: vec![],
        deploy_salt: None,
        gas_limit: None,
        fee: None,
        creator_init: true,
        broadcast: false,
        verify: false,
        fortscan_url: None,
        fortscan_api_key: None,
    })
    .await
    .expect("explicit chain_id dry-run must succeed");
    assert_eq!(dry_ok.chain_id, 4134);

    // `cast_send_fortitude` must also fail closed when `/status` fails and `chain_id` is `None`.
    let send_err = cast_send_fortitude(
        verify_proj.path(),
        &dead_url,
        None,
        Some("deployer"),
        Some(0),
        &FortAddress([0x5Au8; 32]).to_bech32m(),
        Some("inc()"),
        &[],
        false,
        None,
    )
    .await;
    assert!(
        send_err.is_err(),
        "FOUNDRY-004: cast_send_fortitude MUST fail closed when /status fails and chain_id is None"
    );
}

/// Regression test for Fortitude `v0.9.4` native `tag40` (`ft1...` Base36) / `bytes40` / `address`,
/// canonical FRC-165 interface IDs, and final Maranaia `Chain 4314` genesis hash.
#[tokio::test]
async fn v094_tag40_vm_enforcement_frc165_and_maranaia_genesis_hash() {
    use foundry_fortitude::{
        MARANAIA_GENESIS_HASH_HEX,
        abi::{
            IFRC20_INTERFACE_ID, IFRC20_PUSH_INTERFACE_ID, IFRC20_RECEIVER_INTERFACE_ID,
            SEL_FRC20_BALANCE_OF, SEL_FRC20_TRANSFER, encode_call_for_contract,
        },
        address::Tag40,
    };

    assert_eq!(
        MARANAIA_GENESIS_HASH_HEX,
        "c75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7"
    );

    let dir = tempfile::tempdir().unwrap();
    let token_src = r#"
pragma forlica ^0.9.0;

interface IFRC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

interface IFRC20 {
    event Transfer(tag40 indexed from, tag40 indexed to, uint256 value);
    event Approval(tag40 indexed owner, tag40 indexed spender, uint256 value);
    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
    function iconUrl() external view returns (string memory);
    function totalSupply() external view returns (uint256);
    function balanceOf(tag40 owner) external view returns (uint256);
    function transfer(tag40 to, uint256 amount) external returns (bool);
    function approve(tag40 spender, uint256 amount) external returns (bool);
    function allowance(tag40 owner, tag40 spender) external view returns (uint256);
    function transferFrom(tag40 from, tag40 to, uint256 amount) external returns (bool);
}

interface IFRC20Receiver {
    function onFRC20Received(bytes40 from, uint256 amount, bytes memory data) external returns (bytes4);
}

interface IFRC20Push {
    function transferAndCall(address to, uint256 amount, bytes memory data) external returns (bool);
}

contract Tag40Token is IFRC20, IFRC20Push, IFRC165 {
    bytes4 private constant OK = bytes4(0x150b7a02);
    string public name;
    string public symbol;
    uint8 public decimals;
    string public iconUrl;
    uint256 public totalSupply;
    mapping(tag40 => uint256) public balanceOf;
    mapping(tag40 => mapping(tag40 => uint256)) public allowance;

    constructor(tag40 holder, uint256 supply) {
        name = "Tag40";
        symbol = "T40";
        decimals = 18;
        iconUrl = "";
        totalSupply = supply;
        balanceOf[holder] = supply;
    }

    function transfer(tag40 to, uint256 amount) external returns (bool) {
        require(to != tag40(0) && balanceOf[msg.sender] >= amount, "bal");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }

    function approve(tag40 spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transferFrom(tag40 from, tag40 to, uint256 amount) external returns (bool) {
        require(allowance[from][msg.sender] >= amount && balanceOf[from] >= amount, "bal");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }

    function transferAndCall(address to, uint256 amount, bytes memory data) external returns (bool) {
        require(to != address(0) && balanceOf[msg.sender] >= amount, "bal");
        tag40 toTag = tag40.forSelf(to);
        balanceOf[msg.sender] -= amount;
        balanceOf[toTag] += amount;
        require(IFRC20Receiver(to).onFRC20Received(bytes40(msg.sender), amount, data) == OK, "rej");
        return true;
    }
}
"#;
    let recv_src = r#"
pragma forlica ^0.9.0;

interface IFRC165 {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
}

interface IFRC20Receiver {
    function onFRC20Received(bytes40 from, uint256 amount, bytes memory data) external returns (bytes4);
}

contract Tag40Receiver is IFRC20Receiver, IFRC165 {
    bytes public lastFrom;
    uint256 public lastAmount;

    function onFRC20Received(bytes40 from, uint256 amount, bytes memory) external returns (bytes4) {
        lastFrom = abi.encode(from);
        lastAmount = amount;
        return bytes4(0x150b7a02);
    }
}
"#;

    let token_c = compile_inline(dir.path(), "src/Tag40Token.for", token_src, "Tag40Token");
    let recv_c = compile_inline(dir.path(), "src/Tag40Receiver.for", recv_src, "Tag40Receiver");

    // Verify compiled FRC-165 interface IDs match canonical v0.9.4 constants
    assert!(
        token_c
            .abi
            .interface_ids
            .iter()
            .any(|(n, id)| n == "IFRC20" && id == &format!("0x{}", hex::encode(IFRC20_INTERFACE_ID)))
    );
    assert!(
        token_c.abi.interface_ids.iter().any(|(n, id)| n == "IFRC20Push"
            && id == &format!("0x{}", hex::encode(IFRC20_PUSH_INTERFACE_ID)))
    );
    assert!(
        recv_c.abi.interface_ids.iter().any(|(n, id)| n == "IFRC20Receiver"
            && id == &format!("0x{}", hex::encode(IFRC20_RECEIVER_INTERFACE_ID)))
    );

    let vm = FortitudeVm::new().unwrap();
    let world = Arc::new(Mutex::new(WorldState::new()));
    let chain_id = world.lock().unwrap().chain_id;
    let deployer = [0x11u8; 32];
    let bob_raw = [0x22u8; 32];
    let salt_tok = [0x01u8; 32];
    let code_hash_tok = sha3_256(&token_c.component_wasm);
    let pred_tok = FortAddress::derive_contract(&deployer, &salt_tok, &code_hash_tok);

    let alice_tag = Tag40::derive(deployer, chain_id, pred_tok);
    let bob_tag = Tag40::derive(bob_raw, chain_id, pred_tok);
    let wrong_contract_tag = Tag40::derive(bob_raw, chain_id, FortAddress([0xEEu8; 32]));
    let wrong_chain_tag = Tag40::derive(bob_raw, 4134, pred_tok);

    let mut init_tok = vec![0u8; 4];
    encode_value("tag40", &alice_tag.to_base36(), false, &mut init_tok).unwrap();
    encode_value("uint256", "1000", false, &mut init_tok).unwrap();

    let (tok_addr, _, init_res) = vm
        .deploy_contract(
            world.clone(),
            deployer,
            salt_tok,
            token_c.component_wasm,
            Some(init_tok),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert_eq!(tok_addr, pred_tok);
    assert!(matches!(init_res, Some(ExecOutcome::Success { .. })));

    let (recv_addr, _, _) = vm
        .deploy_contract(
            world.clone(),
            deployer,
            [0x02u8; 32],
            recv_c.component_wasm,
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();

    let xfer_sig = ParsedSignature::parse("transfer(tag40,uint256)(bool)").unwrap();
    assert_eq!(xfer_sig.selector(), SEL_FRC20_TRANSFER);

    // Wrong-contract and wrong-chain tag40 MUST revert on-chain inside FortitudeVm
    for bad_tag in [wrong_contract_tag, wrong_chain_tag] {
        let bad_pl = encode_call(&xfer_sig, &[bad_tag.to_base36(), "100".into()]).unwrap();
        let res = vm
            .execute_call(
                world.clone(),
                CallFrame {
                    contract_address: tok_addr.0,
                    caller_tag: deployer,
                    disclosed_value: None,
                    attached_value_commitment: [0u8; 32],
                    is_static: false,
                    depth: 0,
                },
                bad_pl,
                DEFAULT_TEST_FUEL,
            )
            .await
            .unwrap();
        assert!(
            matches!(res, ExecOutcome::Reverted { .. }),
            "wrong-contract/chain tag40 MUST revert on-chain, got {res:?}"
        );
    }

    // Valid tag40 transfer succeeds
    let ok_pl = encode_call_for_contract(
        &xfer_sig,
        &[bob_tag.to_base36(), "250".into()],
        chain_id,
        tok_addr,
    )
    .unwrap();
    let ok_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: tok_addr.0,
                caller_tag: deployer,
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            ok_pl,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert!(matches!(ok_res, ExecOutcome::Success { .. }));

    // balanceOf(tag40) returns 250 for Bob
    let bal_sig = ParsedSignature::parse("balanceOf(tag40)(uint256)").unwrap();
    assert_eq!(bal_sig.selector(), SEL_FRC20_BALANCE_OF);
    let bal_pl = encode_call_for_contract(&bal_sig, &[bob_tag.to_base36()], chain_id, tok_addr).unwrap();
    let bal_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: tok_addr.0,
                caller_tag: deployer,
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            bal_pl,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match bal_res {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(decode_returns(&["uint256".into()], &output).unwrap(), vec!["250"]);
        }
        other => panic!("balanceOf failed: {other:?}"),
    }

    // transferAndCall(address,uint256,bytes) -> onFRC20Received(bytes40,uint256,bytes)
    let push_sig = ParsedSignature::parse("transferAndCall(address,uint256,bytes)(bool)").unwrap();
    let push_pl = encode_call(
        &push_sig,
        &[recv_addr.to_bech32m(), "150".into(), "0xdeadbeef".into()],
    )
    .unwrap();
    let push_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: tok_addr.0,
                caller_tag: deployer,
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            push_pl,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert!(matches!(push_res, ExecOutcome::Success { .. }));

    let last_from_res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: recv_addr.0,
                caller_tag: deployer,
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            fip4_selector("lastFrom()").to_vec(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match last_from_res {
        ExecOutcome::Success { output, .. } => {
            let decoded = decode_returns(&["bytes".into()], &output).unwrap();
            let raw_hex = decoded[0].strip_prefix("0x").unwrap();
            let raw_bytes = hex::decode(raw_hex).unwrap();
            assert_eq!(raw_bytes.as_slice(), alice_tag.0.as_slice());
        }
        other => panic!("lastFrom failed: {other:?}"),
    }
}

/// Regression test for Fortitude `v0.9.5` (Protocol `V18`):
/// - `ANVIL_PROTOCOL_VERSION == 18`, `ANVIL_VERSION == "0.9.5"`, `ANVIL_MIN_SDK_VERSION == "0.9.5"`,
///   `MAX_DEPLOY_CODE_BYTES == 131_072`, `MAX_DELEGATE_PAYLOAD_BYTES == 524_288`, and
///   `MARANAIA_GENESIS_HASH_HEX`.
/// - `FORTCODE` read-only code-hash query on `L1_SPONSOR_REG` via both `staticCall` and
///   `callContract` (deployed contract hash, undeployed zero hash, value rejection, and
///   non-`FORTCODE` `staticCall` rejection).
/// - `delegatecall` forwarding > 64 KiB (70 KiB) payloads under Protocol V18's 512 KiB cap.
#[tokio::test]
async fn v095_v18_fortcode_query_and_512kib_delegate_payload_cap() {
    use foundry_fortitude::{
        MAINNET_CHAIN_ID, MARANAIA_ALLOCATIONS_ROOT_HEX, MARANAIA_CHAIN_ID,
        MARANAIA_GENESIS_HASH_HEX,
        anvil::ANVIL_MIN_SDK_VERSION,
        bug_bounty_proxy_address_for_chain,
        crypto::{MAX_DELEGATE_PAYLOAD_BYTES, l1_sponsor_registry_address},
        grexie_authority_registry_address_for_chain,
    };

    assert_eq!(ANVIL_PROTOCOL_VERSION, 18);
    assert_eq!(ANVIL_VERSION, "0.9.5");
    assert_eq!(ANVIL_MIN_SDK_VERSION, "0.9.5");
    assert_eq!(MAX_DEPLOY_CODE_BYTES, 131_072);
    assert_eq!(MAX_DELEGATE_PAYLOAD_BYTES, 524_288);
    assert_eq!(
        MARANAIA_GENESIS_HASH_HEX,
        "c75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7"
    );
    assert_eq!(
        MARANAIA_ALLOCATIONS_ROOT_HEX,
        "4f415fce0b83400ea5f98136779969e00de39e0bc4a63133177c9ebaf0995dc8"
    );
    assert_eq!(
        grexie_authority_registry_address_for_chain(MAINNET_CHAIN_ID).to_bech32m(),
        "fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c"
    );
    assert_eq!(
        grexie_authority_registry_address_for_chain(MARANAIA_CHAIN_ID).to_bech32m(),
        "fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8"
    );
    assert_eq!(
        bug_bounty_proxy_address_for_chain(MAINNET_CHAIN_ID).to_bech32m(),
        "fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96"
    );
    assert_eq!(
        bug_bounty_proxy_address_for_chain(MARANAIA_CHAIN_ID).to_bech32m(),
        "fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre"
    );
    assert_eq!(
        hex::encode(l1_sponsor_registry_address()),
        "06e1b3bcad723b6dc1ac0fdd62184577f3996f9c8144bb19e163c2ea8317b627"
    );

    let dir = tempfile::tempdir().unwrap();
    let probe_src = r#"
pragma forlica ^0.9.0;

contract V18Probe {
    function _l1() internal pure returns (address) {
        return address(bytes32(0x06e1b3bcad723b6dc1ac0fdd62184577f3996f9c8144bb19e163c2ea8317b627));
    }

    function queryCodeHashStatic(address target) external view returns (bytes32) {
        bytes memory rt = staticCall(_l1(), abi.encodePacked("FORTCODE", target));
        require(rt.length == 32, "bad FORTCODE len");
        return abi.decode(rt, (bytes32));
    }

    function queryCodeHashCall(address target) external returns (bytes32) {
        bytes memory rt = callContract(_l1(), abi.encodePacked("FORTCODE", target), 0);
        require(rt.length == 32, "bad FORTCODE len");
        return abi.decode(rt, (bytes32));
    }

    function queryCodeHashWithValue(address target) external returns (bytes32) {
        bytes memory rt = callContract(_l1(), abi.encodePacked("FORTCODE", target), 1);
        return abi.decode(rt, (bytes32));
    }

    function queryBadL1Static() external view returns (bytes memory) {
        return staticCall(_l1(), abi.encodePacked("FORT103F", bytes32(0)));
    }
}

contract LargeEchoImpl {
    fallback() external returns (bytes memory) {
        return abi.encode(msg.data.length);
    }
}

contract LargeDelegateProxy {
    bytes32 public impl;

    constructor(address initialImpl) {
        impl = bytes32(initialImpl);
    }

    fallback() external returns (bytes memory) {
        return delegatecall(impl, msg.data);
    }
}
"#;
    let probe_c = compile_inline(dir.path(), "src/V18Probe.for", probe_src, "V18Probe");
    let echo_c = compile_inline(dir.path(), "src/V18Probe.for", probe_src, "LargeEchoImpl");
    let proxy_c = compile_inline(dir.path(), "src/V18Probe.for", probe_src, "LargeDelegateProxy");

    let vm = FortitudeVm::new().unwrap();
    let world = Arc::new(Mutex::new(WorldState::new()));
    let deployer = [0x18u8; 32];

    let (probe_addr, probe_hash, _) = vm
        .deploy_contract(
            world.clone(),
            deployer,
            [1u8; 32],
            probe_c.component_wasm,
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    let (echo_addr, echo_hash, _) = vm
        .deploy_contract(
            world.clone(),
            deployer,
            [2u8; 32],
            echo_c.component_wasm,
            None,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    let mut proxy_init = foundry_fortitude::crypto::INIT_SELECTOR.to_vec();
    proxy_init.extend_from_slice(&echo_addr.0);
    let (proxy_addr, _, proxy_init_out) = vm
        .deploy_contract(
            world.clone(),
            deployer,
            [3u8; 32],
            proxy_c.component_wasm,
            Some(proxy_init),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    assert!(matches!(proxy_init_out, Some(ExecOutcome::Success { .. })));

    // 1. FORTCODE staticCall returns exact deployed code_hash.
    let q_static = ParsedSignature::parse("queryCodeHashStatic(address)(bytes32)").unwrap();
    let pl_deployed = encode_call(&q_static, &[echo_addr.to_bech32m()]).unwrap();
    let res = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: probe_addr.0,
                caller_tag: deployer,
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            pl_deployed,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match res {
        ExecOutcome::Success { output, .. } => assert_eq!(output.as_slice(), echo_hash.as_slice()),
        other => panic!("FORTCODE staticCall for deployed contract failed: {other:?}"),
    }

    // 2. FORTCODE staticCall for undeployed address returns 32 zero bytes.
    let undeployed = FortAddress([0xeeu8; 32]);
    let pl_empty = encode_call(&q_static, &[undeployed.to_bech32m()]).unwrap();
    let res_empty = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: probe_addr.0,
                caller_tag: deployer,
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            pl_empty,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match res_empty {
        ExecOutcome::Success { output, .. } => assert_eq!(output.as_slice(), &[0u8; 32]),
        other => panic!("FORTCODE staticCall for undeployed contract failed: {other:?}"),
    }

    // 3. FORTCODE callContract with value=0 returns exact deployed code_hash.
    let q_call = ParsedSignature::parse("queryCodeHashCall(address)(bytes32)").unwrap();
    let pl_call = encode_call(&q_call, &[probe_addr.to_bech32m()]).unwrap();
    let res_call = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: probe_addr.0,
                caller_tag: deployer,
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            pl_call,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match res_call {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(output.as_slice(), probe_hash.as_slice());
        }
        other => panic!("FORTCODE callContract failed: {other:?}"),
    }

    // 4. FORTCODE callContract with value > 0 MUST revert.
    let q_val = ParsedSignature::parse("queryCodeHashWithValue(address)(bytes32)").unwrap();
    let pl_val = encode_call(&q_val, &[echo_addr.to_bech32m()]).unwrap();
    let res_val = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: probe_addr.0,
                caller_tag: deployer,
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            pl_val,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match res_val {
        ExecOutcome::Reverted { reason, .. } => {
            assert!(
                reason.contains("FORTCODE code-hash query must not attach value"),
                "unexpected revert reason: {reason}"
            );
        }
        other => panic!("FORTCODE with value > 0 must revert, got {other:?}"),
    }

    // 5. Non-FORTCODE staticCall to L1_SPONSOR_REG MUST revert.
    let res_bad = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: probe_addr.0,
                caller_tag: deployer,
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: true,
                depth: 0,
            },
            fip4_selector("queryBadL1Static()").to_vec(),
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match res_bad {
        ExecOutcome::Reverted { reason, .. } => {
            assert!(
                reason.contains("L1 sponsor registry mutation forbidden"),
                "unexpected revert reason: {reason}"
            );
        }
        other => panic!("non-FORTCODE staticCall to L1_SPONSOR_REG must revert, got {other:?}"),
    }

    // 6. V18 delegate-call accepts > 64 KiB payload (70 KiB <= 512 KiB).
    let mut large_payload = vec![0x42u8; 70_000];
    // Avoid reserved 0x00000000 init selector prefix.
    large_payload[..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let res_large = vm
        .execute_call(
            world.clone(),
            CallFrame {
                contract_address: proxy_addr.0,
                caller_tag: deployer,
                disclosed_value: None,
                attached_value_commitment: [0u8; 32],
                is_static: false,
                depth: 0,
            },
            large_payload,
            DEFAULT_TEST_FUEL,
        )
        .await
        .unwrap();
    match res_large {
        ExecOutcome::Success { output, .. } => {
            assert_eq!(decode_returns(&["uint64".into()], &output).unwrap(), vec!["70000"]);
        }
        other => panic!("70 KiB V18 delegatecall must succeed, got {other:?}"),
    }
}
