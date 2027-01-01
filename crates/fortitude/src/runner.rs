//! Native Forlica test, property fuzzing, and stateful invariant runner (`forge test --network fortitude`).

use crate::{
    abi::{
        ForcAbiEntry, canonical_type, encode_value, i256_le_to_decimal, split_array_suffix,
        split_top_level_types, u256_le_to_decimal,
    },
    address::{FortAddress, Tag40, encode_tag40_base36},
    compiler::{CompiledForlicaContract, ForcSettings, compile_forlica_file, discover_forlica_sources},
    vm::{CallFrame, DEFAULT_TEST_FUEL, ExecOutcome, FortitudeVm, WorldState},
};
use eyre::{Context, Result};
use globset::{Glob, GlobMatcher};
use rand::{Rng, SeedableRng, rngs::StdRng};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Instant,
};

#[derive(Debug, Clone)]
pub struct FortTestConfig {
    pub project_root: PathBuf,
    pub src_dir: PathBuf,
    pub test_dir: PathBuf,
    pub match_test: Option<String>,
    pub match_contract: Option<String>,
    pub match_path: Option<String>,
    pub fuzz_runs: u32,
    pub fuzz_seed: u64,
    pub fuel_limit: u64,
    pub settings: ForcSettings,
    pub json: bool,
}

impl Default for FortTestConfig {
    fn default() -> Self {
        Self {
            project_root: PathBuf::from("."),
            src_dir: PathBuf::from("src"),
            test_dir: PathBuf::from("test"),
            match_test: None,
            match_contract: None,
            match_path: None,
            fuzz_runs: 64,
            fuzz_seed: 0x464f_5254_5f46_555a, // "FORT_FUZ"
            fuel_limit: DEFAULT_TEST_FUEL,
            settings: ForcSettings::default(),
            json: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FortTestCaseResult {
    pub contract: String,
    pub source: String,
    pub name: String,
    pub signature: String,
    pub passed: bool,
    pub fuzz_runs: Option<u32>,
    pub fuel_used: u64,
    pub duration_ms: f64,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FortTestSuiteSummary {
    pub results: Vec<FortTestCaseResult>,
    pub passed: usize,
    pub failed: usize,
    pub duration_ms: f64,
}

fn compile_regex_filter(label: &str, pattern: Option<&str>) -> Result<Option<Regex>> {
    pattern
        .map(|pat| {
            Regex::new(pat)
                .map_err(|e| eyre::eyre!("invalid regex for `{label}` filter `{pat}`: {e}"))
        })
        .transpose()
}

fn compile_path_filter(pattern: Option<&str>) -> Result<Option<GlobMatcher>> {
    pattern
        .map(|pat| {
            // Support both exact globs (e.g. `test/*.t.for`, `**/Counter.t.for`) and plain
            // path prefixes/substrings when no glob metacharacters are present.
            let has_glob = pat.contains(['*', '?', '[', '{']);
            let glob_pat = if has_glob { pat.to_string() } else { format!("*{pat}*") };
            Glob::new(&glob_pat)
                .map(|g| g.compile_matcher())
                .wrap_err_with(|| format!("invalid glob for `--match-path` filter: `{pat}`"))
        })
        .transpose()
}

fn is_test_entry(name: &str) -> bool {
    name.starts_with("test") || name.starts_with("Test")
}

fn is_invariant_entry(name: &str) -> bool {
    name.starts_with("invariant") || name.starts_with("Invariant")
}

fn is_handler_candidate(e: &ForcAbiEntry) -> bool {
    e.kind == "function"
        && e.name != "setUp"
        && e.name != "initVm"
        && !is_test_entry(&e.name)
        && !is_invariant_entry(&e.name)
        && !e.name.starts_with("assert")
        && !matches!(e.mutability.as_str(), "view" | "pure")
}

/// Discovers, compiles, and runs all matching Forlica `.for` test suites (unit, `testFuzz_*`,
/// and `invariant*`) in-process using [`FortitudeVm`] with full Fortitude cheatcodes enabled.
pub async fn run_forlica_tests(cfg: FortTestConfig) -> Result<FortTestSuiteSummary> {
    let suite_start = Instant::now();

    let match_test_re = compile_regex_filter("--match-test", cfg.match_test.as_deref())?;
    let match_contract_re = compile_regex_filter("--match-contract", cfg.match_contract.as_deref())?;
    let match_path_glob = compile_path_filter(cfg.match_path.as_deref())?;
    let any_filter = match_test_re.is_some() || match_contract_re.is_some() || match_path_glob.is_some();

    let vm = FortitudeVm::new()?;

    // Compile both configured `src` (for `vm.deployArtifact(...)`) and `test` directories.
    let mut all_sources = Vec::new();
    let mut seen_dirs = std::collections::BTreeSet::new();
    for dir in [&cfg.src_dir, &cfg.test_dir] {
        let p = if dir.is_absolute() { dir.clone() } else { cfg.project_root.join(dir) };
        if p.exists() && seen_dirs.insert(p.clone()) {
            all_sources.extend(discover_forlica_sources(&p)?);
        }
    }

    let mut test_contracts: Vec<CompiledForlicaContract> = Vec::new();
    for abs in all_sources {
        let rel = abs.strip_prefix(&cfg.project_root).unwrap_or(&abs).to_path_buf();
        let rel_norm = rel.to_string_lossy().replace('\\', "/");
        let compiled_list =
            compile_forlica_file(&cfg.project_root, &abs, &rel, &cfg.settings, None)?;
        for c in compiled_list {
            vm.register_artifact(c.clone());
            if c.is_test {
                if let Some(ref glob) = match_path_glob
                    && !glob.is_match(&rel_norm)
                {
                    continue;
                }
                if let Some(ref re) = match_contract_re
                    && !re.is_match(&c.contract_name)
                {
                    continue;
                }
                test_contracts.push(c);
            }
        }
    }

    let mut results = Vec::new();
    let mut passed = 0usize;
    let mut failed = 0usize;

    for tc in &test_contracts {
        let init_entry = tc.abi.entries.iter().find(|e| e.kind == "constructor" && e.inputs.is_empty());
        let setup_entry = tc
            .abi
            .entries
            .iter()
            .find(|e| e.kind == "function" && e.name == "setUp" && e.inputs.is_empty());

        let handlers: Vec<&ForcAbiEntry> =
            tc.abi.entries.iter().filter(|e| is_handler_candidate(e)).collect();

        let tests: Vec<&ForcAbiEntry> = tc
            .abi
            .entries
            .iter()
            .filter(|e| {
                e.kind == "function"
                    && (is_test_entry(&e.name) || is_invariant_entry(&e.name))
                    && match_test_re
                        .as_ref()
                        .is_none_or(|re| re.is_match(&e.name) || re.is_match(&e.signature))
            })
            .collect();

        if tests.is_empty() {
            continue;
        }

        if !cfg.json {
            println!(
                "Ran {} test(s) for {} ({}, {} bytes WASI P2):",
                tests.len(),
                tc.contract_name,
                tc.source.display(),
                tc.component_wasm.len()
            );
        }

        for entry in tests {
            let t0 = Instant::now();
            let is_invariant = is_invariant_entry(&entry.name);
            let is_fuzz = !is_invariant && !entry.inputs.is_empty();
            let runs = if is_fuzz {
                cfg.fuzz_runs.max(1)
            } else if is_invariant && !handlers.is_empty() {
                cfg.fuzz_runs.clamp(1, 32)
            } else {
                1
            };
            let expect_fail =
                !is_invariant && (entry.name.starts_with("testFail") || entry.name.starts_with("test_fail"));
            let sel = parse_selector(&entry.selector);
            let mut rng = StdRng::seed_from_u64(cfg.fuzz_seed);

            let mut case_ok = true;
            let mut total_fuel = 0u64;
            let mut fail_reason: Option<String> = None;

            if is_invariant && !entry.inputs.is_empty() {
                case_ok = false;
                fail_reason = Some(format!(
                    "invariant function `{}` must take 0 arguments, found {}",
                    entry.name,
                    entry.inputs.len()
                ));
            } else if let Some(selector) = sel {
                for run_idx in 0..runs {
                    let world = Arc::new(Mutex::new(WorldState::new()));
                    let caller_tag = [0xAAu8; 32];
                    let init_payload = if init_entry.is_some() { Some(vec![0, 0, 0, 0]) } else { None };
                    let (test_addr, _, init_out) = vm
                        .deploy_contract(
                            world.clone(),
                            caller_tag,
                            [0u8; 32],
                            tc.component_wasm.clone(),
                            init_payload,
                            cfg.fuel_limit,
                        )
                        .await?;

                    if let Some(ExecOutcome::Reverted { reason, fuel_used }) = init_out {
                        total_fuel += fuel_used;
                        case_ok = false;
                        fail_reason = Some(format!("constructor reverted: {reason}"));
                        break;
                    }
                    world.lock().unwrap().cheatcodes.test_harness_addr = Some(test_addr.0);

                    if let Some(su) = setup_entry
                        && let Some(su_sel) = parse_selector(&su.selector)
                    {
                        let su_res = vm
                            .execute_call(
                                world.clone(),
                                CallFrame {
                                    contract_address: test_addr.0,
                                    caller_tag,
                                    disclosed_value: None,
                                    attached_value_commitment: [0u8; 32],
                                    is_static: false,
                                    depth: 0,
                                },
                                su_sel.to_vec(),
                                cfg.fuel_limit,
                            )
                            .await?;
                        if let ExecOutcome::Reverted { reason, fuel_used } = su_res {
                            total_fuel += fuel_used;
                            case_ok = false;
                            fail_reason = Some(format!("setUp() reverted: {reason}"));
                            break;
                        }
                    }

                    if is_invariant {
                        // Step 1: check invariant immediately after setUp().
                        let inv_res = vm
                            .execute_call(
                                world.clone(),
                                CallFrame {
                                    contract_address: test_addr.0,
                                    caller_tag,
                                    disclosed_value: None,
                                    attached_value_commitment: [0u8; 32],
                                    is_static: false,
                                    depth: 0,
                                },
                                selector.to_vec(),
                                cfg.fuel_limit,
                            )
                            .await?;
                        match inv_res {
                            ExecOutcome::Success { fuel_used, .. } => {
                                total_fuel += fuel_used;
                            }
                            ExecOutcome::Reverted { reason, fuel_used } => {
                                total_fuel += fuel_used;
                                case_ok = false;
                                fail_reason = Some(format!("invariant violated after setUp(): {reason}"));
                                break;
                            }
                        }

                        // Step 2: if stateful handler functions exist on the contract, run a random
                        // call sequence and re-check the invariant after every successful step.
                        if !handlers.is_empty() {
                            const MAX_INVARIANT_DEPTH: usize = 8;
                            let mut call_trace = Vec::new();
                            for step in 0..MAX_INVARIANT_DEPTH {
                                let h_idx = rng.random_range(0..handlers.len());
                                let handler = handlers[h_idx];
                                let Some(h_sel) = parse_selector(&handler.selector) else {
                                    continue;
                                };
                                let mut h_payload = h_sel.to_vec();
                                let mut h_args_dbg = Vec::new();
                                let mut encode_ok = true;
                                let chain_id = world.lock().unwrap().chain_id;
                                for p in &handler.inputs {
                                    let val = generate_fuzz_value_for_contract(
                                        &p.ty,
                                        run_idx + step as u32,
                                        &mut rng,
                                        Some((chain_id, test_addr)),
                                    );
                                    h_args_dbg.push(format!("{}={val}", p.ty));
                                    if encode_value(&p.ty, &val, false, &mut h_payload).is_err() {
                                        encode_ok = false;
                                        break;
                                    }
                                }
                                if !encode_ok {
                                    continue;
                                }
                                let h_res = vm
                                    .execute_call(
                                        world.clone(),
                                        CallFrame {
                                            contract_address: test_addr.0,
                                            caller_tag,
                                            disclosed_value: None,
                                            attached_value_commitment: [0u8; 32],
                                            is_static: false,
                                            depth: 0,
                                        },
                                        h_payload,
                                        cfg.fuel_limit,
                                    )
                                    .await?;
                                if let ExecOutcome::Success { fuel_used, .. } = h_res {
                                    total_fuel += fuel_used;
                                    call_trace.push(format!("{}({})", handler.name, h_args_dbg.join(", ")));
                                    let check_res = vm
                                        .execute_call(
                                            world.clone(),
                                            CallFrame {
                                                contract_address: test_addr.0,
                                                caller_tag,
                                                disclosed_value: None,
                                                attached_value_commitment: [0u8; 32],
                                                is_static: false,
                                                depth: 0,
                                            },
                                            selector.to_vec(),
                                            cfg.fuel_limit,
                                        )
                                        .await?;
                                    match check_res {
                                        ExecOutcome::Success { fuel_used, .. } => {
                                            total_fuel += fuel_used;
                                        }
                                        ExecOutcome::Reverted { reason, fuel_used } => {
                                            total_fuel += fuel_used;
                                            case_ok = false;
                                            fail_reason = Some(format!(
                                                "invariant violated: {reason} (sequence: [{}])",
                                                call_trace.join(" -> ")
                                            ));
                                            break;
                                        }
                                    }
                                }
                            }
                            if !case_ok {
                                break;
                            }
                        }

                        let post_res = {
                            let w = world.lock().unwrap();
                            let root = w.compute_state_root();
                            w.cheatcodes.verify_postconditions(root)
                        };
                        if let Err(e) = post_res {
                            case_ok = false;
                            fail_reason = Some(e.to_string());
                            break;
                        }
                        continue;
                    }

                    // Standard unit or fuzz test execution.
                    let mut payload = selector.to_vec();
                    let mut fuzz_args_dbg = Vec::new();
                    if is_fuzz {
                        let chain_id = world.lock().unwrap().chain_id;
                        for p in &entry.inputs {
                            let val = generate_fuzz_value_for_contract(
                                &p.ty,
                                run_idx,
                                &mut rng,
                                Some((chain_id, test_addr)),
                            );
                            fuzz_args_dbg.push(format!("{}={val}", p.ty));
                            if let Err(e) = encode_value(&p.ty, &val, false, &mut payload) {
                                case_ok = false;
                                fail_reason = Some(format!("fuzz encode error: {e}"));
                                break;
                            }
                        }
                        if !case_ok {
                            break;
                        }
                    }

                    let exec_res = vm
                        .execute_call(
                            world.clone(),
                            CallFrame {
                                contract_address: test_addr.0,
                                caller_tag,
                                disclosed_value: None,
                                attached_value_commitment: [0u8; 32],
                                is_static: false,
                                depth: 0,
                            },
                            payload,
                            cfg.fuel_limit,
                        )
                        .await?;

                    match exec_res {
                        ExecOutcome::Success { fuel_used, .. } => {
                            total_fuel += fuel_used;
                            if expect_fail {
                                case_ok = false;
                                fail_reason = Some("expected revert (testFail*), but call succeeded".to_string());
                                break;
                            }
                            let post_res = {
                                let w = world.lock().unwrap();
                                let root = w.compute_state_root();
                                w.cheatcodes.verify_postconditions(root)
                            };
                            if let Err(e) = post_res {
                                case_ok = false;
                                fail_reason = Some(e.to_string());
                                break;
                            }
                        }
                        ExecOutcome::Reverted { reason, fuel_used } => {
                            total_fuel += fuel_used;
                            if !expect_fail {
                                case_ok = false;
                                fail_reason = Some(if is_fuzz {
                                    format!(
                                        "reverted: {reason} (counterexample: [{}])",
                                        fuzz_args_dbg.join(", ")
                                    )
                                } else {
                                    format!("reverted: {reason}")
                                });
                                break;
                            }
                        }
                    }
                }
            } else {
                case_ok = false;
                fail_reason = Some(format!("invalid FIP-4 selector `{}`", entry.selector));
            }

            let dur_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let avg_fuel = total_fuel / (runs as u64).max(1);
            if case_ok {
                passed += 1;
            } else {
                failed += 1;
            }

            if !cfg.json {
                let tag = if case_ok { "[PASS]" } else { "[FAIL]" };
                let fuzz_info = if is_fuzz || (is_invariant && !handlers.is_empty()) {
                    format!(" (runs: {runs}, avg fuel: {avg_fuel})")
                } else {
                    format!(" (fuel: {avg_fuel})")
                };
                match &fail_reason {
                    Some(r) => println!("  {tag} {}{fuzz_info} — {r}", entry.signature),
                    None => println!("  {tag} {}{fuzz_info}", entry.signature),
                }
            }

            results.push(FortTestCaseResult {
                contract: tc.contract_name.clone(),
                source: tc.source.to_string_lossy().into_owned(),
                name: entry.name.clone(),
                signature: entry.signature.clone(),
                passed: case_ok,
                fuzz_runs: (is_fuzz || (is_invariant && !handlers.is_empty())).then_some(runs),
                fuel_used: avg_fuel,
                duration_ms: dur_ms,
                reason: fail_reason,
            });
        }
    }

    if any_filter && results.is_empty() && !cfg.json {
        eprintln!(
            "Warning: no Fortitude tests matched filters (match_test={:?}, match_contract={:?}, match_path={:?})",
            cfg.match_test, cfg.match_contract, cfg.match_path
        );
    }

    let summary = FortTestSuiteSummary {
        results,
        passed,
        failed,
        duration_ms: suite_start.elapsed().as_secs_f64() * 1000.0,
    };

    if cfg.json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "\nSuite result: {}. {} passed; {} failed; finished in {:.2}ms",
            if summary.failed == 0 { "ok" } else { "FAILED" },
            summary.passed,
            summary.failed,
            summary.duration_ms
        );
    }

    Ok(summary)
}

fn parse_selector(sel: &str) -> Option<[u8; 4]> {
    let clean = sel.trim().trim_start_matches("0x").trim_start_matches("0X");
    let bytes = hex::decode(clean).ok()?;
    <[u8; 4]>::try_from(bytes.as_slice()).ok()
}

/// Generates boundary + full-width pseudo-random fuzz values covering the full Forlica/FIP-4
/// type space (`bool`, `tag40`, `bytes40`, `address`, `tag32`, `bytes1..bytes32`, `bytes`,
/// `string`, `uint8..uint256`, `int8..int256`, `T[]`, `T[N]`, and tuples).
pub fn generate_fuzz_value(ty: &str, run_idx: u32, rng: &mut StdRng) -> String {
    generate_fuzz_value_for_contract(ty, run_idx, rng, None)
}

/// Like [`generate_fuzz_value`], deriving contract-and-chain-checksummed `tag40` (`ft1...`)
/// values when `tag40_ctx` is provided so fuzzed `tag40` parameters pass Solid VM ABI verification.
pub fn generate_fuzz_value_for_contract(
    ty: &str,
    run_idx: u32,
    rng: &mut StdRng,
    tag40_ctx: Option<(u64, FortAddress)>,
) -> String {
    let ty = canonical_type(ty);

    // Dynamic (`T[]`) and fixed (`T[N]`) arrays.
    if let Some((inner, fixed_len)) = split_array_suffix(&ty) {
        let len = match fixed_len {
            Some(n) => n,
            None => match run_idx {
                0 => 0,
                1 => 1,
                _ => rng.random_range(0..=4),
            },
        };
        let items: Vec<String> = (0..len)
            .map(|i| {
                let v = generate_fuzz_value_for_contract(
                    inner,
                    run_idx.wrapping_add(i as u32),
                    rng,
                    tag40_ctx,
                );
                if inner == "string" { format!("\"{v}\"") } else { v }
            })
            .collect();
        return format!("[{}]", items.join(","));
    }

    // Tuples `(T1,T2,...)`.
    if ty.starts_with('(') && ty.ends_with(')') {
        let elems = split_top_level_types(&ty[1..ty.len() - 1]);
        let items: Vec<String> = elems
            .iter()
            .enumerate()
            .map(|(i, ety)| {
                let v = generate_fuzz_value_for_contract(
                    ety,
                    run_idx.wrapping_add(i as u32),
                    rng,
                    tag40_ctx,
                );
                if canonical_type(ety) == "string" { format!("\"{v}\"") } else { v }
            })
            .collect();
        return format!("({})", items.join(","));
    }

    match ty.as_str() {
        "bool" => match run_idx {
            0 => "false".to_string(),
            1 => "true".to_string(),
            _ => if rng.random_bool(0.5) { "true" } else { "false" }.to_string(),
        },
        "tag40" => {
            let mut raw = [0u8; 32];
            match run_idx {
                0 => {}
                1 => raw.fill(0xff),
                _ => rng.fill(&mut raw),
            }
            let (chain_id, contract_addr) =
                tag40_ctx.unwrap_or((crate::MARANAIA_CHAIN_ID, FortAddress::ZERO));
            Tag40::derive(raw, chain_id, contract_addr).to_base36()
        }
        "bytes40" => {
            let mut b = [0u8; 40];
            match run_idx {
                0 => {}
                1 => b.fill(0xff),
                _ => rng.fill(&mut b),
            }
            encode_tag40_base36(&b)
        }
        "address" => {
            let mut b = [0u8; 32];
            match run_idx {
                0 => {}
                1 => b.fill(0xff),
                _ => rng.fill(&mut b),
            }
            FortAddress(b).to_bech32m()
        }
        "tag32" => {
            let mut b = [0u8; 32];
            match run_idx {
                0 => {}
                1 => b.fill(0xff),
                _ => rng.fill(&mut b),
            }
            format!("0x{}", hex::encode(b))
        }
        "bytes" => match run_idx {
            0 => "0x".to_string(),
            1 => "0x00".to_string(),
            2 => "0xff".to_string(),
            _ => {
                let len = rng.random_range(1..=64);
                let mut buf = vec![0u8; len];
                rng.fill(buf.as_mut_slice());
                format!("0x{}", hex::encode(buf))
            }
        },
        "string" => match run_idx {
            0 => String::new(),
            1 => "a".to_string(),
            2 => "fortitude".to_string(),
            _ => {
                const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_- ";
                let len = rng.random_range(1..=32);
                (0..len)
                    .map(|_| ALPHABET[rng.random_range(0..ALPHABET.len())] as char)
                    .collect()
            }
        },
        _ if ty.starts_with("bytes") => {
            if let Ok(n) = ty["bytes".len()..].parse::<usize>()
                && (1..=32).contains(&n)
            {
                let mut buf = vec![0u8; n];
                match run_idx {
                    0 => {}
                    1 => buf.fill(0xff),
                    _ => rng.fill(buf.as_mut_slice()),
                }
                return format!("0x{}", hex::encode(buf));
            }
            "0x".to_string()
        }
        _ if ty.starts_with("uint") => {
            if let Ok(bits) = ty["uint".len()..].parse::<usize>()
                && (8..=256).contains(&bits)
                && bits.is_multiple_of(8)
            {
                return generate_unsigned_le(bits / 8, run_idx, rng);
            }
            "0".to_string()
        }
        _ if ty.starts_with("int") => {
            if let Ok(bits) = ty["int".len()..].parse::<usize>()
                && (8..=256).contains(&bits)
                && bits.is_multiple_of(8)
            {
                return generate_signed_le(bits / 8, run_idx, rng);
            }
            "0".to_string()
        }
        _ => "0".to_string(),
    }
}

fn generate_unsigned_le(nbytes: usize, run_idx: u32, rng: &mut StdRng) -> String {
    let mut le = [0u8; 32];
    match run_idx {
        0 => {}
        1 => {
            le[0] = 1;
        }
        2 => {
            // MAX for width `nbytes` (2^(8*nbytes) - 1)
            for b in &mut le[..nbytes] {
                *b = 0xff;
            }
        }
        3 => {
            // MAX - 1 for width `nbytes`
            for b in &mut le[..nbytes] {
                *b = 0xff;
            }
            le[0] = 0xfe;
        }
        4 if nbytes >= 16 => {
            // u128::MAX + 1 (specifically exercises high 128 bits of uint256!)
            if nbytes > 16 {
                le[16] = 1;
            } else {
                for b in &mut le[..16] {
                    *b = 0xff;
                }
            }
        }
        5 if nbytes > 8 => {
            // u64::MAX
            for b in &mut le[..8] {
                *b = 0xff;
            }
        }
        _ => {
            rng.fill(&mut le[..nbytes]);
        }
    }
    u256_le_to_decimal(&le)
}

fn generate_signed_le(nbytes: usize, run_idx: u32, rng: &mut StdRng) -> String {
    let mut le = vec![0u8; nbytes];
    match run_idx {
        0 => {}
        1 => {
            le[0] = 1;
        }
        2 => {
            // -1 (all 0xff)
            le.fill(0xff);
        }
        3 => {
            // MAX positive = 0x7f followed by 0xff...
            le.fill(0xff);
            le[nbytes - 1] = 0x7f;
        }
        4 => {
            // MIN negative = 0x80 followed by 0x00...
            le[nbytes - 1] = 0x80;
        }
        _ => {
            rng.fill(le.as_mut_slice());
        }
    }
    i256_le_to_decimal(&le)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzz_generator_covers_full_256bit_and_all_abi_types() {
        let mut rng = StdRng::seed_from_u64(0xdead_beef);

        // uint256 hits MAX (2^256 - 1), > u128::MAX, and encodes cleanly.
        let mut saw_above_u128 = false;
        for i in 0..16 {
            let v = generate_fuzz_value("uint256", i, &mut rng);
            let mut out = Vec::new();
            encode_value("uint256", &v, false, &mut out).expect("uint256 encodes");
            assert_eq!(out.len(), 32);
            if out[16..].iter().any(|&b| b != 0) {
                saw_above_u128 = true;
            }
        }
        assert!(saw_above_u128, "uint256 fuzz generator must cover values > u128::MAX");

        // All signed widths including int8, int16, int32, int128, int256.
        for (ty, bytes) in [
            ("int8", 1usize),
            ("int16", 2),
            ("int32", 4),
            ("int64", 8),
            ("int128", 16),
            ("int256", 32),
        ] {
            let mut saw_neg = false;
            for i in 0..10 {
                let v = generate_fuzz_value(ty, i, &mut rng);
                if v.starts_with('-') {
                    saw_neg = true;
                }
                let mut out = Vec::new();
                encode_value(ty, &v, false, &mut out)
                    .unwrap_or_else(|e| panic!("{ty} value `{v}` failed to encode: {e}"));
                assert_eq!(out.len(), bytes);
            }
            assert!(saw_neg, "{ty} fuzz generator must cover negative values");
        }

        // Fixed bytes1..bytes32, dynamic bytes, string, tag40, bytes40, address, arrays, tuples.
        for ty in [
            "bytes1", "bytes4", "bytes20", "bytes32", "bytes", "string", "tag40", "bytes40",
            "address", "uint64[]", "tag40[]", "address[2]", "tag32[2]",
        ] {
            for i in 0..6 {
                let v = generate_fuzz_value(ty, i, &mut rng);
                let mut out = Vec::new();
                encode_value(ty, &v, false, &mut out)
                    .unwrap_or_else(|e| panic!("{ty} value `{v}` failed to encode: {e}"));
            }
        }
    }

    #[test]
    fn regex_and_glob_filters_work_as_expected() {
        let re = compile_regex_filter("--match-test", Some("^testIncrement$")).unwrap().unwrap();
        assert!(re.is_match("testIncrement"));
        assert!(!re.is_match("testIncrementTwice"));
        assert!(compile_regex_filter("--match-test", Some("[invalid(")).is_err());

        let glob = compile_path_filter(Some("test/*.t.for")).unwrap().unwrap();
        assert!(glob.is_match("test/Counter.t.for"));
        assert!(!glob.is_match("src/Counter.for"));
    }
}
