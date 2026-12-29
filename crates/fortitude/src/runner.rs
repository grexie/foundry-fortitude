//! Native Forlica test & property fuzzing runner (`forge test --network fortitude`).

use crate::{
    abi::{ForcAbiEntry, encode_value},
    compiler::{CompiledForlicaContract, ForcSettings, compile_forlica_file, discover_forlica_sources},
    vm::{CallFrame, DEFAULT_TEST_FUEL, ExecOutcome, FortitudeVm, WorldState},
};
use eyre::Result;
use rand::{Rng, SeedableRng, rngs::StdRng};
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Instant,
};

#[derive(Debug, Clone)]
pub struct FortTestConfig {
    pub project_root: PathBuf,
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

/// Discovers, compiles, and runs all matching Forlica `.for` test suites (unit + `testFuzz_*`)
/// in-process using [`FortitudeVm`] with full Fortitude cheatcodes enabled.
pub async fn run_forlica_tests(cfg: FortTestConfig) -> Result<FortTestSuiteSummary> {
    let suite_start = Instant::now();
    let vm = FortitudeVm::new()?;

    // Compile both `src/` (for `vm.deployArtifact(...)`) and `test/` contracts.
    let mut all_sources = Vec::new();
    for dir in ["src", "test"] {
        let p = cfg.project_root.join(dir);
        if p.exists() {
            all_sources.extend(discover_forlica_sources(&p)?);
        }
    }

    let mut test_contracts: Vec<CompiledForlicaContract> = Vec::new();
    for abs in all_sources {
        let rel = abs.strip_prefix(&cfg.project_root).unwrap_or(&abs).to_path_buf();
        let compiled_list =
            compile_forlica_file(&cfg.project_root, &abs, &rel, &cfg.settings, None)?;
        for c in compiled_list {
            vm.register_artifact(c.clone());
            if c.is_test {
                if let Some(ref mp) = cfg.match_path
                    && !rel.to_string_lossy().contains(mp)
                {
                    continue;
                }
                if let Some(ref mc) = cfg.match_contract
                    && !c.contract_name.contains(mc)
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

        let tests: Vec<&ForcAbiEntry> = tc
            .abi
            .entries
            .iter()
            .filter(|e| {
                e.kind == "function"
                    && (e.name.starts_with("test") || e.name.starts_with("Test"))
                    && cfg
                        .match_test
                        .as_deref()
                        .is_none_or(|pat| e.name.contains(pat) || e.signature.contains(pat))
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
            let is_fuzz = !entry.inputs.is_empty();
            let runs = if is_fuzz { cfg.fuzz_runs.max(1) } else { 1 };
            let expect_fail =
                entry.name.starts_with("testFail") || entry.name.starts_with("test_fail");
            let sel = parse_selector(&entry.selector);
            let mut rng = StdRng::seed_from_u64(cfg.fuzz_seed);

            let mut case_ok = true;
            let mut total_fuel = 0u64;
            let mut fail_reason: Option<String> = None;

            if let Some(selector) = sel {
                for run_idx in 0..runs {
                    let mut payload = selector.to_vec();
                    let mut fuzz_args_dbg = Vec::new();
                    if is_fuzz {
                        for p in &entry.inputs {
                            let val = generate_fuzz_value(&p.ty, run_idx, &mut rng);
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
                let fuzz_info = if is_fuzz {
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
                fuzz_runs: is_fuzz.then_some(runs),
                fuel_used: avg_fuel,
                duration_ms: dur_ms,
                reason: fail_reason,
            });
        }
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

fn generate_fuzz_value(ty: &str, run_idx: u32, rng: &mut StdRng) -> String {
    let ty = crate::abi::canonical_type(ty);
    match ty.as_str() {
        "bool" => if run_idx == 0 { "false" } else if run_idx == 1 { "true" } else if rng.random_bool(0.5) { "true" } else { "false" }.to_string(),
        "tag32" | "address" | "bytes32" => {
            let mut b = [0u8; 32];
            if run_idx > 0 {
                rng.fill(&mut b);
            }
            format!("0x{}", hex::encode(b))
        }
        "uint8" => match run_idx {
            0 => "0".to_string(),
            1 => u8::MAX.to_string(),
            _ => rng.random::<u8>().to_string(),
        },
        "uint16" => match run_idx {
            0 => "0".to_string(),
            1 => u16::MAX.to_string(),
            _ => rng.random::<u16>().to_string(),
        },
        "uint32" => match run_idx {
            0 => "0".to_string(),
            1 => u32::MAX.to_string(),
            _ => rng.random::<u32>().to_string(),
        },
        "uint64" => match run_idx {
            0 => "0".to_string(),
            1 => u64::MAX.to_string(),
            _ => rng.random::<u64>().to_string(),
        },
        "uint128" => match run_idx {
            0 => "0".to_string(),
            1 => u64::MAX.to_string(),
            _ => rng.random::<u128>().to_string(),
        },
        "uint256" | "uint" => match run_idx {
            0 => "0".to_string(),
            1 => "1".to_string(),
            2 => u64::MAX.to_string(),
            _ => rng.random::<u128>().to_string(),
        },
        "int64" => match run_idx {
            0 => "0".to_string(),
            1 => "-1".to_string(),
            _ => rng.random::<i64>().to_string(),
        },
        "int256" | "int" => match run_idx {
            0 => "0".to_string(),
            1 => "-1".to_string(),
            _ => rng.random::<i128>().to_string(),
        },
        _ => "0".to_string(),
    }
}
