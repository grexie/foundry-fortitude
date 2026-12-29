use foundry_fortitude::{
    runner::{FortTestConfig, run_forlica_tests},
    template::scaffold_forlica_project,
};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
};

#[tokio::test]
async fn end_to_end_forlica_compile_vm_cheatcodes_and_fuzzing() {
    let dir = tempfile::tempdir().unwrap();
    scaffold_forlica_project(dir.path(), false).unwrap();

    let cfg = FortTestConfig {
        project_root: dir.path().to_path_buf(),
        fuzz_runs: 16,
        json: false,
        ..FortTestConfig::default()
    };
    let summary = run_forlica_tests(cfg).await.expect("run_forlica_tests should succeed");
    assert_eq!(summary.failed, 0, "failures: {:?}", summary.results);
    assert!(summary.passed >= 4, "expected >= 4 passing tests, got {}", summary.passed);
}

#[test]
fn end_to_end_external_compiler_adapter_protocol() {
    let dir = tempfile::tempdir().unwrap();
    scaffold_forlica_project(dir.path(), false).unwrap();

    let adapter = env!("CARGO_BIN_EXE_forlica-foundry-adapter");
    let mut cmd = Command::new(adapter);
    cmd.current_dir(dir.path())
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Ok(forc) = std::env::var("FORTITUDE_FORC") {
        cmd.env("FORTITUDE_FORC", forc);
    }
    if let Ok(path) = std::env::var("PATH") {
        cmd.env("PATH", path);
    }
    let mut child = cmd.spawn().expect("spawn adapter");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut rpc = |id: u64, method: &str, params: Value| -> Value {
        let req = json!({ "id": id, "method": method, "params": params });
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        let resp: Value = serde_json::from_str(&line).expect("valid JSON response");
        assert_eq!(resp["id"], id);
        assert!(resp.get("error").is_none(), "adapter error: {resp}");
        resp["result"].clone()
    };

    let init = rpc(
        1,
        "initialize",
        json!({ "protocols": ["1.0"], "host": { "name": "forge", "version": "1.11.1" }, "target": "wasm32-wasip2" }),
    );
    assert_eq!(init["protocol"], "1.0");
    assert_eq!(init["target"], "wasm32-wasip2");

    let disc = rpc(
        2,
        "discover",
        json!({
            "roots": [dir.path().join("src"), dir.path().join("test")],
            "settings": { "compiler": "forc", "target": "wasm32-wasip2", "storage": "slots" },
            "selected_paths": [],
        }),
    );
    let units = disc["units"].as_array().expect("units array");
    assert!(units.len() >= 2, "expected src & test units, got {units:?}");

    for (idx, u) in units.iter().enumerate() {
        let unit_id = u["id"].as_str().unwrap();
        let comp = rpc(3 + idx as u64, "compile", json!({ "unit": unit_id, "fingerprint": "deadbeef" }));
        assert!(comp["diagnostics"].as_array().unwrap().is_empty(), "diagnostics: {comp}");
        let artifacts = comp["artifacts"].as_array().unwrap();
        assert!(!artifacts.is_empty(), "no artifacts for {unit_id}");
        assert_eq!(artifacts[0]["wasm"]["target"], "wasm32-wasip2");
        assert!(artifacts[0]["wasm"]["componentBase64"].as_str().unwrap().len() > 100);
    }

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success(), "adapter did not exit cleanly");
}
