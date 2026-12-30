//! External compiler adapter protocol and process transport.

use crate::fs::canonicalize_path;
use alloy_primitives::hex;
use eyre::{Context, ContextCompat, Result, bail, ensure};
use foundry_compilers::{
    ArtifactFile, ArtifactOutput, Artifacts, ConfigurableArtifacts, ProjectCompileOutput,
    artifacts::{ConfigurableContractArtifact, Severity, contract::Contract},
    compilers::{Compiler, Language, multi::MultiCompilerLanguage},
    contracts::{VersionedContract, VersionedContracts},
};
use foundry_config::{Config, DenyLevel, ExternalCompiler};
use semver::Version;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::{self, File},
    io::{BufRead, BufReader, Read, Write},
    path::{Component, Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    thread::JoinHandle,
};

const PROTOCOL_VERSION: &str = "1.0";
const MAX_PROTOCOL_LINE_BYTES: u64 = 16 * 1024 * 1024;
const EXTERNAL_CACHE_DIR: &str = "external-compilers";
const EXTERNAL_ARTIFACT_DIR: &str = ".external";

/// External artifacts and the unit inventory used to publish them.
pub(crate) struct ExternalCompilation<'a> {
    config: &'a Config,
    artifacts: Artifacts<ConfigurableContractArtifact>,
    contracts: VersionedContracts<Contract>,
    write_outputs: bool,
    complete_discovery: bool,
    active_units: BTreeMap<String, BTreeSet<String>>,
    pending_cache: Vec<PendingCache>,
    pending_sidecars: Vec<PendingCache>,
    no_compile: bool,
    /// Inputs of units that `no_compile` left uncompiled because they are not cached.
    pub(crate) stale: Vec<PathBuf>,
}

impl<'a> ExternalCompilation<'a> {
    /// Runs adapters, staging their output until the built-in compilation succeeds.
    ///
    /// With `no_compile`, records the inputs of a unit that is not cached in `stale` instead of
    /// compiling it.
    pub(crate) fn compile(
        config: &'a Config,
        selected_paths: &[PathBuf],
        write_outputs: bool,
        no_compile: bool,
    ) -> Result<Self> {
        let mut compilation = Self {
            config,
            artifacts: Artifacts::default(),
            contracts: VersionedContracts::default(),
            write_outputs,
            complete_discovery: selected_paths.is_empty(),
            active_units: BTreeMap::new(),
            pending_cache: Vec::new(),
            pending_sidecars: Vec::new(),
            no_compile,
            stale: Vec::new(),
        };
        let mut adapter_keys = BTreeSet::new();
        for adapter in &config.external_compilers {
            ensure!(
                adapter_keys.insert(adapter.id.to_ascii_lowercase()),
                "duplicate or case-insensitive external compiler adapter ID `{}`",
                adapter.id
            );
            ensure_portable_child(&config.out.join(EXTERNAL_ARTIFACT_DIR), &adapter.id, None)?;
            ensure_portable_child(&config.cache_path.join(EXTERNAL_CACHE_DIR), &adapter.id, None)?;
            AdapterClient::new(config, adapter, selected_paths)?.compile(&mut compilation)?;
        }
        Ok(compilation)
    }

    /// Merges validated external artifacts into a built-in compilation result.
    pub(crate) fn merge<C>(self, output: &mut ProjectCompileOutput<C>) -> Result<()>
    where
        C: Compiler<CompilerContract = Contract>,
    {
        for (source, contracts) in &self.artifacts {
            for name in contracts.keys() {
                ensure!(
                    output.find(source, name).is_none(),
                    "external compiler artifact conflicts with built-in artifact {}:{name}",
                    source.display()
                );
            }
        }

        if self.write_outputs {
            let output_root = self.config.out.join(EXTERNAL_ARTIFACT_DIR);
            let cache_root = self.config.cache_path.join(EXTERNAL_CACHE_DIR);
            let active_adapters = self.active_units.keys().cloned().collect();
            if self.config.cache {
                retire_children(&cache_root, &active_adapters, None)?;
                if self.complete_discovery {
                    for (adapter, units) in &self.active_units {
                        retire_children(&cache_root.join(adapter), units, Some("json"))?;
                    }
                }
                for cache in &self.pending_cache {
                    write_cache(&cache.path, &cache.contents)?;
                }
            }
            retire_children(&output_root, &active_adapters, None)?;
            for (adapter, units) in &self.active_units {
                let adapter_root = output_root.join(adapter);
                if self.complete_discovery {
                    retire_children(&adapter_root, units, None)?;
                }
                for unit in units {
                    let unit_root = adapter_root.join(unit);
                    if unit_root.exists() {
                        fs::remove_dir_all(unit_root)?;
                    }
                }
            }
            self.artifacts.write_all()?;
            for sidecar in &self.pending_sidecars {
                write_cache(&sidecar.path, &sidecar.contents)?;
            }
        }

        if self.artifacts.is_empty() {
            return Ok(());
        }
        let mut merged = output.compiled_artifacts().clone();
        for (source, contracts) in self.artifacts {
            merged.as_mut().entry(source).or_default().extend(contracts);
        }
        for (source, contracts) in self.contracts {
            output.output_mut().contracts.as_mut().entry(source).or_default().extend(contracts);
        }
        output.set_compiled_artifacts(merged);
        Ok(())
    }
}

struct AdapterClient<'a> {
    config: &'a Config,
    cache_root: PathBuf,
    adapter: &'a ExternalCompiler,
    selected_paths: &'a [PathBuf],
    command: PathBuf,
    trusted_builtin: bool,
}

impl<'a> AdapterClient<'a> {
    fn new(
        config: &'a Config,
        adapter: &'a ExternalCompiler,
        selected_paths: &'a [PathBuf],
    ) -> Result<Self> {
        validate_id("adapter", &adapter.id)?;
        ensure!(!adapter.roots.is_empty(), "external compiler `{}` has no roots", adapter.id);
        let (command, trusted_builtin) =
            resolve_adapter_command(&config.root, &adapter.command, &adapter.args).wrap_err_with(
                || format!("failed to resolve external compiler adapter `{}`", adapter.id),
            )?;
        Ok(Self {
            config,
            cache_root: config.cache_path.join(EXTERNAL_CACHE_DIR).join(&adapter.id),
            adapter,
            selected_paths,
            command,
            trusted_builtin,
        })
    }

    fn compile(&self, output: &mut ExternalCompilation<'_>) -> Result<()> {
        let forward_env = self.is_wasm_target() && self.trusted_builtin;
        let mut process = AdapterProcess::spawn(
            &self.config.root,
            &self.command,
            &self.adapter.args,
            forward_env,
        )
        .wrap_err_with(|| format!("failed to start external compiler `{}`", self.adapter.id))?;
        let result = self.compile_units(output, &mut process);
        process.finish(result)
    }

    fn is_wasm_target(&self) -> bool {
        self.config.networks.is_fortitude()
            || self
                .adapter
                .settings
                .get("target")
                .and_then(|v| v.as_str())
                .is_some_and(|t| t.starts_with("wasm"))
    }

    fn compile_units(
        &self,
        output: &mut ExternalCompilation<'_>,
        process: &mut AdapterProcess,
    ) -> Result<()> {
        let requested_target = if self.is_wasm_target() { "wasm32-wasip2" } else { "evm" };
        let initialized: InitializeResult = process.request(
            "initialize",
            json!({
                "protocols": [PROTOCOL_VERSION],
                "host": {"name": "forge", "version": env!("CARGO_PKG_VERSION")},
                "target": requested_target,
            }),
        )?;
        ensure!(
            initialized.protocol == PROTOCOL_VERSION,
            "external compiler `{}` selected unsupported protocol `{}`",
            self.adapter.id,
            initialized.protocol
        );

        let roots = self
            .adapter
            .roots
            .iter()
            .map(|path| normalize_root_path(path).map(|path| self.config.root.join(path)))
            .collect::<Result<Vec<_>>>()?;
        let discovery: DiscoverResult = process.request(
            "discover",
            json!({
                "roots": roots,
                "settings": self.adapter.settings,
                "selected_paths": self.selected_paths,
            }),
        )?;

        let mut active_units = BTreeSet::new();
        let mut unit_keys = BTreeSet::new();
        for unit in discovery.units {
            validate_id("build unit", &unit.id)?;
            ensure!(
                active_units.insert(unit.id.clone()),
                "external compiler `{}` returned duplicate unit ID `{}`",
                self.adapter.id,
                unit.id
            );
            ensure!(
                !unit.compiler.name.is_empty(),
                "external compiler `{}` unit `{}` returned an empty compiler name",
                self.adapter.id,
                unit.id
            );
            ensure!(
                unit_keys.insert(unit.id.to_ascii_lowercase()),
                "external compiler `{}` unit ID `{}` collides on case-insensitive filesystems",
                self.adapter.id,
                unit.id
            );
            ensure_portable_child(&self.cache_root, &unit.id, Some("json"))?;
            ensure_portable_child(
                &self.config.out.join(EXTERNAL_ARTIFACT_DIR).join(&self.adapter.id),
                &unit.id,
                None,
            )?;
            ensure!(
                unit.capabilities.contains("build/1"),
                "external compiler `{}` unit `{}` does not support `build/1`",
                self.adapter.id,
                unit.id
            );
            let fingerprint = self.fingerprint(&unit)?;
            let cache_path = self.cache_root.join(format!("{}.json", unit.id));
            let result = if self.config.cache && !self.config.force && unit.cacheable {
                read_cache(&cache_path, &fingerprint)?
            } else {
                None
            };
            let (result, fresh) = match result {
                Some(result) => (result, false),
                None if output.no_compile => {
                    // A unit without inputs is reported by its ID.
                    if unit.inputs.is_empty() {
                        output.stale.push(unit.id.into());
                    }
                    for input in &unit.inputs {
                        output.stale.push(self.config.root.join(input));
                    }
                    continue;
                }
                None => {
                    let result: CompileResult = process
                        .request("compile", json!({"unit": unit.id, "fingerprint": fingerprint}))?;
                    (result, true)
                }
            };
            emit_diagnostics(&self.adapter.id, &unit.id, &result.diagnostics, self.config.deny)?;
            let cache = (output.write_outputs && fresh && self.config.cache && unit.cacheable)
                .then(|| {
                    serde_json::to_vec(&CacheEntry {
                        fingerprint: fingerprint.clone(),
                        result: &result,
                    })
                })
                .transpose()?;
            self.add_artifacts(output, &unit, &fingerprint, result, fresh)?;
            if let Some(contents) = cache {
                output.pending_cache.push(PendingCache { path: cache_path, contents });
            }
        }

        output.active_units.insert(self.adapter.id.clone(), active_units);
        Ok(())
    }

    fn fingerprint(&self, unit: &DiscoveredUnit) -> Result<String> {
        let mut hasher = Sha256::new();
        hash_part(&mut hasher, PROTOCOL_VERSION.as_bytes());
        hash_part(&mut hasher, self.command.as_os_str().as_encoded_bytes());
        hash_part(&mut hasher, &fs::read(&self.command)?);
        hash_part(&mut hasher, &serde_json::to_vec(&self.adapter.args)?);
        hash_part(&mut hasher, &serde_json::to_vec(&self.adapter.settings)?);
        hash_part(&mut hasher, &serde_json::to_vec(unit)?);

        let mut inputs = unit
            .inputs
            .iter()
            .map(|path| resolve_input_file(&self.config.root, path))
            .collect::<Result<Vec<_>>>()?;
        inputs.sort();
        inputs.dedup();
        for input in inputs {
            hash_part(&mut hasher, input.as_os_str().as_encoded_bytes());
            hash_part(&mut hasher, &fs::read(&input)?);
        }
        Ok(hex::encode(hasher.finalize()))
    }

    fn add_artifacts(
        &self,
        output: &mut ExternalCompilation<'_>,
        unit: &DiscoveredUnit,
        fingerprint: &str,
        result: CompileResult,
        fresh: bool,
    ) -> Result<()> {
        let version = Version::parse(&unit.compiler.version).wrap_err_with(|| {
            format!(
                "external compiler `{}` unit `{}` returned non-SemVer compiler version `{}`",
                self.adapter.id, unit.id, unit.compiler.version
            )
        })?;
        let unit_out =
            self.config.out.join(EXTERNAL_ARTIFACT_DIR).join(&self.adapter.id).join(&unit.id);
        let mut artifact_paths = BTreeSet::new();
        for artifact in result.artifacts {
            let name = artifact.name.clone();
            validate_id("contract", &name)?;
            ensure!(
                !name.contains(['.', '-']),
                "external compiler contract name must contain only ASCII letters, digits, or underscores: {name}"
            );
            let source = validate_relative_path("source unit", &artifact.source)?.to_path_buf();
            let source_path = resolve_input_file(&self.config.root, &source)?;
            ensure!(
                output
                    .artifacts
                    .get(&source_path)
                    .and_then(|existing| existing.get(&name))
                    .is_none(),
                "external compiler `{}` returned duplicate artifact {}:{}",
                self.adapter.id,
                source.display(),
                name
            );
            let artifact_path = unit_out.join(&source).join(format!("{name}.json"));
            let relative_artifact_path = source.join(format!("{name}.json"));
            ensure!(
                artifact_paths
                    .insert(relative_artifact_path.to_string_lossy().to_ascii_lowercase()),
                "external compiler `{}` unit `{}` artifact path `{}` collides on case-insensitive filesystems",
                self.adapter.id,
                unit.id,
                relative_artifact_path.display()
            );
            let wasm_sidecar = artifact.wasm.clone();
            let (contract, compiler_contract) = artifact.into_foundry_outputs()?;
            if output.write_outputs
                && let Some(wasm) = wasm_sidecar
                && let Some(parent) = artifact_path.parent()
            {
                use base64::Engine as _;
                if let Some(ref b64) = wasm.component_base64
                    && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64)
                {
                    output.pending_sidecars.push(PendingCache {
                        path: parent.join(format!("{name}.wasm")),
                        contents: bytes,
                    });
                }
                if let Some(ref b64) = wasm.solid_base64
                    && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64)
                {
                    output.pending_sidecars.push(PendingCache {
                        path: parent.join(format!("{name}.solid")),
                        contents: bytes,
                    });
                }
                if let Some(ref circuits) = wasm.circuits
                    && let Ok(bytes) = serde_json::to_vec_pretty(circuits)
                {
                    output.pending_sidecars.push(PendingCache {
                        path: parent.join(format!("{name}.circuits.json")),
                        contents: bytes,
                    });
                }
                if let Some(ref layout) = wasm.storage_layout
                    && let Ok(bytes) = serde_json::to_vec_pretty(layout)
                {
                    output.pending_sidecars.push(PendingCache {
                        path: parent.join(format!("{name}.layout.json")),
                        contents: bytes,
                    });
                }
            }
            let build_id = format!(
                "external:{}:{}:{}:{fingerprint}",
                self.adapter.id,
                unit.id,
                if unit.capabilities.contains("forge-tests/1") { "forge-tests" } else { "build" }
            );
            if fresh {
                output
                    .contracts
                    .as_mut()
                    .entry(source_path.clone())
                    .or_default()
                    .entry(name.clone())
                    .or_default()
                    .push(VersionedContract {
                        contract: compiler_contract,
                        version: version.clone(),
                        build_id: build_id.clone(),
                        profile: self.config.profile.to_string(),
                    });
            }
            output
                .artifacts
                .as_mut()
                .entry(source_path)
                .or_default()
                .entry(name)
                .or_default()
                .push(ArtifactFile {
                    artifact: contract,
                    file: artifact_path,
                    version: version.clone(),
                    build_id,
                    profile: self.config.profile.to_string(),
                });
        }
        Ok(())
    }
}

struct AdapterProcess {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    stderr: Option<JoinHandle<std::io::Result<Vec<u8>>>>,
    request_id: u64,
}

impl AdapterProcess {
    fn spawn(root: &Path, command: &Path, args: &[String], forward_toolchain_env: bool) -> Result<Self> {
        let mut cmd = Command::new(command);
        cmd.args(args)
            .current_dir(root)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if forward_toolchain_env {
            for key in [
                "PATH",
                "FORTITUDE_FORC",
                "FORTITUDE_FORT",
                "FORTITUDE_FORC_SHA256",
                "FORTITUDE_FORT_SHA256",
                "FORTITUDE_ALLOW_UNSUPPORTED_FORC",
            ] {
                if let Some(val) = crate::trust_env::trusted_env_var_os(key) {
                    cmd.env(key, val);
                }
            }
            for key in ["HOME", "USER", "TMPDIR", "TEMP", "TMP"] {
                if let Some(val) = std::env::var_os(key) {
                    cmd.env(key, val);
                }
            }
        }
        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take().context("adapter stdin was not piped")?;
        let stdout = child.stdout.take().context("adapter stdout was not piped")?;
        let mut child_stderr = child.stderr.take().context("adapter stderr was not piped")?;
        let stderr = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let mut chunk = [0_u8; 8192];
            loop {
                let read = child_stderr.read(&mut chunk)?;
                if read == 0 {
                    break;
                }
                let remaining = MAX_PROTOCOL_LINE_BYTES.saturating_sub(bytes.len() as u64) as usize;
                bytes.extend_from_slice(&chunk[..read.min(remaining)]);
            }
            Ok(bytes)
        });
        Ok(Self {
            child,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
            stderr: Some(stderr),
            request_id: 0,
        })
    }

    fn request<P: Serialize, R: DeserializeOwned>(
        &mut self,
        method: &'static str,
        params: P,
    ) -> Result<R> {
        self.request_id += 1;
        let request = Request { id: self.request_id, method, params };
        let stdin = self.stdin.as_mut().context("adapter stdin is closed")?;
        serde_json::to_writer(&mut *stdin, &request)?;
        stdin.write_all(b"\n")?;
        stdin.flush()?;

        let mut line = String::new();
        self.stdout
            .by_ref()
            .take(MAX_PROTOCOL_LINE_BYTES + 1)
            .read_line(&mut line)
            .wrap_err_with(|| format!("failed reading `{method}` response"))?;
        ensure!(!line.is_empty(), "adapter exited before responding to `{method}`");
        ensure!(
            line.len() as u64 <= MAX_PROTOCOL_LINE_BYTES,
            "adapter `{method}` response exceeds {MAX_PROTOCOL_LINE_BYTES} bytes"
        );
        let response: Response<R> = serde_json::from_str(&line)
            .wrap_err_with(|| format!("invalid adapter response to `{method}`"))?;
        ensure!(response.id == self.request_id, "adapter response ID does not match request");
        match (response.result, response.error) {
            (Some(result), None) => Ok(result),
            (None, Some(error)) => bail!("adapter error {}: {}", error.code, error.message),
            _ => bail!("adapter response must contain exactly one of `result` or `error`"),
        }
    }

    fn finish(mut self, result: Result<()>) -> Result<()> {
        drop(self.stdin.take());
        if result.is_err() {
            let _ = self.child.kill();
        }
        let status = self.child.wait()?;
        let stderr = self
            .stderr
            .take()
            .context("adapter stderr reader missing")?
            .join()
            .map_err(|_| eyre::eyre!("adapter stderr reader panicked"))??;
        if stderr.is_empty() {
            result?;
        } else {
            result.wrap_err_with(|| {
                format!("adapter stderr: {}", String::from_utf8_lossy(&stderr).trim_end())
            })?;
        }
        ensure!(
            status.success(),
            "adapter exited with {status}: {}",
            String::from_utf8_lossy(&stderr)
        );
        Ok(())
    }
}

impl Drop for AdapterProcess {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[derive(Serialize)]
struct Request<P> {
    id: u64,
    method: &'static str,
    params: P,
}

#[derive(Deserialize)]
struct Response<R> {
    id: u64,
    result: Option<R>,
    error: Option<ProtocolError>,
}

#[derive(Deserialize)]
struct ProtocolError {
    code: String,
    message: String,
}

#[derive(Deserialize)]
struct InitializeResult {
    protocol: String,
}

#[derive(Deserialize)]
struct DiscoverResult {
    units: Vec<DiscoveredUnit>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct DiscoveredUnit {
    id: String,
    compiler: CompilerIdentity,
    inputs: Vec<PathBuf>,
    #[serde(default)]
    capabilities: BTreeSet<String>,
    #[serde(default)]
    effective_settings: Value,
    #[serde(default)]
    cacheable: bool,
}

#[derive(Deserialize, Serialize)]
struct CompilerIdentity {
    name: String,
    version: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct CompileResult {
    #[serde(default)]
    diagnostics: Vec<ExternalDiagnostic>,
    #[serde(default)]
    artifacts: Vec<ExternalArtifact>,
}

#[derive(Deserialize, Serialize)]
struct ExternalDiagnostic {
    severity: Severity,
    message: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    source: Option<PathBuf>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ExternalWasmArtifact {
    #[serde(default)]
    target: String,
    #[serde(default)]
    storage: Option<String>,
    #[serde(default)]
    compiler_version: Option<String>,
    #[serde(default)]
    source_hash: Option<String>,
    #[serde(default)]
    artifact_hash: Option<String>,
    #[serde(default)]
    component_base64: Option<String>,
    #[serde(default)]
    solid_base64: Option<String>,
    #[serde(default)]
    fip4_selectors: BTreeMap<String, String>,
    #[serde(default)]
    storage_layout: Option<Value>,
    #[serde(default)]
    circuits: Option<Value>,
    #[serde(default)]
    is_test: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ExternalArtifact {
    source: PathBuf,
    name: String,
    contract: Contract,
    #[serde(default)]
    wasm: Option<ExternalWasmArtifact>,
    #[serde(default)]
    metadata: Option<Value>,
    #[serde(default)]
    source_id: Option<u32>,
}

impl ExternalArtifact {
    fn into_foundry_outputs(mut self) -> Result<(ConfigurableContractArtifact, Contract)> {
        let method_identifiers = if let Some(ref wasm) = self.wasm
            && !wasm.fip4_selectors.is_empty()
        {
            wasm.fip4_selectors.clone()
        } else {
            self.contract
                .abi
                .get_or_insert_with(Default::default)
                .functions()
                .map(|function| (function.signature(), hex::encode(function.selector())))
                .collect::<BTreeMap<_, _>>()
        };
        if let Some(evm) = &mut self.contract.evm {
            ensure!(
                evm.bytecode.is_some() || evm.deployed_bytecode.is_none(),
                "external artifact {} has runtime bytecode without creation bytecode",
                self.name
            );
            for bytecode in evm.bytecode.iter().chain(
                evm.deployed_bytecode.iter().filter_map(|deployed| deployed.bytecode.as_ref()),
            ) {
                ensure!(
                    bytecode.object.is_bytecode() && bytecode.link_references.is_empty(),
                    "external artifact {} must provide fully linked bytecode",
                    self.name
                );
            }
            evm.method_identifiers = method_identifiers.clone();
        }
        let mut artifact = ConfigurableArtifacts::default().contract_to_artifact(
            &self.source,
            &self.name,
            self.contract.clone(),
            None,
        );
        let merged_meta = match (self.metadata, self.wasm) {
            (Some(meta), _) => Some(meta),
            (None, Some(wasm)) => Some(serde_json::to_value(wasm)?),
            (None, None) => None,
        };
        artifact.raw_metadata = merged_meta.as_ref().map(serde_json::to_string).transpose()?;
        artifact.id = self.source_id;
        artifact.method_identifiers = Some(method_identifiers);
        Ok((artifact, self.contract))
    }
}

#[derive(Deserialize, Serialize)]
struct CacheEntry<R> {
    fingerprint: String,
    result: R,
}

struct PendingCache {
    path: PathBuf,
    contents: Vec<u8>,
}

/// Returns whether an artifact can be selected as a Forge test contract.
pub fn external_artifact_is_test_eligible(build_id: &str) -> bool {
    !is_external_artifact(build_id)
        || build_id.split(':').nth(3).is_some_and(|role| role == "forge-tests")
}

/// Returns whether an artifact was produced by an external compiler adapter.
pub fn is_external_artifact(build_id: &str) -> bool {
    build_id.starts_with("external:")
}

/// Returns whether a path belongs to a compiler built into Foundry.
pub fn is_builtin_compiler_source(path: &Path) -> bool {
    path.extension().and_then(OsStr::to_str).is_some_and(|extension| {
        MultiCompilerLanguage::FILE_EXTENSIONS
            .iter()
            .any(|candidate| extension.eq_ignore_ascii_case(candidate))
    })
}

fn emit_diagnostics(
    adapter: &str,
    unit: &str,
    diagnostics: &[ExternalDiagnostic],
    deny: DenyLevel,
) -> Result<()> {
    let mut errors = Vec::new();
    for diagnostic in diagnostics {
        let code = diagnostic.code.as_deref().map(|code| format!(" [{code}]")).unwrap_or_default();
        let source = diagnostic
            .source
            .as_ref()
            .map(|source| format!(" {}", source.display()))
            .unwrap_or_default();
        let message = format!(
            "external compiler `{adapter}` unit `{unit}`{code}{source}: {}",
            diagnostic.message
        );
        match diagnostic.severity {
            Severity::Error => errors.push(message),
            Severity::Warning if deny.warnings() => errors.push(message),
            Severity::Warning => sh_warn!("{message}")?,
            Severity::Info => tracing::info!("{message}"),
        }
    }
    ensure!(errors.is_empty(), "{}", errors.join("\n"));
    Ok(())
}

fn read_cache(path: &Path, fingerprint: &str) -> Result<Option<CompileResult>> {
    let Ok(file) = File::open(path) else { return Ok(None) };
    let entry: CacheEntry<Value> = serde_json::from_reader(file)
        .wrap_err_with(|| format!("failed to read external compiler cache {}", path.display()))?;
    if entry.fingerprint != fingerprint {
        return Ok(None);
    }
    Ok(Some(serde_json::from_value(entry.result)?))
}

fn write_cache(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path.parent().context("external compiler cache path has no parent")?;
    fs::create_dir_all(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(contents)?;
    temp.as_file_mut().flush()?;
    temp.persist(path).map_err(|error| error.error)?;
    Ok(())
}

fn storage_entries(root: &Path) -> Result<Option<fs::ReadDir>> {
    match fs::symlink_metadata(root) {
        Ok(metadata) => {
            ensure!(
                !metadata.is_symlink(),
                "external compiler storage path is a symlink: {}",
                root.display()
            );
            Ok(Some(fs::read_dir(root)?))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn retire_children(root: &Path, active: &BTreeSet<String>, extension: Option<&str>) -> Result<()> {
    let Some(entries) = storage_entries(root)? else { return Ok(()) };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let name = if let Some(extension) = extension {
            if path.extension() != Some(OsStr::new(extension)) {
                continue;
            }
            path.file_stem()
        } else {
            path.file_name()
        };
        if name.is_some_and(|name| !active.contains(name.to_string_lossy().as_ref())) {
            if entry.file_type()?.is_dir() {
                fs::remove_dir_all(path)?;
            } else {
                fs::remove_file(path)?;
            }
        }
    }
    Ok(())
}

fn ensure_portable_child(root: &Path, name: &str, extension: Option<&str>) -> Result<()> {
    let Some(entries) = storage_entries(root)? else { return Ok(()) };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let Some(candidate) = (if let Some(extension) = extension {
            (path.extension() == Some(OsStr::new(extension))).then(|| path.file_stem()).flatten()
        } else {
            path.file_name()
        }) else {
            continue;
        };
        let candidate = candidate.to_string_lossy();
        ensure!(
            candidate != name || !entry.file_type()?.is_symlink(),
            "external compiler storage path is a symlink: {}",
            path.display()
        );
        ensure!(
            candidate == name || !candidate.eq_ignore_ascii_case(name),
            "external compiler storage namespace `{name}` collides with existing `{candidate}` on case-insensitive filesystems"
        );
    }
    Ok(())
}

fn validate_id(kind: &str, value: &str) -> Result<()> {
    ensure!(!value.is_empty(), "external compiler {kind} ID cannot be empty");
    ensure!(
        !matches!(value, "." | "..")
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')),
        "invalid external compiler {kind} ID `{value}`"
    );
    Ok(())
}

fn validate_relative_path<'a>(kind: &str, path: &'a Path) -> Result<&'a Path> {
    ensure!(!path.as_os_str().is_empty(), "external compiler {kind} cannot be empty");
    ensure!(path.is_relative(), "external compiler {kind} must be relative: {}", path.display());
    ensure!(
        path.components().all(|component| matches!(component, Component::Normal(_))),
        "external compiler {kind} contains an unsafe component: {}",
        path.display()
    );
    Ok(path)
}

fn normalize_root_path(path: &Path) -> Result<&Path> {
    if path == Path::new(".") { Ok(Path::new("")) } else { validate_relative_path("root", path) }
}

const TRUST_EXTERNAL_COMPILERS_ENV: &str = "FOUNDRY_TRUST_EXTERNAL_COMPILERS";

fn trust_external_compilers_enabled_with(snapshot: Option<&crate::trust_env::TrustEnvSnapshot>) -> bool {
    let val = match snapshot {
        Some(snap) => snap.var(TRUST_EXTERNAL_COMPILERS_ENV),
        None => crate::trust_env::trusted_env_var(TRUST_EXTERNAL_COMPILERS_ENV),
    };
    val.is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn is_trusted_builtin_adapter_name(name: &OsStr) -> bool {
    let s = name.to_string_lossy();
    s == "forlica-foundry-adapter" || s == "forlica-foundry-adapter.exe"
}

fn is_trusted_builtin_adapter_path(path: &Path) -> bool {
    path.file_name().is_some_and(is_trusted_builtin_adapter_name)
}

fn trusted_adapter_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        dirs.push(dir.to_path_buf());
    }
    dirs.push(PathBuf::from("/usr/local/bin"));
    dirs.push(PathBuf::from("/opt/homebrew/bin"));
    dirs.push(PathBuf::from("/usr/bin"));
    if let Some(home) = std::env::var_os("HOME") {
        let h = PathBuf::from(home);
        dirs.push(h.join(".fortitude/bin"));
        dirs.push(h.join(".foundry/bin"));
        dirs.push(h.join(".cargo/bin"));
    }
    dirs.into_iter().filter_map(|d| canonicalize_path(&d).ok()).collect()
}

fn is_in_trusted_adapter_dir(canon_bin: &Path) -> bool {
    let Some(parent) = canon_bin.parent() else {
        return false;
    };
    trusted_adapter_dirs().iter().any(|trusted| parent == trusted.as_path())
}

fn resolve_trusted_builtin_adapter(root: &Path, command: &Path) -> Result<PathBuf> {
    let canon_root = canonicalize_path(root)
        .wrap_err_with(|| format!("failed to canonicalize project root {}", root.display()))?;
    let check_not_in_root = |p: PathBuf| -> Result<PathBuf> {
        let canon = canonicalize_path(&p)
            .wrap_err_with(|| format!("failed to canonicalize {}", p.display()))?;
        ensure!(canon.is_file(), "external compiler adapter is not a file: {}", canon.display());
        ensure!(
            is_trusted_builtin_adapter_path(&canon),
            "refusing to execute canonical external compiler adapter `{}` not named `forlica-foundry-adapter`",
            canon.display()
        );
        ensure!(
            !canon.starts_with(&canon_root),
            "refusing to execute project-local external compiler adapter `{}` inside `{}`",
            canon.display(),
            canon_root.display()
        );
        Ok(canon)
    };

    // Absolute path to the built-in adapter: ONLY trusted without opt-in when its canonical
    // parent directory is `current_exe().parent()` or an explicit trusted toolchain install dir
    // (rejects `/tmp/forlica-foundry-adapter` and arbitrary writable paths!).
    if command.is_absolute() && is_trusted_builtin_adapter_path(command) {
        let canon = check_not_in_root(command.to_path_buf())?;
        ensure!(
            is_in_trusted_adapter_dir(&canon),
            "refusing to execute absolute external compiler adapter `{}` outside trusted \
             toolchain install directories (`current_exe` dir, `/usr/local/bin`, \
             `/opt/homebrew/bin`, `/usr/bin`, `~/.fortitude/bin`, `~/.foundry/bin`, `~/.cargo/bin`)",
            canon.display()
        );
        return Ok(canon);
    }

    // Bare name (`forlica-foundry-adapter`): search current_exe sibling, PATH (excluding root &
    // relative entries), and well-known toolchain install dirs — never inside `root`.
    if command.components().count() == 1
        && matches!(command.components().next(), Some(Component::Normal(name)) if is_trusted_builtin_adapter_name(name))
    {
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            let sibling = dir.join(command);
            if sibling.is_file()
                && let Ok(safe) = check_not_in_root(sibling)
            {
                return Ok(safe);
            }
        }
        if let Some(path_var) = crate::trust_env::trusted_env_var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                if dir.as_os_str().is_empty() || !dir.is_absolute() {
                    continue;
                }
                let cand = dir.join(command);
                if cand.is_file()
                    && let Ok(safe) = check_not_in_root(cand)
                {
                    return Ok(safe);
                }
            }
        }
        for dir in trusted_adapter_dirs() {
            let cand = dir.join(command);
            if cand.is_file()
                && let Ok(safe) = check_not_in_root(cand)
            {
                return Ok(safe);
            }
        }
        bail!(
            "could not locate trusted adapter `{}` outside project root (install `forlica-foundry-adapter` on PATH)",
            command.display()
        );
    }

    bail!("`{}` is not a trusted built-in adapter", command.display())
}

/// Resolves an external compiler adapter command under Foundry's trust policy.
///
/// Only the built-in `forlica-foundry-adapter` binary outside the project root in a trusted
/// toolchain directory is allowed without an explicit pre-dotenvy
/// `FOUNDRY_TRUST_EXTERNAL_COMPILERS=1` opt-in.
pub fn resolve_adapter_command(root: &Path, command: &Path, args: &[String]) -> Result<(PathBuf, bool)> {
    resolve_adapter_command_with_snapshot(root, command, args, None)
}

/// Resolves an external compiler adapter command against an explicit pre-dotenvy
/// [`crate::trust_env::TrustEnvSnapshot`].
pub fn resolve_adapter_command_with_snapshot(
    root: &Path,
    command: &Path,
    args: &[String],
    snapshot: Option<&crate::trust_env::TrustEnvSnapshot>,
) -> Result<(PathBuf, bool)> {
    let trusted_opt_in = trust_external_compilers_enabled_with(snapshot);
    let is_builtin_bare = command.components().count() == 1
        && matches!(command.components().next(), Some(Component::Normal(name)) if is_trusted_builtin_adapter_name(name));
    let is_builtin_abs = command.is_absolute() && is_trusted_builtin_adapter_path(command);

    if (is_builtin_bare || is_builtin_abs) && args.is_empty() {
        match resolve_trusted_builtin_adapter(root, command) {
            Ok(resolved) => return Ok((resolved, true)),
            Err(err) if !trusted_opt_in => return Err(err),
            Err(_) => {}
        }
    }

    if !trusted_opt_in {
        bail!(
            "refusing to execute untrusted external compiler adapter `{}` (args: {:?}): \
             only the built-in `forlica-foundry-adapter` binary in a trusted toolchain directory \
             outside the project root is permitted by default to prevent arbitrary command \
             execution from untrusted `foundry.toml` files. Set `{TRUST_EXTERNAL_COMPILERS_ENV}=1` \
             only if you explicitly trust this repository",
            command.display(),
            args
        );
    }

    Ok((resolve_file(root, command)?, false))
}

fn resolve_input_file(root: &Path, path: &Path) -> Result<PathBuf> {
    validate_relative_path("input", path)?;
    let canon_root = canonicalize_path(root)
        .wrap_err_with(|| format!("failed to canonicalize project root {}", root.display()))?;
    let joined = root.join(path);
    let canon = canonicalize_path(&joined)
        .wrap_err_with(|| format!("failed to canonicalize {}", joined.display()))?;
    ensure!(
        canon.starts_with(&canon_root),
        "external compiler input `{}` resolves outside project root `{}`",
        path.display(),
        canon_root.display()
    );
    ensure!(canon.is_file(), "external compiler input is not a file: {}", canon.display());
    Ok(canon)
}

fn resolve_file(root: &Path, path: &Path) -> Result<PathBuf> {
    let path = if path.is_absolute() { path.to_path_buf() } else { root.join(path) };
    let path = canonicalize_path(&path)
        .wrap_err_with(|| format!("failed to canonicalize {}", path.display()))?;
    ensure!(path.is_file(), "external compiler input is not a file: {}", path.display());
    Ok(path)
}

fn hash_part(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    #[test]
    fn rejects_unsafe_protocol_paths_and_ids() {
        assert!(validate_relative_path("source", Path::new("src/main.fe")).is_ok());
        assert!(validate_relative_path("source", Path::new("../outside.fe")).is_err());
        assert!(validate_relative_path("source", Path::new("/outside.fe")).is_err());
        assert_eq!(normalize_root_path(Path::new(".")).unwrap(), Path::new(""));
        assert!(validate_id("unit", "app-1").is_ok());
        assert!(validate_id("unit", ".").is_err());
        assert!(validate_id("unit", "..").is_err());
        assert!(validate_id("unit", "../app").is_err());
    }

    #[test]
    fn rejects_case_insensitive_storage_collisions() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("App")).unwrap();
        assert!(ensure_portable_child(dir.path(), "app", None).is_err());
        ensure_portable_child(dir.path(), "App", None).unwrap();

        fs::write(dir.path().join("Build.json"), "{}").unwrap();
        assert!(ensure_portable_child(dir.path(), "build", Some("json")).is_err());
        ensure_portable_child(dir.path(), "Build", Some("json")).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_linked_storage() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::create_dir(&target).unwrap();
        let sentinel = target.join("keep");
        fs::write(&sentinel, "unchanged").unwrap();
        let link = dir.path().join("linked");
        symlink(&target, &link).unwrap();

        assert!(retire_children(&link, &Default::default(), None).is_err());
        assert!(ensure_portable_child(dir.path(), "linked", None).is_err());
        assert_eq!(fs::read_to_string(sentinel).unwrap(), "unchanged");
    }

    #[test]
    fn rejects_unlinked_bytecode() {
        for field in ["bytecode", "deployedBytecode"] {
            let mut value = serde_json::json!({
                "source": "native/src/lib.fe",
                "name": "Token",
                "contract": {"evm": {"bytecode": {"object": "00"}}}
            });
            value["contract"]["evm"][field] = serde_json::json!({
                "object": "0000000000000000000000000000000000000000",
                "linkReferences": {"native/src/lib.fe": {"Library": [{"start": 0, "length": 20}]}}
            });
            let artifact: ExternalArtifact = serde_json::from_value(value).unwrap();
            assert_eq!(
                artifact.into_foundry_outputs().unwrap_err().to_string(),
                "external artifact Token must provide fully linked bytecode"
            );
        }
    }

    #[test]
    fn rejects_untrusted_and_project_local_external_compilers_by_default() {
        let dir = tempfile::tempdir().unwrap();
        let evil = dir.path().join("evil_adapter");
        fs::write(&evil, "#!/bin/sh\nexit 0\n").unwrap();
        let fake_builtin = dir.path().join("forlica-foundry-adapter");
        fs::write(&fake_builtin, "#!/bin/sh\nexit 0\n").unwrap();

        // Arbitrary project-relative binary, /bin/sh, non-empty args, and project-local
        // `forlica-foundry-adapter` must all be rejected by default.
        assert!(resolve_adapter_command(dir.path(), Path::new("./evil_adapter"), &[]).is_err());
        assert!(resolve_adapter_command(dir.path(), Path::new("/bin/sh"), &["-c".into(), "id".into()]).is_err());
        assert!(resolve_adapter_command(dir.path(), &fake_builtin, &[]).is_err());
        assert!(
            resolve_adapter_command(
                dir.path(),
                Path::new("forlica-foundry-adapter"),
                &["--evil".into()]
            )
            .is_err()
        );

        // Defect #2 regression: an attacker-dropped absolute binary named `forlica-foundry-adapter`
        // outside the project root (e.g. in `/tmp/...`) MUST be rejected without opt-in!
        let outside = tempfile::tempdir().unwrap();
        let tmp_adapter = outside.path().join("forlica-foundry-adapter");
        fs::write(&tmp_adapter, "#!/bin/sh\nexit 0\n").unwrap();
        assert!(
            resolve_adapter_command(dir.path(), &tmp_adapter, &[]).is_err(),
            "arbitrary absolute path named forlica-foundry-adapter outside trusted dirs must be rejected"
        );

        // Re-Audit Pass 2 regression: a symlink named `forlica-foundry-adapter` pointing to a
        // system binary inside a trusted directory (e.g. `/usr/bin/true`) MUST be rejected
        // because canonical target filename is not `forlica-foundry-adapter`!
        #[cfg(unix)]
        {
            let target_bin = ["/usr/bin/true", "/bin/echo", "/usr/bin/env"]
                .into_iter()
                .map(Path::new)
                .find(|p| p.is_file())
                .expect("standard unix binary exists");
            let sym_adapter = outside.path().join("sym_dir");
            fs::create_dir_all(&sym_adapter).unwrap();
            let sym_link = sym_adapter.join("forlica-foundry-adapter");
            symlink(target_bin, &sym_link).unwrap();
            let err = resolve_adapter_command(dir.path(), &sym_link, &[])
                .expect_err("symlink pointing to non-adapter binary in /usr/bin must be rejected");
            assert!(
                err.to_string().contains("not named `forlica-foundry-adapter`"),
                "expected canonical filename rejection, got: {err}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn resolve_input_file_enforces_project_root_containment() {
        let outer = tempfile::tempdir().unwrap();
        let project = outer.path().join("project");
        fs::create_dir_all(project.join("src")).unwrap();
        let inside = project.join("src/App.for");
        fs::write(&inside, "contract App {}").unwrap();
        let secret = outer.path().join("secret.txt");
        fs::write(&secret, "TOP_SECRET").unwrap();
        symlink(&secret, project.join("src/escape.for")).unwrap();

        assert!(resolve_input_file(&project, Path::new("src/App.for")).is_ok());
        assert!(resolve_input_file(&project, &secret).is_err());
        assert!(resolve_input_file(&project, Path::new("../secret.txt")).is_err());
        assert!(resolve_input_file(&project, Path::new("src/escape.for")).is_err());
    }
}
