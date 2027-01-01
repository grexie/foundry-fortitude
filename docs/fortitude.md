# Fortitude Backend for Foundry (`foundry-fortitude`)

`foundry-fortitude` extends Foundry (`forge`, `cast`, `anvil`) with a feature-gated (`fortitude`, enabled by default in this fork) backend for the **Fortitude** post-quantum shielded blockchain and **Forlica (`.for`)** smart contract language.

## Architecture

```text
Foundry CLI (forge · cast · anvil)
         │
         ▼
crates/fortitude (`foundry-fortitude` + `forlica-foundry-adapter`)
  ├── External compiler adapter (`target = "wasm32-wasip2"`) ──▶ forc (WASI P2 .wasm, .solid, FIP-4 ABI, layout, L2 circuits)
  ├── In-process WASI P2 VM (`fort:contract@0.1.0`)          ──▶ Native `forge test` + fuzzing + invariants + Fortitude cheatcodes
  ├── Fortitude RPC & `fort` CLI wallet bridge               ──▶ `forge create`, `cast call`, `cast send`, `cast receipt`
  ├── Fortscan verification provider                         ──▶ `forge verify-contract fort1... <path>:<contract> --network fortitude`
  └── Local Fortitude simulation devnet                      ──▶ `anvil --network fortitude`
```

## Quickstart

```bash
# Install Fortitude v0.9.5+ (`fort` and `forc`), then build this fork:
cargo install --path crates/fortitude --bin forlica-foundry-adapter
cargo install --path crates/forge --bin forge
cargo install --path crates/cast --bin cast
cargo install --path crates/anvil --bin anvil

# Scaffold a new Forlica project
forge init my-fort-app --network fortitude
# or: forge init my-fort-app --template grexie/forlica-template
cd my-fort-app

# Build WASI Preview 2 (.wasm / .solid / FIP-4 ABI / layout / L2 circuits)
forge build

# Run native Forlica unit tests, property fuzzing, invariant tests, and Fortitude cheatcodes
forge test --network fortitude

# Format .for (and .sol) contracts
forge fmt

# Run a local Fortitude simulation devnet
anvil --network fortitude

# Deploy to Maranaia Testnet (Chain 4314)
# Storage backend is `slots` (default) or `legacy`.
# Pass `--leaf-index <N>` (or omit to auto-discover a spendable note via `fort scan`).
forge create src/Counter.for:Counter \
  --network fortitude \
  --rpc-url maranaia \
  --wallet deployer \
  --fortitude.storage slots \
  --broadcast \
  --verify \
  --constructor-args 42

# Verify an existing contract on Fortscan (HTTPS required for non-loopback verifiers)
forge verify-contract fort1... src/Counter.for:Counter \
  --network fortitude \
  --rpc-url maranaia

# Interact via Cast
cast sig --network fortitude "transfer(tag40,uint256)"
cast call fort1... "totalSupply()(uint256)" --rpc-url maranaia
# IMPORTANT: `tag40` parameters (e.g. FRC-20 recipients) are 40-byte contract-and-chain-bound
# Base36 tags (`ft1...`, 65 chars), NEVER raw `fort1...` wallet addresses! Passing a `fort1...`
# address or wrong-contract/wrong-chain `ft1...` tag as `tag40` is rejected both client-side and
# on-chain by Solid VM `verify-tag40` to prevent permanently stranding funds.
cast send fort1... "transfer(tag40,uint256)" ft1<recipient_contract_scoped_tag40> 1000 \
  --network fortitude \
  --rpc-url maranaia \
  --wallet deployer \
  --scoped
cast receipt 0x<tx-hash> --network fortitude --rpc-url maranaia
```

### Network Endpoints

- **Mainnet (Chain 4134):** `https://rpc.mainnet.fortitude.grexie.com`
- **Maranaia Testnet (Chain 4314, `v0.9.5` Protocol `V18` genesis `c75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7`, `allocations_root` `4f415fce0b83400ea5f98136779969e00de39e0bc4a63133177c9ebaf0995dc8`):** `https://rpc.testnet-maranaia.fortitude.grexie.com`
- **Local Simulation Devnet:** `http://127.0.0.1:8545`
- **Canonical `v0.9.5` / `FIP-120` Genesis System Contracts:**
  - `GrexieAuthorityRegistryProxy`: Mainnet `fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c` · Maranaia `fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8`
  - `FortitudeBugBountyProxy` (`FIP-120`): Mainnet `fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96` · Maranaia `fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre`

## Local Anvil Simulation Fidelity Disclosure

`anvil --network fortitude` runs an **in-process local simulation devnet**, not a full consensus validator network:

- `GET /status` and `anvil_nodeInfo` explicitly return `"simulation": true`, `"consensus_mode": "local_simulation"`, and `"finality_verified": false` (advertising Protocol `V18`, version `0.9.5`).
- `finalized_height` in local Anvil represents the simulated local block height only — **do not treat local Anvil `/status` responses as BFT/consensus finality guarantees**.
- The local VM enforces Protocol `V18` `128 KiB` deploy bytecode cap, `512 KiB` `delegate-call` payload cap, `FORTCODE` read-only code-hash queries on `L1_SPONSOR_REG`, production NIST FIPS 204/205 ML-DSA-65 / ML-DSA-87 / SLH-DSA verification, FIPS 203 ML-KEM-1024 (`FIP-118`, `forts3:`, `1,569`-byte custody envelopes), native `tag40` (`caller-tag40`, `verify-tag40`, `derive-tag40`), KoalaBear Poseidon2 hashing, Plonky3 FRI STARK verification (`FTL2ST02`/`FTL2PF02` & Mode B v3 context), `FIP-115` custody state-machine invariants, `FIP-117` deferred execution (`DEFERRED-001` Option 1 custody burn/refund), and EIP-2200/2929/3529 warm/cold storage gas schedules.

## External Compiler Protocol (`wasm32-wasip2`)

Foundry's external compiler adapter protocol (`crates/common/src/external_compiler.rs`) has been extended to negotiate `"target": "wasm32-wasip2"` and accept first-class `wasm` artifacts (`componentBase64`, `solidBase64`, `fip4Selectors`, `storageLayout`, `circuits`, `sourceHash`, `artifactHash`) without disguising WASM bytecode as EVM bytecode. Sidecar `<Contract>.wasm`, `<Contract>.solid`, `<Contract>.layout.json`, and `<Contract>.circuits.json` files are emitted alongside Foundry's normalized artifact JSON under `out/.external/forlica/`.

**Security:** By default, Foundry only executes the trusted built-in `forlica-foundry-adapter` binary located outside the project root and resolves `forc` exclusively from `FORTITUDE_FORC`, `PATH`, or standard install directories (never project-local paths or arbitrary `foundry.toml` commands). To pin a specific `forc` binary digest, set `compiler_sha256 = "<64-hex>"` under `[profile.default.external_compilers.settings]`.

## Fortitude Cheatcodes (`IVm`)

Available to Forlica test contracts via `lib/fort-std/src/Test.for` (intercepted at the canonical 32-byte Fortitude-native `FORT_VM_ADDRESS = SHA3-256("fort:foundry:vm:v1:") = 0x0b5579d431c734a07adc70517876916bdfdf36ed1b1fd48c09514f4e41dc24a8`):

- `vm.dealShielded(address account, uint256 amount)` / `vm.shieldedBalance(address account)`
- `vm.prankWallet(bytes32 seed)` / `vm.startPrankWallet(bytes32 seed)` / `vm.stopPrankWallet()` / `vm.deriveCallerTag40(bytes32 seed, address targetContract) -> bytes40` / `vm.deriveCallerTag(bytes32 seed, address targetContract) -> bytes32` *(recommended for multi-contract flows: derives a distinct contract-scoped KoalaBear Poseidon2 `tag40` per target contract)*
- `vm.prankCallerTag(bytes32 tag)` / `vm.startPrankCallerTag(bytes32 tag)` / `vm.stopPrankCallerTag()` *(low-level single-contract raw override)*
- `vm.expectNullifierSpent(bytes32 nullifier)` / `vm.spendNullifier(bytes32 nullifier)` / `vm.isNullifierSpent(bytes32)`
- `vm.advanceEpoch(uint64 epochs)` / `vm.currentEpoch()` / `vm.warp(uint64 ms)` / `vm.roll(uint64 height)`
- `vm.processDeferred()` / `vm.pendingDeferredCount()` *(Phase 0 `FIP-117` deferred execution control)*
- `vm.expectShieldedDeposit(uint256 amount)` / `vm.attachShieldedValue(uint256 amount)`
- `vm.sponsorGas(address sponsor)` / `vm.activeGasSponsor()`
- `vm.expectStateRoot(bytes32 expectedRoot)` / `vm.stateRoot()`
- `vm.expectRevert()` / `vm.expectRevertWithReason(string reason)`
- `vm.deployArtifact(string artifactName, bytes initArgs) -> address`

Full documentation: https://fortitude.grexie.com/forlica/foundry-fortitude.md
