# Fortitude Backend for Foundry (`foundry-fortitude`)

`foundry-fortitude` extends Foundry (`forge`, `cast`, `anvil`) with a feature-gated (`fortitude`, enabled by default in this fork) backend for the **Fortitude** post-quantum shielded blockchain and **Forlica (`.for`)** smart contract language.

## Architecture

```text
Foundry CLI (forge · cast · anvil)
         │
         ▼
crates/fortitude (`foundry-fortitude` + `forlica-foundry-adapter`)
  ├── External compiler adapter (`target = "wasm32-wasip2"`) ──▶ forc (WASI P2 .wasm, .solid, FIP-4 ABI, layout, L2 circuits)
  ├── In-process WASI P2 VM (`fort:contract@0.1.0`)          ──▶ Native `forge test` + fuzzing + Fortitude cheatcodes
  ├── Fortitude RPC & `fort` CLI wallet bridge               ──▶ `forge create`, `cast call`, `cast send`, `cast receipt`
  ├── Fortscan verification provider                         ──▶ `forge verify-contract fort1... <path>:<contract> --network fortitude`
  └── Local Fortitude devnet                                 ──▶ `anvil --network fortitude`
```

## Quickstart

```bash
# Install Fortitude v0.8.4+ (`fort` and `forc`), then build this fork:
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

# Run native Forlica unit tests, fuzz tests, and Fortitude cheatcodes
forge test --network fortitude

# Format .for (and .sol) contracts
forge fmt

# Run a local Fortitude devnet
anvil --network fortitude

# Deploy to Maranaia Testnet (Chain 4314)
forge create src/Counter.for:Counter \
  --network fortitude \
  --rpc-url maranaia \
  --wallet deployer \
  --broadcast \
  --verify \
  --constructor-args 42

# Verify an existing contract on Fortscan
forge verify-contract fort1... src/Counter.for:Counter \
  --network fortitude \
  --rpc-url maranaia

# Interact via Cast
cast sig --network fortitude "transfer(tag32,uint256)"
cast call fort1... "totalSupply()(uint256)" --rpc-url maranaia
cast send fort1... "transfer(address,uint256)" fort1recipient... 1000 --network fortitude --rpc-url maranaia --wallet deployer
cast receipt 0x<tx-hash> --network fortitude --rpc-url maranaia
```

## External Compiler Protocol (`wasm32-wasip2`)

Foundry's external compiler adapter protocol (`crates/common/src/external_compiler.rs`) has been extended to negotiate `"target": "wasm32-wasip2"` and accept first-class `wasm` artifacts (`componentBase64`, `solidBase64`, `fip4Selectors`, `storageLayout`, `circuits`, `sourceHash`, `artifactHash`) without disguising WASM bytecode as EVM bytecode. Sidecar `<Contract>.wasm`, `<Contract>.solid`, `<Contract>.layout.json`, and `<Contract>.circuits.json` files are emitted alongside Foundry's normalized artifact JSON under `out/.external/forlica/`.

## Fortitude Cheatcodes (`IVm`)

Available to Forlica test contracts via `lib/fort-std/src/Test.for` (intercepted at `FORT_VM_ADDRESS = 0x0000000000000000000000007109709ecfa91a80626ff3989d68f67f5b1dd12d`):

- `vm.dealShielded(tag32 account, uint256 amount)` / `vm.shieldedBalance(tag32 account)`
- `vm.prankCallerTag(tag32 tag)` / `vm.startPrankCallerTag(tag32 tag)` / `vm.stopPrankCallerTag()`
- `vm.expectNullifierSpent(bytes32 nullifier)` / `vm.spendNullifier(bytes32 nullifier)` / `vm.isNullifierSpent(bytes32)`
- `vm.advanceEpoch(uint64 epochs)` / `vm.currentEpoch()` / `vm.warp(uint64 ms)` / `vm.roll(uint64 height)`
- `vm.expectShieldedDeposit(uint256 amount)` / `vm.attachShieldedValue(uint256 amount)`
- `vm.sponsorGas(tag32 sponsor)` / `vm.activeGasSponsor()`
- `vm.expectStateRoot(bytes32 expectedRoot)` / `vm.stateRoot()`
- `vm.expectRevert()` / `vm.expectRevertWithReason(string reason)`
- `vm.deployArtifact(string artifactName, bytes initArgs) -> tag32`

Full documentation: https://fortitude.grexie.com/forlica/foundry-fortitude.md
