//! Project template scaffolding for `forge init --network fortitude` and `grexie/forlica-template`.

use eyre::Result;
use std::{fs, path::Path};

pub const FOUNDRY_TOML: &str = r#"[profile.default]
src = "src"
out = "out"
libs = ["lib"]
network = "fortitude"

[[profile.default.external_compilers]]
id = "forlica"
command = "forlica-foundry-adapter"
roots = ["src", "test"]

[profile.default.external_compilers.settings]
compiler = "forc"
# Pin the `forc` binary SHA-256 digest for reproducible builds (`0.8.7+`):
# compiler_sha256 = "<64-char lowercase hex sha256>"
target = "wasm32-wasip2"
storage = "slots"

[rpc_endpoints]
mainnet = "https://rpc.mainnet.fortitude.grexie.com"
maranaia = "https://rpc.testnet-maranaia.fortitude.grexie.com"
local = "http://127.0.0.1:8545"
"#;

pub const FORT_STD_TEST_FOR: &str = r#"// SPDX-License-Identifier: MIT OR Apache-2.0
pragma forlica ^0.9.0;

/// Fortitude Foundry Cheatcode VM interface intercepted at the canonical 32-byte
/// Fortitude-native `FORT_VM_ADDRESS` (`SHA3-256("fort:foundry:vm:v1:")` =
/// `0x0b5579d431c734a07adc70517876916bdfdf36ed1b1fd48c09514f4e41dc24a8`).
interface IVm {
    /// Credits `amount` of shielded FORT to `account` in the local test VM.
    function dealShielded(address account, uint256 amount) external;

    /// Returns the test VM shielded FORT balance of `account`.
    function shieldedBalance(address account) external view returns (uint256);

    /// Contract-scoped wallet prank for the next external call: derives a distinct
    /// KoalaBear Poseidon2 `caller-tag` bound to the target contract address from `seed`.
    function prankWallet(bytes32 seed) external;

    /// Persistently impersonates wallet `seed` across contracts, deriving a unique
    /// contract-scoped `caller-tag` per target contract until `stopPrankWallet()`.
    function startPrankWallet(bytes32 seed) external;

    /// Clears persistent contract-scoped wallet prank.
    function stopPrankWallet() external;

    /// Derives the deterministic 40-byte contract-and-chain-bound `tag40` (`ft1...` Base36)
    /// for wallet `seed` on `targetContract`.
    function deriveCallerTag40(bytes32 seed, address targetContract) external view returns (bytes40);

    /// Derives the raw 32-byte contract-scoped caller tag for wallet `seed` on `targetContract`.
    function deriveCallerTag(bytes32 seed, address targetContract) external view returns (bytes32);

    /// Low-level single-call override of `msg.sender` (`caller-tag`).
    /// For multi-contract flows, prefer `prankWallet` / `startPrankWallet` so each contract
    /// observes its own contract-scoped `tag40` pseudonym.
    function prankCallerTag(bytes32 tag) external;

    /// Persistent low-level `caller-tag` override scoped to a single target contract.
    /// Reusing the same raw tag across different contracts errors; use `startPrankWallet`.
    function startPrankCallerTag(bytes32 tag) external;

    /// Clears persistent `caller-tag` override.
    function stopPrankCallerTag() external;

    /// Asserts that `nullifier` is spent before the test completes.
    function expectNullifierSpent(bytes32 nullifier) external;

    /// Marks `nullifier` as spent in test VM state.
    function spendNullifier(bytes32 nullifier) external;

    /// Returns whether `nullifier` has been marked spent.
    function isNullifierSpent(bytes32 nullifier) external view returns (bool);

    /// Advances consensus epoch by `epochs` (updating height & millisecond timestamp).
    function advanceEpoch(uint64 epochs) external;

    /// Returns the current consensus epoch.
    function currentEpoch() external view returns (uint64);

    /// Sets deterministic block timestamp in milliseconds since Unix epoch (and executes due FIP-117 deferred calls).
    function warp(uint64 timestampMs) external;

    /// Sets deterministic block height.
    function roll(uint64 blockHeight) external;

    /// Processes up to one block's bounded batch of due FIP-117 deferred executions and returns count processed.
    function processDeferred() external returns (uint64);

    /// Returns the number of pending FIP-117 deferred executions currently queued.
    function pendingDeferredCount() external view returns (uint64);

    /// Asserts that a shielded deposit of `amount` base units occurs during the test.
    function expectShieldedDeposit(uint256 amount) external;

    /// Attaches `amount` of disclosed shielded value to the next external call.
    function attachShieldedValue(uint256 amount) external;

    /// Enables FIP-103 gas sponsorship funded by `sponsor`.
    function sponsorGas(address sponsor) external;

    /// Returns the currently active FIP-103 gas sponsor address.
    function activeGasSponsor() external view returns (address);

    /// Asserts that the deterministic post-test state root equals `expectedRoot`.
    function expectStateRoot(bytes32 expectedRoot) external;

    /// Returns the current deterministic state root of the test VM.
    function stateRoot() external view returns (bytes32);

    /// Expects the next external call to revert (any reason).
    function expectRevert() external;

    /// Expects the next external call to revert with `reason`.
    function expectRevertWithReason(string reason) external;

    /// Deploys a compiled project artifact by contract name and optional FIP-4 init args.
    function deployArtifact(string artifactName, bytes initArgs) external returns (address);
}

/// Base contract for Forlica Foundry tests (`forge test --network fortitude`).
abstract contract FortTest {
    /// Canonical 32-byte Fortitude-native cheatcode address: `SHA3-256("fort:foundry:vm:v1:")`.
    address internal constant VM_ADDRESS = address(0x0b5579d431c734a07adc70517876916bdfdf36ed1b1fd48c09514f4e41dc24a8);
    IVm internal vm;

    constructor() {
        vm = IVm(VM_ADDRESS);
    }

    function initVm() internal {
        vm = IVm(VM_ADDRESS);
    }

    function assertEq(uint256 a, uint256 b) internal pure {
        require(a == b, "assertEq(uint256) failed");
    }

    function assertEqAddr(address a, address b) internal pure {
        require(a == b, "assertEqAddr(address) failed");
    }

    function assertEqTag40(bytes40 a, bytes40 b) internal pure {
        require(a == b, "assertEqTag40(bytes40) failed");
    }

    function assertEqTag(tag32 a, tag32 b) internal pure {
        require(a == b, "assertEqTag(tag32) failed");
    }

    function assertEqBytes32(bytes32 a, bytes32 b) internal pure {
        require(a == b, "assertEqBytes32(bytes32) failed");
    }

    function assertTrue(bool cond) internal pure {
        require(cond, "assertTrue failed");
    }
}
"#;

pub const COUNTER_FOR: &str = r#"// SPDX-License-Identifier: MIT OR Apache-2.0
pragma forlica ^0.9.0;

/// Minimal Forlica counter contract compiled to deterministic WASI Preview 2 (`wasm32-wasip2`).
contract Counter {
    uint256 public number;
    tag40 public lastCaller;

    event NumberSet(uint256 newNumber, tag40 caller);

    constructor(uint256 initial) {
        number = initial;
        lastCaller = msg.sender;
    }

    function setNumber(uint256 newNumber) external {
        number = newNumber;
        lastCaller = msg.sender;
        emit NumberSet(newNumber, msg.sender);
    }

    function increment() external {
        number += 1;
        lastCaller = msg.sender;
    }

    function decrement() external {
        require(number > 0, "Counter: underflow");
        number -= 1;
        lastCaller = msg.sender;
    }

    function getNumber() external view returns (uint256) {
        return number;
    }

    /// Accepts attached shielded FORT into FIP-115 Mode A contract custody.
    function depositCustody() external returns (uint128) {
        return custody.accept();
    }

    /// Returns `(total, reserved, free)` FIP-115 Mode A custody balances.
    function custodyBalances() external view returns (uint128, uint128, uint128) {
        return custody.balances();
    }

    /// Schedules a FIP-117 deferred increment at `block.timestamp + delayMs`.
    function scheduleIncrement(uint64 delayMs) external {
        defer(block.timestamp + delayMs, 300000) {
            this.number += 1;
        }
    }
}
"#;

pub const COUNTER_TEST_FOR: &str = r#"// SPDX-License-Identifier: MIT OR Apache-2.0
pragma forlica ^0.9.0;

import "../lib/fort-std/src/Test.for";
import "../src/Counter.for";

interface ICounter {
    function setNumber(uint256 newNumber) external;
    function increment() external;
    function decrement() external;
    function getNumber() external view returns (uint256);
    function lastCaller() external view returns (tag40);
    function depositCustody() external returns (uint128);
    function custodyBalances() external view returns (uint128, uint128, uint128);
    function scheduleIncrement(uint64 delayMs) external;
}

contract CounterTest is FortTest {
    ICounter internal counter;
    address internal counterAddr;

    function setUp() external {
        bytes memory initArgs = abi.encodePacked(uint256(41));
        address deployed = vm.deployArtifact("Counter", initArgs);
        counterAddr = deployed;
        counter = ICounter(deployed);
    }

    function testIncrement() external {
        counter.increment();
        assertEq(counter.getNumber(), 42);
    }

    function testExpectRevertUnderflow() external {
        bytes memory zeroInit = abi.encodePacked(uint256(0));
        ICounter zeroCounter = ICounter(vm.deployArtifact("Counter", zeroInit));
        vm.expectRevertWithReason("Counter: underflow");
        zeroCounter.decrement();
    }

    function testPrankCallerTag() external {
        bytes32 aliceRaw = bytes32(0x1111111111111111111111111111111111111111111111111111111111111111);
        bytes40 expected = tag40.forContract(aliceRaw, counterAddr);
        vm.prankCallerTag(aliceRaw);
        counter.setNumber(99);
        assertEq(counter.getNumber(), 99);
        assertEqTag40(counter.lastCaller(), expected);
    }

    function testPrankWalletContractScoped() external {
        bytes32 aliceSeed = bytes32(0x4242424242424242424242424242424242424242424242424242424242424242);
        bytes40 expectedTag = vm.deriveCallerTag40(aliceSeed, counterAddr);
        vm.prankWallet(aliceSeed);
        counter.setNumber(77);
        assertEq(counter.getNumber(), 77);
        assertEqTag40(counter.lastCaller(), expectedTag);
    }

    function testFip115CustodyDeposit() external {
        vm.attachShieldedValue(500);
        uint128 accepted = counter.depositCustody();
        assertEq(uint256(accepted), 500);
        (uint128 total, uint128 reserved, uint128 free) = counter.custodyBalances();
        assertEq(uint256(total), 500);
        assertEq(uint256(reserved), 0);
        assertEq(uint256(free), 500);
    }

    function testFip117DeferredIncrement() external {
        counter.scheduleIncrement(5000);
        assertEq(uint256(vm.pendingDeferredCount()), 1);
        assertEq(counter.getNumber(), 41);
        vm.warp(block.timestamp + 5000);
        assertEq(uint256(vm.pendingDeferredCount()), 0);
        assertEq(counter.getNumber(), 42);
    }

    function testFortitudeCheatcodes() external {
        address alice = address(0x1111111111111111111111111111111111111111111111111111111111111111);
        address sponsor = address(0x2222222222222222222222222222222222222222222222222222222222222222);
        bytes32 nf = bytes32(0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa);

        vm.dealShielded(alice, 1000);
        assertEq(vm.shieldedBalance(alice), 1000);

        vm.sponsorGas(sponsor);
        assertEqAddr(vm.activeGasSponsor(), sponsor);

        vm.advanceEpoch(2);
        assertEq(uint256(vm.currentEpoch()), 2);

        vm.expectNullifierSpent(nf);
        vm.spendNullifier(nf);
        assertTrue(vm.isNullifierSpent(nf));

        bytes32 root = vm.stateRoot();
        vm.expectStateRoot(root);
    }

    function testFuzzSetNumber(uint64 x) external {
        uint256 v = uint256(x);
        counter.setNumber(v);
        assertEq(counter.getNumber(), v);
    }
}
"#;

pub const GITIGNORE: &str = r#"# Compiler files
cache/
out/

# Local Fortitude devnet state
.fortitude-dev/
"#;

pub const README_MD: &str = r#"# Forlica Foundry Project

Built for [Fortitude](https://fortitude.grexie.com) (`v0.9.5`, Protocol `V18`) using [`foundry-fortitude`](https://github.com/grexie/foundry-fortitude) and `forc` (`^0.9.5`).

Includes starter examples for native `tag40` (`ft1...` Base36), `bytes40`, `address`, `expectRevert`, `FIP-115` Mode A custody, `FIP-117` deferred execution, and `FIP-118` (`forts3:` / `ML-KEM-1024`). Pin `compiler_sha256` in `foundry.toml` for reproducible Fortscan verification.

## Quickstart

```bash
# Build Forlica (.for) contracts into WASI Preview 2 (.wasm) artifacts
forge build

# Run native Forlica tests & fuzzing with Fortitude cheatcodes (FIP-115, FIP-117, expectRevert)
forge test --network fortitude

# Format .for files
forge fmt

# Start a local Fortitude simulation devnet (Protocol V18, `"simulation": true` in `/status`)
anvil --network fortitude

# Deploy to Maranaia Testnet (Chain 4314, v0.9.5 genesis c75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7)
# Pass `--leaf-index <N>` (or omit to auto-discover via `fort scan`)
forge create src/Counter.for:Counter \
  --network fortitude \
  --rpc-url maranaia \
  --wallet deployer \
  --fortitude.storage slots \
  --broadcast \
  --constructor-args 42

# Verify source on Fortscan
forge verify-contract fort1... src/Counter.for:Counter \
  --network fortitude \
  --rpc-url maranaia
```
"#;

/// Writes a complete ready-to-run Fortitude/Forlica Foundry project into `root`.
pub fn scaffold_forlica_project(root: &Path, empty: bool) -> Result<()> {
    fs::create_dir_all(root.join("src"))?;
    fs::create_dir_all(root.join("test"))?;
    fs::create_dir_all(root.join("script"))?;
    fs::create_dir_all(root.join("lib/fort-std/src"))?;

    fs::write(root.join("foundry.toml"), FOUNDRY_TOML)?;
    fs::write(root.join(".gitignore"), GITIGNORE)?;
    fs::write(root.join("README.md"), README_MD)?;
    fs::write(root.join("lib/fort-std/src/Test.for"), FORT_STD_TEST_FOR)?;

    if !empty {
        fs::write(root.join("src/Counter.for"), COUNTER_FOR)?;
        fs::write(root.join("test/Counter.t.for"), COUNTER_TEST_FOR)?;
    }
    Ok(())
}
