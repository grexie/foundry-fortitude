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
target = "wasm32-wasip2"
storage = "slots"

[rpc_endpoints]
maranaia = "https://rpc.testnet-maranaia.fortitude.grexie.com"
local = "http://127.0.0.1:8545"
"#;

pub const FORT_STD_TEST_FOR: &str = r#"// SPDX-License-Identifier: MIT OR Apache-2.0
pragma forlica ^0.8.4;

/// Fortitude Foundry Cheatcode VM interface intercepted at `FORT_VM_ADDRESS`
/// (`0x0000000000000000000000007109709ecfa91a80626ff3989d68f67f5b1dd12d`).
interface IVm {
    /// Credits `amount` of shielded FORT to `account` in the local test VM.
    function dealShielded(tag32 account, uint256 amount) external;

    /// Returns the test VM shielded FORT balance of `account`.
    function shieldedBalance(tag32 account) external view returns (uint256);

    /// Overrides `msg.sender` (`caller-tag`) for the next external call.
    function prankCallerTag(tag32 tag) external;

    /// Persistently overrides `msg.sender` (`caller-tag`) until `stopPrankCallerTag()`.
    function startPrankCallerTag(tag32 tag) external;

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

    /// Sets deterministic block timestamp in milliseconds since Unix epoch.
    function warp(uint64 timestampMs) external;

    /// Sets deterministic block height.
    function roll(uint64 blockHeight) external;

    /// Asserts that a shielded deposit of `amount` base units occurs during the test.
    function expectShieldedDeposit(uint256 amount) external;

    /// Attaches `amount` of disclosed shielded value to the next external call.
    function attachShieldedValue(uint256 amount) external;

    /// Enables FIP-103 gas sponsorship funded by `sponsor`.
    function sponsorGas(tag32 sponsor) external;

    /// Returns the currently active FIP-103 gas sponsor tag.
    function activeGasSponsor() external view returns (tag32);

    /// Asserts that the deterministic post-test state root equals `expectedRoot`.
    function expectStateRoot(bytes32 expectedRoot) external;

    /// Returns the current deterministic state root of the test VM.
    function stateRoot() external view returns (bytes32);

    /// Expects the next external call to revert (any reason).
    function expectRevert() external;

    /// Expects the next external call to revert with `reason`.
    function expectRevertWithReason(string reason) external;

    /// Deploys a compiled project artifact by contract name and optional FIP-4 init args.
    function deployArtifact(string artifactName, bytes initArgs) external returns (tag32);
}

/// Base contract for Forlica Foundry tests (`forge test --network fortitude`).
abstract contract FortTest {
    tag32 internal constant VM_ADDRESS = tag32(0x0000000000000000000000007109709ecfa91a80626ff3989d68f67f5b1dd12d);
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
pragma forlica ^0.8.4;

/// Minimal Forlica counter contract compiled to deterministic WASI Preview 2 (`wasm32-wasip2`).
contract Counter {
    uint256 public number;
    tag32 public lastCaller;

    event NumberSet(uint256 newNumber, tag32 caller);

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

    function getNumber() external view returns (uint256) {
        return number;
    }
}
"#;

pub const COUNTER_TEST_FOR: &str = r#"// SPDX-License-Identifier: MIT OR Apache-2.0
pragma forlica ^0.8.4;

import "../lib/fort-std/src/Test.for";
import "../src/Counter.for";

interface ICounter {
    function setNumber(uint256 newNumber) external;
    function increment() external;
    function getNumber() external view returns (uint256);
    function lastCaller() external view returns (tag32);
}

contract CounterTest is FortTest {
    ICounter internal counter;

    function setUp() external {
        bytes memory initArgs = abi.encodePacked(uint256(41));
        tag32 deployed = vm.deployArtifact("Counter", initArgs);
        counter = ICounter(deployed);
    }

    function testIncrement() external {
        counter.increment();
        assertEq(counter.getNumber(), 42);
    }

    function testPrankCallerTag() external {
        tag32 alice = tag32(0x1111111111111111111111111111111111111111111111111111111111111111);
        vm.prankCallerTag(alice);
        counter.setNumber(99);
        assertEq(counter.getNumber(), 99);
        assertEqTag(counter.lastCaller(), alice);
    }

    function testFortitudeCheatcodes() external {
        tag32 alice = tag32(0x1111111111111111111111111111111111111111111111111111111111111111);
        tag32 sponsor = tag32(0x2222222222222222222222222222222222222222222222222222222222222222);
        bytes32 nf = bytes32(0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa);

        vm.dealShielded(alice, 1000);
        assertEq(vm.shieldedBalance(alice), 1000);

        vm.sponsorGas(sponsor);
        assertEqTag(vm.activeGasSponsor(), sponsor);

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

Built for [Fortitude](https://fortitude.grexie.com) using [`foundry-fortitude`](https://github.com/grexie/foundry-fortitude) and `forc`.

## Quickstart

```bash
# Build Forlica (.for) contracts into WASI Preview 2 (.wasm) artifacts
forge build

# Run native Forlica tests & fuzzing with Fortitude cheatcodes
forge test --network fortitude

# Format .for files
forge fmt

# Start a local Fortitude devnet
anvil --network fortitude

# Deploy to Maranaia Testnet (Chain 4314)
forge create src/Counter.for:Counter \
  --network fortitude \
  --rpc-url maranaia \
  --wallet deployer \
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
