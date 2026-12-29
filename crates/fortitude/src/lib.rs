//! Fortitude network backend for Foundry (`forge`, `cast`, `anvil`).
//!
//! Provides:
//! - Canonical Bech32m `fort1...` / 32-byte `tag32` address handling ([`address`])
//! - Canonical FIP-4 ABI encoding, decoding, and SHA3-256 selector derivation ([`abi`])
//! - `forc` compiler integration and Foundry External Compiler Adapter protocol ([`compiler`])
//! - Fortitude RPC & `fort` CLI wallet/deployment bridge ([`rpc`])
//! - Fortscan reproducible source verification provider ([`verify`])
//! - Native WASI Preview 2 (`fort:contract@0.1.0`) execution runtime & Fortitude cheatcodes ([`vm`], [`cheatcodes`])
//! - Native Forlica test & property fuzzing runner ([`runner`])
//! - Local Anvil-compatible Fortitude devnet server ([`anvil`])
//! - Deterministic `.for` source formatter ([`fmt`]) and project scaffolding ([`template`])

pub mod abi;
pub mod address;
pub mod anvil;
pub mod cheatcodes;
pub mod compiler;
pub mod crypto;
pub mod fmt;
pub mod rpc;
pub mod runner;
pub mod template;
pub mod verify;
pub mod vm;
pub mod zk;

/// Maranaia Testnet chain ID.
pub const MARANAIA_CHAIN_ID: u64 = 4314;

/// Fortitude Mainnet chain ID.
pub const MAINNET_CHAIN_ID: u64 = 4134;

/// Default public Maranaia Testnet RPC URL.
pub const MARANAIA_RPC_URL: &str = "https://rpc.testnet-maranaia.fortitude.grexie.com";

/// Default Fortitude Mainnet RPC URL (matches `libfortitude`).
pub const MAINNET_RPC_URL: &str = "https://rpc.mainnet.fortitude.grexie.com";

/// Default Fortscan explorer & verification API base URL.
pub const DEFAULT_FORTSCAN_URL: &str = "https://fortscan.grexie.com";

/// Returns `true` if `chain_id` belongs to a known Fortitude network (Maranaia or Mainnet).
#[inline]
pub const fn is_fortitude_chain_id(chain_id: u64) -> bool {
    matches!(chain_id, MARANAIA_CHAIN_ID | MAINNET_CHAIN_ID)
}

/// Resolves built-in Fortitude RPC aliases (`maranaia`, `testnet-maranaia`, `fortitude`, `fortitude-local`).
pub fn resolve_rpc_url(url_or_alias: &str) -> String {
    match url_or_alias.trim().to_ascii_lowercase().as_str() {
        "maranaia" | "testnet-maranaia" | "fortitude-testnet" | "fortitude-maranaia" => {
            MARANAIA_RPC_URL.to_string()
        }
        "fortitude" | "fortitude-mainnet" | "mainnet-fortitude" => MAINNET_RPC_URL.to_string(),
        "fortitude-local" | "fortitude-dev" => "http://127.0.0.1:8545".to_string(),
        _ => url_or_alias.trim().to_string(),
    }
}

/// Returns the Fortscan network path prefix for a given chain ID.
pub const fn fortscan_network_slug(chain_id: u64) -> &'static str {
    if chain_id == MAINNET_CHAIN_ID { "mainnet" } else { "testnet-maranaia" }
}
