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

/// Canonical Maranaia Testnet (`v0.8.10`+) genesis hash (`Chain 4314`).
pub const MARANAIA_GENESIS_HASH_HEX: &str =
    "d3ea96d20030ba39d0af8a32b6e37ed7feca0c63b565992120583c6669002aad";

/// Computes the deterministic fallback genesis hash for `chain_id` (`fort:genesis:v1: || chain_id`),
/// matching `fort-node::types::default_genesis_hash`.
#[inline]
pub fn default_genesis_hash(chain_id: u64) -> [u8; 32] {
    let mut buf = Vec::with_capacity(24);
    buf.extend_from_slice(b"fort:genesis:v1:");
    buf.extend_from_slice(&chain_id.to_le_bytes());
    crypto::sha3_256(&buf)
}

/// Returns `true` if `chain_id` belongs to a known Fortitude network (Maranaia or Mainnet).
#[inline]
pub const fn is_fortitude_chain_id(chain_id: u64) -> bool {
    matches!(chain_id, MARANAIA_CHAIN_ID | MAINNET_CHAIN_ID)
}

/// Returns the canonical Fortitude RPC URL for an optional chain ID (`4134` -> Mainnet, else Maranaia `4314`).
#[inline]
pub const fn default_rpc_url_for_chain_id(chain_id: Option<u64>) -> &'static str {
    match chain_id {
        Some(MAINNET_CHAIN_ID) => MAINNET_RPC_URL,
        _ => MARANAIA_RPC_URL,
    }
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

/// Resolves an optional `--rpc-url` / alias or derives it from `chain_id` (`4134` -> Mainnet,
/// `4314` -> Maranaia) when omitted (`FOUNDRY-006`).
pub fn resolve_fortitude_rpc(url_or_alias: Option<&str>, chain_id: Option<u64>) -> String {
    match url_or_alias.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => resolve_rpc_url(raw),
        None => default_rpc_url_for_chain_id(chain_id).to_string(),
    }
}

/// Returns the Fortscan network path prefix for a given chain ID.
pub const fn fortscan_network_slug(chain_id: u64) -> &'static str {
    if chain_id == MAINNET_CHAIN_ID { "mainnet" } else { "testnet-maranaia" }
}
