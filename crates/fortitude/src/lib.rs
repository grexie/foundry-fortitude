//! Fortitude network backend for Foundry (`forge`, `cast`, `anvil`).
//!
//! Provides:
//! - Canonical Bech32m `fort1...` 32-byte `address` and contract+chain-bound 40-byte `tag40` (`ft1...` Base36) handling ([`address`])
//! - Canonical FIP-4 ABI encoding, decoding, `tag40`/`bytes40`/`address` support, FRC-165 interface IDs, and SHA3-256 selector derivation ([`abi`])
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

/// Canonical Maranaia Testnet (`v0.9.5` Protocol V18) genesis hash (`Chain 4314`).
pub const MARANAIA_GENESIS_HASH_HEX: &str =
    "c75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7";

/// Canonical Maranaia Testnet (`v0.9.5` Protocol V18) genesis `allocations_root` (`Chain 4314`).
pub const MARANAIA_ALLOCATIONS_ROOT_HEX: &str =
    "4f415fce0b83400ea5f98136779969e00de39e0bc4a63133177c9ebaf0995dc8";

/// Deterministic chain-scoped `FIP-116` Fortitude Grants DAO proxy address (`DaoUpgradeProxy`).
pub fn dao_treasury_address_for_chain(chain_id: u64) -> address::FortAddress {
    let prefix = format!("fort:{chain_id}:fip116:dao:v1:");
    address::FortAddress(crypto::sha3_256(prefix.as_bytes()))
}

/// Deterministic chain-scoped Block-0 `FIP-116` `FortitudeGrantsDAO` implementation address.
pub fn dao_implementation_address_for_chain(chain_id: u64) -> address::FortAddress {
    let prefix = format!("fort:{chain_id}:fip116:dao-impl:v1:");
    address::FortAddress(crypto::sha3_256(prefix.as_bytes()))
}

/// Deterministic chain-scoped `FIP-119` `FortitudeLiquidityPool` address (`v0.9.5` / Protocol V18).
pub fn liquidity_pool_address_for_chain(chain_id: u64) -> address::FortAddress {
    let prefix = format!("fort:{chain_id}:fip119:liquidity:v1:");
    address::FortAddress(crypto::sha3_256(prefix.as_bytes()))
}

/// Deterministic chain-scoped `GrexieAuthorityRegistryProxy` address (`v0.9.5` / Protocol V18).
pub fn grexie_authority_registry_address_for_chain(chain_id: u64) -> address::FortAddress {
    let prefix = format!("fort:{chain_id}:grexie:authority:v1:");
    address::FortAddress(crypto::sha3_256(prefix.as_bytes()))
}

/// Deterministic chain-scoped Block-0 `GrexieAuthorityRegistry` implementation address (`v0.9.5` / Protocol V18).
pub fn grexie_authority_registry_impl_address_for_chain(chain_id: u64) -> address::FortAddress {
    let prefix = format!("fort:{chain_id}:grexie:authority-impl:v1:");
    address::FortAddress(crypto::sha3_256(prefix.as_bytes()))
}

/// Deterministic chain-scoped `FIP-120` `FortitudeBugBountyProxy` address (`v0.9.5` / Protocol V18).
pub fn bug_bounty_proxy_address_for_chain(chain_id: u64) -> address::FortAddress {
    let prefix = format!("fort:{chain_id}:fip120:bounty:v1:");
    address::FortAddress(crypto::sha3_256(prefix.as_bytes()))
}

/// Deterministic chain-scoped Block-0 `FIP-120` `FortitudeBugBountyPayout` implementation address (`v0.9.5` / Protocol V18).
pub fn bug_bounty_impl_address_for_chain(chain_id: u64) -> address::FortAddress {
    let prefix = format!("fort:{chain_id}:fip120:bounty-impl:v1:");
    address::FortAddress(crypto::sha3_256(prefix.as_bytes()))
}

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
