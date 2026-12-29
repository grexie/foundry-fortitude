//! Canonical Fortitude 32-byte addresses (`fort1...` Bech32m) and `tag32` caller pseudonyms.

use bech32::{Bech32m, Hrp};
use eyre::{Result, bail, eyre};
use sha3::{Digest, Sha3_256};
use std::fmt;

/// Human-readable prefix for canonical Fortitude Bech32m addresses.
pub const FORT_ADDRESS_HRP: &str = "fort";

/// 32-byte Fortitude address or `tag32` identity.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct FortAddress(pub [u8; 32]);

impl FortAddress {
    pub const ZERO: Self = Self([0u8; 32]);

    /// Encodes this 32-byte address as canonical Bech32m (`fort1...`).
    pub fn to_bech32m(&self) -> String {
        let hrp = Hrp::parse_unchecked(FORT_ADDRESS_HRP);
        bech32::encode::<Bech32m>(hrp, &self.0).expect("bech32m encode of 32 bytes never fails")
    }

    /// Decodes a strict canonical Bech32m `fort1...` address.
    pub fn from_bech32m(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        let checked = bech32::primitives::decode::CheckedHrpstring::new::<Bech32m>(trimmed)
            .map_err(|e| eyre!("invalid Fortitude Bech32m address `{trimmed}`: {e}"))?;
        if checked.hrp().as_str() != FORT_ADDRESS_HRP {
            bail!(
                "unexpected Fortitude address HRP `{}`, expected `{FORT_ADDRESS_HRP}`",
                checked.hrp().as_str()
            );
        }
        let data: Vec<u8> = checked.byte_iter().collect();
        let arr: [u8; 32] = data
            .try_into()
            .map_err(|v: Vec<u8>| eyre!("expected 32 address bytes, got {}", v.len()))?;
        let addr = Self(arr);
        if addr.to_bech32m() != trimmed {
            bail!("non-canonical Fortitude Bech32m address encoding: `{trimmed}`");
        }
        Ok(addr)
    }

    /// Parses a strict 32-byte contract-scoped `tag32` hex value (`0x<64-hex>` or `<64-hex>`).
    ///
    /// Deliberately REJECTS raw `fort1...` Bech32m addresses and 20-byte EVM addresses so users
    /// never accidentally encode an unspendable raw wallet address into an FRC-20 / contract
    /// `tag32` parameter.
    pub fn parse_tag32_strict(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        if trimmed.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("fort1")) {
            bail!(
                "refusing to encode raw Bech32m address `{trimmed}` as a contract-scoped `tag32`: \
                 on Fortitude, contract balances and roles are keyed by per-contract `tag32` \
                 pseudonyms (sending tokens to raw `fort1...` bytes permanently burns them). \
                 Pass a 32-byte `0x<64-hex>` contract-scoped `tag32` instead"
            );
        }
        let clean = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        let bytes = hex::decode(clean)
            .map_err(|e| eyre!("invalid 32-byte hex `tag32` `{trimmed}`: {e}"))?;
        if bytes.len() == 20 {
            bail!(
                "refusing to zero-pad 20-byte EVM address `{trimmed}` into a 32-byte Fortitude `tag32`; \
                 pass a full 32-byte `0x<64-hex>` contract-scoped `tag32`"
            );
        }
        let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
            eyre!("expected 32-byte hex `tag32`, got {} bytes", v.len())
        })?;
        Ok(Self(arr))
    }

    /// Parses a canonical contract target address (`fort1...` Bech32m or 32-byte hex).
    /// Rejects 20-byte EVM addresses.
    pub fn parse_contract_address(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        if trimmed.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("fort1")) {
            return Self::from_bech32m(trimmed);
        }
        let clean = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        let bytes = hex::decode(clean)
            .map_err(|e| eyre!("invalid Fortitude contract address `{trimmed}`: {e}"))?;
        let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
            eyre!("expected canonical `fort1...` or 32-byte hex contract address, got {} bytes", v.len())
        })?;
        Ok(Self(arr))
    }

    /// Parses either a canonical `fort1...` Bech32m address or a 32-byte `0x`-prefixed/raw hex
    /// string (rejects 20-byte EVM hex addresses).
    pub fn parse_flexible(s: &str) -> Result<Self> {
        Self::parse_contract_address(s)
    }

    /// Returns `true` if the string looks like a canonical `fort1...` Bech32m address.
    pub fn is_fort_bech32(s: &str) -> bool {
        let t = s.trim();
        t.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("fort1")) && Self::from_bech32m(t).is_ok()
    }

    /// Deterministically derives a contract address from `(creator_tag, salt, code_hash)` matching
    /// `fort_crypto::Address::derive_contract` (`SHA3-256("fort:contract:v1:" || creator || salt || code_hash)`).
    pub fn derive_contract(creator: &[u8; 32], salt: &[u8; 32], code_hash: &[u8; 32]) -> Self {
        let mut h = Sha3_256::new();
        h.update(b"fort:contract:v1:");
        h.update(creator);
        h.update(salt);
        h.update(code_hash);
        Self(h.finalize().into())
    }

    /// Returns a 0x-prefixed 64-character lowercase hex string.
    pub fn to_hex_prefixed(&self) -> String {
        format!("0x{}", hex::encode(self.0))
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for FortAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_bech32m())
    }
}

impl fmt::Debug for FortAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FortAddress({})", self.to_bech32m())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_bech32m() {
        let raw = [0x42u8; 32];
        let addr = FortAddress(raw);
        let encoded = addr.to_bech32m();
        assert!(encoded.starts_with("fort1"));
        assert!(FortAddress::is_fort_bech32(&encoded));
        let decoded = FortAddress::parse_flexible(&encoded).unwrap();
        assert_eq!(decoded, addr);
    }

    #[test]
    fn rejects_20_byte_evm_and_raw_bech32_as_tag32() {
        let evm = "0x0000000000000000000000000000000000000001";
        assert!(FortAddress::parse_flexible(evm).is_err());
        assert!(FortAddress::parse_tag32_strict(evm).is_err());

        let bech32 = FortAddress([0x11u8; 32]).to_bech32m();
        assert!(FortAddress::parse_tag32_strict(&bech32).is_err());
        assert_eq!(FortAddress::parse_contract_address(&bech32).unwrap(), FortAddress([0x11u8; 32]));

        let tag32_hex = format!("0x{}", hex::encode([0x22u8; 32]));
        assert_eq!(FortAddress::parse_tag32_strict(&tag32_hex).unwrap(), FortAddress([0x22u8; 32]));
    }

    #[test]
    fn derive_contract_matches_production_domain_separator() {
        let creator = [0x11u8; 32];
        let salt = [0x22u8; 32];
        let code_hash = [0x33u8; 32];
        let derived = FortAddress::derive_contract(&creator, &salt, &code_hash);

        // Must match fort_crypto::Address::derive_contract ("fort:contract:v1:").
        let mut h = Sha3_256::new();
        h.update(b"fort:contract:v1:");
        h.update(creator);
        h.update(salt);
        h.update(code_hash);
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(derived.0, expected);
    }
}
