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

    /// Parses either a canonical `fort1...` Bech32m address, a 32-byte `0x`-prefixed/raw hex
    /// string, or a 20-byte EVM hex address left-padded with 12 zero bytes.
    pub fn parse_flexible(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        if trimmed.starts_with("fort1") {
            return Self::from_bech32m(trimmed);
        }
        let clean = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")).unwrap_or(trimmed);
        let bytes = hex::decode(clean)
            .map_err(|e| eyre!("invalid Fortitude address or tag32 `{trimmed}`: {e}"))?;
        match bytes.len() {
            32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                Ok(Self(arr))
            }
            20 => {
                let mut arr = [0u8; 32];
                arr[12..32].copy_from_slice(&bytes);
                Ok(Self(arr))
            }
            n => bail!("expected 32-byte tag32/fort1 address (or 20-byte EVM address), got {n} bytes"),
        }
    }

    /// Returns `true` if the string looks like a canonical `fort1...` Bech32m address.
    pub fn is_fort_bech32(s: &str) -> bool {
        let t = s.trim();
        t.starts_with("fort1") && Self::from_bech32m(t).is_ok()
    }

    /// Deterministically derives a contract address from `(creator_tag, salt, code_hash)` matching
    /// `fort_crypto::Address::derive_contract`.
    pub fn derive_contract(creator: &[u8; 32], salt: &[u8; 32], code_hash: &[u8; 32]) -> Self {
        let mut h = Sha3_256::new();
        h.update(b"FORTITUDE_CONTRACT_V1");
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
    fn parse_20_byte_padded() {
        let addr = FortAddress::parse_flexible("0x0000000000000000000000000000000000000001").unwrap();
        assert_eq!(addr.0[31], 1);
        assert_eq!(&addr.0[..12], &[0u8; 12]);
    }
}
