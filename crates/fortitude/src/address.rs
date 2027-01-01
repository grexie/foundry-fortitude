//! Canonical Fortitude 32-byte contract addresses (`fort1...` Bech32m), 40-byte contract-and-chain-bound
//! caller tags (`tag40`, `ft1...` Base36), and legacy 32-byte `tag32` caller pseudonyms.

use bech32::{Bech32m, Hrp};
use eyre::{Result, bail, eyre};
use sha3::{Digest, Sha3_256};
use std::fmt;

/// Human-readable prefix for canonical Fortitude Bech32m addresses.
pub const FORT_ADDRESS_HRP: &str = "fort";

/// Domain separation prefix for the 8-byte `tag40` contract+chain checksum (`FIP-4` / `FIP-115` / `FIP-116`).
pub const TAG40_DOMAIN_SEP: &[u8] = b"fort:tag40:v1:";
/// Human-readable prefix for Base36-encoded `tag40` strings (`ft1` + 62 Base36 chars = 65 chars).
pub const TAG40_PREFIX: &str = "ft1";
/// Fixed width of the Base36 body (`ceil(320 / log2(36)) = 62`).
pub const TAG40_BASE36_LEN: usize = 62;
/// Total canonical string length (`"ft1"` + 62 Base36 digits).
pub const TAG40_STR_LEN: usize = 65;
/// Canonical wire length in bytes (`32B raw_tag || 8B checksum`).
pub const TAG40_BYTE_LEN: usize = 40;

const BASE36_ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";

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
    /// Rejects 20-byte EVM addresses and 65-char `ft1...` Base36 `tag40` caller tags.
    pub fn parse_contract_address(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        if trimmed.get(..3).is_some_and(|p| p.eq_ignore_ascii_case(TAG40_PREFIX)) {
            bail!(
                "refusing to encode contract-scoped `tag40` `{trimmed}` as a 32-byte contract `address`: \
                 pass a canonical `fort1...` Bech32m or 32-byte `0x<64-hex>` contract address instead"
            );
        }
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

/// Computes the 8-byte contract-and-chain-bound checksum for a non-zero 32-byte `raw_tag`:
/// `SHA3_256("fort:tag40:v1:" || u64le(chain_id) || contract_addr[32] || raw_tag[32])[0..8]`.
pub fn tag40_checksum(chain_id: u64, contract_addr: FortAddress, raw_tag: &[u8; 32]) -> [u8; 8] {
    let mut preimage = [0u8; 14 + 8 + 32 + 32];
    preimage[0..14].copy_from_slice(TAG40_DOMAIN_SEP);
    preimage[14..22].copy_from_slice(&chain_id.to_le_bytes());
    preimage[22..54].copy_from_slice(contract_addr.as_bytes());
    preimage[54..86].copy_from_slice(raw_tag);
    let digest = Sha3_256::digest(preimage);
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[0..8]);
    out
}

/// Derives the canonical 40-byte `tag40` for `(raw_tag, chain_id, contract_addr)`.
/// Returns `[0u8; 40]` for the canonical zero sentinel `raw_tag == [0u8; 32]`.
pub fn derive_tag40(raw_tag: [u8; 32], chain_id: u64, contract_addr: FortAddress) -> [u8; 40] {
    if raw_tag == [0u8; 32] {
        return [0u8; 40];
    }
    let cksum = tag40_checksum(chain_id, contract_addr, &raw_tag);
    let mut out = [0u8; 40];
    out[0..32].copy_from_slice(&raw_tag);
    out[32..40].copy_from_slice(&cksum);
    out
}

/// Verifies that `tag40` is either the canonical zero sentinel `[0u8; 40]` or carries the valid
/// 8-byte checksum for `(chain_id, contract_addr)`.
/// Rejects malformed zero tags (`[0u8; 32] || nonzero_checksum`) as well as any mismatch.
pub fn verify_tag40(tag40: &[u8; 40], chain_id: u64, contract_addr: FortAddress) -> bool {
    let raw: &[u8; 32] = tag40[0..32].try_into().expect("32 bytes");
    if *raw == [0u8; 32] {
        return tag40[32..40] == [0u8; 8];
    }
    let expected = tag40_checksum(chain_id, contract_addr, raw);
    tag40[32..40] == expected
}

/// Strictly verifies a non-zero `tag40` for `(chain_id, contract_addr)`.
pub fn verify_tag40_nonzero(tag40: &[u8; 40], chain_id: u64, contract_addr: FortAddress) -> bool {
    tag40[0..32] != [0u8; 32] && verify_tag40(tag40, chain_id, contract_addr)
}

/// Encodes a 40-byte `tag40` into its canonical 65-character `"ft1" + 62-char lowercase Base36` form.
pub fn encode_tag40_base36(tag40: &[u8; 40]) -> String {
    let mut buf = *tag40;
    let mut digits = [b'0'; TAG40_BASE36_LEN];
    for pos in (0..TAG40_BASE36_LEN).rev() {
        let mut rem: u32 = 0;
        for byte in buf.iter_mut() {
            let acc = (rem << 8) | (*byte as u32);
            *byte = (acc / 36) as u8;
            rem = acc % 36;
        }
        digits[pos] = BASE36_ALPHABET[rem as usize];
    }
    debug_assert!(
        buf.iter().all(|&b| b == 0),
        "36^62 > 2^320 guarantees all 40 bytes reduce to zero"
    );
    let mut out = String::with_capacity(TAG40_STR_LEN);
    out.push_str(TAG40_PREFIX);
    out.push_str(std::str::from_utf8(&digits).expect("ASCII base36"));
    out
}

/// Decodes a `"ft1" + 62-char Base36` string into raw 40 bytes without checking contract binding.
/// Rejects wrong prefix, wrong length, non-Base36 characters, and values `>= 2^320`.
pub fn decode_tag40_base36_unchecked(s: &str) -> Result<[u8; 40]> {
    let trimmed = s.trim();
    let body = trimmed
        .strip_prefix(TAG40_PREFIX)
        .or_else(|| trimmed.strip_prefix("FT1"))
        .ok_or_else(|| eyre!("tag40 must start with '{TAG40_PREFIX}' prefix"))?;
    if body.len() != TAG40_BASE36_LEN {
        bail!(
            "tag40 must be {TAG40_STR_LEN} characters ('{TAG40_PREFIX}' + {TAG40_BASE36_LEN} base36 chars), got {}",
            trimmed.len()
        );
    }
    let mut out = [0u8; 40];
    for ch in body.bytes() {
        let digit: u32 = match ch {
            b'0'..=b'9' => (ch - b'0') as u32,
            b'a'..=b'z' => (ch - b'a' + 10) as u32,
            b'A'..=b'Z' => (ch - b'A' + 10) as u32,
            _ => bail!("invalid base36 character '{}' in tag40", ch as char),
        };
        let mut carry = digit;
        for byte in out.iter_mut().rev() {
            let acc = (*byte as u32) * 36 + carry;
            *byte = (acc & 0xff) as u8;
            carry = acc >> 8;
        }
        if carry != 0 {
            bail!("tag40 base36 value overflows 40 bytes (320 bits)");
        }
    }
    Ok(out)
}

/// Decodes a `"ft1..."` Base36 `tag40` and verifies its 8-byte checksum against `(chain_id, contract_addr)`.
pub fn decode_tag40_base36(
    s: &str,
    chain_id: u64,
    contract_addr: FortAddress,
) -> Result<[u8; 40]> {
    let bytes = decode_tag40_base36_unchecked(s)?;
    if !verify_tag40(&bytes, chain_id, contract_addr) {
        bail!(
            "tag40 checksum mismatch: this tag is not designated for contract {} on chain {}",
            contract_addr.to_bech32m(),
            chain_id
        );
    }
    Ok(bytes)
}

/// Convenience helper: derives `tag40` from a 32-byte `raw_tag` and formats it as `"ft1..."` Base36.
pub fn format_tag40(raw_tag: [u8; 32], chain_id: u64, contract_addr: FortAddress) -> String {
    encode_tag40_base36(&derive_tag40(raw_tag, chain_id, contract_addr))
}

/// Strongly-typed 40-byte contract-and-chain-bound Fortitude caller tag (`ft1...` Base36).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tag40(pub [u8; 40]);

/// Alias for [`Tag40`] matching [`FortAddress`] naming.
pub type FortTag40 = Tag40;

impl Default for Tag40 {
    fn default() -> Self {
        Self::ZERO
    }
}

impl Tag40 {
    pub const ZERO: Self = Self([0u8; 40]);

    pub fn derive(raw_tag: [u8; 32], chain_id: u64, contract_addr: FortAddress) -> Self {
        Self(derive_tag40(raw_tag, chain_id, contract_addr))
    }

    pub fn raw(&self) -> [u8; 32] {
        self.0[0..32].try_into().expect("32 bytes")
    }

    pub fn checksum(&self) -> [u8; 8] {
        self.0[32..40].try_into().expect("8 bytes")
    }

    pub const fn as_bytes(&self) -> &[u8; 40] {
        &self.0
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 40]
    }

    pub fn verify(&self, chain_id: u64, contract_addr: FortAddress) -> bool {
        verify_tag40(&self.0, chain_id, contract_addr)
    }

    pub fn to_base36(&self) -> String {
        encode_tag40_base36(&self.0)
    }

    pub fn to_hex_prefixed(&self) -> String {
        format!("0x{}", hex::encode(self.0))
    }

    pub fn from_base36(s: &str, chain_id: u64, contract_addr: FortAddress) -> Result<Self> {
        Ok(Self(decode_tag40_base36(s, chain_id, contract_addr)?))
    }

    pub fn from_base36_unchecked(s: &str) -> Result<Self> {
        Ok(Self(decode_tag40_base36_unchecked(s)?))
    }

    /// Returns `true` if `s` is syntactically a valid 65-character `"ft1..."` Base36 `tag40`.
    pub fn is_tag40_base36(s: &str) -> bool {
        let t = s.trim();
        t.len() == TAG40_STR_LEN
            && t.get(..3).is_some_and(|p| p.eq_ignore_ascii_case(TAG40_PREFIX))
            && decode_tag40_base36_unchecked(t).is_ok()
    }

    /// Parses a strict 40-byte `tag40` value from either canonical `"ft1..."` Base36 or
    /// 40-byte hex (`0x<80-hex>` / `<80-hex>`).
    ///
    /// Rejects raw `fort1...` Bech32m wallet addresses, 20-byte EVM addresses, 32-byte raw
    /// tags, and malformed zero tags (`[0; 32] || nonzero`).
    pub fn parse_strict(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        if trimmed.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("fort1")) {
            bail!(
                "refusing to encode raw Bech32m address `{trimmed}` as a contract-scoped `tag40`: \
                 pass a 65-character `ft1...` Base36 `tag40` (or 40-byte `0x<80-hex>`) derived for \
                 the target contract and chain instead"
            );
        }
        let bytes = if trimmed.get(..3).is_some_and(|p| p.eq_ignore_ascii_case(TAG40_PREFIX)) {
            decode_tag40_base36_unchecked(trimmed)?
        } else {
            let clean = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .unwrap_or(trimmed);
            let decoded = hex::decode(clean)
                .map_err(|e| eyre!("invalid `tag40` `{trimmed}` (expected `ft1...` Base36 or 40-byte hex): {e}"))?;
            if decoded.len() == 20 {
                bail!(
                    "refusing to zero-pad 20-byte EVM address `{trimmed}` into a 40-byte Fortitude `tag40`"
                );
            }
            if decoded.len() == 32 {
                bail!(
                    "refusing to accept 32-byte raw tag `{trimmed}` as a 40-byte `tag40` (missing 8-byte contract+chain checksum; pass `ft1...` Base36 or 40-byte hex)"
                );
            }
            <[u8; 40]>::try_from(decoded).map_err(|v| {
                eyre!("expected 40-byte `tag40` (`ft1...` or 80 hex chars), got {} bytes", v.len())
            })?
        };
        if bytes[0..32] == [0u8; 32] && bytes[32..40] != [0u8; 8] {
            bail!("malformed zero `tag40`: `[0; 32]` raw tag must carry zero checksum `[0; 8]`");
        }
        Ok(Self(bytes))
    }

    /// Parses a 40-byte `tag40` (`ft1...` Base36 or 40-byte hex) and strictly verifies its
    /// 8-byte checksum against `(chain_id, contract_addr)`.
    pub fn parse_for_contract(
        s: &str,
        chain_id: u64,
        contract_addr: FortAddress,
    ) -> Result<Self> {
        let tag = Self::parse_strict(s)?;
        if !tag.verify(chain_id, contract_addr) {
            bail!(
                "tag40 checksum mismatch: `{}` is not designated for contract {} on chain {}",
                s.trim(),
                contract_addr.to_bech32m(),
                chain_id
            );
        }
        Ok(tag)
    }

    /// Parses a raw 40-byte `bytes40` pass-through value (`ft1...` Base36 or 40-byte hex).
    /// Unlike `tag40`, `bytes40` carries an external contract's checksummed tag without verifying
    /// it against the current contract.
    pub fn parse_bytes40(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        if trimmed.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("fort1")) {
            bail!(
                "refusing to encode 32-byte `fort1...` address `{trimmed}` as 40-byte `bytes40`; \
                 pass a 65-char `ft1...` Base36 tag or 40-byte `0x<80-hex>`"
            );
        }
        if trimmed.get(..3).is_some_and(|p| p.eq_ignore_ascii_case(TAG40_PREFIX)) {
            return Ok(Self(decode_tag40_base36_unchecked(trimmed)?));
        }
        let clean = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        let decoded = hex::decode(clean)
            .map_err(|e| eyre!("invalid `bytes40` `{trimmed}`: {e}"))?;
        let arr: [u8; 40] = decoded.try_into().map_err(|v: Vec<u8>| {
            eyre!("expected 40-byte `bytes40` (`ft1...` or 80 hex chars), got {} bytes", v.len())
        })?;
        Ok(Self(arr))
    }
}

impl fmt::Debug for Tag40 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Tag40({})", self.to_base36())
    }
}

impl fmt::Display for Tag40 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base36())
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

    #[test]
    fn tag40_roundtrip_parity_with_fort_crypto() {
        let raw: [u8; 32] = hex::decode("789deb4f44f66363ffd4063cee76172af8a68f46cdf672572172db42616ca93b")
            .unwrap()
            .try_into()
            .unwrap();
        let advisory_4314 =
            FortAddress::from_bech32m("fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g")
                .unwrap();
        let investor_4314 =
            FortAddress::from_bech32m("fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu")
                .unwrap();

        let tag = Tag40::derive(raw, 4314, advisory_4314);
        assert!(tag.verify(4314, advisory_4314));
        assert!(!tag.verify(4314, investor_4314));
        assert!(!tag.verify(4134, advisory_4314));

        let b36 = tag.to_base36();
        assert_eq!(b36.len(), 65);
        assert!(b36.starts_with("ft1"));
        assert!(Tag40::is_tag40_base36(&b36));
        assert_eq!(Tag40::from_base36(&b36, 4314, advisory_4314).unwrap(), tag);
        assert_eq!(Tag40::from_base36(&b36.to_ascii_uppercase(), 4314, advisory_4314).unwrap(), tag);
        assert!(Tag40::from_base36(&b36, 4314, investor_4314).is_err());
        assert!(Tag40::from_base36(&b36, 4134, advisory_4314).is_err());

        // Single-char flip fails checksum
        let mut flipped = b36.clone().into_bytes();
        flipped[20] = if flipped[20] == b'a' { b'b' } else { b'a' };
        assert!(Tag40::from_base36(&String::from_utf8(flipped).unwrap(), 4314, advisory_4314).is_err());

        // Zero sentinel and malformed zero rejection
        let z = Tag40::derive([0u8; 32], 4314, advisory_4314);
        assert_eq!(z, Tag40::ZERO);
        assert!(z.verify(4314, advisory_4314));
        assert!(!verify_tag40_nonzero(&z.0, 4314, advisory_4314));
        assert_eq!(z.to_base36(), format!("ft1{}", "0".repeat(62)));
        let mut bad_zero = [0u8; 40];
        bad_zero[39] = 1;
        assert!(!verify_tag40(&bad_zero, 4314, advisory_4314));
        assert!(Tag40::parse_strict(&encode_tag40_base36(&bad_zero)).is_err());

        // Max 40-byte value roundtrips; 62 'z' overflows 320 bits
        let max_bytes = [0xffu8; 40];
        let max_str = encode_tag40_base36(&max_bytes);
        assert_eq!(decode_tag40_base36_unchecked(&max_str).unwrap(), max_bytes);
        assert!(decode_tag40_base36_unchecked(&format!("ft1{}", "z".repeat(62))).is_err());

        // Rejects fort1, 20B EVM, 32B hex as tag40; rejects ft1 as contract address
        assert!(Tag40::parse_strict(&advisory_4314.to_bech32m()).is_err());
        assert!(Tag40::parse_strict("0x0000000000000000000000000000000000000001").is_err());
        assert!(Tag40::parse_strict(&format!("0x{}", hex::encode(raw))).is_err());
        assert!(FortAddress::parse_contract_address(&b36).is_err());
    }
}
