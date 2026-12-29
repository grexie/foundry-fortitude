//! Canonical FIP-4 ABI selector derivation, wire encoding, decoding, and Foundry `JsonAbi`
//! conversion.
//!
//! FIP-4 wire conventions:
//! - Function selector: first 4 bytes of `SHA3-256(canonicalSignature)` (`0x00000000` for `init`)
//! - Unsigned/signed integers (`uint8..256`, `int8..256`): exact-width little-endian bytes
//! - `bool`: 1 byte (`0x00` or `0x01`)
//! - `tag32` / `address` / `bytes32`: 32 raw bytes (`fort1...` decoded from Bech32m)
//! - `bytes1..bytes32`: exact `N` raw bytes
//! - `bytes` / `string`: `u16` little-endian byte length prefix followed by raw bytes
//! - Trailing `zkProof` parameter on `shielded external` functions: `u32` little-endian length prefix

use crate::address::FortAddress;
use alloy_json_abi::{Constructor, Event, EventParam, Function, JsonAbi, Param, StateMutability};
use eyre::{Result, bail, eyre};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

/// Canonical FIP-4 4-byte SHA3-256 selector.
pub fn fip4_selector(canonical_signature: &str) -> [u8; 4] {
    let digest = Sha3_256::digest(canonical_signature.as_bytes());
    [digest[0], digest[1], digest[2], digest[3]]
}

/// Parses a signature string such as:
/// - `"totalSupply()(uint256)"`
/// - `"transfer(address,uint256)(bool)"`
/// - `"balanceOf(tag32)(uint256)"`
/// - `"setNumber(uint256)"`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSignature {
    pub name: String,
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
}

impl ParsedSignature {
    pub fn parse(sig: &str) -> Result<Self> {
        let s = sig.trim();
        let open = s.find('(').ok_or_else(|| eyre!("invalid signature `{s}`: missing `(`"))?;
        let name = s[..open].trim().to_string();
        if name.is_empty() {
            bail!("invalid signature `{s}`: empty function name");
        }
        let rest = &s[open + 1..];
        let close = find_matching_paren(rest)
            .ok_or_else(|| eyre!("invalid signature `{s}`: missing closing `)`"))?;
        let inputs = split_top_level_types(&rest[..close]);
        let after = rest[close + 1..].trim();
        let outputs = if after.is_empty() {
            Vec::new()
        } else {
            let after = after.strip_prefix("returns").map(str::trim).unwrap_or(after);
            let out_inner = after
                .strip_prefix('(')
                .and_then(|inner| inner.strip_suffix(')'))
                .ok_or_else(|| eyre!("invalid return list in signature `{s}`"))?;
            split_top_level_types(out_inner)
        };
        Ok(Self { name, inputs, outputs })
    }

    /// Canonical FIP-4 signature string (`name(type1,type2)`).
    /// Maps Solidity `address` to canonical Forlica `tag32` unless the user wrote `address`
    /// explicitly in a `.sol` contract — callers can use [`Self::canonical_forlica_signature`]
    /// or [`Self::raw_signature`].
    pub fn raw_signature(&self) -> String {
        let normalized: Vec<String> = self.inputs.iter().map(|t| canonical_type(t)).collect();
        format!("{}({})", self.name, normalized.join(","))
    }

    /// Canonical Forlica FIP-4 signature matching `forc` (`address` -> `tag32`, `uint64` -> `u64`, etc.).
    pub fn canonical_forlica_signature(&self) -> String {
        let normalized: Vec<String> =
            self.inputs.iter().map(|t| canonical_fip4_type(t)).collect();
        format!("{}({})", self.name, normalized.join(","))
    }

    pub fn selector(&self) -> [u8; 4] {
        if self.name == "init" {
            return [0, 0, 0, 0];
        }
        fip4_selector(&self.canonical_forlica_signature())
    }
}

fn find_matching_paren(s: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return Some(idx);
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    None
}

fn split_top_level_types(s: &str) -> Vec<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in trimmed.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let part = trimmed[start..i].trim();
                if !part.is_empty() {
                    out.push(strip_param_name(part));
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = trimmed[start..].trim();
    if !tail.is_empty() {
        out.push(strip_param_name(tail));
    }
    out
}

fn strip_param_name(part: &str) -> String {
    // Allow inputs like "uint256 amount" or "tag32 memory to" while keeping "uint256".
    let tokens: Vec<&str> = part.split_whitespace().collect();
    if tokens.is_empty() { String::new() } else { tokens[0].to_string() }
}

/// Normalizes Solidity/Forlica/FIP-4 integer aliases to canonical Solidity ABI names
/// (`u64` -> `uint64`, `uint` -> `uint256`, `i64` -> `int64`, `int` -> `int256`).
pub fn canonical_type(ty: &str) -> String {
    match ty.trim() {
        "uint" => "uint256".to_string(),
        "int" => "int256".to_string(),
        "u8" => "uint8".to_string(),
        "u16" => "uint16".to_string(),
        "u32" => "uint32".to_string(),
        "u64" => "uint64".to_string(),
        "u128" => "uint128".to_string(),
        "u256" => "uint256".to_string(),
        "i8" => "int8".to_string(),
        "i16" => "int16".to_string(),
        "i32" => "int32".to_string(),
        "i64" => "int64".to_string(),
        "i128" => "int128".to_string(),
        "i256" => "int256".to_string(),
        other => other.to_string(),
    }
}

/// Normalizes a type string to `forc`'s exact canonical FIP-4 selector type spelling.
pub fn canonical_fip4_type(ty: &str) -> String {
    match canonical_type(ty).as_str() {
        "address" => "tag32".to_string(),
        "uint8" => "u8".to_string(),
        "uint16" => "u16".to_string(),
        "uint32" => "u32".to_string(),
        "uint64" => "u64".to_string(),
        "int8" => "i8".to_string(),
        "int16" => "i16".to_string(),
        "int32" => "i32".to_string(),
        "int64" => "i64".to_string(),
        other => other.to_string(),
    }
}

/// Encodes a complete FIP-4 call payload (`selector[4] || encoded_args...`).
pub fn encode_call(sig: &ParsedSignature, args: &[String]) -> Result<Vec<u8>> {
    if sig.inputs.len() != args.len() {
        bail!(
            "function `{}` expects {} argument(s), got {}",
            sig.raw_signature(),
            sig.inputs.len(),
            args.len()
        );
    }
    let mut out = Vec::new();
    out.extend_from_slice(&sig.selector());
    encode_args_into(&sig.inputs, args, false, &mut out)?;
    Ok(out)
}

/// Encodes FIP-4 arguments without a leading 4-byte selector (e.g. for `init` / constructor args).
pub fn encode_args(types: &[String], args: &[String]) -> Result<Vec<u8>> {
    if types.len() != args.len() {
        bail!("expected {} argument(s), got {}", types.len(), args.len());
    }
    let mut out = Vec::new();
    encode_args_into(types, args, false, &mut out)?;
    Ok(out)
}

/// Encodes a sequence of typed FIP-4 values into `out`.
pub fn encode_args_into(
    types: &[String],
    args: &[String],
    trailing_zk_proof: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    for (idx, (ty, raw)) in types.iter().zip(args.iter()).enumerate() {
        let is_zk_tail = trailing_zk_proof && idx + 1 == types.len() && ty.trim() == "bytes";
        encode_value(ty, raw, is_zk_tail, out)?;
    }
    Ok(())
}

/// Encodes a single typed FIP-4 argument value into `out`.
pub fn encode_value(ty: &str, raw: &str, u32_len_prefix: bool, out: &mut Vec<u8>) -> Result<()> {
    let ty = canonical_type(ty);
    let val = raw.trim();
    match ty.as_str() {
        "bool" => {
            let b = match val.to_ascii_lowercase().as_str() {
                "true" | "1" => 1u8,
                "false" | "0" => 0u8,
                _ => bail!("invalid bool value `{val}`"),
            };
            out.push(b);
        }
        "tag32" | "address" => {
            let addr = FortAddress::parse_flexible(val)?;
            out.extend_from_slice(addr.as_bytes());
        }
        "string" => {
            let bytes = val.as_bytes();
            let len: u16 = bytes
                .len()
                .try_into()
                .map_err(|_| eyre!("string exceeds FIP-4 65535-byte limit"))?;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(bytes);
        }
        "bytes" => {
            let bytes = parse_hex_or_utf8_bytes(val)?;
            if u32_len_prefix {
                let len: u32 = bytes
                    .len()
                    .try_into()
                    .map_err(|_| eyre!("zkProof exceeds u32 byte limit"))?;
                out.extend_from_slice(&len.to_le_bytes());
            } else {
                let len: u16 = bytes
                    .len()
                    .try_into()
                    .map_err(|_| eyre!("bytes exceeds FIP-4 65535-byte limit"))?;
                out.extend_from_slice(&len.to_le_bytes());
            }
            out.extend_from_slice(&bytes);
        }
        _ if ty.starts_with("uint") => {
            let bits: usize = ty["uint".len()..]
                .parse()
                .map_err(|_| eyre!("unsupported unsigned integer type `{ty}`"))?;
            if bits == 0 || bits > 256 || !bits.is_multiple_of(8) {
                bail!("unsupported unsigned integer width `{ty}`");
            }
            let nbytes = bits / 8;
            let le = parse_u256_le(val)?;
            if le[nbytes..].iter().any(|&b| b != 0) {
                bail!("value `{val}` overflows `{ty}`");
            }
            out.extend_from_slice(&le[..nbytes]);
        }
        _ if ty.starts_with("int") => {
            let bits: usize = ty["int".len()..]
                .parse()
                .map_err(|_| eyre!("unsupported signed integer type `{ty}`"))?;
            if bits == 0 || bits > 256 || !bits.is_multiple_of(8) {
                bail!("unsupported signed integer width `{ty}`");
            }
            let nbytes = bits / 8;
            let le = parse_i256_le(val, bits)?;
            out.extend_from_slice(&le[..nbytes]);
        }
        _ if ty.starts_with("bytes") => {
            let n: usize = ty["bytes".len()..]
                .parse()
                .map_err(|_| eyre!("unsupported fixed bytes type `{ty}`"))?;
            if n == 0 || n > 32 {
                bail!("unsupported fixed bytes width `{ty}`");
            }
            let bytes = parse_hex_bytes(val)?;
            if bytes.len() > n {
                bail!("value `{val}` ({} bytes) exceeds `{ty}`", bytes.len());
            }
            let mut fixed = vec![0u8; n];
            fixed[..bytes.len()].copy_from_slice(&bytes);
            out.extend_from_slice(&fixed);
        }
        _ => bail!("unsupported FIP-4 type `{ty}`"),
    }
    Ok(())
}

/// Decodes FIP-4 return bytes according to `types` into formatted human-readable strings.
pub fn decode_returns(types: &[String], data: &[u8]) -> Result<Vec<String>> {
    let mut cursor = 0usize;
    let mut out = Vec::with_capacity(types.len());
    for ty in types {
        let decoded = decode_value(ty, data, &mut cursor)?;
        out.push(decoded);
    }
    Ok(out)
}

/// Decodes a single FIP-4 value from `data[*cursor..]`, advancing `*cursor`.
pub fn decode_value(ty: &str, data: &[u8], cursor: &mut usize) -> Result<String> {
    let ty = canonical_type(ty);
    match ty.as_str() {
        "bool" => {
            if *cursor + 1 > data.len() {
                bail!("truncated FIP-4 bool return at offset {}", *cursor);
            }
            let b = data[*cursor];
            *cursor += 1;
            Ok(if b != 0 { "true".to_string() } else { "false".to_string() })
        }
        "tag32" | "address" => {
            if *cursor + 32 > data.len() {
                bail!("truncated FIP-4 {ty} return at offset {}", *cursor);
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&data[*cursor..*cursor + 32]);
            *cursor += 32;
            if ty == "address" {
                Ok(FortAddress(arr).to_bech32m())
            } else {
                Ok(format!("0x{}", hex::encode(arr)))
            }
        }
        "string" => {
            if *cursor + 2 > data.len() {
                bail!("truncated FIP-4 string length at offset {}", *cursor);
            }
            let len = u16::from_le_bytes([data[*cursor], data[*cursor + 1]]) as usize;
            *cursor += 2;
            if *cursor + len > data.len() {
                bail!("truncated FIP-4 string payload (need {len} bytes)");
            }
            let s = String::from_utf8_lossy(&data[*cursor..*cursor + len]).into_owned();
            *cursor += len;
            Ok(format!("\"{s}\""))
        }
        "bytes" => {
            if *cursor + 2 > data.len() {
                bail!("truncated FIP-4 bytes length at offset {}", *cursor);
            }
            let len = u16::from_le_bytes([data[*cursor], data[*cursor + 1]]) as usize;
            *cursor += 2;
            if *cursor + len > data.len() {
                bail!("truncated FIP-4 bytes payload (need {len} bytes)");
            }
            let h = format!("0x{}", hex::encode(&data[*cursor..*cursor + len]));
            *cursor += len;
            Ok(h)
        }
        _ if ty.starts_with("uint") => {
            let bits: usize = ty["uint".len()..]
                .parse()
                .map_err(|_| eyre!("unsupported unsigned integer type `{ty}`"))?;
            let nbytes = bits / 8;
            if *cursor + nbytes > data.len() {
                bail!("truncated FIP-4 {ty} return (need {nbytes} bytes, have {})", data.len() - *cursor);
            }
            let mut full = [0u8; 32];
            full[..nbytes].copy_from_slice(&data[*cursor..*cursor + nbytes]);
            *cursor += nbytes;
            Ok(u256_le_to_decimal(&full))
        }
        _ if ty.starts_with("int") => {
            let bits: usize = ty["int".len()..]
                .parse()
                .map_err(|_| eyre!("unsupported signed integer type `{ty}`"))?;
            let nbytes = bits / 8;
            if *cursor + nbytes > data.len() {
                bail!("truncated FIP-4 {ty} return (need {nbytes} bytes, have {})", data.len() - *cursor);
            }
            let slice = &data[*cursor..*cursor + nbytes];
            *cursor += nbytes;
            Ok(i256_le_to_decimal(slice))
        }
        _ if ty.starts_with("bytes") => {
            let n: usize = ty["bytes".len()..]
                .parse()
                .map_err(|_| eyre!("unsupported fixed bytes type `{ty}`"))?;
            if *cursor + n > data.len() {
                bail!("truncated FIP-4 {ty} return");
            }
            let h = format!("0x{}", hex::encode(&data[*cursor..*cursor + n]));
            *cursor += n;
            Ok(h)
        }
        _ => bail!("unsupported FIP-4 return type `{ty}`"),
    }
}

fn parse_hex_bytes(s: &str) -> Result<Vec<u8>> {
    let clean = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    hex::decode(clean).map_err(|e| eyre!("invalid hex bytes `{s}`: {e}"))
}

fn parse_hex_or_utf8_bytes(s: &str) -> Result<Vec<u8>> {
    if s.starts_with("0x") || s.starts_with("0X") {
        parse_hex_bytes(s)
    } else {
        Ok(s.as_bytes().to_vec())
    }
}

/// Parses decimal or `0x`-prefixed unsigned 256-bit integer into 32 little-endian bytes.
pub fn parse_u256_le(raw: &str) -> Result<[u8; 32]> {
    let s = raw.trim().replace('_', "");
    if s.is_empty() {
        bail!("empty integer value");
    }
    if let Some(hex_str) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        let padded = if hex_str.len().is_multiple_of(2) {
            hex_str.to_string()
        } else {
            format!("0{hex_str}")
        };
        let be = hex::decode(&padded).map_err(|e| eyre!("invalid hex integer `{raw}`: {e}"))?;
        if be.len() > 32 {
            bail!("integer `{raw}` overflows uint256");
        }
        let mut le = [0u8; 32];
        for (i, &b) in be.iter().rev().enumerate() {
            le[i] = b;
        }
        return Ok(le);
    }

    // Decimal base-10 accumulation in 32 little-endian bytes.
    let mut acc = [0u8; 32];
    for ch in s.chars() {
        let digit = ch
            .to_digit(10)
            .ok_or_else(|| eyre!("invalid decimal integer `{raw}`"))? as u16;
        let mut carry = digit;
        for byte in &mut acc {
            let v = (*byte as u16) * 10 + carry;
            *byte = (v & 0xff) as u8;
            carry = v >> 8;
        }
        if carry != 0 {
            bail!("integer `{raw}` overflows uint256");
        }
    }
    Ok(acc)
}

fn parse_i256_le(raw: &str, bits: usize) -> Result<[u8; 32]> {
    let s = raw.trim();
    let nbytes = bits / 8;
    if let Some(rest) = s.strip_prefix('-') {
        let mag = parse_u256_le(rest)?;
        // Two's complement negate over nbytes
        let mut out = [0xffu8; 32];
        let mut carry = 1u16;
        for i in 0..nbytes {
            let inv = (!mag[i]) as u16 + carry;
            out[i] = (inv & 0xff) as u8;
            carry = inv >> 8;
        }
        // Check sign bit is 1 unless zero
        let is_zero = mag[..nbytes].iter().all(|&b| b == 0);
        if !is_zero && (out[nbytes - 1] & 0x80) == 0 {
            bail!("signed integer `{raw}` underflows int{bits}");
        }
        if mag[nbytes..].iter().any(|&b| b != 0) {
            bail!("signed integer `{raw}` underflows int{bits}");
        }
        Ok(out)
    } else {
        let mag = parse_u256_le(s)?;
        if mag[nbytes..].iter().any(|&b| b != 0) || (mag[nbytes - 1] & 0x80) != 0 {
            bail!("signed integer `{raw}` overflows int{bits}");
        }
        Ok(mag)
    }
}

/// Formats 32 little-endian unsigned bytes as base-10 decimal.
pub fn u256_le_to_decimal(le: &[u8; 32]) -> String {
    let mut buf = *le;
    if buf.iter().all(|&b| b == 0) {
        return "0".to_string();
    }
    let mut digits = Vec::new();
    while buf.iter().any(|&b| b != 0) {
        let mut rem = 0u16;
        for byte in buf.iter_mut().rev() {
            let cur = (rem << 8) | (*byte as u16);
            *byte = (cur / 10) as u8;
            rem = cur % 10;
        }
        digits.push((b'0' + rem as u8) as char);
    }
    digits.iter().rev().collect()
}

fn i256_le_to_decimal(le: &[u8]) -> String {
    if le.is_empty() {
        return "0".to_string();
    }
    let neg = (le[le.len() - 1] & 0x80) != 0;
    if !neg {
        let mut full = [0u8; 32];
        full[..le.len()].copy_from_slice(le);
        return u256_le_to_decimal(&full);
    }
    let mut mag = [0u8; 32];
    let mut carry = 1u16;
    for (i, &b) in le.iter().enumerate() {
        let v = (!b) as u16 + carry;
        mag[i] = (v & 0xff) as u8;
        carry = v >> 8;
    }
    format!("-{}", u256_le_to_decimal(&mag))
}

/// Mirrors `forc`'s FIP-4 JSON ABI schema (`forc abi <file.for>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForcAbi {
    #[serde(default)]
    pub contract: String,
    #[serde(default)]
    pub compiler: String,
    #[serde(default)]
    pub entries: Vec<ForcAbiEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForcAbiEntry {
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub selector: String,
    #[serde(default)]
    pub inputs: Vec<ForcAbiParam>,
    #[serde(default)]
    pub outputs: Vec<ForcAbiParam>,
    #[serde(default)]
    pub mutability: String,
    #[serde(default)]
    pub shielded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForcAbiParam {
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
}

/// Converts a `forc` FIP-4 ABI into a Foundry-compatible [`JsonAbi`] (mapping `tag32` -> `bytes32`
/// for Alloy ABI compatibility while preserving exact Forlica FIP-4 selectors in artifact metadata).
pub fn forc_abi_to_json_abi(abi: &ForcAbi) -> JsonAbi {
    let mut json_abi = JsonAbi::new();
    for entry in &abi.entries {
        let map_ty = |t: &str| -> String {
            match t.trim() {
                "tag32" => "bytes32".to_string(),
                other => canonical_type(other),
            }
        };
        match entry.kind.as_str() {
            "constructor" => {
                let inputs = entry
                    .inputs
                    .iter()
                    .map(|p| Param {
                        ty: map_ty(&p.ty),
                        name: p.name.clone(),
                        components: Vec::new(),
                        internal_type: Some(alloy_json_abi::InternalType::Other {
                            contract: None,
                            ty: p.ty.clone(),
                        }),
                    })
                    .collect();
                json_abi.constructor = Some(Constructor { inputs, state_mutability: StateMutability::NonPayable });
            }
            "event" => {
                let inputs = entry
                    .inputs
                    .iter()
                    .map(|p| EventParam {
                        ty: map_ty(&p.ty),
                        name: p.name.clone(),
                        indexed: false,
                        components: Vec::new(),
                        internal_type: None,
                    })
                    .collect();
                json_abi.events.entry(entry.name.clone()).or_default().push(Event {
                    name: entry.name.clone(),
                    inputs,
                    anonymous: false,
                });
            }
            "function" => {
                let state_mutability = match entry.mutability.to_ascii_lowercase().as_str() {
                    "pure" => StateMutability::Pure,
                    "view" => StateMutability::View,
                    "payable" => StateMutability::Payable,
                    _ => StateMutability::NonPayable,
                };
                let inputs = entry
                    .inputs
                    .iter()
                    .map(|p| Param {
                        ty: map_ty(&p.ty),
                        name: p.name.clone(),
                        components: Vec::new(),
                        internal_type: Some(alloy_json_abi::InternalType::Other {
                            contract: None,
                            ty: p.ty.clone(),
                        }),
                    })
                    .collect();
                let outputs = entry
                    .outputs
                    .iter()
                    .map(|p| Param {
                        ty: map_ty(&p.ty),
                        name: p.name.clone(),
                        components: Vec::new(),
                        internal_type: Some(alloy_json_abi::InternalType::Other {
                            contract: None,
                            ty: p.ty.clone(),
                        }),
                    })
                    .collect();
                json_abi.functions.entry(entry.name.clone()).or_default().push(Function {
                    name: entry.name.clone(),
                    inputs,
                    outputs,
                    state_mutability,
                });
            }
            _ => {}
        }
    }
    json_abi
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fip4_encode_decode_roundtrip() {
        let sig = ParsedSignature::parse("transfer(tag32,uint256)(bool)").unwrap();
        let recipient = FortAddress([0x11u8; 32]).to_bech32m();
        let encoded = encode_call(&sig, &[recipient, "1000000000".to_string()]).unwrap();
        assert_eq!(&encoded[..4], &fip4_selector("transfer(tag32,uint256)"));
        assert_eq!(encoded.len(), 4 + 32 + 32);
        assert_eq!(&encoded[4..36], &[0x11u8; 32]);
        let decoded = decode_returns(&["uint256".to_string()], &encoded[36..68]).unwrap();
        assert_eq!(decoded, vec!["1000000000"]);
    }

    #[test]
    fn signed_int_roundtrip() {
        let mut out = Vec::new();
        encode_value("int64", "-42", false, &mut out).unwrap();
        let decoded = decode_returns(&["int64".to_string()], &out).unwrap();
        assert_eq!(decoded, vec!["-42"]);
    }
}
