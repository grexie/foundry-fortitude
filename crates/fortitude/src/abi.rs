//! Canonical FIP-4 ABI selector derivation, wire encoding, decoding, and Foundry `JsonAbi`
//! conversion.
//!
//! FIP-4 wire conventions (`v0.9.4`):
//! - Function selector: first 4 bytes of `SHA3-256(canonicalSignature)` (`0x00000000` for `init`)
//! - Unsigned/signed integers (`uint8..256`, `int8..256`): exact-width little-endian bytes
//! - `bool`: 1 byte (`0x00` or `0x01`; any byte > 1 is rejected)
//! - `tag40`: 40 raw bytes (`raw_tag[32] || checksum[8]`, canonical `"ft1..."` 65-char Base36 or 40B hex)
//! - `bytes40`: 40 raw bytes (external contract-scoped `tag40` pass-through, `"ft1..."` Base36 or 40B hex)
//! - `address`: 32 raw bytes (canonical `fort1...` Bech32m contract address or 32B hex)
//! - `tag32` (legacy): 32 raw bytes (strict 32-byte scoped hex; raw `fort1...` and 20-byte EVM addresses rejected)
//! - `bytes1..bytes32`: exact `N` raw bytes (no silent padding)
//! - `bytes` / `string`: `u16` little-endian byte length prefix followed by raw bytes
//! - `T[]`: `u16` little-endian element count followed by tightly packed FIP-4 elements
//! - `T[N]`: `N` tightly packed FIP-4 elements
//! - Trailing `zkProof` parameter on `external shielded` functions: `u32` little-endian length prefix

use crate::address::{FortAddress, Tag40, encode_tag40_base36};
use alloy_json_abi::{Constructor, Event, EventParam, Function, JsonAbi, Param, StateMutability};
use eyre::{Result, bail, eyre};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

/// Canonical `v0.9.4` `tag40`-native FRC-165 interface IDs and key FIP-4 selectors.
pub const IFRC165_INTERFACE_ID: [u8; 4] = [0x80, 0xad, 0xa4, 0x1b];
pub const IFRC20_INTERFACE_ID: [u8; 4] = [0x4b, 0x0d, 0x70, 0x34];
pub const IFRC20_PUSH_INTERFACE_ID: [u8; 4] = [0x5c, 0x76, 0x62, 0x78];
pub const IFRC20_RECEIVER_INTERFACE_ID: [u8; 4] = [0xad, 0x53, 0x7f, 0xe0];
pub const IFRC721_INTERFACE_ID: [u8; 4] = [0xa5, 0xc4, 0xde, 0x59];
pub const IFRC721_PUSH_INTERFACE_ID: [u8; 4] = [0x58, 0x70, 0x8d, 0xd5];
pub const IFRC721_RECEIVER_INTERFACE_ID: [u8; 4] = [0x13, 0x94, 0xf8, 0xfe];
pub const IFRC1155_INTERFACE_ID: [u8; 4] = [0x00, 0xfa, 0x27, 0x33];
pub const IFRC1155_PUSH_INTERFACE_ID: [u8; 4] = [0xa5, 0x45, 0x9c, 0xbf];
pub const IFRC1155_RECEIVER_INTERFACE_ID: [u8; 4] = [0xf2, 0xb4, 0x81, 0xdc];
pub const IFRC4626_INTERFACE_ID: [u8; 4] = [0xa9, 0xc0, 0x0f, 0x7e];
pub const IFRC2634_SCOPED_PERMIT_INTERFACE_ID: [u8; 4] = [0x3d, 0x59, 0x37, 0xa6];
pub const IFIP4337_ACCOUNT_INTERFACE_ID: [u8; 4] = [0x42, 0xb0, 0xce, 0x3b];
pub const IFIP1967_UUPS_INTERFACE_ID: [u8; 4] = [0x21, 0x66, 0x22, 0x1e];

pub const SEL_FRC20_BALANCE_OF: [u8; 4] = [0x90, 0x0a, 0x5b, 0x6b];
pub const SEL_FRC20_TRANSFER: [u8; 4] = [0x09, 0x83, 0xa4, 0x8d];
pub const SEL_FRC20_APPROVE: [u8; 4] = [0x3a, 0xe5, 0x32, 0xdd];
pub const SEL_FRC20_ALLOWANCE: [u8; 4] = [0xc6, 0xa4, 0x8d, 0xc1];
pub const SEL_FRC20_TRANSFER_FROM: [u8; 4] = [0x62, 0xbc, 0x3b, 0xd8];
pub const SEL_FRC20_TRANSFER_AND_CALL: [u8; 4] = [0x5c, 0x76, 0x62, 0x78];
pub const SEL_FRC20_ON_RECEIVED: [u8; 4] = [0xad, 0x53, 0x7f, 0xe0];
pub const SEL_FRC2634_CONSUME_SCOPED_PERMIT_AND_CALL: [u8; 4] = [0xc6, 0xd5, 0xe2, 0xbd];

/// Computes the canonical FRC-165 interface ID (XOR of FIP-4 selectors for the interface's own functions).
pub fn frc165_interface_id(canonical_signatures: &[&str]) -> [u8; 4] {
    let mut id = [0u8; 4];
    for sig in canonical_signatures {
        let sel = fip4_selector(sig);
        for i in 0..4 {
            id[i] ^= sel[i];
        }
    }
    id
}

/// Canonical FIP-4 4-byte SHA3-256 selector.
pub fn fip4_selector(canonical_signature: &str) -> [u8; 4] {
    if canonical_signature == "init" || canonical_signature.starts_with("init(") {
        return [0, 0, 0, 0];
    }
    let digest = Sha3_256::digest(canonical_signature.as_bytes());
    [digest[0], digest[1], digest[2], digest[3]]
}

/// Parses a signature string such as:
/// - `"totalSupply()(uint256)"`
/// - `"transfer(tag32,uint256)(bool)"`
/// - `"batch(uint64[],address[])"`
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

    /// Canonical Solidity-spelled signature string (`name(type1,type2)`).
    pub fn raw_signature(&self) -> String {
        let normalized: Vec<String> = self.inputs.iter().map(|t| canonical_type(t)).collect();
        format!("{}({})", self.name, normalized.join(","))
    }

    /// Canonical Forlica FIP-4 signature matching `forc v0.9.4` (`address` stays `address`,
    /// `tag40` stays `tag40`, `bytes40` stays `bytes40`, `tag32` stays `tag32`, `uint64` -> `u64`,
    /// recursively through `T[]`, `T[N]`, and tuples).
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

pub(crate) fn split_top_level_types(s: &str) -> Vec<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in trimmed.char_indices() {
        match ch {
            '(' => paren_depth += 1,
            ')' => paren_depth = paren_depth.saturating_sub(1),
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            ',' if paren_depth == 0 && bracket_depth == 0 => {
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
    let trimmed = part.trim();
    // Preserve tuple types like "(uint256, tag32)[]".
    if trimmed.starts_with('(') {
        if let Some(close) = find_matching_paren(&trimmed[1..]) {
            let after = &trimmed[close + 2..];
            let suffix: String = after
                .chars()
                .take_while(|c| !c.is_whitespace())
                .collect();
            return format!("{}{suffix}", &trimmed[..close + 2]);
        }
    }
    // Allow inputs like "uint256 amount" or "tag32 memory to" while keeping "uint256".
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.is_empty() { String::new() } else { tokens[0].to_string() }
}

/// Splits an array suffix (`[]` or `[N]`) off a type string, returning `(inner, Option<N>)`.
pub(crate) fn split_array_suffix(ty: &str) -> Option<(&str, Option<usize>)> {
    let t = ty.trim();
    if !t.ends_with(']') {
        return None;
    }
    let open = t.rfind('[')?;
    let inner = t[..open].trim();
    let len_str = t[open + 1..t.len() - 1].trim();
    if len_str.is_empty() {
        Some((inner, None))
    } else if let Ok(n) = len_str.parse::<usize>() {
        Some((inner, Some(n)))
    } else {
        None
    }
}

/// Normalizes Solidity/Forlica/FIP-4 integer aliases recursively to canonical Solidity ABI names
/// (`u64` -> `uint64`, `uint` -> `uint256`, `u64[]` -> `uint64[]`, `(u64,i32)` -> `(uint64,int32)`).
pub fn canonical_type(ty: &str) -> String {
    let t = ty.trim();
    if let Some((inner, fixed_len)) = split_array_suffix(t) {
        let norm_inner = canonical_type(inner);
        return match fixed_len {
            None => format!("{norm_inner}[]"),
            Some(n) => format!("{norm_inner}[{n}]"),
        };
    }
    if t.starts_with('(') && t.ends_with(')') {
        let inner = &t[1..t.len() - 1];
        let elems: Vec<String> = split_top_level_types(inner)
            .into_iter()
            .map(|e| canonical_type(&e))
            .collect();
        return format!("({})", elems.join(","));
    }
    match t {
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

/// Normalizes a type string recursively to `forc v0.9.4`'s exact canonical FIP-4 selector type spelling
/// (`address` -> `address`, `tag40` -> `tag40`, `bytes40` -> `bytes40`, `tag32` -> `tag32`,
/// `uint64` -> `u64`, `uint64[]` -> `u64[]`, `tag40[]` -> `tag40[]`, etc.).
pub fn canonical_fip4_type(ty: &str) -> String {
    let t = ty.trim();
    if let Some((inner, fixed_len)) = split_array_suffix(t) {
        let norm_inner = canonical_fip4_type(inner);
        return match fixed_len {
            None => format!("{norm_inner}[]"),
            Some(n) => format!("{norm_inner}[{n}]"),
        };
    }
    if t.starts_with('(') && t.ends_with(')') {
        let inner = &t[1..t.len() - 1];
        let elems: Vec<String> = split_top_level_types(inner)
            .into_iter()
            .map(|e| canonical_fip4_type(&e))
            .collect();
        return format!("({})", elems.join(","));
    }
    match canonical_type(t).as_str() {
        "address" => "address".to_string(),
        "tag40" => "tag40".to_string(),
        "bytes40" => "bytes40".to_string(),
        "tag32" => "tag32".to_string(),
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

/// Encodes a complete FIP-4 call payload and strictly verifies every `tag40` argument
/// (including nested `tag40[]`, `tag40[N]`, and tuples) against `(chain_id, contract_addr)`.
pub fn encode_call_for_contract(
    sig: &ParsedSignature,
    args: &[String],
    chain_id: u64,
    contract_addr: FortAddress,
) -> Result<Vec<u8>> {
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
    for (ty, raw) in sig.inputs.iter().zip(args.iter()) {
        encode_value_with_context(ty, raw, false, Some((chain_id, contract_addr)), &mut out)?;
    }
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

/// Splits a bracketed array/tuple string (e.g. `"[1, 2, 3]"` or `"[]"`) into raw element strings.
fn parse_delimited_items(val: &str, open: char, close: char) -> Result<Vec<String>> {
    let trimmed = val.trim();
    let inner = trimmed
        .strip_prefix(open)
        .and_then(|s| s.strip_suffix(close))
        .ok_or_else(|| eyre!("expected `{open}...{close}` literal, got `{trimmed}`"))?
        .trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut depth_bracket = 0usize;
    let mut depth_paren = 0usize;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    let mut start = 0usize;
    for (i, ch) in inner.char_indices() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => in_quote = Some(ch),
            '[' => depth_bracket += 1,
            ']' => depth_bracket = depth_bracket.saturating_sub(1),
            '(' => depth_paren += 1,
            ')' => depth_paren = depth_paren.saturating_sub(1),
            ',' if depth_bracket == 0 && depth_paren == 0 => {
                out.push(unquote_item(inner[start..i].trim()));
                start = i + 1;
            }
            _ => {}
        }
    }
    if in_quote.is_some() || depth_bracket != 0 || depth_paren != 0 {
        bail!("unbalanced delimiters in `{trimmed}`");
    }
    out.push(unquote_item(inner[start..].trim()));
    Ok(out)
}

fn unquote_item(s: &str) -> String {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

/// Encodes a single typed FIP-4 argument value into `out`.
pub fn encode_value(ty: &str, raw: &str, u32_len_prefix: bool, out: &mut Vec<u8>) -> Result<()> {
    encode_value_with_context(ty, raw, u32_len_prefix, None, out)
}

/// Encodes a single typed FIP-4 argument value into `out`, optionally verifying `tag40`
/// checksums against `(chain_id, contract_addr)`.
pub fn encode_value_with_context(
    ty: &str,
    raw: &str,
    u32_len_prefix: bool,
    tag40_ctx: Option<(u64, FortAddress)>,
    out: &mut Vec<u8>,
) -> Result<()> {
    let ty = canonical_type(ty);
    let val = raw.trim();

    // Dynamic (`T[]`) and fixed (`T[N]`) arrays.
    if let Some((inner, fixed_len)) = split_array_suffix(&ty) {
        let items = parse_delimited_items(val, '[', ']')?;
        match fixed_len {
            None => {
                let count: u16 = items
                    .len()
                    .try_into()
                    .map_err(|_| eyre!("array length {} exceeds FIP-4 u16 limit", items.len()))?;
                out.extend_from_slice(&count.to_le_bytes());
                for item in &items {
                    encode_value_with_context(inner, item, false, tag40_ctx, out)?;
                }
            }
            Some(expected) => {
                if items.len() != expected {
                    bail!(
                        "fixed array `{ty}` expects exactly {expected} element(s), got {}",
                        items.len()
                    );
                }
                for item in &items {
                    encode_value_with_context(inner, item, false, tag40_ctx, out)?;
                }
            }
        }
        return Ok(());
    }

    // Tuple `(T1,T2,...)`.
    if ty.starts_with('(') && ty.ends_with(')') {
        let elem_types = split_top_level_types(&ty[1..ty.len() - 1]);
        let items = if val.starts_with('(') {
            parse_delimited_items(val, '(', ')')?
        } else {
            parse_delimited_items(val, '[', ']')?
        };
        if elem_types.len() != items.len() {
            bail!(
                "tuple `{ty}` expects {} element(s), got {}",
                elem_types.len(),
                items.len()
            );
        }
        for (ety, item) in elem_types.iter().zip(items.iter()) {
            encode_value_with_context(ety, item, false, tag40_ctx, out)?;
        }
        return Ok(());
    }

    match ty.as_str() {
        "bool" => {
            let b = match val.to_ascii_lowercase().as_str() {
                "true" | "1" => 1u8,
                "false" | "0" => 0u8,
                _ => bail!("invalid bool value `{val}`"),
            };
            out.push(b);
        }
        "tag40" => {
            let tag = match tag40_ctx {
                Some((chain_id, contract_addr)) => {
                    Tag40::parse_for_contract(val, chain_id, contract_addr)?
                }
                None => Tag40::parse_strict(val)?,
            };
            out.extend_from_slice(tag.as_bytes());
        }
        "bytes40" => {
            let b40 = Tag40::parse_bytes40(val)?;
            out.extend_from_slice(b40.as_bytes());
        }
        "address" => {
            let addr = FortAddress::parse_contract_address(val)?;
            out.extend_from_slice(addr.as_bytes());
        }
        "tag32" => {
            // Strict legacy contract-scoped `tag32` enforcement: rejects raw `fort1...` Bech32m
            // addresses and 20-byte EVM addresses to prevent permanent loss of contract funds.
            let tag = FortAddress::parse_tag32_strict(val)?;
            out.extend_from_slice(tag.as_bytes());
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
            if bytes.len() != n {
                bail!(
                    "fixed `{ty}` requires exactly {n} byte(s) ({} hex chars), got {} byte(s)",
                    n * 2,
                    bytes.len()
                );
            }
            out.extend_from_slice(&bytes);
        }
        _ => bail!("unsupported FIP-4 type `{ty}`"),
    }
    Ok(())
}

/// Decodes FIP-4 return bytes according to `types` into formatted human-readable strings.
/// Fails closed if any unconsumed trailing bytes remain.
pub fn decode_returns(types: &[String], data: &[u8]) -> Result<Vec<String>> {
    let mut cursor = 0usize;
    let mut out = Vec::with_capacity(types.len());
    for ty in types {
        let decoded = decode_value(ty, data, &mut cursor)?;
        out.push(decoded);
    }
    if cursor != data.len() {
        bail!(
            "unexpected trailing bytes in FIP-4 return data: consumed {cursor} of {} bytes",
            data.len()
        );
    }
    Ok(out)
}

/// Decodes a single FIP-4 value from `data[*cursor..]`, advancing `*cursor`.
pub fn decode_value(ty: &str, data: &[u8], cursor: &mut usize) -> Result<String> {
    let ty = canonical_type(ty);

    if let Some((inner, fixed_len)) = split_array_suffix(&ty) {
        let count = match fixed_len {
            None => {
                if *cursor + 2 > data.len() {
                    bail!("truncated FIP-4 `{ty}` length prefix at offset {}", *cursor);
                }
                let c = u16::from_le_bytes([data[*cursor], data[*cursor + 1]]) as usize;
                *cursor += 2;
                c
            }
            Some(n) => n,
        };
        let mut elems = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            elems.push(decode_value(inner, data, cursor)?);
        }
        return Ok(format!("[{}]", elems.join(", ")));
    }

    if ty.starts_with('(') && ty.ends_with(')') {
        let elem_types = split_top_level_types(&ty[1..ty.len() - 1]);
        let mut elems = Vec::with_capacity(elem_types.len());
        for ety in &elem_types {
            elems.push(decode_value(ety, data, cursor)?);
        }
        return Ok(format!("({})", elems.join(", ")));
    }

    match ty.as_str() {
        "bool" => {
            if *cursor + 1 > data.len() {
                bail!("truncated FIP-4 bool return at offset {}", *cursor);
            }
            let b = data[*cursor];
            *cursor += 1;
            match b {
                0 => Ok("false".to_string()),
                1 => Ok("true".to_string()),
                other => bail!("invalid FIP-4 bool byte {other:#04x} (expected 0x00 or 0x01)"),
            }
        }
        "tag40" | "bytes40" => {
            if *cursor + 40 > data.len() {
                bail!("truncated FIP-4 {ty} return at offset {}", *cursor);
            }
            let mut arr = [0u8; 40];
            arr.copy_from_slice(&data[*cursor..*cursor + 40]);
            *cursor += 40;
            Ok(encode_tag40_base36(&arr))
        }
        "address" => {
            if *cursor + 32 > data.len() {
                bail!("truncated FIP-4 address return at offset {}", *cursor);
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&data[*cursor..*cursor + 32]);
            *cursor += 32;
            Ok(FortAddress(arr).to_bech32m())
        }
        "tag32" => {
            if *cursor + 32 > data.len() {
                bail!("truncated FIP-4 tag32 return at offset {}", *cursor);
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&data[*cursor..*cursor + 32]);
            *cursor += 32;
            Ok(format!("0x{}", hex::encode(arr)))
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
            let s = std::str::from_utf8(&data[*cursor..*cursor + len])
                .map_err(|e| eyre!("invalid UTF-8 in FIP-4 string return: {e}"))?;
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
            if bits == 0 || bits > 256 || !bits.is_multiple_of(8) {
                bail!("unsupported unsigned integer width `{ty}`");
            }
            let nbytes = bits / 8;
            if *cursor + nbytes > data.len() {
                bail!(
                    "truncated FIP-4 {ty} return (need {nbytes} bytes, have {})",
                    data.len() - *cursor
                );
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
            if bits == 0 || bits > 256 || !bits.is_multiple_of(8) {
                bail!("unsupported signed integer width `{ty}`");
            }
            let nbytes = bits / 8;
            if *cursor + nbytes > data.len() {
                bail!(
                    "truncated FIP-4 {ty} return (need {nbytes} bytes, have {})",
                    data.len() - *cursor
                );
            }
            let slice = &data[*cursor..*cursor + nbytes];
            *cursor += nbytes;
            Ok(i256_le_to_decimal(slice))
        }
        _ if ty.starts_with("bytes") => {
            let n: usize = ty["bytes".len()..]
                .parse()
                .map_err(|_| eyre!("unsupported fixed bytes type `{ty}`"))?;
            if n == 0 || n > 32 {
                bail!("unsupported fixed bytes width `{ty}`");
            }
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
        let mut out = [0xffu8; 32];
        let mut carry = 1u16;
        for i in 0..nbytes {
            let inv = (!mag[i]) as u16 + carry;
            out[i] = (inv & 0xff) as u8;
            carry = inv >> 8;
        }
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

/// Formats `N`-byte little-endian signed two's-complement integer as base-10 decimal.
pub fn i256_le_to_decimal(le: &[u8]) -> String {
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
    #[serde(default)]
    pub interface_ids: Vec<(String, String)>,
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

fn map_forc_ty_to_alloy(t: &str) -> String {
    let trimmed = t.trim();
    if let Some((inner, fixed_len)) = split_array_suffix(trimmed) {
        let mapped = map_forc_ty_to_alloy(inner);
        return match fixed_len {
            None => format!("{mapped}[]"),
            Some(n) => format!("{mapped}[{n}]"),
        };
    }
    match trimmed {
        "tag40" | "bytes40" => "bytes".to_string(),
        "tag32" | "address" => "bytes32".to_string(),
        other => canonical_type(other),
    }
}

/// Converts a `forc` FIP-4 ABI into a Foundry-compatible [`JsonAbi`] (mapping `tag32` -> `bytes32`
/// for Alloy ABI compatibility while preserving exact Forlica FIP-4 selectors in artifact metadata).
pub fn forc_abi_to_json_abi(abi: &ForcAbi) -> JsonAbi {
    let mut json_abi = JsonAbi::new();
    for entry in &abi.entries {
        match entry.kind.as_str() {
            "constructor" => {
                let inputs = entry
                    .inputs
                    .iter()
                    .map(|p| Param {
                        ty: map_forc_ty_to_alloy(&p.ty),
                        name: p.name.clone(),
                        components: Vec::new(),
                        internal_type: Some(alloy_json_abi::InternalType::Other {
                            contract: None,
                            ty: p.ty.clone(),
                        }),
                    })
                    .collect();
                json_abi.constructor =
                    Some(Constructor { inputs, state_mutability: StateMutability::NonPayable });
            }
            "event" => {
                let inputs = entry
                    .inputs
                    .iter()
                    .map(|p| EventParam {
                        ty: map_forc_ty_to_alloy(&p.ty),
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
            "function" | "shielded_function" => {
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
                        ty: map_forc_ty_to_alloy(&p.ty),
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
                        ty: map_forc_ty_to_alloy(&p.ty),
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
        let recipient_tag32 = format!("0x{}", hex::encode([0x11u8; 32]));
        let encoded = encode_call(&sig, &[recipient_tag32, "1000000000".to_string()]).unwrap();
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

    #[test]
    fn foundry_008_rejects_raw_fort1_and_20_byte_evm_for_tag32_and_tag40() {
        let bech32 = FortAddress([0x11u8; 32]).to_bech32m();
        let mut out = Vec::new();
        assert!(encode_value("tag32", &bech32, false, &mut out).is_err());
        assert!(encode_value("tag40", &bech32, false, &mut out).is_err());
        assert!(encode_value("bytes40", &bech32, false, &mut out).is_err());
        assert!(
            encode_value("tag32", "0x0000000000000000000000000000000000000001", false, &mut out)
                .is_err()
        );
        assert!(
            encode_value("tag40", "0x0000000000000000000000000000000000000001", false, &mut out)
                .is_err()
        );
        assert!(
            encode_value(
                "address",
                "0x0000000000000000000000000000000000000001",
                false,
                &mut out
            )
            .is_err()
        );
        // `address` accepts canonical 32-byte `fort1...` contract addresses and rejects `ft1...` `tag40`
        out.clear();
        encode_value("address", &bech32, false, &mut out).unwrap();
        assert_eq!(out, [0x11u8; 32]);
        let decoded_addr = decode_returns(&["address".to_string()], &out).unwrap();
        assert_eq!(decoded_addr, vec![bech32]);
    }

    #[test]
    fn foundry_008_strict_bool_bytes_n_trailing_bytes_and_arrays() {
        // Strict bool rejects byte > 1
        let mut cursor = 0;
        assert!(decode_value("bool", &[2], &mut cursor).is_err());
        cursor = 0;
        assert_eq!(decode_value("bool", &[0], &mut cursor).unwrap(), "false");
        cursor = 0;
        assert_eq!(decode_value("bool", &[1], &mut cursor).unwrap(), "true");

        // Trailing bytes rejected
        assert!(decode_returns(&["bool".to_string()], &[1, 0]).is_err());

        // Short bytesN rejected (no silent right-padding)
        let mut out = Vec::new();
        assert!(encode_value("bytes4", "0x1234", false, &mut out).is_err());
        encode_value("bytes4", "0x12345678", false, &mut out).unwrap();
        assert_eq!(out, vec![0x12, 0x34, 0x56, 0x78]);

        // Recursive canonical_fip4_type for arrays (`address` -> `address`, `tag40` -> `tag40`, `bytes40` -> `bytes40`)
        let sig = ParsedSignature::parse("batch(uint64[],address[])(uint64[])").unwrap();
        assert_eq!(sig.canonical_forlica_signature(), "batch(u64[],address[])");

        // Dynamic array roundtrip with canonical `fort1...` addresses
        let addr_a = FortAddress([0xAAu8; 32]).to_bech32m();
        let addr_b = FortAddress([0xBBu8; 32]).to_bech32m();
        let call = encode_call(
            &sig,
            &["[10, 20, 30]".to_string(), format!("[{addr_a}, {addr_b}]")],
        )
        .unwrap();
        assert_eq!(&call[..4], &fip4_selector("batch(u64[],address[])"));
        let decoded =
            decode_returns(&["uint64[]".to_string(), "address[]".to_string()], &call[4..]).unwrap();
        assert_eq!(decoded[0], "[10, 20, 30]");
        assert_eq!(decoded[1], format!("[{addr_a}, {addr_b}]"));

        // `tag40` / `bytes40` call encoding, contract-binding check, and Base36 roundtrip
        let contract = FortAddress([0xCCu8; 32]);
        let other_contract = FortAddress([0xDDu8; 32]);
        let alice_tag = Tag40::derive([0x11u8; 32], 4314, contract);
        let xfer_sig = ParsedSignature::parse("transfer(tag40,uint256)(bool)").unwrap();
        assert_eq!(xfer_sig.selector(), SEL_FRC20_TRANSFER);
        let encoded_ok = encode_call_for_contract(
            &xfer_sig,
            &[alice_tag.to_base36(), "500".to_string()],
            4314,
            contract,
        )
        .unwrap();
        assert_eq!(encoded_ok.len(), 4 + 40 + 32);
        assert_eq!(
            decode_returns(&["tag40".to_string(), "uint256".to_string()], &encoded_ok[4..]).unwrap(),
            vec![alice_tag.to_base36(), "500".to_string()]
        );
        // Wrong contract or wrong chain MUST fail client-side verification
        assert!(
            encode_call_for_contract(
                &xfer_sig,
                &[alice_tag.to_base36(), "500".to_string()],
                4314,
                other_contract,
            )
            .is_err()
        );
        assert!(
            encode_call_for_contract(
                &xfer_sig,
                &[alice_tag.to_base36(), "500".to_string()],
                4134,
                contract,
            )
            .is_err()
        );
    }

    #[test]
    fn canonical_v094_tag40_selectors_and_frc165_interface_ids() {
        assert_eq!(fip4_selector("supportsInterface(bytes4)"), IFRC165_INTERFACE_ID);
        assert_eq!(fip4_selector("balanceOf(tag40)"), SEL_FRC20_BALANCE_OF);
        assert_eq!(fip4_selector("transfer(tag40,uint256)"), SEL_FRC20_TRANSFER);
        assert_eq!(fip4_selector("approve(tag40,uint256)"), SEL_FRC20_APPROVE);
        assert_eq!(fip4_selector("allowance(tag40,tag40)"), SEL_FRC20_ALLOWANCE);
        assert_eq!(fip4_selector("transferFrom(tag40,tag40,uint256)"), SEL_FRC20_TRANSFER_FROM);
        assert_eq!(fip4_selector("transferAndCall(address,uint256,bytes)"), SEL_FRC20_TRANSFER_AND_CALL);
        assert_eq!(fip4_selector("onFRC20Received(bytes40,uint256,bytes)"), SEL_FRC20_ON_RECEIVED);
        assert_eq!(
            fip4_selector(
                "consumeScopedPermitAndCall(bytes32,address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,u64,bytes,bytes)"
            ),
            SEL_FRC2634_CONSUME_SCOPED_PERMIT_AND_CALL
        );

        assert_eq!(
            frc165_interface_id(&[
                "name()",
                "symbol()",
                "decimals()",
                "iconUrl()",
                "totalSupply()",
                "balanceOf(tag40)",
                "transfer(tag40,uint256)",
                "approve(tag40,uint256)",
                "allowance(tag40,tag40)",
                "transferFrom(tag40,tag40,uint256)",
            ]),
            IFRC20_INTERFACE_ID
        );
        assert_eq!(
            frc165_interface_id(&["transferAndCall(address,uint256,bytes)"]),
            IFRC20_PUSH_INTERFACE_ID
        );
        assert_eq!(
            frc165_interface_id(&["onFRC20Received(bytes40,uint256,bytes)"]),
            IFRC20_RECEIVER_INTERFACE_ID
        );
        assert_eq!(
            frc165_interface_id(&[
                "domainSeparator()",
                "genesisHash()",
                "isPermitNullified(bytes32)",
                "consumeScopedPermitAndCall(bytes32,address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,u64,bytes,bytes)",
            ]),
            IFRC2634_SCOPED_PERMIT_INTERFACE_ID
        );
    }
}
