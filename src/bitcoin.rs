//! Bitcoin address validation: bech32/bech32m and base58check.
//!
//! A port of the btc-core package's `address.ts` (`decodeAddress` /
//! `normaliseBtcAddress`), pinned by `tests/vectors/bitcoin.json`, which is
//! generated FROM btc-core. We pay P2PKH, P2SH, P2WPKH, P2WSH and P2TR; witness
//! versions 2-16 and v1 programs that are not 32 bytes are refused (fail
//! closed), and so is an address for another Bitcoin network.

use crate::errors::VarnirError;
use sha2::{Digest, Sha256};

/// A decoded Bitcoin address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtcAddress {
    /// `"p2pkh"`, `"p2sh"`, `"p2wpkh"`, `"p2wsh"` or `"p2tr"`.
    pub kind: &'static str,
    /// The hash or witness program the address commits to.
    pub hash: Vec<u8>,
    /// The canonical form (bech32 lower-case, base58 as given).
    pub address: String,
}

const CHARSET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const B58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const GENERATOR: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
const BECH32: u32 = 1;
const BECH32M: u32 = 0x2bc8_30a3;

/// btc-core's `BTC_NETWORKS`: (hrp, p2pkh version, p2sh version).
fn params(network: &str) -> Option<(&'static str, u8, u8)> {
    match network {
        "btc" => Some(("bc", 0x00, 0x05)),
        "btc-testnet4" => Some(("tb", 0x6f, 0xc4)),
        "btc-signet" => Some(("tb", 0x6f, 0xc4)),
        "btc-regtest" => Some(("bcrt", 0x6f, 0xc4)),
        _ => None,
    }
}

fn bad<T>(message: &str) -> Result<T, VarnirError> {
    Err(VarnirError::validation(message))
}

fn polymod(values: &[u8]) -> u32 {
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GENERATOR.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
    out.push(0);
    out.extend(hrp.bytes().map(|c| c & 31));
    out
}

fn bech32_decode(s: &str) -> Result<(String, Vec<u8>, u32), VarnirError> {
    if s.len() > 90 {
        return bad("Bech32 string too long");
    }
    if s.bytes().any(|c| !(33..=126).contains(&c)) {
        return bad("Bech32 character out of range");
    }
    let has_lower = s.bytes().any(|c| c.is_ascii_lowercase());
    let has_upper = s.bytes().any(|c| c.is_ascii_uppercase());
    if has_lower && has_upper {
        return bad("Bech32 mixed case");
    }
    let lower = s.to_ascii_lowercase();
    let pos = match lower.rfind('1') {
        Some(p) if p >= 1 => p,
        _ => return bad("Bech32 missing or empty human-readable part"),
    };
    if pos + 7 > lower.len() {
        return bad("Bech32 checksum too short");
    }
    let hrp = &lower[..pos];
    let mut data = Vec::new();
    for ch in lower[pos + 1..].chars() {
        match CHARSET.find(ch) {
            Some(d) => data.push(d as u8),
            None => return bad("Bech32 invalid data character"),
        }
    }
    let mut all = hrp_expand(hrp);
    all.extend(&data);
    let check = polymod(&all);
    if check != BECH32 && check != BECH32M {
        return bad("Bech32 invalid checksum");
    }
    data.truncate(data.len() - 6);
    Ok((hrp.to_string(), data, check))
}

fn bits_5_to_8(data: &[u8]) -> Result<Vec<u8>, VarnirError> {
    let (mut acc, mut bits) = (0u32, 0u32);
    let mut out = Vec::new();
    for &v in data {
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    if bits >= 5 || acc != 0 {
        return bad("Invalid padding");
    }
    Ok(out)
}

fn decode_segwit(expected_hrp: &str, addr: &str) -> Result<(u8, Vec<u8>), VarnirError> {
    let (hrp, data, constant) = bech32_decode(addr)?;
    if hrp != expected_hrp {
        return bad("Wrong network prefix");
    }
    if data.is_empty() {
        return bad("Empty data section");
    }
    let version = data[0];
    if version > 16 {
        return bad("Invalid witness version");
    }
    let program = bits_5_to_8(&data[1..])?;
    if program.len() < 2 || program.len() > 40 {
        return bad("Invalid program length");
    }
    if version == 0 && program.len() != 20 && program.len() != 32 {
        return bad("Invalid program length for witness version 0");
    }
    if (version == 0) != (constant == BECH32) {
        return bad(if version == 0 {
            "Witness v0 must use bech32"
        } else {
            "Witness v1+ must use bech32m"
        });
    }
    Ok((version, program))
}

/// The inverse of [`base58check_decode`]: `payload` plus the first four
/// bytes of its double SHA-256, in base58. For a TRON `41…` hex address.
pub(crate) fn base58check_encode(payload: &[u8]) -> String {
    let digest = Sha256::digest(Sha256::digest(payload));
    let mut bytes = payload.to_vec();
    bytes.extend_from_slice(&digest[..4]);
    // Base-58 big number, little-endian, built byte by byte.
    let mut digits: Vec<u8> = Vec::new();
    for byte in &bytes {
        let mut carry = u32::from(*byte);
        for digit in digits.iter_mut() {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let alphabet = B58.as_bytes();
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    let mut out = "1".repeat(zeros);
    out.extend(digits.iter().rev().map(|&d| alphabet[d as usize] as char));
    out
}

pub(crate) fn base58check_decode(s: &str) -> Result<Vec<u8>, VarnirError> {
    // Base-256 big number, little-endian, built digit by digit.
    let mut num: Vec<u8> = Vec::new();
    for ch in s.chars() {
        let Some(d) = B58.find(ch) else {
            return bad("Invalid base58 character");
        };
        let mut carry = d as u32;
        for byte in num.iter_mut() {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            num.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let zeros = s.bytes().take_while(|&b| b == b'1').count();
    let mut raw = vec![0u8; zeros];
    raw.extend(num.iter().rev());
    if raw.len() < 5 {
        return bad("base58check too short");
    }
    let (payload, check) = raw.split_at(raw.len() - 4);
    let digest = Sha256::digest(Sha256::digest(payload));
    if &digest[..4] != check {
        return bad("Invalid base58check checksum");
    }
    Ok(payload.to_vec())
}

/// Decodes an address for one network (`"btc"`, `"btc-testnet4"`, `"btc-signet"` or
/// `"btc-regtest"`). Fails with a `Validation` error on anything malformed, on
/// an address for another network, and on witness versions we refuse to pay.
pub fn decode_btc_address(network: &str, address: &str) -> Result<BtcAddress, VarnirError> {
    let Some((hrp, p2pkh, p2sh)) = params(network) else {
        return bad(&format!("Unknown Bitcoin network: {network}"));
    };
    if address.is_empty() {
        return bad("Empty address");
    }
    if address.trim() != address {
        return bad("Address has surrounding whitespace");
    }
    if address.to_lowercase().starts_with(&format!("{hrp}1")) {
        let (version, program) = decode_segwit(hrp, address)?;
        let canonical = address.to_lowercase();
        return match (version, program.len()) {
            (0, 20) => Ok(BtcAddress { kind: "p2wpkh", hash: program, address: canonical }),
            (0, _) => Ok(BtcAddress { kind: "p2wsh", hash: program, address: canonical }),
            (1, 32) => Ok(BtcAddress { kind: "p2tr", hash: program, address: canonical }),
            _ => bad(&format!("Unsupported witness version {version}")),
        };
    }
    let payload = match base58check_decode(address) {
        Ok(p) => p,
        Err(_) => return bad("Not a valid Bitcoin address for this network"),
    };
    if payload.len() != 21 {
        return bad("Invalid base58 address length");
    }
    let hash = payload[1..].to_vec();
    if payload[0] == p2pkh {
        return Ok(BtcAddress { kind: "p2pkh", hash, address: address.to_string() });
    }
    if payload[0] == p2sh {
        return Ok(BtcAddress { kind: "p2sh", hash, address: address.to_string() });
    }
    bad("Address is for a different network")
}

/// The canonical form of a valid address; fails exactly when
/// [`decode_btc_address`] does.
pub fn normalise_btc_address(network: &str, address: &str) -> Result<String, VarnirError> {
    decode_btc_address(network, address).map(|a| a.address)
}

/// Whether [`decode_btc_address`] accepts the address.
pub fn is_valid_btc_address(network: &str, address: &str) -> bool {
    decode_btc_address(network, address).is_ok()
}
