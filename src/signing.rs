//! Signing and verification, delegated entirely.
//!
//! This module implements no cryptography. It dispatches on the key's own tag
//! and hands the work to Activeledger's `KeyPair` or `Secp256k1KeyPair` - the
//! same code path whose signatures the nodes verify. A caller never chooses
//! an algorithm.

// `sign` lives on the Signer trait, which both key types implement - it has
// to be in scope for the method to resolve.
use activeledger::keys::{KeyPair, Signer};
use activeledger::Secp256k1KeyPair;

use crate::keys::{self, FALCON_512, ML_DSA_65};
use crate::VarnirError;

/// Signs a message with a Varnir private key, returning a base64 signature.
///
/// The message is the exact bytes to sign - normally the canonical JSON from
/// [`crate::transactions::canonical_string`]. Serialise ONCE and sign THOSE
/// bytes: re-serialising is not guaranteed to reproduce them.
pub fn sign_payload(message: &str, private_key: &str) -> Result<String, VarnirError> {
    match keys::key_type_of(private_key) {
        FALCON_512 => Err(keys::falcon_unsupported("sign_payload")),
        ML_DSA_65 => {
            let (secret, public) = pq_halves(private_key, ML_DSA_65)?;
            let pair = KeyPair::from_keys(&public, &secret)
                .map_err(|e| VarnirError::validation(format!("loading the ml-dsa-65 key: {e:?}")))?;
            pair.sign(message.as_bytes())
                .map(|sig| base64(&sig))
                .map_err(|e| VarnirError::validation(format!("signing: {e:?}")))
        }
        _ => {
            let pair = Secp256k1KeyPair::from_seed(&hex_bytes(private_key)?, true)
                .map_err(|e| VarnirError::validation(format!("loading the secp256k1 key: {e:?}")))?;
            pair.sign(message.as_bytes())
                .map(|sig| base64(&sig))
                .map_err(|e| VarnirError::validation(format!("signing: {e:?}")))
        }
    }
}

/// Verifies a base64 signature against a Varnir public key.
///
/// PERMISSIVE ABOUT HIGH-S, deliberately. The ledger verifies through
/// OpenSSL, which accepts either form, and it PRODUCES high-S signatures
/// freely - so a stricter check here would refuse signatures the chain itself
/// honours, and would do it for only about half of a given caller's requests.
/// Intermittent auth failure is the worst presentation of a signature-format
/// mismatch, and `@varnir/chain-client` shipped exactly that bug once.
///
/// Returns `false` rather than an error: a failure is never a valid auth
/// result, and distinguishing "malformed" from "wrong" on the auth path
/// invites a caller to treat one of them as a pass.
pub fn verify_payload(message: &str, signature_base64: &str, public_key: &str) -> bool {
    let Ok(signature) = un_base64(signature_base64) else {
        return false;
    };

    match keys::key_type_of(public_key) {
        FALCON_512 => false,
        ML_DSA_65 => {
            let Ok((_, on_wire)) = keys::on_wire_public_key(public_key) else {
                return false;
            };
            KeyPair::from_public(&on_wire)
                .map(|p| p.verify(message.as_bytes(), &signature))
                .unwrap_or(false)
        }
        _ => Secp256k1KeyPair::from_public(public_key)
            .map(|p| p.verify(message.as_bytes(), &signature))
            .unwrap_or(false),
    }
}

/// Splits Varnir's `"<type>:<b64 sk>:<b64 pk>"` private encoding.
///
/// Both halves are carried in the private string because a post-quantum
/// public key is not cheaply re-derivable from its secret the way a secp256k1
/// one is - so a client can be rebuilt from the private string alone.
fn pq_halves(private_key: &str, key_type: &str) -> Result<(String, String), VarnirError> {
    let rest = &private_key[key_type.len() + 1..];
    let parts: Vec<&str> = rest.split(':').collect();
    if parts.len() < 2 || parts[0].is_empty() || parts[1].is_empty() {
        return Err(VarnirError::validation(format!(
            "a {key_type} private key must be encoded \
             '{key_type}:<base64 secretKey>:<base64 publicKey>' - got a value carrying only one \
             half, which may be a public key or an older encoding"
        )));
    }
    Ok((parts[0].to_string(), parts[1].to_string()))
}

/// Decodes a `0x`-prefixed or bare hex private key.
///
/// For secp256k1 the scalar IS the seed upstream wants, which is why this SDK
/// needs no point multiply of its own.
fn hex_bytes(private_key: &str) -> Result<Vec<u8>, VarnirError> {
    let hex = private_key.trim().trim_start_matches("0x");
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VarnirError::validation("a secp256k1 private key must be hex"));
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|e| VarnirError::validation(e.to_string())))
        .collect()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 with padding. Encoding, not cryptography - and a
/// dependency for sixteen lines would be its own kind of debt.
fn base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    out
}

fn un_base64(s: &str) -> Result<Vec<u8>, VarnirError> {
    let clean: Vec<u8> = s.bytes().filter(|b| *b != b'=' && !b.is_ascii_whitespace()).collect();
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for c in clean {
        let Some(v) = B64.iter().position(|b| *b == c) else {
            return Err(VarnirError::validation("signature is not valid base64"));
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Ok(out)
}
