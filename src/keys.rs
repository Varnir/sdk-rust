//! How a key is encoded as a string, and which primitive that encoding
//! selects.
//!
//! This module implements no cryptography. Signing and key handling come from
//! Activeledger's own Rust SDK; what lives here is the Varnir-specific part.

use activeledger::keys::{KeyPair as MlDsaKeyPair, KeyType};
use activeledger::{recovery, Secp256k1KeyPair};
use sha2::{Digest, Sha256};

use crate::VarnirError;

/// Key types, as the ledger stores and verifies them.
pub const SECP256K1: &str = "secp256k1";
pub const FALCON_512: &str = "falcon-512";
pub const ML_DSA_65: &str = "ml-dsa-65";

/// Hashed with a public key to name an identity stream. Mirrors
/// Activeledger's Activity stream naming.
const IDENTITY_STREAM_NAME: &str = "identity";

/// The primitive a Varnir key string encodes.
///
/// Post-quantum keys are tagged `"<type>:..."`; anything untagged is
/// secp256k1 by definition, which keeps every pre-existing `0x`-hex key
/// resolving correctly. Works on a private or a public key string.
pub fn key_type_of(key: &str) -> &'static str {
    for t in [FALCON_512, ML_DSA_65] {
        if key.starts_with(t) && key[t.len()..].starts_with(':') {
            return t;
        }
    }
    SECP256K1
}

/// Strips Varnir's type tag, returning the untagged value the ledger stores in
/// `meta.authorities[].public`, plus the type. A secp256k1 key is returned
/// unchanged.
pub fn on_wire_public_key(key: &str) -> Result<(&'static str, String), VarnirError> {
    let key_type = key_type_of(key);
    if key_type == SECP256K1 {
        return Ok((key_type, key.to_string()));
    }

    let rest = &key[key_type.len() + 1..];
    let parts: Vec<&str> = rest.split(':').collect();
    // Private key: "<type>:<sk>:<pk>" -> pk is parts[1].
    // Public key:  "<type>:<pk>"      -> pk is parts[0].
    let public = if parts.len() >= 2 { parts[1] } else { parts[0] };

    if public.is_empty() {
        return Err(VarnirError::validation(format!(
            "a {key_type} key string is missing its public half: expected \
             '{key_type}:<base64 publicKey>' or '{key_type}:<base64 secretKey>:<base64 publicKey>'"
        )));
    }

    Ok((key_type, public.to_string()))
}

/// Derives an identity stream id from a public key.
///
/// This is a VARNIR contract, not an Activeledger default, and that is why it
/// lives here rather than being delegated with everything else. Activeledger
/// deliberately does not fix a public-key-to-identity map: doing so would
/// pigeonhole the multi-key support it advertises. Varnir picks one -
/// `sha256(on_wire_public_key + "identity")` - and owns it.
///
/// No network call: the identity of a key is computable offline, which is
/// what lets a caller check an authority against a stream id without a round
/// trip.
pub fn compute_identity(public_key: &str) -> Result<String, VarnirError> {
    let (_, on_wire) = on_wire_public_key(public_key)?;
    let mut hasher = Sha256::new();
    hasher.update(on_wire.as_bytes());
    hasher.update(IDENTITY_STREAM_NAME.as_bytes());
    Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// A key pair, both halves, in Varnir's own encoding.
///
/// A post-quantum private key carries BOTH halves - `<type>:<sk>:<pk>` -
/// because a post-quantum public key is not cheaply re-derivable from its
/// secret the way a secp256k1 one is. A secp256k1 pair is plain `0x`-hex on
/// both sides, unchanged from every earlier Varnir key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPair {
    pub private_key: String,
    pub public_key: String,
}

/// A fresh key pair, from the operating system's random source.
///
/// **Defaults to `ml-dsa-65`, unlike the TypeScript and Kotlin SDKs, which
/// default to Falcon-512.** Falcon cannot be signed here (see
/// [`falcon_unsupported`]), so defaulting to it would hand back a key this
/// client then refuses to use - a default that produces an unusable key is
/// worse than a different default. Pass `Some("secp256k1")` for a classical
/// key, and `None` to take the default.
///
/// Falcon-512 is REFUSED BY NAME rather than quietly substituted: silently
/// handing back a different algorithm than the one asked for is how two
/// systems end up disagreeing about which identity a key owns.
///
/// There is no recovery phrase behind a generated key - nothing upstream
/// generates one, in any language. Keep the private string. To recover an
/// identity that already has a phrase, use [`derive_key_pair_from_phrase`].
pub fn generate_key(key_type: Option<&str>) -> Result<KeyPair, VarnirError> {
    match resolve_key_type(key_type, "generate_key")? {
        ML_DSA_65 => {
            let pair = MlDsaKeyPair::generate()
                .map_err(|e| VarnirError::validation(format!("generating an ml-dsa-65 key: {e:?}")))?;
            let public = pair.public_key();
            let private = pair
                .private_key()
                .ok_or_else(|| VarnirError::validation("the generated key has no private half"))?;
            Ok(KeyPair {
                private_key: format!("{ML_DSA_65}:{private}:{public}"),
                public_key: format!("{ML_DSA_65}:{public}"),
            })
        }
        _ => {
            // Compressed, which is upstream's default and what the ledger
            // stores: 33 bytes rather than 65, and this key is written into a
            // transaction and kept on an identity stream permanently.
            let pair = Secp256k1KeyPair::generate();
            Ok(KeyPair {
                private_key: pair
                    .private_key()
                    .ok_or_else(|| VarnirError::validation("the generated key has no private half"))?,
                public_key: pair.public_key(),
            })
        }
    }
}

/// The key pair a BIP-39 recovery phrase derives - `ml-dsa-65` or
/// `secp256k1`, both of them upstream's.
///
/// The derivation is entirely upstream's - validate the phrase (wordlist AND
/// checksum), BIP-39 seed, then the per-type algorithm seed, then the key.
/// This module carries no key derivation of its own, deliberately: three
/// ports each carried a copy of one KDF until they were deleted, and a
/// disagreement between copies is silent - the same twelve words produce a
/// different identity and nothing is raised.
///
/// The two types take DIFFERENT second steps upstream, and always have:
/// `ml-dsa-65` is HKDF-SHA512 with info `activeledger-seed-v1:ml-dsa-65`,
/// while `secp256k1` is `HMAC-SHA512("Bitcoin seed", seed)[..32]` - the
/// BIP-32 master scalar, which predates the post-quantum types and carries
/// their users' phrases.
///
/// **secp256k1 used to be refused here.** Varnir took one further BIP-32
/// step, to the child at `m/44'/1'/0'/0/0`, so the same twelve words opened
/// a different identity in Rust than in the wallet with nothing raised
/// either way. That step is gone from `@varnir/signing` rather than
/// reimplemented in each port, so upstream's answer is now Varnir's. The
/// cost, paid once while nothing was live: a phrase issued before that
/// change opens a DIFFERENT identity now. Only a words-only backup is
/// affected - a private key still opens what it always did.
///
/// Keygen FROM A SEED is deterministic for both types, so the same phrase
/// always gives the same identity. Post-quantum SIGNING is not (it is hedged
/// by design) - do not conflate the two and compare signature bytes.
pub fn derive_key_pair_from_phrase(
    phrase: &str,
    key_type: Option<&str>,
) -> Result<KeyPair, VarnirError> {
    if resolve_key_type(key_type, "derive_key_pair_from_phrase")? == SECP256K1 {
        // Compressed, as [`generate_key`] mints and as the ledger stores.
        // The uncompressed point is the same key and a DIFFERENT identity,
        // because the identity hashes the public string - not a display
        // choice.
        let pair = Secp256k1KeyPair::from_phrase(phrase, "", true)
            .map_err(|e| VarnirError::validation(format!("recovering the secp256k1 key: {e}")))?;
        return Ok(KeyPair {
            private_key: pair
                .private_key()
                .ok_or_else(|| VarnirError::validation("the derived key has no private half"))?,
            public_key: pair.public_key(),
        });
    }

    let bip39_seed = recovery::to_seed(phrase, "")
        .map_err(|e| VarnirError::validation(format!("reading the recovery phrase: {e}")))?;
    let seed = recovery::derive_seed(KeyType::MlDsa65, &bip39_seed)
        .map_err(|e| VarnirError::validation(format!("deriving the ml-dsa-65 seed: {e}")))?;
    let pair = MlDsaKeyPair::from_seed(&seed)
        .map_err(|e| VarnirError::validation(format!("building the key from its seed: {e}")))?;

    let public = pair.public_key();
    let private = pair
        .private_key()
        .ok_or_else(|| VarnirError::validation("the derived key has no private half"))?;
    Ok(KeyPair {
        private_key: format!("{ML_DSA_65}:{private}:{public}"),
        public_key: format!("{ML_DSA_65}:{public}"),
    })
}

/// The key type a caller asked for, or the default.
///
/// An unrecognised name is refused rather than falling through to
/// secp256k1 the way [`key_type_of`] does for an untagged key string: there,
/// "untagged" really does mean secp256k1; here, a typo would silently mint
/// the wrong algorithm.
fn resolve_key_type(requested: Option<&str>, action: &str) -> Result<&'static str, VarnirError> {
    match requested.unwrap_or(ML_DSA_65) {
        ML_DSA_65 => Ok(ML_DSA_65),
        SECP256K1 => Ok(SECP256K1),
        FALCON_512 => Err(falcon_unsupported(action)),
        other => Err(VarnirError::validation(format!(
            "{action}: unknown key type {other:?} - this SDK can use ml-dsa-65 or secp256k1"
        ))),
    }
}

/// The one key type this SDK cannot use.
///
/// Varnir onboards with Falcon-512 by default and Activeledger's Rust SDK
/// cannot sign with it - it supports ML-DSA-65 and secp256k1. Refused at the
/// call rather than later as a signature the ledger rejects: a rejected
/// signature says nothing about which of several causes applied.
pub fn falcon_unsupported(where_: &str) -> VarnirError {
    VarnirError::validation(format!(
        "{where_}: falcon-512 is not supported by Activeledger's Rust SDK, which handles all \
         signing here (it supports ml-dsa-65 and secp256k1). Varnir onboards identities with \
         falcon-512 by default, so this SDK cannot act for a typical identity's OWNER key. Mint \
         the agent key as ml-dsa-65 or secp256k1 and use that - a scoped key's type is chosen \
         when you add it. A falcon-512 SEED can still be derived here for another SDK to consume"
    ))
}
