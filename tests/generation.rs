//! Making a key, and recovering one from its phrase.
//!
//! The derivation is gated on a value produced by the TypeScript reference
//! and already pinned in the Python port, not on this crate agreeing with
//! itself - a port that checks its own output proves only that it is
//! consistent.
//!
//! Post-quantum keygen FROM A SEED is deterministic and is tested as such.
//! Post-quantum SIGNING is hedged - fresh entropy per signature, by FIPS-204
//! design - so it is tested by signing and verifying, never by comparing
//! signature bytes. Conflating the two produces a test that fails at random.

use activeledger::keys::KeyPair as MlDsaKeyPair;
use varnir_sdk::{
    compute_identity, derive_key_pair_from_phrase, generate_key, key_type_of, on_wire_public_key,
    sign_payload, verify_payload, ML_DSA_65, SECP256K1,
};

/// The canonical BIP-39 test phrase.
const PHRASE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// The `activeledger-seed-v1` ML-DSA-65 seed for that phrase - the scheme
/// every Activeledger SDK shares and the one this port derives. Taken from
/// the Python SDK's `tests/test_recovery.py`, which pins it against
/// `@noble/hashes` in the TypeScript client.
const SEED: &str = "7db7d85d62ef7ba64259174ee791626db05d53de7aaed04e4a462a6a0950d0a6";

/// What Varnir's OWN older browser-wallet scheme gives for the same phrase
/// (HKDF-SHA256, info `varnir/pq-keygen/v1:ml-dsa-65`). Here only so this
/// port can assert it does NOT produce it: minting more identities under the
/// retired scheme is the mistake this guards against, and the two are
/// indistinguishable from the phrase alone.
const LEGACY_SEED: &str = "bd49c16faf003a9bee0b9f7c4dba699f6d95b2d5705c08952d097a5dfee8ccc0";

/// The secp256k1 key the same phrase gives in every SDK, and the Varnir
/// identity it owns. From upstream's Go SDK and the TypeScript reference
/// agreeing - so a port agreeing with itself cannot satisfy them.
const SECP_PRIVATE: &str = "0x1837c1be8e2995ec11cda2b066151be2cfb48adf9e47b151d46adab3a21cdf67";
const SECP_PUBLIC: &str = "0x03d902f35f560e0470c63313c7369168d9d7df2d49bf295fd9fb7cb109ccee0494";
const SECP_IDENTITY: &str = "e2fdb1930d5d880ba71c26049004762ea4e49856b2e43e50ebb9b4b49640098f";

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn a_generated_ml_dsa_key_is_in_varnirs_own_encoding() {
    let pair = generate_key(None).expect("generate");

    // The default, and it is ml-dsa-65 rather than the Falcon the TypeScript
    // and Kotlin SDKs default to - a Falcon key would be one this client then
    // refuses to sign with.
    assert_eq!(key_type_of(&pair.private_key), ML_DSA_65);
    assert_eq!(key_type_of(&pair.public_key), ML_DSA_65);

    // The private string carries BOTH halves, because a post-quantum public
    // key is not cheaply re-derivable from its secret.
    let (_, from_private) = on_wire_public_key(&pair.private_key).unwrap();
    let (_, from_public) = on_wire_public_key(&pair.public_key).unwrap();
    assert_eq!(from_private, from_public);
    assert_eq!(pair.public_key, format!("{ML_DSA_65}:{from_public}"));
}

#[test]
fn a_generated_secp256k1_key_is_plain_hex() {
    let pair = generate_key(Some(SECP256K1)).expect("generate");

    assert_eq!(key_type_of(&pair.private_key), SECP256K1);
    assert!(pair.private_key.starts_with("0x"), "{}", pair.private_key);
    // Compressed: 33 bytes, which is what the ledger stores and what the
    // identity hash is taken over.
    assert_eq!(pair.public_key.len(), 68, "{}", pair.public_key);
}

/// The whole point of a key: it can sign for the identity it names.
#[test]
fn a_generated_key_signs_for_the_identity_it_derives() {
    for key_type in [ML_DSA_65, SECP256K1] {
        let pair = generate_key(Some(key_type)).expect("generate");
        let identity = compute_identity(&pair.public_key).expect("identity");
        assert_eq!(identity.len(), 64, "an identity is 32 bytes of hex");

        let signature = sign_payload("{\"$tx\":1}", &pair.private_key).expect("sign");
        assert!(
            verify_payload("{\"$tx\":1}", &signature, &pair.public_key),
            "{key_type} did not verify its own signature"
        );
        assert!(
            !verify_payload("{\"$tx\":2}", &signature, &pair.public_key),
            "{key_type} verified a signature over different bytes"
        );
    }
}

#[test]
fn two_generated_keys_are_different_keys() {
    let (first, second) = (generate_key(None).unwrap(), generate_key(None).unwrap());
    assert_ne!(first.public_key, second.public_key);
}

/// Refused BY NAME, not quietly substituted: handing back a different
/// algorithm than the one asked for is how two systems end up disagreeing
/// about which identity a key owns.
#[test]
fn falcon_is_refused_and_names_the_alternative() {
    for message in [
        generate_key(Some("falcon-512")).unwrap_err().message,
        derive_key_pair_from_phrase(PHRASE, Some("falcon-512")).unwrap_err().message,
    ] {
        assert!(message.contains("falcon-512"), "{message}");
        assert!(message.contains("ml-dsa-65"), "{message}");
    }
}

#[test]
fn an_unknown_key_type_is_refused_rather_than_defaulted() {
    let error = generate_key(Some("ed25519")).unwrap_err();
    assert!(error.message.contains("ed25519"), "{}", error.message);
}

/// The gate: the phrase resolves to the `activeledger-seed-v1` seed the
/// TypeScript client produces, and therefore to that seed's key.
#[test]
fn a_phrase_derives_the_key_the_shared_scheme_pins() {
    let expected = MlDsaKeyPair::from_seed(&bytes(SEED)).expect("from_seed");
    let pair = derive_key_pair_from_phrase(PHRASE, None).expect("derive");

    assert_eq!(pair.public_key, format!("{}:{}", ML_DSA_65, expected.public_key()));
}

/// The retired Varnir browser-wallet scheme gives a DIFFERENT identity from
/// the same twelve words, with nothing raised either way. This port must
/// never produce that one.
#[test]
fn a_phrase_does_not_reproduce_the_legacy_varnir_identity() {
    let legacy = MlDsaKeyPair::from_seed(&bytes(LEGACY_SEED)).expect("from_seed");
    let pair = derive_key_pair_from_phrase(PHRASE, None).expect("derive");

    assert_ne!(pair.public_key, format!("{}:{}", ML_DSA_65, legacy.public_key()));
}

/// Keygen from a seed is deterministic, which is what makes recovery work at
/// all - and it is the thing to assert, rather than signature bytes.
#[test]
fn recovery_is_deterministic() {
    let first = derive_key_pair_from_phrase(PHRASE, None).unwrap();
    let second = derive_key_pair_from_phrase(PHRASE, None).unwrap();

    assert_eq!(first.private_key, second.private_key);
    assert_eq!(
        compute_identity(&first.public_key).unwrap(),
        compute_identity(&second.public_key).unwrap()
    );
}

/// Upstream validates the wordlist AND the checksum. A mistyped phrase that
/// is not checked does not fail - it derives a perfectly valid key for an
/// identity nobody owns.
#[test]
fn a_phrase_that_fails_its_checksum_is_refused() {
    let typo =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
    assert!(derive_key_pair_from_phrase(typo, None).is_err());
    assert!(derive_key_pair_from_phrase("not twelve words", None).is_err());
}

/// secp256k1 recovery, gated on the value upstream's own Go SDK and the
/// TypeScript reference both produce - not on this crate agreeing with
/// itself. It was refused here until `@varnir/signing` dropped the extra
/// BIP-32 child step at `m/44'/1'/0'/0/0` that made Varnir's answer differ
/// from every other SDK's.
///
/// Note the second step is NOT `activeledger-seed-v1`: for this curve
/// upstream takes the BIP-32 master scalar,
/// `HMAC-SHA512("Bitcoin seed", bip39_seed)[..32]`.
#[test]
fn a_secp256k1_phrase_derives_the_key_every_sdk_pins() {
    let pair = derive_key_pair_from_phrase(PHRASE, Some(SECP256K1)).expect("derive");

    assert_eq!(pair.private_key, SECP_PRIVATE);
    // Compressed, as generate_key mints and as the ledger stores. The
    // uncompressed point is the same key and a different identity.
    assert_eq!(pair.public_key, SECP_PUBLIC);
    assert_eq!(compute_identity(&pair.public_key).unwrap(), SECP_IDENTITY);

    // And it is a usable key, not just the right hex.
    let signature = sign_payload("a message", &pair.private_key).expect("sign");
    assert!(verify_payload("a message", &signature, &pair.public_key));
}

/// A mistyped phrase reaches the checksum on the secp256k1 path too, which
/// gets there by a different construction.
#[test]
fn a_secp256k1_phrase_that_fails_its_checksum_is_refused() {
    let typo =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
    assert!(derive_key_pair_from_phrase(typo, Some(SECP256K1)).is_err());
}
