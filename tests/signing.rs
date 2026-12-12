use activeledger::keys::KeyPair;
use activeledger::Secp256k1KeyPair;
use varnir_sdk::{keys, sign_payload, verify_payload};

#[test]
fn secp256k1_round_trips() {
    let pair = Secp256k1KeyPair::generate();
    let private = pair.private_key().expect("private key");
    let public = pair.public_key();

    let message = r#"{"onboard":"probe","nonce":7}"#;
    let sig = sign_payload(message, &private).expect("sign");

    assert!(verify_payload(message, &sig, &public), "a signature this SDK produced does not verify");
    assert!(
        !verify_payload(r#"{"onboard":"probe","nonce":8}"#, &sig, &public),
        "a tampered payload verified"
    );
}

#[test]
fn ml_dsa_round_trips() {
    let pair = KeyPair::generate().expect("generate");
    let secret = pair.private_key().expect("private key");
    // Varnir's tagged encoding: "<type>:<b64 sk>:<b64 pk>".
    let private = format!("{}:{}:{}", keys::ML_DSA_65, secret, pair.public_key());
    let public = format!("{}:{}", keys::ML_DSA_65, pair.public_key());

    let message = r#"{"transfer":"probe","nonce":11}"#;
    let sig = sign_payload(message, &private).expect("sign");

    assert!(verify_payload(message, &sig, &public));
    assert!(!verify_payload(r#"{"transfer":"probe","nonce":12}"#, &sig, &public));
}

/// The constraint this port ships with.
///
/// Varnir onboards with Falcon-512 by default and Activeledger's Rust SDK
/// cannot sign with it. Refusing at the call with a message naming the way
/// forward is the whole mitigation - the alternative is a signature the
/// ledger rejects, which says nothing about which of several causes applied.
#[test]
fn falcon_is_refused_with_an_explanation() {
    let falcon_private = format!("{}:c2VjcmV0:cHVibGlj", keys::FALCON_512);

    let err = sign_payload("{}", &falcon_private).expect_err("signing with falcon-512 succeeded");
    for needle in ["falcon-512", "ml-dsa-65", "OWNER"] {
        assert!(
            err.message.contains(needle),
            "the refusal does not mention {needle}, so it does not tell the caller what to do:\n{}",
            err.message
        );
    }

    assert!(
        !verify_payload("{}", "AAAA", &format!("{}:cHVibGlj", keys::FALCON_512)),
        "verification with a falcon-512 key returned true"
    );
}

/// A derived key must be accepted UNCHANGED by the rest of the SDK - a
/// correct key in a shape sign_payload rejects would be useless.
#[test]
fn tagged_encoding_is_accepted_unchanged() {
    let pair = KeyPair::generate().expect("generate");
    let public = format!("{}:{}", keys::ML_DSA_65, pair.public_key());

    assert_eq!(keys::key_type_of(&public), keys::ML_DSA_65);

    let (_, on_wire) = keys::on_wire_public_key(&public).expect("on wire");
    assert!(!on_wire.contains(':'), "the on-wire public key is still tagged");
    assert_eq!(keys::compute_identity(&public).expect("identity").len(), 64);
}

/// A malformed signature must be `false`, never a panic on the auth path.
#[test]
fn a_malformed_signature_is_false_not_a_panic() {
    let pair = Secp256k1KeyPair::generate();
    let public = pair.public_key();

    assert!(!verify_payload("{}", "not-base64-!!", &public));
    assert!(!verify_payload("{}", "", &public));
}

/// Base64 here is hand-rolled (sixteen lines, no dependency). Round-tripping
/// a real signature through the SDK's own sign+verify is what proves the
/// encoder and decoder agree - a padding bug would show up as an auth failure
/// rather than an obvious one.
#[test]
fn base64_round_trips_at_every_padding_length() {
    let pair = Secp256k1KeyPair::generate();
    let private = pair.private_key().expect("private key");
    let public = pair.public_key();

    // DER signatures vary in length, so signing several messages exercises
    // all three padding cases without constructing them by hand.
    for nonce in 0..12 {
        let message = format!(r#"{{"padding":{nonce}}}"#);
        let sig = sign_payload(&message, &private).expect("sign");
        assert!(verify_payload(&message, &sig, &public), "round trip failed at nonce {nonce}");
    }
}
