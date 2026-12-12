//! Cross-language conformance for the tenant deposit fee.
//!
//! `tests/vectors/deposit-fee.json` is generated FROM `@varnir/chain-client`
//! by `generate-deposit-fee.ts` and copied in
//! by `copy-vectors.sh`.

use serde_json::Value;
use varnir_sdk::tenant::{deposit_fee_charged, parse_deposit_fee_rule, quote_deposit_fee};

fn vectors() -> Value {
    // Missing is a hard failure: a conformance suite that silently checks zero cases is worse than none.
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/deposit-fee.json"))
        .expect("golden vectors missing - run ./copy-vectors.sh");
    serde_json::from_str(&text).expect("deposit-fee.json parses")
}

fn s(v: &Value) -> &str {
    v.as_str().expect("a string")
}

#[test]
fn every_vector_case_is_driven() {
    let v = vectors();
    assert_eq!(v["quotes"].as_array().unwrap().len(), 33);
    assert_eq!(v["charged"].as_array().unwrap().len(), 43);
    assert_eq!(v["parses"].as_array().unwrap().len(), 32);
}

#[test]
fn quotes() {
    for c in vectors()["quotes"].as_array().unwrap() {
        let got = quote_deposit_fee(&c["rule"], s(&c["assetKey"]), s(&c["amount"]), c["first"].as_bool().unwrap());
        match c["expected"].as_str() {
            Some(want) => assert_eq!(got.as_deref().ok(), Some(want), "{}", c["name"]),
            None => assert!(got.is_err(), "{} should be refused", c["name"]),
        }
    }
}

#[test]
fn charged() {
    for c in vectors()["charged"].as_array().unwrap() {
        let got = deposit_fee_charged(
            &c["wallet"],
            &c["current"],
            &c["ceiling"],
            s(&c["assetKey"]),
            s(&c["amount"]),
        );
        assert_eq!(got.as_deref().ok(), Some(s(&c["expected"])), "{}", c["name"]);
    }
}

#[test]
fn parses() {
    for c in vectors()["parses"].as_array().unwrap() {
        let got = parse_deposit_fee_rule(&c["state"]).unwrap_or(Value::Null);
        assert_eq!(got, c["expected"], "{}", c["name"]);
    }
}
