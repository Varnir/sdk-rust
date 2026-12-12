//! Bitcoin conformance. `tests/vectors/bitcoin.json` is generated FROM
//! `@varnir/btc-core` and the network registry (`generate-bitcoin.ts`). A
//! failure means this port accepts or refuses an address btc-core does not.

use serde_json::Value;
use varnir_sdk::{
    decode_btc_address, is_valid_btc_address, network_family, normalise_btc_address, ErrorCode,
};

fn vectors() -> Value {
    let raw = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/bitcoin.json"))
        .expect("bitcoin vectors missing - run ./copy-vectors.sh");
    serde_json::from_str(&raw).expect("bitcoin vectors unreadable")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn addresses_match_btc_core() {
    let v = vectors();
    let cases = v["addresses"].as_array().unwrap();
    assert!(cases.len() >= 20, "only {} address vectors", cases.len());
    for c in cases {
        let (network, input) = (c["network"].as_str().unwrap(), c["input"].as_str().unwrap());
        let got = decode_btc_address(network, input);
        if c["ok"].as_bool().unwrap() {
            let d = got.unwrap_or_else(|e| panic!("{network} {input:?}: {e:?}"));
            assert_eq!(d.address, c["normalised"].as_str().unwrap(), "{network} {input:?}");
            assert_eq!(d.kind, c["type"].as_str().unwrap(), "{network} {input:?}");
            assert_eq!(hex(&d.hash), c["hash"].as_str().unwrap(), "{network} {input:?}");
            assert_eq!(
                normalise_btc_address(network, input).unwrap(),
                c["normalised"].as_str().unwrap()
            );
            assert!(is_valid_btc_address(network, input));
        } else {
            let e = got.expect_err(&format!("{network} {input:?} should be refused"));
            assert_eq!(e.code, ErrorCode::Validation, "{network} {input:?}");
            assert!(!is_valid_btc_address(network, input));
        }
    }
}

#[test]
fn families_match_the_registry() {
    let v = vectors();
    let families = v["families"].as_array().unwrap();
    assert!(families.iter().any(|f| f["family"] == "bitcoin"));
    for f in families {
        let want = f["family"].as_str().unwrap();
        assert_eq!(network_family(f["canonical"].as_str().unwrap()).as_deref(), Some(want));
        assert_eq!(network_family(f["ledger"].as_str().unwrap()).as_deref(), Some(want));
    }
    assert_eq!(network_family("btc-testnet4").as_deref(), Some("bitcoin"));
    assert_eq!(network_family("nope"), None);
}
