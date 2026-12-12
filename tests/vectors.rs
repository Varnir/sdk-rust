//! The shared golden vectors, generated FROM the TypeScript client and copied
//! in at test time from `tests/vectors/core.json`.
//!
//! A port that agrees with itself proves nothing. These bytes are the only
//! thing that makes this a port rather than a second implementation with the
//! same intentions - and they caught five silent divergences during the
//! Python port, a bug two agreeing ports shared during the .NET one, and a
//! disagreement between the Go and PHP ports written hours apart.

use serde_json::Value;
use varnir_sdk::{
    amounts, compute_identity, keys, networks, on_wire_public_key, transactions,
};

const IDENTITY: &str = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256";
const EXPIRE: i64 = 1_800_000_000_000;

fn vectors() -> Value {
    // Missing is a hard failure: a conformance suite that silently checks
    // zero cases is worse than none.
    let raw = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/core.json"))
        .expect("golden vectors missing - run ./copy-vectors.sh");
    let parsed: Value = serde_json::from_str(&raw).expect("golden vectors unreadable");
    assert!(
        !parsed["toRawAmount"].as_array().expect("toRawAmount").is_empty(),
        "vectors loaded but empty"
    );
    parsed
}

#[test]
fn amounts_match_the_reference() {
    let v = vectors();
    for case in v["toRawAmount"].as_array().unwrap() {
        let amount = case["amount"].as_str().unwrap();
        let decimals = case["decimals"].as_u64().unwrap() as u32;
        let expected = case["expected"].as_str().unwrap_or("");
        if expected.is_empty() {
            continue;
        }
        assert_eq!(
            amounts::to_raw(amount, decimals).unwrap(),
            expected,
            "to_raw({amount:?}, {decimals})"
        );
    }
    for case in v["fromRawAmount"].as_array().unwrap() {
        let raw = case["raw"].as_str().unwrap();
        let decimals = case["decimals"].as_u64().unwrap() as u32;
        assert_eq!(
            amounts::from_raw(raw, decimals).unwrap(),
            case["expected"].as_str().unwrap(),
            "from_raw({raw:?}, {decimals})"
        );
    }
}

#[test]
fn chains_match_the_reference() {
    let v = vectors();
    for case in v["chains"].as_array().unwrap() {
        let alias = case["alias"].as_str().unwrap();
        let chain = networks::chain_config(alias).unwrap_or_else(|| panic!("chain {alias}"));
        assert_eq!(chain.ledger_code, case["ledgerCode"].as_str().unwrap());
        assert_eq!(chain.native_decimals as u64, case["nativeDecimals"].as_u64().unwrap());
        assert_eq!(chain.native_symbol, case["nativeSymbol"].as_str().unwrap());
        assert_eq!(
            chain.native_send_gas_reserve,
            case["nativeSendGasReserve"].as_str().unwrap()
        );
    }
    for case in v["toLedgerCode"].as_array().unwrap() {
        assert_eq!(
            networks::to_ledger_code(case["input"].as_str().unwrap()),
            case["expected"].as_str().unwrap()
        );
    }
}

#[test]
fn identity_matches_the_reference() {
    let v = vectors();
    for case in v["keyTypeAndIdentity"].as_array().unwrap() {
        let public = case["publicKey"].as_str().unwrap();
        let (_, on_wire) = on_wire_public_key(public).unwrap();
        assert_eq!(on_wire, case["onWire"].as_str().unwrap());
        assert_eq!(compute_identity(public).unwrap(), case["identity"].as_str().unwrap());
    }
}

/// The test this crate exists to pass.
///
/// The signature is over the exact bytes, so "close enough" is a payment the
/// ledger refuses with a message about signatures rather than about field
/// order.
#[test]
fn tx_shapes_are_byte_identical_to_the_reference() {
    let v = vectors();
    let mut want = std::collections::HashMap::new();
    for shape in v["txShapes"].as_array().unwrap() {
        want.insert(
            shape["name"].as_str().unwrap().to_string(),
            shape["canonical"].as_str().unwrap().to_string(),
        );
    }

    let built = vec![
        (
            "onboard",
            transactions::canonical_string(&transactions::onboard(
                "0xabc", keys::SECP256K1, "onboardcontract", "varnir", EXPIRE,
            ))
            .unwrap(),
        ),
        (
            "send-with-to",
            transactions::canonical_string(&transactions::send(
                IDENTITY, "TRX-NILE", "#native", "1000000", Some("TSC9KBw"), None, false,
                "transfercontract", "varnir", EXPIRE,
            ))
            .unwrap(),
        ),
        (
            "send-without-to",
            transactions::canonical_string(&transactions::send(
                IDENTITY, "TRX-NILE", "#native", "1000000", None, None, false,
                "transfercontract", "varnir", EXPIRE,
            ))
            .unwrap(),
        ),
        (
            "transfer-on-ledger",
            transactions::canonical_string(&transactions::transfer_on_ledger(
                IDENTITY, "deadbeef", "TRX-NILE", "#native", "1000000", None, None, None, false,
                "transfercontract", "varnir", EXPIRE,
            ))
            .unwrap(),
        ),
        (
            "transfer-on-ledger-with-wallet",
            transactions::canonical_string(&transactions::transfer_on_ledger(
                IDENTITY, "deadbeef", "TRX-NILE", "#native", "1000000",
                Some("W"), Some("0xresolvable"), None, false,
                "transfercontract", "varnir", EXPIRE,
            ))
            .unwrap(),
        ),
        (
            "key-change",
            transactions::canonical_string(&transactions::add_key(
                IDENTITY, "0xabc", keys::SECP256K1, "keyscontract", "varnir", EXPIRE,
            ))
            .unwrap(),
        ),
    ];

    for (name, got) in &built {
        let expected = want.get(*name).unwrap_or_else(|| panic!("no vector named {name}"));
        assert_eq!(got, expected, "{name} is NOT byte-identical to the reference");
    }
    assert_eq!(
        built.len(),
        want.len(),
        "the shapes and the vectors have diverged - one has grown a shape the other has not"
    );
}

/// An omitted optional field must be ABSENT, not empty. `{"to":""}` and no
/// `to` at all are different signed messages, and the difference is invisible
/// until two peers disagree about what the same payment is.
#[test]
fn an_omitted_field_is_absent_not_empty() {
    let with = transactions::canonical_string(&transactions::send(
        IDENTITY, "TRX-NILE", "#native", "1000000", Some("TSC9KBw"), None, false,
        "transfercontract", "varnir", EXPIRE,
    ))
    .unwrap();
    let without = transactions::canonical_string(&transactions::send(
        IDENTITY, "TRX-NILE", "#native", "1000000", None, None, false,
        "transfercontract", "varnir", EXPIRE,
    ))
    .unwrap();

    assert_ne!(with, without);
    assert!(!without.contains("\"to\""), "the omitted form still carries a `to` key");
}

/// `$expire` must be LAST - the reference appends it onto a built object.
#[test]
fn expire_is_last() {
    let got = transactions::canonical_string(&transactions::onboard(
        "0xabc", keys::SECP256K1, "onboardcontract", "varnir", EXPIRE,
    ))
    .unwrap();
    assert!(got.ends_with(r#""$expire":1800000000000}"#), "$expire is not final:\n{got}");
}

/// `onboard` and key-change omit `$entry` ENTIRELY - absent, not empty.
#[test]
fn onboard_and_key_change_omit_entry() {
    for got in [
        transactions::canonical_string(&transactions::onboard(
            "0xabc", keys::SECP256K1, "onboardcontract", "varnir", EXPIRE,
        ))
        .unwrap(),
        transactions::canonical_string(&transactions::add_key(
            IDENTITY, "0xabc", keys::SECP256K1, "keyscontract", "varnir", EXPIRE,
        ))
        .unwrap(),
    ] {
        assert!(!got.contains("\"$entry\""), "must omit $entry:\n{got}");
    }
}

/// The leading-dot decimal. The PHP port rejected this and Go accepted it -
/// a divergence between two of our own ports that only the vectors caught,
/// because every hand-written example happens to carry a leading digit.
#[test]
fn a_leading_dot_decimal_is_accepted() {
    assert_eq!(amounts::to_raw(".5", 6).unwrap(), "500000");
}

#[test]
fn excess_precision_is_refused_rather_than_truncated() {
    let err = amounts::to_raw("0.1", 0).unwrap_err();
    assert!(err.message.contains("more precision"), "{}", err.message);
}

/// `parse_repeat_refusal` and `classify_rejection`'s REPEAT_PAYMENT bucket,
/// pinned against `core.json`'s `repeatRefusals` vectors - generated from
/// the TypeScript reference's own `parseRepeatRefusal`/
/// `REPEAT_PAYMENT_PATTERN`.
#[test]
fn repeat_refusals_parse_like_typescript() {
    let v = vectors();
    let cases = v["repeatRefusals"].as_array().expect("repeatRefusals");
    assert!(!cases.is_empty(), "no repeatRefusals in the golden vectors");

    for case in cases {
        let message = case["message"].as_str().unwrap();
        let got = varnir_sdk::parse_repeat_refusal(message);
        match case["prior"].as_object() {
            None => assert!(got.is_none(), "{message}: expected no match"),
            Some(prior) => {
                let want_umid = prior["priorUmid"].as_str().unwrap();
                let want_at = prior["priorAt"].as_str().unwrap();
                let (umid, at) = got.unwrap_or_else(|| panic!("{message}: expected a match"));
                assert_eq!(umid, want_umid, "{message}");
                assert_eq!(at, want_at, "{message}");

                let error = varnir_sdk::VarnirError::from_rejection(message);
                assert_eq!(error.code, varnir_sdk::ErrorCode::RepeatPayment, "{message}");
                assert_eq!(error.prior_umid.as_deref(), Some(want_umid), "{message}");
                assert_eq!(error.prior_at.as_deref(), Some(want_at), "{message}");
            }
        }
    }
}

/// The chain table is the embedded network registry: src/networks.json is the
/// file generate.ts wrote from @varnir/network-codes, byte for byte, and the
/// table holds exactly what it says - and what the old hand table said.
#[test]
fn chain_table_is_networks_json() {
    let generated = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/networks.json"
    ))
    .expect("tests/vectors/networks.json missing - run ./copy-vectors.sh");
    assert_eq!(
        networks::NETWORKS_JSON, generated,
        "embedded networks.json drifted - run ./copy-vectors.sh"
    );
    let want = networks::chains_from_registry(&generated).unwrap();
    assert_eq!(networks::chains(), want.as_slice());
    let chain = |alias, ledger_code, native_decimals, native_symbol, pool_symbol, reserve| networks::Chain {
        alias,
        ledger_code,
        native_decimals,
        native_symbol,
        pool_symbol,
        native_send_gas_reserve: reserve,
    };
    // The hand table this replaced, verbatim.
    let old = [
        chain("sep", "SEP", 18, "ETH", "eth", "100000000000000"),
        chain("niles", "TRX-NILE", 6, "TRX", "trx", "1100000"),
        chain("tbnb", "tBNB", 18, "BNB", "eth", "500000000000000"),
        // Gate G5 (2026-09-29): the first Phase C pool; its ledger code is its own code.
        chain("base-sepolia", "base-sepolia", 18, "ETH", "eth", "720000000000000"),
        chain("arb-sepolia", "arb-sepolia", 18, "ETH", "eth", "1800000000000000"),
        chain("polygon-amoy", "polygon-amoy", 18, "POL", "eth", "24000000000000000"),
        // Bitcoin Signet. Testnet4 is on hold (disabled) since 2026-10-02, so it is not a chain.
        chain("btc-signet", "btc-signet", 8, "BTC", "btc", "0"),
    ];
    assert_eq!(networks::chains(), &old[..]);
}

/// generate.ts lists enabled TESTNET entries with a pool; the port must too.
#[test]
fn an_enabled_production_entry_is_not_a_chain() {
    let mut doc: Value = serde_json::from_str(networks::NETWORKS_JSON).unwrap();
    for n in doc["networks"].as_array_mut().unwrap() {
        if n["canonical"] == "eth" {
            n["enabled"] = Value::Bool(true);
        }
    }
    let chains = networks::chains_from_registry(&doc.to_string()).unwrap();
    assert!(chains.iter().all(|c| c.alias != "eth"));
}
