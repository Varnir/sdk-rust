//! Cross-language conformance for invoices on the ledger.
//!
//! `tests/vectors/invoices.json` is generated FROM `@varnir/chain-client`
//! (the TypeScript SDK's `src/invoices.ts`) by
//! `generate-invoices.ts` and copied in by
//! `copy-vectors.sh`. Every port checks the same cases; the `json` strings are
//! the exact bytes a signature covers, key order included.

use serde_json::Value;
use varnir_sdk::transactions::canonical_string;
use varnir_sdk::{
    invoice_cancel_tx, invoice_create_tx, invoice_id_of, invoice_index_key, invoice_token,
    next_free_invoice_amount, parse_invoice_amount_taken,
};

fn vectors() -> Value {
    // Missing is a hard failure: a conformance suite that silently checks zero cases is worse than none.
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/invoices.json"
    ))
    .expect("golden vectors missing - run ./copy-vectors.sh");
    serde_json::from_str(&text).expect("invoices.json is JSON")
}

fn group(name: &str) -> Vec<Value> {
    vectors()[name]
        .as_array()
        .unwrap_or_else(|| panic!("no group {name}"))
        .clone()
}

fn text(case: &Value, key: &str) -> String {
    case[key]
        .as_str()
        .unwrap_or_else(|| panic!("case has no string {key}: {case}"))
        .to_string()
}

#[test]
fn every_vector_case_is_driven() {
    // Exact guards: a regenerated file with fewer or more cases fails here.
    let v = vectors();
    let counts: Vec<(String, usize)> = v
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, g)| (k.clone(), g.as_array().unwrap().len()))
        .collect();
    let mut want = vec![
        ("ids".to_string(), 3),
        ("indexKeys".to_string(), 11),
        ("nextFree".to_string(), 16),
        ("creates".to_string(), 3),
        ("cancels".to_string(), 1),
        ("refusals".to_string(), 8),
    ];
    let mut got = counts;
    want.sort();
    got.sort();
    assert_eq!(got, want);
}

#[test]
fn invoice_id() {
    for case in group("ids") {
        assert_eq!(
            invoice_id_of(&text(&case, "umid")),
            text(&case, "expected"),
            "{case}"
        );
    }
}

#[test]
fn index_key() {
    for case in group("indexKeys") {
        let token = case["token"].as_str();
        assert_eq!(
            invoice_index_key(&text(&case, "network"), token, &text(&case, "amount")),
            text(&case, "expected"),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn next_free_amount() {
    for case in group("nextFree") {
        let got = next_free_invoice_amount(
            &case["wallet"],
            &text(&case, "network"),
            case["token"].as_str(),
            &text(&case, "amount"),
            case["now"].as_i64().unwrap(),
        );
        assert_eq!(
            got.as_deref(),
            case["expected"].as_str(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn create_tx_is_the_exact_signed_bytes() {
    for case in group("creates") {
        let i = &case["input"];
        let tx = invoice_create_tx(
            &text(i, "contract"),
            &text(i, "creator"),
            &text(i, "wallet"),
            &text(i, "network"),
            &text(i, "token"),
            &text(i, "amount"),
            i["expires"].as_i64().unwrap(),
            &text(i, "namespace"),
            case["expireAt"].as_i64().unwrap(),
        );
        assert_eq!(
            canonical_string(&tx).unwrap(),
            text(&case, "json"),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn cancel_tx_is_the_exact_signed_bytes() {
    for case in group("cancels") {
        let i = &case["input"];
        let tx = invoice_cancel_tx(
            &text(i, "contract"),
            &text(i, "creator"),
            &text(i, "invoice"),
            &text(i, "wallet"),
            &text(i, "namespace"),
            case["expireAt"].as_i64().unwrap(),
        );
        assert_eq!(
            canonical_string(&tx).unwrap(),
            text(&case, "json"),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn amount_taken_refusal() {
    for case in group("refusals") {
        assert_eq!(
            parse_invoice_amount_taken(&text(&case, "message")).as_deref(),
            case["expected"].as_str(),
            "{}",
            case["message"]
        );
    }
}

#[test]
fn index_key_and_token_use_the_whole_string() {
    assert_eq!(invoice_token(Some("0xAB\n")), "0xAB\n");
}

#[test]
fn amounts_up_to_30_digits_fit_u128_but_the_vectors_need_more() {
    // 30 digits < 2^100, so a created invoice would fit a u128; the helpers still use
    // decimal strings because the vectors carry 2^128 - 1 and the amount after it.
    assert!(10u128.pow(30) < u128::MAX);
    let wallet = serde_json::json!({"openInvoices": {
        "sep:#native:340282366920938463463374607431768211455": {"invoiceId": "x", "expires": 2_000_000_000_000_i64}
    }});
    assert_eq!(
        next_free_invoice_amount(
            &wallet,
            "SEP",
            None,
            "340282366920938463463374607431768211455",
            1
        )
        .as_deref(),
        Some("340282366920938463463374607431768211456")
    );
}

#[test]
fn open_invoices_of_keeps_a_reserved_entry_past_its_expiry() {
    let hold = "d".repeat(64);
    let k = |a: &str| invoice_index_key("TRX-NILE", Some("#native"), a);
    let wallet = serde_json::json!({"openInvoices": {
        k("100"): {"invoiceId": "a", "expires": 2000, "reserved": hold},
        k("101"): {"invoiceId": "b", "expires": 2000},
        k("102"): {"invoiceId": "c", "expires": 5000},
    }});
    let after = varnir_sdk::open_invoices_of(&wallet, 3000);
    let summary: Vec<(&str, Option<&str>)> = after
        .iter()
        .map(|e| (e.invoice_id.as_str(), e.reserved.as_deref()))
        .collect();
    assert_eq!(summary, vec![("a", Some(hold.as_str())), ("c", None)]);
    assert_eq!(varnir_sdk::open_invoices_of(&wallet, 1000).len(), 3);
}
