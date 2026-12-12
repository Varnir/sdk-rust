//! Cross-language conformance for the ledger-invoice follow-ups.
//!
//! `tests/vectors/invoices-followups.json` is generated FROM `@varnir/chain-client`
//! by `generate-invoices-followups.ts` and
//! copied in by `copy-vectors.sh`:
//!
//! - `entryUmids`: the two umids of a signed entry (`sha256` of the `$tx` bytes,
//!   and of the whole entry as sent); the `json` is the entry as sent;
//! - `invoiceTerms`: the fee terms a tenancy invoice snapshots, or the ledger's reason;
//! - `tenancyCreates`: a member-signed tenancy create, key order pinned by `json`;
//! - `depositMinimums`: the deposit-minimum refusal `create_invoice` raises before
//!   anything is read or signed, or none.

use serde_json::Value;
use varnir_sdk::json::parse_ordered;
use varnir_sdk::transactions::canonical_string;
use varnir_sdk::{
    entry_umid_candidates, invoice_create_tx_member_signed, invoice_terms_for, ledger_invoice_minimum_problem,
    InvoiceFeeTerms, InvoiceFees, InvoiceTenantTag,
};

fn vectors() -> Value {
    // Missing is a hard failure: a conformance suite that silently checks zero cases is worse than none.
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/invoices-followups.json"
    ))
    .expect("golden vectors missing - run ./copy-vectors.sh");
    serde_json::from_str(&text).expect("invoices-followups.json is JSON")
}

fn group(name: &str) -> Vec<Value> {
    vectors()[name].as_array().unwrap_or_else(|| panic!("no group {name}")).clone()
}

fn text<'a>(case: &'a Value, key: &str) -> &'a str {
    case[key].as_str().unwrap_or_else(|| panic!("case has no string {key}: {case}"))
}

#[test]
fn every_vector_case_is_driven() {
    // Exact guards: a regenerated file with fewer or more cases fails here.
    let mut got: Vec<(String, usize)> = vectors()
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, g)| (k.clone(), g.as_array().unwrap().len()))
        .collect();
    got.sort();
    let mut want = vec![
        ("entryUmids".to_string(), 2),
        ("invoiceTerms".to_string(), 9),
        ("tenancyCreates".to_string(), 2),
        ("depositMinimums".to_string(), 22),
    ];
    want.sort();
    assert_eq!(got, want);
}

#[test]
fn entry_umids() {
    for case in group("entryUmids") {
        let json = text(&case, "json");
        // This SDK's serialiser reproduces the entry's bytes in the order given (the node hashes them as they arrive).
        let activeledger::canonical::Value::Object(entry) = parse_ordered(json).expect("ordered") else {
            panic!("an entry is an object")
        };
        let entry_text = canonical_string(&entry).expect("serialised");
        assert_eq!(entry_text, json, "{}", case["name"]);
        let Some(activeledger::canonical::Value::Object(tx)) = entry.get("$tx") else { panic!("no $tx") };
        let tx_text = canonical_string(tx).expect("serialised");
        assert!(json.starts_with(&format!("{{\"$tx\":{tx_text},")), "{}", case["name"]);
        let expected: Vec<String> =
            case["expected"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
        assert_eq!(entry_umid_candidates(&tx_text, &entry_text).to_vec(), expected, "{}", case["name"]);
    }
}

fn terms(v: &Value) -> InvoiceFeeTerms {
    InvoiceFeeTerms {
        bps: v["bps"].as_i64().unwrap(),
        min: v["min"].as_str().unwrap().to_string(),
        flat: v["flat"].as_str().unwrap().to_string(),
    }
}

fn fees(v: &Value) -> InvoiceFees {
    InvoiceFees { service: terms(&v["service"]), deposit: (!v["deposit"].is_null()).then(|| terms(&v["deposit"])) }
}

#[test]
fn invoice_terms() {
    for case in group("invoiceTerms") {
        let got = invoice_terms_for(
            &case["master"],
            case["version"].as_i64().unwrap(),
            text(&case, "network"),
            Some(text(&case, "token")),
        );
        match case.get("error") {
            Some(error) => assert_eq!(got, Err(error.as_str().unwrap().to_string()), "{}", case["name"]),
            None => assert_eq!(got, Ok(fees(&case["expected"])), "{}", case["name"]),
        }
    }
}

#[test]
fn tenancy_creates() {
    for case in group("tenancyCreates") {
        let input = &case["input"];
        let tenant = &input["tenant"];
        assert_eq!(tenant["memberSigned"], Value::Bool(true));
        let tag = InvoiceTenantTag {
            id: text(tenant, "id").to_string(),
            version: tenant["version"].as_i64().unwrap(),
            shard_id: text(tenant, "shardId").to_string(),
            fees: fees(&tenant["fees"]),
        };
        let tx = invoice_create_tx_member_signed(
            text(input, "contract"),
            text(input, "creator"),
            text(input, "wallet"),
            text(input, "network"),
            text(input, "token"),
            text(input, "amount"),
            input["expires"].as_i64().unwrap(),
            text(input, "namespace"),
            case["expireAt"].as_i64().unwrap(),
            &tag,
        );
        assert_eq!(canonical_string(&tx).unwrap(), text(&case, "json"), "{}", case["name"]);
    }
}

#[test]
fn deposit_minimums() {
    for case in group("depositMinimums") {
        let got = ledger_invoice_minimum_problem(
            text(&case, "ledgerCode"),
            text(&case, "label"),
            text(&case, "token"),
            text(&case, "symbol"),
            case["decimals"].as_u64().unwrap() as u32,
            text(&case, "amountRaw"),
        );
        assert_eq!(got.as_deref(), case["expected"].as_str(), "{}", case["name"]);
    }
}
