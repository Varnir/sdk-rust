//! Cross-language conformance for paying a hub ledger invoice from a balance.
//!
//! `tests/vectors/pay-invoice.json` is generated FROM `@varnir/chain-client`
//! (the TypeScript SDK's `src/invoices.ts`, `ledger-invoices.ts`) by
//! `generate-pay-invoice.ts` and copied in by
//! `copy-vectors.sh`. The `json` strings are the exact bytes a signature covers,
//! key order included.

use serde_json::Value;
use varnir_sdk::transactions::canonical_string;
use varnir_sdk::{pay_invoice_doc_problem, pay_invoice_funds_problem, pay_invoice_tx};

fn vectors() -> Value {
    // Missing is a hard failure: a conformance suite that silently checks zero cases is worse than none.
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/pay-invoice.json"))
        .expect("golden vectors missing - run ./copy-vectors.sh");
    serde_json::from_str(&text).expect("pay-invoice.json is JSON")
}

fn group(name: &str) -> Vec<Value> {
    vectors()[name].as_array().unwrap_or_else(|| panic!("no group {name}")).clone()
}

fn text(case: &Value, key: &str) -> String {
    case[key].as_str().unwrap_or_else(|| panic!("case has no string {key}: {case}")).to_string()
}

#[test]
fn every_vector_case_is_driven() {
    // Exact guards: a regenerated file with fewer or more cases fails here.
    assert_eq!(group("builds").len(), 3);
    assert_eq!(group("checks").len(), 41);
}

#[test]
fn pay_tx_is_the_exact_signed_bytes() {
    for case in group("builds") {
        let i = &case["input"];
        let tx = pay_invoice_tx(
            &text(i, "contract"),
            &text(i, "payer"),
            &text(i, "invoice"),
            &text(i, "wallet"),
            &text(i, "creator"),
            &text(i, "network"),
            &text(i, "token"),
            &text(i, "amount"),
            &text(i, "namespace"),
            case["expireAt"].as_i64().unwrap(),
        );
        // The key order IS the signed bytes.
        assert_eq!(canonical_string(&tx).unwrap(), text(&case, "json"), "{}", case["name"]);
    }
}

#[test]
fn pay_refusals_and_fields() {
    for case in group("checks") {
        let invoice_id = text(&case, "invoiceId");
        let (refusal, fields) = match pay_invoice_doc_problem(&invoice_id, &text(&case, "payer"), &case["invoice"], case["now"].as_i64().unwrap()) {
            Err(refusal) => (Some(refusal), Value::Null),
            Ok(fields) => {
                let shown = serde_json::json!({
                    "wallet": fields.wallet, "creator": fields.creator, "network": fields.network,
                    "token": fields.token, "amount": fields.amount,
                });
                (pay_invoice_funds_problem(&invoice_id, &fields, &case["wallet"], &case["payerDoc"]), shown)
            }
        };
        let got = refusal.map(|r| serde_json::json!({"code": r.code.as_str(), "message": r.message}));
        assert_eq!(got.unwrap_or(Value::Null), case["expected"], "{}", case["name"]);
        assert_eq!(fields, case["expectedFields"], "{}", case["name"]);
    }
}

// -- pay-invoice-tenancy.json: paying a tenancy invoice, or paying as a tenancy member ------------

use varnir_sdk::{
    build_member_pay_invoice, invoice_creator_shard, invoice_unpriceable, pay_invoice_approval_problem,
    pay_invoice_doc_problem_tenancy, pay_invoice_funds_problem_with_fee, pay_invoice_member_here_problem,
    pay_invoice_payer_tenancy, pay_invoice_tx_for_tenancy, Leg, MemberPayInvoice, PayInvoiceFields, PayInvoiceKey,
    PayInvoiceKind, PayInvoiceRefusal, PayerTenancy,
};

fn tenancy_group(name: &str) -> Vec<Value> {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/pay-invoice-tenancy.json"))
        .expect("golden vectors missing - run ./copy-vectors.sh");
    let file: Value = serde_json::from_str(&text).expect("pay-invoice-tenancy.json is JSON");
    file[name].as_array().unwrap_or_else(|| panic!("no group {name}")).clone()
}

fn refusal_json(refusal: Option<PayInvoiceRefusal>) -> Value {
    refusal.map(|r| serde_json::json!({"code": r.code.as_str(), "message": r.message})).unwrap_or(Value::Null)
}

#[test]
fn every_tenancy_vector_case_is_driven() {
    // Exact guards: a regenerated file with fewer or more cases fails here.
    let counts: Vec<usize> = ["builds", "docChecks", "funds", "payerTenancy", "memberHere", "approvals", "creatorShard", "unpriceable"]
        .iter()
        .map(|g| tenancy_group(g).len())
        .collect();
    assert_eq!(counts, vec![5, 9, 4, 20, 5, 18, 8, 12]);
}

#[test]
fn tenancy_builds_are_the_exact_signed_bytes() {
    for case in tenancy_group("builds") {
        let i = &case["input"];
        let expire = case["expireAt"].as_i64().unwrap();
        let invoice_tenant = i["invoiceTenant"].as_str();
        let (tx, extra) = if i["tenantId"].is_null() {
            let tx = pay_invoice_tx_for_tenancy(
                &text(i, "contract"), &text(i, "payer"), &text(i, "invoice"), &text(i, "wallet"), &text(i, "creator"),
                &text(i, "network"), &text(i, "token"), &text(i, "amount"), &text(i, "namespace"), expire, invoice_tenant,
            );
            (tx, None)
        } else {
            let tenant_id = text(i, "tenantId");
            let parent = i.get("parent").filter(|p| !p.is_null());
            let built = build_member_pay_invoice(&MemberPayInvoice {
                contract: &text(i, "contract"), namespace: &text(i, "namespace"), payer: &text(i, "payer"),
                invoice: &text(i, "invoice"), wallet: &text(i, "wallet"), creator: &text(i, "creator"),
                network: &text(i, "network"), token: &text(i, "token"), amount: &text(i, "amount"), invoice_tenant,
                tenant_id: &tenant_id, master: &i["master"], parent, payer_state: &i["payerState"],
                expire, now: case["now"].as_i64().unwrap(),
            })
            .unwrap_or_else(|e| panic!("{}: {}", case["name"], e.message));
            (built.tx, Some((built.quote.fee, built.shard_id, built.entry_label)))
        };
        assert_eq!(canonical_string(&tx).unwrap(), text(&case, "json"), "{}", case["name"]);
        if let Some((fee, shard, label)) = extra {
            assert_eq!(fee, text(&case, "payerFee"), "{}", case["name"]);
            assert_eq!(shard, text(&case, "payerShard"), "{}", case["name"]);
            assert_eq!(label, text(&case, "entryLabel"), "{}", case["name"]);
        }
    }
}

#[test]
fn tenancy_doc_checks() {
    for case in tenancy_group("docChecks") {
        let result = pay_invoice_doc_problem_tenancy(&text(&case, "invoiceId"), &text(&case, "payer"), &case["invoice"], case["now"].as_i64().unwrap());
        let (refusal, fields) = match result {
            Err(refusal) => (Some(refusal), Value::Null),
            Ok(f) => {
                let kind = match f.kind {
                    PayInvoiceKind::Hub => "hub",
                    PayInvoiceKind::Tenancy => "tenancy",
                    PayInvoiceKind::Malformed => "malformed",
                };
                (None, serde_json::json!({
                    "wallet": f.wallet, "creator": f.creator, "network": f.network, "token": f.token, "amount": f.amount,
                    "kind": kind, "tenantId": f.tenant_id, "fees": f.fees,
                }))
            }
        };
        assert_eq!(refusal_json(refusal), case["expected"], "{}", case["name"]);
        assert_eq!(fields, case["expectedFields"], "{}", case["name"]);
    }
}

#[test]
fn tenancy_funds_checks() {
    for case in tenancy_group("funds") {
        let f = &case["fields"];
        let fields = PayInvoiceFields {
            wallet: String::new(), creator: String::new(), network: text(f, "network"), token: text(f, "token"),
            amount: text(f, "amount"), key: f["key"].clone(), kind: PayInvoiceKind::Hub, tenant_id: None, fees: None,
        };
        let got = pay_invoice_funds_problem_with_fee(&text(&case, "invoiceId"), &fields, &case["wallet"], &case["payerDoc"], &text(&case, "payerFee"));
        assert_eq!(refusal_json(got), case["expected"], "{}", case["name"]);
    }
}

#[test]
fn payer_tenancy_rules() {
    for case in tenancy_group("payerTenancy") {
        let named = case["named"].as_str();
        let at = case["at"].as_i64().unwrap();
        // A case without `recordMaster` asks for no master; with it (even null) the master was read.
        let record = case.get("recordMaster").map(|m| if m.is_null() { None } else { Some(m) });
        let got = pay_invoice_payer_tenancy(&case["invoice"], &text(&case, "payer"), &case["payerDoc"], at, named, record);
        let want = &case["expected"];
        let shown = match got {
            PayerTenancy::Tag { tenant_id, named } => serde_json::json!({"tenantId": tenant_id, "named": named}),
            PayerTenancy::Lookup(id) => serde_json::json!({"lookup": id}),
            PayerTenancy::Refused(r) => serde_json::json!({"error": {"code": r.code.as_str(), "message": r.message}}),
        };
        assert_eq!(&shown, want, "{}", case["name"]);
    }
}

#[test]
fn member_here_refusals() {
    for case in tenancy_group("memberHere") {
        let got = pay_invoice_member_here_problem(&case["payerDoc"], case["at"].as_i64().unwrap());
        assert_eq!(refusal_json(got), case["expected"], "{}", case["name"]);
    }
}

#[test]
fn approval_refusals() {
    for case in tenancy_group("approvals") {
        let key = (!case["key"].is_null()).then(|| PayInvoiceKey {
            stake: case["key"]["stake"].as_i64().unwrap(),
            hash: text(&case["key"], "hash"),
            policy: Some(case["key"]["policy"].clone()).filter(|p| !p.is_null()),
        });
        let g = &case["give"];
        let give = Leg { network: text(g, "network"), token: text(g, "token"), amount: text(g, "amount") };
        let got = pay_invoice_approval_problem(
            &case["payerDoc"], key.as_ref(), &give, case["tagged"].as_bool().unwrap(), case["tenancyInvoice"].as_bool().unwrap(),
        );
        assert_eq!(refusal_json(got), case["expected"], "{}", case["name"]);
    }
}

#[test]
fn creator_shard_cases() {
    for case in tenancy_group("creatorShard") {
        let streams = &case["streams"];
        let mut read = |id: &str| streams.get(id).filter(|s| !s.is_null()).cloned();
        let got = invoice_creator_shard(&text(&case, "tenantId"), &text(&case, "creator"), &mut read);
        let shown = match got {
            Ok((id, _)) => serde_json::json!({"id": id}),
            Err(error) => serde_json::json!({"error": error}),
        };
        assert_eq!(shown, case["expected"], "{}", case["name"]);
    }
}

#[test]
fn unpriceable_reasons() {
    for case in tenancy_group("unpriceable") {
        let got = invoice_unpriceable(&case["state"], &text(&case, "tenantId"), case["now"].as_i64().unwrap());
        assert_eq!(got.map(Value::from).unwrap_or(Value::Null), case["expected"], "{}", case["name"]);
    }
}
