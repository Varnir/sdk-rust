//! Cross-language conformance for M-B: a tenancy member's invoice payment with
//! tag-free tenancy fees on (the held-fee decision for policy members).
//!
//! `tests/vectors/pay-invoice-mb.json` is generated FROM `@varnir/chain-client` by
//! `generate-pay-invoice-mb.ts` and copied in by
//! `copy-vectors.sh` (format: `README-pay-invoice.md`). The `confirms` group needs
//! node reads with the outcomes the vectors name, so it is driven by a unit test
//! (`src/pay_invoice_mb_tests.rs`).

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use varnir_sdk::transactions::Leg;
use varnir_sdk::{
    clear_tag_free_switch_cache, pay_invoice_approval_problem_with, read_tag_free_fees_on_from_nodes, Client,
    ClientOptions, PayInvoiceApprovalOptions, PayInvoiceKey, Request, Response, Transport, VarnirError, Verb,
};

fn vectors() -> Value {
    // Missing is a hard failure: a conformance suite that silently checks zero cases is worse than none.
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/pay-invoice-mb.json"))
        .expect("golden vectors missing - run ./copy-vectors.sh");
    serde_json::from_str(&text).expect("pay-invoice-mb.json is JSON")
}

fn group(name: &str) -> Vec<Value> {
    vectors()[name].as_array().unwrap_or_else(|| panic!("no group {name}")).clone()
}

fn text(case: &Value, key: &str) -> String {
    case[key].as_str().unwrap_or_else(|| panic!("case has no string {key}: {case}")).to_string()
}

#[test]
fn every_vector_case_is_driven() {
    let counts: Vec<usize> = ["approvals", "switchReads", "proposals", "confirms"].iter().map(|g| group(g).len()).collect();
    assert_eq!(counts, vec![15, 17, 8, 14]);
}

#[test]
fn approvals() {
    for case in group("approvals") {
        let key = (!case["key"].is_null()).then(|| PayInvoiceKey {
            stake: case["key"]["stake"].as_i64().unwrap(),
            hash: text(&case["key"], "hash"),
            policy: Some(case["key"]["policy"].clone()).filter(|p| !p.is_null()),
        });
        let g = &case["give"];
        let give = Leg { network: text(g, "network"), token: text(g, "token"), amount: text(g, "amount") };
        let o = PayInvoiceApprovalOptions {
            tagged: case["tagged"].as_bool().unwrap(),
            tenancy_invoice: case["tenancyInvoice"].as_bool().unwrap(),
            // Absent in a case: called without it, which is OFF.
            tag_free_on: case["tagFreeOn"].as_bool().unwrap_or(false),
        };
        let got = pay_invoice_approval_problem_with(&case["payerDoc"], key.as_ref(), &give, o)
            .map(|r| json!({"code": r.code.as_str(), "message": r.message}))
            .unwrap_or(Value::Null);
        assert_eq!(got, case["expected"], "{}", case["name"]);
    }
}

/// The nodes of one `switchReads` case: `replies[<node url>]` is "down" or `{status, body}`.
struct SwitchNodes {
    replies: Value,
    body: Value,
    asked: Mutex<Vec<String>>,
}

impl Transport for SwitchNodes {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        panic!("a switch read only asks the nodes: {}", request.path)
    }

    fn send_to_node(&self, node: &str, request: &Request) -> Result<Response, VarnirError> {
        assert_eq!((request.verb, request.path.as_str()), (Verb::Post, "/a/stream"));
        let body: Value = serde_json::from_str(request.body.as_deref().unwrap()).unwrap();
        assert_eq!(body, self.body);
        self.asked.lock().unwrap().push(format!("{node}/a/stream"));
        let reply = &self.replies[node];
        if !reply.is_object() {
            return Err(VarnirError::unreachable("ECONNREFUSED"));
        }
        Ok(Response { status: reply["status"].as_u64().unwrap() as u16, body: text(reply, "body") })
    }
}

fn nodes_of(case: &Value) -> Vec<String> {
    case["nodes"].as_array().unwrap().iter().map(|n| n.as_str().unwrap().to_string()).collect()
}

#[test]
fn switch_reads() {
    for case in group("switchReads") {
        let nodes = Arc::new(SwitchNodes { replies: case["replies"].clone(), body: case["body"].clone(), asked: Mutex::new(Vec::new()) });
        let transport: Arc<dyn Transport> = nodes.clone();
        // fresh: the cached answer is never used (and no cache is cleared under another test).
        let got = read_tag_free_fees_on_from_nodes(&transport, &nodes_of(&case), &text(&case, "cryptoTransferId"), true);
        assert_eq!(Value::Bool(got), case["expected"], "{}", case["name"]);
        let mut asked = nodes.asked.lock().unwrap().clone();
        asked.sort();
        assert_eq!(json!(asked), case["asked"], "{}", case["name"]);
    }
}

#[test]
fn switch_reads_are_cached_unless_fresh() {
    let on = group("switchReads").into_iter().find(|c| c["name"] == "all-four-on").unwrap();
    // A node list of its own (a fifth node that is down: four of five is still ON), so no other test's
    // read shares this cache entry.
    let mut nodes = nodes_of(&on);
    nodes.push("https://n5.test".into());
    let world = Arc::new(SwitchNodes { replies: on["replies"].clone(), body: on["body"].clone(), asked: Mutex::new(Vec::new()) });
    let transport: Arc<dyn Transport> = world.clone();
    let id = text(&on, "cryptoTransferId");
    assert!(read_tag_free_fees_on_from_nodes(&transport, &nodes, &id, false));
    assert!(read_tag_free_fees_on_from_nodes(&transport, &nodes, &id, false));
    assert_eq!(world.asked.lock().unwrap().len(), 5, "the second read is the cached answer");
    assert!(read_tag_free_fees_on_from_nodes(&transport, &nodes, &id, true));
    assert_eq!(world.asked.lock().unwrap().len(), 10, "fresh asks the nodes again");
    clear_tag_free_switch_cache();
    assert!(read_tag_free_fees_on_from_nodes(&transport, &nodes, &id, false));
    assert_eq!(world.asked.lock().unwrap().len(), 15, "a cleared cache asks the nodes again");
}

/// A gateway that serves one proposal document.
struct OneProposal {
    id: String,
    doc: Value,
}

impl Transport for OneProposal {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        if request.path == format!("/console/stream/{}", self.id) {
            return Ok(Response { status: 200, body: self.doc.to_string() });
        }
        Ok(Response { status: 404, body: "{}".into() })
    }
}

#[test]
fn proposals() {
    for case in group("proposals") {
        let mut options = ClientOptions::new("ee".repeat(32), "0x".to_string() + &"4c".repeat(32));
        options.gateways = vec!["https://gateway.test".into()];
        options.transport = Some(Box::new(OneProposal { id: text(&case, "id"), doc: case["doc"].clone() }));
        let client = Client::new(options).unwrap();
        let p = client.get_transfer_proposal(&text(&case, "id")).unwrap().expect("a proposal");
        let recipient = p.recipient.map(|r| {
            let mut out = json!({"stream": r.stream});
            if let Some(wallet) = r.wallet {
                out["wallet"] = json!(wallet);
            }
            if let Some(to_address) = r.to_address {
                out["toAddress"] = json!(to_address);
            }
            out
        });
        let got = json!({
            "entry": p.entry,
            "recipient": recipient,
            "invoice": p.invoice.map(|i| json!({"id": i.id, "wallet": i.wallet})),
            "tenantFee": p.tenant_fee,
        });
        assert_eq!(got, case["expected"], "{}", case["name"]);
    }
}
