//! The `confirms` group of the shared `pay-invoice-mb.json` vectors: confirming a
//! held `payinvoice` proposal (M-B). A unit test rather than one in `tests/`, because
//! the agreed invoice reads must come back with the outcomes the vectors name ("not
//! found on 2 agreeing nodes", "no quorum of nodes answered"), which only the node-read
//! stand-in (`tenant::NODE_READS_FOR_TEST`) can give. The rest of the file is driven
//! by `tests/pay_invoice_mb_vectors.rs`.

use std::sync::Mutex;

use serde_json::{json, Value};

use crate::tenant::{NodeReadResult, NODE_READS_FOR_TEST};
use crate::transport::{Request, Response, Transport, Verb};
use crate::{Client, ClientOptions, VarnirError};

fn vectors() -> Value {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/pay-invoice-mb.json"))
        .expect("golden vectors missing - run ./copy-vectors.sh");
    serde_json::from_str(&text).expect("pay-invoice-mb.json is JSON")
}

/// The gateway: the proposal, this client's key listing and the identity's state; every
/// posted transaction is recorded.
struct Gateway {
    docs: Value,
    posted: Mutex<Vec<String>>,
}

impl Transport for Gateway {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        assert_eq!(request.verb, Verb::Get, "{}", request.path);
        let doc = request.path.strip_prefix("/console/stream/").map(|id| &self.docs[id]);
        match doc {
            Some(doc) if !doc.is_null() => Ok(Response { status: 200, body: doc.to_string() }),
            _ => Ok(Response { status: 404, body: "{}".into() }),
        }
    }

    fn submit(&self, body: String) -> Result<(String, bool), VarnirError> {
        self.posted.lock().unwrap().push(body);
        Ok((json!({"$umid": "cd".repeat(32), "$summary": {"commit": 1}}).to_string(), false))
    }
}

#[test]
fn confirms() {
    let v = vectors();
    let ctx = &v["context"];
    let cases = v["confirms"].as_array().unwrap();
    assert_eq!(cases.len(), 14);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let identity = ctx["identity"].as_str().unwrap();
        let proposal_id = case["proposalId"].as_str().unwrap();
        let on_wire = crate::keys::on_wire_public_key(ctx["publicKey"].as_str().unwrap()).unwrap().1;
        let mut docs = json!({});
        docs[proposal_id] = case["proposal"].clone();
        docs[format!("{identity}%3Astream")] = json!({"authorities": [{"public": on_wire, "type": "secp256k1", "stake": 100}]});
        docs[identity] = json!({"restrictions": {}});
        let gateway = std::sync::Arc::new(Gateway { docs, posted: Mutex::new(Vec::new()) });

        struct Shared(std::sync::Arc<Gateway>);
        impl Transport for Shared {
            fn send(&self, request: &Request) -> Result<Response, VarnirError> {
                self.0.send(request)
            }
            fn submit(&self, body: String) -> Result<(String, bool), VarnirError> {
                self.0.submit(body)
            }
        }
        let mut options = ClientOptions::new(identity, ctx["privateKey"].as_str().unwrap());
        options.gateways = vec!["https://gateway.test".into()];
        options.namespace = ctx["namespace"].as_str().unwrap().into();
        options.transfer_contract = Some(ctx["cryptoTransfer"].as_str().unwrap().into());
        options.ledger_nodes = vec!["https://l1.test".into(), "https://l2.test".into()];
        options.node_read_quorum = 2;
        options.transport = Some(Box::new(Shared(gateway.clone())));
        let client = Client::new(options).unwrap();

        // The agreed invoice reads: a document, "unreadable", or not found.
        let streams = case["streams"].clone();
        NODE_READS_FOR_TEST.with(|reads| {
            *reads.borrow_mut() = Some(Box::new(move |ids: &[String]| {
                ids.iter()
                    .map(|id| match &streams[id.as_str()] {
                        Value::Null => NodeReadResult::Agreed(None),
                        Value::String(s) if s == "unreadable" => NodeReadResult::Failed("no quorum of nodes answered".into()),
                        doc => NodeReadResult::Agreed(Some(doc.clone())),
                    })
                    .collect()
            }));
        });
        let result = client.confirm_transfer(proposal_id);
        NODE_READS_FOR_TEST.with(|reads| *reads.borrow_mut() = None);
        let posted = gateway.posted.lock().unwrap().clone();

        let expected = &case["expected"];
        if !expected["error"].is_null() {
            let error = result.expect_err(name);
            assert_eq!(
                json!({"code": error.code.as_str(), "message": error.message}),
                expected["error"],
                "{name}"
            );
            assert!(posted.is_empty(), "{name}: nothing is signed");
            continue;
        }
        result.unwrap_or_else(|e| panic!("{name}: {} {}", e.code.as_str(), e.message));
        assert_eq!(posted.len(), 1, "{name}");
        let envelope: Value = serde_json::from_str(&posted[0]).unwrap();
        let mut tx = envelope["$tx"].clone();
        assert!(tx["$expire"].is_i64(), "{name}: $expire");
        tx.as_object_mut().unwrap().remove("$expire");
        assert_eq!(tx, expected["tx"], "{name}");
        // Key order is the signed bytes' order: $o names its outputs as the reference does.
        let body = &posted[0];
        let outputs = body.find("\"$o\":{").expect("$o");
        let at: Vec<usize> = ["approved", "to", "tenant", "invoice", "wallet", "invoiceTenant"]
            .iter()
            .filter(|key| !expected["tx"]["$o"][**key].is_null())
            .map(|key| outputs + body[outputs..].find(&format!("\"{key}\":{{\"$stream\"")).expect("an output"))
            .collect();
        assert!(at.windows(2).all(|pair| pair[0] < pair[1]), "{name}: $o order in {body}");
    }
}
