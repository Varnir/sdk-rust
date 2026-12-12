//! Cross-language conformance for read-after-write: reading back the streams
//! a committed transaction created, through lagging and failing gateways.
//!
//! `tests/vectors/readback.json` is generated FROM `@varnir/chain-client` by
//! `generate-readback.ts`, and copied in by
//! `copy-vectors.sh`. Under Activeledger v5's P2P commit a lagging node
//! answers "Stream not found" for a stream that exists: a proposal behind that
//! must still be reported, and a stream that never appears must be
//! `OutcomeUnknown` carrying the committed umid - never `NotFound`, which a
//! caller reads as "nothing happened" and resends.
//!
//! The gateway walk lives in `HttpTransport::send`, which needs real hosts, so
//! `Gateways` below walks the case's gateways the same way: a "transport"
//! answer is that host failing and the next one is asked; every host failing
//! is `VarnirError::unreachable`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use varnir_sdk::{
    compute_identity, generate_key, Base, Client, ClientOptions, ErrorCode, Request, Response, Transport,
    VarnirError, Verb,
};

const TRANSFER_CONTRACT: &str = "088067b4445fe980865ae3c7fcf20564580abe0ca3f08bf123719c4a75611d1f";

#[derive(serde::Deserialize, Clone)]
struct Answer {
    kind: String,
    #[serde(default)]
    body: Option<serde_json::Value>,
}

#[derive(serde::Deserialize)]
struct Case {
    name: String,
    created: Vec<String>,
    answers: HashMap<String, Vec<Answer>>,
    gateways: usize,
    umid: String,
    expected: serde_json::Value,
}

#[derive(serde::Deserialize)]
struct Vectors {
    cases: Vec<Case>,
}

struct Gateways {
    gateways: usize,
    umid: String,
    created: Vec<String>,
    queues: Mutex<HashMap<String, Vec<Answer>>>,
    read_gateways: Mutex<HashMap<String, Vec<usize>>>,
    sent: Mutex<usize>,
}

impl Transport for Gateways {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        let json = |body: serde_json::Value| Ok(Response { status: 200, body: body.to_string() });
        if request.verb == Verb::Post && request.body.as_deref().is_some_and(|b| b.contains("$tx")) {
            *self.sent.lock().unwrap() += 1;
            let created: Vec<_> = self.created.iter().map(|id| serde_json::json!({"id": id})).collect();
            return json(serde_json::json!({"$umid": self.umid, "$summary": {"commit": 1}, "$streams": {"new": created}}));
        }
        if let (Base::Gateway, Some(id)) = (request.base, request.path.strip_prefix("/console/stream/")) {
            for gateway in 0..self.gateways {
                self.read_gateways.lock().unwrap().entry(id.to_string()).or_default().push(gateway);
                let answer = {
                    let mut queues = self.queues.lock().unwrap();
                    let queue = queues.entry(id.to_string()).or_default();
                    match queue.len() {
                        0 => Answer { kind: "notFound".into(), body: None },
                        1 => queue[0].clone(),
                        _ => queue.remove(0),
                    }
                };
                match answer.kind.as_str() {
                    "transport" => continue,
                    "doc" => return json(answer.body.expect("a doc answer carries a body")),
                    _ => return json(serde_json::json!({"error": "Stream not found"})),
                }
            }
            return Err(VarnirError::unreachable("every gateway failed (simulated)"));
        }
        json(serde_json::json!({"tokens": {}}))
    }
}

struct Shared(Arc<Gateways>);

impl Transport for Shared {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        self.0.send(request)
    }
}

#[test]
fn readback_matches_typescript() {
    let raw = std::fs::read_to_string("tests/vectors/readback.json").expect("read tests/vectors/readback.json");
    let vectors: Vectors = serde_json::from_str(&raw).expect("parse tests/vectors/readback.json");
    assert!(!vectors.cases.is_empty(), "no cases loaded");

    for case in &vectors.cases {
        let stub = Arc::new(Gateways {
            gateways: case.gateways,
            umid: case.umid.clone(),
            created: case.created.clone(),
            queues: Mutex::new(case.answers.clone()),
            read_gateways: Mutex::default(),
            sent: Mutex::default(),
        });
        let key = generate_key(None).expect("generate");
        let identity = compute_identity(&key.public_key).expect("identity");
        let mut options = ClientOptions::new(identity, key.private_key);
        options.gateways = vec!["http://g.invalid".to_string()];
        options.transfer_contract = Some(TRANSFER_CONTRACT.to_string());
        options.transport = Some(Box::new(Shared(Arc::clone(&stub))));
        let mut client = Client::new(options).expect("client");
        client.set_created_stream_retry_delays(vec![Duration::ZERO; 5]);

        let result = client.transfer_on_ledger("niles", &"f".repeat(64), "1.5", None, None, None, None, false);
        let expected = &case.expected;
        match expected["outcome"].as_str().unwrap() {
            "OUTCOME_UNKNOWN" => {
                let error = result.expect_err(&format!("{}: an unknown outcome must not read as a transfer", case.name));
                assert_eq!(error.code, ErrorCode::OutcomeUnknown, "{}", case.name);
                assert_eq!(error.committed_umid.as_deref(), expected["committedUmid"].as_str(), "{}", case.name);
                assert!(!error.retryable, "{}", case.name);
            }
            outcome => {
                let result = result.unwrap_or_else(|e| panic!("{}: {e}", case.name));
                assert_eq!(result.proposal.map(|p| p.id), expected["proposalId"].as_str().map(str::to_string), "{}", case.name);
                assert_eq!(outcome == "held", expected["proposalId"].is_string(), "{}", case.name);
            }
        }
        let read_gateways = stub.read_gateways.lock().unwrap();
        for (id, want) in expected["reads"].as_object().unwrap() {
            let got = read_gateways.get(id).map_or(0, Vec::len);
            assert_eq!(got as u64, want.as_u64().unwrap(), "{}: reads of {id}", case.name);
        }
        for (id, want) in expected["readGateways"].as_object().unwrap() {
            let want: Vec<usize> = serde_json::from_value(want.clone()).unwrap();
            assert_eq!(read_gateways.get(id).cloned().unwrap_or_default(), want, "{}: gateways of {id}", case.name);
        }
        assert_eq!(*stub.sent.lock().unwrap(), 1, "{}: exactly one transaction", case.name);
    }
}
