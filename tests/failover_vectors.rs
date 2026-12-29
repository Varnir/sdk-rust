//! Cross-language conformance for node failover: this SDK's
//! `HttpTransport::submit` must reach the same outcome as the TypeScript
//! reference (`sendToAnyNode`) for a scripted sequence of node answers.
//!
//! `tests/vectors/failover.json` is generated FROM `@varnir/chain-client` by
//! `generate-failover.ts`, and copied in
//! by `copy-vectors.sh`. Each case spins up one raw one-shot HTTP server per
//! node: a "transport" answer is a closed port (a genuine connection
//! refusal), an "unreadable" answer serves non-JSON text at 502, and a
//! "body" answer serves the given JSON at the given HTTP status (default
//! 200) - a node can answer with a non-2xx status AND a valid, parseable
//! rejection body, and that must still be read as an ANSWER, not a
//! transport failure, or a later node would be offered the identical,
//! already-rejected bytes: the replay-crash hazard `after_transport_failure`
//! exists to warn callers about.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use varnir_sdk::transport::read_ledger_response;
use varnir_sdk::{Client, ClientOptions, HttpTransport, OrderLeg, Request, Response, Transport, VarnirError, Verb};

#[derive(serde::Deserialize)]
struct Answer {
    kind: String,
    #[serde(default)]
    body: serde_json::Value,
    #[serde(default)]
    status: Option<u16>,
    /// An "unreadable" answer's body, when it is not the default page.
    #[serde(default)]
    text: Option<String>,
}

#[derive(serde::Deserialize)]
struct Case {
    name: String,
    answers: Vec<Answer>,
    expected: serde_json::Value,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vectors {
    cases: Vec<Case>,
    market_orders: Vec<MarketCase>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct MarketCase {
    name: String,
    book: serde_json::Value,
    give: serde_json::Value,
    want_network: String,
    answers: Vec<Answer>,
    expected: serde_json::Value,
}

/// A one-shot HTTP server: accepts exactly one connection and answers with a
/// fixed status/body, closing the connection after. No HTTP test-server
/// crate is in this SDK's dependency graph (see `tests/send_routing.rs`'s
/// own `one_shot_server`, which this mirrors).
fn one_shot_server(status: u16, body: String, hits: Arc<AtomicUsize>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            hits.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let response = format!(
                "HTTP/1.1 {status} Status\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body,
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });
    format!("http://{addr}")
}

/// A "transport" answer: a port nothing is listening on, so the connection
/// is refused - a genuine transport-level failure, not an HTTP answer.
fn closed_port() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    drop(listener);
    format!("http://{addr}")
}

fn node_url(answer: &Answer, hits: &Arc<AtomicUsize>) -> String {
    match answer.kind.as_str() {
        "transport" => closed_port(),
        "unreadable" => one_shot_server(502, answer.text.clone().unwrap_or_else(|| "<html>502</html>".to_string()), hits.clone()),
        _ => {
            let status = answer.status.unwrap_or(200);
            let body = answer.body.to_string();
            one_shot_server(status, body, hits.clone())
        }
    }
}

#[test]
fn failover_matches_typescript() {
    let raw = std::fs::read_to_string("tests/vectors/failover.json").expect("read tests/vectors/failover.json");
    let vectors: Vectors = serde_json::from_str(&raw).expect("parse tests/vectors/failover.json");
    assert!(!vectors.cases.is_empty(), "no cases loaded - a conformance suite that checks zero cases is worse than none");

    for case in &vectors.cases {
        let hits = Arc::new(AtomicUsize::new(0));
        let nodes: Vec<String> = case.answers.iter().map(|a| node_url(a, &hits)).collect();
        let transport = HttpTransport::new(nodes, None).expect("transport");
        let result = transport.submit("{}".to_string());

        // Exactly as many node requests as the reference: a rejection stops
        // the loop, so its bytes are never replayed to another node. A
        // refused connection can't be observed, so count the answering
        // nodes among the first `calls` the reference contacted.
        let calls = case.expected["calls"].as_u64().expect("expected.calls") as usize;
        let want_hits = case.answers[..calls].iter().filter(|a| a.kind != "transport").count();
        assert_eq!(hits.load(Ordering::SeqCst), want_hits, "case {} node calls", case.name);

        match case.expected["outcome"].as_str().unwrap() {
            "committed" => {
                let (response_body, _had_failure) =
                    result.unwrap_or_else(|e| panic!("case {}: expected a commit, got error: {e}", case.name));
                let receipt = read_ledger_response(&response_body, false)
                    .unwrap_or_else(|e| panic!("case {}: {e}", case.name));
                assert_eq!(
                    receipt.umid,
                    case.expected["umid"].as_str().unwrap_or_default(),
                    "case {}",
                    case.name
                );
            }
            "rejection" => {
                let (response_body, had_failure) = result.unwrap_or_else(|e| {
                    panic!("case {}: expected a rejection body, got error: {e}", case.name)
                });
                let error = read_ledger_response(&response_body, had_failure)
                    .expect_err(&format!("case {}: expected a rejection", case.name));
                assert_eq!(
                    error.code.as_str(),
                    case.expected["code"].as_str().unwrap(),
                    "case {} code",
                    case.name
                );
                assert_eq!(
                    error.after_transport_failure,
                    case.expected["afterTransportFailure"].as_bool().unwrap(),
                    "case {} afterTransportFailure",
                    case.name
                );
                let want_prior_umid = case.expected["priorUmid"].as_str().map(str::to_string);
                assert_eq!(error.prior_umid, want_prior_umid, "case {} priorUmid", case.name);
                assert_eq!(error.umid(), case.expected["umid"].as_str(), "case {} umid", case.name);
                if let Some(given) = case.expected.get("errors") {
                    // null: the node gave no error, so the message is this SDK's own.
                    let want: Vec<String> = match given.as_array() {
                        Some(list) => list.iter().map(|e| e.as_str().unwrap().to_string()).collect(),
                        None => vec![error.message.clone()],
                    };
                    assert_eq!(error.errors(), want, "case {} errors", case.name);
                    let message = case.expected["message"].as_str().unwrap_or(&error.message);
                    assert_eq!(error.message, message, "case {} message", case.name);
                }
            }
            _ => {
                let error =
                    result.expect_err(&format!("case {}: expected NODE_UNREACHABLE", case.name));
                assert_eq!(
                    error.code.as_str(),
                    case.expected["code"].as_str().unwrap(),
                    "case {} code",
                    case.name
                );
                assert_eq!(Some(error.retryable), case.expected["retryable"].as_bool(), "case {} retryable", case.name);
            }
        }
    }
}

/// The order book on a read, and the next scripted answer on each submission,
/// walking four nodes on a transport failure as `HttpTransport` does.
struct ScriptedMarket {
    book: String,
    answers: Mutex<std::vec::IntoIter<Answer>>,
    calls: Arc<AtomicUsize>,
}

impl Transport for ScriptedMarket {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        assert_eq!(request.verb, Verb::Get, "a submission goes through submit()");
        Ok(Response { status: 200, body: self.book.clone() })
    }

    fn submit(&self, _body: String) -> Result<(String, bool), VarnirError> {
        let mut had_transport_failure = false;
        for _node in 0..4 {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let answer = self.answers.lock().unwrap().next().expect("an answer for this request");
            if answer.kind != "transport" {
                return Ok((answer.body.to_string(), had_transport_failure));
            }
            had_transport_failure = true;
        }
        Err(VarnirError::unreachable("no node answered"))
    }
}

/// After a lost reply, "already filled" can be about our own fill: a fill of
/// the next order would pay twice.
#[test]
fn market_order_matches_typescript() {
    let raw = std::fs::read_to_string("tests/vectors/failover.json").expect("read tests/vectors/failover.json");
    let vectors: Vectors = serde_json::from_str(&raw).expect("parse tests/vectors/failover.json");
    assert!(!vectors.market_orders.is_empty(), "no market order cases loaded");

    for case in vectors.market_orders {
        let calls = Arc::new(AtomicUsize::new(0));
        let mut options = ClientOptions::new(
            "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256",
            "0xe01fea8a48e2854fdd0255c12b1d704967d9401f11c3f4980006ced8977574dc",
        );
        options.swap_contract = Some("0a1bfa700f4d0798442c985c6b677a2819e3c67250fda438bca377c4fb7dff29".to_string());
        options.transport = Some(Box::new(ScriptedMarket {
            book: case.book.to_string(),
            answers: Mutex::new(case.answers.into_iter()),
            calls: calls.clone(),
        }));
        let client = Client::new(options).expect("client");
        let give = OrderLeg::native(case.give["chain"].as_str().unwrap(), case.give["amount"].as_str().unwrap());
        let result = client.market_order(&give, &case.want_network, None, None);

        assert_eq!(calls.load(Ordering::SeqCst) as u64, case.expected["calls"].as_u64().unwrap(), "case {} node calls", case.name);
        if case.expected["outcome"] == "committed" {
            let fills = result.unwrap_or_else(|e| panic!("case {}: {e}", case.name)).fills;
            assert_eq!(fills.len(), 1, "case {}", case.name);
            assert_eq!(fills[0].0, case.expected["umid"].as_str().unwrap(), "case {}", case.name);
            assert_eq!(fills[0].1, case.expected["orderHash"].as_str().unwrap(), "case {}", case.name);
        } else {
            let error = result.expect_err(&format!("case {}: expected an error", case.name));
            assert_eq!(error.code.as_str(), case.expected["code"].as_str().unwrap(), "case {}", case.name);
            if case.expected["outcome"] == "rejection" {
                assert_eq!(Some(error.after_transport_failure), case.expected["afterTransportFailure"].as_bool(), "case {}", case.name);
                assert_eq!(error.message, case.expected["message"].as_str().unwrap(), "case {}", case.name);
            } else {
                assert_eq!(Some(error.retryable), case.expected["retryable"].as_bool(), "case {} retryable", case.name);
            }
        }
    }
}
