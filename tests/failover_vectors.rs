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
use std::sync::Arc;
use std::thread;

use varnir_sdk::transport::read_ledger_response;
use varnir_sdk::{HttpTransport, Transport};

#[derive(serde::Deserialize)]
struct Answer {
    kind: String,
    #[serde(default)]
    body: Option<serde_json::Value>,
    #[serde(default)]
    status: Option<u16>,
}

#[derive(serde::Deserialize)]
struct Case {
    name: String,
    answers: Vec<Answer>,
    expected: serde_json::Value,
}

#[derive(serde::Deserialize)]
struct Vectors {
    cases: Vec<Case>,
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
        "unreadable" => one_shot_server(502, "<html>502</html>".to_string(), hits.clone()),
        _ => {
            let status = answer.status.unwrap_or(200);
            let body = answer.body.as_ref().expect("a \"body\" answer must carry a body").to_string();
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
            }
        }
    }
}
