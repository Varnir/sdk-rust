//! Tenant-tagged transfers and reads straight from the ledger nodes.
//!
//! Two layers, as in the other conformance suites:
//!
//! - `tests/vectors/tenant-tag.json` is generated FROM `@varnir/chain-client`
//!   by `generate-tenant-tag.ts` and copied in
//!   by `copy-vectors.sh`. Its `builds` pin the unsigned `$tx` byte for byte
//!   (key order included), the shard id, the quote, the entry label, or the
//!   refusal code; its `nodeReads` pin the request body and the quorum outcome
//!   for 69 scripted cases of four nodes (49 strict, 20 single-node).
//! - the client tests drive `Client::transfer_on_ledger_for_tenant` against a
//!   stub transport: what is read, what is signed, where it enters, what is
//!   retried, and that nothing is signed or sent when a read fails.
//!
//! The node reads here use a stubbed `Transport::send_to_node`: no socket.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use activeledger::canonical;
use serde_json::{json, Value};
use varnir_sdk::json::parse_ordered;
use varnir_sdk::tenant::{self, MembershipTransferInput};
use varnir_sdk::{
    build_membership_transfer, canonical_json, entry_node_order, read_streams_from_nodes, verify_payload, Client, MAX_CANONICAL_DEPTH,
    Base, ClientOptions, ErrorCode, NodeReadResult, Request, Response, Transport, VarnirError, Verb,
};

const IDENTITY: &str = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256";
const PRIVATE_KEY: &str = "0xe01fea8a48e2854fdd0255c12b1d704967d9401f11c3f4980006ced8977574dc";
const TRANSFER_CONTRACT: &str = "088067b4445fe980865ae3c7fcf20564580abe0ca3f08bf123719c4a75611d1f";

fn vectors_text() -> String {
    // Missing is a hard failure: a conformance suite that silently checks zero cases is worse than none.
    std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/tenant-tag.json"))
        .expect("golden vectors missing - run ./copy-vectors.sh")
}

/// The vector file, past serde_json's default nesting limit (the depth cases are 512 levels deep).
///
/// serde_json refuses a lone surrogate escape (`"a\ud800b"`, in a vector's expected document), which
/// a Rust `String` cannot hold. Those escapes become U+FFFD here, which is exactly what the SDK
/// hands back for them; the nodes' reply TEXT (`"text"` fields, where the escape is itself escaped)
/// is untouched, and it is the SDK's own parser that must keep them apart.
fn without_lone_surrogates(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut cleaned = String::with_capacity(text.len());
    let (mut i, mut last) = (0, 0);
    let hex = |at: usize| bytes.get(at..at + 4).and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u16::from_str_radix(h, 16).ok());
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if bytes.get(i + 1) == Some(&b'u') {
                if let Some(unit) = hex(i + 2) {
                    let low_follows = bytes.get(i + 6..i + 8) == Some(b"\\u") && hex(i + 8).is_some_and(|u| (0xdc00..0xe000).contains(&u));
                    let is_low = (0xdc00..0xe000).contains(&unit);
                    if (0xd800..0xdc00).contains(&unit) && low_follows {
                        i += 12; // a proper pair
                        continue;
                    }
                    if (0xd800..0xdc00).contains(&unit) || is_low {
                        cleaned.push_str(&text[last..i]);
                        cleaned.push_str("\\ufffd");
                        i += 6;
                        last = i;
                        continue;
                    }
                }
            }
            i += 2; // an escape pair: `\\` never starts a `\u`
        } else {
            i += 1;
        }
    }
    cleaned.push_str(&text[last..]);
    cleaned
}

fn vectors_json(text: &str) -> Value {
    let cleaned = without_lone_surrogates(text);
    let text = cleaned.as_str();
    let mut de = serde_json::Deserializer::from_str(text);
    de.disable_recursion_limit();
    let value = <Value as serde::Deserialize>::deserialize(&mut de).expect("vectors parse");
    de.end().expect("vectors: trailing text");
    value
}

// ---------------------------------------------------------------------------
// the shared vectors
// ---------------------------------------------------------------------------

/// A stub that plays one vector case's four nodes.
struct ScriptedNodes {
    answers: Vec<Value>,
    bodies: Mutex<Vec<(String, Value)>>,
    requests: Mutex<Vec<Request>>,
}

impl Transport for ScriptedNodes {
    fn send(&self, _: &Request) -> Result<Response, VarnirError> {
        panic!("a node read must not touch a gateway");
    }

    fn send_to_node(&self, node: &str, request: &Request) -> Result<Response, VarnirError> {
        self.requests.lock().unwrap().push(request.clone());
        let index: usize = node.trim_start_matches("http://node").trim_end_matches(".test").parse::<usize>().unwrap() - 1;
        self.bodies
            .lock()
            .unwrap()
            .push((node.to_string(), serde_json::from_str(request.body.as_deref().unwrap()).unwrap()));
        let answer = &self.answers[index];
        match answer["kind"].as_str().unwrap() {
            "body" => Ok(Response { status: answer["status"].as_u64().unwrap() as u16, body: answer["body"].to_string() }),
            // The response text byte for byte: key order, `1.0`, `1e0` and `1e999` survive.
            "raw" => Ok(Response { status: answer["status"].as_u64().unwrap() as u16, body: answer["text"].as_str().unwrap().to_string() }),
            "transport" => Err(VarnirError::unreachable("connection refused")),
            // Never answers within the read's deadline; the reader must stop waiting on its own.
            "timeout" => {
                std::thread::sleep(Duration::from_secs(2));
                Err(VarnirError::unreachable("timed out"))
            }
            other => panic!("unknown answer kind {other}"),
        }
    }
}

const AGREED_IDS: usize = 28 + 21;
const FAILED_IDS: usize = 32 + 2;

#[test]
fn node_reads_match_the_reference() {
    let all = vectors_json(&vectors_text());
    let cases = all["nodeReads"].as_array().unwrap();
    assert_eq!(cases.len(), 69, "vectors loaded but not the 69 cases the file lists");
    assert_eq!(cases.iter().filter(|c| c["quorum"] == json!(1)).count(), 20, "the 20 single-node cases");
    let (mut checked, mut agreed, mut failed) = (0usize, 0usize, 0usize);
    for case in cases {
        checked += 1;
        let name = case["name"].as_str().unwrap();
        let stub = Arc::new(ScriptedNodes { answers: case["answers"].as_array().unwrap().clone(), bodies: Mutex::default(), requests: Mutex::default() });
        let transport: Arc<dyn Transport> = stub.clone();
        let nodes: Vec<String> = (1..=4).map(|i| format!("http://node{i}.test")).collect();
        let ids: Vec<String> = case["ids"].as_array().unwrap().iter().map(|i| i.as_str().unwrap().to_string()).collect();
        let results = read_streams_from_nodes(&transport, &nodes, &ids, case["quorum"].as_u64().unwrap() as usize, Duration::from_millis(100)).unwrap();

        let bodies = stub.bodies.lock().unwrap();
        let single = case["quorum"] == json!(1);
        if let Some(expected_requests) = case["expected"].get("requests") {
            // Single node: exactly these requests, in this order; no other node is asked.
            assert!(single, "{name}: requests only on single-node cases");
            let sent: Vec<Value> = bodies
                .iter()
                .map(|(node, body)| {
                    let n: u64 = node.trim_start_matches("http://node").trim_end_matches(".test").parse().unwrap();
                    json!({"node": n, "body": body})
                })
                .collect();
            assert_eq!(Value::Array(sent), *expected_requests, "{name}: ordered requests");
            assert_eq!(expected_requests[0]["body"], case["expected"]["requestBody"], "{name}: first body");
        } else {
            assert!(!single, "{name}: a single-node case without requests");
            // Every node got the exact body the reference sent.
            assert_eq!(bodies.len(), 4, "{name}: one request per node");
            for (node, body) in bodies.iter() {
                assert_eq!(body, &case["expected"]["requestBody"], "{name}: body sent to {node}");
            }
        }
        for (id, result) in ids.iter().zip(results) {
            let expected = &case["expected"]["result"][id];
            match result {
                NodeReadResult::Agreed(doc) => {
                    assert_eq!(expected["ok"], json!(true), "{name}: reference failed, port agreed");
                    // `doc` is null when the quorum agrees the stream does not exist.
                    let expected_doc = &expected["doc"];
                    let got = doc.unwrap_or(Value::Null);
                    assert_eq!(canonical_json(&got).unwrap(), canonical_json(expected_doc).unwrap(), "{name}: doc");
                    agreed += 1;
                }
                NodeReadResult::Failed(reason) => {
                    assert_eq!(expected["ok"], json!(false), "{name}: reference agreed, port failed ({reason})");
                    if single {
                        assert!(reason.starts_with("none of the 4 ledger nodes gave a usable answer (node 1: "), "{name}: {reason}");
                    } else {
                        assert!(reason.contains("must return the same state"), "{name}: {reason}");
                    }
                    failed += 1;
                }
            }
        }
    }
    // Exact guards: every case ran, and every id's outcome was compared (no case skipped or empty).
    assert_eq!(checked, 69);
    assert_eq!((agreed, failed), (AGREED_IDS, FAILED_IDS), "ids compared across all cases");
}

#[test]
fn a_node_read_is_a_post_to_a_stream_with_a_user_agent() {
    // Cloudflare answered Python urllib's default agent with 403 "error code: 1010"; reqwest sends none at all.
    let all = vectors_json(&vectors_text());
    let case = &all["nodeReads"][0];
    let stub = Arc::new(ScriptedNodes { answers: case["answers"].as_array().unwrap().clone(), bodies: Mutex::default(), requests: Mutex::default() });
    let transport: Arc<dyn Transport> = stub.clone();
    let nodes: Vec<String> = (1..=4).map(|i| format!("http://node{i}.test/")).collect();
    // Trailing slash on the node URL is tolerated; the stub parses the number out of it.
    let stub_nodes: Vec<String> = nodes.iter().map(|n| n.trim_end_matches('/').to_string()).collect();
    read_streams_from_nodes(&transport, &stub_nodes, &[case["ids"][0].as_str().unwrap().to_string()], 2, Duration::from_secs(10)).unwrap();
    for request in stub.requests.lock().unwrap().iter() {
        assert_eq!(request.verb, Verb::Post);
        assert_eq!(request.path, "/a/stream");
        assert_eq!(request.timeout, Some(Duration::from_secs(10)));
        let header = |name: &str| request.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str());
        assert!(header("user-agent").is_some_and(|ua| ua.starts_with("varnir-sdk-rust/")));
        assert_eq!(header("content-type"), Some("application/json"));
        assert_eq!(header("accept"), Some("application/json"));
    }
}

#[test]
fn node_reads_refuse_a_weak_quorum_and_unreadable_ids_before_asking_anyone() {
    let stub = Arc::new(ScriptedNodes { answers: vec![], bodies: Mutex::default(), requests: Mutex::default() });
    let transport: Arc<dyn Transport> = stub.clone();
    let nodes = vec!["http://node1.test".to_string()];
    let one = vec!["a".repeat(64)];
    for quorum in [0usize] {
        let error = read_streams_from_nodes(&transport, &nodes, &one, quorum, Duration::from_secs(1)).unwrap_err();
        assert_eq!(error.code, ErrorCode::Validation, "quorum {quorum}");
        assert!(error.message.contains("at least 1"), "{}", error.message);
    }
    assert_eq!(tenant::DEFAULT_NODE_READ_QUORUM, 1);
    // `:volatile` holds key-share material and 403s the whole request; any ':' is refused, so is an empty id.
    for id in [format!("{}:volatile", "a".repeat(64)), format!("{}:stream", "a".repeat(64)), String::new()] {
        let error = read_streams_from_nodes(&transport, &nodes, std::slice::from_ref(&id), 2, Duration::from_secs(1)).unwrap_err();
        assert_eq!(error.code, ErrorCode::Validation, "id {id:?}");
    }
    assert!(stub.requests.lock().unwrap().is_empty(), "nothing was sent");
}

// ---------------------------------------------------------------------------
// canonical JSON and hostile replies (spec "Hostile replies")
// ---------------------------------------------------------------------------

fn canon(text: &str) -> String {
    canonical_json(&serde_json::from_str(text).unwrap()).unwrap()
}

#[test]
fn canonical_json_writes_numbers_the_way_json_stringify_does() {
    // 1 == 1.0 == 1e0 once parsed.
    assert_eq!(canon("[1]"), "[1]");
    assert_eq!(canon("[1.0]"), "[1]");
    assert_eq!(canon("[1e0]"), "[1]");
    assert_eq!(canon("[-0]"), "[0]");
    assert_eq!(canon("[-0.0]"), "[0]");
    // Big integers print as JavaScript prints the double.
    assert_eq!(canon("[12345678901234567890]"), "[12345678901234567000]");
    assert_eq!(canon("[9007199254740993]"), "[9007199254740992]");
    assert_eq!(canon("[100000000000000000000]"), "[100000000000000000000]");
    assert_eq!(canon("[1e21]"), "[1e+21]");
    assert_eq!(canon("[123456789012345680000000]"), "[1.2345678901234569e+23]");
    // Small numbers and fractions.
    assert_eq!(canon("[0.1,0.000001,1e-7,1.5e-7,-2.5]"), "[0.1,0.000001,1e-7,1.5e-7,-2.5]");
    assert_eq!(canon("[1.7976931348623157e308,5e-324]"), "[1.7976931348623157e+308,5e-324]");
    assert_eq!(canon("[0.30000000000000004,100,1230]"), "[0.30000000000000004,100,1230]");
}

#[test]
fn canonical_json_refuses_depth_over_the_limit_and_numbers_json_cannot_carry() {
    let nest = |n: usize| {
        let mut v = json!(1);
        for _ in 0..n {
            v = Value::Array(vec![v]);
        }
        v
    };
    assert!(canonical_json(&nest(MAX_CANONICAL_DEPTH)).is_ok(), "exactly 512 is accepted");
    assert!(canonical_json(&nest(MAX_CANONICAL_DEPTH + 1)).is_err(), "513 is refused");
    // A non-finite float cannot be built from text (serde_json refuses `1e999`), but it must not become `null` if built.
    assert!(serde_json::from_str::<Value>("[1e999]").is_err());
}

/// A stub whose node `i` answers with raw reply text, or hangs, or panics.
enum Reply {
    Text(String),
    Hang,
    Panic,
}

struct TextNodes(Vec<Reply>);

impl Transport for TextNodes {
    fn send(&self, _: &Request) -> Result<Response, VarnirError> {
        panic!("a node read must not touch a gateway");
    }

    fn send_to_node(&self, node: &str, _: &Request) -> Result<Response, VarnirError> {
        let index: usize = node.trim_start_matches("http://node").trim_end_matches(".test").parse::<usize>().unwrap() - 1;
        match &self.0[index] {
            Reply::Text(text) => Ok(Response { status: 200, body: text.clone() }),
            // A body that never ends, from a stack that ignores the timeout it was given.
            Reply::Hang => loop {
                std::thread::park();
            },
            Reply::Panic => panic!("hostile transport"),
        }
    }
}

const HOSTILE_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn hostile_state(extra: &str) -> String {
    format!(r#"[{{"_id":"{HOSTILE_ID}","_rev":"3-{rev}"{extra}}},{{"_id":"{HOSTILE_ID}:stream","_rev":"1-m","umid":"u-3"}}]"#, rev = "0".repeat(32))
}

fn hostile_read(replies: Vec<Reply>, timeout_ms: u64) -> (NodeReadResult, std::time::Duration) {
    let transport: Arc<dyn Transport> = Arc::new(TextNodes(replies));
    let nodes: Vec<String> = (1..=4).map(|i| format!("http://node{i}.test")).collect();
    let started = std::time::Instant::now();
    let mut results = read_streams_from_nodes(&transport, &nodes, &[HOSTILE_ID.to_string()], 2, Duration::from_millis(timeout_ms)).unwrap();
    (results.remove(0), started.elapsed())
}

fn text(s: String) -> Reply {
    Reply::Text(s)
}

#[test]
fn a_document_nested_far_deeper_than_the_stack_gives_no_answer_and_the_read_completes() {
    let deep = format!("{}{}", "[".repeat(200_000), "]".repeat(200_000));
    let deep_reply = hostile_state(&format!(r#","n":{deep}"#));
    let good = hostile_state(r#","n":1"#);
    let (r, _) = hostile_read(vec![text(deep_reply.clone()), text(deep_reply.clone()), text(good.clone()), text(good.clone())], 2000);
    assert!(matches!(&r, NodeReadResult::Agreed(Some(doc)) if doc["n"] == json!(1)), "the honest two decide: {r:?}");
    let (only_deep, _) = hostile_read(vec![text(deep_reply.clone()), text(deep_reply), text(good), text("[]".into())], 2000);
    assert!(matches!(only_deep, NodeReadResult::Failed(_)), "deep documents never count as agreement");
}

#[test]
fn nesting_is_accepted_at_512_levels_and_refused_at_513() {
    // [rev, umid, state]: the state is level 1, so a field holding k nested arrays has its scalar at level k + 2.
    let nested = |k: usize| format!(r#","n":{}1{}"#, "[".repeat(k), "]".repeat(k));
    let at_limit = hostile_state(&nested(MAX_CANONICAL_DEPTH - 2));
    let over = hostile_state(&nested(MAX_CANONICAL_DEPTH - 1));
    let (ok, _) = hostile_read(vec![text(at_limit.clone()), text(at_limit.clone()), text(at_limit.clone()), text(at_limit)], 2000);
    assert!(matches!(ok, NodeReadResult::Agreed(Some(_))), "512 levels is accepted: {ok:?}");
    let (refused, _) = hostile_read(vec![text(over.clone()), text(over.clone()), text(over.clone()), text(over)], 2000);
    assert!(matches!(refused, NodeReadResult::Failed(_)), "513 levels gives no answer: {refused:?}");
}

#[test]
fn a_number_json_cannot_carry_is_not_read_as_null() {
    let inf = hostile_state(r#","n":1e999"#);
    let null = hostile_state(r#","n":null"#);
    let (r, _) = hostile_read(vec![text(inf.clone()), text(inf), text(null), text("not json".into())], 2000);
    assert!(matches!(r, NodeReadResult::Failed(_)), "Infinity must not group with null into a quorum: {r:?}");
}

#[test]
fn a_node_that_never_answers_is_cut_at_the_deadline_even_when_the_transport_ignores_it() {
    let good = hostile_state(r#","n":1"#);
    let (r, took) = hostile_read(vec![Reply::Hang, Reply::Hang, text(good.clone()), text(good.clone())], 100);
    assert!(matches!(r, NodeReadResult::Agreed(Some(_))), "{r:?}");
    assert!(took < std::time::Duration::from_secs(2), "took {took:?}");
    let (none, took) = hostile_read(vec![Reply::Hang, Reply::Hang, Reply::Hang, text(good)], 100);
    assert!(took < std::time::Duration::from_secs(2), "took {took:?}");
    match none {
        NodeReadResult::Failed(reason) => assert!(reason.contains("timed out after 100 ms"), "{reason}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_transport_that_panics_gives_no_answer_instead_of_taking_the_read_down() {
    let good = hostile_state(r#","n":1"#);
    let (r, _) = hostile_read(vec![Reply::Panic, Reply::Panic, text(good.clone()), text(good)], 2000);
    assert!(matches!(r, NodeReadResult::Agreed(Some(_))), "{r:?}");
}

#[test]
fn numbers_that_are_the_same_value_agree_across_nodes() {
    // Raw text, as a node would send it: 1, 1.0 and 1e0 are one value.
    let a = hostile_state(r#","n":1"#);
    let b = hostile_state(r#","n":1.0"#);
    let c = hostile_state(r#","n":1e0"#);
    let (r, _) = hostile_read(vec![text(a), text(b), text(c), text("[]".into())], 2000);
    assert!(matches!(r, NodeReadResult::Agreed(Some(_))), "{r:?}");
}

#[test]
fn a_reply_nested_4000_deep_never_reaches_the_callers_stack() {
    // 4000 levels: past anything a pre-scan cap of 4096 would have caught, and deep enough that cloning or
    // dropping the parsed value on a 2 MB stack aborts the process (catch_unwind cannot catch that).
    // The read is made from a thread with the smallest stack the test harness uses.
    let outcome = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            let deep = hostile_state(&format!(r#","n":{}{}"#, "[".repeat(4000), "]".repeat(4000)));
            let deep_obj = hostile_state(&format!(r#","n":{}1{}"#, r#"{"a":"#.repeat(4000), "}".repeat(4000)));
            let good = hostile_state(r#","n":1"#);
            let (honest, _) = hostile_read(vec![text(deep.clone()), text(deep_obj.clone()), text(good.clone()), text(good.clone())], 2000);
            let (only_deep, _) = hostile_read(vec![text(deep.clone()), text(deep), text(deep_obj.clone()), text(deep_obj)], 2000);
            (honest, only_deep)
        })
        .unwrap()
        .join()
        .expect("the caller's thread survived");
    assert!(matches!(&outcome.0, NodeReadResult::Agreed(Some(doc)) if doc["n"] == json!(1)), "{:?}", outcome.0);
    assert!(matches!(outcome.1, NodeReadResult::Failed(_)));
}

#[test]
fn the_depth_boundary_holds_for_empty_containers_and_objects() {
    // Level numbering: [rev, umid, state] is level 0, the state level 1, field `n` level 2.
    let arrays = |k: usize| format!(r#","n":{}{}"#, "[".repeat(k), "]".repeat(k)); // innermost [] is at level k + 1
    let objects = |k: usize| format!(r#","n":{}{}"#, r#"{"a":"#.repeat(k) + "{}", "}".repeat(k)); // innermost {} at level k + 2
    let agree = |extra: String| {
        let doc = hostile_state(&extra);
        hostile_read(vec![text(doc.clone()), text(doc.clone()), text(doc.clone()), text(doc)], 2000).0
    };
    assert!(matches!(agree(arrays(MAX_CANONICAL_DEPTH - 1)), NodeReadResult::Agreed(_)), "an empty array at level 512 is accepted");
    assert!(matches!(agree(arrays(MAX_CANONICAL_DEPTH)), NodeReadResult::Failed(_)), "an empty array at level 513 gives no answer");
    assert!(matches!(agree(objects(MAX_CANONICAL_DEPTH - 2)), NodeReadResult::Agreed(_)), "an empty object at level 512 is accepted");
    assert!(matches!(agree(objects(MAX_CANONICAL_DEPTH - 1)), NodeReadResult::Failed(_)), "an empty object at level 513 gives no answer");
}

const SECOND_ID: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn two_state_reply(first_extra: &str, second_extra: &str) -> String {
    let rev = "0".repeat(32);
    format!(
        r#"[{{"_id":"{HOSTILE_ID}","_rev":"3-{rev}"{first_extra}}},{{"_id":"{HOSTILE_ID}:stream","_rev":"1-m","umid":"u-3"}},{{"_id":"{SECOND_ID}","_rev":"3-{rev}"{second_extra}}},{{"_id":"{SECOND_ID}:stream","_rev":"1-m","umid":"u-4"}}]"#
    )
}

fn hostile_read_two(replies: Vec<Reply>) -> Vec<NodeReadResult> {
    let transport: Arc<dyn Transport> = Arc::new(TextNodes(replies));
    let nodes: Vec<String> = (1..=4).map(|i| format!("http://node{i}.test")).collect();
    read_streams_from_nodes(&transport, &nodes, &[HOSTILE_ID.to_string(), SECOND_ID.to_string()], 2, Duration::from_millis(2000)).unwrap()
}

#[test]
fn a_number_that_overflows_silences_that_node_for_that_id_only() {
    // Two nodes send 1e999 for the first id; the two honest ones agree on it, and EVERY node is fine for the second.
    let bad = two_state_reply(r#","n":1e999"#, r#","m":2"#);
    let good = two_state_reply(r#","n":1"#, r#","m":2"#);
    let r = hostile_read_two(vec![text(bad.clone()), text(bad), text(good.clone()), text(good)]);
    assert!(matches!(&r[0], NodeReadResult::Agreed(Some(d)) if d["n"] == json!(1)), "{:?}", r[0]);
    assert!(matches!(&r[1], NodeReadResult::Agreed(Some(d)) if d["m"] == json!(2)), "the second id is answered by all four: {:?}", r[1]);
    // Only the bad two + one honest: no quorum for the first id, but the second id still agrees.
    let bad = two_state_reply(r#","n":1e999"#, r#","m":2"#);
    let r = hostile_read_two(vec![text(bad.clone()), text(bad.clone()), text(bad), text(two_state_reply(r#","n":1"#, r#","m":2"#))]);
    assert!(matches!(r[0], NodeReadResult::Failed(_)), "Infinity never groups with anything: {:?}", r[0]);
    assert!(matches!(r[1], NodeReadResult::Agreed(Some(_))), "{:?}", r[1]);
}

#[test]
fn a_lone_surrogate_is_kept_so_honest_agreement_on_it_works() {
    let lone = |hex: &str| hostile_state(&format!(r#","s":"a\u{hex}b""#));
    let r = hostile_read(vec![text(lone("d800")), text(lone("D800")), text("x".into()), text("x".into())], 2000).0;
    assert!(matches!(r, NodeReadResult::Agreed(Some(_))), "\\ud800 == \\uD800: {r:?}");
    let r = hostile_read(vec![text(lone("d800")), text(lone("d801")), text("x".into()), text("x".into())], 2000).0;
    assert!(matches!(r, NodeReadResult::Failed(_)), "\\ud800 and \\ud801 differ: {r:?}");
    // A lone surrogate is not the replacement character it would become if it were converted lossily.
    let fffd = state_with_replacement_char();
    let r = hostile_read(vec![text(lone("d800")), text(fffd), text("x".into()), text("x".into())], 2000).0;
    assert!(matches!(r, NodeReadResult::Failed(_)), "a lone surrogate never agrees with U+FFFD: {r:?}");
    // A pair written as two escapes is the one character it spells.
    let r = hostile_read(vec![text(lone("d83d\\ude00")), text(hostile_state(",\"s\":\"a\u{1f600}b\"")), text("x".into()), text("x".into())], 2000).0;
    assert!(matches!(r, NodeReadResult::Agreed(Some(_))), "{r:?}");
}

fn state_with_replacement_char() -> String {
    hostile_state(",\"s\":\"a\u{fffd}b\"")
}

#[test]
fn text_that_is_not_json_silences_the_node_for_every_id() {
    let good = two_state_reply(r#","n":1"#, r#","m":2"#);
    for bad_literal in ["NaN", "Infinity", "-Infinity", "+1", ".5", "1.", "01"] {
        let bad = two_state_reply(&format!(r#","n":{bad_literal}"#), r#","m":2"#);
        // Two honest nodes remain, so a node that is silenced for BOTH ids still leaves a quorum;
        // with the two bad ones plus one honest, the SECOND id (fine in the bad reply) has no quorum either.
        let r = hostile_read_two(vec![text(bad.clone()), text(bad), text(good.clone()), text("[]".into())]);
        assert!(matches!(r[0], NodeReadResult::Failed(_)), "{bad_literal}: {:?}", r[0]);
        assert!(matches!(r[1], NodeReadResult::Failed(_)), "{bad_literal}: the second id is silenced too: {:?}", r[1]);
    }
}

#[test]
fn the_returned_document_holds_the_agreed_double_not_one_nodes_exact_digits() {
    let big = hostile_state(r#","n":9007199254740993"#);
    let agreed = hostile_state(r#","n":9007199254740992"#);
    let (r, _) = hostile_read(vec![text(big), text(agreed.clone()), text(agreed), text("x".into())], 2000);
    match r {
        NodeReadResult::Agreed(Some(doc)) => {
            assert_eq!(doc["n"].as_u64(), Some(9007199254740992), "{doc}");
            assert_eq!(doc["n"].to_string(), "9007199254740992");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_duplicate_key_takes_the_last_value() {
    let first_then_last = hostile_state(r#","n":1,"n":2"#);
    let last_only = hostile_state(r#","n":2"#);
    let r = hostile_read(vec![text(first_then_last), text(last_only), text("x".into()), text("x".into())], 2000).0;
    assert!(matches!(&r, NodeReadResult::Agreed(Some(d)) if d["n"] == json!(2)), "{r:?}");
}

fn string_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

/// The vector file nests 512 levels deep and is parsed here on the test thread, whose default
/// 2 MB stack has no room to spare (a few bytes more in `VarnirError`, which every recursive
/// parse step returns, overflow it), so the body runs on a thread with a stack of its own.
#[test]
fn builds_match_the_reference_byte_for_byte() {
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(builds_match_the_reference_byte_for_byte_body)
        .unwrap()
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

fn builds_match_the_reference_byte_for_byte_body() {
    let text = vectors_text();
    let all = vectors_json(&text);
    // The same file read with key order kept, to compare the unsigned `$tx` as the signed bytes.
    let ordered = parse_ordered(&without_lone_surrogates(&text)).unwrap();
    let canonical::Value::Object(ordered_root) = &ordered else { panic!("root") };
    let Some(canonical::Value::Array(ordered_builds)) = ordered_root.get("builds") else { panic!("builds") };

    let cases = all["builds"].as_array().unwrap();
    assert_eq!(cases.len(), 28);
    let mut built = 0;
    let mut refused = 0;
    for (case, ordered_case) in cases.iter().zip(ordered_builds) {
        let name = case["name"].as_str().unwrap();
        let input = &case["input"];
        let owner_extra = &input["ownerExtra"];
        let owner_extra_keys: Vec<&str> =
            owner_extra.as_object().map(|m| m.keys().map(String::as_str).collect()).unwrap_or_default();
        assert!(owner_extra_keys.iter().all(|k| ["toAddress", "ref"].contains(k)), "{name}: unknown ownerExtra {owner_extra_keys:?}");
        let parent = input.get("parent");
        let result = build_membership_transfer(&MembershipTransferInput {
            crypto_transfer_id: input["cryptoTransferId"].as_str().unwrap(),
            namespace: input["namespace"].as_str().unwrap(),
            from: input["from"].as_str().unwrap(),
            to: input["to"].as_str().unwrap(),
            network: input["network"].as_str().unwrap(),
            token: input["token"].as_str().unwrap(),
            amount: input["amount"].as_str().unwrap(),
            tenant_id: input["tenantId"].as_str().unwrap(),
            master: &input["master"],
            parent,
            sender_state: &input["senderState"],
            expire: input["expire"].as_i64().unwrap(),
            now: input["now"].as_i64().unwrap(),
            to_address: string_field(owner_extra, "toAddress"),
            ref_: string_field(owner_extra, "ref"),
            repeat: false,
            wallet: string_field(&input["toExtra"], "wallet"),
        });
        let expected = &case["expected"];
        if let Some(code) = expected["error"].as_str() {
            let error = result.expect_err(name);
            assert_eq!(error.code.as_str(), code, "{name}: {error}");
            refused += 1;
            continue;
        }
        let built_transfer = result.unwrap_or_else(|e| panic!("{name}: {e}"));
        // The signed bytes: insertion order, exactly as the reference's JSON.stringify wrote them.
        let canonical::Value::Object(ordered_expected) = ordered_case else { panic!("case") };
        let Some(canonical::Value::Object(ordered_expected_fields)) = ordered_expected.get("expected") else { panic!("expected") };
        let expected_tx = ordered_expected_fields.get("tx").expect("tx");
        let signed = canonical::to_string(&canonical::Value::from(built_transfer.tx.clone())).unwrap();
        assert_eq!(signed, canonical::to_string(expected_tx).unwrap(), "{name}: the bytes the sender signs");
        // And the order-free form the spec calls canonicalTx.
        assert_eq!(canonical_json(&serde_json::from_str(&signed).unwrap()).unwrap(), expected["canonicalTx"].as_str().unwrap(), "{name}: canonicalTx");
        assert_eq!(built_transfer.shard_id, expected["shardId"].as_str().unwrap(), "{name}: shardId");
        assert_eq!(built_transfer.entry_label, expected["entryLabel"].as_str().unwrap(), "{name}: entryLabel");
        let quote = &expected["quote"];
        assert_eq!(built_transfer.quote.fee, quote["fee"].as_str().unwrap(), "{name}: fee");
        assert_eq!(built_transfer.quote.total, quote["total"].as_str().unwrap(), "{name}: total");
        assert_eq!(built_transfer.quote.base.as_deref(), quote["base"].as_str(), "{name}: base");
        assert_eq!(built_transfer.quote.overlay.as_deref(), quote["overlay"].as_str(), "{name}: overlay");
        built += 1;
    }
    assert_eq!((built, refused), (9, 19));
}

// ---------------------------------------------------------------------------
// fee arithmetic past u128
// ---------------------------------------------------------------------------

fn plain_master(rates: Value) -> Value {
    let tenant = "a".repeat(64);
    json!({"_id": tenant, "kind": "varnir.tenant", "tenantId": tenant, "suspended": false,
           "signing": {"mode": "membership"}, "feeConfig": {"version": 1, "shards": 1, "rates": rates}})
}

fn build_for(master: &Value, amount: &str) -> Result<tenant::MembershipTransfer, VarnirError> {
    let from = "1b".repeat(32);
    let sender = json!({"tm": {"h": tenant::tenant_member_hash(master, &from), "issued": 1, "expires": 4_000_000_000_000i64}});
    build_membership_transfer(&MembershipTransferInput {
        crypto_transfer_id: &"d".repeat(64),
        namespace: "varnir",
        from: &from,
        to: &"c".repeat(64),
        network: "SEP",
        token: "#native",
        amount,
        tenant_id: &"a".repeat(64),
        master,
        parent: None,
        sender_state: &sender,
        expire: 1_800_000_180_000,
        now: 1_800_000_000_000,
        to_address: None,
        ref_: None,
        repeat: false,
        wallet: None,
    })
}

#[test]
fn a_forty_digit_amount_is_priced_exactly() {
    // 10^39 is past u128 (about 3.4 * 10^38): a fixed-width integer would overflow or wrap here.
    let amount = format!("1{}", "0".repeat(39));
    let built = build_for(&plain_master(json!({"transfer": {"bps": 100, "flat": "5"}})), &amount).unwrap();
    // floor(10^39 * 100 / 10000) + 5 = 10^37 + 5
    assert_eq!(built.quote.fee, format!("1{}5", "0".repeat(36)));
    // 10^39 + 10^37 + 5
    assert_eq!(built.quote.total, format!("101{}5", "0".repeat(36)));
}

#[test]
fn fee_rounds_the_bps_part_down_and_adds_the_flat_part() {
    let master = plain_master(json!({"transfer": {"bps": 100, "flat": "5"}}));
    // 10099 * 100 / 10000 = 100.99 -> 100, + 5
    assert_eq!(build_for(&master, "10099").unwrap().quote.fee, "105");
    // No rate for transfer: no fee at all.
    assert_eq!(build_for(&plain_master(json!({})), "10099").unwrap().quote.fee, "0");
}

#[test]
fn a_zero_or_oversized_amount_is_refused() {
    let master = plain_master(json!({}));
    for amount in ["0", "000", "", "12a", &"9".repeat(41)] {
        assert_eq!(build_for(&master, amount).unwrap_err().code, ErrorCode::Validation, "amount {amount:?}");
    }
}

// ---------------------------------------------------------------------------
// entry node
// ---------------------------------------------------------------------------

#[test]
fn entry_node_order_matches_the_gateway_vectors() {
    // the tenant gateway's test/entry-node.test.ts: VECTORS, a label of 64 repeats of the letter.
    let nodes: Vec<String> = (1..=4).map(|n| format!("https://node{n}-testnet.varnir.site")).collect();
    let vectors: [(char, [usize; 4]); 5] =
        [('a', [2, 0, 1, 3]), ('b', [3, 1, 2, 0]), ('c', [0, 1, 3, 2]), ('d', [1, 3, 2, 0]), ('e', [0, 3, 1, 2])];
    for (letter, positions) in vectors {
        let order = entry_node_order(&nodes, &letter.to_string().repeat(64));
        let got: Vec<usize> = order.iter().map(|n| nodes.iter().position(|m| m == *n).unwrap()).collect();
        assert_eq!(got, positions, "label {letter}");
    }
}

// ---------------------------------------------------------------------------
// the client
// ---------------------------------------------------------------------------

type Docs = HashMap<String, Value>;
type Mutation = Box<dyn Fn(&mut Value, &mut Value)>;

/// Four ledger nodes. `docs(node)` is what node `node` (0-based) holds; the
/// meta documents are made up. `submit(node, call)` answers a posted
/// transaction (`call` counts every submit, from 1).
struct Ledger {
    docs: Box<dyn Fn(usize) -> Option<Docs> + Send + Sync>,
    submit: Box<dyn Fn(usize, usize) -> Result<String, String> + Send + Sync>,
    reads: Mutex<Vec<(usize, Vec<String>)>>,
    submits: Mutex<Vec<(usize, String)>>,
    gateway_calls: Mutex<Vec<String>>,
    gateway_streams: Mutex<HashMap<String, Value>>,
    /// The gateway's reply to a transaction POSTed to "/" (else 404).
    gateway_post: Mutex<Option<String>>,
    /// Set: an earlier gateway failed at the transport level before the one that answered a POST to "/".
    gateway_transport_failed: Mutex<bool>,
    /// Called on each transaction POSTed to the gateway, before it answers (a test changes the ledger meanwhile).
    on_gateway_post: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

const COMMITTED: &str = r#"{"$umid":"U1","$summary":{"total":4,"vote":3,"commit":1,"errors":[]},"$streams":{"new":[]}}"#;

impl Ledger {
    fn new(docs: impl Fn(usize) -> Option<Docs> + Send + Sync + 'static) -> Self {
        Self {
            docs: Box::new(docs),
            submit: Box::new(|_, _| Ok(COMMITTED.to_string())),
            reads: Mutex::default(),
            submits: Mutex::default(),
            gateway_calls: Mutex::default(),
            gateway_streams: Mutex::default(),
            gateway_post: Mutex::default(),
            gateway_transport_failed: Mutex::default(),
            on_gateway_post: Mutex::default(),
        }
    }

    fn submitted(&self) -> Vec<(usize, String)> {
        self.submits.lock().unwrap().clone()
    }
}

fn node_index(node: &str) -> usize {
    node.trim_start_matches("http://node").trim_end_matches(".test").parse::<usize>().unwrap() - 1
}

impl Transport for Ledger {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        self.gateway_calls.lock().unwrap().push(request.path.clone());
        if let Some(id) = request.path.strip_prefix("/console/stream/") {
            return Ok(match self.gateway_streams.lock().unwrap().get(id) {
                Some(doc) => Response { status: 200, body: doc.to_string() },
                None => Response { status: 200, body: r#"{"notFound":true}"#.to_string() },
            });
        }
        if request.path == "/" {
            if let Some(hook) = self.on_gateway_post.lock().unwrap().as_ref() {
                hook();
            }
            if let Some(body) = self.gateway_post.lock().unwrap().clone() {
                return Ok(Response { status: 200, body });
            }
        }
        Ok(Response { status: 404, body: "{}".to_string() })
    }

    fn send_to_node(&self, node: &str, request: &Request) -> Result<Response, VarnirError> {
        let index = node_index(node);
        if request.path == "/a/stream" {
            let body: Value = serde_json::from_str(request.body.as_deref().unwrap()).unwrap();
            let asked: Vec<String> = body["$streams"].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect();
            self.reads.lock().unwrap().push((index, asked.clone()));
            let Some(docs) = (self.docs)(index) else {
                return Err(VarnirError::unreachable("connection refused"));
            };
            let reply: Vec<Value> = asked
                .iter()
                .filter_map(|id| match id.strip_suffix(":stream") {
                    Some(bare) => docs.get(bare).map(|_| json!({"_id": id, "_rev": "1-meta", "umid": "u".repeat(64), "name": "x", "authorities": [], "txs": []})),
                    None => docs.get(id).cloned(),
                })
                .collect();
            return Ok(Response { status: 200, body: Value::Array(reply).to_string() });
        }
        assert_eq!(request.path, "/");
        let body = request.body.clone().unwrap();
        let call = {
            let mut submits = self.submits.lock().unwrap();
            submits.push((index, body));
            submits.len()
        };
        match (self.submit)(index, call) {
            Ok(body) => Ok(Response { status: 200, body }),
            Err(why) => Err(VarnirError::unreachable(why)),
        }
    }
}

struct SharedLedger(std::sync::Arc<Ledger>);

impl Transport for SharedLedger {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        self.0.send(request)
    }
    fn send_to_node(&self, node: &str, request: &Request) -> Result<Response, VarnirError> {
        self.0.send_to_node(node, request)
    }
    fn submit(&self, body: String) -> Result<(String, bool), VarnirError> {
        let request = Request::new(Verb::Post, Base::Gateway, "/").with_body(body, "application/json");
        let response = self.0.send(&request)?;
        Ok((response.body, *self.0.gateway_transport_failed.lock().unwrap()))
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}

/// The tenant's nodes as positions in `nodes()`, entry node first.
fn entry_positions(label: &str) -> Vec<usize> {
    let all = nodes();
    entry_node_order(&all, label).iter().map(|n| all.iter().position(|m| m == *n).unwrap()).collect()
}

fn tenant_id() -> String {
    "a".repeat(64)
}

fn master_doc() -> Value {
    let t = tenant_id();
    json!({"_id": t, "_rev": "5-0", "kind": "varnir.tenant", "tenantId": t, "suspended": false,
           "signing": {"mode": "membership", "leaseMs": 2_592_000_000u64},
           "feeConfig": {"version": 2, "shards": 4, "rates": {"transfer": {"bps": 100, "flat": "5"}}}})
}

fn sender_doc(master: &Value, mutate: impl Fn(&mut Value)) -> Value {
    let mut doc = json!({"_id": IDENTITY, "_rev": "9-0",
        "tm": {"h": tenant::tenant_member_hash(master, IDENTITY), "issued": now_ms() - 1000, "expires": now_ms() + 86_400_000}});
    mutate(&mut doc);
    doc
}

fn all_nodes_hold(docs: Docs) -> impl Fn(usize) -> Option<Docs> + Send + Sync + 'static {
    move |_| Some(docs.clone())
}

fn docs_of(list: Vec<Value>) -> Docs {
    list.into_iter().map(|d| (d["_id"].as_str().unwrap().to_string(), d)).collect()
}

fn nodes() -> Vec<String> {
    (1..=4).map(|i| format!("http://node{i}.test")).collect()
}

fn client_for(ledger: &std::sync::Arc<Ledger>, configure: impl FnOnce(&mut ClientOptions)) -> Client {
    let mut options = ClientOptions::new(IDENTITY, PRIVATE_KEY);
    options.transfer_contract = Some(TRANSFER_CONTRACT.to_string());
    options.ledger_nodes = nodes();
    options.node_read_quorum = 2; // these tests pin strict mode; the default is one node
    options.transport = Some(Box::new(SharedLedger(ledger.clone())));
    configure(&mut options);
    let mut client = Client::new(options).unwrap();
    client.set_lock_retry_base_delay(Duration::from_millis(1));
    client
}

fn send_tagged(client: &Client) -> Result<tenant::TenantTransfer, VarnirError> {
    client.transfer_on_ledger_for_tenant("niles", &"c".repeat(64), "1.5", None, None, None, None, false, &tenant_id(), None)
}

fn happy_ledger() -> std::sync::Arc<Ledger> {
    let master = master_doc();
    let sender = sender_doc(&master, |_| {});
    std::sync::Arc::new(Ledger::new(all_nodes_hold(docs_of(vec![master, sender]))))
}

#[test]
fn a_member_transfer_is_read_built_signed_by_the_member_alone_and_entered_at_the_tenant_node() {
    let ledger = happy_ledger();
    let client = client_for(&ledger, |_| {});
    let sent = send_tagged(&client).expect("sent");

    // 1.5 TRX = 1_500_000 sun; fee = floor(1_500_000 * 100 / 10000) + 5 = 15_005.
    assert_eq!(sent.quote.fee, "15005");
    assert_eq!(sent.quote.total, "1515005");
    assert_eq!(sent.result.umid, "U1");
    assert!(sent.result.proposal.is_none());

    // The reads: master and own stream in one request per node, ids in that order, each with its meta.
    let reads = ledger.reads.lock().unwrap().clone();
    assert_eq!(reads.len(), 4, "one read request per node, no parent read for a plain tenant");
    for (_, asked) in &reads {
        assert_eq!(asked, &vec![tenant_id(), format!("{}:stream", tenant_id()), IDENTITY.to_string(), format!("{IDENTITY}:stream")]);
    }
    // No gateway was asked for a stream.
    assert!(ledger.gateway_calls.lock().unwrap().iter().all(|p| !p.starts_with("/console/stream/")));

    // One transaction, to the tenant's entry node, signed by the member only.
    let submits = ledger.submitted();
    assert_eq!(submits.len(), 1);
    assert_eq!(submits[0].0, entry_positions(&tenant_id())[0], "entered at the tenant family's node");
    let envelope: Value = serde_json::from_str(&submits[0].1).unwrap();
    let sigs = envelope["$sigs"].as_object().unwrap();
    assert_eq!(sigs.keys().collect::<Vec<_>>(), vec![IDENTITY], "the sender signs; there is no tenant signature");
    // The signature is over the exact `$tx` bytes as sent.
    let ordered = parse_ordered(&submits[0].1).unwrap();
    let canonical::Value::Object(root) = &ordered else { panic!() };
    let tx_bytes = canonical::to_string(root.get("$tx").unwrap()).unwrap();
    let public_key = varnir_sdk::on_wire_public_key(&client.public_key).unwrap().1;
    assert!(verify_payload(&tx_bytes, sigs[IDENTITY].as_str().unwrap(), &public_key));
    // The tag and the shard.
    let tx = &envelope["$tx"];
    assert_eq!(tx["$i"]["owner"]["tenant"], json!({"id": tenant_id(), "version": 2, "maxFee": "15005"}));
    assert_eq!(tx["$o"]["tenant"]["$stream"].as_str().unwrap(), sent.shard_id);
    assert_eq!(tx["$r"], json!({"tenant": tenant_id()}));
    assert_eq!(tx["$contract"], json!(format!("{TRANSFER_CONTRACT}@1")));
}

#[test]
fn a_sub_tenant_also_reads_its_parent_and_enters_at_the_parents_node() {
    let parent = master_doc();
    let sub_id = "e".repeat(64);
    let sub = json!({"_id": sub_id, "_rev": "2-0", "kind": "varnir.tenant", "tenantId": sub_id, "parentId": tenant_id(), "suspended": false,
        "signing": {"mode": "membership"},
        "feeConfig": {"version": 7, "shards": 2, "rates": {"transfer": {"bps": 30, "flat": "1"}}, "terms": {"baseAdjustBps": -2000}}});
    let sender = sender_doc(&sub, |_| {});
    let ledger = std::sync::Arc::new(Ledger::new(all_nodes_hold(docs_of(vec![parent, sub, sender]))));
    let client = client_for(&ledger, |_| {});
    let sent = client
        .transfer_on_ledger_for_tenant("niles", &"c".repeat(64), "1.5", None, None, None, None, false, &sub_id, None)
        .expect("sent");
    assert!(sent.quote.base.is_some() && sent.quote.overlay.is_some());
    let reads = ledger.reads.lock().unwrap().clone();
    assert_eq!(reads.len(), 8, "master + own stream, then the parent, on every node");
    assert!(reads.iter().any(|(_, asked)| asked == &vec![tenant_id(), format!("{}:stream", tenant_id())]));
    assert_eq!(ledger.submitted()[0].0, entry_positions(&tenant_id())[0], "the entry label is the parent's id");
}

fn assert_nothing_signed_or_sent(ledger: &Ledger) {
    assert!(ledger.submitted().is_empty(), "nothing was sent");
}

#[test]
fn a_failed_read_is_tenant_read_failed_and_nothing_is_sent() {
    // Three nodes down, one up: only one answer, below the quorum of 2.
    let master = master_doc();
    let sender = sender_doc(&master, |_| {});
    let docs = docs_of(vec![master, sender]);
    let ledger = std::sync::Arc::new(Ledger::new(move |node| (node == 0).then(|| docs.clone())));
    let error = send_tagged(&client_for(&ledger, |_| {})).unwrap_err();
    assert_eq!(error.code, ErrorCode::TenantReadFailed);
    assert!(error.message.starts_with("Could not read the tenant master"), "{}", error.message);
    assert!(error.retryable);
    assert_nothing_signed_or_sent(&ledger);
    assert!(ledger.gateway_calls.lock().unwrap().iter().all(|p| !p.starts_with("/console/stream/")), "no gateway fallback by default");
}

#[test]
fn a_master_every_node_agrees_is_absent_is_tenant_read_failed_not_not_a_member() {
    let ledger = std::sync::Arc::new(Ledger::new(all_nodes_hold(Docs::new())));
    let error = send_tagged(&client_for(&ledger, |_| {})).unwrap_err();
    assert_eq!(error.code, ErrorCode::TenantReadFailed);
    assert!(error.message.contains("not found on 2 agreeing nodes"), "{}", error.message);
    assert_nothing_signed_or_sent(&ledger);
}

#[test]
fn an_unreadable_own_stream_is_tenant_read_failed() {
    let ledger = std::sync::Arc::new(Ledger::new(all_nodes_hold(docs_of(vec![master_doc()]))));
    let error = send_tagged(&client_for(&ledger, |_| {})).unwrap_err();
    assert_eq!(error.code, ErrorCode::TenantReadFailed);
    assert!(error.message.starts_with("Could not read this identity's own stream"), "{}", error.message);
    assert_nothing_signed_or_sent(&ledger);
}

#[test]
fn a_missing_parent_is_tenant_read_failed() {
    let sub_id = "e".repeat(64);
    let sub = json!({"_id": sub_id, "_rev": "2-0", "kind": "varnir.tenant", "tenantId": sub_id, "parentId": tenant_id(), "suspended": false,
        "signing": {"mode": "membership"}, "feeConfig": {"version": 7, "shards": 2, "rates": {}}});
    let sender = sender_doc(&sub, |_| {});
    let ledger = std::sync::Arc::new(Ledger::new(all_nodes_hold(docs_of(vec![sub, sender]))));
    let error = client_for(&ledger, |_| {})
        .transfer_on_ledger_for_tenant("niles", &"c".repeat(64), "1", None, None, None, None, false, &sub_id, None)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::TenantReadFailed);
    assert!(error.message.starts_with("Could not read the sub-tenant's parent master"), "{}", error.message);
    assert_nothing_signed_or_sent(&ledger);
}

#[test]
fn the_gateway_fallback_is_used_only_when_asked_for() {
    // No quorum on the nodes (one answers), but the gateway holds the documents.
    let master = master_doc();
    let sender = sender_doc(&master, |_| {});
    let docs = docs_of(vec![master.clone(), sender.clone()]);
    let make = || {
        let docs = docs.clone();
        let ledger = std::sync::Arc::new(Ledger::new(move |node| (node == 0).then(|| docs.clone())));
        ledger.gateway_streams.lock().unwrap().insert(tenant_id(), master.clone());
        ledger.gateway_streams.lock().unwrap().insert(IDENTITY.to_string(), sender.clone());
        ledger
    };
    let without = make();
    assert_eq!(send_tagged(&client_for(&without, |_| {})).unwrap_err().code, ErrorCode::TenantReadFailed);
    assert!(without.gateway_calls.lock().unwrap().iter().all(|p| !p.starts_with("/console/stream/")));

    let with = make();
    send_tagged(&client_for(&with, |o| o.node_read_gateway_fallback = true)).expect("read through the gateway");
    let streams: Vec<String> = with.gateway_calls.lock().unwrap().iter().filter(|p| p.starts_with("/console/stream/")).cloned().collect();
    assert_eq!(streams.len(), 2);
}

#[test]
fn a_stale_node_is_outvoted_and_the_transfer_still_goes() {
    // Node 1 holds an old master (a different _rev and content); nodes 2-4 agree.
    let master = master_doc();
    let sender = sender_doc(&master, |_| {});
    let mut stale = master.clone();
    stale["_rev"] = json!("4-old");
    stale["suspended"] = json!(true);
    let good = docs_of(vec![master, sender.clone()]);
    let old = docs_of(vec![stale, sender]);
    let ledger = std::sync::Arc::new(Ledger::new(move |node| Some(if node == 0 { old.clone() } else { good.clone() })));
    send_tagged(&client_for(&ledger, |_| {})).expect("a single lying node cannot stop or steer the read");
}

#[test]
fn refusals_come_before_anything_is_signed() {
    let cases: Vec<(&str, ErrorCode, Mutation)> = vec![
        ("live tenant", ErrorCode::TenantNeedsGateway, Box::new(|m, _| m["signing"] = json!({"mode": "live"}))),
        ("no signing mode", ErrorCode::TenantNeedsGateway, Box::new(|m, _| {
            m.as_object_mut().unwrap().remove("signing");
        })),
        ("no tm", ErrorCode::TenantNotMember, Box::new(|_, s| {
            s.as_object_mut().unwrap().remove("tm");
        })),
        ("suspended", ErrorCode::ContractRejected, Box::new(|m, _| m["suspended"] = json!(true))),
    ];
    for (name, code, mutate) in cases {
        let mut master = master_doc();
        let mut sender = sender_doc(&master, |_| {});
        mutate(&mut master, &mut sender);
        let ledger = std::sync::Arc::new(Ledger::new(all_nodes_hold(docs_of(vec![master, sender]))));
        let error = send_tagged(&client_for(&ledger, |_| {})).unwrap_err();
        assert_eq!(error.code, code, "{name}: {error}");
        assert_nothing_signed_or_sent(&ledger);
    }
}

#[test]
fn no_membership_lease_a_record_past_expires_is_still_a_member() {
    // No membership lease (2026-11-30): tm.expires is not read, as the ledger reads it not.
    for expires in [now_ms() - 1, now_ms() + 60_000] {
        let master = master_doc();
        let mut sender = sender_doc(&master, |_| {});
        sender["tm"]["expires"] = json!(expires);
        let ledger = std::sync::Arc::new(Ledger::new(all_nodes_hold(docs_of(vec![master, sender]))));
        send_tagged(&client_for(&ledger, |_| {})).expect("a member past expires is still a member");
    }
}

#[test]
fn a_bad_tenant_id_is_refused_before_any_read() {
    let ledger = happy_ledger();
    let client = client_for(&ledger, |_| {});
    for id in ["", "abc", &"A".repeat(64), &"a".repeat(63)] {
        let error = client
            .transfer_on_ledger_for_tenant("niles", &"c".repeat(64), "1", None, None, None, None, false, id, None)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::Validation, "id {id:?}");
    }
    assert!(ledger.reads.lock().unwrap().is_empty());
}

#[test]
fn a_client_without_ledger_nodes_or_with_a_weak_quorum_says_so() {
    let ledger = happy_ledger();
    let none = client_for(&ledger, |o| o.ledger_nodes.clear());
    let error = send_tagged(&none).unwrap_err();
    assert_eq!(error.code, ErrorCode::Validation);
    assert!(error.message.contains("ledger_nodes"), "{}", error.message);

    for quorum in [0usize] {
        let mut options = ClientOptions::new(IDENTITY, PRIVATE_KEY);
        options.gateways = vec!["http://gw.test".to_string()];
        options.node_read_quorum = quorum;
        assert_eq!(Client::new(options).err().expect("refused").code, ErrorCode::Validation, "quorum {quorum}");
    }
}

#[test]
fn an_unreachable_entry_node_falls_through_to_the_next_in_rendezvous_order() {
    let master = master_doc();
    let sender = sender_doc(&master, |_| {});
    let mut ledger = Ledger::new(all_nodes_hold(docs_of(vec![master, sender])));
    let order = entry_positions(&tenant_id());
    let first = order[0];
    ledger.submit = Box::new(move |node, _| if node == first { Err("refused".into()) } else { Ok(COMMITTED.to_string()) });
    let ledger = std::sync::Arc::new(ledger);
    send_tagged(&client_for(&ledger, |_| {})).expect("sent");
    let submits = ledger.submitted();
    assert_eq!(submits.len(), 2);
    assert_eq!(submits[1].0, order[1]);
    assert_eq!(submits[0].1, submits[1].1, "the identical bytes");
}

const BUSY: &str = r#"{"$summary":{"total":4,"vote":0,"commit":0,"errors":["Busy Locks"]}}"#;

#[test]
fn a_lock_refusal_is_retried_with_the_identical_bytes() {
    let master = master_doc();
    let sender = sender_doc(&master, |_| {});
    let mut ledger = Ledger::new(all_nodes_hold(docs_of(vec![master, sender])));
    ledger.submit = Box::new(|_, call| Ok(if call < 3 { BUSY.to_string() } else { COMMITTED.to_string() }));
    let ledger = std::sync::Arc::new(ledger);
    send_tagged(&client_for(&ledger, |_| {})).expect("sent on the third try");
    let submits = ledger.submitted();
    assert_eq!(submits.len(), 3);
    assert!(submits.iter().all(|s| s.1 == submits[0].1 && s.0 == submits[0].0), "same bytes, same entry node");
}

#[test]
fn a_lock_refusal_gives_up_after_four_sends() {
    let master = master_doc();
    let sender = sender_doc(&master, |_| {});
    let mut ledger = Ledger::new(all_nodes_hold(docs_of(vec![master, sender])));
    ledger.submit = Box::new(|_, _| Ok(BUSY.to_string()));
    let ledger = std::sync::Arc::new(ledger);
    let error = send_tagged(&client_for(&ledger, |_| {})).unwrap_err();
    assert_eq!(ledger.submitted().len(), 4);
    assert!(error.message.contains("Busy Locks"), "{}", error.message);
}

#[test]
fn any_other_rejection_is_not_retried() {
    let master = master_doc();
    let sender = sender_doc(&master, |_| {});
    let mut ledger = Ledger::new(all_nodes_hold(docs_of(vec![master, sender])));
    ledger.submit = Box::new(|_, _| Ok(r#"{"$summary":{"commit":0,"errors":["Balance Too Low"]}}"#.to_string()));
    let ledger = std::sync::Arc::new(ledger);
    let error = send_tagged(&client_for(&ledger, |_| {})).unwrap_err();
    assert_eq!(error.code, ErrorCode::InsufficientBalance);
    assert_eq!(ledger.submitted().len(), 1);
}

#[test]
fn a_lock_refusal_after_a_lost_reply_is_never_retried() {
    // The entry node did not answer; the next one refuses with a lock. The first may have committed.
    let master = master_doc();
    let sender = sender_doc(&master, |_| {});
    let mut ledger = Ledger::new(all_nodes_hold(docs_of(vec![master, sender])));
    let order = entry_positions(&tenant_id());
    let first = order[0];
    ledger.submit = Box::new(move |node, _| if node == first { Err("lost".into()) } else { Ok(BUSY.to_string()) });
    let ledger = std::sync::Arc::new(ledger);
    let error = send_tagged(&client_for(&ledger, |_| {})).unwrap_err();
    assert!(error.after_transport_failure);
    assert_eq!(ledger.submitted().len(), 2, "one lost, one refused: no resend round");
}

#[test]
fn transaction_exists_on_a_resend_is_an_unknown_outcome() {
    let master = master_doc();
    let sender = sender_doc(&master, |_| {});
    let mut ledger = Ledger::new(all_nodes_hold(docs_of(vec![master, sender])));
    ledger.submit = Box::new(|_, call| {
        Ok(if call == 1 { BUSY.to_string() } else { r#"{"$summary":{"commit":0,"errors":["Transaction Exists"]}}"#.to_string() })
    });
    let ledger = std::sync::Arc::new(ledger);
    let error = send_tagged(&client_for(&ledger, |_| {})).unwrap_err();
    assert!(error.after_transport_failure, "an earlier send of these bytes may have committed: never a clean refusal");
}

#[test]
fn a_transport_without_node_addressing_fails_loudly() {
    struct GatewayOnly;
    impl Transport for GatewayOnly {
        fn send(&self, _: &Request) -> Result<Response, VarnirError> {
            Ok(Response { status: 404, body: "{}".into() })
        }
    }
    let mut options = ClientOptions::new(IDENTITY, PRIVATE_KEY);
    options.transfer_contract = Some(TRANSFER_CONTRACT.to_string());
    options.ledger_nodes = nodes();
    options.transport = Some(Box::new(GatewayOnly));
    let error = send_tagged(&Client::new(options).unwrap()).unwrap_err();
    // Every node "gave no answer": a read failure, naming what to implement.
    assert_eq!(error.code, ErrorCode::TenantReadFailed);
    assert!(error.message.contains("send_to_node"), "{}", error.message);
}

// ---------------------------------------------------------------------------
// tag-free tenancy fees, client side (plan B7; review M3/M4/R2)
// ---------------------------------------------------------------------------

fn build_from_vector(input: &Value) -> varnir_sdk::MembershipTransfer {
    let owner_extra = &input["ownerExtra"];
    build_membership_transfer(&MembershipTransferInput {
        crypto_transfer_id: input["cryptoTransferId"].as_str().unwrap(),
        namespace: input["namespace"].as_str().unwrap(),
        from: input["from"].as_str().unwrap(),
        to: input["to"].as_str().unwrap(),
        network: input["network"].as_str().unwrap(),
        token: input["token"].as_str().unwrap(),
        amount: input["amount"].as_str().unwrap(),
        tenant_id: input["tenantId"].as_str().unwrap(),
        master: &input["master"],
        parent: input.get("parent"),
        sender_state: &input["senderState"],
        expire: input["expire"].as_i64().unwrap(),
        now: input["now"].as_i64().unwrap(),
        to_address: string_field(owner_extra, "toAddress"),
        ref_: string_field(owner_extra, "ref"),
        repeat: false,
        wallet: string_field(&input["toExtra"], "wallet"),
    })
    .unwrap()
}

#[test]
fn tag_free_fee_vectors_match_the_reference() {
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(tag_free_fee_vectors_body)
        .unwrap()
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}

fn tag_free_fee_vectors_body() {
    let text = vectors_text();
    let all = vectors_json(&text);
    let cases = all["identityTenancy"].as_array().unwrap();
    assert_eq!(cases.len(), 28);
    let mut tagged = 0;
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let i = &c["input"];
        assert_eq!(varnir_sdk::membership_tenancy_id(&i["senderState"]).as_deref(), c["expected"]["membershipTenancyId"].as_str(), "{name}");
        let got = varnir_sdk::identity_tenancy(i["senderId"].as_str().unwrap(), &i["senderState"], &i["master"], &i["parent"]);
        assert_eq!(got.as_deref(), c["expected"]["tenantId"].as_str(), "{name}");
        tagged += got.is_some() as usize;
    }
    assert_eq!(tagged, 4);
    let refusals = all["switchOffRefusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 8);
    for c in refusals {
        assert_eq!(varnir_sdk::is_switch_off_tag_refusal(c["message"].as_str().unwrap()), c["expected"].as_bool().unwrap(), "{c}");
    }
    let shards = all["escrowShards"].as_array().unwrap();
    assert_eq!(shards.len(), 7);
    for c in shards {
        assert_eq!(varnir_sdk::proposal_escrow_shard(&c["proposal"]).as_deref(), c["expected"].as_str(), "{}", c["name"]);
    }
    let ordered = parse_ordered(&without_lone_surrogates(&text)).unwrap();
    let canonical::Value::Object(root) = &ordered else { panic!("root") };
    let Some(canonical::Value::Array(ordered_shapes)) = root.get("feeShapes") else { panic!("feeShapes") };
    let shapes = all["feeShapes"].as_array().unwrap();
    assert_eq!(shapes.len(), 13);
    let builds = all["builds"].as_array().unwrap();
    let mut refused = 0;
    for (c, ordered_case) in shapes.iter().zip(ordered_shapes) {
        let name = c["name"].as_str().unwrap();
        let input = &builds.iter().find(|b| b["build"].is_null() && b["name"] == c["build"]).unwrap()["input"];
        let built = build_from_vector(input);
        match varnir_sdk::fee_bound_shape(&built.tx, c["quoteFee"].as_str().unwrap(), c["maxFee"].as_str()) {
            Err(error) => {
                assert_eq!(Some(error.code.as_str()), c["expected"]["error"].as_str(), "{name}");
                refused += 1;
            }
            Ok(tx) => {
                let canonical::Value::Object(o) = ordered_case else { panic!("case") };
                let Some(canonical::Value::Object(expected)) = o.get("expected") else { panic!("expected") };
                let signed = canonical::to_string(&canonical::Value::from(tx)).unwrap();
                assert_eq!(signed, canonical::to_string(expected.get("tx").unwrap()).unwrap(), "{name}: the signed bytes");
            }
        }
    }
    assert_eq!(refused, 2);
}

fn member_with_m_ledger(rates_bps: u64) -> std::sync::Arc<Ledger> {
    let mut master = master_doc();
    master["feeConfig"]["rates"]["transfer"]["bps"] = json!(rates_bps);
    let sender = sender_doc(&master, |d| d["tm"]["m"] = json!(tenant_id()));
    std::sync::Arc::new(Ledger::new(all_nodes_hold(docs_of(vec![master, sender]))))
}

fn submitted_tx(ledger: &Ledger, i: usize) -> Value {
    let body: Value = serde_json::from_str(&ledger.submitted()[i].1).unwrap();
    body["$tx"].clone()
}

#[test]
fn no_tenant_a_member_with_no_cap_sends_the_tag_free_form() {
    let ledger = member_with_m_ledger(100);
    let client = client_for(&ledger, |_| {});
    client.transfer_on_ledger("niles", &"c".repeat(64), "1.5", None, None, None, None, false).unwrap();
    let tx = submitted_tx(&ledger, 0);
    // No cap: no id and no bound filled in (the ledger refuses a fee above 3% of the amount), no $r.tenant.
    assert_eq!(tx["$i"]["owner"]["tenant"], json!({"version": 2}));
    assert!(tx["$o"]["tenant"]["$stream"].is_string());
    assert!(tx.get("$r").is_none());
}

#[test]
fn no_tenant_a_cap_goes_through_as_max_fee_and_below_the_quote_is_refused() {
    let ledger = member_with_m_ledger(100);
    let client = client_for(&ledger, |_| {});
    // 1.5 TRX = 1500000; the fee is 1% + 5 = 15005.
    let refused = client.transfer_on_ledger_capped("niles", &"c".repeat(64), "1.5", None, None, None, None, false, Some("15004")).unwrap_err();
    assert_eq!(refused.code, ErrorCode::Validation);
    assert!(ledger.submitted().is_empty());
    client.transfer_on_ledger_capped("niles", &"c".repeat(64), "1.5", None, None, None, None, false, Some("20000")).unwrap();
    let tx = submitted_tx(&ledger, 0);
    assert_eq!(tx["$i"]["owner"]["tenant"], json!({"id": tenant_id(), "version": 2, "maxFee": "20000"}));
    assert_eq!(tx["$r"], json!({"tenant": tenant_id()}));
}

#[test]
fn no_tenant_a_member_without_m_or_of_a_stopped_tenancy_sends_untagged() {
    for stopped in [false, true] {
        let mut master = master_doc();
        if stopped {
            master["suspended"] = json!(true);
        }
        let sender = sender_doc(&master, |d| {
            if stopped {
                d["tm"]["m"] = json!(tenant_id());
            }
        });
        let ledger = std::sync::Arc::new(Ledger::new(all_nodes_hold(docs_of(vec![master, sender]))));
        let client = client_for(&ledger, |_| {});
        // Untagged goes to the gateway (the stub refuses it): nothing reaches a node.
        let _ = client.transfer_on_ledger("niles", &"c".repeat(64), "1.5", None, None, None, None, false);
        assert!(ledger.submitted().is_empty(), "stopped={stopped}");
    }
}

#[test]
fn no_tenant_a_switch_off_refusal_is_sent_once_more_untagged() {
    let mut ledger = Ledger::new(all_nodes_hold(docs_of(vec![master_doc(), sender_doc(&master_doc(), |d| d["tm"]["m"] = json!(tenant_id()))])));
    ledger.submit = Box::new(|_, _| {
        Ok(r#"{"$umid":"U1","$summary":{"total":4,"vote":0,"commit":0,"errors":["Tenants - a shard named without a tenant id needs tag-free fees (tenantFeeFromIdentity), which are not on"]}}"#.to_string())
    });
    let ledger = std::sync::Arc::new(ledger);
    let client = client_for(&ledger, |_| {});
    let error = client.transfer_on_ledger("niles", &"c".repeat(64), "1.5", None, None, None, None, false).unwrap_err();
    // The untagged retry went to the gateway (the stub refuses it): its own error, after one node submit.
    assert!(!error.message.contains("needs tag-free fees"), "{error}");
    assert_eq!(ledger.submitted().len(), 1);
    assert!(ledger.gateway_calls.lock().unwrap().iter().any(|p| p == "/"), "the untagged retry was sent");
}

const POLICY_REFUSAL: &str = r#"{"$umid":"U1","$summary":{"total":4,"vote":0,"commit":0,"errors":["Tenants - a key with a spending policy cannot send a tenant-tagged transfer"]}}"#;

#[test]
fn no_tenant_a_switch_off_refusal_after_a_transport_failure_is_never_retried_untagged() {
    let mut ledger = Ledger::new(all_nodes_hold(docs_of(vec![master_doc(), sender_doc(&master_doc(), |d| d["tm"]["m"] = json!(tenant_id()))])));
    // The entry node drops the tagged send (it may have committed); the next refuses it with a switch-off message.
    ledger.submit = Box::new(|_, call| if call == 1 { Err("connection reset".to_string()) } else { Ok(POLICY_REFUSAL.to_string()) });
    let ledger = std::sync::Arc::new(ledger);
    let client = client_for(&ledger, |_| {});
    let error = client.transfer_on_ledger_capped("niles", &"c".repeat(64), "1.5", None, None, None, None, false, Some("20000")).unwrap_err();
    assert!(error.after_transport_failure, "{error}");
    assert!(ledger.gateway_calls.lock().unwrap().iter().all(|p| p != "/"), "no untagged retry went out");
    for (_, body) in ledger.submitted() {
        assert!(body.contains(r#""tenant":{"id""#), "only the tagged bytes were sent: {body}");
    }
}

#[test]
fn no_tenant_a_switch_off_refusal_is_remembered_for_the_same_tm_and_a_changed_tm_ends_it() {
    let docs = std::sync::Arc::new(Mutex::new(docs_of(vec![master_doc(), sender_doc(&master_doc(), |d| d["tm"]["m"] = json!(tenant_id()))])));
    let shared = docs.clone();
    let ledger = std::sync::Arc::new(Ledger::new(move |_| Some(shared.lock().unwrap().clone())));
    let client = client_for(&ledger, |_| {});
    // Pretend a switch-off refusal was just seen for this record.
    let tm_key = varnir_sdk::canonical_json(&docs.lock().unwrap()[IDENTITY]["tm"]).unwrap();
    client.remember_tag_free_off_for_tests(&tm_key);
    let reads_before = ledger.reads.lock().unwrap().len();
    let _ = client.transfer_on_ledger("niles", &"c".repeat(64), "1.5", None, None, None, None, false);
    assert!(ledger.submitted().is_empty(), "no tagged send while the refusal is remembered");
    let asked: Vec<Vec<String>> = ledger.reads.lock().unwrap()[reads_before..].iter().map(|(_, a)| a.clone()).collect();
    assert!(asked.iter().all(|a| a == &vec![IDENTITY.to_string(), format!("{IDENTITY}:stream")]), "only its own stream: {asked:?}");
    // A changed record ends it: tagged again.
    docs.lock().unwrap().get_mut(IDENTITY).unwrap()["tm"]["issued"] = json!(7);
    let _ = client.transfer_on_ledger("niles", &"c".repeat(64), "1.5", None, None, None, None, false);
    assert_eq!(ledger.submitted().len(), 1, "tagged again");
}

#[test]
fn no_tenant_a_successful_untagged_retry_sets_the_memory() {
    let mut ledger = Ledger::new(all_nodes_hold(docs_of(vec![master_doc(), sender_doc(&master_doc(), |d| d["tm"]["m"] = json!(tenant_id()))])));
    ledger.submit = Box::new(|_, _| {
        Ok(r#"{"$umid":"U1","$summary":{"total":4,"vote":0,"commit":0,"errors":["Tenants - a shard named without a tenant id needs tag-free fees (tenantFeeFromIdentity), which are not on"]}}"#.to_string())
    });
    *ledger.gateway_post.lock().unwrap() = Some(COMMITTED.to_string());
    let ledger = std::sync::Arc::new(ledger);
    let client = client_for(&ledger, |_| {});
    client.transfer_on_ledger("niles", &"c".repeat(64), "1.5", None, None, None, None, false).unwrap();
    assert_eq!(ledger.submitted().len(), 1, "one tagged send, then untagged through the gateway");
    let reads_before = ledger.reads.lock().unwrap().len();
    client.transfer_on_ledger("niles", &"c".repeat(64), "1.5", None, None, None, None, false).unwrap();
    assert_eq!(ledger.submitted().len(), 1, "remembered: no tagged send");
    let asked: Vec<Vec<String>> = ledger.reads.lock().unwrap()[reads_before..].iter().map(|(_, a)| a.clone()).collect();
    assert!(asked.iter().all(|a| a == &vec![IDENTITY.to_string(), format!("{IDENTITY}:stream")]), "only its own stream: {asked:?}");
    assert_eq!(ledger.gateway_calls.lock().unwrap().iter().filter(|p| *p == "/").count(), 2);
}

#[test]
fn no_tenant_the_switch_turned_on_during_the_memory_is_sent_tagged_in_the_same_call() {
    let docs = docs_of(vec![master_doc(), sender_doc(&master_doc(), |d| d["tm"]["m"] = json!(tenant_id()))]);
    let tm_key = varnir_sdk::canonical_json(&docs[IDENTITY]["tm"]).unwrap();
    let ledger = Ledger::new(all_nodes_hold(docs));
    *ledger.gateway_post.lock().unwrap() = Some(
        r#"{"$umid":"U1","$summary":{"total":4,"vote":0,"commit":0,"errors":["Tenants - this identity belongs to a tenancy: name its shard ($o.tenant)"]}}"#.to_string(),
    );
    let ledger = std::sync::Arc::new(ledger);
    let client = client_for(&ledger, |_| {});
    client.remember_tag_free_off_for_tests(&tm_key);
    let result = client.transfer_on_ledger("niles", &"c".repeat(64), "1.5", None, None, None, None, false).unwrap();
    assert_eq!(ledger.gateway_calls.lock().unwrap().iter().filter(|p| *p == "/").count(), 1, "the untagged send, refused");
    assert_eq!(ledger.submitted().len(), 1, "then one tagged send in the same call");
    assert!(ledger.submitted()[0].1.contains(r#""tenant":{"$stream""#), "the in-call retry is tagged");
    assert_eq!(result.umid, "U1");
    client.transfer_on_ledger("niles", &"c".repeat(64), "1.5", None, None, None, None, false).unwrap();
    assert_eq!(ledger.submitted().len(), 2, "the memory is cleared: the next send is tagged");
}

const NAME_ITS_SHARD_REFUSAL: &str =
    r#"{"$umid":"U1","$summary":{"total":4,"vote":0,"commit":0,"errors":["Tenants - this identity belongs to a tenancy: name its shard ($o.tenant)"]}}"#;

fn member_docs() -> Docs {
    docs_of(vec![master_doc(), sender_doc(&master_doc(), |d| d["tm"]["m"] = json!(tenant_id()))])
}

fn gateway_posts(ledger: &Ledger) -> usize {
    ledger.gateway_calls.lock().unwrap().iter().filter(|p| *p == "/").count()
}

#[test]
fn no_tenant_a_cap_skips_the_switch_off_memory() {
    let docs = member_docs();
    let tm_key = varnir_sdk::canonical_json(&docs[IDENTITY]["tm"]).unwrap();
    let ledger = std::sync::Arc::new(Ledger::new(all_nodes_hold(docs)));
    let client = client_for(&ledger, |_| {});
    client.remember_tag_free_off_for_tests(&tm_key);
    client.transfer_on_ledger_capped("niles", &"c".repeat(64), "1.5", None, None, None, None, false, Some("20000")).unwrap();
    assert_eq!(gateway_posts(&ledger), 0, "no untagged send");
    assert_eq!(ledger.submitted().len(), 1);
    assert!(ledger.submitted()[0].1.contains(r#""tenant":{"id""#), "the capped form, tagged");
}

#[test]
fn no_tenant_the_double_send_guard_under_the_memory() {
    let docs = member_docs();
    let tm_key = varnir_sdk::canonical_json(&docs[IDENTITY]["tm"]).unwrap();
    let ledger = Ledger::new(all_nodes_hold(docs));
    *ledger.gateway_post.lock().unwrap() = Some(NAME_ITS_SHARD_REFUSAL.to_string());
    *ledger.gateway_transport_failed.lock().unwrap() = true;
    let ledger = std::sync::Arc::new(ledger);
    let client = client_for(&ledger, |_| {});
    client.remember_tag_free_off_for_tests(&tm_key);
    let error = client.transfer_on_ledger("niles", &"c".repeat(64), "1.5", None, None, None, None, false).unwrap_err();
    assert!(error.after_transport_failure, "{error}");
    assert!(error.message.contains("name its shard"), "{error}");
    assert_eq!(gateway_posts(&ledger), 1, "one untagged POST");
    assert!(ledger.submitted().is_empty(), "no tagged POST");
    // The memory is cleared: the next send reads the tenancy and is tagged.
    *ledger.gateway_transport_failed.lock().unwrap() = false;
    client.transfer_on_ledger("niles", &"c".repeat(64), "1.5", None, None, None, None, false).unwrap();
    assert_eq!(ledger.submitted().len(), 1, "tagged");
    assert_eq!(gateway_posts(&ledger), 1);
}

#[test]
fn no_tenant_the_fresh_read_finding_no_tenancy_returns_the_refusal() {
    let docs = std::sync::Arc::new(Mutex::new(member_docs()));
    let tm_key = varnir_sdk::canonical_json(&docs.lock().unwrap()[IDENTITY]["tm"]).unwrap();
    let shared = docs.clone();
    let ledger = Ledger::new(move |_| Some(shared.lock().unwrap().clone()));
    *ledger.gateway_post.lock().unwrap() = Some(NAME_ITS_SHARD_REFUSAL.to_string());
    let left = docs.clone();
    // The member left meanwhile: its record no longer names a tenancy.
    *ledger.on_gateway_post.lock().unwrap() = Some(Box::new(move || {
        left.lock().unwrap().get_mut(IDENTITY).unwrap()["tm"].as_object_mut().unwrap().remove("m");
    }));
    let ledger = std::sync::Arc::new(ledger);
    let client = client_for(&ledger, |_| {});
    client.remember_tag_free_off_for_tests(&tm_key);
    let error = client.transfer_on_ledger("niles", &"c".repeat(64), "1.5", None, None, None, None, false).unwrap_err();
    assert!(error.message.contains("name its shard"), "{error}");
    assert_eq!(gateway_posts(&ledger), 1, "no second send");
    assert!(ledger.submitted().is_empty());
}

#[test]
fn no_tenant_an_unbuildable_tenancy_config_is_sent_untagged() {
    let mut master = master_doc();
    master["feeConfig"]["priority"] = json!({ IDENTITY: 3 });
    let sender = sender_doc(&master, |d| d["tm"]["m"] = json!(tenant_id()));
    let ledger = std::sync::Arc::new(Ledger::new(all_nodes_hold(docs_of(vec![master, sender]))));
    let client = client_for(&ledger, |_| {});
    let _ = client.transfer_on_ledger("niles", &"c".repeat(64), "1.5", None, None, None, None, false);
    assert!(ledger.submitted().is_empty(), "no tagged send");
    assert!(ledger.gateway_calls.lock().unwrap().iter().any(|p| p == "/"), "sent untagged through the gateway");
}
