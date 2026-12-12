//! `Client::send` routes by settlement mode: it settles on the ledger (no L1
//! gas) when `to` is a Varnir identity, or an address of a Varnir wallet the
//! ledger can still credit; otherwise it takes (or, under `Settlement::L1`,
//! always takes) the pre-existing L1 withdrawal path.
//!
//! Ported from the TypeScript reference's own
//! the TypeScript SDK's `test/send-routing.test.ts` - the same 8 cases
//! (case 7 and case 8 each split into their auto/ledger sub-cases, as
//! separate tests here, matching the Go port), plus two gateway-failover
//! tests the port brief's controller notes call for directly against
//! `HttpTransport::get_checked`.
//!
//! One deliberate deviation, matching the reference's own: the L1 path's
//! POST carries `$entry: "sign"` - the contract's own `vote()` rewrites it
//! to `"presign"` server-side (see `Client::send`'s own doc comment) - so
//! these assert `"sign"`, the value this client actually sends.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use varnir_sdk::{
    Client, ClientOptions, ErrorCode, HttpTransport, Request, Response, Settlement, SettledOn,
    Transport, Verb, VarnirError,
};

const IDENTITY: &str = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256";
const PRIVATE_KEY: &str = "0xe01fea8a48e2854fdd0255c12b1d704967d9401f11c3f4980006ced8977574dc";
const TRANSFER_CONTRACT: &str = "088067b4445fe980865ae3c7fcf20564580abe0ca3f08bf123719c4a75611d1f";
const CHAIN: &str = "niles";

/// A per-call POST responder: given the posted `$tx` and a 1-based call
/// index, decides that transaction's `$summary.commit`/`errors` - what lets
/// the recovered-identity cases make the ledger refuse the SECOND
/// transaction without refusing the first.
type PostResponder = Box<dyn Fn(&serde_json::Value, usize) -> (i64, Vec<String>) + Send + Sync>;

fn recipient_identity() -> String {
    "f".repeat(64)
}

// -- the fake transport ---------------------------------------------------

/// Routes every request by shape, the way `tests/requests.rs`'s own
/// `FakeTransport` does, plus what `Client::send`'s routing needs beyond
/// that: a configurable wallet-by-address lookup (a status/body pair, or a
/// simulated network failure) and a per-call POST responder, so a case can
/// make the ledger refuse the SECOND transaction it sees (the
/// recovered-identity cases) without refusing the first.
struct RouteStub {
    // The common case when a test does not care about the lookup: a 404,
    // "not a Varnir address" - the gateway's real 404 body (see the port
    // brief's controller notes).
    lookup_status: u16,
    lookup_body: String,
    lookup_network_error: bool,
    post_responder: Option<PostResponder>,
    lookup_calls: Mutex<u32>,
    sent: Mutex<Vec<serde_json::Value>>,
}

impl RouteStub {
    fn new() -> Self {
        Self {
            lookup_status: 404,
            lookup_body: r#"{"status":404,"error":"not found"}"#.to_string(),
            lookup_network_error: false,
            post_responder: None,
            lookup_calls: Mutex::new(0),
            sent: Mutex::new(Vec::new()),
        }
    }

    fn lookup_call_count(&self) -> u32 {
        *self.lookup_calls.lock().unwrap()
    }

    fn sent_count(&self) -> usize {
        self.sent.lock().unwrap().len()
    }

    /// The i-th posted envelope's `$tx` (0-indexed).
    fn sent_tx(&self, i: usize) -> serde_json::Value {
        let sent = self.sent.lock().unwrap();
        assert!(
            i < sent.len(),
            "expected at least {} posted transaction(s), got {}",
            i + 1,
            sent.len()
        );
        sent[i]["$tx"].clone()
    }
}

impl Transport for RouteStub {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        if request.path.contains("/wallets/by-address/") {
            *self.lookup_calls.lock().unwrap() += 1;
            if self.lookup_network_error {
                return Err(VarnirError::unreachable("gateway down (simulated)"));
            }
            return Ok(Response { status: self.lookup_status, body: self.lookup_body.clone() });
        }

        if request.verb == Verb::Post {
            if let Some(body) = &request.body {
                let envelope: serde_json::Value =
                    serde_json::from_str(body).expect("posted body is not JSON");
                let idx = {
                    let mut sent = self.sent.lock().unwrap();
                    sent.push(envelope.clone());
                    sent.len()
                };
                let (commit, errors) = match &self.post_responder {
                    Some(responder) => responder(&envelope["$tx"], idx),
                    None => (1, Vec::new()),
                };
                let reply = serde_json::json!({
                    "$umid": format!("umid-{idx}"),
                    "$summary": {"commit": commit, "errors": errors},
                });
                return Ok(Response { status: 200, body: reply.to_string() });
            }
        }

        // Benign empty answer for the advisory /orders read
        // (assert_within_available) and anything else these tests do not
        // care about.
        Ok(Response { status: 200, body: "[]".to_string() })
    }
}

/// Wraps a shared `RouteStub` so it can be inspected after `Client::send`
/// returns - `ClientOptions::transport` takes ownership of a `Box<dyn
/// Transport>`, so the stub itself is kept alive through an `Arc` the test
/// also holds.
struct SharedStub(Arc<RouteStub>);

impl Transport for SharedStub {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        self.0.send(request)
    }
}

fn make_client(stub: &Arc<RouteStub>) -> Client {
    let mut options = ClientOptions::new(IDENTITY, PRIVATE_KEY);
    options.gateways = vec!["http://g.invalid".to_string()];
    options.namespace = "varnir".to_string();
    options.transfer_contract = Some(TRANSFER_CONTRACT.to_string());
    options.transport = Some(Box::new(SharedStub(Arc::clone(stub))));
    Client::new(options).expect("client")
}

fn str_field(value: &serde_json::Value, key: &str) -> Option<String> {
    value.get(key).and_then(|v| v.as_str()).map(str::to_string)
}

// --- Case 1: `to` is a 64-hex identity - settles on the ledger, no lookup. ---
#[test]
fn case1_identity_direct_settles_on_ledger_no_lookup() {
    let stub = Arc::new(RouteStub::new());
    let client = make_client(&stub);
    let recipient = recipient_identity();

    let transfer = client.send(CHAIN, &recipient, "1", None, None, None, false, None).expect("send");

    let tx = stub.sent_tx(0);
    assert_eq!(tx["$entry"].as_str(), Some("transfer"));
    assert_eq!(str_field(&tx["$o"]["to"], "$stream").as_deref(), Some(recipient.as_str()));
    assert!(
        tx["$o"]["to"].get("wallet").is_none(),
        "no $o.to.wallet - the recipient was named directly, not resolved: {tx}"
    );
    assert_eq!(stub.lookup_call_count(), 0, "the lookup was never called");
    assert_eq!(transfer.settled_on, Some(SettledOn::Ledger));
}

// --- Case 2: `to` is an address that resolves to a Varnir wallet. ---
#[test]
fn case2_resolvable_address_settles_on_ledger() {
    let stub = Arc::new(RouteStub {
        lookup_status: 200,
        lookup_body: r#"{"id":"W","owner":"B"}"#.to_string(),
        ..RouteStub::new()
    });
    let client = make_client(&stub);
    const ADDRESS: &str = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH";

    let transfer = client.send(CHAIN, ADDRESS, "1", None, None, None, false, None).expect("send");

    let tx = stub.sent_tx(0);
    assert_eq!(tx["$entry"].as_str(), Some("transfer"));
    assert_eq!(str_field(&tx["$o"]["to"], "$stream").as_deref(), Some("B"), "{tx}");
    assert_eq!(str_field(&tx["$o"]["to"], "wallet").as_deref(), Some("W"), "{tx}");
    assert_eq!(
        str_field(&tx["$i"]["owner"], "toAddress").as_deref(),
        Some(ADDRESS),
        "$i.owner.toAddress must be the address that was actually looked up: {tx}"
    );
    assert_eq!(transfer.settled_on, Some(SettledOn::Ledger));
}

// --- Case 3: the lookup 404s - falls back to the pre-existing L1 path. ---
#[test]
fn case3_a_404_lookup_falls_back_to_l1() {
    let stub = Arc::new(RouteStub::new()); // default: 404
    let client = make_client(&stub);
    const ADDRESS: &str = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH";

    let transfer = client.send(CHAIN, ADDRESS, "1", None, None, None, false, None).expect("send");

    let tx = stub.sent_tx(0);
    assert_eq!(
        tx["$entry"].as_str(),
        Some("sign"),
        "a 404 lookup must take today's L1 path (the client's own 'sign' entry): {tx}"
    );
    assert_eq!(str_field(&tx["$i"]["owner"], "to").as_deref(), Some(ADDRESS));
    assert_eq!(transfer.settled_on, Some(SettledOn::L1));
}

// --- Case 4: the lookup resolves to an unassigned pool wallet (owner: null) - L1 path. ---
#[test]
fn case4_unassigned_pool_wallet_falls_back_to_l1() {
    let stub = Arc::new(RouteStub {
        lookup_status: 200,
        lookup_body: r#"{"owner":null}"#.to_string(),
        ..RouteStub::new()
    });
    let client = make_client(&stub);

    let transfer = client.send(CHAIN, "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH", "1", None, None, None, false, None).expect("send");

    let tx = stub.sent_tx(0);
    assert_eq!(tx["$entry"].as_str(), Some("sign"), "{tx}");
    assert_eq!(transfer.settled_on, Some(SettledOn::L1));
}

// --- Case 5: Settlement::L1 skips the lookup entirely, even for a resolvable address. ---
#[test]
fn case5_settlement_l1_skips_the_lookup_entirely() {
    let stub = Arc::new(RouteStub {
        lookup_status: 200,
        lookup_body: r#"{"id":"W","owner":"B"}"#.to_string(),
        ..RouteStub::new()
    });
    let client = make_client(&stub);

    let transfer = client
        .send(CHAIN, "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH", "1", None, Some(Settlement::L1), None, false, None)
        .expect("send");

    let tx = stub.sent_tx(0);
    assert_eq!(tx["$entry"].as_str(), Some("sign"), "{tx}");
    assert_eq!(stub.lookup_call_count(), 0, "Settlement::L1 must never attempt the lookup");
    assert_eq!(transfer.settled_on, Some(SettledOn::L1));
}

// --- Case 6: Settlement::Ledger with a 404 lookup - refuses, sends nothing. ---
#[test]
fn case6_settlement_ledger_with_no_route_refuses() {
    let stub = Arc::new(RouteStub::new()); // default: 404
    let client = make_client(&stub);
    const ADDRESS: &str = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH";

    let error = client
        .send(CHAIN, ADDRESS, "1", None, Some(Settlement::Ledger), None, false, None)
        .expect_err("Settlement::Ledger with no ledger route must refuse");

    assert_eq!(error.code, ErrorCode::Validation, "{}", error.message);
    let want = format!(
        "{ADDRESS} is not a Varnir identity or wallet on {CHAIN}, and settlement 'ledger' does not allow L1"
    );
    assert_eq!(error.message, want);
    assert_eq!(stub.sent_count(), 0, "nothing should have been sent");
}

// --- Case 7: the lookup itself fails (a real network error, not a 404). ---

#[test]
fn case7_auto_falls_back_to_l1_when_the_lookup_itself_fails() {
    // Auto must not block a payment on a lookup outage - falls back to L1.
    let stub = Arc::new(RouteStub { lookup_network_error: true, ..RouteStub::new() });
    let client = make_client(&stub);

    let transfer = client.send(CHAIN, "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH", "1", None, None, None, false, None).expect("send");

    let tx = stub.sent_tx(0);
    assert_eq!(tx["$entry"].as_str(), Some("sign"), "{tx}");
    assert_eq!(transfer.settled_on, Some(SettledOn::L1));
}

#[test]
fn case7_ledger_never_downgrades_on_a_lookup_outage() {
    // Ledger never silently downgrades to L1 - the same failure throws.
    let stub = Arc::new(RouteStub { lookup_network_error: true, ..RouteStub::new() });
    let client = make_client(&stub);

    client
        .send(CHAIN, "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH", "1", None, Some(Settlement::Ledger), None, false, None)
        .expect_err("Settlement::Ledger must rethrow a lookup outage instead of falling back");
    assert_eq!(stub.sent_count(), 0);
}

// --- Case 8: the address resolves, but the wallet's owner was recovered. ---

#[test]
fn case8_auto_falls_back_to_l1_when_the_owner_was_recovered() {
    let new_identity = "c".repeat(64);
    let stub = Arc::new(RouteStub {
        lookup_status: 200,
        lookup_body: r#"{"id":"W","owner":"B"}"#.to_string(),
        post_responder: Some(Box::new(move |_tx, call_index| {
            if call_index == 1 {
                (0, vec![format!("Identity recovered - new identity is {new_identity}")])
            } else {
                (1, Vec::new())
            }
        })),
        ..RouteStub::new()
    });
    let client = make_client(&stub);

    let transfer = client.send(CHAIN, "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH", "1", None, None, None, false, None).expect("send");

    assert_eq!(
        stub.sent_count(),
        2,
        "exactly two transactions were expected: the ledger credit, then the L1 fallback"
    );
    assert_eq!(stub.sent_tx(0)["$entry"].as_str(), Some("transfer"), "the first attempt is the ledger credit");
    assert_eq!(stub.sent_tx(1)["$entry"].as_str(), Some("sign"), "the second attempt is the L1 fallback");
    assert_eq!(transfer.settled_on, Some(SettledOn::L1));
}

#[test]
fn case8_ledger_rethrows_the_recovered_identity_refusal() {
    let new_identity = "c".repeat(64);
    let stub = Arc::new(RouteStub {
        lookup_status: 200,
        lookup_body: r#"{"id":"W","owner":"B"}"#.to_string(),
        post_responder: Some(Box::new(move |_tx, _call_index| {
            (0, vec![format!("Identity recovered - new identity is {new_identity}")])
        })),
        ..RouteStub::new()
    });
    let client = make_client(&stub);

    let error = client
        .send(CHAIN, "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH", "1", None, Some(Settlement::Ledger), None, false, None)
        .expect_err("Settlement::Ledger must rethrow the recovered-identity refusal");
    assert!(error.message.contains("Identity recovered"), "{}", error.message);
    assert_eq!(stub.sent_count(), 1, "no L1 fallback should have been attempted");
}

// -- Gateway failover on the checked (status-sensitive) lookup path. Per the
// port brief's controller notes: a port that stopped at the first non-2xx
// failed review. --------------------------------------------------------

/// A one-shot HTTP server: accepts exactly one connection, ignores the
/// request beyond reading it off the socket, and answers with a fixed
/// status/body. No HTTP test-server crate is in this SDK's dependency
/// graph, and these two tests need nothing more elaborate than a single
/// synchronous request/response.
fn one_shot_server(status: u16, body: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let reason = match status {
                200 => "OK",
                404 => "Not Found",
                500 => "Internal Server Error",
                _ => "Status",
            };
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body,
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });
    format!("http://{addr}")
}

#[test]
fn get_checked_advances_past_a_404_to_the_next_gateway() {
    let first = one_shot_server(404, r#"{"status":404,"error":"not found"}"#);
    let second = one_shot_server(200, r#"{"id":"W","owner":"B"}"#);

    let transport = HttpTransport::new(vec![first, second], None).expect("transport");
    let response = transport
        .get_checked("/wallets/by-address/TRX-NILE/0xdead")
        .expect("a 404 from the first gateway must not stop failover to the second");
    assert!(
        response.body.contains("\"owner\":\"B\""),
        "did not resolve from the second gateway: {}",
        response.body
    );
}

#[test]
fn get_checked_surfaces_the_last_status_once_every_gateway_has_failed() {
    // 500 then 404 must be reported as not-found - the LAST status, not the
    // first, and not a generic transport failure either.
    let first = one_shot_server(500, "");
    let second = one_shot_server(404, r#"{"status":404,"error":"not found"}"#);

    let transport = HttpTransport::new(vec![first, second], None).expect("transport");
    let error = transport
        .get_checked("/wallets/by-address/TRX-NILE/0xdead")
        .expect_err("every gateway failed - must surface an error");
    assert_eq!(
        error.status,
        Some(404),
        "must carry the LAST gateway's status (404), not the first gateway's 500: {error}"
    );
}
