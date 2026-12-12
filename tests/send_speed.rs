//! `Client::send`'s payout speed: parsed and refused before anything goes out,
//! reported on an L1 withdrawal's result, and - only when the caller chose one
//! explicitly - recorded with Varnir's API by a signed, best-effort
//! `POST /api/withdrawals/speed` that can never fail the send.
//!
//! Ported from the TypeScript reference's
//! the TypeScript SDK's `test/send-speed.test.ts`. No network access except
//! one test against a local socket: every other request is answered by the
//! `SpeedStub` below.
//!
//! Deviations, each forced by the language rather than chosen:
//! - `send` takes `Option<PayoutSpeed>`, a closed enum, so an unknown speed
//!   cannot reach it. The "unknown value -> VALIDATION, nothing sent" cases
//!   are therefore checked at the one place text becomes a speed,
//!   `PayoutSpeed::parse` / `str::parse`.
//! - The reference's "an attached apiKey does not replace the ledger key"
//!   case has no counterpart: a Rust `Client` holds exactly one key. That the
//!   record is signed by the identity's own key is checked on every explicit
//!   send instead.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use varnir_sdk::{
    compute_identity, generate_key, verify_payload, Base, Client, ClientOptions, ErrorCode,
    HttpTransport, PayoutSpeed, Request, Response, SettledOn, Transport, VarnirError, Verb,
    PAYOUT_SPEEDS,
};

const TRANSFER_CONTRACT: &str = "088067b4445fe980865ae3c7fcf20564580abe0ca3f08bf123719c4a75611d1f";
const CHAIN: &str = "niles";
const EXTERNAL_ADDRESS: &str = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH";
const API: &str = "http://api.invalid";
const ROUTE_TAG: &str = "POST /api/withdrawals/speed";

fn umid() -> String {
    "a".repeat(64)
}

fn proposal_stream() -> String {
    "b".repeat(64)
}

fn recipient_identity() -> String {
    "f".repeat(64)
}

#[derive(Clone, Copy)]
enum SpeedReply {
    Status(u16),
    NetworkError,
}

/// Routes every request by shape:
///  - `.../wallets/by-address/...`: 404 (not a Varnir address, so L1)
///  - `/api/withdrawals/speed`: captured in `speed_calls`, answered from
///    `speed_replies` in order (the last reply repeats)
///  - a POST carrying `$tx`: captured in `sent`; answered with the umid, plus
///    a new proposal stream when `proposal` is set
///  - `/console/stream/<proposal>`: a treasury proposal document
///  - anything else: a benign empty answer
struct SpeedStub {
    speed_replies: Vec<SpeedReply>,
    proposal: bool,
    sent: Mutex<Vec<serde_json::Value>>,
    speed_calls: Mutex<Vec<Request>>,
}

impl SpeedStub {
    fn new(speed_replies: Vec<SpeedReply>) -> Arc<Self> {
        Arc::new(Self { speed_replies, proposal: false, sent: Mutex::default(), speed_calls: Mutex::default() })
    }

    fn with_proposal() -> Arc<Self> {
        Arc::new(Self {
            speed_replies: vec![SpeedReply::Status(200)],
            proposal: true,
            sent: Mutex::default(),
            speed_calls: Mutex::default(),
        })
    }

    fn speed_calls(&self) -> Vec<Request> {
        self.speed_calls.lock().unwrap().clone()
    }

    fn sent(&self) -> Vec<serde_json::Value> {
        self.sent.lock().unwrap().clone()
    }
}

impl Transport for SpeedStub {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        let json = |status: u16, body: serde_json::Value| Ok(Response { status, body: body.to_string() });

        if request.path == "/api/withdrawals/speed" {
            let index = {
                let mut calls = self.speed_calls.lock().unwrap();
                calls.push(request.clone());
                calls.len() - 1
            };
            let reply = self.speed_replies[index.min(self.speed_replies.len() - 1)];
            return match reply {
                SpeedReply::NetworkError => Err(VarnirError::unreachable("scanner down (simulated)")),
                SpeedReply::Status(status) => json(status, serde_json::json!({"ok": status < 300})),
            };
        }
        if request.path.contains("/wallets/by-address/") {
            return json(404, serde_json::json!({"status": 404, "error": "not found"}));
        }
        if let Some(body) = request.body.as_deref().filter(|body| body.contains("$tx")) {
            self.sent.lock().unwrap().push(serde_json::from_str(body).expect("posted body is JSON"));
            let new = if self.proposal {
                serde_json::json!([{"id": proposal_stream(), "name": "proposal"}])
            } else {
                serde_json::json!([])
            };
            return json(200, serde_json::json!({"$umid": umid(), "$summary": {"commit": 1}, "$streams": {"new": new, "updated": []}}));
        }
        if request.path == format!("/console/stream/{}", proposal_stream()) {
            return json(
                200,
                serde_json::json!({
                    "requiresTreasury": true,
                    "umid": umid(),
                    "request": {"network": "TRX-NILE", "token": "#native", "amount": "1000000", "to": EXTERNAL_ADDRESS},
                    "approved": null,
                    "expiresAt": "2099-01-01T00:00:00.000Z",
                }),
            );
        }
        json(200, serde_json::json!({"tokens": {}}))
    }
}

struct Shared(Arc<SpeedStub>);

impl Transport for Shared {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        self.0.send(request)
    }
}

/// A freshly generated key and the identity it mints - so "signed by the
/// identity's own onboarding key" is a real check, not a fixture agreeing
/// with itself.
struct Own {
    public_key: String,
    private_key: String,
    identity: String,
}

fn own() -> Own {
    let key = generate_key(None).expect("generate");
    let identity = compute_identity(&key.public_key).expect("identity");
    Own { public_key: key.public_key, private_key: key.private_key, identity }
}

fn client_for(own: &Own, transport: Box<dyn Transport>, api: Option<&str>) -> Client {
    let mut options = ClientOptions::new(own.identity.clone(), own.private_key.clone());
    options.gateways = vec!["http://g.invalid".to_string()];
    options.api_base_url = api.map(str::to_string);
    options.transfer_contract = Some(TRANSFER_CONTRACT.to_string());
    options.transport = Some(transport);
    let mut client = Client::new(options).expect("client");
    // The 2 s production delay would make the retry cases slow.
    client.set_withdrawal_speed_retry_delay(Duration::from_millis(5));
    client
}

fn send_with(
    stub: &Arc<SpeedStub>,
    to: &str,
    speed: Option<PayoutSpeed>,
) -> (Own, Result<varnir_sdk::SendResult, VarnirError>) {
    let own = own();
    let client = client_for(&own, Box::new(Shared(Arc::clone(stub))), Some(API));
    let result = client.send(CHAIN, to, "1", None, None, None, false, speed);
    (own, result)
}

fn header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request.headers.iter().find(|(key, _)| key == name).map(|(_, value)| value.as_str())
}

// --- The enum and its text form. ---

#[test]
fn payout_speeds_are_the_three_in_picker_order() {
    let names: Vec<&str> = PAYOUT_SPEEDS.iter().map(PayoutSpeed::as_str).collect();
    assert_eq!(names, ["economy", "standard", "instant"]);
    assert_eq!(PayoutSpeed::default(), PayoutSpeed::Economy);
    for speed in PAYOUT_SPEEDS {
        assert_eq!(PayoutSpeed::parse(speed.as_str()).unwrap(), speed);
        assert_eq!(speed.as_str().parse::<PayoutSpeed>().unwrap(), speed);
        assert_eq!(speed.to_string(), speed.as_str());
    }
}

#[test]
fn an_unknown_speed_is_a_validation_error() {
    for bad in ["fast", "ECONOMY", "", " economy", "warp"] {
        let error = PayoutSpeed::parse(bad).expect_err(bad);
        assert_eq!(error.code, ErrorCode::Validation, "{bad:?}: {}", error.message);
        assert!(error.message.contains("speed"), "{}", error.message);
        assert!(error.message.contains("Nothing was sent"), "{}", error.message);
        assert_eq!(bad.parse::<PayoutSpeed>().unwrap_err().code, ErrorCode::Validation);
    }
}

// --- Omitted: no extra request, speed defaults to economy, speed_recorded unset. ---

#[test]
fn an_omitted_speed_defaults_to_economy_and_sends_nothing_extra() {
    let stub = SpeedStub::new(vec![SpeedReply::Status(200)]);
    let (_, result) = send_with(&stub, EXTERNAL_ADDRESS, None);
    let result = result.expect("send");
    assert_eq!(result.settled_on, Some(SettledOn::L1));
    assert_eq!(result.umid, umid());
    assert_eq!(result.speed, Some(PayoutSpeed::Economy));
    assert!(stub.speed_calls().is_empty(), "an omitted speed must send no speed request");
    assert_eq!(result.speed_recorded, None);
}

// --- Explicit: exactly one signed POST, body {umid, speed}. ---

#[test]
fn an_explicit_speed_is_recorded_by_one_signed_post() {
    for speed in PAYOUT_SPEEDS {
        let stub = SpeedStub::new(vec![SpeedReply::Status(200)]);
        let (own, result) = send_with(&stub, EXTERNAL_ADDRESS, Some(speed));
        let result = result.expect("send");
        assert_eq!(result.umid, umid());
        assert_eq!(result.speed, Some(speed), "{speed}");
        assert_eq!(result.speed_recorded, Some(true), "{speed}");

        let calls = stub.speed_calls();
        assert_eq!(calls.len(), 1, "{speed}: exactly one speed request");
        let call = &calls[0];
        assert_eq!(call.verb, Verb::Post);
        assert_eq!(call.base, Base::Api);
        assert_eq!(call.path, "/api/withdrawals/speed");
        let body = call.body.as_deref().expect("a body");
        assert_eq!(body, format!(r#"{{"umid":"{}","speed":"{}"}}"#, umid(), speed.as_str()));
        assert_eq!(header(call, "content-type"), Some("application/json"));
        assert_eq!(call.timeout, Some(Duration::from_secs(10)), "10 s per attempt");

        let public_key = header(call, "X-Varnir-Api-Key").expect("api key header");
        let timestamp = header(call, "X-Varnir-Timestamp").expect("timestamp header");
        let signature = header(call, "X-Varnir-Signature").expect("signature header");
        assert_eq!(public_key, own.public_key, "signed with the identity's own key");
        assert_eq!(compute_identity(public_key).unwrap(), own.identity);
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let stamped: i64 = timestamp.parse().expect("timestamp is ms digits");
        assert!((now_ms - stamped).abs() < 60_000, "timestamp is current ms: {timestamp}");
        assert!(
            verify_payload(&format!("{ROUTE_TAG}\n{timestamp}\n{body}"), signature, public_key),
            "{speed}: the signature verifies over route tag, timestamp and body"
        );
        assert!(
            !verify_payload(&format!("POST /api/invoices\n{timestamp}\n{body}"), signature, public_key),
            "{speed}: the signature must not verify under another route tag"
        );

        let sent = stub.sent();
        assert_eq!(sent.len(), 1);
        assert!(!sent[0].to_string().contains("speed"), "the speed is never in the signed $tx");
    }
}

#[test]
fn the_tx_is_identical_with_and_without_a_speed() {
    let without = SpeedStub::new(vec![SpeedReply::Status(200)]);
    let with = SpeedStub::new(vec![SpeedReply::Status(200)]);
    let own = own();
    for (stub, speed) in [(&without, None), (&with, Some(PayoutSpeed::Instant))] {
        let client = client_for(&own, Box::new(Shared(Arc::clone(stub))), Some(API));
        client.send(CHAIN, EXTERNAL_ADDRESS, "1", None, None, None, false, speed).expect("send");
    }
    let strip = |mut tx: serde_json::Value| {
        tx["$tx"]["$expire"] = serde_json::Value::Null;
        tx["$sigs"] = serde_json::Value::Null;
        tx
    };
    assert_eq!(strip(without.sent()[0].clone()), strip(with.sent()[0].clone()));
}

// --- Retries. ---

#[test]
fn a_503_then_200_is_retried_once_and_recorded() {
    let stub = SpeedStub::new(vec![SpeedReply::Status(503), SpeedReply::Status(200)]);
    let (_, result) = send_with(&stub, EXTERNAL_ADDRESS, Some(PayoutSpeed::Instant));
    let result = result.expect("send");
    let calls = stub.speed_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(result.speed_recorded, Some(true));
    assert_eq!(calls[0].body, calls[1].body, "the retry carries the same body");
}

#[test]
fn two_503s_give_up_after_one_retry() {
    let stub = SpeedStub::new(vec![SpeedReply::Status(503)]);
    let (_, result) = send_with(&stub, EXTERNAL_ADDRESS, Some(PayoutSpeed::Instant));
    let result = result.expect("the send still succeeds");
    assert_eq!(stub.speed_calls().len(), 2, "exactly two attempts");
    assert_eq!(result.speed_recorded, Some(false));
    assert_eq!(result.speed, Some(PayoutSpeed::Instant));
}

#[test]
fn any_other_refusal_is_given_up_at_once() {
    for status in [429, 401, 400, 500] {
        let stub = SpeedStub::new(vec![SpeedReply::Status(status)]);
        let (_, result) = send_with(&stub, EXTERNAL_ADDRESS, Some(PayoutSpeed::Standard));
        let result = result.expect("the send still succeeds");
        assert_eq!(stub.speed_calls().len(), 1, "{status}: one attempt, no retry");
        assert_eq!(result.speed_recorded, Some(false), "{status}");
        assert_eq!(result.umid, umid());
    }
}

#[test]
fn a_network_error_never_fails_the_send() {
    let stub = SpeedStub::new(vec![SpeedReply::NetworkError]);
    let (_, result) = send_with(&stub, EXTERNAL_ADDRESS, Some(PayoutSpeed::Standard));
    let result = result.expect("the send still succeeds");
    assert_eq!(result.settled_on, Some(SettledOn::L1));
    assert_eq!(result.speed_recorded, Some(false));
    assert_eq!(stub.speed_calls().len(), 2, "retried once");

    let stub = SpeedStub::new(vec![SpeedReply::NetworkError, SpeedReply::Status(200)]);
    let (_, result) = send_with(&stub, EXTERNAL_ADDRESS, Some(PayoutSpeed::Standard));
    assert_eq!(result.expect("send").speed_recorded, Some(true));
}

#[test]
fn no_api_base_url_reports_unrecorded_without_failing_the_send() {
    let stub = SpeedStub::new(vec![SpeedReply::Status(200)]);
    let own = own();
    let client = client_for(&own, Box::new(Shared(Arc::clone(&stub))), None);
    let result = client
        .send(CHAIN, EXTERNAL_ADDRESS, "1", None, None, None, false, Some(PayoutSpeed::Instant))
        .expect("send");
    assert_eq!(result.speed, Some(PayoutSpeed::Instant));
    assert_eq!(result.speed_recorded, Some(false));
    assert!(stub.speed_calls().is_empty());
}

// --- Held for co-sign, and ledger settlement: no speed, no request. ---

#[test]
fn a_held_proposal_carries_no_speed_and_records_nothing() {
    let stub = SpeedStub::with_proposal();
    let (_, result) = send_with(&stub, EXTERNAL_ADDRESS, Some(PayoutSpeed::Instant));
    let result = result.expect("send");
    assert_eq!(result.proposal.as_ref().map(|p| p.id.clone()), Some(proposal_stream()));
    assert!(stub.speed_calls().is_empty());
    assert_eq!(result.speed, None);
    assert_eq!(result.speed_recorded, None);
}

#[test]
fn a_ledger_settlement_ignores_the_speed() {
    let stub = SpeedStub::new(vec![SpeedReply::Status(200)]);
    let (_, result) = send_with(&stub, &recipient_identity(), Some(PayoutSpeed::Instant));
    let result = result.expect("send");
    assert_eq!(result.settled_on, Some(SettledOn::Ledger));
    assert!(stub.speed_calls().is_empty());
    assert_eq!(result.speed, None);
    assert_eq!(result.speed_recorded, None);
}

// --- Over a real socket: HttpTransport must hand back the 503 itself. ---

/// Answers `statuses.len()` connections in turn with those statuses,
/// recording each request's raw text.
fn sequence_server(statuses: Vec<u16>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    thread::spawn(move || {
        for status in statuses {
            let Ok((mut stream, _)) = listener.accept() else { return };
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            // Read the head, then exactly Content-Length bytes of body.
            loop {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw).to_string();
                if let Some(end) = text.find("\r\n\r\n") {
                    let length = text
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length").then(|| value.trim().parse::<usize>().ok())?
                        })
                        .unwrap_or(0);
                    if raw.len() >= end + 4 + length {
                        break;
                    }
                }
            }
            log.lock().unwrap().push(String::from_utf8_lossy(&raw).to_string());
            let body = r#"{"ok":true}"#;
            let response = format!(
                "HTTP/1.1 {status} Status\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });
    (format!("http://{addr}"), seen)
}

/// Gateway traffic goes to the stub; `/api/...` goes over a real socket
/// through `HttpTransport`.
struct GatewayStubApiHttp {
    stub: Arc<SpeedStub>,
    http: HttpTransport,
}

impl Transport for GatewayStubApiHttp {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        match request.base {
            Base::Api => self.http.send(request),
            Base::Gateway => self.stub.send(request),
        }
    }

    fn send_all(&self, request: &Request) -> Vec<Result<Response, VarnirError>> {
        match request.base {
            Base::Api => self.http.send_all(request),
            Base::Gateway => vec![self.stub.send(request)],
        }
    }
}

#[test]
fn over_http_a_503_is_retried_and_the_same_body_is_sent_twice() {
    let (api, seen) = sequence_server(vec![503, 200]);
    let own = own();
    let transport = GatewayStubApiHttp {
        stub: SpeedStub::new(vec![SpeedReply::Status(200)]),
        http: HttpTransport::new(vec![], Some(api.clone())).expect("transport"),
    };
    let client = client_for(&own, Box::new(transport), Some(&api));
    let result = client
        .send(CHAIN, EXTERNAL_ADDRESS, "1", None, None, None, false, Some(PayoutSpeed::Standard))
        .expect("send");
    assert_eq!(result.speed_recorded, Some(true));

    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "one 503, one retry");
    let expected_body = format!(r#"{{"umid":"{}","speed":"standard"}}"#, umid());
    for raw in &seen {
        assert!(raw.starts_with("POST /api/withdrawals/speed HTTP/1.1\r\n"), "{raw}");
        assert!(raw.ends_with(&expected_body), "{raw}");
        assert!(raw.to_ascii_lowercase().contains("content-type: application/json"), "{raw}");
    }
}

#[test]
fn over_http_a_500_is_not_mistaken_for_a_503() {
    // `HttpTransport::send` reports any 5xx as "unreachable"; the record must
    // see the real status, so a 500 is one attempt and no retry.
    let (api, seen) = sequence_server(vec![500, 200]);
    let own = own();
    let transport = GatewayStubApiHttp {
        stub: SpeedStub::new(vec![SpeedReply::Status(200)]),
        http: HttpTransport::new(vec![], Some(api.clone())).expect("transport"),
    };
    let client = client_for(&own, Box::new(transport), Some(&api));
    let result = client
        .send(CHAIN, EXTERNAL_ADDRESS, "1", None, None, None, false, Some(PayoutSpeed::Economy))
        .expect("send");
    assert_eq!(result.speed_recorded, Some(false));
    assert_eq!(seen.lock().unwrap().len(), 1, "a 500 is given up at once");
}
