//! What each client method SENDS, pinned to the recorded vectors.
//!
//! `core.json` pins what this SDK computes. It says nothing about what goes
//! on the wire, and that gap is not theoretical: two ports shipped
//! `getBalances` against `/api/balances/{identity}`, an endpoint that does
//! not exist, and their tests passed because a fake transport returned a
//! plausible response and nothing ever looked at the path.
//!
//! So this drives every method through a fake transport that records the
//! REQUEST - verb, base, path, body and header names - and asserts it
//! against `tests/vectors/requests.json`, which was recorded from the
//! TypeScript reference client. The body is compared as BYTES, after the
//! same normalisation the recorder applies, so field order inside `$tx` -
//! which is the signed message - is part of what is checked.
//!
//! The file is iterated rather than a hand-written list: a recorded method
//! that nobody ported is a failing test here, not silence.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use activeledger::canonical::{self, Object, Value};
use varnir_sdk::json::parse_ordered;
use varnir_sdk::transactions;
use varnir_sdk::{
    AddKeyOptions, AddKeyRole, ApprovalThreshold, AssetRule, CheckDepth, CheckSize, CheckWalletOptions, Client,
    ClientOptions, Leg, NewInvoiceWallets, NewScannerInvoice, Order, OrderLeg, QuoteWalletCheckOptions,
    Request, Response, SignedOrder, SpendPolicy, SwapLeg, Transport, VarnirError,
};

/// The recorder's own fixtures. The identities have to match it exactly:
/// they are substituted back out of the captured path and body, including
/// where the identity is a `$sigs` KEY.
const IDENTITY: &str = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256";
const OTHER: &str = "9a1d4c0f7b23e8d6a5c4b3920e1f8d7c6b5a49382716f0e9d8c7b6a5948372f1";
const PRIVATE_KEY: &str = "0xe01fea8a48e2854fdd0255c12b1d704967d9401f11c3f4980006ced8977574dc";
const PUBLIC_KEY: &str = "0x02a1633cafcc01ebfb6d78e39f687a1f0995c62fc95f51ead10a02ee0be551b5dc";
const ADDRESS: &str = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH";
const VARNIR_ADDRESS: &str = "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7";
const CHAIN: &str = "niles";
const ORDER_EXPIRE: i64 = 1_800_000_000_000;
/// The umid the recorder's stub answers the explicit-speed withdrawal with.
const SPEED_UMID: &str = "c0ffee0000000000000000000000000000000000000000000000000000000000";

/// The testnet deployment the recorder ran against.
const NAMESPACE: &str = "varnir";
const CRYPTO_TRANSFER: &str = "088067b4445fe980865ae3c7fcf20564580abe0ca3f08bf123719c4a75611d1f";
const KEYS: &str = "b6270b7200a7deefdd568a2cb174f5658af5756b021adc67a6dd7e958e8994c1";
const SWAP: &str = "0a1bfa700f4d0798442c985c6b677a2819e3c67250fda438bca377c4fb7dff29";
const ASSIGN_OWNER: &str = "fd9e832e1169d5fb1aa7a591cdbd8bb74dff7addde4e26176bf21f6569ef8e64";
const TOKEN_REGISTRY: &str = "cfc6d4133fbe5ea99762c7b8dd9925074b158bf3ad24dc88cd2c5113f2dc02c0";

/// A transaction the ledger committed, with no streams created - so nothing
/// follows it up with a proposal read.
const COMMITTED: &str = r#"{"$summary":{"total":4,"vote":4,"commit":1,"errors":[]},"$streams":{"new":[]},"$umid":"UMID1"}"#;
/// A transaction the ledger refused. Used where the recorder's own stub
/// threw before the method could do anything further.
const REJECTED: &str = r#"{"$summary":{"total":4,"vote":0,"commit":0,"errors":["Balance Too Low"]}}"#;

/// Vectors with no test case here, each with the reason.
///
/// EMPTY, and it should stay that way: an entry is an admission that a
/// recorded request is unverified. Anything added needs a reason that says
/// why the method cannot be driven, not why it was inconvenient.
const NOT_DRIVEN: &[(&str, &str)] = &[];

/// Methods whose reference issues the SAME request twice, which the recorder
/// deduplicates: the captured requests are deduplicated the same way for
/// these only. `speedUpTransfer` on a ledger hold reads the hold stream for
/// the active check, then again for its recipient; `results.json` pins both
/// reads (`speedUpTransfer: l2 names its recipient`).
const REPEATS_A_READ: &[&str] = &["speedUpTransfer.l2"];

/// The recorder's other fixtures, from generate-requests.ts.
const RECOVERY: &str = "23e033bbba208de4a7ce51f27a23ee299909847ff0f5f4f4eb5445c379f2ce79";
const TENANTS: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const PLANS: &str = "76f193e869e21934868647c20411a7bf168eda74da82e4635e677e479ec35420";
const PLANS_CONFIG: &str = "838429b38548b2847e0cc8e2f574c7cff0ef3af065e9289dc928851384dc08ab";
const API_PRIVATE_KEY: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";
const CHECK_ID: &str = "0123456789abcdef0123456789abcdef";
const HOLD_UNTIL: &str = "2099-01-01T00:00:00.000Z";

// -- the fake ------------------------------------------------------------

/// A real [`Transport`], not a mock of HTTP.
///
/// It records the request the client built and hands back a canned answer.
/// Nothing is stubbed below the client's own code, so what is asserted is
/// exactly what a node would have received.
struct FakeTransport {
    captured: Arc<Mutex<Vec<Request>>>,
    reply: Box<dyn Fn(&Request) -> Response + Send + Sync>,
}

impl Transport for FakeTransport {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        self.captured.lock().unwrap().push(request.clone());
        Ok((self.reply)(request))
    }

    /// A node read (an on-ledger transfer's own-stream read, tag-free fees B7) is recorded like any request; the
    /// answer is not a stream list, so the node gives no answer, as the reference's recorder answers it.
    fn send_to_node(&self, _node: &str, request: &Request) -> Result<Response, VarnirError> {
        self.captured.lock().unwrap().push(request.clone());
        if request.path == "/a/stream" {
            return Err(VarnirError::unreachable("recorded"));
        }
        Ok((self.reply)(request))
    }
}

fn ok(body: &str) -> Response {
    Response { status: 200, body: body.to_string() }
}

fn client_with(
    reply: impl Fn(&Request) -> Response + Send + Sync + 'static,
) -> (Client, Arc<Mutex<Vec<Request>>>) {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let mut options = ClientOptions::new(IDENTITY, PRIVATE_KEY);
    options.gateways = vec!["https://gateway.test".to_string()];
    options.ledger_nodes = (1..=4).map(|n| format!("https://node{n}-testnet.varnir.site")).collect();
    options.api_base_url = Some("https://api.test".to_string());
    options.namespace = NAMESPACE.to_string();
    options.transfer_contract = Some(CRYPTO_TRANSFER.to_string());
    options.keys_contract = Some(KEYS.to_string());
    options.swap_contract = Some(SWAP.to_string());
    options.assign_owner_contract = Some(ASSIGN_OWNER.to_string());
    options.token_registry_stream = Some(TOKEN_REGISTRY.to_string());
    options.recovery_contract = Some(RECOVERY.to_string());
    options.tenants_contract = Some(TENANTS.to_string());
    options.plans_contract = Some(PLANS.to_string());
    options.plans_config = Some(PLANS_CONFIG.to_string());
    options.transport = Some(Box::new(FakeTransport {
        captured: Arc::clone(&captured),
        reply: Box::new(reply),
    }));
    (Client::new(options).expect("client"), captured)
}

/// The order book's two reads: `/book/orders` answered with something that is
/// not a list (as an older gateway does), so `/orders` is read too - the
/// fallback every recorded book read shows.
fn book_reply(request: &Request) -> Option<Response> {
    match request.path.as_str() {
        "/book/orders" => Some(ok(r#"{"error":"LEVEL_NOT_FOUND"}"#)),
        "/orders" => Some(ok("[]")),
        _ => None,
    }
}

/// `book_reply`, and `body` for everything else.
fn book_then(body: &'static str) -> impl Fn(&Request) -> Response + Send + Sync + 'static {
    move |request: &Request| book_reply(request).unwrap_or_else(|| ok(body))
}

// -- what a recorded request looks like -----------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    verb: String,
    base: String,
    path: String,
    body: Option<String>,
    /// Names only. The values carry signatures and timestamps.
    headers: Vec<String>,
    /// Which key `X-Varnir-Api-Key` names - `{ownKey}` or `{apiKey}` - for
    /// the vectors that record it (useApiKey / useOwnKey); `None` otherwise.
    api_key: Option<String>,
}

fn substitute(text: &str) -> String {
    text.replace(IDENTITY, "{identity}").replace(OTHER, "{other}")
}

fn seen_from(request: &Request) -> Seen {
    // A node read names its own User-Agent on purpose (Cloudflare refuses a default agent); the reference's fetch adds
    // its agent itself, so the vector does not list it.
    let node_read = request.path == "/a/stream";
    let mut headers: Vec<String> =
        request.headers.iter().map(|(name, _)| name.clone()).filter(|n| !(node_read && n == "user-agent")).collect();
    headers.sort();
    Seen {
        verb: request.verb.as_str().to_string(),
        base: request.base.as_str().to_string(),
        path: substitute(&request.path),
        body: request.body.as_deref().map(|body| {
            // The identities are substituted in the RAW TEXT before parsing,
            // exactly as the recorder does it - one of them is a `$sigs` key,
            // and the keying rule is precisely the sort of thing a port gets
            // subtly wrong.
            let parsed = parse_ordered(&substitute(body)).expect("the captured body is not JSON");
            canonical::to_string(&normalise(&parsed, None)).expect("serialising the captured body")
        }),
        headers,
        api_key: request.headers.iter().find(|(name, _)| name == "X-Varnir-Api-Key").map(|(_, value)| {
            if *value == own_public_key() {
                "{ownKey}".to_string()
            } else if *value == api_public_key() {
                "{apiKey}".to_string()
            } else {
                value.clone()
            }
        }),
    }
}

fn public_key_of(private_key: &str) -> String {
    let mut options = ClientOptions::new(IDENTITY, private_key);
    options.gateways = vec!["https://gateway.test".to_string()];
    Client::new(options).expect("client").public_key
}

fn own_public_key() -> String {
    public_key_of(PRIVATE_KEY)
}

fn api_public_key() -> String {
    public_key_of(API_PRIVATE_KEY)
}

/// Replaces the parts of a body that change every run, exactly as
/// `generate-requests.ts` does.
///
/// Everything it does NOT touch - field names, field ORDER, and which fields
/// are present at all - is the contract.
fn normalise(value: &Value, key: Option<&str>) -> Value {
    match key {
        // Every signature over a body that contains a timestamp.
        Some("$sigs") => {
            if let Value::Object(sigs) = value {
                let mut out = Object::new();
                for name in sigs.keys() {
                    out.insert(name.clone(), Value::String("{sig}".to_string()));
                }
                return Value::Object(out);
            }
        }
        Some("$expire") | Some("expire") | Some("expireMs") => {
            return Value::String("{expire}".to_string())
        }
        Some("salt") => return Value::String("{salt}".to_string()),
        Some("sig") => return Value::String("{sig}".to_string()),
        Some("orderHash") => return Value::String("{orderHash}".to_string()),
        _ => {}
    }
    match value {
        Value::Array(items) => Value::Array(items.iter().map(|item| normalise(item, None)).collect()),
        Value::Object(object) => {
            let mut out = Object::new();
            for name in object.keys() {
                out.insert(name.clone(), normalise(object.get(name).unwrap(), Some(name)));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn text(value: Option<&Value>) -> Option<&str> {
    match value {
        Some(Value::String(text)) => Some(text),
        _ => None,
    }
}

/// The vectors, grouped by the method that produced them, in file order.
///
/// Parsed with the crate's own ordered reader rather than `serde_json`: the
/// expected bodies are compared as bytes, so sorting their keys on the way
/// in would quietly make the field-order check meaningless.
fn vectors() -> Vec<(String, Vec<Seen>)> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/requests.json");
    let raw = std::fs::read_to_string(path).expect("request vectors missing - run ./copy-vectors.sh");
    let Value::Object(file) = parse_ordered(&raw).expect("request vectors unreadable") else {
        panic!("the vectors file is not an object");
    };
    let Some(Value::Array(entries)) = file.get("requests") else {
        panic!("the vectors file carries no requests");
    };
    assert!(!entries.is_empty(), "vectors loaded but empty");

    let mut order: Vec<String> = Vec::new();
    let mut grouped: BTreeMap<String, Vec<Seen>> = BTreeMap::new();
    for entry in entries {
        let Value::Object(entry) = entry else { panic!("a vector is not an object") };
        let method = text(entry.get("method")).expect("a vector has no method").to_string();
        let seen = Seen {
            verb: text(entry.get("verb")).expect("verb").to_string(),
            base: text(entry.get("base")).expect("base").to_string(),
            path: text(entry.get("path")).expect("path").to_string(),
            body: entry
                .get("body")
                .map(|body| canonical::to_string(body).expect("serialising a vector body")),
            headers: match entry.get("headers") {
                Some(Value::Array(names)) => {
                    names.iter().filter_map(|n| text(Some(n)).map(str::to_string)).collect()
                }
                _ => Vec::new(),
            },
            api_key: text(entry.get("apiKeyHeader")).map(str::to_string),
        };
        if !grouped.contains_key(&method) {
            order.push(method.clone());
        }
        grouped.entry(method).or_default().push(seen);
    }
    order
        .into_iter()
        .map(|method| {
            let entries = grouped.remove(&method).unwrap();
            (method, entries)
        })
        .collect()
}

// -- driving every method -------------------------------------------------

/// One method's captured requests, in the order it issued them.
fn drive(method: &str) -> Option<Vec<Seen>> {
    let leg = || OrderLeg::native(CHAIN, "1.5");
    let captured = match method {
        "getIdentityStream" => {
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.get_identity_stream();
            seen
        }
        "identityExists" => {
            let (client, seen) = client_with(|_| ok(r#"{"exists":true}"#));
            assert!(client.identity_exists());
            seen
        }
        "listTokens" => {
            let (client, seen) = client_with(|_| ok(r#"{"tokens":{}}"#));
            let _ = client.list_tokens();
            seen
        }
        "getToken" => {
            let (client, seen) = client_with(|_| ok(r#"{"tokens":{}}"#));
            let _ = client.get_token("TRX-NILE", "0xabc");
            seen
        }
        "listTransactions" => {
            let (client, seen) = client_with(|_| ok("[]"));
            let _ = client.list_transactions(None, None, None);
            seen
        }
        "getTransfer" => {
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.get_transfer("UMID123");
            seen
        }
        "getTransferProposal" => {
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.get_transfer_proposal("PROP123");
            seen
        }
        "listPendingApprovals" => {
            // No `pendingTreasury` on the stream, so nothing is followed up -
            // the same single read the recorder captured.
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.list_pending_approvals();
            seen
        }
        "listLedgerKeys" => {
            let (client, seen) = client_with(|request| {
                if request.path.contains("%3Astream") {
                    ok(r#"{"authorities":[]}"#)
                } else {
                    ok("{}")
                }
            });
            let _ = client.list_ledger_keys();
            seen
        }
        "getOrderBook" => {
            let (client, seen) = client_with(book_then("[]"));
            let _ = client.get_order_book();
            seen
        }
        "getDeposit" => {
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.get_deposit(CHAIN, "TXHASH123");
            seen
        }
        "getBalances" => {
            // The stream read fails, as the recorder refused it; the registry
            // and book reads behind it are pinned in results.json.
            let (client, seen) = client_with(|_| Response { status: 500, body: "down".to_string() });
            let _ = client.get_balances();
            seen
        }
        "listWallets" => {
            let (client, seen) = client_with(|_| ok("[]"));
            let _ = client.list_wallets();
            seen
        }
        "getWallet" => {
            // A wallet on the asked-for chain already exists, so this is the
            // one read and no pool claim follows.
            let (client, seen) = client_with(|_| {
                ok(r#"[{"id":"W1","address":"TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH","network":"niles","key_method":"standard"}]"#)
            });
            let _ = client.get_wallet(CHAIN);
            seen
        }
        "getWalletL1Balances" => {
            // No wallets, so there is nothing to ask the chain about - the
            // single read the recorder captured.
            let (client, seen) = client_with(|_| ok("[]"));
            let _ = client.get_wallet_l1_balances(CHAIN);
            seen
        }
        "listInvoices" => {
            let (client, seen) = client_with(|_| ok("[]"));
            let _ = client.list_invoices();
            seen
        }
        "getInvoice" => {
            let (client, seen) = client_with(|_| ok("[]"));
            let _ = client.get_invoice("INV123");
            seen
        }
        "getWebhookSettings" => {
            let (client, seen) = client_with(|_| ok(r#"{"callback_url":null,"secret":null}"#));
            let _ = client.get_webhook_settings();
            seen
        }
        // send() in the four shapes the reference records.
        "send.toIdentity" => {
            let (client, seen) = client_with(reply_book_then(COMMITTED));
            let _ = client.send(CHAIN, OTHER, "1.5", None, None, None, false, None);
            seen
        }
        "send.toExternalAddress" => {
            // The gateway answers the lookup 404: not a Varnir address, so L1.
            let (client, seen) = client_with(|request: &Request| {
                if request.path.starts_with("/wallets/by-address/") {
                    Response { status: 404, body: r#"{"error":"not found"}"#.to_string() }
                } else if let Some(book) = book_reply(request) {
                    book
                } else {
                    ok(COMMITTED)
                }
            });
            let _ = client.send(CHAIN, ADDRESS, "1.5", None, None, None, false, None);
            seen
        }
        "send.toVarnirAddress" => {
            let (client, seen) = client_with(|request: &Request| {
                if request.path.starts_with("/wallets/by-address/") {
                    ok(&format!(r#"{{"id":"WALLETSTREAM1","owner":"{OTHER}"}}"#))
                } else if let Some(book) = book_reply(request) {
                    book
                } else {
                    ok(COMMITTED)
                }
            });
            let _ = client.send(CHAIN, VARNIR_ADDRESS, "1.5", None, None, None, false, None);
            seen
        }
        "send.settlementL1" => {
            let (client, seen) = client_with(reply_book_then(COMMITTED));
            let _ = client.send(CHAIN, VARNIR_ADDRESS, "1.5", None, Some(varnir_sdk::Settlement::L1), None, false, None);
            seen
        }
        "transferOnLedger" => {
            let (client, seen) = client_with(reply_book_then(COMMITTED));
            let _ = client.transfer_on_ledger(CHAIN, OTHER, "1.5", None, None, None, None, false);
            seen
        }
        // The repeat-payment guard's client-side fields: ref alone, ref with
        // repeat:true, and ref on the L1-withdrawal (external address) path.
        "send.toIdentity.ref" => {
            let (client, seen) = client_with(reply_book_then(COMMITTED));
            let _ = client.send(CHAIN, OTHER, "1.5", None, None, Some("inv-42"), false, None);
            seen
        }
        "send.toIdentity.repeat" => {
            let (client, seen) = client_with(reply_book_then(COMMITTED));
            let _ = client.send(CHAIN, OTHER, "1.5", None, None, Some("inv-42"), true, None);
            seen
        }
        "send.toExternalAddress.ref" => {
            let (client, seen) = client_with(|request: &Request| {
                if request.path.starts_with("/wallets/by-address/") {
                    Response { status: 404, body: r#"{"error":"not found"}"#.to_string() }
                } else if let Some(book) = book_reply(request) {
                    book
                } else {
                    ok(COMMITTED)
                }
            });
            let _ = client.send(CHAIN, ADDRESS, "1.5", None, None, Some("inv-42"), false, None);
            seen
        }
        // An explicit payout speed. The withdrawal's `$tx` is identical to
        // send.toExternalAddress - the speed is never signed into it - and is
        // ANSWERED here, as the recorder answers it, so the signed
        // `POST /api/withdrawals/speed` that follows is reached and pinned.
        "send.toExternalAddress.speed" => {
            let (mut client, seen) = client_with(|request: &Request| {
                if request.path.starts_with("/wallets/by-address/") {
                    Response { status: 404, body: r#"{"error":"not found"}"#.to_string() }
                } else if let Some(book) = book_reply(request) {
                    book
                } else if request.path == "/api/withdrawals/speed" {
                    ok(r#"{"ok":true,"recorded":true}"#)
                } else {
                    ok(&format!(
                        r#"{{"$summary":{{"commit":1}},"$streams":{{"new":[],"updated":[]}},"$umid":"{SPEED_UMID}"}}"#
                    ))
                }
            });
            client.set_withdrawal_speed_retry_delay(std::time::Duration::ZERO);
            let _ = client.send(CHAIN, ADDRESS, "1.5", None, None, None, false, Some(varnir_sdk::PayoutSpeed::Instant));
            seen
        }
        "transferOnLedger.ref" => {
            let (client, seen) = client_with(reply_book_then(COMMITTED));
            let _ = client.transfer_on_ledger(CHAIN, OTHER, "1.5", None, None, None, Some("inv-42"), false);
            seen
        }
        "addKey" => {
            let (client, seen) = client_with(|_| ok(COMMITTED));
            let _ = client.add_key(PUBLIC_KEY, "secp256k1");
            seen
        }
        "removeKey" => {
            let (client, seen) = client_with(|_| ok(COMMITTED));
            let _ = client.remove_key(PUBLIC_KEY);
            seen
        }
        "setApprovalThreshold" => {
            let (client, seen) = client_with(|_| ok(COMMITTED));
            let _ = client.set_approval_threshold("1000000");
            seen
        }
        "confirmTransfer" => {
            // Not a proposal, so this stops at the read - which is all the
            // recorder could capture either, the write never having happened.
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.confirm_transfer("PROP123");
            seen
        }
        "confirmTransfer.heldTransfer" => {
            // The reads answered the way generate-requests.ts answers them: a
            // held ON-LEDGER transfer, and this key at stake 80. The confirm
            // must name the stored recipient on $o.to.
            let (client, seen) = client_with(|request| held_transfer_reply(request, true));
            client.confirm_transfer("PROPXFER").expect("confirm_transfer");
            seen
        }
        "voidTransfer" => {
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.void_transfer("PROP123");
            seen
        }
        "createWallet" => {
            // The pool is empty, so the claim fails and the AssignOwner
            // transaction is never built - again matching what the recorder
            // could capture.
            let (client, seen) = client_with(|_| ok(r#"{"error":"no wallets left"}"#));
            let _ = client.create_wallet(CHAIN, "standard");
            seen
        }
        "createOrder" => {
            let (client, seen) = client_with(book_then("[]"));
            let _ = client.create_order(&leg(), &leg(), ORDER_EXPIRE, None);
            seen
        }
        "postOrder" => {
            let (client, seen) = client_with(|request| {
                if request.path == "/orders" { ok("[]") } else { ok(r#"{"status":"ok"}"#) }
            });
            let order = own_order(&client);
            // `create_order`'s own advisory book read is its own vector.
            seen.lock().unwrap().clear();
            let _ = client.post_order(&order);
            seen
        }
        "fillOrder" => {
            let (client, seen) = client_with(|_| ok(COMMITTED));
            // A maker cannot fill its OWN order, so the fill has to be of
            // someone else's.
            let _ = client.fill_order(&counter_order(), None, None);
            seen
        }
        "matchOrders" => {
            let (client, seen) = client_with(reply_book_then(COMMITTED));
            let mine = own_order(&client);
            seen.lock().unwrap().clear();
            let _ = client.match_orders(&mine, &counter_order());
            seen
        }
        "marketOrder" => {
            let (client, seen) = client_with(book_then("[]"));
            let _ = client.market_order(&leg(), "TRX-NILE", None, None);
            seen
        }
        "cancelOrder" => {
            // The write is REFUSED here. A cancel that commits goes on to
            // ask every gateway to drop the order from its book, and the
            // recorder never reached that either - its stub threw on the
            // write. That fan-out is asserted on its own below, in
            // `a_committed_cancel_also_prunes_the_book`.
            let (client, seen) = client_with(|_| ok(REJECTED));
            let _ = client.cancel_order("HASH1");
            seen
        }
        "pruneOrder" => {
            let (client, seen) = client_with(|_| ok("{}"));
            client.prune_order("HASH1");
            seen
        }
        "buildSwap" => {
            let (client, seen) = client_with(book_then("[]"));
            let _ = client.build_swap(&swap_leg(IDENTITY), &swap_leg(OTHER));
            seen
        }
        "submitSwap" => {
            let (client, seen) = client_with(reply_book_then(COMMITTED));
            let mut swap = client.build_swap(&swap_leg(IDENTITY), &swap_leg(OTHER)).expect("swap");
            // The advisory book read `build_swap` makes is its own vector;
            // what this case is about starts at the submission.
            seen.lock().unwrap().clear();
            client.sign_swap(&mut swap).expect("sign");
            let _ = client.submit_swap(&swap);
            seen
        }
        "createInvoice" => {
            let (client, seen) = client_with(|_| ok(r#"{"id":"INV1","url":"/pay/INV1"}"#));
            let _ = client.create_scanner_invoice(&NewScannerInvoice {
                wallet_ids: vec![ADDRESS.to_string()],
                name: "Invoice 1".to_string(),
                amount: "1.5".to_string(),
                ..NewScannerInvoice::default()
            });
            seen
        }
        "setWebhookUrl" => {
            let (client, seen) = client_with(|_| ok(r#"{"callback_url":"https://example.test/hook","secret":null}"#));
            let _ = client.set_webhook_url("https://example.test/hook");
            seen
        }
        "deleteWebhookUrl" => {
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.delete_webhook_url();
            seen
        }
        // -- order proposals (treasury trading 5.14) --------------------------
        "getOrderProposal" => {
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.get_order_proposal("PROPORDER");
            seen
        }
        "listPendingOrderApprovals" => {
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.list_pending_order_approvals();
            seen
        }
        "proposeOrder" => {
            let (client, seen) = client_with(book_then(
                r#"{"$summary":{"commit":1,"errors":[]},"$streams":{"new":[]},"$responses":[{"proposal":"PROPORDER","expiresAt":"2099-01-01T00:00:00.000Z"}],"$umid":"UMID1"}"#,
            ));
            let _ = client.propose_order(&leg(), &leg(), ORDER_EXPIRE, None);
            seen
        }
        "approveOrder" => {
            let (client, seen) = client_with(order_proposal_reply);
            client.approve_order("PROPORDER").expect("approve_order");
            seen
        }
        "voidOrderProposal" => {
            let (client, seen) = client_with(order_proposal_reply);
            client.void_order_proposal("PROPORDER").expect("void_order_proposal");
            seen
        }
        "releaseOrderHold" => {
            let (client, seen) = client_with(|_| ok(COMMITTED));
            client.release_order_hold("HASH1", None).expect("release_order_hold");
            seen
        }
        "placeOrder" => {
            // The authorities are read, then the state, and the state read
            // fails - where the recorder's refusal stopped the reference too.
            let (client, seen) = client_with(|request| {
                if request.path.ends_with("%3Astream") {
                    ok(r#"{"authorities":[]}"#)
                } else {
                    Response { status: 500, body: "down".to_string() }
                }
            });
            let _ = client.place_order(&leg(), &leg(), ORDER_EXPIRE, None);
            seen
        }
        // -- new-recipient holds ----------------------------------------------
        "getTransferHold" => {
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.get_transfer_hold("HOLDL1");
            seen
        }
        "getWithdrawalHoldSetting" => {
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.get_withdrawal_hold_setting();
            seen
        }
        // The writes below are REFUSED, as the recorder refused them, so no
        // read-back follows: what is pinned is the reads and the signed body.
        "speedUpTransfer.l1" => {
            let (client, seen) = client_with(|request| owner_and_holds(request).unwrap_or_else(|| ok(REJECTED)));
            let _ = client.speed_up_transfer("HOLDL1", "abcd-efgh-jkmn-pqrs");
            seen
        }
        "speedUpTransfer.l2" => {
            let (client, seen) = client_with(|request| owner_and_holds(request).unwrap_or_else(|| ok(REJECTED)));
            let _ = client.speed_up_transfer("HOLDL2", "abcd-efgh-jkmn-pqrs");
            seen
        }
        "cancelHeldTransfer" => {
            let (client, seen) = client_with(|request| owner_and_holds(request).unwrap_or_else(|| ok(REJECTED)));
            let _ = client.cancel_held_transfer("HOLDL1");
            seen
        }
        "setWithdrawalHold.on" => {
            let (client, seen) = client_with(|_| ok(COMMITTED));
            client.set_withdrawal_hold(true).expect("set_withdrawal_hold(true)");
            seen
        }
        "setWithdrawalHold.off" => {
            let (client, seen) = client_with(|request| owner_and_holds(request).unwrap_or_else(|| ok(REJECTED)));
            let _ = client.set_withdrawal_hold(false);
            seen
        }
        "learnKnownAddresses" => {
            let (client, seen) = client_with(|request| if request.verb.as_str() == "GET" { ok("{}") } else { ok(REJECTED) });
            let (upper, b, a, c) = ("AA".repeat(32), "bb".repeat(32), "aa".repeat(32), "cc".repeat(32));
            let _ = client.learn_known_addresses(&[&upper, &b, &a], &[&c]);
            seen
        }
        "learnKnownAddresses.signOnly" => {
            let (client, seen) = client_with(|request| if request.verb.as_str() == "GET" { ok("{}") } else { ok(REJECTED) });
            let b = "bb".repeat(32);
            let _ = client.learn_known_addresses(&[&b], &[]);
            seen
        }
        // -- wallet check -----------------------------------------------------
        "quoteWalletCheck" => {
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.quote_wallet_check(&QuoteWalletCheckOptions::default());
            seen
        }
        "quoteWalletCheck.deep" => {
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.quote_wallet_check(&QuoteWalletCheckOptions {
                depth: CheckDepth::Deep,
                size: CheckSize::Medium,
                multisig: true,
                premium: true,
            });
            seen
        }
        "listWalletChecks" => {
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.list_wallet_checks(None, None);
            seen
        }
        "listWalletChecks.cursor" => {
            let (client, seen) = client_with(|_| ok("{}"));
            let cursor = format!("1700000000000.{CHECK_ID}");
            let _ = client.list_wallet_checks(Some(5), Some(&cursor));
            seen
        }
        "getWalletCheck" => {
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.get_wallet_check(CHECK_ID);
            seen
        }
        "shareWalletCheck" => {
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.share_wallet_check(CHECK_ID);
            seen
        }
        "revokeWalletCheckShare" => {
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.revoke_wallet_check_share(CHECK_ID);
            seen
        }
        "checkWallet" => {
            // The quote is answered with something that is not one, so the
            // check stops at its first request, as the recorder's did.
            let (client, seen) = client_with(|_| ok("{}"));
            let _ = client.check_wallet(CheckWalletOptions::new(ADDRESS));
            seen
        }
        // -- leaving a tenant -----------------------------------------------
        "leaveTenant" => {
            let (client, seen) = client_with(|_| ok(COMMITTED));
            client.leave_tenant(None).expect("leave_tenant");
            seen
        }
        "leaveTenant.tenantId" => {
            let (client, seen) = client_with(|_| ok(COMMITTED));
            client.leave_tenant(Some(&"e".repeat(64))).expect("leave_tenant");
            seen
        }
        // -- addKey roles, scopes and policy ---------------------------------
        "addKey.offledger" | "addKey.offledger.noScopes" | "addKey.proposer.policy" | "addKey.verifier"
        | "addKey.dual.perAsset" | "addKey.readonly.scopes" => {
            let (client, seen) = client_with(|_| ok(COMMITTED));
            client.add_key_with(&add_key_options(method)).expect("add_key_with");
            seen
        }
        // -- which key signs an API call --------------------------------------
        "useApiKey.setWebhookUrl" | "useApiKey.quoteWalletCheck" | "useOwnKey.setWebhookUrl" => {
            let (mut client, seen) = client_with(|_| ok(r#"{"callback_url":"https://example.test/hook","secret":null}"#));
            client
                .use_api_key(varnir_sdk::KeyPair { private_key: API_PRIVATE_KEY.to_string(), public_key: api_public_key() })
                .expect("use_api_key");
            if method == "useOwnKey.setWebhookUrl" {
                client.use_own_key();
            }
            if method == "useApiKey.quoteWalletCheck" {
                let _ = client.quote_wallet_check(&QuoteWalletCheckOptions::default());
            } else {
                let _ = client.set_webhook_url("https://example.test/hook");
            }
            seen
        }
        _ => return None,
    };

    let requests = captured.lock().unwrap();
    let mut seen: Vec<Seen> = requests.iter().map(seen_from).collect();
    if REPEATS_A_READ.contains(&method) {
        let mut unique: Vec<Seen> = Vec::new();
        for request in seen {
            if !unique.contains(&request) {
                unique.push(request);
            }
        }
        seen = unique;
    }
    Some(seen)
}

/// The owner-key reads (this key at stake 100) and the two hold streams, as
/// generate-requests.ts answers them; `None` for anything else.
fn owner_and_holds(request: &Request) -> Option<Response> {
    if request.verb.as_str() != "GET" {
        return None;
    }
    let path = request.path.as_str();
    if path == format!("/console/stream/{IDENTITY}%3Astream") {
        return Some(ok(&format!(
            r#"{{"authorities":[{{"public":"{OWN_WIRE_KEY}","type":"secp256k1","stake":100,"label":"owner"}}]}}"#
        )));
    }
    if path == format!("/console/stream/{IDENTITY}") {
        return Some(ok(r#"{"restrictions":{}}"#));
    }
    if path == "/console/stream/HOLDL1" {
        return Some(ok(&format!(
            r#"{{"toAddress":"{ADDRESS}","wallet":"WALLETSTREAM1","hold":{{"id":"HOLDL1","kind":"l1","reason":"new-address","state":"held","until":"{HOLD_UNTIL}","failedAttempts":1}}}}"#
        )));
    }
    if path == "/console/stream/HOLDL2" {
        return Some(ok(&format!(
            r#"{{"to":"{OTHER}","hold":{{"id":"HOLDL2","kind":"l2","reason":"new-address","state":"held","until":"{HOLD_UNTIL}","failedAttempts":0}}}}"#
        )));
    }
    None
}

/// The order proposal the recorder answered approve/void with, and this key
/// at stake 80 (it did not raise the proposal).
fn order_proposal_reply(request: &Request) -> Response {
    if request.path == "/console/stream/PROPORDER" {
        return ok(&format!(
            r##"{{"kind":"swap-order","umid":"UMIDPROPOSE","identity":"{IDENTITY}","order":{{"maker":"{IDENTITY}","give":{{"network":"TRX-NILE","token":"#native","amount":"1500000"}},"want":{{"network":"TRX-NILE","token":"#native","amount":"1500000"}},"expire":1800000000000,"salt":"aa"}},"sig":"SIG","orderHash":"ORDERHASH","proposedBy":"{}","at":"2026-10-02T12:00:00.000Z","expiresAt":"2099-01-01T00:00:00.000Z","confirmations":{{}}}}"##,
            "f".repeat(64)
        ));
    }
    if request.path == format!("/console/stream/{IDENTITY}%3Astream") {
        return ok(&format!(
            r#"{{"authorities":[{{"public":"{OWN_WIRE_KEY}","type":"secp256k1","stake":80,"label":"treasury"}}]}}"#
        ));
    }
    if request.path == format!("/console/stream/{IDENTITY}") {
        return ok(r#"{"restrictions":{}}"#);
    }
    ok(COMMITTED)
}

/// The addKey option sets the recorder used, by vector name.
fn add_key_options(method: &str) -> AddKeyOptions {
    let mut options = AddKeyOptions::new(PUBLIC_KEY, AddKeyRole::Proposer);
    match method {
        "addKey.offledger" => {
            options.role = AddKeyRole::Offledger;
            options.scopes = Some(vec!["invoices:create".to_string(), "webhooks:manage".to_string()]);
        }
        "addKey.offledger.noScopes" => options.role = AddKeyRole::Offledger,
        "addKey.proposer.policy" => {
            options.policy = Some(SpendPolicy {
                co_sign_over: Some("5000000".to_string()),
                rules: vec![(
                    "TRX-NILE:#native".to_string(),
                    AssetRule {
                        per_tx_max: Some("1000000".to_string()),
                        period_cap: Some("9000000".to_string()),
                        window_ms: Some(86_400_000),
                        co_sign_over: None,
                    },
                )],
                recipients: Some(vec![OTHER.to_string()]),
                assets_allowlisted: Some(true),
            })
        }
        "addKey.verifier" => options.role = AddKeyRole::Verifier,
        "addKey.dual.perAsset" => {
            options.role = AddKeyRole::Dual;
            options.approval_threshold =
                Some(ApprovalThreshold::PerAsset(vec![("TRX-NILE.#native".to_string(), "0".to_string())]));
        }
        "addKey.readonly.scopes" => {
            options.role = AddKeyRole::Readonly;
            options.scopes = Some(vec!["webhooks:manage".to_string()]);
            options.key_type = Some("secp256k1".to_string());
        }
        other => panic!("no addKey options for {other}"),
    }
    options
}


/// The advisory order-book read some writes make first, then the write's own
/// answer.
fn reply_book_then(body: &'static str) -> impl Fn(&Request) -> Response + Send + Sync + 'static {
    book_then(body)
}

fn swap_leg(identity: &str) -> SwapLeg {
    SwapLeg {
        identity: identity.to_string(),
        chain: CHAIN.to_string(),
        amount: "1.5".to_string(),
        token: None,
    }
}

/// An order signed by this client, built through the real `create_order`.
fn own_order(client: &Client) -> SignedOrder {
    client
        .create_order(
            &OrderLeg::native(CHAIN, "1.5"),
            &OrderLeg::native(CHAIN, "1.5"),
            ORDER_EXPIRE,
            None,
        )
        .expect("create_order")
}

/// The same order under the OTHER identity.
///
/// Built directly rather than through a second client: the signature and the
/// hash are normalised away before comparison, so what matters is the order
/// OBJECT, and that is built by the same code the vector pins.
fn counter_order() -> SignedOrder {
    let leg = Leg {
        network: "TRX-NILE".to_string(),
        token: "#native".to_string(),
        amount: "1500000".to_string(),
    };
    let raw = transactions::order(OTHER, &leg, &leg, ORDER_EXPIRE, "0f", NAMESPACE, SWAP);
    SignedOrder {
        order: Order {
            maker: OTHER.to_string(),
            give: leg.clone(),
            want: leg,
            expire: ORDER_EXPIRE,
            raw,
        },
        sig: "COUNTERSIG".to_string(),
        order_hash: "COUNTERHASH".to_string(),
    }
}

// -- the tests -----------------------------------------------------------

/// Every recorded request, method by method.
#[test]
fn every_method_sends_what_the_reference_sent() {
    for (method, expected) in vectors() {
        if let Some((_, reason)) = NOT_DRIVEN.iter().find(|(name, _)| *name == method) {
            eprintln!("skipping {method}: {reason}");
            continue;
        }
        let actual = drive(&method).unwrap_or_else(|| {
            panic!(
                "{method} is in requests.json but nothing here drives it. Port it, or add it to \
                 NOT_DRIVEN with the reason it cannot be driven"
            )
        });
        // The generator records each distinct request once (a node read walked across the nodes collapses).
        let mut distinct: Vec<Seen> = Vec::new();
        for seen in actual {
            if !distinct.contains(&seen) {
                distinct.push(seen);
            }
        }
        let actual = distinct;
        assert_eq!(actual.len(), expected.len(), "{method} issued {} requests, the reference issued {}: {actual:#?}", actual.len(), expected.len());
        for (index, (mut actual, expected)) in actual.into_iter().zip(expected.iter()).enumerate() {
            // The key's identity is compared only where the vector records it.
            if expected.api_key.is_none() {
                actual.api_key = None;
            }
            // Header names are case-insensitive; the reference's node read spells them `Accept`, `Content-Type`.
            if expected.path == "/a/stream" {
                let mut lower: Vec<String> = expected.headers.iter().map(|h| h.to_lowercase()).collect();
                lower.sort();
                let mut expected = expected.clone();
                expected.headers = lower;
                assert_eq!(actual, expected, "{method} request {index} is not what the reference sent");
                continue;
            }
            assert_eq!(&actual, expected, "{method} request {index} is not what the reference sent");
        }
    }
}

/// The guard on the guard: if the vectors ever stop loading, the test above
/// would pass by checking nothing at all.
/// vecPrivateKey's own on-wire public key, the authority a confirm checks.
const OWN_WIRE_KEY: &str = "0x02a7451395735369f2ecdfc829c0f774e88ef1303dfe5b2f04dbaab30a535dfdd6";

/// Answers a confirm's three reads as generate-requests.ts does for
/// `confirmTransfer.heldTransfer`; `with_recipient` false is a proposal raised
/// before the ledger stored one.
fn held_transfer_reply(request: &Request, with_recipient: bool) -> Response {
    let recipient = if with_recipient {
        format!(r#""recipient":{{"stream":"{OTHER}","wallet":"WALLETSTREAM1","toAddress":"TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7"}},"#)
    } else {
        String::new()
    };
    if request.path == "/console/stream/PROPXFER" {
        return ok(&format!(
            r##"{{"requiresTreasury":true,"umid":"UMIDRAISE","entry":"transfer","request":{{"$stream":"{IDENTITY}","network":"TRX-NILE","token":"#native","amount":"1500000"}},{recipient}"proposedBy":"{}","expiresAt":"2099-01-01T00:00:00.000Z"}}"##,
            "f".repeat(64)
        ));
    }
    if request.path == format!("/console/stream/{IDENTITY}%3Astream") {
        return ok(&format!(
            r#"{{"authorities":[{{"public":"{OWN_WIRE_KEY}","type":"secp256k1","stake":80,"label":"treasury"}}]}}"#
        ));
    }
    if request.path == format!("/console/stream/{IDENTITY}") {
        return ok(r#"{"restrictions":{}}"#);
    }
    ok(r#"{"$summary":{"commit":1,"errors":[]},"$umid":"UMID-TEST"}"#)
}

#[test]
fn a_legacy_transfer_proposal_is_refused_before_sending() {
    let (client, seen) = client_with(|request| held_transfer_reply(request, false));
    let error = client.confirm_transfer("PROPXFER").expect_err("a legacy proposal must be refused");
    assert_eq!(error.code, varnir_sdk::ErrorCode::Validation);
    assert!(error.to_string().contains("proposal predates recipient storage; void and resubmit"));
    assert!(
        seen.lock().unwrap().iter().all(|r| r.verb.as_str() != "POST"),
        "nothing may be submitted for a legacy proposal"
    );
}

#[test]
fn the_vectors_actually_carry_requests() {
    let loaded = vectors();
    assert!(loaded.len() > 30, "only {} methods in requests.json", loaded.len());
    assert!(loaded.iter().any(|(method, _)| method == "send.toVarnirAddress"));
}

/// A skip or dedupe entry naming a method requests.json no longer records is
/// stale: it would silently exempt nothing.
#[test]
fn skip_and_dedupe_lists_name_recorded_methods() {
    let recorded: std::collections::HashSet<String> =
        vectors().into_iter().map(|(method, _)| method).collect();
    for (name, _) in NOT_DRIVEN {
        assert!(recorded.contains(*name), "NOT_DRIVEN names {name}, which requests.json does not record: remove it");
    }
    for name in REPEATS_A_READ {
        assert!(recorded.contains(*name), "REPEATS_A_READ names {name}, which requests.json does not record: remove it");
    }
}

/// A cancel that COMMITS goes on to tell every gateway to drop the order
/// now, rather than waiting for its own sweep. The vector cannot show this -
/// the recorder's stub threw on the write - so it is asserted here.
#[test]
fn a_committed_cancel_also_prunes_the_book() {
    let (client, captured) = client_with(|_| ok(COMMITTED));
    client.cancel_order("HASH1").expect("cancel");

    let paths: Vec<String> = captured.lock().unwrap().iter().map(|r| r.path.clone()).collect();
    assert_eq!(paths, vec!["/".to_string(), "/order/prune".to_string()]);
}

/// A swap submitted with no signature at all would go out with an empty
/// `$sigs`. `sign_swap` is local and sends nothing, which makes it the step
/// that gets skipped.
#[test]
fn an_unsigned_swap_is_refused_before_it_is_sent() {
    let (client, captured) = client_with(|_| ok("[]"));
    let swap = client.build_swap(&swap_leg(IDENTITY), &swap_leg(OTHER)).expect("swap");
    captured.lock().unwrap().clear();

    let error = client.submit_swap(&swap).unwrap_err();
    assert!(error.message.contains("no signatures"), "{}", error.message);
    assert!(captured.lock().unwrap().is_empty(), "an unsigned swap reached the network");
}

/// A send that would strand this identity's OWN resting order is refused
/// before anything is submitted.
///
/// The book here holds one order of this identity's own, committing 1.5 TRX
/// of a 2 TRX balance - so a second 1.5 TRX send would leave the order
/// unfillable. The guard proves that from two reads and refuses; it lets
/// everything it cannot prove through, which is why the vector cases above
/// (an empty book) reach the network as normal.
#[test]
fn a_send_that_would_strand_your_own_open_order_is_refused() {
    let book = format!(
        r##"[{{"order":{{"maker":"{IDENTITY}","give":{{"network":"TRX-NILE","token":"#native","amount":"1500000"}},"want":{{"network":"TRX-NILE","token":"#native","amount":"1500000"}},"expire":1800000000000,"salt":"0f","domain":{{"namespace":"varnir","contract":"{SWAP}"}}}},"sig":"S","orderHash":"H","receivedAt":1}}]"##
    );
    let (client, captured) = client_with(move |request| {
        if request.path == "/orders" {
            ok(&book)
        } else {
            ok(r##"{"layer2":{"TRX-NILE":{"#native":{"balance":"2000000"}}}}"##)
        }
    });

    // Settlement::L1 explicitly: this test is about the phantom-order guard
    // on the L1 path, not about send()'s ledger-routing - see the comment on
    // the "send" vector case above.
    let error = client.send(CHAIN, ADDRESS, "1.5", None, Some(varnir_sdk::Settlement::L1), None, false, None).unwrap_err();
    assert_eq!(error.code, varnir_sdk::ErrorCode::InsufficientBalance, "{}", error.message);
    let paths: Vec<String> = captured.lock().unwrap().iter().map(|r| r.path.clone()).collect();
    assert!(!paths.contains(&"/".to_string()), "the transfer was submitted anyway: {paths:?}");
}

/// A `ref_` outside 1-256 characters is refused before any request is
/// issued - a client-side bound, not a round trip to be told so.
#[test]
fn ref_outside_1_to_256_chars_refuses_before_any_request() {
    let (client, captured) = client_with(|_| ok(COMMITTED));
    let long_ref = "x".repeat(257);

    let error = client.send(CHAIN, OTHER, "1.5", None, None, Some(&long_ref), false, None).unwrap_err();
    assert_eq!(error.code, varnir_sdk::ErrorCode::Validation, "{}", error.message);
    assert!(captured.lock().unwrap().is_empty(), "ref validation must fail before any request is issued");

    let error = client
        .transfer_on_ledger(CHAIN, OTHER, "1.5", None, None, None, Some(&long_ref), false)
        .unwrap_err();
    assert_eq!(error.code, varnir_sdk::ErrorCode::Validation, "{}", error.message);
    assert!(captured.lock().unwrap().is_empty(), "ref validation must fail before any request is issued");
}

/// Onboarding is not in `requests.json` - the recorder's client was already
/// onboarded - so what it sends is pinned here instead.
///
/// The three things that are unlike every other write, and all three follow
/// from the key not being on the ledger yet: `$selfsign`, `$sigs` keyed by
/// the literal `"otk"`, and no `$entry` at all.
#[test]
fn onboarding_sends_a_self_signed_transaction_for_the_computed_identity() {
    let key = varnir_sdk::generate_key(None).expect("generate");
    let identity = varnir_sdk::compute_identity(&key.public_key).expect("identity");
    let (_, on_wire) = varnir_sdk::on_wire_public_key(&key.public_key).expect("on wire");

    let captured = Arc::new(Mutex::new(Vec::new()));
    let minted = identity.clone();
    let mut options = ClientOptions::new("", &key.private_key);
    options.gateways = vec!["https://gateway.test".to_string()];
    options.onboard_contract = Some("79bfad7705d57b81e4e15cbce425686d97e240972e5d319058c675685bc4dc98".to_string());
    options.transport = Some(Box::new(FakeTransport {
        captured: Arc::clone(&captured),
        reply: Box::new(move |request: &Request| {
            if request.path.ends_with("/exists") {
                ok(r#"{"exists":false}"#)
            } else {
                ok(&format!(
                    r#"{{"$summary":{{"commit":1,"errors":[]}},"$streams":{{"new":[{{"id":"{minted}"}}]}},"$umid":"U1"}}"#
                ))
            }
        }),
    }));

    let client = Client::onboard(options).expect("onboard");
    assert_eq!(client.identity, identity, "the client is bound to the computed identity");

    let requests = captured.lock().unwrap();
    assert_eq!(requests.len(), 2, "an existence check, then the transaction");
    assert_eq!(requests[0].path, format!("/identity/{identity}/exists"));
    assert_eq!(requests[1].path, "/");

    let body = parse_ordered(requests[1].body.as_deref().expect("a body")).expect("json");
    let Value::Object(body) = body else { panic!("the envelope is not an object") };
    assert_eq!(body.get("$selfsign"), Some(&Value::Bool(true)));

    let Some(Value::Object(sigs)) = body.get("$sigs") else { panic!("no $sigs") };
    assert_eq!(sigs.keys(), ["otk".to_string()], "$sigs is keyed by the literal otk");

    let Some(Value::Object(tx)) = body.get("$tx") else { panic!("no $tx") };
    assert!(!tx.contains_key("$entry"), "onboard must omit $entry entirely");
    let Some(Value::Object(inputs)) = tx.get("$i") else { panic!("no $i") };
    let Some(Value::Object(otk)) = inputs.get("otk") else { panic!("no $i.otk") };
    // The UNTAGGED public key and its type, separately - the ledger stores
    // them that way, and it is what makes the key type a per-identity choice
    // rather than a network-wide one.
    assert_eq!(otk.get("publicKey"), Some(&Value::String(on_wire)));
    assert_eq!(otk.get("type"), Some(&Value::String("ml-dsa-65".to_string())));
}

/// Idempotent: the identity id is a pure function of the key, so a key that
/// is already on the ledger submits nothing at all.
#[test]
fn onboarding_an_existing_identity_submits_nothing() {
    let key = varnir_sdk::generate_key(Some(varnir_sdk::SECP256K1)).expect("generate");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let mut options = ClientOptions::new("", &key.private_key);
    options.gateways = vec!["https://gateway.test".to_string()];
    options.onboard_contract = Some("79bfad77".to_string());
    options.transport = Some(Box::new(FakeTransport {
        captured: Arc::clone(&captured),
        reply: Box::new(|_| ok(r#"{"exists":true}"#)),
    }));

    let client = Client::onboard(options).expect("onboard");
    assert_eq!(
        client.identity,
        varnir_sdk::compute_identity(&key.public_key).unwrap()
    );
    let paths: Vec<String> = captured.lock().unwrap().iter().map(|r| r.path.clone()).collect();
    assert_eq!(paths.len(), 1, "it asked, and then it stopped: {paths:?}");
}

/// A client with no API base URL must say so by name, not send `/api/...` to
/// a gateway and report the 404 that follows.
#[test]
fn an_api_call_without_an_api_base_url_names_the_option() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let mut options = ClientOptions::new(IDENTITY, PRIVATE_KEY);
    options.gateways = vec!["https://gateway.test".to_string()];
    options.transport = Some(Box::new(FakeTransport {
        captured: Arc::clone(&captured),
        reply: Box::new(|_| ok("[]")),
    }));
    let client = Client::new(options).expect("client");

    // list_invoices, not list_wallets: wallets moved to the gateway
    // and no longer need the API base at all.
    let error = client.list_invoices().unwrap_err();
    assert!(error.message.contains("api_base_url"), "{}", error.message);
    assert!(captured.lock().unwrap().is_empty(), "the request went out anyway");
}

/// Reading a `:volatile` document would put key-share material on the wire.
/// Refused before anything is sent, not left to the gateway.
#[test]
fn a_volatile_stream_is_never_read() {
    let (client, captured) = client_with(|_| ok("{}"));
    let error = client.get_transfer_proposal("abc:volatile").unwrap_err();

    assert!(error.message.contains("volatile"), "{}", error.message);
    assert!(captured.lock().unwrap().is_empty(), "a volatile read reached the network");
}

/// The registry stream is per-deployment. A client without one must name the
/// option rather than read some other deployment's registry - wrong decimals
/// on the money path.
#[test]
fn listing_tokens_without_a_registry_stream_names_the_option() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let mut options = ClientOptions::new(IDENTITY, PRIVATE_KEY);
    options.gateways = vec!["https://gateway.test".to_string()];
    options.transport = Some(Box::new(FakeTransport {
        captured: Arc::clone(&captured),
        reply: Box::new(|_| ok("{}")),
    }));
    let client = Client::new(options).expect("client");

    let error = client.list_tokens().unwrap_err();
    assert!(error.message.contains("token_registry_stream"), "{}", error.message);
    assert!(captured.lock().unwrap().is_empty());
}

// -- create_invoice with new_wallets ---------------------------------------

/// Answers each chain's pool claim with its own wallet, and the invoice POST
/// with a fixed invoice.
fn new_wallets_reply(request: &Request) -> Response {
    let path = request.path.as_str();
    if path.starts_with("/pregen-pool/claim/sep/") {
        ok(r#"{"id":"W-SEP","address":"0xsep","key_method":"standard"}"#)
    } else if path.starts_with("/pregen-pool/claim/niles/") {
        ok(r#"{"id":"W-NILE","address":"Tnile","key_method":"standard"}"#)
    } else if path == "/api/invoices" {
        ok(r#"{"id":"INV1","url":"/pay/INV1"}"#)
    } else {
        ok(COMMITTED)
    }
}

fn invoice_bodies(captured: &Arc<Mutex<Vec<Request>>>) -> Vec<String> {
    captured
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path == "/api/invoices")
        .filter_map(|r| r.body.clone())
        .collect()
}

fn claim_paths(captured: &Arc<Mutex<Vec<Request>>>) -> Vec<String> {
    captured
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path.starts_with("/pregen-pool/claim/"))
        .map(|r| r.path.clone())
        .collect()
}

#[test]
fn new_wallets_creates_one_wallet_per_distinct_chain_and_marks_the_body() {
    let (client, captured) = client_with(new_wallets_reply);
    let invoice = client
        .create_scanner_invoice(&NewScannerInvoice {
            // "SEP" is the same network as "sep" (its ledger code): dropped.
            new_wallets: Some(NewInvoiceWallets {
                chains: vec!["sep".into(), "niles".into(), "SEP".into()],
                key_method: None,
            }),
            name: "Invoice 1".to_string(),
            amount: "1.5".to_string(),
            currency: Some("USDT".to_string()),
            ..NewScannerInvoice::default()
        })
        .expect("create_invoice");

    let claims = claim_paths(&captured);
    assert_eq!(claims.len(), 2, "{claims:?}");
    assert!(claims[0].starts_with("/pregen-pool/claim/sep/") && claims[0].ends_with(&format!("/standard?identity={IDENTITY}")));
    assert!(claims[1].starts_with("/pregen-pool/claim/niles/"));

    let bodies = invoice_bodies(&captured);
    assert_eq!(bodies.len(), 1);
    let body = &bodies[0];
    assert!(body.ends_with(r#","newWallets":true}"#), "{body}");
    let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(parsed["walletIds"], serde_json::json!(["W-SEP", "W-NILE"]));

    let wallets = invoice.wallets.expect("the created wallets");
    assert_eq!(wallets.iter().map(|w| w.id.as_str()).collect::<Vec<_>>(), ["W-SEP", "W-NILE"]);
    assert_eq!(wallets[1].address, "Tnile");
}

#[test]
fn an_invoice_without_new_wallets_sends_no_new_wallets_key() {
    let (client, captured) = client_with(new_wallets_reply);
    let invoice = client
        .create_scanner_invoice(&NewScannerInvoice {
            wallet_ids: vec!["W1".to_string()],
            name: "x".to_string(),
            amount: "1".to_string(),
            ..NewScannerInvoice::default()
        })
        .expect("create_invoice");
    let bodies = invoice_bodies(&captured);
    assert_eq!(bodies.len(), 1);
    assert!(!bodies[0].contains("newWallets"), "{}", bodies[0]);
    assert!(claim_paths(&captured).is_empty());
    assert!(invoice.wallets.is_none());
}

#[test]
fn new_wallets_refuses_before_any_wallet_is_created() {
    let cases: [(NewScannerInvoice, &str); 3] = [
        (
            NewScannerInvoice {
                new_wallets: Some(NewInvoiceWallets { chains: vec!["sep".into(), "niles".into()], key_method: None }),
                ..NewScannerInvoice::default()
            },
            "A native-coin invoice belongs to one network - give one chain, or use currency 'USDT'.",
        ),
        (
            NewScannerInvoice {
                new_wallets: Some(NewInvoiceWallets::default()),
                currency: Some("USDT".to_string()),
                ..NewScannerInvoice::default()
            },
            "newWallets needs at least one chain.",
        ),
        (
            NewScannerInvoice {
                wallet_ids: vec!["W1".to_string()],
                new_wallets: Some(NewInvoiceWallets { chains: vec!["sep".into()], key_method: None }),
                ..NewScannerInvoice::default()
            },
            "Give either wallets or newWallets, not both.",
        ),
    ];
    for (invoice, message) in cases {
        let (client, captured) = client_with(new_wallets_reply);
        let error = client.create_scanner_invoice(&invoice).expect_err("must refuse");
        assert_eq!(error.code, varnir_sdk::ErrorCode::Validation);
        assert_eq!(error.message, message);
        assert!(captured.lock().unwrap().is_empty(), "nothing may be sent before the refusal");
    }
}

#[test]
fn an_invoice_failure_after_the_wallets_were_assigned_names_the_wallet() {
    // Refused, then answered with no invoice in it.
    for (status, body) in [(400, r#"{"error":"Plan limit reached"}"#), (200, "{}")] {
        let (client, _) = client_with(move |request: &Request| {
            if request.path == "/api/invoices" {
                return Response { status, body: body.to_string() };
            }
            new_wallets_reply(request)
        });
        let error = client
            .create_scanner_invoice(&NewScannerInvoice {
                new_wallets: Some(NewInvoiceWallets { chains: vec!["niles".into()], key_method: None }),
                name: "x".to_string(),
                amount: "1".to_string(),
                ..NewScannerInvoice::default()
            })
            .expect_err("no invoice");
        assert!(!error.retryable, "{status}");
        assert_eq!(error.wallet_id(), Some("W-NILE"), "{status}");
    }
}

/// Refuses the first invoice POST the way the API does while a new wallet
/// has not reached the wallet index yet, then answers as `new_wallets_reply`.
fn lagging_index_reply() -> impl Fn(&Request) -> Response + Send + Sync + 'static {
    let refused = Mutex::new(false);
    move |request: &Request| {
        let mut refused = refused.lock().unwrap();
        if request.path == "/api/invoices" && !*refused {
            *refused = true;
            return Response {
                status: 400,
                body: r#"{"error":"Every wallet must belong to this identity."}"#.to_string(),
            };
        }
        new_wallets_reply(request)
    }
}

#[test]
fn new_wallets_retries_while_the_wallet_index_lags() {
    let (mut client, captured) = client_with(lagging_index_reply());
    client.set_new_wallet_invoice_retry_delay(std::time::Duration::from_millis(1));
    let invoice = client
        .create_scanner_invoice(&NewScannerInvoice {
            new_wallets: Some(NewInvoiceWallets { chains: vec!["niles".into()], key_method: None }),
            name: "x".to_string(),
            amount: "1".to_string(),
            ..NewScannerInvoice::default()
        })
        .expect("the retry succeeds");
    assert_eq!(invoice.id, "INV1");
    let bodies = invoice_bodies(&captured);
    assert_eq!(bodies.len(), 2);
    assert_eq!(bodies[0], bodies[1]);
}

#[test]
fn an_invoice_on_existing_wallets_does_not_retry_an_ownership_refusal() {
    let (client, captured) = client_with(lagging_index_reply());
    let error = client
        .create_scanner_invoice(&NewScannerInvoice {
            wallet_ids: vec!["W1".to_string()],
            name: "x".to_string(),
            amount: "1".to_string(),
            ..NewScannerInvoice::default()
        })
        .expect_err("refused");
    assert!(error.message.contains("Every wallet must belong"));
    assert_eq!(invoice_bodies(&captured).len(), 1);
}

fn ledger_bodies(captured: &Arc<Mutex<Vec<Request>>>) -> Vec<String> {
    captured
        .lock()
        .unwrap()
        .iter()
        .filter_map(|r| r.body.clone())
        .filter(|body| body.contains("\"$tx\""))
        .collect()
}

fn two_chain_invoice() -> NewScannerInvoice {
    NewScannerInvoice {
        new_wallets: Some(NewInvoiceWallets { chains: vec!["sep".into(), "niles".into()], key_method: None }),
        name: "x".to_string(),
        amount: "1".to_string(),
        currency: Some("USDT".to_string()),
        ..NewScannerInvoice::default()
    }
}

#[test]
fn new_wallets_are_assigned_in_one_transaction() {
    let (client, captured) = client_with(new_wallets_reply);
    client.create_scanner_invoice(&two_chain_invoice()).expect("create_invoice");
    let txs = ledger_bodies(&captured);
    assert_eq!(txs.len(), 1, "want ONE AssignOwner for both wallets: {txs:?}");
    // Both wallets in claim order; the first keeps the single-wallet label.
    let want = format!(
        r#""$i":{{"owner":{{"$stream":"{IDENTITY}","personal":true}}}},"$o":{{"wallet":{{"$stream":"W-SEP"}},"wallet2":{{"$stream":"W-NILE"}}}},"$expire":"#
    );
    assert!(txs[0].contains(&want), "{}\nwant it to contain {want}", txs[0]);
    assert!(txs[0].starts_with(&format!(r#"{{"$sigs":{{"{IDENTITY}":"#)), "{}", txs[0]);
}

/// Refuses the first `times` ledger transactions with `message`, then
/// answers as `new_wallets_reply`.
fn assign_refusals(message: &'static str, times: usize) -> impl Fn(&Request) -> Response + Send + Sync + 'static {
    let refused = Mutex::new(0);
    move |request: &Request| {
        let mut refused = refused.lock().unwrap();
        if request.body.as_deref().is_some_and(|b| b.contains("\"$tx\"")) && *refused < times {
            *refused += 1;
            return ok(&format!(r#"{{"$summary":{{"commit":0,"errors":["{message}"]}}}}"#));
        }
        new_wallets_reply(request)
    }
}

#[test]
fn new_wallets_reclaim_when_a_key_is_already_assigned() {
    let (client, captured) = client_with(assign_refusals("Key already assigned", 1));
    let invoice = client.create_scanner_invoice(&two_chain_invoice()).expect("the retry succeeds");
    assert_eq!(invoice.id, "INV1");
    assert_eq!(invoice.wallets.map(|w| w.len()), Some(2));
    assert_eq!(ledger_bodies(&captured).len(), 2, "the refused AssignOwner, then a retry");
    // Every wallet is claimed afresh, not only the one that clashed.
    assert_eq!(claim_paths(&captured).len(), 4);
}

#[test]
fn new_wallets_give_up_after_three_already_assigned_refusals() {
    let (client, captured) = client_with(assign_refusals("Key already assigned", 3));
    let error = client.create_scanner_invoice(&two_chain_invoice()).expect_err("gives up");
    assert!(error.message.contains("Key already assigned"), "{}", error.message);
    assert_eq!(ledger_bodies(&captured).len(), 3);
    assert!(invoice_bodies(&captured).is_empty(), "no invoice may be raised without its wallets");
}

#[test]
fn new_wallets_do_not_retry_another_refusal() {
    let (client, captured) = client_with(assign_refusals("Input Signature Incorrect", 1));
    client.create_scanner_invoice(&two_chain_invoice()).expect_err("refused");
    assert_eq!(ledger_bodies(&captured).len(), 1, "only an already-assigned refusal is retried");
    assert_eq!(claim_paths(&captured).len(), 2);
}

// -- create_wallet against a plan cap --------------------------------------

/// Two gateways: the first refuses on the plan, the second has a wallet.
struct PlanLimitThenWallet {
    captured: Arc<Mutex<Vec<Request>>>,
}

const PLAN_LIMIT_MESSAGE: &str = "The Free plan allows 1 Standard wallet on NILES, and this account has 2.";

impl Transport for PlanLimitThenWallet {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        self.captured.lock().unwrap().push(request.clone());
        Ok(ok(COMMITTED))
    }

    fn send_all(&self, request: &Request) -> Vec<Result<Response, VarnirError>> {
        self.captured.lock().unwrap().push(request.clone());
        vec![
            Ok(ok(&format!(
                r#"{{"code":"plan_limit","limit":"standardWallets","over":true,"error":"{PLAN_LIMIT_MESSAGE}"}}"#
            ))),
            Ok(ok(r#"{"id":"W1","address":"Tnile","key_method":"standard"}"#)),
        ]
    }
}

/// A plan refusal is the account's, not one gateway's: the claim stops there
/// with the gateway's message, and no later gateway's wallet is assigned.
#[test]
fn a_plan_limit_claim_stops_at_the_first_gateway() {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let mut options = ClientOptions::new(IDENTITY, PRIVATE_KEY);
    options.gateways = vec!["https://gate1.test".to_string(), "https://gate2.test".to_string()];
    options.assign_owner_contract = Some(ASSIGN_OWNER.to_string());
    options.transport = Some(Box::new(PlanLimitThenWallet { captured: Arc::clone(&captured) }));
    let client = Client::new(options).expect("client");

    let error = client.create_wallet(CHAIN, "standard").unwrap_err();
    assert_eq!(error.code, varnir_sdk::ErrorCode::PlanLimit);
    assert_eq!(error.message, PLAN_LIMIT_MESSAGE);
    assert_eq!(captured.lock().unwrap().len(), 1, "the AssignOwner write must not follow a plan refusal");
}

#[test]
fn a_confirm_names_the_escrowed_tenancy_fee_shard_r2() {
    let shard = "5".repeat(64);
    for (state, named) in [("held", true), ("paid", false)] {
        let fee = format!(r#""tenantFee":{{"state":"{state}","shard":"{shard}","fee":"12"}},"#);
        let (client, seen) = client_with(move |request| {
            if request.path == "/console/stream/PROPXFER" {
                return ok(&format!(
                    r##"{{"requiresTreasury":true,"umid":"UMIDRAISE","entry":"transfer","request":{{"$stream":"{IDENTITY}","network":"TRX-NILE","token":"#native","amount":"1500000"}},"recipient":{{"stream":"{OTHER}"}},{fee}"proposedBy":"{}","expiresAt":"2099-01-01T00:00:00.000Z"}}"##,
                    "f".repeat(64)
                ));
            }
            held_transfer_reply(request, true)
        });
        client.confirm_transfer("PROPXFER").expect("confirm_transfer");
        let posted = seen.lock().unwrap().iter().filter(|r| r.verb.as_str() == "POST").map(|r| r.body.clone().unwrap()).last().unwrap();
        let tail = if named { format!(r#","tenant":{{"$stream":"{shard}"}}}}"#) } else { "}".to_string() };
        let want = format!(r#""$o":{{"approved":{{"$stream":"PROPXFER"}},"to":{{"$stream":"{OTHER}"}}{tail}"#);
        assert!(posted.contains(&want), "{state}: {posted} lacks {want}");
    }
}
