//! Invoices on the ledger: `create_invoice` / `cancel_invoice`.
//!
//! Ported from the Python SDK's `tests/test_ledger_invoices.py`, case for case.
//! The ledger, the gateway and the scanner are one fake `Transport` that is
//! FAITHFUL where a stale-read bug would otherwise pass unseen:
//!
//! - every wallet claim hands out a NEW wallet id, and a switch (`list_lag`)
//!   keeps the claimed wallet out of the wallet list, as the asynchronous
//!   wallet index does;
//! - the contract's own refusals are enforced on commit: `INVOICE_AMOUNT_TAKEN <n>`
//!   and `INVOICE_WALLET_FULL`;
//! - a wallet or invoice stream is read as a fresh copy every time, and a
//!   `create` is applied to the fake ledger only when the fake ledger commits;
//! - a transaction's umid is `sha256` of its `$tx` bytes as sent (Activeledger
//!   at build 51103 or more), and the same signed `$tx` again is refused
//!   `Transaction Exists`, before any contract runs, as the engine does.
//!
//! Signing is real. The ledger nodes answer `POST /a/stream` through
//! `Transport::send_to_node`; a transaction goes through `Transport::submit`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::{json, Value};
use varnir_sdk::{
    invoice_id_of, invoice_index_key, verify_payload, Client, ClientOptions, ErrorCode, NewInvoice,
    OnAmountTaken, Request, Response, Transport, VarnirError, Verb, Wallet,
};

const ID: &str = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256";
const KEY: &str = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
fn w1() -> String {
    "a1".repeat(32)
}
fn w2() -> String {
    "b2".repeat(32)
}
fn w3() -> String {
    "c3".repeat(32)
}
const INVOICES: &str = "6957783681f591c5c85421bc778c483d9ffbdfb6cd4e8150adf3f61a0606a32e";
const ASSIGN_OWNER: &str = "5f1c1a0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";
const REGISTRY: &str = "cfc6d4133fbe5ea99762c7b8dd9925074b158bf3ad24dc88cd2c5113f2dc02c0";
const USDT: &str = "9b28202c90af764ffa36279857a6d7cd928bb06c";
const INV: &str = "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4";
const FOREIGN: &str = "f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0";

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

// -- the fake world --------------------------------------------------------------

enum Reply {
    /// An answer body, and whether an earlier node had failed at the transport level.
    Body(String, bool),
    Unreachable,
}

/// Runs before the standard handling of one invoice transaction; `Some` answers it.
type Hook = Box<dyn FnMut(&mut State, &Value) -> Option<Reply> + Send>;

#[derive(Default)]
struct State {
    /// The envelopes of invoice transactions submitted (create and cancel only).
    sent: Vec<Value>,
    bodies: Vec<String>,
    /// One ledger refusal per submit, then commit.
    refusals: VecDeque<String>,
    /// The refusal comes with an earlier node's transport failure.
    refusals_after_transport_failure: bool,
    streams: HashMap<String, Value>,
    wallets: Vec<(String, String)>,
    claimed: Vec<String>,
    /// `(method, path, body)` of the scanner calls.
    api: Vec<(Verb, String, Value)>,
    api_refusals: VecDeque<String>,
    api_response: Value,
    /// Commit the create (recorded in the wallet and as an invoice stream) and then
    /// fail the call at the transport level: the reply was lost.
    lose_reply: u32,
    no_umid: bool,
    /// Bare stream ids asked of the nodes.
    reads: Vec<String>,
    /// Commit the create, then refuse it with this message (another node's answer to
    /// our own committed transaction); `commit_then_after` marks it as following a
    /// transport failure.
    commit_then: Option<String>,
    commit_then_after: bool,
    /// Streams that cannot be read from now on.
    unreadable: HashSet<String>,
    /// Reads of these streams fail this many more times, then succeed (a ledger that lags).
    lag_reads: HashMap<String, u32>,
    /// A claimed wallet is not in the wallet list yet (the wallet index is asynchronous).
    list_lag: bool,
    claim_ids: Vec<String>,
    /// The umids committed, in order.
    committed: Vec<String>,
    /// Invoice transactions that went through a ledger node's `POST /` (a tenancy write's entry node).
    entry_node_submits: usize,
    /// The token registry as the ledger NODES serve it (`Null`: the stream does not exist).
    tokens: Value,
    /// What the GATEWAY serves for the registry instead, when it lies or is stale.
    gateway_tokens: Option<Value>,
    hook: Option<Hook>,
}

struct World {
    state: Mutex<State>,
}

fn wallet_doc(wid: &str, extra: Value) -> Value {
    let mut doc =
        json!({"owner": ID, "network": "niles", "address": format!("addr-{}", &wid[..2])});
    for (key, value) in extra.as_object().cloned().unwrap_or_default() {
        doc[key] = value;
    }
    doc
}

fn committed(umid: &str) -> String {
    json!({"$umid": umid, "$summary": {"vote": 3, "commit": 1}, "$streams": {"new": []}})
        .to_string()
}

fn sha256_hex(text: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn rejection(message: &str) -> String {
    json!({"$summary": {"total": 4, "vote": 0, "commit": 0, "errors": [message]}}).to_string()
}

impl State {
    /// What the ledger does with a committed create: the wallet's open entry and the invoice stream.
    fn commit(&mut self, tx: &Value, umid: &str) {
        if tx["$entry"] != "create" {
            return;
        }
        let wid = tx["$o"]["wallet"]["$stream"].as_str().unwrap().to_string();
        let inv = tx["$i"]["owner"]["invoice"].clone();
        let iid = invoice_id_of(umid);
        let key = invoice_index_key(
            inv["network"].as_str().unwrap(),
            inv["token"].as_str(),
            inv["amount"].as_str().unwrap(),
        );
        let wdoc = self
            .streams
            .entry(wid.clone())
            .or_insert_with(|| wallet_doc(&wid, json!({})));
        if !wdoc["openInvoices"].is_object() {
            wdoc["openInvoices"] = json!({});
        }
        wdoc["openInvoices"][key] = json!({"invoiceId": iid, "expires": inv["expires"]});
        let mut stream = json!({"kind": "varnir.invoice", "state": "open", "creator": ID, "wallet": wid, "umid": umid});
        for (k, v) in inv.as_object().unwrap() {
            stream[k] = v.clone();
        }
        self.streams.insert(iid, stream);
    }

    /// The contract's own refusals, so a test cannot sign what the ledger would refuse.
    fn enforce(&self, tx: &Value) -> Option<String> {
        if tx["$entry"] != "create" {
            return None;
        }
        let wid = tx["$o"]["wallet"]["$stream"].as_str().unwrap();
        let inv = &tx["$i"]["owner"]["invoice"];
        let at = now();
        let open: HashMap<String, i64> = self
            .streams
            .get(wid)
            .and_then(|w| w["openInvoices"].as_object())
            .map(|index| {
                index
                    .iter()
                    .filter(|(_, e)| e["expires"].as_i64().unwrap_or(0) > at)
                    .map(|(k, e)| (k.clone(), e["expires"].as_i64().unwrap()))
                    .collect()
            })
            .unwrap_or_default();
        let key = |amount: &str| {
            invoice_index_key(
                inv["network"].as_str().unwrap(),
                inv["token"].as_str(),
                amount,
            )
        };
        let amount = inv["amount"].as_str().unwrap();
        if open.contains_key(&key(amount)) {
            let mut next: u128 = amount.parse::<u128>().unwrap() + 1;
            while open.contains_key(&key(&next.to_string())) {
                next += 1;
            }
            return Some(format!(
                "Invoices - INVOICE_AMOUNT_TAKEN {next}: an open invoice on this wallet already asks for {amount}"
            ));
        }
        if open.len() >= 20 {
            return Some(
                "Invoices - INVOICE_WALLET_FULL: this wallet already has 20 open invoices"
                    .to_string(),
            );
        }
        None
    }

    fn handle_submit(&mut self, tx: &Value, umid: String) -> Reply {
        if let Some(mut hook) = self.hook.take() {
            let answer = hook(self, tx);
            if self.hook.is_none() {
                self.hook = Some(hook);
            }
            if let Some(answer) = answer {
                return answer;
            }
        }
        if let Some(message) = self.refusals.pop_front() {
            return Reply::Body(rejection(&message), self.refusals_after_transport_failure);
        }
        // The engine's own duplicate check comes before any contract runs: the same signed $tx again is refused.
        if self.committed.contains(&umid) {
            return Reply::Body(rejection(&format!("Transaction Exists : {umid}")), false);
        }
        if let Some(message) = self.enforce(tx) {
            return Reply::Body(rejection(&message), false);
        }
        self.committed.push(umid.clone());
        self.commit(tx, &umid);
        if let Some(message) = self.commit_then.take() {
            return Reply::Body(rejection(&message), self.commit_then_after);
        }
        if self.lose_reply > 0 {
            self.lose_reply -= 1;
            return Reply::Unreachable;
        }
        if self.no_umid {
            return Reply::Body(
                json!({"$summary": {"vote": 3, "commit": 1}}).to_string(),
                false,
            );
        }
        Reply::Body(committed(&umid), false)
    }
}

impl Transport for World {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        let ok = |body: Value| {
            Ok(Response {
                status: 200,
                body: body.to_string(),
            })
        };
        let mut st = self.state.lock().unwrap();
        let path = request.path.as_str();
        if request.verb == Verb::Get && path == format!("/users/{ID}/wallets") {
            let rows: Vec<Value> = st
                .wallets
                .iter()
                .map(|(id, chain)| json!({"id": id, "address": format!("addr-{}", &id[..2]), "network": chain, "key_method": "standard"}))
                .collect();
            return ok(Value::Array(rows));
        }
        if let Some(rest) = path.strip_prefix("/pregen-pool/claim/") {
            let parts: Vec<&str> = rest.split('/').collect();
            let (chain, key_method) = (
                parts[0].to_string(),
                parts[2].split('?').next().unwrap().to_string(),
            );
            let wid = st.claim_ids[st.claimed.len()].clone();
            st.claimed.push(chain.clone());
            st.streams
                .entry(wid.clone())
                .or_insert_with(|| wallet_doc(&wid, json!({})));
            if !st.list_lag {
                st.wallets.push((wid.clone(), chain));
            }
            return ok(
                json!({"id": wid, "address": format!("addr-{}", &wid[..2]), "key_method": key_method}),
            );
        }
        if request.verb == Verb::Post && path == "/api/invoices" {
            if let Some(message) = st.api_refusals.pop_front() {
                return Ok(Response {
                    status: 409,
                    body: json!({"error": message}).to_string(),
                });
            }
            let body: Value = serde_json::from_str(request.body.as_deref().unwrap()).unwrap();
            st.api.push((Verb::Post, path.to_string(), body));
            let response = st.api_response.clone();
            return ok(response);
        }
        if let Some(doc) = path
            .strip_prefix("/console/stream/")
            .and_then(|id| st.streams.get(id))
        {
            // The gateway's own copy of a stream (what the read fallback would use).
            return ok(doc.clone());
        }
        if path == format!("/console/stream/{REGISTRY}") {
            let tokens = st.gateway_tokens.clone().unwrap_or_else(|| st.tokens.clone());
            return ok(tokens);
        }
        Ok(Response {
            status: 404,
            body: "{}".to_string(),
        })
    }

    fn submit(&self, body: String) -> Result<(String, bool), VarnirError> {
        let envelope: Value = serde_json::from_str(&body).unwrap();
        let tx = envelope["$tx"].clone();
        let mut st = self.state.lock().unwrap();
        if !matches!(tx["$entry"].as_str(), Some("create" | "cancel" | "payinvoice")) {
            // AssignOwner (a wallet claim): not an invoice transaction.
            return Ok((committed("umid-assign"), false));
        }
        // The umid is the hash of the `$tx` bytes exactly as sent (the envelope ends with them).
        let at = body.find("\"$tx\":").expect("an envelope with $tx") + "\"$tx\":".len();
        assert!(body.ends_with('}'), "the envelope is one object");
        let umid = sha256_hex(&body[at..body.len() - 1]);
        st.sent.push(envelope);
        st.bodies.push(body);
        match st.handle_submit(&tx, umid) {
            Reply::Body(body, after) => Ok((body, after)),
            Reply::Unreachable => Err(VarnirError::unreachable("no node answered")),
        }
    }

    fn send_to_node(&self, _node: &str, request: &Request) -> Result<Response, VarnirError> {
        if request.verb == Verb::Post && request.path == "/" {
            // A transaction sent to a ledger node itself (a tenancy write enters at its family's node).
            self.state.lock().unwrap().entry_node_submits += 1;
            return self
                .submit(request.body.clone().unwrap())
                .map(|(body, _)| Response { status: 200, body });
        }
        assert_eq!(request.path, "/a/stream");
        let body: Value = serde_json::from_str(request.body.as_deref().unwrap()).unwrap();
        let asked: Vec<String> = body["$streams"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect();
        let mut st = self.state.lock().unwrap();
        let bare: Vec<String> = asked
            .iter()
            .filter(|id| !id.ends_with(":stream"))
            .cloned()
            .collect();
        st.reads.extend(bare.iter().cloned());
        let mut lagging = false;
        for id in &bare {
            if let Some(left) = st.lag_reads.get_mut(id).filter(|left| **left > 0) {
                *left -= 1;
                lagging = true;
            }
        }
        if lagging || bare.iter().any(|id| st.unreadable.contains(id)) {
            return Err(VarnirError::unreachable("connection refused"));
        }
        // The registry is a ledger stream like any other (served from `tokens`).
        if !st.tokens.is_null() {
            let registry = st.tokens.clone();
            st.streams.insert(REGISTRY.to_string(), registry);
        } else {
            st.streams.remove(REGISTRY);
        }
        // A fresh copy each time, as a read is: a held reference never sees later commits.
        let reply: Vec<Value> = asked
            .iter()
            .filter_map(|id| match id.strip_suffix(":stream") {
                Some(bare) => st
                    .streams
                    .get(bare)
                    .map(|_| json!({"_id": id, "_rev": "1-meta", "umid": "u".repeat(64), "name": "x", "authorities": [], "txs": []})),
                None => st.streams.get(id).map(|doc| {
                    let mut doc = doc.clone();
                    doc["_id"] = json!(id);
                    doc["_rev"] = json!("1-state");
                    doc
                }),
            })
            .collect();
        Ok(Response {
            status: 200,
            body: Value::Array(reply).to_string(),
        })
    }
}

struct SharedWorld(Arc<World>);

impl Transport for SharedWorld {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        self.0.send(request)
    }
    fn submit(&self, body: String) -> Result<(String, bool), VarnirError> {
        self.0.submit(body)
    }
    fn send_to_node(&self, node: &str, request: &Request) -> Result<Response, VarnirError> {
        self.0.send_to_node(node, request)
    }
}

struct Env {
    client: Client,
    world: Arc<World>,
}

impl Env {
    fn new() -> Self {
        Self::with_contract(Some(INVOICES))
    }

    fn with_contract(invoices: Option<&str>) -> Self {
        Self::build(invoices, true, false)
    }

    fn build(invoices: Option<&str>, nodes: bool, gateway_fallback: bool) -> Self {
        Self::custom(invoices, if nodes { 1 } else { 0 }, gateway_fallback, 1, false)
    }

    /// `node_count` ledger nodes, `quorum` as `node_read_quorum`, and the explicit single-node opt-in.
    fn custom(
        invoices: Option<&str>,
        node_count: usize,
        gateway_fallback: bool,
        quorum: usize,
        allow_single: bool,
    ) -> Self {
        Self::custom_expiring(invoices, node_count, gateway_fallback, quorum, allow_single, None)
    }

    fn custom_expiring(
        invoices: Option<&str>,
        node_count: usize,
        gateway_fallback: bool,
        quorum: usize,
        allow_single: bool,
        expire_after_ms: Option<i64>,
    ) -> Self {
        Self::custom_transfer(invoices, node_count, gateway_fallback, quorum, allow_single, expire_after_ms, None)
    }

    /// As `custom_expiring`, with the `Varnir.CryptoTransfer` id a `pay_invoice` needs.
    fn custom_transfer(
        invoices: Option<&str>,
        node_count: usize,
        gateway_fallback: bool,
        quorum: usize,
        allow_single: bool,
        expire_after_ms: Option<i64>,
        transfer: Option<&str>,
    ) -> Self {
        let world = Arc::new(World {
            state: Mutex::new(State {
                api_response: json!({"id": "x", "url": "/pay/x"}),
                claim_ids: vec![w3(), "c4".repeat(32), "c5".repeat(32)],
                tokens: json!({"tokens": {}}),
                ..State::default()
            }),
        });
        let mut options = ClientOptions::new(ID, KEY);
        options.gateways = vec!["https://gateway.test".to_string()];
        options.api_base_url = Some("https://scanner.varnir.site".to_string());
        options.invoices_contract = invoices.map(str::to_string);
        options.transfer_contract = transfer.map(str::to_string);
        options.assign_owner_contract = Some(ASSIGN_OWNER.to_string());
        options.token_registry_stream = Some(REGISTRY.to_string());
        options.ledger_nodes = (1..=node_count).map(|n| format!("http://node{n}.test")).collect();
        options.node_read_quorum = quorum;
        if let Some(ms) = expire_after_ms {
            options.expire_after_ms = ms;
        }
        options.allow_single_node_invoice_reads = allow_single;
        options.node_read_gateway_fallback = gateway_fallback;
        options.transport = Some(Box::new(SharedWorld(Arc::clone(&world))));
        let mut client = Client::new(options).expect("client");
        client.set_invoice_register_retry_delay(std::time::Duration::ZERO);
        client.set_created_stream_retry_delays(vec![std::time::Duration::ZERO; 3]);
        Self { client, world }
    }

    fn st(&self) -> MutexGuard<'_, State> {
        self.world.state.lock().unwrap()
    }

    /// The account owns this wallet on the chain and the wallet list shows it.
    fn list(&self, wid: &str) {
        self.st()
            .wallets
            .push((wid.to_string(), "niles".to_string()));
    }

    fn doc(&self, wid: &str, extra: Value) {
        self.st()
            .streams
            .insert(wid.to_string(), wallet_doc(wid, extra));
    }

    fn tx(&self, i: usize) -> Value {
        self.st().sent[i]["$tx"].clone()
    }

    fn last_tx(&self) -> Value {
        self.st().sent.last().unwrap()["$tx"].clone()
    }

    fn sent_count(&self) -> usize {
        self.st().sent.len()
    }

    fn api_count(&self) -> usize {
        self.st().api.len()
    }

    fn create(&self, invoice: &NewInvoice) -> Result<varnir_sdk::Invoice, VarnirError> {
        self.client.create_invoice(invoice)
    }

    /// The umid of the n-th committed transaction (1-based).
    fn umid(&self, n: usize) -> String {
        self.st().committed[n - 1].clone()
    }
}

fn nile(amount: &str) -> NewInvoice {
    NewInvoice {
        name: "x".into(),
        amount: amount.into(),
        chain: Some("niles".into()),
        ..NewInvoice::default()
    }
}

fn token(amount: &str, fixed: i64) -> NewInvoice {
    NewInvoice {
        fixed_expire_at: Some(fixed),
        ..nile(amount)
    }
}

fn next_free(mut invoice: NewInvoice) -> NewInvoice {
    invoice.on_amount_taken = OnAmountTaken::NextFree;
    invoice
}

fn mode_of(mode: OnAmountTaken, mut invoice: NewInvoice) -> NewInvoice {
    invoice.on_amount_taken = mode;
    invoice
}

const BOTH_MODES: [OnAmountTaken; 2] = [OnAmountTaken::Refuse, OnAmountTaken::NextFree];

fn fail(result: Result<varnir_sdk::Invoice, VarnirError>) -> VarnirError {
    match result {
        Ok(invoice) => panic!("expected an error, got invoice {}", invoice.id),
        Err(error) => error,
    }
}

fn tx_wallet(tx: &Value) -> String {
    tx["$o"]["wallet"]["$stream"].as_str().unwrap().to_string()
}

fn invoice_in(tx: &Value) -> Value {
    tx["$i"]["owner"]["invoice"].clone()
}

fn far() -> i64 {
    now() + 3_600_000
}

// -- the happy path ---------------------------------------------------------------

#[test]
fn reuses_the_accounts_wallet_and_signs_the_ledger_create() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st().api_response = json!({"id": "abc", "url": "/pay/abc"});
    let before = now();

    let inv = e
        .create(&NewInvoice {
            name: "Order 1042".into(),
            amount: "25.5".into(),
            chain: Some("niles".into()),
            reference: Some("order-1042".into()),
            description: Some("Two coffees".into()),
            callback_url: Some("https://shop.example/hook".into()),
            ..NewInvoice::default()
        })
        .expect("created");

    assert!(
        e.st().claimed.is_empty(),
        "an existing wallet is reused, none is reserved"
    );
    assert_eq!(e.sent_count(), 1);
    let tx = e.tx(0);
    let body = e.st().bodies[0].clone();
    assert_eq!(tx["$contract"], format!("{INVOICES}@1"));
    assert_eq!(tx["$entry"], "create");
    let owner = &tx["$i"]["owner"];
    assert_eq!(owner["$stream"], ID);
    let inv_in = invoice_in(&tx);
    assert_eq!(inv_in["network"], "TRX-NILE");
    assert_eq!(inv_in["token"], "#native");
    assert_eq!(inv_in["amount"], "25500000");
    let expires = inv_in["expires"].as_i64().unwrap();
    assert!(before + 29 * 86_400_000 < expires && expires <= now() + 30 * 86_400_000);
    assert_eq!(tx["$o"], json!({"wallet": {"$stream": w1()}}));

    // The key order IS the signed bytes.
    let at = |needle: &str| {
        body.find(needle)
            .unwrap_or_else(|| panic!("{needle} missing from {body}"))
    };
    let order = [
        "\"$namespace\"",
        "\"$contract\"",
        "\"$entry\"",
        "\"$i\"",
        "\"$o\"",
        "\"$expire\"",
    ];
    assert!(
        order.windows(2).all(|pair| at(pair[0]) < at(pair[1])),
        "{body}"
    );
    assert!(
        body.contains(
            r##""invoice":{"network":"TRX-NILE","token":"#native","amount":"25500000","expires":"##
        ),
        "{body}"
    );

    // $sigs is keyed by the stream id, and the signature verifies over the exact bytes of $tx as sent.
    let envelope = e.st().sent[0].clone();
    assert_eq!(
        envelope["$sigs"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        vec![ID]
    );
    let tx_text = body
        .split_once(r#""$tx":"#)
        .unwrap()
        .1
        .strip_suffix('}')
        .unwrap();
    assert!(verify_payload(
        tx_text,
        envelope["$sigs"][ID].as_str().unwrap(),
        &e.client.public_key
    ));

    // The display copy: only what the ledger does not hold.
    let api = e.st().api.clone();
    assert_eq!(api.len(), 1);
    assert_eq!(api[0].0, Verb::Post);
    assert_eq!(api[0].1, "/api/invoices");
    assert_eq!(
        api[0].2,
        json!({
            "owner": ID,
            "ledgerInvoiceId": invoice_id_of(&e.umid(1)),
            "name": "Order 1042",
            "description": "Two coffees",
            "reference": "order-1042",
            "callbackUrl": "https://shop.example/hook",
        })
    );
    assert_eq!(inv.id, invoice_id_of(&e.umid(1)));
    assert_eq!(inv.url, "https://scanner.varnir.site/pay/abc");
    assert_eq!(inv.path, "/pay/abc");
    assert_eq!(
        (inv.address.as_str(), inv.chain.as_str(), inv.token.as_str()),
        ("addr-a1", "niles", "#native")
    );
    assert_eq!(
        (
            inv.amount.as_str(),
            inv.raw_amount.as_str(),
            inv.amount_adjusted
        ),
        ("25.5", "25500000", false)
    );
    assert_eq!(inv.wallet_id, w1());
    assert_eq!(inv.umid.as_deref(), Some(e.umid(1).as_str()));
    assert!(inv.registered);
    assert_eq!(
        inv.wallets
            .iter()
            .map(|w: &Wallet| w.id.clone())
            .collect::<Vec<_>>(),
        vec![w1()]
    );
}

#[test]
fn a_token_is_found_by_symbol_and_scaled_at_its_decimals() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st().tokens = json!({"tokens": {
        "TRX-NILE": {USDT: {"symbol": "USDT", "decimals": 6}},
        "SEP": {"1c7d4b196cb0c7b01d743fbc6116a902379c7238": {"symbol": "USDT", "decimals": 6}},
    }});
    let inv = e
        .create(&NewInvoice {
            currency: Some("usdt".into()),
            ..nile("2.5")
        })
        .expect("created");
    let made = invoice_in(&e.last_tx());
    assert_eq!(made["token"], USDT);
    assert_eq!(made["amount"], "2500000");
    assert_eq!(inv.token, USDT);
}

#[test]
fn a_token_is_found_by_address_and_a_missing_decimals_is_no_scale() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st().tokens = json!({"tokens": {"TRX-NILE": {USDT: {"symbol": "USDT", "decimals": 6}, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": {"symbol": "ODD"}}}});
    let inv = e
        .create(&NewInvoice {
            currency: Some(format!("0x{}", USDT.to_uppercase())),
            ..nile("1")
        })
        .expect("created");
    assert_eq!(inv.raw_amount, "1000000");
    for currency in ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "ODD"] {
        let before = e.sent_count();
        let error = fail(e.create(&NewInvoice {
            currency: Some(currency.into()),
            ..nile("1")
        }));
        assert_eq!(error.code, ErrorCode::Validation, "{currency}");
        assert_eq!(e.sent_count(), before);
    }
}

#[test]
fn an_ambiguous_or_unknown_symbol_is_refused_before_anything_is_signed() {
    let e = Env::new();
    let error = fail(e.create(&NewInvoice {
        currency: Some("USDT".into()),
        ..nile("1")
    }));
    assert_eq!(error.code, ErrorCode::Validation);
    assert_eq!(e.sent_count(), 0);

    e.st().tokens = json!({"tokens": {"TRX-NILE": {
        USDT: {"symbol": "USDT", "decimals": 6},
        "1111111111111111111111111111111111111111": {"symbol": "usdt", "decimals": 6},
    }}});
    let error = fail(e.create(&NewInvoice {
        currency: Some("USDT".into()),
        ..nile("1")
    }));
    assert_eq!(error.code, ErrorCode::Validation);
    assert!(error.message.contains("ambiguous"), "{}", error.message);
    assert_eq!(e.sent_count(), 0);
}

#[test]
fn an_explicit_wallet_is_read_from_the_ledger_and_must_be_the_accounts() {
    let e = Env::new();
    e.doc(&w2(), json!({"owner": "f".repeat(64)}));
    let error = fail(e.create(&NewInvoice {
        wallet_id: Some(w2()),
        name: "x".into(),
        amount: "1".into(),
        ..NewInvoice::default()
    }));
    assert_eq!(error.code, ErrorCode::NotOwner);
    assert_eq!(e.sent_count(), 0);

    e.doc(&w2(), json!({}));
    let inv = e
        .create(&NewInvoice {
            wallet_id: Some(w2()),
            name: "x".into(),
            amount: "1".into(),
            ..NewInvoice::default()
        })
        .expect("created");
    assert_eq!(inv.chain, "niles");
    assert_eq!(tx_wallet(&e.last_tx()), w2());
}

#[test]
fn an_explicit_wallet_on_another_chain_than_named_is_refused() {
    let e = Env::new();
    e.doc(&w2(), json!({"network": "sep"}));
    let error = fail(e.create(&NewInvoice {
        wallet_id: Some(w2()),
        chain: Some("niles".into()),
        name: "x".into(),
        amount: "1".into(),
        ..NewInvoice::default()
    }));
    assert_eq!(error.code, ErrorCode::Validation);
    assert_eq!(e.sent_count(), 0);
}

#[test]
fn with_no_wallet_one_is_claimed_once_and_then_reused() {
    let e = Env::new();
    e.create(&nile("1")).expect("created");
    assert_eq!(e.st().claimed, vec!["niles".to_string()]);
    assert_eq!(tx_wallet(&e.last_tx()), w3());
}

#[test]
fn new_wallet_always_claims() {
    let e = Env::new();
    e.list(&w1());
    e.create(&NewInvoice {
        new_wallet: true,
        ..nile("1")
    })
    .expect("created");
    assert_eq!(e.st().claimed, vec!["niles".to_string()]);
}

// -- the same amount twice ----------------------------------------------------------

fn open(e: &Env, wid: &str, amounts: &[&str], expires: Option<i64>) {
    let exp = expires.unwrap_or_else(|| now() + 3_600_000);
    let mut index = serde_json::Map::new();
    for a in amounts {
        index.insert(
            invoice_index_key("TRX-NILE", Some("#native"), a),
            json!({"invoiceId": format!("i{a}"), "expires": exp}),
        );
    }
    e.doc(wid, json!({"openInvoices": index}));
}

#[test]
fn a_taken_amount_moves_to_the_next_free_one_and_says_so() {
    let e = Env::new();
    e.list(&w1());
    open(&e, &w1(), &["1000000", "1000001"], None);
    let inv = e.create(&next_free(nile("1"))).expect("created");
    assert_eq!(invoice_in(&e.last_tx())["amount"], "1000002");
    assert_eq!(
        (
            inv.amount.as_str(),
            inv.raw_amount.as_str(),
            inv.amount_adjusted
        ),
        ("1.000002", "1000002", true)
    );
}

#[test]
fn a_taken_amount_is_declined_by_default() {
    let e = Env::new();
    e.list(&w1());
    open(&e, &w1(), &["1000000"], None);
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.next_free_amount(), Some("1000001"));
    assert_eq!(e.sent_count(), 0);
}

#[test]
fn an_expired_entry_does_not_clash() {
    let e = Env::new();
    e.list(&w1());
    open(&e, &w1(), &["1000000"], Some(now() - 1));
    let inv = e.create(&nile("1")).expect("created");
    assert_eq!(inv.raw_amount, "1000000");
    assert!(!inv.amount_adjusted);
}

#[test]
fn refuse_mode_raises_with_the_free_amount_and_signs_nothing() {
    let e = Env::new();
    e.list(&w1());
    open(&e, &w1(), &["1000000"], None);
    let error = fail(e.create(&mode_of(OnAmountTaken::Refuse, nile("1"))));
    assert_eq!(error.next_free_amount(), Some("1000001"));
    assert_eq!(e.sent_count(), 0);
}

/// The wallet read before signing was stale: when the create arrives these amounts are open on the
/// wallet (another invoice's), and the node refuses it, naming `named` as the free amount.
fn stale_clash(e: &Env, taken: &'static [&'static str], named: &'static str) {
    let mut done = false;
    e.st().hook = Some(Box::new(move |st, _tx| {
        if std::mem::replace(&mut done, true) {
            return None;
        }
        let exp = now() + 3_600_000;
        let doc = st.streams.get_mut(&w1()).unwrap();
        if !doc["openInvoices"].is_object() {
            doc["openInvoices"] = json!({});
        }
        for a in taken {
            doc["openInvoices"][invoice_index_key("TRX-NILE", Some("#native"), a)] =
                json!({"invoiceId": format!("i{a}"), "expires": exp});
        }
        Some(Reply::Body(
            rejection(&format!("Invoices - INVOICE_AMOUNT_TAKEN {named}: x")),
            false,
        ))
    }));
}

#[test]
fn a_clash_the_ledger_names_is_followed() {
    // The wallet read was stale: the ledger refuses; the free amount is worked out locally from a fresh read.
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    stale_clash(&e, &["1000000"], "1000001");
    let inv = e.create(&next_free(nile("1"))).expect("created");
    let amounts: Vec<Value> = e
        .st()
        .sent
        .iter()
        .map(|t| invoice_in(&t["$tx"])["amount"].clone())
        .collect();
    assert_eq!(amounts, vec![json!("1000000"), json!("1000001")]);
    assert!(inv.amount_adjusted);
    assert_eq!(inv.raw_amount, "1000001");
}

#[test]
fn a_node_naming_an_inflated_amount_is_not_followed() {
    // The agreed read shows 1000000 taken: the free amount is 1000001, whatever the node says.
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    stale_clash(&e, &["1000000"], "999999999999");
    let inv = e.create(&next_free(nile("1"))).expect("created");
    assert_eq!(inv.raw_amount, "1000001");
    let amounts: Vec<Value> = e
        .st()
        .sent
        .iter()
        .map(|t| invoice_in(&t["$tx"])["amount"].clone())
        .collect();
    assert_eq!(amounts, vec![json!("1000000"), json!("1000001")]);
}

#[test]
fn a_node_naming_a_lower_amount_is_not_followed() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    stale_clash(&e, &["1000000", "1000001"], "5");
    let inv = e.create(&next_free(nile("1"))).expect("created");
    assert_eq!(inv.raw_amount, "1000002");
}

#[test]
fn a_clash_the_agreed_read_does_not_show_is_not_followed() {
    // The node says taken, the agreed read shows the wallet empty: nothing is adjusted, no number is reported.
    for mode in BOTH_MODES {
        let e = Env::new();
        e.list(&w1());
        e.doc(&w1(), json!({}));
        e.st()
            .refusals
            .push_back("Invoices - INVOICE_AMOUNT_TAKEN 1000001: x".into());
        let error = fail(e.create(&mode_of(mode, nile("1"))));
        assert_eq!(error.code, ErrorCode::ContractRejected);
        assert_eq!(error.next_free_amount(), None);
        assert_eq!(e.sent_count(), 1);
    }
}

#[test]
fn a_followed_amount_more_than_50_units_above_the_asked_one_is_refused() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    let taken: &'static [&'static str] = Box::leak(
        (0..52)
            .map(|n| &*Box::leak((1_000_000 + n).to_string().into_boxed_str()))
            .collect::<Vec<&'static str>>()
            .into_boxed_slice(),
    );
    stale_clash(&e, taken, "1000001");
    let error = fail(e.create(&next_free(nile("1"))));
    assert_eq!(error.code, ErrorCode::ContractRejected);
    assert!(error.message.contains("not followed"), "{}", error.message);
    assert_eq!(e.sent_count(), 1);
}

#[test]
fn the_clash_in_refuse_mode_is_raised_with_a_locally_computed_amount() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    stale_clash(&e, &["1000000"], "424242");
    let error = fail(e.create(&mode_of(OnAmountTaken::Refuse, nile("1"))));
    assert_eq!(error.next_free_amount(), Some("1000001"));
    assert_eq!(e.sent_count(), 1);
}

#[test]
fn a_full_wallet_moves_to_the_next_then_claims_one() {
    let e = Env::new();
    e.list(&w1());
    e.list(&w2());
    e.doc(&w1(), json!({}));
    e.doc(&w2(), json!({}));
    let full = "Invoices - INVOICE_WALLET_FULL: this wallet already has 20 open invoices; use another wallet, or cancel one";
    e.st().refusals.extend([full.to_string(), full.to_string()]);
    let inv = e.create(&nile("1")).expect("created");
    let wallets: Vec<String> = e.st().sent.iter().map(|t| tx_wallet(&t["$tx"])).collect();
    assert_eq!(wallets, vec![w1(), w2(), w3()]);
    assert_eq!(e.st().claimed, vec!["niles".to_string()]);
    assert_eq!(inv.wallet_id, w3());
}

#[test]
fn a_full_explicit_wallet_is_an_error_not_a_new_wallet() {
    let e = Env::new();
    e.doc(&w1(), json!({}));
    e.st()
        .refusals
        .push_back("Invoices - INVOICE_WALLET_FULL: x".into());
    let error = fail(e.create(&NewInvoice {
        wallet_id: Some(w1()),
        name: "x".into(),
        amount: "1".into(),
        ..NewInvoice::default()
    }));
    assert!(error.message.contains("INVOICE_WALLET_FULL"));
    assert!(e.st().claimed.is_empty());
}

#[test]
fn a_wallet_that_cannot_take_invoices_is_skipped_without_a_request() {
    let e = Env::new();
    e.list(&w1());
    e.list(&w2());
    e.doc(&w1(), json!({"retired": true}));
    e.doc(&w2(), json!({"depositFeeRule": {"tenantId": "t"}}));
    e.create(&nile("1")).expect("created");
    let wallets: Vec<String> = e.st().sent.iter().map(|t| tx_wallet(&t["$tx"])).collect();
    assert_eq!(wallets, vec![w3()]);
}

#[test]
fn a_tenancy_member_refused_by_the_ledger_is_never_sent_to_a_gateway() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st().refusals.push_back("Invoices - this identity belongs to a tenancy: its invoices belong to that tenancy and carry its fees, so create them through the tenancy's gateway.".into());
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.code, ErrorCode::ContractRejected);
    assert!(error.message.starts_with("The ledger counts this identity as a tenancy member"), "{}", error.message);
    assert!(!error.message.contains("prepare-invoice"), "{}", error.message);
    assert_eq!(e.api_count(), 0);
}

#[test]
fn a_refusal_for_want_of_a_live_tenancy_key_says_member_signed_invoices_are_not_allowed() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st().refusals.push_back("Invoices - a tenancy invoice needs a live tenancy key's signature on the shard ($i.tenant): create it through the tenancy's gateway, or, if the tenancy allows member-signed invoices, name the shard in $o.tenant".into());
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.code, ErrorCode::ContractRejected);
    assert!(error.message.starts_with("This identity belongs to a tenancy that does not allow member-signed invoices"), "{}", error.message);
}

#[test]
fn a_non_owner_key_is_not_owner() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st()
        .refusals
        .push_back("Invoices - only the identity's own owner key may create an invoice".into());
    assert_eq!(fail(e.create(&nile("1"))).code, ErrorCode::NotOwner);
}

#[test]
fn no_invoices_contract_configured_points_at_the_scanner_fallback() {
    let e = Env::with_contract(None);
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.code, ErrorCode::Validation);
    assert!(
        error.message.contains("create_scanner_invoice"),
        "{}",
        error.message
    );
    assert!(
        error.message.contains("invoices_contract"),
        "{}",
        error.message
    );
    let error = e.client.cancel_invoice(INV, None).unwrap_err();
    assert_eq!(error.code, ErrorCode::Validation);
}

#[test]
fn bad_input_is_refused_before_any_request() {
    let cases: Vec<(&str, NewInvoice)> = vec![
        (
            "no name",
            NewInvoice {
                name: "".into(),
                ..nile("1")
            },
        ),
        (
            "neither chain nor wallet",
            NewInvoice {
                chain: None,
                ..nile("1")
            },
        ),
        ("zero", nile("0")),
        ("too many decimals", nile("1.0000001")),
        (
            "negative expires_in",
            NewInvoice {
                expires_in: Some(-5),
                ..nile("1")
            },
        ),
        (
            "91 days",
            NewInvoice {
                expires_in: Some(91 * 86_400),
                ..nile("1")
            },
        ),
        (
            "both expiries",
            NewInvoice {
                expires_in: Some(5),
                expires_at: Some(1),
                ..nile("1")
            },
        ),
        (
            "wallet_id and new_wallet",
            NewInvoice {
                wallet_id: Some(w1()),
                new_wallet: true,
                ..nile("1")
            },
        ),
        (
            "unknown chain",
            NewInvoice {
                chain: Some("nowhere".into()),
                ..nile("1")
            },
        ),
        (
            "wallet_id not hex",
            NewInvoice {
                wallet_id: Some("nope".into()),
                chain: None,
                ..nile("1")
            },
        ),
    ];
    for (what, invoice) in cases {
        let e = Env::new();
        let error = fail(e.create(&invoice));
        assert_eq!(
            error.code,
            ErrorCode::Validation,
            "{what}: {}",
            error.message
        );
        assert_eq!(e.sent_count(), 0, "{what}");
        assert_eq!(e.api_count(), 0, "{what}");
        assert!(
            e.st().reads.is_empty() && e.st().claimed.is_empty(),
            "{what}"
        );
    }
}

#[test]
fn expires_in_sets_the_invoices_expiry() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    let at = now();
    let inv = e
        .create(&NewInvoice {
            expires_in: Some(3600),
            ..nile("1")
        })
        .expect("created");
    assert!((inv.expires_at - (at + 3_600_000)).abs() < 5_000);
    assert_eq!(
        invoice_in(&e.last_tx())["expires"].as_i64().unwrap(),
        inv.expires_at
    );
}

// -- the display copy ------------------------------------------------------------------

#[test]
fn a_refused_registration_still_returns_the_invoice_that_exists() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st()
        .api_refusals
        .push_back("This reference id is already in use by another invoice.".into());
    let inv = e
        .create(&NewInvoice {
            reference: Some("dup".into()),
            ..nile("1")
        })
        .expect("created");
    assert_eq!(e.sent_count(), 1);
    assert!(!inv.registered);
    assert!(inv
        .registration_error
        .as_deref()
        .unwrap()
        .contains("already in use"));
    assert_eq!(inv.id, invoice_id_of(&e.umid(1)));
    // Fix the reference and register again: the ledger invoice is not created twice.
    let shown = e
        .client
        .register_invoice(&inv.id, "x", None, Some("other"), None)
        .expect("registered");
    assert_eq!(e.sent_count(), 1);
    assert_eq!(e.st().api.last().unwrap().2["ledgerInvoiceId"], inv.id);
    assert!(shown.is_object());
}

#[test]
fn registration_waits_for_the_scanner_to_see_the_invoice() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st().api_refusals.extend([
        "No such invoice on the ledger. If you have just created it, it may not have reached every node yet; try again.".to_string(),
        "The ledger could not be read just now; try again.".to_string(),
    ]);
    let inv = e.create(&nile("1")).expect("created");
    assert!(inv.registered);
    assert_eq!(e.api_count(), 1);
    assert_eq!(e.sent_count(), 1);
}

#[test]
fn registration_waits_for_a_new_wallet_and_the_creating_transaction() {
    for lag in [
        "The invoice's wallet is not one of this identity's wallets here.",
        "The transaction that created that stream is not on the ledger.",
    ] {
        let e = Env::new();
        e.st()
            .api_refusals
            .extend([lag.to_string(), lag.to_string()]);
        let inv = e.create(&nile("1")).expect("created");
        assert!(inv.registered, "{lag}");
        assert_eq!(e.sent_count(), 1);
    }
}

#[test]
fn a_200_with_a_non_json_body_is_a_varnir_error() {
    struct Html;
    impl Transport for Html {
        fn send(&self, _: &Request) -> Result<Response, VarnirError> {
            Ok(Response {
                status: 200,
                body: "<html>oops</html>".to_string(),
            })
        }
    }
    let mut options = ClientOptions::new(ID, KEY);
    options.gateways = vec!["https://gateway.test".to_string()];
    options.api_base_url = Some("https://scanner.varnir.site".to_string());
    options.transport = Some(Box::new(Html));
    let client = Client::new(options).expect("client");
    assert!(client
        .register_invoice(&"a".repeat(64), "x", None, None, None)
        .is_err());
}

// -- cancel -------------------------------------------------------------------------------

fn invoice_doc(extra: Value) -> Value {
    let mut doc = json!({"kind": "varnir.invoice", "state": "open", "creator": ID, "wallet": w1()});
    for (key, value) in extra.as_object().cloned().unwrap_or_default() {
        doc[key] = value;
    }
    doc
}

#[test]
fn cancel_builds_and_signs_the_ledger_cancel() {
    let e = Env::new();
    e.st().streams.insert(INV.into(), invoice_doc(json!({})));
    let result = e.client.cancel_invoice(INV, None).expect("cancelled");
    let tx = e.last_tx();
    let body = e.st().bodies[0].clone();
    let at = |needle: &str| body.find(needle).unwrap();
    let order = [
        "\"$namespace\"",
        "\"$contract\"",
        "\"$entry\"",
        "\"$i\"",
        "\"$o\"",
        "\"$expire\"",
    ];
    assert!(
        order.windows(2).all(|pair| at(pair[0]) < at(pair[1])),
        "{body}"
    );
    assert_eq!(tx["$entry"], "cancel");
    assert_eq!(tx["$contract"], format!("{INVOICES}@1"));
    assert_eq!(tx["$i"], json!({"owner": {"$stream": ID}}));
    assert_eq!(
        tx["$o"],
        json!({"invoice": {"$stream": INV}, "wallet": {"$stream": w1()}})
    );
    let envelope = e.st().sent[0].clone();
    assert_eq!(
        envelope["$sigs"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        vec![ID]
    );
    assert_eq!(
        (result.id.as_str(), result.umid.as_deref()),
        (INV, Some(e.umid(1).as_str()))
    );
    assert_eq!(e.api_count(), 0);
}

#[test]
fn cancel_refuses_before_signing() {
    let cases: Vec<(Option<Value>, ErrorCode)> = vec![
        (None, ErrorCode::NotFound),
        (Some(json!({"kind": "varnir.wallet"})), ErrorCode::NotFound),
        (
            Some(invoice_doc(json!({"creator": "f".repeat(64)}))),
            ErrorCode::NotOwner,
        ),
        (
            Some(invoice_doc(json!({"state": "paid"}))),
            ErrorCode::AlreadySettled,
        ),
        (
            Some(invoice_doc(json!({"state": "cancelled"}))),
            ErrorCode::AlreadySettled,
        ),
    ];
    for (doc, code) in cases {
        let e = Env::new();
        if let Some(doc) = &doc {
            e.st().streams.insert(INV.into(), doc.clone());
        }
        let error = e.client.cancel_invoice(INV, None).unwrap_err();
        assert_eq!(error.code, code, "{doc:?}");
        assert_eq!(e.sent_count(), 0);
    }
}

#[test]
fn cancel_wants_a_64_hex_id() {
    let e = Env::new();
    assert_eq!(
        e.client.cancel_invoice("INV123", None).unwrap_err().code,
        ErrorCode::Validation
    );
}

#[test]
fn cancel_after_a_transport_failure_is_done_or_unknown() {
    let e = Env::new();
    e.st().streams.insert(INV.into(), invoice_doc(json!({})));
    e.st()
        .refusals
        .push_back("Invoices - this invoice is cancelled, not open".into());
    e.st().refusals_after_transport_failure = true;
    assert_eq!(
        e.client.cancel_invoice(INV, None).unwrap_err().code,
        ErrorCode::OutcomeUnknown
    );

    // The first node did commit the cancel: the fresh read says so.
    e.st()
        .refusals
        .push_back("Invoices - this invoice is cancelled, not open".into());
    e.st().hook = Some(Box::new(|st, _tx| {
        st.streams.insert(
            INV.into(),
            invoice_doc(json!({"state": "cancelled", "closedUmid": "umid-c"})),
        );
        None
    }));
    let done = e.client.cancel_invoice(INV, None).expect("done");
    assert_eq!(
        (done.id.as_str(), done.umid.as_deref()),
        (INV, Some("umid-c"))
    );
}

#[test]
fn a_cancel_refused_after_a_transport_failure_on_a_paid_invoice_is_already_settled() {
    let e = Env::new();
    e.st().streams.insert(INV.into(), invoice_doc(json!({})));
    e.st().hook = Some(Box::new(|st, _tx| {
        st.streams
            .insert(INV.into(), invoice_doc(json!({"state": "paid"})));
        None
    }));
    e.st()
        .refusals
        .push_back("Invoices - this invoice is paid, not open".into());
    e.st().refusals_after_transport_failure = true;
    assert_eq!(
        e.client.cancel_invoice(INV, None).unwrap_err().code,
        ErrorCode::AlreadySettled
    );
}

#[test]
fn a_clean_cancel_refusal_is_raised_as_it_came() {
    let e = Env::new();
    e.st().streams.insert(INV.into(), invoice_doc(json!({})));
    e.st()
        .refusals
        .push_back("Invoices - this invoice is paid, not open".into());
    let error = e.client.cancel_invoice(INV, None).unwrap_err();
    assert!(error.message.contains("is paid"));
    assert_ne!(error.code, ErrorCode::OutcomeUnknown);
}

// -- retry safety (H1, H2) --------------------------------------------------------------------

/// A wallet the account owns, and a retry token two minutes ahead.
fn retry_env(e: &Env) -> i64 {
    e.list(&w1());
    e.doc(&w1(), json!({}));
    now() + 120_000
}

#[test]
fn a_retry_after_a_lost_reply_returns_the_committed_invoice() {
    for mode in BOTH_MODES {
        let e = Env::new();
        let fixed = retry_env(&e);
        e.st().lose_reply = 1;
        let first = fail(e.create(&mode_of(mode, token("1", fixed))));
        assert_eq!(first.code, ErrorCode::NodeUnreachable);
        assert_eq!(e.sent_count(), 1);
        // The fake wallet now records the commit, as the ledger does.
        assert_eq!(
            e.st().streams[&w1()]["openInvoices"]
                .as_object()
                .unwrap()
                .len(),
            1
        );

        let inv = e.create(&mode_of(mode, token("1", fixed))).expect("found");
        assert_eq!(e.sent_count(), 1, "no second create was signed");
        assert_eq!(inv.id, invoice_id_of(&e.umid(1)));
        assert_eq!(inv.raw_amount, "1000000");
        assert!(!inv.amount_adjusted);
        assert_eq!(
            e.st().api.last().unwrap().2["ledgerInvoiceId"],
            inv.id,
            "the display copy is registered on the retry"
        );
    }
}

#[test]
fn without_a_fixed_expiry_a_same_amount_call_is_a_clash_not_a_match() {
    let e = Env::new();
    retry_env(&e);
    e.create(&nile("1")).expect("created");
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.next_free_amount(), Some("1000001"));
    assert_eq!(e.sent_count(), 1);
}

#[test]
fn a_different_invoice_at_the_amount_is_never_taken_for_the_retry() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.create(&NewInvoice {
        expires_in: Some(3600),
        ..nile("1")
    })
    .expect("created");
    let error = fail(e.create(&token("1", fixed)));
    assert_eq!(error.next_free_amount(), Some("1000001"));
}

#[test]
fn a_refusal_after_a_transport_failure_is_an_unknown_outcome_not_a_resign() {
    for message in [
        "Invoices - INVOICE_AMOUNT_TAKEN 1000001: x",
        "Invoices - INVOICE_WALLET_FULL: x",
        "Invoices - the wallet cannot take an invoice: the wallet is retired",
    ] {
        for mode in BOTH_MODES {
            let e = Env::new();
            e.list(&w1());
            e.list(&w2());
            e.doc(&w1(), json!({}));
            e.doc(&w2(), json!({}));
            e.st().refusals.push_back(message.into());
            e.st().refusals_after_transport_failure = true;
            let error = fail(e.create(&mode_of(mode, nile("1"))));
            assert_eq!(error.code, ErrorCode::OutcomeUnknown, "{message}");
            assert_eq!(
                e.sent_count(),
                1,
                "nothing was signed again, no other wallet was tried"
            );
        }
    }
}

#[test]
fn a_refusal_after_a_transport_failure_finds_our_own_commit() {
    // The earlier node committed; the next node refused the duplicate as a clash.
    let e = Env::new();
    let fixed = retry_env(&e);
    e.st().hook = Some(Box::new(|st, tx| {
        // What the first node did before its reply was lost:
        let iid = invoice_id_of("umid-9");
        let inv = invoice_in(tx);
        let key = invoice_index_key(
            inv["network"].as_str().unwrap(),
            inv["token"].as_str(),
            inv["amount"].as_str().unwrap(),
        );
        st.streams.get_mut(&w1()).unwrap()["openInvoices"] =
            json!({key: {"invoiceId": iid, "expires": inv["expires"]}});
        let mut stream = json!({"kind": "varnir.invoice", "state": "open", "creator": ID, "wallet": w1(), "umid": "umid-9"});
        for (k, v) in inv.as_object().unwrap() {
            stream[k] = v.clone();
        }
        st.streams.insert(iid, stream);
        Some(Reply::Body(
            rejection("Invoices - INVOICE_AMOUNT_TAKEN 1000001: x"),
            true,
        ))
    }));
    let inv = e.create(&next_free(token("1", fixed))).expect("found");
    assert_eq!(inv.id, invoice_id_of("umid-9"));
    assert!(!inv.amount_adjusted);
    assert_eq!(e.sent_count(), 1);
}

#[test]
fn a_clean_clash_is_still_followed_when_no_node_failed() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    stale_clash(&e, &["1000000"], "1000001");
    let inv = e.create(&next_free(nile("1"))).expect("created");
    assert_eq!(inv.raw_amount, "1000001");
    assert_eq!(e.sent_count(), 2);
}

#[test]
fn a_committed_create_with_no_umid_is_an_unknown_outcome() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st().no_umid = true;
    assert_eq!(fail(e.create(&nile("1"))).code, ErrorCode::OutcomeUnknown);
    assert_eq!(e.api_count(), 0);
}

// -- wallets: lazy reads and the contract's own checks -----------------------------------------

#[test]
fn wallet_state_is_read_one_wallet_at_a_time() {
    let e = Env::new();
    for w in [w1(), w2(), w3()] {
        e.list(&w);
        e.doc(&w, json!({}));
    }
    e.create(&nile("1")).expect("created");
    let reads = e.st().reads.clone();
    assert!(
        !reads.contains(&w2()) && !reads.contains(&w3()),
        "{reads:?}"
    );
}

#[test]
fn a_present_field_counts_even_when_null_as_the_contract_reads_it() {
    let e = Env::new();
    e.list(&w1());
    e.list(&w2());
    e.doc(&w1(), json!({"retired": null}));
    e.doc(&w2(), json!({"depositFeeRule": null})); // null is allowed here, as in the contract
    e.create(&nile("1")).expect("created");
    assert_eq!(tx_wallet(&e.last_tx()), w2());
}

#[test]
fn other_unusable_wallets_are_skipped() {
    for extra in [
        json!({"role": "gas"}),
        json!({"type": "utxo"}),
        json!({"utxoBook": {}}),
        json!({"signed": 1}),
        json!({"mpcProtocol": "mpc2"}),
    ] {
        let e = Env::new();
        e.list(&w1());
        e.list(&w2());
        e.doc(&w1(), extra.clone());
        e.doc(&w2(), json!({}));
        e.create(&nile("1")).expect("created");
        assert_eq!(tx_wallet(&e.last_tx()), w2(), "{extra}");
    }
}

#[test]
fn an_advanced_wallet_with_a_canary_is_usable() {
    let e = Env::new();
    e.list(&w1());
    e.doc(
        &w1(),
        json!({"mpcProtocol": "mpc2", "diffConfirmed": {"sig": "s"}}),
    );
    e.create(&nile("1")).expect("created");
    assert_eq!(tx_wallet(&e.last_tx()), w1());
}

#[test]
fn a_ledger_lifecycle_refusal_on_the_reuse_path_tries_the_next_wallet() {
    let e = Env::new();
    e.list(&w1());
    e.list(&w2());
    e.doc(&w1(), json!({}));
    e.doc(&w2(), json!({}));
    e.st().refusals.push_back("Invoices - the wallet cannot take an invoice: the Advanced wallet has no canary signature or signed DiffConsensus proof yet".into());
    let inv = e.create(&nile("1")).expect("created");
    assert_eq!(inv.wallet_id, w2());
    assert_eq!(e.sent_count(), 2);
}

// -- re-review probes P1 to P5 --------------------------------------------------------------------

/// An open invoice of ANOTHER identity at this wallet and amount.
fn foreign_open(e: &Env, wid: &str, amount: &str) {
    let exp = now() + 3_600_000;
    let iid = format!("{FOREIGN}{amount}");
    {
        let mut st = e.st();
        let doc = st
            .streams
            .entry(wid.to_string())
            .or_insert_with(|| wallet_doc(wid, json!({})));
        if !doc["openInvoices"].is_object() {
            doc["openInvoices"] = json!({});
        }
        doc["openInvoices"][invoice_index_key("TRX-NILE", Some("#native"), amount)] =
            json!({"invoiceId": iid, "expires": exp});
        st.streams.insert(
            iid,
            json!({"kind": "varnir.invoice", "state": "open", "creator": "e".repeat(64), "wallet": wid,
                   "network": "TRX-NILE", "token": "#native", "amount": amount, "expires": exp}),
        );
    }
}

fn remove_open(e: &Env, wid: &str, amount: &str) {
    e.st().streams.get_mut(wid).unwrap()["openInvoices"]
        .as_object_mut()
        .unwrap()
        .remove(&invoice_index_key("TRX-NILE", Some("#native"), amount));
}

#[test]
fn p1_a_retry_finds_our_invoice_at_an_adjusted_amount() {
    let e = Env::new();
    let fixed = retry_env(&e);
    foreign_open(&e, &w1(), "1000000");
    e.st().lose_reply = 1;
    fail(e.create(&next_free(token("1", fixed))));
    assert_eq!(invoice_in(&e.last_tx())["amount"], "1000001");
    let inv = e.create(&next_free(token("1", fixed))).expect("found");
    assert_eq!(e.sent_count(), 1, "no second invoice at 1000002");
    assert_eq!(inv.raw_amount, "1000001");
    assert!(inv.amount_adjusted);
    assert_eq!(inv.id, invoice_id_of(&e.umid(1)));
}

#[test]
fn p2_two_unrelated_calls_with_the_same_expiry_never_share_an_invoice() {
    let e = Env::new();
    retry_env(&e);
    let at = far();
    let alice = e
        .create(&NewInvoice {
            name: "alice".into(),
            expires_at: Some(at),
            ..nile("1")
        })
        .expect("created");
    let error = fail(e.create(&NewInvoice {
        name: "bob".into(),
        expires_at: Some(at),
        ..nile("1")
    }));
    assert_eq!(error.next_free_amount(), Some("1000001"));
    let names: Vec<Value> = e.st().api.iter().map(|a| a.2["name"].clone()).collect();
    assert_eq!(names, vec![json!("alice")]);
    assert_eq!(e.st().api[0].2["ledgerInvoiceId"], alice.id);
    // Even in next_free mode bob gets his own invoice at the next amount.
    let bob = e
        .create(&next_free(NewInvoice {
            name: "bob".into(),
            expires_at: Some(at),
            ..nile("1")
        }))
        .expect("created");
    assert_ne!(bob.id, alice.id);
    assert_eq!(bob.raw_amount, "1000001");
}

#[test]
fn a_matching_looking_invoice_with_other_terms_is_not_ours() {
    for change in [
        json!({"creator": "e".repeat(64)}),
        json!({"state": "paid"}),
        json!({"state": "cancelled"}),
        json!({"wallet": w2()}),
        json!({"expires": 5}),
        json!({"network": "SEP"}),
        json!({"token": USDT}),
        json!({"kind": "varnir.wallet"}),
    ] {
        let e = Env::new();
        let fixed = retry_env(&e);
        e.create(&token("1", fixed)).expect("created");
        let iid = invoice_id_of(&e.umid(1));
        for (k, v) in change.as_object().unwrap() {
            e.st().streams.get_mut(&iid).unwrap()[k] = v.clone();
        }
        let error = fail(e.create(&token("1", fixed)));
        assert_eq!(error.next_free_amount(), Some("1000001"), "{change}");
        assert_eq!(e.sent_count(), 1);
    }
}

#[test]
fn the_amount_limit_is_30_digits() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.create(&nile(&"9".repeat(24))).expect("30 digits raw");
    let error = fail(e.create(&nile(&format!("1{}", "0".repeat(24))))); // 31 digits raw
    assert_eq!(error.code, ErrorCode::Validation);
    assert_eq!(e.sent_count(), 1);
}

#[test]
fn a_30_digit_raw_amount_is_signed_as_exact_digits() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    let inv = e.create(&nile(&"9".repeat(24))).expect("created");
    assert_eq!(
        invoice_in(&e.last_tx())["amount"],
        format!("{}000000", "9".repeat(24))
    );
    assert_eq!(inv.amount, "9".repeat(24));
}

#[test]
fn p4_any_refusal_after_a_transport_failure_is_unknown_without_our_commit() {
    for message in [
        "Transaction Exists",
        "Stream position stale",
        "Invoices - something else entirely",
    ] {
        let e = Env::new();
        let fixed = retry_env(&e);
        e.st().refusals.push_back(message.into());
        e.st().refusals_after_transport_failure = true;
        let error = fail(e.create(&token("1", fixed)));
        assert_eq!(error.code, ErrorCode::OutcomeUnknown, "{message}");
        assert_eq!(e.sent_count(), 1);
    }
}

#[test]
fn p4_any_refusal_after_a_transport_failure_returns_our_commit_when_it_is_there() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.st().commit_then = Some("Transaction Exists".into());
    e.st().commit_then_after = true;
    let inv = e.create(&token("1", fixed)).expect("found");
    assert_eq!(inv.id, invoice_id_of(&e.umid(1)));
    assert_eq!(e.sent_count(), 1);
}

#[test]
fn p4_without_the_retry_token_there_is_no_lookup_only_unknown() {
    let e = Env::new();
    retry_env(&e);
    e.st().commit_then = Some("Transaction Exists".into());
    e.st().commit_then_after = true;
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.code, ErrorCode::OutcomeUnknown);
    assert_eq!(e.sent_count(), 1);
}

#[test]
fn p3_a_clean_clash_on_a_retry_is_checked_against_a_fresh_read() {
    // The wallet read before signing was stale; the ledger says taken because of our own commit.
    for mode in BOTH_MODES {
        let e = Env::new();
        let fixed = retry_env(&e);
        e.st().commit_then = Some("Invoices - INVOICE_AMOUNT_TAKEN 1000001: x".into());
        let inv = e.create(&mode_of(mode, token("1", fixed))).expect("found");
        assert_eq!(e.sent_count(), 1);
        assert_eq!(inv.id, invoice_id_of(&e.umid(1)));
        assert!(!inv.amount_adjusted);
    }
}

#[test]
fn p3_a_clean_clash_on_a_retry_with_an_unreadable_wallet_is_unknown() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.st().hook = Some(Box::new(|st, _tx| {
        st.unreadable.insert(w1());
        Some(Reply::Body(
            rejection("Invoices - INVOICE_AMOUNT_TAKEN 1000001: x"),
            false,
        ))
    }));
    let error = fail(e.create(&next_free(token("1", fixed))));
    assert_eq!(error.code, ErrorCode::OutcomeUnknown);
}

#[test]
fn a_retry_that_cannot_read_the_wallet_signs_nothing() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.st().unreadable.insert(w1());
    let error = fail(e.create(&token("1", fixed)));
    assert_eq!(error.code, ErrorCode::OutcomeUnknown);
    assert_eq!(e.sent_count(), 0);
}

#[test]
fn p5_a_retry_is_refused_together_with_new_wallet() {
    let e = Env::new();
    let error = fail(e.create(&NewInvoice {
        new_wallet: true,
        fixed_expire_at: Some(now() + 60_000),
        ..nile("1")
    }));
    assert_eq!(error.code, ErrorCode::Validation);
    assert_eq!(e.sent_count(), 0);
    assert!(e.st().claimed.is_empty());
}

#[test]
fn p5_a_retry_whose_first_wallet_is_now_full_still_finds_its_invoice() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.list(&w2());
    e.doc(&w2(), json!({}));
    e.st().lose_reply = 1;
    fail(e.create(&token("1", fixed)));
    let at = far();
    for n in 0..19 {
        e.st().streams.get_mut(&w1()).unwrap()["openInvoices"][format!("niles:#native:{n}")] =
            json!({"invoiceId": format!("i{n}"), "expires": at});
    }
    e.st()
        .refusals
        .push_back("Invoices - INVOICE_WALLET_FULL: x".into()); // a create at W1 would now be refused clean
    let inv = e.create(&token("1", fixed)).expect("found");
    assert_eq!(e.sent_count(), 1);
    assert_eq!(inv.id, invoice_id_of(&e.umid(1)));
}

#[test]
fn p5_a_retry_finds_the_invoice_on_a_later_wallet() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.list(&w2());
    e.doc(&w2(), json!({}));
    e.st()
        .refusals
        .push_back("Invoices - INVOICE_WALLET_FULL: x".into());
    e.st().lose_reply = 1;
    fail(e.create(&token("1", fixed)));
    let wallets: Vec<String> = e.st().sent.iter().map(|t| tx_wallet(&t["$tx"])).collect();
    assert_eq!(wallets, vec![w1(), w2()]);
    let inv = e.create(&token("1", fixed)).expect("found");
    assert_eq!(e.sent_count(), 2);
    assert_eq!(inv.wallet_id, w2());
}

// -- final-check scenarios (one simple rule: scan all open entries) ------------------------------------

#[test]
fn r1_a_neighbour_freed_before_the_retry_does_not_hide_our_invoice() {
    let e = Env::new();
    let fixed = retry_env(&e);
    foreign_open(&e, &w1(), "1000000");
    e.st().lose_reply = 1;
    fail(e.create(&next_free(token("1", fixed))));
    // The foreign invoice below ours is cancelled/paid/expired: 1000000 is free again.
    remove_open(&e, &w1(), "1000000");
    let inv = e.create(&next_free(token("1", fixed))).expect("found");
    assert_eq!(e.sent_count(), 1, "no second invoice at 1000000");
    assert_eq!(inv.id, invoice_id_of(&e.umid(1)));
    assert_eq!(inv.raw_amount, "1000001");
    assert!(inv.amount_adjusted);
}

#[test]
fn r1_our_invoice_is_found_whatever_amount_it_was_signed_at() {
    // The asked amount is free, our invoice sits far above it: the scan does not walk from the asked amount.
    let e = Env::new();
    let fixed = retry_env(&e);
    for a in ["1000000", "1000001", "1000002"] {
        foreign_open(&e, &w1(), a);
    }
    e.st().lose_reply = 1;
    fail(e.create(&next_free(token("1", fixed))));
    assert_eq!(invoice_in(&e.last_tx())["amount"], "1000003");
    for gone in ["1000000", "1000001", "1000002"] {
        remove_open(&e, &w1(), gone);
    }
    let inv = e.create(&next_free(token("1", fixed))).expect("found");
    assert_eq!(e.sent_count(), 1);
    assert_eq!(inv.raw_amount, "1000003");
}

#[test]
fn r2_a_retry_never_claims_a_wallet_and_the_first_call_names_the_one_it_claimed() {
    let e = Env::new();
    e.st().list_lag = true;
    e.st().lose_reply = 1;
    let first = fail(e.create(&nile("1"))); // no token: may claim
    assert_eq!(e.st().claimed, vec!["niles".to_string()]);
    assert_eq!(first.wallet_id(), Some(w3().as_str()));

    let fixed = now() + 120_000;
    let retry = fail(e.create(&token("1", fixed)));
    assert_eq!(
        retry.code,
        ErrorCode::Validation,
        "not retryable: an automated retry would loop"
    );
    assert!(retry.message.contains("wallet_id"));
    assert_eq!(
        e.st().claimed,
        vec!["niles".to_string()],
        "a retry claims nothing"
    );
    assert_eq!(e.sent_count(), 1);
}

#[test]
fn r2_a_retry_with_the_wallet_id_reads_that_wallet_even_when_the_index_lags() {
    let e = Env::new();
    e.st().list_lag = true;
    e.doc(&w3(), json!({}));
    let fixed = now() + 120_000;
    e.st().lose_reply = 1;
    let by_id = |fixed| NewInvoice {
        wallet_id: Some(w3()),
        name: "x".into(),
        amount: "1".into(),
        fixed_expire_at: Some(fixed),
        ..NewInvoice::default()
    };
    fail(e.create(&by_id(fixed)));
    let inv = e.create(&by_id(fixed)).expect("found");
    assert_eq!(e.sent_count(), 1);
    assert_eq!(inv.id, invoice_id_of(&e.umid(1)));
}

#[test]
fn r2_with_the_token_and_every_wallet_full_nothing_is_claimed() {
    let e = Env::new();
    let fixed = retry_env(&e);
    let at = far();
    for n in 0..20 {
        e.st().streams.get_mut(&w1()).unwrap()["openInvoices"][format!("niles:#native:{n}")] =
            json!({"invoiceId": format!("i{n}"), "expires": at});
        e.st().streams.insert(
            format!("i{n}"),
            json!({"kind": "varnir.invoice", "state": "open", "creator": "e".repeat(64)}),
        );
    }
    let error = fail(e.create(&token("1", fixed)));
    assert!(e.st().claimed.is_empty());
    assert_eq!(error.code, ErrorCode::Validation);
}

#[test]
fn r3_an_explicit_expiry_and_the_retry_token_are_refused_together() {
    let e = Env::new();
    retry_env(&e);
    let at = now();
    let error = fail(e.create(&NewInvoice {
        expires_at: Some(at + 3_600_000),
        fixed_expire_at: Some(at + 60_000),
        ..nile("1")
    }));
    assert_eq!(error.code, ErrorCode::Validation);
    assert_eq!(e.sent_count(), 0);
}

#[test]
fn r3_a_retry_token_too_far_ahead_is_refused() {
    let e = Env::new();
    retry_env(&e);
    let error = fail(e.create(&token("1", now() + 31 * 60_000)));
    assert_eq!(error.code, ErrorCode::Validation);
    assert_eq!(e.sent_count(), 0);
}

#[test]
fn m3_a_miss_just_after_the_token_is_unknown_and_names_the_time_to_wait() {
    let e = Env::new();
    retry_env(&e);
    let fixed = now() - 5_000;
    let error = fail(e.create(&token("1", fixed)));
    assert_eq!(error.code, ErrorCode::OutcomeUnknown);
    assert_eq!(e.sent_count(), 0);
    assert!(
        error
            .message
            .contains(&(fixed + 25 * 60_000 + 60_000).to_string()),
        "{}",
        error.message
    );
}

#[test]
fn m3_a_miss_is_definite_only_25_minutes_and_a_skew_margin_after_the_token() {
    // The exact boundary is pinned on `late_commit_safe_at` (src/invoices.rs): token + 25 min + 60 s.
    // Here, a token 24 minutes past is still unknown and one 27 minutes past is definite.
    for (after_ms, code) in [
        (24 * 60_000, ErrorCode::OutcomeUnknown),
        (27 * 60_000, ErrorCode::NotFound),
    ] {
        let e = Env::new();
        retry_env(&e);
        let error = fail(e.create(&token("1", now() - after_ms)));
        assert_eq!(error.code, code, "{after_ms}");
        assert_eq!(e.sent_count(), 0);
        no_false_all_clear(&error);
    }
}

/// A miss under a past token is "no OPEN invoice", never "nothing was committed / a new token is safe".
fn no_false_all_clear(error: &VarnirError) {
    let m = &error.message;
    assert!(m.contains("list_invoices"), "{m}");
    for claim in ["is safe", "Nothing was committed", "nothing was committed"] {
        assert!(!m.contains(claim), "{claim}: {m}");
    }
}

#[test]
fn a_past_token_whose_invoice_was_paid_or_expired_inside_the_window_never_claims_nothing_was_committed() {
    for after_ms in [5_000, 27 * 60_000] {
        for state in ["paid", "cancelled"] {
            let e = Env::new();
            retry_env(&e);
            let fixed = now() - after_ms;
            // The first call's invoice was committed, then left the open index.
            let expires = fixed - 180_000 + 30 * 86_400_000 - 3_600_000;
            let tx = json!({"$entry": "create", "$o": {"wallet": {"$stream": w1()}}, "$i": {"owner": {"invoice": {
                "network": "TRX-NILE", "token": "#native", "amount": "1000000", "expires": expires}}}});
            e.st().commit(&tx, "umid-gone");
            e.st().streams.get_mut(&w1()).unwrap()["openInvoices"] = json!({});
            e.st().streams.get_mut(&invoice_id_of("umid-gone")).unwrap()["state"] = json!(state);
            let error = fail(e.create(&token("1", fixed)));
            assert_eq!(e.sent_count(), 0);
            assert!(matches!(error.code, ErrorCode::NotFound | ErrorCode::OutcomeUnknown));
            no_false_all_clear(&error);
        }
    }
}

#[test]
fn m3_a_token_in_the_past_returns_the_invoice_a_late_commit_made() {
    // The timed-out node committed late, after the token (the transaction's $expire) had passed:
    // the invoice is on the ledger with the token-derived expiry although this call signed nothing.
    let e = Env::new();
    retry_env(&e);
    let fixed = now() - 5_000;
    let expires = fixed - 180_000 + 30 * 86_400_000 - 3_600_000;
    let tx = json!({"$entry": "create", "$o": {"wallet": {"$stream": w1()}}, "$i": {"owner": {"invoice": {
        "network": "TRX-NILE", "token": "#native", "amount": "1000000", "expires": expires}}}});
    e.st().commit(&tx, "umid-late");
    let inv = e.create(&token("1", fixed)).expect("found");
    assert_eq!(inv.id, invoice_id_of("umid-late"));
    assert_eq!(e.sent_count(), 0, "nothing is ever signed for a past token");
}

#[test]
fn h1_two_different_requests_sharing_a_token_are_not_taken_for_each_other() {
    let e = Env::new();
    let fixed = retry_env(&e);
    let alice = e
        .create(&NewInvoice {
            name: "alice".into(),
            reference: Some("a".into()),
            ..token("1", fixed)
        })
        .expect("created");
    for mode in BOTH_MODES {
        let error = fail(e.create(&mode_of(
            mode,
            NewInvoice {
                name: "bob".into(),
                reference: Some("b".into()),
                ..token("2", fixed)
            },
        )));
        assert_eq!(error.code, ErrorCode::Validation);
        assert!(
            error.message.contains("unique per logical request"),
            "{}",
            error.message
        );
    }
    assert_eq!(e.sent_count(), 1);
    let names: Vec<Value> = e.st().api.iter().map(|a| a.2["name"].clone()).collect();
    assert_eq!(
        names,
        vec![json!("alice")],
        "alice's display copy is never overwritten"
    );
    assert_eq!(
        alice.id,
        e.st().api[0].2["ledgerInvoiceId"].as_str().unwrap()
    );
}

#[test]
fn h1_a_lower_asked_amount_is_another_request_in_refuse_mode_too() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.create(&NewInvoice {
        name: "alice".into(),
        ..token("2", fixed)
    })
    .expect("created");
    let error = fail(e.create(&mode_of(
        OnAmountTaken::Refuse,
        NewInvoice {
            name: "bob".into(),
            ..token("1", fixed)
        },
    )));
    assert_eq!(error.code, ErrorCode::Validation);
    assert_eq!(e.sent_count(), 1);
}

#[test]
fn m1_a_timeout_without_a_token_does_not_advise_a_retry_that_cannot_match() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st().refusals.push_back("Invoices - something".into());
    e.st().refusals_after_transport_failure = true;
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.code, ErrorCode::OutcomeUnknown);
    assert!(error.message.contains("list_invoices"));
    assert!(!error.message.contains("same fixed_expire_at"));
}

#[test]
fn m1_a_timeout_with_a_token_advises_the_same_token() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.st().refusals.push_back("Invoices - something".into());
    e.st().refusals_after_transport_failure = true;
    let error = fail(e.create(&token("1", fixed)));
    assert!(error.message.contains("same fixed_expire_at"));
}

#[test]
fn r3_two_orders_with_equal_amounts_and_expiry_are_two_calls_without_a_shared_token() {
    // alice and bob at the same absolute time: bob is a clash, never alice's invoice.
    let e = Env::new();
    retry_env(&e);
    let at = far();
    e.create(&NewInvoice {
        name: "alice".into(),
        expires_at: Some(at),
        reference: Some("a".into()),
        ..nile("1")
    })
    .expect("created");
    fail(e.create(&NewInvoice {
        name: "bob".into(),
        expires_at: Some(at),
        reference: Some("b".into()),
        ..nile("1")
    }));
    let names: Vec<Value> = e.st().api.iter().map(|a| a.2["name"].clone()).collect();
    assert_eq!(names, vec![json!("alice")]);
}

#[test]
fn r4_an_unreadable_invoice_stream_is_an_unknown_outcome_not_not_ours() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.st().lose_reply = 1;
    fail(e.create(&next_free(token("1", fixed))));
    let first = invoice_id_of(&e.umid(1));
    e.st().unreadable.insert(first);
    let error = fail(e.create(&next_free(token("1", fixed))));
    assert_eq!(error.code, ErrorCode::OutcomeUnknown);
    assert_eq!(e.sent_count(), 1);
}

#[test]
fn r5_in_refuse_mode_a_taken_amount_that_is_ours_is_returned_not_refused() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.st().lose_reply = 1;
    fail(e.create(&token("1", fixed)));
    let inv = e
        .create(&mode_of(OnAmountTaken::Refuse, token("1", fixed)))
        .expect("found");
    assert_eq!(inv.id, invoice_id_of(&e.umid(1)));
    assert_eq!(e.sent_count(), 1);
}

// -- "Transaction Exists": the same token's identical create is the first call's ---------------------

#[test]
fn a_retry_after_our_invoice_was_paid_is_already_settled_with_its_id() {
    // The rebuilt create is byte-identical, so the ledger refuses it as Transaction Exists:
    // never a second invoice under the same token.
    for state in ["paid", "cancelled", "expired"] {
        let e = Env::new();
        let fixed = retry_env(&e);
        e.create(&token("1", fixed)).expect("created");
        let first = invoice_id_of(&e.umid(1));
        e.st().streams.get_mut(&first).unwrap()["state"] = json!(state);
        remove_open(&e, &w1(), "1000000");
        let error = fail(e.create(&token("1", fixed)));
        assert_eq!(error.code, ErrorCode::AlreadySettled, "{state}");
        assert_eq!(error.invoice_id(), Some(first.as_str()));
        assert!(error.message.contains("new fixed_expire_at"), "{}", error.message);
        assert!(error.message.contains(state), "{}", error.message);
        assert_eq!(e.sent_count(), 2, "the rebuilt create was sent and refused as Transaction Exists");
        assert_eq!(e.st().committed.len(), 1, "never a second invoice");
    }
}

#[test]
fn a_clean_transaction_exists_with_the_token_returns_the_open_invoice_it_names_and_registers_it() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.create(&token("1", fixed)).expect("created");
    // The wallet's index no longer shows it (a stale read), so only the umid finds it.
    e.st().streams.get_mut(&w1()).unwrap()["openInvoices"] = json!({});
    e.st().api.clear();
    let inv = e.create(&token("1", fixed)).expect("found by its umid");
    assert_eq!(inv.id, invoice_id_of(&e.umid(1)));
    assert_eq!(inv.umid, Some(e.umid(1)));
    assert_eq!(e.st().committed.len(), 1);
    assert_eq!(e.st().api.last().unwrap().2["ledgerInvoiceId"], json!(inv.id));
}

#[test]
fn a_clean_transaction_exists_without_the_token_is_outcome_unknown_never_contract_rejected() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st().refusals.push_back("Transaction Exists : abc".into());
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.code, ErrorCode::OutcomeUnknown);
    assert!(error.message.contains("list_invoices"), "{}", error.message);
}

#[test]
fn a_clean_transaction_exists_whose_invoice_is_not_readable_as_ours_is_outcome_unknown() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.st().refusals.push_back("Transaction Exists : abc".into());
    assert_eq!(fail(e.create(&token("1", fixed))).code, ErrorCode::OutcomeUnknown);
}

#[test]
fn a_transaction_exists_whose_invoice_is_not_ours_or_malformed_is_outcome_unknown_never_returned() {
    for change in [
        json!({"creator": "e".repeat(64)}),
        json!({"wallet": w2()}),
        json!({"kind": "varnir.other"}),
        json!({"amount": "1e6"}),
        json!({"state": "weird"}),
    ] {
        let e = Env::new();
        let fixed = retry_env(&e);
        e.create(&token("1", fixed)).expect("created");
        let id = invoice_id_of(&e.umid(1));
        for (k, v) in change.as_object().unwrap() {
            e.st().streams.get_mut(&id).unwrap()[k] = v.clone();
        }
        e.st().streams.get_mut(&w1()).unwrap()["openInvoices"] = json!({});
        let error = fail(e.create(&token("1", fixed)));
        assert_eq!(error.code, ErrorCode::OutcomeUnknown, "{change}");
        assert_eq!(error.invoice_id(), None);
    }
}

#[test]
fn a_transaction_exists_after_a_transport_failure_also_finds_the_invoice_by_its_umid() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.create(&token("1", fixed)).expect("created");
    e.st().streams.get_mut(&w1()).unwrap()["openInvoices"] = json!({});
    let named = format!("Transaction Exists : {}", e.umid(1));
    e.st().refusals.push_back(named);
    e.st().refusals_after_transport_failure = true;
    let inv = e.create(&token("1", fixed)).expect("found");
    assert_eq!(inv.id, invoice_id_of(&e.umid(1)));
    assert_eq!(e.st().committed.len(), 1);
}

#[test]
fn a_transaction_exists_after_a_transport_failure_on_a_settled_invoice_is_already_settled() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.create(&token("1", fixed)).expect("created");
    let first = invoice_id_of(&e.umid(1));
    e.st().streams.get_mut(&first).unwrap()["state"] = json!("paid");
    remove_open(&e, &w1(), "1000000");
    e.st().refusals.push_back("Transaction Exists".into());
    e.st().refusals_after_transport_failure = true;
    let error = fail(e.create(&token("1", fixed)));
    assert_eq!(error.code, ErrorCode::AlreadySettled);
    assert_eq!(error.invoice_id(), Some(first.as_str()));
}

#[test]
fn after_signed_creates_were_refused_the_error_never_says_nothing_was_signed() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.list(&w2());
    e.doc(&w2(), json!({}));
    e.st().refusals.push_back("Invoices - INVOICE_WALLET_FULL: x".into());
    e.st().hook = Some(Box::new(|st, _| {
        st.unreadable.insert(w2());
        None
    }));
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.code, ErrorCode::NodeUnreachable);
    assert!(
        error.message.contains("Every create this call signed was refused, so nothing was committed."),
        "{}",
        error.message
    );
    assert!(!error.message.contains("Nothing was signed"), "{}", error.message);
}

#[test]
fn a_retry_with_no_usable_wallet_after_a_signed_refusal_says_what_was_signed() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.st().refusals.push_back("Invoices - INVOICE_WALLET_FULL: x".into());
    let error = fail(e.create(&token("1", fixed)));
    assert_eq!(error.code, ErrorCode::Validation);
    assert!(error.message.starts_with("no usable wallet"), "{}", error.message);
    assert!(error.message.contains("Every create this call signed was refused"), "{}", error.message);
    assert!(!error.message.contains("Nothing was signed"), "{}", error.message);
    assert!(e.st().claimed.is_empty());
}

#[test]
fn a_wallet_that_cannot_be_read_before_anything_is_signed_still_says_nothing_was_signed() {
    let e = Env::new();
    e.list(&w1());
    e.st().unreadable.insert(w1());
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.code, ErrorCode::NodeUnreachable);
    assert!(error.message.contains("Nothing was signed."), "{}", error.message);
    assert_eq!(e.sent_count(), 0);
}

// -- the deposit minimum ---------------------------------------------------------------------------

#[test]
fn an_amount_below_the_native_deposit_minimum_is_refused_before_any_wallet_is_read_or_signed() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    // Tron Nile's testnet native minimum is 0.1 TRX (network-codes TESTNET_NATIVE_DEPOSIT_MINIMUMS).
    let error = fail(e.create(&nile("0.099999")));
    assert_eq!(error.code, ErrorCode::Validation);
    assert_eq!(
        error.message,
        "The minimum payment on Tron Nile is 0.1 TRX. Smaller deposits are not registered, so this invoice \
         could never be paid. Nothing was signed."
    );
    assert_eq!(e.sent_count(), 0);
    assert!(e.st().claimed.is_empty());
    assert!(!e.st().reads.contains(&w1()), "no wallet was read");
    assert!(!e.st().reads.contains(&ID.to_string()), "no tenancy was read");
}

#[test]
fn an_amount_exactly_at_the_deposit_minimum_is_invoiced() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.create(&nile("0.1")).expect("created");
    assert_eq!(invoice_in(&e.last_tx())["amount"], "100000");
}

#[test]
fn a_stablecoin_below_one_whole_unit_is_refused_and_a_token_with_no_known_value_is_not_gated() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    let other = "77".repeat(20);
    e.st().tokens = json!({"tokens": {"TRX-NILE": {
        USDT: {"symbol": "USDT", "decimals": 6},
        other.clone(): {"symbol": "ZZZ", "decimals": 6, "enabled": true},
    }}});
    let error = fail(e.create(&usdt("0.5")));
    assert_eq!(error.code, ErrorCode::Validation);
    assert!(error.message.starts_with("The minimum payment on Tron Nile is 1 USDT."), "{}", error.message);
    assert_eq!(e.sent_count(), 0);
    e.create(&NewInvoice { currency: Some("ZZZ".into()), ..nile("0.000001") }).expect("not gated");
    assert_eq!(invoice_in(&e.last_tx())["amount"], "1");
}

// -- a tenancy member: member-signed invoices -------------------------------------------------------

const TENANT: &str = "7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e";

fn tenant_rule(extra: Value) -> Value {
    let asset = format!("TRX-NILE:{USDT}");
    let mut rule = json!({
        "service": {"bps": 100, "assets": {asset.clone(): {"min": "250000", "flat": "0"}}},
        "deposit": {"bps": 50, "assets": {asset: {"min": "100000", "flat": "0"}}},
    });
    for (k, v) in extra.as_object().unwrap() {
        rule[k] = v.clone();
    }
    rule
}

fn tenant_master(extra: Value, rule: Value) -> Value {
    let asset = format!("TRX-NILE:{USDT}");
    let mut master = json!({
        "kind": "varnir.tenant",
        "tenantId": TENANT,
        "signing": {"mode": "membership", "leaseMs": 30 * 86_400_000_i64},
        "suspended": false,
        "feeConfig": {"version": 3, "shards": 4, "rates": {}, "invoiceFee": tenant_rule(rule)},
        "invoiceFeeCeiling": {
            "service": {"bps": 120, "assets": {asset.clone(): {"min": "500000", "flat": "100000"}}},
            "deposit": {"bps": 100, "assets": {asset: {"min": "500000", "flat": "0"}}},
            "version": 1,
        },
    });
    for (k, v) in extra.as_object().unwrap() {
        if v.is_null() {
            master.as_object_mut().unwrap().remove(k);
        } else {
            master[k] = v.clone();
        }
    }
    master
}

fn signed_rule() -> Value {
    json!({"memberSigned": true})
}

/// This identity is a member of `master`'s tenancy; the account owns W1 on Nile, USDT is registered.
fn member(e: &Env, master: Value, tm: Value) {
    let mut record = json!({
        "h": varnir_sdk::tenant::tenant_member_hash(&master, ID),
        "issued": 10,
        "expires": now() + 10 * 86_400_000,
        "m": TENANT,
    });
    for (k, v) in tm.as_object().unwrap() {
        if v.is_null() {
            record.as_object_mut().unwrap().remove(k);
        } else {
            record[k] = v.clone();
        }
    }
    let mut st = e.st();
    st.streams.insert(TENANT.to_string(), master);
    st.streams.insert(ID.to_string(), json!({"tm": record}));
    st.tokens = usdt_registry();
    drop(st);
    e.list(&w1());
    e.doc(&w1(), json!({}));
}

#[test]
fn a_member_of_a_tenancy_that_allows_member_signed_invoices_signs_a_tenancy_invoice_itself() {
    let e = Env::new();
    let master = tenant_master(json!({}), signed_rule());
    member(&e, master.clone(), json!({}));
    let inv = e.create(&usdt("100")).expect("created");
    let tx = e.last_tx();
    let body = e.st().bodies.last().unwrap().clone();
    // Key order as signed: `$r` after `$expire`.
    let order = ["\"$namespace\"", "\"$contract\"", "\"$entry\"", "\"$i\"", "\"$o\"", "\"$expire\"", "\"$r\""];
    let at: Vec<usize> = order.iter().map(|k| body.rfind(k).unwrap()).collect();
    assert!(at.windows(2).all(|w| w[0] < w[1]), "{body}");
    let fees = varnir_sdk::invoice_terms_for(&master, 3, "TRX-NILE", Some(USDT)).unwrap();
    let shard = varnir_sdk::tenant::shard_stream_id(
        TENANT,
        varnir_sdk::tenant::shard_index_for(ID, &master["feeConfig"]).unwrap(),
    );
    assert_eq!(
        tx["$i"]["owner"]["tenant"],
        json!({"id": TENANT, "version": 3, "maxFee": "0", "invoiceFee": {
            "service": {"bps": 100, "min": "250000", "flat": "0"},
            "deposit": {"bps": 50, "min": "100000", "flat": "0"},
        }}),
    );
    assert!(tx["$i"].get("tenant").is_none(), "no $i.tenant: nothing for the tenancy to sign");
    assert_eq!(tx["$o"], json!({"wallet": {"$stream": w1()}, "tenant": {"$stream": shard}}));
    assert_eq!(tx["$r"], json!({"tenant": TENANT}));
    assert!(tx["$expire"].as_i64().unwrap() <= now() + 60 * 60_000, "$expire within the hour");
    let envelope = e.st().sent.last().unwrap().clone();
    assert_eq!(envelope["$sigs"].as_object().unwrap().keys().collect::<Vec<_>>(), vec![ID], "the member alone signs");
    assert_eq!(e.st().entry_node_submits, 1, "sent to the tenancy family's entry node");
    assert_eq!(inv.tenant, Some(varnir_sdk::InvoiceTenant { id: TENANT.to_string(), shard_id: shard, fees }));
    assert_eq!(inv.raw_amount, "100000000");
}

#[test]
fn a_member_signed_create_uses_the_ledger_ttl_not_a_longer_client_expiry() {
    // The membership check reads the lease at now + the ledger TTL; the create must sign that same horizon,
    // not the client's longer `expire_after_ms` (here two hours), or the lease could lapse inside it.
    let e = Env::custom_expiring(Some(INVOICES), 1, false, 1, false, Some(2 * 60 * 60_000));
    let master = tenant_master(json!({}), signed_rule());
    member(&e, master, json!({}));
    e.create(&usdt("100")).expect("created");
    let expire = e.last_tx()["$expire"].as_i64().unwrap();
    assert!(expire <= now() + 180_000 + 5_000, "$expire {expire} is not within the ledger TTL of now {}", now());
}

#[test]
fn a_hub_invoice_carries_no_tenant_and_goes_through_the_transport() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    let inv = e.create(&nile("1")).expect("created");
    assert_eq!(inv.tenant, None);
    assert!(e.last_tx().get("$r").is_none());
    assert_eq!(e.st().entry_node_submits, 0);
}

#[test]
fn a_member_signed_retry_with_the_token_is_looked_up_like_a_hub_one() {
    let e = Env::new();
    member(&e, tenant_master(json!({}), signed_rule()), json!({}));
    let fixed = now() + 120_000;
    e.st().lose_reply = 1;
    fail(e.create(&NewInvoice { fixed_expire_at: Some(fixed), ..usdt("100") }));
    let inv = e.create(&NewInvoice { fixed_expire_at: Some(fixed), ..usdt("100") }).expect("found");
    assert_eq!(e.sent_count(), 1);
    assert_eq!(inv.id, invoice_id_of(&e.umid(1)));
    assert_eq!(e.tx(0)["$expire"], json!(fixed));
}

#[test]
fn a_member_whose_tenancy_approves_each_invoice_is_tenant_needs_gateway_before_signing() {
    for (label, master) in [
        ("the rule has no memberSigned", tenant_master(json!({}), json!({}))),
        ("live signing", tenant_master(json!({"signing": {"mode": "live"}}), signed_rule())),
        ("no signing (live)", tenant_master(json!({"signing": null}), signed_rule())),
    ] {
        let e = Env::new();
        member(&e, master, json!({}));
        let error = fail(e.create(&usdt("100")));
        assert_eq!(error.code, ErrorCode::Validation, "{label}");
        assert!(error.message.contains("does not allow member-signed invoices") && !error.message.contains("gateway"), "{label}: {}", error.message);
        assert_eq!(e.sent_count(), 0, "{label}");
    }
}

#[test]
fn a_member_whose_membership_was_revoked_is_refused_before_signing() {
    let e = Env::new();
    member(&e, tenant_master(json!({"revokedBefore": 50}), signed_rule()), json!({}));
    assert_eq!(fail(e.create(&usdt("100"))).code, ErrorCode::TenantNotMember);
    assert_eq!(e.sent_count(), 0);
}

#[test]
fn no_membership_lease_a_record_past_expires_is_still_a_member() {
    // No membership lease (2026-11-30): tm.expires is not read, as the ledger reads it not.
    for expires in [now() - 1, now() + 60_000] {
        let e = Env::new();
        member(&e, tenant_master(json!({}), signed_rule()), json!({"expires": expires}));
        let inv = e.create(&usdt("100")).expect("created");
        assert!(e.last_tx()["$i"]["owner"].get("tenant").is_some(), "expires {expires}");
        assert!(inv.tenant.is_some(), "expires {expires}");
    }
}

#[test]
fn an_asset_the_tenancy_does_not_invoice_is_validation_before_signing() {
    let e = Env::new();
    member(&e, tenant_master(json!({}), signed_rule()), json!({}));
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.code, ErrorCode::Validation);
    assert!(error.message.contains("does not invoice TRX-NILE:#native"), "{}", error.message);
    assert!(error.message.ends_with("Nothing was signed."), "{}", error.message);
    assert_eq!(e.sent_count(), 0);
}

#[test]
fn a_sub_tenancy_member_and_an_older_record_are_refused() {
    let e = Env::new();
    member(&e, tenant_master(json!({"parentId": "ab".repeat(32)}), signed_rule()), json!({}));
    assert_eq!(fail(e.create(&usdt("100"))).code, ErrorCode::Validation);
    assert_eq!(e.sent_count(), 0);
    let e = Env::new();
    member(&e, tenant_master(json!({}), signed_rule()), json!({"m": null}));
    assert_eq!(fail(e.create(&usdt("100"))).code, ErrorCode::Validation);
    assert_eq!(e.sent_count(), 0);
}

#[test]
fn an_unreadable_identity_or_tenancy_signs_nothing_retryable() {
    let e = Env::new();
    member(&e, tenant_master(json!({}), signed_rule()), json!({}));
    e.st().unreadable.insert(ID.to_string());
    assert_eq!(fail(e.create(&usdt("100"))).code, ErrorCode::NodeUnreachable);
    e.st().unreadable.remove(ID);
    e.st().unreadable.insert(TENANT.to_string());
    assert_eq!(fail(e.create(&usdt("100"))).code, ErrorCode::NodeUnreachable);
    assert_eq!(e.sent_count(), 0);
}

#[test]
fn a_members_wallet_carrying_its_own_tenancys_deposit_fee_takes_the_invoice_another_tenancys_does_not() {
    let e = Env::new();
    member(&e, tenant_master(json!({}), signed_rule()), json!({}));
    e.doc(&w1(), json!({"depositFeeRule": {"tenantId": "other"}}));
    e.list(&w2());
    e.doc(&w2(), json!({"depositFeeRule": {"tenantId": TENANT}}));
    let inv = e.create(&usdt("100")).expect("created");
    assert_eq!(inv.wallet_id, w2());
    let wallets: Vec<String> = e.st().sent.iter().map(|t| tx_wallet(&t["$tx"])).collect();
    assert_eq!(wallets, vec![w2()]);
}

#[test]
fn the_ledger_refusing_a_member_signed_create_is_contract_rejected() {
    let e = Env::new();
    member(&e, tenant_master(json!({}), signed_rule()), json!({}));
    e.st().refusals.push_back(
        "Invoices - this tenancy approves each invoice: name your shard in $i.tenant, signed by the tenancy's key \
         (its gateway), or ask the tenancy to allow member-signed invoices"
            .into(),
    );
    let error = fail(e.create(&usdt("100")));
    assert_eq!(error.code, ErrorCode::ContractRejected);
    assert!(error.message.starts_with("This identity belongs to a tenancy that does not allow member-signed invoices"), "{}", error.message);
}

#[test]
fn a_member_signed_retry_finds_its_first_invoice_even_after_the_tenancy_turned_member_signed_off() {
    let e = Env::new();
    member(&e, tenant_master(json!({}), signed_rule()), json!({}));
    let fixed = now() + 120_000;
    e.st().lose_reply = 1;
    fail(e.create(&NewInvoice { fixed_expire_at: Some(fixed), ..usdt("100") }));
    e.st().streams.insert(TENANT.to_string(), tenant_master(json!({}), json!({})));
    let inv = e.create(&NewInvoice { fixed_expire_at: Some(fixed), ..usdt("100") }).expect("found");
    assert_eq!(inv.id, invoice_id_of(&e.umid(1)));
    assert_eq!(e.sent_count(), 1);
}

#[test]
fn a_tenancy_not_in_membership_signing_gets_its_own_wording() {
    let e = Env::new();
    member(&e, tenant_master(json!({"signing": {"mode": "live"}}), signed_rule()), json!({}));
    let error = fail(e.create(&usdt("100")));
    assert_eq!(error.code, ErrorCode::Validation);
    assert!(error.message.contains("signs every transaction itself"), "{}", error.message);
}

#[test]
fn without_a_token_a_member_refusal_comes_before_any_wallet_is_claimed() {
    let e = Env::new();
    member(&e, tenant_master(json!({}), json!({})), json!({}));
    e.st().wallets.clear();
    let error = fail(e.create(&NewInvoice { new_wallet: true, ..usdt("100") }));
    assert_eq!(error.code, ErrorCode::Validation);
    assert!(e.st().claimed.is_empty());
}

// -- security review: the token-reuse check must not hide our invoice or claim "nothing signed" ---------

/// An open invoice of THIS identity with the same expiry but another request's amount.
fn other_request_entry(e: &Env, wid: &str, amount: &str, expires: i64) -> String {
    let iid = format!("{}01", "ab".repeat(31));
    let mut st = e.st();
    let doc = st.streams.get_mut(wid).unwrap();
    if !doc["openInvoices"].is_object() {
        doc["openInvoices"] = json!({});
    }
    doc["openInvoices"][invoice_index_key("TRX-NILE", Some("#native"), amount)] =
        json!({"invoiceId": iid, "expires": expires});
    st.streams.insert(
        iid.clone(),
        json!({"kind": "varnir.invoice", "state": "open", "creator": ID, "wallet": wid, "network": "TRX-NILE",
               "token": "#native", "amount": amount, "expires": expires}),
    );
    iid
}

fn token_expiry(fixed: i64) -> i64 {
    fixed - 180_000 + 30 * 86_400_000 - 3_600_000
}

#[test]
fn a_mismatching_entry_earlier_in_the_scan_does_not_hide_our_own_invoice() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.st().lose_reply = 1;
    fail(e.create(&next_free(token("2", fixed))));
    let first = invoice_id_of(&e.umid(1));
    let ours = e.st().streams[&first]["expires"]
        .as_i64()
        .unwrap();
    // Another request that reused the token, at a LOWER amount: sorts BEFORE ours in the scan.
    other_request_entry(&e, &w1(), "1000000", ours);
    assert!("niles:#native:1000000" < "niles:#native:2000000");
    let inv = e.create(&next_free(token("2", fixed))).expect("found");
    assert_eq!(inv.id, invoice_id_of(&e.umid(1)));
    assert_eq!(e.sent_count(), 1);
}

#[test]
fn a_mismatch_on_the_first_wallet_does_not_hide_our_invoice_on_the_next() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.list(&w2());
    e.doc(&w2(), json!({}));
    e.st()
        .refusals
        .push_back("Invoices - INVOICE_WALLET_FULL: x".into());
    e.st().lose_reply = 1;
    fail(e.create(&token("2", fixed)));
    let first = invoice_id_of(&e.umid(1));
    let ours = e.st().streams[&first]["expires"]
        .as_i64()
        .unwrap();
    other_request_entry(&e, &w1(), "1000000", ours);
    let inv = e.create(&token("2", fixed)).expect("found");
    assert_eq!(inv.wallet_id, w2());
    assert_eq!(e.sent_count(), 2);
}

#[test]
fn token_reuse_is_reported_only_when_nothing_acceptable_was_found_before_signing() {
    let e = Env::new();
    let fixed = retry_env(&e);
    other_request_entry(&e, &w1(), "1000000", token_expiry(fixed));
    let error = fail(e.create(&mode_of(OnAmountTaken::Refuse, token("2", fixed))));
    assert_eq!(error.code, ErrorCode::Validation);
    assert_eq!(e.sent_count(), 0);
    assert!(error.message.contains("Nothing was signed"));
}

#[test]
fn after_a_submit_a_mismatching_entry_is_not_ours_and_the_outcome_is_unknown_never_nothing_signed()
{
    let e = Env::new();
    let fixed = retry_env(&e);
    e.st()
        .refusals
        .push_back("Invoices - something else entirely".into());
    e.st().refusals_after_transport_failure = true;
    // The conflicting entry appears only after the first (pre-sign) read.
    e.st().hook = Some(Box::new(move |st, _tx| {
        let iid = format!("{}01", "ab".repeat(31));
        st.streams.get_mut(&w1()).unwrap()["openInvoices"] = json!({
            invoice_index_key("TRX-NILE", Some("#native"), "3000000"): {"invoiceId": iid, "expires": token_expiry(fixed)}});
        st.streams.insert(iid, json!({"kind": "varnir.invoice", "state": "open", "creator": ID, "wallet": w1(),
            "network": "TRX-NILE", "token": "#native", "amount": "3000000", "expires": token_expiry(fixed)}));
        None
    }));
    let error = fail(e.create(&token("2", fixed)));
    assert_eq!(error.code, ErrorCode::OutcomeUnknown);
    assert!(!error.message.contains("already used by another"));
    assert_eq!(e.sent_count(), 1);
}

#[test]
fn an_unreadable_invoice_after_a_submit_does_not_say_nothing_was_signed() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.st()
        .refusals
        .push_back("Invoices - something else entirely".into());
    e.st().refusals_after_transport_failure = true;
    e.st().hook = Some(Box::new(move |st, _tx| {
        let iid = format!("{}01", "ab".repeat(31));
        st.streams.get_mut(&w1()).unwrap()["openInvoices"] = json!({
            invoice_index_key("TRX-NILE", Some("#native"), "3000000"): {"invoiceId": iid, "expires": token_expiry(fixed)}});
        st.streams.insert(
            iid.clone(),
            json!({"kind": "varnir.invoice", "state": "open", "creator": ID}),
        );
        st.unreadable.insert(iid);
        None
    }));
    let error = fail(e.create(&token("2", fixed)));
    assert_eq!(error.code, ErrorCode::OutcomeUnknown);
    assert!(
        !error.message.contains("Nothing was signed."),
        "{}",
        error.message
    );
    assert!(
        error.message.contains("Do not create it again"),
        "{}",
        error.message
    );
}

#[test]
fn the_next_free_hit_boundary_is_asked_and_above() {
    // In next_free mode a hit at asked-1 is another request; asked and anything above may be ours.
    for (delta, accepted) in [(-1_i64, false), (0, true), (1, true), (5, true)] {
        let e = Env::new();
        let fixed = retry_env(&e);
        let asked = 2_000_000_i64;
        let iid = other_request_entry(&e, &w1(), &(asked + delta).to_string(), token_expiry(fixed));
        let result = e.create(&next_free(token("2", fixed)));
        if accepted {
            assert_eq!(result.expect("found").id, iid, "{delta}");
            assert_eq!(e.sent_count(), 0);
        } else {
            assert_eq!(fail(result).code, ErrorCode::Validation, "{delta}");
            assert_eq!(e.sent_count(), 0);
        }
    }
}

// -- what Rust's types decide instead of a runtime check -------------------------------------------------

#[test]
fn the_scanner_only_call_is_its_own_explicit_method() {
    // Python's friendly error for the old `wallet_ids=` / `new_wallets=` form on `create_invoice` has no
    // Rust counterpart: `NewInvoice` has no such fields, so the old call does not compile. The scanner-only
    // path is `create_scanner_invoice` (tests/requests.rs keeps its request vector green).
    let e = Env::new();
    e.st().api_response = json!({"id": "S1", "url": "/pay/S1"});
    let made = e
        .client
        .create_scanner_invoice(&varnir_sdk::NewScannerInvoice {
            wallet_ids: vec![w1()],
            name: "x".into(),
            amount: "1".into(),
            ..varnir_sdk::NewScannerInvoice::default()
        })
        .expect("created");
    assert_eq!(made.id, "S1");
    assert_eq!(
        e.sent_count(),
        0,
        "the scanner-only path signs nothing on the ledger"
    );
}

#[test]
fn an_error_that_names_a_wallet_id_is_for_the_wallet_this_call_claimed() {
    // A failure BEFORE any claim carries no wallet id.
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st()
        .refusals
        .push_back("Invoices - something else entirely".into());
    assert_eq!(fail(e.create(&nile("1"))).wallet_id(), None);
}

// -- the pay-to address is the ledger's, not the gateway listing's ---------------------------------

#[test]
fn a_listed_wallet_whose_ledger_state_disagrees_is_skipped() {
    for (what, extra) in [
        ("address differs", json!({"address": "somewhere-else"})),
        ("wrong owner", json!({"owner": "f".repeat(64)})),
        ("wrong network", json!({"network": "sep"})),
        ("no address", json!({"address": null})),
    ] {
        let e = Env::new();
        e.list(&w1());
        e.list(&w2());
        e.doc(&w1(), extra);
        e.doc(&w2(), json!({}));
        let inv = e.create(&nile("1")).expect("created");
        assert_eq!(inv.wallet_id, w2(), "{what}");
        assert_eq!(
            inv.address, "addr-b2",
            "{what}: the address is the ledger's"
        );
        assert_eq!(e.sent_count(), 1, "{what}");
    }
}

#[test]
fn a_retry_does_not_look_in_a_wallet_the_ledger_does_not_show_as_ours() {
    let e = Env::new();
    let fixed = retry_env(&e);
    e.doc(&w1(), json!({"address": "somewhere-else"}));
    let error = fail(e.create(&token("1", fixed)));
    // The only listed wallet is skipped, and a token call never claims: nothing is signed.
    assert_eq!(e.sent_count(), 0);
    assert!(e.st().claimed.is_empty());
    assert_eq!(error.code, ErrorCode::Validation);
}

#[test]
fn a_node_text_is_never_parsed_back_into_next_free_amount() {
    // A refusal after a transport failure quoting a clash number: wrapped as OUTCOME_UNKNOWN, no amount set.
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st()
        .refusals
        .push_back("Invoices - INVOICE_AMOUNT_TAKEN 1000099999: x".into());
    e.st().refusals_after_transport_failure = true;
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.code, ErrorCode::OutcomeUnknown);
    assert_eq!(error.next_free_amount(), None);
    // A clean refusal raised as it came carries none either.
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st()
        .refusals
        .push_back("Invoices - INVOICE_AMOUNT_TAKEN 1000099999: x".into());
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.next_free_amount(), None);
    assert_eq!(error.wallet_id(), None);
}

// -- unreadable is not absent, not unusable, not yet --------------------------------------------------

#[test]
fn h2_a_past_token_with_an_unreadable_named_wallet_is_unknown_never_not_found() {
    for ago in [5_000, 27 * 60_000] {
        let e = Env::new();
        e.doc(&w1(), json!({}));
        e.st().unreadable.insert(w1());
        let error = fail(e.create(&NewInvoice {
            wallet_id: Some(w1()),
            name: "x".into(),
            amount: "1".into(),
            fixed_expire_at: Some(now() - ago),
            ..NewInvoice::default()
        }));
        assert_eq!(error.code, ErrorCode::OutcomeUnknown, "{ago}");
        assert_eq!(e.sent_count(), 0);
    }
}

#[test]
fn h2_an_unreadable_named_wallet_without_a_token_is_a_retryable_read_error_and_an_absent_one_is_not_found(
) {
    let e = Env::new();
    e.doc(&w1(), json!({}));
    e.st().unreadable.insert(w1());
    let by_id = NewInvoice {
        wallet_id: Some(w1()),
        name: "x".into(),
        amount: "1".into(),
        ..NewInvoice::default()
    };
    let error = fail(e.create(&by_id));
    assert_eq!(error.code, ErrorCode::NodeUnreachable);
    assert!(error.retryable);
    // A quorum that agrees the wallet is not there is a NOT_FOUND.
    let e = Env::new();
    assert_eq!(fail(e.create(&by_id)).code, ErrorCode::NotFound);
    // An invoice that cannot be read is no more "not found" for a cancel.
    let e = Env::new();
    e.st().streams.insert(INV.into(), invoice_doc(json!({})));
    e.st().unreadable.insert(INV.into());
    assert_eq!(
        e.client.cancel_invoice(INV, None).unwrap_err().code,
        ErrorCode::NodeUnreachable
    );
}

#[test]
fn m1_an_unreadable_listed_wallet_does_not_burn_a_wallet_claim() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st().unreadable.insert(w1());
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.code, ErrorCode::NodeUnreachable);
    assert!(error.retryable);
    assert!(e.st().claimed.is_empty(), "nothing was claimed");
    assert_eq!(e.sent_count(), 0);
}

#[test]
fn m2_a_claimed_wallet_the_ledger_shows_late_is_waited_for() {
    let e = Env::new();
    e.st().lag_reads.insert(w3(), 2);
    let inv = e.create(&nile("1")).expect("created");
    assert_eq!(inv.wallet_id, w3());
    assert_eq!(e.st().claimed.len(), 1);
}

#[test]
fn m2_a_claimed_wallet_that_never_shows_is_not_retryable_and_carries_its_id() {
    let e = Env::new();
    e.st().unreadable.insert(w3());
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.code, ErrorCode::NodeUnreachable);
    assert!(!error.retryable, "the same call again claims another wallet");
    assert_eq!(error.wallet_id(), Some(w3().as_str()));
    assert_eq!(e.sent_count(), 0);
}

#[test]
fn m2_a_claimed_wallet_with_another_owner_or_address_is_not_used() {
    for extra in [
        json!({"owner": "f".repeat(64)}),
        json!({"address": "elsewhere"}),
    ] {
        let e = Env::new();
        e.st().streams.insert(w3(), wallet_doc(&w3(), extra));
        // The claim names addr-c3; the fake claim does not overwrite an existing document.
        let error = fail(e.create(&nile("1")));
        assert_eq!(error.wallet_id(), Some(w3().as_str()));
        assert_eq!(e.sent_count(), 0);
    }
}

#[test]
fn a_pre_sign_adjustment_is_bounded_like_the_one_after_a_refusal() {
    let e = Env::new();
    e.list(&w1());
    let amounts: Vec<String> = (0..60).map(|n| (1_000_000 + n).to_string()).collect();
    let refs: Vec<&str> = amounts.iter().map(String::as_str).collect();
    open(&e, &w1(), &refs, None);
    let error = fail(e.create(&next_free(nile("1"))));
    assert_eq!(error.code, ErrorCode::ContractRejected);
    assert!(error.message.contains("not followed"), "{}", error.message);
    assert_eq!(e.sent_count(), 0);
}

#[test]
fn a_token_near_the_edge_of_i64_does_not_overflow() {
    let e = Env::new();
    retry_env(&e);
    let error = fail(e.create(&token("1", i64::MIN + 1)));
    assert_eq!(error.code, ErrorCode::Validation);
}

#[test]
fn the_invoice_reads_never_use_the_gateway_fallback() {
    // The nodes cannot be read; the gateway would answer with a wallet document. A payer's address
    // must come from the node read, so the wallet counts as unreadable and nothing is claimed or signed.
    let e = Env::build(Some(INVOICES), true, true);
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st().unreadable.insert(w1());
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.code, ErrorCode::NodeUnreachable);
    assert!(e.st().claimed.is_empty());
    assert_eq!(e.sent_count(), 0);
    // The same for a named wallet and for a cancel.
    let by_id = NewInvoice {
        wallet_id: Some(w1()),
        name: "x".into(),
        amount: "1".into(),
        ..NewInvoice::default()
    };
    assert_eq!(fail(e.create(&by_id)).code, ErrorCode::NodeUnreachable);
    e.st().streams.insert(INV.into(), invoice_doc(json!({})));
    e.st().unreadable.insert(INV.into());
    assert_eq!(
        e.client.cancel_invoice(INV, None).unwrap_err().code,
        ErrorCode::NodeUnreachable
    );
}

#[test]
fn a_client_with_no_ledger_nodes_is_refused_up_front() {
    let e = Env::build(Some(INVOICES), false, false);
    e.list(&w1());
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.code, ErrorCode::Validation);
    assert!(error.message.contains("ledger_nodes"), "{}", error.message);
    let error = fail(e.create(&token("1", now() + 60_000)));
    assert_eq!(error.code, ErrorCode::Validation);
    assert_eq!(
        e.client.cancel_invoice(INV, None).unwrap_err().code,
        ErrorCode::Validation
    );
    assert!(e.st().claimed.is_empty() && e.sent_count() == 0 && e.st().reads.is_empty());
}

#[test]
fn a_followed_amount_over_30_digits_is_refused() {
    // Asked at the 30-digit limit: the next free amount has 31 digits and is not followed.
    let e = Env::new();
    e.list(&w1());
    let asked = "9".repeat(30);
    let key = invoice_index_key("TRX-NILE", Some("#native"), &asked);
    e.doc(
        &w1(),
        json!({"openInvoices": {key: {"invoiceId": "i", "expires": now() + 3_600_000}}}),
    );
    let error = fail(e.create(&next_free(nile(&format!("{}.999999", "9".repeat(24))))));
    assert_eq!(error.code, ErrorCode::ContractRejected);
    assert!(error.message.contains("not followed"), "{}", error.message);
    assert_eq!(e.sent_count(), 0);
}

// -- hardening: registry from the ledger, no-token outage, explicit quorum, past tokens ----

const OTHER_CONTRACT: &str = "abababababababababababababababababababababababababababababababab";
const LIAR: &str = "1212121212121212121212121212121212121212";

fn usdt_registry() -> Value {
    json!({"tokens": {"TRX-NILE": {USDT: {"symbol": "USDT", "decimals": 6}}}})
}

fn usdt(amount: &str) -> NewInvoice {
    NewInvoice { currency: Some("USDT".into()), ..nile(amount) }
}

#[test]
fn the_token_address_and_decimals_come_from_the_nodes_not_a_lying_gateway() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st().tokens = usdt_registry();
    // The gateway serves the wrong scale and ANOTHER token's address under the same symbol.
    e.st().gateway_tokens = Some(json!({"tokens": {"TRX-NILE": {
        LIAR: {"symbol": "USDT", "decimals": 18}}}}));
    for (currency, amount, raw) in [("USDT", "2.5", "2500000"), (USDT, "3.5", "3500000")] {
        let inv = e.create(&NewInvoice { currency: Some(currency.into()), ..nile(amount) }).expect("created");
        let made = invoice_in(&e.last_tx());
        assert_eq!(made["token"], USDT, "{currency}");
        assert_eq!(made["amount"], raw, "{currency}");
        assert_eq!(inv.token, USDT);
    }
    // The gateway's address is not even in the nodes' registry.
    let error = fail(e.create(&NewInvoice { currency: Some(LIAR.into()), ..nile("1") }));
    assert_eq!(error.code, ErrorCode::Validation);
}

const LIVE_TBNB_USDT: &str = "4ea636f3ba863577dcced852b749f618951f2cca";
const LIVE_AMOY_USDC: &str = "41e94eb019c0762f9bfcf9fb1e58725bfb0e7582";

/// The testnet registry stream as the nodes served it on 2026-11-27, trimmed to three networks.
fn live_registry() -> Value {
    json!({"_id": REGISTRY, "tokens": {
        "POLYGON-AMOY": {LIVE_AMOY_USDC: {"addedAt": "2026-09-29T06:18:27.161Z",
            "addedBy": "0e39a69a", "chargeable": true, "decimals": 6, "enabled": true, "symbol": "USDC"}},
        "TBNB": {LIVE_TBNB_USDT: {"addedAt": "2026-09-26T22:58:59.611Z",
            "addedBy": "9f215ed7", "chargeable": true, "decimals": 18, "enabled": true, "symbol": "USDT"}},
        "TRX-NILE": {USDT: {"addedAt": "2026-09-05T10:48:46.998Z", "addedBy": "7dc2c534",
            "chargeable": true, "decimals": 6, "enabled": true, "symbol": "USDT"}}}})
}

/// A world serving the live registry, with one wallet of this account (w2) on `chain`.
fn live_env(chain: &str) -> Env {
    let e = Env::new();
    e.doc(&w2(), json!({"network": chain}));
    e.st().tokens = live_registry();
    e
}

fn on(chain: &str, amount: &str, currency: &str) -> NewInvoice {
    NewInvoice {
        wallet_id: Some(w2()),
        chain: Some(chain.into()),
        name: "x".into(),
        amount: amount.into(),
        currency: Some(currency.into()),
        ..NewInvoice::default()
    }
}

#[test]
fn the_live_registry_shape_resolves_a_tron_token_by_symbol_hex_and_base58() {
    let upper = format!("0x{}", USDT.to_uppercase());
    let prefixed = format!("41{USDT}");
    let currencies = ["USDT", USDT, &upper, &prefixed, "TQ7bomqSmsETUNA38cy6knZUAbLfHQUWsL"];
    for (i, currency) in currencies.into_iter().enumerate() {
        let amount = (i + 1).to_string();
        let inv = live_env("niles").create(&on("niles", &amount, currency)).expect(currency);
        assert_eq!(inv.token, USDT, "{currency}");
        assert_eq!(inv.raw_amount, format!("{amount}000000"), "{currency}");
    }
    let inv = live_env("tbnb").create(&on("tbnb", "1", "USDT")).expect("tbnb");
    assert_eq!(inv.token, LIVE_TBNB_USDT);
    assert_eq!(inv.raw_amount, "1000000000000000000");
}

#[test]
fn an_evm_address_starting_41_is_not_stripped() {
    let prefixed = format!("0x{LIVE_AMOY_USDC}");
    for currency in [prefixed.as_str(), LIVE_AMOY_USDC] {
        let inv = live_env("polygon-amoy").create(&on("polygon-amoy", "1", currency)).expect(currency);
        assert_eq!(inv.token, LIVE_AMOY_USDC, "{currency}");
        assert_eq!(inv.raw_amount, "1000000", "{currency}");
    }
}

#[test]
fn a_bad_or_misplaced_tron_address_is_refused_before_the_registry_is_read() {
    let cases = [
        ("niles", "TQ7bomqSmsETUNA38cy6knZUAbLfHQUWsM", "not a valid Tron address"), // bad checksum
        ("niles", "ToTCnt8jV3hLHoJ8A3JREuqFo6bbvvn4sF", "not a valid Tron address"), // version 0x42
        ("tbnb", "TH94ppRvVP2PobHDUrxB3xiLMMptKCbCd8", "a Tron address is not a token on tbnb"), // 0x41 + TBNB USDT
    ];
    for (chain, currency, why) in cases {
        let e = live_env(chain);
        e.st().unreadable.insert(REGISTRY.to_string());
        let error = fail(e.create(&on(chain, "1", currency)));
        assert_eq!(error.code, ErrorCode::Validation, "{currency}");
        assert!(error.message.contains(why), "{currency}: {}", error.message);
        assert_eq!(e.sent_count(), 0, "{currency}");
    }
}

#[test]
fn an_unreadable_registry_is_a_retryable_node_error_and_signs_nothing() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st().tokens = usdt_registry();
    e.st().unreadable.insert(REGISTRY.to_string());
    // The gateway would answer; it must not be asked.
    for invoice in [usdt("1"), NewInvoice { fixed_expire_at: Some(now() + 120_000), ..usdt("1") }] {
        let error = fail(e.create(&invoice));
        assert_eq!(error.code, ErrorCode::NodeUnreachable);
        assert!(error.retryable);
    }
    assert_eq!(e.sent_count(), 0);
    assert!(e.st().claimed.is_empty());
}

#[test]
fn a_registry_the_nodes_agree_is_absent_is_not_read_from_the_gateway() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st().tokens = Value::Null;
    e.st().gateway_tokens = Some(usdt_registry());
    let error = fail(e.create(&usdt("1")));
    assert_eq!(error.code, ErrorCode::Validation);
    assert_eq!(e.sent_count(), 0);
}

#[test]
fn a_disabled_token_is_refused_and_does_not_make_a_symbol_ambiguous() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st().tokens = json!({"tokens": {"TRX-NILE": {USDT: {"symbol": "USDT", "decimals": 6, "enabled": false}}}});
    for currency in ["USDT", USDT] {
        let error = fail(e.create(&NewInvoice { currency: Some(currency.into()), ..nile("1") }));
        assert_eq!(error.code, ErrorCode::Validation, "{currency}");
        assert!(error.message.contains("disabled"), "{}", error.message);
    }
    assert_eq!(e.sent_count(), 0);
    // A disabled twin does not make the live token ambiguous.
    e.st().tokens = json!({"tokens": {"TRX-NILE": {
        USDT: {"symbol": "USDT", "decimals": 6},
        LIAR: {"symbol": "USDT", "decimals": 6, "enabled": false}}}});
    e.create(&usdt("1")).expect("created");
    assert_eq!(invoice_in(&e.last_tx())["token"], USDT);
}

#[test]
fn decimals_above_36_are_no_scale() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st().tokens = json!({"tokens": {"TRX-NILE": {USDT: {"symbol": "USDT", "decimals": 37}}}});
    let error = fail(e.create(&usdt(&format!("0.{}1", "0".repeat(36)))));
    assert_eq!(error.code, ErrorCode::Validation);
    assert_eq!(e.sent_count(), 0);
}

#[test]
fn a_no_token_create_where_every_node_fails_is_an_unknown_outcome_not_a_retry() {
    let e = Env::new();
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.st().hook = Some(Box::new(|_, _| Some(Reply::Unreachable)));
    let error = fail(e.create(&next_free(nile("1"))));
    assert_eq!(error.code, ErrorCode::OutcomeUnknown);
    assert!(!error.retryable);
    for advice in ["list_invoices", "open entries", "do not retry blindly", "fixed_expire_at"] {
        assert!(error.message.contains(advice), "{advice}: {}", error.message);
    }
    assert_eq!(e.sent_count(), 1, "signed once, never again");
    // With the token the same outage stays a retryable, lookup-backed error.
    let fixed = now() + 120_000;
    let error = fail(e.create(&token("1", fixed)));
    assert_eq!(error.code, ErrorCode::NodeUnreachable);
    assert!(error.retryable);
}

#[test]
fn outside_the_testnet_invoice_reads_need_two_nodes_up_front() {
    // One node, a contract that is not the testnet's: refused before any read or signature.
    let e = Env::custom(Some(OTHER_CONTRACT), 1, false, 1, false);
    e.list(&w1());
    e.doc(&w1(), json!({}));
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.code, ErrorCode::Validation);
    assert!(error.message.contains("at least 2"), "{}", error.message);
    assert_eq!(
        e.client.cancel_invoice(INV, None).unwrap_err().code,
        ErrorCode::Validation
    );
    assert!(e.st().reads.is_empty() && e.sent_count() == 0 && e.st().claimed.is_empty());
    // A higher node_read_quorum than nodes names that number.
    let e = Env::custom(Some(OTHER_CONTRACT), 2, false, 3, false);
    let error = fail(e.create(&nile("1")));
    assert_eq!(error.code, ErrorCode::Validation);
    assert!(error.message.contains("at least 3"), "{}", error.message);
}

#[test]
fn outside_the_testnet_the_invoice_reads_ask_two_nodes_whatever_the_quorum_says() {
    let e = Env::custom(Some(OTHER_CONTRACT), 2, false, 1, false);
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.create(&nile("1")).expect("created");
    let wallet_reads = e.st().reads.iter().filter(|id| **id == w1()).count();
    assert_eq!(wallet_reads, 2, "both nodes were asked");
}

#[test]
fn the_explicit_opt_in_allows_one_node_off_the_testnet_and_the_testnet_id_does_not_need_it() {
    let e = Env::custom(Some(OTHER_CONTRACT), 1, false, 1, true);
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.create(&nile("1")).expect("created");
    assert_eq!(e.st().reads.iter().filter(|id| **id == w1()).count(), 1);
    // The testnet's own contract: one node, no opt-in (every other test here).
    let e = Env::custom(Some(INVOICES), 1, false, 1, false);
    e.list(&w1());
    e.doc(&w1(), json!({}));
    e.create(&nile("1")).expect("created");
}

#[test]
fn a_past_token_with_a_short_expires_in_runs_the_lookup_only_path() {
    let e = Env::new();
    retry_env(&e);
    // Just past: the derived expiry (token - 3 min + 60 s) is already gone, which is no reason to refuse.
    let error = fail(e.create(&NewInvoice { expires_in: Some(60), ..token("1", now() - 5_000) }));
    assert_eq!(error.code, ErrorCode::OutcomeUnknown);
    assert!(error.message.contains("Nothing was signed"), "{}", error.message);
    // Long past: definite.
    let error = fail(e.create(&NewInvoice { expires_in: Some(60), ..token("1", now() - 30 * 60_000) }));
    assert_eq!(error.code, ErrorCode::NotFound);
    assert_eq!(e.sent_count(), 0);
    // A late commit with a longer expires_in is still found.
    let fixed = now() - 5_000;
    let expires = fixed - 180_000 + 3_600_000;
    let tx = json!({"$entry": "create", "$o": {"wallet": {"$stream": w1()}}, "$i": {"owner": {"invoice": {
        "network": "TRX-NILE", "token": "#native", "amount": "1000000", "expires": expires}}}});
    e.st().commit(&tx, "umid-late");
    let inv = e.create(&NewInvoice { expires_in: Some(3600), ..token("1", fixed) }).expect("found");
    assert_eq!(inv.id, invoice_id_of("umid-late"));
    assert_eq!(e.sent_count(), 0);
}

#[test]
fn a_listed_wallet_the_nodes_agree_does_not_exist_is_unknown_during_a_retry() {
    // The wallet list (the gateway's) shows w1; the agreeing nodes say it is not there. During a
    // retry scan that is not "no such wallet, claim another": the first call may have used it.
    let e = Env::new();
    e.list(&w1());
    let error = fail(e.create(&token("1", now() + 120_000)));
    assert_eq!(error.code, ErrorCode::OutcomeUnknown);
    assert_eq!(e.sent_count(), 0);
    assert!(e.st().claimed.is_empty());
}

// -- pay_invoice (Varnir.CryptoTransfer payinvoice) --------------------------------------

const TRANSFER: &str = "8c1f3a5b7d9e0f2a4c6e8a0b2d4f6081a3c5e7092b4d6f8a1c3e5072941b6d83";
const PAY_KEY: &str = "niles:#native:2500000";

fn pay_creator() -> String {
    "5e".repeat(32)
}

/// A payable hub invoice (INV, created by someone else), its merchant wallet's index and a funded payer.
fn pay_env() -> Env {
    let e = Env::custom_transfer(Some(INVOICES), 1, false, 1, false, None, Some(TRANSFER));
    let expires = now() + 3_600_000;
    e.st().streams.insert(
        INV.into(),
        invoice_doc(json!({
            "creator": pay_creator(), "key": PAY_KEY, "network": "niles", "token": "#native",
            "amount": "2500000", "expires": expires,
        })),
    );
    e.doc(&w1(), json!({"openInvoices": {PAY_KEY: {"invoiceId": INV, "expires": expires}}}));
    e.st().streams.insert(
        ID.into(),
        json!({"layer2": {"niles": {"#native": {"balance": "9000000"}}}}),
    );
    e
}

#[test]
fn pay_invoice_builds_signs_and_sends() {
    let e = pay_env();
    let paid = e.client.pay_invoice(INV, None).expect("paid");
    let tx = e.last_tx();
    let body = e.st().bodies[0].clone();
    let at = |needle: &str| body.find(needle).unwrap();
    let order = ["\"$namespace\"", "\"$contract\"", "\"$entry\"", "\"$i\"", "\"$o\"", "\"$expire\""];
    assert!(order.windows(2).all(|pair| at(pair[0]) < at(pair[1])), "{body}");
    assert_eq!(tx["$entry"], "payinvoice");
    assert_eq!(tx["$contract"], format!("{TRANSFER}@1"));
    assert_eq!(
        tx["$i"],
        json!({"owner": {"$stream": ID, "network": "niles", "token": "#native", "amount": "2500000", "invoiceId": INV, "ref": INV}})
    );
    assert_eq!(
        tx["$o"],
        json!({"invoice": {"$stream": INV}, "wallet": {"$stream": w1()}, "to": {"$stream": pay_creator()}})
    );
    let envelope = e.st().sent[0].clone();
    assert_eq!(envelope["$sigs"].as_object().unwrap().keys().collect::<Vec<_>>(), vec![ID]);
    assert_eq!((paid.invoice_id.as_str(), paid.umid.as_str()), (INV, e.umid(1).as_str()));
    assert_eq!(e.api_count(), 0);
}

#[test]
fn pay_invoice_refuses_before_signing() {
    type Setup = Box<dyn Fn(&Env)>;
    let cases: Vec<(&str, Setup, ErrorCode)> = vec![
        ("missing", Box::new(|e| { e.st().streams.remove(INV); }), ErrorCode::NotFound),
        ("not an invoice", Box::new(|e| { e.st().streams.insert(INV.into(), json!({"kind": "varnir.wallet"})); }), ErrorCode::NotFound),
        ("own invoice", Box::new(|e| { e.st().streams.get_mut(INV).unwrap()["creator"] = json!(ID); }), ErrorCode::Validation),
        ("paid", Box::new(|e| { e.st().streams.get_mut(INV).unwrap()["state"] = json!("paid"); }), ErrorCode::AlreadySettled),
        ("expired", Box::new(|e| { e.st().streams.get_mut(INV).unwrap()["expires"] = json!(1000); }), ErrorCode::AlreadySettled),
        ("not in the wallet index", Box::new(|e| { e.st().streams.get_mut(&w1()).unwrap()["openInvoices"] = json!({}); }), ErrorCode::AlreadySettled),
        ("held already", Box::new(|e| { e.st().streams.get_mut(&w1()).unwrap()["openInvoices"][PAY_KEY]["reserved"] = json!("dd".repeat(32)); }), ErrorCode::Validation),
        ("balance too low", Box::new(|e| { e.st().streams.get_mut(ID).unwrap()["layer2"]["niles"]["#native"]["balance"] = json!("2499999"); }), ErrorCode::InsufficientBalance),
        ("payer unreadable", Box::new(|e| { e.st().streams.remove(ID); }), ErrorCode::InsufficientBalance),
        ("nodes down", Box::new(|e| { e.st().unreadable.insert(INV.into()); }), ErrorCode::NodeUnreachable),
    ];
    for (name, setup, code) in cases {
        let e = pay_env();
        setup(&e);
        let error = e.client.pay_invoice(INV, None).unwrap_err();
        assert_eq!(error.code, code, "{name}: {}", error.message);
        assert_eq!(e.sent_count(), 0, "{name}");
    }
}

#[test]
fn pay_invoice_needs_its_inputs_and_config() {
    let e = pay_env();
    assert_eq!(e.client.pay_invoice("INV123", None).unwrap_err().code, ErrorCode::Validation);
    // No Varnir.CryptoTransfer id.
    let e = Env::new();
    let error = e.client.pay_invoice(INV, None).unwrap_err();
    assert_eq!(error.code, ErrorCode::Validation);
    assert!(error.message.contains("transfer_contract"), "{}", error.message);
    // No ledger nodes.
    let e = Env::custom_transfer(Some(INVOICES), 0, false, 1, false, None, Some(TRANSFER));
    assert_eq!(e.client.pay_invoice(INV, None).unwrap_err().code, ErrorCode::Validation);
    // Outside the testnet one node is too few.
    let e = Env::custom_transfer(Some("ab".repeat(32).as_str()), 1, false, 1, false, None, Some(TRANSFER));
    assert_eq!(e.client.pay_invoice(INV, None).unwrap_err().code, ErrorCode::Validation);
    assert_eq!(e.sent_count(), 0);
}

#[test]
fn pay_invoice_after_a_transport_failure_is_settled_or_unknown() {
    let e = pay_env();
    e.st().refusals.push_back("Varnir.CryptoTransfer - refused after a node timed out".into());
    e.st().refusals_after_transport_failure = true;
    assert_eq!(e.client.pay_invoice(INV, None).unwrap_err().code, ErrorCode::OutcomeUnknown);

    // The first node did commit the payment: the fresh read says it was paid by us.
    e.st().refusals.push_back("Varnir.CryptoTransfer - refused after a node timed out".into());
    e.st().hook = Some(Box::new(|st, _tx| {
        let doc = st.streams.get_mut(INV).unwrap();
        doc["state"] = json!("paid");
        doc["paidBy"] = json!(ID);
        None
    }));
    assert_eq!(e.client.pay_invoice(INV, None).unwrap_err().code, ErrorCode::AlreadySettled);
}

#[test]
fn pay_invoice_a_plain_ledger_refusal_is_not_rewritten() {
    let e = pay_env();
    e.st().refusals.push_back("Varnir.CryptoTransfer - payinvoice is not enabled".into());
    let error = e.client.pay_invoice(INV, None).unwrap_err();
    assert!(!matches!(error.code, ErrorCode::OutcomeUnknown | ErrorCode::AlreadySettled), "{:?}", error.code);
}

#[test]
fn pay_invoice_without_a_transaction_id_is_outcome_unknown() {
    let e = pay_env();
    e.st().no_umid = true;
    assert_eq!(e.client.pay_invoice(INV, None).unwrap_err().code, ErrorCode::OutcomeUnknown);
}

// -- pay_invoice: tenancy invoices and tenancy members (decisions 2026-11-29 Q1, Q2, Q4, Q5) ----------

use varnir_sdk::tenant::{shard_stream_id, tenant_member_hash};
use varnir_sdk::{AsMember, PayInvoiceOptions};

fn tenant_a() -> String {
    "b7".repeat(32)
}
fn tenant_b() -> String {
    "c8".repeat(32)
}

fn fee_config() -> Value {
    json!({"version": 3, "shards": 1, "rates": {"transfer": {"bps": 10, "flat": "1000"}}})
}

fn pay_tenant_master(id: &str, extra: Value) -> Value {
    let mut master = json!({"kind": "varnir.tenant", "tenantId": id, "feeConfig": fee_config(), "signing": {"mode": "membership"}, "suspended": false});
    for (key, value) in extra.as_object().cloned().unwrap_or_default() {
        master[key] = value;
    }
    master
}

/// Shard 0 of `id` with a usable, priced copy.
fn tenant_shard(id: &str) -> Value {
    json!({"kind": "varnir.tenant.shard", "tenantId": id, "index": 0, "copy": {
        "epoch": 1, "validUntil": now() + 3_600_000, "tenantId": id, "seq": 1, "feeConfig": fee_config(),
        "suspended": false, "creditPrices": {"invoice.service": 5}}})
}

/// A tenancy invoice (tenant b7..., a 1% fee with a 250,000 minimum), its master and shard; the payer is no member and has an owner key.
fn tenancy_env() -> Env {
    let e = pay_env();
    {
        let mut st = e.st();
        let doc = st.streams.get_mut(INV).unwrap();
        doc["tenantId"] = json!(tenant_a());
        doc["fees"] = json!({"service": {"bps": 100, "min": "250000", "flat": "0"}, "deposit": null});
        st.streams.insert(tenant_a(), pay_tenant_master(&tenant_a(), json!({})));
        st.streams.insert(shard_stream_id(&tenant_a(), 0), tenant_shard(&tenant_a()));
    }
    set_key(&e, 100, None);
    e
}

/// Serves this client's key as an authority of `stake` through the gateway's key listing.
fn set_key(e: &Env, stake: i64, policy: Option<Value>) {
    let (_, on_wire) = varnir_sdk::on_wire_public_key(&e.client.public_key).unwrap();
    let mut st = e.st();
    st.streams.insert(
        format!("{ID}%3Astream"),
        json!({"_id": format!("{ID}:stream"), "authorities": [{"public": on_wire, "type": "secp256k1", "stake": stake}]}),
    );
    if let Some(policy) = policy {
        st.streams.get_mut(ID).unwrap()["restrictions"] = json!({ sha256_hex(&on_wire): {"policy": policy} });
    }
}

/// Gives the payer a live membership record of tenancy `id`.
fn make_member(e: &Env, id: &str, extra: Value) {
    let mut st = e.st();
    if !st.streams.contains_key(id) {
        st.streams.insert(id.to_string(), pay_tenant_master(id, extra));
    }
    let hash = tenant_member_hash(&st.streams[id], ID);
    st.streams.get_mut(ID).unwrap()["tm"] = json!({"h": hash, "issued": 1000, "expires": now() + 86_400_000, "m": id});
}

fn pay_as(e: &Env, options: PayInvoiceOptions) -> Result<varnir_sdk::PaidInvoice, VarnirError> {
    e.client.pay_invoice_with(INV, &options)
}

#[test]
fn pay_invoice_tenancy_invoice_names_the_creators_shard() {
    let e = tenancy_env();
    let paid = e.client.pay_invoice(INV, None).expect("paid");
    let shard = shard_stream_id(&tenant_a(), 0);
    let tx = e.last_tx();
    assert_eq!(
        tx["$o"],
        json!({"invoice": {"$stream": INV}, "wallet": {"$stream": w1()}, "to": {"$stream": pay_creator()}, "invoiceTenant": {"$stream": shard}})
    );
    assert!(tx["$i"]["owner"]["tenant"].is_null(), "a non-member paid tagged");
    // 1% of 2,500,000 is 25,000, below the 250,000 minimum.
    assert_eq!((paid.service_fee.as_str(), paid.payer_fee.as_str()), ("250000", "0"));
    assert_eq!((paid.shard_ids.invoice, paid.shard_ids.payer), (Some(shard), None));
    // A tenancy write enters at the tenancy family's node.
    assert_eq!(e.st().entry_node_submits, 1);
}

#[test]
fn pay_invoice_malformed_tenancy_invoice_names_no_shard() {
    let e = pay_env();
    e.st().streams.get_mut(INV).unwrap()["tenantId"] = json!("t1");
    let paid = e.client.pay_invoice(INV, None).expect("paid");
    assert!(e.last_tx()["$o"]["invoiceTenant"].is_null());
    assert_eq!((paid.service_fee.as_str(), paid.shard_ids.invoice), ("0", None));
}

#[test]
fn pay_invoice_member_of_the_invoices_tenancy_pays_tagged_automatically() {
    let e = tenancy_env();
    make_member(&e, &tenant_a(), json!({}));
    let paid = e.client.pay_invoice(INV, None).expect("paid");
    let tx = e.last_tx();
    let owner = &tx["$i"]["owner"];
    // transfer fee: 10 bps of 2,500,000 = 2,500 + 1,000 flat.
    assert_eq!(owner["tenant"]["id"], json!(tenant_a()));
    assert_eq!(owner["tenant"]["maxFee"], "3500");
    assert_eq!((owner["invoiceId"].as_str(), owner["ref"].as_str()), (Some(INV), Some(INV)));
    assert_eq!(tx["$entry"], "payinvoice");
    for key in ["tenant", "invoice", "wallet", "invoiceTenant"] {
        assert!(tx["$o"][key].is_object(), "$o.{key}: {tx}");
    }
    let shard = shard_stream_id(&tenant_a(), 0);
    assert_eq!(paid.payer_fee, "3500");
    assert_eq!((paid.shard_ids.payer, paid.shard_ids.invoice), (Some(shard.clone()), Some(shard)));
}

#[test]
fn pay_invoice_member_of_another_tenancy_must_name_it_even_for_a_hub_invoice() {
    let e = pay_env();
    set_key(&e, 100, None);
    make_member(&e, &tenant_b(), json!({}));
    assert_eq!(e.client.pay_invoice(INV, None).unwrap_err().code, ErrorCode::Validation);
    assert_eq!(e.sent_count(), 0);
    pay_as(&e, PayInvoiceOptions { tenant: Some(tenant_b()), ..PayInvoiceOptions::default() }).expect("paid");
    let tx = e.last_tx();
    assert_eq!(tx["$i"]["owner"]["tenant"]["id"], json!(tenant_b()));
    assert!(tx["$o"]["invoiceTenant"].is_null(), "a hub invoice names no shard");
}

#[test]
fn pay_invoice_revoked_member_pays_untagged() {
    let e = pay_env();
    make_member(&e, &tenant_b(), json!({"revokedBefore": 5000}));
    e.client.pay_invoice(INV, None).expect("paid");
    assert!(e.last_tx()["$i"]["owner"]["tenant"].is_null());
}

#[test]
fn pay_invoice_tenancy_refuses_before_signing() {
    type Setup = Box<dyn Fn(&Env)>;
    let live: Setup = Box::new(|e| {
        make_member(e, &tenant_a(), json!({}));
        e.st().streams.get_mut(&tenant_a()).unwrap()["signing"] = json!({"mode": "live"});
    });
    let cases: Vec<(&str, Setup, PayInvoiceOptions, ErrorCode, &str)> = vec![
        ("other tenancy not named", Box::new(|e| make_member(e, &tenant_b(), json!({}))), PayInvoiceOptions::default(), ErrorCode::Validation, "pass tenant"),
        ("as_member refuse", Box::new(|e| make_member(e, &tenant_a(), json!({}))), PayInvoiceOptions { as_member: AsMember::Refuse, ..Default::default() }, ErrorCode::Validation, "Nothing was signed"),
        ("live signing", live, PayInvoiceOptions::default(), ErrorCode::TenantNeedsGateway, "signing live"),
        ("suspended payer tenancy", Box::new(|e| make_member(e, &tenant_b(), json!({"suspended": true}))), PayInvoiceOptions::default(), ErrorCode::ContractRejected, "suspended"),
        ("named tenancy not a member", Box::new(|e| { e.st().streams.insert(tenant_b(), pay_tenant_master(&tenant_b(), json!({}))); }), PayInvoiceOptions { tenant: Some(tenant_b()), ..Default::default() }, ErrorCode::TenantNotMember, ""),
        ("named tenancy missing", Box::new(|_| {}), PayInvoiceOptions { tenant: Some(tenant_b()), ..Default::default() }, ErrorCode::TenantReadFailed, ""),
        ("unpriceable: no credit price", Box::new(|e| { e.st().streams.get_mut(&shard_stream_id(&tenant_a(), 0)).unwrap()["copy"]["creditPrices"] = json!({}); }), PayInvoiceOptions::default(), ErrorCode::NodeUnreachable, "cannot price"),
        ("unpriceable: lapsed copy", Box::new(|e| { e.st().streams.get_mut(&shard_stream_id(&tenant_a(), 0)).unwrap()["copy"]["validUntil"] = json!(1000); }), PayInvoiceOptions::default(), ErrorCode::NodeUnreachable, "lapsed"),
        ("creator's shard unreadable", Box::new(|e| { e.st().unreadable.insert(shard_stream_id(&tenant_a(), 0)); }), PayInvoiceOptions::default(), ErrorCode::NodeUnreachable, "shard"),
        ("co-sign over: tenancy invoice", Box::new(|e| set_key(e, 0, Some(json!({"coSignOver": "100"})))), PayInvoiceOptions::default(), ErrorCode::Validation, "approval"),
        ("treasury over: tenancy invoice", Box::new(|e| {
            { let mut st = e.st(); let doc = st.streams.get_mut(ID).unwrap(); doc["hasTreasury"] = json!(true); doc["requiresTreasury"] = json!("0"); }
            set_key(e, 0, None);
        }), PayInvoiceOptions::default(), ErrorCode::Validation, "approval"),
        ("governed key paying tagged", Box::new(|e| { make_member(e, &tenant_a(), json!({})); set_key(e, 0, Some(json!({"coSignOver": "-1"}))); }), PayInvoiceOptions::default(), ErrorCode::Validation, "spending policy"),
        ("key not among the identity's keys", Box::new(|e| { e.st().streams.insert(format!("{ID}%3Astream"), json!({"authorities": []})); }), PayInvoiceOptions::default(), ErrorCode::NodeUnreachable, "key was not found"),
        ("balance covers the amount but not the member's fee", Box::new(|e| {
            make_member(e, &tenant_a(), json!({}));
            e.st().streams.get_mut(ID).unwrap()["layer2"]["niles"]["#native"]["balance"] = json!("2503499");
        }), PayInvoiceOptions::default(), ErrorCode::InsufficientBalance, "tenancy fee of 3500"),
    ];
    for (name, setup, options, code, text) in cases {
        let e = tenancy_env();
        setup(&e);
        let error = pay_as(&e, options).unwrap_err();
        assert_eq!(error.code, code, "{name}: {}", error.message);
        assert!(error.message.contains(text), "{name}: {}", error.message);
        assert_eq!(e.sent_count(), 0, "{name}: something was signed");
    }
}

#[test]
fn pay_invoice_untagged_hub_payment_is_not_approval_checked() {
    // A hub invoice from a non-member keeps today's behaviour: no refusal (a proposal may follow on the ledger).
    let e = pay_env();
    {
        let mut st = e.st();
        let doc = st.streams.get_mut(ID).unwrap();
        doc["hasTreasury"] = json!(true);
        doc["requiresTreasury"] = json!("0");
    }
    e.client.pay_invoice(INV, None).expect("paid");
}

#[test]
fn pay_invoice_rejects_a_bad_tenant() {
    let e = tenancy_env();
    let error = pay_as(&e, PayInvoiceOptions { tenant: Some("nope".into()), ..Default::default() }).unwrap_err();
    assert_eq!(error.code, ErrorCode::Validation);
    assert_eq!(e.sent_count(), 0);
}

// -- M-B: tag-free fees on, a member's tagged payment is held, not refused ---------------------
// the held-fee decision for policy members; the TypeScript SDK first. The world's
// nodes serve the switch as Varnir.CryptoTransfer's `<id>:data` document.

fn switch_id() -> String {
    format!("{TRANSFER}:data")
}

fn set_tag_free(e: &Env) {
    e.st().streams.insert(switch_id(), json!({"data": {"tenantFeeFromIdentity": {"enabled": true}}}));
}

fn switch_reads(e: &Env) -> usize {
    e.st().reads.iter().filter(|id| **id == switch_id()).count()
}

fn mb_refused(e: &Env, text: &str) {
    let error = e.client.pay_invoice(INV, None).unwrap_err();
    assert_eq!(error.code, ErrorCode::Validation, "{}", error.message);
    assert!(error.message.contains(text), "{}", error.message);
    assert_eq!(e.sent_count(), 0, "something was signed");
}

#[test]
fn mb_a_policy_key_pays_tagged_with_the_switch_on_and_is_refused_off() {
    let e = tenancy_env();
    make_member(&e, &tenant_a(), json!({}));
    set_key(&e, 0, Some(json!({"rules": {}})));
    mb_refused(&e, "spending policy cannot send a payment tagged");
    assert_eq!(switch_reads(&e), 1, "read fresh, just before signing");
    set_tag_free(&e);
    let paid = e.client.pay_invoice(INV, None).expect("paid");
    let tx = e.last_tx();
    assert_eq!(tx["$entry"], "payinvoice");
    assert_eq!(tx["$i"]["owner"]["tenant"]["id"], json!(tenant_a()));
    assert_eq!((tx["$i"]["owner"]["tenant"]["maxFee"].as_str(), paid.payer_fee.as_str()), (Some("3500"), "3500"));
    assert_eq!(switch_reads(&e), 2);
}

#[test]
fn mb_a_tagged_payment_that_needs_approval_is_sent_with_the_switch_on_refused_off() {
    for how in ["treasury", "cosign"] {
        let e = tenancy_env();
        make_member(&e, &tenant_a(), json!({}));
        if how == "treasury" {
            {
                let mut st = e.st();
                let doc = st.streams.get_mut(ID).unwrap();
                doc["hasTreasury"] = json!(true);
                doc["requiresTreasury"] = json!("1000");
            }
            set_key(&e, 0, None);
            mb_refused(&e, "approval");
        } else {
            // A co-sign threshold is a policy, so that key is refused as a policy key.
            set_key(&e, 0, Some(json!({"coSignOver": "1000"})));
            mb_refused(&e, "spending policy");
        }
        set_tag_free(&e);
        e.client.pay_invoice(INV, None).unwrap_or_else(|err| panic!("{how}: {}", err.message));
        assert_eq!(e.sent_count(), 1, "{how}");
        assert_eq!(e.last_tx()["$i"]["owner"]["tenant"]["id"], json!(tenant_a()), "{how}");
    }
}

#[test]
fn mb_a_switch_read_that_fails_is_off() {
    let e = tenancy_env();
    make_member(&e, &tenant_a(), json!({}));
    set_key(&e, 0, Some(json!({"rules": {}})));
    set_tag_free(&e);
    e.st().unreadable.insert(switch_id());
    mb_refused(&e, "spending policy cannot send a payment tagged");
}

#[test]
fn mb_an_untagged_tenancy_invoice_payment_that_needs_approval_stays_refused_and_reads_no_switch() {
    let e = tenancy_env();
    {
        let mut st = e.st();
        let doc = st.streams.get_mut(ID).unwrap();
        doc["hasTreasury"] = json!(true);
        doc["requiresTreasury"] = json!("1000");
    }
    set_key(&e, 0, None);
    set_tag_free(&e);
    mb_refused(&e, "a tenancy invoice");
    assert_eq!(switch_reads(&e), 0);
}

#[test]
fn mb_the_owner_keys_member_payment_never_reads_the_switch() {
    let e = tenancy_env();
    make_member(&e, &tenant_a(), json!({}));
    set_tag_free(&e);
    e.client.pay_invoice(INV, None).expect("paid");
    assert_eq!((e.sent_count(), switch_reads(&e)), (1, 0));
}
