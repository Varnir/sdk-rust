//! W2, the member-paid L1 withdrawal: `build_member_withdrawal`, `quote_member_fee`,
//! `Client::quote_tenant_fee`, and `Client::send_capped` / `send` on the L1 path.
//!
//! Mirrors the chain-client W2 block in `test/tenant-tag.test.ts` and Python's
//! `tests/test_member_withdrawal.py`. Every expected shard id, member hash and fee
//! is computed here from its definition (sha256, floor), never by the SDK:
//! shard = sha256(tenantId + "tenant.shard." + index), index = the priority map's
//! entry else the first 8 hex of sha256(sender) mod shards; fee =
//! floor(amount * bps / 10000) + flat.
//!
//! The client tests drive a stub transport (four ledger nodes and a gateway): no socket.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use activeledger::canonical::{self, Object};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use varnir_sdk::{
    build_member_withdrawal, entry_node_order, quote_member_fee, Base, Client, ClientOptions, ErrorCode, MemberFee,
    MemberWithdrawalInput, Request, Response, Settlement, Transport, VarnirError, Verb,
};

const IDENTITY: &str = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256";
const PRIVATE_KEY: &str = "0xe01fea8a48e2854fdd0255c12b1d704967d9401f11c3f4980006ced8977574dc";
const TRANSFER_CONTRACT: &str = "088067b4445fe980865ae3c7fcf20564580abe0ca3f08bf123719c4a75611d1f";
const ADDRESS: &str = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH";
/// 0.01 TRX: 10000 sun.
const AMOUNT: &str = "0.01";

const COMMITTED: &str = r#"{"$umid":"U1","$summary":{"total":4,"vote":3,"commit":1,"errors":[]},"$streams":{"new":[]}}"#;
const SWITCH_OFF_REFUSAL: &str = r#"{"$umid":"U1","$summary":{"total":4,"vote":0,"commit":0,"errors":["Tenants - a shard named without a tenant id needs tag-free fees (tenantFeeFromIdentity), which are not on"]}}"#;
const POLICY_REFUSAL: &str = r#"{"$umid":"U1","$summary":{"total":4,"vote":0,"commit":0,"errors":["Tenants - a key with a spending policy cannot send a tenant-tagged transfer"]}}"#;
const NAME_ITS_SHARD_REFUSAL: &str = r#"{"$umid":"U1","$summary":{"total":4,"vote":0,"commit":0,"errors":["Tenants - this identity belongs to a tenancy: name its shard ($o.tenant)"]}}"#;
const OTHER_REFUSAL: &str = r#"{"$umid":"U1","$summary":{"total":4,"vote":0,"commit":0,"errors":["Varnir - insufficient balance"]}}"#;

fn sha256(text: &str) -> String {
    Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn hashed_index(sender: &str, shards: u64) -> u64 {
    u64::from_str_radix(&sha256(sender)[..8], 16).unwrap() % shards
}

fn shard_of(tenant: &str, index: u64) -> String {
    sha256(&format!("{tenant}tenant.shard.{index}"))
}

fn fee(amount: u128, bps: u128, flat: u128) -> u128 {
    amount * bps / 10_000 + flat
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}

fn tenant_id() -> String {
    "a".repeat(64)
}

fn sub_id() -> String {
    "b".repeat(64)
}

fn master_doc() -> Value {
    let t = tenant_id();
    json!({"_id": t, "_rev": "5-0", "kind": "varnir.tenant", "tenantId": t, "suspended": false,
           "signing": {"mode": "membership"},
           "feeConfig": {"version": 2, "shards": 4,
                         "rates": {"transfer": {"bps": 100, "flat": "5"}, "withdrawal": {"bps": 200, "flat": "7"}}}})
}

fn sub_doc(rates: Value) -> Value {
    let s = sub_id();
    json!({"_id": s, "_rev": "3-0", "kind": "varnir.tenant", "tenantId": s, "parentId": tenant_id(), "suspended": false,
           "signing": {"mode": "membership"}, "feeConfig": {"version": 7, "shards": 2, "rates": rates}})
}

/// The member record, its hash computed here: sha256(tenant|sub|sender|"varnir.tenant.member").
fn sender_doc(tenancy: &str, parent: Option<&str>) -> Value {
    let h = match parent {
        Some(parent) => sha256(&format!("{parent}|{tenancy}|{IDENTITY}|varnir.tenant.member")),
        None => sha256(&format!("{tenancy}||{IDENTITY}|varnir.tenant.member")),
    };
    json!({"_id": IDENTITY, "_rev": "9-0", "tm": {"h": h, "issued": now_ms() - 1000, "m": tenancy}})
}

fn plain_tx() -> Object {
    varnir_sdk::transactions::send(IDENTITY, "TRX-NILE", "#native", "10000", Some(ADDRESS), Some("r1"), false, "C@1", "varnir", 123)
}

fn canon(tx: &Object) -> String {
    canonical::to_string(&canonical::Value::Object(tx.clone())).unwrap()
}

fn plain_with(tag: &str, r: &str, shard: &str) -> String {
    format!(
        r##"{{"$contract":"C@1","$namespace":"varnir","$entry":"sign","$i":{{"owner":{{"$stream":"{IDENTITY}","network":"TRX-NILE","token":"#native","amount":"10000","to":"{ADDRESS}","ref":"r1","tenant":{tag}}}}},"$r":{r},"$o":{{"tenant":{{"$stream":"{shard}"}}}},"$expire":123}}"##
    )
}

fn build(master: &Value, parent: Option<&Value>, sender: &Value, amount: &str, max_fee: Option<&str>) -> Result<varnir_sdk::MemberWithdrawal, VarnirError> {
    let tx = plain_tx();
    let tenant = master["tenantId"].as_str().unwrap().to_string();
    build_member_withdrawal(&MemberWithdrawalInput {
        tx: &tx,
        from: IDENTITY,
        amount,
        tenant_id: &tenant,
        master,
        parent,
        sender_state: sender,
        max_fee,
    })
}

// ---------------------------------------------------------------------------
// the builder
// ---------------------------------------------------------------------------

#[test]
fn the_shard_is_named_unsigned_with_a_bound_and_no_id_in_signed_key_order() {
    let master = master_doc();
    let sender = sender_doc(&tenant_id(), None);
    let tx = plain_tx();
    let before = tx.clone();
    let built = build_member_withdrawal(&MemberWithdrawalInput {
        tx: &tx,
        from: IDENTITY,
        amount: "10000",
        tenant_id: &tenant_id(),
        master: &master,
        parent: None,
        sender_state: &sender,
        max_fee: None,
    })
    .unwrap();
    let shard = shard_of(&tenant_id(), hashed_index(IDENTITY, 4));
    assert_eq!(canon(&built.tx), plain_with(r#"{"version":2}"#, "{}", &shard));
    assert_eq!(built.shard_id, shard);
    assert_eq!(built.quote.fee, fee(10_000, 200, 7).to_string());
    assert_eq!(built.quote.fee, "207");
    assert_eq!(built.quote.total, "10207");
    assert_eq!((built.quote.base.as_deref(), built.quote.overlay.as_deref()), (None, None));
    assert_eq!(built.entry_label, tenant_id());
    assert_eq!(tx, before, "the input is not changed");
}

#[test]
fn the_fee_rounds_down_and_a_priority_shard_is_used() {
    let mut master = master_doc();
    master["feeConfig"]["priority"] = json!({ IDENTITY: 257 });
    let built = build(&master, None, &sender_doc(&tenant_id(), None), "12345", None).unwrap();
    assert_eq!(built.quote.fee, fee(12_345, 200, 7).to_string());
    assert_eq!(built.quote.fee, "253");
    assert_eq!(built.quote.total, "12598");
    assert_eq!(built.shard_id, shard_of(&tenant_id(), 257));
}

#[test]
fn a_cap_is_signed_as_max_fee_and_one_below_the_quote_or_malformed_is_refused() {
    let master = master_doc();
    let sender = sender_doc(&tenant_id(), None);
    let built = build(&master, None, &sender, "10000", Some("207")).unwrap();
    let shard = shard_of(&tenant_id(), hashed_index(IDENTITY, 4));
    assert_eq!(canon(&built.tx), plain_with(r#"{"version":2,"maxFee":"207"}"#, "{}", &shard));

    let below = build(&master, None, &sender, "10000", Some("206")).unwrap_err();
    assert_eq!(below.code, ErrorCode::Validation);
    assert_eq!(
        below.message,
        "This identity's tenancy now charges a fee of 207 on this withdrawal, above the 206 agreed. Nothing was signed; review the fee and send again."
    );
    let malformed = build(&master, None, &sender, "10000", Some("2.5")).unwrap_err();
    assert_eq!(malformed.code, ErrorCode::Validation);
    assert_eq!(malformed.message, "max_tenant_fee must be a whole-number string in the asset's smallest unit");
}

#[test]
fn no_withdrawal_rate_is_fee_zero_the_shard_still_named_and_a_cap_of_zero_is_valid() {
    let mut master = master_doc();
    master["feeConfig"]["rates"].as_object_mut().unwrap().remove("withdrawal");
    let sender = sender_doc(&tenant_id(), None);
    let built = build(&master, None, &sender, "10000", Some("0")).unwrap();
    assert_eq!((built.quote.fee.as_str(), built.quote.total.as_str()), ("0", "10000"));
    let shard = shard_of(&tenant_id(), hashed_index(IDENTITY, 4));
    assert_eq!(canon(&built.tx), plain_with(r#"{"version":2,"maxFee":"0"}"#, "{}", &shard));
    // The same zero cap against a 207 fee is refused.
    let refused = build(&master_doc(), None, &sender, "10000", Some("0")).unwrap_err();
    assert_eq!(refused.code, ErrorCode::Validation);
}

#[test]
fn a_sub_tenancy_signs_parent_version_and_r_parent_and_pays_base_plus_overlay() {
    let sub = sub_doc(json!({"withdrawal": {"bps": 30, "flat": "1"}}));
    let parent = master_doc();
    let sender = sender_doc(&sub_id(), Some(&tenant_id()));
    let built = build(&sub, Some(&parent), &sender, "10000", None).unwrap();
    let shard = shard_of(&sub_id(), hashed_index(IDENTITY, 2));
    let r = format!(r#"{{"parent":"{}"}}"#, tenant_id());
    assert_eq!(canon(&built.tx), plain_with(r#"{"version":7,"parentVersion":2}"#, &r, &shard));
    let (base, overlay) = (fee(10_000, 200, 7), fee(10_000, 30, 1));
    assert_eq!((base, overlay), (207, 31));
    assert_eq!(built.quote.base.as_deref(), Some("207"));
    assert_eq!(built.quote.overlay.as_deref(), Some("31"));
    assert_eq!(built.quote.fee, (base + overlay).to_string());
    assert_eq!(built.quote.total, "10238");
    assert_eq!(built.entry_label, tenant_id());

    let missing = build(&sub, None, &sender, "10000", None).unwrap_err();
    assert_eq!(missing.code, ErrorCode::NotFound);
    assert_eq!(missing.message, "The sub-tenant's parent master could not be read.");
}

#[test]
fn a_sub_tenancy_input_with_no_r_gains_r_parent_after_o_and_before_expire() {
    let mut tx = Object::new();
    for k in plain_tx().keys().iter().filter(|k| k.as_str() != "$r") {
        tx.insert(k.clone(), plain_tx().get(k).cloned().unwrap());
    }
    let sub = sub_doc(json!({"withdrawal": {"bps": 30, "flat": "1"}}));
    let built = build_member_withdrawal(&MemberWithdrawalInput {
        tx: &tx,
        from: IDENTITY,
        amount: "10000",
        tenant_id: &sub_id(),
        master: &sub,
        parent: Some(&master_doc()),
        sender_state: &sender_doc(&sub_id(), Some(&tenant_id())),
        max_fee: None,
    })
    .unwrap();
    let keys: Vec<&str> = built.tx.keys().iter().map(String::as_str).collect();
    assert_eq!(keys, ["$contract", "$namespace", "$entry", "$i", "$o", "$r", "$expire"]);
    assert_eq!(
        canonical::to_string(built.tx.get("$r").unwrap()).unwrap(),
        format!(r#"{{"parent":"{}"}}"#, tenant_id())
    );
}

#[test]
fn the_builder_refuses_in_order() {
    let sender = sender_doc(&tenant_id(), None);
    let mut live = master_doc();
    live["signing"]["mode"] = json!("live");
    let refused = build(&live, None, &sender, "10000", None).unwrap_err();
    assert_eq!(refused.code, ErrorCode::TenantNeedsGateway);
    assert_eq!(refused.message, "This tenant signs every operation (signing live): withdraw through the tenant gateway.");

    let no_record = build(&master_doc(), None, &json!({"_id": IDENTITY}), "10000", None).unwrap_err();
    assert_eq!(no_record.code, ErrorCode::TenantNotMember);
    let mut revoked = master_doc();
    revoked["revokedBefore"] = json!(now_ms());
    let refused = build(&revoked, None, &sender, "10000", None).unwrap_err();
    assert_eq!(refused.code, ErrorCode::TenantNotMember);
    assert!(refused.message.contains("was revoked"), "{refused}");

    let zero = build(&master_doc(), None, &sender, "0", None).unwrap_err();
    assert_eq!(zero.code, ErrorCode::Validation);
    assert_eq!(zero.message, "amount must be a positive whole-number string");

    let mut not_a_tenant = master_doc();
    not_a_tenant["kind"] = json!("varnir.identity");
    let refused = build(&not_a_tenant, None, &sender, "10000", None).unwrap_err();
    assert_eq!(refused.code, ErrorCode::NotFound);
    assert_eq!(refused.message, format!("{} is not a tenant stream", tenant_id()));

    let mut no_config = master_doc();
    no_config["feeConfig"]["shards"] = json!("4");
    let refused = build(&no_config, None, &sender, "10000", None).unwrap_err();
    assert_eq!((refused.code, refused.message.as_str()), (ErrorCode::Validation, "The tenant has no usable fee config."));

    let tx = plain_tx();
    let refused = build_member_withdrawal(&MemberWithdrawalInput {
        tx: &tx,
        from: IDENTITY,
        amount: "10000",
        tenant_id: "A",
        master: &master_doc(),
        parent: None,
        sender_state: &sender,
        max_fee: None,
    })
    .unwrap_err();
    assert_eq!(refused.message, "the tenancy id must be the 64-character hex id of a tenant master");
}

#[test]
fn quote_member_fee_prices_either_op() {
    let master = master_doc();
    assert_eq!(quote_member_fee(&master, &Value::Null, "transfer", "10000").unwrap(), MemberFee { fee: "105".into(), base: None, overlay: None });
    assert_eq!(quote_member_fee(&master, &Value::Null, "withdrawal", "10000").unwrap(), MemberFee { fee: "207".into(), base: None, overlay: None });
    let sub = sub_doc(json!({"transfer": {"bps": 30, "flat": "1"}}));
    assert_eq!(
        quote_member_fee(&sub, &master, "withdrawal", "10000").unwrap(),
        MemberFee { fee: "207".into(), base: Some("207".into()), overlay: Some("0".into()) }
    );
}

// ---------------------------------------------------------------------------
// the client
// ---------------------------------------------------------------------------

type Docs = HashMap<String, Value>;
type Script = Box<dyn Fn(usize) -> Result<String, String> + Send + Sync>;

/// Four ledger nodes holding `docs` and a gateway. A transaction sent to a node
/// is answered by `node_script(call)`, one POSTed to the gateway by `gateway_reply`.
struct Ledger {
    docs: Arc<Mutex<Docs>>,
    /// A node read asking for any of these fails at the transport level.
    fail_ids: Mutex<Vec<String>>,
    node_script: Mutex<Script>,
    gateway_reply: Mutex<String>,
    gateway_transport_failed: Mutex<bool>,
    on_gateway_post: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    /// `GET /book/orders` and `GET /console/stream/<identity>`, for the advisory balance check.
    book: Mutex<String>,
    balance_stream: Mutex<Option<String>>,
    reads: Mutex<Vec<Vec<String>>>,
    node_submits: Mutex<Vec<(usize, String)>>,
    gateway_posts: Mutex<Vec<String>>,
}

impl Ledger {
    fn new(docs: Vec<Value>) -> Arc<Self> {
        Arc::new(Self {
            docs: Arc::new(Mutex::new(docs.into_iter().map(|d| (d["_id"].as_str().unwrap().to_string(), d)).collect())),
            fail_ids: Mutex::default(),
            node_script: Mutex::new(Box::new(|_| Ok(COMMITTED.to_string()))),
            gateway_reply: Mutex::new(COMMITTED.to_string()),
            gateway_transport_failed: Mutex::default(),
            on_gateway_post: Mutex::default(),
            book: Mutex::new("[]".to_string()),
            balance_stream: Mutex::default(),
            reads: Mutex::default(),
            node_submits: Mutex::default(),
            gateway_posts: Mutex::default(),
        })
    }

    fn script(&self, script: impl Fn(usize) -> Result<String, String> + Send + Sync + 'static) {
        *self.node_script.lock().unwrap() = Box::new(script);
    }

    fn node_tx(&self, i: usize) -> Value {
        let body: Value = serde_json::from_str(&self.node_submits.lock().unwrap()[i].1).unwrap();
        body["$tx"].clone()
    }

    fn gateway_tx(&self, i: usize) -> Value {
        let body: Value = serde_json::from_str(&self.gateway_posts.lock().unwrap()[i]).unwrap();
        body["$tx"].clone()
    }

    fn writes(&self) -> (usize, usize) {
        (self.node_submits.lock().unwrap().len(), self.gateway_posts.lock().unwrap().len())
    }
}

struct Shared(Arc<Ledger>);

impl Transport for Shared {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        let ok = |body: String| Ok(Response { status: 200, body });
        if request.path == "/book/orders" {
            return ok(self.0.book.lock().unwrap().clone());
        }
        if request.path == format!("/console/stream/{IDENTITY}") {
            if let Some(stream) = self.0.balance_stream.lock().unwrap().clone() {
                return ok(stream);
            }
        }
        if request.path == "/" {
            self.0.gateway_posts.lock().unwrap().push(request.body.clone().unwrap());
            if let Some(hook) = self.0.on_gateway_post.lock().unwrap().as_ref() {
                hook();
            }
            return ok(self.0.gateway_reply.lock().unwrap().clone());
        }
        Ok(Response { status: 404, body: "{}".to_string() })
    }

    fn send_to_node(&self, node: &str, request: &Request) -> Result<Response, VarnirError> {
        let index = node.trim_start_matches("http://node").trim_end_matches(".test").parse::<usize>().unwrap() - 1;
        if request.path == "/a/stream" {
            let body: Value = serde_json::from_str(request.body.as_deref().unwrap()).unwrap();
            let asked: Vec<String> = body["$streams"].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect();
            self.0.reads.lock().unwrap().push(asked.clone());
            if asked.iter().any(|id| self.0.fail_ids.lock().unwrap().contains(id)) {
                return Err(VarnirError::unreachable("connection refused"));
            }
            let docs = self.0.docs.lock().unwrap().clone();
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
        let call = {
            let mut submits = self.0.node_submits.lock().unwrap();
            submits.push((index, request.body.clone().unwrap()));
            submits.len()
        };
        match (self.0.node_script.lock().unwrap())(call) {
            Ok(body) => Ok(Response { status: 200, body }),
            Err(why) => Err(VarnirError::unreachable(why)),
        }
    }

    fn submit(&self, body: String) -> Result<(String, bool), VarnirError> {
        let request = Request::new(Verb::Post, Base::Gateway, "/").with_body(body, "application/json");
        let response = self.send(&request)?;
        Ok((response.body, *self.0.gateway_transport_failed.lock().unwrap()))
    }
}

fn nodes() -> Vec<String> {
    (1..=4).map(|i| format!("http://node{i}.test")).collect()
}

fn client_for(ledger: &Arc<Ledger>) -> Client {
    let mut options = ClientOptions::new(IDENTITY, PRIVATE_KEY);
    options.transfer_contract = Some(TRANSFER_CONTRACT.to_string());
    options.ledger_nodes = nodes();
    options.transport = Some(Box::new(Shared(ledger.clone())));
    let mut client = Client::new(options).unwrap();
    client.set_lock_retry_base_delay(Duration::from_millis(1));
    client
}

fn member_ledger() -> Arc<Ledger> {
    Ledger::new(vec![master_doc(), sender_doc(&tenant_id(), None)])
}

fn withdraw(client: &Client, cap: Option<&str>) -> Result<varnir_sdk::SendResult, VarnirError> {
    client.send_capped("niles", ADDRESS, AMOUNT, None, Some(Settlement::L1), None, false, None, cap)
}

fn tm_key(ledger: &Ledger) -> String {
    varnir_sdk::canonical_json(&ledger.docs.lock().unwrap()[IDENTITY]["tm"]).unwrap()
}

/// 10206 on the partition with 1 committed to an open order: 10205 available.
fn tight_balance(ledger: &Ledger) {
    *ledger.book.lock().unwrap() =
        json!([{"orderHash": "h1", "order": {"maker": IDENTITY, "give": {"network": "TRX-NILE", "token": "#native", "amount": "1"}}}]).to_string();
    *ledger.balance_stream.lock().unwrap() = Some(json!({"_id": IDENTITY, "layer2": {"TRX-NILE": {"#native": {"balance": "10206"}}}}).to_string());
}

#[test]
fn a_member_names_its_shard_enters_at_the_tenant_node_and_reports_the_quote() {
    let ledger = member_ledger();
    let client = client_for(&ledger);
    let result = client.send("niles", ADDRESS, AMOUNT, None, Some(Settlement::L1), None, false, None).unwrap();
    assert_eq!(ledger.writes(), (1, 0), "one write, to a node");
    let entry = entry_node_order(&nodes(), &tenant_id())[0].clone();
    assert_eq!(nodes()[ledger.node_submits.lock().unwrap()[0].0], entry, "entered at the tenant's node");
    let tx = ledger.node_tx(0);
    let shard = shard_of(&tenant_id(), hashed_index(IDENTITY, 4));
    assert_eq!(tx["$entry"], json!("sign"));
    assert_eq!(tx["$i"]["owner"]["amount"], json!("10000"));
    assert_eq!(tx["$i"]["owner"]["tenant"], json!({"version": 2}));
    assert_eq!(tx["$o"], json!({"tenant": {"$stream": shard}}));
    assert_eq!(tx["$r"], json!({}));
    let tenant = result.tenant.expect("the tenancy fee is reported");
    assert_eq!(tenant.shard_id, shard);
    assert_eq!((tenant.quote.fee.as_str(), tenant.quote.total.as_str()), ("207", "10207"));
    assert_eq!(result.settled_on, Some(varnir_sdk::SettledOn::L1));
}

#[test]
fn the_advisory_check_covers_amount_plus_fee_for_a_member_only() {
    let ledger = member_ledger();
    tight_balance(&ledger);
    let refused = withdraw(&client_for(&ledger), None).unwrap_err();
    assert_eq!(refused.code, ErrorCode::InsufficientBalance);
    assert!(refused.message.contains("amount 10207 exceeds the available balance of 10205"), "{refused}");
    assert_eq!(ledger.writes(), (0, 0));

    let hub = Ledger::new(vec![json!({"_id": IDENTITY, "_rev": "1-0"})]);
    tight_balance(&hub);
    withdraw(&client_for(&hub), None).expect("10000 fits in 10205");
    assert_eq!(hub.writes(), (0, 1));
}

#[test]
fn max_tenant_fee_bounds_the_withdrawal_fee_and_a_transfer_sized_cap_is_refused_before_signing() {
    let ledger = member_ledger();
    let client = client_for(&ledger);
    withdraw(&client, Some("300")).unwrap();
    assert_eq!(ledger.node_tx(0)["$i"]["owner"]["tenant"], json!({"version": 2, "maxFee": "300"}));

    let ledger = member_ledger();
    let client = client_for(&ledger);
    let refused = withdraw(&client, Some("105")).unwrap_err();
    assert_eq!(refused.code, ErrorCode::Validation);
    assert!(refused.message.contains("fee of 207 on this withdrawal, above the 105 agreed"), "{refused}");
    assert_eq!(ledger.writes(), (0, 0), "nothing sent");
}

#[test]
fn a_cap_on_an_l1_send_by_a_hub_user_is_ignored() {
    let ledger = Ledger::new(vec![json!({"_id": IDENTITY, "_rev": "1-0"})]);
    let result = withdraw(&client_for(&ledger), Some("0")).unwrap();
    assert_eq!(ledger.writes(), (0, 1));
    assert!(ledger.gateway_tx(0).get("$o").is_none());
    assert!(result.tenant.is_none());
}

#[test]
fn not_a_member_the_ledger_counts_sends_the_plain_withdrawal() {
    let member = sender_doc(&tenant_id(), None);
    let mut no_m = member.clone();
    no_m["tm"].as_object_mut().unwrap().remove("m");
    let mut suspended = master_doc();
    suspended["suspended"] = json!(true);
    let mut live = master_doc();
    live["signing"]["mode"] = json!("live");
    let cases: Vec<(&str, Vec<Value>)> = vec![
        ("no record", vec![master_doc(), json!({"_id": IDENTITY, "_rev": "1-0"})]),
        ("no m", vec![master_doc(), no_m]),
        ("suspended", vec![suspended, member.clone()]),
        ("live signing", vec![live, member.clone()]),
        ("own stream absent", vec![master_doc()]),
    ];
    for (name, docs) in cases {
        let ledger = Ledger::new(docs);
        tight_balance(&ledger);
        let result = withdraw(&client_for(&ledger), None).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(ledger.writes(), (0, 1), "{name}: the plain withdrawal, once");
        let tx = ledger.gateway_tx(0);
        assert!(tx.get("$o").is_none(), "{name}");
        assert!(tx["$i"]["owner"].get("tenant").is_none(), "{name}");
        assert!(result.tenant.is_none(), "{name}");
    }
}

#[test]
fn an_unbuildable_tenancy_config_sends_the_plain_withdrawal() {
    let mut master = master_doc();
    master["feeConfig"]["priority"] = json!({ IDENTITY: 3 });
    let ledger = Ledger::new(vec![master, sender_doc(&tenant_id(), None)]);
    let result = withdraw(&client_for(&ledger), None).unwrap();
    assert_eq!(ledger.writes(), (0, 1));
    assert!(result.tenant.is_none());
}

#[test]
fn switch_off_plain_once_then_remembered_then_switch_on_rebuilds_with_the_shard() {
    let ledger = member_ledger();
    ledger.script(|_| Ok(SWITCH_OFF_REFUSAL.to_string()));
    let client = client_for(&ledger);
    let result = withdraw(&client, None).unwrap();
    assert_eq!(ledger.writes(), (1, 1), "the tagged send refused, then the plain one");
    assert!(ledger.gateway_tx(0).get("$o").is_none());
    assert!(result.tenant.is_none(), "nothing was charged");

    // Remembered: the next withdrawal is plain, reading only its own stream.
    let reads_before = ledger.reads.lock().unwrap().len();
    withdraw(&client, None).unwrap();
    assert_eq!(ledger.writes(), (1, 2));
    let asked = ledger.reads.lock().unwrap()[reads_before..].to_vec();
    assert!(asked.iter().all(|a| a == &vec![IDENTITY.to_string(), format!("{IDENTITY}:stream")]), "only its own stream: {asked:?}");

    // The switch is turned on: the plain withdrawal is refused "name its shard", rebuilt with the shard in the same call.
    *ledger.gateway_reply.lock().unwrap() = NAME_ITS_SHARD_REFUSAL.to_string();
    ledger.script(|_| Ok(COMMITTED.to_string()));
    let result = withdraw(&client, None).unwrap();
    assert_eq!(ledger.writes(), (2, 3), "two writes in that call");
    assert!(ledger.node_tx(1)["$o"]["tenant"]["$stream"].is_string());
    assert_eq!(result.tenant.unwrap().quote.fee, "207");
    // The memory is cleared: the next one names the shard straight away.
    withdraw(&client, None).unwrap();
    assert_eq!(ledger.writes(), (3, 3));
}

#[test]
fn a_cap_does_not_skip_the_withdrawal_memory() {
    let ledger = member_ledger();
    let client = client_for(&ledger);
    client.remember_tag_free_off_for_tests(&tm_key(&ledger));
    let result = withdraw(&client, Some("300")).unwrap();
    assert_eq!(ledger.writes(), (0, 1), "plain, through the gateway");
    assert!(result.tenant.is_none());
}

#[test]
fn switch_on_refusing_the_plain_retry_returns_the_first_refusal() {
    let ledger = member_ledger();
    ledger.script(|_| Ok(SWITCH_OFF_REFUSAL.to_string()));
    *ledger.gateway_reply.lock().unwrap() = NAME_ITS_SHARD_REFUSAL.to_string();
    let error = withdraw(&client_for(&ledger), None).unwrap_err();
    assert!(error.message.contains("needs tag-free fees"), "{error}");
    assert_eq!(ledger.writes(), (1, 1));
}

#[test]
fn any_other_refusal_is_not_retried() {
    let ledger = member_ledger();
    ledger.script(|_| Ok(OTHER_REFUSAL.to_string()));
    let error = withdraw(&client_for(&ledger), None).unwrap_err();
    assert!(error.message.contains("insufficient balance"), "{error}");
    assert_eq!(ledger.writes(), (1, 0), "one write, no retry");
}

#[test]
fn after_a_transport_failure_there_is_never_a_plain_retry() {
    let ledger = member_ledger();
    ledger.script(|call| if call == 1 { Err("connection reset".to_string()) } else { Ok(POLICY_REFUSAL.to_string()) });
    let error = withdraw(&client_for(&ledger), None).unwrap_err();
    assert!(error.after_transport_failure, "{error}");
    assert_eq!(ledger.gateway_posts.lock().unwrap().len(), 0, "never a plain write");
    for (_, body) in ledger.node_submits.lock().unwrap().iter() {
        assert!(body.contains(r#""$o":{"tenant""#), "only the member bytes were sent: {body}");
    }
}

#[test]
fn a_stale_memory_with_no_tenancy_on_the_fresh_read_returns_the_refusal_without_a_second_send() {
    let ledger = member_ledger();
    let client = client_for(&ledger);
    client.remember_tag_free_off_for_tests(&tm_key(&ledger));
    *ledger.gateway_reply.lock().unwrap() = NAME_ITS_SHARD_REFUSAL.to_string();
    let docs = ledger.docs.clone();
    // The member left meanwhile: its record no longer names a tenancy.
    *ledger.on_gateway_post.lock().unwrap() = Some(Box::new(move || {
        docs.lock().unwrap().get_mut(IDENTITY).unwrap()["tm"].as_object_mut().unwrap().remove("m");
    }));
    let error = withdraw(&client, None).unwrap_err();
    assert!(error.message.contains("name its shard"), "{error}");
    assert_eq!(ledger.writes(), (0, 1), "one write only");
}

#[test]
fn a_lost_reply_under_the_memory_is_never_rebuilt() {
    let ledger = member_ledger();
    let client = client_for(&ledger);
    client.remember_tag_free_off_for_tests(&tm_key(&ledger));
    *ledger.gateway_reply.lock().unwrap() = NAME_ITS_SHARD_REFUSAL.to_string();
    *ledger.gateway_transport_failed.lock().unwrap() = true;
    let error = withdraw(&client, None).unwrap_err();
    assert!(error.after_transport_failure && error.message.contains("name its shard"), "{error}");
    assert_eq!(ledger.writes(), (0, 1));
    // The memory is cleared all the same: the next withdrawal names the shard.
    *ledger.gateway_transport_failed.lock().unwrap() = false;
    withdraw(&client, None).unwrap();
    assert_eq!(ledger.writes(), (1, 1));
}

#[test]
fn an_unreadable_tenancy_is_a_read_failure_naming_the_withdrawal() {
    let ledger = member_ledger();
    ledger.fail_ids.lock().unwrap().push(tenant_id());
    let error = withdraw(&client_for(&ledger), None).unwrap_err();
    assert_eq!(error.code, ErrorCode::TenantReadFailed);
    assert!(error.message.starts_with(&format!("Could not read this identity's tenancy {} from the ledger nodes (", tenant_id())), "{error}");
    assert!(error.message.ends_with("so whether this withdrawal carries its tenancy fee is unknown. Nothing was signed. Retry shortly."), "{error}");
    assert_eq!(ledger.writes(), (0, 0));
}

#[test]
fn a_transfer_the_client_tagged_reports_its_tenancy_fee_too() {
    let ledger = member_ledger();
    let result = client_for(&ledger).transfer_on_ledger("niles", &"c".repeat(64), AMOUNT, None, None, None, None, false).unwrap();
    let tenant = result.tenant.expect("tagged");
    assert_eq!(tenant.shard_id, shard_of(&tenant_id(), hashed_index(IDENTITY, 4)));
    assert_eq!((tenant.quote.fee.as_str(), tenant.quote.total.as_str()), ("105", "10105"));
    assert_eq!(fee(10_000, 100, 5), 105);
}

#[test]
fn a_transfer_tagged_for_a_named_tenancy_reports_its_tenancy_fee_on_the_result_too() {
    let ledger = member_ledger();
    let mut options = ClientOptions::new(IDENTITY, PRIVATE_KEY);
    options.transfer_contract = Some(TRANSFER_CONTRACT.to_string());
    options.ledger_nodes = nodes();
    options.node_read_quorum = 2;
    options.transport = Some(Box::new(Shared(ledger.clone())));
    let client = Client::new(options).unwrap();
    let sent = client
        .transfer_on_ledger_for_tenant("niles", &"c".repeat(64), AMOUNT, None, None, None, None, false, &tenant_id(), None)
        .unwrap();
    let tenant = sent.result.tenant.expect("tagged");
    assert_eq!(tenant.shard_id, sent.shard_id);
    assert_eq!(tenant.shard_id, shard_of(&tenant_id(), hashed_index(IDENTITY, 4)));
    assert_eq!(tenant.quote, sent.quote);
    assert_eq!(tenant.quote.fee, "105");
}

#[test]
fn quote_tenant_fee_quotes_both_routes_and_posts_nothing() {
    let ledger = member_ledger();
    let client = client_for(&ledger);
    let quote = client.quote_tenant_fee("10000").unwrap().expect("a member");
    assert_eq!(quote.tenant_id, tenant_id());
    assert_eq!(quote.shard_id, shard_of(&tenant_id(), hashed_index(IDENTITY, 4)));
    assert_eq!(quote.transfer, MemberFee { fee: "105".into(), base: None, overlay: None });
    assert_eq!(quote.withdrawal, MemberFee { fee: "207".into(), base: None, overlay: None });
    assert_eq!(ledger.writes(), (0, 0));

    let sub = Ledger::new(vec![sub_doc(json!({"transfer": {"bps": 30, "flat": "1"}})), master_doc(), sender_doc(&sub_id(), Some(&tenant_id()))]);
    let quote = client_for(&sub).quote_tenant_fee("10000").unwrap().expect("a sub member");
    assert_eq!(quote.tenant_id, sub_id());
    assert_eq!(quote.shard_id, shard_of(&sub_id(), hashed_index(IDENTITY, 2)));
    assert_eq!(quote.transfer, MemberFee { fee: "136".into(), base: Some("105".into()), overlay: Some("31".into()) });
    assert_eq!(quote.withdrawal, MemberFee { fee: "207".into(), base: Some("207".into()), overlay: Some("0".into()) });
    assert_eq!(sub.writes(), (0, 0));

    let hub = Ledger::new(vec![master_doc(), json!({"_id": IDENTITY, "_rev": "1-0"})]);
    assert_eq!(client_for(&hub).quote_tenant_fee("10000").unwrap(), None);
}

#[test]
fn quote_tenant_fee_refuses_a_fraction_before_any_read_and_ignores_the_switch_off_memory() {
    let ledger = member_ledger();
    let client = client_for(&ledger);
    let refused = client.quote_tenant_fee("1.5").unwrap_err();
    assert_eq!(refused.code, ErrorCode::Validation);
    assert_eq!(refused.message, "amount_raw must be a whole-number string in the smallest unit of the asset sent.");
    assert!(ledger.reads.lock().unwrap().is_empty());

    client.remember_tag_free_off_for_tests(&tm_key(&ledger));
    assert!(client.quote_tenant_fee("10000").unwrap().is_some());
}
