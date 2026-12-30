//! Behaviour no shared vector can see, transcribed from the TypeScript
//! reference and marked NOT PINNED in the source: the wallet check past its
//! quote, the pending-approvals watcher, the addKey refusals, the client's
//! memory of holds, and the owner-key gate's no-read path.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use varnir_sdk::wallet_check::{TronFetchOptions, TronGridAnswer, TronGridFetch};
use varnir_sdk::{
    compute_identity, generate_key, AddKeyOptions, AddKeyRole, ApprovalThreshold, AssetRule,
    CheckWalletOptions, Client, ClientOptions, ErrorCode, KeyPair, Request, Response, SpendPolicy,
    Transport, VarnirError, WaitOptions, SECP256K1,
};

const IDENTITY: &str = "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256";
const OTHER: &str = "9a1d4c0f7b23e8d6a5c4b3920e1f8d7c6b5a49382716f0e9d8c7b6a5948372f1";
const PRIVATE_KEY: &str = "0xe01fea8a48e2854fdd0255c12b1d704967d9401f11c3f4980006ced8977574dc";
const OWN_WIRE_KEY: &str = "0x02a7451395735369f2ecdfc829c0f774e88ef1303dfe5b2f04dbaab30a535dfdd6";
const OTHER_KEY: &str = "0x02a1633cafcc01ebfb6d78e39f687a1f0995c62fc95f51ead10a02ee0be551b5dc";
const ADDRESS: &str = "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYH";
const PLANS: &str = "76f193e869e21934868647c20411a7bf168eda74da82e4635e677e479ec35420";
const PLANS_CONFIG: &str = "838429b38548b2847e0cc8e2f574c7cff0ef3af065e9289dc928851384dc08ab";
const CHECK_ID: &str = "0123456789abcdef0123456789abcdef";
const REF: &str = "c1.bs00.1fy5dzpc0.AAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBB";
const COMMITTED: &str =
    r#"{"$summary":{"commit":1,"errors":[]},"$streams":{"new":[]},"$umid":"UMID1"}"#;

type Reply = Box<dyn Fn(&Request) -> Response + Send + Sync>;

struct Fake {
    seen: Arc<Mutex<Vec<Request>>>,
    reply: Reply,
}

impl Transport for Fake {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        self.seen.lock().unwrap().push(request.clone());
        Ok((self.reply)(request))
    }
}

fn ok(body: &str) -> Response {
    Response {
        status: 200,
        body: body.to_string(),
    }
}

fn client(identity: &str, private_key: &str, reply: Reply) -> (Client, Arc<Mutex<Vec<Request>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut options = ClientOptions::new(identity, private_key);
    options.gateways = vec!["https://gateway.test".to_string()];
    options.api_base_url = Some("https://api.test".to_string());
    options.transfer_contract =
        Some("088067b4445fe980865ae3c7fcf20564580abe0ca3f08bf123719c4a75611d1f".to_string());
    options.keys_contract =
        Some("b6270b7200a7deefdd568a2cb174f5658af5756b021adc67a6dd7e958e8994c1".to_string());
    options.tenants_contract = Some("d".repeat(64));
    options.plans_contract = Some(PLANS.to_string());
    options.plans_config = Some(PLANS_CONFIG.to_string());
    options.transport = Some(Box::new(Fake {
        seen: Arc::clone(&seen),
        reply,
    }));
    let mut client = Client::new(options).expect("client");
    client.set_wallet_check_retry_delay(Duration::ZERO);
    client.set_created_stream_retry_delays(vec![Duration::ZERO; 5]);
    (client, seen)
}

fn paths(seen: &Arc<Mutex<Vec<Request>>>) -> Vec<String> {
    seen.lock()
        .unwrap()
        .iter()
        .map(|r| format!("{} {}", r.verb.as_str(), r.path))
        .collect()
}

// -- the wallet check past its quote ------------------------------------------

fn quote_body(free: bool) -> String {
    json!({
        "depth": "basic", "size": "small", "multisig": false, "premium": false, "service": "check",
        "priceKeys": ["check.basic"], "breakdown": [{"key": "check.basic", "credits": 20}], "price": 20, "cap": 1000,
        "ref": REF, "notAfter": 4_070_908_800_000u64, "holdMs": 900_000, "freeEligible": free,
        "freeReason": null, "freeNextAt": null, "disclaimer": "An internal indicator, not advice.",
    })
    .to_string()
}

fn result_body() -> String {
    json!({
        "id": CHECK_ID,
        "report": {
            "v": 1, "chain": "tron", "address": ADDRESS, "depth": "basic", "generatedAt": 1_700_000_000_000u64,
            "engineVersion": 1,
            "score": {"value": 72, "band": {"id": "low", "min": 60, "label": "Low"}, "signals": [], "top3": [],
                      "confidence": "high", "notEnoughHistory": false, "scoringVersion": 1},
            "adjustment": null,
            "writer": {"walletType": {"kind": "personal", "confidence": "high", "why": "w"}, "headline": "h",
                       "facts": [], "patterns": [], "changes": [], "caveats": []},
            "verification": {"spotChecks": 3, "passed": 3, "verified": true},
            "disclaimer": "d",
        },
        "score": 72, "band": "low", "cached": false, "older": false, "checkedAt": 1_700_000_000_000u64,
        "depth": "basic", "requestedDepth": "basic", "price": 20, "charged": true, "free": false,
        "chargePending": false, "verified": true, "share": null, "disclaimer": "d",
    })
    .to_string()
}

/// A TronGrid that knows one account and no transfers, recording each URL.
fn trongrid(urls: Arc<Mutex<Vec<String>>>, first_status: u16) -> TronGridFetch {
    Box::new(move |url: &str| {
        let mut urls = urls.lock().unwrap();
        urls.push(url.to_string());
        if urls.len() == 1 && first_status != 200 {
            return Ok(TronGridAnswer {
                status: first_status,
                body: None,
            });
        }
        let body = if url.contains("/transactions") {
            json!({"data": [], "meta": {}})
        } else {
            json!({"data": [{"create_time": 1_600_000_000_000u64, "balance": 5,
                             "owner_permission": {"threshold": 1, "keys": [{"address": ADDRESS, "weight": 1}]}}]})
        };
        Ok(TronGridAnswer {
            status: 200,
            body: Some(body),
        })
    })
}

fn fast() -> TronFetchOptions {
    TronFetchOptions {
        max_rps: 1000,
        start_rps: 1000,
        min_rps: 1000,
        rps_margin_ms: 0,
        ..TronFetchOptions::default()
    }
}

fn check_reply(free: bool, post: Arc<Mutex<Vec<Response>>>) -> Reply {
    Box::new(move |request: &Request| {
        let path = request.path.as_str();
        if path.starts_with("/api/check/quote") {
            ok(&quote_body(free))
        } else if path == "/api/check" {
            let mut post = post.lock().unwrap();
            if post.len() > 1 {
                post.remove(0)
            } else {
                post[0].clone()
            }
        } else if path.starts_with("/api/check/chain/") {
            ok(&json!({"data": [], "meta": {"links": {"next": format!("https://api.test/api/check/chain/v1/accounts/{ADDRESS}/transactions?limit=200&identity={IDENTITY}&fingerprint=f")}}}).to_string())
        } else {
            ok(COMMITTED)
        }
    })
}

#[test]
fn a_wallet_check_quotes_reads_holds_and_posts_in_that_order() {
    let posts = Arc::new(Mutex::new(vec![ok(&result_body())]));
    let (client, seen) = client(IDENTITY, PRIVATE_KEY, check_reply(false, posts));
    let urls = Arc::new(Mutex::new(Vec::new()));
    let mut options = CheckWalletOptions::new(ADDRESS);
    options.fetch = Some(trongrid(Arc::clone(&urls), 200));
    options.fetch_options = fast();
    let progress = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&progress);
    options.on_progress = Some(Box::new(move |p| {
        sink.lock().unwrap().push(format!("{p:?}"))
    }));

    let result = client.check_wallet(options).expect("check_wallet");
    assert_eq!(result.id, CHECK_ID);
    assert_eq!(result.score, Some(72));
    assert_eq!(result.ref_.as_deref(), Some(REF));

    // The chain is read from this host: account, transfers, before-window, txs.
    let urls = urls.lock().unwrap().clone();
    assert_eq!(urls.len(), 4, "{urls:?}");
    assert!(
        urls[0].ends_with(&format!("/v1/accounts/{ADDRESS}")),
        "{urls:?}"
    );
    assert!(urls
        .iter()
        .all(|u| u.starts_with("https://api.trongrid.io/")));

    let requests = seen.lock().unwrap().clone();
    let order: Vec<String> = requests
        .iter()
        .map(|r| format!("{} {}", r.verb.as_str(), r.path))
        .collect();
    assert_eq!(
        order[0],
        format!("GET /api/check/quote?depth=basic&identity={IDENTITY}")
    );
    assert_eq!(order[1], "POST /");
    assert_eq!(order[2], "POST /api/check");
    assert_eq!(order.len(), 3);

    // The Varnir.Plans hold, owner-signed, exactly as runHoldService reads it.
    let hold: Value = serde_json::from_str(requests[1].body.as_deref().unwrap()).unwrap();
    let tx = &hold["$tx"];
    assert_eq!(tx["$contract"], format!("{PLANS}@1"));
    assert_eq!(tx["$entry"], "holdService");
    assert_eq!(
        tx["$i"]["owner"],
        json!({"$stream": IDENTITY, "service": "check", "priceKeys": ["check.basic"], "credits": 20, "ref": REF, "notAfter": 4_070_908_800_000u64})
    );
    assert_eq!(tx["$o"], json!({}));
    assert_eq!(tx["$r"], json!({"config": PLANS_CONFIG}));
    assert!(hold["$sigs"][IDENTITY].is_string());

    // The run: owner, depth, ref and the upload; signed by the own key.
    let body: Value = serde_json::from_str(requests[2].body.as_deref().unwrap()).unwrap();
    assert_eq!(body["owner"], IDENTITY);
    assert_eq!(body["depth"], "basic");
    assert_eq!(body["ref"], REF);
    assert_eq!(body["upload"]["address"], ADDRESS);
    assert_eq!(body["upload"]["account"]["balance_sun"], "5");
    assert!(body.get("refresh").is_none());
    assert!(requests[2]
        .headers
        .iter()
        .any(|(k, v)| k == "X-Varnir-Api-Key" && v == OWN_WIRE_KEY));

    let progress = progress.lock().unwrap().clone();
    assert_eq!(progress.first().map(String::as_str), Some("Quote"));
    assert!(progress.iter().any(|p| p.starts_with("Hold")));
    assert!(progress.last().unwrap().starts_with("Check"));
}

#[test]
fn a_free_check_places_no_hold() {
    let posts = Arc::new(Mutex::new(vec![ok(&result_body())]));
    let (client, seen) = client(IDENTITY, PRIVATE_KEY, check_reply(true, posts));
    let mut options = CheckWalletOptions::new(ADDRESS);
    options.fetch = Some(trongrid(Arc::new(Mutex::new(Vec::new())), 200));
    options.fetch_options = fast();
    client.check_wallet(options).expect("check_wallet");
    assert!(
        !paths(&seen).contains(&"POST /".to_string()),
        "a free check signs no hold"
    );
}

#[test]
fn max_price_refuses_before_the_chain_is_read() {
    let (client, seen) = client(
        IDENTITY,
        PRIVATE_KEY,
        check_reply(false, Arc::new(Mutex::new(vec![ok("{}")]))),
    );
    let urls = Arc::new(Mutex::new(Vec::new()));
    let mut options = CheckWalletOptions::new(ADDRESS);
    options.fetch = Some(trongrid(Arc::clone(&urls), 200));
    options.max_price = Some(10);
    let error = client.check_wallet(options).unwrap_err();
    assert_eq!(error.code, ErrorCode::PriceTooHigh);
    let details = error.wallet_check.as_deref().unwrap();
    assert_eq!((details.price, details.max_price), (Some(20), Some(10)));
    assert!(urls.lock().unwrap().is_empty(), "nothing may be read");
    assert_eq!(paths(&seen).len(), 1, "only the quote");
}

#[test]
fn without_plans_ids_a_check_is_not_enabled_and_sends_nothing() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut options = ClientOptions::new(IDENTITY, PRIVATE_KEY);
    options.gateways = vec!["https://gateway.test".to_string()];
    options.transport = Some(Box::new(Fake {
        seen: Arc::clone(&seen),
        reply: Box::new(|_| ok("{}")),
    }));
    let client = Client::new(options).unwrap();
    let error = client
        .check_wallet(CheckWalletOptions::new(ADDRESS))
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::CheckNotEnabled);
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn a_retry_with_its_ref_posts_first_and_holds_only_when_missing() {
    let missing = Response {
        status: 409,
        body: r#"{"error":"hold_missing"}"#.to_string(),
    };
    let posts = Arc::new(Mutex::new(vec![
        missing.clone(),
        missing,
        ok(&result_body()),
    ]));
    let (client, seen) = client(IDENTITY, PRIVATE_KEY, check_reply(false, posts));
    let mut options = CheckWalletOptions::new(ADDRESS);
    options.fetch = Some(trongrid(Arc::new(Mutex::new(Vec::new())), 200));
    options.fetch_options = fast();
    options.ref_ = Some(REF.to_string());
    client.check_wallet(options).expect("the retry resolves");
    let order: Vec<String> = paths(&seen)
        .into_iter()
        .filter(|p| !p.starts_with("GET"))
        .collect();
    // Posted, told the hold is missing, held once, then posted until seen.
    assert_eq!(
        order,
        [
            "POST /api/check",
            "POST /",
            "POST /api/check",
            "POST /api/check"
        ]
    );
}

#[test]
fn a_rate_limited_trongrid_read_goes_through_the_signed_proxy() {
    let posts = Arc::new(Mutex::new(vec![ok(&result_body())]));
    let (client, seen) = client(IDENTITY, PRIVATE_KEY, check_reply(false, posts));
    let urls = Arc::new(Mutex::new(Vec::new()));
    let mut options = CheckWalletOptions::new(ADDRESS);
    options.fetch = Some(trongrid(Arc::clone(&urls), 429));
    options.fetch_options = fast();
    // The account read is rate-limited, so it and every later read go
    // through the proxy, whose next-page links come back as TronGrid ones.
    client.check_wallet(options).expect("check_wallet");
    let proxied: Vec<Request> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path.starts_with("/api/check/chain/"))
        .cloned()
        .collect();
    assert_eq!(
        urls.lock().unwrap().len(),
        1,
        "after a 429 TronGrid is not asked again"
    );
    assert_eq!(
        proxied[0].path,
        format!("/api/check/chain/v1/accounts/{ADDRESS}?identity={IDENTITY}")
    );
    let followed = format!("/api/check/chain/v1/accounts/{ADDRESS}/transactions?limit=200&fingerprint=f&identity={IDENTITY}");
    assert!(
        proxied.iter().any(|r| r.path == followed),
        "the rewritten next link is followed: {:?}",
        proxied.iter().map(|r| &r.path).collect::<Vec<_>>()
    );
    assert!(proxied[0]
        .headers
        .iter()
        .any(|(k, _)| k == "X-Varnir-Signature"));
}

#[test]
fn a_cancelled_check_sends_nothing() {
    let (client, seen) = client(
        IDENTITY,
        PRIVATE_KEY,
        check_reply(false, Arc::new(Mutex::new(vec![ok("{}")]))),
    );
    let mut options = CheckWalletOptions::new(ADDRESS);
    options.cancel = Some(Arc::new(AtomicBool::new(true)));
    let error = client.check_wallet(options).unwrap_err();
    assert_eq!(
        error
            .wallet_check
            .as_deref()
            .unwrap()
            .server_code
            .as_deref(),
        Some("cancelled")
    );
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn a_bad_address_is_refused_before_anything_is_sent() {
    let (client, seen) = client(IDENTITY, PRIVATE_KEY, Box::new(|_| ok("{}")));
    let error = client
        .check_wallet(CheckWalletOptions::new(
            "TLyqzVGLV1srkB7dToTAEqgDSfPtXRJZYX",
        ))
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Validation);
    assert!(seen.lock().unwrap().is_empty());
}

// -- the pending-approvals watcher -------------------------------------------

#[test]
fn the_watcher_polls_at_once_reports_each_approval_once_and_stops() {
    let polls = Arc::new(Mutex::new(0usize));
    let counter = Arc::clone(&polls);
    let (client, _) = client(
        IDENTITY,
        PRIVATE_KEY,
        Box::new(move |request: &Request| {
            if request.path == format!("/console/stream/{IDENTITY}") {
                *counter.lock().unwrap() += 1;
                ok(r#"{"pendingTreasury":{"P1":{"umid":"U1","network":"TRX-NILE","amount":"1"}}}"#)
            } else {
                ok(
                    r#"{"requiresTreasury":true,"umid":"U1","expiresAt":"2099-01-01T00:00:00.000Z"}"#,
                )
            }
        }),
    );
    let client = Arc::new(client);
    let reported = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&reported);
    let watch = client.watch_pending_approvals(
        Some(Duration::from_millis(10)),
        move |approval| sink.lock().unwrap().push(approval.id),
        None,
    );
    // The first poll runs at once, not after one interval.
    std::thread::sleep(Duration::from_millis(150));
    watch.stop();
    let after_stop = *polls.lock().unwrap();
    assert!(after_stop >= 3, "it kept polling: {after_stop}");
    assert_eq!(
        *reported.lock().unwrap(),
        vec!["P1".to_string()],
        "reported once"
    );
    std::thread::sleep(Duration::from_millis(60));
    assert!(
        *polls.lock().unwrap() <= after_stop + 1,
        "stopping ends the polls"
    );
}

#[test]
fn a_failing_poll_goes_to_on_error_and_the_watch_carries_on() {
    let (client, _) = client(
        IDENTITY,
        PRIVATE_KEY,
        Box::new(|_| Response {
            status: 500,
            body: "down".to_string(),
        }),
    );
    let client = Arc::new(client);
    let errors = Arc::new(Mutex::new(0usize));
    let sink = Arc::clone(&errors);
    let watch = client.watch_pending_approvals(
        Some(Duration::from_millis(5)),
        |_| {},
        Some(Box::new(move |_| *sink.lock().unwrap() += 1)),
    );
    std::thread::sleep(Duration::from_millis(100));
    drop(watch);
    assert!(
        *errors.lock().unwrap() >= 2,
        "every failed poll is reported and the next still runs"
    );
}

#[test]
fn the_first_poll_is_immediate_even_with_a_long_interval() {
    let polled = Arc::new(Mutex::new(false));
    let flag = Arc::clone(&polled);
    let (client, _) = client(
        IDENTITY,
        PRIVATE_KEY,
        Box::new(move |_| {
            *flag.lock().unwrap() = true;
            ok("{}")
        }),
    );
    let watch =
        Arc::new(client).watch_pending_approvals(Some(Duration::from_secs(3600)), |_| {}, None);
    std::thread::sleep(Duration::from_millis(100));
    assert!(*polled.lock().unwrap());
    watch.stop();
}

// -- addKey refusals -----------------------------------------------------------

fn refuse(options: AddKeyOptions, keys_reply: &'static str) -> (VarnirError, Vec<String>) {
    let (client, seen) = client(IDENTITY, PRIVATE_KEY, Box::new(move |_| ok(keys_reply)));
    let error = client.add_key_with(&options).expect_err("must refuse");
    (error, paths(&seen))
}

#[test]
fn add_key_refuses_its_misuses_before_signing() {
    let mut offledger = AddKeyOptions::new(OTHER_KEY, AddKeyRole::Offledger);
    offledger.approval_threshold = Some(ApprovalThreshold::All("0".into()));
    let mut proposer = AddKeyOptions::new(OTHER_KEY, AddKeyRole::Proposer);
    proposer.approval_threshold = Some(ApprovalThreshold::All("0".into()));
    let mut no_window = AddKeyOptions::new(OTHER_KEY, AddKeyRole::Proposer);
    no_window.policy = Some(SpendPolicy {
        rules: vec![(
            "TRX-NILE:#native".into(),
            AssetRule {
                period_cap: Some("5".into()),
                ..AssetRule::default()
            },
        )],
        ..SpendPolicy::default()
    });
    let mut wrong_type = AddKeyOptions::new(OTHER_KEY, AddKeyRole::Proposer);
    wrong_type.key_type = Some("ml-dsa-65".into());
    let mut zoneless = AddKeyOptions::new(OTHER_KEY, AddKeyRole::Proposer);
    zoneless.expire = Some("2030-01-01T00:00:00".into());
    let mut past = AddKeyOptions::new(OTHER_KEY, AddKeyRole::Proposer);
    past.expire = Some("2020-01-01T00:00:00Z".into());
    for (options, needle) in [
        (offledger, "not an offledger key"),
        (proposer, "not a proposer"),
        (no_window, "periodCap without windowMs"),
        (wrong_type, "does not match the key's actual type"),
        (zoneless, "explicit zone"),
        (past, "already in the past"),
    ] {
        let (error, sent) = refuse(options, "{}");
        assert_eq!(error.code, ErrorCode::Validation);
        assert!(error.message.contains(needle), "{}", error.message);
        assert!(sent.is_empty(), "nothing may be sent: {sent:?}");
    }
}

#[test]
fn add_key_refuses_an_expiry_on_the_owner_key() {
    let owner = generate_key(Some(SECP256K1)).unwrap();
    let identity = compute_identity(&owner.public_key).unwrap();
    let (client, seen) = client(&identity, &owner.private_key, Box::new(|_| ok(COMMITTED)));
    let mut options = AddKeyOptions::new(owner.public_key.clone(), AddKeyRole::Proposer);
    options.expire = Some("2099-01-01T00:00:00Z".into());
    let error = client.add_key_with(&options).unwrap_err();
    assert!(
        error.message.contains("own stake-100 owner key"),
        "{}",
        error.message
    );
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn add_key_refuses_the_owner_key_in_every_role() {
    // Adding an attached key replaces it, so this would leave the identity
    // with no owner. The key the identity was computed from is the owner's,
    // and so is the key that signs the change (OWN_WIRE_KEY).
    let founded = compute_identity(OTHER_KEY).unwrap();
    let shouted = OWN_WIRE_KEY[2..].to_uppercase();
    for (identity, key) in [
        (IDENTITY, OWN_WIRE_KEY),
        (IDENTITY, shouted.as_str()),
        (founded.as_str(), OTHER_KEY),
    ] {
        let (client, seen) = client(identity, PRIVATE_KEY, Box::new(|_| ok(COMMITTED)));
        let mut errors = vec![client.add_key(key, SECP256K1).expect_err("must refuse")];
        for role in [
            AddKeyRole::Proposer,
            AddKeyRole::Dual,
            AddKeyRole::Verifier,
            AddKeyRole::Readonly,
            AddKeyRole::Offledger,
        ] {
            let options = AddKeyOptions::new(key, role);
            errors.push(client.add_key_with(&options).expect_err("must refuse"));
        }
        for error in errors {
            assert_eq!(error.code, ErrorCode::Validation);
            assert!(
                error.message.contains("own stake-100 owner key"),
                "{}",
                error.message
            );
        }
        assert!(seen.lock().unwrap().is_empty(), "nothing may be sent");
    }
}

#[test]
fn add_key_refuses_an_expiry_that_would_leave_every_key_expiring() {
    // The only authority without an expiry is the key being given one.
    let (client, seen) = client(
        IDENTITY,
        PRIVATE_KEY,
        Box::new(|request: &Request| {
            if request.path.ends_with("%3Astream") {
                ok(&format!(
                    r#"{{"authorities":[{{"public":"{OWN_WIRE_KEY}","type":"secp256k1","stake":100,"expire":"2098-01-01T00:00:00Z"}},{{"public":"{OTHER_KEY}","type":"secp256k1","stake":1}}]}}"#
                ))
            } else {
                ok(r#"{"restrictions":{}}"#)
            }
        }),
    );
    let mut options = AddKeyOptions::new(OTHER_KEY, AddKeyRole::Proposer);
    options.expire = Some("2099-01-01T00:00:00Z".into());
    let error = client.add_key_with(&options).unwrap_err();
    assert!(
        error.message.contains("lock the identity out"),
        "{}",
        error.message
    );
    assert!(
        paths(&seen).iter().all(|p| p.starts_with("GET")),
        "only the authority reads went out"
    );
}

#[test]
fn an_accepted_expiry_rides_on_add_after_the_type() {
    let (client, seen) = client(
        IDENTITY,
        PRIVATE_KEY,
        Box::new(|request: &Request| {
            if request.path.ends_with("%3Astream") {
                ok(&format!(
                    r#"{{"authorities":[{{"public":"{OWN_WIRE_KEY}","type":"secp256k1","stake":100}}]}}"#
                ))
            } else if request.verb.as_str() == "GET" {
                ok(r#"{"restrictions":{}}"#)
            } else {
                ok(COMMITTED)
            }
        }),
    );
    let mut options = AddKeyOptions::new(OTHER_KEY, AddKeyRole::Proposer);
    options.expire = Some("2099-01-01T00:00:00Z".into());
    client.add_key_with(&options).expect("add_key_with");
    let body = seen.lock().unwrap().last().unwrap().body.clone().unwrap();
    assert!(
        body.contains(&format!(
            r#""add":{{"public":"{OTHER_KEY}","type":"secp256k1","expire":"2099-01-01T00:00:00Z"}}"#
        )),
        "{body}"
    );
}

// -- API keys ----------------------------------------------------------------

#[test]
fn use_api_key_refuses_half_a_key_pair() {
    let (mut client, _) = client(IDENTITY, PRIVATE_KEY, Box::new(|_| ok("{}")));
    let error = client
        .use_api_key(KeyPair {
            private_key: String::new(),
            public_key: OTHER_KEY.into(),
        })
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Validation);
}

// -- the memory of holds, and the owner-key gate -----------------------------

const HOLD_DOC: &str = r#"{"to":"9a1d4c0f7b23e8d6a5c4b3920e1f8d7c6b5a49382716f0e9d8c7b6a5948372f1","hold":{"id":"HOLDL2","kind":"l2","state":"held","until":"2099-01-01T00:00:00.000Z"}}"#;

#[test]
fn a_send_that_reported_a_hold_is_remembered_until_it_is_cancelled() {
    let cancelled = Arc::new(Mutex::new(false));
    let flag = Arc::clone(&cancelled);
    let (client, _) = client(
        IDENTITY,
        PRIVATE_KEY,
        Box::new(
            move |request: &Request| match (request.verb.as_str(), request.path.as_str()) {
                ("GET", "/console/stream/HOLDL2") => ok(&HOLD_DOC.replace(
                    "\"held\"",
                    if *flag.lock().unwrap() {
                        "\"cancelled\""
                    } else {
                        "\"held\""
                    },
                )),
                ("GET", "/book/orders") | ("GET", "/orders") => ok("[]"),
                // No receipt yet: the route's plain-text "no".
                ("GET", path) if path.starts_with("/receipt/") => ok("Invalid UMID"),
                ("POST", "/")
                    if request
                        .body
                        .as_deref()
                        .is_some_and(|b| b.contains("holdcancel")) =>
                {
                    *flag.lock().unwrap() = true;
                    ok(COMMITTED)
                }
                ("POST", "/") => ok(
                    r#"{"$summary":{"commit":1},"$streams":{"new":[{"id":"HOLDL2"}]},"$umid":"UMIDHELD"}"#,
                ),
                _ => ok("{}"),
            },
        ),
    );
    let sent = client
        .transfer_on_ledger("niles", OTHER, "1", None, None, None, None, false)
        .unwrap();
    assert_eq!(sent.hold.as_ref().map(|h| h.id.as_str()), Some("HOLDL2"));
    let quick = WaitOptions {
        timeout: Duration::from_millis(50),
        interval: Duration::ZERO,
    };
    // Only the umid is passed: the client remembers the hold.
    let error = client
        .wait_for_transfer("UMIDHELD", None, quick)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::WithdrawalHeld);
    assert_eq!(
        error.hold.as_deref().and_then(|h| h.id.as_deref()),
        Some("HOLDL2")
    );
    client.cancel_held_transfer("HOLDL2").unwrap();
    // Forgotten: the umid alone is now just polled (and times out here).
    let error = client
        .wait_for_transfer("UMIDHELD", None, quick)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::OutcomeUnknown);
    assert_eq!(error.committed_umid.as_deref(), Some("UMIDHELD"));
}

/// The `$o` of the holdcancel a cancel of `doc`'s hold sends.
fn cancel_outputs(doc: &'static str) -> Value {
    let (client, seen) = client(
        IDENTITY,
        PRIVATE_KEY,
        Box::new(move |request: &Request| match request.verb.as_str() {
            "GET" if request.path == "/console/stream/HOLDL2" => ok(doc),
            _ => ok(COMMITTED),
        }),
    );
    client.cancel_held_transfer("HOLDL2").unwrap();
    let seen = seen.lock().unwrap();
    let body = seen
        .iter()
        .find_map(|r| r.body.as_deref().filter(|b| b.contains("holdcancel")))
        .expect("a holdcancel was sent");
    let tx: Value = serde_json::from_str(body).unwrap();
    tx["$tx"]["$o"].clone()
}

#[test]
fn cancelling_a_held_invoice_payment_names_the_invoice_wallet() {
    // A held payinvoice records `invoice: {id, wallet, key, tenantId}` on its
    // l2.hold stream; the contract refuses the cancel unless it names that
    // wallet as `$o.wallet`. A plain ledger hold sends `$o.hold` alone.
    const INVOICE_HOLD_DOC: &str = r#"{"to":"9a1d4c0f7b23e8d6a5c4b3920e1f8d7c6b5a49382716f0e9d8c7b6a5948372f1","invoice":{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","wallet":"9999999999999999999999999999999999999999999999999999999999999999","key":"niles:#native:5","tenantId":null},"hold":{"id":"HOLDL2","kind":"l2","state":"held","until":"2099-01-01T00:00:00.000Z"}}"#;
    assert_eq!(
        cancel_outputs(INVOICE_HOLD_DOC),
        json!({"hold": {"$stream": "HOLDL2"}, "wallet": {"$stream": "9".repeat(64)}})
    );
    assert_eq!(cancel_outputs(HOLD_DOC), json!({"hold": {"$stream": "HOLDL2"}}));
}

#[test]
fn speeding_up_a_held_invoice_payment_is_refused_before_anything_is_sent() {
    // A held payinvoice's release needs the invoice's streams as outputs, which
    // speed_up_transfer does not name: it refuses before anything is signed.
    const INVOICE_HOLD_DOC: &str = r#"{"to":"9a1d4c0f7b23e8d6a5c4b3920e1f8d7c6b5a49382716f0e9d8c7b6a5948372f1","invoice":{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","wallet":"9999999999999999999999999999999999999999999999999999999999999999","key":"niles:#native:5","tenantId":null},"hold":{"id":"HOLDL2","kind":"l2","state":"held","until":"2099-01-01T00:00:00.000Z"}}"#;
    let owner = generate_key(Some(SECP256K1)).unwrap();
    let identity = compute_identity(&owner.public_key).unwrap();
    let (client, seen) = client(
        &identity,
        &owner.private_key,
        Box::new(|request: &Request| match request.verb.as_str() {
            "GET" if request.path == "/console/stream/HOLDL2" => ok(INVOICE_HOLD_DOC),
            _ => ok(COMMITTED),
        }),
    );
    let error = client
        .speed_up_transfer("HOLDL2", "ABCDEFGHJKMNPQRS")
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Validation, "{error:?}");
    let seen = seen.lock().unwrap();
    assert!(
        seen.iter().all(|r| r.verb.as_str() == "GET"),
        "nothing may be submitted"
    );
}

#[test]
fn an_owner_key_that_hashes_to_its_identity_needs_no_authority_read() {
    let owner = generate_key(Some(SECP256K1)).unwrap();
    let identity = compute_identity(&owner.public_key).unwrap();
    let (client, seen) = client(
        &identity,
        &owner.private_key,
        Box::new(|request: &Request| {
            if request.verb.as_str() == "GET" {
                ok("{}")
            } else {
                ok(COMMITTED)
            }
        }),
    );
    let change = client
        .set_withdrawal_hold(false)
        .expect("set_withdrawal_hold(false)");
    let sent = paths(&seen);
    assert!(
        !sent.iter().any(|p| p.contains("%3Astream")),
        "no authority read: {sent:?}"
    );
    // No answer named the time and the read-back has none: submit + 24 h.
    assert!(change.effective_at.ends_with('Z'));
}

#[test]
fn turning_the_protection_on_takes_effect_now() {
    let (client, _) = client(IDENTITY, PRIVATE_KEY, Box::new(|_| ok(COMMITTED)));
    let change = client.set_withdrawal_hold(true).unwrap();
    assert!(
        change.effective_at.starts_with("20") && change.effective_at.ends_with('Z'),
        "{}",
        change.effective_at
    );
}

#[test]
fn learn_known_addresses_validates_every_id_first() {
    let (client, seen) = client(IDENTITY, PRIVATE_KEY, Box::new(|_| ok("{}")));
    assert_eq!(
        client.learn_known_addresses(&[], &[]).unwrap_err().code,
        ErrorCode::Validation
    );
    assert_eq!(
        client
            .learn_known_addresses(&["xyz"], &[])
            .unwrap_err()
            .code,
        ErrorCode::Validation
    );
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn leave_tenant_refuses_its_own_identity_as_the_tenant() {
    let (client, seen) = client(IDENTITY, PRIVATE_KEY, Box::new(|_| ok(COMMITTED)));
    assert_eq!(
        client.leave_tenant(Some(IDENTITY)).unwrap_err().code,
        ErrorCode::Validation
    );
    assert!(seen.lock().unwrap().is_empty());
}

