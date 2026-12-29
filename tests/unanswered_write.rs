//! `retryable` when nobody answers. A read is safe to call again. A submitted
//! write is not: a node may have committed it and lost the reply, and calling
//! again signs a NEW transaction, which can pay twice. The code stays
//! `NODE_UNREACHABLE` either way. The calls whose repeat the SDK makes safe
//! itself (`onboard`, `leave_tenant`, `create_invoice` with a retry token)
//! stay retryable.

use std::sync::{Arc, Mutex};

use varnir_sdk::{
    Client, ClientOptions, ErrorCode, NewScannerInvoice, OrderLeg, PlacedOrder, Request, Response, Transport,
    VarnirError, Verb,
};

/// Answers every read with an empty document and loses every POST.
struct LostPosts;

impl Transport for LostPosts {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        if request.verb == Verb::Get {
            return Ok(Response { status: 200, body: "{}".to_string() });
        }
        Err(VarnirError::unreachable("no node answered (simulated)"))
    }
}

fn options() -> ClientOptions {
    let contract = Some("0a1bfa700f4d0798442c985c6b677a2819e3c67250fda438bca377c4fb7dff29".to_string());
    let mut options = ClientOptions::new(
        "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256",
        "0xe01fea8a48e2854fdd0255c12b1d704967d9401f11c3f4980006ced8977574dc",
    );
    options.swap_contract = contract.clone();
    options.onboard_contract = contract.clone();
    options.tenants_contract = contract;
    options.api_base_url = Some("http://api.test".to_string());
    options.transport = Some(Box::new(LostPosts));
    options
}

fn retryable(name: &str, error: VarnirError) -> (String, bool) {
    assert_eq!(error.code, ErrorCode::NodeUnreachable, "{name}: {error}");
    (name.to_string(), error.retryable)
}

#[test]
fn a_write_nobody_answered_is_not_retryable() {
    let client = Client::new(options()).expect("client");
    let other = "e".repeat(64);
    let order = client
        .create_order(&OrderLeg::native("sep", "1"), &OrderLeg::native("niles", "1"), 9_999_999_999_999, None)
        .expect("order");
    let mut resting = order.clone();
    resting.order.maker = other.clone();
    let invoice = NewScannerInvoice {
        wallet_ids: vec![other.clone()],
        name: "x".to_string(),
        amount: "1".to_string(),
        ..Default::default()
    };
    let answers = [
        retryable("cancel_order", client.cancel_order(&other).unwrap_err()),
        retryable("post_order", client.post_order(&order).unwrap_err()),
        retryable("fill_order", client.fill_order(&resting, None, None).unwrap_err()),
        retryable("create_scanner_invoice", client.create_scanner_invoice(&invoice).unwrap_err()),
    ];
    assert!(answers.iter().all(|(_, retryable)| !retryable), "{answers:?}");
}

#[test]
fn a_call_the_sdk_makes_safe_to_repeat_stays_retryable() {
    let client = Client::new(options()).expect("client");
    assert_eq!(retryable("leave_tenant", client.leave_tenant(None).unwrap_err()).1, true);
    assert_eq!(retryable("onboard", Client::onboard(options()).err().expect("an error")).1, true);
}

/// The first gateway refuses the order; the second loses it.
struct RefusedThenLost(&'static str);

impl Transport for RefusedThenLost {
    fn send(&self, _: &Request) -> Result<Response, VarnirError> {
        Ok(Response { status: 200, body: "{}".to_string() })
    }

    fn send_all(&self, _: &Request) -> Vec<Result<Response, VarnirError>> {
        vec![
            Ok(Response { status: 200, body: self.0.to_string() }),
            Err(VarnirError::unreachable("no answer (simulated)")),
        ]
    }
}

/// The gateway that did not answer may have booked the order, so the other
/// one's refusal does not settle it.
#[test]
fn post_order_refused_by_one_gateway_and_lost_by_another_is_unknown() {
    for refusal in [
        r#"{"status":"fail","error":"Malformed order"}"#,
        r#"{"status":"fail","code":"plan_limit","limit":"openOrders","planId":"free","count":5,"cap":5}"#,
        r#"{"status":"fail","code":"APPROVAL_REQUIRED","error":"Order needs approval"}"#,
        "<html>maintenance</html>",
        "{}",
    ] {
        let mut options = options();
        options.transport = Some(Box::new(RefusedThenLost(refusal)));
        let client = Client::new(options).expect("client");
        let order = client
            .create_order(&OrderLeg::native("sep", "1"), &OrderLeg::native("niles", "1"), 9_999_999_999_999, None)
            .expect("order");
        let error = client.post_order(&order).unwrap_err();
        assert!(error.message.contains("may be resting"), "{refusal}: {error}");
        assert_eq!(refusal.contains("plan_limit"), error.message.contains("openOrders"), "{refusal}: {error}");
        assert!(!retryable(refusal, error).1, "{refusal}");
    }
}

/// One gateway asks for approval, the other loses the post, and the ledger
/// gives `ledger` to the proposal.
struct GatedThenLost {
    ledger: &'static str,
    proposed: Arc<Mutex<Vec<String>>>,
}

impl Transport for GatedThenLost {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        let body = if request.verb == Verb::Get {
            "{}"
        } else {
            self.proposed.lock().unwrap().push(request.body.clone().unwrap_or_default());
            self.ledger
        };
        Ok(Response { status: 200, body: body.to_string() })
    }

    fn send_all(&self, _: &Request) -> Vec<Result<Response, VarnirError>> {
        vec![
            Ok(Response {
                status: 200,
                body: r#"{"status":"fail","code":"APPROVAL_REQUIRED","error":"Order needs approval"}"#.to_string(),
            }),
            Err(VarnirError::unreachable("no answer (simulated)")),
        ]
    }
}

/// The proposal names the same order; a refused one leaves the outcome unknown.
#[test]
fn place_order_gated_by_one_gateway_and_lost_by_another_proposes_that_order() {
    let place = |ledger| {
        let proposed = Arc::new(Mutex::new(Vec::new()));
        let mut options = options();
        options.transport = Some(Box::new(GatedThenLost { ledger, proposed: proposed.clone() }));
        let client = Client::new(options).expect("client");
        let placed =
            client.place_order(&OrderLeg::native("sep", "1"), &OrderLeg::native("niles", "1"), 9_999_999_999_999, None);
        let bodies = proposed.lock().unwrap().clone();
        (placed, bodies)
    };
    let (placed, bodies) = place(r#"{"$umid":"U","$summary":{"commit":1},"$responses":[{"proposal":"PROP1"}]}"#);
    let Ok(PlacedOrder::AwaitingApproval(awaiting)) = placed else { panic!("expected a proposal, got {placed:?}") };
    assert_eq!(awaiting.proposal, "PROP1");
    assert_eq!(bodies.len(), 1);
    assert!(bodies[0].contains("proposeOrder") && bodies[0].contains(&awaiting.signed.sig), "{}", bodies[0]);

    let (refused, _) = place(r#"{"$umid":"U","$summary":{"commit":0,"errors":["Order already filled or cancelled"]}}"#);
    let error = refused.unwrap_err();
    assert_eq!(error.code, ErrorCode::NodeUnreachable, "{error}");
    assert!(error.message.contains("may be resting"), "{error}");
}
