//! The shared pure helpers, pinned to `core.json`'s sections generated from
//! the TypeScript reference: signed messages, lookalikes, payout status,
//! plan-limit refusals, Advanced availability, the markets access text, a
//! membership record's tenant, whether an order needs approval, the
//! recovery ids and the withdrawal-hold parsers.

use serde_json::Value;
use varnir_sdk::holds::{
    hold_from_responses, hold_key_network, hold_kind_of_doc, is_plausible_hold_code,
    ledger_hold_key, normalise_hold_code, parse_transfer_hold, read_withdrawal_hold_setting,
    withdrawal_hold_key, HoldKind, HOLD_DISABLE_DELAY_MS, HOLD_MAX_ATTEMPTS, HOLD_MS,
};
use varnir_sdk::json::parse_ordered;
use varnir_sdk::{
    advanced_offered_on, find_lookalike, markets_access_message, membership_master_of,
    order_needs_approval, parse_plan_limit, payout_status_with_refund, recovery_ids, sign_message,
    signed_message_problem, signed_message_text, verify_message, Leg, MAX_SIGNED_MESSAGE_BYTES,
    SIGNED_MESSAGE_PREFIX,
};

fn core() -> Value {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/core.json"
    ))
    .expect("core.json missing - run ./copy-vectors.sh");
    serde_json::from_str(&raw).expect("core.json")
}

fn cases<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
    let list = v[key]
        .as_array()
        .unwrap_or_else(|| panic!("core.json has no {key}"));
    assert!(!list.is_empty(), "{key} is empty");
    list
}

fn opt_str(v: &Value) -> Option<&str> {
    v.as_str()
}

#[test]
fn signed_messages_match_the_reference() {
    let v = core();
    let s = &v["signedMessages"];
    assert_eq!(s["prefix"].as_str(), Some(SIGNED_MESSAGE_PREFIX));
    assert_eq!(
        s["maxBytes"].as_u64(),
        Some(MAX_SIGNED_MESSAGE_BYTES as u64)
    );
    let key = s["privateKey"].as_str().unwrap();
    let public = s["publicKey"].as_str().unwrap();
    for case in cases(s, "sign") {
        let message = case["message"].as_str().unwrap();
        assert_eq!(signed_message_text(message), case["text"].as_str().unwrap());
        // secp256k1 signing is deterministic, so the bytes are compared.
        assert_eq!(
            sign_message(message, key).unwrap(),
            case["signature"].as_str().unwrap(),
            "{message:?}"
        );
        assert!(verify_message(
            message,
            case["signature"].as_str().unwrap(),
            public
        ));
    }
    for case in cases(s, "refuse") {
        let message = case["message"].as_str().unwrap();
        let problem = case["problem"].as_str().unwrap();
        assert_eq!(signed_message_problem(message).as_deref(), Some(problem));
        let error = sign_message(message, key).unwrap_err();
        assert_eq!(error.message, problem);
    }
    for case in cases(s, "verify") {
        let got = verify_message(
            case["message"].as_str().unwrap(),
            case["signature"].as_str().unwrap(),
            case["publicKey"].as_str().unwrap(),
        );
        assert_eq!(got, case["expected"].as_bool().unwrap(), "{case}");
    }
}

#[test]
fn a_post_quantum_signed_message_verifies() {
    // No vector: ML-DSA-65 is hedged, so it is checked by sign-then-verify.
    let key = varnir_sdk::generate_key(Some(varnir_sdk::ML_DSA_65)).unwrap();
    let signature = sign_message("I control this wallet.", &key.private_key).unwrap();
    assert!(verify_message(
        "I control this wallet.",
        &signature,
        &key.public_key
    ));
    assert!(!verify_message(
        "I control this wallet!",
        &signature,
        &key.public_key
    ));
}

#[test]
fn lookalikes_match_the_reference() {
    for case in cases(&core(), "findLookalike") {
        let trusted: Vec<&str> = case["trusted"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap())
            .collect();
        let got = find_lookalike(
            case["network"].as_str().unwrap(),
            case["candidate"].as_str().unwrap(),
            &trusted,
        );
        assert_eq!(
            serde_json::to_value(got).unwrap(),
            case["expected"],
            "{}",
            case["name"]
        );
    }
}

#[test]
fn payout_status_matches_the_reference() {
    for case in cases(&core(), "payoutStatus") {
        let i = &case["input"];
        let got = payout_status_with_refund(
            i["status"].as_str().unwrap(),
            opt_str(&i["outcome"]),
            opt_str(&i["kind"]),
            opt_str(&i["hold"]),
            opt_str(&i["refundAt"]),
        );
        assert_eq!(serde_json::to_value(got).unwrap(), case["expected"], "{i}");
    }
}

#[test]
fn plan_limit_refusals_match_the_reference() {
    for case in cases(&core(), "parsePlanLimit") {
        let got = parse_plan_limit(&case["body"]);
        assert_eq!(
            serde_json::to_value(got).unwrap(),
            case["expected"],
            "{}",
            case["body"]
        );
    }
}

#[test]
fn advanced_availability_matches_the_reference() {
    for case in cases(&core(), "advancedOfferedOn") {
        let got = advanced_offered_on(
            case["network"].as_str().unwrap(),
            case["environment"].as_str().unwrap(),
        );
        assert_eq!(got, case["expected"].as_bool().unwrap(), "{case}");
    }
}

#[test]
fn markets_access_text_matches_the_reference() {
    for case in cases(&core(), "marketsAccessMessage") {
        let f = &case["fields"];
        let got = markets_access_message(
            f["operator"].as_str().unwrap(),
            f["tenant"].as_str().unwrap(),
            f["identity"].as_str().unwrap(),
            f["nonce"].as_str().unwrap(),
            f["at"].as_i64().unwrap(),
            case["action"] == "leave",
        );
        assert_eq!(got, case["expected"].as_str().unwrap());
    }
}

#[test]
fn membership_master_matches_the_reference() {
    for case in cases(&core(), "membershipMasterOf") {
        assert_eq!(
            membership_master_of(&case["tm"]).as_deref(),
            case["expected"].as_str(),
            "{}",
            case["tm"]
        );
    }
}

#[test]
fn order_approval_rule_matches_the_reference() {
    for case in cases(&core(), "orderNeedsApproval") {
        let give = Leg {
            network: case["give"]["network"].as_str().unwrap().to_string(),
            token: case["give"]["token"].as_str().unwrap().to_string(),
            amount: case["give"]["amount"].as_str().unwrap().to_string(),
        };
        let key = &case["key"];
        let policy = key.get("policy").filter(|p| !p.is_null());
        let got = order_needs_approval(
            &case["state"],
            key["stake"].as_i64().unwrap(),
            policy,
            &give,
        );
        assert_eq!(got, case["expected"].as_bool().unwrap(), "{}", case["name"]);
    }
}

#[test]
fn recovery_ids_match_the_reference() {
    for case in cases(&core(), "recoveryIds") {
        let (record, identity) = recovery_ids(case["publicKey"].as_str().unwrap()).unwrap();
        assert_eq!(record, case["recordId"].as_str().unwrap());
        assert_eq!(identity, case["newIdentity"].as_str().unwrap());
    }
}

/// The vectors' clock, `withdrawalHold.now`.
const NOW: i64 = 1_794_441_600_000;

fn kind_of(v: &Value) -> Option<HoldKind> {
    match v.as_str() {
        Some("l1") => Some(HoldKind::L1),
        Some("l2") => Some(HoldKind::L2),
        _ => None,
    }
}

#[test]
fn withdrawal_hold_helpers_match_the_reference() {
    let v = core();
    let w = &v["withdrawalHold"];
    assert_eq!(
        w["now"], "2026-11-12T00:00:00.000Z",
        "NOW above must be this instant"
    );
    assert_eq!(w["constants"]["holdMs"].as_i64(), Some(HOLD_MS));
    assert_eq!(
        w["constants"]["disableDelayMs"].as_i64(),
        Some(HOLD_DISABLE_DELAY_MS)
    );
    assert_eq!(
        w["constants"]["maxAttempts"].as_u64(),
        Some(u64::from(HOLD_MAX_ATTEMPTS))
    );
    for case in cases(w, "withdrawalHoldKey") {
        let got = withdrawal_hold_key(
            case["network"].as_str().unwrap(),
            case["address"].as_str().unwrap(),
        );
        assert_eq!(got, case["expected"].as_str().unwrap());
    }
    for case in cases(w, "ledgerHoldKey") {
        assert_eq!(
            ledger_hold_key(case["identity"].as_str().unwrap()),
            case["expected"].as_str().unwrap()
        );
    }
    for case in cases(w, "holdKeyNetwork") {
        assert_eq!(
            hold_key_network(case["network"].as_str().unwrap()),
            case["expected"].as_str().unwrap()
        );
    }
    for case in cases(w, "code") {
        let code = case["code"].as_str().unwrap();
        assert_eq!(
            normalise_hold_code(code),
            case["normalised"].as_str().unwrap()
        );
        assert_eq!(
            is_plausible_hold_code(code),
            case["plausible"].as_bool().unwrap(),
            "{code:?}"
        );
    }
    for case in cases(w, "holdKindOfDoc") {
        assert_eq!(
            serde_json::to_value(hold_kind_of_doc(&case["doc"])).unwrap(),
            case["expected"]
        );
    }
    for case in cases(w, "parseTransferHold") {
        let fb = &case["fallback"];
        let got = parse_transfer_hold(&case["raw"], fb["id"].as_str(), kind_of(&fb["kind"]), NOW);
        assert_eq!(
            serde_json::to_value(got).unwrap(),
            case["expected"],
            "{}",
            case["name"]
        );
    }
    for case in cases(w, "holdFromResponses") {
        let got = hold_from_responses(&case["responses"], kind_of(&case["kind"]).unwrap(), NOW);
        assert_eq!(
            serde_json::to_value(got).unwrap(),
            case["expected"],
            "{}",
            case["name"]
        );
    }
    // The setting reader keeps the stream's key order, so its cases are read
    // with the order-preserving parser, straight from the file's text.
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/core.json"
    ))
    .unwrap();
    let ordered = parse_ordered(&raw).unwrap();
    let field = |value: &activeledger::canonical::Value, key: &str| match value {
        activeledger::canonical::Value::Object(o) => o.get(key).cloned().unwrap(),
        _ => panic!("not an object"),
    };
    let activeledger::canonical::Value::Array(settings) = field(
        &field(&ordered, "withdrawalHold"),
        "readWithdrawalHoldSetting",
    ) else {
        panic!("readWithdrawalHoldSetting is not a list")
    };
    for (case, expected) in settings.iter().zip(cases(w, "readWithdrawalHoldSetting")) {
        let got = read_withdrawal_hold_setting(&field(case, "stream"), NOW);
        assert_eq!(
            serde_json::to_value(got).unwrap(),
            expected["expected"],
            "{}",
            expected["name"]
        );
    }
}
