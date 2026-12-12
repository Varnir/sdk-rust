//! `verify_webhook_signature` / `verify_webhook_request` - the receiver's half
//! of the X-Varnir-Signature scheme (the scanner's 
//! webhook-security.ts). Ported from the TypeScript reference's
//! the TypeScript SDK's `test/webhook-verify.test.ts`, same inputs.
//!
//! The expected signatures are NOT produced by the code under test (RustCrypto
//! `hmac`). They were computed once with Python's `hmac` module and the
//! offset-0 one cross-checked with `openssl dgst -sha256 -hmac`, then pasted
//! here:
//!
//! ```text
//! python3 -c 'import hmac,hashlib; print(hmac.new(SECRET, b"<ts>." + BODY, hashlib.sha256).hexdigest())'
//! ```
//!
//! The offset-0 vector is the same input as the reference test's, which also
//! pins it against the scanner's real sender, so this is transitively checked
//! against the sender too.

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use varnir_sdk::{
    verify_webhook_request, verify_webhook_signature, WEBHOOK_SIGNATURE_HEADER,
    WEBHOOK_TIMESTAMP_HEADER, WEBHOOK_TOLERANCE_SECONDS,
};

const SECRET: &str = "whsec_3f9a1c2e7b4d6a8f0e1d2c3b4a5f6e7d";
const NOW_SECONDS: u64 = 1_767_225_600; // 2026-01-01T00:00:00Z
const TIMESTAMP: &str = "1767225600";
// Non-ASCII on purpose: the message is BYTES, and a UTF-8 slip shows up here.
const BODY: &str = r#"{"event":"invoice.paid","invoiceId":"inv_42","amount":"1.5","memo":"café ☕"}"#;

/// HMAC-SHA256(SECRET, "<NOW_SECONDS + offset>." + BODY), by Python's hmac.
fn vector(offset: i64) -> &'static str {
    match offset {
        0 => "f829d9ba9182c3277dcab44d9f2fefe9ce3e6d56e7fa8e3b61b355d289e3c065",
        -300 => "942346097358a77ce11f958d7bbefac4b2f64507e676c5d7f3563ceb83988f9a",
        300 => "5513fa0b680bb4dda05c26335e1cdfd64462cff9567cd47c4667ff93764f2d66",
        -301 => "030072f64df07c8fe4454744c06ca7efcf503c8a865943e95850c031997dbafa",
        301 => "0a9b25c5576886a300b559c112d839acb9a5ff889e87f0fd50a2c03024a4a13f",
        -600 => "0975d5da5fbf197cd29b00a892c22a065d5861ef535b7799801d6afbf94d0d2e",
        -10 => "701c90bc3643cef94b5f29e7b872b8598bf6b96a9b9d891846260f2c0acdba96",
        _ => panic!("no vector for offset {offset}"),
    }
}

/// HMAC-SHA256(SECRET, "1767225600." + [0x7b, 0xff, 0xfe, 0x00, 0x7d]) - a
/// body that is not valid UTF-8.
const RAW_BYTES_VECTOR: &str = "5f2694c19543b21bc9de52fae563d0bcf8bc1a6bb2202b7544599a7f681aa2ce";

fn good() -> String {
    format!("v1={}", vector(0))
}

fn now() -> Option<SystemTime> {
    Some(UNIX_EPOCH + Duration::from_secs(NOW_SECONDS))
}

fn verify(secret: &str, body: impl AsRef<[u8]>, timestamp: Option<&str>, signature: Option<&str>) -> bool {
    verify_webhook_signature(secret, body, timestamp, signature, None, now())
}

fn verify_good_with(body: impl AsRef<[u8]>) -> bool {
    verify(SECRET, body, Some(TIMESTAMP), Some(&good()))
}

fn at(offset: i64) -> bool {
    let ts = (NOW_SECONDS as i64 + offset).to_string();
    verify(SECRET, BODY, Some(&ts), Some(&format!("v1={}", vector(offset))))
}

#[test]
fn constants_match_the_sender() {
    assert_eq!(WEBHOOK_TIMESTAMP_HEADER, "x-varnir-timestamp");
    assert_eq!(WEBHOOK_SIGNATURE_HEADER, "x-varnir-signature");
    assert_eq!(WEBHOOK_TOLERANCE_SECONDS, 300);
}

#[test]
fn an_independent_vector_verifies() {
    assert!(verify_good_with(BODY));
    let owned: String = BODY.into();
    assert!(verify_good_with(owned));
    let upper = format!("v1={}", vector(0).to_uppercase());
    assert!(verify(SECRET, BODY, Some(TIMESTAMP), Some(&upper)), "uppercase hex from a lenient sender");
    // The prefix itself is exact: `V1=` is not the scheme.
    assert!(!verify(SECRET, BODY, Some(TIMESTAMP), Some(&format!("V1={}", vector(0)))));
}

#[test]
fn tampering_fails() {
    assert!(!verify_good_with(BODY.replace("1.5", "15")), "tampered body");
    assert!(!verify_good_with(format!("{BODY}\n")), "trailing newline - raw bytes, exactly");
    let reserialised = serde_json::to_string_pretty(&serde_json::from_str::<serde_json::Value>(BODY).unwrap()).unwrap();
    assert!(!verify_good_with(reserialised), "re-serialised JSON");
    assert!(!verify(SECRET, BODY, Some("1767225601"), Some(&good())), "tampered timestamp in tolerance");
    let mut flipped = good();
    let last = flipped.pop().unwrap();
    flipped.push(if last == '0' { '1' } else { '0' });
    assert!(!verify(SECRET, BODY, Some(TIMESTAMP), Some(&flipped)), "one hex digit changed");
    assert!(!verify(&format!("{SECRET}x"), BODY, Some(TIMESTAMP), Some(&good())), "wrong secret");
    assert!(!verify("", BODY, Some(TIMESTAMP), Some(&good())), "empty secret");
}

#[test]
fn tolerance_is_300_seconds_either_way_inclusive() {
    assert!(at(-300), "exactly 300 s old");
    assert!(at(300), "exactly 300 s ahead");
    assert!(!at(-301), "301 s old");
    assert!(!at(301), "301 s ahead");
    let day_old = (NOW_SECONDS - 86_400).to_string();
    assert!(!verify(SECRET, BODY, Some(&day_old), Some(&good())), "a day old");
}

#[test]
fn tolerance_can_be_widened_or_narrowed() {
    let ts = (NOW_SECONDS - 600).to_string();
    let sig = format!("v1={}", vector(-600));
    assert!(!verify_webhook_signature(SECRET, BODY, Some(&ts), Some(&sig), None, now()));
    assert!(verify_webhook_signature(SECRET, BODY, Some(&ts), Some(&sig), Some(900), now()));

    let ts = (NOW_SECONDS - 10).to_string();
    let sig = format!("v1={}", vector(-10));
    assert!(at(-10));
    assert!(!verify_webhook_signature(SECRET, BODY, Some(&ts), Some(&sig), Some(5), now()));
}

#[test]
fn the_default_clock_is_the_system_clock() {
    // A 2026-01-01 delivery is stale against today's real clock, but valid
    // against an injected one - so `None` is not some fixed or zero time.
    assert!(!verify_webhook_signature(SECRET, BODY, Some(TIMESTAMP), Some(&good()), None, None));
    let real_now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let wide = real_now - NOW_SECONDS + 60;
    assert!(verify_webhook_signature(SECRET, BODY, Some(TIMESTAMP), Some(&good()), Some(wide), None));
}

#[test]
fn malformed_headers_are_false_not_a_panic() {
    let bare = vector(0);
    assert!(!verify(SECRET, BODY, Some(TIMESTAMP), Some(bare)), "bare hex (the old scheme)");
    assert!(!verify(SECRET, BODY, Some(TIMESTAMP), Some(&format!("v2={bare}"))), "v2= prefix");
    assert!(!verify(SECRET, BODY, Some(TIMESTAMP), None), "missing signature");
    assert!(!verify(SECRET, BODY, None, Some(&good())), "missing timestamp");
    for ts in ["", "abc", "1767225600.5", "-1767225600", "1.7672256e9", " ", "0x69559b00", "+1767225600"] {
        assert!(!verify(SECRET, BODY, Some(ts), Some(&good())), "timestamp {ts:?}");
    }
    assert!(!verify(SECRET, BODY, Some("99999999999999999999"), Some(&good())), "absurd timestamp");
    assert!(!verify(SECRET, BODY, Some(TIMESTAMP), Some(&good()[..20])), "truncated signature");
    assert!(!verify(SECRET, BODY, Some(TIMESTAMP), Some(&format!("{}ab", good()))), "over-long signature");
    assert!(!verify(SECRET, BODY, Some(TIMESTAMP), Some(&format!("v1={}", "zz".repeat(32)))), "non-hex");
    assert!(!verify(SECRET, BODY, Some(TIMESTAMP), Some(&format!("v1={}é", &vector(0)[..62]))), "non-ASCII");
    assert!(!verify(SECRET, BODY, Some(TIMESTAMP), Some("")), "empty signature");
    let before_epoch = UNIX_EPOCH - Duration::from_secs(1);
    assert!(!verify_webhook_signature(SECRET, BODY, Some(TIMESTAMP), Some(&good()), None, Some(before_epoch)));
}

#[test]
fn a_byte_body_is_used_as_is() {
    assert!(verify_good_with(BODY.as_bytes()));
    let owned: Vec<u8> = BODY.into();
    assert!(verify_good_with(owned));
    // Not valid UTF-8: a verifier that decoded the bytes first would rewrite them.
    let sig = format!("v1={RAW_BYTES_VECTOR}");
    assert!(verify(SECRET, [0x7bu8, 0xff, 0xfe, 0x00, 0x7d], Some(TIMESTAMP), Some(&sig)));
    assert!(!verify(SECRET, [0x7bu8, 0xff, 0xfe, 0x01, 0x7d], Some(TIMESTAMP), Some(&sig)), "one flipped byte");
}

#[test]
fn request_headers_are_read_case_insensitively() {
    let good = good();

    let mut map = HeaderMap::new();
    map.insert(HeaderName::from_static("x-varnir-timestamp"), HeaderValue::from_static(TIMESTAMP));
    map.insert(HeaderName::from_static("x-varnir-signature"), HeaderValue::from_str(&good).unwrap());
    map.insert(HeaderName::from_static("host"), HeaderValue::from_static("example.test"));
    assert!(verify_webhook_request(SECRET, BODY, &map, None, now()), "http::HeaderMap");

    let record: HashMap<String, String> = [
        ("X-VARNIR-TIMESTAMP".to_string(), TIMESTAMP.to_string()),
        ("X-Varnir-Signature".to_string(), good.clone()),
    ]
    .into();
    assert!(verify_webhook_request(SECRET, BODY.as_bytes(), &record, None, now()), "mixed-case HashMap");

    let pairs = vec![("x-varnir-timestamp", TIMESTAMP), ("x-varnir-signature", good.as_str())];
    assert!(verify_webhook_request(SECRET, BODY, pairs.clone(), None, now()), "Vec of pairs");
    assert!(!verify_webhook_request(SECRET, BODY, pairs, None, now().map(|t| t + Duration::from_secs(301))), "stale");
}

#[test]
fn a_duplicated_or_missing_header_is_false() {
    let good = good();
    let mut map = HeaderMap::new();
    map.insert("x-varnir-timestamp", HeaderValue::from_static(TIMESTAMP));
    map.append("x-varnir-signature", HeaderValue::from_str(&good).unwrap());
    map.append("x-varnir-signature", HeaderValue::from_str(&good).unwrap());
    assert!(!verify_webhook_request(SECRET, BODY, &map, None, now()), "signature sent twice");

    let only_signature = vec![("x-varnir-signature", good.as_str())];
    assert!(!verify_webhook_request(SECRET, BODY, only_signature, None, now()), "no timestamp header");

    let empty: Vec<(&str, &str)> = Vec::new();
    assert!(!verify_webhook_request(SECRET, BODY, empty, None, now()), "no headers");

    let not_text: Vec<(&str, &[u8])> =
        vec![("x-varnir-timestamp", TIMESTAMP.as_bytes()), ("x-varnir-signature", &[0xff, 0xfe])];
    assert!(!verify_webhook_request(SECRET, BODY, not_text, None, now()), "non-UTF-8 header value");
}
