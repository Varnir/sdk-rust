//! Verifying a Varnir webhook delivery - for the RECEIVER, which holds only
//! the webhook signing secret ([`crate::Client::get_webhook_settings`]), not a
//! client or a key. Nothing here needs a [`crate::Client`].
//!
//! The scheme (the sender is the scanner's webhook-security.ts):
//!
//! ```text
//! X-Varnir-Timestamp: <unix seconds>
//! X-Varnir-Signature: v1=<lowercase hex HMAC-SHA256>
//! ```
//!
//! The HMAC is over the bytes of `"{timestamp}."` followed by the raw body,
//! keyed with the secret's UTF-8 bytes. Signing the timestamp is what stops
//! replay: a captured delivery re-sent later has a stale timestamp, and
//! changing the timestamp breaks the signature. Receivers allow
//! [`WEBHOOK_TOLERANCE_SECONDS`] either side of their own clock.
//!
//! `v1=` versions the scheme. The pre-timestamp scheme sent a bare hex HMAC of
//! the body alone; this verifier refuses it rather than accepting an
//! unstamped (replayable) delivery.
//!
//! The HMAC is RustCrypto's `hmac` over `sha2` - Varnir implements no
//! cryptography of its own here either - and the comparison is its
//! constant-time `verify_slice`.

use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha2::Sha256;

/// The delivery's unix-seconds timestamp header (lowercase; HTTP header names
/// are case-insensitive).
pub const WEBHOOK_TIMESTAMP_HEADER: &str = "x-varnir-timestamp";
/// The delivery's `v1=<hex>` signature header (lowercase; HTTP header names
/// are case-insensitive).
pub const WEBHOOK_SIGNATURE_HEADER: &str = "x-varnir-signature";
/// How far, in seconds, a delivery's timestamp may be from the receiver's
/// clock, either way.
pub const WEBHOOK_TOLERANCE_SECONDS: u64 = 300;

const SIGNATURE_PREFIX: &str = "v1=";

/// Whether a webhook delivery really came from Varnir, recently.
///
/// Verify against the RAW body exactly as received - the bytes, or the text -
/// BEFORE parsing it as JSON; a re-serialised parse will not match. Reject the
/// delivery (do not process it) when this returns `false`.
///
/// - `secret`: the webhook signing secret, exactly as Varnir issued it.
/// - `body`: the raw request body - `&str`, `String`, `&[u8]` or `Vec<u8>`.
///   A byte body is used as-is and never decoded, so a body that is not valid
///   UTF-8 still verifies byte-for-byte.
/// - `timestamp` / `signature`: the `X-Varnir-Timestamp` and
///   `X-Varnir-Signature` header values; `None` means invalid.
/// - `tolerance_seconds`: allowed clock difference either way; `None` is
///   [`WEBHOOK_TOLERANCE_SECONDS`] (300).
/// - `now`: the receiver's current time; `None` is [`SystemTime::now`].
///
/// Returns `false`, never panics, for: an empty secret, a missing timestamp
/// or signature, a signature without the `v1=` prefix, a timestamp that is not
/// a whole number of unix seconds (digits only), a timestamp more than
/// `tolerance_seconds` in the past OR the future (the boundary itself is
/// allowed), and a signature that does not match. Hex in either case is
/// accepted. The comparison is constant-time.
pub fn verify_webhook_signature(
    secret: &str,
    body: impl AsRef<[u8]>,
    timestamp: Option<&str>,
    signature: Option<&str>,
    tolerance_seconds: Option<u64>,
    now: Option<SystemTime>,
) -> bool {
    let (Some(timestamp), Some(signature)) = (timestamp, signature) else {
        return false;
    };
    if secret.is_empty() {
        return false;
    }

    // Unix seconds: digits only - no sign, no fraction, no exponent.
    let stamp = timestamp.trim();
    if stamp.is_empty() || stamp.len() > 15 || !stamp.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(stamp_seconds) = stamp.parse::<u64>() else { return false };
    let Ok(now_seconds) = now.unwrap_or_else(SystemTime::now).duration_since(UNIX_EPOCH) else {
        return false;
    };
    let tolerance = tolerance_seconds.unwrap_or(WEBHOOK_TOLERANCE_SECONDS);
    if now_seconds.as_secs().abs_diff(stamp_seconds) > tolerance {
        return false;
    }

    let Some(presented_hex) = signature.trim().strip_prefix(SIGNATURE_PREFIX) else {
        return false;
    };
    let Some(presented) = decode_hex_32(presented_hex) else { return false };

    // The message is `"{timestamp}."` followed by the body's own bytes.
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(stamp.as_bytes());
    mac.update(b".");
    mac.update(body.as_ref());
    mac.verify_slice(&presented).is_ok()
}

/// [`verify_webhook_signature`], reading `X-Varnir-Timestamp` and
/// `X-Varnir-Signature` out of the request's headers case-insensitively.
///
/// `headers` is anything that iterates as name/value pairs: an
/// `&http::HeaderMap` (what axum, hyper and reqwest hand you), a
/// `&HashMap<String, String>`, or a `Vec<(&str, &str)>` by value. A header that arrives
/// more than once, or whose value is not valid UTF-8, is treated as missing.
/// Same rules otherwise: pass the RAW body exactly as received, before JSON
/// parsing, and reject the delivery on `false`.
pub fn verify_webhook_request<I, K, V>(
    secret: &str,
    body: impl AsRef<[u8]>,
    headers: I,
    tolerance_seconds: Option<u64>,
    now: Option<SystemTime>,
) -> bool
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<[u8]>,
{
    let mut timestamp = HeaderSlot::Absent;
    let mut signature = HeaderSlot::Absent;
    for (name, value) in headers {
        let name = name.as_ref();
        let slot = if name.eq_ignore_ascii_case(WEBHOOK_TIMESTAMP_HEADER) {
            &mut timestamp
        } else if name.eq_ignore_ascii_case(WEBHOOK_SIGNATURE_HEADER) {
            &mut signature
        } else {
            continue;
        };
        *slot = match slot {
            HeaderSlot::Absent => match std::str::from_utf8(value.as_ref()) {
                Ok(text) => HeaderSlot::Once(text.to_string()),
                Err(_) => HeaderSlot::Unusable,
            },
            _ => HeaderSlot::Unusable,
        };
    }
    verify_webhook_signature(
        secret,
        body,
        timestamp.value(),
        signature.value(),
        tolerance_seconds,
        now,
    )
}

enum HeaderSlot {
    Absent,
    Once(String),
    /// Sent twice, or not text.
    Unusable,
}

impl HeaderSlot {
    fn value(&self) -> Option<&str> {
        match self {
            Self::Once(text) => Some(text),
            _ => None,
        }
    }
}

/// Exactly 64 hex digits (either case) to the 32 bytes of a SHA-256 HMAC.
fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let digits = hex.as_bytes();
    if digits.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, pair) in digits.chunks_exact(2).enumerate() {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        out[index] = (high * 16 + low) as u8;
    }
    Some(out)
}
