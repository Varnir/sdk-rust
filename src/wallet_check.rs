//! Wallet check ("Check this wallet"): a Safety Score for a TRON address
//! before paying it, written by Varnir's backend from chain data THIS host
//! reads, and paid for with a Varnir.Plans credit hold the identity signs.
//!
//! Spec: the check-wallet design; wire
//! contract: https://docs.varnir.site/sdk/wallet-check. Every request is signed
//! with the identity's OWN key, never a key attached with
//! [`Client::use_api_key`], over `"<METHOD> <path with query>"`.
//!
//! **The Safety Score is an internal indicator, not a regulated risk rating
//! or financial advice.** Show [`WALLET_CHECK_DISCLAIMER`] (or the result's
//! own `disclaimer`) wherever the score is shown.
//!
//! Pinned: what the quote, list, report and share calls send
//! (`requests.json`) and how every answer and refusal is read
//! (`results.json`). [`Client::check_wallet`] is NOT PINNED past its first
//! quote: the chain read, the Deep re-quote, the hold and `POST /api/check`
//! are transcribed from `wallet-check.ts` and `wallet-check-fetch.ts` and
//! tested here against a scripted TronGrid and API.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use activeledger::canonical::Object;
use serde_json::{json, Map, Value as Json};

use crate::client::{now_ms, Client};
use crate::errors::ErrorCode;
use crate::transport::{Request, Verb};
use crate::VarnirError;

/// Shown under every score and in every answer, verbatim.
pub const WALLET_CHECK_DISCLAIMER: &str = "The Safety Score is an internal indicator, not a regulated risk rating \
     or financial advice. It is worked out automatically from public blockchain data that your device read, and it \
     can be incomplete or wrong. Check for yourself before you send money.";

/// How long a check waits between "hold placed" and "the backend sees it"
/// retries (times the attempt number).
pub(crate) const WALLET_CHECK_RETRY_DELAY: Duration = Duration::from_millis(1_500);

/// The chains a wallet check reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
pub enum CheckChain {
    #[default]
    #[serde(rename = "tron")]
    Tron,
    /// Tron's testnet (drills).
    #[serde(rename = "tron-nile")]
    TronNile,
}

impl CheckChain {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tron => "tron",
            Self::TronNile => "tron-nile",
        }
    }
    fn parse(text: &str) -> Option<Self> {
        match text {
            "tron" => Some(Self::Tron),
            "tron-nile" => Some(Self::TronNile),
            _ => None,
        }
    }
    fn trongrid(&self) -> &'static str {
        match self {
            Self::Tron => "https://api.trongrid.io",
            Self::TronNile => "https://nile.trongrid.io",
        }
    }
    fn usdt(&self) -> &'static str {
        match self {
            Self::Tron => "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
            Self::TronNile => "TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf",
        }
    }
}

/// Basic reads 30 days; Deep dive reads 90 days and needs a paid plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckDepth {
    #[default]
    Basic,
    Deep,
}

impl CheckDepth {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Basic => "basic",
            Self::Deep => "deep",
        }
    }
    fn parse(text: &str) -> Option<Self> {
        match text {
            "basic" => Some(Self::Basic),
            "deep" => Some(Self::Deep),
            _ => None,
        }
    }
}

/// A Deep dive's price size by the transfers the read found: up to 1,000
/// small, up to 5,000 medium, else large.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckSize {
    #[default]
    Small,
    Medium,
    Large,
}

impl CheckSize {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Small => "small",
            Self::Medium => "medium",
            Self::Large => "large",
        }
    }
}

/// What to do after a wallet-check error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WalletCheckRetry {
    /// Retry `check_wallet` with the same `ref_`; it never charges twice.
    SameRef,
    /// Start again without a ref (nothing was charged).
    NewQuote,
    /// Wait (`retry_after_ms` when known), then retry.
    Later,
    /// Not retryable as is.
    Never,
}

/// What a wallet-check error carries besides its code
/// ([`VarnirError::wallet_check`]); the HTTP status is
/// [`VarnirError::status`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletCheckErrorDetails {
    pub retry: WalletCheckRetry,
    /// The backend's own `error` code (`quote_expired`), or a client-side
    /// one (`malformed_response`, `ledger`, `network`, `chain_read`,
    /// `cancelled`).
    pub server_code: Option<String>,
    /// The idempotency key of the attempt, once a quote was issued.
    pub ref_: Option<String>,
    pub retry_after_ms: Option<u64>,
    /// `UPLOAD_REJECTED`: the backend's validation or spot-check reasons.
    pub reasons: Vec<String>,
    /// `PRICE_TOO_HIGH`: the price and the limit it broke.
    pub price: Option<u64>,
    pub max_price: Option<u64>,
    /// `CHARGE_PENDING`: the stored report.
    pub result: Option<WalletCheckResult>,
}

impl WalletCheckErrorDetails {
    fn new(retry: WalletCheckRetry, server_code: Option<&str>, ref_: Option<&str>) -> Self {
        Self {
            retry,
            server_code: server_code.map(str::to_string),
            ref_: ref_.map(str::to_string),
            retry_after_ms: None,
            reasons: Vec::new(),
            price: None,
            max_price: None,
            result: None,
        }
    }
}

/// A wallet-check error: retryable means "with the same ref, or after the
/// wait" - the ref makes the resend safe.
fn check_error(
    code: ErrorCode,
    message: impl Into<String>,
    status: Option<u16>,
    details: WalletCheckErrorDetails,
) -> VarnirError {
    let mut error = VarnirError::with_code(code, message);
    error.retryable = matches!(
        details.retry,
        WalletCheckRetry::SameRef | WalletCheckRetry::Later
    );
    error.status = status;
    error.wallet_check = Some(Box::new(details));
    error
}

fn malformed(what: &str, ref_: Option<&str>) -> VarnirError {
    check_error(
        ErrorCode::CheckUnavailable,
        format!("The server answered {what} in an unexpected shape."),
        None,
        WalletCheckErrorDetails::new(WalletCheckRetry::SameRef, Some("malformed_response"), ref_),
    )
}

fn cancelled(ref_: Option<&str>) -> VarnirError {
    check_error(
        ErrorCode::CheckUnavailable,
        "The check was cancelled.",
        None,
        WalletCheckErrorDetails::new(
            if ref_.is_some() {
                WalletCheckRetry::SameRef
            } else {
                WalletCheckRetry::NewQuote
            },
            Some("cancelled"),
            ref_,
        ),
    )
}

/// The typed error for a backend refusal (status and body).
pub fn wallet_check_failure(
    status: u16,
    body: &Json,
    ref_: Option<&str>,
    retry_after_ms: Option<u64>,
) -> VarnirError {
    let error = body.get("error").and_then(Json::as_str);
    let code = error.unwrap_or("unknown");
    let message = body
        .get("message")
        .and_then(Json::as_str)
        .or(error)
        .map(str::to_string)
        .unwrap_or_else(|| format!("The check service answered HTTP {status}."));
    let fail = |kind: ErrorCode, retry: WalletCheckRetry| {
        check_error(
            kind,
            message.clone(),
            Some(status),
            WalletCheckErrorDetails::new(retry, Some(code), ref_),
        )
    };
    if status == 429 {
        let mut e = fail(
            ErrorCode::RateLimited,
            if ref_.is_some() {
                WalletCheckRetry::SameRef
            } else {
                WalletCheckRetry::Later
            },
        );
        if let Some(details) = e.wallet_check.as_mut() {
            details.retry_after_ms = retry_after_ms;
        }
        return e;
    }
    match code {
        "paused" => return fail(ErrorCode::CheckNotEnabled, WalletCheckRetry::Later),
        "not_enabled" | "not_allowed" | "plan_not_allowed" => {
            return fail(ErrorCode::CheckNotEnabled, WalletCheckRetry::Never)
        }
        "busy" => return fail(ErrorCode::CheckUnavailable, WalletCheckRetry::Later),
        "quote_expired" | "hold_expired" | "hold_settled" | "ref_used" | "bad_ref" => {
            return fail(ErrorCode::QuoteExpired, WalletCheckRetry::NewQuote)
        }
        "hold_missing" => return fail(ErrorCode::HoldRejected, WalletCheckRetry::SameRef),
        "hold_mismatch" | "payment_failed" => {
            return fail(ErrorCode::HoldRejected, WalletCheckRetry::NewQuote)
        }
        "invalid_upload" | "data_mismatch" | "too_large" => {
            let list = body
                .get("reasons")
                .and_then(Json::as_array)
                .or_else(|| body.get("errors").and_then(Json::as_array));
            let mut e = fail(ErrorCode::UploadRejected, WalletCheckRetry::NewQuote);
            if let (Some(details), Some(list)) = (e.wallet_check.as_mut(), list) {
                details.reasons = list
                    .iter()
                    .filter_map(Json::as_str)
                    .take(10)
                    .map(str::to_string)
                    .collect();
            }
            return e;
        }
        "in_progress" => return fail(ErrorCode::CheckUnavailable, WalletCheckRetry::SameRef),
        _ => {}
    }
    if status == 400 || code == "bad_price" {
        return VarnirError::validation(message);
    }
    if status == 401 {
        return VarnirError::with_code(ErrorCode::NotOwner, message);
    }
    if status == 404 {
        return VarnirError::with_code(ErrorCode::NotFound, message);
    }
    if status == 409 && code == "not_shareable" {
        return VarnirError::validation(message);
    }
    fail(ErrorCode::CheckUnavailable, WalletCheckRetry::SameRef)
}

/// The typed error for a Varnir.Plans `holdService` refusal (or a ledger
/// outage), by the contract's own words.
fn hold_failure(e: &VarnirError, ref_: &str) -> VarnirError {
    let details = |retry| WalletCheckErrorDetails::new(retry, Some("ledger"), Some(ref_));
    if e.code == ErrorCode::NodeUnreachable {
        // The hold may or may not have landed; the same ref is a no-op if it did.
        return check_error(
            ErrorCode::CheckUnavailable,
            e.message.clone(),
            None,
            details(WalletCheckRetry::SameRef),
        );
    }
    let m = e.message.to_lowercase();
    let (code, retry) = if m.contains("not enough credits") {
        (ErrorCode::InsufficientCredits, WalletCheckRetry::Never)
    } else if m.contains("is switched off") || m.contains("is not open to the") {
        (ErrorCode::CheckNotEnabled, WalletCheckRetry::Never)
    } else if m.contains("hold request expired")
        || m.contains("too far ahead")
        || m.contains("do not match the current price")
    {
        (ErrorCode::QuoteExpired, WalletCheckRetry::NewQuote)
    } else if m.contains("holds may be open at once") {
        (ErrorCode::RateLimited, WalletCheckRetry::Later)
    } else {
        (ErrorCode::HoldRejected, WalletCheckRetry::NewQuote)
    };
    check_error(code, e.message.clone(), None, details(retry))
}

// -- strict parsing ----------------------------------------------------------

/// `Number.isSafeInteger(v) && v >= 0`.
fn count(v: &Json) -> Option<u64> {
    match v {
        Json::Number(n) => n
            .as_u64()
            .or_else(|| {
                n.as_f64()
                    .filter(|f| f.fract() == 0.0 && *f >= 0.0)
                    .map(|f| f as u64)
            })
            .filter(|n| *n <= 9_007_199_254_740_991),
        _ => None,
    }
}
fn ms(v: &Json) -> Option<u64> {
    count(v).filter(|n| *n > 0)
}
fn short_str(v: &Json, max: usize) -> Option<&str> {
    v.as_str().filter(|s| s.encode_utf16().count() <= max)
}
fn nullable<T>(v: &Json, test: impl Fn(&Json) -> Option<T>) -> Option<Option<T>> {
    if v.is_null() {
        Some(None)
    } else {
        test(v).map(Some)
    }
}
fn score(v: &Json) -> Option<u8> {
    v.as_u64().filter(|n| *n <= 100).map(|n| n as u8)
}
fn band(v: &Json) -> Option<String> {
    let s = v.as_str()?;
    let mut chars = s.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_lowercase());
    (first_ok && s.len() <= 32 && chars.all(|c| c.is_ascii_lowercase() || c == '-'))
        .then(|| s.to_string())
}
fn hex_of(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn token_chars(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// What a backend-issued ref prices, read from its public part
/// (`c1.<code>.<notAfter base36>.<nonce>.<mac>`), or `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckRef {
    pub depth: CheckDepth,
    pub size: CheckSize,
    pub multisig: bool,
    pub premium: bool,
    pub not_after: u64,
}

pub fn parse_check_ref(r: &str) -> Option<CheckRef> {
    let parts: Vec<&str> = r.split('.').collect();
    let [c1, code, not_after, nonce, mac] = parts.as_slice() else {
        return None;
    };
    if *c1 != "c1"
        || code.len() != 4
        || nonce.len() != 22
        || mac.len() != 22
        || !token_chars(nonce)
        || !token_chars(mac)
    {
        return None;
    }
    if not_after.is_empty()
        || not_after.len() > 11
        || !not_after
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
    {
        return None;
    }
    let c: Vec<char> = code.chars().collect();
    let depth = match c[0] {
        'b' => CheckDepth::Basic,
        'd' => CheckDepth::Deep,
        _ => return None,
    };
    let size = match c[1] {
        's' => CheckSize::Small,
        'm' => CheckSize::Medium,
        'l' => CheckSize::Large,
        _ => return None,
    };
    let bit = |ch: char| match ch {
        '0' => Some(false),
        '1' => Some(true),
        _ => None,
    };
    let not_after = u64::from_str_radix(not_after, 36)
        .ok()
        .filter(|n| *n <= 9_007_199_254_740_991)?;
    Some(CheckRef {
        depth,
        size,
        multisig: bit(c[2])?,
        premium: bit(c[3])?,
        not_after,
    })
}

/// What a quote asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QuoteWalletCheckOptions {
    pub depth: CheckDepth,
    /// Deep only.
    pub size: CheckSize,
    /// Deep only: the signer-recovery add-on (multi-key accounts).
    pub multisig: bool,
    /// Deep only: the premium-model add-on.
    pub premium: bool,
}

/// One line of a quote's price.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PriceItem {
    pub key: String,
    pub credits: u64,
}

/// A price for one check, and the ref to sign into its hold.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletCheckQuote {
    pub depth: CheckDepth,
    pub size: CheckSize,
    pub multisig: bool,
    pub premium: bool,
    /// Always `"check"`.
    pub service: String,
    /// The Varnir.Plans price keys, in the order the hold signs them.
    pub price_keys: Vec<String>,
    pub breakdown: Vec<PriceItem>,
    /// Credits.
    pub price: u64,
    /// The most one check may cost.
    pub cap: u64,
    /// The idempotency key.
    #[serde(rename = "ref")]
    pub ref_: String,
    /// The latest ms the hold may be placed.
    pub not_after: u64,
    pub hold_ms: u64,
    /// Whether this check would be free (no hold); `None` when unknown.
    pub free_eligible: Option<bool>,
    pub free_reason: Option<String>,
    pub free_next_at: Option<u64>,
    pub disclaimer: String,
}

fn price_key_ok(k: &str) -> bool {
    k.strip_prefix("check.").is_some_and(|rest| {
        !rest.is_empty()
            && rest.len() <= 40
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.')
    })
}

/// Parses a quote answer, checking it prices exactly what was asked.
pub fn parse_quote(
    body: &Json,
    asked: &QuoteWalletCheckOptions,
) -> Result<WalletCheckQuote, VarnirError> {
    let bad = || malformed("the quote", None);
    let b = body.as_object().ok_or_else(bad)?;
    let get = |k: &str| b.get(k).unwrap_or(&Json::Null);
    let keys: Vec<String> = get("priceKeys")
        .as_array()
        .filter(|a| (1..=8).contains(&a.len()))
        .and_then(|a| {
            a.iter()
                .map(|k| k.as_str().filter(|k| price_key_ok(k)).map(str::to_string))
                .collect()
        })
        .ok_or_else(bad)?;
    let breakdown: Vec<PriceItem> = get("breakdown")
        .as_array()
        .filter(|a| a.len() == keys.len())
        .and_then(|a| {
            a.iter()
                .enumerate()
                .map(|(i, x)| {
                    let key = x.get("key")?.as_str().filter(|k| *k == keys[i])?;
                    Some(PriceItem {
                        key: key.to_string(),
                        credits: count(x.get("credits")?)?,
                    })
                })
                .collect()
        })
        .ok_or_else(bad)?;
    let price = count(get("price")).filter(|p| *p >= 1).ok_or_else(bad)?;
    let cap = count(get("cap")).ok_or_else(bad)?;
    let sum: u64 = breakdown.iter().map(|x| x.credits).sum();
    let ref_ = get("ref").as_str().ok_or_else(bad)?;
    let parsed_ref = parse_check_ref(ref_).ok_or_else(bad)?;
    let not_after = ms(get("notAfter")).ok_or_else(bad)?;
    let hold_ms = ms(get("holdMs")).ok_or_else(bad)?;
    let free_eligible = nullable(get("freeEligible"), Json::as_bool).ok_or_else(bad)?;
    let free_reason =
        nullable(get("freeReason"), |v| short_str(v, 32).map(str::to_string)).ok_or_else(bad)?;
    let free_next_at = nullable(get("freeNextAt"), ms).ok_or_else(bad)?;
    let disclaimer = short_str(get("disclaimer"), 2000)
        .filter(|d| !d.is_empty())
        .ok_or_else(bad)?;
    let ok = get("depth").as_str() == Some(asked.depth.as_str())
        && get("size").as_str() == Some(asked.size.as_str())
        && get("multisig").as_bool() == Some(asked.multisig)
        && get("premium").as_bool() == Some(asked.premium)
        && get("service").as_str() == Some("check")
        && sum == price
        && price <= cap;
    if !ok {
        return Err(bad());
    }
    // The ref must price what the quote says it prices.
    if parsed_ref.depth != asked.depth
        || parsed_ref.size != asked.size
        || parsed_ref.multisig != asked.multisig
        || parsed_ref.premium != asked.premium
    {
        return Err(bad());
    }
    match asked.depth {
        CheckDepth::Basic if keys != ["check.basic"] => return Err(bad()),
        CheckDepth::Deep if keys[0] != format!("check.deep.{}", &asked.size.as_str()[..1]) => {
            return Err(bad())
        }
        _ => {}
    }
    Ok(WalletCheckQuote {
        depth: asked.depth,
        size: asked.size,
        multisig: asked.multisig,
        premium: asked.premium,
        service: "check".to_string(),
        price_keys: keys,
        breakdown,
        price,
        cap,
        ref_: ref_.to_string(),
        not_after,
        hold_ms,
        free_eligible,
        free_reason,
        free_next_at,
        disclaimer: disclaimer.to_string(),
    })
}

/// One wallet check's result. `score` is the Safety Score, 0-100 (`None`
/// when there is not enough history), worked out by the backend - an
/// internal indicator, not advice; show `disclaimer` with it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletCheckResult {
    /// The report id (32 hex): what `get_wallet_check` and
    /// `share_wallet_check` take.
    pub id: String,
    /// The report the backend wrote, as sent (checked for shape).
    pub report: Json,
    pub score: Option<u8>,
    /// `established`, `normal`, `unusual`, `caution`, or `None`.
    pub band: Option<String>,
    /// Served from a stored result for the same address.
    pub cached: bool,
    /// A stored result past the fresh window.
    pub older: bool,
    pub checked_at: Option<u64>,
    pub depth: CheckDepth,
    pub requested_depth: CheckDepth,
    /// Credits charged (0 when free).
    pub price: u64,
    pub charged: bool,
    pub free: bool,
    pub charge_pending: bool,
    /// The spot checks against the chain all passed (current balance, newest
    /// transfer and permissions only).
    pub verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_note: Option<String>,
    pub disclaimer: String,
    /// The ref this check ran under. `None` on `get_wallet_check`.
    #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
    pub ref_: Option<String>,
    /// `get_wallet_check` only: whether a share link is on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared: Option<bool>,
}

fn depth_of(v: &Json) -> Option<CheckDepth> {
    v.as_str().and_then(CheckDepth::parse)
}

fn is_report(r: &Json) -> bool {
    let Some(r) = r.as_object() else { return false };
    let get = |k: &str| r.get(k).unwrap_or(&Json::Null);
    let s = get("score");
    let w = get("writer");
    let v = get("verification");
    let arrays =
        |o: &Json, keys: &[&str]| keys.iter().all(|k| o.get(*k).is_some_and(Json::is_array));
    get("v").as_u64() == Some(1)
        && get("chain").as_str().and_then(CheckChain::parse).is_some()
        && get("address").as_str().is_some_and(is_tron_address)
        && depth_of(get("depth")).is_some()
        && ms(get("generatedAt")).is_some()
        && count(get("engineVersion")).is_some()
        && s.is_object()
        && nullable(&s["value"], score).is_some()
        && (s["band"].is_null() || (s["band"].is_object() && band(&s["band"]["id"]).is_some()))
        && arrays(s, &["signals", "top3"])
        && w.is_object()
        && w["walletType"].is_object()
        && short_str(&w["headline"], 400).is_some()
        && arrays(w, &["facts", "patterns", "changes", "caveats"])
        && v.is_object()
        && count(&v["spotChecks"]).is_some()
        && count(&v["passed"]).is_some()
        && v["verified"].is_boolean()
        && short_str(get("disclaimer"), 2000).is_some_and(|d| !d.is_empty())
}

/// Parses a check answer (`POST /api/check`, `GET /api/check/report/:id`).
/// `address` pins which address the report must be about; `owner` asks for
/// the owner-only `shared` field.
pub fn parse_result(
    body: &Json,
    address: Option<&str>,
    ref_: Option<&str>,
    owner: bool,
) -> Result<WalletCheckResult, VarnirError> {
    let bad = || malformed("the check", ref_);
    let b = body.as_object().ok_or_else(bad)?;
    let get = |k: &str| b.get(k).unwrap_or(&Json::Null);
    let id = get("id")
        .as_str()
        .filter(|id| hex_of(id, 32))
        .ok_or_else(bad)?;
    if !is_report(get("report")) {
        return Err(bad());
    }
    let the_score = nullable(get("score"), score).ok_or_else(bad)?;
    let the_band = nullable(get("band"), band).ok_or_else(bad)?;
    let flag = |k: &str| get(k).as_bool().ok_or_else(bad);
    let (cached, older, charged, free, charge_pending, verified) = (
        flag("cached")?,
        flag("older")?,
        flag("charged")?,
        flag("free")?,
        flag("chargePending")?,
        flag("verified")?,
    );
    let checked_at = nullable(get("checkedAt"), ms).ok_or_else(bad)?;
    let depth = depth_of(get("depth")).ok_or_else(bad)?;
    let requested_depth = depth_of(get("requestedDepth")).ok_or_else(bad)?;
    let price = count(get("price")).ok_or_else(bad)?;
    let verification_note = match b.get("verificationNote") {
        None => None,
        Some(note) => Some(short_str(note, 400).ok_or_else(bad)?.to_string()),
    };
    if !matches!(b.get("share"), Some(Json::Null)) {
        return Err(bad());
    }
    let disclaimer = short_str(get("disclaimer"), 2000)
        .filter(|d| !d.is_empty())
        .ok_or_else(bad)?;
    let shared = if owner {
        Some(get("shared").as_bool().ok_or_else(bad)?)
    } else {
        None
    };
    let report = get("report");
    // The answer must agree with itself.
    let report_band = report["score"]["band"]["id"].as_str().map(str::to_string);
    if score(&report["score"]["value"]) != the_score
        || (report["score"]["value"].is_null() != the_score.is_none())
        || report_band != the_band
        || depth_of(&report["depth"]) != Some(depth)
    {
        return Err(bad());
    }
    if address.is_some_and(|a| report["address"].as_str() != Some(a)) {
        return Err(bad());
    }
    if (free && price != 0) || (charged && free) {
        return Err(bad());
    }
    Ok(WalletCheckResult {
        id: id.to_string(),
        report: report.clone(),
        score: the_score,
        band: the_band,
        cached,
        older,
        checked_at,
        depth,
        requested_depth,
        price,
        charged,
        free,
        charge_pending,
        verified,
        verification_note,
        disclaimer: disclaimer.to_string(),
        ref_: ref_.map(str::to_string),
        shared,
    })
}

/// One row of "my checks".
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletCheckSummary {
    pub id: String,
    pub chain: CheckChain,
    pub address: String,
    pub depth: CheckDepth,
    pub requested_depth: CheckDepth,
    pub score: Option<u8>,
    pub band: Option<String>,
    /// Credits charged.
    pub credits: u64,
    pub free: bool,
    pub cached: bool,
    pub shared: bool,
    /// `charged`, `free` or `charge_pending`.
    pub status: String,
    pub checked_at: Option<u64>,
    pub created_at: u64,
}

/// A page of "my checks", newest first.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletCheckPage {
    pub items: Vec<WalletCheckSummary>,
    /// Pass back for the next page; `None` on the last.
    pub next_cursor: Option<String>,
}

fn cursor_ok(c: &str) -> bool {
    let Some((n, h)) = c.split_once('.') else {
        return false;
    };
    (1..=16).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()) && hex_of(h, 32)
}

pub fn parse_page(body: &Json, limit: usize) -> Result<WalletCheckPage, VarnirError> {
    let bad = || malformed("the list", None);
    let items = body
        .get("items")
        .and_then(Json::as_array)
        .filter(|a| a.len() <= limit)
        .ok_or_else(bad)?;
    let next_cursor = nullable(body.get("nextCursor").unwrap_or(&Json::Null), |v| {
        v.as_str().filter(|c| cursor_ok(c)).map(str::to_string)
    })
    .ok_or_else(bad)?;
    let items = items
        .iter()
        .map(|it| {
            let get = |k: &str| it.get(k).unwrap_or(&Json::Null);
            let status = get("status")
                .as_str()
                .filter(|s| matches!(*s, "charged" | "free" | "charge_pending"))?;
            Some(WalletCheckSummary {
                id: get("id").as_str().filter(|id| hex_of(id, 32))?.to_string(),
                chain: get("chain").as_str().and_then(CheckChain::parse)?,
                address: get("address")
                    .as_str()
                    .filter(|a| is_tron_address(a))?
                    .to_string(),
                depth: depth_of(get("depth"))?,
                requested_depth: depth_of(get("requestedDepth"))?,
                score: nullable(get("score"), score)?,
                band: nullable(get("band"), band)?,
                credits: count(get("credits"))?,
                free: get("free").as_bool()?,
                cached: get("cached").as_bool()?,
                shared: get("shared").as_bool()?,
                status: status.to_string(),
                checked_at: nullable(get("checkedAt"), ms)?,
                created_at: ms(get("createdAt"))?,
            })
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(bad)?;
    Ok(WalletCheckPage { items, next_cursor })
}

/// A share link, returned once: only its hash is stored.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletCheckShare {
    pub id: String,
    pub token: String,
    pub url: String,
    pub shared_at: u64,
}

pub fn parse_share(body: &Json, id: &str) -> Result<WalletCheckShare, VarnirError> {
    let bad = || malformed("the share link", None);
    let token = body
        .get("token")
        .and_then(Json::as_str)
        .filter(|t| t.len() == 43 && token_chars(t))
        .ok_or_else(bad)?;
    let url = body
        .get("url")
        .and_then(|u| short_str(u, 512))
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
        .ok_or_else(bad)?;
    let shared_at = body.get("sharedAt").and_then(ms).ok_or_else(bad)?;
    if body.get("id").and_then(Json::as_str) != Some(id) {
        return Err(bad());
    }
    Ok(WalletCheckShare {
        id: id.to_string(),
        token: token.to_string(),
        url: url.to_string(),
        shared_at,
    })
}

/// Whether Varnir.Plans and its config stream are both set (64 hex), so a
/// check can sign its hold.
pub fn plans_configured(plans: Option<&str>, config: Option<&str>) -> bool {
    plans.is_some_and(|p| hex_of(p, 64)) && config.is_some_and(|c| hex_of(c, 64))
}

// -- the TronGrid read -------------------------------------------------------

/// True for a well-formed TRON base58check address (`T…`, 34 characters,
/// version byte `0x41`, valid checksum).
pub fn is_tron_address(address: &str) -> bool {
    address.len() == 34
        && address.starts_with('T')
        && crate::bitcoin::base58check_decode(address).is_ok_and(|p| p.len() == 21 && p[0] == 0x41)
}

/// `41…` hex (42 characters) as base58check, or `None`.
fn tron_hex_to_base58(hex: &str) -> Option<String> {
    if hex.len() != 42 || !hex.starts_with("41") || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..42)
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect();
    Some(crate::bitcoin::base58check_encode(&bytes?))
}

fn to_tron(v: &Json) -> Option<String> {
    let s = v.as_str()?;
    if is_tron_address(s) {
        return Some(s.to_string());
    }
    tron_hex_to_base58(s)
}

fn digits(v: &Json) -> Option<String> {
    match v {
        Json::Number(_) => count(v).map(|n| n.to_string()),
        Json::String(s) => {
            let ok = s == "0"
                || (!s.is_empty()
                    && s.len() <= 40
                    && !s.starts_with('0')
                    && s.bytes().all(|b| b.is_ascii_digit()));
            ok.then(|| s.clone())
        }
        _ => None,
    }
}

/// One answer from a TronGrid read: the status and the body, `None` when it
/// was not JSON.
#[derive(Debug, Clone, PartialEq)]
pub struct TronGridAnswer {
    pub status: u16,
    pub body: Option<Json>,
}

/// How a TronGrid read is made: a GET of the URL, or `Err` for a network
/// failure.
pub type TronGridFetch = Box<dyn Fn(&str) -> Result<TronGridAnswer, String> + Send + Sync>;

/// Where a chain read is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadProgress {
    /// `account`, `transfers`, `before-window`, `txs` or `counterparties`.
    pub phase: &'static str,
    pub requests: u32,
    pub page: u32,
}

/// A wallet check's progress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckWalletProgress {
    Quote,
    Read(ReadProgress),
    Hold { ref_: String, credits: u64 },
    Check { ref_: String },
}

/// Pacing and page caps for the chain read. The defaults suit TronGrid's
/// keyless limit (about 1 request a second per IP, measured 2026-10-23).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TronFetchOptions {
    /// Never more than this many request starts in any second.
    pub max_rps: u32,
    pub start_rps: u32,
    pub min_rps: u32,
    pub rps_margin_ms: i64,
    /// Basic, Deep.
    pub budget_ms: (i64, i64),
    pub window_days: (i64, i64),
    /// (transfer pages, transaction pages) for Basic, then Deep.
    pub pages: ((u32, u32), (u32, u32)),
    pub page_size: u32,
    pub max_retries: u32,
    pub backoff_ms: i64,
    /// Counterparty accounts read: Basic, Deep (the 30-day top 5 always).
    pub counterparties: (usize, usize),
    pub slice_counterparties: usize,
}

impl Default for TronFetchOptions {
    fn default() -> Self {
        Self {
            max_rps: 3,
            start_rps: 1,
            min_rps: 1,
            rps_margin_ms: 50,
            budget_ms: (20_000, 60_000),
            window_days: (30, 90),
            pages: ((10, 3), (100, 20)),
            page_size: 200,
            max_retries: 3,
            // TronGrid suspends for 2 s; a retry at exactly 2 s was refused live.
            backoff_ms: 2_500,
            counterparties: (5, 20),
            slice_counterparties: 5,
        }
    }
}

/// What the chain read needs: the GET, a clock, a sleep, and a cancel flag.
pub struct TronFetchDeps<'a> {
    pub fetch: &'a dyn Fn(&str) -> Result<TronGridAnswer, String>,
    pub now: &'a dyn Fn() -> i64,
    pub sleep: &'a dyn Fn(i64),
    pub cancel: Option<&'a AtomicBool>,
    pub on_progress: Option<&'a mut dyn FnMut(ReadProgress)>,
    pub chain: CheckChain,
    pub options: TronFetchOptions,
}

enum Stop {
    OutOfTime,
    Cancelled,
}

const DAY_MS: i64 = 86_400_000;

fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let host = rest.split(['/', '?', '#']).next()?;
    Some(format!(
        "{}://{}",
        scheme.to_lowercase(),
        host.to_lowercase()
    ))
}

/// Reads `address`'s history for a `depth` check and returns the upload
/// `POST /api/check` takes. Fails only when the account itself cannot be
/// read; a request that fails later, or the time budget (20 s Basic, 60 s
/// Deep) running out, returns what was read with `partial: true`.
///
/// Token names and symbols are dropped and never uploaded (they are a
/// prompt-injection channel).
pub fn fetch_tron_upload(
    address: &str,
    depth: CheckDepth,
    deps: &mut TronFetchDeps<'_>,
) -> Result<Json, String> {
    if !is_tron_address(address) {
        return Err("Not a TRON address.".to_string());
    }
    let opt = deps.options;
    let base = deps.chain.trongrid();
    let usdt = deps.chain.usdt();
    let deep = depth == CheckDepth::Deep;
    let pick = |pair: (i64, i64)| if deep { pair.1 } else { pair.0 };
    let started = (deps.now)();
    let deadline = started + pick(opt.budget_ms);
    let to = started;
    let from = to - pick(opt.window_days) * DAY_MS;
    let (transfer_pages, tx_pages) = if deep { opt.pages.1 } else { opt.pages.0 };
    let mut starts: Vec<i64> = Vec::new();
    let mut requests = 0u32;
    let mut rate = f64::from(opt.start_rps.min(opt.max_rps));
    let mut partial = false;
    let mut truncated = false;
    let cancelled =
        |deps: &TronFetchDeps<'_>| deps.cancel.is_some_and(|c| c.load(Ordering::SeqCst));

    let mut get = |deps: &mut TronFetchDeps<'_>,
                   url: &str,
                   phase: &'static str,
                   page: u32,
                   rate: &mut f64|
     -> Result<Option<Map<String, Json>>, Stop> {
        let mut attempt = 0u32;
        loop {
            // The pacer: never max_rps starts in any (1 s + margin) window, and
            // an even gap between starts (bursting tripped the limiter live).
            loop {
                if cancelled(deps) {
                    return Err(Stop::Cancelled);
                }
                let t = (deps.now)();
                if t >= deadline {
                    return Err(Stop::OutOfTime);
                }
                let recent: Vec<i64> = starts
                    .iter()
                    .copied()
                    .filter(|s| *s > t - 1000 - opt.rps_margin_ms)
                    .collect();
                let gap = 1000.0 / *rate + opt.rps_margin_ms as f64;
                let wait_window = if recent.len() < opt.max_rps as usize {
                    0.0
                } else {
                    (recent[recent.len() - opt.max_rps as usize] + 1000 + opt.rps_margin_ms - t)
                        as f64
                };
                let wait_gap = starts
                    .last()
                    .map(|last| *last as f64 + gap - t as f64)
                    .unwrap_or(0.0);
                let wait = wait_window.max(wait_gap);
                if wait <= 0.0 {
                    starts.push(t);
                    break;
                }
                if t as f64 + wait >= deadline as f64 {
                    return Err(Stop::OutOfTime);
                }
                (deps.sleep)((wait.ceil() as i64).max(1));
            }
            let (status, body) = match (deps.fetch)(url) {
                Ok(answer) if (200..300).contains(&answer.status) => match answer.body {
                    Some(body) => (answer.status, Some(body)),
                    None => (0, None), // an unreadable 2xx is retried like a network error
                },
                Ok(answer) => (answer.status, None),
                Err(_) => (0, None),
            };
            requests += 1;
            if let Some(progress) = deps.on_progress.as_mut() {
                progress(ReadProgress {
                    phase,
                    requests,
                    page,
                });
            }
            if cancelled(deps) {
                return Err(Stop::Cancelled);
            }
            if (200..300).contains(&status) {
                return Ok(body.and_then(|b| match b {
                    Json::Object(map) => Some(map),
                    _ => None,
                }));
            }
            if status == 429 || status == 403 {
                *rate = f64::from(opt.min_rps).max(*rate / 2.0);
            }
            let retryable = status == 0 || status == 429 || status == 403 || status >= 500;
            if !retryable || attempt >= opt.max_retries {
                return Ok(None);
            }
            let wait = opt.backoff_ms * 2i64.pow(attempt);
            if (deps.now)() + wait >= deadline {
                return Err(Stop::OutOfTime);
            }
            (deps.sleep)(wait);
            attempt += 1;
        }
    };

    // 1. The account. Without it nothing can be said, so failure is an error.
    let account_body = match get(
        deps,
        &format!("{base}/v1/accounts/{address}"),
        "account",
        1,
        &mut rate,
    ) {
        Ok(body) => body,
        Err(Stop::OutOfTime) => return Err("Couldn't read the account in time.".to_string()),
        Err(Stop::Cancelled) => return Err("cancelled".to_string()),
    };
    let Some(data) = account_body
        .as_ref()
        .and_then(|b| b.get("data"))
        .and_then(Json::as_array)
    else {
        return Err("Couldn't read the account from TronGrid.".to_string());
    };
    let mut account = normalise_account(data.first().unwrap_or(&Json::Null), address, usdt);

    let mut transfers: Vec<Json> = Vec::new();
    let mut outgoing: Vec<Json> = Vec::new();
    let mut counterparties = Map::new();
    let same_host = |next: &str| origin_of(next).is_some() && origin_of(next) == origin_of(base);
    let next_link = |body: &Map<String, Json>| {
        body.get("meta")
            .and_then(|m| m.get("links"))
            .and_then(|l| l.get("next"))
            .cloned()
    };

    let read: Result<(), Stop> = (|| {
        // 2. USDT transfers in the window, newest first.
        let mut url = Some(format!(
            "{base}/v1/accounts/{address}/transactions/trc20?limit={}&contract_address={usdt}&min_timestamp={from}",
            opt.page_size
        ));
        let mut seen = std::collections::HashSet::new();
        let mut page = 1;
        while let Some(current) = url.take() {
            if page > transfer_pages {
                truncated = true;
                break;
            }
            let body = get(deps, &current, "transfers", page, &mut rate)?;
            let Some(rows) = body
                .as_ref()
                .and_then(|b| b.get("data"))
                .and_then(Json::as_array)
            else {
                partial = true;
                break;
            };
            for row in rows {
                let Some(t) = normalise_transfer(row, address, from, to) else {
                    continue;
                };
                let key = format!(
                    "{}|{}|{}|{}|{}",
                    t["txid"], t["token"], t["from"], t["to"], t["amount"]
                );
                if seen.insert(key) {
                    transfers.push(t);
                }
            }
            match body.as_ref().and_then(next_link) {
                None => {}
                Some(Json::String(next)) if same_host(&next) => url = Some(next),
                Some(_) => partial = true,
            }
            page += 1;
        }

        // 3. Lifetime fact: the newest USDT transfer before the window.
        let before = get(
            deps,
            &format!(
                "{base}/v1/accounts/{address}/transactions/trc20?limit=1&contract_address={usdt}&max_timestamp={}",
                from - 1
            ),
            "before-window",
            1,
            &mut rate,
        )?;
        match before
            .as_ref()
            .and_then(|b| b.get("data"))
            .and_then(Json::as_array)
        {
            Some(rows) => {
                let ts = rows
                    .first()
                    .and_then(|r| r.get("block_timestamp"))
                    .and_then(|t| count(t).map(|n| n as i64));
                account["last_before_window"] = ts
                    .filter(|ts| *ts < from)
                    .map(Json::from)
                    .unwrap_or(Json::Null);
            }
            None => partial = true,
        }

        // 4. Native transactions sent by the address.
        let mut url = Some(format!(
            "{base}/v1/accounts/{address}/transactions?only_from=true&limit={}&min_timestamp={from}",
            opt.page_size
        ));
        let mut seen_tx = std::collections::HashSet::new();
        let mut page = 1;
        while let Some(current) = url.take() {
            if page > tx_pages {
                truncated = true;
                break;
            }
            let body = get(deps, &current, "txs", page, &mut rate)?;
            let Some(rows) = body
                .as_ref()
                .and_then(|b| b.get("data"))
                .and_then(Json::as_array)
            else {
                partial = true;
                break;
            };
            for row in rows {
                let Some(t) = normalise_tx(row, address, from, to) else {
                    continue;
                };
                if seen_tx.insert(t["txid"].as_str().unwrap_or_default().to_string()) {
                    outgoing.push(t);
                }
            }
            match body.as_ref().and_then(next_link) {
                None => {}
                Some(Json::String(next)) if same_host(&next) => url = Some(next),
                Some(_) => partial = true,
            }
            page += 1;
        }

        // 5. One level of counterparty accounts.
        sort_newest_first(&mut transfers);
        let counts = if deep {
            opt.counterparties.1
        } else {
            opt.counterparties.0
        };
        for cp in pick_counterparties(
            &transfers,
            address,
            to,
            deep,
            counts,
            opt.slice_counterparties,
        ) {
            let body = get(
                deps,
                &format!("{base}/v1/accounts/{cp}"),
                "counterparties",
                1,
                &mut rate,
            )?;
            let Some(rows) = body
                .as_ref()
                .and_then(|b| b.get("data"))
                .and_then(Json::as_array)
            else {
                partial = true;
                continue;
            };
            let a = rows.first().filter(|a| a.is_object());
            let ct = a
                .and_then(|a| a.get("create_time"))
                .and_then(count)
                .map(|n| n as i64)
                .filter(|ct| *ct > 0 && *ct <= to);
            counterparties.insert(cp, json!({"activated": a.is_some(), "create_time": ct}));
        }
        Ok(())
    })();
    match read {
        Ok(()) | Err(Stop::OutOfTime) => {
            if read.is_err() {
                partial = true;
            }
        }
        Err(Stop::Cancelled) => return Err("cancelled".to_string()),
    }

    sort_newest_first(&mut transfers);
    sort_newest_first(&mut outgoing);
    Ok(json!({
        "v": 1,
        "chain": deps.chain.as_str(),
        "address": address,
        "depth": depth.as_str(),
        "fetched_at": (deps.now)(),
        "window": {"from": from, "to": to},
        "account": account,
        "transfers": transfers,
        "outgoing_txs": outgoing,
        "counterparties": counterparties,
        "truncated": truncated,
        "partial": partial,
    }))
}

fn sort_newest_first(rows: &mut [Json]) {
    rows.sort_by(|a, b| {
        b["ts"]
            .as_i64()
            .unwrap_or(0)
            .cmp(&a["ts"].as_i64().unwrap_or(0))
    });
}

/// The engine's top-N counterparties by transfer count, ties by address.
fn top_counterparties(rows: &[&Json], address: &str, n: usize) -> Vec<String> {
    let mut counts: Vec<(String, usize)> = Vec::new();
    for t in rows {
        let (from, to) = (
            t["from"].as_str().unwrap_or_default(),
            t["to"].as_str().unwrap_or_default(),
        );
        let cp = if from == address { to } else { from };
        if cp == address {
            continue;
        }
        match counts.iter_mut().find(|(c, _)| c == cp) {
            Some((_, k)) => *k += 1,
            None => counts.push((cp.to_string(), 1)),
        }
    }
    counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    counts.into_iter().take(n).map(|(cp, _)| cp).collect()
}

/// The 30-day slice's top counterparties on both depths (so the score's
/// input matches), then Deep's over the whole window.
fn pick_counterparties(
    transfers: &[Json],
    address: &str,
    to: i64,
    deep: bool,
    counts: usize,
    slice: usize,
) -> Vec<String> {
    let slice_from = to - 30 * DAY_MS;
    let recent: Vec<&Json> = transfers
        .iter()
        .filter(|t| t["ts"].as_i64().unwrap_or(0) >= slice_from)
        .collect();
    let mut out = top_counterparties(&recent, address, slice);
    if deep {
        let all: Vec<&Json> = transfers.iter().collect();
        for cp in top_counterparties(&all, address, counts) {
            if !out.contains(&cp) {
                out.push(cp);
            }
        }
    }
    out.truncate(slice.max(counts));
    out
}

fn normalise_permission(v: &Json, id: i64) -> Option<Json> {
    let keys: Vec<Json> = v
        .get("keys")?
        .as_array()?
        .iter()
        .filter_map(|k| {
            let address = to_tron(k.get("address")?)?;
            let weight = count(k.get("weight")?).filter(|w| *w >= 1)?;
            Some(json!({"address": address, "weight": weight}))
        })
        .take(5)
        .collect();
    if keys.is_empty() {
        return None;
    }
    let threshold = v
        .get("threshold")
        .and_then(count)
        .filter(|t| *t >= 1)
        .unwrap_or(1);
    let pid = v.get("id").and_then(Json::as_i64).unwrap_or(id);
    Some(json!({"id": pid, "threshold": threshold, "keys": keys}))
}

fn normalise_account(a: &Json, address: &str, usdt: &str) -> Json {
    if !a.is_object() {
        return json!({"activated": false, "create_time": null, "balance_sun": "0", "usdt_balance": "0", "owner": null, "active": [], "last_before_window": null});
    }
    let own =
        |id: i64| json!({"id": id, "threshold": 1, "keys": [{"address": address, "weight": 1}]});
    let owner = a
        .get("owner_permission")
        .and_then(|p| normalise_permission(p, 0))
        .unwrap_or_else(|| own(0));
    let mut active: Vec<Json> = a
        .get("active_permission")
        .and_then(Json::as_array)
        .map(|ps| {
            ps.iter()
                .enumerate()
                .filter_map(|(i, p)| normalise_permission(p, 2 + i as i64))
                .take(8)
                .collect()
        })
        .unwrap_or_default();
    if active.is_empty() {
        active.push(own(2));
    }
    let mut usdt_balance = "0".to_string();
    if let Some(entries) = a.get("trc20").and_then(Json::as_array) {
        for entry in entries {
            if let Some(value) = entry.as_object().and_then(|e| e.get(usdt)) {
                usdt_balance = digits(value).unwrap_or_else(|| "0".to_string());
            }
        }
    }
    let ct = a.get("create_time").and_then(count).filter(|c| *c > 0);
    json!({
        "activated": true,
        "create_time": ct,
        "balance_sun": a.get("balance").and_then(digits).unwrap_or_else(|| "0".to_string()),
        "usdt_balance": usdt_balance,
        "owner": owner,
        "active": active,
        "last_before_window": null,
    })
}

fn txid_of(v: Option<&Json>) -> Option<String> {
    let id = v?.as_str()?.to_lowercase();
    hex_of(&id, 64).then_some(id)
}

fn ts_in(v: Option<&Json>, from: i64, to: i64) -> Option<i64> {
    v.and_then(count)
        .map(|n| n as i64)
        .filter(|ts| *ts >= from && *ts <= to)
}

fn normalise_transfer(row: &Json, address: &str, from: i64, to: i64) -> Option<Json> {
    if row.get("type")?.as_str()? != "Transfer" {
        return None;
    }
    let txid = txid_of(row.get("transaction_id"))?;
    let ts = ts_in(row.get("block_timestamp"), from, to)?;
    let token = to_tron(row.get("token_info")?.get("address")?)?;
    let f = to_tron(row.get("from")?)?;
    let t = to_tron(row.get("to")?)?;
    let amount = digits(row.get("value")?)?;
    if f != address && t != address {
        return None;
    }
    Some(json!({"txid": txid, "ts": ts, "token": token, "from": f, "to": t, "amount": amount}))
}

fn normalise_tx(row: &Json, address: &str, from: i64, to: i64) -> Option<Json> {
    let c = row.get("raw_data")?.get("contract")?.as_array()?.first()?;
    let kind = c
        .get("type")?
        .as_str()
        .filter(|k| (1..=64).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_alphabetic()))?;
    let empty = Json::Object(Map::new());
    let value = c
        .get("parameter")
        .and_then(|p| p.get("value"))
        .filter(|v| v.is_object())
        .unwrap_or(&empty);
    let txid = txid_of(row.get("txID"))?;
    let ts = ts_in(row.get("block_timestamp"), from, to)?;
    if value.get("owner_address").and_then(to_tron).as_deref() != Some(address) {
        return None;
    }
    let dest = match kind {
        "TransferContract" => value.get("to_address").and_then(to_tron),
        "TriggerSmartContract" => value.get("contract_address").and_then(to_tron),
        _ => None,
    };
    let signatures: Vec<String> = row
        .get("signature")
        .and_then(Json::as_array)
        .map(|sigs| {
            sigs.iter()
                .filter_map(Json::as_str)
                .filter(|s| s.len() == 130 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(str::to_lowercase)
                .take(5)
                .collect()
        })
        .unwrap_or_default();
    let ret = row
        .get("ret")
        .and_then(Json::as_array)
        .and_then(|r| r.first())
        .and_then(|r| r.get("contractRet"));
    Some(json!({
        "txid": txid,
        "ts": ts,
        "type": kind,
        "from": address,
        "to": dest,
        "amount_sun": if kind == "TransferContract" { value.get("amount").and_then(digits) } else { None },
        "ok": ret.and_then(Json::as_str) == Some("SUCCESS"),
        "signatures": signatures,
    }))
}

/// Whether the account has more than one key on its owner or any active
/// permission (the Deep dive signer add-on applies).
fn is_multi_key_account(account: &Json) -> bool {
    let many = |p: &Json| p["keys"].as_array().is_some_and(|k| k.len() > 1);
    many(&account["owner"])
        || account["active"]
            .as_array()
            .is_some_and(|ps| ps.iter().any(many))
}

fn size_for(upload: &Json) -> CheckSize {
    match upload["transfers"].as_array().map_or(0, Vec::len) {
        0..=1_000 => CheckSize::Small,
        1_001..=5_000 => CheckSize::Medium,
        _ => CheckSize::Large,
    }
}

/// `application/x-www-form-urlencoded`, as `URLSearchParams` writes it.
fn form_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn form_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                match std::str::from_utf8(&bytes[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                    .ok_or(())
                {
                    Ok(b) => {
                        out.push(b);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A query string as ordered pairs.
fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (form_decode(k), form_decode(v))
        })
        .collect()
}

fn set_param(params: &mut Vec<(String, String)>, key: &str, value: &str) {
    match params.iter().position(|(k, _)| k == key) {
        Some(at) => {
            params[at].1 = value.to_string();
            let mut seen = false;
            params.retain(|(k, _)| {
                if k != key {
                    return true;
                }
                let keep = !seen;
                seen = true;
                keep
            });
        }
        None => params.push((key.to_string(), value.to_string())),
    }
}

fn query_string(params: &[(String, String)]) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{}={}", form_encode(k), form_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// `(path, query)` of an absolute URL.
fn path_and_query(url: &str) -> Option<(String, String)> {
    let (_, rest) = url.split_once("://")?;
    let rest = rest.split('#').next().unwrap_or("");
    let at = rest.find('/').unwrap_or(rest.len());
    let tail = &rest[at..];
    let (path, query) = tail.split_once('?').unwrap_or((tail, ""));
    Some((
        if path.is_empty() {
            "/".to_string()
        } else {
            path.to_string()
        },
        query.to_string(),
    ))
}

/// The default TronGrid GET: straight from this host, keyless.
fn direct_fetch() -> impl Fn(&str) -> Result<TronGridAnswer, String> {
    let http = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent(crate::transport::USER_AGENT)
        .build();
    move |url: &str| {
        let http = http.as_ref().map_err(|e| e.to_string())?;
        let response = http.get(url).send().map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let text = response.text().map_err(|e| e.to_string())?;
        Ok(TronGridAnswer {
            status,
            body: serde_json::from_str(&text).ok(),
        })
    }
}

/// What [`Client::check_wallet`] checks, and how.
pub struct CheckWalletOptions {
    /// The TRON address to check (base58check, `T…`).
    pub address: String,
    pub chain: CheckChain,
    /// `None` = Basic, or the ref's own depth on a retry.
    pub depth: Option<CheckDepth>,
    /// Deep only: write the report with the premium model (an add-on).
    pub premium: Option<bool>,
    /// Skip any stored result and write a new report.
    pub refresh: Option<bool>,
    /// The most credits this check may cost: refused with `PRICE_TOO_HIGH`
    /// before the chain is read (and again before the hold), so nothing is
    /// held or charged. At least 1.
    pub max_price: Option<u64>,
    /// The `ref_` of an earlier attempt (every error after the quote carries
    /// it): retrying with it never charges twice.
    pub ref_: Option<String>,
    pub on_progress: Option<Box<dyn FnMut(CheckWalletProgress)>>,
    /// Set to cancel the check. Before the hold nothing is charged.
    pub cancel: Option<Arc<AtomicBool>>,
    /// The GET used for TronGrid reads (default: straight from this host).
    pub fetch: Option<TronGridFetch>,
    pub fetch_options: TronFetchOptions,
}

impl CheckWalletOptions {
    pub fn new(address: impl Into<String>) -> Self {
        Self {
            address: address.into(),
            chain: CheckChain::Tron,
            depth: None,
            premium: None,
            refresh: None,
            max_price: None,
            ref_: None,
            on_progress: None,
            cancel: None,
            fetch: None,
            fetch_options: TronFetchOptions::default(),
        }
    }
}

struct ApiAnswer {
    status: u16,
    body: Json,
    retry_after_ms: Option<u64>,
}

impl Client {
    /// One call to the check API, signed by this identity's OWN key over
    /// `"<METHOD> <path+query>"`. A network failure is `CHECK_UNAVAILABLE`
    /// carrying `ref_`.
    fn check_api(
        &self,
        verb: Verb,
        path: &str,
        body: Option<String>,
        ref_: Option<&str>,
    ) -> Result<ApiAnswer, VarnirError> {
        self.require_api_base_url("wallet checks")?;
        let request: Request =
            self.own_key_signed_request(verb, path, &format!("{} {path}", verb.as_str()), body)?;
        let (response, headers) = self.transport.send_with_headers(&request).map_err(|e| {
            check_error(
                ErrorCode::CheckUnavailable,
                format!("Couldn't reach the check service: {}", e.message),
                None,
                WalletCheckErrorDetails::new(WalletCheckRetry::SameRef, Some("network"), ref_),
            )
        })?;
        let retry_after_ms = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
            .and_then(|(_, value)| value.trim().parse::<f64>().ok())
            .filter(|seconds| seconds.is_finite() && *seconds > 0.0)
            .map(|seconds| (seconds * 1000.0) as u64);
        Ok(ApiAnswer {
            status: response.status,
            body: serde_json::from_str(&response.body).unwrap_or(Json::Null),
            retry_after_ms,
        })
    }

    /// The price of a check and its ref, without reading the chain or
    /// holding anything. Owner-signed, so it says whether the check would be
    /// free.
    pub fn quote_wallet_check(
        &self,
        options: &QuoteWalletCheckOptions,
    ) -> Result<WalletCheckQuote, VarnirError> {
        if options.depth == CheckDepth::Basic
            && (options.multisig || options.premium || options.size != CheckSize::Small)
        {
            return Err(VarnirError::validation(
                "Size, signer recovery and the premium model are Deep dive options.",
            ));
        }
        let mut q = vec![("depth".to_string(), options.depth.as_str().to_string())];
        if options.depth == CheckDepth::Deep {
            q.push(("size".into(), options.size.as_str().into()));
            q.push((
                "multisig".into(),
                if options.multisig { "1" } else { "0" }.into(),
            ));
            q.push((
                "premium".into(),
                if options.premium { "1" } else { "0" }.into(),
            ));
        }
        q.push(("identity".into(), self.identity.clone()));
        let answer = self.check_api(
            Verb::Get,
            &format!("/api/check/quote?{}", query_string(&q)),
            None,
            None,
        )?;
        if answer.status != 200 {
            return Err(wallet_check_failure(
                answer.status,
                &answer.body,
                None,
                answer.retry_after_ms,
            ));
        }
        parse_quote(&answer.body, options)
    }

    /// "My checks", newest first, without report bodies. `limit` 1 to 50
    /// (default 20); page with the returned `next_cursor`.
    pub fn list_wallet_checks(
        &self,
        limit: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<WalletCheckPage, VarnirError> {
        let limit = limit.unwrap_or(20);
        if !(1..=50).contains(&limit) {
            return Err(VarnirError::validation(
                "listWalletChecks: limit must be 1 to 50.",
            ));
        }
        if cursor.is_some_and(|c| !cursor_ok(c)) {
            return Err(VarnirError::validation(
                "listWalletChecks: cursor must be a nextCursor from an earlier page.",
            ));
        }
        let mut q = vec![
            ("identity".to_string(), self.identity.clone()),
            ("limit".to_string(), limit.to_string()),
        ];
        if let Some(cursor) = cursor.filter(|c| !c.is_empty()) {
            q.push(("cursor".into(), cursor.into()));
        }
        let answer = self.check_api(
            Verb::Get,
            &format!("/api/check/reports?{}", query_string(&q)),
            None,
            None,
        )?;
        if answer.status != 200 {
            return Err(wallet_check_failure(
                answer.status,
                &answer.body,
                None,
                answer.retry_after_ms,
            ));
        }
        parse_page(&answer.body, limit)
    }

    fn require_check_id(id: &str, method: &str) -> Result<(), VarnirError> {
        if hex_of(id, 32) {
            Ok(())
        } else {
            Err(VarnirError::validation(format!(
                "{method}: id must be a check id (32 hex)."
            )))
        }
    }

    /// One of this identity's checks with its report, or `None` when there
    /// is none (another identity's check is `None` too).
    pub fn get_wallet_check(&self, id: &str) -> Result<Option<WalletCheckResult>, VarnirError> {
        Self::require_check_id(id, "getWalletCheck")?;
        let path = format!(
            "/api/check/report/{id}?{}",
            query_string(&[("identity".into(), self.identity.clone())])
        );
        let answer = self.check_api(Verb::Get, &path, None, None)?;
        if answer.status == 404 {
            return Ok(None);
        }
        if answer.status != 200 {
            return Err(wallet_check_failure(
                answer.status,
                &answer.body,
                None,
                answer.retry_after_ms,
            ));
        }
        let result = parse_result(&answer.body, None, None, true)?;
        if result.id != id {
            return Err(malformed("the check", None));
        }
        Ok(Some(result))
    }

    /// Turns a check's share link on (a new link replaces the old). The
    /// token is returned once. Only verified, complete reports can be shared.
    pub fn share_wallet_check(&self, id: &str) -> Result<WalletCheckShare, VarnirError> {
        Self::require_check_id(id, "shareWalletCheck")?;
        let body = json!({"owner": self.identity}).to_string();
        let answer = self.check_api(
            Verb::Post,
            &format!("/api/check/report/{id}/share"),
            Some(body),
            None,
        )?;
        if answer.status != 200 {
            return Err(wallet_check_failure(
                answer.status,
                &answer.body,
                None,
                answer.retry_after_ms,
            ));
        }
        parse_share(&answer.body, id)
    }

    /// Turns a check's share link off.
    pub fn revoke_wallet_check_share(&self, id: &str) -> Result<(), VarnirError> {
        Self::require_check_id(id, "revokeWalletCheckShare")?;
        let path = format!(
            "/api/check/report/{id}/share?{}",
            query_string(&[("identity".into(), self.identity.clone())])
        );
        let answer = self.check_api(Verb::Delete, &path, None, None)?;
        if answer.status != 200 {
            return Err(wallet_check_failure(
                answer.status,
                &answer.body,
                None,
                answer.retry_after_ms,
            ));
        }
        if answer.body.get("id").and_then(Json::as_str) != Some(id)
            || answer.body.get("shared") != Some(&Json::Bool(false))
        {
            return Err(malformed("the share change", None));
        }
        Ok(())
    }

    /// Overrides the pause between "hold placed" and "the backend sees it"
    /// retries (1.5 s times the attempt by default). For tests; not part of
    /// the supported API.
    #[doc(hidden)]
    pub fn set_wallet_check_retry_delay(&mut self, delay: Duration) {
        self.wallet_check_retry_delay = delay;
    }

    /// Signs and submits the Varnir.Plans `holdService` credit hold with
    /// this identity's own key.
    fn submit_check_hold(
        &self,
        quote: &WalletCheckQuote,
        ref_: &str,
        not_after: u64,
    ) -> Result<String, VarnirError> {
        let plans = self.require_contract(&self.plans_contract, "plans_contract", "checkWallet")?;
        let config = self.plans_config.clone().unwrap_or_default();
        let owner = Object::new()
            .set("$stream", self.identity.as_str())
            .set("service", "check")
            .set("priceKeys", quote.price_keys.clone())
            .set("credits", quote.price as i64)
            .set("ref", ref_)
            .set("notAfter", not_after as i64);
        let tx = Object::new()
            .set("$contract", plans)
            .set("$namespace", self.namespace.as_str())
            .set("$entry", "holdService")
            .set("$i", Object::new().set("owner", owner))
            .set("$o", Object::new())
            .set("$r", Object::new().set("config", config))
            .set("$expire", self.expire());
        let receipt = self.submit(tx, &self.identity)?;
        if receipt.umid.is_empty() {
            return Err(VarnirError::with_code(
                ErrorCode::OutcomeUnknown,
                "The ledger accepted the credit hold but returned no transaction id.",
            ));
        }
        Ok(receipt.umid)
    }

    /// The TronGrid GET with the proxy fallback: on a 429/403 or a network
    /// error from TronGrid, this and every later read go through the
    /// backend's signed `GET /api/check/chain/<path>`, whose next-page links
    /// are turned back into TronGrid ones.
    fn proxy_fallback<'a>(
        &'a self,
        direct: &'a dyn Fn(&str) -> Result<TronGridAnswer, String>,
        chain: CheckChain,
    ) -> impl Fn(&str) -> Result<TronGridAnswer, String> + 'a {
        let via_proxy = AtomicBool::new(false);
        move |url: &str| {
            if !via_proxy.load(Ordering::SeqCst) {
                if let Ok(answer) = direct(url) {
                    if answer.status != 429 && answer.status != 403 {
                        return Ok(answer);
                    }
                }
                via_proxy.store(true, Ordering::SeqCst);
            }
            let (path, query) = path_and_query(url).ok_or_else(|| "not a URL".to_string())?;
            let mut params = parse_query(&query);
            set_param(&mut params, "identity", &self.identity);
            if chain != CheckChain::Tron {
                set_param(&mut params, "chain", chain.as_str());
            }
            let proxied = format!("/api/check/chain{path}?{}", query_string(&params));
            let request = self
                .own_key_signed_request(Verb::Get, &proxied, &format!("GET {proxied}"), None)
                .map_err(|e| e.message)?;
            let (response, _) = self
                .transport
                .send_with_headers(&request)
                .map_err(|e| e.message)?;
            if !(200..300).contains(&response.status) {
                return Ok(TronGridAnswer {
                    status: response.status,
                    body: None,
                });
            }
            let mut body: Option<Json> = serde_json::from_str(&response.body).ok();
            if let Some(links) = body
                .as_mut()
                .and_then(|b| b.get_mut("meta"))
                .and_then(|m| m.get_mut("links"))
                .and_then(Json::as_object_mut)
            {
                if let Some(Json::String(next)) = links.get("next").cloned() {
                    let rewritten = path_and_query(&next).and_then(|(next_path, next_query)| {
                        let rest = next_path.strip_prefix("/api/check/chain/")?;
                        let mut params = parse_query(&next_query);
                        params.retain(|(k, _)| k != "chain" && k != "identity");
                        let search = if params.is_empty() {
                            String::new()
                        } else {
                            format!("?{}", query_string(&params))
                        };
                        Some(format!("{}/{rest}{search}", chain.trongrid()))
                    });
                    match rewritten {
                        Some(next) => {
                            links.insert("next".into(), Json::String(next));
                        }
                        None => {
                            links.remove("next");
                        }
                    }
                }
            }
            Ok(TronGridAnswer {
                status: response.status,
                body,
            })
        }
    }

    /// Checks a TRON wallet before you pay it: quotes, reads the address's
    /// recent history from TronGrid from this host (keyless and paced; the
    /// backend's signed proxy when TronGrid rate-limits), re-quotes a Deep
    /// dive at the size found, pays with a Varnir.Plans credit hold signed by
    /// this identity's own key (not for a free check), posts the upload and
    /// returns the report with its Safety Score. Nothing is charged unless
    /// the report is stored; a failed check releases its hold.
    ///
    /// **Idempotent by `ref_`.** Every error after the quote carries it in
    /// `wallet_check.ref_`; passing it back resumes that same check and
    /// never charges twice.
    ///
    /// Needs [`crate::ClientOptions::plans_contract`] and `plans_config`
    /// (`CHECK_NOT_ENABLED` before anything is sent otherwise). The Safety
    /// Score is an internal indicator, not advice; show the result's
    /// `disclaimer` with it.
    ///
    /// NOT PINNED past the first quote; see the module documentation.
    pub fn check_wallet(
        &self,
        mut options: CheckWalletOptions,
    ) -> Result<WalletCheckResult, VarnirError> {
        let is_cancelled = |options: &CheckWalletOptions| {
            options
                .cancel
                .as_ref()
                .is_some_and(|c| c.load(Ordering::SeqCst))
        };
        if is_cancelled(&options) {
            return Err(cancelled(None));
        }
        if !plans_configured(self.plans_contract.as_deref(), self.plans_config.as_deref()) {
            return Err(check_error(
                ErrorCode::CheckNotEnabled,
                "Wallet checks are not set up for this network: ClientOptions::plans_contract and plans_config \
                 (Varnir.Plans and its config stream) are needed.",
                None,
                WalletCheckErrorDetails::new(WalletCheckRetry::Never, None, None),
            ));
        }
        // Validation, before anything is sent.
        let fail = |m: &str| Err(VarnirError::validation(format!("checkWallet: {m}")));
        if !is_tron_address(&options.address) {
            return fail("address must be a TRON address (base58check, starts with T).");
        }
        if options.max_price.is_some_and(|p| p < 1) {
            return fail("maxPrice must be a whole number of credits, 1 or more.");
        }
        let from_ref = match options.ref_.as_deref() {
            None => None,
            Some(r) => {
                let Some(parsed) = parse_check_ref(r) else {
                    return fail(
                        "ref must be the ref of an earlier check (err.ref or result.ref).",
                    );
                };
                if let Some(depth) = options.depth.filter(|d| *d != parsed.depth) {
                    return fail(&format!(
                        "ref was quoted for a {} check, not {}.",
                        parsed.depth.as_str(),
                        depth.as_str()
                    ));
                }
                if options.premium.is_some_and(|p| p != parsed.premium) {
                    return fail("ref was quoted with a different premium option.");
                }
                Some(parsed)
            }
        };
        if options.premium == Some(true) && options.depth.unwrap_or_default() != CheckDepth::Deep {
            return fail("premium is a Deep dive option.");
        }
        let depth = from_ref
            .map(|r| r.depth)
            .or(options.depth)
            .unwrap_or_default();
        let premium = from_ref
            .map(|r| r.premium)
            .or(options.premium)
            .unwrap_or(false);
        let mut progress = options.on_progress.take();
        let mut report = |p: CheckWalletProgress| {
            if let Some(f) = progress.as_mut() {
                f(p);
            }
        };
        let guard = |price: u64, ref_: Option<&str>| match options.max_price {
            Some(max) if price > max => {
                let mut details = WalletCheckErrorDetails::new(WalletCheckRetry::Never, None, ref_);
                details.price = Some(price);
                details.max_price = Some(max);
                Err(check_error(
                    ErrorCode::PriceTooHigh,
                    format!("This check costs {price} credits, above your maxPrice of {max}. Nothing was charged."),
                    None,
                    details,
                ))
            }
            _ => Ok(()),
        };

        // 1. Quote. A retry prices its own ref's terms; a new Deep dive
        //    guesses small and single-key first.
        report(CheckWalletProgress::Quote);
        let first = match from_ref {
            Some(r) => QuoteWalletCheckOptions {
                depth: r.depth,
                size: r.size,
                multisig: r.multisig,
                premium: r.premium,
            },
            None => QuoteWalletCheckOptions {
                depth,
                size: CheckSize::Small,
                multisig: false,
                premium,
            },
        };
        let mut quote = self.quote_wallet_check(&first)?;
        if from_ref.is_none() && quote.free_eligible != Some(true) {
            guard(quote.price, None)?;
        }
        if is_cancelled(&options) {
            return Err(cancelled(None));
        }

        // 2. Read the chain from this host.
        let default_fetch = direct_fetch();
        let direct: &dyn Fn(&str) -> Result<TronGridAnswer, String> = match options.fetch.as_ref() {
            Some(f) => f.as_ref(),
            None => &default_fetch,
        };
        let fetch = self.proxy_fallback(direct, options.chain);
        let mut read_progress = |p: ReadProgress| report(CheckWalletProgress::Read(p));
        let now = now_ms;
        let sleep = |ms: i64| std::thread::sleep(Duration::from_millis(ms.max(0) as u64));
        let upload = {
            let mut deps = TronFetchDeps {
                fetch: &fetch,
                now: &now,
                sleep: &sleep,
                cancel: options.cancel.as_deref(),
                on_progress: Some(&mut read_progress),
                chain: options.chain,
                options: options.fetch_options,
            };
            fetch_tron_upload(&options.address, depth, &mut deps)
        };
        let upload = match upload {
            Ok(upload) => upload,
            Err(_) if is_cancelled(&options) => return Err(cancelled(options.ref_.as_deref())),
            Err(message) => {
                return Err(check_error(
                    ErrorCode::CheckUnavailable,
                    message,
                    None,
                    WalletCheckErrorDetails::new(
                        WalletCheckRetry::SameRef,
                        Some("chain_read"),
                        options.ref_.as_deref(),
                    ),
                ))
            }
        };
        if is_cancelled(&options) {
            return Err(cancelled(options.ref_.as_deref()));
        }

        // 3. A new Deep dive is priced by what the read found.
        if from_ref.is_none() && depth == CheckDepth::Deep {
            let size = size_for(&upload);
            let multisig = is_multi_key_account(&upload["account"]);
            if size != quote.size || multisig != quote.multisig {
                quote = self.quote_wallet_check(&QuoteWalletCheckOptions {
                    depth,
                    size,
                    multisig,
                    premium,
                })?;
            }
        }
        let ref_ = options.ref_.clone().unwrap_or_else(|| quote.ref_.clone());
        let not_after = from_ref.map(|r| r.not_after).unwrap_or(quote.not_after);

        let mut held = false;
        let hold = |report: &mut dyn FnMut(CheckWalletProgress)| -> Result<(), VarnirError> {
            guard(quote.price, Some(&ref_))?;
            if is_cancelled(&options) {
                return Err(cancelled(Some(&ref_)));
            }
            report(CheckWalletProgress::Hold {
                ref_: ref_.clone(),
                credits: quote.price,
            });
            if let Err(e) = self.submit_check_hold(&quote, &ref_, not_after) {
                // A retry whose ref was already captured or released: the
                // run's stored answer is the backend's to give.
                let settled =
                    from_ref.is_some() && e.message.to_lowercase().contains("was already settled");
                if !settled {
                    return Err(hold_failure(&e, &ref_));
                }
            }
            Ok(())
        };

        // 4. The hold (skipped while free; a retry posts first).
        if from_ref.is_none() && quote.free_eligible != Some(true) {
            hold(&mut report)?;
            held = true;
        }

        // 5. Run. A missing hold is placed once; a just-placed hold may take
        //    a moment to be visible to the backend.
        let mut body = Map::new();
        body.insert("owner".into(), Json::String(self.identity.clone()));
        body.insert("depth".into(), Json::String(depth.as_str().into()));
        body.insert("ref".into(), Json::String(ref_.clone()));
        body.insert("upload".into(), upload);
        if let Some(refresh) = options.refresh {
            body.insert("refresh".into(), Json::Bool(refresh));
        }
        let body_text = Json::Object(body).to_string();
        let mut attempt = 0u32;
        loop {
            if is_cancelled(&options) {
                return Err(cancelled(Some(&ref_)));
            }
            report(CheckWalletProgress::Check { ref_: ref_.clone() });
            let answer = self.check_api(
                Verb::Post,
                "/api/check",
                Some(body_text.clone()),
                Some(&ref_),
            )?;
            if answer.status == 200 || answer.status == 202 {
                let result =
                    parse_result(&answer.body, Some(&options.address), Some(&ref_), false)?;
                if answer.status == 202 || result.charge_pending {
                    let mut details =
                        WalletCheckErrorDetails::new(WalletCheckRetry::SameRef, None, Some(&ref_));
                    let message =
                        format!("The check {} is done, but the charge is still being taken. Retry with the same ref.", result.id);
                    details.result = Some(result);
                    return Err(check_error(
                        ErrorCode::ChargePending,
                        message,
                        Some(answer.status),
                        details,
                    ));
                }
                return Ok(result);
            }
            let missing = answer.status == 409
                && answer.body.get("error").and_then(Json::as_str) == Some("hold_missing");
            if missing && !held {
                hold(&mut report)?;
                held = true;
                attempt += 1;
                continue;
            }
            if missing && attempt < 3 {
                std::thread::sleep(self.wallet_check_retry_delay * (attempt + 1));
                attempt += 1;
                continue;
            }
            return Err(wallet_check_failure(
                answer.status,
                &answer.body,
                Some(&ref_),
                answer.retry_after_ms,
            ));
        }
    }
}
