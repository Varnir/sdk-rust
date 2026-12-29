//! Varnir's stable error vocabulary.

use std::fmt;

/// The stable codes. The STRING values cross a process boundary and are
/// matched on by callers in every language, so they are the contract - not
/// the Rust variant names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    InsufficientBalance,
    NotOwner,
    AlreadySettled,
    Expired,
    TreasuryGated,
    ContractRejected,
    NotFound,
    Validation,
    NodeUnreachable,

    PolicyPerTxExceeded,
    PolicyAssetDenied,
    PolicyRecipientDenied,
    PolicyPeriodCapExceeded,
    PolicyCosignRequired,
    ScopeDenied,

    /// The repeat-payment guard's own refusal: an identical payment (same
    /// sender, asset, amount, recipient and ref) was already sent within the
    /// last 10 minutes. `VarnirError::prior_umid`/`prior_at` carry the prior
    /// payment's identity.
    RepeatPayment,

    /// The transaction COMMITTED (`VarnirError::committed_umid`) but what it
    /// created could not be read back in time, so whether it moved money or
    /// is held for co-sign is not known yet. Never resend: confirm first.
    OutcomeUnknown,

    /// An off-ledger plan cap refused a create (the gateway's `plan_limit`
    /// body). Not retryable as-is: free up room or change plan first.
    PlanLimit,

    /// The next four are raised by the SDK itself, before anything is signed,
    /// by a tenant-tagged transfer (`Client::transfer_on_ledger_for_tenant`).
    /// None comes from the ledger, so none is reachable through
    /// `classify_rejection`.
    ///
    /// No usable membership record (`tm`) for that tenant: never joined, a
    /// record that is not this member's, or one the tenant revoked.
    TenantNotMember,
    /// No longer returned: there is no membership lease (2026-11-30). Kept for
    /// code that matches on it.
    TenantMembershipExpired,
    /// The tenant signs every transfer itself (`live` signing, or no signing
    /// mode at all), so its own key must sign: send through its gateway.
    TenantNeedsGateway,
    /// The tenant master, a sub-tenant's parent or this identity's own stream
    /// could not be read off the ledger nodes (not found, or fewer than the
    /// quorum agreed). Never a verdict on membership. Retryable.
    TenantReadFailed,

    /// The new-recipient withdrawal hold (`crate::holds`). A payment held for
    /// 24 hours because it is this identity's first to that recipient:
    /// `VarnirError::hold` names it.
    WithdrawalHeld,
    /// A speed-up code that is not a code at all, refused before anything is
    /// sent (no attempt used), or the ledger refusing one.
    HoldCodeInvalid,
    /// Five wrong codes: speed-up is locked and the hold runs its 24 hours.
    HoldSpeedupLocked,
    /// Speeding up a hold, or turning the protection off, needs the
    /// identity's owner key (stake 100).
    HoldOwnerKeyRequired,
    /// The hold is no longer `held`: already released or cancelled.
    HoldNotActive,

    /// Wallet checks (`crate::wallet_check`). Each carries
    /// `VarnirError::wallet_check` with the server's own code, the ref and
    /// what to do next. This one: checks are off (paused, not on this network
    /// or plan, or no Plans ids configured).
    CheckNotEnabled,
    /// The credit balance cannot cover the hold. Nothing was charged.
    InsufficientCredits,
    /// The quote (its ref or hold) is past its window, or the price moved.
    QuoteExpired,
    /// The hold was refused or does not match, or the payment failed.
    HoldRejected,
    /// The quote is above `max_price`. Nothing was held or charged.
    PriceTooHigh,
    /// The backend refused the chain data this host read.
    UploadRejected,
    /// Too many requests.
    RateLimited,
    /// The report is stored but the charge is still being taken.
    ChargePending,
    /// The service, the ledger or the network failed or answered something
    /// malformed. Retry with the same ref.
    CheckUnavailable,
}

impl ErrorCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InsufficientBalance => "INSUFFICIENT_BALANCE",
            Self::NotOwner => "NOT_OWNER",
            Self::AlreadySettled => "ALREADY_SETTLED",
            Self::Expired => "EXPIRED",
            Self::TreasuryGated => "TREASURY_GATED",
            Self::ContractRejected => "CONTRACT_REJECTED",
            Self::NotFound => "NOT_FOUND",
            Self::Validation => "VALIDATION",
            Self::NodeUnreachable => "NODE_UNREACHABLE",
            Self::PolicyPerTxExceeded => "POLICY_PER_TX_EXCEEDED",
            Self::PolicyAssetDenied => "POLICY_ASSET_DENIED",
            Self::PolicyRecipientDenied => "POLICY_RECIPIENT_DENIED",
            Self::PolicyPeriodCapExceeded => "POLICY_PERIOD_CAP_EXCEEDED",
            Self::PolicyCosignRequired => "POLICY_COSIGN_REQUIRED",
            Self::ScopeDenied => "SCOPE_DENIED",
            Self::RepeatPayment => "REPEAT_PAYMENT",
            Self::OutcomeUnknown => "OUTCOME_UNKNOWN",
            Self::PlanLimit => "PLAN_LIMIT",
            Self::TenantNotMember => "TENANT_NOT_MEMBER",
            Self::TenantMembershipExpired => "TENANT_MEMBERSHIP_EXPIRED",
            Self::TenantNeedsGateway => "TENANT_NEEDS_GATEWAY",
            Self::TenantReadFailed => "TENANT_READ_FAILED",
            Self::WithdrawalHeld => "WITHDRAWAL_HELD",
            Self::HoldCodeInvalid => "HOLD_CODE_INVALID",
            Self::HoldSpeedupLocked => "HOLD_SPEEDUP_LOCKED",
            Self::HoldOwnerKeyRequired => "HOLD_OWNER_KEY_REQUIRED",
            Self::HoldNotActive => "HOLD_NOT_ACTIVE",
            Self::CheckNotEnabled => "CHECK_NOT_ENABLED",
            Self::InsufficientCredits => "INSUFFICIENT_CREDITS",
            Self::QuoteExpired => "QUOTE_EXPIRED",
            Self::HoldRejected => "HOLD_REJECTED",
            Self::PriceTooHigh => "PRICE_TOO_HIGH",
            Self::UploadRejected => "UPLOAD_REJECTED",
            Self::RateLimited => "RATE_LIMITED",
            Self::ChargePending => "CHARGE_PENDING",
            Self::CheckUnavailable => "CHECK_UNAVAILABLE",
        }
    }

    /// Whether this is a spend-policy refusal - the key was bounded, not
    /// broken. Worth distinguishing: a policy refusal is the system working.
    pub fn is_policy(&self) -> bool {
        matches!(
            self,
            Self::PolicyPerTxExceeded
                | Self::PolicyAssetDenied
                | Self::PolicyRecipientDenied
                | Self::PolicyPeriodCapExceeded
                | Self::PolicyCosignRequired
                | Self::ScopeDenied
        )
    }
}

/// A Varnir failure carrying a stable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VarnirError {
    pub code: ErrorCode,
    /// The underlying text, kept verbatim. A classifier that discarded it
    /// would leave a caller unable to see what the ledger actually said.
    pub message: String,
    /// True when the same call may be made again without checking anything:
    /// a read nobody answered, or a failure before anything was sent. False
    /// on `NODE_UNREACHABLE` from a submitted write: a node may have
    /// committed it and lost the reply, and calling again signs a new
    /// transaction, which can pay twice.
    pub retryable: bool,
    /// The HTTP status a gateway answered with, when this came from a
    /// status-checked read (`Transport::get_checked`) rather than from the
    /// ledger or a validation failure - `Client::send`'s wallet-by-address
    /// lookup uses it to tell "not a Varnir address" (404) apart from a real
    /// outage. `None` for every other `VarnirError`: purely additive, so an
    /// existing `match error.code` is unaffected.
    pub status: Option<u16>,
    /// Set only when `code` is `ErrorCode::RepeatPayment`: the prior
    /// payment's umid and ISO time, parsed from the refusal message. `None`
    /// otherwise.
    pub prior_umid: Option<String>,
    pub prior_at: Option<String>,
    /// True when this came from `Client::submit`'s node failover and an
    /// EARLIER node in that same call failed at the transport level
    /// (connect error, timeout, or an unreadable/non-JSON reply) before
    /// this rejection arrived. That earlier node may have COMMITTED the
    /// transaction and only lost the reply, in which case this
    /// "rejection" may be the next node refusing a duplicate or a
    /// now-stale stream position - the money may already have moved. A
    /// caller must then treat the outcome as unknown, not as a clean
    /// refusal it can edit and retry. `false` for every VarnirError not
    /// built from `read_ledger_response`.
    ///
    /// Also true, with no transport failure, for an answer that does not say
    /// whether the transaction committed: "Result not confirmed",
    /// "Transaction Expired", "Transaction Exists", "Could not check whether
    /// ...", no commits with no errors, or a reply with no `$summary`.
    pub after_transport_failure: bool,
    /// What the node said when it refused, or when its answer did not decide
    /// the transaction. Read through [`VarnirError::umid`] and
    /// [`VarnirError::errors`]. Boxed, as `hold` is.
    pub answer: Option<Box<LedgerAnswer>>,
    /// Set only when `code` is `ErrorCode::OutcomeUnknown`: the transaction
    /// that committed but whose result was not yet readable.
    pub committed_umid: Option<String>,
    /// Set only when `code` is `ErrorCode::WithdrawalHeld`: which hold, and
    /// when it ends by itself.
    pub hold: Option<Box<HeldPayment>>,
    /// Set only on a wallet-check error: the server's code, the ref and the
    /// retry guidance. `status` carries the HTTP status.
    pub wallet_check: Option<Box<crate::wallet_check::WalletCheckErrorDetails>>,
    /// What an invoice call adds: the next free amount the SDK worked out for an
    /// `INVOICE_AMOUNT_TAKEN` refusal (never read from message text), and the wallet a failing
    /// `create_invoice` had claimed. Read through [`VarnirError::next_free_amount`]
    /// and [`VarnirError::wallet_id`]. Boxed, as `hold` is: this struct is
    /// returned by value from nearly everything, and the deep-nesting vectors
    /// recurse through it.
    pub invoice: Option<Box<InvoiceErrorDetails>>,
}

/// The parts of a node's uncommitted answer a [`VarnirError`] carries beside
/// its message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LedgerAnswer {
    pub umid: Option<String>,
    pub errors: Vec<String>,
}

/// The invoice-specific part of a [`VarnirError`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InvoiceErrorDetails {
    /// Set only where the SDK computed the next free amount itself from an
    /// agreed wallet read (raw units).
    pub next_free_amount: Option<String>,
    /// Set by `Client::create_invoice` when the failing call had claimed a
    /// wallet: its id, so the caller can look at it and pass it as `wallet_id`
    /// on a retry.
    pub wallet_id: Option<String>,
    /// Set by `Client::create_invoice` on `ALREADY_SETTLED`: the invoice the
    /// retry token already made (paid, cancelled or expired now).
    pub invoice_id: Option<String>,
}

/// A held payment a `WITHDRAWAL_HELD` error names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldPayment {
    /// The hold's id (what `Client::speed_up_transfer` and
    /// `cancel_held_transfer` take), when known.
    pub id: Option<String>,
    /// When the hold ends by itself (ISO), from the hold or the refusal
    /// message, when known.
    pub until: Option<String>,
}

impl HeldPayment {
    fn from_message(code: ErrorCode, message: &str) -> Option<Box<Self>> {
        if code != ErrorCode::WithdrawalHeld {
            return None;
        }
        Some(Box::new(Self { id: None, until: parse_held_until(message) }))
    }
}

impl VarnirError {
    /// Every field at its "nothing known" value.
    fn blank(code: ErrorCode, message: String) -> Self {
        Self {
            invoice: None,
            code,
            message,
            retryable: false,
            status: None,
            prior_umid: None,
            prior_at: None,
            after_transport_failure: false,
            answer: None,
            committed_umid: None,
            hold: None,
            wallet_check: None,
        }
    }

    pub fn validation(message: impl Into<String>) -> Self {
        Self::blank(ErrorCode::Validation, message.into())
    }

    /// A failure whose code the caller already knows - a 404 from a
    /// gateway, a proposal that is already settled. Only transport failures
    /// are retryable, so this never marks one.
    pub fn with_code(code: ErrorCode, message: impl Into<String>) -> Self {
        let message = message.into();
        Self {
            retryable: matches!(code, ErrorCode::NodeUnreachable | ErrorCode::TenantReadFailed),
            hold: HeldPayment::from_message(code, &message),
            ..Self::blank(code, message)
        }
    }

    pub fn unreachable(message: impl Into<String>) -> Self {
        Self { retryable: true, ..Self::blank(ErrorCode::NodeUnreachable, message.into()) }
    }

    /// Sets [`Self::retryable`] on a transport failure, for the callers that
    /// know whether repeating the call is safe. Any other error is unchanged.
    pub(crate) fn repeat_safe(mut self, safe: bool) -> Self {
        if self.code == ErrorCode::NodeUnreachable {
            self.retryable = safe;
        }
        self
    }

    /// A status-checked gateway read (`Transport::get_checked`) that every
    /// gateway answered with a non-2xx status - the LAST one seen, carried
    /// in `.status` (so 500-then-404 reports as 404, "not found", not as a
    /// generic outage). 404 classifies as `NotFound`; any other status as
    /// `ContractRejected`, the same honest-fallback bucket a bare non-2xx
    /// answer gets elsewhere - neither is a ledger rejection, but nothing
    /// more specific is known about it either.
    pub fn gateway_status(status: u16, message: impl Into<String>) -> Self {
        let code = if status == 404 { ErrorCode::NotFound } else { ErrorCode::ContractRejected };
        Self { status: Some(status), ..Self::blank(code, message.into()) }
    }

    /// Builds an error from a ledger rejection string.
    pub fn from_rejection(message: impl Into<String>) -> Self {
        Self::from_rejection_after(message, false)
    }

    /// [`Self::from_rejection`], additionally stamping
    /// [`Self::after_transport_failure`] - `Client::submit`'s node loop, the
    /// only caller that knows whether an earlier node in the same call
    /// failed at the transport level before this rejection arrived.
    pub fn from_rejection_after(message: impl Into<String>, after_transport_failure: bool) -> Self {
        let message = message.into();
        let code = classify_rejection(&message);
        let (prior_umid, prior_at) = if code == ErrorCode::RepeatPayment {
            match parse_repeat_refusal(&message) {
                Some((umid, at)) => (Some(umid), Some(at)),
                None => (None, None),
            }
        } else {
            (None, None)
        };
        Self {
            hold: HeldPayment::from_message(code, &message),
            // Only transport failures are worth retrying unchanged; a contract
            // that refused will refuse the same transaction again.
            retryable: code == ErrorCode::NodeUnreachable,
            prior_umid,
            prior_at,
            after_transport_failure,
            ..Self::blank(code, message)
        }
    }

    pub fn is_policy(&self) -> bool {
        self.code.is_policy()
    }

    /// The transaction to look up, when an undecided answer names it (the new
    /// umid when the node resent it under one). Not finding it does not prove
    /// that nothing committed.
    pub fn umid(&self) -> Option<&str> {
        self.answer.as_deref().and_then(|answer| answer.umid.as_deref())
    }

    /// Every error the node gave with a rejection, in its order. Empty when
    /// this did not come from a node's answer.
    pub fn errors(&self) -> &[String] {
        self.answer.as_deref().map_or(&[], |answer| &answer.errors)
    }

    /// The next free amount (raw units) an `INVOICE_AMOUNT_TAKEN <n>` refusal
    /// names, else `None`.
    pub fn next_free_amount(&self) -> Option<&str> {
        self.invoice.as_deref().and_then(|details| details.next_free_amount.as_deref())
    }

    /// The wallet a failing `Client::create_invoice` had claimed, else `None`:
    /// pass it as `wallet_id` on a retry.
    pub fn wallet_id(&self) -> Option<&str> {
        self.invoice.as_deref().and_then(|details| details.wallet_id.as_deref())
    }

    /// Records the next free amount the SDK computed ITSELF. Never from a
    /// node's message text, which one unauthenticated node can write.
    pub(crate) fn set_next_free_amount(&mut self, amount: String) {
        self.invoice.get_or_insert_with(Box::default).next_free_amount = Some(amount);
    }

    pub(crate) fn set_wallet_id(&mut self, wallet_id: String) {
        self.invoice.get_or_insert_with(Box::default).wallet_id = Some(wallet_id);
    }

    /// The invoice an `ALREADY_SETTLED` from `Client::create_invoice` names:
    /// the one this retry token already made, no longer open. Else `None`.
    pub fn invoice_id(&self) -> Option<&str> {
        self.invoice.as_deref().and_then(|details| details.invoice_id.as_deref())
    }

    pub(crate) fn set_invoice_id(&mut self, invoice_id: String) {
        self.invoice.get_or_insert_with(Box::default).invoice_id = Some(invoice_id);
    }

    /// The transaction `umid` COMMITTED, but its outcome could not be read
    /// back. Never retryable: a resend could move the money twice.
    pub fn outcome_unknown(umid: impl Into<String>, message: impl Into<String>) -> Self {
        Self { committed_umid: Some(umid.into()), ..Self::with_code(ErrorCode::OutcomeUnknown, message) }
    }
}

impl fmt::Display for VarnirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for VarnirError {}

/// Maps a ledger rejection string to a stable code.
///
/// THE ORDER OF THESE CHECKS IS LOAD-BEARING, and every ordering constraint
/// below was paid for in an earlier port. Anything unrecognised becomes
/// `ContractRejected` - the honest answer, rather than a guess that sends a
/// caller to fix the wrong thing.
///
/// Kept semantically aligned with the other six ports. A code that means one
/// thing in Rust and another in Python is worse than no code.
pub fn classify_rejection(message: &str) -> ErrorCode {
    let m = message.to_lowercase();
    let has = |needle: &str| m.contains(needle);

    // REPEAT_PAYMENT: the repeat-payment guard. This port has no
    // IDENTITY_RECOVERED classification (checked separately, by substring,
    // against the raw error - see `is_recovered_identity_refusal` in
    // client.rs), so this check runs FIRST, matching the Python, .NET and
    // Kotlin ports' ordering for a port in that shape.
    if parse_repeat_refusal(message).is_some() {
        return ErrorCode::RepeatPayment;
    }

    // The new-recipient hold. Before ALREADY_SETTLED ("hold already
    // cancelled" would otherwise land in its `already cancel` match) and
    // before NOT_OWNER. NOT PINNED: core.json's classify cases carry no hold
    // message; transcribed from errors.ts classifyHoldMessage.
    if let Some(code) = classify_hold_message(&m) {
        return code;
    }

    // TREASURY_GATED before ALREADY_SETTLED: "approval mismatched" would
    // otherwise read as a settled state when it is an authority problem.
    if (has("treasury") && has("gated"))
        || has("approval mismatched")
        || has("cannot verify your own proposal")
        || has("verifier key cannot raise")
    {
        return ErrorCode::TreasuryGated;
    }

    if has("already filled")
        || has("already fully filled")
        || has("order already")
        || has("approved already")
        // The void lifecycle: a second void, and a confirm of a voided
        // proposal. Terminal in the same way "approved already" is.
        || has("voided already")
        || has("proposal voided")
        || has("already signed")
        || has("already settled")
        || has("already cancel")
        // onboard is idempotent: an existing stream name is a success, not a
        // failure, so it buckets as already-settled rather than rejected.
        || has("stream name exists")
    {
        return ErrorCode::AlreadySettled;
    }

    // Note the contract's own "to low" typo - matched as written, not as meant.
    if has("part-balance") || has("balance to low") || has("balance too low") {
        return ErrorCode::InsufficientBalance;
    }

    // Spend-policy rejections carry the code verbatim as the reject string, so
    // they precede the generic authority and fallback buckets.
    for (needle, code) in [
        ("policy_per_tx_exceeded", ErrorCode::PolicyPerTxExceeded),
        ("policy_asset_denied", ErrorCode::PolicyAssetDenied),
        ("policy_recipient_denied", ErrorCode::PolicyRecipientDenied),
        ("policy_period_cap_exceeded", ErrorCode::PolicyPeriodCapExceeded),
        ("policy_cosign_required", ErrorCode::PolicyCosignRequired),
    ] {
        if has(needle) {
            return code;
        }
    }

    if has("off-ledger key") {
        return ErrorCode::NotOwner;
    }

    if has("scope_denied") || (has("does not have the") && has("permission")) {
        return ErrorCode::ScopeDenied;
    }

    // BEFORE the NOT_OWNER block, and that placement is the point.
    // Activeledger 4.8.0 rejects a lapsed AUTHORITY with 1235 "Signature
    // Expired", distinct from the 1220 "Signature Incorrect" it raises for a
    // key that is not yours. Bucketing them together would tell a caller
    // "that is not your key" about a key that IS theirs and worked yesterday -
    // sending them to re-provision when they need to re-date.
    if has("signature expired") {
        return ErrorCode::Expired;
    }

    if has("stake permission")
        || has("incorrect signing key")
        || has("afx missing")
        || has("read-only and cannot")
        || has("no owner found")
        || has("no contract authority")
        || has("no authority to void")
        // The repeat-payment guard's override: only the stake-100 owner key
        // may set repeat:true.
        || has("repeat override needs the owner key")
    {
        return ErrorCode::NotOwner;
    }

    if has("has expired")
        || has("order expired")
        || has("proposal expired")
        // scanner-web's REST refusal for an authority whose `expire` is
        // present but unparseable. It is ABOUT expiry, so the generic bucket
        // would tell a caller nothing about why a key they believe is live was
        // refused.
        || has("expiry could not be read")
    {
        return ErrorCode::Expired;
    }

    if has("is not a treasury proposal")
        || has("not a proposal")
        || has("proposal mismatched")
        || has("unknown token")
    {
        return ErrorCode::NotFound;
    }

    if has("is not in the token registry")
        || has("is missing $stream")
        || has("must be a decimal integer")
        || has("decimal integer string")
        || has("missing proposal to void")
        // The repeat-payment guard's own malformed-input checks.
        || has("invalid repeat flag")
        || has("invalid payment ref")
    {
        return ErrorCode::Validation;
    }

    ErrorCode::ContractRejected
}

/// Which hold code a lower-cased rejection message names, if any.
///
/// Varnir.CryptoTransfer prefixes each hold refusal with its code
/// (`HOLD_CODE_INVALID: invalid speed-up code`), which is what matches first;
/// the wording checks stay for older or hand-written messages. The reference's
/// patterns are regular expressions; these are the same tests written as
/// substring scans, since this SDK carries no regex engine.
fn classify_hold_message(m: &str) -> Option<ErrorCode> {
    let has = |needle: &str| m.contains(needle);
    if has("hold_owner_key_required") || owner_key_wording(m) {
        return Some(ErrorCode::HoldOwnerKeyRequired);
    }
    if has("hold_speedup_locked")
        || ["speed-up locked", "speedup locked", "speed-up is locked", "speedup is locked"].iter().any(|n| has(n))
    {
        return Some(ErrorCode::HoldSpeedupLocked);
    }
    if has("hold_code_invalid")
        || [
            "invalid hold code",
            "invalid speed-up code",
            "invalid speedup code",
            "hold code invalid",
            "hold code is invalid",
            "speed-up code invalid",
            "speed-up code is invalid",
            "speedup code invalid",
            "speedup code is invalid",
        ]
        .iter()
        .any(|n| has(n))
    {
        return Some(ErrorCode::HoldCodeInvalid);
    }
    if has("hold_not_active")
        || [
            "hold not active",
            "hold is not active",
            "hold already released",
            "hold already cancel",
            "hold was already released",
            "hold was already cancel",
        ]
        .iter()
        .any(|n| has(n))
    {
        return Some(ErrorCode::HoldNotActive);
    }
    if has("withdrawal_held") || parse_held_until(m).is_some() || has("withdrawal held") || has("withdrawal is held") {
        return Some(ErrorCode::WithdrawalHeld);
    }
    None
}

/// `(speed-?up|holdrelease|release|turn\w* (?:it )?off|disabl\w*|holdconfig)[^.]{0,60}needs? the owner key`,
/// as a scan: one of those words, then at most 60 characters with no `.`,
/// then "need(s) the owner key".
fn owner_key_wording(m: &str) -> bool {
    ["needs the owner key", "need the owner key"].iter().any(|needle| {
        m.match_indices(needle).any(|(at, _)| {
            let before = &m[..at];
            let tail = before.rsplit('.').next().unwrap_or("");
            ["speed-up", "speedup", "release", " off", "disabl", "holdconfig"].iter().any(|word| {
                tail.rfind(word).is_some_and(|found| tail[found + word.len()..].chars().count() <= 60)
            })
        })
    })
}

/// The ISO release time a `WITHDRAWAL_HELD` refusal names
/// (`(withdrawal|transfer|payment) held until <ISO>`, case-insensitive), or
/// `None`.
pub fn parse_held_until(message: &str) -> Option<String> {
    for word in ["withdrawal", "transfer", "payment"] {
        let mut from = 0;
        while let Some(found) = find_ci(&message[from..], word) {
            let at = from + found + word.len();
            from = at;
            let rest = &message[at..];
            let Some(rest) = strip_ws_word(rest, "held") else { continue };
            let Some(rest) = strip_ws_word(rest, "until") else { continue };
            let trimmed = rest.trim_start();
            if trimmed.len() == rest.len() {
                continue;
            }
            if let Some(stamp) = match_iso_timestamp(trimmed) {
                return Some(stamp.to_string());
            }
        }
    }
    None
}

/// `\s+<word>` at the start of `s` (case-insensitive), returning what follows.
fn strip_ws_word<'a>(s: &'a str, word: &str) -> Option<&'a str> {
    let trimmed = s.trim_start();
    if trimmed.len() == s.len() {
        return None;
    }
    let head = trimmed.get(..word.len())?;
    head.eq_ignore_ascii_case(word).then(|| &trimmed[word.len()..])
}

/// Extracts `(prior_umid, prior_at)` from a REPEAT_PAYMENT refusal message,
/// mirroring the TypeScript reference's `REPEAT_PAYMENT_PATTERN` exactly -
/// same two capture groups, case-insensitive, unanchored - without pulling
/// in the `regex` crate, which this SDK does not otherwise depend on.
///
/// Hand-written rather than a dependency: `regex` is a `deny.toml`-sized
/// addition for one pattern, and the shape here (a fixed literal, a
/// non-whitespace run, another fixed literal, then a rigidly-shaped
/// timestamp) is simple enough to scan by hand and pin against the shared
/// vectors, the same way this SDK's other hand-rolled parsers are.
pub fn parse_repeat_refusal(message: &str) -> Option<(String, String)> {
    const NEEDLE: &str = "repeat payment: identical to ";
    let start = find_ci(message, NEEDLE)? + NEEDLE.len();
    let rest = &message[start..];

    // \S+ - a run of non-whitespace, which is the umid.
    let umid_end = rest.find(char::is_whitespace)?;
    let (umid, after_umid) = rest.split_at(umid_end);

    // The literal " at " that separates the umid from the timestamp.
    const AT: &str = " at ";
    if !after_umid.get(..AT.len())?.eq_ignore_ascii_case(AT) {
        return None;
    }
    let ts = &after_umid[AT.len()..];
    let prior_at = match_iso_timestamp(ts)?;

    Some((umid.to_string(), prior_at.to_string()))
}

/// A case-insensitive ASCII substring search, returning the byte offset of
/// the first match. `str::to_lowercase` is avoided here because it is not
/// guaranteed to preserve byte offsets for every Unicode input; the needles
/// this function is used with are always plain ASCII, so a byte-by-byte
/// comparison is both correct and simpler.
fn find_ci(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    (0..=h.len() - n.len()).find(|&start| h[start..start + n.len()].eq_ignore_ascii_case(n))
}

/// Matches `\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z` at the START of
/// `s`, returning the matched prefix - the reference regex's own timestamp
/// group, reproduced exactly, INCLUDING its case-insensitivity: the whole
/// `REPEAT_PAYMENT_PATTERN` carries the `/i` flag, so `T` and `Z` must match
/// `t` and `z` too, not just the digits and punctuation around them.
fn match_iso_timestamp(s: &str) -> Option<&str> {
    let b = s.as_bytes();
    let digits = |from: usize, n: usize| b.get(from..from + n).is_some_and(|d| d.iter().all(u8::is_ascii_digit));

    if b.len() < 19
        || !digits(0, 4)
        || b[4] != b'-'
        || !digits(5, 2)
        || b[7] != b'-'
        || !digits(8, 2)
        || !b[10].eq_ignore_ascii_case(&b'T')
        || !digits(11, 2)
        || b[13] != b':'
        || !digits(14, 2)
        || b[16] != b':'
        || !digits(17, 2)
    {
        return None;
    }

    let mut end = 19;
    if b.get(end) == Some(&b'.') {
        let mut i = end + 1;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == end + 1 {
            // \.\d+ requires at least one digit after the dot.
            return None;
        }
        end = i;
    }
    if !b.get(end).is_some_and(|c| c.eq_ignore_ascii_case(&b'Z')) {
        return None;
    }

    Some(&s[..=end])
}
