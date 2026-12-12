//! The new-recipient withdrawal hold (the new-recipient hold design).
//!
//! A payment the ledger accepted and debited, but holds for 24 hours because
//! it is this identity's first to that recipient. The owner is emailed a
//! cancel link and a speed-up code. Every shape here is the one
//! Varnir.CryptoTransfer writes: the `hold` block on an `l1.presign` or
//! `l2.hold` stream, what its `returnToRemote` carries, and the identity's
//! `withdrawHold` setting. The contract is inert until its kill switch is
//! on; until then nothing on the ledger carries a `hold`, every parser here
//! answers `None`, and no caller's behaviour changes.
//!
//! The pure parsing is pinned by `core.json`'s `withdrawalHold` section, the
//! methods by `requests.json` and `results.json`. Transcribed from
//! the TypeScript SDK's `src/withdrawal-hold.ts` and `varnir-client.ts`.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use activeledger::canonical::{Object, Value};
use serde_json::Value as Json;

use crate::client::{iso_from_ms, now_ms, parse_iso8601_ms, Client};
use crate::errors::ErrorCode;
use crate::keys;
use crate::VarnirError;

/// Hold length: the contract's `HOLDMS`.
pub const HOLD_MS: i64 = 24 * 60 * 60 * 1000;
/// How long turning the protection off takes: the contract's `HOLDDISABLEDELAYMS`.
pub const HOLD_DISABLE_DELAY_MS: i64 = 24 * 60 * 60 * 1000;
/// Wrong speed-up codes before speed-up locks: the contract's `HOLDMAXATTEMPTS`.
pub const HOLD_MAX_ATTEMPTS: u32 = 5;
/// Items per `holdlearn` transaction: the contract's `HOLDLEARNMAX`, counting
/// `$r.sign<N>` streams and `umids` together.
pub const HOLD_LEARN_BATCH: usize = 20;
/// The speed-up code's alphabet: Varnir.Recovery's (no 0, 1, I, L or O).
/// A code is 16 of these.
pub const HOLD_CODE_ALPHABET: &str = "23456789ABCDEFGHJKMNPQRSTUVWXYZ";

/// `'l1'` for an on-chain withdrawal, `'l2'` for a transfer on the ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HoldKind {
    L1,
    L2,
}

impl HoldKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::L1 => "l1",
            Self::L2 => "l2",
        }
    }
}

/// Where a hold stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransferHoldState {
    /// Nothing has gone out yet; cancel or speed-up still possible.
    Held,
    /// The owner redeemed the emailed code with the owner key.
    ReleasedEarly,
    /// `until` has passed. Implicit on the ledger (its state still says
    /// `held`), so worked out here from the clock.
    Released,
    /// The full amount (and a native withdrawal's gas hold) went back to the
    /// sender's balance.
    Cancelled,
}

impl TransferHoldState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::ReleasedEarly => "released-early",
            Self::Released => "released",
            Self::Cancelled => "cancelled",
        }
    }
}

/// A held payment. See [`crate::SendResult::hold`]. Serialises to (and
/// reads back from) the reference's JSON shape, so a hold can be stored and
/// passed back to [`Client::wait_for_transfer`] later.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferHold {
    /// The hold's own stream id: the `l1.presign` for a withdrawal, the
    /// `l2.hold` for a ledger transfer. What `speed_up_transfer` and
    /// `cancel_held_transfer` take.
    pub id: String,
    /// ISO instant the hold ends by itself, on the ledger's clock.
    pub until: String,
    pub state: TransferHoldState,
    /// Always `"new-address"`.
    pub reason: String,
    /// `Some(true)` once the gateway recorded the email; `None` when not
    /// known yet (the email goes out a few seconds after the send). The
    /// ledger never records "no email on file", so this is never
    /// `Some(false)` here.
    pub emailed: Option<bool>,
    pub kind: HoldKind,
    /// Wrong speed-up codes left before speed-up locks for good (5 in all).
    pub attempts_left: u32,
}

/// Upper-cased, whitespace and dashes removed - the same normalisation
/// Varnir.Recovery applies to a guardian code.
pub fn normalise_hold_code(code: &str) -> String {
    code.to_uppercase()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect()
}

/// Whether a code could possibly be right, after normalising. A code that
/// fails this is never sent, so it never costs an attempt.
pub fn is_plausible_hold_code(code: &str) -> bool {
    let code = normalise_hold_code(code);
    code.chars().count() == 16 && code.chars().all(|c| HOLD_CODE_ALPHABET.contains(c))
}

/// The network half of a known-recipient key: Varnir.CryptoTransfer's own
/// `canonicalNetwork()` (TRX-NILE and niles are one network).
pub fn hold_key_network(network: &str) -> String {
    let lower = network.to_lowercase();
    match lower.as_str() {
        "trx-nile" | "niles" => "niles".to_string(),
        "trx-shasta" | "shasta" => "shasta".to_string(),
        _ => lower,
    }
}

/// The `withdrawHold.known` key for an L1 address: `<network>:<address>`,
/// an EVM address lower-cased, anything else kept exactly (trimmed).
pub fn withdrawal_hold_key(network: &str, address: &str) -> String {
    let trimmed = address.trim();
    let is_evm = trimmed.len() == 42
        && trimmed.starts_with("0x")
        && trimmed[2..].bytes().all(|b| b.is_ascii_hexdigit());
    let addr = if is_evm {
        trimmed.to_lowercase()
    } else {
        trimmed.to_string()
    };
    format!("{}:{addr}", hold_key_network(network))
}

/// The `withdrawHold.known` key for a Varnir identity paid on the ledger.
pub fn ledger_hold_key(identity: &str) -> String {
    format!("ledger:{}", identity.to_lowercase())
}

fn iso_or_none(value: &Json) -> Option<String> {
    let text = value.as_str().filter(|s| !s.is_empty())?;
    parse_iso8601_ms(text).map(|_| text.to_string())
}

/// Reads a raw `hold` block into a [`TransferHold`], or `None` when it is
/// not one (no readable `until`, or no id from the block, its `stream` or the
/// fallback).
///
/// Fails safe: an unknown `state` reads as held (or released once `until`
/// has passed), never as released early, so a shape change can only make a
/// payment look less settled than it is.
pub fn parse_transfer_hold(
    raw: &Json,
    fallback_id: Option<&str>,
    fallback_kind: Option<HoldKind>,
    now: i64,
) -> Option<TransferHold> {
    let hold = raw.as_object()?;
    let until = iso_or_none(hold.get("until").unwrap_or(&Json::Null))?;
    let id = hold
        .get("id")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            hold.get("stream")
                .and_then(Json::as_str)
                .filter(|s| !s.is_empty())
        })
        .or(fallback_id)?
        .to_string();
    let state = match hold.get("state").and_then(Json::as_str) {
        Some("cancelled") => TransferHoldState::Cancelled,
        Some("released-early") => TransferHoldState::ReleasedEarly,
        Some("released") => TransferHoldState::Released,
        // "released" is implicit on the ledger: the state stays "held" and
        // the consensus clock passing `until` is what lets it through.
        _ => {
            if parse_iso8601_ms(&until).is_some_and(|at| at <= now) {
                TransferHoldState::Released
            } else {
                TransferHoldState::Held
            }
        }
    };
    let emailed = hold
        .get("notify")
        .and_then(Json::as_object)
        .and_then(|notify| notify.get("sentAt"))
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
        .map(|_| true);
    let failed = hold
        .get("failedAttempts")
        .and_then(Json::as_f64)
        .filter(|f| f.is_finite())
        .unwrap_or(0.0);
    let used = failed.floor().max(0.0);
    let attempts_left = (f64::from(HOLD_MAX_ATTEMPTS) - used).max(0.0) as u32;
    let kind = match hold.get("kind").and_then(Json::as_str) {
        Some("l1") => HoldKind::L1,
        Some("l2") => HoldKind::L2,
        _ => fallback_kind.unwrap_or(HoldKind::L1),
    };
    Some(TransferHold {
        id,
        until,
        state,
        reason: "new-address".to_string(),
        emailed,
        kind,
        attempts_left,
    })
}

/// Which kind of hold a stream document is: an `l1.presign` carries the
/// withdrawal's `toAddress`/`wallet`/`preSignedStream`; an `l2.hold` none of
/// them. The block's own `kind` is preferred over this.
pub fn hold_kind_of_doc(doc: &Json) -> HoldKind {
    if ["toAddress", "wallet", "preSignedStream"]
        .iter()
        .any(|key| doc.get(key).is_some_and(Json::is_string))
    {
        HoldKind::L1
    } else {
        HoldKind::L2
    }
}

/// The invoice wallet a held ledger payment of an invoice reserves, or `None`
/// for any other hold. A held `payinvoice` (Varnir.CryptoTransfer) records
/// `invoice: {id, wallet, key, tenantId}` on its `l2.hold` stream, and the
/// contract refuses a cancel or release of that hold unless it names this
/// wallet as `$o.wallet`. Ported from `heldInvoiceWallet` in
/// `withdrawal-hold.ts`.
pub fn held_invoice_wallet(doc: &Json) -> Option<String> {
    doc.get("invoice")
        .filter(|invoice| invoice.is_object())
        .and_then(|invoice| invoice.get("wallet"))
        .and_then(Json::as_str)
        .filter(|wallet| !wallet.is_empty())
        .map(str::to_string)
}

/// The hold a transaction's `$responses` report, if any: one level into each
/// response, and into arrays (at most two deep), for an object with a `hold`
/// block. `None` when `$responses` is not an array.
pub fn hold_from_responses(responses: &Json, kind: HoldKind, now: i64) -> Option<TransferHold> {
    fn visit(value: &Json, depth: usize, kind: HoldKind, now: i64) -> Option<TransferHold> {
        if depth > 2 {
            return None;
        }
        match value {
            Json::Array(items) => items
                .iter()
                .find_map(|item| visit(item, depth + 1, kind, now)),
            Json::Object(record) => {
                let hold = record.get("hold").filter(|h| h.is_object())?;
                parse_transfer_hold(
                    hold,
                    record.get("id").and_then(Json::as_str),
                    Some(kind),
                    now,
                )
            }
            _ => None,
        }
    }
    responses
        .as_array()?
        .iter()
        .find_map(|response| visit(response, 0, kind, now))
}

/// The protection setting as read off the identity stream (`withdrawHold`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawalHoldSetting {
    /// Whether new recipients are held right now.
    pub enabled: bool,
    /// When a pending turn-off takes effect (in the future); else `None`.
    /// Turning it back on before then cancels it.
    pub disable_at: Option<String>,
    /// Whether the identity has ever written a setting. `false` means the
    /// default applies: off until the owner turns it on.
    pub configured: bool,
    /// The known-recipient keys ([`withdrawal_hold_key`] /
    /// [`ledger_hold_key`]) that are settled, in the stream's own order - not
    /// a pending entry still inside its own hold.
    pub known: Vec<String>,
}

fn ordered_iso(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::String(text)) if !text.is_empty() => {
            parse_iso8601_ms(text).map(|_| text.clone())
        }
        _ => None,
    }
}

/// Reads `withdrawHold` off an identity stream document, parsed with the
/// order-preserving [`crate::json::parse_ordered`] (the known list keeps the
/// stream's order).
///
/// A turn-off is `{enabled: false, disableAt}` and applies only from
/// `disableAt`: still in the future, on now and off from then; passed (or
/// `enabled: false` with no `disableAt`), off. Off until turned on: an
/// absent block, or one without `enabled: true`, reads as off.
pub fn read_withdrawal_hold_setting(stream: &Value, now: i64) -> WithdrawalHoldSetting {
    let block = match stream {
        Value::Object(stream) => match stream.get("withdrawHold") {
            Some(Value::Object(block)) => Some(block),
            _ => None,
        },
        _ => None,
    };
    let mut known = Vec::new();
    if let Some(Value::Object(map)) = block.and_then(|b| b.get("known")) {
        for key in map.keys() {
            let until = match map.get(key) {
                Some(Value::Object(entry)) => ordered_iso(entry.get("until")),
                _ => None,
            };
            // A pending entry becomes known only once its own hold has run out.
            if until
                .as_deref()
                .and_then(parse_iso8601_ms)
                .is_none_or(|at| at <= now)
            {
                known.push(key.clone());
            }
        }
    }
    let Some(block) = block else {
        return WithdrawalHoldSetting {
            enabled: false,
            disable_at: None,
            configured: false,
            known,
        };
    };
    if let Some(disable_at) = ordered_iso(block.get("disableAt")) {
        let pending = parse_iso8601_ms(&disable_at).is_some_and(|at| at > now);
        return WithdrawalHoldSetting {
            enabled: pending,
            disable_at: pending.then_some(disable_at),
            configured: true,
            known,
        };
    }
    WithdrawalHoldSetting {
        enabled: matches!(block.get("enabled"), Some(Value::Bool(true))),
        disable_at: None,
        configured: true,
        known,
    }
}

/// What [`Client::speed_up_transfer`] did.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedUp {
    pub umid: String,
    /// Whether the payment is now released. A wrong code is `false`, not an
    /// error: the ledger counted it.
    pub released: bool,
    pub attempts_left: u32,
}

/// What [`Client::set_withdrawal_hold`] did.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HoldSettingChange {
    pub umid: String,
    /// When the change takes effect (ISO): now for on, 24 hours later for off.
    pub effective_at: String,
}

/// What [`Client::learn_known_addresses`] did.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LearnedAddresses {
    /// The last batch's umid.
    pub umid: String,
    /// Every batch's umid, in order.
    pub umids: Vec<String>,
    /// How many new recipients were learned.
    pub added: u64,
}

/// The most holds a client remembers at once; past it the oldest goes.
pub(crate) const KNOWN_HOLDS_CAP: usize = 1_000;

/// The holds this client's own sends reported, by umid (see
/// `Client::known_holds`).
///
/// Bounded, for a long-running client: an entry goes when
/// [`Client::wait_for_transfer`] sees its hold released, when the hold is
/// cancelled or sped up through this client, once it is older than a hold
/// lasts ([`HOLD_MS`]: the hold has ended by then), and oldest first past
/// [`KNOWN_HOLDS_CAP`]. A cancelled entry is kept until then, so a repeat
/// wait on a hold cancelled elsewhere still rejects at once. `umid_of_hold`
/// maps a hold id back to its umid, so forgetting one is a direct lookup.
#[derive(Debug, Default)]
pub(crate) struct KnownHolds {
    /// umid -> (hold, remembered at (ms), insertion sequence).
    by_umid: HashMap<String, (TransferHold, i64, u64)>,
    /// Insertion sequence -> umid: oldest first.
    order: BTreeMap<u64, String>,
    umid_of_hold: HashMap<String, String>,
    next_seq: u64,
}

impl KnownHolds {
    pub(crate) fn get(&self, umid: &str) -> Option<&TransferHold> {
        self.by_umid.get(umid).map(|(hold, _, _)| hold)
    }

    /// Remembers `hold` for `umid` as the newest entry, first evicting
    /// (from the oldest) every entry at least [`HOLD_MS`] old, then any past
    /// the cap.
    pub(crate) fn remember(&mut self, umid: &str, hold: TransferHold, now: i64) {
        while let Some((_, oldest)) = self.order.first_key_value() {
            let at = self.by_umid.get(oldest).map_or(i64::MIN, |(_, at, _)| *at);
            if now - at < HOLD_MS {
                break;
            }
            let oldest = oldest.clone();
            self.forget_umid(&oldest);
        }
        self.forget_umid(umid); // re-inserted at the end, as the newest
        let seq = self.next_seq;
        self.next_seq += 1;
        self.umid_of_hold.insert(hold.id.clone(), umid.to_string());
        self.by_umid.insert(umid.to_string(), (hold, now, seq));
        self.order.insert(seq, umid.to_string());
        while self.by_umid.len() > KNOWN_HOLDS_CAP {
            let Some((_, oldest)) = self.order.first_key_value() else {
                break;
            };
            let oldest = oldest.clone();
            self.forget_umid(&oldest);
        }
    }

    pub(crate) fn forget_hold(&mut self, hold_id: &str) {
        if let Some(umid) = self.umid_of_hold.get(hold_id).cloned() {
            self.forget_umid(&umid);
        }
    }

    fn forget_umid(&mut self, umid: &str) {
        let Some((hold, _, seq)) = self.by_umid.remove(umid) else {
            return;
        };
        self.order.remove(&seq);
        if self.umid_of_hold.get(&hold.id).is_some_and(|u| u == umid) {
            self.umid_of_hold.remove(&hold.id);
        }
    }
}

/// How [`Client::wait_for_transfer`] polls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitOptions {
    /// Give up after this long. Default 120 s.
    pub timeout: Duration,
    /// Pause between polls. Default 2 s.
    pub interval: Duration,
}

impl Default for WaitOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_millis(120_000),
            interval: Duration::from_millis(2_000),
        }
    }
}

/// holdlearn's `returnToRemote`: an `{added: n}` object among `$responses`.
fn added_from_responses(responses: &Json) -> Option<u64> {
    responses
        .as_array()?
        .iter()
        .find_map(|r| r.get("added").and_then(Json::as_f64).map(|n| n as u64))
}

/// holdconfig's `returnToRemote`: `{withdrawHold: {enabled, disableAt?}, effectiveAt}`.
fn disable_at_from_responses(responses: &Json) -> Option<String> {
    responses.as_array()?.iter().find_map(|r| {
        if !r.is_object() {
            return None;
        }
        let value = match r.get("effectiveAt") {
            Some(v) if !v.is_null() => v,
            _ => r.get("withdrawHold").and_then(|w| w.get("disableAt"))?,
        };
        value
            .as_str()
            .filter(|text| parse_iso8601_ms(text).is_some())
            .map(str::to_string)
    })
}

impl Client {
    /// A held payment by its hold id ([`crate::SendResult::hold`]'s `id`), or
    /// `None` when that stream carries no hold. `state` reads `Released` once
    /// `until` has passed, even though the ledger's record still says held.
    /// A gateway failure is an error, not `None`.
    pub fn get_transfer_hold(&self, id: &str) -> Result<Option<TransferHold>, VarnirError> {
        let Some(doc) = self.read_stream_doc_strict(id)? else {
            return Ok(None);
        };
        match doc.get("hold") {
            Some(hold) if !hold.is_null() && hold != &Json::Bool(false) => Ok(parse_transfer_hold(
                hold,
                Some(id),
                Some(hold_kind_of_doc(&doc)),
                now_ms(),
            )),
            _ => Ok(None),
        }
    }

    /// Reads a hold for an action on it, refusing a missing or finished one
    /// with a typed error before anything is signed.
    fn require_active_hold(
        &self,
        hold_id: &str,
        action: &str,
    ) -> Result<TransferHold, VarnirError> {
        let Some(hold) = self.get_transfer_hold(hold_id)? else {
            return Err(VarnirError::with_code(
                ErrorCode::NotFound,
                format!("{hold_id} is not a held payment on this network."),
            ));
        };
        if hold.state != TransferHoldState::Held {
            let was = if hold.state == TransferHoldState::Cancelled {
                "cancelled"
            } else {
                "released"
            };
            return Err(VarnirError::with_code(
                ErrorCode::HoldNotActive,
                format!("{action}: hold {hold_id} is no longer active - it was {was}."),
            ));
        }
        Ok(hold)
    }

    /// Whether this client's key is the identity's OWNER key (stake 100). An
    /// owner key hashes to its identity, which answers without a read;
    /// otherwise the authority list is checked. NOT PINNED: the vectors'
    /// key does not hash to their identity, so only the read path is
    /// exercised there.
    pub(crate) fn signs_with_owner_key(&self) -> bool {
        let Ok((_, wire)) = keys::on_wire_public_key(&self.public_key) else {
            return false;
        };
        if keys::compute_identity(&wire).is_ok_and(|id| id == self.identity.to_lowercase()) {
            return true;
        }
        self.list_ledger_keys()
            .unwrap_or_default()
            .into_iter()
            .find(|key| crate::client::same_public_key(&key.public_key, &wire))
            .is_some_and(|key| key.stake == 100)
    }

    /// Signs and submits one hold entry against Varnir.CryptoTransfer as
    /// this identity: `$contract`, `$namespace`, `$entry`, then `parts` in
    /// order, then `$expire`.
    /// Signs and submits one hold entry. `entry_tenant`: the entry writes a tenant's shard (a
    /// release naming `$o.tenant`), so it enters at that tenant family's node like every tenant write.
    fn submit_hold_tx(
        &self,
        entry: &str,
        action: &str,
        parts: Vec<(&str, Object)>,
    ) -> Result<crate::transport::LedgerReceipt, VarnirError> {
        self.submit_hold_tx_at(entry, action, parts, None)
    }

    fn submit_hold_tx_at(
        &self,
        entry: &str,
        action: &str,
        parts: Vec<(&str, Object)>,
        entry_tenant: Option<&str>,
    ) -> Result<crate::transport::LedgerReceipt, VarnirError> {
        let contract =
            self.require_contract(&self.transfer_contract, "transfer_contract", action)?;
        let mut tx = Object::new()
            .set("$contract", contract)
            .set("$namespace", self.namespace.as_str())
            .set("$entry", entry);
        for (key, value) in parts {
            tx.insert(key, value);
        }
        tx.insert("$expire", self.expire());
        let receipt = match entry_tenant {
            Some(tenant) => {
                let message = crate::transactions::canonical_string(&tx)?;
                let signature = crate::signing::sign_payload(&message, &self.private_key)?;
                let envelope = crate::transactions::envelope(tx, &self.identity, &signature);
                self.submit_to_entry_node(&envelope, &crate::tenant::tenant_entry_label(tenant))?
            }
            None => self.submit(tx, &self.identity)?,
        };
        if receipt.umid.is_empty() {
            return Err(VarnirError::with_code(
                ErrorCode::OutcomeUnknown,
                format!("The ledger accepted the {action} but returned no transaction id to track it by."),
            ));
        }
        Ok(receipt)
    }

    fn owner_input(&self) -> Object {
        Object::new().set("$stream", self.identity.as_str())
    }

    fn forget_hold(&self, hold_id: &str) {
        self.known_holds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .forget_hold(hold_id);
    }

    /// Releases a held payment now, with the speed-up code from the hold
    /// email. Needs the identity's OWNER key (stake 100) as well as the code
    /// (`HOLD_OWNER_KEY_REQUIRED`), so a stolen key without the mailbox, or
    /// the mailbox without the key, cannot release it.
    ///
    /// A wrong code is not an error: the ledger counts it and this returns
    /// `released: false` with the attempts left. At 0 speed-up is locked
    /// (`HOLD_SPEEDUP_LOCKED` on the next try). A code that is not even the
    /// right shape (16 characters, no 0/1/I/L/O) is refused here with
    /// `HOLD_CODE_INVALID` and costs no attempt.
    ///
    /// A ledger hold (`L2`) credits its recipient on release, so the hold
    /// stream is read a second time for `to` (`$o.recipient`).
    pub fn speed_up_transfer(&self, hold_id: &str, code: &str) -> Result<SpeedUp, VarnirError> {
        if !is_plausible_hold_code(code) {
            return Err(VarnirError::with_code(
                ErrorCode::HoldCodeInvalid,
                "That is not a speed-up code: it is 16 letters and digits (no 0, 1, I, L or O), exactly as in the \
                 hold email. Nothing was sent, so no attempt was used.",
            ));
        }
        if !self.signs_with_owner_key() {
            return Err(VarnirError::with_code(
                ErrorCode::HoldOwnerKeyRequired,
                "Speeding up a held payment needs the identity's owner key (stake 100) as well as the code. This \
                 client signs with another key. Wait for the hold to end, or use the owner key.",
            ));
        }
        let hold = self.require_active_hold(hold_id, "speedUpTransfer")?;
        if hold.attempts_left == 0 {
            return Err(VarnirError::with_code(
                ErrorCode::HoldSpeedupLocked,
                format!(
                    "Speed-up is locked for hold {hold_id} after too many wrong codes. It will be released at {}, or \
                     can still be cancelled.",
                    hold.until
                ),
            ));
        }
        let mut outputs = Object::new().set("hold", Object::new().set("$stream", hold_id));
        let mut entry_tenant: Option<String> = None;
        if hold.kind == HoldKind::L2 {
            let doc = self.read_stream_doc_strict(hold_id)?;
            // Decision D3: a hold still holding the payer's tenancy fee (`tenantFee`, state "held")
            // pays it to the payer's shard on release, so the release names that shard as
            // `$o.tenant` and enters at that tenancy family's node (the parent's for a sub-tenancy,
            // read from the shard's copy), as chain-client does.
            let fee = doc.as_ref().and_then(held_fee_shard);
            // A held payment of an invoice (`payinvoice`) is released with the invoice's streams as
            // outputs (`$o.wallet`, `$o.invoice`, `$o.invoiceTenant`); this call does not name them,
            // so refuse before an attempt is spent.
            if doc.as_ref().and_then(held_invoice_wallet).is_some() {
                return Err(VarnirError::with_code(
                    ErrorCode::Validation,
                    format!(
                        "Hold {hold_id} is a payment of an invoice, and speedUpTransfer cannot release one. \
                         Nothing was sent, so no attempt was used. Wait for the hold to end, or cancel it with \
                         cancelHeldTransfer."
                    ),
                ));
            }
            let recipient = doc.and_then(|doc| {
                doc.get("to")
                    .and_then(Json::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            });
            let Some(recipient) = recipient else {
                return Err(VarnirError::with_code(
                    ErrorCode::NotFound,
                    format!("Hold {hold_id} does not name its recipient."),
                ));
            };
            outputs = outputs.set("recipient", Object::new().set("$stream", recipient));
            if let Some((shard, tenant_id)) = fee {
                let parent = self
                    .read_stream_doc_strict(&shard)
                    .ok()
                    .flatten()
                    .and_then(|d| d.get("copy").and_then(|c| c.get("parentId")).and_then(Json::as_str).map(str::to_lowercase))
                    .filter(|p| p.len() == 64 && p.chars().all(|c| c.is_ascii_hexdigit()));
                outputs = outputs.set("tenant", Object::new().set("$stream", shard));
                entry_tenant = Some(parent.unwrap_or(tenant_id));
            }
        }
        let receipt = self.submit_hold_tx_at(
            "holdrelease",
            "speedUpTransfer",
            vec![
                // The code rides on `$i.owner.code`, normalised (the contract
                // normalises again).
                (
                    "$i",
                    Object::new().set(
                        "owner",
                        self.owner_input().set("code", normalise_hold_code(code)),
                    ),
                ),
                ("$o", outputs),
                ("$r", Object::new()),
            ],
            entry_tenant.as_deref(),
        )?;
        let after = match hold_from_responses(&receipt.raw["$responses"], hold.kind, now_ms()) {
            Some(after) => Some(after),
            None => self.get_transfer_hold(hold_id).ok().flatten(),
        };
        if let Some(after) = after.filter(|after| after.id == hold_id) {
            let released = matches!(
                after.state,
                TransferHoldState::ReleasedEarly | TransferHoldState::Released
            );
            if released {
                self.forget_hold(hold_id);
            }
            return Ok(SpeedUp {
                umid: receipt.umid,
                released,
                attempts_left: after.attempts_left,
            });
        }
        // The read-back failed: the attempt is on the ledger either way.
        // Report it as not released and assume one attempt was used.
        Ok(SpeedUp {
            umid: receipt.umid,
            released: false,
            attempts_left: hold.attempts_left.saturating_sub(1),
        })
    }

    /// Cancels a held payment: the amount (and a native withdrawal's gas
    /// hold) goes back to this identity's balance and nothing is sent. Any
    /// key that can move funds may cancel - cancelling can only return money
    /// to its owner. Returns the umid.
    ///
    /// A held ledger payment of an invoice (`payinvoice`) reserves the
    /// invoice's wallet entry; the cancel then names that wallet as
    /// `$o.wallet` (read off the hold stream), which the contract requires so
    /// the reservation is cleared. Not yet proven live.
    pub fn cancel_held_transfer(&self, hold_id: &str) -> Result<String, VarnirError> {
        let hold = self.require_active_hold(hold_id, "cancelHeldTransfer")?;
        let mut outputs = Object::new().set("hold", Object::new().set("$stream", hold_id));
        if hold.kind == HoldKind::L2 {
            if let Some(wallet) = self
                .read_stream_doc_strict(hold_id)?
                .as_ref()
                .and_then(held_invoice_wallet)
            {
                outputs = outputs.set("wallet", Object::new().set("$stream", wallet));
            }
        }
        let receipt = self.submit_hold_tx(
            "holdcancel",
            "cancelHeldTransfer",
            vec![
                ("$i", Object::new().set("owner", self.owner_input())),
                ("$o", outputs),
                ("$r", Object::new()),
            ],
        )?;
        self.forget_hold(hold_id);
        Ok(receipt.umid)
    }

    /// This identity's new-recipient protection setting, off its own stream:
    /// whether it is on now, a pending turn-off, and the recipients it
    /// already counts as known.
    pub fn get_withdrawal_hold_setting(&self) -> Result<WithdrawalHoldSetting, VarnirError> {
        let stream = self.identity_stream_ordered()?;
        let usable = match &stream {
            Value::Object(object) => {
                !matches!(object.get("notFound"), Some(Value::Bool(true)))
                    && !matches!(object.get("error"), Some(Value::String(_)))
            }
            _ => false,
        };
        if !usable {
            return Err(VarnirError::with_code(
                ErrorCode::NotFound,
                format!(
                    "getWithdrawalHoldSetting: the stream state for '{}' could not be read: the gateway answered \
                     something that is not one",
                    self.identity
                ),
            ));
        }
        Ok(read_withdrawal_hold_setting(&stream, now_ms()))
    }

    /// Turns new-recipient protection on or off, and says when that takes
    /// effect. On: at once, with any fund key. Off: needs the OWNER key and
    /// takes effect 24 hours later, with an email to the owner - so a stolen
    /// key cannot switch it off and empty the wallet in the same minute.
    ///
    /// `effective_at` for on is the submit time; for off it comes from the
    /// contract's answer, else the identity read back, else submit time + 24
    /// hours. NOT PINNED: the two clock-based values.
    pub fn set_withdrawal_hold(&self, enabled: bool) -> Result<HoldSettingChange, VarnirError> {
        if !enabled && !self.signs_with_owner_key() {
            return Err(VarnirError::with_code(
                ErrorCode::HoldOwnerKeyRequired,
                "Turning new-recipient protection off needs the identity's owner key (stake 100). This client signs \
                 with another key.",
            ));
        }
        let submitted_at = now_ms();
        let receipt = self.submit_hold_tx(
            "holdconfig",
            "setWithdrawalHold",
            vec![
                (
                    "$i",
                    Object::new().set("owner", self.owner_input().set("enabled", enabled)),
                ),
                ("$r", Object::new()),
            ],
        )?;
        if enabled {
            return Ok(HoldSettingChange {
                umid: receipt.umid,
                effective_at: iso_from_ms(submitted_at),
            });
        }
        if let Some(at) = disable_at_from_responses(&receipt.raw["$responses"]) {
            return Ok(HoldSettingChange {
                umid: receipt.umid,
                effective_at: at,
            });
        }
        let setting = self.get_withdrawal_hold_setting().ok();
        Ok(HoldSettingChange {
            umid: receipt.umid,
            effective_at: setting
                .and_then(|s| s.disable_at)
                .unwrap_or_else(|| iso_from_ms(submitted_at + HOLD_DISABLE_DELAY_MS)),
        })
    }

    /// Teaches the protection the recipients this identity has already paid,
    /// so paying them again is not held. `sign_stream_ids` are the `l1.sign`
    /// streams of past successful withdrawals, `ledger_transfer_umids` the
    /// umids of past ledger transfers. The ledger checks each one itself, so
    /// a wrong or foreign id is skipped, never trusted. Sent in batches of
    /// 20; `added` is how many new recipients were learned.
    ///
    /// Each id must be 64 hex (lower-cased, de-duplicated in order), at least
    /// one in all, or `VALIDATION` before anything is sent.
    pub fn learn_known_addresses(
        &self,
        sign_stream_ids: &[&str],
        ledger_transfer_umids: &[&str],
    ) -> Result<LearnedAddresses, VarnirError> {
        let clean = |ids: &[&str]| -> Result<Vec<String>, VarnirError> {
            let mut out: Vec<String> = Vec::new();
            for id in ids {
                if !(id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())) {
                    return Err(VarnirError::validation(format!(
                        "learnKnownAddresses: {} is not a 64-character hex id.",
                        Json::String((*id).to_string())
                    )));
                }
                let lower = id.to_lowercase();
                if !out.contains(&lower) {
                    out.push(lower);
                }
            }
            Ok(out)
        };
        let signs = clean(sign_stream_ids)?;
        let umids_in = clean(ledger_transfer_umids)?;
        if signs.is_empty() && umids_in.is_empty() {
            return Err(VarnirError::validation(
                "learnKnownAddresses: pass at least one id.",
            ));
        }

        let before = self.get_withdrawal_hold_setting().ok();
        let items: Vec<(bool, String)> = signs
            .into_iter()
            .map(|id| (true, id))
            .chain(umids_in.into_iter().map(|id| (false, id)))
            .collect();
        let mut umids = Vec::new();
        let mut reported = 0u64;
        let mut all_reported = true;
        for batch in items.chunks(HOLD_LEARN_BATCH) {
            let batch_umids: Vec<String> = batch
                .iter()
                .filter(|(sign, _)| !sign)
                .map(|(_, id)| id.clone())
                .collect();
            let mut reference = Object::new();
            for (n, (_, id)) in batch.iter().filter(|(sign, _)| *sign).enumerate() {
                reference.insert(format!("sign{n}"), id.clone());
            }
            let mut owner = self.owner_input();
            if !batch_umids.is_empty() {
                owner = owner.set("umids", batch_umids);
            }
            let receipt = self.submit_hold_tx(
                "holdlearn",
                "learnKnownAddresses",
                vec![("$i", Object::new().set("owner", owner)), ("$r", reference)],
            )?;
            match added_from_responses(&receipt.raw["$responses"]) {
                Some(added) => reported += added,
                None => all_reported = false,
            }
            umids.push(receipt.umid);
        }
        let mut added = reported;
        if !all_reported {
            let after = self.get_withdrawal_hold_setting().ok();
            added = match (before, after) {
                (Some(before), Some(after)) => {
                    after.known.len().saturating_sub(before.known.len()) as u64
                }
                _ => reported,
            };
        }
        Ok(LearnedAddresses {
            umid: umids.last().cloned().unwrap_or_default(),
            umids,
            added,
        })
    }

    /// Polls [`Client::get_transfer`] until the transfer reaches a terminal
    /// state, and returns its receipt.
    ///
    /// A failed, refunded withdrawal (`success: false`) is
    /// `CONTRACT_REJECTED` at once. A payment held by new-recipient
    /// protection will not produce a receipt for up to 24 hours, so it is
    /// refused at once with `WITHDRAWAL_HELD` (carrying the hold's id and
    /// `until` in `VarnirError::hold`) instead of polled - when this call can see the hold:
    /// the one passed in, or one this client's own send reported for `umid`.
    /// The hold is re-read first (it may have been sped up or cancelled
    /// since); a read that fails falls back to what was known. A cancelled
    /// hold is `CONTRACT_REJECTED`.
    ///
    /// Running out of time is `OUTCOME_UNKNOWN` carrying the umid as
    /// `committed_umid`: the transfer committed, only its completion is not
    /// known yet. Do not resend.
    pub fn wait_for_transfer(
        &self,
        umid: &str,
        hold: Option<&TransferHold>,
        options: WaitOptions,
    ) -> Result<Json, VarnirError> {
        let known = match hold {
            Some(hold) => Some(hold.clone()),
            None => self
                .known_holds
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(umid)
                .cloned(),
        };
        if let Some(known) = known {
            let hold = self
                .get_transfer_hold(&known.id)
                .ok()
                .flatten()
                .unwrap_or(known);
            // Released is final (a released hold cannot be cancelled), so
            // there is nothing left to remember.
            if matches!(
                hold.state,
                TransferHoldState::Released | TransferHoldState::ReleasedEarly
            ) {
                self.forget_hold(&hold.id);
            }
            match hold.state {
                TransferHoldState::Held => {
                    let mut error = VarnirError::with_code(
                        ErrorCode::WithdrawalHeld,
                        format!(
                            "Transfer {umid} is held until {}: it is the first payment to this recipient, and \
                             new-recipient protection holds it for 24 hours. Nothing has gone out yet. The owner can \
                             cancel it or speed it up with the emailed code (cancelHeldTransfer / speedUpTransfer on \
                             hold {}).",
                            hold.until, hold.id
                        ),
                    );
                    error.hold = Some(Box::new(crate::errors::HeldPayment {
                        id: Some(hold.id.clone()),
                        until: Some(hold.until.clone()),
                    }));
                    return Err(error);
                }
                TransferHoldState::Cancelled => {
                    return Err(VarnirError::with_code(
                        ErrorCode::ContractRejected,
                        format!(
                            "Transfer {umid} was held and then cancelled (hold {}); the full amount went back to the \
                             sender's balance.",
                            hold.id
                        ),
                    ))
                }
                // Released (early or not): it now goes through the normal queue.
                _ => {}
            }
        }
        let deadline = std::time::Instant::now() + options.timeout;
        while std::time::Instant::now() < deadline {
            if let Some(receipt) = self.get_transfer(umid) {
                if receipt.get("success") == Some(&Json::Bool(false)) {
                    let gas_fee = receipt["confirmed"]["gasFee"]
                        .as_str()
                        .filter(|fee| !fee.is_empty());
                    let fee = gas_fee
                        .map(|fee| format!(" (gas fee {fee} charged)"))
                        .unwrap_or_default();
                    return Err(VarnirError::with_code(
                        ErrorCode::ContractRejected,
                        format!("Transfer {umid} failed on-chain and was refunded{fee}."),
                    ));
                }
                return Ok(receipt);
            }
            std::thread::sleep(options.interval);
        }
        Err(VarnirError::outcome_unknown(
            umid,
            format!(
                "Transfer {umid} had not completed after {}ms.",
                options.timeout.as_millis()
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::transport::{Request, Response, Transport};
    use crate::ClientOptions;

    const UMID: &str = "aa00000000000000000000000000000000000000000000000000000000000001";
    const PRESIGN: &str = "bb00000000000000000000000000000000000000000000000000000000000002";

    fn hex(n: usize) -> String {
        format!("{n:064x}")
    }

    fn hold_of(id: &str) -> TransferHold {
        TransferHold {
            id: id.to_string(),
            until: "2099-01-01T00:00:00.000Z".to_string(),
            state: TransferHoldState::Held,
            reason: "new-address".to_string(),
            emailed: None,
            kind: HoldKind::L1,
            attempts_left: 5,
        }
    }

    type Answers = Arc<Mutex<HashMap<String, String>>>;
    type Seen = Arc<Mutex<Vec<String>>>;

    /// Answers `GET <path>` from a map; anything else is a 404.
    struct Stub(Answers, Seen);

    impl Transport for Stub {
        fn send(&self, request: &Request) -> Result<Response, VarnirError> {
            self.1.lock().unwrap().push(request.path.clone());
            Ok(match self.0.lock().unwrap().get(&request.path) {
                Some(body) => Response { status: 200, body: body.clone() },
                None => Response { status: 404, body: "{\"notFound\":true}".to_string() },
            })
        }
    }

    fn client() -> (Client, Answers, Seen) {
        let answers: Answers = Arc::default();
        let seen: Seen = Arc::default();
        let mut options = ClientOptions::new(
            "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256",
            "0xe01fea8a48e2854fdd0255c12b1d704967d9401f11c3f4980006ced8977574dc",
        );
        options.gateways = vec!["https://gate1.test".to_string()];
        options.transport = Some(Box::new(Stub(Arc::clone(&answers), Arc::clone(&seen))));
        answers
            .lock()
            .unwrap()
            .insert(format!("/receipt/{UMID}"), "{\"success\":true}".to_string());
        (Client::new(options).expect("client"), answers, seen)
    }

    fn set_hold_state(answers: &Answers, state: &str) {
        let doc = serde_json::json!({
            "toAddress": "0x1111111111111111111111111111111111111111",
            "hold": {"until": "2099-01-01T00:00:00.000Z", "state": state, "reason": "new-address"},
        });
        answers
            .lock()
            .unwrap()
            .insert(format!("/console/stream/{PRESIGN}"), doc.to_string());
    }

    fn wait(client: &Client) -> Result<Json, VarnirError> {
        client.wait_for_transfer(
            UMID,
            None,
            WaitOptions {
                timeout: Duration::from_millis(500),
                interval: Duration::from_millis(5),
            },
        )
    }

    fn known(client: &Client) -> std::sync::MutexGuard<'_, KnownHolds> {
        client.known_holds.lock().unwrap()
    }

    #[test]
    fn a_cancelled_entry_is_kept_and_a_released_one_is_removed() {
        let (client, answers, seen) = client();
        known(&client).remember(UMID, hold_of(PRESIGN), now_ms());

        set_hold_state(&answers, "cancelled");
        let error = wait(&client).expect_err("a cancelled hold rejects");
        assert_eq!(error.code, ErrorCode::ContractRejected);
        assert!(
            !seen.lock().unwrap().iter().any(|p| p.starts_with("/receipt/")),
            "a cancelled hold is not polled"
        );
        assert!(known(&client).get(UMID).is_some(), "the cancelled entry is kept");
        let again = wait(&client).expect_err("a repeat wait still rejects at once");
        assert_eq!(again.code, ErrorCode::ContractRejected);

        set_hold_state(&answers, "released");
        let receipt = wait(&client).expect("released polls the receipt");
        assert_eq!(receipt["success"], Json::Bool(true));
        let known = known(&client);
        assert!(known.get(UMID).is_none(), "the released entry is removed");
        assert!(!known.umid_of_hold.contains_key(PRESIGN), "and its reverse key");
        assert!(known.order.is_empty());
    }

    #[test]
    fn a_released_early_entry_is_removed() {
        let (client, answers, _) = client();
        known(&client).remember(UMID, hold_of(PRESIGN), now_ms());
        set_hold_state(&answers, "released-early");
        wait(&client).expect("released early polls the receipt");
        assert!(known(&client).get(UMID).is_none());
    }

    #[test]
    fn entries_a_hold_lifetime_old_are_evicted_on_insert() {
        let mut known = KnownHolds::default();
        let t0 = 1_000_000_000_000;
        known.remember(&hex(1), hold_of(&hex(101)), t0);
        known.remember(&hex(2), hold_of(&hex(102)), t0 + 60_000);
        known.remember(&hex(3), hold_of(&hex(103)), t0 + HOLD_MS); // exactly 24 h after the first
        assert!(known.get(&hex(1)).is_none() && !known.umid_of_hold.contains_key(&hex(101)));
        assert!(known.get(&hex(2)).is_some() && known.get(&hex(3)).is_some());
        assert_eq!(known.by_umid.len(), 2);
        assert_eq!(known.order.len(), 2);
    }

    #[test]
    fn capped_oldest_first_and_re_remembering_moves_to_newest() {
        let mut known = KnownHolds::default();
        let now = now_ms();
        for i in 0..1_005 {
            known.remember(&hex(i), hold_of(&hex(10_000 + i)), now + i as i64);
        }
        assert_eq!(known.by_umid.len(), KNOWN_HOLDS_CAP);
        assert_eq!(known.umid_of_hold.len(), KNOWN_HOLDS_CAP);
        assert_eq!(known.order.len(), KNOWN_HOLDS_CAP);
        assert!((0..5).all(|i| known.get(&hex(i)).is_none()), "the oldest five went first");
        assert!(known.get(&hex(5)).is_some() && known.get(&hex(1_004)).is_some());

        known.remember(&hex(5), hold_of(&hex(10_005)), now + 2_000);
        known.remember(&hex(2_000), hold_of(&hex(12_000)), now + 2_001);
        assert!(known.get(&hex(5)).is_some(), "the re-remembered umid is not evicted next");
        assert!(known.get(&hex(6)).is_none());
        assert_eq!(known.by_umid.len(), KNOWN_HOLDS_CAP);
        assert_eq!(known.order.len(), KNOWN_HOLDS_CAP);
    }

    #[test]
    fn forget_hold_removes_exactly_that_hold_by_lookup() {
        let mut known = KnownHolds::default();
        let now = now_ms();
        for i in 0..1_000 {
            known.remember(&hex(i), hold_of(&hex(10_000 + i)), now);
        }
        known.forget_hold(&hex(10_500));
        assert!(known.get(&hex(500)).is_none());
        assert!(!known.umid_of_hold.contains_key(&hex(10_500)));
        assert_eq!(known.by_umid.len(), 999);
        assert_eq!(known.order.len(), 999);
        known.forget_hold(&format!("{}z", "0".repeat(63)));
        assert_eq!(known.by_umid.len(), 999, "an unknown hold is a no-op");
    }
}

/// The shard a release must name (`$o.tenant`) and its tenancy, or `None` when the hold holds no
/// fee to pay (none, already settled, or malformed): decision D3.
fn held_fee_shard(doc: &Json) -> Option<(String, String)> {
    let tf = doc.get("tenantFee")?;
    if tf.get("state").and_then(Json::as_str) != Some("held") {
        return None;
    }
    let hex64 = |v: &str| v.len() == 64 && v.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c));
    let shard = tf.get("shard").and_then(Json::as_str).filter(|v| hex64(v))?;
    let tenant = tf.get("tenantId").and_then(Json::as_str).filter(|v| hex64(v))?;
    Some((shard.to_string(), tenant.to_string()))
}
