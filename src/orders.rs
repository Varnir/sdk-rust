//! Approved exchange orders (treasury trading design,
//! the treasury trading design, 5 and
//! 5.14).
//!
//! An order that needs a second key's approval is raised with Varnir.Swap
//! `proposeOrder`, approved with `approveOrder` - which moves the order's
//! whole give out of the balance into `orderHold[orderHash]` on the
//! identity's own stream - and then settles from that hold. The pure readers
//! are pinned by `core.json` (`orderNeedsApproval`), the methods by
//! `requests.json`. Transcribed from `order-proposals.ts` and
//! `varnir-client.ts`.

use std::collections::HashSet;

use activeledger::canonical::{Object, Value};
use serde_json::Value as Json;

use crate::client::{has_treasury_authority, now_ms, parse_iso8601_ms, Client, NATIVE_TOKEN_KEY};
use crate::errors::ErrorCode;
use crate::exchange::{OrderLeg, SignedOrder};
use crate::transactions::Leg;
use crate::VarnirError;

/// The order a proposal carries: the same signed shape
/// [`Client::create_order`] makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposedOrder {
    pub maker: String,
    pub give: Leg,
    pub want: Leg,
    /// Ms since the epoch; `None` when the stored value is not a number.
    pub expire: Option<i64>,
    pub salt: String,
}

/// An order proposal, read off its own `swap.order-proposal` stream - the
/// authority on its terms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderProposal {
    /// The proposal's stream id: what `approve_order` and
    /// `void_order_proposal` take.
    pub id: String,
    /// The identity the order is for.
    pub identity: String,
    pub order: ProposedOrder,
    /// The order signature, by the proposing key.
    pub sig: String,
    pub order_hash: String,
    /// The hash of the key that raised it. The approver must be another key.
    pub proposed_by: Option<String>,
    pub at: Option<String>,
    /// When it stops being approvable.
    pub expires_at: Option<String>,
    /// Past `expires_at` (a missing one reads as expired, as Varnir.Swap
    /// reads it) or past the order's own `expire`.
    pub is_expired: bool,
    pub approved: Option<String>,
    pub approved_at: Option<String>,
    pub approved_by: Option<String>,
    pub voided: Option<String>,
    pub voided_at: Option<String>,
    pub voided_by: Option<String>,
}

/// An order proposal waiting for an approving key, as summarised on the
/// identity's own stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingOrderApproval {
    pub id: String,
    pub order_hash: String,
    pub give: Leg,
    pub want: Leg,
    pub expire: Option<i64>,
    pub proposed_by: Option<String>,
    pub at: Option<String>,
    pub expires_at: Option<String>,
    pub is_expired: bool,
}

/// An order raised for approval (Varnir.Swap `proposeOrder`).
#[derive(Debug, Clone, PartialEq)]
pub struct AwaitingApprovalOrder {
    pub signed: SignedOrder,
    /// The proposal's stream id.
    pub proposal: String,
    pub umid: String,
    pub expires_at: Option<String>,
}

/// What [`Client::place_order`] did.
#[derive(Debug, Clone, PartialEq)]
pub enum PlacedOrder {
    /// Posted to the gateways' books.
    Posted(SignedOrder),
    /// Raised for a second key's approval instead.
    AwaitingApproval(AwaitingApprovalOrder),
}

/// What [`Client::approve_order`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedOrder {
    pub proposal: String,
    pub order_hash: String,
    pub umid: String,
}

fn text(value: &Json) -> Option<String> {
    value.as_str().filter(|s| !s.is_empty()).map(str::to_string)
}

fn leg_of(value: &Json) -> Leg {
    Leg {
        network: value["network"].as_str().unwrap_or_default().to_string(),
        token: value["token"].as_str().unwrap_or_default().to_string(),
        amount: value["amount"].as_str().unwrap_or_default().to_string(),
    }
}

/// `Number(value)` as the reference reads an order's `expire`: a number, or
/// a numeric string.
fn expire_of(value: &Json) -> Option<i64> {
    match value {
        Json::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f as i64)),
        Json::String(s) => s
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite())
            .map(|f| f as i64),
        _ => None,
    }
}

/// Fail-closed, as the contract reads it: a missing or unreadable instant is
/// already past.
pub fn is_instant_past(at: Option<&str>, now: i64) -> bool {
    match at.and_then(parse_iso8601_ms) {
        Some(ms) => now >= ms,
        None => true,
    }
}

/// An order proposal from its stream document, or `None` when the document
/// is not one (`kind: "swap-order"` with an `order` object).
pub fn order_proposal_from_doc(id: &str, doc: &Json, now: i64) -> Option<OrderProposal> {
    if doc["kind"] != "swap-order" || !doc["order"].is_object() {
        return None;
    }
    let order = &doc["order"];
    let expires_at = text(&doc["expiresAt"]);
    let expire = expire_of(&order["expire"]);
    Some(OrderProposal {
        id: id.to_string(),
        identity: text(&doc["identity"]).unwrap_or_default(),
        order: ProposedOrder {
            maker: order["maker"].as_str().unwrap_or_default().to_string(),
            give: leg_of(&order["give"]),
            want: leg_of(&order["want"]),
            expire,
            salt: order["salt"].as_str().unwrap_or_default().to_string(),
        },
        sig: text(&doc["sig"]).unwrap_or_default(),
        order_hash: text(&doc["orderHash"]).unwrap_or_default(),
        proposed_by: text(&doc["proposedBy"]),
        at: text(&doc["at"]),
        is_expired: is_instant_past(expires_at.as_deref(), now) || expire.is_none_or(|e| e <= now),
        expires_at,
        approved: text(&doc["approved"]),
        approved_at: text(&doc["approvedAt"]),
        approved_by: text(&doc["approvedBy"]),
        voided: text(&doc["voided"]),
        voided_at: text(&doc["voidedAt"]),
        voided_by: text(&doc["voidedBy"]),
    })
}

/// `BigInt(value)` for a threshold: a string (trimmed; empty is 0) or an
/// integer. `None` when it would throw.
fn big(value: &Json) -> Option<i128> {
    match value {
        Json::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                Some(0)
            } else {
                t.parse::<i128>().ok()
            }
        }
        Json::Number(n) => n.as_i64().map(i128::from),
        _ => None,
    }
}

fn truthy(value: &Json) -> bool {
    match value {
        Json::Null => false,
        Json::Bool(b) => *b,
        Json::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Json::String(s) => !s.is_empty(),
        _ => true,
    }
}

/// Whether an order giving `give` needs a second key's approval before it
/// can trade - Varnir.Swap's rule (spec 5.9), as far as the client can judge
/// it from the identity's `state` and the signing key's `stake` and `policy`:
///
/// - a treasury identity (`hasTreasury`) and a non-owner key (stake below
///   100), with the whole give over `requiresTreasury` (a string, or keyed
///   `<network>.<token>`; `"-1"` never, `"0"` or missing always); or
/// - the key's own `coSignOver`, per asset first and then the top-level
///   value, armed at 0 and above, exceeded by the give.
///
/// The contract stays the authority; this decides whether to propose.
pub fn order_needs_approval(state: &Json, stake: i64, policy: Option<&Json>, give: &Leg) -> bool {
    let Ok(amount) = give.amount.parse::<i128>() else {
        return false;
    };
    if truthy(&state["hasTreasury"]) && stake < 100 {
        let requires = &state["requiresTreasury"];
        let min = match requires {
            Json::String(s) => Json::String(s.clone()),
            Json::Object(per) => per
                .get(&format!("{}.{}", give.network, give.token))
                .cloned()
                .unwrap_or(Json::String("0".into())),
            _ => Json::String("0".into()),
        };
        if min != Json::String("-1".into()) {
            match big(&min) {
                None => return true,
                Some(threshold) if threshold == 0 || threshold < amount => return true,
                _ => {}
            }
        }
    }
    if let Some(policy) = policy.filter(|p| p.is_object()) {
        let mut rule = None;
        if let Some(rules) = policy["rules"].as_object() {
            for (key, value) in rules {
                let (network, token) = key.split_once(':').unwrap_or((key.as_str(), ""));
                if network.eq_ignore_ascii_case(&give.network)
                    && token.eq_ignore_ascii_case(&give.token)
                {
                    rule = Some(value);
                    break;
                }
            }
        }
        let co_sign_over = match rule.map(|r| &r["coSignOver"]) {
            Some(value) if !value.is_null() => value,
            _ => &policy["coSignOver"],
        };
        if !co_sign_over.is_null() {
            if let Some(threshold) = big(co_sign_over) {
                if threshold >= 0 && amount > threshold {
                    return true;
                }
            }
        }
    }
    false
}

/// What an identity's approved orders hold, per partition key
/// (`<network>:<token>`), raw units, in the stream's order. Empty for a
/// recovered identity (`recoveredTo` set): recovery copies its state, holds
/// included, to the new identity, which is where they count. `state` is
/// parsed with [`crate::json::parse_ordered`].
pub fn held_by_partition(state: &Value) -> Vec<(String, u128)> {
    let mut held: Vec<(String, u128)> = Vec::new();
    let Value::Object(state) = state else {
        return held;
    };
    if matches!(state.get("recoveredTo"), Some(Value::String(to)) if !to.is_empty()) {
        return held;
    }
    let Some(Value::Object(holds)) = state.get("orderHold") else {
        return held;
    };
    for hash in holds.keys() {
        let Some(Value::Object(hold)) = holds.get(hash) else {
            continue;
        };
        let Some(Value::String(network)) = hold.get("network") else {
            continue;
        };
        let token = match hold.get("token") {
            Some(Value::String(token)) if !token.is_empty() => token.clone(),
            _ => NATIVE_TOKEN_KEY.to_string(),
        };
        let amount = match hold.get("amount") {
            Some(Value::String(raw)) => raw.trim().parse::<u128>().ok(),
            Some(Value::Integer(n)) => u128::try_from(*n).ok(),
            _ => None,
        };
        let Some(amount) = amount else { continue };
        let key = format!("{network}:{token}");
        match held.iter_mut().find(|(k, _)| *k == key) {
            Some((_, sum)) => *sum = sum.saturating_add(amount),
            None => held.push((key, amount)),
        }
    }
    held
}

/// The order hashes an identity holds funds for - its approved orders, which
/// `reserved` must not count again.
pub fn held_order_hashes(state: &Value) -> HashSet<String> {
    match state {
        Value::Object(state) => match state.get("orderHold") {
            Some(Value::Object(holds)) => holds.keys().iter().cloned().collect(),
            _ => HashSet::new(),
        },
        _ => HashSet::new(),
    }
}

impl Client {
    /// Places an order the way this identity's key may: posted to the books
    /// when no approval is needed, or raised for a second key's approval
    /// ([`Client::propose_order`]) when [`order_needs_approval`] says so.
    ///
    /// When this client judged that no approval was needed but the gateways
    /// refuse the order with `APPROVAL_REQUIRED` (state changed between the
    /// read and the post), it raises THAT signed order for approval once. The
    /// same when one gateway asked for approval and another did not answer:
    /// the proposal names the same order, so it settles once whatever that one
    /// booked.
    pub fn place_order(
        &self,
        give: &OrderLeg,
        want: &OrderLeg,
        expire_ms: i64,
        salt: Option<&str>,
    ) -> Result<PlacedOrder, VarnirError> {
        if self.order_needs_approval_for(give)? {
            return self
                .propose_order(give, want, expire_ms, salt)
                .map(PlacedOrder::AwaitingApproval);
        }
        let signed = self.create_order(give, want, expire_ms, salt)?;
        match self.post_order_or_gate(&signed) {
            Ok(()) => Ok(PlacedOrder::Posted(signed)),
            Err((error, _)) if error.code == ErrorCode::TreasuryGated => self
                .submit_order_proposal(signed)
                .map(PlacedOrder::AwaitingApproval),
            // A refused proposal does not settle whether the order is on a book.
            Err((error, true)) if error.code == ErrorCode::NodeUnreachable => self
                .submit_order_proposal(signed)
                .map(PlacedOrder::AwaitingApproval)
                .map_err(|proposal| if proposal.code == ErrorCode::OutcomeUnknown { proposal } else { error }),
            Err((error, _)) => Err(error),
        }
    }

    /// Whether this key's order giving `give` needs a second key's approval.
    /// One read of the authorities and the state, shared.
    fn order_needs_approval_for(&self, give: &OrderLeg) -> Result<bool, VarnirError> {
        let give = self.resolve_asset_leg(
            &give.chain,
            give.token.as_deref(),
            &give.amount,
            "order give",
        )?;
        let (_, own_wire) = crate::keys::on_wire_public_key(&self.public_key)?;
        let (keys, state) = self.ledger_keys_with_state()?;
        let Some(own) = keys
            .iter()
            .find(|k| crate::client::same_public_key(&k.public_key, &own_wire))
        else {
            return Ok(false);
        };
        Ok(order_needs_approval(
            &state,
            own.stake,
            own.policy.as_ref(),
            &give,
        ))
    }

    /// Raises an order for approval (Varnir.Swap `proposeOrder`): signs it as
    /// [`Client::create_order`] does and records it on the ledger as a
    /// proposal. Moves and holds nothing. The order's expiry must be at most
    /// 7 days away; the proposal can be approved for 24 hours.
    pub fn propose_order(
        &self,
        give: &OrderLeg,
        want: &OrderLeg,
        expire_ms: i64,
        salt: Option<&str>,
    ) -> Result<AwaitingApprovalOrder, VarnirError> {
        self.require_contract(&self.swap_contract, "swap_contract", "proposing orders")?;
        let signed = self.create_order(give, want, expire_ms, salt)?;
        self.submit_order_proposal(signed)
    }

    /// Submits Varnir.Swap `proposeOrder` for an order this client signed.
    /// The proposing key signs both the order and this transaction; the
    /// contract requires the two to be the same key.
    fn submit_order_proposal(
        &self,
        signed: SignedOrder,
    ) -> Result<AwaitingApprovalOrder, VarnirError> {
        let contract =
            self.require_contract(&self.swap_contract, "swap_contract", "proposing orders")?;
        let maker = Object::new()
            .set("$stream", self.identity.as_str())
            .set("order", signed.order.raw.clone())
            .set("sig", signed.sig.as_str());
        let tx = Object::new()
            .set("$contract", contract)
            .set("$namespace", self.namespace.as_str())
            .set("$entry", "proposeOrder")
            .set("$i", Object::new().set("maker", maker))
            .set("$expire", self.expire());
        let receipt = self.submit(tx, &self.identity)?;
        if receipt.umid.is_empty() {
            return Err(VarnirError::with_code(
                ErrorCode::OutcomeUnknown,
                "The ledger accepted the order proposal but returned no transaction id to track it by.",
            ));
        }
        let reply = receipt.raw["$responses"]
            .as_array()
            .and_then(|responses| responses.iter().find(|r| r["proposal"].is_string()))
            .cloned();
        let proposal = reply
            .as_ref()
            .and_then(|r| r["proposal"].as_str().map(str::to_string))
            .or_else(|| receipt.new_streams.first().cloned());
        let Some(proposal) = proposal else {
            return Err(VarnirError::outcome_unknown(
                receipt.umid.clone(),
                format!(
                    "Order proposal {} COMMITTED, but the ledger named no proposal stream. Do NOT resend: check \
                     list_pending_order_approvals() once the gateways catch up.",
                    receipt.umid
                ),
            ));
        };
        Ok(AwaitingApprovalOrder {
            signed,
            proposal,
            umid: receipt.umid,
            expires_at: reply.and_then(|r| text(&r["expiresAt"])),
        })
    }

    /// An order proposal by its stream id, or `None` when that stream is not
    /// one. A gateway failure is an error.
    pub fn get_order_proposal(&self, id: &str) -> Result<Option<OrderProposal>, VarnirError> {
        Ok(self
            .read_stream_doc_strict(id)?
            .and_then(|doc| order_proposal_from_doc(id, &doc, now_ms())))
    }

    /// Order proposals on this identity waiting for an approving key. Read
    /// off the identity's own `pendingOrderApprovals` and checked against
    /// each proposal stream, so one already approved or voided is not
    /// reported. A proposal stream that cannot be read is left out.
    pub fn list_pending_order_approvals(&self) -> Result<Vec<PendingOrderApproval>, VarnirError> {
        let stream = self.get_identity_stream()?;
        let Some(pending) = stream["pendingOrderApprovals"].as_object() else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for (id, summary) in pending {
            let Ok(Some(proposal)) = self.get_order_proposal(id) else {
                continue;
            };
            if proposal.approved.is_some() || proposal.voided.is_some() {
                continue;
            }
            let leg = |value: &Json, fallback: &Leg| {
                if value.is_object() {
                    leg_of(value)
                } else {
                    fallback.clone()
                }
            };
            out.push(PendingOrderApproval {
                id: id.clone(),
                order_hash: proposal.order_hash.clone(),
                give: leg(&summary["give"], &proposal.order.give),
                want: leg(&summary["want"], &proposal.order.want),
                expire: proposal.order.expire,
                proposed_by: proposal.proposed_by.clone(),
                at: proposal.at.clone(),
                expires_at: proposal.expires_at.clone(),
                is_expired: proposal.is_expired,
            });
        }
        Ok(out)
    }

    /// Approves an order proposal (Varnir.Swap `approveOrder`): moves the
    /// order's whole give from the balance into a hold on this identity's
    /// stream and lets the gateways book it. Needs a live key with stake 80
    /// or more that is not read-only or off-ledger and did not raise the
    /// proposal; checked here first, enforced by the contract (which also
    /// refuses when the balance does not cover the order). Nothing about the
    /// terms is sent: the contract re-reads them from the proposal.
    pub fn approve_order(&self, proposal_id: &str) -> Result<ApprovedOrder, VarnirError> {
        let contract =
            self.require_contract(&self.swap_contract, "swap_contract", "approving orders")?;
        let proposal = self.require_order_proposal(proposal_id)?;
        if proposal.approved.is_some() {
            return Err(VarnirError::with_code(
                ErrorCode::AlreadySettled,
                format!(
                    "Order proposal {proposal_id} was already approved by {}.",
                    proposal.approved_by.as_deref().unwrap_or("null")
                ),
            ));
        }
        if proposal.voided.is_some() {
            return Err(VarnirError::with_code(
                ErrorCode::AlreadySettled,
                format!(
                    "Order proposal {proposal_id} was voided by {} and cannot be approved.",
                    proposal.voided_by.as_deref().unwrap_or("null")
                ),
            ));
        }
        if proposal.is_expired {
            let message = if is_instant_past(proposal.expires_at.as_deref(), now_ms()) {
                let at = proposal
                    .expires_at
                    .as_deref()
                    .map(|at| format!(" at {at}"))
                    .unwrap_or_default();
                format!(
                    "Order proposal {proposal_id} can no longer be approved: its approval window ended{at}. Void it, \
                     or raise it again."
                )
            } else {
                format!("Order proposal {proposal_id} can no longer be approved: the order itself has expired. Void it.")
            };
            return Err(VarnirError::with_code(ErrorCode::Expired, message));
        }
        let own = self.own_ledger_key()?;
        if !has_treasury_authority(own.as_ref()) || own.as_ref().is_some_and(|k| k.is_expired()) {
            let what = match &own {
                Some(key) => format!(
                    "has role '{}' at stake {}{}",
                    key.role.as_str(),
                    key.stake,
                    if key.is_expired() {
                        " and has expired"
                    } else {
                        ""
                    }
                ),
                None => "is not attached to this identity at all".to_string(),
            };
            return Err(VarnirError::with_code(
                ErrorCode::NotOwner,
                format!(
                    "This key cannot approve order proposal {proposal_id}: approving needs a live key with stake >= 80 \
                     that is not read-only or off-ledger, and this key {what}."
                ),
            ));
        }
        if proposal.proposed_by.as_deref() == Some(self.own_key_hash()?.as_str()) {
            return Err(VarnirError::with_code(
                ErrorCode::TreasuryGated,
                format!(
                    "Cannot verify your own proposal: {proposal_id} was raised by this same key. Approve it with a \
                     different key."
                ),
            ));
        }
        let umid = self.submit_proposal_entry(&contract, "approveOrder", proposal_id)?;
        Ok(ApprovedOrder {
            proposal: proposal_id.to_string(),
            order_hash: proposal.order_hash,
            umid,
        })
    }

    /// Retires an unapproved order proposal (Varnir.Swap `voidOrder`). Open
    /// to the key that raised it, or any key with stake 80 or more that is
    /// not read-only or off-ledger; allowed after it expires. Moves nothing.
    /// An approved order is cancelled with [`Client::cancel_order`] instead.
    /// Returns the umid.
    pub fn void_order_proposal(&self, proposal_id: &str) -> Result<String, VarnirError> {
        let contract = self.require_contract(
            &self.swap_contract,
            "swap_contract",
            "voiding order proposals",
        )?;
        let proposal = self.require_order_proposal(proposal_id)?;
        if proposal.approved.is_some() {
            return Err(VarnirError::with_code(
                ErrorCode::AlreadySettled,
                format!(
                    "Order proposal {proposal_id} was already approved. Cancel the order with cancelOrder('{}') \
                     instead.",
                    proposal.order_hash
                ),
            ));
        }
        if proposal.voided.is_some() {
            return Err(VarnirError::with_code(
                ErrorCode::AlreadySettled,
                format!(
                    "Order proposal {proposal_id} was already voided by {}.",
                    proposal.voided_by.as_deref().unwrap_or("null")
                ),
            ));
        }
        let is_proposer = proposal.proposed_by.as_deref() == Some(self.own_key_hash()?.as_str());
        let own = self.own_ledger_key()?;
        let read_or_offledger = own.as_ref().is_some_and(|k| {
            matches!(
                k.role,
                crate::client::KeyRole::Readonly | crate::client::KeyRole::Offledger
            )
        });
        if read_or_offledger || (!is_proposer && !has_treasury_authority(own.as_ref())) {
            let what = match &own {
                Some(key) => format!("has role '{}' at stake {}", key.role.as_str(), key.stake),
                None => "is not attached to this identity at all".to_string(),
            };
            return Err(VarnirError::with_code(
                ErrorCode::NotOwner,
                format!(
                    "This key cannot void order proposal {proposal_id}: voiding needs the key that raised it or a key \
                     with stake >= 80, never a read-only or off-ledger key, and this key {what}."
                ),
            ));
        }
        self.submit_proposal_entry(&contract, "voidOrder", proposal_id)
    }

    /// Returns an approved order's hold to its owner's balance (Varnir.Swap
    /// `release`) once the order can no longer settle: closed, expired, its
    /// proposing key gone, or moved by social recovery. Permissionless - the
    /// contract credits nobody but `owner` (this identity when `None`). The
    /// gateways sweep these themselves; this is for not waiting on them.
    /// Returns the umid.
    pub fn release_order_hold(
        &self,
        order_hash: &str,
        owner: Option<&str>,
    ) -> Result<String, VarnirError> {
        let contract = self.require_contract(
            &self.swap_contract,
            "swap_contract",
            "releasing order holds",
        )?;
        let tx = Object::new()
            .set("$contract", contract)
            .set("$namespace", self.namespace.as_str())
            .set("$entry", "release")
            .set(
                "$i",
                Object::new().set(
                    "submitter",
                    Object::new().set("$stream", self.identity.as_str()),
                ),
            )
            .set(
                "$o",
                Object::new().set(
                    "owner",
                    Object::new()
                        .set("$stream", owner.unwrap_or(&self.identity))
                        .set("orderHash", order_hash),
                ),
            )
            .set("$expire", self.expire());
        Ok(self.submit(tx, &self.identity)?.umid)
    }

    fn require_order_proposal(&self, proposal_id: &str) -> Result<OrderProposal, VarnirError> {
        self.get_order_proposal(proposal_id)?.ok_or_else(|| {
            VarnirError::with_code(
                ErrorCode::NotFound,
                format!("{proposal_id} is not an order proposal on this network."),
            )
        })
    }

    /// `approveOrder` / `voidOrder`: `$i.maker` this identity, `$o.proposal`
    /// the proposal stream, signed by this key alone.
    fn submit_proposal_entry(
        &self,
        contract: &str,
        entry: &str,
        proposal_id: &str,
    ) -> Result<String, VarnirError> {
        let tx = Object::new()
            .set("$contract", contract)
            .set("$namespace", self.namespace.as_str())
            .set("$entry", entry)
            .set(
                "$i",
                Object::new().set(
                    "maker",
                    Object::new().set("$stream", self.identity.as_str()),
                ),
            )
            .set(
                "$o",
                Object::new().set("proposal", Object::new().set("$stream", proposal_id)),
            )
            .set("$expire", self.expire());
        Ok(self.submit(tx, &self.identity)?.umid)
    }
}
