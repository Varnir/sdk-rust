//! The transaction shapes Varnir signs.
//!
//! FIELD ORDER IS THE CONTRACT. The signature is over the exact bytes of the
//! serialised transaction, so a field in the wrong place is a different
//! message - and the ledger's answer is "1220 Signature Incorrect", which says
//! nothing about serialisation. Every shape below is built with upstream's
//! `Object`, whose `set` preserves insertion order.
//!
//! Rust makes the hazard obvious in a way other languages do not: a
//! `HashMap` here would not compile into the right bytes, and a `BTreeMap`
//! would sort the keys - producing a stable, plausible, WRONG order. The
//! ordered type is the only correct choice and it is upstream's.
//!
//! Three rules a port gets wrong by being reasonable, each learned in an
//! earlier port:
//!
//! - `$expire` is appended LAST. In the TypeScript reference it is assigned
//!   onto an already-built object, which in JavaScript appends.
//! - `onboard` and the key-change shapes OMIT `$entry` entirely - absent,
//!   not empty.
//! - an unsupplied optional field is ABSENT, never present-and-empty.
//!   `{"to":""}` and an omitted `to` are different bytes, so two peers
//!   disagreeing about which to send disagree about what the payment is.
//!
//! The serialisation itself is upstream's `canonical::to_string`, checked
//! against the shared golden vectors. This module builds the shape; it does
//! not serialise.

use activeledger::canonical::{self, Object, Value};

use crate::VarnirError;

/// The transaction that mints an identity from its first key.
///
/// Note `"otk"` as the `$i` key: no identity exists yet to key by, which is
/// the one case where `$sigs` is not keyed by a stream id.
pub fn onboard(
    public_key: &str,
    key_type: &str,
    contract: &str,
    namespace: &str,
    expire: i64,
) -> Object {
    Object::new()
        .set("$contract", contract)
        .set("$namespace", namespace)
        .set(
            "$i",
            Object::new().set(
                "otk",
                Object::new().set("publicKey", public_key).set("type", key_type),
            ),
        )
        .set("$expire", expire)
}

/// A withdrawal out to Layer 1.
///
/// `to: None` means OMITTED, not empty - the field is left out of the
/// transaction entirely, which is a different signed message from one
/// carrying `""`.
///
/// `ref_` and `repeat` are the repeat-payment guard's fields, appended LAST
/// inside `owner` - after `to` - and `repeat` only when `true`. `None`/
/// `false` MEANS OMITTED: a caller that sets neither signs exactly the same
/// bytes as before. Matches the TypeScript reference's `repeatFields` wire
/// order.
#[allow(clippy::too_many_arguments)]
pub fn send(
    identity: &str,
    network: &str,
    token: &str,
    amount: &str,
    to: Option<&str>,
    ref_: Option<&str>,
    repeat: bool,
    contract: &str,
    namespace: &str,
    expire: i64,
) -> Object {
    let mut owner = Object::new()
        .set("$stream", identity)
        .set("network", network)
        .set("token", token)
        .set("amount", amount);
    if let Some(to) = to.filter(|t| !t.is_empty()) {
        owner = owner.set("to", to);
    }
    if let Some(ref_) = ref_.filter(|r| !r.is_empty()) {
        owner = owner.set("ref", ref_);
    }
    if repeat {
        owner = owner.set("repeat", true);
    }

    Object::new()
        .set("$contract", contract)
        .set("$namespace", namespace)
        .set("$entry", "sign")
        .set("$i", Object::new().set("owner", owner))
        .set("$r", Object::new())
        .set("$expire", expire)
}

/// An instant, gas-free transfer to another Varnir identity.
///
/// `wallet` and `to_address` are both optional and independent, and both
/// OMITTED when absent, never sent empty - matching the reference's
/// `LedgerTransferOptions`:
///
/// - `wallet` is the recipient's own WALLET stream id, when `to_identity`
///   was resolved from an L1 address rather than named directly - written as
///   `$o.to.wallet`, AFTER `$stream`. The contract checks it against that
///   wallet's own on-ledger owner and refuses the credit if they no longer
///   match.
/// - `to_address` is the L1 address this transfer stands in for, when it was
///   raised on behalf of an address-routed `Client::send` - written as
///   `$i.owner.toAddress`, AFTER `amount`. Audit/display only: the contract
///   still credits `to_identity` (and checks it against `wallet`), never
///   this string.
///
/// FIELD ORDER IS THE CONTRACT (see this module's own top-level doc comment)
/// and is pinned by the shared `transfer-on-ledger-with-wallet` golden
/// vector.
///
/// `ref_` and `repeat` are the repeat-payment guard's fields, appended LAST
/// inside `owner` - after `to_address` - and `repeat` only when `true`.
/// `None`/`false` MEANS OMITTED. Matches the TypeScript reference's
/// `repeatFields` wire order.
#[allow(clippy::too_many_arguments)]
pub fn transfer_on_ledger(
    identity: &str,
    to_identity: &str,
    network: &str,
    token: &str,
    amount: &str,
    wallet: Option<&str>,
    to_address: Option<&str>,
    ref_: Option<&str>,
    repeat: bool,
    contract: &str,
    namespace: &str,
    expire: i64,
) -> Object {
    let mut owner = Object::new()
        .set("$stream", identity)
        .set("network", network)
        .set("token", token)
        .set("amount", amount);
    if let Some(to_address) = to_address.filter(|s| !s.is_empty()) {
        owner = owner.set("toAddress", to_address);
    }
    if let Some(ref_) = ref_.filter(|r| !r.is_empty()) {
        owner = owner.set("ref", ref_);
    }
    if repeat {
        owner = owner.set("repeat", true);
    }

    let mut to = Object::new().set("$stream", to_identity);
    if let Some(wallet) = wallet.filter(|s| !s.is_empty()) {
        to = to.set("wallet", wallet);
    }

    Object::new()
        .set("$contract", contract)
        .set("$namespace", namespace)
        .set("$entry", "transfer")
        .set("$i", Object::new().set("owner", owner))
        .set("$o", Object::new().set("to", to))
        .set("$expire", expire)
}

/// The key-change transaction that attaches an authority. No `$entry`.
pub fn add_key(
    identity: &str,
    public_key: &str,
    key_type: &str,
    contract: &str,
    namespace: &str,
    expire: i64,
) -> Object {
    Object::new()
        .set("$contract", contract)
        .set("$namespace", namespace)
        .set(
            "$i",
            Object::new().set(
                "owner",
                Object::new().set("$stream", identity).set(
                    "add",
                    Object::new().set("public", public_key).set("type", key_type),
                ),
            ),
        )
        .set("$expire", expire)
}

/// Serialises a transaction to the exact bytes that get signed.
///
/// Upstream's, not ours. Serialise ONCE and sign THOSE bytes - re-serialising
/// is not guaranteed to reproduce them, and a caller who signs one
/// serialisation and sends another has built a transaction the ledger refuses
/// for reasons that look like anything but that.
pub fn canonical_string(tx: &Object) -> Result<String, VarnirError> {
    canonical::to_string(&Value::from(tx.clone()))
        .map_err(|e| VarnirError::validation(format!("canonical serialisation failed: {e:?}")))
}

/// Wraps a transaction with its signature, ready to submit.
///
/// `$sigs` is keyed by the STREAM ID being signed for, never by the `$i`
/// object key. Keying it `"owner"` fails with "Input Signature Incorrect".
/// Onboard is the one exception, using the literal `"otk"`, because no
/// identity exists yet.
///
/// `$sigs` comes FIRST, matching the recorded envelopes in
/// `tests/vectors/requests.json`. The signature covers `$tx` alone, so the
/// order of these two does not change validity - it is matched so the vector
/// test can compare bytes rather than semantics.
pub fn envelope(tx: Object, sig_key: &str, signature: &str) -> Object {
    envelope_multi(tx, &[(sig_key.to_string(), signature.to_string())])
}

/// The same, for a transaction more than one party signs.
///
/// A swap has two inputs and therefore needs two signatures over the SAME
/// bytes. Each party signs its own copy of the serialised `$tx`; the
/// signatures are collected here.
pub fn envelope_multi(tx: Object, sigs: &[(String, String)]) -> Object {
    let mut collected = Object::new();
    for (key, signature) in sigs {
        collected.insert(key.clone(), signature.clone());
    }
    Object::new().set("$sigs", collected).set("$tx", tx)
}

/// Wraps the onboard transaction, which signs for itself.
///
/// Two things here are unlike every other envelope, and both follow from the
/// same fact - the key is not on the ledger yet, so nothing vouches for it:
///
/// - `$selfsign: true`. The transaction carries the public key inline and
///   the node verifies the signature against THAT rather than against a
///   stored authority. Leave it out and the node goes looking for a stream
///   that does not exist, and says so in terms that name neither the field
///   nor the key.
/// - `$sigs` is keyed by the literal `"otk"`, matching the `$i` key the
///   transaction set, because there is no stream id to key it by.
///
/// NO VECTOR CAN CATCH THIS. `core.json` pins the onboard `$tx` and stops
/// there, and `$selfsign` sits OUTSIDE `$tx` - it is not part of the signed
/// message, only of the envelope posted around it - so a port that omitted
/// it would pass every shared test and fail against a node. It is
/// transcribed from the TypeScript SDK's `src/varnir-client.ts`'s
/// `VarnirClient.onboard`, and `tests/requests.rs` asserts it on the request
/// this SDK actually builds, which is the only place it can be checked.
pub fn onboard_envelope(tx: Object, signature: &str) -> Object {
    Object::new()
        .set("$selfsign", true)
        .set("$sigs", Object::new().set("otk", signature))
        .set("$tx", tx)
}

/// One side of a trade: what moves, on which network, in smallest units.
///
/// The three fields go into a transaction in this order, and into a signed
/// order in this order, because that is what the reference emits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leg {
    pub network: String,
    pub token: String,
    pub amount: String,
}

impl Leg {
    fn to_object(&self) -> Object {
        Object::new()
            .set("network", self.network.as_str())
            .set("token", self.token.as_str())
            .set("amount", self.amount.as_str())
    }

    fn to_input(&self, stream: &str) -> Object {
        Object::new()
            .set("$stream", stream)
            .set("network", self.network.as_str())
            .set("token", self.token.as_str())
            .set("amount", self.amount.as_str())
    }
}

/// A maker's signed order as it rides inside someone else's transaction.
///
/// It travels in `$o`, which is writable without the maker signing the
/// transaction - the contract verifies the maker's own signature over the
/// order instead. That is what lets a taker fill an order while the maker is
/// offline, and what stops a matcher altering the terms.
pub struct OrderSide<'a> {
    pub maker: &'a str,
    pub order: &'a Object,
    pub sig: &'a str,
}

impl OrderSide<'_> {
    fn to_output(&self) -> Object {
        Object::new()
            .set("$stream", self.maker)
            .set("order", self.order.clone())
            .set("sig", self.sig)
    }
}

/// The resting order a maker signs off-ledger. NOT a transaction.
///
/// Its field order is load-bearing for the same reason a transaction's is:
/// Varnir.Swap re-serialises this exact object to check the maker's signature
/// and to recompute the order hash. `domain` is the replay guard - the
/// contract refuses an order whose domain names another namespace or another
/// contract, so an order signed for one deployment cannot be filled on
/// another.
pub fn order(
    maker: &str,
    give: &Leg,
    want: &Leg,
    expire_ms: i64,
    salt: &str,
    namespace: &str,
    contract: &str,
) -> Object {
    Object::new()
        .set("maker", maker)
        .set("give", give.to_object())
        .set("want", want.to_object())
        .set("expire", expire_ms)
        .set("salt", salt)
        .set(
            "domain",
            Object::new().set("namespace", namespace).set("contract", contract),
        )
}

/// A taker filling a maker's resting order.
///
/// `min_receive` is the taker's own floor and is APPENDED only when supplied:
/// an omitted one leaves the signed bytes identical to a fill built before the
/// option existed, which is what keeps an older maker's order fillable.
#[allow(clippy::too_many_arguments)]
pub fn fill(
    taker: &str,
    taker_leg: &Leg,
    min_receive: Option<&str>,
    maker: OrderSide<'_>,
    contract: &str,
    namespace: &str,
    expire: i64,
) -> Object {
    let mut input = taker_leg.to_input(taker);
    if let Some(min_receive) = min_receive {
        input = input.set("minReceive", min_receive);
    }

    Object::new()
        .set("$contract", contract)
        .set("$namespace", namespace)
        .set("$entry", "fill")
        .set("$i", Object::new().set("taker", input))
        .set("$o", Object::new().set("maker", maker.to_output()))
        .set("$expire", expire)
}

/// Two resting orders settled against each other by a neutral submitter.
///
/// The submitter is the only input and carries NO amount: it is debited
/// nothing and credited nothing. Both parties ride in `$o` because neither is
/// live, and the contract verifies both of their signatures - which is what
/// keeps a matcher unable to move funds it was never given authority over.
pub fn match_orders(
    submitter: &str,
    a: OrderSide<'_>,
    b: OrderSide<'_>,
    contract: &str,
    namespace: &str,
    expire: i64,
) -> Object {
    Object::new()
        .set("$contract", contract)
        .set("$namespace", namespace)
        .set("$entry", "match")
        .set(
            "$i",
            Object::new().set("submitter", Object::new().set("$stream", submitter)),
        )
        .set("$o", Object::new().set("a", a.to_output()).set("b", b.to_output()))
        .set("$expire", expire)
}

/// A maker retiring one of its own resting orders.
pub fn cancel_order(
    maker: &str,
    order_hash: &str,
    contract: &str,
    namespace: &str,
    expire: i64,
) -> Object {
    Object::new()
        .set("$contract", contract)
        .set("$namespace", namespace)
        .set("$entry", "cancel")
        .set(
            "$i",
            Object::new().set(
                "maker",
                Object::new().set("$stream", maker).set("orderHash", order_hash),
            ),
        )
        .set("$expire", expire)
}

/// A direct two-leg swap. BOTH parties are inputs, so both must sign it.
#[allow(clippy::too_many_arguments)]
pub fn swap(
    maker: &str,
    maker_leg: &Leg,
    taker: &str,
    taker_leg: &Leg,
    contract: &str,
    namespace: &str,
    expire: i64,
) -> Object {
    Object::new()
        .set("$contract", contract)
        .set("$namespace", namespace)
        .set("$entry", "swap")
        .set(
            "$i",
            Object::new()
                .set("maker", maker_leg.to_input(maker))
                .set("taker", taker_leg.to_input(taker)),
        )
        .set("$expire", expire)
}

/// The key-change transaction that detaches an authority. No `$entry`.
///
/// The public key is the UNTAGGED, on-wire value the ledger stores, not this
/// SDK's tagged encoding - see [`crate::keys::on_wire_public_key`].
pub fn remove_key(
    identity: &str,
    public_key: &str,
    contract: &str,
    namespace: &str,
    expire: i64,
) -> Object {
    Object::new()
        .set("$contract", contract)
        .set("$namespace", namespace)
        .set(
            "$i",
            Object::new().set(
                "owner",
                Object::new().set("$stream", identity).set("remove", public_key),
            ),
        )
        .set("$expire", expire)
}

/// The key-change transaction that sets when a transfer needs a co-signature.
/// No `$entry`.
///
/// `threshold` is a decimal string of smallest units, or an object keyed by
/// asset for a per-asset rule. `"-1"` suspends approval while leaving the
/// treasury key attached.
pub fn set_approval_threshold(
    identity: &str,
    threshold: impl Into<Value>,
    contract: &str,
    namespace: &str,
    expire: i64,
) -> Object {
    Object::new()
        .set("$contract", contract)
        .set("$namespace", namespace)
        .set(
            "$i",
            Object::new().set(
                "owner",
                Object::new().set("$stream", identity).set("treasury", threshold),
            ),
        )
        .set("$expire", expire)
}

/// Claims ownership of a pregenerated L1 wallet.
///
/// The owner is an INPUT rather than an output: AssignOwner's vote reads
/// `$i.owner`, so the owner's own signature is what establishes ownership and
/// nothing server-side decides who holds what.
pub fn assign_owner(
    identity: &str,
    wallet_stream: &str,
    contract: &str,
    namespace: &str,
    expire: i64,
) -> Object {
    assign_owner_many(identity, &[wallet_stream], contract, namespace, expire)
}

/// [`assign_owner`] for several wallets in one transaction: the contract
/// assigns every `$o` stream. The first keeps the label `wallet`; the rest
/// are `wallet2`, `wallet3`... in order, so one wallet is byte-identical to
/// [`assign_owner`].
pub fn assign_owner_many(
    identity: &str,
    wallet_streams: &[&str],
    contract: &str,
    namespace: &str,
    expire: i64,
) -> Object {
    let mut outputs = Object::new();
    for (i, stream) in wallet_streams.iter().enumerate() {
        let label = if i == 0 { "wallet".to_string() } else { format!("wallet{}", i + 1) };
        outputs = outputs.set(&label, Object::new().set("$stream", *stream));
    }
    Object::new()
        .set("$contract", contract)
        .set("$namespace", namespace)
        .set(
            "$i",
            Object::new().set(
                "owner",
                Object::new().set("$stream", identity).set("personal", true),
            ),
        )
        .set("$o", outputs)
        .set("$expire", expire)
}

/// The terms a held proposal stored, as the confirming transaction restates
/// them.
///
/// Every field is replaced by the ledger's own copy before the contract acts,
/// so these are sent to match the shape the contract expects rather than
/// because the values are honoured. A field the proposal did not carry is
/// OMITTED, never sent empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProposalRequest {
    pub network: Option<String>,
    pub token: Option<String>,
    pub amount: Option<String>,
    pub to: Option<String>,
}

/// Executes a held treasury proposal on the terms the LEDGER stored.
///
/// NOT CONFIRMED BY A RECORDED VECTOR. The recorder could only capture the
/// proposal read that precedes it, because the write never happened - this
/// shape is transcribed from the TypeScript SDK's `src/varnir-client.ts`'s
/// `confirmTransfer`. Two details from there that are easy to get wrong: the
/// proposal is named `{$stream: id}` rather than as a bare id (an
/// unresolvable output comes back as "Stream(s) not found", which reads like
/// the proposal does not exist), and it goes on `$o.approved` - the slot the
/// confirm machinery reads.
///
/// `recipient_stream` is the proposal's stored recipient for an on-ledger
/// transfer (`None` for a withdrawal). It is named on `$o.to` in the
/// `{$stream}` form: the contract credits that stream, only a stream the
/// transaction names is loaded for writing, and the contract refuses a
/// confirm naming any other one.
pub fn confirm_transfer(
    identity: &str,
    proposal_id: &str,
    request: &ProposalRequest,
    recipient_stream: Option<&str>,
    contract: &str,
    namespace: &str,
    expire: i64,
) -> Object {
    let mut owner = Object::new().set("$stream", identity);
    for (key, value) in [
        ("network", &request.network),
        ("token", &request.token),
        ("amount", &request.amount),
        ("to", &request.to),
    ] {
        if let Some(value) = value {
            owner = owner.set(key, value.as_str());
        }
    }

    let mut outputs = Object::new().set("approved", Object::new().set("$stream", proposal_id));
    if let Some(stream) = recipient_stream {
        outputs = outputs.set("to", Object::new().set("$stream", stream));
    }

    Object::new()
        .set("$contract", contract)
        .set("$namespace", namespace)
        // Overwritten by the contract from the proposal's own stored entry,
        // and sent only because a transaction needs one.
        .set("$entry", "sign")
        .set("$i", Object::new().set("owner", owner))
        .set("$o", outputs)
        .set("$r", Object::new())
        .set("$expire", expire)
}

/// `tx` with `$o.<key>` set to `{"$stream": stream}`, appended after the
/// outputs already there (a confirm's escrow shard, R2).
pub(crate) fn with_output(tx: Object, key: &str, stream: &str) -> Object {
    let outputs = match tx.get("$o") {
        Some(Value::Object(o)) => o.clone(),
        _ => Object::new(),
    };
    tx.set("$o", outputs.set(key, Object::new().set("$stream", stream)))
}

/// Retires a held proposal without executing it.
///
/// NOT CONFIRMED BY A RECORDED VECTOR either, and transcribed from the same
/// place as [`confirm_transfer`]. The proposal is named on `$o.proposal`, NOT
/// `$o.approved`: that slot is what the confirm machinery reads, and a void
/// deliberately stays out of it so no path can read one operation as the
/// other. A void carries no amount, network, token or destination - the
/// contract never reads them for this entry, and it moves no money.
pub fn void_transfer(
    identity: &str,
    proposal_id: &str,
    contract: &str,
    namespace: &str,
    expire: i64,
) -> Object {
    Object::new()
        .set("$contract", contract)
        .set("$namespace", namespace)
        .set("$entry", "void")
        .set("$i", Object::new().set("owner", Object::new().set("$stream", identity)))
        .set("$o", Object::new().set("proposal", Object::new().set("$stream", proposal_id)))
        .set("$r", Object::new())
        .set("$expire", expire)
}
