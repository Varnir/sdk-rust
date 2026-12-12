//! Social recovery with guardian identities (Varnir.Recovery, scheme
//! `identity-v1`). The contract, `Varnir.Recovery`,
//! is the source of truth for every entry, field and refusal; this module is a
//! port of the TypeScript SDK's `src/recovery.ts` and the VarnirClient
//! recovery methods, held to the same bytes by `tests/vectors/recovery-guardian.json`.
//!
//! The owner names 3 to 10 guardian identities and a threshold
//! ([`Client::setup_recovery`]); each guardian acknowledges
//! ([`Client::acknowledge_guardian`]). Someone who lost the key has a payer
//! identity hold the bond ([`Client::bond_recovery`]), then starts a recovery
//! with a brand-new key ([`Client::start_recovery`]). Guardians approve with
//! their own keys ([`Client::approve_recovery`]) after checking the new key's
//! fingerprint with the person. Once the threshold is met a 48-hour wait
//! starts, during which the owner can cancel ([`Client::cancel_recovery`]);
//! after it [`Client::finalize_recovery`] moves the account to the new key.
//!
//! Every request goes straight to the ledger nodes
//! ([`crate::ClientOptions::ledger_nodes`]) and every read comes from them,
//! never from a gateway. A read needs 2 agreeing nodes; one that cannot get
//! them fails `NODE_UNREACHABLE`, never "no recovery".

use activeledger::canonical::Object;
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

use crate::client::{iso_from_ms, now_ms, parse_iso8601_ms, Client, ClientOptions};
use crate::keys;
use crate::signing::sign_payload;
use crate::transactions;
use crate::transport::{read_ledger_response, Base, Request, Verb, USER_AGENT};
use crate::{ErrorCode, VarnirError};

/// The only configuration scheme the contract accepts: guardians are Varnir identity ids.
pub const RECOVERY_SCHEME: &str = "identity-v1";
/// Domain tags of the signed statements, as the contract's `DOMAIN_*` constants.
pub const RECOVERY_DOMAIN_APPROVE: &str = "varnir.recovery.approve.v1";
pub const RECOVERY_DOMAIN_WITHDRAW: &str = "varnir.recovery.withdraw.v1";
pub const RECOVERY_DOMAIN_ACKNOWLEDGE: &str = "varnir.recovery.acknowledge.v1";
pub const RECOVERY_DOMAIN_BOND: &str = "varnir.recovery.bond.v1";
/// At least 3 guardians, at most 10, threshold from 2 to the guardian count minus 1.
pub const RECOVERY_MIN_GUARDIANS: usize = 3;
pub const RECOVERY_MAX_GUARDIANS: usize = 10;
pub const RECOVERY_MIN_THRESHOLD: i64 = 2;
/// A signed approve or withdraw statement's `expiresAt` must be at most this far ahead of the ledger's clock.
pub const RECOVERY_STATEMENT_WINDOW_MS: i64 = 60 * 60 * 1000;
/// What this client signs: 50 minutes, inside the window so node clock skew does not refuse it.
pub const RECOVERY_STATEMENT_TTL_MS: i64 = 50 * 60 * 1000;
/// A bond hold lasts this long; `start` must take it before then.
pub const RECOVERY_BOND_HOLD_MS: i64 = 60 * 60 * 1000;
/// From the threshold being met to `finalAt`: the owner's window to cancel.
pub const RECOVERY_WAIT_MS: i64 = 48 * 60 * 60 * 1000;
/// On a completed recovery this share of the bond is added to the recovered account; the rest is burnt.
pub const RECOVERY_BOND_REFUND_PERCENT: i64 = 90;
/// The bounds the contract puts on the bond (credits; 1 credit = US$0.01). The amount in force is contract data.
pub const RECOVERY_BOND_MIN_CREDITS: i64 = 10_000;
pub const RECOVERY_BOND_MAX_CREDITS: i64 = 100_000;

/// What Varnir.Recovery names a record stream after (`newActivityStream("recovery", publicKey)`).
const RECORD_STREAM_NAME: &str = "recovery";

#[cfg(test)]
thread_local! {
    /// Unit tests only: the clock the recovery statements read.
    pub(crate) static RECOVERY_NOW_FOR_TEST: std::cell::Cell<Option<i64>> = const { std::cell::Cell::new(None) };
}

fn recovery_now() -> i64 {
    #[cfg(test)]
    if let Some(now) = RECOVERY_NOW_FOR_TEST.with(|n| n.get()) {
        return now;
    }
    now_ms()
}

/// A recovery transaction's envelope in the reference's order: `{$tx, $sigs}`, and
/// `{$selfsign, $tx, $sigs}` for `start`. The signature covers `$tx` alone, so the order is
/// for byte-identical requests, not validity.
fn recovery_envelope(self_sign: bool, tx: Object, sig_key: &str, signature: &str) -> Object {
    let envelope = if self_sign { Object::new().set("$selfsign", true) } else { Object::new() };
    envelope.set("$tx", tx).set("$sigs", Object::new().set(sig_key, signature))
}

/// sha256 hex of a UTF-8 string, as the contract's `this.sha256`.
pub fn recovery_sha256(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// What a guardian signs for the carried keys: sha256 of the JSON of the list, sorted.
pub fn recovery_carry_keys_hash(carry_keys: &[String]) -> String {
    let mut sorted = carry_keys.to_vec();
    sorted.sort();
    recovery_sha256(&Json::from(sorted).to_string())
}

fn refuse(message: impl Into<String>) -> VarnirError {
    VarnirError::validation(message.into())
}

fn require_id(value: &str, what: &str) -> Result<(), VarnirError> {
    if value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Ok(());
    }
    Err(refuse(format!("{what} must be a Varnir identity or stream id (64 lower-case hex).")))
}

/// A guardian configuration: 3 to 10 distinct guardian identity ids (none the
/// owner's own) and a threshold from 2 to the count minus 1. Nothing else: a
/// recovery setup is public on the ledger and permanent, so it never carries
/// an email.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryGuardianSet {
    pub guardians: Vec<String>,
    pub threshold: i64,
}

/// The guardian set the contract accepts, checked before anything is signed.
/// The contract checks it all again, and that each guardian is an existing,
/// eligible identity.
fn guardian_set(method: &str, owner: &str, set: &RecoveryGuardianSet) -> Result<Vec<String>, VarnirError> {
    let g = &set.guardians;
    if g.len() < RECOVERY_MIN_GUARDIANS || g.len() > RECOVERY_MAX_GUARDIANS {
        return Err(refuse(format!("{method} needs {RECOVERY_MIN_GUARDIANS} to {RECOVERY_MAX_GUARDIANS} guardians.")));
    }
    for (i, id) in g.iter().enumerate() {
        require_id(id, &format!("{method}: each guardian"))?;
        if g[..i].contains(id) {
            return Err(refuse(format!("{method}: guardian {id} is listed twice.")));
        }
        if id == owner {
            return Err(refuse(format!("{method}: an identity cannot be its own guardian.")));
        }
    }
    let most = g.len() as i64 - 1;
    if set.threshold < RECOVERY_MIN_THRESHOLD || set.threshold > most {
        return Err(refuse(format!(
            "{method}: the threshold must be a whole number from {RECOVERY_MIN_THRESHOLD} to {most} (the guardian count minus 1)."
        )));
    }
    Ok(g.clone())
}

/// The payer and the identity being recovered: both identity ids, never the same one.
fn require_payer_and_target(method: &str, payer: &str, target: &str) -> Result<(), VarnirError> {
    require_id(target, &format!("{method}: the identity being recovered"))?;
    require_id(payer, &format!("{method}: the payer"))?;
    if payer == target {
        return Err(refuse(format!("{method}: the payer must be a different identity from the one being recovered.")));
    }
    Ok(())
}

fn stream(id: &str) -> Object {
    Object::new().set("$stream", id)
}

/// One entry's input (`$i`) and output (`$o`).
#[derive(Debug, Clone)]
pub struct RecoveryIo {
    pub i: Object,
    pub o: Object,
}

// -- inputs, one per entry ----------------------------------------------------

/// `setup`'s `$i`, signed by the owner's single stake-100 key.
pub fn recovery_setup_input(owner: &str, set: &RecoveryGuardianSet) -> Result<Object, VarnirError> {
    let guardians = guardian_set("setupRecovery", owner, set)?;
    Ok(Object::new().set(
        "owner",
        stream(owner).set("scheme", RECOVERY_SCHEME).set("guardians", guardians).set("threshold", set.threshold),
    ))
}

/// What [`Client::update_recovery`] does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryUpdate {
    /// A new guardian set, applied after 48 hours.
    Guardians(RecoveryGuardianSet),
    /// Drops a staged change.
    Revert,
}

/// `update`'s `$i`, signed by the owner.
pub fn recovery_update_input(owner: &str, update: &RecoveryUpdate) -> Result<Object, VarnirError> {
    match update {
        RecoveryUpdate::Revert => Ok(Object::new().set("owner", stream(owner).set("revert", true))),
        RecoveryUpdate::Guardians(set) => {
            let guardians = guardian_set("updateRecovery", owner, set)?;
            Ok(Object::new().set(
                "owner",
                stream(owner).set("scheme", RECOVERY_SCHEME).set("guardians", guardians).set("threshold", set.threshold),
            ))
        }
    }
}

/// `disable`'s `$i`, signed by the owner: turns recovery off after 48 hours.
pub fn recovery_disable_input(owner: &str) -> Object {
    Object::new().set("owner", stream(owner))
}

/// `acknowledge`, signed by the guardian: bound to the owner's config version and the umid of the setup or update that made it.
pub fn recovery_acknowledge_input(guardian: &str, owner: &str, config_version: i64, setup_umid: &str) -> RecoveryIo {
    RecoveryIo {
        i: Object::new().set(
            "guardian",
            stream(guardian)
                .set("domain", RECOVERY_DOMAIN_ACKNOWLEDGE)
                .set("owner", owner)
                .set("configVersion", config_version)
                .set("setupUmid", setup_umid),
        ),
        o: Object::new().set("owner", stream(owner)),
    }
}

/// `bond`'s `$i`, signed by the payer: holds `credits` for a recovery of
/// `target` by the key whose on-wire public key is `new_public_key` (the hold
/// is bound to its sha256). `notAfter` is 55 minutes from `now`.
pub fn recovery_bond_input(payer: &str, new_public_key: &str, target: &str, credits: i64, now: i64) -> Result<Object, VarnirError> {
    require_payer_and_target("bondRecovery", payer, target)?;
    if !(RECOVERY_BOND_MIN_CREDITS..=RECOVERY_BOND_MAX_CREDITS).contains(&credits) {
        return Err(refuse(format!(
            "bondRecovery: the bond must be a whole number of credits from {RECOVERY_BOND_MIN_CREDITS} to {RECOVERY_BOND_MAX_CREDITS}; got {credits}."
        )));
    }
    if new_public_key.is_empty() {
        return Err(refuse("bondRecovery: give the recovery's new public key."));
    }
    Ok(Object::new().set(
        "payer",
        stream(payer)
            .set("domain", RECOVERY_DOMAIN_BOND)
            .set("keyHash", recovery_sha256(new_public_key))
            .set("target", target)
            .set("credits", credits)
            .set("notAfter", now + RECOVERY_BOND_HOLD_MS - 5 * 60 * 1000),
    ))
}

/// `releaseBond`'s `$i`, signed by the payer: gives an untaken bond hold back.
pub fn recovery_release_bond_input(payer: &str) -> Object {
    Object::new().set("payer", stream(payer))
}

/// `start`, self-signed by the new key (`$selfsign`, signature under `otk`), naming the payer whose hold it takes.
pub fn recovery_start_input(new_public_key: &str, key_type: &str, target: &str, payer: &str, carry_keys: &[String]) -> Result<RecoveryIo, VarnirError> {
    require_payer_and_target("startRecovery", payer, target)?;
    Ok(RecoveryIo {
        i: Object::new().set(
            "otk",
            Object::new()
                .set("publicKey", new_public_key)
                .set("type", key_type)
                .set("target", target)
                .set("carryKeys", carry_keys.to_vec()),
        ),
        o: Object::new().set("target", stream(target)).set("payer", stream(payer)),
    })
}

/// What a guardian's approval names.
#[derive(Debug, Clone)]
pub struct RecoveryApproveArgs {
    pub guardian: String,
    pub record: String,
    /// The record's new public key, as stored on the record (`newKey.public`).
    pub new_public_key: String,
    pub target: String,
    /// The record's `carryKeys`.
    pub carry_keys: Vec<String>,
    /// The guardian's withdraw count on the record ([`recovery_epoch_of`]).
    pub epoch: i64,
    /// ms since the epoch; the statement expires [`RECOVERY_STATEMENT_TTL_MS`] later.
    pub now: i64,
}

/// `approve`'s input and output, and `body`: the hash the contract stores for
/// this approval and a later withdraw must name.
#[derive(Debug, Clone)]
pub struct RecoveryApproveStatement {
    pub i: Object,
    pub o: Object,
    pub body: String,
}

/// `approve`, signed by the guardian.
pub fn recovery_approve_input(a: &RecoveryApproveArgs) -> RecoveryApproveStatement {
    let new_key = recovery_sha256(&a.new_public_key);
    let carry = recovery_carry_keys_hash(&a.carry_keys);
    let expires_at = iso_from_ms(a.now + RECOVERY_STATEMENT_TTL_MS);
    let body = recovery_sha256(
        &serde_json::json!([a.guardian, RECOVERY_DOMAIN_APPROVE, a.record, new_key, a.target, carry, a.epoch, expires_at]).to_string(),
    );
    let statement = stream(&a.guardian)
        .set("domain", RECOVERY_DOMAIN_APPROVE)
        .set("record", a.record.as_str())
        .set("newKey", new_key)
        .set("target", a.target.as_str())
        .set("carryKeys", carry)
        .set("epoch", a.epoch)
        .set("expiresAt", expires_at);
    RecoveryApproveStatement {
        i: Object::new().set("guardian", statement),
        o: Object::new().set("record", stream(&a.record)).set("target", stream(&a.target)),
        body,
    }
}

/// `cancel` (the owner's veto), signed by the target's single stake-100 key.
pub fn recovery_cancel_input(owner: &str, record: &str) -> RecoveryIo {
    RecoveryIo { i: Object::new().set("owner", stream(owner)), o: Object::new().set("record", stream(record)) }
}

/// `finalize`, signed by the new key on the record stream, once `finalAt` has passed.
pub fn recovery_finalize_input(record: &str, target: &str) -> RecoveryIo {
    RecoveryIo { i: Object::new().set("record", stream(record)), o: Object::new().set("target", stream(target)) }
}

/// `expire`, signed by the new key on the record stream, once a record still awaiting approvals is past `expiresAt`.
pub fn recovery_expire_input(record: &str, target: &str) -> RecoveryIo {
    RecoveryIo { i: Object::new().set("record", stream(record)), o: Object::new().set("target", stream(target)) }
}

/// One unsigned Varnir.Recovery transaction body, fields in the order the
/// reference signs them. `contract` is `<id>@<version>`; `None` leaves `$o` out.
pub fn recovery_tx_body(contract: &str, namespace: &str, entry: &str, i: Object, o: Option<Object>, expire: i64) -> Object {
    let tx = Object::new()
        .set("$namespace", namespace)
        .set("$contract", contract)
        .set("$entry", entry)
        .set("$expire", expire)
        .set("$i", i);
    match o {
        Some(o) => tx.set("$o", o),
        None => tx,
    }
}

// -- what the ledger stores (as JSON, the `recovery` block and the record) ----

fn truthy(v: &Json) -> bool {
    match v {
        Json::Null => false,
        Json::Bool(b) => *b,
        Json::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Json::String(s) => !s.is_empty(),
        _ => true,
    }
}

/// A JSON number that is a whole number (JavaScript's `Number.isInteger`).
fn whole(v: &Json) -> Option<i64> {
    let f = v.as_f64()?;
    (f.fract() == 0.0 && f.abs() <= 9_007_199_254_740_991.0).then_some(f as i64)
}

/// Whether `config` (an identity's `recovery` block) is a guardian configuration the current contract accepts.
pub fn is_recovery_configured(config: Option<&Json>) -> bool {
    config.is_some_and(|c| c["scheme"].as_str() == Some(RECOVERY_SCHEME) && c["guardians"].is_array())
}

/// The configuration in force at `now` (ms), as the contract's `effective()`
/// reads it: a staged change whose `effectiveAt` has passed is applied (unless
/// a recovery is active), starting a new version with no acknowledgements.
/// An acknowledgement must name this version and its `setupUmid`.
pub fn effective_recovery_config(config: Option<&Json>, now: i64) -> Option<Json> {
    let config = config.filter(|c| truthy(c))?;
    let pending = &config["pending"];
    if !is_recovery_configured(Some(config)) || !truthy(pending) || truthy(&config["active"]) {
        return Some(config.clone());
    }
    // An effectiveAt that does not parse never holds a change back (the reference's NaN comparison).
    if let Some(at) = pending["effectiveAt"].as_str().and_then(parse_iso8601_ms) {
        if now < at {
            return Some(config.clone());
        }
    }
    let version = whole(&config["version"]).filter(|v| *v != 0).unwrap_or(0) + 1;
    let mut base = serde_json::Map::new();
    base.insert("version".into(), Json::from(version));
    if truthy(&config["lastClosedAt"]) {
        base.insert("lastClosedAt".into(), config["lastClosedAt"].clone());
    }
    if pending["disable"] == Json::Bool(true) {
        return Some(Json::Object(base));
    }
    let (Some(guardians), Some(threshold)) = (pending["guardians"].as_array(), whole(&pending["threshold"])) else {
        let mut kept = config.clone();
        if let Some(map) = kept.as_object_mut() {
            map.remove("pending");
        }
        return Some(kept);
    };
    base.insert("scheme".into(), Json::from(RECOVERY_SCHEME));
    base.insert("guardians".into(), Json::Array(guardians.clone()));
    base.insert("threshold".into(), Json::from(threshold));
    base.insert("guardianCount".into(), Json::from(guardians.len()));
    if let Some(umid) = pending.get("umid") {
        base.insert("setupUmid".into(), umid.clone());
    }
    base.insert("acks".into(), Json::Object(serde_json::Map::new()));
    Some(Json::Object(base))
}

/// Guardians that acknowledged the configuration's current version. A wallet
/// shows the identity as protected only once at least `threshold` of them have.
pub fn acknowledged_guardians(config: Option<&Json>) -> Vec<String> {
    let Some(config) = config.filter(|c| is_recovery_configured(Some(c))) else {
        return Vec::new();
    };
    let version = &config["version"];
    config["guardians"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|g| g.as_str())
        .filter(|g| config["acks"].get(*g).is_some_and(|v| json_eq(v, version)))
        .map(str::to_string)
        .collect()
}

/// `===` of two JSON values that are numbers (1 and 1.0 are one number).
fn json_eq(a: &Json, b: &Json) -> bool {
    match (a.as_f64(), b.as_f64()) {
        (Some(x), Some(y)) => x == y,
        _ => a == b && !a.is_null(),
    }
}

/// Whether at least `threshold` guardians acknowledged the current version (see [`acknowledged_guardians`]).
pub fn is_recovery_protected(config: Option<&Json>) -> bool {
    is_recovery_configured(config)
        && config.and_then(|c| c["threshold"].as_f64()).is_some_and(|t| acknowledged_guardians(config).len() as f64 >= t)
}

/// The epoch a guardian's next approval must name: its withdraw count on the record; absent or malformed is 0.
pub fn recovery_epoch_of(record: Option<&Json>, guardian: &str) -> i64 {
    record
        .and_then(|r| r.get("withdrawals"))
        .and_then(|w| w.get(guardian))
        .and_then(whole)
        .filter(|n| *n > 0)
        .unwrap_or(0)
}

/// How a bond of `credits` is split when the recovery completes: `(refund, burnt)`.
pub fn recovery_bond_split(credits: i64) -> (i64, i64) {
    let refund = credits * RECOVERY_BOND_REFUND_PERCENT / 100;
    (refund, credits - refund)
}

// -- the contract's refusals, in plain words ------------------------------------

/// One kind of Varnir.Recovery refusal: the contract texts that identify it
/// (each a substring of the refusal) and the reason to show a person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryRefusalKind {
    pub kind: &'static str,
    pub matches: &'static [&'static str],
    pub reason: &'static str,
}

const fn kind(kind: &'static str, matches: &'static [&'static str], reason: &'static str) -> RecoveryRefusalKind {
    RecoveryRefusalKind { kind, matches, reason }
}

/// Every kind, in the order [`recovery_refusal`] tries them.
pub const RECOVERY_REFUSALS: &[RecoveryRefusalKind] = &[
    kind("alreadySetUp", &["Recovery setup - already set up"], "Recovery is already set up on this identity. Change the guardians with an update instead."),
    kind("notSetUp", &["recovery is not set up"], "Recovery is not set up on this identity."),
    kind("emailedCodeConfig", &["emailed-code guardians are no longer supported"], "This identity still has the old email guardians, which no longer work. The owner must set up guardian identities."),
    kind("emailRefused", &["email fields are refused"], "Guardians are Varnir identities. An email address is never accepted."),
    kind(
        "invalidGuardianSet",
        &["Recovery setup - between", "Recovery setup - each guardian", "Recovery setup - duplicate guardian", "Recovery setup - the owner cannot guard itself", "Recovery setup - threshold must be", "Recovery setup - scheme must be", "Recovery setup - unknown field"],
        "Choose 3 to 10 different guardian identities, not your own, and a threshold from 2 to the number of guardians minus 1.",
    ),
    kind("guardianNotEligible", &["Recovery - guardian "], "One of the guardians cannot act as a guardian (not an ordinary identity with one owner key, recovered, frozen or a Varnir service). Choose another."),
    kind("guardianKey", &["a guardian signs with its single stake-100 owner key alone"], "A guardian must sign with its own owner key. Agent, scoped and co-sign keys can't."),
    kind("ownerKey", &["Recovery cancel - requires the identity's single live stake-100 owner key", "Recovery - requires the identity's stake-100 owner key"], "Only the identity's owner key can do this."),
    kind("recoveryActive", &["a recovery is already active on this identity", "refused while a recovery is active"], "A recovery is already in progress on this identity."),
    kind("cooldown", &["cooldown: wait 24h"], "A recovery closed less than 24 hours ago. Try again after the 24-hour cooldown."),
    kind("frozen", &["Identity frozen - a social recovery is in its 48h waiting period"], "This identity is frozen while a recovery is in its 48-hour wait."),
    kind("configChanged", &["Recovery acknowledge - the configuration is now version", "Recovery acknowledge - setupUmid does not name"], "The owner's guardian list has changed. Read it again and acknowledge the current version."),
    kind("alreadyAcknowledged", &["already acknowledged at this version"], "You have already acknowledged this guardian list."),
    kind("notGuardian", &["Recovery approve - not a guardian of this recovery", "Recovery acknowledge - not a guardian of this identity"], "This identity is not one of the guardians."),
    kind("noBondConfigured", &["Recovery bond - no bond amount is configured", "Recovery start - recovery is not configured (no bond amount)"], "Recovery is not open on this network yet: no bond amount is set."),
    kind("bondAmountChanged", &["Recovery bond - the bond in force is", "Recovery start - the payer's bond is not the"], "The bond amount has changed. Read it again; release the old hold if there is one, then bond again."),
    kind("bondRequestExpired", &["Recovery bond - the signed request has expired", "Recovery bond - notAfter is too far ahead"], "The bond request expired before it reached the ledger. Sign it again."),
    kind("bondHoldOpen", &["a bond hold is already open"], "The payer already holds a bond. Release it before holding another."),
    kind("bondKeyUsed", &["a recovery already took a bond for that key"], "A recovery already used a bond for this key. Make a fresh key."),
    kind("noBondHold", &["the payer holds no recovery bond", "Recovery releaseBond - no bond hold is open"], "The payer holds no bond. The payer must hold the bond before the recovery starts."),
    kind("bondMismatch", &["the payer's bond is bound to another key", "the payer's bond is bound to another target"], "The payer's bond is for another key or another identity. Release it and bond again."),
    kind("bondHoldExpired", &["the payer's bond hold has expired"], "The payer's bond hold has expired (it lasts one hour). Release it and bond again."),
    kind("payerIsTarget", &["the payer cannot be the identity being recovered"], "The payer must be a different identity from the one being recovered."),
    kind("memberPayer", &["the payer belongs to a tenancy; only a hub identity can pay a recovery bond"], "The payer belongs to a tenancy. Only a Varnir identity outside a tenancy can pay a recovery bond."),
    kind("notEnoughCredits", &["Credits - not enough credits"], "The payer does not have enough credits for the bond."),
    kind("keyHasIdentity", &["that key already has an identity"], "This key already has an identity. Make a fresh key for the recovery and never onboard it."),
    kind("carryKeys", &["Recovery start - carryKeys"], "The keys to carry over are not valid: name only the identity's own non-owner keys, including every co-sign key and the treasury key."),
    kind("statementExpired", &["the signed statement has expired", "expiresAt is more than 1 hour ahead", "expiresAt must be an ISO time"], "The signed statement expired before it reached the ledger. Sign it again."),
    kind("alreadyApproved", &["Recovery approve - this guardian already approved"], "This guardian has already approved this recovery."),
    kind("sameSigningKey", &["that signing key already approved for another guardian"], "The same key already approved as another guardian. Each guardian must use its own key."),
    kind("oldEpoch", &["Recovery approve - the statement names epoch"], "This approval was signed before the guardian withdrew. Sign a new approval."),
    kind(
        "statementMismatch",
        &["the statement names another record", "the statement or $o.target names another target", "the statement names another new key", "the statement names other carried keys", "the statement names another approval", "$o.owner is not the identity named in the statement"],
        "The signed statement does not match the recovery on the ledger. Read the recovery again and sign afresh.",
    ),
    kind("notAwaiting", &["the threshold is met; only the owner's cancel can stop this recovery now"], "Enough guardians have approved. Only the owner can stop this recovery now."),
    kind("noApproval", &["this guardian has no approval to withdraw"], "This guardian has no approval to withdraw."),
    kind("sessionExpired", &["session expired; submit an expire transaction"], "This recovery has passed its 7 days and can only be closed as expired."),
    kind("notExpired", &["Recovery expire - not expired"], "This recovery has not expired yet."),
    kind("notWaiting", &["Recovery finalize - record is not waiting"], "This recovery is not in its waiting period, so it cannot be completed."),
    kind("finalAtNotReached", &["Recovery finalize - finalAt has not been reached"], "The 48-hour wait has not ended yet."),
    kind("recordNotOpen", &["record is not open", "is not a guardian-key recovery record", "Recovery - not this identity's active recovery"], "This recovery is closed or is not the active recovery of that identity."),
    kind("removedEntry", &["was removed with the emailed codes"], "Emailed recovery codes are gone. Guardians approve with their own Varnir keys."),
];

/// A recognised Varnir.Recovery refusal.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RecoveryRefusal {
    pub kind: String,
    pub reason: String,
    pub message: String,
}

/// The plain reason for a Varnir.Recovery refusal message, or `None` when it
/// is not one. The first matching kind wins, in [`RECOVERY_REFUSALS`] order.
pub fn recovery_refusal(message: &str) -> Option<RecoveryRefusal> {
    if message.is_empty() {
        return None;
    }
    RECOVERY_REFUSALS.iter().find(|r| r.matches.iter().any(|m| message.contains(m))).map(|r| RecoveryRefusal {
        kind: r.kind.to_string(),
        reason: r.reason.to_string(),
        message: message.to_string(),
    })
}

/// [`recovery_refusal`] of an error a recovery method returned (a ledger
/// rejection carries the contract's text in its message).
pub fn recovery_refusal_of(error: &VarnirError) -> Option<RecoveryRefusal> {
    recovery_refusal(&error.message)
}

/// The record id and the new identity a public key would get, computed
/// locally with no network call: `sha256(publicKey + "recovery")` and
/// `sha256(publicKey + "identity")` over the untagged key, as Varnir.Recovery
/// names them.
pub fn recovery_ids(public_key: &str) -> Result<(String, String), VarnirError> {
    let (_, on_wire) = keys::on_wire_public_key(public_key)?;
    Ok((recovery_sha256(&format!("{on_wire}{RECORD_STREAM_NAME}")), keys::compute_identity(&on_wire)?))
}

/// A record of the current contract (its state, `_id` and `_rev` dropped,
/// with `id`), or `None` for anything else (a missing stream, an emailed-code
/// record, no target).
fn as_recovery_record(id: &str, doc: Option<Json>) -> Option<Json> {
    let mut doc = doc?;
    if doc["scheme"].as_str() != Some(RECOVERY_SCHEME) || !doc["target"].as_str().is_some_and(|t| !t.is_empty()) || !doc["guardians"].is_array() {
        return None;
    }
    let map = doc.as_object_mut()?;
    map.remove("_id");
    map.remove("_rev");
    map.insert("id".into(), Json::from(id));
    Some(doc)
}

/// What [`Client::start_recovery`] returns: the session client (whose identity
/// IS the record), the record id, the identity the recovery will create, and
/// the start's umid.
pub struct RecoveryStart {
    pub client: Client,
    pub record_id: String,
    pub new_identity: String,
    pub umid: String,
}

/// The guardian list version a person was shown, for [`Client::acknowledge_guardian`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryAckExpectation {
    pub version: i64,
    pub setup_umid: String,
}

impl Client {
    fn recovery_contract_ref(&self, action: &str) -> Result<String, VarnirError> {
        self.require_contract(&self.recovery_contract, "recovery_contract", action)
    }

    fn require_recovery_nodes(&self, action: &str) -> Result<(), VarnirError> {
        if self.ledger_nodes.is_empty() {
            return Err(refuse(format!(
                "{action} sends to and reads from the ledger nodes themselves: set ClientOptions::ledger_nodes (the public node URLs, in node order)."
            )));
        }
        Ok(())
    }

    /// Signs `envelope`'s transaction body and sends it to the ledger nodes in order.
    fn send_to_ledger_nodes(&self, action: &str, envelope: Object) -> Result<String, VarnirError> {
        let body = transactions::canonical_string(&envelope)?;
        let order: Vec<&String> = self.ledger_nodes.iter().collect();
        let (answer, failed) = self.submit_through_nodes(&order, &body)?;
        let receipt = read_ledger_response(&answer, failed)?;
        if receipt.umid.is_empty() {
            return Err(VarnirError::with_code(
                ErrorCode::OutcomeUnknown,
                format!("The ledger accepted the {action} but returned no transaction id to track it by."),
            ));
        }
        Ok(receipt.umid)
    }

    /// The `$expire` a recovery transaction carries: the recovery clock (the one its statements
    /// read) plus `expire_after_ms`, as the reference stamps both from one clock.
    fn recovery_expire(&self) -> i64 {
        recovery_now() + self.expire_after_ms
    }

    /// Signs a Varnir.Recovery transaction with this client's key, keyed by
    /// this identity, and sends it to the ledger nodes. `$expire` is stamped
    /// before signing, in the field order the reference sends.
    fn send_recovery_tx(&self, action: &str, entry: &str, i: Object, o: Option<Object>) -> Result<String, VarnirError> {
        let contract = self.recovery_contract_ref(action)?;
        self.require_recovery_nodes(action)?;
        let tx = recovery_tx_body(&contract, &self.namespace, entry, i, o, self.recovery_expire());
        let signature = sign_payload(&transactions::canonical_string(&tx)?, &self.private_key)?;
        self.send_to_ledger_nodes(action, recovery_envelope(false, tx, &self.identity, &signature))
    }

    /// Agreeing ledger nodes a recovery read needs: at least 2 (no testnet
    /// exception, never the gateway fallback); only
    /// `allow_single_node_recovery_reads` lowers it to `node_read_quorum`. One
    /// lying node cannot set the epoch a guardian signs, the record fields,
    /// the owner's config version, the acknowledgements or the bond alone.
    fn recovery_quorum(&self) -> usize {
        if self.allow_single_node_recovery_reads {
            self.node_read_quorum
        } else {
            self.node_read_quorum.max(2)
        }
    }

    /// One stream's state from `recovery_quorum` agreeing ledger nodes, or
    /// `None` when they agree it does not exist. A failed or disputed read is
    /// a retryable `NODE_UNREACHABLE` (nothing was signed or sent); fewer
    /// nodes than the agreement needs is `VALIDATION`.
    fn read_recovery_stream(&self, action: &str, id: &str) -> Result<Option<Json>, VarnirError> {
        let need = self.recovery_quorum();
        let have = self.ledger_nodes.len();
        if have < need {
            return Err(refuse(format!(
                "{action}: give at least {need} ledger nodes (recovery reads need {need} agreeing nodes; allow_single_node_recovery_reads is only for a private dev/test ledger). Got {have}."
            )));
        }
        let read = self.read_agreed_streams_with(&[id.to_string()], need, false)?.remove(0);
        if read.failed {
            return Err(VarnirError::unreachable(format!(
                "{action} could not read {id} from {need} agreeing ledger nodes, so nothing was sent: {}",
                read.why
            )));
        }
        Ok(read.doc)
    }

    /// The record `action` acts on: `NOT_FOUND` when it is not one, `NODE_UNREACHABLE` when the read failed.
    fn require_recovery_record(&self, action: &str, record_id: &str) -> Result<Json, VarnirError> {
        as_recovery_record(record_id, self.read_recovery_stream(action, record_id)?).ok_or_else(|| {
            VarnirError::with_code(ErrorCode::NotFound, format!("{action}: {record_id} is not a guardian-key recovery record on the ledger."))
        })
    }

    /// Turns social recovery on for this identity, at once: 3 to 10 guardian
    /// identity ids and a threshold from 2 to the guardian count minus 1.
    /// Signed with this identity's owner key. Refused by the contract when
    /// recovery is already set up (use [`Client::update_recovery`]) or a
    /// recovery is active. Each guardian should then acknowledge; a wallet
    /// shows the identity as protected only once `threshold` of them have
    /// ([`is_recovery_protected`]). Returns the umid.
    pub fn setup_recovery(&self, set: &RecoveryGuardianSet) -> Result<String, VarnirError> {
        let input = recovery_setup_input(&self.identity, set)?;
        self.send_recovery_tx("setupRecovery", "setup", input, None)
    }

    /// Stages a new guardian set, applied 48 hours later (the config's
    /// `pending`), or drops a staged change with [`RecoveryUpdate::Revert`].
    /// The new version needs fresh acknowledgements. Refused while a recovery
    /// is active.
    pub fn update_recovery(&self, update: &RecoveryUpdate) -> Result<String, VarnirError> {
        let input = recovery_update_input(&self.identity, update)?;
        self.send_recovery_tx("updateRecovery", "update", input, None)
    }

    /// Stages turning recovery off, applied 48 hours later. Refused while a recovery is active.
    pub fn disable_recovery(&self) -> Result<String, VarnirError> {
        self.send_recovery_tx("disableRecovery", "disable", recovery_disable_input(&self.identity), None)
    }

    /// The owner's veto: cancels this identity's active recovery at any point
    /// while it is open, during the 48-hour wait too. The bond is burnt.
    /// Needs this identity's single live owner key.
    pub fn cancel_recovery(&self, record_id: &str) -> Result<String, VarnirError> {
        let io = recovery_cancel_input(&self.identity, record_id);
        self.send_recovery_tx("cancelRecovery", "cancel", io.i, Some(io.o))
    }

    /// As a guardian of `owner`: "I agree to guard this identity at its
    /// current guardian list". Reads the owner's configuration in force from
    /// the ledger nodes and signs its version and the umid of the setup or
    /// update that made it. `NOT_FOUND` when `owner` has no guardian
    /// configuration, `VALIDATION` when this identity is not one of its
    /// guardians, or when `expected` (the version a person was shown) no
    /// longer matches.
    pub fn acknowledge_guardian(&self, owner: &str, expected: Option<&RecoveryAckExpectation>) -> Result<String, VarnirError> {
        let doc = self.read_recovery_stream("acknowledgeGuardian", owner)?;
        let config = effective_recovery_config(doc.as_ref().map(|d| &d["recovery"]).filter(|r| r.is_object()), recovery_now());
        let config = match config {
            Some(c) if is_recovery_configured(Some(&c)) && c["setupUmid"].is_string() => c,
            _ => {
                return Err(VarnirError::with_code(
                    ErrorCode::NotFound,
                    format!("acknowledgeGuardian: {owner} has no guardian configuration on the ledger."),
                ))
            }
        };
        let me = Json::from(self.identity.as_str());
        if !config["guardians"].as_array().is_some_and(|g| g.contains(&me)) {
            return Err(refuse(format!("acknowledgeGuardian: {} is not a guardian of {owner}.", self.identity)));
        }
        let version = whole(&config["version"]).unwrap_or(0);
        let setup_umid = config["setupUmid"].as_str().unwrap_or_default();
        if let Some(e) = expected {
            if e.version != version || e.setup_umid != setup_umid {
                return Err(refuse(format!(
                    "acknowledgeGuardian: {owner}'s guardian list changed since it was shown (now version {version}); nothing was sent. Review it again."
                )));
            }
        }
        let io = recovery_acknowledge_input(&self.identity, owner, version, setup_umid);
        self.send_recovery_tx("acknowledgeGuardian", "acknowledge", io.i, Some(io.o))
    }

    /// The bond in force (credits) from Varnir.Recovery's contract data, read
    /// from every configured ledger node: the answer MORE THAN HALF of them
    /// give (an amount, or "none set"). `None` means more than half agree no
    /// amount is set. When no answer has that majority it is a retryable
    /// `NODE_UNREACHABLE`: one node's answer is never enough on its own.
    pub fn get_recovery_bond(&self) -> Result<Option<i64>, VarnirError> {
        let contract = self.recovery_contract_ref("getRecoveryBond")?;
        self.require_recovery_nodes("getRecoveryBond")?;
        let data_id = format!("{}:data", contract.split('@').next().unwrap_or_default());
        let body = serde_json::json!({ "$streams": [data_id] }).to_string();
        let nodes = &self.ledger_nodes;
        let answers: Vec<Option<Option<i64>>> = std::thread::scope(|scope| {
            let asks: Vec<_> = nodes
                .iter()
                .map(|node| {
                    let (body, data_id) = (&body, &data_id);
                    scope.spawn(move || self.ask_bond(node, body, data_id))
                })
                .collect();
            asks.into_iter().map(|a| a.join().unwrap_or(None)).collect()
        });
        let mut votes: Vec<(Option<i64>, usize)> = Vec::new();
        for answer in answers.into_iter().flatten() {
            match votes.iter_mut().find(|(a, _)| *a == answer) {
                Some((_, count)) => *count += 1,
                None => votes.push((answer, 1)),
            }
        }
        if let Some((answer, _)) = votes.iter().find(|(_, count)| count * 2 > nodes.len()) {
            return Ok(*answer);
        }
        let seen: Vec<String> = votes
            .iter()
            .map(|(a, c)| format!("[{},{c}]", a.map(|n| n.to_string()).unwrap_or_else(|| "null".into())))
            .collect();
        Err(VarnirError::unreachable(format!(
            "getRecoveryBond: no answer from more than half of the {} ledger nodes ([{}]).",
            nodes.len(),
            seen.join(",")
        )))
    }

    /// One node's answer for the bond: `Some(Some(n))`, `Some(None)` (it
    /// answered: none set), or `None` (no answer).
    fn ask_bond(&self, node: &str, body: &str, data_id: &str) -> Option<Option<i64>> {
        let request = Request::new(Verb::Post, Base::Gateway, "/a/stream")
            .with_body(body, "application/json")
            .with_header("accept", "application/json")
            .with_header("user-agent", USER_AGENT)
            .with_timeout(crate::tenant::DEFAULT_NODE_READ_TIMEOUT);
        let response = self.transport.send_to_node(node.trim_end_matches('/'), &request).ok()?;
        if !response.is_success() {
            return None;
        }
        let items = match serde_json::from_str::<Json>(&response.body).ok()? {
            Json::Array(items) => items,
            _ => return None,
        };
        let doc = items.iter().find(|d| d.is_object() && d["_id"].as_str() == Some(data_id));
        Some(doc.and_then(|d| whole(&d["data"]["bondCredits"])))
    }

    /// As the PAYER (this identity, a hub identity holding the credits): holds
    /// the bond for a recovery of `target` by the key `new_public_key` (the
    /// hold is bound to its hash). `credits` `None` is the bond in force
    /// ([`Client::get_recovery_bond`]). The hold lasts one hour;
    /// [`Client::start_recovery`] naming this payer takes it. The whole bond
    /// is lost if the owner cancels or the recovery expires; 90% comes back
    /// to the recovered account if it completes.
    pub fn bond_recovery(&self, new_public_key: &str, target: &str, credits: Option<i64>) -> Result<String, VarnirError> {
        let credits = match credits {
            Some(credits) => credits,
            None => self.get_recovery_bond()?.ok_or_else(|| {
                VarnirError::with_code(ErrorCode::NotFound, "bondRecovery: no recovery bond amount is set on this network, so nothing was sent.")
            })?,
        };
        let (_, public_key) = keys::on_wire_public_key(new_public_key)?;
        let input = recovery_bond_input(&self.identity, &public_key, target, credits, recovery_now())?;
        self.send_recovery_tx("bondRecovery", "bond", input, None)
    }

    /// As the payer: gives an untaken bond hold back to this identity's credits.
    pub fn release_recovery_bond(&self) -> Result<String, VarnirError> {
        self.send_recovery_tx("releaseRecoveryBond", "releaseBond", recovery_release_bond_input(&self.identity), None)
    }

    /// The `recovery` block on an identity's state, as stored
    /// ([`effective_recovery_config`] applies a due staged change), read from
    /// agreeing ledger nodes; this client's own identity when `None`. `None`
    /// means the nodes agree there is none. A failed or disputed read is a
    /// retryable `NODE_UNREACHABLE`, never `None`: an owner cannot miss an
    /// active recovery.
    pub fn get_recovery_config(&self, identity: Option<&str>) -> Result<Option<Json>, VarnirError> {
        let doc = self.read_recovery_stream("getRecoveryConfig", identity.unwrap_or(&self.identity))?;
        Ok(doc.map(|d| d["recovery"].clone()).filter(Json::is_object))
    }

    /// Starts a recovery of `target` with a brand-new key (`options.private_key`),
    /// self-signed (`$selfsign`, `$sigs.otk`), taking the bond the `payer`
    /// identity holds for this key ([`Client::bond_recovery`], first). Never
    /// onboard the recovery key: the contract refuses a key that already has
    /// an identity. Returns a client whose identity IS the record (built from
    /// `options` with the identity replaced), the one
    /// [`Client::finalize_recovery`] and [`Client::expire_recovery`] are
    /// called on.
    ///
    /// `carry_keys` names non-owner keys of `target` (their hash, from
    /// `list_ledger_keys`) to keep on the recovered identity; every co-sign
    /// (stake-80) key and the treasury key must be included.
    pub fn start_recovery(mut options: ClientOptions, target: &str, payer: &str, carry_keys: &[String]) -> Result<RecoveryStart, VarnirError> {
        let private_key = options.private_key.clone();
        let public_key = crate::client::public_key_for_private_key(&private_key)?;
        let (key_type, on_wire) = keys::on_wire_public_key(&public_key)?;
        let (record_id, new_identity) = recovery_ids(&on_wire)?;
        options.identity = record_id.clone();
        let client = Client::new(options)?;
        let contract = client.recovery_contract_ref("startRecovery")?;
        let io = recovery_start_input(&on_wire, key_type, target, payer, carry_keys)?;
        client.require_recovery_nodes("startRecovery")?;
        let tx = recovery_tx_body(&contract, &client.namespace, "start", io.i, Some(io.o), client.recovery_expire());
        // Nothing on the ledger vouches for this key yet: the transaction
        // carries the key inline and signs for itself, as onboarding does.
        let signature = sign_payload(&transactions::canonical_string(&tx)?, &private_key)?;
        let umid = client.send_to_ledger_nodes("recovery start", recovery_envelope(true, tx, "otk", &signature))?;
        Ok(RecoveryStart { client, record_id, new_identity, umid })
    }

    /// As a guardian (this identity): approves recovery `record_id`. Reads the
    /// record from the ledger nodes and signs a statement naming the record,
    /// the hash of its new key, the target, the carried keys and this
    /// guardian's epoch; the statement expires 50 minutes after signing. Only
    /// approve after checking the new key's fingerprint with the person by
    /// phone or in person.
    pub fn approve_recovery(&self, record_id: &str) -> Result<String, VarnirError> {
        let record = self.require_recovery_record("approveRecovery", record_id)?;
        let me = Json::from(self.identity.as_str());
        if !record["guardians"].as_array().is_some_and(|g| g.contains(&me)) {
            return Err(refuse(format!("approveRecovery: {} is not a guardian of recovery {record_id}.", self.identity)));
        }
        let carry_keys: Vec<String> =
            record["carryKeys"].as_array().into_iter().flatten().filter_map(|k| k.as_str().map(str::to_string)).collect();
        let a = recovery_approve_input(&RecoveryApproveArgs {
            guardian: self.identity.clone(),
            record: record_id.to_string(),
            new_public_key: record["newKey"]["public"].as_str().unwrap_or_default().to_string(),
            target: record["target"].as_str().unwrap_or_default().to_string(),
            carry_keys,
            epoch: recovery_epoch_of(Some(&record), &self.identity),
            now: recovery_now(),
        });
        self.send_recovery_tx("approveRecovery", "approve", a.i, Some(a.o))
    }

    /// The record this session client acts on (finalize, expire): `NOT_FOUND` when missing, `NODE_UNREACHABLE` when the read failed.
    fn require_own_recovery(&self, action: &str) -> Result<Json, VarnirError> {
        as_recovery_record(&self.identity, self.read_recovery_stream(action, &self.identity)?).ok_or_else(|| {
            VarnirError::with_code(
                ErrorCode::NotFound,
                format!("No recovery record found for {} - was this client built from startRecovery?", self.identity),
            )
        })
    }

    /// Completes the recovery once the 48-hour wait (`finalAt`) has passed:
    /// the account moves to the new identity derived from the new key, which
    /// also gets 90% of the bond, and the old identity is tombstoned. Called
    /// on the client [`Client::start_recovery`] returned. Work then continues
    /// from the new identity, not from this client.
    pub fn finalize_recovery(&self) -> Result<String, VarnirError> {
        let record = self.require_own_recovery("finalizeRecovery")?;
        let io = recovery_finalize_input(&self.identity, record["target"].as_str().unwrap_or_default());
        self.send_recovery_tx("finalizeRecovery", "finalize", io.i, Some(io.o))
    }

    /// Closes this recovery as expired once its 7-day session has passed
    /// without enough approvals. The bond is burnt. Called on the session client.
    pub fn expire_recovery(&self) -> Result<String, VarnirError> {
        let record = self.require_own_recovery("expireRecovery")?;
        let io = recovery_expire_input(&self.identity, record["target"].as_str().unwrap_or_default());
        self.send_recovery_tx("expireRecovery", "expire", io.i, Some(io.o))
    }

    /// A recovery record (its state with `id`) from agreeing ledger nodes;
    /// this client's own identity when `None` (the record, for a client
    /// [`Client::start_recovery`] returned). `None` means the nodes agree it
    /// is not a guardian-key recovery record. A failed or disputed read is a
    /// retryable `NODE_UNREACHABLE`, never `None`.
    pub fn get_recovery(&self, record_id: Option<&str>) -> Result<Option<Json>, VarnirError> {
        let id = record_id.unwrap_or(&self.identity);
        Ok(as_recovery_record(id, self.read_recovery_stream("getRecovery", id)?))
    }
}
