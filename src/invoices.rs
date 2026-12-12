//! Invoices on the ledger: the pure helpers (`Varnir.Invoices`).
//!
//! Ported from the TypeScript SDK's `src/invoices.ts` through the Python
//! reference port; the shared vectors (`tests/vectors/invoices.json`,
//! generated from that file) pin every answer here byte for byte.
//!
//! The ledger (`Varnir.Invoices`) is the authority. These mirror it so a
//! client can build the unsigned `create` / `cancel`, name the invoice's id
//! and see a clash before anything is signed.
//!
//! What the ledger holds for an invoice is exactly `network`, `token`,
//! `amount` and `expires` (plus the wallet it is paid to and its creator). The
//! name, description, reference and webhook URL are NOT on the ledger: they
//! are the scanner's display copy (`POST /api/invoices` with
//! `ledgerInvoiceId`).
//!
//! **Key order is the contract** (see [`crate::transactions`]): `$namespace`
//! first, `$expire` last, as the TypeScript builder writes them.
//!
//! Amounts are decimal STRINGS in raw units and are never turned into a
//! number: the vectors include 2^128 - 1 and the next amount after it, which a
//! `u128` cannot hold (a created invoice is limited to 30 digits, but the
//! helpers answer for whatever the ledger's index holds).

use std::cmp::Ordering;

use activeledger::canonical::Object;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::client::Client;

/// How long an invoice stays open when the caller names no expiry. The ledger
/// allows at most 30 days (`INVOICE_EXPIRY_MAX_MS`, on the CONSENSUS clock),
/// so the default leaves an hour for this machine's clock to be ahead.
pub const INVOICE_DEFAULT_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000 - 60 * 60 * 1000;

/// `(0x)?[0-9A-Fa-f]+`, the whole string.
fn is_hex_token(text: &str) -> bool {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The contracts' `canonicalNetwork`: lower case, the Tron spellings folded.
fn canonical_network(network: &str) -> String {
    let lowered = network.to_lowercase();
    match lowered.as_str() {
        "trx-nile" => "niles".to_string(),
        "trx-shasta" => "shasta".to_string(),
        _ => lowered,
    }
}

/// A token as invoices key it: a hex address in lower case (the `0x` kept),
/// anything else as given. `None` and the empty string are `#native`.
pub fn invoice_token(token: Option<&str>) -> String {
    let text = match token {
        Some(text) if !text.is_empty() => text,
        _ => "#native",
    };
    if is_hex_token(text) {
        text.to_lowercase()
    } else {
        text.to_string()
    }
}

/// `Varnir.Invoices` indexKey: `"<canonical network>:<token>:<amount>"`, a hex
/// token lower case without its `0x`.
pub fn invoice_index_key(network: &str, token: Option<&str>, amount: &str) -> String {
    let token = invoice_token(token);
    let token = match token.strip_prefix("0x") {
        Some(rest) if is_hex_token(&token) => rest.to_string(),
        _ => token,
    };
    format!("{}:{token}:{amount}", canonical_network(network))
}

/// The ledger id of the invoice a `create` makes: `sha256(umid + "invoice")`, hex.
pub fn invoice_id_of(umid: &str) -> String {
    Sha256::digest(format!("{umid}invoice").as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// One open entry of a wallet's invoice index: unexpired, or reserved by a held ledger payment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenInvoice {
    pub key: String,
    pub invoice_id: String,
    pub expires: i64,
    /// The `l2.hold` id of the held ledger payment (`payinvoice`) reserving this invoice.
    pub reserved: Option<String>,
}

/// `Varnir.Invoices` `openIndexOf`'s keep rule for one index entry: unexpired, or reserved by a held ledger
/// payment. Returns the entry's `invoiceId` and `expires` when kept.
fn open_entry(entry: &Value, now: i64) -> Option<(&str, i64)> {
    let invoice_id = entry.get("invoiceId")?.as_str()?;
    let expires = json_int(entry.get("expires")?)?;
    (expires > now || entry.get("reserved").is_some()).then_some((invoice_id, expires))
}

/// A JSON integer (not a bool, not a float).
fn json_int(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_u64().map(|u| i64::try_from(u).unwrap_or(i64::MAX)))
}

/// The wallet's open invoices, sorted by key: unexpired entries, and entries a held ledger payment reserves
/// (`reserved: <l2.hold id>`) also past their expiry.
pub fn open_invoices_of(wallet: &Value, now: i64) -> Vec<OpenInvoice> {
    let Some(index) = wallet.get("openInvoices").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut keys: Vec<&String> = index.keys().collect();
    keys.sort();
    keys.into_iter()
        .filter_map(|key| {
            let entry = &index[key];
            let (invoice_id, expires) = open_entry(entry, now)?;
            Some(OpenInvoice {
                key: key.clone(),
                invoice_id: invoice_id.to_string(),
                expires,
                reserved: entry
                    .get("reserved")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            })
        })
        .collect()
}

/// Compares two non-negative decimal strings by value, whatever their length.
pub fn compare_amounts(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.trim_start_matches('0'), b.trim_start_matches('0'));
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// `amount + 1` on a decimal string.
pub(crate) fn decimal_plus_one(amount: &str) -> String {
    let mut digits: Vec<u8> = amount.trim_start_matches('0').bytes().collect();
    let mut at = digits.len();
    loop {
        if at == 0 {
            digits.insert(0, b'1');
            break;
        }
        at -= 1;
        if digits[at] == b'9' {
            digits[at] = b'0';
        } else {
            digits[at] += 1;
            break;
        }
    }
    String::from_utf8(digits).unwrap_or_default()
}

/// `None` when `amount` is free on the wallet for this asset, else the next
/// free amount: the amount plus one smallest unit, then plus two, ..., the one
/// the ledger's clash refusal names. Expired entries do not count, unless a held ledger payment reserves them: a
/// reserved entry stays taken past its expiry, as `Varnir.Invoices` `openIndexOf` keeps it. An amount
/// that is not a plain integer is taken to be free (the ledger decides).
pub fn next_free_invoice_amount(
    wallet: &Value,
    network: &str,
    token: Option<&str>,
    amount: &str,
    now: i64,
) -> Option<String> {
    let index = wallet.get("openInvoices").and_then(Value::as_object);
    let taken = |candidate: &str| -> bool {
        let Some(index) = index else { return false };
        index
            .get(&invoice_index_key(network, token, candidate))
            .is_some_and(|entry| open_entry(entry, now).is_some())
    };
    if amount.is_empty() || !amount.bytes().all(|b| b.is_ascii_digit()) || !taken(amount) {
        return None;
    }
    let mut next = decimal_plus_one(amount);
    while taken(&next) {
        next = decimal_plus_one(&next);
    }
    Some(next)
}

/// The next free amount a `INVOICE_AMOUNT_TAKEN <n>` refusal names, else `None`.
///
/// `<n>` is one to 30 digits with no leading zero, followed by a word
/// boundary: the whole message is searched, every occurrence in turn.
pub fn parse_invoice_amount_taken(message: &str) -> Option<String> {
    const MARK: &str = "INVOICE_AMOUNT_TAKEN ";
    let mut from = 0;
    while let Some(found) = message[from..].find(MARK) {
        let start = from + found + MARK.len();
        let rest = &message[start..];
        let run = rest.bytes().take_while(u8::is_ascii_digit).count();
        let boundary = rest[run..]
            .chars()
            .next()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        if (1..=30).contains(&run) && !rest.starts_with('0') && boundary {
            return Some(rest[..run].to_string());
        }
        from = start;
    }
    None
}

/// The unsigned `Varnir.Invoices` `create` for a hub invoice (no tenancy tag).
///
/// `$namespace, $contract, $entry, $i{owner{$stream, invoice{network, token,
/// amount, expires}}}, $o{wallet{$stream}}, $expire`. `contract` is the bare
/// contract id (`@1` is added); `expires` is the invoice's own expiry (ms);
/// `expire` is the transaction's (`$expire`, three minutes ahead). `network`
/// is the ledger code (`TRX-NILE`), `amount` raw units.
#[allow(clippy::too_many_arguments)]
pub fn invoice_create_tx(
    contract: &str,
    creator: &str,
    wallet: &str,
    network: &str,
    token: &str,
    amount: &str,
    expires: i64,
    namespace: &str,
    expire: i64,
) -> Object {
    create_tx(contract, creator, wallet, network, token, amount, expires, namespace, expire, None)
}

/// The tenancy a member-signed invoice carries: the tenancy, its fee config
/// version, the creator's shard and the fee terms that apply now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvoiceTenantTag {
    pub id: String,
    pub version: i64,
    pub shard_id: String,
    pub fees: InvoiceFees,
}

/// The unsigned MEMBER-SIGNED tenancy `create` (decision
/// the member-signed invoices decision): as
/// [`invoice_create_tx`], with `$i.owner.tenant = {id, version, maxFee: "0",
/// invoiceFee}` after the invoice, the creator's shard named as an UNSIGNED
/// `$o.tenant` (the ledger takes it only from a tenancy whose current invoice
/// fee rule has `memberSigned: true`, the creator's own membership record being
/// the proof), and `$r.tenant` (the master, read with it) after `$expire`.
/// `expire` must lie within the next hour: the ledger refuses a member-signed
/// create without one.
#[allow(clippy::too_many_arguments)]
pub fn invoice_create_tx_member_signed(
    contract: &str,
    creator: &str,
    wallet: &str,
    network: &str,
    token: &str,
    amount: &str,
    expires: i64,
    namespace: &str,
    expire: i64,
    tenant: &InvoiceTenantTag,
) -> Object {
    create_tx(contract, creator, wallet, network, token, amount, expires, namespace, expire, Some(tenant))
        .set("$r", Object::new().set("tenant", tenant.id.as_str()))
}

#[allow(clippy::too_many_arguments)]
fn create_tx(
    contract: &str,
    creator: &str,
    wallet: &str,
    network: &str,
    token: &str,
    amount: &str,
    expires: i64,
    namespace: &str,
    expire: i64,
    tenant: Option<&InvoiceTenantTag>,
) -> Object {
    let mut owner = Object::new().set("$stream", creator).set(
        "invoice",
        Object::new()
            .set("network", network)
            .set("token", token)
            .set("amount", amount)
            .set("expires", expires),
    );
    let mut outputs = Object::new().set("wallet", Object::new().set("$stream", wallet));
    if let Some(tenant) = tenant {
        owner = owner.set(
            "tenant",
            Object::new()
                .set("id", tenant.id.as_str())
                .set("version", tenant.version)
                .set("maxFee", "0")
                .set("invoiceFee", tenant.fees.to_object()),
        );
        outputs = outputs.set("tenant", Object::new().set("$stream", tenant.shard_id.as_str()));
    }
    Object::new()
        .set("$namespace", namespace)
        .set("$contract", Client::contract_ref(contract))
        .set("$entry", "create")
        .set("$i", Object::new().set("owner", owner))
        .set("$o", outputs)
        .set("$expire", expire)
}

/// The unsigned `cancel`: the creator closes its open invoice and frees the amount.
pub fn invoice_cancel_tx(
    contract: &str,
    creator: &str,
    invoice: &str,
    wallet: &str,
    namespace: &str,
    expire: i64,
) -> Object {
    Object::new()
        .set("$namespace", namespace)
        .set("$contract", Client::contract_ref(contract))
        .set("$entry", "cancel")
        .set(
            "$i",
            Object::new().set("owner", Object::new().set("$stream", creator)),
        )
        .set(
            "$o",
            Object::new()
                .set("invoice", Object::new().set("$stream", invoice))
                .set("wallet", Object::new().set("$stream", wallet)),
        )
        .set("$expire", expire)
}

/// How long after a token's `$expire` a transaction that a node accepted may
/// still commit: the node's contract run timeout (20 minutes) plus 5 minutes
/// (the servers' environment variables GAS_MOVE_UNCONFIRMED_SUBMIT_MS,
/// the memory-tuning notes).
pub const LATE_COMMIT_WINDOW_MS: i64 = 25 * 60 * 1000;
/// Added to [`LATE_COMMIT_WINDOW_MS`] for clock skew.
pub const CLOCK_SKEW_MARGIN_MS: i64 = 60 * 1000;
/// The longest a retry token may lie ahead (it is the transaction's own expiry).
pub const MAX_TOKEN_AHEAD_MS: i64 = 30 * 60 * 1000;

/// The time (ms) from which a miss under a PAST retry token is definite:
/// `token + 25 minutes + 60 seconds`.
pub fn late_commit_safe_at(token: i64) -> i64 {
    token + LATE_COMMIT_WINDOW_MS + CLOCK_SKEW_MARGIN_MS
}

// -- the umid of a signed entry ------------------------------------------------

/// The umids a signed entry can have on the ledger (Activeledger
/// `TransactionId.of`, the minigate's `umid.ts`): at network build 51103 or
/// more `sha256(<the serialised $tx>)`, below it `sha256(<the whole entry as
/// sent>)` (`$sigs` included; the client sends no node fields). Both are tried:
/// the client does not know the nodes' build. `tx_text` and `entry_text` are
/// the EXACT bytes signed and sent (this SDK sends `$sigs` before `$tx`, and the
/// node hashes the entry in the order it arrived).
pub fn entry_umid_candidates(tx_text: &str, entry_text: &str) -> [String; 2] {
    [sha256_hex(tx_text), sha256_hex(entry_text)]
}

fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

// -- the fee terms a tenancy invoice snapshots ------------------------------------

/// One fee's terms for one asset, as an invoice snapshots them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvoiceFeeTerms {
    pub bps: i64,
    pub min: String,
    pub flat: String,
}

/// A tenancy invoice's two fees: the service fee (never 0) and the optional
/// invoice deposit fee.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvoiceFees {
    pub service: InvoiceFeeTerms,
    pub deposit: Option<InvoiceFeeTerms>,
}

impl InvoiceFeeTerms {
    fn to_object(&self) -> Object {
        Object::new().set("bps", self.bps).set("min", self.min.as_str()).set("flat", self.flat.as_str())
    }
}

impl InvoiceFees {
    /// `{service, deposit}` as the tag signs it (`deposit: null` when there is none).
    pub fn to_object(&self) -> Object {
        let deposit = match &self.deposit {
            Some(terms) => activeledger::canonical::Value::Object(terms.to_object()),
            None => activeledger::canonical::Value::Null,
        };
        Object::new().set("service", self.service.to_object()).set("deposit", deposit)
    }
}

/// `[0-9]{1,30}`.
fn fee_digits(value: &Value) -> Option<&str> {
    value.as_str().filter(|s| (1..=30).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()))
}

/// A decimal string without leading zeros (`"0"` for zero), as `BigInt(...).toString()`.
fn plain(digits: &str) -> String {
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() { "0".to_string() } else { trimmed.to_string() }
}

fn lower(a: &str, b: &str) -> String {
    plain(if compare_amounts(a, b).is_lt() { a } else { b })
}

const FEE_MALFORMED: &str = "the tenancy's invoice fee is malformed";

/// One part of the rule for `asset_key`, clamped to Varnir's ceiling part `cap`
/// (`Varnir.Invoices` clamp); `None` when the rule does not price the asset.
fn clamp(part: &Value, cap: &Value, asset_key: &str) -> Result<Option<InvoiceFeeTerms>, String> {
    let bps = part.get("bps").and_then(json_int).filter(|bps| (0..=300).contains(bps));
    let (Some(bps), true) = (bps, part.is_object() && part["assets"].is_object()) else {
        return Err(FEE_MALFORMED.to_string());
    };
    let row = &part["assets"][asset_key];
    if row.is_null() {
        return Ok(None);
    }
    let (Some(min), Some(flat)) = (fee_digits(&row["min"]), fee_digits(&row["flat"])) else {
        return Err(FEE_MALFORMED.to_string());
    };
    let cap_row = if cap.is_object() && cap["assets"].is_object() { &cap["assets"][asset_key] } else { &Value::Null };
    let cap_of = |field: &str| if cap_row.is_object() { fee_digits(&cap_row[field]).unwrap_or("0") } else { "0" };
    let cap_bps = if cap.is_object() { cap.get("bps").and_then(json_int).unwrap_or(0) } else { 0 };
    Ok(Some(InvoiceFeeTerms { bps: bps.min(cap_bps), min: lower(min, cap_of("min")), flat: lower(flat, cap_of("flat")) }))
}

/// The fees a tenancy invoice snapshots now (`Varnir.Invoices` tenancyTerms):
/// the tenancy's `invoiceFee` at fee config `version` (the master's current or
/// previous config) for `network:token` (the wallet's ledger network code),
/// clamped to Varnir's `invoiceFeeCeiling` (its default: 1.2% service, 1%
/// deposit, no asset caps). `Err` with the ledger's reason when the tenancy
/// has no invoice fee, does not invoice this asset, or would charge a service
/// fee minimum of 0. Ported from `invoiceTermsFor`.
pub fn invoice_terms_for(master: &Value, version: i64, network: &str, token: Option<&str>) -> Result<InvoiceFees, String> {
    if !master.is_object() {
        return Err("the tenancy could not be read".to_string());
    }
    let of_version = |config: &Value| config.is_object() && config.get("version").and_then(json_int) == Some(version);
    let config = if of_version(&master["feeConfig"]) {
        &master["feeConfig"]
    } else if of_version(&master["previousFeeConfig"]) {
        &master["previousFeeConfig"]
    } else {
        &Value::Null
    };
    let rule = &config["invoiceFee"];
    if !rule.is_object() || !rule["service"].is_object() {
        return Err("this tenancy has set no invoice fee: its members cannot create invoices until it does".to_string());
    }
    let default_ceiling = serde_json::json!({"service": {"bps": 120, "assets": {}}, "deposit": {"bps": 100, "assets": {}}});
    let ceiling = if master["invoiceFeeCeiling"].is_null() { &default_ceiling } else { &master["invoiceFeeCeiling"] };
    let asset_key = format!("{network}:{}", invoice_token(token));
    let Some(service) = clamp(&rule["service"], &ceiling["service"], &asset_key)? else {
        return Err(format!("this tenancy does not invoice {asset_key}"));
    };
    if service.min == "0" {
        return Err(format!(
            "Varnir's ceiling for this tenancy allows no service fee minimum on {asset_key}: no invoice in it until Varnir lists it"
        ));
    }
    let deposit = if rule["deposit"].is_null() { None } else { clamp(&rule["deposit"], &ceiling["deposit"], &asset_key)? };
    let deposit = deposit.filter(|d| !(d.bps == 0 && d.min == "0" && d.flat == "0"));
    Ok(InvoiceFees { service, deposit })
}

// -- the deposit minimum ------------------------------------------------------------

/// Rough US$1 of each native coin, in whole units, by the registry's native
/// symbol (`@varnir/network-codes` deposit-minimum.ts NATIVE_DEPOSIT_MINIMUMS).
const NATIVE_DEPOSIT_MINIMUMS: [(&str, &str); 4] = [("ETH", "0.0003"), ("BNB", "0.0015"), ("TRX", "3"), ("POL", "4")];

/// Testnet native minimums, in whole units, by canonical code
/// (TESTNET_NATIVE_DEPOSIT_MINIMUMS): only for a network the registry marks
/// `environment: "testnet"`.
const TESTNET_NATIVE_DEPOSIT_MINIMUMS: [(&str, &str); 7] = [
    ("sep", "0.00001"),
    ("base-sepolia", "0.00001"),
    ("arb-sepolia", "0.00001"),
    ("tbnb", "0.0001"),
    ("niles", "0.1"),
    ("shasta", "0.1"),
    ("polygon-amoy", "0.01"),
];

/// Dollar stablecoins, by upper-case registry symbol: one whole unit at the token's own decimals.
const DEPOSIT_MINIMUM_STABLECOINS: [&str; 4] = ["USDT", "TETHER", "USDC", "VUSDC"];

fn table_get(table: &[(&'static str, &'static str)], key: &str) -> Option<&'static str> {
    table.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
}

/// A whole-unit decimal string in raw units, exactly; `None` when malformed or finer than `decimals`.
fn whole_to_raw(whole: &str, decimals: u32) -> Option<String> {
    let (int, frac) = whole.split_once('.').unwrap_or((whole, ""));
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(int) || (whole.contains('.') && !digits(frac)) || frac.len() > decimals as usize {
        return None;
    }
    Some(plain(&format!("{int}{frac:0<width$}", width = decimals as usize)))
}

/// Why an invoice of `amount_raw` cannot be paid on this network, or `None`.
///
/// An invoice is paid by ONE deposit of the exact amount, and l1-relay and
/// minigate drop a deposit below its asset's deposit minimum (owner ruling
/// 2026-11-10), so the ledger would hold an invoice nobody can pay; the
/// ledger's `create` does not check it. These are the published defaults
/// (`@varnir/network-codes` deposit-minimum.ts): a native coin's figure (the
/// testnet one only on a network the registry marks testnet), a dollar
/// stablecoin by symbol (any case) at one whole unit, any other token and any
/// network that is not EVM or Tron not gated. A gateway's own override is
/// server config this client cannot see. `symbol` is the registry's (the
/// chain's native symbol for `#native`); `label` the chain's
/// (`"Tron Nile"`). Ported from `ledgerInvoiceMinimumProblem`.
pub fn ledger_invoice_minimum_problem(
    network: &str,
    label: &str,
    token_key: &str,
    symbol: &str,
    decimals: u32,
    amount_raw: &str,
) -> Option<String> {
    let facts = crate::networks::network_facts(network)?;
    if facts.family != "evm" && facts.family != "tron" {
        return None;
    }
    let (whole, decimals) = if token_key == "#native" {
        let testnet = (facts.environment == "testnet")
            .then(|| table_get(&TESTNET_NATIVE_DEPOSIT_MINIMUMS, &facts.canonical))
            .flatten();
        (testnet.or_else(|| table_get(&NATIVE_DEPOSIT_MINIMUMS, &facts.native_symbol.to_uppercase()))?, facts.native_decimals)
    } else {
        let upper = symbol.trim().to_uppercase();
        (DEPOSIT_MINIMUM_STABLECOINS.contains(&upper.as_str()).then_some("1")?, decimals)
    };
    let raw = whole_to_raw(whole, decimals)?;
    compare_amounts(amount_raw, &raw).is_lt().then(|| {
        format!(
            "The minimum payment on {label} is {whole} {symbol}. Smaller deposits are not registered, so this \
             invoice could never be paid. Nothing was signed."
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plus_one_carries() {
        assert_eq!(decimal_plus_one("99"), "100");
        assert_eq!(decimal_plus_one("1000000"), "1000001");
        assert_eq!(
            decimal_plus_one("340282366920938463463374607431768211455"),
            "340282366920938463463374607431768211456"
        );
    }

    #[test]
    fn amounts_compare_by_value() {
        assert_eq!(compare_amounts("9", "10"), Ordering::Less);
        assert_eq!(compare_amounts("0010", "10"), Ordering::Equal);
        assert_eq!(compare_amounts("1000002", "1000001"), Ordering::Greater);
    }

    #[test]
    fn the_late_commit_boundary_is_the_token_plus_25_minutes_and_a_minute() {
        assert_eq!(late_commit_safe_at(1_000), 1_000 + 26 * 60_000);
    }
}

// -- paying an invoice from a balance (Varnir.CryptoTransfer `payinvoice`) --------

/// One `payinvoice` entry for a hub invoice, signed by an UNTAGGED payer (not a
/// tenancy member; a member signs [`build_member_pay_invoice`]): the payer pays
/// the invoice from its ledger balance. `contract` is the `Varnir.CryptoTransfer`
/// id. The key order IS the signed bytes and follows the TypeScript builder
/// (`buildPayInvoice`): `$namespace`, `$contract`, `$entry`, `$i`, `$o`
/// (`invoice`, `wallet`, `to`), `$expire`.
#[allow(clippy::too_many_arguments)]
pub fn pay_invoice_tx(
    contract: &str,
    payer: &str,
    invoice: &str,
    wallet: &str,
    creator: &str,
    network: &str,
    token: &str,
    amount: &str,
    namespace: &str,
    expire: i64,
) -> Object {
    pay_invoice_tx_for_tenancy(contract, payer, invoice, wallet, creator, network, token, amount, namespace, expire, None)
}

/// [`pay_invoice_tx`] for any invoice: a tenancy invoice also names the creator's
/// shard of its tenancy as `$o.invoiceTenant`, last in `$o` so a hub invoice's
/// bytes are unchanged. `invoice_tenant` is `None` for a hub or malformed invoice.
#[allow(clippy::too_many_arguments)]
pub fn pay_invoice_tx_for_tenancy(
    contract: &str,
    payer: &str,
    invoice: &str,
    wallet: &str,
    creator: &str,
    network: &str,
    token: &str,
    amount: &str,
    namespace: &str,
    expire: i64,
    invoice_tenant: Option<&str>,
) -> Object {
    let mut outputs = Object::new()
        .set("invoice", Object::new().set("$stream", invoice))
        .set("wallet", Object::new().set("$stream", wallet))
        .set("to", Object::new().set("$stream", creator));
    if let Some(shard) = invoice_tenant.filter(|s| !s.is_empty()) {
        outputs = outputs.set("invoiceTenant", Object::new().set("$stream", shard));
    }
    Object::new()
        .set("$namespace", namespace)
        .set("$contract", Client::contract_ref(contract))
        .set("$entry", "payinvoice")
        .set(
            "$i",
            Object::new().set(
                "owner",
                Object::new()
                    .set("$stream", payer)
                    .set("network", network)
                    .set("token", token)
                    .set("amount", amount)
                    .set("invoiceId", invoice)
                    .set("ref", invoice),
            ),
        )
        .set("$o", outputs)
        .set("$expire", expire)
}

/// A refusal before anything is signed: the SDK error code and its exact text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayInvoiceRefusal {
    pub code: crate::ErrorCode,
    pub message: String,
}

/// What a payment is built from, read off the invoice document.
#[derive(Debug, Clone, PartialEq)]
pub struct PayInvoiceFields {
    pub wallet: String,
    pub creator: String,
    pub network: String,
    pub token: String,
    pub amount: String,
    /// The invoice's index key as read (any type: only a string finds an index entry).
    pub key: Value,
    /// How the invoice is paid: hub, tenancy (names the creator's shard) or malformed.
    pub kind: PayInvoiceKind,
    /// The invoice's tenancy and the fee terms it snapshotted (`Tenancy` only).
    pub tenant_id: Option<String>,
    pub fees: Option<Value>,
}

/// How an invoice is paid on the ledger (`PayInvoiceKind` in chain-client).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayInvoiceKind {
    /// No tenancy (`tenantId` null or absent): the payment names no shard.
    Hub,
    /// Names the creator's shard of its tenancy as `$o.invoiceTenant`.
    Tenancy,
    /// A tenancy invoice the ledger pays fee-free, naming no shard.
    Malformed,
}

fn pay_refuse(code: crate::ErrorCode, message: impl Into<String>) -> PayInvoiceRefusal {
    PayInvoiceRefusal { code, message: message.into() }
}

fn is_lower_hex64(value: Option<&str>) -> bool {
    value.is_some_and(|text| text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// `String(value)` of a decoded JSON value (a string as itself).
fn js_text(value: &Value) -> String {
    match value.as_str() {
        Some(text) => text.to_string(),
        None => value.to_string(),
    }
}

/// The pre-sign checks that depend only on the invoice document (checks 1 to 7 of
/// the shared `pay-invoice.json` vectors; the first hit wins): the refusal, or the
/// fields the payment is built from. The hub-only form: a tenancy invoice is
/// refused here (`pay-invoice.json`); [`Client::pay_invoice`] uses
/// [`pay_invoice_doc_problem_tenancy`]. `now` is in ms.
pub fn pay_invoice_doc_problem(
    invoice_id: &str,
    payer: &str,
    doc: &Value,
    now: i64,
) -> Result<PayInvoiceFields, PayInvoiceRefusal> {
    doc_problem(invoice_id, payer, doc, now, false)
}

/// [`pay_invoice_doc_problem`] for a caller that builds tenancy payments: check 5
/// does not refuse, and the fields carry `kind`, `tenant_id` and `fees`
/// (`pay-invoice-tenancy.json` `docChecks`).
pub fn pay_invoice_doc_problem_tenancy(
    invoice_id: &str,
    payer: &str,
    doc: &Value,
    now: i64,
) -> Result<PayInvoiceFields, PayInvoiceRefusal> {
    doc_problem(invoice_id, payer, doc, now, true)
}

fn doc_problem(invoice_id: &str, payer: &str, doc: &Value, now: i64, tenancy: bool) -> Result<PayInvoiceFields, PayInvoiceRefusal> {
    use crate::ErrorCode;
    if doc["kind"].as_str() != Some("varnir.invoice") {
        return Err(pay_refuse(ErrorCode::NotFound, format!("{invoice_id} is not an invoice.")));
    }
    if doc["creator"].as_str() == Some(payer) {
        return Err(pay_refuse(ErrorCode::Validation, "an invoice cannot be paid by its own creator."));
    }
    if doc["state"].as_str() != Some("open") {
        return Err(pay_refuse(
            ErrorCode::AlreadySettled,
            format!("this invoice is {}, not open.", js_text(&doc["state"])),
        ));
    }
    match doc["expires"].as_f64() {
        Some(expires) if expires > now as f64 => {}
        _ => return Err(pay_refuse(ErrorCode::AlreadySettled, "this invoice has expired.")),
    }
    let kind = if doc["tenantId"].is_null() { PayInvoiceKind::Hub } else { invoice_tenancy_of(doc) };
    if kind != PayInvoiceKind::Hub && !tenancy {
        return Err(pay_refuse(
            ErrorCode::Validation,
            "this invoice belongs to a tenancy: paying it from a balance is not supported yet, pay its address on L1. Nothing was signed.",
        ));
    }
    if !is_lower_hex64(doc["wallet"].as_str()) || !is_lower_hex64(doc["creator"].as_str()) {
        return Err(pay_refuse(ErrorCode::Validation, "the invoice names no wallet or creator."));
    }
    let amount = doc["amount"].as_str().filter(|a| {
        a.bytes().next().is_some_and(|b| (b'1'..=b'9').contains(&b)) && a.bytes().all(|b| b.is_ascii_digit())
    });
    let (Some(network), Some(token), Some(amount)) = (doc["network"].as_str(), doc["token"].as_str(), amount) else {
        return Err(pay_refuse(ErrorCode::Validation, "the invoice has no readable asset or amount."));
    };
    Ok(PayInvoiceFields {
        wallet: doc["wallet"].as_str().unwrap_or_default().to_string(),
        creator: doc["creator"].as_str().unwrap_or_default().to_string(),
        network: network.to_string(),
        token: token.to_string(),
        amount: amount.to_string(),
        key: doc["key"].clone(),
        kind,
        tenant_id: (kind == PayInvoiceKind::Tenancy).then(|| doc["tenantId"].as_str().unwrap_or_default().to_string()),
        fees: (kind == PayInvoiceKind::Tenancy).then(|| doc["fees"].clone()),
    })
}

/// The wallet-index and balance checks (checks 8 to 10), after
/// [`pay_invoice_doc_problem`]. `wallet_doc` and `payer_doc` are `Null` when
/// unreadable; a payer balance that is absent or not digits counts as 0.
pub fn pay_invoice_funds_problem(
    invoice_id: &str,
    fields: &PayInvoiceFields,
    wallet_doc: &Value,
    payer_doc: &Value,
) -> Option<PayInvoiceRefusal> {
    pay_invoice_funds_problem_with_fee(invoice_id, fields, wallet_doc, payer_doc, "0")
}

/// [`pay_invoice_funds_problem`] for a member payer: `payer_fee` is the payer's
/// own tenancy fee `t` (the tag's `maxFee`), taken on top of the amount, so the
/// balance must cover both.
pub fn pay_invoice_funds_problem_with_fee(
    invoice_id: &str,
    fields: &PayInvoiceFields,
    wallet_doc: &Value,
    payer_doc: &Value,
    payer_fee: &str,
) -> Option<PayInvoiceRefusal> {
    use crate::ErrorCode;
    let entry = fields.key.as_str().map(|key| &wallet_doc["openInvoices"][key]);
    let Some(entry) = entry.filter(|e| e.is_object() && e["invoiceId"].as_str() == Some(invoice_id)) else {
        return Some(pay_refuse(
            ErrorCode::AlreadySettled,
            "the merchant's wallet no longer lists this invoice as open.",
        ));
    };
    if entry.get("reserved").is_some() {
        return Some(pay_refuse(
            ErrorCode::Validation,
            "a payment of this invoice is already held; it is paid or returned when that hold ends.",
        ));
    }
    let balance = payer_doc["layer2"][fields.network.as_str()][fields.token.as_str()]["balance"]
        .as_str()
        .filter(|text| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .unwrap_or("0");
    if compare_amounts(balance, &fields.amount) == Ordering::Less {
        return Some(pay_refuse(
            ErrorCode::InsufficientBalance,
            "the balance is below the invoice amount (a payment is never split between the balance and L1). Nothing was signed.",
        ));
    }
    let needed = crate::tenant::Big::parse(&fields.amount).zip(crate::tenant::Big::parse(payer_fee)).map(|(a, f)| a.add(&f).render());
    if needed.is_some_and(|needed| compare_amounts(balance, &needed) == Ordering::Less) {
        return Some(pay_refuse(
            ErrorCode::InsufficientBalance,
            format!(
                "the balance is below the invoice amount plus this identity's tenancy fee of {payer_fee} (a payment is never split between the balance and L1). Nothing was signed."
            ),
        ));
    }
    None
}

// -- paying a TENANCY invoice, or paying as a tenancy member ------------------------
//
// Ported from chain-client's `invoice-tenancy.ts` (`invoiceTenancyOf`,
// `invoiceCreatorShard`, `invoiceUnpriceable`), `buildMemberPayInvoice`,
// `payInvoicePayerTenancy`, `payInvoiceMemberHereProblem` and
// `payInvoiceApprovalProblem`, pinned by the shared `pay-invoice-tenancy.json`
// vectors (the tenancy invoice-payment decisions).
// Not yet proven live.

/// Whether `invoice` is a tenancy invoice that must name `$o.invoiceTenant`
/// (`ledgerInvoiceFeeContext`): `Hub` (`tenantId` null: must NOT be named),
/// `Malformed` (not checked: paid fee-free, named or not; left unnamed) or
/// `Tenancy` (must be the creator's shard).
pub fn invoice_tenancy_of(invoice: &Value) -> PayInvoiceKind {
    if invoice["tenantId"].is_null() {
        return PayInvoiceKind::Hub;
    }
    if !is_lower_hex64(invoice["tenantId"].as_str()) || !invoice["fees"]["service"].is_object() {
        return PayInvoiceKind::Malformed;
    }
    PayInvoiceKind::Tenancy
}

/// The fee config a shard's copy carries for `tenant_id` (usable or not), or `None`.
fn copy_fee_config<'a>(state: &'a Value, tenant_id: &str) -> Option<&'a Value> {
    let copy = &state["copy"];
    (copy.is_object() && copy["tenantId"].as_str() == Some(tenant_id) && copy["feeConfig"].is_object())
        .then(|| &copy["feeConfig"])
}

fn is_shard_of(state: &Value, tenant_id: &str, index: i64) -> bool {
    state["kind"].as_str() == Some("varnir.tenant.shard")
        && state["tenantId"].as_str() == Some(tenant_id)
        && crate::tenant::as_int(&state["index"]) == Some(index)
}

/// From shard `index`, follows the shards' own copies until one places the creator on itself.
fn follow_copies(
    tenant_id: &str,
    creator: &str,
    mut index: i64,
    read: &mut dyn FnMut(&str) -> Option<Value>,
) -> Result<(String, Value), String> {
    let mut tried: Vec<i64> = Vec::new();
    loop {
        tried.push(index);
        let id = crate::tenant::shard_stream_id(tenant_id, index);
        let state = read(&id).unwrap_or(Value::Null);
        if !is_shard_of(&state, tenant_id, index) {
            return Err("the creator shard is not a shard of the tenancy".to_string());
        }
        let Some(config) = copy_fee_config(&state, tenant_id) else {
            return Ok((id, state));
        };
        // The copy cannot place anyone: the contract reads it as malformed and pays fee-free from any shard of the tenancy.
        let Ok(next) = crate::tenant::shard_index_for(creator, config) else {
            return Ok((id, state));
        };
        if next == index {
            return Ok((id, state));
        }
        if tried.contains(&next) || tried.len() >= 3 {
            return Err("the tenancy's shard copies disagree on the creator's shard".to_string());
        }
        index = next;
    }
}

/// The creator's shard of the invoice's tenancy, as the contract proves it: the
/// shard whose own copy's fee config places the creator on it. Starts from the
/// master's fee config, then follows the shard's copy (during a reshard the copy
/// may still place the creator elsewhere). The contract never reads the master,
/// so when the master cannot be read, cannot place the creator, or points at a
/// shard the node does not have yet, it starts again from shard 0's copy. `read`
/// returns a stream's document, or `None` when it is absent or could not be
/// read. Returns the shard's stream id and its state, or the reason.
pub fn invoice_creator_shard(
    tenant_id: &str,
    creator: &str,
    read: &mut dyn FnMut(&str) -> Option<Value>,
) -> Result<(String, Value), String> {
    let first = (|| {
        let master = read(tenant_id).unwrap_or(Value::Null);
        if master["kind"].as_str() != Some("varnir.tenant") || master["tenantId"].as_str() != Some(tenant_id) {
            return Err("not the tenant master".to_string());
        }
        let start = crate::tenant::shard_index_for(creator, &master["feeConfig"]).map_err(|e| e.message)?;
        follow_copies(tenant_id, creator, start, read)
    })();
    let first = match first {
        Ok(found) => return Ok(found),
        Err(reason) => reason,
    };
    let shard0 = read(&crate::tenant::shard_stream_id(tenant_id, 0)).unwrap_or(Value::Null);
    let config = if is_shard_of(&shard0, tenant_id, 0) { copy_fee_config(&shard0, tenant_id) } else { None };
    let Some(config) = config else { return Err(first) };
    let Ok(start) = crate::tenant::shard_index_for(creator, config) else { return Err(first) };
    follow_copies(tenant_id, creator, start, read)
}

/// Why the contract would refuse a payment of an open invoice priced from shard
/// state `state` as "retry later", or `None`. Mirrors `ledgerInvoiceFeeContext`:
/// the copy must be usable (epoch, `validUntil`, shape), and unless the tenancy is
/// off (suspended, a sub-tenant) the copy needs an `invoice.service` credit price
/// of 1 to 1,000,000. A creator who left the tenancy is paid fee-free whatever the
/// price says; that is not read here, so such a payment is still refused while the
/// tenancy has no price.
pub fn invoice_unpriceable(state: &Value, tenant_id: &str, now_ms: i64) -> Option<String> {
    use crate::tenant::{as_int, as_safe_int, COPY_EPOCH};
    let copy = &state["copy"];
    if !copy.is_object() {
        return Some("the shard holds no fee config copy yet".to_string());
    }
    if as_int(&copy["epoch"]) != Some(COPY_EPOCH) {
        return Some("the shard's fee config copy is from another contract epoch".to_string());
    }
    if !as_safe_int(&copy["validUntil"]).is_some_and(|until| now_ms <= until) {
        return Some("the shard's fee config copy has lapsed".to_string());
    }
    let config = &copy["feeConfig"];
    if copy["tenantId"].as_str() != Some(tenant_id)
        || as_safe_int(&copy["seq"]).is_none()
        || !config.is_object()
        || as_int(&config["version"]).is_none()
    {
        return Some("the shard's fee config copy is malformed".to_string());
    }
    if copy["suspended"] != Value::Bool(false) || copy["parentId"].is_string() {
        return None;
    }
    let price = &copy["creditPrices"]["invoice.service"];
    if !crate::tenant::as_int(price).is_some_and(|p| (1..=1_000_000).contains(&p)) {
        return Some("the tenancy has no invoice.service credit price".to_string());
    }
    None
}

/// Where a payer stands ([`pay_invoice_payer_tenancy`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayerTenancy {
    /// Pay tagged for `tenant_id` (`None`: untagged). `named` says the caller named it.
    Tag { tenant_id: Option<String>, named: bool },
    /// Read this tenancy master (the one the membership record names) and ask again.
    Lookup(String),
    /// Refused before signing.
    Refused(PayInvoiceRefusal),
}

/// The payer's membership record (`tm`), or `None`. No lease (2026-11-30): any record counts, as the ledger counts
/// it; `tm.expires` is not read. `_at` is kept for callers.
fn live_record(payer_doc: &Value, _at: i64) -> Option<&Value> {
    let tm = &payer_doc["tm"];
    tm.is_object().then_some(tm)
}

fn suspended_message(tenant_id: &str) -> String {
    format!(
        "This identity's tenancy {tenant_id} is suspended, so a payment tagged with it is refused (revoked or suspended): leave the tenancy, or pay the invoice's address on L1. Nothing was signed."
    )
}

/// The suspended-tenancy refusal text (`payInvoicePayerTenancy`), for the client.
pub(crate) fn payer_tenancy_suspended_message(tenant_id: &str) -> String {
    suspended_message(tenant_id)
}

/// Whether the payer pays as a tenancy member, from the payer's own document
/// (decisions Q1, Q2): a member's payment always carries its tenancy's tag. `at`
/// is the latest time the payment can reach the ledger: `max(now, $expire)`.
///
/// `named` (the caller's tenant id) is taken as given: the membership is checked
/// against that tenancy's master when the payment is built. `record_master` is
/// `None` until the master the record names (`tm.m`) has been read with agreed
/// reads; `Some(None)` says the nodes agree it is absent. The rules, in order, are
/// in `README-pay-invoice.md`.
pub fn pay_invoice_payer_tenancy(
    invoice: &Value,
    payer: &str,
    payer_doc: &Value,
    at: i64,
    named: Option<&str>,
    record_master: Option<Option<&Value>>,
) -> PayerTenancy {
    use crate::tenant::{as_safe_int, tenant_member_hash, truthy};
    use crate::ErrorCode;
    if let Some(named) = named {
        return PayerTenancy::Tag { tenant_id: Some(named.to_string()), named: true };
    }
    let untagged = PayerTenancy::Tag { tenant_id: None, named: false };
    let Some(tm) = live_record(payer_doc, at) else { return untagged };
    let own = invoice["tenantId"].as_str().filter(|id| is_lower_hex64(Some(id)));
    if let Some(own) = own {
        let own_master = serde_json::json!({"tenantId": own});
        if tm["h"].as_str() == Some(tenant_member_hash(&own_master, payer).as_str()) {
            return PayerTenancy::Tag { tenant_id: Some(own.to_string()), named: false };
        }
    }
    let refuse = |code, message: String| PayerTenancy::Refused(pay_refuse(code, message));
    let Some(m) = crate::helpers::membership_master_of(tm) else {
        return refuse(
            ErrorCode::Validation,
            "This identity belongs to a tenancy that its membership record does not name, and a member's payment carries its tenancy's tag: pass tenant: {id} naming that tenancy. Nothing was signed.".to_string(),
        );
    };
    let Some(master) = record_master else { return PayerTenancy::Lookup(m) };
    let Some(master) = master.filter(|doc| doc["kind"].as_str() == Some("varnir.tenant") && doc["tenantId"].as_str() == Some(m.as_str())) else {
        return untagged;
    };
    if tm["h"].as_str() != Some(tenant_member_hash(master, payer).as_str()) {
        return refuse(
            ErrorCode::Validation,
            if Some(m.as_str()) == own {
                "This identity's membership record names this invoice's tenancy but does not match it (it may be out of date): join the tenancy again, or pay the invoice's address on L1. Nothing was signed.".to_string()
            } else {
                format!("This identity's membership record names tenancy {m} but does not match it (it may be out of date): join the tenancy again, or pay the invoice's address on L1. Nothing was signed.")
            },
        );
    }
    let revoked_before = as_safe_int(&master["revokedBefore"]).unwrap_or(0);
    if !as_safe_int(&tm["issued"]).is_some_and(|issued| issued > revoked_before) {
        return untagged;
    }
    if truthy(&master["suspended"]) {
        return refuse(ErrorCode::ContractRejected, suspended_message(&m));
    }
    let sub = master["parentId"].as_str().map(|parent| format!(" (a sub-tenancy of {parent})")).unwrap_or_default();
    refuse(
        ErrorCode::Validation,
        format!("This identity belongs to tenancy {m}{sub}, not the invoice's, and a member's payment carries its own tenancy's tag: pass tenant: {{id: '{m}'}} to pay as its member. Nothing was signed."),
    )
}

/// The refusal for a caller that cannot name a tenancy or show a member's fee
/// ([`crate::PayInvoiceOptions::as_member`] `Refuse`: a wallet window, an agent
/// tool), or `None`: a payer with a live membership record (`tm`, unexpired at
/// `at`). Read from the payer's own document only, so a record its tenancy
/// revoked is refused here too.
pub fn pay_invoice_member_here_problem(payer_doc: &Value, at: i64) -> Option<PayInvoiceRefusal> {
    let tm = live_record(payer_doc, at)?;
    let who = match crate::helpers::membership_master_of(tm) {
        Some(m) => format!("tenancy {m}"),
        None => "a tenancy".to_string(),
    };
    Some(pay_refuse(
        crate::ErrorCode::Validation,
        format!("This identity belongs to {who}; paying invoices from the balance as a tenancy member is not available here yet. Pay the invoice's address on L1. Nothing was signed."),
    ))
}

/// The signing key's authority on the payer's identity: its stake, the hash its
/// restrictions are filed under, and the policy its listing carries.
#[derive(Debug, Clone, PartialEq)]
pub struct PayInvoiceKey {
    pub stake: i64,
    pub hash: String,
    pub policy: Option<Value>,
}

/// The key and approval refusals of paying an invoice (decision Q4), or `None`: a
/// payment that names a tenancy (a tenancy invoice, or a member payer's tag) is
/// never raised for a co-signer's or the treasury's approval, so it is refused
/// before signing when it would be. An untagged payment of a hub invoice is not
/// checked. A `None` key is the retryable `NODE_UNREACHABLE`. The policy is
/// `payer_doc.restrictions[key.hash].policy`, else `key.policy`; a key with a
/// policy cannot send a tagged payment at all (the ledger refuses it). It is
/// [`pay_invoice_approval_problem_with`] with the tag-free switch OFF.
pub fn pay_invoice_approval_problem(
    payer_doc: &Value,
    key: Option<&PayInvoiceKey>,
    give: &crate::transactions::Leg,
    tagged: bool,
    tenancy_invoice: bool,
) -> Option<PayInvoiceRefusal> {
    pay_invoice_approval_problem_with(
        payer_doc,
        key,
        give,
        PayInvoiceApprovalOptions { tagged, tenancy_invoice, tag_free_on: false },
    )
}

/// What [`pay_invoice_approval_problem_with`] checks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PayInvoiceApprovalOptions {
    /// The payment carries the payer's tenancy tag (a member payer).
    pub tagged: bool,
    /// The invoice belongs to a tenancy.
    pub tenancy_invoice: bool,
    /// M-B (the held-fee decision for policy members): tag-free
    /// tenancy fees are on ([`crate::Client::read_tag_free_fees_on`]). The ledger
    /// then takes a member's TAGGED payment from a key with a spending policy (the
    /// policy measures amount plus fee) and raises one that needs approval with the
    /// payer's tenancy fee held in escrow on the proposal, so neither is refused
    /// here. `false` (the default, and whenever the switch could not be read): both
    /// are refused as before. An untagged payment of a tenancy invoice is refused
    /// either way.
    pub tag_free_on: bool,
}

/// [`pay_invoice_approval_problem`] with the tag-free switch (chain-client's
/// `payInvoiceApprovalProblem` `o.tagFreeOn`).
pub fn pay_invoice_approval_problem_with(
    payer_doc: &Value,
    key: Option<&PayInvoiceKey>,
    give: &crate::transactions::Leg,
    o: PayInvoiceApprovalOptions,
) -> Option<PayInvoiceRefusal> {
    use crate::tenant::truthy;
    use crate::ErrorCode;
    let (tagged, tenancy_invoice) = (o.tagged, o.tenancy_invoice);
    if !tagged && !tenancy_invoice {
        return None;
    }
    let Some(key) = key else {
        return Some(pay_refuse(
            ErrorCode::NodeUnreachable,
            "this client's key was not found among the identity's ledger keys, so whether the payment needs approval is unknown. Nothing was signed. Try again.",
        ));
    };
    let from_state = &payer_doc["restrictions"][key.hash.as_str()]["policy"];
    let policy = if truthy(from_state) { Some(from_state) } else { key.policy.as_ref().filter(|p| truthy(p)) };
    let held = tagged && o.tag_free_on;
    if tagged && policy.is_some() && !held {
        return Some(pay_refuse(
            ErrorCode::Validation,
            "a key with a spending policy cannot send a payment tagged with its tenancy (the ledger refuses it): pay with the identity's owner key, or pay the invoice's address on L1. Nothing was signed.",
        ));
    }
    if !held && crate::orders::order_needs_approval(payer_doc, key.stake, policy, give) {
        let what = if tenancy_invoice { "a tenancy invoice" } else { "the payer's tenancy tag" };
        return Some(pay_refuse(
            ErrorCode::Validation,
            format!("this payment needs a co-signer's or the treasury's approval, and a payment that names a tenancy ({what}) cannot be raised for approval: pay with the identity's owner key, or pay the invoice's address on L1. Nothing was signed."),
        ));
    }
    None
}

/// Everything [`build_member_pay_invoice`] builds the tagged payment from.
#[derive(Debug, Clone)]
pub struct MemberPayInvoice<'a> {
    pub contract: &'a str,
    pub namespace: &'a str,
    pub payer: &'a str,
    pub invoice: &'a str,
    pub wallet: &'a str,
    pub creator: &'a str,
    pub network: &'a str,
    pub token: &'a str,
    pub amount: &'a str,
    /// The creator's shard of the invoice's tenancy (`None` for a hub or malformed invoice).
    pub invoice_tenant: Option<&'a str>,
    /// The tenancy (or sub-tenancy) the payer joined, its master, and the parent's for a sub-tenancy.
    pub tenant_id: &'a str,
    pub master: &'a Value,
    pub parent: Option<&'a Value>,
    /// The payer's own stream state (its `tm` record).
    pub payer_state: &'a Value,
    pub expire: i64,
    pub now: i64,
}

/// The `payinvoice` a tenancy MEMBER signs: its tagged transfer
/// ([`crate::build_membership_transfer`]: the tag with `maxFee`, its own shard as
/// `$o.tenant`, `$r` as needed) to the invoice's creator with `invoiceId` and
/// `ref` on `$i.owner`, `$entry: payinvoice`, and the invoice, its wallet and (a
/// tenancy invoice) the creator's shard as `$o.invoice`, `$o.wallet` and
/// `$o.invoiceTenant`, exactly as the payinvoice drill builds it. The payer is
/// debited the amount plus `quote.fee` (its own tenancy's transfer fee, `t`).
pub fn build_member_pay_invoice(a: &MemberPayInvoice) -> Result<crate::tenant::MembershipTransfer, crate::VarnirError> {
    use activeledger::canonical::Value as Canon;
    let mut built = crate::tenant::build_membership_transfer(&crate::tenant::MembershipTransferInput {
        crypto_transfer_id: a.contract,
        namespace: a.namespace,
        from: a.payer,
        to: a.creator,
        network: a.network,
        token: a.token,
        amount: a.amount,
        tenant_id: a.tenant_id,
        master: a.master,
        parent: a.parent,
        sender_state: a.payer_state,
        expire: a.expire,
        now: a.now,
        to_address: None,
        ref_: Some(a.invoice),
        repeat: false,
        wallet: None,
    })?;
    // `invoiceId` goes in front of `ref` in `$i.owner`; `$o` gains the invoice, its wallet and its shard.
    let Some(Canon::Object(inputs)) = built.tx.get("$i").cloned() else { unreachable!("a built transfer has $i") };
    let Some(Canon::Object(owner)) = inputs.get("owner").cloned() else { unreachable!("a built transfer has $i.owner") };
    let mut tagged_owner = Object::new();
    for key in owner.keys() {
        if key == "ref" {
            tagged_owner.insert("invoiceId", a.invoice);
        }
        tagged_owner.insert(key.as_str(), owner.get(key).cloned().unwrap_or(Canon::Null));
    }
    let Some(Canon::Object(mut outputs)) = built.tx.get("$o").cloned() else { unreachable!("a built transfer has $o") };
    outputs.insert("invoice", Object::new().set("$stream", a.invoice));
    outputs.insert("wallet", Object::new().set("$stream", a.wallet));
    if let Some(shard) = a.invoice_tenant.filter(|s| !s.is_empty()) {
        outputs.insert("invoiceTenant", Object::new().set("$stream", shard));
    }
    built.tx = built.tx.set("$entry", "payinvoice").set("$i", Object::new().set("owner", tagged_owner)).set("$o", outputs);
    Ok(built)
}

/// About the most a payment of `gross` (raw units) takes as the invoice's
/// tenancy's service fee, from the invoice's own fee snapshot `fees` (`Null` for a
/// hub or malformed invoice, which takes nothing): bps of the gross rounded down,
/// at least its minimum, plus its flat part, at most half the gross. Mirrors
/// `invoiceQuote`'s `serviceFee`. The ledger also clamps to the tenancy's current
/// rule and Varnir's current ceiling, so the payment can only cost less than this.
pub fn invoice_service_fee(fees: &Value, gross: &str) -> String {
    use crate::tenant::Big;
    let service = &fees["service"];
    let (Some(a), Some(bps), Some(min), Some(flat)) = (
        Big::parse(gross),
        crate::tenant::as_int(&service["bps"]).and_then(|b| u64::try_from(b).ok()),
        fee_digits(&service["min"]).and_then(Big::parse),
        fee_digits(&service["flat"]).and_then(Big::parse),
    ) else {
        return "0".to_string();
    };
    let base = a.mul_small(bps).div_small(10_000);
    let base = if base.clone().min(min.clone()) == base && base != min { min } else { base };
    base.add(&flat).min(a.div_small(2)).render()
}
