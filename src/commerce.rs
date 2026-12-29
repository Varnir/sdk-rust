//! Invoices and webhooks - Varnir's own API rather than the ledger.
//!
//! Every one of these routes is authenticated with a signed header set, and
//! three rules about it are load-bearing:
//!
//! - the ROUTE TAG is a fixed literal matching the server's own constant,
//!   never derived from the URL. That is what stops a signature captured
//!   from one route being replayed against another.
//! - the signed body is the EXACT string sent. Built once, signed, and that
//!   same string goes on the wire - re-serialising a parsed object is not
//!   guaranteed to reproduce it, and the mismatch is a 401 that looks like a
//!   bad key.
//! - the public key goes on the wire UNCHANGED: `0x`-hex for secp256k1,
//!   `<type>:<base64>` for a post-quantum key, which is how the server
//!   resolves which primitive to verify with.
//!
//! That includes the invoice READ: identity ids are public, so an unsigned
//! list would hand any caller every merchant's invoices.
use std::cell::Cell;
use std::collections::HashSet;
use std::time::Duration;

use activeledger::canonical::{Object, Value};

use crate::client::{as_opt_string, now_ms, Client, Wallet};
use crate::amounts::{from_raw, to_raw};
use crate::errors::ErrorCode;
use crate::invoices::{
    compare_amounts, decimal_plus_one, entry_umid_candidates, invoice_cancel_tx, invoice_create_tx,
    invoice_create_tx_member_signed, invoice_id_of, invoice_index_key, invoice_terms_for, invoice_token,
    late_commit_safe_at, ledger_invoice_minimum_problem, next_free_invoice_amount, open_invoices_of,
    parse_invoice_amount_taken, pay_invoice_approval_problem_with, pay_invoice_doc_problem_tenancy, pay_invoice_funds_problem,
    pay_invoice_funds_problem_with_fee, pay_invoice_member_here_problem, pay_invoice_payer_tenancy, pay_invoice_tx_for_tenancy,
    build_member_pay_invoice, invoice_creator_shard, invoice_service_fee, invoice_unpriceable, InvoiceFees, InvoiceTenantTag,
    MemberPayInvoice, PayInvoiceApprovalOptions, PayInvoiceKey, INVOICE_DEFAULT_TTL_MS, MAX_TOKEN_AHEAD_MS,
};
use crate::networks::{chain_config, Chain};
use crate::signing::sign_payload;
use crate::tenant::LEDGER_TX_TTL_MS;
use crate::transactions::{self, canonical_string};
use crate::transport::{Base, Request, Verb};
use crate::VarnirError;

/// The route tags, verbatim as scanner-web's own constants spell them. Note
/// `:id` rather than the identity: the tag names the ROUTE, not the request.
const TAG_CREATE_INVOICE: &str = "POST /api/invoices";
const TAG_LIST_INVOICES: &str = "GET /api/users/:id/invoices";
const TAG_GET_WEBHOOK: &str = "GET /api/users/:id/webhook";
const TAG_PUT_WEBHOOK: &str = "PUT /api/users/:id/webhook";
const TAG_DELETE_WEBHOOK: &str = "DELETE /api/users/:id/webhook";

/// How many times [`Client::create_scanner_invoice`] retries a new-wallets
/// invoice the API refused only because the wallets have not reached Varnir's
/// wallet index yet, and the pause before each retry.
const NEW_WALLET_INVOICE_RETRIES: usize = 10;
pub(crate) const NEW_WALLET_INVOICE_RETRY_DELAY: Duration = Duration::from_millis(1500);

/// How many times [`Client::register_invoice`] retries a registration the
/// scanner refused only because it has not seen the new invoice yet (or could
/// not read the ledger just then), and the pause before each retry.
const INVOICE_REGISTER_RETRIES: usize = 8;
pub(crate) const INVOICE_REGISTER_RETRY_DELAY: Duration = Duration::from_millis(1500);

/// How many `create` transactions one [`Client::create_invoice`] call may sign
/// for one wallet while it follows the ledger's next-free-amount answers.
const INVOICE_CREATE_ATTEMPTS: usize = 4;

/// The testnet's Varnir.Invoices id: the only contract whose invoice reads may use one node
/// (otherwise `allow_single_node_invoice_reads` is the explicit opt-in).
pub(crate) const TESTNET_INVOICES_CONTRACT: &str = "6957783681f591c5c85421bc778c483d9ffbdfb6cd4e8150adf3f61a0606a32e";

/// How far above the asked amount a followed next-free amount may be.
const MAX_FOLLOWED_UNITS: usize = 50;

/// The invoice route's refusal while a just-assigned wallet has not reached
/// the wallet index it checks ownership against (matched case-insensitively).
fn is_wallet_index_lag(message: &str) -> bool {
    message.to_ascii_lowercase().contains("every wallet must belong to this identity")
}

/// The scanner's refusals that only mean "not yet": it cannot see the new
/// invoice on its node, the ledger could not be read just then, a just-claimed
/// wallet is not in its wallet table yet, or the creating transaction is not
/// in its ledger read yet (case-insensitive).
fn is_register_lag(message: &str) -> bool {
    let m = message.to_lowercase();
    [
        "may not have reached every node",
        "could not be read just now",
        "no such invoice on the ledger",
        "is not one of this identity's wallets here",
        "created that stream is not on the ledger",
    ]
    .iter()
    .any(|phrase| m.contains(phrase))
}

/// `Varnir.Invoices`' own refusals of THIS wallet (`walletRefusal`): another
/// wallet of the account may do.
fn is_wallet_refusal(message: &str) -> bool {
    const MARK: &str = "Invoices - ";
    const REASONS: [&str; 6] = [
        "the wallet is not a deposit wallet",
        "the wallet is a signing record",
        "the wallet was replaced",
        "the wallet cannot take an invoice",
        "$o.wallet is not a wallet",
        "Bitcoin invoices are not paid",
    ];
    message
        .match_indices(MARK)
        .any(|(at, _)| REASONS.iter().any(|reason| message[at + MARK.len()..].starts_with(reason)))
}

/// `[0-9a-f]{64}`.
fn is_hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A token given by address (hex, with or without 0x) rather than by symbol:
/// `(0x)?[0-9a-fA-F]{20,}` or a Tron base58 address.
fn is_token_address(text: &str) -> bool {
    let hex = text.strip_prefix("0x").unwrap_or(text);
    if hex.len() >= 20 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    let base58 = |b: u8| b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l');
    text.len() == 34 && text.starts_with('T') && text.bytes().skip(1).all(base58)
}

/// A one-shot truthiness, as the contract reads a field (`!!value`).
fn truthy(value: Option<&serde_json::Value>) -> bool {
    match value {
        None | Some(serde_json::Value::Null) => false,
        Some(serde_json::Value::Bool(b)) => *b,
        Some(serde_json::Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(serde_json::Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

/// What to do when the amount asked for is already open on the wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnAmountTaken {
    /// Decline (the default; decision 2026-11-25 #4: declined, never
    /// adjusted). The error's `next_free_amount` is the free one.
    #[default]
    Refuse,
    /// Opt in to the next free amount: [`Invoice::amount_adjusted`] says so,
    /// and the payer must pay the RETURNED amount.
    NextFree,
}

/// A freshly raised ledger invoice and its hosted payment page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invoice {
    /// The ledger id: `sha256(umid + "invoice")`.
    pub id: String,
    /// The path of the pay page, relative to the API base.
    pub path: String,
    /// The full URL to send someone to.
    pub url: String,
    /// The one wallet the invoice is paid to.
    pub wallets: Vec<Wallet>,
    /// The address the payer pays into (the invoice's wallet).
    pub address: String,
    /// The chain alias (`"niles"`) the invoice is on.
    pub chain: String,
    /// `"#native"` or the token's address, as the ledger keys it.
    pub token: String,
    /// What the invoice asks, as a human decimal and in raw units. When the
    /// requested amount was already open on the wallet and
    /// [`OnAmountTaken::NextFree`] allowed it, this is the NEXT FREE amount,
    /// not the one asked for: `amount_adjusted` says so, and the payer must
    /// pay exactly this.
    pub amount: String,
    pub raw_amount: String,
    pub amount_adjusted: bool,
    /// The invoice's wallet stream id and expiry (ms since the epoch).
    pub wallet_id: String,
    pub expires_at: i64,
    /// The `create` transaction that made it (the invoice id derives from it).
    pub umid: Option<String>,
    /// Whether the scanner holds the display copy (name, description,
    /// reference, webhook URL). `false` means the invoice EXISTS on the ledger
    /// and is payable, but the scanner would not take its display copy:
    /// `registration_error` says why; fix it and call
    /// [`Client::register_invoice`] (never create the invoice again).
    pub registered: bool,
    pub registration_error: Option<String>,
    /// A tenancy (member-signed) invoice: the tenancy, the member's shard and
    /// the fee terms signed into it. `None` for a hub invoice.
    pub tenant: Option<InvoiceTenant>,
}

/// The tenancy a member-signed invoice belongs to ([`Invoice::tenant`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvoiceTenant {
    pub id: String,
    pub shard_id: String,
    pub fees: InvoiceFees,
}

/// A cancelled invoice: its id and the `cancel` transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvoiceCancel {
    pub id: String,
    pub umid: Option<String>,
}

/// A paid ledger invoice ([`Client::pay_invoice`]): its id, the payment's transaction
/// and the ledger's raw answer (where a held payment shows).
#[derive(Debug, Clone)]
pub struct PaidInvoice {
    pub invoice_id: String,
    pub umid: String,
    pub raw: serde_json::Value,
    /// About the most the invoice's tenancy takes from the amount (the invoice's
    /// snapshot terms; `"0"` for a hub or malformed invoice). The ledger takes the
    /// lower of the snapshot and the tenancy's current rule, clamped to Varnir's
    /// ceiling and to half the amount, so usually less.
    pub service_fee: String,
    /// The payer's own tenancy fee `t`, debited on top of the amount (`"0"` for an untagged payer).
    pub payer_fee: String,
    /// The tenancy shards the payment writes.
    pub shard_ids: PaidInvoiceShards,
}

/// The tenancy shards a payment writes ([`PaidInvoice::shard_ids`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PaidInvoiceShards {
    /// The invoice creator's shard (`None` for a hub or malformed invoice).
    pub invoice: Option<String>,
    /// The member payer's own shard (`None` for an untagged payer).
    pub payer: Option<String>,
}

/// Whether a payer with a live membership record may pay at all
/// ([`PayInvoiceOptions::as_member`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AsMember {
    /// Pay as a member (tagged), the default.
    #[default]
    Allow,
    /// For a caller that cannot name a tenancy or show a member's fee (a wallet
    /// window, an agent tool): sign nothing for a payer with a live membership
    /// record, and refuse in plain words.
    Refuse,
}

/// The optional settings of [`Client::pay_invoice_with`].
#[derive(Debug, Clone, Default)]
pub struct PayInvoiceOptions {
    /// The payment's own `$expire` (ms); `None` is three minutes from now.
    pub fixed_expire_at: Option<i64>,
    /// The 64-hex id of the tenancy this identity pays as a member of, when it is
    /// not the invoice's own (decision Q2): its payment carries that tenancy's tag
    /// and fee. A member of the invoice's own tenancy is tagged without it.
    pub tenant: Option<String>,
    pub as_member: AsMember,
}

/// A freshly raised SCANNER-ONLY invoice and its hosted payment page
/// ([`Client::create_scanner_invoice`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannerInvoice {
    pub id: String,
    /// The path the API returned, relative to the API base.
    pub path: String,
    /// The full URL to send someone to.
    pub url: String,
    /// The wallets created for this invoice, when it was raised with
    /// [`NewScannerInvoice::new_wallets`] - their `address` is what the payer
    /// pays into. `None` otherwise.
    pub wallets: Option<Vec<Wallet>>,
}

/// Brand-new wallets for one scanner invoice: one per chain listed.
#[derive(Debug, Clone, Default)]
pub struct NewInvoiceWallets {
    /// One chain per new wallet, e.g. `["sep", "niles"]`. Each gets a wallet
    /// nobody has paid into before. Duplicates (by ledger code) are dropped.
    pub chains: Vec<String>,
    /// The kind of key the new wallets use, as in
    /// [`Client::create_wallet`]. `None` means `"standard"`.
    pub key_method: Option<String>,
}

/// An invoice as the API lists it, with its paid state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvoiceRecord {
    pub id: String,
    pub owner: String,
    pub wallet_ids: Vec<String>,
    pub address: Option<String>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub reference: Option<String>,
    pub amount: Option<String>,
    pub currency: Option<String>,
    pub callback_url: Option<String>,
    pub created_at: Option<String>,
    pub paid: bool,
}

/// This identity's deposit-notification callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookSettings {
    pub callback_url: Option<String>,
    /// The signing secret deliveries are stamped with. Generated once, the
    /// first time any callback URL is set, and NOT rotated when the URL
    /// changes - so a receiver's verification code does not have to change
    /// every time the URL does.
    pub secret: Option<String>,
}

/// What to raise a ledger invoice for ([`Client::create_invoice`]).
///
/// Give `chain` (an existing wallet of the account on it is reused) or
/// `wallet_id` (one wallet, named). `new_wallet` always claims a fresh one.
#[derive(Debug, Clone, Default)]
pub struct NewInvoice {
    /// Required: the scanner's display name for the invoice.
    pub name: String,
    /// A human decimal (`"25.50"`), scaled to raw units at the asset's decimals.
    pub amount: String,
    pub chain: Option<String>,
    pub wallet_id: Option<String>,
    /// `"native"` (the default), a token address from the registry, or its
    /// symbol (`"USDT"`, which must be unambiguous on the chain).
    pub currency: Option<String>,
    /// Always claim a fresh address (counts towards the plan's wallet
    /// allowance). Not with `wallet_id`, nor with `fixed_expire_at`.
    pub new_wallet: bool,
    /// The kind of key a wallet claimed for this invoice uses; `None` is
    /// `"standard"`. Also which of the account's wallets are reused.
    pub key_method: Option<String>,
    /// The invoice's expiry, ms since the epoch. Not with `expires_in`, nor
    /// with `fixed_expire_at` (the token IS the expiry).
    pub expires_at: Option<i64>,
    /// The invoice's expiry as seconds from now (from the token's own base
    /// with `fixed_expire_at`).
    pub expires_in: Option<i64>,
    pub on_amount_taken: OnAmountTaken,
    pub description: Option<String>,
    pub reference: Option<String>,
    pub callback_url: Option<String>,
    /// The RETRY TOKEN, ms, a few minutes ahead (at most 30). See
    /// [`Client::create_invoice`].
    pub fixed_expire_at: Option<i64>,
}

/// What to raise a SCANNER-ONLY invoice for ([`Client::create_scanner_invoice`]).
#[derive(Debug, Clone, Default)]
pub struct NewScannerInvoice {
    /// Wallet ids to accept payment on. At least one, and each must belong
    /// to this identity - unless `new_wallets` is set. Give either this or
    /// `new_wallets`, not both.
    pub wallet_ids: Vec<String>,
    /// Gives this invoice its own brand-new wallets instead of existing ones:
    /// one per chain listed, claimed and assigned to this identity first
    /// (exactly as [`Client::create_wallet`] does), then used for this
    /// invoice only. Because a wallet payment only matches that wallet's
    /// invoices, two open invoices for the same amount never get mixed up.
    ///
    /// The wallets are permanently yours and count towards your plan's
    /// wallet allowance, even if the invoice itself is then refused. With
    /// currency `"native"` only one chain is allowed, since a native coin
    /// belongs to one network.
    pub new_wallets: Option<NewInvoiceWallets>,
    pub name: String,
    pub amount: String,
    /// `"native"` unless a token is named.
    pub currency: Option<String>,
    pub description: Option<String>,
    pub reference: Option<String>,
    /// Beats the identity's global webhook for this invoice only.
    pub callback_url: Option<String>,
}

/// A wallet being tried, its ledger state read lazily and once.
struct Slot {
    wallet: Wallet,
    /// `None`: not read yet. `Some(None)`: read, unreadable or not found.
    state: Option<Option<serde_json::Value>>,
}

impl Slot {
    fn listed(wallet: Wallet) -> Self {
        Self { wallet, state: None }
    }

    fn ensure_read(&mut self, client: &Client) {
        if self.state.is_none() {
            self.state = Some(client.read_one_stream(&self.wallet.id).0);
        }
    }

    fn doc(&self) -> Option<&serde_json::Value> {
        self.state.as_ref().and_then(Option::as_ref)
    }
}

/// How `create_invoice_on` ended without an invoice.
enum Refused {
    /// A refusal another wallet of the account could avoid (full, tenancy-fee wallet).
    NextWallet(VarnirError),
    Fail(VarnirError),
}

impl From<VarnirError> for Refused {
    fn from(error: VarnirError) -> Self {
        Refused::Fail(error)
    }
}

/// An invoice of this identity found by the retry lookup.
struct Hit {
    invoice_id: String,
    umid: Option<String>,
    amount: String,
}

/// Everything one `create_invoice` call has settled before any wallet is tried.
struct CreateCtx<'a> {
    invoice: &'a NewInvoice,
    contract: &'a str,
    cfg: Chain,
    token_key: &'a str,
    decimals: u32,
    asked_raw: &'a str,
    expires: i64,
    /// A member-signed tenancy invoice: the tenancy's tag (read before signing).
    tenancy: Option<InvoiceTenantTag>,
    /// The `$expire` of a member-signed create, fixed once when the membership is checked so the check and
    /// the create use the identical value (only meaningful when `tenancy` is set).
    tenancy_expire: i64,
    /// Whether this call has signed a create yet: "nothing was signed" is true only while it has not.
    signed_any: Cell<bool>,
}

/// What is true about this call's signatures so far: nothing signed, or every
/// signed create refused (so nothing committed).
fn signed_note(signed_any: bool) -> &'static str {
    if signed_any {
        "Every create this call signed was refused, so nothing was committed."
    } else {
        "Nothing was signed."
    }
}

/// A token call never claims a wallet. Not an unknown outcome (a retry would
/// loop for ever): the caller must claim one, or name the one the failed first
/// call claimed (`error.wallet_id`).
fn no_usable_wallet(signed_any: bool) -> VarnirError {
    VarnirError::validation(format!(
        "no usable wallet: claim one with create_wallet() and pass wallet_id (a call with \
         fixed_expire_at never claims a wallet, as the first call may have claimed one the wallet \
         list does not show yet: its failure carried it as error.wallet_id). {}",
        signed_note(signed_any)
    ))
}

impl Client {
    /// Creates an invoice ON THE LEDGER (`Varnir.Invoices` `create`).
    ///
    /// This identity builds and signs the `create` locally with its own owner
    /// key and sends it to the ledger nodes; the ledger decides, and from then
    /// on the ledger alone decides which payment pays it. Then it registers
    /// the display copy with the scanner ([`Client::register_invoice`]). The
    /// scanner holds no key and creates nothing. Needs
    /// `ClientOptions::invoices_contract` (the testnet has one, production
    /// none: `VALIDATION`, use [`Client::create_scanner_invoice`] there).
    ///
    /// **What the ledger holds** is only the wallet, `network`, `token`,
    /// `amount` and the expiry. `name`, `description`, `reference` and
    /// `callback_url` (the webhook) are the scanner's display copy and stay
    /// there. `name` is required for that copy.
    ///
    /// **Wallet.** One invoice is paid to ONE wallet, on one chain, in one
    /// asset. By default this reuses a wallet the account already owns on
    /// `chain` (the same address carries invoice after invoice): the first
    /// one that is not full, and only if there is none, or all are full, is
    /// one claimed (as [`Client::create_wallet`]). `wallet_id` names a wallet
    /// yourself (`chain` is then read from it). `new_wallet` always claims a
    /// fresh address.
    ///
    /// **Same amount twice.** The ledger refuses a second open invoice for
    /// the same amount and asset on a wallet and names the next free amount.
    /// By default ([`OnAmountTaken::Refuse`], decision 2026-11-25 #4:
    /// declined, never adjusted) this fails and the error's `next_free_amount`
    /// is the free one. [`OnAmountTaken::NextFree`] is an explicit opt-in: it
    /// uses that amount and [`Invoice::amount_adjusted`] says so, so the payer
    /// must pay the returned `amount`, not the one asked for.
    ///
    /// **Expiry.** `expires_at` (ms since the epoch) or `expires_in` (seconds
    /// from now), at most 30 days on the ledger's own clock; the default
    /// leaves a margin under that.
    ///
    /// **Deposit minimum.** An amount below the asset's deposit minimum (the
    /// published defaults, [`crate::ledger_invoice_minimum_problem`]) could never
    /// be paid: `VALIDATION` before a wallet is listed or claimed and before anything is signed (a named wallet id and the token registry are read first).
    ///
    /// **Tenancy members.** An identity that belongs to a tenancy in
    /// `membership` signing whose current invoice fee rule has `memberSigned:
    /// true` gets a member-signed tenancy invoice (the tag with the terms that
    /// apply now, the shard as an unsigned `$o.tenant`, `$r.tenant`, sent to the
    /// tenancy family's entry node; [`Invoice::tenant`] names it). Any other
    /// tenancy is `VALIDATION` before signing: it does not allow member-signed
    /// invoices (every invoice is member-signed; there is no gateway path).
    /// Without a token the tenancy is read before any wallet is claimed; with
    /// one only after the retry lookup missed. The ledger's own refusals are
    /// `CONTRACT_REJECTED` for anything else (`INVOICE_WALLET_FULL`, a wallet
    /// that cannot take invoices...).
    ///
    /// **Retrying after a lost reply.** `fixed_expire_at` (ms, a few minutes
    /// ahead) is the RETRY TOKEN, and it IS the expiry: with it `expires_at`
    /// is refused and the invoice's expiry is derived from it, so only calls
    /// with the same token are the same logical request. If a call fails with
    /// `NODE_UNREACHABLE` or `OUTCOME_UNKNOWN` the create MAY have committed:
    /// call again with the SAME arguments and mode (the same `chain` or
    /// `wallet_id`; `new_wallet` is refused with a token) and the SAME token.
    /// Before signing anything the SDK then scans ALL open entries of every
    /// candidate wallet for this network and asset, one wallet at a time, for
    /// this account's own open invoice with that expiry, whatever amount it
    /// was signed at, and returns (and registers) it instead of creating
    /// another. A call with a token NEVER claims a wallet (the first call may
    /// have claimed one the wallet list does not show yet): with no usable
    /// wallet it fails `VALIDATION`; pass `wallet_id` (a failure after a claim
    /// carries it as `error.wallet_id`). An unreadable wallet or invoice is
    /// `OUTCOME_UNKNOWN`, never "not ours". A post-quantum signature is
    /// randomised, so a resend is NEVER matched by bytes, only by that scan.
    /// An identical rebuilt create (same token, wallet and amount; classical keys at any build, every key at
    /// Activeledger build 51103 or more; below 51103 with a post-quantum key, or when the retry picks another
    /// wallet or amount, a second invoice is possible) is refused by the ledger as
    /// `Transaction Exists`: the SDK then reads the invoice the entry's umid
    /// names. Open and this identity's on this wallet, it is returned; paid,
    /// cancelled or expired meanwhile, the call fails `ALREADY_SETTLED` with
    /// [`VarnirError::invoice_id`] naming it (a new order needs a new token);
    /// anything else is `OUTCOME_UNKNOWN`. Without a token there is no lookup:
    /// two calls are two invoices (or a clash), and a refusal after a node that
    /// timed out, or a `Transaction Exists`, is `OUTCOME_UNKNOWN`. A call that may need a retry should pass
    /// `fixed_expire_at` from the start.
    ///
    /// **The token must be unique per logical request** (a bare timestamp is
    /// not: add random milliseconds). Two different requests that share a
    /// token would be taken for each other: a hit at another amount than asked
    /// (lower, or any different in `Refuse` mode) is refused with
    /// `VALIDATION`, but one at an equal or higher amount in `NextFree` mode
    /// cannot be told from an adjustment, and the display copy of the invoice
    /// found is registered again (last write wins). A retry with a different
    /// `wallet_id`, `expires_in`, mode or amount is a NEW request. **A node
    /// that timed out can still commit the first transaction until the token
    /// has passed**, so the fully safe recipe is: wait until `fixed_expire_at`
    /// has passed by 25 minutes (a node's contract run timeout plus 5 minutes;
    /// plus a minute for clock skew), then call with the same token. A token
    /// in the past runs the lookup ONLY (nothing is ever signed) and returns
    /// the invoice found; a miss is `OUTCOME_UNKNOWN` naming the time to wait
    /// until, and only after that time `NOT_FOUND`: "no OPEN invoice exists under
    /// this token", which does NOT mean nothing was committed (the invoice may
    /// since have been paid, cancelled or expired, which the open-invoice index
    /// cannot show). Check `list_invoices` and your payments before creating
    /// another with a new token.
    ///
    /// Only the identity's own owner key (stake 100) may create an invoice on
    /// the ledger: a scoped `offledger` key with `invoices:create` cannot.
    pub fn create_invoice(&self, invoice: &NewInvoice) -> Result<Invoice, VarnirError> {
        let contract = self.invoices_contract_id("create_invoice")?;
        self.require_api_base_url("create_invoice")?;
        if invoice.name.trim().is_empty() {
            return Err(VarnirError::validation("create_invoice: a name is required."));
        }
        if invoice.wallet_id.is_some() && invoice.new_wallet {
            return Err(VarnirError::validation("Give either wallet_id or new_wallet, not both."));
        }
        if invoice.new_wallet && invoice.fixed_expire_at.is_some() {
            return Err(VarnirError::validation(
                "A retry (fixed_expire_at) must name the wallet the first call used: pass wallet_id, \
                 not new_wallet (a new call would claim another wallet).",
            ));
        }
        if invoice.wallet_id.is_none() && invoice.chain.is_none() {
            return Err(VarnirError::validation("create_invoice: give a chain, or the wallet_id to pay into."));
        }
        let now = now_ms();
        let fixed = invoice.fixed_expire_at;
        if let Some(fixed) = fixed {
            if invoice.expires_at.is_some() {
                return Err(VarnirError::validation(
                    "fixed_expire_at (the retry token) already fixes the invoice's expiry: give \
                     expires_in, or nothing, with it, not expires_at.",
                ));
            }
            if fixed > now + MAX_TOKEN_AHEAD_MS {
                return Err(VarnirError::validation(
                    "fixed_expire_at is the transaction's expiry and the default invoice expiry derives \
                     from it: a few minutes ahead, at most 30 minutes (the ledger allows an invoice \
                     30 days by default).",
                ));
            }
        }
        // A token already in the past is LOOKUP ONLY: no node can still commit
        // its transaction, so a miss is only "no OPEN invoice", never proof that nothing was committed.
        let lookup_only = fixed.is_some_and(|token| token <= now);
        let base = fixed.map_or(now, |token| token.saturating_sub(LEDGER_TX_TTL_MS));
        let expires = invoice_expiry(now, base, invoice.expires_at, invoice.expires_in, lookup_only)?;

        let mut explicit: Option<Slot> = None;
        let mut chain = invoice.chain.clone();
        if let Some(wallet_id) = &invoice.wallet_id {
            let slot = self.invoice_wallet_from_ledger(wallet_id, fixed.is_some())?;
            let alias = slot.wallet.chain.clone();
            if chain_config(&alias).is_none() {
                let network = slot.doc().and_then(|d| d["network"].as_str()).unwrap_or_default().to_string();
                return Err(VarnirError::validation(format!(
                    "wallet {wallet_id} is on {network:?}, a network this build does not know."
                )));
            }
            if let Some(named) = &chain {
                let named = chain_config(named)
                    .ok_or_else(|| VarnirError::validation(format!("unknown chain {named:?}")))?;
                if named.alias != alias {
                    return Err(VarnirError::validation(format!(
                        "wallet {wallet_id} is on {alias}, not {}.",
                        named.alias
                    )));
                }
            }
            chain = Some(alias);
            explicit = Some(slot);
        }
        let chain = chain.unwrap_or_default();
        let cfg = chain_config(&chain)
            .ok_or_else(|| VarnirError::validation(format!("unknown chain {chain:?}")))?;
        let (token_key, decimals, symbol) = self.invoice_asset(&cfg, invoice.currency.as_deref().unwrap_or("native"))?;
        let asked_raw = to_raw(&invoice.amount, decimals)
            .map_err(|error| VarnirError::validation(format!("create_invoice: {}", error.message)))?;
        if asked_raw.is_empty() || asked_raw.len() > 30 || asked_raw.starts_with('0') {
            return Err(VarnirError::validation(
                "create_invoice: the amount must be at least one smallest unit and fit 30 digits.",
            ));
        }
        // An amount below the deposit minimum could never be paid: refused before a wallet is listed or claimed and before anything is signed (a named wallet id and the token registry are read first).
        let label = crate::networks::network_facts(cfg.ledger_code).map(|f| f.label).unwrap_or_else(|| cfg.alias.to_string());
        if let Some(problem) = ledger_invoice_minimum_problem(cfg.ledger_code, &label, &token_key, &symbol, decimals, &asked_raw) {
            return Err(VarnirError::validation(problem));
        }

        let mut ctx = CreateCtx {
            invoice,
            contract: &contract,
            cfg,
            token_key: &token_key,
            decimals,
            asked_raw: &asked_raw,
            expires,
            tenancy: None,
            tenancy_expire: 0,
            signed_any: Cell::new(false),
        };
        let mut claimed_ids: Vec<String> = Vec::new();
        self.create_invoice_flow(&mut ctx, explicit, lookup_only, &mut claimed_ids).map_err(|mut error| {
            if let (None, Some(claimed)) = (error.wallet_id(), claimed_ids.last()) {
                // This call claimed a wallet: say which, so the caller can look at it
                // (and pass it as wallet_id).
                error.set_wallet_id(claimed.clone());
            }
            if !claimed_ids.is_empty() {
                // The same call again would claim another wallet.
                error.retryable = false;
            }
            if fixed.is_some() {
                // The retry token makes the same call safe to repeat: it finds
                // the first call's invoice, and never claims again.
                return error.repeat_safe(true);
            }
            error
        })
    }

    /// The wallets to try, in order: the named one, or the account's own on
    /// this chain, or (none usable) one claimed. Reading the wallet is what
    /// lets the amount be clash-free before anything is signed; the ledger
    /// re-checks it all.
    fn create_invoice_flow(
        &self,
        ctx: &mut CreateCtx,
        explicit: Option<Slot>,
        lookup_only: bool,
        claimed_ids: &mut Vec<String>,
    ) -> Result<Invoice, VarnirError> {
        let invoice = ctx.invoice;
        let fixed = invoice.fixed_expire_at;
        let key_method = invoice.key_method.as_deref().unwrap_or("standard");
        let explicit_given = explicit.is_some();
        // A tenancy member's invoice carries the tenancy's fees. Read just before signing: without a
        // token now (before a wallet is claimed); with a token only after the retry scan missed, so a
        // first call's invoice is found whatever the tenancy's rule says now.
        let tenancy_expire = |fixed: Option<i64>| fixed.unwrap_or_else(|| now_ms() + LEDGER_TX_TTL_MS);
        if fixed.is_none() {
            ctx.tenancy_expire = tenancy_expire(fixed);
            ctx.tenancy = self.member_tenancy(&ctx.cfg, ctx.token_key, ctx.tenancy_expire)?;
        }
        let mut claimed = false;
        let mut queue: Vec<Slot> = match explicit {
            Some(slot) => vec![slot],
            None if invoice.new_wallet => {
                claimed = true;
                vec![self.claim_invoice_slot(ctx.cfg.alias, key_method, claimed_ids, false)?]
            }
            None => {
                // Listed only: each wallet's ledger state is read when it is tried.
                let listed: Vec<Slot> = self
                    .list_wallets()?
                    .into_iter()
                    .filter(|w| w.chain == ctx.cfg.alias && w.key_method == key_method)
                    .map(Slot::listed)
                    .collect();
                if listed.is_empty() && fixed.is_some() {
                    return Err(no_usable_wallet(false));
                }
                listed
            }
        };

        if fixed.is_some() {
            // A retry (fixed_expire_at is the retry token): before anything is
            // signed, look for this call's own earlier create on EVERY candidate
            // wallet, lazily, stopping at the first hit.
            let mut reused: Option<String> = None;
            for slot in queue.iter_mut() {
                slot.ensure_read(self);
                let Some(state) = slot.doc() else {
                    return Err(VarnirError::with_code(
                        ErrorCode::OutcomeUnknown,
                        format!(
                            "A retry could not read wallet {} to see whether the first call's invoice \
                             exists. Nothing was signed; try again.",
                            slot.wallet.id
                        ),
                    ));
                };
                if self.slot_problem(ctx, slot).is_some() {
                    // Not this account's wallet on this chain as the agreed ledger state has it.
                    continue;
                }
                let (hit, clash) = self.prior_invoice(ctx, state, &slot.wallet.id, true)?;
                if reused.is_none() {
                    reused = clash;
                }
                if let Some(hit) = hit {
                    let adjusted = hit.amount != ctx.asked_raw;
                    return Ok(self.finish_invoice(ctx, &slot.wallet, hit.invoice_id, hit.umid, hit.amount, adjusted));
                }
            }
            if let Some(reused) = reused {
                // Nothing acceptable on ANY wallet, and an invoice of this identity with this
                // token's expiry at an amount that cannot be this request's: the token is
                // another request's. Pre-sign only, so nothing was signed.
                return Err(VarnirError::validation(format!(
                    "This fixed_expire_at is already used by another invoice request ({reused}, not {}). \
                     A retry token must be unique per logical request: use a new one (add random \
                     milliseconds, never a bare timestamp). Nothing was signed.",
                    ctx.asked_raw
                )));
            }
        }
        if let (true, Some(token)) = (lookup_only, fixed) {
            let safe_at = late_commit_safe_at(token);
            if now_ms() >= safe_at {
                return Err(VarnirError::with_code(
                    ErrorCode::NotFound,
                    "No OPEN invoice exists under this retry token. The invoice may never have been created, \
                     or it may have been created and since paid, cancelled or expired, which the open-invoice \
                     index cannot show. Check list_invoices (and your payments) before creating another with \
                     a new fixed_expire_at. Nothing was signed.",
                ));
            }
            return Err(VarnirError::with_code(
                ErrorCode::OutcomeUnknown,
                format!(
                    "No OPEN invoice was found under this retry token yet, and it passed less than 25 minutes \
                     ago, so a node that timed out may still commit it: do not create another. Nothing was \
                     signed. Look again with the same fixed_expire_at after {safe_at} (ms since the epoch), \
                     then check list_invoices (and your payments) before creating another with a new token."
                ),
            ));
        }
        if fixed.is_some() {
            ctx.tenancy_expire = tenancy_expire(fixed);
            ctx.tenancy = self.member_tenancy(&ctx.cfg, ctx.token_key, ctx.tenancy_expire)?;
        }
        let ctx: &CreateCtx = ctx;
        let tenancy_id = ctx.tenancy.as_ref().map(|t| t.id.as_str());

        let mut last: Option<VarnirError> = None;
        loop {
            // Unreadable is not unusable: a read outage must not burn a wallet claim.
            let mut unreadable: Option<String> = None;
            for slot in queue.iter_mut() {
                slot.ensure_read(self);
                if slot.doc().is_none() {
                    unreadable.get_or_insert_with(|| slot.wallet.id.clone());
                    continue;
                }
                if let Some(problem) = self.slot_problem(ctx, slot) {
                    last = Some(VarnirError::with_code(
                        ErrorCode::ContractRejected,
                        format!("wallet {} cannot be used: {problem}", slot.wallet.id),
                    ));
                    continue;
                }
                if let Some(problem) = invoice_wallet_problem(slot.doc(), tenancy_id) {
                    last = Some(VarnirError::with_code(
                        ErrorCode::ContractRejected,
                        format!("wallet {} cannot take an invoice: {problem}", slot.wallet.id),
                    ));
                    continue;
                }
                match self.create_invoice_on(ctx, slot) {
                    Ok(created) => return Ok(created),
                    Err(Refused::NextWallet(error)) => last = Some(error),
                    Err(Refused::Fail(error)) => return Err(error),
                }
            }
            if explicit_given || claimed {
                return Err(last.unwrap_or_else(|| {
                    VarnirError::with_code(ErrorCode::ContractRejected, "no wallet could take the invoice.")
                }));
            }
            let signed_any = ctx.signed_any.get();
            if fixed.is_some() {
                // A retry never claims: the first call may have claimed a wallet the
                // (asynchronous) wallet list does not show yet.
                return Err(no_usable_wallet(signed_any));
            }
            if let Some(id) = unreadable {
                return Err(VarnirError::unreachable(format!(
                    "wallet {id} could not be read, so whether this account has a usable wallet is unknown, \
                     and no wallet was claimed. {} Try again.",
                    signed_note(signed_any)
                )));
            }
            // Every wallet of the account on this chain is full or unusable: one
            // fresh address, then it is a wallet like the others.
            queue = vec![self.claim_invoice_slot(ctx.cfg.alias, key_method, claimed_ids, signed_any)?];
            claimed = true;
        }
    }

    /// Whether the AGREED ledger state of this wallet is the account's own, on the
    /// requested chain, with the address the listing gave. The pay-to address of
    /// the invoice is taken from that state, never from the gateway's listing: a
    /// lying or stale gateway must not send payers somewhere else. A wallet that
    /// cannot be read here is not used.
    fn slot_problem(&self, ctx: &CreateCtx, slot: &Slot) -> Option<String> {
        let Some(doc) = slot.doc() else {
            return Some("its ledger state could not be read".to_string());
        };
        if doc["owner"].as_str() != Some(self.identity.as_str()) {
            return Some("the ledger does not show this identity as its owner".to_string());
        }
        let Some(address) = doc["address"].as_str() else {
            return Some("the ledger state names no address".to_string());
        };
        if address != slot.wallet.address {
            return Some("the listed address differs from the ledger's".to_string());
        }
        if doc["network"].as_str().and_then(chain_config).map(|c| c.alias) != Some(ctx.cfg.alias) {
            return Some("the ledger shows it on another network".to_string());
        }
        None
    }

    fn claim_invoice_slot(
        &self,
        chain: &str,
        key_method: &str,
        claimed_ids: &mut Vec<String>,
        signed_any: bool,
    ) -> Result<Slot, VarnirError> {
        let wallet = self.create_wallet(chain, key_method)?;
        claimed_ids.push(wallet.id.clone());
        let mut slot = Slot::listed(wallet);
        // The ledger may not show the new wallet yet: read again, a few times, until it is this
        // identity's and has the address the claim named.
        let delays = self.created_stream_retry_delays.clone();
        for attempt in 0..=delays.len() {
            slot.state = None;
            slot.ensure_read(self);
            let ours = slot.doc().is_some_and(|doc| {
                doc["owner"].as_str() == Some(self.identity.as_str())
                    && doc["address"].as_str() == Some(slot.wallet.address.as_str())
            });
            if ours {
                return Ok(slot);
            }
            if let Some(delay) = delays.get(attempt) {
                std::thread::sleep(*delay);
            }
        }
        Err(VarnirError::unreachable(format!(
            "this call claimed wallet {id}, but the ledger does not show it as this identity's yet. {note} \
             Try again with wallet_id: {id} (the error carries it as wallet_id).",
            id = slot.wallet.id,
            note = signed_note(signed_any)
        )))
    }

    /// Signs and sends the `create` for one wallet, following the ledger's
    /// next-free-amount answers. `Refused::NextWallet` for a refusal another
    /// wallet of the account could avoid.
    fn create_invoice_on(&self, ctx: &CreateCtx, slot: &Slot) -> Result<Invoice, Refused> {
        let fixed = ctx.invoice.fixed_expire_at;
        let mut state: Option<&serde_json::Value> = slot.doc();
        let mut amount_raw = ctx.asked_raw.to_string();
        let mut adjusted = false;
        let wallet = &slot.wallet;

        let unknown = |message: &str| -> VarnirError {
            let advice = if fixed.is_none() {
                "This call had no fixed_expire_at, so it cannot be retried by lookup: check \
                 list_invoices() and this wallet's open entries for one at this amount, and do not \
                 retry blindly (a second call may create a duplicate, at the next free amount in \
                 next_free mode). Pass fixed_expire_at from the start if you may retry. "
            } else {
                "Call create_invoice again with the same arguments and the same fixed_expire_at \
                 to find it. "
            };
            VarnirError::with_code(
                ErrorCode::OutcomeUnknown,
                format!(
                    "An invoice create may have committed. Nothing was signed again. Do not create it \
                     again. {advice}{message}"
                ),
            )
        };
        // Our own earlier create on this wallet, from a FRESH read (`None` if absent);
        // OUTCOME_UNKNOWN when it cannot be read.
        let fresh_wallet = || -> Result<serde_json::Value, VarnirError> {
            let (fresh, _) = self.read_one_stream(&wallet.id);
            fresh
                .filter(serde_json::Value::is_object)
                .ok_or_else(|| unknown("The wallet could not be read to check."))
        };
        let lookup_fresh = || -> Result<Option<Hit>, VarnirError> {
            let fresh = fresh_wallet()?;
            // After a submit: a mismatching entry is simply not ours, and nothing is
            // claimed about what was signed (the caller fails OUTCOME_UNKNOWN on a miss).
            Ok(self.prior_invoice(ctx, &fresh, &wallet.id, false)?.0)
        };

        for _ in 0..INVOICE_CREATE_ATTEMPTS {
            let free = state.and_then(|state| {
                next_free_invoice_amount(state, ctx.cfg.ledger_code, Some(ctx.token_key), &amount_raw, now_ms())
            });
            if let Some(free) = free {
                if ctx.invoice.on_amount_taken != OnAmountTaken::NextFree {
                    return Err(amount_taken_error(&amount_raw, &free).into());
                }
                within_reach(&free, &amount_raw, ctx.asked_raw)?;
                amount_raw = free;
                adjusted = true;
            }
            // A member-signed create is checked against the tenancy's lease at its own `$expire`, so the
            // membership check above and this create use the same expiry, computed once when the
            // membership was read (`ctx.tenancy_expire`: the token, else now + the ledger transaction
            // TTL, never the client's longer `expire_after_ms`), and never above an hour.
            let expire = match (&ctx.tenancy, fixed) {
                (_, Some(token)) => token,
                (Some(_), None) => ctx.tenancy_expire,
                (None, None) => self.expire(),
            };
            if ctx.tenancy.is_some() {
                member_signed_horizon(expire, now_ms())?;
            }
            let tx = match &ctx.tenancy {
                Some(tenancy) => invoice_create_tx_member_signed(
                    ctx.contract,
                    &self.identity,
                    &wallet.id,
                    ctx.cfg.ledger_code,
                    ctx.token_key,
                    &amount_raw,
                    ctx.expires,
                    &self.namespace,
                    expire,
                    tenancy,
                ),
                None => invoice_create_tx(
                    ctx.contract,
                    &self.identity,
                    &wallet.id,
                    ctx.cfg.ledger_code,
                    ctx.token_key,
                    &amount_raw,
                    ctx.expires,
                    &self.namespace,
                    expire,
                ),
            };
            // Serialised once: these exact bytes are signed, sent, and hashed for the umid lookup.
            let tx_text = canonical_string(&tx)?;
            let signature = sign_payload(&tx_text, &self.private_key)?;
            let envelope = transactions::envelope(tx, &self.identity, &signature);
            let entry_text = canonical_string(&envelope)?;
            ctx.signed_any.set(true);
            let sent = match &ctx.tenancy {
                // A tenancy write enters at the tenancy family's node, as the gateway's do.
                Some(tenancy) => self.submit_to_entry_node(&envelope, &crate::tenant::tenant_entry_label(&tenancy.id)),
                None => self.submit_envelope(envelope),
            };
            let receipt = match sent {
                Ok(receipt) => receipt,
                Err(error) => {
                    let message = error.message.clone();
                    if fixed.is_none() && error.code == ErrorCode::NodeUnreachable {
                        // Every node failed on the submit and there is no retry token: a node may
                        // have committed before its answer was lost, and "call again" would make a
                        // duplicate (at +1 in next_free mode). Never advise a blind retry.
                        return Err(unknown(&format!("The ledger said: {message}")).into());
                    }
                    if error.after_transport_failure {
                        // ANY refusal after a node failed to answer: that node may have
                        // committed this create, and the refusal may be caused by it.
                        if fixed.is_some() {
                            if let Some(hit) = lookup_fresh()? {
                                let adjusted = hit.amount != ctx.asked_raw;
                                return Ok(self.finish_invoice(ctx, wallet, hit.invoice_id, hit.umid, hit.amount, adjusted));
                            }
                            // These exact bytes are on the ledger: their umid names the invoice.
                            if message.contains("Transaction Exists") {
                                return self.invoice_of_entry(ctx, wallet, &tx_text, &entry_text, &message, &unknown).map_err(Refused::Fail);
                            }
                        }
                        return Err(unknown(&format!("The ledger said: {message}")).into());
                    }
                    if message.contains("Transaction Exists") {
                        // A clean "already on the ledger": these exact bytes (a rebuilt identical
                        // create) were committed before, by the first call of this token. Never a
                        // plain refusal: with the token, find that invoice; without it, nothing
                        // can be matched.
                        if fixed.is_none() {
                            return Err(unknown(&format!("The ledger said: {message}")).into());
                        }
                        if let Some(hit) = lookup_fresh()? {
                            let adjusted = hit.amount != ctx.asked_raw;
                            return Ok(self.finish_invoice(ctx, wallet, hit.invoice_id, hit.umid, hit.amount, adjusted));
                        }
                        return self.invoice_of_entry(ctx, wallet, &tx_text, &entry_text, &message, &unknown).map_err(Refused::Fail);
                    }
                    if parse_invoice_amount_taken(&message).is_some() {
                        // A clean clash. The number in the message is ONE node's, unauthenticated:
                        // never followed or reported. Re-read the wallet (quorum) and work the free
                        // amount out with the SDK's own function.
                        let fresh = match fresh_wallet() {
                            Ok(fresh) => Some(fresh),
                            // A retry cannot tell whether the clash is its own commit.
                            Err(unreadable) if fixed.is_some() => return Err(unreadable.into()),
                            Err(_) => None,
                        };
                        if let (Some(fresh), true) = (&fresh, fixed.is_some()) {
                            // A clean clash on a retry may be our own lost commit.
                            if let Some(hit) = self.prior_invoice(ctx, fresh, &wallet.id, false)?.0 {
                                let adjusted = hit.amount != ctx.asked_raw;
                                return Ok(self.finish_invoice(ctx, wallet, hit.invoice_id, hit.umid, hit.amount, adjusted));
                            }
                        }
                        let local = fresh.as_ref().and_then(|fresh| {
                            next_free_invoice_amount(fresh, ctx.cfg.ledger_code, Some(ctx.token_key), &amount_raw, now_ms())
                        });
                        let Some(free) = local else {
                            return Err(VarnirError::with_code(
                                ErrorCode::ContractRejected,
                                "A node refused the amount as taken, but the agreed read of the wallet does not \
                                 show it open (or could not be read): nothing was adjusted. Try again.",
                            )
                            .into());
                        };
                        if ctx.invoice.on_amount_taken != OnAmountTaken::NextFree {
                            return Err(amount_taken_error(&amount_raw, &free).into());
                        }
                        within_reach(&free, &amount_raw, ctx.asked_raw)?;
                        amount_raw = free;
                        adjusted = true;
                        state = None;
                        continue;
                    }
                    if message.contains("INVOICE_WALLET_FULL")
                        || message.contains("carries its tenancy's deposit fee")
                        || is_wallet_refusal(&message)
                    {
                        return Err(Refused::NextWallet(error));
                    }
                    if message.contains("this tenancy approves each invoice")
                        || message.contains("needs a live tenancy key's signature")
                    {
                        return Err(VarnirError::with_code(
                            ErrorCode::ContractRejected,
                            format!(
                                "This identity belongs to a tenancy that does not allow member-signed invoices, \
                                 so the ledger refused the invoice: ask the tenancy to allow member-signed \
                                 invoices. The ledger said: {message}"
                            ),
                        )
                        .into());
                    }
                    if message.contains("belongs to a tenancy") {
                        // The ledger read a membership this client did not: nothing about the tenancy's rule.
                        return Err(VarnirError::with_code(
                            ErrorCode::ContractRejected,
                            format!(
                                "The ledger counts this identity as a tenancy member, so it refused the invoice: \
                                 try again. The ledger said: {message}"
                            ),
                        )
                        .into());
                    }
                    if message.contains("own owner key") {
                        return Err(VarnirError::with_code(ErrorCode::NotOwner, message).into());
                    }
                    return Err(error.into());
                }
            };
            if receipt.umid.is_empty() {
                return Err(VarnirError::with_code(
                    ErrorCode::OutcomeUnknown,
                    "The ledger accepted the invoice create but returned no transaction id to track it by. \
                     It may exist: look at the wallet's open invoices before trying again.",
                )
                .into());
            }
            let umid = receipt.umid;
            return Ok(self.finish_invoice(ctx, wallet, invoice_id_of(&umid), Some(umid), amount_raw, adjusted));
        }
        Err(VarnirError::with_code(
            ErrorCode::ContractRejected,
            format!(
                "the amount was still taken after {INVOICE_CREATE_ATTEMPTS} tries: another invoice keeps \
                 filling the free amounts on this wallet."
            ),
        )
        .into())
    }

    /// `(hit, conflict)`. `hit` is an invoice THIS identity made on this wallet
    /// for this network and token with exactly this `expires` and an acceptable
    /// amount, or `None`; every candidate entry is checked, and an entry whose
    /// amount cannot be this request's is skipped as not ours. `conflict`
    /// describes the first such entry (or `None`), for the caller to report as
    /// token reuse only when nothing acceptable was found anywhere.
    ///
    /// ONE rule, no amount in it: every open entry of the wallet for this
    /// network and token whose index `expires` equals the token-derived expiry
    /// is read, and matches on kind `varnir.invoice`, state `open`, creator,
    /// wallet, network, token and expiry. (The amount may have been adjusted by
    /// the first call, and its neighbours freed or taken since.) An entry that
    /// cannot be read is an unknown outcome, never "not ours". Only a RETRY
    /// (`fixed_expire_at`) may call this: matching across unrelated calls would
    /// hand one caller another's invoice.
    fn prior_invoice(
        &self,
        ctx: &CreateCtx,
        state: &serde_json::Value,
        wallet_id: &str,
        pre_sign: bool,
    ) -> Result<(Option<Hit>, Option<String>), VarnirError> {
        let prefix = invoice_index_key(ctx.cfg.ledger_code, Some(ctx.token_key), "");
        let mut conflict: Option<String> = None;
        for entry in open_invoices_of(state, now_ms()) {
            if !entry.key.starts_with(&prefix) || entry.expires != ctx.expires {
                continue;
            }
            let (doc, why) = self.read_one_stream(&entry.invoice_id);
            let Some(doc) = doc.filter(serde_json::Value::is_object) else {
                return Err(VarnirError::with_code(
                    ErrorCode::OutcomeUnknown,
                    format!(
                        "Invoice {} on the wallet could not be read ({}), so whether it is this call's own \
                         earlier invoice is unknown.{}",
                        entry.invoice_id,
                        if why.is_empty() { "not found" } else { &why },
                        if pre_sign { " Nothing was signed." } else { " Do not create it again." }
                    ),
                ));
            };
            let matches = doc["kind"].as_str() == Some("varnir.invoice")
                && doc["state"].as_str() == Some("open")
                && doc["creator"].as_str() == Some(self.identity.as_str())
                && doc["wallet"].as_str() == Some(wallet_id)
                && doc["network"].as_str() == Some(ctx.cfg.ledger_code)
                && doc["token"].as_str() == Some(invoice_token(Some(ctx.token_key)).as_str())
                && doc["expires"].as_i64() == Some(ctx.expires);
            let amount = doc["amount"].as_str().filter(|a| !a.is_empty() && a.bytes().all(|b| b.is_ascii_digit()));
            let (true, Some(amount)) = (matches, amount) else { continue };
            // An adjustment only ever goes UP (next_free) and never happens in refuse
            // mode: a lower or different amount is another request that reused the token.
            let order = compare_amounts(amount, ctx.asked_raw);
            let acceptable = order.is_eq()
                || (ctx.invoice.on_amount_taken == OnAmountTaken::NextFree && order.is_gt());
            if !acceptable {
                if conflict.is_none() {
                    conflict = Some(format!("invoice {}, amount {amount}", entry.invoice_id));
                }
                continue;
            }
            let hit = Hit {
                invoice_id: entry.invoice_id.clone(),
                umid: doc["umid"].as_str().map(str::to_string),
                amount: amount.to_string(),
            };
            return Ok((Some(hit), conflict));
        }
        Ok((None, conflict))
    }

    /// The invoice a "Transaction Exists" create made: the entry's umid (either
    /// build rule, from the exact bytes signed and sent), its invoice stream read
    /// with the agreed invoice read. Ours and open: returned (and registered).
    /// Ours and paid, cancelled or expired: `ALREADY_SETTLED` with its id (a new
    /// invoice needs a new `fixed_expire_at`). Anything else (absent,
    /// unreadable, not ours): `OUTCOME_UNKNOWN`.
    fn invoice_of_entry(
        &self,
        ctx: &CreateCtx,
        wallet: &Wallet,
        tx_text: &str,
        entry_text: &str,
        message: &str,
        unknown: &dyn Fn(&str) -> VarnirError,
    ) -> Result<Invoice, VarnirError> {
        for umid in entry_umid_candidates(tx_text, entry_text) {
            let invoice_id = invoice_id_of(&umid);
            let (doc, _) = self.read_one_stream(&invoice_id);
            let Some(doc) = doc.filter(serde_json::Value::is_object) else { continue };
            if doc["kind"].as_str() != Some("varnir.invoice")
                || doc["creator"].as_str() != Some(self.identity.as_str())
                || doc["wallet"].as_str() != Some(wallet.id.as_str())
            {
                continue;
            }
            let amount = doc["amount"]
                .as_str()
                .filter(|a| (1..=40).contains(&a.len()) && a.bytes().all(|b| b.is_ascii_digit()));
            match (doc["state"].as_str(), amount) {
                (Some("open"), Some(amount)) => {
                    let adjusted = amount != ctx.asked_raw;
                    return Ok(self.finish_invoice(ctx, wallet, invoice_id, Some(umid), amount.to_string(), adjusted));
                }
                (Some(state @ ("paid" | "cancelled" | "expired")), _) => {
                    let mut settled = VarnirError::with_code(
                        ErrorCode::AlreadySettled,
                        format!(
                            "This fixed_expire_at already made invoice {invoice_id}, which is {state} now. The \
                             ledger refused the identical create again (Transaction Exists), so nothing new was \
                             committed. A new invoice for a new order needs a new fixed_expire_at."
                        ),
                    );
                    settled.set_invoice_id(invoice_id);
                    return Err(settled);
                }
                _ => {}
            }
        }
        Err(unknown(&format!(
            "The ledger said the create exists ({message}), but its invoice could not be read as this call's."
        )))
    }

    /// The result for a committed invoice, with the display copy registered.
    fn finish_invoice(
        &self,
        ctx: &CreateCtx,
        wallet: &Wallet,
        invoice_id: String,
        umid: Option<String>,
        amount_raw: String,
        adjusted: bool,
    ) -> Invoice {
        let base = self.api_base_url.clone().unwrap_or_default();
        let base = base.trim_end_matches('/');
        let path = format!("/pay/{invoice_id}");
        let mut created = Invoice {
            url: format!("{base}{path}"),
            path,
            id: invoice_id.clone(),
            wallets: vec![wallet.clone()],
            address: wallet.address.clone(),
            chain: ctx.cfg.alias.to_string(),
            token: ctx.token_key.to_string(),
            amount: from_raw(&amount_raw, ctx.decimals).unwrap_or_else(|_| amount_raw.clone()),
            raw_amount: amount_raw,
            amount_adjusted: adjusted,
            wallet_id: wallet.id.clone(),
            expires_at: ctx.expires,
            umid,
            registered: true,
            registration_error: None,
            tenant: ctx.tenancy.as_ref().map(|t| InvoiceTenant {
                id: t.id.clone(),
                shard_id: t.shard_id.clone(),
                fees: t.fees.clone(),
            }),
        };
        let invoice = ctx.invoice;
        match self.register_invoice(
            &invoice_id,
            &invoice.name,
            invoice.description.as_deref(),
            invoice.reference.as_deref(),
            invoice.callback_url.as_deref(),
        ) {
            // The invoice exists and is payable. Failing here would hide its id and
            // invite a second create, so it is returned unregistered.
            Err(error) => {
                created.registered = false;
                created.registration_error = Some(error.message);
            }
            Ok(shown) => {
                if let Some(path) = shown["url"].as_str().filter(|p| !p.is_empty()) {
                    created.url = format!("{base}{path}");
                    created.path = path.to_string();
                }
            }
        }
        created
    }

    /// Saves the scanner's display copy of a ledger invoice this identity created.
    ///
    /// `POST /api/invoices` with `ledgerInvoiceId`: the scanner reads the
    /// invoice from the ledger, proves it was made by `Varnir.Invoices`
    /// `create`, and keeps the name, description, reference and webhook URL
    /// (which the ledger does not hold) beside it. The amount, asset, wallet
    /// and expiry are the ledger's, never this request's. Retried while the
    /// scanner has not yet seen a just-created invoice. Safe to call again
    /// after a refusal (a reference already in use, a bad callback URL).
    /// Answers with the scanner's reply (`id`, `url`).
    pub fn register_invoice(
        &self,
        invoice_id: &str,
        name: &str,
        description: Option<&str>,
        reference: Option<&str>,
        callback_url: Option<&str>,
    ) -> Result<serde_json::Value, VarnirError> {
        let mut body = Object::new()
            .set("owner", self.identity.as_str())
            .set("ledgerInvoiceId", invoice_id)
            .set("name", name);
        // An absent field is ABSENT, never sent empty.
        for (key, value) in [("description", description), ("reference", reference), ("callbackUrl", callback_url)] {
            if let Some(value) = value {
                body = body.set(key, value);
            }
        }
        let body_text = canonical_string(&body)?;
        let mut attempt = 0;
        loop {
            // Signed per attempt: the signature covers a timestamp.
            match self.api_signed(
                Verb::Post,
                "/api/invoices",
                TAG_CREATE_INVOICE,
                Some(body_text.clone()),
                "register_invoice",
            ) {
                Ok(doc) => return Ok(doc),
                Err(error) if attempt < INVOICE_REGISTER_RETRIES && is_register_lag(&error.message) => {
                    attempt += 1;
                    std::thread::sleep(self.invoice_register_retry_delay);
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Cancels an open ledger invoice this identity created (`Varnir.Invoices` `cancel`).
    ///
    /// Reads the invoice from the ledger for its wallet, builds and signs the
    /// `cancel` locally and sends it. The amount is free again at once. A
    /// refusal that follows a node that timed out re-reads the invoice:
    /// cancelled by us means done, paid or expired is `ALREADY_SETTLED`,
    /// anything else `OUTCOME_UNKNOWN`. The scanner's display copy follows from
    /// the ledger's `invoice-cancelled` event; nothing is sent to the scanner.
    /// Fails `NOT_FOUND` (no such invoice), `NOT_OWNER` (another identity made
    /// it) or `ALREADY_SETTLED` (it is paid, cancelled or expired already).
    /// `fixed_expire_at` is the transaction's own `$expire` (ms), `None` for
    /// three minutes from now.
    pub fn cancel_invoice(&self, invoice_id: &str, fixed_expire_at: Option<i64>) -> Result<InvoiceCancel, VarnirError> {
        let contract = self.invoices_contract_id("cancel_invoice")?;
        if !is_hex64(invoice_id) {
            return Err(VarnirError::validation("cancel_invoice: the invoice id is 64 hex characters."));
        }
        let read = self.read_one(invoice_id);
        let Some(doc) = read.doc.clone().filter(serde_json::Value::is_object) else {
            return Err(self.unreadable_error(&format!("invoice {invoice_id}"), &read, fixed_expire_at.is_some()));
        };
        if doc["kind"].as_str() != Some("varnir.invoice") {
            return Err(VarnirError::with_code(ErrorCode::NotFound, format!("{invoice_id} is not an invoice.")));
        }
        if doc["creator"].as_str() != Some(self.identity.as_str()) {
            return Err(VarnirError::with_code(
                ErrorCode::NotOwner,
                "only the identity that created an invoice may cancel it.",
            ));
        }
        if doc["state"].as_str() != Some("open") {
            return Err(VarnirError::with_code(
                ErrorCode::AlreadySettled,
                format!("this invoice is {}, not open.", state_text(&doc["state"])),
            ));
        }
        let wallet = doc["wallet"].as_str().filter(|w| is_hex64(w)).ok_or_else(|| {
            VarnirError::with_code(ErrorCode::NotFound, "the invoice names no wallet.")
        })?;
        let tx = invoice_cancel_tx(
            &contract,
            &self.identity,
            invoice_id,
            wallet,
            &self.namespace,
            fixed_expire_at.unwrap_or_else(|| self.expire()),
        );
        match self.submit(tx, &self.identity) {
            Ok(receipt) => Ok(InvoiceCancel {
                id: invoice_id.to_string(),
                umid: Some(receipt.umid).filter(|u| !u.is_empty()),
            }),
            Err(error) if error.after_transport_failure => {
                let (fresh, _) = self.read_one_stream(invoice_id);
                let fresh = fresh.unwrap_or(serde_json::Value::Null);
                let ours = fresh["creator"].as_str() == Some(self.identity.as_str());
                if fresh["state"].as_str() == Some("cancelled") && ours {
                    return Ok(InvoiceCancel {
                        id: invoice_id.to_string(),
                        umid: fresh["closedUmid"].as_str().map(str::to_string),
                    });
                }
                if matches!(fresh["state"].as_str(), Some("paid" | "expired" | "cancelled")) {
                    return Err(VarnirError::with_code(
                        ErrorCode::AlreadySettled,
                        format!("this invoice is {}, not open.", state_text(&fresh["state"])),
                    ));
                }
                Err(VarnirError::with_code(
                    ErrorCode::OutcomeUnknown,
                    format!(
                        "A cancel may have committed: a node did not answer and the next refused it. \
                         Read the invoice before trying again. The ledger said: {}",
                        error.message
                    ),
                ))
            }
            Err(error) => Err(error),
        }
    }

    /// Pays an open ledger invoice, hub or tenancy, from this identity's balance
    /// ([`Client::pay_invoice_with`] with only `fixed_expire_at`): a tenancy member
    /// pays tagged for the invoice's own tenancy automatically, and is refused
    /// (`VALIDATION`) when it belongs to another one, which
    /// [`PayInvoiceOptions::tenant`] names.
    pub fn pay_invoice(&self, invoice_id: &str, fixed_expire_at: Option<i64>) -> Result<PaidInvoice, VarnirError> {
        self.pay_invoice_with(invoice_id, &PayInvoiceOptions { fixed_expire_at, ..PayInvoiceOptions::default() })
    }

    /// Pays an open ledger invoice, hub or tenancy, from this identity's balance
    /// (`Varnir.CryptoTransfer` `payinvoice`; needs `ClientOptions::transfer_contract`).
    ///
    /// Everything the ledger signs is read from agreed ledger nodes, never the
    /// gateway, and the payment is refused before signing when it cannot be paid:
    /// `NOT_FOUND`, `ALREADY_SETTLED` (not open, expired, or already paid),
    /// `VALIDATION` (own invoice, a held payment already reserves it),
    /// `INSUFFICIENT_BALANCE` (below the amount, plus the payer's own tenancy fee when tagged).
    ///
    /// A tenancy invoice names its creator's shard (`$o.invoiceTenant`, worked out as
    /// the ledger proves it), and is refused with the retryable `NODE_UNREACHABLE` when
    /// that shard cannot be worked out now or the tenancy cannot price the payment (its
    /// fee config copy unusable, or no `invoice.service` credit price): the ledger would
    /// refuse it too, and a ledger payment cannot wait.
    ///
    /// A tenancy MEMBER always pays tagged (decisions 2026-11-29 Q1, Q2): automatically
    /// for a member of the invoice's own tenancy, otherwise only with
    /// [`PayInvoiceOptions::tenant`] naming its tenancy (`VALIDATION` without it). A
    /// tenancy that signs every transfer itself (signing live) is
    /// `TENANT_NEEDS_GATEWAY` (Q5); a revoked membership of a named tenancy is
    /// `TENANT_NOT_MEMBER` (no membership lease). A payment that names a tenancy
    /// and would need a co-signer's or the treasury's approval, or a tagged one from a
    /// key with a spending policy, is `VALIDATION` (Q4).
    ///
    /// The ledger's switch for this entry is off: while it is, the ledger refuses. A
    /// refusal that follows a node that timed out re-reads the invoice: paid by this
    /// identity is `ALREADY_SETTLED`, anything else `OUTCOME_UNKNOWN`. Does not touch
    /// `send` or its routing. Not yet proven live.
    pub fn pay_invoice_with(&self, invoice_id: &str, options: &PayInvoiceOptions) -> Result<PaidInvoice, VarnirError> {
        use crate::invoices::{PayInvoiceKind, PayerTenancy};
        if self.ledger_nodes.is_empty() {
            return Err(VarnirError::validation(
                "pay_invoice reads and writes the ledger nodes directly, and this client carries none - set \
                 ClientOptions::ledger_nodes",
            ));
        }
        let contract = self.require_contract_id(&self.transfer_contract, "transfer_contract", "pay_invoice")?;
        if !is_hex64(invoice_id) {
            return Err(VarnirError::validation("pay_invoice: the invoice id is 64 hex characters."));
        }
        if let Some(tenant) = options.tenant.as_deref() {
            if !is_hex64(tenant) {
                return Err(VarnirError::validation("pay_invoice: tenant is the tenancy master's 64-hex stream id."));
            }
        }
        let need = self.invoice_quorum();
        if self.ledger_nodes.len() < need {
            return Err(VarnirError::validation(format!(
                "pay_invoice: outside the testnet, give at least {need} ClientOptions::ledger_nodes (invoice \
                 reads need {need} agreeing nodes; ClientOptions::allow_single_node_invoice_reads is only \
                 for a private dev or test ledger). Got {}.",
                self.ledger_nodes.len()
            )));
        }
        let ids = [invoice_id.to_string(), self.identity.clone()];
        let mut reads = match self.read_agreed_streams_with(&ids, need, false) {
            Ok(reads) if reads.len() == 2 => reads,
            Ok(_) => return Err(VarnirError::unreachable("pay_invoice: the ledger nodes returned too few answers. Nothing was signed; try again.")),
            Err(error) => return Err(error),
        };
        let payer_doc = reads.pop().and_then(|r| r.doc).unwrap_or(serde_json::Value::Null);
        let read = reads.pop().expect("two reads");
        let Some(doc) = read.doc.clone().filter(serde_json::Value::is_object) else {
            return Err(self.unreadable_error(&format!("invoice {invoice_id}"), &read, false));
        };
        let now = now_ms();
        let fields = pay_invoice_doc_problem_tenancy(invoice_id, &self.identity, &doc, now)
            .map_err(|r| VarnirError::with_code(r.code, r.message))?;
        // The wallet's index must list this invoice, unreserved: otherwise the ledger refuses.
        let wallet_doc = self.read_one(&fields.wallet).doc.unwrap_or(serde_json::Value::Null);
        if let Some(problem) = pay_invoice_funds_problem(invoice_id, &fields, &wallet_doc, &payer_doc) {
            return Err(VarnirError::with_code(problem.code, problem.message));
        }
        let expire = options.fixed_expire_at.unwrap_or_else(|| self.expire());

        // The payer's tenancy (Q1, Q2): a member always pays tagged. `at` is the latest the payment can reach the ledger.
        let at = now.max(expire);
        if options.as_member == AsMember::Refuse {
            if let Some(here) = pay_invoice_member_here_problem(&payer_doc, at) {
                return Err(VarnirError::with_code(here.code, here.message));
            }
        }
        let mut who = pay_invoice_payer_tenancy(&doc, &self.identity, &payer_doc, at, options.tenant.as_deref(), None);
        if let PayerTenancy::Lookup(master_id) = who.clone() {
            let record = self.read_one(&master_id);
            if record.doc.is_none() && record.failed {
                return Err(VarnirError::unreachable(format!(
                    "The tenancy {master_id} this identity's membership record names could not be read from the ledger nodes ({}). \
                     Nothing was signed. Try again.",
                    if record.why.is_empty() { "no answer" } else { &record.why }
                )));
            }
            who = pay_invoice_payer_tenancy(&doc, &self.identity, &payer_doc, at, options.tenant.as_deref(), Some(record.doc.as_ref()));
        }
        let member_tenant = match who {
            PayerTenancy::Refused(refusal) => return Err(VarnirError::with_code(refusal.code, refusal.message)),
            PayerTenancy::Lookup(_) => unreachable!("a second call with the master read never asks again"),
            PayerTenancy::Tag { tenant_id, named } => tenant_id.map(|id| (id, named)),
        };
        let mut member: Option<(String, serde_json::Value, Option<serde_json::Value>)> = None;
        if let Some((tenant_id, named)) = member_tenant {
            let master = self.tenancy_master(&tenant_id)?;
            let revoked_before = crate::tenant::as_safe_int(&master["revokedBefore"]).unwrap_or(0);
            let issued = crate::tenant::as_safe_int(&payer_doc["tm"]["issued"]);
            // A member of the invoice's own tenancy whose record that tenancy has revoked is no member: it pays untagged.
            // A named tenancy is checked in full when the payment is built (TENANT_NOT_MEMBER).
            if named || (payer_doc["tm"].is_object() && issued.is_some_and(|issued| issued > revoked_before)) {
                if crate::tenant::truthy(&master["suspended"]) {
                    return Err(VarnirError::with_code(ErrorCode::ContractRejected, crate::invoices::payer_tenancy_suspended_message(&tenant_id)));
                }
                let membership = crate::tenant::signing_is_membership(&master)
                    .map_err(|e| VarnirError::validation(format!("{}. Nothing was signed.", e.message)))?;
                if !membership {
                    return Err(VarnirError::with_code(
                        ErrorCode::TenantNeedsGateway,
                        format!(
                            "This identity belongs to tenancy {tenant_id}, which signs every transfer itself (signing live): \
                             a tagged invoice payment needs that tenancy's own signature, and its gateway cannot pay invoices, \
                             so this invoice cannot be paid from the balance. Pay its address on L1. Nothing was signed."
                        ),
                    ));
                }
                let parent = match master["parentId"].as_str() {
                    Some(parent_id) => Some(self.tenancy_master(parent_id)?),
                    None => None,
                };
                member = Some((tenant_id, master, parent));
            }
        }

        // The invoice's tenancy: the creator's shard, and whether the ledger can price the payment now.
        let mut invoice_tenant: Option<String> = None;
        let mut entry_label: Option<String> = None;
        if fields.kind == PayInvoiceKind::Tenancy {
            let tenancy = fields.tenant_id.clone().unwrap_or_default();
            let (shard_id, shard_state) = self.invoice_shard(&tenancy, &fields.creator)?;
            if let Some(why) = invoice_unpriceable(&shard_state, &tenancy, at) {
                return Err(VarnirError::with_code(
                    ErrorCode::NodeUnreachable,
                    format!(
                        "The invoice's tenancy cannot price this payment now ({why}): the ledger would refuse it, and a ledger \
                         payment cannot wait. Retry after the tenancy's next sync, or pay the invoice's address on L1. Nothing was signed."
                    ),
                ));
            }
            invoice_tenant = Some(shard_id);
            // A tenancy's family root enters it: a sub-tenancy's copy names its parent.
            entry_label = Some(
                shard_state["copy"]["parentId"]
                    .as_str()
                    .filter(|id| is_hex64(id))
                    .unwrap_or(&tenancy)
                    .to_string(),
            );
        }

        // Q4: a payment that names a tenancy is never raised for approval.
        if member.is_some() || fields.kind == PayInvoiceKind::Tenancy {
            let key = self.pay_invoice_signing_key()?;
            let give = crate::transactions::Leg { network: fields.network.clone(), token: fields.token.clone(), amount: fields.amount.clone() };
            let mut o = PayInvoiceApprovalOptions {
                tagged: member.is_some(),
                tenancy_invoice: fields.kind == PayInvoiceKind::Tenancy,
                tag_free_on: false,
            };
            let mut approval = pay_invoice_approval_problem_with(&payer_doc, key.as_ref(), &give, o);
            // M-B: a member's tagged payment the switch-off rule refuses is checked again once the switch reads on
            // (fresh, just before signing; any failure reads off and keeps the refusal). The owner key's direct
            // payment is never refused here, so it never reads the switch.
            if approval.is_some() && member.is_some() && key.is_some() && self.read_tag_free_fees_on(true) {
                o.tag_free_on = true;
                approval = pay_invoice_approval_problem_with(&payer_doc, key.as_ref(), &give, o);
            }
            if let Some(approval) = approval {
                return Err(VarnirError::with_code(approval.code, approval.message));
            }
        }

        let (tx, payer_fee, payer_shard) = match &member {
            Some((tenant_id, master, parent)) => {
                let built = build_member_pay_invoice(&MemberPayInvoice {
                    contract: &contract,
                    namespace: &self.namespace,
                    payer: &self.identity,
                    invoice: invoice_id,
                    wallet: &fields.wallet,
                    creator: &fields.creator,
                    network: &fields.network,
                    token: &fields.token,
                    amount: &fields.amount,
                    invoice_tenant: invoice_tenant.as_deref(),
                    tenant_id,
                    master,
                    parent: parent.as_ref(),
                    payer_state: &payer_doc,
                    expire,
                    now,
                })?;
                // Routed by the payer's tenancy family: the tag writes its shard (the invoice's shard may be another family's).
                entry_label = Some(built.entry_label.clone());
                if let Some(problem) = pay_invoice_funds_problem_with_fee(invoice_id, &fields, &wallet_doc, &payer_doc, &built.quote.fee) {
                    return Err(VarnirError::with_code(problem.code, problem.message));
                }
                (built.tx, built.quote.fee, Some(built.shard_id))
            }
            None => (
                pay_invoice_tx_for_tenancy(
                    &contract,
                    &self.identity,
                    invoice_id,
                    &fields.wallet,
                    &fields.creator,
                    &fields.network,
                    &fields.token,
                    &fields.amount,
                    &self.namespace,
                    expire,
                    invoice_tenant.as_deref(),
                ),
                "0".to_string(),
                None,
            ),
        };
        let service_fee = match (&fields.kind, &fields.fees) {
            (PayInvoiceKind::Tenancy, Some(fees)) => invoice_service_fee(fees, &fields.amount),
            _ => "0".to_string(),
        };
        let sent = match &entry_label {
            // A payment that names a tenancy enters at its family's node, as the gateway's writes do.
            Some(label) => {
                let message = canonical_string(&tx)?;
                let signature = sign_payload(&message, &self.private_key)?;
                let envelope = transactions::envelope(tx, &self.identity, &signature);
                self.submit_to_entry_node(&envelope, &crate::tenant::tenant_entry_label(label))
            }
            None => self.submit(tx, &self.identity),
        };
        match sent {
            Ok(receipt) => {
                if receipt.umid.is_empty() {
                    return Err(VarnirError::with_code(
                        ErrorCode::OutcomeUnknown,
                        "The ledger accepted the payment but returned no transaction id to track it by.",
                    ));
                }
                Ok(PaidInvoice {
                    invoice_id: invoice_id.to_string(),
                    umid: receipt.umid,
                    raw: receipt.raw,
                    service_fee,
                    payer_fee,
                    shard_ids: PaidInvoiceShards { invoice: invoice_tenant, payer: payer_shard },
                })
            }
            Err(error) if error.after_transport_failure => {
                let (fresh, _) = self.read_one_stream(invoice_id);
                let fresh = fresh.unwrap_or(serde_json::Value::Null);
                if fresh["state"].as_str() == Some("paid") && fresh["paidBy"].as_str() == Some(self.identity.as_str()) {
                    return Err(VarnirError::with_code(ErrorCode::AlreadySettled, "this invoice was paid by this identity."));
                }
                Err(VarnirError::with_code(
                    ErrorCode::OutcomeUnknown,
                    format!(
                        "A payment may have committed: a node did not answer and the next refused it. \
                         Read the invoice before paying again. The ledger said: {}",
                        error.message
                    ),
                ))
            }
            Err(error) => Err(error),
        }
    }

    /// The `$o.invoiceTenant` a confirm of a `payinvoice` proposal must name
    /// (Varnir.CryptoTransfer re-runs every invoice check at the confirm): the invoice
    /// creator's shard of its tenancy, worked out now from the agreed read, as
    /// [`Client::pay_invoice`] works it out; `None` for a hub invoice, and for a
    /// malformed tenancy one. The proposal does not record it: a reshard since the raise
    /// moves it. Nothing is signed; a read that fails is the retryable `NODE_UNREACHABLE`.
    pub(crate) fn confirm_invoice_tenant(&self, invoice_id: &str) -> Result<Option<String>, VarnirError> {
        if !is_hex64(invoice_id) {
            return Err(VarnirError::validation("confirmTransfer: the proposal records no valid invoice id."));
        }
        let need = self.invoice_quorum();
        if self.ledger_nodes.len() < need {
            return Err(VarnirError::validation(format!(
                "confirmTransfer: outside the testnet, give at least {need} ClientOptions::ledger_nodes (invoice \
                 reads need {need} agreeing nodes; ClientOptions::allow_single_node_invoice_reads is only \
                 for a private dev or test ledger). Got {}.",
                self.ledger_nodes.len()
            )));
        }
        let read = self.read_one(invoice_id);
        let Some(doc) = read.doc else {
            if !read.failed {
                return Err(VarnirError::with_code(
                    ErrorCode::NotFound,
                    format!("invoice {invoice_id} is not on the ledger ({}). Nothing was signed.", read.why),
                ));
            }
            let why = if read.why.is_empty() { "no answer" } else { read.why.as_str() };
            return Err(VarnirError::unreachable(format!(
                "invoice {invoice_id} could not be read from the ledger nodes ({why}). Nothing was signed. Try again."
            )));
        };
        if crate::invoices::invoice_tenancy_of(&doc) != crate::invoices::PayInvoiceKind::Tenancy {
            return Ok(None);
        }
        let Some(creator) = doc["creator"].as_str().filter(|c| is_hex64(c)) else {
            return Err(VarnirError::validation("the invoice names no creator. Nothing was signed."));
        };
        let tenant_id = doc["tenantId"].as_str().unwrap_or_default();
        Ok(Some(self.invoice_shard(tenant_id, creator)?.0))
    }

    /// A tenancy master read with the agreed invoice read; nothing is signed when it fails.
    fn tenancy_master(&self, tenant_id: &str) -> Result<serde_json::Value, VarnirError> {
        let read = self.read_one(tenant_id);
        let Some(master) = read.doc else {
            let why = if read.why.is_empty() { "no answer" } else { read.why.as_str() };
            return Err(if read.failed {
                VarnirError::unreachable(format!("The tenancy {tenant_id} could not be read from the ledger nodes ({why}). Nothing was signed. Try again."))
            } else {
                VarnirError::with_code(ErrorCode::TenantReadFailed, format!("The tenancy {tenant_id} is not on the ledger nodes ({why}). Nothing was signed."))
            });
        };
        if master["kind"].as_str() != Some("varnir.tenant") || master["tenantId"].as_str() != Some(tenant_id) {
            return Err(VarnirError::with_code(ErrorCode::TenantReadFailed, format!("{tenant_id} is not a tenancy stream. Nothing was signed.")));
        }
        Ok(master)
    }

    /// The invoice creator's shard of `tenant_id` ([`invoice_creator_shard`] over agreed
    /// reads). A stream no agreeing nodes could read, or shard copies that do not settle
    /// on one shard (a reshard in flight), is the retryable `NODE_UNREACHABLE`.
    fn invoice_shard(&self, tenant_id: &str, creator: &str) -> Result<(String, serde_json::Value), VarnirError> {
        let mut unreadable: Option<String> = None;
        let mut read = |id: &str| {
            let read = self.read_one(id);
            if read.doc.is_none() && read.failed {
                unreadable = Some(if read.why.is_empty() { "no answer".to_string() } else { read.why.clone() });
            }
            read.doc
        };
        invoice_creator_shard(tenant_id, creator, &mut read).map_err(|reason| {
            let why = match &unreadable {
                Some(why) => format!("a stream could not be read from the ledger nodes: {why}"),
                None => reason,
            };
            VarnirError::unreachable(format!(
                "The invoice's tenancy shard for its creator could not be worked out ({why}), so the payment cannot name it. \
                 Nothing was signed. Retry later, or pay the invoice's address on L1."
            ))
        })
    }

    /// This client's key on the identity: its stake, hash and listed policy, or `None`
    /// when it is not among the identity's keys. Read through the gateway's key listing
    /// (node reads return no `:stream` authorities).
    fn pay_invoice_signing_key(&self) -> Result<Option<PayInvoiceKey>, VarnirError> {
        let own = self.own_ledger_key().map_err(|_| {
            VarnirError::unreachable(
                "This key's authority on the identity could not be read, so whether the payment needs approval is unknown. \
                 Nothing was signed. Try again.",
            )
        })?;
        Ok(match own {
            Some(key) => Some(PayInvoiceKey { stake: key.stake, hash: self.own_key_hash()?, policy: key.policy }),
            None => None,
        })
    }

    // -- helpers for the ledger invoice -----------------------------------

    /// The `Varnir.Invoices` id, or `VALIDATION` naming what is missing.
    fn invoices_contract_id(&self, action: &str) -> Result<String, VarnirError> {
        // First, before anything else: without nodes every read fails, and a retry would never succeed.
        if self.ledger_nodes.is_empty() {
            return Err(VarnirError::validation(format!(
                "{action} reads and writes the ledger nodes directly, and this client carries none - set \
                 ClientOptions::ledger_nodes"
            )));
        }
        match self.invoices_contract.as_deref().filter(|id| !id.is_empty()) {
            Some(id) => {
                let need = self.invoice_quorum();
                if self.ledger_nodes.len() < need {
                    return Err(VarnirError::validation(format!(
                        "{action}: outside the testnet, give at least {need} ClientOptions::ledger_nodes (invoice \
                         reads need {need} agreeing nodes; ClientOptions::allow_single_node_invoice_reads is only \
                         for a private dev or test ledger). Got {}.",
                        self.ledger_nodes.len()
                    )));
                }
                Ok(id.to_string())
            }
            None => Err(VarnirError::validation(format!(
                "{action}: invoices are not on the ledger on this network (ClientOptions::invoices_contract is not \
                 set: the testnet has one, production none today). Set it when the scanner has Varnir.Invoices \
                 switched on, or use create_scanner_invoice() where it has not."
            ))),
        }
    }

    /// One stream's document from the ledger nodes (`node_read_quorum` agreeing), never through the
    /// gateway fallback: these reads decide where a payer pays. `doc` is `None` when the stream is
    /// absent or could not be read; `failed` tells them apart (no quorum answered, as opposed to
    /// a quorum agreeing it is absent). The quorum is [`Client::invoice_quorum`]: the client's own
    /// `node_read_quorum` on the testnet's invoices contract (or with
    /// `allow_single_node_invoice_reads`), else at least 2 whatever it says.
    fn read_one(&self, id: &str) -> crate::tenant::StreamRead {
        match self.read_agreed_streams_with(&[id.to_string()], self.invoice_quorum(), false) {
            Ok(mut reads) => reads.pop().unwrap_or(crate::tenant::StreamRead {
                doc: None,
                why: "no answer".to_string(),
                failed: true,
            }),
            Err(error) => crate::tenant::StreamRead { doc: None, why: error.message, failed: true },
        }
    }

    /// The number of agreeing nodes an invoice read needs: `node_read_quorum` when this client's
    /// invoices contract is the testnet's or `allow_single_node_invoice_reads` is set, else at
    /// least 2. An explicit signal, never a guess from host names.
    pub(crate) fn invoice_quorum(&self) -> usize {
        if self.invoices_contract.as_deref() == Some(TESTNET_INVOICES_CONTRACT) || self.allow_single_node_invoice_reads {
            return self.node_read_quorum;
        }
        self.node_read_quorum.max(2)
    }

    fn read_one_stream(&self, id: &str) -> (Option<serde_json::Value>, String) {
        let read = self.read_one(id);
        (read.doc, read.why)
    }

    /// The error for a stream that is not a document: `NOT_FOUND` only when a quorum agreed it
    /// is absent. A read that failed is never "not found": with a retry token it is
    /// `OUTCOME_UNKNOWN` (NOT_FOUND there means only "no open invoice under this token"),
    /// without one a retryable `NODE_UNREACHABLE`. Nothing was signed either way.
    fn unreadable_error(&self, what: &str, read: &crate::tenant::StreamRead, token: bool) -> VarnirError {
        let why = if read.why.is_empty() { "not found" } else { &read.why };
        if !read.failed {
            return VarnirError::with_code(ErrorCode::NotFound, format!("{what} could not be read: {why}."));
        }
        let message = format!("{what} could not be read ({why}). Nothing was signed; try again.");
        if token {
            VarnirError::with_code(ErrorCode::OutcomeUnknown, message)
        } else {
            VarnirError::unreachable(message)
        }
    }

    /// `(token key, decimals, symbol)` for `currency`: `native`, an address or a
    /// symbol. The symbol is the registry's (the chain's native one for `#native`).
    fn invoice_asset(&self, cfg: &Chain, currency: &str) -> Result<(String, u32, String), VarnirError> {
        let text = currency.trim();
        let text = if text.is_empty() { "native" } else { text };
        if text.eq_ignore_ascii_case("native") || text.eq_ignore_ascii_case("#native") {
            return Ok(("#native".to_string(), cfg.native_decimals, cfg.native_symbol.to_string()));
        }
        // The address and decimals are SIGNED into the invoice: they come from the registry stream
        // as the agreeing ledger nodes read it, never from the gateway (a lying or stale gateway
        // could make the SDK sign another token's address or the wrong scale).
        let is_address = is_token_address(text);
        let mut wanted = crate::client::normalise_token_address(text);
        if is_address && text.starts_with('T') {
            // The registry keys a Tron token by its hex address without the 41 prefix, not base58.
            // Decoded only on a Tron chain: elsewhere a T... string would alias an EVM token's bytes.
            if crate::networks::network_family(cfg.ledger_code).as_deref() != Some("tron") {
                return Err(VarnirError::validation(format!(
                    "a Tron address is not a token on {}.",
                    cfg.alias
                )));
            }
            // The length check is defensive: 34 base58 characters always decode to 21 bytes.
            match crate::bitcoin::base58check_decode(text) {
                Ok(payload) if payload.len() == 21 && payload[0] == 0x41 => {
                    wanted = payload[1..].iter().map(|b| format!("{b:02x}")).collect();
                }
                _ => return Err(VarnirError::validation(format!("{currency} is not a valid Tron address."))),
            }
        }
        let registry = self.read_invoice_registry()?;
        let on_network = |token: &crate::client::Token| token.network.eq_ignore_ascii_case(cfg.ledger_code);
        let usable = |token: crate::client::Token, known: bool| -> Result<(String, u32, String), VarnirError> {
            if !token.enabled {
                return Err(VarnirError::validation(format!(
                    "{currency} is disabled in the token registry for {}: invoices are not raised in it.",
                    cfg.alias
                )));
            }
            if !known || token.decimals > 36 {
                return Err(VarnirError::validation(format!(
                    "{currency} has no usable decimals in the token registry for {}, so an amount \
                     cannot be scaled safely. See list_tokens().",
                    cfg.alias
                )));
            }
            Ok((token.address, token.decimals, token.symbol))
        };
        if is_address {
            let found = registry.into_iter().find(|(token, _)| {
                on_network(token) && crate::client::normalise_token_address(&token.address) == wanted
            });
            return match found {
                Some((token, known)) => usable(token, known),
                None => Err(VarnirError::validation(format!(
                    "{currency} is not in the token registry for {}, so its decimals are unknown and an \
                     amount cannot be scaled safely. See list_tokens().",
                    cfg.alias
                ))),
            };
        }
        let mut matches: Vec<_> = registry
            .into_iter()
            .filter(|(token, _)| on_network(token) && token.symbol.to_lowercase() == text.to_lowercase())
            .collect();
        // A disabled token does not make a symbol ambiguous; it is only named when it is the one match.
        if matches.iter().any(|(token, _)| token.enabled) {
            matches.retain(|(token, _)| token.enabled);
        }
        match matches.len() {
            1 => {
                let (token, known) = matches.remove(0);
                usable(token, known)
            }
            0 => Err(VarnirError::validation(format!(
                "{currency:?} is not a token on {}: give its address (list_tokens() shows them).",
                cfg.alias
            ))),
            _ => Err(VarnirError::validation(format!(
                "{currency:?} is ambiguous on {}: give its address (list_tokens() shows them).",
                cfg.alias
            ))),
        }
    }

    /// The token registry as the agreeing ledger nodes read it (the invoice quorum, never the
    /// gateway). A read that failed is a retryable `NODE_UNREACHABLE` (nothing was signed); a
    /// registry the nodes agree is absent is `VALIDATION`.
    fn read_invoice_registry(&self) -> Result<Vec<(crate::client::Token, bool)>, VarnirError> {
        let stream = self.require_token_registry("create_invoice")?;
        Self::assert_readable_stream_id(&stream)?;
        let read = self.read_one(&stream);
        match read.doc.filter(serde_json::Value::is_object) {
            Some(doc) => Ok(crate::client::parse_token_registry(&doc)),
            None if read.failed => Err(VarnirError::unreachable(format!(
                "the token registry could not be read from the ledger nodes ({}), so the token's address \
                 and decimals are unconfirmed. Nothing was signed; try again.",
                read.why
            ))),
            None => Err(VarnirError::validation(
                "the ledger nodes agree there is no token registry at the configured stream: check \
                 ClientOptions::token_registry_stream. Nothing was signed.",
            )),
        }
    }

    /// The tenancy this identity's invoice belongs to, when it is a member (an
    /// unexpired `tm` record, as `Varnir.Invoices` memberRecordOf reads it), with
    /// the terms a member-signed invoice carries; `None` for a hub invoice. Only a
    /// tenancy in membership signing whose CURRENT invoice fee rule has
    /// `memberSigned: true` takes one: any other is `VALIDATION`. Read
    /// with the agreed invoice read; nothing is signed when it fails. `expire_at`
    /// is the create's `$expire` (the membership lease is checked against it).
    fn member_tenancy(&self, cfg: &Chain, token_key: &str, expire_at: i64) -> Result<Option<InvoiceTenantTag>, VarnirError> {
        let identity = self.identity.as_str();
        let own = self.read_one(identity);
        let Some(own_doc) = own.doc.clone().filter(serde_json::Value::is_object) else {
            if !own.failed {
                // The ledger refuses a create by an identity it does not hold anyway.
                return Ok(None);
            }
            return Err(VarnirError::unreachable(format!(
                "This identity's own stream could not be read from the ledger nodes ({}), so whether it belongs \
                 to a tenancy is unknown. Nothing was signed. Try again.",
                if own.why.is_empty() { "no answer" } else { &own.why }
            )));
        };
        let tm = &own_doc["tm"];
        let now = now_ms();
        // No membership lease (2026-11-30): any tm record is a membership; expires is not read.
        if !tm.is_object() {
            return Ok(None);
        }
        let Some(tenant_id) = crate::helpers::membership_master_of(tm) else {
            return Err(VarnirError::validation(
                "This identity belongs to a tenancy (an older membership record that does not name it), so the \
                 tenancy whose fees its invoice carries can't be found: no invoice can be created for it. Nothing \
                 was signed.",
            ));
        };
        let read = self.read_one(&tenant_id);
        let Some(master) = read.doc.clone().filter(serde_json::Value::is_object) else {
            if !read.failed {
                return Err(VarnirError::with_code(
                    ErrorCode::TenantReadFailed,
                    format!(
                        "The tenancy {tenant_id} this identity belongs to is not on the ledger nodes ({}). Nothing \
                         was signed.",
                        read.why
                    ),
                ));
            }
            return Err(VarnirError::unreachable(format!(
                "The tenancy {tenant_id} could not be read from the ledger nodes ({}). Nothing was signed. Try again.",
                if read.why.is_empty() { "no answer" } else { &read.why }
            )));
        };
        if master["kind"].as_str() != Some("varnir.tenant") || master["tenantId"].as_str() != Some(tenant_id.as_str()) {
            return Err(VarnirError::with_code(
                ErrorCode::TenantReadFailed,
                format!("{tenant_id} is not a tenancy stream. Nothing was signed."),
            ));
        }
        if master["parentId"].is_string() {
            return Err(VarnirError::validation(
                "This identity belongs to a sub-tenancy, which has no invoice fees yet (v1): no invoice can be \
                 created for it. Nothing was signed.",
            ));
        }
        if truthy(master.get("suspended")) {
            return Err(VarnirError::with_code(
                ErrorCode::ContractRejected,
                "This identity belongs to a suspended tenancy: its invoices are refused. Nothing was signed.",
            ));
        }
        if !crate::tenant::signing_is_membership(&master).map_err(|e| VarnirError::validation(e.message))? {
            return Err(VarnirError::validation(format!(
                "This identity belongs to tenancy {tenant_id}, which signs every transaction itself (signing \
                 mode 'live', not membership), so this tenancy does not allow member-signed invoices. Nothing \
                 was signed."
            )));
        }
        let fee_config = &master["feeConfig"];
        if fee_config["invoiceFee"]["memberSigned"] != serde_json::Value::Bool(true) {
            return Err(VarnirError::validation(format!(
                "This identity belongs to tenancy {tenant_id}, and this tenancy does not allow member-signed \
                 invoices: ask the tenancy to allow them. Nothing was signed."
            )));
        }
        // The ledger checks the lease at its own clock, at most at $expire.
        if let Some(problem) = crate::tenant::membership_problem(&master, identity, &own_doc, now.max(expire_at)) {
            return Err(problem);
        }
        let nothing_signed = |why: String| VarnirError::validation(format!("{why}. Nothing was signed."));
        let version = fee_config["version"].as_i64();
        let fees = match version {
            Some(version) => invoice_terms_for(&master, version, cfg.ledger_code, Some(token_key)).map_err(nothing_signed)?,
            None => return Err(nothing_signed("this tenancy has set no invoice fee: its members cannot create invoices until it does".to_string())),
        };
        let index = crate::tenant::shard_index_for(identity, fee_config).map_err(|e| nothing_signed(e.message))?;
        Ok(Some(InvoiceTenantTag {
            shard_id: crate::tenant::shard_stream_id(&tenant_id, index),
            id: tenant_id,
            version: version.unwrap_or_default(),
            fees,
        }))
    }

    /// A wallet named by id, read from the ledger: it must be this identity's.
    fn invoice_wallet_from_ledger(&self, wallet_id: &str, token: bool) -> Result<Slot, VarnirError> {
        if !is_hex64(wallet_id) {
            return Err(VarnirError::validation("wallet_id is the wallet's 64-hex stream id."));
        }
        let read = self.read_one(wallet_id);
        let Some(doc) = read.doc.clone().filter(serde_json::Value::is_object) else {
            return Err(self.unreadable_error(&format!("wallet {wallet_id}"), &read, token));
        };
        if doc["owner"].as_str() != Some(self.identity.as_str()) {
            return Err(VarnirError::with_code(
                ErrorCode::NotOwner,
                "an invoice is paid to a wallet its creator owns.",
            ));
        }
        let (Some(network), Some(address)) = (doc["network"].as_str(), doc["address"].as_str()) else {
            return Err(VarnirError::validation(format!("{wallet_id} is not a wallet.")));
        };
        let config = chain_config(network);
        let wallet = Wallet {
            id: wallet_id.to_string(),
            address: address.to_string(),
            chain: config.map_or_else(|| network.to_string(), |c| c.alias.to_string()),
            symbol: config.map(|c| c.native_symbol.to_string()).unwrap_or_default(),
            key_method: doc["keyMethod"].as_str().filter(|k| !k.is_empty()).unwrap_or("standard").to_string(),
        };
        Ok(Slot { wallet, state: Some(Some(doc)) })
    }

    /// Raises a SCANNER-ONLY invoice (`POST /api/invoices`), the pre-ledger path.
    ///
    /// **A fallback, not the default.** [`Client::create_invoice`] creates the
    /// invoice on the ledger; this one makes a row in the scanner's database
    /// and nothing on the ledger, so the scanner (not the ledger) decides what
    /// pays it. Use it only on a deployment whose scanner has not switched
    /// invoices onto the ledger (no `invoices_contract`, as on the production
    /// network today). A scanner that HAS switched (testnet, from 2026-11-26)
    /// refuses it with `INVOICE_ON_LEDGER`.
    ///
    /// `owner` is sent and is REQUIRED, not merely harmless: with the old
    /// API-key table retired there is no lookup-by-public-key left, so a
    /// request naming no owner has nothing to check the signature against.
    /// A signature from this identity's own key hashes to the identity
    /// directly; one from a separate off-ledger key is checked against the
    /// identity's authorities on the ledger.
    pub fn create_scanner_invoice(&self, invoice: &NewScannerInvoice) -> Result<ScannerInvoice, VarnirError> {
        if !invoice.wallet_ids.is_empty() && invoice.new_wallets.is_some() {
            return Err(VarnirError::validation("Give either wallets or newWallets, not both."));
        }
        let currency = invoice.currency.as_deref().unwrap_or("native");
        let created = match &invoice.new_wallets {
            Some(spec) => Some(self.create_invoice_wallets(spec, currency)?),
            None => None,
        };
        let wallet_ids: Vec<String> = match &created {
            Some(wallets) => wallets.iter().map(|wallet| wallet.id.clone()).collect(),
            None => invoice.wallet_ids.clone(),
        };
        if wallet_ids.is_empty() {
            return Err(VarnirError::validation("create_invoice: at least one wallet is required"));
        }

        let mut body = Object::new()
            .set("owner", self.identity.as_str())
            .set(
                "walletIds",
                Value::Array(wallet_ids.iter().map(|id| Value::String(id.clone())).collect()),
            )
            .set("name", invoice.name.as_str())
            .set("amount", invoice.amount.as_str())
            .set("currency", currency);
        // Appended only when supplied. An absent field is ABSENT, never sent
        // empty - and these three are appended in this order because that is
        // the order the reference builds them in, which is the order the
        // signature covers.
        for (key, value) in [
            ("description", &invoice.description),
            ("reference", &invoice.reference),
            ("callbackUrl", &invoice.callback_url),
        ] {
            if let Some(value) = value {
                body = body.set(key, value.as_str());
            }
        }
        // Last, and only for new wallets: marks them as this invoice's own
        // (the scanner records them as invoice wallets, and refuses one any
        // other invoice uses). Absent otherwise, so that body is unchanged.
        if created.is_some() {
            body = body.set("newWallets", true);
        }

        // The wallets are this identity's from here on: every failure names the first.
        let name_wallet = |mut error: VarnirError| {
            if let Some(wallet) = created.as_ref().and_then(|wallets| wallets.first()) {
                error.set_wallet_id(wallet.id.clone());
            }
            error
        };
        let body_text = canonical_string(&body).map_err(name_wallet)?;
        let mut attempt = 0;
        let doc = loop {
            // Signed per attempt: the signature covers a timestamp.
            match self.api_signed(
                Verb::Post,
                "/api/invoices",
                TAG_CREATE_INVOICE,
                Some(body_text.clone()),
                "create_scanner_invoice",
            ) {
                Ok(doc) => break doc,
                // `create_wallet` does not wait for Varnir's wallet index,
                // which is what the invoice route checks ownership against.
                // For wallets this call just created, that refusal is index
                // lag rather than a real ownership problem: wait, then send
                // the same body again.
                Err(error)
                    if created.is_some()
                        && attempt < NEW_WALLET_INVOICE_RETRIES
                        && is_wallet_index_lag(&error.message) =>
                {
                    attempt += 1;
                    std::thread::sleep(self.new_wallet_invoice_retry_delay);
                }
                // It may have been created; the same call again creates a second one.
                Err(error) => return Err(name_wallet(error).repeat_safe(false)),
            }
        };

        let (Some(id), Some(path)) = (doc["id"].as_str(), doc["url"].as_str()) else {
            return Err(name_wallet(VarnirError::validation(
                "create_scanner_invoice: the API accepted the request but returned no invoice to use",
            )));
        };
        Ok(ScannerInvoice {
            id: id.to_string(),
            path: path.to_string(),
            url: format!("{}{path}", self.api_base_url.clone().unwrap_or_default().trim_end_matches('/')),
            wallets: created,
        })
    }

    /// The fresh wallets for `create_scanner_invoice` with `new_wallets`: one per
    /// distinct chain, all claimed and assigned in one AssignOwner
    /// transaction signed by this identity (`claim_and_assign`). No
    /// wait-for-index, as with `create_wallet`. The shape is checked
    /// before anything is claimed, so an obviously invalid request uses up no
    /// wallets; a refusal only the invoice route can make (a plan cap, a
    /// currency the chain does not offer) still comes after the wallets
    /// exist.
    fn create_invoice_wallets(&self, spec: &NewInvoiceWallets, currency: &str) -> Result<Vec<Wallet>, VarnirError> {
        let mut seen = HashSet::new();
        let mut chains = Vec::new();
        for chain in &spec.chains {
            let config = chain_config(chain)
                .ok_or_else(|| VarnirError::validation(format!("unknown chain {chain:?}")))?;
            if seen.insert(config.ledger_code) {
                chains.push(chain.as_str());
            }
        }
        if chains.is_empty() {
            return Err(VarnirError::validation("newWallets needs at least one chain."));
        }
        if currency == "native" && chains.len() > 1 {
            return Err(VarnirError::validation(
                "A native-coin invoice belongs to one network - give one chain, or use currency 'USDT'.",
            ));
        }
        let key_method = spec.key_method.as_deref().unwrap_or("standard");
        let specs: Vec<(&str, &str)> = chains.into_iter().map(|chain| (chain, key_method)).collect();
        self.claim_and_assign(&specs)
    }

    /// Every invoice this identity has raised, newest first, each with its
    /// own paid state - what a selling agent polls, since `create_invoice`
    /// only ever returns the freshly created, always-unpaid one.
    ///
    /// Signed: identity ids are public, so the route authenticates the read.
    /// The key must be the identity's own or an attached key granted
    /// `invoices:create`; a refusal comes back classified from the server's
    /// own message (e.g. `SCOPE_DENIED`).
    pub fn list_invoices(&self) -> Result<Vec<InvoiceRecord>, VarnirError> {
        let rows = self.api_signed(
            Verb::Get,
            &format!(
                "/api/users/{}/invoices",
                crate::client::encode_component(&self.identity)
            ),
            TAG_LIST_INVOICES,
            None,
            "list_invoices",
        )?;
        let Some(rows) = rows.as_array() else {
            let message = rows["error"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| format!("{TAG_LIST_INVOICES} did not answer with a list"));
            return Err(VarnirError::from_rejection(message));
        };
        Ok(rows
            .iter()
            .filter_map(to_invoice_record)
            .collect())
    }

    /// One invoice by id, or `None`.
    ///
    /// THERE IS NO SINGLE-INVOICE ROUTE: the hosted payment page reads
    /// straight off the database rather than through the API. So this is the
    /// list, filtered here - the same one request a caller doing it
    /// themselves would make.
    pub fn get_invoice(&self, id: &str) -> Result<Option<InvoiceRecord>, VarnirError> {
        Ok(self.list_invoices()?.into_iter().find(|invoice| invoice.id == id))
    }

    /// This identity's default deposit-notification callback.
    ///
    /// Signed: the response carries the signing secret, so the route
    /// authenticates every method on it.
    pub fn get_webhook_settings(&self) -> Result<WebhookSettings, VarnirError> {
        let doc = self.api_signed(
            Verb::Get,
            &self.webhook_path(),
            TAG_GET_WEBHOOK,
            None,
            "get_webhook_settings",
        )?;
        Ok(read_webhook(&doc))
    }

    /// Sets, or replaces, the global default callback URL.
    pub fn set_webhook_url(&self, callback_url: &str) -> Result<WebhookSettings, VarnirError> {
        let body = canonical_string(&Object::new().set("callbackUrl", callback_url))?;
        let doc = self.api_signed(
            Verb::Put,
            &self.webhook_path(),
            TAG_PUT_WEBHOOK,
            Some(body),
            "set_webhook_url",
        )?;
        Ok(read_webhook(&doc))
    }

    /// Removes the global default callback. Per-invoice callbacks already set
    /// are unaffected - each is its own row rather than derived from this.
    pub fn delete_webhook_url(&self) -> Result<(), VarnirError> {
        self.api_signed(
            Verb::Delete,
            &self.webhook_path(),
            TAG_DELETE_WEBHOOK,
            None,
            "delete_webhook_url",
        )?;
        Ok(())
    }

    fn webhook_path(&self) -> String {
        format!("/api/users/{}/webhook", crate::client::encode_component(&self.identity))
    }

    /// Builds a request to Varnir's API signed with this client's key: the
    /// `X-Varnir-Api-Key` / `-Timestamp` / `-Signature` header set over
    /// `"{route_tag}\n{timestamp}\n{body}"`, and the body (when there is one)
    /// as `application/json`. The body string is signed and sent as-is.
    ///
    /// Signed per call: the timestamp is part of the signed message, and the
    /// API refuses one more than 5 minutes off its clock - so a retry builds
    /// a fresh request rather than resending an old one.
    ///
    /// The key is the one attached with [`Client::use_api_key`], when there
    /// is one, else this client's own: these are the routes a scoped key may
    /// call.
    pub(crate) fn api_signed_request(
        &self,
        verb: Verb,
        path: &str,
        route_tag: &str,
        body: Option<String>,
    ) -> Result<Request, VarnirError> {
        let (public_key, private_key) = match &self.api_key {
            Some(key) => (key.public_key.as_str(), key.private_key.as_str()),
            None => (self.public_key.as_str(), self.private_key.as_str()),
        };
        Self::signed_api_request(verb, path, route_tag, body, public_key, private_key)
    }

    /// The same, always with this client's OWN key, never an attached one:
    /// for the routes only the identity's own key may call (the payout-speed
    /// record, wallet checks).
    pub(crate) fn own_key_signed_request(
        &self,
        verb: Verb,
        path: &str,
        route_tag: &str,
        body: Option<String>,
    ) -> Result<Request, VarnirError> {
        Self::signed_api_request(
            verb,
            path,
            route_tag,
            body,
            &self.public_key,
            &self.private_key,
        )
    }

    fn signed_api_request(
        verb: Verb,
        path: &str,
        route_tag: &str,
        body: Option<String>,
        public_key: &str,
        private_key: &str,
    ) -> Result<Request, VarnirError> {
        let body_text = body.as_deref().unwrap_or_default();
        let timestamp = crate::client::now_ms().to_string();
        let signature = sign_payload(
            &format!("{route_tag}\n{timestamp}\n{body_text}"),
            private_key,
        )?;

        let mut request = Request::new(verb, Base::Api, path)
            .with_header("X-Varnir-Api-Key", public_key)
            .with_header("X-Varnir-Timestamp", timestamp)
            .with_header("X-Varnir-Signature", signature);
        if let Some(body) = body {
            request = request.with_body(body, "application/json");
        }
        Ok(request)
    }

    /// A signed call to Varnir's own API.
    ///
    /// The signature covers `"<route tag>\n<timestamp>\n<body>"`, with the
    /// body being the empty string when there is none. These routes are
    /// scope-gated, so a refusal is CLASSIFIED rather than raised as a
    /// generic failure: a key that lacks a permission has to surface as
    /// `SCOPE_DENIED`, which is a different problem from a bad signature.
    fn api_signed(
        &self,
        verb: Verb,
        path: &str,
        route_tag: &str,
        body: Option<String>,
        action: &str,
    ) -> Result<serde_json::Value, VarnirError> {
        self.require_api_base_url(action)?;
        let request = self.api_signed_request(verb, path, route_tag, body)?;

        let response = self.transport.send(&request)?;
        let parsed: serde_json::Value = serde_json::from_str(&response.body).unwrap_or(serde_json::Value::Null);
        if !response.is_success() {
            let message = parsed["error"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| format!("{route_tag} failed (HTTP {})", response.status));
            return Err(VarnirError::from_rejection(message));
        }
        if parsed.is_null() && verb != Verb::Delete {
            return Err(VarnirError::with_code(
                ErrorCode::Validation,
                format!("{route_tag} answered with something that is not JSON"),
            ));
        }
        Ok(parsed)
    }
}

fn read_webhook(doc: &serde_json::Value) -> WebhookSettings {
    WebhookSettings {
        callback_url: as_opt_string(&doc["callback_url"]),
        secret: as_opt_string(&doc["secret"]),
    }
}

fn to_invoice_record(row: &serde_json::Value) -> Option<InvoiceRecord> {
    let id = row["id"].as_str()?.to_string();
    // The list route carries either a comma-joined `wallet_ids` or a single
    // `wallet_id`, depending on how old the row is.
    let wallet_ids = match row["wallet_ids"].as_str() {
        Some(joined) => joined.split(',').filter(|s| !s.is_empty()).map(str::to_string).collect(),
        None => row["wallet_id"].as_str().map(|id| vec![id.to_string()]).unwrap_or_default(),
    };
    Some(InvoiceRecord {
        id,
        owner: row["owner"].as_str().unwrap_or_default().to_string(),
        wallet_ids,
        address: as_opt_string(&row["address"]),
        name: as_opt_string(&row["name"]),
        description: as_opt_string(&row["description"]),
        reference: as_opt_string(&row["reference"]),
        amount: as_opt_string(&row["amount"]),
        currency: as_opt_string(&row["currency"]),
        callback_url: as_opt_string(&row["callback_url"]),
        created_at: as_opt_string(&row["created_at"]),
        paid: row["paid"] == serde_json::Value::Bool(true) || row["paid"].as_i64() == Some(1),
    })
}

// -- free helpers for the ledger invoice ------------------------------------

/// The invoice's own expiry (ms): `expires_at`, or `base` plus `expires_in`
/// seconds, or `base` plus the default 30 days less an hour. After now, at
/// most 90 days.
fn invoice_expiry(
    now: i64,
    base: i64,
    expires_at: Option<i64>,
    expires_in: Option<i64>,
    lookup_only: bool,
) -> Result<i64, VarnirError> {
    if expires_at.is_some() && expires_in.is_some() {
        return Err(VarnirError::validation("Give either expires_at or expires_in, not both."));
    }
    let expires = match (expires_at, expires_in) {
        (Some(at), _) => at,
        (None, Some(seconds)) => base.saturating_add(seconds.saturating_mul(1000)),
        (None, None) => base + INVOICE_DEFAULT_TTL_MS,
    };
    // A lookup-only call (a token in the past) signs nothing, so an expiry already gone is only the
    // time the first call's invoice would have had: it is looked for, not refused (a time before
    // the epoch is still no expiry at all).
    if expires <= now && !(lookup_only && expires > 0) {
        return Err(VarnirError::validation("The invoice's expiry must be a time (ms) after now."));
    }
    if expires > now + 90 * 24 * 60 * 60 * 1000 {
        return Err(VarnirError::validation(
            "An invoice may stay open at most 90 days on any ledger (30 by default).",
        ));
    }
    Ok(expires)
}

/// Why `Varnir.Invoices` would refuse this wallet state (the cheap checks, as
/// its `walletRefusal`: a field counts when it is PRESENT, null included), else
/// `None`. A state that was not read is not refused here: the ledger decides.
/// `tenant_id`: the creator's tenancy on a member-signed invoice, whose own
/// deposit fee rule does not stop the wallet (another tenancy's does).
fn invoice_wallet_problem(state: Option<&serde_json::Value>, tenant_id: Option<&str>) -> Option<&'static str> {
    let state = state.filter(|s| s.is_object())?;
    let present = |field: &str| state.get(field).is_some();
    if present("role") && state["role"].as_str() != Some("deposit") {
        return Some("it is not a deposit wallet");
    }
    if present("type") {
        return Some("it is not a wallet");
    }
    let network = state.get("network").and_then(|n| n.as_str()).unwrap_or_default().to_lowercase();
    if present("utxoBook") || matches!(network.as_str(), "btc" | "btc-testnet4" | "btc-signet" | "btc-regtest") {
        return Some("Bitcoin invoices are not paid on the ledger yet");
    }
    for (field, why) in [
        ("signed", "it is a signing record"),
        ("btc", "it is a signing record"),
        ("sender", "it is a signing record"),
        ("umidActual", "it is a signing record"),
        ("preSignedStream", "it is a signing record"),
        ("replacedBy", "it was replaced: use its replacement"),
        ("retired", "it is retired"),
        ("mpcFrozen", "it is frozen"),
        ("mpcPurged", "it is purged"),
    ] {
        if present(field) {
            return Some(why);
        }
    }
    if present("mpcProtocol")
        && !present("mpcCanary")
        && !(state["diffConfirmed"].is_object() && truthy(state["diffConfirmed"].get("sig")))
    {
        return Some("the Advanced wallet has no canary signature or signed proof yet");
    }
    if let Some(rule) = state.get("depositFeeRule").filter(|rule| !rule.is_null()) {
        if tenant_id.is_some_and(|id| rule["tenantId"].as_str() == Some(id)) {
            return None;
        }
        return Some("it carries a tenancy's deposit fee, so only that tenancy's gateway can invoice on it");
    }
    None
}

/// The refusal for an amount already open, when nothing may be adjusted.
fn amount_taken_error(amount_raw: &str, free: &str) -> VarnirError {
    let mut error = VarnirError::with_code(
        ErrorCode::ContractRejected,
        format!(
            "Invoices - INVOICE_AMOUNT_TAKEN {free}: an open invoice on this wallet already asks for \
             {amount_raw}, and nothing was adjusted. Use {free} (the next free amount), another wallet, or \
             on_amount_taken NextFree"
        ),
    );
    // Computed here, from the SDK's own read: the only place the field is set.
    error.set_next_free_amount(free.to_string());
    error
}

/// A stream's `state` field as text, for a message.
fn state_text(state: &serde_json::Value) -> String {
    match state.as_str() {
        Some(text) => text.to_string(),
        None => state.to_string(),
    }
}

/// A followed next-free amount must be strictly above the current amount, within 50 units of the
/// asked one, and at most 30 digits.
fn within_reach(free: &str, current: &str, asked: &str) -> Result<(), VarnirError> {
    let limit = (0..MAX_FOLLOWED_UNITS).fold(asked.to_string(), |a, _| decimal_plus_one(&a));
    if free.len() > 30 || compare_amounts(free, current).is_le() || compare_amounts(free, &limit).is_gt() {
        return Err(VarnirError::with_code(
            ErrorCode::ContractRejected,
            format!(
                "The next free amount is more than {MAX_FOLLOWED_UNITS} units above the amount asked for \
                 (or is not a usable amount): not followed. Nothing was adjusted."
            ),
        ));
    }
    Ok(())
}

/// A member-signed create must expire within the hour (the ledger refuses a longer one). Unreachable through
/// the public API (a token is capped at 30 minutes, the default is the ledger TTL), so it is a guard, pinned
/// by the unit test below.
fn member_signed_horizon(expire: i64, now: i64) -> Result<(), VarnirError> {
    if expire > now + 60 * 60_000 {
        return Err(VarnirError::validation(
            "A member-signed tenancy invoice must expire within the hour. Nothing was signed.",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod member_signed_horizon_tests {
    use super::*;
    use crate::ErrorCode;

    #[test]
    fn over_an_hour_is_validation_and_exactly_an_hour_is_allowed() {
        let now = 1_000_000_000_000;
        assert!(member_signed_horizon(now + 60 * 60_000, now).is_ok());
        let error = member_signed_horizon(now + 60 * 60_000 + 1, now).unwrap_err();
        assert_eq!(error.code, ErrorCode::Validation);
        assert!(error.message.contains("Nothing was signed"));
    }
}
