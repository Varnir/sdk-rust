<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme-header-dark.png">
  <img alt="Varnir" src="assets/readme-header-light.png">
</picture>

# `varnir-sdk` — the Varnir SDK for Rust

The Rust sibling of [`@varnir/chain-client`][ts], [`varnir` for Python][py],
[`Varnir.Sdk` for .NET][net], [the Kotlin/Java SDK][jvm], [the Go SDK][go],
[the PHP SDK][php], [the Dart SDK][dart] and [the Swift SDK][swift]. All nine implement [the SDK core contract][core], so an
amount, a network code, a transaction's bytes and an error code mean the same
thing in every language.

## Why it exists

A business that builds Varnir payments and settlement into its own product does
it through an SDK: send across chains (settling on the ledger when the
recipient is on Varnir, over the chain when not), raise invoices, and verify
webhook deliveries, with every transaction signed by a key that stays in the
caller's own process. That integration is how customers on the paid plans
(Hobbyist, Trader) use Varnir, and what it moves is metered in plan credits
([credits](https://docs.varnir.site/commercial/credits)). This
port exists so a Rust backend can do it natively, held to the same bytes as
the TypeScript reference by the shared golden vectors.

## ⚠️ Falcon-512 is not available here — and that is a narrower limit than it sounds

Activeledger's Rust SDK signs with **ML-DSA-65** and **secp256k1**, not with
Falcon-512. Falcon is Varnir's client-side **default**, not something the
ledger requires: the onboard transaction names its own key type in
`$i.otk.type`. So:

- **Cannot:** act for an identity whose **owner key** is Falcon-512. Such a
  key is refused when the client is constructed, with a message naming the
  alternative — not at the first signature.
- **Can:** generate a key, onboard a brand-new identity, recover one from its
  phrase, and act as a scoped key on somebody else's identity — as long as
  the key is `ml-dsa-65` or `secp256k1`.

**Mint the key as `ml-dsa-65`** and this SDK does the whole flow itself.
`generate_key(None)` defaults to exactly that, unlike the TypeScript and
Kotlin SDKs, which default to Falcon: a default that handed back a key this
client then refuses would be worse than a different default.

## Install

`varnir-sdk` is not on crates.io. Depend on it
from a checkout of this repository:

```toml
[dependencies]
varnir-sdk = { path = "path/to/sdk-rust" }
```

The crate is imported as `varnir_sdk`.

Its Activeledger dependency comes from crates.io, pinned exactly:

```toml
[dependencies]
activeledger = "=2.3.0"
```

Rust 1.88+ — the floor comes from the dependency graph rather than from this
crate's own code (`reqwest` pulls in the `icu` crates), and it was already the
floor before the HTTP client was added, via `activeledger` itself.

`Cargo.lock` **is committed**, which is not the convention for a library. It
was added while the Activeledger dependency was a movable git tag. Now that
it comes from crates.io, where versions are immutable, it can go back to the
convention; it is kept for now so the resolved graph changes only in review.

## It implements no cryptography

Signing, key handling, **canonical JSON** and transaction submission all come
from [Activeledger's own Rust SDK][alrust] — checked, not assumed: its
`canonical::to_string` reproduces the reference bytes exactly, verified
against the shared golden vectors before any of this was written.

One specific hazard was checked at the same time: `canonical.rs` writes
numbers through `f64`, and `$expire` is `1_800_000_000_000`. That is inside
f64's exact-integer range, but the **formatting** still had to come out as
`1800000000000` rather than `1800000000000.0` or scientific notation — a
different byte is a different signed message. It does.

What's left is the Varnir half: amounts, networks, the error taxonomy, the
identity hash, the transaction shapes, and the client over them.

The **identity hash is ours on purpose.** `sha256(publicKey + "identity")` is a
*Varnir* contract, not an Activeledger default — upstream deliberately does not
fix a public-key-to-identity map, because doing so would pigeonhole the
multi-key support it advertises. The SHA-256 itself comes from `sha2`, which
is a hash function rather than a scheme: Go calls `crypto/sha256`, PHP calls
`hash()`, .NET calls BouncyCastle's digest. Rust has none in `std`.

## Use it

```rust
use varnir_sdk::{Client, ClientOptions};

let mut options = ClientOptions::new(identity, private_key);
options.gateways = vec!["https://gate1-testnet.varnir.site".into()];
options.api_base_url = Some("https://scanner.varnir.site".into());
options.transfer_contract = Some(crypto_transfer_id);
options.token_registry_stream = Some(registry_stream_id);
let client = Client::new(options)?;

// A send can SUCCEED WITHOUT MOVING MONEY: over the signing key's co-sign
// threshold the ledger records a proposal instead, and nothing is thrown.
let result = client.send("niles", "TSC9KBw...", "1.5", None, None, None, false, None)?;
if result.held() {
    // waiting for a second key - no money has moved
}
```

The contract ids and the registry stream have no defaults on purpose: they are
per-deployment addresses, and a guessed one is a transaction sent to the wrong
code or a registry read against someone else's network. A method that needs
one it was not given fails naming the option to set. (The testnet configuration sets `invoices_contract`.)

### Starting from nothing

```rust
use varnir_sdk::{generate_key, Client, ClientOptions};

// ml-dsa-65 by default, and deliberately: Falcon-512 is Varnir's default
// elsewhere, and this SDK cannot sign with it.
let key = generate_key(None)?;

let mut options = ClientOptions::new("", &key.private_key);
options.gateways = vec!["https://gate1-testnet.varnir.site".into()];
options.onboard_contract = Some(onboard_contract_id);
// The identity is computed from the key rather than taken on trust, so the
// empty one above is replaced. Idempotent: a key already on the ledger
// submits nothing at all.
let client = Client::onboard(options)?;
```

Keep `key.private_key` - nothing can hand it back. `derive_key_pair_from_phrase`
recovers an `ml-dsa-65` or a `secp256k1` key from twelve words, entirely
through upstream's derivation; read its doc comment before relying on it for
an identity created before the ports were unified.

Or build and sign a transaction yourself, with no client at all:

```rust
use varnir_sdk::{transactions, sign_payload, to_raw, chain_config};

let chain = chain_config("niles").expect("known chain");
let raw = to_raw("1.5", chain.native_decimals)?;   // "1500000"

let tx = transactions::send(
    &identity, chain.ledger_code, "#native", &raw, Some("TSC9KBw..."), None, false,
    &transfer_contract, "varnir", expire_ms,
);

// Serialise ONCE. These exact bytes are what gets signed and what gets sent -
// re-serialising is not guaranteed to reproduce them.
let message = transactions::canonical_string(&tx)?;
let signature = sign_payload(&message, &private_key)?;
let envelope = transactions::envelope(tx, &identity, &signature);
```

## The repeat-payment guard: `ref_` and `repeat`

`Client::send` and `Client::transfer_on_ledger` both take
`ref_: Option<&str>` (`ref` is a keyword) and `repeat: bool`. The contract
refuses an identical payment (same sender, asset, raw amount, recipient and
`ref_`) sent again within 10 minutes:

```rust
use varnir_sdk::ErrorCode;

match client.send("niles", &other, "1.5", None, None, Some("invoice-42"), false, None) {
    Err(err) if err.code == ErrorCode::RepeatPayment => {
        println!("already sent as {:?} at {:?}", err.prior_umid, err.prior_at);
    }
    result => { let _ = result; }
}
```

* `ref_` distinguishes an otherwise-identical payment — two sends that differ
  only in `ref_` are not a repeat. Any key may set it. Outside 1-256
  characters it returns `ErrorCode::Validation` **before any request is
  made** — no network call, no signature.
* `repeat: true` deliberately resends an identical payment made in the last
  10 minutes. Only the stake-100 **owner** key may set it; any other key gets
  `ErrorCode::NotOwner` (`"Repeat override needs the owner key"`).
* On the wire, `ref` then `repeat` are appended to `$i.owner` after every
  other field, and `repeat` is written only when `true` — a caller that sets
  neither signs exactly the same bytes as before.

`VarnirError` also carries `after_transport_failure`, set on a rejection
from the ledger submit's node failover: `true` when an EARLIER node in the
same call failed at the transport level (connect error, timeout, or an
unreadable/non-JSON reply) before this rejection came back. A non-2xx HTTP
status with a parseable JSON body is still an answer, not a transport
failure — the walk never resubmits an already-rejected transaction's bytes
to another node. When `after_transport_failure` is `true`, an earlier node
may have committed and only lost the reply, so the rejection's outcome
should be treated as unknown rather than a clean refusal safe to edit and
retry.

The flag is also `true`, with no transport failure, for an answer that does
not say whether the transaction committed: `Result not confirmed`,
`Transaction Expired`, `Transaction Exists`, `Could not check whether ...`, no
commits with no errors, or a reply with no `$summary`. `umid()` is the
transaction to look up, when the answer names it, and `errors()` is every
error the node gave. Check the ledger before sending again.

`retryable` on an error means the same call may be made again without checking
anything. It is true on `NODE_UNREACHABLE` from a read, or before anything was
sent. It is false when a write was submitted and nobody answered: a node may
have committed it, and calling again signs a new transaction, which can pay
twice. Check your balance or the ledger first. Three writes stay `true`,
because repeating them is safe: `onboard`, `leave_tenant`, and
`create_invoice` with a retry token (`fixed_expire_at`). An error raised after the
call claimed a wallet is never retryable and names it in `wallet_id()`: use that
wallet, do not claim another.

## Committed but not confirmed: `OutcomeUnknown`

`send` can return `Err` after the transaction already committed: if the
stream it created can't be read back in time (read-after-write lag, more
likely under Activeledger v5's P2P commit), the SDK doesn't know whether it
moved money or is held for co-sign. **Never resend** on this error — confirm
first:

```rust
use varnir_sdk::ErrorCode;

match client.send("niles", &other, "1.5", None, None, Some("invoice-42"), false, None) {
    Err(err) if err.code == ErrorCode::OutcomeUnknown => {
        eprintln!("commit unknown: {:?}", err.committed_umid);
        // err.message names the created stream to check with get_transfer_proposal,
        // or look err.committed_umid up in the transaction history.
    }
    result => { let _ = result; }
}
```

See [the error taxonomy](https://docs.varnir.site/sdk/core-contract#6-error-taxonomy).

## Sending as a tenant member, and reading the ledger nodes

An identity that has joined a tenant (in the tenant's `membership` signing
mode) can send a tagged transfer with no tenant gateway in the path.
`transfer_on_ledger_for_tenant` reads the tenant master, a sub-tenant's parent
and this identity's own membership record straight from the ledger nodes
(`POST /a/stream`), builds the transfer exactly as the tenant gateway's
`/v1/prepare` would, signs it with this identity's key only, and sends it to the
nodes itself:

```rust
let mut options = ClientOptions::new(identity, private_key);
options.gateways = vec!["https://gateway.example".into()];
options.ledger_nodes = (1..=4).map(|n| format!("https://node{n}-testnet.varnir.site")).collect();
options.transfer_contract = Some(transfer_contract);
let client = Client::new(options)?;

let sent = client.transfer_on_ledger_for_tenant(
    "sep", &recipient, "10", None, None, None, None, false, &tenant_id, None,
)?;
println!("{} paid at most {} on top, shard {}", sent.result.umid, sent.quote.fee, sent.shard_id);
```

- **The nodes are read one at a time by default.** `node_read_quorum` defaults
  to 1: the first node in `ledger_nodes` order that gives a usable answer is
  believed (a "not found" is an answer), and the next node is asked, for the
  ids still unanswered, only when a node gives none (unreachable, timeout,
  non-2xx, not a JSON array, over the size caps, a locked stream, no string
  `_rev`). The ledger re-checks the tenant, shard, fee and membership and
  refuses a fee above the signed `maxFee`, so a wrong read costs a refusal,
  never funds. Set `node_read_quorum` to 2 or more for strict mode: every node
  is asked at once and that many must return the same state. Any whole number
  of at least 1 is accepted. A read no node answers (strict: that reaches no
  quorum) is `TENANT_READ_FAILED` (retry): it is never a verdict on membership. No gateway is contacted on that path unless
  `node_read_gateway_fallback` is `true`.
- **`ledger_nodes` order matters.** The transfer enters at the tenant family's
  node, chosen by rendezvous hashing over each node's *position* in the list
  (`entry_node_order`), so every client must list the same nodes in the same
  order (node1 to node4). A lock refusal is re-sent (up to four sends, the
  identical bytes); a refusal after a lost reply never is.
- **Refused before anything is signed:** `TENANT_NOT_MEMBER` (no record, or a
  revoked one; there is no membership lease, so `expires` is not read),
  `TENANT_NEEDS_GATEWAY` (a `live` tenant signs every transfer with its own
  key: use its gateway), `NOT_FOUND`, `CONTRACT_REJECTED` (suspended) and
  `VALIDATION`.
- The tenant fee is charged on top of the amount, in the same asset;
  `quote.total` is amount plus the most it can be.
- A custom `Transport` must implement `send_to_node` (the default refuses);
  `HttpTransport` does, and sends a `User-Agent` because the testnet nodes sit
  behind Cloudflare, which refuses a request without one (403, error 1010).

Leaving a tenancy is `leave_tenant(tenant_id)`: Varnir.Tenants `leave`, signed by this identity alone, with
`ClientOptions::tenants_contract` set. No membership record to clear is `LeaveTenant { umid: None,
already_left: true }`, not an error.

## Payout speed: `speed`

`Client::send`'s last argument is `speed: Option<PayoutSpeed>` — how quickly
an L1 withdrawal should go out:

| `PayoutSpeed` | wire | meaning |
|---|---|---|
| `Economy` | `"economy"` | out within 24 hours — the default when `None` |
| `Standard` | `"standard"` | out within an hour |
| `Instant` | `"instant"` | out straight away, on its own |

```rust
use varnir_sdk::PayoutSpeed;

let result = client.send("niles", "TSC9KBw...", "1.5", None, None, None, false, Some(PayoutSpeed::Instant))?;
assert_eq!(result.speed, Some(PayoutSpeed::Instant));
if result.speed_recorded == Some(false) {
    // The money moved; only the record of the preference is missing.
}
```

`speed` is `send`'s eighth positional argument; every `send(...)` call needs
a trailing argument for it (`None` for the default).

**Payout speeds are not built on the network yet.** Every withdrawal still
goes out immediately and is charged at the Standard rate, so today the choice
is only recorded. What that means in practice:

* Only L1 withdrawals carry it. A send that settles on the ledger ignores it,
  and a send held for a co-signature (`result.proposal`) went nowhere, so both
  come back with `speed: None`.
* An L1 withdrawal that went out has `result.speed` set — the one you passed,
  or `Economy` for `None`.
* Only an **explicit** speed is sent anywhere: after the ledger accepts the
  withdrawal, a signed `POST /api/withdrawals/speed` with body
  `{"umid":"…","speed":"…"}`, signed with this client's own key (the route
  accepts only the identity's onboarding key). It is best-effort and **never
  fails the send**: one retry after ~2 s on a 503 or a network error, 10 s per
  attempt. `result.speed_recorded` is `Some(true)` on a 2xx, `Some(false)`
  otherwise, and `None` when no speed was passed.
* It is never signed into the `$tx`: the umid and the repeat-payment
  fingerprint are the same with or without it.
* Speed that arrives as text — a form field, a config value — goes through
  `PayoutSpeed::parse` (or `str::parse`), which refuses anything but the
  three wire spellings with `ErrorCode::Validation`. Check it before `send`,
  and nothing is sent. `PAYOUT_SPEEDS` lists all three in picker order.

## Invoices on the ledger

`create_invoice` makes the invoice on the ledger: the SDK signs a
`Varnir.Invoices` `create` with your own owner key and sends it to the ledger
nodes, then registers the display copy (name, description, reference, webhook
URL) with the scanner, which serves the pay page. The ledger holds the wallet,
network, token, amount and expiry, and decides which payment pays it. Set
`ClientOptions::invoices_contract` (testnet:
`6957783681f591c5c85421bc778c483d9ffbdfb6cd4e8150adf3f61a0606a32e`; without one, `create_invoice` fails `VALIDATION` naming it).

An invoice is paid to one wallet in one asset. The SDK reuses a wallet you
already own on the chain, so one address carries invoice after invoice. If the
amount is already open on that wallet the call is declined and the error's
`next_free_amount` names the next free one; `OnAmountTaken::NextFree` opts in to
using it, and the payer then pays `invoice.amount`, not the amount asked for
(`invoice.amount_adjusted` says so).

```rust
use varnir_sdk::{NewInvoice, OnAmountTaken};

let invoice = client.create_invoice(&NewInvoice {
    chain: Some("niles".into()),
    name: "Order 1042".into(),
    amount: "25".into(),
    currency: Some("USDT".into()),
    reference: Some("order-1042".into()),
    on_amount_taken: OnAmountTaken::Refuse, // the default
    ..NewInvoice::default()
})?;
println!("{} {} {}", invoice.url, invoice.address, invoice.amount);

client.cancel_invoice(&invoice.id, None)?; // frees the amount at once

// Pay an open hub or tenancy invoice from your balance (needs `transfer_contract`; not yet proven
// live, the ledger switch is off): refused before signing as NOT_FOUND, ALREADY_SETTLED,
// VALIDATION (own or held invoice, a member of another tenancy that is not named, a payment that
// needs a co-signer's or the treasury's approval) or INSUFFICIENT_BALANCE (amount plus a member's
// own tenancy fee). A tenancy member always pays tagged: automatically for the invoice's own
// tenancy, otherwise name it. TENANT_NEEDS_GATEWAY for a tenancy that signs every transfer itself.
client.pay_invoice(&invoice_id, None)?;
client.pay_invoice_with(&invoice_id, &PayInvoiceOptions { tenant: Some(tenant_id), ..Default::default() })?;
```

A token may be named by its symbol or its contract address. On a Tron network the address may also be in Tron's base58 form (`T...`): it is decoded (base58check, version byte `0x41`) to the hex form the token registry uses, and a bad checksum is refused. On any other chain a `T...` address is refused with `VALIDATION` before anything is signed.

Only your own owner key can create or cancel an invoice on the ledger (a scoped
`offledger` key with `invoices:create` cannot: `NOT_OWNER`).

**Deposit minimum** (not yet proven live). An invoice is paid by one deposit of the
exact amount, and a deposit below its asset's deposit minimum is never registered, so
`create_invoice` refuses such an amount with `VALIDATION` before a wallet is listed or claimed and before anything is signed (a named wallet id and the token registry are read first): "The minimum payment on Tron Nile is 0.1 TRX. Smaller deposits are
not registered, so this invoice could never be paid. Nothing was signed." The figures are
the published defaults of `@varnir/network-codes` (a native coin's, the testnet figure
on a testnet network; USDT, Tether, USDC and VUSDC at one whole unit; any other token,
and Bitcoin, are not gated). A gateway's own override is server config the SDK cannot see.
`ledger_invoice_minimum_problem` is the check on its own.

**Tenancy members: member-signed invoices** (not yet proven live). When this identity
belongs to a tenancy (an unexpired membership record) whose current invoice fee rule has
`memberSigned: true` and which signs in `membership` mode, `create_invoice` makes a
tenancy invoice itself: the `create` carries the tenancy tag with the fee terms that apply
now (`invoice_terms_for`), names the member's shard as an unsigned `$o.tenant` and the
master as `$r.tenant`, its `$expire` is within the hour (a token at most 30 minutes ahead,
else three minutes), it enters at the tenancy family's ledger node, and the result's
`tenant` names the tenancy, the shard and the fees. A wallet carrying the creator's own
tenancy's deposit fee can take it (another tenancy's cannot). Any other tenancy (one that
approves each invoice, signs in `live` mode, or an older membership record that names no
tenancy) is `VALIDATION` before anything is signed: the tenancy does not allow
member-signed invoices (every invoice is member-signed; there is no gateway path). Without a token the tenancy is read before any wallet is claimed; with a token only
after the retry lookup missed, so a first call's invoice is always found.

**After a lost reply, retry with the same token.** `fixed_expire_at` (ms, a few
minutes ahead, at most 30) is the retry token and IS the invoice's expiry; add
random milliseconds so it is unique per request. If `create_invoice` fails with
`NODE_UNREACHABLE` or `OUTCOME_UNKNOWN`, the create may have committed: call again
with the same arguments and the same token. The SDK looks at the open entries of
your wallets for your own invoice with that expiry and returns (and registers) it
instead of creating another; a call with a token never claims a wallet. A call
without a token cannot be retried this way, and when every node fails on its submit
it is `OUTCOME_UNKNOWN`, not "call again" (that could create a duplicate, at the next
free amount in `NextFree` mode): check `list_invoices()` and the wallet's open entries,
and pass `fixed_expire_at` from the start if you may retry. A token already in the past only looks
(nothing is signed); a miss is `OUTCOME_UNKNOWN` until 25 minutes and a minute
after the token, then `NOT_FOUND`, which means only "no OPEN invoice exists under this token":
the invoice may since have been paid, cancelled or expired. Wait until the token has passed
plus 25 minutes and a minute, check `list_invoices()` (and your payments), and create again
with a new token only if no invoice for that order exists. If the call claimed a wallet before failing,
`error.wallet_id()` names it: pass it as `wallet_id` on the retry.

**A retry makes no second invoice when its rebuilt create is identical** (same token, wallet and amount; classical keys at any build, every key at Activeledger build 51103 or more); below 51103 with a post-quantum key, or when the retry picks another wallet or amount, a second invoice is possible (not yet proven live). The rebuilt create of such a
retry is byte-identical to the first, so the ledger refuses it as `Transaction Exists`.
The SDK then reads the wallet again and, if that misses, the invoice the entry's own umid
names (either build rule): open and yours, it is returned and registered; paid,
cancelled or expired, the call fails `ALREADY_SETTLED` with `error.invoice_id()` naming
it (a new order needs a new `fixed_expire_at`); anything else is `OUTCOME_UNKNOWN`.
Without a token a `Transaction Exists` is `OUTCOME_UNKNOWN`, never `CONTRACT_REJECTED`.
An error raised after this call signed a create that was refused says "Every create this
call signed was refused, so nothing was committed." instead of "Nothing was signed."

The reads that decide where a payer pays (the wallet's owner, address and network, the
clash recompute, the retry lookup, the token registry) never use the gateway fallback. They use
`node_read_quorum` (default 1) only for the testnet's invoices contract
(`6957783681f591c5c85421bc778c483d9ffbdfb6cd4e8150adf3f61a0606a32e`) or with
`allow_single_node_invoice_reads` (a private dev or test ledger); any other contract needs at
least 2 agreeing nodes, and `create_invoice` / `cancel_invoice` fail `VALIDATION` up front
naming that number when fewer `ledger_nodes` are configured. A token's address and decimals
come from the token registry as those nodes read it, never from the gateway: an unreadable
registry is a retryable `NODE_UNREACHABLE`, a disabled token is refused.
A read that fails is never taken for "not found": it is `OUTCOME_UNKNOWN` with a token and a
retryable `NODE_UNREACHABLE` without one. Run `./copy-vectors.sh` before `cargo test`.

If the scanner refuses the display copy (a reference already in use, a bad
callback URL), the invoice exists and is payable: it comes back with
`registered: false` and `registration_error`; fix it and call
`register_invoice` (never create the invoice again).

`create_scanner_invoice` is the old scanner-only call (`POST /api/invoices`, no
ledger transaction), for a network whose scanner has not moved invoices onto the
ledger. It can still give an invoice a new wallet of its own on each chain with
`NewScannerInvoice::new_wallets`; the new wallets are yours to keep and count
towards your plan's wallet allowance, even if the invoice is then refused.

```rust
use varnir_sdk::{NewInvoiceWallets, NewScannerInvoice};

let invoice = client.create_scanner_invoice(&NewScannerInvoice {
    new_wallets: Some(NewInvoiceWallets {
        chains: vec!["sep".into(), "niles".into()],
        key_method: None, // "standard"
    }),
    name: "Order 1043".into(),
    amount: "25".into(),
    currency: Some("USDT".into()),
    ..NewScannerInvoice::default()
})?;
for w in invoice.wallets.unwrap_or_default() {
    println!("{} {}", w.chain, w.address); // where the payer sends
}
```

## Verifying webhooks

A webhook receiver needs only the signing secret (`get_webhook_settings`), not
a client or a key. Every delivery carries `X-Varnir-Timestamp` (unix seconds)
and `X-Varnir-Signature: v1=<hex HMAC-SHA256 of "{timestamp}." + body>`.

```rust
use varnir_sdk::verify_webhook_request;

// `headers`: an `&http::HeaderMap` (axum, hyper, reqwest) or a
// `&HashMap<String, String>` - anything that iterates as (name, value) pairs,
// so a `Vec<(&str, &str)>` by value too. `raw_body`: the bytes exactly as
// received.
if !verify_webhook_request(&secret, &raw_body, &headers, None, None) {
    // reject: 401, and do not process it
}
let event: serde_json::Value = serde_json::from_slice(&raw_body)?;
```

**Verify the raw body before parsing it.** Re-serialised JSON is different
bytes, and will not match. `verify_webhook_signature(secret, body, timestamp,
signature, tolerance_seconds, now)` takes the two header values directly.
Both return `false` — never panic — for a missing or duplicated header, a
signature without `v1=`, a timestamp that is not whole seconds, one more than
300 s (`WEBHOOK_TOLERANCE_SECONDS`) either side of your clock, or a signature
that does not match. The comparison is constant-time. The header names are
`WEBHOOK_TIMESTAMP_HEADER` and `WEBHOOK_SIGNATURE_HEADER`.

## What is here

| | |
|---|---|
| Amounts | `to_raw` / `from_raw`, string arithmetic only |
| Networks | aliases, ledger codes, native decimals, gas reserve |
| Keys | generation, phrase recovery, type detection, on-wire form, the Varnir identity hash |
| Errors | the full stable code taxonomy, with classification, including `REPEAT_PAYMENT` |
| Transactions | every `$tx` shape, byte-identical to the reference |
| Signing | delegated, dispatching on the key's own tag |
| Transport | the gateway list and the scanner API, behind a `Transport` trait; addressing one ledger node for the tenant path |
| Client | onboarding, streams, tokens, transactions, deposits, derived balances (`get_balances`: one `Balance` per partition, with `reserved`, `available` and `held`), the money path, keys (`add_key_with`: roles, scopes, spend policy, approval threshold, expiry; `use_api_key` / `use_own_key`), treasury proposals and `watch_pending_approvals`, L1 wallets, `leave_tenant` |
| Holds | new-recipient withdrawal holds (`holds`): `SendResult::hold`, `get_transfer_hold`, `speed_up_transfer`, `cancel_held_transfer`, `get_withdrawal_hold_setting`, `set_withdrawal_hold`, `learn_known_addresses`, `wait_for_transfer` |
| Approved orders | `orders`: `place_order`, `propose_order`, `get_order_proposal`, `list_pending_order_approvals`, `approve_order`, `void_order_proposal`, `release_order_hold`, `order_needs_approval` |
| Wallet check | `wallet_check`: `check_wallet` (quote, TronGrid read from this host with the signed proxy fallback, Varnir.Plans hold, run), `quote_wallet_check`, `list_wallet_checks`, `get_wallet_check`, `share_wallet_check`, `revoke_wallet_check_share`. The Safety Score is an internal indicator, not advice |
| Social recovery | `recovery`, guardian identities (Varnir.Recovery, `identity-v1`): `setup_recovery`, `update_recovery` (`RecoveryUpdate::Revert` drops a staged change), `disable_recovery`, `cancel_recovery`, `acknowledge_guardian`, `get_recovery_bond`, `bond_recovery`, `release_recovery_bond`, `Client::start_recovery` (with the payer), `approve_recovery`, `finalize_recovery`, `expire_recovery`, `get_recovery`, `get_recovery_config`, `recovery_ids`; the pure `recovery_*_input` builders, `recovery_tx_body` and helpers (`effective_recovery_config`, `acknowledged_guardians`, `is_recovery_protected`, `recovery_epoch_of`, `recovery_bond_split`, `recovery_refusal`). Sends go to `ledger_nodes`; reads need 2 agreeing nodes and fail `NodeUnreachable`, never "no recovery" |
| Helpers | `helpers`: `sign_message` / `verify_message` (Varnir Signed Message), `find_lookalike`, `payout_status`, `parse_plan_limit`, `advanced_offered_on`, `markets_access_message`, `membership_master_of` |
| Tenants | `transfer_on_ledger_for_tenant`: a member's tagged transfer, built and sent to the ledger nodes by the SDK; quorum node reads |
| Exchange | orders, fills, matches, cancels, market orders, co-signed swaps |
| Commerce | invoices on the ledger (`create_invoice`, `cancel_invoice`, `pay_invoice`, `register_invoice`; the pure builders in `invoices`), the scanner-only `create_scanner_invoice`, and webhooks, over the signed `X-Varnir-*` headers |
| Webhooks | `verify_webhook_signature` / `verify_webhook_request` for a receiver, no client needed |

**Not here**, said plainly rather than implied:

- **Falcon-512 signing** (above).
- **Async.** Every call blocks; `watch_pending_approvals` runs on its own
  thread.

- **Generating a recovery phrase.** Nothing upstream generates one, in any
  language. `derive_key_pair_from_phrase` recovers from a phrase; it does not
  mint one.
- **An identity created before Varnir's signing code dropped its own derivations
  for upstream's.** Same twelve words, different identity, and nothing raised
  either way — which is why this port does not guess between the schemes. A
  private key is unaffected; only a words-only backup is.

### Where methods run

`list_transactions` is served by any gateway and does **not** need the
centralized scanner: the gateway answers from the scanner's D1 activity feed
when it can reach it, and from its own rolling ~7-day cache otherwise.
Balances, transfers, deposits and the order book are gateway answers too.
Only the scanner's API origin is a hard dependency — invoices, webhooks and
`list_wallets` are signed `X-Varnir-*` calls to it, with no gateway
fallback. The full picture is
[docs.varnir.site/sdk/backends](https://docs.varnir.site/sdk/backends).

## Three things to get right

**Amounts are strings, and there is no `f64` entry point.** A float cannot
hold 18 decimal places; at wei scale the rounding error is whole tokens.
Excess precision is an error rather than truncation — truncating moves a
different amount than the caller wrote.

**Field order is the contract.** Transactions are built with upstream's
ordered `Object`. Rust makes the hazard unusually visible: a `HashMap` would
not compile into the right bytes, and a `BTreeMap` would sort the keys —
producing a stable, plausible, **wrong** order. `$expire` is appended
**last**; `onboard` and the key-change shapes omit `$entry` **entirely**; an
unsupplied optional field is **absent**, never present-and-empty.

**`$sigs` is keyed by stream id**, never by the `$i` object key — keying it
`"owner"` fails with `Input Signature Incorrect`. Onboard is the one exception,
using the literal `"otk"` because no identity exists yet to key by.

## Bitcoin addresses

Check a Bitcoin address before paying it. Networks are `btc`, `btc-testnet4` and `btc-regtest`; anything else, an address for the other network, a bad checksum or a witness version we do not pay is refused with `VALIDATION`. Bech32 comes back lower-case. Amounts need nothing new: Bitcoin is 8 decimal places, so `"0.0001"` is `"10000"` satoshis, and `send()` returns the ledger `umid` as on every chain (core contract section 5.1). `send()` itself refuses a destination that is not valid for the requested network (EVM with its EIP-55 checksum, Tron, Bitcoin) with `VALIDATION`, before the Varnir-known lookup and before anything is signed (section 5.2). The cases are generated from the TypeScript reference.

```rust
use varnir_sdk::{is_valid_btc_address, network_family, normalise_btc_address};

is_valid_btc_address("btc-testnet4", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"); // true
normalise_btc_address("btc-testnet4", "TB1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KXPJZSX")?; // lower-case
network_family("btc-testnet4"); // Some("bitcoin"), even while the network is disabled
```

## Build and test

```bash
cargo build
cargo test
```

Rust 1.88 or later (`rust-version` in `Cargo.toml`). The tests read the shared golden vectors, generated from the TypeScript
reference client, so this SDK is pinned to the same bytes, amounts and error
codes as every other Varnir SDK. They are read from
`tests/vectors/`.

## Related docs

- [SDK core contract][core]: the language-agnostic spec every port implements
- [Rust guide](https://docs.varnir.site/sdk/rust): the public guide for this SDK
- [SDK overview and backends](https://docs.varnir.site/sdk/backends)
- [`CHANGELOG.md`](CHANGELOG.md)

## Licence

Licensed under the MIT licence; see [`LICENSE`](LICENSE).

[ts]: https://www.npmjs.com/package/@varnir/chain-client
[py]: https://docs.varnir.site/sdk/python
[net]: https://docs.varnir.site/sdk/dotnet
[jvm]: https://docs.varnir.site/sdk/kotlin
[go]: https://docs.varnir.site/sdk/go
[php]: https://docs.varnir.site/sdk/php
[core]: https://docs.varnir.site/sdk/core-contract
[alrust]: https://github.com/activeledger/SDK-Rust
[dart]: https://docs.varnir.site/sdk/dart
[swift]: https://docs.varnir.site/sdk/swift

## Tenancy members: the shard and the optional fee cap

When this identity's own membership record names a tenancy that is live, not
stopped, signs in `membership` mode and still counts it a member (the ledger's
own rule), `transfer_on_ledger` (and `transfer_on_ledger_capped`) name that tenancy's one valid shard for it, so the ledger
can take the tenancy's fee in the same transaction. Anyone else (no record, a
record without the tenancy id, a revoked membership, a stopped or `live`
tenancy) sends exactly as before. A tenancy you name yourself (`transfer_on_ledger_for_tenant`) works
as before.

The fee cap (the `max_tenant_fee` argument of `transfer_on_ledger_capped`; `send` and
`transfer_on_ledger` take none, and pass no cap) is **optional and highly recommended**: pass the fee you
showed the user, in the asset's smallest unit.

- No cap: the send processes, unless the fee is above 3% of the amount or the
  tenancy raised its fee a few minutes ago (then it is refused until a cap is
  signed).
- Fee at or below the cap: the send processes.
- Fee above the cap: the send fails. A cap below the fee the SDK quotes is
  refused before anything is signed.

While the ledger's tag-free fee switch is off, a send the SDK tagged on its own
that the ledger refuses only for that reason is sent once more untagged, as
before (never after a transport failure, when the first send may have
committed), and the client then sends untagged for a few minutes without
reading the tenancy (in memory only; a change in the membership record ends
it). A tenancy whose fee config the SDK cannot use is sent untagged too: the
ledger decides.
