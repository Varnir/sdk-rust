# Changelog

## Unreleased

### Fixed: `add_key` and `add_key_with` refuse the identity's own owner key (2026-12-30)

Adding a key that is already attached replaces it on the ledger, so adding the owner's own key, in any role, would have
left the identity with no owner and nothing able to re-key it. It is now a `VALIDATION` error for every role, not only
when `expire` is set, and nothing is sent.

### Fixed: a write that nobody answered no longer says it is safe to call again (2026-12-29)

`NODE_UNREACHABLE` had `retryable` true for reads and writes alike. After a write, a node may have committed it and lost the reply,
and calling again signs a new transaction, so an app that trusted the flag could pay twice. The code is the same, but
`retryable` is now false when a transaction, an order or a scanner invoice was sent and nobody answered. **If you retry on
`retryable`, check your balance or the ledger before you send a write again.**

- Still true: reads, failures before anything was sent, `onboard`, `leave_tenant`, and `create_invoice` with a retry token
  (`fixed_expire_at`). Repeating those is safe.
- An error raised after the call claimed a wallet is never retryable, and `wallet_id()` names the wallet. Use it: the same call
  again claims another. This now covers `create_scanner_invoice` with new wallets.
- `post_order`: when none accepts and any gateway does not answer, the error is `NODE_UNREACHABLE`, `retryable` false, because that
  gateway may have booked the order. It was `PLAN_LIMIT` or `TREASURY_GATED` if another gateway answered that.
  - The message says that the order may be resting and to check your open orders first. The refusal of another gateway, a plan cap for example, is in the message.
  - Only an answer with status `ok` counts as booked. A proxy's page, or any other answer, is no answer. It counted as an accepted order.
- `place_order`: when one gateway asks for approval and another does not answer, the same signed order is raised for approval, as when all of
  them ask. If the proposal is refused, you get the `post_order` error, because the order may still be resting.
- `fill_order`: when the ledger accepts the fill but returns no transaction id, the error is `OUTCOME_UNKNOWN`. It was
  an empty id.

### Fixed: `market_order` could fill a second order after a lost reply (2026-12-29)

If a node took the fill and its reply was lost, the next node can refuse the same fill as already filled. `market_order`
read that as someone else's fill and filled the next order too, so the buyer could pay twice. It now stops with that
`VarnirError`, `after_transport_failure` set to `true`. **Check your balance or the ledger before you try again.** A clean "already
filled" still moves on to the next order.

### Fixed: answers that do not say a transaction failed are now an unknown outcome (2026-12-29)

`read_ledger_response`, and every client method that sends through it, now gives a `VarnirError` with
`after_transport_failure` set to true for these answers. They looked like clean refusals, so an app could send a payment twice.

- `Result not confirmed, check <umid> before sending this transaction again`, which a coming Activeledger release adds as the
  last error. Every error is read now, not only the first.
- `Transaction Expired`: a node can answer it after an attempt that committed.
- `Transaction Exists` and `Could not check whether <umid> was already accepted`: the same bytes were accepted before, or the
  node could not tell.
- No commits and no errors, or a reply with no `$summary` (an HTTP 500 `{error}`).

`VarnirError::umid()` is the transaction to look up when the answer names one, and `VarnirError::errors()` is every error the node gave. When an
answer is undecided, the message is the undecided error, and the code follows it. The SDK never sends the transaction again
after such an answer. **Check the ledger before you do:** not finding the umid does not prove that nothing committed.

New: the methods `VarnirError::umid()` and `VarnirError::errors()`, and the public type `LedgerAnswer` in the new public field
`VarnirError::answer`. Code that builds a `VarnirError` with a struct literal must set `answer` (`None`).

### Changed: the bundled network registry (2026-12-29)

`src/networks.json` is regenerated from `@varnir/network-codes`. Base Sepolia: `https://base-sepolia.drpc.org` (slow and
rate-limited) is dropped from `publicRpcUrls`.

### Changed: `activeledger` 2.7.0 (2026-12-26)

Up from 2.3.0. Canonical JSON is stricter: an integer that would not keep its value as a JavaScript number (past 2^53,
unless a double holds it exactly) is refused before signing. Send such a value as a string; every amount this SDK
takes already is one.

### Removed (breaking): a guardian's withdraw is no longer offered (2026-12-07)

`withdraw_recovery_approval` and the `recovery_withdraw_input` builder are removed from the public surface (port of the chain-client change). Varnir.Recovery keeps its
`withdraw` entry unchanged; the SDK just does not offer it. The owner's cancel stays the way to stop a recovery.

### Changed (breaking): invoice creation never sends a tenancy member to a gateway (2026-12-06)

Breaking for a caller that matched on the code: on invoice CREATION, `TENANT_NEEDS_GATEWAY` becomes `ErrorCode::Validation` (refused
before signing: a tenancy that does not allow member-signed invoices) or `ErrorCode::ContractRejected` (the ledger's own refusal). A ledger
refusal that only says the identity "belongs to a tenancy" (a hub create the ledger counts as a member's) is a generic
`ErrorCode::ContractRejected`: "The ledger counts this identity as a tenancy member, so it refused the invoice: try again."

Port of the chain-client change. Every invoice is created on the ledger and signed by the member alone; the tenancy
gateway's `/v1/prepare-invoice` and `/v1/submit-invoice` are gone, so no invoice error points at them any more.

- A member whose tenancy does not allow member-signed invoices (no `memberSigned`, `live` signing, or an older
  membership record that names no tenancy) is `ErrorCode::Validation` before anything is signed, not `TENANT_NEEDS_GATEWAY`: "this
  tenancy does not allow member-signed invoices".
- The ledger's own refusal of a member's create for that reason ("this tenancy approves each invoice" or "needs a live tenancy key's signature") is `ErrorCode::ContractRejected`, in the same words.
- `TENANT_NEEDS_GATEWAY` is unchanged for a `live` tenancy's transfers, withdrawals and invoice payments.

### Changed: social recovery with guardian identities (breaking)

Port of chain-client `recovery.ts` and the VarnirClient recovery methods (contract Varnir.Recovery 1.0.178, scheme
`identity-v1`). Not proven live from Rust.

- Removed, no back-compat: the emailed-code recovery (`RecoveryGuardian` with `email`, `owner_email`,
  `submit_recovery_codes`, `resend_recovery_code`, `RecoveryRecord`, and the gateway reads that returned `None` on a
  failed read).
- `setup_recovery` / `update_recovery` take guardian identity ids (`RecoveryGuardianSet`, `RecoveryUpdate::Revert`),
  checked before signing: 3 to 10 distinct 64-hex ids, not the owner, threshold 2 to count-1.
- New: `acknowledge_guardian`, `get_recovery_bond`, `bond_recovery`, `release_recovery_bond`, `approve_recovery`,
  `withdraw_recovery_approval`; `start_recovery` names the payer (never the target) and returns the umid. Bond bounds
  10,000 to 100,000 credits are checked client-side.
- Every recovery transaction is sent straight to `ClientOptions::ledger_nodes`. Reads (`get_recovery_config`,
  `get_recovery`, the record behind approve/withdraw/finalize/expire, the owner config behind acknowledge) need 2
  agreeing ledger nodes, never the gateway (`allow_single_node_recovery_reads` lowers it, for a private dev/test ledger
  only); an unreadable or disputed read is `NodeUnreachable` (retryable), never `None`. `get_recovery_bond` takes the
  answer of more than half of the nodes.
- New pure helpers: the `recovery_*_input` builders, `recovery_tx_body`, `effective_recovery_config`,
  `acknowledged_guardians`, `is_recovery_protected`, `recovery_epoch_of`, `recovery_bond_split`, `recovery_refusal` /
  `recovery_refusal_of` (`RECOVERY_REFUSALS`).
- Pinned to the reference by `sdk-python/tests/vectors/recovery-guardian.json` (`src/recovery_tests.rs`).

## 0.10.0 - 2026-12-04

Version 0.10.0 in `Cargo.toml` (and `Cargo.lock`; the node-read `USER_AGENT` follows it). A GitHub-only release: tag `sdk-rust-v0.10.0`; nothing is on crates.io. It covers everything since 0.9.0. The tag-free tenancy fee switch (`tenantFeeFromIdentity`) is OFF on testnet on 2026-12-04, so the tag-free withdrawal (W2), the fee bounds that use it and M-B on invoice payments change what this SDK signs only once it is switched ON; with it OFF a member's payment ends as before (a self-added tag the ledger refuses as switched off is sent once more untagged; an M-B payment is refused before signing). None of it is proven live yet.

### Changed: member invoice payments from policy keys and over approval thresholds (M-B, 2026-12-04)

Port of the chain-client change. Not yet proven
live; the tag-free switch is OFF on testnet.

- `pay_invoice`: a tenancy member's TAGGED payment from a key with a spending policy, or one that needs co-sign or
  treasury approval, is no longer refused before signing once tag-free tenancy fees are on (`read_tag_free_fees_on`,
  read fresh just before signing; any failure reads OFF). The ledger enforces the policy and raises the approval with
  the payer's tenancy fee in escrow (`TransferProposal::tenant_fee`). Switch OFF: refused exactly as before. An
  untagged payment of a tenancy invoice that needs approval is still refused. The owner key's direct payment never
  reads the switch.
- New `pay_invoice_approval_problem_with(.., PayInvoiceApprovalOptions { tagged, tenancy_invoice, tag_free_on })`, as
  chain-client's `o.tagFreeOn`; `pay_invoice_approval_problem` is unchanged (switch off).
- New `Client::read_tag_free_fees_on(fresh)` and `tag_free_switch` (`read_tag_free_fees_on_from_nodes`,
  `clear_tag_free_switch_cache`), ported from chain-client `tag-free-switch.ts`: ON only when more than half of the
  configured ledger nodes serve `<CryptoTransfer id>:data` with `tenantFeeFromIdentity.enabled` exactly `true`; cached
  2 minutes (a read no node answered, 30 s); never errors or panics.
- `TransferProposal::invoice` (`ProposalInvoice { id, wallet }`): what an invoice-payment proposal pays, as stored.
- `confirm_transfer` confirms an invoice-payment proposal: it names `$o.to`, the escrow shard (`$o.tenant`),
  `$o.invoice`, `$o.wallet` and, for a tenancy invoice, the creator's shard (`$o.invoiceTenant`, from the agreed node
  read at the confirm). One that records no invoice or recipient is refused before signing (VALIDATION).
- Shared vectors `pay-invoice-mb.json` copied by `copy-vectors.sh` and driven by `tests/pay_invoice_mb_vectors.rs` and
  `src/pay_invoice_mb_tests.rs`.

### Added: tag-free withdrawal fees (W2), `quote_tenant_fee` and the L1 fee cap (2026-12-03)

- A tenancy member's L1 withdrawal (`send` with `Settlement::L1`, the `Auto` fallback and the recovered-identity
  fallback) now reads this identity's own stream first and, for a member of a live tenancy in `membership` signing
  (`identity_tenancy`), names its one valid shard unsigned in `$o.tenant` with the fee bound
  `$i.owner.tenant = {version, [parentVersion,] [maxFee]}` (no id, no `$r.tenant`; a sub adds `$r.parent`), priced
  from the tenancy's `withdrawal` rate. It enters at the tenancy family's node, the advisory
  balance check covers amount plus fee, and `SendResult::tenant` (a new public field, `TenantFee {shard_id, quote}`)
  says what it carried. Anyone else withdraws exactly as before. The switch-off handling is the transfer path's: a
  switch-off refusal sends the plain withdrawal once (never after a transport failure; refused "name its shard" the
  first refusal is returned) and is remembered for 5 minutes, with a cap too; a plain withdrawal under that memory
  refused "name its shard" clears it and is rebuilt with the shard once in the same call. An unusable tenancy config
  sends the plain withdrawal; the caller's own bad amount or cap is refused before signing.
- `Client::send_capped` is `send` with `max_tenant_fee` (`send` keeps its signature and passes none). The cap bounds
  the `transfer` fee on a ledger route and the `withdrawal` fee on an L1 route (it bounded nothing there before); a
  non-member's cap is ignored on L1. A cap below the quote is `VALIDATION` (`... a fee of {fee} on this withdrawal,
  above the {cap} agreed ...`), nothing signed.
- `Client::quote_tenant_fee(amount_raw)` returns `Option<TenantFeeQuote>` (`tenant_id`, `shard_id`, `transfer`,
  `withdrawal`, each a `MemberFee {fee, base, overlay}`): reads only, ignores the switch-off memory, signs nothing;
  `None` for a hub sender.
- New pure functions `quote_member_fee` and `build_member_withdrawal` (`MemberWithdrawalInput`, `MemberWithdrawal`).
- A tagged transfer now also reports `SendResult::tenant`, both one this client tagged on its own (B7) and one through
  `transfer_on_ledger_for_tenant` (its `TenantTransfer.result`).
- Breaking: `SendResult` gains the public field `tenant`, so code that builds a `SendResult` with a struct literal no
  longer compiles (no version of this SDK is published yet).
- `requests.json` and `results.json` are regenerated with the own-stream node read (`POST /a/stream`) before an L1
  withdrawal.

### Added: tag-free tenancy fees, client side (2026-11-30)

- An on-ledger transfer with no named tenancy now reads this identity's own stream and, for a member of a live tenancy
  in `membership` signing (the ledger's `tenantOfIdentity` rule: `tm.m`, the hash, not revoked, not stopped, a sub's
  parent not stopped), names its one valid shard.
  Anyone else sends exactly as before. With the optional, highly recommended fee cap (`transfer_on_ledger_capped`'s `max_tenant_fee`) the transfer is the
  tagged form with the cap as `maxFee` (and `$r.tenant` while the shard copies are not all current, M3); a cap below
  the quoted fee is refused before signing. With no cap it is the tag-free form (`{version[, parentVersion]}`, no id,
  no bound; the ledger refuses a fee above 3% of the amount). A self-added tag the ledger refuses only because tag-free fees are off
  (a shard named without an id, a co-sign raise, a spending-policy key, a shard out of credits) is sent once more
  untagged. New pure functions mirror the reference: `membership_tenancy_id`, `identity_tenancy`, `is_switch_off_tag_refusal`, `proposal_escrow_shard`, `fee_bound_shape`.
- R2: confirming a co-sign proposal whose tenancy fee is held in escrow (`tenantFee.state` "held") names that shard as
  `$o.tenant`; the proposal carries it (`TransferProposal.tenant_fee_shard`, a new public field).
- Vectors: `tenant-tag.json` gains `identityTenancy` (28), `switchOffRefusals` (8), `escrowShards` (7) and
  `feeShapes` (13).
- Review follow-ups: a switch-off refusal that arrives after a transport failure is never retried untagged (the first
  send may have committed); after a switch-off retry the client sends untagged for 5 minutes without reading the
  tenancy (in memory, per client, never persisted; a change in the membership record ends it; an untagged send under that memory refused "name its shard", the switch now on, clears it and is sent once more, tagged, in the same call, and when that fresh read finds no usable tenancy the refusal is thrown with no second send, in every port alike; a send with a fee cap skips the memory, since the capped form names the tenancy id and the ledger accepts it with the switch off); a tenancy whose fee
  config the builder cannot use is sent untagged (the ledger decides) instead of blocking the send. `requests.json` and
  `results.json` are regenerated with the own-stream node read (`POST /a/stream`), which every harness now answers.

### Changed: no membership lease (2026-11-30)

- A tenancy membership has no lease any more (testnet contracts 1.0.168). The client no longer reads `tm.expires`: a member is judged on the record's hash and the
  tenancy's `revokedBefore` only, for a tagged transfer, a member-signed invoice, and paying an invoice as a member.
  A record past `expires` is still a member (it used to be refused with `TENANT_MEMBERSHIP_EXPIRED` or paid untagged).
  `TENANT_MEMBERSHIP_EXPIRED` is kept but no longer raised. The shared `tenant-tag.json` and
  `pay-invoice-tenancy.json` vectors gained the lease-less cases. The client assumes the lease-less ledger contracts that testnet runs.

### Added: pay a tenancy invoice, and pay as a tenancy member (`pay_invoice`)

- `pay_invoice` now pays a TENANCY invoice, and a tenancy member's payment always carries its tenancy's tag (decisions 2026-11-29 Q1, Q2, Q4, Q5; plan stage B, ported from `@varnir/chain-client`). A tenancy invoice names its creator's shard as `$o.invoiceTenant` (`invoice_creator_shard`, from the shards' own fee config copies, as the contract proves it); a malformed one (no fee terms) is paid naming no shard. It is refused before signing with the retryable `NODE_UNREACHABLE` when that shard cannot be worked out or the tenancy cannot price the payment (`invoice_unpriceable`). A member always pays tagged, hub invoices too: automatically when its `tm.h` matches the invoice's own tenancy, otherwise `PayInvoiceOptions::tenant` (via the new `Client::pay_invoice_with`; `pay_invoice` keeps its signature) names the tenancy (`VALIDATION` without it). A revoked membership pays untagged, a suspended tenancy is `CONTRACT_REJECTED`, a live-signing tenancy `TENANT_NEEDS_GATEWAY`. A payment that names a tenancy is `VALIDATION` before signing when it would need a co-signer's or the treasury's approval, or when a key with a spending policy would send it tagged. `AsMember::Refuse` is for a surface that cannot name a tenancy. The result adds `service_fee`, `payer_fee` and `shard_ids` on `PaidInvoice`; the balance check covers amount plus `payer_fee`. The tagged entry enters at the payer's tenancy family's node.
- New helpers `pay_invoice_doc_problem_tenancy`, `pay_invoice_funds_problem_with_fee`, `pay_invoice_payer_tenancy`, `pay_invoice_member_here_problem`, `pay_invoice_approval_problem`, `build_member_pay_invoice`, `invoice_tenancy_of`, `invoice_creator_shard`, `invoice_unpriceable`, `invoice_service_fee`, `pay_invoice_tx_for_tenancy` (`pay_invoice_tx` is unchanged). `pay_invoice_doc_problem` stays the hub-only form. Pinned by the new shared `pay-invoice-tenancy.json` vectors (`./copy-vectors.sh` copies it in; exact-count guards: 5 builds, 9 docChecks, 4 funds, 18 payerTenancy, 4 memberHere, 18 approvals, 8 creatorShard, 12 unpriceable); the 3 builds / 41 checks of `pay-invoice.json` still hold. Behaviour change: a tenancy member paying a hub invoice used to be signed untagged and is now refused unless it can be tagged. Not yet proven live: the ledger switch for this entry is off.

### Added: pay a ledger invoice from a balance (`pay_invoice`)

- `Client::pay_invoice(invoice_id, fixed_expire_at)` pays an open HUB ledger invoice from this identity's balance (`Varnir.CryptoTransfer` `payinvoice`; needs `ClientOptions::transfer_contract`). The invoice, the merchant wallet and the payer's own document are read from agreed ledger nodes (never the gateway) and the payment is refused before signing as `NOT_FOUND`, `ALREADY_SETTLED` (not open, expired, or already paid), `VALIDATION` (own invoice, a held payment already reserves it, a tenancy invoice: pay it on L1) or `INSUFFICIENT_BALANCE`. A refusal after a node that timed out re-reads the invoice: paid by this identity is `ALREADY_SETTLED`, anything else `OUTCOME_UNKNOWN`. New pure helpers `pay_invoice_tx`, `pay_invoice_doc_problem` and `pay_invoice_funds_problem`, ported from `@varnir/chain-client` and pinned by the new shared `pay-invoice.json` vectors (run `./copy-vectors.sh` before `cargo test`; exact-count guard: 3 builds, 41 checks). `send` and its routing are unchanged. Not yet proven live: the ledger switch for this entry is off, so the ledger refuses a payment until it is turned on.

### Changed: open-invoice helpers keep a reserved entry

- `open_invoices_of` / `next_free_invoice_amount` keep a wallet index entry that carries `reserved` (a held `payinvoice` payment) past its expiry, and an entry without a string `invoiceId` is not taken, as `Varnir.Invoices` `openIndexOf` and `@varnir/chain-client` do. A listed entry names its hold. Five new shared `nextFree` vectors pin the rule.

### Changed: the cancel of a held invoice payment names its wallet

- `Client::cancel_held_transfer` names the invoice's wallet as `$o.wallet` when the hold is a held ledger payment of an invoice (`Varnir.CryptoTransfer` `payinvoice`: the hold stream's `invoice.wallet`), which the contract requires so the invoice's reservation is cleared; any other hold's cancel is unchanged. New helper `held_invoice_wallet`. Ported from `@varnir/chain-client`. Speed-up of such a hold is refused (next entry). Paying an invoice from a balance is not live (contract switch off). Not yet proven live.
- `Client::speed_up_transfer` of a held ledger payment of an invoice (`Varnir.CryptoTransfer` `payinvoice`: the hold stream records `invoice`) is refused with `VALIDATION` before anything is signed or any code attempt is spent: its release needs the invoice's streams (`$o.wallet`, `$o.invoice`, and `$o.invoiceTenant` for a tenancy invoice), which this call does not name. Wait for the hold to end, or cancel it with `cancel_held_transfer`. Any other hold's speed-up is unchanged. Not yet proven live.

### Changed (breaking): invoices are created on the ledger

- `Client::create_invoice(&NewInvoice) -> Result<Invoice, VarnirError>` now builds, signs and sends a `Varnir.Invoices` `create` locally (own owner key, the same `submit` as `send`), then registers the display copy with the scanner (`POST /api/invoices` with `ledgerInvoiceId`). `NewInvoice` is `{ name, amount, chain | wallet_id, currency, new_wallet, key_method, expires_at | expires_in, on_amount_taken: OnAmountTaken, description, reference, callback_url, fixed_expire_at }`. It reuses a wallet the account already owns, declines an amount already open on the wallet and names the next free one (`VarnirError::next_free_amount`; `OnAmountTaken::NextFree` opts in to using it, with `Invoice::amount_adjusted`), and returns `Invoice { id, path, url, wallets, address, chain, token, amount, raw_amount, amount_adjusted, wallet_id, expires_at, umid, registered, registration_error }`. A tenancy member gets `TENANT_NEEDS_GATEWAY`. No new error codes.
- `fixed_expire_at` is the retry token and the expiry (the full rules are on `create_invoice`): the lookup scans every candidate wallet's open entries for the account's own invoice with that expiry, a call with a token never claims a wallet, an unreadable wallet or invoice is `OUTCOME_UNKNOWN`, a token in the past is lookup only (a miss is `OUTCOME_UNKNOWN` until token + 25 minutes + 60 seconds, then `NOT_FOUND`), and `expires_at` with a token is `VALIDATION`.
- The next free amount named in an `INVOICE_AMOUNT_TAKEN` message is one node's word and is never followed or reported: on a clean clash the SDK re-reads the wallet (quorum) and works the amount out with its own `next_free_invoice_amount`; `NextFree` follows it only if it is above the current amount and at most 50 units above the asked one, and `VarnirError::next_free_amount()` is that local value (set only where the SDK computed it, never parsed from a node's message text, so a quoted number inside another error is ignored).
- The pay-to address and wallet of a created invoice come from the wallet's agreed ledger state, not the gateway's wallet listing: a candidate whose ledger state is not owned by this identity, names no address, shows another address than the listing, or is on another network is skipped (and one that cannot be read is not used).
- "Agreed read" is only as strong as `ClientOptions::node_read_quorum` (default 1: one node's word); use at least 2 for agreement. The invoice reads (wallet owner, address and network, the clash recompute, the retry lookup) never use the gateway fallback, whatever `node_read_gateway_fallback` says. A read that failed is never taken for an absent, unusable or foreign stream: with a retry token it is `OUTCOME_UNKNOWN`, without one a retryable `NODE_UNREACHABLE`, and nothing is signed or claimed; `NOT_FOUND` is only a quorum agreeing the stream is absent. A freshly claimed wallet is re-read (the created-stream backoff) until the ledger shows it as this identity's with the claimed address, else a retryable error carrying `wallet_id`. A pre-sign next-free adjustment is bounded like the post-refusal one (above the current amount, at most 50 units above the asked one, 30 digits).
- New: `Client::cancel_invoice(id, fixed_expire_at)` (`Varnir.Invoices` `cancel`), `Client::register_invoice`, `InvoiceCancel`, `OnAmountTaken`, `ClientOptions::invoices_contract` (testnet `6957783681f591c5c85421bc778c483d9ffbdfb6cd4e8150adf3f61a0606a32e`; without one `create_invoice` fails `VALIDATION` naming it), `VarnirError::next_free_amount()` and `VarnirError::wallet_id()` (accessors over the boxed `VarnirError::invoice`; the wallet a failing `create_invoice` call had claimed), and the pure helpers in `varnir_sdk::invoices` (`invoice_create_tx`, `invoice_cancel_tx`, `invoice_id_of`, `invoice_index_key`, `next_free_invoice_amount`, `parse_invoice_amount_taken`, ...). Amounts stay decimal strings: the shared vectors carry 2^128 - 1 and the amount after it. Pinned by the new shared `invoices.json` vectors (run `./copy-vectors.sh` before `cargo test`; it copies them in; the signed bytes are compared as exact strings).
- Invoice hardening (security reviews): the token's address and decimals, which are signed into the invoice, are read from the token registry stream through the agreed invoice read (never the gateway): unreadable is a retryable `NODE_UNREACHABLE` with nothing signed, a disabled token is refused, decimals above 36 are no scale, an ambiguous symbol is an error. Outside the testnet's invoices contract the invoice reads need at least 2 agreeing nodes (`max(node_read_quorum, 2)`) and `create_invoice` / `cancel_invoice` fail `VALIDATION` up front when fewer `ledger_nodes` are configured; new `ClientOptions::allow_single_node_invoice_reads` is the explicit opt-in for a private dev or test ledger (the struct has a new public field: use `ClientOptions::new`). A create without a retry token where every node fails on the submit is `OUTCOME_UNKNOWN` (check `list_invoices()`, do not retry blindly), no longer a retryable `NODE_UNREACHABLE`. A token in the past with a short `expires_in` runs the lookup-only path instead of failing `VALIDATION`. A listed wallet the nodes agree does not exist stays `OUTCOME_UNKNOWN` during a retry scan. A miss under a past retry token is `NOT_FOUND` meaning only "no OPEN invoice exists under this token" (it may have been paid, cancelled or expired since): the messages no longer say nothing was committed or that a new token is safe; check `list_invoices` first.
- **Renamed:** the old scanner-only call is `Client::create_scanner_invoice(&NewScannerInvoice) -> ScannerInvoice` (the old `NewInvoice` fields `wallet_ids` / `new_wallets`, the old `Invoice` result), for a network whose scanner has not moved invoices onto the ledger. Its request vector is unchanged.
- **Breaking, in semver terms:** `ClientOptions` and `VarnirError` are structs with public fields and no `Default`, so the new fields (`invoices_contract`; `invoice`) break code that builds them as struct literals or destructures them without `..`. Use `ClientOptions::new`. The next release is a 0.x minor bump.

### Added: ledger invoice follow-ups (not yet proven live)

- **Transaction Exists on a create.** A retry with the same `fixed_expire_at` rebuilds a byte-identical create, which the ledger refuses as `Transaction Exists`. With the token, the SDK re-reads the wallet (the retry lookup) and, on a miss, reads the invoice named by the entry's umid (`sha256` of the `$tx` bytes sent, and of the whole entry as sent: both build rules, `entry_umid_candidates`): this identity's on this wallet and open, it is returned and registered; paid, cancelled or expired, `ALREADY_SETTLED` with the new `VarnirError::invoice_id()` (a new `InvoiceErrorDetails::invoice_id` field); anything else `OUTCOME_UNKNOWN`. The same lookup follows a `Transaction Exists` refusal after a transport failure. Without a token it is `OUTCOME_UNKNOWN`, never `CONTRACT_REJECTED`. Behaviour change: a retry after the first invoice was paid, cancelled or expired no longer makes a second invoice under the same token when its rebuilt create is identical (same token, wallet and amount; classical keys at any build, every key at Activeledger build 51103 or more); below 51103 with a post-quantum key, or when the retry picks another wallet or amount, a second invoice is possible.
- **Wording.** An error raised after a signed create was refused (no usable wallet, an unreadable wallet, a claimed wallet not yet visible) says "Every create this call signed was refused, so nothing was committed." instead of "Nothing was signed."
- **Member-signed tenancy invoices**. A member of a tenancy in `membership` signing whose current invoice fee rule has `memberSigned: true` gets a tenancy invoice: `$i.owner.tenant` with the terms that apply now, the shard as an unsigned `$o.tenant`, `$r.tenant`, sent through the tenancy family's entry node; `Invoice::tenant` (new `InvoiceTenant`) names it. Any other tenancy is `TENANT_NEEDS_GATEWAY` before signing (its gateway path is not in this SDK). New pure helpers `invoice_terms_for`, `invoice_create_tx_member_signed`, `InvoiceFees`, `InvoiceFeeTerms`, `InvoiceTenantTag`. A wallet carrying the creator's own tenancy's deposit fee is usable for it.
- **Deposit minimum.** `create_invoice` refuses an amount below the asset's published deposit minimum (`@varnir/network-codes` defaults; stablecoins by symbol at one whole unit; other tokens and non-EVM/Tron networks not gated) with `VALIDATION` before a wallet is listed or claimed and before anything is signed (a named wallet id and the token registry are read first); `ledger_invoice_minimum_problem` is the check alone.
- Pinned by the new shared `invoices-followups.json` vectors (copied in by `./copy-vectors.sh`). Breaking in semver terms: `Invoice` and `InvoiceErrorDetails` have new public fields.

### Added: the tenant deposit fee

- `tenant::quote_deposit_fee`, `tenant::deposit_fee_charged` and `tenant::parse_deposit_fee_rule` (src/tenant.rs): the tenant deposit fee on one credited amount (max(floor(amount x bps / 10000), min), plus the activation on a wallet's first credited deposit, never more than half the amount), what the ledger charges (the lower of the wallet's `depositFeeRule` snapshot and the tenant's current rule clamped to Varnir's ceiling; the snapshot only on a wallet of the rule's tenant, the activation derived from the wallet: its snapshot row has one and `depositFeeActivated` is unset; a hex token looked up in lower case; a malformed row is no row), and reading the snapshot off a wallet's state. Pinned by the shared `deposit-fee.json` vectors.

### Added: payout status "Awaiting refund" (2026-11-23)

- `payout_status_with_refund(status, outcome, kind, hold, refund_at)`: a payout the network refused at the gas estimate reads "Awaiting refund" until its refund time, then "Failed — refunded" with the same reason; one that went through after all reads "Confirmed". `payout_status` is unchanged. Shared `core.json` vectors.

### Changed: the bundled network registry (2026-11-18)

- `src/networks.json` is regenerated from `@varnir/network-codes`. Ethereum Sepolia: `https://0xrpc.io/sep` (it stopped at the 2026-11-18 fork) is dropped from both lists; `publicRpcUrls` is now publicnode, nodies, `https://ethereum-sepolia-rpc.blockreq.com` (added), and `scanner.rpcUrls` is publicnode, `https://ethereum-sepolia-rpc.blockreq.com` (added), `https://11155111.rpc.thirdweb.com` (added). Arbitrum Sepolia and Polygon Amoy gain a third, last `scanner.rpcUrls` entry: `https://421614.rpc.thirdweb.com` and `https://80002.rpc.thirdweb.com`.

### Changed (breaking): public structs gain public fields

None of these structs is `#[non_exhaustive]`, so code that builds one as a struct literal, field by field, no longer
compiles until it names the new fields (reading the fields, or building through the SDK, is unaffected):

- `TransferProposal`: `tenant_fee_shard`, `tenant_fee` (tag-free fees, R2 and M-B) and `invoice` (M-B). The SDK builds
  this struct itself from the ledger's proposal; only code that constructs one by hand (a test double, say) is hit.
- `SendResult`: `tenant` (W2 and tag-free fees).
- `VarnirError`: `invoice`.
- `ClientOptions`: `invoices_contract`, `allow_single_node_invoice_reads` (use `ClientOptions::new`, as before).
- `Invoice` and `NewInvoice`: the ledger-invoice fields listed under "invoices are created on the ledger" above.

`#[non_exhaustive]` was not added in this release: it would itself break every struct literal outside the crate,
including the ones a caller writes for `ClientOptions` and `NewInvoice` today.

### Removed (breaking)

- Removed: `consolidate()` (the gateway route was removed; consolidation runs inside the gateway)

### Fixed

- The client's memory of held transfers no longer grows without bound in a long-running process, as in the reference. `wait_for_transfer` drops an entry when it sees the hold released, and `speed_up_transfer` (on release) and `cancel_held_transfer` drop the one they act on; entries older than a hold lasts (24 h) are evicted on the next insert; at most 1,000 are kept, oldest first. Forgetting a hold is a direct lookup, not a scan. A hold that `wait_for_transfer` sees cancelled elsewhere is still remembered (until it ages out), so a repeat `wait_for_transfer` still rejects at once. No public API change.
- The recovery record read (`get_recovery`, `get_recovery_config`, and the record `submit_recovery_codes`, `finalize_recovery` and `expire_recovery` read first) moves on to the next gateway on ANY non-2xx, through `Transport::get_checked`, as the reference and the other SDKs do. It stopped at the first gateway's 403, 404 or 429 (a proxy or WAF answering for a gateway), so one such gateway hid a record the next would have returned. It fails only when every gateway did. A custom `Transport` that does not override `get_checked` keeps its single-attempt behaviour. Pinned by new `results.json` cases (a record after a 404, after a 500, after a 403 and a 429; all four 404).
- A recovery record whose `target` is an empty string is no record, as the reference now reads it: `get_recovery` answers `None` and the session methods return `NotFound`. Pinned by two new `results.json` cases.
- The read error behind a session method's `NodeUnreachable` is still carried as text only. `VarnirError` is a public struct with all-public fields deriving `Clone`, `PartialEq` and `Eq`: any new field, private or public, breaks callers that build or destructure it, and a boxed source error is neither `Clone` nor `Eq`. Left for the next breaking release.

- `submit_recovery_codes`, `finalize_recovery` and `expire_recovery` no longer read an unreadable recovery record as a missing one. A missing record stays `NotFound`; a read that failed is `NodeUnreachable`, retryable, with the read error's text in the message (`VarnirError` has no source field, and adding one would break struct literals). Nothing is signed or sent in either case. `get_recovery` itself is unchanged: it still answers `None` for any failure. Pinned by nine new `results.json` cases.

## 0.9.0 - 2026-11-12

### SDK parity wave 1

Everything the TypeScript reference had that this crate lacked, held to the
shared vectors: every `requests.json` method is now driven (`NOT_DRIVEN` is
empty) and the new `tests/results.rs` runs all 60 `results.json` cases.

- **Breaking (semver).** `ClientOptions` has no `Default`, so the four new fields (`recovery_contract`, `tenants_contract`, `plans_contract`, `plans_config`) break every existing struct literal: add them (`None` where unused). Together with the `get_balances` and error changes, the next release must be a 0.x minor bump (0.1.0 -> 0.2.0), not a patch.
- **Order book:** `get_order_book`, and every book read behind `send`,
  `transfer_on_ledger`, `create_order`, `build_swap`, `market_order` and
  `propose_order`, reads `GET /book/orders` first and falls back to
  `GET /orders` when that answer is not a list.
- **Balances (breaking):** `get_balances` returns `Vec<Balance>` (chain,
  token, symbol, raw, amount, decimals, reserved, available, reserved_known,
  held) instead of the identity stream. The phantom-order guard no longer
  counts an approved order's give twice.
- **Holds:** `holds` module; `SendResult::hold` (new field); hold methods,
  `wait_for_transfer` with `WITHDRAWAL_HELD`, the client's memory of holds
  by umid; hold refusals classified.
- **Approved orders:** `orders` module (`place_order`, `propose_order`,
  `approve_order`, `void_order_proposal`, `release_order_hold`, ...);
  `post_order` now surfaces `PLAN_LIMIT` and `TREASURY_GATED`
  (`APPROVAL_REQUIRED`) refusals.
- **Wallet check:** `wallet_check` module, with typed `CHECK_*` errors carrying
  `VarnirError::wallet_check`.
- **Social recovery:** (breaking: new `ClientOptions` field) `recovery` module, `ClientOptions::recovery_contract`.
- **Keys:** `add_key_with(AddKeyOptions)`; `use_api_key` / `use_own_key`
  (invoices and webhooks sign with the attached key; the payout-speed record
  and wallet checks always sign with the own key).
- **Tenants:** (breaking: new `ClientOptions` field) `leave_tenant`, `ClientOptions::tenants_contract`.
- **Helpers:** `helpers` module, pinned by `core.json`.
- **Errors (breaking for exhaustive matches and struct literals):** new
  `ErrorCode` variants (`WITHDRAWAL_HELD`, `HOLD_*`, `CHECK_*` and the other
  wallet-check codes); `VarnirError` gains `hold` and `wallet_check`.
- **Transport:** `Transport::send_with_headers` (default provided).
- `ClientOptions` gains `plans_contract` and `plans_config` (breaking, see above).

### Node reads default to one node

- `ClientOptions::node_read_quorum` and `DEFAULT_NODE_READ_QUORUM` now default
  to 1 (was 2), matching `@varnir/chain-client`. Nodes are asked one at a time
  in `ledger_nodes` order; the first request names every id, later ones only
  the ids still unanswered. A node's usable answer (including "not found") is
  believed and no other node is asked; a node with none (transport failure,
  timeout, non-2xx, over the caps, non-JSON, locked, no string `_rev`, a
  document that cannot be canonicalised) falls through to the next. All
  failing is `TENANT_READ_FAILED`: "none of the <n> ledger nodes gave a usable
  answer (node 1: ...; node 2: ...)".
- `node_read_quorum` >= 2 is strict mode, unchanged. Any whole number >= 1 is
  accepted; 0 is refused (`Client::new`, `read_streams_from_nodes`) before any
  request.
- `tests/tenant_tag.rs` runs 69 `nodeReads` vectors (49 strict, 20 single-node
  with their ordered `requests`); older tests that relied on the default now
  set quorum 2.

### Hostile node replies (round 3)

- Node replies are parsed by the SDK's own strict RFC 8259 parser
  (`src/reply.rs`), on the reader thread, and the answers for every id are
  worked out and the tree dropped there. A document deeper than the limit is
  checked iteratively and never built, so no depth (4000 or 100 000 levels)
  can reach the caller's stack; level 512 is accepted and 513 gives no answer
  for that id (reply array level 0, state level 1).
- A number that overflows (`1e999`) or a lone surrogate (`"\ud800"`) no longer
  silences the node for every id: the first silences that node for that id
  only, the second is kept (strings are compared as UTF-16). Text that is not
  JSON (`NaN`, `+1`, `.5`, `1.`, `01`, a trailing comma) still silences the
  node for every id. Duplicate keys: the last wins.
- The document a read returns is derived from what was compared: numbers come
  back as the double the agreement used (`9007199254740993` returns as
  `9007199254740992`). A lone surrogate in a returned document is U+FFFD (a
  Rust `String` cannot hold it); the agreement key keeps it exact.
- Resources: `HttpTransport::send_to_node` reads the body through an 8 MB cap
  and its request timeout is a total deadline that closes the connection. A
  custom `Transport` that ignores `request.timeout` leaves its reader thread
  behind until its call returns; at most 256 such threads exist process-wide,
  after which further nodes give no answer at once. `catch_unwind` is the guard
  against a panicking transport; it is a no-op under `panic = "abort"`.
- `canonical_json` returns `Result` (VALIDATION for depth past 512 or a number
  JSON cannot carry). `read_streams_from_nodes` takes `&Arc<dyn Transport>`;
  `Client` holds its transport as an `Arc` internally.
- `serde_json` now needs only the `float_roundtrip` feature (`unbounded_depth`
  is gone from the library; tests enable it themselves). Features unify across
  a dependency graph, so `float_roundtrip` makes float parsing in a downstream
  binary slower and correctly rounded.
- `tests/tenant_tag.rs` drives all 49 node-read cases and 26 builds with exact
  count guards; `tests/node_read_resources.rs` and `tests/node_read_limit.rs`
  are the resource tests.

### Added

- `Client::transfer_on_ledger_for_tenant`: a tenant MEMBER's tagged transfer
  (`membership` signing), built and sent to the ledger nodes by the SDK itself
  with no tenant gateway. It reads the tenant master, a sub-tenant's parent and
  this identity's own `tm` record from the public nodes, builds the `$tx` byte
  for byte as the tenant gateway's `/v1/prepare` does
  (`tenant::build_membership_transfer`), signs it with the member's key only,
  and enters it at the tenant family's node (`tenant::entry_node_order`,
  rendezvous hashing over the position in `ClientOptions::ledger_nodes`),
  re-sending a lock refusal up to four times. Returns
  `TenantTransfer { result, shard_id, quote }`. `leaveTenant` is not ported:
  the TypeScript reference has none and the port spec does not cover one.
- Quorum node reads: `tenant::read_streams_from_nodes` posts
  `{"$streams": [...]}` to `/a/stream` on every node at once and accepts a
  stream only when at least `ClientOptions::node_read_quorum` (default 2, at
  least 2, refused by `Client::new` otherwise) nodes return the same state; the
  gateways are used only with `ClientOptions::node_read_gateway_fallback`.
- Four error codes, raised by the SDK before anything is signed:
  `TENANT_NOT_MEMBER`, `TENANT_MEMBERSHIP_EXPIRED`, `TENANT_NEEDS_GATEWAY`,
  `TENANT_READ_FAILED` (`ErrorCode::Tenant*`; the last is `retryable`).
- `Transport::send_to_node` (one request to one named node, no failover). The
  default refuses, so an existing custom `Transport` still compiles.
- `ClientOptions` gains `ledger_nodes`, `node_read_quorum` and
  `node_read_gateway_fallback`: code that builds `ClientOptions` with a struct
  literal rather than `ClientOptions::new` must name them. `ErrorCode` gains
  four variants: an exhaustive `match` on it needs arms for them.
- `tests/tenant_tag.rs` runs `tests/vectors/tenant-tag.json` (26 builds, byte
  for byte; 49 node-read cases) and the client paths against a stubbed
  transport. `copy-vectors.sh` copies the new vector file in.

- `NewInvoice::new_wallets` (`Option<NewInvoiceWallets { chains, key_method }>`)
  gives an invoice its own brand-new wallets: one per distinct chain, all
  claimed and assigned in ONE AssignOwner transaction (`$o` names `wallet`,
  `wallet2`, ... in chain order; `transactions::assign_owner_many`), then
  sent as the invoice's `walletIds` with
  `"newWallets": true` appended last. The created wallets come back on the
  new `Invoice::wallets` field. Give `wallet_ids` or `new_wallets`, not both.
  A native-coin invoice takes one chain only, refused before any wallet is
  created. Because `create_wallet` does not wait for the wallet index, a POST
  refused with "Every wallet must belong to this identity" is re-signed and
  retried (up to 10 times, 1.5 s apart), for new wallets only. Without
  `new_wallets` the request is unchanged. `Invoice` gaining a field breaks
  code that builds one with a struct literal.

- `create_wallet` and `new_wallets` retry an AssignOwner refused with "Key
  already assigned" (a pool wallet another caller took between the claim and
  the assignment): every wallet is claimed afresh and the transaction re-sent,
  up to three attempts in all. Any other refusal is returned at once.

- Bitcoin Signet (`btc-signet`), beside `btc-testnet4`: the Bitcoin address
  table knows it (the same format as testnet4: `tb1...`, P2PKH 0x6f, P2SH
  0xc4; mainnet and regtest addresses are refused on it), and it is on the
  testnet chain list, from the regenerated `networks.json` and vectors.

### Changed

- `HttpTransport` sends `User-Agent: varnir-sdk-rust/<version>` on every
  request. reqwest sends none, and the testnet nodes sit behind Cloudflare,
  which answers a request without one with 403 "error code: 1010".
- `create_wallet` asks the gateways one at a time and stops at the first that
  hands out a wallet (or refuses on the plan), instead of asking every
  gateway at once. New `Transport::send_each` does this; its default walks
  `send_all`, so a custom transport keeps working unchanged.
- `create_wallet` sends `?identity=<id>` on the pool claim, so the gateway can
  refuse an account already over its plan's wallet cap. That refusal
  (`code: "plan_limit"`) now fails at once with `ErrorCode::PlanLimit` (`PLAN_LIMIT`)
  and the gateway's own message, rather than asking the next gateway.

- `send()` now checks the destination for the requested network before the
  by-address lookup and before signing, and refuses with `VALIDATION` (nothing
  is looked up, signed or sent). Inputs now refused that were passed through
  before: a mixed-case EVM address with a bad EIP-55 checksum; an address with
  surrounding whitespace; an EVM address without `0x`; a Tron address in its
  42-hex `41...` form (only the `T...` base58check form is a destination);
  an upper-case 64-hex identity id (identity ids are lower-case); an identity
  id under `settlement` `l1` (it is a ledger target, not an L1 address); an
  address of the wrong family for the network (a Tron address on an EVM
  network, an EVM address on Tron or Bitcoin, a mainnet Bitcoin address on
  testnet4); and any network whose family has no destination rules (Solana
  today), which fails closed. A send with no destination is refused too where
  the type allows it. Core contract section 5.2.

### Changed (scanner API, no SDK code change)

- `createInvoice` with a native coin (`currency: "native"`), or a token that
  is not a USD stablecoin, now needs every wallet on ONE network: wallets on
  more than one network are refused with HTTP 400 ("An invoice in a native coin
  or a non-stablecoin token accepts wallets on that coin's network only.").
  Stablecoin invoices may still span networks. The scanner also accepts a
  `currencies` list (several USD stablecoins, each payable as the full amount),
  which this SDK does not send yet.

### Added

- Arbitrum Sepolia (`"arb-sepolia"`) is in the chain table.
- Polygon Amoy (`"polygon-amoy"`) is in the chain table.
- Base Sepolia (`"base-sepolia"`, its own ledger code) is in the chain table,
  from the regenerated `networks.json`.

## 0.1.0 - 2026-09-28

### Changed

- Activeledger's SDK now comes from crates.io (`activeledger = "=2.3.0"`), the
  same release the git tag named. 2.4.0 (docs only upstream) is not on
  crates.io yet.

### Fixed

- **A co-sign proposal behind a lagging read.** `send` / `transfer_on_ledger`
  decided "held or sent" by reading the streams the transaction created, and a
  not-found read meant "not a proposal". Under Activeledger v5's P2P commit the
  gateway can read a node that has not written the commit yet, so a held
  transfer was reported as sent. Every created stream is now re-read with
  backoff (six reads over ~7.75 s), pinned by the generated `readback.json`
  vectors. If one never appears, the call raises the new `OUTCOME_UNKNOWN` error
  code carrying the committed umid: the transaction committed and must not be
  resent.

- **`confirm_transfer` on a held on-ledger transfer.** The confirm named no recipient, so
  the contract had nobody to credit and the confirm failed in commit (engine
  1301). It now names the proposal's stored recipient stream on `$o.to` as
  `{"$stream": id}`, exactly as `@varnir/chain-client` does. The contract
  checks it and restores the wallet and address from the proposal. Pinned by
  the `confirmTransfer.heldTransfer` request vector. `TransferProposal` gains `entry` and `recipient` (`ProposalRecipient`); `transactions::confirm_transfer` takes the recipient stream.
- A transfer proposal raised before the ledger stored a recipient is refused
  with `VALIDATION` ("proposal predates recipient storage; void and
  resubmit") before anything is sent.
- Needs the matching Varnir.CryptoTransfer deploy.
