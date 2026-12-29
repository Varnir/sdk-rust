//! The Varnir SDK for Rust.
//!
//! It implements no cryptography. Signing, key handling, canonical JSON and
//! transaction submission all come from [Activeledger's own Rust SDK], exactly
//! as `@varnir/chain-client` depends on `@activeledger/sdk-node`. What lives
//! here is the Varnir-specific half: amounts, networks, the error taxonomy,
//! the identity hash, the transaction shapes, and the client over them.
//!
//! # Falcon-512, and what it does and does not stop
//!
//! Activeledger's Rust SDK signs with ML-DSA-65 and secp256k1, not with
//! Falcon-512. Falcon is Varnir's client-side DEFAULT, not a requirement of
//! the ledger - the onboard transaction names its own key type in
//! `$i.otk.type` - so the limit is narrower than it first looks:
//!
//! - **Cannot:** act for an identity whose OWNER key is Falcon-512. Such a
//!   key is refused when the client is constructed, not at the first
//!   signature.
//! - **Can:** generate a key, onboard a brand-new identity, recover one from
//!   its phrase, and act as a scoped key on somebody else's identity -
//!   provided the key is `ml-dsa-65` or `secp256k1`.
//!
//! [`keys::generate_key`] therefore defaults to `ml-dsa-65` rather than to
//! Falcon as the TypeScript and Kotlin SDKs do: a default that handed back a
//! key this client then refuses would be worse than a different default.
//!
//! # Scope
//!
//! The full client surface of `@varnir/chain-client`: identity and stream
//! reads, derived balances, the money path, keys with roles, scopes and
//! spend policies, treasury proposals, new-recipient holds
//! ([`holds`]), L1 wallets, the exchange (orders, fills, matches, swaps,
//! approved orders in [`orders`]), commerce (invoices, webhooks), wallet
//! checks ([`wallet_check`]), social recovery ([`recovery`]), leaving a
//! tenant, and the shared pure helpers ([`helpers`]) - plus
//! [`webhooks::verify_webhook_signature`], which a webhook RECEIVER uses with
//! only the signing secret and no client.
//!
//! What each method SENDS is pinned by `tests/vectors/requests.json`,
//! recorded from the reference client, and what it COMPUTES by
//! `tests/vectors/core.json`. Two earlier ports shipped an endpoint that
//! does not exist because their tests only checked responses.
//!
//! NOT covered, stated plainly rather than implied - an SDK that claims
//! parity it does not have costs someone an afternoon:
//!
//! - generating a recovery PHRASE. Nothing upstream does, in any language;
//!   [`keys::derive_key_pair_from_phrase`] recovers from one.
//! - an identity created before `@varnir/signing` dropped its own derivations
//!   for upstream's. Same twelve words, different identity, nothing raised -
//!   see [`keys::derive_key_pair_from_phrase`]. A private key is unaffected;
//!   only a words-only backup is.
//!
//! [Activeledger's own Rust SDK]: https://github.com/activeledger/SDK-Rust

pub mod address;
pub mod amounts;
pub mod bitcoin;
pub mod client;
pub mod commerce;
pub mod errors;
pub mod exchange;
pub mod helpers;
pub mod holds;
pub mod invoices;
pub mod json;
pub mod keys;
pub mod networks;
pub mod orders;
#[cfg(test)]
mod pay_invoice_mb_tests;
#[cfg(test)]
mod recovery_tests;
pub mod recovery;
mod reply;
pub mod signing;
pub mod tag_free_switch;
pub mod tenant;
pub mod transactions;
pub mod transport;
pub mod wallet_check;
pub mod webhooks;

pub use address::{assert_valid_l1_address, is_valid_l1_address, l1_address_problem};
pub use amounts::{from_raw, to_raw};
pub use bitcoin::{decode_btc_address, is_valid_btc_address, normalise_btc_address, BtcAddress};
pub use client::{
    is_identity_id, normalise_token_address, AddKeyOptions, AddKeyRole, ApprovalThreshold, AssetRule, Balance,
    Client, ClientOptions, DepositState, DepositStatus, KeyRole, L1Lookup, LeaveTenant, LedgerKey,
    PayoutSpeed, PendingApproval, PendingApprovalWatch, ProposalInvoice, ProposalRecipient, SendResult, Settlement, SettledOn,
    SpendPolicy, Token, TransferProposal, Wallet, WalletL1Balance, NATIVE_TOKEN_KEY, PAYOUT_SPEEDS,
};
pub use commerce::{
    AsMember, Invoice, InvoiceCancel, InvoiceTenant, PaidInvoice, PaidInvoiceShards, PayInvoiceOptions, InvoiceRecord, NewInvoice, NewInvoiceWallets, NewScannerInvoice, OnAmountTaken,
    ScannerInvoice, WebhookSettings,
};
pub use invoices::{
    entry_umid_candidates, invoice_cancel_tx, invoice_create_tx, invoice_create_tx_member_signed, invoice_id_of,
    invoice_index_key, invoice_terms_for, invoice_token, ledger_invoice_minimum_problem, next_free_invoice_amount,
    open_invoices_of, parse_invoice_amount_taken, pay_invoice_doc_problem, pay_invoice_funds_problem, pay_invoice_tx,
    build_member_pay_invoice, invoice_creator_shard, invoice_service_fee, invoice_tenancy_of, invoice_unpriceable,
    pay_invoice_approval_problem, pay_invoice_approval_problem_with, pay_invoice_doc_problem_tenancy, pay_invoice_funds_problem_with_fee,
    pay_invoice_member_here_problem, pay_invoice_payer_tenancy, pay_invoice_tx_for_tenancy,
    InvoiceFeeTerms, MemberPayInvoice, PayInvoiceApprovalOptions, PayInvoiceFields, PayInvoiceKey, PayInvoiceKind, PayInvoiceRefusal, PayerTenancy, InvoiceFees,
    InvoiceTenantTag, INVOICE_DEFAULT_TTL_MS,
};
pub use errors::{classify_rejection, parse_held_until, parse_repeat_refusal, ErrorCode, HeldPayment, InvoiceErrorDetails, LedgerAnswer, VarnirError};
pub use helpers::{
    advanced_offered_on, find_lookalike, markets_access_message, membership_master_of, parse_plan_limit,
    payout_status, payout_status_with_refund, plan_limit_message, sign_message, signed_message_problem,
    signed_message_text, verify_message,
    Lookalike, LookalikeLevel, PayoutStatusView, PlanLimitRefusal, MAX_SIGNED_MESSAGE_BYTES, SIGNED_MESSAGE_PREFIX,
};
pub use holds::{
    HoldKind, HoldSettingChange, LearnedAddresses, SpeedUp, TransferHold, TransferHoldState, WaitOptions,
    WithdrawalHoldSetting,
};
pub use orders::{
    order_needs_approval, ApprovedOrder, AwaitingApprovalOrder, OrderProposal, PendingOrderApproval, PlacedOrder,
    ProposedOrder,
};
pub use recovery::{
    acknowledged_guardians, effective_recovery_config, is_recovery_configured, is_recovery_protected,
    recovery_acknowledge_input, recovery_approve_input, recovery_bond_input, recovery_bond_split, recovery_cancel_input,
    recovery_carry_keys_hash, recovery_disable_input, recovery_epoch_of, recovery_expire_input, recovery_finalize_input,
    recovery_ids, recovery_refusal, recovery_refusal_of, recovery_release_bond_input, recovery_setup_input, recovery_sha256,
    recovery_start_input, recovery_tx_body, recovery_update_input, RecoveryAckExpectation,
    RecoveryApproveArgs, RecoveryApproveStatement, RecoveryGuardianSet, RecoveryIo, RecoveryRefusal, RecoveryRefusalKind,
    RecoveryStart, RecoveryUpdate, RECOVERY_REFUSALS,
};
pub use wallet_check::{
    CheckChain, CheckDepth, CheckSize, CheckWalletOptions, CheckWalletProgress, QuoteWalletCheckOptions,
    WalletCheckErrorDetails, WalletCheckPage, WalletCheckQuote, WalletCheckResult, WalletCheckRetry,
    WalletCheckShare, WalletCheckSummary, WALLET_CHECK_DISCLAIMER,
};
pub use exchange::{
    MarketOrderResult, Order, OrderBookEntry, OrderLeg, SignedOrder, SwapLeg, SwapTx,
};
pub use keys::{
    compute_identity, derive_key_pair_from_phrase, generate_key, key_type_of, on_wire_public_key,
    KeyPair, FALCON_512, ML_DSA_65, SECP256K1,
};
pub use networks::{chain_config, network_family, to_ledger_code, Chain};
pub use signing::{sign_payload, verify_payload};
pub use tag_free_switch::{clear_tag_free_switch_cache, read_tag_free_fees_on_from_nodes};
pub use tenant::{
    TenantTransfer,
    build_membership_transfer, canonical_json, entry_node_order, read_streams_from_nodes, MembershipTransfer,
    MembershipTransferInput, NodeReadResult, TenantQuote, DEFAULT_NODE_READ_QUORUM, DEFAULT_NODE_READ_TIMEOUT,
    MAX_CANONICAL_DEPTH, fee_bound_shape, identity_tenancy, is_switch_off_tag_refusal, membership_tenancy_id,
    proposal_escrow_shard, SWITCH_OFF_TAG_REFUSALS,
    build_member_withdrawal, quote_member_fee, MemberFee, MemberWithdrawal, MemberWithdrawalInput, TenantFee,
    TenantFeeQuote,
};
pub use transactions::{Leg, ProposalRequest};
pub use transport::{Base, HttpTransport, Request, Response, Transport, Verb};
pub use webhooks::{
    verify_webhook_request, verify_webhook_signature, WEBHOOK_SIGNATURE_HEADER,
    WEBHOOK_TIMESTAMP_HEADER, WEBHOOK_TOLERANCE_SECONDS,
};
