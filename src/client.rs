//! The client: one identity, one deployment.
//!
//! Every write is signed in this process with the key the client holds, and
//! the signed bytes are what goes on the wire - no private key is ever sent
//! anywhere, including to Varnir.
//!
//! Two hosts, and the difference is not cosmetic. Ledger reads and signed
//! transactions go to the GATEWAY list; invoices, wallets and webhooks go to
//! Varnir's own API, which is a single origin. A client with no
//! [`ClientOptions::api_base_url`] refuses the second group by name rather
//! than sending `/api/...` to a gateway and reporting a 404.
//!
//! The exchange surface lives in [`crate::exchange`] and the commerce surface
//! in [`crate::commerce`]; both are `impl Client` blocks on this same type.

use activeledger::canonical::{Object, Value};
use sha2::{Digest, Sha256};

use crate::errors::ErrorCode;
use crate::keys::{self, FALCON_512, ML_DSA_65};
use crate::networks::{chain_config, Chain};
use crate::signing::sign_payload;
use crate::transactions::{self, Leg, ProposalRequest};
use crate::transport::{read_ledger_response, Base, HttpTransport, LedgerReceipt, Request, Transport, Verb};
use crate::VarnirError;

/// The partition a chain's own coin lives under, as opposed to a token.
pub const NATIVE_TOKEN_KEY: &str = "#native";

/// How far ahead `$expire` is stamped by default: three minutes, matching the
/// reference client and minigate's own `Chain.getExpire`. A transaction the
/// network is slow to see should lapse rather than land late.
pub const DEFAULT_EXPIRE_AFTER_MS: i64 = 3 * 60 * 1000;

/// The route tag the scanner's `POST /api/withdrawals/speed` verifies
/// (the scanner's send-speed.ts's WITHDRAWAL_SPEED_ROUTE_TAG). A
/// fixed literal, like every other signed route's, never derived from a URL.
const WITHDRAWAL_SPEED_ROUTE_TAG: &str = "POST /api/withdrawals/speed";

/// Per-attempt timeout on the speed record, so a hung API cannot hang `send`.
const WITHDRAWAL_SPEED_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long the speed record waits before its one retry.
const WITHDRAWAL_SPEED_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(2);

/// Backoff between reads of a stream a transaction just created (see
/// [`Client::read_created_proposal`]): six reads over ~7.75 s.
const CREATED_STREAM_RETRY_DELAYS_MS: [u64; 5] = [250, 500, 1000, 2000, 4000];

/// How to build a [`Client`].
///
/// The contract ids have NO defaults. A wrong contract id is a transaction
/// sent to the wrong code, and guessing one would be worse than refusing: a
/// method that needs one it was not given fails naming the field to set.
pub struct ClientOptions {
    pub identity: String,
    pub private_key: String,
    /// The gateway list. Walked in order until one answers - more than one is
    /// the point, since a single unreachable host must not look like a
    /// rejected transaction. Signed transactions go here too.
    pub gateways: Vec<String>,
    /// Varnir's own API (scanner-web). Only the `/api/...` methods need it.
    pub api_base_url: Option<String>,
    pub namespace: String,
    /// Varnir.CryptoTransfer - send, transfer, confirm, void.
    pub transfer_contract: Option<String>,
    /// Varnir.Keys - add, remove, approval threshold.
    pub keys_contract: Option<String>,
    /// Varnir.Onboard - minting an identity from its first key. Only
    /// [`Client::onboard`] needs it.
    pub onboard_contract: Option<String>,
    /// Varnir.Swap - orders, fills, swaps.
    pub swap_contract: Option<String>,
    /// Varnir.AssignOwner - claiming an L1 wallet.
    pub assign_owner_contract: Option<String>,
    /// The token registry's own stream id.
    ///
    /// PER DEPLOYMENT, not a constant. It is a document the registry contract
    /// maintains, and a different Varnir deployment keeps its own - so a
    /// hardcoded id would silently read someone else's registry and scale
    /// amounts by the wrong decimals, on the money path.
    pub token_registry_stream: Option<String>,
    /// Varnir.Recovery - social recovery (setup, update, cancel, the
    /// recovery session). Testnet: `23e033bb...2ce79`.
    pub recovery_contract: Option<String>,
    /// Varnir.Tenants - only [`Client::leave_tenant`] needs it.
    pub tenants_contract: Option<String>,
    /// Varnir.Plans and its config stream (`varnir.plans.config`): the
    /// credit hold a wallet check signs. Both are needed by
    /// [`Client::check_wallet`]; the other wallet-check calls need neither.
    pub plans_contract: Option<String>,
    pub plans_config: Option<String>,
    /// Varnir.Invoices - [`Client::create_invoice`] and
    /// [`Client::cancel_invoice`], which build, sign and send the invoice on
    /// the ledger. Testnet: `6957783681f591c5c85421bc778c483d9ffbdfb6cd4e8150adf3f61a0606a32e`.
    /// Production has none today: `create_invoice` then refuses with
    /// `VALIDATION` and [`Client::create_scanner_invoice`] is the call to use.
    pub invoices_contract: Option<String>,
    /// Lets the invoice reads (pay-to address, next free amount, retry
    /// lookups, cancel) use `node_read_quorum` even when it is 1, off the
    /// testnet. Without it, only the testnet's Varnir.Invoices id
    /// (`6957783681f591c5c85421bc778c483d9ffbdfb6cd4e8150adf3f61a0606a32e`)
    /// may read from one node; any other contract needs at least 2 agreeing
    /// nodes, whatever `node_read_quorum` says. Only for a private dev or
    /// test ledger. An explicit signal, never guessed from host names.
    pub allow_single_node_invoice_reads: bool,
    /// Lets the social recovery reads (a guardian config, a record, the bond
    /// in force) use `node_read_quorum` even when it is 1. Without it they
    /// need at least 2 agreeing `ledger_nodes`. Only for a private dev or
    /// test ledger.
    pub allow_single_node_recovery_reads: bool,
    pub expire_after_ms: i64,
    /// The ledger nodes' own URLs (testnet: `https://node1-testnet.varnir.site`
    /// through `node4`), in the SAME ORDER on every client: the entry node for
    /// a tenant's writes is chosen by rendezvous hashing over a node's
    /// POSITION in this list. Used only by
    /// [`Client::transfer_on_ledger_for_tenant`] and social recovery
    /// ([`crate::recovery`], which sends to and reads from them only), for the quorum reads
    /// (`POST /a/stream`) and to send the transfer; everything else goes
    /// through `gateways`.
    pub ledger_nodes: Vec<String>,
    /// How many nodes must return the same state before a node read is
    /// accepted (strict mode at 2 or more). Default 1: one node, the first that gives a usable answer, with
    /// the next asked only when a node gives none. A whole number, at least 1
    /// (2 or more = strict: that many nodes must agree), or [`Client::new`]
    /// refuses.
    pub node_read_quorum: usize,
    /// When a node read reaches no quorum, read that stream once through the
    /// gateways (`GET /console/stream/<id>`) instead. Default `false`: with
    /// it off, no gateway is contacted on that path at all.
    pub node_read_gateway_fallback: bool,
    /// How requests are sent. The default is [`HttpTransport`] over
    /// `gateways` and `api_base_url`.
    pub transport: Option<Box<dyn Transport>>,
}

impl ClientOptions {
    pub fn new(identity: impl Into<String>, private_key: impl Into<String>) -> Self {
        Self {
            identity: identity.into(),
            private_key: private_key.into(),
            gateways: Vec::new(),
            api_base_url: None,
            namespace: "varnir".to_string(),
            transfer_contract: None,
            keys_contract: None,
            onboard_contract: None,
            swap_contract: None,
            assign_owner_contract: None,
            token_registry_stream: None,
            recovery_contract: None,
            tenants_contract: None,
            plans_contract: None,
            plans_config: None,
            invoices_contract: None,
            allow_single_node_invoice_reads: false,
            allow_single_node_recovery_reads: false,
            expire_after_ms: DEFAULT_EXPIRE_AFTER_MS,
            ledger_nodes: Vec::new(),
            node_read_quorum: crate::tenant::DEFAULT_NODE_READ_QUORUM,
            node_read_gateway_fallback: false,
            transport: None,
        }
    }
}

/// A client acting for exactly one identity.
pub struct Client {
    pub identity: String,
    /// This client's public key, in Varnir's own encoding: `0x`-hex for
    /// secp256k1, `<type>:<base64>` for a post-quantum key. It goes on the
    /// wire unchanged as `X-Varnir-Api-Key`, which is how the server resolves
    /// which primitive to verify with.
    pub public_key: String,
    pub(crate) private_key: String,
    pub(crate) transport: std::sync::Arc<dyn Transport>,
    pub(crate) namespace: String,
    pub(crate) transfer_contract: Option<String>,
    pub(crate) keys_contract: Option<String>,
    pub(crate) onboard_contract: Option<String>,
    pub(crate) swap_contract: Option<String>,
    pub(crate) assign_owner_contract: Option<String>,
    pub(crate) token_registry_stream: Option<String>,
    pub(crate) recovery_contract: Option<String>,
    pub(crate) tenants_contract: Option<String>,
    pub(crate) plans_contract: Option<String>,
    pub(crate) plans_config: Option<String>,
    pub(crate) invoices_contract: Option<String>,
    pub(crate) allow_single_node_invoice_reads: bool,
    pub(crate) allow_single_node_recovery_reads: bool,
    pub(crate) api_base_url: Option<String>,
    /// A separate key attached with [`Client::use_api_key`]: it signs the
    /// API calls that accept a scoped key (invoices, webhooks). `None` signs
    /// them with this client's own key.
    pub(crate) api_key: Option<keys::KeyPair>,
    /// Holds this client's own sends came back with, by umid - so
    /// [`Client::wait_for_transfer`] given only the umid still knows the
    /// payment is held. Filled only by a send that reported a hold, and
    /// bounded (see [`crate::holds::KnownHolds`]).
    pub(crate) known_holds: std::sync::Mutex<crate::holds::KnownHolds>,
    /// The pause between "hold placed" and "the backend sees it" retries of
    /// a wallet check. See [`Client::set_wallet_check_retry_delay`].
    pub(crate) wallet_check_retry_delay: std::time::Duration,
    pub(crate) expire_after_ms: i64,
    pub(crate) ledger_nodes: Vec<String>,
    pub(crate) node_read_quorum: usize,
    pub(crate) node_read_gateway_fallback: bool,
    /// Base wait before a lock-refused tenant transfer is re-sent. See
    /// [`Client::set_lock_retry_base_delay`].
    pub(crate) lock_retry_base_delay: std::time::Duration,
    /// A switch-off refusal of a self-added tenancy tag, remembered in memory
    /// (until when, and for which membership record) - tenant.rs.
    pub(crate) tag_free_off: std::sync::Mutex<Option<(std::time::Instant, String)>>,
    /// How long [`Client::record_withdrawal_speed`] waits before its one
    /// retry. See [`Client::set_withdrawal_speed_retry_delay`].
    pub(crate) withdrawal_speed_retry_delay: std::time::Duration,
    /// Pause before each retry of a new-wallets invoice the API refused
    /// while the wallet index lagged. See
    /// [`Client::set_new_wallet_invoice_retry_delay`].
    pub(crate) new_wallet_invoice_retry_delay: std::time::Duration,
    /// Pause before each retry of `register_invoice` while the scanner has
    /// not seen the new invoice yet. See
    /// [`Client::set_invoice_register_retry_delay`].
    pub(crate) invoice_register_retry_delay: std::time::Duration,
    /// Backoff between reads of a just-created stream. See
    /// [`Client::set_created_stream_retry_delays`].
    pub(crate) created_stream_retry_delays: Vec<std::time::Duration>,
}

impl Client {
    /// Builds a client, refusing anything it could not act correctly with.
    ///
    /// Falcon-512 is rejected HERE rather than at the first signature: a
    /// client that constructs and then fails every write has told the caller
    /// nothing at the point they could still choose a different key. Every
    /// method inherits this one check - none of them repeats it.
    pub fn new(options: ClientOptions) -> Result<Self, VarnirError> {
        if options.identity.trim().is_empty() {
            return Err(VarnirError::validation("an identity is required"));
        }
        if options.private_key.trim().is_empty() {
            return Err(VarnirError::validation("a private key is required"));
        }
        if keys::key_type_of(&options.private_key) == FALCON_512 {
            return Err(keys::falcon_unsupported("Client::new"));
        }
        if options.gateways.is_empty() && options.transport.is_none() {
            return Err(VarnirError::validation("at least one gateway URL is required"));
        }
        if options.node_read_quorum < 1 {
            return Err(VarnirError::validation(format!(
                "node_read_quorum must be a whole number of at least 1 (1 = one node, 2 or more = that many nodes must agree); got {}",
                options.node_read_quorum
            )));
        }

        let public_key = public_key_for_private_key(&options.private_key)?;
        let transport = match options.transport {
            Some(transport) => transport,
            None => Box::new(HttpTransport::new(
                options.gateways.clone(),
                options.api_base_url.clone(),
            )?) as Box<dyn Transport>,
        };

        Ok(Self {
            identity: options.identity,
            public_key,
            private_key: options.private_key,
            transport: std::sync::Arc::from(transport),
            namespace: options.namespace,
            transfer_contract: options.transfer_contract,
            keys_contract: options.keys_contract,
            onboard_contract: options.onboard_contract,
            swap_contract: options.swap_contract,
            assign_owner_contract: options.assign_owner_contract,
            token_registry_stream: options.token_registry_stream,
            recovery_contract: options.recovery_contract,
            tenants_contract: options.tenants_contract,
            plans_contract: options.plans_contract,
            plans_config: options.plans_config,
            invoices_contract: options.invoices_contract,
            allow_single_node_invoice_reads: options.allow_single_node_invoice_reads,
            allow_single_node_recovery_reads: options.allow_single_node_recovery_reads,
            api_base_url: options.api_base_url,
            api_key: None,
            known_holds: std::sync::Mutex::new(crate::holds::KnownHolds::default()),
            wallet_check_retry_delay: crate::wallet_check::WALLET_CHECK_RETRY_DELAY,
            expire_after_ms: options.expire_after_ms,
            ledger_nodes: options.ledger_nodes,
            node_read_quorum: options.node_read_quorum,
            node_read_gateway_fallback: options.node_read_gateway_fallback,
            lock_retry_base_delay: std::time::Duration::from_millis(250),
            tag_free_off: std::sync::Mutex::new(None),
            withdrawal_speed_retry_delay: WITHDRAWAL_SPEED_RETRY_DELAY,
            new_wallet_invoice_retry_delay: crate::commerce::NEW_WALLET_INVOICE_RETRY_DELAY,
            invoice_register_retry_delay: crate::commerce::INVOICE_REGISTER_RETRY_DELAY,
            created_stream_retry_delays: CREATED_STREAM_RETRY_DELAYS_MS
                .iter()
                .map(|ms| std::time::Duration::from_millis(*ms))
                .collect(),
        })
    }

    /// Puts a key on the ledger and returns a client for the identity it
    /// mints.
    ///
    /// `options.identity` is IGNORED and replaced: the identity is a pure
    /// function of the public key - `sha256(publicKey + "identity")`, the
    /// same name Varnir.Onboard gives the stream - so it is computed here
    /// rather than taken on trust. Pass `ClientOptions::new("", private_key)`.
    ///
    /// **Idempotent.** Because the id is computable without a transaction,
    /// an already-onboarded key submits nothing at all; and a key onboarded
    /// by somebody else between the check and the submission comes back as
    /// the ledger's "stream name exists", which is that same answer arriving
    /// late rather than a failure.
    ///
    /// FALCON-512 IS THE ONE THING THIS CANNOT ONBOARD, and that is a
    /// property of the key rather than of onboarding: the transaction names
    /// its own key type in `$i.otk.type`, so an `ml-dsa-65` or `secp256k1`
    /// identity is minted here exactly as any SDK would mint it. Varnir's
    /// wallet happens to DEFAULT to Falcon, which this SDK cannot sign - so
    /// mint the key with [`crate::keys::generate_key`], which defaults to
    /// ml-dsa-65 for that reason.
    pub fn onboard(mut options: ClientOptions) -> Result<Self, VarnirError> {
        if options.private_key.trim().is_empty() {
            return Err(VarnirError::validation("onboard: a private key is required"));
        }
        // Refuses falcon-512 by name, before anything else happens.
        let public_key = public_key_for_private_key(&options.private_key)?;
        let identity = keys::compute_identity(&public_key)?;
        options.identity = identity.clone();
        let client = Self::new(options)?;

        // Ground truth, not a cache. A read failure answers false here, which
        // is the safe direction: the worst case is submitting an onboard the
        // ledger then refuses as already existing, which classifies to
        // ALREADY_SETTLED below and returns the same client.
        if client.identity_exists() {
            return Ok(client);
        }

        let contract =
            client.require_contract(&client.onboard_contract, "onboard_contract", "onboard")?;
        // The UNTAGGED public key and its type, separately - the ledger
        // stores them that way, and the identity hash is over the untagged
        // value.
        let (key_type, on_wire) = keys::on_wire_public_key(&client.public_key)?;
        let tx = transactions::onboard(
            &on_wire,
            key_type,
            &contract,
            &client.namespace,
            client.expire(),
        );
        let message = transactions::canonical_string(&tx)?;
        let signature = sign_payload(&message, &client.private_key)?;

        match client.submit_envelope(transactions::onboard_envelope(tx, &signature)) {
            Ok(receipt) => {
                // The ledger names the stream itself. It should be the id
                // computed above, and a disagreement would mean this SDK's
                // identity derivation has drifted from the contract's - worth
                // an error naming both rather than a client bound to an
                // identity nobody can find.
                if !receipt.new_streams.is_empty() && !receipt.new_streams.contains(&identity) {
                    return Err(VarnirError::validation(format!(
                        "onboard: the ledger minted {:?} but this key computes to {identity} - \
                         the identity derivation disagrees with the contract",
                        receipt.new_streams
                    )));
                }
                Ok(client)
            }
            // Onboarded between the check above and this submission: rare,
            // but the collision is real and its answer is simply the computed
            // id. Onboarding is single-use and, once done, terminal.
            Err(error) if error.code == ErrorCode::AlreadySettled => Ok(client),
            // Onboarding the same key again returns the identity it already made.
            Err(error) => Err(error.repeat_safe(true)),
        }
    }

    // -- plumbing ----------------------------------------------------------

    pub(crate) fn expire(&self) -> i64 {
        now_ms() + self.expire_after_ms
    }

    /// A contract id as a transaction names it.
    ///
    /// `@1` is a VERSION WILDCARD, not decoration. Activeledger keeps every
    /// version of a contract it has loaded, and a transaction naming a bare
    /// id can go on resolving to a stale one indefinitely - reproduced during
    /// a live testnet deploy. `@1` matches any 1.x, so a redeploy is picked up
    /// without a node restart. The ids stay bare in configuration because
    /// that is the contract's actual address.
    pub(crate) fn contract_ref(id: &str) -> String {
        if id.contains('@') {
            id.to_string()
        } else {
            format!("{id}@1")
        }
    }

    /// A configured contract's BARE id.
    ///
    /// Bare, not `@1`: an order's `domain` names the contract this way,
    /// because the contract compares it against its own id.
    pub(crate) fn require_contract_id(
        &self,
        id: &Option<String>,
        field: &str,
        action: &str,
    ) -> Result<String, VarnirError> {
        match id.as_deref().filter(|id| !id.is_empty()) {
            Some(id) => Ok(id.to_string()),
            None => Err(VarnirError::validation(format!(
                "{action} needs the contract id this deployment runs, which this client \
                 does not carry - set ClientOptions::{field}"
            ))),
        }
    }

    /// The same id as a transaction names it.
    pub(crate) fn require_contract(
        &self,
        id: &Option<String>,
        field: &str,
        action: &str,
    ) -> Result<String, VarnirError> {
        self.require_contract_id(id, field, action).map(|id| Self::contract_ref(&id))
    }

    pub(crate) fn require_api_base_url(&self, action: &str) -> Result<(), VarnirError> {
        if self.api_base_url.as_deref().filter(|url| !url.is_empty()).is_some() {
            return Ok(());
        }
        Err(VarnirError::validation(format!(
            "{action} talks to Varnir's own API rather than a gateway, and this client \
             has no API base URL - set ClientOptions::api_base_url"
        )))
    }

    /// The token registry stream id, or an error naming what to set.
    pub(crate) fn require_token_registry(&self, action: &str) -> Result<String, VarnirError> {
        match self.token_registry_stream.as_deref().filter(|id| !id.is_empty()) {
            Some(id) => Ok(id.to_string()),
            None => Err(VarnirError::validation(format!(
                "{action} needs the token registry stream id, which is per-deployment and \
                 this client does not carry - set ClientOptions::token_registry_stream"
            ))),
        }
    }

    /// Refuses to even ASK for a volatile document.
    ///
    /// Those hold key-share material. The gateway blocks them too, but
    /// catching it here means a bug that fed a `:volatile` id into a read
    /// never puts a key share on the wire in the first place.
    pub(crate) fn assert_readable_stream_id(id: &str) -> Result<(), VarnirError> {
        if id.contains(":volatile") {
            return Err(VarnirError::validation(format!(
                "refusing to read {id}: a volatile document holds key-share material"
            )));
        }
        Ok(())
    }

    pub(crate) fn send_request(&self, request: &Request) -> Result<String, VarnirError> {
        let response = self.transport.send(request)?;
        if response.is_success() {
            return Ok(response.body);
        }
        let code = if response.status == 404 { ErrorCode::NotFound } else { ErrorCode::ContractRejected };
        Err(VarnirError::with_code(
            code,
            format!(
                "{} {} answered {}: {}",
                request.verb.as_str(),
                request.path,
                response.status,
                first_line(&response.body)
            ),
        ))
    }

    /// A gateway read, parsed as JSON.
    pub(crate) fn gateway_json(&self, path: &str) -> Result<serde_json::Value, VarnirError> {
        let body = self.send_request(&Request::get(Base::Gateway, path))?;
        serde_json::from_str(&body).map_err(|e| {
            VarnirError::validation(format!("{path} answered with something that is not JSON: {e}"))
        })
    }

    /// Signs a transaction and submits it.
    ///
    /// SERIALISED ONCE. The same string is signed and sent - re-serialising
    /// is not guaranteed to reproduce the bytes, and a caller who signs one
    /// serialisation and sends another has built a transaction the ledger
    /// refuses for reasons that look like anything but that.
    pub(crate) fn submit(&self, tx: Object, sig_key: &str) -> Result<LedgerReceipt, VarnirError> {
        let message = transactions::canonical_string(&tx)?;
        let signature = sign_payload(&message, &self.private_key)?;
        self.submit_envelope(transactions::envelope(tx, sig_key, &signature))
    }

    pub(crate) fn submit_envelope(&self, envelope: Object) -> Result<LedgerReceipt, VarnirError> {
        let body = transactions::canonical_string(&envelope)?;
        // Not retryable, whatever a caller's own Transport says: a node may
        // have committed it and lost the reply.
        let (response_body, had_transport_failure) =
            self.transport.submit(body).map_err(|error| error.repeat_safe(false))?;
        read_ledger_response(&response_body, had_transport_failure)
    }

    // -- reads -------------------------------------------------------------

    /// The identity's ledger stream document, exactly as stored.
    ///
    /// Consensus state: what every node agrees is true, and no key material
    /// is or ever will be in it.
    pub fn get_identity_stream(&self) -> Result<serde_json::Value, VarnirError> {
        Self::assert_readable_stream_id(&self.identity)?;
        self.gateway_json(&format!("/console/stream/{}", encode_component(&self.identity)))
    }

    /// This identity's L2 balances, one per partition (network and token),
    /// read off its own ledger stream.
    ///
    /// Three reads: the identity stream (its failure fails the call), the
    /// token registry (for each token's scale and symbol; a failure leaves
    /// them unknown, `amount`/`decimals` `None`) and the order book (for
    /// `reserved`: what this identity's own open orders commit; a failure
    /// leaves `reserved_known` false). An approved order's give is already
    /// out of the balance, in its hold, so it is `held` and not reserved a
    /// second time. `raw` stays exact either way.
    ///
    /// Order: the stream's own `layer2` order, then any partition that is
    /// only held. A network the chain table does not know has `chain: None`
    /// and its ledger code as the symbol.
    pub fn get_balances(&self) -> Result<Vec<Balance>, VarnirError> {
        let stream = self.identity_stream_ordered()?;
        let registry = self.list_tokens().unwrap_or_default();
        let reserved_map = self.reserved_by_partition(&crate::orders::held_order_hashes(&stream)).ok();
        let held_map = crate::orders::held_by_partition(&stream);

        // Every partition with a balance, plus any that is only held.
        let mut partitions: Vec<(String, Vec<(String, String)>)> = Vec::new();
        if let Some(Value::Object(layer2)) = ordered_get(&stream, "layer2") {
            for code in layer2.keys() {
                let mut tokens = Vec::new();
                if let Some(Value::Object(entries)) = layer2.get(code) {
                    for token in entries.keys() {
                        let raw = match entries.get(token) {
                            Some(Value::Object(data)) => match data.get("balance") {
                                Some(Value::String(balance)) => balance.clone(),
                                Some(Value::Integer(n)) => n.to_string(),
                                _ => "0".to_string(),
                            },
                            _ => "0".to_string(),
                        };
                        tokens.push((token.clone(), raw));
                    }
                }
                partitions.push((code.clone(), tokens));
            }
        }
        for (key, _) in &held_map {
            let (code, token) = key.split_once(':').unwrap_or((key.as_str(), ""));
            let at = match partitions.iter().position(|(c, _)| c == code) {
                Some(at) => at,
                None => {
                    partitions.push((code.to_string(), Vec::new()));
                    partitions.len() - 1
                }
            };
            if !partitions[at].1.iter().any(|(t, _)| t == token) {
                partitions[at].1.push((token.to_string(), "0".to_string()));
            }
        }

        let mut balances = Vec::new();
        for (code, tokens) in partitions {
            let chain = crate::networks::chains().iter().find(|c| c.ledger_code.eq_ignore_ascii_case(code.trim())).copied();
            for (token, raw) in tokens {
                let key = format!("{code}:{token}");
                let held = held_map.iter().find(|(k, _)| *k == key).map(|(_, v)| *v).unwrap_or(0).to_string();
                let reserved_raw = reserved_map.as_ref().and_then(|m| m.get(&key).copied()).unwrap_or(0);
                let raw_big = digits_u128(&raw);
                let reserved = if raw_big.is_none() { "0".to_string() } else { reserved_raw.to_string() };
                let available = match raw_big {
                    None => raw.clone(),
                    Some(raw_big) => raw_big.saturating_sub(reserved_raw).to_string(),
                };
                let reserved_known = reserved_map.is_some() && raw_big.is_some();
                if token == NATIVE_TOKEN_KEY {
                    balances.push(Balance {
                        chain: chain.map(|c| c.alias.to_string()),
                        token: None,
                        symbol: chain.map(|c| c.native_symbol.to_string()).unwrap_or_else(|| code.clone()),
                        amount: chain.and_then(|c| crate::amounts::from_raw(&raw, c.native_decimals).ok()),
                        decimals: chain.map(|c| c.native_decimals),
                        raw,
                        reserved,
                        available,
                        reserved_known,
                        held,
                    });
                    continue;
                }
                // The registry is the only correct source for a token's
                // scale; the legacy symbol table covers balances keyed by
                // symbol before tokens were keyed by address.
                let meta = registry.iter().find(|entry| {
                    entry.network.eq_ignore_ascii_case(&code)
                        && normalise_token_address(&entry.address) == normalise_token_address(&token)
                });
                let legacy = match meta {
                    Some(_) => None,
                    None => match token.to_uppercase().as_str() {
                        "USDT" | "TETHER" => Some(("USDT", 6u32)),
                        _ => None,
                    },
                };
                let decimals = meta.map(|m| m.decimals).or(legacy.map(|(_, d)| d));
                balances.push(Balance {
                    chain: chain.map(|c| c.alias.to_string()),
                    symbol: meta
                        .map(|m| m.symbol.clone())
                        .or(legacy.map(|(symbol, _)| symbol.to_string()))
                        .unwrap_or_else(|| token.clone()),
                    amount: decimals.and_then(|d| crate::amounts::from_raw(&raw, d).ok()),
                    decimals,
                    token: Some(token),
                    raw,
                    reserved,
                    available,
                    reserved_known,
                    held,
                });
            }
        }
        Ok(balances)
    }

    /// The identity stream read with the ORDER-PRESERVING parser
    /// ([`crate::json::parse_ordered`]), for the readers whose output follows
    /// the stream's own key order as the reference's does (balances, known
    /// recipients). serde_json's map would sort the keys.
    pub(crate) fn identity_stream_ordered(&self) -> Result<Value, VarnirError> {
        Self::assert_readable_stream_id(&self.identity)?;
        let body = self.send_request(&Request::get(
            Base::Gateway,
            format!("/console/stream/{}", encode_component(&self.identity)),
        ))?;
        crate::json::parse_ordered(&body).map_err(|e| {
            VarnirError::validation(format!("the identity stream answered with something that is not JSON: {e}"))
        })
    }

    /// Whether an identity exists on the ledger.
    ///
    /// SWALLOWS ERRORS AND ANSWERS FALSE, matching the reference: this is
    /// used to decide whether onboarding is needed, where "I could not reach
    /// a gateway" and "it is not there" lead to the same next step. Use
    /// [`Client::get_identity_stream`] when the difference matters.
    pub fn identity_exists(&self) -> bool {
        self.identity_exists_for(&self.identity)
    }

    pub fn identity_exists_for(&self, identity: &str) -> bool {
        let path = format!("/identity/{}/exists", encode_component(identity));
        match self.gateway_json(&path) {
            Ok(doc) => doc["exists"] == serde_json::Value::Bool(true),
            Err(_) => false,
        }
    }

    /// Every token this network credits, from the on-ledger registry.
    ///
    /// Read straight off the stream rather than through an index, so it is
    /// consensus state and not a cache that can drift from what the deposit
    /// detector is using.
    pub fn list_tokens(&self) -> Result<Vec<Token>, VarnirError> {
        Ok(self.read_tokens("list_tokens")?.into_iter().map(|(token, _)| token).collect())
    }

    /// The registry, each token with whether its entry NAMES its decimals:
    /// [`Client::list_tokens`] shows a missing one as 0, which is no scale to
    /// price an invoice at.
    pub(crate) fn read_tokens(&self, action: &str) -> Result<Vec<(Token, bool)>, VarnirError> {
        let stream = self.require_token_registry(action)?;
        Self::assert_readable_stream_id(&stream)?;
        let doc = self.gateway_json(&format!("/console/stream/{}", encode_component(&stream)))?;
        Ok(parse_token_registry(&doc))
    }

    /// One token by network and contract address, or `None`.
    ///
    /// Address matching tolerates `0x` and Tron `41` prefixes and any case,
    /// because callers get addresses from chain data in every spelling.
    pub fn get_token(&self, network: &str, address: &str) -> Result<Option<Token>, VarnirError> {
        let wanted = normalise_token_address(address);
        Ok(self.list_tokens()?.into_iter().find(|token| {
            token.network.eq_ignore_ascii_case(network)
                && normalise_token_address(&token.address) == wanted
        }))
    }

    /// Recent transactions for one identity: the value movements it took part
    /// in (l2 transfers, each leg of a swap, withdrawals, deposits), from the
    /// same D1 activity feed the explorer renders, served through the
    /// gateway's `/transactions` route.
    ///
    /// The identity defaults to THIS client's own, so a plain call reads your
    /// own history. It is a filter, not a credential - the feed is public.
    pub fn list_transactions(
        &self,
        from: Option<u32>,
        limit: Option<u32>,
        identity: Option<&str>,
    ) -> Result<serde_json::Value, VarnirError> {
        // The defaults are in the recorded path, so they are part of the
        // contract rather than a convenience.
        let path = format!(
            "/transactions?identity={}&from={}&limit={}",
            encode_component(identity.unwrap_or(&self.identity)),
            from.unwrap_or(0),
            limit.unwrap_or(25)
        );
        self.gateway_json(&path)
    }

    /// One submitted transfer's receipt, or `None` while it is still working
    /// its way through the gateway's presign queue.
    ///
    /// "Not found" and "not finished yet" are the same answer from this
    /// route, by design, so both come back as `None`. Once present, check
    /// `success`: a refunded, FAILED withdrawal is a receipt too, not the
    /// absence of one.
    pub fn get_transfer(&self, umid: &str) -> Option<serde_json::Value> {
        let path = format!("/receipt/{}", encode_component(umid));
        match self.gateway_json(&path) {
            // A bare, unquoted plain-text body ('Invalid UMID') is this
            // route's way of saying no, even on a 200.
            Ok(doc) if doc.is_object() => Some(doc),
            _ => None,
        }
    }

    /// A held treasury proposal, or `None` if that stream is not one.
    ///
    /// The ordinary send path creates streams too, so "a stream was created"
    /// is not evidence of a hold - `requiresTreasury` is.
    pub fn get_transfer_proposal(&self, id: &str) -> Result<Option<TransferProposal>, VarnirError> {
        Ok(self.read_stream_doc(id)?.and_then(|doc| Self::proposal_from_doc(id, &doc)))
    }

    /// One stream's document off the gateways, or `None` for a not-found or
    /// error body (or a gateway failure). `Err` only for a volatile id.
    pub(crate) fn read_stream_doc(&self, id: &str) -> Result<Option<serde_json::Value>, VarnirError> {
        Self::assert_readable_stream_id(id)?;
        let doc = match self.gateway_json(&format!("/console/stream/{}", encode_component(id))) {
            Ok(doc) => doc,
            Err(_) => return Ok(None),
        };
        if !doc.is_object() || doc["notFound"] == serde_json::Value::Bool(true) || doc["error"].is_string() {
            return Ok(None);
        }
        Ok(Some(doc))
    }

    /// [`Client::read_stream_doc`] as the reference's `readStreamDoc` has it:
    /// `None` for a not-found, error or non-JSON body, but a gateway that
    /// gave no answer at all is an ERROR, not `None` - so "nobody answered"
    /// is never reported as "that stream is not one".
    pub(crate) fn read_stream_doc_strict(
        &self,
        id: &str,
    ) -> Result<Option<serde_json::Value>, VarnirError> {
        Self::assert_readable_stream_id(id)?;
        let body = self.send_request(&Request::get(
            Base::Gateway,
            format!("/console/stream/{}", encode_component(id)),
        ))?;
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(&body) else {
            return Ok(None);
        };
        if !doc.is_object()
            || doc["notFound"] == serde_json::Value::Bool(true)
            || doc["error"].is_string()
        {
            return Ok(None);
        }
        Ok(Some(doc))
    }

    /// A stream the transaction just created, read until it is visible.
    ///
    /// Read-after-write: the gateway may read a node that has not yet written
    /// this commit (Activeledger v5's P2P commit replies before every peer has
    /// written). A not-found read used to mean "not a proposal", which
    /// reported a treasury-held send as an ordinary transfer. Every id in
    /// `$streams.new` exists once the commit has landed, so not-found here is
    /// lag: retry with backoff, and if it never appears, return
    /// `OutcomeUnknown` carrying the committed umid rather than guess. It is
    /// not a resend signal.
    fn read_created_doc(&self, id: &str, umid: &str) -> Result<serde_json::Value, VarnirError> {
        let delays = &self.created_stream_retry_delays;
        for attempt in 0..=delays.len() {
            if let Some(doc) = self.read_stream_doc(id)? {
                return Ok(doc);
            }
            if let Some(delay) = delays.get(attempt) {
                std::thread::sleep(*delay);
            }
        }
        Err(VarnirError::outcome_unknown(
            umid,
            format!(
                "Transaction {umid} COMMITTED, but the stream it created ({id}) could not be read back, so \
                 whether it was held for co-sign is unknown. Do NOT resend: check \
                 get_transfer_proposal(\"{id}\") once the gateways catch up"
            ),
        ))
    }

    /// A treasury proposal read off its stream document, or `None` when it is not one.
    pub(crate) fn proposal_from_doc(id: &str, doc: &serde_json::Value) -> Option<TransferProposal> {
        if doc["requiresTreasury"] != serde_json::Value::Bool(true) {
            return None;
        }

        Some(TransferProposal {
            id: id.to_string(),
            umid: doc["umid"].as_str().unwrap_or_default().to_string(),
            request: ProposalRequest {
                network: as_opt_string(&doc["request"]["network"]),
                token: as_opt_string(&doc["request"]["token"]),
                amount: as_opt_string(&doc["request"]["amount"]),
                to: as_opt_string(&doc["request"]["to"]),
            },
            approved_by: as_opt_string(&doc["approved"]),
            approved_at: as_opt_string(&doc["approvedAt"]),
            proposed_by: as_opt_string(&doc["proposedBy"]),
            voided_by: as_opt_string(&doc["voided"]),
            voided_at: as_opt_string(&doc["voidedAt"]),
            expires_at: as_opt_string(&doc["expiresAt"]),
            entry: as_opt_string(&doc["entry"]),
            recipient: as_opt_string(&doc["recipient"]["stream"]).map(|stream| ProposalRecipient {
                stream,
                wallet: as_opt_string(&doc["recipient"]["wallet"]),
                to_address: as_opt_string(&doc["recipient"]["toAddress"]),
            }),
            tenant_fee_shard: crate::tenant::proposal_escrow_shard(doc),
            tenant_fee: doc.get("tenantFee").filter(|fee| fee.is_object()).cloned(),
            invoice: match (doc["invoice"]["id"].as_str(), doc["invoice"]["wallet"].as_str()) {
                (Some(id), Some(wallet)) => Some(ProposalInvoice { id: id.to_string(), wallet: wallet.to_string() }),
                _ => None,
            },
        })
    }

    /// Proposals on this identity waiting for a treasury key.
    ///
    /// Read off the identity's own stream, where the contract registers each
    /// one. That matters because proposal streams are readable only by id and
    /// nothing indexes them: without this an approver would have to be told
    /// the id out of band, which is precisely what an automated approver
    /// cannot arrange.
    ///
    /// Each entry is checked against the proposal stream itself, so one left
    /// behind by a confirmation that could not tidy up after itself is not
    /// reported as still pending.
    pub fn list_pending_approvals(&self) -> Result<Vec<PendingApproval>, VarnirError> {
        let stream = self.get_identity_stream()?;
        let Some(pending) = stream["pendingTreasury"].as_object() else {
            return Ok(Vec::new());
        };

        let mut out = Vec::new();
        for (id, summary) in pending {
            let proposal = match self.get_transfer_proposal(id) {
                Ok(Some(proposal)) => proposal,
                _ => continue,
            };
            if proposal.is_settled() {
                continue;
            }
            out.push(PendingApproval {
                id: id.clone(),
                umid: summary["umid"].as_str().unwrap_or_default().to_string(),
                network: as_opt_string(&summary["network"]),
                token: as_opt_string(&summary["token"]),
                amount: as_opt_string(&summary["amount"]),
                to: as_opt_string(&summary["to"]),
                at: as_opt_string(&summary["at"]),
                // Off the proposal stream, which is the authority on the
                // terms - not the identity's own summary.
                expires_at: proposal.expires_at.clone(),
                is_expired: proposal.is_expired(),
            });
        }
        Ok(out)
    }

    /// Watches for treasury proposals waiting for a key, calling
    /// `on_pending` once for each new one, on a background thread, until the
    /// returned watch is stopped or dropped.
    ///
    /// The first poll runs at once. Each poll is
    /// [`Client::list_pending_approvals`]; an approval is reported at most
    /// once per watch, even if it disappears and comes back. The next poll is
    /// scheduled only after this one finishes (`interval` later, default
    /// 15 s), so a slow read never stacks polls. Any error from a poll - and
    /// a panic inside `on_pending` - goes to `on_error` when given, else is
    /// dropped; it never ends the watch. Stopping cancels the pending wait at
    /// once; a poll already in flight finishes but reports nothing further.
    /// NOT PINNED: no vector can drive a timer; tested in tests/watch.rs.
    pub fn watch_pending_approvals(
        self: &std::sync::Arc<Self>,
        interval: Option<std::time::Duration>,
        mut on_pending: impl FnMut(PendingApproval) + Send + 'static,
        mut on_error: Option<Box<dyn FnMut(VarnirError) + Send>>,
    ) -> PendingApprovalWatch {
        let interval = interval.unwrap_or(std::time::Duration::from_millis(15_000));
        let stop = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let client = std::sync::Arc::clone(self);
        let signal = std::sync::Arc::clone(&stop);
        std::thread::spawn(move || {
            let stopped = || *signal.0.lock().unwrap_or_else(|e| e.into_inner());
            let mut seen = std::collections::HashSet::new();
            let mut report = |error: VarnirError| {
                if let Some(on_error) = on_error.as_mut() {
                    on_error(error);
                }
            };
            loop {
                if stopped() {
                    return;
                }
                match client.list_pending_approvals() {
                    Ok(approvals) => {
                        for approval in approvals {
                            if stopped() {
                                return;
                            }
                            if !seen.insert(approval.id.clone()) {
                                continue;
                            }
                            let call =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    on_pending(approval)
                                }));
                            if call.is_err() {
                                report(VarnirError::validation(
                                    "watch_pending_approvals: on_pending panicked",
                                ));
                            }
                        }
                    }
                    Err(error) => report(error),
                }
                let (lock, wake) = &*signal;
                let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                let (guard, _) = wake
                    .wait_timeout_while(guard, interval, |stopped| !*stopped)
                    .unwrap_or_else(|e| e.into_inner());
                if *guard {
                    return;
                }
            }
        });
        PendingApprovalWatch { stop }
    }

    /// Every authority on this identity, with its scopes, policy and expiry.
    ///
    /// TWO INDEPENDENT READS: the authorities from the identity's `:stream`
    /// meta document, the restrictions (scopes and policy) from its state.
    /// Each may be served by a different node, so right after a key change a
    /// key can come back present but with no scopes - a stale read, not a key
    /// attached without its policy. Never treat an empty `scopes` from a
    /// single read as proof that none is attached.
    pub fn list_ledger_keys(&self) -> Result<Vec<LedgerKey>, VarnirError> {
        self.ledger_keys_with_state().map(|(keys, _)| keys)
    }

    /// [`Client::list_ledger_keys`], also handing back the identity's state
    /// document it read on the way - for a caller that needs both, which
    /// would otherwise read the same stream twice.
    pub(crate) fn ledger_keys_with_state(&self) -> Result<(Vec<LedgerKey>, serde_json::Value), VarnirError> {
        Self::assert_readable_stream_id(&self.identity)?;
        let meta = self.gateway_json(&format!(
            "/console/stream/{}",
            encode_component(&format!("{}:stream", self.identity))
        ))?;
        require_stream_doc(&meta, "the authorities")?;
        let state = self.get_identity_stream()?;
        require_stream_doc(&state, "the stream state")?;

        let empty = serde_json::Map::new();
        let restrictions = state["restrictions"].as_object().unwrap_or(&empty);
        let mut out = Vec::new();
        for authority in meta["authorities"].as_array().unwrap_or(&Vec::new()) {
            let Some(public) = authority["public"].as_str() else { continue };
            let hash = match authority["hash"].as_str() {
                Some(hash) => hash.to_string(),
                None => sha256_hex(public),
            };
            let entry = &restrictions.get(&hash).cloned().unwrap_or(serde_json::Value::Null);
            let stake = authority["stake"].as_i64().unwrap_or(0);
            let label = as_opt_string(&authority["label"]);
            let umid = as_opt_string(&authority["umid"]).filter(|umid| umid != public);

            out.push(LedgerKey {
                public_key: public.to_string(),
                key_type: authority["type"].as_str().unwrap_or("unknown").to_string(),
                // Exact 100, never `>=`: the contract writes the
                // customer-service read role at stake 9000, so a `>=` would
                // call every read-only key the owner.
                is_owner: stake == 100,
                role: derive_key_role(stake, label.as_deref()),
                stake,
                label,
                umid,
                scopes: entry["scopes"]
                    .as_array()
                    .map(|items| items.iter().filter_map(|s| s.as_str().map(str::to_string)).collect())
                    .unwrap_or_default(),
                policy: entry.get("policy").filter(|p| !p.is_null()).cloned(),
                expire: as_opt_string(&authority["expire"]),
            });
        }
        Ok((out, state))
    }

    /// A single L1 deposit's status, from two independent best-effort reads:
    /// has Varnir credited it, and has the chain even seen it.
    ///
    /// `Unknown` is not proof the deposit never happened - it means neither
    /// signal answered yes, which a missing pull provider is enough to cause.
    pub fn get_deposit(&self, chain: &str, tx_hash: &str) -> Result<DepositStatus, VarnirError> {
        let config = chain_config(chain)
            .ok_or_else(|| VarnirError::validation(format!("unknown chain {chain:?}")))?;

        let credited = self
            .gateway_json(&format!("/d/{}", encode_component(tx_hash)))
            .ok()
            .and_then(|doc| {
                let umid = doc["umid"]["$umid"].as_str()?.to_string();
                let user_stream =
                    as_opt_string(&doc["umid"]["$tx"]["$i"]["admin"]["multi"][0]["userStream"]);
                Some((umid, user_stream))
            });
        if let Some((umid, user_stream)) = credited {
            return Ok(DepositStatus {
                chain: config.alias.to_string(),
                tx_hash: tx_hash.to_string(),
                status: DepositState::Confirmed,
                umid: Some(umid),
                user_stream,
                l1: None,
            });
        }

        // The alias, not the ledger code: minigate's read-only routes speak
        // the alias ('niles'), unlike the ledger itself ('TRX-NILE').
        let l1 = self
            .gateway_json(&format!(
                "/pull-verify/{}/{}",
                encode_component(config.alias),
                encode_component(tx_hash)
            ))
            .ok()
            .map(|doc| L1Lookup {
                provider: doc["provider"].as_str().unwrap_or_default().to_string(),
                block_number: doc["lookup"]["blockNumber"].as_i64(),
                status: as_opt_string(&doc["lookup"]["status"]),
            });

        Ok(DepositStatus {
            chain: config.alias.to_string(),
            tx_hash: tx_hash.to_string(),
            status: if l1.is_some() { DepositState::Pending } else { DepositState::Unknown },
            umid: None,
            user_stream: None,
            l1,
        })
    }

    // -- wallets -----------------------------------------------------------

    /// Every L1 wallet assigned to this identity.
    pub fn list_wallets(&self) -> Result<Vec<Wallet>, VarnirError> {
        let path = format!(
            "/users/{}/wallets",
            encode_component(&self.identity),
        );
        let rows = self.gateway_json(&path)?;

        let mut wallets = Vec::new();
        for row in rows.as_array().unwrap_or(&Vec::new()) {
            let (Some(id), Some(address), Some(network)) = (
                row["id"].as_str(),
                row["address"].as_str(),
                row["network"].as_str(),
            ) else {
                continue;
            };
            // A chain this build does not know is dropped rather than
            // guessed: nothing here could act on one safely anyway.
            let Some(config) = chain_config(network) else { continue };
            wallets.push(Wallet {
                id: id.to_string(),
                address: address.to_string(),
                chain: config.alias.to_string(),
                symbol: config.native_symbol.to_string(),
                key_method: row["key_method"].as_str().unwrap_or("standard").to_string(),
            });
        }
        Ok(wallets)
    }

    /// This identity's wallet on a chain - the existing one, or a freshly
    /// claimed one. Calling it repeatedly is safe and cheap.
    pub fn get_wallet(&self, chain: &str) -> Result<Wallet, VarnirError> {
        let config = chain_config(chain)
            .ok_or_else(|| VarnirError::validation(format!("unknown chain {chain:?}")))?;
        if let Some(existing) = self.list_wallets()?.into_iter().find(|w| w.chain == config.alias) {
            return Ok(existing);
        }
        self.create_wallet(chain, "standard")
    }

    /// Claims a pregenerated L1 wallet and assigns it to this identity
    /// on-chain.
    ///
    /// The gateway only says which wallet is free; it never signs the
    /// assignment. Ownership is established by a Varnir.AssignOwner
    /// transaction signed with this identity's own key, so nothing
    /// server-side decides who owns what - and AssignOwner refuses an
    /// already-owned wallet, so a race against another caller surfaces as an
    /// error to retry rather than needing a reservation layer. That refusal
    /// ("Key already assigned") is retried with a fresh claim - see
    /// `claim_and_assign`.
    pub fn create_wallet(&self, chain: &str, key_method: &str) -> Result<Wallet, VarnirError> {
        let mut wallets = self.claim_and_assign(&[(chain, key_method)])?;
        Ok(wallets.remove(0))
    }

    /// Claims one pool wallet per `(chain, key_method)` spec and assigns them
    /// all to this identity in ONE AssignOwner transaction (the contract
    /// assigns every `$o` stream), so several wallets cost one ledger round
    /// and lock this identity once rather than once per wallet. The wallets
    /// come back in spec order.
    ///
    /// Read-after-write tolerates lag: a gateway marks a pool wallet assigned
    /// only when the AssignOwner event reaches it, so a claim can pick one
    /// another caller just took. The contract refuses the whole transaction
    /// ("Key already assigned"); nothing is assigned twice. The gateway
    /// leases a wallet it hands out, so claiming again gets a different one:
    /// that refusal is retried with fresh claims for every wallet, up to three
    /// sends in all. Any other error, or the last refusal, is returned.
    pub(crate) fn claim_and_assign(&self, specs: &[(&str, &str)]) -> Result<Vec<Wallet>, VarnirError> {
        const ATTEMPTS: u32 = 3;
        let configs = specs
            .iter()
            .map(|(chain, _)| {
                chain_config(chain).ok_or_else(|| VarnirError::validation(format!("unknown chain {chain:?}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let contract = self.require_contract(
            &self.assign_owner_contract,
            "assign_owner_contract",
            "create_wallet",
        )?;

        let mut attempt = 1;
        loop {
            let mut claims = Vec::with_capacity(specs.len());
            for (config, (_, key_method)) in configs.iter().zip(specs) {
                claims.push(self.claim_from_any_gateway(config, key_method)?);
            }
            let streams: Vec<&str> = claims.iter().map(|(id, _, _)| id.as_str()).collect();

            // The owner is an INPUT, not an output - see
            // transactions::assign_owner_many. The envelope's signature is
            // keyed by the STREAM ID being signed for (this identity), not by
            // the $i object key "owner", and $expire is stamped into the body
            // BEFORE it is signed.
            let tx = transactions::assign_owner_many(&self.identity, &streams, &contract, &self.namespace, self.expire());
            match self.submit(tx, &self.identity) {
                Ok(_) => {}
                Err(error)
                    if attempt < ATTEMPTS && error.message.to_ascii_lowercase().contains("key already assigned") =>
                {
                    attempt += 1;
                    continue;
                }
                Err(error) => return Err(error),
            }

            return Ok(claims
                .into_iter()
                .zip(configs)
                .map(|((id, address, key_method), config)| Wallet {
                    id,
                    address,
                    chain: config.alias.to_string(),
                    symbol: config.native_symbol.to_string(),
                    key_method,
                })
                .collect());
        }
    }

    /// Claims one pregenerated wallet: `(id, address, key_method)`.
    ///
    /// Every gateway, not the first that answers: each serves from its own
    /// watchlist, and one with nothing left replies 200 with an error body
    /// rather than failing - so ordinary failover never triggers and the
    /// claim gives up with wallets sitting on the gateway next door.
    fn claim_from_any_gateway(
        &self,
        config: &Chain,
        key_method: &str,
    ) -> Result<(String, String, String), VarnirError> {
        // ?identity= lets the gateway refuse an account already past its wallet cap.
        let path = format!(
            "/pregen-pool/claim/{}/{}/{}?identity={}",
            encode_component(config.alias),
            encode_component(config.pool_symbol),
            encode_component(key_method),
            encode_component(&self.identity)
        );
        // One gateway at a time: the first wallet (or plan refusal) settles it.
        let mut last = "none".to_string();
        let mut claimed: Option<(String, String, String)> = None;
        let mut refusal: Option<VarnirError> = None;
        self.transport.send_each(&Request::get(Base::Gateway, &path), &mut |answer| {
            let body = match answer {
                Ok(response) => response.body,
                Err(error) => {
                    last = error.message;
                    return true;
                }
            };
            let Ok(claim) = serde_json::from_str::<serde_json::Value>(&body) else {
                last = format!("a gateway answered with something that is not JSON: {}", first_line(&body));
                return true;
            };
            if claim["code"].as_str() == Some("plan_limit") {
                // The account's refusal, not this gateway's: every gateway would say the same.
                let message = claim["error"].as_str().unwrap_or("plan limit reached");
                refusal = Some(VarnirError::with_code(ErrorCode::PlanLimit, message));
                return false;
            }
            if let Some(error) = claim["error"].as_str() {
                last = error.to_string();
                return true;
            }
            if let (Some(id), Some(address)) = (claim["id"].as_str(), claim["address"].as_str()) {
                claimed = Some((
                    id.to_string(),
                    address.to_string(),
                    claim["key_method"].as_str().unwrap_or(key_method).to_string(),
                ));
                return false;
            }
            last = "a gateway returned no wallet".to_string();
            true
        });
        if let Some(refusal) = refusal {
            return Err(refusal);
        }

        claimed.ok_or_else(|| {
            VarnirError::with_code(
                ErrorCode::NotFound,
                format!("no {} wallet could be claimed from any gateway. Last answer: {last}", config.alias),
            )
        })
    }

    /// This identity's wallet balances as the CHAIN reports them.
    ///
    /// L1, not L2: a live read against the chain rather than the ledger's own
    /// book-keeping. The two disagree whenever a deposit has landed on chain
    /// but not yet been credited - which is exactly when a caller is most
    /// likely to be looking.
    pub fn get_wallet_l1_balances(&self, chain: &str) -> Result<Vec<WalletL1Balance>, VarnirError> {
        let config = chain_config(chain)
            .ok_or_else(|| VarnirError::validation(format!("unknown chain {chain:?}")))?;
        let wallets: Vec<Wallet> = self
            .list_wallets()?
            .into_iter()
            .filter(|w| w.chain == config.alias)
            .collect();
        if wallets.is_empty() {
            return Ok(Vec::new());
        }

        let addresses: Vec<activeledger::canonical::Value> = wallets
            .iter()
            .map(|w| activeledger::canonical::Value::String(w.address.clone()))
            .collect();
        let body = transactions::canonical_string(
            &Object::new()
                .set("network", config.alias)
                .set("addresses", activeledger::canonical::Value::Array(addresses)),
        )?;
        let request = Request::new(Verb::Post, Base::Gateway, "/l1-native-balance")
            .with_body(body, "application/json");
        let doc: serde_json::Value = serde_json::from_str(&self.send_request(&request)?)
            .map_err(|e| VarnirError::validation(format!("/l1-native-balance answered with something that is not JSON: {e}")))?;
        if doc["status"].as_str() != Some("ok") {
            let message = doc["error"].as_str().unwrap_or("reading L1 wallet balances failed").to_string();
            return Err(VarnirError::from_rejection(message));
        }

        Ok(wallets
            .into_iter()
            .map(|wallet| {
                let raw = as_opt_string(&doc["balances"][&wallet.address]);
                let amount = raw
                    .as_deref()
                    .and_then(|raw| crate::amounts::from_raw(raw, config.native_decimals).ok());
                WalletL1Balance { wallet, raw, amount }
            })
            .collect())
    }

    // -- the money path ----------------------------------------------------

    /// Sends `amount` to `to`, choosing where it settles per `settlement`
    /// (default `Settlement::Auto` - pass `None` for it):
    ///
    ///  - `to` is a Varnir identity ([`is_identity_id`]): always settles on
    ///    the ledger via [`Client::transfer_on_ledger`] - no lookup needed,
    ///    no L1 gas.
    ///  - `to` is an L1 address: `Auto`/`Ledger` look it up first with
    ///    `GET /wallets/by-address/<ledgerCode>/<to>`. If it names a Varnir
    ///    wallet with a live owner, the transfer settles on the ledger the
    ///    same way, carrying `wallet`/`to_address` so the contract can
    ///    confirm the wallet's owner still matches before crediting it. If
    ///    the lookup finds nothing (404), the wallet has no owner (an
    ///    unassigned pool wallet), or `Settlement::L1` was passed (skipping
    ///    the lookup entirely), it falls back to the pre-existing L1
    ///    withdrawal path. A lookup failure that is NOT a 404 (an outage, a
    ///    timeout) also falls back under `Auto` - a lookup being unavailable
    ///    should never block a payment - but is rethrown under `Ledger`,
    ///    which never silently downgrades to L1.
    ///  - The wallet's owner having been recovered to a successor identity
    ///    (Varnir.Recovery) refuses the ledger credit outright. `Auto` falls
    ///    back to L1 for this case too - the deposit lands there and is
    ///    later swept to the new identity - while `Ledger` rethrows.
    ///  - `Settlement::Ledger` with no ledger route available returns
    ///    `VALIDATION` and sends nothing.
    ///
    /// Every result carries `settled_on` so a caller can tell which path was
    /// actually taken. See `send_on_l1`'s own doc comment for everything
    /// about the L1 path itself (presign, native vs token, the
    /// co-sign/treasury proposal case) - none of that changed, it just moved
    /// there.
    ///
    /// READ THE RESULT REGARDLESS OF PATH. Over the signing key's co-sign
    /// threshold the ledger records a PROPOSAL instead of executing, and
    /// nothing is thrown either way - so code that treats "no error" as
    /// "money moved" reports a payment that has not happened. That is a bug
    /// this project shipped once. [`SendResult::settled`] is the check.
    ///
    /// `amount` is a human decimal string, scaled here against the token's
    /// own decimals - the chain's for the native asset, the registry's for a
    /// token. An unknown token is refused rather than misscaled.
    ///
    /// `ref_` distinguishes an otherwise-identical payment for the
    /// repeat-payment guard's fingerprint - two sends that differ only in
    /// `ref_` are not a repeat. Any key may set it; outside 1-256 characters
    /// it returns `ErrorCode::Validation` before any request is made.
    /// `repeat` deliberately resends an identical payment made in the last
    /// 10 minutes - only the stake-100 owner key may set it, else the
    /// ledger refuses with `ErrorCode::NotOwner`.
    ///
    /// `speed` is how quickly an L1 withdrawal should go out - see
    /// [`PayoutSpeed`]. `None` means [`PayoutSpeed::Economy`], the default.
    /// A send that settles on the ledger ignores it. Payout speeds are not
    /// built on the network yet: every withdrawal still goes out immediately
    /// and is charged at the Standard rate, so the choice is only recorded -
    /// [`SendResult::speed`] and [`SendResult::speed_recorded`] say what
    /// happened to it. It is never signed into the `$tx` and changes neither
    /// the umid nor the repeat-payment fingerprint. A speed that arrives as
    /// text is parsed with [`PayoutSpeed::parse`], which refuses an unknown
    /// value with `VALIDATION` before anything is sent.
    #[allow(clippy::too_many_arguments)]
    pub fn send(
        &self,
        chain: &str,
        to: &str,
        amount: &str,
        token: Option<&str>,
        settlement: Option<Settlement>,
        ref_: Option<&str>,
        repeat: bool,
        speed: Option<PayoutSpeed>,
    ) -> Result<SendResult, VarnirError> {
        self.send_capped(chain, to, amount, token, settlement, ref_, repeat, speed, None)
    }

    /// [`Client::send`] with `max_tenant_fee` (OPTIONAL, HIGHLY RECOMMENDED
    /// for a tenancy member): the most tenancy fee (smallest unit) the send
    /// may carry, the fee the user was shown, signed as the fee bound
    /// `maxFee`. A cap below the fee quoted now is refused before signing
    /// (VALIDATION).
    ///
    /// It bounds whichever route the send takes: a send that settles on the
    /// ledger passes it to [`Client::transfer_on_ledger_capped`] (the
    /// tenancy's `transfer` fee), and an L1 withdrawal - `Settlement::L1`,
    /// the `Auto` fallback and the recovered-identity fallback alike - bounds
    /// the tenancy's `withdrawal` fee (W2). The two fees differ: quote both
    /// with [`Client::quote_tenant_fee`] and pass the one for the route, or
    /// the larger when the route is not known. A non-member's cap is ignored
    /// on L1 (no shard, nothing to bound).
    ///
    /// W2: a member of a live tenancy in `membership` signing
    /// ([`crate::tenant::identity_tenancy`], read off its own stream from the
    /// ledger nodes) withdraws naming its one valid shard unsigned in
    /// `$o.tenant` with `$i.owner.tenant = {version, [parentVersion,]
    /// [maxFee]}` ([`crate::tenant::build_member_withdrawal`]); it enters at
    /// the tenancy family's node and [`SendResult::tenant`] says what it
    /// carried. The advisory balance check covers amount plus fee. With
    /// tag-free fees off the ledger refuses the shard and the plain
    /// withdrawal is sent once more (never after a transport failure), and
    /// remembered for [`crate::tenant::TAG_FREE_OFF_MEMORY`], as for a
    /// transfer. Anyone else withdraws exactly as before.
    #[allow(clippy::too_many_arguments)]
    pub fn send_capped(
        &self,
        chain: &str,
        to: &str,
        amount: &str,
        token: Option<&str>,
        settlement: Option<Settlement>,
        ref_: Option<&str>,
        repeat: bool,
        speed: Option<PayoutSpeed>,
        max_tenant_fee: Option<&str>,
    ) -> Result<SendResult, VarnirError> {
        // An unknown speed cannot reach here: `PayoutSpeed` is closed, and
        // text is refused by `PayoutSpeed::parse` before `send` is called.
        validate_ref(ref_, "send")?;
        let mode = settlement.unwrap_or_default();
        // The destination must be a well-formed address for THIS network before
        // the by-address lookup, the ledger or a signature sees it (core
        // contract 5.2). An identity id is a ledger target, not an L1 address,
        // unless the caller pinned `L1`.
        if mode == Settlement::L1 || !is_identity_id(to) {
            crate::address::assert_valid_l1_address(chain, to)?;
        }
        if mode == Settlement::L1 {
            return self.send_on_l1(chain, to, amount, token, ref_, repeat, speed, max_tenant_fee, None);
        }

        let config = chain_config(chain)
            .ok_or_else(|| VarnirError::validation(format!("send: unknown chain {chain:?}")))?;

        if is_identity_id(to) {
            let mut moved = self.transfer_on_ledger_capped(chain, to, amount, token, None, None, ref_, repeat, max_tenant_fee)?;
            moved.settled_on = Some(SettledOn::Ledger);
            return Ok(moved);
        }

        let (owner, wallet_id) = match self.lookup_wallet_by_address(config.ledger_code, to) {
            Ok(found) => found,
            Err(error) => {
                // 404 = not a Varnir address. Any other failure: `Auto` must
                // not block a payment on a lookup outage, but `Ledger` must
                // never fall back to L1.
                if mode == Settlement::Ledger && !is_not_found_lookup(&error) {
                    return Err(error);
                }
                (None, None)
            }
        };

        if let (Some(owner), Some(wallet_id)) = (owner, wallet_id) {
            match self.transfer_on_ledger_capped(chain, &owner, amount, token, Some(&wallet_id), Some(to), ref_, repeat, max_tenant_fee) {
                Ok(mut moved) => {
                    moved.settled_on = Some(SettledOn::Ledger);
                    return Ok(moved);
                }
                Err(error) => {
                    // The wallet's owner has been recovered to a new
                    // identity. On L1 the deposit lands and is swept to the
                    // new identity, so `Auto` goes there.
                    if mode == Settlement::Ledger || !is_recovered_identity_refusal(&error) {
                        return Err(error);
                    }
                    return self.send_on_l1(chain, to, amount, token, ref_, repeat, speed, max_tenant_fee, None);
                }
            }
        }

        if mode == Settlement::Ledger {
            return Err(VarnirError::validation(format!(
                "{to} is not a Varnir identity or wallet on {chain}, and settlement 'ledger' does not allow L1"
            )));
        }
        self.send_on_l1(chain, to, amount, token, ref_, repeat, speed, max_tenant_fee, None)
    }

    /// Resolves an L1 address to a Varnir wallet, through the status-checked
    /// gateway lookup ([`Transport::get_checked`]) so a 404 can be told
    /// apart from a real outage. The owner is `None` when the wallet exists
    /// but has no live owner (an unassigned pool wallet) - both read the
    /// same way to [`Client::send`]: no ledger route.
    fn lookup_wallet_by_address(
        &self,
        ledger_code: &str,
        address: &str,
    ) -> Result<(Option<String>, Option<String>), VarnirError> {
        let path = format!(
            "/wallets/by-address/{}/{}",
            encode_component(ledger_code),
            encode_component(address)
        );
        let response = self.transport.get_checked(&path)?;
        let found: serde_json::Value = serde_json::from_str(&response.body).map_err(|e| {
            VarnirError::validation(format!("wallet lookup returned unreadable JSON: {e}"))
        })?;
        Ok((as_opt_string(&found["owner"]), as_opt_string(&found["id"])))
    }

    /// Sends the chain's native currency (ETH on Sepolia, TRX on Tron Nile)
    /// out of one of this identity's own wallets - the pre-existing L1
    /// withdrawal path, called directly when `Settlement::L1` is requested,
    /// and as the fallback from [`Client::send`]'s ledger-routing logic in
    /// every other case.
    ///
    /// This submits ONE transaction and returns its umid. It does NOT wait
    /// for the money to move: what the ledger accepts is a *presign*
    /// request, and the real L1 broadcast is finished asynchronously by the
    /// gateway's own presign queue.
    ///
    /// Handles both native and token sends. Native skips fee calculation
    /// entirely - the wallet pays its own L1 gas out of the native balance
    /// it holds, so this needs a wallet that is already funded. A token
    /// send goes down Varnir.CryptoTransfer's delegation/fee branch
    /// instead, with the token's L1 contract and decimals resolved against
    /// the on-ledger registry.
    ///
    /// No `$r.wallet`: this client does not CHOOSE which wallet signs. Its
    /// view of L1 balances is stale by construction, and a caller naming
    /// the wallet is the same shape as one naming the network or the token
    /// contract - both of which have been exploitable. The gateway is the
    /// last hop before signing and picks a wallet that actually covers the
    /// send.
    ///
    /// `$entry` is `"sign"` - what the contract is written to be *asked*
    /// for; its `vote()` rewrites it to `"presign"` itself for every network
    /// in its own `forcedNetworks` list, which is both of Varnir's.
    ///
    /// A withdrawal that went out (no proposal) carries `speed` - the one
    /// given, or Economy. Only an EXPLICIT speed is then recorded with the
    /// API ([`Client::record_withdrawal_speed`]); an omitted one sends no
    /// extra request. A held proposal carries neither: nothing went out.
    ///
    /// A tenancy member's withdrawal names its shard (W2, see
    /// [`Client::send_capped`]). `retry_of` is set on the one rebuild that
    /// names the shard after a remembered switch-off went stale: the refusal
    /// that started it, returned as is (no second send) when the fresh reads
    /// find no usable tenancy.
    #[allow(clippy::too_many_arguments)]
    fn send_on_l1(
        &self,
        chain: &str,
        to: &str,
        amount: &str,
        token: Option<&str>,
        ref_: Option<&str>,
        repeat: bool,
        speed: Option<PayoutSpeed>,
        max_tenant_fee: Option<&str>,
        retry_of: Option<VarnirError>,
    ) -> Result<SendResult, VarnirError> {
        let contract = self.require_contract(&self.transfer_contract, "transfer_contract", "send")?;
        let leg = self.resolve_asset_leg(chain, token, amount, "send")?;
        let plain = || {
            transactions::send(
                &self.identity,
                &leg.network,
                &leg.token,
                &leg.amount,
                Some(to),
                ref_,
                repeat,
                &contract,
                &self.namespace,
                self.expire(),
            )
        };

        // A member names its shard (W2); everyone else sends the plain withdrawal.
        let own = self.build_own_withdrawal(&plain(), &leg.amount, max_tenant_fee)?;
        let retrying = retry_of.is_some();
        if own.built.is_none() {
            if let Some(first) = retry_of {
                return Err(first);
            }
        }
        // Advisory phantom-order guard; a member's withdrawal also debits the tenancy fee, in the same asset.
        let checked = match &own.built {
            Some(member) => Leg {
                amount: crate::tenant::Big::parse(&leg.amount)
                    .zip(crate::tenant::Big::parse(&member.quote.fee))
                    .map(|(a, f)| a.add(&f).render())
                    .unwrap_or_else(|| leg.amount.clone()),
                ..leg.clone()
            },
            None => leg.clone(),
        };
        self.assert_within_available(&checked, "send")?;

        let mut sent_member = own.built;
        let receipt = match &sent_member {
            // A member's withdrawal writes the tenancy's shard: it enters at the tenant family's node, as a tagged
            // transfer does.
            Some(member) => {
                let message = transactions::canonical_string(&member.tx)?;
                let signature = sign_payload(&message, &self.private_key)?;
                let envelope = transactions::envelope(member.tx.clone(), &self.identity, &signature);
                match self.submit_to_entry_node(&envelope, &crate::tenant::tenant_entry_label(&member.entry_label)) {
                    Ok(receipt) => receipt,
                    // Refused only because tag-free fees are off: the plain withdrawal, once. Never after a
                    // transport failure (the first may have committed). Refused again (the switch is on): the
                    // first refusal is returned.
                    Err(first) if !first.after_transport_failure && crate::tenant::is_switch_off_tag_refusal(&first.message) => {
                        match self.submit(plain(), &self.identity) {
                            Ok(receipt) => {
                                sent_member = None;
                                self.remember_tag_free_off(&own.tm_key);
                                receipt
                            }
                            Err(second) if second.message.contains(crate::tenant::NAME_ITS_SHARD) => return Err(first),
                            Err(second) => return Err(second),
                        }
                    }
                    Err(first) => return Err(first),
                }
            }
            None => match self.submit(plain(), &self.identity) {
                Ok(receipt) => receipt,
                // Plain only because a switch-off refusal was remembered, and refused "name its shard": the switch
                // has since been turned on. Forget it and build the withdrawal again, naming the shard (fresh
                // reads), once.
                Err(e) if own.remembered && e.message.contains(crate::tenant::NAME_ITS_SHARD) => {
                    self.forget_tag_free_off();
                    if retrying || e.after_transport_failure {
                        return Err(e);
                    }
                    return self.send_on_l1(chain, to, amount, token, ref_, repeat, speed, max_tenant_fee, Some(e));
                }
                Err(e) => return Err(e),
            },
        };
        if sent_member.is_some() && receipt.umid.is_empty() {
            return Err(VarnirError::validation(
                "The ledger accepted the transfer but returned no transaction id to track it by.",
            ));
        }
        let mut result = self.finish_transfer(receipt, crate::holds::HoldKind::L1)?;
        result.tenant = sent_member.map(|m| crate::tenant::TenantFee { shard_id: m.shard_id, quote: m.quote });
        result.settled_on = Some(SettledOn::L1);
        if result.proposal.is_some() {
            // Held for co-sign: nothing went out, so there is no payout to
            // speed up and nothing is recorded.
            return Ok(result);
        }
        result.speed = Some(speed.unwrap_or_default());
        if let Some(speed) = speed {
            result.speed_recorded = Some(self.record_withdrawal_speed(&result.umid, speed));
        }
        Ok(result)
    }

    /// Records the payout speed chosen for an L1 withdrawal that went out,
    /// with Varnir's API: `POST /api/withdrawals/speed`, body exactly
    /// `{"umid":"...","speed":"..."}` (that string is what is signed and
    /// sent), route tag `"POST /api/withdrawals/speed"`.
    ///
    /// BEST-EFFORT, AND NEVER FAILS THE SEND. It runs after the ledger
    /// accepted the withdrawal, so the money has already moved; returning an
    /// error here would invite the caller to send again. `true` on any 2xx
    /// (the API keeps the first choice for a umid and answers 200 to a repeat
    /// too), `false` on anything else:
    ///  - 503 (the API could not read the identity yet) or a network error or
    ///    timeout: retried ONCE, after about two seconds.
    ///  - 429, 401, 400, anything else: given up at once.
    ///
    /// WHICH KEY SIGNS. The route accepts only the identity's OWN onboarding
    /// key - it derives the identity from the signing public key. This client
    /// holds exactly one key, the ledger key that just signed the withdrawal,
    /// and that is what signs here. A client whose key is a secondary
    /// authority on the identity cannot satisfy the route; the request is
    /// still attempted (the route, not this client, decides) and reports
    /// `false`.
    fn record_withdrawal_speed(&self, umid: &str, speed: PayoutSpeed) -> bool {
        if self.api_base_url.is_none() {
            // Nowhere to record it. Not an error: the send already happened.
            return false;
        }
        // Built once; every attempt signs and sends these same bytes.
        let body = format!(
            r#"{{"umid":{},"speed":{}}}"#,
            serde_json::Value::String(umid.to_string()),
            serde_json::Value::String(speed.as_str().to_string()),
        );
        for attempt in 0..2 {
            if attempt > 0 {
                std::thread::sleep(self.withdrawal_speed_retry_delay);
            }
            // Signed per attempt: the timestamp is part of the signed message.
            let Ok(request) = self.own_key_signed_request(
                Verb::Post,
                "/api/withdrawals/speed",
                WITHDRAWAL_SPEED_ROUTE_TAG,
                Some(body.clone()),
            ) else {
                return false;
            };
            let request = request.with_timeout(WITHDRAWAL_SPEED_TIMEOUT);
            // `send_all` rather than `send`: the API is one host, so this is
            // a single attempt either way, but `send` turns a 5xx into an
            // "unreachable" error - which would make a 500 look like a 503
            // and retry it. This needs the status as the API gave it.
            match self.transport.send_all(&request).into_iter().next() {
                Some(Ok(response)) if response.is_success() => return true,
                Some(Ok(response)) if response.status != 503 => return false,
                // 503, a network error or a timeout: the one retry.
                _ => {}
            }
        }
        false
    }

    /// Overrides how long the payout-speed record waits before its one retry
    /// (two seconds by default). For tests; not part of the supported API.
    #[doc(hidden)]
    pub fn set_withdrawal_speed_retry_delay(&mut self, delay: std::time::Duration) {
        self.withdrawal_speed_retry_delay = delay;
    }

    /// Overrides the pause before each retry of a new-wallets invoice refused
    /// while the wallet index lags (1.5 seconds by default). For tests; not
    /// part of the supported API.
    #[doc(hidden)]
    pub fn set_new_wallet_invoice_retry_delay(&mut self, delay: std::time::Duration) {
        self.new_wallet_invoice_retry_delay = delay;
    }

    /// Overrides the pause before each retry of `register_invoice` while the
    /// scanner has not seen the new invoice yet (1.5 seconds by default). For
    /// tests; not part of the supported API.
    #[doc(hidden)]
    pub fn set_invoice_register_retry_delay(&mut self, delay: std::time::Duration) {
        self.invoice_register_retry_delay = delay;
    }

    /// Overrides the base wait before a lock-refused tenant transfer is
    /// re-sent (250 ms by default; the waits are 125-250, 250-500 and
    /// 500-1000 ms). For tests; not part of the supported API.
    #[doc(hidden)]
    pub fn set_lock_retry_base_delay(&mut self, delay: std::time::Duration) {
        self.lock_retry_base_delay = delay;
    }

    /// Overrides the backoff between reads of a stream a transaction just
    /// created (six reads over ~7.75 s by default). For tests; not part of
    /// the supported API.
    #[doc(hidden)]
    pub fn set_created_stream_retry_delays(&mut self, delays: Vec<std::time::Duration>) {
        self.created_stream_retry_delays = delays;
    }

    /// Moves a pooled L2 balance to ANOTHER IDENTITY on this ledger. No L1
    /// transaction, no gas, and no bridge.
    ///
    /// `to_identity` is an IDENTITY, not an L1 address - that is the whole
    /// difference from [`Client::send`]. Same hold semantics: check
    /// [`SendResult::settled`].
    ///
    /// `wallet` and `to_address` let [`Client::send`] raise this on behalf
    /// of an address-routed send it already resolved - pass `None` for both
    /// for a direct identity-to-identity transfer. See
    /// [`transactions::transfer_on_ledger`] for exactly what each writes.
    ///
    /// Its own result does NOT carry `settled_on` (that field is `Option`
    /// precisely because this method, and `confirm_transfer`, do not set
    /// it) - only [`Client::send`]'s own result is guaranteed to.
    ///
    /// `ref_` and `repeat` are the repeat-payment guard's fields - see
    /// [`Client::send`]'s own doc comment for exactly what each does;
    /// validated before any request is made, the same way.
    #[allow(clippy::too_many_arguments)]
    pub fn transfer_on_ledger(
        &self,
        chain: &str,
        to_identity: &str,
        amount: &str,
        token: Option<&str>,
        wallet: Option<&str>,
        to_address: Option<&str>,
        ref_: Option<&str>,
        repeat: bool,
    ) -> Result<SendResult, VarnirError> {
        self.transfer_on_ledger_capped(chain, to_identity, amount, token, wallet, to_address, ref_, repeat, None)
    }

    /// [`Client::transfer_on_ledger`] with `max_tenant_fee` (OPTIONAL, HIGHLY
    /// RECOMMENDED): the most tenancy fee (smallest unit) the transfer may
    /// carry, the fee the user was shown, signed as the fee bound `maxFee`.
    /// The ledger: no cap, the send processes (refused if the fee is above 3% of the amount, and refused right after a fee rise until a cap is signed); fee
    /// <= cap, it processes; fee > cap, it fails. A cap below the quoted fee
    /// is refused before signing (VALIDATION).
    ///
    /// Tag-free tenancy fees (plan B7): with ledger nodes configured, this
    /// reads the identity's own stream and, when its membership record names
    /// a tenancy (`tm.m`) that is live, not stopped, in `membership` signing
    /// and still counts it a member ([`crate::tenant::identity_tenancy`], the
    /// ledger's rule), tags the transfer for it exactly as
    /// [`Client::transfer_on_ledger_for_tenant`] does (the one valid shard)
    /// with the cap as `maxFee`; with no cap, in the tag-free form (`{version}`,
    /// no id, no bound; [`crate::tenant::fee_bound_shape`]). Anyone else sends
    /// untagged, as before. A
    /// self-added tag the ledger refuses only because tag-free fees are off
    /// ([`crate::tenant::SWITCH_OFF_TAG_REFUSALS`]) is sent once more
    /// untagged. Own stream unreadable: untagged; tenancy unreadable:
    /// `TENANT_READ_FAILED`.
    #[allow(clippy::too_many_arguments)]
    pub fn transfer_on_ledger_capped(
        &self,
        chain: &str,
        to_identity: &str,
        amount: &str,
        token: Option<&str>,
        wallet: Option<&str>,
        to_address: Option<&str>,
        ref_: Option<&str>,
        repeat: bool,
        max_tenant_fee: Option<&str>,
    ) -> Result<SendResult, VarnirError> {
        self.transfer_on_ledger_once(chain, to_identity, amount, token, wallet, to_address, ref_, repeat, max_tenant_fee, None)
    }

    /// [`Client::transfer_on_ledger_capped`]; `retry_of` is set on the one tagged rebuild after a remembered
    /// switch-off went stale: the refusal that started it, returned as is (no second send) when the fresh reads find
    /// no usable tenancy.
    #[allow(clippy::too_many_arguments)]
    fn transfer_on_ledger_once(
        &self,
        chain: &str,
        to_identity: &str,
        amount: &str,
        token: Option<&str>,
        wallet: Option<&str>,
        to_address: Option<&str>,
        ref_: Option<&str>,
        repeat: bool,
        max_tenant_fee: Option<&str>,
        retry_of: Option<VarnirError>,
    ) -> Result<SendResult, VarnirError> {
        validate_ref(ref_, "transfer_on_ledger")?;
        let contract =
            self.require_contract(&self.transfer_contract, "transfer_contract", "transfer_on_ledger")?;
        let leg = self.resolve_asset_leg(chain, token, amount, "transfer_on_ledger")?;
        let plain = |expire: i64| {
            transactions::transfer_on_ledger(
                &self.identity,
                to_identity,
                &leg.network,
                &leg.token,
                &leg.amount,
                wallet,
                to_address,
                ref_,
                repeat,
                &contract,
                &self.namespace,
                expire,
            )
        };
        let (own_tenancy, remembered) = self.own_tenancy(max_tenant_fee.is_none(), "transfer")?;
        let auto = match &own_tenancy {
            Some((tenant_id, master, parent, own, tm_key)) => {
            let contract_id = self.require_contract_id(&self.transfer_contract, "transfer_contract", "transfer_on_ledger")?;
            // A tenancy the ledger counts this identity a member of but whose config the builder cannot use is sent
            // untagged (the ledger decides), as before clients tagged on their own.
            crate::tenant::build_membership_transfer(&crate::tenant::MembershipTransferInput {
                crypto_transfer_id: &contract_id,
                namespace: &self.namespace,
                from: &self.identity,
                to: to_identity,
                network: &leg.network,
                token: &leg.token,
                amount: &leg.amount,
                tenant_id,
                master,
                parent: if parent.is_null() { None } else { Some(parent) },
                sender_state: own,
                expire: self.expire(),
                now: now_ms(),
                to_address,
                ref_,
                repeat,
                wallet,
            })
            .ok()
            .map(|t| (t, tm_key.clone()))
            }
            None => None,
        };
        if auto.is_none() {
            if let Some(first) = retry_of {
                return Err(first);
            }
        }
        if let Some((tagged, tm_key)) = auto {
            // The caller's cap (optional, highly recommended) goes through as maxFee, refused here below the
            // quote; with no cap the tag-free form, no bound filled in (the ledger refuses a fee above 3% of the amount).
            let mut tagged = tagged;
            tagged.tx = crate::tenant::fee_bound_shape(&tagged.tx, &tagged.quote.fee, max_tenant_fee)?;
            let with_fee = Leg {
                amount: crate::tenant::Big::parse(&leg.amount)
                    .zip(crate::tenant::Big::parse(&tagged.quote.fee))
                    .map(|(a, f)| a.add(&f).render())
                    .unwrap_or_else(|| leg.amount.clone()),
                ..leg.clone()
            };
            self.assert_within_available(&with_fee, "transfer_on_ledger")?;
            let message = transactions::canonical_string(&tagged.tx)?;
            let signature = sign_payload(&message, &self.private_key)?;
            let envelope = transactions::envelope(tagged.tx.clone(), &self.identity, &signature);
            match self.submit_to_entry_node(&envelope, &crate::tenant::tenant_entry_label(&tagged.entry_label)) {
                Ok(receipt) => {
                    if receipt.umid.is_empty() {
                        return Err(VarnirError::validation(
                            "The ledger accepted the transfer but returned no transaction id to track it by.",
                        ));
                    }
                    let mut result = self.finish_transfer(receipt, crate::holds::HoldKind::L2)?;
                    result.tenant = Some(crate::tenant::TenantFee { shard_id: tagged.shard_id, quote: tagged.quote });
                    return Ok(result);
                }
                Err(first) if !first.after_transport_failure && crate::tenant::is_switch_off_tag_refusal(&first.message) => {
                    // Refused only because tag-free fees are off: the same transfer untagged, once.
                    return match self.submit_transfer(plain(self.expire()), crate::holds::HoldKind::L2) {
                        Err(second) if second.message.contains(crate::tenant::NAME_ITS_SHARD) => Err(first),
                        Ok(result) => {
                            // The switch is off: skip self-tagging for a while (in memory only).
                            self.remember_tag_free_off(&tm_key);
                            Ok(result)
                        }
                        other => other,
                    };
                }
                Err(first) => return Err(first),
            }
        }
        self.assert_within_available(&leg, "transfer_on_ledger")?;

        let tx = transactions::transfer_on_ledger(
            &self.identity,
            to_identity,
            &leg.network,
            &leg.token,
            &leg.amount,
            wallet,
            to_address,
            ref_,
            repeat,
            &contract,
            &self.namespace,
            self.expire(),
        );
        match self.submit_transfer(tx, crate::holds::HoldKind::L2) {
            // Untagged only because a switch-off refusal was remembered, and refused "name its shard": the switch
            // has since been turned on. Forget it and build the transfer again, tagged (fresh reads), once.
            Err(e) if remembered && e.message.contains(crate::tenant::NAME_ITS_SHARD) => {
                self.forget_tag_free_off();
                if e.after_transport_failure {
                    return Err(e);
                }
                self.transfer_on_ledger_once(chain, to_identity, amount, token, wallet, to_address, ref_, repeat, max_tenant_fee, Some(e))
            }
            other => other,
        }
    }

    // -- keys --------------------------------------------------------------

    /// Attaches an authority to this identity. Owner-key only.
    pub fn add_key(&self, public_key: &str, key_type: &str) -> Result<String, VarnirError> {
        if key_type == FALCON_512 {
            // Adding one is fine on the ledger, but this SDK could never then
            // sign with it - so say so now rather than let the caller find
            // out when the key is needed.
            return Err(keys::falcon_unsupported("add_key"));
        }
        let contract = self.require_contract(&self.keys_contract, "keys_contract", "add_key")?;
        let (_, on_wire) = keys::on_wire_public_key(public_key)?;
        self.refuse_owner_key(&on_wire)?;
        let tx = transactions::add_key(
            &self.identity,
            &on_wire,
            key_type,
            &contract,
            &self.namespace,
            self.expire(),
        );
        Ok(self.submit(tx, &self.identity)?.umid)
    }

    /// Detaches an authority from this identity.
    ///
    /// Refuses the identity's OWN owner key. Varnir.Keys' remove branch only
    /// matches authorities with `stake !== 100`, so passing the owner key
    /// deletes nothing and the transaction still RESOLVES - the caller would
    /// get a real umid back for a change that did not happen and believe the
    /// key was gone. The identity IS the hash of that key, which makes
    /// recomputing it the precise test.
    pub fn remove_key(&self, public_key: &str) -> Result<String, VarnirError> {
        let contract = self.require_contract(&self.keys_contract, "keys_contract", "remove_key")?;
        let (_, on_wire) = keys::on_wire_public_key(public_key)?;
        if keys::compute_identity(&on_wire)? == self.identity {
            return Err(VarnirError::validation(
                "remove_key: that is this identity's own owner key, which Varnir.Keys will \
                 not remove - the transaction would resolve without changing anything. An \
                 identity cannot remove the key that owns it",
            ));
        }
        let tx = transactions::remove_key(
            &self.identity,
            &on_wire,
            &contract,
            &self.namespace,
            self.expire(),
        );
        Ok(self.submit(tx, &self.identity)?.umid)
    }

    /// Changes when a transfer needs a co-signature, leaving the treasury key
    /// itself alone.
    ///
    /// `"-1"` suspends approval without removing the key, so it can be armed
    /// again with one call rather than re-provisioned.
    pub fn set_approval_threshold(&self, threshold: &str) -> Result<String, VarnirError> {
        let contract =
            self.require_contract(&self.keys_contract, "keys_contract", "set_approval_threshold")?;
        let tx = transactions::set_approval_threshold(
            &self.identity,
            threshold,
            &contract,
            &self.namespace,
            self.expire(),
        );
        Ok(self.submit(tx, &self.identity)?.umid)
    }

    /// Attaches an authority with a ROLE, and optionally off-ledger scopes,
    /// a spend policy, an approval threshold and a lifetime. Owner-key only:
    /// Varnir.Keys refuses a key change signed by anything else.
    ///
    /// Adding a `Verifier` or `Dual` key arms approval for the whole
    /// identity: it sets the confirming key and the threshold at once, because an
    /// identity with a threshold and nobody able to confirm could not spend
    /// at all. The threshold defaults to `"0"` (every transfer needs it).
    ///
    /// The key's type is read off the key itself; `options.key_type`, when
    /// given, must agree. Refused here, before anything is signed, with
    /// `VALIDATION`: a threshold on an off-ledger or proposer key, a policy
    /// rule with `period_cap` but no `window_ms` (stored, and then never
    /// limiting anything), and the four `expire` mistakes (see
    /// [`AddKeyOptions::expire`]).
    ///
    /// [`Client::add_key`] is the plain proposer with no options.
    pub fn add_key_with(&self, options: &AddKeyOptions) -> Result<String, VarnirError> {
        let contract = self.require_contract(&self.keys_contract, "keys_contract", "add_key")?;
        let (key_type, on_wire) = keys::on_wire_public_key(&options.public_key)?;
        if let Some(asserted) = options.key_type.as_deref() {
            if asserted != key_type {
                return Err(VarnirError::validation(format!(
                    "addKey: options.type '{asserted}' does not match the key's actual type '{key_type}'."
                )));
            }
        }
        if key_type == FALCON_512 {
            // Adding one is fine on the ledger, but this SDK could never then
            // sign with it - so say so now rather than let the caller find
            // out when the key is needed.
            return Err(keys::falcon_unsupported("add_key_with"));
        }
        let mut add = Object::new()
            .set("public", on_wire.as_str())
            .set("type", key_type);
        if let Some(expire) = options.expire.as_deref() {
            self.check_key_expire(expire, &on_wire)?;
            add = add.set("expire", expire);
        }
        self.refuse_owner_key(&on_wire)?;
        if let Some(policy) = &options.policy {
            for (asset, rule) in &policy.rules {
                if rule.period_cap.is_some() && rule.window_ms.is_none() {
                    return Err(VarnirError::validation(format!(
                        "addKey: policy rule '{asset}' sets periodCap without windowMs. A rolling-window cap needs its \
                         window length, or the rule is stored on-ledger and never limits anything."
                    )));
                }
            }
        }
        // The restrictions object the contract writes verbatim. Present only
        // when there is something to carry.
        let restrictions = if options.scopes.is_some() || options.policy.is_some() {
            let mut r = Object::new().set("version", 1i64);
            if let Some(scopes) = &options.scopes {
                r = r.set("scopes", scopes.clone());
            }
            if let Some(policy) = &options.policy {
                r = r.set("policy", policy.to_object());
            }
            Some(r)
        } else {
            None
        };

        let mut owner = Object::new().set("$stream", self.identity.as_str());
        match options.role {
            AddKeyRole::Offledger => {
                if options.approval_threshold.is_some() {
                    return Err(VarnirError::validation(
                        "approvalThreshold applies to a confirming key (verifier or dual), not an offledger key.",
                    ));
                }
                owner = owner
                    .set("add", add)
                    .set("offledger", true)
                    .set("scopes", options.scopes.clone().unwrap_or_default());
            }
            AddKeyRole::Dual | AddKeyRole::Verifier => {
                // Always a string: Varnir.Keys gates on the value's
                // truthiness, so a numeric 0 would leave the identity ungated.
                let threshold = match &options.approval_threshold {
                    None => Value::String("0".to_string()),
                    Some(ApprovalThreshold::All(value)) => Value::String(value.clone()),
                    Some(ApprovalThreshold::PerAsset(entries)) => {
                        let mut per = Object::new();
                        for (asset, value) in entries {
                            per.insert(asset.clone(), value.clone());
                        }
                        Value::Object(per)
                    }
                };
                owner = owner.set("treasury", threshold);
                if options.role == AddKeyRole::Verifier {
                    owner = owner.set("verifyOnly", true);
                }
                owner = owner.set("add", add);
            }
            AddKeyRole::Readonly => owner = owner.set("read", true).set("add", add),
            AddKeyRole::Proposer => {
                if options.approval_threshold.is_some() {
                    return Err(VarnirError::validation(
                        "approvalThreshold applies to a key that can confirm (verifier or dual), not a proposer. \
                         The threshold is a property of the identity, set when a confirming key is added.",
                    ));
                }
                owner = owner.set("add", add);
            }
        }
        if let Some(restrictions) = restrictions {
            owner = owner.set("restrictions", restrictions);
        }
        // No `$entry`: the key-change shapes omit it entirely.
        let tx = Object::new()
            .set("$contract", contract)
            .set("$namespace", self.namespace.as_str())
            .set("$i", Object::new().set("owner", owner))
            .set("$expire", self.expire());
        Ok(self.submit(tx, &self.identity)?.umid)
    }

    /// Refuses an add that names this identity's owner key: adding a key that
    /// is already attached REPLACES it. Only the owner key can sign a key
    /// change, so the key signing this one is the owner's too.
    fn refuse_owner_key(&self, on_wire: &str) -> Result<(), VarnirError> {
        let (_, own) = keys::on_wire_public_key(&self.public_key)?;
        if keys::compute_identity(on_wire)? == self.identity
            || own == on_wire
            || same_public_key(&self.public_key, on_wire)
        {
            return Err(VarnirError::validation(
                "addKey: that is this identity's own stake-100 owner key. Adding it would replace it with a lesser \
                 key, and nothing could re-key the identity again.",
            ));
        }
        Ok(())
    }

    /// The client-side fail-fast for [`AddKeyOptions::expire`], mirroring
    /// Varnir.Keys' own `checkKeyExpire`. A convenience, not the enforcement:
    /// the contract re-checks all four against its consensus clock. NOT
    /// PINNED: the request vectors normalise every `expire` away.
    fn check_key_expire(&self, expire: &str, on_wire: &str) -> Result<(), VarnirError> {
        if !is_authority_expire_iso(expire) {
            return Err(VarnirError::validation(format!(
                "addKey: expire must be an absolute ISO 8601 instant with an explicit zone, e.g. \
                 '2030-01-01T00:00:00Z' - got {expire:?}. It is a deadline, not a TTL, and a zone-less value \
                 would be read as each node's own local time."
            )));
        }
        let Some(at) = parse_iso8601_ms(expire) else {
            return Err(VarnirError::validation(format!(
                "addKey: expire '{expire}' is ISO-shaped but not a real date."
            )));
        };
        if at <= now_ms() {
            return Err(VarnirError::validation(format!(
                "addKey: expire '{expire}' is already in the past. A key that expires on arrival can never sign anything."
            )));
        }
        if keys::compute_identity(on_wire)? == self.identity {
            return Err(VarnirError::validation(
                "addKey: that is this identity's own stake-100 owner key, which cannot be given an expiry. \
                 Re-keying is owner-signed, so once the owner key lapsed nothing could ever re-key the identity.",
            ));
        }
        // The lockout invariant: at least one authority must keep NO expiry.
        // A failed or empty read is not evidence of a lockout - the contract
        // makes the same check against its own read.
        let Ok(keys) = self.list_ledger_keys() else {
            return Ok(());
        };
        if keys.is_empty() {
            return Ok(());
        }
        if !keys
            .iter()
            .filter(|k| !same_public_key(&k.public_key, on_wire))
            .any(|k| k.expire.is_none())
        {
            return Err(VarnirError::validation(format!(
                "addKey: this is the only key on '{}' with no expiry, so giving it one would leave every authority \
                 expiring and lock the identity out on a timer. At least one key must have no expiry at all - a \
                 far-future date does not count.",
                self.identity
            )));
        }
        Ok(())
    }

    /// Signs this client's API calls that accept a scoped key - invoices and
    /// webhooks - with a SEPARATE key from now on, typically an `Offledger`
    /// key added with [`Client::add_key_with`]. Ledger writes, the payout
    /// speed record and wallet checks keep signing with this client's own
    /// key. Refuses a key pair missing either half.
    ///
    /// Every later scoped call is signed with it, including ones it has no
    /// scope for; [`Client::use_own_key`] switches back. Attaching does not
    /// add the key to the ledger, and switching back does not remove it.
    pub fn use_api_key(&mut self, key_pair: keys::KeyPair) -> Result<(), VarnirError> {
        if key_pair.private_key.trim().is_empty() || key_pair.public_key.trim().is_empty() {
            return Err(VarnirError::validation(
                "useApiKey needs both halves of the key pair (privateKeyHex and publicKeyHex).",
            ));
        }
        self.api_key = Some(key_pair);
        Ok(())
    }

    /// Goes back to signing API calls with this client's own key. A Rust
    /// client is always built with its own key, so unlike the reference this
    /// cannot fail.
    pub fn use_own_key(&mut self) {
        self.api_key = None;
    }

    /// Leaves a tenancy: Varnir.Tenants `leave` clears this identity's
    /// membership record (`tm`), signed by this identity alone - a user never
    /// needs the tenant's help to leave.
    ///
    /// `tenant_id` (64 lowercase hex) names the tenant as `$r.tenant`: the
    /// ledger then refuses unless the record is that tenant's. When the
    /// ledger answers that there is no membership record, this resolves
    /// `already_left: true` with no umid - the outcome of a resend after a
    /// lost reply, and of an identity that never joined. A committed answer
    /// with no umid is `OUTCOME_UNKNOWN`. Needs
    /// [`ClientOptions::tenants_contract`].
    ///
    /// Leaving ends the membership record only; markets eligibility is a
    /// separate entry.
    pub fn leave_tenant(&self, tenant_id: Option<&str>) -> Result<LeaveTenant, VarnirError> {
        if let Some(id) = tenant_id {
            if !(id.len() == 64
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
            {
                return Err(VarnirError::validation(
                    "leaveTenant: tenantId must be the 64-character lowercase hex id of the tenant master stream.",
                ));
            }
            if id == self.identity {
                return Err(VarnirError::validation(
                    "leaveTenant: tenantId names this identity, not a tenant master.",
                ));
            }
        }
        let Some(contract) = self.tenants_contract.as_deref().filter(|c| !c.is_empty()) else {
            return Err(VarnirError::validation(
                "leaveTenant needs the Varnir.Tenants contract id, which this client does not carry - set \
                 ClientOptions::tenants_contract.",
            ));
        };
        let mut reference = Object::new();
        if let Some(id) = tenant_id {
            reference = reference.set("tenant", id);
        }
        let tx = Object::new()
            .set("$contract", Self::contract_ref(contract))
            .set("$namespace", self.namespace.as_str())
            .set("$entry", "leave")
            // The only input: the contract refuses any other $i or $o.
            .set(
                "$i",
                Object::new().set(
                    "owner",
                    Object::new().set("$stream", self.identity.as_str()),
                ),
            )
            // Read-only (never locked); only when the caller names the tenant.
            .set("$r", reference)
            .set("$expire", self.expire());
        match self.submit(tx, &self.identity) {
            Ok(receipt) if receipt.umid.is_empty() => Err(VarnirError::with_code(
                ErrorCode::OutcomeUnknown,
                "The ledger accepted the leave but returned no transaction id to track it by.",
            )),
            Ok(receipt) => Ok(LeaveTenant {
                umid: Some(receipt.umid),
                already_left: false,
            }),
            // Varnir.Tenants runLeave's exact words for "no record at all".
            Err(error)
                if error.code != ErrorCode::NodeUnreachable
                    && error
                        .message
                        .contains("holds no membership record: there is nothing to leave") =>
            {
                Ok(LeaveTenant {
                    umid: None,
                    already_left: true,
                })
            }
            // Leaving again after a leave that did land answers already_left.
            Err(error) => Err(error.repeat_safe(true)),
        }
    }

    // -- proposals ---------------------------------------------------------

    /// Confirms a held proposal, which executes the transfer on the terms the
    /// LEDGER stored - not on anything passed here.
    ///
    /// The authority checks below are not ceremony. Without them a key that
    /// cannot confirm still gets a umid back: the contract's cosign-confirm
    /// branch falls through to the ordinary agent path and quietly re-files
    /// the request as a BRAND-NEW proposal instead of executing or rejecting.
    /// So both ways a confirm can be illegitimate are caught before anything
    /// is submitted.
    pub fn confirm_transfer(&self, proposal_id: &str) -> Result<String, VarnirError> {
        let contract =
            self.require_contract(&self.transfer_contract, "transfer_contract", "confirm_transfer")?;
        let proposal = self.require_proposal(proposal_id)?;
        if let Some(approved_by) = &proposal.approved_by {
            return Err(VarnirError::with_code(
                ErrorCode::AlreadySettled,
                format!("proposal {proposal_id} was already confirmed by {approved_by}. Proposals are single-use"),
            ));
        }
        // Fail-closed, the same rule the contract applies: a proposal with no
        // expiry at all reads as EXPIRED, not as unbounded. See
        // TransferProposal::is_expired.
        if proposal.is_expired() {
            return Err(VarnirError::with_code(
                ErrorCode::Expired,
                format!(
                    "proposal {proposal_id} has expired ({}) and can no longer be confirmed. Void it instead if it is no longer wanted",
                    proposal.expires_at.clone().unwrap_or_else(|| "it carries no expiresAt at all".to_string())
                ),
            ));
        }

        // A transfer raised before the ledger stored its recipient has nobody
        // to credit; the contract refuses it in the vote with this same
        // message.
        if proposal.entry.as_deref() == Some("transfer") && proposal.recipient.is_none() {
            return Err(VarnirError::with_code(
                ErrorCode::Validation,
                format!("proposal {proposal_id}: proposal predates recipient storage; void and resubmit"),
            ));
        }

        // A payinvoice proposal is confirmed by naming its own recipient,
        // invoice and wallet again; the ledger refuses it with this same
        // message when it recorded none of them.
        let pays_invoice = proposal.entry.as_deref() == Some("payinvoice");
        if pays_invoice && (proposal.recipient.is_none() || proposal.invoice.is_none()) {
            return Err(VarnirError::with_code(
                ErrorCode::Validation,
                format!("Proposal {proposal_id}: PayInvoice - the proposal does not record its invoice; void it and pay again."),
            ));
        }

        let own_key_hash = self.own_key_hash()?;
        let own_key = self.own_ledger_key()?;
        if !has_treasury_authority(own_key.as_ref()) {
            return Err(VarnirError::with_code(
                ErrorCode::NotOwner,
                format!(
                    "this key cannot confirm proposal {proposal_id}: that needs stake >= 80 and \
                     not a read-only or off-ledger role, and this key {}",
                    describe_key(own_key.as_ref())
                ),
            ));
        }
        // Separation of duties, matching the contract's own "Cannot verify
        // your own proposal": the key that raised it cannot also confirm it.
        if proposal.proposed_by.as_deref() == Some(own_key_hash.as_str()) {
            return Err(VarnirError::with_code(
                ErrorCode::TreasuryGated,
                format!(
                    "cannot verify your own proposal: {proposal_id} was raised by this same key. \
                     Confirm it with a different treasury key"
                ),
            ));
        }

        // A payinvoice proposal (M-B) is paid on the ledger: for a tenancy
        // invoice the confirm names the creator's shard as $o.invoiceTenant,
        // worked out now from the agreed node read (the ledger re-runs every
        // invoice check at the confirm).
        let invoice_tenant = match (&proposal.invoice, pays_invoice) {
            (Some(invoice), true) => self.confirm_invoice_tenant(&invoice.id)?,
            _ => None,
        };

        let mut tx = transactions::confirm_transfer(
            &self.identity,
            proposal_id,
            &proposal.request,
            proposal.recipient.as_ref().map(|r| r.stream.as_str()),
            &contract,
            &self.namespace,
            self.expire(),
        );
        // R2: a proposal holding its tenancy fee in escrow names that shard,
        // which the confirm pays; the ledger refuses a confirm without it.
        if let Some(shard) = &proposal.tenant_fee_shard {
            tx = transactions::with_output(tx, "tenant", shard);
        }
        // The invoice and its wallet as stored, then the creator's shard.
        if let (Some(invoice), true) = (&proposal.invoice, pays_invoice) {
            tx = transactions::with_output(tx, "invoice", &invoice.id);
            tx = transactions::with_output(tx, "wallet", &invoice.wallet);
            if let Some(shard) = &invoice_tenant {
                tx = transactions::with_output(tx, "invoiceTenant", shard);
            }
        }
        Ok(self.submit(tx, &self.identity)?.umid)
    }

    /// Retires a held proposal without executing it. Moves no money, and
    /// cannot: the contract's void branch returns before it reaches the
    /// amount logic.
    ///
    /// Who may void, per the contract: the key that RAISED the proposal, or
    /// any key that could have confirmed it. A read-only key is excluded
    /// whatever its stake - the legacy read role carries stake 9000, which is
    /// why this checks the ROLE rather than comparing stakes.
    pub fn void_transfer(&self, proposal_id: &str) -> Result<String, VarnirError> {
        let contract =
            self.require_contract(&self.transfer_contract, "transfer_contract", "void_transfer")?;
        let proposal = self.require_proposal(proposal_id)?;
        if let Some(approved_by) = &proposal.approved_by {
            return Err(VarnirError::with_code(
                ErrorCode::AlreadySettled,
                format!("proposal {proposal_id} was already confirmed by {approved_by}. A confirmed proposal cannot be voided"),
            ));
        }
        if let Some(voided_by) = &proposal.voided_by {
            return Err(VarnirError::with_code(
                ErrorCode::AlreadySettled,
                format!("proposal {proposal_id} was already voided by {voided_by}. Voiding is single-use, the same as confirming"),
            ));
        }

        let own_key = self.own_ledger_key()?;
        let is_proposer = proposal.proposed_by.as_deref() == Some(self.own_key_hash()?.as_str());
        if !is_proposer && !has_treasury_authority(own_key.as_ref()) {
            return Err(VarnirError::with_code(
                ErrorCode::NotOwner,
                format!(
                    "this key cannot void proposal {proposal_id}: voiding needs either the key \
                     that raised it or one with treasury authority, and this key {}",
                    describe_key(own_key.as_ref())
                ),
            ));
        }

        let tx = transactions::void_transfer(
            &self.identity,
            proposal_id,
            &contract,
            &self.namespace,
            self.expire(),
        );
        Ok(self.submit(tx, &self.identity)?.umid)
    }

    // -- shared internals --------------------------------------------------

    /// A chain, an optional token and a human amount, resolved to what the
    /// ledger wants: its own network code, the L2 partition key, and the raw
    /// smallest-unit amount.
    ///
    /// The partition key is the normalised CONTRACT ADDRESS, never a ticker:
    /// "USDT" names a different contract on every chain, and a symbol here
    /// would debit a partition that does not exist.
    pub(crate) fn resolve_asset_leg(
        &self,
        chain: &str,
        token: Option<&str>,
        amount: &str,
        action: &str,
    ) -> Result<Leg, VarnirError> {
        let config = chain_config(chain)
            .ok_or_else(|| VarnirError::validation(format!("{action}: unknown chain {chain:?}")))?;
        let mut token_key = NATIVE_TOKEN_KEY.to_string();
        let mut decimals = config.native_decimals;
        if let Some(token) = token {
            let described = self.require_token(config.ledger_code, token, action)?;
            token_key = normalise_token_address(&described.address);
            decimals = described.decimals;
        }
        Ok(Leg {
            network: config.ledger_code.to_string(),
            token: token_key,
            amount: crate::amounts::to_raw(amount, decimals)?,
        })
    }

    fn require_token(&self, network: &str, token: &str, action: &str) -> Result<Token, VarnirError> {
        self.get_token(network, token)?.ok_or_else(|| {
            VarnirError::validation(format!(
                "{action}: {token} is not in the token registry for {network}, so its decimals \
                 are unknown and an amount cannot be scaled safely. Use list_tokens() to see \
                 what this network credits"
            ))
        })
    }

    /// The phantom-order guard: refuses a debit that would strand this
    /// identity's own open resting orders.
    ///
    /// It refuses ONLY when it can positively prove the amount exceeds
    /// `total - reserved`. Every other outcome lets the operation through,
    /// deliberately: the contract re-checks the balance at fill and is what
    /// actually guarantees fund safety, so a gateway too flaky to answer must
    /// not block a payment. That is why a failed book read returns Ok, and
    /// why the extra balance read only happens when something IS reserved -
    /// an identity with no open orders behaves exactly as it did before this
    /// guard existed.
    pub(crate) fn assert_within_available(&self, leg: &Leg, action: &str) -> Result<(), VarnirError> {
        let key = format!("{}:{}", leg.network, leg.token);
        let none = std::collections::HashSet::new();
        let Ok(reserved) = self.reserved_by_partition(&none) else {
            return Ok(());
        };
        let mut reserved = reserved.get(&key).copied().unwrap_or(0);
        if reserved == 0 {
            return Ok(()); // nothing committed, so nothing to strand
        }
        // There IS a reservation; now the total is needed to work out what is
        // actually available. The same read names the approved orders, whose
        // give is already out of the balance (in a hold) and so reserves
        // nothing more.
        let Ok(stream) = self.identity_stream_ordered() else { return Ok(()) };
        let total: u128 = ordered_get(&stream, "layer2")
            .and_then(|v| ordered_get(v, &leg.network))
            .and_then(|v| ordered_get(v, &leg.token))
            .and_then(|v| ordered_get(v, "balance"))
            .and_then(|v| match v {
                Value::String(raw) => digits_u128(raw),
                _ => None,
            })
            .unwrap_or(0);
        let held = crate::orders::held_order_hashes(&stream);
        if !held.is_empty() {
            let Ok(again) = self.reserved_by_partition(&held) else { return Ok(()) };
            reserved = again.get(&key).copied().unwrap_or(0);
            if reserved == 0 {
                return Ok(());
            }
        }
        let available = total.saturating_sub(reserved);
        let Some(wanted) = digits_u128(&leg.amount) else { return Ok(()) };
        if wanted > available {
            return Err(VarnirError::with_code(
                ErrorCode::InsufficientBalance,
                format!(
                    "{action}: amount {} exceeds the available balance of {available} on {}/{}. Your \
                     total is {total}, but {reserved} is committed to your own open resting \
                     orders, which would be left unfillable. Cancel an order or reduce the \
                     amount. (Advisory: the Varnir.Swap contract still guarantees fund safety regardless.)",
                    leg.amount, leg.network, leg.token
                ),
            ));
        }
        Ok(())
    }

    fn submit_transfer(&self, tx: Object, kind: crate::holds::HoldKind) -> Result<SendResult, VarnirError> {
        let receipt = self.submit(tx, &self.identity)?;
        self.finish_transfer(receipt, kind)
    }

    /// What a committed transfer turned out to be: moved, held as a
    /// proposal, or held by new-recipient protection. Shared by every way of
    /// submitting one.
    ///
    /// A treasury-gated transfer SUCCEEDS without sending: the contract
    /// writes the request to a new stream and returns. From out here the two
    /// outcomes are indistinguishable - same shape, same umid - so the only
    /// way to tell is to look at what was created. The new-recipient hold is
    /// read from `$responses` first (no extra request); otherwise each
    /// created stream is read ONCE for both, stopping at a proposal, so a
    /// send with no hold makes exactly the reads it made before holds
    /// existed.
    pub(crate) fn finish_transfer(
        &self,
        receipt: LedgerReceipt,
        kind: crate::holds::HoldKind,
    ) -> Result<SendResult, VarnirError> {
        let mut hold = crate::holds::hold_from_responses(&receipt.raw["$responses"], kind, now_ms());
        let mut proposal = None;
        // EVERY created stream is read until visible, not just the first:
        // reads go to whichever gateway answers, so a failover between two
        // reads can land on a node that has not written this commit yet.
        for stream in &receipt.new_streams {
            let doc = self.read_created_doc(stream, &receipt.umid)?;
            if let Some(found) = Self::proposal_from_doc(stream, &doc) {
                proposal = Some(found);
                hold = None;
                break;
            }
            if hold.is_none() && doc.get("hold").is_some_and(|h| !h.is_null()) {
                hold = crate::holds::parse_transfer_hold(&doc["hold"], Some(stream), Some(kind), now_ms());
            }
        }
        if let Some(hold) = &hold {
            self.known_holds.lock().unwrap_or_else(|e| e.into_inner()).remember(&receipt.umid, hold.clone(), now_ms());
        }
        Ok(SendResult { umid: receipt.umid, proposal, settled_on: None, speed: None, speed_recorded: None, hold, tenant: None })
    }

    fn require_proposal(&self, proposal_id: &str) -> Result<TransferProposal, VarnirError> {
        self.get_transfer_proposal(proposal_id)?.ok_or_else(|| {
            VarnirError::with_code(
                ErrorCode::NotFound,
                format!("{proposal_id} is not a treasury proposal on this network"),
            )
        })
    }

    /// This client's own key as the LEDGER hashes it.
    ///
    /// Off the UNTAGGED public key, never [`Client::public_key`]: for a
    /// post-quantum key that carries this SDK's `<type>:` tag, while the
    /// authority hash and the contract's own `proposedBy` are both computed
    /// over the untagged value the ledger stores. Comparing the tagged form
    /// silently never matches.
    pub(crate) fn own_key_hash(&self) -> Result<String, VarnirError> {
        let (_, on_wire) = keys::on_wire_public_key(&self.public_key)?;
        Ok(sha256_hex(&on_wire))
    }

    pub(crate) fn own_ledger_key(&self) -> Result<Option<LedgerKey>, VarnirError> {
        let (_, on_wire) = keys::on_wire_public_key(&self.public_key)?;
        Ok(self
            .list_ledger_keys()?
            .into_iter()
            .find(|key| same_public_key(&key.public_key, &on_wire)))
    }

    /// What this identity has committed to its own open resting orders, per
    /// partition (`<network>:<token>`), in smallest units.
    ///
    /// `held` names this identity's APPROVED orders (its `orderHold` keys):
    /// their give already left the balance at approval, so counting them here
    /// as well would subtract the same funds twice. Reads the book, so it can
    /// fail (gateway down); every caller treats that as best-effort.
    pub(crate) fn reserved_by_partition(
        &self,
        held: &std::collections::HashSet<String>,
    ) -> Result<std::collections::HashMap<String, u128>, VarnirError> {
        let mut map = std::collections::HashMap::new();
        for row in self.order_book_rows()? {
            let Value::Object(row) = row else { continue };
            let Some(Value::Object(order)) = row.get("order") else { continue };
            if !matches!(order.get("maker"), Some(Value::String(maker)) if *maker == self.identity) {
                continue;
            }
            if let Some(Value::String(hash)) = row.get("orderHash") {
                if !hash.is_empty() && held.contains(hash) {
                    continue;
                }
            }
            let Some(Value::Object(give)) = order.get("give") else { continue };
            let (Some(Value::String(network)), Some(Value::String(token)), Some(Value::String(amount))) =
                (give.get("network"), give.get("token"), give.get("amount"))
            else {
                continue;
            };
            // A malformed row is not evidence of a reservation.
            let Some(amount) = digits_u128(amount) else { continue };
            let entry = map.entry(format!("{network}:{token}")).or_insert(0u128);
            *entry = entry.saturating_add(amount);
        }
        Ok(map)
    }
}

/// A plain non-negative integer string (`/^[0-9]+$/`) as a number, or `None`.
pub(crate) fn digits_u128(text: &str) -> Option<u128> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// A field of an ordered JSON object, or `None`.
pub(crate) fn ordered_get<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    match value {
        Value::Object(object) => object.get(key),
        _ => None,
    }
}

// -- types --------------------------------------------------------------

/// A token the network credits, from the on-ledger registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub network: String,
    pub address: String,
    pub symbol: String,
    pub decimals: u32,
    pub chargeable: bool,
    pub enabled: bool,
}

/// A running [`Client::watch_pending_approvals`]. Stops when
/// [`PendingApprovalWatch::stop`] is called or it is dropped.
pub struct PendingApprovalWatch {
    stop: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
}

impl PendingApprovalWatch {
    /// Stops the watch: the pending wait is cancelled at once, and a poll in
    /// flight reports nothing further.
    pub fn stop(&self) {
        let (lock, wake) = &*self.stop;
        *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
        wake.notify_all();
    }
}

impl Drop for PendingApprovalWatch {
    fn drop(&mut self) {
        self.stop();
    }
}

/// What [`Client::leave_tenant`] did.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaveTenant {
    /// The leave's umid; `None` when there was nothing to leave.
    pub umid: Option<String>,
    /// True when the ledger said this identity holds no membership record.
    pub already_left: bool,
}

/// The role a key is given by [`Client::add_key_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddKeyRole {
    /// Signs off-ledger API calls only (invoices, webhooks), within `scopes`.
    Offledger,
    /// Can raise transfers, which a confirming key approves over the threshold.
    Proposer,
    /// Confirms proposals and nothing else. Arms approval for the identity.
    Verifier,
    /// Confirms proposals and can raise them. Arms approval for the identity.
    Dual,
    /// Reads, within `scopes`.
    Readonly,
}

/// When a transfer needs a confirming key: one threshold for everything, or
/// one per asset (`"<network>.<token>"`, e.g. `"TRX-NILE.#native"`). Raw
/// units; `"0"` always, `"-1"` never.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalThreshold {
    All(String),
    /// In the order given, which is the order signed.
    PerAsset(Vec<(String, String)>),
}

/// One asset's spending limits in a [`SpendPolicy`]. Raw units.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AssetRule {
    /// The most one transfer may move; `None` = no per-transfer ceiling.
    pub per_tx_max: Option<String>,
    /// The most that may move per rolling window; needs `window_ms`.
    pub period_cap: Option<String>,
    /// The rolling window's length, in ms.
    pub window_ms: Option<i64>,
    /// Transfers over this go to a co-signer; `"-1"` = never. This is where
    /// a co-sign threshold belongs, next to the asset its units are in.
    pub co_sign_over: Option<String>,
}

/// A key's spend policy, enforced by the ledger (`restrictions.policy`).
/// Serialised as `{version: 1, coSignOver?, rules?, recipients?,
/// assetsAllowlisted?}`, in that order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SpendPolicy {
    /// A single co-sign threshold across every asset. Prefer
    /// [`AssetRule::co_sign_over`]: raw units mean different amounts on
    /// different assets.
    pub co_sign_over: Option<String>,
    /// Per-asset rules keyed `"<network>:<token>"` (`"TRX-NILE:#native"`),
    /// in the order given.
    pub rules: Vec<(String, AssetRule)>,
    /// Recipient allowlist (identities or addresses); `None` = no restriction.
    pub recipients: Option<Vec<String>>,
    /// True: only assets named in `rules` may move.
    pub assets_allowlisted: Option<bool>,
}

impl SpendPolicy {
    pub(crate) fn to_object(&self) -> Object {
        let mut policy = Object::new().set("version", 1i64);
        if let Some(over) = &self.co_sign_over {
            policy = policy.set("coSignOver", over.as_str());
        }
        if !self.rules.is_empty() {
            let mut rules = Object::new();
            for (asset, rule) in &self.rules {
                let mut r = Object::new();
                if let Some(v) = &rule.per_tx_max {
                    r = r.set("perTxMax", v.as_str());
                }
                if let Some(v) = &rule.period_cap {
                    r = r.set("periodCap", v.as_str());
                }
                if let Some(v) = rule.window_ms {
                    r = r.set("windowMs", v);
                }
                if let Some(v) = &rule.co_sign_over {
                    r = r.set("coSignOver", v.as_str());
                }
                rules.insert(asset.clone(), r);
            }
            policy = policy.set("rules", rules);
        }
        if let Some(recipients) = &self.recipients {
            policy = policy.set("recipients", recipients.clone());
        }
        if let Some(allow) = self.assets_allowlisted {
            policy = policy.set("assetsAllowlisted", allow);
        }
        policy
    }
}

/// What [`Client::add_key_with`] attaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddKeyOptions {
    /// The new key's public half, in Varnir's encoding.
    pub public_key: String,
    pub role: AddKeyRole,
    /// Optional assertion: must equal the type the key itself carries.
    pub key_type: Option<String>,
    /// Off-ledger REST scopes (`"invoices:create"`, `"webhooks:manage"`),
    /// written into `restrictions.scopes`.
    pub scopes: Option<Vec<String>>,
    pub policy: Option<SpendPolicy>,
    /// Verifier and Dual only; defaults to `"0"`.
    pub approval_threshold: Option<ApprovalThreshold>,
    /// A lifetime: an absolute ISO 8601 instant WITH a zone
    /// (`"2030-01-01T00:00:00Z"`). `None` = never expires. Refused when not
    /// that shape, not a real date, already past, on the owner key, or when
    /// it would leave no authority without an expiry.
    pub expire: Option<String>,
}

impl AddKeyOptions {
    pub fn new(public_key: impl Into<String>, role: AddKeyRole) -> Self {
        Self {
            public_key: public_key.into(),
            role,
            key_type: None,
            scopes: None,
            policy: None,
            approval_threshold: None,
            expire: None,
        }
    }
}

/// `^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$`
fn is_authority_expire_iso(text: &str) -> bool {
    let b = text.as_bytes();
    let digits = |from: usize, n: usize| {
        b.get(from..from + n)
            .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
    };
    if b.len() < 20
        || !digits(0, 4)
        || b[4] != b'-'
        || !digits(5, 2)
        || b[7] != b'-'
        || !digits(8, 2)
        || b[10] != b'T'
        || !digits(11, 2)
        || b[13] != b':'
        || !digits(14, 2)
        || b[16] != b':'
        || !digits(17, 2)
    {
        return false;
    }
    let mut at = 19;
    if b[at] == b'.' {
        let start = at + 1;
        let mut end = start;
        while end < b.len() && b[end].is_ascii_digit() {
            end += 1;
        }
        if end == start || end - start > 3 {
            return false;
        }
        at = end;
    }
    match &b[at..] {
        [b'Z'] => true,
        [sign, _, _, b':', _, _] if *sign == b'+' || *sign == b'-' => {
            digits(at + 1, 2) && digits(at + 4, 2)
        }
        _ => false,
    }
}

/// One L2 balance: a network and token, in raw units and scaled.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Balance {
    /// The chain alias (`"niles"`), or `None` for a network the chain table
    /// does not know.
    pub chain: Option<String>,
    /// The token's partition key (an address, or a legacy symbol), `None`
    /// for the chain's own coin.
    pub token: Option<String>,
    /// The registry's symbol, the chain's native symbol, or (unknown) the
    /// token key / ledger code itself.
    pub symbol: String,
    /// Exact, smallest units, as the ledger stores it.
    pub raw: String,
    /// `raw` scaled by `decimals`; `None` when the scale is unknown.
    pub amount: Option<String>,
    pub decimals: Option<u32>,
    /// Raw units committed to this identity's own open resting orders.
    pub reserved: String,
    /// `raw` minus `reserved` (never below zero): what can be spent without
    /// stranding an open order.
    pub available: String,
    /// False when the order book could not be read: then `reserved` is `"0"`
    /// because it is unknown, not because nothing is reserved.
    pub reserved_known: bool,
    /// Raw units held for this identity's APPROVED orders (`orderHold`).
    /// Already out of `raw`.
    pub held: String,
}

/// An L1 wallet assigned to an identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wallet {
    pub id: String,
    pub address: String,
    pub chain: String,
    pub symbol: String,
    pub key_method: String,
}

/// A wallet's balance as the CHAIN reports it, not as the ledger does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletL1Balance {
    pub wallet: Wallet,
    /// `None` means the balance could not be read, which is NOT the same as
    /// zero and must never be treated as an empty wallet.
    pub raw: Option<String>,
    pub amount: Option<String>,
}

/// Which settlement path [`Client::send`] takes. The zero-cost default -
/// what a caller gets by passing `None` - is `Auto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Settlement {
    /// Settle on the ledger (no L1 gas) when `to` is a Varnir identity, or
    /// an address of a Varnir wallet whose owner can still be credited;
    /// otherwise fall back to the L1 path. A lookup outage, or a wallet
    /// whose owner was recovered to a successor identity, also falls back
    /// here - `Auto` never blocks a payment on the ledger route not being
    /// available.
    #[default]
    Auto,
    /// Always withdraw over the chain, exactly as `send` did before
    /// `Settlement` existed. The address lookup is never even attempted.
    L1,
    /// Only ever settle on the ledger; refuse (`VALIDATION`, nothing sent)
    /// rather than fall back to L1, including on a lookup failure or a
    /// recovered-identity refusal.
    Ledger,
}

/// How quickly an L1 withdrawal should go out - [`Client::send`]'s `speed`.
/// Applies only to L1 withdrawals; a send that settles on the ledger ignores
/// it.
///
/// Payout speeds are not built on the network yet: every withdrawal still goes
/// out immediately and is charged at the Standard rate. The choice is recorded
/// for when batching ships.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PayoutSpeed {
    /// Out within 24 hours. The default when no speed is given.
    #[default]
    Economy,
    /// Out within an hour.
    Standard,
    /// Out straight away, on its own.
    Instant,
}

/// Every [`PayoutSpeed`], in the order a picker should show them (slowest and
/// cheapest first).
pub const PAYOUT_SPEEDS: [PayoutSpeed; 3] = [PayoutSpeed::Economy, PayoutSpeed::Standard, PayoutSpeed::Instant];

impl PayoutSpeed {
    /// The wire spelling: `"economy"`, `"standard"` or `"instant"`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Economy => "economy",
            Self::Standard => "standard",
            Self::Instant => "instant",
        }
    }

    /// Reads a speed from its wire spelling, exactly (lowercase, no
    /// whitespace). Anything else is `VALIDATION` - check it before calling
    /// [`Client::send`] and nothing is sent.
    pub fn parse(text: &str) -> Result<Self, VarnirError> {
        PAYOUT_SPEEDS.into_iter().find(|speed| speed.as_str() == text).ok_or_else(|| {
            let names: Vec<&str> = PAYOUT_SPEEDS.iter().map(PayoutSpeed::as_str).collect();
            VarnirError::validation(format!(
                "speed must be one of: {} (got {:?}). Nothing was sent.",
                names.join(", "),
                text
            ))
        })
    }
}

impl std::fmt::Display for PayoutSpeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for PayoutSpeed {
    type Err = VarnirError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

/// Which path [`Client::send`]'s result actually took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettledOn {
    /// Moved by [`Client::transfer_on_ledger`] - no L1 gas.
    Ledger,
    /// Went out over the chain - the L1 withdrawal path.
    L1,
}

impl SettledOn {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ledger => "ledger",
            Self::L1 => "l1",
        }
    }
}

/// What a send did - and it did not necessarily move money.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendResult {
    pub umid: String,
    /// Set when the transfer is HELD for a co-signature. No money has moved
    /// and none will until a different key confirms it.
    pub proposal: Option<TransferProposal>,
    /// Which path [`Client::send`] actually took: `Ledger` when the
    /// recipient was a Varnir identity or an address of a Varnir wallet
    /// (moved by [`Client::transfer_on_ledger`], no L1 gas), `L1` when it
    /// went out over the chain. `None` for [`Client::transfer_on_ledger`]
    /// called directly - only `send`'s own result is guaranteed to carry
    /// this.
    pub settled_on: Option<SettledOn>,
    /// The payout speed this L1 withdrawal asked for: the `speed` passed to
    /// [`Client::send`], or [`PayoutSpeed::Economy`] when it was `None`. Set
    /// only on an L1 withdrawal that actually went out - `None` on a ledger
    /// settlement (no payout to speed up) and on a held `proposal` (nothing
    /// went out, and the proposal does not carry the speed).
    ///
    /// Not acted on yet: every withdrawal goes out immediately and is charged
    /// at the Standard rate whatever this says.
    pub speed: Option<PayoutSpeed>,
    /// Whether Varnir's API stored the speed choice. Set only when a speed
    /// was passed EXPLICITLY - an omitted speed is the default and is sent
    /// nowhere, so this stays `None`. `Some(true)` when the API answered 2xx
    /// (including "already recorded" - the first choice for a umid wins);
    /// `Some(false)` when it could not be recorded: the API was unreachable
    /// or refused it, no API base URL is configured, or this client's key is
    /// not the identity's own onboarding key.
    ///
    /// `Some(false)` never means the send failed. The money already moved;
    /// only the record of a preference nothing charges on yet is missing.
    pub speed_recorded: Option<bool>,
    /// Set when the payment is HELD for 24 hours by new-recipient protection:
    /// the ledger accepted and debited it, but nothing goes out (or is
    /// credited) until the hold ends, is sped up with the emailed code
    /// ([`Client::speed_up_transfer`]) or is cancelled
    /// ([`Client::cancel_held_transfer`]). `kind` is `L1` on a withdrawal and
    /// `L2` on a ledger transfer. Never set alongside `proposal`.
    pub hold: Option<crate::holds::TransferHold>,
    /// Set when this identity's tenancy fee rode on the send: the member's
    /// shard and the quote (a tenancy member's L1 withdrawal, W2, a transfer
    /// this client tagged on its own, or one tagged through
    /// [`Client::transfer_on_ledger_for_tenant`]), including when the send was
    /// held as a proposal. `None` for a hub user, and when the send went out
    /// plain because tag-free fees are off.
    pub tenant: Option<crate::tenant::TenantFee>,
}

impl SendResult {
    /// True only when the money actually moved.
    pub fn settled(&self) -> bool {
        self.proposal.is_none()
    }

    /// True when it is waiting for a co-signature. NOTHING HAS MOVED.
    pub fn held(&self) -> bool {
        self.proposal.is_some()
    }
}

/// A transfer held for a co-signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferProposal {
    pub id: String,
    pub umid: String,
    pub request: ProposalRequest,
    pub approved_by: Option<String>,
    pub approved_at: Option<String>,
    pub proposed_by: Option<String>,
    pub voided_by: Option<String>,
    pub voided_at: Option<String>,
    pub expires_at: Option<String>,
    /// `"transfer"` for an on-ledger transfer, `"payinvoice"` for an invoice
    /// paid from the balance ([`Client::pay_invoice`]), `"sign"` for an L1
    /// withdrawal.
    pub entry: Option<String>,
    /// Who an on-ledger transfer credits, as stored at the raise. `None` on a
    /// withdrawal, and on a transfer proposal raised before the ledger stored
    /// a recipient - void and resubmit that one.
    pub recipient: Option<ProposalRecipient>,
    /// The shard a co-sign raise holds this proposal's tenancy fee for, in
    /// escrow (`tenantFee.state` "held"): [`Client::confirm_transfer`] names it
    /// as `$o.tenant`, as the ledger requires. `None` when none is held.
    pub tenant_fee_shard: Option<String>,
    /// The tenancy fee a co-sign raise holds in escrow, as the ledger stored it
    /// (`state` "held" until the confirm pays it to `shard`, refunded on a void or
    /// expiry). M-B: a member's tagged invoice payment raised with tag-free fees
    /// on. `None` when the proposal holds none.
    pub tenant_fee: Option<serde_json::Value>,
    /// The invoice a `payinvoice` proposal pays, as the ledger stored it at the
    /// raise. [`Client::confirm_transfer`] names both again (`$o.invoice`,
    /// `$o.wallet`), as the ledger requires. `None` on any other entry; a
    /// `payinvoice` proposal without it cannot be confirmed (void it and pay again).
    pub invoice: Option<ProposalInvoice>,
}

/// The stored invoice of a held `payinvoice` proposal: the invoice id and the
/// wallet it is paid to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalInvoice {
    pub id: String,
    pub wallet: String,
}

/// The stored recipient of a held on-ledger transfer. The contract restores
/// it on confirm, never taking it from the confirmer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalRecipient {
    pub stream: String,
    pub wallet: Option<String>,
    pub to_address: Option<String>,
}

impl TransferProposal {
    /// Whether this proposal can still be confirmed.
    ///
    /// A PROPOSAL WITH NO `expiresAt` IS ALREADY EXPIRED - it fails CLOSED,
    /// which is the contract's own rule. An undated proposal is exactly the
    /// unbounded pre-authorisation the control exists to stop: confirming
    /// SKIPS the spending-policy check, so a stale one is a pre-approved
    /// payment that ignores whatever limits the key has now.
    ///
    /// This is the OPPOSITE of [`LedgerKey::is_expired`], which fails OPEN.
    /// Both are correct. Do not reconcile them - copying either onto the
    /// other silently disarms a control.
    pub fn is_expired(&self) -> bool {
        match self.expires_at.as_deref() {
            None => true,
            // Unparseable is not evidence it is live, and this guards a
            // payment.
            Some(at) => parse_iso8601_ms(at).map(|at| now_ms() >= at).unwrap_or(true),
        }
    }

    /// Single-use: consumed by being confirmed, retired by being voided.
    pub fn is_settled(&self) -> bool {
        self.approved_by.is_some() || self.voided_by.is_some()
    }
}

/// A proposal waiting for a treasury key, as the identity's own stream
/// summarises it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingApproval {
    pub id: String,
    pub umid: String,
    pub network: Option<String>,
    pub token: Option<String>,
    pub amount: Option<String>,
    pub to: Option<String>,
    pub at: Option<String>,
    pub expires_at: Option<String>,
    pub is_expired: bool,
}

/// What an authority can do, as label and stake together say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRole {
    Owner,
    Dual,
    Verifier,
    Proposer,
    Readonly,
    Offledger,
}

impl KeyRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Dual => "dual",
            Self::Verifier => "verifier",
            Self::Proposer => "proposer",
            Self::Readonly => "readonly",
            Self::Offledger => "offledger",
        }
    }
}

/// An authority on an identity, as the ledger stores it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerKey {
    /// The UNTAGGED, on-wire public key - what the ledger holds, not this
    /// SDK's tagged encoding.
    pub public_key: String,
    pub key_type: String,
    pub stake: i64,
    pub label: Option<String>,
    pub umid: Option<String>,
    pub role: KeyRole,
    pub is_owner: bool,
    pub scopes: Vec<String>,
    pub policy: Option<serde_json::Value>,
    pub expire: Option<String>,
}

impl LedgerKey {
    /// Whether this key has lapsed.
    ///
    /// A KEY WITH NO `expire` NEVER EXPIRES - it fails OPEN, which is the
    /// Activeledger engine's own rule rather than a choice this SDK makes.
    /// Almost every authority on the network predates the field, and failing
    /// closed would report every identity as locked out.
    ///
    /// The exact opposite of [`TransferProposal::is_expired`]. Both are
    /// correct; getting either backwards reads as "the control does nothing".
    pub fn is_expired(&self) -> bool {
        match self.expire.as_deref() {
            None => false,
            // Unparseable reads as NOT expired, matching the engine: being
            // stricter here than the thing that actually enforces would
            // report a key dead that still signs.
            Some(at) => parse_iso8601_ms(at).map(|at| now_ms() >= at).unwrap_or(false),
        }
    }
}

/// Where a deposit has got to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepositState {
    /// Varnir has credited it.
    Confirmed,
    /// The chain has seen it; Varnir has not credited it yet.
    Pending,
    /// Neither signal answered yes. NOT proof it never happened - a chain
    /// with no configured pull provider is enough to land here.
    Unknown,
}

/// An independent RPC cross-check of a deposit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L1Lookup {
    pub provider: String,
    pub block_number: Option<i64>,
    pub status: Option<String>,
}

/// A deposit's status from both signals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositStatus {
    pub chain: String,
    pub tx_hash: String,
    pub status: DepositState,
    pub umid: Option<String>,
    pub user_stream: Option<String>,
    pub l1: Option<L1Lookup>,
}

// -- free functions ------------------------------------------------------

/// Whether `value` is a Varnir identity id - exactly 64 lowercase hex
/// characters, no `0x` - as opposed to an L1 address. [`Client::send`] uses
/// this to decide whether `to` names an identity directly (settle on the
/// ledger, no lookup needed) or might instead be an address of a Varnir
/// wallet (needs the wallet-by-address lookup to find out).
pub fn is_identity_id(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `error` is [`Transport::get_checked`] reporting an HTTP 404 -
/// "not a Varnir address" for [`Client::send`]'s routing lookup, as opposed
/// to any other failure (a genuine outage, a timeout, a 5xx).
fn is_not_found_lookup(error: &VarnirError) -> bool {
    error.status == Some(404)
}

/// Whether the ledger refused a ledger credit because the wallet's owner
/// was recovered to a successor identity (Varnir.Recovery). Matched by
/// substring, exactly as the reference does, against the rejection message.
fn is_recovered_identity_refusal(error: &VarnirError) -> bool {
    error.message.contains("Identity recovered")
}

/// Fails fast, before any request, on a `ref_` outside 1-256 characters. An
/// absent `ref_` means omitted, so it is not validated.
pub(crate) fn validate_ref(ref_: Option<&str>, method: &str) -> Result<(), VarnirError> {
    match ref_ {
        Some(r) if r.is_empty() || r.chars().count() > 256 => {
            Err(VarnirError::validation(format!("{method}: ref must be 1-256 characters")))
        }
        _ => Ok(()),
    }
}

/// An L1 contract address as the registry and the L2 partition key store it:
/// lowercase, no `0x` and no Tron `41` prefix.
///
/// Mirrors minigate's own normalisation. If the two ever disagreed, every
/// deposit of that token would miss its registry entry in silence.
pub fn normalise_token_address(address: &str) -> String {
    let lowered = address.trim().to_lowercase();
    if let Some(rest) = lowered.strip_prefix("0x") {
        return rest.to_string();
    }
    if lowered.len() == 42 && lowered.starts_with("41") {
        return lowered[2..].to_string();
    }
    lowered
}

/// This SDK's encoding of the public half of a private key.
pub(crate) fn public_key_for_private_key(private_key: &str) -> Result<String, VarnirError> {
    match keys::key_type_of(private_key) {
        FALCON_512 => Err(keys::falcon_unsupported("public_key_for_private_key")),
        ML_DSA_65 => {
            // A post-quantum private string carries its own public half - a
            // PQ public key is not cheaply re-derivable from the secret the
            // way a secp256k1 one is.
            let (key_type, on_wire) = keys::on_wire_public_key(private_key)?;
            Ok(format!("{key_type}:{on_wire}"))
        }
        _ => {
            let hex = private_key.trim().trim_start_matches("0x");
            let bytes: Result<Vec<u8>, VarnirError> = (0..hex.len())
                .step_by(2)
                .map(|i| {
                    u8::from_str_radix(&hex[i..i + 2], 16)
                        .map_err(|_| VarnirError::validation("a secp256k1 private key must be hex"))
                })
                .collect();
            let pair = activeledger::Secp256k1KeyPair::from_seed(&bytes?, true).map_err(|e| {
                VarnirError::validation(format!("loading the secp256k1 key: {e:?}"))
            })?;
            Ok(pair.public_key())
        }
    }
}

/// Compares two public keys across the representations they arrive in.
///
/// Base64 is NEVER case-folded - two different post-quantum keys can differ
/// only in case - so only the hex form is compared case-insensitively.
pub(crate) fn same_public_key(a: &str, b: &str) -> bool {
    let (Ok((a_type, a_wire)), Ok((b_type, b_wire))) =
        (keys::on_wire_public_key(a), keys::on_wire_public_key(b))
    else {
        return false;
    };
    if a_type != b_type {
        return false;
    }
    if a_type == keys::SECP256K1 {
        return a_wire.trim_start_matches("0x").eq_ignore_ascii_case(b_wire.trim_start_matches("0x"));
    }
    a_wire == b_wire
}

/// A key's role: label first, stake bands underneath as a fail-safe.
///
/// Authorities attached before the label scheme carry no label, so a purely
/// label-driven derivation would report a legacy treasury (stake 80) or
/// read-only (stake 9000) key as a plain non-signing proposer - understating
/// what it can still do.
fn derive_key_role(stake: i64, label: Option<&str>) -> KeyRole {
    // Exact 100, matching Varnir.Keys' own test. The contract writes the
    // customer-service read role at stake 9000, so `>=` would call every
    // read-only key the owner.
    if stake == 100 {
        return KeyRole::Owner;
    }
    match label {
        Some("offledger") => return KeyRole::Offledger,
        Some("treasury") => return KeyRole::Dual,
        Some("verifier") => return KeyRole::Verifier,
        Some("read") => return KeyRole::Readonly,
        _ => {}
    }
    if stake >= 9000 {
        KeyRole::Readonly
    } else if stake >= 80 {
        // Unlabelled at stake 80 really can move funds, and nothing narrows
        // it to confirm-only, so it reads as dual rather than verifier.
        KeyRole::Dual
    } else {
        KeyRole::Proposer
    }
}

/// Whether a key could CONFIRM a treasury proposal.
///
/// Keyed off the ROLE, not a bare stake comparison: a legacy read-only key
/// carries stake 9000 (>= 80), and the contract refuses a read-only or
/// off-ledger key unconditionally before the confirm branch is reached. A
/// stake-only check admits exactly that key - reproduced live, as a Confirm
/// button that always failed at the contract.
pub(crate) fn has_treasury_authority(key: Option<&LedgerKey>) -> bool {
    match key {
        Some(key) => key.stake >= 80 && key.role != KeyRole::Readonly && key.role != KeyRole::Offledger,
        None => false,
    }
}

fn describe_key(key: Option<&LedgerKey>) -> String {
    match key {
        None => "is not attached to this identity at all".to_string(),
        Some(key) if key.role == KeyRole::Readonly || key.role == KeyRole::Offledger => format!(
            "has role '{}', which can never act on a treasury proposal regardless of stake",
            key.role.as_str()
        ),
        Some(key) => format!("only has stake {}", key.stake),
    }
}

/// A gateway's not-found and error paths answer with a bare string or with a
/// `{notFound}`/`{error}` object, sometimes on a 200. Reading fields off
/// either silently yields nothing, which would make a transient node failure
/// indistinguishable from "this identity has no keys".
pub(crate) fn require_stream_doc(doc: &serde_json::Value, what: &str) -> Result<(), VarnirError> {
    if !doc.is_object() || doc["notFound"] == serde_json::Value::Bool(true) || doc["error"].is_string() {
        return Err(VarnirError::with_code(
            ErrorCode::NotFound,
            format!("{what} could not be read: the gateway answered {doc}"),
        ));
    }
    Ok(())
}

pub(crate) fn sha256_hex(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn as_opt_string(value: &serde_json::Value) -> Option<String> {
    value.as_str().filter(|s| !s.is_empty()).map(str::to_string)
}

fn first_line(body: &str) -> String {
    body.lines().next().unwrap_or_default().chars().take(200).collect()
}

pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// `encodeURIComponent`, so a path segment matches the reference byte for
/// byte.
///
/// It matters for more than tidiness: `listLedgerKeys` reads
/// `<identity>:stream`, and the colon has to arrive as `%3A` or the gateway
/// routes it somewhere else.
pub(crate) fn encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'!' | b'~' | b'*'
            | b'\'' | b'(' | b')' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// An ISO-8601 instant as milliseconds since the epoch, or `None` when it
/// cannot be read.
///
/// Deliberately small rather than a date-time dependency: the only instants
/// this SDK parses are the two `expire` fields, both written by the ledger in
/// `YYYY-MM-DDTHH:MM:SS(.sss)?(Z|±HH:MM)` form. What a caller does with an
/// unreadable one differs by field - a proposal fails closed, an authority
/// fails open - so this reports failure rather than picking a default.
pub(crate) fn parse_iso8601_ms(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() < 19 || bytes[4] != b'-' || bytes[7] != b'-' || (bytes[10] != b'T' && bytes[10] != b' ') {
        return None;
    }
    let number = |from: usize, to: usize| text.get(from..to)?.parse::<i64>().ok();
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);

    let rest = &text[19..];
    let mut millis = 0i64;
    let mut offset_at = 0usize;
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits: String = fraction.chars().take_while(char::is_ascii_digit).collect();
        offset_at = 1 + digits.len();
        let padded = format!("{digits:0<3}");
        millis = padded.get(0..3)?.parse().ok()?;
    }

    let offset_minutes = match rest.get(offset_at..).unwrap_or("") {
        "" | "Z" | "z" => 0,
        zone => {
            let sign = match zone.as_bytes().first() {
                Some(b'+') => 1,
                Some(b'-') => -1,
                _ => return None,
            };
            let hours: i64 = zone.get(1..3)?.parse().ok()?;
            let minutes: i64 = zone.get(4..6).unwrap_or("0").parse().ok()?;
            sign * (hours * 60 + minutes)
        }
    };

    // Days from the civil date, Howard Hinnant's algorithm - the standard
    // branch-free form, not a leap-year table to get subtly wrong.
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;

    Some(((days * 86_400 + hour * 3_600 + minute * 60 + second - offset_minutes * 60) * 1_000) + millis)
}

/// Milliseconds since the epoch as JavaScript's `toISOString()` writes them:
/// `YYYY-MM-DDTHH:MM:SS.sssZ`, UTC.
pub(crate) fn iso_from_ms(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let rem = ms.rem_euclid(86_400_000);
    // Civil date from days, Howard Hinnant's algorithm (the inverse of the
    // one in `parse_iso8601_ms`).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3_600_000,
        rem / 60_000 % 60,
        rem / 1_000 % 60,
        rem % 1_000
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_instants_round_trip_as_javascript_writes_them() {
        for text in [
            "2099-01-01T00:00:00.000Z",
            "2020-02-29T23:59:59.999Z",
            "1970-01-01T00:00:00.000Z",
        ] {
            let ms = parse_iso8601_ms(text).unwrap();
            assert_eq!(iso_from_ms(ms), text);
        }
        assert_eq!(iso_from_ms(4_070_908_800_000), "2099-01-01T00:00:00.000Z");
    }

    #[test]
    fn a_colon_in_a_stream_id_is_encoded() {
        assert_eq!(encode_component("abc:stream"), "abc%3Astream");
    }

    #[test]
    fn instants_parse_in_the_forms_the_ledger_writes() {
        assert_eq!(parse_iso8601_ms("1970-01-01T00:00:00.000Z"), Some(0));
        assert_eq!(parse_iso8601_ms("2026-09-21T12:00:00Z"), Some(1_789_992_000_000));
        assert_eq!(parse_iso8601_ms("2026-09-21T13:00:00+01:00"), Some(1_789_992_000_000));
        assert_eq!(parse_iso8601_ms("not a date"), None);
    }

    /// The two expiry rules are opposites, and each is load-bearing in its
    /// own direction. A test that only checked one would let the other be
    /// "fixed" into agreeing with it.
    #[test]
    fn a_missing_expiry_fails_closed_for_a_proposal_and_open_for_a_key() {
        let proposal = TransferProposal {
            id: "P1".into(),
            umid: String::new(),
            request: ProposalRequest::default(),
            approved_by: None,
            approved_at: None,
            proposed_by: None,
            voided_by: None,
            voided_at: None,
            expires_at: None,
            entry: None,
            recipient: None,
            tenant_fee_shard: None,
            tenant_fee: None,
            invoice: None,
        };
        assert!(proposal.is_expired(), "an undated proposal must read as expired");

        let key = LedgerKey {
            public_key: "0xabc".into(),
            key_type: "secp256k1".into(),
            stake: 80,
            label: None,
            umid: None,
            role: KeyRole::Dual,
            is_owner: false,
            scopes: Vec::new(),
            policy: None,
            expire: None,
        };
        assert!(!key.is_expired(), "an undated authority must read as live");
    }

    /// A read-only key carries stake 9000, which passes any `>= 80` test.
    #[test]
    fn a_read_only_key_has_no_treasury_authority_despite_its_stake() {
        let readonly = LedgerKey {
            public_key: "0xabc".into(),
            key_type: "secp256k1".into(),
            stake: 9000,
            label: Some("read".into()),
            umid: None,
            role: derive_key_role(9000, Some("read")),
            is_owner: false,
            scopes: Vec::new(),
            policy: None,
            expire: None,
        };
        assert_eq!(readonly.role, KeyRole::Readonly);
        assert!(!has_treasury_authority(Some(&readonly)));
    }

    #[test]
    fn token_addresses_normalise_the_way_the_registry_stores_them() {
        assert_eq!(normalise_token_address("0xABC"), "abc");
        assert_eq!(
            normalise_token_address("41a614f803b6fd780986a42c78ec9c7f77e6ded13c"),
            "a614f803b6fd780986a42c78ec9c7f77e6ded13c"
        );
    }
}

/// The tokens of a registry stream document, each with whether its entry NAMES
/// its decimals.
pub(crate) fn parse_token_registry(doc: &serde_json::Value) -> Vec<(Token, bool)> {
    let mut tokens = Vec::new();
    let Some(networks) = doc["tokens"].as_object() else {
        return tokens;
    };
    for (network, entries) in networks {
        let Some(entries) = entries.as_object() else { continue };
        for (address, meta) in entries {
            tokens.push((
                Token {
                    network: network.clone(),
                    address: address.clone(),
                    symbol: meta["symbol"].as_str().unwrap_or(address).to_string(),
                    decimals: meta["decimals"].as_u64().unwrap_or(0) as u32,
                    chargeable: meta["chargeable"] == serde_json::Value::Bool(true),
                    // Absent means ENABLED: entries written before the field
                    // existed are live tokens, and defaulting them off would
                    // stop crediting deposits that are already arriving.
                    enabled: meta["enabled"] != serde_json::Value::Bool(false),
                },
                meta["decimals"].as_u64().is_some(),
            ));
        }
    }
    tokens
}
