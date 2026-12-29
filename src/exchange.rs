//! Orders, fills and swaps - the exchange surface.
//!
//! What keeps funds in the traders' control is where the signatures live. A resting
//! order is signed by its maker OFF-LEDGER and verified in-contract against
//! that maker's own authorities, so a matcher carries the order but can
//! never alter its terms or take the funds. A fill or a match is a single
//! transaction that settles both legs or neither.
//!
//! An order read back off a gateway has to be re-emitted in the byte order it
//! arrived in, which is why the book is parsed with [`crate::json`] rather
//! than with `serde_json` - see that module.

use activeledger::canonical::{Object, Value};

use crate::client::{normalise_token_address, sha256_hex, Client, NATIVE_TOKEN_KEY};
use crate::errors::ErrorCode;
use crate::json::parse_ordered;
use crate::networks::to_ledger_code;
use crate::signing::sign_payload;
use crate::transactions::{self, Leg, OrderSide};
use crate::transport::{Base, Request, Verb};
use crate::VarnirError;

/// A market order's default tolerance below the best crossing rate: 0.5%.
pub const DEFAULT_MARKET_SLIPPAGE_BPS: u32 = 50;

/// Basis-point denominator. 1 bps = 1/10000 = 0.01%.
const BPS_DENOMINATOR: u128 = 10_000;

/// One side of a trade as a caller states it: a chain, an optional token and
/// a human amount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderLeg {
    pub chain: String,
    pub amount: String,
    /// The token's L1 contract address, or `None` for the chain's own coin.
    pub token: Option<String>,
}

impl OrderLeg {
    pub fn native(chain: impl Into<String>, amount: impl Into<String>) -> Self {
        Self { chain: chain.into(), amount: amount.into(), token: None }
    }
}

/// One side of a swap: who, and what they put in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapLeg {
    pub identity: String,
    pub chain: String,
    pub amount: String,
    pub token: Option<String>,
}

/// A resting order.
///
/// `raw` is the order EXACTLY as it was signed or received, and it is what
/// goes back on the wire. The decoded fields beside it are a reading of that
/// object, never a replacement for it: the contract re-serialises `raw` to
/// check the maker's signature, so an order rebuilt from its parts would
/// verify against nothing.
#[derive(Debug, Clone, PartialEq)]
pub struct Order {
    pub maker: String,
    pub give: Leg,
    pub want: Leg,
    pub expire: i64,
    pub raw: Object,
}

impl Order {
    /// Reads an order off the wire, keeping the object it arrived as.
    pub fn from_value(value: &Value) -> Result<Self, VarnirError> {
        let Value::Object(raw) = value else {
            return Err(VarnirError::validation("an order must be a JSON object"));
        };
        Ok(Self {
            maker: string_at(raw, "maker")?,
            give: leg_at(raw, "give")?,
            want: leg_at(raw, "want")?,
            expire: match raw.get("expire") {
                Some(Value::Integer(n)) => *n,
                Some(Value::Number(n)) => *n as i64,
                _ => return Err(VarnirError::validation("an order is missing its expire")),
            },
            raw: raw.clone(),
        })
    }
}

/// An order and the maker's signature over it.
#[derive(Debug, Clone, PartialEq)]
pub struct SignedOrder {
    pub order: Order,
    pub sig: String,
    /// The hash the contract keys the order by: hex SHA-256 of its canonical
    /// JSON. It is what a cancel names and what a fill is recorded under.
    pub order_hash: String,
}

/// A resting order as a gateway's book holds it.
#[derive(Debug, Clone, PartialEq)]
pub struct OrderBookEntry {
    pub order: Order,
    /// Usually present, but not guaranteed: an older gateway omits it, and an
    /// order without it cannot be filled directly.
    pub sig: Option<String>,
    pub order_hash: String,
    /// When the gateway first saw it. Price-TIME priority breaks ties on it.
    pub received_at: i64,
}

/// A co-signed swap, part-built.
///
/// Both parties sign the SAME bytes, so this is passed between them
/// collecting signatures. Do not rebuild `body` once anyone has signed: each
/// signature covers the object exactly as it stood.
#[derive(Debug, Clone, PartialEq)]
pub struct SwapTx {
    pub body: Object,
    pub sigs: Vec<(String, String)>,
}

/// What a market order actually did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarketOrderResult {
    /// The settlement umid and the order hash it filled.
    pub fills: Vec<(String, String)>,
    pub spent_give: String,
    pub received_want: String,
    /// What the budget could not place. Reported rather than swept into a
    /// second order - see [`Client::market_order`].
    pub unfilled_give: String,
}

impl Client {
    /// The book's rows as the gateway sent them.
    ///
    /// `GET /book/orders` first: on 2026-10-20 the one-segment `/orders`
    /// answered the ledger's `LEVEL_NOT_FOUND` without reaching the gateway's
    /// handler. An older gateway has no `/book/orders`, so `/orders` is read
    /// when the first answer is not a list (or did not come). Only the
    /// `/orders` read's own failure is an error; a non-list there is an empty
    /// book, as the reference treats it.
    pub(crate) fn order_book_rows(&self) -> Result<Vec<Value>, VarnirError> {
        let book = self
            .send_request(&Request::get(Base::Gateway, "/book/orders"))
            .ok()
            .and_then(|body| parse_ordered(&body).ok());
        if let Some(Value::Array(rows)) = book {
            return Ok(rows);
        }
        let body = self.send_request(&Request::get(Base::Gateway, "/orders"))?;
        match parse_ordered(&body) {
            Ok(Value::Array(rows)) => Ok(rows),
            _ => Ok(Vec::new()),
        }
    }

    /// Every resting order the gateways are carrying.
    pub fn get_order_book(&self) -> Result<Vec<OrderBookEntry>, VarnirError> {
        let rows = self.order_book_rows()?;
        let mut out = Vec::new();
        for row in rows {
            let Value::Object(row) = row else { continue };
            let (Some(order), Ok(order_hash)) = (row.get("order"), string_at(&row, "orderHash")) else {
                continue;
            };
            let Ok(order) = Order::from_value(order) else { continue };
            out.push(OrderBookEntry {
                order,
                sig: string_at(&row, "sig").ok(),
                order_hash,
                received_at: match row.get("receivedAt") {
                    Some(Value::Integer(n)) => *n,
                    Some(Value::Number(n)) => *n as i64,
                    _ => 0,
                },
            });
        }
        Ok(out)
    }

    /// Signs a resting order off-ledger. NOTHING IS SUBMITTED.
    ///
    /// The maker commits to giving `give` for `want` until `expire_ms`, and a
    /// taker fills it later while the maker is offline. `domain` binds the
    /// order to this deployment, which is what stops one signed here being
    /// replayed on another.
    ///
    /// `salt` is an idempotency handle: the same salt reproduces the same
    /// bytes and so the same order hash on a retry. A fresh random one by
    /// default - it is what makes two otherwise identical orders distinct.
    pub fn create_order(
        &self,
        give: &OrderLeg,
        want: &OrderLeg,
        expire_ms: i64,
        salt: Option<&str>,
    ) -> Result<SignedOrder, VarnirError> {
        let contract = self.require_contract_id(&self.swap_contract, "swap_contract", "create_order")?;
        let give_leg = self.resolve_asset_leg(&give.chain, give.token.as_deref(), &give.amount, "create_order")?;
        let want_leg = self.resolve_asset_leg(&want.chain, want.token.as_deref(), &want.amount, "create_order")?;
        // A new order's give cannot exceed what is still available once this
        // identity's other open orders are counted, or one of them is left
        // unfillable. The book read behind this is best-effort - see the
        // guard itself.
        self.assert_within_available(&give_leg, "create_order")?;

        let salt = match salt {
            Some(salt) => {
                let candidate = salt.strip_prefix("0x").unwrap_or(salt);
                if candidate.is_empty() || !candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(VarnirError::validation(
                        "create_order: salt must be a hex string when supplied",
                    ));
                }
                salt.to_string()
            }
            None => random_hex_32()?,
        };

        // The domain names the contract by its BARE id, not the `@1` form a
        // transaction uses - the contract compares it against its own id.
        let order = transactions::order(
            &self.identity,
            &give_leg,
            &want_leg,
            expire_ms,
            &salt,
            &self.namespace,
            &contract,
        );
        let canonical = transactions::canonical_string(&order)?;

        Ok(SignedOrder {
            order: Order {
                maker: self.identity.clone(),
                give: give_leg,
                want: want_leg,
                expire: expire_ms,
                raw: order,
            },
            sig: sign_payload(&canonical, &self.private_key)?,
            // Exactly as Varnir.Swap computes it: hex SHA-256 of the same
            // canonical JSON that was signed.
            order_hash: sha256_hex(&canonical),
        })
    }

    /// Publishes a signed order to EVERY gateway's book.
    ///
    /// A fan-out rather than a failover: each gateway keeps its own book, so
    /// an order posted to one is invisible to a taker reading another. One
    /// gateway accepting is enough to be tradeable - the contract, not any
    /// gateway, is the authority on the signature and on the maker's balance
    /// at match time.
    pub fn post_order(&self, signed: &SignedOrder) -> Result<(), VarnirError> {
        self.post_order_or_gate(signed).map_err(|(error, _)| error)
    }

    /// [`Client::post_order`], whose error also says whether a gateway asked
    /// for approval: when another did not answer, the error is "unknown"
    /// instead.
    pub(crate) fn post_order_or_gate(&self, signed: &SignedOrder) -> Result<(), (VarnirError, bool)> {
        let body = transactions::canonical_string(
            &Object::new()
                .set("order", signed.order.raw.clone())
                .set("sig", signed.sig.as_str())
                .set("orderHash", signed.order_hash.as_str()),
        )
        .map_err(|error| (error, false))?;
        let request = Request::new(Verb::Post, Base::Gateway, "/order").with_body(body, "text/plain");

        let mut refusals = Vec::new();
        let mut plan_limit = None;
        let mut approval_required = None;
        let mut unanswered = false;
        for answer in self.transport.send_all(&request) {
            match answer {
                // Only "ok" says it is booked; anything but "ok" or "fail" (a
                // proxy's page) says nothing.
                Ok(response) if response.is_success() && has_status(&response.body, "ok") => return Ok(()),
                Ok(response) => {
                    if response.is_success() && has_status(&response.body, "fail") {
                        let doc: serde_json::Value =
                            serde_json::from_str(&response.body).unwrap_or_default();
                        // The gateway's open-orders plan cap, and its approval
                        // gate (treasury trading 5.13): this order needs a
                        // second key's approval before it can rest.
                        if let Some(refusal) = crate::helpers::parse_plan_limit(&doc) {
                            plan_limit.get_or_insert(VarnirError::with_code(
                                ErrorCode::PlanLimit,
                                refusal.error,
                            ));
                        } else if doc["code"] == "APPROVAL_REQUIRED" {
                            let message = doc["error"]
                                .as_str()
                                .filter(|e| !e.is_empty())
                                .unwrap_or("Order needs approval");
                            approval_required.get_or_insert(VarnirError::with_code(
                                ErrorCode::TreasuryGated,
                                message,
                            ));
                        }
                    } else {
                        unanswered = true;
                    }
                    refusals.push(first_line(&response.body));
                }
                Err(error) => {
                    unanswered = true;
                    refusals.push(error.message);
                }
            }
        }
        // A gateway that did not answer may have booked the order, so a
        // refusal from another is the answer only when every one refused.
        let gated = plan_limit.is_none() && approval_required.is_some();
        if let Some(error) = plan_limit.or(approval_required).filter(|_| !unanswered) {
            return Err((error, gated));
        }
        let message = if unanswered {
            "the order may be resting: not every gateway answered. Check your open orders before placing it again. "
        } else {
            "no gateway accepted the order: "
        };
        Err((
            VarnirError::unreachable(format!("{message}{}", refusals.join("; ")))
                // One of them may have booked it; placing it again signs a second order.
                .repeat_safe(refusals.is_empty()),
            gated,
        ))
    }

    /// Asks every gateway to drop one order from its in-memory book now.
    ///
    /// A propagation speed-up, never the authority: the on-ledger marker is
    /// what makes an order unfillable, and each gateway's own periodic sweep
    /// is the backstop. So a gateway that is down, slow or unreachable is
    /// ignored rather than reported.
    pub fn prune_order(&self, order_hash: &str) {
        let Ok(body) = transactions::canonical_string(&Object::new().set("orderHash", order_hash))
        else {
            return;
        };
        let request =
            Request::new(Verb::Post, Base::Gateway, "/order/prune").with_body(body, "text/plain");
        let _ = self.transport.send_all(&request);
    }

    /// Fills a maker's resting order. THIS client is the taker.
    ///
    /// One transaction settles both legs or neither. `fill_amount` takes only
    /// part of the order, at the maker's OWN signed rate; it must divide
    /// evenly, and a fill that would leave a fractional smallest unit is
    /// refused here and by the contract, so no dust is ever created. The fill
    /// amount is not part of the maker's signature, so a partial fill needs
    /// nothing new from them.
    ///
    /// `min_receive` is this fill's own floor, carried into the transaction
    /// so the CONTRACT enforces it rather than this client trusting the book
    /// it read.
    pub fn fill_order(
        &self,
        signed: &SignedOrder,
        fill_amount: Option<&str>,
        min_receive: Option<&str>,
    ) -> Result<String, VarnirError> {
        let contract = self.require_contract(&self.swap_contract, "swap_contract", "fill_order")?;
        if signed.order.maker == self.identity {
            return Err(VarnirError::validation(
                "fill_order: you cannot fill your own order (maker and taker are the same identity)",
            ));
        }

        let want_amount = parse_units(&signed.order.want.amount, "the order's want")?;
        let give_amount = parse_units(&signed.order.give.amount, "the order's give")?;
        let fill_want = match fill_amount {
            None => want_amount,
            Some(amount) => {
                let fill = parse_units(amount, "fill_amount")?;
                if fill == 0 {
                    return Err(VarnirError::validation("fill_order: fill_amount must be greater than 0"));
                }
                if fill > want_amount {
                    return Err(VarnirError::validation(format!(
                        "fill_order: fill_amount {fill} exceeds the order's want of {want_amount}"
                    )));
                }
                if (give_amount * fill) % want_amount != 0 {
                    return Err(VarnirError::validation(format!(
                        "fill_order: a partial fill of {fill} does not divide the order evenly \
                         (give {give_amount} / want {want_amount}) - it would leave \
                         fractional-unit dust. Pick a fill amount where give x fill is \
                         divisible by want"
                    )));
                }
                fill
            }
        };
        if let Some(min_receive) = min_receive {
            if parse_units(min_receive, "min_receive")? == 0 {
                return Err(VarnirError::validation("fill_order: min_receive must be greater than 0"));
            }
        }

        let taker_leg = Leg {
            network: signed.order.want.network.clone(),
            token: signed.order.want.token.clone(),
            amount: fill_want.to_string(),
        };
        let tx = transactions::fill(
            &self.identity,
            &taker_leg,
            min_receive,
            OrderSide { maker: &signed.order.maker, order: &signed.order.raw, sig: &signed.sig },
            &contract,
            &self.namespace,
            self.expire(),
        );
        let umid = self.submit(tx, &self.identity)?.umid;
        if umid.is_empty() {
            return Err(VarnirError::with_code(
                ErrorCode::OutcomeUnknown,
                "The ledger accepted the fill but returned no transaction id to track it by.",
            ));
        }
        Ok(umid)
    }

    /// Settles two resting orders against each other, with this client as the
    /// neutral submitter.
    ///
    /// Neither party is live, so both ride in `$o` and the contract verifies
    /// both of their signatures. This client authorises the submission and
    /// nothing else: it is neither debited nor credited, which is what keeps
    /// a matcher from moving funds.
    ///
    /// Full-fill only. The checks here fail fast; the contract is
    /// authoritative and additionally enforces what remains on-ledger.
    pub fn match_orders(&self, a: &SignedOrder, b: &SignedOrder) -> Result<String, VarnirError> {
        let contract = self.require_contract(&self.swap_contract, "swap_contract", "match_orders")?;
        if a.order.maker == b.order.maker {
            return Err(VarnirError::validation(
                "match_orders: cannot match two orders from the same identity (self-trade)",
            ));
        }
        let same_asset = |x: &Leg, y: &Leg| x.network == y.network && x.token == y.token;
        if !same_asset(&a.order.give, &b.order.want) || !same_asset(&a.order.want, &b.order.give) {
            return Err(VarnirError::validation(
                "match_orders: orders do not match - a.give/b.want and a.want/b.give must be the same assets",
            ));
        }
        let (a_want, b_want) = (
            parse_units(&a.order.want.amount, "a.want")?,
            parse_units(&b.order.want.amount, "b.want")?,
        );
        let (a_give, b_give) = (
            parse_units(&a.order.give.amount, "a.give")?,
            parse_units(&b.order.give.amount, "b.give")?,
        );
        // Cross-multiplied, so the rate is compared exactly rather than
        // through a division that would round.
        if a_want * b_want != a_give * b_give {
            return Err(VarnirError::validation(
                "match_orders: orders do not match - different price (only same-rate orders match)",
            ));
        }

        let tx = transactions::match_orders(
            &self.identity,
            OrderSide { maker: &a.order.maker, order: &a.order.raw, sig: &a.sig },
            OrderSide { maker: &b.order.maker, order: &b.order.raw, sig: &b.sig },
            &contract,
            &self.namespace,
            self.expire(),
        );
        Ok(self.submit(tx, &self.identity)?.umid)
    }

    /// Cancels one of this identity's own resting orders.
    ///
    /// An instant, provable cancel independent of the order's expiry: it
    /// marks the hash consumed on the maker's own state, and any later fill
    /// carrying that order is then rejected. Safe after a fill - the contract
    /// leaves a completed fill's marker alone.
    pub fn cancel_order(&self, order_hash: &str) -> Result<String, VarnirError> {
        let contract = self.require_contract(&self.swap_contract, "swap_contract", "cancel_order")?;
        let tx = transactions::cancel_order(
            &self.identity,
            order_hash,
            &contract,
            &self.namespace,
            self.expire(),
        );
        let umid = self.submit(tx, &self.identity)?.umid;
        // The cancel has already committed the terminal marker on-ledger, so
        // the order can never be filled from here on. This only asks the
        // gateways to forget it sooner than their own sweep would.
        self.prune_order(order_hash);
        Ok(umid)
    }

    /// Builds an UNSIGNED two-leg swap between two identities.
    ///
    /// Both parties are inputs, so both must sign it before it can be
    /// submitted: `build_swap` -> each party's `sign_swap` -> `submit_swap`.
    /// Because both assets are L2 balances on the same ledger, the two legs
    /// may be on DIFFERENT chains - that is two credits, not a bridge.
    pub fn build_swap(&self, maker: &SwapLeg, taker: &SwapLeg) -> Result<SwapTx, VarnirError> {
        let contract = self.require_contract(&self.swap_contract, "swap_contract", "build_swap")?;
        if maker.identity.is_empty() || taker.identity.is_empty() {
            return Err(VarnirError::validation("build_swap: a swap leg is missing an identity"));
        }
        if maker.identity == taker.identity {
            return Err(VarnirError::validation(
                "build_swap: a swap needs two different identities (maker and taker cannot be the same)",
            ));
        }

        let maker_leg =
            self.resolve_asset_leg(&maker.chain, maker.token.as_deref(), &maker.amount, "build_swap")?;
        let taker_leg =
            self.resolve_asset_leg(&taker.chain, taker.token.as_deref(), &taker.amount, "build_swap")?;
        // Only when the maker is THIS identity: reserved is computed from
        // this identity's own resting orders, so a taker building the swap
        // has nothing to check the maker's leg against.
        if maker.identity == self.identity {
            self.assert_within_available(&maker_leg, "build_swap")?;
        }

        Ok(SwapTx {
            body: transactions::swap(
                &maker.identity,
                &maker_leg,
                &taker.identity,
                &taker_leg,
                &contract,
                &self.namespace,
                self.expire(),
            ),
            sigs: Vec::new(),
        })
    }

    /// Adds this client's signature to a swap. Local: it issues no request.
    ///
    /// Each party signs on their own client, over the SAME bytes.
    pub fn sign_swap(&self, tx: &mut SwapTx) -> Result<(), VarnirError> {
        let message = transactions::canonical_string(&tx.body)?;
        let signature = sign_payload(&message, &self.private_key)?;
        tx.sigs.retain(|(key, _)| key != &self.identity);
        tx.sigs.push((self.identity.clone(), signature));
        Ok(())
    }

    /// Submits a swap.
    ///
    /// REFUSES AN UNSIGNED ONE. [`Client::sign_swap`] is a local call that
    /// issues no request, which makes it the step that gets skipped - and a
    /// swap submitted without it goes out with an empty `$sigs`, which the
    /// ledger answers with a signature error that says nothing about the
    /// missing call.
    ///
    /// A swap carrying ONE signature is still sent. It is the ordinary
    /// intermediate state - the maker signs and hands the object on - and
    /// whether both inputs are covered is the ledger's to decide, not this
    /// client's.
    pub fn submit_swap(&self, tx: &SwapTx) -> Result<String, VarnirError> {
        if tx.sigs.is_empty() {
            return Err(VarnirError::validation(
                "submit_swap: this swap carries no signatures at all. Each party calls \
                 sign_swap on their own client first - it is a local call that sends \
                 nothing, so it is easy to leave out",
            ));
        }
        let envelope = transactions::envelope_multi(tx.body.clone(), &tx.sigs);
        Ok(self.submit_envelope(envelope)?.umid)
    }

    /// Fills immediately against the best-priced resting order that crosses
    /// this taker, instead of resting a new order and waiting.
    ///
    /// CROSSING: a market order sets no floor on what it wants back, so every
    /// resting order on the matching asset pair crosses it. Only the RATE
    /// differs, which is what the ranking is for: most want-asset per unit
    /// spent, compared cross-multiplied so there is no division and no
    /// rounding, ties broken by the earliest seen.
    ///
    /// ONE ORDER PER CALL, deliberately. Walking several makers means several
    /// transactions and a slippage floor split across differing rates, for a
    /// benefit the caller can have anyway by calling again against the
    /// refreshed book. What the chosen order cannot take is reported as
    /// `unfilled_give` rather than swept into a second fill.
    pub fn market_order(
        &self,
        give: &OrderLeg,
        want_network: &str,
        want_token: Option<&str>,
        max_slippage_bps: Option<u32>,
    ) -> Result<MarketOrderResult, VarnirError> {
        self.require_contract_id(&self.swap_contract, "swap_contract", "market_order")?;
        let bps = u128::from(max_slippage_bps.unwrap_or(DEFAULT_MARKET_SLIPPAGE_BPS));
        if bps >= BPS_DENOMINATOR {
            return Err(VarnirError::validation(
                "market_order: max_slippage_bps must be in [0, 10000) (basis points, 10000 = 100%)",
            ));
        }
        let give_leg =
            self.resolve_asset_leg(&give.chain, give.token.as_deref(), &give.amount, "market_order")?;
        // The want side goes through the same alias-or-ledger-code
        // normalisation the give side gets, so neither traps a caller on the
        // distinction between 'niles' and 'TRX-NILE'.
        let want_code = to_ledger_code(want_network);
        let want_key = want_token.map(normalise_token_address).unwrap_or_else(|| NATIVE_TOKEN_KEY.to_string());
        let budget = parse_units(&give_leg.amount, "the give amount")?;

        let now = crate::client::now_ms();
        let mut candidates: Vec<OrderBookEntry> = self
            .get_order_book()?
            .into_iter()
            .filter(|entry| {
                entry.order.maker != self.identity
                    && entry.order.expire > now
                    && entry.order.want.network == give_leg.network
                    && entry.order.want.token == give_leg.token
                    && entry.order.give.network == want_code
                    && entry.order.give.token == want_key
            })
            .collect();
        candidates.sort_by(|a, b| {
            let left = units(&a.order.give.amount) * units(&b.order.want.amount);
            let right = units(&b.order.give.amount) * units(&a.order.want.amount);
            right.cmp(&left).then(a.received_at.cmp(&b.received_at))
        });

        if candidates.is_empty() {
            return Err(VarnirError::with_code(
                ErrorCode::NotFound,
                format!(
                    "market_order: no crossing liquidity - no resting order gives \
                     {want_code}/{want_key} for {}/{}",
                    give_leg.network, give_leg.token
                ),
            ));
        }

        let mut saw_unsigned = false;
        let mut saw_raced = false;
        for candidate in &candidates {
            let Some(sig) = &candidate.sig else {
                saw_unsigned = true;
                continue;
            };
            let order_give = units(&candidate.order.give.amount);
            let order_want = units(&candidate.order.want.amount);
            if order_give == 0 || order_want == 0 {
                continue;
            }
            // Round the fill DOWN to a multiple of the order's smallest
            // dust-free step, so a partial fill never leaves a fraction of a
            // smallest unit behind.
            let step = order_want / gcd(order_give, order_want);
            let capped = budget.min(order_want);
            let fill_want = (capped / step) * step;
            if fill_want == 0 {
                continue;
            }
            let fill_give = order_give * fill_want / order_want;
            let min_receive = fill_give * (BPS_DENOMINATOR - bps) / BPS_DENOMINATOR;

            let signed = SignedOrder {
                order: candidate.order.clone(),
                sig: sig.clone(),
                order_hash: candidate.order_hash.clone(),
            };
            match self.fill_order(&signed, Some(&fill_want.to_string()), Some(&min_receive.to_string())) {
                Ok(umid) => {
                    return Ok(MarketOrderResult {
                        fills: vec![(umid, candidate.order_hash.clone())],
                        spent_give: fill_want.to_string(),
                        received_want: fill_give.to_string(),
                        unfilled_give: (budget - fill_want).to_string(),
                    })
                }
                // The order was consumed between the book read and the fill -
                // the book can lag the on-ledger marker, and the live matcher
                // may settle a resting maker first. Try the next best maker
                // rather than failing the whole market order. Any OTHER error
                // is real and propagates, and so does this one after a lost
                // reply: it can be OUR fill that settled the order, and the
                // next order would be a second payment.
                Err(error) if error.code == ErrorCode::AlreadySettled && !error.after_transport_failure => {
                    saw_raced = true;
                    continue;
                }
                Err(error) => return Err(error),
            }
        }

        if saw_raced {
            return Err(VarnirError::with_code(
                ErrorCode::AlreadySettled,
                format!(
                    "market_order: crossing liquidity for {want_code}/{want_key} existed, but \
                     every fillable order was consumed before this could take it - the book \
                     raced us. Retry against the refreshed book"
                ),
            ));
        }
        if saw_unsigned {
            return Err(VarnirError::with_code(
                ErrorCode::NotFound,
                format!(
                    "market_order: crossing liquidity exists for {want_code}/{want_key}, but the \
                     gateway's book carried no maker signature for any of it, so it cannot be \
                     filled directly"
                ),
            ));
        }
        Err(VarnirError::validation(format!(
            "market_order: crossing orders exist for {want_code}/{want_key}, but none can accept \
             a fill of {} without leaving fractional-unit dust",
            give_leg.amount
        )))
    }
}

fn string_at(object: &Object, key: &str) -> Result<String, VarnirError> {
    match object.get(key) {
        Some(Value::String(value)) => Ok(value.clone()),
        _ => Err(VarnirError::validation(format!("expected a string at {key:?}"))),
    }
}

fn leg_at(object: &Object, key: &str) -> Result<Leg, VarnirError> {
    match object.get(key) {
        Some(Value::Object(leg)) => Ok(Leg {
            network: string_at(leg, "network")?,
            token: string_at(leg, "token")?,
            amount: string_at(leg, "amount")?,
        }),
        _ => Err(VarnirError::validation(format!("expected a leg object at {key:?}"))),
    }
}

/// An amount in smallest units. Refuses anything that is not a plain decimal
/// integer - a float here would round someone's money.
fn parse_units(amount: &str, what: &str) -> Result<u128, VarnirError> {
    amount.parse::<u128>().map_err(|_| {
        VarnirError::validation(format!(
            "{what} must be a decimal integer string in smallest units, got {amount:?}"
        ))
    })
}

fn units(amount: &str) -> u128 {
    amount.parse().unwrap_or(0)
}

fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let next = a % b;
        a = b;
        b = next;
    }
    a.max(1)
}

/// minigate answers an error path with `{"status":"fail"}` on a 200, so the
/// status code alone would read that as acceptance.
fn has_status(body: &str, status: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body)
        .map(|doc| doc["status"] == status)
        .unwrap_or(false)
}

fn first_line(body: &str) -> String {
    body.lines().next().unwrap_or_default().chars().take(200).collect()
}

fn random_hex_32() -> Result<String, VarnirError> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| VarnirError::validation(format!("no OS random source for an order salt: {e}")))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
