//! The deterministic helpers every Varnir client shares, pure and offline:
//! signed messages, address-poisoning lookalikes, a payout's status words,
//! plan-limit refusals, where Advanced wallets are offered, the markets
//! access text and a membership record's tenant.
//!
//! Each is pinned by its own `core.json` section (`signedMessages`,
//! `findLookalike`, `payoutStatus`, `parsePlanLimit`, `advancedOfferedOn`,
//! `marketsAccessMessage`, `membershipMasterOf`), generated from the
//! TypeScript reference. Signing itself is Activeledger's, through
//! [`crate::signing`].

use serde_json::Value as Json;

use crate::signing::{sign_payload, verify_payload};
use crate::VarnirError;

// -- signed messages -------------------------------------------------------

/// What every Varnir signed message starts with, modelled on EIP-191's
/// `personal_sign`. Nothing a wallet signs as a message can therefore also
/// parse as a ledger transaction (always `{`) or an API request (an HTTP
/// verb), so a signature collected here cannot be replayed as either.
pub const SIGNED_MESSAGE_PREFIX: &str = "\x19Varnir Signed Message:\n";

/// The longest message that may be signed, in UTF-8 BYTES.
pub const MAX_SIGNED_MESSAGE_BYTES: usize = 2048;

/// The exact text a signed message's signature covers: the prefix, the
/// message's UTF-8 byte length, then the message.
pub fn signed_message_text(message: &str) -> String {
    format!("{SIGNED_MESSAGE_PREFIX}{}{message}", message.len())
}

/// Why a message cannot be signed, or `None` when it can.
pub fn signed_message_problem(message: &str) -> Option<String> {
    if message.trim().is_empty() {
        return Some("Enter a message to sign.".to_string());
    }
    if message.len() > MAX_SIGNED_MESSAGE_BYTES {
        return Some(format!(
            "A signed message can be at most {MAX_SIGNED_MESSAGE_BYTES} bytes."
        ));
    }
    None
}

/// Signs `message` as a Varnir signed message with any key this SDK signs
/// with, returning the base64 signature. `VALIDATION` for an empty or
/// oversized message.
pub fn sign_message(message: &str, private_key: &str) -> Result<String, VarnirError> {
    if let Some(problem) = signed_message_problem(message) {
        return Err(VarnirError::validation(problem));
    }
    sign_payload(&signed_message_text(message), private_key)
}

/// True when `signature_base64` is a Varnir signed-message signature over
/// `message` by `public_key`. Never fails: anything malformed is `false`.
/// It says the key signed the message, nothing more; which identity holds
/// the key is a ledger question.
pub fn verify_message(message: &str, signature_base64: &str, public_key: &str) -> bool {
    if signed_message_problem(message).is_some() {
        return false;
    }
    verify_payload(
        &signed_message_text(message),
        signature_base64.trim(),
        public_key.trim(),
    )
}

// -- address lookalikes ----------------------------------------------------

/// How close a lookalike is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LookalikeLevel {
    /// The first 3 and last 4 compared characters match.
    Strong,
    /// The first 2 and last 2, or 6 or more at one end alone.
    Weak,
}

/// A trusted address a candidate resembles.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Lookalike {
    /// The trusted address, as given.
    pub of: String,
    pub level: LookalikeLevel,
    /// How many leading and trailing characters (of the compared part) match.
    pub start: usize,
    pub end: usize,
}

const BASE58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn all_base58(s: &str) -> bool {
    s.chars().all(|c| BASE58.contains(c))
}

/// The part of an address that is compared, normalised, with its kind and
/// its full normalised form - or `None` for anything that is not an address
/// of a kind compared on this network.
fn comparable_part(network: &str, address: &str) -> Option<(&'static str, String, String)> {
    let family = crate::networks::network_family(network)?;
    let a = address.trim();
    match family.as_str() {
        "evm" => {
            let ok = a.len() == 42
                && a.starts_with("0x")
                && a[2..].bytes().all(|b| b.is_ascii_hexdigit());
            ok.then(|| ("evm", a[2..].to_lowercase(), a.to_lowercase()))
        }
        "tron" => {
            let ok = a.chars().count() == 34 && a.starts_with('T') && all_base58(&a[1..]);
            ok.then(|| ("tron", a[1..].to_string(), a.to_string()))
        }
        "bitcoin" => {
            let lower = a.to_lowercase();
            let hrp = if lower.starts_with("bcrt1") {
                Some(4)
            } else if lower.starts_with("bc1") || lower.starts_with("tb1") {
                Some(2)
            } else {
                None
            };
            if let Some(hrp) = hrp {
                let data = &lower[hrp + 1..];
                let single_case = a == lower || a == a.to_uppercase();
                if data.len() >= 10
                    && data.bytes().all(|b| b.is_ascii_alphanumeric())
                    && single_case
                {
                    return Some(("bech32", lower[hrp + 2..].to_string(), lower));
                }
            }
            let n = a.chars().count();
            let ok = matches!(a.chars().next(), Some('1' | '2' | '3' | 'm' | 'n'))
                && (26..=35).contains(&n)
                && all_base58(&a[1..]);
            ok.then(|| ("base58", a[1..].to_string(), a.to_string()))
        }
        _ => None,
    }
}

/// The trusted address `candidate` most resembles on `network`, or `None`.
///
/// `trusted` is every address for this network the user has PAID or SAVED,
/// plus their own wallets - NEVER addresses that only sent to the user: that
/// is where an attacker's dust address lives. A candidate equal to a trusted
/// address is known, not a lookalike. `None` also for an address that does
/// not parse, so validate the exact string you will send first and pass
/// that same string.
///
/// The part every address of a kind shares is not counted (`0x`, Tron's `T`,
/// a bech32 `tb1q`, a legacy version character). EVM and bech32 ignore case;
/// Tron and legacy Bitcoin compare their ENDS ignoring case (c/C look alike
/// to a person, and an attacker grinds the cheaper folded match) while
/// equality stays exact.
pub fn find_lookalike(network: &str, candidate: &str, trusted: &[&str]) -> Option<Lookalike> {
    let (kind, c_part, c_full) = comparable_part(network, candidate)?;
    let folded = kind == "tron" || kind == "base58";
    let cmp = |part: &str| {
        if folded {
            part.to_lowercase()
        } else {
            part.to_string()
        }
    };
    let c_cmp: Vec<char> = cmp(&c_part).chars().collect();
    let mut best: Option<Lookalike> = None;
    let mut best_score: i64 = -1;
    for known in trusted {
        let Some((p_kind, p_part, p_full)) = comparable_part(network, known) else {
            continue;
        };
        if p_kind != kind {
            continue;
        }
        if p_full == c_full {
            return None;
        }
        let p_cmp: Vec<char> = cmp(&p_part).chars().collect();
        if p_cmp == c_cmp {
            let score = 2000 + c_cmp.len() as i64;
            if score > best_score {
                best_score = score;
                best = Some(Lookalike {
                    of: (*known).to_string(),
                    level: LookalikeLevel::Strong,
                    start: c_cmp.len(),
                    end: 0,
                });
            }
            continue;
        }
        let start = c_cmp.iter().zip(&p_cmp).take_while(|(a, b)| a == b).count();
        // The suffix is counted only up to what the prefix has not covered.
        let limit = c_cmp.len().min(p_cmp.len()) - start;
        let end = c_cmp
            .iter()
            .rev()
            .zip(p_cmp.iter().rev())
            .take(limit)
            .take_while(|(a, b)| a == b)
            .count();
        let level = if start >= 3 && end >= 4 {
            LookalikeLevel::Strong
        } else if (start >= 2 && end >= 2) || start >= 6 || end >= 6 {
            LookalikeLevel::Weak
        } else {
            continue;
        };
        let score = if level == LookalikeLevel::Strong {
            1000
        } else {
            0
        } + (start + end) as i64;
        if score > best_score {
            best_score = score;
            best = Some(Lookalike {
                of: (*known).to_string(),
                level,
                start,
                end,
            });
        }
    }
    best
}

// -- payout status ---------------------------------------------------------

/// What a payout's status is shown as.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PayoutStatusView {
    /// `pending`, `confirmed`, `failed`, `held` or `cancelled`.
    pub tone: String,
    /// The headline badge text.
    pub label: String,
    /// One plain sentence for a detail page, or `None`.
    pub detail: Option<String>,
    /// Nothing about it will change any more (stop polling).
    #[serde(rename = "final")]
    pub is_final: bool,
}

/// THE one place a transaction's status is turned into words, so a payout
/// can never read "Confirmed" in one place and "Failed" in another.
///
/// `status` is whether the LEDGER transaction committed (`pending`,
/// `confirmed`, `failed`); `outcome` is a withdrawal's recorded L1 result
/// (`sent`, `failed-on-chain`, `failed-before-inclusion`) - a failed one is
/// always refunded, so it reads "Failed — refunded"; `kind` `withdrawal`
/// makes a bare failure read refunded too; `hold` is the new-recipient
/// hold's state.
pub fn payout_status(
    status: &str,
    outcome: Option<&str>,
    kind: Option<&str>,
    hold: Option<&str>,
) -> PayoutStatusView {
    payout_status_with_refund(status, outcome, kind, hold, None)
}

/// [`payout_status`] with the reference's `refundAt`: set when the network
/// refused the payout at the gas estimate (e.g. the recipient is a contract
/// that does not accept coin sends), as the time it is refunded should read.
/// Then it reads "Awaiting refund" until the refund, and "Failed — refunded"
/// with the same reason after it.
pub fn payout_status_with_refund(
    status: &str,
    outcome: Option<&str>,
    kind: Option<&str>,
    hold: Option<&str>,
    refund_at: Option<&str>,
) -> PayoutStatusView {
    let view = |tone: &str, label: &str, detail: Option<&str>, is_final: bool| PayoutStatusView {
        tone: tone.to_string(),
        label: label.to_string(),
        detail: detail.map(str::to_string),
        is_final,
    };
    const REFUNDED: &str = "Failed \u{2014} refunded";
    if hold == Some("held") {
        return view(
            "held",
            "Held",
            Some("The first payment to a new recipient waits 24 hours. Nothing has been sent yet."),
            false,
        );
    }
    if hold == Some("cancelled") {
        return view(
            "cancelled",
            "Cancelled",
            Some("Cancelled while held. Nothing was sent."),
            true,
        );
    }
    if let Some(at) = refund_at.filter(|a| !a.is_empty()) {
        const REFUSED: &str = "The network refused this send to the recipient address (for example, a contract \
                               that does not accept coin sends)";
        if outcome == Some("failed-on-chain") || outcome == Some("failed-before-inclusion") || status == "failed" {
            let detail = format!(
                "{REFUSED}, so the full amount was refunded to your balance and Varnir covered any network fee. \
                 Recorded on the ledger."
            );
            return view("failed", REFUNDED, Some(&detail), true);
        }
        if status == "confirmed" || outcome == Some("sent") {
            return view("confirmed", "Confirmed", None, true);
        }
        let detail = format!(
            "{REFUSED}. Varnir keeps re-checking it; if it is still refused at {at}, the full amount is refunded to \
             your balance automatically."
        );
        return view("held", "Awaiting refund", Some(&detail), false);
    }
    if outcome == Some("failed-on-chain") {
        return view(
            "failed",
            REFUNDED,
            Some(
                "The payout was included on chain but failed. The full amount was refunded to your balance and Varnir \
                 covered the network fee. Recorded on the ledger.",
            ),
            true,
        );
    }
    if outcome == Some("failed-before-inclusion") {
        return view(
            "failed",
            REFUNDED,
            Some(
                "The payout never made it into a block (cancelled or expired). The full amount was refunded to your \
                 balance. Recorded on the ledger.",
            ),
            true,
        );
    }
    if status == "failed" {
        return if kind == Some("withdrawal") {
            view(
                "failed",
                REFUNDED,
                Some("The payout failed and the full amount was refunded."),
                true,
            )
        } else {
            view("failed", "Failed", None, true)
        };
    }
    if status == "confirmed" || outcome == Some("sent") {
        return view("confirmed", "Confirmed", None, true);
    }
    view("pending", "Pending", None, false)
}

// -- plan limits -----------------------------------------------------------

/// A plan-limit refusal, identical from every gate (`@varnir/plan-limits`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanLimitRefusal {
    /// Always `"plan_limit"`.
    pub code: String,
    /// `standardWallets`, `advancedWallets`, `pendingInvoices`, `openOrders`
    /// or `csvExport`.
    pub limit: String,
    pub plan_id: String,
    /// The plan's display name ("Free", "Acme Desk Pro"), at most 60
    /// characters; `"current"` for an unknown plan with none.
    pub plan_name: String,
    pub count: serde_json::Number,
    pub cap: serde_json::Number,
    /// Set for a per-network wallet cap.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// The account is already PAST a wallet cap: new wallets, invoices and
    /// orders are paused, funds are not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub over: Option<bool>,
    /// The plan could not be read, so Free's limits were applied: retry
    /// shortly rather than treat this as the account's plan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale: Option<bool>,
    /// A neutral sentence, rebuilt here rather than taken from the server.
    pub error: String,
}

const LIMIT_NAMES: [&str; 5] = [
    "standardWallets",
    "advancedWallets",
    "pendingInvoices",
    "openOrders",
    "csvExport",
];

fn built_in_plan_name(plan_id: &str) -> Option<&'static str> {
    match plan_id {
        "free" => Some("Free"),
        "lite" => Some("Lite"),
        "hobbyist" => Some("Hobbyist"),
        "trader" => Some("Trader"),
        "enterprise" => Some("Enterprise"),
        _ => None,
    }
}

fn plural(n: &serde_json::Number, one: &str, many: &str) -> String {
    let is_one = n.as_f64() == Some(1.0);
    format!("{n} {}", if is_one { one } else { many })
}

/// The plain sentence for a refusal. Neutral on purpose: it names the limit
/// and the count, never a price or a plan to buy.
pub fn plan_limit_message(refusal: &PlanLimitRefusal) -> String {
    if refusal.stale == Some(true) {
        return "This account's plan couldn't be checked just now, so the Free plan's limits were applied. Try again \
                shortly."
            .to_string();
    }
    let plan = format!("The {} plan", refusal.plan_name);
    let place = refusal
        .network
        .as_deref()
        .map(|n| format!(" on {}", n.to_uppercase()))
        .unwrap_or_default();
    let wallets = refusal.limit == "standardWallets" || refusal.limit == "advancedWallets";
    if refusal.over == Some(true) && wallets {
        let kind = if refusal.limit == "standardWallets" {
            "Standard"
        } else {
            "Advanced"
        };
        return format!(
            "{plan} allows {}{place}, and this account has {}. New wallets, invoices and orders are paused while it \
             has more than that. Deposits and withdrawals keep working.",
            plural(&refusal.cap, &format!("{kind} wallet"), &format!("{kind} wallets")),
            refusal.count
        );
    }
    match refusal.limit.as_str() {
        "pendingInvoices" => format!(
            "{plan} allows {}, and this account has {}. An invoice stops counting once it is paid, cancelled or \
             expired.",
            plural(&refusal.cap, "pending invoice", "pending invoices"),
            refusal.count
        ),
        "openOrders" => format!(
            "{plan} allows {} on the book, and this account has {}. Cancel one, or wait for one to fill or expire.",
            plural(&refusal.cap, "open order", "open orders"),
            refusal.count
        ),
        "standardWallets" => format!(
            "{plan} allows {}{place}, and this account has {}.",
            plural(&refusal.cap, "Standard wallet", "Standard wallets"),
            refusal.count
        ),
        "advancedWallets" if refusal.cap.as_f64() == Some(0.0) => {
            format!("Advanced (MPC-TSS) wallets are not included in the {} plan.", refusal.plan_name)
        }
        "advancedWallets" => format!(
            "{plan} allows {}{place}, and this account has {}.",
            plural(&refusal.cap, "Advanced wallet", "Advanced wallets"),
            refusal.count
        ),
        _ => format!("CSV export is not included in the {} plan.", refusal.plan_name),
    }
}

/// A `plan_limit` refusal out of any parsed response body, or `None`. The
/// sentence is rebuilt locally, so a client shows the same neutral words
/// whatever the server sent.
pub fn parse_plan_limit(body: &Json) -> Option<PlanLimitRefusal> {
    let b = body.as_object()?;
    if b.get("code")?.as_str()? != "plan_limit" {
        return None;
    }
    let limit = b
        .get("limit")?
        .as_str()
        .filter(|l| LIMIT_NAMES.contains(l))?;
    let plan_id = b.get("planId")?.as_str().filter(|p| !p.is_empty())?;
    let (Some(Json::Number(count)), Some(Json::Number(cap))) = (b.get("count"), b.get("cap"))
    else {
        return None;
    };
    let plan_name = match b
        .get("planName")
        .and_then(Json::as_str)
        .filter(|n| !n.is_empty())
    {
        Some(name) => name.chars().take(60).collect(),
        None => built_in_plan_name(plan_id).unwrap_or("current").to_string(),
    };
    let mut refusal = PlanLimitRefusal {
        code: "plan_limit".to_string(),
        limit: limit.to_string(),
        plan_id: plan_id.to_string(),
        plan_name,
        count: count.clone(),
        cap: cap.clone(),
        network: b
            .get("network")
            .and_then(Json::as_str)
            .filter(|n| !n.is_empty())
            .map(str::to_string),
        stale: (b.get("stale") == Some(&Json::Bool(true))).then_some(true),
        over: (b.get("over") == Some(&Json::Bool(true))).then_some(true),
        error: String::new(),
    };
    refusal.error = plan_limit_message(&refusal);
    Some(refusal)
}

// -- Advanced wallets ------------------------------------------------------

/// Whether Advanced (MPC) wallets are offered on `network_code` in
/// `environment` (`"testnet"` or `"production"`): the environment's switch
/// (on for testnet only, today) and the chain family's (EVM, Tron and
/// Bitcoin; never Solana). A network the registry does not know is refused.
pub fn advanced_offered_on(network_code: &str, environment: &str) -> bool {
    let enabled = environment == "testnet";
    let family = crate::networks::network_family(network_code);
    enabled && matches!(family.as_deref(), Some("evm" | "tron" | "bitcoin"))
}

// -- markets access --------------------------------------------------------

/// The text a user signs (as a Varnir signed message) to join an operator's
/// prediction markets (`leave: false`), or to leave them. A join can never
/// be replayed as a leave: the texts differ.
pub fn markets_access_message(
    operator: &str,
    tenant: &str,
    identity: &str,
    nonce: &str,
    at: i64,
    leave: bool,
) -> String {
    let words = if leave {
        format!("Markets access: leave\nLeave {operator} markets: stop showing my activity on its scanner.")
    } else {
        format!(
            "Markets access: join\nJoin {operator} markets and show my activity on its scanner."
        )
    };
    format!("{words}\ntenant: {tenant}\nidentity: {identity}\nnonce: {nonce}\ntime: {at}")
}

// -- tenant membership -----------------------------------------------------

/// The tenant master id a membership record names (`tm.m`), or `None` for
/// an older record without one, a malformed value, or no record. Pass the
/// `tm` field of an identity stream, not the whole stream.
pub fn membership_master_of(tm: &Json) -> Option<String> {
    let m = tm.as_object()?.get("m")?.as_str()?;
    (m.len() == 64
        && m.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then(|| m.to_string())
}
