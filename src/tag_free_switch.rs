//! Whether tag-free tenancy fees (`tenantFeeFromIdentity` on Varnir.CryptoTransfer)
//! are on, read from the public ledger nodes. Port of chain-client's
//! `tag-free-switch.ts` (shared vectors `pay-invoice-mb.json` `switchReads`).
//!
//! The switch is contract data: each node serves `<CryptoTransfer id>:data` to
//! `POST /a/stream`, the switch at `data.tenantFeeFromIdentity`; the contract reads
//! it as on only when `enabled` is exactly `true`. Contract data is node-local and
//! the ledger decides by majority, so this answers ON only when MORE THAN HALF of
//! the configured nodes each serve a document with `enabled == true`. Anything else
//! is OFF: a node that does not answer, times out, answers too much, serves no such
//! document, or reads off; no nodes configured; a contract id that is not 64
//! lower-case hex. A node listed twice (the same URL) is asked and counted once.
//!
//! Never fails. Answers are cached per (contract id, node list) for
//! [`TAG_FREE_SWITCH_CACHE`], in memory only; a read no node answered is OFF,
//! cached for [`TAG_FREE_SWITCH_FAILED_CACHE`] only. `fresh` skips the cached
//! answer and asks the nodes now (a signer's last check before signing); it still
//! fails closed and still stores what it read.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::tenant::{is_hex64, ReaderSlot, MAX_NODE_REPLY_BYTES, READ_THREAD_STACK};
use crate::transport::{Base, Request, Transport, Verb, USER_AGENT};

/// How long an answer (ON or OFF) is reused before the nodes are asked again.
pub const TAG_FREE_SWITCH_CACHE: Duration = Duration::from_secs(120);
/// How long a read that no node answered (OFF) is reused: short, so a recovered
/// node set is read again soon.
pub const TAG_FREE_SWITCH_FAILED_CACHE: Duration = Duration::from_secs(30);
/// Per-node wait for the switch read; the nodes are asked at once, so this bounds
/// the whole read.
pub const TAG_FREE_SWITCH_TIMEOUT: Duration = Duration::from_secs(5);

fn cache() -> &'static Mutex<HashMap<String, (bool, Instant)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (bool, Instant)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Forgets every cached answer (tests, or a caller that must read afresh).
pub fn clear_tag_free_switch_cache() {
    if let Ok(mut map) = cache().lock() {
        map.clear();
    }
}

/// One node's reply: `Some(on)` when it answered (a 2xx JSON array), `None` when it
/// gave no answer.
fn ask(transport: &dyn Transport, node: &str, body: &str, data_id: &str) -> Option<bool> {
    let request = Request::new(Verb::Post, Base::Gateway, "/a/stream")
        .with_body(body, "application/json")
        .with_header("accept", "application/json")
        .with_header("user-agent", USER_AGENT)
        .with_timeout(TAG_FREE_SWITCH_TIMEOUT);
    let response = transport.send_to_node(node.trim_end_matches('/'), &request).ok()?;
    if !response.is_success() || response.body.len() > MAX_NODE_REPLY_BYTES {
        return None;
    }
    let items = match serde_json::from_str::<Value>(&response.body).ok()? {
        Value::Array(items) => items,
        _ => return None,
    };
    let doc = items.iter().find(|d| d.is_object() && d["_id"].as_str() == Some(data_id));
    Some(doc.is_some_and(|d| d["data"]["tenantFeeFromIdentity"]["enabled"] == Value::Bool(true)))
}

/// True only when more than half of `nodes` serve `<crypto_transfer_id>:data` with
/// `tenantFeeFromIdentity.enabled == true` (see the module doc). Cached; never
/// fails; anything it cannot read is `false` (OFF).
pub fn read_tag_free_fees_on_from_nodes(
    transport: &Arc<dyn Transport>,
    nodes: &[String],
    crypto_transfer_id: &str,
    fresh: bool,
) -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read(transport, nodes, crypto_transfer_id, fresh)))
        .unwrap_or(false)
}

fn read(transport: &Arc<dyn Transport>, nodes: &[String], crypto_transfer_id: &str, fresh: bool) -> bool {
    // One vote per node: the same URL listed twice is asked once and counted once.
    let mut unique: Vec<String> = Vec::new();
    for node in nodes {
        if !unique.contains(node) {
            unique.push(node.clone());
        }
    }
    if !is_hex64(crypto_transfer_id) || unique.is_empty() {
        return false;
    }
    let key = format!("{crypto_transfer_id}|{}", unique.join(","));
    if !fresh {
        if let Some((on, until)) = cache().lock().ok().and_then(|map| map.get(&key).copied()) {
            if Instant::now() < until {
                return on;
            }
        }
    }
    let data_id = format!("{crypto_transfer_id}:data");
    let body = serde_json::json!({ "$streams": [data_id] }).to_string();

    // Every node at once; the timeout is a total deadline, as the strict node read's.
    let (sender, receiver) = std::sync::mpsc::channel::<Option<bool>>();
    let mut waiting = 0usize;
    for node in &unique {
        let Some(slot) = ReaderSlot::take() else { continue };
        let (transport, node, body, data_id, sender) =
            (Arc::clone(transport), node.clone(), body.clone(), data_id.clone(), sender.clone());
        let spawned = std::thread::Builder::new().stack_size(READ_THREAD_STACK).spawn(move || {
            let _slot = slot;
            let answer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ask(&*transport, &node, &body, &data_id)))
                .unwrap_or(None);
            let _ = sender.send(answer);
        });
        if spawned.is_ok() {
            waiting += 1;
        }
    }
    drop(sender);
    let started = Instant::now();
    let (mut answered, mut votes) = (0usize, 0usize);
    for _ in 0..waiting {
        let Some(left) = TAG_FREE_SWITCH_TIMEOUT.checked_sub(started.elapsed()) else { break };
        match receiver.recv_timeout(left) {
            Ok(Some(on)) => {
                answered += 1;
                votes += usize::from(on);
            }
            Ok(None) => {}
            Err(_) => break,
        }
    }
    let on = votes * 2 > unique.len();
    // No node answered at all: OFF, remembered only briefly.
    let ttl = if answered == 0 { TAG_FREE_SWITCH_FAILED_CACHE } else { TAG_FREE_SWITCH_CACHE };
    if let Ok(mut map) = cache().lock() {
        map.insert(key, (on, Instant::now() + ttl));
    }
    on
}

impl crate::Client {
    /// Whether tag-free tenancy fees (`tenantFeeFromIdentity`) are on, as more than
    /// half of this client's ledger nodes serve Varnir.CryptoTransfer's
    /// (`transfer_contract`) contract data ([`read_tag_free_fees_on_from_nodes`]).
    /// Cached a few minutes; never fails; anything it cannot read is `false` (OFF).
    /// `fresh` asks the nodes now (the last check before signing); it still fails
    /// closed. Reads only; signs nothing.
    pub fn read_tag_free_fees_on(&self, fresh: bool) -> bool {
        read_tag_free_fees_on_from_nodes(
            &self.transport,
            &self.ledger_nodes,
            self.transfer_contract.as_deref().unwrap_or_default(),
            fresh,
        )
    }
}
