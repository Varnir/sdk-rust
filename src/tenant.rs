//! Tenant-tagged transfers and reads straight from the ledger nodes.
//!
//! Ported from the TypeScript SDK's `src/tenant-tag.ts`, `node-read.ts` and
//! `entry-node.ts`; the spec is the tenant-tag and node-reads port spec
//! and the golden vectors are `tests/vectors/tenant-tag.json`. Where this file
//! and the reference disagree, the reference wins.
//!
//! Two halves:
//!
//! - [`read_streams_from_nodes`]: `POST /a/stream` on every ledger node at
//!   one node at a time (`quorum` 1, the default: the first usable answer is
//!   believed; a node that gives none falls through to the next), or, with
//!   `quorum` >= 2, every node at once, accepted only where at least `quorum`
//!   nodes return the same state. The ledger re-checks the tenant, shard, fee
//!   and membership, so a wrong single-node read costs a refusal, never funds.
//! - [`build_membership_transfer`]: the unsigned `$tx` a tenant MEMBER signs in
//!   `membership` signing, shaped exactly as the tenant gateway's `/v1/prepare`
//!   builds it, with the shard in `$o.tenant` unsigned so no tenant signature
//!   is needed. The ledger recomputes the shard, the fee and the membership
//!   when it runs the transfer; this exists to build the exact transaction it
//!   expects and to refuse early with a clear code.
//!
//! plus [`entry_node_order`], the rendezvous hash that decides which node a
//! tenant's writes enter at.

use std::sync::Arc;
use std::time::{Duration, Instant};

use activeledger::canonical::Object;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::reply::{self, Node};
use crate::transport::{Request, Transport, Verb, USER_AGENT};
use crate::{ErrorCode, VarnirError};

/// Default nodes that must return the same state before a read is accepted:
/// 1 reads one node, the first that gives a usable answer.
pub const DEFAULT_NODE_READ_QUORUM: usize = 1;
/// Default per-node wait for a `POST /a/stream` answer.
pub const DEFAULT_NODE_READ_TIMEOUT: Duration = Duration::from_millis(10_000);
/// How long a transaction built here stays valid: `LEDGER_TX_TTL_MS`.
pub const LEDGER_TX_TTL_MS: i64 = 180_000;

/// Stack for a node-read thread: parsing and canonicalising a hostile reply recurse.
pub(crate) const READ_THREAD_STACK: usize = 16 * 1024 * 1024;
const RESERVED_BASE: i64 = 256;
const PRIORITY_SHARDS_MAX: i64 = 8;
pub(crate) const COPY_EPOCH: i64 = 1;
const COPY_LEASE_MARGIN_MS: i64 = 15 * 60_000;
/// 2^53 - 1, JavaScript's `Number.MAX_SAFE_INTEGER`.
const MAX_SAFE: i64 = 9_007_199_254_740_991;

fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// canonical JSON
// ---------------------------------------------------------------------------

/// Deepest nesting [`canonical_json`] accepts, counted from the value passed in
/// (its own elements are level 1). A hostile node can send a document deeper
/// than a stack can recurse.
pub const MAX_CANONICAL_DEPTH: usize = 512;

/// JSON with object keys sorted (by UTF-16 code unit, as JavaScript sorts
/// them) at every level, arrays in order, no whitespace, scalars as
/// `JSON.stringify` writes them: the same document gives the same string on
/// every node. Reference: `canonicalJson` in `node-read.ts`.
///
/// Every number is written the way JavaScript writes the `Number` it parses to,
/// so `1`, `1.0` and `1e0` agree and a big integer prints as JS prints it
/// (`12345678901234567890` is `12345678901234567000`).
///
/// Errors (VALIDATION) for a value nested deeper than [`MAX_CANONICAL_DEPTH`]
/// or holding a number JSON cannot carry: writing that as `null` would let a
/// hostile node agree with an honest `null`. A node read counts the error as
/// "no answer".
pub fn canonical_json(value: &Value) -> Result<String, VarnirError> {
    let mut out = String::new();
    canonical_at(value, 0, &mut out)?;
    Ok(out)
}

fn canonical_at(value: &Value, depth: usize, out: &mut String) -> Result<(), VarnirError> {
    if depth > MAX_CANONICAL_DEPTH {
        return Err(VarnirError::validation(format!("document nested deeper than {MAX_CANONICAL_DEPTH} levels")));
    }
    match value {
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical_at(item, depth + 1, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                canonical_at(&map[k], depth + 1, out)?;
            }
            out.push('}');
        }
        Value::Number(n) => {
            let Some(f) = n.as_f64().filter(|f| f.is_finite()) else {
                return Err(VarnirError::validation("document holds a number JSON cannot carry"));
            };
            out.push_str(&js_number(f));
        }
        scalar => out.push_str(&serde_json::to_string(scalar).unwrap_or_else(|_| "null".to_string())),
    }
    Ok(())
}

/// `Number.prototype.toString` for a finite double (what `JSON.stringify` writes).
fn js_number(f: f64) -> String {
    if f == 0.0 {
        return "0".to_string(); // also -0
    }
    let sign = if f < 0.0 { "-" } else { "" };
    // Rust's `{:e}` prints the shortest digits that round-trip, as JavaScript does: "d.ddde<exp>".
    let sci = format!("{:e}", f.abs());
    let (mantissa, exp) = sci.split_once('e').unwrap_or((&sci, "0"));
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let k = digits.len() as i32;
    let n = exp.parse::<i32>().unwrap_or(0) + 1; // position of the decimal point
    let body = if k <= n && n <= 21 {
        format!("{digits}{}", "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        format!("{}.{}", &digits[..n as usize], &digits[n as usize..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{digits}", "0".repeat((-n) as usize))
    } else {
        let e = n - 1;
        let e_text = format!("{}{}", if e < 0 { '-' } else { '+' }, e.abs());
        if k == 1 {
            format!("{digits}e{e_text}")
        } else {
            format!("{}.{}e{e_text}", &digits[..1], &digits[1..])
        }
    };
    format!("{sign}{body}")
}

// ---------------------------------------------------------------------------
// node reads
// ---------------------------------------------------------------------------

/// One id's outcome of a quorum read.
#[derive(Debug, Clone, PartialEq)]
pub enum NodeReadResult {
    /// The quorum agrees. `Some(doc)` is the agreed state document exactly as
    /// the nodes sent it (including `_id` and `_rev`); `None` means the quorum
    /// agrees the stream does not exist.
    Agreed(Option<Value>),
    /// No quorum: a tie, all different, or fewer than `quorum` answers. The
    /// text says what each node answered, for an error message; it is not a
    /// stable format.
    Failed(String),
}

/// What one node's reply says about one id.
enum Answer {
    Key { key: String, label: String, doc: Option<Value> },
    None(String),
}

/// Largest reply body read from a node (spec rule 2): a longer one is no answer.
pub const MAX_NODE_REPLY_BYTES: usize = 8 * 1024 * 1024;

/// Reader threads that may be alive at once, process-wide. A transport that
/// honours the timeout it is given (the default one does) never reaches this;
/// one that ignores it leaves a thread per hanging node per read, and past
/// this many further nodes simply give no answer instead of starting more.
const MAX_LIVE_READERS: usize = 256;
static LIVE_READERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub(crate) struct ReaderSlot;

impl ReaderSlot {
    pub(crate) fn take() -> Option<ReaderSlot> {
        use std::sync::atomic::Ordering::SeqCst;
        if LIVE_READERS.fetch_add(1, SeqCst) >= MAX_LIVE_READERS {
            LIVE_READERS.fetch_sub(1, SeqCst);
            return None;
        }
        Some(ReaderSlot)
    }
}

impl Drop for ReaderSlot {
    fn drop(&mut self) {
        LIVE_READERS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Asks one node and works out, on THIS (reader) thread, its answer for every
/// id: the reply is parsed, canonicalised and dropped here, so nothing deep
/// ever reaches the caller's thread. The reply tree is at most
/// `MAX_CANONICAL_DEPTH + 2` deep (see `reply.rs`), so none of that can
/// overflow even this thread's stack. Returns one `Answer` per id, in order;
/// `Err` only when the node gave no usable reply at all (unreachable, an HTTP
/// error, text that is not JSON, not an array).
fn ask_node(transport: &dyn Transport, node: &str, body: &str, timeout: Duration, ids: &[String]) -> Result<Vec<Answer>, String> {
    let request = Request::new(Verb::Post, crate::transport::Base::Gateway, "/a/stream")
        .with_body(body, "application/json")
        .with_header("accept", "application/json")
        // Cloudflare answers 403 "error code: 1010" to a request without one.
        .with_header("user-agent", USER_AGENT)
        .with_timeout(timeout);
    let response = transport
        .send_to_node(node.trim_end_matches('/'), &request)
        .map_err(|e| format!("unreachable ({})", e.message))?;
    if !response.is_success() {
        return Err(format!("HTTP {}", response.status));
    }
    if response.body.len() > MAX_NODE_REPLY_BYTES {
        return Err("reply over 8 MB".to_string());
    }
    let items = match reply::parse(&response.body, MAX_CANONICAL_DEPTH + 1) {
        Ok(Node::Arr(items)) => items,
        Ok(_) => return Err("not an array".to_string()),
        Err(e) => return Err(format!("unreadable ({e})")),
    };
    drop(response);
    // Per-answer exception safety (spec rule 1): a failure here silences this node for this id only.
    Ok(ids
        .iter()
        .map(|id| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| answer_for(&items, id)))
                .unwrap_or_else(|_| Answer::None("unreadable reply".to_string()))
        })
        .collect())
}

/// What one node's reply says about one id. A hostile document (too deep to
/// canonicalise, a number JSON cannot carry) only silences this node for this id.
fn answer_for(items: &[Node], id: &str) -> Answer {
    let id16: Vec<u16> = id.encode_utf16().collect();
    let meta16: Vec<u16> = format!("{id}:stream").encode_utf16().collect();
    let by_id = |want: &[u16]| items.iter().find(|d| d.is_object() && d.get("_id").and_then(Node::as_utf16) == Some(want));
    let (state, meta) = (by_id(&id16), by_id(&meta16));
    let is_locked = |d: &Node| matches!(d.get("locked"), Some(Node::Bool(true))) && d.get("_rev").is_none();
    if state.is_some_and(is_locked) || meta.is_some_and(is_locked) {
        return Answer::None("locked".to_string());
    }
    let Some(state) = state else {
        return Answer::Key { key: "absent".to_string(), label: "not found".to_string(), doc: None };
    };
    let Some(rev) = state.get("_rev").and_then(Node::as_utf16) else {
        return Answer::None("no _rev".to_string());
    };
    let umid = meta.and_then(|m| m.get("umid")).and_then(Node::as_utf16);
    // The key is the canonical form of `[_rev, umid, state]`: that array is level 0, the state level 1.
    let mut key = String::from("[");
    write_utf16(rev, &mut key);
    key.push(',');
    match umid {
        Some(u) => write_utf16(u, &mut key),
        None => key.push_str("null"),
    }
    key.push(',');
    if canonical_node(state, 1, &mut key).is_err() {
        return Answer::None("unreadable reply".to_string());
    }
    key.push(']');
    Answer::Key {
        key,
        label: format!("_rev {} umid {}", String::from_utf16_lossy(rev), umid.map_or("none".to_string(), String::from_utf16_lossy)),
        doc: Some(node_to_value(state)),
    }
}

/// `JSON.stringify` of a string held as UTF-16: a lone surrogate is written as
/// an escape (`"\ud800"`), so it stays distinct from every other string.
fn write_utf16(units: &[u16], out: &mut String) {
    out.push('"');
    for c in char::decode_utf16(units.iter().copied()) {
        match c {
            Ok('"') => out.push_str("\\\""),
            Ok('\\') => out.push_str("\\\\"),
            Ok('\u{8}') => out.push_str("\\b"),
            Ok('\u{c}') => out.push_str("\\f"),
            Ok('\n') => out.push_str("\\n"),
            Ok('\r') => out.push_str("\\r"),
            Ok('\t') => out.push_str("\\t"),
            Ok(c) if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            Ok(c) => out.push(c),
            Err(e) => out.push_str(&format!("\\u{:04x}", e.unpaired_surrogate())),
        }
    }
    out.push('"');
}

/// [`canonical_json`] over a parsed reply. The tree is at most 514 deep (the
/// parser never builds deeper), so this recursion is bounded; a number JSON
/// cannot carry, or anything at a level past [`MAX_CANONICAL_DEPTH`], is an error.
fn canonical_node(node: &Node, depth: usize, out: &mut String) -> Result<(), ()> {
    if depth > MAX_CANONICAL_DEPTH {
        return Err(());
    }
    match node {
        Node::Arr(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical_node(item, depth + 1, out)?;
            }
            out.push(']');
        }
        // A BTreeMap over UTF-16 units iterates in the order JavaScript sorts keys.
        Node::Obj(map) => {
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_utf16(k, out);
                out.push(':');
                canonical_node(v, depth + 1, out)?;
            }
            out.push('}');
        }
        Node::Num { value } if value.is_finite() => out.push_str(&js_number(*value)),
        Node::Num { .. } | Node::TooDeep => return Err(()),
        Node::Str(s) => write_utf16(s, out),
        Node::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Node::Null => out.push_str("null"),
    }
    Ok(())
}

/// The document handed back to the caller. Only reached for a state that
/// canonicalised, so it holds no `TooDeep` and no overflowing number. A lone
/// surrogate cannot live in a Rust `String`: it becomes U+FFFD here (the key
/// compared above keeps it exact).
fn node_to_value(node: &Node) -> Value {
    match node {
        Node::Null | Node::TooDeep => Value::Null,
        Node::Bool(b) => Value::Bool(*b),
        // The returned number is the DOUBLE the agreement key compared (as the
        // reference's JSON.parse gives), never the exact text of one node:
        // 9007199254740993 comes back as 9007199254740992. A whole double is
        // returned as an integer so `1` stays `1`.
        Node::Num { value } => {
            let f = *value;
            if f.fract() == 0.0 && f.abs() < 9.2e18 {
                if f < 0.0 && f != 0.0 {
                    Value::Number(serde_json::Number::from(f as i64))
                } else {
                    Value::Number(serde_json::Number::from(f as u64))
                }
            } else {
                serde_json::Number::from_f64(f).map_or(Value::Null, Value::Number)
            }
        }
        Node::Str(s) => Value::String(String::from_utf16_lossy(s)),
        Node::Arr(items) => Value::Array(items.iter().map(node_to_value).collect()),
        Node::Obj(map) => Value::Object(map.iter().map(|(k, v)| (String::from_utf16_lossy(k), node_to_value(v))).collect()),
    }
}

/// Asks ONE node on a reader thread, with a total deadline. Same resource
/// rules as the strict read: the thread is abandoned, not joined, at the deadline.
fn ask_one(transport: &Arc<dyn Transport>, node: &str, body: &str, ids: &[String], timeout: Duration) -> Result<Vec<Answer>, String> {
    let Some(slot) = ReaderSlot::take() else {
        return Err("not asked: too many earlier reads are still hanging".to_string());
    };
    let (sender, receiver) = std::sync::mpsc::channel::<Result<Vec<Answer>, String>>();
    let (transport, node, body, ids) = (Arc::clone(transport), node.to_string(), body.to_string(), ids.to_vec());
    let spawned = std::thread::Builder::new().stack_size(READ_THREAD_STACK).spawn(move || {
        let _slot = slot;
        let reply = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ask_node(&*transport, &node, &body, timeout, &ids)))
            .unwrap_or_else(|_| Err("unreachable (the request panicked)".to_string()));
        let _ = sender.send(reply);
    });
    if spawned.is_err() {
        return Err("not asked: could not start a reader thread".to_string());
    }
    receiver.recv_timeout(timeout).unwrap_or_else(|_| Err(format!("timed out after {} ms", timeout.as_millis())))
}

/// Single-node read (quorum 1): nodes one at a time, in order; each later
/// request names only the ids still unanswered.
fn read_from_first_node(
    transport: &Arc<dyn Transport>,
    nodes: &[String],
    ids: &[String],
    timeout: Duration,
    body_for: &dyn Fn(&[String]) -> String,
) -> Vec<NodeReadResult> {
    let mut results: Vec<Option<NodeReadResult>> = ids.iter().map(|_| None).collect();
    let mut seen: Vec<Vec<String>> = ids.iter().map(|_| Vec::new()).collect();
    let mut pending: Vec<usize> = (0..ids.len()).collect();
    for (n, node) in nodes.iter().enumerate() {
        if pending.is_empty() {
            break;
        }
        let want: Vec<String> = pending.iter().map(|&i| ids[i].clone()).collect();
        let reply = ask_one(transport, node, &body_for(&want), &want, timeout);
        let mut still = Vec::new();
        for (k, &i) in pending.iter().enumerate() {
            match &reply {
                Ok(answers) => match &answers[k] {
                    Answer::Key { doc, .. } => results[i] = Some(NodeReadResult::Agreed(doc.clone())),
                    Answer::None(why) => {
                        seen[i].push(format!("node {}: {why}", n + 1));
                        still.push(i);
                    }
                },
                Err(why) => {
                    seen[i].push(format!("node {}: {why}", n + 1));
                    still.push(i);
                }
            }
        }
        pending = still;
    }
    results
        .into_iter()
        .zip(seen)
        .map(|(r, seen)| {
            r.unwrap_or_else(|| {
                NodeReadResult::Failed(format!("none of the {} ledger nodes gave a usable answer ({})", nodes.len(), seen.join("; ")))
            })
        })
        .collect()
}

/// Reads `ids` (bare stream ids, no `:` suffix) and returns, per id and in the
/// order given, the state read from the nodes.
///
/// `quorum` 1 (the default): nodes are asked one at a time in the order given.
/// The first request names every id; a node's usable answer for an id (a
/// state, or "not found") is believed as sent and settles it, and later
/// requests name only the ids still unanswered. An id no node answers is
/// [`NodeReadResult::Failed`]. `quorum` >= 2 is strict mode, below.
///
/// Strict mode: every node is asked at once and the state at least `quorum`
/// nodes agree on is returned.
///
/// Each id is read together with its `<id>:stream` meta. A node's answer for an
/// id is its STATE: the state `_rev`, the meta `umid`, and the state document
/// (canonical JSON). Two answers agree only when all three are equal; "not
/// held" is an answer too. The read succeeds when the largest group has at
/// least `quorum` members and no other group is as large. A node that times
/// out, refuses (403, 5xx), sends text that is not JSON or not an array, or
/// reports the stream locked gives no answer for that id and is counted for
/// neither side. A well-formed reply holding a bad value for one id (a number
/// that overflows, nesting past 512 levels, no string `_rev`) silences that
/// node for that id only.
///
/// Never errors for a node failure: a read that cannot reach a quorum comes
/// back [`NodeReadResult::Failed`]. Errors (VALIDATION) only for a bad id or a
/// quorum below 1.
///
/// Resources: the per-node `timeout` is a total deadline and is also given to
/// the transport, which must honour it by closing the exchange
/// ([`HttpTransport`](crate::HttpTransport) does: its request timeout covers
/// the whole body, and the body is read through an 8 MB cap). A custom
/// transport that ignores `request.timeout` leaves its reader thread behind
/// until its call returns; at most 256 such threads are allowed process-wide,
/// after which further nodes give no answer at once. A reply is parsed on the
/// reader thread, so a hostile document never reaches the caller's stack.
/// `catch_unwind` is the only guard against a panic in the transport or in the
/// work on a reply, and it does nothing under `panic = "abort"`.
pub fn read_streams_from_nodes(
    transport: &Arc<dyn Transport>,
    nodes: &[String],
    ids: &[String],
    quorum: usize,
    timeout: Duration,
) -> Result<Vec<NodeReadResult>, VarnirError> {
    if quorum < 1 {
        return Err(VarnirError::validation(format!(
            "node_read_quorum must be a whole number of at least 1 (1 = one node, 2 or more = that many nodes must agree); got {quorum}"
        )));
    }
    for id in ids {
        if id.is_empty() || id.contains(':') {
            return Err(VarnirError::validation(format!(
                "a node read takes bare stream ids (no ':' suffix); got '{id}'"
            )));
        }
    }
    let body_for = |want: &[String]| {
        let streams: Vec<Value> = want
            .iter()
            .flat_map(|id| [Value::String(id.clone()), Value::String(format!("{id}:stream"))])
            .collect();
        serde_json::json!({ "$streams": streams }).to_string()
    };
    if quorum == 1 {
        return Ok(read_from_first_node(transport, nodes, ids, timeout, &body_for));
    }
    let body = body_for(ids);

    // One request per node, all at once. The timeout is a TOTAL deadline for the
    // whole read: the reader stops waiting on a node when it expires, even if
    // the transport ignores the timeout it was given (a body that trickles or
    // never ends). Such a thread is abandoned, not joined.
    let timed_out = format!("timed out after {} ms", timeout.as_millis());
    let (sender, receiver) = std::sync::mpsc::channel::<(usize, Result<Vec<Answer>, String>)>();
    let mut replies: Vec<Result<Vec<Answer>, String>> = nodes.iter().map(|_| Err(timed_out.clone())).collect();
    let mut waiting = 0usize;
    for (index, node) in nodes.iter().enumerate() {
        let Some(slot) = ReaderSlot::take() else {
            replies[index] = Err("not asked: too many earlier reads are still hanging".to_string());
            continue;
        };
        let (transport, node, body, ids, sender) = (Arc::clone(transport), node.clone(), body.clone(), ids.to_vec(), sender.clone());
        let spawned = std::thread::Builder::new().stack_size(READ_THREAD_STACK).spawn(move || {
            let _slot = slot;
            let reply = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ask_node(&*transport, &node, &body, timeout, &ids)))
                .unwrap_or_else(|_| Err("unreachable (the request panicked)".to_string()));
            let _ = sender.send((index, reply));
        });
        match spawned {
            Ok(_) => waiting += 1,
            Err(_) => replies[index] = Err("not asked: could not start a reader thread".to_string()),
        }
    }
    drop(sender);
    let started = Instant::now();
    for _ in 0..waiting {
        let Some(left) = timeout.checked_sub(started.elapsed()) else { break };
        match receiver.recv_timeout(left) {
            Ok((index, reply)) => replies[index] = reply,
            Err(_) => break, // deadline, or every remaining thread is gone
        }
    }

    // Per node, exactly one answer per id (a node with no usable reply gives the same non-answer for each).
    let per_node: Vec<Vec<Answer>> = replies
        .into_iter()
        .map(|reply| match reply {
            Ok(answers) => answers,
            Err(reason) => ids.iter().map(|_| Answer::None(reason.clone())).collect(),
        })
        .collect();

    Ok((0..ids.len())
        .map(|i| {
            let answers: Vec<&Answer> = per_node.iter().map(|a| &a[i]).collect();
            // Groups in first-seen order: (key, members, doc).
            let mut groups: Vec<(&str, usize, &Option<Value>)> = Vec::new();
            for a in &answers {
                if let Answer::Key { key, doc, .. } = a {
                    match groups.iter_mut().find(|g| g.0 == key.as_str()) {
                        Some(g) => g.1 += 1,
                        None => groups.push((key.as_str(), 1, doc)),
                    }
                }
            }
            let best = groups.iter().map(|g| g.1).max().unwrap_or(0);
            let leaders: Vec<_> = groups.iter().filter(|g| g.1 == best).collect();
            if best >= quorum && leaders.len() == 1 {
                return NodeReadResult::Agreed(leaders[0].2.clone());
            }
            let seen: Vec<String> = answers
                .iter()
                .enumerate()
                .map(|(n, a)| {
                    let what = match a {
                        Answer::Key { label, .. } => label.as_str(),
                        Answer::None(why) => why.as_str(),
                    };
                    format!("node {}: {what}", n + 1)
                })
                .collect();
            NodeReadResult::Failed(format!(
                "{quorum} of {} ledger nodes must return the same state, and they did not ({})",
                nodes.len(),
                seen.join("; ")
            ))
        })
        .collect())
}

// ---------------------------------------------------------------------------
// entry node
// ---------------------------------------------------------------------------

/// `nodes` in rendezvous order for `stream_id`: the first is the stream's entry
/// node, and each next one is where every gateway goes when the ones before it
/// are unreachable.
///
/// Rendezvous hashing over the POSITIONS in `nodes`, not their URLs (different
/// gateways name the same node differently), so every client must list the same
/// nodes in the same order (node1, node2, node3, node4). Mirrors
/// `entryNodeOrder` in `entry-node.ts`; `tests/tenant_tag.rs` checks the
/// reference's vectors.
pub fn entry_node_order<'a>(nodes: &'a [String], stream_id: &str) -> Vec<&'a String> {
    let mut scored: Vec<(String, usize, &String)> = nodes
        .iter()
        .enumerate()
        .map(|(i, node)| (sha256_hex(&format!("{stream_id}#{i}")), i, node))
        .collect();
    // Highest score first; equal scores keep position order.
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, node)| node).collect()
}

/// The label a tenant's writes are routed by: its id, lower case.
pub fn tenant_entry_label(tenant_id: &str) -> String {
    tenant_id.to_lowercase()
}

/// A refusal because the stream was locked by another transaction ("Busy
/// Locks", or a peer's IBL01).
pub fn is_lock_refusal(message: &str) -> bool {
    message.contains("Busy Locks") || message.contains("IBL01")
}

/// The wait before retry `attempt` (1-based) after a lock refusal: doubling from
/// `base`, jittered to 50-100% by `random` in `[0, 1)`.
pub fn lock_retry_delay(attempt: u32, base: Duration, random: f64) -> Duration {
    let ms = base.as_millis() as f64 * 2f64.powi(attempt as i32 - 1) * (0.5 + random / 2.0);
    Duration::from_millis(ms.round() as u64)
}

// ---------------------------------------------------------------------------
// big integers (amounts run to 40 digits: past u128)
// ---------------------------------------------------------------------------

/// Just enough arithmetic for fees: a non-negative integer in base 10^9
/// limbs, little-endian, with no leading zero limbs (empty is 0).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Big(pub(crate) Vec<u32>);

const LIMB: u64 = 1_000_000_000;

impl Big {
    pub(crate) fn parse(digits: &str) -> Option<Big> {
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let bytes = digits.as_bytes();
        let mut limbs = Vec::new();
        let mut end = bytes.len();
        while end > 0 {
            let start = end.saturating_sub(9);
            limbs.push(std::str::from_utf8(&bytes[start..end]).ok()?.parse::<u32>().ok()?);
            end = start;
        }
        let mut big = Big(limbs);
        big.trim();
        Some(big)
    }

    fn from_u64(mut n: u64) -> Big {
        let mut limbs = Vec::new();
        while n > 0 {
            limbs.push((n % LIMB) as u32);
            n /= LIMB;
        }
        Big(limbs)
    }

    fn trim(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    pub(crate) fn mul_small(&self, m: u64) -> Big {
        let mut out = Vec::with_capacity(self.0.len() + 3);
        let mut carry: u128 = 0;
        for &limb in &self.0 {
            let cur = limb as u128 * m as u128 + carry;
            out.push((cur % LIMB as u128) as u32);
            carry = cur / LIMB as u128;
        }
        while carry > 0 {
            out.push((carry % LIMB as u128) as u32);
            carry /= LIMB as u128;
        }
        let mut big = Big(out);
        big.trim();
        big
    }

    pub(crate) fn div_small(&self, d: u32) -> Big {
        let mut out = vec![0u32; self.0.len()];
        let mut rem: u64 = 0;
        for i in (0..self.0.len()).rev() {
            let cur = rem * LIMB + self.0[i] as u64;
            out[i] = (cur / d as u64) as u32;
            rem = cur % d as u64;
        }
        let mut big = Big(out);
        big.trim();
        big
    }

    pub(crate) fn add(&self, other: &Big) -> Big {
        let mut out = Vec::with_capacity(self.0.len().max(other.0.len()) + 1);
        let mut carry = 0u64;
        for i in 0..self.0.len().max(other.0.len()) {
            let cur = *self.0.get(i).unwrap_or(&0) as u64 + *other.0.get(i).unwrap_or(&0) as u64 + carry;
            out.push((cur % LIMB) as u32);
            carry = cur / LIMB;
        }
        if carry > 0 {
            out.push(carry as u32);
        }
        Big(out)
    }

    fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    /// The smaller of two (both trimmed, so more limbs is larger).
    pub(crate) fn min(self, other: Big) -> Big {
        let less = match self.0.len().cmp(&other.0.len()) {
            std::cmp::Ordering::Equal => self.0.iter().rev().cmp(other.0.iter().rev()).is_lt(),
            ord => ord.is_lt(),
        };
        if less { self } else { other }
    }

    fn max(self, other: Big) -> Big {
        if self.clone().min(other.clone()) == self { other } else { self }
    }

    pub(crate) fn render(&self) -> String {
        match self.0.split_last() {
            None => "0".to_string(),
            Some((top, rest)) => {
                let mut out = top.to_string();
                for limb in rest.iter().rev() {
                    out.push_str(&format!("{limb:09}"));
                }
                out
            }
        }
    }
}

fn refuse(message: impl Into<String>) -> VarnirError {
    VarnirError::validation(message)
}

fn is_digits(text: &str, max_len: usize) -> bool {
    !text.is_empty() && text.len() <= max_len && text.bytes().all(|b| b.is_ascii_digit())
}

pub(crate) fn is_hex64(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `Number.isInteger`: a JSON number with no fractional part.
pub(crate) fn as_int(value: &Value) -> Option<i64> {
    if let Some(i) = value.as_i64() {
        return Some(i);
    }
    let f = value.as_f64()?;
    (f.fract() == 0.0 && f.abs() < 9.2e18).then_some(f as i64)
}

/// `Number.isSafeInteger`.
pub(crate) fn as_safe_int(value: &Value) -> Option<i64> {
    as_int(value).filter(|i| i.abs() <= MAX_SAFE)
}

/// JavaScript truthiness of a JSON value.
pub(crate) fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Value::String(s) => !s.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

// ---------------------------------------------------------------------------
// shard and fee functions (each mirrors the contract's `tenant-fee` block)
// ---------------------------------------------------------------------------

/// Which shard a sender uses: the first 8 hex chars of sha256(sender stream
/// id), mod the shard count. Mirrors `tenantShardIndex`.
pub fn shard_index(sender_stream_id: &str, shards: i64) -> Result<i64, VarnirError> {
    if shards < 1 {
        return Err(refuse("shards must be a positive whole number"));
    }
    let prefix = u64::from_str_radix(&sha256_hex(sender_stream_id)[..8], 16).unwrap_or(0);
    Ok((prefix % shards as u64) as i64)
}

/// The id of a tenant's shard stream: sha256(tenantId + "tenant.shard." +
/// index). Mirrors `tenantShardStreamId`.
pub fn shard_stream_id(tenant_id: &str, index: i64) -> String {
    sha256_hex(&format!("{tenant_id}tenant.shard.{index}"))
}

/// Which shard a sender uses under `fee_config`: its reserved shard when
/// `fee_config.priority` names it, otherwise [`shard_index`]. Mirrors
/// `tenantShardFor`, including the refusal of a malformed map.
pub fn shard_index_for(sender_stream_id: &str, fee_config: &Value) -> Result<i64, VarnirError> {
    if let Some(map) = fee_config["priority"].as_object() {
        if let Some(entry) = map.get(sender_stream_id) {
            return match as_int(entry) {
                Some(i) if (RESERVED_BASE..RESERVED_BASE + PRIORITY_SHARDS_MAX).contains(&i) => Ok(i),
                _ => Err(refuse("the tenant's priority shard map is malformed")),
            };
        }
    }
    shard_index(sender_stream_id, as_int(&fee_config["shards"]).unwrap_or(0))
}

/// Every shard index a tenant ever created, hashed then reserved.
fn all_shard_indexes(master: &Value) -> Vec<i64> {
    let n = as_int(&master["shardsCreated"]).filter(|n| *n > 0).unwrap_or(0);
    let r = as_int(&master["reservedCreated"]).filter(|n| *n > 0).unwrap_or(0);
    (0..n).chain((0..r).map(|k| RESERVED_BASE + k)).collect()
}

/// Whether the master records that EVERY shard holds its current copy of the
/// fee config, so a transfer can leave out `$r.tenant`: a `copySeq`, the
/// current `copyEpoch`, a lease that does not end within 15 minutes, and
/// `copySynced` listing every shard index. Anything less keeps the master
/// read.
pub fn shards_synced(master: &Value, now: i64) -> bool {
    match as_safe_int(&master["copySeq"]) {
        Some(seq) if seq >= 1 => {}
        _ => return false,
    }
    let Some(synced) = master["copySynced"].as_array() else { return false };
    if as_int(&master["copyEpoch"]) != Some(COPY_EPOCH) {
        return false;
    }
    match as_safe_int(&master["copyValidUntil"]) {
        Some(until) if until > now + COPY_LEASE_MARGIN_MS => {}
        _ => return false,
    }
    let all = all_shard_indexes(master);
    !all.is_empty() && all.iter().all(|i| synced.iter().any(|s| as_int(s) == Some(*i)))
}

/// A rate's bps, as a whole number.
fn rate_bps(rate: &Value) -> Result<u64, VarnirError> {
    as_int(&rate["bps"]).and_then(|b| u64::try_from(b).ok()).ok_or_else(|| refuse("a fee rate's bps must be a whole number"))
}

/// A rate's flat part: a digit string (or a whole number).
fn rate_flat(rate: &Value) -> Result<Big, VarnirError> {
    let bad = || refuse("a fee rate's flat part must be a whole number");
    match &rate["flat"] {
        Value::String(s) => Big::parse(s).ok_or_else(bad),
        other => as_int(other).and_then(|n| u64::try_from(n).ok()).map(Big::from_u64).ok_or_else(bad),
    }
}

/// The fee for `amount` under `op`: bps of the amount rounded down, plus the
/// flat part; "0" with no rate. Mirrors `tenantComputeFee`.
pub fn quote_fee(fee_config: &Value, op: &str, amount: &str) -> Result<String, VarnirError> {
    quote_fee_big(&fee_config["rates"][op], amount).map(|b| b.render())
}

fn quote_fee_big(rate: &Value, amount: &str) -> Result<Big, VarnirError> {
    if !is_digits(amount, 40) {
        return Err(refuse("amount must be a whole-number string"));
    }
    if !truthy(rate) {
        return Ok(Big(Vec::new()));
    }
    let amount = Big::parse(amount).ok_or_else(|| refuse("amount must be a whole-number string"))?;
    Ok(amount.mul_small(rate_bps(rate)?).div_small(10_000).add(&rate_flat(rate)?))
}

// ---------------------------------------------------------------------------
// tenant deposit fee (the tenant deposit-fee decision)
// ---------------------------------------------------------------------------

/// The hard maximum of a deposit fee's percentage part, 3%
/// (`DEPOSIT_FEE_BPS_MAX` in Varnir.Tenants).
pub const DEPOSIT_FEE_BPS_MAX: u64 = 300;
/// Varnir's ceiling bps on a tenant it has set none for (1%, no asset caps).
const DEPOSIT_FEE_CEILING_DEFAULT_BPS: u64 = 100;

/// A deposit-fee row value: a whole-number string of at most 30 digits.
fn row_digits(value: &Value) -> Option<&str> {
    value.as_str().filter(|s| is_digits(s, 30))
}

/// The key a rule row is looked up under (Varnir.Deposit `tdAssetKey`):
/// "<network>:<token>", a hex token in lower case, no token "#native".
fn deposit_fee_key(asset_key: &str) -> String {
    let Some((network, token)) = asset_key.split_once(':') else { return asset_key.to_string() };
    let token = if token.is_empty() { "#native" } else { token };
    let digits = token.strip_prefix("0x").unwrap_or(token);
    let hex = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit());
    format!("{network}:{}", if hex { token.to_ascii_lowercase() } else { token.to_string() })
}

/// A rule's row for `key` as `(min, activation)`, or `None` for none or a
/// malformed one (Varnir.Deposit `tdRow`).
fn deposit_fee_row(assets: &Value, key: &str) -> Option<(Big, Big)> {
    let row = assets.as_object()?.get(key)?;
    if !row.is_object() {
        return None;
    }
    Some((row_digits(&row["min"]).and_then(Big::parse)?, row_digits(&row["activation"]).and_then(Big::parse)?))
}

/// The fee on `a` under bps and a row (Varnir.Deposit `tdFee`).
fn deposit_fee_on(bps: u64, row: &(Big, Big), a: &Big, first: bool) -> Big {
    if a.is_zero() {
        return Big(Vec::new());
    }
    let mut fee = a.mul_small(bps).div_small(10_000).max(row.0.clone());
    if first {
        fee = fee.add(&row.1);
    }
    fee.min(a.mul_small(5_000).div_small(10_000))
}

/// `Number.isInteger(v) && v >= 0`, as a bps.
fn whole_bps(value: &Value) -> Option<u64> {
    as_int(value).and_then(|b| u64::try_from(b).ok())
}

/// The tenant deposit fee on one credited amount under one rule (a fee
/// config's `depositFee` or a wallet's `depositFeeRule`), in the asset's
/// smallest unit: max(floor(amount x min(bps, 300) / 10000), min), plus the
/// activation when `first`, never more than half the amount. A hex token in
/// `asset_key` ("<network>:<token>") is looked up in lower case. No rule, a bps
/// that is not a whole number >= 0, no row (or a malformed row) for the asset,
/// or a zero amount: "0". Mirrors Varnir.Deposit `tdFee`; for what a deposit
/// to a wallet is actually charged, use [`deposit_fee_charged`].
pub fn quote_deposit_fee(rule: &Value, asset_key: &str, amount: &str, first: bool) -> Result<String, VarnirError> {
    if !is_digits(amount, 40) {
        return Err(refuse("amount must be a whole-number string"));
    }
    let a = Big::parse(amount).ok_or_else(|| refuse("amount must be a whole-number string"))?;
    let (Some(bps), Some(row)) = (whole_bps(&rule["bps"]), deposit_fee_row(&rule["assets"], &deposit_fee_key(asset_key))) else {
        return Ok("0".to_string());
    };
    Ok(deposit_fee_on(bps.min(DEPOSIT_FEE_BPS_MAX), &row, &a, first).render())
}

/// What the ledger charges on one deposit of `amount` in `asset_key` to a
/// tenant deposit wallet, from the wallet's stream state (`tenant`,
/// `depositFeeRule`, `depositFeeActivated`), the tenant's current rule
/// (`feeConfig.depositFee`) and Varnir's ceiling (the master's
/// `depositFeeCeiling`; not an object is the 1% default, no asset caps).
/// Mirrors Varnir.Deposit `tdRuleOf`, `tdAssetKey`, `tdRow`, `tdFee` and
/// `tdTake`: the snapshot counts only on a wallet whose `tenant` is the
/// snapshot's `tenantId`; the activation only when the snapshot row has one and
/// the wallet has no `depositFeeActivated`; the fee is the lower of the
/// snapshot's and the current rule's clamped to the ceiling (a malformed
/// current row is no row). A second deposit to a new wallet in the same ledger
/// transaction pays no activation: pass the wallet with `depositFeeActivated`
/// set for it.
pub fn deposit_fee_charged(
    wallet_state: &Value,
    current: &Value,
    ceiling: &Value,
    asset_key: &str,
    amount: &str,
) -> Result<String, VarnirError> {
    if !is_digits(amount, 40) {
        return Err(refuse("amount must be a whole-number string"));
    }
    let a = Big::parse(amount).ok_or_else(|| refuse("amount must be a whole-number string"))?;
    let zero = || Ok("0".to_string());
    let Some(tenant) = wallet_state["tenant"].as_str().filter(|t| is_hex64(t)) else { return zero() };
    let r = &wallet_state["depositFeeRule"];
    if !r.is_object() || r["tenantId"].as_str() != Some(tenant) || !r["assets"].is_object() {
        return zero();
    }
    let Some(snap_bps) = whole_bps(&r["bps"]).filter(|b| *b <= DEPOSIT_FEE_BPS_MAX) else { return zero() };
    let key = deposit_fee_key(asset_key);
    let Some(snap_row) = deposit_fee_row(&r["assets"], &key) else { return zero() };
    if a.is_zero() {
        return zero();
    }
    let first = !snap_row.1.is_zero() && !truthy(&wallet_state["depositFeeActivated"]);
    let default_ceiling = serde_json::json!({"bps": DEPOSIT_FEE_CEILING_DEFAULT_BPS, "assets": {}});
    let c = if ceiling.is_object() { ceiling } else { &default_ceiling };
    let mut cur_fee = Big(Vec::new());
    if let (true, Some(cur_bps), Some(c_bps)) = (current.is_object(), whole_bps(&current["bps"]), whole_bps(&c["bps"])) {
        if let Some((cur_min, cur_act)) = deposit_fee_row(&current["assets"], &key) {
            let (cap_min, cap_act) = deposit_fee_row(&c["assets"], &key).unwrap_or((Big(Vec::new()), Big(Vec::new())));
            let bps = cur_bps.min(c_bps).min(DEPOSIT_FEE_BPS_MAX);
            cur_fee = deposit_fee_on(bps, &(cur_min.min(cap_min), cur_act.min(cap_act)), &a, first);
        }
    }
    Ok(deposit_fee_on(snap_bps, &snap_row, &a, first).min(cur_fee).render())
}

/// The `depositFeeRule` snapshot a tenant deposit wallet carries, read from
/// its stream state as `{tenantId, version, bps, assets}`, or `None` when it
/// is absent, not for the wallet's tenant (the wallet's `tenant` not a tenant
/// id or not the rule's `tenantId`: the ledger charges nothing then) or
/// malformed: version not a whole number >= 0, bps not a whole number 0..300,
/// assets not an object, or a row's min or activation not a whole-number
/// string.
pub fn parse_deposit_fee_rule(wallet_state: &Value) -> Option<Value> {
    let r = &wallet_state["depositFeeRule"];
    let tenant = wallet_state["tenant"].as_str().filter(|t| is_hex64(t))?;
    let tenant_id = r["tenantId"].as_str().filter(|t| *t == tenant)?;
    let version = as_safe_int(&r["version"]).filter(|v| *v >= 0)?;
    let bps = as_int(&r["bps"]).filter(|b| (0..=DEPOSIT_FEE_BPS_MAX as i64).contains(b))?;
    let mut assets = serde_json::Map::new();
    for (key, row) in r["assets"].as_object()? {
        let min = row_digits(&row["min"])?;
        let activation = row_digits(&row["activation"])?;
        assets.insert(key.clone(), serde_json::json!({"min": min, "activation": activation}));
    }
    Some(serde_json::json!({"tenantId": tenant_id, "version": version, "bps": bps, "assets": assets}))
}

/// A parent's rate for `op` adjusted for one partner: bps and flat each scaled
/// by (10000 + adjust) / 10000, rounded down, the factor never below 0 and bps
/// never above 10000. Mirrors `tenantAdjustedBase`. `None` is "no rate".
fn adjusted_base(rates: &Value, op: &str, adjust: i64) -> Result<Option<(u64, Big)>, VarnirError> {
    if !(-10_000..=10_000).contains(&adjust) {
        return Err(refuse("the partner's baseAdjustBps is malformed"));
    }
    let rate = &rates[op];
    if !truthy(rate) {
        return Ok(None);
    }
    let factor = (10_000 + adjust).max(0) as u64;
    let bps = (rate_bps(rate)? as u128 * factor as u128 / 10_000) as u64;
    let flat = rate_flat(rate)?.mul_small(factor).div_small(10_000);
    Ok(Some((bps.min(10_000), flat)))
}

/// The split a sub-tenant's sender pays: `(base, overlay, fee)`.
struct Split {
    base: String,
    overlay: String,
    fee: String,
}

/// What a sender under a sub-tenant pays for `amount` (spec section 4.2):
/// `base` from the parent's current rates adjusted by the sub's terms,
/// `overlay` from the sub's own rates, each rounded down on its own; `fee` is
/// the two together, the most the sender signs.
fn quote_split(sub: &Value, parent: &Value, op: &str, amount: &str) -> Result<Split, VarnirError> {
    let adjust = match &sub["feeConfig"]["terms"]["baseAdjustBps"] {
        Value::Null => 0,
        other => as_int(other).ok_or_else(|| refuse("the partner's baseAdjustBps is malformed"))?,
    };
    let base = match adjusted_base(&parent["feeConfig"]["rates"], op, adjust)? {
        None => Big(Vec::new()),
        Some((bps, flat)) => {
            if !is_digits(amount, 40) {
                return Err(refuse("amount must be a whole-number string"));
            }
            let amount = Big::parse(amount).ok_or_else(|| refuse("amount must be a whole-number string"))?;
            amount.mul_small(bps).div_small(10_000).add(&flat)
        }
    };
    let overlay = quote_fee_big(&sub["feeConfig"]["rates"][op], amount)?;
    Ok(Split { fee: base.add(&overlay).render(), base: base.render(), overlay: overlay.render() })
}

/// How a tenant (or sub-tenant) proves a sender belongs to it: absent is
/// "live", as on the ledger (`tenantSigningOf`). Returns `true` for
/// `membership`.
pub(crate) fn signing_is_membership(master: &Value) -> Result<bool, VarnirError> {
    match &master["signing"] {
        Value::Null => Ok(false),
        Value::Object(s) => match s.get("mode").and_then(Value::as_str) {
            Some("membership") => Ok(true),
            Some("live") => Ok(false),
            _ => Err(refuse("the tenant's signing mode is malformed")),
        },
        _ => Err(refuse("the tenant's signing mode is malformed")),
    }
}

/// The membership record's hash `join` writes for `sender_id` under `master`:
/// `sha256(tenantId|subId|senderId|"varnir.tenant.member")`, where a sub names
/// its parent and itself and a tenant with no parent names itself and "".
/// Mirrors `tenantMemberHashFor`.
pub fn tenant_member_hash(master: &Value, sender_id: &str) -> String {
    let (tenant, sub) = match master["parentId"].as_str() {
        Some(parent) => (parent.to_string(), master["tenantId"].as_str().unwrap_or("undefined").to_string()),
        None => (master["tenantId"].as_str().unwrap_or("undefined").to_string(), String::new()),
    };
    sha256_hex(&format!("{tenant}|{sub}|{sender_id}|varnir.tenant.member"))
}

/// Why `sender_state` holds no usable membership of `master`, or `None`. The
/// same checks as `tenantAssertMember`, in its order: the record (its hash),
/// then the tenant's `revokedBefore`. There is no membership lease
/// (2026-11-30): `tm.expires` is not read. `_at` is kept for callers.
pub(crate) fn membership_problem(master: &Value, sender_id: &str, sender_state: &Value, _at: i64) -> Option<VarnirError> {
    let tenant_id = master["tenantId"].as_str().unwrap_or("undefined");
    let tm = &sender_state["tm"];
    if !tm.is_object() || tm["h"].as_str() != Some(tenant_member_hash(master, sender_id).as_str()) {
        return Some(VarnirError::with_code(
            ErrorCode::TenantNotMember,
            format!("This identity is not a member of tenant {tenant_id}: join it first (through the tenant's own app or gateway)."),
        ));
    }
    let before = as_safe_int(&master["revokedBefore"]).unwrap_or(0);
    match as_safe_int(&tm["issued"]) {
        Some(issued) if issued > before => None,
        _ => Some(VarnirError::with_code(
            ErrorCode::TenantNotMember,
            format!("This identity's membership of tenant {tenant_id} was revoked: join again."),
        )),
    }
}

// ---------------------------------------------------------------------------
// the builder
// ---------------------------------------------------------------------------

/// Inputs to [`build_membership_transfer`].
#[derive(Debug, Clone)]
pub struct MembershipTransferInput<'a> {
    /// Varnir.CryptoTransfer's contract id.
    pub crypto_transfer_id: &'a str,
    pub namespace: &'a str,
    /// The sender identity (the member).
    pub from: &'a str,
    /// The recipient identity.
    pub to: &'a str,
    /// Ledger network code (`"SEP"`, `"TRX-NILE"`, ...).
    pub network: &'a str,
    /// L2 partition token key (`"#native"` or the normalised contract address).
    pub token: &'a str,
    /// Raw smallest-unit amount, a whole-number string.
    pub amount: &'a str,
    /// The id the tag names: the tenant (or sub-tenant) the sender joined.
    pub tenant_id: &'a str,
    /// That tenant's master stream state, read off the ledger.
    pub master: &'a Value,
    /// The parent's master state, when `master` is a sub-tenant.
    pub parent: Option<&'a Value>,
    /// The sender's own stream state (its `tm` record).
    pub sender_state: &'a Value,
    /// `$expire` (ms since epoch), signed with the rest.
    pub expire: i64,
    /// Clock for the shard-copy and membership checks.
    pub now: i64,
    /// `$i.owner.toAddress`, written after the tag.
    pub to_address: Option<&'a str>,
    /// `$i.owner.ref`, after `toAddress`.
    pub ref_: Option<&'a str>,
    /// `$i.owner.repeat: true`, after `ref`.
    pub repeat: bool,
    /// `$o.to.wallet`, after `$stream`.
    pub wallet: Option<&'a str>,
}

/// What a tagged transfer costs, in the transfer's own asset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantQuote {
    /// The most the tenant charges, the tag's `maxFee`.
    pub fee: String,
    /// `amount + fee`.
    pub total: String,
    /// A sub-tenant only: the parent's part.
    pub base: Option<String>,
    /// A sub-tenant only: the sub-tenant's own part.
    pub overlay: Option<String>,
}

/// The result of [`build_membership_transfer`].
#[derive(Debug, Clone)]
pub struct MembershipTransfer {
    /// The unsigned `$tx`, in the order it is signed.
    pub tx: Object,
    pub shard_id: String,
    pub quote: TenantQuote,
    /// The entry-node label: the tenant family root (the parent's id for a
    /// sub-tenant), as the tenant gateway routes.
    pub entry_label: String,
}

/// The unsigned tagged transfer a member signs in `membership` signing, shaped
/// exactly as the tenant gateway's `/v1/prepare` builds it: the tag
/// `$i.owner.tenant = {id, version, [parentVersion,] maxFee}` with `maxFee` the
/// fee quoted now, the sender's shard as an unsigned `$o.tenant`, `$r.tenant`
/// (the master) unless every shard holds a current copy ([`shards_synced`]),
/// and `$r.parent` for a sub-tenant.
///
/// Check order, the first failure wins: `tenant_id` format, `from`/`to`
/// format, amount; master kind and id (NOT_FOUND); suspended
/// (CONTRACT_REJECTED); fee config; signing mode; parent checks; membership
/// (hash and revoke; no lease, `tm.expires` unread); fee and shard. TENANT_NEEDS_GATEWAY for a `live` tenant,
/// TENANT_NOT_MEMBER when the sender's `tm` record
/// would be refused, VALIDATION for anything else.
pub fn build_membership_transfer(input: &MembershipTransferInput) -> Result<MembershipTransfer, VarnirError> {
    let (master, tenant_id) = (input.master, input.tenant_id);
    if !is_hex64(tenant_id) {
        return Err(refuse("tenant.id must be the 64-character hex id of a tenant master"));
    }
    if !is_hex64(input.from) || !is_hex64(input.to) {
        return Err(refuse("from and to must be 64-character hex identity ids"));
    }
    if !is_digits(input.amount, 40) || input.amount.bytes().all(|b| b == b'0') {
        return Err(refuse("amount must be a positive whole-number string"));
    }
    if master["kind"].as_str() != Some("varnir.tenant") || master["tenantId"].as_str() != Some(tenant_id) {
        return Err(VarnirError::with_code(ErrorCode::NotFound, format!("{tenant_id} is not a tenant stream")));
    }
    if truthy(&master["suspended"]) {
        return Err(VarnirError::with_code(
            ErrorCode::ContractRejected,
            "This tenant is suspended: its tagged transfers are refused.",
        ));
    }
    let cfg = &master["feeConfig"];
    let (Some(version), Some(_)) = (as_int(&cfg["version"]), as_int(&cfg["shards"])) else {
        return Err(refuse("The tenant has no usable fee config."));
    };
    if !signing_is_membership(master)? {
        return Err(VarnirError::with_code(
            ErrorCode::TenantNeedsGateway,
            "This tenant signs every transfer (signing live): its tenant key must sign the shard, so send through the tenant gateway (/v1/prepare and /v1/submit).",
        ));
    }

    let parent_id = master["parentId"].as_str();
    if parent_id.is_none() && !master["parentId"].is_null() {
        return Err(refuse("the tenant's parentId is malformed"));
    }
    let mut parent_version = None;
    if let Some(parent_id) = parent_id {
        let parent = input.parent.filter(|p| {
            p["kind"].as_str() == Some("varnir.tenant")
                && p["tenantId"].as_str() == Some(parent_id)
                && truthy(&p["feeConfig"])
        });
        let Some(parent) = parent else {
            return Err(VarnirError::with_code(ErrorCode::NotFound, "The sub-tenant's parent master could not be read."));
        };
        if !parent["parentId"].is_null() {
            return Err(refuse("A sub-tenant's parent cannot itself be a sub-tenant."));
        }
        if parent["suspended"] != Value::Bool(false) {
            return Err(VarnirError::with_code(
                ErrorCode::ContractRejected,
                "This sub-tenant's parent is suspended: its tagged transfers are refused.",
            ));
        }
        parent_version = Some(as_int(&parent["feeConfig"]["version"]).ok_or_else(|| refuse("The parent has no usable fee config."))?);
    }

    // The ledger checks the lease at its own clock, at most at $expire: refuse a lease that ends before then.
    if let Some(problem) = membership_problem(master, input.from, input.sender_state, input.now.max(input.expire)) {
        return Err(problem);
    }

    let (split, fee) = match (parent_id, input.parent) {
        (Some(_), Some(parent)) => {
            let split = quote_split(master, parent, "transfer", input.amount)?;
            let fee = split.fee.clone();
            (Some(split), fee)
        }
        _ => (None, quote_fee(cfg, "transfer", input.amount)?),
    };
    let index = shard_index_for(input.from, cfg)?;
    let shard_id = shard_stream_id(tenant_id, index);

    let mut tag = Object::new().set("id", tenant_id).set("version", version);
    if let Some(pv) = parent_version {
        tag = tag.set("parentVersion", pv);
    }
    tag = tag.set("maxFee", fee.as_str());

    let mut owner = Object::new()
        .set("$stream", input.from)
        .set("network", input.network)
        .set("token", input.token)
        .set("amount", input.amount)
        .set("tenant", tag);
    if let Some(to_address) = input.to_address.filter(|s| !s.is_empty()) {
        owner = owner.set("toAddress", to_address);
    }
    if let Some(ref_) = input.ref_.filter(|s| !s.is_empty()) {
        owner = owner.set("ref", ref_);
    }
    if input.repeat {
        owner = owner.set("repeat", true);
    }
    let mut to = Object::new().set("$stream", input.to);
    if let Some(wallet) = input.wallet.filter(|s| !s.is_empty()) {
        to = to.set("wallet", wallet);
    }

    // The gateway's key order (guard.ts buildTransfer), including where `$r`
    // lands when it is dropped and re-added for a synced sub-tenant (after
    // `$expire`), so the JSON the sender signs is the same bytes.
    let synced = shards_synced(master, input.now);
    let mut tx = Object::new()
        .set("$contract", crate::client::Client::contract_ref(input.crypto_transfer_id))
        .set("$namespace", input.namespace)
        .set("$entry", "transfer")
        .set("$i", Object::new().set("owner", owner))
        .set("$o", Object::new().set("to", to).set("tenant", Object::new().set("$stream", shard_id.as_str())));
    let r_with_parent = |r: Object| match parent_id {
        Some(parent) => r.set("parent", parent),
        None => r,
    };
    if !synced {
        tx = tx.set("$r", r_with_parent(Object::new().set("tenant", tenant_id)));
        tx = tx.set("$expire", input.expire);
    } else {
        tx = tx.set("$expire", input.expire);
        if parent_id.is_some() {
            tx = tx.set("$r", r_with_parent(Object::new()));
        }
    }

    let total = Big::parse(input.amount).map(|a| a.add(&Big::parse(&fee).unwrap_or(Big(Vec::new())))).unwrap_or(Big(Vec::new()));
    debug_assert!(!total.is_zero());
    Ok(MembershipTransfer {
        tx,
        shard_id,
        quote: TenantQuote {
            fee,
            total: total.render(),
            base: split.as_ref().map(|s| s.base.clone()),
            overlay: split.as_ref().map(|s| s.overlay.clone()),
        },
        entry_label: parent_id.unwrap_or(tenant_id).to_string(),
    })
}

/// The tenancy fee one operation carries, in the asset sent (raw smallest
/// unit). `base` (the parent's adjusted part) and `overlay` (the sub's own
/// part) are set for a sub-tenancy only; `fee` is the two together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberFee {
    pub fee: String,
    pub base: Option<String>,
    pub overlay: Option<String>,
}

/// The fee `op` (`"transfer"` or `"withdrawal"`) carries for `amount` under
/// `master` (and `parent`, `Value::Null` when absent, for a sub-tenancy):
/// the split for a sub (`master.parentId` a string), else the plain quote with
/// no `base`/`overlay`. Mirrors chain-client `quoteMemberFee`; errors are
/// whatever the quote raises.
pub fn quote_member_fee(master: &Value, parent: &Value, op: &str, amount: &str) -> Result<MemberFee, VarnirError> {
    if master["parentId"].is_string() {
        let split = quote_split(master, parent, op, amount)?;
        return Ok(MemberFee { fee: split.fee, base: Some(split.base), overlay: Some(split.overlay) });
    }
    Ok(MemberFee { fee: quote_fee(&master["feeConfig"], op, amount)?, base: None, overlay: None })
}

/// Inputs to [`build_member_withdrawal`].
#[derive(Debug, Clone)]
pub struct MemberWithdrawalInput<'a> {
    /// The plain withdrawal `$tx` (`$entry` `"sign"`, as
    /// [`crate::transactions::send`] builds it). Not changed.
    pub tx: &'a Object,
    /// The sender identity (the member).
    pub from: &'a str,
    /// Raw smallest-unit amount, a whole-number string.
    pub amount: &'a str,
    /// The tenancy the sender's own record names.
    pub tenant_id: &'a str,
    /// That tenancy's master stream state.
    pub master: &'a Value,
    /// The parent's master state, when `master` is a sub-tenancy.
    pub parent: Option<&'a Value>,
    /// The sender's own stream state (its `tm` record).
    pub sender_state: &'a Value,
    /// The caller's cap on the fee, signed as `maxFee` when given.
    pub max_fee: Option<&'a str>,
}

/// The result of [`build_member_withdrawal`].
#[derive(Debug, Clone)]
pub struct MemberWithdrawal {
    /// The unsigned `$tx`, in the order it is signed.
    pub tx: Object,
    pub shard_id: String,
    /// Priced from `rates.withdrawal`; `total` is amount + fee.
    pub quote: TenantQuote,
    /// The entry-node label: the tenancy family root (the parent's id for a
    /// sub-tenancy).
    pub entry_label: String,
}

/// W2, the member-paid L1 withdrawal (chain-client `buildMemberWithdrawal`;
/// B6 of the tenancy-leave and tag-free-fees design).
///
/// The copy of `tx` returned names the member's shard UNSIGNED in
/// `$o.tenant` (a new key after `$r`) and the fee bound
/// `$i.owner.tenant = {version, [parentVersion,] [maxFee]}` (last in
/// `owner`): never an `id` and never `$r.tenant`. A sub-tenancy adds
/// `parentVersion` and `$r.parent`. `$expire` stays last.
///
/// Check order, the first failure wins: tenancy id, amount (VALIDATION);
/// master kind and id (NOT_FOUND); fee config (VALIDATION); signing mode
/// (TENANT_NEEDS_GATEWAY for `live`); a sub's parent (NOT_FOUND); membership
/// (TENANT_NOT_MEMBER); fee and shard, then the cap (VALIDATION, nothing
/// signed).
pub fn build_member_withdrawal(input: &MemberWithdrawalInput) -> Result<MemberWithdrawal, VarnirError> {
    use activeledger::canonical::Value as CV;
    let (master, tenant_id, amount) = (input.master, input.tenant_id, input.amount);
    if !is_hex64(tenant_id) {
        return Err(refuse("the tenancy id must be the 64-character hex id of a tenant master"));
    }
    if !is_digits(amount, 40) || amount.bytes().all(|b| b == b'0') {
        return Err(refuse("amount must be a positive whole-number string"));
    }
    if master["kind"].as_str() != Some("varnir.tenant") || master["tenantId"].as_str() != Some(tenant_id) {
        return Err(VarnirError::with_code(ErrorCode::NotFound, format!("{tenant_id} is not a tenant stream")));
    }
    let cfg = &master["feeConfig"];
    let (Some(version), Some(_)) = (as_int(&cfg["version"]), as_int(&cfg["shards"])) else {
        return Err(refuse("The tenant has no usable fee config."));
    };
    if !signing_is_membership(master)? {
        return Err(VarnirError::with_code(
            ErrorCode::TenantNeedsGateway,
            "This tenant signs every operation (signing live): withdraw through the tenant gateway.",
        ));
    }
    let parent_id = master["parentId"].as_str();
    let mut parent_version = None;
    if let Some(parent_id) = parent_id {
        let parent = input.parent.filter(|p| {
            p["kind"].as_str() == Some("varnir.tenant")
                && p["tenantId"].as_str() == Some(parent_id)
                && truthy(&p["feeConfig"])
                && as_int(&p["feeConfig"]["version"]).is_some()
        });
        let Some(parent) = parent else {
            return Err(VarnirError::with_code(ErrorCode::NotFound, "The sub-tenant's parent master could not be read."));
        };
        parent_version = as_int(&parent["feeConfig"]["version"]);
    }
    if let Some(problem) = membership_problem(master, input.from, input.sender_state, crate::client::now_ms()) {
        return Err(problem);
    }
    let fee = quote_member_fee(master, input.parent.unwrap_or(&Value::Null), "withdrawal", amount)
        .and_then(|fee| shard_index_for(input.from, cfg).map(|index| (fee, index)));
    let (fee, index) = fee.map_err(|e| refuse(e.message))?;
    if let Some(max) = input.max_fee {
        if !is_digits(max, 40) {
            return Err(refuse("max_tenant_fee must be a whole-number string in the asset's smallest unit"));
        }
        let strip = |s: &str| s.trim_start_matches('0').to_string();
        let (f, m) = (strip(&fee.fee), strip(max));
        if (f.len(), f.as_str()) > (m.len(), m.as_str()) {
            return Err(refuse(format!(
                "This identity's tenancy now charges a fee of {} on this withdrawal, above the {max} agreed. Nothing was signed; review the fee and send again.",
                fee.fee
            )));
        }
    }
    let shard_id = shard_stream_id(tenant_id, index);

    let mut tag = Object::new().set("version", version);
    if let Some(pv) = parent_version {
        tag = tag.set("parentVersion", pv);
    }
    if let Some(max) = input.max_fee {
        tag = tag.set("maxFee", max);
    }
    let obj = |v: Option<&CV>| match v {
        Some(CV::Object(o)) => o.clone(),
        _ => Object::new(),
    };
    let shard = Object::new().set("$stream", shard_id.as_str());
    // Key order is the signed bytes: every key in place, `$o` added after them
    // (after `$r`), `$expire` moved back to the end.
    let mut tx = Object::new();
    for k in input.tx.keys() {
        let v = input.tx.get(k).cloned().unwrap_or(CV::Null);
        match k.as_str() {
            "$expire" => {}
            "$i" => {
                let inputs = obj(Some(&v));
                let owner = obj(inputs.get("owner")).set("tenant", tag.clone());
                tx.insert(k.clone(), inputs.set("owner", owner));
            }
            "$o" => tx.insert(k.clone(), obj(Some(&v)).set("tenant", shard.clone())),
            "$r" => {
                let mut r = Object::new();
                let old = obj(Some(&v));
                for rk in old.keys().iter().filter(|rk| rk.as_str() != "tenant") {
                    r.insert(rk.clone(), old.get(rk).cloned().unwrap_or(CV::Null));
                }
                if let Some(parent_id) = parent_id {
                    r.insert("parent", parent_id);
                }
                tx.insert(k.clone(), r);
            }
            _ => tx.insert(k.clone(), v),
        }
    }
    if !tx.contains_key("$o") {
        tx.insert("$o", Object::new().set("tenant", shard));
    }
    // A sub's `$r.parent` when the input had no `$r` (the reference's `{...($r ?? {}), parent}`): after `$o`.
    if let (Some(parent_id), false) = (parent_id, tx.contains_key("$r")) {
        tx.insert("$r", Object::new().set("parent", parent_id));
    }
    if let Some(expire) = input.tx.get("$expire") {
        tx.insert("$expire", expire.clone());
    }

    let total = Big::parse(amount).map(|a| a.add(&Big::parse(&fee.fee).unwrap_or(Big(Vec::new())))).unwrap_or(Big(Vec::new()));
    Ok(MemberWithdrawal {
        tx,
        shard_id,
        quote: TenantQuote { fee: fee.fee, total: total.render(), base: fee.base, overlay: fee.overlay },
        entry_label: parent_id.unwrap_or(tenant_id).to_string(),
    })
}

// ---------------------------------------------------------------------------
// the client
// ---------------------------------------------------------------------------

use crate::client::{Client, SendResult};
use crate::signing::sign_payload;
use crate::transactions::{self, Leg};
use crate::transport::{read_ledger_response, Base, LedgerReceipt};

/// A tenant-tagged transfer that was committed.
#[derive(Debug, Clone)]
pub struct TenantTransfer {
    /// The transfer itself, as [`Client::transfer_on_ledger`] reports one:
    /// check [`SendResult::settled`] before telling anyone the money moved.
    pub result: SendResult,
    /// The tenant shard the transfer wrote.
    pub shard_id: String,
    /// What the tenant charged at most, on top of the amount and in the same
    /// asset (`quote.total` is amount + fee).
    pub quote: TenantQuote,
}

/// One id of a node read, with the reason text when it found nothing.
pub(crate) struct StreamRead {
    pub(crate) doc: Option<Value>,
    pub(crate) why: String,
    /// True when no quorum answered (as opposed to a quorum agreeing the stream is absent).
    pub(crate) failed: bool,
}

/// Unit tests only: a stand-in for the node reads of [`Client::read_agreed_streams_with`]
/// on this thread, so the shared vectors can give a read the outcome they name
/// (`pay-invoice-mb.json` `confirms`).
#[cfg(test)]
type NodeReadsStandIn = Box<dyn Fn(&[String]) -> Vec<NodeReadResult>>;
#[cfg(test)]
thread_local! {
    pub(crate) static NODE_READS_FOR_TEST: std::cell::RefCell<Option<NodeReadsStandIn>> = const { std::cell::RefCell::new(None) };
}

/// Sends in all, the first included, before a lock refusal is returned as it
/// is (`sendToStreamNode`'s `attempts`).
const LOCK_RETRY_ATTEMPTS: u32 = 4;

impl Client {
    /// Stream documents read straight from the ledger nodes with
    /// `node_read_quorum` agreeing: per id, the agreed document, or `None`
    /// with a reason (not found on a quorum, or no quorum). Only with
    /// `node_read_gateway_fallback` is a stream that reached no quorum read
    /// through the gateways instead.
    pub(crate) fn read_agreed_streams(&self, ids: &[String]) -> Result<Vec<StreamRead>, VarnirError> {
        self.read_agreed_streams_with(ids, self.node_read_quorum, self.node_read_gateway_fallback)
    }

    /// [`Client::read_agreed_streams`], with the gateway fallback chosen by the caller: reads that decide
    /// where money is paid (invoices) pass `false`, whatever the client is set to, and their own
    /// `quorum` ([`Client::invoice_quorum`]).
    pub(crate) fn read_agreed_streams_with(
        &self,
        ids: &[String],
        quorum: usize,
        gateway_fallback: bool,
    ) -> Result<Vec<StreamRead>, VarnirError> {
        #[cfg(test)]
        let stand_in = NODE_READS_FOR_TEST.with(|reads| reads.borrow().as_ref().map(|reads| reads(ids)));
        #[cfg(not(test))]
        let stand_in: Option<Vec<NodeReadResult>> = None;
        let results = match stand_in {
            Some(results) => results,
            None => read_streams_from_nodes(&self.transport, &self.ledger_nodes, ids, quorum, DEFAULT_NODE_READ_TIMEOUT)?,
        };
        let mut out = Vec::with_capacity(ids.len());
        for (id, result) in ids.iter().zip(results) {
            out.push(match result {
                NodeReadResult::Agreed(doc) => {
                    let why = if doc.is_some() {
                        String::new()
                    } else {
                        if quorum == 1 {
                            "not found on the ledger node read".to_string()
                        } else {
                            format!("not found on {quorum} agreeing nodes")
                        }
                    };
                    StreamRead { doc, why, failed: false }
                }
                NodeReadResult::Failed(reason) if gateway_fallback => StreamRead {
                    doc: self.read_stream_doc(id).unwrap_or(None),
                    why: format!("{reason}; the gateway fallback found nothing either"),
                    failed: true,
                },
                NodeReadResult::Failed(reason) => StreamRead { doc: None, why: reason, failed: true },
            });
        }
        Ok(out)
    }

    /// Reads the tenant master, a sub-tenant's parent and this identity's own
    /// stream off the ledger nodes and builds the tagged transfer, which
    /// refuses early with a `TENANT_*` code.
    #[allow(clippy::too_many_arguments)]
    fn build_tenant_tagged(
        &self,
        leg: &Leg,
        to_identity: &str,
        wallet: Option<&str>,
        to_address: Option<&str>,
        ref_: Option<&str>,
        repeat: bool,
        tenant_id: &str,
        expire: i64,
    ) -> Result<MembershipTransfer, VarnirError> {
        if !is_hex64(tenant_id) {
            return Err(refuse(
                "tenant.id must be the 64-character hex id of the tenant master this identity joined.",
            ));
        }
        let contract = self.require_contract_id(&self.transfer_contract, "transfer_contract", "transfer_on_ledger_for_tenant")?;
        let first = self.read_agreed_streams(&[tenant_id.to_string(), self.identity.clone()])?;
        let (master, sender) = (&first[0], &first[1]);
        // An empty read is not found OR nodes that did not agree: neither proves "not a member".
        let Some(master_doc) = &master.doc else {
            return Err(VarnirError::with_code(
                ErrorCode::TenantReadFailed,
                format!("Could not read the tenant master {tenant_id} from the ledger nodes ({}). Check the id, or retry.", master.why),
            ));
        };
        let Some(sender_doc) = &sender.doc else {
            return Err(VarnirError::with_code(
                ErrorCode::TenantReadFailed,
                format!(
                    "Could not read this identity's own stream ({}) from the ledger nodes ({}), so its membership is unknown. Retry shortly.",
                    self.identity, sender.why
                ),
            ));
        };
        let parent_id = master_doc["parentId"].as_str();
        let parent_read = match parent_id {
            Some(parent_id) => Some(self.read_agreed_streams(&[parent_id.to_string()])?.remove(0)),
            None => None,
        };
        if let (Some(parent_id), Some(read)) = (parent_id, &parent_read) {
            if read.doc.is_none() {
                return Err(VarnirError::with_code(
                    ErrorCode::TenantReadFailed,
                    format!("Could not read the sub-tenant's parent master {parent_id} from the ledger nodes ({}). Retry shortly.", read.why),
                ));
            }
        }
        let parent_doc = parent_read.and_then(|r| r.doc);
        build_membership_transfer(&MembershipTransferInput {
            crypto_transfer_id: &contract,
            namespace: &self.namespace,
            from: &self.identity,
            to: to_identity,
            network: &leg.network,
            token: &leg.token,
            amount: &leg.amount,
            tenant_id,
            master: master_doc,
            parent: parent_doc.as_ref(),
            sender_state: sender_doc,
            expire,
            now: crate::client::now_ms(),
            to_address,
            ref_,
            repeat,
            wallet,
        })
    }

    /// Posts `body` to the nodes in `order`, moving on only from a node that
    /// gave no usable answer (refused, timed out, or sent something that is
    /// not JSON). Same rule as `Transport::submit`, node by node.
    pub(crate) fn submit_through_nodes(&self, order: &[&String], body: &str) -> Result<(String, bool), VarnirError> {
        let mut had_transport_failure = false;
        let mut last = String::new();
        for node in order {
            let request = Request::new(Verb::Post, Base::Gateway, "/")
                .with_body(body, "application/json")
                .with_header("user-agent", USER_AGENT);
            match self.transport.send_to_node(node.trim_end_matches('/'), &request) {
                Ok(response) => {
                    if serde_json::from_str::<Value>(&response.body).is_ok() {
                        return Ok((response.body, had_transport_failure));
                    }
                    had_transport_failure = true;
                    last = format!("{node} returned unreadable JSON (status {})", response.status);
                }
                Err(error) => {
                    had_transport_failure = true;
                    last = error.message;
                }
            }
        }
        Err(VarnirError::unreachable(format!(
            "none of the {} ledger nodes answered ({last}) - this is a transport failure, \
             NOT an answer, and a write may or may not have landed",
            order.len(),
        )))
    }

    /// Sends a signed envelope through the entry node for `label`, then the
    /// next in rendezvous order if it did not answer. A LOCK refusal is the one
    /// rejection retried: the identical bytes are sent again after a jittered
    /// wait, at most four sends in all, then the refusal is returned as it is.
    /// Resending is safe: a refused transaction did not commit, and the ledger
    /// dedupes a resend of one that did by umid ("Transaction Exists").
    pub(crate) fn submit_to_entry_node(&self, envelope: &Object, label: &str) -> Result<LedgerReceipt, VarnirError> {
        let body = transactions::canonical_string(envelope)?;
        let order = entry_node_order(&self.ledger_nodes, label);
        for attempt in 1u32.. {
            let outcome = self
                .submit_through_nodes(&order, &body)
                .and_then(|(answer, failed)| read_ledger_response(&answer, failed));
            let mut error = match outcome {
                Ok(receipt) => return Ok(receipt),
                Err(error) => error,
            };
            // Anything but a rejection (the nodes did not answer at all) is returned as it is.
            if error.code == ErrorCode::NodeUnreachable {
                return Err(error);
            }
            // On a resend, "Transaction Exists" means an earlier send of these exact bytes is on the
            // ledger: it may have committed after all. Never a clean refusal the caller may edit and
            // send again (it could pay twice), so it is marked an unknown outcome.
            if attempt > 1 && error.message.contains("Transaction Exists") {
                error.after_transport_failure = true;
                return Err(error);
            }
            if error.after_transport_failure || !is_lock_refusal(&error.message) || attempt >= LOCK_RETRY_ATTEMPTS {
                return Err(error);
            }
            let mut random = [0u8; 4];
            getrandom::getrandom(&mut random).map_err(|e| VarnirError::validation(format!("no random source: {e}")))?;
            let jitter = u32::from_le_bytes(random) as f64 / (u32::MAX as f64 + 1.0);
            std::thread::sleep(lock_retry_delay(attempt, self.lock_retry_base_delay, jitter));
        }
        unreachable!("the loop returns on its last attempt")
    }

    /// Moves a pooled L2 balance to another identity on this ledger, tagged
    /// for a tenant this identity is a MEMBER of, in the tenant's `membership`
    /// signing mode. `tenant_id` is the tenant's (or sub-tenant's) master
    /// stream id, the one the identity joined.
    ///
    /// The SDK reads that master (and a sub-tenant's parent) and this
    /// identity's own membership record straight from the ledger nodes
    /// (`POST /a/stream`, accepted only when [`ClientOptions::node_read_quorum`]
    /// nodes agree), refuses early with `TENANT_NOT_MEMBER` or
    /// `TENANT_NEEDS_GATEWAY` (a `live` tenant; no membership lease, so `expires` is unread),
    /// then builds the tagged transfer exactly as the tenant gateway's
    /// `/v1/prepare` would (`$i.owner.tenant` with the quoted fee as `maxFee`,
    /// the shard as an unsigned `$o.tenant`), signs it with this identity's
    /// key only, and sends it to the ledger nodes itself. No tenant-gateway
    /// signature is needed. The tenant fee is charged on top of the amount, in
    /// the same asset: [`TenantTransfer::quote`] says how much at most.
    ///
    /// A read that cannot reach the quorum is `TENANT_READ_FAILED`, which is
    /// never a verdict on membership: retry. No gateway is contacted on that
    /// path unless [`ClientOptions::node_read_gateway_fallback`] is set.
    ///
    /// The transfer writes the tenant's shard, so it enters at the tenant
    /// family's node ([`entry_node_order`] over the POSITIONS in
    /// [`ClientOptions::ledger_nodes`]), the node the tenant gateway and the
    /// minigates send every tenant write through.
    ///
    /// `expire_at` is an absolute ms-since-epoch `$expire` (a positive
    /// integer); `None` stamps now + three minutes. The membership lease is
    /// checked against it. Other arguments are as for
    /// [`Client::transfer_on_ledger`]; a transfer that trips a co-sign
    /// threshold SUCCEEDS with `result.proposal` set and moves no money.
    ///
    /// Needs [`ClientOptions::ledger_nodes`] and a [`Transport`] that
    /// implements `send_to_node` ([`crate::HttpTransport`] does).
    ///
    /// [`ClientOptions::ledger_nodes`]: crate::ClientOptions::ledger_nodes
    /// [`ClientOptions::node_read_quorum`]: crate::ClientOptions::node_read_quorum
    /// [`ClientOptions::node_read_gateway_fallback`]: crate::ClientOptions::node_read_gateway_fallback
    #[allow(clippy::too_many_arguments)]
    pub fn transfer_on_ledger_for_tenant(
        &self,
        chain: &str,
        to_identity: &str,
        amount: &str,
        token: Option<&str>,
        wallet: Option<&str>,
        to_address: Option<&str>,
        ref_: Option<&str>,
        repeat: bool,
        tenant_id: &str,
        expire_at: Option<i64>,
    ) -> Result<TenantTransfer, VarnirError> {
        const ACTION: &str = "transfer_on_ledger_for_tenant";
        crate::client::validate_ref(ref_, ACTION)?;
        if let Some(at) = expire_at {
            if at <= 0 {
                return Err(refuse(format!(
                    "{ACTION}: idempotency expire_at must be a positive integer (absolute ms since epoch), got {at}"
                )));
            }
        }
        if self.ledger_nodes.is_empty() {
            return Err(refuse(format!(
                "{ACTION} reads and writes the ledger nodes directly, and this client carries \
                 none - set ClientOptions::ledger_nodes"
            )));
        }
        self.require_contract(&self.transfer_contract, "transfer_contract", ACTION)?;
        let leg = self.resolve_asset_leg(chain, token, amount, ACTION)?;
        let expire = expire_at.unwrap_or_else(|| self.expire());
        let tagged = self.build_tenant_tagged(&leg, to_identity, wallet, to_address, ref_, repeat, tenant_id, expire)?;

        // The tenant fee is debited too, in the same asset, so the phantom-order guard checks amount + fee.
        let with_fee = Leg {
            amount: Big::parse(&leg.amount)
                .zip(Big::parse(&tagged.quote.fee))
                .map(|(a, f)| a.add(&f).render())
                .unwrap_or_else(|| leg.amount.clone()),
            ..leg
        };
        self.assert_within_available(&with_fee, ACTION)?;

        let message = transactions::canonical_string(&tagged.tx)?;
        let signature = sign_payload(&message, &self.private_key)?;
        let envelope = transactions::envelope(tagged.tx.clone(), &self.identity, &signature);
        // The tenant's write enters at the tenant family's node, so it does not race the gateway's and
        // the minigates' writes to the same shard.
        let receipt = self.submit_to_entry_node(&envelope, &tenant_entry_label(&tagged.entry_label))?;
        if receipt.umid.is_empty() {
            return Err(VarnirError::validation(
                "The ledger accepted the transfer but returned no transaction id to track it by.",
            ));
        }
        let mut result = self.finish_transfer(receipt, crate::holds::HoldKind::L2)?;
        result.tenant = Some(TenantFee { shard_id: tagged.shard_id.clone(), quote: tagged.quote.clone() });
        Ok(TenantTransfer { result, shard_id: tagged.shard_id, quote: tagged.quote })
    }
}

// ---------------------------------------------------------------------------
// tag-free tenancy fees, client side (plan
// the tenancy-leave and tag-free-fees design B7;
// review M3/M4/R2 in the backlog). Mirrors chain-client tenant-tag.ts.
// ---------------------------------------------------------------------------

/// The tenancy the sender's own membership record names (`tm.m`, 64 lowercase
/// hex), or `None`.
pub fn membership_tenancy_id(sender_state: &Value) -> Option<String> {
    sender_state["tm"]["m"].as_str().filter(|m| is_hex64(m)).map(str::to_string)
}

/// The tenancy whose shard a send with no caller-named tenancy must name, or
/// `None` to send untagged as before. Mirrors Varnir.CryptoTransfer's
/// `tenantOfIdentity`: the record names `tm.m`; `master` is the tenant master
/// there; `tm.h` hashes to it; `tm.issued` is after its `revokedBefore`;
/// `suspended` is exactly false; a sub's `parent` is a tenant master at its
/// `parentId` that is not suspended; and it signs in `membership` mode. Never
/// names a tenancy the sender is not a member of. `Value::Null` is absent.
pub fn identity_tenancy(sender_id: &str, sender_state: &Value, master: &Value, parent: &Value) -> Option<String> {
    let m = membership_tenancy_id(sender_state)?;
    let tm = &sender_state["tm"];
    if master["kind"].as_str() != Some("varnir.tenant") || master["tenantId"].as_str() != Some(m.as_str()) {
        return None;
    }
    if tm["h"].as_str() != Some(tenant_member_hash(master, sender_id).as_str()) {
        return None;
    }
    let before = as_safe_int(&master["revokedBefore"]).unwrap_or(0);
    match as_safe_int(&tm["issued"]) {
        Some(issued) if issued > before => {}
        _ => return None,
    }
    if master["suspended"] != Value::Bool(false) {
        return None;
    }
    if let Some(parent_id) = master["parentId"].as_str() {
        if parent["kind"].as_str() != Some("varnir.tenant") || parent["tenantId"].as_str() != Some(parent_id) {
            return None;
        }
        if parent["suspended"] != Value::Bool(false) {
            return None;
        }
    }
    match signing_is_membership(master) {
        Ok(true) => Some(m),
        _ => None,
    }
}

/// The ledger's refusals of a tagged transfer that mean tag-free fees
/// (`tenantFeeFromIdentity`) are off: a tag the client added on its own is
/// then sent once more untagged.
pub const SWITCH_OFF_TAG_REFUSALS: [&str; 4] = [
    "a shard named without a tenant id needs tag-free fees",
    "a tenant-tagged transfer cannot be held for co-signing yet",
    "a key with a spending policy cannot send a tenant-tagged transfer",
    "this tenant is out of credits",
];

/// Whether a ledger refusal is one of [`SWITCH_OFF_TAG_REFUSALS`].
pub fn is_switch_off_tag_refusal(message: &str) -> bool {
    SWITCH_OFF_TAG_REFUSALS.iter().any(|r| message.contains(r))
}

/// The untagged retry's refusal once tag-free fees are on: the first refusal
/// is then the one returned.
pub(crate) const NAME_ITS_SHARD: &str = "belongs to a tenancy: name its shard";

/// R2: the shard a confirm of a co-sign proposal must name as `$o.tenant`
/// (its tenancy fee is held in escrow, `tenantFee.state == "held"`), or `None`.
pub fn proposal_escrow_shard(proposal_doc: &Value) -> Option<String> {
    let e = &proposal_doc["tenantFee"];
    if e["state"].as_str() != Some("held") {
        return None;
    }
    e["shard"].as_str().filter(|s| is_hex64(s)).map(str::to_string)
}

/// The shape a member's self-tagged transfer is sent in (chain-client
/// `feeBoundShape`), from the gateway-shape `tx` [`build_membership_transfer`]
/// returns, the fee quoted at build time and the caller's OPTIONAL cap
/// `max_fee` (smallest unit; optional by Adam's decision of 2026-11-30, HIGHLY
/// RECOMMENDED: pass the fee the user was shown). The ledger: no cap, the send
/// processes (refused if the fee is above 3% of the amount, and refused right after a
/// fee rise until a cap is signed); fee <= cap, it processes; fee > cap, it
/// fails.
///
/// - A cap: the tagged form, `maxFee` = the cap (`id` and `$r.tenant` kept).
///   Below the quote, or not a whole-number string: VALIDATION, nothing signed.
/// - No cap: the tag-free form: no `id`, no `maxFee`, no `$r.tenant`
///   (`parentVersion` and `$r.parent` kept for a sub).
pub fn fee_bound_shape(tx: &Object, quote_fee: &str, max_fee: Option<&str>) -> Result<Object, VarnirError> {
    use activeledger::canonical::Value as CV;
    let without = |o: &Object, drop: &[&str]| -> Object {
        let mut out = Object::new();
        for k in o.keys() {
            if !drop.contains(&k.as_str()) {
                if let Some(v) = o.get(k) {
                    out.insert(k.clone(), v.clone());
                }
            }
        }
        out
    };
    let obj = |v: Option<&CV>| match v {
        Some(CV::Object(o)) => o.clone(),
        _ => Object::new(),
    };
    let inputs = obj(tx.get("$i"));
    let owner = obj(inputs.get("owner"));
    let tag = obj(owner.get("tenant"));
    let new_tag = match max_fee {
        Some(max) => {
            if !is_digits(max, 40) {
                return Err(refuse("max_tenant_fee must be a whole-number string in the asset's smallest unit"));
            }
            let strip = |s: &str| s.trim_start_matches('0').to_string();
            let (f, m) = (strip(quote_fee), strip(max));
            if (f.len(), f.as_str()) > (m.len(), m.as_str()) {
                return Err(refuse(format!(
                    "This identity's tenancy now charges a fee of {quote_fee} on this transfer, above the {max} agreed. Nothing was signed; review the fee and send again."
                )));
            }
            tag.set("maxFee", max)
        }
        None => without(&tag, &["id", "maxFee"]),
    };
    let mut out = Object::new();
    for k in tx.keys() {
        let v = tx.get(k).cloned().unwrap_or(CV::Null);
        match k.as_str() {
            "$i" => out.insert(k.clone(), inputs.clone().set("owner", owner.clone().set("tenant", new_tag.clone()))),
            "$r" if max_fee.is_none() => {
                let r = without(&obj(Some(&v)), &["tenant"]);
                if !r.is_empty() {
                    out.insert(k.clone(), r);
                }
            }
            _ => out.insert(k.clone(), v),
        }
    }
    Ok(out)
}

impl Client {
    /// `(tenantId, master, parent, own)` when this identity's own record makes
    /// it a member of a live tenancy ([`identity_tenancy`]), else `None`. Own
    /// stream unreadable or absent, or no ledger nodes: `None` (sent untagged;
    /// the ledger decides). The tenancy unreadable: `TENANT_READ_FAILED`. The
    /// flag is true when it is `None` only because a switch-off refusal is
    /// remembered for this record. `use_memory` false skips that memory: a capped transfer (the capped form names
    /// the tenancy id, which the ledger accepts with the switch off too) and a fee quote. A withdrawal always uses it
    /// (its capped form names no id either). `kind` (`transfer`, `withdrawal`, `send`) only words the
    /// `TENANT_READ_FAILED` message.
    #[allow(clippy::type_complexity)]
    pub(crate) fn own_tenancy(&self, use_memory: bool, kind: &str) -> Result<(Option<(String, Value, Value, Value, String)>, bool), VarnirError> {
        if self.ledger_nodes.is_empty() {
            return Ok((None, false));
        }
        let own = match self.read_agreed_streams(&[self.identity.clone()]) {
            Ok(mut reads) => reads.remove(0).doc.unwrap_or(Value::Null),
            Err(_) => return Ok((None, false)),
        };
        let Some(tenant_id) = membership_tenancy_id(&own) else { return Ok((None, false)) };
        // A switch-off refusal remembered for this same membership record: send untagged without reading the
        // tenancy (in memory, per client).
        let tm_key = canonical_json(&own["tm"]).unwrap_or_default();
        if use_memory && self.tag_free_off_active(&tm_key) {
            return Ok((None, true));
        }
        let read_or_null = |id: &str, what: &str| -> Result<Value, VarnirError> {
            let read = self.read_agreed_streams(&[id.to_string()])?.remove(0);
            if let Some(doc) = read.doc {
                return Ok(doc);
            }
            if read.why.starts_with("not found") {
                return Ok(Value::Null);
            }
            Err(VarnirError::with_code(
                ErrorCode::TenantReadFailed,
                format!("Could not read {what} {id} from the ledger nodes ({}), so whether this {kind} carries its tenancy fee is unknown. Nothing was signed. Retry shortly.", read.why),
            ))
        };
        let master = read_or_null(&tenant_id, "this identity's tenancy")?;
        let parent = match master["parentId"].as_str() {
            Some(parent_id) if !parent_id.is_empty() => read_or_null(parent_id, "this identity's tenancy's parent")?,
            _ => Value::Null,
        };
        if identity_tenancy(&self.identity, &own, &master, &parent).is_none() {
            return Ok((None, false));
        }
        Ok((Some((tenant_id, master, parent, own, tm_key)), false))
    }

    /// Whether a switch-off refusal is remembered for this membership record; a changed or expired one is cleared.
    pub(crate) fn tag_free_off_active(&self, tm_key: &str) -> bool {
        let mut slot = self.tag_free_off.lock().unwrap_or_else(|e| e.into_inner());
        match slot.as_ref() {
            Some((until, key)) if std::time::Instant::now() < *until && key == tm_key => true,
            Some(_) => {
                *slot = None;
                false
            }
            None => false,
        }
    }

    /// Ends a remembered switch-off refusal (the switch is on).
    pub(crate) fn forget_tag_free_off(&self) {
        *self.tag_free_off.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Records a switch-off refusal for this membership record, for [`TAG_FREE_OFF_MEMORY`].
    pub(crate) fn remember_tag_free_off(&self, tm_key: &str) {
        let mut slot = self.tag_free_off.lock().unwrap_or_else(|e| e.into_inner());
        *slot = Some((std::time::Instant::now() + TAG_FREE_OFF_MEMORY, tm_key.to_string()));
    }

    /// Test hook: remember a switch-off refusal for `tm_key` (the canonical `tm`), as a refused self-tag does.
    #[doc(hidden)]
    pub fn remember_tag_free_off_for_tests(&self, tm_key: &str) {
        self.remember_tag_free_off(tm_key);
    }
}

/// How long a switch-off refusal of a self-added tenancy tag is remembered (in memory, per client).
pub const TAG_FREE_OFF_MEMORY: Duration = Duration::from_secs(300);

/// The tenancy fee a send carried, on [`SendResult::tenant`]: the shard the
/// member's send named and what the tenancy charged at most, on top of the
/// amount and in the same asset (`quote.total` is amount + fee).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantFee {
    pub shard_id: String,
    pub quote: TenantQuote,
}

/// The tenancy fee a member's send pays, per route, as
/// [`Client::quote_tenant_fee`] returns it. Raw amounts in the smallest unit
/// of the asset sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantFeeQuote {
    /// The tenancy the sender's own membership record names (`tm.m`).
    pub tenant_id: String,
    /// The sender's one valid shard of it.
    pub shard_id: String,
    /// A send that settles on the ledger (and an invoice payment).
    pub transfer: MemberFee,
    /// An L1 withdrawal (W2).
    pub withdrawal: MemberFee,
}

/// What [`Client::build_own_withdrawal`] found: the member withdrawal, or
/// `None` to send the plain one; the canonical `tm` it was built for; and
/// whether it is `None` only because a switch-off refusal is remembered.
pub(crate) struct OwnWithdrawal {
    pub(crate) built: Option<MemberWithdrawal>,
    pub(crate) tm_key: String,
    pub(crate) remembered: bool,
}

impl Client {
    /// The member-paid withdrawal (W2) for the tenancy this identity's own
    /// record names (chain-client `buildOwnWithdrawal`). `built` is `None` to
    /// send the plain withdrawal: not a member the ledger counts, a
    /// remembered switch-off refusal for the same record (`remembered`; the
    /// memory applies with a cap too, the capped form names no id either), or
    /// a tenancy whose config the builder cannot use (the ledger decides).
    /// The caller's own amount or cap refused by the builder is returned:
    /// nothing signed.
    pub(crate) fn build_own_withdrawal(&self, tx: &Object, amount: &str, max_fee: Option<&str>) -> Result<OwnWithdrawal, VarnirError> {
        let (own, remembered) = self.own_tenancy(true, "withdrawal")?;
        let Some((tenant_id, master, parent, own, tm_key)) = own else {
            return Ok(OwnWithdrawal { built: None, tm_key: String::new(), remembered });
        };
        let built = build_member_withdrawal(&MemberWithdrawalInput {
            tx,
            from: &self.identity,
            amount,
            tenant_id: &tenant_id,
            master: &master,
            parent: if parent.is_null() { None } else { Some(&parent) },
            sender_state: &own,
            max_fee,
        });
        match built {
            Ok(built) => Ok(OwnWithdrawal { built: Some(built), tm_key, remembered: false }),
            Err(error)
                if ["amount must", "max_tenant_fee must", "This identity's tenancy now charges"]
                    .iter()
                    .any(|p| error.message.starts_with(p)) =>
            {
                Err(error)
            }
            Err(_) => Ok(OwnWithdrawal { built: None, tm_key, remembered: false }),
        }
    }

    /// The tenancy fee a send of `amount_raw` (smallest unit of the asset
    /// sent) from this identity would carry, for the review a wallet shows
    /// before signing, or `None` when this identity sends as the hub (no
    /// membership record, a record without `m`, revoked, a stopped or `live`
    /// tenancy: [`identity_tenancy`], the rule a send tags by). Priced with
    /// the functions the send is built with ([`quote_member_fee`]) from the
    /// master's current fee config: `transfer` for a send that settles on
    /// the ledger, `withdrawal` for an L1 withdrawal (W2). Pass the one for
    /// the route as `max_tenant_fee` (the larger when the route is not
    /// known), so a fee that rose in between is refused before signing.
    ///
    /// Reads only (this identity's stream, its tenancy and a sub-tenancy's
    /// parent, from the ledger nodes, `POST /a/stream`); signs nothing, so a
    /// client without a usable ledger key may call it. `TENANT_READ_FAILED`
    /// when the tenancy cannot be read; `VALIDATION` for an amount that is
    /// not a whole-number string (checked before any read) or a fee config
    /// the quote cannot use.
    pub fn quote_tenant_fee(&self, amount_raw: &str) -> Result<Option<TenantFeeQuote>, VarnirError> {
        if !is_digits(amount_raw, 40) {
            return Err(refuse("amount_raw must be a whole-number string in the smallest unit of the asset sent."));
        }
        let (own, _) = self.own_tenancy(false, "send")?;
        let Some((tenant_id, master, parent, _, _)) = own else { return Ok(None) };
        let quote = || -> Result<TenantFeeQuote, VarnirError> {
            Ok(TenantFeeQuote {
                shard_id: shard_stream_id(&tenant_id, shard_index_for(&self.identity, &master["feeConfig"])?),
                transfer: quote_member_fee(&master, &parent, "transfer", amount_raw)?,
                withdrawal: quote_member_fee(&master, &parent, "withdrawal", amount_raw)?,
                tenant_id: tenant_id.clone(),
            })
        };
        quote()
            .map(Some)
            .map_err(|e| refuse(format!("This identity's tenancy fee cannot be quoted: {}", e.message)))
    }
}
