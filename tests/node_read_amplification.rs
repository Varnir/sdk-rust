//! A body inside the 8 MB cap must not be able to cost far more than 8 MB to
//! parse. `1,1,1,...` is two bytes a value; without a budget on parsed values
//! it expanded to hundreds of MB per node, four nodes at once. Peak heap is
//! measured with a counting global allocator (its own test binary).

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use varnir_sdk::{read_streams_from_nodes, NodeReadResult, Request, Response, Transport, VarnirError};

struct Counting;
static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        if !p.is_null() {
            let now = CURRENT.fetch_add(l.size(), Ordering::SeqCst) + l.size();
            PEAK.fetch_max(now, Ordering::SeqCst);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l);
        CURRENT.fetch_sub(l.size(), Ordering::SeqCst);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = System.realloc(p, l, new);
        if !q.is_null() {
            let now = if new >= l.size() {
                CURRENT.fetch_add(new - l.size(), Ordering::SeqCst) + (new - l.size())
            } else {
                CURRENT.fetch_sub(l.size() - new, Ordering::SeqCst) - (l.size() - new)
            };
            PEAK.fetch_max(now, Ordering::SeqCst);
        }
        q
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

const ID: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

struct Fixed(String);

impl Transport for Fixed {
    fn send(&self, _: &Request) -> Result<Response, VarnirError> {
        unreachable!()
    }
    fn send_to_node(&self, _: &str, _: &Request) -> Result<Response, VarnirError> {
        Ok(Response { status: 200, body: self.0.clone() })
    }
}

fn reply_with(filler: &str) -> String {
    format!(r#"[{{"_id":"{ID}","_rev":"3-aa","n":{filler}}},{{"_id":"{ID}:stream","_rev":"1-m","umid":"u"}}]"#)
}

static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn peak_over_baseline(body: String) -> (NodeReadResult, usize) {
    let _serial = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let transport: Arc<dyn Transport> = Arc::new(Fixed(body));
    let nodes: Vec<String> = (1..=4).map(|i| format!("http://node{i}.test")).collect();
    let baseline = CURRENT.load(Ordering::SeqCst);
    PEAK.store(baseline, Ordering::SeqCst);
    let mut r = read_streams_from_nodes(&transport, &nodes, &[ID.to_string()], 2, Duration::from_secs(60)).unwrap();
    (r.remove(0), PEAK.load(Ordering::SeqCst) - baseline)
}

#[test]
fn a_body_of_tiny_values_inside_the_cap_gives_no_answer_and_bounded_memory() {
    const MB: usize = 1024 * 1024;
    let shapes = [
        ("numbers", format!("[{}1]", "1,".repeat(4 * MB - 1000))),
        ("empty arrays", format!("[{}[]]", "[],".repeat(2_700_000))),
        ("tiny keys", format!("{{{}\"z\":1}}", (0..600_000).map(|i| format!("\"{i}\":1,")).collect::<String>())),
    ];
    for (name, filler) in shapes {
        let body = reply_with(&filler);
        assert!(body.len() <= 8 * MB, "{name}: {} bytes is not inside the cap", body.len());
        assert!(body.len() > 3 * MB, "{name}: the body must be big to prove anything");
        let size = body.len();
        let (result, peak) = peak_over_baseline(body);
        // All four nodes send it: each gives no answer, so nothing agrees.
        match &result {
            NodeReadResult::Failed(reason) => assert!(reason.contains("more than 1000000 values"), "{name}: {reason}"),
            other => panic!("{name}: {other:?}"),
        }
        // Without the budget this is hundreds of MB per node. Four nodes, each at most ~64 MB of tree,
        // plus its own copy of the body; allow for it, but nowhere near the unbudgeted cost.
        assert!(peak < 4 * (64 * MB + size) + 64 * MB, "{name}: peak {} MB for an {} MB body", peak / MB, size / MB);
    }
}

#[test]
fn an_honest_large_state_under_the_budget_is_still_read() {
    let filler = format!("[{}1]", "1,".repeat(200_000));
    let (result, _) = peak_over_baseline(reply_with(&filler));
    assert!(matches!(result, NodeReadResult::Agreed(Some(_))), "{result:?}");
}
