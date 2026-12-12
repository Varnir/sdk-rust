//! A custom `Transport` that ignores `request.timeout` leaves its reader thread
//! behind (documented on `read_streams_from_nodes`). The number of such threads
//! is bounded process-wide: past the limit, nodes give no answer at once
//! instead of starting more. This is its own test binary because the counter is
//! process-wide.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use varnir_sdk::{read_streams_from_nodes, NodeReadResult, Request, Response, Transport, VarnirError};

struct Stuck(Arc<AtomicBool>);

impl Transport for Stuck {
    fn send(&self, _: &Request) -> Result<Response, VarnirError> {
        unreachable!()
    }

    // Ignores the timeout it was given, until released.
    fn send_to_node(&self, _: &str, _: &Request) -> Result<Response, VarnirError> {
        while !self.0.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
        Err(VarnirError::unreachable("released"))
    }
}

fn threads() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("Threads:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[test]
fn abandoned_reader_threads_are_bounded_and_come_back_when_the_transport_returns() {
    let release = Arc::new(AtomicBool::new(false));
    let transport: Arc<dyn Transport> = Arc::new(Stuck(release.clone()));
    let nodes: Vec<String> = (1..=4).map(|i| format!("http://node{i}.test")).collect();
    let ids = vec!["a".repeat(64)];
    let before = threads();

    // 4 nodes per read: 100 reads would be 400 threads without a limit.
    for _ in 0..100 {
        let r = read_streams_from_nodes(&transport, &nodes, &ids, 2, Duration::from_millis(20)).unwrap();
        assert!(matches!(r[0], NodeReadResult::Failed(_)));
    }
    let grown = threads() - before;
    assert!(grown <= 256 + 8, "{grown} extra threads after 100 reads: the limit did not hold");
    assert!(grown >= 200, "{grown}: the reads were expected to fill the limit, so this test proves it");

    // Past the limit nobody is asked, and the read returns at once with the reason.
    let started = Instant::now();
    let r = read_streams_from_nodes(&transport, &nodes, &ids, 2, Duration::from_secs(5)).unwrap();
    assert!(started.elapsed() < Duration::from_secs(1), "a full pool must not wait out the deadline");
    match &r[0] {
        NodeReadResult::Failed(reason) => assert!(reason.contains("too many earlier reads are still hanging"), "{reason}"),
        other => panic!("{other:?}"),
    }

    // The transport returns: the threads finish and reads ask nodes again.
    release.store(true, Ordering::SeqCst);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let r = read_streams_from_nodes(&transport, &nodes, &ids, 2, Duration::from_millis(500)).unwrap();
        if let NodeReadResult::Failed(reason) = &r[0] {
            if reason.contains("unreachable (released)") {
                break;
            }
        }
        assert!(Instant::now() < deadline, "the limit never freed: {:?}", r[0]);
        std::thread::sleep(Duration::from_millis(50));
    }
}
