//! Spec rule 2 ("a total per-node deadline that releases the resources"): one
//! hostile node must not be able to exhaust the memory or threads of a
//! long-running client across repeated reads.
//!
//! A local server plays the hostile node over a real socket, against the
//! default `HttpTransport`: one streams bytes forever, one trickles a byte at a
//! time. The read is repeated 60 times with a short timeout. Asserted: every
//! read returns within the timeout plus a margin; the server SEES every
//! connection closed (the exchange is torn down, not merely abandoned); the
//! process's thread count and resident memory do not grow with the number of
//! reads.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use varnir_sdk::{read_streams_from_nodes, HttpTransport, NodeReadResult, Transport};

// The tests measure process-wide threads and memory, so they run one at a time.
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

const READS: usize = 60;
const TIMEOUT: Duration = Duration::from_millis(150);
const ID: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

#[derive(Clone, Copy)]
enum Hostile {
    /// Bytes as fast as the socket takes them, for a body that claims to be a gigabyte.
    Endless,
    /// One byte every 20 ms.
    Trickle,
}

struct Server {
    url: String,
    accepted: Arc<AtomicUsize>,
    seen_closed: Arc<AtomicUsize>,
}

fn serve(kind: Hostile) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (accepted, seen_closed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (a, c) = (accepted.clone(), seen_closed.clone());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            a.fetch_add(1, Ordering::SeqCst);
            let c = c.clone();
            std::thread::spawn(move || hostile_node(stream, kind, &c));
        }
    });
    Server { url, accepted, seen_closed }
}

fn hostile_node(mut stream: TcpStream, kind: Hostile, closed: &AtomicUsize) {
    // Read the request head (the body is small and follows it).
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).unwrap_or(0) == 0 {
            return;
        }
        head.push(byte[0]);
    }
    let _ = stream.set_nodelay(true);
    if stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 1000000000\r\n\r\n[").is_err() {
        closed.fetch_add(1, Ordering::SeqCst);
        return;
    }
    let chunk = vec![b' '; 64 * 1024];
    loop {
        let wrote = match kind {
            Hostile::Endless => stream.write_all(&chunk),
            Hostile::Trickle => {
                std::thread::sleep(Duration::from_millis(20));
                stream.write_all(b" ")
            }
        };
        if wrote.is_err() {
            // The client went away: the exchange was torn down.
            closed.fetch_add(1, Ordering::SeqCst);
            return;
        }
    }
}

fn status_kib(field: &str) -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with(field)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

fn threads() -> usize {
    status_kib("Threads:")
}

fn rss_kib() -> usize {
    status_kib("VmRSS:")
}

fn hammer(kind: Hostile) {
    let _serial = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let server = serve(kind);
    let transport: Arc<dyn Transport> = Arc::new(HttpTransport::new(Vec::new(), None).unwrap());
    // Four "nodes" on the one hostile server: every read opens four hostile exchanges.
    let nodes: Vec<String> = (0..4).map(|_| server.url.clone()).collect();
    let ids = vec![ID.to_string()];

    // Warm up (allocator, TLS and DNS state), then measure.
    for _ in 0..15 {
        read_streams_from_nodes(&transport, &nodes, &ids, 2, TIMEOUT).unwrap();
    }
    std::thread::sleep(Duration::from_millis(300));
    let (threads_before, rss_before) = (threads(), rss_kib());

    let mut slowest = Duration::ZERO;
    for n in 0..READS {
        let started = Instant::now();
        let result = read_streams_from_nodes(&transport, &nodes, &ids, 2, TIMEOUT).unwrap();
        let took = started.elapsed();
        slowest = slowest.max(took);
        assert!(matches!(result[0], NodeReadResult::Failed(_)), "read {n}: a hostile node never agrees: {:?}", result[0]);
        assert!(took < TIMEOUT + Duration::from_millis(900), "read {n} took {took:?}");
    }

    // Every connection the client opened is seen closed by the server (the exchange was torn down).
    let accepted = server.accepted.load(Ordering::SeqCst);
    assert_eq!(accepted, (READS + 15) * 4, "one connection per node per read");
    let deadline = Instant::now() + Duration::from_secs(10);
    while server.seen_closed.load(Ordering::SeqCst) < accepted && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(server.seen_closed.load(Ordering::SeqCst), accepted, "the server saw every connection closed");

    // Bounded, not proportional to READS * 4 (= 240 exchanges).
    std::thread::sleep(Duration::from_millis(300));
    let (threads_after, rss_after) = (threads(), rss_kib());
    assert!(threads_after <= threads_before + 8, "threads grew {threads_before} -> {threads_after} over {READS} reads");
    assert!(rss_after <= rss_before + 48 * 1024, "RSS grew {rss_before} KiB -> {rss_after} KiB over {READS} reads (slowest {slowest:?})");
}

#[test]
fn an_endless_body_is_cut_and_nothing_grows_across_repeated_reads() {
    hammer(Hostile::Endless);
}

#[test]
fn a_trickling_body_is_cut_at_the_deadline_and_nothing_grows_across_repeated_reads() {
    hammer(Hostile::Trickle);
}

#[test]
fn a_body_over_8_mb_is_no_answer_and_the_connection_is_closed() {
    let _serial = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    // Finite but too long, and valid JSON all the way: the cap, not the deadline, stops it.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let closed = Arc::new(AtomicUsize::new(0));
    let c = closed.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let c = c.clone();
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                let total = 64 * 1024 * 1024;
                let _ = stream.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {total}\r\n\r\n[").as_bytes());
                let chunk = vec![b' '; 64 * 1024];
                for _ in 0..(total / chunk.len()) {
                    if stream.write_all(&chunk).is_err() {
                        c.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                }
            });
        }
    });
    let transport: Arc<dyn Transport> = Arc::new(HttpTransport::new(Vec::new(), None).unwrap());
    let nodes = vec![url.clone(), url];
    let result = read_streams_from_nodes(&transport, &nodes, &[ID.to_string()], 2, Duration::from_secs(20)).unwrap();
    match &result[0] {
        NodeReadResult::Failed(reason) => assert!(reason.contains("over 8 MB"), "{reason}"),
        other => panic!("{other:?}"),
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while closed.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(closed.load(Ordering::SeqCst), 2, "the server saw both connections closed before it finished writing 64 MB");
}
