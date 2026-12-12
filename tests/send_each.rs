//! `HttpTransport::send_each` asks gateways one at a time and stops as soon
//! as the caller has its answer - a wallet claim must not hand out a wallet
//! on every gateway when the first one already had one.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use varnir_sdk::transport::{Base, Request};
use varnir_sdk::{HttpTransport, Transport};

/// Answers every connection with `body` at 200, counting the hits.
fn server(body: &'static str, hits: Arc<AtomicUsize>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            hits.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    format!("http://{addr}")
}

#[test]
fn send_each_stops_at_the_first_gateway_that_settles_it() {
    let first = Arc::new(AtomicUsize::new(0));
    let second = Arc::new(AtomicUsize::new(0));
    let gateways = vec![
        server(r#"{"id":"w1","address":"T1"}"#, first.clone()),
        server(r#"{"id":"w2","address":"T2"}"#, second.clone()),
    ];
    let transport = HttpTransport::new(gateways, None).expect("transport");
    let request = Request::get(Base::Gateway, "/pregen-pool/claim/niles/trx/standard");

    let mut answers = 0;
    transport.send_each(&request, &mut |_| {
        answers += 1;
        false
    });
    assert_eq!((answers, first.load(Ordering::SeqCst), second.load(Ordering::SeqCst)), (1, 1, 0));

    let mut answers = 0;
    transport.send_each(&request, &mut |_| {
        answers += 1;
        true
    });
    assert_eq!((answers, first.load(Ordering::SeqCst), second.load(Ordering::SeqCst)), (2, 2, 1));
}
