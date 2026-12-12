//! send() destination validation. `tests/vectors/addresses.json` is generated
//! FROM the TypeScript reference (`generate-addresses.ts`). An invalid address
//! must be refused with `Validation` before any lookup, signature or request.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use serde_json::Value;
use varnir_sdk::address::keccak256;
use varnir_sdk::{
    is_valid_l1_address, Client, ClientOptions, ErrorCode, Request, Response, Settlement,
    Transport, VarnirError,
};

fn vectors() -> Value {
    let raw = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/addresses.json"))
        .expect("address vectors missing - run ./copy-vectors.sh");
    serde_json::from_str(&raw).expect("address vectors unreadable")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn keccak256_matches_the_reference() {
    let v = vectors();
    let list = v["keccak"].as_array().unwrap();
    assert!(list.len() >= 5);
    for k in list {
        assert_eq!(hex(&keccak256(k["input"].as_str().unwrap().as_bytes())), k["hex"].as_str().unwrap());
    }
}

#[test]
fn validator_matches_the_reference() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 30);
    for c in cases {
        let (network, address) = (c["network"].as_str().unwrap(), c["address"].as_str().unwrap());
        assert_eq!(
            is_valid_l1_address(network, address),
            c["ok"].as_bool().unwrap(),
            "{network} {address:?} ({})",
            c["why"]
        );
    }
}

struct Counting(Arc<AtomicUsize>);

impl Transport for Counting {
    fn send(&self, _request: &Request) -> Result<Response, VarnirError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(Response { status: 404, body: "{}".to_string() })
    }
}

#[test]
fn send_refuses_an_invalid_address_before_any_request() {
    let v = vectors();
    let send_chains = ["sep", "tbnb", "base-sepolia", "polygon-amoy", "niles", "btc-testnet4", "btc-signet", "sol", "soldev"];
    for c in v["cases"].as_array().unwrap() {
        let network = c["network"].as_str().unwrap();
        let address = c["address"].as_str().unwrap();
        if c["ok"].as_bool().unwrap() || !send_chains.contains(&network) {
            continue;
        }
        for mode in [Settlement::Auto, Settlement::L1, Settlement::Ledger] {
            // An identity id is a ledger target under auto/ledger; only L1 treats it as an address.
            if address.len() == 64 && address.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) && mode != Settlement::L1 {
                continue;
            }
            let calls = Arc::new(AtomicUsize::new(0));
            let mut options = ClientOptions::new(
                "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256",
                "0xe01fea8a48e2854fdd0255c12b1d704967d9401f11c3f4980006ced8977574dc",
            );
            options.gateways = vec!["http://g.invalid".to_string()];
            options.namespace = "varnir".to_string();
            options.transfer_contract =
                Some("088067b4445fe980865ae3c7fcf20564580abe0ca3f08bf123719c4a75611d1f".to_string());
            options.transport = Some(Box::new(Counting(Arc::clone(&calls))));
            let client = Client::new(options).expect("client");
            let err = client
                .send(network, address, "1", None, Some(mode), None, false, None)
                .expect_err(&format!("{network} {address:?} should be refused"));
            assert_eq!(err.code, ErrorCode::Validation, "{network} {address:?}");
            assert_eq!(calls.load(Ordering::SeqCst), 0, "a request was made for {network} {address:?}");
        }
    }
}

#[test]
fn regressions_stay_refused() {
    let v = vectors();
    let list = v["regressions"].as_array().unwrap();
    assert!(list.len() >= 13);
    for r in list {
        let id = r["id"].as_str().unwrap();
        let mode = match r["settlement"].as_str().unwrap() {
            "l1" => Settlement::L1,
            "ledger" => Settlement::Ledger,
            _ => Settlement::Auto,
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let mut options = ClientOptions::new(
            "3518a21e0e856e212dd79ab6e381d598388794c9b76f05258845fd2f07b4d256",
            "0xe01fea8a48e2854fdd0255c12b1d704967d9401f11c3f4980006ced8977574dc",
        );
        options.gateways = vec!["http://g.invalid".to_string()];
        options.namespace = "varnir".to_string();
        options.transfer_contract =
            Some("088067b4445fe980865ae3c7fcf20564580abe0ca3f08bf123719c4a75611d1f".to_string());
        options.transport = Some(Box::new(Counting(Arc::clone(&calls))));
        let client = Client::new(options).expect("client");
        let err = client
            .send(r["network"].as_str().unwrap(), r["address"].as_str().unwrap(), "1", None, Some(mode), None, false, None)
            .expect_err(id);
        assert_eq!(err.code, ErrorCode::Validation, "{id}");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "{id}: a request was made");
    }
}
