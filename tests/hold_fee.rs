//! Decision D3 + review M2 (chain-client speedUpTransfer): while a hold's
//! `tenantFee` is "held", the speed-up names that shard as `$o.tenant` and
//! enters at the tenancy family's node (the parent's for a sub-tenancy, read
//! from the shard's copy); a settled fee names nothing and is sent as before.

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use varnir_sdk::{
    compute_identity, entry_node_order, generate_key, Client, ClientOptions, Request, Response,
    Transport, VarnirError, SECP256K1,
};

const OTHER: &str = "9a1d4c0f7b23e8d6a5c4b3920e1f8d7c6b5a49382716f0e9d8c7b6a5948372f1";
const COMMITTED: &str = r#"{"$summary":{"commit":1,"errors":[]},"$streams":{"new":[]},"$umid":"UMID1","$responses":[{"hold":{"id":"HOLDL2","kind":"l2","state":"released-early","until":"2099-01-01T00:00:00.000Z","failedAttempts":0}}]}"#;

struct Fake {
    docs: Vec<(String, String)>,
    /// (node or "" for a gateway, body) of every POST.
    posts: Arc<Mutex<Vec<(String, String)>>>,
}

impl Fake {
    fn answer(&self, node: &str, request: &Request) -> Response {
        if request.verb.as_str() == "POST" {
            self.posts.lock().unwrap().push((node.to_string(), request.body.clone().unwrap_or_default()));
            return Response { status: 200, body: COMMITTED.to_string() };
        }
        for (path, doc) in &self.docs {
            if &request.path == path {
                return Response { status: 200, body: doc.clone() };
            }
        }
        Response { status: 404, body: r#"{"error":"Stream not found"}"#.to_string() }
    }
}

impl Transport for Fake {
    fn send(&self, request: &Request) -> Result<Response, VarnirError> {
        Ok(self.answer("", request))
    }
    fn send_to_node(&self, node: &str, request: &Request) -> Result<Response, VarnirError> {
        Ok(self.answer(node, request))
    }
}

const NODES: [&str; 4] = ["https://n1.test", "https://n2.test", "https://n3.test", "https://n4.test"];

fn nodes() -> Vec<String> {
    NODES.iter().map(|s| s.to_string()).collect()
}

/// An id whose entry node is none of `avoid`, so a routing check cannot pass by coincidence.
fn pick(avoid: &[&str]) -> String {
    let all = nodes();
    "123456789abcdef"
        .chars()
        .map(|c| c.to_string().repeat(64))
        .find(|id| !avoid.contains(&entry_node_order(&all, id)[0].as_str()))
        .expect("an id routing away from the avoided nodes")
}

fn speed_up(hold_doc: Value, shard_doc: Option<Value>, shard: &str) -> Vec<(String, String)> {
    let owner = generate_key(Some(SECP256K1)).unwrap();
    let identity = compute_identity(&owner.public_key).unwrap();
    let posts = Arc::new(Mutex::new(Vec::new()));
    let mut docs = vec![("/console/stream/HOLDL2".to_string(), hold_doc.to_string())];
    if let Some(doc) = shard_doc {
        docs.push((format!("/console/stream/{shard}"), doc.to_string()));
    }
    let mut options = ClientOptions::new(&identity, &owner.private_key);
    options.gateways = vec!["https://gateway.test".to_string()];
    options.ledger_nodes = nodes();
    options.transfer_contract = Some("088067b4445fe980865ae3c7fcf20564580abe0ca3f08bf123719c4a75611d1f".to_string());
    options.transport = Some(Box::new(Fake { docs, posts: Arc::clone(&posts) }));
    let client = Client::new(options).expect("client");
    client.speed_up_transfer("HOLDL2", "ABCDEFGHJKMNPQRS").expect("speed-up");
    let out = posts.lock().unwrap().clone();
    out
}

#[test]
fn a_hold_holding_its_tenancy_fee_names_the_shard_and_enters_at_the_tenancy() {
    let all = nodes();
    let tenant = pick(&[NODES[0]]);
    let parent = pick(&[NODES[0], entry_node_order(&all, &tenant)[0].as_str()]);
    let shard = "7".repeat(64);
    let hold = |state: &str| {
        json!({"to": OTHER, "tenantFee": {"state": state, "tenantId": tenant, "shard": shard, "fee": "105", "asset": "sep:#native"},
            "hold": {"id": "HOLDL2", "kind": "l2", "reason": "new-address", "state": "held", "until": "2099-01-01T00:00:00.000Z", "failedAttempts": 0}})
    };
    let cases = [
        (hold("held"), Some(json!({"kind": "varnir.tenant.shard", "tenantId": tenant})), Some(tenant.clone())),
        (hold("held"), Some(json!({"kind": "varnir.tenant.shard", "tenantId": tenant, "copy": {"parentId": parent}})), Some(parent.clone())),
        (hold("paid"), None, None),
    ];
    for (doc, shard_doc, family) in cases {
        let posts = speed_up(doc, shard_doc, &shard);
        let (node, body) = posts.iter().find(|(_, b)| b.contains("holdrelease")).expect("a holdrelease was sent").clone();
        let tx: Value = serde_json::from_str(&body).unwrap();
        let o = &tx["$tx"]["$o"];
        match family {
            Some(family) => {
                assert_eq!(o["tenant"], json!({"$stream": shard}), "{o}");
                assert_eq!(node, *entry_node_order(&all, &family)[0], "enters at the tenancy family's node");
            }
            None => assert!(o.get("tenant").is_none(), "a settled fee names no shard: {o}"),
        }
    }
}
