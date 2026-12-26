//! Port of test/relay.test.js, against the relay API the simulated issuer serves with the
//! same allow list as api/relay.js. The relay itself stays on Vercel.
mod common;
use common::*;
use palmwire_engine::actions::call_action;
use palmwire_engine::palm::Requester;
use serde_json::{json, Value};

#[tokio::test]
async fn relay() {
    let net = testnet().await;
    let relay = net.sim.issuer.clone();
    let post = |p: &str, b: Value| { let url = format!("{relay}{p}"); async move { http().post(url).json(&b).send().await.unwrap().status().as_u16() } };

    println!("the relay forwards only Veyns Call actions");
    assert_eq!(post("/api/palm/request", json!({ "human": "someone", "key": "abcdefgh", "statement": "Send 10 BTC to Mallory", "details": { "app": "veyns-call", "kind": "call" } })).await, 400);
    assert_eq!(post("/api/palm/request", json!({ "human": "someone", "key": "abcdefgh", "statement": "Start a call on Veyns Call", "details": { "app": "other", "kind": "call" } })).await, 400);

    println!("a node can request and poll a palm scan through the relay");
    let token = signin_token(&net, "n", json!({ "label": "Relay" })).await;
    let claims: Value = serde_json::from_slice(&palmwire_engine::pq::unb64(token.split('.').nth(1).unwrap()).unwrap()).unwrap();
    let human = claims["sub"].as_str().unwrap();
    let requester = Requester::relay(&relay);
    let action = call_action(&json!({ "callId": "c1", "from": "a", "to": "b", "video": false, "nonce": "n", "createdAt": 1 }));
    let created = requester.request(human, &action, "relay-test-1", 300).await.unwrap();
    assert_eq!(requester.poll(&created.request_id).await.unwrap().status, "pending");
    http()
        .post(format!("{relay}/approve/{}", created.request_id)).send().await.unwrap();
    let done = requester.poll(&created.request_id).await.unwrap();
    assert_eq!(done.status, "approved");
    assert_eq!(done.decision.unwrap().split('.').count(), 3);

    println!("a node that asks through the relay gets a working identity");
    let n = node_with(&net, "viarelay", true).await;
    onboard(&net, &n, "Viarelay").await;
    n.close().await;
}
