//! End to end on the real stack: a local boot node, real QUIC connections between nodes, the
//! PQ channel, and real ES256 palm tokens from the simulated issuer. Only the palm "scan" is
//! a button press. Port of test/flow.test.js; the steps share nodes, so they run in order.
mod common;
use common::*;
use serde_json::json;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flow() {
    let net = testnet().await;
    let alice = node(&net, "alice").await;
    let bob = node(&net, "bob").await;
    let mallory = node(&net, "mallory").await;
    onboard(&net, &alice, "Alice").await;
    onboard(&net, &bob, "Bob").await;
    onboard(&net, &mallory, "Mallory").await;

    println!("identity cards are palm-bound");
    {
        let me = alice.view()["me"].clone();
        let fp = me["fingerprint"].as_str().unwrap();
        assert!(fp.len() == 19 && fp.split('-').all(|g| g.len() == 4));
        assert_eq!(alice.store()["card"]["human"], alice.view()["human"]);
        assert!(alice.store()["card"]["palm"]["decision"].is_string(), "the enrollment palm proof is inside the card");
    }

    println!("the secret avatar is required, and stays on the device");
    {
        let secret = alice.view()["secretAvatar"].as_str().unwrap().to_string();
        assert_eq!(secret.len(), 43);
        assert!(!alice.store()["card"].to_string().contains(&secret), "not in the public card");
        let fresh = node(&net, "nosecret").await;
        let nonce = post(&fresh, "/api/onboard/start", json!({})).await["nonce"].as_str().unwrap().to_string();
        let token = signin_token(&net, &nonce, json!({ "label": "NoSecret" })).await;
        post(&fresh, "/api/onboard/signin", json!({ "token": token })).await;
        let e = api(&fresh, "/api/onboard/create", Some(json!({ "name": "N", "handle": "nosecret", "avatar": "data:image/png;base64,AA" }))).await.unwrap_err();
        assert!(e.1.contains("Draw your secret avatar first"), "{e:?}");
        fresh.close().await;
    }

    println!("the node refuses requests for a foreign Host name (DNS rebinding)");
    {
        let port = alice.url.rsplit(':').next().unwrap();
        let mut s = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}")).await.unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        s.write_all(b"GET /api/state HTTP/1.1\r\nHost: evil.example:80\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.starts_with("HTTP/1.1 421"), "{out}");
    }

    println!("a palm-signed invite connects two people, and works once");
    {
        befriend(&net, &alice, &bob).await;
        let v = alice.view();
        let used = v["invites"].as_array().unwrap().iter().find(|i| i["status"] == "used").unwrap();
        assert_eq!(used["usedBy"], "Bob");
        assert!(used["code"].is_null(), "a used invite no longer shows its code");
    }

    println!("an invite only works for someone with a palm-bound identity");
    {
        let fresh = node(&net, "nopalm").await;
        let code = format!("vc1.{}", palmwire_engine::pq::b64([1u8; 32]));
        let e = api(&fresh, "/api/invites/redeem", Some(json!({ "code": code }))).await.unwrap_err();
        assert!(e.1.contains("Create your identity first"));
        let e = api(&fresh, "/api/onboard/create", Some(json!({ "name": "X", "avatar": "data:image/png;base64,AA" }))).await.unwrap_err();
        assert!(e.1.contains("Sign in with your palm first"));
        fresh.close().await;
    }

    println!("one palm, one identity: a second identity on Bob's palm is refused");
    {
        let twin = node(&net, "twin").await;
        let nonce = post(&twin, "/api/onboard/start", json!({})).await["nonce"].as_str().unwrap().to_string();
        let token = signin_token(&net, &nonce, json!({ "sub": bob.view()["human"] })).await;
        post(&twin, "/api/onboard/signin", json!({ "token": token })).await;
        post(&twin, "/api/onboard/create", json!({ "name": "Bob 2", "handle": "bob_two", "avatar": "data:image/png;base64,AA", "secretAvatar": secret() })).await;
        palm(&net, &twin, "enroll", false).await;
        until("twin identity", || (twin.view()["stage"] == "ready").then_some(())).await;

        post(&alice, "/api/invites", json!({})).await;
        palm(&net, &alice, "invite", false).await;
        let code = until("invite code", || alice.view()["invites"].as_array().unwrap().iter().find(|i| i["status"] == "open").and_then(|i| i["code"].as_str().map(String::from))).await;
        post(&twin, "/api/invites/redeem", json!({ "code": code })).await;
        until("refusal", || events(&alice, "blocked").iter().any(|t| t.contains("already belongs to your contact Bob")).then_some(())).await;
        assert_eq!(twin.view()["contacts"].as_array().unwrap().len(), 0);
        assert_eq!(alice.view()["contacts"].as_array().unwrap().iter().filter(|c| c["name"].as_str().unwrap().starts_with("Bob")).count(), 1);
        twin.close().await;
    }

    println!("find someone by username, connect with both palms, then call");
    {
        post(&mallory, "/api/people/search", json!({ "handle": "@Bob" })).await;
        let found = until("search result", || {
            mallory.view()["searches"].as_array().unwrap().iter().find(|s| s["handle"] == "bob")
                .and_then(|s| s["results"].as_array().unwrap().iter().find(|r| r["reachable"] == true).cloned())
        }).await;
        assert_eq!(found["name"], "Bob");
        assert_eq!(found["fingerprint"], bob.view()["me"]["fingerprint"]);
        let fid = found["id"].as_str().unwrap().to_string();

        let e = api(&mallory, "/api/calls", Some(json!({ "to": fid, "video": false }))).await.unwrap_err();
        assert!(e.1.contains("Not one of your contacts"), "not a contact yet: calling is refused");

        post(&mallory, "/api/people/request", json!({ "id": fid })).await;
        palm(&net, &mallory, "connect", false).await;
        let req = until("request reaches bob", || bob.view()["requests"].as_array().unwrap().iter().find(|r| r["handle"] == "mallory").cloned()).await;
        assert!(!bob.view()["contacts"].as_array().unwrap().iter().any(|c| c["handle"] == "mallory"), "a request alone connects nobody");

        post(&bob, "/api/people/accept", json!({ "id": req["id"] })).await;
        palm(&net, &bob, "connect", false).await;
        until("mallory has bob", || mallory.view()["contacts"].as_array().unwrap().iter().any(|c| c["handle"] == "bob" && c["online"] == true).then_some(())).await;
        until("bob has mallory", || bob.view()["contacts"].as_array().unwrap().iter().any(|c| c["handle"] == "mallory" && c["online"] == true).then_some(())).await;

        post(&mallory, "/api/calls", json!({ "to": fid, "video": false })).await;
        palm(&net, &mallory, "call", false).await;
        let incoming = until("ringing", || { let c = bob.view()["call"].clone(); (c["state"] == "incoming").then_some(c) }).await;
        post(&bob, "/api/calls/answer", json!({ "id": incoming["id"] })).await;
        palm(&net, &bob, "answer", false).await;
        until("live", || (mallory.view()["call"]["state"] == "live" && bob.view()["call"]["state"] == "live").then_some(())).await;
        post(&bob, "/api/calls/hangup", json!({ "id": incoming["id"] })).await;
        until("both idle again", || (mallory.view()["call"].is_null() && bob.view()["call"].is_null()).then_some(())).await;
    }

    println!("a forged connection request is refused");
    {
        post(&alice, "/api/people/search", json!({ "handle": "mallory" })).await;
        let m = until("alice finds mallory", || {
            alice.view()["searches"].as_array().unwrap().iter().find(|s| s["handle"] == "mallory")
                .and_then(|s| s["results"].as_array().unwrap().iter().find(|r| r["reachable"] == true).cloned())
        }).await;
        let before = events(&mallory, "blocked").len();
        alice.send_raw(m["id"].as_str().unwrap(), json!({ "t": "request", "nonce": "n-forged", "palm": alice.store()["card"]["palm"] }));
        until("refused", || (events(&mallory, "blocked").len() > before).then_some(())).await;
        assert_eq!(mallory.view()["requests"].as_array().unwrap().len(), 0);
    }

    println!("a guessed invite code connects nobody");
    {
        let before = mallory.view()["contacts"].as_array().unwrap().len();
        post(&mallory, "/api/invites/redeem", json!({ "code": format!("vc1.{}", palmwire_engine::pq::b64([7u8; 32])) })).await;
        sleep(1500).await;
        assert_eq!(mallory.view()["contacts"].as_array().unwrap().len(), before);
        post(&mallory, "/api/invites/cancel-redeem", json!({})).await;
    }

    println!("a call goes live only after both palms, and media flows");
    {
        let bob_id = me_id(&bob);
        let (a_ws, b_ws) = (ws_of(&alice).await, ws_of(&bob).await);
        post(&alice, "/api/calls", json!({ "to": bob_id, "video": true })).await;
        assert_eq!(alice.view()["call"]["state"], "scanning");
        sleep(500).await;
        assert!(bob.view()["call"].is_null(), "before the palm scan, Bob has heard nothing");

        palm(&net, &alice, "call", false).await;
        let incoming = until("ringing", || { let c = bob.view()["call"].clone(); (c["state"] == "incoming").then_some(c) }).await;
        assert_eq!(incoming["peer"]["name"], "Alice");

        a_ws.send(b"too-early");
        sleep(300).await;
        assert_eq!(b_ws.media.lock().unwrap().len(), 0, "media sent while ringing is not forwarded");

        post(&bob, "/api/calls/answer", json!({ "id": incoming["id"] })).await;
        palm(&net, &bob, "answer", false).await;
        until("live", || (alice.view()["call"]["state"] == "live" && bob.view()["call"]["state"] == "live").then_some(())).await;

        a_ws.send(b"hello-bob");
        b_ws.send(b"hello-alice");
        until("media to bob", || b_ws.got("hello-bob").then_some(())).await;
        until("media to alice", || a_ws.got("hello-alice").then_some(())).await;

        // Presence check: Bob must scan again or the call ends.
        post(&alice, "/api/calls/presence", json!({ "id": incoming["id"] })).await;
        palm(&net, &bob, "presence", false).await;
        until("presence confirmed", || events(&alice, "ok").iter().any(|t| t.contains("re-confirmed")).then_some(())).await;
        until("Bob told his palm was accepted", || bob.view()["call"]["checkedMe"].is_number().then_some(())).await;
        assert!(alice.view()["call"]["checkedThem"].is_number(), "Alice records the re-check");
        assert!(bob.view()["call"]["askedMe"].is_null());
        assert_eq!(alice.view()["call"]["state"], "live");

        post(&alice, "/api/calls/hangup", json!({ "id": incoming["id"] })).await;
        until("hangup reaches bob", || (bob.view()["call"]["state"] != "live").then_some(())).await;
    }

    println!("a denied palm scan never rings the other side");
    {
        until("idle", || (alice.view()["call"].is_null() && bob.view()["call"].is_null()).then_some(())).await;
        post(&alice, "/api/calls", json!({ "to": me_id(&bob), "video": false })).await;
        palm(&net, &alice, "call", true).await;
        until("call ended", || (alice.view()["call"]["state"] == "ended").then_some(())).await;
        assert!(alice.view()["call"]["endReason"].as_str().unwrap().contains("denied"));
        sleep(500).await;
        assert!(bob.view()["call"].is_null());
    }

    println!("calls without a valid palm proof are blocked by the receiver");
    {
        until("idle", || (alice.view()["call"].is_null() && bob.view()["call"].is_null()).then_some(())).await;
        let (alice_id, bob_id) = (me_id(&alice), me_id(&bob));
        let offer = |id: &str| json!({ "callId": id, "from": alice_id, "to": bob_id, "video": true, "nonce": "n1", "createdAt": palmwire_engine::palm::now() });
        // The attacker holds Alice's real ML-DSA key (a stolen device, an AI agent on it) but not her palm.
        let a_sec = alice.store()["keys"]["sigSec"].as_str().unwrap().to_string();
        let m_sec = mallory.store()["keys"]["sigSec"].as_str().unwrap().to_string();
        let sign = |sec: &str, o: &serde_json::Value, p: &serde_json::Value| palmwire_engine::pq::sign(sec, "call", &json!({ "offer": o, "decision": p.get("decision").cloned().unwrap_or(serde_json::Value::Null) }));
        let before = events(&bob, "blocked").len();
        let none = serde_json::Value::Null;
        // 1. No palm proof at all.
        let o1 = offer("forged-call-0001");
        alice.send_raw(&bob_id, json!({ "t": "call", "offer": o1, "palm": none, "sig": sign(&a_sec, &o1, &none) }));
        // 2. Alice's real enrollment palm proof replayed as a call proof.
        let o2 = offer("forged-call-0002");
        let enroll = alice.store()["card"]["palm"].clone();
        alice.send_raw(&bob_id, json!({ "t": "call", "offer": o2, "palm": enroll, "sig": sign(&a_sec, &o2, &enroll) }));
        // 3. Signed with the wrong key.
        let o3 = offer("forged-call-0003");
        alice.send_raw(&bob_id, json!({ "t": "call", "offer": o3, "palm": none, "sig": sign(&m_sec, &o3, &none) }));
        let blocked = until("three blocked calls", || { let b = events(&bob, "blocked"); (b.len() >= before + 3).then(|| b[..3].to_vec()) }).await;
        let all = blocked.join("\n");
        assert!(blocked.iter().any(|t| t.contains("no valid palm proof (malformed token)")), "{all}");
        assert!(blocked.iter().any(|t| t.contains("no valid palm proof (Palm proof rejected: not an approval") || t.contains("no valid palm proof (Palm proof rejected: approves a different action")), "{all}");
        assert!(blocked.iter().any(|t| t.contains("not signed by their key")), "{all}");
        assert!(bob.view()["call"].is_null(), "nothing rang");
    }

    for n in [alice, bob, mallory] {
        n.close().await;
    }
    net.boot.stop();
    net.sim.close();
}
