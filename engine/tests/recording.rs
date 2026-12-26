//! Port of test/recording.test.js. A call is recorded only after both people agree, the
//! audio is written to each node's own disk, and whisper.cpp (built in) turns it into a
//! transcript on this machine. Nothing is sent to any server.
mod common;
use common::*;
use palmwire_engine::Node;
use serde_json::{json, Value};

async fn live_call(net: &Net, alice: &Node, bob: &Node) -> String {
    until("idle", || (alice.view()["call"].is_null() && bob.view()["call"].is_null()).then_some(())).await;
    post(alice, "/api/calls", json!({ "to": me_id(bob), "video": false })).await;
    palm(net, alice, "call", false).await;
    let incoming = until("ringing", || { let c = bob.view()["call"].clone(); (c["state"] == "incoming").then_some(c) }).await;
    post(bob, "/api/calls/answer", json!({ "id": incoming["id"] })).await;
    palm(net, bob, "answer", false).await;
    until("live", || (alice.view()["call"]["state"] == "live" && bob.view()["call"]["state"] == "live").then_some(())).await;
    incoming["id"].as_str().unwrap().to_string()
}

async fn pcm(node: &Node, id: &str, data: &[u8], origin: Option<&str>) -> u16 {
    http()
        .post(format!("{}/api/rec/pcm?id={id}", node.url))
        .header("origin", origin.unwrap_or(&node.url))
        .body(data.to_vec())
        .send().await.unwrap().status().as_u16()
}

fn rec_state(n: &Node) -> Value {
    n.view()["call"]["recording"].clone()
}

async fn recording_on(n: &Node) -> Value {
    until("recording", || { let r = rec_state(n); (r["state"] == "on").then_some(r) }).await
}

fn recordings(n: &Node) -> Vec<Value> {
    n.view()["recordings"].as_array().unwrap().clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recording() {
    let net = testnet().await;
    let alice = node(&net, "alice").await;
    let bob = node(&net, "bob").await;
    onboard(&net, &alice, "Alice").await;
    onboard(&net, &bob, "Bob").await;
    befriend(&net, &alice, &bob).await;
    let audio = std::fs::read(repo().join("test").join("fixtures").join("two-voices.wav")).unwrap()[44..].to_vec();
    let get = |url: String, h: Option<(&'static str, String)>| async move {
        let mut r = http().get(url);
        if let Some((k, v)) = h { r = r.header(k, v); }
        r.send().await.unwrap()
    };

    println!("nothing is recorded until the other person agrees");
    {
        let id = live_call(&net, &alice, &bob).await;
        post(&alice, "/api/calls/record", json!({ "id": id })).await;
        until("bob is asked", || (rec_state(&bob)["state"] == "asked").then_some(())).await;
        assert_eq!(rec_state(&alice)["state"], "asking");
        assert_eq!(recordings(&alice).len(), 0);
        assert_eq!(pcm(&alice, "anything", &[0u8; 6400], None).await, 409, "while asking, audio is refused");
        post(&bob, "/api/calls/record/answer", json!({ "id": id, "allow": false })).await;
        until("alice hears no", || rec_state(&alice).is_null().then_some(())).await;
        assert!(rec_state(&bob).is_null());
        assert_eq!(recordings(&alice).len() + recordings(&bob).len(), 0);
        assert!(events(&alice, "info").iter().any(|t| t.contains("said no to recording")));
        let e = api(&bob, "/api/calls/record/answer", Some(json!({ "id": id, "allow": true }))).await.unwrap_err();
        assert!(e.1.contains("No recording request"), "Bob cannot accept a request that was never made");
        post(&alice, "/api/calls/hangup", json!({ "id": id })).await;
    }

    println!("another page cannot push audio into a recording");
    assert_eq!(pcm(&alice, "x", &[0u8; 64], Some("https://evil.example")).await, 403);

    println!("with consent both sides record, and the transcript is made on this computer");
    {
        let id = live_call(&net, &alice, &bob).await;
        post(&bob, "/api/calls/record", json!({ "id": id, "transcribe": true })).await;
        until("alice is asked", || (rec_state(&alice)["state"] == "asked").then_some(())).await;
        assert_eq!(rec_state(&alice)["transcribe"], true);
        post(&alice, "/api/calls/record/answer", json!({ "id": id, "allow": true, "transcribe": true })).await;
        let a_rec = recording_on(&alice).await;
        let b_rec = recording_on(&bob).await;
        let (a_id, b_id) = (a_rec["id"].as_str().unwrap(), b_rec["id"].as_str().unwrap());
        // Odd-sized pieces on purpose: the node must keep frames whole.
        for chunk in audio.chunks(64000 + 2) {
            assert_eq!(pcm(&alice, a_id, chunk, None).await, 204);
        }
        assert_eq!(pcm(&bob, b_id, &audio[..32000 * 4], None).await, 204);
        assert_eq!(pcm(&alice, "not-this-recording", &[0u8; 64], None).await, 409, "the wrong recording id is refused");

        post(&bob, "/api/calls/record/stop", json!({ "id": id })).await;
        until("stop reaches alice", || rec_state(&alice).is_null().then_some(())).await;

        let saved = recordings(&alice)[0].clone();
        assert_eq!(saved["peer"], "Bob");
        let secs = saved["seconds"].as_i64().unwrap();
        assert!((secs - 14).abs() <= 1, "about 14 seconds, got {secs}");
        let sid = saved["id"].as_str().unwrap().to_string();
        let wav = std::fs::read(net.tmp.path().join("alice").join("recordings").join(&sid).join("audio.wav")).unwrap();
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(u16::from_le_bytes([wav[22], wav[23]]), 2);
        assert_eq!(u32::from_le_bytes(wav[24..28].try_into().unwrap()), 16000);
        assert_eq!(u32::from_le_bytes(wav[40..44].try_into().unwrap()) as usize, wav.len() - 44);
        assert_eq!((wav.len() - 44) % 4, 0);
        assert_eq!(recordings(&bob)[0]["peer"], "Alice", "bob keeps his own copy");

        assert_eq!(alice.view()["transcriber"], true, "the speech model is in vendor/whisper");
        let done = until_ms("transcript", 300_000, &mut || {
            let r = recordings(&alice)[0].clone();
            (r["status"] == "done" || r["status"] == "failed").then_some(r)
        }).await;
        assert_eq!(done["status"], "done", "{}", done["error"]);
        let t = post(&alice, "/api/recordings/transcript", json!({ "id": sid })).await;
        let said = |who: &str| t["lines"].as_array().unwrap().iter().filter(|l| l["who"] == who).map(|l| l["text"].as_str().unwrap().to_string()).collect::<Vec<_>>().join(" ").to_lowercase();
        println!("transcript: {t}");
        assert!(said("me").contains("wire transfer"), "me: {}", said("me"));
        assert!(said("them").contains("confirm"), "them: {}", said("them"));
        let txt = get(format!("{}/api/recordings/{sid}/transcript.txt", alice.url), None).await.text().await.unwrap();
        assert!(txt.contains("] Alice: Hello"), "{txt}");
        assert!(txt.contains("] Bob: Yes"), "{txt}");

        post(&alice, "/api/calls/hangup", json!({ "id": id })).await;
        let after = post(&alice, "/api/recordings/delete", json!({ "id": sid })).await;
        assert!(after["recordings"].as_array().unwrap().iter().all(|r| r["id"] != sid.as_str()));
        assert!(!net.tmp.path().join("alice").join("recordings").join(&sid).exists());
    }

    println!("hanging up while recording saves the file");
    {
        let id = live_call(&net, &alice, &bob).await;
        post(&alice, "/api/calls/record", json!({ "id": id })).await;
        until("bob is asked", || (rec_state(&bob)["state"] == "asked").then_some(())).await;
        post(&bob, "/api/calls/record/answer", json!({ "id": id, "allow": true })).await;
        let rec = recording_on(&alice).await;
        let rid = rec["id"].as_str().unwrap().to_string();
        pcm(&alice, &rid, &vec![0u8; 64000 * 2], None).await;
        post(&bob, "/api/calls/hangup", json!({ "id": id })).await;
        let saved = until("saved on hangup", || recordings(&alice).into_iter().find(|r| r["id"] == rid.as_str() && r["status"] != "recording")).await;
        assert_eq!(saved["seconds"], 2);
    }

    println!("another site cannot embed or fetch a recording");
    {
        let id = live_call(&net, &alice, &bob).await;
        post(&alice, "/api/calls/record", json!({ "id": id })).await;
        until("bob is asked", || (rec_state(&bob)["state"] == "asked").then_some(())).await;
        post(&bob, "/api/calls/record/answer", json!({ "id": id, "allow": true })).await;
        let rec = recording_on(&alice).await;
        let rid = rec["id"].as_str().unwrap().to_string();
        pcm(&alice, &rid, &vec![0u8; 64000 * 2], None).await;
        post(&alice, "/api/calls/hangup", json!({ "id": id })).await;
        let url = format!("{}/api/recordings/{rid}/audio.wav", alice.url);
        assert_eq!(get(url.clone(), Some(("sec-fetch-site", "cross-site".into()))).await.status(), 403);
        assert_eq!(get(url.clone(), Some(("origin", "https://evil.example".into()))).await.status(), 403);
        assert_eq!(get(url.clone(), Some(("sec-fetch-site", "same-origin".into()))).await.status(), 200);
        assert_eq!(get(format!("{}/api/recordings/..%2F..%2Fnode.json/audio.wav", alice.url), None).await.status(), 404);
    }

    println!("a transcript needs its own yes: recording only means no transcript on either side");
    {
        let id = live_call(&net, &alice, &bob).await;
        post(&alice, "/api/calls/record", json!({ "id": id, "transcribe": true })).await;
        until("bob is asked", || (rec_state(&bob)["state"] == "asked").then_some(())).await;
        post(&bob, "/api/calls/record/answer", json!({ "id": id, "allow": true, "transcribe": false })).await;
        let rec = recording_on(&alice).await;
        assert_eq!(rec["transcribe"], false);
        assert_eq!(rec_state(&bob)["transcribe"], false);
        let rid = rec["id"].as_str().unwrap().to_string();
        pcm(&alice, &rid, &audio, None).await;
        pcm(&bob, &rid, &audio, None).await;
        post(&alice, "/api/calls/hangup", json!({ "id": id })).await;
        for n in [&alice, &bob] {
            let saved = until("saved", || recordings(n).into_iter().find(|r| r["id"] == rid.as_str() && r["status"] != "recording")).await;
            assert_eq!(saved["status"], "saved");
            assert_eq!(saved["transcribe"], false);
            post(n, "/api/recordings/retry", json!({ "id": rid })).await;
            sleep(1500).await;
            assert_eq!(recordings(n).into_iter().find(|r| r["id"] == rid.as_str()).unwrap()["status"], "saved", "retry cannot start a transcript");
            assert_eq!(post(n, "/api/recordings/transcript", json!({ "id": rid })).await["lines"].as_array().unwrap().len(), 0);
            assert_eq!(get(format!("{}/api/recordings/{rid}/transcript.txt", n.url), None).await.status(), 404);
        }
        assert!(!net.tmp.path().join("alice").join("recordings").join(&rid).join("transcript.json").exists());
    }

    println!("a transcript that was never asked for cannot be agreed to");
    {
        let id = live_call(&net, &alice, &bob).await;
        post(&alice, "/api/calls/record", json!({ "id": id, "transcribe": false })).await;
        until("bob is asked", || (rec_state(&bob)["state"] == "asked").then_some(())).await;
        assert_eq!(rec_state(&bob)["transcribe"], false);
        post(&bob, "/api/calls/record/answer", json!({ "id": id, "allow": true, "transcribe": true })).await;
        let rec = recording_on(&alice).await;
        assert_eq!(rec["transcribe"], false);
        assert_eq!(rec_state(&bob)["transcribe"], false);
        post(&alice, "/api/calls/hangup", json!({ "id": id })).await;
    }

    alice.close().await;
    bob.close().await;
}
