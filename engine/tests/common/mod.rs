//! Shared helpers for the end-to-end tests: a simulated Veyns, a local boot node, real
//! nodes on real QUIC connections, and the same API calls the page makes.
#![allow(dead_code)]

use futures::{SinkExt, StreamExt};
use palmwire_engine::net::{start_boot, BootNode};
use palmwire_engine::palm::{Alg, JwksSource};
use palmwire_engine::sim::{start_sim_issuer, SimIssuer};
use palmwire_engine::{start_node, Node, Options};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct Net {
    pub sim: SimIssuer,
    pub boot: BootNode,
    pub tmp: tempfile::TempDir,
}

pub async fn testnet() -> Net {
    let tmp = tempfile::tempdir().unwrap();
    let sim = start_sim_issuer(0).await.unwrap();
    let boot = start_boot(&tmp.path().join("boot-key"), 0, "127.0.0.1").await.unwrap();
    Net { sim, boot, tmp }
}

pub fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

pub async fn node(net: &Net, name: &str) -> Node {
    node_with(net, name, false).await
}

/// `relay`: ask for palm scans through the relay API, as shipped nodes do.
pub async fn node_with(net: &Net, name: &str, relay: bool) -> Node {
    let n = name.to_string();
    start_node(Options {
        name: name.into(),
        port: 0,
        data_dir: net.tmp.path().join(name),
        public_dir: repo().join("public"),
        whisper_dirs: vec![repo().join("vendor").join("whisper")],
        issuer: net.sim.issuer.clone(),
        client_id: net.sim.client_id.clone(),
        token_alg: Alg::Es256,
        relay: relay.then(|| net.sim.issuer.clone()),
        backend_secret: (!relay).then(|| net.sim.secret.clone()),
        simulated: true,
        bootstrap: net.boot.addrs.clone(),
        p2p_port: 0,
        jwks: JwksSource::Http,
        log: Arc::new(move |m| if std::env::var_os("PALMWIRE_TEST_LOG").is_some() { println!("{m}") } else { let _ = &n; }),
    })
    .await
    .unwrap()
}

pub async fn until<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    until_ms(what, 30_000, &mut f).await
}

pub async fn until_ms<T>(what: &str, ms: u64, f: &mut impl FnMut() -> Option<T>) -> T {
    let end = std::time::Instant::now() + Duration::from_millis(ms);
    while std::time::Instant::now() < end {
        if let Some(v) = f() {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting for {what}");
}

/// One client for the whole test, with kept-alive connections like the page has.
pub fn http() -> reqwest::Client {
    static C: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
    C.get_or_init(|| reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap()).clone()
}

pub async fn sleep(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

pub async fn api(node: &Node, route: &str, body: Option<Value>) -> Result<Value, (u16, String)> {
    let c = http();
    let req = match body {
        Some(b) => c.post(format!("{}{route}", node.url)).json(&b),
        None => c.get(format!("{}{route}", node.url)),
    };
    let res = req.send().await.unwrap();
    let status = res.status().as_u16();
    let out: Value = res.json().await.unwrap_or(json!({}));
    if (200..300).contains(&status) { Ok(out) } else { Err((status, out["error"].as_str().unwrap_or("").to_string())) }
}

pub async fn post(node: &Node, route: &str, body: Value) -> Value {
    match api(node, route, Some(body)).await {
        Ok(v) => v,
        Err((s, e)) => panic!("{route} failed with {s}: {e}"),
    }
}

/// Presses "Scan palm" on the simulated scanner for this node's waiting request.
pub async fn palm(net: &Net, node: &Node, purpose: &str, deny: bool) {
    let id = until(&format!("{purpose} scan"), || {
        node.view()["scans"].as_array().unwrap().iter()
            .find(|s| s["purpose"] == purpose && s["status"] == "pending")
            .map(|s| s["requestId"].as_str().unwrap().to_string())
    }).await;
    let url = format!("{}/approve/{id}{}", net.sim.issuer, if deny { "?deny=1" } else { "" });
    http().post(url).send().await.unwrap();
}

pub fn secret() -> String {
    palmwire_engine::pq::random_id(32)
}

pub async fn signin_token(net: &Net, nonce: &str, who: Value) -> String {
    let mut body = json!({ "client": net.sim.client_id, "nonce": nonce });
    for (k, v) in who.as_object().unwrap() {
        body[k] = v.clone();
    }
    let out: Value = http().post(format!("{}/signin", net.sim.issuer)).body(body.to_string()).send().await.unwrap().json().await.unwrap();
    out["token"].as_str().unwrap().to_string()
}

pub async fn onboard(net: &Net, node: &Node, label: &str) {
    let nonce = post(node, "/api/onboard/start", json!({})).await["nonce"].as_str().unwrap().to_string();
    let token = signin_token(net, &nonce, json!({ "label": label })).await;
    post(node, "/api/onboard/signin", json!({ "token": token })).await;
    let avatar = format!("data:image/svg+xml;base64,{}", base64_std(&format!("<svg xmlns=\"http://www.w3.org/2000/svg\"><text>{label}</text></svg>")));
    post(node, "/api/onboard/create", json!({ "name": label, "handle": label.to_lowercase(), "avatar": avatar, "secretAvatar": secret() })).await;
    palm(net, node, "enroll", false).await;
    until(&format!("{label} identity"), || (node.view()["stage"] == "ready").then_some(())).await;
}

pub fn base64_std(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(s)
}

pub fn me_id(node: &Node) -> String {
    node.view()["me"]["id"].as_str().unwrap().to_string()
}

pub async fn befriend(net: &Net, a: &Node, b: &Node) {
    post(a, "/api/invites", json!({})).await;
    palm(net, a, "invite", false).await;
    let code = until("invite code", || a.view()["invites"].as_array().unwrap().iter().find(|i| i["status"] == "open").and_then(|i| i["code"].as_str().map(String::from))).await;
    post(b, "/api/invites/redeem", json!({ "code": code })).await;
    let (a_id, b_id) = (me_id(a), me_id(b));
    until("a sees b", || a.view()["contacts"].as_array().unwrap().iter().any(|c| c["id"] == b_id.as_str() && c["online"] == true).then_some(())).await;
    until("b sees a", || b.view()["contacts"].as_array().unwrap().iter().any(|c| c["id"] == a_id.as_str() && c["online"] == true).then_some(())).await;
}

pub fn events(node: &Node, kind: &str) -> Vec<String> {
    node.view()["events"].as_array().unwrap().iter().filter(|e| e["kind"] == kind).map(|e| e["text"].as_str().unwrap().to_string()).collect()
}

/// The page's WebSocket: binary frames are media.
pub struct Ws {
    pub media: Arc<Mutex<Vec<Vec<u8>>>>,
    tx: futures::channel::mpsc::UnboundedSender<Vec<u8>>,
}

impl Ws {
    pub fn send(&self, data: &[u8]) {
        self.tx.unbounded_send(data.to_vec()).unwrap();
    }
    pub fn got(&self, text: &str) -> bool {
        self.media.lock().unwrap().iter().any(|m| m == text.as_bytes())
    }
}

pub async fn ws_of(node: &Node) -> Ws {
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};
    let mut req = format!("{}/ws", node.url.replace("http", "ws")).into_client_request().unwrap();
    req.headers_mut().insert("origin", node.url.parse().unwrap());
    let (stream, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let (mut w, mut r) = stream.split();
    let media = Arc::new(Mutex::new(vec![]));
    let m = media.clone();
    tokio::spawn(async move {
        while let Some(Ok(msg)) = r.next().await {
            if let Message::Binary(b) = msg {
                m.lock().unwrap().push(b.to_vec());
            }
        }
    });
    let (tx, mut rx) = futures::channel::mpsc::unbounded::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(d) = rx.next().await {
            if w.send(Message::Binary(d.into())).await.is_err() {
                break;
            }
        }
    });
    Ws { media, tx }
}
