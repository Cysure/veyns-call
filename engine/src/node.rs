//! One person's Palmwire node. It holds their keys, talks to peers over libp2p through
//! post-quantum channels, and serves their UI on localhost.
//!
//! The node, not the UI, enforces every gate: no card without a palm, no contact without a
//! verified card, no call without the caller's fresh palm proof, no media until both palms
//! have been verified, and no media after a failed presence check.

use crate::actions::*;
use crate::channel::{Channel, Incoming};
use crate::identity::{card_view, check_profile, enroll_action, handle_ok, make_card, normalize_handle, verify_card};
use crate::net::{self, Command, Me, NewChannel, Topic};
use crate::palm::{human_of, now, Alg, HttpError, JwksSource, Requester, Verifier};
use crate::pq::{b64, fingerprint, hex, identity_id, new_identity_keys, random_id, sha256, sign, unb64, verify, Keys};
use crate::recorder::{self, Recorder, Recording, Whisper};
use hmac::{Hmac, Mac};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};
use tokio::task::AbortHandle;

const INVITE_SECONDS: i64 = 24 * 3600;
const RING_SECONDS: u64 = 75;

/* ------------------------------------------------------------------ store */

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Contact {
    pub card: Value,
    pub added_at: i64,
    pub via: String,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Invite {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    pub created_at: i64,
    pub expires_at: i64,
    pub palm: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_at: Option<i64>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Redeeming {
    pub invite_id: String,
    pub secret: String,
    pub since: i64,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Event {
    pub at: i64,
    pub kind: String,
    pub text: String,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Pending {
    pub card: Value,
    pub nonce: String,
    pub at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Accepted {
    pub message: Value,
    pub at: i64,
}

/// node.json, in the same shape the old engine wrote, so an existing identity carries over.
#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Store {
    pub human: Option<String>,
    pub keys: Option<Keys>,
    pub card: Option<Value>,
    #[serde(default)]
    pub contacts: IndexMap<String, Contact>,
    #[serde(default)]
    pub invites: IndexMap<String, Invite>,
    pub redeeming: Option<Redeeming>,
    #[serde(default)]
    pub events: Vec<Event>,
    #[serde(default)]
    pub history: Vec<Value>,
    #[serde(default)]
    pub recordings: Vec<Recording>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_avatar: Option<String>,
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub outgoing: IndexMap<String, Pending>,
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub requests: IndexMap<String, Pending>,
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub accepted: IndexMap<String, Accepted>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/* ---------------------------------------------------------------- runtime */

#[derive(Clone, Debug)]
enum Job {
    Enroll { keys: Keys, name: String, handle: String, avatar: String, secret: Vec<u8>, created_at: i64 },
    Invite { id: String },
    ConnectRequest { peer: String, nonce: String, name: String, handle: String },
    ConnectAccept { peer: String },
    Call { gen: u64 },
    Answer { gen: u64 },
    Presence { gen: u64, call_id: String, nonce: String },
}

struct Scan {
    id: String,
    purpose: &'static str,
    statement: String,
    status: String,
    request_id: Option<String>,
    approval_url: Option<String>,
    error: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    Pending,
    Stranger,
    Contact,
    Redeemer,
}

struct Search {
    until: i64,
    results: IndexMap<String, Value>,
}

struct Presence {
    nonce: String,
    deadline: i64,
    timer: AbortHandle,
}

struct AskedMe {
    nonce: String,
    status: &'static str,
}

struct Rec {
    state: &'static str, // asking | asked | on
    nonce: String,
    transcribe: bool,
    since: Option<i64>,
    id: Option<String>,
    timer: Option<AbortHandle>,
}

struct Call {
    gen: u64,
    id: String,
    peer_id: String,
    direction: &'static str,
    state: &'static str,
    offer: Value,
    created_at: i64,
    live_at: Option<i64>,
    end_reason: Option<String>,
    proofs: Map<String, Value>,
    scan_id: Option<String>,
    ring_timer: Option<AbortHandle>,
    presence: Option<Presence>,
    asked_me: Option<AskedMe>,
    checked_them: Option<i64>,
    checked_me: Option<i64>,
    recording: Option<Rec>,
    /// Media the answerer sent while we were still checking their palm proof. It goes to the
    /// page only once the call is live, and is dropped with the call otherwise.
    early: Vec<Vec<u8>>,
    media: MediaCount,
}

/// What a live call carried, for the log: if one side hears nothing, this says which way failed.
#[derive(Default)]
struct MediaCount {
    live: Option<std::time::Instant>,
    sent_chunks: u64,
    sent_bytes: u64,
    first_sent: Option<Duration>,
    recv_chunks: u64,
    recv_bytes: u64,
    first_recv: Option<Duration>,
    early: usize,
}

impl MediaCount {
    fn since_live(&self) -> Duration {
        self.live.map(|t| t.elapsed()).unwrap_or_default()
    }
    fn sent(&mut self, n: usize) {
        self.sent_chunks += 1;
        self.sent_bytes += n as u64;
        if self.first_sent.is_none() { self.first_sent = Some(self.since_live()); }
    }
    fn received(&mut self, n: usize) {
        self.recv_chunks += 1;
        self.recv_bytes += n as u64;
        if self.first_recv.is_none() { self.first_recv = Some(self.since_live()); }
    }
    fn summary(&self) -> String {
        let at = |d: Option<Duration>| d.map(|d| format!("first after {:.2} s", d.as_secs_f64())).unwrap_or("none".into());
        format!(
            "{:.0} s live; sent {} chunks ({} bytes, {}); received {} chunks ({} bytes, {}, {} held while checking the answer)",
            self.since_live().as_secs_f64(), self.sent_chunks, self.sent_bytes, at(self.first_sent),
            self.recv_chunks, self.recv_bytes, at(self.first_recv), self.early
        )
    }
}

/// Up to about 15 seconds of early media is kept (chunks come every 120 ms).
const EARLY_MEDIA_CHUNKS: usize = 128;

struct State {
    store: Store,
    scans: IndexMap<String, Scan>,
    roles: HashMap<u64, Role>,
    channels: HashMap<String, Channel>,
    strangers: HashMap<String, (Channel, AbortHandle)>,
    searches: IndexMap<String, Search>,
    joined: HashSet<Topic>,
    call: Option<Call>,
    call_gen: u64,
    seen: HashSet<String>,
    login_nonce: Option<(String, i64)>,
    recorder: Recorder,
}

#[derive(Clone, Debug)]
pub enum WsOut {
    Text(String),
    Binary(Vec<u8>),
}

pub struct Options {
    pub name: String,
    /// 0 picks a free port.
    pub port: u16,
    pub data_dir: PathBuf,
    pub public_dir: PathBuf,
    pub whisper_dirs: Vec<PathBuf>,
    pub issuer: String,
    pub client_id: String,
    pub token_alg: Alg,
    pub relay: Option<String>,
    pub backend_secret: Option<String>,
    pub simulated: bool,
    pub bootstrap: Vec<libp2p::Multiaddr>,
    pub p2p_port: u16,
    pub jwks: JwksSource,
    pub log: Arc<dyn Fn(String) + Send + Sync>,
}

pub(crate) struct Inner {
    pub(crate) name: String,
    pub(crate) port: Mutex<u16>,
    pub(crate) issuer: String,
    pub(crate) client_id: String,
    pub(crate) relay: Option<String>,
    pub(crate) simulated: bool,
    pub(crate) public_dir: PathBuf,
    whisper: Whisper,
    file: PathBuf,
    verifier: Verifier,
    requester: Requester,
    palm_ready: bool,
    st: Mutex<State>,
    me: Me,
    net: mpsc::UnboundedSender<Command>,
    pub(crate) ws: broadcast::Sender<WsOut>,
    push_now: tokio::sync::Notify,
    log: Arc<dyn Fn(String) + Send + Sync>,
    reach: net::ReachMap,
    symmetric_nat: Arc<std::sync::atomic::AtomicBool>,
}

type Res<T> = Result<T, HttpError>;
fn err(status: u16, m: impl Into<String>) -> HttpError {
    HttpError::new(status, m)
}

fn topic(kind: &str, value: &str) -> Topic {
    net::topic(kind, value)
}

fn invite_id_of(secret: &[u8]) -> String {
    hex(sha256([b"invite-id/".as_slice(), secret].concat()))
}

fn invite_mac(secret: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret).unwrap();
    mac.update(transcript_hash);
    mac.finalize().into_bytes().to_vec()
}

fn parse_invite(code: &str) -> Res<Vec<u8>> {
    let c = code.trim();
    let body = c.strip_prefix("vc1.").filter(|b| b.len() == 43 && b.bytes().all(|x| x.is_ascii_alphanumeric() || x == b'_' || x == b'-'));
    body.and_then(|b| unb64(b).ok()).filter(|s| s.len() == 32).ok_or_else(|| err(400, "That is not a Veyns Call invite code."))
}

fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

impl State {
    fn my_id(&self) -> String {
        self.store.keys.as_ref().map(|k| identity_id(&k.sig_pub)).unwrap_or_default()
    }
    fn contact_name(&self, id: &str) -> String {
        match self.store.contacts.get(id) {
            Some(c) => s(&c.card, "name"),
            None => format!("{}\u{2026}", &id[..id.len().min(8)]),
        }
    }
    fn live(&mut self) -> Option<&mut Call> {
        self.call.as_mut().filter(|c| c.state == "live")
    }
}

/* ------------------------------------------------------------------- node */

pub struct Node {
    pub(crate) inner: Arc<Inner>,
    pub url: String,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Node {
    pub fn view(&self) -> Value {
        self.inner.view()
    }
    /// The saved store, for tests.
    pub fn store(&self) -> Value {
        serde_json::to_value(&self.inner.st.lock().unwrap().store).unwrap()
    }
    /// Test hook: send a raw message to a contact or stranger, bypassing the node's own gates.
    pub fn send_raw(&self, peer: &str, msg: Value) {
        let st = self.inner.st.lock().unwrap();
        if let Some(ch) = st.channels.get(peer).or(st.strangers.get(peer).map(|(c, _)| c)) {
            ch.send(msg);
        }
    }
    pub async fn close(mut self) {
        let _ = self.inner.net.send(Command::Shutdown);
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub async fn start_node(o: Options) -> anyhow::Result<Node> {
    std::fs::create_dir_all(&o.data_dir)?;
    let file = o.data_dir.join("node.json");
    let mut store: Store = match std::fs::read(&file) {
        Ok(bytes) => serde_json::from_slice(&bytes)?,
        Err(_) => Store::default(),
    };
    let recorder = Recorder::new(&o.data_dir, &mut store.recordings)?;
    let me: Me = Arc::new(std::sync::RwLock::new(store.keys.clone().zip(store.card.clone())));
    let log = o.log.clone();
    let name = o.name.clone();
    let reach: net::ReachMap = Default::default();
    let symmetric_nat: Arc<std::sync::atomic::AtomicBool> = Default::default();
    let (net_tx, net_rx, _peer) = net::start(
        net::NetConfig {
            port: o.p2p_port,
            bootstrap: o.bootstrap.clone(),
            key_file: o.data_dir.join("p2p-key"),
            log: Arc::new(move |m| log(format!("[{name}] {m}"))),
            reach: reach.clone(),
            symmetric_nat: symmetric_nat.clone(),
        },
        me.clone(),
    )
    .await?;
    // With a relay, the Veyns backend secret stays on the relay; the node only verifies.
    let (requester, palm_ready) = match (&o.relay, &o.backend_secret) {
        (Some(r), _) => (Requester::relay(r), true),
        (None, Some(secret)) => (Requester::direct(&o.issuer, &o.client_id, secret), !o.client_id.is_empty()),
        (None, None) => (Requester::direct(&o.issuer, &o.client_id, ""), false),
    };
    let (ws, _) = broadcast::channel(4096);
    let inner = Arc::new(Inner {
        name: o.name.clone(),
        port: Mutex::new(o.port),
        issuer: o.issuer.clone(),
        client_id: o.client_id.clone(),
        relay: o.relay.as_ref().map(|r| r.trim_end_matches('/').to_string()),
        simulated: o.simulated,
        public_dir: o.public_dir.clone(),
        whisper: recorder::find_whisper(&o.whisper_dirs),
        file,
        verifier: Verifier::new(&o.issuer, &o.client_id, o.token_alg, o.jwks.clone()),
        requester,
        palm_ready,
        st: Mutex::new(State {
            store, scans: IndexMap::new(), roles: HashMap::new(), channels: HashMap::new(), strangers: HashMap::new(),
            searches: IndexMap::new(), joined: HashSet::new(), call: None, call_gen: 0, seen: HashSet::new(),
            login_nonce: None, recorder,
        }),
        me,
        net: net_tx,
        ws,
        push_now: tokio::sync::Notify::new(),
        log: o.log.clone(),
        reach,
        symmetric_nat,
    });
    {
        let mut st = inner.st.lock().unwrap();
        inner.save(&st);
        inner.go_online(&mut st);
    }
    let i = inner.clone();
    tokio::spawn(async move { i.push_loop().await });
    let i = inner.clone();
    tokio::spawn(async move { i.watch_loop().await });
    let i = inner.clone();
    tokio::spawn(async move { i.channels_loop(net_rx).await });
    inner.clone().recorder_next();

    let (url, shutdown) = crate::http::serve(inner.clone(), o.port).await?;
    (inner.log)(format!("[{}] {url}", inner.name));
    Ok(Node { inner, url, shutdown: Some(shutdown) })
}

impl Inner {
    fn save(&self, st: &State) {
        let tmp = self.file.with_extension("json.tmp");
        if let Ok(text) = serde_json::to_string_pretty(&st.store) {
            if std::fs::write(&tmp, text).is_ok() {
                let _ = std::fs::rename(&tmp, &self.file);
            }
        }
    }

    fn push(&self) {
        self.push_now.notify_one();
    }

    /// Every few seconds: refresh the page when how far we got with someone changed, and log
    /// what a live call carried so far.
    async fn watch_loop(self: Arc<Self>) {
        let mut last: Vec<(net::Topic, net::Reach)> = Vec::new();
        // Only the shown state matters for a refresh.
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        let mut n: u64 = 0;
        loop {
            tick.tick().await;
            n += 1;
            let mut now: Vec<(net::Topic, net::Reach)> = self.reach.read().unwrap().iter().map(|(t, r)| (*t, r.best())).collect();
            now.sort_by(|a, b| a.0.cmp(&b.0));
            if now != last {
                last = now;
                self.push();
            }
            if n % 5 == 0 {
                let mut st = self.st.lock().unwrap();
                if let Some(c) = st.live() {
                    (self.log)(format!("[{}] call media so far: {}", self.name, c.media.summary()));
                }
            }
        }
    }

    async fn push_loop(self: Arc<Self>) {
        loop {
            self.push_now.notified().await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            let text = json!({ "type": "state", "state": self.view() }).to_string();
            let _ = self.ws.send(WsOut::Text(text));
        }
    }

    fn event(&self, st: &mut State, kind: &str, text: String) {
        (self.log)(format!("[{}] {kind}: {text}", self.name));
        st.store.events.insert(0, Event { at: now(), kind: kind.into(), text });
        st.store.events.truncate(100);
        self.save(st);
        self.push();
    }

    fn join(&self, st: &mut State, t: Topic, server: bool) {
        if st.joined.insert(t) {
            let _ = self.net.send(Command::Join { topic: t, server, client: !server });
        }
    }

    fn leave(&self, st: &mut State, t: Topic) {
        if st.joined.remove(&t) {
            let _ = self.net.send(Command::Leave { topic: t });
        }
    }

    fn after(self: &Arc<Self>, ms: u64, f: impl FnOnce(&Arc<Inner>, &mut State) + Send + 'static) -> AbortHandle {
        let me = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            let mut st = me.st.lock().unwrap();
            f(&me, &mut st);
        })
        .abort_handle()
    }

    fn go_online(&self, st: &mut State) {
        let Some(card) = st.store.card.clone() else { return };
        let my = st.my_id();
        self.join(st, topic("inbox", &my), true);
        // Findable by username: anyone searching @handle meets this node, then sees the palm-bound card.
        self.join(st, topic("user", &s(&card, "handle")), true);
        let ids: Vec<String> = st.store.accepted.keys().chain(st.store.contacts.keys()).cloned().collect();
        for id in ids {
            self.join(st, topic("inbox", &id), false);
        }
        let open: Vec<String> = st.store.invites.values().filter(|i| i.used_by.is_none() && i.expires_at > now() && i.secret.is_some()).map(|i| i.id.clone()).collect();
        for id in open {
            self.join(st, topic("invite", &id), true);
        }
        if let Some(r) = st.store.redeeming.clone() {
            self.join(st, topic("invite", &r.invite_id), false);
        }
    }

    /* ------------------------------------------------------------- palm */

    /// Puts an action in front of this person's palm and runs `job` with the verified proof.
    /// The node checks its own proof exactly as a peer will, so a bad one never leaves.
    fn scan(self: &Arc<Self>, st: &mut State, purpose: &'static str, action: Action, job: Job, max_age: i64) -> String {
        let id = random_id(9);
        st.scans.insert(id.clone(), Scan { id: id.clone(), purpose, statement: action.statement.clone(), status: "requesting".into(), request_id: None, approval_url: None, error: None });
        self.push();
        let human = st.store.human.clone().unwrap_or_default();
        let me = self.clone();
        let sid = id.clone();
        tokio::spawn(async move {
            let not_before = now();
            let fail = |me: &Arc<Inner>, message: String| {
                let mut st = me.st.lock().unwrap();
                let Some(s) = st.scans.get_mut(&sid) else { return };
                if s.status == "cancelled" {
                    return;
                }
                s.status = "failed".into();
                s.error = Some(message.clone());
                me.push();
                me.scan_failed(&mut st, job.clone(), message);
            };
            let created = match me.requester.request(&human, &action, &sid, 300).await {
                Ok(c) => c,
                Err(e) => return fail(&me, e.message),
            };
            let cancelled = {
                let mut st = me.st.lock().unwrap();
                match st.scans.get_mut(&sid) {
                    None => true,
                    Some(s) if s.status == "cancelled" => true,
                    Some(s) => {
                        s.request_id = Some(created.request_id.clone());
                        s.approval_url = created.approval_url.clone();
                        s.status = "pending".into();
                        me.push();
                        false
                    }
                }
            };
            if cancelled {
                me.requester.cancel(&created.request_id).await;
                return;
            }
            let deadline = std::time::Instant::now() + Duration::from_secs(320);
            while std::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(1200)).await;
                if me.st.lock().unwrap().scans.get(&sid).is_none_or(|s| s.status != "pending") {
                    return;
                }
                let Ok(remote) = me.requester.poll(&created.request_id).await else { continue };
                if remote.status == "pending" || remote.status == "verifying" {
                    continue;
                }
                if remote.status != "approved" {
                    return fail(&me, format!("The palm scan was {}.", remote.status));
                }
                let proof = json!({ "decision": remote.decision });
                if let Err(e) = me.verifier.verify_palm(&proof, &action, Some(&human), Some(max_age), Some(not_before)).await {
                    return fail(&me, e.message);
                }
                {
                    let mut st = me.st.lock().unwrap();
                    if let Some(s) = st.scans.get_mut(&sid) {
                        s.status = "approved".into();
                    }
                    me.push();
                }
                let id2 = sid.clone();
                me.after(10_000, move |_, st| { st.scans.shift_remove(&id2); });
                return me.scan_approved(job, proof).await;
            }
            if me.st.lock().unwrap().scans.get(&sid).is_some_and(|s| s.status == "pending") {
                fail(&me, "The palm scan timed out.".into());
            }
        });
        id
    }

    fn cancel_scan(self: &Arc<Self>, st: &mut State, id: &str) {
        let Some(s) = st.scans.get_mut(id) else { return };
        if s.status != "pending" && s.status != "requesting" {
            return;
        }
        s.status = "cancelled".into();
        if let Some(rid) = s.request_id.clone() {
            let me = self.clone();
            tokio::spawn(async move { me.requester.cancel(&rid).await });
        }
        self.push();
    }

    async fn scan_approved(self: &Arc<Self>, job: Job, palm: Value) {
        match job {
            Job::Enroll { keys, name, handle, avatar, secret, created_at } => {
                let (human, has_card) = {
                    let st = self.st.lock().unwrap();
                    (st.store.human.clone().unwrap_or_default(), st.store.card.is_some())
                };
                if has_card {
                    return;
                }
                let card = make_card(&keys, &name, &handle, &avatar, &human, &self.issuer, created_at, &palm);
                let checked = verify_card(&card, &self.verifier).await;
                let mut st = self.st.lock().unwrap();
                if let Err(e) = checked {
                    return self.event(&mut st, "blocked", format!("Could not create your identity: {}", e.message));
                }
                st.store.keys = Some(keys.clone());
                st.store.secret_avatar = Some(b64(&secret));
                st.store.card = Some(card.clone());
                *self.me.write().unwrap() = Some((keys.clone(), card));
                self.save(&st);
                self.go_online(&mut st);
                self.event(&mut st, "ok", format!("Identity {} created and bound to your palm.", fingerprint(&keys.sig_pub)));
            }
            Job::Invite { id } => {
                let mut st = self.st.lock().unwrap();
                let Some(inv) = st.store.invites.get_mut(&id) else { return };
                inv.palm = Some(palm);
                self.save(&st);
                self.join(&mut st, topic("invite", &id), true);
                self.event(&mut st, "ok", "Invite created and signed by your palm. Share the code; it works once, for 24 hours, while you are online.".into());
            }
            Job::ConnectRequest { peer, nonce, name, handle } => {
                let mut st = self.st.lock().unwrap();
                if let Some(o) = st.store.outgoing.get_mut(&peer) {
                    o.status = Some("sent".into());
                }
                self.save(&st);
                let Some((live, _)) = st.strangers.get(&peer) else {
                    return self.event(&mut st, "info", format!("{name} went offline before your request reached them."));
                };
                live.send(json!({ "t": "request", "nonce": nonce, "palm": palm }));
                self.event(&mut st, "info", format!("Asked {name} (@{handle}) to connect. Your palm signed the request."));
            }
            Job::ConnectAccept { peer } => {
                let mut st = self.st.lock().unwrap();
                let Some(req) = st.store.requests.shift_remove(&peer) else { return };
                let message = json!({ "t": "accept", "nonce": req.nonce, "palm": palm });
                st.store.contacts.insert(peer.clone(), Contact { card: req.card.clone(), added_at: now(), via: "username".into() });
                // Keep the signed acceptance until they have it, in case they are offline right now.
                st.store.accepted.insert(peer.clone(), Accepted { message: message.clone(), at: now() });
                self.save(&st);
                self.join(&mut st, topic("inbox", &peer), false);
                if let Some((ch, timer)) = st.strangers.remove(&peer) {
                    timer.abort();
                    ch.send(message);
                    self.attach(&mut st, &ch);
                }
                self.event(&mut st, "ok", format!("You and {} are connected. Both palms signed.", s(&req.card, "name")));
            }
            Job::Call { gen } => {
                let mut st = self.st.lock().unwrap();
                let Some(c) = st.call.as_ref().filter(|c| c.gen == gen && c.state == "scanning") else { return };
                let (peer, offer) = (c.peer_id.clone(), c.offer.clone());
                let Some(ch) = st.channels.get(&peer).cloned() else {
                    let reason = format!("{} went offline", st.contact_name(&peer));
                    return self.end_call(&mut st, &reason, false);
                };
                let sig = sign(&st.store.keys.as_ref().unwrap().sig_sec, "call", &json!({ "offer": offer, "decision": palm["decision"] }));
                ch.send(json!({ "t": "call", "offer": offer, "palm": palm, "sig": sig }));
                let timer = self.after(RING_SECONDS * 1000, move |me, st| {
                    if st.call.as_ref().is_some_and(|c| c.gen == gen) {
                        me.end_call(st, "no answer", true);
                    }
                });
                let c = st.call.as_mut().unwrap();
                c.proofs.insert("caller".into(), json!(true));
                c.state = "ringing";
                c.ring_timer = Some(timer);
                self.push();
            }
            Job::Answer { gen } => {
                let mut st = self.st.lock().unwrap();
                let Some(c) = st.call.as_mut().filter(|c| c.gen == gen && c.state == "scanning") else { return };
                if let Some(t) = c.ring_timer.take() {
                    t.abort();
                }
                c.proofs.insert("callee".into(), json!(true));
                let (peer, id) = (c.peer_id.clone(), c.id.clone());
                if let Some(ch) = st.channels.get(&peer) {
                    ch.send(json!({ "t": "answer", "callId": id, "palm": palm }));
                }
                self.go_live(&mut st);
            }
            Job::Presence { gen, call_id, nonce } => {
                let mut st = self.st.lock().unwrap();
                let Some(c) = st.call.as_ref().filter(|c| c.gen == gen && c.state == "live") else { return };
                let peer = c.peer_id.clone();
                if let Some(ch) = st.channels.get(&peer) {
                    ch.send(json!({ "t": "presence", "callId": call_id, "nonce": nonce, "palm": palm }));
                }
                // Sent; it counts once their side has checked the proof and says so.
                if let Some(a) = st.call.as_mut().unwrap().asked_me.as_mut().filter(|a| a.nonce == nonce) {
                    a.status = "sent";
                }
                self.push();
            }
        }
    }

    fn scan_failed(self: &Arc<Self>, st: &mut State, job: Job, reason: String) {
        match job {
            Job::Invite { id } => {
                st.store.invites.shift_remove(&id);
                self.save(st);
                self.push();
            }
            Job::ConnectRequest { peer, .. } => {
                st.store.outgoing.shift_remove(&peer);
                self.save(st);
                self.push();
            }
            Job::Call { gen } => {
                if st.call.as_ref().is_some_and(|c| c.gen == gen) {
                    self.end_call(st, &format!("your palm scan did not complete ({reason})"), false);
                }
            }
            Job::Answer { gen } => {
                if let Some(c) = st.call.as_mut().filter(|c| c.gen == gen && c.state == "scanning") {
                    c.state = "incoming";
                    self.push();
                    self.event(st, "info", format!("Answer scan did not complete: {reason}"));
                }
            }
            Job::Presence { gen, nonce, .. } => {
                if let Some(c) = st.call.as_mut().filter(|c| c.gen == gen) {
                    if c.asked_me.as_ref().is_some_and(|a| a.nonce == nonce) {
                        c.asked_me = None;
                        self.push();
                    }
                }
            }
            Job::Enroll { .. } | Job::ConnectAccept { .. } => {}
        }
    }

    /* --------------------------------------------------------- channels */

    async fn channels_loop(self: Arc<Self>, mut rx: mpsc::UnboundedReceiver<NewChannel>) {
        while let Some(nc) = rx.recv().await {
            let me = self.clone();
            tokio::spawn(async move { me.run_channel(nc).await });
        }
    }

    async fn run_channel(self: Arc<Self>, nc: NewChannel) {
        let NewChannel { channel: ch, mut events, topics } = nc;
        if self.st.lock().unwrap().store.card.is_none() {
            return ch.close("no identity");
        }
        self.st.lock().unwrap().roles.insert(ch.serial, Role::Pending);
        // Messages that arrive while the peer's card is being verified wait for its role.
        if let Err(e) = self.on_ready(&ch, &topics).await {
            ch.close(&e);
        }
        while let Some(ev) = events.recv().await {
            match ev {
                Incoming::Message(m) => self.on_message(&ch, m).await,
                Incoming::Media(chunk) => self.on_media(&ch, chunk),
                Incoming::Closed(reason) => {
                    self.on_closed(&ch, &reason);
                    break;
                }
            }
        }
        self.st.lock().unwrap().roles.remove(&ch.serial);
    }

    fn role(&self, ch: &Channel) -> Role {
        *self.st.lock().unwrap().roles.get(&ch.serial).unwrap_or(&Role::Pending)
    }

    fn set_role(&self, st: &mut State, ch: &Channel, role: Role) {
        st.roles.insert(ch.serial, role);
    }

    async fn on_ready(self: &Arc<Self>, ch: &Channel, topics: &[Topic]) -> Result<(), String> {
        {
            let mut st = self.st.lock().unwrap();
            if let Some(r) = st.store.redeeming.clone() {
                if topics.contains(&topic("invite", &r.invite_id)) {
                    self.set_role(&mut st, ch, Role::Redeemer);
                    let secret = unb64(&r.secret).unwrap_or_default();
                    ch.send(json!({ "t": "redeem", "mac": b64(invite_mac(&secret, &ch.transcript_hash)) }));
                    return Ok(());
                }
            }
            if st.store.contacts.contains_key(&ch.peer_id) {
                self.attach(&mut st, ch);
                // An acceptance they may not have received yet (they were offline when I accepted).
                if let Some(a) = st.store.accepted.get(&ch.peer_id) {
                    ch.send(a.message.clone());
                }
                return Ok(());
            }
        }
        // Everyone else must at least hold a valid palm-bound card, or the connection ends here.
        verify_card(&ch.peer_card, &self.verifier).await.map_err(|e| format!("unverified card: {}", e.message))?;
        let mut st = self.st.lock().unwrap();
        self.set_role(&mut st, ch, Role::Stranger);
        let c2 = ch.clone();
        let timer = self.after(180_000, move |_, _| c2.close("idle stranger"));
        if let Some((old, t)) = st.strangers.insert(ch.peer_id.clone(), (ch.clone(), timer)) {
            t.abort();
            if old != *ch {
                old.close("replaced");
            }
        }
        // Found while searching for a username.
        let handle = s(&ch.peer_card, "handle");
        let n = now();
        if let Some(search) = st.searches.get_mut(&handle) {
            if topics.contains(&topic("user", &handle)) && search.until > n {
                search.results.insert(ch.peer_id.clone(), ch.peer_card.clone());
                self.push();
            }
        }
        Ok(())
    }

    fn attach(&self, st: &mut State, ch: &Channel) {
        self.set_role(st, ch, Role::Contact);
        if let Some(old) = st.channels.insert(ch.peer_id.clone(), ch.clone()) {
            if old != *ch {
                old.close("replaced");
            }
        }
        self.push();
    }

    fn on_closed(self: &Arc<Self>, ch: &Channel, _reason: &str) {
        let mut st = self.st.lock().unwrap();
        if st.strangers.get(&ch.peer_id).is_some_and(|(c, _)| c == ch) {
            if let Some((_, t)) = st.strangers.remove(&ch.peer_id) {
                t.abort();
            }
            self.push();
        }
        if st.channels.get(&ch.peer_id) != Some(ch) {
            return;
        }
        st.channels.remove(&ch.peer_id);
        if st.call.as_ref().is_some_and(|c| c.peer_id == ch.peer_id && c.state != "ended") {
            self.end_call(&mut st, "the connection dropped", false);
        }
        self.push();
    }

    /// One palm, one identity: a person cannot add a second key bound to a palm already in
    /// the contact list, or to my own palm. Stops one human (or one stolen palm session)
    /// from fanning out into many "different" people.
    fn one_palm_one_identity(st: &State, card: &Value) -> Result<(), String> {
        let human = s(card, "human");
        if Some(&human) == st.store.human.as_ref() {
            return Err("that identity is bound to your own palm".into());
        }
        let id = identity_id(&s(card, "sigPub"));
        if let Some((_, c)) = st.store.contacts.iter().find(|(cid, c)| s(&c.card, "human") == human && **cid != id) {
            return Err(format!("that palm already belongs to your contact {}", s(&c.card, "name")));
        }
        Ok(())
    }

    async fn on_message(self: &Arc<Self>, ch: &Channel, msg: Value) {
        let t = s(&msg, "t");
        match self.role(ch) {
            Role::Stranger => match t.as_str() {
                "redeem" => self.accept_redeem(ch, &msg).await,
                "request" => self.on_request(ch, &msg).await,
                "accept" => self.on_accept(ch, &msg).await,
                _ => {}
            },
            Role::Redeemer => {
                if t == "welcome" { self.accept_welcome(ch, &msg).await } else { ch.close("expected welcome") }
            }
            Role::Contact => match t.as_str() {
                "accepted" => {
                    // They have my signed acceptance; stop holding it.
                    let mut st = self.st.lock().unwrap();
                    if st.store.accepted.shift_remove(&ch.peer_id).is_some() {
                        self.save(&st);
                    }
                }
                "accept" => {}
                _ => self.call_message(ch, &t, &msg).await,
            },
            Role::Pending => {}
        }
    }

    /* ---------------------------------------------------------- invites */

    async fn accept_redeem(self: &Arc<Self>, ch: &Channel, msg: &Value) {
        let mac = unb64(&s(msg, "mac")).unwrap_or_default();
        let found = {
            let st = self.st.lock().unwrap();
            if let Some((_, t)) = st.strangers.get(&ch.peer_id) {
                t.abort();
            }
            st.store.invites.values().find(|i| {
                let Some(secret) = i.secret.as_ref().filter(|_| i.used_by.is_none() && i.expires_at > now()) else { return false };
                let want = invite_mac(&unb64(secret).unwrap_or_default(), &ch.transcript_hash);
                use subtle::ConstantTimeEq;
                want.len() == mac.len() && bool::from(want.ct_eq(&mac))
            }).map(|i| i.id.clone())
        };
        let Some(inv_id) = found else {
            let mut st = self.st.lock().unwrap();
            self.event(&mut st, "blocked", "Refused a connection that did not hold a valid invite.".into());
            return ch.close("bad invite");
        };
        let checked = verify_card(&ch.peer_card, &self.verifier).await.map_err(|e| e.message);
        let mut st = self.st.lock().unwrap();
        if let Err(e) = checked.and_then(|_| Self::one_palm_one_identity(&st, &ch.peer_card)) {
            self.event(&mut st, "blocked", format!("Refused an invite redemption: {e}"));
            return ch.close("bad card");
        }
        let my = st.my_id();
        let inv = st.store.invites.get_mut(&inv_id).unwrap();
        inv.used_by = Some(ch.peer_id.clone());
        inv.used_at = Some(now());
        inv.secret = None; // single use: the secret is gone once someone has used it
        let welcome = json!({ "t": "welcome", "invite": { "inviteId": inv.id, "inviter": my, "expiresAt": inv.expires_at, "palm": inv.palm } });
        st.store.contacts.insert(ch.peer_id.clone(), Contact { card: ch.peer_card.clone(), added_at: now(), via: "my invite".into() });
        st.strangers.remove(&ch.peer_id);
        self.save(&st);
        self.leave(&mut st, topic("invite", &inv_id));
        ch.send(welcome);
        self.attach(&mut st, ch);
        self.join(&mut st, topic("inbox", &ch.peer_id), false);
        self.event(&mut st, "ok", format!("{} joined with your invite. Their palm-bound identity verified.", s(&ch.peer_card, "name")));
    }

    async fn accept_welcome(self: &Arc<Self>, ch: &Channel, msg: &Value) {
        let r = self.st.lock().unwrap().store.redeeming.clone();
        let result: Result<String, String> = async {
            let r = r.ok_or("no invite is being redeemed")?;
            let card = verify_card(&ch.peer_card, &self.verifier).await.map_err(|e| e.message)?;
            Self::one_palm_one_identity(&self.st.lock().unwrap(), &ch.peer_card)?;
            let inv = &msg["invite"];
            if s(inv, "inviteId") != r.invite_id || s(inv, "inviter") != ch.peer_id {
                return Err("the invite does not match".into());
            }
            // The inviter's own palm proof: a human, the one on this card, issued this invite.
            let action = invite_action(&s(inv, "inviteId"), &s(inv, "inviter"), inv["expiresAt"].as_i64().unwrap_or(0));
            let human = s(&ch.peer_card, "human");
            self.verifier.verify_palm(&inv["palm"], &action, Some(&human), None, None).await.map_err(|e| e.message)?;
            Ok(card.fingerprint)
        }
        .await;
        let mut st = self.st.lock().unwrap();
        match result {
            Ok(fp) => {
                let invite_id = st.store.redeeming.take().map(|r| r.invite_id).unwrap_or_default();
                st.store.contacts.insert(ch.peer_id.clone(), Contact { card: ch.peer_card.clone(), added_at: now(), via: "their invite".into() });
                self.save(&st);
                self.leave(&mut st, topic("invite", &invite_id));
                self.attach(&mut st, ch);
                self.join(&mut st, topic("inbox", &ch.peer_id), false);
                self.event(&mut st, "ok", format!("You joined {} ({fp}). Their palm-signed invite verified.", s(&ch.peer_card, "name")));
            }
            Err(e) => {
                self.event(&mut st, "blocked", format!("Refused the inviter: {e}"));
                ch.close("bad welcome");
            }
        }
    }

    /* ---------------------------------------------------------- people */

    fn search(self: &Arc<Self>, raw: &str) -> Res<()> {
        let handle = normalize_handle(raw);
        if !handle_ok(&handle) {
            return Err(err(400, "Usernames are 3 to 20 letters, digits or _."));
        }
        let mut st = self.st.lock().unwrap();
        let Some(card) = st.store.card.clone() else { return Err(err(400, "Create your identity first.")) };
        if handle == s(&card, "handle") {
            return Err(err(400, "That is you."));
        }
        let mut results = st.searches.get(&handle).map(|s| s.results.clone()).unwrap_or_default();
        // Anyone already connected under that name counts too.
        for (id, (ch, _)) in &st.strangers {
            if s(&ch.peer_card, "handle") == handle {
                results.insert(id.clone(), ch.peer_card.clone());
            }
        }
        for (id, c) in &st.store.contacts {
            if s(&c.card, "handle") == handle {
                results.insert(id.clone(), c.card.clone());
            }
        }
        let until = now() + 45;
        st.searches.insert(handle.clone(), Search { until, results });
        let t = topic("user", &handle);
        self.leave(&mut st, t);
        self.join(&mut st, t, false);
        self.after(45_000, move |me, st| {
            if st.searches.get(&handle).is_some_and(|s| s.until == until) {
                me.leave(st, t);
            }
            me.push();
        });
        self.push();
        Ok(())
    }

    /// I ask someone I found to connect. My palm signs the request.
    fn request_connect(self: &Arc<Self>, peer: &str) -> Res<()> {
        let mut st = self.st.lock().unwrap();
        if st.store.contacts.contains_key(peer) {
            return Err(err(409, "Already a contact."));
        }
        let Some((ch, _)) = st.strangers.get(peer) else { return Err(err(409, "They are no longer reachable. Search again.")) };
        let card = ch.peer_card.clone();
        Self::one_palm_one_identity(&st, &card).map_err(|e| err(400, e))?;
        let nonce = random_id(12);
        st.store.outgoing.insert(peer.into(), Pending { card: card.clone(), nonce: nonce.clone(), at: now(), status: Some("scanning".into()) });
        self.save(&st);
        let my = st.my_id();
        let job = Job::ConnectRequest { peer: peer.into(), nonce: nonce.clone(), name: s(&card, "name"), handle: s(&card, "handle") };
        self.scan(&mut st, "connect", connect_action("request", &my, peer, &nonce), job, CALL_SCAN_SECONDS);
        self.push();
        Ok(())
    }

    async fn on_request(self: &Arc<Self>, ch: &Channel, msg: &Value) {
        let handle = s(&ch.peer_card, "handle");
        let result: Result<String, String> = async {
            let my = {
                let st = self.st.lock().unwrap();
                Self::one_palm_one_identity(&st, &ch.peer_card)?;
                st.my_id()
            };
            let nonce = msg["nonce"].as_str().ok_or("malformed request")?.to_string();
            let human = s(&ch.peer_card, "human");
            self.verifier
                .verify_palm(&msg["palm"], &connect_action("request", &ch.peer_id, &my, &nonce), Some(&human), Some(CALL_SCAN_SECONDS), None)
                .await
                .map_err(|e| e.message)?;
            Ok(nonce)
        }
        .await;
        let mut st = self.st.lock().unwrap();
        match result {
            Err(e) => self.event(&mut st, "blocked", format!("Refused a connection request from @{handle}: {e}")),
            Ok(nonce) => {
                st.store.requests.insert(ch.peer_id.clone(), Pending { card: ch.peer_card.clone(), nonce, at: now(), status: None });
                self.save(&st);
                self.event(&mut st, "info", format!("{} (@{handle}) wants to connect. Their palm signed the request.", s(&ch.peer_card, "name")));
            }
        }
    }

    /// I accept a request. My palm signs the acceptance; then we are contacts.
    fn accept_connect(self: &Arc<Self>, peer: &str) -> Res<()> {
        let mut st = self.st.lock().unwrap();
        let Some(req) = st.store.requests.get(peer).cloned() else { return Err(err(404, "No such request.")) };
        Self::one_palm_one_identity(&st, &req.card).map_err(|e| err(400, e))?;
        let my = st.my_id();
        self.scan(&mut st, "connect", connect_action("accept", peer, &my, &req.nonce), Job::ConnectAccept { peer: peer.into() }, CALL_SCAN_SECONDS);
        self.push();
        Ok(())
    }

    async fn on_accept(self: &Arc<Self>, ch: &Channel, msg: &Value) {
        let nonce = s(msg, "nonce");
        let my = {
            let st = self.st.lock().unwrap();
            if st.store.outgoing.get(&ch.peer_id).is_none_or(|o| o.nonce != nonce) {
                return;
            }
            st.my_id()
        };
        let human = s(&ch.peer_card, "human");
        let checked = self.verifier.verify_palm(&msg["palm"], &connect_action("accept", &my, &ch.peer_id, &nonce), Some(&human), Some(7 * 24 * 3600), None).await;
        let mut st = self.st.lock().unwrap();
        if let Err(e) = checked {
            return self.event(&mut st, "blocked", format!("Refused an acceptance from @{}: {}", s(&ch.peer_card, "handle"), e.message));
        }
        st.store.outgoing.shift_remove(&ch.peer_id);
        st.store.contacts.insert(ch.peer_id.clone(), Contact { card: ch.peer_card.clone(), added_at: now(), via: "username".into() });
        self.save(&st);
        if let Some((_, t)) = st.strangers.remove(&ch.peer_id) {
            t.abort();
        }
        ch.send(json!({ "t": "accepted", "nonce": nonce }));
        self.attach(&mut st, ch);
        self.join(&mut st, topic("inbox", &ch.peer_id), false);
        self.event(&mut st, "ok", format!("{} accepted. You are connected; both palms signed.", s(&ch.peer_card, "name")));
    }

    /* ------------------------------------------------------------ calls */

    fn end_call(self: &Arc<Self>, st: &mut State, reason: &str, notify: bool) {
        let Some(c) = st.call.as_mut().filter(|c| c.state != "ended") else { return };
        let (peer, id, gen) = (c.peer_id.clone(), c.id.clone(), c.gen);
        let scan = c.scan_id.take();
        for t in [c.ring_timer.take(), c.presence.take().map(|p| p.timer), c.recording.as_mut().and_then(|r| r.timer.take())].into_iter().flatten() {
            t.abort();
        }
        if c.live_at.is_some() {
            (self.log)(format!("[{}] call media: {}", self.name, c.media.summary()));
        }
        let was_recording = c.recording.take().is_some_and(|r| r.state == "on");
        c.state = "ended";
        c.end_reason = Some(reason.into());
        let ended_at = now();
        let history = json!({
            "id": c.id, "peerId": c.peer_id, "direction": c.direction, "startedAt": c.created_at, "liveAt": c.live_at,
            "endedAt": ended_at, "reason": reason, "proofs": c.proofs,
        });
        if notify {
            if let Some(ch) = st.channels.get(&peer) {
                ch.send(json!({ "t": "hangup", "callId": id, "reason": reason }));
            }
        }
        if let Some(sid) = scan {
            self.cancel_scan(st, &sid);
        }
        if was_recording {
            self.recording_stop(st);
        }
        st.store.history.insert(0, history);
        st.store.history.truncate(50);
        self.save(st);
        let _ = self.ws.send(WsOut::Text(json!({ "type": "media-reset" }).to_string()));
        self.after(4000, move |me, st| {
            if st.call.as_ref().is_some_and(|c| c.gen == gen) {
                st.call = None;
                me.push();
            }
        });
        self.push();
    }

    fn go_live(&self, st: &mut State) {
        let Some(c) = st.call.as_mut() else { return };
        c.state = "live";
        c.live_at = Some(now());
        c.media.live = Some(std::time::Instant::now());
        let peer = c.peer_id.clone();
        // The page must hear "live" before the first media frame: that frame carries the
        // stream header, and a page that drops it plays nothing. The usual state push waits
        // 20 ms, so this one goes out now, after the reset and ahead of any media.
        let _ = self.ws.send(WsOut::Text(json!({ "type": "media-reset" }).to_string()));
        let live = json!({ "type": "state", "state": self.view_of(st) }).to_string();
        let _ = self.ws.send(WsOut::Text(live));
        if let Some(c) = st.call.as_mut() {
            c.media.early = c.early.len();
            for chunk in std::mem::take(&mut c.early) {
                c.media.received(chunk.len());
                let _ = self.ws.send(WsOut::Binary(chunk));
            }
        }
        let name = st.contact_name(&peer);
        self.event(st, "ok", format!("Call with {name} is live. Both palms verified; media is ML-KEM-768 + X25519 encrypted."));
    }

    fn start_call(self: &Arc<Self>, peer: &str, video: bool) -> Res<()> {
        let mut st = self.st.lock().unwrap();
        if st.store.card.is_none() {
            return Err(err(400, "Create your identity first."));
        }
        if !st.store.contacts.contains_key(peer) {
            return Err(err(404, "Not one of your contacts."));
        }
        if !st.channels.contains_key(peer) {
            return Err(err(409, format!("{} is offline.", st.contact_name(peer))));
        }
        if st.call.as_ref().is_some_and(|c| c.state != "ended") {
            return Err(err(409, "You are already in a call."));
        }
        let offer = json!({ "callId": random_id(12), "from": st.my_id(), "to": peer, "video": video, "nonce": random_id(12), "createdAt": now() });
        st.call_gen += 1;
        let gen = st.call_gen;
        st.call = Some(Call {
            gen, id: s(&offer, "callId"), peer_id: peer.into(), direction: "out", state: "scanning", offer: offer.clone(), created_at: now(),
            live_at: None, end_reason: None, proofs: Map::new(), scan_id: None, ring_timer: None, presence: None, asked_me: None,
            checked_them: None, checked_me: None, recording: None, early: Vec::new(), media: MediaCount::default(),
        });
        let sid = self.scan(&mut st, "call", call_action(&offer), Job::Call { gen }, CALL_SCAN_SECONDS);
        st.call.as_mut().unwrap().scan_id = Some(sid);
        self.push();
        Ok(())
    }

    async fn verify_peer_proof(&self, ch: &Channel, kind: &str, action: &Action, proof: &Value) -> Result<i64, String> {
        let human = {
            let st = self.st.lock().unwrap();
            st.store.contacts.get(&ch.peer_id).map(|c| s(&c.card, "human")).unwrap_or_default()
        };
        let out = self.verifier.verify_palm(proof, action, Some(&human), Some(CALL_SCAN_SECONDS), None).await.map_err(|e| e.message)?;
        let mut st = self.st.lock().unwrap();
        if let Some(jti) = &out.jti {
            if !st.seen.insert(format!("{kind}:{jti}")) {
                return Err("This palm proof was already used.".into());
            }
        }
        Ok(out.auth_time)
    }

    async fn call_message(self: &Arc<Self>, ch: &Channel, t: &str, msg: &Value) {
        let call_id = s(msg, "callId");
        let nonce = msg["nonce"].as_str().map(String::from);
        match t {
            "call" => self.on_call(ch, msg).await,
            "answer" => {
                let offer = {
                    let st = self.st.lock().unwrap();
                    match st.call.as_ref().filter(|c| c.id == call_id && c.peer_id == ch.peer_id && c.state == "ringing") {
                        Some(c) => (c.offer.clone(), c.gen),
                        None => return,
                    }
                };
                let proof = self.verify_peer_proof(ch, "answer", &answer_action(&offer.0), &msg["palm"]).await;
                let mut st = self.st.lock().unwrap();
                if st.call.as_ref().is_none_or(|c| c.gen != offer.1 || c.state != "ringing") {
                    return;
                }
                match proof {
                    Err(e) => {
                        let who = st.contact_name(&ch.peer_id);
                        self.event(&mut st, "blocked", format!("{who} answered without a valid palm proof: {e}"));
                        self.end_call(&mut st, "the answer had no valid palm proof", true);
                    }
                    Ok(auth_time) => {
                        let c = st.call.as_mut().unwrap();
                        if let Some(t) = c.ring_timer.take() {
                            t.abort();
                        }
                        c.proofs.insert("callee".into(), json!(auth_time));
                        self.go_live(&mut st);
                    }
                }
            }
            "refused" | "busy" | "decline" | "hangup" => {
                let mut st = self.st.lock().unwrap();
                let Some(c) = st.call.as_ref().filter(|c| c.id == call_id) else { return };
                let same_peer = c.peer_id == ch.peer_id;
                let who = st.contact_name(&ch.peer_id);
                let reason = match t {
                    "refused" => format!("refused: {}", s(msg, "reason")),
                    "busy" => format!("{who} is busy"),
                    "decline" => format!("{who} declined"),
                    _ => {
                        if !same_peer {
                            return;
                        }
                        let r = s(msg, "reason");
                        if r.is_empty() { "they hung up".into() } else { format!("they ended it: {r}") }
                    }
                };
                self.end_call(&mut st, &reason, false);
            }
            // The other person asks me to prove, again, that my palm is behind this call.
            "presence?" => {
                let mut st = self.st.lock().unwrap();
                let my = st.my_id();
                let Some(nonce) = nonce else { return };
                let Some(c) = st.live().filter(|c| c.id == call_id && c.peer_id == ch.peer_id) else { return };
                c.asked_me = Some(AskedMe { nonce: nonce.clone(), status: "scanning" });
                let gen = c.gen;
                let who = st.contact_name(&ch.peer_id);
                self.event(&mut st, "info", format!("{who} asked you to confirm with your palm that it is still you."));
                let action = presence_action(&call_id, &nonce, &ch.peer_id, &my);
                self.scan(&mut st, "presence", action, Job::Presence { gen, call_id: call_id.clone(), nonce }, CALL_SCAN_SECONDS);
                self.push();
            }
            "presence" => {
                let (nonce_ok, my) = {
                    let mut st = self.st.lock().unwrap();
                    let my = st.my_id();
                    let ok = st.live().is_some_and(|c| c.id == call_id && c.presence.as_ref().is_some_and(|p| Some(&p.nonce) == nonce.as_ref()));
                    (ok, my)
                };
                if !nonce_ok {
                    return;
                }
                let nonce = nonce.unwrap();
                let proof = self.verify_peer_proof(ch, "presence", &presence_action(&call_id, &nonce, &my, &ch.peer_id), &msg["palm"]).await;
                let mut st = self.st.lock().unwrap();
                match proof {
                    Err(e) => {
                        self.event(&mut st, "blocked", format!("Presence check failed: {e}"));
                        self.end_call(&mut st, "presence check failed", true);
                    }
                    Ok(_) => {
                        let Some(c) = st.live().filter(|c| c.id == call_id) else { return };
                        if let Some(p) = c.presence.take() {
                            p.timer.abort();
                        }
                        let at = now();
                        c.checked_them = Some(at);
                        // Tell them their proof was accepted, so both screens show the same result.
                        ch.send(json!({ "t": "presence-ok", "callId": call_id, "nonce": nonce, "at": at }));
                        let who = st.contact_name(&ch.peer_id);
                        self.event(&mut st, "ok", format!("{who} re-confirmed with their palm."));
                    }
                }
            }
            // The other side checked my palm proof and accepted it.
            "presence-ok" => {
                let mut st = self.st.lock().unwrap();
                let Some(c) = st.live().filter(|c| c.id == call_id && c.peer_id == ch.peer_id && c.asked_me.as_ref().map(|a| &a.nonce) == nonce.as_ref()) else { return };
                c.asked_me = None;
                c.checked_me = Some(now());
                let who = st.contact_name(&ch.peer_id);
                self.event(&mut st, "ok", format!("{who} confirmed your palm. They can see you are verified."));
            }
            // The other person asks to record. Nothing is recorded until this person says yes.
            "rec?" => {
                let mut st = self.st.lock().unwrap();
                let Some(nonce) = nonce else { return };
                let transcribe = msg["transcribe"] == true;
                let Some(c) = st.live().filter(|c| c.id == call_id && c.peer_id == ch.peer_id) else { return };
                if c.recording.as_ref().is_some_and(|r| r.state == "on") {
                    return;
                }
                c.recording = Some(Rec { state: "asked", nonce, transcribe, since: None, id: None, timer: None });
                let who = st.contact_name(&ch.peer_id);
                self.event(&mut st, "info", format!("{who} asked to record{} this call.", if transcribe { " and transcribe" } else { "" }));
            }
            "rec-ok" => {
                let mut st = self.st.lock().unwrap();
                let Some(c) = st.live().filter(|c| c.id == call_id && c.peer_id == ch.peer_id) else { return };
                let Some(r) = c.recording.as_mut().filter(|r| r.state == "asking" && Some(&r.nonce) == nonce.as_ref()) else { return };
                if let Some(t) = r.timer.take() {
                    t.abort();
                }
                // A transcript needs both: it was asked for, and the other person agreed to it.
                let text = r.transcribe && msg["transcribe"] == true;
                self.recording_on(&mut st, text);
            }
            "rec-no" => {
                let mut st = self.st.lock().unwrap();
                let Some(c) = st.live().filter(|c| c.id == call_id && c.peer_id == ch.peer_id) else { return };
                if c.recording.as_ref().is_none_or(|r| Some(&r.nonce) != nonce.as_ref()) {
                    return;
                }
                if let Some(t) = c.recording.take().and_then(|r| r.timer) {
                    t.abort();
                }
                let who = st.contact_name(&ch.peer_id);
                self.event(&mut st, "info", format!("{who} said no to recording. Nothing was recorded."));
            }
            "rec-stop" => {
                let mut st = self.st.lock().unwrap();
                let Some(c) = st.live().filter(|c| c.id == call_id && c.peer_id == ch.peer_id) else { return };
                let Some(mut r) = c.recording.take() else { return };
                if let Some(t) = r.timer.take() {
                    t.abort();
                }
                if r.state == "on" {
                    self.recording_stop(&mut st);
                    let who = st.contact_name(&ch.peer_id);
                    self.event(&mut st, "info", format!("{who} stopped the recording. Your copy is saved on this computer."));
                } else {
                    self.push();
                }
            }
            _ => {}
        }
    }

    async fn on_call(self: &Arc<Self>, ch: &Channel, msg: &Value) {
        let offer = msg["offer"].clone();
        let palm = msg["palm"].clone();
        let (who, my) = {
            let st = self.st.lock().unwrap();
            (st.contact_name(&ch.peer_id), st.my_id())
        };
        let refuse = |me: &Arc<Inner>, reason: String| {
            let mut st = me.st.lock().unwrap();
            me.event(&mut st, "blocked", format!("Blocked a call from {who}: {reason}"));
            ch.send(json!({ "t": "refused", "callId": offer.get("callId"), "reason": reason }));
        };
        if !offer.is_object() || s(&offer, "from") != ch.peer_id || s(&offer, "to") != my {
            return refuse(self, "the call is not addressed between you two".into());
        }
        let sig_pub = s(&ch.peer_card, "sigPub");
        let decision = palm.get("decision").cloned().unwrap_or(Value::Null);
        if !verify(&sig_pub, "call", &json!({ "offer": offer, "decision": decision }), &s(msg, "sig")) {
            return refuse(self, "the call is not signed by their key".into());
        }
        if offer["createdAt"].as_i64().is_none_or(|t| (now() - t).abs() > CALL_SCAN_SECONDS) {
            return refuse(self, "the call is stale".into());
        }
        let call_id = s(&offer, "callId");
        if self.st.lock().unwrap().seen.contains(&format!("call:{call_id}")) {
            return refuse(self, "the call was replayed".into());
        }
        let proof = match self.verify_peer_proof(ch, "call", &call_action(&offer), &palm).await {
            Ok(p) => p,
            Err(e) => return refuse(self, format!("no valid palm proof ({e})")),
        };
        let mut st = self.st.lock().unwrap();
        st.seen.insert(format!("call:{call_id}"));
        if st.call.as_ref().is_some_and(|c| c.state != "ended") {
            return ch.send(json!({ "t": "busy", "callId": call_id }));
        }
        st.call_gen += 1;
        let gen = st.call_gen;
        let timer = self.after(RING_SECONDS * 1000, move |me, st| {
            if st.call.as_ref().is_some_and(|c| c.gen == gen) {
                me.end_call(st, "missed", true);
            }
        });
        let mut proofs = Map::new();
        proofs.insert("caller".into(), json!(proof));
        st.call = Some(Call {
            gen, id: call_id, peer_id: ch.peer_id.clone(), direction: "in", state: "incoming", offer, created_at: now(), live_at: None,
            end_reason: None, proofs, scan_id: None, ring_timer: Some(timer), presence: None, asked_me: None, checked_them: None,
            checked_me: None, recording: None, early: Vec::new(), media: MediaCount::default(),
        });
        let when = chrono::DateTime::from_timestamp(proof, 0).map(|t| t.with_timezone(&chrono::Local).format("%-I:%M:%S %p").to_string()).unwrap_or_default();
        self.event(&mut st, "ok", format!("{who} is calling. Their palm scan verified ({when})."));
    }

    fn answer_call(self: &Arc<Self>, id: &str) -> Res<()> {
        let mut st = self.st.lock().unwrap();
        let Some(c) = st.call.as_mut().filter(|c| c.id == id && c.direction == "in" && c.state == "incoming") else {
            return Err(err(409, "No call to answer."));
        };
        c.state = "scanning";
        let (gen, offer) = (c.gen, c.offer.clone());
        let sid = self.scan(&mut st, "answer", answer_action(&offer), Job::Answer { gen }, CALL_SCAN_SECONDS);
        st.call.as_mut().unwrap().scan_id = Some(sid);
        self.push();
        Ok(())
    }

    fn check_presence(self: &Arc<Self>, id: &str) -> Res<()> {
        let mut st = self.st.lock().unwrap();
        let Some(c) = st.live().filter(|c| c.id == id) else { return Err(err(409, "No live call.")) };
        if c.presence.is_some() {
            return Err(err(409, "A presence check is already running."));
        }
        let nonce = random_id(12);
        let (gen, peer) = (c.gen, c.peer_id.clone());
        let timer = self.after(PRESENCE_SECONDS as u64 * 1000, move |me, st| {
            if st.call.as_ref().is_some_and(|c| c.gen == gen && c.state == "live") {
                let who = st.contact_name(&st.call.as_ref().unwrap().peer_id);
                me.event(st, "blocked", format!("{who} did not confirm with their palm in time. Call ended."));
                me.end_call(st, "presence check timed out", true);
            }
        });
        let c = st.live().unwrap();
        c.presence = Some(Presence { nonce: nonce.clone(), deadline: now() + PRESENCE_SECONDS, timer });
        if let Some(ch) = st.channels.get(&peer) {
            ch.send(json!({ "t": "presence?", "callId": id, "nonce": nonce }));
        }
        let who = st.contact_name(&peer);
        self.event(&mut st, "info", format!("Asked {who} to re-confirm with their palm."));
        Ok(())
    }

    /* -------------------------------------------------------- recording */

    fn recording_on(self: &Arc<Self>, st: &mut State, transcribe: bool) {
        let Some(c) = st.call.as_ref() else { return };
        let (call_id, peer) = (c.id.clone(), c.peer_id.clone());
        let me_name = st.store.card.as_ref().map(|c| s(c, "name"));
        let peer_name = st.contact_name(&peer);
        let State { recorder, store, .. } = st;
        let id = recorder.start(&mut store.recordings, &call_id, me_name, Some(peer_name.clone()), transcribe).ok();
        self.save(st);
        if let Some(c) = st.call.as_mut() {
            c.recording = Some(Rec { state: "on", nonce: String::new(), transcribe, since: Some(now()), id, timer: None });
        }
        self.event(st, "ok", if transcribe {
            format!("Recording and transcribing this call with {peer_name}. You both agreed to both. Each of you keeps your own copy, only on your own computer.")
        } else {
            format!("Recording this call with {peer_name}, without a transcript. You both agreed. Each of you keeps your own copy, only on your own computer.")
        });
    }

    fn recording_stop(self: &Arc<Self>, st: &mut State) {
        let State { recorder, store, .. } = st;
        let queued = recorder.stop(&mut store.recordings);
        self.save(st);
        self.push();
        if queued {
            // The caller holds the state lock; the transcriber takes it itself, later.
            let me = self.clone();
            tokio::spawn(async move { me.recorder_next() });
        }
    }

    fn ask_to_record(self: &Arc<Self>, id: &str, transcribe: bool) -> Res<()> {
        let mut st = self.st.lock().unwrap();
        let Some(c) = st.live().filter(|c| c.id == id) else { return Err(err(409, "No live call.")) };
        if let Some(r) = &c.recording {
            return Err(err(409, if r.state == "on" { "Already recording." } else { "A recording request is already open." }));
        }
        let nonce = random_id(12);
        let (gen, peer) = (c.gen, c.peer_id.clone());
        let n2 = nonce.clone();
        let timer = self.after(60_000, move |me, st| {
            let Some(c) = st.call.as_mut().filter(|c| c.gen == gen) else { return };
            if c.recording.as_ref().is_some_and(|r| r.nonce == n2 && r.state == "asking") {
                c.recording = None;
                let who = st.contact_name(&peer);
                me.event(st, "info", format!("{who} did not answer the recording request. Nothing was recorded."));
            }
        });
        let c = st.live().unwrap();
        c.recording = Some(Rec { state: "asking", nonce: nonce.clone(), transcribe, since: None, id: None, timer: Some(timer) });
        let peer = c.peer_id.clone();
        if let Some(ch) = st.channels.get(&peer) {
            ch.send(json!({ "t": "rec?", "callId": id, "nonce": nonce, "transcribe": transcribe }));
        }
        let who = st.contact_name(&peer);
        self.event(&mut st, "info", format!("Asked {who} if you can record{} this call.", if transcribe { " and transcribe" } else { "" }));
        Ok(())
    }

    fn answer_recording(self: &Arc<Self>, id: &str, allow: bool, transcribe: bool) -> Res<()> {
        let mut st = self.st.lock().unwrap();
        let Some(c) = st.live().filter(|c| c.id == id && c.recording.as_ref().is_some_and(|r| r.state == "asked")) else {
            return Err(err(409, "No recording request to answer."));
        };
        let r = c.recording.as_ref().unwrap();
        let nonce = r.nonce.clone();
        // Agreeing to a recording is not agreeing to a transcript: that is its own yes.
        let text = allow && r.transcribe && transcribe;
        let peer = c.peer_id.clone();
        if let Some(ch) = st.channels.get(&peer) {
            ch.send(json!({ "t": if allow { "rec-ok" } else { "rec-no" }, "callId": id, "nonce": nonce, "transcribe": text }));
        }
        if allow {
            self.recording_on(&mut st, text);
        } else {
            st.call.as_mut().unwrap().recording = None;
            self.event(&mut st, "info", "You said no to recording. Nothing was recorded.".into());
        }
        Ok(())
    }

    fn stop_recording(self: &Arc<Self>, id: &str) {
        let mut st = self.st.lock().unwrap();
        let Some(c) = st.live().filter(|c| c.id == id) else { return };
        let Some(mut r) = c.recording.take() else { return };
        if let Some(t) = r.timer.take() {
            t.abort();
        }
        let peer = c.peer_id.clone();
        if let Some(ch) = st.channels.get(&peer) {
            ch.send(json!({ "t": "rec-stop", "callId": id }));
        }
        if r.state == "on" {
            self.recording_stop(&mut st);
            self.event(&mut st, "info", "Recording stopped and saved on this computer.".into());
        } else {
            self.push();
        }
    }

    pub(crate) fn write_pcm(&self, id: &str, chunk: &[u8]) -> bool {
        let mut st = self.st.lock().unwrap();
        let ok = st.live().is_some_and(|c| c.recording.as_ref().is_some_and(|r| r.state == "on" && r.id.as_deref() == Some(id)));
        if !ok {
            return false;
        }
        let State { recorder, store, .. } = &mut *st;
        recorder.write(&mut store.recordings, chunk)
    }

    /// Transcribes queued recordings one at a time, off the async runtime.
    fn recorder_next(self: Arc<Self>) {
        let job = {
            let mut st = self.st.lock().unwrap();
            if st.recorder.busy {
                return;
            }
            loop {
                if st.recorder.queue.is_empty() {
                    return;
                }
                let id = st.recorder.queue.remove(0);
                let Some(entry) = st.store.recordings.iter_mut().find(|r| r.id == id) else { continue };
                if !entry.transcribe {
                    entry.status = "saved".into();
                    continue;
                }
                if !self.whisper.ready() {
                    entry.status = "no-engine".into();
                    entry.error = Some("Transcription engine not found next to the app.".into());
                    continue;
                }
                entry.status = "transcribing".into();
                let job = (entry.clone(), st.recorder.dir_of(&id));
                st.recorder.busy = true;
                self.save(&st);
                self.push();
                break job;
            }
        };
        let me = self.clone();
        tokio::spawn(async move {
            let (entry, dir) = job;
            let w = me.whisper.clone();
            let e2 = entry.clone();
            let out = tokio::task::spawn_blocking(move || recorder::transcribe_to_files(&w, &dir, &e2)).await;
            {
                let mut st = me.st.lock().unwrap();
                st.recorder.busy = false;
                if let Some(r) = st.store.recordings.iter_mut().find(|r| r.id == entry.id) {
                    match out {
                        Ok(Ok(lang)) => {
                            r.status = "done".into();
                            r.language = lang;
                            r.error = None;
                        }
                        Ok(Err(e)) => {
                            r.status = "failed".into();
                            r.error = Some(e.to_string());
                        }
                        Err(e) => {
                            r.status = "failed".into();
                            r.error = Some(e.to_string());
                        }
                    }
                }
                me.save(&st);
                me.push();
            }
            me.recorder_next();
        });
    }

    fn on_media(&self, ch: &Channel, chunk: Vec<u8>) {
        let mut st = self.st.lock().unwrap();
        // Media from anyone but the verified peer of a live call is dropped on the floor.
        if let Some(c) = st.live().filter(|c| c.peer_id == ch.peer_id) {
            c.media.received(chunk.len());
            let _ = self.ws.send(WsOut::Binary(chunk));
            return;
        }
        // The answerer goes live, and starts sending, before we have checked their answer.
        // Their first chunk carries the stream header, so hold on to it until we know.
        if let Some(c) = st.call.as_mut().filter(|c| c.peer_id == ch.peer_id && c.direction == "out" && c.state == "ringing") {
            if c.early.len() < EARLY_MEDIA_CHUNKS {
                c.early.push(chunk);
            }
        }
    }

    /// Outgoing media leaves only while a call is live, and only to the verified peer.
    pub(crate) fn media_out(&self, chunk: Vec<u8>) {
        let mut st = self.st.lock().unwrap();
        let Some(c) = st.live() else { return };
        c.media.sent(chunk.len());
        let peer = c.peer_id.clone();
        if let Some(ch) = st.channels.get(&peer) {
            ch.send_media(chunk);
        }
    }

    /* ------------------------------------------------------------- view */

    /// Why a contact is not connected, in plain words, from how far the network got.
    fn reach_text(&self, id: &str) -> Option<String> {
        self.reach_text_for(&topic("inbox", id))
    }

    fn reach_text_for(&self, t: &net::Topic) -> Option<String> {
        let r = self.reach.read().unwrap().get(t)?.best();
        let symmetric = self.symmetric_nat.load(std::sync::atomic::Ordering::Relaxed);
        let nat = if symmetric { " Your network gives a new port for every connection, which blocks direct links." } else { "" };
        Some(match r {
            net::Reach::Looking => "Looking for them on the network.".into(),
            net::Reach::NotFound => "Not found on the network. Their app may be closed, or still starting.".into(),
            net::Reach::Found => "Found them. Connecting.".into(),
            net::Reach::Relayed => "Found them. Trying to open a direct connection between your two networks.".into(),
            net::Reach::PunchFailed(_) => format!("Found them, but your two networks would not allow a direct connection, and calls never go through a relay.{nat}"),
            net::Reach::DialFailed(why) => format!("Found them, but could not connect: {why}"),
            net::Reach::BothSymmetric => "Found them, but both your networks change ports for every connection, so no direct link is possible between them. One of you can switch network, for example to a phone hotspot.".into(),
            net::Reach::Connected => return None,
        })
    }

    pub(crate) fn view(&self) -> Value {
        let mut st = self.st.lock().unwrap();
        self.view_of(&mut st)
    }

    fn view_of(&self, st: &mut State) -> Value {
        let n = now();
        let store = &st.store;
        let invites: Vec<Value> = store.invites.values().map(|i| {
            let status = if i.used_by.is_some() { "used" } else if i.expires_at <= n { "expired" } else if i.palm.is_some() { "open" } else { "scanning" };
            let code = (i.used_by.is_none() && i.palm.is_some() && i.secret.is_some()).then(|| format!("vc1.{}", i.secret.as_ref().unwrap()));
            json!({ "id": i.id, "createdAt": i.created_at, "expiresAt": i.expires_at, "status": status, "code": code, "usedBy": i.used_by.as_ref().map(|u| st.contact_name(u)) })
        }).collect();
        let searches: Vec<Value> = st.searches.iter().rev().map(|(handle, s)| json!({
            "handle": handle, "active": s.until > n,
            "reach": s.results.is_empty().then(|| self.reach_text_for(&topic("user", handle))).flatten(),
            "results": s.results.iter().map(|(id, card)| {
                let mut v = card_view(card);
                v["reachable"] = json!(st.strangers.contains_key(id));
                v["contact"] = json!(store.contacts.contains_key(id));
                v["requested"] = json!(store.outgoing.get(id).and_then(|o| o.status.clone()));
                v
            }).collect::<Vec<_>>(),
        })).collect();
        let call = st.call.as_ref().map(|c| json!({
            "id": c.id, "peer": store.contacts.get(&c.peer_id).map(|x| card_view(&x.card)), "direction": c.direction, "state": c.state,
            "video": c.offer["video"], "createdAt": c.created_at, "liveAt": c.live_at, "endReason": c.end_reason,
            "presence": c.presence.as_ref().map(|p| json!({ "deadline": p.deadline })), "proofs": c.proofs,
            "checkedThem": c.checked_them, "checkedMe": c.checked_me,
            "askedMe": c.asked_me.as_ref().map(|a| json!({ "status": a.status })),
            "recording": c.recording.as_ref().map(|r| json!({ "state": r.state, "since": r.since, "id": r.id, "transcribe": r.transcribe })),
        }));
        json!({
            "name": self.name,
            "config": {
                "issuer": self.issuer, "clientId": self.client_id, "simulated": self.simulated, "palmReady": self.palm_ready,
                "signinUrl": self.relay.as_ref().map(|r| format!("{r}/signin.html")),
            },
            "stage": if store.human.is_none() { "signin" } else if store.card.is_none() { "create" } else { "ready" },
            "human": store.human,
            // Served only to this node's own localhost page (origin-checked); never sent to a peer.
            "secretAvatar": store.secret_avatar,
            "device": (self.simulated && store.human.is_some()).then(|| format!("{}/device/{}", self.issuer, store.human.as_ref().unwrap())),
            "me": store.card.as_ref().map(card_view),
            "contacts": store.contacts.iter().map(|(id, c)| {
                let mut v = card_view(&c.card);
                v["via"] = json!(c.via);
                v["addedAt"] = json!(c.added_at);
                let online = st.channels.contains_key(id);
                v["online"] = json!(online);
                if !online {
                    v["reach"] = json!(self.reach_text(id));
                }
                v
            }).collect::<Vec<_>>(),
            "invites": invites,
            "redeeming": store.redeeming.as_ref().map(|r| json!({ "since": r.since })),
            "searches": searches,
            "requests": store.requests.iter().map(|(id, r)| { let mut v = card_view(&r.card); v["at"] = json!(r.at); v["reachable"] = json!(st.strangers.contains_key(id)); v }).collect::<Vec<_>>(),
            "outgoing": store.outgoing.values().map(|o| { let mut v = card_view(&o.card); v["at"] = json!(o.at); v["status"] = json!(o.status); v }).collect::<Vec<_>>(),
            "scans": st.scans.values().map(|s| json!({ "id": s.id, "purpose": s.purpose, "statement": s.statement, "status": s.status, "approvalUrl": s.approval_url, "requestId": s.request_id, "error": s.error })).collect::<Vec<_>>(),
            "call": call,
            "recordings": store.recordings.iter().take(50).collect::<Vec<_>>(),
            "transcriber": self.whisper.ready(),
            "history": store.history.iter().take(20).map(|h| { let mut h = h.clone(); h["peer"] = json!(st.contact_name(h["peerId"].as_str().unwrap_or(""))); h }).collect::<Vec<_>>(),
            "events": store.events.iter().take(40).collect::<Vec<_>>(),
        })
    }

    /* ------------------------------------------------------------ routes */

    pub(crate) async fn route(self: &Arc<Self>, key: &str, body: Value) -> Res<Value> {
        let id = || s(&body, "id");
        match key {
            "GET /api/state" => return Ok(self.view()),
            "POST /api/onboard/start" => {
                let nonce = random_id(18);
                self.st.lock().unwrap().login_nonce = Some((nonce.clone(), now() + 300));
                return Ok(json!({ "nonce": nonce }));
            }
            "POST /api/onboard/signin" => {
                let pending = self.st.lock().unwrap().login_nonce.take();
                let Some((nonce, expires)) = pending.filter(|p| p.1 >= now()) else { return Err(err(401, "Sign-in expired. Try again.")) };
                let _ = expires;
                let claims = self.verifier.verify_token(body["token"].as_str(), false).await?;
                if claims["nonce"].as_str() != Some(nonce.as_str()) {
                    return Err(err(401, "That sign-in did not start here."));
                }
                if claims["veyns_intent"] != "login" {
                    return Err(err(401, "That token is not a sign-in."));
                }
                // Sign-in happens in the browser (Veyns passkey) or with a palm scan. Every call, invite
                // and connection after this still needs a fresh palm approval on the person's phone.
                let amr = claims["amr"].as_array().cloned().unwrap_or_default();
                if !amr.iter().any(|m| m == "veyns:palm" || m == "veyns:browser") {
                    return Err(err(401, "Sign in with Veyns to continue."));
                }
                if claims["auth_time"].as_i64().is_none_or(|t| t < now() - 300) {
                    return Err(err(401, "That sign-in is too old."));
                }
                let human = human_of(claims["sub"].as_str().unwrap_or(""), &self.client_id);
                let mut st = self.st.lock().unwrap();
                if st.store.card.is_some() && st.store.human.as_ref() != Some(&human) {
                    return Err(err(409, "This node already belongs to a different palm."));
                }
                st.store.human = Some(human);
                self.save(&st);
                self.push();
            }
            "POST /api/onboard/create" => {
                let mut st = self.st.lock().unwrap();
                if st.store.human.is_none() {
                    return Err(err(400, "Sign in with your palm first."));
                }
                if st.store.card.is_some() {
                    return Err(err(409, "Your identity already exists."));
                }
                let name = body["name"].as_str().unwrap_or("").trim().to_string();
                let handle = normalize_handle(body["handle"].as_str().unwrap_or(""));
                let avatar = body["avatar"].as_str().map(String::from);
                if let Some(p) = check_profile(Some(&name), Some(&handle), avatar.as_deref()) {
                    return Err(err(400, p));
                }
                // The secret avatar: 32 bytes the person generated by drawing. It seeds their private
                // avatar picture and is mixed into their key. It never leaves this device.
                let secret = body["secretAvatar"].as_str().filter(|x| x.len() == 43).and_then(|x| unb64(x).ok()).filter(|x| x.len() == 32);
                let Some(secret) = secret else { return Err(err(400, "Draw your secret avatar first.")) };
                let keys = new_identity_keys(&secret);
                let created_at = now();
                let avatar = avatar.unwrap();
                let action = enroll_action(&name, &handle, &keys.sig_pub, &avatar, created_at);
                let sid = self.scan(&mut st, "enroll", action, Job::Enroll { keys, name, handle, avatar, secret, created_at }, 600);
                return Ok(json!({ "scan": sid }));
            }
            "POST /api/people/search" => self.search(body["handle"].as_str().unwrap_or(""))?,
            "POST /api/people/request" => self.request_connect(&id())?,
            "POST /api/people/accept" => self.accept_connect(&id())?,
            "POST /api/people/ignore" => {
                let mut st = self.st.lock().unwrap();
                if st.store.requests.shift_remove(&id()).is_some() {
                    self.save(&st);
                }
            }
            "POST /api/invites" => {
                let mut st = self.st.lock().unwrap();
                if st.store.card.is_none() {
                    return Err(err(400, "Create your identity first."));
                }
                let secret = crate::pq::random_vec(32);
                let inv = Invite { id: invite_id_of(&secret), secret: Some(b64(&secret)), created_at: now(), expires_at: now() + INVITE_SECONDS, palm: None, used_by: None, used_at: None };
                let action = invite_action(&inv.id, &st.my_id(), inv.expires_at);
                st.store.invites.insert(inv.id.clone(), inv.clone());
                self.save(&st);
                let sid = self.scan(&mut st, "invite", action, Job::Invite { id: inv.id }, 600);
                return Ok(json!({ "scan": sid }));
            }
            "POST /api/invites/revoke" => {
                let mut st = self.st.lock().unwrap();
                if let Some(inv) = st.store.invites.shift_remove(&id()) {
                    self.leave(&mut st, topic("invite", &inv.id));
                    self.save(&st);
                    self.push();
                }
            }
            "POST /api/invites/redeem" => {
                let mut st = self.st.lock().unwrap();
                if st.store.card.is_none() {
                    return Err(err(400, "Create your identity first."));
                }
                let secret = parse_invite(body["code"].as_str().unwrap_or(""))?;
                if let Some(r) = st.store.redeeming.take() {
                    self.leave(&mut st, topic("invite", &r.invite_id));
                }
                let r = Redeeming { invite_id: invite_id_of(&secret), secret: b64(&secret), since: now() };
                self.join(&mut st, topic("invite", &r.invite_id), false);
                st.store.redeeming = Some(r);
                self.save(&st);
                self.event(&mut st, "info", "Looking for the person who invited you. They need to be online.".into());
            }
            "POST /api/invites/cancel-redeem" => {
                let mut st = self.st.lock().unwrap();
                if let Some(r) = st.store.redeeming.take() {
                    self.leave(&mut st, topic("invite", &r.invite_id));
                }
                self.save(&st);
                self.push();
            }
            "POST /api/calls" => self.start_call(body["to"].as_str().unwrap_or(""), body["video"].as_bool().unwrap_or(false))?,
            "POST /api/calls/answer" => self.answer_call(&id())?,
            "POST /api/calls/decline" => {
                let mut st = self.st.lock().unwrap();
                if let Some(c) = st.call.as_ref().filter(|c| c.id == id() && c.state != "ended") {
                    if let Some(ch) = st.channels.get(&c.peer_id) {
                        ch.send(json!({ "t": "decline", "callId": c.id }));
                    }
                    self.end_call(&mut st, "you declined", false);
                }
            }
            "POST /api/calls/hangup" => {
                let mut st = self.st.lock().unwrap();
                if st.call.as_ref().is_some_and(|c| c.id == id()) {
                    self.end_call(&mut st, "you hung up", true);
                }
            }
            "POST /api/calls/presence" => self.check_presence(&id())?,
            "POST /api/scans/cancel" => {
                let mut st = self.st.lock().unwrap();
                self.cancel_scan(&mut st, &id());
            }
            "POST /api/calls/record" => self.ask_to_record(&id(), body["transcribe"] == true)?,
            "POST /api/calls/record/answer" => self.answer_recording(&id(), body["allow"] == true, body["transcribe"] == true)?,
            "POST /api/calls/record/stop" => self.stop_recording(&id()),
            "POST /api/recordings/transcript" => {
                let st = self.st.lock().unwrap();
                let rid = id();
                let out = st.store.recordings.iter().find(|r| r.id == rid && r.transcribe)
                    .and_then(|_| std::fs::read(st.recorder.dir_of(&rid).join("transcript.json")).ok())
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
                return Ok(out.unwrap_or(json!({ "lines": [] })));
            }
            "POST /api/recordings/retry" => {
                let queued = {
                    let mut st = self.st.lock().unwrap();
                    let rid = id();
                    let st = &mut *st;
                    match st.store.recordings.iter_mut().find(|r| r.id == rid && r.transcribe && (r.status == "failed" || r.status == "no-engine")) {
                        Some(r) => {
                            r.status = "queued".into();
                            st.recorder.queue.push(rid);
                            true
                        }
                        None => false,
                    }
                };
                if queued {
                    self.save(&self.st.lock().unwrap());
                    self.push();
                    self.clone().recorder_next();
                }
            }
            "POST /api/recordings/delete" => {
                let mut st = self.st.lock().unwrap();
                let rid = id();
                if let Some(i) = st.store.recordings.iter().position(|r| r.id == rid && r.status != "recording" && r.status != "transcribing") {
                    let _ = std::fs::remove_dir_all(st.recorder.dir_of(&rid));
                    st.store.recordings.remove(i);
                    self.save(&st);
                    self.push();
                }
            }
            "POST /api/recordings/reveal" => {
                let dir = {
                    let st = self.st.lock().unwrap();
                    st.recorder.folder(&st.store.recordings, &id())
                };
                let opener = if cfg!(windows) { "explorer.exe" } else if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
                let _ = std::process::Command::new(opener).arg(dir).spawn();
                return Ok(json!({ "ok": true }));
            }
            _ => return Err(err(404, "Not found")),
        }
        Ok(self.view())
    }

    pub(crate) fn recording_file(&self, id: &str, name: &str) -> Option<PathBuf> {
        let st = self.st.lock().unwrap();
        st.recorder.file(&st.store.recordings, id, name)
    }
}
