//! SIMULATED Veyns, for tests and development only.
//!
//! Speaks the same API shapes Veyns does (JWKS, sign-in tokens, /v1/approvals) and signs
//! real ES256 tokens, so the node code under test is the code that talks to the real
//! service. There is no biometric here: "scanning" is a POST to /approve/<id>. Nodes trust
//! this issuer only when it is configured as their issuer.
//!
//! It also serves the palm relay API (/api/palm/*) with the same allow list as the real
//! relay in api/relay.js, so nodes can be tested in the configuration they ship with.

use crate::palm::{action_digest, now};
use crate::pq::{b64, random_id};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

pub const SECRET: &str = "sim-backend-secret";
pub const CLIENT_ID: &str = "vc_sim_veynscall";

struct Sim {
    issuer: String,
    key: SigningKey,
    kid: String,
    palms: Mutex<Vec<(String, String)>>, // (sub, label)
    requests: Mutex<HashMap<String, Value>>,
}

pub struct SimIssuer {
    pub issuer: String,
    pub client_id: String,
    pub secret: String,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl SimIssuer {
    pub fn close(mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
    }
}

impl Sim {
    fn token(&self, claims: Value) -> String {
        let head = b64(json!({ "alg": "ES256", "typ": "JWT", "kid": self.kid }).to_string());
        let mut body = json!({ "iss": self.issuer, "aud": CLIENT_ID, "iat": now(), "exp": now() + 300, "veyns_presence": true, "jti": random_id(16) });
        for (k, v) in claims.as_object().unwrap() {
            body[k] = v.clone();
        }
        let body = b64(body.to_string());
        let sig: Signature = self.key.sign(format!("{head}.{body}").as_bytes());
        format!("{head}.{body}.{}", b64(sig.to_bytes()))
    }
}

fn bare(sub: &str) -> String {
    match sub.strip_prefix("pairwise:") {
        Some(rest) => rest.split_once(':').map(|(_, s)| s.to_string()).unwrap_or(rest.to_string()),
        None => sub.to_string(),
    }
}

fn reply(code: u16, body: Value) -> Response {
    (StatusCode::from_u16(code).unwrap(), Json(body)).into_response()
}

fn authorized(h: &HeaderMap) -> bool {
    let want = base64::engine::general_purpose::STANDARD.encode(format!("{CLIENT_ID}:{SECRET}"));
    h.get("authorization").and_then(|v| v.to_str().ok()) == Some(format!("Basic {want}").as_str())
}

fn expire(sim: &Sim) {
    for r in sim.requests.lock().unwrap().values_mut() {
        if r["status"] == "pending" && r["expires_at"].as_i64().unwrap_or(0) < now() {
            r["status"] = json!("expired");
        }
    }
}

fn create(sim: &Sim, body: &Value) -> Result<Value, (u16, Value)> {
    let subject = body["subject"].as_str().unwrap_or("");
    let key = body["idempotency_key"].as_str().unwrap_or("");
    if subject.is_empty() || key.is_empty() || body["action"]["statement"].as_str().is_none() {
        return Err((400, json!({ "error": "Provide the application subject and an idempotency key" })));
    }
    let sub = bare(subject);
    if !sim.palms.lock().unwrap().iter().any(|(s, _)| *s == sub) {
        return Err((400, json!({ "error": "That account has no palm scanner connected" })));
    }
    let mut reqs = sim.requests.lock().unwrap();
    if let Some(existing) = reqs.values().find(|r| r["key"] == key) {
        return Ok(existing.clone());
    }
    let id = random_id(16);
    let r = json!({
        "request_id": id, "key": key, "subject": subject, "action": body["action"], "status": "pending",
        "expires_at": now() + body["expires_in"].as_i64().unwrap_or(120).min(600),
        "approval_url": format!("{}/approve/{id}", sim.issuer),
    });
    reqs.insert(id, r.clone());
    Ok(r)
}

fn status_of(sim: &Sim, id: &str, cancel: bool) -> Option<Value> {
    let mut reqs = sim.requests.lock().unwrap();
    let r = reqs.get_mut(id)?;
    if cancel && r["status"] == "pending" {
        r["status"] = json!("cancelled");
    }
    Some(json!({ "request_id": r["request_id"], "status": r["status"], "decision": r.get("decision") }))
}

/// The real relay forwards only these statements and kinds (see api/relay.js).
fn relay_allows(statement: &str, details: &Value) -> bool {
    let fixed = [
        "Invite a new person to Veyns Call", "Start a call on Veyns Call", "Answer a call on Veyns Call",
        "Confirm I am still the person on this Veyns Call", "Ask to connect with someone on Veyns Call", "Accept a new contact on Veyns Call",
    ];
    let enroll = statement.strip_prefix("Bind my palm to Veyns Call identity ").is_some_and(|fp| {
        fp.len() == 19 && fp.split('-').count() == 4 && fp.split('-').all(|g| g.len() == 4 && g.bytes().all(|b| b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ".contains(&b)))
    });
    let kinds = ["enroll", "invite", "call", "answer", "presence", "connect-request", "connect-accept"];
    (fixed.contains(&statement) || enroll)
        && details["app"] == "veyns-call"
        && details["kind"].as_str().is_some_and(|k| kinds.contains(&k))
        && details.to_string().len() <= 1024
}

pub async fn start_sim_issuer(port: u16) -> anyhow::Result<SimIssuer> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    let port = listener.local_addr()?.port();
    let issuer = format!("http://localhost:{port}");
    let key = SigningKey::from_slice(&crate::pq::random_bytes::<32>())?;
    let sim = Arc::new(Sim { issuer: issuer.clone(), key, kid: random_id(6), palms: Mutex::new(vec![]), requests: Mutex::new(HashMap::new()) });

    let app = Router::new()
        .route("/jwks.json", get(|State(sim): State<Arc<Sim>>| async move {
            let point = sim.key.verifying_key().to_encoded_point(false);
            Json(json!({ "keys": [{ "kty": "EC", "crv": "P-256", "x": b64(point.x().unwrap()), "y": b64(point.y().unwrap()), "kid": sim.kid, "alg": "ES256", "use": "sig" }] }))
        }))
        .route("/signin", post(|State(sim): State<Arc<Sim>>, body: String| async move {
            let body: Value = serde_json::from_str(&body).unwrap_or(json!({}));
            if body["client"] != CLIENT_ID {
                return reply(400, json!({ "error": "unknown client" }));
            }
            let mut palms = sim.palms.lock().unwrap();
            let mut sub = body["sub"].as_str().filter(|s| palms.iter().any(|(p, _)| p == s)).map(String::from);
            if sub.is_none() {
                if let Some(label) = body["label"].as_str() {
                    let s = random_id(12);
                    palms.push((s.clone(), label.chars().take(30).collect()));
                    sub = Some(s);
                }
            }
            drop(palms);
            let Some(sub) = sub else { return reply(400, json!({ "error": "no such palm" })) };
            reply(200, json!({ "token": sim.token(json!({ "sub": sub, "nonce": body["nonce"], "auth_time": now(), "amr": ["veyns:palm"], "veyns_intent": "login" })) }))
        }))
        .route("/v1/approvals", post(|State(sim): State<Arc<Sim>>, h: HeaderMap, body: String| async move {
            if !authorized(&h) {
                return reply(401, json!({ "error": "invalid_client" }));
            }
            expire(&sim);
            match create(&sim, &serde_json::from_str(&body).unwrap_or(json!({}))) {
                Ok(r) => reply(200, r),
                Err((c, e)) => reply(c, e),
            }
        }))
        .route("/v1/approvals/{id}", get(|State(sim): State<Arc<Sim>>, h: HeaderMap, Path(id): Path<String>| async move {
            if !authorized(&h) {
                return reply(401, json!({ "error": "invalid_client" }));
            }
            expire(&sim);
            status_of(&sim, &id, false).map(|r| reply(200, r)).unwrap_or(reply(404, json!({ "error": "not_found" })))
        }))
        .route("/v1/approvals/{id}/cancel", post(|State(sim): State<Arc<Sim>>, h: HeaderMap, Path(id): Path<String>| async move {
            if !authorized(&h) {
                return reply(401, json!({ "error": "invalid_client" }));
            }
            status_of(&sim, &id, true).map(|r| reply(200, r)).unwrap_or(reply(404, json!({ "error": "not_found" })))
        }))
        // The "phone": one press approves (or with ?deny, denies) a waiting request.
        .route("/approve/{id}", post(|State(sim): State<Arc<Sim>>, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>| async move {
            expire(&sim);
            let mut reqs = sim.requests.lock().unwrap();
            let Some(r) = reqs.get_mut(&id).filter(|r| r["status"] == "pending") else { return StatusCode::SEE_OTHER.into_response() };
            if q.contains_key("deny") {
                r["status"] = json!("denied");
            } else {
                let subject = r["subject"].as_str().unwrap_or("").to_string();
                let sub = if subject.starts_with("pairwise:") { subject } else { format!("pairwise:{CLIENT_ID}:{subject}") };
                let decision = sim.token(json!({
                    "sub": sub, "auth_time": now(), "amr": ["veyns:palm"], "veyns_intent": "action",
                    "veyns_action": { "digest": action_digest(r["action"]["statement"].as_str().unwrap_or(""), &r["action"]["details"]) },
                    "request_id": r["request_id"],
                }));
                r["status"] = json!("approved");
                r["decision"] = json!(decision);
            }
            StatusCode::SEE_OTHER.into_response()
        }))
        // The palm relay, as api/relay.js runs it on Vercel.
        .route("/api/config", get(|| async { Json(json!({ "issuer": "", "clientId": CLIENT_ID, "palm": true })) }))
        .route("/api/palm/request", post(|State(sim): State<Arc<Sim>>, body: String| async move {
            let b: Value = serde_json::from_str(&body).unwrap_or(json!({}));
            let human = b["human"].as_str().filter(|h| h.len() <= 200);
            let key = b["key"].as_str().filter(|k| (6..=80).contains(&k.len()) && k.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-'));
            let (Some(human), Some(key)) = (human, key) else { return reply(400, json!({ "error": "Missing person or idempotency key." })) };
            if !relay_allows(b["statement"].as_str().unwrap_or(""), &b["details"]) {
                return reply(400, json!({ "error": "Not a Veyns Call action." }));
            }
            expire(&sim);
            let req = json!({
                "subject": format!("pairwise:{CLIENT_ID}:{human}"), "idempotency_key": key,
                "expires_in": b["expiresIn"].as_i64().unwrap_or(300).min(600),
                "action": { "statement": b["statement"], "details": b["details"] },
            });
            match create(&sim, &req) {
                Ok(r) => reply(200, json!({ "requestId": r["request_id"], "approvalUrl": r["approval_url"] })),
                Err((c, e)) => reply(c, e),
            }
        }))
        .route("/api/palm/status", post(|State(sim): State<Arc<Sim>>, body: String| async move {
            let b: Value = serde_json::from_str(&body).unwrap_or(json!({}));
            expire(&sim);
            match status_of(&sim, b["requestId"].as_str().unwrap_or(""), false) {
                Some(r) => reply(200, json!({ "status": r["status"], "decision": r["decision"] })),
                None => reply(400, json!({ "error": "Missing request." })),
            }
        }))
        .route("/api/palm/cancel", post(|State(sim): State<Arc<Sim>>, body: String| async move {
            let b: Value = serde_json::from_str(&body).unwrap_or(json!({}));
            let _ = status_of(&sim, b["requestId"].as_str().unwrap_or(""), true);
            reply(200, json!({ "ok": true }))
        }))
        .with_state(sim);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).with_graceful_shutdown(async { let _ = stopped.await; }).await;
    });
    Ok(SimIssuer { issuer, client_id: CLIENT_ID.into(), secret: SECRET.into(), stop: Some(stop) })
}
