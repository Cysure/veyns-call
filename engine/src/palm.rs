//! Veyns palm approvals, and verification of palm proofs made by anyone.
//!
//! A palm proof is the decision token Veyns signs (ES256 or ML-DSA-44, published JWKS) when
//! a person approves an exact action with a palm scan. Any peer can check it without
//! trusting the node that produced it: the signature, the issuer and app, that it was a
//! palm scan, that it approves *this* action (digest), whose palm (subject), and when.
//!
//! Asking Veyns for a scan needs the app's backend credential; checking one does not. The
//! credential lives on the palm relay, never on a person's computer.

use crate::actions::Action;
use crate::pq::{b64, canonical_json, sha256, unb64};
use base64::Engine;
use ml_dsa::{EncodedVerifyingKey, MlDsa44, VerifyingKey};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const LEEWAY: i64 = 30;

#[derive(Debug, Clone)]
pub struct HttpError {
    pub status: u16,
    pub message: String,
}

impl HttpError {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        Self { status, message: message.into() }
    }
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HttpError {}

pub fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// base64url SHA-256 over the canonical {statement, details}; absent details become null.
pub fn action_digest(statement: &str, details: &Value) -> String {
    b64(sha256(canonical_json(&json!({ "statement": statement, "details": details }))))
}

/// The approvals API may name people `pairwise:<client>:<sub>`; the stable human ID is the bare subject.
pub fn human_of(sub: &str, client_id: &str) -> String {
    let prefix = format!("pairwise:{client_id}:");
    sub.strip_prefix(&prefix).unwrap_or(sub).to_string()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alg {
    Es256,
    MlDsa44,
}

impl Alg {
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        match text {
            "ES256" => Ok(Alg::Es256),
            "ML-DSA-44" => Ok(Alg::MlDsa44),
            other => anyhow::bail!("Unsupported token algorithm {other}."),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Alg::Es256 => "ES256",
            Alg::MlDsa44 => "ML-DSA-44",
        }
    }
}

enum Key {
    Ec(p256::ecdsa::VerifyingKey),
    Pq(Box<VerifyingKey<MlDsa44>>),
}

/// Where the signing keys come from: the issuer's /jwks.json, or a fixed set in tests.
#[derive(Clone)]
pub enum JwksSource {
    Http,
    Static(Value),
}

#[derive(Debug, Clone)]
pub struct PalmOut {
    pub human: String,
    pub issuer: String,
    pub auth_time: i64,
    pub jti: Option<String>,
    pub claims: Value,
}

/// `trusted` is the one issuer and the Veyns client ID its tokens must be issued for. A
/// proof from any other issuer is refused, so nobody can stand up their own "Veyns" and
/// mint palm scans. `alg` is pinned, so a post-quantum client cannot be downgraded.
pub struct Verifier {
    issuer: String,
    client_id: String,
    alg: Alg,
    source: JwksSource,
    http: reqwest::Client,
    jwks: tokio::sync::Mutex<Option<(HashMap<String, Arc<Key>>, i64)>>,
}

fn decode_part(part: &str) -> Option<Value> {
    serde_json::from_slice(&unb64(part).ok()?).ok()
}

impl Verifier {
    pub fn new(issuer: &str, client_id: &str, alg: Alg, source: JwksSource) -> Self {
        Self {
            issuer: issuer.to_string(),
            client_id: client_id.to_string(),
            alg,
            source,
            http: reqwest::Client::builder().timeout(Duration::from_secs(10)).build().unwrap(),
            jwks: tokio::sync::Mutex::new(None),
        }
    }

    async fn load(&self) -> Result<Value, HttpError> {
        match &self.source {
            JwksSource::Static(v) => Ok(v.clone()),
            JwksSource::Http => {
                let fail = || HttpError::new(502, format!("could not load signing keys from {}", self.issuer));
                let res = self.http.get(format!("{}/jwks.json", self.issuer)).send().await.map_err(|_| fail())?;
                if !res.status().is_success() {
                    return Err(fail());
                }
                res.json::<Value>().await.map_err(|_| fail())
            }
        }
    }

    async fn key(&self, kid: &str) -> Result<Arc<Key>, HttpError> {
        let mut cache = self.jwks.lock().await;
        let stale = match &*cache {
            None => true,
            Some((keys, loaded)) => !keys.contains_key(kid) && now() - loaded > 60,
        };
        if stale {
            let body = self.load().await?;
            let mut keys = HashMap::new();
            for k in body["keys"].as_array().cloned().unwrap_or_default() {
                let Some(id) = k["kid"].as_str() else { continue };
                let kty = k["kty"].as_str().unwrap_or("");
                if self.alg == Alg::Es256 && kty == "EC" && k["crv"] == "P-256" {
                    let (Some(x), Some(y)) = (k["x"].as_str().and_then(|x| unb64(x).ok()), k["y"].as_str().and_then(|y| unb64(y).ok())) else { continue };
                    if x.len() != 32 || y.len() != 32 {
                        continue;
                    }
                    let point = p256::EncodedPoint::from_affine_coordinates(x.as_slice().into(), y.as_slice().into(), false);
                    if let Ok(vk) = p256::ecdsa::VerifyingKey::from_encoded_point(&point) {
                        keys.insert(id.to_string(), Arc::new(Key::Ec(vk)));
                    }
                } else if self.alg == Alg::MlDsa44 && kty == "AKP" && k["alg"] == "ML-DSA-44" {
                    let Some(pub_) = k["pub"].as_str().and_then(|p| unb64(p).ok()) else { continue };
                    if let Ok(enc) = EncodedVerifyingKey::<MlDsa44>::try_from(pub_.as_slice()) {
                        keys.insert(id.to_string(), Arc::new(Key::Pq(Box::new(VerifyingKey::<MlDsa44>::decode(&enc)))));
                    }
                }
            }
            *cache = Some((keys, now()));
        }
        cache.as_ref().unwrap().0.get(kid).cloned().ok_or_else(|| HttpError::new(401, "signed with an unknown key"))
    }

    /// Checks the token's signature and origin only. Returns its claims.
    pub async fn verify_token(&self, token: Option<&str>, allow_expired: bool) -> Result<Value, HttpError> {
        let malformed = || HttpError::new(400, "malformed token");
        let parts: Vec<&str> = token.map(|t| t.split('.').collect()).unwrap_or_default();
        if parts.len() != 3 {
            return Err(malformed());
        }
        let header = decode_part(parts[0]).ok_or_else(malformed)?;
        let claims = decode_part(parts[1]).ok_or_else(malformed)?;
        let alg = header["alg"].as_str().unwrap_or("undefined");
        if alg != self.alg.name() {
            return Err(HttpError::new(401, format!("signed with {alg}, expected {}", self.alg.name())));
        }
        let iss = claims["iss"].as_str().unwrap_or("undefined");
        if iss != self.issuer {
            return Err(HttpError::new(401, format!("untrusted issuer {iss}")));
        }
        let key = self.key(header["kid"].as_str().unwrap_or("")).await?;
        let signed = format!("{}.{}", parts[0], parts[1]);
        let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(parts[2].trim_end_matches('=')).unwrap_or_default();
        let ok = match &*key {
            Key::Ec(vk) => {
                use p256::ecdsa::signature::Verifier as _;
                p256::ecdsa::Signature::from_slice(&sig).map(|s| vk.verify(signed.as_bytes(), &s).is_ok()).unwrap_or(false)
            }
            Key::Pq(vk) => ml_dsa::EncodedSignature::<MlDsa44>::try_from(sig.as_slice())
                .ok()
                .and_then(|e| ml_dsa::Signature::<MlDsa44>::decode(&e))
                .map(|s| vk.verify_with_context(signed.as_bytes(), &[], &s))
                .unwrap_or(false),
        };
        if !ok {
            return Err(HttpError::new(401, "signature did not verify"));
        }
        let audience: Vec<&str> = match &claims["aud"] {
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
            Value::String(s) => vec![s.as_str()],
            _ => vec![],
        };
        let problem = if !audience.contains(&self.client_id.as_str()) {
            Some("issued for a different app")
        } else if !allow_expired && claims["exp"].as_i64().is_none_or(|exp| exp + LEEWAY <= now()) {
            Some("expired")
        } else if claims["sub"].as_str().is_none_or(str::is_empty) {
            Some("missing subject")
        } else {
            None
        };
        match problem {
            Some(p) => Err(HttpError::new(401, p)),
            None => Ok(claims),
        }
    }

    /// Verifies a palm proof (`{ decision }` as returned by Veyns) for an exact action.
    /// `human` is the bare Veyns subject it must belong to; `max_age` is seconds since the
    /// scan (omit for enrollment proofs checked later).
    pub async fn verify_palm(&self, proof: &Value, action: &Action, human: Option<&str>, max_age: Option<i64>, not_before: Option<i64>) -> Result<PalmOut, HttpError> {
        let claims = self.verify_token(proof.get("decision").and_then(Value::as_str), max_age.is_none()).await?;
        let subject = human_of(claims["sub"].as_str().unwrap_or(""), &self.client_id);
        let t = now();
        let auth_time = claims["auth_time"].as_i64();
        let amr: Vec<&str> = claims["amr"].as_array().map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
        let problem = if claims["veyns_intent"] != "action" {
            Some("not an approval")
        } else if !amr.contains(&"veyns:palm") {
            Some("not a palm scan")
        } else if claims["veyns_action"]["digest"].as_str() != Some(action_digest(&action.statement, &action.details).as_str()) {
            Some("approves a different action")
        } else if human.is_some_and(|h| h != subject) {
            Some("a different person's palm")
        } else if auth_time.is_none_or(|a| a > t + LEEWAY) {
            Some("scan time is in the future")
        } else if max_age.is_some_and(|m| auth_time.unwrap() < t - m) {
            Some("scan is too old")
        } else if not_before.is_some_and(|n| auth_time.unwrap() < n - LEEWAY) {
            Some("scan predates the request")
        } else {
            None
        };
        if let Some(p) = problem {
            return Err(HttpError::new(401, format!("Palm proof rejected: {p}.")));
        }
        Ok(PalmOut {
            human: subject,
            issuer: claims["iss"].as_str().unwrap_or("").to_string(),
            auth_time: auth_time.unwrap(),
            jti: claims["jti"].as_str().map(String::from),
            claims,
        })
    }
}

/* ---------------------------------------------------------------- requesters */

pub struct Created {
    pub request_id: String,
    pub approval_url: Option<String>,
}

pub struct Polled {
    pub status: String,
    pub decision: Option<String>,
}

/// Asks for a palm scan: through the palm relay (real nodes), or straight at Veyns with
/// the backend secret (tests and local development with the simulated issuer).
pub enum Requester {
    Relay { url: String, http: reqwest::Client },
    Direct { issuer: String, client_id: String, secret: String, http: reqwest::Client, form: Mutex<Option<&'static str>> },
}

fn client(secs: u64) -> reqwest::Client {
    reqwest::Client::builder().timeout(Duration::from_secs(secs)).build().unwrap()
}

impl Requester {
    pub fn relay(url: &str) -> Self {
        Requester::Relay { url: url.trim_end_matches('/').to_string(), http: client(15) }
    }

    pub fn direct(issuer: &str, client_id: &str, secret: &str) -> Self {
        Requester::Direct { issuer: issuer.into(), client_id: client_id.into(), secret: secret.into(), http: client(10), form: Mutex::new(None) }
    }

    async fn relay_call(http: &reqwest::Client, url: &str, path: &str, body: Value) -> Result<Value, HttpError> {
        let res = http.post(format!("{url}{path}")).json(&body).send().await.map_err(|_| HttpError::new(502, "The palm relay is not reachable."))?;
        let status = res.status().as_u16();
        let out: Value = res.json().await.unwrap_or(json!({}));
        if !(200..300).contains(&status) {
            let msg = out["error"].as_str().map(String::from).unwrap_or(format!("Relay returned {status}."));
            return Err(HttpError::new(if status == 400 { 400 } else { 502 }, msg));
        }
        Ok(out)
    }

    async fn backend(http: &reqwest::Client, issuer: &str, client_id: &str, secret: &str, path: &str, body: Option<Value>, key: Option<&str>) -> Result<Value, HttpError> {
        let mut req = match &body {
            Some(b) => http.post(format!("{issuer}{path}")).json(b),
            None => http.get(format!("{issuer}{path}")),
        };
        req = req.basic_auth(client_id, Some(secret));
        if let Some(k) = key {
            req = req.header("idempotency-key", k);
        }
        let res = req.send().await.map_err(|_| HttpError::new(502, "Veyns is not reachable right now."))?;
        let status = res.status().as_u16();
        let out: Value = res.json().await.unwrap_or(json!({}));
        if status == 401 {
            return Err(HttpError::new(502, "Veyns rejected the backend credential."));
        }
        if !(200..300).contains(&status) {
            let msg = out["error_description"].as_str().or(out["error"].as_str()).map(String::from).unwrap_or(format!("Veyns returned {status}."));
            return Err(HttpError::new(if status >= 500 { 502 } else { 400 }, msg));
        }
        Ok(out)
    }

    pub async fn request(&self, human: &str, action: &Action, key: &str, expires_in: i64) -> Result<Created, HttpError> {
        match self {
            Requester::Relay { url, http } => {
                let out = Self::relay_call(http, url, "/api/palm/request", json!({
                    "human": human, "statement": action.statement, "details": action.details, "key": key, "expiresIn": expires_in,
                })).await?;
                Ok(Created {
                    request_id: out["requestId"].as_str().unwrap_or("").to_string(),
                    approval_url: out["approvalUrl"].as_str().map(String::from),
                })
            }
            Requester::Direct { issuer, client_id, secret, http, form } => {
                // The subject is tried in the documented pairwise form, then bare.
                let known = *form.lock().unwrap();
                let forms = [("pairwise", format!("pairwise:{client_id}:{human}"), key.to_string()), ("plain", human.to_string(), format!("{key}-plain"))];
                let mut refusals = vec![];
                for (name, subject, k) in forms.iter().filter(|f| known.is_none_or(|n| n == f.0)) {
                    let body = json!({ "subject": subject, "idempotency_key": k, "expires_in": expires_in, "action": { "statement": action.statement, "details": action.details } });
                    match Self::backend(http, issuer, client_id, secret, "/v1/approvals", Some(body), Some(k)).await {
                        Ok(out) => {
                            *form.lock().unwrap() = Some(name);
                            return Ok(Created {
                                request_id: out["request_id"].as_str().unwrap_or("").to_string(),
                                approval_url: out["approval_url"].as_str().map(String::from),
                            });
                        }
                        Err(e) if e.status == 400 => refusals.push(format!("{name}: {}", e.message)),
                        Err(e) => return Err(e),
                    }
                }
                *form.lock().unwrap() = None;
                Err(HttpError::new(400, format!("Veyns refused the palm request. {}", refusals.join(" / "))))
            }
        }
    }

    pub async fn poll(&self, request_id: &str) -> Result<Polled, HttpError> {
        let out = match self {
            Requester::Relay { url, http } => Self::relay_call(http, url, "/api/palm/status", json!({ "requestId": request_id })).await?,
            Requester::Direct { issuer, client_id, secret, http, .. } => {
                Self::backend(http, issuer, client_id, secret, &format!("/v1/approvals/{request_id}"), None, None).await?
            }
        };
        Ok(Polled { status: out["status"].as_str().unwrap_or("").to_string(), decision: out["decision"].as_str().map(String::from) })
    }

    pub async fn cancel(&self, request_id: &str) {
        let _ = match self {
            Requester::Relay { url, http } => Self::relay_call(http, url, "/api/palm/cancel", json!({ "requestId": request_id })).await,
            Requester::Direct { issuer, client_id, secret, http, .. } => {
                Self::backend(http, issuer, client_id, secret, &format!("/v1/approvals/{request_id}/cancel"), Some(json!({})), None).await
            }
        };
    }
}
