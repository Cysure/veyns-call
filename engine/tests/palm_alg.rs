//! Port of test/palm-alg.test.js: the token algorithm is pinned per Veyns client.
use ml_dsa::{MlDsa44, SigningKey};
use p256::ecdsa::signature::Signer;
use palmwire_engine::actions::Action;
use palmwire_engine::palm::{action_digest, now, Alg, JwksSource, Verifier};
use palmwire_engine::pq::{b64, random_bytes};
use serde_json::{json, Value};

const ISS: &str = "https://uae.id.veyns.io";
const CLIENT: &str = "vc_test";

struct Keys {
    pq: SigningKey<MlDsa44>,
    ec: p256::ecdsa::SigningKey,
}

fn keys() -> Keys {
    Keys {
        pq: SigningKey::<MlDsa44>::from_seed(&ml_dsa::B32::from(random_bytes::<32>())),
        ec: p256::ecdsa::SigningKey::from_slice(&random_bytes::<32>()).unwrap(),
    }
}

fn jwks(k: &Keys) -> Value {
    let p = k.ec.verifying_key().to_encoded_point(false);
    let pq_pub = ml_dsa::signature::Keypair::verifying_key(&k.pq).encode();
    json!({ "keys": [
        { "kty": "AKP", "alg": "ML-DSA-44", "kid": "pq1", "pub": b64(pq_pub) },
        { "kty": "EC", "crv": "P-256", "x": b64(p.x().unwrap()), "y": b64(p.y().unwrap()), "alg": "ES256", "kid": "ec1" },
    ] })
}

fn action() -> Action {
    Action { statement: "Start a call on Veyns Call".into(), details: json!({ "app": "veyns-call", "kind": "call" }) }
}

fn claims() -> Value {
    let a = action();
    let n = now();
    json!({
        "iss": ISS, "aud": [CLIENT], "sub": format!("pairwise:{CLIENT}:human-1"), "iat": n, "exp": n + 120, "auth_time": n,
        "veyns_intent": "action", "amr": ["veyns:palm"], "veyns_action": { "digest": action_digest(&a.statement, &a.details) },
    })
}

fn pq_token(k: &Keys, c: &Value) -> String {
    let head = b64(json!({ "alg": "ML-DSA-44", "kid": "pq1", "typ": "JWT" }).to_string());
    let body = b64(c.to_string());
    let msg = format!("{head}.{body}");
    let sig = k.pq.expanded_key().sign_internal(&[&[0u8, 0u8], msg.as_bytes()], &ml_dsa::B32::from(random_bytes::<32>()));
    format!("{msg}.{}", b64(sig.encode()))
}

fn ec_token(k: &Keys, c: &Value) -> String {
    let head = b64(json!({ "alg": "ES256", "kid": "ec1", "typ": "JWT" }).to_string());
    let body = b64(c.to_string());
    let msg = format!("{head}.{body}");
    let sig: p256::ecdsa::Signature = k.ec.sign(msg.as_bytes());
    format!("{msg}.{}", b64(sig.to_bytes()))
}

fn pinned(k: &Keys, alg: Alg) -> Verifier {
    Verifier::new(ISS, CLIENT, alg, JwksSource::Static(jwks(k)))
}

#[tokio::test]
async fn an_ml_dsa_44_palm_proof_verifies_with_an_array_audience_and_a_pairwise_subject() {
    let k = keys();
    let out = pinned(&k, Alg::MlDsa44).verify_palm(&json!({ "decision": pq_token(&k, &claims()) }), &action(), Some("human-1"), Some(60), None).await.unwrap();
    assert_eq!(out.human, "human-1");
}

#[tokio::test]
async fn a_client_pinned_to_ml_dsa_44_refuses_an_es256_token_and_the_reverse() {
    let k = keys();
    let e = pinned(&k, Alg::MlDsa44).verify_palm(&json!({ "decision": ec_token(&k, &claims()) }), &action(), None, None, None).await.unwrap_err();
    assert!(e.message.contains("expected ML-DSA-44"), "{e}");
    let e = pinned(&k, Alg::Es256).verify_palm(&json!({ "decision": pq_token(&k, &claims()) }), &action(), None, None, None).await.unwrap_err();
    assert!(e.message.contains("expected ES256"), "{e}");
}

#[tokio::test]
async fn a_tampered_ml_dsa_44_token_is_refused() {
    let k = keys();
    let t = pq_token(&k, &claims());
    let parts: Vec<&str> = t.split('.').collect();
    let mut c = claims();
    c["sub"] = json!(format!("pairwise:{CLIENT}:someone-else"));
    let forged = format!("{}.{}.{}", parts[0], b64(c.to_string()), parts[2]);
    let e = pinned(&k, Alg::MlDsa44).verify_palm(&json!({ "decision": forged }), &action(), None, None, None).await.unwrap_err();
    assert!(e.message.contains("did not verify"), "{e}");
}

#[tokio::test]
async fn a_token_for_another_app_is_refused() {
    let k = keys();
    let mut c = claims();
    c["aud"] = json!(["vc_other"]);
    let e = pinned(&k, Alg::MlDsa44).verify_palm(&json!({ "decision": pq_token(&k, &c) }), &action(), None, None, None).await.unwrap_err();
    assert!(e.message.contains("different app"), "{e}");
}

#[tokio::test]
async fn an_es256_proof_verifies_and_an_old_one_is_refused() {
    let k = keys();
    let v = pinned(&k, Alg::Es256);
    v.verify_palm(&json!({ "decision": ec_token(&k, &claims()) }), &action(), Some("human-1"), Some(60), None).await.unwrap();
    let mut c = claims();
    c["auth_time"] = json!(now() - 600);
    let e = v.verify_palm(&json!({ "decision": ec_token(&k, &c) }), &action(), Some("human-1"), Some(60), None).await.unwrap_err();
    assert!(e.message.contains("too old"), "{e}");
}
