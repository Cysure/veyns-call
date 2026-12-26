//! A card is a person's public identity on the network: a name, an avatar, an ML-DSA-65
//! key, and the palm proof that binds that key to one Veyns human. Nobody gets a card
//! without scanning a palm, and the card is useless without the matching secret key.

use crate::actions::Action;
use crate::palm::{HttpError, PalmOut, Verifier};
use crate::pq::{fingerprint, hex, identity_id, sha256, sign, verify, Keys};
use serde_json::{json, Value};

const MAX_AVATAR: usize = 96 * 1024;

pub fn avatar_hash(avatar: &str) -> String {
    hex(sha256(avatar.as_bytes()))
}

pub fn profile_hash(name: &str, handle: &str, avatar: &str) -> String {
    hex(sha256(format!("{name}\n{handle}\n{}", avatar_hash(avatar)).as_bytes()))
}

/// What the person approves with their palm when they create their identity. Everything
/// sent to Veyns is opaque: the palm service learns that someone bound a key, never their
/// name or picture (those are hashed into `profile`).
pub fn enroll_action(name: &str, handle: &str, sig_pub: &str, avatar: &str, created_at: i64) -> Action {
    Action {
        statement: format!("Bind my palm to Veyns Call identity {}", fingerprint(sig_pub)),
        details: json!({
            "app": "veyns-call", "kind": "enroll", "identity": identity_id(sig_pub),
            "profile": profile_hash(name, handle, avatar), "createdAt": created_at,
        }),
    }
}

/// Usernames: what people search for. Lowercase letters, digits and underscore, 3 to 20.
pub fn handle_ok(handle: &str) -> bool {
    (3..=20).contains(&handle.len()) && handle.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

pub fn normalize_handle(raw: &str) -> String {
    let t = raw.trim();
    t.strip_prefix('@').unwrap_or(t).to_lowercase()
}

fn js_len(s: &str) -> usize {
    s.encode_utf16().count()
}

pub fn check_profile(name: Option<&str>, handle: Option<&str>, avatar: Option<&str>) -> Option<&'static str> {
    if !handle.is_some_and(handle_ok) {
        return Some("Username must be 3 to 20 letters, digits or _.");
    }
    match name {
        Some(n) if !n.trim().is_empty() && js_len(n.trim()) <= 40 => {}
        _ => return Some("Name must be 1 to 40 characters."),
    }
    let Some(avatar) = avatar else { return Some("Avatar must be an image.") };
    let ok = ["png", "jpeg", "webp", "svg+xml"].iter().any(|t| avatar.starts_with(&format!("data:image/{t};base64,")));
    if !ok {
        return Some("Avatar must be an image.");
    }
    if js_len(avatar) > MAX_AVATAR {
        return Some("Avatar is too large.");
    }
    None
}

fn s<'a>(card: &'a Value, key: &str) -> Option<&'a str> {
    card.get(key).and_then(Value::as_str)
}

fn body(card: &Value) -> Value {
    let pick = |k: &str| card.get(k).cloned().unwrap_or(Value::Null);
    json!({
        "v": pick("v"), "name": pick("name"), "handle": pick("handle"), "avatar": pick("avatar"),
        "sigPub": pick("sigPub"), "human": pick("human"), "issuer": pick("issuer"),
        "createdAt": pick("createdAt"), "palm": pick("palm"),
    })
}

#[allow(clippy::too_many_arguments)]
pub fn make_card(keys: &Keys, name: &str, handle: &str, avatar: &str, human: &str, issuer: &str, created_at: i64, palm: &Value) -> Value {
    let mut card = json!({
        "v": 1, "name": name, "handle": handle, "avatar": avatar, "sigPub": keys.sig_pub,
        "human": human, "issuer": issuer, "createdAt": created_at, "palm": palm,
    });
    let sig = sign(&keys.sig_sec, "card", &body(&card));
    card["sig"] = Value::String(sig);
    card
}

pub struct VerifiedCard {
    pub id: String,
    pub fingerprint: String,
    pub palm: PalmOut,
}

/// Full check of someone else's card: self-signature, and a palm proof from a trusted
/// issuer, by the human the card names, approving exactly this key, name and avatar.
pub async fn verify_card(card: &Value, verifier: &Verifier) -> Result<VerifiedCard, HttpError> {
    let bad = |m: &str| HttpError::new(400, m);
    let sig_pub = s(card, "sigPub");
    if card.get("v").and_then(Value::as_i64) != Some(1) || sig_pub.is_none() {
        return Err(bad("Not a Veyns Call card."));
    }
    let sig_pub = sig_pub.unwrap();
    if let Some(problem) = check_profile(s(card, "name"), s(card, "handle"), s(card, "avatar")) {
        return Err(bad(problem));
    }
    if !verify(sig_pub, "card", &body(card), s(card, "sig").unwrap_or("")) {
        return Err(bad("The card signature does not verify."));
    }
    let created_at = card.get("createdAt").and_then(Value::as_i64).unwrap_or(0);
    let action = enroll_action(s(card, "name").unwrap(), s(card, "handle").unwrap(), sig_pub, s(card, "avatar").unwrap(), created_at);
    let human = s(card, "human").unwrap_or("");
    let palm = verifier.verify_palm(card.get("palm").unwrap_or(&Value::Null), &action, Some(human), None, None).await?;
    if Some(palm.issuer.as_str()) != s(card, "issuer") {
        return Err(bad("The card names a different palm issuer."));
    }
    Ok(VerifiedCard { id: identity_id(sig_pub), fingerprint: fingerprint(sig_pub), palm })
}

/// The part of a card that is safe and useful to show in the UI.
pub fn card_view(card: &Value) -> Value {
    let sig_pub = s(card, "sigPub").unwrap_or("");
    json!({
        "id": identity_id(sig_pub), "name": card.get("name"), "handle": card.get("handle"),
        "avatar": card.get("avatar"), "fingerprint": fingerprint(sig_pub), "human": card.get("human"),
        "createdAt": card.get("createdAt"),
    })
}
