//! The exact actions people approve with their palm.
//!
//! Privacy rule: the palm service sees every statement and details object, so neither may
//! name who is calling whom. Each action carries only a digest of the real content; the
//! peers recompute that digest from the call they actually hold.

use crate::pq::{canonical_json, hex, sha256};
use serde_json::{json, Map, Value};

/// Max age of a palm scan that starts, answers or re-confirms a call.
pub const CALL_SCAN_SECONDS: i64 = 180;
/// How long the other side has to answer a presence check before the call ends.
pub const PRESENCE_SECONDS: i64 = 120;

#[derive(Clone, Debug)]
pub struct Action {
    pub statement: String,
    pub details: Value,
}

fn digest(kind: &str, content: &Value) -> String {
    let mut map = Map::new();
    map.insert("kind".into(), Value::String(kind.into()));
    if let Value::Object(fields) = content {
        for (k, v) in fields {
            map.insert(k.clone(), v.clone());
        }
    }
    hex(sha256(canonical_json(&Value::Object(map))))
}

fn action(statement: &str, kind: &str, content: &Value) -> Action {
    Action {
        statement: statement.into(),
        details: json!({ "app": "veyns-call", "kind": kind, "ref": digest(kind, content) }),
    }
}

pub fn invite_action(invite_id: &str, inviter: &str, expires_at: i64) -> Action {
    action("Invite a new person to Veyns Call", "invite", &json!({ "inviteId": invite_id, "inviter": inviter, "expiresAt": expires_at }))
}

pub fn call_action(offer: &Value) -> Action {
    action("Start a call on Veyns Call", "call", offer)
}

pub fn answer_action(offer: &Value) -> Action {
    action("Answer a call on Veyns Call", "answer", offer)
}

/// Connecting by username: the requester and the accepter each scan their palm.
pub fn connect_action(step: &str, from: &str, to: &str, nonce: &str) -> Action {
    let kind = format!("connect-{step}");
    let statement = if step == "request" { "Ask to connect with someone on Veyns Call" } else { "Accept a new contact on Veyns Call" };
    action(statement, &kind, &json!({ "from": from, "to": to, "nonce": nonce }))
}

pub fn presence_action(call_id: &str, nonce: &str, from: &str, to: &str) -> Action {
    action("Confirm I am still the person on this Veyns Call", "presence", &json!({ "callId": call_id, "nonce": nonce, "from": from, "to": to }))
}
