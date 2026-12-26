//! Post-quantum primitives, byte compatible with the old engine's src/pq.js.
//!
//! Identity: ML-DSA-65 (FIPS 204). Every message that matters is signed with it.
//! Sessions: hybrid ML-KEM-768 (FIPS 203) + X25519, bound to the libp2p connection.
//! Frames: AES-256-GCM with a per-direction counter nonce.

use aes_gcm::aead::{Aead, KeyInit as _};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Result};
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use hkdf::Hkdf;
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Signature, SigningKey, VerifyingKey};
use ml_kem::{Decapsulate, KeyExport, MlKem768};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

pub const DOMAIN: &str = "VEYNS-CALL-V1";

pub fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Lenient like Node's base64url decoder: padding is optional.
pub fn unb64(text: &str) -> Result<Vec<u8>> {
    let t = text.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(t)
        .or_else(|_| URL_SAFE.decode(text))
        .map_err(|_| anyhow!("bad base64"))
}

pub fn sha256(data: impl AsRef<[u8]>) -> [u8; 32] {
    Sha256::digest(data.as_ref()).into()
}

pub fn hex(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out).expect("system randomness");
    out
}

pub fn random_vec(n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    getrandom::getrandom(&mut out).expect("system randomness");
    out
}

pub fn random_id(bytes: usize) -> String {
    b64(random_vec(bytes))
}

/// Canonical JSON: keys sorted recursively, arrays in order, no whitespace. Same rule as Veyns.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            // JavaScript sorts keys by UTF-16 code units; for the ASCII keys used here that equals byte order.
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).unwrap());
                out.push(':');
                write_canonical(&map[*key], out);
            }
            out.push('}');
        }
        other => out.push_str(&serde_json::to_string(other).unwrap()),
    }
}

fn signable(context: &str, payload: &Value) -> Vec<u8> {
    format!("{DOMAIN}/{context}\n{}", canonical_json(payload)).into_bytes()
}

fn hkdf32(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut okm = vec![0u8; len];
    Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, &mut okm).expect("hkdf length");
    okm
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct Keys {
    #[serde(rename = "sigPub")]
    pub sig_pub: String,
    /// The expanded FIPS 204 secret key (4032 bytes), the same form the old engine stored.
    #[serde(rename = "sigSec")]
    pub sig_sec: String,
}

/// A new ML-DSA-65 identity. The 32-byte keygen seed always includes fresh system
/// randomness; `extra_entropy` (the secret-avatar seed) is mixed in through HKDF, so it
/// can only add strength, never replace the system randomness.
pub fn new_identity_keys(extra_entropy: &[u8]) -> Keys {
    let mut ikm = random_vec(32);
    ikm.extend_from_slice(extra_entropy);
    let mut seed = hkdf32(&ikm, DOMAIN.as_bytes(), format!("{DOMAIN}/identity-key").as_bytes(), 32);
    ikm.zeroize();
    let keys = keys_from_seed(&seed);
    seed.zeroize();
    keys
}

pub fn keys_from_seed(seed: &[u8]) -> Keys {
    let xi = ml_dsa::B32::try_from(seed).expect("32-byte seed");
    let sk = SigningKey::<MlDsa65>::from_seed(&xi);
    #[allow(deprecated)]
    let expanded = sk.expanded_key().to_expanded();
    Keys { sig_pub: b64(ml_dsa::signature::Keypair::verifying_key(&sk).encode()), sig_sec: b64(expanded) }
}

/// Short, human-checkable fingerprint of an ML-DSA public key, e.g. "7KQ2-M9XA-...".
pub fn fingerprint(sig_pub: &str) -> String {
    const ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let hash = sha256(unb64(sig_pub).unwrap_or_default());
    let mut out = String::new();
    for i in 0..16 {
        out.push(ALPHABET[(hash[i] % 32) as usize] as char);
        if i % 4 == 3 && i < 15 {
            out.push('-');
        }
    }
    out
}

/// The stable ID of a person on the network: SHA-256 of their ML-DSA public key.
pub fn identity_id(sig_pub: &str) -> String {
    hex(sha256(unb64(sig_pub).unwrap_or_default()))
}

fn signing_key(sig_sec: &str) -> Result<ExpandedSigningKey<MlDsa65>> {
    let bytes = unb64(sig_sec)?;
    let enc = ml_dsa::ExpandedSigningKeyBytes::<MlDsa65>::try_from(bytes.as_slice()).map_err(|_| anyhow!("bad secret key"))?;
    #[allow(deprecated)]
    Ok(ExpandedSigningKey::<MlDsa65>::from_expanded(&enc))
}

/// Pure ML-DSA with an empty context and hedged randomness, as noble signs by default.
pub fn sign_bytes(sig_sec: &str, message: &[u8]) -> Result<String> {
    let sk = signing_key(sig_sec)?;
    let rnd = ml_dsa::B32::from(random_bytes::<32>());
    let sig = sk.sign_internal(&[&[0u8, 0u8], message], &rnd);
    Ok(b64(sig.encode()))
}

pub fn sign(sig_sec: &str, context: &str, payload: &Value) -> String {
    sign_bytes(sig_sec, &signable(context, payload)).expect("own secret key is valid")
}

pub fn verify_bytes(sig_pub: &str, message: &[u8], signature: &str) -> bool {
    let check = || -> Option<bool> {
        let pk = unb64(sig_pub).ok()?;
        let pk = EncodedVerifyingKey::<MlDsa65>::try_from(pk.as_slice()).ok()?;
        let vk = VerifyingKey::<MlDsa65>::decode(&pk);
        let sig = unb64(signature).ok()?;
        let sig = ml_dsa::EncodedSignature::<MlDsa65>::try_from(sig.as_slice()).ok()?;
        let sig = Signature::<MlDsa65>::decode(&sig)?;
        Some(vk.verify_with_context(message, &[], &sig))
    };
    check().unwrap_or(false)
}

pub fn verify(sig_pub: &str, context: &str, payload: &Value, signature: &str) -> bool {
    verify_bytes(sig_pub, &signable(context, payload), signature)
}

/* ------------------------------------------------------- hybrid session */

/// Fresh per-connection key material: nothing here outlives the connection.
pub struct Ephemeral {
    pub kem_pub: Vec<u8>,
    kem: ml_kem::DecapsulationKey<MlKem768>,
    dh_sec: x25519_dalek::StaticSecret,
    pub dh_pub: [u8; 32],
}

pub fn ephemeral() -> Ephemeral {
    let seed = ml_kem::Seed::from(random_bytes::<64>());
    let kem = ml_kem::DecapsulationKey::<MlKem768>::from_seed(seed);
    let kem_pub = kem.encapsulation_key().to_bytes().to_vec();
    let dh_sec = x25519_dalek::StaticSecret::from(random_bytes::<32>());
    let dh_pub = x25519_dalek::PublicKey::from(&dh_sec).to_bytes();
    Ephemeral { kem_pub, kem, dh_sec, dh_pub }
}

impl Ephemeral {
    pub fn decapsulate(&self, ct: &[u8]) -> Result<[u8; 32]> {
        let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ct).map_err(|_| anyhow!("bad ciphertext"))?;
        Ok(self.kem.decapsulate(&ct).into())
    }

    pub fn dh(&self, peer: &[u8]) -> Result<[u8; 32]> {
        let peer: [u8; 32] = peer.try_into().map_err(|_| anyhow!("bad X25519 key"))?;
        let shared = self.dh_sec.diffie_hellman(&x25519_dalek::PublicKey::from(peer));
        if !shared.was_contributory() {
            bail!("weak X25519 key");
        }
        Ok(shared.to_bytes())
    }
}

/// Returns (ciphertext, shared secret).
pub fn encapsulate(kem_pub: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    let key = ml_kem::Key::<ml_kem::EncapsulationKey<MlKem768>>::try_from(kem_pub).map_err(|_| anyhow!("bad ML-KEM key"))?;
    let ek = ml_kem::EncapsulationKey::<MlKem768>::new(&key).map_err(|_| anyhow!("bad ML-KEM key"))?;
    let m = ml_kem::B32::from(random_bytes::<32>());
    let (ct, shared) = ek.encapsulate_deterministic(&m);
    Ok((ct.to_vec(), shared.into()))
}

pub struct SessionKeys {
    pub send: [u8; 32],
    pub recv: [u8; 32],
}

/// Both sides encapsulate to the other, so each contributes a KEM secret. The two KEM
/// secrets, the X25519 secret and the transcript go through HKDF-SHA-256. Keys are split
/// by role so the two directions never share a key.
pub fn derive_session_keys(mine_kem: &[u8], theirs_kem: &[u8], dh_shared: &[u8], transcript: &[u8], i_am_low: bool) -> SessionKeys {
    let (low, high) = if i_am_low { (mine_kem, theirs_kem) } else { (theirs_kem, mine_kem) };
    let mut ikm = [low, high, dh_shared].concat();
    let mut okm = hkdf32(&ikm, &sha256(transcript), format!("{DOMAIN}/session").as_bytes(), 64);
    ikm.zeroize();
    let mut low_to_high = [0u8; 32];
    let mut high_to_low = [0u8; 32];
    low_to_high.copy_from_slice(&okm[..32]);
    high_to_low.copy_from_slice(&okm[32..]);
    okm.zeroize();
    if i_am_low {
        SessionKeys { send: low_to_high, recv: high_to_low }
    } else {
        SessionKeys { send: high_to_low, recv: low_to_high }
    }
}

/// AES-256-GCM, 96-bit nonce = 32 zero bits + 64-bit counter. Counters never repeat within a key.
pub struct FrameCipher {
    cipher: Aes256Gcm,
    counter: u64,
}

impl FrameCipher {
    pub fn new(key: &[u8; 32]) -> Self {
        Self { cipher: Aes256Gcm::new_from_slice(key).expect("32-byte key"), counter: 0 }
    }

    fn nonce(&mut self) -> [u8; 12] {
        let mut iv = [0u8; 12];
        iv[4..].copy_from_slice(&self.counter.to_be_bytes());
        self.counter += 1;
        iv
    }

    pub fn seal(&mut self, plain: &[u8]) -> Vec<u8> {
        let iv = self.nonce();
        self.cipher.encrypt(&Nonce::from(iv), plain).expect("encrypt")
    }

    pub fn open(&mut self, sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < 16 {
            bail!("short frame");
        }
        let iv = self.nonce();
        self.cipher.decrypt(&Nonce::from(iv), sealed).map_err(|_| anyhow!("frame did not decrypt"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_json_matches_javascript() {
        let v = json!({"b": [1, "x\n\u{1}\"\\"], "a": {"d": null, "c": true}, "é": 2});
        assert_eq!(canonical_json(&v), "{\"a\":{\"c\":true,\"d\":null},\"b\":[1,\"x\\n\\u0001\\\"\\\\\"],\"é\":2}");
    }

    #[test]
    fn sign_and_verify() {
        let k = new_identity_keys(&[7u8; 32]);
        let s = sign(&k.sig_sec, "card", &json!({"x": 1}));
        assert!(verify(&k.sig_pub, "card", &json!({"x": 1}), &s));
        assert!(!verify(&k.sig_pub, "card", &json!({"x": 2}), &s));
        assert!(!verify(&k.sig_pub, "hello", &json!({"x": 1}), &s));
        assert!(fingerprint(&k.sig_pub).len() == 19);
    }

    #[test]
    fn kem_and_frames() {
        let a = ephemeral();
        let (ct, k1) = encapsulate(&a.kem_pub).unwrap();
        assert_eq!(a.decapsulate(&ct).unwrap(), k1);
        let mut tx = FrameCipher::new(&k1);
        let mut rx = FrameCipher::new(&k1);
        let sealed = tx.seal(b"hello");
        assert_eq!(rx.open(&sealed).unwrap(), b"hello");
        assert!(rx.open(&tx.seal(b"x")[..10]).is_err());
    }
}
