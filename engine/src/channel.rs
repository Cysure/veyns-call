//! A post-quantum channel over one libp2p stream.
//!
//! libp2p already encrypts the QUIC connection with TLS 1.3 (X25519). That is not quantum
//! safe, so this layer runs its own hybrid handshake inside it and encrypts every frame
//! again with keys from ML-KEM-768 + X25519. The handshake is bound to the two libp2p peer
//! IDs of the connection, so the two layers cannot be split apart and relayed.
//!
//!   1. both sides send HELLO: card + ephemeral ML-KEM and X25519 keys, ML-DSA signed
//!   2. both sides send KEM:   a ciphertext encapsulated to the other's ML-KEM key, signed
//!   3. both derive keys; every later frame is AES-256-GCM sealed
//!
//! Frames on the wire: 4-byte big-endian length, then the body.
//! Sealed bodies: 1 type byte (0 = JSON, 1 = media), then the payload.

use crate::pq::{self, b64, canonical_json, identity_id, sha256, unb64, FrameCipher, Keys};
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

pub const MAX_FRAME: usize = 4 * 1024 * 1024;
const HANDSHAKE: Duration = Duration::from_secs(15);

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, body: &[u8]) -> std::io::Result<()> {
    w.write_all(&(body.len() as u32).to_be_bytes()).await?;
    w.write_all(body).await?;
    w.flush().await
}

async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    let mut head = [0u8; 4];
    r.read_exact(&mut head).await?;
    let len = u32::from_be_bytes(head) as usize;
    if len > MAX_FRAME {
        bail!("frame too large");
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok(body)
}

fn hello_signed(h: &Value, bind: &str) -> Value {
    json!({
        "kemPub": h["kemPub"], "dhPub": h["dhPub"], "bind": bind,
        "card": identity_id(h["card"]["sigPub"].as_str().unwrap_or("")),
    })
}

pub struct Ready<S> {
    pub stream: S,
    pub peer_card: Value,
    pub peer_id: String,
    pub transcript_hash: [u8; 32],
    tx: FrameCipher,
    rx: FrameCipher,
}

/// Runs the hybrid handshake. `binding` ties it to the transport connection.
pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(stream: S, keys: &Keys, card: &Value, binding: &[u8]) -> Result<Ready<S>> {
    tokio::time::timeout(HANDSHAKE, handshake_inner(stream, keys, card, binding))
        .await
        .map_err(|_| anyhow!("handshake timed out"))?
}

async fn handshake_inner<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, keys: &Keys, card: &Value, binding: &[u8]) -> Result<Ready<S>> {
    let my_id = identity_id(&keys.sig_pub);
    let bind = b64(binding);
    let eph = pq::ephemeral();
    let mut my_hello = json!({ "t": "hello", "card": card, "kemPub": b64(&eph.kem_pub), "dhPub": b64(eph.dh_pub) });
    my_hello["sig"] = Value::String(pq::sign(&keys.sig_sec, "hello", &hello_signed(&my_hello, &bind)));
    write_frame(&mut stream, &serde_json::to_vec(&my_hello)?).await?;

    let peer_hello: Value = serde_json::from_slice(&read_frame(&mut stream).await?)?;
    let peer_pub = peer_hello["card"]["sigPub"].as_str().ok_or_else(|| anyhow!("expected hello"))?.to_string();
    if peer_hello["t"] != "hello" {
        bail!("expected hello");
    }
    if !pq::verify(&peer_pub, "hello", &hello_signed(&peer_hello, &bind), peer_hello["sig"].as_str().unwrap_or("")) {
        bail!("hello signature");
    }
    let peer_id = identity_id(&peer_pub);
    if peer_id == my_id {
        bail!("connected to myself");
    }
    let peer_kem_pub = peer_hello["kemPub"].as_str().unwrap_or("").to_string();
    let (ct, mut my_secret) = pq::encapsulate(&unb64(&peer_kem_pub)?)?;
    let mut my_kem = json!({ "t": "kem", "ct": b64(&ct) });
    my_kem["sig"] = Value::String(pq::sign(&keys.sig_sec, "kem", &json!({ "ct": my_kem["ct"], "to": peer_kem_pub, "bind": bind })));
    write_frame(&mut stream, &serde_json::to_vec(&my_kem)?).await?;

    let peer_kem: Value = serde_json::from_slice(&read_frame(&mut stream).await?)?;
    if peer_kem["t"] != "kem" {
        bail!("expected kem");
    }
    if !pq::verify(&peer_pub, "kem", &json!({ "ct": peer_kem["ct"], "to": my_hello["kemPub"], "bind": bind }), peer_kem["sig"].as_str().unwrap_or("")) {
        bail!("kem signature");
    }
    let mut theirs = eph.decapsulate(&unb64(peer_kem["ct"].as_str().unwrap_or(""))?)?;
    let i_am_low = my_id < peer_id;
    let (low_hello, high_hello, low_kem, high_kem) =
        if i_am_low { (&my_hello, &peer_hello, &my_kem, &peer_kem) } else { (&peer_hello, &my_hello, &peer_kem, &my_kem) };
    let transcript = canonical_json(&json!({
        "bind": bind,
        "low": { "hello": hello_signed(low_hello, &bind), "ct": low_kem["ct"] },
        "high": { "hello": hello_signed(high_hello, &bind), "ct": high_kem["ct"] },
    }));
    let mut dh = eph.dh(&unb64(peer_hello["dhPub"].as_str().unwrap_or(""))?)?;
    let session = pq::derive_session_keys(&my_secret, &theirs, &dh, transcript.as_bytes(), i_am_low);
    // Ephemeral secrets are no longer needed: drop them so a later memory read gets nothing.
    use zeroize::Zeroize;
    my_secret.zeroize();
    theirs.zeroize();
    dh.zeroize();
    drop(eph);
    Ok(Ready {
        stream,
        peer_card: peer_hello["card"].clone(),
        peer_id,
        transcript_hash: sha256(transcript.as_bytes()),
        tx: FrameCipher::new(&session.send),
        rx: FrameCipher::new(&session.recv),
    })
}

#[derive(Debug)]
pub enum Incoming {
    Message(Value),
    Media(Vec<u8>),
    Closed(String),
}

#[derive(Debug)]
enum Outgoing {
    Json(Value),
    Media(Vec<u8>),
    Close(String),
}

/// A live channel. Cloning is cheap; every clone writes to the same peer.
#[derive(Clone)]
pub struct Channel {
    pub peer_card: Value,
    pub peer_id: String,
    pub transcript_hash: [u8; 32],
    /// A process-unique number, to tell two channels to the same peer apart.
    pub serial: u64,
    out: mpsc::UnboundedSender<Outgoing>,
}

impl std::fmt::Debug for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Channel({}, #{})", &self.peer_id[..8], self.serial)
    }
}

impl PartialEq for Channel {
    fn eq(&self, other: &Self) -> bool {
        self.serial == other.serial
    }
}

static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl Channel {
    pub fn send(&self, message: Value) {
        let _ = self.out.send(Outgoing::Json(message));
    }

    pub fn send_media(&self, chunk: Vec<u8>) {
        let _ = self.out.send(Outgoing::Media(chunk));
    }

    pub fn close(&self, reason: &str) {
        let _ = self.out.send(Outgoing::Close(reason.to_string()));
    }

    pub fn is_open(&self) -> bool {
        !self.out.is_closed()
    }

    /// Starts the reader and writer for a finished handshake. Events arrive on the returned receiver.
    pub fn start<S: AsyncRead + AsyncWrite + Send + 'static>(ready: Ready<S>) -> (Channel, mpsc::UnboundedReceiver<Incoming>) {
        let Ready { stream, peer_card, peer_id, transcript_hash, mut tx, mut rx } = ready;
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Outgoing>();
        let (in_tx, in_rx) = mpsc::unbounded_channel::<Incoming>();
        let reason = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));

        let in_tx2 = in_tx.clone();
        let reason2 = reason.clone();
        let read_task = tokio::spawn(async move {
            let why = loop {
                let frame = match read_frame(&mut reader).await {
                    Ok(f) => f,
                    Err(e) => break if e.to_string() == "frame too large" { e.to_string() } else { "disconnected".into() },
                };
                let plain = match rx.open(&frame) {
                    Ok(p) => p,
                    Err(e) => break format!("protocol error: {e}"),
                };
                let event = match plain.first() {
                    Some(0) => match serde_json::from_slice(&plain[1..]) {
                        Ok(v) => Incoming::Message(v),
                        Err(_) => break "protocol error: bad json".into(),
                    },
                    Some(1) => Incoming::Media(plain[1..].to_vec()),
                    _ => continue,
                };
                if in_tx2.send(event).is_err() {
                    break "closed".into();
                }
            };
            let r = reason2.lock().unwrap().clone().unwrap_or(why);
            let _ = in_tx2.send(Incoming::Closed(r));
        });

        tokio::spawn(async move {
            while let Some(item) = out_rx.recv().await {
                let plain = match item {
                    Outgoing::Json(v) => [vec![0u8], serde_json::to_vec(&v).unwrap()].concat(),
                    Outgoing::Media(m) => [vec![1u8], m].concat(),
                    Outgoing::Close(why) => {
                        reason.lock().unwrap().get_or_insert(why);
                        break;
                    }
                };
                if write_frame(&mut writer, &tx.seal(&plain)).await.is_err() {
                    break;
                }
            }
            out_rx.close();
            let _ = writer.shutdown().await;
            // Give the reader a moment to see the end of the stream, then stop it.
            tokio::time::sleep(Duration::from_millis(200)).await;
            if !read_task.is_finished() {
                read_task.abort();
                let r = reason.lock().unwrap().clone().unwrap_or_else(|| "closed".into());
                let _ = in_tx.send(Incoming::Closed(r));
            }
        });

        let ch = Channel { peer_card, peer_id, transcript_hash, serial: SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed), out: out_tx };
        (ch, in_rx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Two channels back to back through a tap that records every byte on the wire.
    #[tokio::test]
    async fn the_channel_is_quantum_safe_and_bound_to_the_connection() {
        let (a, a_wire) = tokio::io::duplex(1 << 20);
        let (b, b_wire) = tokio::io::duplex(1 << 20);
        let tapped = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let (mut ar, mut aw) = tokio::io::split(a_wire);
        let (mut br, mut bw) = tokio::io::split(b_wire);
        let t = tapped.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            while let Ok(n) = ar.read(&mut buf).await {
                if n == 0 { break; }
                t.lock().unwrap().extend_from_slice(&buf[..n]);
                if bw.write_all(&buf[..n]).await.is_err() { break; }
            }
        });
        tokio::spawn(async move { let _ = tokio::io::copy(&mut br, &mut aw).await; });

        let k1 = pq::new_identity_keys(&[]);
        let k2 = pq::new_identity_keys(&[]);
        let bind = [9u8; 32];
        let c1 = json!({ "sigPub": k1.sig_pub });
        let c2 = json!({ "sigPub": k2.sig_pub });
        let (r1, r2) = tokio::join!(handshake(a, &k1, &c1, &bind), handshake(b, &k2, &c2, &bind));
        let (r1, r2) = (r1.unwrap(), r2.unwrap());
        assert_eq!(r1.transcript_hash, r2.transcript_hash);
        let (ch1, _in1) = Channel::start(r1);
        let (_ch2, mut in2) = Channel::start(r2);
        ch1.send(json!({ "secret": "meet at noon" }));
        match in2.recv().await.unwrap() {
            Incoming::Message(v) => assert_eq!(v, json!({ "secret": "meet at noon" })),
            other => panic!("{other:?}"),
        }
        let wire = tapped.lock().unwrap().clone();
        assert!(!wire.windows(12).any(|w| w == b"meet at noon"), "plaintext never on the wire");
    }

    #[tokio::test]
    async fn a_different_binding_fails_the_handshake() {
        let (a, b) = tokio::io::duplex(1 << 20);
        let k1 = pq::new_identity_keys(&[]);
        let k2 = pq::new_identity_keys(&[]);
        let (c1, c2) = (json!({ "sigPub": k1.sig_pub }), json!({ "sigPub": k2.sig_pub }));
        let (r1, r2) = tokio::join!(handshake(a, &k1, &c1, &[1u8; 32]), handshake(b, &k2, &c2, &[2u8; 32]));
        assert!(r1.is_err() && r2.is_err());
    }
}
