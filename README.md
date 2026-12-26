# Veyns Call

**Post-quantum, peer-to-peer voice and video calls between palm-verified humans.**

Veyns Call puts a person, not a device or an account, behind every call. Each identity is bound to a Veyns palm vein scan. Starting a call, answering it and proving presence mid-call each need a fresh palm scan, and the other party's device checks that scan independently. Calls travel directly between devices, encrypted with NIST post-quantum cryptography. No server can see, record or reconstruct them.

## Capabilities

- **Human-bound identities.** Each person holds an ML-DSA-65 (FIPS 204) key. A Veyns palm scan binds that key to them, and one palm can hold only one identity.
- **Palm to call, palm to answer.** The caller's device attaches a palm proof bound to that exact call. The receiver verifies it before anything rings, and the answer is gated the same way in reverse.
- **Presence challenges.** Either side can demand a fresh palm scan during a call. If no valid scan arrives in time, the call ends.
- **Username discovery.** People find each other by username on the peer-to-peer network. Connecting takes a palm-signed request and a palm-signed acceptance. Palm-signed, single-use invites are also supported.
- **Secret avatar.** At setup, each person generates a private avatar from 256 bits of their own input plus system randomness. Its seed strengthens their key. It is shown only on their own device, and it appears on every palm request so a spoofed page can be spotted.
- **Metadata-minimal palm requests.** The palm service sees generic wording plus a hash, never who is calling whom.

## Architecture

```
  Device A                                               Device B
 ┌──────────────────────────┐                     ┌──────────────────────────┐
 │ UI (localhost only)      │                     │ UI (localhost only)      │
 │ Node                     │  Hyperswarm / UDP   │ Node                     │
 │  · ML-DSA-65 identity    │◄═══════════════════►│  · ML-DSA-65 identity    │
 │  · PQ channel            │  Noise + hybrid PQ  │  · PQ channel            │
 │  · call & palm gates     │                     │  · call & palm gates     │
 └────────────┬─────────────┘                     └────────────┬─────────────┘
              │ palm request / status                          │
              ▼                                                ▼
        ┌───────────────────────── Palm relay ─────────────────────────┐
        │ Holds the Veyns app credential. Creates, polls and cancels    │
        │ Veyns Call palm requests only. Never sees keys, calls, media. │
        └───────────────────────────────┬───────────────────────────────┘
                                        ▼
                                 Veyns palm service
                        (ES256-signed decisions, public JWKS)
```

**Network.** Hyperswarm and HyperDHT handle peer discovery, UDP hole-punching and a Noise-encrypted transport. Each node announces an inbox topic derived from its public key, plus a topic for its username.

**Post-quantum channel.** Inside the Noise transport, every connection runs its own handshake:
1. Each side sends a hello carrying its palm-bound card and ephemeral ML-KEM-768 and X25519 keys, signed with ML-DSA-65 and bound to the Noise handshake hash.
2. Each side encapsulates to the other's ML-KEM key, and signs the ciphertext.
3. Both KEM secrets and the X25519 secret are combined with HKDF-SHA-256 over the full transcript. This gives separate keys for each direction.
4. Every frame is sealed with AES-256-GCM using counter nonces.

Breaking a session requires breaking both ML-KEM-768 and X25519. Ephemeral secrets are wiped once keys are derived.

**Palm proofs.** A palm proof is the decision token the Veyns service signs. Every node verifies it against the Veyns public keys, checking:
- the issuer and app;
- that the method was a palm scan;
- that the action digest matches this exact call, answer, connection or presence check;
- that the subject is the identity's enrolled palm;
- that the scan is fresh;
- that the proof hasn't been used before.

The relay cannot forge or alter a proof.

**Media.** The browser captures audio and video (WebM, VP8/Opus) and hands them to the local node. The node forwards media only while a call is live with the verified peer, through the post-quantum channel. The receiving node does the same, and plays the media back through Media Source Extensions. WebRTC is deliberately not used, because DTLS-SRTP is not quantum-safe.

**Local surface.** The node binds to 127.0.0.1 only, and accepts only its own origin and Host header. That blocks cross-site and DNS-rebinding access to keys and state.

## Cryptography

| Purpose | Algorithm |
|---|---|
| Identity and message signatures | ML-DSA-65 (FIPS 204) |
| Key encapsulation | ML-KEM-768 (FIPS 203) + X25519, hybrid |
| Key derivation | HKDF-SHA-256 |
| Frame encryption | AES-256-GCM |
| Palm decisions | ES256, verified against the Veyns JWKS |
| Transport | Noise (Hyperswarm secret-stream) |

## Stack

Node.js 24 · `hyperswarm` · `hyperdht` · `@noble/post-quantum` · `@noble/curves` · `ws` · Veyns palm approvals API · palm relay as a serverless function

## Rust engine (Windows desktop)

The Windows app runs a Rust engine inside the app itself, with no Node.js. It lives in `engine/`, speaks the same local API and WebSocket as the Node engine, so `public/` is shared, and reads the same `node.json`, so an existing identity, card and contacts carry over. Android, Mac and the zip downloads still use the Node engine until they move too. The two networks are separate: a Rust app and a Node app cannot call each other.

**Network.** rust-libp2p over QUIC, on the public IPFS/libp2p DHT ("Amino", `/ipfs/kad/1.0.0`) and its public bootstrap peers. There is no Palmwire server: the app relies on the public network the same way the Node app relies on Hyperswarm's public bootstrap nodes. Nodes announce themselves as providers of the same topics as before: their inbox, their username and their open invites. The engine is a DHT client only, so it never stores anyone else's records. Peers behind NAT reach each other through hole punching (DCUtR).

**What the public network sees.** DHT keys are the topic hashed again under a Palmwire label, shaped like any content hash on the DHT. A provider record holds a libp2p peer ID (a random key made on the device, not the person's identity) and the address of a public relay reservation. No name, username, card or palm data goes into the DHT; who someone is gets proved inside the post-quantum channel, signed with ML-DSA, once a direct connection exists. DHT peers and relays can see the device's public IP address and port, its peer ID, the hashed keys it announces and looks up, and that it speaks the Palmwire call protocol. Anyone who already knows a username or inbox ID can compute its key and find the IP address of the device behind it, as with Hyperswarm today. LAN addresses are never published; they go only to a peer we are connecting to, over the relay, so two devices on one network can connect without a punch.

**No relay for calls.** Public circuit relays (v2) are used for one thing only: carrying the few small messages that coordinate a hole punch, plus that short LAN address list. The engine never opens or accepts the call protocol while a peer has any relayed connection, and it closes a relayed connection as soon as a direct one exists. So calls, signalling and media always go directly between the two devices. Public relays cap circuits at about two minutes and 128 KB anyway. If hole punching fails (for example both people behind strict carrier NAT), the two people cannot call: there is no media relay to fall back to, by design.

**Channel binding.** libp2p's TLS cannot export a handshake hash, so the post-quantum handshake is bound to the two libp2p peer IDs of the connection instead of the Noise hash.

**Local meeting point (tests only).** `palmwire-boot` runs a private DHT (`/palmwire/kad/1.0.0`) plus a hole-punch relay capped at 64 KB and 60 seconds. The tests use it, and so does any engine given its address in `PALMWIRE_BOOTSTRAP` or in a `bootstrap.txt` next to the app (one multiaddr per line). Release builds ship no `bootstrap.txt` and use the public network.

| Command | Does |
|---|---|
| `cargo test` (in `engine/`) | Rust ports of the Node tests: real QUIC connections, palm proofs, recording, transcription |
| `cargo run --bin palmwire-boot -- --key data/boot/boot-key` | Runs a local meeting point on 127.0.0.1:7199 for tests and prints its address |
| `node scripts/pack.js desktop`, then `npx tauri build` in `desktop/` | Builds the Windows installer |

Building needs LLVM (for whisper.cpp's bindings) and Visual Studio 2022 C++ tools. Point the build at both in a local `.cargo/config.toml` (not committed, the paths differ per machine): under `[env]`, set `LIBCLANG_PATH` to the LLVM `bin` folder and `CMAKE_GENERATOR = "Visual Studio 17 2022"`.

## Repository

| Path | Contents |
|---|---|
| `src/pq.js` | Post-quantum primitives and the session cipher |
| `src/channel.js` | Hybrid PQ handshake and framed, encrypted channel |
| `src/palm.js` | Veyns palm requests and independent proof verification |
| `src/identity.js` | Palm-bound identity cards |
| `src/actions.js` | The exact palm-approved actions and their digests |
| `src/node.js` | The node: discovery, connections, call gates, local API |
| `src/relay.js`, `api/` | Palm relay |
| `public/` | Application UI |
| `site/` | Relay web pages and Veyns sign-in |
| `test/` | End-to-end tests on real Hyperswarm connections and signed palm tokens |
| `engine/` | The Rust engine for the Windows app, its meeting point (`palmwire-boot`) and its tests |
| `desktop/` | The Windows app (Tauri 2), running the Rust engine in-process |

© Veyns. All rights reserved.
