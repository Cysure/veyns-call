libp2p-quic 0.13.1 (MIT, from rust-libp2p) with one added file, `src/punch.rs`, and three
small hooks in `src/transport.rs` that call it. Used through `[patch.crates-io]` in the
Palmwire engine, desktop and Android crates. See `src/punch.rs` for what the hooks do.
