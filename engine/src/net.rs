//! The network: rust-libp2p over QUIC.
//!
//! Discovery is a private Kademlia DHT (its own protocol name, not the public IPFS one).
//! A "topic" is a 32-byte key; a node that serves a topic announces itself as a provider
//! of that key, and a node that looks for a topic asks the DHT for its providers and
//! connects to them. Topics are the same as before: a person's inbox, a username, an invite.
//!
//! Direct connections only. Peers behind NAT reach each other through hole punching
//! (DCUtR). A relay (circuit relay v2 on the boot node) is used for exactly one thing: to
//! carry the few small messages that coordinate the hole punch. The call protocol is never
//! opened or accepted while a peer has any relayed connection, and a relayed connection is
//! closed as soon as a direct one exists. So no call data, signalling or media, ever
//! crosses a relay. If hole punching fails, the two people cannot call; there is no
//! media relay to fall back to, by design. The boot node also caps every circuit at a few
//! kilobytes and one minute (see `boot_relay_config`).

use crate::channel::{self, Channel, Incoming};
use crate::pq::{sha256, Keys};
use anyhow::{Context, Result};
use futures::StreamExt;
use libp2p::core::ConnectedPoint;
use libp2p::kad::{self, store::MemoryStore, GetProvidersOk, QueryResult, RecordKey};
use libp2p::multiaddr::Protocol;
use libp2p::swarm::{dial_opts::DialOpts, ConnectionId, NetworkBehaviour, SwarmEvent};
use libp2p::{dcutr, identify, identity, noise, ping, relay, yamux, Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_util::compat::FuturesAsyncReadCompatExt;

pub const CALL_PROTOCOL: StreamProtocol = StreamProtocol::new("/palmwire/call/1");
pub const KAD_PROTOCOL: StreamProtocol = StreamProtocol::new("/palmwire/kad/1.0.0");
const IDENTIFY_PROTOCOL: &str = "/palmwire/id/1";
/// How often a node re-announces the topics it serves, and how long a stale record lives.
const PROVIDE_EVERY: Duration = Duration::from_secs(30);
const PROVIDER_TTL: Duration = Duration::from_secs(300);
/// How often a node looks again for the topics it is searching.
const LOOK_EVERY: Duration = Duration::from_secs(5);

pub type Topic = [u8; 32];

pub fn topic(kind: &str, value: &str) -> Topic {
    sha256(format!("veyns-call/v1/{kind}/{value}"))
}

/// The key pair and card used for new channels. None until the person has an identity.
pub type Me = Arc<RwLock<Option<(Keys, Value)>>>;

pub enum Command {
    /// `server`: announce this node under the topic. `client`: connect to whoever serves it.
    Join { topic: Topic, server: bool, client: bool },
    Leave { topic: Topic },
    Shutdown,
}

pub struct NewChannel {
    pub channel: Channel,
    pub events: mpsc::UnboundedReceiver<Incoming>,
    /// Topics under which this node found the peer (empty when the peer connected to us).
    pub topics: Vec<Topic>,
}

pub struct NetConfig {
    pub port: u16,
    pub bootstrap: Vec<Multiaddr>,
    pub key_file: std::path::PathBuf,
    pub log: Arc<dyn Fn(String) + Send + Sync>,
}

#[derive(NetworkBehaviour)]
struct Behaviour {
    kad: kad::Behaviour<MemoryStore>,
    identify: identify::Behaviour,
    ping: ping::Behaviour,
    relay_client: relay::client::Behaviour,
    dcutr: dcutr::Behaviour,
    stream: libp2p_stream::Behaviour,
}

pub fn load_or_create_key(path: &Path) -> Result<identity::Keypair> {
    if let Ok(bytes) = std::fs::read(path) {
        if let Ok(k) = identity::Keypair::from_protobuf_encoding(&bytes) {
            return Ok(k);
        }
    }
    let k = identity::Keypair::generate_ed25519();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, k.to_protobuf_encoding()?)?;
    Ok(k)
}

pub fn kad_config() -> kad::Config {
    let mut c = kad::Config::new(KAD_PROTOCOL);
    c.set_provider_record_ttl(Some(PROVIDER_TTL));
    c.set_provider_publication_interval(None);
    c.set_query_timeout(Duration::from_secs(20));
    c
}

fn is_relayed(addr: &Multiaddr) -> bool {
    addr.iter().any(|p| matches!(p, Protocol::P2pCircuit))
}

fn peer_of(addr: &Multiaddr) -> Option<PeerId> {
    addr.iter().find_map(|p| if let Protocol::P2p(id) = p { Some(id) } else { None })
}

/// Ties the post-quantum handshake to this libp2p connection: both peer IDs, in order.
fn binding(a: &PeerId, b: &PeerId) -> [u8; 32] {
    let (lo, hi) = if a.to_bytes() < b.to_bytes() { (a, b) } else { (b, a) };
    sha256([b"palmwire/bind/v1\n".as_slice(), &lo.to_bytes(), &hi.to_bytes()].concat())
}

#[derive(Default)]
struct PeerState {
    direct: HashSet<ConnectionId>,
    relayed: HashSet<ConnectionId>,
    /// A handshake is running (either direction).
    opening: bool,
    channel: Option<(Channel, bool)>, // (channel, opened by us)
}

enum Internal {
    Inbound(PeerId, libp2p::Stream),
    Done { peer: PeerId, outbound: bool, result: Result<channel::Ready<tokio_util::compat::Compat<libp2p::Stream>>> },
}

/// Starts the network task. New PQ channels arrive on the returned receiver.
pub async fn start(cfg: NetConfig, me: Me) -> Result<(mpsc::UnboundedSender<Command>, mpsc::UnboundedReceiver<NewChannel>, PeerId)> {
    let key = load_or_create_key(&cfg.key_file)?;
    let local = key.public().to_peer_id();
    let mut swarm = SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_quic()
        .with_relay_client(noise::Config::new, yamux::Config::default)?
        .with_behaviour(|k, relay_client| Behaviour {
            kad: {
                let mut kad = kad::Behaviour::with_config(k.public().to_peer_id(), MemoryStore::new(k.public().to_peer_id()), kad_config());
                kad.set_mode(Some(kad::Mode::Client));
                kad
            },
            identify: identify::Behaviour::new(identify::Config::new(IDENTIFY_PROTOCOL.into(), k.public())),
            ping: ping::Behaviour::new(ping::Config::new()),
            relay_client,
            dcutr: dcutr::Behaviour::new(k.public().to_peer_id()),
            stream: libp2p_stream::Behaviour::new(),
        })?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(90)))
        .build();

    swarm.listen_on(format!("/ip4/0.0.0.0/udp/{}/quic-v1", cfg.port).parse()?).context("listen")?;
    let mut incoming = swarm.behaviour().stream.new_control().accept(CALL_PROTOCOL).expect("one listener");
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let (new_tx, new_rx) = mpsc::unbounded_channel();
    let (int_tx, int_rx) = mpsc::unbounded_channel();
    let it = int_tx.clone();
    tokio::spawn(async move {
        while let Some((peer, stream)) = incoming.next().await {
            if it.send(Internal::Inbound(peer, stream)).is_err() {
                break;
            }
        }
    });
    let mut net = Net {
        swarm, local, me, log: cfg.log, bootstrap: cfg.bootstrap, peers: HashMap::new(), serving: HashSet::new(),
        looking: HashSet::new(), wanted: HashMap::new(), queries: HashMap::new(), int_tx, new_tx,
    };
    net.connect_bootstrap();
    tokio::spawn(net.run(cmd_rx, int_rx));
    Ok((cmd_tx, new_rx, local))
}

struct Net {
    swarm: Swarm<Behaviour>,
    local: PeerId,
    me: Me,
    log: Arc<dyn Fn(String) + Send + Sync>,
    bootstrap: Vec<Multiaddr>,
    peers: HashMap<PeerId, PeerState>,
    serving: HashSet<Topic>,
    looking: HashSet<Topic>,
    /// Peers found under a topic we look for, waiting for (or holding) a channel.
    wanted: HashMap<PeerId, HashSet<Topic>>,
    queries: HashMap<kad::QueryId, Topic>,
    int_tx: mpsc::UnboundedSender<Internal>,
    new_tx: mpsc::UnboundedSender<NewChannel>,
}

impl Net {
    fn connect_bootstrap(&mut self) {
        for addr in self.bootstrap.clone() {
            if let Some(peer) = peer_of(&addr) {
                self.swarm.behaviour_mut().kad.add_address(&peer, addr.clone());
                // Reachable through the boot node's relay, for the hole punch only.
                let _ = self.swarm.listen_on(addr.clone().with(Protocol::P2pCircuit));
            }
            let _ = self.swarm.dial(addr);
        }
        let _ = self.swarm.behaviour_mut().kad.bootstrap();
    }

    async fn run(mut self, mut cmds: mpsc::UnboundedReceiver<Command>, mut internal: mpsc::UnboundedReceiver<Internal>) {
        let mut provide = tokio::time::interval(PROVIDE_EVERY);
        let mut look = tokio::time::interval(LOOK_EVERY);
        let mut reboot = tokio::time::interval(Duration::from_secs(60));
        reboot.tick().await;
        loop {
            tokio::select! {
                event = self.swarm.select_next_some() => self.on_swarm(event),
                cmd = cmds.recv() => match cmd {
                    None | Some(Command::Shutdown) => break,
                    Some(Command::Join { topic, server, client }) => {
                        if server && self.serving.insert(topic) { self.provide(topic); }
                        if client && self.looking.insert(topic) { self.look(topic); }
                    }
                    Some(Command::Leave { topic }) => {
                        if self.serving.remove(&topic) { self.swarm.behaviour_mut().kad.stop_providing(&RecordKey::new(&topic)); }
                        self.looking.remove(&topic);
                        for set in self.wanted.values_mut() { set.remove(&topic); }
                    }
                },
                Some(msg) = internal.recv() => self.on_internal(msg),
                _ = provide.tick() => { for t in self.serving.clone() { self.provide(t); } }
                _ = look.tick() => { for t in self.looking.clone() { self.look(t); } }
                _ = reboot.tick() => {
                    if self.swarm.connected_peers().count() == 0 { self.connect_bootstrap(); }
                }
            }
        }
        for (_, state) in self.peers.drain() {
            if let Some((ch, _)) = state.channel { ch.close("shutting down"); }
        }
    }

    fn provide(&mut self, t: Topic) {
        let _ = self.swarm.behaviour_mut().kad.start_providing(RecordKey::new(&t));
    }

    fn look(&mut self, t: Topic) {
        if self.queries.values().any(|q| *q == t) {
            return;
        }
        let id = self.swarm.behaviour_mut().kad.get_providers(RecordKey::new(&t));
        self.queries.insert(id, t);
    }

    fn on_swarm(&mut self, event: SwarmEvent<BehaviourEvent>) {
        match event {
            SwarmEvent::NewListenAddr { address, .. } => {
                // Providers are found at the addresses they publish; publish where we listen.
                let unspecified = address.iter().any(|p| matches!(p, Protocol::Ip4(ip) if ip.is_unspecified()));
                if !unspecified {
                    self.swarm.add_external_address(address);
                    for t in self.serving.clone() { self.provide(t); }
                }
            }
            SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. } => {
                let addr = match &endpoint {
                    ConnectedPoint::Dialer { address, .. } => address.clone(),
                    ConnectedPoint::Listener { send_back_addr, .. } => send_back_addr.clone(),
                };
                let relayed = is_relayed(&addr) || matches!(&endpoint, ConnectedPoint::Listener { local_addr, .. } if is_relayed(local_addr));
                let state = self.peers.entry(peer_id).or_default();
                if relayed { state.relayed.insert(connection_id); } else { state.direct.insert(connection_id); }
                if !relayed {
                    // The hole punch worked (or no punch was needed): the relayed path goes away.
                    for id in std::mem::take(&mut state.relayed) {
                        self.swarm.close_connection(id);
                    }
                    if self.bootstrap.iter().any(|b| peer_of(b) == Some(peer_id)) {
                        self.swarm.behaviour_mut().kad.add_address(&peer_id, addr);
                    }
                }
                self.maybe_open(peer_id);
            }
            SwarmEvent::ConnectionClosed { peer_id, connection_id, .. } => {
                if let Some(state) = self.peers.get_mut(&peer_id) {
                    state.direct.remove(&connection_id);
                    state.relayed.remove(&connection_id);
                    self.maybe_open(peer_id);
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed { id, result, step, .. })) => {
                let QueryResult::GetProviders(result) = result else { return };
                let Some(&t) = self.queries.get(&id) else { return };
                if let Ok(GetProvidersOk::FoundProviders { providers, .. }) = result {
                    for peer in providers {
                        if peer == self.local { continue; }
                        self.wanted.entry(peer).or_default().insert(t);
                        let connected = self.peers.get(&peer).is_some_and(|s| !s.direct.is_empty() || !s.relayed.is_empty());
                        if connected {
                            self.maybe_open(peer);
                        } else {
                            // The query still holds the addresses it learnt, so dial now.
                            let _ = self.swarm.dial(DialOpts::peer_id(peer).build());
                        }
                    }
                }
                if step.last {
                    self.queries.remove(&id);
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Dcutr(e)) => {
                if let Err(error) = e.result {
                    (self.log)(format!("hole punch to {} failed: {error}", e.remote_peer_id));
                }
            }
            _ => {}
        }
    }

    /// A call stream may use a peer only when every connection to it is direct.
    fn direct_only(&self, peer: &PeerId) -> bool {
        self.peers.get(peer).is_some_and(|s| !s.direct.is_empty() && s.relayed.is_empty())
    }

    fn maybe_open(&mut self, peer: PeerId) {
        let live = self.peers.get(&peer).is_some_and(|s| s.opening || s.channel.as_ref().is_some_and(|(c, _)| c.is_open()));
        if live || !self.wanted.get(&peer).is_some_and(|t| !t.is_empty()) || !self.direct_only(&peer) {
            return;
        }
        let Some((keys, card)) = self.me.read().unwrap().clone() else { return };
        self.peers.get_mut(&peer).unwrap().opening = true;
        let mut control = self.swarm.behaviour().stream.new_control();
        let tx = self.int_tx.clone();
        let bind = binding(&self.local, &peer);
        tokio::spawn(async move {
            let result = async {
                let stream = control.open_stream(peer, CALL_PROTOCOL).await.map_err(|e| anyhow::anyhow!("{e}"))?;
                channel::handshake(stream.compat(), &keys, &card, &bind).await
            }
            .await;
            let _ = tx.send(Internal::Done { peer, outbound: true, result });
        });
    }

    fn on_internal(&mut self, msg: Internal) {
        match msg {
            Internal::Inbound(peer, stream) => {
                // Refused unless every connection to this peer is direct: nothing rides a relay.
                if !self.direct_only(&peer) {
                    return;
                }
                let Some((keys, card)) = self.me.read().unwrap().clone() else { return };
                self.peers.entry(peer).or_default().opening = true;
                let tx = self.int_tx.clone();
                let bind = binding(&self.local, &peer);
                tokio::spawn(async move {
                    let result = channel::handshake(stream.compat(), &keys, &card, &bind).await;
                    let _ = tx.send(Internal::Done { peer, outbound: false, result });
                });
            }
            Internal::Done { peer, outbound, result } => {
                let state = self.peers.entry(peer).or_default();
                state.opening = false;
                let ready = match result {
                    Ok(r) => r,
                    Err(e) => {
                        (self.log)(format!("channel with {peer} failed: {e}"));
                        return;
                    }
                };
                // Two channels to one peer (both sides dialled): both keep the one opened by the lower peer ID.
                if let Some((old, old_outbound)) = state.channel.as_ref().filter(|(c, _)| c.is_open()) {
                    let opener = |out: bool| if out { self.local } else { peer };
                    if opener(outbound).to_bytes() >= opener(*old_outbound).to_bytes() {
                        let (ch, _rx) = Channel::start(ready);
                        ch.close("duplicate");
                        return;
                    }
                    old.close("replaced");
                }
                let (ch, events) = Channel::start(ready);
                state.channel = Some((ch.clone(), outbound));
                let topics = self.wanted.get(&peer).map(|t| t.iter().copied().collect()).unwrap_or_default();
                let _ = self.new_tx.send(NewChannel { channel: ch, events, topics });
            }
        }
    }
}

/* ---------------------------------------------------------------- boot node */

/// Circuits only ever carry the hole-punch handshake, so they are capped hard.
pub fn boot_relay_config() -> relay::Config {
    relay::Config {
        max_circuit_duration: Duration::from_secs(60),
        max_circuit_bytes: 64 * 1024,
        max_circuits_per_peer: 4,
        ..Default::default()
    }
}

#[derive(NetworkBehaviour)]
struct BootBehaviour {
    kad: kad::Behaviour<MemoryStore>,
    identify: identify::Behaviour,
    ping: ping::Behaviour,
    relay: relay::Behaviour,
}

pub struct BootNode {
    pub peer_id: PeerId,
    pub addrs: Vec<Multiaddr>,
    stop: tokio::sync::oneshot::Sender<()>,
}

impl BootNode {
    pub fn stop(self) {
        let _ = self.stop.send(());
    }
}

/// The meeting point: a Kademlia server that stores provider records, and a relay for hole
/// punching only. It never sees a call: every call stream is end to end and direct.
pub async fn start_boot(key_file: &Path, port: u16, bind_ip: &str) -> Result<BootNode> {
    let key = load_or_create_key(key_file)?;
    let peer_id = key.public().to_peer_id();
    let mut swarm = SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_quic()
        .with_behaviour(|k| {
            let id = k.public().to_peer_id();
            let mut kad = kad::Behaviour::with_config(id, MemoryStore::new(id), kad_config());
            kad.set_mode(Some(kad::Mode::Server));
            BootBehaviour {
                kad,
                identify: identify::Behaviour::new(identify::Config::new(IDENTIFY_PROTOCOL.into(), k.public())),
                ping: ping::Behaviour::new(ping::Config::new()),
                relay: relay::Behaviour::new(id, boot_relay_config()),
            }
        })?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(120)))
        .build();
    let listen: Multiaddr = format!("/ip4/{bind_ip}/udp/{port}/quic-v1").parse()?;
    swarm.listen_on(listen)?;
    let mut addrs = vec![];
    while addrs.is_empty() {
        if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
            addrs.push(address.clone().with(Protocol::P2p(peer_id)));
            swarm.add_external_address(address);
        }
    }
    let (stop, mut stopped) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stopped => break,
                event = swarm.select_next_some() => {
                    if let SwarmEvent::Behaviour(BootBehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. })) = event {
                        // Peers that serve the DHT go in the routing table; app nodes run as clients.
                        if info.protocols.contains(&KAD_PROTOCOL) {
                            for a in info.listen_addrs { swarm.behaviour_mut().kad.add_address(&peer_id, a); }
                        }
                    }
                }
            }
        }
    });
    Ok(BootNode { peer_id, addrs, stop })
}
