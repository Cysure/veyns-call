//! The network: rust-libp2p over QUIC.
//!
//! Discovery runs on a Kademlia DHT. A "topic" is a 32-byte key; a node that serves a topic
//! announces itself as a provider of that key, and a node that looks for a topic asks the DHT
//! for its providers and connects to them. Topics are the same as before: a person's inbox, a
//! username, an invite.
//!
//! Two ways to run it:
//!
//! * Public (the default, used by the app). The public IPFS/libp2p DHT ("Amino",
//!   `/ipfs/kad/1.0.0`) and its public bootstrap peers. We run nothing of our own. The node is
//!   a DHT client only: it asks and announces, it never stores other people's records. Keys
//!   put on the public DHT are hashed once more under a Palmwire label and look like any other
//!   content hash there. A provider record holds only a libp2p peer ID (a random key made on
//!   this device, not the person's identity) and the address of a public relay reservation.
//!   No name, handle, card or palm data ever goes into the DHT: who someone is gets proved
//!   inside the post-quantum channel, signed with ML-DSA, after a direct connection exists.
//!   What the DHT and the relays can see: our IP address and port, our libp2p peer ID, the
//!   hashed keys we announce and look up, and that we speak the Palmwire call protocol. Anyone
//!   who already knows a username or an inbox ID can compute its key and find the IP address
//!   of the device that serves it, exactly as with Hyperswarm in the Node app.
//!
//! * Local meeting point (tests and the lab). A private DHT under its own protocol name, with
//!   `palmwire-boot` as the only server and relay. Chosen by giving bootstrap addresses
//!   (PALMWIRE_BOOTSTRAP or a bootstrap.txt next to the app).
//!
//! Direct connections only. Peers behind NAT reach each other through hole punching (DCUtR).
//! A relay (circuit relay v2: public relays, or the boot node) is used for exactly one thing:
//! to carry the few small messages that coordinate the hole punch, plus a short list of the
//! peer's own direct addresses (LAN, a port the router opened for us over UPnP or NAT-PMP,
//! global IPv6, the public address other peers see us at). Both sides then dial each other's
//! list at the same moment, again every few seconds for a while. That gets through most home
//! routers even where DCUtR alone fails, and IPv6 needs no NAT traversal at all. The
//! call protocol is never opened or accepted while a peer has any relayed connection, and a
//! relayed connection is closed as soon as a direct one exists. So no call data, signalling
//! or media, ever crosses a relay. If hole punching fails, the two people cannot call; there
//! is no media relay to fall back to, by design. Public relays cap circuits at a few minutes
//! and about 128 KiB anyway; the boot node caps them harder (see `boot_relay_config`).

use crate::channel::{self, Channel, Incoming};
use crate::pq::{sha256, Keys};
use anyhow::{Context, Result};
use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use libp2p::core::transport::ListenerId;
use libp2p::core::ConnectedPoint;
use libp2p::kad::{self, store::MemoryStore, GetProvidersOk, QueryResult, RecordKey};
use libp2p::multiaddr::Protocol;
use libp2p::swarm::{dial_opts::{DialOpts, PeerCondition}, ConnectionId, NetworkBehaviour, SwarmEvent};
use libp2p::{dcutr, identify, identity, noise, ping, relay, tcp, upnp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm, SwarmBuilder};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_util::compat::FuturesAsyncReadCompatExt;

pub const CALL_PROTOCOL: StreamProtocol = StreamProtocol::new("/palmwire/call/1");
/// The private DHT of the local meeting point.
pub const KAD_PROTOCOL: StreamProtocol = StreamProtocol::new("/palmwire/kad/1.0.0");
const IDENTIFY_PROTOCOL: &str = "/palmwire/id/1";
/// The public IPFS/libp2p DHT and the identify protocol its peers speak.
pub const PUBLIC_KAD_PROTOCOL: StreamProtocol = StreamProtocol::new("/ipfs/kad/1.0.0");
const PUBLIC_IDENTIFY_PROTOCOL: &str = "/ipfs/id/1.0.0";
/// Sent over a relayed connection only: our direct addresses, so both sides can dial each other.
const LAN_PROTOCOL: StreamProtocol = StreamProtocol::new("/palmwire/lan/1");
const HOP_PROTOCOL: StreamProtocol = StreamProtocol::new("/libp2p/circuit/relay/0.2.0/hop");
/// Public relay reservations to hold at once.
const RELAYS_WANTED: usize = 2;

/// The public bootstrap peers that IPFS and libp2p ship with.
pub const PUBLIC_BOOTSTRAP: &[&str] = &[
    "/dnsaddr/bootstrap.libp2p.io/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
    "/dnsaddr/bootstrap.libp2p.io/p2p/QmQCU2EcMqAqQPR2i9bChDtGNJchTbq5TbXJJ16u19uLTa",
    "/dnsaddr/bootstrap.libp2p.io/p2p/QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb",
    "/dnsaddr/bootstrap.libp2p.io/p2p/QmcZf59bWwK5XFi76CZX8cbJ4BhTzzA3gU1ZjYZcYW3dwt",
    "/dnsaddr/va1.bootstrap.libp2p.io/p2p/12D3KooWKnDdG3iXw9eTFijk3EWSunZcFi54Zka4wmtqtt6rPxc8",
    "/ip4/104.131.131.82/udp/4001/quic-v1/p2p/QmaCpDMGvV2BGHeYERUEnRQAwe3N8SzbUtfsmvsqQLuvuJ",
];

const PROVIDER_TTL: Duration = Duration::from_secs(300);

/// How often a node re-announces the topics it serves and looks again for the ones it searches.
/// The public DHT is shared with everyone, so it is asked far less often than our own one.
struct Pace {
    provide: Duration,
    look: Duration,
}
const LOCAL_PACE: Pace = Pace { provide: Duration::from_secs(30), look: Duration::from_secs(5) };
const PUBLIC_PACE: Pace = Pace { provide: Duration::from_secs(120), look: Duration::from_secs(15) };
/// After joining a topic, a search that found nobody is repeated at the short tick for this long.
const FAST_LOOK_FOR: Duration = Duration::from_secs(120);
/// Rounds of dialling the other side's direct addresses, one every RETRY_EVERY.
const DIRECT_ROUNDS: u8 = 8;
const RETRY_EVERY: Duration = Duration::from_secs(8);
/// Times the relayed link is dropped and made again after a failed hole punch, for a new punch.
const PUNCH_ROUNDS: u8 = 2;
/// Hyperswarm-style punch for one router that changes ports (see `Nat`): the side behind it
/// dials from this many sockets at once, and the other side probes this many random ports of
/// its public IP every round. A probe that hits one of those ports opens the way for that
/// socket's next QUIC packet.
const PUNCH_SOCKETS: usize = 64;
const PROBES_PER_ROUND: usize = 1500;

/// How a peer's router treats ports, as the peer sent it with its addresses.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Nat {
    /// A new public port for each destination, at this public IP.
    Symmetric(Ipv4Addr),
    /// One public port for every destination: this one.
    Cone(std::net::SocketAddrV4),
}

impl Nat {
    fn parse(s: &str) -> Option<Nat> {
        let rest = s.strip_prefix("nat:")?;
        if let Some(ip) = rest.strip_prefix("symmetric:") {
            return ip.parse().ok().map(Nat::Symmetric);
        }
        rest.strip_prefix("cone:")?.parse().ok().map(Nat::Cone)
    }

    fn text(&self) -> String {
        match self {
            Nat::Symmetric(ip) => format!("nat:symmetric:{ip}"),
            Nat::Cone(a) => format!("nat:cone:{a}"),
        }
    }
}

/// A random port above 1023, without a dependency: getrandom is already in the tree.
fn random_port() -> u16 {
    let mut b = [0u8; 2];
    let _ = getrandom::getrandom(&mut b);
    1024 + (u16::from_le_bytes(b) % (65535 - 1024))
}

pub type Topic = [u8; 32];

pub fn topic(kind: &str, value: &str) -> Topic {
    sha256(format!("veyns-call/v1/{kind}/{value}"))
}

/// The DHT key for a topic. On the public DHT it is hashed again under our own label and
/// wrapped as a sha2-256 multihash, so it looks like any content key there and cannot be
/// matched against the Node app's Hyperswarm topics.
fn dht_key(t: &Topic, public: bool) -> RecordKey {
    if !public {
        return RecordKey::new(t);
    }
    let h = sha256([b"palmwire/amino/v1\n".as_slice(), t].concat());
    RecordKey::new(&[[0x12u8, 0x20].as_slice(), &h].concat())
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

/// How far we got towards each topic we look for, for the page to show (see `Reach`).
pub type ReachMap = Arc<RwLock<HashMap<Topic, TopicReach>>>;

/// One topic can be served by several peers (an old record of a reinstalled app, say), so
/// each peer keeps its own state and the page is shown the one that got furthest.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct TopicReach {
    pub searched: bool,
    pub peers: HashMap<PeerId, Reach>,
}

impl TopicReach {
    pub fn best(&self) -> Reach {
        let rank = |r: &Reach| match r {
            Reach::Looking => 0, Reach::NotFound => 1, Reach::DialFailed(_) => 2, Reach::Found => 3,
            Reach::Relayed => 4, Reach::PunchFailed(_) | Reach::BothSymmetric => 5, Reach::Connected => 6,
        };
        let fallback = if self.searched { Reach::NotFound } else { Reach::Looking };
        self.peers.values().max_by_key(|r| rank(r)).cloned().unwrap_or(fallback)
    }
}

/// Where an attempt to reach someone stands. The page shows it while they are not connected.
#[derive(Clone, Debug, PartialEq)]
pub enum Reach {
    /// Both routers give a new port for every destination: no direct path exists.
    BothSymmetric,
    Looking,
    NotFound,
    Found,
    Relayed,
    PunchFailed(String),
    DialFailed(String),
    Connected,
}

pub struct NetConfig {
    pub port: u16,
    /// Local meeting point addresses. Empty means the public network.
    pub bootstrap: Vec<Multiaddr>,
    pub key_file: std::path::PathBuf,
    pub log: Arc<dyn Fn(String) + Send + Sync>,
    pub reach: ReachMap,
    /// Set once this network is seen to change our port per destination (symmetric NAT).
    pub symmetric_nat: Arc<std::sync::atomic::AtomicBool>,
}

#[derive(NetworkBehaviour)]
struct Behaviour {
    kad: kad::Behaviour<MemoryStore>,
    identify: identify::Behaviour,
    ping: ping::Behaviour,
    relay_client: relay::client::Behaviour,
    dcutr: dcutr::Behaviour,
    stream: libp2p_stream::Behaviour,
    upnp: upnp::tokio::Behaviour,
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
    kad_config_for(KAD_PROTOCOL)
}

fn kad_config_for(protocol: StreamProtocol) -> kad::Config {
    let mut c = kad::Config::new(protocol);
    c.set_provider_record_ttl(Some(PROVIDER_TTL));
    c.set_provider_publication_interval(None);
    c.set_query_timeout(Duration::from_secs(30));
    c
}

fn is_relayed(addr: &Multiaddr) -> bool {
    addr.iter().any(|p| matches!(p, Protocol::P2pCircuit))
}

fn peer_of(addr: &Multiaddr) -> Option<PeerId> {
    addr.iter().find_map(|p| if let Protocol::P2p(id) = p { Some(id) } else { None })
}

fn ip4_of(addr: &Multiaddr) -> Option<Ipv4Addr> {
    addr.iter().find_map(|p| if let Protocol::Ip4(ip) = p { Some(ip) } else { None })
}

/// A LAN or loopback QUIC address: the only kind we hand to peers over a relay, or dial from one.
fn is_lan(addr: &Multiaddr) -> bool {
    let quic = addr.iter().any(|p| matches!(p, Protocol::QuicV1));
    let lan = ip4_of(addr).is_some_and(|ip| ip.is_private() || ip.is_loopback() || ip.is_link_local());
    quic && lan && !is_relayed(addr)
}

fn is_public_ip(addr: &Multiaddr) -> bool {
    ip4_of(addr).is_some_and(|ip| !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified()))
}

fn ip6_of(addr: &Multiaddr) -> Option<Ipv6Addr> {
    addr.iter().find_map(|p| if let Protocol::Ip6(ip) = p { Some(ip) } else { None })
}

/// A global unicast IPv6 address (2000::/3), the only IPv6 kind worth handing to a peer elsewhere.
fn is_global6(ip: &Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xe000) == 0x2000
}

/// An address we may hand to a peer over the relay, or dial when a peer hands it to us:
/// QUIC or TCP, not relayed, at a LAN, public IPv4 or global IPv6 address.
fn is_direct_candidate(addr: &Multiaddr) -> bool {
    let transport = addr.iter().any(|p| matches!(p, Protocol::QuicV1 | Protocol::Tcp(_)));
    let ip_ok = match (ip4_of(addr), ip6_of(addr)) {
        (Some(ip), _) => !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast(),
        (None, Some(ip)) => is_global6(&ip),
        _ => false,
    };
    transport && ip_ok && !is_relayed(addr)
}

fn ip_of(addr: &Multiaddr) -> Option<IpAddr> {
    ip4_of(addr).map(IpAddr::V4).or_else(|| ip6_of(addr).map(IpAddr::V6))
}

/// Ties the post-quantum handshake to this libp2p connection: both peer IDs, in order.
fn binding(a: &PeerId, b: &PeerId) -> [u8; 32] {
    let (lo, hi) = if a.to_bytes() < b.to_bytes() { (a, b) } else { (b, a) };
    sha256([b"palmwire/bind/v1\n".as_slice(), &lo.to_bytes(), &hi.to_bytes()].concat())
}

#[derive(Default)]
struct PeerState {
    direct: HashMap<ConnectionId, Multiaddr>,
    relayed: HashSet<ConnectionId>,
    /// A handshake is running (either direction).
    opening: bool,
    channel: Option<(Channel, bool)>, // (channel, opened by us)
    /// Our direct addresses as last sent to this peer over the relay.
    sent: Vec<String>,
    /// The peer's direct addresses, and how many rounds of dialling them are done.
    theirs: Vec<Multiaddr>,
    rounds: u8,
    /// Hole punch attempts that failed, and relayed links dropped to try again.
    punch_failed: bool,
    punch_rounds: u8,
    /// How the peer's router treats ports, if it told us.
    their_nat: Option<Nat>,
    /// "Both routers change ports" is logged once per peer.
    both_symmetric_logged: bool,
}

enum Internal {
    Inbound(PeerId, libp2p::Stream),
    Done { peer: PeerId, outbound: bool, result: Result<channel::Ready<tokio_util::compat::Compat<libp2p::Stream>>> },
    Lan(PeerId, Vec<Multiaddr>, Option<Nat>),
}

/// Starts the network task. New PQ channels arrive on the returned receiver.
pub async fn start(cfg: NetConfig, me: Me) -> Result<(mpsc::UnboundedSender<Command>, mpsc::UnboundedReceiver<NewChannel>, PeerId)> {
    let public = cfg.bootstrap.is_empty();
    let bootstrap: Vec<Multiaddr> = if public {
        PUBLIC_BOOTSTRAP.iter().filter_map(|a| a.parse().ok()).collect()
    } else {
        cfg.bootstrap.clone()
    };
    let key = load_or_create_key(&cfg.key_file)?;
    let local = key.public().to_peer_id();
    let swarm = SwarmBuilder::with_existing_identity(key)
        .with_tokio()
        .with_tcp(tcp::Config::default().nodelay(true), noise::Config::new, yamux::Config::default)?
        .with_quic();
    // Android has no /etc/resolv.conf, so the phone asks Cloudflare's resolver directly. DNS is
    // only used here to look up the public bootstrap peers.
    #[cfg(target_os = "android")]
    let swarm = swarm.with_dns_config(libp2p::dns::ResolverConfig::cloudflare(), Default::default());
    #[cfg(not(target_os = "android"))]
    let swarm = swarm.with_dns()?;
    let mut swarm = swarm
        .with_relay_client(noise::Config::new, yamux::Config::default)?
        .with_behaviour(|k, relay_client| Behaviour {
            kad: {
                let id = k.public().to_peer_id();
                let protocol = if public { PUBLIC_KAD_PROTOCOL } else { KAD_PROTOCOL };
                let mut kad = kad::Behaviour::with_config(id, MemoryStore::new(id), kad_config_for(protocol));
                kad.set_mode(Some(kad::Mode::Client));
                kad
            },
            identify: identify::Behaviour::new(
                // On the public network only external (relay) addresses go out, never the LAN ones.
                identify::Config::new((if public { PUBLIC_IDENTIFY_PROTOCOL } else { IDENTIFY_PROTOCOL }).into(), k.public())
                    .with_hide_listen_addrs(public),
            ),
            ping: ping::Behaviour::new(ping::Config::new()),
            relay_client,
            dcutr: dcutr::Behaviour::new(k.public().to_peer_id()),
            stream: libp2p_stream::Behaviour::new(),
            upnp: upnp::tokio::Behaviour::default(),
        })?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(90)))
        .build();

    let mut main_quic = None;
    if !FOLLOW_INTERFACES {
        main_quic = Some(swarm.listen_on(format!("/ip4/0.0.0.0/udp/{}/quic-v1", cfg.port).parse()?).context("listen")?);
        // IPv6 and TCP are extra ways in; a machine without them still works.
        for extra in [format!("/ip6/::/udp/{}/quic-v1", cfg.port), format!("/ip4/0.0.0.0/tcp/{}", cfg.port), format!("/ip6/::/tcp/{}", cfg.port)] {
            if let Err(e) = swarm.listen_on(extra.parse()?) {
                (cfg.log)(format!("network: cannot listen on {extra}: {e}"));
            }
        }
    }
    let mut control = swarm.behaviour().stream.new_control();
    let mut incoming = control.accept(CALL_PROTOCOL).expect("one listener");
    let mut lan_in = control.accept(LAN_PROTOCOL).expect("one listener");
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
    let it = int_tx.clone();
    tokio::spawn(async move {
        while let Some((peer, mut stream)) = lan_in.next().await {
            let it = it.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let read = tokio::time::timeout(Duration::from_secs(10), (&mut stream).take(4096).read_to_end(&mut buf)).await;
                if !matches!(read, Ok(Ok(_))) {
                    return;
                }
                let list: Vec<String> = serde_json::from_slice(&buf).unwrap_or_default();
                let addrs: Vec<Multiaddr> = list.iter().filter_map(|a| a.parse().ok()).filter(is_direct_candidate).take(16).collect();
                let nat = list.iter().find_map(|a| Nat::parse(a));
                let _ = it.send(Internal::Lan(peer, addrs, nat));
            });
        }
    });
    let pace = if public { PUBLIC_PACE } else { LOCAL_PACE };
    let mut net = Net {
        swarm, local, me, log: cfg.log, public, pace, bootstrap, peers: HashMap::new(), serving: HashSet::new(),
        looking: HashSet::new(), wanted: HashMap::new(), queries: HashMap::new(), dialed: HashMap::new(),
        relays: HashMap::new(), relays_tried: HashSet::new(), announce_soon: false, int_tx, new_tx,
        port: cfg.port, interfaces: HashMap::new(),
        reach: cfg.reach, symmetric_nat: cfg.symmetric_nat, seen_from_outside: HashMap::new(), dial_errors_logged: HashSet::new(),
        mapped: HashSet::new(), joined: HashMap::new(), look_again: HashSet::new(),
        main_quic, main_quic_port: None, punch_listeners: HashSet::new(), punch_ports: Vec::new(),
        pretend: std::env::var("PALMWIRE_PRETEND_NAT").ok(),
        seen_by: HashSet::new(),
    };
    if net.pretend.as_deref() == Some("symmetric") {
        net.open_punch_sockets();
    }
    net.follow_interfaces();
    if public {
        (net.log)("network: public libp2p DHT".into());
    }
    net.connect_bootstrap();
    tokio::spawn(net.run(cmd_rx, int_rx));
    Ok((cmd_tx, new_rx, local))
}

struct Net {
    swarm: Swarm<Behaviour>,
    local: PeerId,
    me: Me,
    log: Arc<dyn Fn(String) + Send + Sync>,
    public: bool,
    pace: Pace,
    bootstrap: Vec<Multiaddr>,
    peers: HashMap<PeerId, PeerState>,
    serving: HashSet<Topic>,
    looking: HashSet<Topic>,
    /// Peers found under a topic we look for, waiting for (or holding) a channel.
    wanted: HashMap<PeerId, HashSet<Topic>>,
    queries: HashMap<kad::QueryId, Topic>,
    /// The address we reached each directly dialled peer at (public relays are picked from these).
    dialed: HashMap<PeerId, Multiaddr>,
    /// Public relay reservations we hold or are asking for.
    relays: HashMap<PeerId, ListenerId>,
    relays_tried: HashSet<PeerId>,
    /// Re-announce every served topic at the next short tick (addresses changed).
    announce_soon: bool,
    int_tx: mpsc::UnboundedSender<Internal>,
    new_tx: mpsc::UnboundedSender<NewChannel>,
    /// QUIC port asked for (0 picks one per listener).
    port: u16,
    /// On Android: one listener per local IPv4 address.
    interfaces: HashMap<Ipv4Addr, ListenerId>,
    reach: ReachMap,
    symmetric_nat: Arc<std::sync::atomic::AtomicBool>,
    /// The public IP and ports other peers see our QUIC socket at.
    seen_from_outside: HashMap<Ipv4Addr, HashSet<u16>>,
    /// Each distinct dial error is logged once (stale DHT records repeat them many times).
    dial_errors_logged: HashSet<String>,
    /// Ports the router opened for us (UPnP / NAT-PMP). Handed to peers over the relay, never
    /// published in the DHT.
    mapped: HashSet<Multiaddr>,
    /// When we started looking for each topic, and searches that found nobody (asked again soon).
    joined: HashMap<Topic, Instant>,
    look_again: HashSet<Topic>,
    /// The main IPv4 QUIC listener and its port: probes go out from its socket.
    main_quic: Option<ListenerId>,
    main_quic_port: Option<u16>,
    /// Extra sockets for the punch, opened once this network is seen to change ports.
    punch_listeners: HashSet<ListenerId>,
    punch_ports: Vec<u16>,
    /// Test switch PALMWIRE_PRETEND_NAT=cone|symmetric: claim that router type, using LAN
    /// addresses, so the punch can be tried on one network.
    pretend: Option<String>,
    /// Outside peers that told us where they see our QUIC socket.
    seen_by: HashSet<PeerId>,
}

impl Net {
    /// Android forbids the netlink watch libp2p uses to follow a 0.0.0.0 listener, so on the
    /// phone there is one listener per local IPv4 address, checked every few seconds as the
    /// phone moves between Wi-Fi and mobile data.
    fn follow_interfaces(&mut self) {
        if !FOLLOW_INTERFACES {
            return;
        }
        let now = local_ipv4s();
        let gone: Vec<Ipv4Addr> = self.interfaces.keys().filter(|ip| !now.contains(ip)).copied().collect();
        for ip in gone {
            if let Some(id) = self.interfaces.remove(&ip) {
                self.swarm.remove_listener(id);
            }
        }
        for ip in now {
            if self.interfaces.contains_key(&ip) {
                continue;
            }
            let addr = Multiaddr::empty().with(Protocol::Ip4(ip)).with(Protocol::Udp(self.port)).with(Protocol::QuicV1);
            match self.swarm.listen_on(addr) {
                Ok(id) => { self.interfaces.insert(ip, id); }
                Err(e) => (self.log)(format!("network: cannot listen on {ip}: {e}")),
            }
        }
    }

    /// Records how far we got with a peer, under every topic we found them by.
    fn set_reach(&self, peer: &PeerId, r: Reach) {
        let Some(topics) = self.wanted.get(peer) else { return };
        let mut map = self.reach.write().unwrap();
        for t in topics {
            let slot = map.entry(*t).or_default().peers.entry(*peer).or_insert(Reach::Found);
            // A failed punch stays shown while the relayed link lingers, until something better.
            if !(matches!(slot, Reach::PunchFailed(_)) && r == Reach::Relayed) {
                *slot = r.clone();
            }
        }
    }

    fn wanted_peer(&self, peer: &PeerId) -> bool {
        self.wanted.get(peer).is_some_and(|t| !t.is_empty())
    }

    /// Notes the address a peer sees us at. One QUIC socket seen at two ports means the
    /// router hands out a new port per destination, which defeats hole punching.
    fn seen_at(&mut self, by: PeerId, addr: &Multiaddr) {
        if FOLLOW_INTERFACES || is_relayed(addr) || !is_public_ip(addr) {
            return;
        }
        let (Some(ip), Some(port)) = (ip4_of(addr), addr.iter().find_map(|p| if let Protocol::Udp(port) = p { Some(port) } else { None })) else { return };
        self.seen_by.insert(by);
        let ports = self.seen_from_outside.entry(ip).or_default();
        if !ports.insert(port) {
            return;
        }
        (self.log)(format!("network: {by} sees us at {ip}:{port}"));
        if ports.len() == 2 && !self.symmetric_nat.swap(true, std::sync::atomic::Ordering::Relaxed) {
            (self.log)("network: this network gives us a new port for each peer (symmetric NAT); opening extra sockets to punch through it".into());
            self.open_punch_sockets();
        }
    }

    fn connect_bootstrap(&mut self) {
        for addr in self.bootstrap.clone() {
            if let Some(peer) = peer_of(&addr) {
                self.swarm.behaviour_mut().kad.add_address(&peer, addr.clone());
                if !self.public {
                    // Reachable through the boot node's relay, for the hole punch only.
                    let _ = self.swarm.listen_on(addr.clone().with(Protocol::P2pCircuit));
                }
            }
            let _ = self.swarm.dial(addr);
        }
        let _ = self.swarm.behaviour_mut().kad.bootstrap();
    }

    async fn run(mut self, mut cmds: mpsc::UnboundedReceiver<Command>, mut internal: mpsc::UnboundedReceiver<Internal>) {
        let mut provide = tokio::time::interval(self.pace.provide);
        let mut look = tokio::time::interval(self.pace.look);
        let mut reboot = tokio::time::interval(Duration::from_secs(60));
        let mut soon = tokio::time::interval(Duration::from_secs(5));
        let mut interfaces = tokio::time::interval(Duration::from_secs(5));
        let mut retry = tokio::time::interval(RETRY_EVERY);
        reboot.tick().await;
        loop {
            tokio::select! {
                event = self.swarm.select_next_some() => self.on_swarm(event),
                cmd = cmds.recv() => match cmd {
                    None | Some(Command::Shutdown) => break,
                    Some(Command::Join { topic, server, client }) => {
                        if server && self.serving.insert(topic) { self.provide(topic); }
                        if client && self.looking.insert(topic) {
                            self.joined.insert(topic, Instant::now());
                            self.reach.write().unwrap().entry(topic).or_default();
                            self.look(topic);
                        }
                    }
                    Some(Command::Leave { topic }) => {
                        if self.serving.remove(&topic) {
                            let key = dht_key(&topic, self.public);
                            self.swarm.behaviour_mut().kad.stop_providing(&key);
                        }
                        self.looking.remove(&topic);
                        self.joined.remove(&topic);
                        self.look_again.remove(&topic);
                        self.reach.write().unwrap().remove(&topic);
                        for set in self.wanted.values_mut() { set.remove(&topic); }
                    }
                },
                Some(msg) = internal.recv() => self.on_internal(msg),
                _ = provide.tick() => { for t in self.serving.clone() { self.provide(t); } }
                _ = interfaces.tick(), if FOLLOW_INTERFACES => self.follow_interfaces(),
                _ = soon.tick() => {
                    if std::mem::take(&mut self.announce_soon) { for t in self.serving.clone() { self.provide(t); } }
                    for t in std::mem::take(&mut self.look_again) {
                        if self.looking.contains(&t) { self.look(t); }
                    }
                }
                _ = retry.tick() => self.retry_direct(),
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

    /// On the public DHT a provider record is only useful with a relay address in it (servers
    /// drop records that carry no address), so announcing waits for the first reservation.
    fn provide(&mut self, t: Topic) {
        if self.public && !self.swarm.external_addresses().any(is_relayed) {
            return;
        }
        let key = dht_key(&t, self.public);
        let _ = self.swarm.behaviour_mut().kad.start_providing(key);
    }

    fn look(&mut self, t: Topic) {
        if self.queries.values().any(|q| *q == t) {
            return;
        }
        let key = dht_key(&t, self.public);
        let id = self.swarm.behaviour_mut().kad.get_providers(key);
        self.queries.insert(id, t);
    }

    /// Asks a public DHT peer that offers relaying for a reservation, until we hold enough.
    fn maybe_reserve(&mut self, peer: PeerId, protocols: &[StreamProtocol]) {
        if !self.public || self.relays.len() >= RELAYS_WANTED || self.relays.contains_key(&peer) || self.relays_tried.contains(&peer) {
            return;
        }
        if !protocols.contains(&HOP_PROTOCOL) {
            return;
        }
        let Some(addr) = self.dialed.get(&peer).filter(|a| is_public_ip(a)).cloned() else { return };
        let base: Multiaddr = addr.iter().filter(|p| !matches!(p, Protocol::P2p(_))).collect();
        self.relays_tried.insert(peer);
        if let Ok(id) = self.swarm.listen_on(base.with(Protocol::P2p(peer)).with(Protocol::P2pCircuit)) {
            self.relays.insert(peer, id);
        }
    }

    /// Our direct addresses for a peer on another network (see the module notes).
    fn our_candidates(&self) -> Vec<String> {
        // Test switch: act as if the two peers were on different networks (no LAN addresses).
        let no_lan = std::env::var_os("PALMWIRE_NO_LAN").is_some();
        let mut out: Vec<Multiaddr> = Vec::new();
        for a in self.swarm.listeners() {
            let udp = a.iter().find_map(|p| if let Protocol::Udp(port) = p { Some(port) } else { None });
            if udp.is_some_and(|p| self.punch_ports.contains(&p)) {
                continue;
            }
            let lan = is_lan(a) || (a.iter().any(|p| matches!(p, Protocol::Tcp(_))) && ip4_of(a).is_some_and(|ip| ip.is_private() || ip.is_loopback()));
            let v6 = ip6_of(a).is_some_and(|ip| is_global6(&ip));
            if (lan && !no_lan) || v6 {
                out.push(a.clone());
            }
        }
        out.extend(self.mapped.iter().cloned());
        // Where others see our QUIC socket. Only useful when the router keeps one port for all.
        if !self.symmetric_nat.load(std::sync::atomic::Ordering::Relaxed) {
            for (ip, ports) in &self.seen_from_outside {
                for port in ports {
                    out.push(Multiaddr::empty().with(Protocol::Ip4(*ip)).with(Protocol::Udp(*port)).with(Protocol::QuicV1));
                }
            }
        }
        let mut seen = HashSet::new();
        let mut list: Vec<String> = out.into_iter().filter(is_direct_candidate).map(|a| a.to_string()).filter(|a| seen.insert(a.clone())).take(16).collect();
        if let Some(nat) = self.our_nat() {
            list.push(nat.text());
        }
        list
    }

    /// True until two outside peers agree on our public port (or disagree, which means
    /// symmetric). While unsure we take both parts of the punch: neither hurts.
    fn nat_unsure(&self) -> bool {
        if self.pretend.is_some() || self.we_are_symmetric() {
            return false;
        }
        self.seen_by.len() < 2
    }

    fn we_are_symmetric(&self) -> bool {
        match self.pretend.as_deref() {
            Some("symmetric") => true,
            Some(_) => false,
            None => self.symmetric_nat.load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    /// How our router treats ports, once other peers have told us where they see us.
    fn our_nat(&self) -> Option<Nat> {
        if let Some(p) = self.pretend.as_deref() {
            // Lab only: our LAN address stands in for the public one.
            let port = self.main_quic_port?;
            let lan = self.swarm.listeners().filter_map(ip4_of).find(|ip| ip.is_private())?;
            return Some(if p == "symmetric" { Nat::Symmetric(lan) } else { Nat::Cone(std::net::SocketAddrV4::new(lan, port)) });
        }
        if FOLLOW_INTERFACES {
            return None;
        }
        let (ip, ports) = self.seen_from_outside.iter().next()?;
        if self.we_are_symmetric() {
            return Some(Nat::Symmetric(*ip));
        }
        (ports.len() == 1).then(|| Nat::Cone(std::net::SocketAddrV4::new(*ip, *ports.iter().next().unwrap())))
    }

    fn open_punch_sockets(&mut self) {
        if FOLLOW_INTERFACES || !self.punch_listeners.is_empty() {
            return;
        }
        for _ in 0..PUNCH_SOCKETS {
            match self.swarm.listen_on("/ip4/0.0.0.0/udp/0/quic-v1".parse().unwrap()) {
                Ok(id) => { self.punch_listeners.insert(id); }
                Err(e) => { (self.log)(format!("network: cannot open a punch socket: {e}")); break; }
            }
        }
    }

    /// The punch for one router that changes ports (see `PUNCH_SOCKETS`). Runs once a round.
    fn punch(&mut self, peer: PeerId) {
        let Some(theirs) = self.peers.get(&peer).and_then(|s| s.their_nat) else { return };
        let unsure = self.nat_unsure();
        let we_symmetric = self.we_are_symmetric();
        if unsure && matches!(theirs, Nat::Cone(_)) {
            // The sockets open now; their ports arrive by the next round.
            self.open_punch_sockets();
        }
        match theirs {
            Nat::Cone(addr) if we_symmetric || unsure => {
                if self.punch_ports.is_empty() {
                    return;
                }
                let target = std::net::SocketAddr::V4(addr);
                libp2p_quic::punch::dial_from(target, self.punch_ports.clone());
                let ma = Multiaddr::empty().with(Protocol::Ip4(*addr.ip())).with(Protocol::Udp(addr.port())).with(Protocol::QuicV1);
                for _ in 0..self.punch_ports.len() {
                    let _ = self.swarm.dial(DialOpts::peer_id(peer).addresses(vec![ma.clone()]).condition(PeerCondition::Always).build());
                }
                (self.log)(format!("network: punching to {peer} at {addr} from {} sockets", self.punch_ports.len()));
            }
            Nat::Symmetric(ip) if !we_symmetric => {
                let Some(port) = self.main_quic_port else { return };
                let Some(socket) = libp2p_quic::punch::socket(std::net::SocketAddr::from(([0, 0, 0, 0], port))) else {
                    (self.log)(format!("network: no socket on port {port} to probe from"));
                    return;
                };
                (self.log)(format!("network: probing {PROBES_PER_ROUND} ports of {ip} for {peer}"));
                tokio::spawn(async move {
                    for i in 0..PROBES_PER_ROUND {
                        // One byte: QUIC on the other side drops it, the routers on the way remember it.
                        let _ = socket.send_to(&[0u8], (ip, random_port()));
                        if i % 25 == 24 {
                            tokio::time::sleep(Duration::from_millis(15)).await;
                        }
                    }
                });
            }
            Nat::Symmetric(_) if we_symmetric && !unsure => {
                let state = self.peers.get_mut(&peer).unwrap();
                if !std::mem::replace(&mut state.both_symmetric_logged, true) {
                    (self.log)(format!("network: {peer} and we are both behind routers that change ports; no direct path"));
                }
                self.set_reach(&peer, Reach::BothSymmetric);
            }
            _ => {}
        }
    }

    /// Over a relayed connection, tell the peer our direct addresses (again when they change).
    fn send_lan(&mut self, peer: PeerId) {
        let addrs = self.our_candidates();
        let state = self.peers.entry(peer).or_default();
        if addrs.is_empty() || state.sent == addrs {
            return;
        }
        state.sent = addrs.clone();
        (self.log)(format!("network: sent {peer} {} direct address(es) over the relay", addrs.len()));
        let mut control = self.swarm.behaviour().stream.new_control();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(10), async move {
                let mut s = control.open_stream(peer, LAN_PROTOCOL).await.ok()?;
                s.write_all(&serde_json::to_vec(&addrs).ok()?).await.ok()?;
                s.close().await.ok()
            })
            .await;
        });
    }

    fn relayed_only(&self, peer: &PeerId) -> bool {
        self.peers.get(peer).is_some_and(|s| s.direct.is_empty() && !s.relayed.is_empty())
    }

    fn dial_theirs(&mut self, peer: PeerId) {
        let Some(state) = self.peers.get_mut(&peer) else { return };
        if (state.theirs.is_empty() && state.their_nat.is_none()) || state.rounds >= DIRECT_ROUNDS {
            return;
        }
        state.rounds += 1;
        let addrs = state.theirs.clone();
        if !addrs.is_empty() {
            let _ = self.swarm.dial(DialOpts::peer_id(peer).addresses(addrs).condition(PeerCondition::Always).build());
        }
        self.punch(peer);
    }

    /// Every few seconds while a peer is reachable through a relay only: send our addresses if
    /// they changed, dial theirs again, and after a failed hole punch drop the relayed link so
    /// the next search makes a new one (and DCUtR punches again).
    fn retry_direct(&mut self) {
        let peers: Vec<PeerId> = self.peers.keys().copied().filter(|p| self.relayed_only(p)).collect();
        for peer in peers {
            self.send_lan(peer);
            self.dial_theirs(peer);
            let wanted = self.wanted_peer(&peer);
            let state = self.peers.get_mut(&peer).unwrap();
            let out_of_direct = (state.theirs.is_empty() && state.their_nat.is_none()) || state.rounds >= DIRECT_ROUNDS;
            if wanted && state.punch_failed && out_of_direct && state.punch_rounds < PUNCH_ROUNDS {
                state.punch_rounds += 1;
                state.punch_failed = false;
                state.rounds = 0;
                (self.log)(format!("network: trying the hole punch to {peer} again ({} of {PUNCH_ROUNDS})", state.punch_rounds));
                for id in state.relayed.iter().copied().collect::<Vec<_>>() {
                    self.swarm.close_connection(id);
                }
            }
        }
    }

    fn on_swarm(&mut self, event: SwarmEvent<BehaviourEvent>) {
        match event {
            SwarmEvent::NewListenAddr { listener_id, address } => {
                let udp = address.iter().find_map(|p| if let Protocol::Udp(port) = p { Some(port) } else { None });
                if let Some(port) = udp {
                    if self.punch_listeners.contains(&listener_id) {
                        if !self.punch_ports.contains(&port) {
                            self.punch_ports.push(port);
                        }
                        return;
                    }
                    if Some(listener_id) == self.main_quic {
                        self.main_quic_port = Some(port);
                    }
                }
                // Providers are found at the addresses they publish. On the public network that
                // is the relay reservation only; LAN addresses stay off the DHT.
                let unspecified = ip_of(&address).is_some_and(|ip| ip.is_unspecified());
                let publish = if self.public { is_relayed(&address) } else { !unspecified };
                if publish {
                    self.swarm.add_external_address(address);
                    self.announce_soon = true;
                }
            }
            SwarmEvent::ExpiredListenAddr { address, .. } => {
                self.swarm.remove_external_address(&address);
            }
            SwarmEvent::ListenerClosed { listener_id, addresses, .. } => {
                for a in &addresses { self.swarm.remove_external_address(a); }
                self.relays.retain(|_, id| *id != listener_id);
            }
            SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. } => {
                let addr = match &endpoint {
                    ConnectedPoint::Dialer { address, .. } => address.clone(),
                    ConnectedPoint::Listener { send_back_addr, .. } => send_back_addr.clone(),
                };
                let relayed = is_relayed(&addr) || matches!(&endpoint, ConnectedPoint::Listener { local_addr, .. } if is_relayed(local_addr));
                if !relayed && endpoint.is_dialer() {
                    self.dialed.insert(peer_id, addr.clone());
                }
                if self.wanted_peer(&peer_id) {
                    if relayed {
                        (self.log)(format!("network: reached {peer_id} through a relay, trying a direct connection"));
                        self.set_reach(&peer_id, Reach::Relayed);
                    } else {
                        (self.log)(format!("network: direct connection to {peer_id} over {addr}"));
                    }
                }
                let state = self.peers.entry(peer_id).or_default();
                if relayed { state.relayed.insert(connection_id); } else { state.direct.insert(connection_id, addr.clone()); }
                if relayed {
                    self.send_lan(peer_id);
                } else {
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
            SwarmEvent::ConnectionClosed { peer_id, connection_id, num_established, .. } => {
                if num_established == 0 {
                    self.dialed.remove(&peer_id);
                }
                if let Some(state) = self.peers.get_mut(&peer_id) {
                    state.direct.remove(&connection_id);
                    state.relayed.remove(&connection_id);
                    if state.relayed.is_empty() && state.direct.is_empty() {
                        state.sent.clear();
                        state.rounds = 0;
                    }
                    self.maybe_open(peer_id);
                }
            }
            SwarmEvent::OutgoingConnectionError { peer_id: Some(peer), error, .. } if self.wanted_peer(&peer) => {
                let connected = self.peers.get(&peer).is_some_and(|s| !s.direct.is_empty() || !s.relayed.is_empty());
                let line = format!("network: could not dial {peer}: {error}");
                if self.dial_errors_logged.insert(line.clone()) {
                    (self.log)(line);
                }
                if !connected {
                    let short = error.to_string().lines().next().unwrap_or_default().chars().take(160).collect();
                    self.set_reach(&peer, Reach::DialFailed(short));
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. })) => {
                self.seen_at(peer_id, &info.observed_addr);
                self.maybe_reserve(peer_id, &info.protocols);
            }
            SwarmEvent::Behaviour(BehaviourEvent::Upnp(e)) => match e {
                upnp::Event::NewExternalAddr(addr) => {
                    (self.log)(format!("network: the router opened a port for us at {addr}"));
                    // Kept for peers we talk to; the public DHT only ever gets relay addresses.
                    if self.public {
                        self.swarm.remove_external_address(&addr);
                    }
                    self.mapped.insert(addr);
                }
                upnp::Event::ExpiredExternalAddr(addr) => {
                    self.mapped.remove(&addr);
                }
                upnp::Event::GatewayNotFound => (self.log)("network: no UPnP router found".into()),
                upnp::Event::NonRoutableGateway => (self.log)("network: the UPnP router is itself behind another router".into()),
            },
            SwarmEvent::Behaviour(BehaviourEvent::RelayClient(relay::client::Event::ReservationReqAccepted { relay_peer_id, renewal: false, .. })) => {
                if self.public {
                    (self.log)(format!("network: relay reservation at {relay_peer_id}"));
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed { id, result, step, .. })) => {
                match result {
                    QueryResult::Bootstrap(_) if step.last => self.announce_soon = true,
                    QueryResult::GetProviders(result) => {
                        let Some(&t) = self.queries.get(&id) else { return };
                        if let Ok(GetProvidersOk::FoundProviders { providers, .. }) = result {
                            for peer in providers {
                                if peer == self.local { continue; }
                                let new = self.wanted.entry(peer).or_default().insert(t);
                                if new {
                                    let line = format!("network: found {peer} in the DHT, connecting");
                                    if self.dial_errors_logged.insert(line.clone()) {
                                        (self.log)(line);
                                    }
                                    self.reach.write().unwrap().entry(t).or_default().peers.entry(peer).or_insert(Reach::Found);
                                }
                                let connected = self.peers.get(&peer).is_some_and(|s| !s.direct.is_empty() || !s.relayed.is_empty());
                                if connected {
                                    self.maybe_open(peer);
                                } else {
                                    // The query still holds the addresses it learnt, so dial now.
                                    if let Err(e) = self.swarm.dial(DialOpts::peer_id(peer).build()) {
                                        let line = format!("network: could not dial {peer}: {e}");
                                        if self.dial_errors_logged.insert(line.clone()) {
                                            (self.log)(line);
                                        }
                                        self.set_reach(&peer, Reach::DialFailed(e.to_string()));
                                    }
                                }
                            }
                        }
                        if step.last {
                            self.queries.remove(&id);
                            let mut map = self.reach.write().unwrap();
                            if let Some(r) = map.get_mut(&t) {
                                r.searched = true;
                                let early = self.joined.get(&t).is_some_and(|at| at.elapsed() < FAST_LOOK_FOR);
                                if r.peers.is_empty() && early {
                                    self.look_again.insert(t);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Dcutr(e)) => match e.result {
                Ok(_) => (self.log)(format!("network: hole punch to {} worked", e.remote_peer_id)),
                Err(error) => {
                    let mut why = error.to_string();
                    let mut src: Option<&dyn std::error::Error> = std::error::Error::source(&error);
                    while let Some(inner) = src {
                        why.push_str(&format!(": {inner}"));
                        src = inner.source();
                    }
                    (self.log)(format!("network: hole punch to {} failed: {why}", e.remote_peer_id));
                    self.peers.entry(e.remote_peer_id).or_default().punch_failed = true;
                    self.set_reach(&e.remote_peer_id, Reach::PunchFailed(why));
                }
            },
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
            Internal::Lan(peer, addrs, nat) => {
                // Only while the peer is reachable through a relay alone. Both sides dial at
                // once, which is what opens the way through most routers.
                if self.relayed_only(&peer) && (!addrs.is_empty() || nat.is_some()) {
                    let kind = nat.map(|n| n.text()).unwrap_or_else(|| "router type unknown".into());
                    (self.log)(format!("network: {peer} sent {} direct address(es), {kind}, dialling them", addrs.len()));
                    let state = self.peers.entry(peer).or_default();
                    state.theirs = addrs;
                    state.their_nat = nat;
                    state.rounds = 0;
                    self.send_lan(peer);
                    self.dial_theirs(peer);
                }
            }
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
                let path = state.direct.values().next().map(|a| a.to_string()).unwrap_or_default();
                (self.log)(format!("channel with {peer} open, direct over {path}"));
                let (ch, events) = Channel::start(ready);
                state.channel = Some((ch.clone(), outbound));
                let topics = self.wanted.get(&peer).map(|t| t.iter().copied().collect()).unwrap_or_default();
                let _ = self.new_tx.send(NewChannel { channel: ch, events, topics });
                self.set_reach(&peer, Reach::Connected);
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

#[cfg(test)]
mod tests {
    #[test]
    fn every_public_bootstrap_address_parses() {
        for a in super::PUBLIC_BOOTSTRAP {
            assert!(a.parse::<libp2p::Multiaddr>().is_ok(), "{a}");
        }
    }

    #[test]
    fn public_keys_are_rehashed_multihashes() {
        let t = super::topic("user", "alice");
        let k = super::dht_key(&t, true);
        assert_eq!(k.as_ref().len(), 34);
        assert_eq!(&k.as_ref()[..2], &[0x12, 0x20]);
        assert!(!k.as_ref().windows(32).any(|w| w == t), "the topic itself must not appear");
        assert_eq!(super::dht_key(&t, false).as_ref(), &t);
    }
}

/// See `Net::follow_interfaces`.
const FOLLOW_INTERFACES: bool = cfg!(target_os = "android");

/// The phone's usable IPv4 addresses (up, not loopback, not link-local).
#[cfg(target_os = "android")]
fn local_ipv4s() -> HashSet<Ipv4Addr> {
    let mut out = HashSet::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills a list we walk read-only and free once.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return out;
        }
        let mut at = head;
        while !at.is_null() {
            let ifa = &*at;
            at = ifa.ifa_next;
            if ifa.ifa_addr.is_null() || (*ifa.ifa_addr).sa_family as i32 != libc::AF_INET {
                continue;
            }
            if ifa.ifa_flags & (libc::IFF_UP as u32) == 0 {
                continue;
            }
            let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            if !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() {
                out.insert(ip);
            }
        }
        libc::freeifaddrs(head);
    }
    out
}

#[cfg(not(target_os = "android"))]
fn local_ipv4s() -> HashSet<Ipv4Addr> {
    HashSet::new()
}
