//! Palmwire addition: two hooks for Hyperswarm-style hole punching through a router that
//! gives a new port for every destination (symmetric NAT).
//!
//! * `dial_from`: the next dials to a remote address leave from listeners bound to the given
//!   local ports, one port per dial, instead of the listener picked by hashing the address.
//!   The side behind the symmetric router dials from many sockets, so its router opens many
//!   ports at once.
//! * `socket`: a copy of a listener's UDP socket, to send small probes from the exact socket
//!   (and so the exact public port) the QUIC listener answers on.

use std::{
    collections::HashMap,
    net::{SocketAddr, UdpSocket},
    sync::Mutex,
};

static SOURCES: Mutex<Option<HashMap<SocketAddr, Vec<u16>>>> = Mutex::new(None);
static SOCKETS: Mutex<Option<HashMap<SocketAddr, UdpSocket>>> = Mutex::new(None);

/// The next `ports.len()` dials to `remote` each use one of these local ports, if a listener
/// is bound there. Replaces any ports still queued for `remote`.
pub fn dial_from(remote: SocketAddr, ports: Vec<u16>) {
    let mut map = SOURCES.lock().unwrap();
    map.get_or_insert_with(HashMap::new).insert(remote, ports);
}

pub(crate) fn take_source(remote: &SocketAddr) -> Option<u16> {
    let mut map = SOURCES.lock().unwrap();
    let ports = map.as_mut()?.get_mut(remote)?;
    let port = ports.pop();
    if ports.is_empty() {
        map.as_mut()?.remove(remote);
    }
    port
}

/// A copy of the socket of the listener bound to this local address (IP may be unspecified).
pub fn socket(local: SocketAddr) -> Option<UdpSocket> {
    let map = SOCKETS.lock().unwrap();
    map.as_ref()?.get(&local)?.try_clone().ok()
}

pub(crate) fn register(local: SocketAddr, socket: &UdpSocket) {
    if let Ok(copy) = socket.try_clone() {
        SOCKETS.lock().unwrap().get_or_insert_with(HashMap::new).insert(local, copy);
    }
}

pub(crate) fn unregister(local: &SocketAddr) {
    if let Some(map) = SOCKETS.lock().unwrap().as_mut() {
        map.remove(local);
    }
}
