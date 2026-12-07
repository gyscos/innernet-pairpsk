//! Reading the pair peers and the server link from the WireGuard interface, and setting pair
//! PSKs.

use crate::{agent::Peer, link::DEAD_AFTER};
use ipnet::IpNet;
use std::{io, net::IpAddr, time::SystemTime};
use wireguard_control::{
    Backend, Device, DeviceUpdate, InterfaceName, Key, PeerConfigBuilder, PeerInfo,
};

/// The interface's peers other than the server, which is the peer routing `mailbox_ip`. A peer
/// is skipped unless it has exactly one allowed IP of host length (its innernet IP).
pub fn pair_peers(device: &Device, mailbox_ip: IpAddr, now: SystemTime) -> Vec<Peer> {
    device
        .peers
        .iter()
        .filter(|info| !routes(info, mailbox_ip))
        .filter_map(|info| {
            Some(Peer {
                public_key: info.config.public_key.clone(),
                ip: host_ip(info)?,
                needs_psk: needs_psk(info, now),
            })
        })
        .collect()
}

/// The pair has no PSK, or one that stopped working: it had handshakes, but none recently
/// (innernet keeps every peer in use with a keepalive). A pair that never had a handshake may
/// just have its other side offline.
fn needs_psk(info: &PeerInfo, now: SystemTime) -> bool {
    peer_psk(info).is_none()
        || info
            .stats
            .last_handshake_time
            .is_some_and(|time| now.duration_since(time).unwrap_or_default() >= DEAD_AFTER)
}

/// The peer's PSK, if it has one.
pub fn peer_psk(info: &PeerInfo) -> Option<Key> {
    info.config
        .preshared_key
        .clone()
        .filter(|psk| *psk != Key::zero())
}

/// The peer whose innernet IP is `ip`.
pub fn peer_by_ip(device: &Device, ip: IpAddr) -> Option<&PeerInfo> {
    device.peers.iter().find(|info| host_ip(info) == Some(ip))
}

/// This peer's link to the server, which is the peer routing `mailbox_ip`.
pub struct ServerLink {
    pub public_key: Key,
    /// `None` if the link has no PSK.
    pub psk: Option<Key>,
    pub last_handshake: Option<SystemTime>,
}

pub fn server_link(device: &Device, mailbox_ip: IpAddr) -> Option<ServerLink> {
    let info = device.peers.iter().find(|info| routes(info, mailbox_ip))?;
    Some(ServerLink {
        public_key: info.config.public_key.clone(),
        psk: peer_psk(info),
        last_handshake: info.stats.last_handshake_time,
    })
}

/// The peer's innernet IP: its only allowed IP, if of host length.
fn host_ip(info: &PeerInfo) -> Option<IpAddr> {
    let [allowed_ip] = info.config.allowed_ips.as_slice() else {
        return None;
    };
    let host_prefix = if allowed_ip.address.is_ipv4() {
        32
    } else {
        128
    };
    (allowed_ip.cidr == host_prefix).then_some(allowed_ip.address)
}

/// Sets `psk` for `peer`. A peer without a PSK is removed and re-added with it, so that the
/// current session, made without a PSK, ends now rather than at the next rekey.
pub fn set_psk(
    interface: &InterfaceName,
    backend: Backend,
    device: &Device,
    peer: &Key,
    psk: Key,
) -> Result<(), io::Error> {
    let info = device
        .peers
        .iter()
        .find(|info| info.config.public_key == *peer)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "peer left the interface"))?;
    if peer_psk(info).is_some() {
        return DeviceUpdate::new()
            .add_peer(PeerConfigBuilder::new(peer).set_preshared_key(psk))
            .apply(interface, backend);
    }
    let mut config = info.config.clone();
    config.preshared_key = Some(psk);
    DeviceUpdate::new()
        .remove_peer_by_key(peer)
        .apply(interface, backend)?;
    DeviceUpdate::new()
        .add_peer(PeerConfigBuilder::from_peer_config(config))
        .apply(interface, backend)
}

fn routes(info: &PeerInfo, ip: IpAddr) -> bool {
    info.config.allowed_ips.iter().any(|allowed_ip| {
        IpNet::new(allowed_ip.address, allowed_ip.cidr).is_ok_and(|net| net.contains(&ip))
    })
}
