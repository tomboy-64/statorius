//! What the scanner needs from the operating system: single probes of a set
//! size.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

use async_trait::async_trait;

use super::ScanRequest;
use crate::net::backend::socket_addr;
use crate::net::interfaces;

/// What came back for an echo request.
#[derive(Debug, Clone, PartialEq)]
pub enum Echo {
    Reply(Duration),
    /// A router (or this computer, if `from` is `None`) can't pass it on.
    TooBig {
        mtu: Option<u32>,
        from: Option<IpAddr>,
        rtt: Duration,
    },
    /// Its TTL ended at this router.
    Expired {
        from: IpAddr,
        rtt: Duration,
    },
    Unreachable(String),
    Silence,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Handshake {
    /// The largest segment this computer may send now: what the target
    /// announced, or less if the own path MTU is smaller.
    pub mss: u32,
    pub rtt: Duration,
}

/// Why there is no connection.
#[derive(Debug, Clone, PartialEq)]
pub enum NoConnection {
    Refused(Duration),
    Silence,
    Failed(String),
}

/// What happened to one segment.
#[derive(Debug, Clone, PartialEq)]
pub enum Segment {
    Acknowledged {
        rtt: Duration,
        retransmitted: u32,
    },
    /// The system learned that the path is narrower.
    TooBig {
        mtu: u32,
    },
    /// The system can't send one of this size, only up to this one.
    Limited(u32),
    Silence {
        retransmitted: u32,
    },
    NoConnection(NoConnection),
}

/// What the target sent in reply to a request. Which of these there are depends
/// on the system.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq)]
pub enum Response {
    Data {
        bytes: usize,
        /// Size of the packet around the largest segment.
        largest: u32,
        /// The largest packet that this computer allowed the target to send.
        allowed: u32,
        rtt: Duration,
    },
    /// The system doesn't tell the size of received segments.
    Unsupported,
    NoConnection(NoConnection),
}

/// All sizes are those of the whole IP packet.
#[async_trait]
pub trait Prober: Send {
    async fn ping(&mut self, size: u32, ttl: Option<u8>, wait: Duration) -> Echo;
    /// Connects without restricting the size, and disconnects.
    async fn handshake(&mut self, wait: Duration) -> Result<Handshake, NoConnection>;
    /// Sends one segment, so that the packet has this size.
    async fn send_segment(&mut self, size: u32, wait: Duration) -> Segment;
    /// Announces an MSS for packets of this size, sends the request and reads
    /// what comes, for as long as something does.
    async fn receive_segments(&mut self, size: u32, request: &[u8], wait: Duration) -> Response;

    async fn pause(&mut self, time: Duration) {
        tokio::time::sleep(time).await;
    }
}

pub struct Route {
    pub interface: String,
    pub mtu: u32,
    /// The path MTU the system assumes for this target.
    pub remembered: Option<u32>,
}

/// A UDP socket that knows the way to this address.
fn connected(address: IpAddr, zone: u32) -> std::io::Result<UdpSocket> {
    let any: SocketAddr = if address.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }.parse().unwrap();
    let socket = UdpSocket::bind(any)?;
    socket.connect(socket_addr(address, 9, zone))?;
    Ok(socket)
}

/// The path MTU that the system assumes at the moment.
#[cfg(windows)]
pub fn learned_mtu(address: IpAddr, zone: u32) -> Option<u32> {
    path_mtu(&connected(address, zone).ok()?, address.is_ipv6())
}

/// How packets to this address leave the computer. Sends nothing.
pub async fn route(address: IpAddr, zone: u32) -> Result<Route, String> {
    let find = move || {
        let socket = connected(address, zone).map_err(|e| e.to_string())?;
        let own = socket.local_addr().map_err(|e| e.to_string())?.ip();
        let has_own = |i: &netdev::Interface| match own {
            IpAddr::V4(own) => i.ipv4.iter().any(|net| net.addr() == own),
            IpAddr::V6(own) => (zone == 0 || i.index == zone) && i.ipv6.iter().any(|net| net.addr() == own),
        };
        let remembered = path_mtu(&socket, address.is_ipv6());
        let found = interfaces::list().into_iter().find(has_own);
        let mtu = found.as_ref().and_then(|i| i.mtu).filter(|mtu| *mtu > 0).or(remembered);
        Ok(Route {
            interface: found.map_or_else(|| own.to_string(), |i| i.friendly_name.unwrap_or(i.name)),
            mtu: mtu.unwrap_or(1500),
            remembered,
        })
    };
    tokio::task::spawn_blocking(find).await.map_err(|e| e.to_string())?
}

#[cfg(target_os = "linux")]
use super::linux as system;
#[cfg(windows)]
use super::windows as system;

#[cfg(any(target_os = "linux", windows))]
fn path_mtu(socket: &UdpSocket, ipv6: bool) -> Option<u32> {
    system::path_mtu(socket, ipv6)
}

#[cfg(any(target_os = "linux", windows))]
pub fn open(address: IpAddr, zone: u32, request: &ScanRequest) -> Result<Box<dyn Prober>, String> {
    Ok(Box::new(system::SystemProber::new(address, zone, request)))
}

#[cfg(not(any(target_os = "linux", windows)))]
fn path_mtu(_socket: &UdpSocket, _ipv6: bool) -> Option<u32> {
    None
}

#[cfg(not(any(target_os = "linux", windows)))]
pub fn open(_address: IpAddr, _zone: u32, _request: &ScanRequest) -> Result<Box<dyn Prober>, String> {
    Err("not available on this operating system".to_owned())
}

/// The start of a request that no server acts on, as it never ends.
pub fn filler(length: usize) -> Vec<u8> {
    let mut data = b"GET / HTTP/1.1\r\nX-Padding: ".to_vec();
    data.resize(length, b'x');
    data
}
