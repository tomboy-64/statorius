//! ICMP pings over a raw socket. Used on Windows, and on Linux if the system
//! doesn't allow the sockets of `echo_socket` - see `net::IcmpClients`.
//!
//! `surge_ping` opens the socket and decodes the packets. Its own `Client`
//! isn't used, because it takes a redirect for the answer to a ping, and only
//! reads 2048 bytes of a packet: Windows then reports an error instead of the
//! longer reply.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use surge_ping::{AsyncSocket, Config, ICMP, IcmpPacket, Icmpv4Packet, Icmpv6Packet};
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;

use super::backend::socket_addr;

const ICMP_HEADER_LEN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Reply,
    /// An ICMP error message instead, and who sent it.
    Error {
        kind: u8,
        code: u8,
        from: Option<IpAddr>,
    },
}

/// Whether the ICMP error means that the ping got lost. After a redirect the
/// router has still passed it on, so its reply is yet to come.
pub fn is_failure(ipv6: bool, kind: u8) -> bool {
    if ipv6 { matches!(kind, 1..=4) } else { matches!(kind, 3 | 11 | 12) }
}

/// What tells the pings in flight apart: address, identifier and sequence
/// number.
type Key = (IpAddr, u16, u16);

type Waiting = Arc<Mutex<HashMap<Key, oneshot::Sender<(Answer, Instant)>>>>;

/// One socket for every ping of an address family.
#[derive(Clone)]
pub struct RawEchoSocket(Arc<Shared>);

struct Shared {
    socket: AsyncSocket,
    waiting: Waiting,
    sent: Arc<Notify>,
    /// Held while sending to a group, see `set_group_loop`.
    #[cfg(target_os = "linux")]
    group: tokio::sync::Mutex<()>,
    reader: JoinHandle<()>,
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl RawEchoSocket {
    /// Fails if the system doesn't allow such sockets. Needs a tokio runtime.
    pub fn open(ipv6: bool) -> io::Result<Self> {
        let mut config = Config::builder().kind(if ipv6 { ICMP::V6 } else { ICMP::V4 });
        const SOCK_RAW: i32 = 3;
        if cfg!(target_os = "linux") {
            config = config.sock_type_hint(SOCK_RAW.into());
        }
        let socket = AsyncSocket::new(&config.build())?;
        // Where the system refuses a raw socket, surge-ping opens a ping socket
        // instead. The kernel puts its own identifier into the requests of
        // those, so no answer would be recognized.
        #[cfg(target_os = "linux")]
        if i32::from(socket.get_type()) != SOCK_RAW {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        let waiting = Waiting::default();
        let sent = Arc::new(Notify::new());
        let reader = tokio::spawn(read_answers(socket.clone(), waiting.clone(), sent.clone()));
        Ok(Self(Arc::new(Shared {
            socket,
            waiting,
            sent,
            #[cfg(target_os = "linux")]
            group: Default::default(),
            reader,
        })))
    }

    /// Sends one echo request and waits for what comes back; `None` if nothing
    /// does.
    pub async fn ping(
        &self,
        target: IpAddr,
        scope: u32,
        ident: u16,
        seq: u16,
        payload: &[u8],
        timeout: Duration,
    ) -> io::Result<Option<(Answer, Duration)>> {
        let key = (target, ident, seq);
        // Dropped after `rx`, which tells it that this ping is over.
        let _registration = Registration { waiting: &self.0.waiting, key };
        let (tx, mut rx) = oneshot::channel();
        self.0.waiting.lock().unwrap().insert(key, tx);

        let mut request = echo_request(target.is_ipv6(), ident, seq, payload);
        #[cfg(target_os = "linux")]
        let group = if target.is_multicast() {
            let group = self.0.group.lock().await;
            super::echo_socket::set_group_loop(self.0.socket.get_native_sock(), target)?;
            Some(group)
        } else {
            None
        };
        let sent_at = Instant::now();
        self.0.socket.send_to(&mut request, &socket_addr(target, 0, scope)).await?;
        #[cfg(target_os = "linux")]
        drop(group);
        self.0.sent.notify_one();
        match tokio::time::timeout(timeout, &mut rx).await {
            Ok(Ok((answer, at))) => Ok(Some((answer, at.saturating_duration_since(sent_at)))),
            Ok(Err(_)) | Err(_) => Ok(None),
        }
    }
}

pub fn echo_request(ipv6: bool, ident: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut request = vec![0; ICMP_HEADER_LEN + payload.len()];
    request[0] = if ipv6 { 128 } else { 8 };
    request[4..6].copy_from_slice(&ident.to_be_bytes());
    request[6..8].copy_from_slice(&seq.to_be_bytes());
    request[ICMP_HEADER_LEN..].copy_from_slice(payload);
    // With IPv6 the system fills in the checksum (RFC 3542, 3.1).
    if !ipv6 {
        let sum: u32 =
            request.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)]))).sum();
        let folded = (sum & 0xffff) + (sum >> 16);
        let checksum = !((folded & 0xffff) + (folded >> 16)) as u16;
        request[2..4].copy_from_slice(&checksum.to_be_bytes());
    }
    request
}

/// Forgets a ping that is over, or given up.
struct Registration<'a> {
    waiting: &'a Waiting,
    key: Key,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        let mut waiting = self.waiting.lock().unwrap();
        // The entry may already be that of a later ping.
        if waiting.get(&self.key).is_some_and(|tx| tx.is_closed()) {
            waiting.remove(&self.key);
        }
    }
}

/// Hands every answer to the ping waiting for it, for as long as the socket
/// exists.
async fn read_answers(socket: AsyncSocket, waiting: Waiting, sent: Arc<Notify>) {
    // Windows refuses to receive on a socket that has never sent anything.
    sent.notified().await;
    let mut buf = vec![0; 1 << 16]; // the largest packet there is
    loop {
        match socket.recv_from(&mut buf).await {
            Ok((length, from)) => {
                let at = Instant::now();
                let Some((key, answer)) = decode(&buf[..length], from.ip(), &socket) else { continue };
                let mut waiting = waiting.lock().unwrap();
                let key = if waiting.contains_key(&key) { Some(key) } else { group_ping(&waiting, key) };
                if let Some(tx) = key.and_then(|key| waiting.remove(&key)) {
                    let _ = tx.send((answer, at));
                }
            }
            // Doesn't keep a processor core busy if it fails every time.
            Err(_) => tokio::time::sleep(Duration::from_millis(1)).await,
        }
    }
}

/// The ping to a multicast group that a reply with this key belongs to. Its
/// members answer from their own addresses.
fn group_ping(waiting: &HashMap<Key, oneshot::Sender<(Answer, Instant)>>, (from, ident, seq): Key) -> Option<Key> {
    let is_it =
        |key: &&Key| key.0.is_multicast() && key.0.is_ipv6() == from.is_ipv6() && (key.1, key.2) == (ident, seq);
    waiting.keys().find(is_it).copied()
}

/// `None` for anything that doesn't end a ping.
fn decode(packet: &[u8], from: IpAddr, socket: &AsyncSocket) -> Option<(Key, Answer)> {
    let packet = match from {
        IpAddr::V4(from) => {
            // The own address isn't needed.
            let us = Ipv4Addr::UNSPECIFIED;
            IcmpPacket::V4(Icmpv4Packet::decode(packet, socket.get_type(), from, us).ok()?)
        }
        IpAddr::V6(from) => IcmpPacket::V6(Icmpv6Packet::decode(packet, from).ok()?),
    };
    let (kind, code) = match &packet {
        IcmpPacket::V4(p) => (p.get_icmp_type().0, p.get_icmp_code().0),
        IcmpPacket::V6(p) => (p.get_icmpv6_type().0, p.get_icmpv6_code().0),
    };
    let answer = match (from.is_ipv6(), kind) {
        (false, 0) | (true, 129) => Answer::Reply,
        (ipv6, _) if is_failure(ipv6, kind) => Answer::Error { kind, code, from: Some(from) },
        _ => return None,
    };
    let key = (packet.real_destination(), packet.get_identifier().into_u16(), packet.get_sequence().into_u16());
    Some((key, answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TIMEOUT: Duration = Duration::from_millis(1500);
    const LO: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// `None` (test skipped) if this user may not open such a socket.
    fn open(ipv6: bool) -> Option<RawEchoSocket> {
        let socket = RawEchoSocket::open(ipv6);
        if let Err(e) = &socket {
            assert!(!crate::net::on_windows_runner(), "no raw ICMP socket: {e}");
            eprintln!("skipped: no raw ICMP socket ({e})");
        }
        socket.ok()
    }

    #[tokio::test]
    async fn payloads_of_every_size_are_answered() {
        let Some(socket) = open(false) else { return };
        for (seq, size) in [0, 1, 56, 2020, 3001, 65_507].into_iter().enumerate() {
            let answer = socket.ping(LO, 0, 7, seq as u16, &vec![0xa5; size], TIMEOUT).await;
            assert!(matches!(answer, Ok(Some((Answer::Reply, _)))), "{size}: {answer:?}");
        }
        assert!(socket.0.waiting.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn pings_at_the_same_time_get_their_own_answers() {
        let Some(socket) = open(false) else { return };
        let pings: Vec<_> = (1..=50u16)
            .map(|i| {
                let socket = socket.clone();
                let target = Ipv4Addr::from(0x7f01_0000 + u32::from(i % 10)).into();
                tokio::spawn(async move { socket.ping(target, 0, i, 1, &[0; 56], TIMEOUT).await })
            })
            .collect();
        for ping in pings {
            let answer = ping.await.unwrap();
            assert!(matches!(answer, Ok(Some((Answer::Reply, _)))), "{answer:?}");
        }
    }

    #[tokio::test]
    async fn ipv6_replies_are_received() {
        if std::net::UdpSocket::bind("[::1]:0").is_err() {
            eprintln!("skipped: no IPv6");
            return;
        }
        let Some(socket) = open(true) else { return };
        let answer = socket.ping("::1".parse().unwrap(), 0, 7, 1, &[0; 3000], TIMEOUT).await;
        assert!(matches!(answer, Ok(Some((Answer::Reply, _)))), "{answer:?}");
    }

    /// The far end of the cable sends an ICMP message about each request, then
    /// the reply to it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_redirect_is_not_the_answer_but_an_error_is() {
        use crate::net::l2_engine::{
            open_capture,
            veth_tests::{Cable, ip, network},
        };
        use crate::net::l2_frame::{build_ethernet_frame, build_ipv4_packet, icmp_protocol};

        let net = network(15);
        let Some(cable) = Cable::new("i", &format!("{net}.1/24"), None) else { return };
        let Some(socket) = open(false) else { return };
        let near = cable.context(&format!("{net}.1"));
        assert!(ip(&format!("neigh add {net}.2 lladdr 02:00:00:00:09:09 dev {}", cable.near)));
        let mut far = near.clone();
        far.name = cable.far.clone();
        let mut wire = open_capture(&far).unwrap();
        let target: Ipv4Addr = format!("{net}.2").parse().unwrap();
        let router: Ipv4Addr = format!("{net}.3").parse().unwrap();
        std::thread::spawn(move || {
            let end = Instant::now() + Duration::from_secs(4);
            while Instant::now() < end {
                let Ok(frame) = wire.next_packet().map(|p| p.data.to_vec()) else { continue };
                // An IPv4 echo request without header options.
                if frame.len() < 42 || frame[12..14] != [8, 0] || frame[23] != 1 || frame[34] != 8 {
                    continue;
                }
                let seq = frame[41];
                let checked = |mut message: Vec<u8>| {
                    message[2..4].fill(0);
                    let sum: u32 = message.chunks(2).map(|c| u32::from(c[0]) << 8 | u32::from(c[1])).sum();
                    let sum = (sum & 0xffff) + (sum >> 16);
                    message[2..4].copy_from_slice(&(!(sum as u16)).to_be_bytes());
                    message
                };
                let kind = if seq == 1 { 5 } else { 3 };
                let mut about = vec![kind, 1, 0, 0, router.octets()[0], router.octets()[1], router.octets()[2], 4];
                about.extend(&frame[14..42]);
                let mut reply = frame[34..].to_vec();
                reply[0] = 0;
                for (from, message) in [(router, checked(about)), (target, checked(reply))] {
                    let packet = build_ipv4_packet(from, near.ipv4, icmp_protocol(), 1, &message);
                    let frame = build_ethernet_frame(near.mac, near.mac, None, 0x0800, &packet);
                    wire.sendpacket(frame).unwrap();
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        });
        let answer = socket.ping(target.into(), 0, 9, 1, &[0; 56], TIMEOUT).await;
        assert!(matches!(answer, Ok(Some((Answer::Reply, _)))), "{answer:?}");
        let answer = socket.ping(target.into(), 0, 9, 2, &[0; 56], TIMEOUT).await.unwrap().unwrap().0;
        assert_eq!(answer, Answer::Error { kind: 3, code: 1, from: Some(router.into()) });
    }

    /// A host answers a ping to a group from its own address.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_multicast_ping_is_answered() {
        use crate::net::l2_engine::veth_tests::{Cable, ip, network};
        let net = network(17);
        let Some(cable) = Cable::new("x", &format!("{net}.1/24"), Some(&format!("{net}.2/24"))) else { return };
        let Some(socket) = open(false) else { return };
        let ns = cable.namespace.as_ref().unwrap();
        assert!(ip(&format!("netns exec {ns} sysctl -qw net.ipv4.icmp_echo_ignore_broadcasts=0")));
        assert!(ip(&format!("route add 224.0.0.1/32 dev {}", cable.near)));
        let direct = socket.ping(format!("{net}.2").parse().unwrap(), 0, 9, 1, &[0; 56], TIMEOUT).await;
        assert!(matches!(direct, Ok(Some((Answer::Reply, _)))), "{direct:?}");
        let group = socket.ping("224.0.0.1".parse().unwrap(), 0, 9, 2, &[0; 56], TIMEOUT).await;
        assert!(matches!(group, Ok(Some((Answer::Reply, _)))), "{group:?}");
    }
}
