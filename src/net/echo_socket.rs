//! Linux's unprivileged ICMP sockets ("ping sockets", `SOCK_DGRAM`), which
//! desktop systems allow for everyone (`net.ipv4.ping_group_range`).
//!
//! Such a socket only receives echo replies. That a router reported "host
//! unreachable" or "TTL exceeded" instead is found in the socket's error queue.
//! `raw_echo` is for raw sockets and other systems - see `net::IcmpClients`.

use std::collections::HashMap;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::backend::socket_addr;
use super::raw_echo::{Answer, is_failure};
use super::scope;

const ICMP_HEADER_LEN: usize = 8;

/// How often a send is tried. The socket is shared, so sending fails with the
/// ICMP error that the ping of another target got, once for each.
const SEND_ATTEMPTS: usize = 16;

/// What tells the pings in flight apart: address, interface of a link-local
/// address, and sequence number. The kernel assigns the identifier, the same
/// one for the whole socket.
///
/// The members of a multicast group answer from their own addresses. Pings to
/// groups therefore have a socket of their own, on which the sequence number
/// alone tells them apart.
type Key = (IpAddr, u32, u16);

const ANY_GROUP: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

fn key(address: IpAddr, scope: u32, seq: u16) -> Key {
    (address, if scope::needs_scope(address) { scope } else { 0 }, seq)
}

type Waiting = Arc<Mutex<HashMap<Key, oneshot::Sender<(Answer, Instant)>>>>;

/// The sockets for every ping of an address family.
#[derive(Clone)]
pub struct EchoSocket {
    hosts: Arc<Shared>,
    groups: Arc<Shared>,
}

struct Shared {
    socket: Arc<AsyncFd<OwnedFd>>,
    waiting: Waiting,
    /// Whether this is the socket for multicast groups.
    for_groups: bool,
    /// Held while sending to a group, see `set_group_loop`.
    group: tokio::sync::Mutex<()>,
    /// The next sequence number of every target, by address and interface. It
    /// goes on when a pinger is restarted, so that a late reply to the old one
    /// isn't taken for an answer to the new one.
    next_seq: Mutex<HashMap<(IpAddr, u32), u16>>,
    reader: JoinHandle<()>,
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl EchoSocket {
    /// Fails if the system doesn't allow such sockets. Needs a tokio runtime.
    pub fn open(ipv6: bool) -> io::Result<Self> {
        let open = |for_groups| Shared::open(ipv6, for_groups).map(Arc::new);
        Ok(Self { hosts: open(false)?, groups: open(true)? })
    }

    /// Sends one echo request and waits for what comes back; `None` if nothing
    /// does.
    pub async fn ping(
        &self,
        target: IpAddr,
        scope: u32,
        payload: &[u8],
        timeout: Duration,
    ) -> io::Result<Option<(Answer, Duration)>> {
        let socket = if target.is_multicast() { &self.groups } else { &self.hosts };
        socket.ping(target, scope, payload, timeout).await
    }
}

impl Shared {
    fn open(ipv6: bool, for_groups: bool) -> io::Result<Self> {
        let (domain, protocol, level, option) = if ipv6 {
            (libc::AF_INET6, libc::IPPROTO_ICMPV6, libc::SOL_IPV6, libc::IPV6_RECVERR)
        } else {
            (libc::AF_INET, libc::IPPROTO_ICMP, libc::SOL_IP, libc::IP_RECVERR)
        };
        let kind = libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
        // SAFETY: a plain system call; the descriptor is owned by nobody else.
        let socket = unsafe {
            let fd = libc::socket(domain, kind, protocol);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd)
        };
        set_option(&socket, level, option, 1)?;
        // Room for the replies of a large sweep, which arrive all at once. The
        // system may grant less.
        let _ = set_option(&socket, libc::SOL_SOCKET, libc::SO_RCVBUF, 4 << 20);

        // SAFETY: the socket is owned by the `AsyncFd`, which closes it last.
        let socket = Arc::new(unsafe { AsyncFd::register(socket) }?);
        let waiting = Waiting::default();
        let reader = tokio::spawn(read_answers(socket.clone(), waiting.clone(), for_groups));
        let (group, next_seq) = Default::default();
        Ok(Self { socket, waiting, for_groups, group, next_seq, reader })
    }

    async fn ping(
        &self,
        target: IpAddr,
        scope: u32,
        payload: &[u8],
        timeout: Duration,
    ) -> io::Result<Option<(Answer, Duration)>> {
        let key = self.next_key(target, scope);
        // Dropped after `rx`, which tells it that this ping is over.
        let _registration = Registration { waiting: &self.waiting, key };
        let (tx, mut rx) = oneshot::channel();
        self.waiting.lock().unwrap().insert(key, tx);

        // The kernel fills in the checksum and the identifier.
        let mut request = vec![0; ICMP_HEADER_LEN + payload.len()];
        request[0] = if target.is_ipv6() { 128 } else { 8 };
        request[6..8].copy_from_slice(&key.2.to_be_bytes());
        request[ICMP_HEADER_LEN..].copy_from_slice(payload);

        let group = if self.for_groups {
            let group = self.group.lock().await;
            set_group_loop(self.socket.get_ref().as_raw_fd(), target)?;
            Some(group)
        } else {
            None
        };
        let sent_at = Instant::now();
        self.send(&request, socket_addr(target, 0, scope)).await?;
        drop(group);
        match tokio::time::timeout(timeout, &mut rx).await {
            Ok(Ok((answer, at))) => Ok(Some((answer, at.saturating_duration_since(sent_at)))),
            Ok(Err(_)) | Err(_) => Ok(None),
        }
    }

    fn next_key(&self, target: IpAddr, scope: u32) -> Key {
        let (address, scope, _) = if self.for_groups { (ANY_GROUP, 0, 0) } else { key(target, scope, 0) };
        let mut next_seq = self.next_seq.lock().unwrap();
        let next = next_seq.entry((address, scope)).or_default();
        let seq = *next;
        *next = next.wrapping_add(1);
        (address, scope, seq)
    }

    async fn send(&self, request: &[u8], to: SocketAddr) -> io::Result<()> {
        let (address, address_len) = to_c(to);
        let mut attempt = 1;
        loop {
            let sent = self
                .socket
                .async_io(Interest::WRITABLE, |socket| {
                    // SAFETY: the pointers and sizes are those of `request` and
                    // `address`.
                    let sent = unsafe {
                        libc::sendto(
                            socket.as_raw_fd(),
                            request.as_ptr().cast(),
                            request.len(),
                            0,
                            (&raw const address).cast(),
                            address_len,
                        )
                    };
                    if sent < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
                })
                .await;
            match sent {
                Err(_) if attempt < SEND_ATTEMPTS => attempt += 1,
                result => return result,
            }
        }
    }
}

/// Whether this computer gets the next request to `group`, too: it would answer
/// before anybody else, as if there was someone. Only a group that doesn't
/// leave the computer (`ff01::`) has no other members.
pub fn set_group_loop(socket: libc::c_int, group: IpAddr) -> io::Result<()> {
    let (level, option, on) = match group {
        IpAddr::V4(_) => (libc::SOL_IP, libc::IP_MULTICAST_LOOP, 0),
        IpAddr::V6(ip) => {
            (libc::SOL_IPV6, libc::IPV6_MULTICAST_LOOP, i32::from(ip.segments()[0] & 0xf == 1))
        }
    };
    set_raw_option(socket, level, option, on)
}

fn set_option(socket: &OwnedFd, level: libc::c_int, option: libc::c_int, value: libc::c_int) -> io::Result<()> {
    set_raw_option(socket.as_raw_fd(), level, option, value)
}

pub fn set_raw_option(socket: libc::c_int, level: libc::c_int, option: libc::c_int, value: libc::c_int) -> io::Result<()> {
    let size = size_of_val(&value) as _;
    // SAFETY: the pointer and the size are those of `value`.
    match unsafe { libc::setsockopt(socket, level, option, (&raw const value).cast(), size) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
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
async fn read_answers(socket: Arc<AsyncFd<OwnedFd>>, waiting: Waiting, for_groups: bool) {
    loop {
        let Ok(mut ready) = socket.ready(Interest::READABLE | Interest::ERROR).await else { return };
        let fd = ready.get_inner().as_raw_fd();
        for flags in [libc::MSG_ERRQUEUE, 0] {
            let mut errors = 0;
            loop {
                match receive(fd, flags) {
                    Ok(Some((key, answer))) => {
                        let key = if for_groups { (ANY_GROUP, 0, key.2) } else { key };
                        if let Some(tx) = waiting.lock().unwrap().remove(&key) {
                            let _ = tx.send((answer, Instant::now()));
                        }
                    }
                    Ok(None) => {} // nothing about a ping
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    // Announces what is in the error queue, once for each.
                    Err(_) if errors < SEND_ATTEMPTS => errors += 1,
                    Err(_) => break,
                }
            }
        }
        // Has no effect if something has arrived since.
        ready.clear_ready();
    }
}

/// Reads one message: an echo reply, or with `MSG_ERRQUEUE` an error.
fn receive(fd: libc::c_int, flags: libc::c_int) -> io::Result<Option<(Key, Answer)>> {
    // Only the ICMP header is of interest: that of the reply or, with an error,
    // that of our request.
    let mut header = [0u8; ICMP_HEADER_LEN];
    let mut control = [0u64; 64]; // aligned for `cmsghdr`
    // SAFETY: all of these are plain C structures, for which zero is valid. The
    // pointers in `message` are to local variables that outlive the call, with
    // their sizes. The `CMSG_*` macros only visit what the kernel has written.
    unsafe {
        let mut address: libc::sockaddr_storage = zeroed();
        let mut part = libc::iovec { iov_base: header.as_mut_ptr().cast(), iov_len: header.len() };
        let mut message: libc::msghdr = zeroed();
        message.msg_name = (&raw mut address).cast();
        message.msg_namelen = size_of_val(&address) as _;
        message.msg_iov = &mut part;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = size_of_val(&control) as _;
        let length = libc::recvmsg(fd, &mut message, flags);
        if length < 0 {
            return Err(io::Error::last_os_error());
        }
        // For an error, the address that the request went to.
        let Some(SocketAddrParts { ip, scope }) = from_c(&address) else { return Ok(None) };
        if (length as usize) < ICMP_HEADER_LEN {
            return Ok(None);
        }
        let key = key(ip, scope, u16::from_be_bytes([header[6], header[7]]));
        if flags & libc::MSG_ERRQUEUE == 0 {
            return Ok(matches!(header[0], 0 | 129).then_some((key, Answer::Reply)));
        }

        let mut entry = libc::CMSG_FIRSTHDR(&message);
        while !entry.is_null() {
            let origin = ((*entry).cmsg_level, (*entry).cmsg_type);
            if matches!(origin, (libc::SOL_IP, libc::IP_RECVERR) | (libc::SOL_IPV6, libc::IPV6_RECVERR)) {
                let error: *const libc::sock_extended_err = libc::CMSG_DATA(entry).cast();
                let mut offender: libc::sockaddr_storage = zeroed();
                let available = (*entry).cmsg_len as usize - (libc::CMSG_LEN(0) as usize) - size_of_val(&*error);
                std::ptr::copy_nonoverlapping(
                    error.add(1).cast::<u8>(),
                    (&raw mut offender).cast(),
                    available.min(size_of_val(&offender)),
                );
                let error = error.read_unaligned();
                return Ok(failure(&error).map(|kind| {
                    let from = from_c(&offender).map(|address| address.ip);
                    (key, Answer::Error { kind, code: error.ee_code, from })
                }));
            }
            entry = libc::CMSG_NXTHDR(&message, entry);
        }
        Ok(None)
    }
}

/// The kind of ICMP message, if this entry is about one that ends the ping.
fn failure(error: &libc::sock_extended_err) -> Option<u8> {
    let ipv6 = match error.ee_origin {
        libc::SO_EE_ORIGIN_ICMP => false,
        libc::SO_EE_ORIGIN_ICMP6 => true,
        _ => return None,
    };
    is_failure(ipv6, error.ee_type).then_some(error.ee_type)
}

pub fn to_c(address: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: zero is valid for every field, and `sockaddr_storage` is made to
    // hold any kind of address.
    unsafe {
        let mut storage: libc::sockaddr_storage = zeroed();
        let length = match address {
            SocketAddr::V4(v4) => {
                let c = &mut *(&raw mut storage).cast::<libc::sockaddr_in>();
                c.sin_family = libc::AF_INET as _;
                c.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
                size_of::<libc::sockaddr_in>()
            }
            SocketAddr::V6(v6) => {
                let c = &mut *(&raw mut storage).cast::<libc::sockaddr_in6>();
                c.sin6_family = libc::AF_INET6 as _;
                c.sin6_addr.s6_addr = v6.ip().octets();
                c.sin6_scope_id = v6.scope_id();
                size_of::<libc::sockaddr_in6>()
            }
        };
        (storage, length as _)
    }
}

pub struct SocketAddrParts {
    pub ip: IpAddr,
    pub scope: u32,
}

pub fn from_c(address: &libc::sockaddr_storage) -> Option<SocketAddrParts> {
    let pointer: *const libc::sockaddr_storage = address;
    // SAFETY: the family tells which kind of address the storage holds.
    unsafe {
        match i32::from(address.ss_family) {
            libc::AF_INET => {
                let c = &*pointer.cast::<libc::sockaddr_in>();
                let ip = Ipv4Addr::from(c.sin_addr.s_addr.to_ne_bytes());
                Some(SocketAddrParts { ip: ip.into(), scope: 0 })
            }
            libc::AF_INET6 => {
                let c = &*pointer.cast::<libc::sockaddr_in6>();
                let ip = Ipv6Addr::from(c.sin6_addr.s6_addr);
                Some(SocketAddrParts { ip: ip.into(), scope: c.sin6_scope_id })
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::l2_engine::open_capture;
    use crate::net::l2_engine::veth_tests::{Cable, ip, network};
    use crate::net::l2_frame::InterfaceContext;

    const TIMEOUT: Duration = Duration::from_millis(1500);

    /// `None` (test skipped) if this user may not open such a socket.
    fn open(ipv6: bool) -> Option<EchoSocket> {
        let socket = EchoSocket::open(ipv6);
        if let Err(e) = &socket {
            eprintln!("skipped: no unprivileged ICMP socket ({e}), see net.ipv4.ping_group_range");
        }
        socket.ok()
    }

    async fn ping(socket: &EchoSocket, target: &str) -> Option<Answer> {
        let target = target.parse().unwrap();
        socket.ping(target, 0, &[0; 56], TIMEOUT).await.unwrap().map(|(answer, _)| answer)
    }

    #[tokio::test]
    async fn many_targets_share_the_socket() {
        let Some(socket) = open(false) else { return };
        let pings: Vec<_> = (1..=200u32)
            .map(|i| {
                let socket = socket.clone();
                let target = IpAddr::V4(Ipv4Addr::from(0x7f01_0000 + i));
                tokio::spawn(async move { socket.ping(target, 0, &[0; 56], TIMEOUT).await })
            })
            .collect();
        for ping in pings {
            let (answer, rtt) = ping.await.unwrap().unwrap().unwrap();
            assert!(answer == Answer::Reply && rtt < TIMEOUT, "{answer:?} {rtt:?}");
        }
        for size in [0, 65_507] {
            let answer = socket.ping(Ipv4Addr::LOCALHOST.into(), 0, &vec![0; size], TIMEOUT).await;
            assert!(matches!(answer, Ok(Some((Answer::Reply, _)))), "{size}: {answer:?}");
        }
        assert!(socket.hosts.waiting.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn ipv6_replies_are_received() {
        if std::net::UdpSocket::bind("[::1]:0").is_err() {
            eprintln!("skipped: no IPv6");
            return;
        }
        let Some(socket) = open(true) else { return };
        assert_eq!(ping(&socket, "::1").await, Some(Answer::Reply));
    }

    /// The far end of the cable is a router that knows no way to
    /// 198.51.100.0/24, and drops what is for half of it.
    #[tokio::test]
    async fn icmp_errors_reach_the_ping_they_belong_to() {
        let net = network(6);
        let Some(cable) = Cable::new("u", &format!("{net}.1/24"), Some(&format!("{net}.2/24"))) else { return };
        let Some(socket) = open(false) else { return };
        let ns = cable.namespace.as_ref().unwrap();
        assert!(ip(&format!("netns exec {ns} sysctl -qw net.ipv4.ip_forward=1 net.ipv4.icmp_ratelimit=0")));
        assert!(ip(&format!("-n {ns} route add unreachable 198.51.100.0/24")));
        assert!(ip(&format!("-n {ns} route add blackhole 198.51.100.128/25")));
        assert!(ip(&format!("-n {ns} route add 203.0.113.0/24 via {net}.3")));
        assert!(ip(&format!("route add 198.51.100.0/24 via {net}.2")));
        assert!(ip(&format!("route add 203.0.113.0/24 via {net}.2")));

        let router = Some(format!("{net}.2").parse().unwrap());
        let unreachable = Some(Answer::Error { kind: 3, code: 1, from: router });
        assert_eq!(ping(&socket, "198.51.100.7").await, unreachable);
        assert_eq!(ping(&socket, "198.51.100.200").await, None);

        set_option(socket.hosts.socket.get_ref(), libc::SOL_IP, libc::IP_TTL, 1).unwrap();
        let expired = Some(Answer::Error { kind: 11, code: 0, from: router });
        assert_eq!(ping(&socket, "203.0.113.7").await, expired);
        // Many errors at once don't get in the way of each other, nor of pings
        // that work. (The kernel sends at most 50 errors at once.)
        let pings: Vec<_> = (1..=30)
            .map(|i| {
                let (socket, host) = (socket.clone(), format!("{net}.2"));
                tokio::spawn(async move {
                    let bad = ping(&socket, &format!("203.0.113.{i}")).await;
                    (bad, ping(&socket, &host).await)
                })
            })
            .collect();
        for ping in pings {
            assert_eq!(ping.await.unwrap(), (expired, Some(Answer::Reply)));
        }
        assert!(socket.hosts.waiting.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn icmpv6_errors_and_link_local_replies_reach_their_pings() {
        let net = network(9);
        let Some(cable) = Cable::new("v", &format!("{net}.1/24"), Some(&format!("{net}.2/24"))) else { return };
        let Some(socket) = open(true) else { return };
        let (ns, near, far) = (cable.namespace.as_ref().unwrap(), &cable.near, &cable.far);
        if !ip(&format!("addr add 2001:db8:6::1/64 dev {near} nodad")) {
            eprintln!("skipped: no IPv6");
            return;
        }
        assert!(ip(&format!("-n {ns} addr add 2001:db8:6::2/64 dev {far} nodad")));
        assert!(ip(&format!("-n {ns} addr add fe80::2/64 dev {far} nodad")));
        assert!(ip(&format!("addr add fe80::1/64 dev {near} nodad")));
        assert!(ip(&format!("netns exec {ns} sysctl -qw net.ipv6.conf.all.forwarding=1")));
        assert!(ip(&format!("-n {ns} route add unreachable 2001:db8:7::/48")));
        assert!(ip("route add 2001:db8:7::/48 via 2001:db8:6::2"));

        assert_eq!(ping(&socket, "2001:db8:6::2").await, Some(Answer::Reply));
        let from = Some("2001:db8:6::2".parse().unwrap());
        let unreachable = Some(Answer::Error { kind: 1, code: 0, from });
        assert_eq!(ping(&socket, "2001:db8:7::7").await, unreachable);
        let index = std::fs::read_to_string(format!("/sys/class/net/{near}/ifindex")).unwrap();
        let scope = index.trim().parse().unwrap();
        let answer = socket.ping("fe80::2".parse().unwrap(), scope, &[0; 56], TIMEOUT).await;
        assert!(matches!(answer, Ok(Some((Answer::Reply, _)))), "{answer:?}");
    }

    #[tokio::test]
    async fn a_later_ping_with_the_same_number_takes_over() {
        let net = network(7);
        let Some(cable) = Cable::new("r", &format!("{net}.1/24"), None) else { return };
        let Some(socket) = open(false) else { return };
        // Nobody answers there.
        assert!(ip(&format!("neigh add {net}.77 lladdr 02:00:00:00:09:99 dev {}", cable.near)));
        let target = format!("{net}.77");
        let started = Instant::now();
        let first = tokio::spawn({
            let (socket, target) = (socket.clone(), target.clone());
            async move { ping(&socket, &target).await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        // As after 65536 pings.
        socket.hosts.next_seq.lock().unwrap().clear();
        let second = tokio::spawn(async move { ping(&socket, &target).await });
        assert_eq!(first.await.unwrap(), None);
        assert!(started.elapsed() < TIMEOUT);
        assert_eq!(second.await.unwrap(), None);
        assert!(started.elapsed() > TIMEOUT);
    }

    /// A pinger is stopped and started again while its first ping is on its way.
    #[tokio::test]
    async fn a_late_reply_is_not_the_answer_to_the_next_run() {
        // Every number of `network` is taken.
        let net = format!("10.233.{}", std::process::id() % 256);
        let Some(cable) = Cable::new("h", &format!("{net}.1/24"), None) else { return };
        let Some(socket) = open(false) else { return };
        // The far end is played by this test.
        let far = InterfaceContext { name: cable.far.clone(), ..cable.context(&format!("{net}.1")) };
        assert!(ip(&format!("neigh add {net}.2 lladdr 02:00:00:00:03:01 dev {}", cable.near)));
        let mut wire = open_capture(&far).unwrap();
        let mut next_request = || loop {
            match wire.next_packet() {
                Ok(packet) if packet.data[12..14] == [8, 0] && packet.data[23] == 1 => return packet.data.to_vec(),
                Ok(_) | Err(crate::pcap::Error::TimeoutExpired) => {}
                Err(e) => panic!("{e}"),
            }
        };
        let start = || {
            let (socket, target) = (socket.clone(), format!("{net}.2"));
            tokio::spawn(async move { ping(&socket, &target).await })
        };

        let old = start();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let old_request = next_request();
        old.abort();
        assert!(old.await.unwrap_err().is_cancelled());
        let new = start();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let new_request = next_request();

        let mut other = open_capture(&far).unwrap();
        other.sendpacket(reply_to(old_request)).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!new.is_finished());
        other.sendpacket(reply_to(new_request)).unwrap();
        assert_eq!(new.await.unwrap(), Some(Answer::Reply));
    }

    /// Turns the frame of an echo request into that of its reply.
    fn reply_to(mut frame: Vec<u8>) -> Vec<u8> {
        let (to, from) = frame[..12].split_at_mut(6);
        to.swap_with_slice(from);
        let (from, to) = frame[26..34].split_at_mut(4);
        from.swap_with_slice(to);
        frame[34] = 0;
        // The type was 8, the rest of the checksum stays valid.
        let (sum, carry) = u16::from_be_bytes([frame[36], frame[37]]).overflowing_add(0x0800);
        frame[36..38].copy_from_slice(&(sum + u16::from(carry)).to_be_bytes());
        frame
    }

    /// A host answers a ping to a group from its own address.
    #[tokio::test]
    async fn a_multicast_ping_is_answered() {
        let net = network(16);
        let Some(cable) = Cable::new("w", &format!("{net}.1/24"), Some(&format!("{net}.2/24"))) else { return };
        let Some(socket) = open(false) else { return };
        let ns = cable.namespace.as_ref().unwrap();
        assert!(ip(&format!("netns exec {ns} sysctl -qw net.ipv4.icmp_echo_ignore_broadcasts=0")));
        assert!(ip(&format!("route add 224.0.0.1/32 dev {}", cable.near)));
        let direct = socket.ping(format!("{net}.2").parse().unwrap(), 0, &[0; 56], TIMEOUT).await;
        assert!(matches!(direct, Ok(Some((Answer::Reply, _)))), "{direct:?}");
        let group = socket.ping("224.0.0.1".parse().unwrap(), 0, &[0; 56], TIMEOUT).await;
        assert!(matches!(group, Ok(Some((Answer::Reply, _)))), "{group:?}");
    }

    /// A group answers only if it has other members; `ff01::1` is the computer
    /// itself.
    #[tokio::test]
    async fn this_computer_does_not_answer_for_an_ipv6_group() {
        let net = network(19);
        let Some(cable) = Cable::new("y", &format!("{net}.1/24"), Some(&format!("{net}.2/24"))) else { return };
        let Some(socket) = open(true) else { return };
        let (ns, near, far) = (cable.namespace.as_ref().unwrap(), &cable.near, &cable.far);
        if !ip(&format!("addr add fe80::1/64 dev {near} nodad")) {
            eprintln!("skipped: no IPv6");
            return;
        }
        assert!(ip(&format!("-n {ns} addr add fe80::2/64 dev {far} nodad")));
        let index = std::fs::read_to_string(format!("/sys/class/net/{near}/ifindex")).unwrap();
        let scope = index.trim().parse().unwrap();
        let raw = crate::net::raw_echo::RawEchoSocket::open(true).unwrap();
        let ping = async |group: &str| {
            let group = group.parse().unwrap();
            let answer = socket.ping(group, scope, &[0; 56], TIMEOUT).await.unwrap();
            let raw_answer = raw.ping(group, scope, 9, 1, &[0; 56], TIMEOUT).await.unwrap();
            let answers = [answer, raw_answer].map(|answer| answer.map(|(answer, _)| answer));
            assert_eq!(answers[0], answers[1], "{group}");
            answers[0]
        };
        assert_eq!(ping("ff02::1").await, Some(Answer::Reply));
        assert_eq!(ping("ff01::1").await, Some(Answer::Reply));
        assert!(ip(&format!("netns exec {ns} sysctl -qw net.ipv6.icmp.echo_ignore_multicast=1")));
        assert_eq!(ping("ff02::1").await, None);
    }
}
