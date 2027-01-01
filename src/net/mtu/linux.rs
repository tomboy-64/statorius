//! Probes on Linux, without any privileges: a ping socket (`SOCK_DGRAM`, see
//! `net::echo_socket`; a raw one where only those are allowed), and ordinary
//! TCP connections, watched through `TCP_INFO`.

use std::io;
use std::mem::{size_of, size_of_val, zeroed};
use std::net::{IpAddr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::timeout;

use super::prober::{Echo, Handshake, NoConnection, Prober, Response, Segment, filler};
use super::{ScanRequest, ping_headers, tcp_headers};
use crate::net::backend::socket_addr;
use crate::net::echo_socket::{from_c, set_raw_option, to_c};

const ICMP_HEADER_LEN: usize = 8;
/// What TCP timestamps take from every segment.
const TIMESTAMPS_LEN: u32 = 12;
/// `TCP_MAXSEG` accepts no more.
const LARGEST_SEGMENT: u32 = 32_767;
const POLL: Duration = Duration::from_millis(2);

/// `IP_MTU` or `IPV6_MTU` of a connected socket.
pub fn path_mtu(socket: &UdpSocket, ipv6: bool) -> Option<u32> {
    let (level, option) = if ipv6 { (libc::SOL_IPV6, libc::IPV6_MTU) } else { (libc::SOL_IP, libc::IP_MTU) };
    let mut mtu: libc::c_int = 0;
    let mut length = size_of_val(&mtu) as libc::socklen_t;
    // SAFETY: the pointers are to local variables, with their size.
    let result = unsafe { libc::getsockopt(socket.as_raw_fd(), level, option, (&raw mut mtu).cast(), &mut length) };
    (result == 0).then(|| u32::try_from(mtu).ok()).flatten()
}

pub struct SystemProber {
    address: IpAddr,
    zone: u32,
    port: u16,
    /// Kept for the whole scan: with the same identifier, every ping takes the
    /// same way where there are several.
    socket: Option<EchoProbe>,
    next_seq: u16,
}

struct EchoProbe {
    fd: AsyncFd<OwnedFd>,
    raw: bool,
}

impl SystemProber {
    pub fn new(address: IpAddr, zone: u32, request: &ScanRequest) -> Self {
        Self { address, zone, port: request.port.unwrap_or(0), socket: None, next_seq: 1 }
    }

    fn headers(&self) -> u32 {
        tcp_headers(self.address.is_ipv6())
    }

    /// Connects, announcing an MSS for packets of this size. That limits the
    /// segments in both directions.
    async fn connect(&self, size: Option<u32>, wait: Duration) -> Result<(TcpStream, Duration), NoConnection> {
        let failed = |e: io::Error| NoConnection::Failed(e.to_string());
        let socket = if self.address.is_ipv6() { TcpSocket::new_v6() } else { TcpSocket::new_v4() }.map_err(failed)?;
        let fd = socket.as_raw_fd();
        if let Some(size) = size {
            let mss = (size - self.headers()).min(LARGEST_SEGMENT);
            set_raw_option(fd, libc::IPPROTO_TCP, libc::TCP_MAXSEG, mss as i32).map_err(failed)?;
        }
        // Packets may not be fragmented. (With `IP_PMTUDISC_PROBE`, TCP sends
        // some that may.)
        let (level, option, value) = if self.address.is_ipv6() {
            (libc::SOL_IPV6, libc::IPV6_MTU_DISCOVER, libc::IPV6_PMTUDISC_DO)
        } else {
            (libc::SOL_IP, libc::IP_MTU_DISCOVER, libc::IP_PMTUDISC_DO)
        };
        set_raw_option(fd, level, option, value).map_err(failed)?;
        // Closes with an RST right away, instead of retransmitting for minutes.
        socket.set_zero_linger().map_err(failed)?;
        let start = Instant::now();
        match timeout(wait, socket.connect(socket_addr(self.address, self.port, self.zone))).await {
            Err(_) => Err(NoConnection::Silence),
            Ok(Ok(stream)) => {
                let rtt = start.elapsed();
                let _ = stream.set_nodelay(true);
                Ok((stream, rtt))
            }
            Ok(Err(e)) => Err(match e.kind() {
                io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset => {
                    NoConnection::Refused(start.elapsed())
                }
                io::ErrorKind::TimedOut => NoConnection::Silence,
                _ => NoConnection::Failed(e.to_string()),
            }),
        }
    }
}

/// The fields of `struct tcp_info` that matter here.
struct TcpInfo {
    closed: bool,
    /// What each segment leaves for the data, compared with the MSS.
    options: u32,
    /// The largest segment to send, without its options.
    send_mss: u32,
    /// The same for the largest one received.
    receive_mss: u32,
    /// The MSS announced to the other side, minus its options.
    announced: u32,
    unacknowledged: u32,
    retransmissions: u32,
    path_mtu: u32,
}

impl TcpInfo {
    fn of(stream: &TcpStream) -> io::Result<Self> {
        // SAFETY: a plain C structure, for which zero is valid; the pointers are
        // to local variables, with their size.
        let info = unsafe {
            let mut info: libc::tcp_info = zeroed();
            let mut length = size_of::<libc::tcp_info>() as libc::socklen_t;
            if libc::getsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                (&raw mut info).cast(),
                &mut length,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            info
        };
        const TIMESTAMPS: u8 = 1;
        const CLOSE: u8 = 7;
        Ok(Self {
            closed: info.tcpi_state == CLOSE,
            options: if info.tcpi_options & TIMESTAMPS != 0 { TIMESTAMPS_LEN } else { 0 },
            send_mss: info.tcpi_snd_mss,
            receive_mss: info.tcpi_rcv_mss,
            announced: info.tcpi_advmss,
            unacknowledged: info.tcpi_unacked,
            retransmissions: info.tcpi_total_retrans,
            path_mtu: info.tcpi_pmtu,
        })
    }
}

#[async_trait]
impl Prober for SystemProber {
    async fn ping(&mut self, size: u32, ttl: Option<u8>, wait: Duration) -> Echo {
        if self.socket.is_none() {
            match EchoProbe::open(self.address.is_ipv6()) {
                Ok(socket) => self.socket = Some(socket),
                Err(e) => {
                    return Echo::Failed(format!(
                        "this system doesn't allow pings here ({e}), see net.ipv4.ping_group_range"
                    ));
                }
            }
        }
        let seq = self.next_seq;
        self.next_seq = seq.wrapping_add(1);
        let socket = self.socket.as_ref().expect("opened above");
        match socket.ping(self.address, self.zone, size, seq, ttl, wait).await {
            Ok(echo) => echo,
            Err(e) => Echo::Failed(e.to_string()),
        }
    }

    async fn handshake(&mut self, wait: Duration) -> Result<Handshake, NoConnection> {
        let (stream, rtt) = self.connect(None, wait).await?;
        let info = TcpInfo::of(&stream).map_err(|e| NoConnection::Failed(e.to_string()))?;
        Ok(Handshake { mss: info.send_mss + info.options, rtt })
    }

    async fn send_segment(&mut self, size: u32, wait: Duration) -> Segment {
        let failed = |e: io::Error| Segment::NoConnection(NoConnection::Failed(e.to_string()));
        let (mut stream, _) = match self.connect(Some(size), wait).await {
            Ok(connected) => connected,
            Err(reason) => return Segment::NoConnection(reason),
        };
        let before = match TcpInfo::of(&stream) {
            Ok(info) => info,
            Err(e) => return failed(e),
        };
        let possible = before.send_mss + before.options + self.headers();
        let start = Instant::now();
        // The buffer has room for it, so this doesn't wait.
        if let Err(e) = stream.write_all(&filler(before.send_mss as usize)).await {
            return failed(e);
        }
        loop {
            let now = match TcpInfo::of(&stream) {
                Ok(info) => info,
                Err(e) => return failed(e),
            };
            // After this the system sends smaller segments, which pass.
            if now.path_mtu < possible.min(size) {
                return Segment::TooBig { mtu: now.path_mtu };
            }
            if now.send_mss + now.options + self.headers() < possible {
                return Segment::Silence { retransmitted: now.retransmissions };
            }
            // A reset is an answer to the segment, too.
            if now.unacknowledged == 0 || now.closed {
                return if possible < size {
                    Segment::Limited(possible)
                } else {
                    Segment::Acknowledged { rtt: start.elapsed(), retransmitted: now.retransmissions }
                };
            }
            if start.elapsed() >= wait {
                return Segment::Silence { retransmitted: now.retransmissions };
            }
            tokio::time::sleep(POLL).await;
        }
    }

    async fn receive_segments(&mut self, size: u32, request: &[u8], wait: Duration) -> Response {
        let failed = |e: io::Error| Response::NoConnection(NoConnection::Failed(e.to_string()));
        /// Enough to be sure of a few full segments.
        const ENOUGH: usize = 128 * 1024;
        let (mut stream, _) = match self.connect(Some(size), wait).await {
            Ok(connected) => connected,
            Err(reason) => return Response::NoConnection(reason),
        };
        if let Err(e) = stream.write_all(request).await {
            return failed(e);
        }
        let start = Instant::now();
        let (mut bytes, mut rtt) = (0, Duration::ZERO);
        let mut buffer = vec![0; 1 << 16];
        // Stops once nothing has come for this long: after the first answer, a
        // gap means that a segment is missing or that this was all.
        let mut patience = wait;
        while bytes < ENOUGH {
            match timeout(patience, stream.read(&mut buffer)).await {
                Ok(Ok(length)) if length > 0 => {
                    if bytes == 0 {
                        rtt = start.elapsed();
                        patience = wait / 2;
                    }
                    bytes += length;
                }
                _ => break, // the end, an error or a gap
            }
        }
        match TcpInfo::of(&stream) {
            Ok(info) => {
                let around = info.options + self.headers();
                // Before any data, the system's guess is in this field.
                let largest = if bytes == 0 { 0 } else { (info.receive_mss + around).min(bytes as u32 + around) };
                Response::Data { bytes, largest, allowed: info.announced + around, rtt }
            }
            Err(e) => failed(e),
        }
    }
}

impl EchoProbe {
    fn open(ipv6: bool) -> io::Result<Self> {
        let (domain, protocol) =
            if ipv6 { (libc::AF_INET6, libc::IPPROTO_ICMPV6) } else { (libc::AF_INET, libc::IPPROTO_ICMP) };
        let open = |kind| {
            // SAFETY: a plain system call; the descriptor is owned by nobody else.
            unsafe {
                let fd = libc::socket(domain, kind | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, protocol);
                if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(OwnedFd::from_raw_fd(fd)) }
            }
        };
        let (socket, raw) = match open(libc::SOCK_DGRAM) {
            Ok(socket) => (socket, false),
            Err(e) => (open(libc::SOCK_RAW).map_err(|_| e)?, true),
        };
        let fd = socket.as_raw_fd();
        // Never fragmented, and also sent if the system has learned that the
        // path is narrower.
        if ipv6 {
            set_raw_option(fd, libc::SOL_IPV6, libc::IPV6_MTU_DISCOVER, libc::IPV6_PMTUDISC_PROBE)?;
            set_raw_option(fd, libc::SOL_IPV6, libc::IPV6_DONTFRAG, 1)?;
            set_raw_option(fd, libc::SOL_IPV6, libc::IPV6_RECVERR, 1)?;
        } else {
            set_raw_option(fd, libc::SOL_IP, libc::IP_MTU_DISCOVER, libc::IP_PMTUDISC_PROBE)?;
            set_raw_option(fd, libc::SOL_IP, libc::IP_RECVERR, 1)?;
        }
        let _ = set_raw_option(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, 1 << 20);
        let _ = set_raw_option(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, 1 << 20);
        // SAFETY: the socket is owned by the `AsyncFd`, which closes it last.
        Ok(Self { fd: unsafe { AsyncFd::register(socket) }?, raw })
    }

    async fn ping(
        &self,
        target: IpAddr,
        zone: u32,
        size: u32,
        seq: u16,
        ttl: Option<u8>,
        wait: Duration,
    ) -> io::Result<Echo> {
        let ipv6 = target.is_ipv6();
        let fd = self.fd.get_ref().as_raw_fd();
        let hops = ttl.map_or(-1, i32::from); // -1: the default
        let (level, option) =
            if ipv6 { (libc::SOL_IPV6, libc::IPV6_UNICAST_HOPS) } else { (libc::SOL_IP, libc::IP_TTL) };
        set_raw_option(fd, level, option, hops)?;

        let ident = std::process::id() as u16;
        let request = echo_request(ipv6, ident, seq, (size - ping_headers(ipv6)) as usize);
        // Errors about earlier pings would make this one fail.
        while let Ok(_) | Err(Received::Error) = self.receive(libc::MSG_ERRQUEUE, ipv6) {}
        let sent_at = Instant::now();
        if let Err(e) = self.send(&request, target, zone) {
            return match e.raw_os_error() {
                Some(libc::EMSGSIZE) => Ok(Echo::TooBig { mtu: None, from: None, rtt: Duration::ZERO }),
                // Dropped by the interface: lost like anywhere else on the way.
                Some(libc::ENOBUFS) => {
                    tokio::time::sleep(wait).await;
                    Ok(Echo::Silence)
                }
                Some(libc::EHOSTUNREACH | libc::ENETUNREACH) => Ok(Echo::Unreachable(e.to_string())),
                _ => Err(e),
            };
        }
        let ours = |echo: &Arrived| echo.seq == seq && (!self.raw || echo.ident == ident);
        let answer = async {
            loop {
                let mut ready = self.fd.ready(Interest::READABLE | Interest::ERROR).await?;
                for flags in [libc::MSG_ERRQUEUE, 0] {
                    loop {
                        match self.receive(flags, ipv6) {
                            Ok(Some(arrived)) if ours(&arrived) => {
                                let rtt = sent_at.elapsed();
                                if let Some(echo) = arrived.explain(target, rtt) {
                                    return Ok(echo);
                                }
                            }
                            Ok(_) | Err(Received::Error) => {}
                            Err(Received::Nothing) => break,
                        }
                    }
                }
                ready.clear_ready();
            }
        };
        timeout(wait, answer).await.unwrap_or(Ok(Echo::Silence))
    }

    fn send(&self, request: &[u8], target: IpAddr, zone: u32) -> io::Result<()> {
        let (address, length) = to_c(socket_addr(target, 0, zone));
        let mut attempt = 0;
        loop {
            // SAFETY: the pointers and sizes are those of `request` and `address`.
            let sent = unsafe {
                libc::sendto(
                    self.fd.get_ref().as_raw_fd(),
                    request.as_ptr().cast(),
                    request.len(),
                    0,
                    (&raw const address).cast(),
                    length,
                )
            };
            attempt += 1;
            match io::Error::last_os_error() {
                _ if sent >= 0 => return Ok(()),
                // It could still be the error of an earlier ping, which is
                // reported once.
                _ if attempt < 3 => {}
                e => return Err(e),
            }
        }
    }

    /// `Ok(None)` for a message that is of no interest.
    fn receive(&self, flags: libc::c_int, ipv6: bool) -> Result<Option<Arrived>, Received> {
        let mut data = [0u8; 128];
        let mut control = [0u64; 64]; // aligned for `cmsghdr`
        // SAFETY: all of these are plain C structures, for which zero is valid.
        // The pointers in `message` are to local variables that outlive the
        // call, with their sizes. The `CMSG_*` macros only visit what the kernel
        // has written.
        unsafe {
            let mut address: libc::sockaddr_storage = zeroed();
            let mut part = libc::iovec { iov_base: data.as_mut_ptr().cast(), iov_len: data.len() };
            let mut message: libc::msghdr = zeroed();
            message.msg_name = (&raw mut address).cast();
            message.msg_namelen = size_of_val(&address) as _;
            message.msg_iov = &mut part;
            message.msg_iovlen = 1;
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = size_of_val(&control) as _;
            let length = libc::recvmsg(self.fd.get_ref().as_raw_fd(), &mut message, flags);
            if length < 0 {
                let nothing = io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock;
                return Err(if nothing { Received::Nothing } else { Received::Error });
            }
            let mut icmp = &data[..(length as usize).min(data.len())];
            if flags & libc::MSG_ERRQUEUE == 0 {
                // Raw IPv4 sockets deliver the IP header, too.
                if self.raw && !ipv6 {
                    let header = icmp.first().map_or(0, |first| usize::from(first & 0xf) * 4);
                    icmp = icmp.get(header..).unwrap_or_default();
                }
                let Some(header) = icmp.first_chunk::<ICMP_HEADER_LEN>() else { return Ok(None) };
                return Ok(matches!(header[0], 0 | 129).then(|| Arrived::new(header, None)));
            }
            let Some(header) = icmp.first_chunk::<ICMP_HEADER_LEN>() else { return Ok(None) };
            let mut entry = libc::CMSG_FIRSTHDR(&message);
            while !entry.is_null() {
                let origin = ((*entry).cmsg_level, (*entry).cmsg_type);
                if matches!(origin, (libc::SOL_IP, libc::IP_RECVERR) | (libc::SOL_IPV6, libc::IPV6_RECVERR)) {
                    let error: *const libc::sock_extended_err = libc::CMSG_DATA(entry).cast();
                    let mut offender: libc::sockaddr_storage = zeroed();
                    let available = (*entry).cmsg_len as usize
                        - (libc::CMSG_LEN(0) as usize)
                        - size_of::<libc::sock_extended_err>();
                    std::ptr::copy_nonoverlapping(
                        error.add(1).cast::<u8>(),
                        (&raw mut offender).cast(),
                        available.min(size_of_val(&offender)),
                    );
                    let from = from_c(&offender).map(|address| address.ip);
                    return Ok(Some(Arrived::new(header, Some((error.read_unaligned(), from)))));
                }
                entry = libc::CMSG_NXTHDR(&message, entry);
            }
        }
        Ok(None)
    }
}

enum Received {
    Nothing,
    /// Announces what is in the error queue.
    Error,
}

/// An echo reply, or an error about an echo request.
struct Arrived {
    ident: u16,
    seq: u16,
    error: Option<(libc::sock_extended_err, Option<IpAddr>)>,
}

impl Arrived {
    fn new(header: &[u8; ICMP_HEADER_LEN], error: Option<(libc::sock_extended_err, Option<IpAddr>)>) -> Self {
        let ident = u16::from_be_bytes([header[4], header[5]]);
        Self { ident, seq: u16::from_be_bytes([header[6], header[7]]), error }
    }

    /// `None` for an error that doesn't end the ping.
    fn explain(&self, target: IpAddr, rtt: Duration) -> Option<Echo> {
        let Some((error, from)) = &self.error else { return Some(Echo::Reply(rtt)) };
        let ipv6 = match error.ee_origin {
            libc::SO_EE_ORIGIN_ICMP => false,
            libc::SO_EE_ORIGIN_ICMP6 => true,
            _ => return None,
        };
        let who = from.unwrap_or(target);
        Some(match (ipv6, error.ee_type, error.ee_code) {
            (false, 3, 4) | (true, 2, _) => {
                Echo::TooBig { mtu: Some(error.ee_info).filter(|mtu| *mtu > 0), from: Some(who), rtt }
            }
            (false, 11, 0) | (true, 3, 0) => Echo::Expired { from: who, rtt },
            (false, 3 | 11 | 12, _) | (true, 1..=4, _) => Echo::Unreachable(format!(
                "{who} reports that it can't be delivered (ICMP type {} code {})",
                error.ee_type, error.ee_code
            )),
            _ => return None,
        })
    }
}

fn echo_request(ipv6: bool, ident: u16, seq: u16, payload: usize) -> Vec<u8> {
    crate::net::raw_echo::echo_request(ipv6, ident, seq, &vec![0; payload])
}
