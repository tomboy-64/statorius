//! Probes on Windows, without administrator rights: pings through the ICMP
//! functions of the IP Helper library, and ordinary TCP connections, watched
//! through `SIO_TCP_INFO` (Windows 10 1703 or newer).

use std::ffi::c_void;
use std::io;
use std::mem::{size_of, size_of_val, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::os::windows::io::AsRawSocket;
use std::ptr::null;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::timeout;
use windows_sys::Win32::Foundation::{GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::Networking::WinSock::*;

use super::prober::{Echo, Handshake, NoConnection, Prober, Response, Segment, filler};
use super::{ScanRequest, ping_headers, tcp_headers};
use crate::net::backend::socket_addr;

/// What TCP timestamps take from every segment.
const TIMESTAMPS_LEN: u32 = 12;
const POLL: Duration = Duration::from_millis(5);

/// The path MTU that the system assumes for a connected socket.
pub fn path_mtu(socket: &UdpSocket, ipv6: bool) -> Option<u32> {
    get_mtu(socket.as_raw_socket() as SOCKET, ipv6)
}

fn get_mtu(socket: SOCKET, ipv6: bool) -> Option<u32> {
    let (level, option) = if ipv6 { (IPPROTO_IPV6, IPV6_MTU) } else { (IPPROTO_IP, IP_MTU) };
    let mut mtu = 0u32;
    let mut length = size_of_val(&mtu) as i32;
    // SAFETY: the pointers are to local variables, with their size.
    let result = unsafe { getsockopt(socket, level, option, (&raw mut mtu).cast(), &mut length) };
    (result == 0 && mtu > 0).then_some(mtu)
}

fn set_option(socket: SOCKET, level: i32, option: i32, value: u32) -> io::Result<()> {
    // SAFETY: the pointer and the size are those of `value`.
    match unsafe { setsockopt(socket, level, option, (&raw const value).cast(), size_of_val(&value) as i32) } {
        0 => Ok(()),
        // SAFETY: a plain system call.
        _ => Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() })),
    }
}

pub struct SystemProber {
    address: IpAddr,
    zone: u32,
    port: u16,
}

impl SystemProber {
    pub fn new(address: IpAddr, zone: u32, request: &ScanRequest) -> Self {
        Self { address, zone, port: request.port.unwrap_or(0) }
    }

    fn headers(&self) -> u32 {
        tcp_headers(self.address.is_ipv6())
    }

    /// Connects; no packet the socket sends is larger than `size`.
    async fn connect(&self, size: Option<u32>, wait: Duration) -> Result<(TcpStream, Duration), NoConnection> {
        let failed = |e: io::Error| NoConnection::Failed(e.to_string());
        let ipv6 = self.address.is_ipv6();
        let socket = if ipv6 { TcpSocket::new_v6() } else { TcpSocket::new_v4() }.map_err(failed)?;
        if let Some(size) = size {
            let (level, option) = if ipv6 { (IPPROTO_IPV6, IPV6_USER_MTU) } else { (IPPROTO_IP, IP_USER_MTU) };
            set_option(socket.as_raw_socket() as SOCKET, level, option, size).map_err(failed)?;
        }
        // Closes with an RST right away, instead of retransmitting.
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

fn tcp_info(stream: &TcpStream) -> io::Result<TCP_INFO_v0> {
    let version = 0u32;
    let mut length = 0u32;
    // SAFETY: a plain C structure, for which zero is valid; the pointers are to
    // local variables, with their sizes.
    unsafe {
        let mut info: TCP_INFO_v0 = zeroed();
        let result = WSAIoctl(
            stream.as_raw_socket() as SOCKET,
            SIO_TCP_INFO,
            (&raw const version).cast(),
            size_of_val(&version) as u32,
            (&raw mut info).cast(),
            size_of_val(&info) as u32,
            &mut length,
            std::ptr::null_mut(),
            None,
        );
        if result != 0 { Err(io::Error::from_raw_os_error(WSAGetLastError())) } else { Ok(info) }
    }
}

/// The largest segment without its options, and their length.
fn segment_size(info: &TCP_INFO_v0) -> (u32, u32) {
    (info.Mss, if info.TimestampsEnabled { TIMESTAMPS_LEN } else { 0 })
}

#[async_trait]
impl Prober for SystemProber {
    async fn ping(&mut self, size: u32, ttl: Option<u8>, wait: Duration) -> Echo {
        let (address, zone) = (self.address, self.zone);
        // The call waits for the answer.
        let ping = tokio::task::spawn_blocking(move || match address {
            IpAddr::V4(ip) => ping_v4(ip, size, ttl, wait),
            IpAddr::V6(ip) => ping_v6(ip, zone, size, ttl, wait),
        });
        ping.await.unwrap_or_else(|e| Echo::Failed(e.to_string()))
    }

    async fn handshake(&mut self, wait: Duration) -> Result<Handshake, NoConnection> {
        let (stream, rtt) = self.connect(None, wait).await?;
        let info = tcp_info(&stream)
            .map_err(|e| NoConnection::Failed(format!("this Windows doesn't describe its connections ({e})")))?;
        let (mss, options) = segment_size(&info);
        Ok(Handshake { mss: mss + options, rtt })
    }

    async fn send_segment(&mut self, size: u32, wait: Duration) -> Segment {
        let failed = |e: io::Error| Segment::NoConnection(NoConnection::Failed(e.to_string()));
        let (mut stream, _) = match self.connect(Some(size), wait).await {
            Ok(connected) => connected,
            Err(reason) => return Segment::NoConnection(reason),
        };
        let before = match tcp_info(&stream) {
            Ok(info) => info,
            Err(e) => return failed(e),
        };
        let (mss, options) = segment_size(&before);
        let possible = mss + options + self.headers();
        let start = Instant::now();
        if let Err(e) = stream.write_all(&filler(mss as usize)).await {
            return failed(e);
        }
        loop {
            let elapsed = start.elapsed();
            let now = match tcp_info(&stream) {
                Ok(info) => info,
                // The target has reset the connection: an answer, too.
                Err(_) => return Segment::Acknowledged { rtt: elapsed, retransmitted: 0 },
            };
            let retransmitted = now.BytesRetrans.div_ceil(mss.max(1));
            // After this the system sends smaller segments, which pass.
            if now.Mss < mss {
                let learned = get_mtu(stream.as_raw_socket() as SOCKET, self.address.is_ipv6());
                return match learned {
                    Some(mtu) if mtu < possible.min(size) => Segment::TooBig { mtu },
                    _ => Segment::Silence { retransmitted },
                };
            }
            if now.BytesInFlight == 0 && now.BytesOut >= u64::from(mss) {
                return if possible < size {
                    Segment::Limited(possible)
                } else {
                    Segment::Acknowledged { rtt: elapsed, retransmitted }
                };
            }
            if elapsed >= wait {
                return Segment::Silence { retransmitted };
            }
            tokio::time::sleep(POLL).await;
        }
    }

    async fn receive_segments(&mut self, _size: u32, _request: &[u8], _wait: Duration) -> Response {
        Response::Unsupported
    }
}

/// An open handle for echo requests.
struct IcmpHandle(HANDLE);

impl IcmpHandle {
    fn new(handle: HANDLE) -> Result<Self, Echo> {
        if handle == INVALID_HANDLE_VALUE {
            return Err(Echo::Failed(io::Error::last_os_error().to_string()));
        }
        Ok(Self(handle))
    }
}

impl Drop for IcmpHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is open, and nobody else has it.
        unsafe { IcmpCloseHandle(self.0) };
    }
}

/// Room for the reply, an ICMP error and what else the system writes, aligned
/// for any of its structures.
fn reply_buffer(payload: usize) -> Vec<u64> {
    vec![0; (payload + size_of::<ICMP_ECHO_REPLY>() + 256).div_ceil(8)]
}

fn options(ttl: Option<u8>) -> IP_OPTION_INFORMATION {
    IP_OPTION_INFORMATION {
        Ttl: ttl.unwrap_or(128),
        Tos: 0,
        Flags: IP_FLAG_DF as u8,
        OptionsSize: 0,
        OptionsData: std::ptr::null_mut(),
    }
}

fn ping_v4(target: Ipv4Addr, size: u32, ttl: Option<u8>, wait: Duration) -> Echo {
    let payload = vec![0u8; (size - ping_headers(false)) as usize];
    let mut reply = reply_buffer(payload.len());
    let options = options(ttl);
    // SAFETY: the pointers are to local variables that outlive the call, with
    // their sizes. The reply is read only if the system has written one.
    unsafe {
        let handle = match IcmpHandle::new(IcmpCreateFile()) {
            Ok(handle) => handle,
            Err(e) => return e,
        };
        let start = Instant::now();
        let replies = IcmpSendEcho(
            handle.0,
            u32::from_ne_bytes(target.octets()),
            payload.as_ptr().cast(),
            payload.len() as u16,
            &options,
            reply.as_mut_ptr().cast(),
            size_of_val(&reply[..]) as u32,
            wait.as_millis() as u32,
        );
        let rtt = start.elapsed();
        if replies == 0 {
            return explain(GetLastError(), None, target.into(), 0, size, rtt);
        }
        let reply = &*reply.as_ptr().cast::<ICMP_ECHO_REPLY>();
        let from = Ipv4Addr::from(reply.Address.to_ne_bytes());
        explain(reply.Status, (!from.is_unspecified()).then_some(from.into()), target.into(), 0, size, rtt)
    }
}

fn ping_v6(target: Ipv6Addr, zone: u32, size: u32, ttl: Option<u8>, wait: Duration) -> Echo {
    // Windows fragments larger pings itself once it has learned the path MTU.
    let learned = super::prober::learned_mtu(target.into(), zone);
    if let Some(mtu) = learned.filter(|mtu| *mtu < size) {
        return Echo::TooBig { mtu: Some(mtu), from: None, rtt: Duration::ZERO };
    }
    let payload = vec![0u8; (size - ping_headers(true)) as usize];
    let mut reply = reply_buffer(payload.len());
    let options = options(ttl);
    // SAFETY: as above.
    unsafe {
        let address = |ip: Ipv6Addr| {
            let mut address: SOCKADDR_IN6 = zeroed();
            address.sin6_family = AF_INET6;
            address.sin6_addr.u.Byte = ip.octets();
            address
        };
        let source = address(Ipv6Addr::UNSPECIFIED);
        let mut destination = address(target);
        destination.Anonymous.sin6_scope_id = zone;
        let handle = match IcmpHandle::new(Icmp6CreateFile()) {
            Ok(handle) => handle,
            Err(e) => return e,
        };
        let start = Instant::now();
        let replies = Icmp6SendEcho2(
            handle.0,
            std::ptr::null_mut(),
            None,
            null::<c_void>(),
            &source,
            &destination,
            payload.as_ptr().cast(),
            payload.len() as u16,
            &options,
            reply.as_mut_ptr().cast(),
            size_of_val(&reply[..]) as u32,
            wait.as_millis() as u32,
        );
        let rtt = start.elapsed();
        if replies == 0 {
            return explain(GetLastError(), None, target.into(), zone, size, rtt);
        }
        let reply = &*reply.as_ptr().cast::<ICMPV6_ECHO_REPLY_LH>();
        let from = Ipv6Addr::from({ reply.Address.sin6_addr }.map(u16::from_be));
        explain(reply.Status, (!from.is_unspecified()).then_some(from.into()), target.into(), zone, size, rtt)
    }
}

fn explain(status: u32, from: Option<IpAddr>, target: IpAddr, zone: u32, size: u32, rtt: Duration) -> Echo {
    match status {
        IP_SUCCESS => Echo::Reply(rtt),
        IP_REQ_TIMED_OUT => Echo::Silence,
        // The function doesn't tell the MTU of the router, but the system
        // remembers it.
        IP_PACKET_TOO_BIG => {
            Echo::TooBig { mtu: super::prober::learned_mtu(target, zone).filter(|mtu| *mtu < size), from, rtt }
        }
        IP_TTL_EXPIRED_TRANSIT => Echo::Expired { from: from.unwrap_or(target), rtt },
        IP_DEST_NET_UNREACHABLE
        | IP_DEST_HOST_UNREACHABLE
        | IP_DEST_PROT_UNREACHABLE
        | IP_DEST_PORT_UNREACHABLE
        | IP_DEST_UNREACHABLE => {
            let who = from.map_or_else(|| "this computer".to_owned(), |ip| ip.to_string());
            Echo::Unreachable(format!("{who} reports that it can't be delivered (status {status})"))
        }
        _ => Echo::Failed(format!("the ping failed with status {status}")),
    }
}
