//! Pluggable ping backends.
//!
//! `run_continuous_ping` (in `net::mod`) only ever talks to a
//! `Box<dyn PingBackend>` - it doesn't know or care whether a ping happens
//! over a plain ICMP/TCP/UDP socket or a hand-built Ethernet/IP frame
//! injected via Npcap/libpcap (the L2 side). Every ping method is one
//! `PingBackend` impl; the continuous-ping loop, history
//! tracking, and start/stop/delete plumbing in `net::mod` and `state` never
//! have to change.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::net::{TcpSocket, UdpSocket};
use tokio::time::timeout;

#[cfg(target_os = "linux")]
use super::echo_socket::EchoSocket;
use super::raw_echo::{Answer, RawEchoSocket};
use super::tls::CertReport;
use crate::state::PingResult;

const ICMP_TIMEOUT: Duration = Duration::from_secs(2);
const TCP_TIMEOUT: Duration = Duration::from_secs(2);
const UDP_TIMEOUT: Duration = Duration::from_secs(2);

/// One pluggable way of performing a single ping attempt against a target.
#[async_trait]
pub trait PingBackend: Send {
    /// Perform exactly one ping attempt and return its outcome. `seq` is a
    /// monotonically increasing per-target counter, handed through so
    /// backends that need a wire-level sequence number (ICMP echo) don't
    /// have to track their own.
    async fn ping_once(&mut self, target: IpAddr, seq: u16) -> PingResult;

    /// The TLS certificate the last attempt was shown, once per attempt -
    /// for backends that use TLS. Separate from the result, because it can
    /// come with a success as well as with a failure.
    fn take_certificate(&mut self) -> Option<Arc<CertReport>> {
        None
    }
}

/// The socket that the ICMP pings of an address family share.
#[derive(Clone)]
pub enum IcmpClient {
    #[cfg(target_os = "linux")]
    Unprivileged(EchoSocket),
    /// A raw socket, or what other systems offer.
    Raw(RawEchoSocket),
}

/// ICMP backend, one per target -
/// one identifier for the whole continuous-ping session, incrementing
/// sequence numbers per round, exactly what a real `ping` conversation looks
/// like on the wire.
pub struct IcmpSocketBackend {
    client: IcmpClient,
    /// The interface of a link-local IPv6 target; ignored for IPv4.
    scope: u32,
    /// For raw sockets. With unprivileged ones the kernel chooses the identifier,
    /// and the socket the sequence numbers.
    ident: u16,
    /// Bytes of payload sent with every echo request - configurable (rather
    /// than fixed) so a target can be pinged with an oversized payload to
    /// probe for fragmentation/MTU issues along the path. The payload's
    /// content never matters for ICMP echo, only its size.
    payload_size: usize,
}

impl IcmpSocketBackend {
    pub fn new(scope: u32, ident: u16, payload_size: usize, client: &IcmpClient) -> Self {
        Self { client: client.clone(), scope, ident, payload_size }
    }
}

#[async_trait]
impl PingBackend for IcmpSocketBackend {
    async fn ping_once(&mut self, target: IpAddr, seq: u16) -> PingResult {
        let payload = vec![0u8; self.payload_size];
        let answer = match &self.client {
            #[cfg(target_os = "linux")]
            IcmpClient::Unprivileged(socket) => socket.ping(target, self.scope, &payload, ICMP_TIMEOUT).await,
            IcmpClient::Raw(socket) => socket.ping(target, self.scope, self.ident, seq, &payload, ICMP_TIMEOUT).await,
        };
        match answer {
            Ok(Some((Answer::Reply, rtt))) => PingResult::Success(rtt),
            Ok(Some((Answer::Error { kind, code, from }, _))) => {
                let from = from.map_or_else(|| "unknown".to_owned(), |ip| ip.to_string());
                let (short, detail) = explain_icmp_error(target.is_ipv6(), kind, code, &from);
                PingResult::Rejected { short, detail }
            }
            Ok(None) => PingResult::Timeout,
            Err(e) => icmp_failure(&e),
        }
    }
}

/// The socket address for a probe target; `scope` is the interface index of
/// a link-local IPv6 target (`0` = none, and always ignored for IPv4).
pub(super) fn socket_addr(target: IpAddr, port: u16, scope: u32) -> std::net::SocketAddr {
    match target {
        IpAddr::V4(v4) => std::net::SocketAddr::V4(std::net::SocketAddrV4::new(v4, port)),
        IpAddr::V6(v6) => std::net::SocketAddr::V6(std::net::SocketAddrV6::new(v6, port, 0, scope)),
    }
}

/// `(short, detail)` for an ICMP error message.
fn explain_icmp_error(v6: bool, ty: u8, code: u8, from: &str) -> (String, String) {
    let family = if v6 { "ICMPv6" } else { "ICMP" };
    let short: &str = if !v6 {
        match (ty, code) {
            (3, 0) => "network unreachable",
            (3, 1) => "host unreachable",
            (3, 2) => "protocol unreachable",
            (3, 3) => "port unreachable",
            (3, 4) => "frag needed (DF set)",
            (3, 5) => "source route failed",
            (3, 6) | (3, 7) => "network/host unknown",
            (3, 9) | (3, 10) | (3, 13) => "administratively prohibited",
            (3, _) => "destination unreachable",
            (11, 0) => "TTL exceeded",
            (11, 1) => "reassembly time exceeded",
            (12, _) => "parameter problem",
            _ => "ICMP error",
        }
    } else {
        match (ty, code) {
            (1, 0) => "no route to host",
            (1, 1) => "administratively prohibited",
            (1, 2) => "beyond scope of source",
            (1, 3) => "address unreachable",
            (1, 4) => "port unreachable",
            (1, 5) => "source policy failed",
            (1, 6) => "reject route",
            (1, _) => "destination unreachable",
            (2, _) => "packet too big",
            (3, _) => "hop limit exceeded",
            (4, _) => "parameter problem",
            _ => "ICMPv6 error",
        }
    };
    (short.to_owned(), format!("{family} type {ty} code {code}: {short} (from {from})"))
}

/// Maps an I/O error that is really "the network told us no" (an ICMP
/// unreachable surfaced by the OS as `EHOSTUNREACH`/`ENETUNREACH`/..., or the
/// OS's own answer when it has no route) to `(short, detail)`. `None` for anything else - the caller decides whether
/// that is a plain local error.
fn classify_unreachable(e: &std::io::Error) -> Option<(String, String)> {
    use std::io::ErrorKind;
    // Raw errno / WSA codes as a fallback for platforms where std doesn't
    // map them to the dedicated kinds: Linux EHOSTUNREACH 113 / ENETUNREACH
    // 101, Windows WSAEHOSTUNREACH 10065 / WSAENETUNREACH 10051.
    let raw = e.raw_os_error();
    let short = match e.kind() {
        ErrorKind::HostUnreachable => "host unreachable",
        ErrorKind::NetworkUnreachable => "network unreachable",
        _ => match raw {
            Some(113) | Some(10065) => "host unreachable",
            Some(101) | Some(10051) => "network unreachable",
            _ => return None,
        },
    };
    Some((short.to_owned(), format!("{short} (no route here, or ICMP from the path; reported by the OS: {e})")))
}

/// What it says about the target if an echo request couldn't be sent.
fn icmp_failure(e: &std::io::Error) -> PingResult {
    match classify_unreachable(e) {
        Some((short, detail)) => PingResult::Rejected { short, detail },
        None => PingResult::Error(e.to_string()),
    }
}

/// What a failed TCP connection attempt to `port` says about the target.
pub(super) fn connect_failure(e: std::io::Error, port: u16) -> PingResult {
    match e.kind() {
        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset => PingResult::Rejected {
            short: "refused (RST)".to_owned(),
            detail: format!("TCP RST in reply to the SYN: host is up, port {port} is closed ({e})"),
        },
        _ => match classify_unreachable(&e) {
            Some((short, detail)) => PingResult::Rejected { short, detail },
            None => PingResult::Error(e.to_string()),
        },
    }
}

/// TCP "SYN ping": one connection attempt per round, read purely from how
/// the handshake's first leg is answered -
/// - SYN/ACK: port open, RTT = time until it arrived;
/// - RST: host is up, port closed (explicit reject);
/// - ICMP unreachable/admin-prohibited, surfaced by the OS: explicit reject
///   from the path;
/// - nothing: timeout (SYN or answer dropped / filtered).
///
/// Implemented with the kernel's `connect()` (no raw sockets, so it works
/// unprivileged and identically on Linux and Windows) - the stack therefore
/// also sends the final ACK of an open port. To keep the footprint as close
/// to a bare SYN probe as that allows, the socket is closed with a zero
/// linger: the teardown is a single RST right away instead of a FIN
/// exchange and TIME_WAIT state on either side. A truly half-open probe
/// (never ACKing the SYN/ACK) would need raw packet injection.
///
/// Holds no per-target state beyond the port, so a fresh `TcpSocket` is
/// created for every attempt (sockets can't be reused across `connect()`
/// calls anyway).
pub struct TcpConnectBackend {
    port: u16,
    scope: u32,
}

impl TcpConnectBackend {
    pub fn new(port: u16, scope: u32) -> Self {
        Self { port, scope }
    }
}

#[async_trait]
impl PingBackend for TcpConnectBackend {
    async fn ping_once(&mut self, target: IpAddr, _seq: u16) -> PingResult {
        let addr = socket_addr(target, self.port, self.scope);
        let socket = match if target.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() } {
            Ok(s) => s,
            Err(e) => return PingResult::Error(format!("socket create failed: {e}")),
        };
        // Best effort: if it fails, the close just falls back to a normal FIN.
        let _ = socket.set_zero_linger();

        let start = Instant::now();
        match timeout(TCP_TIMEOUT, socket.connect(addr)).await {
            // The stream is dropped right here -> RST (zero linger).
            Ok(Ok(_stream)) => PingResult::Success(start.elapsed()),
            Ok(Err(e)) => connect_failure(e, self.port),
            Err(_) => PingResult::Timeout,
        }
    }
}

/// A "null" UDP probe: send an empty datagram to `port`, see what comes
/// back. UDP has no handshake, so there are only three possible outcomes,
/// not the two TCP has:
/// - a reply datagram arrives - definitely up, definitely listening;
/// - the OS surfaces an ICMP Port Unreachable it received for this flow as
///   a socket error on the next read - definitely up, this port is closed;
/// - silence - could mean an open port that had nothing to say back to an
///   empty datagram, or a filtered path; UDP can't tell those apart, so
///   this is reported as `Silent` (shown neutrally, not as a failure)
///   rather than guessing "open" or "down".
pub struct UdpProbeBackend {
    port: u16,
    scope: u32,
}

impl UdpProbeBackend {
    pub fn new(port: u16, scope: u32) -> Self {
        Self { port, scope }
    }
}

/// Maps an I/O error from a UDP socket connected to `port`:
/// which error kind an ICMP Port Unreachable surfaces as differs by OS
/// (`ConnectionRefused` on Linux/macOS, `ConnectionReset` on Windows),
/// so both count as the explicit "port unreachable"; other unreachable
/// codes map via `classify_unreachable`; anything else is a local error.
pub(super) fn udp_failure(e: std::io::Error, port: u16) -> PingResult {
    if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset) {
        return PingResult::Rejected {
            short: "port unreachable".to_owned(),
            detail: format!("ICMP port unreachable for UDP/{port}: host is up, nothing listens there ({e})"),
        };
    }
    match classify_unreachable(&e) {
        Some((short, detail)) => PingResult::Rejected { short, detail },
        None => PingResult::Error(e.to_string()),
    }
}

#[async_trait]
impl PingBackend for UdpProbeBackend {
    async fn ping_once(&mut self, target: IpAddr, _seq: u16) -> PingResult {
        let addr = socket_addr(target, self.port, self.scope);
        let bind_addr = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let socket = match UdpSocket::bind(bind_addr).await {
            Ok(s) => s,
            Err(e) => return PingResult::Error(format!("socket bind failed: {e}")),
        };
        if let Err(e) = socket.connect(addr).await {
            return udp_failure(e, self.port);
        }

        let start = Instant::now();
        if let Err(e) = socket.send(&[]).await {
            return udp_failure(e, self.port);
        }

        // Room for any reply: Windows reports an error if one doesn't fit.
        let mut buf = vec![0u8; 65_535];
        match timeout(UDP_TIMEOUT, socket.recv(&mut buf)).await {
            Ok(Ok(_n)) => PingResult::Success(start.elapsed()),
            Ok(Err(e)) => udp_failure(e, self.port),
            Err(_) => PingResult::Silent,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;

    const LO: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    #[test]
    fn socket_addr_carries_the_scope_only_for_ipv6() {
        let v6: IpAddr = "fe80::1".parse().unwrap();
        match socket_addr(v6, 443, 7) {
            std::net::SocketAddr::V6(a) => {
                assert_eq!((a.port(), a.scope_id()), (443, 7));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(socket_addr(LO, 80, 7).to_string(), "127.0.0.1:80");
    }

    #[test]
    fn without_a_route_every_method_says_so() {
        let error = || std::io::Error::from(std::io::ErrorKind::NetworkUnreachable);
        for result in [icmp_failure(&error()), connect_failure(error(), 80), udp_failure(error(), 53)] {
            assert!(
                matches!(&result, PingResult::Rejected { short, .. } if short == "network unreachable"),
                "{result:?}"
            );
        }
        let other = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(matches!(icmp_failure(&other), PingResult::Error(_)));
    }

    #[tokio::test]
    async fn tcp_open_port_succeeds() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let r = TcpConnectBackend::new(port, 0).ping_once(LO, 0).await;
        assert!(matches!(r, PingResult::Success(_)), "{r:?}");
    }

    #[tokio::test]
    async fn tcp_closed_port_is_rejected_with_rst() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let r = TcpConnectBackend::new(port, 0).ping_once(LO, 0).await;
        match r {
            PingResult::Rejected { short, .. } => assert_eq!(short, "refused (RST)"),
            // Windows retransmits the SYN after a RST for about as long as
            // the probe's timeout, so the attempt can end as a timeout there.
            PingResult::Timeout if cfg!(windows) => {}
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn udp_reply_succeeds() {
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = srv.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut b = [0u8; 16];
            if let Ok((_, from)) = srv.recv_from(&mut b).await {
                let _ = srv.send_to(b"x", from).await;
            }
        });
        let r = UdpProbeBackend::new(port, 0).ping_once(LO, 0).await;
        assert!(matches!(r, PingResult::Success(_)), "{r:?}");
    }

    #[tokio::test]
    async fn a_large_udp_reply_is_a_success() {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = s.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (_, from) = s.recv_from(&mut [0; 10]).await.unwrap();
            s.send_to(&[0; 1000], from).await.unwrap();
        });
        let r = UdpProbeBackend::new(port, 0).ping_once(LO, 0).await;
        assert!(matches!(r, PingResult::Success(_)), "{r:?}");
    }

    #[tokio::test]
    async fn udp_closed_port_is_rejected() {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = s.local_addr().unwrap().port();
        drop(s);
        let r = UdpProbeBackend::new(port, 0).ping_once(LO, 0).await;
        match r {
            PingResult::Rejected { short, .. } => assert_eq!(short, "port unreachable"),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn udp_silence_is_silent_not_failure() {
        // Bound but never answers: no ICMP unreachable, no reply.
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = s.local_addr().unwrap().port();
        let r = UdpProbeBackend::new(port, 0).ping_once(LO, 0).await;
        assert!(matches!(r, PingResult::Silent), "{r:?}");
        drop(s);
    }

    #[tokio::test]
    async fn tcp_unroutable_times_out_or_is_rejected() {
        // TEST-NET-1: sandbox may drop (Timeout) or answer unreachable.
        let r = TcpConnectBackend::new(80, 0).ping_once(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 0).await;
        assert!(matches!(r, PingResult::Timeout | PingResult::Rejected { .. } | PingResult::Error(_)), "{r:?}");
    }

    #[test]
    fn icmp_errors_are_named_with_their_sender() {
        for (kind, code, text) in [
            (1, 0, "no route to host"),
            (1, 1, "administratively prohibited"),
            (1, 3, "address unreachable"),
            (1, 4, "port unreachable"),
            (1, 99, "destination unreachable"),
            (2, 0, "packet too big"),
            (3, 0, "hop limit exceeded"),
            (4, 0, "parameter problem"),
            (100, 0, "ICMPv6 error"),
        ] {
            let (short, detail) = explain_icmp_error(true, kind, code, "2001:db8::9");
            assert_eq!(short, text);
            assert!(detail.contains(&format!("ICMPv6 type {kind} code {code}: {text} (from ")), "{detail}");
        }
    }

    #[test]
    fn a_refusal_is_told_apart_from_a_local_error() {
        use std::io::{Error, ErrorKind};
        let short = |result| match result {
            PingResult::Rejected { short, .. } => short,
            PingResult::Error(_) => "local error".to_owned(),
            other => panic!("{other:?}"),
        };
        for (kind, tcp, udp) in [
            (ErrorKind::ConnectionRefused, "refused (RST)", "port unreachable"),
            (ErrorKind::ConnectionReset, "refused (RST)", "port unreachable"),
            (ErrorKind::HostUnreachable, "host unreachable", "host unreachable"),
            (ErrorKind::NetworkUnreachable, "network unreachable", "network unreachable"),
            (ErrorKind::PermissionDenied, "local error", "local error"),
        ] {
            assert_eq!(short(connect_failure(Error::from(kind), 9)), tcp);
            assert_eq!(short(udp_failure(Error::from(kind), 9)), udp);
        }
    }
}
