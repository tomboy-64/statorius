//! The address of a DNS server. A link-local one, which many home routers
//! announce, is only reachable together with its interface: `fe80::1%eth0`.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use hickory_resolver::net::runtime::{DnsUdpSocket, RuntimeProvider, TokioRuntimeProvider, TokioTime};
use tokio::net::UdpSocket;

use super::backend::socket_addr;
use super::scope;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DnsServer {
    pub ip: IpAddr,
    /// Interface index of a link-local address, 0 for none - see `scope`.
    pub scope: u32,
}

impl From<IpAddr> for DnsServer {
    fn from(ip: IpAddr) -> Self {
        Self { ip, scope: 0 }
    }
}

impl fmt::Display for DnsServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&scope::format_target(self.ip, self.scope))
    }
}

impl DnsServer {
    /// A server as entered by the user.
    pub fn parse(text: &str) -> Result<Self, String> {
        match scope::parse_literal(text) {
            Some(server) => server.map(|(ip, scope)| Self { ip, scope }),
            None => Err(format!("'{}' is not a valid IP address", text.trim())),
        }
    }

    /// Like `parse`, for lists and system settings: accepts a link-local address
    /// also if the interface is missing or gone.
    pub fn parse_lenient(text: &str) -> Option<Self> {
        let ip = text.split('%').next()?.trim().parse::<IpAddr>().ok()?;
        Some(Self::parse(text).unwrap_or(ip.into()))
    }
}

/// The servers in `resolv.conf`.
#[cfg(any(unix, test))]
pub fn in_resolv_conf(contents: &str) -> Vec<DnsServer> {
    let servers = contents.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        words.next().filter(|word| *word == "nameserver")?;
        DnsServer::parse_lenient(words.next()?)
    });
    servers.collect()
}

/// Lets `hickory_resolver` reach link-local servers: it only knows their
/// address, so this adds the interface when connecting or sending to them.
#[derive(Clone)]
pub struct ScopedProvider {
    tokio: TokioRuntimeProvider,
    scoped: Arc<[DnsServer]>,
}

impl ScopedProvider {
    pub fn new(servers: &[DnsServer]) -> Self {
        let scoped = servers.iter().copied().filter(|server| server.scope != 0).collect();
        Self { tokio: TokioRuntimeProvider::default(), scoped }
    }

    fn address(&self, server: SocketAddr) -> SocketAddr {
        match self.scoped.iter().find(|scoped| scoped.ip == server.ip()) {
            Some(scoped) => socket_addr(scoped.ip, server.port(), scoped.scope),
            None => server,
        }
    }
}

type IoFuture<T> = Pin<Box<dyn Send + Future<Output = io::Result<T>>>>;

impl RuntimeProvider for ScopedProvider {
    type Handle = <TokioRuntimeProvider as RuntimeProvider>::Handle;
    type Timer = TokioTime;
    type Udp = ScopedUdpSocket;
    type Tcp = <TokioRuntimeProvider as RuntimeProvider>::Tcp;

    fn create_handle(&self) -> Self::Handle {
        self.tokio.create_handle()
    }

    fn connect_tcp(
        &self,
        server: SocketAddr,
        bind: Option<SocketAddr>,
        timeout: Option<Duration>,
    ) -> IoFuture<Self::Tcp> {
        self.tokio.connect_tcp(self.address(server), bind, timeout)
    }

    fn bind_udp(&self, local: SocketAddr, _server: SocketAddr) -> IoFuture<Self::Udp> {
        let provider = self.clone();
        Box::pin(async move { Ok(ScopedUdpSocket { socket: UdpSocket::bind(local).await?, provider }) })
    }
}

pub struct ScopedUdpSocket {
    socket: UdpSocket,
    provider: ScopedProvider,
}

impl DnsUdpSocket for ScopedUdpSocket {
    type Time = TokioTime;

    fn poll_recv_from(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<(usize, SocketAddr)>> {
        DnsUdpSocket::poll_recv_from(&self.socket, cx, buf)
    }

    fn poll_send_to(&self, cx: &mut Context<'_>, buf: &[u8], target: SocketAddr) -> Poll<io::Result<usize>> {
        self.socket.poll_send_to(cx, buf, self.provider.address(target))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn servers_in_resolv_conf_keep_their_interface() {
        let servers = in_resolv_conf(
            "# nameserver 192.0.2.9\nsearch nameserver example\nnameserver 192.0.2.1\n\
             nameserver\tfe80::1%7 # router\nnameserver fe80::2%gone0\nnameserver nonsense\nnameserver\n",
        );
        let server = |ip: &str, scope| DnsServer { ip: ip.parse().unwrap(), scope };
        assert_eq!(servers, [server("192.0.2.1", 0), server("fe80::1", 7), server("fe80::2", 0)]);
    }

    #[test]
    fn a_link_local_server_needs_its_interface() {
        assert_eq!(DnsServer::parse(" 192.0.2.1 "), Ok("192.0.2.1".parse::<IpAddr>().unwrap().into()));
        assert_eq!(DnsServer::parse("fe80::1%7").unwrap().scope, 7);
        assert!(DnsServer::parse("fe80::1").unwrap_err().contains("needs an interface"));
        assert!(DnsServer::parse("dns.example").unwrap_err().contains("not a valid IP address"));
    }

    #[test]
    fn the_resolver_gets_the_interface_of_link_local_servers_only() {
        let servers = ["192.0.2.1", "fe80::1%7"].map(|s| DnsServer::parse(s).unwrap());
        let provider = ScopedProvider::new(&servers);
        let address = |ip: &str| provider.address(SocketAddr::new(ip.parse().unwrap(), 53));
        assert_eq!(address("fe80::1"), socket_addr("fe80::1".parse().unwrap(), 53, 7));
        assert_eq!(address("192.0.2.1"), "192.0.2.1:53".parse().unwrap());
    }

    /// The whole way with a link-local server at the far end of a virtual
    /// cable.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_link_local_server_answers() {
        use crate::net::dns_query::{self, QueryOptions};
        use crate::net::l2_engine::veth_tests::{Cable, ip, network};
        use hickory_resolver::proto::rr::RecordType;

        let Some(cable) = Cable::new("l", &format!("{}.1/24", network(10)), None) else { return };
        // The server listens on this end's own address, which is link-local too.
        if !ip(&format!("addr add fe80::53/64 dev {} nodad", cable.near)) {
            eprintln!("skipped: no IPv6");
            return;
        }
        let server = DnsServer::parse(&format!("fe80::53%{}", cable.near)).unwrap();
        assert_eq!(server.to_string(), format!("fe80::53%{}", cable.near));
        let port = dns_query::tests::serve_at(socket_addr(server.ip, 0, server.scope), |q, _| {
            let answers = vec![dns_query::tests::a("www.example.com.", [192, 0, 2, 1])];
            dns_query::tests::reply(q, answers)
        })
        .await;
        let found = super::super::dns::tests::resolve_with(port, "www.example.com.", server).await;
        assert_eq!(found, Ok(vec!["192.0.2.1".parse().unwrap()]));
        for use_tcp in [false, true] {
            let options = QueryOptions {
                record_type: RecordType::A,
                use_tcp,
                recursion_desired: true,
                dnssec_ok: false,
                checking_disabled: false,
            };
            let outcomes = dns_query::query_all_on(port, "www.example.com.", &[server], options).await;
            assert_eq!(outcomes[0].result.as_ref().unwrap().answers.len(), 1);
        }
    }
}
