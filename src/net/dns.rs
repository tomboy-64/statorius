//! System DNS server discovery, plus name resolution against a
//! user-chosen subset of those servers.
//!
//! Three independent things live here (every request is spawned rather than
//! awaited in the worker's loop, since it can take many seconds with a server
//! that doesn't answer, and shouldn't stall the refresh tick or the other
//! requests meanwhile), mirroring `dhcp_state`/`l2_manager`'s
//! shared-state shape:
//! - a background task that re-lists the OS's configured DNS servers every
//!   `REFRESH_INTERVAL` and publishes them via `SharedDnsServers` (read by
//!   the "DNS" tab every frame - no channel involved, same as
//!   `SharedL2Status`);
//! - an on-demand resolver: the Ping tab sends a `DnsCommand::Resolve` job
//!   over this module's command channel, this task resolves it against
//!   whichever servers the user checked, and replies on the included
//!   oneshot channel;
//! - the DNS tab's own Query panel: `DnsCommand::Query` (a normal query,
//!   fanned out to every checked server) and `DnsCommand::Trace` (dig's
//!   `+trace`) - see `dns_query` for how they're actually built and sent.
//!
//! Listing the system's servers and doing `Resolve` lookups both go
//! through `hickory_resolver` (except that `dns_server` reads
//! `/etc/resolv.conf`, to keep the interface of a link-local server):
//! `system_conf::read_system_conf()` already knows how to read the registry on
//! Windows (but not the search domains, see `windows_search_domains`), and the
//! resolver itself already follows CNAME chains as part
//! of a normal A/AAAA lookup - neither needs bespoke platform code here.
//! DNSSEC is never requested or validated for a `Resolve` (that's
//! `ResolverOpts`'s default, and this module never turns it on) - `Query`
//! and `Trace` are a separate, lower-level path specifically so DNSSEC
//! (among other things) can be requested and shown on demand instead; see
//! `dns_query`'s module docs for why full validation isn't part of that.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hickory_resolver::Resolver;
use hickory_resolver::config::{LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{Name, RecordType};
use hickory_resolver::system_conf::read_system_conf;
use tokio::sync::{mpsc, oneshot};

use super::dns_query::{self, QueryOptions, QueryOutcome, TraceOutcome};
use super::dns_server::{DnsServer, ScopedProvider};

/// How long the addresses of one family wait for those of the other. Some
/// servers never answer queries for AAAA records.
const OTHER_FAMILY_WAIT: Duration = Duration::from_secs(2);

/// How often the background task re-lists the OS's configured DNS servers.
const REFRESH_INTERVAL: Duration = Duration::from_secs(10);

const DNS_PORT: u16 = 53;

/// One request the UI can send to `dns_worker`.
pub enum DnsCommand {
    /// Resolve `name` against exactly `servers` (whichever the user
    /// checked in the DNS tab) - both A and AAAA, in parallel, merging
    /// whatever succeeds. Used by the Ping tab.
    Resolve { name: String, servers: Vec<DnsServer>, respond_to: oneshot::Sender<Result<Vec<IpAddr>, String>> },

    /// One dig-like query for `name`/`options.record_type`, sent to every
    /// one of `servers` in parallel. Used by the DNS tab's Query panel
    /// when `+trace` isn't checked.
    Query {
        name: String,
        servers: Vec<DnsServer>,
        options: QueryOptions,
        respond_to: oneshot::Sender<Vec<QueryOutcome>>,
    },

    /// `+trace`: walks the delegation chain by hand, starting at the root
    /// hints - see `dns_query::trace` for why that's independent of
    /// whichever servers are checked on the DNS tab. `fallback_servers` is
    /// only used if a referral is missing glue and an NS name needs an
    /// ordinary recursive lookup to get an address.
    Trace {
        name: String,
        record_type: RecordType,
        dnssec_ok: bool,
        fallback_servers: Vec<DnsServer>,
        respond_to: oneshot::Sender<TraceOutcome>,
    },
}

/// Read-mostly snapshot of the OS's currently-configured DNS servers,
/// refreshed by `dns_worker` every `REFRESH_INTERVAL`. Same shape as
/// `SharedL2Status`: a plain `Arc<Mutex<..>>` the UI reads fresh every
/// frame; nothing here needs a channel, since it's just "the current
/// value".
#[derive(Clone)]
pub struct SharedDnsServers(Arc<Mutex<Vec<DnsServer>>>);

impl SharedDnsServers {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(list_system_dns_servers().unwrap_or_default())))
    }

    /// Every DNS server the OS currently has configured, as of the last
    /// `REFRESH_INTERVAL` tick.
    pub fn get(&self) -> Vec<DnsServer> {
        self.0.lock().unwrap().clone()
    }

    pub(crate) fn set(&self, servers: Vec<DnsServer>) {
        *self.0.lock().unwrap() = servers;
    }
}

impl Default for SharedDnsServers {
    fn default() -> Self {
        Self::new()
    }
}

/// Every DNS server address the OS currently has configured (e.g.
/// `/etc/resolv.conf` on Linux, the registry on Windows) - deduplicated,
/// order preserved. Cheap enough to call on every refresh tick: this only
/// re-reads local configuration, no network I/O. A missing/unparsable
/// configuration is treated as "no servers" rather than an error the UI
/// has to do anything special with - the DNS tab just shows an empty
/// list, and resolution then fails the same way it would with none
/// selected. `None` if it couldn't be read just now, e.g. because too many
/// files are open: that says nothing about the servers.
fn list_system_dns_servers() -> Option<Vec<DnsServer>> {
    let mut seen = HashSet::new();
    let mut servers = read_system_dns_servers()?;
    servers.retain(|server| seen.insert(*server));
    Some(servers)
}

/// `hickory_resolver` drops the interface of a link-local server.
#[cfg(unix)]
fn read_system_dns_servers() -> Option<Vec<DnsServer>> {
    servers_in_file("/etc/resolv.conf".as_ref())
}

#[cfg(unix)]
fn servers_in_file(resolv_conf: &std::path::Path) -> Option<Vec<DnsServer>> {
    match std::fs::read(resolv_conf) {
        Ok(contents) => Some(super::dns_server::in_resolv_conf(&String::from_utf8_lossy(&contents))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(Vec::new()),
        Err(_) => None,
    }
}

#[cfg(not(unix))]
fn read_system_dns_servers() -> Option<Vec<DnsServer>> {
    let Ok((config, _opts)) = read_system_conf() else {
        return Some(Vec::new());
    };
    Some(config.name_servers().iter().map(|ns| ns.ip.into()).collect())
}

/// Background task: keeps `shared` refreshed every `REFRESH_INTERVAL`, and
/// serves `DnsCommand::Resolve` jobs as they arrive. Spawned once at
/// startup, same as `l2_manager_task` / `l2_pinger_worker`.
pub async fn dns_worker(mut rx: mpsc::Receiver<DnsCommand>, shared: SharedDnsServers) {
    let mut tick = tokio::time::interval(REFRESH_INTERVAL);
    // `SharedDnsServers::new()` already did the first read - skip the
    // immediate first tick so the next refresh actually lands
    // `REFRESH_INTERVAL` later, not right away.
    tick.tick().await;

    loop {
        tokio::select! {
            _ = tick.tick() => {
                if let Some(servers) = list_system_dns_servers() {
                    shared.set(servers);
                }
            }
            command = rx.recv() => {
                let Some(command) = command else { break };
                match command {
                    DnsCommand::Resolve { name, servers, respond_to } => {
                        tokio::spawn(async move {
                            let outcome = resolve(&name, &servers).await;
                            let _ = respond_to.send(outcome);
                        });
                    }
                    DnsCommand::Query { name, servers, options, respond_to } => {
                        tokio::spawn(async move {
                            let job = dns_query::query_all(&name, &servers, options);
                            answer_unless_stopped(job, respond_to).await;
                        });
                    }
                    DnsCommand::Trace { name, record_type, dnssec_ok, fallback_servers, respond_to } => {
                        tokio::spawn(async move {
                            let job = dns_query::trace(&name, record_type, dnssec_ok, &fallback_servers);
                            answer_unless_stopped(job, respond_to).await;
                        });
                    }
                }
            }
        }
    }
}

/// Sends the result of `job`, which ends early if nobody waits for it any more.
async fn answer_unless_stopped<T>(job: impl Future<Output = T>, mut respond_to: oneshot::Sender<T>) {
    tokio::select! {
        outcome = job => {
            let _ = respond_to.send(outcome);
        }
        () = respond_to.closed() => {}
    }
}

/// Resolves `name` against exactly `servers`: builds a one-off resolver
/// configured with only those nameservers (so "use those servers" means
/// literally that - no other server is ever asked). If the hosts file has the
/// name, only its addresses count and no server is asked at all. A name that
/// isn't found as it is, or without a dot, is also tried with the system's
/// search domains. Queries A and AAAA in parallel, and returns the union of whichever succeed, without waiting
/// long for the second (`OTHER_FAMILY_WAIT`). CNAME chains are
/// followed automatically by `hickory_resolver` itself as part of that
/// lookup - not something this function needs to do by hand. Only errors
/// if both record types fail, or if the name resolves to no addresses at
/// all.
async fn resolve(name: &str, servers: &[DnsServer]) -> Result<Vec<IpAddr>, String> {
    let mut system = system_names(name);
    system.hosts =
        std::fs::read(hosts_path()).map(|contents| String::from_utf8_lossy(&contents).into_owned()).unwrap_or_default();
    resolve_on(DNS_PORT, name, servers, system).await
}

/// How this system completes names, without the hosts file.
#[cfg(not(windows))]
fn system_names(_name: &str) -> SystemNames {
    read_system_conf().map_or_else(
        |_| SystemNames::default(),
        |(config, options)| SystemNames {
            search: search_domains(&config),
            ndots: Some(options.ndots),
            hosts: String::new(),
        },
    )
}

/// The same for `name` on Windows, which only completes names without a dot.
#[cfg(windows)]
fn system_names(name: &str) -> SystemNames {
    let search = if name.contains('.') { Vec::new() } else { super::windows_search_domains::read() };
    SystemNames { search, ..Default::default() }
}

/// The search list of resolv.conf. The domain of this computer's own name only
/// stands in for a missing one, as in resolv.conf(5).
#[cfg(any(not(windows), test))]
fn search_domains(config: &ResolverConfig) -> Vec<Name> {
    if config.search().is_empty() { config.domain().cloned().into_iter().collect() } else { config.search().to_vec() }
}

#[cfg(not(windows))]
fn hosts_path() -> PathBuf {
    "/etc/hosts".into()
}

#[cfg(windows)]
fn hosts_path() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    PathBuf::from(root).join(r"System32\drivers\etc\hosts")
}

/// The addresses of `name` in a hosts file.
fn in_hosts(hosts: &str, name: &Name) -> Vec<IpAddr> {
    let mut found = Vec::new();
    for line in hosts.trim_start_matches('\u{feff}').lines() {
        let mut words = line.split('#').next().unwrap_or_default().split_whitespace();
        let Some(Ok(ip)) = words.next().map(str::parse) else { continue };
        let is_it = |word: &str| {
            dns_query::parse_query_name(word, RecordType::A).is_ok_and(|mut entry| {
                entry.set_fqdn(true);
                entry == *name
            })
        };
        if !found.contains(&ip) && words.any(is_it) {
            found.push(ip);
        }
    }
    found
}

/// What the system's configuration says about names.
#[derive(Default)]
struct SystemNames {
    search: Vec<Name>,
    /// Names with at least so many dots are first tried as they are.
    ndots: Option<usize>,
    /// The contents of the hosts file.
    hosts: String,
}

async fn resolve_on(port: u16, name: &str, servers: &[DnsServer], system: SystemNames) -> Result<Vec<IpAddr>, String> {
    if let Ok(ip) = name.parse() {
        return Ok(vec![ip]);
    }

    let names = names_to_try(name, &system)?;
    // The name as it was entered comes first here, also if it is a short one.
    let entered = names.iter().min_by_key(|candidate| candidate.num_labels());
    for candidate in entered.into_iter().chain(&names) {
        let addresses = in_hosts(&system.hosts, candidate);
        if !addresses.is_empty() {
            return Ok(addresses);
        }
    }

    if servers.is_empty() {
        return Err("No DNS servers selected".to_owned());
    }

    let mut name_servers: Vec<NameServerConfig> =
        servers.iter().map(|server| NameServerConfig::udp_and_tcp(server.ip)).collect();
    for connection in name_servers.iter_mut().flat_map(|server| &mut server.connections) {
        connection.port = port;
    }
    let config = ResolverConfig::from_parts(None, Vec::new(), name_servers);
    let resolver = |strategy| {
        let mut builder = Resolver::builder_with_config(config.clone(), ScopedProvider::new(servers));
        builder.options_mut().ip_strategy = strategy;
        builder.options_mut().use_hosts_file = ResolveHosts::Never;
        builder.build().map_err(|e| format!("Failed to set up the resolver: {e}"))
    };
    // One lookup for each family, as a single one for both only ends once both
    // are answered.
    let ipv4 = resolver(LookupIpStrategy::Ipv4Only)?;
    let ipv6 = resolver(LookupIpStrategy::Ipv6Only)?;

    // The completed names are gone through here, for both families together:
    // `hickory_resolver` would go on to the next name for each on its own, and
    // so mix the addresses of different hosts.
    let mut failure: Option<NetError> = None;
    for candidate in names {
        let answered = AtomicBool::new(false);
        let lookup = async |resolver: &Resolver<ScopedProvider>| {
            let found = resolver.lookup_ip(candidate.clone()).await;
            if !found.as_ref().is_err_and(no_answer) {
                answered.store(true, Ordering::Relaxed);
            }
            let found = found?;
            Ok(found.iter().collect::<Vec<IpAddr>>())
        };
        match both_families(lookup(&ipv4), lookup(&ipv6)).await {
            Ok(addresses) if !addresses.is_empty() => return Ok(addresses),
            Ok(_) => {}
            Err(e) => {
                if failure.as_ref().is_none_or(|known| weight(&e) > weight(known)) {
                    failure = Some(e);
                }
            }
        }
        // Servers that are silent for both families, after all the retries,
        // are so for the other names too.
        if !answered.into_inner() {
            break;
        }
    }
    Err(failure.map_or_else(|| without_address(name), |e| describe_failure(name, &e)))
}

/// `name` as it is and with the search domains, fully qualified, in the order
/// of resolv.conf(5).
fn names_to_try(name: &str, system: &SystemNames) -> Result<Vec<Name>, String> {
    let mut as_it_is = dns_query::parse_query_name(name, RecordType::A)?;
    if as_it_is.is_fqdn() {
        return Ok(vec![as_it_is]);
    }
    let first = as_it_is.is_localhost() || usize::from(as_it_is.num_labels()) > system.ndots.unwrap_or(1);
    // Without those that get too long.
    let completed = system.search.iter().filter_map(|domain| as_it_is.clone().append_domain(domain).ok());
    let completed: Vec<Name> = completed.collect();
    as_it_is.set_fqdn(true);
    let (before, after) = if first { (Some(as_it_is), None) } else { (None, Some(as_it_is)) };
    let mut names = Vec::new();
    for candidate in before.into_iter().chain(completed).chain(after) {
        // `search .` completes a name to itself.
        if !names.contains(&candidate) {
            names.push(candidate);
        }
    }
    Ok(names)
}

/// The different addresses that the two lookups for one name find together.
async fn both_families(
    ipv4: impl Future<Output = Result<Vec<IpAddr>, NetError>>,
    ipv6: impl Future<Output = Result<Vec<IpAddr>, NetError>>,
) -> Result<Vec<IpAddr>, NetError> {
    let (mut ipv4, mut ipv6) = (pin!(ipv4), pin!(ipv6));
    let (first, second) = tokio::select! {
        first = &mut ipv4 => {
            let second = other_family(settled(&first), ipv6).await;
            (first, second)
        }
        first = &mut ipv6 => {
            let second = other_family(settled(&first), ipv4).await;
            (first, second)
        }
    };
    match (first, second) {
        // Many names have no IPv6 address, which says nothing about why there
        // is no IPv4 address either, and the other way round.
        (Err(e), Some(Err(other))) => Err(if no_records(&e) == Some(ResponseCode::NoError) { other } else { e }),
        (Err(e), None) => Err(e),
        (first, second) => {
            let mut seen = HashSet::new();
            let all = first.into_iter().chain(second.and_then(Result::ok)).flatten();
            Ok(all.filter(|ip| seen.insert(*ip)).collect())
        }
    }
}

/// Whether there is little to expect from the other family: there are addresses
/// already, or the name doesn't exist.
fn settled(result: &Result<Vec<IpAddr>, NetError>) -> bool {
    match result {
        Ok(_) => true,
        Err(e) => no_records(e) == Some(ResponseCode::NXDomain),
    }
}

/// The response code, if the server answered that there are no such records.
fn no_records(error: &NetError) -> Option<ResponseCode> {
    match error {
        NetError::Dns(DnsError::NoRecordsFound(none)) => Some(none.response_code),
        _ => None,
    }
}

/// Whether no server has said anything at all.
fn no_answer(error: &NetError) -> bool {
    matches!(error, NetError::Timeout | NetError::NoConnections | NetError::Io(_))
}

/// How much a failure says if the names tried fail for different reasons. That
/// one of them doesn't exist is to be expected, and says nothing about the
/// others.
fn weight(error: &NetError) -> u8 {
    match no_records(error) {
        Some(ResponseCode::NXDomain) => 0,
        Some(ResponseCode::NoError) => 1,
        _ => 2,
    }
}

/// The result of the second lookup; `None` if it takes too long although the
/// first one has settled the matter.
async fn other_family<T>(settled: bool, lookup: impl Future<Output = T>) -> Option<T> {
    if settled { tokio::time::timeout(OTHER_FAMILY_WAIT, lookup).await.ok() } else { Some(lookup.await) }
}

fn describe_failure(name: &str, error: &NetError) -> String {
    let reason = match no_records(error) {
        Some(ResponseCode::NXDomain) => "the name does not exist".to_owned(),
        Some(ResponseCode::NoError) => return without_address(name),
        _ => error.to_string(),
    };
    format!("Could not resolve '{name}': {reason}")
}

/// The name exists, but not with an address of the family asked for.
fn without_address(name: &str) -> String {
    format!("Could not resolve '{name}': the name has no address")
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::dns_query::tests::{a, reply, serve};
    use super::*;
    use hickory_resolver::proto::op::ResponseCode;
    use hickory_resolver::proto::rr::{RData, Record};
    use std::net::Ipv4Addr;

    const LO: DnsServer = DnsServer { ip: IpAddr::V4(Ipv4Addr::LOCALHOST), scope: 0 };

    #[cfg(target_os = "linux")]
    pub async fn resolve_with(port: u16, name: &str, server: DnsServer) -> Result<Vec<IpAddr>, String> {
        resolve_on(port, name, &[server], SystemNames::default()).await
    }

    #[tokio::test]
    async fn a_name_resolves_to_its_different_addresses() {
        let port = serve([127, 0, 0, 1], 0, |q, _| {
            let known = q.queries[0].name().to_ascii() == "www.example.com.";
            let ipv4 = q.queries[0].query_type() == RecordType::A;
            let mut m = reply(q, Vec::new());
            if !known {
                m.metadata.response_code = ResponseCode::NXDomain;
            } else if ipv4 {
                m.answers = [1, 2, 1].map(|n| a("www.example.com.", [192, 0, 2, n])).into();
            }
            m
        })
        .await;
        let mut addresses = resolve_on(port, "www.example.com.", &[LO], SystemNames::default()).await.unwrap();
        addresses.sort();
        assert_eq!(addresses, ["192.0.2.1", "192.0.2.2"].map(|ip| ip.parse::<IpAddr>().unwrap()));
        let error = resolve_on(port, "no.example.com.", &[LO], SystemNames::default()).await.unwrap_err();
        assert!(error.contains("Could not resolve 'no.example.com.'"), "{error}");
        let no_server = resolve_on(port, "www.example.com.", &[], SystemNames::default()).await;
        assert_eq!(no_server, Err("No DNS servers selected".to_owned()));
        // The hosts file needs none.
        let system = SystemNames { hosts: "192.0.2.9 nas".to_owned(), ..Default::default() };
        assert_eq!(resolve_on(port, "nas", &[], system).await, Ok(vec!["192.0.2.9".parse().unwrap()]));
    }

    #[tokio::test]
    async fn short_names_are_completed_with_the_search_domains() {
        let port = serve([127, 0, 0, 1], 0, |q, _| {
            let known = q.queries[0].name().to_ascii() == "nas.home.example.";
            let mut m = reply(q, Vec::new());
            match (known, m.queries[0].query_type()) {
                (true, RecordType::A) => m.answers = vec![a("nas.home.example.", [192, 0, 2, 7])],
                (true, _) => {}
                (false, _) => m.metadata.response_code = ResponseCode::NXDomain,
            }
            m
        })
        .await;
        let search = || SystemNames {
            search: ["office.example.", "home.example."].map(|d| Name::from_ascii(d).unwrap()).into(),
            ndots: Some(1),
            hosts: String::new(),
        };
        let nas: IpAddr = "192.0.2.7".parse().unwrap();
        assert_eq!(resolve_on(port, "nas", &[LO], search()).await, Ok(vec![nas]));
        assert!(resolve_on(port, "nas.", &[LO], search()).await.is_err());
        assert!(resolve_on(port, "nas", &[LO], SystemNames::default()).await.is_err());
    }

    #[tokio::test]
    async fn the_worker_answers_other_requests_while_a_query_runs() {
        let (tx, rx) = mpsc::channel(4);
        let worker = tokio::spawn(dns_worker(rx, SharedDnsServers::new()));
        let options = QueryOptions {
            record_type: RecordType::A,
            use_tcp: false,
            recursion_desired: true,
            dnssec_ok: false,
            checking_disabled: false,
        };
        // Nobody answers there (TEST-NET-1), so it is still waiting.
        let silent = DnsServer::parse("192.0.2.1").unwrap();
        let (respond_to, mut query) = oneshot::channel();
        let command = DnsCommand::Query { name: "example.com".to_owned(), servers: vec![silent], options, respond_to };
        assert!(tx.send(command).await.is_ok());
        let (respond_to, resolved) = oneshot::channel();
        let command = DnsCommand::Resolve { name: "example.com".to_owned(), servers: Vec::new(), respond_to };
        assert!(tx.send(command).await.is_ok());
        assert!(resolved.await.unwrap().is_err());
        // Either still running, or refused by the network at once.
        if let Ok(outcomes) = query.try_recv() {
            assert!(outcomes.len() == 1 && outcomes[0].result.is_err());
        }
        // The worker ends with the app.
        drop(tx);
        assert!(tokio::time::timeout(Duration::from_secs(5), worker).await.is_ok());
    }

    #[tokio::test]
    async fn a_job_nobody_waits_for_ends() {
        let (running, mut ended) = oneshot::channel::<()>();
        let (respond_to, answer) = oneshot::channel::<()>();
        let job = async move {
            let _running = running;
            std::future::pending().await
        };
        let task = tokio::spawn(answer_unless_stopped(job, respond_to));
        tokio::task::yield_now().await;
        assert_eq!(ended.try_recv(), Err(oneshot::error::TryRecvError::Empty));
        drop(answer);
        assert!(tokio::time::timeout(Duration::from_secs(5), task).await.is_ok());
        assert_eq!(ended.try_recv(), Err(oneshot::error::TryRecvError::Closed));
    }

    #[tokio::test]
    async fn a_lookup_on_a_silent_server_holds_up_nothing() {
        let Ok(_silent) = std::net::UdpSocket::bind("127.0.0.9:53") else {
            eprintln!("skipped: no privileges to be a DNS server");
            return;
        };
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(dns_worker(rx, SharedDnsServers::new()));
        let resolve = |servers| {
            let (respond_to, resolved) = oneshot::channel();
            let command = DnsCommand::Resolve { name: "example.com".to_owned(), servers, respond_to };
            assert!(tx.try_send(command).is_ok());
            resolved
        };
        let mut slow = resolve(vec![DnsServer::parse("127.0.0.9").unwrap()]);
        let other = resolve(Vec::new());
        assert!(tokio::time::timeout(Duration::from_secs(1), other).await.unwrap().unwrap().is_err());
        assert!(slow.try_recv().is_err());
    }

    /// Some routers and load balancers never answer AAAA queries.
    #[tokio::test]
    async fn a_server_silent_about_ipv6_does_not_hold_up_the_ipv4_address() {
        let port = super::super::dns_query::tests::serve_udp(|q| {
            if q.queries[0].query_type() != RecordType::A {
                return Vec::new();
            }
            vec![reply(q, vec![a("www.example.com.", [192, 0, 2, 1])]).to_vec().unwrap()]
        })
        .await;
        let started = std::time::Instant::now();
        let addresses = resolve_on(port, "www.example.com.", &[LO], SystemNames::default()).await;
        assert_eq!(addresses, Ok(vec!["192.0.2.1".parse().unwrap()]));
        assert!(started.elapsed() < Duration::from_secs(4), "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn a_failed_lookup_says_why() {
        let port = serve([127, 0, 0, 1], 0, |q, _| {
            let code = match q.queries[0].name().to_ascii().as_str() {
                "gone.example.com." => ResponseCode::NXDomain,
                "refused.example.com." => ResponseCode::Refused,
                _ => ResponseCode::NoError,
            };
            let mut m = reply(q, Vec::new());
            m.metadata.response_code = code;
            m
        })
        .await;
        for (name, reason) in [
            ("gone.example.com.", "does not exist"),
            ("empty.example.com.", "has no address"),
            ("refused.example.com.", "refused"),
        ] {
            let error = resolve_on(port, name, &[LO], SystemNames::default()).await.unwrap_err();
            assert!(error.to_lowercase().contains(reason), "{error}");
            eprintln!("{error}");
        }
    }

    /// Whichever family's lookup ends first.
    #[tokio::test]
    async fn a_failed_lookup_is_not_blamed_on_the_family_without_addresses() {
        // The names say which family's lookup fails, and which one is slow.
        let port = serve([127, 0, 0, 1], 0, |q, _| {
            let (name, asked) = (q.queries[0].name().to_ascii(), q.queries[0].query_type());
            if name.split('.').any(|label| label == format!("{asked}-slow").to_lowercase()) {
                std::thread::sleep(Duration::from_millis(100));
            }
            let mut m = reply(q, Vec::new());
            if name.split('.').any(|label| label == format!("{asked}-fails").to_lowercase()) {
                m.metadata.response_code = ResponseCode::ServFail;
            }
            m
        })
        .await;
        for name in ["a-fails.a-slow.", "a-fails.aaaa-slow.", "aaaa-fails.a-slow.", "aaaa-fails.aaaa-slow."] {
            let error = resolve_on(port, name, &[LO], SystemNames::default()).await.unwrap_err();
            assert!(error.to_lowercase().contains("server fail"), "{error}");
        }
    }

    fn corp_search() -> SystemNames {
        SystemNames { search: vec![Name::from_ascii("corp.example.").unwrap()], ndots: Some(1), hosts: String::new() }
    }

    /// The name exists with an IPv4 address only; the wildcard of the
    /// search domain has an IPv6 address, of another host.
    #[tokio::test]
    async fn a_name_that_exists_gets_no_address_of_the_search_domain() {
        let port = serve([127, 0, 0, 1], 0, |q, _| {
            let (name, ty) = (q.queries[0].name().to_ascii(), q.queries[0].query_type());
            let mut m = reply(q, Vec::new());
            if name == "www.example.com." && ty == RecordType::A {
                m.answers = vec![a(&name, [192, 0, 2, 1])];
            } else if name == "www.example.com.corp.example." && ty == RecordType::AAAA {
                let data = RData::AAAA("2001:db8::bad".parse::<std::net::Ipv6Addr>().unwrap().into());
                m.answers = vec![Record::from_rdata(Name::from_ascii(&name).unwrap(), 60, data)];
            }
            m
        })
        .await;
        let found = resolve_on(port, "www.example.com", &[LO], corp_search()).await;
        assert_eq!(found, Ok(vec!["192.0.2.1".parse().unwrap()]));
    }

    /// The same the other way round.
    #[tokio::test]
    async fn an_ipv6_only_name_gets_no_ipv4_address_of_another_host() {
        let port = serve([127, 0, 0, 1], 0, |q, _| {
            let (name, ty) = (q.queries[0].name().to_ascii(), q.queries[0].query_type());
            let mut m = reply(q, Vec::new());
            if name == "v6.example.com." && ty == RecordType::AAAA {
                let data = RData::AAAA("2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap().into());
                m.answers = vec![Record::from_rdata(Name::from_ascii(&name).unwrap(), 60, data)];
            } else if name == "v6.example.com.corp.example." && ty == RecordType::A {
                m.answers = vec![a(&name, [192, 0, 2, 66])];
            }
            m
        })
        .await;
        let found = resolve_on(port, "v6.example.com", &[LO], corp_search()).await;
        assert_eq!(found, Ok(vec!["2001:db8::1".parse().unwrap()]));
    }

    #[test]
    fn names_are_completed_in_the_order_of_resolv_conf() {
        let names = |name: &str, ndots| {
            let search = ["a.example.", "b.example.", "a.example."].map(|d| Name::from_ascii(d).unwrap()).into();
            let list = SystemNames { search, ndots, hosts: String::new() };
            names_to_try(name, &list).unwrap().iter().map(Name::to_ascii).collect::<Vec<_>>()
        };
        assert_eq!(names("nas", Some(1)), ["nas.a.example.", "nas.b.example.", "nas."]);
        assert_eq!(names("nas.x", None), ["nas.x.", "nas.x.a.example.", "nas.x.b.example."]);
        assert_eq!(names("nas.x", Some(2)), ["nas.x.a.example.", "nas.x.b.example.", "nas.x."]);
        assert_eq!(names("nas.", Some(1)), ["nas."]);
        assert_eq!(names("localhost", Some(1))[0], "localhost.");
        assert_eq!(names_to_try("nas", &SystemNames::default()).unwrap().len(), 1);
    }

    /// systemd-resolved writes `search .` if there is no search domain.
    #[test]
    fn no_name_is_tried_twice() {
        let list = SystemNames { search: vec![Name::root()], ndots: Some(1), ..Default::default() };
        let names = |name| names_to_try(name, &list).unwrap().iter().map(Name::to_ascii).collect::<Vec<_>>();
        assert_eq!(names("nas.example"), ["nas.example."]);
        assert_eq!(names("nas"), ["nas."]);
    }

    #[test]
    fn the_domain_of_the_host_name_only_replaces_a_missing_search_list() {
        let domain = || Name::from_ascii("corp.example.").unwrap();
        let home = Name::from_ascii("home.example.").unwrap();
        let config = |search| ResolverConfig::from_parts(Some(domain()), search, Vec::new());
        assert_eq!(search_domains(&config(vec![home.clone()])), [home]);
        assert_eq!(search_domains(&config(Vec::new())), [domain()]);
    }

    /// The first search domain doesn't know the name, and the server says
    /// nothing about IPv6.
    #[tokio::test]
    async fn a_server_silent_about_ipv6_does_not_hold_up_the_search_domains() {
        let port = super::super::dns_query::tests::serve_udp(|q| {
            if q.queries[0].query_type() != RecordType::A {
                return Vec::new();
            }
            let known = q.queries[0].name().to_ascii() == "nas.home.example.";
            let mut m = reply(q, Vec::new());
            if known {
                m.answers = vec![a("nas.home.example.", [192, 0, 2, 7])];
            } else {
                m.metadata.response_code = ResponseCode::NXDomain;
            }
            vec![m.to_vec().unwrap()]
        })
        .await;
        let search = ["office.example.", "home.example."].map(|d| Name::from_ascii(d).unwrap()).into();
        let search = SystemNames { search, ndots: Some(1), hosts: String::new() };
        let started = std::time::Instant::now();
        assert_eq!(resolve_on(port, "nas", &[LO], search).await, Ok(vec!["192.0.2.7".parse().unwrap()]));
        assert!(started.elapsed() < Duration::from_secs(6), "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn an_address_is_its_own_answer() {
        for ip in ["192.0.2.1", "2001:db8::1"] {
            let found = resolve_on(1, ip, &[LO], SystemNames::default()).await;
            assert_eq!(found, Ok(vec![ip.parse().unwrap()]));
        }
    }

    /// Many Windows computers and some devices have such names.
    #[tokio::test]
    async fn a_name_with_an_underscore_is_looked_up() {
        let port = serve([127, 0, 0, 1], 0, |q, _| {
            let name = q.queries[0].name().to_ascii();
            let is_it = name == "my_nas.home.example." && q.queries[0].query_type() == RecordType::A;
            reply(q, if is_it { vec![a(&name, [192, 0, 2, 1])] } else { Vec::new() })
        })
        .await;
        let found = resolve_on(port, "my_nas.home.example", &[LO], SystemNames::default()).await;
        assert_eq!(found, Ok(vec!["192.0.2.1".parse().unwrap()]));
    }

    /// Also before DNS has the name completed with the search domain, and
    /// without the addresses of the other family that DNS has.
    #[tokio::test]
    async fn the_hosts_file_comes_first() {
        let port = serve([127, 0, 0, 1], 0, |q, _| {
            let name = q.queries[0].name().clone();
            if q.queries[0].query_type() == RecordType::A {
                return reply(q, vec![a(&name.to_ascii(), [203, 0, 113, 66])]);
            }
            let data = RData::AAAA("2001:db8::bad".parse::<std::net::Ipv6Addr>().unwrap().into());
            reply(q, vec![Record::from_rdata(name, 60, data)])
        })
        .await;
        let hosts = "\u{feff}192.168.1.50 nas\r\n10.0.0.9\tweb WWW.example.com # not other.example.com\n\
            10.0.0.7 printer.corp.example my_nas\nfd00::9 www.example.com\n10.0.0.9 www.example.com\n";
        for (name, want) in [
            ("nas", vec!["192.168.1.50"]),
            ("NAS", vec!["192.168.1.50"]),
            ("nas.", vec!["192.168.1.50"]),
            ("my_nas", vec!["10.0.0.7"]),
            ("printer", vec!["10.0.0.7"]),
            ("www.example.com", vec!["10.0.0.9", "fd00::9"]),
            ("other.example.com", vec!["203.0.113.66", "2001:db8::bad"]),
        ] {
            let system = SystemNames { hosts: hosts.to_owned(), ..corp_search() };
            let mut found = resolve_on(port, name, &[LO], system).await.unwrap();
            found.sort();
            assert_eq!(found, want.iter().map(|ip| ip.parse().unwrap()).collect::<Vec<IpAddr>>(), "{name}");
        }
    }

    /// That the name completed with the search domain doesn't exist says
    /// nothing about the name itself.
    #[tokio::test]
    async fn the_reason_is_about_the_name_that_exists() {
        let port = serve([127, 0, 0, 1], 0, |q, _| {
            let name = q.queries[0].name().to_ascii();
            let mut m = reply(q, Vec::new());
            m.metadata.response_code = match name.as_str() {
                "mail.example.com." => ResponseCode::NoError,
                "broken.example.com." => ResponseCode::ServFail,
                _ => ResponseCode::NXDomain,
            };
            m
        })
        .await;
        for (name, want) in [
            ("mail.example.com", "the name has no address"),
            ("broken.example.com", "Server Failure"),
            ("nowhere.example.com", "the name does not exist"),
        ] {
            let reason = resolve_on(port, name, &[LO], corp_search()).await.unwrap_err();
            assert!(reason.contains(want), "{reason}");
        }
    }

    /// All the retries for one name take 15 s.
    #[tokio::test]
    async fn a_silent_server_is_not_asked_for_every_completed_name() {
        let port = super::super::dns_query::tests::serve_udp(|_| Vec::new()).await;
        let started = std::time::Instant::now();
        resolve_on(port, "www.example.com", &[LO], corp_search()).await.unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(20), "{:?}", started.elapsed());
    }

    /// Some servers never answer queries for AAAA records, which must not keep
    /// the completed names from being tried.
    #[tokio::test]
    async fn a_server_silent_for_one_family_is_asked_for_the_completed_names() {
        let port = super::super::dns_query::tests::serve_udp(|q| {
            let name = q.queries[0].name().to_ascii();
            match (q.queries[0].query_type(), name.as_str()) {
                (RecordType::A, "www.example.com.corp.example.") => {
                    let answer = a(&name, [192, 0, 2, 1]);
                    vec![reply(q, vec![answer]).to_vec().unwrap()]
                }
                (RecordType::A, _) => vec![reply(q, Vec::new()).to_vec().unwrap()],
                _ => Vec::new(),
            }
        })
        .await;
        let found = resolve_on(port, "www.example.com", &[LO], corp_search()).await;
        assert_eq!(found, Ok(vec!["192.0.2.1".parse().unwrap()]));
    }

    #[cfg(unix)]
    #[test]
    fn only_a_missing_configuration_means_no_servers() {
        let directory = std::env::temp_dir();
        assert_eq!(servers_in_file(&directory.join("statorius-there-is-no-such-file")), Some(Vec::new()));
        assert_eq!(servers_in_file(&directory), None, "not a file that can be read");
    }
}
