//! On-demand DNS message construction and sending for the "DNS" tab's
//! Query panel - dig-like: pick a record type and some standard options,
//! send the query to one or more servers, see the raw response back
//! (status, flags, timing, every section) rather than just resolved
//! addresses, unlike `dns::resolve` (which the Ping tab uses and only
//! ever wants A/AAAA).
//!
//! This deliberately doesn't go through `hickory_resolver::TokioResolver`
//! (which decides transport/retries/EDNS on its own, and only ever hands
//! back addresses) - a query panel needs to control exactly what goes on
//! the wire (an arbitrary record type, TCP vs UDP, the RD/CD/DO bits) and
//! see exactly what comes back. So this builds and parses `Message`s
//! directly against `hickory_resolver::proto` - a re-export of
//! `hickory-proto`, already pulled in transitively by the
//! `hickory-resolver` dependency `dns.rs` uses as well, so no extra crate
//! is needed - and sends them over a plain `tokio::net` UDP/TCP socket rather
//! than a resolver-managed connection.
//!
//! Two entry points, both called from `dns.rs`'s `dns_worker`:
//! - `query_all` - a normal query, fanned out to every selected server.
//! - `trace` - dig's `+trace`: walks the delegation chain by hand,
//!   starting at the root hints, independent of whatever's selected.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use hickory_resolver::proto::op::{Edns, Message, Query, ResponseCode};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use super::backend::socket_addr;
use super::dns_server::DnsServer;

/// How long to wait for a single UDP/TCP round trip before giving up on
/// that server. Applied per attempt - a `+trace` job tries several
/// servers per hop, so one slow/unreachable server costs at most
/// `TRACE_HOP_TIMEOUT`, not the whole trace.
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// Same idea, shorter - used for each individual server tried during a
/// `+trace` hop, where a root/TLD server being unreachable from this
/// network (firewalled, IPv6-only, etc.) is expected often enough that
/// waiting the full `QUERY_TIMEOUT` on each one before moving to the next
/// candidate would make a trace painfully slow.
const TRACE_HOP_TIMEOUT: Duration = Duration::from_secs(3);

/// Modern EDNS UDP payload size - large enough for most DNSSEC-signed
/// answers without a second round trip, but per the 2020 "DNS Flag Day"
/// guidance, kept below the ~1280 byte IPv6 minimum MTU so mid-path
/// fragmentation doesn't silently drop the response before it gets here.
/// `dig` has defaulted to the same value since BIND 9.16.
const EDNS_MAX_PAYLOAD: u16 = 1232;

/// How many delegations `trace` will follow before giving up - a generous
/// ceiling against a referral loop (misconfigured or hostile zone), well
/// above the ~10 hops a real chain ever needs.
const MAX_TRACE_HOPS: usize = 20;

/// The port of every server here - a parameter of the functions below only so
/// that the tests can use servers of their own.
const DNS_PORT: u16 = 53;

/// Every dig-like knob the Query panel exposes.
#[derive(Debug, Clone, Copy)]
pub struct QueryOptions {
    pub record_type: RecordType,
    /// dig's `+tcp` - use TCP even if the query would fit in a single UDP
    /// datagram.
    pub use_tcp: bool,
    /// dig's `+[no]recurse` (the RD bit).
    pub recursion_desired: bool,
    /// dig's `+dnssec` - sets the EDNS DO bit, so a signed zone includes
    /// its RRSIG/DNSKEY/etc. records in the response. This only requests
    /// and displays them; it does not itself validate any signature - see
    /// the DNS tab's tooltip for why that's the right scope here.
    pub dnssec_ok: bool,
    /// dig's `+cdflag` (the CD bit) - tells an upstream validating
    /// resolver not to withhold an answer that fails its own DNSSEC
    /// validation. Mainly useful paired with `dnssec_ok` when deliberately
    /// inspecting a broken/bogus zone.
    pub checking_disabled: bool,
}

/// One server's reply to a single query - or the reason it didn't get one.
#[derive(Debug, Clone)]
pub struct QueryOutcome {
    pub server: DnsServer,
    pub elapsed: Duration,
    pub result: Result<DnsAnswer, String>,
}

/// Everything worth showing about one response: dig prints a status line,
/// a flags line, and then the answer/authority/additional sections - this
/// is that, with each record already formatted via `Record`'s own
/// `Display` (which already knows how to print every record type's rdata
/// correctly) rather than hand-rolled formatting here.
#[derive(Debug, Clone)]
pub struct DnsAnswer {
    /// dig-style short mnemonic - "NOERROR", "NXDOMAIN", etc. - see
    /// `response_code_label`.
    pub response_code: String,
    pub flags: ResponseFlags,
    /// Size of the response on the wire, in bytes.
    pub message_size: usize,
    /// `true` if this went out over UDP but came back truncated (the TC
    /// bit) and was automatically retried over TCP - the same thing `dig`
    /// does, not something the user has to notice and redo by hand.
    pub retried_over_tcp: bool,
    pub answers: Vec<String>,
    pub authorities: Vec<String>,
    pub additionals: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct ResponseFlags {
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_available: bool,
    /// The AD bit - the *responding server's own* claim that it validated
    /// DNSSEC for this answer. Read straight off the response header, not
    /// re-derived here - see `QueryOptions::dnssec_ok`.
    pub authenticated_data: bool,
    pub checking_disabled: bool,
}

/// One hop of a `+trace` run: which server answered, what it said, and
/// (for the 13 root servers only) a cosmetic hostname label - dig prints
/// e.g. "from a.root-servers.net" for those, so this does too, but doesn't
/// bother re-deriving a label for every hop after the root, where it isn't
/// worth the trouble.
#[derive(Debug, Clone)]
pub struct TraceHop {
    pub server: IpAddr,
    pub server_label: Option<String>,
    pub elapsed: Duration,
    pub result: Result<DnsAnswer, String>,
}

#[derive(Debug, Clone)]
pub struct TraceOutcome {
    pub hops: Vec<TraceHop>,
    /// Set if the trace stopped for a reason that isn't itself a hop (a
    /// referral with no NS records, every server for a delegation being
    /// unreachable, the hop cap being hit) - `None` if the last hop's own
    /// answer is the natural end of the trace.
    pub note: Option<String>,
}

/// The well-known, rarely-changing set of 13 root server addresses (both
/// families) - current as of the IANA `named.root` file dated 2026-07-29.
/// `+trace` always starts here, regardless of which servers happen to be
/// checked on the DNS tab - same as plain `dig +trace` without an
/// `@server` - so a trace's very first hop can't be broken by whatever the
/// user has (or hasn't) checked above.
const ROOT_HINTS: &[(&str, IpAddr)] = &[
    ("a.root-servers.net", IpAddr::V4(Ipv4Addr::new(198, 41, 0, 4))),
    (
        "a.root-servers.net",
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x503, 0xba3e, 0, 0, 0, 2, 0x30)),
    ),
    ("b.root-servers.net", IpAddr::V4(Ipv4Addr::new(170, 247, 170, 2))),
    (
        "b.root-servers.net",
        IpAddr::V6(Ipv6Addr::new(0x2801, 0x1b8, 0x10, 0, 0, 0, 0, 0xb)),
    ),
    ("c.root-servers.net", IpAddr::V4(Ipv4Addr::new(192, 33, 4, 12))),
    (
        "c.root-servers.net",
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x500, 2, 0, 0, 0, 0, 0xc)),
    ),
    ("d.root-servers.net", IpAddr::V4(Ipv4Addr::new(199, 7, 91, 13))),
    (
        "d.root-servers.net",
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x500, 0x2d, 0, 0, 0, 0, 0xd)),
    ),
    ("e.root-servers.net", IpAddr::V4(Ipv4Addr::new(192, 203, 230, 10))),
    (
        "e.root-servers.net",
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x500, 0xa8, 0, 0, 0, 0, 0xe)),
    ),
    ("f.root-servers.net", IpAddr::V4(Ipv4Addr::new(192, 5, 5, 241))),
    (
        "f.root-servers.net",
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x500, 0x2f, 0, 0, 0, 0, 0xf)),
    ),
    ("g.root-servers.net", IpAddr::V4(Ipv4Addr::new(192, 112, 36, 4))),
    (
        "g.root-servers.net",
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x500, 0x12, 0, 0, 0, 0, 0xd0d)),
    ),
    ("h.root-servers.net", IpAddr::V4(Ipv4Addr::new(198, 97, 190, 53))),
    (
        "h.root-servers.net",
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x500, 1, 0, 0, 0, 0, 0x53)),
    ),
    ("i.root-servers.net", IpAddr::V4(Ipv4Addr::new(192, 36, 148, 17))),
    (
        "i.root-servers.net",
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x7fe, 0, 0, 0, 0, 0, 0x53)),
    ),
    ("j.root-servers.net", IpAddr::V4(Ipv4Addr::new(192, 58, 128, 30))),
    (
        "j.root-servers.net",
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x503, 0xc27, 0, 0, 0, 2, 0x30)),
    ),
    ("k.root-servers.net", IpAddr::V4(Ipv4Addr::new(193, 0, 14, 129))),
    (
        "k.root-servers.net",
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x7fd, 0, 0, 0, 0, 0, 1)),
    ),
    ("l.root-servers.net", IpAddr::V4(Ipv4Addr::new(199, 7, 83, 42))),
    (
        "l.root-servers.net",
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x500, 0x9f, 0, 0, 0, 0, 0x42)),
    ),
    ("m.root-servers.net", IpAddr::V4(Ipv4Addr::new(202, 12, 27, 33))),
    (
        "m.root-servers.net",
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdc3, 0, 0, 0, 0, 0, 0x35)),
    ),
];

/// Sends `name`/`options.record_type` to every one of `servers`, in
/// parallel, and waits for all of them to either answer or fail. Each
/// server gets its own spawned task (not just polled concurrently in a
/// join), so one slow/unreachable server can't delay how quickly the
/// others' results become available.
pub async fn query_all(name: &str, servers: &[DnsServer], options: QueryOptions) -> Vec<QueryOutcome> {
    query_all_on(DNS_PORT, name, servers, options).await
}

pub(super) async fn query_all_on(
    port: u16,
    name: &str,
    servers: &[DnsServer],
    options: QueryOptions,
) -> Vec<QueryOutcome> {
    let parsed_name = match parse_query_name(name, options.record_type) {
        Ok(n) => n,
        Err(e) => {
            return servers
                .iter()
                .map(|&server| QueryOutcome {
                    server,
                    elapsed: Duration::ZERO,
                    result: Err(e.clone()),
                })
                .collect();
        }
    };

    let handles: Vec<_> = servers
        .iter()
        .map(|&server| {
            let name = parsed_name.clone();
            tokio::spawn(async move {
                let start = Instant::now();
                let result = send_query_to_server(server, port, &name, options, QUERY_TIMEOUT)
                    .await
                    .map(|raw| to_dns_answer(&raw.message, raw.message_size, raw.retried_over_tcp));
                QueryOutcome { server, elapsed: start.elapsed(), result }
            })
        })
        .collect();

    let mut outcomes = Vec::with_capacity(handles.len());
    for (server, handle) in servers.iter().zip(handles) {
        let outcome = handle.await.unwrap_or_else(|e| QueryOutcome {
            server: *server,
            elapsed: Duration::ZERO,
            result: Err(format!("Internal error while querying {server}: {e}")),
        });
        outcomes.push(outcome);
    }
    outcomes
}

/// dig's `+trace`: starts at the 13 root hints and walks the delegation
/// chain by hand - query a server, and if it isn't authoritative, follow
/// the NS records (and glue, if present) it hands back for the next zone
/// cut down - until a server actually answers or the chain ends
/// (NXDOMAIN, no further delegation, or `MAX_TRACE_HOPS` is hit).
/// `fallback_servers` is only used if a referral is missing glue and an NS
/// name needs an ordinary recursive lookup to get an address - normally
/// whatever's checked on the DNS tab, so that lookup doesn't depend on
/// this trace already having a working resolver.
pub async fn trace(
    name: &str,
    record_type: RecordType,
    dnssec_ok: bool,
    fallback_servers: &[DnsServer],
) -> TraceOutcome {
    trace_from(ROOT_HINTS, DNS_PORT, name, record_type, dnssec_ok, fallback_servers).await
}

async fn trace_from(
    roots: &[(&str, IpAddr)],
    port: u16,
    name: &str,
    record_type: RecordType,
    dnssec_ok: bool,
    fallback_servers: &[DnsServer],
) -> TraceOutcome {
    let target_name = match parse_query_name(name, record_type) {
        Ok(n) => n,
        Err(e) => return TraceOutcome { hops: Vec::new(), note: Some(e) },
    };

    let options = QueryOptions {
        record_type,
        use_tcp: false,
        // Iterative, not recursive: each server here is asked only to say
        // what it itself knows (a real answer or a referral), never to
        // chase the rest of the chain on our behalf - that's the whole
        // point of walking it by hand.
        recursion_desired: false,
        dnssec_ok,
        checking_disabled: false,
    };

    let mut hops: Vec<TraceHop> = Vec::new();
    let mut candidates: Vec<Candidate> = roots
        .iter()
        .map(|&(label, ip)| (ip, Some(label.to_owned())))
        .collect();
    // Servers of the delegation that came without an address.
    let mut unresolved: Vec<Name> = Vec::new();

    loop {
        if hops.len() >= MAX_TRACE_HOPS {
            return TraceOutcome {
                hops,
                note: Some(format!("Stopped after {MAX_TRACE_HOPS} hops without a final answer")),
            };
        }

        let hop = Hop { port, name: &target_name, options };
        let (server, label, raw, elapsed) = match hop.ask(&candidates, &unresolved, fallback_servers).await {
            Ok(hit) => hit,
            Err(note) => return TraceOutcome { hops, note: Some(note) },
        };

        hops.push(TraceHop {
            server,
            server_label: label,
            elapsed,
            result: Ok(to_dns_answer(&raw.message, raw.message_size, raw.retried_over_tcp)),
        });

        // A real answer, or a terminal error (NXDOMAIN and friends), ends
        // the trace - there's nothing left to delegate further.
        if !raw.message.answers.is_empty() || raw.message.metadata.response_code != ResponseCode::NoError {
            return TraceOutcome { hops, note: None };
        }

        // No answer, NOERROR: a referral. The next hop's servers are named
        // in the authority section's NS records; their addresses, if
        // included as glue, are in the additional section right alongside.
        let ns_names: Vec<Name> = raw
            .message
            .authorities
            .iter()
            .filter_map(ns_target)
            .collect();

        if ns_names.is_empty() {
            // The zone's own server knows the name, but no such record.
            let is_soa = |r: &Record| r.record_type() == RecordType::SOA;
            let no_record = raw.message.metadata.authoritative || raw.message.authorities.iter().any(is_soa);
            let note = if no_record {
                format!("The name exists, but has no {record_type} record")
            } else {
                "Referral had no NS records to follow".to_owned()
            };
            return TraceOutcome { hops, note: Some(note) };
        }

        candidates = raw.message.additionals.iter().filter_map(|r| glue_address(r, &ns_names)).collect();
        unresolved = ns_names;
        unresolved.retain(|ns| !raw.message.additionals.iter().any(|r| r.name == *ns));
    }
}

type Candidate = (IpAddr, Option<String>);

/// The question of a trace, the same at every hop.
struct Hop<'a> {
    port: u16,
    name: &'a Name,
    options: QueryOptions,
}

impl Hop<'_> {
    /// Asks the servers of a delegation until one of them helps: those with a
    /// known address first, then the `unresolved` ones, whose addresses are
    /// looked up on `fallback_servers`. They are asked in turn - not in
    /// parallel, since only the first one to answer matters.
    ///
    /// If none helps, the result is a response that says so (`REFUSED`,
    /// `SERVFAIL`, ...), or without any the reason as a note for the user.
    async fn ask(
        &self,
        candidates: &[Candidate],
        unresolved: &[Name],
        fallback_servers: &[DnsServer],
    ) -> Result<(IpAddr, Option<String>, RawResponse, Duration), String> {
        let mut useless = None;
        // By address family: without IPv6, its servers fail for a reason of their
        // own, which says nothing about why those with IPv4 don't answer.
        let mut last_errors = [None, None];
        for group in 0..=unresolved.len() {
            let resolved;
            let group = match group.checked_sub(1) {
                None => candidates,
                Some(n) => {
                    resolved = resolve_ns(&unresolved[n], fallback_servers, self.port).await;
                    &resolved
                }
            };
            for (server, label) in group {
                let start = Instant::now();
                match send_query_to_server((*server).into(), self.port, self.name, self.options, TRACE_HOP_TIMEOUT).await {
                    Ok(raw) => {
                        let helps = matches!(
                            raw.message.metadata.response_code,
                            ResponseCode::NoError | ResponseCode::NXDomain
                        );
                        let hit = (*server, label.clone(), raw, start.elapsed());
                        if helps {
                            return Ok(hit);
                        }
                        useless = Some(hit);
                    }
                    Err(e) => last_errors[usize::from(server.is_ipv6())] = Some(e),
                }
            }
        }
        useless.ok_or_else(|| match last_errors {
            [Some(v4), Some(v6)] => {
                format!("No server for this delegation responded (IPv4: {v4}. IPv6: {v6})")
            }
            [Some(e), None] | [None, Some(e)] => format!("No server for this delegation responded ({e})"),
            [None, None] => "Could not resolve an address for the next delegation's servers".to_owned(),
        })
    }
}

/// The addresses of a delegation's server for which the referral had none, from
/// the first of `fallback_servers` that knows any - looked up the ordinary
/// (recursive) way, same as dig does. IPv6 addresses only if there are no IPv4
/// ones: one that works is enough.
async fn resolve_ns(ns_name: &Name, fallback_servers: &[DnsServer], port: u16) -> Vec<Candidate> {
    for record_type in [RecordType::A, RecordType::AAAA] {
        let options = QueryOptions {
            record_type,
            use_tcp: false,
            recursion_desired: true,
            dnssec_ok: false,
            checking_disabled: false,
        };
        for &server in fallback_servers {
            let Ok(raw) = send_query_to_server(server, port, ns_name, options, TRACE_HOP_TIMEOUT).await else {
                continue;
            };
            let addresses = raw.message.answers.iter().filter_map(record_address);
            let found: Vec<_> = addresses.map(|ip| (ip, Some(ns_name.to_string()))).collect();
            if !found.is_empty() {
                return found;
            }
        }
    }
    Vec::new()
}

/// The target name from an NS record's rdata - `None` for anything that
/// isn't actually an NS record.
fn ns_target(record: &Record) -> Option<Name> {
    match &record.data {
        RData::NS(ns) => Some(ns.0.clone()),
        _ => None,
    }
}

/// If `record` is an A/AAAA record whose owner name matches one of
/// `ns_names`, its address - i.e. this is glue for one of the servers a
/// referral just named. `None` for anything else in the additional
/// section (e.g. an OPT pseudo-record, or glue for an NS name that isn't
/// part of this delegation).
fn glue_address(record: &Record, ns_names: &[Name]) -> Option<Candidate> {
    if !ns_names.iter().any(|n| *n == record.name) {
        return None;
    }
    Some((record_address(record)?, Some(record.name.to_string())))
}

fn record_address(record: &Record) -> Option<IpAddr> {
    match record.data {
        RData::A(a) => Some(IpAddr::V4(a.0)),
        RData::AAAA(aaaa) => Some(IpAddr::V6(aaaa.0)),
        _ => None,
    }
}

/// Parses `input` as a DNS name for the query, encoding umlauts and the like
/// as IDNA demands (`xn--...`). With type PTR, typing a literal IP address
/// implements a reverse lookup (dig's `-x` convenience) rather than making
/// the user spell out `...in-addr.arpa.`/`...ip6.arpa.` by hand.
pub(super) fn parse_query_name(input: &str, record_type: RecordType) -> Result<Name, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Enter a name to query".to_owned());
    }
    if record_type == RecordType::PTR {
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(Name::from(ip));
        }
    }
    // Only for those: IDNA refuses some ASCII names that DNS allows.
    let name = if trimmed.is_ascii() { Name::from_ascii(trimmed) } else { Name::from_utf8(trimmed) };
    name.map_err(|e| format!("'{trimmed}' is not a valid name: {e}"))
}

/// What `send_query_to_server` hands back on success - the parsed message
/// plus the bits about the exchange itself (size, whether TCP was needed)
/// that don't live on `Message` but are still worth showing.
struct RawResponse {
    message: Message,
    message_size: usize,
    retried_over_tcp: bool,
}

/// Sends one query for `name`/`options.record_type` to exactly `server`
/// and returns the parsed response - or why there isn't one. This is the
/// one place that actually puts a packet on the wire; `query_all` calls it
/// once per selected server, `trace` calls it once per candidate at each
/// hop.
async fn send_query_to_server(
    server: DnsServer,
    port: u16,
    name: &Name,
    options: QueryOptions,
    timeout: Duration,
) -> Result<RawResponse, String> {
    let query_msg = build_query_message(name, options);
    let wire = query_msg.to_vec().map_err(|e| format!("Failed to encode query: {e}"))?;

    let (response, message_size, retried_over_tcp) = if options.use_tcp {
        let bytes = send_tcp(server, port, &wire, timeout).await?;
        (parse_response(server, &bytes)?, bytes.len(), false)
    } else {
        let udp_bytes = send_udp(server, port, &wire, timeout).await?;
        let from_udp = parse_response(server, &udp_bytes);
        if is_truncated(&udp_bytes) {
            // Also if the message was cut inside a record and can't be decoded.
            let from_tcp = match send_tcp(server, port, &wire, timeout).await {
                Ok(bytes) => parse_response(server, &bytes).map(|msg| (msg, bytes.len(), true)),
                Err(e) => Err(e),
            };
            match (from_tcp, from_udp) {
                (Ok(complete), _) => complete,
                // Better than nothing; the flags say that it is truncated.
                (Err(_), Ok(msg)) => (msg, udp_bytes.len(), false),
                (Err(e), Err(_)) => return Err(e),
            }
        } else {
            (from_udp?, udp_bytes.len(), false)
        }
    };

    if response.metadata.id != query_msg.metadata.id {
        return Err(format!(
            "Response from {server} had a mismatched transaction ID (possible stray/spoofed packet)"
        ));
    }

    Ok(RawResponse { message: response, message_size, retried_over_tcp })
}

fn parse_response(server: DnsServer, bytes: &[u8]) -> Result<Message, String> {
    Message::from_vec(bytes).map_err(|e| format!("Failed to parse response from {server}: {e}"))
}

/// Whether the header has the TC bit, for a message that may be undecodable.
pub(super) fn is_truncated(message: &[u8]) -> bool {
    message.get(2).is_some_and(|flags| flags & 0x02 != 0)
}

/// Whether the message is a response with the transaction ID of `query`.
fn is_response_to(message: &[u8], query: &[u8]) -> bool {
    message.len() >= 12 && message[..2] == query[..2] && message[2] & 0x80 != 0
}

/// Builds the query message itself: `Message::query()` already gives a
/// randomized transaction ID (via hickory-proto's own RNG, so this doesn't
/// need `rand` as a direct dependency just for this), everything else is
/// this function's own doing. EDNS is always attached (not just when
/// `+dnssec` is checked) so a UDP response can exceed the pre-EDNS 512
/// byte ceiling before this needs to fall back to TCP - see
/// `EDNS_MAX_PAYLOAD`.
pub(super) fn build_query_message(name: &Name, options: QueryOptions) -> Message {
    let mut msg = Message::query();
    msg.metadata.recursion_desired = options.recursion_desired;
    msg.metadata.checking_disabled = options.checking_disabled;
    msg.add_query(Query::query(name.clone(), options.record_type));

    let mut edns = Edns::new();
    edns.set_max_payload(EDNS_MAX_PAYLOAD);
    edns.set_dnssec_ok(options.dnssec_ok);
    msg.set_edns(edns);

    msg
}

/// Sends `wire` to `server:port/udp` and returns the response. Packets that
/// belong to something else are skipped.
async fn send_udp(server: DnsServer, port: u16, wire: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let bind_addr: std::net::SocketAddr = match server.ip {
        IpAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        IpAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("Failed to open a UDP socket: {e}"))?;
    socket
        .connect(socket_addr(server.ip, port, server.scope))
        .await
        .map_err(|e| format!("Failed to reach {server}:{port}/udp: {e}"))?;
    socket
        .send(wire)
        .await
        .map_err(|e| format!("Failed to send query to {server}: {e}"))?;

    // Bigger than what we advertise via EDNS (see EDNS_MAX_PAYLOAD) - a
    // safety margin in case a server ignores that and answers larger
    // anyway, rather than this silently truncating a real answer itself.
    let mut buf = [0u8; 8192];
    let deadline = tokio::time::Instant::now() + timeout;
    let mut strays = false;
    loop {
        let n = tokio::time::timeout_at(deadline, socket.recv(&mut buf))
            .await
            .map_err(|_| {
                if strays {
                    format!("{server} only sent packets with a mismatched transaction ID (stray or spoofed)")
                } else {
                    format!("Timed out waiting for {server} to respond")
                }
            })?
            .map_err(|e| format!("Failed reading response from {server}: {e}"))?;
        if is_response_to(&buf[..n], wire) {
            return Ok(buf[..n].to_vec());
        }
        strays = true;
    }
}

/// Sends `wire` to `server:port/tcp`, framed per RFC 1035 §4.2.2 (a 2-byte
/// big-endian length prefix ahead of the same wire format UDP uses), and
/// returns the response body.
async fn send_tcp(server: DnsServer, port: u16, wire: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(socket_addr(server.ip, port, server.scope)))
        .await
        .map_err(|_| format!("Timed out connecting to {server}:{port}/tcp"))?
        .map_err(|e| format!("Failed to connect to {server}:{port}/tcp: {e}"))?;

    let len = u16::try_from(wire.len())
        .map_err(|_| "Query too large to send over DNS-over-TCP".to_owned())?;
    let mut framed = Vec::with_capacity(2 + wire.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(wire);

    tokio::time::timeout(timeout, stream.write_all(&framed))
        .await
        .map_err(|_| format!("Timed out sending query to {server}"))?
        .map_err(|e| format!("Failed to send query to {server}: {e}"))?;

    let mut len_buf = [0u8; 2];
    tokio::time::timeout(timeout, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| format!("Timed out waiting for {server} to respond"))?
        .map_err(|e| format!("Failed reading response from {server}: {e}"))?;
    let response_len = u16::from_be_bytes(len_buf) as usize;

    let mut response_buf = vec![0u8; response_len];
    tokio::time::timeout(timeout, stream.read_exact(&mut response_buf))
        .await
        .map_err(|_| format!("Timed out reading response from {server}"))?
        .map_err(|e| format!("Failed reading response from {server}: {e}"))?;
    Ok(response_buf)
}

/// Turns a parsed response into the display-ready shape the UI actually
/// renders. Each record's formatting comes straight from `Record`'s own
/// `Display` impl - it already knows how to print every record type's
/// rdata correctly (an MX's priority and exchange, a TXT's quoted string,
/// an SOA's five fields, ...), so there's no per-type formatting to
/// maintain here.
pub(super) fn to_dns_answer(response: &Message, message_size: usize, retried_over_tcp: bool) -> DnsAnswer {
    DnsAnswer {
        response_code: response_code_label(response.metadata.response_code),
        flags: ResponseFlags {
            authoritative: response.metadata.authoritative,
            truncated: response.metadata.truncation,
            recursion_available: response.metadata.recursion_available,
            authenticated_data: response.metadata.authentic_data,
            checking_disabled: response.metadata.checking_disabled,
        },
        message_size,
        retried_over_tcp,
        answers: response.answers.iter().map(Record::to_string).collect(),
        authorities: response.authorities.iter().map(Record::to_string).collect(),
        additionals: response.additionals.iter().map(Record::to_string).collect(),
    }
}

/// dig-style short mnemonic for a response code ("NOERROR", "NXDOMAIN",
/// ...) rather than the crate's own human-sentence `Display` ("No Error",
/// "Non-Existent Domain") - this is what the value is actually called in
/// every RFC, BIND log line, and `dig` transcript, so it's what a network
/// engineer will recognize here too.
pub(super) fn response_code_label(code: ResponseCode) -> String {
    match code {
        ResponseCode::NoError => "NOERROR".to_owned(),
        ResponseCode::FormErr => "FORMERR".to_owned(),
        ResponseCode::ServFail => "SERVFAIL".to_owned(),
        ResponseCode::NXDomain => "NXDOMAIN".to_owned(),
        ResponseCode::NotImp => "NOTIMP".to_owned(),
        ResponseCode::Refused => "REFUSED".to_owned(),
        ResponseCode::YXDomain => "YXDOMAIN".to_owned(),
        ResponseCode::YXRRSet => "YXRRSET".to_owned(),
        ResponseCode::NXRRSet => "NXRRSET".to_owned(),
        ResponseCode::NotAuth => "NOTAUTH".to_owned(),
        ResponseCode::NotZone => "NOTZONE".to_owned(),
        ResponseCode::BADVERS => "BADVERS".to_owned(),
        ResponseCode::BADSIG => "BADSIG".to_owned(),
        ResponseCode::BADKEY => "BADKEY".to_owned(),
        ResponseCode::BADTIME => "BADTIME".to_owned(),
        ResponseCode::BADMODE => "BADMODE".to_owned(),
        ResponseCode::BADNAME => "BADNAME".to_owned(),
        ResponseCode::BADALG => "BADALG".to_owned(),
        ResponseCode::BADTRUNC => "BADTRUNC".to_owned(),
        ResponseCode::BADCOOKIE => "BADCOOKIE".to_owned(),
        ResponseCode::Unknown(code) => format!("UNKNOWN({code})"),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use hickory_resolver::proto::op::MessageType;
    use hickory_resolver::proto::rr::rdata::{A, NS};
    use tokio::net::TcpListener;

    /// Answers every query to `ip` on `port` (0 for any) with what `answer`
    /// makes of it, over UDP and TCP; `true` is passed for TCP. Returns the
    /// port.
    pub async fn serve(ip: [u8; 4], port: u16, answer: fn(Message, bool) -> Message) -> u16 {
        serve_at((ip, port).into(), answer).await
    }

    /// A UDP and a TCP socket with the same port number. If any will do (0),
    /// this goes on until one is free for both: the other protocol's may be
    /// taken by another program, or reserved by Windows.
    pub async fn bind_both(address: std::net::SocketAddr) -> (UdpSocket, TcpListener) {
        // Kept until the end, or the system could offer the same port again.
        let mut unusable = Vec::new();
        loop {
            let udp = UdpSocket::bind(address).await.unwrap();
            match TcpListener::bind(udp.local_addr().unwrap()).await {
                Ok(tcp) => return (udp, tcp),
                Err(e) => assert!(address.port() == 0 && unusable.len() < 2000, "{e}"),
            }
            unusable.push(udp);
        }
    }

    pub async fn serve_at(address: std::net::SocketAddr, answer: fn(Message, bool) -> Message) -> u16 {
        let (udp, tcp) = bind_both(address).await;
        let port = udp.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                let reply = answer(Message::from_vec(&buf[..n]).unwrap(), false);
                udp.send_to(&reply.to_vec().unwrap(), from).await.unwrap();
            }
        });
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                let mut query = vec![0u8; usize::from(stream.read_u16().await.unwrap())];
                stream.read_exact(&mut query).await.unwrap();
                let reply = answer(Message::from_vec(&query).unwrap(), true).to_vec().unwrap();
                stream.write_u16(reply.len() as u16).await.unwrap();
                stream.write_all(&reply).await.unwrap();
            }
        });
        port
    }

    fn name(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    pub fn a(owner: &str, ip: [u8; 4]) -> Record {
        Record::from_rdata(name(owner), 60, RData::A(A(Ipv4Addr::from(ip))))
    }

    fn ns(zone: &str, server: &str) -> Record {
        Record::from_rdata(name(zone), 60, RData::NS(NS(name(server))))
    }

    /// The query turned into a response with these answers.
    pub fn reply(mut query: Message, answers: Vec<Record>) -> Message {
        query.metadata.message_type = MessageType::Response;
        query.answers = answers;
        query
    }

    fn referral(query: Message, ns: Record, glue: Vec<Record>) -> Message {
        let mut message = reply(query, Vec::new());
        message.authorities.push(ns);
        message.additionals = glue;
        message
    }

    const OPTIONS: QueryOptions = QueryOptions {
        record_type: RecordType::A,
        use_tcp: false,
        recursion_desired: true,
        dnssec_ok: false,
        checking_disabled: false,
    };
    const LO: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    #[test]
    fn names_with_umlauts_are_encoded() {
        let parse = |s| parse_query_name(s, RecordType::A).map(|n| n.to_ascii());
        assert_eq!(parse(" m\u{fc}ller.example "), Ok("xn--mller-kva.example".to_owned()));
        assert_eq!(parse("_sip._udp.example"), Ok("_sip._udp.example".to_owned()));
        assert!(parse("a..b").is_err());
    }

    #[tokio::test]
    async fn every_server_gets_its_own_result() {
        let port = serve([127, 0, 0, 1], 0, |q, _| {
            assert!(q.metadata.recursion_desired);
            let mut m = reply(q, vec![a("example.com.", [192, 0, 2, 1])]);
            m.metadata.authoritative = true;
            m.metadata.recursion_available = true;
            m
        })
        .await;
        serve([127, 0, 0, 2], port, |q, _| {
            let mut m = reply(q, Vec::new());
            m.metadata.response_code = ResponseCode::NXDomain;
            m
        })
        .await;
        let other = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        let outcomes = query_all_on(port, "example.com", &[LO.into(), other.into()], OPTIONS).await;
        assert_eq!((outcomes[0].server.ip, outcomes[1].server.ip), (LO, other));
        let first = outcomes[0].result.as_ref().unwrap();
        assert_eq!(first.response_code, "NOERROR");
        assert!(first.flags.authoritative && first.flags.recursion_available && !first.flags.truncated);
        assert!(first.answers.len() == 1 && first.answers[0].contains("192.0.2.1"), "{:?}", first.answers);
        assert!(!first.retried_over_tcp && first.message_size > 0);
        assert_eq!(outcomes[1].result.as_ref().unwrap().response_code, "NXDOMAIN");
    }

    #[tokio::test]
    async fn options_reach_the_server_and_tcp_is_used_on_request() {
        let port = serve([127, 0, 0, 1], 0, |q, tcp| {
            let dnssec_ok = q.edns.as_ref().is_some_and(|e| e.flags().dnssec_ok);
            let as_asked = tcp && dnssec_ok && q.metadata.checking_disabled && !q.metadata.recursion_desired;
            let mut m = reply(q, Vec::new());
            if !as_asked {
                m.metadata.response_code = ResponseCode::Refused;
            }
            m
        })
        .await;
        let options = QueryOptions {
            use_tcp: true,
            recursion_desired: false,
            dnssec_ok: true,
            checking_disabled: true,
            ..OPTIONS
        };
        let outcomes = query_all_on(port, "example.com", &[LO.into()], options).await;
        let answer = outcomes[0].result.as_ref().unwrap();
        assert_eq!((answer.response_code.as_str(), answer.retried_over_tcp), ("NOERROR", false));
    }

    #[tokio::test]
    async fn a_truncated_answer_is_fetched_over_tcp() {
        let port = serve([127, 0, 0, 1], 0, |q, tcp| {
            let answers = if tcp { vec![a("example.com.", [192, 0, 2, 7])] } else { Vec::new() };
            let mut m = reply(q, answers);
            m.metadata.truncation = !tcp;
            m
        })
        .await;
        let outcomes = query_all_on(port, "example.com", &[LO.into()], OPTIONS).await;
        let answer = outcomes[0].result.as_ref().unwrap();
        assert!(answer.retried_over_tcp && !answer.flags.truncated);
        assert_eq!(answer.answers.len(), 1);
    }

    #[tokio::test]
    async fn foreign_answers_and_bad_names_are_errors() {
        let port = serve([127, 0, 0, 1], 0, |q, _| {
            let mut m = reply(q, Vec::new());
            m.metadata.id = m.metadata.id.wrapping_add(1);
            m
        })
        .await;
        let outcomes = query_all_on(port, "example.com", &[LO.into()], OPTIONS).await;
        assert!(outcomes[0].result.as_ref().unwrap_err().contains("transaction ID"));
        let outcomes = query_all_on(port, "  ", &[LO.into()], OPTIONS).await;
        assert!(outcomes[0].result.as_ref().unwrap_err().contains("Enter a name"));
    }

    #[tokio::test]
    async fn a_trace_follows_referrals_to_the_answer() {
        // Root with glue -> "com" without glue -> the zone's own server.
        let port = serve([127, 0, 0, 1], 0, |q, _| {
            assert!(!q.metadata.recursion_desired);
            let foreign = a("other.example.", [127, 0, 0, 9]);
            referral(q, ns("com.", "ns.tld."), vec![foreign, a("ns.tld.", [127, 0, 0, 2])])
        })
        .await;
        serve([127, 0, 0, 2], port, |q, _| referral(q, ns("example.com.", "ns.example.net."), Vec::new())).await;
        serve([127, 0, 0, 3], port, |q, _| {
            assert_eq!(q.queries[0].name(), &name("ns.example.net."));
            assert!(q.metadata.recursion_desired);
            reply(q, vec![a("ns.example.net.", [127, 0, 0, 4])])
        })
        .await;
        serve([127, 0, 0, 4], port, |q, _| reply(q, vec![a("example.com.", [192, 0, 2, 1])])).await;

        let resolver = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3));
        let trace =
            trace_from(&[("root", LO)], port, "example.com.", RecordType::A, false, &[resolver.into()]).await;
        let hops: Vec<_> =
            trace.hops.iter().map(|h| (h.server.to_string(), h.server_label.as_deref())).collect();
        assert_eq!(
            hops,
            [
                ("127.0.0.1".to_owned(), Some("root")),
                ("127.0.0.2".to_owned(), Some("ns.tld.")),
                ("127.0.0.4".to_owned(), Some("ns.example.net.")),
            ]
        );
        assert_eq!(trace.note, None);
        assert_eq!(trace.hops[2].result.as_ref().unwrap().answers.len(), 1);

        // Without a server for the missing address, the trace says so.
        let trace = trace_from(&[("root", LO)], port, "example.com.", RecordType::A, false, &[]).await;
        assert_eq!(trace.hops.len(), 2);
        assert!(trace.note.unwrap().contains("Could not resolve"));
    }

    #[tokio::test]
    async fn a_trace_tries_every_server_of_a_delegation() {
        // The first server's name leads nowhere, the second one refuses, the
        // third one has no address in the referral either.
        let port = serve([127, 0, 0, 1], 0, |q, _| {
            let mut m = referral(q, ns("com.", "gone.example."), vec![a("lame.example.", [127, 0, 0, 2])]);
            m.authorities.extend([ns("com.", "lame.example."), ns("com.", "good.example.")]);
            m
        })
        .await;
        let refuse = |q, _| {
            let mut m = reply(q, Vec::new());
            m.metadata.response_code = ResponseCode::Refused;
            m
        };
        serve([127, 0, 0, 2], port, refuse).await;
        serve([127, 0, 0, 3], port, |q, _| {
            let good = q.queries[0].name() == &name("good.example.") && q.queries[0].query_type() == RecordType::A;
            reply(q, if good { vec![a("good.example.", [127, 0, 0, 4])] } else { Vec::new() })
        })
        .await;
        serve([127, 0, 0, 4], port, |q, _| reply(q, vec![a("example.com.", [192, 0, 2, 1])])).await;

        let resolver = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3));
        let run = async |fallback: &[DnsServer]| {
            let trace = trace_from(&[("root", LO)], port, "example.com.", RecordType::A, false, fallback).await;
            let last = trace.hops.last().unwrap();
            (trace.hops.len(), last.server.to_string(), last.result.as_ref().unwrap().response_code.clone())
        };
        assert_eq!(run(&[resolver.into()]).await, (2, "127.0.0.4".to_owned(), "NOERROR".to_owned()));
        // If all of them refuse, that is the result.
        assert_eq!(run(&[]).await, (2, "127.0.0.2".to_owned(), "REFUSED".to_owned()));
    }

    #[tokio::test]
    async fn a_trace_ends_at_dead_ends() {
        let port = serve([127, 0, 0, 1], 0, |q, _| match q.queries[0].name().to_string().as_str() {
            "missing." => {
                let mut m = reply(q, Vec::new());
                m.metadata.response_code = ResponseCode::NXDomain;
                m
            }
            "empty." => reply(q, Vec::new()),
            "other-types." => {
                let mut m = reply(q, Vec::new());
                m.metadata.authoritative = true;
                m
            }
            _ => referral(q, ns("loop.", "ns.loop."), vec![a("ns.loop.", [127, 0, 0, 1])]),
        })
        .await;
        let run = |target: &'static str| {
            trace_from(&[("root", LO)], port, target, RecordType::A, false, &[])
        };
        let missing = run("missing.").await;
        assert_eq!((missing.hops.len(), missing.note), (1, None));
        assert!(run("empty.").await.note.unwrap().contains("no NS records"));
        let no_record = run("other-types.").await;
        assert_eq!(no_record.note.unwrap(), "The name exists, but has no A record");
        let endless = run("loop.").await;
        assert_eq!(endless.hops.len(), MAX_TRACE_HOPS);
        assert!(endless.note.unwrap().contains("Stopped after"));
    }

    #[tokio::test]
    async fn a_failed_trace_says_why_for_both_address_families() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = silent.local_addr().unwrap().port();
        let v6 = "2001:db8::53".parse().unwrap(); // unreachable, in whatever way
        let outcome =
            trace_from(&[("v4", LO), ("v6", v6)], port, "example.com", RecordType::A, false, &[]).await;
        let note = outcome.note.unwrap();
        assert!(note.contains("IPv4: Timed out waiting for 127.0.0.1") && note.contains("IPv6: "), "{note}");
    }

    #[test]
    fn addresses_become_reverse_names_for_ptr_only() {
        let ptr = parse_query_name(" 192.0.2.1 ", RecordType::PTR).unwrap();
        assert_eq!(ptr.to_string(), "1.2.0.192.in-addr.arpa.");
        assert!(parse_query_name("2001:db8::1", RecordType::PTR).unwrap().to_string().ends_with("ip6.arpa."));
        assert_eq!(parse_query_name("192.0.2.1", RecordType::A).unwrap(), name("192.0.2.1"));
        assert!(parse_query_name("", RecordType::A).is_err());
    }

    /// Sends the packets `answers` makes of each query, over UDP only.
    pub async fn serve_udp(answers: fn(Message) -> Vec<Vec<u8>>) -> u16 {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = udp.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                for packet in answers(Message::from_vec(&buf[..n]).unwrap()) {
                    udp.send_to(&packet, from).await.unwrap();
                }
            }
        });
        port
    }

    #[tokio::test]
    async fn a_stray_packet_does_not_end_a_query() {
        let port = serve_udp(|q| {
            let right = reply(q, vec![a("example.com.", [192, 0, 2, 7])]);
            let mut stray = right.clone();
            stray.metadata.id = stray.metadata.id.wrapping_add(1);
            vec![stray.to_vec().unwrap(), right.to_vec().unwrap()]
        })
        .await;
        let outcomes = query_all_on(port, "example.com", &[LO.into()], OPTIONS).await;
        assert!(outcomes[0].result.is_ok(), "{:?}", outcomes[0].result);
    }

    #[tokio::test]
    async fn a_truncated_answer_is_shown_if_tcp_is_blocked() {
        let port = serve_udp(|q| {
            let mut m = reply(q, vec![a("example.com.", [192, 0, 2, 7])]);
            m.metadata.truncation = true;
            vec![m.to_vec().unwrap()]
        })
        .await;
        let outcomes = query_all_on(port, "example.com", &[LO.into()], OPTIONS).await;
        assert!(outcomes[0].result.is_ok(), "{:?}", outcomes[0].result);
    }

    /// Some servers cut the message anywhere instead of between records.
    #[tokio::test]
    async fn an_answer_cut_inside_a_record_is_fetched_over_tcp() {
        let (udp, tcp) = bind_both("127.0.0.1:0".parse().unwrap()).await;
        let port = udp.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            let mut m = reply(Message::from_vec(&buf[..n]).unwrap(), vec![a("example.com.", [192, 0, 2, 7])]);
            m.edns = None;
            m.metadata.truncation = true;
            let mut bytes = m.to_vec().unwrap();
            bytes.truncate(bytes.len() - 3);
            udp.send_to(&bytes, from).await.unwrap();
            let (mut stream, _) = tcp.accept().await.unwrap();
            let mut query = vec![0u8; usize::from(stream.read_u16().await.unwrap())];
            stream.read_exact(&mut query).await.unwrap();
            let full = reply(Message::from_vec(&query).unwrap(), vec![a("example.com.", [192, 0, 2, 7])]);
            let full = full.to_vec().unwrap();
            stream.write_u16(full.len() as u16).await.unwrap();
            stream.write_all(&full).await.unwrap();
        });
        let outcomes = query_all_on(port, "example.com", &[LO.into()], OPTIONS).await;
        assert!(outcomes[0].result.is_ok(), "{:?}", outcomes[0].result);
    }
}
