use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::net::dns_history::{DnsHistory, Outcome};
use crate::net::dns_ping::{DnsPingQuery, DnsReply};
use crate::net::history::HttpHistory;
use crate::net::http_ping::HttpRequest;
use crate::net::tls::CertReport;

/// How many recent samples we keep per target, for both the rolling average
/// and the hover tooltip.
pub const HISTORY_LEN: usize = 15;

/// ICMP payload size used when a target doesn't specify its own - matches
/// classic `ping`'s traditional default (56 bytes of data, 64 with the ICMP
/// header) rather than anything this app picked arbitrarily.
pub const DEFAULT_ICMP_PAYLOAD_SIZE: usize = 56;

#[derive(Debug, Clone, PartialEq)]
pub enum PingMethod {
    /// `payload_size` is exposed (rather than fixed) so a target can be
    /// pinged with an oversized payload to probe for fragmentation/MTU
    /// issues along the path - see `backend::IcmpSocketBackend`.
    Icmp {
        payload_size: usize,
    },
    Tcp {
        port: u16,
    },
    /// A "null" UDP probe: an empty datagram, success/failure read from
    /// whatever comes back (a reply, an ICMP Port Unreachable surfaced as a
    /// socket error, or silence) - see `backend::UdpProbeBackend` for why
    /// silence is reported as `Silent` rather than a positive result.
    Udp {
        port: u16,
    },
    /// An HTTP `GET`, in plain text or over TLS (`HttpRequest::tls`); any
    /// status code is a success, whatever is wrong with the certificate - see
    /// `net::http_ping`.
    Http {
        port: u16,
        request: Arc<HttpRequest>,
    },
    /// A DNS query; any DNS response is a success - see `net::dns_ping`.
    Dns {
        port: u16,
        query: Arc<DnsPingQuery>,
    },
}

/// Which protocol a plain ping uses - the part of `PingMethod` that decides
/// whether two pingers for the same address are "the same pinger".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PingProto {
    Icmp,
    Tcp,
    Udp,
    Http,
    Dns,
}

/// Identity of one pinger: target address (+ interface for a link-local IPv6
/// address) + protocol (+ port, `0` for ICMP; + payload size for ICMP, + TLS, host name and
/// path for HTTP, + query for DNS). The same address can therefore have an ICMP, a TCP and a UDP pinger side by side, and e.g.
/// TCP/22 next to TCP/443; (re)starting with an identical key restarts that
/// pinger instead of adding another.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PingKey {
    pub target: IpAddr,
    /// Interface index for a link-local IPv6 target (`fe80::1%eth0`),
    /// `0` otherwise - the same address on two links is two pingers.
    pub scope: u32,
    pub proto: PingProto,
    pub port: u16,
    /// ICMP only, `0` otherwise: small packets often get through where large
    /// ones don't, so the results of one size say nothing about another.
    pub payload_size: usize,
    /// HTTP only: virtual hosts share an address and port, so what is asked
    /// for tells pingers apart as well.
    pub http: Option<Arc<HttpRequest>>,
    /// DNS only: what is asked, so one server can be pinged with several
    /// queries.
    pub dns: Option<Arc<DnsPingQuery>>,
}

impl PingMethod {
    pub fn proto(&self) -> PingProto {
        match self {
            PingMethod::Icmp { .. } => PingProto::Icmp,
            PingMethod::Tcp { .. } => PingProto::Tcp,
            PingMethod::Udp { .. } => PingProto::Udp,
            PingMethod::Http { .. } => PingProto::Http,
            PingMethod::Dns { .. } => PingProto::Dns,
        }
    }

    pub fn key(&self, target: IpAddr, scope: u32) -> PingKey {
        let port = match self {
            PingMethod::Icmp { .. } => 0,
            PingMethod::Tcp { port }
            | PingMethod::Udp { port }
            | PingMethod::Http { port, .. }
            | PingMethod::Dns { port, .. } => *port,
        };
        let payload_size = match self {
            PingMethod::Icmp { payload_size } => *payload_size,
            _ => 0,
        };
        let http = match self {
            PingMethod::Http { request, .. } => Some(request.clone()),
            _ => None,
        };
        let dns = match self {
            PingMethod::Dns { query, .. } => Some(query.clone()),
            _ => None,
        };
        PingKey { target, scope, proto: self.proto(), port, payload_size, http, dns }
    }

    /// Short label for the list: `ICMP`, `ICMP (1400 bytes)`, `TCP/443`, `UDP/53`, `HTTP/80`,
    /// `HTTPS/443`, `DNS/53`, `DNS/53 TCP`.
    pub fn label(&self) -> String {
        match self {
            PingMethod::Icmp { payload_size: DEFAULT_ICMP_PAYLOAD_SIZE } => "ICMP".to_owned(),
            PingMethod::Icmp { payload_size } => format!("ICMP ({payload_size} bytes)"),
            PingMethod::Tcp { port } => format!("TCP/{port}"),
            PingMethod::Udp { port } => format!("UDP/{port}"),
            PingMethod::Http { port, request } if request.tls() => format!("HTTPS/{port}"),
            PingMethod::Http { port, .. } => format!("HTTP/{port}"),
            PingMethod::Dns { port, query } if query.use_tcp() => format!("DNS/{port} TCP"),
            PingMethod::Dns { port, .. } => format!("DNS/{port}"),
        }
    }

    /// What one attempt actually puts on the wire - shown as a tooltip.
    pub fn wire_description(&self) -> &'static str {
        match self {
            PingMethod::Icmp { .. } => "ICMP echo request -> echo reply",
            PingMethod::Tcp { .. } => "TCP SYN -> SYN/ACK (open) or RST (closed)",
            PingMethod::Udp { .. } => {
                "Empty UDP datagram -> reply (open) or ICMP port unreachable (closed); \
                 silence = open or filtered"
            }
            PingMethod::Http { request, .. } if request.tls() => {
                "New TCP connection + TLS handshake + HTTP GET -> certificate and status \
                 code. The time runs from the connection attempt to the status line; \
                 redirects are not followed."
            }
            PingMethod::Http { .. } => {
                "New TCP connection + HTTP GET -> status code. The time runs from the \
                 connection attempt to the status line; redirects are not followed."
            }
            PingMethod::Dns { query, .. } if query.use_tcp() => {
                "New TCP connection + DNS query -> response code and records. The time \
                 runs from the connection attempt to the response."
            }
            PingMethod::Dns { .. } => {
                "DNS query over UDP -> response code and records; every different \
                 answer to the query is shown. A truncated response is completed over TCP."
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct PingRequest {
    pub target: IpAddr,
    /// Interface index for a link-local IPv6 target, `0` otherwise.
    pub scope: u32,
    pub method: PingMethod,
    /// Stop automatically once this many attempts have completed - `None`
    /// runs until manually stopped, the default from the UI.
    pub count: Option<u32>,
    /// The hostname this target's address was resolved from, if any - purely
    /// a display label (shown as `(name)` in the Ping tab's last column).
    /// The target itself, and therefore the sort order and the worker's
    /// bookkeeping, are always keyed by the literal IP.
    pub label: Option<String>,
}

#[derive(Debug, Clone)]
pub enum PingResult {
    Success(Duration),
    /// HTTP only: a status code came back. Always a success, whatever the
    /// code is. `line` is the status line as received.
    HttpStatus {
        rtt: Duration,
        code: u16,
        line: String,
    },
    /// DNS only: the different answers to one query in order of arrival, at least
    /// one. Always a success, whatever they say.
    Dns(Arc<Vec<DnsReply>>),
    /// Nothing came back within the timeout (ICMP/TCP/DNS: probe or answer
    /// lost, or silently filtered).
    Timeout,
    /// UDP only: no reply at all. Not a failure - an open UDP port that
    /// has nothing to say to an empty datagram looks exactly like this -
    /// so it is shown neutrally, not red.
    Silent,
    /// The target or something on the path explicitly said no: TCP RST,
    /// ICMP port/host/network unreachable, admin-prohibited, TTL exceeded...
    /// `short` fits in the list cell, `detail` goes in the tooltip.
    Rejected {
        short: String,
        detail: String,
    },
    /// Local problem (socket creation, send failure, ...).
    Error(String),
}

impl PingResult {
    /// The round-trip time of a successful attempt, `None` for any other.
    pub fn rtt(&self) -> Option<Duration> {
        match self {
            PingResult::Success(rtt) | PingResult::HttpStatus { rtt, .. } => Some(*rtt),
            PingResult::Dns(replies) => replies.first().map(|r| r.rtt),
            _ => None,
        }
    }
}

/// Commands the UI sends to the worker. Continuous pinging means there's no
/// more "fire one ping and forget" - every target has an ongoing loop that
/// is explicitly started, paused, or torn down.
#[derive(Debug, Clone)]
pub enum WorkerCommand {
    /// Start (or restart, if already running) continuous pinging of a target.
    Start(PingRequest),
    /// Pause continuous pinging; the row and its history are kept as-is.
    Stop(PingKey),
    /// Pause (if running) and forget this pinger entirely.
    Delete(PingKey),
}

/// The latest known status for one target. Updated in place by the worker,
/// read out (cloned) by the UI every frame via `SharedState::snapshot`.
#[derive(Debug, Clone)]
pub struct PingEntry {
    pub key: PingKey,
    pub target: IpAddr,
    pub scope: u32,
    /// `target` as shown in the list: `fe80::1%eth0` for a scoped address.
    pub target_text: String,
    pub method: PingMethod,
    pub last_result: Option<PingResult>,
    pub last_updated: Option<Instant>,
    pub attempts: u32,
    pub successes: u32,
    /// Most recent outcomes, oldest at the front, newest at the back, capped
    /// at `HISTORY_LEN`.
    pub samples: VecDeque<PingResult>,
    /// DNS only: all answers so far. Behind an `Arc` because the UI clones
    /// every entry each frame.
    pub dns_history: Option<Arc<DnsHistory>>,
    /// HTTP only: status codes and certificates so far.
    pub http_history: Option<Arc<HttpHistory>>,
    /// Whether the continuous ping loop for this target is currently active -
    /// `false` both when the user paused it and when it ran out its `count`
    /// on its own; either way, resuming starts a fresh `count`-sized run.
    pub running: bool,
    /// Stop automatically once this many attempts have completed since the
    /// most recent start/resume - `None` runs until stopped by hand. Kept on
    /// the entry (not just the request) so the ▶ resume button restarts with
    /// the same count instead of reverting to "unlimited".
    pub count: Option<u32>,
    /// Hostname this target was resolved from, if any - see
    /// `PingRequest::label`. Carried on the entry so the ▶ resume button can
    /// hand it back with its restart request.
    pub label: Option<String>,
    /// Reference point for the "Since" timer while no response has ever
    /// come back: when pinging this target was (re)started. Once a success
    /// is recorded, `last_updated` takes over and this is no longer shown.
    pub started_at: Instant,
}

impl PingEntry {
    fn new(target: IpAddr, scope: u32, method: PingMethod, count: Option<u32>, label: Option<String>) -> Self {
        let dns_history = matches!(method, PingMethod::Dns { .. }).then(Arc::default);
        let http_history = matches!(method, PingMethod::Http { .. }).then(Arc::default);
        Self {
            key: method.key(target, scope),
            target,
            scope,
            target_text: crate::net::scope::format_target(target, scope),
            method,
            last_result: None,
            last_updated: None,
            attempts: 0,
            successes: 0,
            samples: VecDeque::with_capacity(HISTORY_LEN),
            dns_history,
            http_history,
            running: true,
            count,
            label,
            started_at: Instant::now(),
        }
    }
}

/// Shared, thread-safe ping state. The worker writes into this after every ping
/// completes; the UI thread reads a snapshot of it every frame. There is
/// deliberately no "results" channel: this `SharedState` *is* the state object.
#[derive(Clone, Default)]
pub struct SharedState {
    inner: Arc<Mutex<HashMap<PingKey, PingEntry>>>,
}

impl SharedState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Called when a target is (re)started, so it shows up in the UI - as
    /// "pending" the first time, as-is if it already exists - even before
    /// the next result comes back.
    ///
    /// For an already-known target the history is kept as-is, but the label
    /// is refreshed (so re-submitting a literal IP clears an old hostname
    /// label, and re-resolving a name updates it), and - while it has never
    /// had a response - the "no response yet" timer restarts from now, so
    /// time spent paused isn't counted as time spent waiting.
    pub fn ensure_target(
        &self,
        target: IpAddr,
        scope: u32,
        method: PingMethod,
        count: Option<u32>,
        label: Option<String>,
    ) {
        let key = method.key(target, scope);
        let mut map = self.inner.lock().unwrap();
        match map.get_mut(&key) {
            Some(entry) => {
                // Same key = same pinger restarted; take over whatever
                // isn't part of the key (count, label).
                entry.count = count;
                entry.label = label;
                if entry.successes == 0 {
                    entry.started_at = Instant::now();
                }
            }
            None => {
                map.insert(key, PingEntry::new(target, scope, method, count, label));
            }
        }
    }

    /// Record the outcome of one ping attempt against `target`, pushing it into
    /// the rolling history (dropping the oldest sample once it's full).
    pub fn record_result(&self, key: &PingKey, result: PingResult) {
        let mut map = self.inner.lock().unwrap();
        // Only ever reached for a key `ensure_target` has registered (or
        // that was deleted meanwhile - then the result is simply dropped,
        // rather than resurrecting a row the user just removed).
        let Some(entry) = map.get_mut(key) else {
            return;
        };

        entry.attempts += 1;
        if result.rtt().is_some() {
            entry.successes += 1;
            entry.last_updated = Some(Instant::now());
        }

        if let Some(history) = &mut entry.dns_history {
            Arc::make_mut(history).record(Outcome::new(&result), result.rtt());
        }
        if let Some(history) = &mut entry.http_history {
            Arc::make_mut(history).record(&result);
        }
        if entry.samples.len() == HISTORY_LEN {
            entry.samples.pop_front();
        }
        entry.samples.push_back(result.clone());
        entry.last_result = Some(result);
    }

    /// Record the certificate an attempt was shown, whether or not that
    /// attempt then got a status code.
    pub fn record_certificate(&self, key: &PingKey, cert: Arc<CertReport>) {
        let mut map = self.inner.lock().unwrap();
        if let Some(history) = map.get_mut(key).and_then(|e| e.http_history.as_mut()) {
            Arc::make_mut(history).certs.record(cert, None);
        }
    }

    /// Mark whether a target's continuous loop is currently active, so the UI
    /// can show a stop-sign vs. a play-sign.
    pub fn set_running(&self, key: &PingKey, running: bool) {
        let mut map = self.inner.lock().unwrap();
        if let Some(entry) = map.get_mut(key) {
            entry.running = running;
        }
    }

    /// Forget a target entirely (used by the delete/"X" control).
    pub fn remove(&self, key: &PingKey) {
        let mut map = self.inner.lock().unwrap();
        map.remove(key);
    }

    /// Snapshot every known target for rendering. Cloned out so the UI never holds
    /// the lock while drawing widgets.
    pub fn snapshot(&self) -> Vec<PingEntry> {
        let map = self.inner.lock().unwrap();
        let mut entries: Vec<PingEntry> = map.values().cloned().collect();
        entries.sort_by(|a, b| a.key.cmp(&b.key));
        entries
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

    #[test]
    fn icmp_tcp_udp_coexist_and_same_key_restarts() {
        let st = SharedState::new();
        st.ensure_target(IP, 0, PingMethod::Icmp { payload_size: 56 }, None, None);
        st.ensure_target(IP, 0, PingMethod::Tcp { port: 443 }, None, None);
        st.ensure_target(IP, 0, PingMethod::Udp { port: 53 }, None, None);
        st.ensure_target(IP, 0, PingMethod::Tcp { port: 22 }, None, None);
        assert_eq!(st.snapshot().len(), 4);

        // Same key again: no new row.
        st.ensure_target(IP, 0, PingMethod::Icmp { payload_size: 56 }, None, None);
        st.ensure_target(IP, 0, PingMethod::Tcp { port: 443 }, None, None);
        assert_eq!(st.snapshot().len(), 4);
    }

    /// Times of small pings say nothing about large ones.
    #[test]
    fn icmp_pingers_are_told_apart_by_payload_size() {
        let st = SharedState::new();
        let icmp = |payload_size| PingMethod::Icmp { payload_size };
        st.ensure_target(IP, 0, icmp(56), None, None);
        st.record_result(&icmp(56).key(IP, 0), PingResult::Success(Duration::from_millis(1)));
        st.ensure_target(IP, 0, icmp(8000), None, None);
        let rows = st.snapshot();
        let attempts: Vec<_> = rows.iter().map(|e| (e.method.label(), e.attempts)).collect();
        assert_eq!(attempts, [("ICMP".to_owned(), 1), ("ICMP (8000 bytes)".to_owned(), 0)]);
    }

    #[test]
    fn the_same_link_local_address_on_two_interfaces_is_two_pingers() {
        let st = SharedState::new();
        let ll: IpAddr = "fe80::1".parse().unwrap();
        let icmp = PingMethod::Icmp { payload_size: 56 };
        st.ensure_target(ll, 1, icmp.clone(), None, None);
        st.ensure_target(ll, 2, icmp.clone(), None, None);
        st.ensure_target(ll, 2, icmp.clone(), None, None);
        let snap = st.snapshot();
        assert_eq!(snap.len(), 2);
        assert!(snap.iter().all(|e| e.target_text.starts_with("fe80::1%")), "{snap:?}");
        assert_ne!(icmp.key(ll, 1), icmp.key(ll, 2));
    }

    #[test]
    fn http_pingers_are_told_apart_by_host_and_path() {
        let st = SharedState::new();
        let method = |host: &str, path: &str, tls| PingMethod::Http {
            port: 80,
            request: Arc::new(HttpRequest::new(host, path, tls).unwrap()),
        };
        let http = |host: &str, path: &str| method(host, path, false);
        st.ensure_target(IP, 0, http("a.example", "/"), None, None);
        st.ensure_target(IP, 0, http("b.example", "/"), None, None);
        st.ensure_target(IP, 0, http("b.example", "/health"), None, None);
        st.ensure_target(IP, 0, http("B.example", ""), None, None);
        st.ensure_target(IP, 0, method("a.example", "/", true), None, None);
        st.ensure_target(IP, 0, PingMethod::Tcp { port: 80 }, None, None);
        assert_eq!(st.snapshot().len(), 5);

        let key = http("a.example", "/").key(IP, 0);
        let rtt = Duration::from_millis(3);
        st.record_result(&key, PingResult::HttpStatus { rtt, code: 503, line: String::new() });
        let snap = st.snapshot();
        assert_eq!(snap.iter().filter(|e| e.successes == 1).count(), 1);

        st.record_certificate(&key, Arc::default());
        let snap = st.snapshot();
        let history = snap.iter().find(|e| e.key == key).unwrap().http_history.as_ref().unwrap();
        assert_eq!((history.different_codes(), history.different_certs()), (1, 1));
    }

    #[test]
    fn dns_pingers_are_told_apart_by_query_and_keep_a_history() {
        use hickory_resolver::proto::rr::RecordType;
        let st = SharedState::new();
        let dns = |name: &str, ty, tcp| PingMethod::Dns {
            port: 53,
            query: Arc::new(DnsPingQuery::new(name, ty, tcp).unwrap()),
        };
        let method = dns("a.example", RecordType::A, false);
        st.ensure_target(IP, 0, method.clone(), None, None);
        st.ensure_target(IP, 0, dns("A.example.", RecordType::A, false), None, None);
        st.ensure_target(IP, 0, dns("a.example", RecordType::MX, false), None, None);
        st.ensure_target(IP, 0, dns("a.example", RecordType::A, true), None, None);
        st.ensure_target(IP, 0, PingMethod::Udp { port: 53 }, None, None);
        assert_eq!(st.snapshot().len(), 4);

        // More attempts than the rolling window holds, and a restart.
        for _ in 0..HISTORY_LEN {
            st.record_result(&method.key(IP, 0), PingResult::Timeout);
        }
        st.ensure_target(IP, 0, method.clone(), None, None);
        st.record_result(&method.key(IP, 0), PingResult::Timeout);
        let snap = st.snapshot();
        let entry = snap.iter().find(|e| e.key == method.key(IP, 0)).unwrap();
        let history = entry.dns_history.as_ref().unwrap();
        assert_eq!(history.timeline[0].attempts as usize, HISTORY_LEN + 1);
        assert!(snap.iter().any(|e| e.dns_history.is_none()));
    }

    #[test]
    fn results_land_on_their_own_pinger_and_delete_is_scoped() {
        let st = SharedState::new();
        let tcp = PingMethod::Tcp { port: 443 };
        let udp = PingMethod::Udp { port: 443 };
        st.ensure_target(IP, 0, tcp.clone(), None, None);
        st.ensure_target(IP, 0, udp.clone(), None, None);
        st.record_result(&tcp.key(IP, 0), PingResult::Success(Duration::from_millis(3)));
        st.record_result(&udp.key(IP, 0), PingResult::Silent);
        let snap = st.snapshot();
        let t = snap.iter().find(|e| e.key.proto == PingProto::Tcp).unwrap();
        let u = snap.iter().find(|e| e.key.proto == PingProto::Udp).unwrap();
        assert!(matches!(t.last_result, Some(PingResult::Success(_))));
        assert!(matches!(u.last_result, Some(PingResult::Silent)));
        assert_eq!(t.successes, 1);
        assert_eq!(u.successes, 0);

        st.remove(&tcp.key(IP, 0));
        assert_eq!(st.snapshot().len(), 1);
        // A late result for a deleted pinger must not resurrect it.
        st.record_result(&tcp.key(IP, 0), PingResult::Timeout);
        assert_eq!(st.snapshot().len(), 1);
    }
}
