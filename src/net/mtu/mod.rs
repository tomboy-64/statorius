//! The MTU tab's scan: the largest packet that reaches a target unfragmented.
//!
//! Every probe has a set size and must not be fragmented. A router that can't
//! pass it on should say so, but those messages are often blocked, so silence
//! counts as well - if small packets still pass at that moment, see
//! `scanner`. The sockets are in `linux` and `windows`; none of them needs
//! administrator rights. `messages` says what the result means.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use super::dns::DnsCommand;
use super::dns_server::DnsServer;
use super::scope;

#[cfg(target_os = "linux")]
mod linux;
mod messages;
mod prober;
mod scanner;
#[cfg(windows)]
mod windows;

pub use messages::{Message, Severity};

/// The size that proves that a path works at all: every IPv6 link carries it,
/// and practically every IPv4 link.
pub const BASE_SIZE: u32 = 1280;
/// The size every IPv4 host accepts, for paths that don't even carry
/// `BASE_SIZE`.
pub const SMALLEST_IPV4: u32 = 576;
pub const LARGEST: u32 = 65_535;

/// IP header plus ICMP header.
pub fn ping_headers(ipv6: bool) -> u32 {
    if ipv6 { 48 } else { 28 }
}

/// IP header plus TCP header without options: the MTU minus this is the MSS.
pub fn tcp_headers(ipv6: bool) -> u32 {
    if ipv6 { 60 } else { 40 }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Any,
    V4,
    V6,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScanRequest {
    /// An address (with zone if link-local) or a hostname.
    pub target: String,
    pub family: Family,
    /// An open port for the TCP probes.
    pub port: Option<u16>,
    pub ping: bool,
    pub find_hop: bool,
    /// `None`: the MTU of the interface.
    pub largest: Option<u32>,
    /// Asked for the addresses of a hostname.
    pub dns_servers: Vec<DnsServer>,
}

pub enum MtuCommand {
    Start(ScanRequest),
    Stop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    Name,
    Ping,
    TcpOut,
    TcpIn,
    Hop(u8),
    Result,
}

impl Probe {
    pub fn label(self) -> String {
        match self {
            Probe::Name => "DNS".to_owned(),
            Probe::Ping => "Ping".to_owned(),
            Probe::TcpOut => "TCP out".to_owned(),
            Probe::TcpIn => "TCP in".to_owned(),
            Probe::Hop(ttl) => format!("Hop {ttl}"),
            Probe::Result => "Result".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Passed,
    TooBig,
    /// No answer; whether that is because of the size isn't known yet.
    NoReply,
    /// Lost although it is small enough.
    Lost,
    Unclear,
    Failed,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Outcome::Ok => "ok",
            Outcome::Passed => "passed",
            Outcome::TooBig => "too big",
            Outcome::NoReply => "no reply",
            Outcome::Lost => "lost",
            Outcome::Unclear => "unclear",
            Outcome::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct LogEntry {
    /// Since the start of the scan.
    pub at: Duration,
    pub probe: Probe,
    pub size: Option<u32>,
    pub tries: String,
    pub outcome: Outcome,
    pub rtt: Option<Duration>,
    pub detail: String,
}

/// Why a search ended without an exact result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Doubt {
    /// Small packets got lost, too.
    Loss,
    /// The target no longer answered what it had answered before.
    NoReplies,
}

/// One way of measuring: which sizes passed, and which didn't.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Lane {
    /// The largest size that passed.
    pub passed: Option<u32>,
    /// The smallest one that is too big.
    pub too_big: Option<u32>,
    /// Every size tried, and whether it passed.
    pub probes: BTreeMap<u32, bool>,
    /// The size being tried.
    pub trying: Option<u32>,
    /// Why there is no result, or why larger sizes couldn't be tried.
    pub note: Option<String>,
    /// Why the search was given up, if it was for lack of answers.
    pub doubt: Option<Doubt>,
    /// The limit is exact: `too_big` is one byte more than `passed`, or there
    /// is nothing larger to try.
    pub complete: bool,
}

/// What came back about sizes that are too big.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IcmpErrors {
    /// The MTU a router reported, if it did, and its address.
    pub received: Option<(Option<u32>, Option<IpAddr>)>,
    /// A size turned out to be too big by silence.
    pub silent: bool,
}

/// How many small packets were sent, how many got lost, and the round trips of
/// the others.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Baseline {
    pub sent: u32,
    pub lost: u32,
    pub mean: f64,
    pub deviation: f64,
    /// In seconds, like the mean.
    pub fastest: f64,
    pub slowest: f64,
}

impl Baseline {
    fn add(&mut self, rtt: Option<Duration>) {
        self.sent += 1;
        let Some(rtt) = rtt.map(|rtt| rtt.as_secs_f64()) else {
            self.lost += 1;
            return;
        };
        let answered = self.answered();
        if answered == 1 {
            (self.mean, self.fastest, self.slowest) = (rtt, rtt, rtt);
            return;
        }
        // Welford's method, with the variance kept as the deviation.
        let n = f64::from(answered);
        let sum = self.deviation.powi(2) * (n - 1.0);
        let before = rtt - self.mean;
        self.mean += before / n;
        self.deviation = ((sum + before * (rtt - self.mean)) / n).sqrt();
        self.fastest = self.fastest.min(rtt);
        self.slowest = self.slowest.max(rtt);
    }

    pub fn answered(&self) -> u32 {
        self.sent - self.lost
    }

    /// The share that got lost. If none is answered, that isn't loss.
    pub fn loss(&self) -> f64 {
        if self.answered() == 0 { 0.0 } else { f64::from(self.lost) / f64::from(self.sent) }
    }

    /// Whether the round trips differ so much that something on the path is
    /// probably queueing.
    pub fn unsteady(&self) -> bool {
        self.answered() >= 5 && self.deviation > 0.02 && self.slowest > 2.0 * self.fastest + 0.03
    }
}

/// Where packets of the first size that is too big stop.
#[derive(Debug, Clone, PartialEq)]
pub struct Limit {
    /// The last router they reach; none if not even the first answers them.
    pub after: Option<(u8, IpAddr)>,
    /// The first place they don't reach.
    pub before: u8,
    pub before_is_target: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    Finished,
    Stopped,
    /// It ended without a result.
    Failed,
}

/// Everything known about a scan, running or finished.
#[derive(Debug, Clone)]
pub struct Scan {
    pub request: ScanRequest,
    pub started: Instant,
    pub end: Option<(End, Duration)>,
    /// 1 to `STEPS`.
    pub step: u8,
    pub doing: String,
    pub address: Option<(IpAddr, u32)>,
    /// Name and MTU.
    pub interface: Option<(String, u32)>,
    /// The largest size that is tried.
    pub largest: Option<u32>,
    /// The size used to tell whether the path works.
    pub base: u32,
    pub baseline: Baseline,
    pub icmp: IcmpErrors,
    /// The MSS of the target, and whether it could be larger than this.
    pub mss: Option<(u32, bool)>,
    /// A path MTU below that of the interface that the system had learned
    /// before the scan.
    pub remembered: Option<u32>,
    pub sent: (u64, u64),
    pub ping: Lane,
    pub tcp_out: Lane,
    pub tcp_in: Lane,
    pub limit: Option<Limit>,
    /// A size that had passed failed later, or the other way round.
    pub changed: bool,
    /// Why the scan couldn't measure anything, or a part of it: title and text.
    pub problems: Vec<Message>,
    pub log: Vec<LogEntry>,
}

pub const STEPS: u8 = 5;

impl Scan {
    pub fn new(request: ScanRequest) -> Self {
        let mut scan = Self {
            request,
            started: Instant::now(),
            end: None,
            step: 1,
            doing: String::new(),
            address: None,
            interface: None,
            largest: None,
            base: BASE_SIZE,
            baseline: Baseline::default(),
            icmp: IcmpErrors::default(),
            mss: None,
            remembered: None,
            sent: (0, 0),
            ping: Lane::default(),
            tcp_out: Lane::default(),
            tcp_in: Lane::default(),
            limit: None,
            changed: false,
            problems: Vec::new(),
            log: Vec::new(),
        };
        if !scan.request.ping {
            scan.ping.note = Some("switched off".to_owned());
        }
        if scan.request.port.is_none() {
            for lane in [&mut scan.tcp_out, &mut scan.tcp_in] {
                lane.note = Some("not measured: TCP is off or has no port".to_owned());
            }
        }
        scan
    }

    pub fn ipv6(&self) -> bool {
        self.address.is_some_and(|(ip, _)| ip.is_ipv6())
    }

    /// The largest size that reaches the target. Ping and TCP can only miss
    /// something, so the larger result counts.
    pub fn outward(&self) -> Option<u32> {
        self.ping.passed.max(self.tcp_out.passed)
    }

    /// The path MTU: the smaller one of both directions.
    pub fn mtu(&self) -> Option<u32> {
        let outward = self.outward()?;
        Some(self.inward_limit().map_or(outward, |inward| outward.min(inward)))
    }

    /// The largest size that the target can send here, if larger ones were seen
    /// to get lost.
    pub fn inward_limit(&self) -> Option<u32> {
        self.tcp_in.passed.filter(|_| self.tcp_in.too_big.is_some())
    }

    /// Whether `mtu` is the limit, and not just the largest size that could be
    /// tried: one byte more is too big, or a router said so.
    pub fn exact(&self) -> bool {
        let Some(mtu) = self.mtu() else { return false };
        let next = [self.too_big(), self.tcp_in.too_big].into_iter().flatten().any(|too_big| too_big == mtu + 1);
        // Then the system refuses to send anything larger with TCP, so that the
        // next size can't be tried.
        let reported = self.too_big().is_some() && self.icmp.received.is_some_and(|(stated, _)| stated == Some(mtu));
        next || reported || self.interface_limit().is_some_and(|limit| mtu >= limit)
    }

    /// The largest packet the interface can send. A loopback interface has a
    /// larger MTU than any packet.
    pub fn interface_limit(&self) -> Option<u32> {
        self.interface.as_ref().map(|(_, mtu)| (*mtu).min(LARGEST))
    }

    /// The smallest size that is known to be too big, unless a larger one
    /// passed in another way.
    pub fn too_big(&self) -> Option<u32> {
        let passed = self.outward().unwrap_or(0);
        [self.ping.too_big, self.tcp_out.too_big].into_iter().flatten().filter(|size| *size > passed).min()
    }

    /// The smallest size that the path doesn't carry in at least one direction.
    pub fn upper(&self) -> Option<u32> {
        let mtu = self.mtu()?;
        [self.too_big(), self.tcp_in.too_big].into_iter().flatten().filter(|size| *size > mtu).min()
    }

    /// Whether the way back is the narrower one.
    pub fn limited_inward(&self) -> bool {
        self.inward_limit().is_some_and(|inward| self.outward().is_some_and(|outward| inward < outward))
    }

    /// Why the result isn't exact, if it is for lack of answers.
    pub fn doubt(&self) -> Option<Doubt> {
        if self.exact() {
            None
        } else if self.limited_inward() {
            self.tcp_in.doubt
        } else {
            self.tcp_out.doubt.or(self.ping.doubt)
        }
    }

    /// The state in one line.
    pub fn status(&self) -> String {
        match self.end {
            None => format!("Step {} of {STEPS}: {}", self.step, self.doing),
            Some((End::Finished, after)) => format!("Finished in {:.1} s", after.as_secs_f64()),
            Some((End::Stopped, after)) => format!("Stopped after {:.1} s", after.as_secs_f64()),
            Some((End::Failed, after)) => {
                format!("Ended after {:.1} s: nothing could be measured", after.as_secs_f64())
            }
        }
    }

    /// How much of the scan is done, for a progress bar.
    pub fn progress(&self) -> f32 {
        if self.end.is_some() { 1.0 } else { (f32::from(self.step) - 0.5) / f32::from(STEPS) }
    }

    pub fn messages(&self) -> Vec<Message> {
        messages::explain(self)
    }

    fn log(
        &mut self,
        probe: Probe,
        size: Option<u32>,
        tries: String,
        outcome: Outcome,
        rtt: Option<Duration>,
        detail: impl Into<String>,
    ) {
        let detail = detail.into();
        self.log.push(LogEntry { at: self.started.elapsed(), probe, size, tries, outcome, rtt, detail });
    }

    fn finish(&mut self, end: End) {
        if self.end.is_none() {
            self.end = Some((end, self.started.elapsed()));
            for lane in [&mut self.ping, &mut self.tcp_out, &mut self.tcp_in] {
                lane.trying = None;
            }
        }
    }
}

/// The current or last scan, written by the worker and read by the UI.
#[derive(Clone, Default)]
pub struct MtuState(Arc<Mutex<Option<Scan>>>);

impl MtuState {
    pub fn snapshot(&self) -> Option<Scan> {
        self.0.lock().unwrap().clone()
    }

    pub fn set(&self, scan: Scan) {
        *self.0.lock().unwrap() = Some(scan);
    }

    fn update<R>(&self, change: impl FnOnce(&mut Scan) -> R) -> R {
        let mut scan = self.0.lock().unwrap();
        change(scan.as_mut().expect("set before the scan starts"))
    }
}

/// Runs one scan at a time.
pub async fn mtu_worker(mut rx: mpsc::UnboundedReceiver<MtuCommand>, state: MtuState, dns: mpsc::Sender<DnsCommand>) {
    let mut running: Option<JoinHandle<()>> = None;
    while let Some(command) = rx.recv().await {
        if let Some(task) = running.take() {
            task.abort();
            // It writes nothing any more after this.
            let _ = task.await;
            state.update(|scan| scan.finish(End::Stopped));
        }
        if let MtuCommand::Start(request) = command {
            state.set(Scan::new(request.clone()));
            running = Some(tokio::spawn(run(request, state.clone(), dns.clone())));
        }
    }
}

async fn run(request: ScanRequest, state: MtuState, dns: mpsc::Sender<DnsCommand>) {
    let failed = |title: &str, text: String| {
        state.update(|scan| {
            scan.problems.push(Message::new(Severity::Bad, title, text));
            scan.finish(End::Failed);
        });
    };
    state.update(|scan| scan.doing = format!("looking up {}", scan.request.target));
    let (address, zone) = match find_address(&request, &state, &dns).await {
        Ok(found) => found,
        Err((title, text)) => return failed(title, text),
    };
    state.update(|scan| scan.address = Some((address, zone)));

    let route = match prober::route(address, zone).await {
        Ok(route) => route,
        Err(e) => return failed("No way to the target", format!("This computer can't send packets to {address}: {e}")),
    };
    let interface = (route.interface.clone(), route.mtu);
    let largest = request.largest.unwrap_or(LARGEST).min(route.mtu).min(LARGEST);
    state.update(|scan| {
        scan.interface = Some(interface);
        scan.largest = Some(largest);
        scan.remembered = route.remembered.filter(|mtu| *mtu < route.mtu.min(LARGEST));
    });
    match prober::open(address, zone, &request) {
        Ok(prober) => scanner::Scanner::new(prober, state.clone(), largest).run().await,
        Err(e) => failed("The scan can't start", e),
    }
}

async fn find_address(
    request: &ScanRequest,
    state: &MtuState,
    dns: &mpsc::Sender<DnsCommand>,
) -> Result<(IpAddr, u32), (&'static str, String)> {
    let fits = |ip: &IpAddr| match request.family {
        Family::Any => true,
        Family::V4 => ip.is_ipv4(),
        Family::V6 => ip.is_ipv6(),
    };
    const WRONG_FAMILY: &str = "No address of this kind";
    let wanted = if request.family == Family::V6 { "IPv6" } else { "IPv4" };
    if let Some(literal) = scope::parse_literal(&request.target) {
        let (ip, zone) = literal.map_err(|e| ("The target isn't usable", e))?;
        return if fits(&ip) {
            Ok((ip, zone))
        } else {
            Err((WRONG_FAMILY, format!("{ip} is not an {wanted} address.")))
        };
    }
    let asked = Instant::now();
    let (respond_to, answer) = oneshot::channel();
    let command =
        DnsCommand::Resolve { name: request.target.clone(), servers: request.dns_servers.clone(), respond_to };
    let found = match dns.send(command).await {
        Ok(()) => answer.await.unwrap_or_else(|_| Err("the lookup was given up".to_owned())),
        Err(_) => Err("the lookup could not be started".to_owned()),
    };
    let rtt = Some(asked.elapsed());
    let addresses = match found {
        Ok(addresses) => addresses,
        Err(e) => {
            state.update(|scan| scan.log(Probe::Name, None, String::new(), Outcome::Failed, rtt, e.clone()));
            let text = if e.contains(&request.target) { e } else { format!("{}: {e}", request.target) };
            return Err(("The name can't be looked up", text));
        }
    };
    let list = addresses.iter().map(IpAddr::to_string).collect::<Vec<_>>().join(", ");
    // Without a choice by the user, an address that this computer has a route
    // to is better than the first one.
    let mut usable = None;
    for ip in addresses.into_iter().filter(fits) {
        if prober::route(ip, 0).await.is_ok() {
            usable = Some(ip);
            break;
        }
        usable = usable.or(Some(ip));
    }
    let Some(ip) = usable else {
        return Err((WRONG_FAMILY, format!("{} has no {wanted} address, only {list}.", request.target)));
    };
    state.update(|scan| {
        let detail = if list == ip.to_string() {
            format!("{} is {ip}", request.target)
        } else {
            format!("{} is {list}; using {ip}", request.target)
        };
        scan.log(Probe::Name, None, String::new(), Outcome::Ok, rtt, detail);
    });
    Ok((ip, 0))
}

#[cfg(test)]
mod tests;
