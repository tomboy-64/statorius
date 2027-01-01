//! The search itself, apart from any socket.
//!
//! Whether a probe got lost because of its size or for any other reason can't
//! be seen, so every silence is followed by a small probe. If that one gets
//! lost as well, the attempt doesn't count. The more small packets get lost,
//! the more attempts a size gets.

use std::net::IpAddr;
use std::time::Duration;

use super::prober::{Echo, NoConnection, Prober, Response, Segment};
use super::*;
use crate::net::tls;

/// The MTUs that networks usually have. A search tries these before anything in
/// between, as the limit is almost always one of them.
const USUAL: &[u32] = &[
    576, 1006, 1280, 1300, 1320, 1340, 1350, 1360, 1370, 1380, 1392, 1400, 1412, 1420, 1428, 1432, 1436, 1440, 1450,
    1452, 1454, 1460, 1472, 1476, 1480, 1492, 1500, 2304, 4352, 4470, 8900, 8950, 9000, 9001, 9216, 16_000, 32_000,
];

const BASELINE_PINGS: u32 = 10;
/// The waiting time before a round trip is known.
const FIRST_WAIT: Duration = Duration::from_secs(1);
const SHORTEST_WAIT: Duration = Duration::from_millis(200);
const LONGEST_WAIT: Duration = Duration::from_secs(2);
/// Room for three SYNs.
const CONNECT_WAIT: Duration = Duration::from_millis(3500);
/// Linux and Windows retransmit after 200 to 300 ms at the earliest. This
/// leaves time for two retransmissions.
const SEGMENT_WAIT: Duration = Duration::from_millis(900);
const MOST_TRIES: u32 = 8;
const LAST_HOP: u8 = 30;
/// Routers in a row that may stay silent before the search for the hop is given
/// up.
const SILENT_HOPS: u8 = 4;

#[derive(Debug, Clone, PartialEq)]
enum Verdict {
    Passed,
    /// With the MTU that the system or a router stated.
    TooBig(Option<u32>),
    /// Only sizes up to this one can be tried, and it passed.
    Limited(u32),
    /// It is impossible to say.
    Unclear(Doubt),
    /// There is no point in trying any size.
    Impossible(String),
}

pub struct Scanner {
    prober: Box<dyn Prober>,
    state: MtuState,
    ipv6: bool,
    largest: u32,
    base: u32,
    /// Smoothed round trip and variation, as TCP does it (RFC 6298).
    round_trip: Option<(f64, f64)>,
    /// Why pings fail, if there is more to say than that nothing comes back.
    ping_failure: String,
    /// Doubled while small packets get lost.
    patience: u32,
    /// What makes the target send a lot, and how much came.
    request: Vec<u8>,
    response: usize,
}

impl Scanner {
    pub fn new(prober: Box<dyn Prober>, state: MtuState, largest: u32) -> Self {
        let base = BASE_SIZE.min(largest);
        let ipv6 = state.update(|scan| {
            scan.base = base;
            scan.ipv6()
        });
        Self {
            prober,
            state,
            ipv6,
            largest,
            base,
            round_trip: None,
            ping_failure: String::new(),
            patience: 1,
            request: Vec::new(),
            response: 0,
        }
    }

    pub async fn run(mut self) {
        let (ping, port) = self.state.update(|scan| (scan.request.ping, scan.request.port));
        let ping = ping && self.measure_baseline().await;
        if ping {
            self.step(2);
            self.search(Probe::Ping, None).await;
        }
        self.step(3);
        if let Some(port) = port {
            self.measure_tcp(port).await;
        }
        self.step(5);
        if ping && self.state.update(|scan| scan.request.find_hop) {
            self.find_hop().await;
        }
        self.conclude();
    }

    // --- Showing the progress ---

    fn step(&self, step: u8) {
        self.state.update(|scan| scan.step = step);
    }

    fn doing(&self, what: String) {
        self.state.update(|scan| scan.doing = what);
    }

    fn log(
        &self,
        probe: Probe,
        size: Option<u32>,
        tries: String,
        outcome: Outcome,
        rtt: Option<Duration>,
        detail: impl Into<String>,
    ) {
        self.state.update(|scan| scan.log(probe, size, tries, outcome, rtt, detail));
    }

    fn lane<R>(&self, probe: Probe, change: impl FnOnce(&mut Lane) -> R) -> R {
        self.state.update(|scan| {
            change(match probe {
                Probe::TcpOut => &mut scan.tcp_out,
                Probe::TcpIn => &mut scan.tcp_in,
                _ => &mut scan.ping,
            })
        })
    }

    fn problem(&self, severity: Severity, title: &str, text: impl Into<String>) {
        self.state.update(|scan| scan.problems.push(Message::new(severity, title, text.into())));
    }

    // --- Time and loss ---

    fn answered(&mut self, rtt: Duration) {
        let rtt = rtt.as_secs_f64();
        self.round_trip = Some(match self.round_trip {
            None => (rtt, rtt / 2.0),
            Some((smooth, variation)) => (smooth * 0.875 + rtt * 0.125, variation * 0.75 + (smooth - rtt).abs() * 0.25),
        });
    }

    /// How long to wait for an answer: well above what is usual here.
    fn wait(&self) -> Duration {
        let usual = self
            .round_trip
            .map_or(FIRST_WAIT, |(smooth, variation)| Duration::from_secs_f64(2.0 * (smooth + 4.0 * variation)));
        (usual * self.patience).clamp(SHORTEST_WAIT, LONGEST_WAIT)
    }

    /// Enough attempts to make it unlikely (about 1 in 1000) that loss alone
    /// swallows all of them. Large packets are lost more easily than small ones.
    fn tries(&self) -> u32 {
        let loss = self.state.update(|scan| scan.baseline.loss()) * 1.5;
        if loss <= 0.0 { 3 } else { ((0.001f64.ln() / loss.min(0.99).ln()).ceil() as u32).clamp(3, MOST_TRIES) }
    }

    /// Keeps the scan from adding to a congestion.
    async fn pace(&mut self) {
        let troubled = self.state.update(|scan| scan.baseline.loss() > 0.0 || scan.baseline.unsteady());
        let pause = if troubled { 150 } else { 10 };
        self.prober.pause(Duration::from_millis(pause)).await;
    }

    // --- Ping ---

    async fn ping(&mut self, size: u32, ttl: Option<u8>) -> Echo {
        let wait = self.wait();
        self.state.update(|scan| scan.sent = (scan.sent.0 + 1, scan.sent.1 + u64::from(size)));
        let echo = self.prober.ping(size, ttl, wait).await;
        if let Echo::Reply(rtt) = echo {
            self.answered(rtt);
        }
        echo
    }

    /// Finds out whether pings work at all, how long they take and how many get
    /// lost.
    async fn measure_baseline(&mut self) -> bool {
        if self.baseline_of(self.base).await {
            return true;
        }
        if !self.ipv6 && self.base > SMALLEST_IPV4 {
            let before = self.state.update(|scan| scan.baseline.clone());
            self.base = SMALLEST_IPV4;
            self.state.update(|scan| (scan.base, scan.baseline) = (SMALLEST_IPV4, Baseline::default()));
            if self.baseline_of(self.base).await {
                return true;
            }
            self.base = BASE_SIZE.min(self.largest);
            self.state.update(|scan| (scan.base, scan.baseline) = (self.base, before));
        }
        if self.ping_failure.is_empty() {
            self.lane(Probe::Ping, |lane| lane.note = Some("no reply, not even to small pings".to_owned()));
            self.problem(
                Severity::Warn,
                "Pings are not answered",
                "The target or a firewall drops them, or the target is down. The scan doesn't need them if a TCP port is open.",
            );
        } else {
            let reason = std::mem::take(&mut self.ping_failure);
            self.problem(Severity::Warn, "Pings fail", format!("{reason}."));
            self.lane(Probe::Ping, |lane| lane.note = Some(reason));
        }
        false
    }

    async fn baseline_of(&mut self, size: u32) -> bool {
        self.doing(format!("ping, {size} bytes, to learn the round trip and the loss"));
        let mut other = String::new();
        for sent in 0..BASELINE_PINGS {
            let echo = self.ping(size, None).await;
            let rtt = if let Echo::Reply(rtt) = echo { Some(rtt) } else { None };
            let answered = self.state.update(|scan| {
                scan.baseline.add(rtt);
                scan.baseline.answered()
            });
            match echo {
                Echo::Failed(e) | Echo::Unreachable(e) => other = e,
                Echo::TooBig { mtu, from, .. } => {
                    other = too_big_detail(mtu, from);
                    self.state.update(|scan| scan.icmp.received = Some((mtu, from)));
                }
                _ => {}
            }
            let hopeless = if other.is_empty() { 3 } else { 1 };
            if answered == 0 && sent + 1 >= hopeless {
                break;
            }
            self.pace().await;
        }
        let baseline = self.state.update(|scan| scan.baseline.clone());
        let tries = format!("{}x", baseline.sent);
        if baseline.answered() == 0 {
            let (outcome, detail) = if other.is_empty() {
                (Outcome::NoReply, format!("waited up to {}", ms(self.wait())))
            } else {
                (Outcome::Failed, other.clone())
            };
            self.log(Probe::Ping, Some(size), tries, outcome, None, detail);
            self.ping_failure = other;
            return false;
        }
        let lost = if baseline.lost == 0 { "no loss".to_owned() } else { format!("{} lost", baseline.lost) };
        let detail = format!("baseline: {lost}, waiting time now {}", ms(self.wait()));
        self.log(Probe::Ping, Some(size), tries, Outcome::Passed, Some(Duration::from_secs_f64(baseline.mean)), detail);
        true
    }

    /// Whether a small packet passes right now, and if so, whether the first one
    /// did. Waits a little longer each time it doesn't.
    async fn path_works(&mut self, probe: Probe) -> Result<bool, Doubt> {
        const ATTEMPTS: u32 = 4;
        let mut connected = false;
        for attempt in 1..=ATTEMPTS {
            let tries = format!("{attempt}/{ATTEMPTS}");
            let (passed, rtt) = if probe == Probe::Ping {
                match self.ping(self.base, None).await {
                    Echo::Reply(rtt) => (true, Some(rtt)),
                    _ => (false, None),
                }
            } else if probe == Probe::TcpIn {
                let request = self.request.clone();
                self.count(request.len() as u64 + u64::from(tcp_headers(self.ipv6)));
                match self.prober.receive_segments(self.base, &request, self.segment_wait()).await {
                    Response::Data { bytes, rtt, .. } if bytes * 10 >= self.response * 9 => (true, Some(rtt)),
                    _ => (false, None),
                }
            } else {
                match self.segment(self.base).await {
                    Segment::Acknowledged { rtt, .. } => (true, Some(rtt)),
                    Segment::Limited(_) => (true, None),
                    Segment::NoConnection(_) => (false, None),
                    _ => {
                        connected = true;
                        (false, None)
                    }
                }
            };
            if probe == Probe::Ping {
                self.state.update(|scan| scan.baseline.add(rtt));
            }
            if passed {
                self.patience = 1;
                self.log(probe, Some(self.base), tries, Outcome::Passed, rtt, "the path works");
                return Ok(attempt == 1);
            }
            self.patience = (self.patience * 2).min(8);
            let pause = Duration::from_millis(250) * attempt;
            self.log(
                probe,
                Some(self.base),
                tries,
                Outcome::Lost,
                None,
                format!("not because of the size: pausing {}", ms(pause)),
            );
            self.prober.pause(pause).await;
        }
        let target_is_silent = match probe {
            Probe::Ping => false,
            // The target gets the request, but doesn't react to it.
            Probe::TcpIn => matches!(self.segment(self.base).await, Segment::Acknowledged { .. } | Segment::Limited(_)),
            _ => !connected,
        };
        Err(if target_is_silent { Doubt::NoReplies } else { Doubt::Loss })
    }

    // --- One size ---

    /// Tries this size until it is clear whether it passes.
    async fn check(&mut self, probe: Probe, size: u32) -> Verdict {
        self.lane(probe, |lane| lane.trying = Some(size));
        let verdict = self.check_repeatedly(probe, size).await;
        self.lane(probe, |lane| {
            lane.trying = None;
            match verdict {
                Verdict::Passed => {
                    lane.probes.insert(size, true);
                    lane.passed = lane.passed.max(Some(size));
                }
                Verdict::TooBig(_) => {
                    lane.probes.insert(size, false);
                    lane.too_big = Some(lane.too_big.map_or(size, |known| known.min(size)));
                }
                Verdict::Limited(limit) => {
                    lane.probes.insert(limit, true);
                    lane.passed = lane.passed.max(Some(limit));
                }
                Verdict::Unclear(_) | Verdict::Impossible(_) => {}
            }
        });
        self.pace().await;
        verdict
    }

    async fn check_repeatedly(&mut self, probe: Probe, size: u32) -> Verdict {
        let mut silent = 0;
        // Attempts during an outage don't count, but there is an end to them.
        for _ in 0..2 * MOST_TRIES {
            let wanted = if probe == Probe::Ping { self.tries() } else { self.tries().div_ceil(2) };
            let tries = format!("{}/{wanted}", silent + 1);
            let wait = if probe == Probe::Ping { self.wait() } else { self.segment_wait() };
            self.doing(format!(
                "{}, {size} bytes, try {} of {wanted}, waiting up to {}",
                probe.label(),
                silent + 1,
                ms(wait)
            ));
            let silence = match self.attempt(probe, size, &tries).await {
                Ok(verdict) => return verdict,
                Err(detail) => detail,
            };
            silent += 1;
            let last = silent >= wanted;
            let detail = if last { silence.clone() } else { join(&silence, &format!("checking {} bytes", self.base)) };
            self.log(probe, Some(size), tries, Outcome::NoReply, None, detail);
            // Packets that pass don't yet mean that the target still replies to
            // requests. Asking for that takes longer, so it is done once.
            let control = match probe {
                Probe::TcpIn if !last => Probe::TcpOut,
                _ => probe,
            };
            let at_once = match self.path_works(control).await {
                Ok(at_once) => at_once,
                Err(doubt) => {
                    let detail = match doubt {
                        Doubt::Loss => "small packets don't pass either",
                        Doubt::NoReplies => "the target doesn't answer small packets any more either",
                    };
                    self.log(probe, Some(size), String::new(), Outcome::Unclear, None, detail);
                    return Verdict::Unclear(doubt);
                }
            };
            if !at_once {
                // It may have been lost for the same reason as the small one.
                silent -= 1;
                continue;
            }
            if last {
                self.state.update(|scan| scan.icmp.silent = true);
                let detail = format!("no answer {silent} times, but {} bytes passed each time", self.base);
                self.log(probe, Some(size), format!("{silent}/{wanted}"), Outcome::TooBig, None, detail);
                return Verdict::TooBig(None);
            }
        }
        self.log(probe, Some(size), String::new(), Outcome::Unclear, None, "too much loss to tell");
        Verdict::Unclear(Doubt::Loss)
    }

    /// One attempt: a verdict, or what there is to say about the silence.
    async fn attempt(&mut self, probe: Probe, size: u32, tries: &str) -> Result<Verdict, String> {
        let tries = tries.to_owned();
        let passed = |scanner: &Self, rtt, detail: String| {
            scanner.log(probe, Some(size), tries.clone(), Outcome::Passed, Some(rtt), detail);
            Ok(Verdict::Passed)
        };
        let impossible = |scanner: &Self, reason: String| {
            scanner.log(probe, Some(size), tries.clone(), Outcome::Failed, None, reason.clone());
            Ok(Verdict::Impossible(reason))
        };
        let limited = |scanner: &Self, limit: u32, reason: &str| {
            scanner.log(
                probe,
                Some(limit),
                tries.clone(),
                Outcome::Passed,
                None,
                format!("{size} bytes can't be tried: {reason}"),
            );
            Ok(Verdict::Limited(limit))
        };
        match probe {
            Probe::TcpOut => match self.segment(size).await {
                Segment::Acknowledged { rtt, retransmitted: 0 } => passed(self, rtt, "acknowledged".to_owned()),
                Segment::Acknowledged { rtt, retransmitted } => {
                    passed(self, rtt, format!("acknowledged after {}", times(retransmitted, "retransmission")))
                }
                Segment::TooBig { mtu } => {
                    self.log(
                        probe,
                        Some(size),
                        tries,
                        Outcome::TooBig,
                        None,
                        format!("this computer learned a path MTU of {mtu}"),
                    );
                    self.state.update(|scan| {
                        // A second link may be narrower still. The system doesn't
                        // tell which router said so.
                        let known = &mut scan.icmp.received;
                        if known.is_none_or(|(stated, _)| stated.is_some_and(|stated| stated > mtu)) {
                            *known = Some((Some(mtu), None));
                        }
                    });
                    Ok(Verdict::TooBig(Some(mtu)))
                }
                Segment::Limited(limit) => limited(self, limit, "larger segments aren't possible on this connection"),
                Segment::Silence { retransmitted } => {
                    Err(format!("not acknowledged, {}", times(retransmitted, "retransmission")))
                }
                Segment::NoConnection(NoConnection::Silence) => Err("no connection".to_owned()),
                Segment::NoConnection(reason) => impossible(self, no_connection(&reason)),
            },
            Probe::TcpIn => {
                let request = self.request.clone();
                self.count(request.len() as u64 + u64::from(tcp_headers(self.ipv6)));
                match self.prober.receive_segments(size, &request, self.segment_wait()).await {
                    Response::Data { bytes: 0, .. } => Err("connected, but no data arrived".to_owned()),
                    Response::Data { bytes, largest, rtt, .. } if largest >= size => {
                        let segment = largest - tcp_headers(self.ipv6);
                        passed(self, rtt, format!("{bytes} bytes received in segments of up to {segment} bytes"))
                    }
                    Response::Data { allowed, largest, .. } if allowed < size && largest >= allowed => {
                        limited(self, allowed, "this computer assumes a smaller path MTU and announces it")
                    }
                    // Everything came, just in smaller pieces.
                    Response::Data { bytes, largest, .. } if bytes * 10 >= self.response * 9 => {
                        limited(self, largest, "the target sends no larger packets")
                    }
                    Response::Data { bytes, .. } => Err(format!("only {bytes} of {} bytes arrived", self.response)),
                    Response::Unsupported => impossible(self, "not available on this system".to_owned()),
                    Response::NoConnection(NoConnection::Silence) => Err("no connection".to_owned()),
                    Response::NoConnection(reason) => impossible(self, no_connection(&reason)),
                }
            }
            _ => match self.ping(size, None).await {
                Echo::Reply(rtt) => passed(self, rtt, String::new()),
                Echo::TooBig { mtu, from, rtt } => {
                    self.log(probe, Some(size), tries, Outcome::TooBig, Some(rtt), too_big_detail(mtu, from));
                    self.state.update(|scan| scan.icmp.received = Some((mtu, from)));
                    Ok(Verdict::TooBig(mtu))
                }
                Echo::Silence => Err(String::new()),
                Echo::Expired { from, .. } => Err(format!("the TTL ended at {from}")),
                Echo::Unreachable(reason) => Err(reason),
                Echo::Failed(reason) => impossible(self, reason),
            },
        }
    }

    // --- The search ---

    /// Finds the largest size that passes. `expected` is tried first, and then
    /// one byte more.
    async fn search(&mut self, probe: Probe, expected: Option<u32>) {
        self.lane(probe, |lane| {
            lane.probes.insert(self.base, true);
            lane.passed = Some(self.base);
        });
        let mut hint = expected;
        let mut restarted = false;
        loop {
            let (passed, too_big) = self.lane(probe, |lane| (lane.passed.unwrap_or(self.base), lane.too_big));
            if passed >= self.largest {
                self.lane(probe, |lane| lane.complete = true);
                return;
            }
            if too_big.is_some_and(|too_big| too_big <= passed + 1) {
                if restarted || self.confirm(probe, passed).await {
                    self.lane(probe, |lane| lane.complete = true);
                    return;
                }
                restarted = true;
                continue;
            }
            let size = next_size(passed, too_big, self.largest, hint);
            match self.check(probe, size).await {
                Verdict::Passed => {}
                Verdict::TooBig(stated) => hint = stated.or(hint).filter(|hint| *hint < size),
                Verdict::Limited(limit) => {
                    let note = format!("larger packets than {limit} bytes can't be tried here");
                    self.lane(probe, |lane| (lane.note, lane.complete) = (Some(note), true));
                    return;
                }
                Verdict::Unclear(doubt) => {
                    let note = match doubt {
                        Doubt::Loss => "too much loss for an exact result",
                        Doubt::NoReplies => "the target stopped answering before there was an exact result",
                    };
                    self.lane(probe, |lane| (lane.note, lane.doubt) = (Some(note.to_owned()), Some(doubt)));
                    return;
                }
                Verdict::Impossible(reason) => {
                    self.lane(probe, |lane| lane.note = Some(reason));
                    return;
                }
            }
        }
    }

    /// Tries the largest size that passed once more, as the path may have
    /// changed meanwhile. If it doesn't pass now, the search has to go on below.
    async fn confirm(&mut self, probe: Probe, passed: u32) -> bool {
        // Later probes are quick, and TCP has the ping to compare with.
        if probe != Probe::Ping || passed == self.base {
            return true;
        }
        if !matches!(self.check(probe, passed).await, Verdict::TooBig(_)) {
            return true;
        }
        self.log(
            probe,
            Some(passed),
            String::new(),
            Outcome::Unclear,
            None,
            "it passed before: the path has changed, searching again",
        );
        let base = self.base;
        self.state.update(|scan| {
            scan.changed = true;
            scan.ping.probes.retain(|size, _| *size == base);
            scan.ping.probes.insert(passed, false);
            (scan.ping.passed, scan.ping.too_big) = (Some(base), Some(passed));
        });
        false
    }

    // --- TCP ---

    fn segment_wait(&self) -> Duration {
        SEGMENT_WAIT + 3 * self.wait()
    }

    fn count(&self, bytes: u64) {
        self.state.update(|scan| scan.sent = (scan.sent.0 + 1, scan.sent.1 + bytes));
    }

    async fn segment(&mut self, size: u32) -> Segment {
        self.count(u64::from(size));
        self.prober.send_segment(size, self.segment_wait()).await
    }

    async fn measure_tcp(&mut self, port: u16) {
        self.doing(format!("connecting to port {port}"));
        const ATTEMPTS: u32 = 2;
        let mut failure = NoConnection::Silence;
        let mut handshake = None;
        for attempt in 1..=ATTEMPTS {
            let tries = format!("{attempt}/{ATTEMPTS}");
            self.count(u64::from(tcp_headers(self.ipv6)));
            match self.prober.handshake(CONNECT_WAIT).await {
                Ok(done) => {
                    handshake = Some(done);
                    break;
                }
                Err(reason) => {
                    let (outcome, rtt) = match reason {
                        NoConnection::Refused(rtt) => (Outcome::Failed, Some(rtt)),
                        NoConnection::Silence => (Outcome::NoReply, None),
                        NoConnection::Failed(_) => (Outcome::Failed, None),
                    };
                    self.log(Probe::TcpOut, None, tries, outcome, rtt, no_connection(&reason));
                    failure = reason;
                }
            }
            self.pace().await;
        }
        let Some(handshake) = handshake else {
            let note = format!("port {port}: {}", no_connection(&failure));
            for probe in [Probe::TcpOut, Probe::TcpIn] {
                self.lane(probe, |lane| lane.note = Some(note.clone()));
            }
            let (title, text) = match failure {
                NoConnection::Refused(_) => (
                    format!("Port {port} is closed"),
                    "Something at the target's address refused the connection. Enter a TCP port that is open."
                        .to_owned(),
                ),
                NoConnection::Silence => (
                    format!("Port {port} doesn't answer"),
                    "No reply to any connection attempt: the port is filtered, or the target is down.".to_owned(),
                ),
                NoConnection::Failed(e) => (format!("No connection to port {port}"), format!("{e}.")),
            };
            self.problem(Severity::Bad, &title, text);
            return;
        };

        // With a retransmission, this isn't the round trip.
        if self.round_trip.is_none() && handshake.rtt < Duration::from_millis(900) {
            self.answered(handshake.rtt);
        }
        let headers = tcp_headers(self.ipv6);
        let own = self.state.update(|scan| scan.interface.as_ref().map_or(LARGEST, |(_, mtu)| *mtu));
        // Of a larger MSS than that, only the own limit shows.
        let own = self.prober_limit(own);
        let or_more = handshake.mss + headers >= own;
        self.state.update(|scan| scan.mss = Some((handshake.mss, or_more)));
        let more = if or_more { " or more" } else { "" };
        self.log(
            Probe::TcpOut,
            None,
            "1".to_owned(),
            Outcome::Ok,
            Some(handshake.rtt),
            format!("connected; the target accepts segments of {}{more} bytes", handshake.mss),
        );

        let expected = self.state.update(|scan| scan.ping.passed);
        self.lane(Probe::TcpOut, |lane| lane.trying = Some(self.base));
        let mut verdict = self.check(Probe::TcpOut, self.base).await;
        // Unless a ping of this size has passed, the path may be narrower.
        if matches!(verdict, Verdict::TooBig(_) | Verdict::Unclear(_))
            && expected.is_none()
            && !self.ipv6
            && self.base > SMALLEST_IPV4
        {
            let before = self.base;
            self.set_base(SMALLEST_IPV4);
            let smaller = self.check(Probe::TcpOut, self.base).await;
            if smaller == Verdict::Passed {
                verdict = smaller;
            } else {
                self.set_base(before);
            }
        }
        let expected = expected.or_else(|| self.state.update(|scan| scan.icmp.received.and_then(|(mtu, _)| mtu)));
        match verdict {
            Verdict::Passed => self.search(Probe::TcpOut, expected).await,
            Verdict::Limited(limit) => {
                let note = format!("larger packets than {limit} bytes can't be tried here");
                self.lane(Probe::TcpOut, |lane| (lane.note, lane.complete) = (Some(note), true));
            }
            other => {
                let note = match other {
                    Verdict::Impossible(reason) => reason,
                    _ => format!("connected, but not even {} bytes were acknowledged", self.base),
                };
                self.lane(Probe::TcpOut, |lane| (lane.note, lane.too_big) = (Some(note), None));
            }
        }

        self.step(4);
        if self.find_request(port).await {
            let expected = self.state.update(|scan| scan.outward());
            self.search(Probe::TcpIn, expected).await;
        }
    }

    fn set_base(&mut self, size: u32) {
        self.base = size;
        self.state.update(|scan| scan.base = size);
    }

    /// The own limit for a segment, as far as it is known: the interface, or a
    /// path MTU learned earlier or in this scan.
    fn prober_limit(&self, interface: u32) -> u32 {
        self.state.update(|scan| {
            let learned = scan.icmp.received.and_then(|(mtu, _)| mtu);
            [scan.remembered, learned].into_iter().flatten().fold(interface, u32::min)
        })
    }

    /// Looks for a request that the target answers with more than one full
    /// segment: the start of a TLS handshake, which brings the certificate, or
    /// an HTTP request.
    async fn find_request(&mut self, port: u16) -> bool {
        let host = self.state.update(|scan| scan.request.target.clone());
        let get = format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: statorius\r\nConnection: close\r\n\r\n",
            host_header(&host)
        )
        .into_bytes();
        let mut requests = vec![
            ("a TLS handshake", tls::client_hello(&host, false)),
            ("a TLS 1.2 handshake", tls::client_hello(&host, true)),
            ("an HTTP request", get),
        ];
        if matches!(port, 80 | 8000 | 8008 | 8080) {
            requests.reverse();
        }
        let (mut most, mut largest_packet) = (0, 0);
        for (name, request) in requests {
            self.doing(format!("TCP in, {} bytes, {name}", self.base));
            self.count(request.len() as u64 + u64::from(tcp_headers(self.ipv6)));
            let note = match self.prober.receive_segments(self.base, &request, self.segment_wait()).await {
                Response::Data { bytes, largest, rtt, .. } => {
                    self.log(
                        Probe::TcpIn,
                        Some(self.base),
                        "1".to_owned(),
                        if bytes > 0 { Outcome::Passed } else { Outcome::NoReply },
                        (bytes > 0).then_some(rtt),
                        format!("{bytes} bytes in reply to {name}"),
                    );
                    if largest >= self.base
                        && bytes as u32 > self.state.update(|scan| scan.outward()).unwrap_or(self.base)
                    {
                        (self.request, self.response) = (request, bytes);
                        return true;
                    }
                    (most, largest_packet) = (most.max(bytes), largest_packet.max(largest));
                    continue;
                }
                Response::Unsupported => {
                    "not available: this system doesn't tell the size of received segments".to_owned()
                }
                Response::NoConnection(reason) => no_connection(&reason),
            };
            self.lane(Probe::TcpIn, |lane| lane.note = Some(note));
            return false;
        }
        let note = if most == 0 {
            "not measured: the target sent nothing".to_owned()
        } else if most as u32 > self.base + tcp_headers(self.ipv6) && largest_packet < self.base {
            format!("not measured: the target sends no packets larger than {largest_packet} bytes")
        } else {
            format!("not measured: the target sent only {most} bytes, too few for a full segment")
        };
        self.lane(Probe::TcpIn, |lane| lane.note = Some(note));
        false
    }

    // --- The hop ---

    /// Sends the first size that is too big with a rising TTL. The last router
    /// it reaches is the one before the limit.
    async fn find_hop(&mut self) {
        let Some(size) = self.state.update(|scan| scan.too_big()) else { return };
        let mut after = None;
        let mut silent_hops = 0;
        for ttl in 1..=LAST_HOP {
            self.doing(format!("looking for the limit at hop {ttl}, {size} bytes"));
            let Ok(expired) = self.expired(size, ttl).await else {
                self.log(
                    Probe::Hop(ttl),
                    Some(size),
                    String::new(),
                    Outcome::Unclear,
                    None,
                    "the target answered this size now",
                );
                return self.state.update(|scan| scan.changed = true);
            };
            if let Some((from, rtt)) = expired {
                self.log(Probe::Hop(ttl), Some(size), String::new(), Outcome::Passed, Some(rtt), from.to_string());
                after = Some((ttl, from));
                silent_hops = 0;
                continue;
            }
            // Does a small packet get further?
            let mut router = None;
            let mut at_target = false;
            for _ in 0..self.tries() {
                match self.ping(self.base, Some(ttl)).await {
                    Echo::Expired { from, .. } => router = Some(from),
                    Echo::Reply(_) => at_target = true,
                    _ => continue,
                }
                break;
            }
            if let (None, false) = (router, at_target) {
                self.log(
                    Probe::Hop(ttl),
                    Some(self.base),
                    String::new(),
                    Outcome::NoReply,
                    None,
                    "this router doesn't answer",
                );
                silent_hops += 1;
                if silent_hops == SILENT_HOPS {
                    self.log(
                        Probe::Hop(ttl),
                        None,
                        String::new(),
                        Outcome::Unclear,
                        None,
                        "giving up, too many routers don't answer",
                    );
                    return;
                }
                continue;
            }
            let who = router.map_or_else(|| "the target".to_owned(), |ip| ip.to_string());
            self.log(
                Probe::Hop(ttl),
                Some(size),
                String::new(),
                Outcome::TooBig,
                None,
                format!("{} bytes get a reply from {who}", self.base),
            );
            self.state.update(|scan| {
                scan.limit = Some(Limit { after, before: ttl, before_is_target: at_target });
            });
            return;
        }
    }

    /// The router at which a packet with this TTL ends, if it gets there. An
    /// error if it even gets to the target.
    async fn expired(&mut self, size: u32, ttl: u8) -> Result<Option<(IpAddr, Duration)>, ()> {
        for _ in 0..self.tries() {
            match self.ping(size, Some(ttl)).await {
                Echo::Expired { from, rtt } => return Ok(Some((from, rtt))),
                Echo::TooBig { .. } => return Ok(None),
                Echo::Reply(_) => return Err(()),
                _ => {}
            }
        }
        Ok(None)
    }

    fn conclude(&mut self) {
        self.state.update(|scan| {
            let (end, detail) = match scan.mtu() {
                Some(mtu) => (
                    End::Finished,
                    format!("the path carries {mtu} bytes, an MSS of {}", mtu.saturating_sub(tcp_headers(scan.ipv6()))),
                ),
                None => (End::Failed, "no size could be measured".to_owned()),
            };
            let outcome = if end == End::Finished { Outcome::Ok } else { Outcome::Failed };
            scan.log(Probe::Result, scan.mtu(), String::new(), outcome, None, detail);
            scan.finish(end);
        });
    }
}

/// An IPv6 address needs brackets there, and its zone means nothing to others.
pub(super) fn host_header(target: &str) -> String {
    match target.split('%').next() {
        Some(address) if address.contains(':') => format!("[{address}]"),
        _ => target.to_owned(),
    }
}

/// The size to try next, above `passed` and below `too_big`.
fn next_size(passed: u32, too_big: Option<u32>, largest: u32, hint: Option<u32>) -> u32 {
    let end = too_big.unwrap_or(largest + 1);
    let open = |size: &u32| *size > passed && *size < end;
    // What a router stated, or another way of measuring found, and then
    // whether that is the limit.
    if let Some(size) = hint.and_then(|hint| [hint, hint + 1].into_iter().find(open)) {
        return size;
    }
    if too_big.is_none() {
        return largest;
    }
    let usual: Vec<u32> = USUAL.iter().copied().filter(open).collect();
    if let Some(size) = usual.get(usual.len() / 2) {
        return *size;
    }
    // Nothing usual is left in between, so the limit is probably right here.
    if USUAL.contains(&passed) { passed + 1 } else { passed + (end - passed) / 2 }
}

fn ms(time: Duration) -> String {
    format!("{} ms", time.as_millis())
}

fn times(count: u32, what: &str) -> String {
    format!("{count} {what}{}", if count == 1 { "" } else { "s" })
}

fn join(first: &str, second: &str) -> String {
    if first.is_empty() { second.to_owned() } else { format!("{first}; {second}") }
}

fn too_big_detail(mtu: Option<u32>, from: Option<IpAddr>) -> String {
    let from = from.map_or_else(|| "this computer".to_owned(), |ip| ip.to_string());
    match mtu {
        Some(mtu) => format!("{from}: fragmentation needed, next MTU {mtu}"),
        None => format!("{from}: fragmentation needed"),
    }
}

fn no_connection(reason: &NoConnection) -> String {
    match reason {
        NoConnection::Refused(_) => "refused (RST)".to_owned(),
        NoConnection::Silence => "no answer to the connection attempt".to_owned(),
        NoConnection::Failed(e) => e.clone(),
    }
}
