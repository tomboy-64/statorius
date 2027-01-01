use super::prober::*;
use super::*;
use async_trait::async_trait;

const ROUTER: [IpAddr; 3] = [ip(1), ip(2), ip(3)];

const fn ip(last: u8) -> IpAddr {
    IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, last))
}

/// A path that exists only here. Nothing in it takes any time.
#[derive(Clone)]
struct Path {
    interface: u32,
    /// The largest size to the target and back.
    outward: u32,
    inward: u32,
    /// What the router before the limit reports, if anything.
    reports: Option<u32>,
    /// Routers that a packet of `outward + 1` bytes still reaches, of 3.
    limit_after: u8,
    /// Every n-th probe gets lost.
    loses: Option<u32>,
    pings: bool,
    tcp: Result<u32, NoConnection>,
    /// How much the target sends in reply to a TLS handshake.
    response: usize,
    /// The way gets narrower after this many probes.
    changes: Option<(u32, u32)>,
    probes: u32,
}

impl Default for Path {
    fn default() -> Self {
        Self {
            interface: 1500,
            outward: 1420,
            inward: 1420,
            reports: None,
            limit_after: 2,
            loses: None,
            pings: true,
            tcp: Ok(1460),
            response: 4000,
            changes: None,
            probes: 0,
        }
    }
}

const RTT: Duration = Duration::from_millis(20);

impl Path {
    fn next_is_lost(&mut self) -> bool {
        self.probes += 1;
        if let Some((after, outward)) = self.changes
            && self.probes == after
        {
            self.outward = outward;
        }
        self.loses.is_some_and(|n| self.probes.is_multiple_of(n))
    }

    async fn scan(self, change: impl FnOnce(&mut ScanRequest)) -> Scan {
        let interface = self.interface;
        scan_with(Box::new(self), interface, change).await
    }
}

async fn scan_with(prober: Box<dyn Prober>, interface: u32, change: impl FnOnce(&mut ScanRequest)) -> Scan {
    let mut request = ScanRequest {
        target: "192.0.2.99".to_owned(),
        family: Family::Any,
        port: Some(443),
        ping: true,
        find_hop: true,
        largest: None,
        dns_servers: Vec::new(),
    };
    change(&mut request);
    let largest = request.largest.unwrap_or(interface);
    let mut scan = Scan::new(request);
    scan.address = Some((ip(99), 0));
    scan.interface = Some(("eth0".to_owned(), interface));
    scan.largest = Some(largest);
    let state = MtuState::default();
    state.set(scan);
    scanner::Scanner::new(prober, state.clone(), largest).run().await;
    let scan = state.snapshot().unwrap();
    for entry in &scan.log {
        println!("{} {:?} {} {} {}", entry.probe.label(), entry.size, entry.tries, entry.outcome.label(), entry.detail);
    }
    scan
}

#[async_trait]
impl Prober for Path {
    async fn ping(&mut self, size: u32, ttl: Option<u8>, _: Duration) -> Echo {
        if self.next_is_lost() {
            return Echo::Silence;
        }
        let ttl = ttl.unwrap_or(64);
        let fits = size <= self.outward;
        if ttl <= if fits { 3 } else { self.limit_after } {
            return Echo::Expired { from: ROUTER[usize::from(ttl) - 1], rtt: RTT };
        }
        match self.reports {
            Some(mtu) if size > mtu => Echo::TooBig { mtu: Some(mtu), from: Some(ROUTER[1]), rtt: RTT },
            _ if fits && self.pings => Echo::Reply(RTT),
            _ => Echo::Silence,
        }
    }

    async fn handshake(&mut self, _: Duration) -> Result<Handshake, NoConnection> {
        self.tcp.clone().map(|mss| Handshake { mss: mss.min(self.interface - 40), rtt: RTT })
    }

    async fn send_segment(&mut self, size: u32, _: Duration) -> Segment {
        let limit = match &self.tcp {
            Ok(mss) => mss + 40,
            Err(e) => return Segment::NoConnection(e.clone()),
        };
        match size.min(limit) {
            size if size > self.outward => Segment::Silence { retransmitted: 2 },
            sent if sent < size => Segment::Limited(sent),
            _ => Segment::Acknowledged { rtt: RTT, retransmitted: 0 },
        }
    }

    async fn receive_segments(&mut self, size: u32, request: &[u8], _: Duration) -> Response {
        let bytes = if size > self.inward && self.response > 1000 || request[0] != 22 { 0 } else { self.response };
        let largest = if bytes == 0 { 0 } else { size.min(bytes as u32 + 40) };
        Response::Data { bytes, largest, allowed: size, rtt: RTT }
    }

    async fn pause(&mut self, _: Duration) {}
}

fn titles(scan: &Scan) -> Vec<String> {
    scan.messages().into_iter().map(|message| message.title).collect()
}

#[track_caller]
fn assert_says(scan: &Scan, title: &str) {
    let titles = titles(scan);
    assert!(titles.iter().any(|t| t.contains(title)), "no {title:?} in {titles:#?}");
}

#[track_caller]
fn assert_silent_about(scan: &Scan, title: &str) {
    let titles = titles(scan);
    assert!(!titles.iter().any(|t| t.contains(title)), "{title:?} in {titles:#?}");
}

#[tokio::test]
async fn a_black_hole_is_measured_in_every_way() {
    let scan = Path::default().scan(|_| {}).await;
    assert_eq!((scan.mtu(), scan.exact(), scan.end.unwrap().0), (Some(1420), true, End::Finished));
    for lane in [&scan.ping, &scan.tcp_out, &scan.tcp_in] {
        assert_eq!((lane.passed, lane.too_big, lane.complete), (Some(1420), Some(1421), true), "{lane:?}");
    }
    assert_eq!(scan.limit, Some(Limit { after: Some((2, ROUTER[1])), before: 3, before_is_target: false }));
    assert_eq!(scan.mss, Some((1460, true)));
    assert_says(&scan, "Black hole above 1420 bytes");
    assert_says(&scan, "The MSS doesn't fit the path");
    assert_says(&scan, "The limit is between hop 2 (192.0.2.2) and hop 3");
    assert_says(&scan, "1420 is a common MTU");
}

#[tokio::test]
async fn any_limit_is_found() {
    for limit in [1280, 1281, 1299, 1300, 1301, 1399, 1407, 1419, 1421, 1453, 1491, 1493, 1498, 1499, 1500] {
        let scan = Path { outward: limit, inward: limit, ..Path::default() }.scan(|_| {}).await;
        assert_eq!((scan.mtu(), scan.exact()), (Some(limit), true));
    }
    let jumbo =
        Path { interface: 9000, outward: 1500, inward: 1500, tcp: Ok(8960), ..Path::default() }.scan(|_| {}).await;
    assert_eq!((jumbo.mtu(), jumbo.exact()), (Some(1500), true));
}

#[tokio::test]
async fn a_router_that_reports_the_limit_saves_most_of_the_search() {
    let scan = Path { reports: Some(1420), ..Path::default() }.scan(|request| request.port = None).await;
    assert_eq!(scan.ping.probes.keys().copied().collect::<Vec<_>>(), [1280, 1420, 1421, 1500]);
    assert_eq!(scan.icmp.received, Some((Some(1420), Some(ROUTER[1]))));
    assert_eq!(scan.mtu(), Some(1420));
    assert_silent_about(&scan, "Black hole");
    assert_eq!(scan.tcp_out.note.as_deref(), Some("not measured: TCP is off or has no port"));
}

/// As Linux does it: once a router has reported its MTU, TCP sends nothing
/// larger.
struct Reported {
    limits: Vec<u32>,
    learned: u32,
}

#[async_trait]
impl Prober for Reported {
    async fn ping(&mut self, _: u32, _: Option<u8>, _: Duration) -> Echo {
        Echo::Silence
    }

    async fn handshake(&mut self, _: Duration) -> Result<Handshake, NoConnection> {
        Ok(Handshake { mss: self.learned - 40, rtt: RTT })
    }

    async fn send_segment(&mut self, size: u32, _: Duration) -> Segment {
        let sent = size.min(self.learned);
        match self.limits.iter().find(|limit| sent > **limit) {
            Some(limit) => {
                self.learned = *limit;
                Segment::TooBig { mtu: *limit }
            }
            None if sent < size => Segment::Limited(sent),
            None => Segment::Acknowledged { rtt: RTT, retransmitted: 0 },
        }
    }

    async fn receive_segments(&mut self, _: u32, _: &[u8], _: Duration) -> Response {
        Response::Unsupported
    }

    async fn pause(&mut self, _: Duration) {}
}

async fn scan_with_reports(limits: &[u32]) -> Scan {
    let prober = Reported { limits: limits.to_vec(), learned: 1500 };
    scan_with(Box::new(prober), 1500, |request| request.ping = false).await
}

#[tokio::test]
async fn a_reported_limit_is_exact_with_tcp_alone() {
    let scan = scan_with_reports(&[1450]).await;
    assert_eq!((scan.mtu(), scan.exact()), (Some(1450), true));
    assert_eq!(titles(&scan), ["1450 is a common MTU"]);
}

#[tokio::test]
async fn the_narrowest_of_several_reports_counts() {
    let scan = scan_with_reports(&[1450, 1400]).await;
    assert_eq!((scan.mtu(), scan.exact(), scan.icmp.received), (Some(1400), true, Some((Some(1400), None))));
    assert_silent_about(&scan, "A router states");
}

#[tokio::test]
async fn a_wrong_report_is_not_believed() {
    let scan = Path { reports: Some(1492), ..Path::default() }.scan(|_| {}).await;
    assert_eq!((scan.mtu(), scan.exact()), (Some(1420), true));
    assert_says(&scan, "A router states a wrong MTU");
}

#[tokio::test]
async fn loss_is_not_taken_for_a_limit() {
    for loses in 3..12 {
        let path = Path { loses: Some(loses), outward: 1492, inward: 1492, ..Path::default() };
        let scan = path.scan(|_| {}).await;
        assert_eq!((scan.mtu(), scan.exact()), (Some(1492), true), "every {loses}th is lost");
        assert_says(&scan, "packet loss, also for small packets");
        assert_says(&scan, "The limit isn't certain");
        assert!(!scan.changed);
    }
}

#[tokio::test]
async fn nothing_is_wrong_without_a_limit() {
    let scan = Path { outward: 1500, inward: 1500, ..Path::default() }.scan(|_| {}).await;
    assert_eq!((scan.mtu(), scan.exact(), &scan.limit), (Some(1500), true, &None));
    assert_eq!(titles(&scan), ["Nothing on the path is narrower than this computer"]);

    // A loopback interface has an MTU that no packet can use.
    let path = Path { interface: 65_536, outward: 65_536, ..Path::default() };
    let scan = path.scan(|request| (request.largest, request.port) = (Some(LARGEST), None)).await;
    assert_eq!((scan.mtu(), scan.exact()), (Some(65_535), true));
    assert_eq!(titles(&scan), ["Nothing on the path is narrower than this computer"]);
}

#[tokio::test]
async fn tcp_is_enough_if_pings_are_not_answered() {
    let scan = Path { pings: false, ..Path::default() }.scan(|_| {}).await;
    assert_eq!((scan.mtu(), scan.exact(), scan.end.unwrap().0), (Some(1420), true, End::Finished));
    assert_says(&scan, "Pings are not answered");
    // That isn't packet loss.
    assert_silent_about(&scan, "packet loss");

    // The target allows no larger segments, so nobody knows about 1421.
    let scan = Path { pings: false, inward: 1500, tcp: Ok(1380), ..Path::default() }.scan(|_| {}).await;
    assert_eq!((scan.mtu(), scan.exact(), scan.mss), (Some(1420), false, Some((1380, false))));
    assert_says(&scan, "The path may carry more");
}

#[tokio::test]
async fn a_small_enough_mss_is_no_problem() {
    let scan = Path { tcp: Ok(1380), ..Path::default() }.scan(|_| {}).await;
    assert_eq!((scan.mtu(), scan.exact()), (Some(1420), true));
    assert_says(&scan, "The MSS fits the path");
    let messages = scan.messages();
    let hole = messages.iter().find(|m| m.title.contains("Black hole")).unwrap();
    assert!(hole.text.contains("aren't affected"), "{}", hole.text);
}

#[tokio::test]
async fn the_directions_are_told_apart() {
    let scan = Path { outward: 1500, inward: 1400, ..Path::default() }.scan(|_| {}).await;
    assert_eq!((scan.outward(), scan.inward_limit(), scan.mtu()), (Some(1500), Some(1400), Some(1400)));
    assert!(scan.exact());
    assert_says(&scan, "The directions differ");
}

/// After some requests, the target stops replying to them, or nothing gets there
/// any more.
struct Outage {
    path: Path,
    replies: u32,
    complete: bool,
}

#[async_trait]
impl Prober for Outage {
    async fn ping(&mut self, size: u32, ttl: Option<u8>, wait: Duration) -> Echo {
        self.path.ping(size, ttl, wait).await
    }

    async fn handshake(&mut self, wait: Duration) -> Result<Handshake, NoConnection> {
        self.path.handshake(wait).await
    }

    async fn send_segment(&mut self, size: u32, wait: Duration) -> Segment {
        if self.complete && self.replies == 0 {
            return Segment::Silence { retransmitted: 2 };
        }
        self.path.send_segment(size, wait).await
    }

    async fn receive_segments(&mut self, size: u32, request: &[u8], wait: Duration) -> Response {
        if self.replies == 0 {
            return Response::Data { bytes: 0, largest: 0, allowed: size, rtt: RTT };
        }
        self.replies -= 1;
        self.path.receive_segments(size, request, wait).await
    }

    async fn pause(&mut self, _: Duration) {}
}

#[tokio::test]
async fn an_outage_is_not_taken_for_a_limit() {
    for (complete, title) in [(false, "The target stopped answering"), (true, "Even small packets got lost")] {
        let scan = async |inward, replies| {
            let path = Path { outward: 1500, inward, ..Path::default() };
            scan_with(Box::new(Outage { path, replies, complete }), 1500, |_| {}).await
        };
        let says = |scan: &Scan| {
            let messages = scan.messages();
            assert!(messages.iter().any(|m| m.title == title || m.text.contains(title)), "{messages:#?}");
        };
        // Right at the start: nothing is known about the way back.
        let early = scan(1500, 1).await;
        assert_eq!((early.mtu(), early.exact(), early.tcp_in.too_big), (Some(1500), true, None));
        says(&early);
        assert_silent_about(&early, "Black hole");

        // At any time, no wrong limit is claimed.
        let mut ranges = 0;
        for replies in 1..30 {
            let scan = scan(1433, replies).await;
            let (mtu, exact) = (scan.mtu().unwrap(), scan.exact());
            assert!(if exact { mtu == 1433 || mtu == 1500 } else { mtu <= 1433 }, "{replies}: {mtu}");
            if exact {
                continue;
            }
            ranges += 1;
            assert!(scan.upper().unwrap() > 1433);
            says(&scan);
            assert_says(&scan, "The result isn't exact");
            for title in ["Black hole", "The directions differ", "The MSS doesn't fit", "may carry more"] {
                assert_silent_about(&scan, title);
            }
        }
        assert!(ranges > 2);
    }
}

#[tokio::test]
async fn a_target_that_sends_little_shows_nothing_about_the_way_back() {
    for response in [0, 99] {
        let scan = Path { response, inward: 1400, ..Path::default() }.scan(|_| {}).await;
        assert!(scan.tcp_in.passed.is_none() && scan.tcp_in.note.as_ref().unwrap().starts_with("not measured"));
        assert_eq!(scan.mtu(), Some(1420));
    }
}

#[tokio::test]
async fn without_any_answer_there_is_no_result() {
    for (tcp, title) in [
        (NoConnection::Refused(RTT), "Port 443 is closed"),
        (NoConnection::Silence, "Port 443 doesn't answer"),
        (NoConnection::Failed("no route".to_owned()), "No connection to port 443"),
    ] {
        let scan = Path { pings: false, tcp: Err(tcp), ..Path::default() }.scan(|_| {}).await;
        assert_eq!((scan.mtu(), scan.end.unwrap().0), (None, End::Failed));
        assert_says(&scan, title);
        assert_says(&scan, "Pings are not answered");
    }
}

#[tokio::test]
async fn a_path_that_changes_is_measured_again() {
    // While the size above the old limit is being tried.
    let scan = Path { changes: Some((32, 1380)), ..Path::default() }.scan(|request| request.port = None).await;
    assert_eq!((scan.mtu(), scan.exact(), scan.changed), (Some(1380), true, true));
    assert_says(&scan, "The path changed during the scan");
}

#[tokio::test]
async fn narrow_paths_and_small_sizes_work() {
    let scan = Path { outward: 1000, inward: 1000, ..Path::default() }.scan(|request| request.port = None).await;
    assert_eq!((scan.base, scan.mtu(), scan.exact()), (576, Some(1000), true));
    assert_says(&scan, "Pings of 1280 bytes don't pass");

    // The same with TCP alone, whether a router reports the limit or not.
    let silent = Path { outward: 1000, inward: 1000, pings: false, ..Path::default() }.scan(|_| {}).await;
    for scan in [silent, scan_with_reports(&[1000]).await] {
        assert_eq!((scan.base, scan.mtu(), scan.exact()), (576, Some(1000), true));
        assert_says(&scan, "TCP segments of 1280 bytes don't pass");
    }
    let scan = Path { outward: 500, pings: false, ..Path::default() }.scan(|_| {}).await;
    assert_eq!((scan.base, scan.mtu(), scan.end.unwrap().0), (1280, None, End::Failed));

    for port in [Some(443), None] {
        let scan = Path::default().scan(|request| (request.largest, request.port) = (Some(1000), port)).await;
        assert_eq!((scan.mtu(), scan.exact()), (Some(1000), false));
        let messages = scan.messages();
        let more = messages.iter().find(|message| message.title == "The path may carry more").unwrap();
        assert!(more.text.contains("no more than 1000 bytes were to be tried"), "{}", more.text);
        assert_eq!(scan.base, 1000);
        assert_silent_about(&scan, "bytes don't pass");
    }
    let lossy = Path { loses: Some(5), ..Path::default() };
    let scan = lossy.scan(|request| (request.largest, request.port) = (Some(1000), None)).await;
    let messages = scan.messages();
    let loss = messages.iter().find(|message| message.title.contains("packet loss")).unwrap();
    assert!(loss.text.contains("pings of 1000 bytes"), "{}", loss.text);
}

#[tokio::test]
async fn silent_routers_do_not_stop_the_search_for_the_hop() {
    // Nobody reports the end of a TTL for packets that are too big.
    let scan = Path { limit_after: 0, ..Path::default() }.scan(|request| request.port = None).await;
    assert_eq!(scan.limit, Some(Limit { after: None, before: 1, before_is_target: false }));
    let scan = Path { limit_after: 3, ..Path::default() }.scan(|request| request.port = None).await;
    assert_says(&scan, "The limit is between hop 3 (192.0.2.3) and the target");
}

#[test]
fn the_host_header_is_valid() {
    for (target, host) in [
        ("example.com", "example.com"),
        ("192.0.2.1", "192.0.2.1"),
        ("2001:db8::1", "[2001:db8::1]"),
        ("fe80::1%eth0", "[fe80::1]"),
    ] {
        assert_eq!(scanner::host_header(target), host);
    }
}

#[test]
fn the_statistics_are_right() {
    let mut baseline = Baseline::default();
    for rtt in [10, 20, 30] {
        baseline.add(Some(Duration::from_millis(rtt)));
    }
    baseline.add(None);
    assert!((baseline.mean - 0.02).abs() < 1e-9 && (baseline.deviation - 0.008_164_966).abs() < 1e-6, "{baseline:?}");
    assert_eq!((baseline.fastest, baseline.slowest, baseline.loss()), (0.01, 0.03, 0.25));
    assert!(!baseline.unsteady());
    for _ in 0..3 {
        baseline.add(Some(Duration::from_millis(200)));
    }
    assert!(baseline.unsteady());
}

/// Real sockets, to this computer.
#[cfg(any(target_os = "linux", windows))]
#[tokio::test]
async fn this_computer_can_be_scanned() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0; 4096];
                if stream.read(&mut buffer).await.is_ok_and(|_| buffer.starts_with(&[22])) {
                    let _ = stream.write_all(&[0; 20_000]).await;
                }
                while stream.read(&mut buffer).await.is_ok_and(|length| length > 0) {}
            });
        }
    });
    let request = ScanRequest {
        target: "127.0.0.1".to_owned(),
        family: Family::V4,
        port: Some(port),
        ping: true,
        find_hop: true,
        largest: Some(4000),
        dns_servers: Vec::new(),
    };
    let (tx, rx) = mpsc::unbounded_channel();
    let state = MtuState::default();
    let worker = tokio::spawn(mtu_worker(rx, state.clone(), mpsc::channel(1).0));
    tx.send(MtuCommand::Start(request)).unwrap();
    drop(tx);
    let started = Instant::now();
    let scan = loop {
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(started.elapsed() < Duration::from_secs(60), "{:#?}", state.snapshot());
        if let Some(scan) = state.snapshot().filter(|scan| scan.end.is_some()) {
            break scan;
        }
    };
    worker.await.unwrap();
    println!("{scan:#?}");
    assert_eq!((scan.end.unwrap().0, scan.tcp_out.passed), (End::Finished, Some(4000)));
    // Pings may be forbidden here.
    assert!(scan.ping.note.is_some() || scan.ping.passed == Some(4000));
    #[cfg(target_os = "linux")]
    assert_eq!(scan.tcp_in.passed, Some(4000));
}

/// The far end of a cable drops what is larger than its own MTU, without a
/// word.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_real_black_hole_is_measured() {
    use crate::net::l2_engine::veth_tests::{Cable, ip, network};
    use std::os::fd::AsRawFd;
    let net = network(24);
    let Some(cable) = Cable::new("mtu", &format!("{net}.1/24"), Some(&format!("{net}.2/24"))) else { return };
    let namespace = cable.namespace.clone().unwrap();
    assert!(ip(&format!("-n {namespace} link set {} mtu 1400", cable.far)));
    // The socket stays in the namespace where it was opened.
    let listener = std::thread::spawn(move || {
        let namespace = std::fs::File::open(format!("/run/netns/{namespace}")).unwrap();
        assert_eq!(unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) }, 0);
        std::net::TcpListener::bind("0.0.0.0:443").unwrap()
    });
    let _listener = listener.join().unwrap();

    let request = ScanRequest {
        target: format!("{net}.2"),
        family: Family::Any,
        port: Some(443),
        ping: true,
        find_hop: false,
        largest: None,
        dns_servers: Vec::new(),
    };
    let state = MtuState::default();
    state.set(Scan::new(request.clone()));
    run(request, state.clone(), mpsc::channel(1).0).await;
    let scan = state.snapshot().unwrap();
    // veth lets a VLAN tag through on top of the MTU, even if there is none.
    let passed = scan.ping.passed.unwrap();
    assert!((1400..=1404).contains(&passed) && scan.ping.too_big == Some(passed + 1), "{scan:#?}");
    assert!(scan.icmp.silent && scan.icmp.received.is_none());
    assert_eq!((scan.interface.unwrap().1, scan.mss, scan.tcp_out.passed), (1500, Some((1360, false)), Some(1400)));
}

#[tokio::test]
async fn a_scan_can_be_stopped_and_problems_with_the_target_are_told() {
    let request = |target: &str, family| ScanRequest {
        target: target.to_owned(),
        family,
        port: None,
        ping: true,
        find_hop: false,
        largest: None,
        dns_servers: Vec::new(),
    };
    let (dns, mut lookups) = mpsc::channel(4);
    let (tx, rx) = mpsc::unbounded_channel();
    let state = MtuState::default();
    tokio::spawn(mtu_worker(rx, state.clone(), dns));

    let answer = async |lookups: &mut mpsc::Receiver<DnsCommand>, with: Result<Vec<IpAddr>, String>| {
        let Some(DnsCommand::Resolve { respond_to, name, .. }) = lookups.recv().await else { panic!("no lookup") };
        assert_eq!(name, "host.test");
        respond_to.send(with).unwrap();
        while state.snapshot().unwrap().end.is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        titles(&state.snapshot().unwrap())
    };

    tx.send(MtuCommand::Start(request("host.test", Family::Any))).unwrap();
    assert_eq!(answer(&mut lookups, Err("NXDOMAIN".to_owned())).await, ["The name can't be looked up"]);
    let text = |state: &MtuState| state.snapshot().unwrap().problems[0].text.clone();
    assert_eq!(text(&state), "host.test: NXDOMAIN");
    tx.send(MtuCommand::Start(request("host.test", Family::Any))).unwrap();
    answer(&mut lookups, Err("'host.test' does not exist".to_owned())).await;
    assert_eq!(text(&state), "'host.test' does not exist");
    tx.send(MtuCommand::Start(request("host.test", Family::V6))).unwrap();
    assert_eq!(answer(&mut lookups, Ok(vec![ip(1)])).await, ["No address of this kind"]);

    // Stopped during the lookup.
    tx.send(MtuCommand::Start(request("host.test", Family::Any))).unwrap();
    let _lookup = lookups.recv().await.unwrap();
    assert!(state.snapshot().unwrap().end.is_none());
    tx.send(MtuCommand::Stop).unwrap();
    while state.snapshot().unwrap().end.is_none() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(state.snapshot().unwrap().end.unwrap().0, End::Stopped);
}
