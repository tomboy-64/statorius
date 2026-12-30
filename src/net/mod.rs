mod backend;
pub(crate) mod dhcp;
mod dhcp_sniffer;
pub(crate) mod dhcpv6;
pub(crate) mod dhcp_state;
pub(crate) mod dns;
pub(crate) mod dns_history;
pub(crate) mod dns_ping;
pub(crate) mod dns_query;
pub(crate) mod dns_server;
#[cfg(target_os = "linux")]
mod echo_socket;
pub(crate) mod gateway;
pub(crate) mod history;
pub(crate) mod http_ping;
mod l2_engine;
mod l2_frame;
pub(crate) mod l2_helper;
pub(crate) mod l2_ipc;
pub(crate) mod l2_manager;
pub(crate) mod l2_pinger;
pub(crate) mod l2;
mod raw_echo;
pub(crate) mod scope;
pub(crate) mod tls;
mod windows_elevate;
#[cfg(target_os = "linux")]
mod privileges;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use dns_ping::DnsBackend;
use http_ping::HttpBackend;
use raw_echo::RawEchoSocket;
use backend::{IcmpClient, IcmpSocketBackend, PingBackend, TcpConnectBackend, UdpProbeBackend};
use crate::state::{PingKey, PingMethod, PingResult, SharedState, WorkerCommand};

/// Delay between successive pings to the same target once its continuous loop
/// is running - mirrors the classic `ping` utility's 1-second cadence.
const PING_INTERVAL: Duration = Duration::from_secs(1);

/// Granularity at which a target's loop re-checks its stop flag while waiting
/// out `PING_INTERVAL`, so pressing "Stop" feels close to instant.
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Everything needed to control one pinger's in-flight continuous-ping task.
struct TargetHandle {
    stop_flag: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

/// The dispatcher loop. Receives Start/Stop/Delete commands from the UI and
/// maintains one continuous-ping task per target, writing every result
/// straight into `state` - there is no results channel back to the UI;
/// `SharedState` is the single source of truth.
pub async fn ping_worker(rx: mpsc::UnboundedReceiver<WorkerCommand>, state: SharedState) {
    run_worker(rx, state, IcmpClients::open()).await;
}

/// One long-lived ICMP client per address family, used to build
/// `IcmpSocketBackend`s. A socket the system refuses keeps its reason, which
/// ICMP pingers of that family then show; every other kind of pinger works
/// without it.
struct IcmpClients {
    v4: Result<IcmpClient, String>,
    v6: Result<IcmpClient, String>,
}

impl IcmpClients {
    fn open() -> Self {
        let open = |ipv6, name| {
            #[cfg(target_os = "linux")]
            if let Ok(socket) = echo_socket::EchoSocket::open(ipv6) {
                return Ok(IcmpClient::Unprivileged(socket));
            }
            RawEchoSocket::open(ipv6)
                .map(IcmpClient::Raw)
                .map_err(|e| format!("The system refused an {name} socket: {e}"))
        };
        Self { v4: open(false, "ICMP"), v6: open(true, "ICMPv6") }
    }

    fn for_target(&self, target: IpAddr) -> Result<&IcmpClient, String> {
        let client = if target.is_ipv6() { &self.v6 } else { &self.v4 };
        client.as_ref().map_err(Clone::clone)
    }
}

async fn run_worker(
    mut rx: mpsc::UnboundedReceiver<WorkerCommand>,
    state: SharedState,
    icmp: IcmpClients,
) {
    let mut handles: HashMap<PingKey, TargetHandle> = HashMap::new();

    // Each continuous-ping loop needs a locally-unique ICMP identifier for its
    // whole lifetime.
    let mut next_ident: u16 = 1;

    while let Some(command) = rx.recv().await {
        match command {
            WorkerCommand::Start(request) => {
                let target = request.target;
                // One loop per `PingKey`: the same address
                // can run ICMP, TCP, UDP, HTTP and DNS side by side.
                let key = request.method.key(target, request.scope);

                // Re-starting an already-running pinger (same key) replaces
                // its loop outright. We abort the old task AND await its actual
                // termination before spawning the replacement - otherwise a
                // straggling in-flight ping from the old generation can race
                // the new one to call `record_result`, landing a stale
                // sample out of order.
                if let Some(old) = handles.remove(&key) {
                    old.stop_flag.store(true, Ordering::Relaxed);
                    old.task.abort();
                    let _ = old.task.await;
                }

                state.ensure_target(
                    target,
                    request.scope,
                    request.method.clone(),
                    request.count,
                    request.label.clone(),
                );
                state.set_running(&key, true);

                let ident = next_ident;
                next_ident = next_ident.wrapping_add(1);

                // Build the backend up front (this is the one and only place
                // that maps a `PingMethod` to a concrete `PingBackend` impl -
                // a new method adds one match arm here and nothing else in
                // this file changes).
                let backend: Box<dyn PingBackend> = match &request.method {
                    PingMethod::Icmp { payload_size } => {
                        match icmp.for_target(target) {
                            Ok(client) => {
                                Box::new(IcmpSocketBackend::new(request.scope, ident, *payload_size, client))
                            }
                            Err(msg) => {
                                state.record_result(&key, PingResult::Error(msg));
                                state.set_running(&key, false);
                                continue;
                            }
                        }
                    }
                    PingMethod::Tcp { port } => Box::new(TcpConnectBackend::new(*port, request.scope)),
                    PingMethod::Udp { port } => Box::new(UdpProbeBackend::new(*port, request.scope)),
                    PingMethod::Http { port, request: http } => {
                        Box::new(HttpBackend::new(*port, request.scope, (**http).clone()))
                    }
                    PingMethod::Dns { port, query } => {
                        Box::new(DnsBackend::new(*port, request.scope, (**query).clone()))
                    }
                };

                let stop_flag = Arc::new(AtomicBool::new(false));
                let task_stop_flag = stop_flag.clone();
                let task_state = state.clone();
                let count = request.count;

                let task_key = key.clone();
                let task = tokio::spawn(async move {
                    run_continuous_ping(task_key, backend, task_state, task_stop_flag, count).await;
                });

                handles.insert(key, TargetHandle { stop_flag, task });
            }

            WorkerCommand::Stop(key) => {
                // Graceful: just raise the flag and let the loop wind down on
                // its own after finishing whatever ping is currently in
                // flight, then drop (detach) the handle. No `.abort()` here
                // on purpose.
                if let Some(handle) = handles.remove(&key) {
                    handle.stop_flag.store(true, Ordering::Relaxed);
                }
                state.set_running(&key, false);
            }

            WorkerCommand::Delete(key) => {
                if let Some(handle) = handles.remove(&key) {
                    handle.stop_flag.store(true, Ordering::Relaxed);
                    handle.task.abort();
                    let _ = handle.task.await;
                }
                state.remove(&key);
            }
        }
    }
}

/// Runs one target's continuous ping loop until `stop_flag` is raised, or
/// (if `count` is `Some`) until that many attempts have completed - ping,
/// record the result, wait out `PING_INTERVAL` (checking `stop_flag`
/// periodically), repeat. Entirely backend-agnostic - it doesn't know or care
/// whether `backend` is an ICMP/TCP/UDP/HTTP/DNS socket or a raw-L2 impl.
async fn run_continuous_ping(
    key: PingKey,
    mut backend: Box<dyn PingBackend>,
    state: SharedState,
    stop_flag: Arc<AtomicBool>,
    count: Option<u32>,
) {
    let target = key.target;
    let mut seq: u16 = 0;
    let mut completed: u32 = 0;

    while !stop_flag.load(Ordering::Relaxed) {
        let result = backend.ping_once(target, seq).await;
        seq = seq.wrapping_add(1);

        // Don't record a straggling result for a loop that's already been
        // told to stop.
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }
        if let Some(cert) = backend.take_certificate() {
            state.record_certificate(&key, cert);
        }
        state.record_result(&key, result);
        completed += 1;

        if count.is_some_and(|limit| completed >= limit) {
            // Ran out its count on its own, same end state as a manual
            // Stop - the ▶ button resumes it for another `count`-sized run
            // rather than defaulting back to unlimited (see `PingEntry`).
            state.set_running(&key, false);
            break;
        }

        interruptible_sleep(PING_INTERVAL, &stop_flag).await;
    }
}

/// Sleep for `duration`, but wake up early (in `STOP_POLL_INTERVAL` steps) if
/// `stop_flag` gets set.
async fn interruptible_sleep(duration: Duration, stop_flag: &AtomicBool) {
    let mut remaining = duration;
    while remaining > Duration::ZERO {
        if stop_flag.load(Ordering::Relaxed) {
            return;
        }
        let step = remaining.min(STOP_POLL_INTERVAL);
        tokio::time::sleep(step).await;
        remaining = remaining.saturating_sub(step);
    }
}

/// Whether a test has to fail instead of skipping itself if this computer
/// can't run it: the Windows runner of the release workflow is an
/// administrator and has a network.
#[cfg(test)]
pub(crate) fn on_windows_runner() -> bool {
    cfg!(windows) && std::env::var_os("GITHUB_ACTIONS").is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{PingEntry, PingRequest};

    fn start(target: IpAddr, method: PingMethod) -> WorkerCommand {
        WorkerCommand::Start(PingRequest { target, scope: 0, method, count: Some(1), label: None })
    }

    fn no_icmp() -> IcmpClients {
        IcmpClients { v4: Err("no ICMP here".to_owned()), v6: Err("no ICMPv6 here".to_owned()) }
    }

    /// Waits until `done` holds for the rows, for at most five seconds.
    async fn rows_when(state: &SharedState, done: impl Fn(&[PingEntry]) -> bool) -> Vec<PingEntry> {
        for _ in 0..100 {
            let rows = state.snapshot();
            if done(&rows) {
                return rows;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        state.snapshot()
    }

    #[tokio::test]
    async fn without_icmp_sockets_the_other_pings_still_work() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = SharedState::new();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(run_worker(rx, state.clone(), no_icmp()));

        let icmp = PingMethod::Icmp { payload_size: 56 };
        tx.send(start("127.0.0.1".parse().unwrap(), icmp.clone())).unwrap();
        tx.send(start("::1".parse().unwrap(), icmp)).unwrap();
        tx.send(start("127.0.0.1".parse().unwrap(), PingMethod::Tcp { port })).unwrap();

        let rows = rows_when(&state, |r| r.len() == 3 && r.iter().all(|e| e.attempts == 1)).await;
        assert_eq!(rows.len(), 3);
        for row in rows {
            match (&row.method, &row.last_result) {
                (PingMethod::Tcp { .. }, Some(PingResult::Success(_))) => {}
                (PingMethod::Icmp { .. }, Some(PingResult::Error(e))) => {
                    let reason = if row.target.is_ipv6() { "no ICMPv6 here" } else { "no ICMP here" };
                    assert_eq!(e, reason);
                    assert!(!row.running);
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// The whole way from the command of the Ping tab to its row, with the
    /// sockets of this system. 3000 bytes don't fit into one packet of most
    /// networks, nor into the buffer `surge_ping` reads replies with.
    #[tokio::test]
    async fn icmp_pings_with_small_and_large_payloads_are_answered() {
        let clients = IcmpClients::open();
        let mut targets: Vec<IpAddr> = Vec::new();
        for (target, client) in [("127.0.0.1", &clients.v4), ("::1", &clients.v6)] {
            if std::net::UdpSocket::bind((target, 0)).is_err() {
                eprintln!("skipped: no {target}");
                continue;
            }
            match client {
                Ok(_) => targets.push(target.parse().unwrap()),
                Err(e) => {
                    assert!(!on_windows_runner(), "{e}");
                    eprintln!("skipped: {e}");
                }
            }
        }
        let state = SharedState::new();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(run_worker(rx, state.clone(), clients));
        for target in targets {
            for payload_size in [56, 3000] {
                let method = PingMethod::Icmp { payload_size };
                let key = method.key(target, 0);
                // The sizes share a row, so one has to be over before the next.
                tx.send(start(target, method)).unwrap();
                let rows = rows_when(&state, |r| r.iter().any(|e| e.attempts == 1 && !e.running)).await;
                assert_eq!(rows.len(), 1, "{target}, {payload_size} bytes");
                assert!(
                    matches!(rows[0].last_result, Some(PingResult::Success(_))),
                    "{target}, {payload_size} bytes: {:?}",
                    rows[0].last_result
                );
                tx.send(WorkerCommand::Delete(key)).unwrap();
                assert!(rows_when(&state, |r| r.is_empty()).await.is_empty());
            }
        }
    }

    /// The largest sweep the Ping tab allows, queued before the worker gets
    /// to run at all.
    #[tokio::test]
    async fn every_host_of_a_large_sweep_is_started() {
        let state = SharedState::new();
        let (tx, rx) = mpsc::unbounded_channel();
        for i in 1..=510u32 {
            let target = IpAddr::V4(std::net::Ipv4Addr::from(0x7f01_0000 + i));
            tx.send(start(target, PingMethod::Icmp { payload_size: 56 })).unwrap();
        }
        tokio::spawn(run_worker(rx, state.clone(), no_icmp()));
        assert_eq!(rows_when(&state, |r| r.len() == 510).await.len(), 510);
    }

    /// A worker with a TCP listener to ping, and the key of that pinger.
    async fn tcp_setup() -> (tokio::net::TcpListener, PingMethod, PingKey, SharedState, mpsc::UnboundedSender<WorkerCommand>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let method = PingMethod::Tcp { port: listener.local_addr().unwrap().port() };
        let key = method.key("127.0.0.1".parse().unwrap(), 0);
        let state = SharedState::new();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(run_worker(rx, state.clone(), no_icmp()));
        (listener, method, key, state, tx)
    }

    fn request(method: &PingMethod, count: Option<u32>) -> WorkerCommand {
        WorkerCommand::Start(PingRequest {
            target: "127.0.0.1".parse().unwrap(),
            scope: 0,
            method: method.clone(),
            count,
            label: None,
        })
    }

    #[tokio::test]
    async fn a_count_ends_the_pinger_and_a_restart_continues_its_row() {
        let (_listener, method, _, state, tx) = tcp_setup().await;
        tx.send(request(&method, Some(2))).unwrap();
        let rows = rows_when(&state, |r| r.iter().any(|e| !e.running)).await;
        assert_eq!((rows[0].attempts, rows[0].successes, rows[0].running), (2, 2, false));

        tx.send(request(&method, Some(1))).unwrap();
        let rows = rows_when(&state, |r| r[0].attempts == 3 && !r[0].running).await;
        assert_eq!((rows.len(), rows[0].attempts, rows[0].running), (1, 3, false));
    }

    #[tokio::test]
    async fn stop_keeps_the_row_and_ends_the_pings() {
        let (_listener, method, key, state, tx) = tcp_setup().await;
        tx.send(request(&method, None)).unwrap();
        rows_when(&state, |r| r.iter().any(|e| e.attempts >= 1)).await;
        tx.send(WorkerCommand::Stop(key)).unwrap();
        let stopped = rows_when(&state, |r| !r[0].running).await[0].clone();
        assert!(!stopped.running);
        tokio::time::sleep(PING_INTERVAL + Duration::from_millis(300)).await;
        let rows = state.snapshot();
        assert_eq!((rows.len(), rows[0].attempts, rows[0].running), (1, stopped.attempts, false));
    }

    /// The first ping is still waiting for an answer when the second one is
    /// sent.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_icmp_pinger_can_be_stopped_and_started_again_at_once() {
        use l2_engine::veth_tests::{Cable, ip, network};
        let net = network(8);
        let Some(cable) = Cable::new("w", &format!("{net}.1/24"), None) else { return };
        assert!(ip(&format!("neigh add {net}.77 lladdr 02:00:00:00:09:99 dev {}", cable.near)));
        let state = SharedState::new();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(ping_worker(rx, state.clone()));
        let command = start(format!("{net}.77").parse().unwrap(), PingMethod::Icmp { payload_size: 56 });
        let WorkerCommand::Start(request) = &command else { unreachable!() };
        let key = request.method.key(request.target, 0);
        for next in [command.clone(), WorkerCommand::Stop(key), command] {
            tx.send(next).unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let row = rows_when(&state, |r| r[0].attempts == 1).await[0].clone();
        assert!(matches!(row.last_result, Some(PingResult::Timeout)), "{:?}", row.last_result);
    }

    #[tokio::test]
    async fn a_deleted_row_does_not_come_back() {
        let (_listener, method, key, state, tx) = tcp_setup().await;
        tx.send(request(&method, None)).unwrap();
        rows_when(&state, |r| r.iter().any(|e| e.attempts >= 1)).await;
        tx.send(WorkerCommand::Delete(key)).unwrap();
        assert!(rows_when(&state, |r| r.is_empty()).await.is_empty());
        tokio::time::sleep(PING_INTERVAL + Duration::from_millis(300)).await;
        assert!(state.snapshot().is_empty());
    }

    /// A restart while a pinger is running replaces its loop: two of them
    /// would record twice as many attempts.
    #[tokio::test]
    async fn restarting_a_running_pinger_does_not_double_it() {
        let (_listener, method, _, state, tx) = tcp_setup().await;
        tx.send(request(&method, None)).unwrap();
        rows_when(&state, |r| r.iter().any(|e| e.attempts >= 1)).await;
        tx.send(request(&method, Some(2))).unwrap();
        rows_when(&state, |r| !r[0].running).await;
        tokio::time::sleep(PING_INTERVAL + Duration::from_millis(300)).await;
        let rows = state.snapshot();
        assert_eq!((rows.len(), rows[0].attempts, rows[0].running), (1, 3, false));
    }
}
