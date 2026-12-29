mod backend;
pub(crate) mod dhcp;
mod dhcp_sniffer;
pub(crate) mod dhcpv6;
pub(crate) mod dhcp_state;
pub(crate) mod dns;
pub(crate) mod dns_history;
pub(crate) mod dns_ping;
pub(crate) mod dns_query;
pub(crate) mod history;
pub(crate) mod http_ping;
mod l2_engine;
mod l2_frame;
pub(crate) mod l2_helper;
pub(crate) mod l2_ipc;
pub(crate) mod l2_manager;
pub(crate) mod l2_pinger;
pub(crate) mod l2;
pub(crate) mod scope;
pub(crate) mod tls;
mod windows_elevate;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use surge_ping::{Client, Config, PingIdentifier, ICMP};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use dns_ping::DnsBackend;
use http_ping::HttpBackend;
use backend::{IcmpSocketBackend, PingBackend, TcpConnectBackend, UdpProbeBackend};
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
pub async fn ping_worker(mut rx: mpsc::Receiver<WorkerCommand>, state: SharedState) {
    // One long-lived client per address family, used to build `IcmpSocketBackend`s.
    let client_v4 = match Client::new(&Config::builder().kind(ICMP::V4).build()) {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!(
                "Failed to open ICMPv4 socket (try running with elevated privileges): {e}"
            );
            return;
        }
    };
    let client_v6 = match Client::new(&Config::builder().kind(ICMP::V6).build()) {
        Ok(c) => Some(Arc::new(c)),
        Err(e) => {
            eprintln!("Failed to open ICMPv6 socket - IPv6 targets will report errors: {e}");
            None
        }
    };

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
                        match IcmpSocketBackend::new(
                            target,
                            request.scope,
                            PingIdentifier(ident),
                            *payload_size,
                            &client_v4,
                            client_v6.as_deref(),
                        )
                            .await
                        {
                            Ok(b) => Box::new(b),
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