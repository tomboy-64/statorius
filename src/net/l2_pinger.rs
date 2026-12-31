//! The "L2 Pingers" feature: a list of (source IP, target) pairs pinged
//! over raw Ethernet frames (via `l2_manager`/`l2_engine`), each with its
//! own VLAN, target IP/prefix, source IP, per-ping timeout, and method
//! (full ICMP echo, or a bare ARP/NDP exchange - see `L2PingMethod`). Every
//! round checks the *source* IP for duplicateness first (not the target -
//! see the explanation given alongside this feature) before actually
//! pinging, then sleeps a second before the next round.
//!
//! Mirrors `state::SharedState`/`net::ping_worker`'s shape on purpose:
//! `L2PingerState` is the shared, lock-protected snapshot the UI reads every
//! frame; `L2PingerCommand` is what the UI sends in. Two differences from
//! the plain ping list: every round goes through `l2_manager`'s
//! `L2JobRequest` channel (which relays into `l2_engine`'s single-threaded
//! job queue - "never more than one ping in flight" falls out of that queue
//! being processed one job at a time, globally, across every L2 target at
//! once, rather than something this file enforces itself); and entries are
//! keyed by `L2PingerKey` rather than just `target`, since the same
//! target might reasonably be tested from more than one candidate source
//! address.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use super::history::History;
use super::l2_ipc::{L2DuplicateOutcomeWire, L2Neighbor, L2PingOutcomeWire};
use super::l2_manager::{L2JobRequest, L2Status, SharedL2Status};
use crate::state::{PingResult, HISTORY_LEN};

/// (source IP, target, VLAN, method) - the unique identity of one row in the L2
/// Pingers list. What answers in one VLAN or to one method says nothing about
/// another, so these run side by side. Starting the same one again with another
/// prefix length or timeout restarts it with that.
pub type L2PingerKey = (IpAddr, IpAddr, Option<u16>, L2PingMethod);

/// Which flavor of reachability check a pairing performs each round, once
/// the mandatory duplicate-check on `source_ip` (which always happens,
/// regardless of this) has passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum L2PingMethod {
    /// A full ICMP-over-L2 echo request/reply - the default.
    Icmp,
    /// A bare ARP (V4) / Neighbor Solicitation (V6) exchange instead -
    /// faster and simpler than a full echo, and doesn't require the target
    /// to run an IP stack that answers ICMP at all, just to be present on
    /// the segment. See `l2_engine::do_arp_ping`.
    ArpNdp,
    /// An ICMP Timestamp request/reply (type 13/14) instead of echo -
    /// IPv4-only, no IPv6 equivalent. See `l2_engine::do_timestamp_ping`.
    Timestamp,
}

/// One round's current phase for a pairing - shown as the small colored dot
/// next to its row: yellow (checking) / red (duplicate) / teal (in flight) /
/// green (response arrived). "Duplicate" here means the *source* IP, not
/// the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L2Phase {
    /// Between rounds - just finished sleeping, or hasn't run yet.
    Idle,
    CheckingDuplicate,
    Duplicate,
    InFlight,
    Success,
    Failed,
}

#[derive(Debug, Clone)]
pub struct L2PingEntry {
    pub source_ip: IpAddr,
    pub target: IpAddr,
    pub prefix_len: u8,
    pub vlan: Option<u16>,
    pub timeout: Duration,
    pub method: L2PingMethod,
    pub phase: L2Phase,
    pub last_result: Option<PingResult>,
    /// When the target last answered.
    pub last_updated: Option<Instant>,
    /// When pinging was (re)started, as long as there was no answer.
    pub started_at: Instant,
    pub attempts: u32,
    pub successes: u32,
    pub history: VecDeque<Option<Duration>>,
    /// The devices the target was reached at, or its gateway. A ping that says
    /// nothing about that, because nobody answers, isn't in here. Behind an
    /// `Arc` because the UI clones every entry each frame.
    pub neighbors: Arc<History<L2Neighbor>>,
    pub running: bool,
    /// MACs seen answering for `source_ip` (not `target`) when it was found
    /// to be a duplicate.
    pub duplicate_macs: Vec<String>,
}

impl L2PingEntry {
    fn new(
        source_ip: IpAddr,
        target: IpAddr,
        prefix_len: u8,
        vlan: Option<u16>,
        timeout: Duration,
        method: L2PingMethod,
    ) -> Self {
        Self {
            source_ip,
            target,
            prefix_len,
            vlan,
            timeout,
            method,
            phase: L2Phase::Idle,
            last_result: None,
            last_updated: None,
            started_at: Instant::now(),
            attempts: 0,
            successes: 0,
            history: VecDeque::with_capacity(HISTORY_LEN),
            neighbors: Arc::default(),
            running: true,
            duplicate_macs: Vec::new(),
        }
    }

    pub fn key(&self) -> L2PingerKey {
        (self.source_ip, self.target, self.vlan, self.method)
    }
}

#[derive(Clone, Default)]
pub struct L2PingerState {
    inner: Arc<Mutex<HashMap<L2PingerKey, L2PingEntry>>>,
}

impl L2PingerState {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn ensure_target(
        &self,
        source_ip: IpAddr,
        target: IpAddr,
        prefix_len: u8,
        vlan: Option<u16>,
        timeout: Duration,
        method: L2PingMethod,
    ) {
        let mut map = self.inner.lock().unwrap();
        // A restarted pairing keeps its history but takes over the settings
        // it was started with.
        let entry = map
            .entry((source_ip, target, vlan, method))
            .or_insert_with(|| L2PingEntry::new(source_ip, target, prefix_len, vlan, timeout, method));
        entry.prefix_len = prefix_len;
        entry.timeout = timeout;
        if entry.successes == 0 {
            entry.started_at = Instant::now();
        }
    }

    pub(crate) fn set_phase(&self, key: L2PingerKey, phase: L2Phase) {
        let mut map = self.inner.lock().unwrap();
        if let Some(e) = map.get_mut(&key) {
            e.phase = phase;
        }
    }

    pub(crate) fn set_duplicate_macs(&self, key: L2PingerKey, macs: Vec<String>) {
        let mut map = self.inner.lock().unwrap();
        if let Some(e) = map.get_mut(&key) {
            e.duplicate_macs = macs;
        }
    }

    pub(crate) fn record_result(&self, key: L2PingerKey, result: PingResult) {
        let mut map = self.inner.lock().unwrap();
        let Some(entry) = map.get_mut(&key) else {
            return;
        };
        entry.attempts += 1;
        let sample = if let PingResult::Success(d) = &result {
            Some(*d)
        } else {
            None
        };
        if sample.is_some() {
            entry.successes += 1;
            entry.last_updated = Some(Instant::now());
        }
        if entry.history.len() == HISTORY_LEN {
            entry.history.pop_front();
        }
        entry.history.push_back(sample);
        entry.last_result = Some(result);
    }

    pub(crate) fn record_neighbor(&self, key: L2PingerKey, neighbor: L2Neighbor) {
        if let Some(e) = self.inner.lock().unwrap().get_mut(&key) {
            Arc::make_mut(&mut e.neighbors).record(neighbor, None);
        }
    }

    pub(crate) fn set_running(&self, key: L2PingerKey, running: bool) {
        let mut map = self.inner.lock().unwrap();
        if let Some(e) = map.get_mut(&key) {
            e.running = running;
        }
    }

    pub fn remove(&self, key: L2PingerKey) {
        let mut map = self.inner.lock().unwrap();
        map.remove(&key);
    }

    pub fn snapshot(&self) -> Vec<L2PingEntry> {
        let map = self.inner.lock().unwrap();
        let mut entries: Vec<L2PingEntry> = map.values().cloned().collect();
        entries.sort_by_key(L2PingEntry::key);
        entries
    }
}

#[derive(Debug, Clone)]
pub enum L2PingerCommand {
    Start {
        source_ip: IpAddr,
        target: IpAddr,
        prefix_len: u8,
        vlan: Option<u16>,
        timeout: Duration,
        method: L2PingMethod,
    },
    Stop(L2PingerKey),
    Delete(L2PingerKey),
}

const ROUND_SLEEP: Duration = Duration::from_secs(1);
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(100);

struct TargetHandle {
    stop_flag: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

/// Dispatcher loop - structurally identical to `net::ping_worker`: one
/// continuous-round task per (source, target) pairing, Start/Stop/Delete
/// control. While L2 mode isn't active, the pairings wait for it.
pub async fn l2_pinger_worker(
    mut rx: mpsc::Receiver<L2PingerCommand>,
    state: L2PingerState,
    job_tx: mpsc::Sender<L2JobRequest>,
    l2_status: SharedL2Status,
) {
    let mut handles: HashMap<L2PingerKey, TargetHandle> = HashMap::new();

    while let Some(command) = rx.recv().await {
        match command {
            L2PingerCommand::Start {
                source_ip,
                target,
                prefix_len,
                vlan,
                timeout,
                method,
            } => {
                let key = (source_ip, target, vlan, method);
                if let Some(old) = handles.remove(&key) {
                    old.stop_flag.store(true, Ordering::Relaxed);
                    old.task.abort();
                    let _ = old.task.await;
                }

                state.ensure_target(source_ip, target, prefix_len, vlan, timeout, method);
                state.set_running(key, true);

                let stop_flag = Arc::new(AtomicBool::new(false));
                let task_stop_flag = stop_flag.clone();
                let task_state = state.clone();
                let task_job_tx = job_tx.clone();
                let task_l2_status = l2_status.clone();

                let task = tokio::spawn(async move {
                    run_rounds(
                        source_ip,
                        target,
                        prefix_len,
                        vlan,
                        timeout,
                        method,
                        task_state,
                        task_job_tx,
                        task_l2_status,
                        task_stop_flag,
                    )
                        .await;
                });

                handles.insert(key, TargetHandle { stop_flag, task });
            }
            L2PingerCommand::Stop(key) => {
                if let Some(handle) = handles.remove(&key) {
                    handle.stop_flag.store(true, Ordering::Relaxed);
                }
                state.set_running(key, false);
            }
            L2PingerCommand::Delete(key) => {
                if let Some(handle) = handles.remove(&key) {
                    handle.stop_flag.store(true, Ordering::Relaxed);
                    handle.task.abort();
                    let _ = handle.task.await;
                }
                state.remove(key);
            }
        }
    }
}

async fn run_rounds(
    source_ip: IpAddr,
    target: IpAddr,
    prefix_len: u8,
    vlan: Option<u16>,
    timeout: Duration,
    method: L2PingMethod,
    state: L2PingerState,
    job_tx: mpsc::Sender<L2JobRequest>,
    l2_status: SharedL2Status,
    stop_flag: Arc<AtomicBool>,
) {
    let key: L2PingerKey = (source_ip, target, vlan, method);
    let l2_active = || matches!(l2_status.get(), L2Status::Active { .. });

    while !stop_flag.load(Ordering::Relaxed) {
        // Without L2 mode nothing is pinged, so there is nothing to record.
        if !l2_active() {
            state.set_phase(key, L2Phase::Idle);
            tokio::time::sleep(STOP_POLL_INTERVAL).await;
            continue;
        }

        // 1. Check the *source* IP for duplicateness before every ping, as
        // requested - not the target. `source_ip` is the address we're
        // about to claim as ours for this ping; `target` is just who we're
        // sending to.
        state.set_phase(key, L2Phase::CheckingDuplicate);
        let dup_outcome = check_duplicate(&job_tx, source_ip, vlan, timeout).await;

        if stop_flag.load(Ordering::Relaxed) {
            break;
        }

        match dup_outcome {
            L2DuplicateOutcomeWire::Duplicate { macs } => {
                state.set_duplicate_macs(key, macs);
                state.set_phase(key, L2Phase::Duplicate);
                state.record_result(
                    key,
                    PingResult::Error("duplicate source IP detected".to_owned()),
                );
                interruptible_sleep(ROUND_SLEEP, &stop_flag).await;
                continue;
            }
            L2DuplicateOutcomeWire::Error(_) => {
                // Inconclusive (e.g. L2 briefly unavailable) - proceed with
                // the ping anyway rather than blocking forever on a check
                // that can't complete; the ping itself will surface the same
                // underlying problem if there is one.
            }
            L2DuplicateOutcomeWire::Clear => {
                state.set_duplicate_macs(key, Vec::new());
            }
        }

        // 2. Actually ping, from source_ip to target - a full ICMP echo or
        // a bare ARP/NDP exchange, depending on `method`.
        state.set_phase(key, L2Phase::InFlight);
        let outcome = match method {
            L2PingMethod::Icmp => do_ping(&job_tx, source_ip, target, prefix_len, vlan, timeout).await,
            L2PingMethod::ArpNdp => do_arp_ping(&job_tx, source_ip, target, vlan, timeout).await,
            L2PingMethod::Timestamp => {
                do_timestamp_ping(&job_tx, source_ip, target, prefix_len, vlan, timeout).await
            }
        };

        if stop_flag.load(Ordering::Relaxed) {
            break;
        }
        if !l2_active() {
            continue; // switched off during the ping
        }

        let result = match outcome {
            L2PingOutcomeWire::Success { rtt_us, neighbor } => {
                state.record_neighbor(key, neighbor);
                state.set_phase(key, L2Phase::Success);
                PingResult::Success(Duration::from_micros(rtt_us))
            }
            L2PingOutcomeWire::Timeout { neighbor } => {
                if let Some(neighbor) = neighbor {
                    state.record_neighbor(key, neighbor);
                }
                state.set_phase(key, L2Phase::Failed);
                PingResult::Timeout
            }
            L2PingOutcomeWire::Error(e) => {
                state.set_phase(key, L2Phase::Failed);
                PingResult::Error(e)
            }
        };
        state.record_result(key, result);

        // 3. Sleep, then repeat.
        interruptible_sleep(ROUND_SLEEP, &stop_flag).await;
        state.set_phase(key, L2Phase::Idle);
    }
}

/// Check `source_ip` (a candidate address, not a ping target) for
/// duplicates.
async fn check_duplicate(
    job_tx: &mpsc::Sender<L2JobRequest>,
    source_ip: IpAddr,
    vlan: Option<u16>,
    timeout: Duration,
) -> L2DuplicateOutcomeWire {
    let (tx, rx) = oneshot::channel();
    if job_tx
        .send(L2JobRequest::CheckDuplicate {
            candidate: source_ip,
            vlan,
            timeout,
            respond_to: tx,
        })
        .await
        .is_err()
    {
        return L2DuplicateOutcomeWire::Error("L2 manager unavailable".to_owned());
    }
    rx.await
        .unwrap_or_else(|_| L2DuplicateOutcomeWire::Error("L2 manager dropped the request".to_owned()))
}

async fn do_ping(
    job_tx: &mpsc::Sender<L2JobRequest>,
    source_ip: IpAddr,
    target: IpAddr,
    prefix_len: u8,
    vlan: Option<u16>,
    timeout: Duration,
) -> L2PingOutcomeWire {
    let (tx, rx) = oneshot::channel();
    if job_tx
        .send(L2JobRequest::Ping {
            source_ip,
            target,
            prefix_len,
            vlan,
            timeout,
            respond_to: tx,
        })
        .await
        .is_err()
    {
        return L2PingOutcomeWire::Error("L2 manager unavailable".to_owned());
    }
    rx.await
        .unwrap_or_else(|_| L2PingOutcomeWire::Error("L2 manager dropped the request".to_owned()))
}

async fn do_arp_ping(
    job_tx: &mpsc::Sender<L2JobRequest>,
    source_ip: IpAddr,
    target: IpAddr,
    vlan: Option<u16>,
    timeout: Duration,
) -> L2PingOutcomeWire {
    let (tx, rx) = oneshot::channel();
    if job_tx
        .send(L2JobRequest::ArpPing {
            source_ip,
            target,
            vlan,
            timeout,
            respond_to: tx,
        })
        .await
        .is_err()
    {
        return L2PingOutcomeWire::Error("L2 manager unavailable".to_owned());
    }
    rx.await
        .unwrap_or_else(|_| L2PingOutcomeWire::Error("L2 manager dropped the request".to_owned()))
}

async fn do_timestamp_ping(
    job_tx: &mpsc::Sender<L2JobRequest>,
    source_ip: IpAddr,
    target: IpAddr,
    prefix_len: u8,
    vlan: Option<u16>,
    timeout: Duration,
) -> L2PingOutcomeWire {
    let (tx, rx) = oneshot::channel();
    if job_tx
        .send(L2JobRequest::TimestampPing {
            source_ip,
            target,
            prefix_len,
            vlan,
            timeout,
            respond_to: tx,
        })
        .await
        .is_err()
    {
        return L2PingOutcomeWire::Error("L2 manager unavailable".to_owned());
    }
    rx.await
        .unwrap_or_else(|_| L2PingOutcomeWire::Error("L2 manager dropped the request".to_owned()))
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restart_takes_over_the_new_settings_and_keeps_the_history() {
        let state = L2PingerState::new();
        let start = |prefix_len, vlan, timeout, method| {
            state.ensure_target(KEY.0, KEY.1, prefix_len, vlan, Duration::from_secs(timeout), method);
        };
        start(24, KEY.2, 1, KEY.3);
        state.record_result(KEY, PingResult::Success(Duration::from_millis(3)));
        start(16, KEY.2, 2, KEY.3);
        let entries = state.snapshot();
        assert_eq!(entries.len(), 1);
        assert_eq!((entries[0].prefix_len, entries[0].timeout), (16, Duration::from_secs(2)));
        assert_eq!((entries[0].attempts, entries[0].history.len()), (1, 1));

        // What was measured in one VLAN or with one method says nothing about
        // another.
        start(24, None, 1, KEY.3);
        start(24, KEY.2, 1, L2PingMethod::ArpNdp);
        let entries = state.snapshot();
        assert_eq!(entries.len(), 3);
        for entry in entries {
            assert_eq!(entry.attempts, u32::from(entry.key() == KEY), "{entry:?}");
        }
    }

    /// The worker, and the requests it makes, to be answered by the test.
    fn start_worker() -> (mpsc::Sender<L2PingerCommand>, L2PingerState, mpsc::Receiver<L2JobRequest>) {
        let l2_status = SharedL2Status::new();
        l2_status.set(ACTIVE);
        start_worker_with(l2_status)
    }

    const ACTIVE: L2Status = L2Status::Active { detail: String::new() };

    fn start_worker_with(
        l2_status: SharedL2Status,
    ) -> (mpsc::Sender<L2PingerCommand>, L2PingerState, mpsc::Receiver<L2JobRequest>) {
        let state = L2PingerState::new();
        let (tx, rx) = mpsc::channel(8);
        let (job_tx, job_rx) = mpsc::channel(8);
        tokio::spawn(l2_pinger_worker(rx, state.clone(), job_tx, l2_status));
        (tx, state, job_rx)
    }

    const KEY: L2PingerKey = (
        IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
        Some(5),
        L2PingMethod::Icmp,
    );

    fn start(method: L2PingMethod) -> L2PingerCommand {
        L2PingerCommand::Start {
            source_ip: KEY.0,
            target: KEY.1,
            prefix_len: 24,
            vlan: KEY.2,
            timeout: Duration::from_millis(250),
            method,
        }
    }

    async fn entry_when(state: &L2PingerState, done: impl Fn(&L2PingEntry) -> bool) -> L2PingEntry {
        for _ in 0..100 {
            if let Some(entry) = state.snapshot().into_iter().find(|e| done(e)) {
                return entry;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("got {:?}", state.snapshot());
    }

    async fn answer_check(jobs: &mut mpsc::Receiver<L2JobRequest>, outcome: L2DuplicateOutcomeWire) {
        let Some(L2JobRequest::CheckDuplicate { candidate, vlan: Some(5), respond_to, .. }) = jobs.recv().await
        else {
            panic!("a round has to begin with the duplicate check")
        };
        assert_eq!(candidate, KEY.0);
        respond_to.send(outcome).unwrap();
    }

    #[tokio::test]
    async fn a_duplicate_source_address_is_not_pinged_from() {
        let (tx, state, mut jobs) = start_worker();
        tx.send(start(L2PingMethod::Icmp)).await.unwrap();
        let macs = vec!["02:00:00:00:00:09".to_owned()];
        answer_check(&mut jobs, L2DuplicateOutcomeWire::Duplicate { macs: macs.clone() }).await;
        let entry = entry_when(&state, |e| e.attempts == 1).await;
        assert_eq!((entry.phase, entry.duplicate_macs, entry.successes), (L2Phase::Duplicate, macs, 0));

        // The next request is the next round's check, not a ping.
        answer_check(&mut jobs, L2DuplicateOutcomeWire::Clear).await;
        let Some(L2JobRequest::Ping { respond_to, .. }) = jobs.recv().await else { panic!("no ping") };
        respond_to.send(L2PingOutcomeWire::Success { rtt_us: 250, neighbor: device(2) }).unwrap();
        let entry = entry_when(&state, |e| e.attempts == 2).await;
        assert_eq!((entry.successes, entry.duplicate_macs.len()), (1, 0));
        // Local networks answer in less than a millisecond.
        assert_eq!(entry.last_result.unwrap().rtt(), Some(Duration::from_micros(250)));
    }

    fn device(last: u8) -> L2Neighbor {
        L2Neighbor { mac: format!("02:00:00:00:00:{last:02x}"), gateway: None }
    }

    #[tokio::test]
    async fn the_mac_addresses_are_kept_until_the_pinger_is_deleted() {
        let (tx, state, mut jobs) = start_worker();
        tx.send(start(L2PingMethod::Icmp)).await.unwrap();
        // The second device is there, but doesn't answer pings; then it is gone.
        let outcomes = [
            L2PingOutcomeWire::Success { rtt_us: 250, neighbor: device(2) },
            L2PingOutcomeWire::Timeout { neighbor: Some(device(3)) },
            L2PingOutcomeWire::Timeout { neighbor: None },
        ];
        for outcome in outcomes {
            answer_check(&mut jobs, L2DuplicateOutcomeWire::Clear).await;
            let Some(L2JobRequest::Ping { respond_to, .. }) = jobs.recv().await else { panic!("no ping") };
            respond_to.send(outcome).unwrap();
        }
        let entry = entry_when(&state, |e| e.attempts == 3).await;
        let seen = |e: &L2PingEntry| e.neighbors.timeline.iter().map(|n| n.outcome.clone()).collect::<Vec<_>>();
        assert_eq!(seen(&entry), [device(2), device(3)]);

        tx.send(L2PingerCommand::Stop(KEY)).await.unwrap();
        entry_when(&state, |e| !e.running).await;
        tx.send(start(L2PingMethod::Icmp)).await.unwrap();
        let entry = entry_when(&state, |e| e.running).await;
        assert_eq!(seen(&entry), [device(2), device(3)]);
    }

    #[tokio::test]
    async fn pingers_wait_while_l2_mode_is_off() {
        let l2_status = SharedL2Status::new();
        let (tx, state, mut jobs) = start_worker_with(l2_status.clone());
        tx.send(start(L2PingMethod::Icmp)).await.unwrap();
        entry_when(&state, |e| e.running).await;
        tokio::time::sleep(STOP_POLL_INTERVAL * 3).await;
        assert!(jobs.try_recv().is_err());

        l2_status.set(ACTIVE);
        answer_check(&mut jobs, L2DuplicateOutcomeWire::Clear).await;
        let Some(L2JobRequest::Ping { respond_to, .. }) = jobs.recv().await else { panic!("no ping") };
        l2_status.set(L2Status::Off);
        respond_to.send(L2PingOutcomeWire::Error("L2 mode was deactivated".to_owned())).unwrap();
        let entry = entry_when(&state, |e| e.phase == L2Phase::Idle).await;
        assert_eq!((entry.attempts, entry.running), (0, true));
        assert!(jobs.try_recv().is_err());
    }

    #[tokio::test]
    async fn each_method_sends_its_own_kind_of_ping() {
        for method in [L2PingMethod::Icmp, L2PingMethod::ArpNdp, L2PingMethod::Timestamp] {
            let (tx, state, mut jobs) = start_worker();
            tx.send(start(method)).await.unwrap();
            // An inconclusive check doesn't hold up the ping.
            answer_check(&mut jobs, L2DuplicateOutcomeWire::Error(String::new())).await;
            let (asked, respond_to) = match jobs.recv().await {
                Some(L2JobRequest::Ping { prefix_len: 24, respond_to, .. }) => (L2PingMethod::Icmp, respond_to),
                Some(L2JobRequest::ArpPing { respond_to, .. }) => (L2PingMethod::ArpNdp, respond_to),
                Some(L2JobRequest::TimestampPing { prefix_len: 24, respond_to, .. }) => (L2PingMethod::Timestamp, respond_to),
                _ => panic!("no ping"),
            };
            assert_eq!(asked, method);
            respond_to.send(L2PingOutcomeWire::Timeout { neighbor: None }).unwrap();
            let entry = entry_when(&state, |e| e.attempts == 1).await;
            assert!(matches!(entry.last_result, Some(PingResult::Timeout)));

            tx.send(L2PingerCommand::Delete((KEY.0, KEY.1, KEY.2, method))).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(state.snapshot().is_empty());
        }
    }

    #[test]
    fn since_counts_from_the_last_answer() {
        let state = L2PingerState::new();
        let key = KEY;
        state.ensure_target(key.0, key.1, 24, key.2, Duration::from_secs(1), key.3);
        state.record_result(key, PingResult::Timeout);
        assert_eq!(state.snapshot()[0].last_updated, None);
        state.record_result(key, PingResult::Success(Duration::from_millis(1)));
        let answered = state.snapshot()[0].last_updated;
        assert!(answered.is_some());
        std::thread::sleep(Duration::from_millis(5));
        state.record_result(key, PingResult::Timeout);
        assert_eq!(state.snapshot()[0].last_updated, answered);
    }
}
