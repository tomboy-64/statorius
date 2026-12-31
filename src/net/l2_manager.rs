//! GUI-side orchestration for the L2 helper process: spawns it (elevated if
//! needed), completes the IPC handshake, keeps `SharedL2Status` in sync, and
//! relays Ping/DuplicateCheck job requests to it while active.
//!
//! Mirrors `state::SharedState`/`net::ping_worker`'s pattern for status
//! (commands in over a channel, status read out via a shared snapshot), and
//! adds a second channel (`L2JobRequest`) for anything that actually wants
//! to *use* L2 once it's active (`net::l2_pinger`).

use std::collections::HashMap;
use std::env;
use std::net::IpAddr;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::WriteHalf;
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot};

use super::dhcp_state::DhcpState;
use super::l2::L2Readiness;
use super::l2_ipc::{
    self, L2DuplicateOutcomeWire, L2Message, L2PingOutcomeWire, ServerStream,
};

/// Only `Standby` allows starting the helper, and starting it ends `Standby`.
/// Only the user leads back there, by switching L2 mode on. So however often
/// something asks for L2 mode, there is at most one elevation prompt each time
/// it is switched on.
#[derive(Debug, Clone, Default)]
pub enum L2Status {
    /// Switched off by the user: nothing starts the helper.
    Off,
    /// Switched on, but nothing has needed the helper yet.
    #[default]
    Standby,
    Starting,
    Active { detail: String },
    /// The helper couldn't start, elevation was declined, or it is gone. Like
    /// `Off`, plus the reason.
    Failed { reason: String },
}

#[derive(Clone, Default)]
pub struct SharedL2Status(Arc<Mutex<(L2Status, u64)>>);

impl SharedL2Status {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self) -> L2Status {
        self.0.lock().unwrap().0.clone()
    }

    /// Another number whenever the helper reports that it is ready, which it
    /// does again after a change of the network. What was found out about
    /// addresses before that may not hold any longer.
    pub fn network(&self) -> u64 {
        self.0.lock().unwrap().1
    }

    pub(crate) fn set(&self, status: L2Status) {
        let mut current = self.0.lock().unwrap();
        if matches!(status, L2Status::Active { .. }) {
            current.1 += 1;
        }
        current.0 = status;
    }
}

/// Each one stands for something the user did. Nothing that repeats by itself
/// (pingers, drawing the UI) may send them.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum L2Command {
    /// The user wants something that needs the helper. Ignored unless L2 mode
    /// is in `Standby`.
    Start,
    /// The checkbox is ticked; `start` if something is waiting for the helper.
    SwitchOn { start: bool },
    SwitchOff,
}

/// A request to actually *use* L2 once it's active - sent by anything that
/// wants to perform a raw ping or duplicate check (today: `l2_pinger`).
/// Fails immediately (not queued) if L2 isn't `Active` right now.
pub enum L2JobRequest {
    /// Ping `target` from `source_ip` - the address the caller intends to
    /// send from, not necessarily this interface's own configured address.
    Ping {
        source_ip: IpAddr,
        target: IpAddr,
        prefix_len: u8,
        vlan: Option<u16>,
        timeout: Duration,
        respond_to: oneshot::Sender<L2PingOutcomeWire>,
    },
    /// Same idea as `Ping`, but a bare ARP (V4) / Neighbor Solicitation
    /// (V6) exchange instead of a full ICMP echo.
    ArpPing {
        source_ip: IpAddr,
        target: IpAddr,
        vlan: Option<u16>,
        timeout: Duration,
        respond_to: oneshot::Sender<L2PingOutcomeWire>,
    },
    /// Same idea as `Ping`, but an ICMP Timestamp request/reply instead of
    /// echo - IPv4-only, see `l2_engine::do_timestamp_ping`.
    TimestampPing {
        source_ip: IpAddr,
        target: IpAddr,
        prefix_len: u8,
        vlan: Option<u16>,
        timeout: Duration,
        respond_to: oneshot::Sender<L2PingOutcomeWire>,
    },
    /// Check whether `candidate` (a source address under consideration,
    /// *not* a ping target) is already claimed by someone else.
    CheckDuplicate {
        candidate: IpAddr,
        vlan: Option<u16>,
        timeout: Duration,
        respond_to: oneshot::Sender<L2DuplicateOutcomeWire>,
    },
}

impl L2JobRequest {
    fn fail_not_active(self) {
        let message = "L2 mode is not active".to_owned();
        match self {
            L2JobRequest::Ping { respond_to, .. } => {
                let _ = respond_to.send(L2PingOutcomeWire::Error(message));
            }
            L2JobRequest::ArpPing { respond_to, .. } => {
                let _ = respond_to.send(L2PingOutcomeWire::Error(message));
            }
            L2JobRequest::TimestampPing { respond_to, .. } => {
                let _ = respond_to.send(L2PingOutcomeWire::Error(message));
            }
            L2JobRequest::CheckDuplicate { respond_to, .. } => {
                let _ = respond_to.send(L2DuplicateOutcomeWire::Error(message));
            }
        }
    }

    fn into_message_and_reply(self, id: u64) -> (L2Message, PendingReply) {
        match self {
            L2JobRequest::Ping {
                source_ip,
                target,
                prefix_len,
                vlan,
                timeout,
                respond_to,
            } => (
                L2Message::PingRequest {
                    id,
                    source_ip,
                    target,
                    prefix_len,
                    vlan,
                    timeout_ms: timeout.as_millis() as u32,
                },
                PendingReply::Ping(respond_to),
            ),
            L2JobRequest::ArpPing {
                source_ip,
                target,
                vlan,
                timeout,
                respond_to,
            } => (
                L2Message::ArpPingRequest {
                    id,
                    source_ip,
                    target,
                    vlan,
                    timeout_ms: timeout.as_millis() as u32,
                },
                // Reuses `PendingReply::Ping` - an ARP ping's reply is
                // handled identically to an ICMP ping's once it's a
                // `L2PingOutcomeWire` in hand; only the wire message tag
                // that produced it differs (see the `incoming` match in
                // `l2_manager_task`).
                PendingReply::Ping(respond_to),
            ),
            L2JobRequest::TimestampPing {
                source_ip,
                target,
                prefix_len,
                vlan,
                timeout,
                respond_to,
            } => (
                L2Message::TimestampPingRequest {
                    id,
                    source_ip,
                    target,
                    prefix_len,
                    vlan,
                    timeout_ms: timeout.as_millis() as u32,
                },
                // Same reasoning as `ArpPing` above.
                PendingReply::Ping(respond_to),
            ),
            L2JobRequest::CheckDuplicate {
                candidate,
                vlan,
                timeout,
                respond_to,
            } => (
                L2Message::DuplicateCheckRequest {
                    id,
                    candidate,
                    vlan,
                    timeout_ms: timeout.as_millis() as u32,
                },
                PendingReply::Duplicate(respond_to),
            ),
        }
    }
}

enum PendingReply {
    Ping(oneshot::Sender<L2PingOutcomeWire>),
    Duplicate(oneshot::Sender<L2DuplicateOutcomeWire>),
}

impl PendingReply {
    fn fail(self, message: String) {
        match self {
            PendingReply::Ping(tx) => {
                let _ = tx.send(L2PingOutcomeWire::Error(message));
            }
            PendingReply::Duplicate(tx) => {
                let _ = tx.send(L2DuplicateOutcomeWire::Error(message));
            }
        }
    }
}

/// How long we're willing to wait for the helper to launch, connect, and
/// report its status - covers a slow UAC/pkexec prompt, not just plain
/// process startup, so it's generous on purpose.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(120);

struct L2Session {
    write_half: WriteHalf<ServerStream>,
    /// Owns the read half; forwards every message it reads into the
    /// `event_rx` the manager loop selects on. Aborting this on shutdown
    /// stops it promptly rather than waiting for a read to fail.
    reader_task: tokio::task::JoinHandle<()>,
    /// `Some` when we hold a real child handle (unprivileged spawn, or
    /// pkexec on Linux - pkexec itself is our direct child); `None` on
    /// Windows via `ShellExecuteW`, which never hands one back. Either way,
    /// shutdown goes through the IPC message first; this is only a
    /// best-effort backstop if that doesn't work.
    child: Option<Child>,
}

impl L2Session {
    async fn shutdown(mut self) {
        let _ = l2_ipc::send_message(&mut self.write_half, &L2Message::Shutdown).await;
        self.reader_task.abort();
        if let Some(mut child) = self.child {
            let waited = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
            if waited.is_err() {
                let _ = child.kill().await;
            }
        }
    }
}

/// The background task owning the L2 helper's whole lifecycle, plus relaying
/// job requests to it while it's active. Spawned once at startup.
pub async fn l2_manager_task(
    mut rx: mpsc::Receiver<L2Command>,
    mut job_rx: mpsc::Receiver<L2JobRequest>,
    status: SharedL2Status,
    readiness: L2Readiness,
    dhcp_state: DhcpState,
) {
    run_manager(&mut rx, &mut job_rx, status, readiness, dhcp_state, launch_helper).await;
}

/// Starts the helper process for an endpoint, elevated if necessary; `None`
/// if the platform hands back no process handle.
type LaunchHelper = fn(&L2Readiness, &str) -> Result<Option<Child>, String>;

async fn run_manager(
    rx: &mut mpsc::Receiver<L2Command>,
    job_rx: &mut mpsc::Receiver<L2JobRequest>,
    status: SharedL2Status,
    mut readiness: L2Readiness,
    dhcp_state: DhcpState,
    launch: LaunchHelper,
) {
    let mut session: Option<L2Session> = None;
    let mut helper_rx: Option<mpsc::Receiver<L2Message>> = None;
    let mut pending: HashMap<u64, PendingReply> = HashMap::new();
    let mut next_id: u64 = 1;

    loop {
        tokio::select! {
            command = rx.recv() => {
                let Some(command) = command else { break };
                let mut switch_off = command == L2Command::SwitchOff;
                if matches!(command, L2Command::SwitchOn { .. })
                    && matches!(status.get(), L2Status::Off | L2Status::Failed { .. })
                {
                    status.set(L2Status::Standby);
                }
                // The only place that starts the helper, and so the only one that
                // can lead to an elevation prompt - see `L2Status`.
                if matches!(command, L2Command::Start | L2Command::SwitchOn { start: true })
                    && matches!(status.get(), L2Status::Standby)
                    && !matches!(readiness, L2Readiness::Unavailable { .. })
                {
                    status.set(L2Status::Starting);
                    match start_session(&readiness, &dhcp_state, launch).await {
                        Ok((sess, events, detail)) => {
                            status.set(L2Status::Active { detail });
                            session = Some(sess);
                            helper_rx = Some(events);
                        }
                        Err(reason) => {
                            if let Some(better) = readiness_after(&reason) {
                                readiness = better;
                            }
                            status.set(L2Status::Failed { reason });
                        }
                    }
                    // What was clicked before the outcome was known is no reason
                    // for another prompt.
                    while let Ok(command) = rx.try_recv() {
                        switch_off |= command == L2Command::SwitchOff;
                    }
                }
                if switch_off {
                    if let Some(sess) = session.take() {
                        sess.shutdown().await;
                    }
                    helper_rx = None;
                    status.set(L2Status::Off);
                    for (_, reply) in pending.drain() {
                        reply.fail("L2 mode was deactivated".to_owned());
                    }
                }
            }

            maybe_job = job_rx.recv() => {
                let Some(job) = maybe_job else { break };
                match &mut session {
                    Some(sess) => {
                        let id = next_id;
                        next_id += 1;
                        let (message, reply) = job.into_message_and_reply(id);
                        match l2_ipc::send_message(&mut sess.write_half, &message).await {
                            Ok(()) => {
                                pending.insert(id, reply);
                            }
                            Err(e) => {
                                reply.fail(format!("Failed to send request to L2 helper: {e}"));
                            }
                        }
                    }
                    None => job.fail_not_active(),
                }
            }

            // Only pollable while a session exists - the `if` guard means
            // this branch is simply skipped (not polled at all) otherwise,
            // which is what lets `helper_rx` be an `Option` here without a
            // borrow conflict with the other branches above.
            incoming = async { helper_rx.as_mut().unwrap().recv().await }, if helper_rx.is_some() => {
                match incoming {
                    Some(L2Message::PingResponse { id, outcome }) => {
                        if let Some(PendingReply::Ping(tx)) = pending.remove(&id) {
                            let _ = tx.send(outcome);
                        }
                    }
                    Some(L2Message::ArpPingResponse { id, outcome }) => {
                        // Same `PendingReply::Ping` slot a `PingResponse`
                        // would resolve - see the comment in
                        // `into_message_and_reply` above.
                        if let Some(PendingReply::Ping(tx)) = pending.remove(&id) {
                            let _ = tx.send(outcome);
                        }
                    }
                    Some(L2Message::TimestampPingResponse { id, outcome }) => {
                        // Same reasoning as `ArpPingResponse` above.
                        if let Some(PendingReply::Ping(tx)) = pending.remove(&id) {
                            let _ = tx.send(outcome);
                        }
                    }
                    Some(L2Message::DuplicateCheckResponse { id, outcome }) => {
                        if let Some(PendingReply::Duplicate(tx)) = pending.remove(&id) {
                            let _ = tx.send(outcome);
                        }
                    }
                    Some(L2Message::DhcpEvent(msg)) => {
                        // Unsolicited - no `id`, nothing in `pending` to
                        // resolve. Recorded regardless of whether the DHCP
                        // tab is even open right now, same as the pinger
                        // list keeps running in the background.
                        dhcp_state.record(msg);
                    }
                    Some(L2Message::DhcpSnifferStatus { error }) => {
                        dhcp_state.set_sniffer_error(error);
                    }
                    // The helper works in another network now.
                    Some(L2Message::Ready { detail }) => status.set(L2Status::Active { detail }),
                    Some(_) => {} // Failed/Shutdown aren't sent to us here
                    None => {
                        // The reader task ended - the helper disconnected
                        // unexpectedly (crash, killed, etc.), not via our
                        // own Deactivate path.
                        session = None;
                        helper_rx = None;
                        status.set(L2Status::Failed {
                            reason: "The L2 helper disconnected unexpectedly".to_owned(),
                        });
                        for (_, reply) in pending.drain() {
                            reply.fail("L2 helper disconnected".to_owned());
                        }
                    }
                }
            }
        }
    }
}

/// What a failed start says about the readiness, if it was wrong: the next
/// attempt has to be made elevated, although the first one didn't look as if it
/// had to be. On Windows that is only guessed from Npcap's settings, see
/// `l2::probe_l2_readiness`. The GUI uses this too, to announce the prompt.
pub fn readiness_after(reason: &str) -> Option<L2Readiness> {
    (cfg!(windows) && reason.starts_with(super::l2_engine::OPEN_FAILED)).then(|| L2Readiness::NeedsElevation {
        detail: "Npcap refused access without administrator rights. The next L2 ping or DHCP capture \
                 asks once (UAC) to run a small helper process elevated."
            .to_owned(),
    })
}

async fn start_session(
    readiness: &L2Readiness,
    dhcp_state: &DhcpState,
    launch: LaunchHelper,
) -> Result<(L2Session, mpsc::Receiver<L2Message>, String), String> {
    let endpoint = l2_ipc::endpoint_name();

    // Create the IPC endpoint *before* spawning the helper, so the helper
    // can never race ahead of us and find nothing to connect to.
    let accept_fut = l2_ipc::Endpoint::new(&endpoint)
        .map_err(|e| format!("Couldn't create the connection for the L2 helper: {e}"))?
        .accept();
    tokio::pin!(accept_fut);

    let maybe_child = launch(readiness, &endpoint)?;

    // Race the handshake against the child exiting early (e.g. a declined
    // pkexec/UAC prompt), so "Starting..." never hangs forever.
    let (stream, child) = match maybe_child {
        Some(mut child) => tokio::select! {
            accept_result = &mut accept_fut => {
                let stream = accept_result.map_err(|e| format!("IPC connection failed: {e}"))?;
                (stream, Some(child))
            }
            exit = child.wait() => {
                let code = exit.map(|s| s.code().unwrap_or(-1)).unwrap_or(-1);
                return Err(format!(
                    "The L2 helper exited before connecting (code {code}) - \
                     the elevation prompt may have been declined."
                ));
            }
        },
        None => {
            // Windows via ShellExecuteW: no child handle at all, just wait
            // for the connection (or time out).
            let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, &mut accept_fut)
                .await
                .map_err(|_| {
                    "Timed out waiting for the elevated helper to connect - \
                     the UAC prompt may have been declined."
                        .to_owned()
                })?
                .map_err(|e| format!("IPC connection failed: {e}"))?;
            (stream, None)
        }
    };

    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = l2_ipc::receiver(read_half);

    // The helper sends `DhcpSnifferStatus` before its actual Ready/Failed
    // message (see l2_helper.rs) - deliberately, so the DHCP tab's error
    // banner is already populated by the moment L2 mode reports Active -
    // so this has to tolerate (and record) that extra message rather than
    // treating anything but Ready/Failed as a fatal disconnect.
    let detail = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            match l2_ipc::recv_message(&mut reader).await {
                Ok(Some(L2Message::Ready { detail })) => return Ok(detail),
                Ok(Some(L2Message::Failed { reason })) => return Err(reason),
                Ok(Some(L2Message::DhcpSnifferStatus { error })) => {
                    dhcp_state.set_sniffer_error(error);
                }
                Ok(Some(_)) | Ok(None) => {
                    return Err("The L2 helper disconnected before reporting status.".to_owned());
                }
                Err(e) => return Err(format!("IPC error waiting for status: {e}")),
            }
        }
    })
        .await
        .map_err(|_| "Timed out waiting for the L2 helper's status.".to_owned())??;

    // From here on, a dedicated task owns the read half and just forwards
    // every subsequent message into a plain channel. This is what lets the
    // manager loop treat "is there a live connection" as an `Option` without
    // needing to hold a direct borrow of it across `select!`.
    let (event_tx, event_rx) = mpsc::channel::<L2Message>(64);
    let reader_task = tokio::spawn(async move {
        loop {
            match l2_ipc::recv_message(&mut reader).await {
                Ok(Some(msg)) => {
                    if event_tx.send(msg).await.is_err() {
                        break;
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }
        // `event_tx` drops here; the manager loop sees that as `None`.
    });

    Ok((
        L2Session {
            write_half,
            reader_task,
            child,
        },
        event_rx,
        detail,
    ))
}

/// Why L2 mode doesn't work without a network interface.
pub(super) fn no_interface(reason: String) -> String {
    format!("No usable network interface: {reason}")
}

fn launch_helper(readiness: &L2Readiness, endpoint: &str) -> Result<Option<Child>, String> {
    let exe =
        env::current_exe().map_err(|e| format!("Couldn't locate our own executable: {e}"))?;
    match readiness {
        L2Readiness::Ready { .. } => spawn_unprivileged(&exe, endpoint)
            .map(Some)
            .map_err(|e| format!("Failed to start the L2 helper: {e}")),
        L2Readiness::NeedsElevation { .. } => {
            // The helper needs an interface too, and only finds out that there
            // is none once it has been elevated. No reason to ask for that.
            super::l2_frame::resolve_default_interface().map_err(no_interface)?;
            spawn_elevated(&exe, endpoint)
        }
        L2Readiness::Unavailable { .. } => Err("L2 is unavailable on this system.".to_owned()),
    }
}

fn spawn_unprivileged(exe: &Path, endpoint: &str) -> std::io::Result<Child> {
    let mut cmd = Command::new(exe);
    cmd.arg("--l2-helper")
        .arg(endpoint)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // Set if Statorius itself was started with pkexec. The helper must not
        // take that for its own, see `privileges`.
        .env_remove("PKEXEC_UID");

    // Belt-and-suspenders alongside `main.rs`'s `windows_subsystem`
    // attribute: that alone should already mean this process never gets a
    // console, but setting the flag here too means this spawn is correct
    // even if `exe` ever turns out to be something else's (still
    // console-subsystem) binary.
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    cmd.spawn()
}

#[cfg(target_os = "linux")]
fn spawn_elevated(exe: &Path, endpoint: &str) -> Result<Option<Child>, String> {
    let child = elevated_command("pkexec", exe, endpoint)
        .spawn()
        .map_err(|e| format!("Failed to launch pkexec (is polkit installed?): {e}"))?;
    Ok(Some(child))
}

#[cfg(target_os = "linux")]
fn elevated_command(pkexec: &str, exe: &Path, endpoint: &str) -> Command {
    let mut command = Command::new(pkexec);
    command
        .arg(exe)
        .arg("--l2-helper")
        .arg(endpoint)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // If the window is closed while the password prompt is open, the prompt
        // goes as well.
        .kill_on_drop(true);
    command
}

#[cfg(target_os = "windows")]
fn spawn_elevated(exe: &Path, endpoint: &str) -> Result<Option<Child>, String> {
    super::windows_elevate::shell_execute_runas(exe, &format!("--l2-helper {endpoint}"))?;
    Ok(None) // ShellExecuteW doesn't hand back a process handle
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn spawn_elevated(_exe: &Path, _endpoint: &str) -> Result<Option<Child>, String> {
    Err("Elevation isn't supported on this platform yet.".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The endpoint is named after the process, so only one test at a time
    /// can use it.
    static ENDPOINT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct Manager {
        commands: mpsc::Sender<L2Command>,
        jobs: mpsc::Sender<L2JobRequest>,
        status: SharedL2Status,
        dhcp: DhcpState,
    }

    fn start_manager(launch: LaunchHelper) -> Manager {
        let (commands, mut rx) = mpsc::channel(8);
        let (jobs, mut job_rx) = mpsc::channel(8);
        let (status, dhcp) = (SharedL2Status::new(), DhcpState::new());
        let (task_status, task_dhcp) = (status.clone(), dhcp.clone());
        // What `launch` does with it is up to the test.
        let readiness = L2Readiness::NeedsElevation { detail: String::new() };
        tokio::spawn(async move {
            run_manager(&mut rx, &mut job_rx, task_status, readiness, task_dhcp, launch).await;
        });
        Manager { commands, jobs, status, dhcp }
    }

    impl Manager {
        /// Waits until the status satisfies `done`, for at most ten seconds.
        async fn status_when(&self, done: impl Fn(&L2Status) -> bool) -> L2Status {
            for _ in 0..200 {
                if done(&self.status.get()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            self.status.get()
        }

        async fn ping(&self) -> oneshot::Receiver<L2PingOutcomeWire> {
            let (respond_to, rx) = oneshot::channel();
            let job = L2JobRequest::Ping {
                source_ip: "10.0.0.1".parse().unwrap(),
                target: "10.0.0.2".parse().unwrap(),
                prefix_len: 24,
                vlan: Some(5),
                timeout: Duration::from_millis(250),
                respond_to,
            };
            assert!(self.jobs.send(job).await.is_ok());
            rx
        }

        async fn check_duplicate(&self) -> oneshot::Receiver<L2DuplicateOutcomeWire> {
            let (respond_to, rx) = oneshot::channel();
            let job = L2JobRequest::CheckDuplicate {
                candidate: "10.0.0.1".parse().unwrap(),
                vlan: None,
                timeout: Duration::from_millis(250),
                respond_to,
            };
            assert!(self.jobs.send(job).await.is_ok());
            rx
        }
    }

    /// The helper's end of the connection, played by the test.
    struct FakeHelper(l2_ipc::Receiver<l2_ipc::ClientStream>);

    impl FakeHelper {
        async fn connect() -> Self {
            for _ in 0..200 {
                if let Ok(stream) = l2_ipc::connect(&l2_ipc::endpoint_name()).await {
                    return Self(l2_ipc::receiver(stream));
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            panic!("the manager opened no endpoint");
        }

        async fn send(&mut self, message: L2Message) {
            l2_ipc::send_message(self.0.stream.get_mut(), &message).await.unwrap();
        }

        async fn receive(&mut self) -> Option<L2Message> {
            l2_ipc::recv_message(&mut self.0).await.unwrap()
        }
    }

    /// A manager that is active, with the test as its helper.
    async fn active() -> (Manager, FakeHelper) {
        let manager = start_manager(|_, _| Ok(None));
        manager.commands.send(L2Command::Start).await.unwrap();
        let mut helper = FakeHelper::connect().await;
        helper.send(L2Message::DhcpSnifferStatus { error: Some("no sniffer".to_owned()) }).await;
        helper.send(L2Message::Ready { detail: "ready".to_owned() }).await;
        let status = manager.status_when(|s| matches!(s, L2Status::Active { .. })).await;
        assert!(matches!(status, L2Status::Active { detail } if detail == "ready"));
        let network = manager.status.network();
        helper.send(L2Message::Ready { detail: "moved".to_owned() }).await;
        manager.status_when(|s| matches!(s, L2Status::Active { detail } if detail == "moved")).await;
        assert_ne!(manager.status.network(), network);
        (manager, helper)
    }

    fn is_error(outcome: Result<L2PingOutcomeWire, oneshot::error::RecvError>, text: &str) -> bool {
        matches!(outcome, Ok(L2PingOutcomeWire::Error(e)) if e.contains(text))
    }

    #[tokio::test]
    async fn answers_reach_the_request_they_belong_to() {
        let _endpoint = ENDPOINT.lock().await;
        let (manager, mut helper) = active().await;
        assert_eq!(manager.dhcp.sniffer_error().as_deref(), Some("no sniffer"));

        let (first, second, check) =
            (manager.ping().await, manager.ping().await, manager.check_duplicate().await);
        let mut ids = Vec::new();
        for _ in 0..2 {
            let Some(L2Message::PingRequest { id, prefix_len: 24, vlan: Some(5), timeout_ms: 250, .. }) =
                helper.receive().await
            else {
                panic!("not the ping that was asked for")
            };
            ids.push(id);
        }
        let Some(L2Message::DuplicateCheckRequest { id, .. }) = helper.receive().await else {
            panic!("not the duplicate check that was asked for")
        };
        // Answered in another order than asked, with a stray answer before.
        helper.send(L2Message::PingResponse { id: 999, outcome: L2PingOutcomeWire::Timeout { neighbor: None } }).await;
        helper.send(L2Message::DuplicateCheckResponse { id, outcome: L2DuplicateOutcomeWire::Clear }).await;
        helper
            .send(L2Message::PingResponse { id: ids[1], outcome: L2PingOutcomeWire::Success { rtt_us: 2, neighbor: l2_ipc::L2Neighbor { mac: String::new(), gateway: None } } })
            .await;
        helper.send(L2Message::PingResponse { id: ids[0], outcome: L2PingOutcomeWire::Timeout { neighbor: None } }).await;
        assert!(matches!(check.await, Ok(L2DuplicateOutcomeWire::Clear)));
        assert!(matches!(second.await, Ok(L2PingOutcomeWire::Success { rtt_us: 2, .. })));
        assert!(matches!(first.await, Ok(L2PingOutcomeWire::Timeout { neighbor: None })));
    }

    #[tokio::test]
    async fn a_crashed_helper_fails_open_requests_and_can_be_started_again() {
        let _endpoint = ENDPOINT.lock().await;
        let (manager, mut helper) = active().await;
        let open = manager.ping().await;
        helper.receive().await.unwrap();
        drop(helper);
        assert!(is_error(open.await, "disconnected"));
        let status = manager.status_when(|s| matches!(s, L2Status::Failed { .. })).await;
        assert!(matches!(status, L2Status::Failed { reason } if reason.contains("unexpectedly")));
        assert!(is_error(manager.ping().await.await, "not active"));

        manager.commands.send(L2Command::SwitchOn { start: true }).await.unwrap();
        let mut helper = FakeHelper::connect().await;
        helper.send(L2Message::Ready { detail: String::new() }).await;
        let status = manager.status_when(|s| matches!(s, L2Status::Active { .. })).await;
        assert!(matches!(status, L2Status::Active { .. }));
    }

    #[tokio::test]
    async fn deactivating_tells_the_helper_and_fails_open_requests() {
        let _endpoint = ENDPOINT.lock().await;
        let (manager, mut helper) = active().await;
        let open = manager.ping().await;
        helper.receive().await.unwrap();
        manager.commands.send(L2Command::SwitchOff).await.unwrap();
        assert!(matches!(helper.receive().await, Some(L2Message::Shutdown)));
        assert!(is_error(open.await, "deactivated"));
        assert!(matches!(manager.status.get(), L2Status::Off));
    }

    #[tokio::test]
    async fn a_helper_that_cannot_start_shows_its_reason() {
        let _endpoint = ENDPOINT.lock().await;
        let manager = start_manager(|_, _| Ok(None));
        manager.commands.send(L2Command::Start).await.unwrap();
        let mut helper = FakeHelper::connect().await;
        helper.send(L2Message::Failed { reason: "no raw access".to_owned() }).await;
        let status = manager.status_when(|s| matches!(s, L2Status::Failed { .. })).await;
        assert!(matches!(status, L2Status::Failed { reason } if reason == "no raw access"));

        // A process that ends without connecting, like a declined elevation
        // prompt: the test program itself, which doesn't know `--l2-helper`.
        let manager = start_manager(|_, endpoint| {
            launch_helper(&L2Readiness::Ready { detail: String::new() }, endpoint)
        });
        manager.commands.send(L2Command::Start).await.unwrap();
        let status = manager.status_when(|s| matches!(s, L2Status::Failed { .. })).await;
        assert!(matches!(status, L2Status::Failed { reason } if reason.contains("exited before connecting")));
    }

    /// How often `count_and_decline` showed its elevation prompt.
    static PROMPTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn prompts() -> usize {
        PROMPTS.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// An elevation prompt that the user declines after a moment.
    fn count_and_decline(_: &L2Readiness, _: &str) -> Result<Option<Child>, String> {
        PROMPTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(100));
        Err("declined".to_owned())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_declined_prompt_never_comes_back_by_itself() {
        use crate::net::l2_pinger::{L2PingMethod, L2PingerCommand, L2PingerState, l2_pinger_worker};

        let _endpoint = ENDPOINT.lock().await;
        PROMPTS.store(0, std::sync::atomic::Ordering::SeqCst);
        let manager = start_manager(count_and_decline);
        // Two pingers that keep trying, as fast as they can.
        let (pingers, rx) = mpsc::channel(8);
        let state = L2PingerState::new();
        tokio::spawn(l2_pinger_worker(rx, state.clone(), manager.jobs.clone(), manager.status.clone()));
        for last in [2, 3] {
            let start = L2PingerCommand::Start {
                source_ip: "10.0.0.1".parse().unwrap(),
                target: std::net::Ipv4Addr::new(10, 0, 0, last).into(),
                prefix_len: 24,
                vlan: None,
                timeout: Duration::from_millis(1),
                method: L2PingMethod::Icmp,
            };
            pingers.send(start).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(matches!(manager.status.get(), L2Status::Standby));
        assert_eq!(prompts(), 0, "nobody has started anything");

        // An impatient user: some clicks come while the prompt is open, some
        // after it was declined.
        let declined = |s: &L2Status| matches!(s, L2Status::Failed { .. });
        for _ in 0..50 {
            manager.commands.send(L2Command::Start).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        manager.status_when(declined).await;
        for _ in 0..50 {
            assert!(!matches!(manager.ping().await.await, Ok(L2PingOutcomeWire::Success { .. })));
            manager.commands.send(L2Command::Start).await.unwrap();
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(declined(&manager.status.get()));
        assert_eq!(prompts(), 1);

        // Switching L2 mode on allows exactly one more, also with several
        // clicks, and only once something needs it.
        manager.commands.send(L2Command::SwitchOn { start: false }).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(prompts(), 1);
        for _ in 0..5 {
            manager.commands.send(L2Command::Start).await.unwrap();
        }
        manager.status_when(declined).await;
        for _ in 0..5 {
            manager.commands.send(L2Command::Start).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(prompts(), 2);

        // Switched off, there is none at all.
        manager.commands.send(L2Command::SwitchOff).await.unwrap();
        manager.commands.send(L2Command::Start).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(matches!(manager.status.get(), L2Status::Off));
        assert_eq!(prompts(), 2);
    }

    /// Offline, the helper could do nothing, so there is no elevation prompt.
    #[cfg(target_os = "linux")]
    #[test]
    fn without_a_network_there_is_no_prompt() {
        // This thread gets a network of its own, without any interface that is up.
        let offline = std::thread::spawn(|| {
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                return None; // takes root
            }
            let readiness = L2Readiness::NeedsElevation { detail: String::new() };
            Some(launch_helper(&readiness, "nowhere").map(|_| "asked"))
        });
        let Some(result) = offline.join().unwrap() else {
            eprintln!("skipped: needs root");
            return;
        };
        assert!(matches!(&result, Err(e) if e.starts_with("No usable network interface")), "{result:?}");
    }

    /// Closing the window ends the manager, and that the password prompt.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_open_prompt_ends_with_the_program() {
        static PROMPT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _endpoint = runtime.block_on(ENDPOINT.lock());
        runtime.block_on(async {
            let manager = start_manager(|_, endpoint| {
                // Stands in for pkexec, and waits for a password for a minute.
                let script = env::temp_dir().join(format!("statorius-prompt-{}", std::process::id()));
                std::fs::write(&script, "exec sleep 60").unwrap();
                let child = elevated_command("sh", &script, endpoint).spawn().unwrap();
                PROMPT.store(child.id().unwrap(), std::sync::atomic::Ordering::SeqCst);
                Ok(Some(child))
            });
            manager.commands.send(L2Command::Start).await.unwrap();
            manager.status_when(|s| matches!(s, L2Status::Starting)).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        });
        let prompt = format!("/proc/{}/status", PROMPT.load(std::sync::atomic::Ordering::SeqCst));
        let running = || std::fs::read_to_string(&prompt).is_ok_and(|s| !s.contains("State:\tZ"));
        assert!(running());
        drop(runtime);
        let _ = std::fs::remove_file(env::temp_dir().join(format!("statorius-prompt-{}", std::process::id())));
        for _ in 0..50 {
            if !running() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("the prompt is still open");
    }

    #[tokio::test]
    async fn a_helper_that_is_gone_is_not_started_again() {
        static STARTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let _endpoint = ENDPOINT.lock().await;
        let manager = start_manager(|_, _| {
            STARTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(None)
        });
        manager.commands.send(L2Command::Start).await.unwrap();
        let mut helper = FakeHelper::connect().await;
        helper.send(L2Message::Ready { detail: String::new() }).await;
        manager.status_when(|s| matches!(s, L2Status::Active { .. })).await;
        // One helper serves everything.
        manager.commands.send(L2Command::Start).await.unwrap();
        manager.commands.send(L2Command::SwitchOn { start: true }).await.unwrap();
        let open = manager.ping().await;
        helper.receive().await.unwrap();
        drop(helper);
        assert!(is_error(open.await, "disconnected"));
        for _ in 0..10 {
            manager.commands.send(L2Command::Start).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(matches!(manager.status.get(), L2Status::Failed { .. }));
        assert_eq!(STARTS.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_fast_helper_finds_the_endpoint() {
        let _endpoint = ENDPOINT.lock().await;
        let manager = start_manager(|_, endpoint| {
            #[cfg(unix)]
            let found = std::os::unix::net::UnixStream::connect(endpoint).is_ok();
            #[cfg(windows)]
            let found = std::fs::File::open(format!(r"\\.\pipe\{endpoint}")).is_ok();
            Err(format!("found: {found}"))
        });
        manager.commands.send(L2Command::Start).await.unwrap();
        let status = manager.status_when(|s| matches!(s, L2Status::Failed { .. })).await;
        assert!(matches!(&status, L2Status::Failed { reason } if reason == "found: true"), "{status:?}");
    }

    /// Set to the endpoint for the process that plays the elevated helper.
    #[cfg(target_os = "linux")]
    const HELPER_ENDPOINT: &str = "STATORIUS_TEST_HELPER_ENDPOINT";

    /// Not a test by itself: `a_real_helper_does_every_job` runs it in another
    /// process.
    #[cfg(target_os = "linux")]
    #[test]
    fn helper_process() {
        if let Ok(endpoint) = env::var(HELPER_ENDPOINT) {
            super::super::l2_helper::main(endpoint);
        }
    }

    /// Every system has this user.
    #[cfg(target_os = "linux")]
    const NOBODY: u32 = 65534;

    /// The whole way from a request in the GUI to a frame on the wire and
    /// back. The helper runs as a process of its own on another host, a
    /// network namespace; this computer's kernel answers it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_real_helper_does_every_job() {
        use crate::net::dhcp_sniffer::tests::v6_frame;
        use crate::net::l2_engine::{open_capture, veth_tests::{Cable, ip, network}};

        let _endpoint = ENDPOINT.lock().await;
        let net = network(3);
        let Some(cable) = Cable::new("m", &format!("{net}.1/24"), Some(&format!("{net}.2/24"))) else { return };
        let ns = cable.namespace.as_ref().unwrap();
        assert!(ip(&format!("-n {ns} route add default via {net}.1")));

        let manager = start_manager(|_, endpoint| {
            // The GUI's own user, who the helper becomes.
            std::os::unix::fs::chown(endpoint, Some(NOBODY), None).unwrap();
            Command::new("ip")
                .args(["netns", "exec", &format!("statoriusm{}", std::process::id())])
                .arg(env::current_exe().unwrap())
                .args(["net::l2_manager::tests::helper_process", "--exact"])
                .env(HELPER_ENDPOINT, endpoint)
                // Like pkexec, which passes on nothing: the helper has to find
                // the socket anyway.
                .env("TMPDIR", "/nonexistent")
                .env("PKEXEC_UID", NOBODY.to_string())
                .stdout(Stdio::null())
                .spawn()
                .map(Some)
                .map_err(|e| e.to_string())
        });
        manager.commands.send(L2Command::Start).await.unwrap();
        let status = manager.status_when(|s| !matches!(s, L2Status::Standby | L2Status::Starting)).await;
        assert!(matches!(&status, L2Status::Active { detail } if detail.contains(&cable.far)), "{status:?}");
        assert_eq!(manager.dhcp.sniffer_error(), None);

        // Of root's privileges, raw network access is all that is left, in every
        // thread.
        let helpers = std::process::Command::new("ip").args(["netns", "pids", ns]).output().unwrap();
        let mut threads = 0;
        for pid in String::from_utf8_lossy(&helpers.stdout).split_whitespace() {
            for thread in std::fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
                let text = std::fs::read_to_string(thread.unwrap().path().join("status")).unwrap();
                let is = |line: String| text.lines().any(|l| l.split_whitespace().eq(line.split(' ')));
                if is("Name: helper_process".to_owned()) || text.contains("tokio") {
                    threads += 1;
                    assert!(is(format!("Uid: {NOBODY} {NOBODY} {NOBODY} {NOBODY}")), "{text}");
                    for set in ["CapPrm", "CapEff", "CapBnd"] {
                        assert!(is(format!("{set}: 0000000000002000")), "{text}");
                    }
                }
            }
        }
        assert!(threads > 2, "{threads} threads found");

        let addr = |last: u8| format!("{net}.{last}").parse::<IpAddr>().unwrap();
        let (us, helper, free) = (addr(1), addr(2), addr(99));
        let timeout = Duration::from_millis(500);
        type Job = fn(IpAddr, IpAddr, Duration, oneshot::Sender<L2PingOutcomeWire>) -> L2JobRequest;
        let jobs: [Job; 3] = [
            |source_ip, target, timeout, respond_to| {
                L2JobRequest::Ping { source_ip, target, prefix_len: 24, vlan: None, timeout, respond_to }
            },
            |source_ip, target, timeout, respond_to| {
                L2JobRequest::ArpPing { source_ip, target, vlan: None, timeout, respond_to }
            },
            |source_ip, target, timeout, respond_to| {
                L2JobRequest::TimestampPing { source_ip, target, prefix_len: 24, vlan: None, timeout, respond_to }
            },
        ];
        for (n, job) in jobs.into_iter().enumerate() {
            let (respond_to, answer) = oneshot::channel();
            assert!(manager.jobs.send(job(helper, us, timeout, respond_to)).await.is_ok());
            let outcome = answer.await.unwrap();
            assert!(matches!(outcome, L2PingOutcomeWire::Success { .. }), "job {n}: {outcome:?}");
            let (respond_to, answer) = oneshot::channel();
            assert!(manager.jobs.send(job(helper, free, timeout, respond_to)).await.is_ok());
            let outcome = answer.await.unwrap();
            assert!(!matches!(outcome, L2PingOutcomeWire::Success { .. }), "job {n}: {outcome:?}");
        }
        for (candidate, taken) in [(us, true), (free, false)] {
            let (respond_to, answer) = oneshot::channel();
            let job = L2JobRequest::CheckDuplicate { candidate, vlan: None, timeout, respond_to };
            assert!(manager.jobs.send(job).await.is_ok());
            match answer.await.unwrap() {
                L2DuplicateOutcomeWire::Duplicate { macs } => assert!(taken && macs.len() == 1, "{macs:?}"),
                L2DuplicateOutcomeWire::Clear => assert!(!taken),
                L2DuplicateOutcomeWire::Error(e) => panic!("{e}"),
            }
        }

        // DHCP traffic on the wire reaches the GUI without being asked for.
        let mut wire = open_capture(&cable.context(&format!("{net}.1"))).unwrap();
        let solicit = [1, 0xab, 0xcd, 0xef, 0, 8, 0, 2, 0, 0];
        wire.sendpacket(v6_frame(None, 546, 547, &solicit)).unwrap();
        for _ in 0..200 {
            if !manager.dhcp.snapshot().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(manager.dhcp.snapshot()[0].messages[0].message_type, "SOLICIT");

        // The helper ends by itself, before it would be killed.
        let started = std::time::Instant::now();
        manager.commands.send(L2Command::SwitchOff).await.unwrap();
        let status = manager.status_when(|s| matches!(s, L2Status::Off)).await;
        assert!(matches!(status, L2Status::Off));
        assert!(started.elapsed() < Duration::from_millis(2500), "{:?}", started.elapsed());
    }

    /// Jobs are waiting when L2 mode is switched off. The GUI can't kill the
    /// helper here, as with pkexec or on Windows.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_helper_ends_although_jobs_are_waiting() {
        use crate::net::l2_engine::veth_tests::{Cable, ip, network};

        let _endpoint = ENDPOINT.lock().await;
        let net = network(18);
        let Some(cable) = Cable::new("z", &format!("{net}.1/24"), Some(&format!("{net}.2/24"))) else { return };
        let ns = cable.namespace.clone().unwrap();
        assert!(ip(&format!("-n {ns} route add default via {net}.1")));
        let manager = start_manager(|_, endpoint| {
            Command::new("ip")
                .args(["netns", "exec", &format!("statoriusz{}", std::process::id())])
                .arg(env::current_exe().unwrap())
                .args(["net::l2_manager::tests::helper_process", "--exact"])
                .env(HELPER_ENDPOINT, endpoint)
                .stdout(Stdio::null())
                .spawn()
                .map(|_| None)
                .map_err(|e| e.to_string())
        });
        manager.commands.send(L2Command::Start).await.unwrap();
        let status = manager.status_when(|s| !matches!(s, L2Status::Standby | L2Status::Starting)).await;
        assert!(matches!(&status, L2Status::Active { .. }), "{status:?}");
        // 20 addresses nobody has, each waits 1 s.
        let mut answers = Vec::new();
        for i in 0..20 {
            let (respond_to, answer) = oneshot::channel();
            let candidate = format!("{net}.{}", 100 + i).parse().unwrap();
            let job = L2JobRequest::CheckDuplicate { candidate, vlan: None, timeout: Duration::from_secs(1), respond_to };
            assert!(manager.jobs.send(job).await.is_ok());
            answers.push(answer);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let running = || {
            let out = std::process::Command::new("ip").args(["netns", "pids", &ns]).output().unwrap();
            String::from_utf8_lossy(&out.stdout).split_whitespace().any(|pid| {
                std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| !s.contains(") Z "))
            })
        };
        assert!(running());
        let started = std::time::Instant::now();
        manager.commands.send(L2Command::SwitchOff).await.unwrap();
        manager.status_when(|s| matches!(s, L2Status::Off)).await;
        let inactive = started.elapsed();
        while running() && started.elapsed() < Duration::from_secs(40) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let ended = started.elapsed();
        eprintln!("inactive after {inactive:?}, helper gone after {ended:?}");
        assert!(ended < Duration::from_secs(4), "inactive after {inactive:?}, helper gone after {ended:?}");
    }

    /// The helper has to read on while the engine is busy, to learn that it should
    /// stop. The GUI can't kill it here, as with pkexec or on Windows.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_helper_ends_although_very_many_jobs_are_waiting() {
        use crate::net::l2_engine::veth_tests::{Cable, ip, network};

        let _endpoint = ENDPOINT.lock().await;
        let net = network(28);
        let Some(cable) = Cable::new("q", &format!("{net}.1/24"), Some(&format!("{net}.2/24"))) else { return };
        let ns = cable.namespace.clone().unwrap();
        assert!(ip(&format!("-n {ns} route add default via {net}.1")));
        let manager = start_manager(|_, endpoint| {
            Command::new("ip")
                .args(["netns", "exec", &format!("statoriusq{}", std::process::id())])
                .arg(env::current_exe().unwrap())
                .args(["net::l2_manager::tests::helper_process", "--exact"])
                .env(HELPER_ENDPOINT, endpoint)
                .stdout(Stdio::null())
                .spawn()
                .map(|_| None)
                .map_err(|e| e.to_string())
        });
        manager.commands.send(L2Command::Start).await.unwrap();
        let status = manager.status_when(|s| !matches!(s, L2Status::Standby | L2Status::Starting)).await;
        assert!(matches!(&status, L2Status::Active { .. }), "{status:?}");
        // 100 addresses nobody has, each waits 1 s.
        let mut answers = Vec::new();
        for i in 0..100 {
            let (respond_to, answer) = oneshot::channel();
            let candidate = format!("{net}.{}", 100 + i).parse().unwrap();
            let job = L2JobRequest::CheckDuplicate { candidate, vlan: None, timeout: Duration::from_secs(1), respond_to };
            assert!(manager.jobs.send(job).await.is_ok());
            answers.push(answer);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let running = || {
            let out = std::process::Command::new("ip").args(["netns", "pids", &ns]).output().unwrap();
            String::from_utf8_lossy(&out.stdout).split_whitespace().any(|pid| {
                std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| !s.contains(") Z "))
            })
        };
        assert!(running());
        let started = std::time::Instant::now();
        manager.commands.send(L2Command::SwitchOff).await.unwrap();
        manager.status_when(|s| matches!(s, L2Status::Off)).await;
        let inactive = started.elapsed();
        while running() && started.elapsed() < Duration::from_secs(40) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let ended = started.elapsed();
        eprintln!("inactive after {inactive:?}, helper gone after {ended:?}");
        assert!(ended < Duration::from_secs(4), "inactive after {inactive:?}, helper gone after {ended:?}");
    }
}
