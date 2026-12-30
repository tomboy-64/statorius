//! The elevated L2 helper process. When the binary is invoked with
//! `--l2-helper <endpoint>`, `main()` runs this instead of the GUI: connect
//! back to the GUI over the local IPC endpoint, resolve the default
//! interface, bring up the job engine and the passive DHCP sniffer on it
//! (strictly in that order - see below), and then relay Ping/ArpPing/
//! DuplicateCheck requests (and stream captured DHCP messages) until told
//! to shut down.
//!
//! On Linux it first gives up everything `pkexec` gave it except raw network
//! access, see `privileges`.
//!
//! This is deliberately the *only* code path in the whole binary that ever
//! runs elevated - the GUI process, `state`, and everything the UI touches
//! stay unprivileged no matter what.

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, oneshot, Mutex};

use super::dhcp::DhcpMessageWire;
use super::dhcp_sniffer;
use super::l2_engine::{self, L2DuplicateOutcome, L2Job, L2PingOutcome};
use super::l2_frame;
use super::l2_ipc::{self, L2DuplicateOutcomeWire, L2Message, L2PingOutcomeWire};

/// The helper process, from its start on. Not `async`, as privileges can only be
/// given up for all threads while there is just one.
pub fn main(endpoint: String) -> ! {
    #[cfg(target_os = "linux")]
    if let Err(e) = super::privileges::keep_only_raw_access() {
        eprintln!("l2-helper: failed to give up root's privileges: {e}");
        std::process::exit(1);
    }
    match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime.block_on(run_l2_helper(endpoint)),
        Err(e) => {
            eprintln!("l2-helper: failed to start: {e}");
            std::process::exit(1);
        }
    }
}

/// Ends the process once the GUI no longer needs it. Returning wouldn't, as the
/// engine first works through all the jobs that are waiting, and an elevated
/// helper is nothing the GUI could kill.
async fn run_l2_helper(endpoint: String) -> ! {
    work_for_gui(endpoint).await;
    std::process::exit(0)
}

async fn work_for_gui(endpoint: String) {
    let stream = match l2_ipc::connect(&endpoint).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("l2-helper: failed to connect back to the GUI: {e}");
            return;
        }
    };

    // Split so we can read incoming requests and write outgoing responses
    // concurrently - jobs can queue up and complete out-of-order relative to
    // each other (the engine still only ever runs one at a time; this split
    // just means the IPC connection itself isn't blocked while it does).
    let (read_half, write_half) = tokio::io::split(stream);
    let reader = l2_ipc::request_receiver(read_half);
    let writer = Arc::new(Mutex::new(write_half));

    let ctx = match l2_frame::resolve_default_interface() {
        Ok(ctx) => ctx,
        Err(e) => {
            let _ = send(
                &writer,
                &L2Message::Failed {
                    reason: format!("No usable network interface: {e}"),
                },
            )
                .await;
            return;
        }
    };

    // The job engine's capture handle is the definitive test of whether
    // elevation actually got us raw access to this interface - opened and
    // awaited to completion *before* anything else touches the interface,
    // so there's never a moment where two capture handles are racing to
    // open the same device (some platforms' capture drivers don't tolerate
    // that cleanly).
    let (job_tx, engine_ready) = l2_engine::spawn_engine(ctx.clone());
    let engine_result = match engine_ready.await {
        Ok(result) => result,
        Err(_) => Err("engine thread ended before starting up".to_owned()),
    };
    if let Err(reason) = engine_result {
        let _ = send(&writer, &L2Message::Failed { reason }).await;
        return;
    }

    // Only now - with the engine's handle already open - does the DHCP
    // sniffer open its own, independent handle on the same interface.
    let (dhcp_rx, dhcp_ready) = dhcp_sniffer::spawn_dhcp_sniffer(ctx.clone());
    let dhcp_outcome = match dhcp_ready.await {
        Ok(result) => result,
        Err(_) => Err("sniffer thread ended before starting up".to_owned()),
    };
    if send(&writer, &L2Message::DhcpSnifferStatus { error: dhcp_outcome.err() }).await.is_err() {
        eprintln!("l2-helper: failed to report DHCP sniffer status to the GUI");
        return;
    }

    let detail = format!("Opened '{}' in promiscuous mode.", ctx.name);
    if send(&writer, &L2Message::Ready { detail }).await.is_err() {
        eprintln!("l2-helper: failed to report status to the GUI");
        return;
    }
    let following =
        l2_engine::follow_network_changes(ctx, job_tx.clone(), l2_engine::NETWORK_CHECK_INTERVAL);
    tokio::spawn(following);
    serve(reader, writer, job_tx, dhcp_rx).await;
}

/// Works for the GUI until it says to stop or goes away.
async fn serve<R, W>(
    mut reader: l2_ipc::Receiver<R>,
    writer: Arc<Mutex<W>>,
    job_tx: mpsc::UnboundedSender<L2Job>,
    mut dhcp_rx: mpsc::UnboundedReceiver<Result<DhcpMessageWire, String>>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut sniffing = true;
    loop {
        tokio::select! {
            // Purely passive - decoded messages get relayed to the GUI as
            // soon as they arrive, with no id and no matching request; see
            // `L2Message::DhcpEvent`. `None` here means the sniffer thread
            // itself has exited (e.g. the interface disappeared) or never
            // started - nothing to shut down over that; the rest of the
            // helper keeps working. The closed channel must not be asked
            // again: it answers at once, every time.
            dhcp_msg = dhcp_rx.recv(), if sniffing => {
                let Some(dhcp_msg) = dhcp_msg else {
                    sniffing = false;
                    continue;
                };
                let message = match dhcp_msg {
                    Ok(message) => L2Message::DhcpEvent(message),
                    Err(reason) => L2Message::DhcpSnifferStatus { error: Some(reason) },
                };
                let _ = send(&writer, &message).await;
            }

            incoming = l2_ipc::recv_message(&mut reader) => {
        match incoming {
            Ok(Some(L2Message::Shutdown)) | Ok(None) => break,
            Ok(Some(L2Message::PingRequest {
                        id,
                        source_ip,
                        target,
                        prefix_len,
                        vlan,
                        timeout_ms,
                    })) => {
                let (tx, rx) = oneshot::channel();
                let job = L2Job::Ping {
                    source_ip,
                    target,
                    prefix_len,
                    vlan,
                    timeout: std::time::Duration::from_millis(timeout_ms as u64),
                    respond_to: tx,
                };
                if job_tx.send(job).is_err() {
                    let _ = send(
                        &writer,
                        &L2Message::PingResponse {
                            id,
                            outcome: L2PingOutcomeWire::Error("L2 engine unavailable".to_owned()),
                        },
                    )
                        .await;
                    continue;
                }
                // Each request's own wait happens on its own spawned task, so
                // a slow ping never blocks reading the *next* incoming
                // request off the connection - only the engine's single
                // dedicated thread enforces "one ping in flight at a time".
                let writer = writer.clone();
                tokio::spawn(async move {
                    let outcome = ping_outcome_to_wire(rx.await);
                    let _ = send(&writer, &L2Message::PingResponse { id, outcome }).await;
                });
            }
            Ok(Some(L2Message::ArpPingRequest {
                        id,
                        source_ip,
                        target,
                        vlan,
                        timeout_ms,
                    })) => {
                let (tx, rx) = oneshot::channel();
                let job = L2Job::ArpPing {
                    source_ip,
                    target,
                    vlan,
                    timeout: std::time::Duration::from_millis(timeout_ms as u64),
                    respond_to: tx,
                };
                if job_tx.send(job).is_err() {
                    let _ = send(
                        &writer,
                        &L2Message::ArpPingResponse {
                            id,
                            outcome: L2PingOutcomeWire::Error("L2 engine unavailable".to_owned()),
                        },
                    )
                        .await;
                    continue;
                }
                let writer = writer.clone();
                tokio::spawn(async move {
                    let outcome = ping_outcome_to_wire(rx.await);
                    let _ = send(&writer, &L2Message::ArpPingResponse { id, outcome }).await;
                });
            }
            Ok(Some(L2Message::TimestampPingRequest {
                        id,
                        source_ip,
                        target,
                        prefix_len,
                        vlan,
                        timeout_ms,
                    })) => {
                let (tx, rx) = oneshot::channel();
                let job = L2Job::TimestampPing {
                    source_ip,
                    target,
                    prefix_len,
                    vlan,
                    timeout: std::time::Duration::from_millis(timeout_ms as u64),
                    respond_to: tx,
                };
                if job_tx.send(job).is_err() {
                    let _ = send(
                        &writer,
                        &L2Message::TimestampPingResponse {
                            id,
                            outcome: L2PingOutcomeWire::Error("L2 engine unavailable".to_owned()),
                        },
                    )
                        .await;
                    continue;
                }
                let writer = writer.clone();
                tokio::spawn(async move {
                    let outcome = ping_outcome_to_wire(rx.await);
                    let _ = send(&writer, &L2Message::TimestampPingResponse { id, outcome }).await;
                });
            }
            Ok(Some(L2Message::DuplicateCheckRequest {
                        id,
                        candidate,
                        vlan,
                        timeout_ms,
                    })) => {
                let (tx, rx) = oneshot::channel();
                let job = L2Job::CheckDuplicate {
                    candidate,
                    vlan,
                    timeout: std::time::Duration::from_millis(timeout_ms as u64),
                    respond_to: tx,
                };
                if job_tx.send(job).is_err() {
                    let _ = send(
                        &writer,
                        &L2Message::DuplicateCheckResponse {
                            id,
                            outcome: L2DuplicateOutcomeWire::Error(
                                "L2 engine unavailable".to_owned(),
                            ),
                        },
                    )
                        .await;
                    continue;
                }
                let writer = writer.clone();
                tokio::spawn(async move {
                    let outcome = match rx.await {
                        Ok(L2DuplicateOutcome::Clear) => L2DuplicateOutcomeWire::Clear,
                        Ok(L2DuplicateOutcome::Duplicate { macs }) => {
                            L2DuplicateOutcomeWire::Duplicate { macs }
                        }
                        Ok(L2DuplicateOutcome::Error(e)) => L2DuplicateOutcomeWire::Error(e),
                        Err(_) => {
                            L2DuplicateOutcomeWire::Error("engine dropped the request".to_owned())
                        }
                    };
                    let _ = send(&writer, &L2Message::DuplicateCheckResponse { id, outcome }).await;
                });
            }
            Ok(Some(_)) => continue, // Ready/Failed/etc. from us, not for us to receive
            Err(e) => {
                eprintln!("l2-helper: IPC error, exiting: {e}");
                break;
            }
        }
            }
        }
    }
}

/// The engine's answer to any kind of ping, as sent to the GUI.
fn ping_outcome_to_wire(outcome: Result<L2PingOutcome, oneshot::error::RecvError>) -> L2PingOutcomeWire {
    match outcome {
        Ok(L2PingOutcome::Success { rtt }) => {
            L2PingOutcomeWire::Success { rtt_us: rtt.as_micros() as u64 }
        }
        Ok(L2PingOutcome::Timeout) => L2PingOutcomeWire::Timeout,
        Ok(L2PingOutcome::Error(e)) => L2PingOutcomeWire::Error(e),
        Err(_) => L2PingOutcomeWire::Error("engine dropped the request".to_owned()),
    }
}

async fn send<W>(writer: &Arc<Mutex<W>>, msg: &L2Message) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut guard = writer.lock().await;
    l2_ipc::send_message(&mut *guard, msg).await
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::time::Duration;

    /// Processor time this thread has used.
    #[cfg(target_os = "linux")]
    pub fn cpu_time() -> Duration {
        let mut time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) }, 0);
        Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_helper_idles_without_a_dhcp_sniffer() {
        let (gui, helper) = tokio::io::duplex(4096);
        let (read_half, write_half) = tokio::io::split(helper);
        let (job_tx, _jobs) = mpsc::unbounded_channel();
        let (_, dhcp_rx) = mpsc::unbounded_channel(); // closed, as if it never started
        let serving = tokio::spawn(serve(
            l2_ipc::request_receiver(read_half),
            Arc::new(Mutex::new(write_half)),
            job_tx,
            dhcp_rx,
        ));
        let before = cpu_time();
        tokio::time::sleep(Duration::from_millis(600)).await;
        let used = cpu_time() - before;
        assert!(used < Duration::from_millis(200), "{used:?}");
        drop(gui);
        tokio::time::timeout(Duration::from_secs(5), serving).await.unwrap().unwrap();
    }

    #[test]
    fn round_trip_times_below_a_millisecond_reach_the_gui() {
        let outcome = ping_outcome_to_wire(Ok(L2PingOutcome::Success { rtt: Duration::from_nanos(322_263) }));
        assert!(matches!(outcome, L2PingOutcomeWire::Success { rtt_us: 322 }), "{outcome:?}");
    }
}
