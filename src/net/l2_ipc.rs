//! IPC between the (unprivileged) GUI process and the elevated L2 helper
//! process: a local Unix domain socket on Linux, a named pipe on Windows -
//! both natively supported by tokio, so no extra transport crate is needed.
//! Newline-delimited JSON keeps the wire format trivially debuggable.

use std::io;
use std::net::IpAddr;
#[cfg(unix)]
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use super::dhcp::DhcpMessageWire;

/// Messages exchanged over the connection once it's established.
///
/// `PingRequest`/`DuplicateCheckRequest` carry an `id` so replies can be
/// matched up even though multiple requests can be in flight *from the GUI's
/// point of view* at once (queued). The engine on the helper side still
/// only ever works on one at a time (see `l2_engine`), it just doesn't block
/// the IPC connection itself while doing so.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum L2Message {
    /// Helper -> GUI: capability confirmed, ready for L2 work. Sent again
    /// whenever the helper works in another network.
    Ready { detail: String },
    /// Helper -> GUI: something's wrong even after elevation.
    Failed { reason: String },
    /// GUI -> Helper: please exit gracefully.
    Shutdown,

    /// GUI -> Helper: perform one ICMP-over-L2 echo, from `source_ip` to
    /// `target` - `source_ip` is the address the user intends to send from,
    /// not necessarily this interface's own configured address, and
    /// `prefix_len` the size of the target's network.
    PingRequest {
        id: u64,
        source_ip: IpAddr,
        target: IpAddr,
        prefix_len: u8,
        vlan: Option<u16>,
        timeout_ms: u32,
    },
    /// Helper -> GUI: result of a `PingRequest` with the same `id`.
    PingResponse { id: u64, outcome: L2PingOutcomeWire },

    /// GUI -> Helper: same idea as `PingRequest`, but a bare ARP (V4) /
    /// Neighbor Solicitation (V6) exchange instead of a full ICMP echo -
    /// see `l2_engine::do_arp_ping`. Same field shape as `PingRequest`
    /// deliberately, since the only difference is which job variant the
    /// helper dispatches to.
    ArpPingRequest {
        id: u64,
        source_ip: IpAddr,
        target: IpAddr,
        vlan: Option<u16>,
        timeout_ms: u32,
    },
    /// Helper -> GUI: result of an `ArpPingRequest` with the same `id` -
    /// reuses `L2PingOutcomeWire` unchanged, since an ARP/NDP ping's
    /// possible outcomes (success-with-timing / timeout / error) are
    /// identical in shape to an ICMP ping's.
    ArpPingResponse { id: u64, outcome: L2PingOutcomeWire },

    /// GUI -> Helper: same shape as `PingRequest`, but an ICMP Timestamp
    /// request/reply (type 13/14) instead of echo - see
    /// `l2_engine::do_timestamp_ping`. IPv4-only; the helper reports an
    /// `Error` outcome if either address is IPv6 rather than silently
    /// falling back to echo.
    TimestampPingRequest {
        id: u64,
        source_ip: IpAddr,
        target: IpAddr,
        prefix_len: u8,
        vlan: Option<u16>,
        timeout_ms: u32,
    },
    /// Helper -> GUI: result of a `TimestampPingRequest` with the same
    /// `id` - reuses `L2PingOutcomeWire` unchanged, same as `ArpPingResponse`.
    TimestampPingResponse { id: u64, outcome: L2PingOutcomeWire },

    /// GUI -> Helper: check whether more than one host answers for
    /// `candidate` - a source address the user is considering using, not a
    /// ping target.
    DuplicateCheckRequest {
        id: u64,
        candidate: IpAddr,
        vlan: Option<u16>,
        timeout_ms: u32,
    },
    /// Helper -> GUI: result of a `DuplicateCheckRequest` with the same `id`.
    DuplicateCheckResponse {
        id: u64,
        outcome: L2DuplicateOutcomeWire,
    },

    /// Helper -> GUI: the passive DHCP sniffer (separate from the main L2
    /// Ready/Failed status above, which only covers the job engine's own
    /// capture handle) finished starting up. `error: None` means it's
    /// genuinely listening; `Some(reason)` means it never got going, and
    /// DHCP capture will show nothing until whatever `reason` describes is
    /// fixed. Sent exactly once, right alongside `Ready`/`Failed`.
    DhcpSnifferStatus { error: Option<String> },

    /// Helper -> GUI, unsolicited: one DHCP/BOOTP message the helper's
    /// passive sniffer (`dhcp_sniffer`) just captured and decoded. Unlike
    /// every other helper->GUI message above, there's no matching request
    /// from the GUI side and no `id` - this is a pure event stream, pushed
    /// continuously for as long as L2 mode is active, whether or not
    /// anyone's looking at the DHCP tab right now.
    DhcpEvent(DhcpMessageWire),
}

/// Wire-friendly mirror of `l2_engine::L2PingOutcome` (microseconds
/// instead of `Duration`, which isn't serde-friendly by default).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum L2PingOutcomeWire {
    Success { rtt_us: u64, neighbor: L2Neighbor },
    Timeout { neighbor: Option<L2Neighbor> },
    Error(String),
}

/// The device a ping was sent to on the local network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L2Neighbor {
    pub mac: String,
    /// Set if the ping went through this gateway, so `mac` is the gateway's:
    /// the MAC address of a target behind it can't be seen.
    pub gateway: Option<IpAddr>,
}

/// Wire-friendly mirror of `l2_engine::L2DuplicateOutcome`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum L2DuplicateOutcomeWire {
    Clear,
    Duplicate { macs: Vec<String> },
    Error(String),
}

/// The concrete stream type on the GUI side - the IPC *server*, always: the
/// GUI creates the endpoint and waits for the helper to connect to it.
#[cfg(unix)]
pub type ServerStream = tokio::net::UnixStream;
#[cfg(windows)]
pub type ServerStream = tokio::net::windows::named_pipe::NamedPipeServer;

/// The concrete stream type on the helper side - the IPC *client*.
#[cfg(unix)]
pub type ClientStream = tokio::net::UnixStream;
#[cfg(windows)]
pub type ClientStream = tokio::net::windows::named_pipe::NamedPipeClient;

/// A unique-enough endpoint name for one GUI process's helper session - the
/// PID is unique among currently-running processes, which is all we need. On
/// Unix it is the whole path of the socket: `pkexec` clears the environment, so
/// the helper can't tell from `TMPDIR` where the GUI put it.
pub fn endpoint_name() -> String {
    endpoint_name_of(std::process::id())
}

fn endpoint_name_of(process: u32) -> String {
    let name = format!("statorius-l2-{process}");
    if cfg!(unix) { std::env::temp_dir().join(name + ".sock").display().to_string() } else { name }
}

#[cfg(unix)]
fn endpoint_path(name: &str) -> PathBuf {
    PathBuf::from(name)
}

#[cfg(windows)]
fn endpoint_path(name: &str) -> String {
    format!(r"\\.\pipe\{name}")
}

/// GUI side: the endpoint, existing from `new` on. Create it *before* the
/// helper process is spawned, so the helper can never race ahead of us and
/// fail to find anything to connect to.
#[cfg(unix)]
pub struct Endpoint {
    listener: tokio::net::UnixListener,
    path: PathBuf,
}

#[cfg(unix)]
impl Endpoint {
    pub fn new(name: &str) -> io::Result<Self> {
        let path = endpoint_path(name);
        let _ = std::fs::remove_file(&path); // clear a stale socket from a previous crash
        Ok(Self { listener: tokio::net::UnixListener::bind(&path)?, path })
    }

    /// Waits for the helper to connect.
    pub async fn accept(self) -> io::Result<ServerStream> {
        Ok(self.listener.accept().await?.0)
    }
}

/// The socket file is only needed until the helper has connected, or can't.
#[cfg(unix)]
impl Drop for Endpoint {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(windows)]
pub struct Endpoint(ServerStream);

#[cfg(windows)]
impl Endpoint {
    pub fn new(name: &str) -> io::Result<Self> {
        use tokio::net::windows::named_pipe::ServerOptions;
        ServerOptions::new().first_pipe_instance(true).create(endpoint_path(name)).map(Self)
    }

    /// Waits for the helper to connect.
    pub async fn accept(self) -> io::Result<ServerStream> {
        self.0.connect().await?;
        Ok(self.0)
    }
}

/// Helper side: connect to the endpoint the GUI already created. Fails if it
/// isn't the GUI's: once the GUI has ended, another user could create one with
/// the same name, and give orders to a helper that runs as root.
#[cfg(unix)]
pub async fn connect(name: &str) -> io::Result<ClientStream> {
    let path = endpoint_path(name);
    let stream = tokio::net::UnixStream::connect(&path).await?;
    let owner = stream.peer_cred()?.uid();
    // Set by `pkexec` to the user who called it.
    let caller = std::env::var("PKEXEC_UID").ok().and_then(|uid| uid.parse().ok());
    if !may_give_orders(owner, unsafe { libc::geteuid() }, caller) {
        return Err(not_the_gui(format!("it belongs to user {owner}")));
    }
    Ok(stream)
}

/// Whether the helper, running as `own`, works for the user `owner`. Root can do
/// all the helper can anyway.
#[cfg(unix)]
fn may_give_orders(owner: u32, own: u32, caller: Option<u32>) -> bool {
    owner == 0 || owner == own || Some(owner) == caller
}

fn not_the_gui(reason: String) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, format!("not the GUI's endpoint: {reason}"))
}

/// Helper side, see above. The user can't be compared here: the GUI's may have
/// no administrator rights, and the helper then runs as the one who was entered
/// in the UAC prompt. The endpoint's name has the GUI's process ID instead.
#[cfg(windows)]
pub async fn connect(name: &str) -> io::Result<ClientStream> {
    use tokio::net::windows::named_pipe::ClientOptions;
    const ERROR_PIPE_BUSY: i32 = 231;
    let path = endpoint_path(name);
    for _ in 0..20 {
        match ClientOptions::new().open(&path) {
            Ok(client) => {
                let server = server_process(&client)?;
                if name != endpoint_name_of(server) {
                    return Err(not_the_gui(format!("it belongs to process {server}")));
                }
                return Ok(client);
            }
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "named pipe busy after retries",
    ))
}

/// The ID of the process that created the pipe.
#[cfg(windows)]
fn server_process(client: &ClientStream) -> io::Result<u32> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    let mut id = 0;
    if unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut id) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(id)
}

/// Send one message, newline-delimited JSON.
pub async fn send_message<S>(stream: &mut S, msg: &L2Message) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut line =
        serde_json::to_string(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    line.push('\n');
    stream.write_all(line.as_bytes()).await
}

/// The longest message the helper accepts. Its requests have a few hundred
/// bytes. What the helper sends has no such limit, as a captured DHCP message
/// with many options gets long.
const MAX_REQUEST_LEN: usize = 64 * 1024;

/// The receiving end of a connection.
pub struct Receiver<S> {
    pub(super) stream: BufReader<S>,
    /// What has arrived of the next message.
    line: Vec<u8>,
    max_len: usize,
}

/// For the GUI, which trusts the helper.
pub fn receiver<S: AsyncRead>(stream: S) -> Receiver<S> {
    Receiver { stream: BufReader::new(stream), line: Vec::new(), max_len: usize::MAX }
}

/// For the helper: a message that never ends mustn't use up the memory.
pub fn request_receiver<S: AsyncRead>(stream: S) -> Receiver<S> {
    Receiver { max_len: MAX_REQUEST_LEN, ..receiver(stream) }
}

/// Receive one message. `Ok(None)` means the peer disconnected (EOF).
///
/// Can be given up halfway, as `tokio::select!` does: the receiver keeps what
/// was read of a message for the next call.
pub async fn recv_message<S>(receiver: &mut Receiver<S>) -> io::Result<Option<L2Message>>
where
    S: AsyncRead + Unpin,
{
    loop {
        let arrived = receiver.stream.fill_buf().await?;
        if arrived.is_empty() && receiver.line.is_empty() {
            return Ok(None);
        }
        let end = arrived.iter().position(|&b| b == b'\n');
        let part = &arrived[..end.unwrap_or(arrived.len())];
        if part.len() > receiver.max_len - receiver.line.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "message too long"));
        }
        receiver.line.extend_from_slice(part);
        // Without anything new, the connection ended in the middle of a message.
        let complete = end.is_some() || arrived.is_empty();
        let used = part.len() + usize::from(end.is_some());
        receiver.stream.consume(used);
        if complete {
            let line = std::mem::take(&mut receiver.line);
            return serde_json::from_slice(&line)
                .map(Some)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn through_the_wire(bytes: &[u8]) -> io::Result<Option<L2Message>> {
        recv_message(&mut receiver(bytes)).await
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_socket_file_is_removed_once_connected() {
        let path = std::env::temp_dir().join(format!("statorius-test-ipc-{}.sock", std::process::id()));
        let name = path.display().to_string();
        let endpoint = Endpoint::new(&name).unwrap();
        assert!(endpoint_path(&name).exists());
        let (near, far) = tokio::join!(endpoint.accept(), connect(&name));
        assert!(!endpoint_path(&name).exists());
        let mut reader = receiver(far.unwrap());
        send_message(&mut near.unwrap(), &L2Message::Shutdown).await.unwrap();
        assert!(matches!(recv_message(&mut reader).await, Ok(Some(L2Message::Shutdown))));
        drop(Endpoint::new(&name).unwrap());
        assert!(!endpoint_path(&name).exists());
    }

    #[tokio::test]
    async fn a_message_that_arrives_in_two_parts_is_kept() {
        let (mut near, far) = tokio::io::duplex(1024);
        let mut reader = receiver(far);
        near.write_all(b"\"Shut").await.unwrap();
        tokio::select! {
            biased;
            _ = recv_message(&mut reader) => panic!("half a message"),
            _ = tokio::task::yield_now() => {}
        }
        near.write_all(b"down\"\n").await.unwrap();
        assert!(matches!(recv_message(&mut reader).await, Ok(Some(L2Message::Shutdown))));
    }

    #[tokio::test]
    async fn messages_survive_the_connection_in_order() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let neighbor = L2Neighbor { mac: "02:00:00:00:00:02".to_owned(), gateway: Some(ip("fe80::1")) };
        let messages = [
            L2Message::Ready { detail: "two\nlines \u{e4}".to_owned() },
            L2Message::PingRequest {
                id: u64::MAX,
                source_ip: ip("10.0.0.1"),
                target: ip("10.0.0.2"),
                prefix_len: 24,
                vlan: Some(7),
                timeout_ms: 1000,
            },
            L2Message::DuplicateCheckRequest { id: 2, candidate: ip("2001:db8::1"), vlan: None, timeout_ms: 1 },
            L2Message::PingResponse { id: 1, outcome: L2PingOutcomeWire::Success { rtt_us: 3, neighbor: neighbor.clone() } },
            L2Message::PingResponse { id: 2, outcome: L2PingOutcomeWire::Timeout { neighbor: Some(neighbor) } },
            L2Message::DuplicateCheckResponse {
                id: 2,
                outcome: L2DuplicateOutcomeWire::Duplicate { macs: vec!["02:00:00:00:00:01".to_owned()] },
            },
            L2Message::DhcpSnifferStatus { error: Some("no".to_owned()) },
            L2Message::Shutdown,
        ];
        let (mut near, far) = tokio::io::duplex(64); // smaller than a message
        let expected: Vec<String> = messages.iter().map(|m| format!("{m:?}")).collect();
        let sender = tokio::spawn(async move {
            for message in &messages {
                send_message(&mut near, message).await.unwrap();
            }
        });
        let mut reader = receiver(far);
        for message in expected {
            assert_eq!(format!("{:?}", recv_message(&mut reader).await.unwrap().unwrap()), message);
        }
        sender.await.unwrap();
        assert!(recv_message(&mut reader).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn the_helper_refuses_a_message_without_an_end() {
        let shutdown = |len: usize| [&vec![b' '; len - 10][..], b"\"Shutdown\"\n"].concat();
        let longest = [shutdown(MAX_REQUEST_LEN), shutdown(MAX_REQUEST_LEN)].concat();
        let mut reader = request_receiver(&longest[..]);
        for _ in 0..2 {
            assert!(matches!(recv_message(&mut reader).await, Ok(Some(L2Message::Shutdown))));
        }
        assert!(recv_message(&mut reader).await.unwrap().is_none());
        let too_long = shutdown(MAX_REQUEST_LEN + 1);
        assert!(recv_message(&mut request_receiver(&too_long[..])).await.is_err());

        // Refused before all of it has arrived.
        let error = recv_message(&mut request_receiver(tokio::io::repeat(b'x'))).await.unwrap_err();
        assert_eq!(error.to_string(), "message too long");

        // The GUI takes long messages.
        assert!(matches!(through_the_wire(&too_long).await, Ok(Some(L2Message::Shutdown))));
    }

    #[cfg(unix)]
    #[test]
    fn only_the_user_of_the_gui_and_root_may_give_orders() {
        // Started with `pkexec` by user 1000.
        assert!(may_give_orders(1000, 0, Some(1000)));
        assert!(may_give_orders(0, 0, Some(1000)));
        assert!(!may_give_orders(1001, 0, Some(1000)));
        // Started without it.
        assert!(may_give_orders(1000, 1000, None));
        assert!(!may_give_orders(1001, 1000, None));
        assert!(!may_give_orders(1000, 0, None));
    }

    /// The other end of the pipe belongs to this process, but the name says
    /// that it is another one's.
    #[cfg(windows)]
    #[tokio::test]
    async fn the_helper_refuses_the_pipe_of_another_process() {
        let foreign = endpoint_name_of(std::process::id() + 1);
        let _endpoint = Endpoint::new(&foreign).unwrap();
        assert_eq!(connect(&foreign).await.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn garbage_and_cut_off_messages_are_errors() {
        for bytes in [&b"nonsense\n"[..], b"{\"Unknown\":{}}\n", b"{\"Ready\":{\"det", b"\xff\xfe\n"] {
            assert!(through_the_wire(bytes).await.is_err(), "{bytes:?}");
        }
        assert!(through_the_wire(b"").await.unwrap().is_none());
    }
}
