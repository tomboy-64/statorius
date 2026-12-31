//! The L2 job engine: owns the one raw capture handle for the whole helper
//! process, and processes jobs **strictly one at a time** off a single
//! channel on a single dedicated OS thread. That's the entire mechanism
//! behind "never more than one ping in flight" - there's no concurrency here
//! to reason about, by construction, not by a lock we have to remember to
//! take.
//!
//! Every job branches on `IpAddr::V4`/`V6` right at the top - V4 uses ARP +
//! ICMPv4, V6 uses NDP + ICMPv6 (see `l2_frame` for both). The
//! actual send/wait/match loop shape is identical either way; only frame
//! construction and reply matching differ.
//!
//! Duplicate checking is about the *source* IP the user intends to ping
//! from, not the ping target: before claiming an address as ours, we check
//! whether anyone else already answers for it, using the standard
//! address-availability probes (RFC 5227 ARP Probe for V4, RFC 4862
//! Duplicate Address Detection for V6) - both of which use an *unspecified*
//! sender address, distinct from the normal "I'm already using this
//! address" resolution request `resolve_mac_v4` sends when actually routing a
//! ping.
//!
//! `L2Job` is the extension point for scan methods: each variant (e.g.
//! `ArpPing`) is handled by its own `do_*` function, reusing `l2_frame`'s
//! Ethernet/VLAN/IPv4/IPv6 building blocks and this one-at-a-time
//! processing loop - only the L4 build/match logic is specific to a method.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use pnet_base::MacAddr;
use tokio::sync::{mpsc, oneshot};

use super::gateway;
use super::l2_ipc::L2Neighbor;
use super::l2_frame::{
    self, build_arp_probe, build_arp_reply, build_arp_request, build_ethernet_frame,
    build_icmp_echo_request, build_icmp_timestamp_request, build_icmpv6_echo_request,
    build_ipv4_packet, build_ipv6_packet, build_neighbor_advertisement, build_neighbor_solicitation,
    multicast_mac_for_ipv6, parse_arp_reply, parse_arp_request, parse_icmp_echo_reply,
    parse_icmp_timestamp_reply, parse_icmpv6_echo_reply, parse_ipv4, parse_ipv6, parse_link,
    parse_neighbor_advertisement, parse_neighbor_solicitation, solicited_node_multicast,
    InterfaceContext, BROADCAST_MAC,
};

/// One outstanding piece of work for the engine. Each variant carries its
/// own `oneshot` reply channel, so callers just `await` their own result
/// without needing to correlate anything themselves - that bookkeeping
/// happens one layer up, in `l2_helper`, which maps IPC request ids to these
/// oneshots. Addresses being plain `IpAddr` (rather than separate V4/V6
/// variants) keeps the job type - and everything above it in
/// `l2_manager`/`l2_pinger` - address-family-agnostic; only this file
/// actually branches on which family it is.
pub enum L2Job {
    /// Ping `target`, using `source_ip` as the packet's source address (the
    /// address the user intends to send *from* - not necessarily this
    /// interface's own configured address). `prefix_len` is the size of the
    /// target's network, which decides whether `target` is asked directly or
    /// through the gateway - see `next_hop_v4`.
    Ping {
        source_ip: IpAddr,
        target: IpAddr,
        prefix_len: u8,
        vlan: Option<u16>,
        timeout: Duration,
        respond_to: oneshot::Sender<L2PingOutcome>,
    },
    /// Same idea as `Ping`, but a bare ARP (V4) / Neighbor Solicitation
    /// (V6) exchange instead of a full ICMP echo - see `do_arp_ping`.
    ArpPing {
        source_ip: IpAddr,
        target: IpAddr,
        vlan: Option<u16>,
        timeout: Duration,
        respond_to: oneshot::Sender<L2PingOutcome>,
    },
    /// Same idea as `Ping`, but an ICMP Timestamp request/reply (type
    /// 13/14) instead of echo - IPv4-only, no ICMPv6 equivalent (see
    /// `l2_frame`'s dedicated section). Useful as a second data point:
    /// some stacks/firewalls let one ICMP type through while blocking
    /// another.
    TimestampPing {
        source_ip: IpAddr,
        target: IpAddr,
        prefix_len: u8,
        vlan: Option<u16>,
        timeout: Duration,
        respond_to: oneshot::Sender<L2PingOutcome>,
    },
    /// Check whether `candidate` (an address the user is considering using
    /// as a source) is already claimed by someone else on the network.
    CheckDuplicate {
        candidate: IpAddr,
        vlan: Option<u16>,
        timeout: Duration,
        respond_to: oneshot::Sender<L2DuplicateOutcome>,
    },
    /// The addresses or gateways of the interface are others now.
    NetworkChanged(InterfaceContext),
    /// Work on this interface from now on: another one, or the same after it
    /// was gone. The capture that is open is of no use then.
    Reopen { ctx: InterfaceContext, respond_to: oneshot::Sender<Result<(), String>> },
}

#[derive(Debug, Clone)]
pub enum L2PingOutcome {
    Success { rtt: Duration, neighbor: L2Neighbor },
    /// `neighbor` is there if the MAC address was found just before, so the
    /// target (or gateway) is present although the ping got no answer.
    Timeout { neighbor: Option<L2Neighbor> },
    Error(String),
}

#[derive(Debug, Clone)]
pub enum L2DuplicateOutcome {
    /// Zero or one distinct MAC answered - nothing to flag.
    Clear,
    /// More than one distinct MAC answered for the same IP.
    Duplicate { macs: Vec<String> },
    Error(String),
}

/// (VLAN, IP) -> MAC, so a continuously-pinged target doesn't need a fresh
/// ARP/NDP resolution every single round. The VLAN is part of the key because
/// each one is its own network: the same address can be a different host
/// there, or nobody. Shared across both address families since `IpAddr`
/// already distinguishes them. An entry lasts until a ping that used it gets
/// no answer, and is asked for again after `MAC_RECHECK_INTERVAL`; that way a
/// replaced device or gateway is found again.
type NeighborCache = HashMap<(Option<u16>, IpAddr), Neighbor>;

/// The address may move to another device while the old one still answers.
const MAC_RECHECK_INTERVAL: Duration = Duration::from_secs(30);

struct Neighbor {
    mac: MacAddr,
    /// When the network was last asked for it.
    asked: Instant,
}

impl Neighbor {
    fn new(mac: MacAddr) -> Self {
        Self { mac, asked: Instant::now() }
    }
}

/// The MAC address for `key`, unless it is unknown or has to be asked for
/// again.
fn cached_mac(cache: &NeighborCache, key: &(Option<u16>, IpAddr)) -> Option<MacAddr> {
    cache.get(key).filter(|n| n.asked.elapsed() < MAC_RECHECK_INTERVAL).map(|n| n.mac)
}

/// The MAC address to send a packet to.
#[derive(Debug, PartialEq)]
struct Resolved {
    mac: MacAddr,
    /// Whether the network has just said so, instead of the cache.
    confirmed: bool,
}

impl Resolved {
    /// Whom a ping to `target` goes to if this is the MAC address of `hop`.
    fn neighbor(&self, hop: IpAddr, target: IpAddr) -> L2Neighbor {
        L2Neighbor { mac: self.mac.to_string(), gateway: (hop != target).then_some(hop) }
    }

    /// The outcome if that ping gets no answer.
    fn timeout(&self, hop: IpAddr, target: IpAddr) -> L2PingOutcome {
        L2PingOutcome::Timeout { neighbor: self.confirmed.then(|| self.neighbor(hop, target)) }
    }
}

/// Remembers what the network answered when asked for `key`. Without an answer,
/// a MAC address known from before is still good: if it isn't, the ping to it
/// fails, which drops it.
fn update_cache(
    cache: &mut NeighborCache,
    key: (Option<u16>, IpAddr),
    answer: Option<MacAddr>,
) -> Result<Resolved, Unresolved> {
    let mac = answer.or_else(|| cache.get(&key).map(|n| n.mac)).ok_or(Unresolved::NoAnswer)?;
    cache.insert(key, Neighbor::new(mac));
    Ok(Resolved { mac, confirmed: answer.is_some() })
}

/// How the reason begins if the interface can't be opened.
pub const OPEN_FAILED: &str = "failed to open";

/// Start the engine on its own blocking OS thread against the given
/// (already-resolved) interface. Returns the channel to send jobs to (without
/// a limit, so that `l2_helper` never waits for the engine instead of reading
/// what the GUI says), plus
/// a one-shot that fires once the capture handle has either opened or
/// definitively failed to - `l2_helper` waits for this to settle before
/// doing anything else downstream (dispatching jobs, starting the DHCP
/// sniffer's own handle on the same interface). Call once, from the helper
/// process's startup.
pub fn spawn_engine(
    ctx: InterfaceContext,
) -> (mpsc::UnboundedSender<L2Job>, oneshot::Receiver<Result<(), String>>) {
    let (tx, rx) = mpsc::unbounded_channel::<L2Job>();
    let (ready_tx, ready_rx) = oneshot::channel();
    tokio::task::spawn_blocking(move || engine_loop(ctx, rx, ready_tx));
    (tx, ready_rx)
}

fn open_failure(ctx: &InterfaceContext, e: &crate::pcap::Error) -> String {
    format!("{OPEN_FAILED} '{}': {e}", ctx.name)
}

fn engine_loop(
    mut ctx: InterfaceContext,
    mut rx: mpsc::UnboundedReceiver<L2Job>,
    ready_tx: oneshot::Sender<Result<(), String>>,
) {
    let mut cap = match open_capture(&ctx) {
        Ok(c) => c,
        Err(e) => {
            let _ = ready_tx.send(Err(open_failure(&ctx, &e)));
            return;
        }
    };
    let _ = ready_tx.send(Ok(()));

    let mut neighbor_cache = NeighborCache::new();
    let mut next_identifier: u16 = 1;

    while let Some(job) = rx.blocking_recv() {
        match job {
            L2Job::Ping {
                source_ip,
                target,
                prefix_len,
                vlan,
                timeout,
                respond_to,
            } => {
                let ident = next_identifier;
                next_identifier = next_identifier.wrapping_add(1);
                let outcome = do_ping(
                    &mut cap,
                    &ctx,
                    &mut neighbor_cache,
                    source_ip,
                    target,
                    prefix_len,
                    vlan,
                    ident,
                    timeout,
                );
                let _ = respond_to.send(outcome);
            }
            L2Job::ArpPing {
                source_ip,
                target,
                vlan,
                timeout,
                respond_to,
            } => {
                let outcome = do_arp_ping(&mut cap, &ctx, source_ip, target, vlan, timeout);
                let _ = respond_to.send(outcome);
            }
            L2Job::TimestampPing {
                source_ip,
                target,
                prefix_len,
                vlan,
                timeout,
                respond_to,
            } => {
                let ident = next_identifier;
                next_identifier = next_identifier.wrapping_add(1);
                let outcome = do_timestamp_ping(
                    &mut cap,
                    &ctx,
                    &mut neighbor_cache,
                    source_ip,
                    target,
                    prefix_len,
                    vlan,
                    ident,
                    timeout,
                );
                let _ = respond_to.send(outcome);
            }
            L2Job::CheckDuplicate {
                candidate,
                vlan,
                timeout,
                respond_to,
            } => {
                let outcome = do_duplicate_check(&mut cap, &ctx, candidate, vlan, timeout);
                let _ = respond_to.send(outcome);
            }
            L2Job::NetworkChanged(changed) => {
                ctx = changed;
                // Perhaps it is another network, with the same addresses.
                neighbor_cache.clear();
            }
            L2Job::Reopen { ctx: new, respond_to } => {
                let opened = open_capture(&new).map_err(|e| open_failure(&new, &e));
                let _ = respond_to.send(opened.map(|new_cap| {
                    cap = new_cap;
                    ctx = new;
                    neighbor_cache.clear();
                }));
            }
        }
    }
}

/// How often `follow_network_changes` looks.
pub const NETWORK_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// Tells the engine when the interface gets other addresses or gateways, for
/// example in another network, and lets it move when the interface comes back
/// after it was gone, or when another one becomes the default. Each change is
/// also sent to `changes` once the engine knows about it. Runs until the engine
/// ends or this is aborted.
pub async fn follow_network_changes(
    ctx: InterfaceContext,
    jobs: mpsc::UnboundedSender<L2Job>,
    changes: mpsc::UnboundedSender<Change>,
    interval: Duration,
) {
    let Ok(mut follower) = tokio::task::spawn_blocking(move || Follower::new(ctx)).await else { return };
    loop {
        tokio::time::sleep(interval).await;
        let looked = tokio::task::spawn_blocking(move || {
            let change = follower.look();
            (follower, change)
        });
        let Ok((looked, change)) = looked.await else { return };
        follower = looked;
        match change {
            None => {}
            Some(Change::Network(ctx)) => {
                if jobs.send(L2Job::NetworkChanged(ctx.clone())).is_err() {
                    return;
                }
                let _ = changes.send(Change::Network(ctx));
            }
            Some(Change::Interface(ctx)) => {
                let (respond_to, opened) = oneshot::channel();
                if jobs.send(L2Job::Reopen { ctx: ctx.clone(), respond_to }).is_err() {
                    return;
                }
                match opened.await {
                    Ok(Ok(())) => {
                        let _ = changes.send(Change::Interface(ctx));
                    }
                    Ok(Err(e)) => {
                        eprintln!("l2-helper: {e}");
                        follower.known = None; // tries again next time
                    }
                    Err(_) => return,
                }
            }
        }
    }
}

pub enum Change {
    /// The same interface has other addresses or gateways.
    Network(InterfaceContext),
    /// Another interface, or the same one again.
    Interface(InterfaceContext),
}

/// What `follow_network_changes` knows about the interfaces.
struct Follower {
    current: InterfaceContext,
    /// `None` while the interface is gone or has no address.
    known: Option<NetworkState>,
    /// The name of the last default interface that is or was usable.
    default: Option<String>,
    /// A default interface that isn't usable, such as that of a VPN, which has
    /// no MAC address.
    rejected: Option<NetworkState>,
}

impl Follower {
    fn new(current: InterfaceContext) -> Self {
        let devices = crate::pcap::Device::list().unwrap_or_default();
        let known = NetworkState::of(&current.name, current.index, &devices);
        Self { current, known, default: default_interface(&devices), rejected: None }
    }

    /// Only a change is worth the full look with `resolve_interface`, for which
    /// `default_net` sends packets on Windows.
    fn look(&mut self) -> Option<Change> {
        let devices = crate::pcap::Device::list().ok()?;
        if let Some(name) = default_interface(&devices).filter(|name| self.default.as_ref() != Some(name)) {
            if name == self.current.name {
                self.default = Some(name);
            } else {
                let state = NetworkState::of(&name, 0, &devices);
                if state.is_some() && state != self.rejected {
                    if let Ok(context) = l2_frame::resolve_interface(&name) {
                        (self.current, self.known) = (context.clone(), state);
                        (self.default, self.rejected) = (Some(name), None);
                        return Some(Change::Interface(context));
                    }
                    self.rejected = state;
                }
            }
        }

        let now = NetworkState::of(&self.current.name, self.current.index, &devices);
        if now == self.known {
            return None;
        }
        let Some(now) = now else {
            self.known = None;
            return None;
        };
        let context = l2_frame::resolve_interface(&self.current.name).ok()?;
        let same = self.known.as_ref().is_some_and(|known| known.index == now.index);
        (self.current, self.known) = (context.clone(), Some(now));
        Some(if same { Change::Network(context) } else { Change::Interface(context) })
    }
}

/// What a `Follower` compares, cheap to find out.
#[derive(Clone, PartialEq)]
struct NetworkState {
    /// An interface that was gone comes back with another one. `None` where
    /// that isn't known.
    index: Option<u32>,
    addresses: Vec<IpAddr>,
    ipv4_gateway: Option<Ipv4Addr>,
    ipv6_gateway: Option<Ipv6Addr>,
}

impl NetworkState {
    /// `None` while there is no such interface or it has no address.
    fn of(name: &str, index: u32, devices: &[crate::pcap::Device]) -> Option<Self> {
        let device = devices.iter().find(|device| is_device_of(device, name))?;
        let mut addresses: Vec<IpAddr> = device.addresses.iter().map(|a| a.addr).collect();
        addresses.sort();
        (!addresses.is_empty()).then(|| Self {
            index: current_index(name),
            addresses,
            ipv4_gateway: gateway::find_ipv4(name, index),
            ipv6_gateway: gateway::find_ipv6(name, index),
        })
    }
}

#[cfg(target_os = "linux")]
fn current_index(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

#[cfg(not(target_os = "linux"))]
fn current_index(_name: &str) -> Option<u32> {
    None
}

/// The name of the interface that `l2_frame::resolve_default_interface` would
/// find, without sending packets.
fn default_interface(devices: &[crate::pcap::Device]) -> Option<String> {
    // Only looks up the route.
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("1.1.1.1:80").ok()?;
    let address = socket.local_addr().ok()?.ip();
    let device = devices.iter().find(|device| device.addresses.iter().any(|a| a.addr == address))?;
    Some(device.name.strip_prefix(NPCAP_PREFIX).unwrap_or(&device.name).to_owned())
}

/// `pub(crate)` (not just `fn`) so `dhcp_sniffer` can open its own,
/// independent capture handle on the same interface with the exact same
/// settings, rather than duplicating them - it never shares *this* handle,
/// since that would mean competing with the job engine's one-at-a-time
/// send/wait loop for reads.
///
/// See `device_of` for how the interface is found.
pub(crate) fn open_capture(ctx: &InterfaceContext) -> Result<crate::pcap::Capture<crate::pcap::Active>, crate::pcap::Error> {
    let device = device_of(&ctx.name, ctx.ipv4, crate::pcap::Device::list()?)
        .ok_or_else(|| {
            crate::pcap::Error::PcapError(format!(
                "no pcap device found matching interface '{}' (name or address {})",
                ctx.name, ctx.ipv4
            ))
        })?;
    crate::pcap::Capture::from_device(device)?
        .promisc(true)
        .snaplen(65535)
        .immediate_mode(true)
        .timeout(100)
        .open()
}

/// The capture device of the interface. By name first: on Linux and macOS,
/// `default-net` and `pcap` both report the plain one, e.g. "eth0". On
/// Windows, `default-net` reports the bare adapter GUID ("{4D36E972-...}"),
/// and Npcap the same with a prefix ("\\Device\\NPF_{4D36E972-...}").
///
/// The interface's IPv4 address is only the last resort, as several devices
/// can have the same one.
const NPCAP_PREFIX: &str = "\\Device\\NPF_";

fn is_device_of(device: &crate::pcap::Device, name: &str) -> bool {
    let adapter = device.name.get(NPCAP_PREFIX.len()..).filter(|_| device.name.starts_with(NPCAP_PREFIX));
    device.name == name || adapter.is_some_and(|adapter| adapter.eq_ignore_ascii_case(name))
}

fn device_of(name: &str, ipv4: Ipv4Addr, mut devices: Vec<crate::pcap::Device>) -> Option<crate::pcap::Device> {
    let position = devices
        .iter()
        .position(|d| is_device_of(d, name))
        .or_else(|| {
            let has_address = |d: &crate::pcap::Device| d.addresses.iter().any(|a| a.addr == IpAddr::V4(ipv4));
            devices.iter().position(has_address)
        })?;
    Some(devices.swap_remove(position))
}

/// Read captured frames for up to `deadline`, calling `on_frame` for each -
/// return early as soon as `on_frame` returns `Some`. Shared by ARP/NDP
/// resolution, duplicate-checking, and ICMP(v6) echo waiting, each with its
/// own `on_frame` matcher.
fn read_until<T>(
    cap: &mut crate::pcap::Capture<crate::pcap::Active>,
    deadline: Instant,
    mut on_frame: impl FnMut(&[u8]) -> Option<T>,
) -> Option<T> {
    while Instant::now() < deadline {
        match cap.next_packet() {
            Ok(packet) => {
                if let Some(result) = on_frame(packet.data) {
                    return Some(result);
                }
            }
            Err(crate::pcap::Error::TimeoutExpired) => continue,
            Err(_) => continue, // a single bad read shouldn't abort the whole wait
        }
    }
    None
}

/// Whose MAC address a packet from `source_ip` to `target` needs, and the
/// address to ask for it with.
///
/// Sender and target reach each other directly if they are in the same network,
/// which `prefix_len` gives the size of. That need not be the interface's own
/// network, for example on another VLAN; the hosts there may only answer
/// questions from it, so `source_ip` asks. Otherwise the interface's own
/// configuration decides whether to go through the gateway.
fn next_hop_v4(
    ctx: &InterfaceContext,
    source_ip: Ipv4Addr,
    target: Ipv4Addr,
    prefix_len: u8,
) -> Result<(Ipv4Addr, Ipv4Addr), String> {
    if ctx.is_on_link(target) {
        Ok((target, ctx.ipv4))
    } else if l2_frame::same_network_v4((source_ip, prefix_len), target) {
        Ok((target, source_ip))
    } else {
        let gateway = ctx.gateway.ok_or("Target is off-link and no default IPv4 gateway is known")?;
        Ok((gateway, ctx.ipv4))
    }
}

/// `next_hop_v4` for IPv6.
fn next_hop_v6(
    ctx: &InterfaceContext,
    source_ip: Ipv6Addr,
    target: Ipv6Addr,
    prefix_len: u8,
) -> Result<(Ipv6Addr, Ipv6Addr), String> {
    let hop = if ctx.is_on_link_v6(target) {
        target
    } else if l2_frame::same_network_v6((source_ip, prefix_len), target) {
        return Ok((target, source_ip));
    } else {
        ctx.ipv6_gateway.ok_or("Target is off-link and no default IPv6 gateway is known")?
    };
    let asker = ctx.ipv6_towards(hop).ok_or("This interface has no IPv6 address configured")?;
    Ok((hop, asker))
}

/// Why a MAC address is unknown.
#[derive(Debug, PartialEq)]
enum Unresolved {
    NoAnswer,
    Error(String),
}

/// What that means for a ping to `target`, sent to `hop`: a target that doesn't
/// answer is absent, but behind a silent gateway it may well be there.
fn unresolved(reason: Unresolved, hop: IpAddr, target: IpAddr) -> L2PingOutcome {
    match reason {
        Unresolved::NoAnswer if hop == target => L2PingOutcome::Timeout { neighbor: None },
        Unresolved::NoAnswer => L2PingOutcome::Error(format!("The gateway {hop} does not answer")),
        Unresolved::Error(e) => L2PingOutcome::Error(e),
    }
}

/// Resolve `target`'s MAC with ARP (checking the cache first), asking as
/// `asker`. Takes the *first* reply - used for actually routing a
/// ping (a genuine "I'm here, who are you" exchange), as opposed to
/// `do_duplicate_check`, which uses an unspecified sender and deliberately
/// keeps listening for more than one reply.
fn resolve_mac_v4(
    cap: &mut crate::pcap::Capture<crate::pcap::Active>,
    ctx: &InterfaceContext,
    cache: &mut NeighborCache,
    asker: Ipv4Addr,
    target: Ipv4Addr,
    vlan: Option<u16>,
    timeout: Duration,
) -> Result<Resolved, Unresolved> {
    let key = (vlan, IpAddr::V4(target));
    if let Some(mac) = cached_mac(cache, &key) {
        return Ok(Resolved { mac, confirmed: false });
    }

    let arp_payload = build_arp_request(ctx.mac, asker, target);
    let frame = build_ethernet_frame(BROADCAST_MAC, ctx.mac, vlan, 0x0806, &arp_payload);
    cap.sendpacket(frame)
        .map_err(|e| Unresolved::Error(format!("Failed to send ARP request: {e}")))?;

    let deadline = Instant::now() + timeout;
    let mac = read_until(cap, deadline, |data| {
        let link = parse_link(data)?;
        if link.vlan != vlan || !l2_frame::is_arp_ethertype(link.ethertype) {
            return None;
        }
        let (sender_ip, sender_mac) = parse_arp_reply(&data[link.payload_offset..])?;
        (sender_ip == target).then_some(sender_mac)
    });
    update_cache(cache, key, mac)
}

/// `resolve_mac_v4` for IPv6, with NDP.
fn resolve_mac_v6(
    cap: &mut crate::pcap::Capture<crate::pcap::Active>,
    ctx: &InterfaceContext,
    cache: &mut NeighborCache,
    asker: Ipv6Addr,
    target: Ipv6Addr,
    vlan: Option<u16>,
    timeout: Duration,
) -> Result<Resolved, Unresolved> {
    let key = (vlan, IpAddr::V6(target));
    if let Some(mac) = cached_mac(cache, &key) {
        return Ok(Resolved { mac, confirmed: false });
    }

    let solicited_node = solicited_node_multicast(target);
    let dst_mac = multicast_mac_for_ipv6(solicited_node);

    let ns_payload = build_neighbor_solicitation(ctx.mac, asker, target);
    let ip_packet = build_ipv6_packet(
        asker,
        solicited_node,
        l2_frame::icmpv6_protocol(),
        l2_frame::ndp_hop_limit(),
        &ns_payload,
    );
    let frame = build_ethernet_frame(dst_mac, ctx.mac, vlan, 0x86DD, &ip_packet);
    cap.sendpacket(frame)
        .map_err(|e| Unresolved::Error(format!("Failed to send Neighbor Solicitation: {e}")))?;

    let deadline = Instant::now() + timeout;
    let mac = read_until(cap, deadline, |data| {
        let link = parse_link(data)?;
        if link.vlan != vlan || !l2_frame::is_ipv6_ethertype(link.ethertype) {
            return None;
        }
        let ip = parse_ipv6(&data[link.payload_offset..])?;
        if ip.protocol != l2_frame::icmpv6_protocol() {
            return None;
        }
        let l4 = &data[link.payload_offset + ip.l4_offset..];
        let (advertised, mac) = parse_neighbor_advertisement(l4)?;
        if advertised != target {
            return None;
        }
        mac
    });
    update_cache(cache, key, mac)
}

fn do_ping(
    cap: &mut crate::pcap::Capture<crate::pcap::Active>,
    ctx: &InterfaceContext,
    neighbor_cache: &mut NeighborCache,
    source_ip: IpAddr,
    target: IpAddr,
    prefix_len: u8,
    vlan: Option<u16>,
    identifier: u16,
    timeout: Duration,
) -> L2PingOutcome {
    cap.discard_waiting(); // or there may be no room for the answer
    match (source_ip, target) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            do_ping_v4(cap, ctx, neighbor_cache, src, dst, prefix_len, vlan, identifier, timeout)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            do_ping_v6(cap, ctx, neighbor_cache, src, dst, prefix_len, vlan, identifier, timeout)
        }
        _ => L2PingOutcome::Error(
            "Source IP and target IP must be the same address family".to_owned(),
        ),
    }
}

fn do_ping_v4(
    cap: &mut crate::pcap::Capture<crate::pcap::Active>,
    ctx: &InterfaceContext,
    neighbor_cache: &mut NeighborCache,
    source_ip: Ipv4Addr,
    target: Ipv4Addr,
    prefix_len: u8,
    vlan: Option<u16>,
    identifier: u16,
    timeout: Duration,
) -> L2PingOutcome {
    let (resolve_target, asker) = match next_hop_v4(ctx, source_ip, target, prefix_len) {
        Ok(hop) => hop,
        Err(e) => return L2PingOutcome::Error(e),
    };
    let resolved = match resolve_mac_v4(cap, ctx, neighbor_cache, asker, resolve_target, vlan, timeout) {
        Ok(resolved) => resolved,
        Err(e) => return unresolved(e, resolve_target.into(), target.into()),
    };

    let icmp_payload = build_icmp_echo_request(identifier, 0);
    let ip_packet = build_ipv4_packet(source_ip, target, l2_frame::icmp_protocol(), identifier, &icmp_payload);
    let frame = build_ethernet_frame(resolved.mac, ctx.mac, vlan, 0x0800, &ip_packet);

    let sent_at = Instant::now();
    if let Err(e) = cap.sendpacket(frame) {
        return L2PingOutcome::Error(format!("Failed to send ICMP echo: {e}"));
    }

    // The reply is addressed to whatever we claimed as our source, not
    // necessarily this interface's real configured address. If `source_ip`
    // isn't otherwise claimed by anyone, whoever's replying first has to
    // resolve it via ARP - and since nobody legitimately owns it, that
    // resolution would normally get no answer, and the reply would be
    // silently dropped. So while we wait, we also proxy-answer any ARP
    // request asking about `source_ip` with our own real MAC - the same
    // technique used for ARP-based address takeover/failover.
    let deadline = sent_at + timeout;
    while Instant::now() < deadline {
        match cap.next_packet() {
            Ok(packet) => {
                let Some(link) = parse_link(packet.data) else {
                    continue;
                };
                if link.vlan != vlan {
                    continue;
                }

                if l2_frame::is_arp_ethertype(link.ethertype) {
                    if let Some((req_ip, req_mac, asking_about)) =
                        parse_arp_request(&packet.data[link.payload_offset..])
                    {
                        if asking_about == source_ip {
                            let reply_payload =
                                build_arp_reply(ctx.mac, source_ip, req_mac, req_ip);
                            let reply_frame = build_ethernet_frame(
                                req_mac,
                                ctx.mac,
                                vlan,
                                0x0806,
                                &reply_payload,
                            );
                            let _ = cap.sendpacket(reply_frame);
                        }
                    }
                    continue;
                }

                if !l2_frame::is_ipv4_ethertype(link.ethertype) {
                    continue;
                }
                let Some(ip) = parse_ipv4(&packet.data[link.payload_offset..]) else {
                    continue;
                };
                if ip.source != target || ip.destination != source_ip {
                    continue;
                }
                let l4 = &packet.data[link.payload_offset + ip.l4_offset..];
                if let Some((reply_ident, _seq)) = parse_icmp_echo_reply(l4) {
                    if reply_ident == identifier {
                        return L2PingOutcome::Success {
                            rtt: sent_at.elapsed(),
                            neighbor: resolved.neighbor(resolve_target.into(), target.into()),
                        };
                    }
                }
            }
            Err(crate::pcap::Error::TimeoutExpired) => continue,
            Err(_) => continue,
        }
    }
    // Maybe another device has this address by now, so ask again next time.
    neighbor_cache.remove(&(vlan, IpAddr::V4(resolve_target)));
    resolved.timeout(resolve_target.into(), target.into())
}

fn do_ping_v6(
    cap: &mut crate::pcap::Capture<crate::pcap::Active>,
    ctx: &InterfaceContext,
    neighbor_cache: &mut NeighborCache,
    source_ip: Ipv6Addr,
    target: Ipv6Addr,
    prefix_len: u8,
    vlan: Option<u16>,
    identifier: u16,
    timeout: Duration,
) -> L2PingOutcome {
    let (resolve_target, asker) = match next_hop_v6(ctx, source_ip, target, prefix_len) {
        Ok(hop) => hop,
        Err(e) => return L2PingOutcome::Error(e),
    };
    let resolved = match resolve_mac_v6(cap, ctx, neighbor_cache, asker, resolve_target, vlan, timeout) {
        Ok(resolved) => resolved,
        Err(e) => return unresolved(e, resolve_target.into(), target.into()),
    };

    let icmp_payload = build_icmpv6_echo_request(source_ip, target, identifier, 0);
    let ip_packet = build_ipv6_packet(
        source_ip,
        target,
        l2_frame::icmpv6_protocol(),
        l2_frame::icmp_echo_hop_limit(),
        &icmp_payload,
    );
    let frame = build_ethernet_frame(resolved.mac, ctx.mac, vlan, 0x86DD, &ip_packet);

    let sent_at = Instant::now();
    if let Err(e) = cap.sendpacket(frame) {
        return L2PingOutcome::Error(format!("Failed to send ICMPv6 echo: {e}"));
    }

    // Same reasoning as v4's wait loop: if `source_ip` isn't otherwise
    // claimed, whoever's replying has to resolve it via Neighbor
    // Solicitation first, and normally gets no answer - so we proxy-answer
    // any NS asking about `source_ip` with our own real MAC while we wait.
    let deadline = sent_at + timeout;
    while Instant::now() < deadline {
        match cap.next_packet() {
            Ok(packet) => {
                let Some(link) = parse_link(packet.data) else {
                    continue;
                };
                if link.vlan != vlan || !l2_frame::is_ipv6_ethertype(link.ethertype) {
                    continue;
                }
                let Some(ip) = parse_ipv6(&packet.data[link.payload_offset..]) else {
                    continue;
                };
                if ip.protocol != l2_frame::icmpv6_protocol() {
                    continue;
                }
                let l4 = &packet.data[link.payload_offset + ip.l4_offset..];

                if let Some((solicited, requester_mac)) = parse_neighbor_solicitation(l4) {
                    if solicited == source_ip {
                        if let Some(requester_mac) = requester_mac {
                            let na_payload =
                                build_neighbor_advertisement(ctx.mac, source_ip, ip.source);
                            let na_packet = build_ipv6_packet(
                                source_ip,
                                ip.source,
                                l2_frame::icmpv6_protocol(),
                                l2_frame::ndp_hop_limit(),
                                &na_payload,
                            );
                            let na_frame = build_ethernet_frame(
                                requester_mac,
                                ctx.mac,
                                vlan,
                                0x86DD,
                                &na_packet,
                            );
                            let _ = cap.sendpacket(na_frame);
                        }
                        // No Source Link-Layer Address option means we have
                        // no MAC to send our answer to - nothing we can do
                        // for this particular solicitation.
                    }
                    continue;
                }

                if ip.source != target || ip.destination != source_ip {
                    continue;
                }
                if let Some((reply_ident, _seq)) = parse_icmpv6_echo_reply(l4) {
                    if reply_ident == identifier {
                        return L2PingOutcome::Success {
                            rtt: sent_at.elapsed(),
                            neighbor: resolved.neighbor(resolve_target.into(), target.into()),
                        };
                    }
                }
            }
            Err(crate::pcap::Error::TimeoutExpired) => continue,
            Err(_) => continue,
        }
    }
    // Maybe another device has this address by now, so ask again next time.
    neighbor_cache.remove(&(vlan, IpAddr::V6(resolve_target)));
    resolved.timeout(resolve_target.into(), target.into())
}

/// ICMP Timestamp has no IPv6 equivalent (see `l2_frame`'s dedicated
/// section) - unlike `do_ping`/`do_arp_ping`, there's no `_v6` sibling to
/// dispatch to here; a V6 source/target is simply rejected up front rather
/// than silently doing the wrong thing.
///
/// Otherwise identical in shape to `do_ping_v4`: resolve the target's MAC,
/// send one request, wait for a matching reply while proxy-answering any
/// ARP request asking about our claimed `source_ip` (see `do_ping_v4`'s
/// comment on why that's needed) - only the frame content and the reply
/// matcher differ.
fn do_timestamp_ping(
    cap: &mut crate::pcap::Capture<crate::pcap::Active>,
    ctx: &InterfaceContext,
    neighbor_cache: &mut NeighborCache,
    source_ip: IpAddr,
    target: IpAddr,
    prefix_len: u8,
    vlan: Option<u16>,
    identifier: u16,
    timeout: Duration,
) -> L2PingOutcome {
    cap.discard_waiting(); // or there may be no room for the answer
    let (IpAddr::V4(source_ip), IpAddr::V4(target)) = (source_ip, target) else {
        return L2PingOutcome::Error(
            "ICMP Timestamp has no IPv6 equivalent - use ICMP echo for an IPv6 target".to_owned(),
        );
    };

    let (resolve_target, asker) = match next_hop_v4(ctx, source_ip, target, prefix_len) {
        Ok(hop) => hop,
        Err(e) => return L2PingOutcome::Error(e),
    };
    let resolved = match resolve_mac_v4(cap, ctx, neighbor_cache, asker, resolve_target, vlan, timeout) {
        Ok(resolved) => resolved,
        Err(e) => return unresolved(e, resolve_target.into(), target.into()),
    };

    let icmp_payload = build_icmp_timestamp_request(identifier, 0);
    let ip_packet =
        build_ipv4_packet(source_ip, target, l2_frame::icmp_protocol(), identifier, &icmp_payload);
    let frame = build_ethernet_frame(resolved.mac, ctx.mac, vlan, 0x0800, &ip_packet);

    let sent_at = Instant::now();
    if let Err(e) = cap.sendpacket(frame) {
        return L2PingOutcome::Error(format!("Failed to send ICMP timestamp request: {e}"));
    }

    let deadline = sent_at + timeout;
    while Instant::now() < deadline {
        match cap.next_packet() {
            Ok(packet) => {
                let Some(link) = parse_link(packet.data) else {
                    continue;
                };
                if link.vlan != vlan {
                    continue;
                }

                if l2_frame::is_arp_ethertype(link.ethertype) {
                    if let Some((req_ip, req_mac, asking_about)) =
                        parse_arp_request(&packet.data[link.payload_offset..])
                    {
                        if asking_about == source_ip {
                            let reply_payload =
                                build_arp_reply(ctx.mac, source_ip, req_mac, req_ip);
                            let reply_frame = build_ethernet_frame(
                                req_mac,
                                ctx.mac,
                                vlan,
                                0x0806,
                                &reply_payload,
                            );
                            let _ = cap.sendpacket(reply_frame);
                        }
                    }
                    continue;
                }

                if !l2_frame::is_ipv4_ethertype(link.ethertype) {
                    continue;
                }
                let Some(ip) = parse_ipv4(&packet.data[link.payload_offset..]) else {
                    continue;
                };
                if ip.source != target || ip.destination != source_ip {
                    continue;
                }
                let l4 = &packet.data[link.payload_offset + ip.l4_offset..];
                if let Some((reply_ident, _seq)) = parse_icmp_timestamp_reply(l4) {
                    if reply_ident == identifier {
                        return L2PingOutcome::Success {
                            rtt: sent_at.elapsed(),
                            neighbor: resolved.neighbor(resolve_target.into(), target.into()),
                        };
                    }
                }
            }
            Err(crate::pcap::Error::TimeoutExpired) => continue,
            Err(_) => continue,
        }
    }
    // Maybe another device has this address by now, so ask again next time.
    neighbor_cache.remove(&(vlan, IpAddr::V4(resolve_target)));
    resolved.timeout(resolve_target.into(), target.into())
}

fn do_arp_ping(
    cap: &mut crate::pcap::Capture<crate::pcap::Active>,
    ctx: &InterfaceContext,
    source_ip: IpAddr,
    target: IpAddr,
    vlan: Option<u16>,
    timeout: Duration,
) -> L2PingOutcome {
    cap.discard_waiting(); // or there may be no room for the answer
    match (source_ip, target) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => do_arp_ping_v4(cap, ctx, src, dst, vlan, timeout),
        (IpAddr::V6(src), IpAddr::V6(dst)) => do_arp_ping_v6(cap, ctx, src, dst, vlan, timeout),
        _ => L2PingOutcome::Error(
            "Source IP and target IP must be the same address family".to_owned(),
        ),
    }
}

/// ARP-based reachability check: send an ARP request for `target`, claiming
/// to be `source_ip`, and time how long a reply takes - the same
/// "who-has/is-at" exchange `resolve_mac_v4` uses internally to learn a MAC
/// before routing a ping, but run here as a first-class, directly-timed
/// result of its own rather than a caching side-effect. Deliberately
/// doesn't touch `neighbor_cache` or route through a gateway the way
/// `do_ping_v4` does for an off-link target: ARP itself has no such
/// concept - it's always a direct broadcast on the local segment, so a
/// target that isn't actually on this segment simply times out here,
/// which is the correct, meaningful answer for an ARP ping specifically
/// (as opposed to a full ICMP ping, which can still succeed off-link via
/// the gateway).
fn do_arp_ping_v4(
    cap: &mut crate::pcap::Capture<crate::pcap::Active>,
    ctx: &InterfaceContext,
    source_ip: Ipv4Addr,
    target: Ipv4Addr,
    vlan: Option<u16>,
    timeout: Duration,
) -> L2PingOutcome {
    let arp_payload = build_arp_request(ctx.mac, source_ip, target);
    let frame = build_ethernet_frame(BROADCAST_MAC, ctx.mac, vlan, 0x0806, &arp_payload);

    let sent_at = Instant::now();
    if let Err(e) = cap.sendpacket(frame) {
        return L2PingOutcome::Error(format!("Failed to send ARP request: {e}"));
    }

    let deadline = sent_at + timeout;
    let found = read_until(cap, deadline, |data| {
        let link = parse_link(data)?;
        if link.vlan != vlan || !l2_frame::is_arp_ethertype(link.ethertype) {
            return None;
        }
        let (sender_ip, sender_mac) = parse_arp_reply(&data[link.payload_offset..])?;
        (sender_ip == target).then_some(sender_mac)
    });

    match found {
        Some(mac) => L2PingOutcome::Success {
            rtt: sent_at.elapsed(),
            neighbor: L2Neighbor { mac: mac.to_string(), gateway: None },
        },
        None => L2PingOutcome::Timeout { neighbor: None },
    }
}

/// Same idea as `do_arp_ping_v4`, using a Neighbor Solicitation/
/// Advertisement exchange instead - IPv6 has no ARP, NDP is the direct
/// analog, and (like a solicited-node multicast NS in general) this is
/// still inherently local-segment-only, same reasoning as the v4 side.
/// Doesn't require this interface to have any IPv6 address of its own
/// configured, unlike `resolve_mac_v6`: `source_ip` (which may be a
/// candidate address, not this interface's real one) is what goes on the
/// wire as the solicitation's source, not `ctx.ipv6`.
fn do_arp_ping_v6(
    cap: &mut crate::pcap::Capture<crate::pcap::Active>,
    ctx: &InterfaceContext,
    source_ip: Ipv6Addr,
    target: Ipv6Addr,
    vlan: Option<u16>,
    timeout: Duration,
) -> L2PingOutcome {
    let solicited_node = solicited_node_multicast(target);
    let dst_mac = multicast_mac_for_ipv6(solicited_node);

    let ns_payload = build_neighbor_solicitation(ctx.mac, source_ip, target);
    let ip_packet = build_ipv6_packet(
        source_ip,
        solicited_node,
        l2_frame::icmpv6_protocol(),
        l2_frame::ndp_hop_limit(),
        &ns_payload,
    );
    let frame = build_ethernet_frame(dst_mac, ctx.mac, vlan, 0x86DD, &ip_packet);

    let sent_at = Instant::now();
    if let Err(e) = cap.sendpacket(frame) {
        return L2PingOutcome::Error(format!("Failed to send Neighbor Solicitation: {e}"));
    }

    let deadline = sent_at + timeout;
    let found = read_until(cap, deadline, |data| {
        let link = parse_link(data)?;
        if link.vlan != vlan || !l2_frame::is_ipv6_ethertype(link.ethertype) {
            return None;
        }
        let ip = parse_ipv6(&data[link.payload_offset..])?;
        if ip.protocol != l2_frame::icmpv6_protocol() {
            return None;
        }
        let l4 = &data[link.payload_offset + ip.l4_offset..];
        let (advertised, mac) = parse_neighbor_advertisement(l4)?;
        // The option with the MAC address may be missing.
        (advertised == target).then(|| mac.unwrap_or(link.source))
    });

    match found {
        Some(mac) => L2PingOutcome::Success {
            rtt: sent_at.elapsed(),
            neighbor: L2Neighbor { mac: mac.to_string(), gateway: None },
        },
        None => L2PingOutcome::Timeout { neighbor: None },
    }
}

fn do_duplicate_check(
    cap: &mut crate::pcap::Capture<crate::pcap::Active>,
    ctx: &InterfaceContext,
    candidate: IpAddr,
    vlan: Option<u16>,
    timeout: Duration,
) -> L2DuplicateOutcome {
    cap.discard_waiting(); // or there may be no room for the answer
    match candidate {
        IpAddr::V4(candidate_v4) => do_duplicate_check_v4(cap, ctx, candidate_v4, vlan, timeout),
        IpAddr::V6(candidate_v6) => do_duplicate_check_v6(cap, ctx, candidate_v6, vlan, timeout),
    }
}

/// The verdict on the MAC addresses that answered. Those of this computer don't
/// count: it answers for its own address when somebody else asks, and if a
/// second interface is in the same network, also there. The capture sees both.
fn duplicate_outcome(ctx: &InterfaceContext, mut seen: Vec<MacAddr>) -> L2DuplicateOutcome {
    seen.retain(|mac| *mac != ctx.mac);
    if !seen.is_empty() {
        let own = l2_frame::own_macs();
        seen.retain(|mac| !own.contains(mac));
    }
    if seen.is_empty() {
        L2DuplicateOutcome::Clear
    } else {
        L2DuplicateOutcome::Duplicate { macs: seen.iter().map(|m| m.to_string()).collect() }
    }
}

/// ARP-Probe for `candidate` (RFC 5227 §2.1.1: sender protocol address
/// 0.0.0.0) and keep listening for the *whole* window rather than stopping
/// at the first reply, collecting every distinct MAC that answers. Any
/// reply from another device means it already claims `candidate` - a single
/// answering MAC is already `Duplicate`; listening the full window instead
/// of returning on the first reply exists to also catch every other MAC if
/// more than one host answers (worth showing all of them), not to require
/// more than one before calling it a duplicate. A duplicate host that
/// simply doesn't answer within the window will still be missed (see the
/// explanation given alongside this feature).
fn do_duplicate_check_v4(
    cap: &mut crate::pcap::Capture<crate::pcap::Active>,
    ctx: &InterfaceContext,
    candidate: Ipv4Addr,
    vlan: Option<u16>,
    timeout: Duration,
) -> L2DuplicateOutcome {
    let arp_payload = build_arp_probe(ctx.mac, candidate);
    let frame = build_ethernet_frame(BROADCAST_MAC, ctx.mac, vlan, 0x0806, &arp_payload);
    if let Err(e) = cap.sendpacket(frame) {
        return L2DuplicateOutcome::Error(format!("Failed to send ARP probe: {e}"));
    }

    let mut seen: Vec<MacAddr> = Vec::new();
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match cap.next_packet() {
            Ok(packet) => {
                let Some(link) = parse_link(packet.data) else {
                    continue;
                };
                if link.vlan != vlan || !l2_frame::is_arp_ethertype(link.ethertype) {
                    continue;
                }
                let Some((sender_ip, sender_mac)) = parse_arp_reply(&packet.data[link.payload_offset..])
                else {
                    continue;
                };
                if sender_ip == candidate && !seen.contains(&sender_mac) {
                    seen.push(sender_mac);
                }
            }
            Err(crate::pcap::Error::TimeoutExpired) => continue,
            Err(_) => continue,
        }
    }

    duplicate_outcome(ctx, seen)
}

/// Same idea as `do_duplicate_check_v4`, using IPv6 Duplicate Address
/// Detection (RFC 4862 §5.4: Neighbor Solicitation with source address `::`)
/// instead of an ARP Probe. Doesn't need this interface to have any IPv6
/// configured of its own - DAD probes with the unspecified address either
/// way, since it's inherently a check against `candidate`, not against
/// whatever we might already have.
fn do_duplicate_check_v6(
    cap: &mut crate::pcap::Capture<crate::pcap::Active>,
    ctx: &InterfaceContext,
    candidate: Ipv6Addr,
    vlan: Option<u16>,
    timeout: Duration,
) -> L2DuplicateOutcome {
    let solicited_node = solicited_node_multicast(candidate);
    let dst_mac = multicast_mac_for_ipv6(solicited_node);

    let ns_payload = build_neighbor_solicitation(ctx.mac, Ipv6Addr::UNSPECIFIED, candidate);
    let ip_packet = build_ipv6_packet(
        Ipv6Addr::UNSPECIFIED,
        solicited_node,
        l2_frame::icmpv6_protocol(),
        l2_frame::ndp_hop_limit(),
        &ns_payload,
    );
    let frame = build_ethernet_frame(dst_mac, ctx.mac, vlan, 0x86DD, &ip_packet);
    if let Err(e) = cap.sendpacket(frame) {
        return L2DuplicateOutcome::Error(format!("Failed to send Neighbor Solicitation: {e}"));
    }

    let mut seen: Vec<MacAddr> = Vec::new();
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match cap.next_packet() {
            Ok(packet) => {
                let Some(link) = parse_link(packet.data) else {
                    continue;
                };
                if link.vlan != vlan || !l2_frame::is_ipv6_ethertype(link.ethertype) {
                    continue;
                }
                let Some(ip) = parse_ipv6(&packet.data[link.payload_offset..]) else {
                    continue;
                };
                if ip.protocol != l2_frame::icmpv6_protocol() {
                    continue;
                }
                let l4 = &packet.data[link.payload_offset + ip.l4_offset..];
                let Some((advertised, Some(mac))) = parse_neighbor_advertisement(l4) else {
                    continue;
                };
                if advertised == candidate && !seen.contains(&mac) {
                    seen.push(mac);
                }
            }
            Err(crate::pcap::Error::TimeoutExpired) => continue,
            Err(_) => continue,
        }
    }

    duplicate_outcome(ctx, seen)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_decides_which_interface_is_opened() {
        let device = |name: &str, ipv4: &str| crate::pcap::Device {
            name: name.to_owned(),
            description: None,
            addresses: vec![crate::pcap::Address { addr: ipv4.parse().unwrap() }],
            flags: Default::default(),
        };
        let found = |name: &str, devices: Vec<crate::pcap::Device>| {
            device_of(name, Ipv4Addr::new(10, 0, 0, 1), devices).map(|d| d.name)
        };
        // Another interface with the same address comes first.
        assert_eq!(found("eth0", vec![device("br0", "10.0.0.1"), device("eth0", "10.0.0.1")]).unwrap(), "eth0");
        let npcap = r"\Device\NPF_{4D36E972}";
        let devices = vec![device(r"\Device\NPF_{1}", "10.0.0.1"), device(npcap, "10.0.0.1")];
        assert_eq!(found("{4D36E972}", devices).unwrap(), npcap);
        let devices = vec![device("a", "10.0.0.2"), device("b", "10.0.0.1")];
        assert_eq!(found("renamed", devices).unwrap(), "b");
        assert_eq!(found("eth0", vec![device("a", "10.0.0.2")]), None);
    }

    /// The loopback interface as an engine context; `None` (test skipped)
    /// without libpcap or raw-socket privileges.
    fn loopback() -> Option<(InterfaceContext, crate::pcap::Capture<crate::pcap::Active>)> {
        let lo = crate::pcap::Device::list().ok()?.into_iter().find(|d| d.flags.is_loopback())?;
        let ctx = InterfaceContext {
            name: lo.name,
            index: 0,
            mac: MacAddr::new(2, 0, 0, 0, 0, 1),
            ipv4: Ipv4Addr::LOCALHOST,
            prefix_len: 8,
            gateway: None,
            ipv6: Vec::new(),
            ipv6_gateway: None,
        };
        let Ok(cap) = open_capture(&ctx) else {
            eprintln!("skipped: cannot open loopback (no privileges)");
            return None;
        };
        Some((ctx, cap))
    }

    #[test]
    fn a_mac_address_is_only_reused_within_its_vlan() {
        let Some((ctx, mut cap)) = loopback() else { return };
        let target = Ipv4Addr::new(127, 1, 2, 3);
        let mac = MacAddr::new(2, 0, 0, 0, 0, 9);
        let mut cache = NeighborCache::from([((Some(10), IpAddr::V4(target)), Neighbor::new(mac))]);
        let us = ctx.ipv4;
        let mut resolve =
            |vlan| resolve_mac_v4(&mut cap, &ctx, &mut cache, us, target, vlan, Duration::from_millis(200));
        assert_eq!(resolve(Some(10)), Ok(Resolved { mac, confirmed: false }));
        assert!(resolve(Some(20)).is_err());
        assert!(resolve(None).is_err());
    }
}

/// The jobs end to end over a veth pair, a virtual network cable. Needs Linux,
/// root and the `ip` command; the tests skip themselves otherwise.
#[cfg(all(test, target_os = "linux"))]
pub(super) mod veth_tests {
    use super::*;
    use crate::net::l2_frame::tests::icmpv6_checksum_is_valid;
    use crate::pcap::{Active, Capture, Device};
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    const TIMEOUT: Duration = Duration::from_millis(500);
    /// The mask of the targets, which are in the interface's own network.
    const PREFIX: u8 = 24;
    /// The MAC address of a device that is gone.
    const OLD_DEVICE: MacAddr = MacAddr(2, 0, 0, 0, 9, 9);

    pub fn ip(args: &str) -> bool {
        Command::new("ip")
            .args(args.split_whitespace())
            .output()
            .is_ok_and(|output| output.status.success())
    }

    /// The first three octets of a network of this test alone, also among test
    /// processes running at the same time: captures are opened by address.
    pub fn network(test: u32) -> String {
        format!("10.231.{}", (std::process::id() * 16 + test) % 256)
    }

    /// A veth pair named after the test process, removed when dropped.
    pub struct Cable {
        pub near: String,
        pub far: String,
        pub namespace: Option<String>,
    }

    impl Cable {
        /// `id` tells the cables of parallel tests apart. With `far_ipv4` the
        /// far end is a host of its own, a network namespace whose kernel
        /// answers; without, it is left to the test.
        pub fn new(id: &str, near_ipv4: &str, far_ipv4: Option<&str>) -> Option<Self> {
            let pid = std::process::id();
            let mut cable =
                Self { near: format!("sn{id}{pid}"), far: format!("sf{id}{pid}"), namespace: None };
            let (near, far) = (cable.near.clone(), cable.far.clone());
            // Fixed MAC addresses, as udev may replace random ones a moment later.
            // Different for each cable: one of this computer's own is no other
            // device's, see `duplicate_outcome`.
            let (cable_id, last) = (id.bytes().fold(0, u8::wrapping_add), pid % 256);
            let add = format!(
                "link add {near} address 02:00:00:{cable_id:02x}:01:{last:02x} type veth \
                 peer name {far} address 02:00:00:{cable_id:02x}:02:{last:02x}"
            );
            if Device::list().is_err() || !ip(&add) {
                eprintln!("skipped: needs libpcap, root and the ip command");
                return None;
            }
            if let Some(address) = far_ipv4 {
                let ns = format!("statorius{id}{pid}");
                assert!(ip(&format!("netns add {ns}")));
                cable.namespace = Some(ns.clone());
                assert!(ip(&format!("link set {far} netns {ns}")));
                assert!(ip(&format!("-n {ns} addr add {address} dev {far}")));
                assert!(ip(&format!("-n {ns} link set {far} up")));
            } else {
                assert!(ip(&format!("link set {far} up")));
            }
            assert!(ip(&format!("addr add {near_ipv4} dev {near}")));
            assert!(ip(&format!("link set {near} up")));
            Some(cable)
        }

        pub fn context(&self, ipv4: &str) -> InterfaceContext {
            InterfaceContext {
                name: self.near.clone(),
                index: 0,
                mac: mac_of(&self.near),
                ipv4: ipv4.parse().unwrap(),
                prefix_len: 24,
                gateway: None,
                ipv6: vec![("2001:db8::1".parse().unwrap(), 64), ("fe80::1".parse().unwrap(), 64)],
                ipv6_gateway: None,
            }
        }
    }

    impl Drop for Cable {
        fn drop(&mut self) {
            ip(&format!("link del {}", self.near));
            if let Some(ns) = &self.namespace {
                ip(&format!("netns del {ns}"));
            }
        }
    }

    fn mac_of(interface: &str) -> MacAddr {
        let text = std::fs::read_to_string(format!("/sys/class/net/{interface}/address")).unwrap();
        text.trim().parse().unwrap()
    }

    /// The MAC address a ping went to, and through which gateway.
    fn neighbor_of(outcome: L2PingOutcome) -> Option<(String, Option<IpAddr>)> {
        match outcome {
            L2PingOutcome::Success { neighbor, .. } => Some(neighbor),
            L2PingOutcome::Timeout { neighbor } => neighbor,
            L2PingOutcome::Error(_) => None,
        }
        .map(|n| (n.mac, n.gateway))
    }

    fn succeeded(outcome: L2PingOutcome) -> bool {
        matches!(outcome, L2PingOutcome::Success { .. })
    }

    #[test]
    fn ipv4_jobs_against_a_real_host() {
        let net = network(0);
        let far_ipv4 = format!("{net}.2/24");
        let Some(cable) = Cable::new("a", &format!("{net}.1/24"), Some(&far_ipv4)) else { return };
        let ctx = cable.context(&format!("{net}.1"));
        let mut cap = open_capture(&ctx).unwrap();
        let mut cache = NeighborCache::new();
        let addr = |last: u8| format!("{net}.{last}").parse::<IpAddr>().unwrap();
        let (us, host, free) = (addr(1), addr(2), addr(99));

        assert!(succeeded(do_ping(&mut cap, &ctx, &mut cache, us, host, PREFIX, None, 1, TIMEOUT)));
        assert!(succeeded(do_timestamp_ping(&mut cap, &ctx, &mut cache, us, host, PREFIX, None, 2, TIMEOUT)));
        assert!(succeeded(do_arp_ping(&mut cap, &ctx, us, host, None, TIMEOUT)));
        // The host has to find the way back to an address nobody has.
        assert!(succeeded(do_ping(&mut cap, &ctx, &mut cache, free, host, PREFIX, None, 3, TIMEOUT)));

        assert!(matches!(do_arp_ping(&mut cap, &ctx, us, free, None, TIMEOUT), L2PingOutcome::Timeout { .. }));
        let absent = do_ping(&mut cap, &ctx, &mut cache, us, free, PREFIX, None, 4, TIMEOUT);
        assert!(matches!(absent, L2PingOutcome::Timeout { .. }), "{absent:?}");
        // The host isn't on this VLAN, although its MAC address is known.
        assert!(!succeeded(do_ping(&mut cap, &ctx, &mut cache, us, host, PREFIX, Some(77), 5, TIMEOUT)));

        // Another device takes over the address: one ping is lost to the old
        // MAC address, the next one finds the new device.
        let (ns, far) = (cable.namespace.as_ref().unwrap(), &cable.far);
        assert!(ip(&format!("-n {ns} link set {far} address 02:00:00:00:03:01")));
        let mut ping = |ident| do_ping(&mut cap, &ctx, &mut cache, us, host, PREFIX, None, ident, TIMEOUT);
        assert!(matches!(ping(6), L2PingOutcome::Timeout { .. }));
        assert!(succeeded(ping(7)));
        cache.insert((None, host), Neighbor::new(OLD_DEVICE));
        let mut ping = |ident| do_timestamp_ping(&mut cap, &ctx, &mut cache, us, host, PREFIX, None, ident, TIMEOUT);
        assert!(matches!(ping(8), L2PingOutcome::Timeout { .. }));
        assert!(succeeded(ping(9)));

        // Now and then the address is asked for again, as the old device could
        // still answer pings. If nobody answers that, it stays.
        let long_ago = Instant::now() - MAC_RECHECK_INTERVAL;
        cache.insert((None, host), Neighbor { mac: OLD_DEVICE, asked: long_ago });
        assert!(succeeded(do_ping(&mut cap, &ctx, &mut cache, us, host, PREFIX, None, 10, TIMEOUT)));
        assert!(ip(&format!("-n {ns} link set {far} arp off")));
        cache.get_mut(&(None, host)).unwrap().asked = long_ago;
        let silent = do_ping(&mut cap, &ctx, &mut cache, us, host, PREFIX, None, 11, TIMEOUT);
        assert!(ip(&format!("-n {ns} link set {far} arp on")));
        assert!(succeeded(silent));

        // Each kind of ping tells the device, without an answer only if it was
        // seen just before.
        let device = Some(("02:00:00:00:03:01".to_owned(), None));
        assert_eq!(neighbor_of(do_arp_ping(&mut cap, &ctx, us, host, None, TIMEOUT)), device);
        let stamp = do_timestamp_ping(&mut cap, &ctx, &mut cache, us, host, PREFIX, None, 12, TIMEOUT);
        assert_eq!(neighbor_of(stamp), device);
        let ignore = |on: u8| {
            let set = format!("netns exec {ns} sysctl -qw net.ipv4.icmp_echo_ignore_all={on}");
            assert!(ip(&set));
        };
        ignore(1);
        for (ident, known) in [(13, None), (14, device.clone())] {
            let outcome = do_ping(&mut cap, &ctx, &mut cache, us, host, PREFIX, None, ident, TIMEOUT);
            assert!(matches!(outcome, L2PingOutcome::Timeout { .. }));
            assert_eq!(neighbor_of(outcome), known);
        }
        ignore(0);

        let L2DuplicateOutcome::Duplicate { macs } = do_duplicate_check(&mut cap, &ctx, host, None, TIMEOUT)
        else {
            panic!("the host's address was reported as free")
        };
        assert_eq!(macs, ["02:00:00:00:03:01"]);
        let started = Instant::now();
        assert!(matches!(
            do_duplicate_check(&mut cap, &ctx, free, None, TIMEOUT),
            L2DuplicateOutcome::Clear
        ));
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn impossible_ipv4_pings_say_why() {
        let us = format!("{}.1", network(1));
        let Some(cable) = Cable::new("b", &format!("{us}/24"), None) else { return };
        let ctx = cable.context(&us);
        let mut cap = open_capture(&ctx).unwrap();
        let mut cache = NeighborCache::new();
        let (v4, v6): (IpAddr, IpAddr) = (us.parse().unwrap(), "2001:db8::1".parse().unwrap());
        let far_away: IpAddr = "192.0.2.1".parse().unwrap();
        let mut ping = |from, to| do_ping(&mut cap, &ctx, &mut cache, from, to, PREFIX, None, 1, TIMEOUT);
        assert!(matches!(ping(v4, far_away), L2PingOutcome::Error(e) if e.contains("no default IPv4 gateway")));
        assert!(matches!(ping(v4, v6), L2PingOutcome::Error(e) if e.contains("same address family")));
        assert!(matches!(
            do_timestamp_ping(&mut cap, &ctx, &mut cache, v6, v6, PREFIX, None, 1, TIMEOUT),
            L2PingOutcome::Error(e) if e.contains("IPv6")
        ));
        let gateway = format!("{}.77", network(1)).parse().unwrap(); // nobody there
        let ctx = InterfaceContext { gateway: Some(gateway), ..ctx };
        let outcome = do_ping(&mut cap, &ctx, &mut cache, v4, far_away, PREFIX, None, 1, TIMEOUT);
        assert!(matches!(outcome, L2PingOutcome::Error(e) if e.contains("does not answer")));
    }

    #[test]
    fn hosts_of_another_network_on_the_same_cable_are_reached() {
        let near = format!("{}.1", network(4));
        let Some(cable) = Cable::new("d", &format!("{near}/24"), Some("10.232.0.2/24")) else { return };
        let ns = cable.namespace.as_ref().unwrap();
        // Refuses questions from addresses outside of its own network.
        let strict = format!("net.ipv4.conf.{}.arp_ignore=2", cable.far);
        assert!(ip(&format!("netns exec {ns} sysctl -qw {strict}")));
        let ctx = cable.context(&near);
        let mut cap = open_capture(&ctx).unwrap();
        let mut cache = NeighborCache::new();
        let (us, host): (IpAddr, IpAddr) = ("10.232.0.1".parse().unwrap(), "10.232.0.2".parse().unwrap());
        assert!(succeeded(do_ping(&mut cap, &ctx, &mut cache, us, host, 24, None, 1, TIMEOUT)));
        cache.clear();
        assert!(succeeded(do_timestamp_ping(&mut cap, &ctx, &mut cache, us, host, 24, None, 2, TIMEOUT)));
        // The mask says that they are in different networks.
        cache.clear();
        assert!(matches!(
            do_ping(&mut cap, &ctx, &mut cache, us, host, 32, None, 3, TIMEOUT),
            L2PingOutcome::Error(e) if e.contains("gateway")
        ));
    }

    /// Nobody reads the capture between two jobs, so other traffic fills it.
    #[test]
    fn traffic_before_a_job_does_not_hide_the_answer() {
        let net = network(11);
        let Some(cable) = Cable::new("t", &format!("{net}.1/24"), Some(&format!("{net}.2/24"))) else { return };
        let ctx = cable.context(&format!("{net}.1"));
        let mut cap = open_capture(&ctx).unwrap();
        let mut other = open_capture(&ctx).unwrap();
        let (us, host): (IpAddr, IpAddr) = (ctx.ipv4.into(), format!("{net}.2").parse().unwrap());
        let mut cache = NeighborCache::new();
        let mut flood = || {
            let frame = build_ethernet_frame(OLD_DEVICE, ctx.mac, None, 0x88B5, &[0; 60]);
            for _ in 0..1000 {
                other.sendpacket(&frame).unwrap();
            }
        };
        flood();
        let outcome = do_duplicate_check(&mut cap, &ctx, host, None, TIMEOUT);
        assert!(matches!(outcome, L2DuplicateOutcome::Duplicate { .. }), "{outcome:?}");
        flood();
        assert!(succeeded(do_arp_ping(&mut cap, &ctx, us, host, None, TIMEOUT)));
        flood();
        assert!(succeeded(do_ping(&mut cap, &ctx, &mut cache, us, host, PREFIX, None, 1, TIMEOUT)));
        flood();
        assert!(succeeded(do_timestamp_ping(&mut cap, &ctx, &mut cache, us, host, PREFIX, None, 2, TIMEOUT)));
    }

    #[tokio::test]
    async fn the_engine_learns_about_new_addresses_and_gateways() {
        let (old, new) = (network(12), network(13));
        let Some(cable) = Cable::new("n", &format!("{old}.1/24"), None) else { return };
        let (tx, mut jobs) = mpsc::unbounded_channel();
        let interval = Duration::from_millis(50);
        let (reopened, _) = mpsc::unbounded_channel();
        let ctx = cable.context(&format!("{old}.1"));
        let following = tokio::spawn(follow_network_changes(ctx, tx, reopened, interval));
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(jobs.try_recv().is_err());
        assert!(ip(&format!("addr del {old}.1/24 dev {}", cable.near)));
        assert!(ip(&format!("addr add {new}.1/25 dev {}", cable.near)));
        let mut next = async || {
            let job = tokio::time::timeout(Duration::from_secs(5), jobs.recv()).await.unwrap();
            match job {
                Some(L2Job::NetworkChanged(ctx)) => ctx,
                // It has been seen without an address.
                Some(L2Job::Reopen { ctx, respond_to }) => {
                    respond_to.send(Ok(())).unwrap();
                    ctx
                }
                _ => panic!("another job"),
            }
        };
        let ctx = next().await;
        assert_eq!((ctx.ipv4.to_string(), ctx.prefix_len, ctx.gateway), (format!("{new}.1"), 25, None));
        assert_eq!((ctx.name, ctx.mac), (cable.near.clone(), mac_of(&cable.near)));

        // Only the gateway changes. The metric keeps the route from being used.
        for host in [2, 3] {
            let gateway = format!("{new}.{host}");
            assert!(ip(&format!("route replace default via {gateway} dev {} metric 4000000", cable.near)));
            let ctx = next().await;
            assert_eq!(ctx.gateway.unwrap().to_string(), gateway);
            assert_eq!(ctx.ipv4.to_string(), format!("{new}.1"));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(jobs.try_recv().is_err());
        drop(jobs);
        following.abort();
    }

    #[tokio::test]
    async fn the_engine_works_again_when_its_interface_is_back() {
        let net = network(22);
        let (near_ipv4, far_ipv4) = (format!("{net}.1/24"), format!("{net}.2/24"));
        let Some(cable) = Cable::new("s", &near_ipv4, Some(&far_ipv4)) else { return };
        let ctx = cable.context(&format!("{net}.1"));
        let (jobs, ready) = spawn_engine(ctx.clone());
        assert_eq!(ready.await.unwrap(), Ok(()));
        let (tx, mut reopened) = mpsc::unbounded_channel();
        let following = tokio::spawn(follow_network_changes(ctx, jobs.clone(), tx, Duration::from_millis(50)));
        let ping = async || {
            let (respond_to, outcome) = oneshot::channel();
            let address = |last: u8| format!("{net}.{last}").parse().unwrap();
            let (source_ip, target, timeout) = (address(1), address(2), TIMEOUT);
            let job = L2Job::Ping { source_ip, target, prefix_len: 24, vlan: None, timeout, respond_to };
            assert!(jobs.send(job).is_ok());
            outcome.await.unwrap()
        };
        assert!(succeeded(ping().await));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(reopened.try_recv().is_err());

        let (near, far, ns) = (&cable.near, &cable.far, cable.namespace.as_ref().unwrap());
        assert!(ip(&format!("link del {near}")));
        assert!(!succeeded(ping().await));
        assert!(ip(&format!("link add {near} type veth peer name {far} netns {ns}")));
        assert!(ip(&format!("-n {ns} addr add {far_ipv4} dev {far}")));
        assert!(ip(&format!("-n {ns} link set {far} up")));
        assert!(ip(&format!("addr add {near_ipv4} dev {near}")));
        assert!(ip(&format!("link set {near} up")));
        let change = tokio::time::timeout(Duration::from_secs(5), reopened.recv()).await.unwrap();
        let Some(Change::Interface(ctx)) = change else { panic!("not opened again") };
        assert_eq!((&ctx.name, ctx.mac), (near, mac_of(near)));
        assert!(succeeded(ping().await));
        following.abort();
    }

    #[test]
    fn the_engine_moves_with_the_default_route() {
        let moved = std::thread::spawn(|| {
            // This thread gets a network of its own.
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 || Device::list().is_err() {
                return None;
            }
            let interfaces = [("lan0", "192.0.2"), ("wifi0", "198.51.100")];
            for (name, net) in interfaces {
                if !ip(&format!("link add {name} type veth peer name {name}p")) {
                    return None;
                }
                assert!(ip(&format!("addr add {net}.1/24 dev {name}")));
                assert!(ip(&format!("link set {name}p up")) && ip(&format!("link set {name} up")));
            }
            let route = |command, metric, (name, net)| {
                assert!(ip(&format!("route {command} default via {net}.9 dev {name} metric {metric}")));
            };
            route("add", 100, interfaces[0]);
            let mut follower = Follower::new(l2_frame::resolve_default_interface().unwrap());
            let mut look = || match follower.look() {
                None => "stays".to_owned(),
                Some(Change::Network(ctx)) => format!("other network on {}", ctx.name),
                Some(Change::Interface(ctx)) => format!("moves to {}", ctx.name),
            };
            let mut looks = vec![look()];
            // Another way out, but not the preferred one.
            route("add", 200, interfaces[1]);
            looks.push(look());
            route("add", 50, interfaces[1]);
            looks.extend([look(), look()]);
            // Offline for a moment, then back.
            for (metric, interface) in [(50, 1), (200, 1), (100, 0)] {
                route("del", metric, interfaces[interface]);
            }
            looks.push(look());
            route("add", 100, interfaces[0]);
            looks.extend([look(), look()]);
            // A VPN is no place for Ethernet frames.
            if ip("tuntap add mode tun name vpn0") {
                assert!(ip("addr add 203.0.113.1/24 dev vpn0") && ip("link set vpn0 up"));
                assert!(ip("route add default dev vpn0 metric 1"));
                assert_eq!(default_interface(&Device::list().unwrap()).as_deref(), Some("vpn0"));
                assert_eq!([look(), look()], ["stays", "stays"]);
                assert!(ip("addr add 192.0.2.8/24 dev lan0"));
                assert_eq!([look(), look()], ["other network on lan0", "stays"]);
                assert!(ip("link del vpn0"));
                assert_eq!(look(), "stays");
            }
            Some(looks)
        });
        let Some(looks) = moved.join().unwrap() else {
            eprintln!("skipped: needs libpcap, root and the ip command");
            return;
        };
        assert_eq!(looks, ["stays", "stays", "moves to wifi0", "stays", "stays", "moves to lan0", "stays"]);
    }

    /// The engine itself, with pings from the interface's own network.
    #[tokio::test]
    async fn a_changed_network_applies_to_the_next_job() {
        let net = network(14);
        let Some(cable) = Cable::new("k", &format!("{net}.1/24"), Some("10.232.1.2/24")) else { return };
        let (jobs, ready) = spawn_engine(cable.context(&format!("{net}.1")));
        assert_eq!(ready.await.unwrap(), Ok(()));
        let ping = async || {
            let (respond_to, outcome) = oneshot::channel();
            let (source_ip, target) = ("10.232.1.1".parse().unwrap(), "10.232.1.2".parse().unwrap());
            let job = L2Job::Ping { source_ip, target, prefix_len: 32, vlan: None, timeout: TIMEOUT, respond_to };
            assert!(jobs.send(job).is_ok());
            outcome.await.unwrap()
        };
        let before = ping().await;
        assert!(matches!(&before, L2PingOutcome::Error(e) if e.contains("off-link")), "{before:?}");
        assert!(jobs.send(L2Job::NetworkChanged(cable.context("10.232.1.1"))).is_ok());
        assert!(succeeded(ping().await));
    }

    /// Both ends of the cable belong to this computer, so it answers a question
    /// for its own address itself: at the other interface, and when somebody
    /// else asks, both of which the capture sees.
    #[test]
    fn the_own_address_is_no_duplicate() {
        let net = network(20);
        let Some(cable) = Cable::new("o", &format!("{net}.1/24"), None) else { return };
        let ctx = cable.context(&format!("{net}.1"));
        let us = ctx.ipv4;
        let mut cap = open_capture(&ctx).unwrap();
        let far = InterfaceContext { name: cable.far.clone(), ..ctx.clone() };
        let mut check_during = |frame: Vec<u8>| {
            let mut far_cap = open_capture(&far).unwrap();
            let sending = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                far_cap.sendpacket(frame).unwrap();
            });
            let outcome = do_duplicate_check(&mut cap, &ctx, us.into(), None, TIMEOUT);
            sending.join().unwrap();
            outcome
        };
        let neighbor: Ipv4Addr = format!("{net}.50").parse().unwrap();
        let question = build_arp_request(OLD_DEVICE, neighbor, us);
        let outcome = check_during(build_ethernet_frame(BROADCAST_MAC, OLD_DEVICE, None, 0x0806, &question));
        assert!(matches!(outcome, L2DuplicateOutcome::Clear), "{outcome:?}");

        // Another device that has the address is still one, and only that one.
        let claim = build_arp_reply(OLD_DEVICE, us, ctx.mac, Ipv4Addr::UNSPECIFIED);
        let outcome = check_during(build_ethernet_frame(ctx.mac, OLD_DEVICE, None, 0x0806, &claim));
        let L2DuplicateOutcome::Duplicate { macs } = outcome else { panic!("{outcome:?}") };
        assert_eq!(macs, [OLD_DEVICE.to_string()]);
    }

    /// The same for IPv6, with the answers sent by the test.
    #[test]
    fn the_own_ipv6_address_is_no_duplicate() {
        let near = format!("{}.1", network(21));
        let Some(cable) = Cable::new("e", &format!("{near}/24"), None) else { return };
        let ctx = cable.context(&near);
        let mut cap = open_capture(&ctx).unwrap();
        let far = InterfaceContext { name: cable.far.clone(), ..ctx.clone() };
        let us = ctx.ipv6[0].0;
        let nodes = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
        for (mac, own) in [(ctx.mac, true), (mac_of(&cable.far), true), (OLD_DEVICE, false)] {
            let mut far_cap = open_capture(&far).unwrap();
            let claim = build_neighbor_advertisement(mac, us, nodes);
            let packet = build_ipv6_packet(us, nodes, l2_frame::icmpv6_protocol(), l2_frame::ndp_hop_limit(), &claim);
            let frame = build_ethernet_frame(multicast_mac_for_ipv6(nodes), mac, None, 0x86DD, &packet);
            let sending = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                far_cap.sendpacket(frame).unwrap();
            });
            let outcome = do_duplicate_check(&mut cap, &ctx, us.into(), None, TIMEOUT);
            sending.join().unwrap();
            assert_eq!(matches!(outcome, L2DuplicateOutcome::Clear), own, "{mac}: {outcome:?}");
        }
    }

    #[test]
    fn a_reply_with_just_a_priority_tag_counts() {
        let near = format!("{}.1", network(5));
        let Some(cable) = Cable::new("p", &format!("{near}/24"), None) else { return };
        let mut far = InterfaceContext { name: cable.far.clone(), ..cable.context(&near) };
        far.mac = OLD_DEVICE;
        let mut far_cap = open_capture(&far).unwrap();
        let ctx = cable.context(&near);
        let mut cap = open_capture(&ctx).unwrap();
        let (us, device) = (ctx.ipv4, Ipv4Addr::new(10, 232, 0, 50));
        let answer = build_arp_reply(far.mac, device, ctx.mac, us);
        let answer = build_ethernet_frame(ctx.mac, far.mac, Some(0), 0x0806, &answer);
        let answering = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            far_cap.sendpacket(answer).unwrap();
        });
        assert!(succeeded(do_arp_ping(&mut cap, &ctx, us.into(), device.into(), None, TIMEOUT)));
        answering.join().unwrap();
    }

    const HOST_IPV6: [&str; 2] = ["2001:db8::2", "fe80::2"];
    const BEHIND_ROUTER: &str = "2001:db8:9::9";

    /// An IPv6 host at the far end that is as strict about neighbor
    /// solicitations as RFC 4861 §7.1.1 demands. It works without IPv6 in the
    /// kernel. Before answering an echo request it asks who has the sender's
    /// address, like a host that never heard of it. It is also the router to
    /// `BEHIND_ROUTER`.
    fn run_ipv6_host(mut cap: Capture<Active>, mac: MacAddr, stop: Arc<AtomicBool>) {
        let addresses = HOST_IPV6.map(|a| a.parse::<Ipv6Addr>().unwrap());
        let behind: Ipv6Addr = BEHIND_ROUTER.parse().unwrap();
        let mut waiting: Option<(Ipv6Addr, Ipv6Addr, Vec<u8>)> = None;
        while !stop.load(Ordering::Relaxed) {
            let Ok(frame) = cap.next_packet().map(|p| p.data.to_vec()) else { continue };
            let Some(link) = parse_link(&frame) else { continue };
            // Skips what this host sent itself and what is for another one.
            let for_us = frame[..6] == mac_bytes(mac) || frame[..2] == [0x33, 0x33];
            if !l2_frame::is_ipv6_ethertype(link.ethertype) || frame[6..12] == mac_bytes(mac) || !for_us {
                continue;
            }
            let Some(ip) = parse_ipv6(&frame[link.payload_offset..]) else { continue };
            let message = &frame[link.payload_offset + ip.l4_offset..];
            if ip.protocol != l2_frame::icmpv6_protocol()
                || !icmpv6_checksum_is_valid(ip.source, ip.destination, message)
            {
                continue;
            }
            let hop_limit = frame[link.payload_offset + 7];
            let mut send = |to_mac: MacAddr, from: Ipv6Addr, to: Ipv6Addr, hop_limit: u8, message: &[u8]| {
                let packet = build_ipv6_packet(from, to, l2_frame::icmpv6_protocol(), hop_limit, message);
                cap.sendpacket(build_ethernet_frame(to_mac, mac, link.vlan, 0x86DD, &packet)).unwrap();
            };
            if let Some((target, asker)) = parse_neighbor_solicitation(message) {
                if !addresses.contains(&target) || hop_limit != 255 {
                    continue;
                }
                match asker {
                    // Duplicate Address Detection: the answer goes to all nodes.
                    None if ip.source.is_unspecified() => {
                        let all_nodes: Ipv6Addr = "ff02::1".parse().unwrap();
                        let answer = build_neighbor_advertisement(mac, target, all_nodes);
                        send(multicast_mac_for_ipv6(all_nodes), target, all_nodes, 255, &answer);
                    }
                    Some(asker) if !ip.source.is_unspecified() => {
                        let answer = build_neighbor_advertisement(mac, target, ip.source);
                        send(asker, target, ip.source, 255, &answer);
                    }
                    _ => {} // invalid
                }
            } else if let Some((advertised, Some(their_mac))) = parse_neighbor_advertisement(message) {
                if let Some((from, to, reply)) = waiting.take_if(|(_, to, _)| *to == advertised) {
                    send(their_mac, from, to, 64, &reply);
                }
            } else if message[0] == 128 && (addresses.contains(&ip.destination) || ip.destination == behind) {
                // The checksum covers the type, so the reply needs a new one.
                let ident = u16::from_be_bytes([message[4], message[5]]);
                let seq = u16::from_be_bytes([message[6], message[7]]);
                let mut reply = build_icmpv6_echo_request(ip.destination, ip.source, ident, seq);
                reply[0] = 129;
                waiting = Some((ip.destination, ip.source, reply));
                let group = solicited_node_multicast(ip.source);
                let question = build_neighbor_solicitation(mac, addresses[0], ip.source);
                send(multicast_mac_for_ipv6(group), addresses[0], group, 255, &question);
            }
        }
    }

    fn mac_bytes(mac: MacAddr) -> [u8; 6] {
        [mac.0, mac.1, mac.2, mac.3, mac.4, mac.5]
    }

    #[test]
    fn ipv6_jobs_against_a_strict_host() {
        let near_ipv4 = format!("{}.1", network(2));
        let Some(cable) = Cable::new("c", &format!("{near_ipv4}/24"), None) else { return };
        let mut ctx = cable.context(&near_ipv4);
        let far = Device::list().unwrap().into_iter().find(|d| d.name == cable.far).unwrap();
        let far_cap = Capture::from_device(far)
            .unwrap()
            .promisc(true)
            .immediate_mode(true)
            .timeout(100)
            .open()
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let far_mac = MacAddr::new(2, 0, 0, 0, 8, 8); // none of this computer's
        let far_stop = stop.clone();
        let far_host = std::thread::spawn(move || run_ipv6_host(far_cap, far_mac, far_stop));

        let mut cap = open_capture(&ctx).unwrap();
        let mut cache = NeighborCache::new();
        let addr = |s: &str| s.parse::<IpAddr>().unwrap();
        let [host, link_local_host] = HOST_IPV6.map(addr);
        let (us, free) = (addr("2001:db8::1"), addr("2001:db8::99"));
        for vlan in [None, Some(10)] {
            assert!(succeeded(do_arp_ping(&mut cap, &ctx, us, host, vlan, TIMEOUT)));
            assert!(succeeded(do_ping(&mut cap, &ctx, &mut cache, us, host, 64, vlan, 1, TIMEOUT)));
            assert!(succeeded(do_ping(&mut cap, &ctx, &mut cache, free, host, 64, vlan, 2, TIMEOUT)));
            // The address used to belong to another device.
            cache.insert((vlan, host), Neighbor::new(OLD_DEVICE));
            let mut ping = |ident| do_ping(&mut cap, &ctx, &mut cache, us, host, 64, vlan, ident, TIMEOUT);
            assert!(matches!(ping(3), L2PingOutcome::Timeout { .. }));
            assert!(succeeded(ping(4)));
            match do_duplicate_check(&mut cap, &ctx, host, vlan, TIMEOUT) {
                L2DuplicateOutcome::Duplicate { macs } => assert_eq!(macs, [far_mac.to_string()]),
                other => panic!("{vlan:?}: {other:?}"),
            }
            assert!(matches!(
                do_duplicate_check(&mut cap, &ctx, free, vlan, TIMEOUT),
                L2DuplicateOutcome::Clear
            ));
        }
        let (link_local_us, far_away) = (addr("fe80::1"), addr(BEHIND_ROUTER));
        let ping = do_ping(&mut cap, &ctx, &mut cache, link_local_us, link_local_host, 64, None, 5, TIMEOUT);
        assert!(succeeded(ping));
        let ping = do_ping(&mut cap, &ctx, &mut cache, us, far_away, 64, None, 6, TIMEOUT);
        assert!(matches!(ping, L2PingOutcome::Error(e) if e.contains("gateway")));
        ctx.ipv6_gateway = Some(HOST_IPV6[1].parse().unwrap());
        let through_gateway = do_ping(&mut cap, &ctx, &mut cache, us, far_away, 64, None, 7, TIMEOUT);
        assert_eq!(neighbor_of(through_gateway), Some((far_mac.to_string(), Some(link_local_host))));
        let neighbor = neighbor_of(do_arp_ping(&mut cap, &ctx, us, host, None, TIMEOUT));
        assert_eq!(neighbor, Some((far_mac.to_string(), None)));
        stop.store(true, Ordering::Relaxed);
        far_host.join().unwrap();
    }
}
