//! Low-level Layer-2 frame construction/parsing, plus interface/gateway
//! resolution.
//!
//! Kept deliberately protocol-agnostic where it can be: Ethernet framing
//! (with optional 802.1Q VLAN tagging) and IPv4/IPv6 wrapping are shared by
//! *every* L2 scan method. Only the L4 payload build/match (ICMP echo) is
//! method-specific - see `l2_engine.rs` for where that split happens.
//!
//! IPv6 support mirrors IPv4 throughout: ARP's role is played by NDP
//! (Neighbor Solicitation/Advertisement, RFC 4861) for address resolution
//! and duplicate detection, and ICMPv6 echo plays ICMP's role - but ICMPv6's
//! checksum (unlike ICMPv4's) is computed over a pseudo-header including the
//! source/destination addresses, so those checksum functions take extra
//! arguments where the IPv4 ones didn't need them.

use std::net::{Ipv4Addr, Ipv6Addr};

use pnet_base::MacAddr;
use pnet_packet::arp::{ArpHardwareTypes, ArpOperations, ArpPacket, MutableArpPacket};
use pnet_packet::icmp::{
    echo_reply, echo_request, IcmpCode, IcmpPacket, IcmpTypes, MutableIcmpPacket,
};
use pnet_packet::Packet;
use pnet_packet::icmpv6::ndp::{
    MutableNeighborAdvertPacket, MutableNeighborSolicitPacket, NdpOptionTypes,
    NeighborAdvertPacket, NeighborSolicitPacket,
};
use pnet_packet::icmpv6::{
    echo_reply as icmpv6_echo_reply, echo_request as icmpv6_echo_request, Icmpv6Packet,
    Icmpv6Types,
};
use pnet_packet::ip::IpNextHeaderProtocols;
use pnet_packet::ipv4::{Ipv4Packet, MutableIpv4Packet};
use pnet_packet::ipv6::{Ipv6Packet, MutableIpv6Packet};
use pnet_packet::udp::UdpPacket;
use pnet_packet::{ethernet::EtherType, ethernet::MutableEthernetPacket};

use super::gateway;

pub const ETH_HEADER_LEN: usize = 14;
pub const VLAN_TAG_LEN: usize = 4;
pub const IPV4_HEADER_LEN: usize = 20;
pub const IPV6_HEADER_LEN: usize = 40;
pub const ARP_PACKET_LEN: usize = 28;
/// Fixed part of a Neighbor Solicit/Advert (ICMPv6 header + reserved/flags +
/// target address), before any NDP options.
const NDP_FIXED_LEN: usize = 24;
/// A Source/Target Link-Layer Address option carrying a 6-byte Ethernet MAC:
/// 1 byte type + 1 byte length(in 8-byte units) + 6 bytes MAC = 8 bytes.
const NDP_LLADDR_OPTION_LEN: usize = 8;
/// NDP messages must use hop limit 255 (RFC 4861 §4.1-4.4) - a receiving
/// host uses this to reject anything that could have come from off-link
/// (a real router/host can only send with hop limit 255 if it's on-link,
/// since routers decrement hop limit).
const NDP_HOP_LIMIT: u8 = 255;
const ICMP_ECHO_HOP_LIMIT: u8 = 64;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_VLAN: u16 = 0x8100;

pub const BROADCAST_MAC: MacAddr = MacAddr(0xff, 0xff, 0xff, 0xff, 0xff, 0xff);

/// What we know about the network we're sending on: our own MAC/IP(s), the
/// subnet(s) we're directly attached to, and the default gateway(s) for
/// off-link destinations. IPv6 fields are `Option`/best-effort: a machine
/// (or this specific interface) might simply not have IPv6 configured, in
/// which case IPv6 pings against it fail with a clear error rather than
/// blocking IPv4 use.
#[derive(Debug, Clone)]
pub struct InterfaceContext {
    pub name: String,
    pub index: u32,
    pub mac: MacAddr,
    pub ipv4: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Addr>,
    /// Every IPv6 address of the interface, with its prefix length.
    pub ipv6: Vec<(Ipv6Addr, u8)>,
    pub ipv6_gateway: Option<Ipv6Addr>,
}

impl InterfaceContext {
    /// Whether `target` is on the same subnet as us (and so should be
    /// ARP-resolved directly, rather than routed via the gateway's MAC).
    pub fn is_on_link(&self, target: Ipv4Addr) -> bool {
        same_network_v4((self.ipv4, self.prefix_len), target)
    }

    /// Same idea as `is_on_link`, for IPv6. An interface usually has several
    /// addresses there, and link-local neighbors are always on the link.
    pub fn is_on_link_v6(&self, target: Ipv6Addr) -> bool {
        target.is_unicast_link_local() || self.ipv6.iter().any(|net| same_network_v6(*net, target))
    }

    /// Our address to ask for `target`'s MAC address with: one of the same
    /// network if there is one, as a host may ignore others.
    pub fn ipv6_towards(&self, target: Ipv6Addr) -> Option<Ipv6Addr> {
        let link_local = |net: &&(Ipv6Addr, u8)| net.0.is_unicast_link_local();
        let nets = self.ipv6.iter();
        nets.clone()
            .find(|net| same_network_v6(**net, target))
            .or_else(|| nets.clone().find(link_local))
            .or_else(|| nets.clone().next())
            .map(|net| net.0)
    }
}

pub fn same_network_v4((ours, prefix_len): (Ipv4Addr, u8), other: Ipv4Addr) -> bool {
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix_len.min(32))).unwrap_or(0);
    (u32::from(ours) & mask) == (u32::from(other) & mask)
}

pub fn same_network_v6((ours, prefix_len): (Ipv6Addr, u8), other: Ipv6Addr) -> bool {
    let mask = u128::MAX.checked_shl(128 - u32::from(prefix_len.min(128))).unwrap_or(0);
    (u128::from(ours) & mask) == (u128::from(other) & mask)
}

/// Resolve the machine's default network interface (name, MAC, IPv4/IPv6
/// address+prefix, gateways) via `default-net`. This is what "which
/// interface do we actually send raw frames on" comes down to: always the
/// default one, never a user-selected interface.
pub fn resolve_default_interface() -> Result<InterfaceContext, String> {
    let iface = default_net::get_default_interface()
        .map_err(|e| format!("Could not determine the default network interface: {e}"))?;
    context_of(iface)
}

/// The current state of the interface with this name.
pub fn resolve_interface(name: &str) -> Result<InterfaceContext, String> {
    let mut interfaces = default_net::get_interfaces().into_iter();
    context_of(interfaces.find(|iface| iface.name == name).ok_or_else(|| format!("No interface '{name}'"))?)
}

/// The MAC addresses of all interfaces of this computer.
#[cfg(target_os = "linux")]
pub fn own_macs() -> Vec<MacAddr> {
    // Not with `default_net`, which sends packets to find the gateways.
    let Ok(interfaces) = std::fs::read_dir("/sys/class/net") else { return Vec::new() };
    interfaces
        .filter_map(|interface| std::fs::read_to_string(interface.ok()?.path().join("address")).ok())
        .filter_map(|address| address.trim().parse().ok())
        .collect()
}

/// The MAC addresses of all interfaces of this computer.
#[cfg(not(target_os = "linux"))]
pub fn own_macs() -> Vec<MacAddr> {
    let macs = default_net::get_interfaces().into_iter().filter_map(|interface| interface.mac_addr);
    macs.map(|mac| mac.octets().into()).collect()
}

fn context_of(iface: default_net::Interface) -> Result<InterfaceContext, String> {
    let mac_bytes = iface
        .mac_addr
        .as_ref()
        .ok_or_else(|| "The network interface has no MAC address".to_owned())?
        .octets();
    let mac = MacAddr::new(
        mac_bytes[0],
        mac_bytes[1],
        mac_bytes[2],
        mac_bytes[3],
        mac_bytes[4],
        mac_bytes[5],
    );

    let ipv4_net = iface
        .ipv4
        .first()
        .ok_or_else(|| "The network interface has no IPv4 address".to_owned())?;

    // IPv6 is best-effort: absence just means V6 pings will fail cleanly
    // later, not that the whole interface resolution fails.
    let ipv6 = iface.ipv6.iter().map(|net| (net.addr, net.prefix_len)).collect();
    let gateway = gateway::find_ipv4(&iface.name, iface.index);
    let ipv6_gateway = gateway::find_ipv6(&iface.name, iface.index);

    Ok(InterfaceContext {
        name: iface.name,
        index: iface.index,
        mac,
        ipv4: ipv4_net.addr,
        prefix_len: ipv4_net.prefix_len,
        gateway,
        ipv6,
        ipv6_gateway,
    })
}

// ---------------------------------------------------------------------
// Ethernet / VLAN - shared by every scan method.
// ---------------------------------------------------------------------

/// Build a complete Ethernet frame, optionally 802.1Q VLAN-tagged, wrapping
/// `payload` (already-built L3 bytes) under `inner_ethertype`.
pub fn build_ethernet_frame(
    dst_mac: MacAddr,
    src_mac: MacAddr,
    vlan: Option<u16>,
    inner_ethertype: u16,
    payload: &[u8],
) -> Vec<u8> {
    let vlan_len = if vlan.is_some() { VLAN_TAG_LEN } else { 0 };
    let mut buf = vec![0u8; ETH_HEADER_LEN + vlan_len + payload.len()];

    {
        let mut eth = MutableEthernetPacket::new(&mut buf[..ETH_HEADER_LEN])
            .expect("ethernet header buffer is exactly the right size");
        eth.set_destination(dst_mac);
        eth.set_source(src_mac);
        eth.set_ethertype(EtherType::new(if vlan.is_some() {
            ETHERTYPE_VLAN
        } else {
            inner_ethertype
        }));
    }

    let mut offset = ETH_HEADER_LEN;
    if let Some(vlan_id) = vlan {
        // 802.1Q tag: 3 bits priority (0) + 1 bit DEI (0) + 12 bits VLAN ID,
        // followed by the real ethertype - inserted between the Ethernet
        // header and the L3 payload.
        let tci = vlan_id & 0x0FFF;
        buf[offset] = (tci >> 8) as u8;
        buf[offset + 1] = (tci & 0xFF) as u8;
        buf[offset + 2] = (inner_ethertype >> 8) as u8;
        buf[offset + 3] = (inner_ethertype & 0xFF) as u8;
        offset += VLAN_TAG_LEN;
    }

    buf[offset..].copy_from_slice(payload);
    buf
}

/// Parsed view of an incoming frame's Ethernet+VLAN framing: the inner
/// ethertype (post-VLAN, if any), the VLAN ID if tagged, and the byte offset
/// where the L3 payload starts. A tag with VLAN ID 0 only carries a priority
/// (IEEE 802.1Q), the frame belongs to no VLAN then.
pub struct ParsedLink {
    pub source: MacAddr,
    pub vlan: Option<u16>,
    pub ethertype: u16,
    pub payload_offset: usize,
}

/// Parse just enough of an incoming frame to know its VLAN tag (if any) and
/// inner ethertype - reused by every job in `l2_engine` to decide whether a
/// captured frame is even worth looking at further.
pub fn parse_link(frame: &[u8]) -> Option<ParsedLink> {
    if frame.len() < ETH_HEADER_LEN {
        return None;
    }
    let source = MacAddr::new(frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]);
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype == ETHERTYPE_VLAN {
        if frame.len() < ETH_HEADER_LEN + VLAN_TAG_LEN {
            return None;
        }
        let tci = u16::from_be_bytes([frame[14], frame[15]]);
        let inner_ethertype = u16::from_be_bytes([frame[16], frame[17]]);
        Some(ParsedLink {
            source,
            vlan: Some(tci & 0x0FFF).filter(|vlan| *vlan != 0),
            ethertype: inner_ethertype,
            payload_offset: ETH_HEADER_LEN + VLAN_TAG_LEN,
        })
    } else {
        Some(ParsedLink {
            source,
            vlan: None,
            ethertype,
            payload_offset: ETH_HEADER_LEN,
        })
    }
}

pub fn is_ipv4_ethertype(ethertype: u16) -> bool {
    ethertype == ETHERTYPE_IPV4
}

pub fn is_ipv6_ethertype(ethertype: u16) -> bool {
    ethertype == ETHERTYPE_IPV6
}

pub fn is_arp_ethertype(ethertype: u16) -> bool {
    ethertype == ETHERTYPE_ARP
}

// ---------------------------------------------------------------------
// ARP (IPv4) - used for gateway/on-link MAC resolution and duplicate-IP
// checks. NDP (below) plays the same role for IPv6.
// ---------------------------------------------------------------------

/// Build an ARP "who has `target_ip`" request payload (to be wrapped in an
/// Ethernet frame with a broadcast destination MAC).
pub fn build_arp_request(src_mac: MacAddr, src_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Vec<u8> {
    let mut buf = vec![0u8; ARP_PACKET_LEN];
    let mut arp = MutableArpPacket::new(&mut buf).expect("arp buffer is exactly the right size");
    arp.set_hardware_type(ArpHardwareTypes::Ethernet);
    arp.set_protocol_type(EtherType::new(ETHERTYPE_IPV4));
    arp.set_hw_addr_len(6);
    arp.set_proto_addr_len(4);
    arp.set_operation(ArpOperations::Request);
    arp.set_sender_hw_addr(src_mac);
    arp.set_sender_proto_addr(src_ip);
    arp.set_target_hw_addr(MacAddr::new(0, 0, 0, 0, 0, 0));
    arp.set_target_proto_addr(target_ip);
    buf
}

/// Build an ARP Probe (RFC 5227 §2.1.1): sender protocol address 0.0.0.0,
/// asking "who has `candidate_ip`". This is the standard way to check
/// whether an address is free to *become* ours - unlike a normal ARP
/// request (above), which states our real address as the sender because
/// we're already using it to communicate. Used for the "is this source IP
/// already in use" check, never for actually resolving a ping's route.
pub fn build_arp_probe(src_mac: MacAddr, candidate_ip: Ipv4Addr) -> Vec<u8> {
    let mut buf = vec![0u8; ARP_PACKET_LEN];
    let mut arp = MutableArpPacket::new(&mut buf).expect("arp buffer is exactly the right size");
    arp.set_hardware_type(ArpHardwareTypes::Ethernet);
    arp.set_protocol_type(EtherType::new(ETHERTYPE_IPV4));
    arp.set_hw_addr_len(6);
    arp.set_proto_addr_len(4);
    arp.set_operation(ArpOperations::Request);
    arp.set_sender_hw_addr(src_mac);
    arp.set_sender_proto_addr(Ipv4Addr::UNSPECIFIED);
    arp.set_target_hw_addr(MacAddr::new(0, 0, 0, 0, 0, 0));
    arp.set_target_proto_addr(candidate_ip);
    buf
}

/// If `payload` (the L3 bytes after Ethernet/VLAN) is an ARP reply, return
/// its sender IP + MAC.
pub fn parse_arp_reply(payload: &[u8]) -> Option<(Ipv4Addr, MacAddr)> {
    let arp = ArpPacket::new(payload)?;
    if arp.get_operation() != ArpOperations::Reply {
        return None;
    }
    Some((arp.get_sender_proto_addr(), arp.get_sender_hw_addr()))
}

/// Build an ARP reply claiming "`claimed_ip` is at `claimed_mac`", addressed
/// to a specific requester. When pinging with a spoofed `source_ip`, the
/// Ethernet frame's *source MAC* is still genuinely ours, but the IP-layer
/// source is not an address anyone else recognizes - so whoever we're
/// pinging (or anyone else needing to route a reply to it) has to resolve
/// it via ARP, and if `source_ip` is otherwise unclaimed, nobody answers,
/// and the reply gets silently dropped. Proxy-answering that resolution
/// with our own real MAC is what makes replies to a spoofed source actually
/// arrive.
pub fn build_arp_reply(
    claimed_mac: MacAddr,
    claimed_ip: Ipv4Addr,
    requester_mac: MacAddr,
    requester_ip: Ipv4Addr,
) -> Vec<u8> {
    let mut buf = vec![0u8; ARP_PACKET_LEN];
    let mut arp = MutableArpPacket::new(&mut buf).expect("arp buffer is exactly the right size");
    arp.set_hardware_type(ArpHardwareTypes::Ethernet);
    arp.set_protocol_type(EtherType::new(ETHERTYPE_IPV4));
    arp.set_hw_addr_len(6);
    arp.set_proto_addr_len(4);
    arp.set_operation(ArpOperations::Reply);
    arp.set_sender_hw_addr(claimed_mac);
    arp.set_sender_proto_addr(claimed_ip);
    arp.set_target_hw_addr(requester_mac);
    arp.set_target_proto_addr(requester_ip);
    buf
}

/// If `payload` is an ARP request, return (requester IP, requester MAC, the
/// IP they're asking about) - used to notice "someone's trying to resolve
/// our spoofed source IP" while a ping is in flight.
pub fn parse_arp_request(payload: &[u8]) -> Option<(Ipv4Addr, MacAddr, Ipv4Addr)> {
    let arp = ArpPacket::new(payload)?;
    if arp.get_operation() != ArpOperations::Request {
        return None;
    }
    Some((
        arp.get_sender_proto_addr(),
        arp.get_sender_hw_addr(),
        arp.get_target_proto_addr(),
    ))
}

// ---------------------------------------------------------------------
// NDP (IPv6) - Neighbor Solicitation/Advertisement, RFC 4861. Plays ARP's
// role: resolving a target's MAC, and (via multiple distinct responders)
// detecting a duplicate address.
// ---------------------------------------------------------------------

/// The solicited-node multicast address for `target` (RFC 4291 §2.7.1):
/// `ff02::1:ffXX:XXXX`, where the low 24 bits come from `target` itself.
pub fn solicited_node_multicast(target: Ipv6Addr) -> Ipv6Addr {
    let o = target.octets();
    Ipv6Addr::new(
        0xff02, 0, 0, 0, 0, 0x0001,
        0xff00 | (o[13] as u16),
        ((o[14] as u16) << 8) | (o[15] as u16),
    )
}

/// The Ethernet multicast MAC an IPv6 multicast address maps onto (RFC
/// 2464 §7): `33:33` followed by the low-order 32 bits of the address.
pub fn multicast_mac_for_ipv6(addr: Ipv6Addr) -> MacAddr {
    let o = addr.octets();
    MacAddr::new(0x33, 0x33, o[12], o[13], o[14], o[15])
}

/// Build a Neighbor Solicitation payload (checksummed against the IPv6
/// pseudo-header) asking "who has `target_ip`", to be sent from `src_ip` to
/// `target_ip`'s solicited-node multicast address. It includes a Source
/// Link-Layer Address option so the responder knows our MAC without needing
/// a separate resolution round-trip of its own - except when `src_ip` is
/// `::` (Duplicate Address Detection), where the option is forbidden and
/// receivers discard a solicitation carrying it (RFC 4861 §4.3, §7.1.1).
pub fn build_neighbor_solicitation(src_mac: MacAddr, src_ip: Ipv6Addr, target_ip: Ipv6Addr) -> Vec<u8> {
    let with_lladdr = !src_ip.is_unspecified();
    let total_len = NDP_FIXED_LEN + if with_lladdr { NDP_LLADDR_OPTION_LEN } else { 0 };
    let mut buf = vec![0u8; total_len];
    {
        let mut ns = MutableNeighborSolicitPacket::new(&mut buf)
            .expect("neighbor solicitation buffer sized correctly");
        ns.set_icmpv6_type(Icmpv6Types::NeighborSolicit);
        ns.set_icmpv6_code(pnet_packet::icmpv6::ndp::Icmpv6Codes::NoCode);
        ns.set_reserved(0);
        ns.set_target_addr(target_ip);
        ns.set_checksum(0);
    }
    if with_lladdr {
        write_lladdr_option(&mut buf[NDP_FIXED_LEN..], NdpOptionTypes::SourceLLAddr, src_mac);
    }
    let checksum = pnet_packet::icmpv6::checksum(
        &Icmpv6Packet::new(&buf).expect("just built this"),
        &src_ip,
        &solicited_node_multicast(target_ip),
    );
    let mut ns =
        MutableNeighborSolicitPacket::new(&mut buf).expect("neighbor solicitation buffer sized correctly");
    ns.set_checksum(checksum);
    buf
}

/// If `l4_payload` is a Neighbor Advertisement, return the address it's
/// advertising and the MAC from its Target Link-Layer Address option (if
/// present - it normally is, for a solicited response, but NDP doesn't
/// strictly require it).
pub fn parse_neighbor_advertisement(l4_payload: &[u8]) -> Option<(Ipv6Addr, Option<MacAddr>)> {
    let na = NeighborAdvertPacket::new(l4_payload)?;
    if na.get_icmpv6_type() != Icmpv6Types::NeighborAdvert {
        return None;
    }
    let target_addr = na.get_target_addr();
    let mac = read_lladdr_option(
        &l4_payload[NDP_FIXED_LEN.min(l4_payload.len())..],
        NdpOptionTypes::TargetLLAddr,
    );
    Some((target_addr, mac))
}

/// If `l4_payload` is a Neighbor Solicitation, return the address being
/// solicited and the requester's MAC (from its Source Link-Layer Address
/// option, if present) - used to notice "someone's trying to resolve our
/// spoofed source IP" while a ping is in flight, and to know where to send
/// our proxy answer, mirroring `parse_arp_request`.
pub fn parse_neighbor_solicitation(l4_payload: &[u8]) -> Option<(Ipv6Addr, Option<MacAddr>)> {
    let ns = NeighborSolicitPacket::new(l4_payload)?;
    if ns.get_icmpv6_type() != Icmpv6Types::NeighborSolicit {
        return None;
    }
    let target_addr = ns.get_target_addr();
    let mac = read_lladdr_option(
        &l4_payload[NDP_FIXED_LEN.min(l4_payload.len())..],
        NdpOptionTypes::SourceLLAddr,
    );
    Some((target_addr, mac))
}

/// Build a Neighbor Advertisement claiming "`claimed_ip` is at
/// `claimed_mac`", with Solicited+Override set (RFC 4861 §4.4: "yes, I'm
/// answering your solicitation, and yes, believe me over any previous
/// entry"), addressed back to whoever asked. Same role as `build_arp_reply`
/// for IPv4: without proxy-answering this, a spoofed `source_ip` that isn't
/// otherwise claimed has nobody to resolve it, and any reply to it is
/// silently dropped by whoever's trying to send it.
pub fn build_neighbor_advertisement(
    claimed_mac: MacAddr,
    claimed_ip: Ipv6Addr,
    requester_ip: Ipv6Addr,
) -> Vec<u8> {
    let total_len = NDP_FIXED_LEN + NDP_LLADDR_OPTION_LEN;
    let mut buf = vec![0u8; total_len];
    {
        let mut na = MutableNeighborAdvertPacket::new(&mut buf)
            .expect("neighbor advertisement buffer sized correctly");
        na.set_icmpv6_type(Icmpv6Types::NeighborAdvert);
        na.set_icmpv6_code(pnet_packet::icmpv6::ndp::Icmpv6Codes::NoCode);
        na.set_flags(0x60); // Solicited (bit 6) + Override (bit 5)
        na.set_reserved(0);
        na.set_target_addr(claimed_ip);
        na.set_checksum(0);
    }
    write_lladdr_option(&mut buf[NDP_FIXED_LEN..], NdpOptionTypes::TargetLLAddr, claimed_mac);
    let checksum = pnet_packet::icmpv6::checksum(
        &Icmpv6Packet::new(&buf).expect("just built this"),
        &claimed_ip,
        &requester_ip,
    );
    let mut na =
        MutableNeighborAdvertPacket::new(&mut buf).expect("neighbor advertisement buffer sized correctly");
    na.set_checksum(checksum);
    buf
}

/// Write one Link-Layer-Address NDP option (type + length + 6-byte MAC)
/// into `buf`, which must be exactly `NDP_LLADDR_OPTION_LEN` bytes.
fn write_lladdr_option(buf: &mut [u8], option_type: pnet_packet::icmpv6::ndp::NdpOptionType, mac: MacAddr) {
    buf[0] = option_type.0;
    buf[1] = 1; // length in 8-byte units: 1 * 8 = 8 bytes total
    let octets = [mac.0, mac.1, mac.2, mac.3, mac.4, mac.5];
    buf[2..8].copy_from_slice(&octets);
}

/// Scan an NDP options list for a Link-Layer-Address option of the given
/// type and return its MAC, if present. Options are TLV-ish: 1 byte type, 1
/// byte length-in-8-byte-units (including the type/length bytes
/// themselves), then `length*8 - 2` bytes of data.
fn read_lladdr_option(
    options: &[u8],
    option_type: pnet_packet::icmpv6::ndp::NdpOptionType,
) -> Option<MacAddr> {
    let mut i = 0;
    while i + 2 <= options.len() {
        let this_type = options[i];
        let length_units = options[i + 1];
        if length_units == 0 {
            break; // malformed - avoid looping forever
        }
        let option_len = (length_units as usize) * 8;
        if i + option_len > options.len() {
            break;
        }
        if this_type == option_type.0 && option_len >= NDP_LLADDR_OPTION_LEN {
            let mac_bytes = &options[i + 2..i + 8];
            return Some(MacAddr::new(
                mac_bytes[0],
                mac_bytes[1],
                mac_bytes[2],
                mac_bytes[3],
                mac_bytes[4],
                mac_bytes[5],
            ));
        }
        i += option_len;
    }
    None
}

// ---------------------------------------------------------------------
// IPv4 - shared wrapper for every L4 protocol.
// ---------------------------------------------------------------------

/// Build an IPv4 header + `l4_payload`, with a correct header checksum.
/// `protocol` selects the L4 type (e.g. `IpNextHeaderProtocols::Icmp`,
/// `Tcp` or `Udp`).
pub fn build_ipv4_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: pnet_packet::ip::IpNextHeaderProtocol,
    identification: u16,
    l4_payload: &[u8],
) -> Vec<u8> {
    let total_len = IPV4_HEADER_LEN + l4_payload.len();
    let mut buf = vec![0u8; total_len];
    {
        let mut ip = MutableIpv4Packet::new(&mut buf).expect("ipv4 buffer sized correctly");
        ip.set_version(4);
        ip.set_header_length(5); // 5 * 4 = 20 bytes, no options
        ip.set_dscp(0);
        ip.set_ecn(0);
        ip.set_total_length(total_len as u16);
        ip.set_identification(identification);
        ip.set_flags(0);
        ip.set_fragment_offset(0);
        ip.set_ttl(64);
        ip.set_next_level_protocol(protocol);
        ip.set_source(src);
        ip.set_destination(dst);
        ip.set_payload(l4_payload);
        ip.set_checksum(0);
    }
    let checksum = pnet_packet::ipv4::checksum(&Ipv4Packet::new(&buf).expect("just built this"));
    let mut ip = MutableIpv4Packet::new(&mut buf).expect("ipv4 buffer sized correctly");
    ip.set_checksum(checksum);
    buf
}

/// Parsed view of an incoming IPv4 packet: source, destination, protocol,
/// and where the L4 payload starts within the given slice.
pub struct ParsedIpv4 {
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    pub protocol: pnet_packet::ip::IpNextHeaderProtocol,
    pub l4_offset: usize,
}

pub fn parse_ipv4(payload: &[u8]) -> Option<ParsedIpv4> {
    let ip = Ipv4Packet::new(payload)?;
    let header_len = ip.get_header_length() as usize * 4;
    if header_len < IPV4_HEADER_LEN || payload.len() < header_len {
        return None;
    }
    Some(ParsedIpv4 {
        source: ip.get_source(),
        destination: ip.get_destination(),
        protocol: ip.get_next_level_protocol(),
        l4_offset: header_len,
    })
}

pub fn icmp_protocol() -> pnet_packet::ip::IpNextHeaderProtocol {
    IpNextHeaderProtocols::Icmp
}

// ---------------------------------------------------------------------
// UDP - shared L4 parsing for anything riding over it: the DHCP sniffer
// (`net::dhcp_sniffer`) listens for the well-known server/client ports with
// it. There's no `build_udp_packet` here (nothing in this codebase sends
// UDP over L2) - only the receive side is needed.
// ---------------------------------------------------------------------

pub const UDP_HEADER_LEN: usize = 8;

/// Parsed view of a UDP datagram: both ports, and the payload slice
/// (trimmed to the header's own declared length where that's shorter than
/// what was actually captured, e.g. trailing Ethernet padding on a short
/// DHCP packet).
pub struct ParsedUdp<'a> {
    pub source_port: u16,
    pub destination_port: u16,
    pub payload: &'a [u8],
}

pub fn parse_udp(l4_payload: &[u8]) -> Option<ParsedUdp<'_>> {
    let udp = UdpPacket::new(l4_payload)?;
    let declared_len = udp.get_length() as usize;
    let end = declared_len.max(UDP_HEADER_LEN).min(l4_payload.len());
    if end < UDP_HEADER_LEN {
        return None;
    }
    Some(ParsedUdp {
        source_port: udp.get_source(),
        destination_port: udp.get_destination(),
        payload: &l4_payload[UDP_HEADER_LEN..end],
    })
}

pub fn udp_protocol() -> pnet_packet::ip::IpNextHeaderProtocol {
    IpNextHeaderProtocols::Udp
}

// ---------------------------------------------------------------------
// IPv6 - mirrors the IPv4 section above. No header checksum field (IPv6
// moved that responsibility entirely to L4), and no variable header length
// (always exactly `IPV6_HEADER_LEN`, extension headers aside - not used
// here).
// ---------------------------------------------------------------------

/// Build an IPv6 header + `l4_payload`. `hop_limit` is exposed (rather than
/// hardcoded like IPv4's TTL) because NDP specifically requires 255, while
/// ICMPv6 echo uses a normal hop limit.
pub fn build_ipv6_packet(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: pnet_packet::ip::IpNextHeaderProtocol,
    hop_limit: u8,
    l4_payload: &[u8],
) -> Vec<u8> {
    let total_len = IPV6_HEADER_LEN + l4_payload.len();
    let mut buf = vec![0u8; total_len];
    let mut ip = MutableIpv6Packet::new(&mut buf).expect("ipv6 buffer sized correctly");
    ip.set_version(6);
    ip.set_traffic_class(0);
    ip.set_flow_label(0);
    ip.set_payload_length(l4_payload.len() as u16);
    ip.set_next_header(next_header);
    ip.set_hop_limit(hop_limit);
    ip.set_source(src);
    ip.set_destination(dst);
    ip.set_payload(l4_payload);
    buf
}

/// Parsed view of an incoming IPv6 packet - mirrors `ParsedIpv4`, but the
/// header length is always fixed (no options/IHL field to read).
pub struct ParsedIpv6 {
    pub source: Ipv6Addr,
    pub destination: Ipv6Addr,
    pub protocol: pnet_packet::ip::IpNextHeaderProtocol,
    pub l4_offset: usize,
}

pub fn parse_ipv6(payload: &[u8]) -> Option<ParsedIpv6> {
    if payload.len() < IPV6_HEADER_LEN {
        return None;
    }
    let ip = Ipv6Packet::new(payload)?;
    Some(ParsedIpv6 {
        source: ip.get_source(),
        destination: ip.get_destination(),
        protocol: ip.get_next_header(),
        l4_offset: IPV6_HEADER_LEN,
    })
}

pub fn icmpv6_protocol() -> pnet_packet::ip::IpNextHeaderProtocol {
    IpNextHeaderProtocols::Icmpv6
}

pub fn ndp_hop_limit() -> u8 {
    NDP_HOP_LIMIT
}

pub fn icmp_echo_hop_limit() -> u8 {
    ICMP_ECHO_HOP_LIMIT
}

// ---------------------------------------------------------------------
// ICMP echo (v4) - the L4 scan method for IPv4, built on everything above.
// ---------------------------------------------------------------------

/// Build an ICMP echo request payload (checksummed) for `identifier`/`sequence`.
pub fn build_icmp_echo_request(identifier: u16, sequence: u16) -> Vec<u8> {
    let payload = b"statorius-l2";
    let mut buf = vec![0u8; echo_request::MutableEchoRequestPacket::minimum_packet_size() + payload.len()];
    {
        let mut echo = echo_request::MutableEchoRequestPacket::new(&mut buf)
            .expect("icmp echo buffer sized correctly");
        echo.set_icmp_type(IcmpTypes::EchoRequest);
        echo.set_icmp_code(echo_request::IcmpCodes::NoCode);
        echo.set_identifier(identifier);
        echo.set_sequence_number(sequence);
        echo.set_payload(payload);
        echo.set_checksum(0);
    }
    let checksum = pnet_packet::icmp::checksum(&IcmpPacket::new(&buf).expect("just built this"));
    let mut echo =
        echo_request::MutableEchoRequestPacket::new(&mut buf).expect("icmp echo buffer sized correctly");
    echo.set_checksum(checksum);
    buf
}

/// If `l4_payload` is an ICMP echo reply, return (identifier, sequence).
pub fn parse_icmp_echo_reply(l4_payload: &[u8]) -> Option<(u16, u16)> {
    let icmp = IcmpPacket::new(l4_payload)?;
    if icmp.get_icmp_type() != IcmpTypes::EchoReply {
        return None;
    }
    let reply = echo_reply::EchoReplyPacket::new(l4_payload)?;
    Some((reply.get_identifier(), reply.get_sequence_number()))
}

// ---------------------------------------------------------------------
// ICMPv6 echo - IPv6's equivalent of the above. Checksummed differently:
// ICMPv6's checksum covers a pseudo-header of source+destination+length+
// next-header, so building/parsing both need the addresses on hand, unlike
// ICMPv4's self-contained checksum.
// ---------------------------------------------------------------------

/// Build an ICMPv6 echo request payload (checksummed against the IPv6
/// pseudo-header) for `identifier`/`sequence`.
pub fn build_icmpv6_echo_request(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    identifier: u16,
    sequence: u16,
) -> Vec<u8> {
    let payload = b"statorius-l2";
    let mut buf = vec![
        0u8;
        icmpv6_echo_request::MutableEchoRequestPacket::minimum_packet_size() + payload.len()
    ];
    {
        let mut echo = icmpv6_echo_request::MutableEchoRequestPacket::new(&mut buf)
            .expect("icmpv6 echo buffer sized correctly");
        echo.set_icmpv6_type(Icmpv6Types::EchoRequest);
        echo.set_icmpv6_code(icmpv6_echo_request::Icmpv6Codes::NoCode);
        echo.set_identifier(identifier);
        echo.set_sequence_number(sequence);
        echo.set_payload(payload);
        echo.set_checksum(0);
    }
    let checksum = pnet_packet::icmpv6::checksum(
        &Icmpv6Packet::new(&buf).expect("just built this"),
        &src,
        &dst,
    );
    let mut echo = icmpv6_echo_request::MutableEchoRequestPacket::new(&mut buf)
        .expect("icmpv6 echo buffer sized correctly");
    echo.set_checksum(checksum);
    buf
}

/// If `l4_payload` is an ICMPv6 echo reply, return (identifier, sequence).
/// (No checksum verification on the receive side - same as the IPv4 path.)
pub fn parse_icmpv6_echo_reply(l4_payload: &[u8]) -> Option<(u16, u16)> {
    let icmp = Icmpv6Packet::new(l4_payload)?;
    if icmp.get_icmpv6_type() != Icmpv6Types::EchoReply {
        return None;
    }
    let reply = icmpv6_echo_reply::EchoReplyPacket::new(l4_payload)?;
    Some((reply.get_identifier(), reply.get_sequence_number()))
}

// ---------------------------------------------------------------------
// ICMP Timestamp (v4-only, RFC 792 §4.3) - no ICMPv6 equivalent, unlike
// echo. Same "does this host answer" liveness check, but a different
// message type - useful as a second data point, since some stacks/
// firewalls let one ICMP type through while blocking another. pnet has no
// dedicated `timestamp_request`/`timestamp_reply` submodule (only
// `echo_request`/`echo_reply`), so this hand-builds the body directly on
// top of the generic `Icmp`/`IcmpPacket`, whose `payload` covers
// everything after the shared type/code/checksum header.
// ---------------------------------------------------------------------

/// Size of an ICMP Timestamp message's body (the generic `IcmpPacket`'s
/// `payload`, i.e. everything after type/code/checksum): identifier(2) +
/// sequence(2) + originate/receive/transmit timestamp (4 bytes each) = 16.
const ICMP_TIMESTAMP_BODY_LEN: usize = 16;

/// Build an ICMP Timestamp request (type 13) for `identifier`/`sequence`.
/// The originate timestamp is left as 0 rather than computed (RFC 792
/// defines it as milliseconds since UTC midnight) - a responder doesn't
/// require it to be accurate in order to reply, and this is used purely as
/// a liveness probe timed by our own wall clock (`Instant::elapsed`), not
/// to read the three timestamp fields back out of the reply.
pub fn build_icmp_timestamp_request(identifier: u16, sequence: u16) -> Vec<u8> {
    let mut buf = vec![0u8; IcmpPacket::minimum_packet_size() + ICMP_TIMESTAMP_BODY_LEN];
    {
        let mut icmp =
            MutableIcmpPacket::new(&mut buf).expect("icmp timestamp buffer sized correctly");
        icmp.set_icmp_type(IcmpTypes::Timestamp);
        icmp.set_icmp_code(IcmpCode::new(0));
        icmp.set_checksum(0);
        let mut body = [0u8; ICMP_TIMESTAMP_BODY_LEN];
        body[0..2].copy_from_slice(&identifier.to_be_bytes());
        body[2..4].copy_from_slice(&sequence.to_be_bytes());
        // Bytes 4..16 (originate/receive/transmit timestamps) stay zero.
        icmp.set_payload(&body);
    }
    let checksum = pnet_packet::icmp::checksum(&IcmpPacket::new(&buf).expect("just built this"));
    let mut icmp = MutableIcmpPacket::new(&mut buf).expect("icmp timestamp buffer sized correctly");
    icmp.set_checksum(checksum);
    buf
}

/// If `l4_payload` is an ICMP Timestamp Reply (type 14), return its
/// (identifier, sequence) - same return shape as `parse_icmp_echo_reply`,
/// so `l2_engine::do_timestamp_ping` matches it identically. The three
/// timestamp fields in the reply aren't surfaced - see the note on
/// `build_icmp_timestamp_request` above.
pub fn parse_icmp_timestamp_reply(l4_payload: &[u8]) -> Option<(u16, u16)> {
    let icmp = IcmpPacket::new(l4_payload)?;
    if icmp.get_icmp_type() != IcmpTypes::TimestampReply {
        return None;
    }
    let body = icmp.payload();
    if body.len() < 4 {
        return None;
    }
    let identifier = u16::from_be_bytes([body[0], body[1]]);
    let sequence = u16::from_be_bytes([body[2], body[3]]);
    Some((identifier, sequence))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// The receiver's check, written out independently of pnet (RFC 4443
    /// §2.3): the one's complement sum over pseudo-header and message,
    /// checksum included, is all ones.
    pub fn icmpv6_checksum_is_valid(src: Ipv6Addr, dst: Ipv6Addr, message: &[u8]) -> bool {
        let mut data = Vec::new();
        data.extend_from_slice(&src.octets());
        data.extend_from_slice(&dst.octets());
        data.extend_from_slice(&(message.len() as u32).to_be_bytes());
        data.extend_from_slice(&[0, 0, 0, 58]);
        data.extend_from_slice(message);
        sums_to_all_ones(&data)
    }

    /// The Internet checksum of data that includes its own checksum.
    fn sums_to_all_ones(data: &[u8]) -> bool {
        let mut sum: u32 = data
            .chunks(2)
            .map(|c| u32::from(u16::from_be_bytes([c[0], c.get(1).copied().unwrap_or(0)])))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum == 0xffff
    }

    #[test]
    fn icmpv6_messages_have_valid_checksums() {
        let mac = MacAddr::new(2, 0, 0, 0, 0, 1);
        let us: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let them: Ipv6Addr = "2001:db8::abcd:ef12".parse().unwrap();
        let group = solicited_node_multicast(them);
        assert_eq!(group, "ff02::1:ffcd:ef12".parse::<Ipv6Addr>().unwrap());

        let ns = build_neighbor_solicitation(mac, us, them);
        assert!(icmpv6_checksum_is_valid(us, group, &ns));
        assert_eq!(parse_neighbor_solicitation(&ns), Some((them, Some(mac))));

        let na = build_neighbor_advertisement(mac, us, them);
        assert!(icmpv6_checksum_is_valid(us, them, &na));
        assert_eq!(parse_neighbor_advertisement(&na), Some((us, Some(mac))));

        assert!(icmpv6_checksum_is_valid(us, them, &build_icmpv6_echo_request(us, them, 7, 1)));
    }

    /// Duplicate Address Detection asks from `::`, and must not carry our MAC
    /// as an option then.
    #[test]
    fn duplicate_address_probe_has_no_link_layer_option() {
        let candidate: Ipv6Addr = "2001:db8::5".parse().unwrap();
        let probe =
            build_neighbor_solicitation(MacAddr::new(2, 0, 0, 0, 0, 1), Ipv6Addr::UNSPECIFIED, candidate);
        assert_eq!(probe.len(), 24);
        assert!(icmpv6_checksum_is_valid(
            Ipv6Addr::UNSPECIFIED,
            solicited_node_multicast(candidate),
            &probe
        ));
        assert_eq!(parse_neighbor_solicitation(&probe), Some((candidate, None)));
    }

    const US: MacAddr = MacAddr(2, 0, 0, 0, 0, 1);
    const THEM: MacAddr = MacAddr(2, 0, 0, 0, 0, 2);

    #[test]
    fn frames_carry_the_vlan_tag_between_addresses_and_ethertype() {
        let plain = build_ethernet_frame(THEM, US, None, 0x0800, b"payload");
        assert_eq!(plain, [&[2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00][..], b"payload"].concat());
        let link = parse_link(&plain).unwrap();
        assert_eq!((link.vlan, link.ethertype, link.payload_offset), (None, 0x0800, 14));

        let tagged = build_ethernet_frame(THEM, US, Some(0x123), 0x86dd, b"payload");
        assert_eq!(tagged[12..18], [0x81, 0x00, 0x01, 0x23, 0x86, 0xdd]);
        let link = parse_link(&tagged).unwrap();
        assert_eq!((link.vlan, link.ethertype, link.payload_offset), (Some(0x123), 0x86dd, 18));

        // Priority and drop bits aren't part of the VLAN id.
        let mut prioritized = tagged;
        prioritized[14] |= 0xf0;
        assert_eq!(parse_link(&prioritized).unwrap().vlan, Some(0x123));
    }

    #[test]
    fn ipv4_packets_and_icmp_messages_have_valid_checksums() {
        let (src, dst) = (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 200));
        for icmp in [build_icmp_echo_request(0xabcd, 7), build_icmp_timestamp_request(0xabcd, 7)] {
            assert!(sums_to_all_ones(&icmp));
            let packet = build_ipv4_packet(src, dst, icmp_protocol(), 99, &icmp);
            assert!(sums_to_all_ones(&packet[..IPV4_HEADER_LEN]));
            assert_eq!(usize::from(u16::from_be_bytes([packet[2], packet[3]])), packet.len());
            let ip = parse_ipv4(&packet).unwrap();
            assert_eq!((ip.source, ip.destination, ip.protocol), (src, dst, icmp_protocol()));
            assert_eq!(&packet[ip.l4_offset..], &icmp[..]);
        }
        assert_eq!(build_icmp_echo_request(1, 1)[0], 8);
        assert_eq!(build_icmp_timestamp_request(1, 1)[0], 13);
    }

    #[test]
    fn ipv4_options_move_the_payload() {
        let mut packet = build_ipv4_packet(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::LOCALHOST,
            udp_protocol(),
            0,
            &[0, 0, 0, 0, 1, 2, 3, 4],
        );
        packet[0] = 0x46; // header length 24
        assert_eq!(parse_ipv4(&packet).unwrap().l4_offset, 24);
        packet[0] = 0x44; // shorter than an IPv4 header can be
        assert!(parse_ipv4(&packet).is_none());
    }

    #[test]
    fn only_replies_are_taken_for_replies() {
        let mut echo = build_icmp_echo_request(0xabcd, 7);
        assert_eq!(parse_icmp_echo_reply(&echo), None);
        echo[0] = 0;
        assert_eq!(parse_icmp_echo_reply(&echo), Some((0xabcd, 7)));

        let mut timestamp = build_icmp_timestamp_request(0xabcd, 7);
        assert_eq!(parse_icmp_timestamp_reply(&timestamp), None);
        timestamp[0] = 14;
        assert_eq!(parse_icmp_timestamp_reply(&timestamp), Some((0xabcd, 7)));

        let (a, b) = (Ipv6Addr::LOCALHOST, Ipv6Addr::LOCALHOST);
        let mut echo = build_icmpv6_echo_request(a, b, 0xabcd, 7);
        assert_eq!(parse_icmpv6_echo_reply(&echo), None);
        echo[0] = 129;
        assert_eq!(parse_icmpv6_echo_reply(&echo), Some((0xabcd, 7)));
    }

    #[test]
    fn arp_requests_replies_and_probes_are_told_apart() {
        let (us, them) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let request = build_arp_request(US, us, them);
        assert_eq!(parse_arp_request(&request), Some((us, US, them)));
        assert_eq!(parse_arp_reply(&request), None);

        let reply = build_arp_reply(US, us, THEM, them);
        assert_eq!(parse_arp_reply(&reply), Some((us, US)));
        assert_eq!(parse_arp_request(&reply), None);

        // A probe must not claim the address it asks about.
        let probe = build_arp_probe(US, them);
        assert_eq!(parse_arp_request(&probe), Some((Ipv4Addr::UNSPECIFIED, US, them)));
    }

    #[test]
    fn neighbor_options_are_searched_and_malformed_ones_end_the_search() {
        let target: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let mut na = build_neighbor_advertisement(THEM, target, "2001:db8::1".parse().unwrap());
        let lladdr = na.split_off(24);
        let with_options = |options: &[u8]| {
            let message = [&na[..], options].concat();
            parse_neighbor_advertisement(&message).unwrap().1
        };
        assert_eq!(with_options(&lladdr), Some(THEM));
        let other = [14, 1, 0, 0, 0, 0, 0, 0]; // a nonce option first
        assert_eq!(with_options(&[&other[..], &lladdr].concat()), Some(THEM));
        assert_eq!(with_options(&[]), None);
        assert_eq!(with_options(&[&[14, 0][..], &lladdr].concat()), None); // length 0
        assert_eq!(with_options(&lladdr[..7]), None); // cut off
    }

    #[test]
    fn udp_payload_ends_at_the_declared_length() {
        let datagram = [0, 67, 0, 68, 0, 10, 0, 0, b'a', b'b', 0, 0, 0];
        let udp = parse_udp(&datagram).unwrap();
        assert_eq!((udp.source_port, udp.destination_port, udp.payload), (67, 68, &b"ab"[..]));
        // A declared length beyond the captured data or below the header.
        assert_eq!(parse_udp(&[0, 67, 0, 68, 0xff, 0xff, 0, 0, b'a']).unwrap().payload, b"a");
        assert_eq!(parse_udp(&[0, 67, 0, 68, 0, 0, 0, 0, b'a']).unwrap().payload, b"");
    }

    /// Every parser sees whatever is on the wire, so neither a cut-off nor a
    /// damaged packet may panic.
    #[test]
    fn cut_off_and_damaged_packets_are_survived() {
        fn parse_all(data: &[u8]) {
            if let Some(link) = parse_link(data) {
                let _ = &data[link.payload_offset..];
            }
            if let Some(ip) = parse_ipv4(data) {
                let _ = &data[ip.l4_offset..];
            }
            if let Some(ip) = parse_ipv6(data) {
                let _ = &data[ip.l4_offset..];
            }
            parse_udp(data);
            parse_arp_request(data);
            parse_arp_reply(data);
            parse_neighbor_solicitation(data);
            parse_neighbor_advertisement(data);
            parse_icmp_echo_reply(data);
            parse_icmp_timestamp_reply(data);
            parse_icmpv6_echo_reply(data);
        }
        let (a4, b4) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let (a6, b6): (Ipv6Addr, Ipv6Addr) = ("2001:db8::1".parse().unwrap(), "2001:db8::2".parse().unwrap());
        let mut echo_reply = build_icmp_echo_request(1, 1);
        echo_reply[0] = 0;
        let mut timestamp_reply = build_icmp_timestamp_request(1, 1);
        timestamp_reply[0] = 14;
        let mut echo_reply_v6 = build_icmpv6_echo_request(a6, b6, 1, 1);
        echo_reply_v6[0] = 129;
        let packets = [
            build_ethernet_frame(THEM, US, Some(5), 0x0800, &[0; 4]),
            build_ipv4_packet(a4, b4, icmp_protocol(), 1, &echo_reply),
            build_ipv6_packet(a6, b6, icmpv6_protocol(), 64, &echo_reply_v6),
            build_arp_request(US, a4, b4),
            build_arp_reply(US, a4, THEM, b4),
            build_neighbor_solicitation(US, a6, b6),
            build_neighbor_advertisement(US, a6, b6),
            echo_reply,
            timestamp_reply,
            echo_reply_v6,
        ];
        for packet in packets {
            for len in 0..=packet.len() {
                parse_all(&packet[..len]);
            }
            for i in 0..packet.len() {
                for value in [0, 1, 0x7f, 0xff] {
                    let mut damaged = packet.clone();
                    damaged[i] = value;
                    parse_all(&damaged);
                }
            }
        }
    }

    #[test]
    fn on_link_follows_the_prefix() {
        let ctx = InterfaceContext {
            name: String::new(),
            index: 0,
            mac: US,
            ipv4: Ipv4Addr::new(192, 168, 4, 10),
            prefix_len: 22,
            gateway: None,
            ipv6: vec![
                ("2001:db8:0:1::1".parse().unwrap(), 64),
                ("fd00::1".parse().unwrap(), 64),
                ("fe80::1".parse().unwrap(), 64),
            ],
            ipv6_gateway: None,
        };
        assert!(ctx.is_on_link(Ipv4Addr::new(192, 168, 7, 255)));
        assert!(!ctx.is_on_link(Ipv4Addr::new(192, 168, 8, 0)));
        assert!(ctx.is_on_link_v6("2001:db8:0:1:ffff::".parse().unwrap()));
        assert!(!ctx.is_on_link_v6("2001:db8:0:2::1".parse().unwrap()));
        for (target, from) in [
            ("2001:db8:0:1::5", "2001:db8:0:1::1"),
            ("fd00::5", "fd00::1"),
            ("fe80::5", "fe80::1"),
        ] {
            let target = target.parse().unwrap();
            assert!(ctx.is_on_link_v6(target), "{target}");
            assert_eq!(ctx.ipv6_towards(target), Some(from.parse().unwrap()));
        }
        let whole_internet = InterfaceContext { prefix_len: 0, ..ctx.clone() };
        assert!(whole_internet.is_on_link(Ipv4Addr::new(8, 8, 8, 8)));
        let host_only = InterfaceContext { prefix_len: 32, ipv6: Vec::new(), ..ctx };
        assert!(!host_only.is_on_link(Ipv4Addr::new(192, 168, 4, 11)));
        assert!(!host_only.is_on_link_v6("2001:db8:0:1::1".parse().unwrap()));
    }
}
