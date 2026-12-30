//! The default gateways of an interface, from the system's routing tables.
//! `default-net` only finds IPv4 gateways, only those that answered an ARP
//! request, and sends a packet to provoke one.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The gateway of the interface's best IPv4 default route, if it has one.
/// Windows goes by the index of the interface, Linux by its name.
pub fn find_ipv4(interface: &str, index: u32) -> Option<Ipv4Addr> {
    match find(false, interface, index)? {
        IpAddr::V4(gateway) => Some(gateway),
        IpAddr::V6(_) => None,
    }
}

/// `find_ipv4` for IPv6.
pub fn find_ipv6(interface: &str, index: u32) -> Option<Ipv6Addr> {
    match find(true, interface, index)? {
        IpAddr::V6(gateway) => Some(gateway),
        IpAddr::V4(_) => None,
    }
}

#[cfg(target_os = "linux")]
fn find(ipv6: bool, interface: &str, _index: u32) -> Option<IpAddr> {
    let table = |path| std::fs::read_to_string(path).ok();
    if ipv6 {
        from_ipv6_table(&table("/proc/net/ipv6_route")?, interface).map(IpAddr::V6)
    } else {
        from_ipv4_table(&table("/proc/net/route")?, interface).map(IpAddr::V4)
    }
}

/// Whether these flags are those of a usable route through a gateway.
#[cfg(any(test, target_os = "linux"))]
fn leads_to_gateway(flags: &str) -> bool {
    const RTF_UP: u32 = 0x1;
    const RTF_GATEWAY: u32 = 0x2;
    const USABLE: u32 = RTF_UP | RTF_GATEWAY;
    u32::from_str_radix(flags, 16).is_ok_and(|flags| flags & USABLE == USABLE)
}

/// Columns of the table: interface, destination, gateway, flags, reference
/// count, use count, metric, mask, and more. Addresses are hexadecimal numbers
/// in the byte order of this computer, the metric is decimal.
#[cfg(any(test, target_os = "linux"))]
fn from_ipv4_table(table: &str, interface: &str) -> Option<Ipv4Addr> {
    let routes = table.lines().filter_map(|line| {
        let columns: Vec<&str> = line.split_whitespace().collect();
        let [name, "00000000", gateway, flags, _, _, metric, "00000000", ..] = columns[..] else {
            return None;
        };
        if name != interface || !leads_to_gateway(flags) {
            return None;
        }
        let gateway = u32::from_str_radix(gateway, 16).ok()?;
        Some((metric.parse::<u32>().ok()?, Ipv4Addr::from(gateway.to_ne_bytes())))
    });
    routes.min_by_key(|(metric, _)| *metric).map(|(_, gateway)| gateway)
}

/// Columns of the table: destination, its prefix length, source, its prefix
/// length, next hop, metric, reference count, use count, flags, interface.
/// All numbers are hexadecimal.
#[cfg(any(test, target_os = "linux"))]
fn from_ipv6_table(table: &str, interface: &str) -> Option<Ipv6Addr> {
    let routes = table.lines().filter_map(|line| {
        let columns: Vec<&str> = line.split_whitespace().collect();
        let [_, "00", _, "00", next_hop, metric, _, _, flags, name] = columns[..] else {
            return None;
        };
        if name != interface || !leads_to_gateway(flags) {
            return None;
        }
        let gateway = u128::from_str_radix(next_hop, 16).ok()?;
        Some((u32::from_str_radix(metric, 16).ok()?, Ipv6Addr::from(gateway)))
    });
    routes.min_by_key(|(metric, _)| *metric).map(|(_, gateway)| gateway)
}

#[cfg(windows)]
fn find(ipv6: bool, _interface: &str, index: u32) -> Option<IpAddr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let family = if ipv6 { AF_INET6 } else { AF_INET };
    if unsafe { GetIpForwardTable2(family, &mut table) } != 0 || table.is_null() {
        return None;
    }
    // The table was allocated with `NumEntries` rows, not just the one that is
    // declared.
    let rows = unsafe {
        let first: *const MIB_IPFORWARD_ROW2 = std::ptr::addr_of!((*table).Table).cast();
        std::slice::from_raw_parts(first, (*table).NumEntries as usize)
    };
    // The table only has rows of the family that was asked for, which decides
    // the kind of address in them.
    let next_hop = |row: &MIB_IPFORWARD_ROW2| -> IpAddr {
        if ipv6 {
            Ipv6Addr::from(unsafe { row.NextHop.Ipv6.sin6_addr.u.Byte }).into()
        } else {
            // In network byte order.
            Ipv4Addr::from(unsafe { row.NextHop.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes()).into()
        }
    };
    let gateway = rows
        .iter()
        .filter(|row| row.InterfaceIndex == index && row.DestinationPrefix.PrefixLength == 0)
        .map(|row| (row.Metric, next_hop(row)))
        // Unspecified: the network itself, without a router.
        .filter(|(_, gateway)| !gateway.is_unspecified())
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, gateway)| gateway);
    unsafe { FreeMibTable(table.cast()) };
    gateway
}

#[cfg(not(any(windows, target_os = "linux")))]
fn find(_ipv6: bool, _interface: &str, _index: u32) -> Option<IpAddr> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_best_ipv4_default_route_of_the_interface_is_used() {
        let route = |name: &str, to: &str, gateway: [u8; 4], flags: &str, metric: u32, mask: &str| {
            let gateway = u32::from_ne_bytes(gateway);
            format!("{name}\t{to}\t{gateway:08X}\t{flags}\t0\t0\t{metric}\t{mask}\t0\t0\t0\n")
        };
        let table = [
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n".to_owned(),
            route("eth0", "00000000", [192, 0, 2, 9], "0003", 200, "00000000"),
            route("eth0", "00000000", [192, 0, 2, 1], "0003", 100, "00000000"),
            route("wlan0", "00000000", [192, 0, 2, 5], "0003", 1, "00000000"),
            // A route to another network, and a default route without a gateway.
            route("eth0", "0000000A", [192, 0, 2, 7], "0003", 0, "000000FF"),
            route("tun0", "00000000", [0; 4], "0001", 0, "00000000"),
        ]
        .concat();
        assert_eq!(from_ipv4_table(&table, "eth0"), Some(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(from_ipv4_table(&table, "wlan0"), Some(Ipv4Addr::new(192, 0, 2, 5)));
        assert_eq!(from_ipv4_table(&table, "tun0"), None);
        assert_eq!(from_ipv4_table("", "eth0"), None);
    }

    #[test]
    fn the_best_ipv6_default_route_of_the_interface_is_used() {
        let table = "\
20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000009 00000400 00000001 00000000 00000003     eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00450003     eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000005 00000001 00000001 00000000 00000003    wlan0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
";
        assert_eq!(from_ipv6_table(table, "eth0"), Some("fe80::1".parse().unwrap()));
        assert_eq!(from_ipv6_table(table, "wlan0"), Some("fe80::5".parse().unwrap()));
        assert_eq!(from_ipv6_table(table, "lo"), None);
        assert_eq!(from_ipv6_table("", "eth0"), None);
    }
}
