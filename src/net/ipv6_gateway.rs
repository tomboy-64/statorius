//! The IPv6 default gateway of an interface, for L2 pings to targets beyond the
//! router. `default-net` only finds IPv4 gateways.

use std::net::Ipv6Addr;

/// The gateway of the interface's best IPv6 default route, if it has one.
#[cfg(target_os = "linux")]
pub fn find(interface: &str, _index: u32) -> Option<Ipv6Addr> {
    from_table(&std::fs::read_to_string("/proc/net/ipv6_route").ok()?, interface)
}

/// Columns of the table: destination, its prefix length, source, its prefix
/// length, next hop, metric, reference count, use count, flags, interface.
/// All numbers are hexadecimal.
#[cfg(any(test, target_os = "linux"))]
fn from_table(table: &str, interface: &str) -> Option<Ipv6Addr> {
    const RTF_UP: u32 = 0x1;
    const RTF_GATEWAY: u32 = 0x2;
    const USABLE: u32 = RTF_UP | RTF_GATEWAY;

    let routes = table.lines().filter_map(|line| {
        let columns: Vec<&str> = line.split_whitespace().collect();
        let [_, "00", _, "00", next_hop, metric, _, _, flags, name] = columns[..] else {
            return None;
        };
        let flags = u32::from_str_radix(flags, 16).ok()?;
        if name != interface || flags & USABLE != USABLE {
            return None;
        }
        let gateway = u128::from_str_radix(next_hop, 16).ok()?;
        Some((u32::from_str_radix(metric, 16).ok()?, Ipv6Addr::from(gateway)))
    });
    routes.min_by_key(|(metric, _)| *metric).map(|(_, gateway)| gateway)
}

/// The gateway of the interface's best IPv6 default route, if it has one.
#[cfg(windows)]
pub fn find(_interface: &str, index: u32) -> Option<Ipv6Addr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;

    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIpForwardTable2(AF_INET6, &mut table) } != 0 || table.is_null() {
        return None;
    }
    // The table was allocated with `NumEntries` rows, not just the one that is
    // declared.
    let rows = unsafe {
        let first: *const MIB_IPFORWARD_ROW2 = std::ptr::addr_of!((*table).Table).cast();
        std::slice::from_raw_parts(first, (*table).NumEntries as usize)
    };
    let gateway = rows
        .iter()
        .filter(|row| row.InterfaceIndex == index && row.DestinationPrefix.PrefixLength == 0)
        .map(|row| (row.Metric, Ipv6Addr::from(unsafe { row.NextHop.Ipv6.sin6_addr.u.Byte })))
        // Unspecified: the network itself, without a router.
        .filter(|(_, gateway)| !gateway.is_unspecified())
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, gateway)| gateway);
    unsafe { FreeMibTable(table.cast()) };
    gateway
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn find(_interface: &str, _index: u32) -> Option<Ipv6Addr> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_best_default_route_of_the_interface_is_used() {
        let table = "\
20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000009 00000400 00000001 00000000 00000003     eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00450003     eth0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000005 00000001 00000001 00000000 00000003    wlan0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
";
        assert_eq!(from_table(table, "eth0"), Some("fe80::1".parse().unwrap()));
        assert_eq!(from_table(table, "wlan0"), Some("fe80::5".parse().unwrap()));
        assert_eq!(from_table(table, "lo"), None);
        assert_eq!(from_table("", "eth0"), None);
    }
}
