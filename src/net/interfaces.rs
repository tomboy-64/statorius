//! The network interfaces of this computer. On Linux they come straight from
//! the system: `default-net` sends a packet to an address on the internet each
//! time it lists them there, and leaves out their type and speed while offline.

use default_net::Interface;

/// All interfaces. Can take a moment.
#[cfg(not(target_os = "linux"))]
pub fn list() -> Vec<Interface> {
    default_net::get_interfaces()
}

/// The interface that packets to the internet leave through.
#[cfg(not(target_os = "linux"))]
pub fn default() -> Result<Interface, String> {
    default_net::get_default_interface()
}

/// The interface that packets to the internet leave through.
#[cfg(target_os = "linux")]
pub fn default() -> Result<Interface, String> {
    let address = default_source().map_err(|e| format!("no route to the internet ({e})"))?;
    let mut interfaces = list().into_iter();
    interfaces
        .find(|interface| interface.ipv4.iter().any(|net| net.addr == address))
        .ok_or_else(|| format!("no interface has the address {address}"))
}

/// The address that packets to the internet come from.
#[cfg(target_os = "linux")]
fn default_source() -> std::io::Result<std::net::IpAddr> {
    // Only looks up the route.
    let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
    socket.connect("1.1.1.1:80")?;
    Ok(socket.local_addr()?.ip())
}

/// All interfaces.
#[cfg(target_os = "linux")]
pub fn list() -> Vec<Interface> {
    use default_net::interface::InterfaceType;
    use default_net::ip::{Ipv4Net, Ipv6Net};
    use std::ffi::CStr;
    use std::net::{Ipv4Addr, Ipv6Addr};

    let mut first: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut first) } != 0 {
        return Vec::new();
    }
    let mut interfaces: Vec<Interface> = Vec::new();
    let mut next = first;
    // One entry per interface and one per address.
    while let Some(entry) = unsafe { next.as_ref() } {
        next = entry.ifa_next;
        let name = unsafe { CStr::from_ptr(entry.ifa_name) }.to_string_lossy();
        // "eth0:1" is a label of an address of eth0.
        let name = name.split(':').next().unwrap_or_default();
        let position = interfaces.iter().position(|interface| interface.name == name).unwrap_or_else(|| {
            let mut interface = Interface::dummy();
            interface.name = name.to_owned();
            interface.flags = entry.ifa_flags;
            interfaces.push(interface);
            interfaces.len() - 1
        });
        let interface = &mut interfaces[position];

        let family = |address: *mut libc::sockaddr| unsafe { address.as_ref() }.map(|a| i32::from(a.sa_family));
        let ipv4 = |address: *mut libc::sockaddr| {
            let address = unsafe { &*address.cast::<libc::sockaddr_in>() };
            Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes())
        };
        let ipv6 = |address: *mut libc::sockaddr| {
            let address = unsafe { &*address.cast::<libc::sockaddr_in6>() };
            Ipv6Addr::from(address.sin6_addr.s6_addr)
        };
        let (address, mask) = (entry.ifa_addr, entry.ifa_netmask);
        match family(address) {
            Some(libc::AF_INET) if family(mask) == Some(libc::AF_INET) => {
                interface.ipv4.push(Ipv4Net::new_with_netmask(ipv4(address), ipv4(mask)));
            }
            Some(libc::AF_INET6) if family(mask) == Some(libc::AF_INET6) => {
                interface.ipv6.push(Ipv6Net::new_with_netmask(ipv6(address), ipv6(mask)));
            }
            Some(libc::AF_PACKET) => {
                let address = unsafe { &*address.cast::<libc::sockaddr_ll>() };
                // Tunnels have none, or an IP address in its place.
                if address.sll_halen == 6 {
                    let [a, b, c, d, e, f, ..] = address.sll_addr;
                    interface.mac_addr = Some(default_net::mac::MacAddr::new(a, b, c, d, e, f));
                }
            }
            _ => {}
        }
    }
    unsafe { libc::freeifaddrs(first) };

    for interface in &mut interfaces {
        let read = |file| std::fs::read_to_string(format!("/sys/class/net/{}/{file}", interface.name)).ok();
        let number = |file| read(file)?.trim().parse::<u32>().ok();
        interface.index = std::ffi::CString::new(interface.name.as_str())
            .map_or(0, |name| unsafe { libc::if_nametoindex(name.as_ptr()) });
        let kind = number("type").and_then(|kind| InterfaceType::try_from(kind).ok());
        // In Mbit/s; unreadable or -1 where there is no speed.
        let speed = number("speed").map(|speed| u64::from(speed) * 1_000_000);
        interface.if_type = kind.unwrap_or(InterfaceType::Unknown);
        interface.transmit_speed = speed;
        interface.receive_speed = speed;
    }
    interfaces
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::net::l2_engine::veth_tests::ip;
    use default_net::interface::InterfaceType;

    fn in_own_network<T: Send + 'static>(test: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        let test = std::thread::spawn(|| {
            // This thread gets a network of its own, and the files that
            // describe it.
            let own = unsafe {
                libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWNS) == 0
                    && libc::mount(c"none".as_ptr(), c"/".as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_PRIVATE, std::ptr::null()) == 0
                    && libc::mount(c"sysfs".as_ptr(), c"/sys".as_ptr(), c"sysfs".as_ptr(), 0, std::ptr::null()) == 0
            };
            if !own || !ip("link add lan0 address 02:00:00:00:00:07 type veth peer name lan0p") {
                eprintln!("skipped: needs root and the ip command");
                return None;
            }
            assert!(ip("link set lan0p up") && ip("link set lan0 up"));
            assert!(ip("addr add 192.0.2.1/24 dev lan0"));
            assert!(ip("addr add 198.51.100.1/25 dev lan0 label lan0:1"));
            Some(test())
        });
        test.join().unwrap()
    }

    #[test]
    fn interfaces_are_described_without_an_internet_connection() {
        let Some(interfaces) = in_own_network(|| {
            assert!(default().is_err());
            // Tunnels have no MAC address.
            let tunnel = ip("tuntap add mode tun name vpn0") && ip("addr add 203.0.113.1/32 dev vpn0");
            (list(), tunnel)
        }) else { return };
        let (interfaces, tunnel) = interfaces;
        let named = |name| interfaces.iter().find(|interface| interface.name == name);
        let addresses = |interface: &Interface| -> Vec<String> {
            interface.ipv4.iter().map(|net| format!("{}/{}", net.addr, net.prefix_len)).collect()
        };
        let lan = named("lan0").unwrap();
        assert_eq!(lan.mac_addr.as_ref().unwrap().to_string(), "02:00:00:00:00:07");
        assert_eq!(addresses(lan), ["192.0.2.1/24", "198.51.100.1/25"]);
        assert_eq!((lan.if_type, lan.transmit_speed), (InterfaceType::Ethernet, Some(10_000_000_000)));
        assert!(lan.index != 0 && lan.is_up() && named("lan0:1").is_none());
        assert_eq!(named("lo").unwrap().if_type, InterfaceType::Loopback);
        if tunnel {
            let vpn = named("vpn0").unwrap();
            assert_eq!((addresses(vpn), &vpn.mac_addr), (vec!["203.0.113.1/32".to_owned()], &None));
        }
    }

    #[test]
    fn the_default_interface_is_found_without_sending_packets() {
        let Some((name, sent)) = in_own_network(|| {
            assert!(ip("route add default via 192.0.2.9 dev lan0"));
            let name = default().unwrap().name;
            (name, std::fs::read_to_string("/proc/thread-self/net/snmp").unwrap())
        }) else { return };
        assert_eq!(name, "lan0");
        let mut udp = sent.lines().filter(|line| line.starts_with("Udp:")).map(|line| line.split_whitespace());
        let (names, values) = (udp.next().unwrap(), udp.next().unwrap());
        assert_eq!(names.zip(values).find(|(name, _)| *name == "OutDatagrams"), Some(("OutDatagrams", "0")));
    }
}
