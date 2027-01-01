//! The network interfaces of this computer.

use std::net::{IpAddr, UdpSocket};

use netdev::Interface;

/// All interfaces. Can take a moment.
pub fn list() -> Vec<Interface> {
    let mut interfaces = netdev::get_interfaces();
    if cfg!(target_os = "linux") {
        // They come in another order each time.
        interfaces.sort_by_key(|interface| interface.index);
    }
    interfaces
}

/// The interface that packets to the internet leave through.
pub fn default() -> Result<Interface, String> {
    let address = default_source().map_err(|e| format!("no route to the internet ({e})"))?;
    let mut interfaces = list().into_iter();
    interfaces
        .find(|interface| interface.ipv4.iter().any(|net| net.addr() == address))
        .ok_or_else(|| format!("no interface has the address {address}"))
}

/// The address that packets to the internet come from. Sends nothing.
pub fn default_source() -> std::io::Result<IpAddr> {
    // Only looks up the route.
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect("1.1.1.1:80")?;
    Ok(socket.local_addr()?.ip())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::net::l2_engine::veth_tests::ip;
    use netdev::prelude::InterfaceType;

    fn in_own_network<T: Send + 'static>(test: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        let test = std::thread::spawn(|| {
            // This thread gets a network of its own, and the files that
            // describe it.
            let own = unsafe {
                libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWNS) == 0
                    && libc::mount(
                        c"none".as_ptr(),
                        c"/".as_ptr(),
                        std::ptr::null(),
                        libc::MS_REC | libc::MS_PRIVATE,
                        std::ptr::null(),
                    ) == 0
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
        }) else {
            return;
        };
        let (interfaces, tunnel) = interfaces;
        let named = |name| interfaces.iter().find(|interface| interface.name == name);
        let addresses = |interface: &Interface| -> Vec<String> {
            interface.ipv4.iter().map(|net| format!("{}/{}", net.addr(), net.prefix_len())).collect()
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
        }) else {
            return;
        };
        assert_eq!(name, "lan0");
        let mut udp = sent.lines().filter(|line| line.starts_with("Udp:")).map(|line| line.split_whitespace());
        let (names, values) = (udp.next().unwrap(), udp.next().unwrap());
        assert_eq!(names.zip(values).find(|(name, _)| *name == "OutDatagrams"), Some(("OutDatagrams", "0")));
    }
}
