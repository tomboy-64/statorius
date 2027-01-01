use eframe::egui;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

use super::widgets::{AMBER, GREEN, RED};
use crate::net::{gateway, interfaces};
use netdev::prelude::OperState;

/// A network interface as the tab shows it.
struct Adapter {
    interface: netdev::Interface,
    ipv4_gateway: Option<Ipv4Addr>,
    ipv6_gateway: Option<Ipv6Addr>,
}

impl Adapter {
    /// All interfaces of this computer. Can take a moment.
    fn list() -> Vec<Self> {
        interfaces::list().into_iter().map(Self::new).collect()
    }

    fn new(interface: netdev::Interface) -> Self {
        Self {
            ipv4_gateway: gateway::find_ipv4(&interface.name, interface.index),
            ipv6_gateway: gateway::find_ipv6(&interface.name, interface.index),
            interface,
        }
    }
}

pub(super) struct InterfacesTab {
    /// Snapshot of every network interface on the machine. Populated once at
    /// startup, then every second while the tab is shown and on demand via its
    /// "Refresh" button - not re-queried every frame, since interface
    /// enumeration is a real (if cheap) system call.
    adapters: Vec<Adapter>,
    updated: Instant,
    /// By interface index: outer is open, inner is open, ip is valid.
    open: Vec<(bool, bool, bool)>,
    /// `Some` while a background `Adapter::list()` call is in
    /// flight - see `start_refresh`. Never
    /// called directly on the UI thread.
    refresh_rx: Option<oneshot::Receiver<Vec<Adapter>>>,
}

impl InterfacesTab {
    pub(super) fn new() -> Self {
        Self { adapters: Adapter::list(), updated: Instant::now(), open: Vec::new(), refresh_rx: None }
    }

    /// Kicks off a background refresh of `adapters`, unless one is
    /// already in flight. `Adapter::list()` is a blocking OS
    /// call - on Windows in particular, enumerating adapters can
    /// occasionally take a noticeable amount of time - so it never runs
    /// directly on the UI thread: it's offloaded to a tokio blocking-pool
    /// thread via `spawn_blocking` and the result is picked up later by
    /// `poll_refresh`, the same non-blocking `try_recv` pattern
    /// every other background operation in this app already uses.
    fn start_refresh(&mut self) {
        if self.refresh_rx.is_some() {
            return; // already running - let it finish before starting another
        }
        let (tx, rx) = oneshot::channel();
        self.refresh_rx = Some(rx);
        tokio::task::spawn_blocking(move || {
            let _ = tx.send(Adapter::list());
        });
    }

    /// Checks whether the in-flight refresh (if any) has finished, and
    /// applies it - same shape as `ping_tab`'s `poll_lookups`.
    /// Called once per frame while the Interfaces tab is shown.
    ///
    /// Deliberately does NOT touch `open`: `adapters` is also
    /// populated synchronously at startup (`InterfacesTab::new`), before any
    /// background refresh has finished, so sizing `open` on this
    /// completion path alone would leave the render loop indexing into a
    /// still-empty vec. `interface_open_state` grows the vec on demand
    /// instead, so there's no ordering between the two lists to keep in
    /// sync, here or anywhere else.
    fn poll_refresh(&mut self) {
        let Some(rx) = &mut self.refresh_rx else {
            return;
        };
        match rx.try_recv() {
            Ok(interfaces) => {
                self.refresh_rx = None;
                self.updated = Instant::now();
                self.adapters = interfaces;
            }
            Err(oneshot::error::TryRecvError::Empty) => {}
            Err(oneshot::error::TryRecvError::Closed) => {
                // Extremely unlikely (the blocking task would have to
                // panic), but reset the timer regardless so a persistent
                // failure doesn't retry every single frame forever.
                self.refresh_rx = None;
                self.updated = Instant::now();
            }
        }
    }

    pub(super) fn ui(&mut self, ui: &mut egui::Ui) {
        self.poll_refresh();

        // Top bar for controls
        ui.horizontal(|ui| {
            ui.heading("Network Interfaces");
            if ui.button("Refresh Interfaces").clicked() {
                self.start_refresh();
            }
        });

        ui.separator();

        // Scroll area for the interface list
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            // Prevent querying the OS 60 times a second - but never do the
            // querying itself right here; just kick off the background
            // refresh once a second and let `poll_refresh`
            // (called at the top of this function, every frame) pick up
            // the result whenever it arrives.
            if self.updated.elapsed() >= Duration::from_secs(1) {
                self.start_refresh();
            }

            for adapter in &self.adapters {
                let iface = &adapter.interface;

                // Convert the MacAddr struct into a String, or provide a fallback
                let mac_str =
                    iface.mac_addr.as_ref().map(|mac| mac.to_string()).unwrap_or_else(|| "No MAC".to_string());

                let has_valid_ip = !iface.ipv4.is_empty() || !iface.ipv6.is_empty();

                let index = iface.index as usize;
                if has_valid_ip && !interface_open_state(&mut self.open, index).2 {
                    let state = interface_open_state(&mut self.open, index);
                    state.0 = true;
                    state.2 = true;
                }

                // The unique title string acts as its own ID naturally.
                let outer_open = interface_open_state(&mut self.open, index).0;
                let outer_header_resp = egui::CollapsingHeader::new(format!("{} ({})", iface.name, mac_str))
                    .open(Some(outer_open))
                    .show(ui, |ui| {
                        // Friendly Name (Very useful on Windows)
                        if let Some(fname) = &iface.friendly_name {
                            ui.horizontal(|ui| {
                                ui.strong("Friendly Name:");
                                ui.label(fname);
                            });
                        }

                        // --- MAC Address ---
                        ui.horizontal(|ui| {
                            ui.strong("MAC Address:");
                            ui.label(mac_str);
                        });

                        // --- State and MTU ---
                        ui.horizontal(|ui| {
                            ui.strong("Status:");
                            let (status, color) = status(iface);
                            ui.colored_label(color, status);
                        });
                        ui.horizontal(|ui| {
                            ui.strong("MTU:");
                            ui.label(iface.mtu.map_or_else(|| "unknown".to_owned(), |mtu| mtu.to_string()));
                        });

                        // --- IPv4 Addresses ---
                        ui.horizontal(|ui| {
                            ui.strong("IPv4:");
                            if iface.ipv4.is_empty() {
                                ui.label("None");
                            } else {
                                let v4_list: Vec<String> =
                                    iface.ipv4.iter().map(|ip| format!("{}/{}", ip.addr(), ip.prefix_len())).collect();
                                ui.label(v4_list.join(", "));
                            }
                        });

                        // --- IPv6 Addresses ---
                        ui.horizontal(|ui| {
                            ui.strong("IPv6:");
                            if iface.ipv6.is_empty() {
                                ui.label("None");
                            } else {
                                let v6_list: Vec<String> =
                                    iface.ipv6.iter().map(|ip| format!("{}/{}", ip.addr(), ip.prefix_len())).collect();
                                ui.label(v6_list.join(", "));
                            }
                        });

                        // --- Gateways ---
                        for (title, gateway) in [
                            ("IPv4 gateway:", adapter.ipv4_gateway.map(|ip| ip.to_string())),
                            ("IPv6 gateway:", adapter.ipv6_gateway.map(|ip| ip.to_string())),
                        ] {
                            ui.horizontal(|ui| {
                                ui.strong(title);
                                ui.label(gateway.unwrap_or_else(|| "None".to_owned()));
                            });
                        }

                        // --- Advanced Details Toggle ---
                        // Egui automatically scopes this ID to the parent header
                        let inner_open = interface_open_state(&mut self.open, index).1;
                        let inner_header_resp =
                            egui::CollapsingHeader::new("Advanced").open(Some(inner_open)).show(ui, |ui| {
                                // Description (Often populated on Linux/macOS)
                                if let Some(desc) = &iface.description {
                                    ui.horizontal(|ui| {
                                        ui.strong("Description:");
                                        ui.label(desc);
                                    });
                                }

                                // OS Interface Index
                                ui.horizontal(|ui| {
                                    ui.strong("OS Index:");
                                    ui.label(iface.index.to_string());
                                });

                                // Interface Type (e.g., Loopback, Ethernet, Wireless)
                                ui.horizontal(|ui| {
                                    ui.strong("Type:");
                                    ui.label(format!("{:?}", iface.if_type));
                                });

                                // Speeds
                                if let Some(tx) = known_speed(iface.transmit_speed) {
                                    ui.horizontal(|ui| {
                                        ui.strong("TX Speed:");
                                        ui.label(format_bps(tx));
                                    });
                                }
                                if let Some(rx) = known_speed(iface.receive_speed) {
                                    ui.horizontal(|ui| {
                                        ui.strong("RX Speed:");
                                        ui.label(format_bps(rx));
                                    });
                                }

                                // Raw Flags (Useful for debugging UP/BROADCAST/LOOPBACK bits)
                                ui.horizontal(|ui| {
                                    ui.strong("Raw Flags:");
                                    ui.label(format!("{:#010X}", iface.flags));
                                });
                            });
                        if inner_header_resp.header_response.clicked() {
                            interface_open_state(&mut self.open, index).1 =
                                !interface_open_state(&mut self.open, index).1;
                        }
                    });
                if outer_header_resp.header_response.clicked() {
                    interface_open_state(&mut self.open, index).0 = !interface_open_state(&mut self.open, index).0;
                }
            }
        });
    }
}

/// Returns a mutable reference to `open[index]`, growing `open` first if
/// `index` is out of bounds. The system's interface indices
/// aren't small/contiguous, and `adapters` can legitimately be populated
/// (at startup, or by a background refresh) before `open` has
/// ever been sized to match - so every access goes through here rather
/// than a raw `open[index]`, which would panic as soon as those two get
/// out of step.
fn interface_open_state(open: &mut Vec<(bool, bool, bool)>, index: usize) -> &mut (bool, bool, bool) {
    if index >= open.len() {
        open.resize(index + 1, (false, false, false));
    }
    &mut open[index]
}

/// Whether the interface is switched on and has a connection, and the color for
/// it. Tunnels and the loopback interface don't tell the latter.
fn status(interface: &netdev::Interface) -> (&'static str, egui::Color32) {
    match interface.oper_state {
        _ if !interface.is_up() => ("down", RED),
        OperState::Up | OperState::Unknown => ("up", GREEN),
        OperState::Down | OperState::LowerLayerDown | OperState::NotPresent => ("up, no link", AMBER),
        OperState::Dormant => ("up, waiting for an external event (dormant)", AMBER),
        OperState::Testing => ("up, in a test mode", AMBER),
    }
}

/// Windows gives the highest possible number for an adapter whose speed it
/// doesn't know, such as one without a cable.
fn known_speed(bps: Option<u64>) -> Option<u64> {
    bps.filter(|&bps| bps != u64::MAX)
}

/// Renders a bits-per-second speed as e.g. "1Gbps" instead of a raw bit
/// count - steps up by factors of 1000 (bps -> Kbps -> ... -> Pbps, matching
/// how link speeds are conventionally quoted, not binary Ki/Mi steps).
/// Whole values print with no decimals; anything else keeps up to two,
/// trimmed of trailing zeros.
fn format_bps(bps: u64) -> String {
    const UNITS: [&str; 6] = ["bps", "Kbps", "Mbps", "Gbps", "Tbps", "Pbps"];
    let mut value = bps as f64;
    let mut unit_idx = 0;
    while value >= 1000.0 && unit_idx < UNITS.len() - 1 {
        value /= 1000.0;
        unit_idx += 1;
    }
    if value.fract() == 0.0 {
        format!("{}{}", value as u64, UNITS[unit_idx])
    } else {
        let s = format!("{value:.2}");
        let s = s.trim_end_matches('0').trim_end_matches('.');
        format!("{s}{}", UNITS[unit_idx])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::ActiveTab;
    use crate::app::test_support::{Screen, test_app};
    use netdev::Interface;

    fn interface(index: u32, name: &str, ipv4: Option<[u8; 4]>) -> Interface {
        let mut iface = Interface::dummy();
        iface.index = index;
        iface.name = name.to_owned();
        iface.mac_addr = Some(netdev::MacAddr::new(2, 0, 0, 0, 0, index as u8));
        iface.ipv4 = ipv4.map(|ip| netdev::ipnet::Ipv4Net::new(ip.into(), 24).unwrap()).into_iter().collect();
        iface.transmit_speed = Some(2_500_000_000);
        iface
    }

    fn interfaces_tab(interfaces: Vec<Interface>) -> Screen {
        let mut t = test_app();
        t.app.active_tab = ActiveTab::Interfaces;
        t.app.interfaces.adapters = interfaces.into_iter().map(Adapter::new).collect();
        // As if a refresh was running, so that the computer's own interfaces
        // don't replace these.
        let (tx, rx) = oneshot::channel();
        std::mem::forget(tx);
        t.app.interfaces.refresh_rx = Some(rx);
        Screen::new(t)
    }

    #[test]
    fn interfaces_with_an_address_are_open_at_first() {
        // Indexes given by the system can have gaps.
        let mut screen =
            interfaces_tab(vec![interface(40, "used0", Some([192, 0, 2, 7])), interface(3, "idle0", None)]);
        assert!(screen.shows("192.0.2.7/24"));
        assert_eq!(screen.texts().iter().filter(|(t, _)| t == "MAC Address:").count(), 1);
        assert!(!screen.shows("2.5Gbps"));
        screen.click("Advanced");
        assert!(screen.shows("2.5Gbps") && screen.shows("40"));

        // Closed by the user, it stays closed.
        screen.click("used0 (02:00:00:00:00:28)");
        assert!(!screen.shows("192.0.2.7/24"));
        screen.draw();
        assert!(!screen.shows("192.0.2.7/24"));
        screen.click("idle0 (02:00:00:00:00:03)");
        assert!(screen.shows("None"));
    }

    #[test]
    fn a_refresh_replaces_the_list() {
        let mut screen = interfaces_tab(vec![interface(1, "old0", None)]);
        let (tx, rx) = oneshot::channel();
        screen.app.interfaces.refresh_rx = Some(rx);
        screen.click("Refresh Interfaces"); // one is running already
        assert!(tx.send(vec![Adapter::new(interface(2, "new0", None))]).is_ok());
        screen.draw();
        assert!(screen.shows("new0") && !screen.shows("old0"));
        assert!(screen.app.interfaces.refresh_rx.is_none());
    }

    #[tokio::test]
    async fn the_button_reads_the_interfaces_of_this_computer() {
        let mut screen = interfaces_tab(Vec::new());
        screen.app.interfaces.refresh_rx = None;
        screen.click("Refresh Interfaces");
        for _ in 0..200 {
            if !screen.app.interfaces.adapters.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            screen.draw();
        }
        assert_eq!(screen.app.interfaces.adapters.len(), interfaces::list().len());
    }

    #[test]
    fn speeds_are_shown_in_the_largest_whole_unit() {
        for (bps, text) in [
            (0, "0bps"),
            (999, "999bps"),
            (1_000, "1Kbps"),
            (100_000_000, "100Mbps"),
            (2_500_000_000, "2.5Gbps"),
            (1_234_567_890, "1.23Gbps"),
        ] {
            assert_eq!(format_bps(bps), text);
        }
    }

    #[test]
    fn the_gateways_are_shown() {
        let mut screen = interfaces_tab(vec![interface(1, "eth0", Some([192, 0, 2, 7]))]);
        screen.app.interfaces.adapters[0].ipv4_gateway = None;
        screen.app.interfaces.adapters[0].ipv6_gateway = Some("fe80::1".parse().unwrap());
        screen.draw();
        let shows = |screen: &Screen, text: &str| screen.texts().iter().any(|(t, _)| t == text);
        assert!(shows(&screen, "fe80::1"));
        screen.app.interfaces.adapters[0].ipv4_gateway = Some("192.0.2.1".parse().unwrap());
        screen.draw();
        assert!(shows(&screen, "192.0.2.1") && shows(&screen, "fe80::1"));
    }

    #[test]
    fn the_status_and_the_mtu_are_shown() {
        let up = 1; // `IFF_UP`, whose type depends on the system
        for (flags, oper_state, text, color) in [
            (0, OperState::Down, "down", RED),
            (up, OperState::Up, "up", GREEN),
            (up, OperState::Unknown, "up", GREEN),
            (up, OperState::Down, "up, no link", AMBER),
        ] {
            let mut iface = interface(1, "eth0", Some([192, 0, 2, 7]));
            (iface.flags, iface.oper_state, iface.mtu) = (flags, oper_state, Some(1492));
            let screen = interfaces_tab(vec![iface]);
            assert!(screen.shows("1492"));
            assert_eq!(screen.color(text), color);
        }
    }

    #[test]
    fn an_unknown_speed_is_not_shown() {
        let mut iface = interface(1, "eth0", Some([192, 0, 2, 7]));
        iface.receive_speed = Some(u64::MAX);
        let mut screen = interfaces_tab(vec![iface]);
        screen.click("Advanced");
        assert!(screen.shows("TX Speed:") && !screen.shows("RX Speed:"));
    }

    /// Every interface in the tab has the gateways of its best default routes,
    /// as listed by PowerShell. The workflow runs this a second time with
    /// an IPv6 default route, which its runners don't have by themselves.
    #[cfg(windows)]
    #[test]
    fn the_gateways_are_those_windows_reports() {
        use std::collections::HashMap;
        use std::net::IpAddr;

        let output = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command"])
            .arg(
                "$ErrorActionPreference = 'Stop'; Get-NetRoute | \
                 Where-Object { $_.DestinationPrefix -in '0.0.0.0/0', '::/0' } | \
                 ForEach-Object { \"$($_.InterfaceIndex) $($_.RouteMetric) $($_.NextHop)\" }",
            )
            .output()
            .unwrap();
        let routes = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));

        // The best gateways per interface and address family: several routes
        // can have the same metric.
        let mut expected: HashMap<(u32, bool), (u32, Vec<IpAddr>)> = HashMap::new();
        for line in routes.lines().filter(|line| !line.trim().is_empty()) {
            let columns: Vec<&str> = line.split_whitespace().collect();
            let [index, metric, gateway] = columns[..] else { panic!("{line:?}") };
            let (metric, gateway): (u32, IpAddr) = (metric.parse().unwrap(), gateway.parse().unwrap());
            if gateway.is_unspecified() {
                continue;
            }
            let best = expected.entry((index.parse().unwrap(), gateway.is_ipv6())).or_insert((metric, Vec::new()));
            if metric < best.0 {
                *best = (metric, Vec::new());
            }
            if metric == best.0 {
                best.1.push(gateway);
            }
        }

        let mut found = Vec::new();
        for adapter in Adapter::list() {
            let index = adapter.interface.index;
            let gateways = [adapter.ipv4_gateway.map(IpAddr::V4), adapter.ipv6_gateway.map(IpAddr::V6)];
            for (gateway, ipv6) in gateways.into_iter().zip([false, true]) {
                let best = expected.get(&(index, ipv6)).map(|(_, best)| best.as_slice()).unwrap_or_default();
                match gateway {
                    Some(gateway) => assert!(best.contains(&gateway), "{index}: {gateway}, not in\n{routes}"),
                    None => assert!(best.is_empty(), "{index}: no gateway (IPv6: {ipv6}), but\n{routes}"),
                }
                found.extend(gateway);
            }
        }
        eprintln!("gateways: {found:?}");
        if crate::net::on_windows_runner() {
            assert!(found.iter().any(IpAddr::is_ipv4), "no IPv4 gateway in\n{routes}");
        }
        if std::env::var_os("STATORIUS_TEST_IPV6_GATEWAY").is_some() {
            assert!(found.iter().any(IpAddr::is_ipv6), "no IPv6 gateway in\n{routes}");
        }
    }
}
