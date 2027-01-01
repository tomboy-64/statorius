use std::collections::HashMap;

use eframe::egui;

use crate::net::dhcp::{self, DhcpMessageWire, DhcpVersion};
use crate::net::dhcp_state::DhcpState;
use crate::net::l2::L2Readiness;
use crate::net::l2_manager::L2Status;

use super::l2_mode::L2Mode;

pub(super) struct DhcpTab {
    /// Captured DHCP exchanges - written by `l2_manager` as they're captured,
    /// read via `.snapshot()` every frame this tab is shown. See
    /// `net::dhcp_state`.
    state: DhcpState,
    /// Per-transaction collapsing-header open/closed state, keyed by
    /// `xid` - `egui::CollapsingHeader` needs this held outside itself to
    /// stay controllable (closed until toggled) the same way
    /// `InterfacesTab::open` does.
    open: HashMap<(DhcpVersion, u32), bool>,
}

impl DhcpTab {
    pub(super) fn new(state: DhcpState) -> Self {
        Self { state, open: HashMap::new() }
    }

    /// The "DHCP" tab: every DHCPv4/BOOTP and DHCPv6 exchange the passive
    /// sniffer (see `net::dhcp_sniffer`, running inside the L2 helper) has
    /// captured so far, grouped by transaction id and listed oldest
    /// exchange first. Each transaction is a collapsing header labelled
    /// with its protocol, `xid` and the timestamp of the *first* message
    /// seen for it; expanding it shows every message in that exchange
    /// (DISCOVER/OFFER/REQUEST/ACK/..., SOLICIT/ADVERTISE/REPLY/... or plain
    /// BOOTP) with its options fully decoded.
    pub(super) fn ui(&mut self, ui: &mut egui::Ui, l2: &L2Mode) {
        let l2_status = l2.status.get();
        let l2_active = matches!(l2_status, L2Status::Active { .. });
        if l2.render_notice(ui) {
            ui.separator();
        } else if matches!(l2_status, L2Status::Standby) {
            ui.horizontal(|ui| {
                if ui.button("Start capture").clicked() {
                    let _ = l2.request();
                }
                if let L2Readiness::NeedsElevation { .. } = l2.readiness {
                    ui.weak("Asks for administrator rights once, for L2 pings too.");
                }
            });
            ui.separator();
        }

        let transactions = self.state.snapshot();
        self.open.retain(|key, _| transactions.iter().any(|t| (t.version, t.xid) == *key));

        if let Some(error) = self.state.sniffer_error().filter(|_| l2_active) {
            ui.colored_label(
                egui::Color32::from_rgb(220, 80, 80),
                format!("DHCP capture isn't running: {error}"),
            );
            ui.weak(
                "The capture starts again by itself when the network interface is back \
                 or another one takes over. If it doesn't, untick and tick L2 mode.",
            );
            ui.separator();
        }

        ui.horizontal(|ui| {
            ui.heading("DHCP Exchanges");
            ui.weak(format!("({} transaction(s) seen)", transactions.len()));
        });
        ui.separator();

        egui::ScrollArea::vertical().id_salt("dhcp_scroll").auto_shrink(false).show(ui, |ui| {
            if transactions.is_empty() && !l2_active {
                ui.weak("No DHCP traffic captured yet.");
                return;
            }
            if transactions.is_empty() {
                ui.weak(
                    "No DHCP traffic captured yet - broadcasts (DISCOVER/REQUEST) and \
                     replies (OFFER/ACK/NAK), and DHCPv6 messages (SOLICIT/ADVERTISE/\
                     REPLY), will appear here as they're seen.",
                );
                return;
            }

            for txn in &transactions {
                let key = (txn.version, txn.xid);
                let is_open = *self.open.entry(key).or_insert(false);
                let header_title = format!(
                    "{} {}  —  {}  —  {} message(s)",
                    txn.version.label(),
                    format_xid(txn.version, txn.xid),
                    format_timestamp(txn.first_seen_unix_ms),
                    txn.messages.len(),
                );
                let resp = egui::CollapsingHeader::new(header_title)
                    .id_salt(key)
                    .open(Some(is_open))
                    .show(ui, |ui| {
                        for (i, msg) in txn.messages.iter().enumerate() {
                            render_dhcp_message(ui, key, i, msg);
                        }
                    });
                if resp.header_response.clicked() {
                    self.open.insert(key, !is_open);
                }
            }
        });
    }
}

/// `xid 0x12345678` (32 bits) for DHCPv4, `xid 0x123456` (24 bits) for DHCPv6.
fn format_xid(version: DhcpVersion, xid: u32) -> String {
    match version {
        DhcpVersion::V4 => format!("xid 0x{xid:08x}"),
        DhcpVersion::V6 => format!("xid 0x{xid:06x}"),
    }
}

/// One message within a transaction: a summary line (type, capture time,
/// client MAC or DUIDs, VLAN, the fixed BOOTP addresses or the IPv6
/// addresses that are actually set), plus
/// its fully decoded options tucked into their own nested collapsing
/// header so a transaction with several messages doesn't turn into a wall
/// of option tables by default. Wrapped in `ui.scope` (not `ui.group`) so
/// each message still gets its own isolated child `Ui`/ID scope without a
/// visible frame around it.
fn render_dhcp_message(
    ui: &mut egui::Ui,
    key: (DhcpVersion, u32),
    index: usize,
    msg: &DhcpMessageWire,
) {
    // `ui.scope` rather than `ui.group`: it still gives this message its
    // own child `Ui` (and ID scope, keeping its widgets from colliding
    // with the next message's) but - unlike `group` - paints no visible
    // frame/border around it.
    ui.scope(|ui| {
        ui.horizontal(|ui| {
            ui.strong(&msg.message_type);
            ui.weak(format_timestamp(msg.captured_at_unix_ms));
            if let Some(mac) = &msg.client_mac {
                ui.label(format!("client {mac}"));
            }
            if let Some(vlan) = msg.vlan {
                ui.label(format!("VLAN {vlan}"));
            }
        });

        if msg.version == DhcpVersion::V6 {
            render_v6_summary(ui, msg);
        } else {
            render_address_highlights(ui, msg);
        }

        egui::CollapsingHeader::new(format!("Options ({})", msg.options.len()))
            .id_salt(("dhcp_opts", key, index))
            .show(ui, |ui| {
                if msg.options.is_empty() {
                    ui.weak("No options.");
                    return;
                }
                egui::Grid::new(("dhcp_opts_grid", key, index))
                    .num_columns(3)
                    .striped(true)
                    .spacing([12.0, 4.0])
                    .show(ui, |ui| {
                        ui.strong("Code");
                        ui.strong("Option");
                        ui.strong("Value");
                        ui.end_row();

                        for opt in &msg.options {
                            ui.label(opt.code.to_string());

                            ui.vertical(|ui| {
                                ui.set_min_width(160.0);
                                let name_resp = ui.label(&opt.name);
                                if let Some(help) = dhcp::option_help(msg.version, opt.code) {
                                    name_resp.on_hover_text(help);
                                }
                                ui.weak(format!("({})", opt.data_type));
                            });

                            // Each list entry (multiple IPs, a parameter
                            // request list, ...) already arrives as its own
                            // line from `dhcp.rs`; `wrap_text` additionally
                            // hard-wraps any single line that's still too
                            // long on its own (a hex dump, a long string
                            // option, ...) so the column can't blow out the
                            // table's width.
                            ui.label(wrap_text(&opt.value, 42));
                            ui.end_row();
                        }
                    });
            });
    });

    ui.add_space(6.0);
}

/// DHCPv6 context for a message: who sent it to whom, the client's and
/// server's DUID, and every address or prefix it carries - each with a
/// tooltip, in the same slightly brighter shade as the DHCPv4 addresses.
fn render_v6_summary(ui: &mut egui::Ui, msg: &DhcpMessageWire) {
    let highlight = ui.visuals().text_color().gamma_multiply(1.4);

    if let (Some(src), Some(dst)) = (&msg.src_ip, &msg.dst_ip) {
        ui.label(egui::RichText::new(format!("{src} \u{2192} {dst}")).color(highlight))
            .on_hover_text("IPv6 source and destination of the captured packet.");
    }
    ui.horizontal_wrapped(|ui| {
        if let Some(duid) = &msg.client_duid {
            ui.label(egui::RichText::new(format!("client {duid}")).color(highlight))
                .on_hover_text("The client's DUID (option 1), which identifies it instead of a MAC address.");
        }
        if let Some(duid) = &msg.server_duid {
            ui.label(egui::RichText::new(format!("server {duid}")).color(highlight))
                .on_hover_text("The server's DUID (option 2).");
        }
    });
    if !msg.addresses.is_empty() {
        ui.horizontal_wrapped(|ui| {
            for addr in &msg.addresses {
                let (kind, help) = if addr.contains('/') {
                    ("prefix", "A prefix carried in an IA_PD option (prefix delegation).")
                } else {
                    ("address", "An address carried in an IA_NA or IA_TA option.")
                };
                ui.label(egui::RichText::new(format!("{kind} {addr}")).color(highlight))
                    .on_hover_text(help);
            }
        });
    }
}

/// `ciaddr`/`yiaddr`/`siaddr`/`giaddr` mean four different, easily-confused
/// things - shown inline, in a slightly brighter shade than
/// normal body text, with a hover tooltip on each spelling out what that
/// particular field means and when it's actually set.
fn render_address_highlights(ui: &mut egui::Ui, msg: &DhcpMessageWire) {
    const FIELDS: [(&str, &str); 4] = [
        (
            "ciaddr",
            "Client IP address - already held by the client (e.g. renewing an \
             existing lease). Zero during an initial DISCOVER/OFFER.",
        ),
        (
            "yiaddr",
            "\"Your\" (client's) IP address - filled in by the server in \
             OFFER/ACK to hand out the address being offered/assigned.",
        ),
        (
            "siaddr",
            "Next-server IP address - typically the TFTP/boot server for \
             PXE-style network boot, not necessarily the DHCP server itself.",
        ),
        (
            "giaddr",
            "Gateway (relay agent) IP address - set by a relay agent \
             forwarding the request across a subnet boundary.",
        ),
    ];
    let addrs = [&msg.ciaddr, &msg.yiaddr, &msg.siaddr, &msg.giaddr];

    let any_set = addrs.iter().any(|a| a.is_some());
    if !any_set {
        return;
    }

    // A touch brighter than normal text, derived from the theme's own text
    // color rather than a fixed one, so it still reads fine in both light
    // and dark mode.
    let highlight = ui.visuals().text_color().gamma_multiply(1.4);

    ui.horizontal(|ui| {
        for ((label, help), addr) in FIELDS.iter().zip(addrs.iter()) {
            let Some(addr) = addr else { continue };
            ui.label(egui::RichText::new(format!("{label} {addr}")).color(highlight))
                .on_hover_text(*help);
        }
    });
}

/// Word-wrap `text` to roughly `width` characters per visual line,
/// preferring to break right after a natural separator (space, comma,
/// colon, semicolon) near the target width over cutting mid-token - a MAC
/// address or a run of comma-separated values both read far better that
/// way than being cut at an arbitrary character. Existing newlines (from
/// list-formatted options, one entry per line already) are preserved and
/// each wrapped independently.
fn wrap_text(text: &str, width: usize) -> String {
    text.lines()
        .map(|line| wrap_line(line, width))
        .collect::<Vec<_>>()
        .join("\n")
}

fn wrap_line(line: &str, width: usize) -> String {
    if line.chars().count() <= width {
        return line.to_owned();
    }
    let mut out = String::new();
    let mut current = String::new();
    for ch in line.chars() {
        current.push(ch);
        if current.chars().count() >= width {
            match current.rfind([' ', ',', ':', ';']) {
                Some(pos) => {
                    let (head, tail) = current.split_at(pos + 1);
                    out.push_str(head.trim_end());
                    out.push('\n');
                    current = tail.to_owned();
                }
                None => {
                    out.push_str(&current);
                    out.push('\n');
                    current.clear();
                }
            }
        }
    }
    out.push_str(&current);
    // No empty line after text that fills its last one.
    out.trim_end_matches('\n').to_owned()
}

/// `unix_ms` -> `"YYYY-MM-DD HH:MM:SS UTC"`. No date/time crate is a
/// dependency of this project, so this is a small, self-contained
/// implementation rather than pulling one in just for this one display
/// helper - `civil_from_days` is Howard Hinnant's well-known public-domain
/// algorithm for turning a day count since the Unix epoch into a
/// proleptic-Gregorian (year, month, day), reproduced here as-is.
fn format_timestamp(unix_ms: u64) -> String {
    let total_secs = unix_ms / 1000;
    let secs_of_day = total_secs % 86400;
    let days = (total_secs / 86400) as i64;
    let (y, m, d) = civil_from_days(days);
    let h = secs_of_day / 3600;
    let mi = (secs_of_day % 3600) / 60;
    let s = secs_of_day % 60;
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::ActiveTab;
    use crate::app::test_support::{Screen, test_app};
    use crate::net::dhcp::DhcpOptionWire;

    fn message(version: DhcpVersion, message_type: &str, at_ms: u64) -> DhcpMessageWire {
        DhcpMessageWire {
            captured_at_unix_ms: at_ms,
            version,
            xid: 0xab_cdef,
            message_type: message_type.to_owned(),
            client_mac: None,
            ciaddr: None,
            yiaddr: None,
            siaddr: None,
            giaddr: None,
            vlan: None,
            options: Vec::new(),
            client_duid: None,
            server_duid: None,
            src_ip: None,
            dst_ip: None,
            addresses: Vec::new(),
        }
    }

    fn dhcp_tab() -> Screen {
        let mut t = test_app();
        t.app.l2.status.set(L2Status::Active { detail: String::new() });
        t.app.active_tab = ActiveTab::Dhcp;
        Screen::new(t)
    }

    #[test]
    fn an_exchange_opens_to_its_messages_and_options() {
        let mut screen = dhcp_tab();
        assert!(screen.shows("No DHCP traffic captured yet"));
        let state = screen.app.dhcp.state.clone();
        state.record(DhcpMessageWire {
            client_mac: Some("02:00:00:00:00:01".to_owned()),
            vlan: Some(20),
            ..message(DhcpVersion::V4, "DHCPDISCOVER", 1_000)
        });
        state.record(DhcpMessageWire {
            yiaddr: Some("192.0.2.50".to_owned()),
            options: vec![DhcpOptionWire {
                code: 51,
                name: "IP Address Lease Time".to_owned(),
                data_type: "duration".to_owned(),
                value: "1 hour".to_owned(),
            }],
            ..message(DhcpVersion::V4, "DHCPOFFER", 2_000)
        });
        screen.draw();
        let header = "DHCPv4 xid 0x00abcdef  \u{2014}  1970-01-01 00:00:01 UTC  \u{2014}  2 message(s)";
        assert!(screen.shows(header), "{:?}", screen.texts());
        assert!(!screen.shows("DHCPOFFER"), "closed at first");
        screen.click(header);
        for text in ["DHCPDISCOVER", "client 02:00:00:00:00:01", "VLAN 20", "DHCPOFFER", "yiaddr 192.0.2.50"] {
            assert!(screen.shows(text), "{text}: {:?}", screen.texts());
        }
        assert!(!screen.shows("ciaddr"), "unset addresses are left out");
        screen.click("Options (0)");
        assert!(screen.shows("No options."));
        screen.click("Options (1)");
        assert!(screen.shows("IP Address Lease Time") && screen.shows("1 hour"));
        screen.click(header);
        assert!(!screen.shows("DHCPOFFER"));
    }

    #[test]
    fn dhcpv6_shows_who_talked_and_what_was_assigned() {
        let mut screen = dhcp_tab();
        screen.app.dhcp.state.record(DhcpMessageWire {
            src_ip: Some("fe80::1".to_owned()),
            dst_ip: Some("ff02::1:2".to_owned()),
            client_duid: Some("DUID-LL 1".to_owned()),
            server_duid: Some("DUID-LL 2".to_owned()),
            addresses: vec!["2001:db8::5".to_owned(), "2001:db8:1::/56".to_owned()],
            ..message(DhcpVersion::V6, "REPLY", 0)
        });
        screen.draw();
        screen.click("DHCPv6 xid 0xabcdef  \u{2014}  1970-01-01 00:00:00 UTC  \u{2014}  1 message(s)");
        for text in [
            "fe80::1 \u{2192} ff02::1:2",
            "client DUID-LL 1",
            "server DUID-LL 2",
            "address 2001:db8::5",
            "prefix 2001:db8:1::/56",
        ] {
            assert!(screen.shows(text), "{text}: {:?}", screen.texts());
        }
    }

    #[test]
    fn a_capture_that_failed_says_why() {
        let mut screen = dhcp_tab();
        screen.app.dhcp.state.set_sniffer_error(Some("device busy".to_owned()));
        screen.draw();
        assert!(screen.shows("DHCP capture isn't running: device busy"));
    }

    #[test]
    fn long_values_are_wrapped_after_a_separator() {
        assert_eq!(wrap_text("short\nlines", 10), "short\nlines");
        assert_eq!(wrap_text("192.0.2.1, 192.0.2.2", 12), "192.0.2.1,\n192.0.2.2");
        assert_eq!(wrap_text("aa:bb:cc:dd", 7), "aa:bb:\ncc:dd");
        assert_eq!(wrap_text("abcdefgh", 3), "abc\ndef\ngh");
        assert_eq!(wrap_text("\u{e4}\u{f6}\u{fc}\u{df}", 2), "\u{e4}\u{f6}\n\u{fc}\u{df}");
    }

    #[test]
    fn capture_times_are_calendar_dates() {
        for (secs, text) in [
            (0, "1970-01-01 00:00:00 UTC"),
            (951_782_399, "2000-02-28 23:59:59 UTC"),
            (951_782_400, "2000-02-29 00:00:00 UTC"),
            (1_798_761_599, "2026-12-31 23:59:59 UTC"),
            (4_107_542_400, "2100-03-01 00:00:00 UTC"),
        ] {
            assert_eq!(format_timestamp(secs * 1000 + 999), text);
        }
    }
}
