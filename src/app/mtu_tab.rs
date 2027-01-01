use std::fmt::Write;
use std::time::Duration;

use eframe::egui;
use egui::{Align2, Color32, FontId, RichText, Stroke, pos2, vec2};
use tokio::sync::mpsc;

use crate::net::mtu::{
    BASE_SIZE, End, Family, LARGEST, Lane, LogEntry, MtuCommand, MtuState, Outcome, SMALLEST_IPV4, Scan, ScanRequest,
    Severity, tcp_headers,
};
use crate::net::scope::format_target;

use super::dns_tab::DnsTab;
use super::widgets::{AMBER, GREEN, RED, enter_pressed_in};

/// The log doesn't get lower than this; in a small window, the whole tab
/// scrolls instead.
const LOG_HEIGHT: f32 = 150.0;

struct MtuForm {
    target: String,
    /// Empty: only pings.
    port: String,
    family: Family,
    ping: bool,
    tcp: bool,
    find_hop: bool,
    /// Empty: the MTU of the interface.
    largest: String,
    error: Option<String>,
}

impl Default for MtuForm {
    fn default() -> Self {
        Self {
            target: String::new(),
            port: "443".to_owned(),
            family: Family::Any,
            ping: true,
            tcp: true,
            find_hop: true,
            largest: String::new(),
            error: None,
        }
    }
}

impl MtuForm {
    /// What to scan, without the DNS servers.
    fn request(&self) -> Result<ScanRequest, String> {
        let target = self.target.trim();
        if target.is_empty() {
            return Err("Enter an IP address or a hostname".to_owned());
        }
        let port = match self.port.trim() {
            _ if !self.tcp => None,
            "" => None,
            port => match port.parse::<u16>() {
                Ok(port) if port > 0 => Some(port),
                _ => return Err(format!("\"{port}\" is not a TCP port (1 to 65535)")),
            },
        };
        if port.is_none() && !self.ping {
            return Err(
                if self.tcp { "Enter a TCP port, or tick \"Ping\"" } else { "Tick \"Ping\" or \"TCP\"" }.to_owned()
            );
        }
        let ipv6 = self.family == Family::V6 || target.contains(':');
        let least = if ipv6 { BASE_SIZE } else { SMALLEST_IPV4 };
        let largest = match self.largest.trim() {
            "" => None,
            size => match size.parse::<u32>() {
                Ok(size) if (least..=LARGEST).contains(&size) => Some(size),
                _ => return Err(format!("The largest size must be between {least} and {LARGEST} bytes")),
            },
        };
        Ok(ScanRequest {
            target: target.to_owned(),
            family: self.family,
            port,
            ping: self.ping,
            find_hop: self.find_hop,
            largest,
            dns_servers: Vec::new(),
        })
    }
}

pub(super) struct MtuTab {
    form: MtuForm,
    tx: mpsc::UnboundedSender<MtuCommand>,
    /// The scan that runs, or the last one.
    state: MtuState,
}

impl MtuTab {
    pub(super) fn new(tx: mpsc::UnboundedSender<MtuCommand>, state: MtuState) -> Self {
        Self { form: MtuForm::default(), tx, state }
    }

    /// Finds the largest packet that gets to a target, see `net::mtu`. From top
    /// to bottom: the form, the result, what each kind of probe has found,
    /// messages and the log. Hostnames are looked up with the servers checked on
    /// the DNS tab.
    pub(super) fn ui(&mut self, ui: &mut egui::Ui, dns: &DnsTab) {
        let scan = self.state.snapshot();
        let height = ui.available_height();
        egui::ScrollArea::vertical().id_salt("mtu_scroll").auto_shrink(false).show(ui, |ui| {
            let top = ui.cursor().top();
            ui.heading("MTU");
            self.ui_form(ui, dns, scan.as_ref().is_some_and(|scan| scan.end.is_none()));
            ui.separator();
            let Some(scan) = &scan else {
                ui.label(
                    "Finds the largest packet that reaches a target without being fragmented, and the matching \
                     MSS. This also works if routers don't report packets that are too big: a size counts as too \
                     big if it gets no answer several times while small packets pass.",
                );
                ui.label(
                    "Pings show the way to the target. An open TCP port adds the way back, and what TCP makes of it.",
                );
                return;
            };
            render_result(ui, scan);
            ui.add_space(4.0);
            render_status(ui, scan);
            ui.add_space(4.0);
            render_scale(ui, scan);
            ui.separator();
            let messages = scan.messages();
            for message in &messages {
                let color = match message.severity {
                    Severity::Info => Color32::from_gray(130),
                    Severity::Warn => AMBER,
                    Severity::Bad => RED,
                };
                render_message(ui, color, &message.title, &message.text);
            }
            if !messages.is_empty() {
                ui.separator();
            }
            ui.horizontal(|ui| {
                ui.strong("Log");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let copy = ui
                        .small_button("Copy report")
                        .on_hover_text("Copies the result, the messages and the log as text");
                    if copy.clicked() {
                        ui.ctx().copy_text(report(scan));
                    }
                });
            });
            let used = ui.cursor().top() - top;
            let room = (height - used - ui.spacing().item_spacing.y).max(LOG_HEIGHT);
            render_log(ui, &scan.log, room);
        });
    }

    fn ui_form(&mut self, ui: &mut egui::Ui, dns: &DnsTab, running: bool) {
        let form = &mut self.form;
        let mut enter = false;
        let mut clicked = false;
        ui.horizontal(|ui| {
            let mut field = |ui: &mut egui::Ui, id: &str, text: &mut String, width: f32, hint: &str, hover: &str| {
                // Fixed ids, as a field loses the keyboard if its own changes.
                let field = egui::TextEdit::singleline(text).id(egui::Id::new(id)).desired_width(width).hint_text(hint);
                let response = ui.add(field).on_hover_text(hover);
                enter |= enter_pressed_in(&response);
            };
            ui.label("Target:");
            field(ui, "mtu_target", &mut form.target, 200.0, "IP or hostname", "The host to measure the path to");
            ui.label("TCP port:");
            field(ui, "mtu_port", &mut form.port, 50.0, "none", "An open port of the target. HTTPS (443) suits best, as its certificate is large enough to measure the way back. Leave it empty to use pings alone.");
            let name = |family| match family {
                Family::Any => "IPv4/IPv6",
                Family::V4 => "IPv4",
                Family::V6 => "IPv6",
            };
            egui::ComboBox::from_id_salt("mtu_family").width(70.0).selected_text(name(form.family)).show_ui(ui, |ui| {
                for family in [Family::Any, Family::V4, Family::V6] {
                    ui.selectable_value(&mut form.family, family, name(family));
                }
            })
            .response
            .on_hover_text("Which address of a hostname to use. IPv4/IPv6 takes the first one that this computer has a route to.");
            if running {
                clicked = ui.button("Stop").clicked();
                ui.spinner();
            } else {
                clicked = ui.button("Scan").clicked();
            }
        });
        ui.horizontal(|ui| {
            ui.checkbox(&mut form.ping, "Ping").on_hover_text("Measures the way to the target with echo requests");
            ui.checkbox(&mut form.tcp, "TCP").on_hover_text("Measures both ways with connections to the port, and reads the MSS of the target");
            ui.checkbox(&mut form.find_hop, "Find the limiting hop").on_hover_text(
                "Sends the first size that is too big with a rising TTL. The last router that answers is the one before the limit. Needs pings.",
            );
            ui.label("Largest size:");
            let field = egui::TextEdit::singleline(&mut form.largest).id(egui::Id::new("mtu_largest")).desired_width(45.0).hint_text("auto");
            let response = ui.add(field).on_hover_text("In bytes, with the IP header. Empty: the MTU of the interface, as larger packets can't be sent.");
            enter |= enter_pressed_in(&response);
        });
        if running && clicked {
            let _ = self.tx.send(MtuCommand::Stop);
        } else if !running && (clicked || enter) {
            match self.form.request() {
                Ok(request) => {
                    self.form.error = None;
                    let request = ScanRequest { dns_servers: dns.checked_servers(), ..request };
                    let _ = self.tx.send(MtuCommand::Start(request));
                }
                Err(e) => self.form.error = Some(e),
            }
        }
        if let Some(e) = &self.form.error {
            ui.colored_label(Color32::RED, e);
        }
    }
}

/// The big number, the line below it, and the color behind them.
fn headline(scan: &Scan) -> (String, String, Color32) {
    let gray = Color32::from_gray(70);
    let Some(mtu) = scan.mtu() else {
        return match scan.end {
            Some((End::Failed, _)) => {
                ("unknown".to_owned(), "nothing measured".to_owned(), Color32::from_rgb(140, 30, 30))
            }
            Some(_) => ("unknown".to_owned(), "stopped".to_owned(), gray),
            None => ("...".to_owned(), "measuring".to_owned(), gray),
        };
    };
    let mss = format!("MSS {}", mtu.saturating_sub(tcp_headers(scan.ipv6())));
    let number = match scan.too_big().filter(|too_big| *too_big > mtu + 1) {
        _ if scan.exact() => mtu.to_string(),
        Some(too_big) => format!("{mtu} \u{2013} {}", too_big - 1),
        None => format!("{mtu} or more"),
    };
    match scan.end {
        None => (number, "so far".to_owned(), gray),
        Some((End::Stopped, _)) => (number, "when stopped".to_owned(), gray),
        Some(_) if scan.messages().iter().any(|message| message.about_mtu) => {
            (number, mss, Color32::from_rgb(135, 100, 15))
        }
        Some(_) => (number, mss, Color32::from_rgb(35, 110, 35)),
    }
}

/// Name, value, color of the value.
type Fact = (&'static str, String, Option<Color32>);

fn facts(scan: &Scan) -> [Fact; 8] {
    let none = || "-".to_owned();
    let small = &scan.baseline;
    let answered = small.answered() > 0;
    let round_trip = if answered {
        let [mean, deviation] = [small.mean, small.deviation].map(Duration::from_secs_f64);
        format!("{mean:.1?} \u{b1} {deviation:.1?}")
    } else {
        none()
    };
    let loss = match small.sent {
        0 => none(),
        sent if answered && small.lost > 0 => format!("{} of {sent} ({:.0} %)", small.lost, small.loss() * 100.0),
        sent => format!("{} of {sent}", small.lost),
    };
    let loss_color = match small.loss() {
        _ if small.sent == 0 => None,
        _ if !answered => Some(AMBER),
        loss if loss >= 0.05 => Some(RED),
        loss if loss > 0.0 => Some(AMBER),
        _ => Some(GREEN),
    };
    let limit = scan.limit.as_ref().map_or_else(none, |limit| {
        let after = limit.after.map_or_else(|| "here".to_owned(), |(hop, _)| format!("hop {hop}"));
        if limit.before_is_target { format!("{after} to the target") } else { format!("{after} to {}", limit.before) }
    });
    let icmp = match &scan.icmp.received {
        Some((Some(mtu), _)) => (format!("received, says {mtu}"), Some(GREEN)),
        Some((None, _)) => ("received".to_owned(), Some(GREEN)),
        None if scan.icmp.silent => {
            (if scan.end.is_some() { "missing" } else { "none received yet" }.to_owned(), Some(AMBER))
        }
        None => ("none received".to_owned(), None),
    };
    let mss = scan.mss.map_or_else(none, |(mss, or_more)| format!("{mss}{}", if or_more { " or more" } else { "" }));
    let (packets, bytes) = scan.sent;
    [
        ("Address", scan.address.map_or_else(none, |(ip, zone)| format_target(ip, zone)), None),
        ("Interface", scan.interface.as_ref().map_or_else(none, |(name, mtu)| format!("{name}, MTU {mtu}")), None),
        ("Limited at", limit, None),
        ("Round trip", round_trip, small.unsteady().then_some(AMBER)),
        ("Loss of small pings", loss, loss_color),
        ("ICMP \"too big\"", icmp.0, icmp.1),
        ("MSS of the target", mss, None),
        ("Probes", format!("{packets} sent, {:.0} kB", bytes as f64 / 1000.0), None),
    ]
}

fn render_result(ui: &mut egui::Ui, scan: &Scan) {
    ui.horizontal_top(|ui| {
        let (number, below, color) = headline(scan);
        egui::Frame::NONE.fill(color).corner_radius(4.0).inner_margin(8.0).show(ui, |ui| {
            ui.vertical(|ui| {
                ui.set_width(145.0);
                ui.colored_label(Color32::WHITE, "Path MTU");
                ui.label(RichText::new(number).size(22.0).strong().color(Color32::WHITE));
                ui.colored_label(Color32::WHITE, below);
            });
        });
        ui.add_space(8.0);
        egui::Grid::new("mtu_facts").num_columns(4).spacing([14.0, 4.0]).show(ui, |ui| {
            let facts = facts(scan);
            let (left, right) = facts.split_at(facts.len() / 2);
            for (left, right) in left.iter().zip(right) {
                for (name, value, color) in [left, right] {
                    ui.weak(*name);
                    let text = RichText::new(value);
                    ui.add(
                        egui::Label::new(match color {
                            Some(color) => text.color(*color),
                            None => text,
                        })
                        .extend(),
                    );
                }
                ui.end_row();
            }
        });
    });
}

fn render_status(ui: &mut egui::Ui, scan: &Scan) {
    let color = if scan.end.is_none() { ui.visuals().selection.bg_fill } else { Color32::from_gray(60) };
    ui.add(egui::ProgressBar::new(scan.progress()).desired_height(16.0).text(scan.status()).fill(color));
}

/// Everything up to `scan.base` is known to pass. If nothing larger is tried,
/// the scale begins at 0, or it would have no length.
fn scale_ends(scan: &Scan) -> (u32, u32) {
    let high = scan.largest.unwrap_or(1500);
    (if scan.base < high { scan.base } else { 0 }, high)
}

/// Sizes to label on a scale: the ends, and round numbers between them.
fn ticks(low: u32, high: u32) -> Vec<u32> {
    let step = [10, 20, 40, 50, 100, 200, 500, 1000, 2000, 5000]
        .into_iter()
        .find(|step| (high - low) / step <= 8)
        .unwrap_or(10_000);
    let near = (high - low) / 16;
    let mut ticks = vec![low];
    ticks.extend(
        (low / step + 1..=high / step).map(|i| i * step).filter(|size| *size > low + near && size + near < high),
    );
    ticks.push(high);
    ticks.dedup();
    ticks
}

/// One line per kind of probe: which sizes passed, which are too big, and what
/// is still open in between.
fn render_scale(ui: &mut egui::Ui, scan: &Scan) {
    const NAME: f32 = 50.0;
    const LANE: f32 = 22.0;
    let lanes: [(&str, &str, &Lane); 3] = [
        (
            "Ping",
            "Echo requests that must not be fragmented, to the target. The replies may be fragmented on their way back.",
            &scan.ping,
        ),
        ("TCP out", "One TCP segment to the port, which the target has to acknowledge", &scan.tcp_out),
        ("TCP in", "What the target sends if the announced MSS allows packets of this size", &scan.tcp_in),
    ];
    let (low, high) = scale_ends(scan);

    let size = vec2(ui.available_width(), LANE * lanes.len() as f32 + 18.0);
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    let painter = ui.painter_at(rect);
    let text = ui.visuals().text_color();
    let small = FontId::proportional(11.0);
    let (left, right) = (rect.left() + NAME + 14.0, rect.right() - 24.0);
    let x = |size: u32| left + (size.clamp(low, high) - low) as f32 / (high - low) as f32 * (right - left);

    for (i, (name, hover, lane)) in lanes.into_iter().enumerate() {
        let y = rect.top() + LANE * (i as f32 + 0.5);
        let row = egui::Rect::from_min_max(pos2(rect.left(), y - LANE / 2.0), pos2(rect.right(), y + LANE / 2.0));
        ui.interact(row, ui.id().with(("mtu_lane", i)), egui::Sense::hover()).on_hover_ui(|ui| {
            ui.label(hover);
            if let Some(passed) = lane.passed {
                ui.colored_label(GREEN, format!("Largest that passed: {passed} bytes"));
            }
            if let Some(too_big) = lane.too_big {
                ui.colored_label(AMBER, format!("Smallest that is too big: {too_big} bytes"));
            }
            if let Some(note) = &lane.note {
                ui.label(note);
            }
        });
        painter.text(pos2(rect.left(), y), Align2::LEFT_CENTER, name, FontId::proportional(13.0), text);
        let bar = |from: f32, to: f32, color: Color32| {
            painter.rect_filled(egui::Rect::from_min_max(pos2(from, y - 5.0), pos2(to, y + 5.0)), 2.0, color);
        };
        bar(left - 8.0, right + 8.0, Color32::from_gray(45));
        if lane.probes.is_empty() && lane.trying.is_none() {
            let note = match &lane.note {
                Some(note) => note.as_str(),
                None if scan.end.is_some() => "not measured",
                None => "not started yet",
            };
            painter.text(pos2(left, y), Align2::LEFT_CENTER, note, small.clone(), text);
            continue;
        }
        if let Some(passed) = lane.passed {
            bar(left - 8.0, if passed >= high { right + 8.0 } else { x(passed) }, Color32::from_rgb(35, 90, 35));
        }
        if let Some(too_big) = lane.too_big {
            bar(x(too_big), right + 8.0, Color32::from_rgb(95, 75, 20));
        }
        for (size, passed) in &lane.probes {
            let at = pos2(x(*size), y);
            if *passed {
                painter.circle_filled(at, 4.5, GREEN);
            } else {
                for offset in [vec2(4.0, 4.0), vec2(4.0, -4.0)] {
                    painter.line_segment([at - offset, at + offset], Stroke::new(2.0, AMBER));
                }
            }
        }
        if let Some(size) = lane.trying {
            painter.circle_stroke(pos2(x(size), y), 4.5, Stroke::new(2.0, ui.visuals().strong_text_color()));
        }
    }
    for size in ticks(low, high) {
        let at = pos2(x(size), rect.bottom() - 8.0);
        painter.text(at, Align2::CENTER_CENTER, size, small.clone(), ui.visuals().weak_text_color());
    }
}

fn render_message(ui: &mut egui::Ui, color: Color32, title: &str, text: &str) {
    ui.horizontal_top(|ui| {
        let (dot, _) = ui.allocate_exact_size(vec2(10.0, 16.0), egui::Sense::hover());
        ui.painter().circle_filled(dot.center(), 4.0, color);
        let font = egui::TextStyle::Body.resolve(ui.style());
        let mut job = egui::text::LayoutJob::default();
        job.append(title, 0.0, egui::TextFormat::simple(font.clone(), ui.visuals().strong_text_color()));
        job.append(text, 8.0, egui::TextFormat::simple(font, ui.visuals().text_color()));
        ui.add(egui::Label::new(job).wrap());
    });
}

fn render_log(ui: &mut egui::Ui, log: &[LogEntry], height: f32) {
    let area = egui::ScrollArea::both().id_salt("mtu_log").auto_shrink(false).stick_to_bottom(true);
    area.max_height(height).min_scrolled_height(height).show(ui, |ui| {
        egui::Grid::new("mtu_log_grid").num_columns(7).striped(true).spacing([14.0, 3.0]).show(ui, |ui| {
            for head in ["Time", "Probe", "Size", "Try", "Result", "Round trip", "Details"] {
                ui.weak(head);
            }
            ui.end_row();
            for entry in log {
                let [time, probe, size, tries, result, rtt, detail] = cells(entry);
                let color = match entry.outcome {
                    Outcome::Ok | Outcome::Passed => GREEN,
                    Outcome::TooBig | Outcome::NoReply | Outcome::Unclear => AMBER,
                    Outcome::Lost | Outcome::Failed => RED,
                };
                let cell = |ui: &mut egui::Ui, text: RichText| ui.add(egui::Label::new(text).extend());
                cell(ui, RichText::new(time).monospace());
                cell(ui, RichText::new(probe));
                cell(ui, RichText::new(size).monospace());
                cell(ui, RichText::new(tries).monospace());
                cell(ui, RichText::new(result).color(color));
                cell(ui, RichText::new(rtt).monospace());
                cell(ui, RichText::new(detail));
                ui.end_row();
            }
        });
    });
}

fn cells(entry: &LogEntry) -> [String; 7] {
    [
        format!("{:.3} s", entry.at.as_secs_f64()),
        entry.probe.label(),
        entry.size.map_or_else(String::new, |size| size.to_string()),
        entry.tries.clone(),
        entry.outcome.label().to_owned(),
        entry.rtt.map_or_else(String::new, |rtt| format!("{rtt:.1?}")),
        entry.detail.clone(),
    ]
}

/// Everything the tab shows, as text.
fn report(scan: &Scan) -> String {
    let mut text = format!("Statorius {}: MTU scan of {}", env!("CARGO_PKG_VERSION"), scan.request.target);
    if let Some(port) = scan.request.port {
        let _ = write!(text, ", TCP port {port}");
    }
    let (number, below, _) = headline(scan);
    let _ = writeln!(text, "\n{}\n\n{:20}{number} ({below})", scan.status(), "Path MTU");
    for (name, value, _) in facts(scan) {
        let _ = writeln!(text, "{name:20}{value}");
    }
    for (name, lane) in [("Ping", &scan.ping), ("TCP out", &scan.tcp_out), ("TCP in", &scan.tcp_in)] {
        let passed = lane.passed.map(|size| format!("{size} passed"));
        let too_big = lane.too_big.map(|size| format!("{size} is too big"));
        let parts: Vec<String> = [passed, too_big, lane.note.clone()].into_iter().flatten().collect();
        let _ =
            writeln!(text, "{name:20}{}", if parts.is_empty() { "not measured".to_owned() } else { parts.join(", ") });
    }
    text.push('\n');
    for message in scan.messages() {
        let _ = writeln!(text, "* {}: {}", message.title, message.text);
    }
    text.push('\n');
    for entry in &scan.log {
        let [time, probe, size, tries, result, rtt, detail] = cells(entry);
        let line = format!("{time:>10}  {probe:8} {size:>5}  {tries:4} {result:9} {rtt:>8}  {detail}");
        let _ = writeln!(text, "{}", line.trim_end());
    }
    text
}

#[cfg(test)]
mod tests;
