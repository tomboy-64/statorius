use std::collections::VecDeque;
use std::time::{Duration, Instant};
use eframe::egui;

use crate::net::dns_history::{DnsHistory, Outcome};
use crate::net::dns_ping::{AnswerContent, DnsReply};
use crate::net::history::{Entry, History, HttpHistory, HttpOutcome, MAX_ENTRIES, MAX_OUTCOMES};
use crate::net::l2_ipc::L2Neighbor;
use crate::net::tls::{format_time, CertReport};
use crate::state::PingResult;

use super::dns_tab::render_dns_answer;

pub(super) const GREEN: egui::Color32 = egui::Color32::from_rgb(60, 170, 60);
pub(super) const RED: egui::Color32 = egui::Color32::from_rgb(210, 60, 60);
pub(super) const AMBER: egui::Color32 = egui::Color32::from_rgb(200, 160, 40);

/// Whether the user has just finished this input field with Enter, which does
/// the same as the button of its form. The field keeps the keyboard, for a
/// correction or the next entry.
pub(super) fn enter_pressed_in(field: &egui::Response) -> bool {
    let pressed = field.lost_focus() && field.ctx.input(|i| i.key_pressed(egui::Key::Enter));
    if pressed {
        field.request_focus();
    }
    pressed
}

/// Indicator 1: the single most recent ping - green text on success, red on
/// any explicit or implicit failure (timeout / explicit reject / error),
/// amber for a UDP "no reply" (open-or-filtered - not a failure). Explicit
/// rejects show *why* (RST, ICMP port/host unreachable, ...) with the full
/// detail on hover. Shared by both the plain ping list and the L2 pinger
/// list.
pub(super) fn render_last_indicator(ui: &mut egui::Ui, last_result: &Option<PingResult>) {
    match last_result {
        None => {
            ui.colored_label(egui::Color32::GRAY, "...");
        }
        Some(PingResult::Success(rtt)) => {
            ui.colored_label(GREEN, format!("{rtt:.1?}"));
        }
        Some(PingResult::HttpStatus { rtt, code, line }) => {
            ui.colored_label(GREEN, format!("{rtt:.1?} \u{b7} {code}")).on_hover_text(line.as_str());
        }
        Some(PingResult::Dns(replies)) => {
            let rtt = replies.first().map(|r| r.rtt).unwrap_or_default();
            ui.colored_label(GREEN, format!("{rtt:.1?} \u{b7} {}", dns_codes(replies)))
                .on_hover_ui(|ui| render_dns_replies(ui, replies));
        }
        Some(PingResult::Timeout) => {
            ui.colored_label(RED, "timeout")
                .on_hover_text("No reply within the timeout (probe or answer lost, or filtered)");
        }
        Some(PingResult::Silent) => {
            ui.colored_label(AMBER, "no reply")
                .on_hover_text(
                    "No reply within the timeout. For UDP that means the port is open or \
                     filtered - an empty datagram gets no answer from most services - not \
                     necessarily a failure.",
                );
        }
        Some(PingResult::Rejected { short, detail }) => {
            ui.colored_label(RED, short.as_str()).on_hover_text(detail.as_str());
        }
        Some(PingResult::Error(e)) => {
            ui.colored_label(RED, "error").on_hover_text(e.as_str());
        }
    }
}

/// Ping-tab variant of the "last" indicator for pingers that expect a code
/// (HTTP, DNS): a failure's reason is followed by `none` in the place of the
/// code, explained by `none_hover`. With `warning` set, a status code is amber
/// instead of green: the server answered, but its certificate needs a look.
pub(super) fn render_last_code_indicator(
    ui: &mut egui::Ui,
    last_result: &Option<PingResult>,
    none_hover: &str,
    warning: Option<&CertReport>,
) {
    if let (Some(PingResult::HttpStatus { rtt, code, line }), Some(cert)) = (last_result, warning) {
        ui.colored_label(AMBER, format!("{rtt:.1?} \u{b7} {code}"))
            .on_hover_text(format!("{line}\nSSL certificate: {}", cert.verdict()));
        return;
    }
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        render_last_indicator(ui, last_result);
        if last_result.as_ref().is_some_and(|r| r.rtt().is_none()) {
            ui.colored_label(RED, " \u{b7} none")
                .on_hover_text(none_hover);
        }
    });
}

/// Timer showing how long ago the last response arrived, with second
/// precision - refreshed every frame since this reads `Instant::elapsed()`
/// directly rather than a value cached at receive-time. Until there is a
/// response, it counts up from `started_at` (when
/// pinging began) and appends a `*` to flag that nothing has answered yet.
/// The `*` disappears by itself the moment `last_updated` becomes `Some`.
/// Shared by the plain ping list and the L2 pinger list.
pub(super) fn render_since_indicator(
    ui: &mut egui::Ui,
    last_updated: &Option<Instant>,
    started_at: Instant,
) {
    match last_updated {
        Some(instant) => {
            ui.label(format_elapsed(instant.elapsed()));
        }
        None => {
            ui.label(format!("{}*", format_elapsed(started_at.elapsed())))
                .on_hover_text("No response yet - counting since pinging started");
        }
    }
}

/// Renders a `Duration` as "Ns ago" / "Nm Ns ago" / "Nh Nm ago", truncated to
/// whole seconds - matches the second-precision the "Since" column asks for.
fn format_elapsed(elapsed: Duration) -> String {
    let secs = elapsed.as_secs();
    if secs < 60 {
        format!("{secs}s ago")
    } else if secs < 3600 {
        format!("{}m {}s ago", secs / 60, secs % 60)
    } else {
        format!("{}h {}m ago", secs / 3600, (secs % 3600) / 60)
    }
}

/// Indicator 2: a colored badge for the rolling average over the last
/// `HISTORY_LEN` pings - green background normally, red background only if
/// every attempt in that window failed. Hovering shows the raw samples.
/// Shared by both the plain ping list and the L2 pinger list.
pub(super) fn render_average_indicator(ui: &mut egui::Ui, history: &VecDeque<Option<Duration>>) {
    let has_history = !history.is_empty();
    let average = rolling_average(history);

    let (bg, text) = if !has_history {
        (egui::Color32::from_gray(70), "...".to_owned())
    } else if let Some(avg) = average {
        (egui::Color32::from_rgb(35, 110, 35), format!("{avg:.1?}"))
    } else {
        (egui::Color32::from_rgb(140, 30, 30), "no response".to_owned())
    };

    let badge = egui::Frame::NONE
        .fill(bg)
        .corner_radius(4.0)
        .inner_margin(6.0)
        .show(ui, |ui| {
            ui.colored_label(egui::Color32::WHITE, text);
        });

    badge.response.on_hover_ui(|ui| {
        ui.strong(format!("Last {} ping(s), newest first:", history.len()));
        if history.is_empty() {
            ui.label("No pings recorded yet.");
        }
        for sample in history.iter().rev() {
            match sample {
                Some(d) => {
                    ui.label(format!("{d:.1?}"));
                }
                None => {
                    ui.colored_label(egui::Color32::from_rgb(210, 60, 60), "no response");
                }
            }
        }
    });
}

fn rolling_average(history: &VecDeque<Option<Duration>>) -> Option<Duration> {
    let (sum, count) = history
        .iter()
        .flatten()
        .fold((Duration::ZERO, 0u32), |(sum, count), d| (sum + *d, count + 1));
    if count == 0 {
        None
    } else {
        Some(sum / count)
    }
}

/// Ping-tab variant of the rolling-average badge, working on the full
/// outcomes instead of bare durations so it can tell the failure kinds
/// apart: green with the average while anything in the window succeeded;
/// red if nothing did - unless every attempt was a UDP "no reply", which is
/// open-or-filtered rather than a failure and gets a neutral grey badge.
/// `warning` turns the green into amber, as in the "Last" column. Hovering
/// lists the window newest first, each with its own reason.
pub(super) fn render_ping_average_indicator(ui: &mut egui::Ui, samples: &VecDeque<PingResult>, warning: bool) {
    let durations: VecDeque<Option<Duration>> = samples
        .iter()
        .map(PingResult::rtt)
        .collect();
    let average = rolling_average(&durations);
    let all_silent =
        !samples.is_empty() && samples.iter().all(|s| matches!(s, PingResult::Silent));
    let any_rejected = samples.iter().any(|s| matches!(s, PingResult::Rejected { .. }));

    let (bg, text) = if samples.is_empty() {
        (egui::Color32::from_gray(70), "...".to_owned())
    } else if let Some(avg) = average {
        let bg = if warning { egui::Color32::from_rgb(135, 100, 15) } else { egui::Color32::from_rgb(35, 110, 35) };
        (bg, format!("{avg:.1?}"))
    } else if all_silent {
        (egui::Color32::from_gray(90), "no reply".to_owned())
    } else if any_rejected {
        (egui::Color32::from_rgb(140, 30, 30), "rejected".to_owned())
    } else {
        (egui::Color32::from_rgb(140, 30, 30), "no response".to_owned())
    };

    let badge = egui::Frame::NONE
        .fill(bg)
        .corner_radius(4.0)
        .inner_margin(6.0)
        .show(ui, |ui| {
            ui.colored_label(egui::Color32::WHITE, text);
        });

    badge.response.on_hover_ui(|ui| {
        ui.strong(format!("Last {} ping(s), newest first:", samples.len()));
        if samples.is_empty() {
            ui.label("No pings recorded yet.");
        }
        for sample in samples.iter().rev() {
            match sample {
                PingResult::Success(d) => {
                    ui.colored_label(GREEN, format!("{d:.1?}"));
                }
                PingResult::HttpStatus { rtt, line, .. } => {
                    ui.colored_label(GREEN, format!("{rtt:.1?} \u{b7} {line}"));
                }
                PingResult::Dns(replies) => {
                    let rtt = replies.first().map(|r| r.rtt).unwrap_or_default();
                    ui.colored_label(GREEN, format!("{rtt:.1?} \u{b7} {}", dns_codes(replies)));
                }
                PingResult::Timeout => {
                    ui.colored_label(RED, "timeout");
                }
                PingResult::Silent => {
                    ui.colored_label(AMBER, "no reply (open or filtered)");
                }
                PingResult::Rejected { short, detail } => {
                    ui.colored_label(RED, format!("{short} \u{2013} {detail}"));
                }
                PingResult::Error(e) => {
                    ui.colored_label(RED, format!("error: {e}"));
                }
            }
        }
    });
}

/// The response codes of one query's responses, each once: normally one,
/// `NOERROR/NXDOMAIN` if they contradict each other.
fn dns_codes(replies: &[DnsReply]) -> String {
    let mut codes: Vec<String> = Vec::new();
    for reply in replies {
        let code = reply.content.code_label();
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    codes.join("/")
}

/// Every different answer to one query in full, as in the DNS tab's Query panel.
fn render_dns_replies(ui: &mut egui::Ui, replies: &[DnsReply]) {
    if replies.len() > 1 {
        ui.colored_label(AMBER, format!("{} different answers to one query, in order of arrival:", replies.len()));
    }
    for (index, reply) in replies.iter().enumerate() {
        if index > 0 {
            ui.separator();
        }
        ui.horizontal(|ui| {
            ui.strong(format!("{:.1?}", reply.rtt));
            if reply.copies > 1 {
                ui.label(format!("(received {} times)", reply.copies));
            }
        });
        match &reply.details {
            Some(answer) => render_dns_answer(ui, answer),
            None => {
                ui.label(format!("status: {}", reply.content.code_label()));
                ui.label("The rest of the response could not be decoded");
            }
        }
    }
}

/// The result of a DNS pinger's last query for the list: its records, or
/// that there are none. Shows nothing after a failure, which the "Last"
/// column explains.
pub(super) fn render_dns_result(ui: &mut egui::Ui, last_result: &Option<PingResult>) {
    const SHOWN_RECORDS: usize = 2;
    let Some(PingResult::Dns(replies)) = last_result else {
        return;
    };
    let mut results: Vec<String> = Vec::new();
    for reply in replies.iter() {
        let text = reply.content.summary(SHOWN_RECORDS).unwrap_or_else(|| "no records".to_owned());
        if !results.contains(&text) {
            results.push(text);
        }
    }
    ui.label(shorten(&results.join(" | ")))
        .on_hover_ui(|ui| render_dns_replies(ui, replies));
    if replies.len() > 1 {
        ui.colored_label(AMBER, format!("{} different answers", replies.len())).on_hover_text(
            "This one query got several answers that contradict each other. That can mean \
             that something on the path injects forged ones.",
        );
    }
}

/// Keeps a long record (TXT, DNSKEY, ...) from stretching the list.
fn shorten(text: &str) -> String {
    const MAX_CHARS: usize = 70;
    match text.char_indices().nth(MAX_CHARS) {
        Some((end, _)) => format!("{}\u{2026}", &text[..end]),
        None => text.to_owned(),
    }
}

/// Contents of a DNS pinger's history window.
pub(super) fn render_dns_history(ui: &mut egui::Ui, history: &DnsHistory, attempts: u32, successes: u32) {
    ui.label(format!(
        "{attempts} queries, {successes} answered, {} without a DNS response",
        attempts.saturating_sub(successes)
    ));
    let hover = "The order of the records and their TTLs are ignored.";
    render_history(ui, history, "Different results", hover, &["Time", "Code", "Result"], |ui, entry| {
        rtt_cell(ui, entry.rtt);
        match &entry.outcome {
            Outcome::Answered(contents) => {
                ui.vertical(|ui| {
                    for content in contents {
                        let code = egui::RichText::new(content.code_label()).color(GREEN);
                        ui.add(egui::Label::new(code).extend())
                            .on_hover_text(format!("Response code {}", content.code));
                        // Keeps each code level with its first record.
                        for _ in 1..content.records.len() {
                            ui.label("");
                        }
                    }
                });
                ui.vertical(|ui| {
                    for content in contents {
                        render_records(ui, content);
                    }
                });
            }
            Outcome::None(reason) => {
                ui.colored_label(RED, "none").on_hover_text("No DNS response was received");
                ui.colored_label(RED, reason);
            }
        }
    });
}

/// The device a target was reached at the last time, amber if it wasn't always
/// the same.
pub(super) fn render_mac_indicator(ui: &mut egui::Ui, neighbors: &History<L2Neighbor>) {
    let Some(latest) = neighbors.timeline.back() else {
        ui.label("-").on_hover_text("No MAC address known yet");
        return;
    };
    let L2Neighbor { mac, gateway } = &latest.outcome;
    let mut hover = match gateway {
        Some(gateway) => format!(
            "The MAC address of the gateway {gateway}. The target is in another network, \
             so its own MAC address can't be seen."
        ),
        None => "The target's MAC address".to_owned(),
    };
    let mut text = egui::RichText::new(mac).monospace();
    if let Some(before) = neighbors.timeline.iter().rev().nth(1) {
        text = text.color(AMBER);
        let changed = format_elapsed(latest.first.elapsed());
        hover += &format!("\nChanged {changed}, before: {}", before.outcome.mac);
    }
    ui.horizontal(|ui| {
        ui.add(egui::Label::new(text).extend()).on_hover_text(&hover);
        if gateway.is_some() {
            ui.weak("(gateway)").on_hover_text(&hover);
        }
    });
}

/// Contents of an L2 pinger's history window.
pub(super) fn render_mac_history(ui: &mut egui::Ui, neighbors: &History<L2Neighbor>) {
    if neighbors.timeline.is_empty() {
        ui.weak("No MAC address known yet");
    }
    let hover = "Every MAC address the target, or the gateway to it, was found at.";
    render_history(ui, neighbors, "Different MAC addresses", hover, &["MAC address", "Device"], |ui, entry| {
        let L2Neighbor { mac, gateway } = &entry.outcome;
        ui.add(egui::Label::new(egui::RichText::new(mac).monospace()).extend());
        let device = gateway.map_or_else(|| "target".to_owned(), |gateway| format!("gateway {gateway}"));
        ui.add(egui::Label::new(device).extend());
    });
}

/// Contents of an HTTP pinger's history window: the status codes and, with
/// SSL, the certificates as a second page.
pub(super) fn render_http_history(
    ui: &mut egui::Ui,
    history: &HttpHistory,
    tls: bool,
    attempts: u32,
    successes: u32,
) {
    ui.label(format!(
        "{attempts} requests, {successes} answered, {} without a status code",
        attempts.saturating_sub(successes)
    ));
    let page = ui.id().with("certificates_page");
    let mut certificates = tls && ui.data(|d| d.get_temp(page)).unwrap_or(false);
    if tls {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut certificates, false, format!("HTTP codes ({})", history.different_codes()));
            ui.selectable_value(&mut certificates, true, format!("SSL certificates ({})", history.different_certs()));
        });
        ui.data_mut(|d| d.insert_temp(page, certificates));
        ui.separator();
    }

    if !certificates {
        let hover = "Every status code, and every reason for getting none.";
        render_history(ui, &history.codes, "Different results", hover, &["Time", "Code", "Reason"], |ui, entry| {
            rtt_cell(ui, entry.rtt);
            match &entry.outcome {
                HttpOutcome::Code(code) => {
                    ui.colored_label(GREEN, code.to_string());
                    ui.label("");
                }
                HttpOutcome::None(reason) => {
                    ui.colored_label(RED, "none").on_hover_text("No HTTP status code was received");
                    ui.colored_label(RED, reason);
                }
            }
        });
        return;
    }

    if history.certs.timeline.is_empty() {
        ui.weak("No certificate received yet");
    }
    let hover = "A certificate appears again if the verdict on it changes, e.g. when it expires.";
    let titles = ["Status", "Issued to", "Issued by", "Valid until", "SHA-256"];
    render_history(ui, &history.certs, "Different certificates", hover, &titles, |ui, entry| {
        let cert = &*entry.outcome;
        let (color, status) = if cert.problems.is_empty() { (GREEN, "valid".to_owned()) } else { (AMBER, cert.verdict()) };
        let start = &cert.fingerprint[..cert.fingerprint.len().min(11)];
        let cells = [
            egui::RichText::new(status).color(color),
            egui::RichText::new(shorten(&cert.subject)),
            egui::RichText::new(shorten(&cert.issuer)),
            egui::RichText::new(format_time(cert.not_after)),
            egui::RichText::new(format!("{start}\u{2026}")).monospace(),
        ];
        for cell in cells {
            ui.add(egui::Label::new(cell).extend()).on_hover_ui(|ui| render_certificate(ui, cert));
        }
    });
}

/// The verdict on the certificate an HTTPS pinger was shown last, for the
/// list: green if it is fine, amber if not. Details on hover.
pub(super) fn render_cert_status(ui: &mut egui::Ui, cert: &CertReport) {
    let color = if cert.is_fine() { GREEN } else { AMBER };
    ui.colored_label(color, format!("SSL: {}", cert.verdict())).on_hover_ui(|ui| render_certificate(ui, cert));
}

fn render_certificate(ui: &mut egui::Ui, cert: &CertReport) {
    if cert.problems.is_empty() {
        ui.colored_label(GREEN, "Issued by an authority this computer trusts, for this host");
        if cert.expires_soon() {
            ui.colored_label(AMBER, "Expires soon");
        }
    }
    for problem in &cert.problems {
        ui.colored_label(AMBER, problem.detail());
    }
    let mut rows = vec![
        ("Issued to", cert.subject.clone()),
        ("Valid for", names_summary(&cert.names)),
        ("Issued by", cert.issuer.clone()),
        ("Valid from", format_time(cert.not_before)),
        ("Valid until", format_time(cert.not_after)),
        ("Key", cert.key.clone()),
        ("Signature", cert.signature.clone()),
        ("Serial", cert.serial.clone()),
        ("SHA-256", cert.fingerprint.clone()),
    ];
    if cert.chain.is_empty() {
        rows.push(("Sent along", "no intermediate certificates".to_owned()));
    }
    rows.extend(cert.chain.iter().map(|c| ("Sent along", c.clone())));
    egui::Grid::new("certificate").num_columns(2).spacing([10.0, 2.0]).show(ui, |ui| {
        for (title, value) in rows {
            ui.strong(title);
            ui.add(egui::Label::new(value).extend());
            ui.end_row();
        }
    });
    let revocation = if cfg!(windows) {
        "Revocation is only checked against what Windows already knows."
    } else {
        "Revocation is not checked."
    };
    ui.weak(revocation);
}

/// A certificate can hold hundreds of names.
fn names_summary(names: &[String]) -> String {
    const SHOWN: usize = 5;
    match names.len() {
        0 => "no host names".to_owned(),
        n if n <= SHOWN => names.join(", "),
        n => format!("{} and {} more", names[..SHOWN].join(", "), n - SHOWN),
    }
}

fn rtt_cell(ui: &mut egui::Ui, rtt: Option<(Duration, Duration)>) {
    ui.label(match rtt {
        Some((min, max)) if min == max => format!("{min:.1?}"),
        Some((min, max)) => format!("{min:.1?} \u{2013} {max:.1?}"),
        None => "-".to_owned(),
    });
}

/// Each different outcome with how often it occurred, then the timeline of
/// changes. `cells` fills the columns named by `titles`.
fn render_history<O>(
    ui: &mut egui::Ui,
    history: &History<O>,
    outcomes_title: &str,
    outcomes_hover: &str,
    titles: &[&str],
    cells: impl Fn(&mut egui::Ui, &Entry<O>),
) {
    if history.timeline.is_empty() {
        return;
    }
    egui::ScrollArea::both().auto_shrink([false, true]).show(ui, |ui| {
        ui.add_space(4.0);
        ui.strong(outcomes_title)
            .on_hover_text(format!("{outcomes_hover} Keeps the {MAX_OUTCOMES} most recently seen."));
        history_grid(ui, "outcomes", "Last seen", titles, history.outcomes.iter(), &cells, |e| {
            format_elapsed(e.last.elapsed())
        });
        ui.add_space(8.0);
        ui.strong("Timeline, newest first").on_hover_text(format!(
            "Consecutive equal results are one line. Keeps the last {MAX_ENTRIES} lines."
        ));
        history_grid(ui, "timeline", "From \u{2013} to", titles, history.timeline.iter().rev(), &cells, |e| {
            if e.attempts == 1 {
                format_elapsed(e.first.elapsed())
            } else {
                format!("{} \u{2013} {}", format_elapsed(e.first.elapsed()), format_elapsed(e.last.elapsed()))
            }
        });
    });
}

fn history_grid<'a, O: 'a>(
    ui: &mut egui::Ui,
    id: &str,
    when_title: &str,
    titles: &[&str],
    entries: impl Iterator<Item = &'a Entry<O>>,
    cells: impl Fn(&mut egui::Ui, &Entry<O>),
    when: impl Fn(&Entry<O>) -> String,
) {
    egui::Grid::new(id).num_columns(2 + titles.len()).striped(true).spacing([14.0, 4.0]).show(ui, |ui| {
        for title in [when_title, "Count"].iter().chain(titles) {
            ui.strong(*title);
        }
        ui.end_row();
        for entry in entries {
            ui.add(egui::Label::new(when(entry)).extend());
            ui.label(entry.attempts.to_string());
            cells(ui, entry);
            ui.end_row();
        }
    });
}

fn render_records(ui: &mut egui::Ui, content: &AnswerContent) {
    if content.records.is_empty() {
        ui.weak("no records");
    }
    for record in &content.records {
        ui.add(egui::Label::new(record).extend());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elapsed_times_use_two_units_at_most() {
        for (secs, text) in [
            (0, "0s ago"),
            (59, "59s ago"),
            (60, "1m 0s ago"),
            (3599, "59m 59s ago"),
            (3600, "1h 0m ago"),
            (90_061, "25h 1m ago"),
        ] {
            assert_eq!(format_elapsed(Duration::from_secs(secs)), text);
        }
    }

    #[test]
    fn long_records_are_cut_between_characters() {
        assert_eq!(shorten(&"\u{e4}".repeat(70)), "\u{e4}".repeat(70));
        assert_eq!(shorten(&"\u{e4}".repeat(71)), format!("{}\u{2026}", "\u{e4}".repeat(70)));
    }

    #[test]
    fn failures_do_not_count_into_the_average() {
        let ms = |n| Some(Duration::from_millis(n));
        assert_eq!(rolling_average(&[ms(10), None, ms(20)].into()), ms(15));
        assert_eq!(rolling_average(&[None, None].into()), None);
        assert_eq!(rolling_average(&VecDeque::new()), None);
    }
}
