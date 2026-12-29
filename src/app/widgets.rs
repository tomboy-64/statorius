use std::collections::VecDeque;
use std::time::{Duration, Instant};
use eframe::egui;

use crate::net::dns_history::{DnsHistory, Entry, Outcome, MAX_ENTRIES, MAX_OUTCOMES};
use crate::net::dns_ping::{AnswerContent, DnsReply};
use crate::state::PingResult;

use super::dns_tab::render_dns_answer;

const GREEN: egui::Color32 = egui::Color32::from_rgb(60, 170, 60);
const RED: egui::Color32 = egui::Color32::from_rgb(210, 60, 60);
const AMBER: egui::Color32 = egui::Color32::from_rgb(200, 160, 40);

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
/// code, explained by `none_hover`.
pub(super) fn render_last_code_indicator(
    ui: &mut egui::Ui,
    last_result: &Option<PingResult>,
    none_hover: &str,
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        render_last_indicator(ui, last_result);
        if last_result.as_ref().is_some_and(|r| r.rtt().is_none()) {
            ui.colored_label(RED, " \u{b7} none")
                .on_hover_text(none_hover);
        }
    });
}

/// Timer showing how long ago the last result was recorded, with second
/// precision - refreshed every frame since this reads `Instant::elapsed()`
/// directly rather than a value cached at receive-time. Shared by both the
/// plain ping list and the L2 pinger list.
pub(super) fn render_since_indicator(ui: &mut egui::Ui, last_updated: &Option<Instant>) {
    match last_updated {
        None => {
            ui.colored_label(egui::Color32::GRAY, "...");
        }
        Some(instant) => {
            ui.label(format_elapsed(instant.elapsed()));
        }
    }
}

/// Ping-tab variant of the "Since" timer that never goes blank: once a
/// response has been recorded it behaves exactly like
/// `render_since_indicator`; until then it counts up from `started_at` (when
/// pinging began) and appends a `*` to flag that nothing has answered yet.
/// The `*` disappears by itself the moment `last_updated` becomes `Some`.
/// Backend-agnostic - ICMP, TCP, UDP, HTTP and DNS all feed the same
/// `last_updated`/`started_at` pair. (The L2 list keeps using the plain
/// version above.)
pub(super) fn render_since_indicator_pending(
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
/// Hovering lists the window newest first, each with its own reason.
pub(super) fn render_ping_average_indicator(ui: &mut egui::Ui, samples: &VecDeque<PingResult>) {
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
        (egui::Color32::from_rgb(35, 110, 35), format!("{avg:.1?}"))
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

/// Contents of a DNS pinger's history window: each different outcome with
/// how often it occurred, then the timeline of changes.
pub(super) fn render_dns_history(ui: &mut egui::Ui, history: &DnsHistory, attempts: u32, successes: u32) {
    ui.label(format!(
        "{attempts} queries, {successes} answered, {} without a DNS response",
        attempts.saturating_sub(successes)
    ));
    if history.timeline.is_empty() {
        return;
    }
    egui::ScrollArea::both().show(ui, |ui| {
        ui.add_space(4.0);
        ui.strong("Different results").on_hover_text(format!(
            "The order of the records and their TTLs are ignored. Keeps the {MAX_OUTCOMES} most \
             recently seen."
        ));
        history_grid(ui, "outcomes", "Last seen", history.outcomes.iter(), |e| {
            format_elapsed(e.last.elapsed())
        });
        ui.add_space(8.0);
        ui.strong("Timeline, newest first").on_hover_text(format!(
            "Consecutive equal answers are one line. Keeps the last {MAX_ENTRIES} lines."
        ));
        history_grid(ui, "timeline", "From \u{2013} to", history.timeline.iter().rev(), |e| {
            if e.attempts == 1 {
                format_elapsed(e.first.elapsed())
            } else {
                format!("{} \u{2013} {}", format_elapsed(e.first.elapsed()), format_elapsed(e.last.elapsed()))
            }
        });
    });
}

fn history_grid<'a>(
    ui: &mut egui::Ui,
    id: &str,
    when_title: &str,
    entries: impl Iterator<Item = &'a Entry>,
    when: impl Fn(&Entry) -> String,
) {
    egui::Grid::new(id).num_columns(5).striped(true).spacing([14.0, 4.0]).show(ui, |ui| {
        for title in [when_title, "Count", "Time", "Code", "Result"] {
            ui.strong(title);
        }
        ui.end_row();
        for entry in entries {
            ui.label(when(entry));
            ui.label(entry.attempts.to_string());
            ui.label(match entry.rtt {
                Some((min, max)) if min == max => format!("{min:.1?}"),
                Some((min, max)) => format!("{min:.1?} \u{2013} {max:.1?}"),
                None => "-".to_owned(),
            });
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
