//! The list of pingers and their history windows.

use std::collections::BTreeSet;

use eframe::egui;
use tokio::sync::mpsc;

use crate::app::widgets::{
    AMBER, render_cert_status, render_dns_history, render_dns_result, render_http_history, render_last_code_indicator,
    render_last_indicator, render_ping_average_indicator, render_since_indicator,
};
use crate::state::{HISTORY_LEN, PingEntry, PingKey, PingMethod, PingRequest, WorkerCommand};

fn resume(entry: &PingEntry) -> WorkerCommand {
    WorkerCommand::Start(PingRequest {
        target: entry.target,
        scope: entry.scope,
        method: entry.method.clone(),
        count: entry.count,
        label: entry.label.clone(),
    })
}

/// The buttons for all pingers at once. Deleting them takes a second click, as
/// it can't be undone; `confirm` says whether that is being waited for.
pub(super) fn render_buttons_for_all(
    ui: &mut egui::Ui,
    entries: &[PingEntry],
    tx: &mpsc::UnboundedSender<WorkerCommand>,
    confirm: &mut bool,
) {
    *confirm &= !entries.is_empty();
    if *confirm {
        ui.colored_label(AMBER, format!("Delete all {} with their results?", entries.len()));
        // First, as it is where a double click on "Delete all" ends up.
        if ui.button("Cancel").clicked() {
            *confirm = false;
        }
        if ui.button("Yes, delete").clicked() {
            for entry in entries {
                let _ = tx.send(WorkerCommand::Delete(entry.key.clone()));
            }
            *confirm = false;
        }
        return;
    }
    let running = entries.iter().filter(|entry| entry.running).count();
    if ui.add_enabled(running > 0, egui::Button::new("Stop all")).clicked() {
        for entry in entries.iter().filter(|entry| entry.running) {
            let _ = tx.send(WorkerCommand::Stop(entry.key.clone()));
        }
    }
    if ui.add_enabled(running < entries.len(), egui::Button::new("Resume all")).clicked() {
        for entry in entries.iter().filter(|entry| !entry.running) {
            let _ = tx.send(resume(entry));
        }
    }
    if ui.add_enabled(!entries.is_empty(), egui::Button::new("Delete all")).clicked() {
        *confirm = true;
    }
}

/// One row per pinger.
pub(super) fn render_table(
    ui: &mut egui::Ui,
    entries: &[PingEntry],
    tx: &mpsc::UnboundedSender<WorkerCommand>,
    history_open: &mut BTreeSet<PingKey>,
) {
    // Without shrinking, the mouse wheel also works next to a narrow list.
    egui::ScrollArea::both().id_salt("ping_scroll").auto_shrink(false).show(ui, |ui| {
        egui::Grid::new("ping_results_grid").num_columns(6).striped(true).spacing([12.0, 6.0]).show(ui, |ui| {
            ui.strong("Target");
            ui.strong("Proto");
            ui.strong("Last");
            ui.strong("Since");
            ui.strong(format!("Avg ({HISTORY_LEN})"));
            ui.strong("");
            ui.end_row();

            for entry in entries {
                render_row(ui, entry, tx, history_open);
                ui.end_row();
            }
        });
    });
}

fn render_row(
    ui: &mut egui::Ui,
    entry: &PingEntry,
    tx: &mpsc::UnboundedSender<WorkerCommand>,
    history_open: &mut BTreeSet<PingKey>,
) {
    let warning = entry.http_history.as_ref().and_then(|h| h.latest_cert()).filter(|c| !c.is_fine());
    ui.label(&entry.target_text);
    ui.label(entry.method.label()).on_hover_text(entry.method.wire_description());
    if entry.key.http.is_some() {
        let none = "No HTTP status code was received";
        render_last_code_indicator(ui, &entry.last_result, none, warning.map(|c| &**c));
    } else if entry.key.dns.is_some() {
        render_last_code_indicator(ui, &entry.last_result, "No DNS response was received", None);
    } else {
        render_last_indicator(ui, &entry.last_result);
    }
    render_since_indicator(ui, &entry.last_updated, entry.started_at);
    render_ping_average_indicator(ui, &entry.samples, warning.is_some());
    render_controls(ui, entry, tx, history_open);
}

/// One window per HTTP or DNS pinger whose History button was pressed.
pub(super) fn render_history_windows(ctx: &egui::Context, entries: &[PingEntry], history_open: &mut BTreeSet<PingKey>) {
    history_open.retain(|key| entries.iter().any(|e| e.key == *key));
    for entry in entries {
        if !history_open.contains(&entry.key) {
            continue;
        }
        let asked = match &entry.method {
            PingMethod::Http { port, request } => request.url(entry.target, *port),
            PingMethod::Dns { query, .. } => query.text(),
            _ => continue,
        };
        // Certificates need more room.
        let width = if entry.key.http.as_ref().is_some_and(|r| r.tls()) { 900.0 } else { 560.0 };
        let mut open = true;
        egui::Window::new(format!("{} {} \u{2013} {asked}", entry.target_text, entry.method.label()))
            .id(egui::Id::new(("ping_history", &entry.key)))
            .default_pos([240.0, 250.0])
            .default_size([width, 320.0])
            .open(&mut open)
            .show(ctx, |ui| {
                if let Some(history) = &entry.dns_history {
                    render_dns_history(ui, history, entry.attempts, entry.successes);
                }
                if let (Some(history), Some(request)) = (&entry.http_history, &entry.key.http) {
                    render_http_history(ui, history, request.tls(), entry.attempts, entry.successes);
                }
            });
        if !open {
            history_open.remove(&entry.key);
        }
    }
}

/// Stop/play toggle (pauses or resumes this pinger's continuous loop), a
/// delete ("X") button that tears the pinger down entirely, and - for
/// targets that came from a hostname - that hostname in parentheses. An HTTP
/// pinger shows its URL instead and the state of its certificate, a DNS
/// pinger additionally its query and the result; both have a button that
/// toggles their history window.
fn render_controls(
    ui: &mut egui::Ui,
    entry: &PingEntry,
    tx: &mpsc::UnboundedSender<WorkerCommand>,
    history_open: &mut BTreeSet<PingKey>,
) {
    ui.horizontal(|ui| {
        let toggle_symbol = if entry.running { "\u{23f9}" } else { "\u{25b6}" };
        let toggle_hover = if entry.running { "Stop pinging this target" } else { "Resume pinging this target" };
        if ui.small_button(toggle_symbol).on_hover_text(toggle_hover).clicked() {
            if entry.running {
                let _ = tx.send(WorkerCommand::Stop(entry.key.clone()));
            } else {
                let _ = tx.send(resume(entry));
            }
        }

        if ui.small_button("X").on_hover_text("Delete this pinger").clicked() {
            let _ = tx.send(WorkerCommand::Delete(entry.key.clone()));
        }

        // The buttons come before the texts, which can be longer than the window.
        if let Some(history) = &entry.http_history {
            let mut changes = Vec::new();
            if history.different_codes() > 1 {
                changes.push(format!("{} codes", history.different_codes()));
            }
            if history.different_certs() > 1 {
                changes.push(format!("{} certificates", history.different_certs()));
            }
            history_button(ui, &entry.key, &changes.join(", "), history_open);
        }
        if let Some(history) = &entry.dns_history {
            let changes = match history.different_answers() {
                0 | 1 => String::new(),
                n => format!("{n} answers"),
            };
            history_button(ui, &entry.key, &changes, history_open);
        }

        // What an HTTP pinger asks for, unless that is just the address; for
        // the others the hostname this address was resolved from, if any.
        // Display only; the row is still sorted by IP.
        if let PingMethod::Http { port, request } = &entry.method {
            if !request.is_plain() {
                ui.label(request.url(entry.target, *port));
            }
        } else if let Some(name) = &entry.label {
            ui.label(format!("({name})"));
        }

        if let Some(cert) = entry.http_history.as_ref().and_then(|history| history.latest_cert()) {
            render_cert_status(ui, cert);
        }

        if let Some(query) = &entry.key.dns {
            ui.label(format!("{}:", query.text()));
            render_dns_result(ui, &entry.last_result);
        }
    });
}

/// Toggles a pinger's history window; `changes` says what is worth a look.
pub(in crate::app) fn history_button<K: Ord + Clone>(
    ui: &mut egui::Ui,
    key: &K,
    changes: &str,
    history_open: &mut BTreeSet<K>,
) {
    let is_open = history_open.contains(key);
    let text = if changes.is_empty() { "History".to_owned() } else { format!("History ({changes})") };
    if ui
        .add(egui::Button::new(text).small().selected(is_open))
        .on_hover_text("Show every different result and when it changed")
        .clicked()
        && !history_open.remove(key)
    {
        history_open.insert(key.clone());
    }
}
