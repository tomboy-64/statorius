//! The list of pingers and their history windows.

use std::collections::BTreeSet;

use eframe::egui;
use tokio::sync::mpsc;

use crate::app::widgets::{render_cert_status, render_dns_history, render_dns_result, render_http_history};
use crate::state::{PingEntry, PingKey, PingMethod, PingRequest, WorkerCommand};

use super::PingTab;

impl PingTab {
    /// One window per HTTP or DNS pinger whose History button was pressed.
    pub(super) fn ui_history_windows(&mut self, ctx: &egui::Context, entries: &[PingEntry]) {
        self.history_open.retain(|key| entries.iter().any(|e| e.key == *key));
        for entry in entries {
            if !self.history_open.contains(&entry.key) {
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
                self.history_open.remove(&entry.key);
            }
        }
    }
}

/// Stop/play toggle (pauses or resumes this pinger's continuous loop), a
/// delete ("X") button that tears the pinger down entirely, and - for
/// targets that came from a hostname - that hostname in parentheses. An HTTP
/// pinger shows its URL instead and the state of its certificate, a DNS
/// pinger additionally its query and the result; both have a button that
/// toggles their history window.
pub(super) fn render_controls(
    ui: &mut egui::Ui,
    entry: &PingEntry,
    tx: &mpsc::UnboundedSender<WorkerCommand>,
    history_open: &mut BTreeSet<PingKey>,
) {
    ui.horizontal(|ui| {
        let toggle_symbol = if entry.running { "\u{23f9}" } else { "\u{25b6}" };
        let toggle_hover = if entry.running {
            "Stop pinging this target"
        } else {
            "Resume pinging this target"
        };
        if ui.small_button(toggle_symbol).on_hover_text(toggle_hover).clicked() {
            if entry.running {
                let _ = tx.send(WorkerCommand::Stop(entry.key.clone()));
            } else {
                let request = PingRequest {
                    target: entry.target,
                    scope: entry.scope,
                    method: entry.method.clone(),
                    count: entry.count,
                    label: entry.label.clone(),
                };
                let _ = tx.send(WorkerCommand::Start(request));
            }
        }

        if ui
            .small_button("X")
            .on_hover_text("Delete this pinger")
            .clicked()
        {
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
