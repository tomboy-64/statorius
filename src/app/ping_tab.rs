use std::collections::{BTreeSet, VecDeque};
use std::net::IpAddr;

use eframe::egui;
use tokio::sync::{mpsc, oneshot};

use crate::net::dns::DnsCommand;
use crate::net::dns_server::DnsServer;
use crate::net::scope;
use crate::state::{PingKey, PingMethod, PingRequest, SharedState, WorkerCommand};

use super::list_files;
use super::widgets::enter_pressed_in;

mod form;
mod table;
mod target;
mod target_list;
#[cfg(test)]
mod tests;

use form::{PingForm, Submission};
pub(super) use table::history_button;
use table::{render_history_windows, render_table};
use target_list::PingListLoadState;

/// A hostname from the target box that is being looked up, with the method and
/// count selected when it was submitted.
struct PingLookup {
    name: String,
    method: PingMethod,
    count: Option<u32>,
    rx: oneshot::Receiver<Result<Vec<IpAddr>, String>>,
}

/// The Ping tab: its form, the lookups and lists it waits for, and the
/// channels to the workers.
pub(super) struct PingTab {
    form: PingForm,
    /// What is wrong with the form.
    error: Option<String>,
    /// The hostname lookups in flight for the target box.
    lookups: Vec<PingLookup>,
    /// Why lookups failed whose name isn't in the target box any longer, until
    /// the next submit.
    lookup_errors: Vec<String>,
    /// `Some((text, reason))` when `text` (as typed into `form.target` at the
    /// time) failed DNS resolution - `form.target` is shown in red
    /// for exactly as long as it still equals `text`, and clears back to
    /// normal the moment the user types anything else.
    failed_lookup: Option<(String, String)>,
    /// HTTP and DNS pingers whose history window is open.
    history_open: BTreeSet<PingKey>,

    /// `Some(filename-in-progress)` while the "save as" field is
    /// open for the target list; `None` otherwise. Only one of this and
    /// `list_load_input` is open at a time - same pattern as the DNS
    /// tab's save/load pair.
    list_save_input: Option<String>,
    /// Same as `DnsTab::overwrite`, for the target list.
    list_overwrite: Option<String>,
    /// `Some(filename-in-progress)` while the "open" field is
    /// open for the target list; `None` otherwise.
    list_load_input: Option<String>,
    /// Result of the last target-list save/load attempt, shown the same
    /// way `DnsTab::io_message` is - `(is_error, message)`.
    list_message: Option<(bool, String)>,
    /// The `.ips` files being loaded: the first one's hostnames are
    /// being looked up, the others wait for it - see `poll_list_load`.
    list_loads: VecDeque<PingListLoadState>,
    /// Set once a `.ips` load finishes with at least one entry that was
    /// neither a valid IP nor a resolvable hostname - each already
    /// formatted as `"<entry>: <reason>"`. Drives the error window; `None`
    /// means nothing to show.
    list_errors: Option<Vec<String>>,

    tx: mpsc::UnboundedSender<WorkerCommand>,
    state: SharedState,
    dns_tx: mpsc::Sender<DnsCommand>,
}

impl PingTab {
    pub(super) fn new(
        tx: mpsc::UnboundedSender<WorkerCommand>,
        state: SharedState,
        dns_tx: mpsc::Sender<DnsCommand>,
    ) -> Self {
        Self {
            form: PingForm::default(),
            error: None,
            lookups: Vec::new(),
            lookup_errors: Vec::new(),
            failed_lookup: None,
            history_open: BTreeSet::new(),
            list_save_input: None,
            list_overwrite: None,
            list_load_input: None,
            list_message: None,
            list_loads: VecDeque::new(),
            list_errors: None,
            tx,
            state,
            dns_tx,
        }
    }

    /// Goes on with the lookups and the lists being loaded. Called once per
    /// frame, with any tab open. `servers` are the DNS servers to ask.
    pub(super) fn poll(&mut self, servers: &[DnsServer]) {
        self.poll_lookups();
        self.poll_list_load(servers);
    }

    /// Starts (or restarts) continuous pinging of whatever is currently
    /// entered in the form. Addresses start immediately. For a hostname a
    /// background DNS lookup is kicked off (see `poll_lookups`), and as soon as
    /// it answers, its addresses are pinged with the method and count captured
    /// here at submit time. The input box keeps the hostname as typed; the
    /// rows are keyed and sorted by IP, with the hostname shown as a label.
    fn submit(&mut self, servers: &[DnsServer]) {
        let submission = match self.form.spread_url().and_then(|()| self.form.submission()) {
            Ok(submission) => submission,
            Err(e) => {
                self.error = Some(e);
                return;
            }
        };
        self.error = None;
        self.failed_lookup = None;
        self.lookup_errors.clear();
        match submission {
            Submission::Addresses(requests) => self.start(requests),
            Submission::Hostname { name, method, count } => self.look_up(name, method, count, servers),
        }
    }

    /// Starts pinging right away.
    fn start(&mut self, requests: Vec<PingRequest>) {
        let failures = send_starts(&self.tx, requests);
        if !failures.is_empty() {
            self.error = Some(format!("Failed to queue: {}", failures.join("; ")));
        }
    }

    fn look_up(&mut self, name: String, method: PingMethod, count: Option<u32>, servers: &[DnsServer]) {
        // Pressing Enter again while waiting asks nothing new.
        if self.lookups.iter().any(|l| (&l.name, &l.method, l.count) == (&name, &method, count)) {
            return;
        }
        let (respond_to, rx) = oneshot::channel();
        let command = DnsCommand::Resolve { name: name.clone(), servers: servers.to_vec(), respond_to };
        if self.dns_tx.try_send(command).is_ok() {
            self.lookups.push(PingLookup { name, method, count, rx });
        } else {
            self.failed_lookup = Some((name, "The lookup could not be started".to_owned()));
        }
    }

    /// Checks which hostname lookups have finished and applies their results: on
    /// success, every resolved A/AAAA address (ICMP) or just one of them
    /// (TCP/UDP/HTTP/DNS) is started as a ping target immediately (labelled
    /// with the hostname, `form.target` is left untouched). On failure,
    /// `failed_lookup` is set so the input renders in red, with the reason
    /// below, until the user edits it; if something else has been typed
    /// meanwhile, the reason goes to `lookup_errors`.
    fn poll_lookups(&mut self) {
        let mut finished = Vec::new();
        self.lookups = std::mem::take(&mut self.lookups)
            .into_iter()
            .filter_map(|mut lookup| {
                let outcome = match lookup.rx.try_recv() {
                    Err(oneshot::error::TryRecvError::Empty) => return Some(lookup),
                    Ok(outcome) => outcome,
                    Err(oneshot::error::TryRecvError::Closed) => Err("The lookup was given up".to_owned()),
                };
                finished.push((lookup, outcome));
                None
            })
            .collect();
        for (lookup, outcome) in finished {
            match outcome {
                Ok(addrs) => self.start_resolved(lookup, addrs),
                Err(reason) if lookup.name == self.form.target.trim() => {
                    self.failed_lookup = Some((lookup.name, reason));
                }
                Err(reason) if reason.contains(&lookup.name) => self.lookup_errors.push(reason),
                Err(reason) => self.lookup_errors.push(format!("{}: {reason}", lookup.name)),
            }
        }
    }

    fn start_resolved(&mut self, lookup: PingLookup, addrs: Vec<IpAddr>) {
        // A TCP/UDP/HTTP/DNS ping against a hostname probes one endpoint, not
        // every A/AAAA record behind it (a name with several
        // records would otherwise start several pingers for the one
        // port the user typed): the first IPv4 address, or the first
        // address if there's no IPv4 one. ICMP keeps pinging every
        // resolved address.
        let addrs = if matches!(lookup.method, PingMethod::Icmp { .. }) {
            addrs
        } else {
            let one = addrs.iter().find(|ip| ip.is_ipv4()).or_else(|| addrs.first());
            one.copied().into_iter().collect()
        };

        let request = |target| PingRequest {
            target,
            scope: 0,
            method: lookup.method.clone(),
            count: lookup.count,
            label: Some(lookup.name.clone()),
        };
        self.start(addrs.into_iter().map(request).collect());
    }

    /// `servers` are the DNS servers to ask for the addresses of a hostname.
    pub(super) fn ui(&mut self, ui: &mut egui::Ui, servers: &[DnsServer]) {
        // The failed-lookup highlight only applies to the exact text that
        // failed - the moment the user types anything else, this clears on
        // its own without needing an explicit "dismiss" action.
        if self.failed_lookup.as_ref().is_some_and(|(name, _)| name != self.form.target.trim()) {
            self.failed_lookup = None;
        }

        let form = self.form.clone();
        let (mut submit, open_save, open_load) = self.ui_target(ui);
        submit |= self.form.ui_method(ui);
        // An error is about what was entered when it occurred.
        if self.form != form {
            self.error = None;
        }
        if submit {
            self.submit(servers);
        }

        if let Some((_, reason)) = &self.failed_lookup {
            ui.colored_label(egui::Color32::RED, reason);
        }
        for error in &self.lookup_errors {
            ui.colored_label(egui::Color32::RED, error);
        }
        if let Some(err) = &self.error {
            ui.colored_label(egui::Color32::RED, err);
        }

        let save_now = list_files::ask_name(ui, "ping_list_save", "Save as:", "Save", &mut self.list_save_input, open_save, &mut self.list_message);
        if let Some(name) = save_now {
            self.save_list(&name, false);
        }
        // The question only applies to the name it was asked for.
        let typed = self.list_save_input.as_ref().and_then(|name| list_files::filename(name, ".ips").ok());
        self.list_overwrite.take_if(|existing| typed.as_ref() != Some(existing));
        if let Some(existing) = self.list_overwrite.clone() {
            if list_files::ask_to_overwrite(ui, &existing) {
                self.save_list(&existing, true);
            }
        }

        let load_now = list_files::ask_name(ui, "ping_list_open", "Open:", "Open", &mut self.list_load_input, open_load, &mut self.list_message);
        if let Some(name) = load_now {
            self.load_list(&name);
        }

        if !self.list_loads.is_empty() {
            let remaining: usize = self.list_loads.iter().map(PingListLoadState::left).sum();
            ui.weak(format!("loading target list\u{2026} ({remaining} left)"));
        }

        if let Some((is_error, message)) = &self.list_message {
            let color = if *is_error {
                egui::Color32::RED
            } else {
                egui::Color32::from_rgb(60, 170, 60)
            };
            ui.colored_label(color, message);
        }

        ui.separator();
        ui.label("Targets:");
        ui.add_space(4.0);

        // Read the worker's shared state directly - this IS the update
        // mechanism, there is no separate results channel.
        let entries = self.state.snapshot();
        render_table(ui, &entries, &self.tx, &mut self.history_open);
        render_history_windows(ui.ctx(), &entries, &mut self.history_open);
        self.ui_list_errors(ui.ctx());
    }

    /// The row with the target box. Returns whether to ping it (the button, or
    /// Enter), and whether the icon for saving or opening a list was clicked.
    fn ui_target(&mut self, ui: &mut egui::Ui) -> (bool, bool, bool) {
        let mut submit = false;
        let (mut open_save, mut open_load) = (false, false);
        ui.horizontal(|ui| {
            ui.label("Target IP or hostname:");

            let is_failed = self.failed_lookup.is_some();
            let text_edit = egui::TextEdit::singleline(&mut self.form.target)
                .text_color_opt(is_failed.then_some(egui::Color32::RED));
            let response = ui.add(text_edit);

            submit |= enter_pressed_in(&response);
            submit |= ui.button("Ping").clicked();

            if !self.lookups.is_empty() {
                let names: Vec<&str> = self.lookups.iter().map(|l| l.name.as_str()).collect();
                let hover = format!("Looking up {}", names.join(", "));
                ui.weak("resolving\u{2026}").on_hover_text(hover);
            }

            // Save/load icons for the target list, right-aligned in the
            // same row - same 💾/📁 pattern as the DNS Servers tab, just
            // against `.ips` files (one literal IP per line) instead of
            // `.dns` files.
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                open_load = ui
                    .button(egui::RichText::new("\u{1F4C1}").size(26.0)) // 📁
                    .on_hover_text("Load a target list from a .ips file")
                    .clicked();
                open_save = ui
                    .button(egui::RichText::new("\u{1F4BE}").size(26.0)) // 💾
                    .on_hover_text("Save the current target list to a .ips file")
                    .clicked();
                if open_save {
                    self.list_load_input = None;
                    self.list_save_input = Some(String::new());
                }
                if open_load {
                    self.list_save_input = None;
                    self.list_load_input = Some(String::new());
                }
            });
        });
        (submit, open_save, open_load)
    }

    /// Error window: only ever shown after a file load finishes with at
    /// least one entry that was neither a valid IP nor a resolvable
    /// hostname. Non-modal (doesn't block the rest of the UI) - closing
    /// it (either the titlebar X or the OK button) just dismisses it,
    /// the successfully-resolved targets from the same load have
    /// already been started regardless.
    fn ui_list_errors(&mut self, ctx: &egui::Context) {
        if let Some(errors) = self.list_errors.clone() {
            let mut still_open = true;
            let mut close_via_button = false;
            egui::Window::new("Some entries could not be loaded")
                .collapsible(false)
                .resizable(true)
                .default_width(420.0)
                .open(&mut still_open)
                .show(ctx, |ui| {
                    let count = errors.len();
                    ui.label(format!(
                        "{count} entr{} could not be added:",
                        if count == 1 { "y" } else { "ies" }
                    ));
                    ui.add_space(4.0);
                    egui::ScrollArea::vertical().max_height(240.0).show(ui, |ui| {
                        for err in &errors {
                            ui.colored_label(egui::Color32::RED, err);
                        }
                    });
                    ui.add_space(8.0);
                    if ui.button("OK").clicked() {
                        close_via_button = true;
                    }
                });
            if !still_open || close_via_button {
                self.list_errors = None;
            }
        }
    }
}

/// Returns what went wrong, one text per ping that couldn't be started.
fn send_starts(tx: &mpsc::UnboundedSender<WorkerCommand>, requests: Vec<PingRequest>) -> Vec<String> {
    let mut failures = Vec::new();
    for request in requests {
        let target = scope::format_target(request.target, request.scope);
        if let Err(e) = tx.send(WorkerCommand::Start(request)) {
            failures.push(format!("{target}: {e}"));
        }
    }
    failures
}
