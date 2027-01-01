use std::collections::BTreeSet;
use std::net::IpAddr;

use eframe::egui;
use tokio::sync::{mpsc, oneshot};

use crate::net::dns::DnsCommand;
use crate::net::dns_server::DnsServer;
use crate::net::scope;
use crate::state::{PingKey, PingMethod, PingRequest, SharedState, WorkerCommand};

use super::widgets::enter_pressed_in;

mod form;
mod table;
mod target;
mod target_list;
#[cfg(test)]
mod tests;

use form::{PingForm, Submission};
pub(super) use table::history_button;
use table::{render_buttons_for_all, render_history_windows, render_table};
use target_list::TargetLists;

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
    /// "Delete all" was pressed and waits to be confirmed.
    confirm_delete: bool,

    lists: TargetLists,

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
            confirm_delete: false,
            lists: TargetLists::new(),
            tx,
            state,
            dns_tx,
        }
    }

    /// Goes on with the lookups and the lists being loaded. Called once per
    /// frame, with any tab open. `servers` are the DNS servers to ask.
    pub(super) fn poll(&mut self, servers: &[DnsServer]) {
        self.poll_lookups();
        self.lists.poll(servers, &self.dns_tx, &self.tx);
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
        let mut submit = self.ui_target(ui);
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

        self.lists.ui(ui, &self.state);

        ui.separator();
        // Read the worker's shared state directly - this IS the update
        // mechanism, there is no separate results channel.
        let entries = self.state.snapshot();
        ui.horizontal(|ui| {
            ui.label("Targets:");
            render_buttons_for_all(ui, &entries, &self.tx, &mut self.confirm_delete);
        });
        ui.add_space(4.0);
        render_table(ui, &entries, &self.tx, &mut self.history_open);
        render_history_windows(ui.ctx(), &entries, &mut self.history_open);
        self.lists.ui_errors(ui.ctx());
    }

    /// The row with the target box. Returns whether to ping it (the button, or
    /// Enter).
    fn ui_target(&mut self, ui: &mut egui::Ui) -> bool {
        let mut submit = false;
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

            self.lists.dialog.ui_icons(
                ui,
                "Save the current target list to a .ips file",
                "Load a target list from a .ips file",
            );
        });
        submit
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
