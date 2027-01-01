use std::collections::{BTreeSet, VecDeque};
use std::net::IpAddr;

use eframe::egui;
use tokio::sync::{mpsc, oneshot};

use crate::net::dns::DnsCommand;
use crate::net::dns_ping::DEFAULT_DNS_PORT;
use crate::net::dns_server::DnsServer;
use crate::net::{http_ping, scope};
use crate::state::{PingKey, PingMethod, PingRequest, SharedState, WorkerCommand, DEFAULT_ICMP_PAYLOAD_SIZE};

use super::list_files;
use super::widgets::{enter_pressed_in, render_last_code_indicator, render_last_indicator, render_ping_average_indicator, render_since_indicator};

mod form;
mod table;
mod target;
mod target_list;
#[cfg(test)]
mod tests;

use form::{DEFAULT_UDP_PORT, PingForm, PingMethodChoice};
pub(super) use table::history_button;
use table::render_controls;
use target::{MAX_SWEEP_HOSTS, expand_target_part};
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
    /// typed into the input box, using the Method/port-or-size/Count fields
    /// alongside it. Each comma-separated part is expanded on its own: a
    /// literal IP starts immediately, a CIDR range (`a.b.c.d/n`) expands
    /// into every host address in it and starts all of them, and anything
    /// that looks like neither falls back to the whole input being tried as
    /// a single hostname - a background DNS lookup is kicked off (see
    /// `poll_lookups`), and as soon as it answers every resolved
    /// address is pinged right away using the Method/port/Count captured
    /// here at submit time. The input box keeps the hostname as typed; the
    /// rows are keyed and sorted by IP, with the hostname shown as a label.
    /// (Mixing a hostname with literal IPs/CIDRs in the same submission
    /// isn't supported - the whole input either is entirely IP/CIDR-shaped,
    /// or is tried as one hostname.)
    ///
    /// With HTTP selected, a pasted `http://` or `https://` URL is first
    /// spread over the target, port and path fields and the SSL button; the
    /// Host field is emptied.
    fn submit(&mut self, servers: &[DnsServer]) {
        if self.form.method == PingMethodChoice::Http {
            match http_ping::parse_url(&self.form.target) {
                Some(Ok(url)) => {
                    self.form.target = url.host;
                    self.form.http_tls = url.tls;
                    self.form.port = url.port.map(|p| p.to_string()).unwrap_or_default();
                    self.form.http_path = url.path;
                    // The URL's own host is the one to ask for.
                    self.form.http_host.clear();
                }
                Some(Err(e)) => {
                    self.error = Some(e);
                    return;
                }
                None => {}
            }
        }

        let trimmed = self.form.target.trim().to_owned();

        let parts: Vec<&str> = trimmed
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let expanded: Vec<Option<Result<Vec<(IpAddr, u32)>, String>>> =
            parts.iter().map(|p| expand_target_part(p)).collect();

        if !expanded.is_empty() && expanded.iter().all(Option::is_some) {
            // Every part at least looks like a literal IP or a CIDR range -
            // resolve them all locally, no DNS needed.
            let mut targets = Vec::new();
            for outcome in expanded.into_iter().flatten() {
                match outcome {
                    Ok(addrs) => targets.extend(addrs),
                    Err(e) => {
                        self.error = Some(e);
                        return;
                    }
                }
            }
            if targets.len() as u64 > MAX_SWEEP_HOSTS {
                self.error = Some(format!(
                    "These are {} addresses, too many to ping at once (limit: {MAX_SWEEP_HOSTS})",
                    targets.len()
                ));
                return;
            }

            let method = match self.form.method(None) {
                Ok(m) => m,
                Err(e) => {
                    self.error = Some(e);
                    return;
                }
            };
            let count = match self.form.count() {
                Ok(c) => c,
                Err(e) => {
                    self.error = Some(e);
                    return;
                }
            };

            self.error = None;
            self.failed_lookup = None;
            self.lookup_errors.clear();
            let mut failures = Vec::new();
            for (target, scope) in targets {
                let request =
                    PingRequest { target, scope, method: method.clone(), count, label: None };
                if let Err(e) = self.tx.send(WorkerCommand::Start(request)) {
                    failures.push(format!("{}: {e}", scope::format_target(target, scope)));
                }
            }
            if !failures.is_empty() {
                self.error = Some(format!("Failed to queue: {}", failures.join("; ")));
            }
            return;
        }

        // Not (all) literal IPs/CIDRs - try the whole input as a hostname.
        if parts.len() > 1 {
            let name = parts.iter().zip(&expanded).find(|(_, e)| e.is_none()).map_or("", |(part, _)| part);
            self.error = Some(format!(
                "Several targets at once have to be IP addresses or ranges. Enter '{name}' on its own."
            ));
            return;
        }
        if trimmed.contains(char::is_whitespace) {
            self.error =
                Some(format!("'{trimmed}' isn't a hostname. Separate several IP addresses with commas."));
            return;
        }
        // Validate Method/port/size/Count now (not after the lookup), so a
        // bad field is reported immediately instead of after a DNS round
        // trip - and so the lookup's result is pinged with what was
        // selected at submit time.
        let method = match self.form.method(Some(&trimmed)) {
            Ok(m) => m,
            Err(e) => {
                self.error = Some(e);
                return;
            }
        };
        let count = match self.form.count() {
            Ok(c) => c,
            Err(e) => {
                self.error = Some(e);
                return;
            }
        };
        self.error = None;
        self.failed_lookup = None;
        self.lookup_errors.clear();
        // Pressing Enter again while waiting asks nothing new.
        if self.lookups.iter().any(|l| (&l.name, &l.method, l.count) == (&trimmed, &method, count)) {
            return;
        }

        let (respond_to, rx) = oneshot::channel();
        let command = DnsCommand::Resolve { name: trimmed.clone(), servers: servers.to_vec(), respond_to };
        if self.dns_tx.try_send(command).is_ok() {
            self.lookups.push(PingLookup { name: trimmed, method, count, rx });
        } else {
            self.failed_lookup = Some((trimmed, "The lookup could not be started".to_owned()));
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

        let mut failures = Vec::new();
        for target in addrs {
            let request = PingRequest {
                target,
                scope: 0,
                method: lookup.method.clone(),
                count: lookup.count,
                label: Some(lookup.name.clone()),
            };
            if let Err(e) = self.tx.send(WorkerCommand::Start(request)) {
                failures.push(format!("{target}: {e}"));
            }
        }
        if !failures.is_empty() {
            self.error = Some(format!("Failed to queue: {}", failures.join("; ")));
        }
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
        // The button, or Enter in any of the fields below.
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

        ui.horizontal(|ui| {
            ui.label("Method:");
            egui::ComboBox::from_id_salt("ping_method_choice")
                .selected_text(match self.form.method {
                    PingMethodChoice::Icmp => "ICMP",
                    PingMethodChoice::Tcp => "TCP",
                    PingMethodChoice::Udp => "UDP",
                    PingMethodChoice::Http => "HTTP",
                    PingMethodChoice::Dns => "DNS",
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.form.method, PingMethodChoice::Icmp, "ICMP");
                    ui.selectable_value(&mut self.form.method, PingMethodChoice::Tcp, "TCP");
                    ui.selectable_value(&mut self.form.method, PingMethodChoice::Udp, "UDP");
                    ui.selectable_value(&mut self.form.method, PingMethodChoice::Http, "HTTP");
                    ui.selectable_value(&mut self.form.method, PingMethodChoice::Dns, "DNS");
                });

            match self.form.method {
                PingMethodChoice::Icmp => {
                    ui.label("Payload size:");
                    submit |= enter_pressed_in(&ui.add(
                        egui::TextEdit::singleline(&mut self.form.icmp_size)
                            .desired_width(50.0)
                            .hint_text(DEFAULT_ICMP_PAYLOAD_SIZE.to_string()),
                    )
                        .on_hover_text(
                            "Bytes of ICMP payload per echo request - the default matches classic \
                         `ping`. A larger size can help surface fragmentation/MTU issues along \
                         the path.",
                        ));
                }
                PingMethodChoice::Tcp => {
                    ui.label("Port:");
                    submit |= enter_pressed_in(&ui.add(
                        egui::TextEdit::singleline(&mut self.form.port)
                            .desired_width(50.0)
                            .hint_text("e.g. 443"),
                    )
                        .on_hover_text("Required - there's no default TCP port."));
                }
                PingMethodChoice::Udp => {
                    ui.label("Port:");
                    submit |= enter_pressed_in(&ui.add(
                        egui::TextEdit::singleline(&mut self.form.port)
                            .desired_width(50.0)
                            .hint_text(DEFAULT_UDP_PORT.to_string()),
                    )
                        .on_hover_text(format!("Defaults to {DEFAULT_UDP_PORT} (DNS) if left empty.")));
                }
                PingMethodChoice::Http => {
                    let mut ssl = egui::RichText::new("SSL");
                    if !self.form.http_tls {
                        ssl = ssl.strikethrough();
                    }
                    let ssl = egui::Button::new(ssl).selected(self.form.http_tls);
                    let hover = "Use HTTPS and check the server's certificate. A bad certificate \
                                 is shown in yellow, the request is made regardless.";
                    if ui.add(ssl).on_hover_text(hover).clicked() {
                        self.form.http_tls = !self.form.http_tls;
                    }
                    let default_port = http_ping::default_port(self.form.http_tls);
                    ui.label("Port:");
                    submit |= enter_pressed_in(&ui.add(
                        egui::TextEdit::singleline(&mut self.form.port)
                            .desired_width(50.0)
                            .hint_text(default_port.to_string()),
                    )
                        .on_hover_text(format!("Defaults to {default_port} if left empty.")));
                }
                PingMethodChoice::Dns => {
                    ui.label("Port:");
                    submit |= enter_pressed_in(&ui.add(
                        egui::TextEdit::singleline(&mut self.form.port)
                            .desired_width(50.0)
                            .hint_text(DEFAULT_DNS_PORT.to_string()),
                    )
                        .on_hover_text(format!("Defaults to {DEFAULT_DNS_PORT} if left empty.")));
                }
            }

            ui.label("Count:");
            submit |= enter_pressed_in(&ui.add(
                egui::TextEdit::singleline(&mut self.form.count)
                    .desired_width(40.0)
                    .hint_text("\u{221e}"), // ∞
            )
                .on_hover_text("Stop automatically after this many attempts. Empty = unlimited."));

            ui.label("Target box also takes a subnet, e.g. 192.168.1.0/24");
        });

        if self.form.method == PingMethodChoice::Http {
            submit |= self.form.ui_http_fields(ui);
        }
        if self.form.method == PingMethodChoice::Dns {
            submit |= self.form.ui_dns_fields(ui);
        }
        // An error is about what was entered when it occurred.
        if self.form != form {
            self.error = None;
        }
        if submit {
            if self.form.target.trim().is_empty() {
                self.error = Some("Enter a target, e.g. 192.168.1.1 or example.com".to_owned());
            } else {
                self.submit(servers);
            }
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
        // Without shrinking, the mouse wheel also works next to a narrow list.
        egui::ScrollArea::both().id_salt("ping_scroll").auto_shrink(false).show(ui, |ui| {
            egui::Grid::new("ping_results_grid")
                .num_columns(6)
                .striped(true)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.strong("Target");
                    ui.strong("Proto");
                    ui.strong("Last");
                    ui.strong("Since");
                    ui.strong(format!("Avg ({})", crate::state::HISTORY_LEN));
                    ui.strong("");
                    ui.end_row();

                    for entry in &entries {
                        let warning =
                            entry.http_history.as_ref().and_then(|h| h.latest_cert()).filter(|c| !c.is_fine());
                        ui.label(&entry.target_text);
                        ui.label(entry.method.label())
                            .on_hover_text(entry.method.wire_description());
                        if entry.key.http.is_some() {
                            render_last_code_indicator(
                                ui,
                                &entry.last_result,
                                "No HTTP status code was received",
                                warning.map(|c| &**c),
                            );
                        } else if entry.key.dns.is_some() {
                            render_last_code_indicator(
                                ui,
                                &entry.last_result,
                                "No DNS response was received",
                                None,
                            );
                        } else {
                            render_last_indicator(ui, &entry.last_result);
                        }
                        render_since_indicator(ui, &entry.last_updated, entry.started_at);
                        render_ping_average_indicator(ui, &entry.samples, warning.is_some());
                        render_controls(ui, entry, &self.tx, &mut self.history_open);
                        ui.end_row();
                    }
                });
        });

        self.ui_history_windows(ui.ctx(), &entries);

        // Error window: only ever shown after a file load finishes with at
        // least one entry that was neither a valid IP nor a resolvable
        // hostname. Non-modal (doesn't block the rest of the UI) - closing
        // it (either the titlebar X or the OK button) just dismisses it,
        // the successfully-resolved targets from the same load have
        // already been started regardless.
        if let Some(errors) = self.list_errors.clone() {
            let mut still_open = true;
            let mut close_via_button = false;
            egui::Window::new("Some entries could not be loaded")
                .collapsible(false)
                .resizable(true)
                .default_width(420.0)
                .open(&mut still_open)
                .show(ui.ctx(), |ui| {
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
