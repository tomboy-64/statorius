use std::collections::HashMap;

use eframe::egui;
use hickory_resolver::proto::rr::RecordType;
use tokio::sync::{mpsc, oneshot};

use crate::net::dns::{DnsCommand, SharedDnsServers};
use crate::net::dns_server::DnsServer;
use crate::net::dns_query::{DnsAnswer, QueryOptions, QueryOutcome, ResponseFlags, TraceHop, TraceOutcome};

use super::widgets::enter_pressed_in;
use super::list_files;

/// Record types offered in the Query panel's dropdown - the common ones a
/// network engineer would actually reach for, not every one of the ~35
/// `RecordType` knows about.
pub(super) const QUERY_TYPE_CHOICES: &[RecordType] = &[
    RecordType::A,
    RecordType::AAAA,
    RecordType::CNAME,
    RecordType::MX,
    RecordType::TXT,
    RecordType::NS,
    RecordType::SOA,
    RecordType::PTR,
    RecordType::SRV,
    RecordType::CAA,
    RecordType::DNSKEY,
    RecordType::DS,
    RecordType::RRSIG,
    RecordType::NSEC,
    RecordType::NAPTR,
    RecordType::HTTPS,
    RecordType::SVCB,
    RecordType::ANY,
];

/// The DNS tab: the list of servers, which the other tabs use for hostnames,
/// and the Query panel.
pub(super) struct DnsTab {
    /// The OS's currently-configured DNS servers, refreshed in the
    /// background every 10s - read fresh every frame for the "DNS" tab,
    /// same as the other shared states. See `net::dns`.
    pub(super) shared: SharedDnsServers,
    /// Sends one-off `DnsCommand::Query`/`Trace` jobs of the Query panel to the
    /// background `dns_worker` task.
    tx: mpsc::Sender<DnsCommand>,
    /// Which of `shared`'s servers are checked in the "DNS" tab, keyed
    /// by address so a selection survives the list being refreshed out
    /// from under it. A server not yet in this map (just discovered)
    /// defaults to checked/selected.
    pub(super) selected: HashMap<DnsServer, bool>,
    /// Servers added by hand on the DNS tab (the "+" field), on top of
    /// whatever `shared` reports the OS has configured. Never touched
    /// by the 10s background refresh - only removed by the user's own "x"
    /// button, or implicitly by loading a `.dns` file that doesn't mention
    /// them.
    pub(super) manual_servers: Vec<DnsServer>,
    /// Live text of the DNS tab's "add a server" field.
    add_input: String,
    /// Set when `add_input` didn't parse as an IP address; rendered in
    /// red under the add field until that is edited.
    add_error: Option<String>,
    /// `Some(filename-in-progress)` while the "save as" field is open;
    /// `None` otherwise. Only one of this and `load_input` is open at a
    /// time.
    save_input: Option<String>,
    /// The existing file that saving would replace, until the user has said
    /// whether to do that.
    overwrite: Option<String>,
    /// `Some(filename-in-progress)` while the "open" field is open; `None`
    /// otherwise.
    load_input: Option<String>,
    /// Result of the last save/load attempt, shown under the 💾/📁 row
    /// until the next one begins or is cancelled - `(is_error, message)`.
    io_message: Option<(bool, String)>,

    // --- Query panel ---
    /// Live text of the Query panel's "name" field.
    query_input: String,
    /// Selected record type in the panel's dropdown.
    query_type: RecordType,
    query_use_tcp: bool,
    query_recursion_desired: bool,
    query_dnssec_ok: bool,
    query_checking_disabled: bool,
    /// dig's `+trace` - see `dns_query::trace` for what this changes about
    /// where the query actually goes.
    query_trace: bool,
    /// `Some` while a plain (non-trace) query is in flight - only one of
    /// this and `trace_rx` is ever `Some` at a time, same pattern as
    /// `save_input`/`load_input` above.
    query_rx: Option<oneshot::Receiver<Vec<QueryOutcome>>>,
    /// `Some` while a `+trace` job is in flight.
    trace_rx: Option<oneshot::Receiver<TraceOutcome>>,
    /// What the results below answer, or what is being asked right now, e.g.
    /// `example.com MX`.
    query_question: Option<String>,
    /// The last (non-trace) query's per-server results; `None` until it has
    /// finished, and once something else is asked.
    query_results: Option<Vec<QueryOutcome>>,
    /// The last completed `+trace`'s hops - same idea, for trace jobs.
    trace_result: Option<TraceOutcome>,
    /// Set when the Query panel couldn't even submit a job (an empty name
    /// field, no servers checked for a non-trace query, or a full command
    /// channel) - shown in red under the option row. Per-server/per-hop
    /// failures of a job that *did* submit are shown inline with that
    /// server/hop instead, not here.
    query_error: Option<String>,
}

impl DnsTab {
    pub(super) fn new(shared: SharedDnsServers, tx: mpsc::Sender<DnsCommand>) -> Self {
        Self {
            shared,
            tx,
            selected: HashMap::new(),
            manual_servers: Vec::new(),
            add_input: String::new(),
            add_error: None,
            save_input: None,
            overwrite: None,
            load_input: None,
            io_message: None,
            query_input: String::new(),
            query_type: RecordType::A,
            query_use_tcp: false,
            query_recursion_desired: true,
            query_dnssec_ok: false,
            query_checking_disabled: false,
            query_trace: false,
            query_rx: None,
            trace_rx: None,
            query_question: None,
            query_results: None,
            trace_result: None,
            query_error: None,
        }
    }

    /// Two things live on this tab: the server list (which OS-configured
    /// and manually-added DNS servers are known and checked - checking one
    /// makes it eligible both for the Ping tab's hostname resolution and
    /// as a target for the Query panel below), and the Query panel itself
    /// - an actual dig-like query/`+trace` sent to those servers, with the
    /// raw response shown back. See `ui_query_panel` for the latter.
    pub(super) fn ui(&mut self, ui: &mut egui::Ui) {
        let servers = self.combined_servers();
        let checked = self.checked_servers();

        // A server that is gone (e.g. when switching networks) may come back,
        // so it is remembered if it was unchecked. Checked is the default.
        self.selected.retain(|ip, checked| !*checked || servers.contains(ip));

        ui.heading("DNS");
        ui.label(
            "Servers configured on this system are refreshed automatically every 10 seconds. \
             Checked servers are used to resolve hostnames entered on the Ping tab, and as the \
             targets for the Query panel below.",
        );
        ui.add_space(4.0);
        ui.strong("Servers");

        // Add-a-server field (left) and the save/load icons (right), one
        // row, directly above the server list itself.
        let mut add_now = false;
        let mut open_save = false;
        let mut open_load = false;
        ui.horizontal(|ui| {
            let add_clicked = ui
                .button("+")
                .on_hover_text("Add this address to the server list below")
                .clicked();
            let response = ui.add(
                egui::TextEdit::singleline(&mut self.add_input)
                    .desired_width(140.0)
                    .hint_text("Add server IP"),
            );
            add_now = enter_pressed_in(&response) || add_clicked;
            if response.changed() {
                self.add_error = None;
            }

            // Claims the rest of this row from the right edge inward - see
            // the identical pattern (and reasoning) on the L2 checkbox in
            // `render_tab_bar`. Icons are twice the default body text size
            // (13.0 -> 26.0) so they read as clickable controls, not stray
            // emoji in a sentence.
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                open_load = ui
                    .button(egui::RichText::new("\u{1F4C1}").size(26.0)) // 📁
                    .on_hover_text("Load a previously saved .dns file")
                    .clicked();
                open_save = ui
                    .button(egui::RichText::new("\u{1F4BE}").size(26.0)) // 💾
                    .on_hover_text("Save the checked servers to a .dns file")
                    .clicked();
            });
        });
        if add_now {
            self.try_add_manual_server();
        }
        if open_save {
            self.load_input = None;
            self.save_input = Some(String::new());
        }
        if open_load {
            self.save_input = None;
            self.load_input = Some(String::new());
        }
        if let Some(err) = &self.add_error {
            ui.colored_label(egui::Color32::RED, err);
        }

        let save_now = list_files::ask_name(ui, "dns_save", "Save as:", "Save", &mut self.save_input, open_save, &mut self.io_message);
        if let Some(name) = save_now {
            self.save(&name, false);
        }
        // The question only applies to the name it was asked for.
        let typed = self.save_input.as_ref().and_then(|name| list_files::filename(name, ".dns").ok());
        self.overwrite.take_if(|existing| typed.as_ref() != Some(existing));
        if let Some(existing) = self.overwrite.clone() {
            if list_files::ask_to_overwrite(ui, &existing) {
                self.save(&existing, true);
            }
        }

        let load_now = list_files::ask_name(ui, "dns_open", "Open:", "Open", &mut self.load_input, open_load, &mut self.io_message);
        if let Some(name) = load_now {
            self.load(&name);
        }

        if let Some((is_error, message)) = &self.io_message {
            let color = if *is_error {
                egui::Color32::RED
            } else {
                egui::Color32::from_rgb(60, 170, 60)
            };
            ui.colored_label(color, message);
        }

        ui.separator();

        if servers.is_empty() {
            ui.label("No DNS servers configured or added yet.");
        } else {
            // Capped height so a long server list can't push the Query
            // panel below it off-screen - the panel has its own scroll
            // area for its (usually taller) results.
            egui::ScrollArea::vertical()
                .id_salt("dns_servers_scroll")
                .max_height(160.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    let mut remove_ip: Option<DnsServer> = None;
                    for ip in &servers {
                        // Newly-discovered/added servers default to
                        // selected, so DNS resolution works out of the box
                        // without a trip to this tab first.
                        let is_manual = self.manual_servers.contains(ip);
                        let selected = self.selected.entry(*ip).or_insert(true);
                        ui.horizontal(|ui| {
                            ui.checkbox(selected, ip.to_string());
                            if is_manual
                                && ui
                                .small_button("x")
                                .on_hover_text("Remove this manually-added server")
                                .clicked()
                            {
                                remove_ip = Some(*ip);
                            }
                        });
                    }
                    if let Some(ip) = remove_ip {
                        self.manual_servers.retain(|s| *s != ip);
                        self.selected.remove(&ip);
                    }
                });
        }

        if self.checked_servers() != checked {
            self.query_error = None;
        }

        ui.separator();
        self.ui_query_panel(ui);
    }

    /// Every DNS server currently known: the OS-configured ones plus
    /// whatever's been added manually on this tab, deduplicated (manual
    /// entries that happen to match an OS-configured one don't show up
    /// twice).
    fn combined_servers(&self) -> Vec<DnsServer> {
        let mut all = self.shared.get();
        for ip in &self.manual_servers {
            if !all.contains(ip) {
                all.push(*ip);
            }
        }
        all
    }

    /// The servers to ask: all of `combined_servers` that aren't unchecked.
    pub(super) fn checked_servers(&self) -> Vec<DnsServer> {
        let mut servers = self.combined_servers();
        servers.retain(|ip| *self.selected.get(ip).unwrap_or(&true));
        servers
    }

    /// Parses `add_input` as an IP and, if valid, adds it as a manually
    /// managed server (pre-checked). Leaves `add_error` set - rendered
    /// in red below the add field - if it isn't a valid address.
    fn try_add_manual_server(&mut self) {
        let trimmed = self.add_input.trim().to_owned();
        if trimmed.is_empty() {
            self.add_error = Some("Enter the IP address of a DNS server".to_owned());
            return;
        }
        match DnsServer::parse(&trimmed) {
            Ok(ip) => {
                if !self.shared.get().contains(&ip) && !self.manual_servers.contains(&ip) {
                    self.manual_servers.push(ip);
                }
                self.selected.insert(ip, true);
                self.add_input.clear();
                self.add_error = None;
            }
            Err(e) => self.add_error = Some(e),
        }
    }

    /// Writes every currently-checked server, one per line, to `filename`
    /// (appending `.dns` if it doesn't already end in that) in the
    /// user's config directory (see `list_files`). Unless `overwrite` is set, a
    /// list of that name is kept and the user asked first.
    fn save(&mut self, filename: &str, overwrite: bool) {
        self.overwrite = None;
        let filename = match list_files::filename(filename, ".dns") {
            Ok(filename) => filename,
            Err(e) => {
                self.io_message = Some((true, e));
                return;
            }
        };
        let selected: Vec<DnsServer> = self.checked_servers();
        if selected.is_empty() {
            self.io_message = Some((true, "No DNS servers are checked, so there is nothing to save".to_owned()));
            return;
        }
        if !overwrite && list_files::exists(&filename) {
            self.io_message = None;
            self.overwrite = Some(filename);
            return;
        }
        let contents = selected.iter().map(DnsServer::to_string).collect::<Vec<_>>().join("\n");

        match list_files::save(&filename, &contents) {
            Ok(path) => {
                self.io_message = Some((
                    false,
                    format!("Saved {} server(s) to {}", selected.len(), path.display()),
                ));
                self.save_input = None;
            }
            Err(e) => self.io_message = Some((true, e)),
        }
    }

    /// Reads `filename` (appending `.dns` if needed) and restores exactly
    /// the checked set it was saved with: every currently-checked server is
    /// unchecked first, then everything the file lists is (re-)added as a
    /// manual server if needed and checked - so opening a `.dns` file
    /// reproduces the exact selection it was saved from, not a merge with
    /// whatever happened to already be checked. A file without any server
    /// is an error and changes nothing.
    fn load(&mut self, filename: &str) {
        let list = list_files::filename(filename, ".dns").and_then(|filename| list_files::load(&filename));
        let (path, contents) = match list {
            Ok(list) => list,
            Err(e) => {
                self.io_message = Some((true, e));
                return;
            }
        };

        let mut loaded = Vec::new();
        let mut bad_lines = 0u32;
        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            match DnsServer::parse_lenient(line) {
                Some(ip) => loaded.push(ip),
                None => bad_lines += 1,
            }
        }

        if loaded.is_empty() {
            self.io_message = Some((true, format!("{} contains no server addresses", path.display())));
            return;
        }

        for selected in self.selected.values_mut() {
            *selected = false;
        }
        let system = self.shared.get();
        for ip in &loaded {
            if !system.contains(ip) && !self.manual_servers.contains(ip) {
                self.manual_servers.push(*ip);
            }
            self.selected.insert(*ip, true);
        }

        self.io_message = Some((
            false,
            if bad_lines > 0 {
                format!(
                    "Loaded {} server(s) from {} ({bad_lines} line(s) ignored)",
                    loaded.len(),
                    path.display()
                )
            } else {
                format!("Loaded {} server(s) from {}", loaded.len(), path.display())
            },
        ));
        self.load_input = None;
    }

    /// The Query panel: an actual dig-like query against the servers
    /// checked above (or, with `+trace` checked, against the root hints
    /// instead - see `dns_query::trace`), with the raw response shown
    /// back rather than just resolved addresses. Polls whichever of
    /// `query_rx`/`trace_rx` is in flight once per frame, the same
    /// pattern the Ping tab's hostname resolution uses.
    fn ui_query_panel(&mut self, ui: &mut egui::Ui) {
        self.poll_query();

        ui.strong("Query");
        ui.label(
            "Sends an actual DNS query and shows the raw response. Goes to every server \
             checked above, unless +trace is checked - that always starts at the root servers \
             and walks the delegation chain by hand, the same as plain `dig +trace`.",
        );
        ui.add_space(4.0);

        let busy = self.query_rx.is_some() || self.trace_rx.is_some();
        let trace = self.query_trace;

        ui.horizontal(|ui| {
            ui.label("Name:");
            let hint = if self.query_type == RecordType::PTR {
                "203.0.113.5 (or a name)"
            } else {
                "example.com"
            };
            // Stays enabled while busy, as it would lose the keyboard otherwise.
            let response = ui.add(
                egui::TextEdit::singleline(&mut self.query_input)
                    .id(egui::Id::new("dns_query_name"))
                    .desired_width(200.0)
                    .hint_text(hint),
            );
            let enter_pressed = enter_pressed_in(&response);
            if response.changed() {
                self.query_error = None;
            }

            egui::ComboBox::from_id_salt("dns_query_type")
                .selected_text(self.query_type.to_string())
                .show_ui(ui, |ui| {
                    for ty in QUERY_TYPE_CHOICES {
                        ui.selectable_value(&mut self.query_type, *ty, ty.to_string());
                    }
                });

            let query_clicked = ui.add_enabled(!busy, egui::Button::new("Query")).clicked();
            if !busy && (query_clicked || enter_pressed) {
                self.submit_query();
            }
            if busy {
                ui.spinner();
            }
        });

        ui.horizontal(|ui| {
            ui.add_enabled_ui(!trace, |ui| {
                ui.checkbox(&mut self.query_recursion_desired, "Recursion desired")
            })
                .inner
                .on_hover_text(
                    "dig's +[no]recurse (the RD bit). Always off during +trace - each hop is asked \
                 only what it itself knows.",
                );
            ui.add_enabled_ui(!trace, |ui| ui.checkbox(&mut self.query_use_tcp, "TCP"))
                .inner
                .on_hover_text(
                    "dig's +tcp - use TCP even if UDP would do. +trace always starts over UDP, \
                     retrying a hop over TCP itself if that server's reply comes back \
                     truncated.",
                );
            ui.checkbox(&mut self.query_dnssec_ok, "+dnssec").on_hover_text(
                "Sets the EDNS DO bit and shows any DNSSEC records (RRSIG/DNSKEY/...) the \
                 server includes. This only requests and displays them - it doesn't validate \
                 the signatures.",
            );
            ui.add_enabled_ui(!trace, |ui| {
                ui.checkbox(&mut self.query_checking_disabled, "+cdflag")
            })
                .inner
                .on_hover_text(
                    "Sets the CD bit, so an upstream validating resolver won't withhold an answer \
                 that fails its own DNSSEC check. Mainly useful together with +dnssec when \
                 inspecting a broken zone.",
                );
            let trace = ui.checkbox(&mut self.query_trace, "+trace").on_hover_text(
                "Starts at the root servers and follows delegations by hand, one hop at a time \
                 - ignores the servers checked above, same as plain `dig +trace`.",
            );
            if trace.changed() {
                self.query_error = None;
            }
        });

        if let Some(err) = &self.query_error {
            ui.colored_label(egui::Color32::RED, err);
        }

        ui.separator();

        egui::ScrollArea::vertical().id_salt("dns_query_results_scroll").auto_shrink(false).show(ui, |ui| {
            if let Some(question) = &self.query_question {
                ui.strong(question);
                ui.add_space(2.0);
            }
            if let Some(result) = &self.trace_result {
                render_trace_result(ui, result);
            }
            if let Some(results) = &self.query_results {
                for outcome in results {
                    render_query_outcome(ui, outcome);
                    ui.add_space(6.0);
                }
            }
        });
    }

    /// Starts (or restarts) the Query panel's current request: either a
    /// normal fan-out to every checked server, or (with `query_trace`
    /// set) a single `+trace` job that starts at the root hints instead -
    /// see `dns_query::trace` for why that ignores the checked servers
    /// entirely. A no-op while a previous job is still in flight - see
    /// `busy` in `ui_query_panel`, which already disables the button and
    /// ignores Enter for exactly that case, so this is a backstop more than
    /// something normally reachable.
    fn submit_query(&mut self) {
        if self.query_rx.is_some() || self.trace_rx.is_some() {
            return;
        }
        // The earlier results are no answer to what is asked now, also if that
        // can't be sent.
        self.query_question = None;
        self.query_results = None;
        self.trace_result = None;

        let name = self.query_input.trim().to_owned();
        if name.is_empty() {
            self.query_error = Some("Enter a name to query".to_owned());
            return;
        }
        self.query_error = None;

        let record_type = self.query_type;
        let selected_servers: Vec<DnsServer> = self.checked_servers();

        if self.query_trace {
            let question = format!("{name} {record_type} +trace");
            let (respond_to, rx) = oneshot::channel();
            let command = DnsCommand::Trace {
                name,
                record_type,
                dnssec_ok: self.query_dnssec_ok,
                // Only consulted if a referral is missing glue - see
                // `dns_query::trace`'s docs.
                fallback_servers: selected_servers,
                respond_to,
            };
            if self.tx.try_send(command).is_ok() {
                self.trace_rx = Some(rx);
                self.query_question = Some(question);
            } else {
                self.query_error = Some("Failed to queue the trace - try again".to_owned());
            }
            return;
        }

        if selected_servers.is_empty() {
            self.query_error = Some("No DNS servers selected above".to_owned());
            return;
        }

        let options = QueryOptions {
            record_type,
            use_tcp: self.query_use_tcp,
            recursion_desired: self.query_recursion_desired,
            dnssec_ok: self.query_dnssec_ok,
            checking_disabled: self.query_checking_disabled,
        };

        let question = format!("{name} {record_type}");
        let (respond_to, rx) = oneshot::channel();
        let command = DnsCommand::Query { name, servers: selected_servers, options, respond_to };
        if self.tx.try_send(command).is_ok() {
            self.query_rx = Some(rx);
            self.query_question = Some(question);
        } else {
            self.query_error = Some("Failed to queue the query - try again".to_owned());
        }
    }

    /// Checks whether the in-flight query/trace job (if any) has finished,
    /// same polling pattern as the Ping tab's `poll_dns_resolution`.
    /// Called once per frame from `ui_query_panel`.
    fn poll_query(&mut self) {
        if let Some(rx) = &mut self.query_rx {
            match rx.try_recv() {
                Ok(outcomes) => {
                    self.query_rx = None;
                    self.query_results = Some(outcomes);
                }
                Err(oneshot::error::TryRecvError::Empty) => {}
                Err(oneshot::error::TryRecvError::Closed) => {
                    self.query_rx = None;
                    self.query_error =
                        Some("The query worker went away before answering".to_owned());
                }
            }
        }
        if let Some(rx) = &mut self.trace_rx {
            match rx.try_recv() {
                Ok(outcome) => {
                    self.trace_rx = None;
                    self.trace_result = Some(outcome);
                }
                Err(oneshot::error::TryRecvError::Empty) => {}
                Err(oneshot::error::TryRecvError::Closed) => {
                    self.trace_rx = None;
                    self.query_error =
                        Some("The trace worker went away before answering".to_owned());
                }
            }
        }
    }
}

/// One server's block in the (non-trace) Query panel results: its address,
/// how long it took, and either its answer or why it doesn't have one.
fn render_query_outcome(ui: &mut egui::Ui, outcome: &QueryOutcome) {
    ui.group(|ui| {
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(outcome.server.to_string()).strong());
            ui.label(format!("{:.0} ms", outcome.elapsed.as_secs_f64() * 1000.0));
        });
        match &outcome.result {
            Ok(answer) => render_dns_answer(ui, answer),
            Err(e) => {
                ui.colored_label(egui::Color32::RED, e);
            }
        }
    });
}

/// The full `+trace` panel: every hop in order, then a note at the end if
/// the trace didn't reach a final answer on its own.
fn render_trace_result(ui: &mut egui::Ui, result: &TraceOutcome) {
    for (index, hop) in result.hops.iter().enumerate() {
        render_trace_hop(ui, index + 1, hop);
        ui.add_space(6.0);
    }
    if let Some(note) = &result.note {
        ui.colored_label(egui::Color32::from_rgb(210, 150, 60), note);
    }
}

/// One hop's block: its number, which server answered (with its
/// root-server label if it has one), how long it took, and its answer.
fn render_trace_hop(ui: &mut egui::Ui, hop_number: usize, hop: &TraceHop) {
    ui.group(|ui| {
        ui.horizontal(|ui| {
            let server_text = match &hop.server_label {
                Some(label) => format!("#{hop_number}  {label} ({})", hop.server),
                None => format!("#{hop_number}  {}", hop.server),
            };
            ui.label(egui::RichText::new(server_text).strong());
            ui.label(format!("{:.0} ms", hop.elapsed.as_secs_f64() * 1000.0));
        });
        render_dns_answer(ui, &hop.answer);
    });
}

/// Shared by a plain query outcome, a trace hop and the Ping tab's DNS pingers: the status/flags
/// line, then the answer/authority/additional sections, each record
/// already formatted dig-style by `dns_query::to_dns_answer`.
pub(super) fn render_dns_answer(ui: &mut egui::Ui, answer: &DnsAnswer) {
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(format!("status: {}", answer.response_code)).strong());
        ui.label(format!("{} bytes", answer.message_size));
        if answer.retried_over_tcp {
            ui.label("(retried over TCP - UDP reply was truncated)");
        }
    });
    ui.label(format!("flags: {}", format_flags(&answer.flags)));

    render_record_section(ui, "ANSWER", &answer.answers);
    render_record_section(ui, "AUTHORITY", &answer.authorities);
    render_record_section(ui, "ADDITIONAL", &answer.additionals);
}

/// One of the three record sections - omitted entirely when empty, same as
/// `dig` leaving a section out of its output rather than printing a "0
/// records" header for it.
fn render_record_section(ui: &mut egui::Ui, title: &str, records: &[String]) {
    if records.is_empty() {
        return;
    }
    ui.label(egui::RichText::new(title).italics());
    for line in records {
        ui.label(egui::RichText::new(line).monospace());
    }
}

/// dig's own "flags: qr rd ra ad ..." line - only the flags meaningful to
/// show on a response (the QR/opcode aren't worth a look-in on something
/// that's already known to be an answer).
fn format_flags(flags: &ResponseFlags) -> String {
    let mut parts = Vec::new();
    if flags.authoritative {
        parts.push("aa");
    }
    if flags.truncated {
        parts.push("tc");
    }
    if flags.recursion_available {
        parts.push("ra");
    }
    if flags.authenticated_data {
        parts.push("ad");
    }
    if flags.checking_disabled {
        parts.push("cd");
    }
    if parts.is_empty() {
        "-".to_owned()
    } else {
        parts.join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{ActiveTab, StatoriusApp};
    use crate::app::test_support::{ListFile, Screen, test_app};
    use std::time::Duration;

    #[test]
    fn servers_are_added_by_address_only_and_once() {
        let mut t = test_app();
        for text in ["192.0.2.53", " 192.0.2.53 ", "2001:db8::53"] {
            t.app.dns.add_input = text.to_owned();
            t.app.dns.try_add_manual_server();
            assert_eq!((t.app.dns.add_error.as_ref(), t.app.dns.add_input.as_str()), (None, ""));
        }
        assert_eq!(t.app.dns.manual_servers.len(), 2);
        t.app.dns.add_input = "dns.example".to_owned();
        t.app.dns.try_add_manual_server();
        assert!(t.app.dns.add_error.is_some());
        assert_eq!(t.app.dns.manual_servers.len(), 2);
    }

    fn selected(app: &StatoriusApp) -> Vec<String> {
        app.dns.combined_servers()
            .into_iter()
            .filter(|ip| *app.dns.selected.get(ip).unwrap_or(&true))
            .map(|ip| ip.to_string())
            .collect()
    }

    #[test]
    fn a_saved_server_list_restores_the_selection() {
        let file = ListFile::new("servers.dns");
        std::fs::write(&file.path, "192.0.2.53\r\n\nnonsense\n2001:db8::53\nfe80::1%7\n").unwrap();
        let mut t = test_app();
        t.app.dns.manual_servers.push(DnsServer::parse("192.0.2.99").unwrap()); // selected, but not in the file
        // The checkboxes, once the tab was shown.
        for ip in t.app.dns.combined_servers() {
            t.app.dns.selected.insert(ip, true);
        }
        t.app.dns.load(&file.name);
        let (is_error, message) = t.app.dns.io_message.clone().unwrap();
        assert!(!is_error && message.contains("3 server(s)") && message.contains("1 line(s) ignored"));
        assert_eq!(selected(&t.app), ["192.0.2.53", "2001:db8::53", "fe80::1%7"]);

        t.app.dns.save(&file.name, false);
        assert_eq!(t.app.dns.overwrite.as_ref(), Some(&file.name));
        assert!(std::fs::read_to_string(&file.path).unwrap().contains("nonsense"));
        t.app.dns.save(&file.name, true);
        assert_eq!(t.app.dns.overwrite, None);
        let saved = std::fs::read_to_string(&file.path).unwrap();
        assert_eq!(saved.lines().collect::<Vec<_>>(), selected(&t.app));
    }

    #[test]
    fn an_unchecked_server_stays_unchecked_when_it_comes_back() {
        let mut screen = dns_tab();
        let server = DnsServer::parse("192.0.2.53").unwrap();
        screen.app.dns.shared.set(vec![server]);
        screen.draw();
        screen.click("192.0.2.53");
        assert!(screen.app.dns.checked_servers().is_empty());
        for servers in [Vec::new(), vec![server]] {
            screen.app.dns.shared.set(servers);
            screen.draw();
        }
        assert!(screen.app.dns.checked_servers().is_empty());
        screen.click("192.0.2.53");
        assert_eq!(screen.app.dns.checked_servers(), [server]);
    }

    #[test]
    fn a_query_needs_a_name_and_a_server() {
        let mut t = test_app();
        t.app.dns.submit_query();
        assert!(t.app.dns.query_error.as_ref().unwrap().contains("name"));

        t.app.dns.query_input = " example.com ".to_owned();
        for ip in t.app.dns.combined_servers() {
            t.app.dns.selected.insert(ip, false);
        }
        t.app.dns.submit_query();
        assert!(t.app.dns.query_error.as_ref().unwrap().contains("No DNS servers"));
        assert!(t.lookups.try_recv().is_err());

        t.app.dns.add_input = "192.0.2.53".to_owned();
        t.app.dns.try_add_manual_server();
        t.app.dns.query_type = RecordType::MX;
        t.app.dns.submit_query();
        assert_eq!(t.app.dns.query_error, None);
        let Ok(DnsCommand::Query { name, servers, options, .. }) = t.lookups.try_recv() else {
            panic!("no query")
        };
        assert_eq!((name.as_str(), options.record_type), ("example.com", RecordType::MX));
        assert_eq!(servers, [DnsServer::parse("192.0.2.53").unwrap()]);
    }

    fn dns_tab() -> Screen {
        let mut t = test_app();
        t.app.active_tab = ActiveTab::Dns;
        // Not the servers of the computer the tests run on.
        t.app.dns.shared.set(Vec::new());
        Screen::new(t)
    }

    #[test]
    fn servers_are_added_checked_and_removed() {
        let mut screen = dns_tab();
        assert!(screen.shows("No DNS servers configured or added yet."));
        screen.write(0, "dns.example");
        screen.click("+");
        assert!(screen.app.dns.add_error.is_some());
        for server in ["192.0.2.53", "192.0.2.54"] {
            screen.write(0, server);
            screen.press_enter();
        }
        assert!(screen.app.dns.add_error.is_none());
        screen.click("192.0.2.53");
        assert_eq!(selected(&screen.app), ["192.0.2.54"]);
        screen.click_nth("x", 0);
        assert!(!screen.shows("192.0.2.53") && screen.shows("192.0.2.54"));
        assert_eq!(selected(&screen.app), ["192.0.2.54"]);
    }

    #[test]
    fn server_lists_are_saved_and_opened_with_the_icons() {
        let file = ListFile::new("clicked.dns");
        let mut screen = dns_tab();
        screen.write(0, "192.0.2.53");
        screen.press_enter();
        screen.click("\u{1F4BE}");
        screen.write(1, &file.name);
        screen.click("Save");
        assert_eq!(std::fs::read_to_string(&file.path).unwrap().trim(), "192.0.2.53");

        let mut screen = dns_tab();
        screen.click("\u{1F4C1}");
        screen.write(1, &file.name);
        screen.press_enter();
        assert_eq!(selected(&screen.app), ["192.0.2.53"]);
        for icon in ["\u{1F4BE}", "\u{1F4C1}"] {
            screen.click(icon);
            screen.click("Cancel");
            assert!(!screen.shows("Save as:") && !screen.shows("Open:"));
        }
    }

    #[test]
    fn a_name_can_be_typed_right_after_opening_its_field() {
        let file = ListFile::new("typed.dns");
        let mut screen = dns_tab();
        screen.write(0, "192.0.2.5");
        screen.press_enter();
        screen.type_text("192.0.2.6"); // and right after Enter
        screen.press_enter();
        for icon in ["\u{1F4BE}", "\u{1F4C1}"] {
            screen.click(icon);
            screen.type_text(&file.name);
            screen.press_enter();
            let (is_error, message) = screen.app.dns.io_message.take().unwrap();
            assert!(!is_error && message.contains("2 server(s)"), "{message}");
        }
    }

    #[test]
    fn errors_go_away_with_their_cause() {
        let mut screen = dns_tab();
        screen.click("+");
        assert!(screen.shows("Enter the IP address of a DNS server"));
        screen.write(0, "192.0.2.53");
        assert!(!screen.shows("Enter the IP address of a DNS server"));
        screen.press_enter();
        for cure in ["192.0.2.53", "+trace"] {
            screen.app.dns.selected.insert(DnsServer::parse("192.0.2.53").unwrap(), false);
            screen.write(1, "example.com");
            screen.press_enter();
            assert!(screen.shows("No DNS servers selected"));
            screen.click(cure);
            assert!(!screen.shows("No DNS servers selected"), "{cure}");
        }
    }

    fn answer(code: &str, records: &[&str]) -> DnsAnswer {
        DnsAnswer {
            response_code: code.to_owned(),
            flags: ResponseFlags {
                authoritative: true,
                truncated: false,
                recursion_available: true,
                authenticated_data: false,
                checking_disabled: false,
            },
            message_size: 77,
            retried_over_tcp: true,
            answers: records.iter().map(|r| r.to_string()).collect(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }

    #[test]
    fn a_query_shows_what_each_server_answered() {
        let mut screen = dns_tab();
        screen.write(0, "192.0.2.53");
        screen.press_enter();
        screen.click("Query");
        assert!(screen.shows("Enter a name to query"));
        screen.write(1, "example.com");
        screen.choose(0, "MX");
        for option in ["Recursion desired", "TCP", "+dnssec", "+cdflag"] {
            screen.click(option);
        }
        screen.click("Query");
        assert!(!screen.enabled("Query"));
        let Ok(DnsCommand::Query { options, respond_to, .. }) = screen.lookups.try_recv() else {
            panic!("no query")
        };
        assert_eq!(options.record_type, RecordType::MX);
        assert!(!options.recursion_desired && options.use_tcp && options.dnssec_ok && options.checking_disabled);
        let outcome = |server: &str, result| QueryOutcome {
            server: DnsServer::parse(server).unwrap(),
            elapsed: Duration::from_millis(12),
            result,
        };
        let outcomes = vec![
            outcome("192.0.2.53", Ok(answer("NOERROR", &["example.com. 60 IN MX 10 mail."]))),
            outcome("192.0.2.54", Err("no reply".to_owned())),
        ];
        assert!(respond_to.send(outcomes).is_ok());
        screen.draw();
        for text in ["status: NOERROR", "77 bytes", "flags: aa ra", "retried over TCP", "ANSWER", "MX 10 mail."] {
            assert!(screen.shows(text), "{text}: {:?}", screen.texts());
        }
        assert!(!screen.shows("AUTHORITY"), "empty sections are left out");
        assert_eq!(screen.color("no reply"), egui::Color32::RED);
        assert!(screen.enabled("Query"));

        // The worker ended without an answer.
        screen.click("Query");
        drop(screen.lookups.try_recv());
        screen.draw();
        assert!(screen.shows("went away before answering") && screen.enabled("Query"));
    }

    #[test]
    fn a_trace_shows_every_hop_and_why_it_ended() {
        let mut screen = dns_tab();
        screen.click("+trace");
        // They have no effect on a trace.
        assert!(!screen.enabled("Recursion desired") && !screen.enabled("TCP") && !screen.enabled("+cdflag"));
        screen.write(1, "example.com");
        screen.press_enter();
        let Ok(DnsCommand::Trace { name, respond_to, .. }) = screen.lookups.try_recv() else {
            panic!("no trace")
        };
        assert_eq!(name, "example.com");
        let hop = |server: &str, label: Option<&str>, answer| TraceHop {
            server: server.parse().unwrap(),
            server_label: label.map(str::to_owned),
            elapsed: Duration::from_millis(5),
            answer,
        };
        let outcome = TraceOutcome {
            hops: vec![
                hop("198.41.0.4", Some("a.root-servers.net"), answer("NOERROR", &[])),
                hop("192.0.2.1", None, answer("NXDOMAIN", &[])),
            ],
            note: Some("no server left".to_owned()),
        };
        assert!(respond_to.send(outcome).is_ok());
        screen.draw();
        for text in ["#1  a.root-servers.net (198.41.0.4)", "#2  192.0.2.1", "status: NXDOMAIN", "no server left"] {
            assert!(screen.shows(text), "{text}: {:?}", screen.texts());
        }
    }

    #[test]
    fn results_belong_to_the_question_they_name() {
        let mut screen = dns_tab();
        screen.write(0, "192.0.2.53");
        screen.press_enter();
        let ask = |screen: &mut Screen, name: &str| {
            screen.write(1, name);
            screen.press_enter();
        };
        ask(&mut screen, "nope.example");
        let Ok(DnsCommand::Query { respond_to, .. }) = screen.lookups.try_recv() else { panic!("no query") };
        let server = DnsServer::parse("192.0.2.53").unwrap();
        let result = Ok(answer("NXDOMAIN", &[]));
        assert!(respond_to.send(vec![QueryOutcome { server, elapsed: Duration::ZERO, result }]).is_ok());
        screen.write(1, "other.example");
        assert!(screen.shows("nope.example A") && screen.shows("NXDOMAIN"), "{:?}", screen.texts());

        // A trace replaces the result, and shows its own whatever is ticked by then.
        screen.click("+trace");
        ask(&mut screen, "other.example");
        screen.click("+trace");
        assert!(screen.shows("other.example A +trace") && !screen.shows("NXDOMAIN"), "{:?}", screen.texts());
        let Ok(DnsCommand::Trace { respond_to, .. }) = screen.lookups.try_recv() else { panic!("no trace") };
        assert!(respond_to.send(TraceOutcome { hops: Vec::new(), note: Some("the end".to_owned()) }).is_ok());
        screen.draw();
        assert!(screen.shows("other.example A +trace") && screen.shows("the end"));

        // Neither does an old result stay below an error.
        ask(&mut screen, "");
        assert!(screen.shows("Enter a name") && !screen.shows("the end"));
        assert!(!screen.shows("other.example A"));
    }

    #[test]
    fn all_flags_have_their_short_name() {
        let mut flags = answer("", &[]).flags;
        (flags.truncated, flags.authenticated_data, flags.checking_disabled) = (true, true, true);
        assert_eq!(format_flags(&flags), "aa tc ra ad cd");
        (flags.authoritative, flags.truncated, flags.recursion_available) = (false, false, false);
        (flags.authenticated_data, flags.checking_disabled) = (false, false);
        assert_eq!(format_flags(&flags), "-");
    }

    #[test]
    fn a_file_without_servers_leaves_the_selection_alone() {
        let file = ListFile::new("wrong.dns");
        std::fs::write(&file.path, "www.example.com\nwww.example.org\n").unwrap();
        let mut screen = dns_tab();
        screen.write(0, "192.0.2.53");
        screen.press_enter();
        screen.app.dns.load(&file.name);
        assert_eq!(selected(&screen.app), ["192.0.2.53"]);
        let (is_error, message) = screen.app.dns.io_message.clone().unwrap();
        assert!(is_error && message.contains("no server addresses"), "{message}");
    }

    #[test]
    fn a_new_server_does_not_interrupt_typing_a_name() {
        let mut screen = Screen::new(test_app());
        screen.click("DNS");
        screen.write(1, "www");
        let mut servers = screen.app.dns.shared.get();
        servers.push(std::net::IpAddr::from([192, 0, 2, 1]).into());
        screen.app.dns.shared.set(servers);
        screen.draw();
        screen.type_text(".example");
        assert_eq!(screen.app.dns.query_input, "www.example");
    }
}
