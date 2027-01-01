//! Saving and opening the targets as `.ips` files.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;

use eframe::egui;
use tokio::sync::{mpsc, oneshot};

use crate::app::list_files::{ListDialog, ListRequest};
use crate::net::dns::DnsCommand;
use crate::net::dns_server::DnsServer;
use crate::state::{DEFAULT_ICMP_PAYLOAD_SIZE, PingEntry, PingMethod, PingRequest, SharedState, WorkerCommand};

use super::send_starts;
use super::target::{MAX_SWEEP_HOSTS, expand_target_part};

/// Line ending used when *writing* a `.ips` file - matches the platform's
/// own convention (Notepad and friends still care on Windows). Reading
/// never needs the counterpart of this: `str::lines()` already treats a
/// trailing `\r` before `\n` as part of the line ending, so a file saved on
/// one platform loads back cleanly on the other without any special-casing
/// here.
#[cfg(windows)]
const NATIVE_NEWLINE: &str = "\r\n";
#[cfg(not(windows))]
const NATIVE_NEWLINE: &str = "\n";

/// How many hostnames of a list are looked up at the same time. That's as many
/// commands as the DNS worker's channel takes.
const MAX_LIST_LOOKUPS: usize = 16;

/// Progress of an in-flight `.ips` file load. Entries that already parse as
/// literal IPs are resolved immediately - no DNS round trip needed at all -
/// while anything else is resolved, `MAX_LIST_LOOKUPS` at a time, against the
/// same DNS servers the Ping tab's own single-hostname lookups use.
struct ListLoad {
    /// For the final summary message and the error window's title.
    path: PathBuf,
    /// Every hostname of the file, in its order.
    lookups: Vec<(String, ListLookup)>,
    /// The literal IPs read straight from the file, with their scope.
    literals: Vec<(IpAddr, u32)>,
    /// `"<entry>: <reason>"` for every line that was meant as an IP but isn't
    /// a valid one.
    errors: Vec<String>,
}

enum ListLookup {
    Waiting,
    Running(oneshot::Receiver<Result<Vec<IpAddr>, String>>),
    /// The addresses, or the resolver's own error message, or the specific
    /// local failure.
    Done(Result<Vec<IpAddr>, String>),
}

impl ListLoad {
    /// How many hostnames have no result yet.
    fn left(&self) -> usize {
        self.lookups.iter().filter(|(_, lookup)| !matches!(lookup, ListLookup::Done(_))).count()
    }
}

/// Saves and opens lists of targets.
pub(super) struct TargetLists {
    pub(super) dialog: ListDialog,
    /// The lists being loaded: the first one's hostnames are being looked up,
    /// the others wait for it - see `poll`.
    loads: VecDeque<ListLoad>,
    /// Set once a load finishes with at least one entry that was
    /// neither a valid IP nor a resolvable hostname - each already
    /// formatted as `"<entry>: <reason>"`. Drives the error window; `None`
    /// means nothing to show.
    pub(super) errors: Option<Vec<String>>,
}

impl TargetLists {
    pub(super) fn new() -> Self {
        Self { dialog: ListDialog::new(".ips", "target"), loads: VecDeque::new(), errors: None }
    }

    /// The rows for saving and opening a list, and how that goes.
    pub(super) fn ui(&mut self, ui: &mut egui::Ui, state: &SharedState) {
        match self.dialog.ui_rows(ui) {
            Some(ListRequest::Save { name, overwrite }) => self.save(&state.snapshot(), &name, overwrite),
            Some(ListRequest::Open { name }) => self.load(&name),
            None => {}
        }
        if !self.loads.is_empty() {
            let remaining: usize = self.loads.iter().map(ListLoad::left).sum();
            ui.weak(format!("loading target list\u{2026} ({remaining} left)"));
        }
        self.dialog.ui_message(ui);
    }

    /// Saves every target (running or paused), one literal IP per line.
    /// Always literal IPs, never hostnames - resolving is strictly a
    /// *load*-time concern, so a saved file is exactly what a fresh load of it
    /// would reproduce with zero DNS activity.
    pub(super) fn save(&mut self, entries: &[PingEntry], filename: &str, overwrite: bool) {
        // One line per address (with its `%interface` if scoped), even if
        // it runs several pingers.
        let targets: BTreeMap<_, _> = entries.iter().map(|e| ((e.target, e.scope), e.target_text.as_str())).collect();
        let contents = if targets.is_empty() {
            Err("There are no targets to save")
        } else {
            let lines: Vec<&str> = targets.into_values().collect();
            Ok((lines.len(), lines.join(NATIVE_NEWLINE)))
        };
        self.dialog.save(filename, overwrite, contents);
    }

    /// Reads `filename` (appending `.ips` if needed) and kicks off loading
    /// it: every line that parses as a literal IPv4/IPv6 address is used as
    /// is, a range (`a.b.c.d/n`) stands for its hosts, and everything else is queued to be resolved as a hostname (both
    /// A and AAAA - see `net::dns::resolve`) by `poll` over
    /// the following frames. Nothing is actually started as a ping target
    /// yet - that only happens once every hostname has its result,
    /// so a file of several hostnames doesn't start pinging some of them
    /// noticeably before others.
    pub(super) fn load(&mut self, filename: &str) {
        let Some((path, contents)) = self.dialog.load(filename) else { return };

        let mut literals = Vec::new();
        let mut lookups = Vec::new();
        let mut errors = Vec::new();
        let mut seen = HashSet::new();
        let mut swept = 0;
        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            match expand_target_part(line) {
                Some(Ok(addresses)) if addresses.len() > 1 && addresses.len() as u64 > MAX_SWEEP_HOSTS - swept => {
                    errors.push(format!(
                        "{line}: too many addresses, the ranges of a list can have {MAX_SWEEP_HOSTS} together"
                    ))
                }
                Some(Ok(addresses)) => {
                    if addresses.len() > 1 {
                        swept += addresses.len() as u64;
                    }
                    // A range can contain an address that is listed as well.
                    literals.extend(addresses.into_iter().filter(|address| seen.insert(*address)));
                }
                Some(Err(reason)) if reason.starts_with(&format!("'{line}'")) => errors.push(reason),
                Some(Err(reason)) => errors.push(format!("{line}: {reason}")),
                None => lookups.push((line.to_owned(), ListLookup::Waiting)),
            }
        }

        self.dialog.close();
        self.loads.push_back(ListLoad { path, lookups, literals, errors });
    }

    /// Drives an in-progress `.ips` load, one step per frame (a list opened
    /// meanwhile waits until this one is done): collects the replies, starts
    /// the next lookups, and - once every hostname has its result - finalizes
    /// the batch: every address (literal IPs from the file, then the
    /// hostnames' in the order of the file) is started as a ping target, and
    /// if anything failed to parse or resolve, `errors` is set so the
    /// error window renders with the specific reason for each.
    pub(super) fn poll(
        &mut self,
        servers: &[DnsServer],
        dns_tx: &mpsc::Sender<DnsCommand>,
        tx: &mpsc::UnboundedSender<WorkerCommand>,
    ) {
        if self.loads.is_empty() {
            return;
        }
        let load = &mut self.loads[0];
        let mut running = 0;
        for (_, lookup) in &mut load.lookups {
            let ListLookup::Running(rx) = lookup else { continue };
            match rx.try_recv() {
                Ok(outcome) => *lookup = ListLookup::Done(outcome),
                Err(oneshot::error::TryRecvError::Empty) => running += 1,
                Err(oneshot::error::TryRecvError::Closed) => {
                    *lookup = ListLookup::Done(Err("lookup channel closed unexpectedly".to_owned()));
                }
            }
        }

        let waiting = load.lookups.iter_mut().filter(|(_, lookup)| matches!(lookup, ListLookup::Waiting));
        for (name, lookup) in waiting.take(MAX_LIST_LOOKUPS - running) {
            let (respond_to, rx) = oneshot::channel();
            let command = DnsCommand::Resolve { name: name.clone(), servers: servers.to_vec(), respond_to };
            *lookup = match dns_tx.try_send(command) {
                Ok(()) => ListLookup::Running(rx),
                // The worker is busy, the next frame tries again.
                Err(mpsc::error::TrySendError::Full(_)) => break,
                Err(mpsc::error::TrySendError::Closed(_)) => ListLookup::Done(Err("DNS worker unavailable".to_owned())),
            };
        }

        if load.left() == 0 {
            let load = self.loads.pop_front().expect("checked above");
            let mut resolved: Vec<(IpAddr, u32, Option<String>)> =
                load.literals.into_iter().map(|(ip, scope)| (ip, scope, None)).collect();
            let mut errors = load.errors;
            for (name, lookup) in load.lookups {
                match lookup {
                    ListLookup::Done(Ok(addrs)) => {
                        resolved.extend(addrs.into_iter().map(|ip| (ip, 0, Some(name.clone()))));
                    }
                    ListLookup::Done(Err(reason)) => errors.push(format!("{name}: {reason}")),
                    ListLookup::Waiting | ListLookup::Running(_) => unreachable!("nothing is left"),
                }
            }
            let loaded = resolved.len();
            let request = |(target, scope, label)| PingRequest {
                target,
                scope,
                method: PingMethod::Icmp { payload_size: DEFAULT_ICMP_PAYLOAD_SIZE },
                count: None,
                label,
            };
            errors.extend(send_starts(tx, resolved.into_iter().map(request).collect()));

            self.dialog.report(false, format!("Loaded {loaded} target(s) from {}", load.path.display()));
            if !errors.is_empty() {
                self.errors.get_or_insert_default().extend(errors);
            }
        }
    }

    /// Error window: only ever shown after a file load finishes with at
    /// least one entry that was neither a valid IP nor a resolvable
    /// hostname. Non-modal (doesn't block the rest of the UI) - closing
    /// it (either the titlebar X or the OK button) just dismisses it,
    /// the successfully-resolved targets from the same load have
    /// already been started regardless.
    pub(super) fn ui_errors(&mut self, ctx: &egui::Context) {
        if let Some(errors) = self.errors.clone() {
            let mut still_open = true;
            let mut close_via_button = false;
            egui::Window::new("Some entries could not be loaded")
                .collapsible(false)
                .resizable(true)
                .default_width(420.0)
                .open(&mut still_open)
                .show(ctx, |ui| {
                    let count = errors.len();
                    ui.label(format!("{count} entr{} could not be added:", if count == 1 { "y" } else { "ies" }));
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
                self.errors = None;
            }
        }
    }
}
