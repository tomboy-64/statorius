//! Saving and opening the targets as `.ips` files.

use std::net::IpAddr;
use std::path::PathBuf;

use tokio::sync::{mpsc, oneshot};

use crate::app::list_files;
use crate::net::dns::DnsCommand;
use crate::net::dns_server::DnsServer;
use crate::net::scope;
use crate::state::{DEFAULT_ICMP_PAYLOAD_SIZE, PingMethod, PingRequest, WorkerCommand};

use super::PingTab;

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
pub(super) struct PingListLoadState {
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
    /// The addresses, or the resolver's own error message (or the specific
    /// local failure) - never invented here, per the request that these be
    /// accurate rather than generic.
    Done(Result<Vec<IpAddr>, String>),
}

impl PingListLoadState {
    /// How many hostnames have no result yet.
    pub(super) fn left(&self) -> usize {
        self.lookups.iter().filter(|(_, lookup)| !matches!(lookup, ListLookup::Done(_))).count()
    }
}

impl PingTab {
    /// Writes every currently-known target (running or paused - everything
    /// `snapshot()` returns), one literal IP per line, to `filename`
    /// (appending `.ips` if it doesn't already end in that) in the
    /// user's config directory (see `list_files`). Unless `overwrite` is set, a
    /// list of that name is kept and the user asked first. Always literal IPs, never
    /// hostnames - resolving is strictly a *load*-time concern, so a saved
    /// file is exactly what a fresh load of it would reproduce with zero
    /// DNS activity.
    pub(super) fn save_list(&mut self, filename: &str, overwrite: bool) {
        self.list_overwrite = None;
        let filename = match list_files::filename(filename, ".ips") {
            Ok(filename) => filename,
            Err(e) => {
                self.list_message = Some((true, e));
                return;
            }
        };
        // One line per address (with its `%interface` if scoped), even if
        // it runs several pingers.
        let targets: Vec<String> = self
            .state
            .snapshot()
            .into_iter()
            .map(|e| ((e.target, e.scope), e.target_text))
            .collect::<std::collections::BTreeMap<_, _>>()
            .into_values()
            .collect();
        if targets.is_empty() {
            self.list_message = Some((true, "There are no targets to save".to_owned()));
            return;
        }
        if !overwrite && list_files::exists(&filename) {
            self.list_message = None;
            self.list_overwrite = Some(filename);
            return;
        }
        let contents = targets.join(NATIVE_NEWLINE);

        match list_files::save(&filename, &contents) {
            Ok(path) => {
                self.list_message = Some((
                    false,
                    format!("Saved {} target(s) to {}", targets.len(), path.display()),
                ));
                self.list_save_input = None;
            }
            Err(e) => self.list_message = Some((true, e)),
        }
    }

    /// Reads `filename` (appending `.ips` if needed) and kicks off loading
    /// it: every line that parses as a literal IPv4/IPv6 address is used as
    /// is, and everything else is queued to be resolved as a hostname (both
    /// A and AAAA - see `net::dns::resolve`) by `poll_list_load` over
    /// the following frames. Nothing is actually started as a ping target
    /// yet - that only happens once every hostname has its result,
    /// so a file of several hostnames doesn't start pinging some of them
    /// noticeably before others.
    pub(super) fn load_list(&mut self, filename: &str) {
        let list = list_files::filename(filename, ".ips").and_then(|filename| list_files::load(&filename));
        let (path, contents) = match list {
            Ok(list) => list,
            Err(e) => {
                self.list_message = Some((true, e));
                return;
            }
        };

        let mut literals = Vec::new();
        let mut lookups = Vec::new();
        let mut errors = Vec::new();
        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            match scope::parse_literal(line) {
                Some(Ok((ip, scope))) => literals.push((ip, scope)),
                Some(Err(reason)) => errors.push(format!("{line}: {reason}")),
                None => lookups.push((line.to_owned(), ListLookup::Waiting)),
            }
        }

        self.list_load_input = None;
        self.list_message = None;
        self.list_loads.push_back(PingListLoadState {
            path,
            lookups,
            literals,
            errors,
        });
    }

    /// Drives an in-progress `.ips` load, one step per frame (a list opened
    /// meanwhile waits until this one is done): collects the replies, starts
    /// the next lookups, and - once every hostname has its result - finalizes
    /// the batch: every address (literal IPs from the file, then the
    /// hostnames' in the order of the file) is started as a ping target, and
    /// if anything failed to parse or resolve, `list_errors` is set so the
    /// error window renders with the specific reason for each.
    pub(super) fn poll_list_load(&mut self, servers: &[DnsServer]) {
        if self.list_loads.is_empty() {
            return;
        }
        let load = &mut self.list_loads[0];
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
            *lookup = match self.dns_tx.try_send(command) {
                Ok(()) => ListLookup::Running(rx),
                // The worker is busy, the next frame tries again.
                Err(mpsc::error::TrySendError::Full(_)) => break,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    ListLookup::Done(Err("DNS worker unavailable".to_owned()))
                }
            };
        }

        if load.left() == 0 {
            let load = self.list_loads.pop_front().expect("checked above");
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
            let mut failures = Vec::new();
            for (target, scope, label) in &resolved {
                let request = PingRequest {
                    target: *target,
                    scope: *scope,
                    method: PingMethod::Icmp { payload_size: DEFAULT_ICMP_PAYLOAD_SIZE },
                    count: None,
                    label: label.clone(),
                };
                if let Err(e) = self.tx.send(WorkerCommand::Start(request)) {
                    failures.push(format!("{}: {e}", scope::format_target(*target, *scope)));
                }
            }

            self.list_message = Some((
                false,
                format!(
                    "Loaded {} target(s) from {}",
                    resolved.len(),
                    load.path.display()
                ),
            ));

            errors.extend(failures);
            if !errors.is_empty() {
                self.list_errors.get_or_insert_default().extend(errors);
            }
        }
    }
}
