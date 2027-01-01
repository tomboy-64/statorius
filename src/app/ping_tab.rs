use std::collections::{BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use eframe::egui;
use hickory_resolver::proto::rr::RecordType;
use tokio::sync::{mpsc, oneshot};

use crate::net::dns::DnsCommand;
use crate::net::dns_ping::{DnsPingQuery, DEFAULT_DNS_NAME, DEFAULT_DNS_PORT};
use crate::net::dns_server::DnsServer;
use crate::net::http_ping::{self, HttpRequest};
use crate::net::scope;
use crate::state::{PingEntry, PingKey, PingMethod, PingRequest, SharedState, WorkerCommand, DEFAULT_ICMP_PAYLOAD_SIZE};

use super::dns_tab::QUERY_TYPE_CHOICES;
use super::widgets::{
    enter_pressed_in,
    render_cert_status, render_dns_history, render_dns_result, render_http_history, render_last_code_indicator, render_last_indicator, render_ping_average_indicator, render_since_indicator,
};
use super::list_files;

/// Entering more targets than this at once in the target box, by ranges
/// (`a.b.c.d/n`) or one by one, is
/// refused outright (with a specific error) rather than silently expanding
/// into thousands of continuous pingers from a typo'd prefix length.
const MAX_SWEEP_HOSTS: u64 = 512;

/// Port a UDP ping uses when the Port field is left empty at submit time -
/// DNS, since it's the most common thing worth a quick "is this open"
/// UDP check. TCP has no equivalent default; a fixed port there would be
/// far more likely to silently probe the wrong service than to guess
/// right, so it's left as a required field instead.
const DEFAULT_UDP_PORT: u16 = 53;

/// The largest payload that fits into an IPv4 packet, after the IP and ICMP
/// headers.
const MAX_ICMP_PAYLOAD_SIZE: usize = 65_535 - 20 - 8;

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
struct PingListLoadState {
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
    fn left(&self) -> usize {
        self.lookups.iter().filter(|(_, lookup)| !matches!(lookup, ListLookup::Done(_))).count()
    }
}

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

/// The "Method" selector for *new* targets - a UI-only concept
/// distinct from `state::PingMethod`, which is what actually gets sent once
/// this (plus whatever's in the port/size field) is resolved into one. Each
/// already-running target keeps its own `PingMethod` regardless of what this
/// is currently set to - see `PingForm::method`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PingMethodChoice {
    Icmp,
    Tcp,
    Udp,
    Http,
    Dns,
}

/// Everything entered above the list, for the *next* submission.
#[derive(Clone, PartialEq)]
struct PingForm {
    target: String,
    method: PingMethodChoice,
    /// Shared text field for the port, when `method` is TCP,
    /// UDP, HTTP or DNS - one field reused for all, since only one is ever shown
    /// at a time.
    port: String,
    /// ICMP payload size in bytes, when `method` is ICMP.
    /// Defaults to `state::DEFAULT_ICMP_PAYLOAD_SIZE` as text.
    icmp_size: String,
    /// Stop automatically after this many attempts - empty means
    /// unlimited (`PingRequest::count: None`).
    count: String,
    /// Request path for an HTTP ping - empty means `/`.
    http_path: String,
    /// SSL button of an HTTP ping.
    http_tls: bool,
    /// `Host` name for an HTTP ping to an IP address - empty sends the
    /// address. Not used when the target is a hostname, which is its own
    /// `Host`.
    http_host: String,
    /// Query of a DNS ping: name (empty means `dns_ping::DEFAULT_DNS_NAME`),
    /// record type and transport.
    dns_name: String,
    dns_type: RecordType,
    dns_use_tcp: bool,
}

impl Default for PingForm {
    fn default() -> Self {
        Self {
            target: String::new(),
            method: PingMethodChoice::Icmp,
            port: String::new(),
            icmp_size: DEFAULT_ICMP_PAYLOAD_SIZE.to_string(),
            count: String::new(),
            http_path: String::new(),
            http_tls: false,
            http_host: String::new(),
            dns_name: String::new(),
            dns_type: RecordType::A,
            dns_use_tcp: false,
        }
    }
}

impl PingForm {
    /// Builds a `PingMethod` from the Method selector and its associated
    /// port/size field, exactly as currently typed. An empty port defaults
    /// to `DEFAULT_UDP_PORT` for UDP, 80 or, with SSL, 443 for HTTP and
    /// `DEFAULT_DNS_PORT` for DNS; TCP has no such default and errors instead, same as a non-numeric payload
    /// size or port. `hostname` is the target if it is a name rather than an
    /// address; HTTP then asks for that name instead of the Host field's.
    fn method(&self, hostname: Option<&str>) -> Result<PingMethod, String> {
        match self.method {
            PingMethodChoice::Icmp => {
                let text = self.icmp_size.trim();
                let payload_size: usize = if text.is_empty() {
                    DEFAULT_ICMP_PAYLOAD_SIZE
                } else {
                    text.parse().ok().filter(|size| *size <= MAX_ICMP_PAYLOAD_SIZE).ok_or_else(|| {
                        format!("'{text}' isn't a valid ICMP payload size (0 to {MAX_ICMP_PAYLOAD_SIZE})")
                    })?
                };
                Ok(PingMethod::Icmp { payload_size })
            }
            PingMethodChoice::Tcp => {
                let text = self.port.trim();
                if text.is_empty() {
                    return Err("Enter a port, e.g. 443".to_owned());
                }
                let port: u16 = text
                    .parse()
                    .map_err(|_| format!("'{text}' isn't a valid port number"))?;
                Ok(PingMethod::Tcp { port })
            }
            PingMethodChoice::Udp => {
                let text = self.port.trim();
                let port: u16 = if text.is_empty() {
                    DEFAULT_UDP_PORT
                } else {
                    text.parse().map_err(|_| format!("'{text}' isn't a valid port number"))?
                };
                Ok(PingMethod::Udp { port })
            }
            PingMethodChoice::Http => {
                let text = self.port.trim();
                let port: u16 = if text.is_empty() {
                    http_ping::default_port(self.http_tls)
                } else {
                    text.parse().map_err(|_| format!("'{text}' isn't a valid port number"))?
                };
                let host = hostname.unwrap_or(&self.http_host);
                let request = HttpRequest::new(host, &self.http_path, self.http_tls)?;
                Ok(PingMethod::Http { port, request: Arc::new(request) })
            }
            PingMethodChoice::Dns => {
                let text = self.port.trim();
                let port: u16 = if text.is_empty() {
                    DEFAULT_DNS_PORT
                } else {
                    text.parse().map_err(|_| format!("'{text}' isn't a valid port number"))?
                };
                let query = DnsPingQuery::new(
                    &self.dns_name,
                    self.dns_type,
                    self.dns_use_tcp,
                )?;
                Ok(PingMethod::Dns { port, query: Arc::new(query) })
            }
        }
    }

    /// Parses the Count field - empty means unlimited (`None`).
    fn count(&self) -> Result<Option<u32>, String> {
        let text = self.count.trim();
        if text.is_empty() {
            return Ok(None);
        }
        let count: u32 =
            text.parse().map_err(|_| format!("'{text}' isn't a valid ping count"))?;
        if count == 0 {
            return Err("Count must be at least 1".to_owned());
        }
        Ok(Some(count))
    }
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

    /// Writes every currently-known target (running or paused - everything
    /// `snapshot()` returns), one literal IP per line, to `filename`
    /// (appending `.ips` if it doesn't already end in that) in the
    /// user's config directory (see `list_files`). Unless `overwrite` is set, a
    /// list of that name is kept and the user asked first. Always literal IPs, never
    /// hostnames - resolving is strictly a *load*-time concern, so a saved
    /// file is exactly what a fresh load of it would reproduce with zero
    /// DNS activity.
    fn save_list(&mut self, filename: &str, overwrite: bool) {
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
    fn load_list(&mut self, filename: &str) {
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
    fn poll_list_load(&mut self, servers: &[DnsServer]) {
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
            submit |= self.ui_http_fields(ui);
        }
        if self.form.method == PingMethodChoice::Dns {
            submit |= self.ui_dns_fields(ui);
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

impl PingTab {
    /// Path and Host for an HTTP ping. A hostname target already says which
    /// host to ask for, so the Host field then only displays it; for an IP
    /// address (or range) it is free to edit. Returns whether Enter was pressed.
    fn ui_http_fields(&mut self, ui: &mut egui::Ui) -> bool {
        let mut enter = false;
        ui.horizontal(|ui| {
            ui.label("Path:");
            enter |= enter_pressed_in(&ui.add(
                egui::TextEdit::singleline(&mut self.form.http_path)
                    .desired_width(180.0)
                    .hint_text("/"),
            )
                .on_hover_text("Path to request, with an optional ?query. Empty = /"));

            ui.label("Host:");
            match hostname_in(&self.form.target) {
                Some(mut name) => {
                    ui.add_enabled(
                        false,
                        egui::TextEdit::singleline(&mut name).desired_width(180.0),
                    )
                        .on_disabled_hover_text(
                            "The target is a hostname, so the server is asked for that name. To \
                             ask for another one, enter the server's IP address as target.",
                        );
                }
                None => {
                    enter |= enter_pressed_in(&ui.add(
                        egui::TextEdit::singleline(&mut self.form.http_host)
                            .desired_width(180.0)
                            .hint_text("the IP address"),
                    )
                        .on_hover_text(
                            "Name to ask the server at this IP address for (Host header), e.g. \
                             www.example.com. Needed if it serves several sites. Empty = the IP \
                             address itself.",
                        ));
                }
            }
        });
        enter
    }
}

impl PingTab {
    /// What a DNS ping asks the server for. Returns whether Enter was pressed.
    fn ui_dns_fields(&mut self, ui: &mut egui::Ui) -> bool {
        let mut enter = false;
        ui.horizontal(|ui| {
            ui.label("Ask for:");
            let hint = if self.form.dns_type == RecordType::PTR { "203.0.113.5" } else { DEFAULT_DNS_NAME };
            enter |= enter_pressed_in(&ui.add(
                egui::TextEdit::singleline(&mut self.form.dns_name)
                    .desired_width(180.0)
                    .hint_text(hint),
            )
                .on_hover_text(format!(
                    "Name to ask the target, a DNS server, for. Empty = {DEFAULT_DNS_NAME}, \
                     '.' = the root zone. With type PTR also an IP address. Every response \
                     counts, also NXDOMAIN or REFUSED - only none at all is a failure."
                )));
            egui::ComboBox::from_id_salt("ping_dns_type")
                .selected_text(self.form.dns_type.to_string())
                .show_ui(ui, |ui| {
                    for ty in QUERY_TYPE_CHOICES {
                        ui.selectable_value(&mut self.form.dns_type, *ty, ty.to_string());
                    }
                });
            ui.checkbox(&mut self.form.dns_use_tcp, "TCP").on_hover_text(
                "Query over TCP instead of UDP. UDP switches to TCP by itself for a truncated \
                 response.",
            );
        });
        enter
    }

    /// One window per HTTP or DNS pinger whose History button was pressed.
    fn ui_history_windows(&mut self, ctx: &egui::Context, entries: &[PingEntry]) {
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

/// The hostname in the target box, `None` while it is empty or holds IP
/// addresses or ranges. Only looks at the shape of the text, since it runs
/// every frame; `submit` does the real validation.
fn hostname_in(input: &str) -> Option<String> {
    let host = match http_ping::parse_url(input) {
        Some(Ok(url)) => url.host,
        Some(Err(_)) => return None,
        None => input.trim().to_owned(),
    };
    let is_address = |part: &str| {
        let base = part.split(['%', '/']).next().unwrap_or(part);
        base.trim().parse::<IpAddr>().is_ok()
    };
    let mut parts = host.split(',').map(str::trim).filter(|p| !p.is_empty()).peekable();
    parts.peek()?;
    if parts.all(is_address) { None } else { Some(host) }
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
pub(super) fn history_button<K: Ord + Clone>(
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

/// One comma-separated part of the target box, expanded into its literal
/// address(es) - a single IP, or every host address in a CIDR range.
/// Returns `None` (not `Err`) for anything that isn't IP/CIDR shaped at
/// all, since that's `submit`'s cue to fall back to DNS
/// resolution instead of treating this as a mistyped range - only a part
/// that clearly *looks* like a CIDR but is malformed or too large produces
/// an actual error, since silently trying to resolve "10.0.0.0/33" as a
/// hostname would be a worse experience than saying why it didn't work.
fn expand_target_part(part: &str) -> Option<Result<Vec<(IpAddr, u32)>, String>> {
    // A literal address, with the interface it needs if it is link-local
    // (`fe80::1%eth0`); an address that can't be used as typed is an error
    // with the reason, not a hostname to try.
    if let Some(literal) = scope::parse_literal(part) {
        return Some(literal.map(|target| vec![target]));
    }
    let (base, len) = part.split_once('/')?;
    let Ok(base_ip) = base.trim().parse::<IpAddr>() else {
        return None; // doesn't look like a CIDR after all
    };
    let Ok(prefix_len) = len.trim().parse::<u8>() else {
        return Some(Err(format!("'{part}': invalid prefix length")));
    };
    Some(expand_cidr(base_ip, prefix_len).map(|addrs| addrs.into_iter().map(|ip| (ip, 0)).collect()))
}

fn expand_cidr(base: IpAddr, prefix_len: u8) -> Result<Vec<IpAddr>, String> {
    match base {
        IpAddr::V4(v4) => expand_cidr_v4(v4, prefix_len),
        IpAddr::V6(_) => {
            Err("IPv6 CIDR sweeps aren't supported - the ranges are far too large to \
                 enumerate. Ping the addresses individually instead."
                .to_owned())
        }
    }
}

/// Expands an IPv4 CIDR range into its individual host addresses, excluding
/// the network/broadcast addresses (except for a /31, RFC 3021, where both
/// addresses are point-to-point-usable, and a /32, which is just the one
/// address).
fn expand_cidr_v4(base: Ipv4Addr, prefix_len: u8) -> Result<Vec<IpAddr>, String> {
    if prefix_len > 32 {
        return Err(format!("'/{prefix_len}' isn't a valid IPv4 prefix length"));
    }
    let host_bits = 32 - u32::from(prefix_len);
    let total_addresses: u64 = 1u64 << host_bits;
    if total_addresses > MAX_SWEEP_HOSTS {
        return Err(format!(
            "That range has too many addresses to sweep at once (limit: {MAX_SWEEP_HOSTS} \
             hosts) - use a smaller subnet, or ping specific addresses individually"
        ));
    }

    let base_u32 = u32::from(base);
    let mask = !0u32 << host_bits;
    let network = base_u32 & mask;
    let broadcast = network | !mask;

    let addrs: Vec<IpAddr> = match host_bits {
        0 => vec![IpAddr::V4(Ipv4Addr::from(network))],
        1 => (network..=broadcast).map(|a| IpAddr::V4(Ipv4Addr::from(a))).collect(),
        _ => ((network + 1)..broadcast).map(|a| IpAddr::V4(Ipv4Addr::from(a))).collect(),
    };
    Ok(addrs)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::dns_ping::{AnswerContent, DnsReply};
    use crate::net::dns_query::{DnsAnswer, ResponseFlags};
    use crate::net::tls::{CertReport, Problem};
    use crate::state::PingResult;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use crate::app::test_support::{ListFile, Screen, TestApp, test_app};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn literals_cidr_and_hostnames_are_told_apart() {
        assert_eq!(expand_target_part("10.0.0.1"), Some(Ok(vec![(ip("10.0.0.1"), 0)])));
        assert_eq!(
            expand_target_part("10.0.0.0/30"),
            Some(Ok(vec![(ip("10.0.0.1"), 0), (ip("10.0.0.2"), 0)]))
        );
        assert_eq!(expand_target_part("example.com"), None);
    }

    #[test]
    fn link_local_targets_carry_their_interface() {
        assert_eq!(expand_target_part("fe80::1%3"), Some(Ok(vec![(ip("fe80::1"), 3)])));
        let err = expand_target_part("fe80::1").unwrap().unwrap_err();
        assert!(err.contains("needs an interface"), "{err}");
        assert!(expand_target_part("2001:db8::1%3").unwrap().is_err());
    }

    #[test]
    fn the_host_field_follows_the_target() {
        for address in ["", " ", "10.0.0.1", "10.0.0.1, ::1", "10.0.0.0/24", "fe80::1%eth0", "http://10.0.0.1:81/x"] {
            assert_eq!(hostname_in(address), None, "{address:?}");
        }
        assert_eq!(hostname_in(" example.com ").as_deref(), Some("example.com"));
        assert_eq!(hostname_in("http://example.com/x").as_deref(), Some("example.com"));
    }

    #[test]
    fn ipv6_ranges_are_refused() {
        assert!(expand_target_part("2001:db8::/64").unwrap().is_err());
    }

    /// Starts requested so far, as `address method`.
    fn started(t: &mut TestApp) -> Vec<String> {
        let mut starts = Vec::new();
        while let Ok(command) = t.pings.try_recv() {
            let WorkerCommand::Start(r) = command else { panic!("{command:?}") };
            starts.push(format!("{} {}", scope::format_target(r.target, r.scope), r.method.label()));
        }
        starts
    }

    #[test]
    fn ranges_are_expanded_to_their_hosts() {
        let hosts = |s: &str| expand_target_part(s).unwrap().map(|a| a.len());
        assert_eq!(hosts("10.0.0.77/24"), Ok(254));
        assert_eq!(hosts("10.0.0.0/23"), Ok(510));
        assert_eq!(hosts("10.0.0.0/31"), Ok(2));
        assert_eq!(hosts("10.0.0.5/32"), Ok(1));
        assert_eq!(hosts("255.255.255.255/32"), Ok(1));
        for refused in ["10.0.0.0/22", "0.0.0.0/0", "10.0.0.0/33", "10.0.0.0/x", "10.0.0.0/"] {
            assert!(hosts(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_large_sweep_is_queued_completely() {
        let mut t = test_app();
        t.app.ping.form.target = "10.0.0.0/23, 192.0.2.1".to_owned();
        t.app.ping.submit(&[]);
        assert_eq!(t.app.ping.error, None);
        assert_eq!(started(&mut t).len(), 511);
    }

    #[test]
    fn the_sweep_limit_holds_for_all_ranges_together() {
        let mut t = test_app();
        t.app.ping.form.target = "10.0.0.0/23, 10.0.2.0/23".to_owned();
        t.app.ping.submit(&[]);
        assert!(t.app.ping.error.as_ref().unwrap().contains("1020 addresses"), "{:?}", t.app.ping.error);
        assert!(started(&mut t).is_empty());
    }

    #[test]
    fn the_fields_decide_the_method() {
        use PingMethodChoice::*;
        let mut t = test_app();
        t.app.ping.form.target = "192.0.2.1".to_owned();
        for (choice, port, expected) in [
            (Icmp, "ignored", Ok("ICMP")),
            (Tcp, "", Err("Enter a port")),
            (Tcp, " 443 ", Ok("TCP/443")),
            (Tcp, "65536", Err("port")),
            (Udp, "5000", Ok("UDP/5000")),
            (Udp, "-1", Err("port")),
            (Http, "", Ok("HTTP/80")),
            (Http, "8080", Ok("HTTP/8080")),
            (Dns, "", Ok("DNS/53")),
            (Dns, "x", Err("port")),
        ] {
            t.app.ping.form.method = choice;
            t.app.ping.form.port = port.to_owned();
            t.app.ping.submit(&[]);
            match expected {
                Ok(label) => {
                    assert_eq!(t.app.ping.error, None);
                    assert_eq!(started(&mut t), [format!("192.0.2.1 {label}")]);
                }
                Err(text) => {
                    assert!(t.app.ping.error.as_ref().unwrap().contains(text), "{:?}", t.app.ping.error);
                    assert!(started(&mut t).is_empty());
                }
            }
        }
        t.app.ping.form.method = Icmp;
        for bad in ["big", "-1", "65508", "18446744073709551615"] {
            t.app.ping.form.icmp_size = bad.to_owned();
            assert!(t.app.ping.form.method(None).is_err(), "{bad}");
        }
        t.app.ping.form.icmp_size = "65507".to_owned();
        assert_eq!(t.app.ping.form.method(None), Ok(PingMethod::Icmp { payload_size: 65_507 }));
        t.app.ping.form.icmp_size = String::new();
        assert_eq!(
            t.app.ping.form.method(None),
            Ok(PingMethod::Icmp { payload_size: DEFAULT_ICMP_PAYLOAD_SIZE })
        );
    }

    #[test]
    fn a_pasted_https_url_fills_the_fields() {
        let mut t = test_app();
        t.app.ping.form.method = PingMethodChoice::Http;
        t.app.ping.form.target = "https://192.0.2.1:8443/status".to_owned();
        t.app.ping.submit(&[]);
        assert_eq!(t.app.ping.form.target, "192.0.2.1");
        assert_eq!((t.app.ping.form.port.as_str(), t.app.ping.form.http_tls), ("8443", true));
        assert_eq!(t.app.ping.form.http_path, "/status");
        assert_eq!(started(&mut t), ["192.0.2.1 HTTPS/8443"]);
    }

    #[test]
    fn a_pasted_url_replaces_the_host_field() {
        let mut t = test_app();
        t.app.ping.form.method = PingMethodChoice::Http;
        t.app.ping.form.http_host = "old.example".to_owned();
        t.app.ping.form.target = "http://192.0.2.1/status".to_owned();
        t.app.ping.submit(&[]);
        let Ok(WorkerCommand::Start(started)) = t.pings.try_recv() else { panic!("not started") };
        let PingMethod::Http { port, request } = started.method else { panic!("not HTTP") };
        assert_eq!(request.url(started.target, port), "http://192.0.2.1/status");
        assert_eq!(t.app.ping.form.http_host, "");
    }

    #[test]
    fn the_count_is_empty_or_positive() {
        let mut t = test_app();
        for (text, count) in [("", Some(None)), (" 3 ", Some(Some(3))), ("0", None), ("-1", None), ("x", None)] {
            t.app.ping.form.count = text.to_owned();
            assert_eq!(t.app.ping.form.count().ok(), count, "{text:?}");
        }
    }

    /// Submits a hostname and answers its lookup.
    fn resolve(t: &mut TestApp, answer: Result<Vec<IpAddr>, String>) {
        t.app.ping.form.target = "example.com".to_owned();
        t.app.ping.submit(&[]);
        let Ok(DnsCommand::Resolve { name, respond_to, .. }) = t.lookups.try_recv() else {
            panic!("no lookup")
        };
        assert_eq!(name, "example.com");
        respond_to.send(answer).unwrap();
        t.app.ping.poll_lookups();
    }

    #[test]
    fn a_hostname_is_pinged_once_resolved() {
        let addresses = vec![ip("2001:db8::1"), ip("192.0.2.1"), ip("192.0.2.2")];
        let mut t = test_app();
        resolve(&mut t, Ok(addresses.clone()));
        assert_eq!(started(&mut t), ["2001:db8::1 ICMP", "192.0.2.1 ICMP", "192.0.2.2 ICMP"]);

        t.app.ping.form.method = PingMethodChoice::Tcp;
        t.app.ping.form.port = "22".to_owned();
        resolve(&mut t, Ok(addresses));
        assert_eq!(started(&mut t), ["192.0.2.1 TCP/22"]);

        resolve(&mut t, Err("NXDOMAIN".to_owned()));
        assert!(started(&mut t).is_empty());
        assert_eq!(t.app.ping.failed_lookup, Some(("example.com".to_owned(), "NXDOMAIN".to_owned())));
    }

    #[test]
    fn a_saved_target_list_loads_the_same_addresses() {
        let file = ListFile::new("targets.ips");
        let mut t = test_app();
        let icmp = PingMethod::Icmp { payload_size: 56 };
        for (target, method) in [
            ("192.0.2.1", icmp.clone()),
            ("192.0.2.1", PingMethod::Tcp { port: 22 }), // one line per address
            ("2001:db8::1", icmp),
        ] {
            t.app.ping.state.ensure_target(ip(target), 0, method, None, Some("name".to_owned()));
        }
        // The extension is added.
        t.app.ping.save_list(file.name.trim_end_matches(".ips"), false);
        assert!(!t.app.ping.list_message.as_ref().unwrap().0, "{:?}", t.app.ping.list_message);

        let mut t = test_app();
        t.app.ping.load_list(&file.name);
        t.app.ping.poll_list_load(&[]);
        assert_eq!(started(&mut t), ["192.0.2.1 ICMP", "2001:db8::1 ICMP"]);
        assert_eq!(t.app.ping.list_errors, None);
    }

    #[test]
    fn a_loaded_list_resolves_names_and_reports_bad_lines() {
        let file = ListFile::new("mixed.ips");
        std::fs::write(&file.path, "good.example\r\n\r\n  192.0.2.1  \nfe80::1\nbad.example\n").unwrap();
        let mut t = test_app();
        t.app.ping.load_list(&file.name);
        t.app.ping.poll_list_load(&[]);
        for (expected, answer) in
            [("good.example", Ok(vec![ip("192.0.2.9")])), ("bad.example", Err("NXDOMAIN".to_owned()))]
        {
            t.app.ping.poll_list_load(&[]);
            let Ok(DnsCommand::Resolve { name, respond_to, .. }) = t.lookups.try_recv() else {
                panic!("no lookup")
            };
            assert_eq!(name, expected);
            assert!(started(&mut t).is_empty(), "started before the list was complete");
            respond_to.send(answer).unwrap();
        }
        t.app.ping.poll_list_load(&[]);
        assert_eq!(started(&mut t), ["192.0.2.1 ICMP", "192.0.2.9 ICMP"]);
        let errors = t.app.ping.list_errors.unwrap();
        assert_eq!(errors.len(), 2);
        assert!(errors[0].starts_with("fe80::1: ") && errors[1] == "bad.example: NXDOMAIN", "{errors:?}");
    }

    #[test]
    fn names_are_looked_up_on_every_checked_server() {
        let mut t = test_app();
        let (system, unchecked, added) = (ip("192.0.2.1").into(), ip("192.0.2.2").into(), ip("192.0.2.3").into());
        t.app.dns.shared.set(vec![system, unchecked]);
        t.app.dns.selected.insert(unchecked, false);
        t.app.dns.manual_servers.push(added);
        let mut screen = Screen::new(t);
        screen.write(0, "example.com");
        screen.press_enter();
        let file = ListFile::new("lookup.ips");
        std::fs::write(&file.path, "example.org\n").unwrap();
        screen.app.ping.load_list(&file.name);
        screen.draw();
        for expected in ["example.com", "example.org"] {
            let Ok(DnsCommand::Resolve { name, servers, .. }) = screen.lookups.try_recv() else { panic!("no lookup") };
            assert_eq!((name.as_str(), servers), (expected, vec![system, added]));
        }
    }

    #[test]
    fn lookups_start_their_pings_on_any_tab() {
        let mut screen = Screen::new(test_app());
        screen.write(0, "example.com");
        screen.press_enter();
        let file = ListFile::new("tabs.ips");
        std::fs::write(&file.path, "example.org\n").unwrap();
        screen.app.ping.load_list(&file.name);
        screen.click("About");
        for address in ["192.0.2.1", "192.0.2.2"] {
            let Ok(DnsCommand::Resolve { respond_to, .. }) = screen.lookups.try_recv() else { panic!("no lookup") };
            respond_to.send(Ok(vec![ip(address)])).unwrap();
        }
        screen.draw();
        assert_eq!(started(&mut screen), ["192.0.2.1 ICMP", "192.0.2.2 ICMP"]);
    }

    #[test]
    fn several_targets_that_are_not_all_addresses_say_what_is_wrong() {
        let mut t = test_app();
        for (text, expected) in [
            ("192.0.2.1, web.example", "Enter 'web.example' on its own"),
            ("192.0.2.1 192.0.2.2", "commas"),
        ] {
            t.app.ping.form.target = text.to_owned();
            t.app.ping.submit(&[]);
            assert!(t.app.ping.error.as_ref().unwrap().contains(expected), "{:?}", t.app.ping.error);
            assert!(started(&mut t).is_empty() && t.lookups.try_recv().is_err());
        }
    }

    #[test]
    fn errors_go_away_with_their_cause() {
        let mut screen = Screen::new(test_app());
        screen.write(0, "192.0.2.1");
        screen.choose(0, "TCP");
        screen.press_enter();
        screen.write(0, "192.0.2.1");
        screen.press_enter();
        assert!(screen.shows("Enter a port"));
        screen.choose(0, "UDP");
        assert!(!screen.shows("Enter a port"));
        screen.click("\u{1F4C1}");
        screen.type_text("test-there-is-no-such-list");
        screen.press_enter();
        assert!(screen.shows("Failed to open"));
        screen.click("Cancel");
        assert!(!screen.shows("Failed to open"));
    }

    #[test]
    fn a_slow_lookup_holds_up_nothing() {
        let mut screen = Screen::new(test_app());
        for name in ["slow.example", "slow.example", "other.example"] {
            screen.write(0, name);
            screen.press_enter();
        }
        screen.write(0, "192.0.2.1");
        screen.press_enter();
        assert_eq!(started(&mut screen), ["192.0.2.1 ICMP"]);
        let mut lookups = Vec::new();
        while let Ok(DnsCommand::Resolve { name, respond_to, .. }) = screen.lookups.try_recv() {
            lookups.push((name, respond_to));
        }
        assert_eq!(lookups.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(), ["slow.example", "other.example"]);
        assert!(screen.shows("resolving"));
        let (_, other) = lookups.pop().unwrap();
        other.send(Ok(vec![ip("192.0.2.2")])).unwrap();
        screen.draw();
        assert_eq!(started(&mut screen), ["192.0.2.2 ICMP"]);
        // The failure is shown although something else has been typed.
        let (_, slow) = lookups.pop().unwrap();
        slow.send(Err("request timed out".to_owned())).unwrap();
        screen.draw();
        assert!(screen.shows("slow.example: request timed out") && !screen.shows("resolving"));
        assert_ne!(screen.color("192.0.2.1"), egui::Color32::RED);
        screen.press_enter();
        assert!(!screen.shows("request timed out"));
    }

    #[test]
    fn a_failed_lookup_is_shown_despite_spaces_around_the_name() {
        let mut screen = Screen::new(test_app());
        screen.write(0, " nowhere.example ");
        screen.press_enter();
        let Ok(DnsCommand::Resolve { respond_to, .. }) = screen.lookups.try_recv() else { panic!("no lookup") };
        respond_to.send(Err("NXDOMAIN".to_owned())).unwrap();
        screen.draw();
        assert_eq!(screen.color("nowhere.example"), egui::Color32::RED);
        screen.write(0, "other.example");
        assert_ne!(screen.color("other.example"), egui::Color32::RED);
    }

    #[test]
    fn a_list_opened_while_another_one_loads_waits_for_it() {
        let mut t = test_app();
        let files = ["first.ips", "second.ips"].map(ListFile::new);
        std::fs::write(&files[0].path, "good.example\n192.0.2.1\nfe80::1\n").unwrap();
        std::fs::write(&files[1].path, "192.0.2.2\nfe80::2\n").unwrap();
        t.app.ping.load_list(&files[0].name);
        t.app.ping.poll_list_load(&[]);
        t.app.ping.load_list(&files[1].name);
        t.app.ping.poll_list_load(&[]);
        let Ok(DnsCommand::Resolve { respond_to, .. }) = t.lookups.try_recv() else { panic!("no lookup") };
        respond_to.send(Ok(vec![ip("192.0.2.9")])).unwrap();
        for _ in 0..3 {
            t.app.ping.poll_list_load(&[]);
        }
        assert_eq!(started(&mut t), ["192.0.2.1 ICMP", "192.0.2.9 ICMP", "192.0.2.2 ICMP"]);
        assert_eq!(t.app.ping.list_errors.unwrap().len(), 2);
    }

    /// The channel of the test takes 8 lookups, that of the program as many as
    /// run at the same time.
    #[test]
    fn a_list_looks_up_several_names_at_once() {
        let file = ListFile::new("many.ips");
        let names: Vec<String> = (0..20).map(|n| format!("{n}.example\n")).collect();
        std::fs::write(&file.path, names.concat()).unwrap();
        let mut t = test_app();
        t.app.ping.load_list(&file.name);
        let mut lookups = Vec::new();
        for expected in [8, 16, 16] {
            t.app.ping.poll_list_load(&[]);
            while let Ok(DnsCommand::Resolve { respond_to, .. }) = t.lookups.try_recv() {
                lookups.push(respond_to);
            }
            assert_eq!(lookups.len(), expected);
        }
        // The answers come in any order, a slow one holds up no other lookup.
        let answer = |n: usize, respond_to: oneshot::Sender<_>| {
            respond_to.send(Ok(vec![ip(&format!("192.0.2.{n}"))])).unwrap();
        };
        let first = lookups.remove(0);
        for (n, lookup) in lookups.drain(..).enumerate().rev() {
            answer(n + 1, lookup);
        }
        t.app.ping.poll_list_load(&[]);
        for n in 16..20 {
            let Ok(DnsCommand::Resolve { respond_to, .. }) = t.lookups.try_recv() else { panic!("no lookup") };
            answer(n, respond_to);
        }
        t.app.ping.poll_list_load(&[]);
        assert!(started(&mut t).is_empty(), "started before the list was complete");
        answer(0, first);
        t.app.ping.poll_list_load(&[]);
        assert_eq!(started(&mut t), (0..20).map(|n| format!("192.0.2.{n} ICMP")).collect::<Vec<_>>());
        assert_eq!(t.app.ping.list_errors, None);
    }

    #[test]
    fn an_empty_target_list_is_not_saved() {
        let file = ListFile::new("empty.ips");
        let mut t = test_app();
        t.app.ping.save_list(&file.name, true);
        assert!(t.app.ping.list_message.unwrap().1.contains("no targets"));
        assert!(!file.path.exists());
    }

    #[test]
    fn a_missing_list_is_an_error() {
        let mut t = test_app();
        t.app.ping.load_list("test-there-is-no-such-list");
        assert!(t.app.ping.list_message.unwrap().0);
        assert!(t.app.ping.list_loads.is_empty());
    }

    #[test]
    fn ssl_is_struck_out_while_it_is_off() {
        let mut screen = Screen::new(test_app());
        screen.choose(0, "HTTP");
        for on in [false, true, false] {
            assert_eq!((screen.app.ping.form.http_tls, screen.is_struck_out("SSL")), (on, !on));
            screen.click("SSL");
        }
    }

    #[test]
    fn a_long_url_leaves_the_buttons_in_the_window() {
        let mut screen = Screen::new(test_app());
        let request = HttpRequest::new("www.example.com", &"long/".repeat(200), false).unwrap();
        let method = PingMethod::Http { port: 80, request: Arc::new(request) };
        let key = method.key(ip("192.0.2.1"), 0);
        screen.app.ping.state.ensure_target(ip("192.0.2.1"), 0, method, None, None);
        screen.draw();
        screen.click("History");
        assert!(screen.app.ping.history_open.contains(&key));
    }

    #[test]
    fn the_field_keeps_the_keyboard_after_enter() {
        let mut screen = Screen::new(test_app());
        screen.write(0, "192.0.2.1");
        screen.press_enter();
        screen.type_text("0");
        screen.press_enter();
        assert_eq!(started(&mut screen), ["192.0.2.1 ICMP", "192.0.2.10 ICMP"]);
    }

    #[test]
    fn enter_starts_the_ping_from_every_field() {
        for (method, fields) in [
            ("ICMP", &["192.0.2.1", "100", "3"][..]),
            ("TCP", &["192.0.2.1", "443", "3"]),
            ("UDP", &["192.0.2.1", "53", "3"]),
            ("HTTP", &["192.0.2.1", "8080", "3", "/path", "example.com"]),
            ("DNS", &["192.0.2.1", "53", "3", "example.com"]),
        ] {
            let mut screen = Screen::new(test_app());
            if method != "ICMP" {
                screen.choose(0, method);
            }
            // Without a target it says so.
            screen.write(1, fields[1]);
            screen.press_enter();
            assert!(screen.shows("Enter a target") && started(&mut screen).is_empty(), "{method}");
            for (n, text) in fields.iter().enumerate() {
                screen.write(n, text);
                assert!(started(&mut screen).is_empty(), "{method}: typing {text}");
                screen.press_enter();
                assert_eq!(started(&mut screen).len(), 1, "{method}: {text}");
            }
            assert!(!screen.shows("Enter a target"));
        }
    }

    #[test]
    fn a_target_is_entered_and_controlled_with_the_mouse() {
        let mut screen = Screen::new(test_app());
        screen.write(0, "192.0.2.1");
        screen.choose(0, "TCP");
        screen.click_nth("Ping", 1); // after the tab
        assert!(screen.shows("port") && started(&mut screen).is_empty());
        screen.write(1, "443");
        screen.write(2, "3"); // count
        screen.write(0, "192.0.2.1");
        screen.press_enter();
        assert_eq!(started(&mut screen), ["192.0.2.1 TCP/443"]);

        let method = PingMethod::Tcp { port: 443 };
        let key = method.key(ip("192.0.2.1"), 0);
        screen.app.ping.state.ensure_target(ip("192.0.2.1"), 0, method, Some(3), Some("web".to_owned()));
        screen.draw();
        assert!(screen.shows("TCP/443") && screen.shows("web") && screen.shows("0s ago*"));
        screen.click("\u{23f9}");
        assert!(matches!(screen.pings.try_recv(), Ok(WorkerCommand::Stop(k)) if k == key));
        screen.app.ping.state.set_running(&key, false);
        screen.draw();
        screen.click("\u{25b6}");
        // Resumes with everything it was started with.
        let Ok(WorkerCommand::Start(r)) = screen.pings.try_recv() else { panic!("not resumed") };
        assert_eq!((r.method.key(r.target, r.scope), r.count, r.label.as_deref()), (key.clone(), Some(3), Some("web")));
        screen.click("X");
        assert!(matches!(screen.pings.try_recv(), Ok(WorkerCommand::Delete(k)) if k == key));
    }

    #[test]
    fn the_method_decides_which_fields_are_shown() {
        let mut screen = Screen::new(test_app());
        assert!(screen.shows("Payload size:") && !screen.shows("Port:"));
        for (method, port) in [("UDP", "53"), ("DNS", "53"), ("HTTP", "80")] {
            screen.choose(0, method);
            assert!(screen.shows("Port:") && screen.shows(port), "{method}: {:?}", screen.texts());
        }
        screen.click("SSL");
        assert!(screen.app.ping.form.http_tls && screen.shows("443"));
        assert!(screen.shows("Path:") && screen.shows("the IP address"));
        // A hostname target is also the host to ask for.
        screen.write(0, "www.example.com");
        assert!(!screen.shows("the IP address"));

        screen.choose(0, "DNS");
        assert!(screen.shows("Ask for:"));
        screen.choose(1, "PTR");
        assert!(screen.app.ping.form.dns_type == RecordType::PTR && screen.shows("203.0.113.5"));
        screen.click("TCP");
        assert!(screen.app.ping.form.dns_use_tcp);
    }

    #[test]
    fn a_hostname_shows_its_lookup_and_turns_red_if_it_fails() {
        let mut screen = Screen::new(test_app());
        screen.write(0, "no.example");
        screen.press_enter();
        assert!(screen.shows("resolving"));
        let Ok(DnsCommand::Resolve { respond_to, .. }) = screen.lookups.try_recv() else { panic!("no lookup") };
        respond_to.send(Err("NXDOMAIN".to_owned())).unwrap();
        screen.draw();
        assert!(!screen.shows("resolving"));
        assert_eq!(screen.color("no.example"), egui::Color32::RED);
        assert!(screen.shows("NXDOMAIN"));
        // Another text is no failure yet.
        screen.write(0, "yes.example");
        assert_ne!(screen.color("yes.example"), egui::Color32::RED);
        assert!(!screen.shows("NXDOMAIN"));
    }

    #[test]
    fn target_lists_are_saved_and_opened_with_the_icons() {
        let file = ListFile::new("clicked.ips");
        let mut screen = Screen::new(test_app());
        let icmp = PingMethod::Icmp { payload_size: 56 };
        screen.app.ping.state.ensure_target(ip("192.0.2.1"), 0, icmp, None, None);
        screen.click("\u{1F4BE}");
        screen.write(3, "never.ips");
        screen.click("Cancel");
        assert!(!screen.shows("Save as:"));
        screen.click("\u{1F4BE}");
        screen.write(3, &file.name);
        screen.click("Save");
        assert_eq!(std::fs::read_to_string(&file.path).unwrap().trim(), "192.0.2.1");

        // An existing list is only replaced on request.
        std::fs::write(&file.path, "192.0.2.7\nfe80::1\n").unwrap();
        for overwrite in [false, true] {
            screen.click("\u{1F4BE}");
            screen.write(3, "");
            screen.click("Save");
            assert!(screen.shows("Enter a filename"));
            screen.write(3, &file.name);
            screen.click("Save");
            assert!(screen.shows("already exists."));
            assert!(std::fs::read_to_string(&file.path).unwrap().starts_with("192.0.2.7"));
            if overwrite {
                screen.click("Overwrite");
                assert_eq!(std::fs::read_to_string(&file.path).unwrap().trim(), "192.0.2.1");
            } else {
                screen.write(3, "another.ips");
            }
            assert!(!screen.shows("already exists."));
        }

        std::fs::write(&file.path, "192.0.2.7\nfe80::1\n").unwrap();
        screen.click("\u{1F4C1}");
        assert!(screen.shows("Open:"));
        screen.click("Cancel");
        assert!(!screen.shows("Open:"));
        screen.click("\u{1F4C1}");
        screen.write(3, &file.name);
        screen.press_enter();
        assert_eq!(started(&mut screen), ["192.0.2.7 ICMP"]);
        // The bad line gets a window that stays until it is closed.
        assert!(screen.shows("1 entry could not be added:") && screen.shows("fe80::1: "));
        screen.click("OK");
        assert!(!screen.shows("could not be added"));
    }

    const GREEN: egui::Color32 = egui::Color32::from_rgb(60, 170, 60);
    const RED: egui::Color32 = egui::Color32::from_rgb(210, 60, 60);
    const AMBER: egui::Color32 = egui::Color32::from_rgb(200, 160, 40);
    const RTT: Duration = Duration::from_millis(12);

    /// The list with one pinger that got these results.
    fn list_with(method: PingMethod, results: &[PingResult], cert: Option<CertReport>) -> (Screen, PingKey) {
        let screen = Screen::new(test_app());
        let key = method.key(ip("192.0.2.1"), 0);
        screen.app.ping.state.ensure_target(key.target, 0, method, None, None);
        if let Some(cert) = cert {
            screen.app.ping.state.record_certificate(&key, Arc::new(cert));
        }
        for result in results {
            screen.app.ping.state.record_result(&key, result.clone());
        }
        let mut screen = screen;
        screen.draw();
        (screen, key)
    }

    fn rejected() -> PingResult {
        PingResult::Rejected { short: "refused (RST)".to_owned(), detail: "port 9 is closed".to_owned() }
    }

    #[test]
    fn every_result_has_its_color_and_explanation() {
        let tcp = || PingMethod::Tcp { port: 9 };
        for (result, text, color, tooltip) in [
            (PingResult::Success(RTT), "12.0ms", GREEN, None),
            (PingResult::Timeout, "timeout", RED, Some("No reply within the timeout")),
            (PingResult::Silent, "no reply", AMBER, Some("open or")),
            (rejected(), "refused (RST)", RED, Some("port 9 is closed")),
            (PingResult::Error("no socket".to_owned()), "error", RED, Some("no socket")),
        ] {
            let (mut screen, _) = list_with(tcp(), &[result], None);
            assert_eq!(screen.color(text), color, "{text}");
            if let Some(tooltip) = tooltip {
                assert!(!screen.shows(tooltip));
                screen.point_at(text);
                assert!(screen.shows(tooltip), "{text}: {:?}", screen.texts());
            }
        }
    }

    #[test]
    fn the_average_sums_up_the_window_and_lists_it_on_hover() {
        let tcp = || PingMethod::Tcp { port: 9 };
        for (results, badge) in [
            (vec![PingResult::Success(Duration::from_millis(10)), PingResult::Success(Duration::from_millis(30))], "20.0ms"),
            (vec![PingResult::Silent, PingResult::Silent], "no reply"),
            (vec![PingResult::Timeout, rejected()], "rejected"),
            (vec![PingResult::Timeout, PingResult::Error("x".to_owned())], "no response"),
        ] {
            let (screen, _) = list_with(tcp(), &results, None);
            let badges = screen.texts().iter().filter(|(t, c)| t == badge && *c == egui::Color32::WHITE).count();
            assert_eq!(badges, 1, "{badge}: {:?}", screen.texts());
        }
        // One answer is enough for an average.
        let (mut screen, _) = list_with(tcp(), &[PingResult::Success(RTT), rejected()], None);
        assert_eq!(screen.color("12.0ms"), egui::Color32::WHITE);
        screen.point_at("12.0ms");
        assert!(screen.shows("Last 2 ping(s), newest first:") && screen.shows("port 9 is closed"));
    }

    const DAY: i64 = 24 * 60 * 60;

    /// Expires in half a day more than `days`.
    fn cert(fingerprint: &str, days: i64, problems: &[Problem]) -> CertReport {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        CertReport {
            fingerprint: fingerprint.to_owned(),
            subject: "CN=www.example.com".to_owned(),
            issuer: "CN=Test CA".to_owned(),
            names: (1..=7).map(|n| format!("host{n}.example.com")).collect(),
            not_before: now - 300 * DAY,
            not_after: now + days * DAY + DAY / 2,
            problems: problems.to_vec(),
            ..CertReport::default()
        }
    }

    fn https() -> PingMethod {
        PingMethod::Http { port: 443, request: Arc::new(HttpRequest::new("", "", true).unwrap()) }
    }

    fn status(code: u16) -> PingResult {
        PingResult::HttpStatus { rtt: RTT, code, line: format!("HTTP/1.1 {code} Because") }
    }

    /// Red only without a status code, amber for a certificate that needs a
    /// look, green if all is fine.
    #[test]
    fn ssl_results_have_the_agreed_colors() {
        for (result, cert, text, color, verdict, verdict_color) in [
            (status(200), cert("aa", 60, &[]), "200", GREEN, "SSL: valid, 60 days left", GREEN),
            (status(503), cert("aa", 60, &[]), "503", GREEN, "SSL: valid", GREEN),
            (status(200), cert("aa", 5, &[]), "200", AMBER, "SSL: valid, 5 days left", AMBER),
            (status(200), cert("aa", 60, &[Problem::SelfSigned, Problem::WrongName]), "200", AMBER, "SSL: self-signed, wrong name", AMBER),
            (PingResult::Timeout, cert("aa", 60, &[Problem::Expired]), "none", RED, "SSL: expired", AMBER),
        ] {
            let (mut screen, _) = list_with(https(), &[result], Some(cert));
            assert_eq!(screen.color(&format!("\u{b7} {text}")), color, "{verdict}");
            assert_eq!(screen.color(verdict), verdict_color, "{verdict}");
            // All details on hover.
            screen.point_at(verdict);
            assert!(screen.shows("CN=Test CA") && screen.shows("host5.example.com and 2 more"));
        }
        let (mut screen, _) = list_with(https(), &[status(200)], Some(cert("aa", 5, &[])));
        screen.point_at("SSL: ");
        assert!(screen.shows("Issued by an authority this computer trusts") && screen.shows("Expires soon"));
        let (mut screen, _) = list_with(https(), &[status(200)], Some(cert("aa", 60, &[Problem::Expired])));
        screen.point_at("SSL: ");
        assert!(screen.shows("The certificate's validity period is over") && !screen.shows("this computer trusts"));
        screen.point_at("\u{b7} 200");
        assert!(screen.shows("HTTP/1.1 200 Because\nSSL certificate: expired"));
    }

    #[test]
    fn the_http_history_shows_codes_and_certificates() {
        let results = [status(200), status(200), status(503), rejected()];
        let (mut screen, key) = list_with(https(), &results, Some(cert("AA:AA:AA:AA:AA", 60, &[])));
        let renewed = cert("BB:BB:BB:BB:BB", 90, &[Problem::UnknownIssuer]);
        screen.app.ping.state.record_certificate(&key, Arc::new(renewed));
        screen.draw();
        screen.click("History (2 codes, 2 certificates)");
        assert!(screen.shows("4 requests, 3 answered, 1 without a status code"));
        assert!(screen.shows("Timeline, newest first") && screen.shows("Reason"));
        assert_eq!(screen.color("503"), GREEN);
        screen.click("SSL certificates (2)");
        assert!(!screen.shows("Reason") && screen.shows("Issued to"));
        // The history is newest first, the outcomes are in order of appearance.
        assert!(screen.shows("AA:AA:AA:AA\u{2026}") && screen.shows("BB:BB:BB:BB\u{2026}"));
        assert_eq!(screen.color("unknown issuer"), AMBER);
        screen.click("HTTP codes (2)");
        assert!(screen.shows("Reason"));
        // The same button closes it.
        screen.click("History (2 codes, 2 certificates)");
        assert!(!screen.shows("Timeline"));
        // A deleted pinger takes its window along.
        screen.click("History (2 codes, 2 certificates)");
        screen.app.ping.state.remove(&key);
        screen.draw();
        assert!(!screen.shows("Timeline") && screen.app.ping.history_open.is_empty());
    }

    fn reply(code: u16, records: &[&str], copies: u32, details: bool) -> DnsReply {
        let records: Vec<String> = records.iter().map(|r| r.to_string()).collect();
        let details = details.then(|| DnsAnswer {
            response_code: "NOERROR".to_owned(),
            flags: ResponseFlags {
                authoritative: false,
                truncated: false,
                recursion_available: true,
                authenticated_data: false,
                checking_disabled: false,
            },
            message_size: 61,
            retried_over_tcp: false,
            answers: records.clone(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        });
        DnsReply { rtt: RTT, copies, content: AnswerContent { code, records }, details }
    }

    fn dns() -> PingMethod {
        let query = DnsPingQuery::new("example.com", RecordType::A, false).unwrap();
        PingMethod::Dns { port: 53, query: Arc::new(query) }
    }

    #[test]
    fn contradicting_dns_answers_stand_out() {
        let replies = vec![reply(0, &["192.0.2.80"], 2, true), reply(3, &[], 1, false)];
        let (mut screen, _) = list_with(dns(), &[PingResult::Dns(Arc::new(replies))], None);
        assert_eq!(screen.color("NOERROR/NXDOMAIN"), GREEN);
        assert!(screen.shows("192.0.2.80 | no records"), "{:?}", screen.texts());
        assert_eq!(screen.color("2 different answers"), AMBER);
        screen.point_at("NOERROR/NXDOMAIN");
        for text in ["(received 2 times)", "61 bytes", "status: NXDOMAIN", "could not be decoded"] {
            assert!(screen.shows(text), "{text}: {:?}", screen.texts());
        }
    }

    #[test]
    fn the_dns_history_shows_answers_and_outages() {
        let answer = |r: &str| PingResult::Dns(Arc::new(vec![reply(0, &[r], 1, true)]));
        let results = [answer("192.0.2.80"), answer("192.0.2.81"), PingResult::Timeout];
        let (mut screen, _) = list_with(dns(), &results, None);
        // Without an answer there is no code: "timeout · none".
        assert_eq!(screen.color("\u{b7} none"), RED);
        screen.click("History (2 answers)");
        assert!(screen.shows("3 queries, 2 answered, 1 without a DNS response"), "{:?}", screen.texts());
        for text in ["192.0.2.80", "192.0.2.81"] {
            let lines = screen.texts().iter().filter(|(t, _)| t == text).count();
            assert_eq!(lines, 2, "{text} once as a result and once in the timeline");
        }
        assert_eq!(screen.color("timeout"), RED);
    }

    #[test]
    fn a_failed_lookup_does_not_interrupt_typing_a_file_name() {
        let mut screen = Screen::new(test_app());
        screen.write(0, "slow.example");
        screen.press_enter();
        let Ok(DnsCommand::Resolve { respond_to, .. }) = screen.lookups.try_recv() else { panic!("no lookup") };
        screen.click("\u{1F4BE}");
        screen.type_text("my");
        assert!(respond_to.send(Err("no answer".to_owned())).is_ok());
        screen.draw();
        screen.type_text("list");
        assert_eq!(screen.app.ping.list_save_input.as_deref(), Some("mylist"));
    }

    /// The list is narrower than the window.
    #[test]
    fn the_mouse_wheel_scrolls_the_list_wherever_it_points_below_the_form() {
        let mut screen = Screen::new(test_app());
        for n in 1..100 {
            screen.app.ping.state.ensure_target(ip(&format!("192.0.2.{n}")), 0, PingMethod::Tcp { port: 22 }, None, None);
        }
        screen.draw();
        let first_row = |screen: &Screen| screen.texts().iter().any(|(text, _)| text == "192.0.2.1");
        assert!(first_row(&screen));
        screen.scroll_down_at(1500.0, 900.0);
        assert!(!first_row(&screen), "not scrolled");
    }
}
