use std::time::{Duration, Instant};
use eframe::egui;
use tokio::sync::{mpsc, oneshot};

use crate::net::dhcp_state::DhcpState;
use crate::net::dns::{DnsCommand, SharedDnsServers};
use crate::net::dns_server::DnsServer;
use crate::net::dns_query::{QueryOutcome, TraceOutcome};
use crate::net::l2::L2Readiness;
use crate::net::l2_ipc::L2DuplicateOutcome;
use crate::net::l2_manager::{L2Command, L2JobRequest, SharedL2Status};
use crate::net::mtu::{MtuCommand, MtuState};
use crate::net::l2_pinger::{L2PingMethod, L2PingerCommand, L2PingerState};
use crate::state::{PingKey, SharedState, WorkerCommand};
use hickory_resolver::proto::rr::RecordType;

mod about_tab;
mod dhcp_tab;
mod dns_tab;
mod interfaces_tab;
mod l2_tab;
mod list_files;
mod mtu_tab;
mod ping_tab;
mod widgets;

use l2_tab::{render_l2_checkbox, L2InputValidation};
use ping_tab::PingListLoadState;

/// Which tab is currently shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Ping,
    L2Ping,
    Dhcp,
    Interfaces,
    Dns,
    Mtu,
    About,
}

/// The Ping tab's "Method" selector for *new* targets - a UI-only concept
/// distinct from `state::PingMethod`, which is what actually gets sent once
/// this (plus whatever's in the port/size field) is resolved into one. Each
/// already-running target keeps its own `PingMethod` regardless of what this
/// is currently set to - see `ping_tab::current_ping_method`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PingMethodChoice {
    Icmp,
    Tcp,
    Udp,
    Http,
    Dns,
}

pub struct StatoriusApp {
    target_input: String,
    /// Method selector for the *next* submission from `target_input` -
    /// see `PingMethodChoice`.
    ping_method_choice: PingMethodChoice,
    /// Shared text field for the port, when `ping_method_choice` is TCP,
    /// UDP, HTTP or DNS - one field reused for all, since only one is ever shown
    /// at a time.
    ping_port_input: String,
    /// Request path for an HTTP ping - empty means `/`.
    ping_http_path_input: String,
    /// SSL button of an HTTP ping.
    ping_http_tls: bool,
    /// `Host` name for an HTTP ping to an IP address - empty sends the
    /// address. Not used when the target is a hostname, which is its own
    /// `Host`.
    ping_http_host_input: String,
    /// Query of a DNS ping: name (empty means `dns_ping::DEFAULT_DNS_NAME`),
    /// record type and transport.
    ping_dns_name_input: String,
    ping_dns_type: RecordType,
    ping_dns_use_tcp: bool,
    /// HTTP and DNS pingers whose history window is open.
    ping_history_open: std::collections::BTreeSet<PingKey>,
    /// L2 pingers whose window with the MAC addresses is open.
    l2_history_open: std::collections::BTreeSet<crate::net::l2_pinger::L2PingerKey>,
    /// ICMP payload size in bytes, when `ping_method_choice` is ICMP.
    /// Defaults to `state::DEFAULT_ICMP_PAYLOAD_SIZE` as text.
    ping_icmp_size_input: String,
    /// Stop automatically after this many attempts - empty means
    /// unlimited (`PingRequest::count: None`).
    ping_count_input: String,
    tx: mpsc::UnboundedSender<WorkerCommand>,
    state: SharedState,
    last_error: Option<String>,

    active_tab: ActiveTab,

    /// Whether L2 is possible at all as launched, and if not, whether
    /// elevation would plausibly fix it (see `net::l2`) - checked once at
    /// startup, never re-probed, never used to request privileges itself.
    l2_readiness: L2Readiness,
    /// Tells what the user did about L2 mode to the background `l2_manager_task`, which
    /// owns spawning the (possibly elevated) helper process and its IPC
    /// connection - the GUI never touches a raw socket directly.
    l2_tx: mpsc::Sender<L2Command>,
    /// The manager's live status, read fresh every frame - ground truth for
    /// what the checkbox should show, not a bool we own ourselves.
    l2_status: SharedL2Status,

    // --- L2 Pingers: add-form state ---
    /// The address the user intends to send *from* - this is what gets
    /// live-validated and duplicate-checked, not the target.
    l2_pinger_source_input: String,
    l2_pinger_target_input: String,
    l2_pinger_vlan_input: String,
    l2_pinger_timeout_input: String,
    /// Method for the *next* pairing started from the add-form - see
    /// `L2PingMethod`. Each already-running pairing keeps whatever it was
    /// started with, same relationship `ping_method_choice` has to the
    /// plain Ping tab's running targets.
    l2_pinger_method: L2PingMethod,
    /// VLANs entered so far this run, offered back as quick-select buttons.
    known_vlans: Vec<u16>,
    l2_pinger_error: Option<String>,
    /// Which (source-IP field, VLAN field) combo `l2_input_validation`
    /// currently reflects - re-validating only happens when this stops
    /// matching the live input, instead of re-checking every single frame.
    l2_input_validated_for: String,
    l2_input_validation: L2InputValidation,
    l2_input_check_rx: Option<oneshot::Receiver<L2DuplicateOutcome>>,

    // --- L2 Pingers: channels/state ---
    l2_pinger_tx: mpsc::Sender<L2PingerCommand>,
    l2_pinger_state: L2PingerState,
    /// Used directly by the add-form's live duplicate-check on whatever's
    /// currently typed - separate from `l2_pinger_tx`, which only ever
    /// controls already-added, tracked pingers.
    l2_job_tx: mpsc::Sender<L2JobRequest>,

    /// Snapshot of every network interface on the machine, for the
    /// "Interfaces" tab. Populated once at startup and on demand via its
    /// "Refresh" button - not re-queried every frame, since interface
    /// enumeration is a real (if cheap) system call and this data rarely
    /// changes mid-session.
    interfaces: Vec<interfaces_tab::Adapter>,
    interface_update: Instant,
    interfaces_open: Vec::<(bool,bool,bool)>, // (outer is open, inner is open, ip is valid)
    /// `Some` while a background `Adapter::list()` call is in
    /// flight - see `interfaces_tab::start_interfaces_refresh`. Never
    /// called directly on the UI thread.
    interfaces_refresh_rx: Option<oneshot::Receiver<Vec<interfaces_tab::Adapter>>>,

    /// Captured DHCP exchanges for the "DHCP" tab - written by
    /// `l2_manager` as they're captured, read via `.snapshot()` every
    /// frame this tab is shown. See `net::dhcp_state`.
    dhcp_state: DhcpState,
    /// Per-transaction collapsing-header open/closed state, keyed by
    /// `xid` - `egui::CollapsingHeader` needs this held outside itself to
    /// stay controllable (open-by-default-until-toggled) the same way
    /// `interfaces_open` does for the Interfaces tab.
    dhcp_open: std::collections::HashMap<(crate::net::dhcp::DhcpVersion, u32), bool>,

    /// The OS's currently-configured DNS servers, refreshed in the
    /// background every 10s - read fresh every frame for the "DNS" tab,
    /// same as `l2_status`/`dhcp_state`. See `net::dns`.
    dns_shared: SharedDnsServers,
    /// Sends one-off `DnsCommand::Resolve`/`Query`/`Trace` jobs to the
    /// background `dns_worker` task - `Resolve` is used by the Ping tab
    /// when Enter is pressed on something that isn't already a literal IP
    /// address; `Query`/`Trace` by the DNS tab's own Query panel.
    dns_tx: mpsc::Sender<DnsCommand>,
    /// Which of `dns_shared`'s servers are checked in the "DNS" tab, keyed
    /// by address so a selection survives the list being refreshed out
    /// from under it. A server not yet in this map (just discovered)
    /// defaults to checked/selected.
    dns_selected: std::collections::HashMap<DnsServer, bool>,
    /// The hostname lookups in flight for the Ping tab's target box.
    ping_lookups: Vec<ping_tab::PingLookup>,
    /// Why lookups failed whose name isn't in the target box any longer, until
    /// the next submit.
    ping_lookup_errors: Vec<String>,
    /// `Some((text, reason))` when `text` (as typed into `target_input` at the
    /// time) failed DNS resolution - the Ping tab renders `target_input` in red
    /// for exactly as long as it still equals `text`, and clears back to
    /// normal the moment the user types anything else.
    dns_failed_for: Option<(String, String)>,
    /// Servers added by hand on the DNS tab (the "+" field), on top of
    /// whatever `dns_shared` reports the OS has configured. Never touched
    /// by the 10s background refresh - only removed by the user's own "x"
    /// button, or implicitly by loading a `.dns` file that doesn't mention
    /// them.
    dns_manual_servers: Vec<DnsServer>,
    /// Live text of the DNS tab's "add a server" field.
    dns_add_input: String,
    /// Set when `dns_add_input` didn't parse as an IP address; rendered in
    /// red under the add field until that is edited.
    dns_add_error: Option<String>,
    /// `Some(filename-in-progress)` while the "save as" field is open;
    /// `None` otherwise. Only one of this and `dns_load_input` is open at a
    /// time.
    dns_save_input: Option<String>,
    /// The existing file that saving would replace, until the user has said
    /// whether to do that.
    dns_overwrite: Option<String>,
    /// `Some(filename-in-progress)` while the "open" field is open; `None`
    /// otherwise.
    dns_load_input: Option<String>,
    /// Result of the last save/load attempt, shown under the 💾/📁 row
    /// until the next one begins or is cancelled - `(is_error, message)`.
    dns_io_message: Option<(bool, String)>,

    // --- DNS tab: Query panel ---
    /// Live text of the Query panel's "name" field.
    dns_query_input: String,
    /// Selected record type in the panel's dropdown.
    dns_query_type: RecordType,
    dns_query_use_tcp: bool,
    dns_query_recursion_desired: bool,
    dns_query_dnssec_ok: bool,
    dns_query_checking_disabled: bool,
    /// dig's `+trace` - see `dns_query::trace` for what this changes about
    /// where the query actually goes.
    dns_query_trace: bool,
    /// `Some` while a plain (non-trace) query is in flight - only one of
    /// this and `dns_trace_rx` is ever `Some` at a time, same pattern as
    /// `dns_save_input`/`dns_load_input` above.
    dns_query_rx: Option<oneshot::Receiver<Vec<QueryOutcome>>>,
    /// `Some` while a `+trace` job is in flight.
    dns_trace_rx: Option<oneshot::Receiver<TraceOutcome>>,
    /// What the results below answer, or what is being asked right now, e.g.
    /// `example.com MX`.
    dns_query_question: Option<String>,
    /// The last (non-trace) query's per-server results; `None` until it has
    /// finished, and once something else is asked.
    dns_query_results: Option<Vec<QueryOutcome>>,
    /// The last completed `+trace`'s hops - same idea, for trace jobs.
    dns_trace_result: Option<TraceOutcome>,
    /// Set when the Query panel couldn't even submit a job (an empty name
    /// field, no servers checked for a non-trace query, or a full command
    /// channel) - shown in red under the option row. Per-server/per-hop
    /// failures of a job that *did* submit are shown inline with that
    /// server/hop instead, not here.
    dns_query_error: Option<String>,

    /// `Some(filename-in-progress)` while the Ping tab's "save as" field is
    /// open for the target list; `None` otherwise. Only one of this and
    /// `ping_list_load_input` is open at a time - same pattern as the DNS
    /// tab's save/load pair.
    ping_list_save_input: Option<String>,
    /// Same as `dns_overwrite`, for the target list.
    ping_list_overwrite: Option<String>,
    /// `Some(filename-in-progress)` while the Ping tab's "open" field is
    /// open for the target list; `None` otherwise.
    ping_list_load_input: Option<String>,
    /// Result of the last target-list save/load attempt, shown the same
    /// way `dns_io_message` is - `(is_error, message)`.
    ping_list_io_message: Option<(bool, String)>,
    /// The `.ips` files being loaded: the first one's hostnames are
    /// being looked up, the others wait for it - see
    /// `ping_tab::poll_ping_list_load`.
    ping_list_loads: std::collections::VecDeque<PingListLoadState>,
    /// Set once a `.ips` load finishes with at least one entry that was
    /// neither a valid IP nor a resolvable hostname - each already
    /// formatted as `"<entry>: <reason>"`. Drives the error window; `None`
    /// means nothing to show.
    ping_list_errors: Option<Vec<String>>,

    /// The input of the MTU tab.
    mtu_form: mtu_tab::MtuForm,
    mtu_tx: mpsc::UnboundedSender<MtuCommand>,
    /// The scan that runs, or the last one.
    mtu_state: MtuState,

    /// The app icon (ico/statorius-icon.png), decoded once and uploaded as
    /// a texture in `main.rs` alongside the native window icon - rendered
    /// small in the About tab. A `TextureHandle`, not a texture id, so the
    /// GPU texture stays alive for as long as this app does.
    app_icon_texture: egui::TextureHandle,

    /// The About tab's "Graphics" section: active backend, the check against
    /// what was requested, and the preferred-backend toggle - see `graphics`.
    graphics: crate::graphics::GraphicsPanel,
}

/// The channels to the background tasks and the states they write, from which
/// each tab takes what it needs. Set up in `main.rs`.
pub struct Workers {
    pub ping_tx: mpsc::UnboundedSender<WorkerCommand>,
    pub ping_state: SharedState,
    /// Whether L2 is possible at all as launched, and if not, whether
    /// elevation would plausibly fix it (see `net::l2`).
    pub l2_readiness: L2Readiness,
    pub l2_tx: mpsc::Sender<L2Command>,
    pub l2_status: SharedL2Status,
    pub l2_pinger_tx: mpsc::Sender<L2PingerCommand>,
    pub l2_pinger_state: L2PingerState,
    pub l2_job_tx: mpsc::Sender<L2JobRequest>,
    pub dhcp_state: DhcpState,
    pub dns_servers: SharedDnsServers,
    pub dns_tx: mpsc::Sender<DnsCommand>,
    pub mtu_tx: mpsc::UnboundedSender<MtuCommand>,
    pub mtu_state: MtuState,
}

impl StatoriusApp {
    pub fn new(workers: Workers, app_icon_texture: egui::TextureHandle, graphics: crate::graphics::GraphicsPanel) -> Self {
        Self {
            target_input: String::new(),
            ping_method_choice: PingMethodChoice::Icmp,
            ping_port_input: String::new(),
            ping_http_path_input: String::new(),
            ping_http_tls: false,
            ping_http_host_input: String::new(),
            ping_dns_name_input: String::new(),
            ping_dns_type: RecordType::A,
            ping_dns_use_tcp: false,
            ping_history_open: std::collections::BTreeSet::new(),
            l2_history_open: std::collections::BTreeSet::new(),
            ping_icmp_size_input: crate::state::DEFAULT_ICMP_PAYLOAD_SIZE.to_string(),
            ping_count_input: String::new(),
            tx: workers.ping_tx,
            state: workers.ping_state,
            last_error: None,
            active_tab: ActiveTab::Ping,
            l2_readiness: workers.l2_readiness,
            l2_tx: workers.l2_tx,
            l2_status: workers.l2_status,
            l2_pinger_source_input: String::new(),
            l2_pinger_target_input: String::new(),
            l2_pinger_vlan_input: String::new(),
            l2_pinger_timeout_input: "1000".to_owned(),
            l2_pinger_method: L2PingMethod::Icmp,
            known_vlans: Vec::new(),
            l2_pinger_error: None,
            l2_input_validated_for: String::new(),
            l2_input_validation: L2InputValidation::Invalid,
            l2_input_check_rx: None,
            l2_pinger_tx: workers.l2_pinger_tx,
            l2_pinger_state: workers.l2_pinger_state,
            l2_job_tx: workers.l2_job_tx,
            interfaces: interfaces_tab::Adapter::list(),
            interface_update: Instant::now(),
            interfaces_open: Vec::new(),
            interfaces_refresh_rx: None,
            dhcp_state: workers.dhcp_state,
            dhcp_open: std::collections::HashMap::new(),
            dns_shared: workers.dns_servers,
            dns_tx: workers.dns_tx,
            dns_selected: std::collections::HashMap::new(),
            ping_lookups: Vec::new(),
            ping_lookup_errors: Vec::new(),
            dns_failed_for: None,
            dns_manual_servers: Vec::new(),
            dns_add_input: String::new(),
            dns_add_error: None,
            dns_save_input: None,
            dns_overwrite: None,
            dns_load_input: None,
            dns_io_message: None,
            dns_query_input: String::new(),
            dns_query_type: RecordType::A,
            dns_query_use_tcp: false,
            dns_query_recursion_desired: true,
            dns_query_dnssec_ok: false,
            dns_query_checking_disabled: false,
            dns_query_trace: false,
            dns_query_rx: None,
            dns_trace_rx: None,
            dns_query_question: None,
            dns_query_results: None,
            dns_trace_result: None,
            dns_query_error: None,
            ping_list_save_input: None,
            ping_list_overwrite: None,
            ping_list_load_input: None,
            ping_list_io_message: None,
            ping_list_loads: std::collections::VecDeque::new(),
            ping_list_errors: None,
            mtu_form: Default::default(),
            mtu_tx: workers.mtu_tx,
            mtu_state: workers.mtu_state,
            app_icon_texture,
            graphics,
        }
    }
}

impl eframe::App for StatoriusApp {
    // `ui()` is handed the root viewport's `Ui` directly rather than a
    // `Context`; panel builders (`CentralPanel`, `Grid`, `ScrollArea`, ...)
    // all take `&mut Ui` uniformly.
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // Lookups go on while another tab is open.
        self.poll_dns_resolution();
        self.poll_ping_list_load();
        self.forget_l2_input_validation_when_inactive();
        self.update_l2_readiness();

        let pingers_waiting = self.l2_pinger_state.snapshot().iter().any(|entry| entry.running);
        egui::CentralPanel::default().show(ui, |ui| {
            render_tab_bar(
                ui,
                &mut self.active_tab,
                &self.l2_readiness,
                &self.l2_status,
                &self.l2_tx,
                pingers_waiting,
            );
            ui.separator();

            match self.active_tab {
                ActiveTab::Ping => self.ui_ping_tab(ui),
                ActiveTab::L2Ping => self.ui_l2_ping_tab(ui),
                ActiveTab::Dhcp => self.ui_dhcp_tab(ui),
                ActiveTab::Interfaces => (&mut*self).ui_interfaces_tab(ui),
                ActiveTab::Dns => self.ui_dns_tab(ui),
                ActiveTab::Mtu => self.ui_mtu_tab(ui),
                ActiveTab::About => (&mut*self).ui_about_tab(ui),
            }
        });

        // The workers update shared state from background tokio tasks with
        // no way to wake the UI directly, so we poll on a steady tick
        // instead of relying solely on input-driven repaints.
        ui.ctx().request_repaint_after(Duration::from_millis(250));
    }
}

/// The tab bar, plus the "L2 mode" switch right-aligned in the same row. Every
/// tab can always be opened; `pingers_waiting` says whether switching L2 mode
/// on has to start the helper right away.
fn render_tab_bar(
    ui: &mut egui::Ui,
    active_tab: &mut ActiveTab,
    readiness: &L2Readiness,
    l2_status: &SharedL2Status,
    l2_tx: &mpsc::Sender<L2Command>,
    pingers_waiting: bool,
) {
    ui.horizontal(|ui| {
        for (tab, label) in [
            (ActiveTab::Ping, "Ping"),
            (ActiveTab::L2Ping, "L2 Ping"),
            (ActiveTab::Dhcp, "DHCP"),
            (ActiveTab::Interfaces, "Interfaces"),
            (ActiveTab::Dns, "DNS"),
            (ActiveTab::Mtu, "MTU"),
            (ActiveTab::About, "About"),
        ] {
            if ui.selectable_label(*active_tab == tab, label).clicked() {
                *active_tab = tab;
            }
        }

        // Right-aligned in the remaining space of this same row - add the
        // left-hand tabs first, then let this claim what's left from the
        // right edge inward, rather than giving it its own row.
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            render_l2_checkbox(ui, readiness, l2_status, l2_tx, pingers_waiting);
        });
    });
}

#[cfg(test)]
pub mod test_support {
    use super::*;
    use crate::graphics::{BackendChoice, GraphicsPanel};
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable, by};
    use egui::accesskit::Role;

    /// The app without a window, and the other ends of the channels the tests
    /// look at.
    pub struct TestApp {
        pub app: StatoriusApp,
        pub pings: mpsc::UnboundedReceiver<WorkerCommand>,
        pub lookups: mpsc::Receiver<DnsCommand>,
        pub mtu_scans: mpsc::UnboundedReceiver<MtuCommand>,
        pub l2_pings: mpsc::Receiver<L2PingerCommand>,
        pub l2_commands: mpsc::Receiver<L2Command>,
        pub l2_jobs: mpsc::Receiver<L2JobRequest>,
    }

    pub fn test_app() -> TestApp {
        let (ping_tx, pings) = mpsc::unbounded_channel();
        let (l2_tx, l2_commands) = mpsc::channel(8);
        let (l2_pinger_tx, l2_pings) = mpsc::channel(8);
        let (l2_job_tx, l2_jobs) = mpsc::channel(8);
        let (dns_tx, lookups) = mpsc::channel(8);
        let (mtu_tx, mtu_scans) = mpsc::unbounded_channel();
        let icon = egui::Context::default().load_texture(
            "icon",
            egui::ColorImage::filled([1, 1], egui::Color32::WHITE),
            egui::TextureOptions::LINEAR,
        );
        let workers = Workers {
            ping_tx,
            ping_state: SharedState::new(),
            l2_readiness: L2Readiness::Ready { detail: String::new() },
            l2_tx,
            l2_status: SharedL2Status::new(),
            l2_pinger_tx,
            l2_pinger_state: L2PingerState::new(),
            l2_job_tx,
            dhcp_state: DhcpState::new(),
            dns_servers: SharedDnsServers::new(),
            dns_tx,
            mtu_tx,
            mtu_state: MtuState::default(),
        };
        let app = StatoriusApp::new(workers, icon, GraphicsPanel::new(BackendChoice::Auto, None));
        TestApp { app, pings, lookups, mtu_scans, l2_pings, l2_commands, l2_jobs }
    }

    /// The app (or a part of it, `T`) as the user sees it, drawn without a
    /// window and used with simulated clicks and keys.
    pub struct Screen<T: 'static = TestApp>(Harness<'static, T>);

    impl<T> std::ops::Deref for Screen<T> {
        type Target = T;
        fn deref(&self) -> &T {
            self.0.state()
        }
    }

    impl<T> std::ops::DerefMut for Screen<T> {
        fn deref_mut(&mut self) -> &mut T {
            self.0.state_mut()
        }
    }

    impl Screen {
        pub fn new(t: TestApp) -> Self {
            let mut frame = eframe::Frame::_new_kittest();
            Self::of(t, move |ui, t| eframe::App::ui(&mut t.app, ui, &mut frame))
        }
    }

    impl<T> Screen<T> {
        pub fn of(state: T, draw: impl FnMut(&mut egui::Ui, &mut T) + 'static) -> Self {
            let harness = Harness::builder().with_size([1600.0, 1200.0]).build_ui_state(draw, state);
            harness.ctx.all_styles_mut(|style| {
                style.interaction.tooltip_delay = 0.0;
                style.interaction.show_tooltips_only_when_still = false;
            });
            let mut screen = Self(harness);
            screen.draw();
            screen
        }

        /// Draws a few frames, enough for clicks to take effect and animations
        /// to end.
        pub fn draw(&mut self) {
            self.0.run_steps(4);
        }

        /// Clicks the button, checkbox, tab, ... with this text.
        #[track_caller]
        pub fn click(&mut self, text: &str) {
            self.click_nth(text, 0);
        }

        /// Clicks the `n`th one with this text, if there are several.
        #[track_caller]
        pub fn click_nth(&mut self, text: &str, n: usize) {
            let clickable = by().label(text).predicate(|node| node.role() != Role::Label);
            let Some(node) = self.0.query_all(clickable).nth(n) else {
                panic!("nothing to click with the text {text:?} in {:?}", self.texts())
            };
            node.click();
            self.draw();
        }

        /// Whether the button, checkbox, ... with this text can be used.
        #[track_caller]
        pub fn enabled(&self, text: &str) -> bool {
            let clickable = by().label(text).predicate(|node| node.role() != Role::Label);
            let node = self.0.query_all(clickable).next().unwrap_or_else(|| panic!("no {text:?}"));
            !node.accesskit_node().is_disabled()
        }

        /// Picks an entry from the `n`th drop-down list.
        #[track_caller]
        pub fn choose(&mut self, n: usize, entry: &str) {
            self.0.query_all_by_role(Role::ComboBox).nth(n).expect("no such list").click();
            self.draw();
            // The open list is drawn last.
            let entries = by().label(entry).predicate(|node| node.role() != Role::Label);
            self.0.query_all(entries).last().expect("no such entry").click();
            self.draw();
        }

        /// Replaces the text of the `n`th input field.
        #[track_caller]
        pub fn write(&mut self, n: usize, text: &str) {
            self.0.query_all_by_role(Role::TextInput).nth(n).expect("no such field").focus();
            self.draw();
            self.0.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::A);
            self.0.key_press(egui::Key::Delete);
            self.draw();
            self.type_text(text);
        }

        /// Types into whatever has the keyboard.
        pub fn type_text(&mut self, text: &str) {
            self.0.event(egui::Event::Text(text.to_owned()));
            self.draw();
        }

        pub fn press_enter(&mut self) {
            self.0.key_press(egui::Key::Enter);
            self.draw();
        }

        /// Points at the first text or button that contains `text`, for its
        /// tooltip.
        #[track_caller]
        pub fn point_at(&mut self, text: &str) {
            let node = self.0.query_all_by_label_contains(text).next();
            node.unwrap_or_else(|| panic!("no {text:?}")).hover();
            self.draw();
        }

        /// Turns the mouse wheel towards the user with the pointer at this place.
        pub fn scroll_down_at(&mut self, x: f32, y: f32) {
            self.0.hover_at(egui::pos2(x, y));
            self.0.event(egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, -200.0),
                phase: egui::TouchPhase::Move,
                modifiers: egui::Modifiers::NONE,
            });
            // The movement is spread over several frames.
            for _ in 0..5 {
                self.draw();
            }
        }

        /// Every text on the screen with its color.
        pub fn texts(&self) -> Vec<(String, egui::Color32)> {
            fn collect(shape: &egui::Shape, texts: &mut Vec<(String, egui::Color32)>) {
                match shape {
                    egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| collect(s, texts)),
                    egui::Shape::Text(text) => {
                        let own = text.galley.job.sections.first().map(|s| s.format.color);
                        let color = match (text.override_text_color, own) {
                            (Some(color), _) => color,
                            (None, Some(color)) if color != egui::Color32::PLACEHOLDER => color,
                            _ => text.fallback_color,
                        };
                        texts.push((text.galley.text().to_owned(), color));
                    }
                    _ => {}
                }
            }
            let mut texts = Vec::new();
            self.0.output().shapes.iter().for_each(|s| collect(&s.shape, &mut texts));
            texts
        }

        pub fn shows(&self, text: &str) -> bool {
            self.texts().iter().any(|(t, _)| t.contains(text))
        }

        /// Whether exactly this text is shown with a line through it.
        #[track_caller]
        pub fn is_struck_out(&self, text: &str) -> bool {
            let shapes = &self.0.output().shapes;
            let mut found = shapes.iter().filter_map(|s| match &s.shape {
                egui::Shape::Text(shape) if shape.galley.text() == text => Some(shape),
                _ => None,
            });
            let shape = found.next().unwrap_or_else(|| panic!("no {text:?} in {:?}", self.texts()));
            shape.galley.job.sections.iter().all(|s| s.format.strikethrough != egui::Stroke::NONE)
        }

        /// The color of the first text that contains `text`.
        #[track_caller]
        pub fn color(&self, text: &str) -> egui::Color32 {
            let texts = self.texts();
            let found = texts.iter().find(|(t, _)| t.contains(text));
            found.unwrap_or_else(|| panic!("no {text:?} in {texts:?}")).1
        }
    }

    /// A list file next to the test program, where the app looks for them;
    /// removed when dropped.
    pub struct ListFile {
        pub name: String,
        pub path: std::path::PathBuf,
    }

    impl ListFile {
        /// `name` with its extension, unique among the tests.
        pub fn new(name: &str) -> Self {
            let name = format!("test-{}-{name}", std::process::id());
            let path = std::env::current_exe().unwrap().with_file_name(&name);
            Self { name, path }
        }
    }

    impl Drop for ListFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::net::l2_manager::L2Status;
    use super::test_support::{Screen, test_app};
    use super::*;

    #[test]
    fn every_tab_opens() {
        let mut screen = Screen::new(test_app());
        assert!(screen.shows("Target IP or hostname:"));
        for (tab, content) in [
            ("Interfaces", "Network Interfaces"),
            ("DNS", "Servers configured on this system"),
            ("MTU", "Find the limiting hop"),
            ("About", concat!("Statorius ", env!("CARGO_PKG_VERSION"))),
            ("Ping", "Target IP or hostname:"),
        ] {
            screen.click(tab);
            assert!(screen.shows(content), "{tab}: {:?}", screen.texts());
        }
    }

    /// Nothing the user hasn't done sends a command to the L2 manager, as that
    /// could show an elevation prompt again and again.
    #[test]
    fn only_clicks_ask_for_the_l2_helper() {
        let mut t = test_app();
        t.app.l2_readiness = L2Readiness::NeedsElevation { detail: "asks once.".to_owned() };
        let mut screen = Screen::new(t);
        let declined = L2Status::Failed { reason: "declined".to_owned() };
        for status in [L2Status::Standby, L2Status::Starting, L2Status::Off, declined.clone()] {
            screen.app.l2_status.set(status);
            for tab in ["DHCP", "L2 Ping", "Ping"] {
                screen.click(tab);
                if tab == "L2 Ping" {
                    // Typing alone asks for nothing, not even a check.
                    screen.write(0, "10.0.0.1");
                    screen.write(2, "10.0.0.2/24");
                    assert!(screen.l2_jobs.try_recv().is_err());
                }
                for _ in 0..25 {
                    screen.draw();
                }
                assert!(screen.l2_commands.try_recv().is_err(), "{tab}");
            }
        }

        // A pinger that is waiting changes nothing about that.
        let (from, to) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        let method = crate::net::l2_pinger::L2PingMethod::Icmp;
        screen.app.l2_pinger_state.ensure_target(from, to, 24, None, Duration::from_secs(1), method);
        screen.click("L2 Ping");
        assert!(screen.shows("L2 mode stopped: declined"));
        for _ in 0..25 {
            screen.draw();
        }
        screen.click("Add");
        assert!(screen.shows("L2 mode is off. Tick \"L2 mode\" at the top right first."));
        assert!(screen.l2_commands.try_recv().is_err() && screen.l2_pings.try_recv().is_err());

        // Switching on does start the helper for it, once.
        screen.click("L2 mode (failed)");
        assert_eq!(screen.l2_commands.try_recv(), Ok(L2Command::SwitchOn { start: true }));
        assert!(screen.l2_commands.try_recv().is_err());
        screen.app.l2_status.set(L2Status::Starting);
        screen.draw();
        assert!(!screen.shows("L2 mode is off. Tick \"L2 mode\" at the top right first."));
    }

    #[test]
    fn the_first_use_starts_l2_mode() {
        let mut t = test_app();
        t.app.l2_readiness = L2Readiness::NeedsElevation { detail: "asks once.".to_owned() };
        let mut screen = Screen::new(t);
        screen.click("DHCP");
        screen.click("Start capture");
        assert_eq!(screen.l2_commands.try_recv(), Ok(L2Command::Start));

        screen.click("L2 Ping");
        assert!(screen.shows("The first L2 ping asks for administrator rights once."));
        screen.write(0, "10.0.0.1");
        screen.click("Add");
        assert!(screen.l2_commands.try_recv().is_err(), "the target is missing");
        screen.write(2, "10.0.0.2/24");
        screen.click("Add");
        assert_eq!(screen.l2_commands.try_recv(), Ok(L2Command::Start));
        assert!(screen.l2_pings.try_recv().is_ok());

        // Once it runs, there is nothing to start any more.
        screen.app.l2_status.set(L2Status::Active { detail: "opened eth0.".to_owned() });
        screen.draw();
        screen.click("Add");
        assert!(screen.l2_commands.try_recv().is_err() && screen.l2_pings.try_recv().is_ok());
        screen.click("DHCP");
        assert!(!screen.shows("Start capture"));
    }

    #[test]
    fn enter_adds_an_l2_ping() {
        let mut screen = Screen::new(test_app());
        screen.click("L2 Ping");
        // It also says what is missing.
        screen.write(2, "10.0.0.2/24");
        screen.press_enter();
        assert!(screen.shows("Enter a valid source IP address"));
        assert!(screen.l2_commands.try_recv().is_err() && screen.l2_pings.try_recv().is_err());

        // In each of the fields: source, VLAN, target, timeout.
        for (field, text) in ["10.0.0.1", "5", "10.0.0.2/24", "500"].into_iter().enumerate() {
            screen.write(field, text);
            screen.press_enter();
            assert_eq!(screen.l2_commands.try_recv(), Ok(L2Command::Start), "{text}");
            assert!(screen.l2_pings.try_recv().is_ok(), "{text}");
        }
    }

    #[test]
    fn the_l2_checkbox_switches_l2_mode_off_and_on() {
        let mut t = test_app();
        t.app.l2_readiness = L2Readiness::NeedsElevation { detail: "asks once.".to_owned() };
        let mut screen = Screen::new(t);
        screen.point_at("L2 mode");
        assert!(screen.shows("asks once. Untick to never be asked."));
        screen.click("L2 mode");
        assert_eq!(screen.l2_commands.try_recv(), Ok(L2Command::SwitchOff));

        screen.app.l2_status.set(L2Status::Off);
        screen.click("DHCP");
        assert!(screen.shows("DHCP Exchanges") && !screen.shows("Start capture"));
        screen.click("L2 mode");
        assert_eq!(screen.l2_commands.try_recv(), Ok(L2Command::SwitchOn { start: false }));

        screen.app.l2_status.set(L2Status::Starting);
        screen.draw();
        // The prompt is on its way, another click must not repeat it.
        screen.click("L2 mode (starting...)");
        assert!(screen.l2_commands.try_recv().is_err());

        screen.app.l2_status.set(L2Status::Active { detail: "opened eth0.".to_owned() });
        screen.draw();
        screen.point_at("L2 mode");
        assert!(screen.shows("opened eth0. Untick to stop."));
        screen.click("L2 mode");
        assert_eq!(screen.l2_commands.try_recv(), Ok(L2Command::SwitchOff));
    }

    #[test]
    fn l2_mode_cannot_be_switched_on_without_libpcap() {
        let mut t = test_app();
        t.app.l2_readiness = L2Readiness::Unavailable { detail: "no libpcap here".to_owned() };
        let mut screen = Screen::new(t);
        assert!(!screen.enabled("L2 mode"));
        screen.click("L2 mode");
        assert!(screen.l2_commands.try_recv().is_err());
        screen.point_at("L2 mode");
        assert!(screen.shows("no libpcap here"));
    }
}
