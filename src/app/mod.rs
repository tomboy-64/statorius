use eframe::egui;
use std::time::Duration;
use tokio::sync::mpsc;

use crate::net::dhcp_state::DhcpState;
use crate::net::dns::{DnsCommand, SharedDnsServers};
use crate::net::l2::L2Readiness;
use crate::net::l2_manager::{L2Command, L2JobRequest, SharedL2Status};
use crate::net::l2_pinger::{L2PingerCommand, L2PingerState};
use crate::net::mtu::{MtuCommand, MtuState};
use crate::state::{SharedState, WorkerCommand};

mod about_tab;
mod dhcp_tab;
mod dns_tab;
mod interfaces_tab;
mod l2_mode;
mod l2_tab;
mod list_files;
mod local_time;
mod mtu_tab;
mod ping_tab;
mod widgets;

use about_tab::AboutTab;
use dhcp_tab::DhcpTab;
use dns_tab::DnsTab;
use interfaces_tab::InterfacesTab;
use l2_mode::L2Mode;
use l2_tab::L2PingTab;
use mtu_tab::MtuTab;
use ping_tab::PingTab;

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

pub struct StatoriusApp {
    active_tab: ActiveTab,

    ping: PingTab,
    l2: L2Mode,
    l2_ping: L2PingTab,
    dhcp: DhcpTab,
    interfaces: InterfacesTab,
    dns: DnsTab,
    mtu: MtuTab,
    about: AboutTab,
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
    pub fn new(
        workers: Workers,
        app_icon_texture: egui::TextureHandle,
        graphics: crate::graphics::GraphicsPanel,
    ) -> Self {
        Self {
            active_tab: ActiveTab::Ping,
            ping: PingTab::new(workers.ping_tx, workers.ping_state, workers.dns_tx.clone()),
            l2: L2Mode::new(workers.l2_readiness, workers.l2_tx, workers.l2_status),
            l2_ping: L2PingTab::new(workers.l2_pinger_tx, workers.l2_pinger_state, workers.l2_job_tx),
            dhcp: DhcpTab::new(workers.dhcp_state),
            interfaces: InterfacesTab::new(),
            dns: DnsTab::new(workers.dns_servers, workers.dns_tx),
            mtu: MtuTab::new(workers.mtu_tx, workers.mtu_state),
            about: AboutTab::new(app_icon_texture, graphics),
        }
    }
}

impl eframe::App for StatoriusApp {
    // `ui()` is handed the root viewport's `Ui` directly rather than a
    // `Context`; panel builders (`CentralPanel`, `Grid`, `ScrollArea`, ...)
    // all take `&mut Ui` uniformly.
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // Lookups go on while another tab is open.
        let servers = self.dns.checked_servers();
        self.ping.poll(&servers);
        self.l2_ping.forget_validation_when_inactive(&self.l2);
        self.l2.update_readiness();

        let pingers_waiting = self.l2_ping.state.snapshot().iter().any(|entry| entry.running);
        egui::CentralPanel::default().show(ui, |ui| {
            render_tab_bar(ui, &mut self.active_tab, &self.l2, pingers_waiting);
            ui.separator();

            match self.active_tab {
                ActiveTab::Ping => self.ping.ui(ui, &servers),
                ActiveTab::L2Ping => self.l2_ping.ui(ui, &self.l2),
                ActiveTab::Dhcp => self.dhcp.ui(ui, &self.l2),
                ActiveTab::Interfaces => self.interfaces.ui(ui),
                ActiveTab::Dns => self.dns.ui(ui),
                ActiveTab::Mtu => self.mtu.ui(ui, &self.dns),
                ActiveTab::About => self.about.ui(ui),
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
fn render_tab_bar(ui: &mut egui::Ui, active_tab: &mut ActiveTab, l2: &L2Mode, pingers_waiting: bool) {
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
            l2.render_checkbox(ui, pingers_waiting);
        });
    });
}

#[cfg(test)]
pub mod test_support {
    use super::*;
    use crate::graphics::{BackendChoice, GraphicsPanel};
    use egui::accesskit::Role;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable, by};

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
    use super::test_support::{Screen, test_app};
    use super::*;
    use crate::net::l2_manager::L2Status;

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
        t.app.l2.readiness = L2Readiness::NeedsElevation { detail: "asks once.".to_owned() };
        let mut screen = Screen::new(t);
        let declined = L2Status::Failed { reason: "declined".to_owned() };
        for status in [L2Status::Standby, L2Status::Starting, L2Status::Off, declined.clone()] {
            screen.app.l2.status.set(status);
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
        screen.app.l2_ping.state.ensure_target(from, to, 24, None, Duration::from_secs(1), method);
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
        screen.app.l2.status.set(L2Status::Starting);
        screen.draw();
        assert!(!screen.shows("L2 mode is off. Tick \"L2 mode\" at the top right first."));
    }

    #[test]
    fn the_first_use_starts_l2_mode() {
        let mut t = test_app();
        t.app.l2.readiness = L2Readiness::NeedsElevation { detail: "asks once.".to_owned() };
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
        screen.app.l2.status.set(L2Status::Active { detail: "opened eth0.".to_owned() });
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
        t.app.l2.readiness = L2Readiness::NeedsElevation { detail: "asks once.".to_owned() };
        let mut screen = Screen::new(t);
        screen.point_at("L2 mode");
        assert!(screen.shows("asks once. Untick to never be asked."));
        screen.click("L2 mode");
        assert_eq!(screen.l2_commands.try_recv(), Ok(L2Command::SwitchOff));

        screen.app.l2.status.set(L2Status::Off);
        screen.click("DHCP");
        assert!(screen.shows("DHCP Exchanges") && !screen.shows("Start capture"));
        screen.click("L2 mode");
        assert_eq!(screen.l2_commands.try_recv(), Ok(L2Command::SwitchOn { start: false }));

        screen.app.l2.status.set(L2Status::Starting);
        screen.draw();
        // The prompt is on its way, another click must not repeat it.
        screen.click("L2 mode (starting...)");
        assert!(screen.l2_commands.try_recv().is_err());

        screen.app.l2.status.set(L2Status::Active { detail: "opened eth0.".to_owned() });
        screen.draw();
        screen.point_at("L2 mode");
        assert!(screen.shows("opened eth0. Untick to stop."));
        screen.click("L2 mode");
        assert_eq!(screen.l2_commands.try_recv(), Ok(L2Command::SwitchOff));
    }

    #[test]
    fn l2_mode_cannot_be_switched_on_without_libpcap() {
        let mut t = test_app();
        t.app.l2.readiness = L2Readiness::Unavailable { detail: "no libpcap here".to_owned() };
        let mut screen = Screen::new(t);
        assert!(!screen.enabled("L2 mode"));
        screen.click("L2 mode");
        assert!(screen.l2_commands.try_recv().is_err());
        screen.point_at("L2 mode");
        assert!(screen.shows("no libpcap here"));
    }
}
