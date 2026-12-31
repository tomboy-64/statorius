use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use eframe::egui;
use tokio::sync::{mpsc, oneshot};

use crate::net::l2::L2Readiness;
use crate::net::l2_ipc::L2DuplicateOutcomeWire;
use crate::net::l2_manager::{L2Command, L2JobRequest, L2Status, SharedL2Status, readiness_after};
use crate::net::l2_pinger::{L2PingEntry, L2Phase, L2PingerCommand, L2PingerKey, L2PingMethod};

use super::ping_tab::history_button;
use super::widgets::{
    enter_pressed_in, render_average_indicator, render_last_indicator, render_mac_history, render_mac_indicator,
    render_since_indicator,
};
use super::StatoriusApp;

/// How long after a duplicate check that failed the next one is made.
const CHECK_RETRY_INTERVAL: Duration = Duration::from_secs(5);

const L2_IS_OFF: &str = "L2 mode is off. Tick \"L2 mode\" at the top right first.";

/// Live validation state for the L2 pinger add-form's *source* IP field:
/// black (invalid) / yellow (checking, or couldn't) / red (duplicate) / green
/// (clear).
/// Duplicate-checking is about the source address the user intends to send
/// from, not the ping target - see the module-level notes in `l2_pinger`.
#[derive(Clone, PartialEq)]
pub(super) enum L2InputValidation {
    Invalid,
    /// The address is fine, but the VLAN field isn't; says why.
    InvalidVlan(String),
    /// Fine, but the helper that could check it isn't running.
    NotChecked,
    Checking,
    /// The check failed; says why and when.
    Unchecked(String, Instant),
    Duplicate(Vec<String>),
    Clear,
}

impl StatoriusApp {
    /// Without L2 mode, what was found out about the source IP doesn't hold any
    /// longer: it is checked again once L2 mode is back. Called once per frame,
    /// with any tab open.
    pub(super) fn forget_l2_input_validation_when_inactive(&mut self) {
        if !matches!(self.l2_status.get(), L2Status::Active { .. }) {
            self.l2_input_check_rx = None;
            self.l2_input_validated_for.clear();
        }
    }

    /// A failed start can show that elevation is needed after all, which the
    /// user has to know before trying again. Called once per frame, with any tab
    /// open.
    pub(super) fn update_l2_readiness(&mut self) {
        if let L2Status::Failed { reason } = self.l2_status.get()
            && let Some(readiness) = readiness_after(&reason)
        {
            self.l2_readiness = readiness;
        }
    }

    /// Poll any in-flight validation check, and (re-)start one if the
    /// source-IP/VLAN fields or the network have changed since the last check. Called once
    /// per frame, only while the L2 Ping tab's form is actually shown.
    fn update_l2_input_validation(&mut self) {
        if let Some(rx) = &mut self.l2_input_check_rx {
            match rx.try_recv() {
                Ok(outcome) => {
                    self.l2_input_check_rx = None;
                    self.l2_input_validation = match outcome {
                        L2DuplicateOutcomeWire::Clear => L2InputValidation::Clear,
                        L2DuplicateOutcomeWire::Duplicate { macs } => {
                            L2InputValidation::Duplicate(macs)
                        }
                        // Inconclusive - the field itself parses fine, but we
                        // couldn't confirm it's clear, so don't claim green.
                        L2DuplicateOutcomeWire::Error(reason) => {
                            L2InputValidation::Unchecked(reason, Instant::now())
                        }
                    };
                }
                Err(oneshot::error::TryRecvError::Empty) => return, // still checking
                Err(oneshot::error::TryRecvError::Closed) => {
                    self.l2_input_check_rx = None;
                    let reason = "the request was dropped".to_owned();
                    self.l2_input_validation = L2InputValidation::Unchecked(reason, Instant::now());
                }
            }
        }

        let key = format!(
            "{}|{}|{}",
            self.l2_pinger_source_input.trim(),
            self.l2_pinger_vlan_input.trim(),
            self.l2_status.network(),
        );
        let retry = matches!(&self.l2_input_validation,
            L2InputValidation::Unchecked(_, at) if at.elapsed() >= CHECK_RETRY_INTERVAL);
        if key == self.l2_input_validated_for && !retry {
            return; // nothing changed since the last check
        }
        self.l2_input_validated_for = key;

        match parse_ip(&self.l2_pinger_source_input) {
            None => {
                self.l2_input_validation = L2InputValidation::Invalid;
            }
            Some(ip) => {
                let vlan = match parse_vlan(&self.l2_pinger_vlan_input) {
                    Ok(vlan) => vlan,
                    Err(e) => {
                        self.l2_input_validation = L2InputValidation::InvalidVlan(e);
                        return;
                    }
                };
                // Typing is no reason to start the helper.
                if !matches!(self.l2_status.get(), L2Status::Active { .. }) {
                    self.l2_input_validated_for.clear(); // check it once the helper runs
                    self.l2_input_validation = L2InputValidation::NotChecked;
                    return;
                }
                self.l2_input_validation = L2InputValidation::Checking;
                let (tx, rx) = oneshot::channel();
                let job = L2JobRequest::CheckDuplicate {
                    candidate: ip,
                    vlan,
                    timeout: Duration::from_secs(1),
                    respond_to: tx,
                };
                if self.l2_job_tx.try_send(job).is_ok() {
                    self.l2_input_check_rx = Some(rx);
                } else {
                    let reason = "too many requests are waiting".to_owned();
                    self.l2_input_validation = L2InputValidation::Unchecked(reason, Instant::now());
                }
            }
        }
    }

    /// Something the user has just started needs the L2 helper. Starts it if L2
    /// mode is on standby, which is the only time that can lead to an elevation
    /// prompt. The error says why there will be no helper.
    ///
    /// Only call this for a click or the like, never because of time or state.
    pub(super) fn request_l2(&self) -> Result<(), String> {
        if let L2Readiness::Unavailable { detail } = &self.l2_readiness {
            return Err(detail.clone());
        }
        match self.l2_status.get() {
            L2Status::Active { .. } | L2Status::Starting => Ok(()),
            L2Status::Standby => {
                self.l2_tx.try_send(L2Command::Start).map_err(|e| format!("Failed to start the L2 helper: {e}"))
            }
            L2Status::Off | L2Status::Failed { .. } => {
                Err(L2_IS_OFF.to_owned())
            }
        }
    }

    /// Says why nothing is sent or captured, if there is anything the user has
    /// to know or do about it. Returns whether there was.
    pub(super) fn render_l2_notice(&self, ui: &mut egui::Ui) -> bool {
        let red = egui::Color32::from_rgb(220, 80, 80);
        match (&self.l2_readiness, self.l2_status.get()) {
            (L2Readiness::Unavailable { detail }, _) => {
                ui.colored_label(red, format!("L2 mode isn't available: {detail}"));
            }
            (_, L2Status::Off) => {
                ui.weak("L2 mode is off, so nothing is sent or captured. Tick \"L2 mode\" at the top right to use it.");
            }
            (_, L2Status::Starting) => {
                ui.weak("Waiting for the L2 helper to start...");
            }
            (_, L2Status::Failed { reason }) => {
                ui.colored_label(red, format!("L2 mode stopped: {reason}"));
                ui.weak("Statorius doesn't try again by itself. Tick \"L2 mode\" at the top right to allow another try.");
            }
            (_, L2Status::Standby | L2Status::Active { .. }) => return false,
        }
        true
    }

    /// Adds (or restarts) a pinger in the L2 Pingers list from the add-form.
    fn submit_l2_pinger(&mut self) {
        let Some(source_ip) = parse_ip(&self.l2_pinger_source_input) else {
            self.l2_pinger_error = Some(
                "Enter a valid source IP address, e.g. 192.168.1.50 or 2001:db8::50".to_owned(),
            );
            return;
        };
        let Some((target, prefix)) = parse_cidr(&self.l2_pinger_target_input) else {
            self.l2_pinger_error = Some(
                "Enter a valid target IP address with a subnet mask, e.g. 192.168.1.5/24 or 2001:db8::1/64"
                    .to_owned(),
            );
            return;
        };
        if source_ip.is_ipv4() != target.is_ipv4() {
            self.l2_pinger_error = Some(
                "Source IP and target IP must be the same address family (both IPv4 or both IPv6)"
                    .to_owned(),
            );
            return;
        }
        if self.l2_pinger_method == L2PingMethod::Timestamp && !source_ip.is_ipv4() {
            self.l2_pinger_error =
                Some("ICMP Timestamp is IPv4-only - pick ICMP or ARP/NDP for an IPv6 pairing".to_owned());
            return;
        }

        let vlan = match parse_vlan(&self.l2_pinger_vlan_input) {
            Ok(vlan) => vlan,
            Err(e) => {
                self.l2_pinger_error = Some(e);
                return;
            }
        };
        let timeout = match parse_timeout(&self.l2_pinger_timeout_input) {
            Ok(timeout) => timeout,
            Err(e) => {
                self.l2_pinger_error = Some(e);
                return;
            }
        };
        if let Err(e) = self.request_l2() {
            self.l2_pinger_error = Some(e);
            return;
        }
        if let Some(v) = vlan {
            if !self.known_vlans.contains(&v) {
                self.known_vlans.push(v);
                self.known_vlans.sort_unstable();
            }
        }

        self.l2_pinger_error = None;
        let command = L2PingerCommand::Start {
            source_ip,
            target,
            prefix_len: prefix,
            vlan,
            timeout,
            method: self.l2_pinger_method,
        };
        if let Err(e) = self.l2_pinger_tx.try_send(command) {
            self.l2_pinger_error = Some(format!("Failed to queue L2 pinger: {e}"));
        }
    }

    pub(super) fn ui_l2_ping_tab(&mut self, ui: &mut egui::Ui) {
        self.update_l2_input_validation();
        let is_off = matches!(self.l2_status.get(), L2Status::Off | L2Status::Failed { .. });
        if !is_off && self.l2_pinger_error.as_deref() == Some(L2_IS_OFF) {
            self.l2_pinger_error = None;
        }

        if self.render_l2_notice(ui) {
            ui.separator();
        } else if let (L2Readiness::NeedsElevation { .. }, L2Status::Standby) =
            (&self.l2_readiness, self.l2_status.get())
        {
            ui.weak("The first L2 ping asks for administrator rights once.");
        }

        let method = self.l2_pinger_method;
        // Their ids are fixed, so that they keep the keyboard when the notices
        // above them change, e.g. because Enter has started the helper.
        let mut fields = Vec::new();
        ui.horizontal(|ui| {
            ui.label("Source IP:");
            fields.push(ui.add(
                egui::TextEdit::singleline(&mut self.l2_pinger_source_input)
                    .id(egui::Id::new("l2_pinger_source"))
                    .desired_width(140.0)
                    .hint_text("192.168.1.50 or 2001:db8::50"),
            ));
            render_l2_input_indicator(ui, &self.l2_input_validation);
        });

        ui.horizontal(|ui| {
            ui.label("VLAN:");
            fields.push(ui.add(
                egui::TextEdit::singleline(&mut self.l2_pinger_vlan_input)
                    .id(egui::Id::new("l2_pinger_vlan"))
                    .desired_width(50.0)
                    .hint_text("none"),
            ));

            ui.label("Target IP/mask:");
            fields.push(ui.add(
                egui::TextEdit::singleline(&mut self.l2_pinger_target_input)
                    .id(egui::Id::new("l2_pinger_target"))
                    .desired_width(150.0)
                    .hint_text("192.168.1.5/24 or 2001:db8::1/64"),
            ));

            ui.label("Timeout (ms):");
            fields.push(ui.add(
                egui::TextEdit::singleline(&mut self.l2_pinger_timeout_input)
                    .id(egui::Id::new("l2_pinger_timeout"))
                    .desired_width(60.0)
                    .hint_text(DEFAULT_TIMEOUT_MS.to_string()),
            ));

            let enter_pressed = fields.iter().any(enter_pressed_in);
            // An error is about what was entered when it occurred.
            if fields.iter().any(egui::Response::changed) {
                self.l2_pinger_error = None;
            }
            if ui.button("Add").clicked() || enter_pressed {
                self.submit_l2_pinger();
            }
        });

        ui.horizontal(|ui| {
            ui.label("Method:");
            egui::ComboBox::from_id_salt("l2_pinger_method")
                .selected_text(method_name(self.l2_pinger_method))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.l2_pinger_method, L2PingMethod::Icmp, "ICMP");
                    ui.selectable_value(
                        &mut self.l2_pinger_method,
                        L2PingMethod::ArpNdp,
                        "ARP/NDP",
                    );
                    ui.selectable_value(
                        &mut self.l2_pinger_method,
                        L2PingMethod::Timestamp,
                        "Timestamp",
                    );
                });
            ui.weak(match self.l2_pinger_method {
                L2PingMethod::Icmp => "Full ICMP echo request/reply.",
                L2PingMethod::ArpNdp => {
                    "Bare ARP/NDP exchange - faster, and doesn't need the target to answer ICMP, \
                     just to be present."
                }
                L2PingMethod::Timestamp => {
                    "ICMP Timestamp request/reply - IPv4 only. A useful second data point: some \
                     stacks/firewalls let this through while blocking echo, or vice versa."
                }
            });
        });

        if self.l2_pinger_method != method {
            self.l2_pinger_error = None;
        }

        // Quick-select for VLANs used earlier this run - a row of buttons
        // rather than a native dropdown, since a plain button avoids
        // depending on any particular combo-box widget API.
        if !self.known_vlans.is_empty() {
            ui.horizontal(|ui| {
                ui.weak("recent VLANs:");
                for v in self.known_vlans.clone() {
                    if ui.small_button(v.to_string()).clicked() {
                        self.l2_pinger_vlan_input = v.to_string();
                        self.l2_pinger_error = None;
                    }
                }
            });
        }

        if let Some(err) = &self.l2_pinger_error {
            ui.colored_label(egui::Color32::RED, err);
        }

        ui.add_space(4.0);

        let entries = self.l2_pinger_state.snapshot();
        let mut resumed = None;
        egui::ScrollArea::both().id_salt("l2_pinger_scroll").auto_shrink(false).show(ui, |ui| {
            egui::Grid::new("l2_pinger_grid")
                .num_columns(10)
                .striped(true)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.strong("Source");
                    ui.strong("Target");
                    ui.strong("VLAN");
                    ui.strong("Method");
                    ui.strong("MAC");
                    ui.strong("Round");
                    ui.strong("Last");
                    ui.strong("Since");
                    ui.strong(format!("Avg ({})", crate::state::HISTORY_LEN));
                    ui.strong("");
                    ui.end_row();

                    for entry in &entries {
                        ui.label(entry.source_ip.to_string());
                        ui.label(format!("{}/{}", entry.target, entry.prefix_len));
                        ui.label(
                            entry
                                .vlan
                                .map(|v| v.to_string())
                                .unwrap_or_else(|| "-".to_owned()),
                        );
                        ui.label(method_name(entry.method));
                        render_mac_indicator(ui, &entry.neighbors);
                        render_l2_phase_indicator(ui, entry);
                        render_last_indicator(ui, &entry.last_result);
                        render_since_indicator(ui, &entry.last_updated, entry.started_at);
                        render_average_indicator(ui, &entry.history);
                        let history_open = &mut self.l2_history_open;
                        resumed =
                            render_l2_pinger_controls(ui, entry, &self.l2_pinger_tx, history_open).or(resumed.take());
                        ui.end_row();
                    }
                });
        });
        if let Some(command) = resumed {
            self.l2_pinger_error = self.request_l2().err();
            if self.l2_pinger_error.is_none() {
                let _ = self.l2_pinger_tx.try_send(command);
            }
        }
        self.ui_l2_history_windows(ui.ctx(), &entries);
    }

    /// One window per L2 pinger whose History button was pressed.
    fn ui_l2_history_windows(&mut self, ctx: &egui::Context, entries: &[L2PingEntry]) {
        self.l2_history_open.retain(|key| entries.iter().any(|e| e.key() == *key));
        for entry in entries {
            let key = entry.key();
            if !self.l2_history_open.contains(&key) {
                continue;
            }
            let vlan = entry.vlan.map(|v| format!(", VLAN {v}")).unwrap_or_default();
            let title = format!(
                "{} {}{vlan} from {} \u{2013} MAC addresses",
                entry.target,
                method_name(entry.method),
                entry.source_ip
            );
            let mut open = true;
            egui::Window::new(title)
                .id(egui::Id::new(("l2_history", key)))
                .default_pos([240.0, 250.0])
                .default_size([560.0, 320.0])
                .open(&mut open)
                .show(ctx, |ui| render_mac_history(ui, &entry.neighbors));
            if !open {
                self.l2_history_open.remove(&key);
            }
        }
    }
}

fn method_name(method: L2PingMethod) -> &'static str {
    match method {
        L2PingMethod::Icmp => "ICMP",
        L2PingMethod::ArpNdp => "ARP/NDP",
        L2PingMethod::Timestamp => "Timestamp",
    }
}

/// Parse "1.2.3.4/24" or "2001:db8::1/64" into (address, prefix length).
/// `None` for anything that isn't exactly one of those shapes, or a prefix
/// outside the valid range for whichever family was given (0..=32 for IPv4,
/// 0..=128 for IPv6).
fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let s = s.trim();
    let (ip_part, prefix_part) = s.split_once('/')?;
    let ip: IpAddr = ip_part.trim().parse().ok()?;
    let prefix: u8 = prefix_part.trim().parse().ok()?;
    let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max_prefix {
        return None;
    }
    Some((ip, prefix))
}

/// Parse a plain IP address (no subnet mask) - used for the source-IP field.
/// A candidate source address being checked/used doesn't need a prefix the
/// way a CIDR-notated target might.
fn parse_ip(s: &str) -> Option<IpAddr> {
    s.trim().parse().ok()
}

/// Empty VLAN field means "no tag"; anything else has to be a usable VLAN id.
/// The tag has 12 bits for it, of which 0 means "no VLAN" and 4095 is reserved
/// (IEEE 802.1Q).
fn parse_vlan(s: &str) -> Result<Option<u16>, String> {
    let t = s.trim();
    if t.is_empty() {
        return Ok(None);
    }
    match t.parse::<u16>() {
        Ok(vlan @ 1..=4094) => Ok(Some(vlan)),
        _ => Err(format!("'{t}' isn't a valid VLAN - enter 1 to 4094, or nothing for no VLAN")),
    }
}

/// The "L2 mode" checkbox, shown in the tab row, with a small status dot: green
/// while the helper runs, red if it failed, neutral otherwise. Ticked means the
/// helper may be started once something needs it, with an elevation prompt if
/// that takes one; unticked means it never is. Everything shown comes straight
/// from `SharedL2Status`, and clicking only sends a command to the background
/// manager task, which keeps that status.
pub(super) fn render_l2_checkbox(
    ui: &mut egui::Ui,
    readiness: &L2Readiness,
    status: &SharedL2Status,
    tx: &mpsc::Sender<L2Command>,
    pingers_waiting: bool,
) {
    let current = status.get();
    let unavailable = matches!(readiness, L2Readiness::Unavailable { .. });
    // While starting, the elevation prompt is on screen, to be answered there.
    let clickable = !unavailable && !matches!(current, L2Status::Starting);
    let on = !unavailable && !matches!(current, L2Status::Off | L2Status::Failed { .. });
    let mut checked = on;
    let label = match &current {
        L2Status::Starting => "L2 mode (starting...)",
        L2Status::Failed { .. } => "L2 mode (failed)",
        L2Status::Off | L2Status::Standby | L2Status::Active { .. } => "L2 mode",
    };
    let hover = match (&current, readiness) {
        (_, L2Readiness::Unavailable { detail }) => detail.clone(),
        (L2Status::Active { detail }, _) => format!("{detail} Untick to stop."),
        (L2Status::Failed { reason }, _) => format!("{reason} Tick to allow another try."),
        (L2Status::Starting, _) => "Waiting for the L2 helper to start and connect...".to_owned(),
        (L2Status::Off, _) => {
            "Off: no L2 pings, no DHCP capture, and no request for administrator rights.".to_owned()
        }
        (L2Status::Standby, L2Readiness::NeedsElevation { detail }) => {
            format!("{detail} Untick to never be asked.")
        }
        (L2Status::Standby, L2Readiness::Ready { detail }) => {
            format!("Starts with the first L2 ping or DHCP capture. {detail}")
        }
    };

    ui.horizontal(|ui| {
        let dot_color = match current {
            L2Status::Active { .. } => egui::Color32::from_rgb(60, 170, 60), // green: went well
            L2Status::Failed { .. } => egui::Color32::from_rgb(210, 60, 60), // red: didn't
            L2Status::Off | L2Status::Standby | L2Status::Starting => egui::Color32::from_gray(120), // neutral
        };
        let (dot_rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
        ui.painter().circle_filled(dot_rect.center(), 5.0, dot_color);

        let checkbox = egui::Checkbox::new(&mut checked, label);
        let resp = ui
            .add_enabled(clickable, checkbox)
            .on_hover_text(hover.clone())
            .on_disabled_hover_text(hover);

        if resp.clicked() {
            let command = if on { L2Command::SwitchOff } else { L2Command::SwitchOn { start: pingers_waiting } };
            let _ = tx.try_send(command);
        }
    });
}

/// Live validation dot for the L2 pinger add-form's *source* IP field: black
/// (invalid) / yellow (checking, or couldn't) / red (duplicate) / green (clear).
fn render_l2_input_indicator(ui: &mut egui::Ui, validation: &L2InputValidation) {
    let (color, hover_text) = match validation {
        L2InputValidation::Invalid => (
            egui::Color32::BLACK,
            "Not a valid IPv4/IPv6 address (e.g. 192.168.1.50 or 2001:db8::50)".to_owned(),
        ),
        L2InputValidation::InvalidVlan(reason) => (egui::Color32::BLACK, reason.clone()),
        L2InputValidation::NotChecked => (
            egui::Color32::from_gray(120),
            "Valid. Whether it is already in use is checked once the first L2 ping has started L2 mode.".to_owned(),
        ),
        L2InputValidation::Checking => (
            egui::Color32::from_rgb(210, 180, 20),
            "Checking whether this IP is already in use...".to_owned(),
        ),
        L2InputValidation::Unchecked(reason, _) => (
            egui::Color32::from_rgb(210, 180, 20),
            format!("Couldn't check whether this IP is already in use: {reason}. Trying again shortly."),
        ),
        L2InputValidation::Duplicate(macs) => (
            egui::Color32::from_rgb(210, 60, 60),
            format!("Duplicate IP! Already answered by: {}", macs.join(", ")),
        ),
        L2InputValidation::Clear => (
            egui::Color32::from_rgb(60, 170, 60),
            "Valid, and not currently in use.".to_owned(),
        ),
    };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 6.0, color);
    resp.on_hover_text(hover_text);
}

/// Per-round phase dot for an L2 pinger row: yellow (checking the *source*
/// IP's duplicateness) / red (duplicate) / teal (ping in flight) / green
/// (response arrived). Grey between rounds.
fn render_l2_phase_indicator(ui: &mut egui::Ui, entry: &L2PingEntry) {
    let (color, hover) = phase_light(entry);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 6.0, color);
    resp.on_hover_text(hover);
}

fn phase_light(entry: &L2PingEntry) -> (egui::Color32, String) {
    // The phase stays at whatever the last round was doing when it was stopped.
    if !entry.running {
        return (egui::Color32::from_gray(90), "Stopped.".to_owned());
    }
    let duplicate_macs = &entry.duplicate_macs;
    match entry.phase {
        L2Phase::Idle => (
            egui::Color32::from_gray(90),
            "Idle - waiting for the next round.".to_owned(),
        ),
        L2Phase::CheckingDuplicate => (
            egui::Color32::from_rgb(210, 180, 20),
            "Checking the source IP for duplicates...".to_owned(),
        ),
        L2Phase::Duplicate => (
            egui::Color32::from_rgb(210, 60, 60),
            if duplicate_macs.is_empty() {
                "Duplicate source IP detected.".to_owned()
            } else {
                format!(
                    "Duplicate source IP detected - MACs seen: {}",
                    duplicate_macs.join(", ")
                )
            },
        ),
        L2Phase::InFlight => (
            egui::Color32::from_rgb(20, 160, 170),
            "Ping in flight...".to_owned(),
        ),
        L2Phase::Success => (
            egui::Color32::from_rgb(60, 170, 60),
            "Response arrived.".to_owned(),
        ),
        L2Phase::Failed => (
            egui::Color32::from_rgb(210, 60, 60),
            "No response (or an error) this round.".to_owned(),
        ),
    }
}

/// Same stop/play/delete/history pattern as `render_controls` on the plain Ping
/// tab, for the L2 pinger list. Returns the command to resume the pinger if that was
/// clicked, as it may need the L2 helper first.
fn render_l2_pinger_controls(
    ui: &mut egui::Ui,
    entry: &L2PingEntry,
    tx: &mpsc::Sender<L2PingerCommand>,
    history_open: &mut BTreeSet<L2PingerKey>,
) -> Option<L2PingerCommand> {
    let mut resume = None;
    let key = entry.key();
    ui.horizontal(|ui| {
        let toggle_symbol = if entry.running { "\u{23f9}" } else { "\u{25b6}" };
        let toggle_hover = if entry.running {
            "Stop pinging this target"
        } else {
            "Resume pinging this target"
        };
        if ui.small_button(toggle_symbol).on_hover_text(toggle_hover).clicked() {
            if entry.running {
                let _ = tx.try_send(L2PingerCommand::Stop(key));
            } else {
                resume = Some(L2PingerCommand::Start {
                    source_ip: entry.source_ip,
                    target: entry.target,
                    prefix_len: entry.prefix_len,
                    vlan: entry.vlan,
                    timeout: entry.timeout,
                    method: entry.method,
                });
            }
        }

        if ui
            .small_button("X")
            .on_hover_text("Delete this pinger")
            .clicked()
        {
            let _ = tx.try_send(L2PingerCommand::Delete(key));
        }

        let changes = match entry.neighbors.outcomes.len() {
            0 | 1 => String::new(),
            n => format!("{n} MACs"),
        };
        history_button(ui, &key, &changes, history_open);
    });
    resume
}

const DEFAULT_TIMEOUT_MS: u64 = 1000;

/// L2 pingers take turns, so one with an endless timeout would hold up all
/// others.
const MAX_TIMEOUT_MS: u64 = 60_000;

/// The timeout in milliseconds, the default if the field is empty.
fn parse_timeout(s: &str) -> Result<Duration, String> {
    let t = s.trim();
    if t.is_empty() {
        return Ok(Duration::from_millis(DEFAULT_TIMEOUT_MS));
    }
    match t.parse::<u64>() {
        Ok(ms @ 1..=MAX_TIMEOUT_MS) => Ok(Duration::from_millis(ms)),
        _ => Err(format!("'{t}' isn't a valid timeout - enter 1 to {MAX_TIMEOUT_MS} ms")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::ActiveTab;
    use crate::app::test_support::{Screen, test_app};
    use crate::net::l2_ipc::{L2DuplicateOutcomeWire, L2Neighbor};
    use crate::state::PingResult;

    #[test]
    fn addresses_with_prefix_are_parsed_and_checked() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(parse_cidr(" 192.168.1.5 / 24 "), Some((ip("192.168.1.5"), 24)));
        assert_eq!(parse_cidr("2001:db8::1/128"), Some((ip("2001:db8::1"), 128)));
        for bad in ["192.168.1.5", "192.168.1.5/33", "2001:db8::1/129", "192.168.1/24", "/24", "a/b", ""] {
            assert_eq!(parse_cidr(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn only_usable_vlans_are_accepted() {
        assert_eq!(parse_vlan(" "), Ok(None));
        for (text, vlan) in [("1", 1), (" 12 ", 12), ("4094", 4094)] {
            assert_eq!(parse_vlan(text), Ok(Some(vlan)));
        }
        for bad in ["0", "4095", "5000", "65536", "-1", "abc"] {
            assert!(parse_vlan(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn only_usable_timeouts_are_accepted() {
        for (text, ms) in [("", 1000), (" 1 ", 1), ("60000", 60_000)] {
            assert_eq!(parse_timeout(text), Ok(Duration::from_millis(ms)));
        }
        let mut t = test_app();
        t.app.l2_pinger_source_input = "10.0.0.1".to_owned();
        t.app.l2_pinger_target_input = "10.0.0.2/24".to_owned();
        for bad in ["0", "60001", "-1", "1s", "1.5"] {
            t.app.l2_pinger_timeout_input = bad.to_owned();
            t.app.submit_l2_pinger();
            assert!(t.app.l2_pinger_error.as_ref().unwrap().contains("timeout"), "{bad:?}");
            assert!(t.l2_pings.try_recv().is_err());
        }
    }

    #[test]
    fn a_stopped_pinger_has_no_round_going_on() {
        let t = test_app();
        let key: L2PingerKey =
            ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap(), None, L2PingMethod::Icmp);
        let state = &t.app.l2_pinger_state;
        state.ensure_target(key.0, key.1, 24, key.2, Duration::from_secs(1), key.3);
        state.set_phase(key, L2Phase::CheckingDuplicate);
        assert!(phase_light(&state.snapshot()[0]).1.contains("Checking"));
        state.set_running(key, false);
        assert_eq!(phase_light(&state.snapshot()[0]).1, "Stopped.");
    }

    #[test]
    fn an_error_goes_away_with_its_cause() {
        let mut t = test_app();
        t.app.active_tab = super::super::ActiveTab::L2Ping;
        let mut screen = Screen::new(t);
        screen.write(0, "10.0.0.1");
        screen.press_enter();
        assert!(screen.shows("Enter a valid target"));
        screen.write(2, "10.0.0.2/24");
        assert!(!screen.shows("Enter a valid target"));
    }

    #[test]
    fn a_bad_vlan_starts_nothing_and_checks_nothing() {
        let mut t = test_app();
        t.app.l2_pinger_source_input = "10.0.0.1".to_owned();
        t.app.l2_pinger_target_input = "10.0.0.2/24".to_owned();
        t.app.l2_pinger_vlan_input = "5000".to_owned();
        t.app.submit_l2_pinger();
        assert!(t.app.l2_pinger_error.as_ref().unwrap().contains("VLAN"));
        assert!(t.l2_pings.try_recv().is_err());
        assert!(t.app.known_vlans.is_empty());

        t.app.update_l2_input_validation();
        assert!(matches!(&t.app.l2_input_validation, L2InputValidation::InvalidVlan(e) if e.contains("5000")));
        assert!(t.app.l2_input_check_rx.is_none());
    }

    #[test]
    fn the_form_starts_a_pinger_or_says_what_is_wrong() {
        let mut t = test_app();
        for (source, target, method, error) in [
            ("", "10.0.0.2/24", L2PingMethod::Icmp, "source IP"),
            ("10.0.0.1", "10.0.0.2", L2PingMethod::Icmp, "subnet mask"),
            ("10.0.0.1", "2001:db8::2/64", L2PingMethod::Icmp, "same address family"),
            ("2001:db8::1", "2001:db8::2/64", L2PingMethod::Timestamp, "IPv4-only"),
        ] {
            t.app.l2_pinger_source_input = source.to_owned();
            t.app.l2_pinger_target_input = target.to_owned();
            t.app.l2_pinger_method = method;
            t.app.submit_l2_pinger();
            assert!(t.app.l2_pinger_error.as_ref().unwrap().contains(error), "{:?}", t.app.l2_pinger_error);
            assert!(t.l2_pings.try_recv().is_err());
        }

        t.app.l2_pinger_method = L2PingMethod::ArpNdp;
        t.app.l2_pinger_vlan_input = "12".to_owned();
        t.app.l2_pinger_timeout_input = "250".to_owned();
        t.app.submit_l2_pinger();
        assert_eq!(t.app.l2_pinger_error, None);
        let Ok(L2PingerCommand::Start { prefix_len, vlan, timeout, method, .. }) = t.l2_pings.try_recv() else {
            panic!("not started")
        };
        assert_eq!(
            (prefix_len, vlan, timeout, method),
            (64, Some(12), Duration::from_millis(250), L2PingMethod::ArpNdp)
        );
        assert_eq!(t.app.known_vlans, [12]);
    }

    fn l2_tab() -> Screen {
        let mut t = test_app();
        t.app.l2_status.set(L2Status::Active { detail: String::new() });
        t.app.active_tab = ActiveTab::L2Ping;
        Screen::new(t)
    }

    #[test]
    fn the_source_address_is_checked_while_typing() {
        let mut screen = l2_tab();
        for (address, outcome, clear) in [
            ("10.0.0.1", L2DuplicateOutcomeWire::Clear, true),
            ("10.0.0.2", L2DuplicateOutcomeWire::Duplicate { macs: vec!["02:00:00:00:00:09".to_owned()] }, false),
        ] {
            screen.write(0, address);
            assert!(matches!(screen.app.l2_input_validation, L2InputValidation::Checking));
            let Ok(L2JobRequest::CheckDuplicate { candidate, respond_to, .. }) = screen.l2_jobs.try_recv() else {
                panic!("no check")
            };
            assert_eq!(candidate.to_string(), address);
            assert!(respond_to.send(outcome).is_ok());
            screen.draw();
            match &screen.app.l2_input_validation {
                L2InputValidation::Clear => assert!(clear),
                L2InputValidation::Duplicate(macs) => assert!(!clear && macs[..] == ["02:00:00:00:00:09"]),
                _ => panic!("{address} is still not judged"),
            }
        }
        screen.write(0, "10.0.0");
        assert!(matches!(screen.app.l2_input_validation, L2InputValidation::Invalid));
        assert!(screen.l2_jobs.try_recv().is_err());
    }

    /// Only Windows guesses whether elevation is needed.
    #[test]
    fn a_refused_adapter_announces_the_next_prompt() {
        for (reason, refused) in [("failed to open 'eth0': access denied", cfg!(windows)), ("declined", false)] {
            let mut screen = Screen::new(test_app());
            screen.app.active_tab = super::super::ActiveTab::L2Ping;
            screen.app.l2_status.set(L2Status::Failed { reason: reason.to_owned() });
            screen.draw();
            screen.app.l2_status.set(L2Status::Standby);
            screen.draw();
            assert_eq!(screen.shows("The first L2 ping asks for administrator rights once."), refused, "{reason}");
        }
    }

    #[test]
    fn a_failed_check_of_the_source_address_is_repeated() {
        let mut t = test_app();
        t.app.l2_status.set(L2Status::Active { detail: String::new() });
        t.app.l2_pinger_source_input = "10.0.0.1".to_owned();
        let mut check = |app: &mut StatoriusApp| {
            app.update_l2_input_validation();
            t.l2_jobs.try_recv().ok()
        };
        let Some(L2JobRequest::CheckDuplicate { respond_to, .. }) = check(&mut t.app) else { panic!() };
        respond_to.send(L2DuplicateOutcomeWire::Error("cable unplugged".to_owned())).unwrap();
        assert!(check(&mut t.app).is_none());
        let L2InputValidation::Unchecked(reason, at) = &mut t.app.l2_input_validation else { panic!() };
        assert_eq!(reason, "cable unplugged");
        *at -= CHECK_RETRY_INTERVAL;
        // Dropped without an answer, which isn't the fault of the address.
        assert!(check(&mut t.app).is_some());
        assert!(check(&mut t.app).is_none());
        assert!(matches!(t.app.l2_input_validation, L2InputValidation::Unchecked(..)));
    }

    #[test]
    fn an_l2_pinger_is_added_and_controlled_with_the_mouse() {
        let mut screen = l2_tab();
        screen.click("Add");
        assert!(screen.shows("Enter a valid source IP address"));
        screen.write(0, "10.0.0.1");
        screen.write(1, "12");
        screen.write(2, "10.0.0.2/24");
        screen.choose(0, "Timestamp");
        screen.click("Add");
        let Ok(L2PingerCommand::Start { vlan: Some(12), method: L2PingMethod::Timestamp, .. }) =
            screen.l2_pings.try_recv()
        else {
            panic!("not started")
        };
        // Used VLANs are offered again.
        screen.write(1, "");
        screen.click("12");
        assert_eq!(screen.app.l2_pinger_vlan_input, "12");

        let key: L2PingerKey =
            ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap(), Some(12), L2PingMethod::ArpNdp);
        let state = screen.app.l2_pinger_state.clone();
        state.ensure_target(key.0, key.1, 24, key.2, Duration::from_secs(1), key.3);
        state.record_result(key, PingResult::Success(Duration::from_micros(300)));
        screen.draw();
        assert!(screen.shows("10.0.0.2/24") && screen.shows("300.0\u{b5}s"), "{:?}", screen.texts());
        screen.click("\u{23f9}");
        assert!(matches!(screen.l2_pings.try_recv(), Ok(L2PingerCommand::Stop(k)) if k == key));
        state.set_running(key, false);
        screen.draw();
        screen.click("\u{25b6}");
        let Ok(L2PingerCommand::Start { prefix_len: 24, vlan: Some(12), method: L2PingMethod::ArpNdp, .. }) =
            screen.l2_pings.try_recv()
        else {
            panic!("not resumed with its settings")
        };
        screen.click("X");
        assert!(matches!(screen.l2_pings.try_recv(), Ok(L2PingerCommand::Delete(k)) if k == key));
    }

    /// What is free in one network may be taken in the next.
    #[test]
    fn the_source_light_is_checked_again_in_another_network() {
        let mut t = test_app();
        let ready = || L2Status::Active { detail: "Opened 'eth0' in promiscuous mode.".to_owned() };
        t.app.l2_status.set(ready());
        t.app.active_tab = super::super::ActiveTab::L2Ping;
        t.app.l2_pinger_source_input = "192.168.1.50".to_owned();
        let mut screen = Screen::new(t);
        let Ok(L2JobRequest::CheckDuplicate { respond_to, .. }) = screen.l2_jobs.try_recv() else { panic!() };
        respond_to.send(L2DuplicateOutcomeWire::Clear).unwrap();
        screen.draw();
        assert!(screen.l2_jobs.try_recv().is_err(), "checked twice in the same network");
        screen.app.l2_status.set(ready());
        screen.draw();
        let Ok(L2JobRequest::CheckDuplicate { respond_to, .. }) = screen.l2_jobs.try_recv() else {
            panic!("no new check in another network")
        };
        respond_to.send(L2DuplicateOutcomeWire::Duplicate { macs: vec!["02:00:00:00:00:09".to_owned()] }).unwrap();
        screen.draw();
        assert!(matches!(screen.app.l2_input_validation, L2InputValidation::Duplicate(_)));
    }

    #[test]
    fn another_mac_address_stands_out_and_the_earlier_ones_are_listed() {
        let mut screen = l2_tab();
        let key: L2PingerKey =
            ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap(), Some(12), L2PingMethod::Icmp);
        let state = screen.app.l2_pinger_state.clone();
        state.ensure_target(key.0, key.1, 24, key.2, Duration::from_secs(1), key.3);
        let record = |mac: &str, gateway: Option<&str>| {
            let gateway = gateway.map(|g| g.parse().unwrap());
            state.record_neighbor(key, L2Neighbor { mac: mac.to_owned(), gateway });
        };
        let (old, new) = ("02:00:00:00:00:02", "02:00:00:00:00:03");
        record(old, None);
        record(old, None);
        screen.draw();
        let usual = screen.color(old);
        screen.click("History");
        assert!(screen.shows("Timeline, newest first") && !screen.shows("MACs)"));
        screen.click("History");

        record(new, None);
        screen.draw();
        assert!(!screen.shows(old) && screen.color(new) != usual);
        screen.point_at(new);
        assert!(screen.shows(&format!("before: {old}")), "{:?}", screen.texts());
        screen.click("History (2 MACs)");
        let lines = |screen: &Screen, mac: &str| screen.texts().iter().filter(|(t, _)| t == mac).count();
        assert!(screen.shows("10.0.0.2 ICMP, VLAN 12 from 10.0.0.1"));
        assert_eq!((lines(&screen, old), lines(&screen, new)), (2, 3), "{:?}", screen.texts());

        // Through a gateway, the MAC address isn't the target's.
        record("02:00:00:00:00:fe", Some("10.0.0.254"));
        screen.draw();
        assert!(screen.shows("(gateway)") && screen.shows("gateway 10.0.0.254"));
        state.remove(key);
        screen.draw();
        assert!(!screen.shows("Timeline") && screen.app.l2_history_open.is_empty());
    }

    #[test]
    fn the_source_light_is_checked_again_after_l2_mode_was_off() {
        let mut t = test_app();
        t.app.l2_status.set(L2Status::Active { detail: String::new() });
        t.app.active_tab = super::super::ActiveTab::L2Ping;
        t.app.l2_pinger_source_input = "192.168.1.50".to_owned();
        let mut screen = Screen::new(t);
        let Ok(L2JobRequest::CheckDuplicate { respond_to, .. }) = screen.l2_jobs.try_recv() else { panic!() };
        respond_to.send(L2DuplicateOutcomeWire::Clear).unwrap();
        screen.draw();
        assert!(screen.app.l2_input_validation == L2InputValidation::Clear);
        screen.app.l2_status.set(L2Status::Off);
        screen.draw();
        screen.app.l2_status.set(L2Status::Active { detail: String::new() });
        screen.app.active_tab = super::super::ActiveTab::L2Ping;
        screen.draw();
        assert!(screen.l2_jobs.try_recv().is_ok(), "no new check after L2 mode was switched off and on");
    }

    #[test]
    fn the_field_keeps_the_keyboard_while_the_helper_starts() {
        let mut t = test_app();
        t.app.active_tab = ActiveTab::L2Ping;
        let mut screen = Screen::new(t);
        screen.write(0, "10.0.0.1");
        screen.write(2, "10.0.0.2/24");
        screen.press_enter();
        screen.app.l2_status.set(L2Status::Starting);
        screen.draw();
        screen.type_text("X");
        assert!(screen.app.l2_pinger_target_input.contains('X'), "{}", screen.app.l2_pinger_target_input);
    }
}
