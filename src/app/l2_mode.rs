use eframe::egui;
use tokio::sync::mpsc;

use crate::net::l2::L2Readiness;
use crate::net::l2_manager::{L2Command, L2Status, SharedL2Status, readiness_after};

pub(super) const L2_IS_OFF: &str = "L2 mode is off. Tick \"L2 mode\" at the top right first.";

/// L2 mode as the tabs see it: whether it is possible, whether it is on, and how
/// to ask for it. Used by the tab bar and by both tabs that need the L2 helper.
pub(super) struct L2Mode {
    /// Whether L2 is possible at all as launched, and if not, whether
    /// elevation would plausibly fix it (see `net::l2`) - checked once at
    /// startup, never re-probed, never used to request privileges itself.
    pub(super) readiness: L2Readiness,
    /// Tells what the user did about L2 mode to the background `l2_manager_task`, which
    /// owns spawning the (possibly elevated) helper process and its IPC
    /// connection - the GUI never touches a raw socket directly.
    tx: mpsc::Sender<L2Command>,
    /// The manager's live status, read fresh every frame - ground truth for
    /// what the checkbox should show, not a bool we own ourselves.
    pub(super) status: SharedL2Status,
}

impl L2Mode {
    pub(super) fn new(readiness: L2Readiness, tx: mpsc::Sender<L2Command>, status: SharedL2Status) -> Self {
        Self { readiness, tx, status }
    }

    /// A failed start can show that elevation is needed after all, which the
    /// user has to know before trying again. Called once per frame, with any tab
    /// open.
    pub(super) fn update_readiness(&mut self) {
        if let L2Status::Failed { reason } = self.status.get()
            && let Some(readiness) = readiness_after(&reason)
        {
            self.readiness = readiness;
        }
    }

    /// Something the user has just started needs the L2 helper. Starts it if L2
    /// mode is on standby, which is the only time that can lead to an elevation
    /// prompt. The error says why there will be no helper.
    ///
    /// Only call this for a click or the like, never because of time or state.
    pub(super) fn request(&self) -> Result<(), String> {
        if let L2Readiness::Unavailable { detail } = &self.readiness {
            return Err(detail.clone());
        }
        match self.status.get() {
            L2Status::Active { .. } | L2Status::Starting => Ok(()),
            L2Status::Standby => {
                self.tx.try_send(L2Command::Start).map_err(|e| format!("Failed to start the L2 helper: {e}"))
            }
            L2Status::Off | L2Status::Failed { .. } => {
                Err(L2_IS_OFF.to_owned())
            }
        }
    }

    /// Says why nothing is sent or captured, if there is anything the user has
    /// to know or do about it. Returns whether there was.
    pub(super) fn render_notice(&self, ui: &mut egui::Ui) -> bool {
        let red = egui::Color32::from_rgb(220, 80, 80);
        match (&self.readiness, self.status.get()) {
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

    /// The "L2 mode" checkbox, shown in the tab row, with a small status dot: green
    /// while the helper runs, red if it failed, neutral otherwise. Ticked means the
    /// helper may be started once something needs it, with an elevation prompt if
    /// that takes one; unticked means it never is. Everything shown comes straight
    /// from `SharedL2Status`, and clicking only sends a command to the background
    /// manager task, which keeps that status.
    pub(super) fn render_checkbox(&self, ui: &mut egui::Ui, pingers_waiting: bool) {
        let current = self.status.get();
        let unavailable = matches!(self.readiness, L2Readiness::Unavailable { .. });
        // While starting, the elevation prompt is on screen, to be answered there.
        let clickable = !unavailable && !matches!(current, L2Status::Starting);
        let on = !unavailable && !matches!(current, L2Status::Off | L2Status::Failed { .. });
        let mut checked = on;
        let label = match &current {
            L2Status::Starting => "L2 mode (starting...)",
            L2Status::Failed { .. } => "L2 mode (failed)",
            L2Status::Off | L2Status::Standby | L2Status::Active { .. } => "L2 mode",
        };
        let hover = match (&current, &self.readiness) {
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
                let _ = self.tx.try_send(command);
            }
        });
    }
}
