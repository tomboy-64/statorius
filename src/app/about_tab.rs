use eframe::egui;

use crate::graphics::GraphicsPanel;

pub(super) struct AboutTab {
    /// The app icon (ico/statorius-icon.png), decoded once and uploaded as
    /// a texture in `main.rs` alongside the native window icon - rendered
    /// small here. A `TextureHandle`, not a texture id, so the
    /// GPU texture stays alive for as long as this app does.
    icon: egui::TextureHandle,
    /// The "Graphics" section: active backend, the check against
    /// what was requested, and the preferred-backend toggle - see `graphics`.
    graphics: GraphicsPanel,
}

impl AboutTab {
    pub(super) fn new(icon: egui::TextureHandle, graphics: GraphicsPanel) -> Self {
        Self { icon, graphics }
    }

    /// License/copyright info and the graphics section; the whole tab scrolls
    /// when the window is too small for it.
    pub(super) fn ui(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add(
                    egui::Image::new(&self.icon)
                        .fit_to_exact_size(egui::vec2(96.0, 96.0)),
                );
                ui.add_space(4.0);
                ui.heading(concat!("Statorius ", env!("CARGO_PKG_VERSION")));
                ui.add_space(8.0);

                ui.horizontal(|ui| {
                    ui.label("Copyright");
                    ui.strong("2026 Markus Bossert");
                });
                ui.hyperlink_to("https://github.com/tomboy-64/statorius/", "https://github.com/tomboy-64/statorius/");

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(12.0);

                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        "This program is free software: you can redistribute it and/or modify \
                         it under the terms of the",
                    );
                    ui.hyperlink_to(
                        "GNU Affero General Public License v3.0",
                        "https://www.gnu.org/licenses/agpl-3.0.html",
                    );
                    ui.label("as published by the Free Software Foundation.");
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        "This program is distributed in the hope that it will be useful, but \
                         WITHOUT ANY WARRANTY; without even the implied warranty of \
                         MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.",
                    );
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        "In order to accelerate Code Production, I make heavy use of LLMs (notably Claude and Gemini). \
                         Significant parts of the code stem from Claude."
                    );
                });

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(12.0);

                self.graphics.ui(ui);
            });
    }
}