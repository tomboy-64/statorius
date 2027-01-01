//! Where the target (`.ips`) and DNS server (`.dns`) lists are kept: in the
//! user's config directory. An installed program can't write to its own
//! directory (`/usr/bin`, `Program Files`). Lists that earlier versions saved
//! there are still found.

use std::path::{Path, PathBuf};

use eframe::egui;

use super::widgets::{GREEN, enter_pressed_in};

/// The directories to look in, the one to save to first.
fn directories() -> Vec<PathBuf> {
    let program = std::env::current_exe().ok().and_then(|exe| Some(exe.parent()?.to_owned()));
    // Tests leave the user's files alone.
    let config = if cfg!(test) { None } else { crate::graphics::config_dir() };
    config.into_iter().chain(program).collect()
}

fn save(filename: &str, contents: &str) -> Result<PathBuf, String> {
    save_in(&directories(), filename, contents)
}

/// Returns the list's path and contents.
fn load(filename: &str) -> Result<(PathBuf, String), String> {
    load_from(&directories(), filename)
}

/// Whether there is such a list, so that saving would replace it.
fn exists(filename: &str) -> bool {
    directories().iter().any(|d| d.join(filename).exists())
}

/// The name of the file for what the user typed: with the extension (such as
/// `.ips`), unless it is already there.
fn filename(typed: &str, extension: &str) -> Result<String, String> {
    let name = typed.trim();
    let name = name.strip_suffix(extension).unwrap_or(name);
    if name.is_empty() { Err("Enter a filename".to_owned()) } else { Ok(format!("{name}{extension}")) }
}

/// The row that asks for the name of a list to save or open, while `name` is
/// `Some`. Returns the name once the user confirms it with `button` or Enter;
/// "Cancel" closes the row. If it was `just_opened`, it gets the keyboard. Both
/// clear the `message` about the last attempt. `id` is the field's own: it
/// keeps the keyboard when something appears above it.
fn ask_name(
    ui: &mut egui::Ui,
    id: &str,
    label: &str,
    button: &str,
    name: &mut Option<String>,
    just_opened: bool,
    message: &mut Option<(bool, String)>,
) -> Option<String> {
    let typed = name.as_mut()?;
    let (confirmed, cancelled) = ui
        .horizontal(|ui| {
            ui.label(label);
            let field = egui::TextEdit::singleline(typed).id(egui::Id::new(id));
            let field = ui.add(field.desired_width(200.0).hint_text("filename"));
            if just_opened {
                field.request_focus();
            }
            let enter = enter_pressed_in(&field);
            (ui.button(button).clicked() || enter, ui.small_button("Cancel").clicked())
        })
        .inner;
    let confirmed = confirmed.then(|| typed.clone());
    if cancelled {
        *name = None;
    }
    if cancelled || just_opened {
        *message = None;
    }
    confirmed
}

/// Asks whether to replace the list named `existing`; true if the user wants
/// that.
fn ask_to_overwrite(ui: &mut egui::Ui, existing: &str) -> bool {
    let row = ui.horizontal(|ui| {
        ui.colored_label(egui::Color32::from_rgb(210, 150, 60), format!("'{existing}' already exists."));
        ui.button("Overwrite").clicked()
    });
    row.inner
}

/// The icons and rows for saving and opening one kind of list, and what came
/// of the last attempt. Only one of the two rows is open at a time.
pub struct ListDialog {
    /// Such as `.ips`; also tells the input fields of the tabs apart.
    extension: &'static str,
    /// What the lists consist of, for the messages, e.g. `target`.
    entry: &'static str,
    /// What is typed as the name to save to, while that row is open.
    save_as: Option<String>,
    /// The existing file that saving would replace, until the user has said
    /// whether to do that.
    overwrite: Option<String>,
    /// What is typed as the name to open, while that row is open.
    open: Option<String>,
    /// Whether the row was opened in this frame.
    just_opened: bool,
    /// `(is_error, message)`, until the next attempt begins or is cancelled.
    message: Option<(bool, String)>,
}

/// What the user wants done with a list, see `ListDialog::save` and `load`.
pub enum ListRequest {
    Save { name: String, overwrite: bool },
    Open { name: String },
}

impl ListDialog {
    pub fn new(extension: &'static str, entry: &'static str) -> Self {
        Self { extension, entry, save_as: None, overwrite: None, open: None, just_opened: false, message: None }
    }

    /// The icons at the right end of the current row.
    pub fn ui_icons(&mut self, ui: &mut egui::Ui, save_hover: &str, open_hover: &str) {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            // Twice the size of the text, so that they look like buttons.
            let icon = |icon: &str| egui::RichText::new(icon).size(26.0);
            let open = ui.button(icon("\u{1F4C1}")).on_hover_text(open_hover).clicked(); // 📁
            let save = ui.button(icon("\u{1F4BE}")).on_hover_text(save_hover).clicked(); // 💾
            self.just_opened = open || save;
            if self.just_opened {
                self.save_as = save.then(String::new);
                self.open = open.then(String::new);
            }
        });
    }

    /// The rows below, if one is open. To be called in the same frame as
    /// `ui_icons`, which opens them.
    pub fn ui_rows(&mut self, ui: &mut egui::Ui) -> Option<ListRequest> {
        let mut request = None;
        let id = |action: &str| format!("{action} {}", self.extension);
        let (save_id, open_id) = (id("save"), id("open"));
        let name = ask_name(ui, &save_id, "Save as:", "Save", &mut self.save_as, self.just_opened, &mut self.message);
        if let Some(name) = name {
            request = Some(ListRequest::Save { name, overwrite: false });
        }
        // The question only applies to the name it was asked for.
        let typed = self.save_as.as_ref().and_then(|name| filename(name, self.extension).ok());
        self.overwrite.take_if(|existing| typed.as_ref() != Some(existing));
        if let Some(existing) = &self.overwrite
            && ask_to_overwrite(ui, existing)
        {
            request = Some(ListRequest::Save { name: existing.clone(), overwrite: true });
        }
        let name = ask_name(ui, &open_id, "Open:", "Open", &mut self.open, self.just_opened, &mut self.message);
        if let Some(name) = name {
            request = Some(ListRequest::Open { name });
        }
        if request.is_some() {
            // What comes of it may change the rows above.
            ui.ctx().request_repaint();
        }
        request
    }

    pub fn ui_message(&self, ui: &mut egui::Ui) {
        if let Some((is_error, message)) = &self.message {
            ui.colored_label(if *is_error { egui::Color32::RED } else { GREEN }, message);
        }
    }

    /// Saves `contents`, a list of `count` entries, as `typed` (with the
    /// extension added if it is missing). Unless `overwrite` is set, a list of
    /// that name is kept and the user asked first. If there is nothing to save,
    /// `contents` says why.
    pub fn save(&mut self, typed: &str, overwrite: bool, contents: Result<(usize, String), &str>) {
        self.overwrite = None;
        self.message = match self.try_save(typed, overwrite, contents) {
            Ok(Some(saved)) => {
                self.save_as = None;
                Some((false, saved))
            }
            Ok(None) => None,
            Err(e) => Some((true, e)),
        };
    }

    /// Returns the message about the saved list, or `None` if the user has to
    /// be asked first.
    fn try_save(
        &mut self,
        typed: &str,
        overwrite: bool,
        contents: Result<(usize, String), &str>,
    ) -> Result<Option<String>, String> {
        let filename = filename(typed, self.extension)?;
        let (count, contents) = contents?;
        if !overwrite && exists(&filename) {
            self.overwrite = Some(filename);
            return Ok(None);
        }
        let path = save(&filename, &contents)?;
        Ok(Some(format!("Saved {count} {}(s) to {}", self.entry, path.display())))
    }

    /// Reads the list `typed`. If that fails, it says so and returns `None`;
    /// otherwise the row stays open until `close`.
    pub fn load(&mut self, typed: &str) -> Option<(PathBuf, String)> {
        match filename(typed, self.extension).and_then(|filename| load(&filename)) {
            Ok(list) => Some(list),
            Err(e) => {
                self.report(true, e);
                None
            }
        }
    }

    /// Closes the row for opening a list, along with the message.
    pub fn close(&mut self) {
        self.open = None;
        self.message = None;
    }

    pub fn report(&mut self, is_error: bool, message: String) {
        self.message = Some((is_error, message));
    }

    #[cfg(test)]
    pub fn message(&self) -> Option<&(bool, String)> {
        self.message.as_ref()
    }

    /// The name being typed for saving a list.
    #[cfg(test)]
    pub fn save_name(&self) -> Option<&str> {
        self.save_as.as_deref()
    }

    /// The list the user is asked about.
    #[cfg(test)]
    pub fn asks_to_overwrite(&self) -> Option<&str> {
        self.overwrite.as_deref()
    }
}

const NO_DIRECTORY: &str = "Could not determine the config directory";

fn save_in(directories: &[PathBuf], filename: &str, contents: &str) -> Result<PathBuf, String> {
    let directory = directories.first().ok_or(NO_DIRECTORY)?;
    let path = directory.join(filename);
    std::fs::create_dir_all(directory)
        .and_then(|()| std::fs::write(&path, contents))
        .map_err(|e| format!("Failed to save '{}': {e}", path.display()))?;
    Ok(path)
}

fn load_from(directories: &[PathBuf], filename: &str) -> Result<(PathBuf, String), String> {
    let mut paths = directories.iter().map(|d| d.join(filename));
    let first = paths.clone().next().ok_or(NO_DIRECTORY)?;
    let path = paths.find(|p| Path::exists(p)).unwrap_or(first);
    match std::fs::read_to_string(&path) {
        // Notepad and others on Windows begin a file with a byte order mark.
        Ok(contents) => Ok((path, contents.trim_start_matches('\u{feff}').to_owned())),
        Err(e) => Err(format!("Failed to open '{}': {e}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_filename_needs_more_than_the_extension() {
        for typed in ["office", " office ", "office.ips"] {
            assert_eq!(filename(typed, ".ips"), Ok("office.ips".to_owned()));
        }
        assert!(filename(" ", ".ips").is_err() && filename(".ips", ".ips").is_err());
    }

    #[test]
    fn lists_are_saved_for_the_user_and_old_ones_still_found() {
        let base = std::env::temp_dir().join(format!("statorius-test-lists-{}", std::process::id()));
        let (config, program) = (base.join("config"), base.join("program"));
        std::fs::create_dir_all(&program).unwrap();
        let directories = [config.clone(), program.clone()];

        std::fs::write(program.join("old.ips"), "192.0.2.1").unwrap();
        assert_eq!(load_from(&directories, "old.ips"), Ok((program.join("old.ips"), "192.0.2.1".to_owned())));

        // The config directory doesn't exist yet.
        assert_eq!(save_in(&directories, "old.ips", "192.0.2.2"), Ok(config.join("old.ips")));
        assert_eq!(load_from(&directories, "old.ips"), Ok((config.join("old.ips"), "192.0.2.2".to_owned())));
        assert_eq!(std::fs::read_to_string(program.join("old.ips")).unwrap(), "192.0.2.1");

        std::fs::write(config.join("notepad.ips"), "\u{feff}192.0.2.1\r\n192.0.2.2").unwrap();
        assert_eq!(load_from(&directories, "notepad.ips").unwrap().1, "192.0.2.1\r\n192.0.2.2");

        let error = load_from(&directories, "none.ips").unwrap_err();
        assert!(error.contains(&config.join("none.ips").display().to_string()), "{error}");
        assert!(save_in(&directories, "no/such/directory.ips", "").is_err());
        assert!(save_in(&[], "a.ips", "").is_err() && load_from(&[], "a.ips").is_err());
        std::fs::remove_dir_all(base).unwrap();
    }
}
