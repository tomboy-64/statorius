//! Where the target (`.ips`) and DNS server (`.dns`) lists are kept: in the
//! user's config directory. An installed program can't write to its own
//! directory (`/usr/bin`, `Program Files`). Lists that earlier versions saved
//! there are still found.

use std::path::{Path, PathBuf};

use eframe::egui;

use super::widgets::enter_pressed_in;

/// The directories to look in, the one to save to first.
fn directories() -> Vec<PathBuf> {
    let program = std::env::current_exe().ok().and_then(|exe| Some(exe.parent()?.to_owned()));
    // Tests leave the user's files alone.
    let config = if cfg!(test) { None } else { crate::graphics::config_dir() };
    config.into_iter().chain(program).collect()
}

pub fn save(filename: &str, contents: &str) -> Result<PathBuf, String> {
    save_in(&directories(), filename, contents)
}

/// Returns the list's path and contents.
pub fn load(filename: &str) -> Result<(PathBuf, String), String> {
    load_from(&directories(), filename)
}

/// Whether there is such a list, so that saving would replace it.
pub fn exists(filename: &str) -> bool {
    directories().iter().any(|d| d.join(filename).exists())
}

/// The name of the file for what the user typed: with the extension (such as
/// `.ips`), unless it is already there.
pub fn filename(typed: &str, extension: &str) -> Result<String, String> {
    let name = typed.trim();
    let name = name.strip_suffix(extension).unwrap_or(name);
    if name.is_empty() { Err("Enter a filename".to_owned()) } else { Ok(format!("{name}{extension}")) }
}

/// The row that asks for the name of a list to save or open, while `name` is
/// `Some`. Returns the name once the user confirms it with `button` or Enter;
/// "Cancel" closes the row. If it was `just_opened`, it gets the keyboard. Both
/// clear the `message` about the last attempt. `id` is the field's own: it
/// keeps the keyboard when something appears above it.
pub fn ask_name(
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
pub fn ask_to_overwrite(ui: &mut egui::Ui, existing: &str) -> bool {
    let row = ui.horizontal(|ui| {
        ui.colored_label(egui::Color32::from_rgb(210, 150, 60), format!("'{existing}' already exists."));
        ui.button("Overwrite").clicked()
    });
    row.inner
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
