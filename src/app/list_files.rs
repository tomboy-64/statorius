//! Where the target (`.ips`) and DNS server (`.dns`) lists are kept: in the
//! user's config directory. An installed program can't write to its own
//! directory (`/usr/bin`, `Program Files`). Lists that earlier versions saved
//! there are still found.

use std::path::{Path, PathBuf};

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
