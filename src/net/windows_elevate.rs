//! Windows-only: trigger a UAC elevation prompt for a copy of ourselves via
//! `ShellExecuteW`'s "runas" verb - the same mechanism behind any "Run as
//! administrator" action in Explorer.

#![cfg(target_os = "windows")]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
use windows_sys::Win32::UI::Shell::{IsUserAnAdmin, SE_ERR_ACCESSDENIED, ShellExecuteW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Whether this process already runs with administrator rights.
pub fn is_elevated() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

/// The installer's option "Restrict Npcap driver's access to Administrators
/// only". See "Npcap Developer's Guide" for where it is kept.
pub fn npcap_is_admin_only() -> bool {
    let key = to_wide(r"SYSTEM\CurrentControlSet\Services\npcap\Parameters");
    let name = to_wide("AdminOnly");
    let mut value = 0u32;
    let mut size = size_of::<u32>() as u32;
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&raw mut value).cast(),
            &mut size,
        )
    };
    result == 0 && value != 0
}

/// Launch `exe args` elevated. Returns as soon as the OS accepts the
/// request - it does NOT wait for the launched process to do anything, and
/// deliberately gives back no process handle (`ShellExecuteW` doesn't
/// provide one). Liveness of the resulting process is tracked entirely over
/// the IPC connection afterward, not here.
pub fn shell_execute_runas(exe: &Path, args: &str) -> Result<(), String> {
    let operation = to_wide("runas");
    let file = to_wide(&exe.display().to_string());
    let params = to_wide(args);

    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            operation.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            // The helper is headless (no window of its own to show) - this
            // only matters pre-0.4.1, before `main.rs` marked the whole
            // binary as the "windows" subsystem: without it, the OS would
            // otherwise hand the re-exec'd `--l2-helper` process its own
            // console window regardless of `SW_HIDE`'s ancestor here, since
            // subsystem console allocation isn't controlled by `nShowCmd`.
            // Kept as `SW_HIDE` (rather than reverting to `SW_SHOWNORMAL`)
            // as a second layer of defense either way.
            SW_HIDE,
        )
    };

    // Per the Win32 docs: success is any value > 32; values <= 32 are error
    // codes (with the same meanings as `FindExecutable`'s).
    let code = result as isize;
    if code > 32 {
        Ok(())
    } else if code == SE_ERR_ACCESSDENIED as isize || code == 1223 {
        // The first is what a declined prompt gives, 1223 is ERROR_CANCELLED.
        Err("Elevation was declined (the UAC prompt was cancelled).".to_owned())
    } else {
        Err(format!("ShellExecuteW failed (code {code})."))
    }
}