//! Times of day in the time zone of this computer. No date/time crate is a
//! dependency of this project, so the operating system is asked for the
//! difference to UTC, and the rest is a little arithmetic.

/// `unix_ms` -> `"YYYY-MM-DD HH:MM:SS UTC+01:00"` in local time, or in UTC if
/// the time zone can't be told.
pub(super) fn format_timestamp(unix_ms: u64) -> String {
    let secs = (unix_ms / 1000) as i64;
    format_with_offset(secs, utc_offset(secs).unwrap_or(0))
}

/// `offset` is how many seconds local time is ahead of UTC.
fn format_with_offset(unix_secs: i64, offset: i64) -> String {
    let local = unix_secs + offset;
    let (y, m, d) = civil_from_days(local.div_euclid(86400));
    let secs_of_day = local.rem_euclid(86400);
    let (h, mi, s) = (secs_of_day / 3600, secs_of_day % 3600 / 60, secs_of_day % 60);
    let zone = match offset / 60 {
        0 => String::new(),
        minutes => {
            let sign = if minutes < 0 { '-' } else { '+' };
            format!("{sign}{:02}:{:02}", minutes.abs() / 60, minutes.abs() % 60)
        }
    };
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC{zone}")
}

/// How many seconds local time was ahead of UTC at that time, which depends on
/// daylight saving time.
#[cfg(target_os = "linux")]
fn utc_offset(unix_secs: i64) -> Option<i64> {
    let time = unix_secs as libc::time_t;
    let mut local = std::mem::MaybeUninit::<libc::tm>::zeroed();
    // SAFETY: both pointers are valid for the call, and an all-zero `tm` is a
    // valid value, whatever the call does.
    let local = unsafe {
        if libc::localtime_r(&time, local.as_mut_ptr()).is_null() {
            return None;
        }
        local.assume_init()
    };
    Some(local.tm_gmtoff as i64)
}

#[cfg(windows)]
fn utc_offset(unix_secs: i64) -> Option<i64> {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{
        FileTimeToSystemTime, SystemTimeToFileTime, SystemTimeToTzSpecificLocalTime,
    };
    /// Windows counts in steps of 100 ns since 1601.
    const STEPS_PER_SEC: i64 = 10_000_000;
    const SECS_1601_TO_1970: i64 = 11_644_473_600;

    let steps = ((unix_secs + SECS_1601_TO_1970) * STEPS_PER_SEC) as u64;
    let utc = FILETIME { dwLowDateTime: steps as u32, dwHighDateTime: (steps >> 32) as u32 };
    let (mut utc_date, mut local_date) = (SYSTEMTIME::default(), SYSTEMTIME::default());
    let mut local = FILETIME::default();
    // SAFETY: every pointer is valid for its call; no time zone means the
    // current one.
    let ok = unsafe {
        FileTimeToSystemTime(&utc, &mut utc_date) != 0
            && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc_date, &mut local_date) != 0
            && SystemTimeToFileTime(&local_date, &mut local) != 0
    };
    let local = (u64::from(local.dwHighDateTime) << 32) | u64::from(local.dwLowDateTime);
    ok.then_some((local as i64 - steps as i64) / STEPS_PER_SEC)
}

/// Howard Hinnant's well-known public-domain algorithm for turning a day count
/// since the Unix epoch into a proleptic-Gregorian (year, month, day),
/// reproduced here as-is.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_calendar_dates() {
        for (secs, text) in [
            (0, "1970-01-01 00:00:00 UTC"),
            (951_782_399, "2000-02-28 23:59:59 UTC"),
            (951_782_400, "2000-02-29 00:00:00 UTC"),
            (1_798_761_599, "2026-12-31 23:59:59 UTC"),
            (4_107_542_400, "2100-03-01 00:00:00 UTC"),
        ] {
            assert_eq!(format_with_offset(secs, 0), text);
        }
    }

    #[test]
    fn local_times_name_their_difference_to_utc() {
        for (secs, offset, text) in [
            (1_798_761_599, 3600, "2027-01-01 00:59:59 UTC+01:00"),
            (1_798_761_600, -12_600, "2026-12-31 20:30:00 UTC-03:30"),
            (0, -3600, "1969-12-31 23:00:00 UTC-01:00"),
        ] {
            assert_eq!(format_with_offset(secs, offset), text);
        }
    }

    /// Whatever the zone of this computer is.
    #[test]
    fn the_system_knows_the_difference_to_utc() {
        let offset = utc_offset(1_798_761_600).unwrap();
        assert!(offset.abs() <= 14 * 3600 && offset % 60 == 0, "{offset}");
    }
}
