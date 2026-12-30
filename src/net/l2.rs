//! Layer-2 capability probing + readiness classification.
//!
//! Raw Ethernet frame construction/injection needs Npcap on Windows and a
//! raw/promiscuous-capable socket on Linux. This module answers one
//! question up front, without ever trying to acquire privileges itself: *can this process already do that, as launched, and if
//! not, would elevation plausibly fix it?*
//!
//! On Linux it opens an interface to find out, preferably the loopback one,
//! since briefly toggling promiscuous mode there can't affect any real
//! traffic. On Windows it only reads Npcap's settings.

#[cfg(not(windows))]
use crate::pcap::{Capture, Device};

/// Three-state readiness - "impossible outright" and "possible but needs
/// elevation" need very different UI treatment (permanently disabled vs.
/// clickable-with-a-prompt), so a plain bool isn't enough.
#[derive(Debug, Clone)]
pub enum L2Readiness {
    /// Already works with the privileges we were launched with - activating
    /// L2 mode can spawn the helper directly, no prompt needed.
    Ready { detail: String },
    /// pcap/Npcap is present and a usable interface exists (loopback, or a
    /// real interface as a fallback), but opening it in promiscuous mode
    /// failed - overwhelmingly likely a privilege issue, so activating L2
    /// mode will try to launch the helper elevated.
    NeedsElevation { detail: String },
    /// pcap/Npcap itself isn't usable here at all (not installed, or no
    /// interface at all - loopback or otherwise - could be found to probe
    /// against) - no amount of elevation would help, so the checkbox stays
    /// permanently disabled.
    Unavailable { detail: String },
}

/// One-time, unprivileged startup probe. Never attempts to acquire
/// privileges - it only classifies what's already true.
///
/// No adapter may be opened or even listed here: if Npcap is restricted to
/// administrators, that alone makes `wpcap.dll` show a UAC prompt (its own
/// `NpcapHelper.exe`, once per process), and the helper would need another one.
/// So this goes by Npcap's settings.
#[cfg(windows)]
pub fn probe_l2_readiness() -> L2Readiness {
    if let Err(e) = crate::pcap::load() {
        return L2Readiness::Unavailable { detail: e.to_string() };
    }
    if super::windows_elevate::npcap_is_admin_only() && !super::windows_elevate::is_elevated() {
        return L2Readiness::NeedsElevation {
            detail: "Npcap is installed for administrators only. The first L2 ping or DHCP capture \
                     asks once (UAC) to run a small helper process elevated."
                .to_owned(),
        };
    }
    L2Readiness::Ready { detail: "Npcap is installed and needs no elevation.".to_owned() }
}

/// One-time, unprivileged startup probe. Never attempts to acquire
/// privileges - it only classifies what's already true.
#[cfg(not(windows))]
pub fn probe_l2_readiness() -> L2Readiness {
    match find_probe_target_and_test() {
        FindResult::NoDevices(e) => L2Readiness::Unavailable {
            detail: format!("Could not enumerate network devices: {e}"),
        },
        FindResult::NoUsableDevice => L2Readiness::Unavailable {
            detail: "pcap reported zero network devices on this system.".to_owned(),
        },
        FindResult::Probed {
            name,
            result: Ok(()),
        } => L2Readiness::Ready {
            detail: format!("Verified: opened '{name}' in promiscuous mode."),
        },
        FindResult::Probed {
            name,
            result: Err(e),
        } => L2Readiness::NeedsElevation {
            detail: format!(
                "Opening '{name}' in promiscuous mode failed: {e}. {}",
                platform_requirements()
            ),
        },
    }
}

#[cfg(not(windows))]
enum FindResult {
    NoDevices(crate::pcap::Error),
    NoUsableDevice,
    Probed {
        name: String,
        result: Result<(), crate::pcap::Error>,
    },
}

/// Find a device we can genuinely open in promiscuous mode, and test it.
///
/// So: try the loopback interface first if one exists (safest,
/// since toggling promiscuous mode there can't affect real traffic), then
/// fall through every other device pcap knows about, in enumeration order,
/// actually attempting the open on each rather than pre-judging it by
/// flags. First success wins; if every candidate fails, report the last
/// failure (as good a representative as any of "what's actually wrong
/// here").
///
/// Linux's non-Ethernet pcap pseudo-devices are the one thing that needs
/// filtering out up front
/// (`bluetooth0`, `nflog`, `nfqueue`, `usbmon0`, `dbus-system`, the `any`
/// meta-device, ...). Those are real entries in `Device::list()`, but
/// they're captured through an entirely different kernel mechanism than
/// `AF_PACKET` (Bluetooth HCI monitoring, netfilter logging, USB
/// monitoring, ...), so opening one proves nothing about whether this
/// process can do genuine raw Ethernet capture - on a fully unprivileged
/// process with zero capabilities, `bluetooth0` opened here without error,
/// while the real interface right behind it in the device list failed
/// outright. Excluded by name below rather than by flags, since there's no
/// structured "this is a real Ethernet-style interface" flag to check.
#[cfg(not(windows))]
const NON_ETHERNET_PSEUDO_DEVICE_PREFIXES: &[&str] =
    &["bluetooth", "nflog", "nfqueue", "usbmon", "dbus-", "any"];

#[cfg(not(windows))]
fn find_probe_target_and_test() -> FindResult {
    let mut devices = match Device::list() {
        Ok(d) => d,
        Err(e) => return FindResult::NoDevices(e),
    };
    devices.retain(|d| {
        !NON_ETHERNET_PSEUDO_DEVICE_PREFIXES
            .iter()
            .any(|prefix| d.name.starts_with(prefix))
    });
    if devices.is_empty() {
        return FindResult::NoUsableDevice;
    }

    if let Some(idx) = devices.iter().position(|d| d.flags.is_loopback()) {
        devices.swap(0, idx);
    }

    let mut last_failure: Option<(String, crate::pcap::Error)> = None;
    for device in devices {
        let name = device.name.clone();
        match try_open_promiscuous(device) {
            Ok(()) => return FindResult::Probed { name, result: Ok(()) },
            Err(e) => last_failure = Some((name, e)),
        }
    }

    // Every candidate failed. `last_failure` is guaranteed Some here since
    // we already returned early above for an empty device list.
    let (name, e) = last_failure.expect("devices was non-empty, so a failure was recorded");
    FindResult::Probed {
        name,
        result: Err(e),
    }
}

/// Briefly open (and immediately close, on scope exit) a promiscuous-mode
/// capture handle on `device`. No packets are ever read - opening and
/// closing the handle is the entire test. `device` may be a loopback
/// interface or, when none is available, a real one (see
/// `find_probe_target_and_test`); either way this never blocks waiting for
/// traffic and never reads a single packet, so it's safe to run against a
/// live interface.
#[cfg(not(windows))]
fn try_open_promiscuous(device: Device) -> Result<(), crate::pcap::Error> {
    let _capture = Capture::from_device(device)?
        .promisc(true)
        .snaplen(65535)
        .timeout(50)
        .open()?;
    Ok(())
}

/// What this platform needs for the probe above to succeed - folded into
/// `NeedsElevation`'s detail text, and echoed in the UI tooltip.
#[cfg(target_os = "linux")]
fn platform_requirements() -> &'static str {
    "On Linux this needs CAP_NET_RAW. The first L2 ping or DHCP capture asks \
     once (via pkexec) to run a small helper process elevated."
}

#[cfg(not(any(target_os = "linux", windows)))]
fn platform_requirements() -> &'static str {
    "This platform's raw-capture permission model isn't documented here yet."
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    /// What it has to say depends on where the tests run.
    #[test]
    fn readiness_agrees_with_what_can_be_opened() {
        let devices = Device::list().unwrap_or_default();
        let loopback = devices.into_iter().find(|d| d.flags.is_loopback());
        match (probe_l2_readiness(), loopback.map(try_open_promiscuous)) {
            (L2Readiness::Ready { detail }, _) => assert!(detail.contains("Verified")),
            (L2Readiness::NeedsElevation { detail }, opened) => {
                assert!(!matches!(opened, Some(Ok(()))));
                assert!(detail.ends_with(platform_requirements()), "{detail}");
            }
            (L2Readiness::Unavailable { detail }, opened) => assert!(opened.is_none(), "{detail}"),
        }
    }
}
