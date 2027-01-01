//! What can be entered in the target box: addresses, ranges, hostnames and URLs.

use std::net::{IpAddr, Ipv4Addr};

use crate::net::{http_ping, scope};

/// Entering more targets than this at once in the target box, by ranges
/// (`a.b.c.d/n`) or one by one, is refused outright (with a specific error)
/// rather than silently expanding into thousands of continuous pingers from
/// a typo'd prefix length.
pub(super) const MAX_SWEEP_HOSTS: u64 = 512;

/// The hostname in the target box, `None` while it is empty or holds IP
/// addresses or ranges. Only looks at the shape of the text, since it runs
/// every frame; `PingForm::submission` does the real validation.
pub(super) fn hostname_in(input: &str) -> Option<String> {
    let host = match http_ping::parse_url(input) {
        Some(Ok(url)) => url.host,
        Some(Err(_)) => return None,
        None => input.trim().to_owned(),
    };
    let is_address = |part: &str| {
        let base = part.split(['%', '/']).next().unwrap_or(part);
        base.trim().parse::<IpAddr>().is_ok()
    };
    let mut parts = host.split(',').map(str::trim).filter(|p| !p.is_empty()).peekable();
    parts.peek()?;
    if parts.all(is_address) { None } else { Some(host) }
}

/// One comma-separated part of the target box, expanded into its literal
/// address(es) - a single IP, or every host address in a CIDR range.
/// Returns `None` (not `Err`) for anything that isn't IP/CIDR shaped at
/// all, since that's the cue to fall back to DNS
/// resolution instead of treating this as a mistyped range - only a part
/// that clearly *looks* like a CIDR but is malformed or too large produces
/// an actual error, since silently trying to resolve "10.0.0.0/33" as a
/// hostname would be a worse experience than saying why it didn't work.
pub(super) fn expand_target_part(part: &str) -> Option<Result<Vec<(IpAddr, u32)>, String>> {
    // A literal address, with the interface it needs if it is link-local
    // (`fe80::1%eth0`); an address that can't be used as typed is an error
    // with the reason, not a hostname to try.
    if let Some(literal) = scope::parse_literal(part) {
        return Some(literal.map(|target| vec![target]));
    }
    let (base, len) = part.split_once('/')?;
    let Ok(base_ip) = base.trim().parse::<IpAddr>() else {
        return None; // doesn't look like a CIDR after all
    };
    let Ok(prefix_len) = len.trim().parse::<u8>() else {
        return Some(Err(format!("'{part}': invalid prefix length")));
    };
    Some(expand_cidr(base_ip, prefix_len).map(|addrs| addrs.into_iter().map(|ip| (ip, 0)).collect()))
}

fn expand_cidr(base: IpAddr, prefix_len: u8) -> Result<Vec<IpAddr>, String> {
    match base {
        IpAddr::V4(v4) => expand_cidr_v4(v4, prefix_len),
        IpAddr::V6(_) => {
            Err("IPv6 CIDR sweeps aren't supported - the ranges are far too large to \
                 enumerate. Ping the addresses individually instead."
                .to_owned())
        }
    }
}

/// Expands an IPv4 CIDR range into its individual host addresses, excluding
/// the network/broadcast addresses (except for a /31, RFC 3021, where both
/// addresses are point-to-point-usable, and a /32, which is just the one
/// address).
fn expand_cidr_v4(base: Ipv4Addr, prefix_len: u8) -> Result<Vec<IpAddr>, String> {
    if prefix_len > 32 {
        return Err(format!("'/{prefix_len}' isn't a valid IPv4 prefix length"));
    }
    let host_bits = 32 - u32::from(prefix_len);
    let total_addresses: u64 = 1u64 << host_bits;
    if total_addresses > MAX_SWEEP_HOSTS {
        return Err(format!(
            "That range has too many addresses to sweep at once (limit: {MAX_SWEEP_HOSTS} \
             hosts) - use a smaller subnet, or ping specific addresses individually"
        ));
    }

    let base_u32 = u32::from(base);
    let mask = !0u32 << host_bits;
    let network = base_u32 & mask;
    let broadcast = network | !mask;

    let addrs: Vec<IpAddr> = match host_bits {
        0 => vec![IpAddr::V4(Ipv4Addr::from(network))],
        1 => (network..=broadcast).map(|a| IpAddr::V4(Ipv4Addr::from(a))).collect(),
        _ => ((network + 1)..broadcast).map(|a| IpAddr::V4(Ipv4Addr::from(a))).collect(),
    };
    Ok(addrs)
}
