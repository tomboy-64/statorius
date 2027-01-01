//! What the result of a scan means, and what to do about it.

use super::{BASE_SIZE, Doubt, Scan, tcp_headers};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Info,
    Warn,
    Bad,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub severity: Severity,
    pub title: String,
    pub text: String,
    /// The path itself has a problem with packet sizes, or the result isn't
    /// certain.
    pub about_mtu: bool,
}

impl Message {
    pub fn new(severity: Severity, title: impl Into<String>, text: impl Into<String>) -> Self {
        Self { severity, title: title.into(), text: text.into(), about_mtu: false }
    }

    fn about_mtu(mut self) -> Self {
        self.about_mtu = true;
        self
    }
}

/// Where a path MTU usually comes from.
fn usual_reason(mtu: u32) -> Option<&'static str> {
    Some(match mtu {
        1280 => "the smallest that IPv6 allows, which many tunnels use",
        1420 => "the usual one of a WireGuard tunnel",
        1450 => "the usual one of a VXLAN network",
        1460 => "the usual one of networks in the Google cloud",
        1476 => "the usual one of a GRE tunnel",
        1480 => "the usual one of an IP-in-IP or 6in4 tunnel",
        1492 => "the usual one of PPPoE",
        1500 => "that of Ethernet without jumbo frames",
        _ => return None,
    })
}

fn percent(share: f64) -> f64 {
    (share * 100.0).round().max(1.0)
}

pub fn explain(scan: &Scan) -> Vec<Message> {
    use Severity::*;
    let mut messages = scan.problems.clone();
    let mut add = |message| messages.push(message);
    let finished = scan.end.is_some();
    let headers = tcp_headers(scan.ipv6());
    let kind = if scan.ipv6() { "ICMPv6 type 2 (packet too big)" } else { "ICMP type 3 code 4 (fragmentation needed)" };
    let interface = scan.interface_limit();
    let below_interface = |mtu: u32| interface.is_some_and(|interface| mtu < interface);

    let small = scan.baseline.clone();
    if small.lost > 0 && small.answered() > 0 {
        let size = scan.base;
        add(Message::new(
            if small.loss() >= 0.05 { Bad } else { Warn },
            format!("{} % packet loss, also for small packets", percent(small.loss())),
            format!(
                "{} of {} pings of {size} bytes got no reply. That isn't an MTU problem. Each size is tried more often because of it.",
                small.lost, small.sent
            ),
        ));
    }
    if small.unsteady() {
        add(Message::new(
            Warn,
            "The round trip varies a lot",
            format!(
                "Between {:.0} and {:.0} ms for the same size: something on the path is congested, or a radio link is poor. The scan sends more slowly and waits longer.",
                small.fastest * 1000.0,
                small.slowest * 1000.0
            ),
        ));
    }

    let too_big = scan.too_big();
    let doubt = scan.doubt();
    match (scan.mtu(), &scan.icmp.received) {
        // Silence, and no router said why.
        (Some(_), None) if scan.icmp.silent && !finished => add(Message::new(
            Warn,
            "Large packets disappear without a message",
            format!(
                "Nobody reported them as too big, while {} bytes pass. That is taken as \"too big\" once it has happened several times.",
                scan.base
            ),
        )),
        (Some(mtu), None) if scan.icmp.silent && doubt.is_none() => {
            let fits = mtu.saturating_sub(headers);
            let avoided = scan.mss.is_some_and(|(mss, or_more)| mss <= fits && !or_more);
            let effect = if avoided {
                format!(
                    "TCP connections to this target aren't affected, as its MSS is small enough, but others may be. Let {kind} through on the way."
                )
            } else {
                format!(
                    "Connections can open and then hang. Let {kind} through on the way, or limit the MSS to {fits} on the router."
                )
            };
            let text = format!("Larger packets disappear, and no message about it arrives. {effect}");
            add(Message::new(Warn, format!("Black hole above {mtu} bytes"), text).about_mtu());
            if small.loss() > 0.0 {
                add(Message::new(
                    Info,
                    "The limit isn't certain",
                    format!(
                        "Larger packets got no answer, but this path also loses small ones ({} %). The limit is probably right; a second scan would confirm it.",
                        percent(small.loss())
                    ),
                ));
            }
        }
        (Some(_), Some((Some(stated), from))) if finished => {
            let measured = scan.outward().unwrap_or_default();
            let who = from.map_or_else(|| "A router".to_owned(), |ip| ip.to_string());
            if too_big.is_some() && measured < *stated {
                add(Message::new(
                    Warn,
                    "A router states a wrong MTU",
                    format!("{who} said {stated}, but only {measured} bytes pass. Programs that rely on it lose their larger packets. There is probably a second, narrower link behind it that reports nothing. Limiting the MSS to {} on the router helps TCP.", measured.saturating_sub(headers)),
                )
                .about_mtu());
            } else if too_big.is_some() && measured > *stated {
                add(Message::new(
                    Info,
                    "A router states a smaller MTU than there is",
                    format!("{who} said {stated}, but {measured} bytes pass."),
                ));
            }
        }
        _ => {}
    }

    if finished {
        if let (Some(inward), Some(outward)) = (scan.inward_limit(), scan.outward())
            && inward != outward
            && doubt.is_none()
        {
            add(Message::new(
                Warn,
                "The directions differ",
                format!("{outward} bytes reach the target, but only {inward} bytes come back. The two directions probably take different ways."),
            )
            .about_mtu());
        }
        if let (Some(ping), Some(tcp), Some(_)) = (scan.ping.passed, scan.tcp_out.passed, scan.ping.too_big) {
            // Replies to pings that can't come back explain it as well.
            if tcp > ping && scan.inward_limit().is_none_or(|inward| inward > ping) {
                add(Message::new(
                    Info,
                    "Larger packets pass with TCP than with ping",
                    format!(
                        "{tcp} instead of {ping} bytes. A firewall probably limits the size of pings, so the TCP result counts."
                    ),
                ));
            }
        }
        if let (Some(ping), Some(tcp), Some(_)) = (scan.ping.passed, scan.tcp_out.passed, scan.tcp_out.too_big)
            && ping > tcp
        {
            add(Message::new(
                Warn,
                "Larger packets pass with ping than with TCP",
                format!("{ping} instead of {tcp} bytes. A device on the way treats TCP differently, for example a firewall or a VPN."),
            )
            .about_mtu());
        }
        if let (Some((mss, or_more)), Some(mtu)) = (scan.mss, scan.mtu()) {
            let fits = mtu.saturating_sub(headers);
            if mss > fits && scan.icmp.received.is_none() && scan.icmp.silent && doubt.is_none() {
                add(Message::new(
                    Warn,
                    "The MSS doesn't fit the path",
                    format!(
                        "The target announces {mss}{}, but the path carries {fits}. No router on the way corrects it.",
                        if or_more { " or more" } else { "" }
                    ),
                )
                .about_mtu());
            } else if mss == fits && !or_more && below_interface(mtu) {
                add(Message::new(
                    Info,
                    "The MSS fits the path",
                    format!(
                        "The target announces {mss}, or a router on the way corrects it. TCP connections avoid the problem that way."
                    ),
                ));
            } else if mss < fits && !or_more {
                add(Message::new(
                    Info,
                    "The target wants smaller segments than the path allows",
                    format!("It announces an MSS of {mss}, or a router on the way lowers it, while {fits} would fit."),
                ));
            }
        }
    }

    if let Some(limit) = &scan.limit {
        let after = limit.after.map_or_else(|| "this computer".to_owned(), |(hop, ip)| format!("hop {hop} ({ip})"));
        let before = if limit.before_is_target { "the target".to_owned() } else { format!("hop {}", limit.before) };
        let size = too_big.unwrap_or_default();
        let text = match limit.after {
            Some(_) => format!("{size} bytes still get to {after}, but not to {before}."),
            None => format!("{size} bytes don't even get to {before}."),
        };
        add(Message::new(Info, format!("The limit is between {after} and {before}"), text));
    }
    if let (true, true, Some(mtu)) = (finished, scan.exact(), scan.mtu()) {
        if below_interface(mtu) {
            if let Some(reason) = usual_reason(mtu) {
                add(Message::new(Info, format!("{mtu} is a common MTU"), format!("It is {reason}.")));
            }
        } else if Some(mtu) == interface {
            add(Message::new(
                Info,
                "Nothing on the path is narrower than this computer",
                format!("Packets as large as the interface allows reach the target ({mtu} bytes)."),
            ));
        }
    }
    if let Some(remembered) = scan.remembered {
        add(Message::new(
            Info,
            format!("This computer already assumed a path MTU of {remembered}"),
            if cfg!(windows) {
                "It learned that from an earlier connection, and sends nothing larger for some minutes."
            } else {
                "It learned that from an earlier connection, and limits TCP to it for some minutes. Pings aren't affected by that."
            },
        ));
    }
    if scan.changed {
        add(Message::new(
            Warn,
            "The path changed during the scan",
            "A size that had passed failed later, or the other way round. Scan again to be sure.",
        )
        .about_mtu());
    }
    if finished && scan.mtu().is_some() && !scan.exact() {
        let mtu = scan.mtu().unwrap_or_default();
        let sizes = match scan.upper() {
            Some(too_big) => format!("The limit is between {mtu} and {} bytes.", too_big - 1),
            None => format!("{mtu} bytes pass, and larger packets got no answer."),
        };
        let inexact = |why: &str| Message::new(Warn, "The result isn't exact", format!("{sizes} {why}")).about_mtu();
        let message = match (doubt, scan.upper()) {
            (Some(Doubt::Loss), _) => inexact(
                "Even small packets got lost during this step, so this may be packet loss and not a limit. Scan again when the network is less busy.",
            ),
            (Some(Doubt::NoReplies), _) => inexact("The target stopped answering before that was clear."),
            (None, Some(_)) => inexact("Scan again when the network is less busy."),
            (None, None) => {
                let chosen = scan.request.largest.filter(|size| mtu >= *size);
                let why = chosen
                    .map(|size| format!("no more than {size} bytes were to be tried"))
                    .or_else(|| scan.tcp_out.note.clone().filter(|_| scan.tcp_out.passed.is_some()));
                let why = why.map_or_else(String::new, |why| format!(" ({why})"));
                Message::new(
                    Info,
                    "The path may carry more",
                    format!("{mtu} bytes pass; larger packets weren't tried{why}."),
                )
            }
        };
        add(message);
    }
    let usual_base = scan.largest.map_or(BASE_SIZE, |largest| largest.min(BASE_SIZE));
    if finished {
        let way_back = if scan.tcp_in.too_big.is_some() { "measured exactly" } else { "measured" };
        let lanes = [&scan.ping, &scan.tcp_out, &scan.tcp_in];
        if scan.tcp_in.doubt == Some(Doubt::Loss) && !(scan.limited_inward() && doubt.is_some()) {
            add(Message::new(
                Warn,
                "The way back isn't clear",
                format!(
                    "Even small packets got lost while it was tested, so it couldn't be {way_back}. Scan again when the network is less busy."
                ),
            ));
        }
        if lanes.iter().any(|lane| lane.doubt == Some(Doubt::NoReplies)) {
            let missing = if scan.tcp_out.doubt.is_some() { "TCP" } else { "the way back" };
            add(Message::new(
                Warn,
                "The target stopped answering",
                format!(
                    "It no longer answered requests, not even small ones. It may limit connections, so {missing} couldn't be {way_back}. Wait a few minutes or try another port."
                ),
            ));
        }
    }
    let pings = scan.baseline.answered() > 0;
    if scan.base < usual_base && (pings || scan.tcp_out.passed.is_some()) {
        add(Message::new(
            Info,
            format!("{} of {usual_base} bytes don't pass", if pings { "Pings" } else { "TCP segments" }),
            format!("{} bytes do, so the search starts there.", scan.base),
        ));
    }
    messages.sort_by_key(|message| std::cmp::Reverse(message.severity as u8));
    messages
}
