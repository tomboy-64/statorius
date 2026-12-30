//! DHCPv4 (RFC 2131/RFC 2132) packet parsing and option decoding, layered on
//! top of `l2_frame`'s Ethernet/VLAN/IPv4/UDP building blocks, plus the wire
//! types shared with DHCPv6 (`dhcpv6.rs` decodes that into the same
//! `DhcpMessageWire`). This module only ever *reads* captured traffic for
//! the "DHCP" tab's passive exchange log - there's no DHCP client or server
//! here, and nothing it does ever sends a packet.
//!
//! Option **names** (and, for a subset, how to render their **value**)
//! come from a bundled lookup table (`dhcp_options.json`, embedded into
//! the binary at compile time via `include_str!` and parsed once on first
//! use) rather than being hardcoded in this file. Only the best-known
//! options carry a `format` hint - see the comment at the top of that
//! file. Every other option gets its IANA-registered name and is rendered
//! as a plain hex dump of its raw bytes. Decoding coverage is extended by
//! editing the JSON, not this module.

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::ops::Range;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use pnet_base::MacAddr;
use serde::{Deserialize, Serialize};

use super::dhcpv6::{decode_domains, length_prefixed_list};

const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
/// Fixed BOOTP header length (RFC 951/2131), up to but not including the
/// 4-byte magic cookie that marks "this is DHCP, not plain BOOTP".
const BOOTP_FIXED_LEN: usize = 236;
const CHADDR_RANGE: Range<usize> = 28..44;
const SNAME_RANGE: Range<usize> = 44..108;
const FILE_RANGE: Range<usize> = 108..236;

/// Which protocol a captured message belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub enum DhcpVersion {
    #[default]
    V4,
    V6,
}

impl DhcpVersion {
    pub fn label(self) -> &'static str {
        match self {
            Self::V4 => "DHCPv4",
            Self::V6 => "DHCPv6",
        }
    }
}

/// One decoded option, ready for the UI - `name`, `data_type` and `value`
/// are all already human-readable strings, so the GUI side never needs to
/// know anything about DHCP itself. (`code` is 16 bits wide for DHCPv6; a
/// DHCPv4 option code fits in the low byte.)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpOptionWire {
    pub code: u16,
    pub name: String,
    /// How this option is encoded on the wire (e.g. "IPv4 address (4
    /// bytes)", "unsigned 8-bit integer") - derived from the same `format`
    /// hint used to render `value`, so the two never disagree.
    pub data_type: String,
    pub value: String,
}

/// One captured DHCPv4/BOOTP or DHCPv6 message, fully decoded - what the
/// helper sends to the GUI (`L2Message::DhcpEvent`) as soon as it's
/// captured, and what `dhcp_state::DhcpState` groups by `(version, xid)` on
/// the GUI side.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpMessageWire {
    /// Milliseconds since the Unix epoch - `Instant`/`SystemTime` aren't
    /// serde-friendly across the IPC boundary, so this is the wire-safe
    /// form; the UI formats it for display.
    pub captured_at_unix_ms: u64,
    #[serde(default)]
    pub version: DhcpVersion,
    /// The transaction id: 32 bits in DHCPv4, 24 bits in DHCPv6 (for a
    /// relay message, that of the message it carries).
    pub xid: u32,
    /// "DHCPDISCOVER" etc. (resolved from option 53 via the lookup table),
    /// or a fallback label for BOOTP traffic that carries no option 53 at
    /// all.
    pub message_type: String,
    pub client_mac: Option<String>,
    /// Only ever `Some` for a nonzero address - these fixed BOOTP fields
    /// are always present on the wire, but 0.0.0.0 means "not set" and
    /// isn't worth showing.
    pub ciaddr: Option<String>,
    pub yiaddr: Option<String>,
    pub siaddr: Option<String>,
    pub giaddr: Option<String>,
    pub vlan: Option<u16>,
    pub options: Vec<DhcpOptionWire>,
    /// DHCPv6 only: the client's and the server's DUID (options 1 and 2),
    /// already formatted.
    #[serde(default)]
    pub client_duid: Option<String>,
    #[serde(default)]
    pub server_duid: Option<String>,
    /// DHCPv6 only: IPv6 source and destination of the captured packet.
    #[serde(default)]
    pub src_ip: Option<String>,
    #[serde(default)]
    pub dst_ip: Option<String>,
    /// DHCPv6 only: every address and prefix carried in the message's
    /// IA_NA / IA_TA / IA_PD options (`2001:db8::5`, `2001:db8:1::/56`).
    #[serde(default)]
    pub addresses: Vec<String>,
}

/// Scan one TLV option area (RFC 2132 §2): 1 byte code, 1 byte length,
/// `length` bytes of value - except `Pad`(0) and `End`(255), which have no
/// length byte at all. Repeated codes are merged by concatenation (RFC
/// 3396, for options too long to fit in one 255-byte slot), which is also
/// exactly what's needed to fold the overloaded `sname`/`file` areas back
/// into the same option space as the primary one.
fn scan_options(buf: &[u8], out: &mut BTreeMap<u8, Vec<u8>>) {
    let mut i = 0;
    while i < buf.len() {
        let code = buf[i];
        if code == 0 {
            i += 1; // Pad
            continue;
        }
        if code == 255 {
            break; // End
        }
        if i + 1 >= buf.len() {
            break; // truncated - no length byte to read
        }
        let len = buf[i + 1] as usize;
        let start = i + 2;
        let end = (start + len).min(buf.len());
        out.entry(code).or_default().extend_from_slice(&buf[start..end]);
        if end < start + len {
            break; // truncated mid-value - nothing sane left after this
        }
        i = end;
    }
}

/// Raw, undecoded view of one captured message - built purely from bytes,
/// with no knowledge of the lookup table yet.
struct DhcpCore {
    xid: u32,
    ciaddr: Ipv4Addr,
    yiaddr: Ipv4Addr,
    siaddr: Ipv4Addr,
    giaddr: Ipv4Addr,
    client_mac: Option<MacAddr>,
    options: BTreeMap<u8, Vec<u8>>,
}

/// Parse a UDP payload as a BOOTP/DHCP message (RFC 2131 §2) - `None` for
/// anything too short, or missing the magic cookie, or with a nonsensical
/// `op` (this also quietly rejects non-DHCP traffic that happened to land
/// on ports 67/68).
fn parse_core(payload: &[u8]) -> Option<DhcpCore> {
    if payload.len() < BOOTP_FIXED_LEN + 4 {
        return None;
    }
    if payload[BOOTP_FIXED_LEN..BOOTP_FIXED_LEN + 4] != MAGIC_COOKIE {
        return None;
    }
    let op = payload[0];
    if op != 1 && op != 2 {
        return None; // not BOOTREQUEST or BOOTREPLY
    }
    let htype = payload[1];
    let hlen = payload[2] as usize;
    let xid = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let ciaddr = Ipv4Addr::new(payload[12], payload[13], payload[14], payload[15]);
    let yiaddr = Ipv4Addr::new(payload[16], payload[17], payload[18], payload[19]);
    let siaddr = Ipv4Addr::new(payload[20], payload[21], payload[22], payload[23]);
    let giaddr = Ipv4Addr::new(payload[24], payload[25], payload[26], payload[27]);

    // htype 1 / hlen 6 is Ethernet (by far the common case for anything
    // this app would ever capture); anything else, we don't know how to
    // read as a MAC, so leave it unset rather than guessing.
    let chaddr = &payload[CHADDR_RANGE];
    let client_mac = if htype == 1 && hlen == 6 {
        Some(MacAddr::new(
            chaddr[0], chaddr[1], chaddr[2], chaddr[3], chaddr[4], chaddr[5],
        ))
    } else {
        None
    };

    let mut options: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
    scan_options(&payload[BOOTP_FIXED_LEN + 4..], &mut options);

    // RFC 2131 §4.1 / §3.19: Option 52 ("Option Overload") says the legacy
    // `sname`/`file` fields have been reused to carry more options, for
    // messages too big to fit everything in the primary options area.
    if let Some(overload) = options.get(&52).and_then(|v| v.first().copied()) {
        if overload & 1 != 0 {
            scan_options(&payload[FILE_RANGE], &mut options);
        }
        if overload & 2 != 0 {
            scan_options(&payload[SNAME_RANGE], &mut options);
        }
    }

    Some(DhcpCore {
        xid,
        ciaddr,
        yiaddr,
        siaddr,
        giaddr,
        client_mac,
        options,
    })
}

/// Parse+decode a UDP payload into a ready-to-send `DhcpMessageWire`, if it
/// looks like a BOOTP/DHCP message. `vlan` is passed through from the
/// captured frame's link-layer info - it isn't part of the DHCP payload
/// itself, just useful context to keep attached to the message.
pub fn parse_dhcp_message(payload: &[u8], vlan: Option<u16>) -> Option<DhcpMessageWire> {
    let core = parse_core(payload)?;
    let captured_at_unix_ms = now_unix_ms();

    let message_type = core
        .options
        .get(&53)
        .and_then(|v| v.first())
        .map(|code| message_type_name(*code))
        .unwrap_or_else(|| "BOOTP (no message type option)".to_owned());

    let options = core
        .options
        .iter()
        .map(|(code, raw)| decode_option(*code, raw))
        .collect();

    Some(DhcpMessageWire {
        captured_at_unix_ms,
        version: DhcpVersion::V4,
        xid: core.xid,
        message_type,
        client_mac: core.client_mac.map(|m| m.to_string()),
        ciaddr: non_zero(core.ciaddr),
        yiaddr: non_zero(core.yiaddr),
        siaddr: non_zero(core.siaddr),
        giaddr: non_zero(core.giaddr),
        vlan,
        options,
        client_duid: None,
        server_duid: None,
        src_ip: None,
        dst_ip: None,
        addresses: Vec::new(),
    })
}

/// Milliseconds since the Unix epoch, for `captured_at_unix_ms`.
pub(super) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn non_zero(addr: Ipv4Addr) -> Option<String> {
    if addr.is_unspecified() {
        None
    } else {
        Some(addr.to_string())
    }
}

// ---------------------------------------------------------------------
// Lookup table: option names/formats + message type names, bundled at
// compile time (`include_str!`) and parsed once on first use (a plain
// `OnceLock`, not a build-time const - `serde_json` parsing isn't
// `const fn`-able, and re-parsing a small embedded string once per process
// is not worth avoiding). Decoding coverage is extended purely by
// editing `dhcp_options.json`, never this file.
// ---------------------------------------------------------------------

const LOOKUP_JSON: &str = include_str!("dhcp_options.json");

#[derive(Debug, Deserialize)]
struct OptionDef {
    name: String,
    #[serde(default)]
    format: Option<String>,
    /// The standard this option is defined in (e.g. "RFC 3442"). `None`
    /// for options where that isn't confidently recorded yet - see the
    /// comment at the top of `dhcp_options.json`.
    #[serde(default)]
    rfc: Option<String>,
    /// A one-line explainer of what the option means, for the same
    /// tooltip `rfc` feeds.
    #[serde(default)]
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawOptionDef {
    code: u8,
    #[serde(flatten)]
    def: OptionDef,
}

#[derive(Debug, Deserialize)]
struct RawMessageTypeDef {
    code: u8,
    name: String,
}

#[derive(Debug, Deserialize)]
struct LookupTable {
    options: Vec<RawOptionDef>,
    message_types: Vec<RawMessageTypeDef>,
}

struct Lookup {
    options: HashMap<u8, OptionDef>,
    message_types: HashMap<u8, String>,
}

fn lookup() -> &'static Lookup {
    static LOOKUP: OnceLock<Lookup> = OnceLock::new();
    LOOKUP.get_or_init(|| {
        let table: LookupTable = serde_json::from_str(LOOKUP_JSON)
            .expect("dhcp_options.json is bundled at compile time and must parse");
        Lookup {
            options: table.options.into_iter().map(|o| (o.code, o.def)).collect(),
            message_types: table
                .message_types
                .into_iter()
                .map(|m| (m.code, m.name))
                .collect(),
        }
    })
}

fn message_type_name(code: u8) -> String {
    lookup()
        .message_types
        .get(&code)
        .cloned()
        .unwrap_or_else(|| format!("Unknown ({code})"))
}

/// A short explainer plus the standard an option is defined in, for the
/// hover tooltip on that option's name in the UI - `None` if the lookup
/// table doesn't have that information for this code (most of RFC 2132
/// and the well-known later options do; a few obscure/legacy ones are
/// deliberately left blank rather than guessing at an RFC number).
pub fn option_help(version: DhcpVersion, code: u16) -> Option<String> {
    match version {
        DhcpVersion::V4 => u8::try_from(code).ok().and_then(option_help_v4),
        DhcpVersion::V6 => super::dhcpv6::option_help(code),
    }
}

fn option_help_v4(code: u8) -> Option<String> {
    let def = lookup().options.get(&code)?;
    match (&def.description, &def.rfc) {
        (Some(desc), Some(rfc)) => Some(format!("{desc}\n\n{rfc}")),
        (Some(desc), None) => Some(desc.clone()),
        (None, Some(rfc)) => Some(rfc.clone()),
        (None, None) => None,
    }
}

/// How a `format` hint (see `format_value`) is actually encoded on the
/// wire - shown as its own column in the UI, right next to the decoded
/// value. Kept in lock-step with `format_value` deliberately: every match
/// arm there has a corresponding one here, so the two can never describe
/// different encodings for the same option.
pub(super) fn type_label(format: Option<&str>) -> String {
    match format {
        Some("empty") => "none".to_owned(),
        Some("ipv4") => "IPv4 address (4 bytes)".to_owned(),
        Some("ipv4-list") => "list of IPv4 addresses (4 bytes each)".to_owned(),
        Some("string") => "string (ASCII/UTF-8, not null-terminated)".to_owned(),
        Some("bool") => "boolean (1 byte, 0 = no / nonzero = yes)".to_owned(),
        Some("u8") => "unsigned 8-bit integer".to_owned(),
        Some("u16") => "unsigned 16-bit integer (big-endian)".to_owned(),
        Some("u32") => "unsigned 32-bit integer (big-endian)".to_owned(),
        Some("i32") => "signed 32-bit integer (big-endian)".to_owned(),
        Some("duration-secs") => "unsigned 32-bit integer (big-endian, seconds)".to_owned(),
        Some("message-type") => "unsigned 8-bit integer (enumerated)".to_owned(),
        Some("domain-list") => "domain names (DNS label encoding)".to_owned(),
        Some("uri-list") => "list of length-prefixed URIs".to_owned(),
        Some("algorithm-list") => "list of 8-bit algorithm numbers".to_owned(),
        Some("option-code-list") => "list of 8-bit option codes".to_owned(),
        // "hex"/unrecognized/absent - `format_value` falls back to a hex
        // dump for exactly these same cases.
        _ => "raw bytes".to_owned(),
    }
}

/// Decode one raw option into its display name/type/value, using the
/// bundled lookup table for the name and (if present) a `format` hint for
/// both the type label and the value. A code the table doesn't list at all
/// (shouldn't normally happen - the table aims to cover every
/// IANA-registered tag) still gets a usable fallback rather than being
/// dropped.
fn decode_option(code: u8, raw: &[u8]) -> DhcpOptionWire {
    let (name, data_type, value) = match lookup().options.get(&code) {
        Some(def) => {
            let format = def.format.as_deref();
            let value = match format {
                Some(format) => format_value(format, raw),
                None => format_hex(raw),
            };
            (def.name.clone(), type_label(format), value)
        }
        None => (
            format!("Unknown option {code}"),
            type_label(None),
            format_hex(raw),
        ),
    };
    DhcpOptionWire {
        code: u16::from(code),
        name,
        data_type,
        value,
    }
}

/// Render one option's raw bytes according to its lookup-table `format`
/// hint. Unrecognized/absent formats (including plain `"hex"`) all fall
/// through to `format_hex` - the always-correct, if unlovely, default.
pub(super) fn format_value(format: &str, raw: &[u8]) -> String {
    match format {
        "empty" => String::new(),
        "ipv4" => raw
            .chunks_exact(4)
            .next()
            .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]).to_string())
            .unwrap_or_else(|| format_hex(raw)),
        "ipv4-list" => {
            let addrs: Vec<String> = raw
                .chunks_exact(4)
                .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]).to_string())
                .collect();
            if addrs.is_empty() {
                format_hex(raw)
            } else {
                addrs.join("\n")
            }
        }
        "string" => String::from_utf8_lossy(raw).trim_end_matches('\0').to_string(),
        "domain-list" => match decode_domains(raw) {
            Some(names) => names.join("\n"),
            None => format_hex(raw),
        },
        "uri-list" => match length_prefixed_list(raw) {
            Some(uris) if !uris.is_empty() => {
                uris.iter().map(|uri| String::from_utf8_lossy(uri)).collect::<Vec<_>>().join("\n")
            }
            _ => format_hex(raw),
        },
        // Of RFC 3118's algorithm numbers, as RFC 6704 uses them.
        "algorithm-list" if !raw.is_empty() => {
            let name = |n: &u8| if *n == 1 { "1 (HMAC-MD5)".to_owned() } else { n.to_string() };
            raw.iter().map(name).collect::<Vec<_>>().join(", ")
        }
        "bool" => match raw.first() {
            Some(0) => "No".to_owned(),
            Some(_) => "Yes".to_owned(),
            None => format_hex(raw),
        },
        "u8" => raw.first().map(|b| b.to_string()).unwrap_or_else(|| format_hex(raw)),
        "u16" => {
            if raw.len() >= 2 {
                u16::from_be_bytes([raw[0], raw[1]]).to_string()
            } else {
                format_hex(raw)
            }
        }
        "u32" => {
            if raw.len() >= 4 {
                u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]).to_string()
            } else {
                format_hex(raw)
            }
        }
        "i32" => {
            if raw.len() >= 4 {
                i32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]).to_string()
            } else {
                format_hex(raw)
            }
        }
        "duration-secs" => {
            if raw.len() >= 4 {
                format_duration(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
            } else {
                format_hex(raw)
            }
        }
        "message-type" => raw
            .first()
            .map(|c| message_type_name(*c))
            .unwrap_or_else(|| format_hex(raw)),
        "option-code-list" => {
            if raw.is_empty() {
                format_hex(raw)
            } else {
                raw.iter()
                    .map(|c| match lookup().options.get(c) {
                        Some(d) => format!("{} ({c})", d.name),
                        None => format!("Unknown ({c})"),
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            }
        }
        _ => format_hex(raw),
    }
}

/// `0xffffffff` (RFC 2131 §3.3: "infinite" lease) gets its own label rather
/// than printing out as roughly 136 years.
pub(super) fn format_duration(secs: u32) -> String {
    if secs == u32::MAX {
        return "infinite".to_owned();
    }
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else if secs < 86400 {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}d {}h", secs / 86400, (secs % 86400) / 3600)
    }
}

pub(super) fn format_hex(raw: &[u8]) -> String {
    if raw.is_empty() {
        return "(empty)".to_owned();
    }
    raw.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A message with these fixed fields and options, built by hand.
    fn message(op: u8, yiaddr: [u8; 4], options: &[u8]) -> Vec<u8> {
        let mut m = vec![0u8; BOOTP_FIXED_LEN];
        m[..4].copy_from_slice(&[op, 1, 6, 0]);
        m[4..8].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        m[16..20].copy_from_slice(&yiaddr);
        m[CHADDR_RANGE.start..CHADDR_RANGE.start + 6].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        m.extend(MAGIC_COOKIE);
        m.extend(options);
        m
    }

    fn value(msg: &DhcpMessageWire, code: u16) -> &str {
        &msg.options.iter().find(|o| o.code == code).unwrap().value
    }

    #[test]
    fn discover_is_decoded() {
        let options = [53, 1, 1, 12, 4, b'h', b'o', b's', b't', 55, 3, 1, 3, 6, 255];
        let msg = parse_dhcp_message(&message(1, [0; 4], &options), Some(42)).unwrap();
        assert_eq!((msg.version, msg.xid, msg.vlan), (DhcpVersion::V4, 0xdeadbeef, Some(42)));
        assert_eq!(msg.message_type, "DHCPDISCOVER");
        assert_eq!(msg.client_mac.as_deref(), Some("02:00:00:00:00:01"));
        assert_eq!((&msg.ciaddr, &msg.yiaddr, &msg.siaddr, &msg.giaddr), (&None, &None, &None, &None));
        assert_eq!(value(&msg, 12), "host");
        assert_eq!(value(&msg, 55), "Subnet Mask (1)\nRouter (3)\nDomain Server (6)");
    }

    #[test]
    fn ack_shows_address_lease_and_servers() {
        let options = [
            &[53, 1, 5, 1, 4, 255, 255, 255, 0, 3, 4, 10, 0, 0, 1, 6, 8, 10, 0, 0, 2, 10, 0, 0, 3][..],
            &[51, 4, 0, 1, 0x51, 0x80, 58, 4, 0xff, 0xff, 0xff, 0xff, 255],
        ]
        .concat();
        let msg = parse_dhcp_message(&message(2, [10, 0, 0, 50], &options), None).unwrap();
        assert_eq!(msg.message_type, "DHCPACK");
        assert_eq!(msg.yiaddr.as_deref(), Some("10.0.0.50"));
        assert_eq!(value(&msg, 1), "255.255.255.0");
        assert_eq!(value(&msg, 3), "10.0.0.1");
        assert_eq!(value(&msg, 6), "10.0.0.2\n10.0.0.3");
        assert_eq!(value(&msg, 51), "1d 0h");
        assert_eq!(value(&msg, 58), "infinite");
    }

    #[test]
    fn long_options_are_joined_from_their_parts() {
        let msg = parse_dhcp_message(&message(2, [0; 4], &[15, 3, b'a', b'b', b'.', 0, 15, 1, b'c', 255]), None);
        assert_eq!(value(&msg.unwrap(), 15), "ab.c");
    }

    #[test]
    fn overloaded_fields_hold_further_options() {
        for (overload, in_file, in_sname) in [(1, true, false), (2, false, true), (3, true, true)] {
            let mut m = message(2, [0; 4], &[52, 1, overload, 255]);
            m[FILE_RANGE.start..FILE_RANGE.start + 4].copy_from_slice(&[12, 1, b'f', 255]);
            m[SNAME_RANGE.start..SNAME_RANGE.start + 4].copy_from_slice(&[15, 1, b's', 255]);
            let msg = parse_dhcp_message(&m, None).unwrap();
            assert_eq!(msg.options.iter().any(|o| o.code == 12), in_file);
            assert_eq!(msg.options.iter().any(|o| o.code == 15), in_sname);
        }
    }

    #[test]
    fn bootp_and_unknown_values_get_a_label() {
        let msg = parse_dhcp_message(&message(1, [0; 4], &[]), None).unwrap();
        assert!(msg.message_type.starts_with("BOOTP"));
        let msg = parse_dhcp_message(&message(1, [0; 4], &[53, 1, 200, 254, 2, 0xab, 0xcd]), None).unwrap();
        assert_eq!(msg.message_type, "Unknown (200)");
        assert_eq!(value(&msg, 254), "ab:cd");
        let mut token_ring = message(1, [0; 4], &[]);
        token_ring[1] = 6;
        assert_eq!(parse_dhcp_message(&token_ring, None).unwrap().client_mac, None);
    }

    #[test]
    fn other_traffic_is_rejected_and_cut_off_messages_survive() {
        let full = message(2, [0; 4], &[53, 1, 5, 51, 4, 0, 0, 0, 60, 6, 4, 1, 1, 1, 1, 255]);
        for len in 0..full.len() {
            assert_eq!(parse_dhcp_message(&full[..len], None).is_some(), len >= BOOTP_FIXED_LEN + 4, "{len}");
        }
        let mut wrong_cookie = full.clone();
        wrong_cookie[BOOTP_FIXED_LEN] ^= 1;
        assert!(parse_dhcp_message(&wrong_cookie, None).is_none());
        let mut wrong_op = full;
        wrong_op[0] = 3;
        assert!(parse_dhcp_message(&wrong_op, None).is_none());
    }

    /// A value too short for its format is shown as raw bytes; no format may
    /// panic on any length.
    #[test]
    fn every_format_survives_values_of_any_length() {
        for def in lookup().options.values() {
            assert!(!def.name.is_empty());
            let Some(format) = def.format.as_deref() else { continue };
            assert_ne!(type_label(Some(format)), "raw bytes", "{}: unknown format {format}", def.name);
            for len in 0..=9 {
                format_value(format, &vec![0xff; len]);
            }
        }
        assert_eq!(format_value("ipv4", &[1, 2]), "01:02");
        assert_eq!(format_value("u32", &[]), "(empty)");
        assert_eq!(format_value("i32", &[0xff, 0xff, 0xf1, 0xf0]), "-3600");
    }

    #[test]
    fn durations_are_readable() {
        for (secs, text) in [(0, "0s"), (59, "59s"), (60, "1m 0s"), (3599, "59m 59s"), (3660, "1h 1m"), (90000, "1d 1h")] {
            assert_eq!(format_duration(secs), text);
        }
    }

    #[test]
    fn forcerenew_algorithms_are_listed() {
        let msg = parse_dhcp_message(&message(1, [0; 4], &[53, 1, 1, 145, 2, 1, 7, 255]), None);
        assert_eq!(value(&msg.unwrap(), 145), "1 (HMAC-MD5), 7");
    }

    #[test]
    fn domain_names_and_uri_lists_are_readable() {
        let name = b"\x04lost\x07example\x03com\x00";
        for (code, raw, want) in [
            (137, &name[..], "lost.example.com"),
            (147, name, "lost.example.com"),
            (213, name, "lost.example.com"),
            (143, b"\x00\x0fhttps://a.examp\x00\x0fhttps://b.examp", "https://a.examp\nhttps://b.examp"),
        ] {
            assert_eq!(decode_option(code, raw).value, want, "option {code}");
        }
        assert_eq!(decode_option(137, b"\x09lost").value, format_hex(b"\x09lost"));
        assert_eq!(decode_option(143, b"\x00\x09http").value, format_hex(b"\x00\x09http"));
    }
}
