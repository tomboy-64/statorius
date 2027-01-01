//! The form above the list: what to ping next, and how.

use std::sync::Arc;

use eframe::egui;
use hickory_resolver::proto::rr::RecordType;

use crate::app::dns_tab::QUERY_TYPE_CHOICES;
use crate::app::widgets::enter_pressed_in;
use crate::net::dns_ping::{DnsPingQuery, DEFAULT_DNS_NAME, DEFAULT_DNS_PORT};
use crate::net::http_ping::{self, HttpRequest};
use crate::state::{DEFAULT_ICMP_PAYLOAD_SIZE, PingMethod};

use super::target::hostname_in;

/// Port a UDP ping uses when the Port field is left empty at submit time -
/// DNS, since it's the most common thing worth a quick "is this open"
/// UDP check. TCP has no equivalent default; a fixed port there would be
/// far more likely to silently probe the wrong service than to guess
/// right, so it's left as a required field instead.
pub(super) const DEFAULT_UDP_PORT: u16 = 53;

/// The largest payload that fits into an IPv4 packet, after the IP and ICMP
/// headers.
const MAX_ICMP_PAYLOAD_SIZE: usize = 65_535 - 20 - 8;

/// The "Method" selector for *new* targets - a UI-only concept
/// distinct from `state::PingMethod`, which is what actually gets sent once
/// this (plus whatever's in the port/size field) is resolved into one. Each
/// already-running target keeps its own `PingMethod` regardless of what this
/// is currently set to - see `PingForm::method`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PingMethodChoice {
    Icmp,
    Tcp,
    Udp,
    Http,
    Dns,
}

/// Everything entered above the list, for the *next* submission.
#[derive(Clone, PartialEq)]
pub(super) struct PingForm {
    pub(super) target: String,
    pub(super) method: PingMethodChoice,
    /// Shared text field for the port, when `method` is TCP,
    /// UDP, HTTP or DNS - one field reused for all, since only one is ever shown
    /// at a time.
    pub(super) port: String,
    /// ICMP payload size in bytes, when `method` is ICMP.
    /// Defaults to `state::DEFAULT_ICMP_PAYLOAD_SIZE` as text.
    pub(super) icmp_size: String,
    /// Stop automatically after this many attempts - empty means
    /// unlimited (`PingRequest::count: None`).
    pub(super) count: String,
    /// Request path for an HTTP ping - empty means `/`.
    pub(super) http_path: String,
    /// SSL button of an HTTP ping.
    pub(super) http_tls: bool,
    /// `Host` name for an HTTP ping to an IP address - empty sends the
    /// address. Not used when the target is a hostname, which is its own
    /// `Host`.
    pub(super) http_host: String,
    /// Query of a DNS ping: name (empty means `dns_ping::DEFAULT_DNS_NAME`),
    /// record type and transport.
    pub(super) dns_name: String,
    pub(super) dns_type: RecordType,
    pub(super) dns_use_tcp: bool,
}

impl Default for PingForm {
    fn default() -> Self {
        Self {
            target: String::new(),
            method: PingMethodChoice::Icmp,
            port: String::new(),
            icmp_size: DEFAULT_ICMP_PAYLOAD_SIZE.to_string(),
            count: String::new(),
            http_path: String::new(),
            http_tls: false,
            http_host: String::new(),
            dns_name: String::new(),
            dns_type: RecordType::A,
            dns_use_tcp: false,
        }
    }
}

impl PingForm {
    /// Builds a `PingMethod` from the Method selector and its associated
    /// port/size field, exactly as currently typed. An empty port defaults
    /// to `DEFAULT_UDP_PORT` for UDP, 80 or, with SSL, 443 for HTTP and
    /// `DEFAULT_DNS_PORT` for DNS; TCP has no such default and errors instead, same as a non-numeric payload
    /// size or port. `hostname` is the target if it is a name rather than an
    /// address; HTTP then asks for that name instead of the Host field's.
    pub(super) fn method(&self, hostname: Option<&str>) -> Result<PingMethod, String> {
        match self.method {
            PingMethodChoice::Icmp => {
                let text = self.icmp_size.trim();
                let payload_size: usize = if text.is_empty() {
                    DEFAULT_ICMP_PAYLOAD_SIZE
                } else {
                    text.parse().ok().filter(|size| *size <= MAX_ICMP_PAYLOAD_SIZE).ok_or_else(|| {
                        format!("'{text}' isn't a valid ICMP payload size (0 to {MAX_ICMP_PAYLOAD_SIZE})")
                    })?
                };
                Ok(PingMethod::Icmp { payload_size })
            }
            PingMethodChoice::Tcp => {
                let text = self.port.trim();
                if text.is_empty() {
                    return Err("Enter a port, e.g. 443".to_owned());
                }
                let port: u16 = text
                    .parse()
                    .map_err(|_| format!("'{text}' isn't a valid port number"))?;
                Ok(PingMethod::Tcp { port })
            }
            PingMethodChoice::Udp => {
                let text = self.port.trim();
                let port: u16 = if text.is_empty() {
                    DEFAULT_UDP_PORT
                } else {
                    text.parse().map_err(|_| format!("'{text}' isn't a valid port number"))?
                };
                Ok(PingMethod::Udp { port })
            }
            PingMethodChoice::Http => {
                let text = self.port.trim();
                let port: u16 = if text.is_empty() {
                    http_ping::default_port(self.http_tls)
                } else {
                    text.parse().map_err(|_| format!("'{text}' isn't a valid port number"))?
                };
                let host = hostname.unwrap_or(&self.http_host);
                let request = HttpRequest::new(host, &self.http_path, self.http_tls)?;
                Ok(PingMethod::Http { port, request: Arc::new(request) })
            }
            PingMethodChoice::Dns => {
                let text = self.port.trim();
                let port: u16 = if text.is_empty() {
                    DEFAULT_DNS_PORT
                } else {
                    text.parse().map_err(|_| format!("'{text}' isn't a valid port number"))?
                };
                let query = DnsPingQuery::new(
                    &self.dns_name,
                    self.dns_type,
                    self.dns_use_tcp,
                )?;
                Ok(PingMethod::Dns { port, query: Arc::new(query) })
            }
        }
    }

    /// Parses the Count field - empty means unlimited (`None`).
    pub(super) fn count(&self) -> Result<Option<u32>, String> {
        let text = self.count.trim();
        if text.is_empty() {
            return Ok(None);
        }
        let count: u32 =
            text.parse().map_err(|_| format!("'{text}' isn't a valid ping count"))?;
        if count == 0 {
            return Err("Count must be at least 1".to_owned());
        }
        Ok(Some(count))
    }

    /// Path and Host for an HTTP ping. A hostname target already says which
    /// host to ask for, so the Host field then only displays it; for an IP
    /// address (or range) it is free to edit. Returns whether Enter was pressed.
    pub(super) fn ui_http_fields(&mut self, ui: &mut egui::Ui) -> bool {
        let mut enter = false;
        ui.horizontal(|ui| {
            ui.label("Path:");
            enter |= enter_pressed_in(&ui.add(
                egui::TextEdit::singleline(&mut self.http_path)
                    .desired_width(180.0)
                    .hint_text("/"),
            )
                .on_hover_text("Path to request, with an optional ?query. Empty = /"));

            ui.label("Host:");
            match hostname_in(&self.target) {
                Some(mut name) => {
                    ui.add_enabled(
                        false,
                        egui::TextEdit::singleline(&mut name).desired_width(180.0),
                    )
                        .on_disabled_hover_text(
                            "The target is a hostname, so the server is asked for that name. To \
                             ask for another one, enter the server's IP address as target.",
                        );
                }
                None => {
                    enter |= enter_pressed_in(&ui.add(
                        egui::TextEdit::singleline(&mut self.http_host)
                            .desired_width(180.0)
                            .hint_text("the IP address"),
                    )
                        .on_hover_text(
                            "Name to ask the server at this IP address for (Host header), e.g. \
                             www.example.com. Needed if it serves several sites. Empty = the IP \
                             address itself.",
                        ));
                }
            }
        });
        enter
    }

    /// What a DNS ping asks the server for. Returns whether Enter was pressed.
    pub(super) fn ui_dns_fields(&mut self, ui: &mut egui::Ui) -> bool {
        let mut enter = false;
        ui.horizontal(|ui| {
            ui.label("Ask for:");
            let hint = if self.dns_type == RecordType::PTR { "203.0.113.5" } else { DEFAULT_DNS_NAME };
            enter |= enter_pressed_in(&ui.add(
                egui::TextEdit::singleline(&mut self.dns_name)
                    .desired_width(180.0)
                    .hint_text(hint),
            )
                .on_hover_text(format!(
                    "Name to ask the target, a DNS server, for. Empty = {DEFAULT_DNS_NAME}, \
                     '.' = the root zone. With type PTR also an IP address. Every response \
                     counts, also NXDOMAIN or REFUSED - only none at all is a failure."
                )));
            egui::ComboBox::from_id_salt("ping_dns_type")
                .selected_text(self.dns_type.to_string())
                .show_ui(ui, |ui| {
                    for ty in QUERY_TYPE_CHOICES {
                        ui.selectable_value(&mut self.dns_type, *ty, ty.to_string());
                    }
                });
            ui.checkbox(&mut self.dns_use_tcp, "TCP").on_hover_text(
                "Query over TCP instead of UDP. UDP switches to TCP by itself for a truncated \
                 response.",
            );
        });
        enter
    }
}
