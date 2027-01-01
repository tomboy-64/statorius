//! The form above the list: what to ping next, and how.

use std::net::IpAddr;
use std::sync::Arc;

use eframe::egui;
use hickory_resolver::proto::rr::RecordType;

use crate::app::dns_tab::QUERY_TYPE_CHOICES;
use crate::app::widgets::enter_pressed_in;
use crate::net::dns_ping::{DnsPingQuery, DEFAULT_DNS_NAME, DEFAULT_DNS_PORT};
use crate::net::http_ping::{self, HttpRequest};
use crate::state::{DEFAULT_ICMP_PAYLOAD_SIZE, PingMethod, PingRequest};

use super::target::{MAX_SWEEP_HOSTS, expand_target_part, hostname_in};

/// Port a UDP ping uses when the Port field is left empty at submit time -
/// DNS, since it's the most common thing worth a quick "is this open"
/// UDP check. TCP has no equivalent default; a fixed port there would be
/// far more likely to silently probe the wrong service than to guess
/// right, so it's left as a required field instead.
const DEFAULT_UDP_PORT: u16 = 53;

/// The largest payload that fits into an IPv4 packet, after the IP and ICMP
/// headers.
const MAX_ICMP_PAYLOAD_SIZE: usize = 65_535 - 20 - 8;

/// The "Method" selector for *new* targets - a UI-only concept
/// distinct from `state::PingMethod`, which is what actually gets sent once
/// this (plus whatever's in the port/size field) is resolved into one. Each
/// already-running target keeps its own `PingMethod` regardless of what this
/// is currently set to - see `PingForm::ping_method`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PingMethodChoice {
    Icmp,
    Tcp,
    Udp,
    Http,
    Dns,
}

impl PingMethodChoice {
    const ALL: [Self; 5] = [Self::Icmp, Self::Tcp, Self::Udp, Self::Http, Self::Dns];

    fn label(self) -> &'static str {
        match self {
            Self::Icmp => "ICMP",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Http => "HTTP",
            Self::Dns => "DNS",
        }
    }
}

/// What a submitted form asks for.
pub(super) enum Submission {
    /// The addresses are known, so their pings can start.
    Addresses(Vec<PingRequest>),
    /// A hostname to look up first, with what to do with its addresses.
    Hostname { name: String, method: PingMethod, count: Option<u32> },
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
    /// Checks the whole form, without changing or starting anything. Each
    /// comma-separated part of the target is expanded on its own: a literal
    /// IP, or a CIDR range (`a.b.c.d/n`) into every host address in it. A
    /// single part that looks like neither is a hostname; mixing hostnames
    /// with addresses isn't supported.
    pub(super) fn submission(&self) -> Result<Submission, String> {
        let target = self.target.trim();
        if target.is_empty() {
            return Err("Enter a target, e.g. 192.168.1.1 or example.com".to_owned());
        }
        let parts: Vec<&str> = target.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
        let mut addresses = Vec::new();
        let mut name = None;
        for part in &parts {
            match expand_target_part(part) {
                Some(expanded) => addresses.push(expanded),
                None => name = name.or(Some(part)),
            }
        }

        if name.is_none() && !parts.is_empty() {
            let addresses = addresses.into_iter().collect::<Result<Vec<_>, _>>()?.concat();
            if addresses.len() as u64 > MAX_SWEEP_HOSTS {
                return Err(format!(
                    "These are {} addresses, too many to ping at once (limit: {MAX_SWEEP_HOSTS})",
                    addresses.len()
                ));
            }
            let (method, count) = (self.ping_method(None)?, self.ping_count()?);
            let request = |(target, scope): (IpAddr, u32)| PingRequest {
                target,
                scope,
                method: method.clone(),
                count,
                label: None,
            };
            return Ok(Submission::Addresses(addresses.into_iter().map(request).collect()));
        }

        if let (Some(name), true) = (name, parts.len() > 1) {
            return Err(format!(
                "Several targets at once have to be IP addresses or ranges. Enter '{name}' on its own."
            ));
        }
        if target.contains(char::is_whitespace) {
            return Err(format!("'{target}' isn't a hostname. Separate several IP addresses with commas."));
        }
        // The other fields are checked now, so a bad one is reported before
        // the lookup instead of after it.
        let (method, count) = (self.ping_method(Some(target))?, self.ping_count()?);
        Ok(Submission::Hostname { name: target.to_owned(), method, count })
    }

    /// With HTTP selected, spreads a pasted `http://` or `https://` URL over
    /// the target, port and path fields and the SSL button; the Host field is
    /// emptied, because the URL's own host is the one to ask for.
    pub(super) fn spread_url(&mut self) -> Result<(), String> {
        if self.method != PingMethodChoice::Http {
            return Ok(());
        }
        if let Some(url) = http_ping::parse_url(&self.target).transpose()? {
            self.target = url.host;
            self.http_tls = url.tls;
            self.port = url.port.map(|p| p.to_string()).unwrap_or_default();
            self.http_path = url.path;
            self.http_host.clear();
        }
        Ok(())
    }

    /// Builds a `PingMethod` from the Method selector and its fields, exactly
    /// as currently typed. `hostname` is the target if it is a name rather
    /// than an address; HTTP then asks for that name instead of the Host
    /// field's.
    pub(super) fn ping_method(&self, hostname: Option<&str>) -> Result<PingMethod, String> {
        Ok(match self.method {
            PingMethodChoice::Icmp => PingMethod::Icmp { payload_size: self.payload_size()? },
            PingMethodChoice::Tcp => PingMethod::Tcp { port: self.port_number()? },
            PingMethodChoice::Udp => PingMethod::Udp { port: self.port_number()? },
            PingMethodChoice::Http => {
                let port = self.port_number()?;
                let host = hostname.unwrap_or(&self.http_host);
                let request = HttpRequest::new(host, &self.http_path, self.http_tls)?;
                PingMethod::Http { port, request: Arc::new(request) }
            }
            PingMethodChoice::Dns => {
                let port = self.port_number()?;
                let query = DnsPingQuery::new(&self.dns_name, self.dns_type, self.dns_use_tcp)?;
                PingMethod::Dns { port, query: Arc::new(query) }
            }
        })
    }

    fn payload_size(&self) -> Result<usize, String> {
        let text = self.icmp_size.trim();
        if text.is_empty() {
            return Ok(DEFAULT_ICMP_PAYLOAD_SIZE);
        }
        text.parse()
            .ok()
            .filter(|size| *size <= MAX_ICMP_PAYLOAD_SIZE)
            .ok_or_else(|| format!("'{text}' isn't a valid ICMP payload size (0 to {MAX_ICMP_PAYLOAD_SIZE})"))
    }

    /// The port an empty Port field stands for; `None` if one has to be
    /// entered.
    fn default_port(&self) -> Option<u16> {
        match self.method {
            PingMethodChoice::Icmp | PingMethodChoice::Tcp => None,
            PingMethodChoice::Udp => Some(DEFAULT_UDP_PORT),
            PingMethodChoice::Http => Some(http_ping::default_port(self.http_tls)),
            PingMethodChoice::Dns => Some(DEFAULT_DNS_PORT),
        }
    }

    fn port_number(&self) -> Result<u16, String> {
        match self.port.trim() {
            "" => self.default_port().ok_or_else(|| "Enter a port, e.g. 443".to_owned()),
            text => text.parse().map_err(|_| format!("'{text}' isn't a valid port number")),
        }
    }

    /// Parses the Count field - empty means unlimited (`None`).
    pub(super) fn ping_count(&self) -> Result<Option<u32>, String> {
        let text = self.count.trim();
        if text.is_empty() {
            return Ok(None);
        }
        let count: u32 = text.parse().map_err(|_| format!("'{text}' isn't a valid ping count"))?;
        if count == 0 {
            return Err("Count must be at least 1".to_owned());
        }
        Ok(Some(count))
    }
}

impl PingForm {
    /// The rows below the target: the method, its fields and the count.
    /// Returns whether Enter was pressed in one of the fields.
    pub(super) fn ui_method(&mut self, ui: &mut egui::Ui) -> bool {
        let mut enter = false;
        ui.horizontal(|ui| {
            ui.label("Method:");
            egui::ComboBox::from_id_salt("ping_method_choice")
                .selected_text(self.method.label())
                .show_ui(ui, |ui| {
                    for choice in PingMethodChoice::ALL {
                        ui.selectable_value(&mut self.method, choice, choice.label());
                    }
                });

            if self.method == PingMethodChoice::Http {
                self.ui_ssl_button(ui);
            }
            enter |= match self.method {
                PingMethodChoice::Icmp => self.ui_payload_size(ui),
                _ => self.ui_port(ui),
            };

            ui.label("Count:");
            let field = egui::TextEdit::singleline(&mut self.count)
                .desired_width(40.0)
                .hint_text("\u{221e}"); // ∞
            let hover = "Stop automatically after this many attempts. Empty = unlimited.";
            enter |= enter_pressed_in(&ui.add(field).on_hover_text(hover));

            ui.label("Target box also takes a subnet, e.g. 192.168.1.0/24");
        });

        enter
            | match self.method {
                PingMethodChoice::Http => self.ui_http_fields(ui),
                PingMethodChoice::Dns => self.ui_dns_fields(ui),
                _ => false,
            }
    }

    fn ui_payload_size(&mut self, ui: &mut egui::Ui) -> bool {
        ui.label("Payload size:");
        let field = egui::TextEdit::singleline(&mut self.icmp_size)
            .desired_width(50.0)
            .hint_text(DEFAULT_ICMP_PAYLOAD_SIZE.to_string());
        enter_pressed_in(&ui.add(field).on_hover_text(
            "Bytes of ICMP payload per echo request - the default matches classic \
             `ping`. A larger size can help surface fragmentation/MTU issues along \
             the path.",
        ))
    }

    fn ui_ssl_button(&mut self, ui: &mut egui::Ui) {
        let mut text = egui::RichText::new("SSL");
        if !self.http_tls {
            text = text.strikethrough();
        }
        let hover = "Use HTTPS and check the server's certificate. A bad certificate \
                     is shown in yellow, the request is made regardless.";
        if ui.add(egui::Button::new(text).selected(self.http_tls)).on_hover_text(hover).clicked() {
            self.http_tls = !self.http_tls;
        }
    }

    fn ui_port(&mut self, ui: &mut egui::Ui) -> bool {
        let (hint, hover) = match (self.method, self.default_port()) {
            (_, None) => ("e.g. 443".to_owned(), "Required - there's no default TCP port.".to_owned()),
            (PingMethodChoice::Udp, Some(port)) => {
                (port.to_string(), format!("Defaults to {port} (DNS) if left empty."))
            }
            (_, Some(port)) => (port.to_string(), format!("Defaults to {port} if left empty.")),
        };
        ui.label("Port:");
        let field = egui::TextEdit::singleline(&mut self.port).desired_width(50.0).hint_text(hint);
        enter_pressed_in(&ui.add(field).on_hover_text(hover))
    }

    /// Path and Host for an HTTP ping. A hostname target already says which
    /// host to ask for, so the Host field then only displays it; for an IP
    /// address (or range) it is free to edit. Returns whether Enter was pressed.
    fn ui_http_fields(&mut self, ui: &mut egui::Ui) -> bool {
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
    fn ui_dns_fields(&mut self, ui: &mut egui::Ui) -> bool {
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
