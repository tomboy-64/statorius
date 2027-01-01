//! HTTP ping: one `GET` per round, in plain text or over TLS, success = an HTTP status code
//! came back. Which code it is doesn't matter for that - a 404 or 503 is
//! still an answer from a working HTTP server - so it is reported next to the
//! round-trip time, and only "no code at all" is a failure.
//!
//! The address that is connected to and the name that is asked for are
//! independent: a server addressed by IP usually needs a `Host` name to pick
//! the right virtual host. `HttpRequest` holds what is asked for; the address
//! and port come from the pinger itself.
//!
//! Over TLS the certificate is judged separately (`net::tls`): a bad one
//! doesn't stop the request, and doesn't make an attempt with a status code a
//! failure.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use hickory_resolver::proto::rr::Name;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::ServerName;

use super::backend::{PingBackend, connect_failure, socket_addr};
use super::tls::{CertReport, TlsClient, tls_failure};
use crate::state::PingResult;

/// Port an HTTP ping uses when none is given.
pub const DEFAULT_HTTP_PORT: u16 = 80;

/// The same with SSL.
pub const DEFAULT_HTTPS_PORT: u16 = 443;

pub fn default_port(tls: bool) -> u16 {
    if tls { DEFAULT_HTTPS_PORT } else { DEFAULT_HTTP_PORT }
}

/// For the whole attempt, connect to status line. Longer than the other
/// methods' timeouts because the answer comes from an application, not from
/// a network stack.
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);

/// Upper bound for what is read while looking for the status line (interim
/// 1xx responses with their headers included).
const MAX_RESPONSE_HEAD: usize = 64 * 1024;

/// What is requested from the server - part of a pinger's identity, so two
/// virtual hosts or two paths on one address are two pingers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HttpRequest {
    /// Name for the `Host` header, as produced by `normalize_host`. `None`
    /// sends the target address itself.
    host: Option<String>,
    /// Origin-form request target (path and query), always starting with `/`.
    path: String,
    tls: bool,
}

impl HttpRequest {
    /// Validates both parts as typed by the user; empty means "not given".
    pub fn new(host: &str, path: &str, tls: bool) -> Result<Self, String> {
        let host = host.trim();
        let request = Self {
            host: if host.is_empty() { None } else { Some(normalize_host(host)?) },
            path: normalize_path(path),
            tls,
        };
        if tls && request.host_name().is_some_and(|name| ServerName::try_from(name).is_err()) {
            return Err(format!("'{host}' isn't a valid host name for SSL"));
        }
        Ok(request)
    }

    pub fn tls(&self) -> bool {
        self.tls
    }

    /// The host as given, without a port or an IPv6 address's brackets.
    fn host_name(&self) -> Option<&str> {
        let host = self.host.as_deref()?;
        Some(match host.strip_prefix('[') {
            Some(v6) => v6.split(']').next().unwrap_or(v6),
            None => host.split(':').next().unwrap_or(host),
        })
    }

    /// Whom the certificate has to be for: the `Host` name, or the address
    /// if there is none. Names are also sent in the handshake (SNI).
    fn server_name(&self, target: IpAddr) -> ServerName<'static> {
        self.host_name()
            .and_then(|name| ServerName::try_from(name.to_owned()).ok())
            .unwrap_or_else(|| ServerName::from(target))
    }

    /// Whether this is just `/` on the bare address, with nothing to tell the
    /// user beyond the address and port.
    pub fn is_plain(&self) -> bool {
        self.host.is_none() && self.path == "/"
    }

    /// The `Host` header value. The port is added when it isn't the
    /// default, unless the host was given with a port of its own.
    fn host_header(&self, target: IpAddr, port: u16) -> String {
        let host = match (&self.host, target) {
            (Some(host), _) => host.clone(),
            (None, IpAddr::V4(v4)) => v4.to_string(),
            // An interface zone is local to this machine and never sent.
            (None, IpAddr::V6(v6)) => format!("[{v6}]"),
        };
        if port == default_port(self.tls) || has_port(&host) { host } else { format!("{host}:{port}") }
    }

    pub fn url(&self, target: IpAddr, port: u16) -> String {
        format!("{}://{}{}", if self.tls { "https" } else { "http" }, self.host_header(target, port), self.path)
    }

    fn request_bytes(&self, target: IpAddr, port: u16) -> Vec<u8> {
        format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: statorius/{}\r\nAccept: */*\r\n\
             Connection: close\r\n\r\n",
            self.path,
            self.host_header(target, port),
            env!("CARGO_PKG_VERSION"),
        )
        .into_bytes()
    }
}

/// `true` for `name:port` and `[v6]:port` (a normalized host has its IPv6
/// addresses in brackets).
fn has_port(host: &str) -> bool {
    host.rsplit(']').next().is_some_and(|rest| rest.contains(':'))
}

/// Brings a host name (optionally `name:port`) or IP address into the form
/// the `Host` header needs: lower case, IDNs as punycode, IPv6 in brackets.
fn normalize_host(text: &str) -> Result<String, String> {
    if let Ok(IpAddr::V6(v6)) = text.parse() {
        return Ok(format!("[{v6}]"));
    }
    let invalid = || format!("'{text}' isn't a valid Host name");
    if text.chars().any(|c| c.is_whitespace() || c.is_control() || "/\\@?#%".contains(c)) {
        return Err(invalid());
    }

    let (name, port) = match text.rfind(':') {
        Some(i) if !text.ends_with(']') => {
            let port: u16 = text[i + 1..].parse().map_err(|_| invalid())?;
            (&text[..i], Some(port))
        }
        _ => (text, None),
    };
    let name = if let Some(inner) = name.strip_prefix('[').and_then(|n| n.strip_suffix(']')) {
        let v6: std::net::Ipv6Addr = inner.parse().map_err(|_| invalid())?;
        format!("[{v6}]")
    } else {
        let name = name.strip_suffix('.').unwrap_or(name);
        if name.is_empty() || name.contains([':', '[', ']']) {
            return Err(invalid());
        }
        if name.is_ascii() {
            name.to_ascii_lowercase()
        } else {
            Name::from_utf8(name).map_err(|_| invalid())?.to_ascii().to_ascii_lowercase()
        }
    };
    Ok(match port {
        Some(port) => format!("{name}:{port}"),
        None => name,
    })
}

/// Adds the leading `/`, drops a `#fragment` (never sent to a server) and
/// percent-encodes everything that can't appear in a request line.
fn normalize_path(text: &str) -> String {
    let text = text.trim();
    let text = text.split('#').next().unwrap_or("");
    let mut path = String::with_capacity(text.len() + 1);
    if !text.starts_with('/') {
        path.push('/');
    }
    for byte in text.bytes() {
        if byte.is_ascii_graphic() {
            path.push(char::from(byte));
        } else {
            path.push_str(&format!("%{byte:02X}"));
        }
    }
    path
}

/// A pasted `http://` or `https://` URL, split into what the Ping tab has fields for.
#[derive(Debug, PartialEq, Eq)]
pub struct UrlParts {
    /// Whether it is `https://`.
    pub tls: bool,
    /// Hostname or IP address, without brackets.
    pub host: String,
    pub port: Option<u16>,
    /// Path and query; empty if the URL has none.
    pub path: String,
}

/// `None` if `text` isn't a URL at all; `Some(Err(reason))` for one that
/// can't be pinged.
pub fn parse_url(text: &str) -> Option<Result<UrlParts, String>> {
    let (scheme, rest) = text.trim().split_once("://")?;
    Some(parse_after_scheme(scheme, rest))
}

fn parse_after_scheme(scheme: &str, rest: &str) -> Result<UrlParts, String> {
    let tls = scheme.eq_ignore_ascii_case("https");
    if !tls && !scheme.eq_ignore_ascii_case("http") {
        return Err(format!("'{scheme}://' isn't supported, only http:// and https://"));
    }

    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(split);
    if authority.contains('@') {
        return Err("a user name or password in the URL isn't supported".to_owned());
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (host, after) = v6.split_once(']').ok_or("missing ']' in the URL")?;
        // A zone's '%' is written as %25 inside a URL.
        let port = match after.strip_prefix(':') {
            None if !after.is_empty() => {
                return Err(format!("'{after}' after the ']' isn't a port, which starts with ':'"));
            }
            port => port,
        };
        (host.replacen("%25", "%", 1), port)
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host.to_owned(), Some(port)),
            None => (authority.to_owned(), None),
        }
    };
    if host.is_empty() {
        return Err("the URL has no host".to_owned());
    }
    let port = match port {
        None | Some("") => None,
        Some(p) => Some(p.parse().map_err(|_| format!("'{p}' isn't a valid port number"))?),
    };
    Ok(UrlParts { tls, host, port, path: path.to_owned() })
}

/// What the bytes received so far amount to.
#[derive(Debug, PartialEq, Eq)]
enum Head {
    /// Could still become a status line.
    Incomplete,
    NotHttp,
    Status {
        code: u16,
        line: String,
    },
}

fn parse_head(mut data: &[u8]) -> Head {
    const MAGIC: &[u8] = b"HTTP/";
    loop {
        let n = data.len().min(MAGIC.len());
        if data[..n] != MAGIC[..n] {
            return Head::NotHttp;
        }
        let Some(end) = data.iter().position(|&b| b == b'\n') else {
            return Head::Incomplete;
        };
        let line = String::from_utf8_lossy(&data[..end]).trim_end().to_owned();
        let code = line
            .split_ascii_whitespace()
            .nth(1)
            .filter(|c| c.len() == 3 && c.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|c| c.parse::<u16>().ok())
            .filter(|c| *c >= 100);
        let Some(code) = code else {
            return Head::NotHttp;
        };
        // Interim responses (100 Continue, 103 Early Hints) are followed by
        // the real one; 101 is final.
        if !(100..200).contains(&code) || code == 101 {
            return Head::Status { code, line };
        }
        let after_headers = data
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|i| i + 4)
            .or_else(|| data.windows(2).position(|w| w == b"\n\n").map(|i| i + 2));
        match after_headers {
            Some(i) => data = &data[i..],
            None => return Head::Incomplete,
        }
    }
}

/// A new connection per attempt, closed as soon as the status line is in -
/// the body is never read. Redirects are reported, not followed.
pub struct HttpBackend {
    port: u16,
    scope: u32,
    request: HttpRequest,
    /// Set up by the first attempt, which knows the target.
    tls: Option<TlsClient>,
    certificate: Option<Arc<CertReport>>,
}

impl HttpBackend {
    pub fn new(port: u16, scope: u32, request: HttpRequest) -> Self {
        Self { port, scope, request, tls: None, certificate: None }
    }

    fn lost(&self, e: std::io::Error) -> PingResult {
        tls_failure(&e, self.port).unwrap_or_else(|| PingResult::Rejected {
            short: "connection lost".to_owned(),
            detail: format!(
                "Port {} is open, but the connection broke before an HTTP response arrived ({e})",
                self.port
            ),
        })
    }

    /// Everything after the TCP connection is there.
    async fn converse(
        &self,
        mut stream: TcpStream,
        tls: Option<&TlsClient>,
        target: IpAddr,
        start: Instant,
    ) -> PingResult {
        let Some(tls) = tls else {
            return self.exchange(&mut stream, target, start).await;
        };
        match tls.connect(stream).await {
            Ok(mut stream) => self.exchange(&mut stream, target, start).await,
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => PingResult::Rejected {
                short: "SSL closed".to_owned(),
                detail: format!(
                    "Port {} is open, but the server closed the connection during the TLS handshake",
                    self.port
                ),
            },
            Err(e) => self.lost(e),
        }
    }

    async fn exchange(
        &self,
        stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
        target: IpAddr,
        start: Instant,
    ) -> PingResult {
        let not_http = || PingResult::Rejected {
            short: "not HTTP".to_owned(),
            detail: format!("Port {} is open, but what answered isn't an HTTP response", self.port),
        };

        if let Err(e) = stream.write_all(&self.request.request_bytes(target, self.port)).await {
            return self.lost(e);
        }
        if let Err(e) = stream.flush().await {
            return self.lost(e);
        }
        let mut data = Vec::with_capacity(4096);
        loop {
            let eof = match stream.read_buf(&mut data).await {
                Ok(n) => n == 0,
                // Closed without TLS's own goodbye, which many servers skip.
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => true,
                Err(e) => return self.lost(e),
            };
            if eof {
                if data.is_empty() {
                    return PingResult::Rejected {
                        short: "closed".to_owned(),
                        detail: format!(
                            "Port {} is open, but the server closed the connection without an HTTP response",
                            self.port
                        ),
                    };
                }
                // A status line cut off right before its line break is complete.
                data.push(b'\n');
            }
            match parse_head(&data) {
                Head::Status { code, line } => {
                    return PingResult::HttpStatus { rtt: start.elapsed(), code, line };
                }
                Head::NotHttp => return not_http(),
                Head::Incomplete if eof || data.len() >= MAX_RESPONSE_HEAD => return not_http(),
                Head::Incomplete => {}
            }
        }
    }
}

#[async_trait]
impl PingBackend for HttpBackend {
    async fn ping_once(&mut self, target: IpAddr, _seq: u16) -> PingResult {
        if self.request.tls && self.tls.is_none() {
            self.tls = Some(TlsClient::new(self.request.server_name(target)));
        }
        let mut tls = self.tls.take();
        let result = self.attempt(target, tls.as_ref()).await;
        self.certificate = match &mut tls {
            Some(tls) => tls.take_report().await,
            None => None,
        };
        self.tls = tls;
        result
    }

    fn take_certificate(&mut self) -> Option<Arc<CertReport>> {
        self.certificate.take()
    }
}

impl HttpBackend {
    async fn attempt(&self, target: IpAddr, tls: Option<&TlsClient>) -> PingResult {
        let start = Instant::now();
        let connect = TcpStream::connect(socket_addr(target, self.port, self.scope));
        let stream = match timeout(HTTP_TIMEOUT, connect).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => return connect_failure(e, self.port),
            Err(_) => return PingResult::Timeout,
        };
        let remaining = HTTP_TIMEOUT.saturating_sub(start.elapsed());
        match timeout(remaining, self.converse(stream, tls, target, start)).await {
            Ok(result) => result,
            Err(_) => PingResult::Rejected {
                short: "no answer".to_owned(),
                detail: format!(
                    "Port {} is open, but no HTTP response arrived within {} s",
                    self.port,
                    HTTP_TIMEOUT.as_secs()
                ),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;

    const LO: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    fn req(host: &str, path: &str) -> HttpRequest {
        HttpRequest::new(host, path, false).unwrap()
    }

    /// Serves one connection: reads the request, sends `reply` in the given
    /// pieces, closes. Returns the result and the request as received.
    async fn probe(request: HttpRequest, reply: &'static [&'static str]) -> (PingResult, String) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut got = Vec::new();
            while !got.ends_with(b"\r\n\r\n") {
                assert_ne!(s.read_buf(&mut got).await.unwrap(), 0);
            }
            for piece in reply {
                s.write_all(piece.as_bytes()).await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            String::from_utf8(got).unwrap()
        });
        let result = HttpBackend::new(port, 0, request).ping_once(LO, 0).await;
        (result, server.await.unwrap().replace(&port.to_string(), "PORT"))
    }

    fn code(r: &PingResult) -> Option<u16> {
        if let PingResult::HttpStatus { code, .. } = r { Some(*code) } else { None }
    }

    fn short(r: &PingResult) -> &str {
        if let PingResult::Rejected { short, .. } = r { short } else { panic!("{r:?}") }
    }

    #[tokio::test]
    async fn every_status_code_is_an_answer() {
        for (reply, want) in [
            (&["HTTP/1.1 200 OK\r\n\r\nhi"] as &'static [&'static str], 200),
            (&["HTTP/1.1 301 Moved Permanently\r\nLocation: /x\r\n\r\n"], 301),
            (&["HTTP/1.0 404 Not Found\r\n\r\n"], 404),
            (&["HTTP/1.1 503\r\n\r\n"], 503),
            (&["HT", "TP/1.1 2", "04 No Content\r", "\n\r\n"], 204),
            (&["HTTP/1.1 103 Early Hints\r\nLink: x\r\n", "\r\nHTTP/1.1 200 OK\r\n\r\n"], 200),
            (&["HTTP/1.1 200 OK"], 200),
        ] {
            let (r, _) = probe(req("", ""), reply).await;
            assert_eq!(code(&r), Some(want), "{reply:?}: {r:?}");
            assert!(r.rtt().is_some());
        }
    }

    #[tokio::test]
    async fn no_status_code_is_a_failure() {
        assert_eq!(short(&probe(req("", ""), &["SSH-2.0-OpenSSH_9\r\n"]).await.0), "not HTTP");
        assert_eq!(short(&probe(req("", ""), &["HTTP/1.1 abc\r\n"]).await.0), "not HTTP");
        assert_eq!(short(&probe(req("", ""), &["HTTP/"]).await.0), "not HTTP");
        assert_eq!(short(&probe(req("", ""), &[]).await.0), "closed");
    }

    #[tokio::test]
    async fn a_silent_server_is_a_failure() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let r = HttpBackend::new(port, 0, req("", "")).ping_once(LO, 0).await;
        assert_eq!(short(&r), "no answer");
    }

    #[tokio::test]
    async fn closed_port_is_refused() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        match HttpBackend::new(port, 0, req("", "")).ping_once(LO, 0).await {
            PingResult::Rejected { short, .. } => assert_eq!(short, "refused (RST)"),
            // See the TCP backend's test for the same case.
            PingResult::Timeout if cfg!(windows) => {}
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn host_header_is_the_name_or_the_address() {
        let ok: &[&str] = &["HTTP/1.1 200 OK\r\n\r\n"];
        let (_, got) = probe(req("", ""), ok).await;
        assert!(got.starts_with("GET / HTTP/1.1\r\nHost: 127.0.0.1:PORT\r\n"), "{got}");
        let (_, got) = probe(req("Example.com", "health?x=1"), ok).await;
        assert!(got.starts_with("GET /health?x=1 HTTP/1.1\r\nHost: example.com:PORT\r\n"), "{got}");
    }

    #[test]
    fn host_header_port_and_brackets() {
        let v6: IpAddr = "fe80::1".parse().unwrap();
        assert_eq!(req("", "").host_header(LO, 80), "127.0.0.1");
        assert_eq!(req("", "").host_header(v6, 8080), "[fe80::1]:8080");
        assert_eq!(req("a.example:81", "").host_header(LO, 8080), "a.example:81");
        assert_eq!(req("::1", "").host_header(LO, 80), "[::1]");
        assert_eq!(req("[::1]:81", "").host_header(LO, 80), "[::1]:81");
        assert_eq!(req("a.example", "/x").url(LO, 8080), "http://a.example:8080/x");
    }

    #[test]
    fn hosts_are_normalized_or_refused() {
        assert_eq!(normalize_host("M\u{fc}ller.de").unwrap(), "xn--mller-kva.de");
        assert_eq!(normalize_host("example.com.").unwrap(), "example.com");
        for bad in ["a b", "a\r\nX: y", "a/b", "u@h", "a:b", ":80", "[::1", "[x]", "fe80::1%3"] {
            assert!(normalize_host(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn paths_cannot_break_the_request_line() {
        assert_eq!(normalize_path(""), "/");
        assert_eq!(normalize_path("a/b?c=d#frag"), "/a/b?c=d");
        assert_eq!(normalize_path("/a b\r\nX: \u{fc}%20"), "/a%20b%0D%0AX:%20%C3%BC%20");
    }

    #[test]
    fn urls_are_split() {
        let parts = |host: &str, port, path: &str| {
            Some(Ok(UrlParts { tls: false, host: host.to_owned(), port, path: path.to_owned() }))
        };
        assert_eq!(parse_url("http://example.com"), parts("example.com", None, ""));
        assert_eq!(parse_url("HTTP://10.0.0.1:8080/a?b"), parts("10.0.0.1", Some(8080), "/a?b"));
        assert_eq!(parse_url("http://[fe80::1%25eth0]:81/"), parts("fe80::1%eth0", Some(81), "/"));
        assert_eq!(parse_url("example.com"), None);
        assert_eq!(parse_url("10.0.0.0/24"), None);
        let https = parse_url("https://example.com/x").unwrap().unwrap();
        assert_eq!((https.tls, https.port), (true, None));
        for bad in ["ftp://x", "http://", "http://u:p@x/", "http://x:99999/"] {
            assert!(parse_url(bad).unwrap().is_err(), "{bad}");
        }
    }

    /// Serves one TLS connection with a self-signed certificate for
    /// `a.example`, answering the request with `reply`.
    async fn probe_tls(host: &str, reply: &'static str) -> (PingResult, Option<Arc<CertReport>>) {
        use tokio_rustls::rustls::ServerConfig;
        use tokio_rustls::rustls::pki_types::PrivateKeyDer;
        let (cert, key) = super::super::tls::tests::server_identity("a.example");
        let config = ServerConfig::builder_with_provider(super::super::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], PrivateKeyDer::Pkcs8(key.into()))
            .unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let mut s = tokio_rustls::TlsAcceptor::from(Arc::new(config)).accept(s).await.unwrap();
            let mut got = Vec::new();
            while !got.ends_with(b"\r\n\r\n") {
                assert_ne!(s.read_buf(&mut got).await.unwrap(), 0);
            }
            s.write_all(reply.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
        });
        let mut backend = HttpBackend::new(port, 0, HttpRequest::new(host, "", true).unwrap());
        let result = backend.ping_once(LO, 0).await;
        server.await.unwrap();
        (result, backend.take_certificate())
    }

    #[tokio::test]
    async fn a_bad_certificate_does_not_hide_the_status_code() {
        use super::super::tls::Problem;
        let (r, cert) = probe_tls("a.example", "HTTP/1.1 404 Not Found\r\n\r\n").await;
        assert_eq!(code(&r), Some(404), "{r:?}");
        assert_eq!(cert.unwrap().problems, [Problem::SelfSigned]);
        // Without a name the certificate has to be for the address.
        let (r, cert) = probe_tls("", "HTTP/1.1 200 OK\r\n\r\n").await;
        assert_eq!(code(&r), Some(200), "{r:?}");
        assert_eq!(cert.unwrap().problems, [Problem::WrongName, Problem::SelfSigned]);
    }

    #[tokio::test]
    async fn the_certificate_is_kept_if_no_status_code_follows() {
        let (r, cert) = probe_tls("a.example", "").await;
        assert_eq!(short(&r), "closed");
        assert!(cert.is_some());
    }

    #[tokio::test]
    async fn plain_http_on_an_ssl_port_is_a_failure() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut hello = [0; 64];
            s.read_exact(&mut hello).await.unwrap();
            s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let mut backend = HttpBackend::new(port, 0, HttpRequest::new("", "", true).unwrap());
        assert_eq!(short(&backend.ping_once(LO, 0).await), "not SSL");
        assert!(backend.take_certificate().is_none());
    }

    #[test]
    fn ssl_has_its_own_default_port_and_server_name() {
        let ssl = |host: &str| HttpRequest::new(host, "", true).unwrap();
        assert_eq!(ssl("a.example").url(LO, 443), "https://a.example/");
        assert_eq!(ssl("a.example").url(LO, 80), "https://a.example:80/");
        assert_eq!(ssl("a.example:81").server_name(LO), ServerName::try_from("a.example").unwrap());
        assert_eq!(ssl("[::1]:81").server_name(LO), ServerName::try_from("::1").unwrap());
        assert_eq!(ssl("").server_name(LO), ServerName::from(LO));
        assert!(HttpRequest::new("a..b", "", true).is_err());
    }

    #[test]
    fn a_port_without_its_colon_is_an_error() {
        let parsed = parse_url("http://[::1]8080/").unwrap();
        assert!(parsed.is_err(), "accepted, port {:?}", parsed.unwrap().port);
    }
}
