//! HTTP ping: one plain-text `GET` per round, success = an HTTP status code
//! came back. Which code it is doesn't matter for that - a 404 or 503 is
//! still an answer from a working HTTP server - so it is reported next to the
//! round-trip time, and only "no code at all" is a failure.
//!
//! The address that is connected to and the name that is asked for are
//! independent: a server addressed by IP usually needs a `Host` name to pick
//! the right virtual host. `HttpRequest` holds what is asked for; the address
//! and port come from the pinger itself.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use hickory_resolver::proto::rr::Name;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::backend::{connect_failure, socket_addr, PingBackend};
use crate::state::PingResult;

/// Port an HTTP ping uses when none is given.
pub const DEFAULT_HTTP_PORT: u16 = 80;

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
}

impl HttpRequest {
    /// Validates both parts as typed by the user; empty means "not given".
    pub fn new(host: &str, path: &str) -> Result<Self, String> {
        let host = host.trim();
        Ok(Self {
            host: if host.is_empty() { None } else { Some(normalize_host(host)?) },
            path: normalize_path(path),
        })
    }

    /// Whether this is just `/` on the bare address, with nothing to tell the
    /// user beyond the address and port.
    pub fn is_plain(&self) -> bool {
        self.host.is_none() && self.path == "/"
    }

    /// The `Host` header value. The port is added when it isn't HTTP's
    /// default, unless the host was given with a port of its own.
    fn host_header(&self, target: IpAddr, port: u16) -> String {
        let host = match (&self.host, target) {
            (Some(host), _) => host.clone(),
            (None, IpAddr::V4(v4)) => v4.to_string(),
            // An interface zone is local to this machine and never sent.
            (None, IpAddr::V6(v6)) => format!("[{v6}]"),
        };
        if port == DEFAULT_HTTP_PORT || has_port(&host) {
            host
        } else {
            format!("{host}:{port}")
        }
    }

    pub fn url(&self, target: IpAddr, port: u16) -> String {
        format!("http://{}{}", self.host_header(target, port), self.path)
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

/// A pasted `http://` URL, split into what the Ping tab has fields for.
#[derive(Debug, PartialEq, Eq)]
pub struct UrlParts {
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
    if scheme.eq_ignore_ascii_case("https") {
        return Err("HTTPS isn't supported yet - use http://, or a TCP ping on port 443".to_owned());
    }
    if !scheme.eq_ignore_ascii_case("http") {
        return Err(format!("'{scheme}://' isn't supported, only http://"));
    }

    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(split);
    if authority.contains('@') {
        return Err("a user name or password in the URL isn't supported".to_owned());
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (host, after) = v6.split_once(']').ok_or("missing ']' in the URL")?;
        // A zone's '%' is written as %25 inside a URL.
        (host.replacen("%25", "%", 1), after.strip_prefix(':'))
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
    Ok(UrlParts { host, port, path: path.to_owned() })
}

/// What the bytes received so far amount to.
#[derive(Debug, PartialEq, Eq)]
enum Head {
    /// Could still become a status line.
    Incomplete,
    NotHttp,
    Status { code: u16, line: String },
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
}

impl HttpBackend {
    pub fn new(port: u16, scope: u32, request: HttpRequest) -> Self {
        Self { port, scope, request }
    }

    async fn exchange(&self, stream: &mut TcpStream, target: IpAddr, start: Instant) -> PingResult {
        let lost = |e: std::io::Error| PingResult::Rejected {
            short: "connection lost".to_owned(),
            detail: format!("Port {} is open, but the connection broke before an HTTP response arrived ({e})", self.port),
        };
        let not_http = || PingResult::Rejected {
            short: "not HTTP".to_owned(),
            detail: format!("Port {} is open, but what answered isn't an HTTP response", self.port),
        };

        if let Err(e) = stream.write_all(&self.request.request_bytes(target, self.port)).await {
            return lost(e);
        }
        let mut data = Vec::with_capacity(4096);
        loop {
            let eof = match stream.read_buf(&mut data).await {
                Ok(n) => n == 0,
                Err(e) => return lost(e),
            };
            if eof {
                if data.is_empty() {
                    return PingResult::Rejected {
                        short: "closed".to_owned(),
                        detail: format!("Port {} is open, but the server closed the connection without an HTTP response", self.port),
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
        let start = Instant::now();
        let connect = TcpStream::connect(socket_addr(target, self.port, self.scope));
        let mut stream = match timeout(HTTP_TIMEOUT, connect).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => return connect_failure(e, self.port),
            Err(_) => return PingResult::Timeout,
        };
        let remaining = HTTP_TIMEOUT.saturating_sub(start.elapsed());
        match timeout(remaining, self.exchange(&mut stream, target, start)).await {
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
        HttpRequest::new(host, path).unwrap()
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
            Some(Ok(UrlParts { host: host.to_owned(), port, path: path.to_owned() }))
        };
        assert_eq!(parse_url("http://example.com"), parts("example.com", None, ""));
        assert_eq!(parse_url("HTTP://10.0.0.1:8080/a?b"), parts("10.0.0.1", Some(8080), "/a?b"));
        assert_eq!(parse_url("http://[fe80::1%25eth0]:81/"), parts("fe80::1%eth0", Some(81), "/"));
        assert_eq!(parse_url("example.com"), None);
        assert_eq!(parse_url("10.0.0.0/24"), None);
        for bad in ["https://example.com", "ftp://x", "http://", "http://u:p@x/", "http://x:99999/"] {
            assert!(parse_url(bad).unwrap().is_err(), "{bad}");
        }
    }
}
