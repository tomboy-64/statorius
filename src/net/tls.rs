//! TLS for the HTTP ping: does the handshake with any server that offers a
//! certificate and judges that certificate separately, so that a bad one is
//! a finding next to the status code instead of a failed ping.
//!
//! Nothing secret is ever sent over these connections, which is what makes
//! it acceptable to continue with a certificate that doesn't check out.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls_platform_verifier::Verifier;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls;
use tokio_rustls::TlsConnector;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{verify_server_name, Resumption};
use rustls::crypto::{ring as provider, CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate, X509Name};
use x509_parser::public_key::PublicKey;

use crate::state::PingResult;

/// How long the verdict on an unchanged chain is reused before the operating
/// system is asked again. Dates and name are checked on every attempt.
const TRUST_RECHECK: Duration = Duration::from_secs(600);

/// A certificate that runs out sooner than this is pointed out, unless it is
/// a short-lived one: those only in the last third of their life.
const EXPIRES_SOON_DAYS: i64 = 14;

const DAY: i64 = 24 * 60 * 60;

/// One thing that is wrong with a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    Expired,
    NotYetValid,
    WrongName,
    Revoked,
    SelfSigned,
    UnknownIssuer,
    /// A certificate further up the chain is outside its validity period.
    IssuerExpired,
    /// Signed with this outdated algorithm.
    WeakSignature(String),
    /// An RSA key of only this many bits.
    WeakKey(usize),
    /// The server couldn't prove that the certificate is its own.
    KeyNotProven,
    /// Not trusted for any other reason.
    Untrusted(String),
}

impl Problem {
    pub fn short(&self) -> &str {
        match self {
            Problem::Expired => "expired",
            Problem::NotYetValid => "not valid yet",
            Problem::WrongName => "wrong name",
            Problem::Revoked => "revoked",
            Problem::SelfSigned => "self-signed",
            Problem::UnknownIssuer => "unknown issuer",
            Problem::IssuerExpired => "issuer expired",
            Problem::WeakSignature(_) => "weak signature",
            Problem::WeakKey(_) => "weak key",
            Problem::KeyNotProven => "key not proven",
            Problem::Untrusted(_) => "not trusted",
        }
    }

    pub fn detail(&self) -> String {
        match self {
            Problem::Expired => "The certificate's validity period is over".to_owned(),
            Problem::NotYetValid => {
                "The certificate's validity period hasn't started yet - or this computer's clock is wrong".to_owned()
            }
            Problem::WrongName => "The certificate wasn't issued for the name or address that was asked for".to_owned(),
            Problem::Revoked => "The certificate was revoked by its issuer".to_owned(),
            Problem::SelfSigned => {
                "The certificate is signed by itself, not by an authority this computer trusts".to_owned()
            }
            Problem::UnknownIssuer => {
                "The certificate can't be traced to an authority this computer trusts: either the \
                 authority is unknown here, or the server doesn't send the intermediate certificates"
                    .to_owned()
            }
            Problem::IssuerExpired => {
                "An intermediate or root certificate is outside its validity period".to_owned()
            }
            Problem::WeakSignature(algorithm) => {
                format!("The certificate's {algorithm} signature is no longer considered secure")
            }
            Problem::WeakKey(bits) => format!("An RSA key of {bits} bits is no longer considered secure"),
            Problem::KeyNotProven => {
                "The server's handshake signature doesn't match the certificate, so it may not own it".to_owned()
            }
            Problem::Untrusted(why) => format!("The certificate was not accepted: {why}"),
        }
    }
}

/// A server certificate and what is wrong with it. Times are Unix seconds.
#[derive(Debug, Clone, Default)]
pub struct CertReport {
    /// SHA-256 over the certificate, as colon-separated hex.
    pub fingerprint: String,
    pub subject: String,
    pub issuer: String,
    /// The names and addresses it was issued for.
    pub names: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
    pub serial: String,
    pub key: String,
    pub signature: String,
    /// Subjects of the further certificates the server sent.
    pub chain: Vec<String>,
    /// Empty for a certificate that is fine.
    pub problems: Vec<Problem>,
}

/// The same certificate with the same verdict. Which intermediates came along
/// matters only through the verdict.
impl PartialEq for CertReport {
    fn eq(&self, other: &Self) -> bool {
        self.fingerprint == other.fingerprint && self.problems == other.problems
    }
}

impl CertReport {
    /// Whole days until the certificate expires, rounded down; negative once
    /// it has.
    pub fn days_left(&self) -> i64 {
        (self.not_after - unix_now()).div_euclid(DAY)
    }

    pub fn expires_soon(&self) -> bool {
        let lifetime = self.not_after - self.not_before;
        self.not_after - unix_now() < (EXPIRES_SOON_DAYS * DAY).min(lifetime / 3)
    }

    /// Whether there is nothing to point out.
    pub fn is_fine(&self) -> bool {
        self.problems.is_empty() && !self.expires_soon()
    }

    /// `valid, 62 days left`, or everything that is wrong with it.
    pub fn verdict(&self) -> String {
        if !self.problems.is_empty() {
            let problems: Vec<&str> = self.problems.iter().map(Problem::short).collect();
            return problems.join(", ");
        }
        match self.days_left() {
            days if days < 1 => "valid, expires in less than a day".to_owned(),
            1 => "valid, 1 day left".to_owned(),
            days => format!("valid, {days} days left"),
        }
    }
}

fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// `2027-03-01 12:00 UTC`
pub fn format_time(unix: i64) -> String {
    match x509_parser::time::ASN1Time::from_timestamp(unix) {
        Ok(t) => {
            let t = t.to_datetime();
            format!("{:04}-{:02}-{:02} {:02}:{:02} UTC", t.year(), u8::from(t.month()), t.day(), t.hour(), t.minute())
        }
        Err(_) => "?".to_owned(),
    }
}

/// What the server presented during a handshake.
#[derive(Debug, Clone)]
struct Presented {
    /// The server's own certificate, then the others it sent.
    chain: Vec<CertificateDer<'static>>,
    ocsp: Vec<u8>,
    key_not_proven: bool,
}

/// Lets every certificate pass and keeps it for `judge`.
#[derive(Debug)]
struct Recorder {
    algorithms: WebPkiSupportedAlgorithms,
    presented: Arc<Mutex<Option<Presented>>>,
}

impl Recorder {
    /// A signature that is wrong is noted. One that can't be checked is not:
    /// then the certificate itself is unusual, and `judge` says how.
    fn note_signature(
        &self,
        result: Result<HandshakeSignatureValid, rustls::Error>,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if let Err(rustls::Error::InvalidCertificate(CertificateError::BadSignature)) = result {
            if let Some(presented) = self.presented.lock().unwrap().as_mut() {
                presented.key_not_proven = true;
            }
        }
        Ok(HandshakeSignatureValid::assertion())
    }
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let chain = std::iter::once(end_entity).chain(intermediates).map(|c| c.clone().into_owned()).collect();
        *self.presented.lock().unwrap() =
            Some(Presented { chain, ocsp: ocsp_response.to_vec(), key_not_proven: false });
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.note_signature(rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.note_signature(rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// The verdict on a chain, remembered for `TRUST_RECHECK`.
struct Trust {
    chain: Vec<CertificateDer<'static>>,
    problem: Option<Problem>,
    checked: Instant,
}

/// The settings of every connection, and where the certificate of the last one
/// is recorded.
fn client_config(versions: &[&'static rustls::SupportedProtocolVersion]) -> (ClientConfig, Arc<Mutex<Option<Presented>>>) {
    let provider = crypto_provider();
    let presented = Arc::new(Mutex::new(None));
    let recorder =
        Recorder { algorithms: provider.signature_verification_algorithms, presented: presented.clone() };
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("ring supports TLS 1.2 and 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(recorder))
        .with_no_client_auth();
    // A resumed session comes without a certificate.
    config.resumption = Resumption::disabled();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    (config, presented)
}

/// The first message of a handshake with `host`, which a server answers with
/// its certificate. A TLS 1.3 server may ask for other keys first, which can't
/// happen with `only_tls12`.
pub fn client_hello(host: &str, only_tls12: bool) -> Vec<u8> {
    // A name that TLS doesn't accept is left out, like an address is.
    let unnamed = || ServerName::IpAddress(std::net::Ipv4Addr::UNSPECIFIED.into());
    let name = ServerName::try_from(host.to_owned()).unwrap_or_else(|_| unnamed());
    let versions: &[_] = if only_tls12 { &[&rustls::version::TLS12] } else { rustls::DEFAULT_VERSIONS };
    let mut hello = Vec::new();
    if let Ok(mut connection) = rustls::ClientConnection::new(Arc::new(client_config(versions).0), name) {
        let _ = connection.write_tls(&mut hello);
    }
    hello
}

/// TLS connections of one pinger, asking for one name.
pub struct TlsClient {
    connector: TlsConnector,
    name: ServerName<'static>,
    presented: Arc<Mutex<Option<Presented>>>,
    trust: Option<Trust>,
}

impl TlsClient {
    pub fn new(name: ServerName<'static>) -> Self {
        let (config, presented) = client_config(rustls::DEFAULT_VERSIONS);
        Self { connector: TlsConnector::from(Arc::new(config)), name, presented, trust: None }
    }

    pub async fn connect(&self, stream: TcpStream) -> std::io::Result<TlsStream<TcpStream>> {
        self.presented.lock().unwrap().take();
        self.connector.connect(self.name.clone(), stream).await
    }

    /// The certificate presented since the last call, with everything that is
    /// wrong with it. Also there if the handshake failed later on.
    pub async fn take_report(&mut self) -> Option<Arc<CertReport>> {
        let presented = self.presented.lock().unwrap().take()?;
        let known = self
            .trust
            .take()
            .filter(|t| t.chain == presented.chain && t.checked.elapsed() < TRUST_RECHECK);
        let trust = match known {
            Some(trust) => trust,
            None => {
                // Loads the system's certificates the first time, and may
                // fetch missing ones on Windows.
                let (name, asked) = (self.name.clone(), presented.clone());
                let problem = tokio::task::spawn_blocking(move || {
                    let result = system_verifier().and_then(|v| trust_problem(v, &asked, &name, unix_now()));
                    result.err()
                })
                .await
                .unwrap_or_else(|e| Some(Problem::Untrusted(format!("the check failed ({e})"))));
                Trust { chain: presented.chain.clone(), problem, checked: Instant::now() }
            }
        };
        let report = judge(&presented, &self.name, trust.problem.clone(), unix_now());
        self.trust = Some(trust);
        Some(Arc::new(report))
    }
}

/// ring lacks post-quantum key exchange, hence the deprecation. That only
/// matters for secrets, and aws-lc-rs would need more tools to build.
#[allow(deprecated)]
pub(super) fn crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER.get_or_init(|| Arc::new(provider::default_provider())).clone()
}

/// Judges chains by the operating system's trusted authorities, which are
/// read once per run.
fn system_verifier() -> Result<&'static dyn ServerCertVerifier, Problem> {
    static VERIFIER: OnceLock<Result<Verifier, String>> = OnceLock::new();
    match VERIFIER.get_or_init(|| Verifier::new(crypto_provider()).map_err(|e| e.to_string())) {
        Ok(verifier) => Ok(verifier),
        Err(e) => Err(Problem::Untrusted(format!("this computer's trusted authorities can't be read ({e})"))),
    }
}

/// Whether the chain leads to a trusted authority, leaving aside what
/// `judge` finds out by itself: a verifier only reports the first problem, so
/// it is asked about a moment and a name the certificate is valid for.
fn trust_problem(
    verifier: &dyn ServerCertVerifier,
    presented: &Presented,
    asked: &ServerName<'_>,
    now: i64,
) -> Result<(), Problem> {
    let (own, others) = presented.chain.split_first().ok_or(Problem::UnknownIssuer)?;
    let unreadable = |_| Problem::Untrusted("it can't be read".to_owned());
    let (_, cert) = X509Certificate::from_der(own).map_err(unreadable)?;

    let (from, to) = (cert.validity().not_before.timestamp(), cert.validity().not_after.timestamp());
    let moment = now.min(to).max(from).max(0);
    let moment = UnixTime::since_unix_epoch(Duration::from_secs(moment as u64));

    let name = if name_matches(own, asked) {
        asked.to_owned()
    } else {
        let common_name = cert.subject().iter_common_name().filter_map(|n| n.as_str().ok().map(str::to_owned));
        alternative_names(&cert)
            .into_iter()
            .chain(common_name)
            .find_map(|n| ServerName::try_from(n.replacen('*', "www", 1)).ok())
            .unwrap_or_else(|| asked.to_owned())
    };

    let error = match verifier.verify_server_cert(own, others, &name, &presented.ocsp, moment) {
        Ok(_) => return Ok(()),
        Err(rustls::Error::InvalidCertificate(e)) => e,
        Err(e) => return Err(Problem::Untrusted(e.to_string())),
    };
    let self_signed = cert.subject().as_raw() == cert.issuer().as_raw();
    Err(match error {
        // rustls looks at the name last, so the chain is fine. On Windows
        // the order isn't specified.
        CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } if !cfg!(windows) => {
            return Ok(());
        }
        CertificateError::Revoked => Problem::Revoked,
        _ if self_signed => Problem::SelfSigned,
        // A bad signature means that a trusted authority only has the same
        // name as the issuer, e.g. after a private CA was set up anew.
        CertificateError::UnknownIssuer | CertificateError::BadSignature => Problem::UnknownIssuer,
        CertificateError::Expired
        | CertificateError::ExpiredContext { .. }
        | CertificateError::NotValidYet
        | CertificateError::NotValidYetContext { .. } => Problem::IssuerExpired,
        other => Problem::Untrusted(rustls::Error::InvalidCertificate(other).to_string()),
    })
}

fn name_matches(cert: &CertificateDer<'_>, name: &ServerName<'_>) -> bool {
    ParsedCertificate::try_from(cert).is_ok_and(|c| verify_server_name(&c, name).is_ok())
}

/// Reads the certificate and collects its problems, `trust` being the result
/// of `trust_problem`.
fn judge(presented: &Presented, name: &ServerName<'_>, trust: Option<Problem>, now: i64) -> CertReport {
    let Some((own, others)) = presented.chain.split_first() else {
        return CertReport::default();
    };
    let mut problems = Vec::new();
    let mut report = CertReport { fingerprint: fingerprint(own), ..CertReport::default() };
    report.chain = others
        .iter()
        .map(|c| match X509Certificate::from_der(c) {
            Ok((_, c)) => display_name(c.subject()),
            Err(_) => "(unreadable)".to_owned(),
        })
        .collect();

    match X509Certificate::from_der(own) {
        Ok((_, cert)) => {
            report.subject = display_name(cert.subject());
            report.issuer = display_name(cert.issuer());
            report.names = alternative_names(&cert);
            report.not_before = cert.validity().not_before.timestamp();
            report.not_after = cert.validity().not_after.timestamp();
            report.serial = cert.raw_serial_as_string();

            if now > report.not_after {
                problems.push(Problem::Expired);
            } else if now < report.not_before {
                problems.push(Problem::NotYetValid);
            }
            if !name_matches(own, name) {
                problems.push(Problem::WrongName);
            }

            let (signature, weak_signature) = signature_name(&cert.signature_algorithm.algorithm.to_id_string());
            if weak_signature {
                problems.push(Problem::WeakSignature(signature.clone()));
            }
            report.signature = signature;
            report.key = match cert.public_key().parsed() {
                Ok(PublicKey::RSA(key)) => {
                    // Counted without the leading zero byte of the encoding.
                    let modulus = &key.modulus[key.modulus.iter().take_while(|b| **b == 0).count()..];
                    let bits = modulus.len() * 8 - modulus.first().map_or(0, |b| b.leading_zeros() as usize);
                    if bits < 2048 {
                        problems.push(Problem::WeakKey(bits));
                    }
                    format!("RSA {bits} bits")
                }
                Ok(PublicKey::EC(_)) => {
                    let curve = cert.public_key().algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok());
                    match curve.map(|oid| oid.to_id_string()).as_deref() {
                        Some("1.2.840.10045.3.1.7") => "EC P-256".to_owned(),
                        Some("1.3.132.0.34") => "EC P-384".to_owned(),
                        Some("1.3.132.0.35") => "EC P-521".to_owned(),
                        Some(other) => format!("EC, curve {other}"),
                        None => "EC".to_owned(),
                    }
                }
                _ => match cert.public_key().algorithm.algorithm.to_id_string().as_str() {
                    "1.3.101.112" => "Ed25519".to_owned(),
                    other => other.to_owned(),
                },
            };
        }
        Err(_) => report.subject = "(unreadable)".to_owned(),
    }
    problems.extend(trust);
    if presented.key_not_proven {
        problems.push(Problem::KeyNotProven);
    }
    report.problems = problems;
    report
}

fn fingerprint(cert: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, cert);
    let bytes: Vec<String> = digest.as_ref().iter().map(|b| format!("{b:02X}")).collect();
    bytes.join(":")
}

fn display_name(name: &X509Name<'_>) -> String {
    let text = name.to_string();
    if text.is_empty() { "(no name)".to_owned() } else { text }
}

fn alternative_names(cert: &X509Certificate<'_>) -> Vec<String> {
    let Ok(Some(extension)) = cert.subject_alternative_name() else {
        return Vec::new();
    };
    let names = extension.value.general_names.iter();
    names
        .filter_map(|name| match name {
            GeneralName::DNSName(name) => Some((*name).to_owned()),
            GeneralName::IPAddress(bytes) => match bytes.len() {
                4 => <[u8; 4]>::try_from(*bytes).ok().map(|b| std::net::Ipv4Addr::from(b).to_string()),
                16 => <[u8; 16]>::try_from(*bytes).ok().map(|b| std::net::Ipv6Addr::from(b).to_string()),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// A readable name for a signature algorithm, and whether it is outdated.
fn signature_name(oid: &str) -> (String, bool) {
    let (name, weak) = match oid {
        "1.2.840.113549.1.1.4" => ("MD5 with RSA", true),
        "1.2.840.113549.1.1.5" => ("SHA-1 with RSA", true),
        "1.2.840.10045.4.1" => ("SHA-1 with ECDSA", true),
        "1.2.840.113549.1.1.10" => ("RSA-PSS", false),
        "1.2.840.113549.1.1.11" => ("SHA-256 with RSA", false),
        "1.2.840.113549.1.1.12" => ("SHA-384 with RSA", false),
        "1.2.840.113549.1.1.13" => ("SHA-512 with RSA", false),
        "1.2.840.10045.4.3.2" => ("SHA-256 with ECDSA", false),
        "1.2.840.10045.4.3.3" => ("SHA-384 with ECDSA", false),
        "1.2.840.10045.4.3.4" => ("SHA-512 with ECDSA", false),
        "1.3.101.112" => ("Ed25519", false),
        other => (other, false),
    };
    (name.to_owned(), weak)
}

/// The rustls error behind an I/O error of a TLS connection, if that is what
/// it is - as opposed to a problem with the TCP connection.
fn tls_error(e: &std::io::Error) -> Option<&rustls::Error> {
    e.get_ref()?.downcast_ref()
}

/// What a TLS connection that broke off says about the server on `port`;
/// `None` if TLS isn't to blame.
pub fn tls_failure(e: &std::io::Error, port: u16) -> Option<PingResult> {
    let (short, detail) = match tls_error(e)? {
        rustls::Error::InvalidMessage(_) => (
            "not SSL",
            format!("Port {port} is open, but what answered isn't TLS - it may be plain HTTP ({e})"),
        ),
        rustls::Error::AlertReceived(alert) => {
            use rustls::AlertDescription as A;
            let hint = match alert {
                A::CertificateRequired => " - it wants a client certificate",
                A::UnrecognisedName => " - it has no site of that name; for an IP target, set the Host field",
                A::ProtocolVersion => " - it may only support TLS 1.1 or older",
                A::HandshakeFailure => {
                    " - it may want another host name, a client certificate, or only outdated encryption"
                }
                _ => "",
            };
            ("SSL refused", format!("The server on port {port} refused the TLS connection{hint} ({alert:?})"))
        }
        rustls::Error::PeerIncompatible(_) => (
            "SSL failed",
            format!("The server on port {port} offers no TLS version or encryption in common; TLS 1.2 and 1.3 are supported ({e})"),
        ),
        _ => ("SSL failed", format!("The TLS connection to port {port} failed ({e})")),
    };
    Some(PingResult::Rejected { short: short.to_owned(), detail })
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
    use rustls::client::WebPkiServerVerifier;
    use rustls::RootCertStore;

    type Ca = CertifiedIssuer<'static, KeyPair>;

    fn year(offset: i32) -> i64 {
        unix_now() + i64::from(offset) * 365 * DAY
    }

    fn valid(params: &mut CertificateParams, from: i64, to: i64) {
        let date = |t: i64| {
            let t = x509_parser::time::ASN1Time::from_timestamp(t).unwrap().to_datetime();
            rcgen::date_time_ymd(t.year(), u8::from(t.month()), t.day())
        };
        params.not_before = date(from);
        params.not_after = date(to);
    }

    fn ca_params(from: i64, to: i64) -> CertificateParams {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name.push(DnType::CommonName, "Test CA");
        valid(&mut params, from, to);
        params
    }

    fn ca() -> Ca {
        CertifiedIssuer::self_signed(ca_params(year(-9), year(9)), KeyPair::generate().unwrap()).unwrap()
    }

    fn leaf(ca: &Ca, names: &[&str], from: i64, to: i64) -> CertificateDer<'static> {
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let mut params = CertificateParams::new(names).unwrap();
        valid(&mut params, from, to);
        params.signed_by(&KeyPair::generate().unwrap(), ca).unwrap().der().clone()
    }

    /// Self-signed certificate and key for a test server.
    pub fn server_identity(name: &str) -> (CertificateDer<'static>, Vec<u8>) {
        let identity = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
        (identity.cert.der().clone(), identity.signing_key.serialize_der())
    }

    fn check(trusted: &Ca, chain: &[CertificateDer<'static>], name: &str) -> CertReport {
        let mut roots = RootCertStore::empty();
        roots.add(trusted.der().clone()).unwrap();
        let verifier = WebPkiServerVerifier::builder_with_provider(roots.into(), crypto_provider()).build().unwrap();
        let presented = Presented { chain: chain.to_vec(), ocsp: Vec::new(), key_not_proven: false };
        let name = ServerName::try_from(name.to_owned()).unwrap();
        let trust = trust_problem(&*verifier, &presented, &name, unix_now()).err();
        judge(&presented, &name, trust, unix_now())
    }

    #[test]
    fn a_good_certificate_has_no_problems() {
        let ca = ca();
        let cert = leaf(&ca, &["a.example", "*.b.example", "10.0.0.1"], year(-1), year(1));
        for name in ["a.example", "x.b.example", "10.0.0.1"] {
            let report = check(&ca, std::slice::from_ref(&cert), name);
            assert_eq!(report.problems, [], "{name}");
            assert!(report.is_fine());
            assert!((363..=365).contains(&report.days_left()), "{}", report.days_left());
        }
        let report = check(&ca, &[cert], "a.example");
        assert_eq!(report.names, ["a.example", "*.b.example", "10.0.0.1"]);
        assert!(report.issuer.contains("Test CA"), "{}", report.issuer);
        assert_eq!(report.key, "EC P-384");
        assert_eq!(report.fingerprint.len(), 32 * 3 - 1);
    }

    #[test]
    fn every_problem_is_found_also_several_at_once() {
        let (ca, other_ca) = (ca(), ca());
        let problems = |cert: CertificateDer<'static>, name: &str| check(&ca, &[cert], name).problems;
        use Problem::*;
        assert_eq!(problems(leaf(&ca, &["a.example"], year(-2), year(-1)), "a.example"), [Expired]);
        assert_eq!(problems(leaf(&ca, &["a.example"], year(1), year(2)), "a.example"), [NotYetValid]);
        assert_eq!(problems(leaf(&ca, &["a.example"], year(-1), year(1)), "b.example"), [WrongName]);
        assert_eq!(problems(leaf(&ca, &["a.example"], year(-1), year(1)), "10.0.0.1"), [WrongName]);
        assert_eq!(problems(leaf(&other_ca, &["a.example"], year(-1), year(1)), "a.example"), [UnknownIssuer]);
        assert_eq!(problems(server_identity("a.example").0, "a.example"), [SelfSigned]);
        assert_eq!(
            problems(leaf(&other_ca, &["*.a.example"], year(-2), year(-1)), "b.example"),
            [Expired, WrongName, UnknownIssuer]
        );
        // No alternative name at all, but from a trusted authority.
        #[cfg(not(windows))]
        assert_eq!(problems(leaf(&ca, &[], year(-1), year(1)), "a.example"), [WrongName]);
    }

    #[test]
    fn an_expired_intermediate_is_not_blamed_on_the_certificate() {
        let root = ca();
        let mut params = ca_params(year(-3), year(-1));
        params.distinguished_name.push(DnType::CommonName, "Old intermediate");
        let middle = CertifiedIssuer::signed_by(params, KeyPair::generate().unwrap(), &root).unwrap();
        let cert = leaf(&middle, &["a.example"], year(-2), year(1));
        let report = check(&root, &[cert.clone(), middle.der().clone()], "a.example");
        assert_eq!(report.problems, [Problem::IssuerExpired]);
        assert!(report.chain[0].contains("Old intermediate"), "{:?}", report.chain);
        // Without the intermediate the chain has a gap.
        assert_eq!(check(&root, &[cert], "a.example").problems, [Problem::UnknownIssuer]);
    }

    #[test]
    fn a_certificate_about_to_expire_is_valid_but_pointed_out() {
        let ca = ca();
        let report = check(&ca, &[leaf(&ca, &["a.example"], year(-1), unix_now() + 5 * DAY)], "a.example");
        assert_eq!(report.problems, []);
        assert!(!report.is_fine());
        assert_eq!(report.verdict(), "valid, 4 days left");
        // Issued for ten days in the first place.
        let cert = leaf(&ca, &["a.example"], unix_now() - 5 * DAY, unix_now() + 5 * DAY);
        assert!(check(&ca, &[cert], "a.example").is_fine());
    }

    #[test]
    fn garbage_is_reported_not_fatal() {
        let report = check(&ca(), &[CertificateDer::from(vec![1, 2, 3])], "a.example");
        assert!(matches!(report.problems[..], [Problem::Untrusted(_)]), "{report:?}");
    }

    #[test]
    fn times_are_formatted_in_utc() {
        assert_eq!(format_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_time(1_798_563_377), "2026-12-29 16:56 UTC");
    }

    #[test]
    fn broken_connections_say_what_the_server_wants() {
        use rustls::AlertDescription as A;
        let failure = |e: rustls::Error| match tls_failure(&std::io::Error::other(e), 443) {
            Some(PingResult::Rejected { short, detail }) => (short, detail),
            other => panic!("{other:?}"),
        };
        for (alert, hint) in [
            (A::CertificateRequired, "client certificate"),
            (A::UnrecognisedName, "set the Host field"),
            (A::ProtocolVersion, "TLS 1.1 or older"),
            (A::HandshakeFailure, "outdated encryption"),
            (A::InternalError, "refused the TLS connection (InternalError)"),
        ] {
            let (short, detail) = failure(rustls::Error::AlertReceived(alert));
            assert!(short == "SSL refused" && detail.contains(hint), "{short}: {detail}");
        }
        let plain_http = rustls::Error::InvalidMessage(rustls::InvalidMessage::InvalidContentType);
        assert_eq!(failure(plain_http).0, "not SSL");
        assert_eq!(failure(rustls::Error::DecryptError).0, "SSL failed");
        // Not a matter of TLS.
        assert!(tls_failure(&std::io::ErrorKind::ConnectionReset.into(), 443).is_none());
    }

    #[test]
    fn outdated_signatures_are_known() {
        for (oid, name, weak) in [
            ("1.2.840.113549.1.1.4", "MD5 with RSA", true),
            ("1.2.840.113549.1.1.5", "SHA-1 with RSA", true),
            ("1.2.840.10045.4.1", "SHA-1 with ECDSA", true),
            ("1.2.840.113549.1.1.11", "SHA-256 with RSA", false),
            ("1.3.101.112", "Ed25519", false),
            ("1.2.3", "1.2.3", false),
        ] {
            assert_eq!(signature_name(oid), (name.to_owned(), weak));
        }
    }
}
