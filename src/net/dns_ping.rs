//! DNS ping: one query per round, success = the server sent a DNS response.
//! What the response says doesn't matter for that - NXDOMAIN, REFUSED or
//! SERVFAIL still come from a working DNS server - so the response code and
//! the records are reported next to the round-trip time, and only "no DNS
//! response at all" is a failure.
//!
//! One query can be answered more than once: something on the path that
//! injects forged answers races the real server, and duplicating links or
//! misconfigured clusters send copies. After the first UDP response the
//! socket therefore stays open for `EXTRA_WINDOW`, and every different answer
//! that arrives is reported. Responses that say the same, in whatever record
//! order, are one answer.
//!
//! Queries are built and responses decoded by `dns_query`, which the DNS
//! tab's Query panel uses as well.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use hickory_resolver::proto::op::Message;
use hickory_resolver::proto::rr::{Name, Record, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use super::backend::{connect_failure, socket_addr, udp_failure, PingBackend};
use super::dns_query::{
    build_query_message, parse_query_name, response_code_label, to_dns_answer, DnsAnswer, QueryOptions, is_truncated,
};
use crate::state::PingResult;

/// Port a DNS ping uses when none is given.
pub const DEFAULT_DNS_PORT: u16 = 53;

/// Name a DNS ping asks for when none is given. Any name would do to see
/// whether a server responds; this one is reserved for such uses and exists.
pub const DEFAULT_DNS_NAME: &str = "example.com";

/// For the first response. Long enough for a recursive server that has to
/// ask others first.
const DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// How long to keep listening for further responses after the first one.
const EXTRA_WINDOW: Duration = Duration::from_millis(250);

/// For fetching the full answer over TCP after a truncated UDP response.
const TCP_RETRY_TIMEOUT: Duration = Duration::from_secs(2);

/// Upper bound for the different responses kept from one query.
const MAX_REPLIES: usize = 8;

const HEADER_LEN: usize = 12;

/// What is asked - part of a pinger's identity, so two names or two record
/// types on one server are two pingers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DnsPingQuery {
    /// Lower case and fully qualified, so different spellings are equal.
    name: Name,
    record_type: RecordType,
    use_tcp: bool,
}

impl DnsPingQuery {
    /// Validates the name as typed by the user; empty means
    /// `DEFAULT_DNS_NAME`, `.` is the root, and an IP address with type PTR
    /// is a reverse lookup.
    pub fn new(name: &str, record_type: RecordType, use_tcp: bool) -> Result<Self, String> {
        let name = match name.trim() {
            "" if record_type == RecordType::PTR => {
                return Err("PTR needs an IP address (or a name) to look up".to_owned());
            }
            "" => DEFAULT_DNS_NAME,
            name => name,
        };
        let mut name = parse_query_name(name, record_type)?.to_lowercase();
        name.set_fqdn(true);
        Ok(Self { name, record_type, use_tcp })
    }

    pub fn use_tcp(&self) -> bool {
        self.use_tcp
    }

    /// `example.com A`
    pub fn text(&self) -> String {
        format!("{} {}", without_final_dot(&self.name.to_ascii()), self.record_type)
    }

    fn message(&self) -> Message {
        build_query_message(
            &self.name,
            QueryOptions {
                record_type: self.record_type,
                use_tcp: self.use_tcp,
                recursion_desired: true,
                dnssec_ok: false,
                checking_disabled: false,
            },
        )
    }
}

fn without_final_dot(name: &str) -> &str {
    match name.strip_suffix('.') {
        Some(rest) if !rest.is_empty() => rest,
        _ => name,
    }
}

/// What a response says, without anything that varies between two responses
/// saying the same (TTLs, record order) - so answers can be compared.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AnswerContent {
    pub code: u16,
    /// Answer section, one text per different record, sorted. Records of another type
    /// than the one asked for (CNAMEs, usually) come first and name theirs.
    pub records: Vec<String>,
}

impl AnswerContent {
    /// `NOERROR`, `NXDOMAIN`, ...
    pub fn code_label(&self) -> String {
        response_code_label(self.code.into())
    }

    /// The records on one line, at most `max` of them; `None` if the
    /// response has none.
    pub fn summary(&self, max: usize) -> Option<String> {
        if self.records.is_empty() {
            return None;
        }
        let mut text = self.records.iter().take(max).cloned().collect::<Vec<_>>().join(", ");
        if self.records.len() > max {
            text.push_str(&format!(" (+{})", self.records.len() - max));
        }
        Some(text)
    }
}

/// One answer to a query, and how many responses gave it.
#[derive(Debug, Clone)]
pub struct DnsReply {
    /// Time from sending the query to the first response with this content.
    pub rtt: Duration,
    /// Responses with this content, at least 1.
    pub copies: u32,
    pub content: AnswerContent,
    /// The complete response as the Query panel shows it; `None` if only the
    /// header could be decoded.
    pub details: Option<DnsAnswer>,
}

/// `Some` if `data` is a response to the query with this transaction ID. The
/// header decides that; a body that can't be decoded doesn't make it less of
/// a response.
fn parse_reply(data: &[u8], id: u16, asked: RecordType, rtt: Duration) -> Option<DnsReply> {
    const QR: u8 = 0x80;
    if data.len() < HEADER_LEN || data[..2] != id.to_be_bytes() || data[2] & QR == 0 {
        return None;
    }
    Some(match Message::from_vec(data) {
        Ok(message) => DnsReply {
            rtt,
            copies: 1,
            content: AnswerContent {
                code: message.metadata.response_code.into(),
                records: record_texts(&message.answers, asked),
            },
            details: Some(to_dns_answer(&message, data.len(), false)),
        },
        Err(_) => DnsReply {
            rtt,
            copies: 1,
            content: AnswerContent { code: u16::from(data[3] & 0x0f), records: Vec::new() },
            details: None,
        },
    })
}

fn record_texts(answers: &[Record], asked: RecordType) -> Vec<String> {
    let mut texts: Vec<(bool, String)> = answers
        .iter()
        .map(|record| {
            let ty = record.record_type();
            let is_asked = ty == asked;
            (is_asked, if is_asked { record.data.to_string() } else { format!("{ty} {}", record.data) })
        })
        .collect();
    texts.sort();
    texts.dedup();
    texts.into_iter().map(|(_, text)| text).collect()
}

/// Adds `reply` unless an equal answer is there already, which then counts it
/// as a copy.
fn add_reply(replies: &mut Vec<DnsReply>, reply: DnsReply) {
    match replies.iter_mut().find(|r| r.content == reply.content) {
        Some(known) => known.copies += reply.copies,
        None => replies.push(reply),
    }
}

/// One query per attempt, each from a new socket (and so a new source port)
/// and with a new transaction ID.
pub struct DnsBackend {
    port: u16,
    scope: u32,
    query: DnsPingQuery,
}

impl DnsBackend {
    pub fn new(port: u16, scope: u32, query: DnsPingQuery) -> Self {
        Self { port, scope, query }
    }

    async fn ping_udp(&self, target: IpAddr, id: u16, wire: &[u8]) -> PingResult {
        let bind_addr = if target.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let socket = match UdpSocket::bind(bind_addr).await {
            Ok(s) => s,
            Err(e) => return PingResult::Error(format!("socket bind failed: {e}")),
        };
        if let Err(e) = socket.connect(socket_addr(target, self.port, self.scope)).await {
            return udp_failure(e, self.port);
        }
        let start = Instant::now();
        if let Err(e) = socket.send(wire).await {
            return udp_failure(e, self.port);
        }

        let mut replies: Vec<DnsReply> = Vec::new();
        let mut got_other_data = false;
        let mut undecodable_part = false;
        let mut deadline = start + DNS_TIMEOUT;
        let mut buf = vec![0u8; usize::from(u16::MAX)];
        while replies.len() < MAX_REPLIES {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match timeout(remaining, socket.recv(&mut buf)).await {
                Ok(Ok(n)) => match parse_reply(&buf[..n], id, self.query.record_type, start.elapsed()) {
                    Some(reply) => {
                        undecodable_part |= reply.details.is_none() && is_truncated(&buf[..n]);
                        if replies.is_empty() {
                            deadline = Instant::now() + EXTRA_WINDOW;
                        }
                        add_reply(&mut replies, reply);
                    }
                    None => got_other_data = true,
                },
                Ok(Err(e)) if replies.is_empty() => return udp_failure(e, self.port),
                Ok(Err(_)) | Err(_) => break,
            }
        }

        if replies.is_empty() {
            return if got_other_data { self.not_dns() } else { PingResult::Timeout };
        }
        self.complete_truncated(target, id, wire, undecodable_part, &mut replies).await;
        // A completed answer can turn out to equal another one.
        let mut different = Vec::with_capacity(replies.len());
        for reply in replies {
            add_reply(&mut different, reply);
        }
        PingResult::Dns(Arc::new(different))
    }

    /// Replaces the first truncated response by the complete one from TCP,
    /// if the server hands it out; otherwise the truncated one stands. The
    /// round-trip time stays that of the UDP response.
    /// `undecodable_part` says that one was cut inside a record.
    async fn complete_truncated(
        &self,
        target: IpAddr,
        id: u16,
        wire: &[u8],
        undecodable_part: bool,
        replies: &mut [DnsReply],
    ) {
        let truncated =
            |r: &&mut DnsReply| r.details.as_ref().map_or(undecodable_part, |d| d.flags.truncated);
        let Some(reply) = replies.iter_mut().find(truncated) else {
            return;
        };
        let fetch = async {
            let mut stream =
                TcpStream::connect(socket_addr(target, self.port, self.scope)).await.ok()?;
            exchange_tcp(&mut stream, wire).await.ok()
        };
        let Ok(Some(data)) = timeout(TCP_RETRY_TIMEOUT, fetch).await else {
            return;
        };
        if let Some(mut full) = parse_reply(&data, id, self.query.record_type, reply.rtt) {
            if let Some(details) = &mut full.details {
                details.retried_over_tcp = true;
                full.copies = reply.copies;
                *reply = full;
            }
        }
    }

    async fn ping_tcp(&self, target: IpAddr, id: u16, wire: &[u8]) -> PingResult {
        let start = Instant::now();
        let connect = TcpStream::connect(socket_addr(target, self.port, self.scope));
        let mut stream = match timeout(DNS_TIMEOUT, connect).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => return connect_failure(e, self.port),
            Err(_) => return PingResult::Timeout,
        };
        let remaining = DNS_TIMEOUT.saturating_sub(start.elapsed());
        match timeout(remaining, exchange_tcp(&mut stream, wire)).await {
            Ok(Ok(data)) => match parse_reply(&data, id, self.query.record_type, start.elapsed()) {
                Some(reply) => PingResult::Dns(Arc::new(vec![reply])),
                None => self.not_dns(),
            },
            Ok(Err(e)) => PingResult::Rejected {
                short: "closed".to_owned(),
                detail: format!(
                    "Port {} is open, but the connection ended without a DNS response ({e})",
                    self.port
                ),
            },
            Err(_) => PingResult::Rejected {
                short: "no answer".to_owned(),
                detail: format!(
                    "Port {} is open, but no DNS response arrived within {} s",
                    self.port,
                    DNS_TIMEOUT.as_secs()
                ),
            },
        }
    }

    fn not_dns(&self) -> PingResult {
        PingResult::Rejected {
            short: "not DNS".to_owned(),
            detail: format!("Something answered on port {}, but not with a response to the query", self.port),
        }
    }
}

/// Sends `wire` and reads one message, both with the 2-byte length prefix
/// DNS uses over TCP (RFC 1035, 4.2.2).
async fn exchange_tcp(stream: &mut TcpStream, wire: &[u8]) -> std::io::Result<Vec<u8>> {
    let len = u16::try_from(wire.len()).map_err(std::io::Error::other)?;
    let mut framed = len.to_be_bytes().to_vec();
    framed.extend_from_slice(wire);
    stream.write_all(&framed).await?;
    let mut data = vec![0u8; usize::from(stream.read_u16().await?)];
    stream.read_exact(&mut data).await?;
    Ok(data)
}

#[async_trait]
impl PingBackend for DnsBackend {
    async fn ping_once(&mut self, target: IpAddr, _seq: u16) -> PingResult {
        let message = self.query.message();
        let id = message.metadata.id;
        let wire = match message.to_vec() {
            Ok(wire) => wire,
            Err(e) => return PingResult::Error(format!("failed to encode the query: {e}")),
        };
        if self.query.use_tcp {
            self.ping_tcp(target, id, &wire).await
        } else {
            self.ping_udp(target, id, &wire).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::dns_query::tests::bind_both;
    use super::*;
    use hickory_resolver::proto::op::ResponseCode;
    use hickory_resolver::proto::rr::rdata::{A, CNAME};
    use hickory_resolver::proto::rr::RData;
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;

    const LO: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    fn query(use_tcp: bool) -> DnsPingQuery {
        DnsPingQuery::new("", RecordType::A, use_tcp).unwrap()
    }

    /// The response to `request` with this code and these A records.
    fn response(request: &[u8], code: ResponseCode, ips: &[[u8; 4]]) -> Message {
        let mut msg = Message::from_vec(request).unwrap();
        let name = msg.queries[0].name().clone();
        msg.metadata.message_type = hickory_resolver::proto::op::MessageType::Response;
        msg.metadata.response_code = code;
        for (i, ip) in ips.iter().enumerate() {
            msg.answers.push(Record::from_rdata(name.clone(), 60 + i as u32, RData::A(A(Ipv4Addr::from(*ip)))));
        }
        msg
    }

    /// Pings a UDP server that sends what `answer` makes of the query.
    async fn probe(answer: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + 'static) -> PingResult {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            for data in answer(&buf[..n]) {
                server.send_to(&data, from).await.unwrap();
            }
            // Keeps the port open, so that silence isn't "port unreachable".
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        DnsBackend::new(port, 0, query(false)).ping_once(LO, 0).await
    }

    fn replies(result: PingResult) -> Arc<Vec<DnsReply>> {
        if let PingResult::Dns(replies) = result { replies } else { panic!("{result:?}") }
    }

    fn short(result: &PingResult) -> &str {
        if let PingResult::Rejected { short, .. } = result { short } else { panic!("{result:?}") }
    }

    #[tokio::test]
    async fn every_response_code_is_an_answer() {
        for (code, label) in [
            (ResponseCode::NoError, "NOERROR"),
            (ResponseCode::NXDomain, "NXDOMAIN"),
            (ResponseCode::ServFail, "SERVFAIL"),
            (ResponseCode::Refused, "REFUSED"),
            (ResponseCode::FormErr, "FORMERR"),
            (ResponseCode::NotImp, "NOTIMP"),
        ] {
            let result = probe(move |q| vec![response(q, code, &[]).to_vec().unwrap()]).await;
            assert!(result.rtt().is_some());
            let r = replies(result);
            assert_eq!(r.len(), 1);
            assert_eq!(r[0].content.code_label(), label);
            assert_eq!(r[0].content.summary(3), None);
        }
    }

    #[tokio::test]
    async fn several_records_are_all_reported_in_a_stable_order() {
        let a = probe(|q| vec![response(q, ResponseCode::NoError, &[[10, 0, 0, 2], [10, 0, 0, 1]]).to_vec().unwrap()]);
        let b = probe(|q| vec![response(q, ResponseCode::NoError, &[[10, 0, 0, 1], [10, 0, 0, 2]]).to_vec().unwrap()]);
        let (a, b) = (replies(a.await), replies(b.await));
        assert_eq!(a[0].content.records, ["10.0.0.1", "10.0.0.2"]);
        assert_eq!(a[0].content, b[0].content);
        assert_eq!(a[0].content.summary(1).unwrap(), "10.0.0.1 (+1)");
    }

    #[tokio::test]
    async fn several_responses_to_one_query_are_all_reported() {
        let r = replies(
            probe(|q| {
                vec![
                    response(q, ResponseCode::NoError, &[[6, 6, 6, 6]]).to_vec().unwrap(),
                    response(q, ResponseCode::NXDomain, &[]).to_vec().unwrap(),
                ]
            })
            .await,
        );
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].content.records, ["6.6.6.6"]);
        assert_eq!(r[1].content.code_label(), "NXDOMAIN");
        assert!(r[0].rtt <= r[1].rtt);
    }

    #[tokio::test]
    async fn equal_responses_are_one_answer_whatever_their_record_order() {
        let r = replies(
            probe(|q| {
                let send = |ips: &[[u8; 4]]| response(q, ResponseCode::NoError, ips).to_vec().unwrap();
                let (a, b, c) = ([10, 0, 0, 1], [10, 0, 0, 2], [10, 0, 0, 3]);
                // More copies than MAX_REPLIES must not crowd out the last one.
                let mut sent: Vec<_> = (0..MAX_REPLIES).map(|_| send(&[a, b, c])).collect();
                sent.push(send(&[c, a, b]));
                sent.push(send(&[b, a, b, c]));
                sent.push(send(&[a, b]));
                sent
            })
            .await,
        );
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].content.records, ["10.0.0.1", "10.0.0.2", "10.0.0.3"]);
        assert_eq!(r[0].copies as usize, MAX_REPLIES + 2);
        assert_eq!((r[1].content.records.len(), r[1].copies), (2, 1));
    }

    #[tokio::test]
    async fn an_undecodable_body_is_still_a_response() {
        let r = replies(
            probe(|q| {
                let mut data = response(q, ResponseCode::ServFail, &[]).to_vec().unwrap();
                data.truncate(HEADER_LEN + 2);
                vec![data]
            })
            .await,
        );
        assert_eq!(r[0].content.code_label(), "SERVFAIL");
        assert!(r[0].details.is_none());
    }

    #[tokio::test]
    async fn no_dns_response_is_a_failure() {
        assert!(matches!(probe(|_| Vec::new()).await, PingResult::Timeout));
        // Not DNS, the query echoed back, and a wrong transaction ID.
        let wrong_id = |q: &[u8]| {
            let mut data = response(q, ResponseCode::NoError, &[]).to_vec().unwrap();
            data[0] ^= 1;
            data
        };
        let result = probe(move |q| vec![b"hello".to_vec(), q.to_vec(), wrong_id(q)]).await;
        assert_eq!(short(&result), "not DNS");
        assert!(result.rtt().is_none());
    }

    #[tokio::test]
    async fn closed_udp_port_is_unreachable() {
        let port = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        let result = DnsBackend::new(port, 0, query(false)).ping_once(LO, 0).await;
        assert_eq!(short(&result), "port unreachable");
    }

    /// Reads one framed query, hands it to `answer`, sends the framed reply.
    async fn serve_tcp(listener: TcpListener, answer: impl Fn(&[u8]) -> Vec<u8>) {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut q = vec![0u8; usize::from(s.read_u16().await.unwrap())];
        s.read_exact(&mut q).await.unwrap();
        let data = answer(&q);
        s.write_u16(data.len() as u16).await.unwrap();
        s.write_all(&data).await.unwrap();
    }

    #[tokio::test]
    async fn tcp_queries_work_and_a_closed_connection_is_a_failure() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(serve_tcp(l, |q| response(q, ResponseCode::Refused, &[]).to_vec().unwrap()));
        let r = replies(DnsBackend::new(port, 0, query(true)).ping_once(LO, 0).await);
        assert_eq!(r[0].content.code_label(), "REFUSED");

        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { drop(l.accept().await) });
        let result = DnsBackend::new(port, 0, query(true)).ping_once(LO, 0).await;
        assert_eq!(short(&result), "closed");
    }

    #[tokio::test]
    async fn a_truncated_response_is_completed_over_tcp() {
        // Cut between records, and inside one.
        for missing in [0, 3] {
            let (udp, l) = bind_both("127.0.0.1:0".parse().unwrap()).await;
            let port = udp.local_addr().unwrap().port();
            tokio::spawn(async move {
                let mut buf = [0u8; 1500];
                let (n, from) = udp.recv_from(&mut buf).await.unwrap();
                let mut msg = response(&buf[..n], ResponseCode::NoError, &[[10, 0, 0, 2]]);
                msg.metadata.truncation = true;
                msg.edns = None;
                let data = msg.to_vec().unwrap();
                udp.send_to(&data[..data.len() - missing], from).await.unwrap();
                serve_tcp(l, |q| response(q, ResponseCode::NoError, &[[10, 0, 0, 1]]).to_vec().unwrap()).await;
            });
            let r = replies(DnsBackend::new(port, 0, query(false)).ping_once(LO, 0).await);
            assert_eq!(r[0].content.records, ["10.0.0.1"], "{missing}");
            assert!(r[0].details.as_ref().unwrap().retried_over_tcp);
        }
    }

    #[test]
    fn records_of_another_type_name_it_and_come_first() {
        let name = Name::from_ascii("www.example.").unwrap();
        let answers = [
            Record::from_rdata(name.clone(), 1, RData::A(A(Ipv4Addr::new(10, 0, 0, 1)))),
            Record::from_rdata(name.clone(), 1, RData::CNAME(CNAME(name))),
        ];
        assert_eq!(record_texts(&answers, RecordType::A), ["CNAME www.example.", "10.0.0.1"]);
    }

    #[test]
    fn queries_are_normalized() {
        let q = |name: &str, ty| DnsPingQuery::new(name, ty, false);
        assert_eq!(q("", RecordType::A).unwrap().text(), "example.com A");
        assert_eq!(q("Example.COM.", RecordType::A), q(" example.com", RecordType::A));
        assert_ne!(q("", RecordType::A), q("", RecordType::AAAA));
        assert_eq!(q(".", RecordType::NS).unwrap().text(), ". NS");
        assert_eq!(q("192.0.2.1", RecordType::PTR).unwrap().text(), "1.2.0.192.in-addr.arpa PTR");
        assert_eq!(q("m\u{fc}ller.de", RecordType::A).unwrap().text(), "xn--mller-kva.de A");
        assert!(q("a..b", RecordType::A).is_err());
        assert!(q("", RecordType::PTR).is_err());
    }
}
