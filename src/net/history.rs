//! What a pinger has seen so far, reduced to the outcomes that matter for
//! its method: consecutive equal ones are merged into one entry, so that a
//! change stands out instead of drowning in repetitions. The timelines are
//! `DnsHistory` (`net::dns_history`) and the two of `HttpHistory`.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::tls::CertReport;
use crate::state::PingResult;

/// Timeline entries kept per history; the oldest are dropped first.
pub const MAX_ENTRIES: usize = 200;

/// Different outcomes kept per history; the least recently seen is dropped
/// first.
pub const MAX_OUTCOMES: usize = 50;

/// Attempts with the same outcome.
#[derive(Debug, Clone)]
pub struct Entry<O> {
    pub outcome: O,
    pub attempts: u32,
    pub first: Instant,
    pub last: Instant,
    /// Shortest and longest round-trip time; `None` without a response.
    pub rtt: Option<(Duration, Duration)>,
}

impl<O> Entry<O> {
    fn new(outcome: O, rtt: Option<Duration>, now: Instant) -> Self {
        Self { outcome, attempts: 1, first: now, last: now, rtt: rtt.map(|d| (d, d)) }
    }

    fn add(&mut self, rtt: Option<Duration>, now: Instant) {
        self.attempts += 1;
        self.last = now;
        if let Some(d) = rtt {
            self.rtt = Some(self.rtt.map_or((d, d), |(min, max)| (min.min(d), max.max(d))));
        }
    }
}

#[derive(Debug, Clone)]
pub struct History<O> {
    /// Oldest first; neighbours always differ.
    pub timeline: VecDeque<Entry<O>>,
    /// Every different outcome once, in the order they first appeared.
    pub outcomes: Vec<Entry<O>>,
}

impl<O> Default for History<O> {
    fn default() -> Self {
        Self { timeline: VecDeque::new(), outcomes: Vec::new() }
    }
}

impl<O: Clone + PartialEq> History<O> {
    pub fn record(&mut self, outcome: O, rtt: Option<Duration>) {
        let now = Instant::now();

        match self.outcomes.iter_mut().find(|e| e.outcome == outcome) {
            Some(entry) => entry.add(rtt, now),
            None => {
                if self.outcomes.len() == MAX_OUTCOMES {
                    let oldest = self.outcomes.iter().enumerate().min_by_key(|(_, e)| e.last).map(|(i, _)| i);
                    if let Some(i) = oldest {
                        self.outcomes.remove(i);
                    }
                }
                self.outcomes.push(Entry::new(outcome.clone(), rtt, now));
            }
        }

        match self.timeline.back_mut() {
            Some(entry) if entry.outcome == outcome => entry.add(rtt, now),
            _ => {
                if self.timeline.len() == MAX_ENTRIES {
                    self.timeline.pop_front();
                }
                self.timeline.push_back(Entry::new(outcome, rtt, now));
            }
        }
    }
}

/// Why an attempt without an answer failed, in a few words.
pub fn failure_reason(result: &PingResult) -> String {
    match result {
        PingResult::Rejected { short, .. } => short.clone(),
        PingResult::Error(e) => format!("error: {e}"),
        _ => "timeout".to_owned(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpOutcome {
    Code(u16),
    /// No status code, and why.
    None(String),
}

/// Two separate histories: the status codes and - with SSL - the
/// certificates. An attempt can add to one without the other, e.g. if the
/// server breaks off after its certificate.
#[derive(Debug, Clone, Default)]
pub struct HttpHistory {
    pub codes: History<HttpOutcome>,
    pub certs: History<Arc<CertReport>>,
}

impl HttpHistory {
    pub fn record(&mut self, result: &PingResult) {
        let outcome = match result {
            PingResult::HttpStatus { code, .. } => HttpOutcome::Code(*code),
            other => HttpOutcome::None(failure_reason(other)),
        };
        self.codes.record(outcome, result.rtt());
    }

    /// The certificate the server presented most recently.
    pub fn latest_cert(&self) -> Option<&Arc<CertReport>> {
        self.certs.timeline.back().map(|e| &e.outcome)
    }

    pub fn different_codes(&self) -> usize {
        self.codes.outcomes.iter().filter(|e| matches!(e.outcome, HttpOutcome::Code(_))).count()
    }

    /// The same certificate with another verdict (it expired, ...) counts
    /// once.
    pub fn different_certs(&self) -> usize {
        let mut seen: Vec<&str> = self.certs.outcomes.iter().map(|e| e.outcome.fingerprint.as_str()).collect();
        seen.sort_unstable();
        seen.dedup();
        seen.len()
    }
}

#[cfg(test)]
mod tests {
    use super::super::tls::Problem;
    use super::*;

    fn status(code: u16) -> PingResult {
        PingResult::HttpStatus { rtt: Duration::from_millis(1), code, line: String::new() }
    }

    fn cert(fingerprint: &str, problems: &[Problem]) -> Arc<CertReport> {
        Arc::new(CertReport {
            fingerprint: fingerprint.to_owned(),
            problems: problems.to_vec(),
            ..CertReport::default()
        })
    }

    #[test]
    fn code_changes_and_outages_are_kept() {
        let mut h = HttpHistory::default();
        for r in [status(200), status(200), status(503), PingResult::Timeout, status(200)] {
            h.record(&r);
        }
        let timeline: Vec<_> = h.codes.timeline.iter().map(|e| (e.outcome.clone(), e.attempts)).collect();
        assert_eq!(
            timeline,
            [
                (HttpOutcome::Code(200), 2),
                (HttpOutcome::Code(503), 1),
                (HttpOutcome::None("timeout".to_owned()), 1),
                (HttpOutcome::Code(200), 1),
            ]
        );
        assert_eq!(h.different_codes(), 2);
        assert!(h.certs.timeline.is_empty());
    }

    #[test]
    fn certificate_changes_are_kept_separately() {
        let mut h = HttpHistory::default();
        h.certs.record(cert("aa", &[]), None);
        h.certs.record(cert("aa", &[]), None);
        h.certs.record(cert("aa", &[Problem::Expired]), None);
        h.certs.record(cert("bb", &[]), None);
        assert_eq!(h.certs.timeline.len(), 3);
        assert_eq!(h.different_certs(), 2);
        assert_eq!(h.latest_cert().unwrap().fingerprint, "bb");
        assert!(h.codes.timeline.is_empty());
    }
}
