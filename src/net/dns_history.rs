//! What a DNS pinger has been told so far: every attempt since it was added,
//! with consecutive equal outcomes merged into one entry, so that a change
//! of the answer stands out instead of drowning in repetitions.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::dns_ping::AnswerContent;
use crate::state::PingResult;

/// Timeline entries kept per pinger; the oldest are dropped first.
pub const MAX_ENTRIES: usize = 200;

/// Different outcomes kept per pinger; the least recently seen is dropped
/// first.
pub const MAX_OUTCOMES: usize = 50;

/// The outcome of one attempt, reduced to what makes it different from
/// another one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The different responses to one query, sorted. More than one only if
    /// the query was answered several times with different content.
    Answered(Vec<AnswerContent>),
    /// No DNS response, and why.
    None(String),
}

impl Outcome {
    pub fn new(result: &PingResult) -> Self {
        match result {
            PingResult::Dns(replies) => {
                let mut contents: Vec<AnswerContent> = replies.iter().map(|r| r.content.clone()).collect();
                contents.sort();
                contents.dedup();
                Outcome::Answered(contents)
            }
            PingResult::Rejected { short, .. } => Outcome::None(short.clone()),
            PingResult::Error(e) => Outcome::None(format!("error: {e}")),
            _ => Outcome::None("timeout".to_owned()),
        }
    }
}

/// Attempts with the same outcome.
#[derive(Debug, Clone)]
pub struct Entry {
    pub outcome: Outcome,
    pub attempts: u32,
    pub first: Instant,
    pub last: Instant,
    /// Shortest and longest round-trip time; `None` without a response.
    pub rtt: Option<(Duration, Duration)>,
}

impl Entry {
    fn new(outcome: Outcome, rtt: Option<Duration>, now: Instant) -> Self {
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

#[derive(Debug, Clone, Default)]
pub struct DnsHistory {
    /// Oldest first; neighbours always differ.
    pub timeline: VecDeque<Entry>,
    /// Every different outcome once, in the order they first appeared.
    pub outcomes: Vec<Entry>,
}

impl DnsHistory {
    pub fn record(&mut self, result: &PingResult) {
        let (outcome, rtt, now) = (Outcome::new(result), result.rtt(), Instant::now());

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

    /// How many different answers there have been. Failures don't count, and
    /// an answer that also arrived together with another one counts once.
    pub fn different_answers(&self) -> usize {
        let mut answers: Vec<&AnswerContent> = self
            .outcomes
            .iter()
            .filter_map(|e| match &e.outcome {
                Outcome::Answered(contents) => Some(contents),
                Outcome::None(_) => None,
            })
            .flatten()
            .collect();
        answers.sort();
        answers.dedup();
        answers.len()
    }
}

#[cfg(test)]
mod tests {
    use super::super::dns_ping::DnsReply;
    use super::*;
    use std::sync::Arc;

    fn answer(ms: u64, replies: &[&[&str]]) -> PingResult {
        let reply = |records: &&[&str]| DnsReply {
            rtt: Duration::from_millis(ms),
            copies: 1,
            content: AnswerContent { code: 0, records: records.iter().map(|r| r.to_string()).collect() },
            details: None,
        };
        PingResult::Dns(Arc::new(replies.iter().map(reply).collect()))
    }

    #[test]
    fn repetitions_are_merged_and_changes_are_kept() {
        let mut h = DnsHistory::default();
        h.record(&answer(5, &[&["10.0.0.1"]]));
        h.record(&answer(3, &[&["10.0.0.1"]]));
        h.record(&PingResult::Timeout);
        h.record(&answer(4, &[&["10.0.0.2"]]));
        h.record(&answer(9, &[&["10.0.0.1"]]));

        let attempts: Vec<u32> = h.timeline.iter().map(|e| e.attempts).collect();
        assert_eq!(attempts, [2, 1, 1, 1]);
        let ms = Duration::from_millis;
        assert_eq!(h.timeline[0].rtt, Some((ms(3), ms(5))));
        assert_eq!(h.timeline[1].outcome, Outcome::None("timeout".to_owned()));
        assert_eq!(h.timeline[1].rtt, None);

        assert_eq!(h.outcomes.len(), 3);
        assert_eq!(h.outcomes[0].attempts, 3);
        assert_eq!(h.outcomes[0].rtt, Some((ms(3), ms(9))));
        assert_eq!(h.different_answers(), 2);
    }

    #[test]
    fn copies_of_a_response_are_not_a_different_answer() {
        let mut h = DnsHistory::default();
        h.record(&answer(1, &[&["10.0.0.1"]]));
        h.record(&answer(1, &[&["10.0.0.1"], &["10.0.0.1"]]));
        assert_eq!(h.timeline.len(), 1);
        // Two different responses are, whichever arrives first.
        h.record(&answer(1, &[&["10.0.0.1"], &["6.6.6.6"]]));
        h.record(&answer(1, &[&["6.6.6.6"], &["10.0.0.1"]]));
        assert_eq!(h.timeline.len(), 2);
        // One of them alone is another outcome, but no new answer.
        h.record(&answer(1, &[&["6.6.6.6"]]));
        assert_eq!(h.outcomes.len(), 3);
        assert_eq!(h.different_answers(), 2);
    }

    #[test]
    fn the_history_is_bounded() {
        let mut h = DnsHistory::default();
        for i in 0..MAX_ENTRIES + 10 {
            h.record(&answer(1, &[&[&i.to_string()]]));
        }
        assert_eq!(h.timeline.len(), MAX_ENTRIES);
        assert_eq!(h.outcomes.len(), MAX_OUTCOMES);
        let newest = &h.outcomes[MAX_OUTCOMES - 1].outcome;
        assert_eq!(*newest, h.timeline[MAX_ENTRIES - 1].outcome);
    }
}
