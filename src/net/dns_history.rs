//! What a DNS pinger has been told so far: every attempt since it was added,
//! as a `History` of `Outcome`s.

use super::dns_ping::AnswerContent;
use super::history::{History, failure_reason};
use crate::state::PingResult;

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
            other => Outcome::None(failure_reason(other)),
        }
    }
}

pub type DnsHistory = History<Outcome>;

impl DnsHistory {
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
    use super::super::history::{MAX_ENTRIES, MAX_OUTCOMES};
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    fn record(h: &mut DnsHistory, result: &PingResult) {
        h.record(Outcome::new(result), result.rtt());
    }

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
        record(&mut h, &answer(5, &[&["10.0.0.1"]]));
        record(&mut h, &answer(3, &[&["10.0.0.1"]]));
        record(&mut h, &PingResult::Timeout);
        record(&mut h, &answer(4, &[&["10.0.0.2"]]));
        record(&mut h, &answer(9, &[&["10.0.0.1"]]));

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
        record(&mut h, &answer(1, &[&["10.0.0.1"]]));
        record(&mut h, &answer(1, &[&["10.0.0.1"], &["10.0.0.1"]]));
        assert_eq!(h.timeline.len(), 1);
        // Two different responses are, whichever arrives first.
        record(&mut h, &answer(1, &[&["10.0.0.1"], &["6.6.6.6"]]));
        record(&mut h, &answer(1, &[&["6.6.6.6"], &["10.0.0.1"]]));
        assert_eq!(h.timeline.len(), 2);
        // One of them alone is another outcome, but no new answer.
        record(&mut h, &answer(1, &[&["6.6.6.6"]]));
        assert_eq!(h.outcomes.len(), 3);
        assert_eq!(h.different_answers(), 2);
    }

    #[test]
    fn the_history_is_bounded() {
        let mut h = DnsHistory::default();
        for i in 0..MAX_ENTRIES + 10 {
            record(&mut h, &answer(1, &[&[&i.to_string()]]));
        }
        assert_eq!(h.timeline.len(), MAX_ENTRIES);
        assert_eq!(h.outcomes.len(), MAX_OUTCOMES);
        let newest = &h.outcomes[MAX_OUTCOMES - 1].outcome;
        assert_eq!(*newest, h.timeline[MAX_ENTRIES - 1].outcome);
    }
}
