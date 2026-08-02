//! Response filtering and wildcard auto-calibration.
//!
//! The fuzzer aims for **low false positives**: responses that look identical
//! for arbitrary inputs ("catch-all" 200 pages, soft-404s) are detected and
//! flagged as `likely_wildcard` rather than reported as real hits.

use crate::types::FuzzHit;

/// Summary statistics computed from a response body.
#[derive(Debug, Clone, Copy)]
pub struct BodyMetrics {
    pub length: usize,
    pub words: usize,
    pub lines: usize,
}

impl BodyMetrics {
    pub fn from_body(body: &[u8]) -> Self {
        let length = body.len();
        let words = body
            .split(|b| b.is_ascii_whitespace())
            .filter(|s| !s.is_empty())
            .count();
        let lines = body.iter().filter(|b| **b == b'\n').count() + (length > 0 && body[length - 1] != b'\n') as usize;
        BodyMetrics { length, words, lines }
    }
}

/// Filters determine whether a response should be reported as a hit.
#[derive(Clone)]
pub struct Filter {
    pub filter_status: Vec<u16>,
    pub match_status: Vec<u16>,
    pub filter_size: Vec<usize>,
}

impl Filter {
    pub fn accepts(&self, status: u16, metrics: BodyMetrics) -> bool {
        if self.filter_status.contains(&status) {
            return false;
        }
        if !self.match_status.is_empty() && !self.match_status.contains(&status) {
            return false;
        }
        if self.filter_size.contains(&metrics.length) {
            return false;
        }
        true
    }

    /// Clone helper (Filter fields are Vec, so we implement an explicit copy
    /// method instead of deriving Clone, to make the cost obvious at call sites).
    pub fn clone_self(&self) -> Filter {
        Filter {
            filter_status: self.filter_status.clone(),
            match_status: self.match_status.clone(),
            filter_size: self.filter_size.clone(),
        }
    }
}

/// WildcardCalibrator probes a target with random tokens to learn its
/// "baseline" response for non-existent entries. Any real hit whose metrics
/// match the baseline is flagged as `likely_wildcard`.
pub struct WildcardCalibrator {
    pub baseline: Option<CalibratedBaseline>,
}

#[derive(Debug, Clone)]
pub struct CalibratedBaseline {
    pub status: u16,
    pub metrics: BodyMetrics,
    pub sample_count: usize,
}

impl WildcardCalibrator {
    pub fn new() -> Self {
        WildcardCalibrator { baseline: None }
    }

    /// Record a response from a probe (random word). When enough probes agree
    /// on a stable (status, size, words), we lock in the baseline.
    pub fn observe(&mut self, status: u16, metrics: BodyMetrics) {
        // simple deterministic heuristic: first probe wins; subsequent probes
        // must match exactly to keep the baseline, otherwise we discard it.
        match &self.baseline {
            None => {
                self.baseline = Some(CalibratedBaseline {
                    status,
                    metrics,
                    sample_count: 1,
                });
            }
            Some(b) => {
                if b.status == status && b.metrics.length == metrics.length && b.metrics.words == metrics.words {
                    self.baseline = Some(CalibratedBaseline {
                        status,
                        metrics,
                        sample_count: b.sample_count + 1,
                    });
                } else {
                    // disagreement → no stable baseline
                    self.baseline = None;
                }
            }
        }
    }

    /// Returns true if the given response matches the calibrated baseline,
    /// i.e. it is probably a catch-all / soft-404.
    pub fn matches_baseline(&self, status: u16, metrics: BodyMetrics) -> bool {
        match &self.baseline {
            Some(b) if b.sample_count >= 2 => {
                b.status == status && b.metrics.length == metrics.length && b.metrics.words == metrics.words
            }
            _ => false,
        }
    }
}

/// Build a hit from raw response data.
pub fn build_hit(url: String, method: &str, injected: String, status: u16, body: &[u8], server: Option<String>, likely_wildcard: bool) -> FuzzHit {
    let m = BodyMetrics::from_body(body);
    FuzzHit {
        url,
        method: method.to_string(),
        status,
        length: m.length,
        words: m.words,
        lines: m.lines,
        injected,
        server,
        extra: Default::default(),
        likely_wildcard,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_metrics_count_words_and_lines() {
        let body = b"hello world\nsecond line\n";
        let m = BodyMetrics::from_body(body);
        assert_eq!(m.length, body.len());
        assert_eq!(m.words, 4); // hello, world, second, line
        assert_eq!(m.lines, 2);
    }

    #[test]
    fn filter_status_rejects() {
        let f = Filter {
            filter_status: vec![404],
            match_status: vec![],
            filter_size: vec![],
        };
        assert!(!f.accepts(404, BodyMetrics { length: 10, words: 1, lines: 1 }));
        assert!(f.accepts(200, BodyMetrics { length: 10, words: 1, lines: 1 }));
    }

    #[test]
    fn filter_match_status_exclusive() {
        let f = Filter {
            filter_status: vec![],
            match_status: vec![200, 301],
            filter_size: vec![],
        };
        assert!(f.accepts(200, BodyMetrics { length: 10, words: 1, lines: 1 }));
        assert!(f.accepts(301, BodyMetrics { length: 10, words: 1, lines: 1 }));
        assert!(!f.accepts(403, BodyMetrics { length: 10, words: 1, lines: 1 }));
    }

    #[test]
    fn wildcard_calibration_locks_in_after_two_matches() {
        let mut cal = WildcardCalibrator::new();
        let m = BodyMetrics { length: 1234, words: 42, lines: 10 };
        cal.observe(200, m);
        assert!(!cal.matches_baseline(200, m)); // not stable yet
        cal.observe(200, m);
        assert!(cal.matches_baseline(200, m));
        // different size → not baseline
        assert!(!cal.matches_baseline(200, BodyMetrics { length: 999, words: 42, lines: 10 }));
    }

    #[test]
    fn wildcard_calibration_discarded_on_disagreement() {
        let mut cal = WildcardCalibrator::new();
        cal.observe(200, BodyMetrics { length: 100, words: 5, lines: 1 });
        cal.observe(200, BodyMetrics { length: 200, words: 5, lines: 1 });
        // baseline discarded
        cal.observe(200, BodyMetrics { length: 100, words: 5, lines: 1 });
        assert!(!cal.matches_baseline(200, BodyMetrics { length: 100, words: 5, lines: 1 }));
    }
}
