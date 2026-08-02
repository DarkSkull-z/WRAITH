//! Shared data structures for the WRAITH fuzzer. All outputs are serialized
//! to JSON; the orchestrator parses the final `FuzzReport` from stdout.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Top-level output document emitted by `wraith-fuzz` to stdout.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzReport {
    pub tool: String,
    pub version: String,
    pub started_at: String,
    pub finished_at: String,
    pub target: String,
    pub mode: FuzzMode,
    /// hits that survived filtering (size / status / word count).
    pub hits: Vec<FuzzHit>,
    /// statistics about the run.
    pub stats: FuzzStats,
    /// any non-fatal errors collected along the way.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FuzzMode {
    Dir,
    Param,
    Vhost,
}

/// A single interesting response after filtering.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzHit {
    pub url: String,
    pub method: String,
    pub status: u16,
    pub length: usize,
    pub words: usize,
    pub lines: usize,
    /// the word / param / vhost that produced this hit.
    pub injected: String,
    /// server header (for quick fingerprinting).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// extra request parameters used (e.g. POST body fields).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
    /// true if the response looks like a wildcard "catch-all" (e.g. 200 for
    /// everything). Flagged for triage, not auto-reported.
    #[serde(default)]
    pub likely_wildcard: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FuzzStats {
    pub requests_sent: u64,
    pub responses_received: u64,
    pub errors: u64,
    pub hits: usize,
    pub elapsed_secs: f64,
}

/// Streaming progress event emitted to stderr (one JSON object per line).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    #[serde(rename = "type")]
    pub kind: String, // "start" | "phase" | "hit" | "progress" | "done" | "error"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub time: String,
}
