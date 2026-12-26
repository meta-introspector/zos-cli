//! Local zkperf witness sink for `zos invoke --zkperf` and `zos tile call --zkperf`.
//!
//! The host does not link the zkperf crate: this keeps the zos-cli build small
//! and offline. A witness is one JSON line in $ZOS_ZKPERF_WITNESS_LOG (default
//! /mnt/data3/zkperf-witness/zos-pipeline.jsonl). The zkperf tools can read the
//! ledger later.

use serde::Serialize;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Serialize)]
pub struct Witness<'a> {
    pub context: &'a str,
    pub signature: &'a str,
    pub complexity: &'a str,
    pub max_n: u64,
    pub max_ms: u64,
    pub elapsed_ms: u64,
    pub violated: bool,
    pub timestamp: u64,
    pub platform: &'a str,
    pub perf: Option<serde_json::Value>,
    pub violations: Option<serde_json::Value>,
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Append one witness to the JSONL ledger. Best effort: a failed write must
/// not break the plugin or tile answer.
pub fn record(witness: Witness) {
    let path = std::env::var("ZOS_ZKPERF_WITNESS_LOG")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| {
            std::path::PathBuf::from("/mnt/data3/zkperf-witness/zos-pipeline.jsonl")
        });
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(line) = serde_json::to_string(&witness) {
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            let _ = writeln!(file, "{line}");
        }
    }
}
