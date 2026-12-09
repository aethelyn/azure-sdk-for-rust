// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

//! Session token handling for session consistency.
//!
//! Cosmos session tokens are a `#`-separated list of segments. Observed shapes:
//!
//! - Single-region: `<rangeId>:<lsn>`, several joined by `#` (e.g. `0:100#1:50`).
//! - Vector: `<rangeId>:<regionId>=<lsn>[,<regionId>=<lsn>...]` (e.g. `0:0=300,1=290`).
//! - Vector-global: `-1#<lsn>` (e.g. `-1#3107`).
//!
//! The backend validates a session token against the request's scope, so the
//! client must resend what it observed **verbatim** rather than re-encoding it.
//!
//! Scope matters in practice: a token token from a write response is not
//! accepted on a read (`400 Session token specified is invalid`), while the
//! vector-global token echoed by reads is accepted on subsequent reads. The
//! client therefore tracks only the tokens it has seen on the *same* operation
//! kind, and sends them verbatim.

use std::collections::HashMap;

/// Range id used by the service for a vector token's global LSN.
pub const GLOBAL_RANGE: &str = "-1";

/// Which operation kind a session token was observed on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenScope {
    /// Observed on a write (create/replace/delete) response.
    Write,
    /// Observed on a read response.
    Read,
}

/// Tracks session progress, remembering the last raw token per operation kind.
#[derive(Debug, Default)]
pub struct SessionTokens {
    /// `rangeId -> (highest LSN, raw segment)`.
    segments: HashMap<String, (u64, String)>,
    /// Last raw token observed on a write response.
    write_token: Option<String>,
    /// Most recent read-observed token, pending replica binding.
    last_read_token: Option<String>,
    /// Last raw token observed on a read response, keyed by replica path.
    read_token: Option<(String, String)>,
}

impl SessionTokens {
    pub fn new() -> Self {
        Self::default()
    }

    /// Merges a session token returned by the service.
    ///
    /// `scope` records which operation kind produced it. Malformed tokens are
    /// ignored; they must never fail an otherwise successful operation.
    pub fn merge(&mut self, token: &str, scope: TokenScope) {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return;
        }
        match scope {
            TokenScope::Write => self.write_token = Some(trimmed.to_string()),
            TokenScope::Read => {
                self.last_read_token = Some(trimmed.to_string());
            }
        }
        for (range, lsn, raw) in parse_segments(trimmed) {
            let entry = self
                .segments
                .entry(range)
                .or_insert_with(|| (0, raw.clone()));
            if lsn >= entry.0 {
                *entry = (lsn, raw);
            }
        }
    }

    /// Records the replica that produced a read token.
    pub fn bind_read_token_to_replica(&mut self, replica_path: &str) {
        if let Some(token) = self.last_read_token.clone() {
            self.read_token = Some((replica_path.to_string(), token));
        }
    }

    /// Returns the token to send on a read against `replica_path`, if that
    /// replica previously issued one.
    ///
    /// A read token is scoped to the replica that issued it; sending it to a
    /// different replica returns `400 Session token specified is invalid`.
    pub fn token_for_read(&self, replica_path: &str) -> Option<String> {
        match &self.read_token {
            Some((replica, token)) if replica == replica_path => Some(token.clone()),
            _ => None,
        }
    }

    /// Returns the token to send on a write, or `None` before a write token is known.
    pub fn token_for_write(&self) -> Option<String> {
        self.write_token.clone()
    }

    /// Returns the raw read token regardless of replica (diagnostics/tests).
    pub fn last_read_token(&self) -> Option<&str> {
        self.last_read_token.as_deref()
    }

    /// Returns the highest LSN seen for a range, falling back to the vector
    /// global entry (mainly for tests/diagnostics).
    pub fn lsn_for(&self, partition_key_range_id: &str) -> Option<u64> {
        self.segments
            .get(partition_key_range_id)
            .or_else(|| self.segments.get(GLOBAL_RANGE))
            .map(|(lsn, _)| *lsn)
    }
}

/// Parses a session token into `(range, lsn, raw segment)` triples.
fn parse_segments(token: &str) -> Vec<(String, u64, String)> {
    let parts: Vec<&str> = token.split('#').map(str::trim).collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < parts.len() {
        let part = parts[i];
        i += 1;
        if part.is_empty() {
            continue;
        }
        if let Some((range, rest)) = part.split_once(':') {
            let range = range.trim();
            if !range.is_empty() {
                if let Some(lsn) = last_lsn(rest) {
                    out.push((range.to_string(), lsn, part.to_string()));
                }
            }
        } else if let Some(lsn_part) = parts.get(i) {
            // Vector-global form: bare range followed by its LSN.
            if let Ok(lsn) = lsn_part.parse::<u64>() {
                out.push((part.to_string(), lsn, format!("{part}#{lsn_part}")));
                i += 1;
            }
        }
    }
    out
}

/// Extracts the latest LSN from a segment body.
///
/// Handles `12345` and `0=12345,1=12346` (vector) forms by taking the maximum.
fn last_lsn(rest: &str) -> Option<u64> {
    rest.split(',')
        .filter_map(|entry| {
            let value = entry.rsplit_once('=').map_or(entry, |(_, v)| v);
            value.trim().parse::<u64>().ok()
        })
        .max()
}

#[cfg(test)]
mod tests {
    use super::{SessionTokens, TokenScope};

    #[test]
    fn tracks_per_range_lsn() {
        let mut tokens = SessionTokens::new();
        tokens.merge("0:100", TokenScope::Read);
        assert_eq!(tokens.lsn_for("0"), Some(100));

        tokens.merge("0:50#1:7", TokenScope::Read);
        assert_eq!(tokens.lsn_for("0"), Some(100));
        assert_eq!(tokens.lsn_for("1"), Some(7));
    }

    #[test]
    fn parses_vector_tokens() {
        let mut tokens = SessionTokens::new();
        tokens.merge("0:0=300,1=290", TokenScope::Read);
        assert_eq!(tokens.lsn_for("0"), Some(300));
    }

    #[test]
    fn ignores_malformed_segments() {
        let mut tokens = SessionTokens::new();
        tokens.merge("garbage#0:nope#:5#0:42", TokenScope::Read);
        assert_eq!(tokens.lsn_for("0"), Some(42));
        assert_eq!(tokens.lsn_for("garbage"), None);
    }

    #[test]
    fn write_tokens_are_not_sent_on_reads() {
        // A write-observed token is rejected when replayed on a read, so the
        // read path must not pick it up.
        let mut tokens = SessionTokens::new();
        tokens.merge("-1#3107", TokenScope::Write);
        assert_eq!(tokens.token_for_read("/replica-a/"), None);
        assert_eq!(tokens.token_for_write().as_deref(), Some("-1#3107"));

        // A read-observed token is resent verbatim (vector-global form included).
        tokens.merge("-1#3136", TokenScope::Read);
        tokens.bind_read_token_to_replica("/replica-a/");
        assert_eq!(
            tokens.token_for_read("/replica-a/").as_deref(),
            Some("-1#3136")
        );
        assert_eq!(tokens.token_for_read("/replica-b/"), None);
    }
}
