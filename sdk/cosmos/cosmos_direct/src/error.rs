// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

//! Error type for direct-mode operations.

/// Error type for direct-mode operations.
#[derive(Debug)]
pub enum DirectError {
    /// The gateway HTTP call failed at the transport level.
    Http(String),
    /// The RNTBD TCP/TLS layer failed.
    Transport(String),
    /// A frame or metadata payload could not be decoded.
    Protocol(String),
    /// The service returned a non-success status.
    Cosmos {
        status: u32,
        sub_status: Option<u32>,
        body: String,
    },
}

impl DirectError {
    /// Returns the HTTP-equivalent status for a service error.
    pub fn status_code(&self) -> Option<u32> {
        match self {
            Self::Cosmos { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// Returns the Cosmos sub-status code, when present.
    pub fn sub_status(&self) -> Option<u32> {
        match self {
            Self::Cosmos { sub_status, .. } => *sub_status,
            _ => None,
        }
    }

    /// Returns whether this is `404 / 1002 ReadSessionNotAvailable`.
    ///
    /// The backend replica has not caught up to the caller's session progress;
    /// the read must be retried against a more up-to-date replica.
    pub fn is_read_session_not_available(&self) -> bool {
        self.status_code() == Some(404) && self.sub_status() == Some(1002)
    }

    /// Returns whether this is an item-not-found (a 404 that is not a session gap).
    pub fn is_not_found(&self) -> bool {
        self.status_code() == Some(404) && !self.is_read_session_not_available()
    }

    /// Returns whether the error is worth retrying on the same or another replica.
    ///
    /// Read-session-not-available is deliberately not retried here: with a
    /// single partition and an unscoped session token, rotating replicas would
    /// only loop. The operation pipeline decides when a session gap is
    /// actionable (once a range-scoped token is known).
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Http(_) | Self::Transport(_) => true,
            Self::Cosmos {
                status, sub_status, ..
            } => match *status {
                // Throttled, service unavailable, internal, or routing gone.
                429 | 500 | 503 | 410 => true,
                // A session gap is retryable only when we have a token to send.
                404 => *sub_status == Some(1002),
                _ => false,
            },
            Self::Protocol(_) => false,
        }
    }
}

impl std::fmt::Display for DirectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Http(m) => write!(f, "http error: {m}"),
            Self::Transport(m) => write!(f, "transport error: {m}"),
            Self::Protocol(m) => write!(f, "protocol error: {m}"),
            Self::Cosmos {
                status,
                sub_status,
                body,
            } => {
                write!(f, "cosmos status {status}")?;
                if let Some(sub) = sub_status {
                    write!(f, "/{sub}")?;
                }
                write!(f, ": {body}")
            }
        }
    }
}

impl std::error::Error for DirectError {}

impl From<reqwest::Error> for DirectError {
    fn from(e: reqwest::Error) -> Self {
        Self::Http(e.to_string())
    }
}

impl From<std::io::Error> for DirectError {
    fn from(e: std::io::Error) -> Self {
        Self::Transport(e.to_string())
    }
}

/// Convenience result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, DirectError>;
