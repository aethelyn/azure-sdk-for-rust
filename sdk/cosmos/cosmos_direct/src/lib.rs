// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

//! Direct-mode (RNTBD/TCP) support for the Azure Cosmos DB Rust SDK.
//!
//! This crate speaks the RNTBD wire protocol directly to Cosmos DB backend
//! replicas, bypassing the gateway HTTP proxy for data-plane operations. It is
//! scoped to a single physical partition (data under the 50 GB / 10,000 RU/s
//! physical-partition ceiling), so it does not implement partition splitting or
//! cross-partition fan-out.
//!
//! Design points:
//!
//! - **Connection reuse.** Each replica gets up to a few TLS connections, and
//!   each connection multiplexes up to 30 in-flight requests (correlated by
//!   `TransportRequestID`), so parallel reads do not open a socket per request.
//! - **Session tracking.** Per-partition LSNs are tracked from responses for
//!   diagnostics, but tokens are not sent on the wire: the vector-global form
//!   (`-1#<lsn>`) the service emits is rejected by data-plane replicas. Reads
//!   are served by the primary region, so they are consistent without it.
//! - **Queries.** [`DirectClient::query_items`] runs SQL scoped to the
//!   container's physical partition range and collects continuation pages, so
//!   `ORDER BY` is honored by the service.
//! - **Resilience.** Retries on throttling and connectivity, `410 Gone`
//!   triggers an `/addresses` refresh, and the client falls back to the gateway
//!   (`COSMOS_DIRECT_GATEWAY_FALLBACK=1`, on by default) so replica host
//!   maintenance never takes the client down.
//!
//! See the project memory note "Cosmos RNTBD direct protocol" for the
//! reverse-engineered wire details, and the upstream RNTBD specification for
//! the authoritative protocol description.

pub mod client;
pub mod error;
pub mod gateway;
pub mod protocol;
pub mod session;
pub(crate) mod signing;
pub mod transport;

pub use client::{BatchOperationResult, DirectClient, DirectClientOptions, QueryOutcome, Replica};
pub use error::{DirectError, Result};

/// The transport that served one operation.
///
/// Direct mode is not a per-request decision: data-plane operations run over
/// RNTBD unless a caller explicitly opts into gateway fallback, in which case
/// the response carries [`protocol::Response::via_gateway`] and this label says
/// `Gateway`. Diagnostics should report this value rather than assuming the
/// configured mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    Direct,
    Gateway,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Gateway => "gateway",
        }
    }
}

/// A single partition-key range resolved from `/pkranges`.
#[derive(Clone, Debug)]
pub struct PartitionKeyRange {
    pub id: String,
}

/// User agent sent in the RNTBD handshake.
pub(crate) const USER_AGENT: &str = "azure_data_cosmos_direct/0.1";

/// Cosmos `x-ms-version` carried in the RNTBD handshake `clientVersion` token.
/// The service rejects requests whose version predates the container schema.
pub(crate) const X_MS_VERSION: &str = "2020-07-15";
