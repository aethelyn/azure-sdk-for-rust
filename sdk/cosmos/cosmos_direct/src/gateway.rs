// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

//! Gateway (HTTPS) fallback for data-plane operations.
//!
//! When a backend replica is unreachable — for example while its host is
//! undergoing maintenance — direct-mode operations can be served through the
//! regional gateway instead. The gateway path is the same REST surface the
//! `azure_data_cosmos` SDK uses, so this is a compatibility escape hatch rather
//! than a second protocol implementation.

use serde_json::Value;
use url::Url;

use crate::error::{DirectError, Result};
use crate::protocol::{self, response_token, Token, TokenValue};
use crate::signing;
use crate::X_MS_VERSION;

/// Serves item operations over the gateway HTTP endpoint.
pub struct GatewayFallback {
    endpoint: Url,
    account_key: Vec<u8>,
    database: String,
    container: String,
    http: reqwest::Client,
    /// Physical partition ids, sent as `x-ms-documentdb-partitionkeyrangeid`
    /// by range-scoped queries.
    partition_key_range_ids: Vec<String>,
}

/// One gateway call: signing inputs plus the HTTP shape to send.
struct GatewayRequest<'a> {
    method: reqwest::Method,
    /// Link used for request signing (a parent link for creates).
    link: &'a str,
    resource_type: &'a str,
    /// URL path appended to the account endpoint.
    url_path: &'a str,
    partition_key: Option<&'a str>,
    if_match: Option<&'a str>,
    /// Headers specific to the operation (query flags, continuation, ...).
    extra_headers: &'a [(&'a str, String)],
    /// Overrides the default `application/json` content type.
    content_type: Option<&'a str>,
    body: Option<Vec<u8>>,
}

impl GatewayFallback {
    pub fn new(endpoint: Url, account_key: Vec<u8>, database: &str, container: &str) -> Self {
        Self {
            endpoint,
            account_key,
            database: database.to_string(),
            container: container.to_string(),
            http: reqwest::Client::new(),
            partition_key_range_ids: Vec::new(),
        }
    }

    /// Sets the physical partition ids that range-scoped queries target.
    pub fn set_partition_key_ranges(&mut self, ids: Vec<String>) {
        self.partition_key_range_ids = ids;
    }

    /// Runs a query through the gateway.
    ///
    /// The target range comes from `x-ms-documentdb-partitionkeyrangeid`, the
    /// same scoping the direct path sends as a token; no partition-key header
    /// is sent, matching the backend rule that rejects both at once.
    pub async fn query(
        &self,
        body: &Value,
        continuation: Option<&str>,
    ) -> Result<protocol::Response> {
        let body = serde_json::to_vec(body).map_err(|e| DirectError::Protocol(e.to_string()))?;
        let link = format!("dbs/{}/colls/{}", self.database, self.container);
        let mut headers: Vec<(&str, String)> = vec![
            ("x-ms-documentdb-isquery", "true".to_string()),
            ("content-type", "application/query+json".to_string()),
        ];
        if !self.partition_key_range_ids.is_empty() {
            headers.push((
                "x-ms-documentdb-partitionkeyrangeid",
                self.partition_key_range_ids.join(","),
            ));
        }
        if let Some(token) = continuation {
            headers.push(("x-ms-continuation", token.to_string()));
        }
        self.request(GatewayRequest {
            method: reqwest::Method::POST,
            link: &link,
            resource_type: "docs",
            url_path: &format!("{link}/docs"),
            partition_key: None,
            if_match: None,
            extra_headers: &headers,
            content_type: Some("application/query+json"),
            body: Some(body),
        })
        .await
    }

    /// Runs a transactional batch through the gateway.
    ///
    /// `body` is the already-serialized bare operation array. Batch semantics
    /// (atomic, ordered) are declared with headers, as in the SDK.
    pub async fn batch(&self, partition_key: &str, body: &[u8]) -> Result<protocol::Response> {
        let link = format!("dbs/{}/colls/{}", self.database, self.container);
        let headers: Vec<(&str, String)> = vec![
            ("x-ms-cosmos-is-batch-request", "True".to_string()),
            ("x-ms-cosmos-batch-atomic", "True".to_string()),
            ("x-ms-cosmos-batch-ordered", "True".to_string()),
        ];
        self.request(GatewayRequest {
            method: reqwest::Method::POST,
            link: &link,
            resource_type: "docs",
            url_path: &format!("{link}/docs"),
            partition_key: Some(partition_key),
            if_match: None,
            extra_headers: &headers,
            content_type: Some("application/json"),
            body: Some(body.to_vec()),
        })
        .await
    }

    /// Upserts an item through the gateway.
    ///
    /// Upsert is a create sent with `x-ms-documentdb-is-upsert`, signed against
    /// the same parent link as a create.
    pub async fn upsert_item(
        &self,
        partition_key: &str,
        item: &Value,
    ) -> Result<protocol::Response> {
        let body = serde_json::to_vec(item).map_err(|e| DirectError::Protocol(e.to_string()))?;
        let link = format!("dbs/{}/colls/{}", self.database, self.container);
        let headers: Vec<(&str, String)> = vec![("x-ms-documentdb-is-upsert", "true".to_string())];
        self.request(GatewayRequest {
            method: reqwest::Method::POST,
            link: &link,
            resource_type: "docs",
            url_path: &format!("{link}/docs"),
            partition_key: Some(partition_key),
            if_match: None,
            extra_headers: &headers,
            content_type: None,
            body: Some(body),
        })
        .await
    }

    /// Creates an item through the gateway.
    pub async fn create_item(
        &self,
        partition_key: &str,
        item: &Value,
    ) -> Result<protocol::Response> {
        let body = serde_json::to_vec(item).map_err(|e| DirectError::Protocol(e.to_string()))?;
        // Create signs `post docs <parent collection link>` and posts to the
        // documents feed (`.../docs`); the signing link is the parent.
        let link = format!("dbs/{}/colls/{}", self.database, self.container);
        self.request(GatewayRequest {
            method: reqwest::Method::POST,
            link: &link,
            resource_type: "docs",
            url_path: &format!("{link}/docs"),
            partition_key: Some(partition_key),
            if_match: None,
            extra_headers: &[],
            content_type: None,
            body: Some(body),
        })
        .await
    }

    /// Patches an item through the gateway.
    ///
    /// `body` is the full patch document (`{ "operations": [...] }`) already
    /// shaped by the caller. `etag` becomes an `If-Match` header.
    pub async fn patch_item(
        &self,
        id: &str,
        partition_key: &str,
        etag: Option<&str>,
        body: &Value,
    ) -> Result<protocol::Response> {
        let body = serde_json::to_vec(body).map_err(|e| DirectError::Protocol(e.to_string()))?;
        let link = format!("dbs/{}/colls/{}/docs/{}", self.database, self.container, id);
        self.request(GatewayRequest {
            method: reqwest::Method::PATCH,
            link: &link,
            resource_type: "docs",
            url_path: &link,
            partition_key: Some(partition_key),
            if_match: etag,
            extra_headers: &[],
            content_type: None,
            body: Some(body),
        })
        .await
    }

    pub async fn read_item(&self, id: &str, partition_key: &str) -> Result<protocol::Response> {
        let link = format!("dbs/{}/colls/{}/docs/{}", self.database, self.container, id);
        self.request(GatewayRequest {
            method: reqwest::Method::GET,
            link: &link,
            resource_type: "docs",
            url_path: &link,
            partition_key: Some(partition_key),
            if_match: None,
            extra_headers: &[],
            content_type: None,
            body: None,
        })
        .await
    }

    pub async fn delete_item(&self, id: &str, partition_key: &str) -> Result<protocol::Response> {
        let link = format!("dbs/{}/colls/{}/docs/{}", self.database, self.container, id);
        self.request(GatewayRequest {
            method: reqwest::Method::DELETE,
            link: &link,
            resource_type: "docs",
            url_path: &link,
            partition_key: Some(partition_key),
            if_match: None,
            extra_headers: &[],
            content_type: None,
            body: None,
        })
        .await
    }

    async fn request(&self, request: GatewayRequest<'_>) -> Result<protocol::Response> {
        let GatewayRequest {
            method,
            link,
            resource_type,
            url_path,
            partition_key,
            if_match,
            extra_headers,
            content_type,
            body,
        } = request;
        let (date, auth) = signing::sign(&self.account_key, method.as_str(), resource_type, link);
        let url = format!(
            "{}/{}",
            self.endpoint.as_str().trim_end_matches('/'),
            url_path
        );
        let mut builder = self
            .http
            .request(method, url)
            .header("Authorization", auth)
            .header("x-ms-date", date)
            .header("x-ms-version", X_MS_VERSION)
            .header("x-ms-documentdb-query-enablecrosspartition", "True")
            .header("accept", "application/json")
            .timeout(std::time::Duration::from_secs(30));
        if let Some(pk) = partition_key {
            let pk = serde_json::to_string(&[pk]).expect("string array serializes");
            builder = builder.header("x-ms-documentdb-partitionkey", pk);
        }
        if let Some(etag) = if_match {
            builder = builder.header("if-match", etag);
        }
        for (name, value) in extra_headers {
            builder = builder.header(*name, value);
        }
        if let Some(body) = body {
            builder = builder
                .header("Content-Type", content_type.unwrap_or("application/json"))
                .body(body);
        }

        let response = builder.send().await?;
        let status = response.status().as_u16() as u32;
        let session_token = response
            .headers()
            .get("x-ms-session-token")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let charge = response
            .headers()
            .get("x-ms-request-charge")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<f64>().ok());
        let etag = response
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let sub_status = response
            .headers()
            .get("x-ms-substatus")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u32>().ok());
        let bytes = response.bytes().await?.to_vec();

        if status >= 400 {
            return Err(DirectError::Cosmos {
                status,
                sub_status,
                body: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }

        let mut tokens = Vec::new();
        if let Some(charge) = charge {
            tokens.push(Token::new(
                response_token::REQUEST_CHARGE,
                TokenValue::Double(charge),
            ));
        }
        if let Some(etag) = etag {
            tokens.push(Token::new(response_token::ETAG, TokenValue::String(etag)));
        }
        if let Some(session_token) = session_token {
            tokens.push(Token::new(
                response_token::SESSION_TOKEN,
                TokenValue::String(session_token),
            ));
        }

        Ok(protocol::Response {
            status,
            activity_id: *uuid::Uuid::new_v4().as_bytes(),
            tokens,
            body: bytes,
        })
    }
}
