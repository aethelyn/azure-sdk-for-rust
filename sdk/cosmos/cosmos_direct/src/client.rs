// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

//! Direct-mode (RNTBD/TCP) Cosmos DB client, scoped to a single physical
//! partition container.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use serde_json::Value;
use tokio::sync::Mutex;
use url::Url;

use crate::error::{DirectError, Result};
use crate::gateway::GatewayClient;
use crate::protocol::{self, operation_type, request_token, resource_type, Token, TokenValue};
use crate::session::{SessionTokens, TokenScope};
use crate::signing;
use crate::transport::{build_tls_config, ConnectionPool};
use crate::X_MS_VERSION;

/// Maximum number of attempts for a single operation before surfacing an error.
const MAX_ATTEMPTS: u32 = 4;

/// Backoff base for retryable failures; doubled each attempt.
const RETRY_BACKOFF: Duration = Duration::from_millis(50);

/// How long resolved replica addresses are treated as fresh.
///
/// Like the .NET `GatewayAddressCache`, expiry does not block the next request:
/// the stale set is served immediately and the refresh runs in the background.
/// A genuine routing failure (410) still forces a synchronous refresh.
const REPLICA_CACHE_TTL: Duration = Duration::from_secs(300);

/// A replica endpoint returned by `/addresses`.
#[derive(Clone, Debug)]
pub struct Replica {
    pub uri: Url,
    pub is_primary: bool,
    /// The `ReplicaPath` token value: the URI path without a trailing slash.
    pub replica_path: String,
}

impl Replica {
    fn host_port(&self) -> Result<(String, u16)> {
        let host = self
            .uri
            .host_str()
            .ok_or_else(|| DirectError::Protocol("replica URI missing host".into()))?
            .to_string();
        let port = self
            .uri
            .port()
            .ok_or_else(|| DirectError::Protocol("replica URI missing port".into()))?;
        Ok((host, port))
    }
}

/// Cached replica set with the time it was fetched.
struct ReplicaCache {
    replicas: Vec<Replica>,
    fetched_at: tokio::time::Instant,
}

/// Per-attempt routing fields for one RNTBD operation.
struct Attempt {
    replica: Replica,
    attempt: u32,
}

/// Options that select direct-mode behaviour.
///
/// Direct mode is chosen once, at construction, exactly like the .NET SDK's
/// `ConnectionMode.Direct`; an operation never switches transport underneath
/// the caller. Metadata (addresses, partition-key ranges) is still resolved
/// through the gateway, which is the only endpoint that serves it.
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectClientOptions {
    /// Serve an operation over the gateway after RNTBD is exhausted.
    ///
    /// Off by default, matching .NET: a direct-mode client that silently
    /// replayed traffic over HTTPS would make the reported transport a lie and
    /// hide replica outages. Enable it only as an explicit availability
    /// trade-off — responses are then tagged [`protocol::Response::via_gateway`]
    /// so callers can account for the real transport.
    pub gateway_fallback: bool,
}

/// A direct-mode client bound to one database/container, single physical partition.
///
/// Cloning shares the connection pool, metadata client, and cached routing, so
/// the process holds one set of RNTBD sockets per account/container.
#[derive(Clone)]
pub struct DirectClient {
    endpoint: Url,
    account_key: Vec<u8>,
    database: String,
    container: String,
    database_rid: String,
    collection_rid: String,
    partition_key_range_id: String,
    /// `/addresses` URL for this range, computed once at connect.
    address_url: String,
    /// Gateway used for metadata; also the opt-in fallback path.
    gateway: Arc<GatewayClient>,
    options: DirectClientOptions,
    pool: ConnectionPool,
    replicas: Arc<Mutex<Option<ReplicaCache>>>,
    /// Guards against overlapping background `/addresses` refreshes.
    refreshing: Arc<AtomicBool>,
    session_tokens: Arc<Mutex<SessionTokens>>,
}

impl DirectClient {
    /// Creates a client after resolving account, container, and partition-key
    /// metadata through the gateway.
    pub async fn connect(
        endpoint: Url,
        account_key: String,
        database: &str,
        container: &str,
    ) -> Result<Self> {
        Self::connect_with(
            endpoint,
            account_key,
            database,
            container,
            DirectClientOptions::default(),
        )
        .await
    }

    /// Creates a client with explicit transport options.
    pub async fn connect_with(
        endpoint: Url,
        account_key: String,
        database: &str,
        container: &str,
        options: DirectClientOptions,
    ) -> Result<Self> {
        let account_host = endpoint
            .host_str()
            .ok_or_else(|| DirectError::Http("endpoint missing host".into()))?
            .to_string();
        let account_key = base64::engine::general_purpose::STANDARD
            .decode(&account_key)
            .map_err(|e| DirectError::Http(format!("account key is not valid base64: {e}")))?;
        let tls_config = build_tls_config();
        let gateway = Arc::new(GatewayClient::new(
            endpoint.clone(),
            account_key.clone(),
            database,
            container,
        ));

        let mut client = Self {
            endpoint,
            account_key,
            database: database.to_string(),
            container: container.to_string(),
            database_rid: String::new(),
            collection_rid: String::new(),
            partition_key_range_id: "0".to_string(),
            address_url: String::new(),
            gateway,
            options,
            pool: ConnectionPool::new(tls_config, account_host),
            replicas: Arc::new(Mutex::new(None)),
            refreshing: Arc::new(AtomicBool::new(false)),
            session_tokens: Arc::new(Mutex::new(SessionTokens::new())),
        };

        let db = client
            .gateway_get(
                &format!("dbs/{database}"),
                "dbs",
                &format!("dbs/{database}"),
            )
            .await?;
        client.database_rid = db
            .get("_rid")
            .and_then(Value::as_str)
            .ok_or_else(|| DirectError::Protocol("database missing _rid".into()))?
            .to_string();

        let coll = client
            .gateway_get(
                &format!("dbs/{database}/colls/{container}"),
                "colls",
                &format!("dbs/{database}/colls/{container}"),
            )
            .await?;
        client.collection_rid = coll
            .get("_rid")
            .and_then(Value::as_str)
            .ok_or_else(|| DirectError::Protocol("container missing _rid".into()))?
            .to_string();

        let ranges = client.fetch_partition_key_ranges().await?;
        if let Some(first) = ranges.first() {
            client.partition_key_range_id = first.id.clone();
        }
        client.address_url = addresses_url(
            &client.endpoint,
            &format!(
                "dbs/{}/colls/{}/docs",
                client.database_rid, client.collection_rid
            ),
            &client.partition_key_range_id,
        );
        client
            .gateway
            .set_partition_key_ranges(ranges.iter().map(|r| r.id.clone()).collect());
        Ok(client)
    }

    pub fn collection_rid(&self) -> &str {
        &self.collection_rid
    }

    /// Returns the highest LSN observed so far for the container's partition.
    pub async fn session_lsn(&self) -> Option<u64> {
        self.session_tokens
            .lock()
            .await
            .lsn_for(&self.partition_key_range_id)
    }

    /// Returns the container's replica set.
    ///
    /// A cached set is served even when stale: the refresh runs once in the
    /// background so a resolved point read never waits on `/addresses` (the
    /// .NET `GatewayAddressCache` behaves the same way and lets 410 drive a
    /// synchronous refresh). Only the very first call blocks, because there is
    /// nothing to serve yet.
    pub async fn replicas(&self) -> Result<Vec<Replica>> {
        let stale = {
            let cache = self.replicas.lock().await;
            match cache.as_ref() {
                Some(cache) if cache.fetched_at.elapsed() < REPLICA_CACHE_TTL => {
                    return Ok(cache.replicas.clone());
                }
                Some(cache) => Some(cache.replicas.clone()),
                None => None,
            }
        };

        if let Some(replicas) = stale {
            self.spawn_replica_refresh();
            return Ok(replicas);
        }

        self.refresh_replicas().await
    }

    /// Refreshes the cached replica set, in the background.
    ///
    /// Coalesced with `refreshing` so a burst of operations issues at most one
    /// `/addresses` round trip, and the task owns only `Arc`-shared state.
    fn spawn_replica_refresh(&self) {
        if self
            .refreshing
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return;
        }
        let fetched = fetch_replicas_via(Arc::clone(&self.gateway), self.address_url.clone());
        let cache = Arc::clone(&self.replicas);
        let refreshing = Arc::clone(&self.refreshing);
        tokio::spawn(async move {
            if let Ok(replicas) = fetched.await {
                if !replicas.is_empty() {
                    *cache.lock().await = Some(ReplicaCache {
                        replicas,
                        fetched_at: tokio::time::Instant::now(),
                    });
                }
            }
            refreshing.store(false, std::sync::atomic::Ordering::Release);
        });
    }

    /// Forces a replica refresh (used after a 410 Gone / routing failure).
    async fn refresh_replicas(&self) -> Result<Vec<Replica>> {
        let fresh = fetch_replicas_via(Arc::clone(&self.gateway), self.address_url.clone()).await?;
        if fresh.is_empty() {
            return Err(DirectError::Protocol(
                "no replicas returned by /addresses".into(),
            ));
        }
        *self.replicas.lock().await = Some(ReplicaCache {
            replicas: fresh.clone(),
            fetched_at: tokio::time::Instant::now(),
        });
        Ok(fresh)
    }

    /// Fetches the container's partition-key ranges through the gateway.
    pub async fn fetch_partition_key_ranges(&self) -> Result<Vec<crate::PartitionKeyRange>> {
        let url = format!(
            "{}/dbs/{}/colls/{}/pkranges",
            self.endpoint.as_str().trim_end_matches('/'),
            self.database_rid,
            self.collection_rid
        );
        let doc = self
            .gateway_get(&url, "pkranges", &self.collection_rid.to_lowercase())
            .await?;
        let ranges = doc
            .get("PartitionKeyRanges")
            .and_then(Value::as_array)
            .ok_or_else(|| DirectError::Protocol(format!("pkranges shape: {doc}")))?;
        Ok(ranges
            .iter()
            .filter_map(|r| {
                r.get("id")
                    .and_then(Value::as_str)
                    .map(|id| crate::PartitionKeyRange { id: id.to_string() })
            })
            .collect())
    }

    async fn gateway_get(&self, url: &str, resource_type: &str, link: &str) -> Result<Value> {
        let body = self.gateway.get(url, resource_type, link).await?;
        serde_json::from_slice(&body)
            .map_err(|e| DirectError::Protocol(format!("gateway json: {e}")))
    }

    /// Patches an item by id.
    ///
    /// `operations` is the `operations` array of a Cosmos patch body. When
    /// `etag` is given the request carries an `If-Match` precondition and the
    /// service answers `412 Precondition Failed` if the item changed since the
    /// read that produced the ETag.
    pub async fn patch_item(
        &self,
        id: &str,
        partition_key: &str,
        etag: Option<&str>,
        operations: &Value,
    ) -> Result<protocol::Response> {
        let body = serde_json::to_vec(&serde_json::json!({ "operations": operations }))
            .map_err(|e| DirectError::Protocol(e.to_string()))?;
        let link = format!("dbs/{}/colls/{}/docs/{}", self.database, self.container, id);
        self.execute(SendRequest {
            method: "patch",
            operation: operation_type::PATCH,
            resource: resource_type::DOCUMENT,
            link: &link,
            document_name: Some(id),
            partition_key,
            if_match: etag,
            continuation: None,
            range_scoped: false,
            page_size: None,
            batch: false,
            body: Some(&body),
            is_read: false,
        })
        .await
    }

    /// Creates an item. The item must contain `id` and the partition key field.
    pub async fn create_item(
        &self,
        partition_key: &str,
        item: &Value,
    ) -> Result<protocol::Response> {
        let body = serde_json::to_vec(item).map_err(|e| DirectError::Protocol(e.to_string()))?;
        let link = format!("dbs/{}/colls/{}", self.database, self.container);
        self.execute(SendRequest {
            method: "post",
            operation: operation_type::CREATE,
            resource: resource_type::DOCUMENT,
            link: &link,
            document_name: None,
            partition_key,
            if_match: None,
            continuation: None,
            range_scoped: false,
            page_size: None,
            batch: false,
            body: Some(&body),
            is_read: false,
        })
        .await
    }

    /// Creates or replaces an item. The item must contain `id` and the
    /// partition key field; an existing document with the same id is replaced.
    pub async fn upsert_item(
        &self,
        partition_key: &str,
        item: &Value,
    ) -> Result<protocol::Response> {
        let body = serde_json::to_vec(item).map_err(|e| DirectError::Protocol(e.to_string()))?;
        let link = format!("dbs/{}/colls/{}", self.database, self.container);
        self.execute(SendRequest {
            method: "post",
            operation: operation_type::UPSERT,
            resource: resource_type::DOCUMENT,
            link: &link,
            document_name: None,
            partition_key,
            if_match: None,
            continuation: None,
            range_scoped: false,
            page_size: None,
            batch: false,
            body: Some(&body),
            is_read: false,
        })
        .await
    }

    /// Reads an item by id.
    pub async fn read_item(&self, id: &str, partition_key: &str) -> Result<protocol::Response> {
        let link = format!("dbs/{}/colls/{}/docs/{}", self.database, self.container, id);
        self.execute(SendRequest {
            method: "get",
            operation: operation_type::READ,
            resource: resource_type::DOCUMENT,
            link: &link,
            document_name: Some(id),
            partition_key,
            if_match: None,
            continuation: None,
            range_scoped: false,
            page_size: None,
            batch: false,
            body: None,
            is_read: true,
        })
        .await
    }

    /// Deletes an item by id.
    pub async fn delete_item(&self, id: &str, partition_key: &str) -> Result<protocol::Response> {
        let link = format!("dbs/{}/colls/{}/docs/{}", self.database, self.container, id);
        self.execute(SendRequest {
            method: "delete",
            operation: operation_type::DELETE,
            resource: resource_type::DOCUMENT,
            link: &link,
            document_name: Some(id),
            partition_key,
            if_match: None,
            continuation: None,
            range_scoped: false,
            page_size: None,
            batch: false,
            body: None,
            is_read: false,
        })
        .await
    }

    /// Executes a transactional batch against one logical partition.
    ///
    /// `operations` are batch operations in REST JSON form:
    ///
    /// ```json
    /// { "operationType": "Create", "id": "doc-id", "resourceBody": { ... } }
    /// { "operationType": "Replace", "id": "doc-id", "ifMatch": "\"etag\"", "resourceBody": { ... } }
    /// { "operationType": "Upsert", "id": "doc-id", "resourceBody": { ... } }
    /// { "operationType": "Delete", "id": "doc-id" }
    /// ```
    ///
    /// The service takes a bare JSON array as the body and answers with a bare
    /// array of per-operation results (`statusCode`, `eTag`, `resourceBody`,
    /// `requestCharge`). Batches are atomic and ordered, matching the SDK
    /// default. A failed operation surfaces as a `Cosmos` error carrying the
    /// response body, so callers can inspect per-operation statuses.
    pub async fn execute_batch(
        &self,
        partition_key: &str,
        operations: &[Value],
    ) -> Result<Vec<BatchOperationResult>> {
        if operations.is_empty() {
            return Ok(Vec::new());
        }
        let body =
            serde_json::to_vec(operations).map_err(|e| DirectError::Protocol(e.to_string()))?;
        let link = format!("dbs/{}/colls/{}", self.database, self.container);
        let response = self
            .execute(SendRequest {
                method: "post",
                operation: operation_type::BATCH,
                // Item batches are document operations scoped to the container.
                resource: resource_type::DOCUMENT,
                link: &link,
                document_name: None,
                partition_key,
                if_match: None,
                continuation: None,
                range_scoped: false,
                page_size: None,
                batch: true,
                body: Some(&body),
                is_read: false,
            })
            .await?;
        decode_batch(&response.body)
    }

    /// Runs a SQL query scoped to the container's single physical partition.
    ///
    /// `parameters` are bound in the query text by name; the leading `@` is
    /// optional here and added when missing (`("pk", v)` and `("pk", v)` are
    /// equivalent). `partition_key` narrows the query to one logical partition.
    /// Results are collected across continuation pages in the order the service
    /// returns them, so `ORDER BY` in the query is honored.
    pub async fn query_items(
        &self,
        query: &str,
        parameters: &[(String, Value)],
        partition_key: &str,
    ) -> Result<Vec<Value>> {
        self.query_items_paged(query, parameters, partition_key, None)
            .await
    }

    /// Runs a SQL query and tags the result with transport metadata.
    ///
    /// `spec` is a full query document (`{"query": ..., "parameters": [...]}`),
    /// so a query built with the SDK can be forwarded without re-encoding.
    pub async fn query_json(
        &self,
        spec: &Value,
        partition_key: &str,
        page_size: Option<u32>,
    ) -> Result<QueryOutcome> {
        let body = serde_json::to_vec(spec).map_err(|e| DirectError::Protocol(e.to_string()))?;
        let link = format!("dbs/{}/colls/{}", self.database, self.container);

        // A query is read-only, but it must stay on the physical partition's
        // replica set, so it never rotates to a secondary the way a read does.
        let mut continuation: Option<String> = None;
        let mut documents = Vec::new();
        let mut charge = 0.0;
        let mut requests = 0usize;
        let mut via_gateway = false;
        loop {
            let response = self
                .execute(SendRequest {
                    method: "post",
                    operation: operation_type::QUERY,
                    // Item queries are document operations scoped to the
                    // container; a collection resource type would make the
                    // backend verify a collection-scoped signature instead.
                    resource: resource_type::DOCUMENT,
                    link: &link,
                    document_name: None,
                    partition_key,
                    if_match: None,
                    continuation: continuation.as_deref(),
                    // Scope by the logical partition-key value so the service
                    // returns only rows from this partition. A range id would
                    // select the whole physical partition, which on a
                    // single-partition container is every logical partition.
                    range_scoped: false,
                    page_size,
                    batch: false,
                    body: Some(&body),
                    is_read: true,
                })
                .await?;
            requests += 1;
            via_gateway |= response.via_gateway;
            charge += response.request_charge().unwrap_or(0.0);
            documents.extend(decode_feed(&response.body)?);
            match response.continuation_token() {
                Some(token) if !token.is_empty() => continuation = Some(token.to_string()),
                _ => break,
            }
        }
        Ok(QueryOutcome {
            documents,
            request_charge: charge,
            requests,
            via_gateway,
        })
    }

    /// Runs a SQL query with a bounded page size.
    ///
    /// `page_size` caps the documents per service round trip; `None` lets the
    /// service choose. Every page is still collected, so the result matches
    /// [`DirectClient::query_items`].
    pub async fn query_items_paged(
        &self,
        query: &str,
        parameters: &[(String, Value)],
        partition_key: &str,
        page_size: Option<u32>,
    ) -> Result<Vec<Value>> {
        let spec = query_spec(query, parameters);
        Ok(self
            .query_json(&spec, partition_key, page_size)
            .await?
            .documents)
    }

    /// Reads several items from one logical partition.
    ///
    /// Mirrors the .NET SDK's `ReadManyItems`: more than one id is sent as a
    /// single `SELECT * FROM c WHERE c.id IN (...)` query (one request, ~2.8 RU
    /// cover charge + per-item RU), which is cheaper and has fewer round trips
    /// than N point reads. A single id stays a point read, which is ~1 RU and
    /// avoids the query cover charge.
    ///
    /// Ids that do not exist are simply absent from the result; order follows
    /// the query and is therefore not the input order.
    pub async fn read_many(&self, ids: &[String], partition_key: &str) -> Result<Vec<Value>> {
        match ids {
            [] => Ok(Vec::new()),
            [single] => match self.read_item(single, partition_key).await {
                Ok(response) => Ok(vec![parse_item(&response.body)?]),
                Err(e) if e.is_not_found() => Ok(Vec::new()),
                Err(e) => Err(e),
            },
            _ => {
                let parameters = ids
                    .iter()
                    .enumerate()
                    .map(|(index, id)| (format!("@id{index}"), Value::String(id.clone())))
                    .collect::<Vec<_>>();
                let list = parameters
                    .iter()
                    .map(|(name, _)| name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                let query = format!("SELECT * FROM c WHERE c.id IN ({list})");
                self.query_items(&query, &parameters, partition_key).await
            }
        }
    }

    /// Executes one operation with retries, replica selection, and session
    /// handling, falling back to the gateway when direct transport is exhausted.
    async fn execute(&self, request: SendRequest<'_>) -> Result<protocol::Response> {
        let mut attempt_no = 1;
        loop {
            let attempt = match self.next_attempt(&request, attempt_no).await {
                Ok(attempt) => attempt,
                // `/addresses` unreachable: treat as a transport failure.
                Err(error) => return self.finish_error(&request, error).await,
            };
            let outcome = self.send_once(&request, &attempt).await;
            match outcome {
                Ok(response) => {
                    self.record_session_token(
                        &response,
                        request.is_read,
                        &attempt.replica.replica_path,
                    )
                    .await;
                    return Ok(response);
                }
                Err(error) if error.is_retryable() && attempt_no < MAX_ATTEMPTS => {
                    // A replica that cannot be reached at all will not come back
                    // within a request; stop retrying and surface the failure
                    // (or the explicitly opted-in gateway path).
                    if matches!(error, DirectError::Transport(_)) {
                        return self.finish_error(&request, error).await;
                    }
                    if error.status_code() == Some(410) {
                        let _ = self.refresh_replicas().await;
                    }
                    tokio::time::sleep(RETRY_BACKOFF * attempt_no).await;
                    attempt_no += 1;
                }
                Err(error) => return self.finish_error(&request, error).await,
            }
        }
    }

    /// Either serves the request through the explicitly enabled gateway
    /// fallback or surfaces the transport error unchanged.
    async fn finish_error(
        &self,
        request: &SendRequest<'_>,
        error: DirectError,
    ) -> Result<protocol::Response> {
        // Default: fail with the real error. Silently replaying over HTTPS
        // would misreport the transport and hide replica outages, which is
        // exactly what .NET's direct mode avoids.
        // Fallback is an explicit option, never an environment side effect:
        // the selected transport must be knowable at construction.
        if self.options.gateway_fallback && is_direct_unavailable(&error) {
            return self.gateway_for(request).await;
        }
        Err(error)
    }

    /// Replays an item operation over the gateway fallback.
    async fn gateway_for(&self, request: &SendRequest<'_>) -> Result<protocol::Response> {
        match request.operation {
            operation_type::CREATE => {
                let body = request
                    .body
                    .ok_or_else(|| DirectError::Protocol("create without body".into()))?;
                let item: Value = serde_json::from_slice(body)
                    .map_err(|e| DirectError::Protocol(format!("item json: {e}")))?;
                self.gateway.create_item(request.partition_key, &item).await
            }
            operation_type::UPSERT => {
                let body = request
                    .body
                    .ok_or_else(|| DirectError::Protocol("upsert without body".into()))?;
                let item: Value = serde_json::from_slice(body)
                    .map_err(|e| DirectError::Protocol(format!("item json: {e}")))?;
                self.gateway.upsert_item(request.partition_key, &item).await
            }
            operation_type::PATCH => {
                let id = request
                    .document_name
                    .ok_or_else(|| DirectError::Protocol("patch without document name".into()))?;
                let body = request
                    .body
                    .ok_or_else(|| DirectError::Protocol("patch without body".into()))?;
                let body: Value = serde_json::from_slice(body)
                    .map_err(|e| DirectError::Protocol(format!("patch json: {e}")))?;
                self.gateway
                    .patch_item(id, request.partition_key, request.if_match, &body)
                    .await
            }
            operation_type::READ => {
                let id = request
                    .document_name
                    .ok_or_else(|| DirectError::Protocol("read without document name".into()))?;
                self.gateway.read_item(id, request.partition_key).await
            }
            operation_type::DELETE => {
                let id = request
                    .document_name
                    .ok_or_else(|| DirectError::Protocol("delete without document name".into()))?;
                self.gateway.delete_item(id, request.partition_key).await
            }
            operation_type::QUERY => {
                let body = request
                    .body
                    .ok_or_else(|| DirectError::Protocol("query without body".into()))?;
                let body: Value = serde_json::from_slice(body)
                    .map_err(|e| DirectError::Protocol(format!("query json: {e}")))?;
                self.gateway.query(&body, request.continuation).await
            }
            operation_type::BATCH => {
                let body = request
                    .body
                    .ok_or_else(|| DirectError::Protocol("batch without body".into()))?;
                self.gateway.batch(request.partition_key, body).await
            }
            other => Err(DirectError::Protocol(format!(
                "operation 0x{other:04X} has no gateway fallback"
            ))),
        }
    }

    /// Chooses the replica for this attempt.
    ///
    /// Reads start on a secondary and rotate to another replica (ending at the
    /// primary, which is always caught up) when a session gap is hit. Writes
    /// always go to the primary.
    async fn next_attempt(&self, request: &SendRequest<'_>, attempt_no: u32) -> Result<Attempt> {
        let replicas = if attempt_no == 1 {
            self.replicas().await?
        } else {
            // Reuse the cache; only 410 triggers a forced refresh.
            match self.replicas.lock().await.as_ref() {
                Some(cache) if cache.fetched_at.elapsed() < REPLICA_CACHE_TTL => {
                    cache.replicas.clone()
                }
                _ => self.replicas().await?,
            }
        };

        let ordered = if request.range_scoped {
            // A range-scoped query is pinned to the replica set of the physical
            // partition; rotating replicas would not change what it can read.
            ordered_for_write(&replicas)
        } else if request.is_read {
            ordered_for_read(&replicas, attempt_no)
        } else {
            ordered_for_write(&replicas)
        };
        let replica = ordered
            .first()
            .cloned()
            .ok_or_else(|| DirectError::Protocol("no replicas available".into()))?;
        Ok(Attempt {
            replica,
            attempt: attempt_no,
        })
    }

    /// Sends exactly one RNTBD attempt using a multiplexed pooled connection.
    async fn send_once(
        &self,
        request: &SendRequest<'_>,
        attempt: &Attempt,
    ) -> Result<protocol::Response> {
        let (host, port) = attempt.replica.host_port()?;
        let leased = self.pool.acquire(&host, port, X_MS_VERSION).await?;
        let conn = leased.connection();

        // The request id must be allocated before serializing the frame: the
        // service echoes it in the response so the reader task can match them.
        let request_id = conn.next_request_id();

        let (date, auth) = self.sign(request.method, "docs", request.link);
        // Session tokens are not sent: the observed vector-global form
        // (`-1#<lsn>`) is rejected by data-plane replicas with
        // `400 Session token specified is invalid`. For single-region accounts
        // reads are served from the primary region, so they are consistent
        // without a token. Tokens are still tracked for diagnostics.
        let session_token: Option<String> = None;

        let tokens = self.build_tokens(request, attempt, request_id, date, auth, session_token);
        let activity = *uuid::Uuid::new_v4().as_bytes();
        let frame = protocol::encode_request(
            request.resource,
            request.operation,
            &activity,
            &tokens,
            request.body,
        );

        let response = conn.call(&frame, request_id).await?;
        if response.status >= 400 {
            return Err(DirectError::Cosmos {
                status: response.status,
                sub_status: response.sub_status(),
                body: String::from_utf8_lossy(&response.body).into_owned(),
            });
        }
        Ok(response)
    }

    fn build_tokens(
        &self,
        request: &SendRequest<'_>,
        attempt: &Attempt,
        transport_request_id: u32,
        date: String,
        auth: String,
        session_token: Option<String>,
    ) -> Vec<Token> {
        let mut tokens = vec![
            Token::new(
                request_token::RESOURCE_ID,
                TokenValue::Bytes([0u8; 8].to_vec()),
            ),
            Token::new(request_token::AUTHORIZATION_TOKEN, TokenValue::String(auth)),
            Token::new(
                request_token::PAYLOAD_PRESENT,
                TokenValue::Byte(u8::from(request.body.is_some())),
            ),
            Token::new(request_token::DATE, TokenValue::SmallString(date)),
            Token::new(
                request_token::REPLICA_PATH,
                TokenValue::String(attempt.replica.replica_path.clone()),
            ),
            Token::new(
                request_token::DATABASE_NAME,
                TokenValue::String(self.database.clone()),
            ),
            Token::new(
                request_token::COLLECTION_NAME,
                TokenValue::String(self.container.clone()),
            ),
        ];
        if let Some(name) = request.document_name {
            tokens.push(Token::new(
                request_token::DOCUMENT_NAME,
                TokenValue::String(name.to_string()),
            ));
        }
        if let Some(etag) = request.if_match {
            tokens.push(Token::new(
                request_token::MATCH,
                TokenValue::String(etag.to_string()),
            ));
        }
        if request.range_scoped {
            tokens.push(Token::new(
                request_token::PARTITION_KEY_RANGE_ID,
                TokenValue::String(self.partition_key_range_id.clone()),
            ));
        } else {
            tokens.push(Token::new(
                request_token::PARTITION_KEY,
                TokenValue::String(json_string_array(request.partition_key)),
            ));
        }
        if let Some(continuation) = request.continuation {
            tokens.push(Token::new(
                request_token::CONTINUATION_TOKEN,
                TokenValue::String(continuation.to_string()),
            ));
        }
        if let Some(page_size) = request.page_size {
            tokens.push(Token::new(
                request_token::PAGE_SIZE,
                TokenValue::ULong(page_size),
            ));
        }
        if request.batch {
            // Atomic + ordered matches the SDK's transactional batch defaults.
            tokens.push(Token::new(
                request_token::IS_BATCH_ATOMIC,
                TokenValue::Byte(1),
            ));
            tokens.push(Token::new(
                request_token::IS_BATCH_ORDERED,
                TokenValue::Byte(1),
            ));
        }
        tokens.push(Token::new(
            request_token::COLLECTION_RID,
            TokenValue::String(self.collection_rid.clone()),
        ));
        if let Some(token) = session_token {
            tokens.push(Token::new(
                request_token::SESSION_TOKEN,
                TokenValue::String(token),
            ));
        }
        tokens.push(Token::new(
            request_token::REMAINING_TIME_MS,
            TokenValue::ULong(30_000),
        ));
        tokens.push(Token::new(
            request_token::CLIENT_RETRY_ATTEMPT_COUNT,
            TokenValue::ULong(attempt.attempt.saturating_sub(1)),
        ));
        tokens.push(Token::new(
            request_token::TRANSPORT_REQUEST_ID,
            TokenValue::ULong(transport_request_id),
        ));
        tokens.push(Token::new(
            request_token::SDK_SUPPORTED_CAPABILITIES,
            TokenValue::ULong(9),
        ));
        tokens
    }

    /// Records a session token from a successful response.
    ///
    /// Tokens are merged verbatim; [`SessionTokens::token_for`] only surfaces
    /// range-scoped segments, so vector-global tokens never go back on the wire.
    async fn record_session_token(
        &self,
        response: &protocol::Response,
        is_read: bool,
        replica_path: &str,
    ) {
        if let Some(token) = response.session_token() {
            let scope = if is_read {
                TokenScope::Read
            } else {
                TokenScope::Write
            };
            let mut tokens = self.session_tokens.lock().await;
            tokens.merge(token, scope);
            if is_read {
                tokens.bind_read_token_to_replica(&replica_path);
            }
        }
    }

    /// Computes the `Authorization` header and RFC 1123 date for `link`.
    fn sign(&self, method: &str, resource_type: &str, link: &str) -> (String, String) {
        signing::sign(&self.account_key, method, resource_type, link)
    }
}

/// Parameters for a single RNTBD operation.
struct SendRequest<'a> {
    /// HTTP-equivalent method used for request signing (`get`, `post`, `patch`, `delete`).
    method: &'a str,
    operation: u16,
    resource: u16,
    link: &'a str,
    document_name: Option<&'a str>,
    partition_key: &'a str,
    /// ETag precondition, carried in the RNTBD `Match` token.
    if_match: Option<&'a str>,
    /// Continuation token for the next page of a query.
    continuation: Option<&'a str>,
    /// Whether the request targets an explicit partition-key range rather than
    /// resolving a logical partition-key value (queries do, point ops do not).
    range_scoped: bool,
    /// Maximum items per query page.
    page_size: Option<u32>,
    /// Whether this is a transactional batch: atomic and ordered by default.
    batch: bool,
    body: Option<&'a [u8]>,
    /// Whether this participates in read routing and session tracking.
    is_read: bool,
}

/// Orders replicas for a read attempt: secondaries first, primary last, and a
/// rotation so successive attempts land on different replicas.
fn ordered_for_read(replicas: &[Replica], attempt_no: u32) -> Vec<Replica> {
    let mut secondaries: Vec<Replica> =
        replicas.iter().filter(|r| !r.is_primary).cloned().collect();
    let primaries: Vec<Replica> = replicas.iter().filter(|r| r.is_primary).cloned().collect();
    if !secondaries.is_empty() {
        let rotation = (attempt_no as usize - 1) % secondaries.len();
        secondaries.rotate_left(rotation);
    }
    secondaries.extend(primaries);
    secondaries
}

/// Orders replicas for a write attempt: primary first.
fn ordered_for_write(replicas: &[Replica]) -> Vec<Replica> {
    let mut ordered: Vec<Replica> = replicas.iter().filter(|r| r.is_primary).cloned().collect();
    ordered.extend(replicas.iter().filter(|r| !r.is_primary).cloned());
    ordered
}

fn json_string_array(value: &str) -> String {
    serde_json::to_string(&[value]).expect("string array serializes")
}

/// Builds the `/addresses` URL for one physical partition range.
fn addresses_url(endpoint: &Url, resolve_for: &str, partition_key_range_id: &str) -> String {
    format!(
        "{}/addresses/?$resolveFor={}&$filter={}&$partitionKeyRangeIds={}",
        endpoint.as_str().trim_end_matches('/'),
        signing::urlencode(resolve_for),
        signing::urlencode("protocol eq rntbd"),
        partition_key_range_id,
    )
}

/// Resolves the RNTBD replica set for one physical partition range.
async fn fetch_replicas_via(gateway: Arc<GatewayClient>, url: String) -> Result<Vec<Replica>> {
    let body = gateway.get(&url, "docs", "docs").await?;
    let doc: Value = serde_json::from_slice(&body)
        .map_err(|e| DirectError::Protocol(format!("addresses json: {e}")))?;
    let addresses = doc
        .get("Addresss")
        .or_else(|| doc.get("Addresses"))
        .and_then(Value::as_array)
        .ok_or_else(|| DirectError::Protocol(format!("addresses shape: {doc}")))?;

    let mut replicas = Vec::new();
    for address in addresses {
        // Server-side typo: the field is `physcialUri`.
        let Some(uri) = address.get("physcialUri").and_then(Value::as_str) else {
            continue;
        };
        if address.get("protocol").and_then(Value::as_str) != Some("rntbd") {
            continue;
        }
        let parsed = Url::parse(uri)
            .map_err(|e| DirectError::Protocol(format!("replica uri {uri}: {e}")))?;
        replicas.push(Replica {
            replica_path: parsed.path().trim_end_matches('/').to_string(),
            uri: parsed,
            is_primary: address
                .get("isPrimary")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        });
    }
    Ok(replicas)
}

/// Builds a query document from text and `(name, value)` parameters.
///
/// The service requires parameter names to start with `@`; one is added when
/// the caller omitted it.
fn query_spec(query: &str, parameters: &[(String, Value)]) -> Value {
    serde_json::json!({
        "query": query,
        "parameters": parameters
            .iter()
            .map(|(name, value)| {
                let name = if name.starts_with('@') {
                    name.clone()
                } else {
                    format!("@{name}")
                };
                serde_json::json!({ "name": name, "value": value })
            })
            .collect::<Vec<_>>(),
    })
}

/// Parses a point-read body into one document.
fn parse_item(body: &[u8]) -> Result<Value> {
    serde_json::from_slice(body).map_err(|e| DirectError::Protocol(format!("item json: {e}")))
}

/// Decodes a query/read-feed response body into its documents.
///
/// The service returns an envelope: `{ "_rid": "...", "Documents": [...] }`.
/// A bare array is accepted too, so a future serialization change cannot turn
/// a working query into a decode failure.
fn decode_feed(body: &[u8]) -> Result<Vec<Value>> {
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let value: Value = serde_json::from_slice(body)
        .map_err(|e| DirectError::Protocol(format!("feed json: {e}")))?;
    match value {
        Value::Object(map) => match map.get("Documents") {
            Some(Value::Array(documents)) => Ok(documents.clone()),
            Some(_) => Err(DirectError::Protocol(
                "feed Documents is not an array".into(),
            )),
            None => Ok(Vec::new()),
        },
        Value::Array(documents) => Ok(documents),
        other => Err(DirectError::Protocol(format!(
            "feed body is neither an envelope nor an array: {other}"
        ))),
    }
}

/// Result of a query, with the transport metadata a caller needs to record
/// cost and request counts.
#[derive(Clone, Debug, PartialEq)]
pub struct QueryOutcome {
    pub documents: Vec<Value>,
    /// Request charge summed across continuation pages.
    pub request_charge: f64,
    /// Number of service round trips the query took.
    pub requests: usize,
    /// Whether any page was served by the gateway through an opt-in fallback.
    pub via_gateway: bool,
}

/// One operation's outcome inside a transactional batch response.
#[derive(Clone, Debug, PartialEq)]
pub struct BatchOperationResult {
    pub status_code: u32,
    pub sub_status_code: Option<u32>,
    /// ETag of the written document, when the operation produced one.
    pub etag: Option<String>,
    /// Document body, when the service returned one.
    pub body: Option<Value>,
    /// Charge attributed to this operation, when reported.
    pub request_charge: Option<f64>,
    /// Backoff hint on a throttled operation.
    pub retry_after_ms: Option<u32>,
}

impl BatchOperationResult {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status_code)
    }
}

/// Decodes a batch response body: a bare array of per-operation results.
fn decode_batch(body: &[u8]) -> Result<Vec<BatchOperationResult>> {
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let entries: Vec<Value> = serde_json::from_slice(body)
        .map_err(|e| DirectError::Protocol(format!("batch json: {e}")))?;
    entries
        .into_iter()
        .map(|entry| {
            let status_code = entry
                .get("statusCode")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    DirectError::Protocol(format!("batch result missing status: {entry}"))
                })?;
            Ok(BatchOperationResult {
                status_code: status_code as u32,
                sub_status_code: entry
                    .get("subStatusCode")
                    .and_then(Value::as_u64)
                    .map(|value| value as u32),
                etag: entry.get("eTag").and_then(Value::as_str).map(str::to_owned),
                body: entry.get("resourceBody").cloned(),
                request_charge: entry.get("requestCharge").and_then(Value::as_f64),
                retry_after_ms: entry
                    .get("retryAfterMilliseconds")
                    .and_then(Value::as_u64)
                    .map(|value| value as u32),
            })
        })
        .collect()
}

/// Whether an error means every backend replica is out of reach, so an
/// explicitly opted-in gateway fallback should serve the operation instead.
fn is_direct_unavailable(error: &DirectError) -> bool {
    match error {
        DirectError::Transport(_) | DirectError::Http(_) => true,
        DirectError::Cosmos { status, .. } => matches!(*status, 410 | 503),
        DirectError::Protocol(_) => false,
    }
}
