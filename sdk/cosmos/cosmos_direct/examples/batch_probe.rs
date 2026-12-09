// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

//! Exercises direct-mode transactional batches against a live account.
//!
//! Covers create, replace with an ETag precondition, upsert, delete, and the
//! atomic rollback behavior when one operation fails.
//!
//! Reads `COSMOS_ENDPOINT`, `COSMOS_KEY`, `COSMOS_DATABASE`, `COSMOS_CONTAINER`.

use std::time::Instant;

use serde_json::{json, Value};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let endpoint = std::env::var("COSMOS_ENDPOINT")?.parse()?;
    let key = std::env::var("COSMOS_KEY")?;
    let database = std::env::var("COSMOS_DATABASE")?;
    let container = std::env::var("COSMOS_CONTAINER")?;

    let client = cosmos_direct::DirectClient::connect(endpoint, key, &database, &container).await?;
    let pk = "U:900000000000000009";

    // Start clean.
    for id in ["batch-a", "batch-b", "batch-c", "batch-rollback"] {
        let _ = client.delete_item(id, pk).await;
    }

    // 1. Create two documents atomically.
    let started = Instant::now();
    let results = client
        .execute_batch(
            pk,
            &[
                json!({ "operationType": "Create", "id": "batch-a", "resourceBody": { "id": "batch-a", "pk": pk, "v": 1 } }),
                json!({ "operationType": "Create", "id": "batch-b", "resourceBody": { "id": "batch-b", "pk": pk, "v": 1 } }),
            ],
        )
        .await?;
    println!(
        "CREATE  {} results in {:?}: {:?}",
        results.len(),
        started.elapsed(),
        results
            .iter()
            .map(|r| (r.status_code, r.is_success(), r.etag.is_some()))
            .collect::<Vec<_>>()
    );
    let etag_a = results[0].etag.clone().expect("create returns an etag");

    // 2. Replace with a matching precondition, upsert a third document, delete one.
    let results = client
        .execute_batch(
            pk,
            &[
                json!({ "operationType": "Replace", "id": "batch-a", "ifMatch": etag_a, "resourceBody": { "id": "batch-a", "pk": pk, "v": 2 } }),
                json!({ "operationType": "Upsert", "id": "batch-c", "resourceBody": { "id": "batch-c", "pk": pk, "v": 1 } }),
                json!({ "operationType": "Delete", "id": "batch-b" }),
            ],
        )
        .await?;
    println!(
        "MIXED   {:?}",
        results
            .iter()
            .map(|r| (r.status_code, r.is_success()))
            .collect::<Vec<_>>()
    );

    let replaced = client.read_item("batch-a", pk).await?;
    let replaced: Value = serde_json::from_slice(&replaced.body)?;
    let gone = client.read_item("batch-b", pk).await;
    println!(
        "STATE   batch-a.v={:?} batch-b={}",
        replaced.get("v"),
        if gone.is_err() {
            "deleted"
        } else {
            "still present"
        }
    );

    // 3. A stale precondition fails that operation inside an atomic batch: the
    //    batch reports 200 with a per-operation 412, and nothing is applied.
    let stale = json!([{ "operationType": "Replace", "id": "batch-a", "ifMatch": "\"stale\"", "resourceBody": { "id": "batch-a", "pk": pk, "v": 99 } }]);
    let results = client.execute_batch(pk, stale.as_array().unwrap()).await?;
    let after = client.read_item("batch-a", pk).await?;
    let after: Value = serde_json::from_slice(&after.body)?;
    println!(
        "ROLLBACK op_status={} applied={} batch-a.v={:?}",
        results[0].status_code,
        results[0].is_success(),
        after.get("v")
    );

    // Clean up.
    for id in ["batch-a", "batch-c"] {
        let _ = client.delete_item(id, pk).await;
    }
    Ok(())
}
