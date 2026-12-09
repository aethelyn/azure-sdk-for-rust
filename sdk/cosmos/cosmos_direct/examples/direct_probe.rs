// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

//! Exercises direct-mode insert/get/read_many against a live account.
//!
//! Reads connection settings from environment variables (see `sdk/cosmos/.env`):
//! `COSMOS_ENDPOINT`, `COSMOS_KEY`, `COSMOS_DATABASE`, `COSMOS_CONTAINER`.

use std::time::Instant;

use serde_json::json;
use url::Url;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let endpoint: Url = std::env::var("COSMOS_ENDPOINT")?.parse()?;
    let key = std::env::var("COSMOS_KEY")?;
    let database = std::env::var("COSMOS_DATABASE")?;
    let container = std::env::var("COSMOS_CONTAINER")?;

    let client = cosmos_direct::DirectClient::connect(endpoint, key, &database, &container).await?;
    println!("collection_rid = {}", client.collection_rid());

    let replicas = client.replicas().await?;
    println!("replicas = {}", replicas.len());
    for replica in &replicas {
        println!(
            "  primary={} {}",
            replica.is_primary,
            replica.uri.host_str().unwrap_or("?")
        );
    }

    let pk = "C:1942686952";
    let id = format!("direct-probe-{}", uuid::Uuid::new_v4().simple());

    // Purge anything a previous interrupted run left behind.
    let leftovers = client
        .query_items(
            "SELECT * FROM c WHERE c.kind = @kind",
            &[("kind".to_string(), json!("direct_probe"))],
            pk,
        )
        .await?;
    for leftover in &leftovers {
        if let Some(leftover_id) = leftover.get("id").and_then(serde_json::Value::as_str) {
            client.delete_item(leftover_id, pk).await?;
        }
    }
    if !leftovers.is_empty() {
        println!("purged {} leftover probe document(s)", leftovers.len());
    }

    // INSERT (write -> primary)
    let item = json!({ "id": id, "pk": pk, "kind": "direct_probe", "v": 1 });
    let created = client.create_item(pk, &item).await?;
    println!(
        "CREATE status={} charge={:?} session_lsn={:?}",
        created.status,
        created.request_charge(),
        client.session_lsn().await
    );

    // UPSERT replaces the item just created.
    let upserted = client
        .upsert_item(
            pk,
            &json!({ "id": id, "pk": pk, "kind": "direct_probe", "v": 10 }),
        )
        .await?;
    println!(
        "UPSERT status={} charge={:?}",
        upserted.status,
        upserted.request_charge()
    );

    // GET (read -> secondary, carries the session token from the write)
    let started = Instant::now();
    let read = client.read_item(&id, pk).await?;
    println!(
        "READ   status={} charge={:?} etag={:?} in {:?}",
        read.status,
        read.request_charge(),
        read.etag(),
        started.elapsed()
    );
    println!("  body: {}", String::from_utf8_lossy(&read.body));

    // PATCH with an If-Match precondition from the read above.
    let etag = read.etag().expect("read returns an etag").to_string();
    let operations = json!([{ "op": "set", "path": "/v", "value": 2 }]);
    let started = Instant::now();
    let patched = client.patch_item(&id, pk, Some(&etag), &operations).await?;
    println!(
        "PATCH  status={} charge={:?} etag={:?} in {:?}",
        patched.status,
        patched.request_charge(),
        patched.etag(),
        started.elapsed()
    );

    // A stale ETag must be rejected with 412.
    match client.patch_item(&id, pk, Some(&etag), &operations).await {
        Err(e) if e.status_code() == Some(412) => println!("PATCH  stale etag -> 412 (expected)"),
        Err(e) => println!("PATCH  stale etag -> unexpected error: {e}"),
        Ok(_) => println!("PATCH  stale etag -> unexpectedly succeeded"),
    }

    // READ_MANY: enough concurrent reads that a serialized transport would be
    // obvious in the elapsed time relative to a single READ above.
    let ids: Vec<String> = (0..24).map(|i| format!("{id}-{i}")).collect();
    for (i, extra) in ids.iter().enumerate() {
        let doc = json!({ "id": extra, "pk": pk, "kind": "direct_probe", "v": i });
        client.create_item(pk, &doc).await?;
    }
    let started = Instant::now();
    let documents = client.read_many(&ids, pk).await?;
    println!(
        "READ_MANY returned {} document(s) in {:?}",
        documents.len(),
        started.elapsed()
    );

    // QUERY scoped to this probe run's own documents (the container holds
    // unrelated data, so never assert on a container-wide count).
    let started = Instant::now();
    let ordered = client
        .query_items(
            "SELECT * FROM c WHERE c.kind = @kind ORDER BY c.id DESC",
            &[("kind".to_string(), json!("direct_probe"))],
            pk,
        )
        .await?;
    let expected: Vec<String> = {
        let mut expected_ids = ids.clone();
        expected_ids.push(id.clone());
        expected_ids.sort_unstable();
        expected_ids.reverse();
        expected_ids
    };
    let returned: Vec<String> = ordered
        .iter()
        .filter_map(|d| {
            d.get("id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    println!(
        "QUERY  returned {} document(s) in {:?}; ordered={}",
        ordered.len(),
        started.elapsed(),
        returned == expected
    );

    // Paginated query: one document per page proves continuation works.
    let started = Instant::now();
    let paged = client
        .query_items_paged(
            "SELECT * FROM c WHERE c.kind = @kind ORDER BY c.id DESC",
            &[("kind".to_string(), json!("direct_probe"))],
            pk,
            Some(1),
        )
        .await?;
    println!(
        "QUERY  paged(1) returned {} document(s) in {:?} (matches={})",
        paged.len(),
        started.elapsed(),
        paged.len() == expected.len()
    );

    // Clean up.
    for extra in &ids {
        client.delete_item(extra, pk).await?;
    }
    let deleted = client.delete_item(&id, pk).await?;
    println!("DELETE status={}", deleted.status);

    Ok(())
}
