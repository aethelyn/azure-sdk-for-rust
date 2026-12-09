// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

//! TLS transport and connection pooling for RNTBD replicas.
//!
//! One TLS connection multiplexes concurrent requests: every request carries a
//! `TransportRequestID`, and the service echoes that id in the response, so a
//! single reader task can hand each response back to the caller that is waiting
//! for it. This mirrors the .NET SDK's `Dispatcher` and stops N parallel reads
//! from opening N TCP connections.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rustls_platform_verifier::BuilderVerifierExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::TlsConnector;

use crate::protocol;

/// Maximum frame size we will read. Cosmos caps payloads at 16 MB; leave headroom.
const MAX_FRAME: usize = 64 * 1024 * 1024;

/// How long to wait for the TCP connect and TLS handshake to a replica.
///
/// A replica host under maintenance can black-hole connections; without a
/// bound the client would hang instead of failing over.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// How long to wait for a response once a request has been written.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

/// Upper bound on concurrent connections to one replica. Requests beyond the
/// per-connection concurrency of these connections queue rather than opening
/// more sockets.
const MAX_CONNECTIONS_PER_ENDPOINT: usize = 4;

/// Requests that may be in flight on one connection at a time. The .NET SDK
/// defaults to 30 (`DefaultMaxRequestsPerRntbdChannel`).
const MAX_CONCURRENT_PER_CONNECTION: usize = 30;

type TlsStream = tokio_rustls::client::TlsStream<TcpStream>;
type TlsReadHalf = tokio::io::ReadHalf<TlsStream>;
type TlsWriteHalf = tokio::io::WriteHalf<TlsStream>;

/// A frame reader that has not yet been handed to a connection.
struct RawConnection {
    stream: TlsStream,
}

impl RawConnection {
    async fn connect(
        host: &str,
        port: u16,
        sni: &str,
        tls_config: Arc<ClientConfig>,
    ) -> std::io::Result<Self> {
        let server_name = ServerName::try_from(sni.to_owned())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

        let connector = TlsConnector::from(tls_config);
        let host_owned = host.to_owned();
        let handshake = tokio::time::timeout(CONNECT_TIMEOUT, async move {
            let tcp = TcpStream::connect((host_owned.as_str(), port)).await?;
            tcp.set_nodelay(true)?;
            connector.connect(server_name, tcp).await
        })
        .await;

        let stream = match handshake {
            Ok(result) => result,
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("timed out connecting to {host}:{port}"),
                ))
            }
        }?;
        Ok(Self { stream })
    }

    /// Sends the connection-context handshake.
    ///
    /// `client_version` is the RNTBD `x-ms-version` equivalent; the service
    /// rejects requests from versions that predate the container's schema.
    async fn handshake(&mut self, client_version: &str, user_agent: &str) -> std::io::Result<()> {
        let activity = *uuid::Uuid::new_v4().as_bytes();
        let tokens = vec![
            protocol::Token::new(0x0000, protocol::TokenValue::ULong(1)),
            protocol::Token::new(
                0x0001,
                protocol::TokenValue::SmallString(client_version.to_string()),
            ),
            protocol::Token::new(
                0x0002,
                protocol::TokenValue::SmallString(user_agent.to_string()),
            ),
        ];
        let frame = protocol::encode_request(
            protocol::resource_type::CONNECTION,
            protocol::operation_type::CONNECTION,
            &activity,
            &tokens,
            None,
        );
        self.stream.write_all(&frame).await?;
        self.stream.flush().await?;
        let response = tokio::time::timeout(RESPONSE_TIMEOUT, read_response(&mut self.stream))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "RNTBD handshake timed out")
            })??;
        if response.status != 200 {
            return Err(std::io::Error::other(format!(
                "RNTBD handshake failed with status {}",
                response.status
            )));
        }
        Ok(())
    }
}

/// A connection that multiplexes requests, correlating responses by
/// `TransportRequestID`.
pub struct MuxConnection {
    write: tokio::sync::Mutex<TlsWriteHalf>,
    pending: Arc<tokio::sync::Mutex<HashMap<u32, oneshot::Sender<ResponseResult>>>>,
    next_request_id: AtomicU32,
    permits: Arc<Semaphore>,
    broken: Arc<AtomicBool>,
    _read_task: AbortOnDrop,
}

type ResponseResult = std::io::Result<protocol::Response>;

impl MuxConnection {
    async fn connect(
        host: &str,
        port: u16,
        sni: &str,
        tls_config: Arc<ClientConfig>,
        client_version: &str,
        user_agent: &str,
    ) -> std::io::Result<Arc<Self>> {
        let mut raw = RawConnection::connect(host, port, sni, tls_config).await?;
        raw.handshake(client_version, user_agent).await?;

        let (read_half, write_half) = tokio::io::split(raw.stream);
        let pending: Arc<tokio::sync::Mutex<HashMap<u32, oneshot::Sender<ResponseResult>>>> =
            Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        let broken = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(read_loop(read_half, pending.clone(), broken.clone()));

        Ok(Arc::new(Self {
            write: tokio::sync::Mutex::new(write_half),
            pending,
            next_request_id: AtomicU32::new(1),
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_PER_CONNECTION)),
            broken,
            _read_task: AbortOnDrop(task),
        }))
    }

    /// Allocates the id this request will be correlated by. It must be written
    /// into the request's `TransportRequestID` token before the frame is sent.
    pub fn next_request_id(&self) -> u32 {
        self.next_request_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn is_broken(&self) -> bool {
        self.broken.load(Ordering::Relaxed)
    }

    /// Writes one frame and waits for the response carrying `request_id`.
    pub async fn call(&self, frame: &[u8], request_id: u32) -> std::io::Result<protocol::Response> {
        if self.is_broken() {
            return Err(broken_connection());
        }
        let (sender, receiver) = oneshot::channel();
        self.pending.lock().await.insert(request_id, sender);

        let sent = {
            let mut writer = self.write.lock().await;
            async {
                writer.write_all(frame).await?;
                writer.flush().await
            }
            .await
        };
        if let Err(error) = sent {
            self.pending.lock().await.remove(&request_id);
            self.broken.store(true, Ordering::Relaxed);
            return Err(error);
        }

        match tokio::time::timeout(RESPONSE_TIMEOUT, receiver).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(broken_connection()),
            Err(_) => {
                // The response may still arrive later; without a pending entry
                // it is dropped harmlessly.
                self.pending.lock().await.remove(&request_id);
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "RNTBD response timed out",
                ))
            }
        }
    }

    fn try_lease(self: &Arc<Self>) -> Option<ConnectionLease> {
        if self.is_broken() {
            return None;
        }
        self.permits
            .clone()
            .try_acquire_owned()
            .ok()
            .map(|permit| ConnectionLease {
                conn: self.clone(),
                _permit: permit,
            })
    }

    async fn lease(self: &Arc<Self>) -> std::io::Result<ConnectionLease> {
        let permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| broken_connection())?;
        if self.is_broken() {
            return Err(broken_connection());
        }
        Ok(ConnectionLease {
            conn: self.clone(),
            _permit: permit,
        })
    }
}

/// An exclusive slot on a multiplexed connection. Dropping it returns the
/// in-flight capacity to the connection.
pub struct ConnectionLease {
    conn: Arc<MuxConnection>,
    _permit: OwnedSemaphorePermit,
}

impl ConnectionLease {
    pub fn connection(&self) -> &MuxConnection {
        &self.conn
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn broken_connection() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::ConnectionAborted,
        "RNTBD connection is closed",
    )
}

/// Reads responses and dispatches each one to the caller waiting on its
/// `TransportRequestID`. A read error fails every pending caller and marks the
/// connection broken so the pool stops handing it out.
async fn read_loop(
    mut stream: TlsReadHalf,
    pending: Arc<tokio::sync::Mutex<HashMap<u32, oneshot::Sender<ResponseResult>>>>,
    broken: Arc<AtomicBool>,
) {
    loop {
        match read_response(&mut stream).await {
            Ok(response) => {
                let Some(request_id) = response.transport_request_id() else {
                    // A response that cannot be attributed to a caller leaves it
                    // waiting until timeout. The .NET dispatcher treats a
                    // missing mandatory header as a channel failure; do the same
                    // so the waiters fail fast and the pool reconnects.
                    tracing::warn!(
                        status = response.status,
                        "RNTBD response carried no TransportRequestID"
                    );
                    broken.store(true, Ordering::Relaxed);
                    let mut waiting = pending.lock().await;
                    for (_, sender) in waiting.drain() {
                        let _ = sender.send(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "RNTBD response missing TransportRequestID",
                        )));
                    }
                    return;
                };
                let sender = pending.lock().await.remove(&request_id);
                if let Some(sender) = sender {
                    let _ = sender.send(Ok(response));
                }
            }
            Err(error) => {
                broken.store(true, Ordering::Relaxed);
                let mut waiting = pending.lock().await;
                for (_, sender) in waiting.drain() {
                    let _ = sender.send(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        format!("RNTBD connection closed: {error}"),
                    )));
                }
                return;
            }
        }
    }
}

/// Reads one complete RNTBD response frame (head section plus optional body).
///
/// The response wire format is a head frame (`u32 total_len` covering the
/// status, activity id, and tokens) followed by an optional body frame
/// (`u32 body_len` + payload) when `PayloadPresent == 1`.
pub async fn read_response<S>(stream: &mut S) -> std::io::Result<protocol::Response>
where
    S: AsyncRead + Unpin,
{
    let mut header = [0u8; 24];
    stream.read_exact(&mut header).await?;
    let total_len = u32::from_le_bytes(header[0..4].try_into().unwrap()) as usize;
    if !(24..=MAX_FRAME).contains(&total_len) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("RNTBD response length {total_len} out of range"),
        ));
    }
    let mut frame = vec![0u8; total_len];
    frame[..24].copy_from_slice(&header);
    stream.read_exact(&mut frame[24..]).await?;

    let mut decoded = protocol::decode_response_head(&frame).map_err(invalid_data)?;
    let payload_present = matches!(
        decoded.token(protocol::response_token::PAYLOAD_PRESENT),
        Some(protocol::TokenValue::Byte(1))
    );
    if payload_present {
        let mut body_len = [0u8; 4];
        stream.read_exact(&mut body_len).await?;
        let body_len = u32::from_le_bytes(body_len) as usize;
        if body_len > MAX_FRAME {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "RNTBD body length out of range",
            ));
        }
        let mut body = vec![0u8; body_len];
        stream.read_exact(&mut body).await?;
        decoded.body = body;
    }
    Ok(decoded)
}

fn invalid_data(message: String) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}

/// Builds a rustls client config using the platform trust store.
pub fn build_tls_config() -> Arc<ClientConfig> {
    let config = ClientConfig::builder()
        .with_platform_verifier()
        .expect("platform verifier builds")
        .with_no_client_auth();
    Arc::new(config)
}

/// A per-replica pool of multiplexed connections.
///
/// Each call leases one in-flight slot on an existing connection when one is
/// free, opens a new connection up to the per-endpoint cap, and otherwise
/// queues on the least contended connection. Idle connections stay open so
/// requests do not pay a TLS handshake each time.
#[derive(Clone)]
pub struct ConnectionPool {
    inner: Arc<PoolInner>,
}

struct PoolInner {
    tls_config: Arc<ClientConfig>,
    account_host: String,
    endpoints: tokio::sync::Mutex<HashMap<String, Vec<Arc<MuxConnection>>>>,
    round_robin: AtomicUsize,
}

impl ConnectionPool {
    pub fn new(tls_config: Arc<ClientConfig>, account_host: String) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                tls_config,
                account_host,
                endpoints: tokio::sync::Mutex::new(HashMap::new()),
                round_robin: AtomicUsize::new(0),
            }),
        }
    }

    /// Leases an in-flight slot to `host:port`, opening or waiting for a
    /// connection as needed.
    pub async fn acquire(
        &self,
        host: &str,
        port: u16,
        client_version: &str,
    ) -> std::io::Result<ConnectionLease> {
        let key = format!("{host}:{port}");
        let snapshot = self.live_connections(&key).await;
        for conn in &snapshot {
            if let Some(lease) = conn.try_lease() {
                return Ok(lease);
            }
        }

        let mut connect_error = None;
        if snapshot.len() < MAX_CONNECTIONS_PER_ENDPOINT {
            let created = MuxConnection::connect(
                host,
                port,
                &self.inner.account_host,
                self.inner.tls_config.clone(),
                client_version,
                crate::USER_AGENT,
            )
            .await;
            match created {
                Ok(conn) => {
                    if self.admit(&key, conn.clone()).await {
                        return conn.lease().await;
                    }
                }
                Err(error) => connect_error = Some(error),
            }
        }

        // Every slot is taken: queue on one instead of opening another socket.
        let snapshot = self.live_connections(&key).await;
        if snapshot.is_empty() {
            return Err(connect_error.unwrap_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    "no RNTBD connection available",
                )
            }));
        }
        let index = self.inner.round_robin.fetch_add(1, Ordering::Relaxed) % snapshot.len();
        snapshot[index].lease().await
    }

    async fn live_connections(&self, key: &str) -> Vec<Arc<MuxConnection>> {
        let mut endpoints = self.inner.endpoints.lock().await;
        match endpoints.get_mut(key) {
            Some(list) => {
                list.retain(|conn| !conn.is_broken());
                list.clone()
            }
            None => Vec::new(),
        }
    }

    /// Adds `conn` to the endpoint's list, unless the endpoint is already at
    /// capacity (a concurrent acquire won the race).
    async fn admit(&self, key: &str, conn: Arc<MuxConnection>) -> bool {
        let mut endpoints = self.inner.endpoints.lock().await;
        let list = endpoints.entry(key.to_string()).or_default();
        list.retain(|existing| !existing.is_broken());
        if list.len() >= MAX_CONNECTIONS_PER_ENDPOINT {
            return false;
        }
        list.push(conn);
        true
    }
}
