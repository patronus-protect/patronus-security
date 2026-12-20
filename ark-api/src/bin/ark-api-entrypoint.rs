use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[path = "entrypoint/events.rs"]
mod events;
#[path = "entrypoint/sse.rs"]
mod sse;
#[path = "entrypoint/timings.rs"]
mod timings;
#[path = "entrypoint/worker_pool.rs"]
mod worker_pool;
use events::collect_events;
#[cfg(test)]
use events::{collect_events_inner, compact_result};
use timings::JobTimings;
use worker_pool::{WorkerLease, WorkerPool, MAX_INFLIGHT_PER_WORKER};

use ark_distributed_protocol::{api_error, ErrorCode};
use axum::body::Bytes;
use axum::extract::{Path, Request, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use clap::Parser;
use futures::StreamExt;
use patronus_ark_core::secret_file::inline_or_file_secret;
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

const ACTIVE_TTL_SECS: u64 = 10 * 60;
const REDIS_OPERATION_TIMEOUT: Duration = Duration::from_secs(2);

async fn redis_deadline<T>(
    operation: impl std::future::Future<Output = redis::RedisResult<T>>,
) -> redis::RedisResult<T> {
    tokio::time::timeout(REDIS_OPERATION_TIMEOUT, operation)
        .await
        .map_err(|_| {
            redis::RedisError::from(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "Redis operation deadline exceeded",
            ))
        })?
}

async fn connect_redis(url: &str) -> redis::RedisResult<redis::aio::ConnectionManager> {
    let config = redis::aio::ConnectionManagerConfig::new()
        .set_connection_timeout(Duration::from_secs(1))
        .set_response_timeout(Duration::from_secs(1))
        .set_number_of_retries(2)
        .set_max_delay(100);
    redis_deadline(redis::Client::open(url)?.get_connection_manager_with_config(config)).await
}

#[derive(Parser)]
#[command(name = "ark-api-entrypoint")]
struct Args {
    #[arg(long, default_value = "/etc/ark-api/entrypoint.yaml")]
    config: PathBuf,
}

#[derive(Deserialize)]
struct RawConfig {
    server: ServerConfig,
    auth: AuthConfig,
    gateway: WorkerFleetConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerConfig {
    bind: String,
    /// The largest request body in MiB, as the worker's and the coordinator's key.
    #[serde(default = "default_max_upload_mb")]
    max_upload_mb: usize,
}

/// The gateway's upload limit before `server.max_upload_mb` existed (axum's default body limit).
fn default_max_upload_mb() -> usize {
    2
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthConfig {
    keys: Vec<ApiKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApiKey {
    /// A label for the client, as in the worker config; the gateway does not use it.
    #[serde(default, rename = "name")]
    _name: Option<String>,
    /// SHA-256 hex digest of the raw bearer token, bare or with a `sha256:` prefix, as in the
    /// worker config ([`ark_distributed_protocol::parse_key_hash`]).
    key_hash: String,
}

/// The `gateway` section: the workers behind the entrypoint and its Redis queue. The Redis URL
/// and the worker token are each set inline (`redis_url`, `worker_token`) or by a file that holds
/// them (`redis_url_file`, `worker_token_file`), as the coordinator reads its secrets.
#[derive(Clone, Deserialize)]
struct WorkerFleetConfig {
    #[serde(default)]
    redis_url: Option<String>,
    #[serde(default)]
    redis_url_file: Option<PathBuf>,
    #[serde(default)]
    worker_token: Option<String>,
    #[serde(default)]
    worker_token_file: Option<PathBuf>,
    workers: Vec<WorkerConfig>,
    #[serde(default = "default_retention_secs")]
    retention_secs: u64,
    #[serde(default = "default_max_waiting")]
    max_waiting_requests: usize,
    // Seconds a request waits for a free worker before a 503; 0 waits without a limit.
    #[serde(default = "default_worker_wait_secs")]
    worker_wait_secs: u64,
    // Submissions per worker at a time; unset, each worker's L3 threads (its CPU cores). A
    // multipart submission retains its slot until all jobs finish.
    #[serde(default)]
    max_inflight_per_worker: Option<usize>,
}

impl WorkerFleetConfig {
    /// The Redis URL and the worker token, each set inline or by file, not both.
    fn secrets(&self) -> Result<(String, String), String> {
        let secret = |inline: &Option<String>, file: &Option<PathBuf>, key: &str| {
            let (inline_key, file_key) = (format!("gateway.{key}"), format!("gateway.{key}_file"));
            inline_or_file_secret(inline.clone(), file.as_deref(), &inline_key, &file_key)?
                .ok_or_else(|| format!("set {inline_key} or {file_key}"))
        };
        Ok((
            secret(&self.redis_url, &self.redis_url_file, "redis_url")?,
            secret(&self.worker_token, &self.worker_token_file, "worker_token")?,
        ))
    }
}

fn default_max_waiting() -> usize {
    64
}

fn default_worker_wait_secs() -> u64 {
    15
}

fn default_retention_secs() -> u64 {
    90
}

#[derive(Clone, Deserialize)]
struct WorkerConfig {
    name: String,
    url: String,
}

#[derive(Clone)]
struct AppState {
    client: reqwest::Client,
    redis: redis::aio::ConnectionManager,
    worker_token: String,
    worker_pool: Arc<WorkerPool>,
    key_hashes: Vec<String>,
    retention_secs: u64,
    worker_wait_secs: u64,
}

#[derive(Clone)]
struct JobOwner(String);

#[derive(Clone, Serialize, Deserialize)]
struct Job {
    job_id: String,
    #[serde(default)]
    owner_key_hash: String,
    source: String,
    status: String,
    worker: String,
    worker_request_id: String,
    #[serde(default)]
    progress: HashMap<String, Value>,
    #[serde(default)]
    categories: HashMap<String, Value>,
    #[serde(default)]
    detectors: HashMap<String, Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    completion: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    decision: Option<String>,
    #[serde(default)]
    timings: JobTimings,
}

impl Job {
    fn record_detector(&mut self, category: &str, model: &str) {
        let models = self.detectors.entry(category.to_string()).or_default();
        if !models.iter().any(|existing| existing == model) {
            models.push(model.to_string());
        }
    }
}

fn job_key(job_id: &str) -> String {
    format!("ark:job:{job_id}")
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
}

fn authenticated(state: &AppState, headers: &HeaderMap) -> Option<String> {
    let token = bearer(headers)?;
    let digest = format!("{:x}", Sha256::digest(token.as_bytes()));
    state
        .key_hashes
        .iter()
        .find(|hash| bool::from(hash.as_bytes().ct_eq(digest.as_bytes())))
        .map(|_| digest)
}

fn unauthorized() -> Response {
    api_error(
        StatusCode::UNAUTHORIZED,
        ErrorCode::Unauthorized,
        "invalid api key",
    )
}

async fn save_job(state: &AppState, job: &Job) -> Result<(), redis::RedisError> {
    let ttl = if job.status == "completed" || job.status == "failed" {
        state.retention_secs
    } else {
        ACTIVE_TTL_SECS
    };
    let mut connection = state.redis.clone();
    let payload = serde_json::to_string(job).expect("job serialization must succeed");
    redis_deadline(connection.set_ex(job_key(&job.job_id), payload, ttl)).await
}

async fn load_job(state: &AppState, job_id: &str) -> Result<Option<Job>, redis::RedisError> {
    let mut connection = state.redis.clone();
    let payload: Option<String> = redis_deadline(connection.get(job_key(job_id))).await?;
    Ok(payload.and_then(|value| serde_json::from_str(&value).ok()))
}

/// The job's `decision` from Core's answers in its final category results
/// ([`ark_distributed_protocol::job_decision`]): the entrypoint decides nothing itself.
fn final_decision(job: &Job) -> String {
    let complete = job
        .completion
        .as_ref()
        .and_then(|value| value.get("state"))
        .and_then(Value::as_str)
        == Some("complete");
    ark_distributed_protocol::job_decision(job.categories.values(), complete).to_string()
}

fn job_owned_by(job: &Job, owner: &str) -> bool {
    !job.owner_key_hash.is_empty() && job.owner_key_hash == owner
}

async fn admit_scan(
    State(state): State<Arc<AppState>>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(owner) = authenticated(&state, request.headers()) else {
        return unauthorized();
    };
    let admission = match state.worker_pool.reserve() {
        Ok(admission) => admission,
        Err(error) => return api_error(StatusCode::TOO_MANY_REQUESTS, ErrorCode::QueueFull, error),
    };
    request.extensions_mut().insert(admission);
    request.extensions_mut().insert(JobOwner(owner));
    next.run(request).await
}

/// Waits for a free worker, for `gateway.worker_wait_secs` seconds or without a limit when it is 0.
async fn acquire_lease(
    state: &AppState,
    admission: Arc<tokio::sync::OwnedSemaphorePermit>,
) -> Result<Arc<WorkerLease>, Box<Response>> {
    wait_for_worker(
        state.worker_wait_secs,
        state.worker_pool.acquire_reserved(admission),
    )
    .await
}

async fn wait_for_worker<T>(
    wait_secs: u64,
    acquire: impl std::future::Future<Output = Result<T, &'static str>>,
) -> Result<T, Box<Response>> {
    let acquired = if wait_secs == 0 {
        Ok(acquire.await)
    } else {
        tokio::time::timeout(Duration::from_secs(wait_secs), acquire).await
    };
    match acquired {
        Ok(Ok(lease)) => Ok(lease),
        Ok(Err(error)) => Err(Box::new(api_error(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::WorkerUnavailable,
            error,
        ))),
        Err(_) => Err(Box::new(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::WorkerWaitTimeout,
            format!("no worker became available within {wait_secs} seconds"),
        ))),
    }
}

async fn submit_scan(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Extension(admission): Extension<Arc<tokio::sync::OwnedSemaphorePermit>>,
    Extension(JobOwner(owner)): Extension<JobOwner>,
    body: Bytes,
) -> Response {
    let submitted = Instant::now();
    let lease = match acquire_lease(&state, admission).await {
        Ok(lease) => lease,
        Err(response) => return *response,
    };
    let worker = &lease.worker;
    let queue_wait_ms = submitted.elapsed().as_secs_f64() * 1000.0;
    let upstream_started = Instant::now();
    let mut request = state
        .client
        .post(format!("{}/v1/scan", worker.url.trim_end_matches('/')))
        .bearer_auth(&state.worker_token)
        .header("x-ark-worker-instance", &lease.instance_id)
        .header("x-ark-worker-epoch", lease.epoch.to_string())
        .body(body);
    if let Some(content_type) = headers.get(header::CONTENT_TYPE) {
        request = request.header(header::CONTENT_TYPE, content_type);
    }
    lease.start_dispatch();
    let response = match request.timeout(Duration::from_secs(10)).send().await {
        Ok(response) => response,
        Err(_) => {
            lease.quarantine();
            return api_error(
                StatusCode::BAD_GATEWAY,
                ErrorCode::WorkerUnavailable,
                "worker unavailable",
            );
        }
    };
    let status = response.status();
    if !status.is_success() {
        // Multipart/body-limit rejections can be plain text, not JSON. The
        // rejected request did not occupy this worker and must not quarantine it.
        if status == StatusCode::CONFLICT || status.is_server_error() {
            lease.quarantine();
        } else {
            lease.finished();
        }
        return match response.json::<Value>().await {
            Ok(payload) => (status, Json(payload)).into_response(),
            Err(_) => api_error(
                status,
                ErrorCode::WorkerRejected,
                format!("worker rejected request with HTTP {}", status.as_u16()),
            ),
        };
    }
    let payload: Value = match response.json().await {
        Ok(payload) => payload,
        Err(_) => {
            lease.quarantine();
            return api_error(
                StatusCode::BAD_GATEWAY,
                ErrorCode::InvalidWorkerResponse,
                "invalid worker response",
            );
        }
    };
    if payload
        .get("jobs")
        .and_then(Value::as_array)
        .is_none_or(|jobs| {
            jobs.is_empty()
                || jobs
                    .iter()
                    .any(|job| job.get("request_id").and_then(Value::as_str).is_none())
        })
    {
        lease.quarantine();
        return api_error(
            StatusCode::BAD_GATEWAY,
            ErrorCode::InvalidWorkerResponse,
            "invalid worker job response",
        );
    }
    lease.accepted(payload["jobs"].as_array().expect("validated jobs").len());
    let mut jobs = Vec::new();
    for worker_job in payload
        .get("jobs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(worker_request_id) = worker_job.get("request_id").and_then(Value::as_str) else {
            continue;
        };
        let job_id = format!("job_{}", Uuid::new_v4().simple());
        tracing::debug!(job_id, worker = %worker.name, worker_submit_ms = upstream_started.elapsed().as_secs_f64() * 1_000.0, "worker accepted scan");
        let job = Job {
            job_id: job_id.clone(),
            owner_key_hash: owner.clone(),
            source: worker_job
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("input")
                .to_string(),
            status: "running".to_string(),
            worker: worker.name.clone(),
            worker_request_id: worker_request_id.to_string(),
            progress: HashMap::new(),
            categories: HashMap::new(),
            detectors: HashMap::new(),
            completion: None,
            decision: None,
            timings: JobTimings {
                queue_wait_ms,
                worker_submit_ms: upstream_started.elapsed().as_secs_f64() * 1000.0,
                ..Default::default()
            },
        };
        if save_job(&state, &job).await.is_err() {
            lease.quarantine();
            return api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::JobStoreUnavailable,
                "job store unavailable",
            );
        }
        jobs.push(ark_distributed_protocol::submitted_job(
            &job_id,
            json!(job.source),
        ));
        tokio::spawn(collect_events(
            (*state).clone(),
            job,
            lease.clone(),
            worker_request_id.to_string(),
            submitted,
            upstream_started,
        ));
    }
    (StatusCode::ACCEPTED, Json(json!({"jobs": jobs}))).into_response()
}

/// `POST /v1/scan/sync`, `/v1/shell/verdict` and `/v1/tool/verdict`: the
/// request goes as it is to the same route of the next free worker, and its
/// answer comes back as it is.
async fn forward_to_worker(
    State(state): State<Arc<AppState>>,
    uri: Uri,
    headers: HeaderMap,
    Extension(admission): Extension<Arc<tokio::sync::OwnedSemaphorePermit>>,
    body: Bytes,
) -> Response {
    let lease = match acquire_lease(&state, admission).await {
        Ok(lease) => lease,
        Err(response) => return *response,
    };
    let worker = &lease.worker;
    let mut request = state
        .client
        .post(format!(
            "{}{}",
            worker.url.trim_end_matches('/'),
            uri.path()
        ))
        .bearer_auth(&state.worker_token)
        .header("x-ark-worker-instance", &lease.instance_id)
        .header("x-ark-worker-epoch", lease.epoch.to_string())
        .body(body);
    if let Some(content_type) = headers.get(header::CONTENT_TYPE) {
        request = request.header(header::CONTENT_TYPE, content_type);
    }
    lease.start_dispatch();
    let response = match request
        .timeout(Duration::from_secs(ACTIVE_TTL_SECS - 10))
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => {
            lease.quarantine();
            return api_error(
                StatusCode::BAD_GATEWAY,
                ErrorCode::WorkerUnavailable,
                "worker unavailable",
            );
        }
    };
    let status = response.status();
    let content_type = response.headers().get(header::CONTENT_TYPE).cloned();
    let payload = match response.bytes().await {
        Ok(payload) => payload,
        Err(_) => {
            lease.quarantine();
            return api_error(
                StatusCode::BAD_GATEWAY,
                ErrorCode::InvalidWorkerResponse,
                "invalid worker response",
            );
        }
    };
    if status.is_success() || (!status.is_server_error() && status != StatusCode::CONFLICT) {
        lease.finished();
    } else {
        lease.quarantine();
    }
    let mut response = Response::builder().status(status);
    if let Some(content_type) = content_type {
        response = response.header(header::CONTENT_TYPE, content_type);
    }
    response
        .body(axum::body::Body::from(payload))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn get_scan(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Response {
    let Some(owner) = authenticated(&state, &headers) else {
        return unauthorized();
    };
    match load_job(&state, &job_id).await {
        Ok(Some(job)) if job_owned_by(&job, &owner) => {
            let job = serde_json::to_value(job).expect("job serialization must succeed");
            Json(ark_distributed_protocol::public_job(job)).into_response()
        }
        Ok(Some(_)) | Ok(None) => api_error(
            StatusCode::NOT_FOUND,
            ErrorCode::NotFound,
            "unknown or expired job_id",
        ),
        Err(_) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::JobStoreUnavailable,
            "job store unavailable",
        ),
    }
}

async fn healthz() -> StatusCode {
    StatusCode::OK
}

async fn readyz(State(state): State<Arc<AppState>>) -> (StatusCode, Json<Value>) {
    let mut connection = state.redis.clone();
    let pong = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        redis::cmd("PING").query_async::<String>(&mut connection),
    )
    .await;
    ark_distributed_protocol::readiness(
        matches!(pong, Ok(Ok(pong)) if pong == "PONG") && state.worker_pool.ready(),
    )
}

/// The digests that authenticate public tokens, each parsed as the worker config parses it.
fn key_hashes(keys: Vec<ApiKey>) -> Result<Vec<String>, &'static str> {
    if keys.is_empty() {
        return Err("auth.keys must contain at least one entry");
    }
    keys.iter()
        .map(|key| ark_distributed_protocol::parse_key_hash(&key.key_hash))
        .collect::<Option<_>>()
        .ok_or("auth.keys[].key_hash must be a 64-char hex sha256 digest")
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let config: RawConfig = serde_yaml::from_reader(std::fs::File::open(Args::parse().config)?)?;
    if config.gateway.workers.is_empty() {
        return Err("gateway.workers must not be empty".into());
    }
    let mut names = std::collections::HashSet::new();
    let mut urls = std::collections::HashSet::new();
    for worker in &config.gateway.workers {
        if worker.name.is_empty()
            || !names.insert(&worker.name)
            || !urls.insert(worker.url.trim_end_matches('/'))
        {
            return Err("gateway.workers must have distinct names and URLs".into());
        }
    }
    if config.gateway.max_waiting_requests > 1024 {
        return Err("gateway.max_waiting_requests must not exceed 1024".into());
    }
    if config
        .gateway
        .max_inflight_per_worker
        .is_some_and(|inflight| !(1..=MAX_INFLIGHT_PER_WORKER).contains(&inflight))
    {
        return Err(format!(
            "gateway.max_inflight_per_worker must be between 1 and {MAX_INFLIGHT_PER_WORKER}"
        )
        .into());
    }
    let key_hashes = key_hashes(config.auth.keys)?;
    let bind: SocketAddr = config.server.bind.parse()?;
    let (redis_url, worker_token) = config.gateway.secrets()?;
    let redis = connect_redis(&redis_url).await?;
    let state = Arc::new(AppState {
        client: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()?,
        redis,
        worker_token,
        worker_pool: WorkerPool::with_capacity(
            config.gateway.workers,
            config.gateway.max_waiting_requests,
            config.gateway.max_inflight_per_worker,
        ),
        key_hashes,
        retention_secs: config.gateway.retention_secs,
        worker_wait_secs: config.gateway.worker_wait_secs,
    });
    state
        .worker_pool
        .spawn_monitor(state.client.clone(), state.worker_token.clone());
    let app = router(state, config.server.max_upload_mb);
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

/// The entrypoint's public routes, with request bodies up to `max_upload_mb` MiB.
fn router(state: Arc<AppState>, max_upload_mb: usize) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route(
            "/v1/scan",
            post(submit_scan).layer(middleware::from_fn_with_state(state.clone(), admit_scan)),
        )
        .route(
            "/v1/scan/sync",
            post(forward_to_worker)
                .layer(middleware::from_fn_with_state(state.clone(), admit_scan)),
        )
        .route(
            "/v1/shell/verdict",
            post(forward_to_worker)
                .layer(middleware::from_fn_with_state(state.clone(), admit_scan)),
        )
        .route(
            "/v1/tool/verdict",
            post(forward_to_worker)
                .layer(middleware::from_fn_with_state(state.clone(), admit_scan)),
        )
        .route("/v1/scan/:job_id", get(get_scan))
        .layer(axum::extract::DefaultBodyLimit::max(
            max_upload_mb.saturating_mul(1024 * 1024),
        ))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A golden fixture of the protocol crate; the worker and the coordinator read it too.
    macro_rules! protocol_fixture {
        ($name:literal) => {
            serde_json::from_str::<Value>(include_str!(concat!(
                "../../../ark-distributed-protocol/tests/fixtures/",
                $name
            )))
            .unwrap()
        };
    }

    #[test]
    fn worker_wait_defaults_to_fifteen_seconds_and_accepts_zero() {
        let fleet = |extra: &str| -> WorkerFleetConfig {
            serde_yaml::from_str(&format!(
                "redis_url: redis://r/\nworker_token: t\nworkers: []\n{extra}"
            ))
            .unwrap()
        };
        assert_eq!(fleet("").worker_wait_secs, 15);
        assert_eq!(fleet("worker_wait_secs: 0").worker_wait_secs, 0);
        assert_eq!(fleet("worker_wait_secs: 30").worker_wait_secs, 30);
    }

    #[test]
    fn redis_url_and_worker_token_are_set_inline_or_by_file() {
        let dir = std::env::temp_dir().join(format!("ark-gateway-secrets-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("redis.url"), "redis://file/\n").unwrap();
        std::fs::write(dir.join("worker.token"), "file-token\n").unwrap();
        let secrets = |keys: &str| {
            serde_yaml::from_str::<WorkerFleetConfig>(&format!("{keys}\nworkers: []\n"))
                .unwrap()
                .secrets()
        };
        assert_eq!(
            secrets("redis_url: redis://r/\nworker_token: t"),
            Ok((String::from("redis://r/"), String::from("t")))
        );
        let files = format!(
            "redis_url_file: {}\nworker_token_file: {}",
            dir.join("redis.url").display(),
            dir.join("worker.token").display()
        );
        assert_eq!(
            secrets(&files),
            Ok((String::from("redis://file/"), String::from("file-token")))
        );
        assert_eq!(
            secrets(&format!("{files}\nredis_url: redis://r/")).unwrap_err(),
            "set gateway.redis_url or gateway.redis_url_file, not both"
        );
        assert_eq!(
            secrets("redis_url: redis://r/").unwrap_err(),
            "set gateway.worker_token or gateway.worker_token_file"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unknown_keys_under_server_auth_and_api_keys_are_refused() {
        let config = |server: &str, auth: &str, key: &str| {
            serde_yaml::from_str::<RawConfig>(&format!(
                "server: {{bind: '0.0.0.0:8080'{server}}}\n\
                 auth: {{keys: [{{name: client, key_hash: '{}'{key}}}]{auth}}}\n\
                 gateway: {{redis_url: 'redis://r/', worker_token: t, workers: []}}\n",
                "0".repeat(64)
            ))
            .map(|_| ())
            .map_err(|error| error.to_string())
        };
        // `name` is the key's label, as in the worker config.
        assert_eq!(config("", "", ""), Ok(()));
        // A key limit copied from the worker config used to be dropped without a word.
        for (server, auth, key, typo) in [
            (", max_upload_mb: 25, max_upload: 25", "", "", "max_upload"),
            ("", ", admin: true", "", "admin"),
            ("", "", ", categories: [pii]", "categories"),
        ] {
            let error = config(server, auth, key).unwrap_err();
            assert!(
                error.contains(&format!("unknown field `{typo}`")),
                "{error}"
            );
        }
    }

    /// The gateway keeps its 2 MiB body limit unless `server.max_upload_mb` sets another one.
    #[test]
    fn the_upload_limit_defaults_to_two_mib_and_is_configurable() {
        let server = |yaml: &str| {
            serde_yaml::from_str::<ServerConfig>(yaml)
                .unwrap()
                .max_upload_mb
        };
        assert_eq!(server("bind: '0.0.0.0:8080'"), 2);
        assert_eq!(server("bind: '0.0.0.0:8080'\nmax_upload_mb: 25"), 25);
    }

    #[tokio::test]
    async fn zero_wait_never_times_out() {
        let slow = async {
            tokio::time::sleep(Duration::from_millis(1200)).await;
            Ok::<_, &'static str>(7)
        };
        assert_eq!(wait_for_worker(0, slow).await.ok(), Some(7));
    }

    #[tokio::test]
    async fn bounded_wait_times_out_with_configured_seconds() {
        let response = wait_for_worker(1, std::future::pending::<Result<(), &'static str>>())
            .await
            .unwrap_err();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes((*response).into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&body).contains("within 1 seconds"));
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["code"],
            "worker_wait_timeout"
        );
    }

    async fn recording_store() -> (
        redis::aio::ConnectionManager,
        Arc<std::sync::Mutex<Vec<Job>>>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = writes.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(stream);
            loop {
                let mut line = String::new();
                if stream.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                let count: usize = line.trim().strip_prefix('*').unwrap().parse().unwrap();
                let mut args = Vec::new();
                for _ in 0..count {
                    line.clear();
                    stream.read_line(&mut line).await.unwrap();
                    let len: usize = line.trim().strip_prefix('$').unwrap().parse().unwrap();
                    let mut value = vec![0; len + 2];
                    stream.read_exact(&mut value).await.unwrap();
                    value.truncate(len);
                    args.push(value);
                }
                match args[0].as_slice() {
                    b"CLIENT" => {}
                    b"SETEX" => recorded
                        .lock()
                        .unwrap()
                        .push(serde_json::from_slice(&args[3]).unwrap()),
                    command => panic!("collector must never reload its job: {command:?}"),
                }
                stream.get_mut().write_all(b"+OK\r\n").await.unwrap();
            }
        });
        let redis = connect_redis(&format!("redis://{address}/")).await.unwrap();
        (redis, writes, server)
    }

    #[tokio::test]
    async fn collector_coalesces_progress_without_reads_and_persists_terminal_states() {
        let (redis, writes, store) = recording_store().await;
        let frames = (0..100)
            .map(|step| {
                format!("event: progress\ndata: {{\"category\":\"injection\",\"step\":{step}}}\n\n")
            })
            .collect::<String>();
        let complete = format!(
            "{frames}event: finished\ndata: {{\"completion\":{{\"state\":\"complete\"}}}}\n\n"
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new()
            .route(
                "/v1/scan/complete/events",
                get(move || {
                    let complete = complete.clone();
                    async move { complete }
                }),
            )
            .route(
                "/v1/scan/interrupted/events",
                get(|| async {
                    "event: progress\ndata: {\"category\":\"injection\",\"step\":7}\n\n"
                }),
            );
        let worker_server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let state = AppState {
            client: reqwest::Client::new(),
            redis,
            worker_token: String::new(),
            worker_pool: WorkerPool::healthy_test_pool("http://unused"),
            key_hashes: Vec::new(),
            retention_secs: 90,
            worker_wait_secs: default_worker_wait_secs(),
        };
        let worker = WorkerConfig {
            name: "test".into(),
            url: format!("http://{address}"),
        };
        let mut job = completed_job(HashMap::new());
        job.status = "running".into();
        assert!(
            collect_events_inner(
                &state,
                &mut job,
                &worker,
                "complete",
                Instant::now(),
                Instant::now()
            )
            .await
        );
        {
            let writes = writes.lock().unwrap();
            assert_eq!(
                writes.len(),
                1,
                "progress burst should be covered by the terminal snapshot"
            );
            assert_eq!(writes[0].status, "completed");
            assert_eq!(writes[0].progress["injection"]["step"], 99);
        }
        // An interrupted stream must persist failure from the local job as well.
        let mut lease = state.worker_pool.acquire().await.unwrap();
        Arc::get_mut(&mut lease).unwrap().worker.url = worker.url;
        lease.start_dispatch();
        collect_events(
            state,
            job,
            lease,
            "interrupted".into(),
            Instant::now(),
            Instant::now(),
        )
        .await;
        let writes = writes.lock().unwrap();
        let failed = writes.last().unwrap();
        assert_eq!(failed.status, "failed");
        assert_eq!(failed.decision.as_deref(), Some("review"));
        assert_eq!(failed.progress["injection"]["step"], 7);
        worker_server.abort();
        store.abort();
    }

    /// The sync scan and both verdict routes go as they are to the same
    /// route of a worker, with the worker token, and its answer comes back
    /// as it is.
    #[tokio::test]
    async fn sync_and_verdict_routes_go_to_the_same_worker_route() {
        use axum::body::Body;
        use tower::ServiceExt;
        let (redis, _, store) = recording_store().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let echo = |status: StatusCode| {
            move |uri: Uri, headers: HeaderMap, body: Bytes| async move {
                let answer = json!({
                    "path": uri.path(),
                    "auth": headers[header::AUTHORIZATION].to_str().unwrap(),
                    "body": String::from_utf8(body.to_vec()).unwrap(),
                });
                (status, Json(answer))
            }
        };
        let worker = Router::new()
            .route("/v1/scan/sync", post(echo(StatusCode::OK)))
            .route("/v1/shell/verdict", post(echo(StatusCode::OK)))
            .route("/v1/tool/verdict", post(echo(StatusCode::FORBIDDEN)));
        let worker_server = tokio::spawn(async move {
            axum::serve(listener, worker).await.unwrap();
        });
        let state = Arc::new(AppState {
            client: reqwest::Client::new(),
            redis,
            worker_token: "worker-token".into(),
            worker_pool: WorkerPool::healthy_test_pool(&format!("http://{address}")),
            key_hashes: vec![format!("{:x}", Sha256::digest(b"test-key"))],
            retention_secs: 90,
            worker_wait_secs: default_worker_wait_secs(),
        });
        let mut app = Router::new();
        for route in ["/v1/scan/sync", "/v1/shell/verdict", "/v1/tool/verdict"] {
            app = app.route(
                route,
                post(forward_to_worker)
                    .layer(middleware::from_fn_with_state(state.clone(), admit_scan)),
            );
        }
        let app = app.with_state(state);
        for (route, status) in [
            ("/v1/scan/sync", StatusCode::OK),
            ("/v1/shell/verdict", StatusCode::OK),
            ("/v1/tool/verdict", StatusCode::FORBIDDEN),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::post(route)
                        .header(header::AUTHORIZATION, "Bearer test-key")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(r#"{"command":"ls"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{route}");
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"path": route, "auth": "Bearer worker-token", "body": r#"{"command":"ls"}"#})
            );
        }
        worker_server.abort();
        store.abort();
    }

    #[tokio::test]
    async fn admission_rejects_before_body_read_and_releases_failed_or_cancelled_uploads() {
        use axum::body::Body;
        use tower::ServiceExt;
        let (redis, _, store) = recording_store().await;
        let pool = WorkerPool::healthy_test_pool("http://unused");
        let state = Arc::new(AppState {
            client: reqwest::Client::new(),
            redis,
            worker_token: String::new(),
            worker_pool: pool.clone(),
            key_hashes: vec![format!("{:x}", Sha256::digest(b"test-key"))],
            retention_secs: 90,
            worker_wait_secs: default_worker_wait_secs(),
        });
        let app = router(state, default_max_upload_mb());
        let unread_body = || {
            Body::from_stream(futures::stream::poll_fn(
                |_| -> std::task::Poll<Option<Result<Bytes, std::io::Error>>> {
                    panic!("rejected body must not be polled")
                },
            ))
        };
        let request = |body, authenticated| {
            let mut request = Request::builder().uri("/v1/scan").method("POST");
            if authenticated {
                request = request.header(header::AUTHORIZATION, "Bearer test-key");
            }
            request.body(body).unwrap()
        };
        assert_eq!(
            app.clone()
                .oneshot(request(unread_body(), false))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let reserved = pool.reserve().unwrap();
        let full = app
            .clone()
            .oneshot(request(unread_body(), true))
            .await
            .unwrap();
        assert_eq!(full.status(), StatusCode::TOO_MANY_REQUESTS);
        let body = axum::body::to_bytes(full.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({"error": "worker queue full", "code": "queue_full"})
        );
        drop(reserved);
        let broken = Body::from_stream(futures::stream::once(async {
            Err::<Bytes, _>(std::io::Error::other("upload failed"))
        }));
        assert_eq!(
            app.clone()
                .oneshot(request(broken, true))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        drop(pool.reserve().expect("body failure must release admission"));
        let (polled, started) = tokio::sync::oneshot::channel();
        let mut polled = Some(polled);
        let pending = Body::from_stream(futures::stream::poll_fn(
            move |_| -> std::task::Poll<Option<Result<Bytes, std::io::Error>>> {
                if let Some(polled) = polled.take() {
                    let _ = polled.send(());
                }
                std::task::Poll::Pending
            },
        ));
        let upload = tokio::spawn(app.oneshot(request(pending, true)));
        started.await.unwrap();
        assert!(
            pool.reserve().is_err(),
            "upload must hold admission before it gets a worker"
        );
        upload.abort();
        let _ = upload.await;
        drop(
            pool.reserve()
                .expect("cancelled upload must release admission"),
        );
        store.abort();
    }

    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    /// How long a fake worker holds a submission once its gate is open: a long document.
    const SCAN_TIME: Duration = Duration::from_millis(300);

    /// A fake ark-api worker. It holds each submission until the test's gate is open and
    /// [`SCAN_TIME`] has passed, counts how many submissions it holds at once, and answers the
    /// pool monitor with that load, as a real worker reports `active_submissions`.
    #[derive(Default)]
    struct FakeWorker {
        held: AtomicUsize,
        max_held: AtomicUsize,
        submissions: AtomicUsize,
        status_checks: AtomicUsize,
    }

    type FakeWorkerState = (Arc<FakeWorker>, tokio::sync::watch::Receiver<bool>);

    /// One held submission; it is released when the worker answers or its client goes away.
    struct HeldSubmission(Arc<FakeWorker>);

    impl Drop for HeldSubmission {
        fn drop(&mut self) {
            self.0.held.fetch_sub(1, SeqCst);
        }
    }

    impl FakeWorker {
        fn status(&self) -> Value {
            json!({
                "instance_id": "fake-worker",
                "epoch": 1,
                "ready": true,
                "active_submissions": self.held.load(SeqCst),
                "active_jobs": 0,
            })
        }
    }

    async fn fake_scan(
        State((worker, mut open)): State<FakeWorkerState>,
    ) -> (StatusCode, Json<Value>) {
        let held = worker.held.fetch_add(1, SeqCst) + 1;
        let _held = HeldSubmission(worker.clone());
        worker.max_held.fetch_max(held, SeqCst);
        worker.submissions.fetch_add(1, SeqCst);
        let opened = open.wait_for(|open| *open).await.is_ok();
        assert!(opened, "the test keeps the gate sender alive");
        tokio::time::sleep(SCAN_TIME).await;
        let request_id = format!("rq-{}", Uuid::new_v4().simple());
        (
            StatusCode::ACCEPTED,
            Json(json!({"jobs": [{"request_id": request_id, "source": "input"}]})),
        )
    }

    async fn fake_events() -> &'static str {
        "event: finished\ndata: {\"completion\":{\"state\":\"complete\"}}\n\n"
    }

    async fn fake_status(State((worker, _)): State<FakeWorkerState>) -> Json<Value> {
        worker.status_checks.fetch_add(1, SeqCst);
        Json(worker.status())
    }

    /// As a real worker: the idle fence passes only while no submission is held.
    async fn fake_recover(State((worker, _)): State<FakeWorkerState>) -> (StatusCode, Json<Value>) {
        let status = worker.status();
        let code = if status["active_submissions"] == 0 {
            StatusCode::OK
        } else {
            StatusCode::CONFLICT
        };
        (code, Json(status))
    }

    /// Serves a fake worker on a free local port; every fake shares the test's `open` gate.
    async fn fake_worker(
        name: &str,
        open: &tokio::sync::watch::Receiver<bool>,
    ) -> (Arc<FakeWorker>, WorkerConfig) {
        let worker = Arc::new(FakeWorker::default());
        let app = Router::new()
            .route("/v1/scan", post(fake_scan))
            .route("/v1/scan/:request_id/events", get(fake_events))
            .route("/internal/status", get(fake_status))
            .route("/internal/recover", post(fake_recover))
            .with_state((worker.clone(), open.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = WorkerConfig {
            name: name.into(),
            url: format!("http://{}", listener.local_addr().unwrap()),
        };
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (worker, config)
    }

    /// Polls `done` until it holds; fails after 30 s instead of hanging.
    async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
        tokio::time::timeout(Duration::from_secs(30), async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting until {what}"));
    }

    async fn answered(
        client: tokio::task::JoinHandle<Result<Response, std::convert::Infallible>>,
    ) -> Response {
        tokio::time::timeout(Duration::from_secs(30), client)
            .await
            .expect("a scan must not hang")
            .unwrap()
            .unwrap()
    }

    /// Load through the entrypoint's own routes on three fake workers that take four
    /// submissions each: no worker ever holds more than four, every admitted scan completes,
    /// cancelled clients give back what they held, and a full fleet answers the wait timeout.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn fleet_under_load_bounds_each_worker_and_recovers_from_cancels_and_timeouts() {
        use axum::body::Body;
        use tower::ServiceExt;
        const INFLIGHT: usize = 4;
        const MAX_WAITING: usize = 16;
        const LOAD: usize = 20;

        let (redis, writes, store) = recording_store().await;
        let (gate, open) = tokio::sync::watch::channel(true);
        let mut fleet = Vec::new();
        let mut workers = Vec::new();
        for index in 1..=3 {
            let (fake, config) = fake_worker(&format!("worker-{index}"), &open).await;
            fleet.push(fake);
            workers.push(config);
        }
        let slots = workers.len() * INFLIGHT;
        let admission = slots + MAX_WAITING;
        let pool = WorkerPool::with_capacity(workers, MAX_WAITING, Some(INFLIGHT));
        let state = Arc::new(AppState {
            client: reqwest::Client::new(),
            redis,
            worker_token: String::new(),
            worker_pool: pool.clone(),
            key_hashes: vec![format!("{:x}", Sha256::digest(b"test-key"))],
            retention_secs: 90,
            worker_wait_secs: 0,
        });
        // The monitor admits each worker through its idle fence, as in production.
        pool.spawn_monitor(state.client.clone(), String::new());
        let impatient = router(
            Arc::new(AppState {
                worker_wait_secs: 1,
                ..AppState::clone(&state)
            }),
            default_max_upload_mb(),
        );
        let app = router(state, default_max_upload_mb());
        let scan = |app: &Router, body: Body| {
            let request = Request::builder()
                .uri("/v1/scan")
                .method("POST")
                .header(header::AUTHORIZATION, "Bearer test-key")
                .body(body)
                .unwrap();
            tokio::spawn(app.clone().oneshot(request))
        };
        let document = || Body::from("a long document");
        let held = || {
            fleet
                .iter()
                .map(|fake| fake.held.load(SeqCst))
                .sum::<usize>()
        };
        let status_checks = || {
            fleet
                .iter()
                .map(|fake| fake.status_checks.load(SeqCst))
                .collect::<Vec<_>>()
        };
        let completed = || {
            let writes = writes.lock().unwrap();
            assert!(
                writes.iter().all(|job| job.status != "failed"),
                "no admitted scan may fail"
            );
            writes
                .iter()
                .filter(|job| job.status == "completed")
                .count()
        };
        // Takes and gives back every free admission; call it only while no client arrives.
        let free_admission = || {
            let mut permits = Vec::new();
            while let Ok(permit) = pool.reserve() {
                permits.push(permit);
            }
            permits.len()
        };
        eventually("the monitor admitted every worker", || {
            status_checks().iter().all(|&checks| checks > 0)
        })
        .await;

        // Load: more clients than slots at once; every one is served.
        let clients = (0..LOAD)
            .map(|_| scan(&app, document()))
            .collect::<Vec<_>>();
        for client in clients {
            assert_eq!(answered(client).await.status(), StatusCode::ACCEPTED);
        }
        eventually("every scan completed", || completed() == LOAD).await;
        assert!(
            fleet
                .iter()
                .filter(|fake| fake.submissions.load(SeqCst) > 0)
                .count()
                > 1,
            "the load must spread over more than one worker"
        );
        assert!(
            fleet.iter().any(|fake| fake.max_held.load(SeqCst) > 1),
            "a worker must take several submissions at once"
        );

        // Cancel: with the gate closed, scans hold every slot and four more wait behind them.
        gate.send_replace(false);
        let mut dispatched = (0..slots)
            .map(|_| scan(&app, document()))
            .collect::<Vec<_>>();
        eventually("every slot holds a submission", || held() == slots).await;
        assert!(fleet.iter().all(|fake| fake.held.load(SeqCst) == INFLIGHT));
        let mut queued = Vec::new();
        let mut bodies_read = Vec::new();
        for _ in 0..4 {
            // The body is read after admission, so its first poll shows the scan waits for a slot.
            let (read, body_read) = tokio::sync::oneshot::channel();
            let body = Body::from_stream(futures::stream::once(async move {
                let _ = read.send(());
                Ok::<_, std::io::Error>(Bytes::from_static(b"a long document"))
            }));
            queued.push(scan(&app, body));
            bodies_read.push(body_read);
        }
        for body_read in bodies_read {
            tokio::time::timeout(Duration::from_secs(30), body_read)
                .await
                .expect("a queued scan must be admitted")
                .unwrap();
        }
        // One client goes away while its worker holds the scan, the queued ones while waiting.
        let cancelled = dispatched.remove(0);
        for client in queued.into_iter().chain([cancelled]) {
            client.abort();
            assert!(client.await.is_err_and(|error| error.is_cancelled()));
        }
        assert_eq!(free_admission(), admission - dispatched.len());

        // Timeout: every slot is still busy, so a 1 s wait ends in the wait-timeout answer.
        let response = answered(scan(&impatient, document())).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&body).contains("within 1 seconds"));
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["code"],
            "worker_wait_timeout"
        );
        assert_eq!(free_admission(), admission - dispatched.len());

        // Recovery: the held scans finish, and the worker of the cancelled scan, quarantined
        // since, passes its idle fence and is checked by the monitor again.
        gate.send_replace(true);
        let held_scans = dispatched.len();
        for client in dispatched {
            assert_eq!(answered(client).await.status(), StatusCode::ACCEPTED);
        }
        eventually("the held scans completed", || {
            completed() == LOAD + held_scans
        })
        .await;
        eventually("no worker holds a submission", || held() == 0).await;
        let checked = status_checks();
        eventually("the monitor readmitted every worker", || {
            status_checks()
                .iter()
                .zip(&checked)
                .all(|(now, before)| now > before)
        })
        .await;
        // Every slot is back: the fleet holds as many scans at once as before.
        gate.send_replace(false);
        let refill = (0..slots)
            .map(|_| scan(&app, document()))
            .collect::<Vec<_>>();
        eventually("every slot holds a submission again", || held() == slots).await;
        assert!(fleet.iter().all(|fake| fake.held.load(SeqCst) == INFLIGHT));
        gate.send_replace(true);
        for client in refill {
            assert_eq!(answered(client).await.status(), StatusCode::ACCEPTED);
        }
        eventually("every admitted scan completed", || {
            completed() == LOAD + held_scans + slots
        })
        .await;
        eventually("every admission is given back", || {
            free_admission() == admission
        })
        .await;
        assert!(
            fleet
                .iter()
                .all(|fake| fake.max_held.load(SeqCst) <= INFLIGHT),
            "no worker may hold more than max_inflight_per_worker submissions"
        );
        assert_eq!(
            fleet
                .iter()
                .map(|fake| fake.submissions.load(SeqCst))
                .sum::<usize>(),
            LOAD + 2 * slots,
            "only the cancelled dispatch reached a worker without completing"
        );
        store.abort();
    }

    #[tokio::test]
    async fn redis_disconnect_changes_readiness_and_recovers_job_storage() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        // Minimal RESP peer: terminate the first PING, then serve the reconnect.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut payload = Vec::new();
            for connection_index in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                loop {
                    let mut line = String::new();
                    if stream.read_line(&mut line).await.unwrap() == 0 {
                        break;
                    }
                    let count: usize = line.trim().strip_prefix('*').unwrap().parse().unwrap();
                    let mut args = Vec::new();
                    for _ in 0..count {
                        line.clear();
                        stream.read_line(&mut line).await.unwrap();
                        let len: usize = line.trim().strip_prefix('$').unwrap().parse().unwrap();
                        let mut value = vec![0; len + 2];
                        stream.read_exact(&mut value).await.unwrap();
                        value.truncate(len);
                        args.push(value);
                    }
                    let response = match args[0].as_slice() {
                        b"CLIENT" => b"+OK\r\n".to_vec(),
                        b"PING" if connection_index == 0 => break,
                        b"PING" => b"+PONG\r\n".to_vec(),
                        b"SETEX" => {
                            payload = args[3].clone();
                            b"+OK\r\n".to_vec()
                        }
                        b"GET" => format!(
                            "${}\r\n{}\r\n",
                            payload.len(),
                            String::from_utf8_lossy(&payload)
                        )
                        .into_bytes(),
                        command => panic!("unexpected Redis command: {command:?}"),
                    };
                    stream.get_mut().write_all(&response).await.unwrap();
                }
            }
        });
        let client = redis::Client::open(format!("redis://{address}/")).unwrap();
        let state = Arc::new(AppState {
            client: reqwest::Client::new(),
            redis: client.get_connection_manager().await.unwrap(),
            worker_token: String::new(),
            worker_pool: WorkerPool::healthy_test_pool("http://unused"),
            key_hashes: Vec::new(),
            retention_secs: 90,
            worker_wait_secs: default_worker_wait_secs(),
        });
        let (status, Json(body)) = readyz(State(Arc::clone(&state))).await;
        let not_ready = &protocol_fixture!("readiness.json")["not_ready"];
        assert_eq!(status.as_u16(), not_ready["status"]);
        assert_eq!(&body, &not_ready["body"]);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while readyz(State(Arc::clone(&state))).await.0 != StatusCode::OK {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("Redis connection must recover");
        let job = completed_job(HashMap::new());
        save_job(&state, &job).await.unwrap();
        let restored = load_job(&state, &job.job_id).await.unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(&restored).unwrap(),
            serde_json::to_value(&job).unwrap()
        );
        server.abort();
    }

    #[tokio::test]
    async fn connected_but_silent_redis_bounds_reads_writes_and_initial_connect() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        // Complete the Redis handshake, then keep TCP open without answering
        // actual commands. A healthy socket must not imply a healthy store.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut peers = tokio::task::JoinSet::new();
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                peers.spawn(async move {
                    let mut stream = BufReader::new(stream);
                    loop {
                        let mut line = String::new();
                        if stream.read_line(&mut line).await.unwrap() == 0 {
                            break;
                        }
                        let count: usize = line.trim().strip_prefix('*').unwrap().parse().unwrap();
                        let mut args = Vec::new();
                        for _ in 0..count {
                            line.clear();
                            stream.read_line(&mut line).await.unwrap();
                            let len: usize =
                                line.trim().strip_prefix('$').unwrap().parse().unwrap();
                            let mut value = vec![0; len + 2];
                            stream.read_exact(&mut value).await.unwrap();
                            value.truncate(len);
                            args.push(value);
                        }
                        if args[0].as_slice() == b"CLIENT" {
                            stream.get_mut().write_all(b"+OK\r\n").await.unwrap();
                        }
                    }
                });
            }
        });
        let redis = connect_redis(&format!("redis://{address}/")).await.unwrap();
        let state = Arc::new(AppState {
            client: reqwest::Client::new(),
            redis,
            worker_token: String::new(),
            worker_pool: WorkerPool::healthy_test_pool("http://unused"),
            key_hashes: Vec::new(),
            retention_secs: 90,
            worker_wait_secs: default_worker_wait_secs(),
        });
        let job = completed_job(HashMap::new());
        let began = Instant::now();
        let (saved, loaded, readiness) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(
                save_job(&state, &job),
                load_job(&state, &job.job_id),
                readyz(State(state.clone()))
            )
        })
        .await
        .expect("silent Redis must not retain HTTP or collector tasks");
        assert!(saved.unwrap_err().is_timeout());
        assert!(loaded.err().expect("read must fail").is_timeout());
        assert_eq!(readiness.0, StatusCode::SERVICE_UNAVAILABLE);
        assert!(began.elapsed() < Duration::from_secs(3));
        server.abort();
        let _ = server.await;

        // A peer can also accept TCP but never complete the CLIENT handshake.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut streams = Vec::new();
            loop {
                streams.push(listener.accept().await.unwrap().0);
            }
        });
        let connected = tokio::time::timeout(
            Duration::from_secs(3),
            connect_redis(&format!("redis://{address}/")),
        )
        .await
        .expect("initial Redis handshake/retries must have a deadline");
        assert!(connected.is_err());
        server.abort();
    }

    fn completed_job(categories: HashMap<String, Value>) -> Job {
        Job {
            job_id: "job_test".to_string(),
            owner_key_hash: "owner-hash".to_string(),
            source: "text".to_string(),
            status: "completed".to_string(),
            worker: "ark-api-1".to_string(),
            worker_request_id: "rq-test".to_string(),
            progress: HashMap::new(),
            categories,
            detectors: HashMap::new(),
            completion: Some(json!({"state": "complete"})),
            decision: None,
            timings: JobTimings::default(),
        }
    }

    #[test]
    fn key_hashes_accept_the_worker_formats_and_reject_the_rest() {
        let digest = format!("{:x}", Sha256::digest(b"public-token"));
        let key = |key_hash: String| ApiKey {
            _name: None,
            key_hash,
        };
        assert_eq!(
            key_hashes(vec![
                key(digest.clone()),
                key(format!("sha256:{digest}")),
                key(digest.to_uppercase()),
            ])
            .unwrap(),
            vec![digest.clone(); 3]
        );
        assert!(key_hashes(Vec::new()).is_err());
        assert!(key_hashes(vec![key(digest[1..].to_string())]).is_err());
        assert!(key_hashes(vec![key(format!("sha512:{digest}"))]).is_err());
    }

    /// A wrong key and a job read back answer as the protocol fixtures say.
    #[tokio::test]
    async fn unauthorized_and_public_jobs_match_the_protocol_fixtures() {
        let error = protocol_fixture!("error_body.json");
        let response = unauthorized();
        assert_eq!(response.status().as_u16(), error["status"]);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            error["body"]
        );

        let jobs = protocol_fixture!("jobs.json");
        let mut job = completed_job(HashMap::new());
        job.decision = Some("block".to_string());
        let public = ark_distributed_protocol::public_job(serde_json::to_value(job).unwrap());
        for key in jobs["public"].as_object().unwrap().keys() {
            assert!(public.get(key).is_some(), "public job without {key}");
        }
        assert!(public.get("owner_key_hash").is_none());
    }

    #[test]
    fn job_access_requires_its_creating_key() {
        let mut job = completed_job(HashMap::new());
        assert!(job_owned_by(&job, "owner-hash"));
        assert!(!job_owned_by(&job, "other-hash"));
        job.owner_key_hash.clear();
        assert!(!job_owned_by(&job, ""));
    }

    #[test]
    fn job_response_lists_all_reported_detector_models() {
        let mut job = completed_job(HashMap::new());
        job.record_detector("dlp", "native:dlp");
        job.record_detector("dlp", "native:secret_transfer");
        let response = serde_json::to_value(job).unwrap();
        assert_eq!(
            response["detectors"]["dlp"],
            json!(["native:dlp", "native:secret_transfer"])
        );
    }

    #[test]
    fn completed_job_response_contains_layer_decision_evidence() {
        let result = compact_result(&json!({
            "category": "threat",
            "class_name": "malicious",
            "confidence": 0.98,
            "level": "L3",
            "model": "unified-multitask-model-augmented-v3",
            "decision": {"recommendation": {"accepted": true}},
            "layers": [
                {"details": {"decision_evidence": {
                    "stage": "l3",
                    "decisive_chunks": [{"chunk_id": 3, "span": {"start": 120, "end": 180}}]
                }}},
                {"details": {"decision_evidence": null}}
            ]
        }));
        let mut categories = HashMap::new();
        categories.insert("threat".to_string(), result);
        let job = completed_job(categories);

        let response = serde_json::to_value(job).unwrap();

        assert_eq!(
            response["categories"]["threat"]["decision_evidence"]["decisive_chunks"][0]["chunk_id"],
            3
        );
    }

    #[test]
    fn compact_result_accepts_top_level_decision_evidence() {
        let result = compact_result(&json!({
            "category": "pii",
            "decision_evidence": {"contributors": [{"chunk_id": 3}]}
        }));

        assert_eq!(
            result["decision_evidence"]["contributors"][0]["chunk_id"],
            3
        );
    }

    #[test]
    fn compact_result_preserves_dynamic_pii_evidence_spans() {
        let result = compact_result(&json!({
            "category": "dynamic-pii",
            "class_name": "entities",
            "confidence": 0.98,
            "evidence_spans": [{
                "label": "person",
                "text": "Thomas Müller",
                "score": 0.98,
                "start_byte": 0,
                "end_byte": 14,
                "start_char": 0,
                "end_char": 13
            }]
        }));

        assert_eq!(result["evidence_spans"][0]["label"], "person");
        assert_eq!(result["evidence_spans"][0]["text"], "Thomas Müller");
        assert_eq!(result["evidence_spans"][0]["start_byte"], 0);
        assert_eq!(result["evidence_spans"][0]["end_byte"], 14);
    }

    #[test]
    fn compact_result_exposes_l2_decision_candidate_chunk_evidence() {
        let result = compact_result(&json!({
            "category": "injection",
            "decision": {
                "decision_candidate": {
                    "chunk_evidence": {
                        "stage": "union",
                        "decisive_chunks": [{
                            "chunk_id": 3,
                            "span": {"start": 3870, "end": 4002}
                        }]
                    }
                }
            }
        }));

        assert_eq!(
            result["decision_evidence"]["decisive_chunks"][0]["chunk_id"],
            3
        );
    }

    #[test]
    fn compact_result_derives_evidence_from_raw_l2_chunk_outputs() {
        let result = compact_result(&json!({
            "category": "injection",
            "class_name": "attack",
            "layers": [{"details": {"l2_chunk_outputs": [
                {"class_name": "benign", "confidence": 0.99, "span": {"start": 0, "end": 100}},
                {"class_name": "attack", "confidence": 0.997, "span": {"start": 100, "end": 200}}
            ]}}]
        }));

        assert_eq!(result["decision_evidence"]["stage"], "l2");
        assert_eq!(
            result["decision_evidence"]["decisive_chunks"][0]["chunk_id"],
            1
        );
    }

    #[test]
    fn final_decision_is_allow_block_or_review() {
        let mut safe_categories = HashMap::new();
        safe_categories.insert(
            "injection".to_string(),
            json!({"class_name": "benign", "accepted": false}),
        );
        assert_eq!(final_decision(&completed_job(safe_categories)), "allow");

        let mut risky_categories = HashMap::new();
        risky_categories.insert(
            "threat".to_string(),
            json!({"class_name": "malicious", "accepted": true}),
        );
        assert_eq!(final_decision(&completed_job(risky_categories)), "block");

        // An L1 detection at a lowered cut keeps the class `safe`; the cascade answer still blocks.
        let mut cascade_categories = HashMap::new();
        cascade_categories.insert(
            "injection".to_string(),
            json!({"class_name": "safe", "accepted": false,
                "module_decision": {"outcome": "detected", "decided_by": "l1_model"}}),
        );
        assert_eq!(final_decision(&completed_job(cascade_categories)), "block");

        let mut running = completed_job(HashMap::new());
        running.completion = None;
        assert_eq!(final_decision(&running), "review");
    }

    /// Regression: the entrypoint decided a degraded job `review` even when Core had
    /// detected a category, while the coordinator blocked the same answers. Both read
    /// Core's answers with one rule now: a finding blocks; partial coverage never allows.
    #[test]
    fn a_degraded_job_with_a_core_finding_blocks_as_in_the_coordinator() {
        let mut categories = HashMap::new();
        categories.insert(
            "injection".to_string(),
            json!({"class_name": "safe", "accepted": false,
                "module_decision": {"outcome": "detected", "decided_by": "heuristic"}}),
        );
        let mut job = completed_job(categories);
        job.completion = Some(json!({"state": "degraded"}));
        assert_eq!(final_decision(&job), "block");
    }
}
