// SPDX-License-Identifier: AGPL-3.0-only
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use ark_distributed_protocol::{
    api_error, require_dynamic_pii_category, ErrorCode, RequestScanConfig,
};
use axum::{
    body::Bytes,
    extract::{Multipart, Path, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use patronus_ark_core::{
    cascade::limit_gate_keys, detectors::tool::Json as OrderedJson, secret_file::read_secret_file,
    ScanCeiling, SecurityCategory,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{
    config::{CoordinatorApiKey, CoordinatorConfig},
    cube::orchestrator::CubeOrchestrator,
    store::JobStore,
};

#[derive(Clone)]
pub struct AppState {
    config: Arc<CoordinatorConfig>,
    orchestrator: Arc<CubeOrchestrator>,
    store: JobStore,
    admission: Arc<Semaphore>,
    admission_capacity: usize,
    active: Arc<ActiveScans>,
}

#[derive(Default)]
struct ActiveScans {
    count: AtomicUsize,
    idle: tokio::sync::Notify,
}

struct ActiveGuard(Arc<ActiveScans>);

/// The authenticated key of a scan request: its hash owns the jobs, its
/// index points into `auth.keys`.
#[derive(Clone)]
struct JobOwner {
    key_hash: String,
    key: usize,
}

enum ParentPermit {
    Upload { _permit: Arc<OwnedSemaphorePermit> },
    Reserved { _permit: OwnedSemaphorePermit },
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        if self.0.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

impl AppState {
    pub async fn connect(config: CoordinatorConfig) -> Result<Self, Box<dyn std::error::Error>> {
        config.validate()?;
        let redis_url = read_secret_file("fleet.redis_url_file", &config.fleet.redis_url_file)?;
        let cube_token = read_secret_file("fleet.cube_token_file", &config.fleet.cube_token_file)?;
        let active_ttl_secs = config
            .fleet
            .parent_deadline_ms
            .div_ceil(1_000)
            .saturating_add(60)
            .max(config.fleet.retention_secs);
        let store = JobStore::connect(
            &redis_url,
            config.fleet.redis_prefix.clone(),
            config.fleet.retention_secs,
            active_ttl_secs,
        )
        .await
        .map_err(|_| "cannot connect to Redis job store")?;
        let orchestrator = CubeOrchestrator::new(
            config.fleet.cubes.clone(),
            cube_token,
            config.fleet.chunk_bytes,
            config.fleet.chunks_per_batch,
            Duration::from_millis(config.fleet.parent_deadline_ms),
        )?;
        let admission_capacity = config
            .fleet
            .cubes
            .iter()
            .try_fold(config.fleet.max_waiting_requests, |total, cube| {
                total.checked_add(cube.max_in_flight)
            })
            .ok_or("coordinator admission capacity overflow")?;
        Ok(Self {
            admission: Arc::new(Semaphore::new(admission_capacity)),
            admission_capacity,
            config: Arc::new(config),
            orchestrator: Arc::new(orchestrator),
            store,
            active: Arc::new(ActiveScans::default()),
        })
    }

    pub async fn wait_for_idle(&self) {
        loop {
            let idle = self.active.idle.notified();
            if self.active.count.load(Ordering::Acquire) == 0 {
                return;
            }
            idle.await;
        }
    }

    fn begin_scan(&self) -> ActiveGuard {
        self.active.count.fetch_add(1, Ordering::AcqRel);
        ActiveGuard(Arc::clone(&self.active))
    }
}

pub fn router(state: AppState) -> Router {
    let limit = state
        .config
        .server
        .max_upload_mb
        .saturating_mul(1024 * 1024);
    Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route("/readyz", get(ready))
        .route(
            "/v1/scan",
            post(submit_scan).layer(middleware::from_fn_with_state(state.clone(), admit_scan)),
        )
        .route(
            "/v1/scan/sync",
            post(submit_scan_sync).layer(middleware::from_fn_with_state(state.clone(), admit_scan)),
        )
        .route("/v1/scan/:job_id", get(get_scan))
        .route(
            "/v1/shell/verdict",
            post(shell_verdict).layer(middleware::from_fn_with_state(state.clone(), admit_scan)),
        )
        .route(
            "/v1/tool/verdict",
            post(tool_verdict).layer(middleware::from_fn_with_state(state.clone(), admit_scan)),
        )
        .layer(axum::extract::DefaultBodyLimit::max(limit))
        .with_state(state)
}

async fn ready(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    ark_distributed_protocol::readiness(
        state.store.ready().await && state.orchestrator.ready().await,
    )
}

async fn admit_scan(
    State(state): State<AppState>,
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    let Some(owner) = authenticated(&state, request.headers()) else {
        return api_error(
            StatusCode::UNAUTHORIZED,
            ErrorCode::Unauthorized,
            "invalid api key",
        );
    };
    if !state.store.ready().await {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::JobStoreUnavailable,
            "job store unavailable",
        );
    }
    let Ok(permit) = state.admission.clone().try_acquire_owned() else {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            ErrorCode::QueueFull,
            "worker queue full",
        );
    };
    request.extensions_mut().insert(Arc::new(permit));
    request.extensions_mut().insert(owner);
    next.run(request).await
}

/// Parse the multipart inputs and resolve the request `config` against the
/// key, as a worker does; shared by the async and the sync route.
async fn parse_scan_request(
    state: &AppState,
    key: &CoordinatorApiKey,
    mut multipart: Multipart,
) -> Result<(Vec<(String, Arc<str>)>, Option<Value>), Box<Response>> {
    let mut inputs = Vec::new();
    let mut request_config = None;
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => break,
            Err(_) => {
                return Err(Box::new(api_error(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::InvalidMultipart,
                    "invalid multipart body",
                )))
            }
        };
        let name = field.name().unwrap_or_default().to_owned();
        let filename = field.file_name().map(str::to_owned);
        let bytes = match field.bytes().await {
            Ok(bytes) => bytes,
            Err(_) => {
                return Err(Box::new(api_error(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::InvalidMultipart,
                    "invalid multipart field",
                )))
            }
        };
        if name == "config" && filename.is_none() {
            if request_config.is_some() {
                return Err(Box::new(api_error(
                    StatusCode::BAD_REQUEST,
                    ErrorCode::DuplicateConfig,
                    "duplicate config field",
                )));
            }
            match serde_json::from_slice::<Value>(&bytes) {
                Ok(value) => request_config = Some(value),
                Err(error) => {
                    return Err(Box::new(api_error(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        ErrorCode::InvalidConfig,
                        format!("invalid config JSON: {error}"),
                    )))
                }
            }
            continue;
        }
        let text = match String::from_utf8(bytes.to_vec()) {
            Ok(text) => text,
            Err(_) => {
                return Err(Box::new(api_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    ErrorCode::InvalidUtf8,
                    "input is not UTF-8",
                )))
            }
        };
        if !text.trim().is_empty() {
            if inputs.len() == state.admission_capacity {
                return Err(Box::new(api_error(
                    StatusCode::TOO_MANY_REQUESTS,
                    ErrorCode::AdmissionCapacityExceeded,
                    "worker queue full",
                )));
            }
            inputs.push((filename.unwrap_or(name), Arc::<str>::from(text)));
        }
    }
    if inputs.is_empty() {
        return Err(Box::new(api_error(
            StatusCode::BAD_REQUEST,
            ErrorCode::EmptyInput,
            "no non-empty text or file input",
        )));
    }
    let request_config =
        resolve_request_config(&state.config, key, request_config).map_err(|error| {
            Box::new(api_error(
                StatusCode::UNPROCESSABLE_ENTITY,
                ErrorCode::InvalidConfig,
                error,
            ))
        })?;
    Ok((inputs, request_config))
}

/// The `config` forwarded to the cubes: the request's, checked with the
/// shared [`RequestScanConfig`], with the key's categories and gates filled
/// in where the request names none. The key's gates are also a ceiling on the
/// request's ([`limit_gate_keys`]): a level, rule or model the key turns off
/// stays off. A category outside `fleet.categories`
/// or the key's `allowed_categories` is refused, as on a worker. The key's
/// ceiling ([`ScanCeiling`]), lowered by the request's `max_level` and
/// `l3_categories`, goes to the cubes as the request's `max_level` and
/// `l3_categories`. Without a request config and without key defaults or
/// ceiling, nothing is forwarded and the cubes choose.
pub fn resolve_request_config(
    config: &CoordinatorConfig,
    key: &CoordinatorApiKey,
    request: Option<Value>,
) -> Result<Option<Value>, String> {
    let defaults = key
        .default_categories
        .as_ref()
        .or(key.allowed_categories.as_ref());
    if request.is_none()
        && defaults.is_none()
        && key.gates.is_none()
        && key.ceiling == ScanCeiling::default()
    {
        return Ok(None);
    }
    let mut value = request.unwrap_or_else(|| json!({}));
    let parsed = serde_json::from_value::<RequestScanConfig>(value.clone())
        .map_err(|error| format!("invalid config JSON: {error}"))?;
    parsed.validate()?;
    if let Some(categories) = parsed.categories.as_ref().or(defaults) {
        for category in categories {
            if !config.fleet.categories.contains(category) {
                return Err(format!(
                    "category '{}' is not configured on this ARK coordinator",
                    category.as_str()
                ));
            }
            if key
                .allowed_categories
                .as_ref()
                .is_some_and(|allowed| !allowed.contains(category))
            {
                return Err(format!(
                    "category '{}' is not permitted for this API key",
                    category.as_str()
                ));
            }
        }
        if parsed.dynamic_pii.is_some() {
            require_dynamic_pii_category(categories)?;
        }
        value["categories"] = categories
            .iter()
            .map(|category| category.as_str())
            .collect();
    }
    if let Some(gates) = &key.gates {
        value["gates"] = Value::Object(key_limited_gates(gates, parsed.gates));
    }
    let mut ceiling = key.ceiling.clone();
    ceiling.l3_categories.limit(&parsed.l3_categories.into());
    if let Some(max_level) = [parsed.max_level, ceiling.max_level]
        .into_iter()
        .flatten()
        .min()
    {
        value["max_level"] = json!(max_level);
    }
    if let Some(l3_categories) = ceiling.l3_categories.categories() {
        value["l3_categories"] = l3_categories
            .iter()
            .map(|category| category.as_str())
            .collect();
    }
    Ok(Some(value))
}

async fn submit_scan(
    State(state): State<AppState>,
    Extension(permit): Extension<Arc<OwnedSemaphorePermit>>,
    Extension(owner): Extension<JobOwner>,
    multipart: Multipart,
) -> Response {
    let (inputs, request_config) =
        match parse_scan_request(&state, &state.config.auth.keys[owner.key], multipart).await {
            Ok(parsed) => parsed,
            Err(response) => return *response,
        };
    let owner = owner.key_hash;
    let permits = match reserve_parent_permits(Arc::clone(&state.admission), permit, inputs.len()) {
        Ok(permits) => permits,
        Err(()) => {
            return api_error(
                StatusCode::TOO_MANY_REQUESTS,
                ErrorCode::QueueFull,
                "worker queue full",
            )
        }
    };

    let jobs = inputs
        .iter()
        .map(|(source, _)| initial_job(new_job_id(), source, &owner))
        .collect::<Vec<_>>();
    if state.store.save_many(&jobs).await.is_err() {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::JobStoreUnavailable,
            "job store unavailable",
        );
    }

    let response_jobs = jobs
        .iter()
        .map(|job| {
            let id = job["job_id"].as_str().expect("initial job has an id");
            ark_distributed_protocol::submitted_job(id, job["source"].clone())
        })
        .collect::<Vec<_>>();
    for (((source, text), job), task_permit) in inputs.into_iter().zip(jobs).zip(permits) {
        let task_state = state.clone();
        let task_config = request_config.clone();
        let owner = owner.clone();
        let id = job["job_id"]
            .as_str()
            .expect("initial job has an id")
            .to_owned();
        let guard = task_state.begin_scan();
        tokio::spawn(async move {
            let _permit = task_permit;
            let _active = guard;
            let scan = {
                let state = task_state.clone();
                let id = id.clone();
                tokio::spawn(async move {
                    state
                        .orchestrator
                        .scan(&id, &source, text, task_config)
                        .await
                })
                .await
            };
            let mut completed = match scan {
                Ok(outcome) => {
                    tracing::info!(job_id = %id, metrics = %outcome.metrics, "coordinator scan finished");
                    outcome.job
                }
                Err(_) => failed_job(job),
            };
            completed["owner_key_hash"] = json!(owner);
            if task_state.store.save(&completed).await.is_err() {
                tracing::error!(job_id = %id, "failed to persist terminal coordinator job");
            }
        });
    }
    (StatusCode::ACCEPTED, Json(json!({"jobs": response_jobs}))).into_response()
}

/// Scan every input over the cubes and hold the request until all are done:
/// the worker's `/v1/scan/sync` answer, one job per input, each merged over
/// its chunks (see [`sync_job`]).
async fn submit_scan_sync(
    State(state): State<AppState>,
    Extension(permit): Extension<Arc<OwnedSemaphorePermit>>,
    Extension(owner): Extension<JobOwner>,
    multipart: Multipart,
) -> Response {
    let started = std::time::Instant::now();
    let (inputs, request_config) =
        match parse_scan_request(&state, &state.config.auth.keys[owner.key], multipart).await {
            Ok(parsed) => parsed,
            Err(response) => return *response,
        };
    let permits = match reserve_parent_permits(Arc::clone(&state.admission), permit, inputs.len()) {
        Ok(permits) => permits,
        Err(()) => {
            return api_error(
                StatusCode::TOO_MANY_REQUESTS,
                ErrorCode::QueueFull,
                "worker queue full",
            )
        }
    };
    // Each scan runs in its own task, as on the async route: a client that
    // disconnects does not cut a scan short, and its slots stay held until
    // the scan ends.
    let scans = inputs
        .into_iter()
        .zip(permits)
        .map(|((source, text), task_permit)| {
            let state = state.clone();
            let config = request_config.clone();
            let guard = state.begin_scan();
            tokio::spawn(async move {
                let _permit = task_permit;
                let _active = guard;
                let id = new_job_id();
                let input_bytes = text.len();
                let outcome = state.orchestrator.scan(&id, &source, text, config).await;
                tracing::info!(job_id = %id, metrics = %outcome.metrics, "coordinator sync scan finished");
                sync_job(outcome.job, input_bytes)
            })
        })
        .collect::<Vec<_>>();
    let mut jobs = Vec::with_capacity(scans.len());
    for scan in futures::future::join_all(scans).await {
        match scan {
            Ok(job) => jobs.push(job),
            Err(_) => {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ErrorCode::Internal,
                    "coordinator scan task failed",
                )
            }
        }
    }
    (
        StatusCode::OK,
        Json(json!({
            "jobs": jobs,
            "total_ms": started.elapsed().as_secs_f64() * 1_000.0,
        })),
    )
        .into_response()
}

/// The gates a request goes to the cubes with under a key with `key_gates`:
/// the request's own, with what the key's turn off kept off, else the key's.
fn key_limited_gates(
    key_gates: &serde_json::Map<String, Value>,
    request: Option<serde_json::Map<String, Value>>,
) -> serde_json::Map<String, Value> {
    match request {
        Some(mut keys) => {
            limit_gate_keys(&mut keys, key_gates);
            keys
        }
        None => key_gates.clone(),
    }
}

/// A verdict `body` with its `gates` limited by the key's ([`key_limited_gates`]),
/// the rest kept in document order (Husky reads a call's keys in order).
/// `None` for a body that is not a JSON object or whose `gates` is no object:
/// it goes on unchanged and the worker refuses it.
fn verdict_with_key_gates(
    body: &[u8],
    key_gates: &serde_json::Map<String, Value>,
) -> Option<Bytes> {
    let Ok(OrderedJson::Object(mut pairs)) = serde_json::from_slice::<OrderedJson>(body) else {
        return None;
    };
    let request = match pairs.iter().position(|(key, _)| key == "gates") {
        Some(index) => match pairs.remove(index).1 {
            OrderedJson::Null => None,
            gates @ OrderedJson::Object(_) => match gates.to_value() {
                Value::Object(gates) => Some(gates),
                _ => return None,
            },
            _ => return None,
        },
        None => None,
    };
    let gates = Value::Object(key_limited_gates(key_gates, request));
    pairs.push(("gates".into(), OrderedJson::from(&gates)));
    Some(Bytes::from(OrderedJson::Object(pairs).to_text()))
}

/// Cat's verdict on one shell command, answered by a cube.
async fn shell_verdict(
    State(state): State<AppState>,
    Extension(_permit): Extension<Arc<OwnedSemaphorePermit>>,
    Extension(owner): Extension<JobOwner>,
    body: Bytes,
) -> Response {
    forward_verdict(
        &state,
        &owner,
        SecurityCategory::ShellCommand,
        "/v1/shell/verdict",
        body,
    )
    .await
}

/// Husky's assessment of one tool call, answered by a cube.
async fn tool_verdict(
    State(state): State<AppState>,
    Extension(_permit): Extension<Arc<OwnedSemaphorePermit>>,
    Extension(owner): Extension<JobOwner>,
    body: Bytes,
) -> Response {
    forward_verdict(
        &state,
        &owner,
        SecurityCategory::ToolCall,
        "/v1/tool/verdict",
        body,
    )
    .await
}

/// A verdict request goes whole to one cube (no chunking) when the fleet
/// runs `category` and the key may use it; the cube's answer comes back as
/// it is.
async fn forward_verdict(
    state: &AppState,
    owner: &JobOwner,
    category: SecurityCategory,
    path: &str,
    body: Bytes,
) -> Response {
    if !state.config.fleet.categories.contains(&category) {
        return api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::NotConfigured,
            format!(
                "category '{}' is not configured on this ARK coordinator",
                category.as_str()
            ),
        );
    }
    let key = &state.config.auth.keys[owner.key];
    if key
        .allowed_categories
        .as_ref()
        .is_some_and(|allowed| !allowed.contains(&category))
    {
        return api_error(
            StatusCode::FORBIDDEN,
            ErrorCode::Forbidden,
            format!(
                "category '{}' is not permitted for this API key",
                category.as_str()
            ),
        );
    }
    // The key's gates go with the request, as on the scan routes.
    let body = key
        .gates
        .as_ref()
        .and_then(|gates| verdict_with_key_gates(&body, gates))
        .unwrap_or(body);
    let _active = state.begin_scan();
    match state.orchestrator.verdict(path, body).await {
        Ok((status, body)) => {
            (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
        }
        Err(error) => api_error(StatusCode::BAD_GATEWAY, ErrorCode::WorkerUnavailable, error),
    }
}

/// One job of a `/v1/scan/sync` answer in the worker's shape, from a
/// coordinator job merged over its chunks: each merged category result
/// becomes a `results` entry under the job's id (`job_id`, also under the
/// worker's name `request_id`), the cascade's `module_decision`s move into the
/// `decision` list (one per module), `wolf` is the Wolf answer found in the
/// results' layers, as the worker's report takes it, and `routing` is the
/// job's, when routing is on.
fn sync_job(job: Value, input_bytes: usize) -> Value {
    let id = job["job_id"].clone();
    let mut decisions = Vec::<Value>::new();
    let results = match job.get("categories") {
        Some(Value::Object(categories)) => categories
            .iter()
            .filter_map(|(category, result)| {
                let mut result = result.as_object()?.clone();
                if let Some(decision) = result
                    .remove("module_decision")
                    .filter(|decision| !decision.is_null())
                {
                    if !decisions
                        .iter()
                        .any(|known| known.get("module") == decision.get("module"))
                    {
                        decisions.push(decision);
                    }
                }
                result.insert("request_id".into(), id.clone());
                result.insert("category".into(), json!(category));
                Some(Value::Object(result))
            })
            .collect::<Vec<_>>(),
        _ => Vec::new(),
    };
    let wolf = results
        .iter()
        .filter_map(|result| result.get("layers").and_then(Value::as_array))
        .flatten()
        .find_map(|layer| layer.pointer("/details/wolf"))
        .cloned()
        .unwrap_or(Value::Null);
    let mut sync = json!({
        "job_id": id,
        "request_id": id,
        "source": job["source"],
        "input_bytes": input_bytes,
        "results": results,
        "wolf": wolf,
        "decision": decisions,
        "completion": job["completion"],
    });
    if let Some(routing) = job.get("routing").filter(|routing| !routing.is_null()) {
        sync["routing"] = routing.clone();
    }
    sync
}

fn reserve_parent_permits(
    admission: Arc<Semaphore>,
    upload_permit: Arc<OwnedSemaphorePermit>,
    parent_count: usize,
) -> Result<Vec<ParentPermit>, ()> {
    debug_assert!(parent_count > 0);
    let additional_count = u32::try_from(parent_count - 1).map_err(|_| ())?;
    let mut additional = admission
        .try_acquire_many_owned(additional_count)
        .map_err(|_| ())?;
    let mut permits = Vec::with_capacity(parent_count);
    permits.push(ParentPermit::Upload {
        _permit: upload_permit,
    });
    for _ in 1..parent_count {
        permits.push(ParentPermit::Reserved {
            _permit: additional
                .split(1)
                .expect("bulk reservation contains one permit per parent"),
        });
    }
    Ok(permits)
}

async fn get_scan(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Response {
    let Some(JobOwner {
        key_hash: owner, ..
    }) = authenticated(&state, &headers)
    else {
        return api_error(
            StatusCode::UNAUTHORIZED,
            ErrorCode::Unauthorized,
            "invalid api key",
        );
    };
    if !valid_job_id(&job_id) {
        return api_error(
            StatusCode::NOT_FOUND,
            ErrorCode::NotFound,
            "unknown or expired job_id",
        );
    }
    match state.store.load(&job_id).await {
        Ok(Some(job))
            if job.get("owner_key_hash").and_then(Value::as_str) == Some(owner.as_str()) =>
        {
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

fn authenticated(state: &AppState, headers: &HeaderMap) -> Option<JobOwner> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))?;
    let digest = format!("{:x}", Sha256::digest(token.as_bytes()));
    state
        .config
        .auth
        .keys
        .iter()
        .enumerate()
        .find_map(|(index, key)| {
            bool::from(key.key_hash.as_bytes().ct_eq(digest.as_bytes())).then(|| JobOwner {
                key_hash: digest.clone(),
                key: index,
            })
        })
}

fn new_job_id() -> String {
    format!("job_{}", uuid::Uuid::new_v4().simple())
}

fn valid_job_id(id: &str) -> bool {
    id.starts_with("job_")
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn initial_job(id: String, source: &str, owner: &str) -> Value {
    json!({
        "job_id": id,
        "owner_key_hash": owner,
        "source": source,
        "status": "running",
        "worker": "coordinator",
        "worker_request_id": id,
        "progress": {},
        "categories": {},
        "timings": {
            "queue_wait_ms": 0.0,
            "worker_submit_ms": 0.0,
            "worker_ms": null,
            "total_ms": null,
            "l2_ms": null,
            "l2_cache_hit": null
        }
    })
}

fn failed_job(mut job: Value) -> Value {
    job["status"] = json!("failed");
    job["completion"] = json!({"state":"failed","failures":[{
        "stage":"coordinator",
        "kind":"internal_error",
        "message":"Coordinator scan task failed",
        "retryable":true
    }]});
    job["decision"] = json!("review");
    job
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{to_bytes, Body, Bytes},
        http::Request,
    };
    use patronus_ark_core::{cascade::SecurityLevel, SecurityCategory};
    use std::{
        collections::HashMap,
        sync::{
            atomic::{AtomicBool, AtomicUsize},
            Mutex,
        },
    };
    use tower::ServiceExt;

    /// A golden fixture of the protocol crate; ark-api's worker and entrypoint read it too.
    macro_rules! protocol_fixture {
        ($name:literal) => {
            serde_json::from_str::<Value>(include_str!(concat!(
                "../../ark-distributed-protocol/tests/fixtures/",
                $name
            )))
            .unwrap()
        };
    }

    async fn redis_fixture() -> (JobStore, Arc<AtomicUsize>) {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let writes = Arc::new(AtomicUsize::new(0));
        let recorded = writes.clone();
        let values = Arc::new(Mutex::new(HashMap::<Vec<u8>, Vec<u8>>::new()));
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let recorded = recorded.clone();
                let values = values.clone();
                tokio::spawn(async move {
                    let mut io = BufReader::new(stream);
                    let mut transaction = None::<Vec<Vec<Vec<u8>>>>;
                    loop {
                        let mut line = String::new();
                        if io.read_line(&mut line).await.unwrap_or(0) == 0 {
                            break;
                        }
                        let count: usize = line.trim().strip_prefix('*').unwrap().parse().unwrap();
                        let mut args = Vec::new();
                        for _ in 0..count {
                            line.clear();
                            io.read_line(&mut line).await.unwrap();
                            let len: usize =
                                line.trim().strip_prefix('$').unwrap().parse().unwrap();
                            let mut value = vec![0; len + 2];
                            io.read_exact(&mut value).await.unwrap();
                            value.truncate(len);
                            args.push(value);
                        }
                        let response = match args[0].as_slice() {
                            b"CLIENT" => "+OK\r\n".to_owned(),
                            b"PING" => "+PONG\r\n".to_owned(),
                            b"MULTI" => {
                                transaction = Some(Vec::new());
                                "+OK\r\n".to_owned()
                            }
                            b"SET" if transaction.is_some() => {
                                transaction.as_mut().unwrap().push(args);
                                "+QUEUED\r\n".to_owned()
                            }
                            b"EXEC" => {
                                let commands = transaction.take().unwrap();
                                let mut response = format!("*{}\r\n", commands.len());
                                for command in commands {
                                    values
                                        .lock()
                                        .unwrap()
                                        .insert(command[1].clone(), command[2].clone());
                                    recorded.fetch_add(1, Ordering::SeqCst);
                                    response.push_str("+OK\r\n");
                                }
                                response
                            }
                            b"GET" => match values.lock().unwrap().get(&args[1]).cloned() {
                                Some(value) => {
                                    let mut response = format!("${}\r\n", value.len()).into_bytes();
                                    response.extend_from_slice(&value);
                                    response.extend_from_slice(b"\r\n");
                                    String::from_utf8(response).unwrap()
                                }
                                None => "$-1\r\n".to_owned(),
                            },
                            command => {
                                panic!(
                                    "unexpected Redis command: {}",
                                    String::from_utf8_lossy(command)
                                )
                            }
                        };
                        if io.get_mut().write_all(response.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let store = JobStore::connect(&format!("redis://{address}/"), "test:".into(), 900, 1200)
            .await
            .unwrap();
        (store, writes)
    }

    fn api_key(token: &str) -> CoordinatorApiKey {
        CoordinatorApiKey {
            key_hash: format!("{:x}", Sha256::digest(token.as_bytes())),
            allowed_categories: None,
            default_categories: None,
            gates: None,
            ceiling: ScanCeiling::default(),
        }
    }

    async fn service_fixture(
        capacity: usize,
    ) -> (
        AppState,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        Arc<AtomicBool>,
        Arc<Mutex<Vec<String>>>,
    ) {
        use crate::config::{CoordinatorAuthConfig, Cube, FleetConfig, ServerConfig};

        let cube_posts = Arc::new(AtomicUsize::new(0));
        let posted = cube_posts.clone();
        let cube_bodies = Arc::new(Mutex::new(Vec::new()));
        let bodies = cube_bodies.clone();
        let cube_release = Arc::new(AtomicBool::new(false));
        let released = cube_release.clone();
        let cube_app = Router::new()
            .route("/readyz", get(|| async { StatusCode::OK }))
            .route(
                "/v1/scan",
                post(move |body: Bytes| {
                    let request = posted.fetch_add(1, Ordering::SeqCst);
                    let body = String::from_utf8(body.to_vec()).unwrap();
                    bodies.lock().unwrap().push(body.clone());
                    async move {
                        let jobs = (0..body.matches("filename=").count())
                            .map(|index| {
                                let id = format!("job_cube_{request}_{index}");
                                json!({
                                    "job_id": id,
                                    "source": format!("chunk-{index}.txt"),
                                    "status_url": format!("/v1/scan/{id}")
                                })
                            })
                            .collect::<Vec<_>>();
                        (StatusCode::ACCEPTED, Json(json!({"jobs": jobs})))
                    }
                }),
            )
            .route(
                "/v1/scan/:job_id",
                get(move |Path(job_id): Path<String>| {
                    let complete = released.load(Ordering::SeqCst);
                    async move {
                        if !complete {
                            return Json(json!({"job_id": job_id, "status": "running"}));
                        }
                        Json(json!({
                            "job_id": job_id,
                            "source": "chunk.txt",
                            "status": "completed",
                            "worker": "cube-worker",
                            "worker_request_id": "cube-request",
                            "progress": {},
                            "categories": {
                                "threat": {
                                    "accepted": false,
                                    "class_name": "safe",
                                    "confidence": 0.99
                                },
                                "injection": {
                                    "category": "injection",
                                    "accepted": false,
                                    "class_name": "benign",
                                    "confidence": 0.97,
                                    "level": "L3",
                                    "layers": [{"level": "L3", "layer_type": "wolf",
                                        "details": {"wolf": {"attack_probability": 0.03}}}],
                                    "label_scores": [],
                                    "evidence_spans": [],
                                    "module_decision": {"module": "injection",
                                        "outcome": "clear", "decided_by": "l3"}
                                }
                            },
                            "completion": {"state": "complete"},
                            "decision": "allow",
                            "timings": {
                                "queue_wait_ms": 0.0,
                                "worker_submit_ms": 0.0,
                                "worker_ms": 1.0,
                                "total_ms": 1.0,
                                "l2_ms": 0.0,
                                "l2_cache_hit": false
                            }
                        }))
                    }
                }),
            );
        // A verdict comes back with the route, the bearer and the body the cube got.
        let echo = |uri: axum::http::Uri, headers: HeaderMap, body: Bytes| async move {
            Json(json!({
                "path": uri.path(),
                "auth": headers[header::AUTHORIZATION].to_str().unwrap(),
                "body": String::from_utf8(body.to_vec()).unwrap(),
            }))
        };
        let cube_app = cube_app
            .route("/v1/shell/verdict", post(echo))
            .route("/v1/tool/verdict", post(echo));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cube_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, cube_app).await.unwrap() });
        let cube = Cube {
            name: "cube".into(),
            url: cube_url,
            max_in_flight: 3,
        };
        let (store, redis_writes) = redis_fixture().await;
        let config = CoordinatorConfig {
            server: ServerConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                max_upload_mb: 1,
            },
            auth: CoordinatorAuthConfig {
                keys: vec![api_key("test-key")],
            },
            fleet: FleetConfig {
                categories: vec![SecurityCategory::Injection, SecurityCategory::Dlp],
                redis_url_file: "unused".into(),
                cube_token_file: "unused".into(),
                cubes: vec![cube.clone()],
                redis_prefix: "test:".into(),
                retention_secs: 900,
                max_waiting_requests: 0,
                chunk_bytes: 4096,
                chunks_per_batch: 4,
                parent_deadline_ms: 1000,
            },
        };
        let state = AppState {
            config: Arc::new(config),
            orchestrator: Arc::new(
                CubeOrchestrator::new(
                    vec![cube],
                    "cube-key".into(),
                    4096,
                    4,
                    Duration::from_secs(1),
                )
                .unwrap(),
            ),
            store,
            admission: Arc::new(Semaphore::new(capacity)),
            admission_capacity: capacity,
            active: Arc::new(ActiveScans::default()),
        };
        (state, redis_writes, cube_posts, cube_release, cube_bodies)
    }

    fn multipart_request(config: Option<&str>, inputs: usize) -> Request<Body> {
        multipart_request_to("/v1/scan", config, inputs)
    }

    fn multipart_request_to(uri: &str, config: Option<&str>, inputs: usize) -> Request<Body> {
        let boundary = "test-boundary";
        let mut body = String::new();
        if let Some(config) = config {
            body.push_str(&format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"config\"\r\n\r\n{config}\r\n"
            ));
        }
        for index in 0..inputs {
            body.push_str(&format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"input-{index}\"\r\n\r\ntext-{index}\r\n"
            ));
        }
        body.push_str(&format!("--{boundary}--\r\n"));
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::AUTHORIZATION, "Bearer test-key")
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(body))
            .unwrap()
    }

    #[test]
    fn initial_job_matches_entrypoint_shape() {
        let job = initial_job("job_123".into(), "input.txt", "owner-hash");
        assert_eq!(job["job_id"], "job_123");
        assert_eq!(job["source"], "input.txt");
        assert_eq!(job["status"], "running");
        assert!(job["progress"].is_object());
        assert!(job["categories"].is_object());
        assert!(job.get("completion").is_none());
        assert!(job.get("decision").is_none());
    }

    #[test]
    fn job_ids_are_bounded_before_redis_lookup() {
        assert!(valid_job_id("job_0123-abcd"));
        assert!(!valid_job_id("request_0123"));
        assert!(!valid_job_id("job_../../other"));
    }

    #[test]
    fn admission_reserves_and_releases_one_per_parent_atomically() {
        let admission = Arc::new(Semaphore::new(3));
        let upload = Arc::new(admission.clone().try_acquire_owned().unwrap());
        let mut permits = reserve_parent_permits(admission.clone(), upload, 3).unwrap();
        assert_eq!(admission.available_permits(), 0);

        permits.pop();
        assert_eq!(admission.available_permits(), 1);
        drop(permits);
        assert_eq!(admission.available_permits(), 3);

        let upload = Arc::new(admission.clone().try_acquire_owned().unwrap());
        assert!(reserve_parent_permits(admission.clone(), upload, 4).is_err());
        assert_eq!(
            admission.available_permits(),
            3,
            "failed bulk reservation must not retain any parent slots"
        );
    }

    #[tokio::test]
    async fn multipart_overflow_returns_429_before_redis_or_cube_dispatch() {
        let (state, redis_writes, cube_posts, _, _) = service_fixture(3).await;
        let response = router(state)
            .oneshot(multipart_request(None, 4))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["code"],
            "admission_capacity_exceeded"
        );
        assert_eq!(redis_writes.load(Ordering::SeqCst), 0);
        assert_eq!(cube_posts.load(Ordering::SeqCst), 0);
    }

    /// `/readyz` says in its body what its status says, as the gateway's and the worker's do.
    #[tokio::test]
    async fn readyz_answers_with_a_ready_body() {
        let (state, _, _, _, _) = service_fixture(3).await;
        let request = Request::builder()
            .uri("/readyz")
            .body(Body::empty())
            .unwrap();
        let response = router(state).oneshot(request).await.unwrap();
        let answers = protocol_fixture!("readiness.json");
        let answer = if response.status() == StatusCode::OK {
            &answers["ready"]
        } else {
            &answers["not_ready"]
        };
        assert_eq!(response.status().as_u16(), answer["status"]);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            &serde_json::from_slice::<Value>(&body).unwrap(),
            &answer["body"]
        );
    }

    #[tokio::test]
    async fn invalid_request_configs_return_422_without_side_effects() {
        for config in [
            r#"{"unknown":true}"#,
            r#"{"categories":["not-a-category"]}"#,
        ] {
            let (state, redis_writes, cube_posts, _, _) = service_fixture(3).await;
            let response = router(state)
                .oneshot(multipart_request(Some(config), 1))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(redis_writes.load(Ordering::SeqCst), 0);
            assert_eq!(cube_posts.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn router_authentication_has_no_side_effects_for_missing_or_wrong_bearers() {
        for authorization in [None, Some("Bearer wrong-key")] {
            let (state, redis_writes, cube_posts, _, _) = service_fixture(3).await;
            let admission = state.admission.clone();
            let mut request = multipart_request(None, 1);
            match authorization {
                Some(value) => {
                    request
                        .headers_mut()
                        .insert(header::AUTHORIZATION, value.parse().unwrap());
                }
                None => {
                    request.headers_mut().remove(header::AUTHORIZATION);
                }
            }
            let response = router(state).oneshot(request).await.unwrap();
            let error = protocol_fixture!("error_body.json");
            assert_eq!(response.status().as_u16(), error["status"]);
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                error["body"]
            );
            assert_eq!(redis_writes.load(Ordering::SeqCst), 0);
            assert_eq!(cube_posts.load(Ordering::SeqCst), 0);
            assert_eq!(admission.available_permits(), 3);
        }

        for authorization in [None, Some("Bearer wrong-key")] {
            let (state, redis_writes, cube_posts, _, _) = service_fixture(3).await;
            let admission = state.admission.clone();
            let mut request = Request::builder()
                .uri("/v1/scan/job_test")
                .body(Body::empty())
                .unwrap();
            if let Some(value) = authorization {
                request
                    .headers_mut()
                    .insert(header::AUTHORIZATION, value.parse().unwrap());
            }
            let response = router(state).oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(redis_writes.load(Ordering::SeqCst), 0);
            assert_eq!(cube_posts.load(Ordering::SeqCst), 0);
            assert_eq!(admission.available_permits(), 3);
        }
    }

    #[tokio::test]
    async fn authenticated_router_persists_running_then_terminal_job() {
        let (mut state, redis_writes, cube_posts, cube_release, _) = service_fixture(3).await;
        Arc::make_mut(&mut state.config)
            .auth
            .keys
            .push(api_key("other-key"));
        let app = router(state.clone());

        let response = app
            .clone()
            .oneshot(multipart_request(None, 1))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        let jobs = protocol_fixture!("jobs.json");
        let accepted = &body["jobs"][0];
        let job_id = accepted["job_id"].as_str().unwrap();
        let status_url = accepted["status_url"].as_str().unwrap();
        assert_eq!(accepted["source"], jobs["submitted"]["source"]);
        assert_eq!(accepted["request_id"], job_id);
        let keys = |job: &Value| {
            job.as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>()
        };
        assert_eq!(keys(accepted), keys(&jobs["submitted"]));

        let other_key_request = Request::builder()
            .uri(status_url)
            .header(header::AUTHORIZATION, "Bearer other-key")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone()
                .oneshot(other_key_request)
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );

        let get = |uri: &str| {
            Request::builder()
                .uri(uri)
                .header(header::AUTHORIZATION, "Bearer test-key")
                .body(Body::empty())
                .unwrap()
        };
        let running = app.clone().oneshot(get(status_url)).await.unwrap();
        assert_eq!(running.status(), StatusCode::OK);
        let running: Value =
            serde_json::from_slice(&to_bytes(running.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(running["job_id"], job_id);
        assert_eq!(running["status"], "running");
        assert_eq!(running["worker"], "coordinator");
        assert!(running.get("owner_key_hash").is_none());

        tokio::time::timeout(Duration::from_secs(1), async {
            while cube_posts.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        cube_release.store(true, Ordering::SeqCst);

        let terminal = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let response = app.clone().oneshot(get(status_url)).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                let job: Value = serde_json::from_slice(
                    &to_bytes(response.into_body(), 1024 * 1024).await.unwrap(),
                )
                .unwrap();
                if job["status"] == "completed" {
                    break job;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(terminal["job_id"], job_id);
        assert_eq!(terminal["worker_request_id"], job_id);
        assert_eq!(terminal["completion"]["state"], "complete");
        assert_eq!(terminal["request_id"], job_id);
        assert_eq!(terminal["verdict"], "allow");
        assert_eq!(terminal["decision"], "allow");
        for key in jobs["public"].as_object().unwrap().keys() {
            assert!(terminal.get(key).is_some(), "public job without {key}");
        }
        assert!(terminal.get("owner_key_hash").is_none());
        let other_key_request = Request::builder()
            .uri(status_url)
            .header(header::AUTHORIZATION, "Bearer other-key")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone()
                .oneshot(other_key_request)
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(redis_writes.load(Ordering::SeqCst), 2);
        assert_eq!(cube_posts.load(Ordering::SeqCst), 1);
        state.wait_for_idle().await;
        assert_eq!(state.admission.available_permits(), 3);
    }

    /// Integration: the sync route scans over a stub worker and answers in
    /// the worker's sync shape, without writing jobs to Redis.
    #[tokio::test]
    async fn sync_route_answers_in_the_worker_shape_over_a_stub_worker() {
        let (state, redis_writes, cube_posts, cube_release, cube_bodies) = service_fixture(3).await;
        cube_release.store(true, Ordering::SeqCst);
        let response = router(state.clone())
            .oneshot(multipart_request_to("/v1/scan/sync", None, 2))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert!(body["total_ms"].as_f64().unwrap() >= 0.0);
        let jobs = body["jobs"].as_array().unwrap();
        assert_eq!(jobs.len(), 2);
        let job = &jobs[0];
        let request_id = job["request_id"].as_str().unwrap();
        assert!(request_id.starts_with("job_"));
        assert_eq!(job["job_id"], request_id);
        assert_eq!(job["source"], "input-0");
        assert_eq!(job["input_bytes"], 6);
        assert_eq!(job["completion"]["state"], "complete");
        assert_eq!(job["wolf"]["attack_probability"], 0.03);
        assert_eq!(
            job["decision"],
            json!([{"module": "injection", "outcome": "clear", "decided_by": "l3"}])
        );
        let results = job["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        for result in results {
            assert_eq!(result["request_id"], request_id);
            assert!(result.get("module_decision").is_none());
        }
        let injection = results
            .iter()
            .find(|result| result["category"] == "injection")
            .unwrap();
        assert_eq!(injection["class_name"], "benign");
        assert_eq!(injection["layers"][0]["layer_type"], "wolf");
        assert_eq!(redis_writes.load(Ordering::SeqCst), 0);
        assert_eq!(cube_posts.load(Ordering::SeqCst), 2);
        // No request config and no key defaults: nothing is forwarded.
        assert!(!cube_bodies.lock().unwrap()[0].contains("name=\"config\""));
        state.wait_for_idle().await;
        assert_eq!(state.admission.available_permits(), 3);
    }

    /// A category the coordinator does not serve, or the key may not use,
    /// is refused with 422 on both routes before any cube is asked.
    #[tokio::test]
    async fn unconfigured_or_forbidden_categories_return_422_on_both_routes() {
        for uri in ["/v1/scan", "/v1/scan/sync"] {
            for (config, allowed) in [
                (r#"{"categories":["jailbreak"]}"#, None),
                (
                    r#"{"categories":["dlp"]}"#,
                    Some(vec![SecurityCategory::Injection]),
                ),
            ] {
                let (mut state, redis_writes, cube_posts, _, _) = service_fixture(3).await;
                Arc::make_mut(&mut state.config).auth.keys[0].allowed_categories = allowed;
                let response = router(state.clone())
                    .oneshot(multipart_request_to(uri, Some(config), 1))
                    .await
                    .unwrap();
                assert_eq!(
                    response.status(),
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "{uri} {config}"
                );
                let body: Value = serde_json::from_slice(
                    &to_bytes(response.into_body(), 1024 * 1024).await.unwrap(),
                )
                .unwrap();
                assert!(body["error"].as_str().unwrap().contains("category"));
                assert_eq!(redis_writes.load(Ordering::SeqCst), 0);
                assert_eq!(cube_posts.load(Ordering::SeqCst), 0);
                assert_eq!(state.admission.available_permits(), 3);
            }
        }
    }

    /// A verdict goes whole to a cube's route of the same name when the fleet
    /// runs its category and the key may use it; else 422 `not_configured`
    /// or 403 `forbidden`, before any cube is asked.
    #[tokio::test]
    async fn verdict_routes_go_whole_to_a_cube() {
        let (mut state, redis_writes, cube_posts, _, _) = service_fixture(3).await;
        Arc::make_mut(&mut state.config)
            .fleet
            .categories
            .push(SecurityCategory::ShellCommand);
        let verdict = |uri: &str| {
            Request::post(uri)
                .header(header::AUTHORIZATION, "Bearer test-key")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"command":"ls -la"}"#))
                .unwrap()
        };
        let answer = |response: Response| async move {
            let status = response.status();
            let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            (status, serde_json::from_slice::<Value>(&body).unwrap())
        };
        let (status, body) = answer(
            router(state.clone())
                .oneshot(verdict("/v1/shell/verdict"))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body,
            json!({"path": "/v1/shell/verdict", "auth": "Bearer cube-key",
                "body": r#"{"command":"ls -la"}"#})
        );
        // A key's gates go with the verdict, as with a scan.
        Arc::make_mut(&mut state.config).auth.keys[0].gates =
            Some(serde_json::from_value(json!({"l1": false})).unwrap());
        let (status, body) = answer(
            router(state.clone())
                .oneshot(verdict("/v1/shell/verdict"))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["body"], r#"{"command":"ls -la","gates":{"l1":false}}"#);
        Arc::make_mut(&mut state.config).auth.keys[0].gates = None;
        let (status, body) = answer(
            router(state.clone())
                .oneshot(verdict("/v1/tool/verdict"))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(body["code"], "not_configured");
        Arc::make_mut(&mut state.config).auth.keys[0].allowed_categories =
            Some(vec![SecurityCategory::Injection]);
        let (status, body) = answer(
            router(state.clone())
                .oneshot(verdict("/v1/shell/verdict"))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["code"], "forbidden");
        assert_eq!(cube_posts.load(Ordering::SeqCst), 0);
        assert_eq!(redis_writes.load(Ordering::SeqCst), 0);
        state.wait_for_idle().await;
        assert_eq!(state.admission.available_permits(), 3);
    }

    /// A verdict body takes the key's gates, its own limited by them, and
    /// keeps the rest in document order; a body that is no JSON object, or
    /// whose `gates` is no object, goes on unchanged.
    #[test]
    fn verdict_bodies_take_the_key_gates_in_document_order() {
        let key: serde_json::Map<String, Value> =
            serde_json::from_value(json!({"l1": false, "rules": {"tool.core.root_delete": false}}))
                .unwrap();
        let with = |body: &str| {
            verdict_with_key_gates(body.as_bytes(), &key)
                .map(|body| String::from_utf8(body.to_vec()).unwrap())
        };
        let value = |text: String| serde_json::from_str::<Value>(&text).unwrap();
        let call = with(r#"{"call":{"tool":"t","arguments":{"z":1,"a":2}}}"#).unwrap();
        assert!(call.starts_with(r#"{"call":{"tool":"t","arguments":{"z":1,"a":2}},"gates":"#));
        assert_eq!(value(call)["gates"], Value::Object(key.clone()));
        assert_eq!(
            value(
                with(r#"{"gates":{"l1":true,"rules":{"tool.user.x":false}},"command":"ls"}"#)
                    .unwrap()
            ),
            json!({"command": "ls", "gates": {"l1": false,
                "rules": {"tool.core.root_delete": false, "tool.user.x": false}}})
        );
        assert_eq!(
            value(with(r#"{"command":"ls","gates":null}"#).unwrap()),
            json!({"command": "ls", "gates": key})
        );
        assert_eq!(with(r#"{"command":"ls","gates":1}"#), None);
        assert_eq!(with("[1]"), None);
        assert_eq!(with("not json"), None);
    }

    /// The key's default categories and gates reach the cubes when the
    /// request names none; the request's own choice wins over them, but for
    /// what the key's gates turn off.
    #[tokio::test]
    async fn key_defaults_and_gates_are_forwarded_to_the_cubes() {
        let (mut state, _, _, cube_release, cube_bodies) = service_fixture(3).await;
        cube_release.store(true, Ordering::SeqCst);
        let key = &mut Arc::make_mut(&mut state.config).auth.keys[0];
        key.default_categories = Some(vec![SecurityCategory::Injection]);
        key.gates = Some(json!({"l3": false}).as_object().unwrap().clone());
        let app = router(state);
        for config in [None, Some(r#"{"categories":["dlp"],"gates":{"l2":false}}"#)] {
            let response = app
                .clone()
                .oneshot(multipart_request_to("/v1/scan/sync", config, 1))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }
        let bodies = cube_bodies.lock().unwrap();
        let forwarded = |body: &str| -> Value {
            let start = body.find("name=\"config\"").unwrap();
            let json = &body[start..];
            let json = &json[json.find('{').unwrap()..];
            let mut stream = serde_json::Deserializer::from_str(json).into_iter::<Value>();
            stream.next().unwrap().unwrap()
        };
        let defaults = forwarded(&bodies[0]);
        assert_eq!(defaults["categories"], json!(["injection"]));
        assert_eq!(defaults["gates"], json!({"l3": false}));
        let explicit = forwarded(&bodies[1]);
        assert_eq!(explicit["categories"], json!(["dlp"]));
        assert_eq!(explicit["gates"], json!({"l2": false, "l3": false}));
    }

    /// Regression: a request's gates replaced the key's on the way to the
    /// cubes, so a request could turn on a level, rule or model its key turns
    /// off. What the key turns off stays off; a request can turn more off.
    #[tokio::test]
    async fn request_gates_cannot_turn_on_what_the_key_turns_off() {
        let (mut state, _, _, cube_release, cube_bodies) = service_fixture(3).await;
        cube_release.store(true, Ordering::SeqCst);
        let key = &mut Arc::make_mut(&mut state.config).auth.keys[0];
        key.gates = Some(
            json!({"l3": false, "rules": {"pii_email": false}, "models": {"native:pii": false}})
                .as_object()
                .unwrap()
                .clone(),
        );
        let config = r#"{"gates":{"l2":false,"l3":true,"rules":{"pii_email":true,"pii_phone":false},"models":{"native:pii":true}}}"#;
        let response = router(state)
            .oneshot(multipart_request_to("/v1/scan/sync", Some(config), 1))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bodies = cube_bodies.lock().unwrap();
        let body = &bodies[0];
        let json = &body[body.find("name=\"config\"").unwrap()..];
        let json = &json[json.find('{').unwrap()..];
        let forwarded = serde_json::Deserializer::from_str(json)
            .into_iter::<Value>()
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(
            forwarded["gates"],
            json!({
                "l2": false,
                "l3": false,
                "rules": {"pii_email": false, "pii_phone": false},
                "models": {"native:pii": false}
            })
        );
    }

    #[test]
    fn request_config_resolution_follows_the_worker() {
        let config = CoordinatorConfig {
            server: crate::config::ServerConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                max_upload_mb: 1,
            },
            auth: crate::config::CoordinatorAuthConfig {
                keys: vec![api_key("k")],
            },
            fleet: serde_yaml::from_str(
                "categories: [injection, dlp, dynamic-pii]\nredis_url_file: r\ncube_token_file: c\ncubes: []\n",
            )
            .unwrap(),
        };
        let mut key = api_key("k");
        assert_eq!(resolve_request_config(&config, &key, None), Ok(None));
        let request = json!({"metadata": {"tenant": "a"}});
        assert_eq!(
            resolve_request_config(&config, &key, Some(request.clone())),
            Ok(Some(request))
        );
        key.allowed_categories = Some(vec![SecurityCategory::Injection, SecurityCategory::Dlp]);
        assert_eq!(
            resolve_request_config(&config, &key, None),
            Ok(Some(json!({"categories": ["injection", "dlp"]})))
        );
        assert!(
            resolve_request_config(&config, &key, Some(json!({"categories": ["jailbreak"]})))
                .unwrap_err()
                .contains("not configured")
        );
        assert!(
            resolve_request_config(&config, &key, Some(json!({"categories": []})))
                .unwrap_err()
                .contains("must not be empty")
        );
    }

    /// A key's `max_level` and `l3_categories` are a ceiling, as on a worker:
    /// a request only lowers them, and the lowered ceiling goes to the cubes.
    #[test]
    fn a_keys_ceiling_is_lowered_by_the_request_and_forwarded() {
        let config = CoordinatorConfig {
            server: crate::config::ServerConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                max_upload_mb: 1,
            },
            auth: crate::config::CoordinatorAuthConfig {
                keys: vec![api_key("k")],
            },
            fleet: serde_yaml::from_str(
                "categories: [injection, dlp]\nredis_url_file: r\ncube_token_file: c\ncubes: []\n",
            )
            .unwrap(),
        };
        let mut key = api_key("k");
        let forwarded = |key: &CoordinatorApiKey, request: Option<Value>| {
            let config = resolve_request_config(&config, key, request)
                .unwrap()
                .unwrap_or_default();
            (config["max_level"].clone(), config["l3_categories"].clone())
        };
        // Without a ceiling only the request's own reach the cubes.
        assert_eq!(forwarded(&key, None), (Value::Null, Value::Null));
        assert_eq!(
            forwarded(
                &key,
                Some(json!({"max_level": "l2", "l3_categories": ["dlp"]}))
            ),
            (json!("L2"), json!(["dlp"]))
        );
        key.ceiling = ScanCeiling {
            max_level: Some(SecurityLevel::L2),
            l3_categories: Some(vec![SecurityCategory::Injection]).into(),
        };
        assert_eq!(forwarded(&key, None), (json!("L2"), json!(["injection"])));
        // A request cannot raise the ceiling, only lower it.
        assert_eq!(
            forwarded(
                &key,
                Some(json!({"max_level": "l3", "l3_categories": ["injection", "dlp"]}))
            ),
            (json!("L2"), json!(["injection"]))
        );
        assert_eq!(
            forwarded(
                &key,
                Some(json!({"max_level": "l1", "l3_categories": ["dlp"]}))
            ),
            (json!("L1"), json!([]))
        );
    }

    #[test]
    fn sync_job_keeps_one_decision_per_module_and_no_wolf_without_l3() {
        let job = json!({
            "job_id": "job_1", "source": "text", "status": "completed",
            "completion": {"state": "degraded", "failures": [{"code": "parent_deadline"}]},
            "categories": {
                "injection": {"class_name": "attack", "layers": [],
                    "module_decision": {"module": "injection", "outcome": "detected"}},
                "jailbreak": {"class_name": "safe", "module_decision": null},
                "broken": "not an object"
            }
        });
        let answer = sync_job(job, 42);
        assert_eq!(answer["request_id"], "job_1");
        assert_eq!(answer["input_bytes"], 42);
        assert_eq!(answer["wolf"], Value::Null);
        assert_eq!(answer["completion"]["state"], "degraded");
        assert_eq!(
            answer["decision"],
            json!([{"module": "injection", "outcome": "detected"}])
        );
        assert_eq!(answer["results"].as_array().unwrap().len(), 2);
        assert!(answer["results"][1].get("module_decision").is_none());
        let envelope = json!({"recommendation": {"accepted": true}, "candidates": []});
        let enveloped = sync_job(
            json!({"job_id": "job_3", "categories": {"injection": {"decision": envelope}}}),
            0,
        );
        assert_eq!(enveloped["results"][0]["decision"], envelope);
        let plain = sync_job(json!({"job_id": "job_2", "categories": {}}), 0);
        assert_eq!(plain["decision"], json!([]));
        assert!(plain.get("routing").is_none());
        let routed = sync_job(
            json!({"job_id": "job_4", "categories": {}, "routing": {"text_kind": "code"}}),
            0,
        );
        assert_eq!(routed["routing"]["text_kind"], "code");
    }
}
