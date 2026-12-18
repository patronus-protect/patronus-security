// SPDX-License-Identifier: AGPL-3.0-only
#![allow(clippy::useless_conversion)] // PyO3-generated wrappers convert PyErr into PyErr.
use patronus_ark::{
    GatewayConfig, QueuedSecurityEvent, RequestId, ScanCeiling, ScanRequest, ScanRequestOptions,
    SecurityAssetProgress, SecurityAssetReadiness, SecurityFailure,
    SecurityGateway as RustSecurityGateway, SecurityLevelReadiness, SecurityRequestCompletion,
    SecurityRequestState, SecurityRuntimeReadiness, SecurityScanResult, CONTROL_POLL,
};
use patronus_ark_core::{
    cascade::SecurityLevel, normalization::normalize_text as rust_normalize_text,
    normalization::TextNormalizationConfig, DynamicPiiRequestConfig, NtdbOperatingPoint,
    ScanControl, ScanError, ScanReport, SecurityCategory,
};
use pyo3::{exceptions::PyTimeoutError, prelude::*};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

mod py_serde;
use py_serde::PyStrings;

#[pyfunction]
#[pyo3(signature = (text, configs_json=None))]
fn normalize_text(text: &str, configs_json: Option<&str>) -> PyResult<String> {
    let config = parse_text_normalization_config_json(configs_json)?;
    Ok(rust_normalize_text(text, &config))
}

/// The requests queued under a Python `ScanControl` with their controls
/// ([`watch_control`]).
type Watched = Arc<Mutex<Vec<(RequestId, Py<PyAny>)>>>;

#[pyclass]
struct SecurityGateway {
    inner: Arc<RustSecurityGateway>,
    watched: Watched,
}

#[pymethods]
impl SecurityGateway {
    /// `config_json`: the gateway config (`patronus_ark::GatewayConfig`),
    /// Ark Core's `Scanner` config plus Ark's keys, with the Rust defaults.
    #[new]
    fn new(config_json: &str) -> PyResult<Self> {
        let value_error = |error: String| pyo3::exceptions::PyValueError::new_err(error);
        let config: GatewayConfig = parse_json(config_json)?;
        // `dynamic_pii` runs only on L3; below it every scan would silently return nothing.
        if config
            .core
            .categories
            .contains(&SecurityCategory::DynamicPii)
            && config.core.max_level != SecurityLevel::L3
        {
            return Err(value_error(format!(
                "dynamic-pii runs only on L3; set max_level=\"l3\" (got {:?})",
                config.core.max_level.as_str()
            )));
        }
        let inner = RustSecurityGateway::new(config).map_err(value_error)?;
        Ok(SecurityGateway {
            inner: Arc::new(inner),
            watched: Watched::default(),
        })
    }

    /// `local_only`: load strictly from local assets
    /// ([`RustSecurityGateway::warmup_from_local_assets`]), never downloading
    /// whatever the download policy.
    #[pyo3(signature = (local_only=false))]
    fn warmup(&mut self, py: Python<'_>, local_only: bool) -> PyResult<()> {
        // Only a control watcher shares the gateway, and it runs only once
        // the queue has started, after which warmup panics in Rust as well.
        let inner =
            Arc::get_mut(&mut self.inner).expect("warmup must run before queue processing starts");
        py.allow_threads(|| {
            if local_only {
                inner.warmup_from_local_assets()
            } else {
                inner.warmup()
            }
        })
        .map_err(|failure| failure_to_py(py, failure))
    }

    /// Download (under the download policy) and verify the configured model
    /// assets without loading them. `progress` is called with one dict per
    /// model update, possibly from several download threads at once; an
    /// exception it raises is reported through `sys.unraisablehook`.
    #[pyo3(signature = (progress=None))]
    fn prepare_assets(
        &self,
        py: Python<'_>,
        progress: Option<Py<PyAny>>,
    ) -> PyResult<PyRuntimeReadiness> {
        let readiness = match progress {
            None => py.allow_threads(|| self.inner.prepare_assets()),
            Some(callback) => {
                let on_progress = Arc::new(move |progress: SecurityAssetProgress| {
                    Python::with_gil(|py| {
                        let called = asset_progress_to_py(py, progress)
                            .and_then(|progress| callback.call1(py, (progress,)));
                        if let Err(error) = called {
                            error.write_unraisable_bound(py, Some(callback.bind(py)));
                        }
                    })
                });
                py.allow_threads(|| self.inner.prepare_assets_with_progress(on_progress))
            }
        };
        readiness
            .map(PyRuntimeReadiness::from)
            .map_err(|failure| failure_to_py(py, failure))
    }

    /// The configured model assets' readiness, without downloading or
    /// loading them.
    fn asset_readiness(&self, py: Python<'_>) -> PyRuntimeReadiness {
        PyRuntimeReadiness::from(py.allow_threads(|| self.inner.asset_readiness()))
    }

    fn stop_l3_models(&self, py: Python<'_>) {
        py.allow_threads(|| self.inner.stop_l3_models());
    }

    fn flush_cache(&self, py: Python<'_>) -> PyResult<()> {
        py.allow_threads(|| self.inner.flush_cache())
            .map_err(|error| pyo3::exceptions::PyRuntimeError::new_err(error.to_string()))
    }

    fn reset_cache_connections(&self, py: Python<'_>) -> PyResult<()> {
        py.allow_threads(|| self.inner.reset_cache_connections())
            .map_err(|error| pyo3::exceptions::PyRuntimeError::new_err(error.to_string()))
    }

    fn reset_cache(&self, py: Python<'_>, until_ts_unix_ms: u64) -> PyResult<usize> {
        py.allow_threads(|| self.inner.reset_cache(until_ts_unix_ms))
            .map_err(|error| pyo3::exceptions::PyRuntimeError::new_err(error.to_string()))
    }

    /// One synchronous scan of `categories` (unset: the gateway's) with the
    /// request's `metadata_json` for the conditional gates; under `control`,
    /// Ark Core's `ScanControl`, as Core's `Scanner.scan(..., control=...)`.
    #[pyo3(signature = (text, categories=None, control=None, metadata_json=None))]
    fn scan(
        &self,
        py: Python<'_>,
        text: &str,
        categories: Option<Vec<String>>,
        control: Option<&Bound<'_, PyAny>>,
        metadata_json: Option<&str>,
    ) -> PyResult<PyObject> {
        let categories = match categories {
            Some(categories) => parse_categories(categories)?,
            None => self.inner.categories().to_vec(),
        };
        let metadata = metadata_json
            .map(parse_json::<serde_json::Value>)
            .transpose()?;
        self.inner
            .check_categories(&categories)
            .map_err(pyo3::exceptions::PyValueError::new_err)?;
        let scan = |control: &ScanControl| {
            self.inner
                .scan_with_metadata(text, &categories, metadata.as_ref(), control)
        };
        let profile = std::env::var_os("PATRONUS_PHASE_METRICS").is_some_and(|v| v == "1");
        let started = std::time::Instant::now();
        let report = match control {
            None => py
                .allow_threads(|| scan(&ScanControl::default()))
                .map_err(|error| scan_error_to_py(py, error))?,
            Some(control) => with_core_control(py, control, scan)?,
        };
        let scanned = std::time::Instant::now();
        let report = report_to_py(py, report)?;
        if profile {
            eprintln!(
                "L1_BINDING_PROFILE scan_ms={} result_conversion_ms={}",
                scanned.duration_since(started).as_secs_f64() * 1000.0,
                scanned.elapsed().as_secs_f64() * 1000.0
            );
        }
        Ok(report)
    }

    fn set_dynamic_pii_config(&self, config_json: &str) -> PyResult<()> {
        self.inner
            .set_dynamic_pii_config(parse_json(config_json)?)
            .map_err(pyo3::exceptions::PyValueError::new_err)
    }

    /// The `dynamic-pii` config in effect, as a dict of its config keys.
    #[getter]
    fn dynamic_pii_config(&self, py: Python<'_>) -> PyResult<PyObject> {
        config_to_py(py, &self.inner.dynamic_pii_config())
    }

    #[getter]
    fn l3_strategy(&self) -> &'static str {
        self.inner.l3_strategy().as_str()
    }

    fn set_l3_strategy(&self, strategy: &str) -> PyResult<()> {
        self.inner.set_l3_strategy(parse(strategy)?);
        Ok(())
    }

    #[getter]
    fn ntdb_operating_point(&self) -> &'static str {
        self.inner.ntdb_operating_point().as_str()
    }

    fn set_ntdb_operating_point(&self, point: &str) -> PyResult<()> {
        self.inner.set_ntdb_operating_point(parse(point)?);
        Ok(())
    }

    #[getter]
    fn onnx_batch_mode(&self) -> &'static str {
        self.inner.onnx_batch_mode().as_str()
    }

    fn set_onnx_batch_mode(&self, mode: &str) -> PyResult<()> {
        self.inner.set_onnx_batch_mode(parse(mode)?);
        Ok(())
    }

    #[getter]
    fn queue_worker_count(&self) -> usize {
        self.inner.queue_worker_count()
    }

    fn set_queue_worker_count(&self, worker_count: usize) {
        self.inner.set_queue_worker_count(worker_count);
    }

    /// Core's `shell` config in effect, as a dict of its config keys.
    #[getter]
    fn shell_config(&self, py: Python<'_>) -> PyResult<PyObject> {
        config_to_py(py, &self.inner.shell_config())
    }

    /// Replace the `shell_command` user policies and allowlist
    /// ([`RustSecurityGateway::reload_shell`]).
    fn reload_shell(&self, py: Python<'_>, shell_json: &str) -> PyResult<()> {
        let shell = parse_json(shell_json)?;
        py.allow_threads(|| self.inner.reload_shell(shell))
            .map_err(pyo3::exceptions::PyValueError::new_err)
    }

    /// Core's `tool` config in effect, as a dict of its config keys.
    #[getter]
    fn tool_config(&self, py: Python<'_>) -> PyResult<PyObject> {
        config_to_py(py, &self.inner.tool_config())
    }

    /// Replace the `tool_call` user policies
    /// ([`RustSecurityGateway::reload_tool`]).
    fn reload_tool(&self, py: Python<'_>, tool_json: &str) -> PyResult<()> {
        let tool = parse_json(tool_json)?;
        py.allow_threads(|| self.inner.reload_tool(tool))
            .map_err(pyo3::exceptions::PyValueError::new_err)
    }

    /// Queue one request. `control`, a `patronus_ark_core.ScanControl`,
    /// cancels the request once it stops ([`watch_control`]);
    /// `dynamic_pii_json` replaces the gateway's `dynamic-pii` labels and
    /// thresholds for this request, `max_level` and `ceiling_json` (`max_level`,
    /// `l3_categories`) only lower the gateway's.
    #[pyo3(signature = (text, categories=None, execution_gates_json=None, metadata_json=None, ntdb_operating_point=None, chunk_overlap_tokens=0, control=None, dynamic_pii_json=None, max_level=None, ceiling_json=None))]
    #[allow(clippy::too_many_arguments)]
    fn enqueue(
        &self,
        py: Python<'_>,
        text: &str,
        categories: Option<Vec<String>>,
        execution_gates_json: Option<&str>,
        metadata_json: Option<&str>,
        ntdb_operating_point: Option<&str>,
        chunk_overlap_tokens: i64,
        control: Option<&Bound<'_, PyAny>>,
        dynamic_pii_json: Option<&str>,
        max_level: Option<&str>,
        ceiling_json: Option<&str>,
    ) -> PyResult<String> {
        let value_error = |error: String| pyo3::exceptions::PyValueError::new_err(error);
        if let Some(control) = control {
            check_core_control(py, control)?;
        }
        let chunk_overlap_tokens =
            patronus_ark_core::ChunkOverlapTokens::try_from(chunk_overlap_tokens)
                .map_err(pyo3::exceptions::PyValueError::new_err)?;
        let gates = execution_gates_json
            .map(|value| {
                serde_json::from_str(value)
                    .and_then(|keys| self.inner.gates_for_request(keys))
                    .map_err(|error| {
                        pyo3::exceptions::PyValueError::new_err(format!("execution_gates: {error}"))
                    })
            })
            .transpose()?;
        let ntdb_operating_point = ntdb_operating_point
            .map(parse::<NtdbOperatingPoint>)
            .transpose()?;
        let metadata = metadata_json
            .map(parse_json::<serde_json::Value>)
            .transpose()?
            .unwrap_or_else(|| serde_json::json!({}));
        let categories = categories.map(parse_categories).transpose()?;
        let dynamic_pii = dynamic_pii_json
            .map(|value| {
                let scanned = categories.as_deref().unwrap_or(self.inner.categories());
                if !scanned.contains(&SecurityCategory::DynamicPii) {
                    return Err(value_error(
                        "dynamic_pii requires the 'dynamic-pii' category in this request".into(),
                    ));
                }
                serde_json::from_str::<DynamicPiiRequestConfig>(value)
                    .map_err(|error| error.to_string())
                    .and_then(|request| self.inner.dynamic_pii_config().with_request(request))
                    .map_err(|error| value_error(format!("dynamic_pii: {error}")))
            })
            .transpose()?;
        let max_level = max_level.map(parse::<SecurityLevel>).transpose()?;
        let ceiling = ceiling_json
            .map(|value| {
                serde_json::from_str::<CeilingKeys>(value)
                    .map(|keys| ScanCeiling {
                        max_level: keys.max_level,
                        l3_categories: keys.l3_categories.into(),
                    })
                    .map_err(|error| value_error(format!("ceiling: {error}")))
            })
            .transpose()?
            .unwrap_or_default();
        let request = ScanRequest {
            text: text.to_string(),
            categories,
            control: ScanControl::default(),
            options: ScanRequestOptions {
                gates,
                metadata,
                ntdb_operating_point,
                chunk_overlap_tokens,
                dynamic_pii,
                max_level,
                ceiling,
            },
        };
        let control = control.map(|control| control.clone().unbind());
        py.allow_threads(|| {
            let request_id = self.inner.enqueue(request)?;
            if let Some(control) = control {
                watch_control(&self.inner, &self.watched, request_id.clone(), control);
            }
            Ok(request_id)
        })
        .map_err(value_error)
    }

    /// Stop a queued request wherever it is and drop it with its unconsumed
    /// events ([`RustSecurityGateway::cancel`]); whether it was known.
    fn cancel(&self, py: Python<'_>, request_id: &str) -> bool {
        py.allow_threads(|| self.inner.cancel(request_id))
    }

    #[pyo3(signature = (timeout=None))]
    fn consume_next_event(
        &self,
        py: Python<'_>,
        timeout: Option<f64>,
    ) -> PyResult<Option<PySecurityEvent>> {
        let timeout = timeout.map(Duration::from_secs_f64);
        py.allow_threads(|| self.inner.consume_next_event(timeout))
            .map(|event| security_event(py, event))
            .transpose()
    }

    fn has_request(&self, request_id: &str) -> bool {
        self.inner.has_request(request_id)
    }

    fn request_state(&self, request_id: &str) -> Option<PyRequestState> {
        self.inner
            .request_state(request_id)
            .map(PyRequestState::from)
    }

    fn is_finished(&self, request_id: &str) -> Option<bool> {
        self.inner.is_finished(request_id)
    }

    fn runtime_readiness(&self) -> PyRuntimeReadiness {
        PyRuntimeReadiness::from(self.inner.runtime_readiness())
    }

    #[getter]
    fn categories(&self) -> Vec<&'static str> {
        self.inner
            .categories()
            .iter()
            .map(|category| category.as_str())
            .collect()
    }

    #[getter]
    fn max_level(&self) -> &'static str {
        self.inner.max_level().as_str()
    }

    /// The persistent cache's storage location; `None` while the cache
    /// stays in memory.
    #[getter]
    fn cache_storage_location(&self) -> Option<std::path::PathBuf> {
        self.inner.cache_storage_location()
    }
}

/// A warmup or asset failure as `patronus_ark.errors.WarmupError` (a
/// `ValueError`) with the failure's fields.
fn failure_to_py(py: Python<'_>, failure: SecurityFailure) -> PyErr {
    let failure = PySecurityFailure::from(failure);
    py.import_bound("patronus_ark.errors")
        .and_then(|errors| {
            errors.getattr("WarmupError")?.call1((
                failure.message,
                failure.stage,
                failure.kind,
                failure.retryable,
                failure.detector_id,
                failure.level,
            ))
        })
        .map_or_else(|failed| failed, PyErr::from_value_bound)
}

/// One asset progress update: `category`, `model`, `completed_files`,
/// `total_files`.
fn asset_progress_to_py(py: Python<'_>, progress: SecurityAssetProgress) -> PyResult<PyObject> {
    let dict = pyo3::types::PyDict::new_bound(py);
    dict.set_item("category", progress.category.as_str())?;
    dict.set_item("model", progress.model)?;
    dict.set_item("completed_files", progress.completed_files)?;
    dict.set_item("total_files", progress.total_files)?;
    Ok(dict.into_any().unbind())
}

/// The keys of `enqueue`'s `ceiling`: a [`ScanCeiling`].
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CeilingKeys {
    #[serde(default)]
    max_level: Option<SecurityLevel>,
    #[serde(default)]
    l3_categories: Option<Vec<SecurityCategory>>,
}

/// Refuse a `control` that is not a `patronus_ark_core.ScanControl`
/// (`TypeError`) or has already stopped (Core's `TimeoutError` or
/// `CancelledError`).
fn check_core_control(py: Python<'_>, control: &Bound<'_, PyAny>) -> PyResult<()> {
    let core = py.import_bound("patronus_ark_core")?;
    if !control.is_instance(&core.getattr("ScanControl")?)? {
        return Err(pyo3::exceptions::PyTypeError::new_err(
            "control must be a patronus_ark_core.ScanControl",
        ));
    }
    control.call_method0("check").map(drop)
}

/// Cancel the queued request `request_id` once `control`, a
/// `patronus_ark_core.ScanControl`, stops. One thread per gateway checks
/// every watched control each [`CONTROL_POLL`], forgets the requests that
/// finished and ends when none is left; call it without the GIL.
fn watch_control(
    gateway: &Arc<RustSecurityGateway>,
    watched: &Watched,
    request_id: RequestId,
    control: Py<PyAny>,
) {
    let mut requests = watched.lock().expect("control watch list mutex poisoned");
    requests.push((request_id, control));
    if requests.len() > 1 {
        return; // The running watcher takes it.
    }
    drop(requests);
    let (gateway, watched) = (Arc::clone(gateway), Arc::clone(watched));
    std::thread::spawn(move || loop {
        std::thread::sleep(CONTROL_POLL);
        let mut requests = watched.lock().expect("control watch list mutex poisoned");
        Python::with_gil(|py| {
            requests.retain(|(request_id, control)| {
                if gateway.is_finished(request_id) != Some(false) {
                    return false;
                }
                if control.call_method0(py, "check").is_ok() {
                    return true;
                }
                gateway.cancel(request_id);
                false
            })
        });
        if requests.is_empty() {
            break;
        }
    });
}

/// Run `scan` without the GIL under `control`, a `patronus_ark_core.ScanControl`
/// of Ark Core's extension: a Core control of this extension follows it,
/// checked every [`CONTROL_POLL`] on a watcher thread. Core's errors are
/// raised as Core raises them: `TimeoutError` past the deadline,
/// `patronus_ark_core.CancelledError` once cancelled.
fn with_core_control<T: Send>(
    py: Python<'_>,
    control: &Bound<'_, PyAny>,
    scan: impl FnOnce(&ScanControl) -> Result<T, ScanError> + Send,
) -> PyResult<T> {
    check_core_control(py, control)?;
    let caller = control.clone().unbind();
    let local = ScanControl::default();
    let done = AtomicBool::new(false);
    let result = py.allow_threads(|| {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::Acquire) {
                    std::thread::sleep(CONTROL_POLL);
                    let expired = Python::with_gil(|py| {
                        caller
                            .call_method0(py, "check")
                            .err()
                            .map(|error| error.is_instance_of::<PyTimeoutError>(py))
                    });
                    match expired {
                        Some(true) => local.cancel_deadline(),
                        Some(false) => local.cancel(),
                        None => continue,
                    }
                    break;
                }
            });
            let result = scan(&local);
            done.store(true, Ordering::Release);
            result
        })
    });
    result.map_err(|error| scan_error_to_py(py, error))
}

/// Ark Core's scan errors raised as Core raises them, through
/// `patronus_ark_core.errors`.
fn scan_error_to_py(py: Python<'_>, error: ScanError) -> PyErr {
    py.import_bound("patronus_ark_core.errors")
        .and_then(|errors| errors.call_method1("_scan_error", (error.kind(), error.to_string())))
        .map_or_else(|failed| failed, PyErr::from_value_bound)
}

fn parse_categories(categories: Vec<String>) -> PyResult<Vec<SecurityCategory>> {
    categories
        .into_iter()
        .map(|category| parse(&category))
        .collect()
}

/// A JSON argument of the Python wrapper, refused with `ValueError`.
fn parse_json<T: serde::de::DeserializeOwned>(value: &str) -> PyResult<T> {
    serde_json::from_str(value)
        .map_err(|error| pyo3::exceptions::PyValueError::new_err(error.to_string()))
}

/// A string value (level, NTDB operating point, L3 strategy, ONNX batch
/// mode), refused with `ValueError`.
fn parse<T: std::str::FromStr>(value: &str) -> PyResult<T>
where
    T::Err: std::fmt::Display,
{
    value
        .parse()
        .map_err(|error: T::Err| pyo3::exceptions::PyValueError::new_err(error.to_string()))
}

/// A config (`dynamic_pii`, `shell`, `tool`) as a dict of its config keys.
fn config_to_py<T: serde::Serialize>(py: Python<'_>, config: &T) -> PyResult<PyObject> {
    py_serde::to_py(&mut PyStrings::new(py), config).map(Bound::unbind)
}

fn parse_text_normalization_config_json(value: Option<&str>) -> PyResult<TextNormalizationConfig> {
    let Some(value) = value else {
        return Ok(TextNormalizationConfig::default());
    };
    let parsed: serde_json::Value = serde_json::from_str(value)
        .map_err(|err| pyo3::exceptions::PyValueError::new_err(err.to_string()))?;
    let object = parsed
        .as_object()
        .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("configs must be a JSON object"))?;
    let mut config = TextNormalizationConfig::default();
    for (key, value) in object {
        let enabled = value.as_bool().ok_or_else(|| {
            pyo3::exceptions::PyValueError::new_err(format!("configs.{key} must be a boolean"))
        })?;
        match key.as_str() {
            "html_entities" | "html" | "decode_html_entities" => config.html_entities = enabled,
            "nfkc" | "unicode_nfkc" | "unicode_normalization" => config.nfkc = enabled,
            "confusables" | "homoglyphs" => config.confusables = enabled,
            "format_characters" | "unicode_format_characters" | "zero_width" => {
                config.format_characters = enabled
            }
            "whitespace" | "collapse_whitespace" => config.whitespace = enabled,
            "trim" => config.trim = enabled,
            _ => {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "unknown normalize_text config: {key}"
                )));
            }
        }
    }
    Ok(config)
}

/// The public report dict, from the report's own `Serialize`: Ark Core's
/// `ScanReport` keys (`input_bytes`, `native`, `wolf`, `decision`),
/// each `native` entry with Core's result fields, flat
/// (`docs/reference/result-schema.md`).
fn report_to_py(py: Python<'_>, report: ScanReport<SecurityScanResult>) -> PyResult<PyObject> {
    let mut strings = PyStrings::new(py);
    let dict = py_serde::to_py(&mut strings, &report)?.unbind();
    let matched_rules = report.native.iter().map(matched_rules).sum();
    release(report, matched_rules);
    Ok(dict)
}

fn matched_rules(result: &SecurityScanResult) -> usize {
    result
        .layers
        .iter()
        .filter_map(|layer| layer.details.get("matched_rules"))
        .filter_map(serde_json::Value::as_array)
        .map(Vec::len)
        .sum()
}

/// Results with many `matched_rules` go to [`release_off_thread`]; freeing a
/// few entries here costs less than waking the thread.
fn release<T: Send + 'static>(results: T, matched_rules: usize) {
    const RELEASE_OFF_THREAD_MIN_RULES: usize = 64;
    if matched_rules >= RELEASE_OFF_THREAD_MIN_RULES {
        release_off_thread(results);
    }
}

/// Frees `value` on a background thread. The `matched_rules` of a 100 KiB
/// scan are about 20 000 small allocations, and freeing them with the GIL
/// held, when Python releases a result, cost about 2 ms per call (H06-3).
/// The queue is bounded: when the thread falls behind, the caller frees.
fn release_off_thread<T: Send + 'static>(value: T) {
    const QUEUED: usize = 64;
    static RELEASER: OnceLock<Option<SyncSender<Box<dyn Send>>>> = OnceLock::new();
    let releaser = RELEASER.get_or_init(|| {
        let (sender, receiver) = mpsc::sync_channel::<Box<dyn Send>>(QUEUED);
        std::thread::Builder::new()
            .name("patronus-release".into())
            .spawn(move || receiver.into_iter().for_each(drop))
            .ok()
            .map(|_| sender)
    });
    match releaser {
        // A full queue hands the value back in the error, freed here.
        Some(sender) => drop(sender.try_send(Box::new(value))),
        None => drop(value),
    }
}

#[pyclass]
#[derive(Clone)]
struct PySecurityFailure {
    #[pyo3(get)]
    stage: String,
    #[pyo3(get)]
    level: Option<String>,
    #[pyo3(get)]
    detector_id: Option<String>,
    #[pyo3(get)]
    kind: String,
    #[pyo3(get)]
    retryable: bool,
    #[pyo3(get)]
    message: String,
}

#[pyclass]
struct PySecurityEvent {
    #[pyo3(get)]
    event_type: String,
    #[pyo3(get)]
    request_id: String,
    /// The result dict of a `result` or `provisional` event.
    result: Option<PyObject>,
    /// The progress dict of a `progress` event.
    progress: Option<PyObject>,
    #[pyo3(get)]
    completion: Option<String>,
    #[pyo3(get)]
    failures: Vec<PySecurityFailure>,
}

#[pymethods]
impl PySecurityEvent {
    #[getter]
    fn result(&self, py: Python<'_>) -> Option<PyObject> {
        self.result.as_ref().map(|result| result.clone_ref(py))
    }

    #[getter]
    fn progress(&self, py: Python<'_>) -> Option<PyObject> {
        self.progress
            .as_ref()
            .map(|progress| progress.clone_ref(py))
    }
}

#[pyclass]
#[derive(Clone)]
struct PyRequestState {
    #[pyo3(get)]
    state: String,
    #[pyo3(get)]
    completion: Option<String>,
    #[pyo3(get)]
    failures: Vec<PySecurityFailure>,
}

#[pyclass]
#[derive(Clone)]
struct PyLevelReadiness {
    #[pyo3(get)]
    state: String,
    #[pyo3(get)]
    failures: Vec<PySecurityFailure>,
}

#[pyclass]
#[derive(Clone)]
struct PyRuntimeReadiness {
    #[pyo3(get)]
    l1: PyLevelReadiness,
    #[pyo3(get)]
    l2: PyLevelReadiness,
    #[pyo3(get)]
    l3: PyLevelReadiness,
}

impl From<SecurityFailure> for PySecurityFailure {
    fn from(failure: SecurityFailure) -> Self {
        Self {
            stage: failure.stage.as_str().to_string(),
            level: failure.level.map(|level| level.as_str().to_string()),
            detector_id: failure.detector_id,
            kind: failure.kind.as_str().to_string(),
            retryable: failure.retryable,
            message: failure.message,
        }
    }
}

fn completion_parts(completion: SecurityRequestCompletion) -> (String, Vec<PySecurityFailure>) {
    match completion {
        SecurityRequestCompletion::Complete => ("complete".to_string(), Vec::new()),
        SecurityRequestCompletion::Degraded { failures } => (
            "degraded".to_string(),
            failures.into_iter().map(PySecurityFailure::from).collect(),
        ),
        SecurityRequestCompletion::Failed { failures } => (
            "failed".to_string(),
            failures.into_iter().map(PySecurityFailure::from).collect(),
        ),
    }
}

fn security_event(py: Python<'_>, event: QueuedSecurityEvent) -> PyResult<PySecurityEvent> {
    let (event_type, queued) = match event {
        QueuedSecurityEvent::Result(queued) => ("result", queued),
        QueuedSecurityEvent::Provisional(queued) => ("provisional", queued),
        QueuedSecurityEvent::Progress(progress) => {
            return Ok(PySecurityEvent {
                event_type: "progress".to_string(),
                request_id: progress.request_id.clone(),
                result: None,
                progress: Some(py_serde::to_py(&mut PyStrings::new(py), &progress)?.unbind()),
                completion: None,
                failures: Vec::new(),
            })
        }
        QueuedSecurityEvent::Finished {
            request_id,
            completion,
        } => {
            let (completion, failures) = completion_parts(completion);
            return Ok(PySecurityEvent {
                event_type: "finished".to_string(),
                request_id,
                result: None,
                progress: None,
                completion: Some(completion),
                failures,
            });
        }
    };
    let result = py_serde::to_py(&mut PyStrings::new(py), &queued)?;
    let matched_rules = matched_rules(&queued.result);
    let request_id = queued.request_id.clone();
    release(queued, matched_rules);
    Ok(PySecurityEvent {
        event_type: event_type.to_string(),
        request_id,
        result: Some(result.unbind()),
        progress: None,
        completion: None,
        failures: Vec::new(),
    })
}

impl From<SecurityRequestState> for PyRequestState {
    fn from(state: SecurityRequestState) -> Self {
        match state {
            SecurityRequestState::Running => Self {
                state: "running".to_string(),
                completion: None,
                failures: Vec::new(),
            },
            SecurityRequestState::Finished(completion) => {
                let (completion, failures) = completion_parts(completion);
                Self {
                    state: "finished".to_string(),
                    completion: Some(completion),
                    failures,
                }
            }
        }
    }
}

impl From<SecurityLevelReadiness> for PyLevelReadiness {
    fn from(readiness: SecurityLevelReadiness) -> Self {
        match readiness {
            SecurityLevelReadiness::Ready => Self {
                state: "ready".to_string(),
                failures: Vec::new(),
            },
            SecurityLevelReadiness::NotConfigured => Self {
                state: "not_configured".to_string(),
                failures: Vec::new(),
            },
            SecurityLevelReadiness::NotReady { failures } => Self {
                state: "not_ready".to_string(),
                failures: failures.into_iter().map(PySecurityFailure::from).collect(),
            },
        }
    }
}

/// Asset readiness has runtime readiness's shape.
impl From<SecurityAssetReadiness> for PyRuntimeReadiness {
    fn from(readiness: SecurityAssetReadiness) -> Self {
        Self::from(SecurityRuntimeReadiness {
            l1: readiness.l1,
            l2: readiness.l2,
            l3: readiness.l3,
        })
    }
}

impl From<SecurityRuntimeReadiness> for PyRuntimeReadiness {
    fn from(readiness: SecurityRuntimeReadiness) -> Self {
        Self {
            l1: PyLevelReadiness::from(readiness.l1),
            l2: PyLevelReadiness::from(readiness.l2),
            l3: PyLevelReadiness::from(readiness.l3),
        }
    }
}

#[pymodule]
fn _patronus_ark(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(normalize_text, m)?)?;
    m.add_class::<SecurityGateway>()?;
    m.add_class::<PySecurityFailure>()?;
    m.add_class::<PySecurityEvent>()?;
    m.add_class::<PyRequestState>()?;
    m.add_class::<PyLevelReadiness>()?;
    m.add_class::<PyRuntimeReadiness>()?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
