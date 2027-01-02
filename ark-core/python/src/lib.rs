// SPDX-License-Identifier: MIT OR Apache-2.0
#![allow(clippy::useless_conversion)] // Generated PyO3 wrappers.
use patronus_ark_core::{
    detectors::shell::{Facts, ShellConfig, ShellContext},
    detectors::tool::{Json, ToolCall, ToolConfig, ToolFacts},
    files::{self, FileText},
    narrowing,
    normalization::{normalize_text as core_normalize_text, TextNormalizationConfig},
    parse_each, warmup, DownloadPolicy, DynamicPiiRequestConfig, ScanControl as Control, ScanError,
    Scanner as CoreScanner, ScannerConfig, SecurityCategory, TEXT_CATEGORIES,
};
use pyo3::{
    exceptions::*,
    prelude::*,
    types::{IntoPyDict, PyBool, PyDict, PyTuple, PyType},
};
use serde::de::DeserializeOwned;
use std::{
    sync::{RwLock, RwLockReadGuard, RwLockWriteGuard},
    time::Duration,
};

/// `error` as the class `patronus_ark_core.errors` maps its `kind` to, the
/// mapping Ark's bindings raise through as well. It takes the GIL itself, so
/// it also runs inside `allow_threads`: every wait for a `Scanner` runs with the
/// GIL released, so no GIL holder waits for a lock held here.
fn scan_error(error: ScanError) -> PyErr {
    Python::with_gil(|py| {
        py.import_bound("patronus_ark_core.errors")
            .and_then(|errors| {
                errors.call_method1("_scan_error", (error.kind(), error.to_string()))
            })
            .map_or_else(|failed| failed, PyErr::from_value_bound)
    })
}

/// The `DeprecationWarning` of `patronus_ark_core._deprecation` for `old`,
/// pointed at the Python caller of the binding (a binding adds no frame).
fn warn_deprecated(py: Python<'_>, old: &str, replacement: &str) -> PyResult<()> {
    py.import_bound("patronus_ark_core._deprecation")?
        .call_method(
            "warn_deprecated",
            (old, replacement),
            Some(&[("stacklevel", 2)].into_py_dict_bound(py)),
        )
        .map(drop)
}

/// A JSON-compatible Python value as JSON text.
fn json_text(py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<String> {
    py.import_bound("json")?
        .call_method1("dumps", (value,))?
        .extract()
}

/// Deserialize JSON text with the Core serde rules; `None` is the default.
fn from_json<T: DeserializeOwned + Default>(text: Option<&str>) -> PyResult<T> {
    text.map_or_else(
        || Ok(T::default()),
        |text| serde_json::from_str(text).map_err(|e| PyValueError::new_err(e.to_string())),
    )
}

/// Deserialize a JSON-compatible Python value with the Core serde rules.
fn config<T: DeserializeOwned + Default>(
    py: Python<'_>,
    value: Option<&Bound<'_, PyAny>>,
) -> PyResult<T> {
    from_json(
        value
            .map(|value| json_text(py, value))
            .transpose()?
            .as_deref(),
    )
}

#[pyclass(module = "patronus_ark_core")]
struct ScanControl {
    inner: Control,
}

#[pymethods]
impl ScanControl {
    #[new]
    #[pyo3(signature = (timeout_ms=None))]
    fn new(timeout_ms: Option<u64>) -> PyResult<Self> {
        Ok(Self {
            inner: match timeout_ms {
                Some(ms) => Control::with_timeout(Duration::from_millis(ms)).map_err(scan_error)?,
                None => Control::default(),
            },
        })
    }
    fn cancel(&self) {
        self.inner.cancel();
    }
    /// Raise `TimeoutError` past the deadline and `CancelledError` once
    /// cancelled; Ark's gateway checks its scans' control with it.
    fn check(&self) -> PyResult<()> {
        self.inner.check().map_err(scan_error)
    }
}

#[pyclass(module = "patronus_ark_core")]
struct Scanner {
    inner: RwLock<CoreScanner>,
    /// The config the scanner was built from, as JSON; `__reduce__` pickles it.
    config: Option<String>,
}

impl Scanner {
    /// The scanner for a call; calls run at once, except during a reload. The
    /// GIL must be released: see [`scan_error`].
    fn read(&self) -> PyResult<RwLockReadGuard<'_, CoreScanner>> {
        self.inner.read().map_err(|_| unusable())
    }

    /// The scanner for a reload, once no call uses it.
    fn write(&self) -> PyResult<RwLockWriteGuard<'_, CoreScanner>> {
        self.inner.write().map_err(|_| unusable())
    }
}

fn unusable() -> PyErr {
    PyRuntimeError::new_err("scanner is unusable: an earlier reload panicked")
}

#[pymethods]
impl Scanner {
    #[new]
    #[pyo3(signature = (config=None))]
    fn new(py: Python<'_>, config: Option<&Bound<'_, PyDict>>) -> PyResult<Self> {
        let text = config.map(|v| json_text(py, v.as_any())).transpose()?;
        let config: ScannerConfig = from_json(text.as_deref())?;
        let scanner = py
            .allow_threads(move || CoreScanner::warmup(config))
            .map_err(scan_error)?;
        Ok(Self {
            inner: RwLock::new(scanner),
            config: text,
        })
    }

    /// Pickle as the config: unpickling builds a new scanner from it.
    fn __reduce__<'py>(
        slf: &Bound<'py, Self>,
    ) -> PyResult<(Bound<'py, PyType>, Bound<'py, PyTuple>)> {
        let py = slf.py();
        let args = match &slf.borrow().config {
            Some(text) => PyTuple::new_bound(
                py,
                [py.import_bound("json")?.call_method1("loads", (text,))?],
            ),
            None => PyTuple::empty_bound(py),
        };
        Ok((slf.get_type(), args))
    }

    /// `metadata`: the request's JSON metadata, which `metadata` conditions
    /// of the conditional gates read. `dynamic_pii`: this scan's dynamic PII
    /// labels, thresholds and experts, replacing the config's
    /// (`Scanner::scan_with_dynamic_pii`).
    #[pyo3(signature = (text, *, categories=None, control=None, metadata=None, dynamic_pii=None))]
    fn scan(
        &self,
        py: Python<'_>,
        text: String,
        categories: Option<&Bound<'_, PyAny>>,
        control: Option<&ScanControl>,
        metadata: Option<&Bound<'_, PyDict>>,
        dynamic_pii: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<PyObject> {
        let dynamic_pii: Option<DynamicPiiRequestConfig> =
            self::config(py, dynamic_pii.map(|dynamic_pii| dynamic_pii.as_any()))?;
        let categories: Option<Vec<SecurityCategory>> = categories
            .map(|categories| self::config(py, Some(categories)))
            .transpose()?;
        let metadata: Option<serde_json::Value> = metadata
            .map(|metadata| self::config(py, Some(metadata.as_any())))
            .transpose()?;
        let control = control.map(|c| c.inner.clone()).unwrap_or_default();
        let output = py.allow_threads(move || {
            control.check().map_err(scan_error)?;
            let scanner = self.read()?;
            let report = scanner
                .scan_with_dynamic_pii(
                    &text,
                    categories.as_deref().unwrap_or(&TEXT_CATEGORIES),
                    metadata.as_ref(),
                    dynamic_pii,
                    &control,
                )
                .map_err(scan_error)?;
            serde_json::to_string(&report).map_err(|e| PyRuntimeError::new_err(e.to_string()))
        })?;
        let report = py.import_bound("json")?.call_method1("loads", (output,))?;
        report.call_method1("setdefault", ("wolf", py.None()))?;
        Ok(report.unbind())
    }

    /// `text`, in which `scan` found an attack, with only the attacks
    /// replaced (`Scanner::narrow_attacks`).
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (text, *, replacement=None, classes=None, scan_ms=None, timeout_ms=None, metadata=None))]
    fn narrow(
        &self,
        py: Python<'_>,
        text: String,
        replacement: Option<String>,
        classes: Option<&Bound<'_, PyAny>>,
        scan_ms: Option<u64>,
        timeout_ms: Option<u64>,
        metadata: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<PyObject> {
        let classes: Vec<SecurityCategory> = self::config(py, classes)?;
        let metadata: Option<serde_json::Value> = metadata
            .map(|metadata| self::config(py, Some(metadata.as_any())))
            .transpose()?;
        let timeout = timeout_ms.map(Duration::from_millis);
        let timeout =
            timeout.unwrap_or_else(|| narrowing::timeout(scan_ms.map(Duration::from_millis)));
        let control = Control::with_timeout(timeout).map_err(scan_error)?;
        let output = py.allow_threads(move || {
            let replacement = replacement.as_deref().unwrap_or(narrowing::REPLACEMENT);
            // The calling thread does all scans: Python has no limit for more to keep to.
            let alone = |_| None::<()>;
            let scanner = self.read()?;
            let metadata = metadata.as_ref();
            let narrowed =
                scanner.narrow_attacks(&text, replacement, &classes, metadata, &control, alone);
            serde_json::to_string(&narrowed).map_err(|e| PyRuntimeError::new_err(e.to_string()))
        })?;
        Ok(py
            .import_bound("json")?
            .call_method1("loads", (output,))?
            .unbind())
    }

    /// Replace Cat's user policies and allowlist at runtime with those of
    /// `shell`, a `shell` config for the same block (`Scanner::reload_shell`);
    /// a refused `shell` leaves the scanner unchanged.
    fn reload_shell(&self, py: Python<'_>, shell: &Bound<'_, PyDict>) -> PyResult<()> {
        let shell: ShellConfig = self::config(py, Some(shell.as_any()))?;
        py.allow_threads(|| self.write()?.reload_shell(shell).map_err(scan_error))
    }

    /// Replace Husky's user policies at runtime with those of `tool`, a
    /// `tool` config for the same block (`Scanner::reload_tool`); a refused
    /// `tool` leaves the scanner unchanged.
    fn reload_tool(&self, py: Python<'_>, tool: &Bound<'_, PyDict>) -> PyResult<()> {
        let tool: ToolConfig = self::config(py, Some(tool.as_any()))?;
        py.allow_threads(|| self.write()?.reload_tool(tool).map_err(scan_error))
    }

    #[pyo3(signature = (command, *, cwd=None, home=None, repo_root=None, dialect=None, prior_facts=None, with_facts=false))]
    #[allow(clippy::too_many_arguments)]
    fn shell_verdict(
        &self,
        py: Python<'_>,
        command: String,
        cwd: Option<String>,
        home: Option<String>,
        repo_root: Option<String>,
        dialect: Option<String>,
        prior_facts: Option<&Bound<'_, PyAny>>,
        with_facts: bool,
    ) -> PyResult<PyObject> {
        let context = ShellContext {
            cwd,
            home,
            repo_root,
            dialect,
        };
        let prior: Vec<serde_json::Value> = self::config(py, prior_facts)?;
        let output = py.allow_threads(move || {
            let prior_facts = parse_each(&prior, "prior_facts", Facts::from_json)
                .map_err(PyValueError::new_err)?;
            let scanner = self.read()?;
            let verdict = scanner
                .shell_verdict(&command, Some(&context), &prior_facts)
                .map_err(scan_error)?;
            Ok::<_, PyErr>(verdict.to_json_string(with_facts))
        })?;
        Ok(py
            .import_bound("json")?
            .call_method1("loads", (output,))?
            .unbind())
    }

    /// Husky's assessment of one tool call `{"tool", "arguments", "harness"?,
    /// "description"?}`: `{"v", "decision", "policies", "facts", "p",
    /// "probabilities"}`. `prior` is the deprecated name of `prior_facts`.
    #[pyo3(signature = (call, *, prior_facts=None, known_targets=None, prior=None))]
    fn tool_verdict(
        &self,
        py: Python<'_>,
        call: &Bound<'_, PyAny>,
        prior_facts: Option<&Bound<'_, PyAny>>,
        known_targets: Option<&Bound<'_, PyAny>>,
        prior: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<PyObject> {
        let prior_facts = match (prior_facts, prior) {
            (Some(_), Some(_)) => {
                return Err(PyTypeError::new_err(
                    "tool_verdict takes prior_facts or its deprecated name prior, not both",
                ))
            }
            (None, Some(prior)) => {
                warn_deprecated(
                    py,
                    "tool_verdict(prior=...)",
                    "tool_verdict(prior_facts=...)",
                )?;
                Some(prior)
            }
            (prior_facts, None) => prior_facts,
        };
        let call = json_text(py, call)?;
        let prior: Vec<serde_json::Value> = self::config(py, prior_facts)?;
        let known_targets: Vec<String> = self::config(py, known_targets)?;
        let output = py.allow_threads(move || {
            let call = Json::parse(&call)
                .and_then(|call| ToolCall::from_json(&call))
                .map_err(|error| PyValueError::new_err(format!("call: {error}")))?;
            let prior_facts = parse_each(&prior, "prior_facts", ToolFacts::from_json)
                .map_err(PyValueError::new_err)?;
            let scanner = self.read()?;
            let assessment = scanner
                .tool_verdict(&call, &prior_facts, &known_targets)
                .map_err(scan_error)?;
            Ok::<_, PyErr>(assessment.to_json().to_string())
        })?;
        Ok(py
            .import_bound("json")?
            .call_method1("loads", (output,))?
            .unbind())
    }
}

/// The `normalize_text` step names that predate the canonical ones, with the
/// step each stands for; they keep working and warn.
const NORMALIZATION_ALIASES: [(&str, &str); 8] = [
    ("html", "html_entities"),
    ("decode_html_entities", "html_entities"),
    ("unicode_nfkc", "nfkc"),
    ("unicode_normalization", "nfkc"),
    ("homoglyphs", "confusables"),
    ("unicode_format_characters", "format_characters"),
    ("zero_width", "format_characters"),
    ("collapse_whitespace", "whitespace"),
];

/// `text` normalized for scanning (Core's `normalization::normalize_text`).
/// `configs` switches single steps on or off by their name (`html_entities`,
/// `nfkc`, `confusables`, `format_characters`, `whitespace`, `trim`); an
/// omitted step is on.
#[pyfunction]
#[pyo3(signature = (text, configs=None))]
fn normalize_text(
    py: Python<'_>,
    text: String,
    configs: Option<&Bound<'_, PyAny>>,
) -> PyResult<String> {
    let mut config = TextNormalizationConfig::default();
    if let Some(configs) = configs {
        let configs = configs
            .downcast::<PyDict>()
            .map_err(|_| PyValueError::new_err("configs must be a dict"))?;
        for (key, value) in configs {
            let key = key.str()?.to_string();
            let step = match NORMALIZATION_ALIASES
                .iter()
                .find(|(alias, _)| *alias == key)
            {
                Some(&(alias, step)) => {
                    warn_deprecated(
                        py,
                        &format!("normalize_text configs key {alias}"),
                        &format!("normalize_text configs key {step}"),
                    )?;
                    step
                }
                None => key.as_str(),
            };
            let enabled = value
                .downcast::<PyBool>()
                .map_err(|_| PyValueError::new_err(format!("configs.{key} must be a boolean")))?
                .is_true();
            match step {
                "html_entities" => config.html_entities = enabled,
                "nfkc" => config.nfkc = enabled,
                "confusables" => config.confusables = enabled,
                "format_characters" => config.format_characters = enabled,
                "whitespace" => config.whitespace = enabled,
                "trim" => config.trim = enabled,
                _ => {
                    return Err(PyValueError::new_err(format!(
                        "unknown normalize_text config: {key}"
                    )))
                }
            }
        }
    }
    Ok(py.allow_threads(move || core_normalize_text(&text, &config)))
}

/// Download (under `download`) and verify the model files `config` needs,
/// without loading a model: what `Scanner(config)` does before it loads them.
#[pyfunction]
#[pyo3(signature = (config=None))]
fn prepare_assets(py: Python<'_>, config: Option<&Bound<'_, PyDict>>) -> PyResult<()> {
    let config: ScannerConfig = self::config(py, config.map(|v| v.as_any()))?;
    py.allow_threads(|| warmup::prepare_assets(&config))
        .map_err(scan_error)
}

/// Whether the model files `config` needs are in place and verified:
/// [`prepare_assets`] with `download: never`, so it never downloads and loads
/// no model. `{"ready": bool, "error": str | None}`; an invalid config raises.
#[pyfunction]
#[pyo3(signature = (config=None))]
fn asset_readiness(py: Python<'_>, config: Option<&Bound<'_, PyDict>>) -> PyResult<PyObject> {
    let config: ScannerConfig = self::config(py, config.map(|v| v.as_any()))?;
    let config = ScannerConfig {
        download: DownloadPolicy::Never,
        ..config
    };
    let error = match py.allow_threads(|| warmup::prepare_assets(&config)) {
        Ok(()) => None,
        Err(error @ ScanError::Config(_)) => return Err(scan_error(error)),
        Err(error) => Some(error.to_string()),
    };
    let readiness = PyDict::new_bound(py);
    readiness.set_item("ready", error.is_none())?;
    readiness.set_item("error", error)?;
    Ok(readiness.into_any().unbind())
}

/// The model cache root when a config names no `cache_root`:
/// `<user cache>/patronus_ark`; `None` without a user cache directory.
#[pyfunction]
fn default_cache_root() -> Option<std::path::PathBuf> {
    warmup::model_cache_root(None).ok()
}

/// Where `config`'s models live: `cache_root` (the model cache root; `None`
/// without one) and the bundle directory or block file of each configured
/// model (`wolf`, `tiger_guard`, `shell`, `tool`, `routing` when it is on, and
/// `mglinerx` when dynamic PII runs).
#[pyfunction]
#[pyo3(signature = (config=None))]
fn model_paths(py: Python<'_>, config: Option<&Bound<'_, PyDict>>) -> PyResult<PyObject> {
    let config: ScannerConfig = self::config(py, config.map(|v| v.as_any()))?;
    let resolved = config.resolved().map_err(scan_error)?;
    let paths = PyDict::new_bound(py);
    paths.set_item(
        "cache_root",
        warmup::model_cache_root(config.cache_root.as_deref()).ok(),
    )?;
    #[cfg(feature = "wolf")]
    if let Some(wolf) = &resolved.wolf {
        paths.set_item("wolf", &wolf.bundle_dir)?;
    }
    #[cfg(feature = "wolf")]
    if let Some(tiger) = &resolved.tiger_guard {
        paths.set_item("tiger_guard", &tiger.bundle_dir)?;
    }
    if let Some(shell) = &resolved.shell {
        paths.set_item("shell", &shell.block_path)?;
    }
    if let Some(tool) = &resolved.tool {
        paths.set_item("tool", &tool.block_path)?;
    }
    if resolved.routing.enabled {
        paths.set_item("routing", &resolved.routing.block_path)?;
    }
    #[cfg(feature = "wolf")]
    if config.active_dynamic_pii().is_some() {
        if let Ok(root) = warmup::model_cache_root(config.cache_root.as_deref()) {
            paths.set_item("mglinerx", patronus_ark_core::mglinerx::MGLINERX.dir(&root))?;
        }
    }
    Ok(paths.into_any().unbind())
}

/// The words of a seed word list the DLP rules check, in list order:
/// `bip39_<language>` (`english`, `italian`, `portuguese`, `czech`, `spanish`,
/// `french`) or `monero_english`.
#[pyfunction]
fn seed_word_list(name: &str) -> PyResult<Vec<&'static str>> {
    use patronus_ark_core::detectors::dlp::seed_phrase::{word_list, MONERO_ENGLISH};
    let words = match name {
        "monero_english" => Some(MONERO_ENGLISH),
        _ => name.strip_prefix("bip39_").and_then(word_list),
    }
    .ok_or_else(|| PyValueError::new_err(format!("unknown seed word list: {name}")))?;
    Ok(words.split_whitespace().collect())
}

/// `text` with the evidence spans of `categories` (the privacy categories when
/// `None`) in a scan report's `native` list replaced; `patronus_ark_core.redact`
/// wraps it.
#[pyfunction]
#[pyo3(signature = (text, native, categories, replacement))]
fn redact(
    py: Python<'_>,
    text: &str,
    native: &Bound<'_, PyAny>,
    categories: Option<Vec<String>>,
    replacement: &str,
) -> PyResult<String> {
    let native: serde_json::Value = self::config(py, Some(native))?;
    let categories: Option<Vec<&str>> = categories
        .as_ref()
        .map(|categories| categories.iter().map(String::as_str).collect());
    patronus_ark_core::redaction::redact(text, &native, categories.as_deref(), replacement)
        .map_err(PyValueError::new_err)
}

/// The ids of the registered PII rules, in registry order.
#[pyfunction]
fn pii_rule_ids() -> Vec<&'static str> {
    patronus_ark_core::detectors::pii::pii::PII_PATTERNS
        .iter()
        .map(|pattern| pattern.name)
        .collect()
}

/// `(text, note)` of a file: the text to scan, or the note to show in place of
/// a check; the other one is `None`.
#[pyfunction]
fn extract_file(py: Python<'_>, file: &[u8]) -> (Option<String>, Option<String>) {
    match py.allow_threads(|| files::extract(file)) {
        FileText::Text(text) => (Some(text), None),
        FileText::NotAnalysed(kind) => (None, Some(files::note(kind))),
    }
}

/// The note of `extract_file` for `text` that a tool made from the bytes of a
/// binary file; `None` for other text, which can be scanned.
#[pyfunction]
fn undecodable_note(text: &str) -> Option<String> {
    files::undecodable(text).map(files::note)
}

#[pymodule]
fn _patronus_ark_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Scanner>()?;
    m.add_class::<ScanControl>()?;
    m.add_function(wrap_pyfunction!(seed_word_list, m)?)?;
    m.add_function(wrap_pyfunction!(pii_rule_ids, m)?)?;
    m.add_function(wrap_pyfunction!(redact, m)?)?;
    m.add_function(wrap_pyfunction!(normalize_text, m)?)?;
    m.add_function(wrap_pyfunction!(extract_file, m)?)?;
    m.add_function(wrap_pyfunction!(undecodable_note, m)?)?;
    m.add_function(wrap_pyfunction!(prepare_assets, m)?)?;
    m.add_function(wrap_pyfunction!(asset_readiness, m)?)?;
    m.add_function(wrap_pyfunction!(default_cache_root, m)?)?;
    m.add_function(wrap_pyfunction!(model_paths, m)?)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
