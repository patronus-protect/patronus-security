// SPDX-License-Identifier: MIT OR Apache-2.0
//! Node binding of Patronus Ark Core, with the API of the Python binding: a `Scanner` with `scan`,
//! `shellVerdict` and `toolVerdict`, `redact` and
//! `extractFile`. Reports and verdicts are plain objects.
use napi::{bindgen_prelude::*, Env, Task};
use napi_derive::napi;
use patronus_ark_core::{
    detectors::shell::{Facts, ShellContext},
    detectors::tool::{Json, ToolCall, ToolFacts},
    files::{self, FileText},
    parse_each, DynamicPiiRequestConfig, ScanControl, ScanError, Scanner as CoreScanner,
    SecurityCategory, TEXT_CATEGORIES,
};
use serde_json::Value;
use std::{
    sync::{Mutex, MutexGuard},
    time::Duration,
};

fn invalid(message: impl std::fmt::Display) -> Error {
    Error::new(Status::InvalidArg, message.to_string())
}

fn scan_error(error: ScanError) -> Error {
    match error {
        ScanError::Config(_) => invalid(error),
        _ => Error::from_reason(error.to_string()),
    }
}

/// The `code` of the error `shellVerdict` and `toolVerdict` throw while the `l1` gate or the
/// model's `models` gate switches Cat or Husky off.
const GATED_OFF: &str = "GatedOff";

/// `error` with its status as a `code` string, for the verdicts' errors.
fn coded(error: Error) -> Error<String> {
    Error::new(error.status.as_ref().to_string(), error.reason)
}

/// A verdict's error: [`GATED_OFF`] when the gates switch the model off.
fn verdict_error(error: ScanError) -> Error<String> {
    match error {
        ScanError::GatedOff { .. } => Error::new(GATED_OFF.to_string(), error.to_string()),
        _ => coded(scan_error(error)),
    }
}

/// Options of `Scanner.scan`.
#[napi(object)]
pub struct ScanOptions {
    /// Categories to scan; unset: every category of the scanner.
    pub categories: Option<Vec<String>>,
    /// Give up after this many milliseconds.
    pub timeout_ms: Option<u32>,
    /// The request's JSON metadata, which `metadata` conditions of the conditional gates read.
    pub metadata: Option<Value>,
    /// This scan's dynamic PII labels, thresholds and experts, replacing the config's
    /// `dynamic_pii` (keys as in Python); its experts must be ones the scanner loaded.
    #[napi(
        ts_type = "{ labels: string[]; threshold?: number; label_thresholds?: Record<string, number>; experts?: string[]; assignments?: Record<string, { expert: string; tag: string }>; conditional_labels?: Array<{ labels: string[]; when: { pipeline: string; classes: string[] } }>; conditional_experts?: Array<{ experts: string[]; when: { pipeline: string; classes: string[] } }> }"
    )]
    pub dynamic_pii: Option<Value>,
}

/// Options of `Scanner.shellVerdict`: the context the command runs in.
#[napi(object)]
pub struct ShellOptions {
    pub cwd: Option<String>,
    pub home: Option<String>,
    pub repo_root: Option<String>,
    pub dialect: Option<String>,
    /// `facts` of earlier verdicts of the same session, oldest first.
    pub prior_facts: Option<Vec<Value>>,
    /// Include the command's `facts` in the verdict.
    pub with_facts: Option<bool>,
}

/// Options of `Scanner.toolVerdict`.
#[napi(object)]
pub struct ToolOptions {
    /// `facts` of earlier verdicts of the same session, oldest first.
    pub prior: Option<Vec<Value>>,
    pub known_targets: Option<Vec<String>>,
}

/// Options of `redact`.
#[napi(object)]
pub struct RedactOptions {
    /// Categories whose findings are replaced, spelled as in the config or the report
    /// (`dynamic_pii` or `dynamic-pii`); default: the privacy categories `pii`, `dlp` and
    /// `dynamic_pii`. Attack classes are masked only when named.
    pub categories: Option<Vec<String>>,
    /// The replacement; `{label}` stands for the finding's label. Default `"[{label}]"`.
    pub replacement: Option<String>,
}

/// A Core scanner. Building it loads the rules and models of its configuration (downloading
/// missing models when the configuration allows it); build one per configuration and reuse it.
#[napi]
pub struct Scanner {
    inner: Mutex<CoreScanner>,
}

impl Scanner {
    fn lock(&self) -> Result<MutexGuard<'_, CoreScanner>> {
        self.inner
            .lock()
            .map_err(|_| Error::from_reason("scanner is unusable: an earlier call panicked"))
    }
}

#[napi]
impl Scanner {
    /// `config` is a Core scanner configuration, as in Python; unset: the defaults.
    #[napi(constructor)]
    pub fn new(config: Option<Value>) -> Result<Self> {
        let config = match config {
            Some(config) => serde_json::from_value(config).map_err(invalid)?,
            None => Default::default(),
        };
        Ok(Self {
            inner: Mutex::new(CoreScanner::warmup(config).map_err(scan_error)?),
        })
    }

    /// The scan report of `text`.
    #[napi]
    pub fn scan(&self, text: String, options: Option<ScanOptions>) -> Result<Value> {
        let options = options.unwrap_or(ScanOptions {
            categories: None,
            timeout_ms: None,
            metadata: None,
            dynamic_pii: None,
        });
        let dynamic_pii: Option<DynamicPiiRequestConfig> = options
            .dynamic_pii
            .map(serde_json::from_value)
            .transpose()
            .map_err(invalid)?;
        let categories: Option<Vec<SecurityCategory>> = options
            .categories
            .map(|categories| serde_json::from_value(Value::from(categories)).map_err(invalid))
            .transpose()?;
        let control = match options.timeout_ms {
            Some(ms) => {
                ScanControl::with_timeout(Duration::from_millis(ms.into())).map_err(scan_error)?
            }
            None => ScanControl::default(),
        };
        let report = self
            .lock()?
            .scan_with_dynamic_pii(
                &text,
                categories.as_deref().unwrap_or(&TEXT_CATEGORIES),
                options.metadata.as_ref(),
                dynamic_pii,
                &control,
            )
            .map_err(scan_error)?;
        serde_json::to_value(&report).map_err(|error| Error::from_reason(error.to_string()))
    }

    /// Cat's verdict on a shell command: `{v, decision, policies, p, facts?}`.
    #[napi]
    pub fn shell_verdict(
        &self,
        command: String,
        options: Option<ShellOptions>,
    ) -> Result<Value, String> {
        let options = options.unwrap_or(ShellOptions {
            cwd: None,
            home: None,
            repo_root: None,
            dialect: None,
            prior_facts: None,
            with_facts: None,
        });
        let prior_facts = options.prior_facts.unwrap_or_default();
        let prior = parse_each(&prior_facts, "priorFacts", Facts::from_json)
            .map_err(|error| coded(invalid(error)))?;
        let context = ShellContext {
            cwd: options.cwd,
            home: options.home,
            repo_root: options.repo_root,
            dialect: options.dialect,
        };
        let verdict = self
            .lock()
            .map_err(coded)?
            .shell_verdict(&command, Some(&context), &prior)
            .map_err(verdict_error)?;
        serde_json::from_str(&verdict.to_json_string(options.with_facts.unwrap_or(false)))
            .map_err(|error| coded(Error::from_reason(error.to_string())))
    }

    /// Husky's assessment of one tool call `{tool, arguments, harness?, description?}`:
    /// `{v, decision, policies, facts, p, probabilities}`.
    #[napi]
    pub fn tool_verdict(&self, call: Value, options: Option<ToolOptions>) -> Result<Value, String> {
        let options = options.unwrap_or(ToolOptions {
            prior: None,
            known_targets: None,
        });
        let call = Json::parse(&call.to_string())
            .and_then(|call| ToolCall::from_json(&call))
            .map_err(|error| coded(invalid(format!("call: {error}"))))?;
        let prior_facts = options.prior.unwrap_or_default();
        let prior = parse_each(&prior_facts, "prior", ToolFacts::from_json)
            .map_err(|error| coded(invalid(error)))?;
        let assessment = self
            .lock()
            .map_err(coded)?
            .tool_verdict(&call, &prior, &options.known_targets.unwrap_or_default())
            .map_err(verdict_error)?;
        Ok(assessment.to_json())
    }
}

/// `text` with the findings of `report` (from scanning exactly `text`) replaced.
#[napi]
pub fn redact(text: String, report: Value, options: Option<RedactOptions>) -> Result<String> {
    let options = options.unwrap_or(RedactOptions {
        categories: None,
        replacement: None,
    });
    let native = report
        .get("native")
        .ok_or_else(|| invalid("report has no `native` list"))?;
    let replacement = options.replacement.as_deref().unwrap_or("[{label}]");
    let categories: Option<Vec<&str>> = options
        .categories
        .as_ref()
        .map(|categories| categories.iter().map(String::as_str).collect());
    patronus_ark_core::redaction::redact(&text, native, categories.as_deref(), replacement)
        .map_err(invalid)
}

/// What `extractFile` found: the `text` to scan, or the `note` to show in place of a check.
#[napi(object)]
pub struct ExtractedFile {
    pub text: Option<String>,
    pub note: Option<String>,
}

pub struct ExtractFile(Buffer);

impl Task for ExtractFile {
    type Output = FileText;
    type JsValue = ExtractedFile;

    fn compute(&mut self) -> Result<FileText> {
        Ok(files::extract(&self.0))
    }

    fn resolve(&mut self, _env: Env, output: FileText) -> Result<ExtractedFile> {
        Ok(match output {
            FileText::Text(text) => ExtractedFile {
                text: Some(text),
                note: None,
            },
            FileText::NotAnalysed(kind) => ExtractedFile {
                text: None,
                note: Some(files::note(kind)),
            },
        })
    }
}

/// The text of a Word, Excel, PowerPoint, PDF or text file, read beside the calling thread.
/// Damaged and encrypted documents, images, archives and other binary files give a `note`
/// instead: they are not checked.
#[napi(ts_return_type = "Promise<ExtractedFile>")]
pub fn extract_file(file: Buffer) -> AsyncTask<ExtractFile> {
    AsyncTask::new(ExtractFile(file))
}

/// The note of `extractFile` for `text` that a tool made from the bytes of a binary file;
/// `null` for other text, which can be scanned.
#[napi]
pub fn undecodable_note(text: String) -> Option<String> {
    files::undecodable(&text).map(files::note)
}
