//! Models behind a private Triton server (`PATRONUS_WOLF_TRITON_URL`): its HTTP V2 client
//! ([`TritonClient`]) and Wolf Small's logits on the pinned TensorRT model built for the model
//! card's 2048-token windows ([`RemoteWolf`]).
use super::{LogitOutput, WolfConfig, WolfManifest};
use crate::{ScanControl, ScanError};
use serde::Deserialize;
use serde_json::json;
use std::{
    io::Read,
    sync::mpsc,
    time::{Duration, Instant},
};

/// The Triton model of Wolf Small at its pinned revision, fp16, for windows up to the model
/// card's 2048 tokens.
pub const WOLF_TRITON_MODEL: &str =
    "wolf_defender_small_e3749b44a0f85268347cdfb6818f4ef39e8ff203_fp16_2048";

/// Rows one request to a Triton model may carry: the plans' and configs' `max_batch_size`.
pub const TRITON_MAX_ROWS: usize = 16;

/// The HTTP V2 client of the Triton server at `PATRONUS_WOLF_TRITON_URL`, which serves Wolf and,
/// in Ark, the layered NTDB engine. Requests run on their own thread, so a cancelled or timed-out
/// scan stops waiting at once.
#[derive(Clone)]
pub struct TritonClient {
    agent: ureq::Agent,
    endpoint: String,
    timeout: Duration,
}

/// One input tensor of a Triton request, `[rows, width]` row-major.
pub enum TritonInput<'a> {
    Int64(&'a str, &'a [i64]),
    Fp32(&'a str, &'a [f32]),
}

/// One output a request asks for: its name, Triton datatype and values per row.
pub struct TritonOutput<'a> {
    pub name: &'a str,
    pub datatype: &'a str,
    pub width: usize,
}

impl TritonClient {
    /// The client of `PATRONUS_WOLF_TRITON_URL`, `None` when it is unset or empty; its timeout is
    /// `PATRONUS_WOLF_TRITON_TIMEOUT_MS` (1 to 30000, default 1000).
    pub fn from_env() -> Result<Option<Self>, ScanError> {
        let endpoint = match std::env::var("PATRONUS_WOLF_TRITON_URL") {
            Ok(value) if value.is_empty() => return Ok(None),
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(error) => return Err(ScanError::Config(error.to_string())),
        };
        let url = url::Url::parse(&endpoint).map_err(config_error)?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path() != "/"
        {
            return Err(ScanError::Config(
                "PATRONUS_WOLF_TRITON_URL must be an HTTP(S) origin".into(),
            ));
        }
        let timeout_ms = match std::env::var("PATRONUS_WOLF_TRITON_TIMEOUT_MS") {
            Ok(value) => value.parse::<u64>().map_err(config_error)?,
            Err(std::env::VarError::NotPresent) => 1000,
            Err(error) => return Err(config_error(error)),
        };
        if !(1..=30_000).contains(&timeout_ms) {
            return Err(ScanError::Config(
                "remote Wolf timeout must be between 1 and 30000 ms".into(),
            ));
        }
        Ok(Some(Self {
            agent: ureq::AgentBuilder::new()
                .timeout(Duration::from_millis(timeout_ms))
                .redirects(0)
                .build(),
            endpoint: endpoint.trim_end_matches('/').to_string(),
            timeout: Duration::from_millis(timeout_ms),
        }))
    }

    /// Fails unless version 1 of `model` reports ready.
    pub fn ready(&self, model: &str) -> Result<(), ScanError> {
        self.agent
            .get(&format!(
                "{}/v2/models/{model}/versions/1/ready",
                self.endpoint
            ))
            .call()
            .map(drop)
            .map_err(inference_error)
    }

    /// Version 1 of `model` on `rows` rows of `inputs`: per requested output, its `width` finite
    /// values for each row, row-major. The response must name the model and version 1 and give
    /// exactly the requested outputs with their datatype and shape `[rows, width]`.
    pub fn infer(
        &self,
        model: &str,
        rows: usize,
        inputs: &[TritonInput<'_>],
        outputs: &[TritonOutput<'_>],
        control: &ScanControl,
    ) -> Result<Vec<Vec<f64>>, ScanError> {
        control.check()?;
        if rows == 0 || rows > TRITON_MAX_ROWS {
            return Err(inference_error(format!(
                "a Triton request carries 1 to {TRITON_MAX_ROWS} rows, not {rows}"
            )));
        }
        let inputs = inputs
            .iter()
            .map(|input| {
                let (name, datatype, data, len) = match input {
                    TritonInput::Int64(name, data) => (*name, "INT64", json!(data), data.len()),
                    TritonInput::Fp32(name, data) => (*name, "FP32", json!(data), data.len()),
                };
                if len % rows != 0 {
                    return Err(inference_error(format!(
                        "Triton input {name} does not split into {rows} rows"
                    )));
                }
                Ok(json!({"name": name, "shape": [rows, len / rows], "datatype": datatype, "data": data}))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let body = json!({
            "inputs": inputs,
            "outputs": outputs.iter().map(|output| json!({"name": output.name})).collect::<Vec<_>>(),
        })
        .to_string();
        // Each value prints in at most 32 bytes; the rest is the envelope.
        let limit = 4096 + 32 * rows * outputs.iter().map(|output| output.width).sum::<usize>();
        let remaining = control
            .deadline()
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
            .unwrap_or(self.timeout);
        control.check()?;
        let timeout = self.timeout.min(remaining);
        let agent = self.agent.clone();
        let endpoint = format!("{}/v2/models/{model}/versions/1/infer", self.endpoint);
        let (sender, receiver) = mpsc::channel();
        std::thread::Builder::new()
            .name("triton-request".into())
            .spawn(move || {
                let result = (|| {
                    let response = agent
                        .post(&endpoint)
                        .timeout(timeout)
                        .set("content-type", "application/json")
                        .send_string(&body)
                        .map_err(inference_error)?;
                    serde_json::from_reader::<_, InferResponse>(
                        response.into_reader().take(limit as u64),
                    )
                    .map_err(inference_error)
                })();
                let _ = sender.send(result);
            })
            .map_err(inference_error)?;
        await_response(receiver, control)?.validate(model, rows, outputs)
    }
}

/// Wolf Small on Triton: the pinned TensorRT model [`WOLF_TRITON_MODEL`].
pub(super) struct RemoteWolf {
    client: TritonClient,
}

impl RemoteWolf {
    /// The remote Wolf of `config` when `PATRONUS_WOLF_TRITON_URL` is set: Triton serves only
    /// the pinned Small fp16 export, in batches of at most [`TRITON_MAX_ROWS`] windows. The
    /// model must report ready.
    pub(super) fn from_env(
        config: &WolfConfig,
        manifest: &WolfManifest,
        batch_size: usize,
    ) -> Result<Option<Self>, ScanError> {
        let Some(client) = TritonClient::from_env()? else {
            return Ok(None);
        };
        if config.model != super::WolfModel::Small
            || manifest.revision != super::WolfModel::Small.spec().revision
            || manifest.precision != "fp16"
            || manifest.output_name != "logits"
            || !matches!(manifest.output, LogitOutput::BinaryMargin)
            || batch_size > TRITON_MAX_ROWS
        {
            return Err(ScanError::Config(format!(
                "remote Wolf (PATRONUS_WOLF_TRITON_URL) requires pinned Small FP16 and batch \
                 size at most {TRITON_MAX_ROWS}"
            )));
        }
        client.ready(WOLF_TRITON_MODEL)?;
        Ok(Some(Self { client }))
    }

    /// The two logits (benign, injection) of each of the `rows` rows of the padded window
    /// batch `ids`/`mask`.
    pub(super) fn infer_batch(
        &self,
        ids: &[i64],
        mask: &[i64],
        rows: usize,
        control: &ScanControl,
    ) -> Result<Vec<[f64; 2]>, ScanError> {
        let logits = self.client.infer(
            WOLF_TRITON_MODEL,
            rows,
            &[
                TritonInput::Int64("input_ids", ids),
                TritonInput::Int64("attention_mask", mask),
            ],
            &[TritonOutput {
                name: "logits",
                datatype: "FP32",
                width: 2,
            }],
            control,
        )?;
        Ok(logits[0].as_chunks::<2>().0.to_vec())
    }
}

fn await_response<T>(
    receiver: mpsc::Receiver<Result<T, ScanError>>,
    control: &ScanControl,
) -> Result<T, ScanError> {
    loop {
        control.check()?;
        match receiver.recv_timeout(Duration::from_millis(10)) {
            Ok(result) => {
                control.check()?;
                return result;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(inference_error("Triton request worker stopped"));
            }
        }
    }
}

#[derive(Deserialize)]
struct InferResponse {
    model_name: String,
    model_version: String,
    outputs: Vec<Output>,
}

#[derive(Deserialize)]
struct Output {
    name: String,
    datatype: String,
    shape: Vec<usize>,
    data: Vec<f64>,
}

impl InferResponse {
    fn validate(
        mut self,
        model: &str,
        rows: usize,
        expected: &[TritonOutput<'_>],
    ) -> Result<Vec<Vec<f64>>, ScanError> {
        if self.model_name != model
            || self.model_version != "1"
            || self.outputs.len() != expected.len()
        {
            return Err(inference_error(format!(
                "unexpected Triton model or output count for {model}"
            )));
        }
        expected
            .iter()
            .map(|wanted| {
                let index = self
                    .outputs
                    .iter()
                    .position(|output| output.name == wanted.name)
                    .ok_or_else(|| {
                        inference_error(format!("missing Triton output {}", wanted.name))
                    })?;
                let output = self.outputs.swap_remove(index);
                if output.datatype != wanted.datatype
                    || output.shape != [rows, wanted.width]
                    || output.data.len() != rows * wanted.width
                    || output.data.iter().any(|value| !value.is_finite())
                {
                    return Err(inference_error(format!(
                        "invalid Triton output {} of {model}",
                        wanted.name
                    )));
                }
                Ok(output.data)
            })
            .collect()
    }
}

fn config_error(error: impl std::fmt::Display) -> ScanError {
    ScanError::Config(error.to_string())
}

fn inference_error(error: impl std::fmt::Display) -> ScanError {
    ScanError::Inference(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOGITS: TritonOutput<'static> = TritonOutput {
        name: "logits",
        datatype: "FP32",
        width: 2,
    };

    #[test]
    fn validates_triton_model_and_outputs() {
        let model = WOLF_TRITON_MODEL;
        let valid = json!({"model_name": model, "model_version": "1", "outputs": [
            {"name": "logits", "datatype": "FP32", "shape": [2, 2], "data": [0.1, 0.2, 0.3, 0.4]}
        ]});
        let response: InferResponse = serde_json::from_value(valid.clone()).unwrap();
        assert_eq!(
            response.validate(model, 2, &[LOGITS]).unwrap(),
            [vec![0.1, 0.2, 0.3, 0.4]]
        );
        for malformed in [
            json!({"model_name": "lion", "model_version": "1", "outputs": valid["outputs"]}),
            json!({"model_name": model, "model_version": "2", "outputs": valid["outputs"]}),
            json!({"model_name": model, "model_version": "1", "outputs": [{"name": "logits", "datatype": "FP16", "shape": [2, 2], "data": [0.1, 0.2, 0.3, 0.4]}]}),
            json!({"model_name": model, "model_version": "1", "outputs": [{"name": "logits", "datatype": "FP32", "shape": [2, 1], "data": [0.1, 0.2]}]}),
            json!({"model_name": model, "model_version": "1", "outputs": [{"name": "other", "datatype": "FP32", "shape": [2, 2], "data": [0.1, 0.2, 0.3, 0.4]}]}),
        ] {
            assert!(serde_json::from_value::<InferResponse>(malformed)
                .unwrap()
                .validate(model, 2, &[LOGITS])
                .is_err());
        }
        // Several outputs come back in the requested order, whatever order Triton sends.
        let two = json!({"model_name": "engine", "model_version": "1", "outputs": [
            {"name": "logits", "datatype": "FP32", "shape": [1, 2], "data": [1.0, 2.0]},
            {"name": "exit_layer", "datatype": "INT64", "shape": [1, 1], "data": [4]}
        ]});
        let layer = TritonOutput {
            name: "exit_layer",
            datatype: "INT64",
            width: 1,
        };
        assert_eq!(
            serde_json::from_value::<InferResponse>(two)
                .unwrap()
                .validate("engine", 1, &[layer, LOGITS])
                .unwrap(),
            [vec![4.0], vec![1.0, 2.0]]
        );
    }

    #[test]
    fn remote_wait_obeys_scan_deadline_and_cancellation() {
        let (_sender, receiver) = mpsc::channel::<Result<(), ScanError>>();
        let control = ScanControl::with_timeout(Duration::from_millis(20)).unwrap();
        let start = Instant::now();
        assert!(matches!(
            await_response(receiver, &control),
            Err(ScanError::DeadlineExceeded)
        ));
        assert!(start.elapsed() < Duration::from_millis(500));

        let (_sender, receiver) = mpsc::channel::<Result<(), ScanError>>();
        let control = ScanControl::default();
        let cancelled = control.clone();
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            cancelled.cancel();
        });
        let start = Instant::now();
        assert!(matches!(
            await_response(receiver, &control),
            Err(ScanError::Cancelled)
        ));
        assert!(start.elapsed() < Duration::from_millis(500));
        handle.join().unwrap();
    }
}
