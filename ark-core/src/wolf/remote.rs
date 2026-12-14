//! Models behind a private Triton server (`PATRONUS_WOLF_TRITON_URL`): its HTTP V2 client
//! ([`TritonClient`]) and Wolf's logits on the model Triton serves for the configured Wolf
//! model and precision, built for the model card's 2048-token windows ([`RemoteWolf`]).
use super::{WolfConfig, WolfManifest};
use crate::{ScanControl, ScanError};
use serde::Deserialize;
use serde_json::json;
use std::{
    io::Read,
    marker::PhantomData,
    sync::mpsc,
    time::{Duration, Instant},
};

/// Rows one request to a Triton model may carry: the plans' and configs' `max_batch_size`.
pub const TRITON_MAX_ROWS: usize = 16;

/// The default of `PATRONUS_WOLF_TRITON_TIMEOUT_MS`: a full batch of 2048-token windows on a
/// busy server fits in it; a scan's own deadline still stops the wait first. The Triton models
/// of Wolf and the engine hold a request in their queue as long (`default_timeout_microseconds`):
/// a shorter queue bound would only turn a wait the client still makes into a failure.
pub const TRITON_DEFAULT_TIMEOUT_MS: u64 = 10_000;

/// The Triton model of Wolf `spec` at its pinned revision and `precision` (the export's name,
/// such as `fp32`), for windows up to the model card's 2048 tokens.
pub fn wolf_triton_model(spec: &super::WolfModelSpec, precision: &str) -> String {
    format!(
        "{}_{}_{precision}_2048",
        spec.id.replace('-', "_"),
        spec.revision
    )
}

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

/// The datatype of a Triton output and how its JSON values are read: INT64 as exact integers
/// (`i64`, never through a float), FP32 as finite numbers (`f64`).
pub trait TritonValue: Sized {
    const DATATYPE: &'static str;
    fn from_json(value: &serde_json::Number) -> Option<Self>;
}

impl TritonValue for i64 {
    const DATATYPE: &'static str = "INT64";
    fn from_json(value: &serde_json::Number) -> Option<Self> {
        value.as_i64()
    }
}

impl TritonValue for f64 {
    const DATATYPE: &'static str = "FP32";
    fn from_json(value: &serde_json::Number) -> Option<Self> {
        value.as_f64().filter(|value| value.is_finite())
    }
}

/// One output a request asks for: its name and values per row, of datatype `T`.
pub struct TritonOutput<'a, T> {
    pub name: &'a str,
    pub width: usize,
    datatype: PhantomData<T>,
}

impl<'a, T: TritonValue> TritonOutput<'a, T> {
    pub const fn new(name: &'a str, width: usize) -> Self {
        Self {
            name,
            width,
            datatype: PhantomData,
        }
    }
}

mod sealed {
    pub trait Sealed {}

    /// The outputs of a Triton response not taken yet, of `rows` rows each.
    pub struct Outputs {
        pub(super) model: String,
        pub(super) rows: usize,
        pub(super) outputs: Vec<super::Output>,
    }
}

/// The outputs of a request: one [`TritonOutput`], or a pair of them. `Values` holds the values
/// of each, row-major, in the same shape: `Vec<T>` for one output, a pair of them for a pair.
pub trait TritonOutputs: sealed::Sealed {
    type Values;
    /// Calls `visit` with each output's name and values per row, in order.
    fn each(&self, visit: &mut dyn FnMut(&str, usize));
    /// The values of each output, which must have its datatype and shape `[rows, width]`.
    fn take(&self, outputs: &mut sealed::Outputs) -> Result<Self::Values, ScanError>;
}

impl<T: TritonValue> sealed::Sealed for TritonOutput<'_, T> {}

impl<T: TritonValue> TritonOutputs for TritonOutput<'_, T> {
    type Values = Vec<T>;

    fn each(&self, visit: &mut dyn FnMut(&str, usize)) {
        visit(self.name, self.width);
    }

    fn take(&self, outputs: &mut sealed::Outputs) -> Result<Vec<T>, ScanError> {
        let invalid = || {
            inference_error(format!(
                "invalid Triton output {} of {}",
                self.name, outputs.model
            ))
        };
        let index = outputs
            .outputs
            .iter()
            .position(|output| output.name == self.name)
            .ok_or_else(|| {
                inference_error(format!(
                    "missing Triton output {} of {}",
                    self.name, outputs.model
                ))
            })?;
        let output = outputs.outputs.swap_remove(index);
        if output.datatype != T::DATATYPE
            || output.shape != [outputs.rows, self.width]
            || output.data.len() != outputs.rows * self.width
        {
            return Err(invalid());
        }
        output
            .data
            .iter()
            .map(T::from_json)
            .collect::<Option<_>>()
            .ok_or_else(invalid)
    }
}

impl<A: TritonOutputs, B: TritonOutputs> sealed::Sealed for (A, B) {}

impl<A: TritonOutputs, B: TritonOutputs> TritonOutputs for (A, B) {
    type Values = (A::Values, B::Values);

    fn each(&self, visit: &mut dyn FnMut(&str, usize)) {
        self.0.each(visit);
        self.1.each(visit);
    }

    fn take(&self, outputs: &mut sealed::Outputs) -> Result<Self::Values, ScanError> {
        Ok((self.0.take(outputs)?, self.1.take(outputs)?))
    }
}

impl TritonClient {
    /// The client of `PATRONUS_WOLF_TRITON_URL`, `None` when it is unset or empty; its timeout is
    /// `PATRONUS_WOLF_TRITON_TIMEOUT_MS` (1 to 30000, default 10000).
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
            Err(std::env::VarError::NotPresent) => TRITON_DEFAULT_TIMEOUT_MS,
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
            .map_err(|error| inference_error(triton_request_error(model, error)))
    }

    /// Version 1 of `model` on `rows` rows of `inputs`: per requested output, its `width` values
    /// for each row, row-major. The response must name the model and version 1 and give exactly
    /// the requested outputs with their datatype and shape `[rows, width]`, in at most 64 KiB
    /// plus 64 bytes per value.
    pub fn infer<O: TritonOutputs>(
        &self,
        model: &str,
        rows: usize,
        inputs: &[TritonInput<'_>],
        outputs: &O,
        control: &ScanControl,
    ) -> Result<O::Values, ScanError> {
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
        let (mut requested, mut width) = (Vec::new(), 0);
        outputs.each(&mut |name, values| {
            requested.push(json!({"name": name}));
            width += values;
        });
        let body = json!({"inputs": inputs, "outputs": requested}).to_string();
        let limit = response_limit(rows * width);
        let remaining = control
            .deadline()
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
            .unwrap_or(self.timeout);
        control.check()?;
        let timeout = self.timeout.min(remaining);
        let agent = self.agent.clone();
        let endpoint = format!("{}/v2/models/{model}/versions/1/infer", self.endpoint);
        let name = model.to_string();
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
                        .map_err(|error| inference_error(triton_request_error(&name, error)))?;
                    let mut body = Vec::new();
                    response
                        .into_reader()
                        .take(limit + 1)
                        .read_to_end(&mut body)
                        .map_err(inference_error)?;
                    if body.len() as u64 > limit {
                        return Err(inference_error(format!(
                            "Triton response of {name} is larger than {limit} bytes"
                        )));
                    }
                    serde_json::from_slice::<InferResponse>(&body).map_err(inference_error)
                })();
                let _ = sender.send(result);
            })
            .map_err(inference_error)?;
        await_response(receiver, control)?.validate(model, rows, outputs)
    }
}

/// The most bytes a response with `values` output values may take: any JSON number with its
/// separator and whitespace fits in 64 bytes, the envelope (model, version, output names,
/// datatypes and shapes) in 64 KiB.
fn response_limit(values: usize) -> u64 {
    (64 * 1024 + 64 * values) as u64
}

/// Wolf on Triton: the model of the configured Wolf size and precision.
pub(super) struct RemoteWolf {
    client: TritonClient,
    model: String,
}

impl RemoteWolf {
    /// The remote Wolf of `config` when `PATRONUS_WOLF_TRITON_URL` is set: Triton serves its
    /// model at the bundle's precision (`manifest`), in batches of at most [`TRITON_MAX_ROWS`]
    /// windows. The model must report ready.
    pub(super) fn from_env(
        config: &WolfConfig,
        manifest: &WolfManifest,
        batch_size: usize,
    ) -> Result<Option<Self>, ScanError> {
        let Some(client) = TritonClient::from_env()? else {
            return Ok(None);
        };
        if batch_size > TRITON_MAX_ROWS {
            return Err(ScanError::Config(format!(
                "remote Wolf (PATRONUS_WOLF_TRITON_URL) runs batches of at most \
                 {TRITON_MAX_ROWS} windows"
            )));
        }
        let model = wolf_triton_model(config.model.spec(), &manifest.precision);
        client.ready(&model)?;
        Ok(Some(Self { client, model }))
    }

    /// The client of the Triton server.
    pub(super) fn client(&self) -> &TritonClient {
        &self.client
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
            &self.model,
            rows,
            &[
                TritonInput::Int64("input_ids", ids),
                TritonInput::Int64("attention_mask", mask),
            ],
            &TritonOutput::<f64>::new("logits", 2),
            control,
        )?;
        Ok(logits.as_chunks::<2>().0.to_vec())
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
    /// As JSON gives them, so an INT64 value is read as an integer, never through a float.
    data: Vec<serde_json::Number>,
}

impl InferResponse {
    fn validate<O: TritonOutputs>(
        self,
        model: &str,
        rows: usize,
        expected: &O,
    ) -> Result<O::Values, ScanError> {
        let mut count = 0;
        expected.each(&mut |_, _| count += 1);
        if self.model_name != model || self.model_version != "1" || self.outputs.len() != count {
            return Err(inference_error(format!(
                "unexpected Triton model or output count for {model}"
            )));
        }
        expected.take(&mut sealed::Outputs {
            model: self.model_name,
            rows,
            outputs: self.outputs,
        })
    }
}

/// What failed in a request for Triton's `model`: the HTTP status and the reason Triton gives
/// (the `error` of its JSON body, or the body, read up to 1 KiB), such as a model that is not
/// ready or a request that waited too long in its queue; or the transport's error, such as a
/// timeout. Every Triton client of Ark reports its failures with it.
pub fn triton_request_error(model: &str, error: ureq::Error) -> String {
    match error {
        ureq::Error::Status(status, response) => {
            let mut body = String::new();
            // An unreadable body leaves the status alone to tell what failed.
            let _ = response.into_reader().take(1024).read_to_string(&mut body);
            let reason = serde_json::from_str::<serde_json::Value>(&body)
                .ok()
                .and_then(|value| value["error"].as_str().map(str::to_string))
                .unwrap_or(body);
            format!("Triton model {model}: HTTP {status}: {}", reason.trim())
        }
        error => format!("Triton model {model}: {error}"),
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
    use std::io::{BufRead, BufReader, Write};

    const LOGITS: TritonOutput<'static, f64> = TritonOutput::new("logits", 2);
    const LAYER: TritonOutput<'static, i64> = TritonOutput::new("exit_layer", 1);

    fn validate<O: TritonOutputs>(
        response: serde_json::Value,
        model: &str,
        rows: usize,
        outputs: &O,
    ) -> Result<O::Values, ScanError> {
        serde_json::from_value::<InferResponse>(response)
            .unwrap()
            .validate(model, rows, outputs)
    }

    #[test]
    fn validates_triton_model_and_outputs() {
        let model = "wolf";
        let valid = json!({"model_name": model, "model_version": "1", "outputs": [
            {"name": "logits", "datatype": "FP32", "shape": [2, 2], "data": [0.1, 0.2, 0.3, 0.4]}
        ]});
        assert_eq!(
            validate(valid.clone(), model, 2, &LOGITS).unwrap(),
            [0.1, 0.2, 0.3, 0.4]
        );
        for malformed in [
            json!({"model_name": "lion", "model_version": "1", "outputs": valid["outputs"]}),
            json!({"model_name": model, "model_version": "2", "outputs": valid["outputs"]}),
            json!({"model_name": model, "model_version": "1", "outputs": [{"name": "logits", "datatype": "FP16", "shape": [2, 2], "data": [0.1, 0.2, 0.3, 0.4]}]}),
            json!({"model_name": model, "model_version": "1", "outputs": [{"name": "logits", "datatype": "FP32", "shape": [2, 1], "data": [0.1, 0.2]}]}),
            json!({"model_name": model, "model_version": "1", "outputs": [{"name": "other", "datatype": "FP32", "shape": [2, 2], "data": [0.1, 0.2, 0.3, 0.4]}]}),
        ] {
            assert!(validate(malformed, model, 2, &LOGITS).is_err());
        }
        // Several outputs come back in the requested order, whatever order Triton sends.
        let two = json!({"model_name": "engine", "model_version": "1", "outputs": [
            {"name": "logits", "datatype": "FP32", "shape": [1, 2], "data": [1.0, 2.0]},
            {"name": "exit_layer", "datatype": "INT64", "shape": [1, 1], "data": [4]}
        ]});
        assert_eq!(
            validate(two.clone(), "engine", 1, &(LAYER, LOGITS)).unwrap(),
            (vec![4], vec![1.0, 2.0])
        );
        // Each output once: a pair asking twice for one output is refused.
        assert!(validate(two, "engine", 1, &(LOGITS, LOGITS)).is_err());
    }

    /// Regression: INT64 values were read as floats, so a fraction or an integer beyond 2^53
    /// passed as a layer. They are integers now, exactly.
    #[test]
    fn int64_outputs_are_read_as_exact_integers() {
        let response = |data: &str| {
            serde_json::from_str::<serde_json::Value>(&format!(
                r#"{{"model_name": "engine", "model_version": "1", "outputs": [
                    {{"name": "exit_layer", "datatype": "INT64", "shape": [1, 1], "data": [{data}]}}
                ]}}"#
            ))
            .unwrap()
        };
        assert_eq!(
            validate(response("9007199254740993"), "engine", 1, &LAYER).unwrap(),
            [9_007_199_254_740_993]
        );
        for invalid in ["4.5", "4.0", "1e3"] {
            assert!(
                validate(response(invalid), "engine", 1, &LAYER).is_err(),
                "{invalid}"
            );
        }
    }

    /// The response limit holds every response of the requested outputs, with the longest JSON
    /// numbers and a pretty-printed envelope.
    #[test]
    fn the_response_limit_holds_the_longest_responses() {
        let name = "x".repeat(200);
        for (rows, width) in [(1, 1), (TRITON_MAX_ROWS, 2), (TRITON_MAX_ROWS, 3)] {
            let values = vec![json!(-1.234_567_890_123_456_7e-300_f64); rows * width];
            let response = json!({"model_name": name, "model_version": "1", "outputs": [
                {"name": name, "datatype": "FP32", "shape": [rows, width], "data": values}
            ]});
            let printed = serde_json::to_string_pretty(&response).unwrap();
            assert!(printed.len() as u64 <= response_limit(rows * width));
        }
    }

    #[test]
    fn names_the_triton_model_of_the_configured_wolf() {
        assert_eq!(
            wolf_triton_model(super::super::WolfModel::Small.spec(), "fp32"),
            "wolf_defender_small_e3749b44a0f85268347cdfb6818f4ef39e8ff203_fp32_2048"
        );
        assert_eq!(
            wolf_triton_model(super::super::WolfModel::Base.spec(), "fp16"),
            "wolf_defender_base_72b4c2481d3eb6fe1e4b65c19fe160e5f5969476_fp16_2048"
        );
    }

    /// A Triton server that answers every request with `status` and `reply`, one request per
    /// connection: after its answer the server closes the connection the client pools, as a
    /// restart does.
    fn one_reply_server(status: &'static str, reply: String) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let mut socket = socket.unwrap();
                let mut reader = BufReader::new(socket.try_clone().unwrap());
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap() == 0 {
                        break;
                    }
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse::<usize>().unwrap();
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                // Keep-alive: the client pools the connection, which the server then closes.
                write!(
                    socket,
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{reply}",
                    reply.len()
                )
                .unwrap();
                socket.flush().unwrap();
            }
        });
        origin
    }

    fn client(endpoint: String) -> TritonClient {
        TritonClient {
            agent: ureq::AgentBuilder::new().build(),
            endpoint,
            timeout: Duration::from_secs(5),
        }
    }

    /// One row's logits of `model`.
    fn logits(client: &TritonClient, model: &str) -> Result<Vec<f64>, ScanError> {
        client.infer(
            model,
            1,
            &[TritonInput::Int64("input_ids", &[1])],
            &LOGITS,
            &ScanControl::default(),
        )
    }

    /// After the server closed the pooled connection (as a Triton restart does), the next
    /// request opens a new one and gets its answer.
    #[test]
    fn a_request_after_a_server_restart_gets_its_answer() {
        let reply = json!({"model_name": "wolf", "model_version": "1", "outputs": [
            {"name": "logits", "datatype": "FP32", "shape": [1, 2], "data": [0.5, 1.5]}
        ]});
        let client = client(one_reply_server("200 OK", reply.to_string()));
        assert_eq!(logits(&client, "wolf").unwrap(), [0.5, 1.5]);
        // The server has dropped the first connection by now.
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(logits(&client, "wolf").unwrap(), [0.5, 1.5]);
    }

    /// Regression: a response over the read limit was cut at the limit and reported as a JSON
    /// parse error ("EOF while parsing"). It is reported as too large now.
    #[test]
    fn a_response_over_the_limit_is_reported_as_too_large() {
        let limit = response_limit(2);
        let reply = json!({"model_name": "x".repeat(limit as usize), "model_version": "1", "outputs": [
            {"name": "logits", "datatype": "FP32", "shape": [1, 2], "data": [0.5, 1.5]}
        ]});
        let error = logits(
            &client(one_reply_server("200 OK", reply.to_string())),
            "wolf",
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains(&format!(
                "Triton response of wolf is larger than {limit} bytes"
            )),
            "{error}"
        );
    }

    /// Regression: a request Triton refused failed with its status alone ("status code 503"),
    /// so a model that was not ready and a request that timed out in Triton's queue looked
    /// alike. The error names the model and gives Triton's reason now.
    #[test]
    fn a_refused_request_gives_tritons_reason() {
        let reply = json!({"error": "Request timeout expired"});
        let error = logits(
            &client(one_reply_server(
                "503 Service Unavailable",
                reply.to_string(),
            )),
            "wolf",
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("Triton model wolf: HTTP 503: Request timeout expired"),
            "{error}"
        );
        let error = client(one_reply_server("400 Bad Request", String::new()))
            .ready("wolf")
            .unwrap_err()
            .to_string();
        assert!(error.contains("Triton model wolf: HTTP 400"), "{error}");
    }

    /// Regression: Wolf's Triton model rejected a request after 250 ms in its queue, while one
    /// full batch of 2048-token windows takes about 1.5 s on an NVIDIA L4; a second worker's
    /// full batch at the same time failed ("Request timeout expired"). Triton now holds a
    /// request as long as the client waits for it by default.
    #[test]
    fn wolfs_triton_queue_holds_a_request_as_long_as_the_client_waits() {
        let config = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../ark-api/deploy/l3-triton/wolf-config.pbtxt"),
        )
        .unwrap();
        assert!(
            config.contains(&format!(
                "default_timeout_microseconds: {}\n",
                TRITON_DEFAULT_TIMEOUT_MS * 1000
            )),
            "{config}"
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
