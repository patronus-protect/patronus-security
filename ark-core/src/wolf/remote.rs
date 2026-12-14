//! Models behind a private Triton server (`PATRONUS_WOLF_TRITON_URL`): its HTTP V2 client
//! ([`TritonClient`]) and Wolf's logits on the model Triton serves for the configured Wolf
//! model and precision, built for the model card's 2048-token windows ([`RemoteWolf`]).
use super::{WolfConfig, WolfManifest};
use crate::{ScanControl, ScanError};
use serde::Deserialize;
use serde_json::json;
use std::{
    io::Read,
    sync::mpsc,
    time::{Duration, Instant},
};

/// Rows one request to a Triton model may carry: the plans' and configs' `max_batch_size`.
pub const TRITON_MAX_ROWS: usize = 16;

/// The default of `PATRONUS_WOLF_TRITON_TIMEOUT_MS`: a full batch of 2048-token windows on a
/// busy server fits in it; a scan's own deadline still stops the wait first.
const TRITON_DEFAULT_TIMEOUT_MS: u64 = 10_000;

/// The longest any Triton client of Ark waits for one request: `PATRONUS_WOLF_TRITON_TIMEOUT_MS`,
/// `PATRONUS_GLINER_TRITON_TIMEOUT_MS` and `PATRONUS_UNIFIED_TRITON_TIMEOUT_MS` take 1 to this.
/// Every Triton model of Ark's deployment that queues requests holds one in its queue as long
/// (`default_timeout_microseconds`), so Triton never ends a wait a client may still make; a
/// client with a shorter timeout stops waiting on its own.
pub const TRITON_MAX_TIMEOUT_MS: u64 = 30_000;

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

/// The outputs of a Triton response, each `[rows, width]` as the request asked for it. Each is
/// taken once, by name, as its datatype: INT64 as exact integers, FP32 as finite numbers.
pub struct TritonOutputs {
    model: String,
    rows: usize,
    /// Each output with the values per row the request asked for.
    outputs: Vec<(Output, usize)>,
}

impl TritonOutputs {
    /// The INT64 output `name`, row-major; never read through a float.
    pub fn int64(&mut self, name: &str) -> Result<Vec<i64>, ScanError> {
        self.take(name, "INT64", serde_json::Number::as_i64)
    }

    /// The FP32 output `name`, row-major.
    pub fn fp32(&mut self, name: &str) -> Result<Vec<f32>, ScanError> {
        self.take(name, "FP32", |value| {
            value
                .as_f64()
                .map(|value| value as f32)
                .filter(|value| value.is_finite())
        })
    }

    fn take<T>(
        &mut self,
        name: &str,
        datatype: &str,
        read: impl Fn(&serde_json::Number) -> Option<T>,
    ) -> Result<Vec<T>, ScanError> {
        let index = self
            .outputs
            .iter()
            .position(|(output, _)| output.name == name)
            .ok_or_else(|| {
                inference_error(format!("missing Triton output {name} of {}", self.model))
            })?;
        let (output, width) = self.outputs.swap_remove(index);
        let invalid = || inference_error(format!("invalid Triton output {name} of {}", self.model));
        if output.datatype != datatype
            || output.shape != [self.rows, width]
            || output.data.len() != self.rows * width
        {
            return Err(invalid());
        }
        output
            .data
            .iter()
            .map(read)
            .collect::<Option<_>>()
            .ok_or_else(invalid)
    }
}

impl TritonClient {
    /// The client of `PATRONUS_WOLF_TRITON_URL`, `None` when it is unset or empty; its timeout is
    /// `PATRONUS_WOLF_TRITON_TIMEOUT_MS` (1 to [`TRITON_MAX_TIMEOUT_MS`], default 10000).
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
        if !(1..=TRITON_MAX_TIMEOUT_MS).contains(&timeout_ms) {
            return Err(ScanError::Config(format!(
                "remote Wolf timeout must be between 1 and {TRITON_MAX_TIMEOUT_MS} ms"
            )));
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

    /// Version 1 of `model` on `rows` rows of `inputs`, with the `outputs` asked for by name and
    /// values per row. The response must name the model and version 1 and give each requested
    /// output once and nothing else, in at most 64 KiB plus 64 bytes per value; each output's
    /// datatype and shape `[rows, width]` are checked as it is taken.
    pub fn infer(
        &self,
        model: &str,
        rows: usize,
        inputs: &[TritonInput<'_>],
        outputs: &[(&str, usize)],
        control: &ScanControl,
    ) -> Result<TritonOutputs, ScanError> {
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
        let requested: Vec<_> = outputs
            .iter()
            .map(|(name, _)| json!({"name": name}))
            .collect();
        let body = json!({"inputs": inputs, "outputs": requested}).to_string();
        let limit = response_limit(rows * outputs.iter().map(|(_, width)| width).sum::<usize>());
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
        let logits = self
            .client
            .infer(
                &self.model,
                rows,
                &[
                    TritonInput::Int64("input_ids", ids),
                    TritonInput::Int64("attention_mask", mask),
                ],
                &[("logits", 2)],
                control,
            )?
            .fp32("logits")?;
        Ok(logits
            .as_chunks::<2>()
            .0
            .iter()
            .map(|row| row.map(f64::from))
            .collect())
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
    /// The outputs, when the response is of version 1 of `model` and gives each of the
    /// `requested` outputs once and nothing else.
    fn validate(
        self,
        model: &str,
        rows: usize,
        requested: &[(&str, usize)],
    ) -> Result<TritonOutputs, ScanError> {
        let once = |name: &str| self.outputs.iter().filter(|o| o.name == name).count() == 1;
        let unexpected =
            || inference_error(format!("unexpected Triton model or outputs for {model}"));
        if self.model_name != model
            || self.model_version != "1"
            || self.outputs.len() != requested.len()
            || !requested.iter().all(|(name, _)| once(name))
        {
            return Err(unexpected());
        }
        // Each output with its requested width; one not requested is refused.
        let outputs = self
            .outputs
            .into_iter()
            .map(|output| {
                let (_, width) = requested.iter().find(|(name, _)| *name == output.name)?;
                Some((output, *width))
            })
            .collect::<Option<_>>()
            .ok_or_else(unexpected)?;
        Ok(TritonOutputs {
            model: self.model_name,
            rows,
            outputs,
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

    const LOGITS: (&str, usize) = ("logits", 2);
    const LAYER: (&str, usize) = ("exit_layer", 1);

    fn validate(
        response: serde_json::Value,
        model: &str,
        rows: usize,
        outputs: &[(&str, usize)],
    ) -> Result<TritonOutputs, ScanError> {
        serde_json::from_value::<InferResponse>(response)
            .unwrap()
            .validate(model, rows, outputs)
    }

    /// The FP32 logits of a response of `model` asked for `rows` rows of [`LOGITS`].
    fn validate_logits(
        response: serde_json::Value,
        model: &str,
        rows: usize,
    ) -> Result<Vec<f32>, ScanError> {
        validate(response, model, rows, &[LOGITS])?.fp32("logits")
    }

    #[test]
    fn validates_triton_model_and_outputs() {
        let model = "wolf";
        let valid = json!({"model_name": model, "model_version": "1", "outputs": [
            {"name": "logits", "datatype": "FP32", "shape": [2, 2], "data": [0.1, 0.2, 0.3, 0.4]}
        ]});
        assert_eq!(
            validate_logits(valid.clone(), model, 2).unwrap(),
            [0.1, 0.2, 0.3, 0.4]
        );
        for malformed in [
            json!({"model_name": "lion", "model_version": "1", "outputs": valid["outputs"]}),
            json!({"model_name": model, "model_version": "2", "outputs": valid["outputs"]}),
            json!({"model_name": model, "model_version": "1", "outputs": [{"name": "logits", "datatype": "FP16", "shape": [2, 2], "data": [0.1, 0.2, 0.3, 0.4]}]}),
            json!({"model_name": model, "model_version": "1", "outputs": [{"name": "logits", "datatype": "FP32", "shape": [2, 1], "data": [0.1, 0.2]}]}),
            json!({"model_name": model, "model_version": "1", "outputs": [{"name": "other", "datatype": "FP32", "shape": [2, 2], "data": [0.1, 0.2, 0.3, 0.4]}]}),
        ] {
            assert!(validate_logits(malformed, model, 2).is_err());
        }
        // Several outputs, whatever order Triton sends them in; each taken by name and type.
        let two = json!({"model_name": "engine", "model_version": "1", "outputs": [
            {"name": "logits", "datatype": "FP32", "shape": [1, 2], "data": [1.0, 2.0]},
            {"name": "exit_layer", "datatype": "INT64", "shape": [1, 1], "data": [4]}
        ]});
        let mut outputs = validate(two.clone(), "engine", 1, &[LAYER, LOGITS]).unwrap();
        assert_eq!(outputs.int64("exit_layer").unwrap(), [4]);
        assert_eq!(outputs.fp32("logits").unwrap(), [1.0, 2.0]);
        // Each output once: taking one again, or as another datatype, is refused.
        assert!(outputs.fp32("logits").is_err());
        let mut outputs = validate(two.clone(), "engine", 1, &[LAYER, LOGITS]).unwrap();
        assert!(outputs.fp32("exit_layer").is_err());
        assert!(outputs.int64("logits").is_err());
        // A request asking twice for one output, or a response with outputs not asked for.
        assert!(validate(two.clone(), "engine", 1, &[LOGITS, LOGITS]).is_err());
        assert!(validate(two, "engine", 1, &[LOGITS]).is_err());
        // Values beyond float32 are not finite there.
        let huge = json!({"model_name": model, "model_version": "1", "outputs": [
            {"name": "logits", "datatype": "FP32", "shape": [1, 2], "data": [1e39, 0.0]}
        ]});
        assert!(validate_logits(huge, model, 1).is_err());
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
        let layer = |data| validate(response(data), "engine", 1, &[LAYER])?.int64("exit_layer");
        assert_eq!(layer("9007199254740993").unwrap(), [9_007_199_254_740_993]);
        for invalid in ["4.5", "4.0", "1e3"] {
            assert!(layer(invalid).is_err(), "{invalid}");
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
    fn logits(client: &TritonClient, model: &str) -> Result<Vec<f32>, ScanError> {
        client
            .infer(
                model,
                1,
                &[TritonInput::Int64("input_ids", &[1])],
                &[LOGITS],
                &ScanControl::default(),
            )?
            .fp32("logits")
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
