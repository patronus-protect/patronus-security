// SPDX-License-Identifier: AGPL-3.0-only
use super::super::tests::{test_job, test_result};
use super::super::{
    finish_job, publish_progress, publish_provisional, L3WorkerInput, L3WorkerState, RequestState,
};
use super::*;
use crate::{QueuedSecurityEvent, QueuedSecurityProgress, SecurityRequestCompletion};
use patronus_ark_core::ScanError;
use std::{
    collections::HashMap,
    sync::mpsc,
    time::{Duration, Instant},
};

fn requests() -> Arc<RequestRegistry> {
    let requests = Arc::new(RequestRegistry::default());
    let mut request = RequestState::running();
    request.pending_l3_job_ids.extend([1, 2, 3]);
    request.pending_l3_job_categories.extend([
        (1, "injection".to_string()),
        (2, "unsafe_action".to_string()),
        (3, "routing".to_string()),
    ]);
    request.conditional = crate::default_conditional_gates();
    requests
        .state
        .lock()
        .unwrap()
        .requests
        .insert("request".into(), request);
    requests
}

#[test]
fn a_cancel_stops_only_the_cancelled_jobs_runs_and_rejects_their_late_registration() {
    let requests = requests();
    let cancelled =
        ActiveRunGuard::register(Arc::clone(&requests), "request", 1, ScanControl::default())
            .unwrap();
    let kept =
        ActiveRunGuard::register(Arc::clone(&requests), "request", 2, ScanControl::default())
            .unwrap();
    requests
        .state
        .lock()
        .unwrap()
        .requests
        .get_mut("request")
        .unwrap()
        .cancelled_jobs
        .insert(1);
    requests.cancel_runs("request", &[1]);
    assert!(matches!(
        cancelled.control().check(),
        Err(ScanError::Cancelled)
    ));
    kept.control().check().unwrap();
    assert!(cancelled.cancelled());
    assert!(!kept.cancelled());
    drop(cancelled);
    assert!(matches!(
        ActiveRunGuard::register(Arc::clone(&requests), "request", 1, ScanControl::default()),
        Err(Stopped::Cancelled)
    ));
    ActiveRunGuard::register(Arc::clone(&requests), "request", 3, ScanControl::default()).unwrap();
    drop(kept);
}

#[test]
fn one_job_control_never_cancels_siblings_and_guard_drop_unregisters() {
    let requests = requests();
    let first =
        ActiveRunGuard::register(Arc::clone(&requests), "request", 1, ScanControl::default())
            .unwrap();
    let sibling =
        ActiveRunGuard::register(Arc::clone(&requests), "request", 2, ScanControl::default())
            .unwrap();
    first.control().cancel();
    sibling.control().check().unwrap();
    drop(first);
    assert_eq!(requests.state.lock().unwrap().active_runs.len(), 1);
    drop(sibling);
    assert!(requests.state.lock().unwrap().active_runs.is_empty());
}

#[test]
fn terminal_registration_race_cancels_existing_runs_and_rejects_late_ones() {
    for _ in 0..32 {
        let requests = requests();
        let finishing = Arc::clone(&requests);
        let terminal = std::thread::spawn(move || {
            finishing
                .state
                .lock()
                .unwrap()
                .requests
                .get_mut("request")
                .unwrap()
                .completion = Some(SecurityRequestCompletion::Complete);
            finishing.cancel_finished_runs("request");
        });
        let active =
            ActiveRunGuard::register(Arc::clone(&requests), "request", 1, ScanControl::default());
        terminal.join().unwrap();
        match active {
            Ok(active) => assert!(matches!(
                active.control().check(),
                Err(ScanError::Cancelled)
            )),
            Err(stopped) => assert!(matches!(stopped, Stopped::Inactive)),
        }
        assert!(requests.state.lock().unwrap().active_runs.is_empty());
        assert!(matches!(
            ActiveRunGuard::register(Arc::clone(&requests), "request", 2, ScanControl::default()),
            Err(Stopped::Inactive)
        ));
    }
}

/// An L3 answer of `unsafe_action`, an attack at 0.99.
fn l3_answer_result() -> crate::SecurityScanResult {
    let mut result = test_result("unsafe_action", "tool_abuse", 0.99, "L3");
    result.layers.push(crate::pipeline::l3_metadata_layer(
        "tool_abuse",
        "unified-v3-threat",
        0.99,
        1.0,
    ));
    result
}

struct WolfFixture {
    directory: std::path::PathBuf,
    requests: Arc<RequestRegistry>,
    worker: Arc<super::super::L3WorkerState>,
    model: super::super::L3ModelHandle,
}

impl WolfFixture {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("ark-active-wolf-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("tokenizer.mmbpe"),
            patronus_ark_core::test_fixtures::TOKENIZER_MMBPE,
        )
        .unwrap();
        std::fs::write(
            dir.join("model_fp16.onnx"),
            patronus_ark_core::test_fixtures::WOLF_CANCELLABLE_ONNX,
        )
        .unwrap();
        std::fs::write(dir.join("config.json"), r#"{"num_labels":1}"#).unwrap();
        let mut classifier = crate::ml::onnx::LazyOnnxTextClassifier::from_dir_with_paths(
            &dir,
            vec!["benign".into(), "attack".into()],
            crate::assets::WOLF_PIPELINE_MODEL,
            &["model_fp16.onnx"],
            "tokenizer.json",
            256,
        )
        .unwrap()
        .unwrap();
        let runtime = crate::OnnxRuntimeOptions::default();
        let backend = crate::ExecutionBackend::Cpu;
        classifier
            .ensure_wolf_loaded(backend, runtime, Default::default())
            .unwrap();
        let requests = requests();
        requests
            .state
            .lock()
            .unwrap()
            .requests
            .get_mut("request")
            .unwrap()
            .pending_l3_job_ids
            .remove(&3);
        let worker = Arc::new(L3WorkerState::for_tests(Arc::clone(&requests)));
        let model = Arc::new(std::sync::Mutex::new(classifier));
        worker.models.lock().unwrap().insert(
            crate::assets::WOLF_PIPELINE_MODEL.into(),
            Arc::clone(&model),
        );
        Self {
            directory: dir,
            requests,
            worker,
            model,
        }
    }

    fn job(&self, id: u64, text: &str, timeout_ms: u64) -> super::super::L3WorkerJob {
        let mut job = test_job("request", "injection", 0, id);
        job.model = crate::assets::WOLF_PIPELINE_MODEL.into();
        job.input = L3WorkerInput::Text(Arc::from(text));
        job.inference_timeout_ms = timeout_ms;
        let mut gates = crate::ScanGateMatrix::default();
        gates.set_l3_policy(crate::L3SchedulerPolicy {
            progress: crate::L3ProgressMode::Progress,
            ..Default::default()
        });
        job.execution =
            crate::ScanExecution::from_core(Arc::new(patronus_ark_core::ScannerConfig {
                gates,
                execution_backend: crate::ExecutionBackend::Cpu,
                ..Default::default()
            }));
        job
    }
}

impl Drop for WolfFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[test]
fn the_default_cancel_l3_gate_terminates_active_onnx_and_preserves_terminal_lifecycle() {
    let fixture = WolfFixture::new("early-exit");
    let worker = Arc::clone(&fixture.worker);
    let requests = Arc::clone(&fixture.requests);
    let model = Arc::clone(&fixture.model);
    let backend = crate::ExecutionBackend::Cpu;
    let runtime = crate::OnnxRuntimeOptions::default();
    let job = fixture.job(1, " a", 10_000);
    let (tx, rx) = mpsc::channel();
    let running = Arc::clone(&worker);
    let scan = std::thread::spawn(move || {
        let (id, request_id, result) = super::super::dedicated::execute(&running, job);
        finish_job(&running, id, request_id, result.clone());
        tx.send(result).unwrap();
    });
    let mut registry = requests.state.lock().unwrap();
    let budget = Instant::now() + Duration::from_secs(5);
    while !registry
        .ready
        .iter()
        .any(|event| matches!(event, QueuedSecurityEvent::Progress(p) if p.stage == "l3_started"))
    {
        let remaining = budget.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "Wolf did not start");
        registry = requests
            .available
            .wait_timeout(registry, remaining)
            .unwrap()
            .0;
    }
    drop(registry);
    // The fixture's nonempty input stays in an ONNX Loop until terminated.
    // Let inference enter the kernel after the start callback before stopping it.
    std::thread::sleep(Duration::from_millis(30));
    // An L3 attack answer of unsafe_action at >= 0.93: the default gate
    // cancels the request's running Wolf job.
    finish_job(&worker, 2, "request".into(), l3_answer_result());
    let result = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("active ONNX run did not stop");
    scan.join().unwrap();
    assert_eq!(result.level, "L2");
    assert!(result.layers.iter().any(|layer| layer
        .details
        .get("skip_reason")
        .and_then(|v| v.as_str())
        == Some(patronus_ark_core::cascade::CANCEL_L3_REASON)));
    {
        let registry = requests.state.lock().unwrap();
        assert!(registry.active_runs.is_empty());
        assert_eq!(
            registry
                .ready
                .iter()
                .filter(|event| matches!(event, QueuedSecurityEvent::Finished { .. }))
                .count(),
            1
        );
        assert!(matches!(
            registry.requests["request"].completion,
            Some(SecurityRequestCompletion::Complete)
        ));
    }
    let before = requests.state.lock().unwrap().ready.len();
    publish_progress(
        &worker,
        QueuedSecurityProgress {
            request_id: "request".into(),
            category: "injection".into(),
            model: crate::assets::WOLF_PIPELINE_MODEL.into(),
            stage: "late".into(),
            completed_chunks: 1,
            total_chunks: 1,
            inferred_chunks: 1,
            propagated_chunks: 0,
            cache_hits: 0,
            early_exit: false,
            coverage: 1.0,
            details: HashMap::new(),
        },
    );
    publish_provisional(&worker, "request".into(), result.clone());
    finish_job(&worker, 1, "request".into(), result);
    assert_eq!(requests.state.lock().unwrap().ready.len(), before);
    let recovered = model
        .lock()
        .unwrap()
        .infer_wolf_document_with_progress("", backend, runtime, Default::default(), None)
        .unwrap();
    assert_eq!(recovered.document_logit, 0.0);
}

#[test]
fn wolf_inference_deadline_starts_after_model_wait_and_does_not_cancel_siblings() {
    let fixture = WolfFixture::new("deadline");
    let requests = Arc::clone(&fixture.requests);
    requests
        .state
        .lock()
        .unwrap()
        .requests
        .get_mut("request")
        .unwrap()
        .usable_results = 1;
    let sibling =
        ActiveRunGuard::register(Arc::clone(&requests), "request", 2, ScanControl::default())
            .unwrap();
    let model_lock = fixture.model.lock().unwrap();
    let mut job = fixture.job(1, " a", 100);
    // Even a retained, high-confidence positive fallback is a timeout failure,
    // not a new authoritative positive that can stop the sibling request work.
    job.fallback = test_result("injection", "attack", 1.0, "L3");
    let (tx, rx) = mpsc::channel();
    let running = Arc::clone(&fixture.worker);
    let scan = std::thread::spawn(move || {
        let (id, request_id, result) = super::super::dedicated::execute(&running, job);
        finish_job(&running, id, request_id, result.clone());
        tx.send(result).unwrap();
    });
    // Longer than the inference budget, but still within the unchanged queue TTL.
    std::thread::sleep(Duration::from_millis(150));
    assert!(rx.try_recv().is_err());
    drop(model_lock);
    let result = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("Wolf deadline did not terminate ONNX");
    scan.join().unwrap();
    let timeout = result
        .layers
        .iter()
        .find(|layer| layer.layer_type == "degraded_timeout")
        .unwrap();
    assert_eq!(timeout.details["timeout_reason"], "inference_timeout");
    assert_eq!(timeout.details["ttl_ms"], 100);
    assert_eq!(timeout.details["inference_timeout_ms"], 100);
    assert_eq!(timeout.details["queue_timeout_ms"], 10_000);
    assert!(timeout.details["queued_ms"].as_f64().unwrap() >= 150.0);
    assert!(timeout.details["inference_elapsed_ms"].as_f64().unwrap() >= 100.0);
    {
        let registry = requests.state.lock().unwrap();
        assert!(registry.ready.iter().any(|event| matches!(event, QueuedSecurityEvent::Progress(progress) if progress.stage == "l3_started")));
        assert!(registry.requests["request"].completion.is_none());
        assert_eq!(registry.active_runs.len(), 1);
        assert!(registry.requests["request"].cancelled_jobs.is_empty());
    }
    sibling.control().check().unwrap();
    drop(sibling);
    // A subsequent real Wolf job reuses this session with a fresh job budget.
    let (id, request_id, recovered) =
        super::super::dedicated::execute(&fixture.worker, fixture.job(2, "", 1_000));
    assert_eq!(recovered.level, "L3");
    assert_eq!(recovered.class_name, "benign");
    finish_job(&fixture.worker, id, request_id, recovered);
    finish_job(&fixture.worker, 1, "request".into(), result);
    let registry = requests.state.lock().unwrap();
    let Some(SecurityRequestCompletion::Degraded { failures }) =
        &registry.requests["request"].completion
    else {
        panic!("timeout must degrade the request with prior usable results");
    };
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].kind, crate::SecurityFailureKind::Timeout);
    assert_eq!(failures[0].message, "inference_timeout");
    assert_eq!(
        registry
            .ready
            .iter()
            .filter(|event| matches!(event, QueuedSecurityEvent::Finished { .. }))
            .count(),
        1
    );
    assert!(registry.active_runs.is_empty());
}

#[test]
fn zero_wolf_inference_budget_expires_before_document_inference() {
    let fixture = WolfFixture::new("zero-deadline");
    let (_, _, result) = super::super::dedicated::execute(&fixture.worker, fixture.job(1, " a", 0));
    let timeout = result
        .layers
        .iter()
        .find(|layer| layer.layer_type == "degraded_timeout")
        .unwrap();
    assert_eq!(timeout.details["inference_timeout_ms"], 0);
    assert_eq!(timeout.details["timeout_reason"], "inference_timeout");
    let registry = fixture.requests.state.lock().unwrap();
    assert!(registry.ready.is_empty());
    assert!(registry.active_runs.is_empty());
}
