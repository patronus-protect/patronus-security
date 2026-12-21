mod auth;
mod dto;
mod extensions_cli;
mod licence_cli;
mod licence_watch;
mod reload;
mod routes;
mod shutdown;
mod state;
mod worker_admission;

use std::path::PathBuf;

use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{get, post};
use axum::Router;
use clap::{Parser, Subcommand};
use patronus_ark::SecurityGateway;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;

use crate::state::AppState;
use ark_api::config::{self, Config};

#[derive(Parser)]
#[command(name = "ark-api")]
struct Args {
    /// Path to the YAML config file.
    #[arg(long, default_value = "/etc/ark-api/config.yaml")]
    config: PathBuf,
    /// Download and warm up configured model assets, then exit without
    /// serving. Used to bake assets into the Docker image at build time.
    #[arg(long)]
    warmup_only: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Show or replace the licence the config names (`licence_file`).
    #[command(subcommand)]
    Licence(licence_cli::LicenceCommand),
    /// Show, update or roll back the licensed extensions.
    #[command(subcommand)]
    Extensions(extensions_cli::ExtensionsCommand),
}

#[tokio::main]
async fn main() {
    // An error that stops the worker, in words: a missing key, a bad config, a refused licence.
    if let Err(error) = run().await {
        eprintln!("ark-api: {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    match args.command {
        Some(Command::Licence(command)) => return Ok(licence_cli::run(&args.config, command)?),
        Some(Command::Extensions(command)) => {
            return Ok(extensions_cli::run(&args.config, command)?)
        }
        None => {}
    }
    let mut config = Config::load(&args.config)?;
    config.apply_extension_lock()?;
    tracing::info!(path = %args.config.display(), "loaded config");

    // The config's `l3_strategy` (default `dedicated`) picks the L3 models;
    // each strategy requires its matching model assets, and startup never
    // changes the image.
    let mut gateway =
        SecurityGateway::new(config.gateway.clone()).map_err(|err| format!("pipeline: {err}"))?;
    gateway.warmup()?;

    if args.warmup_only {
        tracing::info!("warmup complete, exiting (--warmup-only)");
        return Ok(());
    }

    let bind = config.bind;
    let max_upload_bytes = config.max_upload_bytes;
    let shutdown = shutdown::Shutdown::default();
    shutdown::spawn_signals(shutdown.clone())?;
    shutdown::spawn_drain_limit(shutdown.clone());
    licence_watch::spawn(
        gateway.extensions().licence().cloned(),
        !gateway.extensions().active_repos().is_empty(),
        shutdown.clone(),
    );
    let state = AppState::new(config, gateway);
    reload::spawn_sighup_reload(args.config.clone(), state.clone())?;

    let protected = Router::new()
        .route(
            "/v1/scan",
            post(routes::scan::submit_scan).layer(middleware::from_fn_with_state(
                state.clone(),
                worker_admission::track_submission,
            )),
        )
        .route(
            "/v1/scan/sync",
            post(routes::scan::submit_scan_sync).layer(middleware::from_fn_with_state(
                state.clone(),
                worker_admission::track_submission,
            )),
        )
        .route(
            "/v1/shell/verdict",
            post(routes::verdict::shell_verdict).layer(middleware::from_fn_with_state(
                state.clone(),
                worker_admission::track_submission,
            )),
        )
        .route(
            "/v1/tool/verdict",
            post(routes::verdict::tool_verdict).layer(middleware::from_fn_with_state(
                state.clone(),
                worker_admission::track_submission,
            )),
        )
        .route("/internal/status", get(routes::health::worker_status))
        .route("/internal/recover", post(routes::health::recover_worker))
        .route("/admin/reload", reload::reload_route(args.config.clone()))
        .route("/admin/restart", shutdown::restart_route(shutdown.clone()))
        .route(
            "/v1/scan/:request_id/events",
            get(routes::scan::scan_events),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_api_key,
        ));

    let app = Router::new()
        .route("/healthz", get(routes::health::healthz))
        .route("/readyz", get(routes::health::readyz))
        .merge(protected)
        .layer(DefaultBodyLimit::max(max_upload_bytes))
        .layer(RequestBodyLimitLayer::new(max_upload_bytes))
        .layer(TraceLayer::new_for_http())
        .with_state(state.clone());

    // Logged once the port accepts connections: the line means "ready".
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(%bind, "starting ark-api");
    // `serve` returns once a shutdown was requested, with the open connections drained.
    axum::serve(listener, app)
        .with_graceful_shutdown({
            let shutdown = shutdown.clone();
            async move { shutdown.requested().await }
        })
        .await?;
    // Scans accepted before the request run to their end, within the drain limit.
    shutdown::drain(&state).await;
    std::process::exit(shutdown.code());
}
