//! How the worker ends: on `SIGTERM` it drains its connections and the scans it accepted (an
//! asynchronous `/v1/scan` runs on after its `202`) and exits with `0`; on `SIGUSR1`,
//! `POST /admin/restart` or a licence that ends while it runs it drains them and exits with
//! [`EXIT_RESTART`], for its restart policy to start it again with the files it then finds (a new
//! licence, new extensions, or none once the licence has ended). It waits at most [`DRAIN_LIMIT`]
//! for open connections.
use std::sync::Arc;

use ark_distributed_protocol::{api_error, ErrorCode};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{post, MethodRouter};
use axum::{Extension, Json};
use tokio::sync::watch;

use crate::auth::AuthenticatedKey;
use crate::state::AppState;

/// The exit code of a worker that asks to be started again (EX_TEMPFAIL): a restart policy
/// that restarts only on failure starts it again too.
pub const EXIT_RESTART: i32 = 75;

/// A request to end the worker, with the exit code it ends with; every waiter sees it, also one
/// that starts waiting after it.
#[derive(Clone)]
pub struct Shutdown(Arc<watch::Sender<Option<i32>>>);

impl Default for Shutdown {
    fn default() -> Self {
        Self(Arc::new(watch::channel(None).0))
    }
}

impl Shutdown {
    /// End the worker with `code` once its connections are drained; `reason` is logged.
    pub fn request(&self, code: i32, reason: &str) {
        tracing::warn!(
            code,
            reason,
            "ending the worker once its connections are drained"
        );
        self.0.send_replace(Some(code));
    }

    /// Resolves once [`Self::request`] was called.
    pub async fn requested(&self) {
        // The sender lives in `self`, so the channel stays open while this waits.
        let _ = self.0.subscribe().wait_for(Option::is_some).await;
    }

    /// The exit code of the last request (`0` before any).
    pub fn code(&self) -> i32 {
        self.0.borrow().unwrap_or(0)
    }
}

/// How long the worker waits for open connections once a shutdown was requested; an event
/// stream (`/v1/scan/{id}/events`) may stay open for as long as its client keeps it.
pub const DRAIN_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Resolves once `state` runs no accepted work.
pub async fn drain(state: &AppState) {
    while state.busy() {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Exit with the requested code [`DRAIN_LIMIT`] after a request, whether or not every
/// connection was drained by then.
pub fn spawn_drain_limit(shutdown: Shutdown) {
    tokio::spawn(async move {
        shutdown.requested().await;
        tokio::time::sleep(DRAIN_LIMIT).await;
        tracing::warn!("connections still open after the drain limit: ending the worker");
        std::process::exit(shutdown.code());
    });
}

/// `SIGTERM` ends the worker with `0`, `SIGUSR1` restarts it, for the life of the process.
pub fn spawn_signals(shutdown: Shutdown) -> std::io::Result<()> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut restart = signal(SignalKind::user_defined1())?;
    tokio::spawn(async move {
        tokio::select! {
            _ = terminate.recv() => shutdown.request(0, "SIGTERM"),
            _ = restart.recv() => shutdown.request(EXIT_RESTART, "SIGUSR1"),
        }
    });
    Ok(())
}

/// `POST /admin/restart`: `202` and a restart once the connections are drained, `403` for a key
/// without `admin: true`.
pub fn restart_route(shutdown: Shutdown) -> MethodRouter<AppState> {
    post(
        move |Extension(AuthenticatedKey(key)): Extension<AuthenticatedKey>| async move {
            restart(&shutdown, key.admin, &key.name)
        },
    )
}

fn restart(shutdown: &Shutdown, admin: bool, key: &str) -> Response {
    if !admin {
        return api_error(
            StatusCode::FORBIDDEN,
            ErrorCode::Forbidden,
            "this key may not restart the worker",
        );
    }
    shutdown.request(EXIT_RESTART, &format!("POST /admin/restart by key {key}"));
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({"restarting": true})),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_request_wakes_the_waiter_with_its_code() {
        let shutdown = Shutdown::default();
        assert_eq!(shutdown.code(), 0);
        let waiter = tokio::spawn({
            let shutdown = shutdown.clone();
            async move { shutdown.requested().await }
        });
        shutdown.request(EXIT_RESTART, "test");
        waiter.await.unwrap();
        assert_eq!(shutdown.code(), EXIT_RESTART);
    }

    #[tokio::test]
    async fn only_an_admin_key_restarts_the_worker() {
        let shutdown = Shutdown::default();
        assert_eq!(
            restart(&shutdown, false, "app").status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(shutdown.code(), 0);
        assert_eq!(
            restart(&shutdown, true, "ops").status(),
            StatusCode::ACCEPTED
        );
        assert_eq!(shutdown.code(), EXIT_RESTART);
        // The request is kept until the server waits for it.
        tokio::time::timeout(std::time::Duration::from_secs(1), shutdown.requested())
            .await
            .unwrap();
    }
}
