//! Ends the worker once its licence expires while it runs. Licensed extensions are part of how
//! sessions are built (the Runtime Engine is their execution provider), so they cannot be
//! switched off in place: the worker drains its connections and exits with
//! [`EXIT_LICENCE_ENDED`], and its restart policy starts it again without them.
use std::sync::Arc;
use std::time::Duration;

use patronus_ark::extensions::licence::{self, Licence, LicenceState};
use tokio::sync::Notify;

/// The exit code of a worker whose licence ended while it ran (EX_TEMPFAIL): a restart policy
/// that restarts on failure starts it again too.
pub const EXIT_LICENCE_ENDED: i32 = 75;

const CHECK_EVERY: Duration = Duration::from_secs(3600);

/// Check every hour, starting at once, whether the licence of the loaded extensions has
/// expired, and notify `ended` when it has. A licence can end between preparing the extensions
/// and this start (a warmup across midnight UTC), so an expired one with extensions in use ends
/// the worker at once. Nothing without extensions in use (`active`) or without an end date.
pub fn spawn(licence: Option<Licence>, active: bool, ended: Arc<Notify>) {
    let Some(licence) = licence.filter(|licence| active && licence.expires.is_some()) else {
        return;
    };
    tokio::spawn(async move {
        loop {
            if licence.state(licence::today()) == LicenceState::Expired {
                tracing::warn!(
                    customer = %licence.customer,
                    expires = licence.expires.as_deref().unwrap_or_default(),
                    "the licence ended: restarting without the licensed extensions"
                );
                // The permit is kept until the server waits for it.
                ended.notify_one();
                return;
            }
            tokio::time::sleep(CHECK_EVERY).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn licence(expires: Option<&str>) -> Licence {
        Licence {
            customer: "acme".into(),
            repos: vec![],
            issued: "2026-12-20".into(),
            expires: expires.map(str::to_string),
        }
    }

    #[tokio::test]
    async fn a_licence_already_ended_with_extensions_in_use_ends_the_worker_at_once() {
        let ended = Arc::new(Notify::new());
        spawn(Some(licence(Some("2020-01-31"))), true, Arc::clone(&ended));
        tokio::time::timeout(Duration::from_secs(5), ended.notified())
            .await
            .expect("an expired licence with extensions in use ends the worker");
    }

    #[tokio::test]
    async fn without_extensions_in_use_an_end_date_or_its_end_nothing_ends_the_worker() {
        let cases = [
            (Some("2020-01-31"), false),
            (None, true),
            (Some("2999-12-31"), true),
        ];
        for (expires, active) in cases {
            let ended = Arc::new(Notify::new());
            spawn(Some(licence(expires)), active, Arc::clone(&ended));
            let waited = tokio::time::timeout(Duration::from_millis(300), ended.notified()).await;
            assert!(waited.is_err(), "{expires:?} active={active}");
        }
    }
}
