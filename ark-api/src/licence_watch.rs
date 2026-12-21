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

/// Whether `licence`, not yet expired on `started`, has expired by `today` (days since 1970).
fn ended_since(licence: &Licence, started: i64, today: i64) -> bool {
    licence.state(started) != LicenceState::Expired && licence.state(today) == LicenceState::Expired
}

/// Check `licence` every hour and notify `ended` once it expires; nothing for a licence without
/// an end date or one that had already expired at the start (its extensions never loaded).
pub fn spawn(licence: Option<Licence>, ended: Arc<Notify>) {
    let started = licence::today();
    let Some(licence) = licence.filter(|licence| {
        licence.expires.is_some() && licence.state(started) != LicenceState::Expired
    }) else {
        return;
    };
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(CHECK_EVERY).await;
            if ended_since(&licence, started, licence::today()) {
                tracing::warn!(
                    customer = %licence.customer,
                    expires = licence.expires.as_deref().unwrap_or_default(),
                    "the licence ended: restarting without the licensed extensions"
                );
                ended.notify_one();
                return;
            }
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

    #[test]
    fn only_a_licence_that_ends_while_the_worker_runs_ends_it() {
        let dated = licence(Some("2027-01-31"));
        let last = dated.days_left(0).unwrap();
        assert!(!ended_since(&dated, last - 5, last));
        assert!(ended_since(&dated, last - 5, last + 1));
        // Already over at the start: its extensions never loaded, nothing to restart.
        assert!(!ended_since(&dated, last + 1, last + 2));
        assert!(!ended_since(&licence(None), 0, 100_000));
    }
}
