//! Restarts the worker once its licence expires while it runs. Licensed extensions are part of
//! how sessions are built (the Runtime Engine is their execution provider), so they cannot be
//! switched off in place: the worker drains its work and exits with
//! [`crate::shutdown::EXIT_RESTART`], and its restart policy starts it again without them.
use std::time::Duration;

use patronus_ark::extensions::licence::{self, Licence, LicenceState};

use crate::shutdown::{Shutdown, EXIT_RESTART};

const CHECK_EVERY: Duration = Duration::from_secs(3600);

/// Check every hour, starting at once, whether the licence of the loaded extensions has
/// expired, and restart the worker when it has. A licence can end between preparing the extensions
/// and this start (a warmup across midnight UTC), so an expired one with extensions in use ends
/// the worker at once. Nothing without extensions in use (`active`) or without an end date.
pub fn spawn(licence: Option<Licence>, active: bool, shutdown: Shutdown) {
    let Some(licence) = licence.filter(|licence| active && licence.expires.is_some()) else {
        return;
    };
    tokio::spawn(async move {
        loop {
            if licence.state(licence::today()) == LicenceState::Expired {
                shutdown.request(
                    EXIT_RESTART,
                    &format!(
                        "the licence of {} ended on {}: restarting without the licensed extensions",
                        licence.customer,
                        licence.expires.as_deref().unwrap_or_default()
                    ),
                );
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
        let shutdown = Shutdown::default();
        spawn(Some(licence(Some("2020-01-31"))), true, shutdown.clone());
        tokio::time::timeout(Duration::from_secs(5), shutdown.requested())
            .await
            .expect("an expired licence with extensions in use ends the worker");
        assert_eq!(shutdown.code(), EXIT_RESTART);
    }

    #[tokio::test]
    async fn without_extensions_in_use_an_end_date_or_its_end_nothing_ends_the_worker() {
        let cases = [
            (Some("2020-01-31"), false),
            (None, true),
            (Some("2999-12-31"), true),
        ];
        for (expires, active) in cases {
            let shutdown = Shutdown::default();
            spawn(Some(licence(expires)), active, shutdown.clone());
            let waited =
                tokio::time::timeout(Duration::from_millis(300), shutdown.requested()).await;
            assert!(waited.is_err(), "{expires:?} active={active}");
        }
    }
}
