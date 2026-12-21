// SPDX-License-Identifier: AGPL-3.0-only
//! The licence file (`licence_file` in the gateway config): which extension repositories a
//! customer may load, signed with a trusted key like the packages ([`super::package`]), and
//! optionally until when. An expired licence loads no extension; Ark's own modules run on.
//!
//! The file is JSON with two strings: `payload`, the licence as JSON text (`customer`, `repos`,
//! `issued`, optional `expires`), and `signature`, the hex Ed25519 signature of the payload's
//! bytes.
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// A verified licence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Licence {
    /// Who the licence was issued to.
    pub customer: String,
    /// The repositories (`owner/name`) it covers.
    pub repos: Vec<String>,
    /// When it was issued (a date, as issued).
    pub issued: String,
    /// The last day it is valid (`YYYY-MM-DD`, through the end of that day in UTC); none for a
    /// licence without an end date.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
}

/// Days before its end from which a licence reports [`LicenceState::Expiring`].
pub const EXPIRY_WARNING_DAYS: i64 = 30;

/// Where a licence stands on a day.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenceState {
    /// No end date, or more than [`EXPIRY_WARNING_DAYS`] left.
    Valid,
    /// It ends within [`EXPIRY_WARNING_DAYS`]; `0` is its last day.
    Expiring,
    /// Its last day has passed: the extensions it covers do not load.
    Expired,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedLicence {
    payload: String,
    signature: String,
}

impl Licence {
    /// Whether the licence covers `repo`.
    pub fn covers(&self, repo: &str) -> bool {
        self.repos.iter().any(|covered| covered == repo)
    }

    /// The days from `today` (days since 1970-01-01, UTC) through its last day: `0` on the last
    /// day, negative once it has passed; none without an end date.
    pub fn days_left(&self, today: i64) -> Option<i64> {
        self.expires
            .as_deref()
            .and_then(epoch_day)
            .map(|last| last - today)
    }

    /// Where the licence stands on `today` (days since 1970-01-01, UTC).
    pub fn state(&self, today: i64) -> LicenceState {
        match self.days_left(today) {
            Some(days) if days < 0 => LicenceState::Expired,
            Some(days) if days < EXPIRY_WARNING_DAYS => LicenceState::Expiring,
            _ => LicenceState::Valid,
        }
    }
}

/// Today as days since 1970-01-01 in UTC, by the system clock.
pub fn today() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| (since.as_secs() / 86_400) as i64)
}

/// The days since 1970-01-01 of the date `YYYY-MM-DD`; none for anything else.
fn epoch_day(date: &str) -> Option<i64> {
    let bytes = date.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let number = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = date.get(range)?;
        part.bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| part.parse().ok())?
    };
    let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&month) || day < 1 || day > month_days[month as usize - 1] {
        return None;
    }
    // Days from civil (H. Hinnant), with March as the first month of the year.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    Some(era * 146_097 + day_of_era - 719_468)
}

/// Read the licence at `path`, refused unless one of `keys` signed it.
pub fn read(path: &Path, keys: &[[u8; 32]]) -> Result<Licence, String> {
    let fail = |message: String| format!("licence {}: {message}", path.display());
    let text = std::fs::read_to_string(path).map_err(|error| fail(error.to_string()))?;
    let signed: SignedLicence =
        serde_json::from_str(&text).map_err(|error| fail(error.to_string()))?;
    if !super::package::signed_by(
        signed.payload.as_bytes(),
        &signed.signature,
        keys,
        "signature",
    )
    .map_err(fail)?
    {
        return Err(fail("not signed by a trusted key".into()));
    }
    let licence: Licence =
        serde_json::from_str(&signed.payload).map_err(|error| fail(error.to_string()))?;
    if licence.customer.trim().is_empty() {
        return Err(fail("names no customer".into()));
    }
    if let Some(expires) = &licence.expires {
        if epoch_day(expires).is_none() {
            return Err(fail(format!(
                "expires {expires:?} is not a date (YYYY-MM-DD)"
            )));
        }
    }
    Ok(licence)
}

/// Write a licence for `repos` (customer `test-customer`) that ends after `expires`, if given,
/// signed by `pair`, into `dir`. Only in test builds; [`super::package::trust_test_key`] makes
/// `pair` trusted.
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub fn write_test_licence(
    dir: &Path,
    pair: &ring::signature::Ed25519KeyPair,
    repos: &[&str],
    expires: Option<&str>,
) -> std::path::PathBuf {
    let mut payload = serde_json::json!({
        "customer": "test-customer",
        "repos": repos,
        "issued": "2026-12-20",
    });
    if let Some(expires) = expires {
        payload["expires"] = expires.into();
    }
    let payload = payload.to_string();
    let signature: String = pair
        .sign(payload.as_bytes())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let path = dir.join("licence.json");
    let file = serde_json::json!({"payload": payload, "signature": signature});
    std::fs::write(&path, file.to_string()).expect("the test licence is written");
    path
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn pair(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn public(pair: &Ed25519KeyPair) -> [u8; 32] {
        pair.public_key().as_ref().try_into().unwrap()
    }

    fn write(dir: &Path, name: &str, payload: &str, signature: &[u8]) -> std::path::PathBuf {
        let hex: String = signature.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = dir.join(name);
        let file = serde_json::json!({"payload": payload, "signature": hex});
        std::fs::write(&path, file.to_string()).unwrap();
        path
    }

    const PAYLOAD: &str = r#"{"customer":"acme","repos":["o/a","o/b"],"issued":"2026-12-20"}"#;

    #[test]
    fn a_signed_licence_reads_and_covers_its_repositories() {
        let dir = crate::extensions::tests::TempDir::new("licence-ok");
        let signer = pair(1);
        let path = write(
            &dir.0,
            "l.json",
            PAYLOAD,
            signer.sign(PAYLOAD.as_bytes()).as_ref(),
        );
        let licence = read(&path, &[public(&signer)]).unwrap();
        assert_eq!(licence.customer, "acme");
        assert!(licence.covers("o/a") && licence.covers("o/b"));
        assert!(!licence.covers("o/c"));
    }

    #[test]
    fn a_licence_signed_by_another_key_or_changed_after_signing_is_refused() {
        let dir = crate::extensions::tests::TempDir::new("licence-refused");
        let signer = pair(1);
        let foreign = write(
            &dir.0,
            "f.json",
            PAYLOAD,
            pair(2).sign(PAYLOAD.as_bytes()).as_ref(),
        );
        let error = read(&foreign, &[public(&signer)]).unwrap_err();
        assert!(error.contains("not signed by a trusted key"), "{error}");

        let widened = PAYLOAD.replace(r#""o/b""#, r#""o/b","o/c""#);
        let changed = write(
            &dir.0,
            "c.json",
            &widened,
            signer.sign(PAYLOAD.as_bytes()).as_ref(),
        );
        assert!(read(&changed, &[public(&signer)]).is_err());

        let garbage = write(&dir.0, "g.json", PAYLOAD, b"short");
        let error = read(&garbage, &[public(&signer)]).unwrap_err();
        assert!(error.contains("not a hex Ed25519 signature"), "{error}");
    }

    #[test]
    fn a_licence_needs_a_customer_a_real_end_date_and_known_fields_only() {
        let dir = crate::extensions::tests::TempDir::new("licence-fields");
        let signer = pair(1);
        for payload in [
            r#"{"customer":" ","repos":[],"issued":"2026-12-20"}"#,
            r#"{"customer":"a","repos":[],"issued":"2026-12-20","expires":"2027-02-30"}"#,
            r#"{"customer":"a","repos":[],"issued":"2026-12-20","expires":"next year"}"#,
            r#"{"customer":"a","repos":[],"issued":"2026-12-20","until":"2027-01-01"}"#,
        ] {
            let path = write(
                &dir.0,
                "l.json",
                payload,
                signer.sign(payload.as_bytes()).as_ref(),
            );
            assert!(read(&path, &[public(&signer)]).is_err(), "{payload}");
        }
        assert!(read(&dir.0.join("missing.json"), &[public(&signer)]).is_err());
    }

    #[test]
    fn dates_count_days_since_1970() {
        assert_eq!(epoch_day("1970-01-01"), Some(0));
        assert_eq!(epoch_day("2000-03-01"), Some(11_017));
        assert_eq!(epoch_day("2024-02-29"), Some(19_782));
        assert_eq!(epoch_day("2026-12-21"), Some(20_808));
        for bad in [
            "2023-02-29",
            "2026-13-01",
            "2026-00-10",
            "2026-1-01",
            "+026-01-01",
            "",
        ] {
            assert_eq!(epoch_day(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_licence_is_valid_then_expiring_then_expired() {
        let licence = |expires: Option<&str>| Licence {
            customer: "acme".into(),
            repos: vec![],
            issued: "2026-12-20".into(),
            expires: expires.map(str::to_string),
        };
        let last = epoch_day("2027-01-31").unwrap();
        let ending = licence(Some("2027-01-31"));
        assert_eq!(
            ending.state(last - EXPIRY_WARNING_DAYS),
            LicenceState::Valid
        );
        assert_eq!(
            ending.state(last - EXPIRY_WARNING_DAYS + 1),
            LicenceState::Expiring
        );
        assert_eq!(ending.days_left(last), Some(0));
        assert_eq!(ending.state(last), LicenceState::Expiring);
        assert_eq!(ending.state(last + 1), LicenceState::Expired);
        let open = licence(None);
        assert_eq!(open.days_left(last + 10_000), None);
        assert_eq!(open.state(last + 10_000), LicenceState::Valid);
    }

    #[test]
    fn a_signed_end_date_reads_and_old_licences_without_one_still_do() {
        let dir = crate::extensions::tests::TempDir::new("licence-expires");
        let signer = pair(1);
        let dated =
            r#"{"customer":"a","repos":["o/a"],"issued":"2026-12-20","expires":"2027-06-30"}"#;
        let path = write(
            &dir.0,
            "d.json",
            dated,
            signer.sign(dated.as_bytes()).as_ref(),
        );
        let licence = read(&path, &[public(&signer)]).unwrap();
        assert_eq!(licence.expires.as_deref(), Some("2027-06-30"));
        let path = write(
            &dir.0,
            "o.json",
            PAYLOAD,
            signer.sign(PAYLOAD.as_bytes()).as_ref(),
        );
        assert_eq!(read(&path, &[public(&signer)]).unwrap().expires, None);
    }
}
