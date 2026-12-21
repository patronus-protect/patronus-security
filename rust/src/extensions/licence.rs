// SPDX-License-Identifier: AGPL-3.0-only
//! The licence file (`licence_file` in the gateway config): which extension repositories a
//! customer may load, signed with a trusted key like the packages ([`super::package`]). It has
//! no end date: a licence ends with the access to the repositories.
//!
//! The file is JSON with two strings: `payload`, the licence as JSON text (`customer`, `repos`,
//! `issued`), and `signature`, the hex Ed25519 signature of the payload's bytes.
use std::path::Path;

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
    Ok(licence)
}

/// Write a licence for `repos` (customer `test-customer`), signed by `pair`, into `dir`. Only in
/// test builds; [`super::package::trust_test_key`] makes `pair` trusted.
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub fn write_test_licence(
    dir: &Path,
    pair: &ring::signature::Ed25519KeyPair,
    repos: &[&str],
) -> std::path::PathBuf {
    let payload = serde_json::json!({
        "customer": "test-customer",
        "repos": repos,
        "issued": "2026-12-20",
    })
    .to_string();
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
    fn a_licence_needs_a_customer_and_known_fields_only() {
        let dir = crate::extensions::tests::TempDir::new("licence-fields");
        let signer = pair(1);
        for payload in [
            r#"{"customer":" ","repos":[],"issued":"2026-12-20"}"#,
            r#"{"customer":"a","repos":[],"issued":"2026-12-20","expires":"2027-01-01"}"#,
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
}
