// SPDX-License-Identifier: AGPL-3.0-only
//! The one format for configured API key hashes, shared by worker, entrypoint and coordinator.

/// Parse a configured `key_hash`: the SHA-256 digest of the raw bearer token as 64 hex
/// characters, bare or with a `sha256:` prefix, in either case. Returns the lowercase bare digest
/// that an incoming token's digest is compared with, or `None` for anything else.
pub fn parse_key_hash(configured: &str) -> Option<String> {
    let digest = configured.strip_prefix("sha256:").unwrap_or(configured);
    (digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| digest.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::parse_key_hash;

    const DIGEST: &str = "3d46dab01df11228e2ccf88613ed995487c65cba309568731273f0988e5416b1";

    #[test]
    fn bare_and_prefixed_digests_parse_to_the_same_lowercase_digest() {
        assert_eq!(parse_key_hash(DIGEST).as_deref(), Some(DIGEST));
        assert_eq!(
            parse_key_hash(&format!("sha256:{DIGEST}")).as_deref(),
            Some(DIGEST)
        );
        assert_eq!(
            parse_key_hash(&format!("sha256:{}", DIGEST.to_uppercase())).as_deref(),
            Some(DIGEST)
        );
    }

    #[test]
    fn anything_but_a_sha256_hex_digest_is_rejected() {
        for invalid in [
            "",
            "sha256:",
            &DIGEST[1..],
            &format!("{DIGEST}0"),
            &format!("SHA256:{DIGEST}"),
            &format!("sha512:{DIGEST}"),
            &format!(" {}", &DIGEST[1..]),
            &format!("{}g", &DIGEST[1..]),
            &format!("sha256:sha256:{DIGEST}"),
        ] {
            assert_eq!(parse_key_hash(invalid), None, "{invalid:?}");
        }
    }

    mod properties {
        use super::parse_key_hash;
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestCaseError, TestRng, TestRunner};

        type Parse = fn(&str) -> Option<String>;

        /// The property holds for `parse_key_hash` (256 cases by default) and fails for the
        /// deliberately broken `broken` (fixed seed).
        fn holds_and_catches<S: Strategy + Clone>(
            strategy: S,
            property: impl Fn(Parse, S::Value) -> Result<(), TestCaseError>,
            broken: Parse,
        ) {
            let config = Config {
                failure_persistence: None,
                ..Config::default()
            };
            TestRunner::new(config.clone())
                .run(&strategy, |case| property(parse_key_hash, case))
                .unwrap();
            let rng = TestRng::deterministic_rng(config.rng_algorithm);
            assert!(
                TestRunner::new_with_rng(config, rng)
                    .run(&strategy, |case| property(broken, case))
                    .is_err(),
                "the property did not catch the broken variant"
            );
        }

        /// 64 hex characters in any case.
        fn digest() -> impl Strategy<Value = String> + Clone {
            "[0-9a-fA-F]{64}"
        }

        fn bare_and_prefixed_agree(parse: Parse, digest: String) -> Result<(), TestCaseError> {
            let expected = Some(digest.to_ascii_lowercase());
            prop_assert_eq!(parse(&digest), expected.clone());
            prop_assert_eq!(parse(&format!("sha256:{digest}")), expected);
            Ok(())
        }

        fn wrong_length_or_non_hex_is_refused(
            parse: Parse,
            (candidate, prefixed): (String, bool),
        ) -> Result<(), TestCaseError> {
            let configured = if prefixed {
                format!("sha256:{candidate}")
            } else {
                candidate.clone()
            };
            prop_assume!(
                candidate.len() != 64 || !candidate.bytes().all(|byte| byte.is_ascii_hexdigit())
            );
            prop_assert_eq!(parse(&configured), None);
            Ok(())
        }

        /// Broken: keeps the digest's case.
        fn parse_keeping_case(configured: &str) -> Option<String> {
            parse_key_hash(configured).map(|_| {
                configured
                    .strip_prefix("sha256:")
                    .unwrap_or(configured)
                    .to_string()
            })
        }

        /// Broken: reads the first 64 characters and ignores the rest.
        fn parse_prefix_only(configured: &str) -> Option<String> {
            let digest = configured.strip_prefix("sha256:").unwrap_or(configured);
            digest.get(..64).and_then(parse_key_hash)
        }

        #[test]
        fn bare_and_sha256_forms_agree() {
            holds_and_catches(digest(), bare_and_prefixed_agree, parse_keeping_case);
        }

        #[test]
        fn non_hex_or_a_length_other_than_64_is_refused() {
            // Hex runs around 64 characters (length errors) and runs with one other character.
            let candidate = prop_oneof![
                "[0-9a-fA-F]{0,63}",
                "[0-9a-fA-F]{65,80}",
                "[0-9a-fA-F]{0,40}[^0-9a-fA-F][0-9a-fA-F]{0,40}",
            ];
            holds_and_catches(
                (candidate, any::<bool>()),
                wrong_length_or_non_hex_is_refused,
                parse_prefix_only,
            );
        }
    }
}
