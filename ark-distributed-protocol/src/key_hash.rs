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
}
