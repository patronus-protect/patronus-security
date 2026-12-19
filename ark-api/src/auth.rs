use ark_distributed_protocol::{api_error, ErrorCode};
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::Response;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::ApiKeyConfig;
use crate::state::AppState;

#[derive(Clone)]
pub struct AuthenticatedKey(pub ApiKeyConfig);

fn bearer_token(request: &Request) -> Option<&str> {
    request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
}

fn matching_key<'a>(keys: &'a [ApiKeyConfig], token: &str) -> Option<&'a ApiKeyConfig> {
    let digest = Sha256::digest(token.as_bytes());
    let digest_hex = digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    keys.iter()
        .find(|key| key.key_hash.as_bytes().ct_eq(digest_hex.as_bytes()).into())
}

pub async fn require_api_key(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(token) = bearer_token(&request) else {
        return api_error(
            StatusCode::UNAUTHORIZED,
            ErrorCode::Unauthorized,
            "missing bearer token",
        );
    };
    let matched = matching_key(&state.config.keys, token);

    match matched {
        Some(key) => {
            tracing::debug!(key = %key.name, "authenticated request");
            request
                .extensions_mut()
                .insert(AuthenticatedKey(key.clone()));
            next.run(request).await
        }
        None => api_error(
            StatusCode::UNAUTHORIZED,
            ErrorCode::Unauthorized,
            "invalid api key",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> ApiKeyConfig {
        key_for("internal", "correct-secret")
    }

    fn key_for(name: &str, token: &str) -> ApiKeyConfig {
        ApiKeyConfig {
            name: name.to_string(),
            key_hash: format!("{:x}", Sha256::digest(token.as_bytes())),
            allowed_categories: None,
            default_categories: None,
            gates: None,
            gate_ceiling: Default::default(),
            ceiling: Default::default(),
            admin: false,
        }
    }

    #[test]
    fn accepts_valid_and_rejects_invalid_key() {
        let keys = vec![key()];
        assert!(matching_key(&keys, "correct-secret").is_some());
        assert!(matching_key(&keys, "wrong-secret").is_none());
    }

    #[test]
    fn rejects_missing_or_malformed_bearer_header() {
        let missing = Request::new(axum::body::Body::empty());
        assert!(bearer_token(&missing).is_none());

        let malformed = Request::builder()
            .header(axum::http::header::AUTHORIZATION, "Basic abc")
            .body(axum::body::Body::empty())
            .unwrap();
        assert!(bearer_token(&malformed).is_none());
    }

    mod properties {
        use super::*;
        use proptest::prelude::*;
        use proptest::test_runner::{Config, TestCaseError, TestRng, TestRunner};

        type Match = for<'a> fn(&'a [ApiKeyConfig], &str) -> Option<&'a ApiKeyConfig>;

        /// A token and its near misses: a character more or less, another case, surrounding
        /// whitespace, a `Bearer ` left in.
        fn near_miss(token: &str, kind: u8) -> String {
            match kind % 6 {
                0 => format!("{token}x"),
                1 => token[..token.len() - 1].to_string(),
                2 => token.to_ascii_uppercase(),
                3 => format!(" {token}"),
                4 => format!("{token}\n"),
                _ => format!("Bearer {token}"),
            }
        }

        /// Only the exact token of a key matches, and it matches that key; a near miss of any
        /// key's token matches none.
        fn only_the_exact_token_matches(
            matching: Match,
            (tokens, pick, kind): (Vec<String>, prop::sample::Index, u8),
        ) -> Result<(), TestCaseError> {
            let keys: Vec<_> = tokens
                .iter()
                .enumerate()
                .map(|(index, token)| key_for(&format!("k{index}"), token))
                .collect();
            let index = pick.index(tokens.len());
            let token = &tokens[index];
            let expected = format!("k{index}");
            prop_assert_eq!(
                matching(&keys, token).map(|key| key.name.as_str()),
                Some(expected.as_str())
            );
            let miss = near_miss(token, kind);
            prop_assume!(!tokens.contains(&miss));
            prop_assert!(matching(&keys, &miss).is_none(), "{miss:?} matched");
            Ok(())
        }

        /// Broken: trims the token before it hashes it.
        fn matching_trimmed<'a>(keys: &'a [ApiKeyConfig], token: &str) -> Option<&'a ApiKeyConfig> {
            matching_key(keys, token.trim())
        }

        #[test]
        fn only_the_exact_token_matches_its_key() {
            // Distinct lowercase tokens, so the uppercase near miss differs from each.
            let strategy = (
                prop::collection::btree_set("[a-z0-9]{8,40}", 1..5)
                    .prop_map(|tokens| tokens.into_iter().collect::<Vec<_>>()),
                any::<prop::sample::Index>(),
                any::<u8>(),
            );
            let config = Config {
                failure_persistence: None,
                ..Config::default()
            };
            TestRunner::new(config.clone())
                .run(&strategy, |case| {
                    only_the_exact_token_matches(matching_key, case)
                })
                .unwrap();
            let rng = TestRng::deterministic_rng(config.rng_algorithm);
            assert!(
                TestRunner::new_with_rng(config, rng)
                    .run(&strategy, |case| only_the_exact_token_matches(
                        matching_trimmed,
                        case
                    ))
                    .is_err(),
                "the property did not catch the broken variant"
            );
        }
    }
}
