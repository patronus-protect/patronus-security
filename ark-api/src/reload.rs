//! Runtime reload of the `shell_command` and `tool_call` user policies.
//!
//! `SIGHUP` and `POST /admin/reload` (admin keys only) read the config file
//! again and hand its `pipeline.shell` and `pipeline.tool` to the gateway's
//! `reload_shell` and `reload_tool`. Each module is replaced on its own: one
//! that is refused (unreadable or invalid policies, another model file) keeps
//! the policies in effect and reports the error. Every other key of the file
//! takes effect at the next start.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ark_distributed_protocol::{api_error, ErrorCode};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{post, MethodRouter};
use axum::{Extension, Json};
use patronus_ark::SecurityGateway;
use patronus_ark_core::SecurityCategory;
use serde::Serialize;

use crate::auth::AuthenticatedKey;
use crate::config::Config;
use crate::state::AppState;

/// What one reload changed: the modules whose policies were replaced and,
/// per module (or `config` for the file itself), the error that kept the
/// policies in effect.
#[derive(Debug, Default, PartialEq, Serialize)]
pub struct PolicyReload {
    pub reloaded: Vec<&'static str>,
    pub errors: BTreeMap<&'static str, String>,
}

/// Reload the policies of the configured `shell_command` and `tool_call`
/// categories from the config file at `path`.
pub fn reload_policies(path: &Path, gateway: &SecurityGateway) -> PolicyReload {
    let mut outcome = PolicyReload::default();
    let config = match Config::load(path) {
        Ok(config) => config,
        Err(error) => {
            outcome.errors.insert("config", error.to_string());
            return outcome;
        }
    };
    let configured = gateway.categories();
    let core = config.gateway.core;
    if configured.contains(&SecurityCategory::ShellCommand) {
        let result = gateway.reload_shell(core.shell.unwrap_or_default());
        outcome.record("shell_command", result);
    }
    if configured.contains(&SecurityCategory::ToolCall) {
        let result = gateway.reload_tool(core.tool.unwrap_or_default());
        outcome.record("tool_call", result);
    }
    outcome
}

impl PolicyReload {
    fn record(&mut self, module: &'static str, result: Result<(), String>) {
        match result {
            Ok(()) => self.reloaded.push(module),
            Err(error) => {
                self.errors.insert(module, error);
            }
        }
    }

    /// Log the outcome of a reload.
    pub fn log(&self, trigger: &str) {
        if self.errors.is_empty() {
            tracing::info!(trigger, reloaded = ?self.reloaded, "reloaded policies");
        } else {
            tracing::error!(
                trigger,
                reloaded = ?self.reloaded,
                errors = ?self.errors,
                "policy reload refused; the refused modules keep their policies"
            );
        }
    }
}

/// `POST /admin/reload`, reloading from the config file at `path`: `200`
/// when every configured module reloaded, `422` (`reload_refused`) with the
/// errors otherwise,
/// `403` for a key without `admin: true`, `500` when the reload task failed.
///
/// The route captures `path` instead of extracting it, so no request part
/// ever names the file that is read.
pub fn reload_route(path: PathBuf) -> MethodRouter<AppState> {
    post(
        move |State(state): State<AppState>,
              Extension(AuthenticatedKey(key)): Extension<AuthenticatedKey>| async move {
            if !key.admin {
                return api_error(
                    StatusCode::FORBIDDEN,
                    ErrorCode::Forbidden,
                    "this key may not reload policies",
                );
            }
            let Some(outcome) = reload_in_background(path, &state, "admin_route").await else {
                return api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ErrorCode::ReloadFailed,
                    "policy reload failed",
                );
            };
            if outcome.errors.is_empty() {
                return Json(outcome).into_response();
            }
            let body = serde_json::json!({
                "error": "policy reload refused",
                "code": ErrorCode::ReloadRefused,
                "reloaded": outcome.reloaded,
                "errors": outcome.errors,
            });
            (StatusCode::UNPROCESSABLE_ENTITY, Json(body)).into_response()
        },
    )
}

/// Reload the policies on every `SIGHUP` for the life of the process.
pub fn spawn_sighup_reload(path: PathBuf, state: AppState) -> std::io::Result<()> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut hangups = signal(SignalKind::hangup())?;
    tokio::spawn(async move {
        while hangups.recv().await.is_some() {
            reload_in_background(path.clone(), &state, "sighup").await;
        }
    });
    Ok(())
}

/// Run [`reload_policies`] off the async runtime and log its outcome;
/// `None` (logged) when the reload task failed.
async fn reload_in_background(
    path: PathBuf,
    state: &AppState,
    trigger: &str,
) -> Option<PolicyReload> {
    let gateway = state.gateway.clone();
    match tokio::task::spawn_blocking(move || reload_policies(&path, &gateway)).await {
        Ok(outcome) => {
            outcome.log(trigger);
            Some(outcome)
        }
        Err(error) => {
            tracing::error!(trigger, %error, "policy reload task failed");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use axum::{middleware, Router};
    use patronus_ark::SecurityGateway;
    use patronus_ark_core::detectors::{shell, tool};
    use patronus_ark_core::SecurityCategory;
    use sha2::{Digest, Sha256};
    use tower::ServiceExt;

    use super::{reload_policies, reload_route, PolicyReload};
    use crate::config::Config;
    use crate::state::AppState;

    const NO_KUBECTL_DELETE: &str = r#"@id("user.no_kubectl_delete") @decision("block")
forbid (principal, action == Action::"segment", resource)
when { context.program == "kubectl" && context.verb == "DELETE" };"#;
    const NO_TERRAFORM: &str = r#"@id("user.no_terraform") @decision("block")
forbid (principal, action == Action::"segment", resource)
when { context.program == "terraform" };"#;
    const NO_SEND: &str = r#"@id("user.no_send") @decision("block")
forbid (principal, action == Action::"call", resource)
when { context.paw == "send" };"#;

    /// A model cache with Cat's and Husky's synthetic blocks, one policy
    /// directory per module and a config file naming them.
    struct Fixture {
        root: PathBuf,
        config: PathBuf,
        shell_policies: PathBuf,
        tool_policies: PathBuf,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "ark_api_reload_{name}_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let shell_pin = shell::testing::write_synthetic_block(
                &patronus_ark_core::warmup::shell_block_path(&root),
            )
            .unwrap();
            let tool_pin = tool::testing::write_synthetic_block(
                &patronus_ark_core::warmup::tool_block_path(&root),
            )
            .unwrap();
            let (shell_policies, tool_policies) = (root.join("shell"), root.join("tool"));
            std::fs::create_dir_all(&shell_policies).unwrap();
            std::fs::create_dir_all(&tool_policies).unwrap();
            std::fs::write(shell_policies.join("team.cedar"), NO_KUBECTL_DELETE).unwrap();
            let config = root.join("config.yaml");
            let yaml = serde_json::json!({
                "server": {"bind": "127.0.0.1:0"},
                "auth": {"keys": [
                    {"name": "ops", "key_hash": format!("{:x}", Sha256::digest(b"ops-secret")), "admin": true},
                    {"name": "app", "key_hash": format!("{:x}", Sha256::digest(b"app-secret"))},
                ]},
                "pipeline": {
                    "categories": ["shell_command", "tool_call"],
                    "max_level": "L1",
                    "cache_root": root,
                    "shell": {"block_sha256": shell_pin, "policy_dirs": [shell_policies]},
                    "tool": {"block_sha256": tool_pin, "policy_dirs": [tool_policies]},
                },
            });
            std::fs::write(&config, serde_yaml::to_string(&yaml).unwrap()).unwrap();
            Self {
                root,
                config,
                shell_policies,
                tool_policies,
            }
        }

        fn gateway(&self) -> SecurityGateway {
            let config = Config::load(&self.config).unwrap();
            let mut gateway = SecurityGateway::new(config.gateway).unwrap();
            gateway.warmup().unwrap();
            gateway
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).ok();
        }
    }

    fn policy_ids(
        gateway: &SecurityGateway,
        category: SecurityCategory,
        text: &str,
    ) -> Vec<String> {
        gateway
            .try_scan_categories(text, &[category])
            .unwrap()
            .native[0]
            .layers[0]
            .details["verdict"]["policies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|policy| policy["id"].as_str().unwrap().to_string())
            .collect()
    }

    const SEND: &str = r#"{"tool": "send", "arguments": {"to": "a@example.com"}}"#;

    #[test]
    fn reload_replaces_shell_and_tool_policies_from_the_config_file() {
        let fixture = Fixture::new("replace");
        let gateway = fixture.gateway();
        let shell_ids = |text| policy_ids(&gateway, SecurityCategory::ShellCommand, text);
        assert_eq!(
            shell_ids("kubectl delete pod web-1"),
            ["user.no_kubectl_delete"]
        );
        assert!(shell_ids("terraform apply").is_empty());
        assert!(!policy_ids(&gateway, SecurityCategory::ToolCall, SEND)
            .contains(&"user.no_send".into()));

        std::fs::write(fixture.shell_policies.join("team.cedar"), NO_TERRAFORM).unwrap();
        std::fs::write(fixture.tool_policies.join("send.cedar"), NO_SEND).unwrap();
        let outcome = reload_policies(&fixture.config, &gateway);
        assert_eq!(
            outcome,
            PolicyReload {
                reloaded: vec!["shell_command", "tool_call"],
                errors: Default::default()
            }
        );
        let shell_ids = |text| policy_ids(&gateway, SecurityCategory::ShellCommand, text);
        assert!(shell_ids("kubectl delete pod web-1").is_empty());
        assert_eq!(shell_ids("terraform apply"), ["user.no_terraform"]);
        assert!(
            policy_ids(&gateway, SecurityCategory::ToolCall, SEND).contains(&"user.no_send".into())
        );
    }

    #[test]
    fn a_policy_that_fails_to_parse_keeps_the_old_policies_and_reports_the_error() {
        let fixture = Fixture::new("refused");
        let gateway = fixture.gateway();
        let before = gateway.shell_config();
        std::fs::write(
            fixture.shell_policies.join("team.cedar"),
            "forbid (principal,",
        )
        .unwrap();
        std::fs::write(fixture.tool_policies.join("send.cedar"), NO_SEND).unwrap();
        let outcome = reload_policies(&fixture.config, &gateway);
        // The broken shell policy is refused; the valid tool policy still loads.
        assert_eq!(outcome.reloaded, ["tool_call"]);
        assert!(
            outcome.errors["shell_command"].contains("does not parse"),
            "{outcome:?}"
        );
        assert_eq!(gateway.shell_config(), before);
        assert_eq!(
            policy_ids(
                &gateway,
                SecurityCategory::ShellCommand,
                "kubectl delete pod web-1"
            ),
            ["user.no_kubectl_delete"]
        );

        // An unreadable config file changes nothing.
        std::fs::write(&fixture.config, "pipeline: [").unwrap();
        let outcome = reload_policies(&fixture.config, &gateway);
        assert!(outcome.reloaded.is_empty());
        assert!(outcome.errors["config"].contains("YAML"), "{outcome:?}");
    }

    #[test]
    fn a_config_that_names_another_block_keeps_the_loaded_one_and_its_policies() {
        let fixture = Fixture::new("another_block");
        let gateway = fixture.gateway();
        let before = gateway.shell_config();
        let yaml = std::fs::read_to_string(&fixture.config).unwrap();
        let pin = before.block_sha256.clone();
        std::fs::write(&fixture.config, yaml.replace(&pin, &"0".repeat(64))).unwrap();
        std::fs::write(fixture.shell_policies.join("team.cedar"), NO_TERRAFORM).unwrap();
        let outcome = reload_policies(&fixture.config, &gateway);
        // Only the policies reload: the shell module refuses another block,
        // the tool module still reloads.
        assert_eq!(outcome.reloaded, ["tool_call"]);
        assert!(
            outcome.errors["shell_command"].contains("another block"),
            "{outcome:?}"
        );
        assert_eq!(gateway.shell_config(), before);
        assert_eq!(
            policy_ids(
                &gateway,
                SecurityCategory::ShellCommand,
                "kubectl delete pod web-1"
            ),
            ["user.no_kubectl_delete"]
        );
    }

    async fn post_reload(app: &Router, token: &str) -> (StatusCode, serde_json::Value) {
        let response = app
            .clone()
            .oneshot(
                Request::post("/admin/reload")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    fn app(config: &Path, gateway: SecurityGateway) -> Router {
        let state = AppState::new(Config::load(config).unwrap(), gateway);
        Router::new()
            .route("/admin/reload", reload_route(config.to_path_buf()))
            .route_layer(middleware::from_fn_with_state(
                state.clone(),
                crate::auth::require_api_key,
            ))
            .with_state(state)
    }

    #[tokio::test]
    async fn admin_route_reloads_for_admin_keys_and_answers_refusals_with_the_error() {
        let fixture = Fixture::new("route");
        let app = app(&fixture.config, fixture.gateway());

        let (status, body) = post_reload(&app, "wrong").await;
        let error: serde_json::Value = serde_json::from_str(include_str!(
            "../../ark-distributed-protocol/tests/fixtures/error_body.json"
        ))
        .unwrap();
        assert_eq!(status.as_u16(), error["status"]);
        assert_eq!(body, error["body"]);
        let (status, body) = post_reload(&app, "app-secret").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["code"], "forbidden", "{body}");

        let (status, body) = post_reload(&app, "ops-secret").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body,
            serde_json::json!({"reloaded": ["shell_command", "tool_call"], "errors": {}})
        );

        std::fs::write(fixture.tool_policies.join("send.cedar"), "permit (").unwrap();
        let (status, body) = post_reload(&app, "ops-secret").await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(body["code"], "reload_refused", "{body}");
        assert_eq!(body["error"], "policy reload refused", "{body}");
        assert_eq!(body["reloaded"], serde_json::json!(["shell_command"]));
        assert!(
            body["errors"]["tool_call"]
                .as_str()
                .unwrap()
                .contains("does not parse"),
            "{body}"
        );
    }
}
