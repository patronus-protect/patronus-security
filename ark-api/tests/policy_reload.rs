//! The `ark-api` binary reloads its shell policies on `SIGHUP` and through
//! `POST /admin/reload`, and keeps them when the new ones fail to parse.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::Duration;

use patronus_ark_core::detectors::shell;
use sha2::{Digest, Sha256};

const NO_KUBECTL_DELETE: &str = r#"@id("user.no_kubectl_delete") @decision("block")
forbid (principal, action == Action::"segment", resource)
when { context.program == "kubectl" && context.verb == "DELETE" };"#;
const NO_TERRAFORM: &str = r#"@id("user.no_terraform") @decision("block")
forbid (principal, action == Action::"segment", resource)
when { context.program == "terraform" };"#;

struct Server {
    child: Child,
    logs: BufReader<ChildStdout>,
    base: String,
    root: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
        std::fs::remove_dir_all(&self.root).ok();
    }
}

impl Server {
    fn start(root: PathBuf, policies: &Path) -> Self {
        let pin = shell::testing::write_synthetic_block(
            &patronus_ark_core::warmup::shell_block_path(&root),
        )
        .unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = root.join("config.yaml");
        let yaml = serde_json::json!({
            "server": {"bind": format!("127.0.0.1:{port}")},
            "auth": {"keys": [
                {"name": "ops", "key_hash": format!("{:x}", Sha256::digest(b"ops-secret")), "admin": true},
            ]},
            "pipeline": {
                "categories": ["shell_command"],
                "max_level": "L1",
                "cache_root": root,
                "shell": {"block_sha256": pin, "policy_dirs": [policies]},
            },
        });
        std::fs::write(&config, serde_yaml::to_string(&yaml).unwrap()).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_ark-api"))
            .arg("--config")
            .arg(&config)
            .env("RUST_LOG", "info")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut server = Self {
            logs: BufReader::new(child.stdout.take().unwrap()),
            child,
            base: format!("http://127.0.0.1:{port}"),
            root,
        };
        server.wait_for_log("starting ark-api");
        server
    }

    /// The next log line whose message is `message`.
    fn wait_for_log(&mut self, message: &str) -> serde_json::Value {
        let mut line = String::new();
        loop {
            line.clear();
            assert!(self.logs.read_line(&mut line).unwrap() > 0, "server exited");
            let Ok(entry) = serde_json::from_str::<serde_json::Value>(&line) else {
                continue;
            };
            if entry["fields"]["message"] == message {
                return entry["fields"].clone();
            }
        }
    }

    fn hangup(&self) {
        let status = Command::new("kill")
            .args(["-HUP", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
    }

    async fn policy_ids(&self, client: &reqwest::Client, command: &str) -> Vec<String> {
        let boundary = "ark-reload-boundary";
        let body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"config\"\r\n\r\n{{\"categories\":[\"shell_command\"]}}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"text\"\r\n\r\n{command}\r\n--{boundary}--\r\n"
        );
        let payload: serde_json::Value = client
            .post(format!("{}/v1/scan/sync", self.base))
            .bearer_auth("ops-secret")
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        payload["jobs"][0]["results"][0]["layers"][0]["details"]["verdict"]["policies"]
            .as_array()
            .unwrap_or_else(|| panic!("{payload}"))
            .iter()
            .map(|policy| policy["id"].as_str().unwrap().to_string())
            .collect()
    }
}

#[tokio::test]
async fn sighup_and_admin_route_reload_shell_policies_without_a_restart() {
    let root = std::env::temp_dir().join(format!("ark_api_policy_reload_{}", std::process::id()));
    let policies = root.join("shell-policies");
    std::fs::create_dir_all(&policies).unwrap();
    std::fs::write(policies.join("team.cedar"), NO_KUBECTL_DELETE).unwrap();
    let mut server = Server::start(root, &policies);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();
    let pid = server.child.id();
    assert_eq!(
        server.policy_ids(&client, "kubectl delete pod web-1").await,
        ["user.no_kubectl_delete"]
    );

    // SIGHUP: the edited policy applies to the next scan of the same process.
    std::fs::write(policies.join("team.cedar"), NO_TERRAFORM).unwrap();
    server.hangup();
    let logged = server.wait_for_log("reloaded policies");
    assert_eq!(logged["trigger"], "sighup");
    assert!(server
        .policy_ids(&client, "kubectl delete pod web-1")
        .await
        .is_empty());
    assert_eq!(
        server.policy_ids(&client, "terraform apply").await,
        ["user.no_terraform"]
    );

    // A policy that fails to parse: SIGHUP logs the error, the route answers
    // with it, and the loaded policies stay.
    std::fs::write(policies.join("team.cedar"), "forbid (principal,").unwrap();
    server.hangup();
    let logged =
        server.wait_for_log("policy reload refused; the refused modules keep their policies");
    assert!(
        logged["errors"]
            .as_str()
            .unwrap()
            .contains("does not parse"),
        "{logged}"
    );
    let response = client
        .post(format!("{}/admin/reload", server.base))
        .bearer_auth("ops-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 422);
    let body: serde_json::Value = response.json().await.unwrap();
    assert!(
        body["errors"]["shell_command"]
            .as_str()
            .unwrap()
            .contains("does not parse"),
        "{body}"
    );
    assert_eq!(
        server.policy_ids(&client, "terraform apply").await,
        ["user.no_terraform"]
    );

    // The fixed policy loads through the route; the process never restarted.
    std::fs::write(policies.join("team.cedar"), NO_KUBECTL_DELETE).unwrap();
    let response = client
        .post(format!("{}/admin/reload", server.base))
        .bearer_auth("ops-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        server.policy_ids(&client, "kubectl delete pod web-1").await,
        ["user.no_kubectl_delete"]
    );
    assert_eq!(server.child.id(), pid);
    assert!(server.child.try_wait().unwrap().is_none());
}
