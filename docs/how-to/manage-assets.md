# Manage model assets

**Goal:** control where model assets live, when they download, and how to run authenticated or
optional downloads. For the generated inventory (sizes, exact paths), see the
[Assets reference](../assets.md).

## Where assets are cached

By default, assets are stored under the platform cache directory in `patronus_ark/`.
Override the location with the `cache_root` key (Ark Core and Ark share it):

=== "Python"

    ```python
    scanner = SecurityGateway(
        {
            "categories": ["injection"],
            "max_level": "l3",
            "cache_root": "/opt/patronus-ark-assets",
            "download": "missing",
            "download_categories": ["injection"],
        }
    )
    ```

=== "Rust"

    ```rust
    let scanner = SecurityGateway::new({
        let mut config = GatewayConfig::new(vec![SecurityCategory::Injection], SecurityLevel::L3);
        config.core.cache_root = Some("/opt/patronus-ark-assets".into());
        config.download = DownloadPolicy::Missing;
        config.download_categories = Some(vec![SecurityCategory::Injection]);
        config

    }).unwrap();
    ```

A custom `cache_root` is convenient for shipping a pre-populated cache to another machine
(see [Offline & air-gapped](offline-airgapped.md)).

## Control what downloads

| Setting | Effect |
| --- | --- |
| `"download": "never"` | Never download; use native L1 + already-cached assets only. |
| `"download": "missing"` | Download required assets for configured categories on demand. |
| `download_categories=[…]` | Restrict automatic downloads to just these categories. |
| `l3_categories=[…]` | Restrict which configured categories prepare and load dedicated L3 assets while retaining their L1 and NTDB L2 paths. Unset allows L3 for all configured categories. |

Required assets download during `warmup()` (or, in Rust, `prepare_assets()`).

The production worker profile sets `l3_categories: [injection, dynamic-pii]` with
`l3_strategy: dedicated`. This prepares Wolf Defender Small and, when requested,
GLiNER for L3; other enabled model-backed categories continue with their NTDB L2
packages. `download_categories` controls whether missing assets may be fetched;
`l3_categories` controls which L3 models are needed and allowed at runtime.

### `shell_command` and `tool_call` models

`shell_command` (Cat) and `tool_call` (Husky) are the L1 categories with a model file: one block
(`block.safetensors`, `patronus.block/1`) each. `prepare_assets()` / `warmup()` fetch the block of
`patronus-studio/cat-shell-risk-commander` (Apache-2.0) at the revision pinned in the binary
(`patronus_ark_core::warmup::SHELL_REVISION`) to
`<cache_root>/shell_command/cat_shell_risk_commander/block.safetensors`, and Husky's of
`patronus-studio/husky-tool-call-commander` (`warmup::TOOL_REVISION`) to `<cache_root>/tool_call/husky_tool_call_commander/block.safetensors`. The release's
`config.json` is fetched next to each block; it must name the block type and list the pinned
sha256. Both honour `download` / `download_categories`; with downloads disabled and the block
missing, warmup fails with `missing shell_command assets ... downloads disabled` (or `tool_call`).
At load, the block's SHA-256 must equal its pin (`ShellConfig.block_sha256`, default
`warmup::SHELL_BLOCK_SHA256`; `ToolConfig.block_sha256`, default `warmup::TOOL_BLOCK_SHA256`), and a
block whose rules, Cedar schema or shell vocabulary differ from the copies ARK embeds is refused.

Ark Core loads the same blocks from `ShellConfig.block_path` and `ToolConfig.block_path`; see
[Check shell commands](check-shell-commands.md) and [Check tool calls](check-tool-calls.md).

## Authenticated / rate-limited access

Set `HF_TOKEN` when the Hugging Face repositories require authentication or you are being rate
limited:

```bash
export HF_TOKEN=hf_xxx
```

`HF_HOME` is respected for the underlying Hugging Face cache location.

## Split download from runtime (delivery windows)

If downloads must not happen at runtime, use the two-phase lifecycle (**Rust only**):
`prepare_assets()` while the network is available, then `warmup_from_local_assets()` at runtime
(local-only). In Python, `warmup()` always performs the combined prepare-and-warmup cycle; ship a
pre-populated `cache_root` and reconstruct offline with `"download": "never"` instead (see
[Offline & air-gapped](offline-airgapped.md)). See
[Architecture → asset & runtime lifecycle](../concepts/architecture.md#asset-and-runtime-lifecycle).

## Local model overrides

Point a category at a local NTDB directory with the `PATRONUS_NTDB_*_DIR` environment variables
(one per model-backed category) — see the
[configuration reference](../reference/configuration.md#environment-variables). Local overrides
are treated as canonical and are never rewritten by the asset manager.

## Inspect the cache

`asset_readiness()` (Rust only) reports what is present locally **without** downloading or loading
anything into memory, per level `l1`/`l2`/`l3` (`l1` covers the `shell_command` model);
`runtime_readiness()` (both languages) reports initialized runtime state. Use these to verify a
cache before going offline.
