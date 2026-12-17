from .types import (
    AssetReadiness, ModelPaths, NativeCategory, NativeResult, ScanReport, ScannerConfig, ShellConfig, ShellFacts,
    ShellVerdict, ToolCall, ToolConfig, ToolFacts, ToolVerdict,
)

__version__: str

class CancelledError(RuntimeError): ...

class GatedOffError(RuntimeError):
    """`shell_verdict`/`tool_verdict` while the `l1` gate or the model's `models` gate switches
    Cat or Husky off."""

class ScanControl:
    def __init__(self, timeout_ms: int | None = None) -> None: ...
    def cancel(self) -> None: ...
    def check(self) -> None:
        """Raise `TimeoutError` past the deadline, `CancelledError` once cancelled."""
        ...

class Scanner:
    def __init__(self, config: dict[str, object] | ScannerConfig | None = None) -> None: ...
    def scan(
        self, text: str, *, categories: list[NativeCategory] | None = None,
        control: ScanControl | None = None, metadata: dict[str, object] | None = None,
    ) -> ScanReport:
        """`metadata`: the request's JSON metadata, which `metadata` conditions of the
        conditional gates read."""
        ...
    def shell_verdict(
        self, command: str, *, cwd: str | None = None, home: str | None = None,
        repo_root: str | None = None, dialect: str | None = None,
        prior_facts: list[ShellFacts] | None = None, with_facts: bool = False,
    ) -> ShellVerdict: ...
    def tool_verdict(
        self, call: ToolCall, *, prior: list[ToolFacts] | None = None,
        known_targets: list[str] | None = None,
    ) -> ToolVerdict: ...
    def reload_shell(self, shell: ShellConfig) -> None:
        """Replace Cat's user policies and allowlist with those of `shell`, a `shell` config
        for the same block, without reloading the block. A refused `shell` (another block,
        unreadable or invalid policies) raises and leaves the scanner unchanged:
        `ValueError` without a configured `shell`, `RuntimeError` for refused policies,
        `GatedOffError` while the gates switch Cat off."""
        ...
    def reload_tool(self, tool: ToolConfig) -> None:
        """Replace Husky's user policies with those of `tool`, a `tool` config for the same
        block, without reloading the block; raises like `reload_shell`."""
        ...

def seed_word_list(name: str) -> list[str]:
    """Words of `bip39_<language>` or `monero_english`, in list order."""
    ...

def redact(text: str, native: list[NativeResult], categories: list[str], replacement: str) -> str:
    """`text` with the evidence spans of `categories` in `native` replaced; use `patronus_ark_core.redact`."""
    ...

def pii_rule_ids() -> list[str]:
    """Ids of the registered PII rules, in registry order."""
    ...

def prepare_assets(config: dict[str, object] | ScannerConfig | None = None) -> None:
    """Download (under the config's `download` keys) and verify the model files `config`
    needs, without loading a model; `Scanner(config)` then loads them."""
    ...

def asset_readiness(config: dict[str, object] | ScannerConfig | None = None) -> AssetReadiness:
    """Whether the model files `config` needs are in place and verified, without downloading
    or loading them. An invalid config raises `ValueError`."""
    ...

def default_cache_root() -> str | None:
    """The model cache root when a config names no `cache_root`: `<user cache>/patronus_ark`."""
    ...

def model_paths(config: dict[str, object] | ScannerConfig | None = None) -> ModelPaths:
    """The model cache root and the bundle directory or block file of each configured model."""
    ...
