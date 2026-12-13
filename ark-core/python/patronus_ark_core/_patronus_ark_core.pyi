from .types import (
    NativeCategory, NativeResult, ScanReport, ScannerConfig, ShellFacts, ShellVerdict, ToolCall,
    ToolFacts, ToolVerdict,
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

def seed_word_list(name: str) -> list[str]:
    """Words of `bip39_<language>` or `monero_english`, in list order."""
    ...

def redact(text: str, native: list[NativeResult], categories: list[str], replacement: str) -> str:
    """`text` with the evidence spans of `categories` in `native` replaced; use `patronus_ark_core.redact`."""
    ...

def pii_rule_ids() -> list[str]:
    """Ids of the registered PII rules, in registry order."""
    ...
