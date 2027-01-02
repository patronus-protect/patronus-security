from .types import (
    AssetReadiness, DynamicPiiRequest, ModelPaths, Narrowed, NativeCategory, NativeResult, ScanReport,
    ScannerConfig, ShellConfig, ShellFacts,
    ShellVerdict, ToolCall, ToolConfig, ToolFacts, ToolVerdict,
)

__version__: str

class ScanControl:
    def __init__(self, timeout_ms: int | None = None) -> None: ...
    def cancel(self) -> None: ...
    def check(self) -> None:
        """Raise `DeadlineExceededError` (a `TimeoutError`) past the deadline, `CancelledError`
        once cancelled."""
        ...

class Scanner:
    """Pickles as its config: unpickling builds a new scanner from it."""

    def __init__(self, config: dict[str, object] | ScannerConfig | None = None) -> None: ...
    def scan(
        self, text: str, *, categories: list[NativeCategory] | None = None,
        control: ScanControl | None = None, metadata: dict[str, object] | None = None,
        dynamic_pii: DynamicPiiRequest | None = None,
    ) -> ScanReport:
        """`metadata`: the request's JSON metadata, which `metadata` conditions of the
        conditional gates read. `dynamic_pii`: this scan's dynamic PII labels, thresholds
        and experts, replacing the config's."""
        ...
    def narrow(
        self, text: str, *, replacement: str | None = None,
        classes: list[NativeCategory] | None = None, scan_ms: int | None = None,
        timeout_ms: int | None = None, metadata: dict[str, object] | None = None,
    ) -> Narrowed | None:
        """`text`, in which `scan` found an attack, with only the attacks replaced (by
        `[REMOVED]`). `classes`: the attack classes `scan` found, all by default. `scan_ms`:
        how long that scan took, which is the time limit then, but at least 1500 and at most 5000
        (default 1500); `timeout_ms` sets another one. `metadata`: that of the scan. `None` when the result does
        not scan clean, or not in time: withhold the text."""
        ...
    def shell_verdict(
        self, command: str, *, cwd: str | None = None, home: str | None = None,
        repo_root: str | None = None, dialect: str | None = None,
        prior_facts: list[ShellFacts] | None = None, with_facts: bool = False,
    ) -> ShellVerdict: ...
    def tool_verdict(
        self, call: ToolCall, *, prior_facts: list[ToolFacts] | None = None,
        known_targets: list[str] | None = None, prior: list[ToolFacts] | None = None,
    ) -> ToolVerdict:
        """`prior_facts`: the `facts` of the session's earlier verdicts. `prior` is its
        deprecated name (`DeprecationWarning`); passing both raises `TypeError`."""
        ...
    def reload_shell(self, shell: ShellConfig) -> None:
        """Replace Cat's user policies and allowlist with those of `shell`, a `shell` config
        for the same block, without reloading the block. A refused `shell` (another block,
        unreadable or invalid policies) raises and leaves the scanner unchanged:
        `ConfigError` (a `ValueError`) without a configured `shell`, `DetectorError` (a
        `RuntimeError`) for refused policies, `GatedOffError` while the gates switch Cat off.
        All derive from `PatronusError`."""
        ...
    def reload_tool(self, tool: ToolConfig) -> None:
        """Replace Husky's user policies with those of `tool`, a `tool` config for the same
        block, without reloading the block; raises like `reload_shell`."""
        ...

def seed_word_list(name: str) -> list[str]:
    """Words of `bip39_<language>` or `monero_english`, in list order."""
    ...

def redact(text: str, native: list[NativeResult], categories: list[str] | None, replacement: str) -> str:
    """`text` with the evidence spans of `categories` (the privacy categories when `None`) in `native` replaced; use `patronus_ark_core.redact`."""
    ...

def extract_file(file: bytes) -> tuple[str, None] | tuple[None, str]:
    """`(text, note)` of a file: the text of a Word, Excel, PowerPoint, PDF or text file, or the
    note to show in place of a check (damaged and encrypted documents, images, archives and other
    binary files); the other one is `None`."""
    ...

def undecodable_note(text: str) -> str | None:
    """The note of `extract_file` for `text` that a tool made from the bytes of a binary file;
    `None` for other text, which can be scanned."""
    ...

def normalize_text(text: str, configs: dict[str, bool] | None = None) -> str:
    """Return `text` normalized for scanning.

    Six steps run in this order: `html_entities` (decode HTML entities), `nfkc` (Unicode NFKC),
    `confusables` (map look-alike letters), `format_characters` (remove invisible format
    characters), `whitespace` (collapse whitespace runs to one space) and `trim`. `configs`
    switches single steps on or off by these names; an omitted step is on. The older step names
    (`html`, `decode_html_entities`, `unicode_nfkc`, `unicode_normalization`, `homoglyphs`,
    `unicode_format_characters`, `zero_width`, `collapse_whitespace`) still work and raise a
    `DeprecationWarning`. An unknown name or a non-boolean value raises `ValueError`.
    """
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
