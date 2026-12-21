"""docs/reference/http-api.md lists every route and error code of the HTTP services, and no other."""

from __future__ import annotations

import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / "docs" / "reference" / "http-api.md"
METHODS = ("get", "post", "put", "patch", "delete")
SERVICES = {
    "## Worker (`ark-api`)": sorted(
        path for path in (ROOT / "ark-api" / "src").rglob("*.rs") if "bin" not in path.parts
    ),
    "## Gateway (`ark-api-entrypoint`)": sorted((ROOT / "ark-api" / "src" / "bin").rglob("*.rs")),
    "## Coordinator (`ark-coordinator`)": sorted((ROOT / "ark-coordinator" / "src").rglob("*.rs")),
}
INTERNAL = "### Internal routes and headers"
ROUTE = re.compile(r'\.route\(\s*"([^"]+)",\s*(?:[\w:]+::)?(\w+)\(')
CELL_ROUTE = re.compile(r"`([A-Z]+) (/[^`]*)`")


def _non_test_source(path: Path) -> str:
    """The file without its trailing `#[cfg(test)] mod tests`."""
    text = path.read_text(encoding="utf-8")
    return re.split(r"^#\[cfg\(test\)\]\s*\nmod tests\b", text, maxsplit=1, flags=re.M)[0]


def code_routes(sources: str) -> set[str]:
    """`METHOD /path` of every `.route("/path", method(…))`, also through a `fn …() -> MethodRouter`."""
    routes = set()
    for path, handler in ROUTE.findall(sources):
        if handler not in METHODS:
            body = re.search(rf"fn {handler}\b[^{{]*\{{\s*({'|'.join(METHODS)})\(", sources)
            assert body, f"cannot resolve the method of {path} ({handler})"
            handler = body.group(1)
        routes.add(f"{handler.upper()} {re.sub(r':(\w+)', r'{\1}', path)}")
    return routes


def _sections(text: str, level: str) -> dict[str, str]:
    parts = re.split(rf"^({level} .*)$", text, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def doc_routes(section: str) -> set[str]:
    """`METHOD /path` in the first column of the section's tables."""
    rows = re.findall(r"^\| ([^|]+) \|", section, flags=re.M)
    return {f"{method} {path}" for cell in rows for method, path in CELL_ROUTE.findall(cell)}


def error_codes() -> set[str]:
    source = (ROOT / "ark-distributed-protocol" / "src" / "api_error.rs").read_text(encoding="utf-8")
    body = re.search(r"pub enum ErrorCode \{(.*?)\n\}", source, flags=re.S).group(1)
    variants = re.findall(r"^\s*([A-Z]\w*),", body, flags=re.M)
    return {re.sub(r"(?<!^)(?=[A-Z])", "_", variant).lower() for variant in variants}


def test_route_parser_reads_methods_params_and_method_routers():
    source = """
        .route("/a/:id", get(x)).route(
            "/b",
            post(y).layer(z),
        )
        .route("/admin", reload::reload_route(p))
        pub fn reload_route(p: PathBuf) -> MethodRouter<S> { post(move || async {}) }
    """
    assert code_routes(source) == {"GET /a/{id}", "POST /b", "POST /admin"}


def test_every_route_is_documented_and_every_documented_route_exists():
    sections = _sections(DOC.read_text(encoding="utf-8"), "##")
    for heading, files in SERVICES.items():
        code = code_routes("\n".join(_non_test_source(path) for path in files))
        subsections = _sections(sections[heading], "###")
        internal = doc_routes(subsections.pop(INTERNAL, ""))
        public = set().union(*(doc_routes(text) for text in subsections.values()))
        assert public | internal == code, heading
        assert {route for route in code if " /internal/" in route} == internal, heading


def test_every_error_code_is_documented_and_every_documented_code_exists():
    sections = _sections(_sections(DOC.read_text(encoding="utf-8"), "##")["## Errors"], "###")
    rows = re.findall(r"^\| `(\w+)` \|", sections["### Error codes"], flags=re.M)
    documented = set(rows[1:])  # the first row is the `code` header
    assert error_codes() == documented
