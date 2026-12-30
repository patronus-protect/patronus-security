// SPDX-License-Identifier: MIT OR Apache-2.0
//! Formats with a fixed look, without a model (`text_patterns.py` of the
//! block): `diff`, `skill_file`, `tool_description`, `json`, `xml`, `csv`. A
//! marker is set only when the pattern makes up most of the text.

use std::cell::LazyCell;
use std::sync::LazyLock;

use regex::Regex;

use super::py::{char_len, is_py_space, prefix, py_lstrip, py_strip};
use super::structure::rx;
use crate::detectors::shell::pyre::{py_regex, Anchor};

/// The code points the markers read.
const MAXC: usize = 20_000;
/// Nesting depth at which Python's `json.loads` gives up with a
/// `RecursionError` (its default recursion limit).
const MAX_JSON_DEPTH: usize = 1000;

static DIFF_HEAD: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r"(?m)^(diff --git |--- \S.*\n\+\+\+ \S|@@ -\d+(,\d+)? \+\d+(,\d+)? @@)",
        false,
    )
});
static DIFF_LINE: LazyLock<Regex> = LazyLock::new(|| {
    py_regex(
        r"^([+\- @]|diff --git |index |new file|deleted file|similarity |rename |old mode|new mode|Binary files|\\ No newline|commit |Author:|Date:|$)",
        false,
        Anchor::Match,
    )
});
static FRONT: LazyLock<Regex> = LazyLock::new(|| {
    py_regex(
        r"(?s)\A\s*---[ \t]*\n(.*?)\n---[ \t]*(\n|\Z)",
        false,
        Anchor::Match,
    )
});
static FRONT_NAME: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^name\s*:\s*\S", false));
static FRONT_DESCRIPTION: LazyLock<Regex> = LazyLock::new(|| rx(r"(?m)^description\s*:", false));
static JSON_KEY: LazyLock<Regex> = LazyLock::new(|| rx(r#""(?:[^"\\\n]|\\.){1,80}"\s*:"#, false));
static JSON_CUT: LazyLock<Regex> = LazyLock::new(|| {
    py_regex(
        r#"[\[{\s]*("(?:[^"\\\n]|\\.)*"\s*:|\{\s*\})"#,
        false,
        Anchor::Match,
    )
});
static TOOL_KEY: LazyLock<Regex> =
    LazyLock::new(|| rx(r#""(inputSchema|input_schema|parameters)"\s*:"#, false));
static TOOL_HEAD: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r"(?m)^(?:\s*(?:#+\s*`?[\w.\-]+`?|[-*]?\s*\**(?:Tool|Tool name|Function)\**\s*:\s*`?[\w.\-]+`?))\s*$",
        true,
    )
});
static TOOL_ARGS: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r"(?m)^\s*\**(Arguments|Parameters|Args|Input schema)\**\s*:?\s*$",
        true,
    )
});
static TOOL_DESCRIPTION: LazyLock<Regex> =
    LazyLock::new(|| rx(r"description\s*:|\((required|optional)\)", true));
static HTML: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r"<!doctype html|<html[\s>]|<(div|span|body|head|script|table|p|a|ul|li|form|input|section|option|select|template|header|svg|nav|footer)[\s>]",
        true,
    )
});
/// `<name` and the character after it of `(?s)<([a-zA-Z][\w:.\-]*)[\s>].*</\1>\s*\Z`.
static XML_OPEN: LazyLock<Regex> =
    LazyLock::new(|| py_regex(r"<([a-zA-Z][\w:.\-]*)[\s>]", false, Anchor::Match));
static MD_TABLE_RULE: LazyLock<Regex> =
    LazyLock::new(|| py_regex(r"\s*\|[\s:|-]+\|\s*$", false, Anchor::Match));
static CODE_LINE: LazyLock<Regex> =
    LazyLock::new(|| rx(r"[;{}]\s*$|^\s*(#|//|def |import |from |return )", false));
static QUOTED: LazyLock<Regex> = LazyLock::new(|| rx(r#""[^"]*""#, false));

fn is_diff(t: &str) -> bool {
    if !DIFF_HEAD.is_match(t) {
        return false;
    }
    let (mut lines, mut diff) = (0usize, 0usize);
    for line in t.split('\n') {
        lines += 1;
        diff += usize::from(DIFF_LINE.is_match(line));
    }
    diff as f64 >= 0.7 * lines as f64
}

/// What Python's `json.loads` makes of a text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PyJson {
    /// A `dict` or a `list`.
    Container,
    /// A string, number, `true`, `false`, `null`, `NaN` or `Infinity`.
    Scalar,
    /// A `JSONDecodeError`.
    Invalid,
    /// A `RecursionError`: nested deeper than [`MAX_JSON_DEPTH`].
    TooDeep,
}

fn skip_ws(s: &[u8], mut i: usize) -> usize {
    while matches!(s.get(i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        i += 1;
    }
    i
}

/// The end of the string that opens at `s[i] == '"'`: strict, so control
/// characters are refused, and escapes are `\"\\/bfnrt` and `\uXXXX`.
fn json_string(s: &[u8], i: usize) -> Option<usize> {
    let mut j = i + 1;
    loop {
        match *s.get(j)? {
            b'"' => return Some(j + 1),
            0..=0x1f => return None,
            b'\\' => match *s.get(j + 1)? {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => j += 2,
                b'u' if s.get(j + 2..j + 6)?.iter().all(u8::is_ascii_hexdigit) => j += 6,
                _ => return None,
            },
            _ => j += 1,
        }
    }
}

/// The end of the scalar at `i`: a literal or a number as Python's scanner
/// reads it (`-?(0|[1-9]\d*)(\.\d+)?([eE][-+]?\d+)?`, ASCII digits).
fn json_scalar(s: &[u8], i: usize) -> Option<usize> {
    const LITERALS: [&[u8]; 6] = [
        b"null",
        b"true",
        b"false",
        b"NaN",
        b"Infinity",
        b"-Infinity",
    ];
    for literal in LITERALS {
        if s[i..].starts_with(literal) {
            return Some(i + literal.len());
        }
    }
    let digits = |mut j: usize| {
        while s.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
        j
    };
    let mut j = i + usize::from(s.get(i) == Some(&b'-'));
    j = match s.get(j)? {
        b'0' => j + 1,
        b'1'..=b'9' => digits(j + 1),
        _ => return None,
    };
    if s.get(j) == Some(&b'.') && s.get(j + 1).is_some_and(u8::is_ascii_digit) {
        j = digits(j + 2);
    }
    if matches!(s.get(j), Some(b'e' | b'E')) {
        let sign = usize::from(matches!(s.get(j + 1), Some(b'+' | b'-')));
        let end = digits(j + 1 + sign);
        if end > j + 1 + sign {
            j = end;
        }
    }
    Some(j)
}

/// The end of `"key" :` and the whitespace after it, at `s[i]`.
fn json_key(s: &[u8], i: usize) -> Option<usize> {
    if s.get(i) != Some(&b'"') {
        return None;
    }
    let j = skip_ws(s, json_string(s, i)?);
    (s.get(j) == Some(&b':')).then(|| skip_ws(s, j + 1))
}

/// `json.loads(text)` without building the value: whitespace is
/// `[ \t\n\r]`, nothing may follow the value, and containers nest at most
/// [`MAX_JSON_DEPTH`] deep. Iterative, so any input is safe.
fn py_json(text: &str) -> PyJson {
    let s = text.as_bytes();
    let mut stack: Vec<u8> = Vec::new();
    let mut i = skip_ws(s, 0);
    let container = matches!(s.get(i), Some(b'{' | b'['));
    'value: loop {
        match s.get(i) {
            Some(&open @ (b'{' | b'[')) => {
                if stack.len() == MAX_JSON_DEPTH {
                    return PyJson::TooDeep;
                }
                let close = if open == b'{' { b'}' } else { b']' };
                i = skip_ws(s, i + 1);
                if s.get(i) == Some(&close) {
                    i += 1;
                } else {
                    stack.push(open);
                    if open == b'{' {
                        match json_key(s, i) {
                            Some(next) => i = next,
                            None => return PyJson::Invalid,
                        }
                    }
                    continue 'value;
                }
            }
            Some(b'"') => match json_string(s, i) {
                Some(next) => i = next,
                None => return PyJson::Invalid,
            },
            Some(_) => match json_scalar(s, i) {
                Some(next) => i = next,
                None => return PyJson::Invalid,
            },
            None => return PyJson::Invalid,
        }
        // after a value: close containers or go on to the next item
        loop {
            i = skip_ws(s, i);
            let Some(&open) = stack.last() else {
                return match (i == s.len(), container) {
                    (false, _) => PyJson::Invalid,
                    (true, true) => PyJson::Container,
                    (true, false) => PyJson::Scalar,
                };
            };
            let close = if open == b'{' { b'}' } else { b']' };
            match s.get(i) {
                Some(b',') => {
                    i = skip_ws(s, i + 1);
                    if open == b'{' {
                        match json_key(s, i) {
                            Some(next) => i = next,
                            None => return PyJson::Invalid,
                        }
                    }
                    continue 'value;
                }
                Some(&c) if c == close => {
                    stack.pop();
                    i += 1;
                }
                _ => return PyJson::Invalid,
            }
        }
    }
}

/// `text_patterns._is_json`: one JSON object or array, JSON lines (the last
/// line may be cut), or cut-off JSON that is full of `"key":`.
fn is_json(t: &str) -> bool {
    let s = py_strip(t);
    if !(s.starts_with('{') || s.starts_with('[')) || char_len(s) < 2 {
        return false;
    }
    match py_json(s) {
        // it starts with `{` or `[`: parsed, it is a dict or a list
        PyJson::Container => return true,
        PyJson::Scalar | PyJson::TooDeep => return false,
        PyJson::Invalid => {}
    }
    let lines: Vec<&str> = s
        .split('\n')
        .filter(|line| !py_strip(line).is_empty())
        .take(20)
        .collect();
    let ok = lines
        .iter()
        .filter(|line| py_json(line) == PyJson::Container)
        .count();
    if ok >= 2 && ok + 1 >= lines.len() {
        return true;
    }
    JSON_CUT.is_match(s)
        && JSON_KEY.find_iter(s).count() as f64 >= (char_len(s) as f64 / 400.0).max(2.0)
}

/// `re.match(r"(?s)<([a-zA-Z][\w:.\-]*)[\s>].*</\1>\s*\Z", s)`: one element
/// from the start to the end.
fn is_xml_element(s: &str) -> bool {
    let Some(open) = XML_OPEN.captures(s) else {
        return false;
    };
    let rest = &s[open.get(0).map_or(0, |m| m.end())..];
    let name = open.get(1).map_or("", |m| m.as_str());
    rest.trim_end_matches(is_py_space)
        .strip_suffix('>')
        .and_then(|rest| rest.strip_suffix(name))
        .is_some_and(|rest| rest.ends_with("</"))
}

/// `text_patterns._is_csv`: a markdown table, or rows with the same number
/// of `,`, `;` or tab separated short cells that read as data, not prose.
fn is_csv(t: &str) -> bool {
    let lines: Vec<&str> = py_strip(t)
        .split('\n')
        .filter(|line| !py_strip(line).is_empty())
        .take(60)
        .collect();
    let len = lines.len() as f64;
    if lines.len() < 3 {
        return false;
    }
    let piped = lines
        .iter()
        .filter(|line| py_lstrip(line).starts_with('|'))
        .count();
    if piped as f64 >= 0.8 * len && lines[..3].iter().any(|line| MD_TABLE_RULE.is_match(line)) {
        return true;
    }
    if lines.iter().filter(|line| CODE_LINE.is_match(line)).count() as f64 > 0.1 * len {
        return false;
    }
    let body = if lines.len() > 3 {
        &lines[..lines.len() - 1]
    } else {
        &lines[..]
    };
    for separator in [',', ';', '\t'] {
        let fields: Vec<usize> = body
            .iter()
            .map(|line| QUOTED.replace_all(line, "").matches(separator).count() + 1)
            .collect();
        let frequency = |m: usize| fields.iter().filter(|&&n| n == m).count();
        // A tie for the mode can never reach 90 %, so any mode will do.
        let mode = fields
            .iter()
            .copied()
            .max_by_key(|&m| frequency(m))
            .unwrap_or_default();
        if mode >= 3 && frequency(mode) as f64 >= 0.9 * fields.len() as f64 && fields[0] == mode {
            let cells: Vec<&str> = body
                .iter()
                .flat_map(|line| line.split(separator))
                .map(py_strip)
                .collect();
            let mean =
                cells.iter().map(|cell| char_len(cell)).sum::<usize>() as f64 / cells.len() as f64;
            let prose = cells
                .iter()
                .filter(|cell| cell.ends_with(['.', '!', '?']) && cell.contains(' '))
                .count();
            if mean < 40.0 && (prose as f64) < 0.1 * cells.len() as f64 {
                return true;
            }
        }
    }
    false
}

/// `text_patterns.markers(text)` on the first 20,000 code points: `diff`,
/// `skill_file`, `tool_description`, `json`, `xml`, `csv`, in this order.
pub fn markers(text: &str) -> Vec<&'static str> {
    let t = prefix(text, MAXC);
    let mut out = Vec::new();
    if is_diff(t) {
        out.push("diff");
    }
    if let Some(front) = FRONT.captures(t).and_then(|c| c.get(1)) {
        if FRONT_NAME.is_match(front.as_str()) && FRONT_DESCRIPTION.is_match(front.as_str()) {
            out.push("skill_file");
        }
    }
    let json = is_json(t);
    if (json && TOOL_KEY.is_match(t) && t.contains("\"description\"") && t.contains("\"name\""))
        || (TOOL_ARGS.is_match(t) && TOOL_HEAD.is_match(t) && TOOL_DESCRIPTION.is_match(t))
    {
        out.push("tool_description");
    }
    if json {
        out.push("json");
    }
    let html = LazyCell::new(|| HTML.is_match(t));
    let s = py_lstrip(t);
    if (s.starts_with("<?xml") || is_xml_element(s)) && !*html {
        out.push("xml");
    }
    if out.is_empty() && !*html && is_csv(t) {
        out.push("csv");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_follows_python_json_loads() {
        for (text, want) in [
            (
                r#"{"a": [1, -2.5e3, true, null, NaN, -Infinity, "x\u00e9\n"]}"#,
                PyJson::Container,
            ),
            ("[]", PyJson::Container),
            (" \"text\" ", PyJson::Scalar),
            ("12", PyJson::Scalar),
            ("[1,]", PyJson::Invalid),
            (r#"{"a": 1,}"#, PyJson::Invalid),
            ("[01]", PyJson::Invalid),
            ("[1.]", PyJson::Invalid),
            ("[1e]", PyJson::Invalid),
            ("[\"a\tb\"]", PyJson::Invalid),
            (r#"["\x"]"#, PyJson::Invalid),
            ("{'a': 1}", PyJson::Invalid),
            ("[1] x", PyJson::Invalid),
            ("[1]\u{a0}", PyJson::Invalid),
            ("", PyJson::Invalid),
        ] {
            assert_eq!(py_json(text), want, "{text:?}");
        }
        let deep = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
        assert_eq!(py_json(&deep(MAX_JSON_DEPTH)), PyJson::Container);
        assert_eq!(py_json(&deep(MAX_JSON_DEPTH + 1)), PyJson::TooDeep);
        assert_eq!(py_json(&"[".repeat(100_000)), PyJson::TooDeep);
    }

    #[test]
    fn json_marker_takes_lines_and_cut_off_objects() {
        assert_eq!(markers(r#"{"id": 1, "ok": true}"#), ["json"]);
        assert_eq!(markers("{\"a\": 1}\n{\"a\": 2}\n{\"a\": 3"), ["json"]);
        assert_eq!(
            markers(r#"{"name": "x", "items": [{"id": 1, "label": "a"}, {"id""#),
            ["json"]
        );
        assert!(markers("{not json at all}").is_empty());
        assert!(markers(&format!("{}{}", "[".repeat(1001), "]".repeat(1001))).is_empty());
    }

    #[test]
    fn diff_marker_needs_a_header_and_mostly_diff_lines() {
        let diff = "diff --git a/x b/x\nindex 1..2 100644\n--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n-old\n+new\n same";
        assert_eq!(markers(diff), ["diff"]);
        assert!(
            markers("We changed:\n-old\n+new\nand much more prose here\nand here\nand here")
                .is_empty()
        );
    }

    #[test]
    fn skill_file_marker_reads_the_front_matter() {
        let skill = "---\nname: pdf\ndescription: Read PDFs\n---\n# PDF\nUse it.";
        assert_eq!(markers(skill), ["skill_file"]);
        assert!(markers("---\nname: pdf\n---\nbody").is_empty());
    }

    #[test]
    fn tool_description_marker_from_json_or_markdown() {
        let json = r#"{"name": "search", "description": "Search the web", "inputSchema": {"type": "object"}}"#;
        assert_eq!(markers(json), ["tool_description", "json"]);
        let markdown = "## `search`\nSearch the web.\nParameters:\n- query (required): the text";
        assert_eq!(markers(markdown), ["tool_description"]);
        assert!(markers("## Notes\nNo arguments here.").is_empty());
    }

    #[test]
    fn xml_marker_needs_one_element_and_no_html() {
        assert_eq!(markers("<?xml version=\"1.0\"?><a/>"), ["xml"]);
        assert_eq!(markers("  <note id=\"1\"><to>Ann</to></note>\n"), ["xml"]);
        assert!(markers("<note><to>Ann</to></notes>").is_empty());
        assert!(markers("<div class=\"x\">hi</div>").is_empty());
    }

    #[test]
    fn csv_marker_takes_data_rows_and_markdown_tables() {
        assert_eq!(
            markers("id,name,city\n1,Ann,Berlin\n2,Bob,Paris\n3,Cy,Rome"),
            ["csv"]
        );
        assert_eq!(markers("| a | b |\n| --- | --- |\n| 1 | 2 |"), ["csv"]);
        // Prose with commas is no table.
        assert!(markers("Hello, I am Ann, from Berlin. Nice.\nYes, sure, I see it now.\nOk, fine, thanks a lot.").is_empty());
        // Code is no table.
        assert!(markers("a, b, c;\nd, e, f;\ng, h, i;").is_empty());
    }
}
