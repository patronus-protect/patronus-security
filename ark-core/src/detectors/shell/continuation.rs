// SPDX-License-Identifier: MIT OR Apache-2.0
//! Commands wrapped over several lines with a trailing `\`.

use std::borrow::Cow;

/// Joins a line that ends in ` \` with the next one, as a POSIX shell does, so a wrapped command is judged like the
/// same command on one line. Lines stay apart where joining could hide a command: after a `#`, whose comment ends at
/// the newline whatever precedes it, and from the first `<<` on, as a here-document's end marker needs its own line.
pub fn join_continued_lines(text: &str) -> Cow<'_, str> {
    if !text.contains(" \\\n") && !text.contains("\t\\\n") {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let (mut continued, mut comment, mut heredoc) = (false, false, false);
    for line in text.split_inclusive('\n') {
        let line = if continued {
            line.trim_start_matches([' ', '\t'])
        } else {
            line
        };
        comment |= line.contains('#');
        heredoc |= line.contains("<<");
        let body = line.strip_suffix("\\\n").filter(|body| {
            !comment && !heredoc && (body.ends_with([' ', '\t']) || continued && body.is_empty())
        });
        out.push_str(body.unwrap_or(line));
        continued = body.is_some();
        comment &= continued;
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_commands_become_one_line() {
        for (text, joined) in [
            ("wget -q \\\n  -O a \\\n\tURL\nls", "wget -q -O a URL\nls"),
            ("ls \\\n \\\n -l # all\nid", "ls -l # all\nid"),
            ("ls \\\n", "ls "),
            (
                "rm \\\n a\ncat <<EOF\nx \\\nEOF\nid",
                "rm a\ncat <<EOF\nx \\\nEOF\nid",
            ),
        ] {
            assert_eq!(join_continued_lines(text), joined);
        }
    }

    #[test]
    fn lines_stay_apart_where_joining_could_hide_a_command() {
        for text in [
            "# note \\\nrm -rf /",
            "cat <<'EOF'\nx \\\nEOF\nrm -rf /",
            "echo a\\\\\nrm -rf /",
            "ls \\ \nrm -rf /",
            "ls \\\r\nrm -rf /",
        ] {
            assert_eq!(join_continued_lines(text), text);
        }
        let comment = join_continued_lines("ls \\\n # note \\\nrm -rf /");
        assert_eq!(comment, "ls # note \\\nrm -rf /");
    }
}
