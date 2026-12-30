//! Python-compatible text helpers: `str.splitlines`, `str.split`/`strip`,
//! character-counted truncation, `repr(str)` and `OSError` wording.

use std::io::Error as IoError;

/// Python `str.isspace`-compatible whitespace test.
pub fn is_py_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

/// Python `str.strip()` (no arguments).
pub fn py_strip(text: &str) -> &str {
    text.trim_matches(is_py_space)
}

/// Python `" ".join(text.split())`.
pub fn collapse_whitespace(text: &str) -> String {
    let mut out = String::new();
    let mut first = true;
    for part in text.split(is_py_space).filter(|p| !p.is_empty()) {
        if !first {
            out.push(' ');
        }
        first = false;
        out.push_str(part);
    }
    out
}

/// Python `str.splitlines()` (no keepends): splits on `\n`, `\r`, `\r\n`,
/// `\v`, `\f`, `\x1c`–`\x1e`, `\x85`, `\u2028`, `\u2029`. No trailing empty line.
pub fn splitlines(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut iter = text.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        let is_break = matches!(
            ch,
            '\n' | '\r'
                | '\u{b}'
                | '\u{c}'
                | '\u{1c}'
                | '\u{1d}'
                | '\u{1e}'
                | '\u{85}'
                | '\u{2028}'
                | '\u{2029}'
        );
        if is_break {
            out.push(&text[start..idx]);
            let next_start = if ch == '\r' {
                if let Some(&(nidx, '\n')) = iter.peek() {
                    iter.next();
                    nidx + 1
                } else {
                    idx + 1
                }
            } else {
                idx + ch.len_utf8()
            };
            start = next_start;
        }
    }
    if start < text.len() {
        out.push(&text[start..]);
    }
    out
}

/// Python `len(str)` — counts Unicode code points.
pub fn char_len(text: &str) -> usize {
    text.chars().count()
}

/// Take at most `n` code points from the start of `text`.
pub fn take_chars(text: &str, n: usize) -> String {
    text.chars().take(n).collect()
}

/// Take at most `n` code points from the end of `text`.
pub fn take_last_chars(text: &str, n: usize) -> String {
    let total = char_len(text);
    text.chars().skip(total.saturating_sub(n)).collect()
}

/// The `_snippet` helper: collapse whitespace, clip to `limit` code points
/// replacing the last character with `…` when clipped.
pub fn snippet(text: &str, limit: usize) -> String {
    let collapsed = collapse_whitespace(text);
    if char_len(&collapsed) <= limit {
        return collapsed;
    }
    let kept = take_chars(&collapsed, limit.saturating_sub(1));
    format!("{}…", kept)
}

/// Python `repr(str)` for simple printable strings (quotes, backslashes and
/// control characters escaped; non-ASCII kept as-is like Python 3 does).
pub fn py_repr_str(s: &str) -> String {
    let quote = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

/// `strerror(3)` text for the errno values that can surface in normal use.
pub fn strerror(code: i32) -> String {
    match code {
        1 => "Operation not permitted",
        2 => "No such file or directory",
        9 => "Bad file descriptor",
        13 => "Permission denied",
        17 => "File exists",
        20 => "Not a directory",
        21 => "Is a directory",
        22 => "Invalid argument",
        28 => "No space left on device",
        30 => "Read-only file system",
        36 => "File name too long",
        _ => "Unknown error",
    }
    .to_string()
}

/// Python `str(OSError)` wording: `[Errno 2] No such file or directory: '/p'`.
pub fn os_error_str(err: &IoError, filename: Option<&str>) -> String {
    match (err.raw_os_error(), filename) {
        (Some(code), Some(name)) => {
            format!("[Errno {}] {}: {}", code, strerror(code), py_repr_str(name))
        }
        (Some(code), None) => format!("[Errno {}] {}", code, strerror(code)),
        (None, Some(name)) => format!("{}: {}", err, py_repr_str(name)),
        (None, None) => err.to_string(),
    }
}

/// Python `strerror` only (used by changelog-from-git's `--output` error).
pub fn strerror_only(err: &IoError) -> String {
    match err.raw_os_error() {
        Some(code) => strerror(code),
        None => err.to_string(),
    }
}

/// Minimal Python `pathlib.Path` string normalisation: collapse `//`, drop
/// `.` segments, strip trailing slash (keeps leading `/` and `..` segments).
pub fn normalize_path_str(raw: &str) -> String {
    if raw.is_empty() {
        return ".".to_string();
    }
    let absolute = raw.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in raw.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        parts.push(part);
    }
    if absolute {
        format!("/{}", parts.join("/"))
    } else if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitlines_matches_python() {
        assert_eq!(splitlines(""), Vec::<&str>::new());
        assert_eq!(splitlines("a\nb\n"), vec!["a", "b"]);
        assert_eq!(splitlines("a\nb"), vec!["a", "b"]);
        assert_eq!(splitlines("a\r\nb\rc"), vec!["a", "b", "c"]);
        assert_eq!(splitlines("a\n\nb"), vec!["a", "", "b"]);
        assert_eq!(splitlines("\n"), vec![""]);
        assert_eq!(splitlines("a\u{2028}b\u{85}c"), vec!["a", "b", "c"]);
    }

    #[test]
    fn snippet_clips_on_code_points() {
        assert_eq!(snippet("  a   b  ", 140), "a b");
        let long = "x".repeat(200);
        let out = snippet(&long, 140);
        assert_eq!(out.chars().count(), 140);
        assert!(out.ends_with('…'));
        assert_eq!(snippet("가나다라마", 4), "가나다…");
    }

    #[test]
    fn whitespace_collapse_handles_unicode() {
        assert_eq!(collapse_whitespace(" a\t b\u{a0}c\n"), "a b c");
        assert_eq!(py_strip("  hi \n"), "hi");
    }

    #[test]
    fn repr_matches_python_quoting() {
        assert_eq!(py_repr_str("--stat"), "'--stat'");
        assert_eq!(py_repr_str("it's"), "\"it's\"");
        assert_eq!(py_repr_str("a\nb"), "'a\\nb'");
    }

    #[test]
    fn os_error_wording() {
        let err = IoError::from_raw_os_error(2);
        assert_eq!(
            os_error_str(&err, Some("/nope/out.txt")),
            "[Errno 2] No such file or directory: '/nope/out.txt'"
        );
        assert_eq!(
            strerror_only(&IoError::from_raw_os_error(21)),
            "Is a directory"
        );
    }

    #[test]
    fn path_normalisation() {
        assert_eq!(normalize_path_str("src/"), "src");
        assert_eq!(normalize_path_str("./a//b/./c"), "a/b/c");
        assert_eq!(normalize_path_str("."), ".");
        assert_eq!(normalize_path_str("/a/b/"), "/a/b");
        assert_eq!(normalize_path_str("/"), "/");
        assert_eq!(normalize_path_str("a/../b"), "a/../b");
    }
}
