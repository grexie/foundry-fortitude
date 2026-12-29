//! Deterministic Forlica (`.for`) source formatter integrated into `forge fmt`.

use std::path::Path;

/// Returns `true` if `path` has a `.for` extension.
pub fn is_forlica_file(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("for"))
}

/// Formats Forlica (`.for`) source code deterministically while preserving comments, strings,
/// `circuit { ... }` blocks, `shielded` declarations, and inline `assembly { ... }` blocks.
pub fn format_forlica_source(source: &str, tab_width: usize) -> String {
    let indent_unit = " ".repeat(tab_width.max(1));
    let mut out = String::with_capacity(source.len());
    let mut indent: usize = 0;
    let mut prev_blank = false;
    let mut in_block_comment = false;

    for raw_line in source.lines() {
        let trimmed = raw_line.trim();

        if trimmed.is_empty() {
            if !out.is_empty() && !prev_blank {
                out.push('\n');
                prev_blank = true;
            }
            continue;
        }
        prev_blank = false;

        if in_block_comment {
            if let Some(end_idx) = trimmed.find("*/") {
                let remainder = &trimmed[end_idx + 2..];
                let (rem_leading_closes, net_delta, reopens_block_comment) =
                    scan_brace_delta(remainder);
                // If the line starts immediately with `*/` followed by closing braces (e.g. `*/ }`),
                // dedent the line cleanly; otherwise keep block-comment alignment.
                let line_indent = if end_idx == 0 && rem_leading_closes > 0 {
                    indent.saturating_sub(rem_leading_closes)
                } else {
                    indent
                };
                for _ in 0..line_indent {
                    out.push_str(&indent_unit);
                }
                if trimmed.starts_with('*') && !trimmed.starts_with("*/") {
                    out.push(' ');
                }
                out.push_str(trimmed);
                out.push('\n');

                let adjusted = (indent as isize) + net_delta;
                indent = adjusted.max(0) as usize;
                in_block_comment = reopens_block_comment;
            } else {
                for _ in 0..indent {
                    out.push_str(&indent_unit);
                }
                if trimmed.starts_with('*') {
                    out.push(' ');
                }
                out.push_str(trimmed);
                out.push('\n');
            }
            continue;
        }

        // Compute leading closings on this line (outside strings/comments).
        let (leading_closes, net_delta, starts_block_comment) = scan_brace_delta(trimmed);
        let line_indent = indent.saturating_sub(leading_closes);
        for _ in 0..line_indent {
            out.push_str(&indent_unit);
        }
        out.push_str(trimmed);
        out.push('\n');

        let adjusted = (indent as isize) + net_delta;
        indent = adjusted.max(0) as usize;
        if starts_block_comment {
            in_block_comment = true;
        }
    }

    // Ensure single trailing newline without excess blank lines at EOF.
    while out.ends_with("\n\n") {
        out.pop();
    }
    out
}

fn scan_brace_delta(line: &str) -> (usize, isize, bool) {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut leading_closes = 0usize;
    let mut seen_non_close = false;
    let mut delta = 0isize;
    let mut in_string: Option<u8> = None;
    let mut opens_block_comment = false;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_string {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                in_string = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_string = Some(b);
            seen_non_close = true;
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            break;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                opens_block_comment = true;
                break;
            }
            continue;
        }
        match b {
            b'}' => {
                if !seen_non_close {
                    leading_closes += 1;
                }
                delta -= 1;
            }
            b'{' => {
                seen_non_close = true;
                delta += 1;
            }
            b' ' | b'\t' => {}
            _ => {
                seen_non_close = true;
            }
        }
        i += 1;
    }

    (leading_closes, delta, opens_block_comment)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_forlica_contract_cleanly() {
        let ugly = "pragma forlica ^0.8.4;\n\n\ncontract Counter {\n  uint256 public count;\nfunction increment() external {\ncount += 1;\n}\n}\n";
        let formatted = format_forlica_source(ugly, 4);
        assert_eq!(
            formatted,
            "pragma forlica ^0.8.4;\n\ncontract Counter {\n    uint256 public count;\n    function increment() external {\n        count += 1;\n    }\n}\n"
        );
    }

    #[test]
    fn formats_braces_following_block_comment_close_on_same_line() {
        let src = "contract C {\n/*\ncomment\n*/ function f() external {\nuint256 x = 1;\n}\nfunction g() external {\n/* close\n*/ }\nfunction h() external {}\n}\n";
        let formatted = format_forlica_source(src, 4);
        assert_eq!(
            formatted,
            "contract C {\n    /*\n    comment\n    */ function f() external {\n        uint256 x = 1;\n    }\n    function g() external {\n        /* close\n    */ }\n    function h() external {}\n}\n"
        );
    }

    #[test]
    fn tracks_block_comment_reopened_on_closing_line() {
        let src = "contract C {\n/* a\n*/ /* b\nstill comment { not a brace\n*/ function ok() external {\nreturn;\n}\n}\n";
        let formatted = format_forlica_source(src, 4);
        assert_eq!(
            formatted,
            "contract C {\n    /* a\n    */ /* b\n    still comment { not a brace\n    */ function ok() external {\n        return;\n    }\n}\n"
        );
    }
}
