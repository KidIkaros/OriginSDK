// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.0
//! SDK regression test — structural constant-time check for the NTRU Prime
//! confirmation path.
//!
//! This is an SDK regression test for the confirmation-path comparison. It reads
//! the source at compile time, extracts `decapsulate`, and rejects:
//!
//! - `==`/`!=` on a line that mentions `confirm`, `confirm_new`, or an alias
//!   assigned from either;
//! - `if`/`match`/`while` over those names;
//! - passing those names to any function other than `ct_eq` / `len` /
//!   `is_empty` / `copy_from_slice`;
//! - deleting the exact `ct_eq(confirm, &confirm_new)` call.
//!
//! It is still a source-shape check, not a general constant-time analysis: a
//! comparison hidden behind a function that receives a copy under another name
//! can evade it. It catches the recorded D8 shape plus the obvious aliases and
//! helper wrappers.

const SRC: &str = include_str!("../src/pqc/ntru_prime/mod.rs");
const HEADER: &str = "pub fn decapsulate";

/// Remove `//` and `/* ... */` comments so commented-out code cannot trip
/// (or satisfy) the gate.
fn strip_comments(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut block_depth = 0usize;
    while let Some(c) = chars.next() {
        if block_depth > 0 {
            if c == '*' && chars.peek() == Some(&'/') {
                chars.next();
                block_depth -= 1;
            }
        } else if c == '/' {
            match chars.peek() {
                Some('/') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if c == '\n' {
                            out.push('\n');
                            break;
                        }
                    }
                }
                Some('*') => {
                    chars.next();
                    block_depth += 1;
                }
                _ => out.push(c),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Whole-identifier search: `confirm` must not match `confirm_new` or
/// `hash_confirm`.
fn has_ident(hay: &str, ident: &str) -> bool {
    let bytes = hay.as_bytes();
    for (i, _) in hay.match_indices(ident) {
        let before_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
        let after = i + ident.len();
        let after_ok = after >= bytes.len() || !is_ident_byte(bytes[after]);
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

/// Body of the first function whose header contains `header`, with the braces
/// removed. Comments must already be stripped.
fn function_body<'a>(src: &'a str, header: &str) -> Option<(&'a str, usize)> {
    let start = src.find(header)?;
    let line = src[..start].lines().count() + 1;
    let open = src[start..].find('{')? + start;
    let bytes = src.as_bytes();
    let mut depth = 1usize;
    let mut i = open + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some((&src[open + 1..i], line));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The expression side of a `let` binding, or the whole trimmed line.
fn rhs_of(line: &str) -> &str {
    let l = line.trim();
    if let Some(rest) = l
        .strip_prefix("let mut ")
        .or_else(|| l.strip_prefix("let "))
    {
        if let Some((_, rhs)) = rest.split_once('=') {
            return rhs;
        }
    }
    l
}

/// Start with the two confirmation names; add locals assigned from them.
fn collect_tainted(body: &str) -> Vec<String> {
    let mut names = vec!["confirm".to_string(), "confirm_new".to_string()];
    loop {
        let mut changed = false;
        for line in body.lines() {
            let l = line.trim();
            let Some(rest) = l
                .strip_prefix("let mut ")
                .or_else(|| l.strip_prefix("let "))
            else {
                continue;
            };
            let Some((name, rhs)) = rest.split_once('=') else {
                continue;
            };
            let name = name.trim();
            if name.is_empty()
                || !name.bytes().all(is_ident_byte)
                || names.iter().any(|n| n == name)
            {
                continue;
            }
            if names.iter().any(|n| has_ident(rhs, n)) {
                names.push(name.to_string());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    names
}

/// The identifier immediately before the `(` that precedes `pos`, if any.
fn callee_before(rhs: &str, pos: usize) -> Option<&str> {
    let open = rhs[..pos].rfind('(')?;
    let head = &rhs[..open];
    let end = head.len();
    let start = head
        .bytes()
        .rposition(|b| !is_ident_byte(b))
        .map(|i| i + 1)
        .unwrap_or(0);
    if start == end {
        None
    } else {
        Some(&head[start..end])
    }
}

const ALLOWED_CALLS: [&str; 4] = ["ct_eq", "len", "is_empty", "copy_from_slice"];

#[test]
fn confirmation_compare_is_constant_time() {
    let src = strip_comments(SRC);
    let Some((body, start_line)) = function_body(&src, HEADER) else {
        panic!("D8 gate is stale: `{HEADER}` not found in src/pqc/ntru_prime/mod.rs");
    };
    let tainted = collect_tainted(body);

    let mut sites = 0usize;
    for (i, line) in body.lines().enumerate() {
        let rhs = rhs_of(line);
        let touched: Vec<&String> = tainted.iter().filter(|n| has_ident(rhs, n)).collect();
        if touched.is_empty() {
            continue;
        }
        if rhs.contains("confirm_new") {
            sites += 1;
        }
        let trimmed = line.trim();
        let line_no = SRC
            .lines()
            .position(|l| l.trim() == trimmed)
            .map(|p| p + 1)
            .unwrap_or(start_line + i + 1);

        if rhs.contains("==") || rhs.contains("!=") {
            panic!(
                "D8 gate: non-constant-time comparison on the confirmation path \
                 (line {line_no}): {trimmed}"
            );
        }
        if trimmed.starts_with("if ")
            || trimmed.starts_with("while ")
            || trimmed.starts_with("match ")
            || trimmed.contains(" else if ")
        {
            panic!("D8 gate: branch over confirmation data (line {line_no}): {trimmed}");
        }
        for name in &touched {
            for (pos, _) in rhs.match_indices(name.as_str()) {
                if let Some(callee) = callee_before(rhs, pos) {
                    if !ALLOWED_CALLS.contains(&callee) {
                        panic!(
                            "D8 gate: confirmation data passed to `{callee}` on line \
                             {line_no} (only ct_eq/len/is_empty/copy_from_slice allowed): {trimmed}"
                        );
                    }
                }
            }
        }
    }

    assert!(
        sites > 0,
        "D8 gate is stale: no `confirm_new` use found inside `{HEADER}`"
    );
    assert!(
        body.contains("ct_eq(confirm, &confirm_new)"),
        "D8 gate: the confirmation path no longer calls ConstantTimeEq::ct_eq"
    );
}
