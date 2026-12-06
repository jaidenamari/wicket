use regex::Regex;

/// Normalize a repo-relative path strictly, returning `None` on empty, NUL, backslash,
/// absolute `/` prefix, `.` or `..` traversal segments, or trailing slash.
pub fn normalize_repo_path(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return None;
    }
    let trimmed = raw.strip_prefix("./").unwrap_or(raw);
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.ends_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    Some(parts.join("/"))
}

fn segment_glob_to_regex_source(seg: &str) -> String {
    let mut out = String::new();
    for ch in seg.chars() {
        match ch {
            '*' => out.push_str("[^/]*"),
            '?' => out.push_str("[^/]"),
            '.' | '+' | '(' | ')' | '[' | ']' | '{' | '}' | '^' | '$' | '|' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Match a normalized repo-relative path against a policy glob pattern (`*`, `?`, `**`).
/// Uses Rust's linear-time `regex` engine (immune to catastrophic backtracking).
pub fn match_glob(norm_path: &str, pattern: &str) -> bool {
    let pat = pattern.trim_matches('/');
    if pat.is_empty() {
        return false;
    }
    let mut segs: Vec<&str> = Vec::new();
    for s in pat.split('/') {
        if s == "**" && segs.last() == Some(&"**") {
            continue;
        }
        segs.push(s);
    }
    let mut rx = String::from("^");
    let mut i = 0;
    while i < segs.len() {
        let seg = segs[i];
        if seg == "**" {
            if i + 1 == segs.len() {
                if i == 0 {
                    rx.push_str(".*");
                } else {
                    rx.push_str("(?:/.*)?");
                }
                i += 1;
                continue;
            } else {
                if i > 0 {
                    rx.push('/');
                }
                rx.push_str("(?:.+/)?");
                i += 1;
                rx.push_str(&segment_glob_to_regex_source(segs[i]));
                i += 1;
                continue;
            }
        }
        if i > 0 {
            rx.push('/');
        }
        rx.push_str(&segment_glob_to_regex_source(seg));
        i += 1;
    }
    rx.push('$');

    Regex::new(&rx)
        .map(|re| re.is_match(norm_path))
        .unwrap_or(false)
}

/// Match a normalized repo-relative path against a GitHub `CODEOWNERS` pattern:
/// - `*` matches every file.
/// - Leading `/` anchors to repository root (`/src/auth` matches `src/auth` and `src/auth/**`).
/// - Trailing `/` matches a directory and everything underneath (`billing/` -> `**/billing/**` or `/billing/` -> `billing/**`).
/// - Pattern with no `/` (other than optional trailing `/`) matches anywhere in the tree (`*.sql`, `Makefile`).
/// - Pattern containing a non-trailing `/` (e.g. `src/billing/*.rs`) is anchored to repository root per GitHub/gitignore rules!
pub fn match_codeowners_pattern(norm_path: &str, raw_pattern: &str) -> bool {
    let pat = raw_pattern.trim();
    if pat.is_empty() || pat.starts_with('#') || pat.starts_with('!') {
        return false;
    }
    if pat == "*" {
        return true;
    }

    let anchored = pat.starts_with('/');
    let dir_only = pat.ends_with('/');
    let core = pat.trim_matches('/');
    if core.is_empty() {
        return true;
    }

    let has_internal_slash = core.contains('/');

    if anchored || has_internal_slash {
        if dir_only {
            match_glob(norm_path, &format!("{core}/**"))
        } else {
            // In GitHub CODEOWNERS a pattern whose last segment is literal (`/docs`, `src/auth`, `**/logs`)
            // matches that path and its whole subtree; a wildcard in the last segment (`docs/*`, `/docs/*.md`)
            // matches only what the glob itself names, so `docs/*` does not own `docs/build-app/troubleshooting.md`.
            let last_segment = core.rsplit('/').next().unwrap_or(core);
            let literal_tail = !last_segment.contains('*') && !last_segment.contains('?');
            if !core.contains('*') && !core.contains('?') {
                norm_path == core || norm_path.starts_with(&format!("{core}/"))
            } else {
                match_glob(norm_path, core)
                    || (literal_tail && match_glob(norm_path, &format!("{core}/**")))
            }
        }
    } else if dir_only {
        // Unanchored directory pattern `migrations/` matches `migrations/**` and `**/migrations/**`
        match_glob(norm_path, &format!("{core}/**"))
            || match_glob(norm_path, &format!("**/{core}/**"))
    } else if !core.contains('*') && !core.contains('?') {
        // Bare name like `Makefile` or `auth`: matches exact segment anywhere or subtree
        norm_path == core
            || norm_path.ends_with(&format!("/{core}"))
            || norm_path.starts_with(&format!("{core}/"))
            || norm_path.contains(&format!("/{core}/"))
    } else {
        // Unanchored wildcard like `*.rs` matches at root or any subdirectory
        match_glob(norm_path, core) || match_glob(norm_path, &format!("**/{core}"))
    }
}
