use crate::glob::match_codeowners_pattern;
use crate::types::{CodeownersBook, CodeownersEntry, RequiredPool, ReviewersConfig};
use std::collections::BTreeSet;

impl CodeownersBook {
    pub fn parse(content: &str) -> Self {
        parse_codeowners(None, content)
    }
}

/// Parse a GitHub `CODEOWNERS` file into ordered pattern -> owner-token rules.
/// Blank lines and `#` comments are skipped; unsupported syntax (`!negation`, `[charclass]`, `\` escapes)
/// is recorded in `syntax_errors` so resolution fails closed rather than silently ignoring rules!
pub fn parse_codeowners(source_path: Option<String>, content: &str) -> CodeownersBook {
    let mut entries = Vec::new();
    let mut syntax_errors = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if raw_line.contains('\\') {
            syntax_errors.push(format!(
                "UNSUPPORTED_CODEOWNERS_SYNTAX:line_{line_no}_backslash"
            ));
            continue;
        }
        let uncommented = match line.find(" #") {
            Some(pos) => &line[..pos],
            None => line,
        };
        let mut tokens = uncommented.split_whitespace();
        let Some(pattern) = tokens.next() else {
            continue;
        };
        if pattern.starts_with('!') {
            syntax_errors.push(format!(
                "UNSUPPORTED_CODEOWNERS_SYNTAX:line_{line_no}_negation"
            ));
            continue;
        }
        if pattern.contains('[')
            || pattern.contains(']')
            || pattern.contains('{')
            || pattern.contains('}')
        {
            syntax_errors.push(format!(
                "UNSUPPORTED_CODEOWNERS_SYNTAX:line_{line_no}_brackets"
            ));
            continue;
        }
        let owners: Vec<String> = tokens.map(|t| t.to_string()).collect();
        entries.push(CodeownersEntry {
            pattern: pattern.to_string(),
            owners,
        });
    }
    CodeownersBook {
        source_path,
        entries,
        syntax_errors,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathOwnerResolution {
    /// No rule in `CODEOWNERS` matched this path (or the last matching rule had zero owners, clearing ownership).
    Unmatched,
    /// Matched a `CODEOWNERS` rule and resolved cleanly to GitHub user logins.
    Matched(BTreeSet<String>),
    /// Matched a `CODEOWNERS` rule containing an unmapped `@org/team` or email address — fail closed!
    Unsatisfiable(String),
}

/// Resolve the effective `CODEOWNERS` owner logins for a single normalized path using GitHub's
/// **last-matching-rule-wins** precedence:
/// - `@username` -> `username`
/// - `@org/team` -> expanded via `reviewers.teams`; if absent or empty, returns `Unsatisfiable("UNRESOLVED_CODEOWNERS_TEAM:...")`!
/// - `user@domain` -> returns `Unsatisfiable("UNSUPPORTED_CODEOWNERS_EMAIL:...")`!
pub fn resolve_codeowners_for_path(
    norm_path: &str,
    book: &CodeownersBook,
    reviewers: &ReviewersConfig,
) -> PathOwnerResolution {
    if let Some(first_err) = book.syntax_errors.first() {
        return PathOwnerResolution::Unsatisfiable(first_err.clone());
    }
    let mut last_match: Option<&CodeownersEntry> = None;
    for entry in &book.entries {
        if match_codeowners_pattern(norm_path, &entry.pattern) {
            last_match = Some(entry);
        }
    }

    let Some(matched) = last_match else {
        return PathOwnerResolution::Unmatched;
    };

    if matched.owners.is_empty() {
        // In GitHub CODEOWNERS, a pattern with zero owners explicitly unsets prior ownership -> Unmatched!
        return PathOwnerResolution::Unmatched;
    }

    let mut users = BTreeSet::new();
    for raw_owner in &matched.owners {
        if let Some(stripped) = raw_owner.strip_prefix('@') {
            if stripped.contains('/') {
                // `@org/team` token — must be explicitly mapped in `[reviewers.teams]`
                let key_with_at = format!("@{stripped}");
                let mapped = reviewers
                    .teams
                    .get(&key_with_at)
                    .or_else(|| reviewers.teams.get(stripped));
                match mapped {
                    Some(members) if !members.is_empty() => {
                        for m in members {
                            let login = m.trim().trim_start_matches('@');
                            if !login.is_empty() {
                                users.insert(login.to_string());
                            }
                        }
                    }
                    _ => {
                        return PathOwnerResolution::Unsatisfiable(format!(
                            "UNRESOLVED_CODEOWNERS_TEAM:@{stripped}"
                        ));
                    }
                }
            } else if !stripped.is_empty() {
                users.insert(stripped.to_string());
            }
        } else if raw_owner.contains('@') {
            return PathOwnerResolution::Unsatisfiable(format!(
                "UNSUPPORTED_CODEOWNERS_EMAIL:{raw_owner}"
            ));
        } else {
            return PathOwnerResolution::Unsatisfiable(format!(
                "INVALID_CODEOWNERS_TOKEN:{raw_owner}"
            ));
        }
    }

    if users.is_empty() {
        PathOwnerResolution::Unmatched
    } else {
        PathOwnerResolution::Matched(users)
    }
}

pub fn make_satisfiable_pool<I: IntoIterator<Item = String>>(members: I) -> RequiredPool {
    let set: BTreeSet<String> = members
        .into_iter()
        .map(|s| s.trim().trim_start_matches('@').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if set.is_empty() {
        RequiredPool {
            members: BTreeSet::new(),
            unsatisfiable_reason: Some("NO_CONFIGURED_REVIEWERS".to_string()),
        }
    } else {
        RequiredPool {
            members: set,
            unsatisfiable_reason: None,
        }
    }
}

pub fn make_unsatisfiable_pool(reason: String) -> RequiredPool {
    RequiredPool {
        members: BTreeSet::new(),
        unsatisfiable_reason: Some(reason),
    }
}
