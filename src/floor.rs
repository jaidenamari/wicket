use crate::glob::{match_glob, normalize_repo_path};
use crate::types::{
    DiffFile, DiffManifest, DiffStatus, FloorResult, GuardResult, LineTriggerTarget,
    LowAllowlistRule, PolicySet, Tier,
};
use regex::Regex;
use std::collections::BTreeSet;

/// Monotone per-line CSS property allowlist check:
/// - Rejects `\` escapes (`\75 rl(...)`) and multi-line split `/*` or `*/` comments.
/// - Allows blank lines, complete single-line `/* ... */` comments, `}`, selector `{` headers, and `@media (...) {`.
/// - Requires every declaration on the line to parse cleanly as `prop: value;` where `prop` is in `allowed_props`
///   and `value` contains no `{`, `}`, `url(`, or `expression(`.
pub fn is_allowed_low_css_line(line: &str, allowed_props: &BTreeSet<String>) -> bool {
    if line.contains('\\') {
        return false;
    }

    // Strip complete single-line `/* ... */` comments, failing closed if any `/*` or `*/` remains!
    let mut stripped = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(start) = rest.find("/*") {
        stripped.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("*/") else {
            return false;
        };
        stripped.push(' ');
        rest = &after_open[end + 2..];
    }
    stripped.push_str(rest);
    if stripped.contains("/*") || stripped.contains("*/") {
        return false;
    }

    let trimmed = stripped.trim();
    if trimmed.is_empty() || trimmed == "}" {
        return true;
    }

    if trimmed.contains('@') {
        return false;
    }
    let bad_fn_re = Regex::new(r"(?i)\b(url|expression|image-set)\s*\(").expect("static regex");
    if bad_fn_re.is_match(trimmed) {
        return false;
    }

    let selector_re = Regex::new(r#"^[a-zA-Z0-9_.\-#\s>+~,:\[\]="'()]+\{$"#).expect("static regex");
    if selector_re.is_match(trimmed)
        && !trimmed.contains(';')
        && !trimmed.contains('}')
        && trimmed.matches('{').count() == 1
    {
        return true;
    }

    let check_prop_and_val = |prop: &str, val: &str| -> bool {
        let clean_val = val.trim();
        if clean_val.is_empty()
            || clean_val
                .chars()
                .any(|c| matches!(c, '{' | '}' | '<' | '>' | '\\' | ';'))
        {
            return false;
        }
        if prop.starts_with("--") {
            let custom_re = Regex::new(r"^--[a-zA-Z0-9-]+$").expect("static regex");
            return custom_re.is_match(prop);
        }
        allowed_props.contains(&prop.to_ascii_lowercase())
    };

    let decl_re =
        Regex::new(r"^(--[a-zA-Z0-9-]+|[a-zA-Z-]+)\s*:\s*([^;{}]+);$").expect("static regex");
    if let Some(cap) = decl_re.captures(trimmed) {
        return check_prop_and_val(&cap[1], &cap[2]);
    }

    let inline_rule_re = Regex::new(
        r#"^[a-zA-Z0-9_.\-#\s>+~,:\[\]="'()]+\{\s*(--[a-zA-Z0-9-]+|[a-zA-Z-]+)\s*:\s*([^;{}]+);\s*\}$"#,
    )
    .expect("static regex");
    if let Some(cap) = inline_rule_re.captures(trimmed) {
        return check_prop_and_val(&cap[1], &cap[2]);
    }

    false
}

fn file_satisfies_low_rule(file: &DiffFile, rule: &LowAllowlistRule) -> bool {
    for pat in &rule.forbid_added_patterns {
        let Ok(re) = Regex::new(pat) else {
            return false;
        };
        if file.added_lines.iter().any(|line| re.is_match(line)) {
            return false;
        }
    }

    if !rule.allowed_css_properties.is_empty() {
        let allowed_set: BTreeSet<String> = rule
            .allowed_css_properties
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .collect();
        if !file
            .added_lines
            .iter()
            .all(|line| is_allowed_low_css_line(line, &allowed_set))
        {
            return false;
        }
    }

    true
}

/// Evaluate Deterministic Floor (`base_tier = max(author_tier, guard_tier, floor_tier)`):
/// - Closed `Low` allowlist (every touched path must match >=1 `low_allowlist` rule and satisfy ALL matching rules
///   for order-invariance, only `Added`/`Modified` regular files, and total changed lines <= `low_max_lines`).
/// - `High` path patterns (checked on both `old_path` and `new_path`), `High` line triggers, and `> medium_max_lines` size cap.
pub fn evaluate_floor(
    manifest: &DiffManifest,
    guard: &GuardResult,
    policy: &PolicySet,
) -> FloorResult {
    let mut floor_tier = Tier::Low;
    let mut matched_rules = BTreeSet::new();
    let mut reasons = BTreeSet::new();

    if manifest.files.is_empty() || manifest.is_truncated {
        floor_tier = Tier::High;
        reasons.insert("FLOOR_EMPTY_OR_TRUNCATED".to_string());
    }

    let mut total_changed_lines: usize = 0;

    for f in &manifest.files {
        total_changed_lines = total_changed_lines
            .saturating_add(f.added_count.max(f.added_lines.len()))
            .saturating_add(f.removed_count.max(f.removed_lines.len()));

        if f.status == DiffStatus::Renamed {
            matched_rules.insert("STATUS_RENAMED".to_string());
            floor_tier = floor_tier.max(Tier::Medium);
        } else if f.status == DiffStatus::Copied {
            matched_rules.insert("STATUS_COPIED".to_string());
            floor_tier = floor_tier.max(Tier::Medium);
        } else if f.status == DiffStatus::Deleted {
            matched_rules.insert("STATUS_DELETED".to_string());
            floor_tier = floor_tier.max(Tier::Medium);
        } else if f.status == DiffStatus::Unknown {
            floor_tier = Tier::High;
        }

        let raw_paths: Vec<&String> = [&f.old_path, &f.new_path].into_iter().flatten().collect();
        if raw_paths.is_empty() {
            floor_tier = Tier::High;
            continue;
        }

        for raw in raw_paths {
            let Some(norm) = normalize_repo_path(raw) else {
                floor_tier = Tier::High;
                continue;
            };

            // Check High path patterns first
            let mut matched_high_path = false;
            for hp in &policy.high_path_patterns {
                if match_glob(&norm, &hp.path_pattern) {
                    matched_high_path = true;
                    floor_tier = Tier::High;
                    matched_rules.insert(hp.id.clone());
                    reasons.insert(format!("HIGH_PATH:{}:{norm}", hp.id));
                }
            }

            // Order-invariant Low allowlist check: must match >=1 Low rule AND satisfy ALL matching Low rules!
            let matching_low: Vec<&LowAllowlistRule> = policy
                .low_allowlist
                .iter()
                .filter(|r| match_glob(&norm, &r.path_pattern))
                .collect();

            if matching_low.is_empty() {
                if !matched_high_path {
                    matched_rules.insert("UNLISTED_PATH_DEFAULT_MEDIUM".to_string());
                }
                floor_tier = floor_tier.max(Tier::Medium);
            } else if matching_low.iter().all(|r| file_satisfies_low_rule(f, r)) {
                for r in matching_low {
                    matched_rules.insert(r.id.clone());
                }
            } else {
                matched_rules.insert("LOW_ALLOWLIST_CONSTRAINT_REJECTED".to_string());
                floor_tier = floor_tier.max(Tier::Medium);
            }
        }

        // Check High line triggers
        for trig in &policy.high_line_triggers {
            let Ok(re) = Regex::new(&trig.pattern) else {
                floor_tier = Tier::High;
                continue;
            };
            let check_added = matches!(
                trig.target,
                LineTriggerTarget::Added | LineTriggerTarget::Both
            ) && f.added_lines.iter().any(|l| re.is_match(l));
            let check_removed = matches!(
                trig.target,
                LineTriggerTarget::Removed | LineTriggerTarget::Both
            ) && f.removed_lines.iter().any(|l| re.is_match(l));
            if check_added || check_removed {
                floor_tier = Tier::High;
                matched_rules.insert(trig.id.clone());
                reasons.insert(format!("HIGH_TRIGGER:{}", trig.id));
            }
        }
    }

    if total_changed_lines > policy.size_thresholds.medium_max_lines {
        floor_tier = Tier::High;
        matched_rules.insert("SIZE_EXCEEDS_MEDIUM_MAX".to_string());
        reasons.insert(format!(
            "SIZE_HIGH:{total_changed_lines}>{}",
            policy.size_thresholds.medium_max_lines
        ));
    } else if total_changed_lines > policy.size_thresholds.low_max_lines {
        floor_tier = floor_tier.max(Tier::Medium);
        matched_rules.insert("SIZE_EXCEEDS_LOW_MAX".to_string());
    }

    if let Some(author) = manifest.author_tier {
        matched_rules.insert(format!(
            "AUTHOR_FLOOR_{}",
            author.as_str().to_ascii_uppercase()
        ));
    }

    let base_tier = floor_tier
        .max(guard.guard_tier)
        .max(manifest.author_tier.unwrap_or(Tier::Low));

    FloorResult {
        floor_tier,
        base_tier,
        matched_rule_ids: matched_rules.into_iter().collect(),
        reasons: reasons.into_iter().collect(),
    }
}
