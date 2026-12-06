use crate::codeowners::parse_codeowners;
use crate::types::{
    ChecksConfig, CodeownersBook, ConventionRule, HighLineTrigger, HighPathRule, LowAllowlistRule,
    PolicySet, ReviewersConfig, ShapeTestObligation, SizeThresholds, Tier,
};
use regex::Regex;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

pub const MANDATORY_CONTROL_PLANE_PATTERNS: &[&str] = &[
    ".github/**",
    ".wicket/**",
    "CODEOWNERS",
    ".github/CODEOWNERS",
    "docs/CODEOWNERS",
];

pub const CODEOWNERS_SEARCH_PATHS: &[&str] =
    &[".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"];

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawControlPlaneSection {
    #[serde(default)]
    extra_patterns: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyToml {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    checks: ChecksConfig,
    #[serde(default)]
    control_plane: RawControlPlaneSection,
    #[serde(default)]
    size_thresholds: SizeThresholds,
    #[serde(default)]
    low_allowlist: Vec<LowAllowlistRule>,
    #[serde(default)]
    high_paths: Vec<HighPathRule>,
    #[serde(default)]
    high_line_triggers: Vec<HighLineTrigger>,
    #[serde(default)]
    conventions: Vec<ConventionRule>,
    #[serde(default)]
    test_obligations: BTreeMap<String, ShapeTestObligation>,
    #[serde(default)]
    reviewers: ReviewersConfig,
}

fn default_schema_version() -> u32 {
    1
}

/// Parse optional `.wicket/conventions.md` lines of the form:
/// `- **CONV-01 (`high`):** Summary text...`
pub fn parse_conventions_markdown(md: &str) -> Vec<ConventionRule> {
    let re = Regex::new(r"(?m)^-\s+\*\*([A-Za-z0-9_-]+)\s*\(`?(low|medium|high)`?\):\*\*\s*(.+)$")
        .expect("valid static regex");
    let mut out = Vec::new();
    for cap in re.captures_iter(md) {
        let id = cap[1].trim().to_string();
        let Some(tier) = Tier::parse_strict(cap[2].trim()) else {
            continue;
        };
        let summary = cap[3].trim().to_string();
        out.push(ConventionRule { id, tier, summary });
    }
    out
}

impl PolicySet {
    /// Pure parser for `.wicket/policy.toml` + optional `CODEOWNERS` + optional `.wicket/conventions.md`
    /// with zero filesystem, git, network, or clock I/O.
    pub fn parse(
        policy_toml_raw: &str,
        codeowners_raw: Option<&str>,
        conventions_md_raw: Option<&str>,
    ) -> Result<Self, String> {
        build_policy_from_raw_sources(policy_toml_raw, None, codeowners_raw, conventions_md_raw)
    }
}

pub fn build_policy_from_raw_sources(
    policy_toml_raw: &str,
    codeowners_source_path: Option<String>,
    codeowners_raw: Option<&str>,
    conventions_md_raw: Option<&str>,
) -> Result<PolicySet, String> {
    if policy_toml_raw.len() > 262_144 {
        return Err("Policy TOML exceeded 256 KiB limit".to_string());
    }
    let parsed: RawPolicyToml =
        toml::from_str(policy_toml_raw).map_err(|e| format!("Invalid .wicket/policy.toml: {e}"))?;
    if parsed.schema_version != 1 {
        return Err(format!(
            "Unsupported .wicket/policy.toml schema_version={} (expected 1)",
            parsed.schema_version
        ));
    }

    // Validate all configured regexes upfront so invalid regexes fail policy loading closed!
    for rule in &parsed.low_allowlist {
        for pat in &rule.forbid_added_patterns {
            Regex::new(pat)
                .map_err(|e| format!("Invalid regex in low_allowlist {}: {e}", rule.id))?;
        }
    }
    for trig in &parsed.high_line_triggers {
        Regex::new(&trig.pattern)
            .map_err(|e| format!("Invalid regex in high_line_triggers {}: {e}", trig.id))?;
    }

    let mut cp_set = BTreeSet::new();
    for mandatory in MANDATORY_CONTROL_PLANE_PATTERNS {
        cp_set.insert((*mandatory).to_string());
    }
    for extra in parsed.control_plane.extra_patterns {
        let trimmed = extra.trim();
        if !trimmed.is_empty() {
            cp_set.insert(trimmed.to_string());
        }
    }
    // Always protect the configured checks workflow path as control-plane too!
    if !parsed.checks.workflow_path.trim().is_empty() {
        cp_set.insert(parsed.checks.workflow_path.trim().to_string());
    }

    let mut conv_by_id = BTreeMap::new();
    for c in parsed.conventions {
        conv_by_id.insert(c.id.clone(), c);
    }
    if let Some(md) = conventions_md_raw {
        for c in parse_conventions_markdown(md) {
            conv_by_id.entry(c.id.clone()).or_insert(c);
        }
    }

    let codeowners: CodeownersBook = match codeowners_raw {
        Some(raw) => parse_codeowners(codeowners_source_path, raw),
        None => CodeownersBook::default(),
    };

    let mut hasher = Sha256::new();
    hasher.update(b"policy.toml\0");
    hasher.update(policy_toml_raw.as_bytes());
    hasher.update(b"\0codeowners_path\0");
    hasher.update(codeowners.source_path.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"\0codeowners\0");
    hasher.update(codeowners_raw.unwrap_or("").as_bytes());
    hasher.update(b"\0conventions.md\0");
    hasher.update(conventions_md_raw.unwrap_or("").as_bytes());
    let full_hex = format!("{:x}", hasher.finalize());
    let policy_digest = full_hex[..16].to_string();

    Ok(PolicySet {
        policy_digest,
        checks: parsed.checks,
        control_plane_patterns: cp_set.into_iter().collect(),
        low_allowlist: parsed.low_allowlist,
        high_path_patterns: parsed.high_paths,
        high_line_triggers: parsed.high_line_triggers,
        size_thresholds: parsed.size_thresholds,
        conventions: conv_by_id.into_values().collect(),
        test_obligations: parsed.test_obligations,
        reviewers: parsed.reviewers,
        codeowners,
    })
}

/// Load `.wicket/policy.toml`, standard `CODEOWNERS`, and optional `.wicket/conventions.md` from a directory.
pub fn load_policy_from_dir(repo_dir: &Path) -> Result<PolicySet, String> {
    let policy_path = repo_dir.join(".wicket").join("policy.toml");
    let policy_toml_raw = fs::read_to_string(&policy_path)
        .map_err(|e| format!("Failed to read {}: {e}", policy_path.display()))?;

    let mut codeowners_path = None;
    let mut codeowners_raw = None;
    for rel in CODEOWNERS_SEARCH_PATHS {
        let p = repo_dir.join(rel);
        if p.is_file() {
            codeowners_raw = Some(
                fs::read_to_string(&p)
                    .map_err(|e| format!("Failed to read {}: {e}", p.display()))?,
            );
            codeowners_path = Some((*rel).to_string());
            break;
        }
    }

    let conv_md_path = repo_dir.join(".wicket").join("conventions.md");
    let conv_md_raw = if conv_md_path.is_file() {
        Some(
            fs::read_to_string(&conv_md_path)
                .map_err(|e| format!("Failed to read {}: {e}", conv_md_path.display()))?,
        )
    } else {
        None
    };

    build_policy_from_raw_sources(
        &policy_toml_raw,
        codeowners_path,
        codeowners_raw.as_deref(),
        conv_md_raw.as_deref(),
    )
}

fn git_cat_blob_optional(
    repo_dir: &Path,
    git_ref: &str,
    rel_path: &str,
) -> Result<Option<String>, String> {
    let spec = format!("{git_ref}:{rel_path}");
    // First check existence via `git cat-file -t`
    let kind_out = Command::new("git")
        .args(["cat-file", "-t", &spec])
        .current_dir(repo_dir)
        .output()
        .map_err(|e| format!("Failed to invoke git cat-file: {e}"))?;
    if !kind_out.status.success() {
        return Ok(None);
    }
    let kind = String::from_utf8_lossy(&kind_out.stdout).trim().to_string();
    if kind != "blob" {
        return Err(format!("Expected git blob at {spec}, found {kind}"));
    }
    let blob_out = Command::new("git")
        .args(["cat-file", "blob", &spec])
        .current_dir(repo_dir)
        .output()
        .map_err(|e| format!("Failed to read git blob {spec}: {e}"))?;
    if !blob_out.status.success() {
        return Err(format!(
            "git cat-file blob {spec} failed: {}",
            String::from_utf8_lossy(&blob_out.stderr).trim()
        ));
    }
    String::from_utf8(blob_out.stdout)
        .map(Some)
        .map_err(|e| format!("Non-UTF8 blob at {spec}: {e}"))
}

/// Load `.wicket/policy.toml`, `CODEOWNERS`, and optional `.wicket/conventions.md` strictly from
/// an immutable git commit/ref (`base_sha`), never from the candidate working tree.
pub fn load_policy_from_git_ref(repo_dir: &Path, git_ref: &str) -> Result<PolicySet, String> {
    let Some(policy_toml_raw) = git_cat_blob_optional(repo_dir, git_ref, ".wicket/policy.toml")?
    else {
        return Err(format!(
            "Missing .wicket/policy.toml at trusted base ref {git_ref}"
        ));
    };

    let mut codeowners_path = None;
    let mut codeowners_raw = None;
    for rel in CODEOWNERS_SEARCH_PATHS {
        if let Some(raw) = git_cat_blob_optional(repo_dir, git_ref, rel)? {
            codeowners_path = Some((*rel).to_string());
            codeowners_raw = Some(raw);
            break;
        }
    }

    let conv_md_raw = git_cat_blob_optional(repo_dir, git_ref, ".wicket/conventions.md")?;

    build_policy_from_raw_sources(
        &policy_toml_raw,
        codeowners_path,
        codeowners_raw.as_deref(),
        conv_md_raw.as_deref(),
    )
}
