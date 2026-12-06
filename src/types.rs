use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Low,
    Medium,
    High,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Low => "low",
            Tier::Medium => "medium",
            Tier::High => "high",
        }
    }

    pub fn parse_strict(raw: &str) -> Option<Tier> {
        match raw {
            "low" => Some(Tier::Low),
            "medium" => Some(Tier::Medium),
            "high" => Some(Tier::High),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Lane {
    Show,
    AskPeer,
    AskOwner,
    Blocked,
}

impl Lane {
    pub fn as_str(self) -> &'static str {
        match self {
            Lane::Show => "show",
            Lane::AskPeer => "ask-peer",
            Lane::AskOwner => "ask-owner",
            Lane::Blocked => "blocked",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiffStatus {
    Added,
    Modified,
    Deleted,
    Renamed,
    Copied,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    pub header: String,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffFile {
    pub old_path: Option<String>,
    pub new_path: Option<String>,
    pub status: DiffStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_mode: Option<String>,
    #[serde(default)]
    pub is_binary: bool,
    #[serde(default)]
    pub is_submodule: bool,
    #[serde(default)]
    pub is_symlink: bool,
    #[serde(default)]
    pub is_truncated: bool,
    pub added_lines: Vec<String>,
    pub removed_lines: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hunks: Option<Vec<DiffHunk>>,
    pub added_count: usize,
    pub removed_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffManifest {
    pub base_sha: String,
    pub head_sha: String,
    pub merge_commit_sha: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author_tier: Option<Tier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr_title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr_body: Option<String>,
    #[serde(default)]
    pub is_truncated: bool,
    pub files: Vec<DiffFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChecksConfig {
    #[serde(default = "default_checks_workflow_path")]
    pub workflow_path: String,
    #[serde(default = "default_checks_job_prefix")]
    pub job_name_prefix: String,
}

fn default_checks_workflow_path() -> String {
    ".github/workflows/wicket-checks.yml".to_string()
}

fn default_checks_job_prefix() -> String {
    "wicket-checks".to_string()
}

impl Default for ChecksConfig {
    fn default() -> Self {
        Self {
            workflow_path: default_checks_workflow_path(),
            job_name_prefix: default_checks_job_prefix(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LowAllowlistRule {
    pub id: String,
    pub path_pattern: String,
    #[serde(default)]
    pub allowed_css_properties: Vec<String>,
    #[serde(default)]
    pub forbid_added_patterns: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HighPathRule {
    pub id: String,
    pub path_pattern: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LineTriggerTarget {
    Added,
    Removed,
    Both,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HighLineTrigger {
    pub id: String,
    pub pattern: String,
    #[serde(default = "default_trigger_target")]
    pub target: LineTriggerTarget,
}

fn default_trigger_target() -> LineTriggerTarget {
    LineTriggerTarget::Both
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SizeThresholds {
    #[serde(default = "default_low_max_lines")]
    pub low_max_lines: usize,
    #[serde(default = "default_medium_max_lines")]
    pub medium_max_lines: usize,
}

fn default_low_max_lines() -> usize {
    99
}

fn default_medium_max_lines() -> usize {
    399
}

impl Default for SizeThresholds {
    fn default() -> Self {
        Self {
            low_max_lines: default_low_max_lines(),
            medium_max_lines: default_medium_max_lines(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConventionRule {
    pub id: String,
    pub tier: Tier,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShapeTestObligation {
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub expected_automated: Vec<String>,
    #[serde(default = "default_max_test_ratio")]
    pub max_test_to_code_ratio: f64,
    #[serde(default)]
    pub required_human_checks: Vec<String>,
}

fn default_max_test_ratio() -> f64 {
    3.0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainPeerRule {
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub peers: Vec<String>,
    #[serde(default)]
    pub fallback: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewersConfig {
    #[serde(default)]
    pub core_maintainers: Vec<String>,
    #[serde(default)]
    pub teams: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub domains: BTreeMap<String, DomainPeerRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeownersEntry {
    pub pattern: String,
    pub owners: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeownersBook {
    pub source_path: Option<String>,
    pub entries: Vec<CodeownersEntry>,
    #[serde(default)]
    pub syntax_errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicySet {
    pub policy_digest: String,
    pub checks: ChecksConfig,
    pub control_plane_patterns: Vec<String>,
    pub low_allowlist: Vec<LowAllowlistRule>,
    pub high_path_patterns: Vec<HighPathRule>,
    pub high_line_triggers: Vec<HighLineTrigger>,
    pub size_thresholds: SizeThresholds,
    pub conventions: Vec<ConventionRule>,
    pub test_obligations: BTreeMap<String, ShapeTestObligation>,
    pub reviewers: ReviewersConfig,
    pub codeowners: CodeownersBook,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardResult {
    pub guard_tier: Tier,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FloorResult {
    pub floor_tier: Tier,
    pub base_tier: Tier,
    pub matched_rule_ids: Vec<String>,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextSlice {
    pub touched_paths: Vec<String>,
    pub shapes: Vec<String>,
    pub prod_changed_lines: usize,
    pub test_changed_lines: usize,
    pub test_to_code_ratio: f64,
    pub mock_signal_count: usize,
    pub assertion_signal_count: usize,
    pub exported_symbols: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JudgeInput {
    pub policy_digest: String,
    pub base_tier: Tier,
    pub manifest: DiffManifest,
    pub slice: ContextSlice,
    pub allowed_convention_ids: Vec<String>,
    #[serde(default)]
    pub conventions: Vec<ConventionRule>,
    #[serde(default)]
    pub test_obligations: BTreeMap<String, ShapeTestObligation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JudgeVerdict {
    pub provider: String,
    pub model: String,
    pub conv_tier: Tier,
    pub cited_convention_ids: Vec<String>,
    pub test_tier: Tier,
    pub test_bloat: bool,
    pub human_checks: Vec<String>,
    pub blast_tier: Tier,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RatchetStatus {
    SkippedAlreadyHigh,
    AwaitingDispatch,
    Evaluated,
    FailedClosed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RatchetVerdict {
    pub status: RatchetStatus,
    pub llm_tier: Option<Tier>,
    pub models_run: Vec<String>,
    pub cited_convention_ids: Vec<String>,
    pub test_bloat: bool,
    pub human_checks: Vec<String>,
    pub reasons: Vec<String>,
    pub base_sha: String,
    pub head_sha: String,
    pub merge_commit_sha: String,
    pub policy_digest: String,
    pub base_tier: Tier,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChecksEvidence {
    pub workflow_sha_trusted: bool,
    pub conclusion: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tested_sha: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tested_base_sha: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tested_head_sha: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PriorAttempt {
    pub base_sha: String,
    pub head_sha: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merge_commit_sha: Option<String>,
    pub policy_digest: String,
    pub llm_tier: Option<Tier>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ratchet_verdict: Option<RatchetVerdict>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HumanApproval {
    pub reviewer: String,
    pub head_sha: String,
    pub state: String,
    #[serde(default)]
    pub is_bot: bool,
    #[serde(default)]
    pub is_author: bool,
    #[serde(default)]
    pub is_peer: bool,
    #[serde(default)]
    pub is_codeowner: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredPool {
    pub members: BTreeSet<String>,
    pub unsatisfiable_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClearanceReceipt {
    pub schema_version: u32,
    pub base_sha: String,
    pub head_sha: String,
    pub merge_commit_sha: String,
    pub policy_digest: String,
    pub author_tier: Option<Tier>,
    pub guard_tier: Tier,
    pub floor_tier: Tier,
    pub base_tier: Tier,
    pub ratchet_status: RatchetStatus,
    pub current_llm_tier: Option<Tier>,
    pub effective_llm_tier: Option<Tier>,
    pub final_tier: Tier,
    pub checks_accepted: bool,
    pub lane: Lane,
    pub clearance_conclusion: String,
    pub reviewer_pool: Vec<String>,
    pub models_run: Vec<String>,
    pub cited_convention_ids: Vec<String>,
    pub matched_rule_ids: Vec<String>,
    pub test_bloat: bool,
    pub human_checks: Vec<String>,
    pub reasons: Vec<String>,
}
