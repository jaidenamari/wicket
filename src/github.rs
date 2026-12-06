use crate::glob::{match_glob, normalize_repo_path};
use crate::judges::read_bounded_reader;
use crate::ratchet::parse_ratchet_verdict;
use crate::receipt::{format_check_run_title, format_markdown_receipt};
use crate::router::resolve_all_trusted_reviewers;
use crate::types::{
    ChecksConfig, ChecksEvidence, ClearanceReceipt, DiffManifest, HumanApproval, PolicySet,
    PriorAttempt, RatchetStatus, RatchetVerdict,
};
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

const RECEIPT_MARKER_PREFIX: &str = "<!-- wicket-prior-attempt:";
const RECEIPT_MARKER_SUFFIX: &str = "-->";
pub const PR_SUMMARY_COMMENT_MARKER: &str = "<!-- wicket-pr-summary -->";
const MAX_PAGINATION_PAGES: usize = 20;

pub fn compute_marker_digest(raw_record_json: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw_record_json.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Returns `true` iff the candidate diff did NOT touch `.github/workflows/**` or the configured `checks.workflow_path`.
pub fn is_checks_workflow_untouched(manifest: &DiffManifest, checks_cfg: &ChecksConfig) -> bool {
    let cfg_norm = normalize_repo_path(&checks_cfg.workflow_path);
    for f in &manifest.files {
        for raw in [&f.old_path, &f.new_path].into_iter().flatten() {
            let Some(norm) = normalize_repo_path(raw) else {
                return false;
            };
            if match_glob(&norm, ".github/workflows/**") {
                return false;
            }
            if let Some(cfg) = &cfg_norm {
                if &norm == cfg {
                    return false;
                }
            }
        }
    }
    true
}

pub fn serialize_prior_attempt_record(
    receipt: &ClearanceReceipt,
    evaluated_ratchet: Option<&RatchetVerdict>,
) -> (String, String) {
    let rv = evaluated_ratchet
        .filter(|r| r.status == RatchetStatus::Evaluated)
        .cloned();
    let rec = PriorAttempt {
        base_sha: receipt.base_sha.clone(),
        head_sha: receipt.head_sha.clone(),
        merge_commit_sha: Some(receipt.merge_commit_sha.clone()),
        policy_digest: receipt.policy_digest.clone(),
        llm_tier: receipt.effective_llm_tier,
        ratchet_verdict: rv,
    };
    let raw_json = serde_json::to_string(&rec).expect("PriorAttempt serializable");
    let digest = compute_marker_digest(&raw_json);
    (raw_json, digest)
}

pub fn embed_prior_attempt_marker(
    markdown: &str,
    receipt: &ClearanceReceipt,
    evaluated_ratchet: Option<&RatchetVerdict>,
) -> String {
    let (raw_json, _) = serialize_prior_attempt_record(receipt, evaluated_ratchet);
    format!("{markdown}\n\n{RECEIPT_MARKER_PREFIX}{raw_json}{RECEIPT_MARKER_SUFFIX}")
}

pub fn extract_raw_marker_payload(summary: &str) -> Option<&str> {
    let start = summary.find(RECEIPT_MARKER_PREFIX)?;
    let rest = &summary[start + RECEIPT_MARKER_PREFIX.len()..];
    let end = rest.find(RECEIPT_MARKER_SUFFIX)?;
    Some(rest[..end].trim())
}

pub fn extract_prior_attempts_from_summaries(summaries: &[String]) -> Vec<PriorAttempt> {
    let mut out = Vec::new();
    for summary in summaries {
        let Some(raw) = extract_raw_marker_payload(summary) else {
            continue;
        };
        let Ok(mut parsed) = serde_json::from_str::<PriorAttempt>(raw) else {
            continue;
        };
        if parsed.base_sha.is_empty()
            || parsed.head_sha.is_empty()
            || parsed.policy_digest.is_empty()
        {
            continue;
        }
        if let Some(rv) = &parsed.ratchet_verdict {
            let valid_rv = serde_json::to_string(rv)
                .ok()
                .and_then(|s| parse_ratchet_verdict(&s).ok())
                .filter(|v| {
                    v.base_sha == parsed.base_sha
                        && v.head_sha == parsed.head_sha
                        && v.policy_digest == parsed.policy_digest
                        && parsed
                            .merge_commit_sha
                            .as_deref()
                            .map(|m| v.merge_commit_sha == m)
                            .unwrap_or(true)
                });
            parsed.ratchet_verdict = valid_rv;
        }
        out.push(parsed);
    }
    out
}

fn parse_next_link_header(link_header: Option<&str>) -> Option<String> {
    let link = link_header?;
    let re = Regex::new(r#"<([^>]+)>\s*;\s*rel="next""#).ok()?;
    for part in link.split(',') {
        if let Some(cap) = re.captures(part) {
            return Some(cap[1].to_string());
        }
    }
    None
}

fn github_request_json(
    method: &str,
    url: &str,
    token: &str,
    body: Option<&Value>,
) -> Result<(Value, Option<String>), String> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(30))
        .timeout_write(Duration::from_secs(30))
        .build();

    let mut req = agent
        .request(method, url)
        .set("accept", "application/vnd.github+json")
        .set("authorization", &format!("Bearer {token}"))
        .set("x-github-api-version", "2022-11-28")
        .set("user-agent", "wicket-action/0.1");

    if body.is_some() {
        req = req.set("content-type", "application/json");
    }

    let res = match body {
        Some(b) => req.send_json(b.clone()),
        None => req.call(),
    };

    match res {
        Ok(resp) => {
            let link = resp.header("link").map(str::to_string);
            let text = read_bounded_reader(resp.into_reader(), 512_000)?;
            let val: Value = serde_json::from_str(&text)
                .map_err(|e| format!("Invalid GitHub JSON from {url}: {e}"))?;
            Ok((val, link))
        }
        Err(ureq::Error::Status(code, resp)) => {
            let err_txt = read_bounded_reader(resp.into_reader(), 2048).unwrap_or_default();
            Err(format!(
                "GitHub API {method} {url} failed: HTTP {code} {err_txt}"
            ))
        }
        Err(ureq::Error::Transport(t)) => {
            Err(format!("GitHub API {method} {url} transport error: {t}"))
        }
    }
}

fn github_fetch_paginated_items<F>(
    initial_url: &str,
    token: &str,
    mut extract: F,
) -> Result<Vec<Value>, String>
where
    F: FnMut(&Value) -> Vec<Value>,
{
    let mut collected = Vec::new();
    let mut next_url = Some(initial_url.to_string());
    let mut pages = 0usize;
    while let Some(url) = next_url {
        if pages >= MAX_PAGINATION_PAGES {
            break;
        }
        let (data, link) = github_request_json("GET", &url, token, None)?;
        collected.extend(extract(&data));
        next_url = parse_next_link_header(link.as_deref());
        pages += 1;
    }
    Ok(collected)
}

#[derive(Debug, Clone)]
pub struct GitHubPullRequestMetadata {
    pub number: u64,
    pub base_sha: String,
    pub base_ref: String,
    pub head_sha: String,
    pub merge_commit_sha: Option<String>,
    pub title: String,
    pub body: String,
    pub author_login: String,
    pub is_same_repo: bool,
    pub default_branch: String,
}

pub fn fetch_github_pr_metadata(
    api_base: &str,
    repo: &str,
    pr_number: u64,
    token: &str,
) -> Result<GitHubPullRequestMetadata, String> {
    let base = api_base.trim_end_matches('/');
    let url = format!("{base}/repos/{repo}/pulls/{pr_number}");
    let (data, _) = github_request_json("GET", &url, token, None)?;

    let base_repo_id = data.pointer("/base/repo/id").and_then(Value::as_u64);
    let head_repo_id = data.pointer("/head/repo/id").and_then(Value::as_u64);
    let is_same_repo = base_repo_id.is_some() && base_repo_id == head_repo_id;

    let default_branch = data
        .pointer("/base/repo/default_branch")
        .and_then(Value::as_str)
        .unwrap_or("main")
        .to_string();

    Ok(GitHubPullRequestMetadata {
        number: data
            .get("number")
            .and_then(Value::as_u64)
            .unwrap_or(pr_number),
        base_sha: data
            .pointer("/base/sha")
            .and_then(Value::as_str)
            .ok_or("Missing PR base.sha")?
            .to_string(),
        base_ref: data
            .pointer("/base/ref")
            .and_then(Value::as_str)
            .unwrap_or("main")
            .to_string(),
        head_sha: data
            .pointer("/head/sha")
            .and_then(Value::as_str)
            .ok_or("Missing PR head.sha")?
            .to_string(),
        merge_commit_sha: data
            .get("merge_commit_sha")
            .and_then(Value::as_str)
            .map(str::to_string),
        title: data
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        body: data
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        author_login: data
            .pointer("/user/login")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        is_same_repo,
        default_branch,
    })
}

/// Verify attested host PR check evidence against `policy.checks.workflow_path` and
/// `<job_name_prefix> (<40-hex-merge>:<40-hex-base>:<40-hex-head>)`.
#[allow(clippy::too_many_arguments)]
pub fn fetch_github_checks_evidence(
    api_base: &str,
    repo: &str,
    base_sha: &str,
    head_sha: &str,
    expected_merge_sha: &str,
    workflow_untouched: bool,
    checks_cfg: &ChecksConfig,
    token: &str,
) -> Result<ChecksEvidence, String> {
    let base = api_base.trim_end_matches('/');
    let url = format!("{base}/repos/{repo}/actions/runs?head_sha={head_sha}&per_page=100");
    let runs = github_fetch_paginated_items(&url, token, |d| {
        d.get("workflow_runs")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    })?;

    let prefix_escaped = regex::escape(checks_cfg.job_name_prefix.trim());
    let job_re = Regex::new(&format!(
        r"^{prefix_escaped} \(([0-9a-f]{{40}}):([0-9a-f]{{40}}):([0-9a-f]{{40}})\)$"
    ))
    .map_err(|e| format!("Invalid checks job regex: {e}"))?;

    let candidates: Vec<&Value> = runs
        .iter()
        .filter(|r| {
            r.get("path").and_then(Value::as_str) == Some(checks_cfg.workflow_path.as_str())
                && r.get("head_sha").and_then(Value::as_str) == Some(head_sha)
        })
        .collect();

    if candidates.is_empty() {
        return Ok(ChecksEvidence {
            workflow_sha_trusted: workflow_untouched,
            conclusion: "missing".to_string(),
            tested_sha: Some(String::new()),
            tested_base_sha: Some(String::new()),
            tested_head_sha: Some(String::new()),
        });
    }

    let mut fallback: Option<(String, String, String, String)> = None;
    for run in candidates {
        if run.get("status").and_then(Value::as_str) != Some("completed") {
            continue;
        }
        let Some(run_id) = run.get("id").and_then(Value::as_u64) else {
            continue;
        };
        let jobs_url = format!("{base}/repos/{repo}/actions/runs/{run_id}/jobs?per_page=100");
        let jobs = github_fetch_paginated_items(&jobs_url, token, |d| {
            d.get("jobs")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default()
        })?;

        for j in &jobs {
            if j.get("status").and_then(Value::as_str) != Some("completed") {
                continue;
            }
            let Some(name) = j.get("name").and_then(Value::as_str) else {
                continue;
            };
            let Some(cap) = job_re.captures(name) else {
                continue;
            };
            let m_sha = cap[1].to_string();
            let b_sha = cap[2].to_string();
            let h_sha = cap[3].to_string();
            if b_sha != base_sha || h_sha != head_sha {
                continue;
            }
            let run_conc = run
                .get("conclusion")
                .and_then(Value::as_str)
                .unwrap_or("failure");
            let job_conc = j
                .get("conclusion")
                .and_then(Value::as_str)
                .unwrap_or("failure");
            let conc = if run_conc == "success" && job_conc == "success" {
                "success"
            } else if run_conc == "cancelled" || job_conc == "cancelled" {
                "cancelled"
            } else if run_conc == "skipped" || job_conc == "skipped" {
                "skipped"
            } else {
                "failure"
            }
            .to_string();

            if m_sha == expected_merge_sha {
                return Ok(ChecksEvidence {
                    workflow_sha_trusted: workflow_untouched,
                    conclusion: conc,
                    tested_sha: Some(m_sha),
                    tested_base_sha: Some(b_sha),
                    tested_head_sha: Some(h_sha),
                });
            }
            if fallback.is_none() {
                fallback = Some((conc, m_sha, b_sha, h_sha));
            }
        }
    }

    if let Some((conc, m_sha, b_sha, h_sha)) = fallback {
        return Ok(ChecksEvidence {
            workflow_sha_trusted: workflow_untouched,
            conclusion: conc,
            tested_sha: Some(m_sha),
            tested_base_sha: Some(b_sha),
            tested_head_sha: Some(h_sha),
        });
    }

    Ok(ChecksEvidence {
        workflow_sha_trusted: workflow_untouched,
        conclusion: "missing".to_string(),
        tested_sha: Some(String::new()),
        tested_base_sha: Some(String::new()),
        tested_head_sha: Some(String::new()),
    })
}

#[derive(Debug, Clone)]
struct GateRunAttestationInfo {
    is_trusted_gate_workflow: bool,
    run_completed: bool,
    run_cancelled: bool,
    completed_digests: BTreeSet<String>,
    scheduled_digests: BTreeSet<String>,
}

/// Fetch complete paginated PR reviews and verified run-owned `wicket/clearance` prior attempts (`filter=all`).
#[allow(clippy::too_many_arguments)]
pub fn fetch_github_reviews_and_priors(
    api_base: &str,
    repo: &str,
    pr_number: u64,
    head_sha: &str,
    author_login: &str,
    default_branch: &str,
    gate_workflow_path: Option<&str>,
    policy: &PolicySet,
    token: &str,
) -> Result<(Vec<HumanApproval>, Vec<PriorAttempt>), String> {
    let base = api_base.trim_end_matches('/');
    let (peers_set, owners_set) = resolve_all_trusted_reviewers(policy);

    let reviews_url = format!("{base}/repos/{repo}/pulls/{pr_number}/reviews?per_page=100");
    let raw_reviews = github_fetch_paginated_items(&reviews_url, token, |d| {
        d.as_array().cloned().unwrap_or_default()
    })?;

    let mut reviews = Vec::new();
    for r in raw_reviews {
        let Some(login) = r.pointer("/user/login").and_then(Value::as_str) else {
            continue;
        };
        let Some(commit_id) = r.get("commit_id").and_then(Value::as_str) else {
            continue;
        };
        let Some(state) = r.get("state").and_then(Value::as_str) else {
            continue;
        };
        if !matches!(
            state,
            "APPROVED" | "CHANGES_REQUESTED" | "DISMISSED" | "COMMENTED"
        ) {
            continue;
        }
        let user_type = r
            .pointer("/user/type")
            .and_then(Value::as_str)
            .unwrap_or("");
        // If GitHub supplies `author_association`, only active repo/org members (`OWNER`, `MEMBER`, `COLLABORATOR`)
        // can satisfy `APPROVED` authority; `CHANGES_REQUESTED` from a configured reviewer still blocks!
        let assoc_allows_approval = match r.get("author_association").and_then(Value::as_str) {
            Some(assoc) => matches!(assoc, "OWNER" | "MEMBER" | "COLLABORATOR"),
            None => true,
        };
        reviews.push(HumanApproval {
            reviewer: login.to_string(),
            head_sha: commit_id.to_string(),
            state: state.to_string(),
            is_bot: user_type != "User",
            is_author: login == author_login,
            is_peer: assoc_allows_approval && peers_set.contains(login),
            is_codeowner: assoc_allows_approval && owners_set.contains(login),
        });
    }

    let check_runs_url = format!(
        "{base}/repos/{repo}/commits/{head_sha}/check-runs?check_name=wicket%2Fclearance&filter=all&per_page=100"
    );
    let check_runs = github_fetch_paginated_items(&check_runs_url, token, |d| {
        d.get("check_runs")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    })?;

    let ext_re = Regex::new(r"^wicket-gate:(\d+)$").expect("static regex");
    let attest_re =
        Regex::new(r"^wicket-(?:publish|attest) \(([0-9a-f]{32,64})\)$").expect("static regex");

    let mut run_cache: BTreeMap<String, GateRunAttestationInfo> = BTreeMap::new();
    let mut verified_summaries: Vec<String> = Vec::new();
    let mut escalation_only_summaries: Vec<String> = Vec::new();

    for cr in check_runs {
        if let Some(name) = cr.get("name").and_then(Value::as_str) {
            if name != "wicket/clearance" {
                continue;
            }
        }
        if cr.pointer("/app/slug").and_then(Value::as_str) != Some("github-actions") {
            continue;
        }
        let ext_id = cr.get("external_id").and_then(Value::as_str).unwrap_or("");
        let Some(ext_cap) = ext_re.captures(ext_id) else {
            continue;
        };
        let run_id = ext_cap[1].to_string();
        let summary = cr
            .pointer("/output/summary")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let Some(raw_marker) = extract_raw_marker_payload(&summary) else {
            continue;
        };

        if !run_cache.contains_key(&run_id) {
            let run_url = format!("{base}/repos/{repo}/actions/runs/{run_id}");
            let (run_info, _) = github_request_json("GET", &run_url, token, None)?;
            let run_path = run_info.get("path").and_then(Value::as_str).unwrap_or("");
            let head_branch = run_info
                .get("head_branch")
                .and_then(Value::as_str)
                .unwrap_or("");

            let path_ok = match gate_workflow_path {
                Some(expected) => run_path == expected,
                None => {
                    run_path == ".github/workflows/wicket.yml"
                        || run_path == ".github/workflows/wicket-gate.yml"
                }
            };

            let info = if !path_ok || head_branch != default_branch {
                GateRunAttestationInfo {
                    is_trusted_gate_workflow: false,
                    run_completed: true,
                    run_cancelled: false,
                    completed_digests: BTreeSet::new(),
                    scheduled_digests: BTreeSet::new(),
                }
            } else {
                let jobs_url =
                    format!("{base}/repos/{repo}/actions/runs/{run_id}/jobs?per_page=100");
                let jobs = github_fetch_paginated_items(&jobs_url, token, |d| {
                    d.get("jobs")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default()
                })?;
                let mut completed_digests = BTreeSet::new();
                let mut scheduled_digests = BTreeSet::new();
                for j in jobs {
                    let Some(j_name) = j.get("name").and_then(Value::as_str) else {
                        continue;
                    };
                    let Some(cap) = attest_re.captures(j_name) else {
                        continue;
                    };
                    let d = cap[1].to_string();
                    scheduled_digests.insert(d.clone());
                    if j.get("status").and_then(Value::as_str) == Some("completed")
                        && j.get("conclusion").and_then(Value::as_str) == Some("success")
                    {
                        completed_digests.insert(d);
                    }
                }
                let status_opt = run_info.get("status").and_then(Value::as_str);
                GateRunAttestationInfo {
                    is_trusted_gate_workflow: true,
                    run_completed: status_opt.is_none() || status_opt == Some("completed"),
                    run_cancelled: run_info.get("conclusion").and_then(Value::as_str)
                        == Some("cancelled"),
                    completed_digests,
                    scheduled_digests,
                }
            };
            run_cache.insert(run_id.clone(), info);
        }

        let info = run_cache.get(&run_id).expect("cached above");
        if !info.is_trusted_gate_workflow {
            continue;
        }

        let full_digest = compute_marker_digest(raw_marker);
        let short_digest = &full_digest[..32];

        if info.completed_digests.contains(&full_digest)
            || info.completed_digests.contains(short_digest)
        {
            verified_summaries.push(summary);
        } else if info.scheduled_digests.contains(&full_digest)
            || info.scheduled_digests.contains(short_digest)
            || ((!info.run_completed || info.run_cancelled)
                && info.scheduled_digests.is_empty()
                && info.completed_digests.is_empty())
        {
            escalation_only_summaries.push(summary);
        }
    }

    let mut prior_attempts = extract_prior_attempts_from_summaries(&verified_summaries);
    for mut esc in extract_prior_attempts_from_summaries(&escalation_only_summaries) {
        esc.ratchet_verdict = None;
        prior_attempts.push(esc);
    }

    Ok((reviews, prior_attempts))
}

pub fn publish_github_clearance_check(
    api_base: &str,
    repo: &str,
    head_sha: &str,
    run_id: Option<&str>,
    receipt: &ClearanceReceipt,
    evaluated_ratchet: Option<&RatchetVerdict>,
    token: &str,
) -> Result<String, String> {
    let base = api_base.trim_end_matches('/');
    let md = format_markdown_receipt(receipt);
    let (raw_json, marker_digest) = serialize_prior_attempt_record(receipt, evaluated_ratchet);
    let summary_with_marker =
        format!("{md}\n\n{RECEIPT_MARKER_PREFIX}{raw_json}{RECEIPT_MARKER_SUFFIX}");

    let gh_conclusion = if receipt.clearance_conclusion == "success" {
        "success"
    } else if receipt.checks_accepted {
        "action_required"
    } else {
        "failure"
    };

    let mut payload = json!({
        "name": "wicket/clearance",
        "head_sha": head_sha,
        "status": "completed",
        "conclusion": gh_conclusion,
        "output": {
            "title": format_check_run_title(receipt),
            "summary": summary_with_marker,
        }
    });
    if let Some(rid) = run_id.filter(|s| !s.is_empty()) {
        payload["external_id"] = Value::String(format!("wicket-gate:{rid}"));
    }

    let url = format!("{base}/repos/{repo}/check-runs");
    github_request_json("POST", &url, token, Some(&payload))?;
    Ok(marker_digest)
}

/// Upsert a single Bot-only sticky PR summary comment (`<!-- wicket-pr-summary -->`),
/// ignoring human comments containing the same marker.
pub fn upsert_github_pr_comment(
    api_base: &str,
    repo: &str,
    pr_number: u64,
    receipt: &ClearanceReceipt,
    token: &str,
) -> Result<(), String> {
    let base = api_base.trim_end_matches('/');
    let body = format!(
        "{PR_SUMMARY_COMMENT_MARKER}\n{}",
        format_markdown_receipt(receipt)
    );

    let list_url = format!("{base}/repos/{repo}/issues/{pr_number}/comments?per_page=100");
    let comments = github_fetch_paginated_items(&list_url, token, |d| {
        d.as_array().cloned().unwrap_or_default()
    })?;

    let existing_id = comments.iter().find_map(|c| {
        let id = c.get("id").and_then(Value::as_u64)?;
        let user_type = c.pointer("/user/type").and_then(Value::as_str)?;
        let text = c.get("body").and_then(Value::as_str)?;
        if user_type == "Bot" && text.contains(PR_SUMMARY_COMMENT_MARKER) {
            Some(id)
        } else {
            None
        }
    });

    let payload = json!({ "body": body });
    if let Some(comment_id) = existing_id {
        let patch_url = format!("{base}/repos/{repo}/issues/comments/{comment_id}");
        github_request_json("PATCH", &patch_url, token, Some(&payload))?;
    } else {
        let post_url = format!("{base}/repos/{repo}/issues/{pr_number}/comments");
        github_request_json("POST", &post_url, token, Some(&payload))?;
    }
    Ok(())
}
