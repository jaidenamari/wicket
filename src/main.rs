use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::time::Duration;
use wicket::{
    build_context_slice, evaluate_floor, evaluate_guard, evaluate_ratchet,
    extract_manifest_from_git, fetch_github_checks_evidence, fetch_github_pr_metadata,
    fetch_github_reviews_and_priors, format_markdown_receipt, is_checks_workflow_untouched,
    load_policy_from_git_ref, parse_ratchet_verdict, publish_github_clearance_check,
    resolve_configured_judges, resolve_verified_merge_candidate, route_with_policy_result,
    serialize_prior_attempt_record, upsert_github_pr_comment, ChecksEvidence, Judge, JudgeInput,
    PriorAttempt, RatchetStatus, RatchetVerdict, Tier,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Json,
    Markdown,
}

#[derive(Debug, Parser)]
#[command(name = "wicket", version, about = "Up-only pull-request risk gate")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Evaluate Guard + Floor from trusted base commit (zero secrets, zero model calls).
    Policy(CommonArgs),
    /// Run configured LLM judge(s) on a pinned candidate and emit base64 `RatchetVerdict` (`ratchet_b64`).
    Judge(CommonArgs),
    /// Route candidate, verify attested checks/reviews/priors, and publish `wicket/clearance`.
    Publish(CommonArgs),
    /// Run local end-to-end verification in a clean temporary git worktree and exit non-zero unless cleared.
    Check(CommonArgs),
    /// Preview clearance receipt without running external check commands.
    Preview(CommonArgs),
}

#[derive(Debug, clap::Args)]
struct CommonArgs {
    #[arg(long, default_value = ".")]
    repo_dir: PathBuf,

    #[arg(long)]
    pr: Option<u64>,

    #[arg(long, default_value = "HEAD~1")]
    base: String,

    #[arg(long, default_value = "HEAD")]
    head: String,

    #[arg(long)]
    merge_sha: Option<String>,

    #[arg(long)]
    expected_base_sha: Option<String>,

    #[arg(long)]
    expected_head_sha: Option<String>,

    #[arg(long)]
    expected_merge_sha: Option<String>,

    #[arg(long)]
    expected_policy_digest: Option<String>,

    #[arg(long)]
    pr_title: Option<String>,

    #[arg(long)]
    pr_body: Option<String>,

    #[arg(long)]
    models: Option<String>,

    #[arg(long, default_value = "pass")]
    checks: String,

    #[arg(long)]
    test_cmd: Option<String>,

    #[arg(long)]
    ratchet_b64: Option<String>,

    #[arg(long)]
    judge_result: Option<String>,

    #[arg(long, default_value_t = false)]
    publish_github_check: bool,

    #[arg(long, default_value_t = false)]
    comment_pr: bool,

    #[arg(long, env = "GITHUB_API_URL", default_value = "https://api.github.com")]
    github_api_url: String,

    #[arg(long, env = "GITHUB_REPOSITORY", default_value = "")]
    github_repo: String,

    #[arg(long, env = "GITHUB_RUN_ID", default_value = "")]
    github_run_id: String,

    #[arg(long)]
    gate_workflow_path: Option<String>,

    #[arg(long)]
    marker_digest_file: Option<PathBuf>,

    #[arg(long)]
    github_output: Option<PathBuf>,

    #[arg(long)]
    summary_file: Option<PathBuf>,

    #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
    format: OutputFormat,

    #[arg(long, default_value_t = 90_000)]
    timeout_ms: u64,
}

fn run_candidate_checks_in_clean_worktree(
    repo_dir: &Path,
    merge_commit_sha: &str,
    test_cmd: Option<&str>,
) -> String {
    let Some(cmd_str) = test_cmd.filter(|s| !s.trim().is_empty()) else {
        // Auto-detect Cargo vs npm if not specified
        let auto = if repo_dir.join("Cargo.toml").is_file() {
            "cargo test --locked"
        } else if repo_dir.join("package.json").is_file() {
            "npm test"
        } else {
            return "failure".to_string();
        };
        return run_candidate_checks_in_clean_worktree(repo_dir, merge_commit_sha, Some(auto));
    };

    let wt_parent = env::temp_dir().join(format!("wicket-wt-{}", process::id()));
    let _ = fs::remove_dir_all(&wt_parent);
    if fs::create_dir_all(&wt_parent).is_err() {
        return "failure".to_string();
    }
    let wt_dir = wt_parent.join("cand");

    let add_ok = Command::new("git")
        .args([
            "worktree",
            "add",
            "--detach",
            wt_dir.to_str().unwrap_or(""),
            merge_commit_sha,
        ])
        .current_dir(repo_dir)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    let conclusion = if add_ok {
        let status = Command::new("/bin/sh")
            .args(["-c", cmd_str])
            .current_dir(&wt_dir)
            .status();
        if status.map(|s| s.success()).unwrap_or(false) {
            "success"
        } else {
            "failure"
        }
    } else {
        "failure"
    };

    let _ = Command::new("git")
        .args([
            "worktree",
            "remove",
            "--force",
            wt_dir.to_str().unwrap_or(""),
        ])
        .current_dir(repo_dir)
        .output();
    let _ = fs::remove_dir_all(&wt_parent);
    conclusion.to_string()
}

fn main() {
    if let Err(err) = real_main() {
        eprintln!("wicket error: {err}");
        process::exit(1);
    }
}

fn real_main() -> Result<(), String> {
    let cli = Cli::parse();
    let (sub_name, args) = match &cli.command {
        Commands::Policy(a) => ("policy", a),
        Commands::Judge(a) => ("judge", a),
        Commands::Publish(a) => ("publish", a),
        Commands::Check(a) => ("check", a),
        Commands::Preview(a) => ("preview", a),
    };

    let repo_dir = fs::canonicalize(&args.repo_dir).unwrap_or_else(|_| args.repo_dir.clone());
    let mut base_ref = args.base.clone();
    let mut head_ref = args.head.clone();
    let mut explicit_merge = args.merge_sha.clone();
    let mut pr_title = args.pr_title.clone();
    let mut pr_body = args.pr_body.clone();
    let mut pr_meta_opt = None;

    if let Some(pr_num) = args.pr {
        let token = env::var("GITHUB_TOKEN").unwrap_or_default();
        if token.is_empty() || args.github_repo.is_empty() {
            return Err(
                "--pr requires GITHUB_TOKEN and --github-repo / GITHUB_REPOSITORY".to_string(),
            );
        }
        let meta =
            fetch_github_pr_metadata(&args.github_api_url, &args.github_repo, pr_num, &token)?;
        if meta.base_ref != meta.default_branch {
            return Err(format!(
                "Unsupported PR base branch '{}' (Wicket gate enforces default branch '{}')",
                meta.base_ref, meta.default_branch
            ));
        }
        if let Some(exp_head) = args.expected_head_sha.as_deref().filter(|s| !s.is_empty()) {
            if meta.head_sha != exp_head {
                return Err(format!(
                    "Stale head_sha: PR #{pr_num} is now at {}, expected {exp_head}",
                    meta.head_sha
                ));
            }
        }
        if let Some(exp_base) = args.expected_base_sha.as_deref().filter(|s| !s.is_empty()) {
            if meta.base_sha != exp_base {
                return Err(format!(
                    "Stale base_sha: PR #{pr_num} base is now {}, expected {exp_base}",
                    meta.base_sha
                ));
            }
        }
        base_ref = meta.base_sha.clone();
        head_ref = meta.head_sha.clone();
        if explicit_merge.is_none() {
            explicit_merge = meta.merge_commit_sha.clone();
        }
        if pr_title.is_none() {
            pr_title = Some(meta.title.clone());
        }
        if pr_body.is_none() {
            pr_body = Some(meta.body.clone());
        }
        pr_meta_opt = Some(meta);
    }

    let verified_merge = resolve_verified_merge_candidate(
        &repo_dir,
        &base_ref,
        &head_ref,
        explicit_merge.as_deref(),
    )?;

    if let Some(exp_merge) = args.expected_merge_sha.as_deref().filter(|s| !s.is_empty()) {
        if verified_merge.merge_commit_sha != exp_merge {
            return Err(format!(
                "Stale merge_commit_sha: resolved {}, expected {exp_merge}",
                verified_merge.merge_commit_sha
            ));
        }
    }

    let manifest = extract_manifest_from_git(
        &repo_dir,
        &verified_merge.base_sha,
        &verified_merge.head_sha,
        Some(&verified_merge.merge_commit_sha),
        pr_title,
        pr_body,
    )?;

    let policy_res = load_policy_from_git_ref(&repo_dir, &verified_merge.base_sha);
    if let (Ok(pol), Some(exp_digest)) = (
        &policy_res,
        args.expected_policy_digest
            .as_deref()
            .filter(|s| !s.is_empty()),
    ) {
        if pol.policy_digest != exp_digest {
            return Err(format!(
                "Policy digest mismatch: resolved {}, expected {exp_digest}",
                pol.policy_digest
            ));
        }
    }

    if sub_name == "policy" {
        let out = match &policy_res {
            Ok(policy) => {
                let guard = evaluate_guard(&manifest, policy);
                let floor = evaluate_floor(&manifest, &guard, policy);
                json!({
                    "baseSha": manifest.base_sha,
                    "headSha": manifest.head_sha,
                    "mergeCommitSha": manifest.merge_commit_sha,
                    "policyDigest": policy.policy_digest,
                    "policyValid": true,
                    "guardTier": guard.guard_tier,
                    "floorTier": floor.floor_tier,
                    "baseTier": floor.base_tier,
                    "isSameRepo": pr_meta_opt.as_ref().map(|m| m.is_same_repo).unwrap_or(true),
                    "matchedRuleIds": floor.matched_rule_ids,
                    "reasons": guard.reasons.into_iter().chain(floor.reasons).collect::<Vec<_>>(),
                })
            }
            Err(err) => json!({
                "baseSha": manifest.base_sha,
                "headSha": manifest.head_sha,
                "mergeCommitSha": manifest.merge_commit_sha,
                "policyDigest": "invalid_policy",
                "policyValid": false,
                "guardTier": Tier::High,
                "floorTier": Tier::High,
                "baseTier": Tier::High,
                "isSameRepo": pr_meta_opt.as_ref().map(|m| m.is_same_repo).unwrap_or(false),
                "matchedRuleIds": ["POLICY_INVALID"],
                "reasons": [format!("POLICY_LOAD_FAILED:{err}")],
            }),
        };
        if let Some(gh_out) = &args.github_output {
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(gh_out)
                .map_err(|e| format!("Failed opening github_output file: {e}"))?;
            writeln!(
                f,
                "base_sha={}\nhead_sha={}\nmerge_sha={}\npolicy_digest={}\npolicy_valid={}\nbase_tier={}\nis_same_repo={}",
                out["baseSha"].as_str().unwrap_or(""),
                out["headSha"].as_str().unwrap_or(""),
                out["mergeCommitSha"].as_str().unwrap_or(""),
                out["policyDigest"].as_str().unwrap_or(""),
                out["policyValid"].as_bool().unwrap_or(false),
                out["baseTier"].as_str().unwrap_or("high"),
                out["isSameRepo"].as_bool().unwrap_or(false),
            )
            .map_err(|e| format!("Failed writing github_output file: {e}"))?;
        }
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
        return Ok(());
    }

    if sub_name == "judge" {
        let policy = policy_res?;
        let guard = evaluate_guard(&manifest, &policy);
        let floor = evaluate_floor(&manifest, &guard, &policy);
        let slice = build_context_slice(&manifest, &policy);
        let model_spec = args
            .models
            .clone()
            .or_else(|| env::var("WICKET_MODELS").ok())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "anthropic:claude-opus-5-5".to_string());
        let boxed_judges = resolve_configured_judges(&model_spec)?;
        let judge_refs: Vec<&dyn Judge> = boxed_judges.iter().map(|b| b.as_ref()).collect();
        let input = JudgeInput {
            policy_digest: policy.policy_digest.clone(),
            base_tier: floor.base_tier,
            manifest: manifest.clone(),
            slice,
            allowed_convention_ids: policy.conventions.iter().map(|c| c.id.clone()).collect(),
            conventions: policy.conventions.clone(),
            test_obligations: policy.test_obligations.clone(),
        };
        let verdict = evaluate_ratchet(
            &input,
            &policy,
            &judge_refs,
            Duration::from_millis(args.timeout_ms),
        );
        let raw_json = serde_json::to_string(&verdict).map_err(|e| e.to_string())?;
        let b64 = B64.encode(raw_json.as_bytes());
        if let Some(gh_out) = &args.github_output {
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(gh_out)
                .map_err(|e| format!("Failed opening github_output file: {e}"))?;
            writeln!(f, "ratchet_b64={b64}")
                .map_err(|e| format!("Failed writing github_output file: {e}"))?;
        }
        let out = json!({
            "verdict": verdict,
            "ratchet_b64": b64,
        });
        println!("{}", serde_json::to_string(&out).unwrap());
        return Ok(());
    }

    // `publish` / `check` / `preview`
    let mut reviews = Vec::new();
    let mut prior_attempts: Vec<PriorAttempt> = Vec::new();
    let checks: ChecksEvidence;

    if let (Some(pr_meta), Ok(policy)) = (&pr_meta_opt, &policy_res) {
        let token = env::var("GITHUB_TOKEN").unwrap_or_default();
        let wf_untouched = is_checks_workflow_untouched(&manifest, &policy.checks);
        checks = fetch_github_checks_evidence(
            &args.github_api_url,
            &args.github_repo,
            &manifest.base_sha,
            &manifest.head_sha,
            &manifest.merge_commit_sha,
            wf_untouched,
            &policy.checks,
            &token,
        )?;
        let (revs, priors) = fetch_github_reviews_and_priors(
            &args.github_api_url,
            &args.github_repo,
            pr_meta.number,
            &manifest.head_sha,
            &pr_meta.author_login,
            &pr_meta.default_branch,
            args.gate_workflow_path.as_deref(),
            policy,
            &token,
        )?;
        reviews = revs;
        prior_attempts = priors;
    } else if pr_meta_opt.is_some() {
        // Policy invalid on GitHub PR: still construct conservative untrusted checks evidence so we publish a red receipt!
        checks = ChecksEvidence {
            workflow_sha_trusted: false,
            conclusion: "missing".to_string(),
            tested_sha: None,
            tested_base_sha: None,
            tested_head_sha: None,
        };
    } else if sub_name == "check" {
        let conc = run_candidate_checks_in_clean_worktree(
            &repo_dir,
            &manifest.merge_commit_sha,
            args.test_cmd.as_deref(),
        );
        checks = ChecksEvidence {
            workflow_sha_trusted: match &policy_res {
                Ok(p) => is_checks_workflow_untouched(&manifest, &p.checks),
                Err(_) => false,
            },
            conclusion: conc,
            tested_sha: Some(manifest.merge_commit_sha.clone()),
            tested_base_sha: Some(manifest.base_sha.clone()),
            tested_head_sha: Some(manifest.head_sha.clone()),
        };
    } else {
        let conc = match args.checks.as_str() {
            "pass" | "success" => "success",
            "fail" | "failure" => "failure",
            "cancelled" => "cancelled",
            "skipped" => "skipped",
            _ => "missing",
        };
        checks = ChecksEvidence {
            workflow_sha_trusted: true,
            conclusion: conc.to_string(),
            tested_sha: Some(manifest.merge_commit_sha.clone()),
            tested_base_sha: Some(manifest.base_sha.clone()),
            tested_head_sha: Some(manifest.head_sha.clone()),
        };
    }

    let mut pre_ratchet: Option<RatchetVerdict> = None;
    let mut boxed_judges: Vec<Box<dyn Judge>> = Vec::new();

    if sub_name == "publish" {
        if let Ok(policy) = &policy_res {
            let guard = evaluate_guard(&manifest, policy);
            let floor = evaluate_floor(&manifest, &guard, policy);

            if floor.base_tier == Tier::High {
                pre_ratchet = Some(RatchetVerdict {
                    status: RatchetStatus::SkippedAlreadyHigh,
                    llm_tier: None,
                    models_run: Vec::new(),
                    cited_convention_ids: Vec::new(),
                    test_bloat: false,
                    human_checks: Vec::new(),
                    reasons: vec!["RATCHET_SKIPPED_BASE_HIGH".to_string()],
                    base_sha: manifest.base_sha.clone(),
                    head_sha: manifest.head_sha.clone(),
                    merge_commit_sha: manifest.merge_commit_sha.clone(),
                    policy_digest: policy.policy_digest.clone(),
                    base_tier: floor.base_tier,
                });
            } else if args.judge_result.as_deref() == Some("skipped")
                || (args.judge_result.is_none()
                    && args.ratchet_b64.as_deref().unwrap_or("").is_empty())
            {
                let cached = prior_attempts.iter().rev().find_map(|p| {
                    let rv = p.ratchet_verdict.as_ref()?;
                    if p.base_sha == manifest.base_sha
                        && p.head_sha == manifest.head_sha
                        && p.merge_commit_sha.as_deref() == Some(manifest.merge_commit_sha.as_str())
                        && p.policy_digest == policy.policy_digest
                        && rv.status == RatchetStatus::Evaluated
                        && rv.base_tier == floor.base_tier
                    {
                        Some(rv.clone())
                    } else {
                        None
                    }
                });
                pre_ratchet = Some(cached.unwrap_or(RatchetVerdict {
                    status: RatchetStatus::AwaitingDispatch,
                    llm_tier: None,
                    models_run: Vec::new(),
                    cited_convention_ids: Vec::new(),
                    test_bloat: false,
                    human_checks: Vec::new(),
                    reasons: vec!["RATCHET_AWAITING_AUTHORIZED_DISPATCH".to_string()],
                    base_sha: manifest.base_sha.clone(),
                    head_sha: manifest.head_sha.clone(),
                    merge_commit_sha: manifest.merge_commit_sha.clone(),
                    policy_digest: policy.policy_digest.clone(),
                    base_tier: floor.base_tier,
                }));
            } else if args
                .judge_result
                .as_deref()
                .map(|s| s != "success")
                .unwrap_or(false)
                || args.ratchet_b64.as_deref().unwrap_or("").is_empty()
            {
                pre_ratchet = Some(RatchetVerdict {
                    status: RatchetStatus::FailedClosed,
                    llm_tier: None,
                    models_run: Vec::new(),
                    cited_convention_ids: Vec::new(),
                    test_bloat: false,
                    human_checks: Vec::new(),
                    reasons: vec![format!(
                        "RATCHET_FAIL_CLOSED:judge_job_{}",
                        args.judge_result.as_deref().unwrap_or("missing_output")
                    )],
                    base_sha: manifest.base_sha.clone(),
                    head_sha: manifest.head_sha.clone(),
                    merge_commit_sha: manifest.merge_commit_sha.clone(),
                    policy_digest: policy.policy_digest.clone(),
                    base_tier: floor.base_tier,
                });
            } else {
                let b64_str = args.ratchet_b64.as_deref().unwrap_or("");
                let parsed = B64
                    .decode(b64_str.as_bytes())
                    .map_err(|e| format!("Invalid base64: {e}"))
                    .and_then(|bytes| String::from_utf8(bytes).map_err(|e| e.to_string()))
                    .and_then(|s| parse_ratchet_verdict(&s));
                pre_ratchet = Some(match parsed {
                    Ok(v) => v,
                    Err(err) => RatchetVerdict {
                        status: RatchetStatus::FailedClosed,
                        llm_tier: None,
                        models_run: Vec::new(),
                        cited_convention_ids: Vec::new(),
                        test_bloat: false,
                        human_checks: Vec::new(),
                        reasons: vec![format!("RATCHET_FAIL_CLOSED:{err}")],
                        base_sha: manifest.base_sha.clone(),
                        head_sha: manifest.head_sha.clone(),
                        merge_commit_sha: manifest.merge_commit_sha.clone(),
                        policy_digest: policy.policy_digest.clone(),
                        base_tier: floor.base_tier,
                    },
                });
            }
        }
    } else if policy_res.is_ok() {
        let spec = args
            .models
            .clone()
            .or_else(|| env::var("WICKET_MODELS").ok())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if sub_name == "preview" {
                    "offline".to_string()
                } else {
                    String::new()
                }
            });
        boxed_judges = resolve_configured_judges(&spec)?;
    }

    let judge_refs: Vec<&dyn Judge> = boxed_judges.iter().map(|b| b.as_ref()).collect();
    let policy_ref_res = policy_res.as_ref().map_err(|s| s.as_str());
    let receipt = route_with_policy_result(
        &manifest,
        policy_ref_res,
        &checks,
        &judge_refs,
        pre_ratchet.clone(),
        &prior_attempts,
        &reviews,
        Duration::from_millis(args.timeout_ms),
    );

    let (_, marker_digest) = serialize_prior_attempt_record(&receipt, pre_ratchet.as_ref());

    if args.publish_github_check {
        let token = env::var("GITHUB_TOKEN").unwrap_or_default();
        if token.is_empty() || args.github_repo.is_empty() {
            return Err(
                "--publish-github-check requires GITHUB_TOKEN and --github-repo".to_string(),
            );
        }
        publish_github_clearance_check(
            &args.github_api_url,
            &args.github_repo,
            &manifest.head_sha,
            Some(args.github_run_id.as_str()).filter(|s| !s.is_empty()),
            &receipt,
            pre_ratchet.as_ref(),
            &token,
        )?;
    }

    if let Some(digest_file) = &args.marker_digest_file {
        fs::write(digest_file, &marker_digest)
            .map_err(|e| format!("Failed writing marker digest file: {e}"))?;
    }

    if args.comment_pr {
        if let Some(pr_meta) = &pr_meta_opt {
            let token = env::var("GITHUB_TOKEN").unwrap_or_default();
            if token.is_empty() || args.github_repo.is_empty() {
                return Err("--comment-pr requires GITHUB_TOKEN and --github-repo".to_string());
            }
            upsert_github_pr_comment(
                &args.github_api_url,
                &args.github_repo,
                pr_meta.number,
                &receipt,
                &token,
            )?;
        }
    }

    if let Some(sum_path) = &args.summary_file {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(sum_path)
            .map_err(|e| format!("Failed opening summary file: {e}"))?;
        writeln!(f, "{}", format_markdown_receipt(&receipt))
            .map_err(|e| format!("Failed writing summary file: {e}"))?;
    }

    match args.format {
        OutputFormat::Markdown => println!("{}", format_markdown_receipt(&receipt)),
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&receipt).unwrap());
        }
    }

    if (sub_name == "check" || sub_name == "publish") && receipt.clearance_conclusion != "success" {
        process::exit(1);
    }

    Ok(())
}
