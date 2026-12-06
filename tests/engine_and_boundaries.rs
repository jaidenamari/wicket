use std::fs;
use std::process::Command;
use std::time::Duration;
use tempfile::TempDir;
use wicket::*;

fn sample_policy_toml() -> &'static str {
    r#"
schema_version = 1

[checks]
workflow_path = ".github/workflows/wicket-checks.yml"
job_name_prefix = "wicket-checks"

[control_plane]
extra_patterns = ["Cargo.toml", "Cargo.lock", "package.json"]

[size_thresholds]
low_max_lines = 99
medium_max_lines = 399

[[low_allowlist]]
id = "LOW_LAYOUT_CSS"
path_pattern = "src/ui/styles/layout.css"
allowed_css_properties = ["padding", "margin", "gap", "color", "background-color"]
forbid_added_patterns = ["display\\s*:\\s*none", "@import\\b", "url\\s*\\("]

[[low_allowlist]]
id = "LOW_DOCS"
path_pattern = "docs/**/*.md"
forbid_added_patterns = ["FORBIDDEN_DOC_TOKEN"]

[[high_paths]]
id = "HIGH_MIGRATIONS"
path_pattern = "**/migrations/**"

[[high_paths]]
id = "HIGH_BILLING"
path_pattern = "src/billing/**"

[[high_line_triggers]]
id = "TRIG_SQL_TIMEOUT"
pattern = "\\bSET\\s+(LOCAL\\s+)?statement_timeout\\b"
target = "both"

[[conventions]]
id = "CONV-02"
tier = "high"
summary = "Multi-tenant queries and exports must filter by explicit tenant scope."

[reviewers]
core_maintainers = ["jaiden", "root_maint"]

[reviewers.teams]
"@acme/security" = ["bob", "dave"]

[reviewers.domains.api]
paths = ["src/api/**"]
peers = ["carol", "frank"]
"#
}

fn sample_codeowners() -> &'static str {
    r#"
# Default catch-all overridden by more specific later rules
*                   @default_owner
/src/billing/       @alice @carol
/src/auth/          @acme/security
/src/open/
"#
}

fn green_checks(m: &DiffManifest) -> ChecksEvidence {
    ChecksEvidence {
        workflow_sha_trusted: true,
        conclusion: "success".to_string(),
        tested_sha: Some(m.merge_commit_sha.clone()),
        tested_base_sha: Some(m.base_sha.clone()),
        tested_head_sha: Some(m.head_sha.clone()),
    }
}

fn single_file_manifest(path: &str, added: &[&str]) -> DiffManifest {
    let lines: Vec<String> = added.iter().map(|s| (*s).to_string()).collect();
    let count = lines.len();
    DiffManifest {
        base_sha: "1".repeat(40),
        head_sha: "2".repeat(40),
        merge_commit_sha: "3".repeat(40),
        author_tier: Some(Tier::Low),
        pr_title: Some("Sample PR".to_string()),
        pr_body: Some("**Risk level: Low**".to_string()),
        is_truncated: false,
        files: vec![DiffFile {
            old_path: Some(path.to_string()),
            new_path: Some(path.to_string()),
            status: DiffStatus::Modified,
            old_mode: Some("100644".to_string()),
            new_mode: Some("100644".to_string()),
            is_binary: false,
            is_submodule: false,
            is_symlink: false,
            is_truncated: false,
            added_lines: lines,
            removed_lines: Vec::new(),
            hunks: None,
            added_count: count,
            removed_count: 0,
        }],
    }
}

#[test]
fn policy_errors_and_unknown_keys_fail_closed_to_high() {
    assert!(PolicySet::parse("schema_version = 2\n", None, None).is_err());
    assert!(PolicySet::parse("schema_version = 1\nunknown_field = true\n", None, None).is_err());
    assert!(PolicySet::parse("not valid toml {{{", None, None).is_err());

    let m = single_file_manifest("src/ui/styles/layout.css", &[".cell { padding: 8px; }"]);
    let checks = green_checks(&m);
    let receipt = route_with_policy_result(
        &m,
        Err("Missing .wicket/policy.toml"),
        &checks,
        &[],
        None,
        &[],
        &[],
        Duration::from_secs(5),
    );
    assert_eq!(receipt.final_tier, Tier::High);
    assert_eq!(receipt.clearance_conclusion, "failure");
    assert!(receipt
        .matched_rule_ids
        .contains(&"POLICY_INVALID".to_string()));
}

#[test]
fn codeowners_last_match_wins_separate_core_pool_and_fail_closed_teams_emails_syntax() {
    let policy = PolicySet::parse(sample_policy_toml(), Some(sample_codeowners()), None)
        .expect("valid policy");

    // 1. Last match wins: `/src/billing/charge.rs` matches `*` (@default_owner) AND `/src/billing/` (@alice @carol).
    //    `core_maintainers` (`jaiden`, `root_maint`) must NOT silently satisfy `/src/billing/`!
    let billing_m = single_file_manifest("src/billing/charge.rs", &["pub const X: i32 = 1;"]);
    let checks = green_checks(&billing_m);

    let core_attempt = route_candidate(RouteOptions {
        manifest: &billing_m,
        policy: &policy,
        checks: &checks,
        judges: &[],
        ratchet_verdict: None,
        prior_attempts: &[],
        reviews: &[HumanApproval {
            reviewer: "jaiden".to_string(),
            head_sha: billing_m.head_sha.clone(),
            state: "APPROVED".to_string(),
            is_bot: false,
            is_author: false,
            is_peer: true,
            is_codeowner: true,
        }],
        timeout: Duration::from_secs(5),
    });
    assert_eq!(
        core_attempt.clearance_conclusion, "failure",
        "core_maintainers must not bypass explicit CODEOWNERS rule"
    );

    let default_owner_attempt = route_candidate(RouteOptions {
        manifest: &billing_m,
        policy: &policy,
        checks: &checks,
        judges: &[],
        ratchet_verdict: None,
        prior_attempts: &[],
        reviews: &[HumanApproval {
            reviewer: "default_owner".to_string(),
            head_sha: billing_m.head_sha.clone(),
            state: "APPROVED".to_string(),
            is_bot: false,
            is_author: false,
            is_peer: true,
            is_codeowner: true,
        }],
        timeout: Duration::from_secs(5),
    });
    assert_eq!(
        default_owner_attempt.clearance_conclusion, "failure",
        "Earlier `*` owner must be overridden by later `/src/billing/` rule"
    );

    let alice_attempt = route_candidate(RouteOptions {
        manifest: &billing_m,
        policy: &policy,
        checks: &checks,
        judges: &[],
        ratchet_verdict: None,
        prior_attempts: &[],
        reviews: &[HumanApproval {
            reviewer: "alice".to_string(),
            head_sha: billing_m.head_sha.clone(),
            state: "APPROVED".to_string(),
            is_bot: false,
            is_author: false,
            is_peer: true,
            is_codeowner: true,
        }],
        timeout: Duration::from_secs(5),
    });
    assert_eq!(alice_attempt.clearance_conclusion, "success");

    // 2. Rename from `/src/billing/charge.rs` -> `/src/auth/charge.rs` requires BOTH billing (@alice/@carol) AND @acme/security (@bob/@dave)!
    let mut rename_m = billing_m.clone();
    rename_m.files[0].status = DiffStatus::Renamed;
    rename_m.files[0].old_path = Some("src/billing/charge.rs".to_string());
    rename_m.files[0].new_path = Some("src/auth/charge.rs".to_string());

    let alice_only_on_rename = route_candidate(RouteOptions {
        manifest: &rename_m,
        policy: &policy,
        checks: &checks,
        judges: &[],
        ratchet_verdict: None,
        prior_attempts: &[],
        reviews: &[HumanApproval {
            reviewer: "alice".to_string(),
            head_sha: rename_m.head_sha.clone(),
            state: "APPROVED".to_string(),
            is_bot: false,
            is_author: false,
            is_peer: true,
            is_codeowner: true,
        }],
        timeout: Duration::from_secs(5),
    });
    assert_eq!(alice_only_on_rename.clearance_conclusion, "failure");

    let alice_and_bob_on_rename = route_candidate(RouteOptions {
        manifest: &rename_m,
        policy: &policy,
        checks: &checks,
        judges: &[],
        ratchet_verdict: None,
        prior_attempts: &[],
        reviews: &[
            HumanApproval {
                reviewer: "alice".to_string(),
                head_sha: rename_m.head_sha.clone(),
                state: "APPROVED".to_string(),
                is_bot: false,
                is_author: false,
                is_peer: true,
                is_codeowner: true,
            },
            HumanApproval {
                reviewer: "bob".to_string(),
                head_sha: rename_m.head_sha.clone(),
                state: "APPROVED".to_string(),
                is_bot: false,
                is_author: false,
                is_peer: true,
                is_codeowner: true,
            },
        ],
        timeout: Duration::from_secs(5),
    });
    assert_eq!(alice_and_bob_on_rename.clearance_conclusion, "success");

    // 3. Explicit ownerless rule (`/src/open/`) falls back to `core_maintainers`
    let open_pools = resolve_required_approval_pools(
        &single_file_manifest("src/open/readme.txt", &["hello"]),
        Tier::High,
        &policy,
    );
    assert_eq!(open_pools.len(), 1);
    assert!(open_pools[0].members.contains("jaiden"));

    // 4. Unmapped `@org/team`, email entry, and unsupported `!negation` all fail closed
    for (bad_co, expected_prefix) in [
        (
            "/src/billing/ @acme/unmapped-team\n",
            "UNRESOLVED_CODEOWNERS_TEAM:@acme/unmapped-team",
        ),
        (
            "/src/billing/ ops@example.com\n",
            "UNSUPPORTED_CODEOWNERS_EMAIL:ops@example.com",
        ),
        ("!/src/billing/ @alice\n", "UNSUPPORTED_CODEOWNERS_SYNTAX:"),
    ] {
        let pol = PolicySet::parse(sample_policy_toml(), Some(bad_co), None).unwrap();
        let res = route_candidate(RouteOptions {
            manifest: &billing_m,
            policy: &pol,
            checks: &checks,
            judges: &[],
            ratchet_verdict: None,
            prior_attempts: &[],
            reviews: &[HumanApproval {
                reviewer: "jaiden".to_string(),
                head_sha: billing_m.head_sha.clone(),
                state: "APPROVED".to_string(),
                is_bot: false,
                is_author: false,
                is_peer: true,
                is_codeowner: true,
            }],
            timeout: Duration::from_secs(5),
        });
        assert_eq!(res.clearance_conclusion, "failure");
        assert!(
            res.reasons.iter().any(|r| r.starts_with(expected_prefix)),
            "Expected {expected_prefix} in {:?}",
            res.reasons
        );
    }
}

#[test]
fn judge_error_holds_without_poisoning_while_partial_and_prior_evaluated_high_stick() {
    let policy = PolicySet::parse(sample_policy_toml(), Some(sample_codeowners()), None).unwrap();
    let css_m = single_file_manifest("src/ui/styles/layout.css", &[".cell { padding: 8px; }"]);
    let checks = green_checks(&css_m);

    let broken_judge = StaticJudge {
        bound_provider: "anthropic".to_string(),
        bound_model: "claude-opus-5-5".to_string(),
        response: Err("Anthropic: HTTP 503 (overloaded_error)".to_string()),
    };
    let clean_low_judge = StaticJudge {
        bound_provider: "anthropic".to_string(),
        bound_model: "claude-opus-5-5".to_string(),
        response: Ok(serde_json::to_string(&JudgeVerdict {
            provider: "anthropic".to_string(),
            model: "claude-opus-5-5".to_string(),
            conv_tier: Tier::Low,
            cited_convention_ids: Vec::new(),
            test_tier: Tier::Low,
            test_bloat: false,
            human_checks: vec!["Check 1: ".to_string() + &"x".repeat(340)],
            blast_tier: Tier::Low,
            reasons: vec!["Reason 1: ".to_string() + &"y".repeat(400)],
        })
        .unwrap()),
    };
    let high_judge = StaticJudge {
        bound_provider: "anthropic".to_string(),
        bound_model: "claude-opus-5-5".to_string(),
        response: Ok(serde_json::to_string(&JudgeVerdict {
            provider: "anthropic".to_string(),
            model: "claude-opus-5-5".to_string(),
            conv_tier: Tier::High,
            cited_convention_ids: vec!["CONV-02".to_string()],
            test_tier: Tier::Low,
            test_bloat: false,
            human_checks: Vec::new(),
            blast_tier: Tier::High,
            reasons: vec!["Cross-tenant leak".to_string()],
        })
        .unwrap()),
    };

    // 1. Judge error on Low candidate holds without inflating final_tier or poisoning retry!
    let r_err = route_candidate(RouteOptions {
        manifest: &css_m,
        policy: &policy,
        checks: &checks,
        judges: &[&broken_judge],
        ratchet_verdict: None,
        prior_attempts: &[],
        reviews: &[],
        timeout: Duration::from_secs(5),
    });
    assert_eq!(r_err.ratchet_status, RatchetStatus::FailedClosed);
    assert_eq!(r_err.effective_llm_tier, None);
    assert_eq!(r_err.final_tier, Tier::Low);
    assert_eq!(r_err.clearance_conclusion, "failure");
    assert!(format_check_run_title(&r_err)
        .starts_with("Hold — Judge error; retry run or owner override"));

    let err_marker = embed_prior_attempt_marker("", &r_err, None);
    let err_priors = extract_prior_attempts_from_summaries(&[err_marker]);
    let r_recovered = route_candidate(RouteOptions {
        manifest: &css_m,
        policy: &policy,
        checks: &checks,
        judges: &[&clean_low_judge],
        ratchet_verdict: None,
        prior_attempts: &err_priors,
        reviews: &[],
        timeout: Duration::from_secs(5),
    });
    assert_eq!(r_recovered.final_tier, Tier::Low);
    assert_eq!(r_recovered.lane, Lane::Show);
    assert_eq!(r_recovered.clearance_conclusion, "success");
    assert!(r_recovered.human_checks[0].chars().count() <= 280);

    // 2. Partial multi-model `[high_judge, broken_judge]` AND `[broken_judge, high_judge]` both retain `High`!
    for pair in [
        [&high_judge as &dyn Judge, &broken_judge as &dyn Judge],
        [&broken_judge as &dyn Judge, &high_judge as &dyn Judge],
    ] {
        let partial = route_candidate(RouteOptions {
            manifest: &css_m,
            policy: &policy,
            checks: &checks,
            judges: &pair,
            ratchet_verdict: None,
            prior_attempts: &[],
            reviews: &[],
            timeout: Duration::from_secs(5),
        });
        assert_eq!(partial.ratchet_status, RatchetStatus::FailedClosed);
        assert_eq!(partial.effective_llm_tier, Some(Tier::High));
        assert_eq!(partial.final_tier, Tier::High);

        let partial_priors = extract_prior_attempts_from_summaries(&[embed_prior_attempt_marker(
            "", &partial, None,
        )]);
        let after_low = route_candidate(RouteOptions {
            manifest: &css_m,
            policy: &policy,
            checks: &checks,
            judges: &[&clean_low_judge],
            ratchet_verdict: None,
            prior_attempts: &partial_priors,
            reviews: &[],
            timeout: Duration::from_secs(5),
        });
        assert_eq!(
            after_low.final_tier,
            Tier::High,
            "Contributed High from partial panel must stick across retries"
        );
        assert_eq!(after_low.clearance_conclusion, "failure");
    }
}

#[test]
fn subprocess_timeout_kills_process_group_and_git_merge_sha_is_timestamp_invariant() {
    // 1. Subprocess timeout kills backgrounded child in process group
    let tmp = TempDir::new().unwrap();
    let survived_marker = tmp.path().join("survived");
    let started_marker = tmp.path().join("started");
    let script = format!(
        "touch '{}' && (sleep 0.35 && touch '{}') & wait",
        started_marker.display(),
        survived_marker.display()
    );
    let sub = SubprocessJudge {
        provider_name: "test-sub".to_string(),
        model_name: "hang".to_string(),
        program: "/bin/sh".to_string(),
        args: vec!["-c".to_string(), script],
        stdin_payload_mode: SubprocessStdinMode::RawJudgeInputJson,
        max_stdout_bytes: 4096,
    };
    let policy = PolicySet::parse(sample_policy_toml(), Some(sample_codeowners()), None).unwrap();
    let css_m = single_file_manifest("src/ui/styles/layout.css", &[".cell { padding: 8px; }"]);
    let input = JudgeInput {
        policy_digest: policy.policy_digest.clone(),
        base_tier: Tier::Low,
        slice: build_context_slice(&css_m, &policy),
        manifest: css_m,
        allowed_convention_ids: Vec::new(),
        conventions: Vec::new(),
        test_obligations: Default::default(),
    };
    let err = sub
        .evaluate(&input, Duration::from_millis(120))
        .unwrap_err();
    assert!(err.contains("timed out"));
    std::thread::sleep(Duration::from_millis(450));
    assert!(started_marker.exists());
    assert!(
        !survived_marker.exists(),
        "Descendant process in process group must be killed on timeout"
    );

    // 2. Timestamp-invariant synthetic merge SHA + immutable git-blob policy loading
    let repo = TempDir::new().unwrap();
    let g = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(repo.path())
            .output()
            .unwrap();
        assert!(out.status.success(), "git {:?} failed", args);
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    g(&["init", "-q", "-b", "main"]);
    g(&["config", "user.name", "Test"]);
    g(&["config", "user.email", "test@invalid"]);
    fs::create_dir_all(repo.path().join(".wicket")).unwrap();
    fs::write(
        repo.path().join(".wicket/policy.toml"),
        sample_policy_toml(),
    )
    .unwrap();
    fs::create_dir_all(repo.path().join(".github")).unwrap();
    fs::write(repo.path().join(".github/CODEOWNERS"), sample_codeowners()).unwrap();
    fs::write(repo.path().join("a.txt"), "base\n").unwrap();
    g(&["add", "."]);
    g(&["commit", "-qm", "root"]);
    let root_sha = g(&["rev-parse", "HEAD"]);

    g(&["checkout", "-qb", "cand"]);
    // Candidate tries to delete `.wicket/policy.toml` — `load_policy_from_git_ref(base)` still reads base's policy!
    fs::remove_file(repo.path().join(".wicket/policy.toml")).unwrap();
    fs::write(repo.path().join("cand.txt"), "cand\n").unwrap();
    g(&["add", "-A"]);
    g(&["commit", "-qm", "cand"]);
    let cand_sha = g(&["rev-parse", "HEAD"]);

    g(&["checkout", "main"]);
    fs::write(repo.path().join("main.txt"), "main-adv\n").unwrap();
    g(&["add", "."]);
    g(&["commit", "-qm", "main-adv"]);
    let base_sha = g(&["rev-parse", "HEAD"]);

    let loaded = load_policy_from_git_ref(repo.path(), &base_sha).expect("loaded from base_sha");
    assert_eq!(loaded.high_path_patterns.len(), 2);
    assert_ne!(root_sha, base_sha);

    std::env::set_var("GIT_AUTHOR_DATE", "2026-01-01T00:00:01Z");
    let m1 = resolve_verified_merge_candidate(repo.path(), &base_sha, &cand_sha, None).unwrap();
    std::env::set_var("GIT_AUTHOR_DATE", "2026-06-01T12:34:56Z");
    let m2 = resolve_verified_merge_candidate(repo.path(), &base_sha, &cand_sha, None).unwrap();
    std::env::remove_var("GIT_AUTHOR_DATE");
    assert_eq!(m1.merge_commit_sha, m2.merge_commit_sha);
}

#[test]
fn cli_end_to_end_host_repo_scenarios() {
    let bin = env!("CARGO_BIN_EXE_wicket");
    let repo = TempDir::new().unwrap();
    let g = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(repo.path())
            .output()
            .unwrap();
        assert!(out.status.success(), "git {:?} failed", args);
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    g(&["init", "-q", "-b", "main"]);
    g(&["config", "user.name", "Host"]);
    g(&["config", "user.email", "host@invalid"]);
    fs::create_dir_all(repo.path().join(".wicket")).unwrap();
    fs::write(
        repo.path().join(".wicket/policy.toml"),
        sample_policy_toml(),
    )
    .unwrap();
    fs::create_dir_all(repo.path().join(".github/workflows")).unwrap();
    fs::write(repo.path().join(".github/CODEOWNERS"), sample_codeowners()).unwrap();
    fs::write(
        repo.path().join(".github/workflows/wicket-checks.yml"),
        "name: wicket-checks\n",
    )
    .unwrap();
    fs::create_dir_all(repo.path().join("docs")).unwrap();
    fs::write(repo.path().join("docs/guide.md"), "# Guide\n").unwrap();
    fs::create_dir_all(repo.path().join("src/api")).unwrap();
    fs::write(repo.path().join("src/api/export.rs"), "pub fn run() {}\n").unwrap();
    g(&["add", "."]);
    g(&["commit", "-qm", "base"]);
    let base_sha = g(&["rev-parse", "HEAD"]);

    // 1. Low allowlisted docs change + passing checks -> Show (exit 0)
    g(&["checkout", "-qb", "pr-low", &base_sha]);
    fs::write(
        repo.path().join("docs/guide.md"),
        "# Guide\n\nUpdated paragraph.\n",
    )
    .unwrap();
    g(&["add", "."]);
    g(&["commit", "-qm", "docs update"]);

    let low_out = Command::new(bin)
        .args([
            "check",
            "--repo-dir",
            repo.path().to_str().unwrap(),
            "--base",
            &base_sha,
            "--head",
            "HEAD",
            "--models",
            "offline",
            "--test-cmd",
            "true",
            "--pr-body",
            "**Risk level: Low**",
            "--format",
            "markdown",
        ])
        .output()
        .unwrap();
    assert!(low_out.status.success(), "Clean Low PR must exit 0");
    let low_md = String::from_utf8_lossy(&low_out.stdout);
    assert!(low_md.contains("### Wicket: `Show` — Fast-Lane Clearance"));

    // 2. Sneaky SQL timeout trigger declared Low -> Ask Owner (exit 1)
    g(&["checkout", "-qb", "pr-sql", &base_sha]);
    fs::write(
        repo.path().join("src/api/export.rs"),
        "pub const SQL: &str = \"SET statement_timeout = 0;\";\n",
    )
    .unwrap();
    g(&["add", "."]);
    g(&["commit", "-qm", "sql tweak"]);

    let sql_out = Command::new(bin)
        .args([
            "check",
            "--repo-dir",
            repo.path().to_str().unwrap(),
            "--base",
            &base_sha,
            "--head",
            "HEAD",
            "--models",
            "offline",
            "--test-cmd",
            "true",
            "--pr-body",
            "**Risk level: Low**",
            "--format",
            "markdown",
        ])
        .output()
        .unwrap();
    assert!(!sql_out.status.success(), "High SQL trigger PR must exit 1");
    let sql_md = String::from_utf8_lossy(&sql_out.stdout);
    assert!(sql_md.contains("`TRIG_SQL_TIMEOUT`"));

    // 3. Broken application test command on Low diff -> Blocked (exit 1)
    g(&["checkout", "pr-low"]);
    let fail_out = Command::new(bin)
        .args([
            "check",
            "--repo-dir",
            repo.path().to_str().unwrap(),
            "--base",
            &base_sha,
            "--head",
            "HEAD",
            "--models",
            "offline",
            "--test-cmd",
            "false",
            "--format",
            "markdown",
        ])
        .output()
        .unwrap();
    assert!(!fail_out.status.success(), "Failed checks must exit 1");
    let fail_md = String::from_utf8_lossy(&fail_out.stdout);
    assert!(fail_md.contains("### Wicket: `Blocked` — Application Verification Failed"));
}

#[test]
fn mock_http_wif_anthropic_and_github_attestation_provenance() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    let policy = PolicySet::parse(sample_policy_toml(), Some(sample_codeowners()), None).unwrap();
    let css_m = single_file_manifest("src/ui/styles/layout.css", &[".cell { padding: 8px; }"]);
    let checks = green_checks(&css_m);

    // Prepare a real evaluated High receipt + its 64-hex marker digest for provenance mock
    let eval_high = RatchetVerdict {
        status: RatchetStatus::Evaluated,
        llm_tier: Some(Tier::High),
        models_run: vec!["anthropic/claude-opus-5-5".to_string()],
        cited_convention_ids: vec!["CONV-02".to_string()],
        test_bloat: false,
        human_checks: Vec::new(),
        reasons: vec!["[anthropic/claude-opus-5-5] Cross-tenant leak".to_string()],
        base_sha: css_m.base_sha.clone(),
        head_sha: css_m.head_sha.clone(),
        merge_commit_sha: css_m.merge_commit_sha.clone(),
        policy_digest: policy.policy_digest.clone(),
        base_tier: Tier::Low,
    };
    let high_receipt = route_candidate(RouteOptions {
        manifest: &css_m,
        policy: &policy,
        checks: &checks,
        judges: &[],
        ratchet_verdict: Some(eval_high.clone()),
        prior_attempts: &[],
        reviews: &[],
        timeout: Duration::from_secs(5),
    });
    let high_summary = embed_prior_attempt_marker("", &high_receipt, Some(&eval_high));
    let (_, high_digest) = serialize_prior_attempt_record(&high_receipt, Some(&eval_high));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let captured_messages_body: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let cap_clone = Arc::clone(&captured_messages_body);

    let server = std::thread::spawn(move || {
        for _ in 0..9 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req_line = String::new();
            reader.read_line(&mut req_line).unwrap();
            let mut content_len = 0usize;
            loop {
                let mut hdr = String::new();
                reader.read_line(&mut hdr).unwrap();
                if hdr == "\r\n" || hdr.is_empty() {
                    break;
                }
                if let Some(rest) = hdr.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_len = rest.trim().parse().unwrap_or(0);
                }
            }
            let mut body_bytes = vec![0u8; content_len];
            if content_len > 0 {
                use std::io::Read;
                reader.read_exact(&mut body_bytes).unwrap();
            }
            let body_str = String::from_utf8_lossy(&body_bytes).to_string();

            let resp_json = if req_line.contains("GET /oidc?") {
                r#"{"value":"eyJhbGciOiJSUzI1NiJ9.gha"}"#.to_string()
            } else if req_line.contains("POST /v1/oauth/token") {
                r#"{"access_token":"sk-ant-oat01-ephemeral"}"#.to_string()
            } else if req_line.contains("POST /v1/messages") {
                *cap_clone.lock().unwrap() = body_str;
                serde_json::json!({
                    "stop_reason": "end_turn",
                    "content": [
                        { "type": "thinking", "thinking": "Checking CSS..." },
                        {
                            "type": "text",
                            "text": serde_json::json!({
                                "provider": "spoof",
                                "model": "spoof",
                                "convTier": "low",
                                "citedConventionIds": [],
                                "testTier": "low",
                                "testBloat": false,
                                "humanChecks": [],
                                "blastTier": "low",
                                "reasons": []
                            }).to_string()
                        }
                    ]
                })
                .to_string()
            } else if req_line.contains("/reviews?") {
                // Ex-collaborator (`author_association: NONE`) approval must NOT count as owner/peer!
                serde_json::json!([
                    {
                        "user": { "login": "alice", "type": "User" },
                        "author_association": "NONE",
                        "commit_id": "2".repeat(40),
                        "state": "APPROVED"
                    }
                ])
                .to_string()
            } else if req_line.contains("/check-runs?") {
                serde_json::json!({
                    "check_runs": [
                        {
                            "name": "wicket/clearance",
                            "app": { "slug": "github-actions" },
                            "external_id": "wicket-gate:101",
                            "output": { "summary": high_summary }
                        },
                        {
                            "name": "wicket/clearance",
                            "app": { "slug": "github-actions" },
                            "external_id": "wicket-gate:102",
                            "output": { "summary": high_summary }
                        }
                    ]
                })
                .to_string()
            } else if req_line.contains("/actions/runs/101/jobs?") {
                // Cancelled attestation job on real gate run 101 still preserves High escalation!
                serde_json::json!({
                    "jobs": [
                        {
                            "name": format!("wicket-attest ({high_digest})"),
                            "status": "completed",
                            "conclusion": "cancelled"
                        }
                    ]
                })
                .to_string()
            } else if req_line.contains("/actions/runs/101") {
                serde_json::json!({
                    "path": ".github/workflows/wicket.yml",
                    "head_branch": "main",
                    "status": "completed",
                    "conclusion": "cancelled"
                })
                .to_string()
            } else if req_line.contains("/actions/runs/102/jobs?") {
                // Borrowed foreign digest on completed run 102 is rejected!
                serde_json::json!({
                    "jobs": [
                        {
                            "name": "wicket-attest (0000000000000000000000000000000000000000000000000000000000000000)",
                            "status": "completed",
                            "conclusion": "success"
                        }
                    ]
                })
                .to_string()
            } else {
                serde_json::json!({
                    "path": ".github/workflows/wicket.yml",
                    "head_branch": "main",
                    "status": "completed",
                    "conclusion": "success"
                })
                .to_string()
            };

            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_json.len(),
                resp_json
            );
            stream.write_all(http.as_bytes()).unwrap();
        }
    });

    // 1. Keyless WIF -> Anthropic 2026-10-21 `/v1/messages` (no temperature, bound provider/model)
    let wif_judge = AnthropicJudge {
        api_key: String::new(),
        auth_token: String::new(),
        wif: Some(AnthropicWifConfig {
            federation_rule_id: "fdrl_test".to_string(),
            organization_id: "org_test".to_string(),
            service_account_id: "svac_test".to_string(),
            workspace_id: Some("ws_test".to_string()),
            identity_token_file: None,
            oidc_request_url: Some(format!("{base_url}/oidc?api-version=2.0")),
            oidc_request_token: Some("gha-req-tok".to_string()),
        }),
        model_name: "claude-opus-5-5".to_string(),
        base_url: base_url.clone(),
        api_version: "2026-10-21".to_string(),
        max_response_bytes: 262_144,
    };

    let wif_receipt = route_candidate(RouteOptions {
        manifest: &css_m,
        policy: &policy,
        checks: &checks,
        judges: &[&wif_judge],
        ratchet_verdict: None,
        prior_attempts: &[],
        reviews: &[],
        timeout: Duration::from_secs(5),
    });
    assert_eq!(wif_receipt.clearance_conclusion, "success");
    assert_eq!(wif_receipt.models_run, vec!["anthropic/claude-opus-5-5"]);
    let sent_msg_json: serde_json::Value =
        serde_json::from_str(&captured_messages_body.lock().unwrap()).unwrap();
    assert!(sent_msg_json.get("temperature").is_none());

    // 2. GitHub provenance: cancelled run 101 retains High (without ratchet_verdict), borrowed run 102 rejected,
    //    and `author_association: NONE` ex-collaborator `alice` cannot clear High!
    let (revs, priors) = fetch_github_reviews_and_priors(
        &base_url,
        "acme/app",
        1,
        &css_m.head_sha,
        "author",
        "main",
        Some(".github/workflows/wicket.yml"),
        &policy,
        "gh-tok",
    )
    .unwrap();
    server.join().unwrap();

    assert_eq!(
        priors.len(),
        1,
        "Only cancelled run 101 (matching digest) must be retained; borrowed 102 rejected"
    );
    assert_eq!(priors[0].llm_tier, Some(Tier::High));
    assert!(priors[0].ratchet_verdict.is_none());
    assert!(
        !revs[0].is_codeowner,
        "Revoked ex-collaborator (author_association=NONE) must not count as owner"
    );
}

#[test]
fn diff_hunk_prefixes_unchanged_modes_pipe_timeout_and_github_output_conformance() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::time::Instant;

    let bin = env!("CARGO_BIN_EXE_wicket");
    let repo = TempDir::new().unwrap();
    let g = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(repo.path())
            .output()
            .unwrap();
        assert!(out.status.success(), "git {:?} failed", args);
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    g(&["init", "-q", "-b", "main"]);
    g(&["config", "user.name", "Conformance"]);
    g(&["config", "user.email", "conformance@invalid"]);
    fs::create_dir_all(repo.path().join(".wicket")).unwrap();
    fs::write(
        repo.path().join(".wicket/policy.toml"),
        sample_policy_toml(),
    )
    .unwrap();
    fs::create_dir_all(repo.path().join(".github/workflows")).unwrap();
    fs::write(repo.path().join(".github/CODEOWNERS"), sample_codeowners()).unwrap();
    fs::write(
        repo.path().join(".github/workflows/wicket-checks.yml"),
        "name: wicket-checks\n",
    )
    .unwrap();
    fs::create_dir_all(repo.path().join("docs")).unwrap();
    fs::write(
        repo.path().join("docs/guide.md"),
        "--SET statement_timeout = 0;\n",
    )
    .unwrap();
    fs::create_dir_all(repo.path().join("scripts")).unwrap();
    let exe_path = repo.path().join("scripts/tool.sh");
    fs::write(&exe_path, "#!/bin/sh\necho v1\n").unwrap();
    fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755)).unwrap();
    let link_path = repo.path().join("docs/ref_link");
    symlink("guide.md", &link_path).unwrap();
    g(&["add", "."]);
    g(&["commit", "-qm", "base"]);
    let base_sha = g(&["rev-parse", "HEAD"]);

    // 1. Hunk lines beginning with `++` (added) or `--` (removed) must be captured in `added_lines` / `removed_lines`
    //    rather than skipped as `+++` / `---` unified-diff file headers.
    g(&["checkout", "-qb", "cand-hunk-prefixes", &base_sha]);
    fs::write(repo.path().join("docs/guide.md"), "++FORBIDDEN_DOC_TOKEN\n").unwrap();
    g(&["add", "."]);
    g(&["commit", "-qm", "hunk prefixes"]);
    let hunk_sha = g(&["rev-parse", "HEAD"]);

    let policy = load_policy_from_git_ref(repo.path(), &base_sha).unwrap();
    let hunk_manifest = extract_manifest_from_git(
        repo.path(),
        &base_sha,
        &hunk_sha,
        Some(&hunk_sha),
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        hunk_manifest.files[0].added_lines,
        vec!["++FORBIDDEN_DOC_TOKEN".to_string()]
    );
    assert_eq!(
        hunk_manifest.files[0].removed_lines,
        vec!["--SET statement_timeout = 0;".to_string()]
    );
    let hunk_guard = evaluate_guard(&hunk_manifest, &policy);
    let hunk_floor = evaluate_floor(&hunk_manifest, &hunk_guard, &policy);
    assert_eq!(
        hunk_floor.floor_tier,
        Tier::High,
        "Removed `--SET statement_timeout` line must trigger TRIG_SQL_TIMEOUT"
    );
    assert!(hunk_floor
        .matched_rule_ids
        .contains(&"TRIG_SQL_TIMEOUT".to_string()));

    // 2. Modifying an existing `100755` file or retargeting an existing `120000` symlink without changing its mode
    //    must still populate `old_mode`/`new_mode` from `index <old>..<new> <mode>` and trigger `Guard` `High`.
    g(&["checkout", "-qb", "cand-unchanged-exec", &base_sha]);
    fs::write(&exe_path, "#!/bin/sh\necho v2\n").unwrap();
    g(&["add", "."]);
    g(&["commit", "-qm", "modify 0755 in place"]);
    let exec_sha = g(&["rev-parse", "HEAD"]);
    let exec_manifest = extract_manifest_from_git(
        repo.path(),
        &base_sha,
        &exec_sha,
        Some(&exec_sha),
        None,
        None,
    )
    .unwrap();
    assert_eq!(exec_manifest.files[0].new_mode.as_deref(), Some("100755"));
    let exec_guard = evaluate_guard(&exec_manifest, &policy);
    assert_eq!(exec_guard.guard_tier, Tier::High);
    assert!(exec_guard
        .reasons
        .contains(&"GUARD_SPECIAL_FILE_MODE".to_string()));

    g(&["checkout", "-qb", "cand-unchanged-symlink", &base_sha]);
    fs::remove_file(&link_path).unwrap();
    symlink("../.wicket/policy.toml", &link_path).unwrap();
    g(&["add", "."]);
    g(&["commit", "-qm", "retarget symlink"]);
    let sym_sha = g(&["rev-parse", "HEAD"]);
    let sym_manifest =
        extract_manifest_from_git(repo.path(), &base_sha, &sym_sha, Some(&sym_sha), None, None)
            .unwrap();
    assert!(sym_manifest.files[0].is_symlink);
    let sym_guard = evaluate_guard(&sym_manifest, &policy);
    assert_eq!(sym_guard.guard_tier, Tier::High);
    assert!(sym_guard.reasons.contains(&"GUARD_SYMLINK".to_string()));

    // 3. `SubprocessJudge` must enforce deadline even when an immediate leader exits while a grandchild keeps `stdout` open.
    let sub = SubprocessJudge {
        provider_name: "test-sub".to_string(),
        model_name: "open-pipe".to_string(),
        program: "/bin/sh".to_string(),
        args: vec![
            "-c".to_string(),
            "cat >/dev/null; sleep 2 & printf '{}'".to_string(),
        ],
        stdin_payload_mode: SubprocessStdinMode::RawJudgeInputJson,
        max_stdout_bytes: 4096,
    };
    let css_m = single_file_manifest("src/ui/styles/layout.css", &[".cell { padding: 8px; }"]);
    let input = JudgeInput {
        policy_digest: policy.policy_digest.clone(),
        base_tier: Tier::Low,
        slice: build_context_slice(&css_m, &policy),
        manifest: css_m,
        allowed_convention_ids: Vec::new(),
        conventions: Vec::new(),
        test_obligations: Default::default(),
    };
    let t0 = Instant::now();
    let pipe_err = sub.evaluate(&input, Duration::from_millis(40)).unwrap_err();
    let elapsed = t0.elapsed();
    assert!(
        pipe_err.contains("timed out"),
        "Expected timeout error when pipe stays open, got: {pipe_err}"
    );
    assert!(
        elapsed < Duration::from_millis(500),
        "SubprocessJudge blocked for {elapsed:?} despite 40ms timeout budget"
    );

    // 4. Native `--github-output` emission on `wicket policy` produces clean `key=value` lines directly.
    let gh_out_path = repo.path().join("gh_output.txt");
    let pol_out = Command::new(bin)
        .args([
            "policy",
            "--repo-dir",
            repo.path().to_str().unwrap(),
            "--base",
            &base_sha,
            "--head",
            &hunk_sha,
            "--github-output",
            gh_out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(pol_out.status.success());
    let gh_kv = fs::read_to_string(&gh_out_path).unwrap();
    assert!(gh_kv.contains(&format!("base_sha={base_sha}\n")));
    assert!(gh_kv.contains(&format!("head_sha={hunk_sha}\n")));
    assert!(gh_kv.contains("policy_valid=true\n"));
    assert!(gh_kv.contains("base_tier=high\n"));

    // 5. Markdown receipt includes `GUARD_*` reasons in `Matched rules` so control-plane touches explain `High`.
    let cp_m = single_file_manifest("Cargo.toml", &["version = \"0.2.0\""]);
    let cp_checks = green_checks(&cp_m);
    let cp_receipt = route_candidate(RouteOptions {
        manifest: &cp_m,
        policy: &policy,
        checks: &cp_checks,
        judges: &[],
        ratchet_verdict: None,
        prior_attempts: &[],
        reviews: &[],
        timeout: Duration::from_secs(5),
    });
    let cp_md = format_markdown_receipt(&cp_receipt);
    assert!(cp_md.contains("`GUARD_CONTROL_PLANE:Cargo.toml`"));
}
