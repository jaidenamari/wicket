use crate::codeowners::{
    make_satisfiable_pool, make_unsatisfiable_pool, resolve_codeowners_for_path,
    PathOwnerResolution,
};
use crate::floor::evaluate_floor;
use crate::glob::{match_glob, normalize_repo_path};
use crate::guard::evaluate_guard;
use crate::judges::Judge;
use crate::ratchet::evaluate_ratchet;
use crate::slicer::build_context_slice;
use crate::types::{
    ChecksEvidence, ClearanceReceipt, DiffManifest, HumanApproval, JudgeInput, Lane, PolicySet,
    PriorAttempt, RatchetStatus, RatchetVerdict, RequiredPool, Tier,
};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

fn normalized_core_maintainers(policy: &PolicySet) -> BTreeSet<String> {
    policy
        .reviewers
        .core_maintainers
        .iter()
        .map(|s| s.trim().trim_start_matches('@').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Resolve required per-surface / per-path approval pools for `pool_tier`:
/// - Evaluates both `old_path` and `new_path` independently so moving a file out of a protected directory
///   retains its old `CODEOWNERS` requirement.
/// - Fails closed (`unsatisfiable_reason`) on unmapped `@org/team` tokens, email owners, or uncovered paths
///   with no `core_maintainers`.
pub fn resolve_required_approval_pools(
    manifest: &DiffManifest,
    pool_tier: Tier,
    policy: &PolicySet,
) -> Vec<RequiredPool> {
    if pool_tier == Tier::Low {
        return Vec::new();
    }

    let core = normalized_core_maintainers(policy);
    let mut pools: Vec<RequiredPool> = Vec::new();
    let mut needs_core_pool = false;

    let mut norm_paths = Vec::new();
    for f in &manifest.files {
        if f.old_path.is_none() && f.new_path.is_none() {
            needs_core_pool = true;
        }
        for raw in [&f.old_path, &f.new_path].into_iter().flatten() {
            match normalize_repo_path(raw) {
                None => {
                    needs_core_pool = true;
                }
                Some(norm) => {
                    norm_paths.push(norm);
                }
            }
        }
    }

    if norm_paths.is_empty() {
        needs_core_pool = true;
    }

    for norm in &norm_paths {
        let is_cp = policy
            .control_plane_patterns
            .iter()
            .any(|pat| match_glob(norm, pat));
        if is_cp {
            needs_core_pool = true;
        }

        if pool_tier == Tier::High {
            match resolve_codeowners_for_path(norm, &policy.codeowners, &policy.reviewers) {
                PathOwnerResolution::Unsatisfiable(reason) => {
                    pools.push(make_unsatisfiable_pool(reason));
                }
                PathOwnerResolution::Matched(owners) => {
                    pools.push(make_satisfiable_pool(owners));
                }
                PathOwnerResolution::Unmatched => {
                    if !is_cp {
                        needs_core_pool = true;
                    }
                }
            }
        } else {
            // Medium (`ask-peer`): check configured `[reviewers.domains]`; fall back to CODEOWNERS for uncovered paths.
            let mut matched_domain = false;
            for dom in policy.reviewers.domains.values() {
                if dom.paths.iter().any(|pat| match_glob(norm, pat)) {
                    matched_domain = true;
                    let mut peer_set: BTreeSet<String> = dom
                        .peers
                        .iter()
                        .map(|s| s.trim().trim_start_matches('@').to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if peer_set.len() < 2 {
                        for fb in &dom.fallback {
                            let clean = fb.trim().trim_start_matches('@');
                            if !clean.is_empty() {
                                peer_set.insert(clean.to_string());
                            }
                        }
                    }
                    pools.push(make_satisfiable_pool(peer_set));
                }
            }

            if !matched_domain {
                match resolve_codeowners_for_path(norm, &policy.codeowners, &policy.reviewers) {
                    PathOwnerResolution::Unsatisfiable(reason) => {
                        pools.push(make_unsatisfiable_pool(reason));
                    }
                    PathOwnerResolution::Matched(owners) => {
                        pools.push(make_satisfiable_pool(owners));
                    }
                    PathOwnerResolution::Unmatched => {
                        needs_core_pool = true;
                    }
                }
            }
        }
    }

    if needs_core_pool || pools.is_empty() {
        pools.insert(0, make_satisfiable_pool(core));
    }

    // Deduplicate identical satisfiable member sets to keep pool checks compact
    let mut deduped: Vec<RequiredPool> = Vec::new();
    for p in pools {
        if !deduped.contains(&p) {
            deduped.push(p);
        }
    }
    deduped
}

pub fn resolve_all_trusted_reviewers(policy: &PolicySet) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut owners = normalized_core_maintainers(policy);
    for members in policy.reviewers.teams.values() {
        for m in members {
            let clean = m.trim().trim_start_matches('@');
            if !clean.is_empty() {
                owners.insert(clean.to_string());
            }
        }
    }
    for entry in &policy.codeowners.entries {
        for tok in &entry.owners {
            if let Some(stripped) = tok.strip_prefix('@') {
                if !stripped.contains('/') && !stripped.is_empty() {
                    owners.insert(stripped.to_string());
                }
            }
        }
    }

    let mut peers = owners.clone();
    for dom in policy.reviewers.domains.values() {
        for p in &dom.peers {
            let clean = p.trim().trim_start_matches('@');
            if !clean.is_empty() {
                peers.insert(clean.to_string());
            }
        }
        for fb in &dom.fallback {
            let clean = fb.trim().trim_start_matches('@');
            if !clean.is_empty() {
                peers.insert(clean.to_string());
            }
        }
    }

    (peers, owners)
}

/// Chronological PR review reduction on exact `head_sha`:
/// - Fails immediately if any required pool is unsatisfiable or empty.
/// - Excludes bots, author self-approvals, and outsiders outside trusted peer/owner sets.
/// - Ignores stale-commit `APPROVED` reviews without erasing active `CHANGES_REQUESTED` objections.
/// - Requires every required pool to have >=1 current-head approval.
pub fn has_valid_human_approval(
    head_sha: &str,
    pool_tier: Tier,
    reviews: &[HumanApproval],
    required_pools: &[RequiredPool],
    trusted_peers: &BTreeSet<String>,
    trusted_owners: &BTreeSet<String>,
) -> bool {
    if required_pools.is_empty() {
        return false;
    }
    if required_pools
        .iter()
        .any(|p| p.unsatisfiable_reason.is_some() || p.members.is_empty())
    {
        return false;
    }

    let mut latest_by_reviewer: BTreeMap<String, &HumanApproval> = BTreeMap::new();
    for rev in reviews {
        if rev.is_bot || rev.is_author {
            continue;
        }
        if rev.state == "COMMENTED" {
            continue;
        }
        let is_known_member = trusted_peers.contains(&rev.reviewer)
            || trusted_owners.contains(&rev.reviewer)
            || rev.is_peer
            || rev.is_codeowner;
        if !is_known_member {
            continue;
        }
        if rev.state == "APPROVED" && rev.head_sha != head_sha {
            continue;
        }
        latest_by_reviewer.insert(rev.reviewer.clone(), rev);
    }

    for rev in latest_by_reviewer.values() {
        if rev.state == "CHANGES_REQUESTED" {
            return false;
        }
    }

    let approved_reviewers: BTreeSet<String> = latest_by_reviewer
        .values()
        .filter(|rev| {
            if rev.state != "APPROVED" || rev.head_sha != head_sha {
                return false;
            }
            if pool_tier == Tier::High {
                trusted_owners.contains(&rev.reviewer) || rev.is_codeowner
            } else {
                trusted_peers.contains(&rev.reviewer)
                    || trusted_owners.contains(&rev.reviewer)
                    || rev.is_peer
                    || rev.is_codeowner
            }
        })
        .map(|rev| rev.reviewer.clone())
        .collect();

    required_pools
        .iter()
        .all(|pool| pool.members.iter().any(|m| approved_reviewers.contains(m)))
}

fn validate_supplied_ratchet_verdict(
    verdict: RatchetVerdict,
    manifest: &DiffManifest,
    policy: &PolicySet,
    computed_base_tier: Tier,
) -> RatchetVerdict {
    let fail_closed = |reason: &str| RatchetVerdict {
        status: RatchetStatus::FailedClosed,
        llm_tier: None,
        models_run: Vec::new(),
        cited_convention_ids: Vec::new(),
        test_bloat: false,
        human_checks: Vec::new(),
        reasons: vec![format!("RATCHET_FAIL_CLOSED:{reason}")],
        base_sha: manifest.base_sha.clone(),
        head_sha: manifest.head_sha.clone(),
        merge_commit_sha: manifest.merge_commit_sha.clone(),
        policy_digest: policy.policy_digest.clone(),
        base_tier: computed_base_tier,
    };

    if verdict.base_sha != manifest.base_sha
        || verdict.head_sha != manifest.head_sha
        || verdict.merge_commit_sha != manifest.merge_commit_sha
        || verdict.policy_digest != policy.policy_digest
        || verdict.base_tier != computed_base_tier
    {
        return fail_closed("verdict_envelope_mismatch");
    }

    match verdict.status {
        RatchetStatus::SkippedAlreadyHigh => {
            if computed_base_tier != Tier::High || verdict.llm_tier.is_some() {
                return fail_closed("invalid_skipped_already_high");
            }
        }
        RatchetStatus::AwaitingDispatch => {
            if computed_base_tier == Tier::High || verdict.llm_tier.is_some() {
                return fail_closed("invalid_awaiting_dispatch");
            }
        }
        RatchetStatus::Evaluated => {
            if computed_base_tier == Tier::High || verdict.llm_tier.is_none() {
                return fail_closed("invalid_evaluated_verdict");
            }
        }
        RatchetStatus::FailedClosed => {}
    }

    verdict
}

pub struct RouteOptions<'a> {
    pub manifest: &'a DiffManifest,
    pub policy: &'a PolicySet,
    pub checks: &'a ChecksEvidence,
    pub judges: &'a [&'a dyn Judge],
    pub ratchet_verdict: Option<RatchetVerdict>,
    pub prior_attempts: &'a [PriorAttempt],
    pub reviews: &'a [HumanApproval],
    pub timeout: Duration,
}

pub fn route_candidate(opts: RouteOptions<'_>) -> ClearanceReceipt {
    let guard = evaluate_guard(opts.manifest, opts.policy);
    let floor = evaluate_floor(opts.manifest, &guard, opts.policy);
    let slice = build_context_slice(opts.manifest, opts.policy);

    let ratchet = match opts.ratchet_verdict {
        Some(supplied) => {
            validate_supplied_ratchet_verdict(supplied, opts.manifest, opts.policy, floor.base_tier)
        }
        None => {
            let input = JudgeInput {
                policy_digest: opts.policy.policy_digest.clone(),
                base_tier: floor.base_tier,
                manifest: opts.manifest.clone(),
                slice,
                allowed_convention_ids: opts
                    .policy
                    .conventions
                    .iter()
                    .map(|c| c.id.clone())
                    .collect(),
                conventions: opts.policy.conventions.clone(),
                test_obligations: opts.policy.test_obligations.clone(),
            };
            evaluate_ratchet(&input, opts.policy, opts.judges, opts.timeout)
        }
    };

    let mut effective_llm_tier: Option<Tier> = ratchet.llm_tier;
    for prev in opts.prior_attempts {
        if prev.base_sha == opts.manifest.base_sha
            && prev.head_sha == opts.manifest.head_sha
            && prev.policy_digest == opts.policy.policy_digest
        {
            if let Some(prev_tier) = prev.llm_tier {
                effective_llm_tier = Some(match effective_llm_tier {
                    Some(cur) => cur.max(prev_tier),
                    None => prev_tier,
                });
            }
        }
    }

    let final_tier = match effective_llm_tier {
        Some(t) => floor.base_tier.max(t),
        None => floor.base_tier,
    };

    let sha_matches_candidate = opts
        .checks
        .tested_sha
        .as_deref()
        .map(|s| s == opts.manifest.merge_commit_sha)
        .unwrap_or(true)
        && opts
            .checks
            .tested_base_sha
            .as_deref()
            .map(|s| s == opts.manifest.base_sha)
            .unwrap_or(true)
        && opts
            .checks
            .tested_head_sha
            .as_deref()
            .map(|s| s == opts.manifest.head_sha)
            .unwrap_or(true);

    let checks_accepted = opts.checks.workflow_sha_trusted
        && opts.checks.conclusion == "success"
        && sha_matches_candidate;

    let awaiting_dispatch = ratchet.status == RatchetStatus::AwaitingDispatch;
    let judge_failed = ratchet.status == RatchetStatus::FailedClosed;

    let lane = if !checks_accepted {
        Lane::Blocked
    } else if awaiting_dispatch || judge_failed {
        Lane::AskOwner
    } else {
        match final_tier {
            Tier::Low => Lane::Show,
            Tier::Medium => Lane::AskPeer,
            Tier::High => Lane::AskOwner,
        }
    };

    let pool_tier = if awaiting_dispatch || judge_failed {
        Tier::High
    } else {
        final_tier
    };

    let required_pools = resolve_required_approval_pools(opts.manifest, pool_tier, opts.policy);
    let mut reviewer_pool_set = BTreeSet::new();
    let mut pool_reasons = BTreeSet::new();
    for p in &required_pools {
        for m in &p.members {
            reviewer_pool_set.insert(m.clone());
        }
        if let Some(r) = &p.unsatisfiable_reason {
            pool_reasons.insert(r.clone());
        }
    }

    let (trusted_peers, trusted_owners) = resolve_all_trusted_reviewers(opts.policy);
    let ask_approved = checks_accepted
        && !awaiting_dispatch
        && lane != Lane::Show
        && has_valid_human_approval(
            &opts.manifest.head_sha,
            pool_tier,
            opts.reviews,
            &required_pools,
            &trusted_peers,
            &trusted_owners,
        );

    let clearance_conclusion =
        if checks_accepted && !awaiting_dispatch && (lane == Lane::Show || ask_approved) {
            "success"
        } else {
            "failure"
        };

    let check_failure_tag = if !checks_accepted {
        if !sha_matches_candidate {
            Some("CHECKS_NOT_ACCEPTED:sha_mismatch".to_string())
        } else {
            Some(format!("CHECKS_NOT_ACCEPTED:{}", opts.checks.conclusion))
        }
    } else {
        None
    };

    let mut reasons_set = BTreeSet::new();
    for r in guard
        .reasons
        .into_iter()
        .chain(floor.reasons)
        .chain(ratchet.reasons)
        .chain(pool_reasons)
    {
        reasons_set.insert(r);
    }
    if let Some(tag) = check_failure_tag {
        reasons_set.insert(tag);
    }

    ClearanceReceipt {
        schema_version: 1,
        base_sha: opts.manifest.base_sha.clone(),
        head_sha: opts.manifest.head_sha.clone(),
        merge_commit_sha: opts.manifest.merge_commit_sha.clone(),
        policy_digest: opts.policy.policy_digest.clone(),
        author_tier: opts.manifest.author_tier,
        guard_tier: guard.guard_tier,
        floor_tier: floor.floor_tier,
        base_tier: floor.base_tier,
        ratchet_status: ratchet.status,
        current_llm_tier: ratchet.llm_tier,
        effective_llm_tier,
        final_tier,
        checks_accepted,
        lane,
        clearance_conclusion: clearance_conclusion.to_string(),
        reviewer_pool: reviewer_pool_set.into_iter().collect(),
        models_run: ratchet.models_run,
        cited_convention_ids: ratchet.cited_convention_ids,
        matched_rule_ids: floor.matched_rule_ids,
        test_bloat: ratchet.test_bloat,
        human_checks: ratchet.human_checks,
        reasons: reasons_set.into_iter().collect(),
    }
}

/// Route a candidate when policy loading itself may have failed (`Err(err)`):
/// missing, malformed, unknown-key, or unsupported-version `.wicket/policy.toml`
/// ALWAYS lands on `High` with `clearance_conclusion = "failure"` (never a default `Low`
/// and never clearable by an unresolvable reviewer pool!).
#[allow(clippy::too_many_arguments)]
pub fn route_with_policy_result(
    manifest: &DiffManifest,
    policy_result: Result<&PolicySet, &str>,
    checks: &ChecksEvidence,
    judges: &[&dyn Judge],
    ratchet_verdict: Option<RatchetVerdict>,
    prior_attempts: &[PriorAttempt],
    reviews: &[HumanApproval],
    timeout: Duration,
) -> ClearanceReceipt {
    match policy_result {
        Ok(policy) => route_candidate(RouteOptions {
            manifest,
            policy,
            checks,
            judges,
            ratchet_verdict,
            prior_attempts,
            reviews,
            timeout,
        }),
        Err(err) => {
            let clean_err = crate::ratchet::escape_plain_text(err, 220);
            let checks_ok = checks.workflow_sha_trusted && checks.conclusion == "success";
            ClearanceReceipt {
                schema_version: 1,
                base_sha: manifest.base_sha.clone(),
                head_sha: manifest.head_sha.clone(),
                merge_commit_sha: manifest.merge_commit_sha.clone(),
                policy_digest: "invalid_policy".to_string(),
                author_tier: manifest.author_tier,
                guard_tier: Tier::High,
                floor_tier: Tier::High,
                base_tier: Tier::High,
                ratchet_status: RatchetStatus::SkippedAlreadyHigh,
                current_llm_tier: None,
                effective_llm_tier: None,
                final_tier: Tier::High,
                checks_accepted: checks_ok,
                lane: if checks_ok {
                    Lane::AskOwner
                } else {
                    Lane::Blocked
                },
                clearance_conclusion: "failure".to_string(),
                reviewer_pool: Vec::new(),
                models_run: Vec::new(),
                cited_convention_ids: Vec::new(),
                matched_rule_ids: vec!["POLICY_INVALID".to_string()],
                test_bloat: false,
                human_checks: Vec::new(),
                reasons: vec![format!("POLICY_LOAD_FAILED:{clean_err}")],
            }
        }
    }
}
