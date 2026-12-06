use crate::prompt::truncate_chars;
use crate::types::{ClearanceReceipt, Lane, RatchetStatus, Tier};
use std::collections::BTreeSet;

pub fn format_check_run_title(receipt: &ClearanceReceipt) -> String {
    let declared = receipt.author_tier.map(|t| t.as_str()).unwrap_or("none");

    if !receipt.checks_accepted {
        if receipt
            .reasons
            .iter()
            .any(|r| r == "CHECKS_NOT_ACCEPTED:failure")
        {
            return "Blocked — Application verification checks failed".to_string();
        }
        if receipt
            .reasons
            .iter()
            .any(|r| r == "CHECKS_NOT_ACCEPTED:sha_mismatch")
        {
            return "Blocked — Checks ran on an outdated merge commit".to_string();
        }
        return "Blocked — Verification checks incomplete or untrusted".to_string();
    }

    if receipt.ratchet_status == RatchetStatus::AwaitingDispatch {
        return format!(
            "Hold — Awaiting owner-authorized model run (declared={declared}, base={})",
            receipt.base_tier.as_str()
        );
    }

    if receipt.ratchet_status == RatchetStatus::FailedClosed {
        if receipt.clearance_conclusion == "success" {
            return format!(
                "Cleared — Judge error overridden by owner review (declared={declared} -> final={})",
                receipt.final_tier.as_str()
            );
        }
        return format!(
            "Hold — Judge error; retry run or owner override (declared={declared}, base={})",
            receipt.base_tier.as_str()
        );
    }

    if receipt.clearance_conclusion == "success" {
        if receipt.lane == Lane::Show {
            return format!("Show — Fast-lane cleared (declared={declared} -> final=low)");
        }
        let role = if receipt.lane == Lane::AskOwner {
            "owner"
        } else {
            "peer"
        };
        return format!(
            "Cleared — Required {role} review satisfied (declared={declared} -> final={})",
            receipt.final_tier.as_str()
        );
    }

    if receipt.lane == Lane::AskOwner {
        return format!(
            "Hold — CODEOWNERS / domain owner review required (declared={declared} -> final=high)"
        );
    }
    format!("Hold — Domain peer review required (declared={declared} -> final=medium)")
}

fn short_model_name(model_spec: &str) -> &str {
    match model_spec.split_once('/') {
        Some((_, rest)) => rest,
        None => model_spec,
    }
}

fn select_salient_rules(receipt: &ClearanceReceipt) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut deduped = Vec::new();
    for id in receipt
        .cited_convention_ids
        .iter()
        .chain(receipt.reasons.iter().filter(|r| r.starts_with("GUARD_")))
        .chain(receipt.matched_rule_ids.iter())
    {
        if id.starts_with("AUTHOR_FLOOR_") {
            continue;
        }
        if seen.insert(id.clone()) {
            deduped.push(id.clone());
        }
    }

    if receipt.final_tier == Tier::High {
        let high_only: Vec<String> = deduped
            .iter()
            .filter(|id| *id != "UNLISTED_PATH_DEFAULT_MEDIUM" && !id.starts_with("LOW_"))
            .cloned()
            .collect();
        if !high_only.is_empty() {
            return high_only.into_iter().take(6).collect();
        }
    } else if receipt.final_tier == Tier::Medium {
        let med_only: Vec<String> = deduped
            .iter()
            .filter(|id| !id.starts_with("LOW_"))
            .cloned()
            .collect();
        if !med_only.is_empty() {
            return med_only.into_iter().take(6).collect();
        }
    }

    deduped.into_iter().take(6).collect()
}

fn format_reviewer_list(pool: &[String]) -> String {
    pool.iter()
        .map(|p| format!("`{p}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn format_markdown_receipt(receipt: &ClearanceReceipt) -> String {
    let short_head = truncate_chars(&receipt.head_sha, 7);
    let short_base = truncate_chars(&receipt.base_sha, 7);
    let short_merge = truncate_chars(&receipt.merge_commit_sha, 7);
    let details_footer = format!(
        "<details><summary>Receipt</summary><code>{short_head}</code> on <code>{short_base}</code> · merge <code>{short_merge}</code> · policy <code>{}</code></details>",
        receipt.policy_digest
    );

    if !receipt.checks_accepted {
        let (heading, guidance) = if receipt
            .reasons
            .iter()
            .any(|r| r == "CHECKS_NOT_ACCEPTED:failure")
        {
            (
                "### Wicket: `Blocked` — Application Verification Failed",
                format!(
                    "Verification checks failed on merge commit `{short_merge}` · Fix failing tests before review."
                ),
            )
        } else if receipt
            .reasons
            .iter()
            .any(|r| r == "CHECKS_NOT_ACCEPTED:sha_mismatch")
        {
            (
                "### Wicket: `Blocked` — Checks Ran on Outdated Merge Commit",
                "Checks have not yet completed on the current merge commit · Wait for `wicket-checks` to finish.".to_string(),
            )
        } else {
            (
                "### Wicket: `Blocked` — Verification Checks Incomplete or Untrusted",
                "Trusted `wicket-checks` run has not passed yet · Wait for checks to finish before review.".to_string(),
            )
        };
        return format!("{heading}\n{guidance}\n\n{details_footer}");
    }

    let declared = receipt.author_tier.map(|t| t.as_str()).unwrap_or("none");
    let rules = select_salient_rules(receipt);
    let rules_inline = rules
        .iter()
        .map(|r| format!("`{r}`"))
        .collect::<Vec<_>>()
        .join(", ");
    let models = receipt
        .models_run
        .iter()
        .map(|m| format!("`{}`", short_model_name(m)))
        .collect::<Vec<_>>()
        .join(", ");

    if receipt.ratchet_status == RatchetStatus::AwaitingDispatch {
        let matched_suffix = if rules_inline.is_empty() {
            String::new()
        } else {
            format!(" · **Matched:** {rules_inline}")
        };
        return [
            "### Wicket: `Hold` — Awaiting Authorized Model Run".to_string(),
            format!(
                "**Base risk:** `{}` *(declared `{declared}`)* · **Checks:** passed{matched_suffix}",
                receipt.base_tier.as_str()
            ),
            "- **Next step:** Authorize the `wicket` workflow on the default branch to run the model check."
                .to_string(),
            String::new(),
            details_footer,
        ]
        .join("\n");
    }

    if receipt.ratchet_status == RatchetStatus::FailedClosed {
        if receipt.clearance_conclusion == "success" {
            return [
                "### Wicket: `Ask` — Judge Error (Owner Review Satisfied)".to_string(),
                format!(
                    "**Risk:** `{}` *(declared `{declared}`)* · **Checks:** passed · Cleared by owner approval on `{short_head}`.",
                    receipt.final_tier.as_str()
                ),
                String::new(),
                details_footer,
            ]
            .join("\n");
        }
        let fail_note = receipt
            .reasons
            .iter()
            .find_map(|r| r.strip_prefix("RATCHET_FAIL_CLOSED:"))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let reviewers = if receipt.reviewer_pool.is_empty() {
            String::new()
        } else {
            format!(" ({})", format_reviewer_list(&receipt.reviewer_pool))
        };
        let fail_suffix = fail_note.map(|n| format!(" · `{n}`")).unwrap_or_default();
        return [
            "### Wicket: `Hold` — Judge Error (Retry Run or Owner Override)".to_string(),
            format!(
                "**Base risk:** `{}` *(declared `{declared}`)* · **Checks:** passed{fail_suffix}",
                receipt.base_tier.as_str()
            ),
            format!("- **Next step:** Re-run `wicket` or approve as an owner{reviewers} to unlock merge."),
            String::new(),
            details_footer,
        ]
        .join("\n");
    }

    if receipt.lane == Lane::Show {
        let mut parts = Vec::new();
        if !rules_inline.is_empty() {
            parts.push(rules_inline);
        }
        if !models.is_empty() {
            parts.push(models);
        }
        let cleared_suffix = if parts.is_empty() {
            String::new()
        } else {
            format!(" · **Cleared by:** {}", parts.join(", "))
        };
        return [
            "### Wicket: `Show` — Ready to Merge".to_string(),
            format!(
                "**Risk:** `low` *(declared `{declared}`)* · **Checks:** passed{cleared_suffix}"
            ),
            String::new(),
            details_footer,
        ]
        .join("\n");
    }

    let (role_label, role_lower) = if receipt.lane == Lane::AskOwner {
        ("Owner", "owner")
    } else {
        ("Peer", "peer")
    };

    if receipt.clearance_conclusion == "success" {
        let matched_suffix = if rules_inline.is_empty() {
            String::new()
        } else {
            format!(" · **Matched:** {rules_inline}")
        };
        return [
            format!("### Wicket: `Ask` — {role_label} Review Satisfied"),
            format!(
                "**Risk:** `{}` *(declared `{declared}`)* · **Checks:** passed{matched_suffix}",
                receipt.final_tier.as_str()
            ),
            format!("Required {role_lower} approval recorded on `{short_head}` — ready to merge."),
            String::new(),
            details_footer,
        ]
        .join("\n");
    }

    let origin_note = if let Some(eff) = receipt.effective_llm_tier {
        if eff != receipt.base_tier {
            format!(
                "`{}` floor → raised by {}",
                receipt.base_tier.as_str(),
                if models.is_empty() {
                    "model"
                } else {
                    models.as_str()
                }
            )
        } else if models.is_empty() {
            "policy".to_string()
        } else {
            models.clone()
        }
    } else if receipt.ratchet_status == RatchetStatus::SkippedAlreadyHigh {
        "fixed rule, model skipped".to_string()
    } else {
        "policy".to_string()
    };

    let mut lines = vec![
        format!("### Wicket: `Ask` — {role_label} Review Required"),
        format!(
            "**Risk:** `{}` *(declared `{declared}` · {origin_note})* · **Checks:** passed",
            receipt.final_tier.as_str()
        ),
    ];

    if !rules_inline.is_empty() {
        lines.push(format!("- **Matched:** {rules_inline}"));
    }

    if let Some(finding) = receipt
        .reasons
        .iter()
        .filter(|r| r.starts_with('['))
        .filter_map(|r| r.split_once(']').map(|(_, rest)| rest.trim()))
        .find(|s| !s.is_empty())
    {
        lines.push(format!("- **Finding:** {finding}"));
    }

    if let Some(check) = receipt.human_checks.first() {
        lines.push(format!("- **Verify:** {check}"));
    }

    let policy_notes: Vec<&str> = receipt
        .reasons
        .iter()
        .filter(|r| {
            r.starts_with("UNRESOLVED_CODEOWNERS_TEAM:")
                || r.starts_with("UNSUPPORTED_CODEOWNERS_EMAIL:")
                || r.starts_with("UNSUPPORTED_CODEOWNERS_SYNTAX:")
                || *r == "NO_CONFIGURED_REVIEWERS"
        })
        .map(String::as_str)
        .collect();
    if !policy_notes.is_empty() {
        lines.push(format!("- **Notes:** {}", policy_notes.join("; ")));
    }

    let reviewers = if receipt.reviewer_pool.is_empty() {
        String::new()
    } else {
        format!(" ({})", format_reviewer_list(&receipt.reviewer_pool))
    };
    lines.push(format!(
        "- **Next step:** Approve this PR as an eligible {role_lower}{reviewers} — `wicket/clearance` clears automatically on approval."
    ));
    lines.push(String::new());
    lines.push(details_footer);

    lines.join("\n")
}
