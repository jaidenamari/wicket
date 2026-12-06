use crate::prompt::truncate_chars;
use crate::types::{ClearanceReceipt, Lane, RatchetStatus};

fn ratchet_label(receipt: &ClearanceReceipt) -> &'static str {
    if let Some(t) = receipt.effective_llm_tier {
        t.as_str()
    } else {
        match receipt.ratchet_status {
            RatchetStatus::SkippedAlreadyHigh => "skipped_already_high",
            RatchetStatus::AwaitingDispatch => "awaiting_dispatch",
            RatchetStatus::Evaluated => "evaluated",
            RatchetStatus::FailedClosed => "failed_closed",
        }
    }
}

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

pub fn format_markdown_receipt(receipt: &ClearanceReceipt) -> String {
    let heading = if !receipt.checks_accepted {
        if receipt
            .reasons
            .iter()
            .any(|r| r == "CHECKS_NOT_ACCEPTED:failure")
        {
            "### Wicket: `Blocked` — Application Verification Failed".to_string()
        } else if receipt
            .reasons
            .iter()
            .any(|r| r == "CHECKS_NOT_ACCEPTED:sha_mismatch")
        {
            "### Wicket: `Blocked` — Checks Ran on Outdated Merge Commit".to_string()
        } else {
            "### Wicket: `Blocked` — Verification Checks Incomplete or Untrusted".to_string()
        }
    } else if receipt.ratchet_status == RatchetStatus::AwaitingDispatch {
        "### Wicket: `Hold` — Awaiting Authorized Model Run".to_string()
    } else if receipt.ratchet_status == RatchetStatus::FailedClosed {
        if receipt.clearance_conclusion == "success" {
            "### Wicket: `Ask` — Judge Error (Owner Review Satisfied)".to_string()
        } else {
            "### Wicket: `Hold` — Judge Error (Retry Run or Owner Override)".to_string()
        }
    } else {
        match receipt.lane {
            Lane::Show => "### Wicket: `Show` — Fast-Lane Clearance".to_string(),
            Lane::AskPeer => format!(
                "### Wicket: `Ask` — Peer Review {}",
                if receipt.clearance_conclusion == "success" {
                    "Satisfied"
                } else {
                    "Required"
                }
            ),
            Lane::AskOwner | Lane::Blocked => format!(
                "### Wicket: `Ask` — Owner Review {}",
                if receipt.clearance_conclusion == "success" {
                    "Satisfied"
                } else {
                    "Required"
                }
            ),
        }
    };

    let declared = receipt.author_tier.map(|t| t.as_str()).unwrap_or("none");
    let models_suffix = if receipt.models_run.is_empty() {
        String::new()
    } else {
        let joined = receipt
            .models_run
            .iter()
            .map(|m| format!("`{m}`"))
            .collect::<Vec<_>>()
            .join("+");
        format!(", models={joined}")
    };

    let mut lines = vec![
        heading,
        format!(
            "- **Candidate:** `{}` on base `{}` (merge `{}`, policy `{}`)",
            truncate_chars(&receipt.head_sha, 12),
            truncate_chars(&receipt.base_sha, 12),
            truncate_chars(&receipt.merge_commit_sha, 12),
            receipt.policy_digest
        ),
        format!(
            "- **Declared vs. Computed Risk:** `declared={declared}` | `guard={}` · `floor={}` · `ratchet={}` -> **`final={}`** (`checks={}`{models_suffix})",
            receipt.guard_tier.as_str(),
            receipt.floor_tier.as_str(),
            ratchet_label(receipt),
            receipt.final_tier.as_str(),
            if receipt.checks_accepted { "pass" } else { "fail" },
        ),
    ];

    let rule_tags: Vec<String> = receipt
        .cited_convention_ids
        .iter()
        .chain(receipt.reasons.iter().filter(|r| r.starts_with("GUARD_")))
        .chain(receipt.matched_rule_ids.iter())
        .filter(|id| !id.starts_with("AUTHOR_FLOOR_"))
        .take(8)
        .map(|t| format!("`{t}`"))
        .collect();
    if !rule_tags.is_empty() {
        lines.push(format!("- **Matched rules:** {}", rule_tags.join(", ")));
    }

    let notable_reasons: Vec<&String> = receipt
        .reasons
        .iter()
        .filter(|r| {
            r.starts_with('[')
                || r.starts_with("RATCHET_FAIL_CLOSED:")
                || r.starts_with("UNRESOLVED_CODEOWNERS_TEAM:")
                || r.starts_with("UNSUPPORTED_CODEOWNERS_EMAIL:")
                || r.starts_with("UNSUPPORTED_CODEOWNERS_SYNTAX:")
                || *r == "NO_CONFIGURED_REVIEWERS"
        })
        .take(3)
        .collect();
    if !notable_reasons.is_empty() {
        let joined = notable_reasons
            .into_iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        lines.push(format!("- **Notes:** {joined}"));
    }

    if !receipt.human_checks.is_empty() {
        let checks = receipt
            .human_checks
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        lines.push(format!("- **Verify manually:** {checks}"));
    }

    if receipt.ratchet_status == RatchetStatus::AwaitingDispatch && receipt.checks_accepted {
        lines.push(
            "- **Next step:** Run the `wicket` workflow (`workflow_dispatch` on default branch) with this PR number and head SHA to authorize model evaluation."
                .to_string(),
        );
    } else if !receipt.reviewer_pool.is_empty() && receipt.lane != Lane::Show {
        let handles = receipt
            .reviewer_pool
            .iter()
            .map(|p| format!("@{p}"))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("- **Eligible reviewers:** {handles}"));
    }

    lines.join("\n")
}
