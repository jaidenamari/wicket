use crate::judges::Judge;
use crate::prompt::{assert_lossless_prompt_manifest, truncate_chars};
use crate::types::{JudgeInput, JudgeVerdict, PolicySet, RatchetStatus, RatchetVerdict, Tier};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

const ALLOWED_VERDICT_KEYS: &[&str] = &[
    "provider",
    "model",
    "convTier",
    "citedConventionIds",
    "testTier",
    "testBloat",
    "humanChecks",
    "blastTier",
    "reasons",
];

pub fn escape_plain_text(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| match c {
            '\r' | '\n' | '\t' => ' ',
            '<' | '>' => ' ',
            other => other,
        })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_chars(&collapsed, max_chars)
}

fn extract_string_array(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Vec<String>, String> {
    let Some(val) = obj.get(key) else {
        return Err(format!("Missing required array field: {key}"));
    };
    let Some(arr) = val.as_array() else {
        return Err(format!("Invalid {key}: expected string[]"));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(format!("Invalid {key}: expected string[]"));
        };
        out.push(s.to_string());
    }
    Ok(out)
}

/// Validate a raw JSON `JudgeVerdict` with closed keys, strict tier enums, and commentary clipping:
/// - Over-long strings (`>280` chars) and extra items (`>10` `humanChecks`, `>16` `reasons`) clip cleanly
///   so verbose commentary never invalidates a valid model tier.
/// - Non-string array items, unknown keys, missing keys, or invalid tiers fail with field-named errors.
pub fn parse_judge_verdict(raw: &str, max_raw_bytes: usize) -> Result<JudgeVerdict, String> {
    if raw.len() > max_raw_bytes {
        return Err(format!(
            "Judge verdict payload exceeded {max_raw_bytes} bytes"
        ));
    }
    let val: Value = serde_json::from_str(raw).map_err(|e| format!("Malformed judge JSON: {e}"))?;
    let Some(obj) = val.as_object() else {
        return Err("Judge output must be a JSON object".to_string());
    };

    for key in obj.keys() {
        if !ALLOWED_VERDICT_KEYS.contains(&key.as_str()) {
            return Err(format!("Unknown key in judge verdict: {key}"));
        }
    }
    for req in ALLOWED_VERDICT_KEYS {
        if !obj.contains_key(*req) {
            return Err(format!("Missing key in judge verdict: {req}"));
        }
    }

    let provider = obj
        .get("provider")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty() && s.len() <= 80)
        .ok_or_else(|| "Invalid provider".to_string())?;

    let model = obj
        .get("model")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty() && s.len() <= 120)
        .ok_or_else(|| "Invalid model".to_string())?;

    let parse_tier_field = |field: &str| -> Result<Tier, String> {
        let raw_t = obj
            .get(field)
            .and_then(Value::as_str)
            .unwrap_or("<non-string>");
        Tier::parse_strict(raw_t).ok_or_else(|| {
            format!(
                "Invalid {field} in judge verdict: {}",
                truncate_chars(raw_t, 40)
            )
        })
    };

    let conv_tier = parse_tier_field("convTier")?;
    let test_tier = parse_tier_field("testTier")?;
    let blast_tier = parse_tier_field("blastTier")?;

    let Some(test_bloat) = obj.get("testBloat").and_then(Value::as_bool) else {
        return Err("Invalid testBloat boolean".to_string());
    };

    let cited = extract_string_array(obj, "citedConventionIds")?;
    if cited.len() > 64 || cited.iter().any(|s| s.len() > 120) {
        return Err(format!(
            "citedConventionIds exceeded bounds (items={}/64)",
            cited.len()
        ));
    }
    let human_checks_raw = extract_string_array(obj, "humanChecks")?;
    let reasons_raw = extract_string_array(obj, "reasons")?;

    Ok(JudgeVerdict {
        provider: escape_plain_text(provider, 80),
        model: escape_plain_text(model, 120),
        conv_tier,
        cited_convention_ids: cited
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        test_tier,
        test_bloat,
        human_checks: human_checks_raw
            .into_iter()
            .take(10)
            .map(|s| escape_plain_text(&s, 280))
            .filter(|s| !s.is_empty())
            .collect(),
        blast_tier,
        reasons: reasons_raw
            .into_iter()
            .take(16)
            .map(|s| escape_plain_text(&s, 280))
            .filter(|s| !s.is_empty())
            .collect(),
    })
}

/// Validate a serialized `RatchetVerdict` envelope passed from the isolated `judge` job or verified cache.
pub fn parse_ratchet_verdict(raw: &str) -> Result<RatchetVerdict, String> {
    let v: RatchetVerdict =
        serde_json::from_str(raw).map_err(|e| format!("Invalid RatchetVerdict JSON: {e}"))?;

    match v.status {
        RatchetStatus::SkippedAlreadyHigh => {
            if v.base_tier != Tier::High || v.llm_tier.is_some() {
                return Err(
                    "skipped_already_high requires baseTier == high and llmTier == null"
                        .to_string(),
                );
            }
        }
        RatchetStatus::AwaitingDispatch => {
            if v.base_tier == Tier::High || v.llm_tier.is_some() {
                return Err(
                    "awaiting_dispatch requires baseTier < high and llmTier == null".to_string(),
                );
            }
        }
        RatchetStatus::Evaluated => {
            if v.base_tier == Tier::High || v.llm_tier.is_none() {
                return Err(
                    "evaluated RatchetVerdict requires baseTier < high and non-null llmTier"
                        .to_string(),
                );
            }
        }
        RatchetStatus::FailedClosed => {}
    }

    if v.base_sha.is_empty()
        || v.head_sha.is_empty()
        || v.merge_commit_sha.is_empty()
        || v.policy_digest.is_empty()
    {
        return Err("RatchetVerdict missing candidate/policy envelope fields".to_string());
    }
    if v.models_run.len() > 16
        || v.models_run.iter().any(|s| s.len() > 200)
        || v.cited_convention_ids.len() > 32
        || v.cited_convention_ids.iter().any(|s| s.len() > 80)
        || v.human_checks.len() > 20
        || v.human_checks.iter().any(|s| s.chars().count() > 280)
        || v.reasons.len() > 64
        || v.reasons.iter().any(|s| s.chars().count() > 320)
    {
        return Err("Array bounds exceeded in RatchetVerdict".to_string());
    }

    Ok(v)
}

/// Stateless Monotone Ratchet:
/// - Skipped completely when `input.base_tier == High` (`0` judge calls).
/// - Runs `1..N` configured judges, anchoring convention escalations strictly to `policy.conventions`.
/// - Judge/API errors, timeouts, or schema failures hold clearance (`FailedClosed`) without inventing a
///   sticky `High` tier (`llm_tier` contains only tiers returned by valid evaluations).
pub fn evaluate_ratchet(
    input: &JudgeInput,
    policy: &PolicySet,
    judges: &[&dyn Judge],
    timeout: Duration,
) -> RatchetVerdict {
    if input.base_tier == Tier::High {
        return RatchetVerdict {
            status: RatchetStatus::SkippedAlreadyHigh,
            llm_tier: None,
            models_run: Vec::new(),
            cited_convention_ids: Vec::new(),
            test_bloat: false,
            human_checks: Vec::new(),
            reasons: vec!["RATCHET_SKIPPED_BASE_HIGH".to_string()],
            base_sha: input.manifest.base_sha.clone(),
            head_sha: input.manifest.head_sha.clone(),
            merge_commit_sha: input.manifest.merge_commit_sha.clone(),
            policy_digest: input.policy_digest.clone(),
            base_tier: input.base_tier,
        };
    }

    if judges.is_empty() {
        return RatchetVerdict {
            status: RatchetStatus::FailedClosed,
            llm_tier: None,
            models_run: Vec::new(),
            cited_convention_ids: Vec::new(),
            test_bloat: false,
            human_checks: Vec::new(),
            reasons: vec!["RATCHET_NO_JUDGES_CONFIGURED".to_string()],
            base_sha: input.manifest.base_sha.clone(),
            head_sha: input.manifest.head_sha.clone(),
            merge_commit_sha: input.manifest.merge_commit_sha.clone(),
            policy_digest: input.policy_digest.clone(),
            base_tier: input.base_tier,
        };
    }

    if let Err(err) = assert_lossless_prompt_manifest(&input.manifest) {
        return RatchetVerdict {
            status: RatchetStatus::FailedClosed,
            llm_tier: None,
            models_run: Vec::new(),
            cited_convention_ids: Vec::new(),
            test_bloat: false,
            human_checks: Vec::new(),
            reasons: vec![format!(
                "RATCHET_FAIL_CLOSED:{}",
                escape_plain_text(&err, 220)
            )],
            base_sha: input.manifest.base_sha.clone(),
            head_sha: input.manifest.head_sha.clone(),
            merge_commit_sha: input.manifest.merge_commit_sha.clone(),
            policy_digest: input.policy_digest.clone(),
            base_tier: input.base_tier,
        };
    }

    let rule_map: BTreeMap<&str, Tier> = policy
        .conventions
        .iter()
        .map(|c| (c.id.as_str(), c.tier))
        .collect();

    let mut combined_tier = Tier::Low;
    let mut any_evaluated = false;
    let mut failed_closed = false;
    let mut any_bloat = false;
    let mut models_run = Vec::new();
    let mut valid_conv_ids = BTreeSet::new();
    let mut human_checks = BTreeSet::new();
    let mut reasons = BTreeSet::new();

    for judge in judges {
        let bound_provider = escape_plain_text(judge.provider(), 80);
        let bound_model = escape_plain_text(judge.model(), 120);

        let eval_res = judge
            .evaluate(input, timeout)
            .and_then(|raw| parse_judge_verdict(&raw, 65_536));

        match eval_res {
            Ok(parsed) => {
                models_run.push(format!("{bound_provider}/{bound_model}"));

                let mut anchored_conv_tier = Tier::Low;
                let mut model_valid_ids = Vec::new();
                for id in &parsed.cited_convention_ids {
                    if let Some(&rule_tier) = rule_map.get(id.as_str()) {
                        valid_conv_ids.insert(id.clone());
                        model_valid_ids.push(id.clone());
                        anchored_conv_tier = anchored_conv_tier.max(rule_tier);
                    }
                }
                let effective_conv_tier = if !model_valid_ids.is_empty() {
                    parsed.conv_tier.max(anchored_conv_tier)
                } else {
                    Tier::Low
                };

                let bloat_floor = if parsed.test_bloat {
                    any_bloat = true;
                    reasons.insert("RATCHET_TEST_BLOAT_FLAGGED".to_string());
                    Tier::Medium
                } else {
                    Tier::Low
                };

                let model_tier = effective_conv_tier
                    .max(parsed.test_tier)
                    .max(bloat_floor)
                    .max(parsed.blast_tier);
                any_evaluated = true;
                combined_tier = combined_tier.max(model_tier);

                for hc in parsed.human_checks {
                    human_checks.insert(hc);
                }
                for r in parsed.reasons {
                    reasons.insert(truncate_chars(
                        &format!("[{bound_provider}/{bound_model}] {r}"),
                        300,
                    ));
                }
            }
            Err(err) => {
                failed_closed = true;
                reasons.insert(format!(
                    "RATCHET_FAIL_CLOSED:{}",
                    escape_plain_text(&err, 260)
                ));
            }
        }
    }

    models_run.sort();

    RatchetVerdict {
        status: if failed_closed {
            RatchetStatus::FailedClosed
        } else {
            RatchetStatus::Evaluated
        },
        llm_tier: if any_evaluated {
            Some(combined_tier)
        } else {
            None
        },
        models_run,
        cited_convention_ids: valid_conv_ids.into_iter().collect(),
        test_bloat: any_bloat,
        human_checks: human_checks.into_iter().collect(),
        reasons: reasons.into_iter().collect(),
        base_sha: input.manifest.base_sha.clone(),
        head_sha: input.manifest.head_sha.clone(),
        merge_commit_sha: input.manifest.merge_commit_sha.clone(),
        policy_digest: input.policy_digest.clone(),
        base_tier: input.base_tier,
    }
}
