use crate::glob::{match_glob, normalize_repo_path};
use crate::types::{DiffManifest, DiffStatus, GuardResult, PolicySet, Tier};
use std::collections::BTreeSet;

fn is_regular_non_exec_mode(mode: &Option<String>) -> bool {
    matches!(mode.as_deref(), None | Some("100644"))
}

/// Evaluate Control-Plane Guard over a candidate diff manifest:
/// - Forces `High` on empty or truncated diffs, invalid/traversal paths, symlinks, submodules,
///   executable/non-regular file modes, binary files, unknown diff statuses, or any touch (old OR new path)
///   matching `policy.control_plane_patterns`.
pub fn evaluate_guard(manifest: &DiffManifest, policy: &PolicySet) -> GuardResult {
    let mut reasons = BTreeSet::new();

    if manifest.is_truncated {
        reasons.insert("GUARD_TRUNCATED_MANIFEST".to_string());
    }
    if manifest.files.is_empty() {
        reasons.insert("GUARD_EMPTY_DIFF".to_string());
    }

    for f in &manifest.files {
        if f.is_truncated {
            reasons.insert("GUARD_TRUNCATED_FILE".to_string());
        }
        if f.is_binary {
            reasons.insert("GUARD_BINARY_FILE".to_string());
        }
        if f.is_symlink {
            reasons.insert("GUARD_SYMLINK".to_string());
        }
        if f.is_submodule {
            reasons.insert("GUARD_SUBMODULE".to_string());
        }
        if f.status == DiffStatus::Unknown {
            reasons.insert("GUARD_UNKNOWN_STATUS".to_string());
        }
        if !is_regular_non_exec_mode(&f.old_mode) || !is_regular_non_exec_mode(&f.new_mode) {
            reasons.insert("GUARD_SPECIAL_FILE_MODE".to_string());
        }
        if f.old_path.is_none() && f.new_path.is_none() {
            reasons.insert("GUARD_MISSING_PATHS".to_string());
        }

        for raw in [&f.old_path, &f.new_path].into_iter().flatten() {
            match normalize_repo_path(raw) {
                None => {
                    reasons.insert(format!("GUARD_INVALID_PATH:{raw}"));
                }
                Some(norm) => {
                    for pat in &policy.control_plane_patterns {
                        if match_glob(&norm, pat) {
                            reasons.insert(format!("GUARD_CONTROL_PLANE:{norm}"));
                        }
                    }
                }
            }
        }
    }

    let guard_tier = if reasons.is_empty() {
        Tier::Low
    } else {
        Tier::High
    };

    GuardResult {
        guard_tier,
        reasons: reasons.into_iter().collect(),
    }
}
