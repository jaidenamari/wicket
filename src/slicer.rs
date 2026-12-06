use crate::glob::{match_glob, normalize_repo_path};
use crate::types::{ContextSlice, DiffManifest, PolicySet};
use regex::Regex;
use std::collections::BTreeSet;

fn is_test_path(norm_path: &str) -> bool {
    norm_path.starts_with("tests/")
        || norm_path.contains("/tests/")
        || norm_path.contains("/__tests__/")
        || norm_path.ends_with(".test.ts")
        || norm_path.ends_with(".test.tsx")
        || norm_path.ends_with(".spec.ts")
        || norm_path.ends_with(".prop.ts")
        || norm_path.ends_with("_test.rs")
        || norm_path.ends_with("_test.go")
}

/// Build deterministic `ContextSlice` facts for the Ratchet prompt and heuristic analyzer.
pub fn build_context_slice(manifest: &DiffManifest, policy: &PolicySet) -> ContextSlice {
    let mut touched_paths = BTreeSet::new();
    let mut shapes = BTreeSet::new();
    let mut prod_changed_lines: usize = 0;
    let mut test_changed_lines: usize = 0;
    let mut mock_signal_count: usize = 0;
    let mut assertion_signal_count: usize = 0;
    let mut exported_symbols = BTreeSet::new();

    let mock_re =
        Regex::new(r"\b(jest\.fn|vi\.fn|sinon\.stub|mock\.fn|mockResolvedValue|Mock[A-Z]\w*)\b")
            .expect("static regex");
    let assert_re =
        Regex::new(r"\b(assert!|assert_eq!|assert_ne!|prop_assert!|assert\.|expect\s*\()\b")
            .expect("static regex");
    let export_re = Regex::new(
        r"(?:^\s*export\s+(?:async\s+)?(?:function|class|const|type|interface)\s+([A-Za-z_][A-Za-z0-9_]*)|^\s*pub\s+(?:async\s+)?(?:fn|struct|enum|trait|type)\s+([A-Za-z_][A-Za-z0-9_]*))",
    )
    .expect("static regex");

    for f in &manifest.files {
        let primary_raw = f
            .new_path
            .as_deref()
            .or(f.old_path.as_deref())
            .unwrap_or("");
        let norm = normalize_repo_path(primary_raw).unwrap_or_else(|| primary_raw.to_string());
        if !norm.is_empty() {
            touched_paths.insert(norm.clone());
        }

        for raw in [&f.old_path, &f.new_path].into_iter().flatten() {
            if let Some(n) = normalize_repo_path(raw) {
                for (shape_name, ob) in &policy.test_obligations {
                    if ob.paths.iter().any(|p| match_glob(&n, p)) {
                        shapes.insert(shape_name.clone());
                    }
                }
            }
        }

        let changed = f
            .added_count
            .max(f.added_lines.len())
            .saturating_add(f.removed_count.max(f.removed_lines.len()));
        if is_test_path(&norm) {
            test_changed_lines = test_changed_lines.saturating_add(changed);
            for line in &f.added_lines {
                mock_signal_count += mock_re.find_iter(line).count();
                assertion_signal_count += assert_re.find_iter(line).count();
            }
        } else {
            prod_changed_lines = prod_changed_lines.saturating_add(changed);
            for line in &f.added_lines {
                if let Some(cap) = export_re.captures(line) {
                    if let Some(m) = cap.get(1).or_else(|| cap.get(2)) {
                        exported_symbols.insert(m.as_str().to_string());
                    }
                }
            }
        }
    }

    let test_to_code_ratio = if prod_changed_lines == 0 {
        0.0
    } else {
        ((test_changed_lines as f64 / prod_changed_lines as f64) * 100.0).round() / 100.0
    };

    ContextSlice {
        touched_paths: touched_paths.into_iter().collect(),
        shapes: shapes.into_iter().collect(),
        prod_changed_lines,
        test_changed_lines,
        test_to_code_ratio,
        mock_signal_count,
        assertion_signal_count,
        exported_symbols: exported_symbols.into_iter().take(32).collect(),
    }
}
