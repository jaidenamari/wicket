use crate::types::{DiffFile, DiffHunk, DiffManifest, DiffStatus, Tier};
use regex::Regex;
use std::path::Path;
use std::process::Command;

fn unquote_git_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if !(trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2) {
        return trimmed.to_string();
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let mut bytes: Vec<u8> = Vec::with_capacity(inner.len());
    let chars: Vec<char> = inner.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '\\' || i + 1 >= chars.len() {
            let mut buf = [0u8; 4];
            bytes.extend_from_slice(chars[i].encode_utf8(&mut buf).as_bytes());
            i += 1;
            continue;
        }
        let next = chars[i + 1];
        if ('0'..='7').contains(&next) {
            let mut oct = String::new();
            let mut j = i + 1;
            while j < chars.len() && oct.len() < 3 && ('0'..='7').contains(&chars[j]) {
                oct.push(chars[j]);
                j += 1;
            }
            if let Ok(val) = u8::from_str_radix(&oct, 8) {
                bytes.push(val);
            }
            i = j;
            continue;
        }
        match next {
            'n' => bytes.push(b'\n'),
            'r' => bytes.push(b'\r'),
            't' => bytes.push(b'\t'),
            '\\' => bytes.push(b'\\'),
            '"' => bytes.push(b'"'),
            other => {
                let mut buf = [0u8; 4];
                bytes.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
            }
        }
        i += 2;
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn strip_git_prefix(raw: &str, prefix: &str) -> Option<String> {
    let unq = unquote_git_path(raw);
    if unq == "/dev/null" {
        return None;
    }
    Some(unq.strip_prefix(prefix).unwrap_or(&unq).to_string())
}

fn parse_diff_git_header(line: &str) -> (Option<String>, Option<String>) {
    let Some(rest) = line.strip_prefix("diff --git ") else {
        return (None, None);
    };
    if rest.starts_with('"') {
        // Quoted first token
        let mut idx = 1;
        let bytes = rest.as_bytes();
        while idx < bytes.len() {
            if bytes[idx] == b'\\' {
                idx += 2;
                continue;
            }
            if bytes[idx] == b'"' {
                break;
            }
            idx += 1;
        }
        if idx < bytes.len() {
            let first = &rest[..=idx];
            let second = rest[idx + 1..].trim();
            return (
                strip_git_prefix(first, "a/"),
                strip_git_prefix(second, "b/"),
            );
        }
    }
    if let Some(split_pos) = rest.find(" b/") {
        let first = &rest[..split_pos];
        let second = &rest[split_pos + 1..];
        return (
            strip_git_prefix(first, "a/"),
            strip_git_prefix(second, "b/"),
        );
    }
    if let Some(split_pos) = rest.find(" \"b/") {
        let first = &rest[..split_pos];
        let second = &rest[split_pos + 1..];
        return (
            strip_git_prefix(first, "a/"),
            strip_git_prefix(second, "b/"),
        );
    }
    let mut parts = rest.splitn(2, ' ');
    let a = parts.next().unwrap_or("");
    let b = parts.next().unwrap_or("");
    (strip_git_prefix(a, "a/"), strip_git_prefix(b, "b/"))
}

fn apply_mode_flags(file: &mut DiffFile) {
    for m in [&file.old_mode, &file.new_mode].into_iter().flatten() {
        if m == "120000" {
            file.is_symlink = true;
        }
        if m == "160000" {
            file.is_submodule = true;
        }
    }
}

/// Total, never-panicking unified `git diff` parser preserving ordered hunks and context lines.
pub fn parse_unified_diff(diff_text: &str) -> Vec<DiffFile> {
    let mut files: Vec<DiffFile> = Vec::new();
    let mut current: Option<DiffFile> = None;
    let mut current_hunk: Option<DiffHunk> = None;
    let mut in_hunk = false;

    for raw_line in diff_text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.starts_with("diff --git ") {
            if let Some(mut cur) = current.take() {
                if let Some(h) = current_hunk.take() {
                    cur.hunks.get_or_insert_with(Vec::new).push(h);
                }
                apply_mode_flags(&mut cur);
                files.push(cur);
            }
            let (old_path, new_path) = parse_diff_git_header(line);
            current = Some(DiffFile {
                old_path,
                new_path,
                status: DiffStatus::Modified,
                old_mode: None,
                new_mode: None,
                is_binary: false,
                is_submodule: false,
                is_symlink: false,
                is_truncated: false,
                added_lines: Vec::new(),
                removed_lines: Vec::new(),
                hunks: Some(Vec::new()),
                added_count: 0,
                removed_count: 0,
            });
            in_hunk = false;
            continue;
        }

        let Some(cur) = current.as_mut() else {
            continue;
        };

        if !in_hunk {
            if let Some(mode) = line.strip_prefix("new file mode ") {
                cur.status = DiffStatus::Added;
                cur.old_path = None;
                cur.new_mode = Some(mode.trim().to_string());
                continue;
            }
            if let Some(mode) = line.strip_prefix("deleted file mode ") {
                cur.status = DiffStatus::Deleted;
                cur.new_path = None;
                cur.old_mode = Some(mode.trim().to_string());
                continue;
            }
            if let Some(mode) = line.strip_prefix("old mode ") {
                cur.old_mode = Some(mode.trim().to_string());
                continue;
            }
            if let Some(mode) = line.strip_prefix("new mode ") {
                cur.new_mode = Some(mode.trim().to_string());
                continue;
            }
            if let Some(from) = line.strip_prefix("rename from ") {
                cur.status = DiffStatus::Renamed;
                cur.old_path = Some(unquote_git_path(from));
                continue;
            }
            if let Some(to) = line.strip_prefix("rename to ") {
                cur.status = DiffStatus::Renamed;
                cur.new_path = Some(unquote_git_path(to));
                continue;
            }
            if let Some(from) = line.strip_prefix("copy from ") {
                cur.status = DiffStatus::Copied;
                cur.old_path = Some(unquote_git_path(from));
                continue;
            }
            if let Some(to) = line.strip_prefix("copy to ") {
                cur.status = DiffStatus::Copied;
                cur.new_path = Some(unquote_git_path(to));
                continue;
            }
            if line.starts_with("Binary files ") || line == "GIT binary patch" {
                cur.is_binary = true;
                continue;
            }
            if let Some(rest) = line.strip_prefix("index ") {
                let mut parts = rest.split_whitespace();
                let _ = parts.next();
                if let Some(mode_tok) = parts.next() {
                    if mode_tok.len() == 6 && mode_tok.chars().all(|c| c.is_ascii_digit()) {
                        if cur.old_mode.is_none() {
                            cur.old_mode = Some(mode_tok.to_string());
                        }
                        if cur.new_mode.is_none() {
                            cur.new_mode = Some(mode_tok.to_string());
                        }
                    }
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("--- ") {
                cur.old_path = strip_git_prefix(rest, "a/");
                if cur.old_path.is_none() && cur.status == DiffStatus::Modified {
                    cur.status = DiffStatus::Added;
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("+++ ") {
                cur.new_path = strip_git_prefix(rest, "b/");
                if cur.new_path.is_none() && cur.status == DiffStatus::Modified {
                    cur.status = DiffStatus::Deleted;
                }
                continue;
            }
        }

        if line.starts_with("@@ ") {
            if let Some(prev) = current_hunk.take() {
                cur.hunks.get_or_insert_with(Vec::new).push(prev);
            }
            in_hunk = true;
            current_hunk = Some(DiffHunk {
                header: line.to_string(),
                lines: Vec::new(),
            });
            continue;
        }

        if in_hunk {
            if line.starts_with("Subproject commit ") {
                cur.is_submodule = true;
                continue;
            }
            if let Some(added) = line.strip_prefix('+') {
                cur.added_lines.push(added.to_string());
                cur.added_count += 1;
                if let Some(h) = current_hunk.as_mut() {
                    h.lines.push(line.to_string());
                }
                continue;
            }
            if let Some(removed) = line.strip_prefix('-') {
                cur.removed_lines.push(removed.to_string());
                cur.removed_count += 1;
                if let Some(h) = current_hunk.as_mut() {
                    h.lines.push(line.to_string());
                }
                continue;
            }
            if line.starts_with(' ') || line.starts_with('\\') {
                if let Some(h) = current_hunk.as_mut() {
                    h.lines.push(line.to_string());
                }
            }
        }
    }

    if let Some(mut cur) = current.take() {
        if let Some(h) = current_hunk.take() {
            cur.hunks.get_or_insert_with(Vec::new).push(h);
        }
        apply_mode_flags(&mut cur);
        files.push(cur);
    }

    files
}

/// Parse optional author-declared risk floor from PR description (`Risk level: Low`, `[x] Medium`, etc.).
pub fn parse_author_tier_from_pr_body(pr_body: Option<&str>) -> Option<Tier> {
    let body = pr_body?;
    let checkbox_re =
        Regex::new(r"(?i)\[[xX]\]\s*(?:\*\*)?(?:risk(?:\s+level)?\s*:\s*)?(low|medium|high)\b")
            .ok()?;
    if let Some(cap) = checkbox_re.captures(body) {
        return Tier::parse_strict(&cap[1].to_ascii_lowercase());
    }
    let field_re =
        Regex::new(r"(?i)\brisk(?:\s+level|\s+tier)?\s*[:=]\s*`?\*?\*?(low|medium|high)\b").ok()?;
    if let Some(cap) = field_re.captures(body) {
        return Tier::parse_strict(&cap[1].to_ascii_lowercase());
    }
    None
}

fn run_git(repo_dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Result<String, String> {
    let mut cmd = Command::new("git");
    cmd.args(args).current_dir(repo_dir);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("Failed to invoke git {:?}: {e}", args))?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMergeCandidate {
    pub base_sha: String,
    pub head_sha: String,
    pub merge_commit_sha: String,
}

/// Resolve and verify `(base_sha, head_sha, merge_commit_sha)`:
/// - If `explicit_merge_ref` is given, verifies its exact parents `[base_sha, head_sha]` (or fast-forward when `base` is ancestor of `head`).
/// - Otherwise synthesizes a timestamp-invariant (`1970-01-01T00:00:00Z`) merge commit via `git merge-tree --write-tree` + `git commit-tree`.
pub fn resolve_verified_merge_candidate(
    repo_dir: &Path,
    base_ref: &str,
    head_ref: &str,
    explicit_merge_ref: Option<&str>,
) -> Result<VerifiedMergeCandidate, String> {
    let base_sha = run_git(
        repo_dir,
        &["rev-parse", "--verify", &format!("{base_ref}^{{commit}}")],
        &[],
    )?;
    let head_sha = run_git(
        repo_dir,
        &["rev-parse", "--verify", &format!("{head_ref}^{{commit}}")],
        &[],
    )?;

    if let Some(m_ref) = explicit_merge_ref {
        let merge_commit_sha = run_git(
            repo_dir,
            &["rev-parse", "--verify", &format!("{m_ref}^{{commit}}")],
            &[],
        )?;
        if merge_commit_sha == head_sha {
            // Fast-forward candidate: `base_sha` must be an ancestor of `head_sha`!
            let anc = Command::new("git")
                .args(["merge-base", "--is-ancestor", &base_sha, &head_sha])
                .current_dir(repo_dir)
                .status()
                .map_err(|e| format!("git merge-base failed: {e}"))?;
            if !anc.success() {
                return Err(format!(
                    "Supplied merge commit {merge_commit_sha} equals head {head_sha} without {base_sha} as ancestor"
                ));
            }
            return Ok(VerifiedMergeCandidate {
                base_sha,
                head_sha,
                merge_commit_sha,
            });
        }
        let rev_line = run_git(
            repo_dir,
            &["rev-list", "--parents", "-n", "1", &merge_commit_sha],
            &[],
        )?;
        let parts: Vec<&str> = rev_line.split_whitespace().collect();
        if parts.len() != 3 || parts[1] != base_sha || parts[2] != head_sha {
            return Err(format!(
                "Merge commit {merge_commit_sha} parents {:?} do not match [{base_sha}, {head_sha}]",
                &parts[1..]
            ));
        }
        return Ok(VerifiedMergeCandidate {
            base_sha,
            head_sha,
            merge_commit_sha,
        });
    }

    // Check if `base_sha` is already an ancestor of `head_sha` (fast-forward)
    let is_ff = Command::new("git")
        .args(["merge-base", "--is-ancestor", &base_sha, &head_sha])
        .current_dir(repo_dir)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if is_ff {
        return Ok(VerifiedMergeCandidate {
            base_sha,
            head_sha: head_sha.clone(),
            merge_commit_sha: head_sha,
        });
    }

    let tree_sha = run_git(
        repo_dir,
        &["merge-tree", "--write-tree", &base_sha, &head_sha],
        &[],
    )?;
    let merge_commit_sha = run_git(
        repo_dir,
        &[
            "commit-tree",
            &tree_sha,
            "-p",
            &base_sha,
            "-p",
            &head_sha,
            "-m",
            "wicket-synthetic-merge",
        ],
        &[
            ("GIT_AUTHOR_NAME", "Wicket"),
            ("GIT_AUTHOR_EMAIL", "wicket@local"),
            ("GIT_COMMITTER_NAME", "Wicket"),
            ("GIT_COMMITTER_EMAIL", "wicket@local"),
            ("GIT_AUTHOR_DATE", "1970-01-01T00:00:00Z"),
            ("GIT_COMMITTER_DATE", "1970-01-01T00:00:00Z"),
        ],
    )?;

    Ok(VerifiedMergeCandidate {
        base_sha,
        head_sha,
        merge_commit_sha,
    })
}

pub fn extract_manifest_from_git(
    repo_dir: &Path,
    base_ref: &str,
    head_ref: &str,
    explicit_merge_ref: Option<&str>,
    pr_title: Option<String>,
    pr_body: Option<String>,
) -> Result<DiffManifest, String> {
    let verified =
        resolve_verified_merge_candidate(repo_dir, base_ref, head_ref, explicit_merge_ref)?;
    let diff_out = Command::new("git")
        .args([
            "diff",
            "--find-renames=50%",
            "--no-ext-diff",
            "--no-color",
            "-U5",
            &verified.base_sha,
            &verified.merge_commit_sha,
        ])
        .current_dir(repo_dir)
        .output()
        .map_err(|e| format!("Failed to invoke git diff: {e}"))?;
    if !diff_out.status.success() {
        return Err(format!(
            "git diff failed: {}",
            String::from_utf8_lossy(&diff_out.stderr).trim()
        ));
    }
    let diff_str = String::from_utf8_lossy(&diff_out.stdout);
    let files = parse_unified_diff(&diff_str);
    let author_tier = parse_author_tier_from_pr_body(pr_body.as_deref());

    Ok(DiffManifest {
        base_sha: verified.base_sha,
        head_sha: verified.head_sha,
        merge_commit_sha: verified.merge_commit_sha,
        author_tier,
        pr_title,
        pr_body,
        is_truncated: false,
        files,
    })
}
