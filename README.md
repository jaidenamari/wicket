<img src="assets/header.svg" width="100%" alt="An old stone wall at night under a waning moon; the small door in its gate stands open and lit">

# Wicket

*Up-only pull-request risk gate and standalone Rust GitHub Action.*

Wicket replaces self-reported `Risk: Low` checkboxes on pull requests with a mechanical, monotone gate that reads policy and `CODEOWNERS` from your trusted base branch, verifies candidate checks, optionally consults an LLM judge (`claude-opus-5-5` via keyless OIDC Workload Identity Federation, `ANTHROPIC_API_KEY`, or OpenAI-compatible endpoints) that can **only raise** scrutiny, and publishes a single enforceable `wicket/clearance` check-run plus a sticky PR summary comment.

For a complete step-by-step guide to installing Wicket into an existing repository (`Node`/`TypeScript`, `Rust`, `Python`, `Go`, monorepos), see **[INSTALL.md](INSTALL.md)**.

[![Wicket pipeline](docs/architecture/pipeline.png)](docs/architecture/pipeline.png)

*Architecture sheets: [Sheet 01 — Pipeline (`PNG`)](docs/architecture/pipeline.png) · [(`HTML`)](docs/architecture/pipeline.html) · [Sheet 02 — Ratchet (`PNG`)](docs/architecture/ratchet.png) · [(`HTML`)](docs/architecture/ratchet.html) · [Font licenses](docs/architecture/FONTS-LICENSE.txt)*

## Architecture & Guarantees

1. **Zero Sample App / Drop-In Host Config:** Wicket contains no embedded demo application. Host repositories configure `.wicket/policy.toml` alongside their standard `.github/CODEOWNERS` (or `CODEOWNERS` / `docs/CODEOWNERS`), both read strictly from `base_sha` via `git cat-file blob`.
2. **Control-Plane Guard & Deterministic Floor (`src/guard.rs`, `src/floor.rs`):** Evaluates both `old_path` and `new_path` across moves/renames, enforces mandatory control-plane protection (`.github/**`, `.wicket/**`, `CODEOWNERS`, plus host `extra_patterns`), validates closed per-line CSS property allowlists, checks high-risk path/line triggers, and applies diff size thresholds (`base_tier = max(author_tier, guard_tier, floor_tier)`).
3. **Conservative `CODEOWNERS` Authority (`src/codeowners.rs`, `src/router.rs`):**
   - Applies GitHub's **last-matching-rule-wins** precedence per path independently on `old_path` and `new_path`.
   - Keeps `core_maintainers` strictly for `control_plane` and unmatched/ownerless paths (never silently overriding an explicit `CODEOWNERS` rule).
   - Fails closed on unmapped `@org/team` handles (`UNRESOLVED_CODEOWNERS_TEAM`), email entries (`UNSUPPORTED_CODEOWNERS_EMAIL`), unsupported `CODEOWNERS` syntax (`!negation`, `[...]`, `\`), or missing ownership (`NO_CONFIGURED_REVIEWERS`).
4. **Stateless Monotone Ratchet & Non-Poisoning Outage Handling (`src/ratchet.rs`, `src/judges.rs`):**
   - Skipped completely when `base_tier == high` (`0` model calls).
   - Convention escalations must cite an explicit rule ID from `.wicket/policy.toml` or `.wicket/conventions.md`.
   - Valid model evaluations (`low | medium | high`) stick across retries and cancelled runs (anti-grade-shopping), while provider/API outages or timeouts (`failed_closed`) hold merge (`Hold — Judge error; retry run or owner override`) **without** mislabeling the PR `High` or poisoning subsequent retries.
5. **Four-Job Privilege & Pinning Split (`action.yml`, `examples/workflows/`):**
   - Untrusted candidate tests run in `wicket-checks.yml` (`on: pull_request`, zero secrets) and attest `(<merge_sha>:<base_sha>:<head_sha>)`.
   - `wicket.yml` pins `gate_sha`, `base_sha`, `head_sha`, `merge_sha`, and `policy_digest` in Job 1 (`policy`), runs paid LLM calls **only** on maintainer-authorized `workflow_dispatch` on the default branch in Job 2 (`judge`), publishes `wicket/clearance` + a Bot-only sticky PR comment in Job 3 (`publish`), and records a run-owned SHA-256 job attestation in Job 4 (`attest`).

## Local CLI Usage

```bash
cargo build --release --locked

# Preview deterministic + offline heuristic routing between two refs:
./target/release/wicket preview --repo-dir /path/to/repo --base main --head feature-branch --format markdown

# Run full candidate verification in a clean detached git worktree and exit non-zero unless cleared:
WICKET_MODELS="claude-cli:claude-opus-5-5" \
  ./target/release/wicket check \
  --repo-dir /path/to/repo \
  --base main \
  --head HEAD \
  --test-cmd "pnpm check && pnpm test" \
  --format markdown
```

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
```
