# Installing Wicket in a Repository

This guide walks through installing Wicket into an existing GitHub repository (for example, a TypeScript monorepo or a Rust service) with zero stored long-lived API keys.

---

## What You Define in Your Repository

Wicket reads two files from your **default branch** (`base_sha` via `git cat-file blob`, never from the untrusted PR branch), and runs from two workflow files that must also be on your default branch:

| File in host repository | Purpose |
| :--- | :--- |
| **`.wicket/policy.toml`** *(required)* | Declares your CI check workflow/job prefix, build/manifest control-plane files, `Low` presentation allowlists, `High` paths & regex line triggers, repository conventions, and `[reviewers]` fallback/team mappings. |
| **`.github/CODEOWNERS`** *(or `CODEOWNERS` / `docs/CODEOWNERS`)* | Standard GitHub code ownership rules (`last-matching-pattern-wins` per path). Used to determine required `High` domain owners (and `Medium` reviewers for paths without a separate `[reviewers.domains]` peer pool). |
| **`.github/workflows/wicket-checks.yml`** | Runs your app's own build/typecheck/test suite on `pull_request` with `contents: read` and zero secrets, attesting `(<merge_sha>:<base_sha>:<head_sha>)`. |
| **`.github/workflows/wicket-review.yml`** | Zero-permission `pull_request_review` notifier so approving (or dismissing a review) refreshes `wicket/clearance` automatically without a manual re-run. |
| **`.github/workflows/wicket.yml`** | Runs Wicket (`policy` -> optional `judge` -> `publish` -> `attest`) from your default branch. |

---

## Step 1 — Create `.wicket/policy.toml`

Copy [`examples/policy.toml`](examples/policy.toml) to `.wicket/policy.toml` in your repository and customize it for your directory layout:

1. **`[control_plane]` (`extra_patterns`):**
   Wicket automatically treats `.github/**`, `.wicket/**`, and `CODEOWNERS` as `High` control-plane files. Add repo-relative glob patterns for every build, dependency, or test-runner config file that could alter what `wicket-checks.yml` executes (`**/package.json`, `pnpm-lock.yaml`, `**/tsconfig*.json`, `**/Cargo.toml`, `Cargo.lock`, `**/build.rs`, `Makefile`, `turbo.json`, etc.). Use `**/` prefixes so workspace subpackages in monorepos are covered too.
2. **`[[low_allowlist]]`:**
   Keep this small and closed (e.g. `docs/**/*.md` and pure spacing/color stylesheets). Any file outside `low_allowlist` starts at **`Medium`** (`ask-peer`) or **`High`** (`ask-owner`).
3. **`[[high_paths]]` & `[[high_line_triggers]]`:**
   List irreversible surfaces (`**/migrations/**`, `**/auth/**`, `**/billing/**`, `**/infra/**`) and dangerous diff-line patterns (`ALTER TABLE`, `SET statement_timeout`, auth bypass flags). These go straight to **`High`** without spending model tokens.
4. **`[[conventions]]` (or `.wicket/conventions.md`):**
   Document concrete, repo-specific invariants (`CONV-01`, `CONV-02`, ...) so the LLM judge can escalate semantic bugs (such as missing tenant/organization filters) by citing an anchored rule ID.
5. **`[reviewers]`:**
   - `core_maintainers`: GitHub usernames required for **control-plane** edits and paths **unmatched** by `CODEOWNERS` (including explicit ownerless `CODEOWNERS` rules). Note: `core_maintainers` does **not** bypass an explicit `CODEOWNERS` rule—matched `CODEOWNERS` rules must be approved by an owner listed on that rule.
   - `[reviewers.teams]`: Because GitHub's standard `GITHUB_TOKEN` cannot read org team membership (`/orgs/{org}/teams/{team}/members`), any `@org/team` token appearing in `CODEOWNERS` **must** be listed under `[reviewers.teams]` in `.wicket/policy.toml`. Unmapped `@org/team` tokens or email addresses fail closed (`UNRESOLVED_CODEOWNERS_TEAM` / `UNSUPPORTED_CODEOWNERS_EMAIL`).
   - **Offboarding / Revocation:** Treat `[reviewers.teams]` as a static authorization snapshot—update `.wicket/policy.toml` whenever team membership changes, alongside revoking repository access on GitHub (Wicket also rejects `APPROVED` reviews whose GitHub `author_association` is outside `OWNER` / `MEMBER` / `COLLABORATOR`).

---

## Step 2 — Verify `.github/CODEOWNERS`

Wicket reads `.github/CODEOWNERS` (or `CODEOWNERS` / `docs/CODEOWNERS`) from `base_sha`:

- Standard GitHub **last-matching-rule-wins** precedence applies independently to both `old_path` and `new_path` (renaming a file out of `/src/auth/` still requires `/src/auth/`'s owners).
- Any one listed owner on a matched rule satisfies that rule's pool; if a PR touches multiple rules/domains, **every** touched pool must be satisfied on the exact current `head_sha`.
- Unsupported syntax (`!negation`, `[...]` character classes, `\` escapes) is rejected closed (`UNSUPPORTED_CODEOWNERS_SYNTAX`) rather than silently ignored.

---

## Step 3 — Add the GitHub Actions Workflows

1. Copy [`examples/workflows/wicket-checks.yml`](examples/workflows/wicket-checks.yml) to `.github/workflows/wicket-checks.yml` and set the final `run:` step to your repository's verification command (for example `pnpm install --frozen-lockfile && pnpm typecheck && pnpm test` or `cargo test --locked`).
2. Copy [`examples/workflows/wicket-review.yml`](examples/workflows/wicket-review.yml) to `.github/workflows/wicket-review.yml` so PR approvals refresh `wicket/clearance` automatically.
3. Copy [`examples/workflows/wicket.yml`](examples/workflows/wicket.yml) to `.github/workflows/wicket.yml` and replace `<PINNED_40_CHAR_WICKET_COMMIT_SHA>` (three places: the policy, judge and publish jobs) with the full 40-character commit SHA of the Wicket release you are pinning (no GitHub Marketplace listing is required—GitHub Actions resolves `uses: jaidenamari/wicket@<SHA>` directly from the public repository). To look up a release's SHA:
   ```bash
   gh api repos/jaidenamari/wicket/commits/v0.1.0 --jq .sha
   ```

> **Default-branch scope:** `wicket.yml` enforces pull requests targeting your repository's default branch (`main` / `master`). Pull requests targeting non-default release branches fail closed unless evaluated locally via `wicket check` (see [Local CLI Usage](README.md#local-cli-usage)).

---

## Step 4 — Configure Keyless Claude Auth (or API Key)

### Option A: Keyless Anthropic Workload Identity Federation *(Recommended — zero stored secrets)*

1. In the Claude Console, create a Workload Identity Federation rule for GitHub Actions OIDC (`issuer = https://token.actions.githubusercontent.com`, `audience = https://api.anthropic.com`) pinned to:
   - `repository = <owner>/<repo>`
   - `repository_owner_id = <numeric-github-owner-id>`
   - `ref = refs/heads/<default-branch>`
   - `event_name = workflow_dispatch`
   - `workflow_ref = <owner>/<repo>/.github/workflows/wicket.yml@refs/heads/<default-branch>`
2. Set four public **Repository Variables** (`Settings -> Secrets and variables -> Actions -> Variables`):
   - `ANTHROPIC_FEDERATION_RULE_ID`
   - `ANTHROPIC_ORGANIZATION_ID`
   - `ANTHROPIC_SERVICE_ACCOUNT_ID`
   - `ANTHROPIC_WORKSPACE_ID`

### Option B: Standard Repository Secret

If not using WIF, store `ANTHROPIC_API_KEY` in GitHub Actions Secrets and add it to the `env:` of the `Run Wicket Judge` step in `.github/workflows/wicket.yml` (the example passes only the WIF variables):

```yaml
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
```

### Choosing models

- `WICKET_MODELS` (a Repository **Variable**, default `anthropic`) is a comma-separated list of `adapter` or `adapter:model` entries; adapters are `anthropic`, `openai`, `deepseek`, `claude-cli` and `offline`. Each listed model is called once per authorized run, and the highest tier wins.
- `WICKET_ANTHROPIC_MODEL` (a Repository Variable, default `claude-opus-5-5`) picks the Claude model when the entry is plain `anthropic`.
- For OpenAI, set `WICKET_MODELS` to `openai:gpt-5`, store `OPENAI_API_KEY` in Secrets, and add `OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}` to the same step's `env:`.

---

## Step 5 — Enable Branch Protection on Your Default Branch

**Merge the installation PR before this step.** `workflow_run` and `workflow_dispatch` only run workflow files that are already on the default branch, so the PR that adds `.wicket/` and the two workflows gets no `wicket/clearance` of its own. Requiring the check first would leave that PR unmergeable.

Then, in GitHub `Settings -> Branches` (or Repository Rulesets) for `main`:

1. Enable **Require status checks to pass before merging**.
2. Require **`wicket/clearance`**, bound explicitly to **GitHub Actions** (`app_id: 15368`) so external commit-status writers cannot spoof `wicket/clearance`.
3. Enable **Require branches to be up to date before merging** (`strict: true`).
4. **Admin bypass (`enforce_admins` / "Do not allow bypassing the above settings"):**
   - Wicket forbids authors from approving their own pull requests (`is_author`).
   - In multi-maintainer repositories, list at least **two** real maintainer GitHub accounts in `CODEOWNERS` / `core_maintainers` **before** enabling `enforce_admins: true`, so every control-plane PR has at least one non-author owner who can approve it.
   - In single-maintainer repositories, keep admin bypass documented as a break-glass path for self-authored `.wicket/` / `.github/` updates.

---

## Day-to-Day Workflow After Installation

- **Every PR push ($0 model spend):** `wicket-checks` runs your test suite; `wicket` runs automatically via `workflow_run` at `$0` model cost:
  - Broken checks -> **`Blocked — Application verification checks failed`**
  - High-risk path/trigger -> **`Hold — CODEOWNERS / domain owner review required`**
  - Candidate needing model evaluation (`Low` or `Medium` floor) -> **`Hold — Awaiting owner-authorized model run`**
- **Authorizing the LLM judge on a PR:** Run `wicket.yml` on your default branch with the PR number and head SHA:
  ```bash
  gh workflow run wicket.yml --ref main \
    -f pr_number=42 \
    -f head_sha="$(gh pr view 42 --json headRefOid --jq .headRefOid)"
  ```
  - Clean `Low` PR -> **`Show — Fast-lane cleared`** (green check, ready to merge without human sign-off).
  - Escalated `Medium` / `High` PR -> **`Hold`** until an eligible peer or `CODEOWNERS` owner approves the current commit, then refresh keylessly with `-f run_judge=false`.
