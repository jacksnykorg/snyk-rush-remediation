# snyk-rush-remediation

Automated Snyk vulnerability scanning and remediation for **Rush/pnpm monorepos**.

Snyk doesn't natively understand Rush's structure — central lockfile, per-project `package.json` files, and `globalOverrides` for transitive pinning. This tool handles all of it.

---

## How it works

```
workflow_dispatch
      │
      ▼
┌─────────────────┐
│  rush update    │  installs node_modules from central lockfile
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│   scan.py       │  runs snyk test per-project (parallel)
│                 │  ↳ symlinks central lockfile into each project dir
│                 │  ↳ outputs snyk-before.json (remediation plan)
└────────┬────────┘
         │ actionable issues found?
         ▼
┌─────────────────┐
│  Cursor agent   │  reads snyk-before.json, edits the right files
│  (or Anthropic) │  package.json for direct deps
│                 │  pnpm-config.json for transitive deps
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│  rush update    │  regenerates central lockfile after edits
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│   scan.py       │  verification re-scan → snyk-after.json
└────────┬────────┘
         │
         ▼
┌─────────────────┐
│   ci_pr.py      │  opens one GitHub PR with before/after summary
└─────────────────┘
```

### The lockfile symlink trick

Rush keeps a single lockfile at `common/config/rush/pnpm-lock.yaml` rather than one per project. Snyk needs the lockfile in the same directory as `package.json` to resolve transitive deps. Before each `snyk test`, the scanner temporarily symlinks the central lockfile into the project directory, then removes it after.

### Two remediation paths

| Scenario | Action |
|---|---|
| Package declared in a `package.json` (direct dep) | Bump the version range in that file |
| Package only in the lockfile (transitive dep) | Add/bump `globalOverrides` in `common/config/rush/pnpm-config.json` |

This is the correct Rush-native approach — no chasing parent packages, no per-project overrides.

---

## Repository layout

```
scan.py                        Entry point — scans and outputs JSON plan
ci_pr.py                       Opens a GitHub PR after fixes are applied
src/
  snyk_scanner.py              Parallel scanner, lockfile symlink trick
  rush_parser.py               Parses rush.json (JSONC), package.json files,
                               pnpm-config.json; builds direct dep index
  remediation.py               Routes each vuln: direct bump vs globalOverride
  models.py                    Dataclasses (Project, SnykIssue, RemediationAction)
  semver_utils.py              npm semver range helpers
  github_client.py             Git + GitHub API (branch, commit, push, PR)
  claude_reasoner.py           Anthropic SDK alternative to the Cursor agent step
tests/
  fixtures.py                  Mock Snyk responses (used with --mock flag)
test_scan/                     Minimal Rush monorepo with 3 vulnerable packages
  packages/api/package.json    axios 0.21.1, lodash 4.17.20, minimist 1.2.5
  common/config/rush/          Central lockfile + pnpm-config
.github/workflows/
  snyk-remediate.yml           The CI/CD workflow
```

---

## GitHub Actions workflow

### Triggers

| Trigger | Behaviour |
|---|---|
| Push / PR to `main` | Scan only — exits 1 if actionable issues exist, no fixes applied |
| `workflow_dispatch` | Full pipeline: scan → fix → verify → PR |
| `workflow_dispatch` + "push directly" | Same but commits straight to the branch |

### Required secrets

| Secret | Description |
|---|---|
| `SNYK_TOKEN` | Snyk API token. Snyk dashboard → Account Settings → API Token |
| `CURSOR_API_KEY` | Cursor dashboard → Settings → API Keys |

### Optional variable

| Variable | Description |
|---|---|
| `SNYK_ORG` | Snyk org slug. Uses your default org if unset |

### Workflow inputs (manual trigger)

| Input | Default | Description |
|---|---|---|
| `severity` | `high` | Minimum severity to fix (`critical` / `high` / `medium` / `low`) |
| `push_after_remediation` | `false` | Commit directly to branch instead of opening a PR |

---

## scan.py — local usage

```bash
# Scan a Rush repo and print the remediation plan
python scan.py --repo-root /path/to/repo

# Output machine-readable JSON plan
python scan.py --repo-root /path/to/repo --json

# Filter by severity
python scan.py --repo-root /path/to/repo --severity high

# Scope to specific projects
python scan.py --repo-root /path/to/repo --projects packages/api,packages/web

# Use fixture data (no Snyk CLI or token required)
python scan.py --repo-root ./test_scan --mock
```

### Environment variables

| Variable | Description |
|---|---|
| `SNYK_TOKEN` | Required for live scans (set automatically by `snyk auth`) |
| `SNYK_ORG` | Optional org slug |
| `MOCK=1` | Equivalent to `--mock` |

---

## Swapping Cursor for Anthropic

The Cursor agent step in the workflow can be replaced with a direct Anthropic API call — the only change is the key. `src/claude_reasoner.py` contains the Anthropic SDK integration. To use it instead of the Cursor CLI:

1. Replace `CURSOR_API_KEY` → `ANTHROPIC_API_KEY` in your repo secrets
2. Replace the `agent -p --force` step in the workflow with a call to `claude_reasoner.py`

The Cursor CLI is the default because it handles file I/O natively in its agent loop. The Anthropic SDK path requires explicit tool definitions for file reads and writes.

---

## Running the test repo

The `test_scan/` directory is a minimal Rush monorepo with three intentionally vulnerable packages:

| Package | Version | Vulnerability |
|---|---|---|
| `axios` | 0.21.1 | SSRF (CRITICAL) |
| `lodash` | 4.17.20 | Prototype pollution (MEDIUM) |
| `minimist` | 1.2.5 | Prototype pollution (LOW) |

```bash
# Install dependencies (requires pnpm)
cd test_scan/packages/api
ln -s ../../common/config/rush/pnpm-lock.yaml pnpm-lock.yaml
pnpm install --frozen-lockfile
rm pnpm-lock.yaml

# Run the scanner
cd ../../..
python scan.py --repo-root ./test_scan
```

---

## Requirements

```
Python 3.9+
snyk CLI     npm install -g snyk && snyk auth
rush         npm install -g @microsoft/rush
pnpm         npm install -g pnpm
```

Python dependencies: `pip install -r requirements.txt`
