"""
GitHub REST API client + local git operations for creating fix branches and PRs.

Auth: GitHub PAT or GitHub App token supplied via GITHUB_TOKEN env var (or
passed explicitly).  The token needs `repo` write scope.
"""

import logging
import os
import subprocess
from typing import List, Optional

import requests

from .models import DirectDepChange, RemediationAction, RemediationType

log = logging.getLogger(__name__)

GITHUB_API = "https://api.github.com"


# ---------------------------------------------------------------------------
# Git helpers (runs against the repo at `repo_root`)
# ---------------------------------------------------------------------------

def _run(cmd: List[str], cwd: str) -> str:
    result = subprocess.run(
        cmd, cwd=cwd, capture_output=True, text=True,
    )
    if result.returncode != 0:
        raise subprocess.CalledProcessError(
            result.returncode, cmd,
            output=result.stdout,
            stderr=result.stderr,
        )
    return result.stdout.strip()


def git_current_branch(repo_root: str) -> str:
    return _run(["git", "rev-parse", "--abbrev-ref", "HEAD"], repo_root)


def git_default_branch(repo_root: str) -> str:
    """Detect the default branch (main or master) from the remote."""
    try:
        ref = _run(
            ["git", "symbolic-ref", "refs/remotes/origin/HEAD"], repo_root
        )
        return ref.split("/")[-1]
    except subprocess.CalledProcessError:
        return "main"


def git_create_and_checkout_branch(repo_root: str, branch_name: str) -> None:
    # If the branch already exists (e.g. from a previous run), delete it first
    existing = subprocess.run(
        ["git", "branch", "--list", branch_name],
        cwd=repo_root, capture_output=True, text=True,
    )
    if existing.stdout.strip():
        _run(["git", "branch", "-D", branch_name], repo_root)
        log.info("Deleted existing branch %s", branch_name)
    _run(["git", "checkout", "-b", branch_name], repo_root)
    log.info("Created branch %s", branch_name)


def git_checkout(repo_root: str, branch_name: str) -> None:
    _run(["git", "checkout", branch_name], repo_root)


def git_add(repo_root: str, files: List[str]) -> None:
    _run(["git", "add", "--"] + files, repo_root)


def git_commit(repo_root: str, message: str) -> None:
    _run(["git", "commit", "-m", message], repo_root)


def git_push(repo_root: str, branch_name: str, token: Optional[str] = None) -> None:
    if token:
        # Inject the token directly into the push URL so we don't depend on
        # the credential helper being active in the current working directory.
        remote_url = _run(["git", "remote", "get-url", "origin"], repo_root)
        if remote_url.startswith("https://"):
            auth_url = remote_url.replace(
                "https://", f"https://x-access-token:{token}@"
            )
        else:
            auth_url = remote_url  # SSH — token not applicable
        # --force: this is a machine-generated branch; always overwrite any
        # stale remote copy left over from a previous run.
        _run(["git", "push", "--force", "-u", auth_url, branch_name], repo_root)
    else:
        _run(["git", "push", "--force", "-u", "origin", branch_name], repo_root)
    log.info("Pushed branch %s to origin", branch_name)


# ---------------------------------------------------------------------------
# PR description builder
# ---------------------------------------------------------------------------

def build_pr_description(action: RemediationAction) -> str:
    issue = action.issue
    cves = ", ".join(issue.cve_ids) if issue.cve_ids else "N/A"
    lines = [
        f"## Security fix: {issue.package_name}",
        "",
        f"| Field | Value |",
        f"|-------|-------|",
        f"| Snyk issue ID | `{issue.id}` |",
        f"| Severity | **{issue.severity.upper()}** |",
        f"| CVEs | {cves} |",
        f"| Safe version | `{issue.safe_version}` |",
        "",
    ]

    if action.type == RemediationType.DIRECT:
        lines.append("### Change type: direct dependency bump")
        lines.append("")
        for change in action.direct_changes:
            lines.append(
                f"- `{change.package_json_path}` — `{change.dep_type}.{issue.package_name}`: "
                f"`{change.old_range}` → `{change.new_range}`"
            )
        if action.override_package:
            lines.append(
                f"- `common/config/rush/pnpm-config.json` — globalOverrides.{issue.package_name}: "
                f"`{action.override_old_version}` → `{action.override_new_version}` "
                f"(transitive exposure also present)"
            )

    elif action.type == RemediationType.TRANSITIVE:
        lines.append("### Change type: globalOverride (transitive dependency)")
        lines.append("")
        lines.append(
            f"The package `{issue.package_name}` is not a direct dependency of any project. "
            f"It is brought in as a transitive dependency. "
            f"A `globalOverride` in `pnpm-config.json` forces pnpm to resolve it to the safe version."
        )
        lines.append("")
        lines.append(
            f"- `common/config/rush/pnpm-config.json` — globalOverrides.{issue.package_name}: "
            f"`{action.override_old_version or '(not set)'}` → `{action.override_new_version}`"
        )

    elif action.type == RemediationType.AMBIGUOUS:
        lines.append("### Change type: mixed (direct + transitive exposure)")
        lines.append("")
        for change in action.direct_changes:
            lines.append(
                f"- `{change.package_json_path}` — `{change.dep_type}.{issue.package_name}`: "
                f"`{change.old_range}` → `{change.new_range}`"
            )
        if action.override_package:
            lines.append(
                f"- `common/config/rush/pnpm-config.json` — globalOverrides.{issue.package_name}: "
                f"`{action.override_old_version or '(not set)'}` → `{action.override_new_version}`"
            )

    lines.append("")

    if action.claude_rationale:
        lines += [
            "### Reasoning (Claude)",
            "",
            action.claude_rationale,
            "",
        ]

    if action.requires_human_review:
        lines += [
            "> [!WARNING]",
            "> **Semver range widening detected.**",
            "> One or more version ranges were widened across a major version boundary. "
            "This may introduce breaking changes. **Human review required before merging.**",
            "",
        ]

    lines += [
        "---",
        "_This PR was opened automatically by the snyk-rush-remediate script. "
        "CI will run `rush build` and `rush test` — do NOT auto-merge without passing CI and human approval._",
    ]
    return "\n".join(lines)


def pr_title(action: RemediationAction) -> str:
    issue = action.issue
    cve_part = f" {issue.cve_ids[0]}" if issue.cve_ids else ""
    return f"fix(security): remediate {issue.package_name}{cve_part}"


# ---------------------------------------------------------------------------
# GitHub REST API
# ---------------------------------------------------------------------------

def _gh_headers(token: str) -> dict:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def create_pull_request(
    github_repo: str,
    token: str,
    title: str,
    body: str,
    head_branch: str,
    base_branch: str,
    git_root: str = ".",
) -> str:
    """
    Create a GitHub PR using the gh CLI and return the HTML URL.

    Uses `gh pr create` which respects the GITHUB_TOKEN env var and works
    even when the REST API is blocked by org policy.
    """
    import tempfile, os
    env = {**os.environ, "GITHUB_TOKEN": token, "GH_TOKEN": token}

    # Write the body to a temp file to avoid shell-quoting issues
    with tempfile.NamedTemporaryFile(mode="w", suffix=".md", delete=False) as f:
        f.write(body)
        body_file = f.name

    try:
        result = subprocess.run(
            [
                "gh", "pr", "create",
                "--title", title,
                "--body-file", body_file,
                "--head", head_branch,
                "--base", base_branch,
                "--repo", github_repo,
            ],
            cwd=git_root,
            capture_output=True,
            text=True,
            env=env,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"gh pr create failed (exit {result.returncode}):\n"
                f"{result.stderr.strip()}"
            )
        pr_url = result.stdout.strip()
        log.info("Opened PR: %s", pr_url)
        return pr_url
    finally:
        os.unlink(body_file)


def open_pr_for_action(
    action: RemediationAction,
    changed_files: List[str],
    lockfile_path: str,
    repo_root: str,
    github_repo: str,
    github_token: str,
) -> Optional[str]:
    """
    Orchestrates: create branch → commit changes → push → open PR.
    Returns the PR URL or None on failure.
    """
    issue = action.issue
    safe_cve = (issue.cve_ids[0] if issue.cve_ids else issue.id).replace("/", "-")
    branch = f"snyk-fix/{issue.id[:8]}-{issue.package_name}-{safe_cve}"
    base = git_default_branch(repo_root)

    # Stash original branch so we can restore on failure
    original_branch = git_current_branch(repo_root)

    try:
        git_create_and_checkout_branch(repo_root, branch)

        all_files = list(changed_files)
        if os.path.isfile(lockfile_path):
            all_files.append(lockfile_path)

        git_add(repo_root, all_files)
        git_commit(
            repo_root,
            f"fix(security): remediate {issue.package_name} to {issue.safe_version}\n\n"
            f"Snyk issue: {issue.id}\n"
            f"CVEs: {', '.join(issue.cve_ids) or 'N/A'}",
        )
        git_push(repo_root, branch)

        description = build_pr_description(action)
        title = pr_title(action)
        pr_url = create_pull_request(
            github_repo, github_token, title, description, branch, base
        )
        return pr_url

    except subprocess.CalledProcessError as exc:
        log.error("Git operation failed: %s\nstdout: %s\nstderr: %s", exc, exc.stdout, exc.stderr)
        return None
    except requests.HTTPError as exc:
        log.error("GitHub API error: %s", exc.response.text if exc.response else exc)
        return None
    finally:
        # Always try to return to the original branch
        try:
            git_checkout(repo_root, original_branch)
        except Exception:
            pass
