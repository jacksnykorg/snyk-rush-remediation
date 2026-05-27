#!/usr/bin/env python3
"""
Opens a single GitHub PR after the Cursor agent has applied fixes.
Reads the before/after scan JSON to build the PR description.

Usage:
  python ci_pr.py --scan-results snyk-before.json --verify-results snyk-after.json
"""

import argparse
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(__file__))

from src.github_client import (
    git_default_branch, git_current_branch,
    git_create_and_checkout_branch, git_add, git_commit, git_push,
    create_pull_request,
)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--scan-results",   required=True)
    parser.add_argument("--verify-results", required=True)
    parser.add_argument("--repo-root",      default=".")
    args = parser.parse_args()

    rush_root    = os.path.abspath(args.repo_root)   # e.g. /repo/test_scan
    git_root     = _git_root(rush_root)              # e.g. /repo  (where .git lives)
    github_token = os.environ.get("GITHUB_TOKEN") or _die("GITHUB_TOKEN not set")
    github_repo  = os.environ.get("GITHUB_REPO")  or _infer_repo(git_root)

    before = json.load(open(args.scan_results))
    after  = json.load(open(args.verify_results))

    actionable = [i for i in before if i["type"] != "skip"]
    if not actionable:
        print("Nothing actionable — no PR needed.")
        sys.exit(0)

    after_pkgs   = {i["package"] for i in after  if i["type"] != "skip"}
    before_pkgs  = {i["package"] for i in actionable}
    still_open   = before_pkgs & after_pkgs
    verify_clean = not still_open

    # Collect modified files — paths relative to git root, not rush root
    changed = _changed_files(git_root)
    if not changed:
        print("No file changes detected — nothing to commit.")
        sys.exit(0)

    lockfile = os.path.join(rush_root, "common", "config", "rush", "pnpm-lock.yaml")
    if os.path.isfile(lockfile) and lockfile not in changed:
        changed.append(lockfile)

    branch = "snyk-fix/cursor-remediation"
    base   = git_default_branch(git_root)

    pkgs  = ", ".join(sorted(before_pkgs))
    title = f"fix(security): remediate {len(actionable)} Snyk vuln(s) via Cursor"
    body  = _pr_body(actionable, still_open, verify_clean)

    # Configure git identity for the commit (required in CI)
    subprocess.run(["git", "config", "user.name",  "github-actions[bot]"], cwd=git_root, check=True)
    subprocess.run(["git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"], cwd=git_root, check=True)

    try:
        git_create_and_checkout_branch(git_root, branch)
        git_add(git_root, changed)
        git_commit(git_root, f"fix(security): remediate {pkgs}")
        git_push(git_root, branch, token=github_token)
        pr_url = create_pull_request(github_repo, github_token, title, body, branch, base, git_root=git_root)
        print(f"\n✓ PR opened: {pr_url}")
    except subprocess.CalledProcessError as exc:
        print(f"ERROR: git command failed: {exc.cmd}", file=sys.stderr)
        if exc.stderr:
            print(exc.stderr, file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


def _pr_body(actionable, still_open, verify_clean):
    direct    = [i for i in actionable if i["type"] == "direct"]
    overrides = [i for i in actionable if i["type"] == "transitive"]
    major     = [i for i in actionable if i.get("requires_human_review")]

    lines = [
        "## Snyk auto-remediation (Cursor agent)",
        "",
        f"Fixes **{len(actionable)} vulnerability/ies** — "
        f"{len(direct)} direct dep bump(s), {len(overrides)} globalOverride(s).",
        "",
    ]

    if direct:
        lines += ["### Direct dependency changes", ""]
        for i in direct:
            cve = i["cves"][0] if i.get("cves") else i["snyk_id"]
            for c in i.get("direct_changes", []):
                flag = "  ⚠ **major bump**" if c.get("range_widened") else ""
                lines.append(
                    f"- `{c['project']}` — `{c['dep_type']}.{i['package']}`: "
                    f"`{c['old_range']}` → `{c['new_range']}` ({i['severity']}, {cve}){flag}"
                )
        lines.append("")

    if overrides:
        lines += ["### Global override changes (`pnpm-config.json`)", ""]
        for i in overrides:
            cve = i["cves"][0] if i.get("cves") else i["snyk_id"]
            ov  = i.get("override") or {}
            lines.append(
                f"- `globalOverrides.{i['package']}`: "
                f"`{ov.get('old_version') or '(new)'}` → `{ov.get('new_version')}` "
                f"({i['severity']}, {cve})"
            )
        lines.append("")

    if major:
        lines += [
            "> [!WARNING]",
            "> **Major version bump** on: "
            + ", ".join(f"`{i['package']}`" for i in major)
            + ". Check for breaking changes before merging.",
            "",
        ]

    if verify_clean:
        lines.append("✅ Verification scan passed — all targeted vulnerabilities resolved.\n")
    else:
        lines += [
            "> [!CAUTION]",
            "> **Verification scan still shows issues** for: "
            + ", ".join(f"`{p}`" for p in sorted(still_open))
            + ". Manual review required before merging.",
            "",
        ]

    lines += [
        "---",
        "_Fixes applied by Cursor agent. CI runs `rush build` and `rush test` — "
        "do not merge without passing checks._",
    ]
    return "\n".join(lines)


def _git_root(cwd: str) -> str:
    """Return the absolute path to the root of the git repository."""
    result = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=cwd, capture_output=True, text=True, check=True,
    )
    return result.stdout.strip()


def _changed_files(git_root: str):
    """
    Return absolute paths of every modified or untracked file in the repo.
    Must be called with the git root as cwd so that git diff paths join correctly.
    """
    result = subprocess.run(
        ["git", "diff", "--name-only", "HEAD"],
        cwd=git_root, capture_output=True, text=True,
    )
    files = [os.path.join(git_root, f) for f in result.stdout.splitlines() if f]
    # Also pick up untracked new files (e.g. if pnpm-config.json didn't exist before)
    result2 = subprocess.run(
        ["git", "ls-files", "--others", "--exclude-standard"],
        cwd=git_root, capture_output=True, text=True,
    )
    files += [os.path.join(git_root, f) for f in result2.stdout.splitlines() if f]
    return list(set(files))


def _infer_repo(git_root: str) -> str:
    """Try to read owner/repo from git remote."""
    result = subprocess.run(
        ["git", "remote", "get-url", "origin"],
        cwd=git_root, capture_output=True, text=True,
    )
    url = result.stdout.strip()
    # ssh: git@github.com:owner/repo.git  or  https://github.com/owner/repo.git
    import re
    m = re.search(r"[:/]([^/]+/[^/]+?)(?:\.git)?$", url)
    if m:
        return m.group(1)
    _die("GITHUB_REPO not set and could not infer from git remote")


def _die(msg):
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


if __name__ == "__main__":
    main()
