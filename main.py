#!/usr/bin/env python3
"""
snyk-rush-remediate — automated security remediation for Rush/pnpm monorepos.

Usage:
    python main.py --repo-root /path/to/repo

Environment variables (required):
    SNYK_TOKEN          Snyk API token
    SNYK_ORG_ID         Snyk organisation ID
    GITHUB_TOKEN        GitHub PAT or App token (repo write scope)
    GITHUB_REPO         owner/repo format

Environment variables (optional):
    ANTHROPIC_API_KEY   Enables Claude reasoning for ambiguous cases
    SNYK_SCAN_ITEM_ID   Narrow Snyk results to a specific project snapshot
    DRY_RUN             Set to "1" to plan without writing files or opening PRs
"""

import argparse
import logging
import os
import subprocess
import sys
from typing import List, Optional

from src.models import RemediationAction, RemediationType
from src.rush_parser import parse_rush_json, parse_pnpm_config
from src.remediation import plan_remediations, apply_remediation
from src.snyk_client import fetch_issues
from src.github_client import open_pr_for_action


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("main")


def _require_env(name: str) -> str:
    val = os.environ.get(name)
    if not val:
        log.error("Required environment variable %s is not set.", name)
        sys.exit(1)
    return val


def run_rush_update(repo_root: str) -> bool:
    """Run `rush update` and return True on success."""
    log.info("Running rush update …")
    result = subprocess.run(
        ["rush", "update"],
        cwd=repo_root,
        capture_output=False,
    )
    if result.returncode != 0:
        log.error("rush update failed with exit code %d", result.returncode)
        return False
    log.info("rush update succeeded")
    return True


def summarise_action(action: RemediationAction) -> str:
    issue = action.issue
    if action.type == RemediationType.SKIP:
        return f"  SKIP  {issue.package_name} — {action.skip_reason}"
    if action.type == RemediationType.DIRECT:
        projects = ", ".join(c.project_name for c in action.direct_changes)
        widened = " [RANGE WIDENED]" if action.requires_human_review else ""
        return f"  DIRECT  {issue.package_name} → {issue.safe_version} in [{projects}]{widened}"
    if action.type == RemediationType.TRANSITIVE:
        return f"  OVERRIDE  {issue.package_name} → {issue.safe_version} (globalOverride)"
    if action.type == RemediationType.AMBIGUOUS:
        return f"  BOTH    {issue.package_name} → {issue.safe_version} (direct + override)"
    return f"  ?  {issue.package_name}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Snyk Rush auto-remediation")
    parser.add_argument(
        "--repo-root",
        default=".",
        help="Path to the root of the Rush monorepo (default: current directory)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=os.environ.get("DRY_RUN") == "1",
        help="Print the remediation plan without writing files or opening PRs",
    )
    parser.add_argument(
        "--severity",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="Only process issues at or above this severity level",
    )
    args = parser.parse_args()

    repo_root = os.path.abspath(args.repo_root)
    dry_run = args.dry_run

    # -------------------------------------------------------------------------
    # Config
    # -------------------------------------------------------------------------
    snyk_token = _require_env("SNYK_TOKEN")
    snyk_org_id = _require_env("SNYK_ORG_ID")
    github_token = _require_env("GITHUB_TOKEN")
    github_repo = _require_env("GITHUB_REPO")
    anthropic_api_key = os.environ.get("ANTHROPIC_API_KEY")
    scan_item_id = os.environ.get("SNYK_SCAN_ITEM_ID")

    rush_json_path = os.path.join(repo_root, "rush.json")
    pnpm_config_path = os.path.join(
        repo_root, "common", "config", "rush", "pnpm-config.json"
    )
    lockfile_path = os.path.join(
        repo_root, "common", "config", "rush", "pnpm-lock.yaml"
    )

    if not os.path.isfile(rush_json_path):
        log.error("rush.json not found at %s", rush_json_path)
        sys.exit(1)

    if dry_run:
        log.info("DRY RUN — no files will be written, no PRs will be opened")

    # -------------------------------------------------------------------------
    # 1. Fetch Snyk issues
    # -------------------------------------------------------------------------
    log.info("Fetching Snyk issues for org %s …", snyk_org_id)
    all_issues = fetch_issues(snyk_org_id, snyk_token, scan_item_id=scan_item_id)

    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    if args.severity:
        min_level = severity_order.get(args.severity, 0)
        all_issues = [
            i for i in all_issues
            if severity_order.get(i.severity.lower(), 0) >= min_level
        ]
        log.info(
            "Filtered to %d issues at severity >= %s", len(all_issues), args.severity
        )

    if not all_issues:
        log.info("No actionable Snyk issues found — nothing to do.")
        return

    # -------------------------------------------------------------------------
    # 2. Parse Rush repo structure
    # -------------------------------------------------------------------------
    log.info("Parsing Rush project structure from %s", rush_json_path)
    projects = parse_rush_json(rush_json_path)
    pnpm_config = parse_pnpm_config(pnpm_config_path)

    # -------------------------------------------------------------------------
    # 3. Plan remediations
    # -------------------------------------------------------------------------
    log.info("Planning remediations for %d issues …", len(all_issues))
    actions = plan_remediations(
        all_issues, projects, pnpm_config, anthropic_api_key=anthropic_api_key
    )

    skipped = [a for a in actions if a.type == RemediationType.SKIP]
    actionable = [a for a in actions if a.type != RemediationType.SKIP]

    log.info(
        "Plan: %d actionable, %d skipped (already safe)",
        len(actionable),
        len(skipped),
    )
    for action in actions:
        log.info(summarise_action(action))

    if not actionable:
        log.info("No changes required — repo is already at safe versions.")
        return

    if dry_run:
        log.info("Dry run complete — exiting without making changes.")
        return

    # -------------------------------------------------------------------------
    # 4. Apply changes and open PRs (one per actionable issue)
    # -------------------------------------------------------------------------
    pr_urls: List[str] = []
    failures: List[str] = []

    for action in actionable:
        issue = action.issue
        log.info(
            "--- Remediating %s (%s, safe: %s) ---",
            issue.package_name,
            issue.severity,
            issue.safe_version,
        )

        # Apply file changes
        changed_files = apply_remediation(action, pnpm_config_path)
        if not changed_files:
            log.warning("No files changed for %s — skipping", issue.package_name)
            continue

        # Run rush update to regenerate the lockfile
        if not run_rush_update(repo_root):
            msg = (
                f"{issue.package_name}: `rush update` failed after applying changes. "
                f"Files modified: {', '.join(changed_files)}"
            )
            failures.append(msg)
            log.error(msg)
            # Revert the file changes we made so the repo stays consistent
            _git_restore(repo_root, changed_files)
            continue

        # Open GitHub PR
        pr_url = open_pr_for_action(
            action=action,
            changed_files=changed_files,
            lockfile_path=lockfile_path,
            repo_root=repo_root,
            github_repo=github_repo,
            github_token=github_token,
        )
        if pr_url:
            pr_urls.append(pr_url)
            log.info("PR opened: %s", pr_url)
        else:
            failures.append(f"{issue.package_name}: PR creation failed")

        # Reset working tree back to base so the next iteration starts clean
        _git_restore(repo_root, changed_files + [lockfile_path])

    # -------------------------------------------------------------------------
    # 5. Summary
    # -------------------------------------------------------------------------
    print("\n" + "=" * 60)
    print(f"SUMMARY: {len(pr_urls)} PR(s) opened, {len(failures)} failure(s)")
    for url in pr_urls:
        print(f"  ✓ {url}")
    for msg in failures:
        print(f"  ✗ {msg}")
    print("=" * 60)

    if failures:
        sys.exit(1)


def _git_restore(repo_root: str, files: List[str]) -> None:
    """Discard local changes to the given files (git checkout -- <files>)."""
    if not files:
        return
    existing = [f for f in files if os.path.exists(f)]
    if existing:
        subprocess.run(
            ["git", "checkout", "--"] + existing,
            cwd=repo_root,
            capture_output=True,
        )


if __name__ == "__main__":
    main()
