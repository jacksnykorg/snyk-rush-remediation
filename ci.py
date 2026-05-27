#!/usr/bin/env python3
"""
CI entrypoint for Snyk auto-remediation in a Rush/pnpm monorepo.

Pipeline:
  1. Scan every project with `snyk test`
  2. Plan fixes  (direct dep bump or globalOverride)
  3. Apply file changes
  4. Run `rush update` to regenerate the lockfile
  5. Verify: re-scan only the changed projects to confirm vulns are gone
  6. Open a single PR with all fixes

Usage (called from GitHub Actions):
  python ci.py --severity high --concurrency 6

Environment:
  SNYK_TOKEN        snyk auth token (also used by snyk CLI)
  SNYK_ORG          snyk org slug   (optional)
  GITHUB_TOKEN      GitHub PAT / Actions token
  GITHUB_REPO       owner/repo
  ANTHROPIC_API_KEY optional — not used in MVP path
"""

import argparse
import json
import logging
import os
import subprocess
import sys
import textwrap
from typing import List

sys.path.insert(0, os.path.dirname(__file__))

logging.basicConfig(level=logging.INFO, format="%(levelname)-8s %(message)s")
log = logging.getLogger("ci")

from src.models import RemediationAction, RemediationType
from src.rush_parser import parse_rush_json, parse_pnpm_config
from src.remediation import plan_remediations, apply_remediation
from src.snyk_scanner import scan_projects, preflight_check


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo-root",   default=".",   help="Rush monorepo root")
    parser.add_argument("--severity",    default="high", choices=list(SEVERITY_ORDER))
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--dry-run",     action="store_true", default=os.environ.get("DRY_RUN") == "1")
    parser.add_argument("--no-verify",   action="store_true", help="Skip verification re-scan")
    args = parser.parse_args()

    repo_root     = os.path.abspath(args.repo_root)
    rush_json     = os.path.join(repo_root, "rush.json")
    pnpm_cfg      = os.path.join(repo_root, "common", "config", "rush", "pnpm-config.json")
    lockfile_path = os.path.join(repo_root, "common", "config", "rush", "pnpm-lock.yaml")

    if not os.path.isfile(rush_json):
        log.error("rush.json not found at %s", rush_json)
        sys.exit(1)

    github_token = os.environ.get("GITHUB_TOKEN") or _die("GITHUB_TOKEN not set")
    github_repo  = os.environ.get("GITHUB_REPO")  or _die("GITHUB_REPO not set")
    snyk_org     = os.environ.get("SNYK_ORG")

    if args.dry_run:
        log.info("DRY RUN — no files will be written, no PR will be opened")

    # ── 1. Parse repo ────────────────────────────────────────────────────────
    projects    = parse_rush_json(rush_json)
    pnpm_config = parse_pnpm_config(pnpm_cfg)
    log.info("%d projects found in rush.json", len(projects))

    # ── 2. Scan ──────────────────────────────────────────────────────────────
    scannable, skipped = preflight_check(projects, repo_root)
    if skipped:
        for s in skipped:
            log.warning("Skipped (no node_modules): %s", s)
    if not scannable:
        log.error("No projects ready — run `rush install` first")
        sys.exit(1)

    log.info("Scanning %d projects …", len(scannable))
    issues = scan_projects(scannable, repo_root, snyk_org=snyk_org, concurrency=args.concurrency)

    # Filter by severity
    min_level = SEVERITY_ORDER[args.severity]
    issues = [i for i in issues if SEVERITY_ORDER.get(i.severity.lower(), 0) >= min_level]
    log.info("%d issues at severity >= %s", len(issues), args.severity)

    if not issues:
        log.info("Nothing to fix — exiting cleanly")
        sys.exit(0)

    # ── 3. Plan ──────────────────────────────────────────────────────────────
    actions = plan_remediations(issues, projects, pnpm_config)
    actionable = [a for a in actions if a.type != RemediationType.SKIP]

    if not actionable:
        log.info("All issues already fixed — exiting cleanly")
        sys.exit(0)

    log.info("Plan: %d fixes (%d direct dep, %d override)",
             len(actionable),
             sum(1 for a in actionable if a.type == RemediationType.DIRECT),
             sum(1 for a in actionable if a.type == RemediationType.TRANSITIVE))

    for a in actionable:
        i = a.issue
        if a.type == RemediationType.DIRECT:
            for c in a.direct_changes:
                log.info("  DIRECT    %s: %s → %s  [%s]%s",
                         i.package_name, c.old_range, c.new_range, c.project_name,
                         "  ⚠ MAJOR" if c.range_widened else "")
        else:
            log.info("  OVERRIDE  %s: %s → %s",
                     i.package_name, a.override_old_version or "(new)", a.override_new_version)

    if args.dry_run:
        log.info("Dry run complete — no changes made")
        sys.exit(0)

    # ── 4. Apply changes ─────────────────────────────────────────────────────
    changed_files = []
    for action in actionable:
        changed = apply_remediation(action, pnpm_cfg)
        changed_files.extend(changed)
    changed_files = list(set(changed_files))
    log.info("Modified files: %s", [f.replace(repo_root + "/", "") for f in changed_files])

    # ── 5. rush update ───────────────────────────────────────────────────────
    log.info("Running rush update …")
    result = subprocess.run(["rush", "update"], cwd=repo_root)
    if result.returncode != 0:
        log.error("rush update failed — reverting changes")
        _git_restore(repo_root, changed_files)
        sys.exit(1)
    log.info("rush update succeeded")

    # ── 6. Verify: re-scan changed projects only ─────────────────────────────
    verify_failed = []
    if not args.no_verify:
        changed_project_names = {
            c.project_name
            for a in actionable
            for c in a.direct_changes
        }
        # Also re-scan all projects if overrides changed (affects everyone)
        if any(a.type == RemediationType.TRANSITIVE for a in actionable):
            projects_to_verify = scannable
        else:
            projects_to_verify = [p for p in scannable if p.name in changed_project_names]

        if projects_to_verify:
            log.info("Verifying %d project(s) …", len(projects_to_verify))
            verify_issues = scan_projects(
                projects_to_verify, repo_root,
                snyk_org=snyk_org,
                concurrency=args.concurrency,
            )
            verify_issues = [i for i in verify_issues
                             if SEVERITY_ORDER.get(i.severity.lower(), 0) >= min_level]

            fixed_pkgs  = {a.issue.package_name for a in actionable}
            still_open  = [i for i in verify_issues if i.package_name in fixed_pkgs]

            if still_open:
                log.warning("Verification: %d issue(s) still present after fix:", len(still_open))
                for i in still_open:
                    log.warning("  %s  %s  (safe version: %s)", i.severity.upper(), i.package_name, i.safe_version)
                verify_failed = still_open
            else:
                log.info("Verification passed — all targeted vulns resolved")

    # ── 7. Open PR ───────────────────────────────────────────────────────────
    pr_url = _open_pr(
        repo_root=repo_root,
        github_repo=github_repo,
        github_token=github_token,
        lockfile_path=lockfile_path,
        changed_files=changed_files,
        actionable=actionable,
        verify_failed=verify_failed,
    )

    if pr_url:
        log.info("PR opened: %s", pr_url)
        print(f"\n✓ {pr_url}")
    else:
        log.error("PR creation failed")
        sys.exit(1)


# ── PR helpers ────────────────────────────────────────────────────────────────

def _build_pr_body(actionable: List[RemediationAction], verify_failed: list) -> str:
    direct  = [a for a in actionable if a.type == RemediationType.DIRECT]
    overrides = [a for a in actionable if a.type == RemediationType.TRANSITIVE]
    major   = [a for a in actionable if a.requires_human_review]

    lines = [
        "## Snyk auto-remediation",
        "",
        f"Automated fix for **{len(actionable)} vulnerability/ies** "
        f"({len(direct)} direct dep bump{'s' if len(direct)!=1 else ''}, "
        f"{len(overrides)} globalOverride{'s' if len(overrides)!=1 else ''}).",
        "",
    ]

    if direct:
        lines += ["### Direct dependency changes", ""]
        for a in direct:
            cve = a.issue.cve_ids[0] if a.issue.cve_ids else a.issue.id
            for c in a.direct_changes:
                major_flag = " ⚠ **major version bump**" if c.range_widened else ""
                lines.append(
                    f"- `{c.package_json_path.split('/')[-2]}/package.json` — "
                    f"`{c.dep_type}.{a.issue.package_name}`: "
                    f"`{c.old_range}` → `{c.new_range}`  "
                    f"({a.issue.severity}, {cve}){major_flag}"
                )
        lines.append("")

    if overrides:
        lines += ["### Global override changes (`pnpm-config.json`)", ""]
        for a in overrides:
            cve = a.issue.cve_ids[0] if a.issue.cve_ids else a.issue.id
            lines.append(
                f"- `globalOverrides.{a.override_package}`: "
                f"`{a.override_old_version or '(new)'}` → `{a.override_new_version}`  "
                f"({a.issue.severity}, {cve})"
            )
        lines.append("")

    if major:
        lines += [
            "> [!WARNING]",
            "> **Major version bump detected** on: "
            + ", ".join(f"`{a.issue.package_name}`" for a in major)
            + ". Review for breaking changes before merging.",
            "",
        ]

    if verify_failed:
        lines += [
            "> [!CAUTION]",
            "> **Verification scan found remaining issues** for: "
            + ", ".join(f"`{i.package_name}`" for i in verify_failed)
            + ". The fix version may be insufficient — manual review required.",
            "",
        ]
    else:
        lines.append("✅ Verification scan passed — all targeted vulnerabilities resolved.\n")

    lines += [
        "---",
        "_Opened by snyk-rush-remediate. CI runs `rush build` + `rush test` — "
        "do not merge without passing checks._",
    ]
    return "\n".join(lines)


def _open_pr(
    repo_root, github_repo, github_token,
    lockfile_path, changed_files, actionable, verify_failed,
):
    from src.github_client import (
        git_default_branch, git_current_branch,
        git_create_and_checkout_branch, git_add, git_commit, git_push,
        create_pull_request,
    )
    import subprocess

    base    = git_default_branch(repo_root)
    branch  = "snyk-fix/auto-remediate"
    original = git_current_branch(repo_root)

    all_files = list(set(changed_files + ([lockfile_path] if os.path.isfile(lockfile_path) else [])))
    pkgs = ", ".join(sorted({a.issue.package_name for a in actionable}))
    title = f"fix(security): auto-remediate {len(actionable)} Snyk vulnerability/ies"

    try:
        git_create_and_checkout_branch(repo_root, branch)
        git_add(repo_root, all_files)
        git_commit(repo_root, f"fix(security): remediate {pkgs}\n\nAutomated Snyk fix for: {pkgs}")
        git_push(repo_root, branch)
        body = _build_pr_body(actionable, verify_failed)
        return create_pull_request(github_repo, github_token, title, body, branch, base)
    except Exception as exc:
        log.error("PR creation failed: %s", exc)
        return None
    finally:
        try:
            subprocess.run(["git", "checkout", original], cwd=repo_root,
                           capture_output=True, check=False)
        except Exception:
            pass


def _git_restore(repo_root, files):
    import subprocess
    existing = [f for f in files if os.path.exists(f)]
    if existing:
        subprocess.run(["git", "checkout", "--"] + existing,
                       cwd=repo_root, capture_output=True)


def _die(msg):
    log.error(msg)
    sys.exit(1)


if __name__ == "__main__":
    main()
