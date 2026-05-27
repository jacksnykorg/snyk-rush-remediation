#!/usr/bin/env python3
"""
Scan a Rush monorepo for Snyk vulnerabilities and print a remediation plan.

Default mode: runs `snyk test --json` per project, symlinking the central
Rush lockfile into each project directory so transitive deps are resolved.

Usage:
    python scan.py --repo-root /path/to/repo

    # Use fixture data (no snyk CLI required)
    python scan.py --repo-root ./sample_repo --mock

    # Scope to specific projects
    python scan.py --repo-root /path/to/repo --projects packages/api,packages/web

Environment variables:
    SNYK_ORG       Snyk organisation slug (optional — uses your default org if unset)
    MOCK=1         Use bundled fixture data instead of running snyk
"""

import argparse
import json
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

logging.basicConfig(level=logging.INFO, format="%(levelname)-8s %(message)s")
log = logging.getLogger("scan")

from src.models import RemediationType
from src.rush_parser import parse_rush_json, parse_pnpm_config, build_direct_dep_index
from src.remediation import plan_remediations


def load_mock_issues():
    from tests.fixtures import ALL_ISSUES
    from src.snyk_client import _parse_issue
    issues = []
    for raw in ALL_ISSUES:
        parsed = _parse_issue(raw)
        if parsed:
            issues.append(parsed)
    return issues


def main():
    parser = argparse.ArgumentParser(description="Snyk Rush scanner + remediation planner")
    parser.add_argument("--repo-root", default=".", help="Path to the Rush monorepo root")
    parser.add_argument("--mock", action="store_true", default=os.environ.get("MOCK") == "1",
                        help="Use fixture data instead of running snyk test")
    parser.add_argument("--projects", default=None,
                        help="Comma-separated project folders to scan (default: all)")
    parser.add_argument("--json", dest="output_json", action="store_true",
                        help="Print plan as JSON")
    parser.add_argument("--severity", choices=["critical", "high", "medium", "low"],
                        default=None, help="Only show issues at or above this severity")
    parser.add_argument("--concurrency", type=int, default=4,
                        help="Number of projects to scan in parallel (default: 4)")
    args = parser.parse_args()

    repo_root = os.path.abspath(args.repo_root)
    rush_json = os.path.join(repo_root, "rush.json")
    pnpm_cfg  = os.path.join(repo_root, "common", "config", "rush", "pnpm-config.json")

    if not os.path.isfile(rush_json):
        log.error("rush.json not found at %s", rush_json)
        sys.exit(1)

    # ── 1. Parse repo structure ──────────────────────────────────────────────
    projects    = parse_rush_json(rush_json)
    pnpm_config = parse_pnpm_config(pnpm_cfg)
    direct_idx  = build_direct_dep_index(projects)

    if args.projects:
        wanted = set(p.strip() for p in args.projects.split(","))
        projects = [p for p in projects if p.path in wanted]
        if not projects:
            log.error("No projects matched: %s", args.projects)
            sys.exit(1)

    log.info("%d Rush projects | %d direct deps indexed | %d globalOverrides",
             len(projects), len(direct_idx),
             len(pnpm_config.get("globalOverrides") or {}))

    # ── 2. Scan ──────────────────────────────────────────────────────────────
    if args.mock:
        log.info("Using mock Snyk data (--mock)")
        issues = load_mock_issues()
    else:
        _check_snyk_installed()
        from src.snyk_scanner import scan_projects
        snyk_org = os.environ.get("SNYK_ORG")
        issues = scan_projects(
            projects, repo_root,
            snyk_org=snyk_org,
            concurrency=args.concurrency,
        )

    if not issues:
        if args.output_json:
            print("[]")
        else:
            print("\nNo vulnerabilities found.")
        return

    # Severity filter
    if args.severity:
        order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        min_level = order[args.severity]
        issues = [i for i in issues if order.get(i.severity.lower(), 0) >= min_level]
        log.info("Filtered to %d issues at severity >= %s", len(issues), args.severity)

    log.info("%d vulnerabilities to plan against", len(issues))

    # ── 3. Plan ──────────────────────────────────────────────────────────────
    actions = plan_remediations(issues, projects, pnpm_config)

    if args.output_json:
        _print_json(actions)
        return

    _print_plan(actions)


def _check_snyk_installed():
    import shutil
    if shutil.which("snyk") is None:
        log.error(
            "snyk CLI not found on PATH.\n"
            "Install it:  npm install -g snyk\n"
            "Then authenticate:  snyk auth\n"
            "Or run with --mock to use fixture data."
        )
        sys.exit(1)


def _print_plan(actions):
    by_type = {t: [] for t in RemediationType}
    for a in actions:
        by_type[a.type].append(a)

    _section("SKIP  (already safe or no fix available)",
             by_type[RemediationType.SKIP])
    _section("DIRECT  — bump version range in package.json",
             by_type[RemediationType.DIRECT])
    _section("TRANSITIVE  — add/bump globalOverride in pnpm-config.json",
             by_type[RemediationType.TRANSITIVE])
    _section("AMBIGUOUS  — needs human review",
             by_type[RemediationType.AMBIGUOUS])

    actionable = [a for a in actions if a.type != RemediationType.SKIP]
    needs_review = [a for a in actionable if a.requires_human_review]

    print(f"\n{'─'*64}")
    print(f"  {len(actionable)} actionable  |  {len(by_type[RemediationType.SKIP])} skipped")
    if needs_review:
        pkgs = ", ".join(a.issue.package_name for a in needs_review)
        print(f"  ⚠  {len(needs_review)} require human review (major version bump): {pkgs}")


def _section(heading, actions):
    if not actions:
        return
    print(f"\n{'─'*64}")
    print(f"  {heading}  ({len(actions)})")
    print(f"{'─'*64}")
    for a in actions:
        i = a.issue
        cve = i.cve_ids[0] if i.cve_ids else "—"
        print(f"  {i.severity.upper():<10} {i.package_name:<24} → {i.safe_version or '?':<12} {cve}")
        if a.skip_reason:
            print(f"             {a.skip_reason}")
        for c in a.direct_changes:
            flag = "  ⚠ MAJOR BUMP" if c.range_widened else ""
            print(f"             [{c.project_name}] {c.dep_type}.{i.package_name}: "
                  f"{c.old_range} → {c.new_range}{flag}")
        if a.override_package:
            print(f"             globalOverrides.{a.override_package}: "
                  f"{a.override_old_version or '(new)'} → {a.override_new_version}")


def _print_json(actions):
    out = []
    for a in actions:
        i = a.issue
        out.append({
            "package":              i.package_name,
            "safe_version":         i.safe_version,
            "severity":             i.severity,
            "cves":                 i.cve_ids,
            "snyk_id":              i.id,
            "type":                 a.type.value,
            "requires_human_review": a.requires_human_review,
            "skip_reason":          a.skip_reason,
            "direct_changes": [
                {
                    "project":          c.project_name,
                    "package_json_path": c.package_json_path,
                    "dep_type":         c.dep_type,
                    "old_range":        c.old_range,
                    "new_range":        c.new_range,
                    "range_widened":    c.range_widened,
                }
                for c in a.direct_changes
            ],
            "override": {
                "package":     a.override_package,
                "old_version": a.override_old_version,
                "new_version": a.override_new_version,
            } if a.override_package else None,
        })
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
