"""
Remediation logic for Rush/pnpm monorepos.

Implements Aaron's two-path workflow:
  Path A — package is a direct dep in one or more package.json files
            → bump the version range in each file to ^{fixedIn}
  Path B — package is not declared directly anywhere
            → add or bump globalOverrides in pnpm-config.json

No semver range satisfaction analysis. If Snyk says fixedIn is X, we write X.
"""

import logging
from typing import Any, Dict, List, Optional, Tuple

from .models import DirectDepChange, Project, RemediationAction, RemediationType, SnykIssue
from .rush_parser import build_direct_dep_index, update_package_json_dep, update_pnpm_config_override
from .semver_utils import _parse_version, safe_version_is_higher

log = logging.getLogger(__name__)


def _is_major_bump(old_range: str, new_version: str) -> bool:
    """True if the fix crosses a major version boundary."""
    old_ver = _parse_version(old_range.lstrip("^~>=<"))
    new_ver = _parse_version(new_version)
    if old_ver is None or new_ver is None:
        return False
    return new_ver.major > old_ver.major


def _new_range(old_range: str, fixed_in: str) -> str:
    """
    Re-anchor the existing range operator to the fixedIn version.
    ^4.17.0  + 4.17.21  →  ^4.17.21
    ~3.2.0   + 3.3.0    →  ~3.3.0
    4.17.20  + 4.17.21  →  4.17.21   (exact pin stays exact)
    >=4.0.0  + 4.17.21  →  >=4.17.21
    """
    r = old_range.strip()
    for prefix in (">=", "<=", "~", "^"):
        if r.startswith(prefix):
            return f"{prefix}{fixed_in}"
    return fixed_in  # exact pin or unrecognised — write the version directly


def plan_remediations(
    issues: List[SnykIssue],
    projects: List[Project],
    pnpm_config: Dict[str, Any],
) -> List[RemediationAction]:
    """
    Build a RemediationAction for every issue. Does NOT write any files.

    Deduplicates by package name — when multiple Snyk issues affect the same
    package we keep the one with the highest fixedIn version.
    """
    # Deduplicate: keep the issue that requires the highest safe version.
    deduped: Dict[str, SnykIssue] = {}
    for issue in issues:
        if not issue.safe_version:
            log.warning("Issue %s (%s) has no fixedIn version — skipping", issue.id, issue.package_name)
            continue
        existing = deduped.get(issue.package_name)
        if existing is None or safe_version_is_higher(existing.safe_version, issue.safe_version):
            deduped[issue.package_name] = issue

    direct_index = build_direct_dep_index(projects)

    return [
        _plan_single(issue, direct_index, pnpm_config)
        for issue in deduped.values()
    ]


def _plan_single(
    issue: SnykIssue,
    direct_index: Dict[str, List[Tuple[Project, str, str]]],
    pnpm_config: Dict[str, Any],
) -> RemediationAction:
    fixed_in = issue.safe_version
    pkg = issue.package_name
    direct_hits = direct_index.get(pkg, [])

    # ── Path B: not a direct dep anywhere → globalOverride ───────────────────
    if not direct_hits:
        global_overrides = pnpm_config.get("globalOverrides") or {}
        existing = global_overrides.get(pkg)
        return RemediationAction(
            issue=issue,
            type=RemediationType.TRANSITIVE,
            override_package=pkg,
            override_old_version=existing,
            override_new_version=fixed_in,
        )

    # ── Path A: direct dep → bump in each package.json ───────────────────────
    direct_changes = []
    major_bump = False

    for project, dep_type, old_range in direct_hits:
        bumped = _new_range(old_range, fixed_in)
        is_major = _is_major_bump(old_range, fixed_in)
        if is_major:
            major_bump = True
        direct_changes.append(DirectDepChange(
            project_name=project.name,
            package_json_path=project.package_json_path,
            dep_type=dep_type,
            old_range=old_range,
            new_range=bumped,
            range_widened=is_major,
        ))

    return RemediationAction(
        issue=issue,
        type=RemediationType.DIRECT,
        direct_changes=direct_changes,
        requires_human_review=major_bump,
    )


def apply_remediation(action: RemediationAction, pnpm_config_path: str) -> List[str]:
    """Write file changes. Returns list of modified paths."""
    changed: List[str] = []

    for change in action.direct_changes:
        update_package_json_dep(
            change.package_json_path,
            change.dep_type,
            action.issue.package_name,
            change.new_range,
        )
        changed.append(change.package_json_path)

    if action.override_package and action.override_new_version:
        update_pnpm_config_override(
            pnpm_config_path,
            action.override_package,
            action.override_new_version,
        )
        changed.append(pnpm_config_path)

    return list(set(changed))
