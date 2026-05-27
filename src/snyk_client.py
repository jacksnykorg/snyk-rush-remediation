"""
Snyk REST API client.

Fetches aggregated vulnerability issues for an organisation using the
stable REST API (not the legacy API).  Handles cursor-based pagination
and maps raw response attributes into SnykIssue dataclasses.
"""

import logging
from typing import Any, Dict, List, Optional

import requests

from .models import SnykIssue

log = logging.getLogger(__name__)

SNYK_REST_BASE = "https://api.snyk.io/rest"
# Pin to a known stable version; update as Snyk releases new API versions.
API_VERSION = "2024-10-15"


def _headers(token: str) -> Dict[str, str]:
    return {
        "Authorization": f"token {token}",
        "Content-Type": "application/vnd.api+json",
    }


def _extract_safe_version(attributes: Dict[str, Any]) -> Optional[str]:
    """
    Walk attributes.coordinates[].remedies[].details.upgradePath and return
    the safe version for the *vulnerable package itself*.

    upgradePath is an ordered chain of "pkg@version" strings:
      - Direct dep:    ["vulnerable-pkg@safe-version"]
      - Transitive:    ["direct-parent@bumped-version", ..., "vulnerable-pkg@safe-version"]

    We match on the package name from the same coordinate's representations so
    we always pick the vulnerable package's entry, not a parent's version.
    """
    from .semver_utils import safe_version_is_higher

    best: Optional[str] = None
    coordinates = attributes.get("coordinates") or []

    for coord in coordinates:
        # Collect the package names reported as vulnerable in this coordinate
        vuln_names = set()
        for rep in coord.get("representations") or []:
            name = (rep.get("package") or {}).get("name")
            if name:
                vuln_names.add(name)

        for remedy in coord.get("remedies") or []:
            details = remedy.get("details") or {}
            upgrade_path = details.get("upgradePath") or []

            # Walk upgradePath entries looking for the vulnerable package name.
            # Fall back to the last entry if no name match is found (handles
            # cases where representations are missing or names differ).
            matched: Optional[str] = None
            fallback: Optional[str] = None

            for entry in upgrade_path:
                entry_str = str(entry)
                if "@" not in entry_str:
                    continue
                pkg_part, ver_part = entry_str.rsplit("@", 1)
                # scoped packages like @scope/name have an extra @ — re-split
                # from the left to get the package name correctly.
                # e.g. "@scope/pkg@1.2.3" → rsplit("@",1) → ["@scope/pkg", "1.2.3"] ✓
                fallback = ver_part
                if pkg_part in vuln_names:
                    matched = ver_part
                    break  # found the target — stop

            candidate = matched or fallback
            if candidate:
                if best is None or safe_version_is_higher(best, candidate):
                    best = candidate

    return best


def _extract_package_name(attributes: Dict[str, Any]) -> Optional[str]:
    """Pull the package name from coordinates[].representations[].package.name."""
    coordinates = attributes.get("coordinates") or []
    for coord in coordinates:
        for rep in coord.get("representations") or []:
            pkg = rep.get("package") or {}
            name = pkg.get("name")
            if name:
                return name
    return None


def _extract_affected_versions(attributes: Dict[str, Any]) -> List[str]:
    coordinates = attributes.get("coordinates") or []
    versions: List[str] = []
    for coord in coordinates:
        for rep in coord.get("representations") or []:
            pkg = rep.get("package") or {}
            v = pkg.get("version")
            if v and v not in versions:
                versions.append(v)
    return versions


def _extract_cves(attributes: Dict[str, Any]) -> List[str]:
    problems = attributes.get("problems") or []
    return [
        p["id"]
        for p in problems
        if p.get("id", "").upper().startswith("CVE")
    ]


def _parse_issue(raw: Dict[str, Any]) -> Optional[SnykIssue]:
    issue_id = raw.get("id", "")
    attrs = raw.get("attributes") or {}

    package_name = _extract_package_name(attrs)
    if not package_name:
        log.debug("Skipping issue %s — no package name found", issue_id)
        return None

    safe_version = _extract_safe_version(attrs)

    return SnykIssue(
        id=issue_id,
        title=attrs.get("title", "Unknown"),
        severity=attrs.get("effective_severity_level") or attrs.get("severity", "unknown"),
        package_name=package_name,
        affected_versions=_extract_affected_versions(attrs),
        safe_version=safe_version,
        cve_ids=_extract_cves(attrs),
        raw=raw,
    )


def fetch_issues(
    org_id: str,
    token: str,
    *,
    scan_item_id: Optional[str] = None,
    limit: int = 100,
) -> List[SnykIssue]:
    """
    Fetch all package vulnerability issues for the given Snyk organisation.

    Optional `scan_item_id` narrows results to a specific snapshot (useful
    when you have many projects and want to target one).

    Returns deduplicated issues by issue ID, keeping the highest safe version
    when the same package appears in multiple issues.
    """
    url = f"{SNYK_REST_BASE}/orgs/{org_id}/issues"
    params: Dict[str, Any] = {
        "version": API_VERSION,
        "limit": limit,
        "type": "package_vulnerability",
    }
    if scan_item_id:
        params["scan_item.id"] = scan_item_id
        params["scan_item.type"] = "project"

    seen: Dict[str, SnykIssue] = {}
    page = 0

    while url:
        log.info("Fetching Snyk issues page %d …", page)
        resp = requests.get(url, headers=_headers(token), params=params if page == 0 else None)
        resp.raise_for_status()
        body = resp.json()

        for raw_issue in body.get("data") or []:
            issue = _parse_issue(raw_issue)
            if issue is None:
                continue
            existing = seen.get(issue.id)
            if existing is None:
                seen[issue.id] = issue
            else:
                # Keep the higher safe version across duplicate records.
                from .semver_utils import safe_version_is_higher
                if safe_version_is_higher(existing.safe_version, issue.safe_version or ""):
                    seen[issue.id] = issue

        # Cursor-based pagination via links.next
        links = body.get("links") or {}
        next_url = links.get("next")
        url = f"{SNYK_REST_BASE}{next_url}" if next_url and not next_url.startswith("http") else next_url
        params = {}
        page += 1

    issues = list(seen.values())
    log.info("Fetched %d unique Snyk issues", len(issues))
    return issues
