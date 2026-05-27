"""
Local Snyk scanner for Rush/pnpm monorepos.

Runs `snyk test --json` per project in parallel, temporarily symlinking the
central Rush lockfile into each project directory so Snyk can resolve
transitive dependencies correctly.
"""

import json
import logging
import os
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from .models import Project, SnykIssue
from .semver_utils import safe_version_is_higher

log = logging.getLogger(__name__)

LOCKFILE_NAME = "pnpm-lock.yaml"
DEFAULT_CONCURRENCY = 4


# ── Pre-flight ────────────────────────────────────────────────────────────────

def preflight_check(projects: List[Project], repo_root: str) -> Tuple[List[Project], List[str]]:
    """
    Split projects into (scannable, skipped_reasons).

    A project is scannable if its node_modules directory exists — Snyk
    requires resolved dependencies to be present.  In a Rush repo this means
    `rush install` (or `pnpm install`) must have been run first.
    """
    central_lockfile = _find_central_lockfile(repo_root)

    scannable: List[Project] = []
    skipped: List[str] = []

    if central_lockfile is None:
        log.warning(
            "No pnpm-lock.yaml found at common/config/rush/pnpm-lock.yaml. "
            "Snyk will scan without lockfile — transitive vulnerabilities may be missed. "
            "Run `rush install` to generate it."
        )

    for project in projects:
        project_dir = os.path.dirname(project.package_json_path)
        node_modules = os.path.join(project_dir, "node_modules")
        if not os.path.isdir(node_modules):
            skipped.append(
                f"{project.name}: node_modules missing — run `rush install` first"
            )
        else:
            scannable.append(project)

    return scannable, skipped


def _find_central_lockfile(repo_root: str) -> Optional[str]:
    candidate = os.path.join(repo_root, "common", "config", "rush", LOCKFILE_NAME)
    if os.path.isfile(candidate):
        return candidate
    root_candidate = os.path.join(repo_root, LOCKFILE_NAME)
    if os.path.isfile(root_candidate):
        return root_candidate
    return None


# ── Per-project scan ──────────────────────────────────────────────────────────

class ScanResult(NamedTuple):
    project: Project
    issues: List[SnykIssue]
    error: Optional[str]
    duration_s: float


def _scan_one(
    project: Project,
    central_lockfile: Optional[str],
    extra_args: List[str],
) -> ScanResult:
    project_dir = os.path.dirname(project.package_json_path)
    symlink_path = os.path.join(project_dir, LOCKFILE_NAME)
    symlinked = False
    t0 = time.monotonic()

    try:
        if central_lockfile and not os.path.exists(symlink_path):
            os.symlink(central_lockfile, symlink_path)
            symlinked = True

        data = _run_snyk_test(project_dir, extra_args)
        issues = _parse_snyk_output(data)
        return ScanResult(project, issues, None, time.monotonic() - t0)

    except RuntimeError as exc:
        return ScanResult(project, [], str(exc), time.monotonic() - t0)

    finally:
        if symlinked and os.path.islink(symlink_path):
            os.unlink(symlink_path)


def _run_snyk_test(project_dir: str, extra_args: List[str]) -> Dict[str, Any]:
    cmd = [
        "snyk", "test",
        "--json",
        "--package-manager=pnpm",
        "--file=package.json",
    ] + extra_args

    result = subprocess.run(cmd, cwd=project_dir, capture_output=True, text=True)

    if not result.stdout.strip():
        raise RuntimeError(
            f"snyk produced no JSON output\n"
            f"stdout: {result.stdout[:300]}\nstderr: {result.stderr[:300]}"
        )

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"snyk output not valid JSON: {exc}\n{result.stdout[:300]}") from exc

    if result.returncode == 2:
        raise RuntimeError(data.get("error") or result.stderr or "unknown snyk error")

    return data


def _pick_safe_version(fixed_in: List[str], installed: str) -> Optional[str]:
    """
    From Snyk's fixedIn list, return the lowest version that is strictly
    greater than the installed version.

    Snyk sometimes returns fixes for multiple release branches, e.g.
    minimist fixedIn: ["0.2.4", "1.2.6"] when 1.2.5 is installed.
    Taking index 0 would produce a downgrade (0.2.4 < 1.2.5).
    We want the smallest version that actually moves forward.

    Falls back to the highest fixedIn if none are greater (shouldn't happen
    in practice, but guards against bad Snyk data).
    """
    from .semver_utils import _parse_version

    if not fixed_in:
        return None

    installed_ver = _parse_version(installed)

    candidates = []
    for v in fixed_in:
        parsed = _parse_version(v)
        if parsed is None:
            continue
        if installed_ver is None or parsed > installed_ver:
            candidates.append((parsed, v))

    if candidates:
        # lowest version that is still a genuine upgrade
        return min(candidates, key=lambda t: t[0])[1]

    # All fixedIn versions are <= installed — return the highest one as a
    # best-effort fallback (Snyk data may be stale or the pkg already fixed).
    parsed_all = [(p, v) for v in fixed_in if (p := _parse_version(v)) is not None]
    return max(parsed_all, key=lambda t: t[0])[1] if parsed_all else fixed_in[0]


def _parse_snyk_output(data: Dict[str, Any]) -> List[SnykIssue]:
    """
    Deduplicate within a single project: same Snyk issue ID can appear many
    times (once per vulnerable dep path). Keep the highest fixedIn version.
    """
    seen: Dict[str, SnykIssue] = {}

    for vuln in data.get("vulnerabilities") or []:
        issue_id = vuln.get("id", "")
        pkg_name = vuln.get("packageName", "")
        if not pkg_name:
            continue

        installed_version: str = vuln.get("version", "")
        fixed_in: List[str] = vuln.get("fixedIn") or []
        safe_version: Optional[str] = _pick_safe_version(fixed_in, installed_version)
        if safe_version is None:
            for entry in reversed(vuln.get("upgradePath") or []):
                if "@" in str(entry):
                    safe_version = str(entry).rsplit("@", 1)[-1]
                    break

        cves: List[str] = (vuln.get("identifiers") or {}).get("CVE") or []

        existing = seen.get(issue_id)
        if existing is None:
            seen[issue_id] = SnykIssue(
                id=issue_id,
                title=vuln.get("title", "Unknown"),
                severity=vuln.get("severity", "unknown"),
                package_name=pkg_name,
                affected_versions=[vuln.get("version", "")] if vuln.get("version") else [],
                safe_version=safe_version,
                cve_ids=cves,
                raw=vuln,
            )
        elif safe_version and safe_version_is_higher(existing.safe_version, safe_version):
            existing.safe_version = safe_version

    return list(seen.values())


# ── Parallel orchestration ────────────────────────────────────────────────────

def scan_projects(
    projects: List[Project],
    repo_root: str,
    snyk_org: Optional[str] = None,
    extra_snyk_args: Optional[List[str]] = None,
    concurrency: int = DEFAULT_CONCURRENCY,
) -> List[SnykIssue]:
    """
    Scan all projects in parallel (up to `concurrency` at once).

    Returns deduplicated issues across all projects, keeping the highest
    required safe version when the same issue appears in multiple projects.
    """
    # Pre-flight: skip projects with no node_modules
    scannable, skipped = preflight_check(projects, repo_root)

    if skipped:
        log.warning("%d project(s) skipped (no node_modules):", len(skipped))
        for s in skipped:
            log.warning("  %s", s)

    if not scannable:
        log.error(
            "No projects are ready to scan. Run `rush install` first to "
            "install dependencies, then re-run."
        )
        return []

    central_lockfile = _find_central_lockfile(repo_root)
    extra_args = list(extra_snyk_args or [])
    if snyk_org:
        extra_args.append(f"--org={snyk_org}")

    log.info(
        "Scanning %d/%d projects (concurrency=%d) …",
        len(scannable), len(projects), concurrency,
    )

    # Thread-safe progress counter
    completed = 0
    lock = threading.Lock()

    all_issues: Dict[str, SnykIssue] = {}
    errors: List[str] = []
    total_duration = 0.0

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = {
            pool.submit(_scan_one, project, central_lockfile, extra_args): project
            for project in scannable
        }

        for future in as_completed(futures):
            result: ScanResult = future.result()

            with lock:
                completed += 1
                pct = int(completed / len(scannable) * 100)
                status = f"✓ {result.project.name}" if not result.error else f"✗ {result.project.name}"
                log.info("[%3d%%] %s — %d vulns (%.1fs)",
                         pct, status, len(result.issues), result.duration_s)

            if result.error:
                errors.append(f"{result.project.name}: {result.error}")
                continue

            for issue in result.issues:
                key = f"{issue.package_name}::{issue.id}"
                existing = all_issues.get(key)
                if existing is None:
                    all_issues[key] = issue
                elif safe_version_is_higher(existing.safe_version, issue.safe_version or ""):
                    all_issues[key] = issue

            total_duration += result.duration_s

    # Summary
    issues = list(all_issues.values())
    wall_time_saved = total_duration - (total_duration / concurrency)

    log.info(
        "Scan complete: %d unique issues across %d projects | "
        "%d failed | ~%.0fs saved vs sequential",
        len(issues), len(scannable), len(errors), wall_time_saved,
    )

    if errors:
        log.warning("Failed projects:")
        for e in errors:
            log.warning("  %s", e)

    return issues
