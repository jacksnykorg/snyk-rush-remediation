"""
Rush monorepo parser.

Reads rush.json, individual project package.json files, and
common/config/rush/pnpm-config.json to build the data structures that the
remediation logic needs.
"""

import json
import logging
import os
from typing import Any, Dict, List, Optional, Tuple

from .models import Project

log = logging.getLogger(__name__)


def _strip_jsonc(content: str) -> str:
    """
    Remove JSONC (JSON-with-Comments) constructs so the result is valid JSON.

    Handles:
      - Single-line  //  comments
      - Multi-line   /* ... */  comments
      - Trailing commas before ] or }

    Correctly skips comment markers that appear inside string literals.
    """
    import re

    result = []
    i = 0
    n = len(content)
    in_string = False

    while i < n:
        ch = content[i]

        if in_string:
            result.append(ch)
            if ch == "\\" and i + 1 < n:
                # escaped character — consume both chars so \" doesn't end string
                i += 1
                result.append(content[i])
            elif ch == '"':
                in_string = False
            i += 1
            continue

        # Not inside a string
        if ch == '"':
            in_string = True
            result.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and content[i + 1] == "/":
            # Single-line comment — skip to end of line
            while i < n and content[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and content[i + 1] == "*":
            # Multi-line comment — skip to */
            i += 2
            while i < n - 1 and not (content[i] == "*" and content[i + 1] == "/"):
                i += 1
            i += 2  # skip the closing */
        else:
            result.append(ch)
            i += 1

    stripped = "".join(result)
    # Remove trailing commas before ] or }
    stripped = re.sub(r",(\s*[}\]])", r"\1", stripped)
    return stripped


def load_json(path: str) -> Any:
    with open(path, encoding="utf-8") as f:
        content = f.read()
    return json.loads(_strip_jsonc(content))


def write_json(path: str, data: Any) -> None:
    """
    Write `data` back to a JSON/JSONC file.

    For files that already exist we detect their indentation and preserve it.
    We do NOT try to round-trip comments — JSONC comments are stripped on
    read and will be absent from the rewritten file.  This is an acceptable
    trade-off: the files we actually write to in practice are package.json
    (no comments) and pnpm-config.json (comments are informational).
    """
    indent = _detect_indent(path)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=indent, ensure_ascii=False)
        f.write("\n")


def _detect_indent(path: str) -> int:
    """Return the indent width used in an existing JSON file, defaulting to 2."""
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                stripped = line.lstrip()
                if stripped and stripped[0] not in ("{", "[", "}", "]", "/", "#"):
                    leading = len(line) - len(line.lstrip(" "))
                    if leading > 0:
                        return leading
    except Exception:
        pass
    return 2


def parse_rush_json(rush_json_path: str) -> List[Project]:
    """
    Parse rush.json and return a list of Project objects.

    Rush project entries look like:
        { "packageName": "...", "projectFolder": "apps/my-app" }
    """
    repo_root = os.path.dirname(rush_json_path)
    data = load_json(rush_json_path)
    projects = []
    for entry in data.get("projects") or []:
        folder = entry.get("projectFolder", "")
        name = entry.get("packageName", folder)
        abs_folder = os.path.join(repo_root, folder)
        pkg_path = os.path.join(abs_folder, "package.json")
        if not os.path.isfile(pkg_path):
            log.warning("package.json not found for project %s at %s", name, pkg_path)
            continue
        projects.append(Project(name=name, path=folder, package_json_path=pkg_path))
    log.info("Parsed %d projects from rush.json", len(projects))
    return projects


def parse_pnpm_config(pnpm_config_path: str) -> Dict[str, Any]:
    """
    Read common/config/rush/pnpm-config.json.
    Returns the full config dict (caller reads/writes globalOverrides).

    Also checks common/config/rush/common-versions.json for preferredVersions
    and merges them into a synthetic globalOverrides key so the planner has
    a single place to look.  Entries in pnpm-config.json take precedence.
    """
    config: Dict[str, Any] = {}
    if os.path.isfile(pnpm_config_path):
        config = load_json(pnpm_config_path)
    else:
        log.warning("pnpm-config.json not found at %s — treating as empty", pnpm_config_path)

    # Merge in preferredVersions from common-versions.json if present
    common_versions_path = os.path.join(
        os.path.dirname(pnpm_config_path), "common-versions.json"
    )
    if os.path.isfile(common_versions_path):
        try:
            cv = load_json(common_versions_path)
            preferred = cv.get("preferredVersions") or {}
            overrides = config.setdefault("globalOverrides", {})
            for pkg, ver in preferred.items():
                if pkg not in overrides:
                    overrides[pkg] = ver
            if preferred:
                log.info(
                    "Merged %d preferredVersions from common-versions.json into globalOverrides",
                    len(preferred),
                )
        except Exception as exc:
            log.warning("Could not read common-versions.json: %s", exc)

    return config


def build_direct_dep_index(
    projects: List[Project],
) -> Dict[str, List[Tuple[Project, str, str]]]:
    """
    Return a mapping of package_name -> [(project, dep_type, current_range), ...]
    covering all direct dependencies declared across all projects.

    dep_type is "dependencies" or "devDependencies".
    """
    index: Dict[str, List[Tuple[Project, str, str]]] = {}
    for project in projects:
        try:
            pkg = load_json(project.package_json_path)
        except Exception as exc:
            log.warning("Could not read %s: %s", project.package_json_path, exc)
            continue
        for dep_type in ("dependencies", "devDependencies"):
            for pkg_name, version_range in (pkg.get(dep_type) or {}).items():
                # Skip workspace protocol refs — these are internal packages,
                # not external deps that Snyk would report vulnerabilities on.
                if str(version_range).startswith("workspace:"):
                    continue
                index.setdefault(pkg_name, []).append((project, dep_type, version_range))
    return index


def update_package_json_dep(
    package_json_path: str,
    dep_type: str,
    package_name: str,
    new_range: str,
) -> None:
    """Write a new version range for a package into the given package.json."""
    data = load_json(package_json_path)
    if dep_type not in data or package_name not in data[dep_type]:
        raise KeyError(f"{dep_type}.{package_name} not found in {package_json_path}")
    data[dep_type][package_name] = new_range
    write_json(package_json_path, data)
    log.info("Updated %s > %s.%s to %s", package_json_path, dep_type, package_name, new_range)


def update_pnpm_config_override(
    pnpm_config_path: str,
    package_name: str,
    new_version: str,
) -> Optional[str]:
    """
    Add or bump a globalOverride for `package_name` in pnpm-config.json.
    Returns the previous value (None if it was not present).
    """
    data = parse_pnpm_config(pnpm_config_path)
    overrides = data.setdefault("globalOverrides", {})
    old = overrides.get(package_name)
    overrides[package_name] = new_version
    write_json(pnpm_config_path, data)
    log.info(
        "Updated pnpm-config.json globalOverrides.%s: %s -> %s",
        package_name,
        old,
        new_version,
    )
    return old
