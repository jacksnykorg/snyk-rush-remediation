"""
Minimal npm-compatible semver utilities for comparing versions and ranges.

Handles the most common npm range forms:
  ^x.y.z   compatible (caret)
  ~x.y.z   approximately (tilde)
  >=x.y.z  minimum
  x.y.z    exact
  *        any

We deliberately avoid a heavy dependency here; the packaging library is only
used for clean version parsing/comparison.
"""

import re
from typing import Optional, Tuple
from packaging.version import Version


def _parse_version(v: str) -> Optional[Version]:
    """Return a packaging.Version or None if unparseable."""
    v = v.strip().lstrip("v")
    try:
        return Version(v)
    except Exception:
        return None


def version_satisfies_range(version_str: str, range_str: str) -> bool:
    """
    Returns True if `version_str` satisfies the npm semver `range_str`.
    Falls back to True (optimistic) when the range cannot be parsed so we
    don't accidentally block a valid fix.
    """
    v = _parse_version(version_str)
    if v is None:
        return True

    r = range_str.strip()

    if r in ("*", "latest", ""):
        return True

    # Exact version
    if re.match(r"^\d+\.\d+\.\d+", r):
        rv = _parse_version(r)
        return rv is not None and v == rv

    # Caret: ^major.minor.patch — compatible with
    m = re.match(r"^\^(\d+)\.(\d+)\.(\d+)(.*)$", r)
    if m:
        major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
        lower = Version(f"{major}.{minor}.{patch}")
        if major == 0:
            if minor == 0:
                upper = Version(f"0.0.{patch + 1}")
            else:
                upper = Version(f"0.{minor + 1}.0")
        else:
            upper = Version(f"{major + 1}.0.0")
        return lower <= v < upper

    # Tilde: ~major.minor.patch — patch-level changes allowed
    m = re.match(r"^~(\d+)\.(\d+)\.(\d+)(.*)$", r)
    if m:
        major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
        lower = Version(f"{major}.{minor}.{patch}")
        upper = Version(f"{major}.{minor + 1}.0")
        return lower <= v < upper

    # >= constraint
    m = re.match(r"^>=\s*(\d+\.\d+\.\d+)", r)
    if m:
        lower = _parse_version(m.group(1))
        return lower is not None and v >= lower

    # > constraint
    m = re.match(r"^>\s*(\d+\.\d+\.\d+)", r)
    if m:
        lower = _parse_version(m.group(1))
        return lower is not None and v > lower

    # <= constraint
    m = re.match(r"^<=\s*(\d+\.\d+\.\d+)", r)
    if m:
        upper = _parse_version(m.group(1))
        return upper is not None and v <= upper

    return True  # optimistic fallback


def compute_new_range(old_range: str, safe_version: str) -> Tuple[str, bool]:
    """
    Given an existing npm semver range and a required safe version, return
    (new_range, range_widened).

    If safe_version already satisfies old_range: keep the range but pin to
    safe_version (or bump an exact pin).
    If it does not satisfy: widen by re-anchoring the range prefix to
    safe_version and set range_widened=True.
    """
    safe_ver = _parse_version(safe_version)
    if safe_ver is None:
        return safe_version, False

    satisfies = version_satisfies_range(safe_version, old_range)

    if satisfies:
        # The range already permits the safe version.
        # If the existing range is an exact pin, bump it.
        if re.match(r"^\d+\.\d+\.\d+", old_range.strip()):
            return safe_version, False
        # Otherwise keep the existing range — rush update will pull the right
        # version through the lockfile.
        return old_range, False

    # Safe version does NOT satisfy the existing range — widen it.

    # Special case: existing range is an exact pin (e.g. "1.0.0").
    # Bumping an exact pin to another version is not a "range widening" as
    # long as the major version stays the same.  A cross-major bump IS a
    # breaking change and we still flag it.
    if re.match(r"^\d+\.\d+\.\d+", old_range.strip()):
        old_ver = _parse_version(old_range.strip())
        cross_major = old_ver is not None and safe_ver.major != old_ver.major
        return safe_version, cross_major

    # Ranged constraint (^, ~, >=, …) — re-anchor to the safe version.
    prefix = _range_prefix(old_range)
    new_range = f"{prefix}{safe_version}"
    return new_range, True


def _range_prefix(range_str: str) -> str:
    """Extract the leading operator from a range string, defaulting to '^'."""
    r = range_str.strip()
    for prefix in (">=", "<=", ">", "<", "~", "^"):
        if r.startswith(prefix):
            return prefix
    return "^"


def safe_version_is_higher(existing: Optional[str], candidate: str) -> bool:
    """True if candidate > existing (or existing is None/empty)."""
    if not existing:
        return True
    ev = _parse_version(existing)
    cv = _parse_version(candidate)
    if ev is None or cv is None:
        return True
    return cv > ev
