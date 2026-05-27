"""
Fake Snyk REST API response payloads mirroring the real API shape.

Each fixture maps to a specific vulnerability in the sample_repo so we can
assert exact file-level changes after remediation.
"""

from typing import Any, Dict, List, Optional


def _issue(
    issue_id: str,
    title: str,
    severity: str,
    pkg_name: str,
    pkg_version: str,
    upgrade_path: List[str],
    cves: Optional[List[str]] = None,
) -> Dict[str, Any]:
    return {
        "id": issue_id,
        "type": "issue",
        "attributes": {
            "title": title,
            "effective_severity_level": severity,
            "coordinates": [
                {
                    "representations": [
                        {"package": {"name": pkg_name, "version": pkg_version}}
                    ],
                    "remedies": [
                        {
                            "type": "indeterminate",
                            "details": {"upgradePath": upgrade_path},
                        }
                    ],
                }
            ],
            "problems": [
                {"id": cve, "type": "vulnerability", "source": "NVD"}
                for cve in (cves or [])
            ],
        },
    }


# Scenario A: lodash
# @acme/api  ^4.17.0  → 4.17.21 already satisfies → no package.json change
# @acme/web  ^3.10.1  → cross-major widen → ^4.17.21 (flagged)
LODASH = _issue(
    "SNYK-JS-LODASH-1040724",
    "Prototype Pollution in lodash",
    "high",
    "lodash", "4.17.20",
    upgrade_path=["lodash@4.17.21"],
    cves=["CVE-2021-23337"],
)

# Scenario B: axios
# @acme/api and @acme/web both ^0.21.0 → widen to ^1.6.0 (cross-major, flagged)
AXIOS = _issue(
    "SNYK-JS-AXIOS-1579269",
    "Server-Side Request Forgery in axios",
    "high",
    "axios", "0.21.0",
    upgrade_path=["axios@1.6.0"],
    cves=["CVE-2023-45857"],
)

# Scenario C: jsonwebtoken
# @acme/api ^8.5.1 → widen to ^9.0.0 (cross-major, flagged)
JWT = _issue(
    "SNYK-JS-JSONWEBTOKEN-3180026",
    "Improper Authentication in jsonwebtoken",
    "critical",
    "jsonwebtoken", "9.0.0",
    upgrade_path=["jsonwebtoken@9.0.0"],
    cves=["CVE-2022-23540"],
)

# Scenario D: semver
# Not a direct dep; globalOverrides at 7.5.3 → bump to 7.5.4
# Uses a transitive chain in upgradePath to verify we pick the right entry
SEMVER = _issue(
    "SNYK-JS-SEMVER-3247795",
    "Regular Expression Denial of Service (ReDoS) in semver",
    "medium",
    "semver", "7.5.2",
    upgrade_path=["node-semver-wrapper@3.0.0", "semver@7.5.4"],
    cves=["CVE-2022-25883"],
)

# Scenario E: word-wrap
# Not a direct dep; globalOverrides at 1.2.3 → bump to 1.2.4
WORD_WRAP = _issue(
    "SNYK-JS-WORDWRAP-3149380",
    "Regular Expression Denial of Service (ReDoS) in word-wrap",
    "medium",
    "word-wrap", "1.2.3",
    upgrade_path=["word-wrap@1.2.4"],
    cves=["CVE-2023-26115"],
)

# Scenario F: express
# @acme/api ^4.18.0 → safe 4.18.2 already satisfies → SKIP
EXPRESS = _issue(
    "SNYK-JS-EXPRESS-7926867",
    "Open Redirect in express",
    "low",
    "express", "4.18.0",
    upgrade_path=["express@4.18.2"],
    cves=[],
)

# Scenario G: no fix available → dropped before planning
NO_FIX = {
    "id": "SNYK-JS-NOFIXPKG-9999999",
    "type": "issue",
    "attributes": {
        "title": "Vuln with no known fix",
        "effective_severity_level": "high",
        "coordinates": [
            {
                "representations": [
                    {"package": {"name": "no-fix-pkg", "version": "1.0.0"}}
                ],
                "remedies": [],
            }
        ],
        "problems": [],
    },
}

ALL_ISSUES = [LODASH, AXIOS, JWT, SEMVER, WORD_WRAP, EXPRESS, NO_FIX]


def snyk_page(issues: Optional[List] = None, next_cursor: Optional[str] = None) -> Dict:
    body: Dict[str, Any] = {"data": issues if issues is not None else ALL_ISSUES}
    body["links"] = {"next": f"/rest/orgs/test-org/issues?cursor={next_cursor}"} if next_cursor else {}
    return body
