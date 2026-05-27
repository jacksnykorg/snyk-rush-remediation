"""
Claude SDK integration for ambiguous remediation cases.

Called when a package appears as both a direct and transitive dependency, or
when the required semver range widening is non-trivial enough that a human
reading a mechanical description wouldn't have enough context.
"""

import json
import logging
from typing import Any, Dict, List, Optional

import anthropic

from .models import ReasoningResult, SnykIssue

log = logging.getLogger(__name__)

SYSTEM_PROMPT = """\
You are a security engineer expert in JavaScript/TypeScript monorepos managed with Rush and pnpm.
Your task is to determine the minimal, safest way to remediate a specific Snyk vulnerability.

You will be given:
1. The Snyk issue details (package name, severity, CVE, safe version).
2. Relevant package.json files showing direct dependency declarations.
3. The current pnpm-config.json showing existing global overrides.

Respond ONLY with a single JSON object — no markdown, no explanation outside the JSON — in this exact shape:
{
  "type": "direct" | "transitive" | "both",
  "file": "<relative path to the primary file to change>",
  "change": "<concise description of the change, e.g. bump lodash ^4.17.20 in dependencies>",
  "rationale": "<1-3 sentence explanation of why this is the right approach>",
  "requires_human_review": true | false,
  "human_review_reason": "<only present when requires_human_review is true>"
}

Rules:
- Prefer Path A (direct bump) when the package is explicitly declared in one or more package.json files.
- Use Path B (globalOverride) only for packages that are purely transitive.
- If a package appears in both, apply Path A to the projects where it is direct AND add a globalOverride for remaining transitive exposure.
- Set requires_human_review=true when a major version bump is required (semver range widening across a major boundary).
"""


def reason_about_ambiguous_case(
    issue: SnykIssue,
    package_jsons: Dict[str, Any],
    pnpm_config: Dict[str, Any],
    anthropic_api_key: Optional[str] = None,
) -> ReasoningResult:
    """
    Use Claude to determine the correct remediation action for an ambiguous issue.

    `package_jsons` is a dict of { relative_path: parsed_json_content }.
    `pnpm_config` is the parsed pnpm-config.json dict.
    """
    client = anthropic.Anthropic(api_key=anthropic_api_key) if anthropic_api_key else anthropic.Anthropic()

    user_message = _build_user_message(issue, package_jsons, pnpm_config)

    log.info("Asking Claude about ambiguous issue %s (%s)", issue.id, issue.package_name)
    response = client.messages.create(
        model="claude-sonnet-4-6",
        max_tokens=1024,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": user_message}],
    )

    raw_text = response.content[0].text.strip()
    return _parse_response(raw_text, issue)


def _build_user_message(
    issue: SnykIssue,
    package_jsons: Dict[str, Any],
    pnpm_config: Dict[str, Any],
) -> str:
    cves = ", ".join(issue.cve_ids) if issue.cve_ids else "no CVE listed"
    lines = [
        f"## Snyk Issue",
        f"- **Issue ID**: {issue.id}",
        f"- **Title**: {issue.title}",
        f"- **Severity**: {issue.severity}",
        f"- **Package**: {issue.package_name}",
        f"- **Affected versions**: {', '.join(issue.affected_versions) or 'unknown'}",
        f"- **Minimum safe version**: {issue.safe_version or 'unknown'}",
        f"- **CVEs**: {cves}",
        "",
        "## package.json files that declare this package",
    ]
    for rel_path, content in package_jsons.items():
        lines.append(f"\n### {rel_path}")
        lines.append("```json")
        lines.append(json.dumps(content, indent=2))
        lines.append("```")

    lines.append("\n## Current pnpm-config.json (globalOverrides section)")
    lines.append("```json")
    overrides = pnpm_config.get("globalOverrides") or {}
    lines.append(json.dumps({"globalOverrides": overrides}, indent=2))
    lines.append("```")

    lines.append(
        "\nGiven the above, what is the minimal safe change and why? "
        "Remember: respond only with the JSON object."
    )
    return "\n".join(lines)


def _parse_response(raw: str, issue: SnykIssue) -> ReasoningResult:
    # Strip markdown code fences if Claude added them despite the instruction
    if raw.startswith("```"):
        raw = raw.split("```")[1]
        if raw.startswith("json"):
            raw = raw[4:]
    raw = raw.strip()

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        log.error("Could not parse Claude response as JSON: %s\nRaw: %s", exc, raw)
        # Fallback to a safe default
        return ReasoningResult(
            type="transitive",
            file="common/config/rush/pnpm-config.json",
            change=f"Add globalOverride {issue.package_name}: {issue.safe_version}",
            rationale=f"Defaulting to globalOverride due to unparseable Claude response. Manual review required. Raw response: {raw[:500]}",
        )

    return ReasoningResult(
        type=data.get("type", "transitive"),
        file=data.get("file", "common/config/rush/pnpm-config.json"),
        change=data.get("change", ""),
        rationale=data.get("rationale", ""),
    )
