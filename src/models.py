from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any
from enum import Enum


class RemediationType(Enum):
    DIRECT = "direct"
    TRANSITIVE = "transitive"
    AMBIGUOUS = "ambiguous"
    SKIP = "skip"


@dataclass
class SnykIssue:
    id: str
    title: str
    severity: str
    package_name: str
    affected_versions: List[str]
    safe_version: Optional[str]
    cve_ids: List[str]
    raw: Dict[str, Any] = field(default_factory=dict)

    def __repr__(self) -> str:
        cves = ", ".join(self.cve_ids) if self.cve_ids else "no CVE"
        return f"SnykIssue({self.id[:12]} {self.package_name}@{self.safe_version} [{self.severity}] {cves})"


@dataclass
class Project:
    name: str
    path: str  # relative path from repo root (as declared in rush.json)
    package_json_path: str  # absolute path


@dataclass
class DirectDepChange:
    project_name: str
    package_json_path: str
    dep_type: str  # "dependencies" or "devDependencies"
    old_range: str
    new_range: str
    range_widened: bool


@dataclass
class RemediationAction:
    issue: SnykIssue
    type: RemediationType
    direct_changes: List[DirectDepChange] = field(default_factory=list)
    override_package: Optional[str] = None
    override_old_version: Optional[str] = None
    override_new_version: Optional[str] = None
    claude_rationale: Optional[str] = None
    skip_reason: Optional[str] = None
    requires_human_review: bool = False


@dataclass
class ReasoningResult:
    type: str  # "direct" or "transitive"
    file: str
    change: str
    rationale: str
