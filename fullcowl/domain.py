"""Domain types shared by the API, Temporal workflows, and adapters."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class CaseState(StrEnum):
    RECEIVED = "RECEIVED"
    TRIAGED = "TRIAGED"
    PROVING = "PROVING"
    PROVEN = "PROVEN"
    PATCHING = "PATCHING"
    VERIFYING = "VERIFYING"
    READY = "READY"
    APPROVED = "APPROVED"
    MERGING = "MERGING"
    MERGED = "MERGED"
    ATTESTING = "ATTESTING"
    ATTESTED = "ATTESTED"
    NEEDS_HUMAN = "NEEDS_HUMAN"
    NEEDS_REWORK = "NEEDS_REWORK"
    UNPROVEN = "UNPROVEN"
    REJECTED = "REJECTED"
    CLOSED_FALSE_POSITIVE = "CLOSED_FALSE_POSITIVE"
    FAILED = "FAILED"


TERMINAL_STATES = {
    CaseState.ATTESTED,
    CaseState.NEEDS_HUMAN,
    CaseState.NEEDS_REWORK,
    CaseState.UNPROVEN,
    CaseState.REJECTED,
    CaseState.CLOSED_FALSE_POSITIVE,
    CaseState.FAILED,
}

ACTIVE_STATES = {
    CaseState.RECEIVED,
    CaseState.TRIAGED,
    CaseState.PROVING,
    CaseState.PROVEN,
    CaseState.PATCHING,
    CaseState.VERIFYING,
    CaseState.READY,
    CaseState.APPROVED,
    CaseState.MERGING,
    CaseState.MERGED,
    CaseState.ATTESTING,
}


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Decision(StrEnum):
    APPROVE = "approve"
    REJECT = "reject"
    CLOSE_FALSE_POSITIVE = "close_false_positive"


@dataclass(frozen=True)
class ScanFinding:
    scanner: str
    rule_id: str
    severity: str
    title: str
    description: str
    path: str
    start_line: int
    end_line: int
    snippet: str
    fingerprint: str
    properties: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    findings: list[ScanFinding]
    errors: dict[str, str] = field(default_factory=dict)
    raw: dict[str, dict[str, Any]] = field(default_factory=dict)

    def by_scanner(self, scanner: str) -> list[ScanFinding]:
        return [finding for finding in self.findings if finding.scanner == scanner]


@dataclass
class ExecResult:
    command: list[str]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    duration_ms: int = 0

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out

    def text(self, limit: int = 40_000) -> str:
        parts = [f"$ {' '.join(self.command)}"]
        parts.append(f"exit={self.returncode} timed_out={self.timed_out} duration_ms={self.duration_ms}")
        if self.stdout:
            parts.append("--- stdout ---\n" + self.stdout[-limit:])
        if self.stderr:
            parts.append("--- stderr ---\n" + self.stderr[-limit:])
        return "\n".join(parts)


@dataclass
class VerificationOracle:
    name: str
    passed: bool
    detail: str
    log: str = ""


@dataclass
class VerificationReport:
    oracles: list[VerificationOracle]
    scanned_fingerprints: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return all(oracle.passed for oracle in self.oracles)

    @property
    def failed_names(self) -> list[str]:
        return [oracle.name for oracle in self.oracles if not oracle.passed]

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "failed": self.failed_names,
            "oracles": [asdict(oracle) for oracle in self.oracles],
            "scanned_fingerprints": self.scanned_fingerprints,
        }


@dataclass
class PolicyDecision:
    allow: bool
    reasons: list[str] = field(default_factory=list)
    obligations: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def deny(cls, reason: str) -> "PolicyDecision":
        return cls(allow=False, reasons=[reason])

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CaseWorkflowInput:
    tenant_id: str
    case_id: str
    approval_timeout_days: int = 7


@dataclass(frozen=True)
class ApprovalSignal:
    actor_id: str
    actor_email: str
    reason: str = ""


@dataclass(frozen=True)
class RejectionSignal:
    actor_id: str
    actor_email: str
    reason: str = ""


@dataclass(frozen=True)
class CloseSignal:
    actor_id: str
    actor_email: str
    reason: str = ""


@dataclass(frozen=True)
class RepositoryScanInput:
    tenant_id: str
    repository_id: str
    ref: str


@dataclass(frozen=True)
class DecisionInput:
    tenant_id: str
    case_id: str
    actor_id: str
    actor_email: str
    reason: str = ""


@dataclass(frozen=True)
class MarkCaseInput:
    tenant_id: str
    case_id: str
    state: str
    reason: str = ""


def fingerprint(scanner: str, rule_id: str, path: str, start_line: int, snippet: str) -> str:
    """Stable fingerprint used when a SARIF producer does not supply one."""
    seed = f"{scanner}|{rule_id}|{path}|{start_line}|{snippet.strip()[:300]}"
    return hashlib.sha256(seed.encode("utf-8", "replace")).hexdigest()


def hash_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
