"""SARIF 2.1.0 normalization for Semgrep, Trivy, and Gitleaks.

Every scanner is reduced to the same `ScanFinding` shape. Fingerprints prefer
the producer's `partialFingerprints` value when present, because line numbers
move after a fix and we still need to recognize the same finding.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from .domain import ScanFinding, Severity, fingerprint as fallback_fingerprint


def normalize_path(uri: str, repo_root: Path | None = None) -> str:
    parsed = urlparse(uri)
    path = unquote(parsed.path) if parsed.scheme == "file" else uri
    path = path.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    if repo_root is not None:
        candidate = Path(path)
        if not candidate.is_absolute():
            candidate = repo_root / candidate
        try:
            return str(candidate.resolve().relative_to(repo_root.resolve())).replace("\\", "/")
        except (ValueError, OSError):
            pass
    return path.lstrip("/")


def severity_from(result: dict[str, Any], rule: dict[str, Any]) -> str:
    properties = {**rule.get("properties", {}), **result.get("properties", {})}
    raw = properties.get("security-severity")
    if raw is not None:
        try:
            score = float(raw)
            if score >= 9.0:
                return Severity.CRITICAL
            if score >= 7.0:
                return Severity.HIGH
            if score >= 4.0:
                return Severity.MEDIUM
            return Severity.LOW
        except (TypeError, ValueError):
            pass
    level = str(result.get("level") or rule.get("defaultConfiguration", {}).get("level") or "warning").lower()
    return {
        "error": Severity.HIGH,
        "warning": Severity.MEDIUM,
        "note": Severity.LOW,
        "none": Severity.INFO,
    }.get(level, Severity.MEDIUM)


def _text(node: Any) -> str:
    if isinstance(node, dict):
        return str(node.get("text") or node.get("markdown") or "")
    if isinstance(node, str):
        return node
    return ""


def _result_location(result: dict[str, Any]) -> tuple[str, int, int, str]:
    locations = result.get("locations") or []
    if not locations:
        return "", 0, 0, ""
    physical = (locations[0] or {}).get("physicalLocation") or {}
    artifact = physical.get("artifactLocation") or {}
    region = physical.get("region") or {}
    uri = artifact.get("uri") or artifact.get("uriBaseId") or ""
    start = int(region.get("startLine") or 0)
    end = int(region.get("endLine") or start)
    snippet = _text(region.get("snippet"))
    return uri, start, end, snippet


def _stable_fingerprint(
    scanner: str,
    rule_id: str,
    path: str,
    start_line: int,
    snippet: str,
    result: dict[str, Any],
) -> str:
    partial = result.get("partialFingerprints") or {}
    for key in (
        "primaryLocationLineHash",
        "primaryLocationStartColumnFingerprint",
        "commitSha",
    ):
        if partial.get(key):
            import hashlib

            seed = f"{scanner}|partial|{key}|{partial[key]}"
            return hashlib.sha256(seed.encode("utf-8", "replace")).hexdigest()
    return fallback_fingerprint(scanner, rule_id, path, start_line, snippet)


def parse_sarif(
    document: dict[str, Any],
    scanner: str,
    repo_root: Path | None = None,
) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    seen: set[str] = set()
    for run in document.get("runs") or []:
        tool = run.get("tool") or {}
        driver = tool.get("driver") or {}
        tool_name = str(driver.get("name") or scanner).lower()
        rules = {str(rule.get("id")): rule for rule in (driver.get("rules") or []) if rule.get("id")}
        for result in run.get("results") or []:
            rule_id = str(result.get("ruleId") or "")
            if not rule_id and result.get("ruleIndex") is not None:
                index = result["ruleIndex"]
                if isinstance(index, int) and 0 <= index < len(driver.get("rules") or []):
                    rule_id = str(driver["rules"][index].get("id") or "")
            rule = rules.get(rule_id, {})
            uri, start, end, snippet = _result_location(result)
            path = normalize_path(uri, repo_root) if uri else ""
            message = _text(result.get("message")) or _text(rule.get("fullDescription")) or rule_id
            title = _text(rule.get("shortDescription")) or _text(rule.get("name")) or rule_id or message
            fingerprint = _stable_fingerprint(scanner, rule_id, path, start, snippet, result)
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            findings.append(
                ScanFinding(
                    scanner=scanner,
                    rule_id=rule_id or f"{scanner}/unknown",
                    severity=severity_from(result, rule),
                    title=title[:500],
                    description=message[:4000],
                    path=path,
                    start_line=start,
                    end_line=end,
                    snippet=snippet[:2000],
                    fingerprint=fingerprint,
                    properties={**rule.get("properties", {}), **result.get("properties", {})},
                    raw={"result": result, "rule": rule},
                )
            )
    findings.sort(key=lambda item: (item.path, item.start_line, item.rule_id))
    return findings


def parse_sarif_file(path: Path, scanner: str, repo_root: Path | None = None) -> list[ScanFinding]:
    with path.open("r", encoding="utf-8") as handle:
        document = json.load(handle)
    return parse_sarif(document, scanner, repo_root)


def merge_findings(*groups: list[ScanFinding]) -> list[ScanFinding]:
    merged: dict[str, ScanFinding] = {}
    for group in groups:
        for finding in group:
            merged.setdefault(finding.fingerprint, finding)
    return sorted(merged.values(), key=lambda item: (item.path, item.start_line, item.rule_id))
