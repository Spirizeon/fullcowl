"""Offline, regex-based scanner used by the MVP.

The real product plugs Semgrep / Trivy / Gitleaks in behind the same
finding shape. Keeping a built-in scanner here means the demo runs with
nothing installed but Python.
"""
from __future__ import annotations

import fnmatch
import hashlib
import os
import re
from pathlib import Path
from typing import Iterable

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "data", ".mypy_cache"}

RULES: list[dict] = [
    {
        "id": "cedarline/idor-note-read",
        "severity": "high",
        "message": "Note is returned without checking that the caller owns it",
        "pattern": r"note = store\.get_note\(note_id\)\s*\n\s*return note",
        "globs": ["*.py"],
    },
    {
        "id": "cedarline/sql-string-format",
        "severity": "critical",
        "message": "SQL query is built with an f-string from user input",
        "pattern": r'execute\(\s*f"SELECT',
        "globs": ["*.py"],
    },
    {
        "id": "cedarline/path-traversal-export",
        "severity": "high",
        "message": "Export path is joined without containment check",
        "pattern": r"os\.path\.join\(EXPORT_DIR",
        "globs": ["*.py"],
    },
    {
        "id": "cedarline/eval-usage",
        "severity": "medium",
        "message": "eval() is used",
        "pattern": r"(?<![\w.])eval\(",
        "globs": ["*.py"],
    },
    {
        "id": "cedarline/aws-access-key",
        "severity": "critical",
        "message": "Hardcoded AWS access key",
        "pattern": r"AKIA[0-9A-Z]{16}",
        "globs": ["*.py", "*.toml", "*.json", "*.env"],
    },
    {
        "id": "cedarline/vulnerable-dependency",
        "severity": "high",
        "message": "Known vulnerable dependency pin (PyYAML 5.1)",
        "pattern": r"(?i)pyyaml\s*==\s*5\.1\b",
        "globs": ["pyproject.toml", "requirements*.txt"],
    },
]

RULES_BY_ID = {rule["id"]: rule for rule in RULES}


def fingerprint(rule_id: str, rel_path: str, line: int, line_text: str) -> str:
    seed = f"{rule_id}|{rel_path}|{line}|{line_text.strip()}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]


def _wanted(rel_path: str, globs: Iterable[str]) -> bool:
    return any(fnmatch.fnmatch(rel_path, pattern) for pattern in globs)


def iter_files(repo_path: Path) -> Iterable[tuple[str, Path]]:
    for dirpath, dirnames, filenames in os.walk(repo_path):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_symlink() or path.stat().st_size > 1_000_000:
                continue
            yield str(path.relative_to(repo_path)), path


def scan_repo(repo_path: str | Path, rule_ids: list[str] | None = None) -> list[dict]:
    repo_path = Path(repo_path)
    rules = [RULES_BY_ID[r] for r in rule_ids] if rule_ids else RULES
    found: list[dict] = []
    seen: set[tuple[str, str, int]] = set()

    for rel_path, path in iter_files(repo_path):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for rule in rules:
            if not _wanted(rel_path, rule["globs"]):
                continue
            for match in re.finditer(rule["pattern"], text, re.MULTILINE):
                line = text.count("\n", 0, match.start()) + 1
                lines = text.splitlines()
                line_text = lines[line - 1] if line - 1 < len(lines) else ""
                key = (rule["id"], rel_path, line)
                if key in seen:
                    continue
                seen.add(key)
                found.append(
                    {
                        "rule_id": rule["id"],
                        "severity": rule["severity"],
                        "message": rule["message"],
                        "file": rel_path,
                        "line": line,
                        "line_text": line_text.strip()[:200],
                        "fingerprint": fingerprint(rule["id"], rel_path, line, line_text),
                    }
                )
    found.sort(key=lambda f: (f["file"], f["line"], f["rule_id"]))
    return found


def scan_many(repos: dict[str, str | Path]) -> dict[str, list[dict]]:
    return {repo_id: scan_repo(path) for repo_id, path in repos.items()}
