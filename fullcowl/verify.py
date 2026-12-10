"""Verification oracles. Every oracle must pass before a fix is READY."""
from __future__ import annotations

import re
import sys
from pathlib import Path

from . import config, patcher, sandbox, scanner

_FAIL_RE = re.compile(r"^(?:FAIL|ERROR): \S+ \((.+)\)$", re.MULTILINE)


def _module_for(repro_path: str) -> str:
    return repro_path[:-3].replace("/", ".") if repro_path.endswith(".py") else repro_path


def failing_tests(output: str) -> set[str]:
    """Extract unittest test ids from FAIL/ERROR lines."""
    return {match.group(1).strip() for match in _FAIL_RE.finditer(output)}


def run_suite(repo_path: Path) -> sandbox.Result:
    return sandbox.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests"],
        repo_path,
        timeout=180,
    )


def run_oracles(
    case: dict,
    finding: dict,
    repo_path: Path,
    baseline: list[str],
    baseline_tests: set[str] | None = None,
) -> list[dict]:
    results: list[dict] = []
    rule_id = finding["rule_id"]

    def add(name: str, passed: bool, detail: str, log: str = "") -> None:
        results.append({"name": name, "passed": passed, "detail": detail, "log": log})

    kind = case.get("repro_kind")
    if kind == "test":
        module = _module_for(case.get("repro_path") or "")
        res = sandbox.run([sys.executable, "-m", "unittest", module], repo_path, timeout=120)
        add("repro_passes", res.ok, f"{module} exits 0 after the fix", res.text())
    elif kind == "dependency":
        remaining = scanner.scan_repo(repo_path, [rule_id])
        add(
            "dependency_resolved",
            not remaining,
            "vulnerable version no longer present" if not remaining else "vulnerable version still present",
            "\n".join(f"{f['file']}:{f['line']} {f['rule_id']}" for f in remaining),
        )
    else:
        add("repro_passes", False, "no repro was defined")

    remaining = scanner.scan_repo(repo_path, [rule_id])
    add(
        "rescan_clean",
        not remaining,
        f"{rule_id} matches: {len(remaining)}",
        "\n".join(f"{f['file']}:{f['line']}" for f in remaining),
    )

    suite = run_suite(repo_path)
    if suite.ok:
        add("test_suite", True, "full test suite exits 0")
    else:
        before = baseline_tests or set()
        current = failing_tests(suite.text())
        new_failures = sorted(current - before)
        add(
            "test_suite",
            not new_failures,
            (
                f"no new test failures ({len(before)} pre-existing)"
                if not new_failures
                else "new failures: " + ", ".join(new_failures)
            ),
            suite.text(),
        )

    after = scanner.scan_repo(repo_path)
    new = sorted({f["fingerprint"] for f in after} - set(baseline))
    add(
        "no_new_findings",
        not new,
        f"{len(new)} new finding(s)",
        "\n".join(new),
    )

    lines = patcher.numstat(repo_path)
    add(
        "minimal_diff",
        lines <= config.MAX_DIFF_LINES,
        f"{lines} changed line(s), limit {config.MAX_DIFF_LINES}",
    )

    return results
