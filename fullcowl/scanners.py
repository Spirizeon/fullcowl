"""Real scanner adapters.

Semgrep, Trivy, and Gitleaks all emit SARIF 2.1.0. We keep the command builders
separate from parsing so the exact CLI flags are auditable in one place.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from .domain import ScanFinding, ScanResult
from .sarif import merge_findings, parse_sarif_file
from .settings import Settings


class ScannerUnavailable(RuntimeError):
    pass


def _which(binary: str) -> str | None:
    if os.path.sep in binary:
        return binary if Path(binary).is_file() and os.access(binary, os.X_OK) else None
    return shutil.which(binary)


class ScannerService:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.binaries = {
            "semgrep": settings.semgrep_bin,
            "trivy": settings.trivy_bin,
            "gitleaks": settings.gitleaks_bin,
        }
        self.settings.scanner_cache_dir.mkdir(parents=True, exist_ok=True)

    # -------------------------------------------------------------- commands
    def semgrep_command(self, repo: Path, output: Path, config: dict[str, Any]) -> list[str]:
        semgrep = config.get("semgrep", {})
        rule_config = semgrep.get("config", "p/default")
        command = [
            self.binaries["semgrep"],
            "scan",
            "--config",
            str(rule_config),
            "--sarif",
            "--output",
            str(output),
            "--metrics=off",
            "--disable-version-check",
            "--no-git-ignore",
            "--quiet",
        ]
        command.extend(str(arg) for arg in semgrep.get("extra_args", []))
        command.append(str(repo))
        return command

    def trivy_command(self, repo: Path, output: Path, config: dict[str, Any]) -> list[str]:
        trivy = config.get("trivy", {})
        scanners = ",".join(trivy.get("scanners", ["vuln", "secret", "misconfig"]))
        command = [
            self.binaries["trivy"],
            "fs",
            "--scanners",
            scanners,
            "--format",
            "sarif",
            "--output",
            str(output),
            "--quiet",
            "--no-progress",
            "--cache-dir",
            str(self.settings.scanner_cache_dir / "trivy"),
            "--timeout",
            f"{self.settings.scanner_timeout_seconds}s",
        ]
        command.extend(str(arg) for arg in trivy.get("extra_args", []))
        command.append(str(repo))
        return command

    def gitleaks_command(self, repo: Path, output: Path, config: dict[str, Any]) -> list[str]:
        gitleaks = config.get("gitleaks", {})
        command = [
            self.binaries["gitleaks"],
            "dir",
            str(repo),
            "--report-format",
            "sarif",
            "--report-path",
            str(output),
            "--exit-code",
            "0",
            "--no-banner",
            "--redact",
            "--log-level",
            "error",
            "--max-target-megabytes",
            "10",
        ]
        command.extend(str(arg) for arg in gitleaks.get("extra_args", []))
        return command

    # ------------------------------------------------------------------ run
    def _run_one(
        self,
        scanner: str,
        command: list[str],
        output: Path,
        repo: Path,
    ) -> tuple[list[ScanFinding] | None, str | None]:
        env = os.environ.copy()
        env.setdefault("HOME", str(self.settings.scanner_cache_dir / "home"))
        env["TRIVY_CACHE_DIR"] = str(self.settings.scanner_cache_dir / "trivy")
        env["SEMGREP_SEND_METRICS"] = "off"
        Path(env["HOME"]).mkdir(parents=True, exist_ok=True)
        started = time.monotonic()
        try:
            proc = subprocess.run(
                command,
                cwd=str(repo),
                env=env,
                capture_output=True,
                text=True,
                timeout=self.settings.scanner_timeout_seconds,
            )
        except subprocess.TimeoutExpired as exc:
            return None, f"{scanner}: timed out after {self.settings.scanner_timeout_seconds}s: {exc}"
        except OSError as exc:
            return None, f"{scanner}: failed to execute: {exc}"
        duration = time.monotonic() - started
        if scanner == "semgrep" and proc.returncode not in (0, 1):
            return None, f"semgrep exit {proc.returncode}: {proc.stderr[-2000:]}"
        if scanner == "trivy" and proc.returncode not in (0, 1):
            return None, f"trivy exit {proc.returncode}: {proc.stderr[-2000:]}"
        if scanner == "gitleaks" and proc.returncode != 0:
            return None, f"gitleaks exit {proc.returncode}: {proc.stderr[-2000:]}"
        if not output.is_file():
            return None, f"{scanner}: no SARIF report after {duration:.1f}s (stderr: {proc.stderr[-500:]})"
        try:
            return parse_sarif_file(output, scanner, repo), None
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return None, f"{scanner}: invalid SARIF: {exc}"

    def scan(self, repo: Path, config: dict[str, Any] | None = None, work_dir: Path | None = None) -> ScanResult:
        config = config or {}
        findings: list[ScanFinding] = []
        errors: dict[str, str] = {}
        raw: dict[str, dict[str, Any]] = {}
        work_dir = work_dir or Path(tempfile.mkdtemp(prefix="fullcowl-scan-"))
        work_dir.mkdir(parents=True, exist_ok=True)

        scanners = [
            ("semgrep", self.semgrep_command, "semgrep"),
            ("trivy", self.trivy_command, "trivy"),
            ("gitleaks", self.gitleaks_command, "gitleaks"),
        ]
        for name, builder, section in scanners:
            if not config.get(section, {}).get("enabled", True):
                continue
            binary = _which(self.binaries[name])
            if not binary:
                errors[name] = f"{name}: binary not found ({self.binaries[name]})"
                continue
            output = work_dir / f"{name}.sarif"
            command = builder(repo, output, config)
            result, error = self._run_one(name, command, output, repo)
            if error:
                errors[name] = error
                continue
            findings.extend(result or [])
            try:
                raw[name] = json.loads(output.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pass
        return ScanResult(findings=merge_findings(findings), errors=errors, raw=raw)


def finding_key(finding: ScanFinding) -> str:
    """Stable identity for differential comparison across line shifts."""
    return "|".join(
        [
            finding.scanner,
            finding.rule_id,
            finding.path,
            " ".join((finding.snippet or "").split())[:300],
        ]
    )


def finding_present(findings: list[ScanFinding], target: dict[str, Any]) -> bool:
    target_fingerprint = target.get("fingerprint")
    target_rule = target.get("rule_id")
    target_path = target.get("path")
    for finding in findings:
        if target_fingerprint and finding.fingerprint == target_fingerprint:
            return True
        if target_rule and finding.rule_id == target_rule and finding.path == target_path:
            return True
    return False


def new_findings(baseline: set[str], current: list[ScanFinding]) -> list[ScanFinding]:
    return [finding for finding in current if finding.fingerprint not in baseline]
