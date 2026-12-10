"""Case services used by Temporal activities.

Each function is a station in the factory. They are deliberately idempotent where
possible: a retried activity re-reads the case, re-clones a disposable
workspace, and writes the same state transition.
"""
from __future__ import annotations

import asyncio
import json
import re
import shlex
import shutil
import subprocess
import uuid
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID

from .attest import build_evidence_archive
from .domain import (
    CaseState,
    ExecResult,
    ScanFinding,
    VerificationOracle,
    VerificationReport,
    fingerprint,
)
from .policy import PolicyUnavailable
from .runtime import Runtime
from .sandbox import SandboxSpec
from .scanners import finding_key, finding_present, new_findings


class PermanentCaseError(RuntimeError):
    """A failure that retrying cannot fix; the workflow escalates it."""

    def __init__(self, reason: str, state: str = CaseState.NEEDS_HUMAN) -> None:
        super().__init__(reason)
        self.reason = reason
        self.state = state


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(item) for item in value]
    if isinstance(value, (UUID, datetime, date)):
        return str(value)
    return value


def _case_id(case: dict[str, Any]) -> str:
    return str(case["id"])


def _workspace(rt: Runtime, tenant_id: str, case_id: str) -> Path:
    return rt.settings.workspace_root / tenant_id / case_id


def _repo_dir(workspace: Path) -> Path:
    return workspace / "repo"


async def _load(rt: Runtime, tenant_id: str, case_id: str) -> tuple[dict, dict, dict]:
    case = await rt.store.get_case(tenant_id, case_id)
    if not case:
        raise PermanentCaseError(f"case {case_id} does not exist")
    finding = await rt.store.get_finding(tenant_id, case["finding_id"])
    repository = await rt.store.get_repository(tenant_id, case["repository_id"])
    if not finding or not repository:
        raise PermanentCaseError("finding or repository is missing")
    return case, finding, repository


async def _safe_user(rt: Runtime, tenant_id: str, actor_id: str | None) -> dict | None:
    if not actor_id:
        return None
    try:
        UUID(str(actor_id))
    except (ValueError, AttributeError):
        return None
    return await rt.store.get_user(tenant_id, actor_id)


async def _block(rt: Runtime, tenant_id: str, case_id: str, state: str, reason: str) -> dict:
    await rt.store.set_case_state(tenant_id, case_id, state, reason=reason)
    await rt.store.add_event(
        tenant_id,
        case_id=case_id,
        event_type="blocked",
        payload={"state": state, "reason": reason},
    )
    return await rt.store.get_case(tenant_id, case_id)


async def _policy(rt: Runtime, action: str, **payload: Any) -> dict[str, Any]:
    try:
        decision = await rt.policy.decide(action, **_jsonable(payload))
    except PolicyUnavailable as exc:
        raise PermanentCaseError(f"policy unavailable: {exc}") from exc
    if not decision.allow:
        raise PermanentCaseError("; ".join(decision.reasons) or "policy denied the action")
    return decision.to_dict()


def _git(args: list[str], cwd: Path, *, timeout: int = 300, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=timeout,
        env={"PATH": "/usr/local/bin:/usr/bin:/bin", "GIT_TERMINAL_PROMPT": "0", "HOME": "/tmp"},
    )
    if check and proc.returncode != 0:
        raise PermanentCaseError(f"git {' '.join(args)} failed: {proc.stderr[-2000:]}")
    return proc


async def _sandbox(rt: Runtime, spec: SandboxSpec) -> ExecResult:
    return await asyncio.to_thread(rt.sandbox.run, spec)


async def _scan(rt: Runtime, repo_dir: Path, repository: dict, work_dir: Path):
    return await asyncio.to_thread(
        rt.scanners.scan,
        repo_dir,
        repository.get("scanner_config") or {},
        work_dir,
    )


async def _prepare_workspace(rt: Runtime, tenant_id: str, case: dict, repository: dict) -> tuple[Path, str]:
    if repository.get("provider") != "github" or not repository.get("installation_id"):
        raise PermanentCaseError("repository is not connected through a GitHub App installation")
    workspace = _workspace(rt, tenant_id, _case_id(case))
    repo_dir = _repo_dir(workspace)
    head = await rt.github.clone_workspace(
        repo_dir,
        owner=repository["owner"],
        name=repository["name"],
        ref=repository["default_branch"],
        installation_id=int(repository["installation_id"]),
    )
    return repo_dir, head


def _diff_lines(repo_dir: Path) -> tuple[int, list[str]]:
    _git(["add", "-N", "."], repo_dir, check=False)
    proc = _git(["diff", "--numstat"], repo_dir, check=False)
    total = 0
    paths: list[str] = []
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        added, deleted, path = parts
        try:
            total += int(added) + int(deleted)
        except ValueError:
            continue
        paths.append(path)
    return total, paths


def _diff_text(repo_dir: Path) -> str:
    _git(["add", "-N", "."], repo_dir, check=False)
    return _git(["diff", "--no-color", "--binary"], repo_dir, check=False).stdout


def _apply_patch(repo_dir: Path, patch: bytes | str) -> None:
    text = patch.decode("utf-8", "replace") if isinstance(patch, bytes) else patch
    patch_path = repo_dir / ".fullcowl.patch"
    patch_path.write_text(text, encoding="utf-8")
    try:
        _git(["apply", "--check", str(patch_path)], repo_dir)
        _git(["apply", str(patch_path)], repo_dir)
    finally:
        patch_path.unlink(missing_ok=True)


def _parse_failed(output: str) -> list[str]:
    failed: list[str] = []
    for line in output.splitlines():
        match = re.match(r"^(?:FAILED|ERROR)\s+(\S+)", line.strip())
        if match:
            failed.append(match.group(1))
    return sorted(set(failed))


def _tests_ran(result: ExecResult, failed: list[str]) -> bool:
    # pytest: 0 pass, 1 failures, 5 no tests collected. 2/3/4/126/127 mean the
    # command did not actually run the suite. A parsed failure proves it ran.
    return result.returncode in (0, 1, 5) or bool(failed)


async def _run_tests(rt: Runtime, repo_dir: Path, repository: dict, timeout: int) -> tuple[ExecResult, list[str]]:
    command = repository.get("test_command")
    if command is None:
        command = ["pytest", "-q"]
    if not command:
        return ExecResult(command=[], returncode=0, stdout="", stderr=""), []
    if isinstance(command, str):
        command = shlex.split(command)
    result = await _sandbox(
        rt,
        SandboxSpec(
            workspace=repo_dir,
            command=list(command),
            timeout_seconds=timeout,
            image=repository.get("sandbox_image"),
            label="tests",
        ),
    )
    return result, _parse_failed(result.stdout + "\n" + result.stderr)


async def _artifact(rt: Runtime, tenant_id: str, case_id: str, kind: str, name: str, data: bytes, content_type: str):
    key = rt.artifacts.key(tenant_id, case_id, kind, name)
    ref = await rt.artifacts.put_bytes(key, data, content_type)
    await rt.store.add_artifact(
        tenant_id,
        case_id=case_id,
        kind=kind,
        uri=ref.uri,
        digest=ref.digest,
        size_bytes=ref.size_bytes,
        content_type=ref.content_type,
    )
    return ref


def _key_from_uri(rt: Runtime, uri: str) -> str:
    prefix = f"s3://{rt.settings.s3_bucket}/"
    if not uri.startswith(prefix):
        raise PermanentCaseError(f"artifact URI is not in the configured bucket: {uri}")
    return uri[len(prefix):]


# ---------------------------------------------------------------------------
# Stations
# ---------------------------------------------------------------------------
async def triage(rt: Runtime, tenant_id: str, case_id: str) -> dict:
    case, finding, repository = await _load(rt, tenant_id, case_id)
    if case["state"] in {CaseState.TRIAGED, CaseState.PROVEN, CaseState.PATCHING,
                        CaseState.VERIFYING, CaseState.READY, CaseState.APPROVED,
                        CaseState.MERGED, CaseState.ATTESTED}:
        return case
    if finding["scanner"] == "gitleaks":
        return await _block(
            rt, tenant_id, case_id, CaseState.NEEDS_HUMAN,
            "secret findings require credential rotation, not an automated code patch",
        )
    try:
        decision = await _policy(rt, "triage", case=case, finding=finding, repository=repository)
    except PermanentCaseError as exc:
        return await _block(rt, tenant_id, case_id, exc.state, exc.reason)
    updated = await rt.store.set_case_state(
        tenant_id, case_id, CaseState.TRIAGED, policy=decision
    )
    await rt.store.add_event(tenant_id, case_id=case_id, event_type="triaged", payload=decision)
    return updated


async def prove(rt: Runtime, tenant_id: str, case_id: str) -> dict:
    case, finding, repository = await _load(rt, tenant_id, case_id)
    if case["state"] in {CaseState.PROVEN, CaseState.PATCHING, CaseState.VERIFYING,
                         CaseState.READY, CaseState.APPROVED, CaseState.MERGED,
                         CaseState.ATTESTED}:
        return case
    repro = case.get("repro") or {}
    if not repro:
        return await _block(
            rt, tenant_id, case_id, CaseState.UNPROVEN,
            "no reproducible path was supplied for this finding",
        )
    await rt.store.set_case_state(tenant_id, case_id, CaseState.PROVING)
    repo_dir, head = await _prepare_workspace(rt, tenant_id, case, repository)
    run = await rt.store.start_run(tenant_id, case_id, "PROVE")
    try:
        kind = repro.get("kind", "command")
        if kind in {"command", "test"}:
            command = repro.get("cmd")
            if isinstance(command, str):
                command = shlex.split(command)
            if not command:
                raise PermanentCaseError("repro command is empty")
            cwd = str(repro.get("cwd") or "").strip("/")
            result = await _sandbox(
                rt,
                SandboxSpec(
                    workspace=repo_dir,
                    command=list(command),
                    timeout_seconds=int(repro.get("timeout_seconds", 900)),
                    network=repro.get("network", "none"),
                    image=repository.get("sandbox_image"),
                    workdir=f"/workspace/{cwd}" if cwd else "/workspace",
                    label="repro",
                ),
            )
            if result.ok:
                await rt.store.finish_run(tenant_id, run["id"], status="green", detail="repro passed before fix")
                return await _block(
                    rt, tenant_id, case_id, CaseState.UNPROVEN,
                    "reproduction passed before the fix; the finding may be stale",
                )
            expected = repro.get("expect")
            if expected and str(expected) not in (result.stdout + result.stderr):
                await rt.store.finish_run(
                    tenant_id, run["id"], status="wrong-failure",
                    detail=f"expected failure text not found: {expected}",
                )
                return await _block(
                    rt, tenant_id, case_id, CaseState.UNPROVEN,
                    "reproduction failed for a different reason than the configured expectation",
                )
        elif kind == "scanner":
            work = _workspace(rt, tenant_id, case_id) / "scan"
            scanned = await _scan(rt, repo_dir, repository, work)
            if not finding_present(scanned.findings, finding):
                await rt.store.finish_run(tenant_id, run["id"], status="clean", detail="scanner finding absent")
                return await _block(
                    rt, tenant_id, case_id, CaseState.UNPROVEN,
                    "scanner finding was not reproducible on the base commit",
                )
            result = ExecResult(command=["scanner"], returncode=1, stdout="", stderr="")
        else:
            raise PermanentCaseError(f"unsupported repro kind: {kind}")

        baseline_scan = await _scan(rt, repo_dir, repository, _workspace(rt, tenant_id, case_id) / "baseline-scan")
        tests, failed = await _run_tests(rt, repo_dir, repository, int(repro.get("timeout_seconds", 900)))
        baseline = {
            "head": head,
            "findings": sorted({item.fingerprint for item in baseline_scan.findings}),
            "keys": sorted({finding_key(item) for item in baseline_scan.findings}),
            "tests": failed,
            "tests_ran": _tests_ran(tests, failed),
            "scanner_errors": baseline_scan.errors,
        }
        await rt.store.finish_run(tenant_id, run["id"], status="red", detail="repro failed before fix")
        updated = await rt.store.set_case_state(
            tenant_id,
            case_id,
            CaseState.PROVEN,
            baseline=baseline,
            reason="",
        )
        await rt.store.add_event(
            tenant_id, case_id=case_id, event_type="proven",
            payload={"head": head, "baseline_findings": len(baseline["findings"])},
        )
        return updated
    except Exception as exc:
        await rt.store.finish_run(tenant_id, run["id"], status="error", detail=str(exc)[:2000])
        raise


async def create_patch(rt: Runtime, tenant_id: str, case_id: str) -> dict:
    case, finding, repository = await _load(rt, tenant_id, case_id)
    if case["state"] in {CaseState.PATCHING, CaseState.VERIFYING, CaseState.READY,
                         CaseState.APPROVED, CaseState.MERGED, CaseState.ATTESTED}:
        return case
    fix = case.get("fix") or {}
    if not fix:
        return await _block(
            rt, tenant_id, case_id, CaseState.NEEDS_HUMAN,
            "no known-good fix or patch generator is configured for this finding",
        )
    await rt.store.set_case_state(tenant_id, case_id, CaseState.PATCHING)
    repo_dir, _head = await _prepare_workspace(rt, tenant_id, case, repository)
    run = await rt.store.start_run(tenant_id, case_id, "PATCH")
    try:
        kind = fix.get("kind", "patch")
        if kind in {"patch", "diff"}:
            _apply_patch(repo_dir, fix.get("diff") or fix.get("patch") or "")
        elif kind == "file":
            target = (repo_dir / str(fix["path"])).resolve()
            if target != repo_dir.resolve() and repo_dir.resolve() not in target.parents:
                raise PermanentCaseError("fix path escapes the repository")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(str(fix.get("content", "")), encoding="utf-8")
        elif kind == "dependency":
            manifest = repo_dir / str(fix["manifest"])
            if not manifest.is_file():
                raise PermanentCaseError(f"dependency manifest not found: {fix['manifest']}")
            text = manifest.read_text(encoding="utf-8")
            package = re.escape(str(fix["package"]))
            before = re.escape(str(fix["from"]))
            after = str(fix["to"])
            updated, count = re.subn(
                rf"(?i)(\b{package}\s*==\s*){before}(?![0-9A-Za-z.])",
                rf"\g<1>{after}",
                text,
            )
            if count == 0:
                raise PermanentCaseError(
                    f"could not find {fix['package']}=={fix['from']} in {fix['manifest']}"
                )
            manifest.write_text(updated, encoding="utf-8")
        elif kind == "command":
            result = await _sandbox(
                rt,
                SandboxSpec(
                    workspace=repo_dir,
                    command=list(fix["cmd"]),
                    timeout_seconds=int(fix.get("timeout_seconds", 900)),
                    network=fix.get("network", "none"),
                    image=repository.get("sandbox_image"),
                    label="patch",
                ),
            )
            if not result.ok:
                raise PermanentCaseError(f"patch command failed: {result.stderr[-2000:]}")
        else:
            raise PermanentCaseError(f"unsupported fix kind: {kind}")

        patch_text = _diff_text(repo_dir)
        if not patch_text.strip():
            raise PermanentCaseError("fix produced an empty diff", CaseState.NEEDS_REWORK)
        lines, paths = _diff_lines(repo_dir)
        diff = {"lines": lines, "paths": paths}
        try:
            decision = await _policy(
                rt, "patch", case=case, finding=finding, repository=repository, diff=diff
            )
        except PermanentCaseError:
            _git(["checkout", "--", "."], repo_dir, check=False)
            raise
        if lines > rt.settings.max_diff_lines:
            _git(["checkout", "--", "."], repo_dir, check=False)
            return await _block(
                rt, tenant_id, case_id, CaseState.NEEDS_REWORK,
                f"patch changes {lines} lines; limit is {rt.settings.max_diff_lines}",
            )
        ref = await _artifact(
            rt, tenant_id, case_id, "patch", "patch.diff", patch_text.encode("utf-8"), "text/x-diff"
        )
        await rt.store.finish_run(
            tenant_id, run["id"], status="applied", detail=f"{lines} lines across {len(paths)} files"
        )
        updated = await rt.store.set_case_state(
            tenant_id,
            case_id,
            CaseState.PATCHING,
            patch_sha=ref.digest,
            patch_path=ref.uri,
            policy=decision,
        )
        await rt.store.add_event(
            tenant_id, case_id=case_id, event_type="patched",
            payload={"lines": lines, "paths": paths, "digest": ref.digest},
        )
        return updated
    except Exception as exc:
        await rt.store.finish_run(tenant_id, run["id"], status="error", detail=str(exc)[:2000])
        raise


async def verify(rt: Runtime, tenant_id: str, case_id: str) -> dict:
    case, finding, repository = await _load(rt, tenant_id, case_id)
    if case["state"] in {CaseState.READY, CaseState.APPROVED, CaseState.MERGED, CaseState.ATTESTED}:
        return case
    if not case.get("patch_path"):
        raise PermanentCaseError("case has no patch artifact to verify", CaseState.NEEDS_REWORK)
    await rt.store.set_case_state(tenant_id, case_id, CaseState.VERIFYING)
    repo_dir, _head = await _prepare_workspace(rt, tenant_id, case, repository)
    patch_bytes = await rt.artifacts.get_bytes(_key_from_uri(rt, case["patch_path"]))
    _apply_patch(repo_dir, patch_bytes)
    run = await rt.store.start_run(tenant_id, case_id, "VERIFY")
    try:
        baseline = case.get("baseline") or {}
        baseline_findings = set(baseline.get("findings") or [])
        baseline_keys = set(baseline.get("keys") or [])
        baseline_tests = set(baseline.get("tests") or [])
        repro = case.get("repro") or {}
        oracles: list[VerificationOracle] = []

        if repro.get("kind") in {"command", "test"}:
            command = repro.get("cmd")
            if isinstance(command, str):
                command = shlex.split(command)
            if not command:
                oracles.append(
                    VerificationOracle("repro_passes", False, "repro command is empty")
                )
            else:
                cwd = str(repro.get("cwd") or "").strip("/")
                result = await _sandbox(
                    rt,
                    SandboxSpec(
                        workspace=repo_dir,
                        command=list(command),
                        timeout_seconds=int(repro.get("timeout_seconds", 900)),
                        network=repro.get("network", "none"),
                        image=repository.get("sandbox_image"),
                        workdir=f"/workspace/{cwd}" if cwd else "/workspace",
                        label="verify-repro",
                    ),
                )
                expected = repro.get("expect")
                expected_ok = not expected or str(expected) in result.text()
                detail = result.text()
                if not expected_ok:
                    detail = f"expected text not found: {expected}\n{detail}"
                oracles.append(
                    VerificationOracle("repro_passes", result.ok and expected_ok, detail)
                )
        else:
            oracles.append(VerificationOracle("repro_passes", True, "scanner-based repro"))

        scan = await _scan(rt, repo_dir, repository, _workspace(rt, tenant_id, case_id) / "verify-scan")
        scanner_config = repository.get("scanner_config") or {}
        target_scanner = str(finding.get("scanner") or "")
        scanner_disabled = (
            target_scanner in {"semgrep", "trivy", "gitleaks"}
            and not (scanner_config.get(target_scanner) or {}).get("enabled", True)
        )
        scanner_detail = "; ".join(scan.errors.values())[:4000]
        if scanner_disabled:
            scanner_detail = f"{target_scanner} is disabled for this repository; its finding cannot be verified"
        scanner_ok = not scan.errors and not scanner_disabled
        oracles.append(
            VerificationOracle(
                "scanner_health",
                scanner_ok,
                "all scanners completed" if scanner_ok else scanner_detail,
            )
        )
        target_present = finding_present(scan.findings, finding)
        oracles.append(
            VerificationOracle(
                "rescan_clean",
                not target_present,
                "original finding is gone" if not target_present else "original finding still matches",
            )
        )
        if baseline_keys:
            introduced = [item for item in scan.findings if finding_key(item) not in baseline_keys]
        else:
            introduced = new_findings(baseline_findings, scan.findings)
        oracles.append(
            VerificationOracle(
                "no_new_findings",
                not introduced,
                f"{len(introduced)} new finding(s)" if introduced else "no new findings",
                "\n".join(f"{item.rule_id} {item.path}:{item.start_line}" for item in introduced),
            )
        )

        tests, failed = await _run_tests(rt, repo_dir, repository, int(repro.get("timeout_seconds", 900)))
        new_failures = sorted(set(failed) - baseline_tests)
        tests_ran = _tests_ran(tests, failed)
        tests_ok = tests_ran and not new_failures
        detail = "no new test failures"
        if not tests_ran:
            detail = "test command did not run; cannot prove a regression-free fix"
        elif new_failures:
            detail = f"{len(new_failures)} new failure(s)"
        oracles.append(
            VerificationOracle(
                "no_test_regressions",
                tests_ok,
                detail,
                "\n".join(new_failures) + ("\n" + tests.text() if not tests.ok else ""),
            )
        )

        lines, paths = _diff_lines(repo_dir)
        minimal = lines <= rt.settings.max_diff_lines
        oracles.append(
            VerificationOracle(
                "minimal_diff",
                minimal,
                f"{lines} changed line(s) across {len(paths)} file(s)",
            )
        )
        report = VerificationReport(oracles=oracles, scanned_fingerprints=[f.fingerprint for f in scan.findings])
        policy = await _policy(
            rt,
            "verify",
            case=case,
            finding=finding,
            repository=repository,
            verification=report.to_dict(),
            diff={"lines": lines, "paths": paths},
        )
        await rt.store.finish_run(
            tenant_id,
            run["id"],
            status="pass" if report.passed else "fail",
            detail=", ".join(report.failed_names) or "all oracles passed",
        )
        if report.passed:
            updated = await rt.store.set_case_state(
                tenant_id,
                case_id,
                CaseState.READY,
                verification=report.to_dict(),
                policy=policy,
                reason="",
            )
            await rt.store.add_event(
                tenant_id, case_id=case_id, event_type="verified",
                payload={"oracles": report.to_dict()},
            )
            return updated
        return await _block(
            rt,
            tenant_id,
            case_id,
            CaseState.NEEDS_REWORK,
            "failed oracles: " + ", ".join(report.failed_names),
        )
    except Exception as exc:
        await rt.store.finish_run(tenant_id, run["id"], status="error", detail=str(exc)[:2000])
        raise
    finally:
        shutil.rmtree(_workspace(rt, tenant_id, case_id), ignore_errors=True)


async def approve(rt: Runtime, tenant_id: str, case_id: str, actor_id: str, actor_email: str, reason: str = "") -> dict:
    case, finding, repository = await _load(rt, tenant_id, case_id)
    if case["state"] != CaseState.READY:
        raise PermanentCaseError(f"case is {case['state']}, not READY")
    user = await _safe_user(rt, tenant_id, actor_id)
    if not user:
        raise PermanentCaseError("approving user is not a member of this tenant")
    actor = {
        "id": str(user["id"]),
        "email": user["email"],
        "role": user["role"],
    }
    try:
        decision = await _policy(
            rt,
            "approve",
            case=case,
            finding=finding,
            repository=repository,
            actor=actor,
            verification=case.get("verification") or {},
        )
    except PermanentCaseError as exc:
        await rt.store.record_approval(
            tenant_id, case_id,
            actor_id=user["id"], actor_email=user["email"], decision="reject",
            reason=exc.reason, policy_decision={},
        )
        return await _block(rt, tenant_id, case_id, CaseState.NEEDS_HUMAN, exc.reason)
    approval = await rt.store.record_approval(
        tenant_id,
        case_id,
        actor_id=user["id"],
        actor_email=user["email"],
        decision="approve",
        reason=reason,
        policy_decision=decision,
    )
    updated = await rt.store.set_case_state(
        tenant_id, case_id, CaseState.APPROVED, reason=reason, policy=decision
    )
    await rt.store.add_event(
        tenant_id, case_id=case_id, event_type="approved",
        payload={"actor": actor_email, "approval_id": str(approval["id"]), "reason": reason},
        actor=actor_email,
    )
    return updated


async def merge(rt: Runtime, tenant_id: str, case_id: str) -> dict:
    case, finding, repository = await _load(rt, tenant_id, case_id)
    if case["state"] in {CaseState.MERGED, CaseState.ATTESTED}:
        return case
    if case["state"] != CaseState.APPROVED:
        raise PermanentCaseError(f"case is {case['state']}, not APPROVED")
    if not repository.get("installation_id"):
        return await _block(
            rt, tenant_id, case_id, CaseState.NEEDS_HUMAN,
            "repository has no GitHub App installation; cannot open a pull request",
        )
    await rt.store.set_case_state(tenant_id, case_id, CaseState.MERGING)
    repo_dir, _head = await _prepare_workspace(rt, tenant_id, case, repository)
    patch_bytes = await rt.artifacts.get_bytes(_key_from_uri(rt, case["patch_path"]))
    _apply_patch(repo_dir, patch_bytes)
    run = await rt.store.start_run(tenant_id, case_id, "MERGE")
    try:
        branch = f"fullcowl/{_case_id(case)[:8]}"
        title = f"fix({finding['rule_id']}): {finding['title']}"
        head_sha = await rt.github.push_branch(
            repo_dir,
            branch=branch,
            installation_id=int(repository["installation_id"]),
            message=title,
        )
        pr = await rt.github.create_pull_request(
            owner=repository["owner"],
            name=repository["name"],
            installation_id=int(repository["installation_id"]),
            head=branch,
            base=repository["default_branch"],
            title=title,
            body=_pull_request_body(case, finding, repository),
        )
        verification = case.get("verification") or {}
        await rt.github.create_check_run(
            owner=repository["owner"],
            name=repository["name"],
            installation_id=int(repository["installation_id"]),
            head_sha=head_sha,
            conclusion="success" if verification.get("passed") else "failure",
            summary=_verification_summary(verification),
            details_url=f"{rt.settings.public_base_url}/cases/{case_id}",
        )
        merge_commit = await rt.github.merge_pull_request(
            owner=repository["owner"],
            name=repository["name"],
            installation_id=int(repository["installation_id"]),
            number=pr.number,
            sha=head_sha,
            title=title,
        )
        await rt.store.finish_run(
            tenant_id, run["id"], status="merged", detail=f"PR #{pr.number} {merge_commit[:12]}"
        )
        updated = await rt.store.set_case_state(
            tenant_id,
            case_id,
            CaseState.MERGED,
            merge_commit=merge_commit,
            pr_number=pr.number,
            pr_url=pr.url,
        )
        await rt.store.add_event(
            tenant_id, case_id=case_id, event_type="merged",
            payload={"pr": pr.url, "commit": merge_commit},
        )
        return updated
    except Exception as exc:
        await rt.store.finish_run(tenant_id, run["id"], status="error", detail=str(exc)[:2000])
        raise


async def attest(rt: Runtime, tenant_id: str, case_id: str) -> dict:
    case, finding, repository = await _load(rt, tenant_id, case_id)
    if case["state"] == CaseState.ATTESTED:
        return case
    allowed = {CaseState.MERGED, CaseState.ATTESTING}
    if case["state"] == CaseState.NEEDS_HUMAN and case.get("merge_commit"):
        allowed.add(CaseState.NEEDS_HUMAN)
    if case["state"] not in allowed:
        raise PermanentCaseError(f"case is {case['state']}, not MERGED")
    await rt.store.set_case_state(tenant_id, case_id, CaseState.ATTESTING)
    run = await rt.store.start_run(tenant_id, case_id, "ATTEST")
    try:
        patch_bytes = await rt.artifacts.get_bytes(_key_from_uri(rt, case["patch_path"]))
        detail = await rt.store.get_case_detail(tenant_id, case_id)
        predicate = _predicate(case, finding, repository, detail)
        files = {
            "README.md": _evidence_readme(case, finding, repository).encode(),
            "case.json": _json_bytes(case),
            "finding.json": _json_bytes(finding),
            "patch.diff": patch_bytes,
            "verification.json": _json_bytes(case.get("verification") or {}),
            "approvals.json": _json_bytes(detail.get("approvals") or []),
            "predicate.json": _json_bytes(predicate),
        }
        workspace = _workspace(rt, tenant_id, case_id)
        workspace.mkdir(parents=True, exist_ok=True)
        archive = workspace / "evidence.tar.gz"
        archive_digest = build_evidence_archive(archive, files)
        output_dir = workspace / "attestation"
        result = await asyncio.to_thread(rt.attestor.attest, archive, predicate, output_dir)
        if not result.verified:
            raise PermanentCaseError("cosign signed the evidence but verification failed")
        evidence_ref = await _artifact(
            rt, tenant_id, case_id, "evidence", "evidence.tar.gz", archive.read_bytes(), "application/gzip"
        )
        bundle_ref = await _artifact(
            rt, tenant_id, case_id, "attestation", "attestation.sigstore.json",
            result.bundle_path.read_bytes(), "application/json"
        )
        statement_ref = await _artifact(
            rt, tenant_id, case_id, "attestation", "statement.json",
            result.statement_path.read_bytes(), "application/json"
        )
        await rt.store.finish_run(
            tenant_id, run["id"], status="signed", detail=f"bundle {result.bundle_digest[:12]}"
        )
        updated = await rt.store.set_case_state(
            tenant_id,
            case_id,
            CaseState.ATTESTED,
            attestation_uri=bundle_ref.uri,
            attestation_digest=result.bundle_digest,
        )
        await rt.store.add_event(
            tenant_id,
            case_id=case_id,
            event_type="attested",
            payload={
                "bundle": bundle_ref.uri,
                "statement": statement_ref.uri,
                "evidence": evidence_ref.uri,
                "evidence_digest": archive_digest,
                "bundle_digest": result.bundle_digest,
            },
        )
        return updated
    except Exception as exc:
        await rt.store.finish_run(tenant_id, run["id"], status="error", detail=str(exc)[:2000])
        raise
    finally:
        shutil.rmtree(_workspace(rt, tenant_id, case_id), ignore_errors=True)


async def reject(rt: Runtime, tenant_id: str, case_id: str, actor_id: str, actor_email: str, reason: str) -> dict:
    case = await rt.store.get_case(tenant_id, case_id)
    if not case:
        raise PermanentCaseError(f"case {case_id} does not exist")
    if case["state"] in {CaseState.ATTESTED, CaseState.MERGED}:
        raise PermanentCaseError(f"case is already {case['state']}")
    user = await _safe_user(rt, tenant_id, actor_id)
    await rt.store.record_approval(
        tenant_id,
        case_id,
        actor_id=user["id"] if user else None,
        actor_email=actor_email,
        decision="reject",
        reason=reason,
    )
    updated = await rt.store.set_case_state(tenant_id, case_id, CaseState.REJECTED, reason=reason)
    await rt.store.add_event(
        tenant_id, case_id=case_id, event_type="rejected",
        payload={"actor": actor_email, "reason": reason}, actor=actor_email,
    )
    return updated


async def close_false_positive(
    rt: Runtime, tenant_id: str, case_id: str, actor_id: str, actor_email: str, reason: str
) -> dict:
    case = await rt.store.get_case(tenant_id, case_id)
    if not case:
        raise PermanentCaseError(f"case {case_id} does not exist")
    if case["state"] not in {
        CaseState.UNPROVEN,
        CaseState.NEEDS_HUMAN,
        CaseState.NEEDS_REWORK,
        CaseState.READY,
    }:
        raise PermanentCaseError(f"case is {case['state']}, cannot close as a false positive")
    user = await _safe_user(rt, tenant_id, actor_id)
    await rt.store.record_approval(
        tenant_id,
        case_id,
        actor_id=user["id"] if user else None,
        actor_email=actor_email,
        decision="close_false_positive",
        reason=reason,
    )
    updated = await rt.store.set_case_state(
        tenant_id, case_id, CaseState.CLOSED_FALSE_POSITIVE, reason=reason
    )
    await rt.store.add_event(
        tenant_id, case_id=case_id, event_type="closed_false_positive",
        payload={"actor": actor_email, "reason": reason}, actor=actor_email,
    )
    return updated


async def mark_case(rt: Runtime, tenant_id: str, case_id: str, state: str, reason: str) -> dict:
    return await rt.store.set_case_state(tenant_id, case_id, state, reason=reason)


# ---------------------------------------------------------------------------
# Ingestion / scanning
# ---------------------------------------------------------------------------
async def scan_repository(rt: Runtime, tenant_id: str, repository_id: str, ref: str | None = None) -> dict:
    repository = await rt.store.get_repository(tenant_id, repository_id)
    if not repository:
        raise PermanentCaseError(f"repository {repository_id} does not exist")
    if not repository.get("enabled"):
        return {"created": [], "findings": 0, "errors": {"repository": "disabled"}}
    if not repository.get("installation_id"):
        raise PermanentCaseError("repository has no GitHub App installation")
    workspace = rt.settings.workspace_root / tenant_id / f"scan-{repository_id}-{uuid.uuid4().hex[:12]}"
    repo_dir = workspace / "repo"
    await rt.github.clone_workspace(
        repo_dir,
        owner=repository["owner"],
        name=repository["name"],
        ref=ref or repository["default_branch"],
        installation_id=int(repository["installation_id"]),
    )
    scan = await _scan(rt, repo_dir, repository, workspace / "scan")
    created: list[str] = []
    for item in scan.findings:
        finding = await rt.store.upsert_finding(
            tenant_id,
            repository_id,
            scanner=item.scanner,
            rule_id=item.rule_id,
            severity=item.severity,
            title=item.title,
            description=item.description,
            path=item.path,
            start_line=item.start_line,
            end_line=item.end_line,
            fingerprint=item.fingerprint,
            raw=item.raw,
        )
        meta = (item.properties or {}).get("fullcowl") or {}
        case, was_created = await rt.store.create_case_for_finding(
            tenant_id,
            repository_id,
            finding["id"],
            title=item.title,
            tier=str(meta.get("tier", "T2")),
            repro=meta.get("repro") or {},
            fix=meta.get("fix") or {},
        )
        if was_created:
            created.append(str(case["id"]))
    await rt.store.add_event(
        tenant_id,
        case_id=None,
        event_type="repository_scanned",
        payload={
            "repository": str(repository_id),
            "findings": len(scan.findings),
            "created": len(created),
            "errors": scan.errors,
        },
    )
    if created and rt.temporal is not None:
        from temporalio.exceptions import WorkflowAlreadyStartedError

        from .domain import CaseWorkflowInput
        from .workflows import CaseWorkflow

        for created_case_id in created:
            try:
                await rt.temporal.start_workflow(
                    CaseWorkflow.run,
                    CaseWorkflowInput(
                        tenant_id=tenant_id,
                        case_id=created_case_id,
                        approval_timeout_days=rt.settings.approval_timeout_days,
                    ),
                    id=f"case-{created_case_id}",
                    task_queue=rt.settings.temporal_task_queue,
                )
            except WorkflowAlreadyStartedError:
                pass
    shutil.rmtree(workspace, ignore_errors=True)
    return {"created": created, "findings": len(scan.findings), "errors": scan.errors}


async def ingest_finding(
    rt: Runtime,
    tenant_id: str,
    repository_id: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    item = ScanFinding(
        scanner=str(payload.get("scanner", "ingest")),
        rule_id=str(payload["rule_id"]),
        severity=str(payload.get("severity", "medium")),
        title=str(payload.get("title") or payload["rule_id"]),
        description=str(payload.get("description") or ""),
        path=str(payload.get("path") or ""),
        start_line=int(payload.get("start_line") or 0),
        end_line=int(payload.get("end_line") or payload.get("start_line") or 0),
        snippet=str(payload.get("snippet") or ""),
        fingerprint=str(
            payload.get("fingerprint")
            or fingerprint(str(payload.get("scanner", "ingest")), str(payload["rule_id"]),
                           str(payload.get("path") or ""), int(payload.get("start_line") or 0),
                           str(payload.get("snippet") or ""))
        ),
        properties=payload.get("properties") or {},
        raw=payload,
    )
    finding = await rt.store.upsert_finding(
        tenant_id,
        repository_id,
        scanner=item.scanner,
        rule_id=item.rule_id,
        severity=item.severity,
        title=item.title,
        description=item.description,
        path=item.path,
        start_line=item.start_line,
        end_line=item.end_line,
        fingerprint=item.fingerprint,
        raw=item.raw,
    )
    case, created = await rt.store.create_case_for_finding(
        tenant_id,
        repository_id,
        finding["id"],
        title=item.title,
        tier=str(payload.get("tier", "T2")),
        repro=payload.get("repro") or {},
        fix=payload.get("fix") or {},
    )
    return {"case": case, "created": created, "finding": finding}


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------
def _json_bytes(value: Any) -> bytes:
    return (json.dumps(_jsonable(value), indent=2, sort_keys=True, default=str) + "\n").encode("utf-8")


def _pull_request_body(case: dict, finding: dict, repository: dict) -> str:
    verification = case.get("verification") or {}
    lines = [
        "## Fullcowl verified fix",
        "",
        f"**Finding:** `{finding['rule_id']}` — {finding['title']}",
        f"**Repository:** `{repository['owner']}/{repository['name']}`",
        f"**Case:** `{case['id']}`",
        "",
        "### Verification oracles",
        "",
        "| Oracle | Result | Detail |",
        "| --- | --- | --- |",
    ]
    for oracle in verification.get("oracles") or []:
        lines.append(
            f"| {oracle.get('name')} | {'pass' if oracle.get('passed') else 'fail'} | "
            f"{(oracle.get('detail') or '').replace('|', '\\|')[:300]} |"
        )
    lines.extend(
        [
            "",
            "This pull request was produced by Fullcowl after a human approval. "
            "The evidence bundle is signed with Sigstore and can be verified with `cosign`.",
            "",
            f"Evidence: `{case.get('attestation_uri') or 'generated after merge'}`",
        ]
    )
    return "\n".join(lines)


def _verification_summary(verification: dict) -> str:
    lines = []
    for oracle in verification.get("oracles") or []:
        lines.append(f"- {oracle.get('name')}: {'pass' if oracle.get('passed') else 'fail'} — {oracle.get('detail', '')}")
    return "\n".join(lines) or "No verification report"


def _predicate(case: dict, finding: dict, repository: dict, detail: dict) -> dict[str, Any]:
    return {
        "schemaVersion": "1",
        "tool": {"name": "fullcowl", "version": "0.2.0"},
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "case": {
            "id": str(case["id"]),
            "state": case["state"],
            "tier": case["tier"],
            "created_at": case.get("created_at"),
            "updated_at": case.get("updated_at"),
        },
        "finding": {
            "id": str(finding["id"]),
            "scanner": finding["scanner"],
            "rule_id": finding["rule_id"],
            "severity": finding["severity"],
            "title": finding["title"],
            "path": finding["path"],
            "start_line": finding["start_line"],
            "fingerprint": finding["fingerprint"],
        },
        "repository": {
            "id": str(repository["id"]),
            "owner": repository["owner"],
            "name": repository["name"],
            "default_branch": repository["default_branch"],
        },
        "verification": case.get("verification") or {},
        "policy": case.get("policy") or {},
        "approvals": [
            {
                "actor": approval.get("actor_email"),
                "decision": approval.get("decision"),
                "reason": approval.get("reason"),
                "created_at": approval.get("created_at"),
            }
            for approval in detail.get("approvals") or []
            if approval.get("decision") == "approve"
        ],
        "merge": {
            "commit": case.get("merge_commit"),
            "pull_request": case.get("pr_url"),
        },
    }


def _evidence_readme(case: dict, finding: dict, repository: dict) -> str:
    verification = case.get("verification") or {}
    return "\n".join(
        [
            "# Fullcowl evidence bundle",
            "",
            f"Case: `{case['id']}`",
            f"Repository: `{repository['owner']}/{repository['name']}`",
            f"Finding: `{finding['rule_id']}` — {finding['title']}",
            f"Severity: `{finding['severity']}`",
            f"Merge commit: `{case.get('merge_commit') or 'not merged'}`",
            "",
            "## Verification",
            "",
            *[
                f"- {oracle.get('name')}: {'pass' if oracle.get('passed') else 'fail'} — {oracle.get('detail', '')}"
                for oracle in verification.get("oracles") or []
            ],
            "",
            "The `attestation.sigstore.json` bundle contains the Sigstore signature over",
            "`evidence.tar.gz`. The subject digest is the sha256 of that archive.",
            "",
            "Verify with:",
            "",
            "```sh",
            "cosign verify-blob-attestation --bundle attestation.sigstore.json --key cosign.pub evidence.tar.gz",
            "```",
            "",
        ]
    )
