"""The factory pipeline: triage, prove, patch, verify, approve, attest."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from . import bundle, config, db, patcher, sandbox, scanner, verify

ACTIVE_STATES = {"QUEUED", "RECEIVED", "NEEDS_REWORK"}


def save_log(text: str) -> str:
    import hashlib

    digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
    path = config.ARTIFACTS / f"{digest}.log"
    path.write_text(text)
    return digest


def _run(case_id: str, station: str, status: str, detail: str, log_text: str = "") -> None:
    started = db.now()
    log_sha = save_log(log_text) if log_text else ""
    db.execute(
        "INSERT INTO runs (case_id, station, attempt, status, detail, log_sha, started_at, ended_at)"
        " VALUES (?,?,?,?,?,?,?,?)",
        (case_id, station, 1, status, detail, log_sha, started, db.now()),
    )


def _event(case_id: str, kind: str, **payload) -> None:
    db.execute(
        "INSERT INTO events (case_id, type, payload, created_at) VALUES (?,?,?,?)",
        (case_id, kind, db.dumps(payload), db.now()),
    )


def _set_state(case_id: str, state: str, **fields) -> None:
    assignments = ["state=?", "updated_at=?", "version=version+1"]
    values: list = [state, db.now()]
    for key, value in fields.items():
        assignments.append(f"{key}=?")
        values.append(value)
    values.append(case_id)
    db.execute(f"UPDATE cases SET {', '.join(assignments)} WHERE id=?", tuple(values))
    _event(case_id, f"state:{state}")


def repo_path(case: dict) -> Path:
    return config.REPOS / case["repo_id"]


def _repro_module(path: str) -> str:
    return path[:-3].replace("/", ".")


def run_case(case_id: str) -> dict:
    case = db.one("SELECT * FROM cases WHERE id=?", (case_id,))
    if not case:
        raise KeyError(f"unknown case: {case_id}")
    if case["state"] not in ACTIVE_STATES:
        return case

    finding = db.one("SELECT * FROM findings WHERE id=?", (case["finding_id"],))
    repo = repo_path(case)
    if not finding or not repo.exists():
        _set_state(case_id, "NEEDS_HUMAN", reason="finding or repository is missing")
        return db.one("SELECT * FROM cases WHERE id=?", (case_id,))

    _set_state(case_id, "TRIAGED")
    _event(case_id, "triage", rule=finding["rule_id"], severity=finding["severity"])

    if case["expected"] == "needs_human":
        reason = case["reason"] or "requires a human decision"
        _run(case_id, "TRIAGE", "escalated", reason)
        _set_state(case_id, "NEEDS_HUMAN", reason=reason)
        return db.one("SELECT * FROM cases WHERE id=?", (case_id,))

    if not case["repro_kind"]:
        reason = case["reason"] or "no reproducible path was provided"
        _run(case_id, "PROVE", "unproven", reason)
        _set_state(case_id, "UNPROVEN", reason=reason)
        return db.one("SELECT * FROM cases WHERE id=?", (case_id,))

    try:
        if case["repro_kind"] == "test":
            module = _repro_module(case["repro_path"])
            res = sandbox.run([sys.executable, "-m", "unittest", module], repo)
            _run(case_id, "PROVE", "red" if not res.ok else "green", f"repro {module}", res.text())
            if res.ok:
                _set_state(case_id, "UNPROVEN", reason="repro passed before the fix; finding may be stale")
                return db.one("SELECT * FROM cases WHERE id=?", (case_id,))
        elif case["repro_kind"] == "dependency":
            hits = scanner.scan_repo(repo, [finding["rule_id"]])
            _run(
                case_id,
                "PROVE",
                "vulnerable" if hits else "clean",
                "vulnerable dependency pin" if hits else "dependency not present",
                "\n".join(f"{h['file']}:{h['line']}" for h in hits),
            )
            if not hits:
                _set_state(case_id, "UNPROVEN", reason="dependency is not vulnerable in this commit")
                return db.one("SELECT * FROM cases WHERE id=?", (case_id,))

        baseline = [f["fingerprint"] for f in scanner.scan_repo(repo)]
        suite_before = verify.run_suite(repo)
        baseline_tests = sorted(verify.failing_tests(suite_before.text()))
        _set_state(
            case_id,
            "PROVEN",
            baseline=db.dumps(baseline),
            baseline_tests=db.dumps(baseline_tests),
        )

        fix_dir = (config.DEMO / case["fix_dir"]) if case["fix_dir"] else None
        if not fix_dir or not fix_dir.exists():
            _set_state(case_id, "NEEDS_HUMAN", reason="no known-good fix is available for this class")
            return db.one("SELECT * FROM cases WHERE id=?", (case_id,))

        _set_state(case_id, "PATCHING")
        patcher.reset(repo)
        applied = patcher.apply_fix(repo, fix_dir)
        diff = patcher.diff(repo)
        lines = patcher.numstat(repo)
        _run(case_id, "PATCH", "applied", f"{len(applied)} file(s), {lines} line(s)")
        if not diff.strip():
            patcher.reset(repo)
            _set_state(case_id, "NEEDS_REWORK", reason="fix produced no diff")
            return db.one("SELECT * FROM cases WHERE id=?", (case_id,))

        config.PATCHES.mkdir(parents=True, exist_ok=True)
        patch_path = config.PATCHES / f"{case_id}.diff"
        patch_path.write_text(diff)

        _set_state(case_id, "VERIFYING")
        results = verify.run_oracles(case, finding, repo, baseline, set(baseline_tests))
        passed = all(item["passed"] for item in results)
        log = "\n\n".join(f"{r['name']}: {r['detail']}\n{r.get('log', '')}" for r in results)
        _run(
            case_id,
            "VERIFY",
            "pass" if passed else "fail",
            ", ".join(r["name"] for r in results if r["passed"]) or "no oracle passed",
            log,
        )
        patcher.reset(repo)

        if passed:
            _set_state(
                case_id,
                "READY",
                verification=db.dumps(results),
                lines=lines,
                patch_path=str(patch_path),
            )
        else:
            failed = [r["name"] for r in results if not r["passed"]]
            _set_state(
                case_id,
                "NEEDS_REWORK",
                reason="failed oracles: " + ", ".join(failed),
                verification=db.dumps(results),
                lines=lines,
            )
    except Exception as exc:  # noqa: BLE001 - surface any factory error as a human task
        patcher.reset(repo)
        _run(case_id, "ERROR", "error", str(exc))
        _set_state(case_id, "NEEDS_HUMAN", reason=f"factory error: {exc}")

    return db.one("SELECT * FROM cases WHERE id=?", (case_id,))


def _approver_allowed(user: dict, case: dict) -> bool:
    allowed = db.loads(user.get("approves"), [])
    return "any" in allowed or case["repo_id"] in allowed


def approve_case(case_id: str, actor: str, reason: str = "") -> dict:
    case = db.one("SELECT * FROM cases WHERE id=?", (case_id,))
    if not case:
        raise KeyError(f"unknown case: {case_id}")
    if case["state"] != "READY":
        raise ValueError(f"case {case_id} is {case['state']}, not READY")
    user = db.one("SELECT * FROM users WHERE id=?", (actor,))
    if not user:
        raise ValueError(f"unknown user: {actor}")
    if not _approver_allowed(user, case):
        raise PermissionError(f"{actor} cannot approve fixes for {case['repo_id']}")

    db.execute(
        "INSERT INTO approvals (case_id, actor, decision, reason, created_at) VALUES (?,?,?,?,?)",
        (case_id, actor, "approve", reason, db.now()),
    )
    _event(case_id, "approved", actor=actor, reason=reason)

    finding = db.one("SELECT * FROM findings WHERE id=?", (case["finding_id"],))
    fix_dir = config.DEMO / case["fix_dir"]
    repo = repo_path(case)
    try:
        sha = patcher.commit_fix(
            repo,
            case_id,
            fix_dir,
            f"fix({finding['rule_id']}): {finding['message']}",
        )
    except Exception as exc:  # noqa: BLE001
        _run(case_id, "MERGE", "error", str(exc))
        _set_state(case_id, "NEEDS_HUMAN", reason=f"merge failed: {exc}")
        return db.one("SELECT * FROM cases WHERE id=?", (case_id,))

    _set_state(case_id, "MERGED", commit_sha=sha)
    _run(case_id, "MERGE", "merged", f"commit {sha[:12]}")

    tenant = db.one("SELECT * FROM tenants LIMIT 1")
    case = db.one("SELECT * FROM cases WHERE id=?", (case_id,))
    verification = db.loads(case.get("verification"), [])
    events = db.rows("SELECT * FROM events WHERE case_id=? ORDER BY id", (case_id,))
    path, digest = bundle.write_bundle(case, tenant, finding, verification, case.get("lines") or 0, events)
    _set_state(case_id, "ATTESTED")
    _event(case_id, "attested", path=str(path), digest=digest)
    _run(case_id, "ATTEST", "signed", digest)
    return db.one("SELECT * FROM cases WHERE id=?", (case_id,))


def reject_case(case_id: str, actor: str, reason: str = "") -> dict:
    case = db.one("SELECT * FROM cases WHERE id=?", (case_id,))
    if not case:
        raise KeyError(f"unknown case: {case_id}")
    if case["state"] not in {"READY", "NEEDS_HUMAN", "NEEDS_REWORK", "UNPROVEN", "QUEUED"}:
        raise ValueError(f"case {case_id} is {case['state']}, cannot reject")
    db.execute(
        "INSERT INTO approvals (case_id, actor, decision, reason, created_at) VALUES (?,?,?,?,?)",
        (case_id, actor, "reject", reason, db.now()),
    )
    _set_state(case_id, "REJECTED", reason=reason)
    _event(case_id, "rejected", actor=actor, reason=reason)
    return db.one("SELECT * FROM cases WHERE id=?", (case_id,))


def close_false_positive(case_id: str, actor: str, reason: str = "") -> dict:
    case = db.one("SELECT * FROM cases WHERE id=?", (case_id,))
    if not case:
        raise KeyError(f"unknown case: {case_id}")
    if case["state"] not in {"UNPROVEN", "NEEDS_HUMAN", "NEEDS_REWORK"}:
        raise ValueError(f"case {case_id} is {case['state']}, cannot close as false positive")
    _set_state(case_id, "CLOSED_FALSE_POSITIVE", reason=reason or case.get("reason") or "not reproducible")
    _event(case_id, "closed_false_positive", actor=actor, reason=reason)
    return db.one("SELECT * FROM cases WHERE id=?", (case_id,))


def ingest_scan() -> list[str]:
    """Scan enabled repos and create cases for findings the factory has not seen."""
    created: list[str] = []
    repos = db.rows("SELECT * FROM repos WHERE enabled=1")
    for repo in repos:
        for finding in scanner.scan_repo(config.REPOS / repo["id"]):
            exists = db.one("SELECT id FROM findings WHERE id=?", (finding["fingerprint"],))
            if exists:
                continue
            db.execute(
                "INSERT INTO findings (id, repo_id, rule_id, severity, file, line, message,"
                " fingerprint, source, catalog_id, raw) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    finding["fingerprint"],
                    repo["id"],
                    finding["rule_id"],
                    finding["severity"],
                    finding["file"],
                    finding["line"],
                    finding["message"],
                    finding["fingerprint"],
                    "builtin",
                    "",
                    db.dumps(finding),
                ),
            )
            case_id = f"f_{finding['fingerprint']}"
            db.execute(
                "INSERT INTO cases (id, finding_id, repo_id, title, state, tier, expected,"
                " approver, repro_kind, repro_path, fix_dir, variant_of, reason, baseline,"
                " created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    case_id,
                    finding["fingerprint"],
                    repo["id"],
                    finding["message"],
                    "QUEUED",
                    "T1",
                    "review",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "new finding, awaiting triage",
                    "",
                    db.now(),
                    db.now(),
                ),
            )
            created.append(case_id)
    return created


def metrics() -> dict:
    counts = {row["state"]: row["c"] for row in db.rows("SELECT state, COUNT(*) AS c FROM cases GROUP BY state")}
    attested = counts.get("ATTESTED", 0)
    return {
        "counts": counts,
        "total": sum(counts.values()),
        "closed": attested + counts.get("CLOSED_FALSE_POSITIVE", 0),
        "attested": attested,
        "engineer_hours_saved": attested * config.ENG_HOURS_PER_FIX,
    }


def case_detail(case_id: str) -> dict:
    case = db.one("SELECT * FROM cases WHERE id=?", (case_id,))
    if not case:
        raise KeyError(case_id)
    return {
        "case": case,
        "finding": db.one("SELECT * FROM findings WHERE id=?", (case["finding_id"],)),
        "runs": db.rows("SELECT * FROM runs WHERE case_id=? ORDER BY id", (case_id,)),
        "events": db.rows("SELECT * FROM events WHERE case_id=? ORDER BY id", (case_id,)),
        "bundle": db.one("SELECT * FROM bundles WHERE case_id=?", (case_id,)),
        "approvals": db.rows("SELECT * FROM approvals WHERE case_id=? ORDER BY id", (case_id,)),
    }
