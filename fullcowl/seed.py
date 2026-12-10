"""Create the local demo company, Cedarline Health, from fixtures."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from . import config, db, scanner

FIXED_DATE = "2026-01-05T09:00:00-08:00"


def load(name: str) -> dict:
    return json.loads((config.DEMO / name).read_text())


def reset() -> None:
    db.close()
    shutil.rmtree(config.DATA, ignore_errors=True)
    config.ensure_dirs()
    db.init()


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(config.DATA),
        "GIT_AUTHOR_NAME": "Cedarline Dev",
        "GIT_AUTHOR_EMAIL": "dev@cedarline.local",
        "GIT_AUTHOR_DATE": FIXED_DATE,
        "GIT_COMMITTER_NAME": "Cedarline Dev",
        "GIT_COMMITTER_EMAIL": "dev@cedarline.local",
        "GIT_COMMITTER_DATE": FIXED_DATE,
        "GIT_TERMINAL_PROMPT": "0",
    }
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


def init_repo(repo_id: str) -> Path:
    src = config.DEMO / "source" / repo_id
    dst = config.REPOS / repo_id
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)
    _git(dst, "init", "-q", "-b", "main")
    _git(dst, "config", "user.name", "Cedarline Dev")
    _git(dst, "config", "user.email", "dev@cedarline.local")
    _git(dst, "add", "-A")
    commit = _git(dst, "commit", "-q", "-m", f"baseline: {repo_id}")
    if commit.returncode != 0:
        raise RuntimeError(f"git commit failed for {repo_id}: {commit.stderr}")
    return dst


def seed() -> dict:
    reset()
    company = load("company.json")
    users = load("users.json")
    policies = load("policies.json")
    repos = company["repos"]
    catalog = load("findings.json")["cases"]

    db.execute(
        "INSERT INTO tenants (id, name, industry, compliance, policy, created_at) VALUES (?,?,?,?,?,?)",
        (
            company["id"],
            company["name"],
            company["industry"],
            db.dumps(company["compliance"]),
            db.dumps(policies),
            db.now(),
        ),
    )
    for user in users["users"]:
        db.execute(
            "INSERT INTO users (id, name, role, approves) VALUES (?,?,?,?)",
            (user["id"], user["name"], user["role"], db.dumps(user.get("approves", []))),
        )
    for repo in repos:
        db.execute(
            "INSERT INTO repos (id, tenant_id, path, language, enabled) VALUES (?,?,?,?,?)",
            (
                repo["id"],
                company["id"],
                str(config.REPOS / repo["id"]),
                repo["language"],
                1 if repo.get("enabled", True) else 0,
            ),
        )
        init_repo(repo["id"])

    scanned: dict[tuple[str, str, str], dict] = {}
    for repo in repos:
        if not repo.get("enabled", True):
            continue
        for finding in scanner.scan_repo(config.REPOS / repo["id"]):
            scanned[(repo["id"], finding["rule_id"], finding["file"])] = finding

    created = 0
    for spec in catalog:
        key = (spec["repo"], spec["rule"], spec["file"])
        finding = scanned.get(key)
        if not finding:
            continue
        db.execute(
            "INSERT OR REPLACE INTO findings (id, repo_id, rule_id, severity, file, line, message,"
            " fingerprint, source, catalog_id, raw) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                finding["fingerprint"],
                spec["repo"],
                finding["rule_id"],
                spec["severity"],
                finding["file"],
                finding["line"],
                finding["message"],
                finding["fingerprint"],
                "builtin",
                spec["id"],
                db.dumps(finding),
            ),
        )
        baseline = [f["fingerprint"] for f in scanner.scan_repo(config.REPOS / spec["repo"])]
        repro = spec.get("repro") or {}
        db.execute(
            "INSERT INTO cases (id, finding_id, repo_id, title, state, tier, expected, approver,"
            " repro_kind, repro_path, fix_dir, variant_of, reason, baseline, created_at, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                spec["id"],
                finding["fingerprint"],
                spec["repo"],
                spec["title"],
                "QUEUED",
                spec.get("tier", "T1"),
                spec.get("expected", "attested"),
                spec.get("approver", ""),
                repro.get("kind", ""),
                repro.get("path", ""),
                spec.get("fix", ""),
                spec.get("variant_of", ""),
                spec.get("reason", ""),
                db.dumps(baseline),
                db.now(),
                db.now(),
            ),
        )
        created += 1

    return {
        "company": company["name"],
        "repos": len(repos),
        "findings": len(scanned),
        "cases": created,
        "db": str(config.DB_PATH),
    }
