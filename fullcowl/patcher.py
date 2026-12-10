"""Git worktree helpers: apply a known-good fix, diff it, commit it."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from . import config


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        timeout=60,
        env={
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_TERMINAL_PROMPT": "0",
            "HOME": str(config.DATA),
        },
    )


def apply_fix(repo: Path, fix_dir: Path) -> list[str]:
    changed: list[str] = []
    for src in sorted(fix_dir.rglob("*")):
        if not src.is_file():
            continue
        rel = src.relative_to(fix_dir)
        dst = repo / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        changed.append(str(rel))
    return changed


def reset(repo: Path) -> None:
    _git(repo, "reset", "--hard", "HEAD")
    _git(repo, "clean", "-fdq")


def diff(repo: Path) -> str:
    _git(repo, "add", "-A")
    return _git(repo, "diff", "--cached", "--no-color").stdout


def numstat(repo: Path) -> int:
    _git(repo, "add", "-A")
    out = _git(repo, "diff", "--cached", "--numstat").stdout
    total = 0
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        for value in parts[:2]:
            try:
                total += int(value)
            except ValueError:
                continue
    return total


def commit_fix(repo: Path, case_id: str, fix_dir: Path, message: str) -> str:
    branch = f"fix/{case_id}"
    reset(repo)
    apply_fix(repo, fix_dir)
    _git(repo, "checkout", "-B", branch)
    _git(repo, "add", "-A")
    commit = _git(repo, "commit", "-m", message)
    if commit.returncode != 0:
        raise RuntimeError(f"commit failed: {commit.stderr}")
    sha = _git(repo, "rev-parse", "HEAD").stdout.strip()
    checkout = _git(repo, "checkout", "main")
    if checkout.returncode != 0:
        raise RuntimeError(f"checkout main failed: {checkout.stderr}")
    merge = _git(repo, "merge", "--no-ff", branch, "-m", f"merge {branch}: {message}")
    if merge.returncode != 0:
        _git(repo, "merge", "--abort")
        raise RuntimeError(f"merge failed: {merge.stderr}")
    return sha
