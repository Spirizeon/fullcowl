"""Run demo commands with timeouts and resource limits.

This is a process sandbox, not a security boundary. On Linux it caps CPU,
address space, file size and process count. Network isolation needs
namespaces (unshare) or a microVM and is intentionally left to the
production design.
"""
from __future__ import annotations

import os
import resource
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

MAX_OUTPUT = 20_000


@dataclass
class Result:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out

    def text(self) -> str:
        parts = [f"$ exit={self.returncode} timed_out={self.timed_out}"]
        if self.stdout:
            parts.append("--- stdout ---\n" + self.stdout[-MAX_OUTPUT:])
        if self.stderr:
            parts.append("--- stderr ---\n" + self.stderr[-MAX_OUTPUT:])
        return "\n".join(parts)


def _limits() -> None:
    try:
        resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
        resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
        resource.setrlimit(resource.RLIMIT_FSIZE, (10 << 20, 10 << 20))
        resource.setrlimit(resource.RLIMIT_NPROC, (64, 64))
    except (ValueError, OSError):
        pass


def run(cmd: list[str], cwd: str | Path, timeout: int = 120) -> Result:
    cwd = Path(cwd)
    home = tempfile.mkdtemp(prefix="fullcowl-home-")
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": home,
        "PYTHONPATH": ".",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TZ": "UTC",
        "GIT_TERMINAL_PROMPT": "0",
        "http_proxy": "http://127.0.0.1:9",
        "https_proxy": "http://127.0.0.1:9",
    }
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            preexec_fn=_limits if sys.platform.startswith("linux") else None,
        )
        return Result(proc.returncode, proc.stdout or "", proc.stderr or "")
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        return Result(124, out, err, timed_out=True)
    except OSError as exc:
        return Result(127, "", str(exc))
