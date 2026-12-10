"""Docker runner with a gVisor runtime.

The host Docker daemon is the trust boundary. Fullcowl never runs untrusted
repository code directly: it mounts a disposable workspace into a container with
no network, no capabilities, a read-only root filesystem, and a gVisor runtime.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .domain import ExecResult
from .settings import Settings


class SandboxError(RuntimeError):
    pass


@dataclass
class SandboxSpec:
    workspace: Path
    command: list[str]
    timeout_seconds: int = 1800
    network: str = "none"
    image: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    user: str = "10001:10001"
    label: str = ""
    workdir: str = "/workspace"


class DockerSandbox:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def _base_command(self, spec: SandboxSpec, name: str, image: str) -> list[str]:
        memory = self.settings.sandbox_memory
        command = [
            "docker",
            "run",
            "--rm",
            "--init",
            "--name",
            name,
            "--runtime",
            self.settings.sandbox_runtime,
            "--network",
            spec.network,
            "--read-only",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,size=512m",
            "--tmpfs",
            "/run:rw,nosuid,nodev,size=16m",
            "--tmpfs",
            "/dev/shm:rw,nosuid,nodev,size=256m",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            str(self.settings.sandbox_pids_limit),
            "--memory",
            memory,
            "--memory-swap",
            memory,
            "--cpus",
            self.settings.sandbox_cpus,
            "--user",
            spec.user,
            "--workdir",
            spec.workdir,
            "--env",
            "HOME=/tmp",
            "--env",
            "TMPDIR=/tmp",
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            "--env",
            "CI=1",
            "--volume",
            f"{spec.workspace.resolve()}:/workspace:rw",
        ]
        if spec.label:
            command.extend(["--label", f"fullcowl.case={spec.label}"])
        for key, value in sorted(spec.env.items()):
            command.extend(["--env", f"{key}={value}"])
        command.append(image)
        command.extend(spec.command)
        return command

    def run(self, spec: SandboxSpec) -> ExecResult:
        image = spec.image or self.settings.sandbox_image
        name = f"fullcowl-{uuid.uuid4().hex[:16]}"
        command = self._base_command(spec, name, image)
        started = time.monotonic()
        try:
            proc = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=spec.timeout_seconds + 60,
            )
            duration = int((time.monotonic() - started) * 1000)
            return ExecResult(
                command=command,
                returncode=proc.returncode,
                stdout=proc.stdout or "",
                stderr=proc.stderr or "",
                duration_ms=duration,
            )
        except subprocess.TimeoutExpired as exc:
            self._kill(name)
            duration = int((time.monotonic() - started) * 1000)
            stdout = exc.stdout or ""
            stderr = exc.stderr or ""
            if isinstance(stdout, bytes):
                stdout = stdout.decode("utf-8", "replace")
            if isinstance(stderr, bytes):
                stderr = stderr.decode("utf-8", "replace")
            return ExecResult(
                command=command,
                returncode=124,
                stdout=stdout,
                stderr=stderr,
                timed_out=True,
                duration_ms=duration,
            )
        except OSError as exc:
            raise SandboxError(f"cannot execute docker: {exc}") from exc

    def _kill(self, name: str) -> None:
        try:
            subprocess.run(
                ["docker", "rm", "--force", name],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except OSError:
            pass

    def preflight(self) -> dict[str, object]:
        try:
            proc = subprocess.run(
                ["docker", "info", "--format", "{{json .Runtimes}}"],
                capture_output=True,
                text=True,
                timeout=30,
                check=True,
            )
        except (OSError, subprocess.CalledProcessError) as exc:
            raise SandboxError(f"docker is not reachable: {exc}") from exc
        try:
            runtimes = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise SandboxError(f"cannot parse docker runtimes: {proc.stdout!r}") from exc
        if self.settings.sandbox_runtime not in runtimes:
            raise SandboxError(
                f"runtime {self.settings.sandbox_runtime!r} is not registered with Docker; "
                f"available: {sorted(runtimes)}. Install gVisor with `runsc install` and restart Docker."
            )
        return {"runtimes": sorted(runtimes), "runtime": self.settings.sandbox_runtime}

    def environment(self) -> dict[str, str]:
        return {"DOCKER_HOST": os.environ.get("DOCKER_HOST", "")}
