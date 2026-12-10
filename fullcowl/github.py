"""GitHub App authentication, git operations, and webhook verification."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import jwt

from .settings import Settings


class GitHubError(RuntimeError):
    pass


@dataclass
class PullRequest:
    number: int
    url: str
    head_sha: str


class GitHubApp:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._tokens: dict[int, tuple[str, float]] = {}

    def app_jwt(self) -> str:
        if not self.settings.github_app_id:
            raise GitHubError("FULLCOWL_GITHUB_APP_ID is not configured")
        now = int(time.time())
        payload = {"iat": now - 60, "exp": now + 540, "iss": self.settings.github_app_id}
        return jwt.encode(payload, self.settings.github_private_key(), algorithm="RS256")

    async def installation_token(self, installation_id: int) -> str:
        cached = self._tokens.get(installation_id)
        if cached and cached[1] > time.time() + 60:
            return cached[0]
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.app_jwt()}",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        url = f"{self.settings.github_api_url}/app/installations/{installation_id}/access_tokens"
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.post(url, headers=headers)
            if response.status_code >= 400:
                raise GitHubError(f"installation token failed: {response.status_code} {response.text[:1000]}")
            body = response.json()
        token = body["token"]
        # GitHub returns ISO-8601; conservatively cache for 50 minutes.
        self._tokens[installation_id] = (token, time.time() + 3000)
        return token

    async def api(
        self,
        method: str,
        path: str,
        *,
        installation_id: int | None = None,
        token: str | None = None,
        **kwargs: Any,
    ) -> Any:
        if token is None:
            if installation_id is None:
                raise GitHubError("installation_id or token is required")
            token = await self.installation_token(installation_id)
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        headers.update(kwargs.pop("headers", {}))
        url = f"{self.settings.github_api_url}{path}"
        async with httpx.AsyncClient(timeout=60) as client:
            response = await client.request(method, url, headers=headers, **kwargs)
        if response.status_code >= 400:
            raise GitHubError(f"GitHub API {method} {path} failed: {response.status_code} {response.text[:2000]}")
        if response.status_code == 204 or not response.content:
            return None
        return response.json()


def verify_webhook(secret: str, body: bytes, signature: str | None) -> bool:
    if not signature or not signature.startswith("sha256="):
        return False
    expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(f"sha256={expected}", signature)


def _auth_env(token: str) -> dict[str, str]:
    basic = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_COUNT"] = "1"
    env["GIT_CONFIG_KEY_0"] = "http.https://github.com/.extraheader"
    env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: basic {basic}"
    return env


def _git(
    args: list[str],
    cwd: Path,
    *,
    token: str | None = None,
    timeout: int = 300,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    env = _auth_env(token) if token else os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise GitHubError(f"git {' '.join(args)} failed: {proc.stderr[-2000:]}")
    return proc


class GitHubService:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.app = GitHubApp(settings)

    async def clone_workspace(
        self,
        workspace: Path,
        *,
        owner: str,
        name: str,
        ref: str,
        installation_id: int,
    ) -> str:
        token = await self.app.installation_token(installation_id)
        if workspace.exists():
            shutil.rmtree(workspace)
        workspace.parent.mkdir(parents=True, exist_ok=True)
        _git(
            ["clone", "--depth", "1", "--branch", ref, f"https://github.com/{owner}/{name}.git", str(workspace)],
            workspace.parent,
            token=token,
            timeout=600,
        )
        _git(["config", "user.name", self.settings.github_bot_login], workspace)
        _git(["config", "user.email", "fullcowl-bot@users.noreply.github.com"], workspace)
        head = _git(["rev-parse", "HEAD"], workspace).stdout.strip()
        return head

    async def push_branch(
        self,
        workspace: Path,
        *,
        branch: str,
        installation_id: int,
        message: str,
    ) -> str:
        token = await self.app.installation_token(installation_id)
        _git(["checkout", "-B", branch], workspace)
        _git(["add", "-A"], workspace)
        commit = _git(["commit", "-m", message], workspace, check=False)
        if commit.returncode != 0 and "nothing to commit" not in (commit.stdout + commit.stderr):
            raise GitHubError(f"git commit failed: {commit.stderr[-2000:]}")
        _git(["push", "--force", "origin", f"HEAD:{branch}"], workspace, token=token, timeout=600)
        return _git(["rev-parse", "HEAD"], workspace).stdout.strip()

    async def create_pull_request(
        self,
        *,
        owner: str,
        name: str,
        installation_id: int,
        head: str,
        base: str,
        title: str,
        body: str,
    ) -> PullRequest:
        try:
            data = await self.app.api(
                "POST",
                f"/repos/{owner}/{name}/pulls",
                installation_id=installation_id,
                json={"title": title, "head": head, "base": base, "body": body},
            )
        except GitHubError as exc:
            if "already exists" not in str(exc).lower():
                raise
            existing = await self.app.api(
                "GET",
                f"/repos/{owner}/{name}/pulls",
                installation_id=installation_id,
                params={"head": f"{owner}:{head}", "state": "open"},
            )
            if not existing:
                raise
            data = existing[0]
        return PullRequest(number=int(data["number"]), url=str(data["html_url"]), head_sha=str(data["head"]["sha"]))

    async def merge_pull_request(
        self,
        *,
        owner: str,
        name: str,
        installation_id: int,
        number: int,
        sha: str,
        title: str,
    ) -> str:
        try:
            data = await self.app.api(
                "PUT",
                f"/repos/{owner}/{name}/pulls/{number}/merge",
                installation_id=installation_id,
                json={"merge_method": "squash", "sha": sha, "commit_title": title},
            )
        except GitHubError:
            existing = await self.app.api(
                "GET",
                f"/repos/{owner}/{name}/pulls/{number}",
                installation_id=installation_id,
            )
            if existing.get("merged"):
                return str(existing.get("merge_commit_sha") or "")
            raise
        if not data.get("merged"):
            raise GitHubError(f"GitHub refused to merge PR #{number}: {data}")
        return str(data.get("sha") or "")

    async def create_check_run(
        self,
        *,
        owner: str,
        name: str,
        installation_id: int,
        head_sha: str,
        conclusion: str,
        summary: str,
        details_url: str,
    ) -> None:
        await self.app.api(
            "POST",
            f"/repos/{owner}/{name}/check-runs",
            installation_id=installation_id,
            json={
                "name": "fullcowl / verified fix",
                "head_sha": head_sha,
                "status": "completed",
                "conclusion": conclusion,
                "output": {"title": "Fullcowl verification", "summary": summary[:65000]},
                "details_url": details_url,
            },
        )

    async def comment_on_pull_request(
        self,
        *,
        owner: str,
        name: str,
        installation_id: int,
        number: int,
        body: str,
    ) -> None:
        await self.app.api(
            "POST",
            f"/repos/{owner}/{name}/issues/{number}/comments",
            installation_id=installation_id,
            json={"body": body},
        )
