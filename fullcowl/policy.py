"""OPA policy client.

Policy is evaluated by OPA at /v1/data/<decision_path> with an `input` document.
Anything other than an explicit `allow: true` is a denial. OPA being unavailable
is also a denial: the factory fails closed.
"""
from __future__ import annotations

from typing import Any

import httpx

from .domain import PolicyDecision
from .settings import Settings


class PolicyUnavailable(RuntimeError):
    pass


class PolicyClient:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.base_url = settings.opa_url.rstrip("/")
        self.path = settings.opa_decision_path.strip("/")

    async def decide(self, action: str, **input_document: Any) -> PolicyDecision:
        payload = {"input": {"action": action, **input_document}}
        url = f"{self.base_url}/v1/data/{self.path}"
        try:
            async with httpx.AsyncClient(timeout=self.settings.opa_timeout_seconds) as client:
                response = await client.post(url, json=payload)
                response.raise_for_status()
                body = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise PolicyUnavailable(f"OPA decision failed: {exc}") from exc
        result = body.get("result")
        if not isinstance(result, dict):
            raise PolicyUnavailable("OPA returned an undefined policy decision")
        allow = result.get("allow") is True
        reasons = result.get("reasons") or []
        if not isinstance(reasons, list):
            reasons = [str(reasons)]
        obligations = result.get("obligations") or {}
        if not isinstance(obligations, dict):
            obligations = {}
        return PolicyDecision(allow=allow, reasons=[str(reason) for reason in reasons], obligations=obligations)
