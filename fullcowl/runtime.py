"""Composition root for the API and worker processes."""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from .attest import Attestor
from .db import Database
from .github import GitHubService
from .policy import PolicyClient
from .sandbox import DockerSandbox
from .scanners import ScannerService
from .settings import Settings, get_settings
from .storage import S3ArtifactStore
from .store import Store

if TYPE_CHECKING:
    from temporalio.client import Client


@dataclass
class Runtime:
    settings: Settings
    db: Database
    store: Store
    artifacts: S3ArtifactStore
    scanners: ScannerService
    sandbox: DockerSandbox
    policy: PolicyClient
    attestor: Attestor
    github: GitHubService
    temporal: "Client | None" = None

    @property
    def temporal_ready(self) -> bool:
        return self.temporal is not None


_runtime: Runtime | None = None


def set_runtime(runtime: Runtime | None) -> None:
    global _runtime
    _runtime = runtime


def get_runtime() -> Runtime:
    if _runtime is None:
        raise RuntimeError("Fullcowl runtime has not been initialized in this process")
    return _runtime


async def build_runtime(settings: Settings | None = None, *, with_temporal: bool = False) -> Runtime:
    settings = settings or get_settings()
    settings.ensure_directories()
    db = Database(
        settings.database_dsn,
        min_size=settings.db_pool_min_size,
        max_size=settings.db_pool_max_size,
    )
    await db.open()
    artifacts = S3ArtifactStore(settings)
    await artifacts.ensure_bucket()
    runtime = Runtime(
        settings=settings,
        db=db,
        store=Store(db),
        artifacts=artifacts,
        scanners=ScannerService(settings),
        sandbox=DockerSandbox(settings),
        policy=PolicyClient(settings),
        attestor=Attestor(settings),
        github=GitHubService(settings),
    )
    if with_temporal:
        from temporalio.client import Client

        runtime.temporal = await Client.connect(
            settings.temporal_address,
            namespace=settings.temporal_namespace,
        )
    set_runtime(runtime)
    return runtime


async def close_runtime(runtime: Runtime | None = None) -> None:
    runtime = runtime or _runtime
    if runtime is None:
        return
    await runtime.db.close()
    set_runtime(None)


def describe(runtime: Runtime) -> dict[str, Any]:
    return {
        "environment": runtime.settings.environment,
        "database": "postgres",
        "temporal": runtime.settings.temporal_address if runtime.temporal_ready else None,
        "opa": runtime.settings.opa_url,
        "storage": runtime.settings.s3_bucket,
        "sandbox_runtime": runtime.settings.sandbox_runtime,
        "sandbox_image": runtime.settings.sandbox_image,
        "cosign": "keyless" if runtime.settings.cosign_keyless else str(runtime.settings.cosign_key),
    }
