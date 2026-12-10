"""Temporal worker process."""
from __future__ import annotations

import asyncio
import signal

from temporalio.worker import Worker

from .activities import (
    approve_case,
    attest_case,
    close_case,
    create_patch,
    mark_case,
    merge_case,
    prove_case,
    reject_case,
    scan_repository_case,
    triage_case,
    verify_patch,
)
from .observability import configure_logging, configure_telemetry
from .runtime import build_runtime, close_runtime
from .settings import get_settings
from .workflows import CaseWorkflow, RepositoryScanWorkflow


async def main() -> None:
    settings = get_settings()
    configure_logging(settings)
    configure_telemetry(settings)
    runtime = await build_runtime(settings, with_temporal=True)
    assert runtime.temporal is not None
    try:
        preflight = runtime.sandbox.preflight()
        import structlog

        structlog.get_logger(__name__).info("sandbox preflight", **preflight)
    except Exception as exc:
        import structlog

        structlog.get_logger(__name__).warning("sandbox preflight failed", error=str(exc))

    case_worker = Worker(
        runtime.temporal,
        task_queue=settings.temporal_task_queue,
        workflows=[CaseWorkflow],
        activities=[
            triage_case,
            prove_case,
            create_patch,
            verify_patch,
            approve_case,
            reject_case,
            close_case,
            merge_case,
            attest_case,
            mark_case,
        ],
        max_concurrent_activities=4,
    )
    scan_worker = Worker(
        runtime.temporal,
        task_queue=settings.temporal_scan_task_queue,
        workflows=[RepositoryScanWorkflow],
        activities=[scan_repository_case],
        max_concurrent_activities=2,
    )

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass

    try:
        async with case_worker, scan_worker:
            await stop.wait()
    finally:
        await close_runtime(runtime)


if __name__ == "__main__":
    asyncio.run(main())
