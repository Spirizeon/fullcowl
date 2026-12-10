"""Starting and signalling Temporal workflows from the API and CLI."""
from __future__ import annotations

import time
from datetime import timedelta

from temporalio.exceptions import WorkflowAlreadyStartedError

from .domain import (
    ApprovalSignal,
    CaseWorkflowInput,
    CloseSignal,
    RejectionSignal,
    RepositoryScanInput,
)
from .runtime import Runtime
from .workflows import CaseWorkflow, RepositoryScanWorkflow


class OrchestrationError(RuntimeError):
    pass


def _client(runtime: Runtime):
    if runtime.temporal is None:
        raise OrchestrationError("Temporal client is not configured in this process")
    return runtime.temporal


async def start_case(runtime: Runtime, tenant_id: str, case_id: str) -> str:
    client = _client(runtime)
    workflow_id = f"case-{case_id}"
    try:
        await client.start_workflow(
            CaseWorkflow.run,
            CaseWorkflowInput(
                tenant_id=str(tenant_id),
                case_id=str(case_id),
                approval_timeout_days=runtime.settings.approval_timeout_days,
            ),
            id=workflow_id,
            task_queue=runtime.settings.temporal_task_queue,
            execution_timeout=timedelta(days=30),
        )
    except WorkflowAlreadyStartedError:
        pass
    return workflow_id


async def signal_approve(
    runtime: Runtime,
    case_id: str,
    actor_id: str,
    actor_email: str,
    reason: str = "",
) -> None:
    handle = _client(runtime).get_workflow_handle(f"case-{case_id}")
    await handle.signal(
        "approve",
        ApprovalSignal(actor_id=str(actor_id), actor_email=actor_email, reason=reason),
    )


async def signal_reject(
    runtime: Runtime,
    case_id: str,
    actor_id: str,
    actor_email: str,
    reason: str = "",
) -> None:
    handle = _client(runtime).get_workflow_handle(f"case-{case_id}")
    await handle.signal(
        "reject",
        RejectionSignal(actor_id=str(actor_id), actor_email=actor_email, reason=reason),
    )


async def signal_close(
    runtime: Runtime,
    case_id: str,
    actor_id: str,
    actor_email: str,
    reason: str = "",
) -> None:
    handle = _client(runtime).get_workflow_handle(f"case-{case_id}")
    await handle.signal(
        "close_false_positive",
        CloseSignal(actor_id=str(actor_id), actor_email=actor_email, reason=reason),
    )


async def case_status(runtime: Runtime, case_id: str) -> dict:
    handle = _client(runtime).get_workflow_handle(f"case-{case_id}")
    try:
        return await handle.query(CaseWorkflow.status)
    except Exception as exc:
        return {"error": str(exc)}


async def start_repository_scan(runtime: Runtime, tenant_id: str, repository_id: str, ref: str) -> str:
    client = _client(runtime)
    workflow_id = f"scan-{repository_id}-{time.time_ns()}"
    await client.start_workflow(
        RepositoryScanWorkflow.run,
        RepositoryScanInput(tenant_id=str(tenant_id), repository_id=str(repository_id), ref=ref),
        id=workflow_id,
        task_queue=runtime.settings.temporal_scan_task_queue,
        execution_timeout=timedelta(hours=3),
    )
    return workflow_id
