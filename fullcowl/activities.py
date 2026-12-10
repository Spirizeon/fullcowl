"""Temporal activity wrappers around the case services.

Activities are the only place that touches the database, scanners, Docker,
GitHub, or OPA. Keeping them thin makes the workflow deterministic and easy to
replay.
"""
from __future__ import annotations

from temporalio import activity
from temporalio.exceptions import ApplicationError

from . import services
from .domain import (
    CaseWorkflowInput,
    DecisionInput,
    MarkCaseInput,
    RepositoryScanInput,
)
from .runtime import get_runtime


async def _call(function, *args):
    try:
        return await function(get_runtime(), *args)
    except services.PermanentCaseError as exc:
        raise ApplicationError(exc.reason, non_retryable=True) from exc


@activity.defn
async def triage_case(input: CaseWorkflowInput) -> dict:
    return await _call(services.triage, input.tenant_id, input.case_id)


@activity.defn
async def prove_case(input: CaseWorkflowInput) -> dict:
    return await _call(services.prove, input.tenant_id, input.case_id)


@activity.defn
async def create_patch(input: CaseWorkflowInput) -> dict:
    return await _call(services.create_patch, input.tenant_id, input.case_id)


@activity.defn
async def verify_patch(input: CaseWorkflowInput) -> dict:
    return await _call(services.verify, input.tenant_id, input.case_id)


@activity.defn
async def approve_case(input: DecisionInput) -> dict:
    return await _call(
        services.approve,
        input.tenant_id,
        input.case_id,
        input.actor_id,
        input.actor_email,
        input.reason,
    )


@activity.defn
async def reject_case(input: DecisionInput) -> dict:
    return await _call(
        services.reject,
        input.tenant_id,
        input.case_id,
        input.actor_id,
        input.actor_email,
        input.reason,
    )


@activity.defn
async def close_case(input: DecisionInput) -> dict:
    return await _call(
        services.close_false_positive,
        input.tenant_id,
        input.case_id,
        input.actor_id,
        input.actor_email,
        input.reason,
    )


@activity.defn
async def merge_case(input: CaseWorkflowInput) -> dict:
    return await _call(services.merge, input.tenant_id, input.case_id)


@activity.defn
async def attest_case(input: CaseWorkflowInput) -> dict:
    return await _call(services.attest, input.tenant_id, input.case_id)


@activity.defn
async def mark_case(input: MarkCaseInput) -> dict:
    return await _call(services.mark_case, input.tenant_id, input.case_id, input.state, input.reason)


@activity.defn
async def scan_repository_case(input: RepositoryScanInput) -> dict:
    return await _call(services.scan_repository, input.tenant_id, input.repository_id, input.ref)
