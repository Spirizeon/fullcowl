"""Durable case orchestration.

The workflow owns the state machine. Every side effect is an activity; the
workflow itself only makes deterministic decisions. A case waits here for a
human approval signal before merge and attestation.
"""
from __future__ import annotations

import asyncio
from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ActivityError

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
from .domain import (
    ApprovalSignal,
    CaseState,
    CaseWorkflowInput,
    CloseSignal,
    DecisionInput,
    MarkCaseInput,
    RejectionSignal,
    RepositoryScanInput,
    TERMINAL_STATES,
)

CASE_ACTIVITY_TIMEOUT = timedelta(minutes=45)
CASE_RETRY = RetryPolicy(
    initial_interval=timedelta(seconds=5),
    backoff_coefficient=2.0,
    maximum_interval=timedelta(minutes=5),
    maximum_attempts=2,
)


def _terminal(state: str) -> bool:
    try:
        return CaseState(state) in TERMINAL_STATES
    except ValueError:
        return False


@workflow.defn
class CaseWorkflow:
    def __init__(self) -> None:
        self._state = CaseState.RECEIVED.value
        self._decision: str | None = None
        self._actor_id = ""
        self._actor_email = ""
        self._reason = ""
        self._close_requested = False

    # ------------------------------------------------------------- signals
    @workflow.signal
    async def approve(self, signal: ApprovalSignal) -> None:
        self._decision = "approve"
        self._actor_id = signal.actor_id
        self._actor_email = signal.actor_email
        self._reason = signal.reason

    @workflow.signal
    async def reject(self, signal: RejectionSignal) -> None:
        self._decision = "reject"
        self._actor_id = signal.actor_id
        self._actor_email = signal.actor_email
        self._reason = signal.reason

    @workflow.signal
    async def close_false_positive(self, signal: CloseSignal) -> None:
        self._close_requested = True
        self._decision = "close_false_positive"
        self._actor_id = signal.actor_id
        self._actor_email = signal.actor_email
        self._reason = signal.reason

    @workflow.query
    def status(self) -> dict:
        return {
            "state": self._state,
            "decision": self._decision,
            "reason": self._reason,
        }

    # ---------------------------------------------------------------- run
    @workflow.run
    async def run(self, input: CaseWorkflowInput) -> dict:
        workflow.logger.info("case workflow started", extra={"case_id": input.case_id})
        for station, activity_fn in (
            ("triage", triage_case),
            ("prove", prove_case),
            ("patch", create_patch),
            ("verify", verify_patch),
        ):
            try:
                result = await workflow.execute_activity(
                    activity_fn,
                    input,
                    start_to_close_timeout=CASE_ACTIVITY_TIMEOUT,
                    schedule_to_close_timeout=timedelta(hours=2),
                    retry_policy=CASE_RETRY,
                )
            except ActivityError as exc:
                await self._escalate(input, f"{station} activity failed: {exc}")
                return self._summary(error=str(exc))
            self._state = str(result.get("state", self._state))
            workflow.logger.info(
                "station complete",
                extra={"case_id": input.case_id, "station": station, "state": self._state},
            )
            if self._close_requested and self._state in {
                CaseState.UNPROVEN.value,
                CaseState.NEEDS_HUMAN.value,
                CaseState.NEEDS_REWORK.value,
                CaseState.READY.value,
            }:
                return await self._close(input)
            if _terminal(self._state):
                return self._summary(case=result)

        if self._state != CaseState.READY.value:
            return self._summary()

        try:
            await workflow.wait_condition(
                lambda: self._decision is not None,
                timeout=timedelta(days=input.approval_timeout_days),
            )
        except asyncio.TimeoutError:
            await self._escalate(input, "approval timed out")
            return self._summary()

        if self._close_requested:
            return await self._close(input)

        if self._decision == "reject":
            result = await self._decision_activity(input, reject_case)
            self._state = str(result.get("state", CaseState.REJECTED.value))
            return self._summary(case=result)

        if self._decision == "approve":
            result = await self._decision_activity(input, approve_case)
            self._state = str(result.get("state", self._state))
            if self._state != CaseState.APPROVED.value:
                return self._summary(case=result)
            for station, activity_fn in (("merge", merge_case), ("attest", attest_case)):
                try:
                    result = await workflow.execute_activity(
                        activity_fn,
                        input,
                        start_to_close_timeout=timedelta(minutes=30),
                        schedule_to_close_timeout=timedelta(hours=2),
                        retry_policy=CASE_RETRY,
                    )
                except ActivityError as exc:
                    await self._escalate(input, f"{station} activity failed: {exc}")
                    return self._summary(error=str(exc))
                self._state = str(result.get("state", self._state))
                if self._state == CaseState.NEEDS_HUMAN.value:
                    return self._summary(case=result)
            return self._summary(case=result)

        return self._summary()

    # ------------------------------------------------------------ helpers
    async def _decision_activity(self, input: CaseWorkflowInput, activity_fn) -> dict:
        decision = DecisionInput(
            tenant_id=input.tenant_id,
            case_id=input.case_id,
            actor_id=self._actor_id,
            actor_email=self._actor_email,
            reason=self._reason,
        )
        try:
            return await workflow.execute_activity(
                activity_fn,
                decision,
                start_to_close_timeout=timedelta(minutes=5),
                retry_policy=RetryPolicy(maximum_attempts=2),
            )
        except ActivityError as exc:
            await self._escalate(input, f"decision activity failed: {exc}")
            return {"state": CaseState.NEEDS_HUMAN.value}

    async def _close(self, input: CaseWorkflowInput) -> dict:
        decision = DecisionInput(
            tenant_id=input.tenant_id,
            case_id=input.case_id,
            actor_id=self._actor_id,
            actor_email=self._actor_email,
            reason=self._reason,
        )
        try:
            result = await workflow.execute_activity(
                close_case,
                decision,
                start_to_close_timeout=timedelta(minutes=5),
                retry_policy=RetryPolicy(maximum_attempts=2),
            )
            self._state = str(result.get("state", CaseState.CLOSED_FALSE_POSITIVE.value))
            return self._summary(case=result)
        except ActivityError as exc:
            await self._escalate(input, f"close activity failed: {exc}")
            return self._summary(error=str(exc))

    async def _escalate(self, input: CaseWorkflowInput, reason: str) -> None:
        self._state = CaseState.NEEDS_HUMAN.value
        try:
            await workflow.execute_activity(
                mark_case,
                MarkCaseInput(
                    tenant_id=input.tenant_id,
                    case_id=input.case_id,
                    state=CaseState.NEEDS_HUMAN.value,
                    reason=reason[:2000],
                ),
                start_to_close_timeout=timedelta(minutes=2),
                retry_policy=RetryPolicy(maximum_attempts=3),
            )
        except ActivityError:
            workflow.logger.error("could not mark case NEEDS_HUMAN", extra={"case_id": input.case_id})

    def _summary(self, *, case: dict | None = None, error: str | None = None) -> dict:
        return {
            "case_id": case.get("id") if case else None,
            "state": self._state,
            "decision": self._decision,
            "reason": self._reason,
            "error": error,
        }


@workflow.defn
class RepositoryScanWorkflow:
    """Scan a repository; the scan activity starts one case per new finding."""

    @workflow.run
    async def run(self, input: RepositoryScanInput) -> dict:
        return await workflow.execute_activity(
            scan_repository_case,
            input,
            start_to_close_timeout=timedelta(hours=1),
            schedule_to_close_timeout=timedelta(hours=3),
            retry_policy=CASE_RETRY,
        )
