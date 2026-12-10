"""Postgres repository layer.

All application queries go through this module so tenant scoping and audit
events are not reinvented in routes or activities.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable
from uuid import UUID

from psycopg import AsyncConnection, sql
from psycopg.types.json import Jsonb

from .db import Database

JSON_COLUMNS = {"baseline", "repro", "fix", "verification", "policy"}
CASE_MUTABLE_COLUMNS = {
    "state",
    "tier",
    "title",
    "reason",
    "repro",
    "fix",
    "baseline",
    "verification",
    "policy",
    "patch_sha",
    "patch_path",
    "pr_number",
    "pr_url",
    "merge_commit",
    "attestation_uri",
    "attestation_digest",
    "approval_id",
}


def _json(value: Any) -> Any:
    if isinstance(value, (dict, list)):
        return Jsonb(value)
    return value


def _row(cur: Any) -> dict[str, Any] | None:
    return cur.fetchone()


class Store:
    def __init__(self, db: Database) -> None:
        self.db = db

    # ------------------------------------------------------------- tenants
    async def create_tenant(self, slug: str, name: str) -> dict[str, Any]:
        async with self.db.system_transaction() as conn:
            cur = await conn.execute(
                """
                INSERT INTO tenants (slug, name)
                VALUES (%s, %s)
                ON CONFLICT (slug) DO UPDATE SET name = EXCLUDED.name
                RETURNING *
                """,
                (slug, name),
            )
            return await cur.fetchone()

    async def get_tenant_by_slug(self, slug: str) -> dict[str, Any] | None:
        async with self.db.system_transaction() as conn:
            cur = await conn.execute("SELECT * FROM tenants WHERE slug = %s", (slug,))
            return await cur.fetchone()

    async def get_tenant(self, tenant_id: UUID | str) -> dict[str, Any] | None:
        async with self.db.system_transaction() as conn:
            cur = await conn.execute("SELECT * FROM tenants WHERE id = %s", (tenant_id,))
            return await cur.fetchone()

    # --------------------------------------------------------------- users
    async def upsert_user(
        self,
        tenant_id: UUID | str,
        subject: str,
        email: str,
        name: str | None = None,
        role: str = "developer",
    ) -> dict[str, Any]:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                """
                INSERT INTO users (tenant_id, subject, email, name, role)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (tenant_id, subject)
                DO UPDATE SET email = EXCLUDED.email, name = EXCLUDED.name
                RETURNING *
                """,
                (tenant_id, subject, email, name, role),
            )
            return await cur.fetchone()

    async def get_user_by_subject(self, tenant_id: UUID | str, subject: str) -> dict[str, Any] | None:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                "SELECT * FROM users WHERE tenant_id = %s AND subject = %s",
                (tenant_id, subject),
            )
            return await cur.fetchone()

    async def get_user(self, tenant_id: UUID | str, user_id: UUID | str) -> dict[str, Any] | None:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                "SELECT * FROM users WHERE tenant_id = %s AND id = %s",
                (tenant_id, user_id),
            )
            return await cur.fetchone()

    async def set_user_role(
        self, tenant_id: UUID | str, email: str, role: str
    ) -> dict[str, Any] | None:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                """
                UPDATE users SET role = %s
                WHERE tenant_id = %s AND lower(email) = lower(%s)
                RETURNING *
                """,
                (role, tenant_id, email),
            )
            return await cur.fetchone()

    # ---------------------------------------------------------- api tokens
    async def create_api_token(
        self,
        tenant_id: UUID | str,
        name: str,
        token_hash: str,
        scopes: Iterable[str],
        created_by: UUID | str | None = None,
    ) -> dict[str, Any]:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                """
                INSERT INTO api_tokens (tenant_id, name, token_hash, scopes, created_by)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING id, tenant_id, name, scopes, created_at, last_used_at, revoked_at
                """,
                (tenant_id, name, token_hash, list(scopes), created_by),
            )
            return await cur.fetchone()

    async def list_api_tokens(self, tenant_id: UUID | str) -> list[dict[str, Any]]:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                """
                SELECT id, tenant_id, name, scopes, created_by, created_at,
                       last_used_at, revoked_at
                FROM api_tokens
                WHERE tenant_id = %s
                ORDER BY created_at DESC
                """,
                (tenant_id,),
            )
            return list(await cur.fetchall())

    async def revoke_api_token(self, tenant_id: UUID | str, token_id: UUID | str) -> dict[str, Any] | None:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                """
                UPDATE api_tokens
                SET revoked_at = COALESCE(revoked_at, now())
                WHERE tenant_id = %s AND id = %s
                RETURNING id, tenant_id, name, scopes, created_by, created_at,
                          last_used_at, revoked_at
                """,
                (tenant_id, token_id),
            )
            return await cur.fetchone()

    async def get_api_token(self, token_hash: str) -> dict[str, Any] | None:
        async with self.db.system_transaction() as conn:
            cur = await conn.execute(
                """
                SELECT * FROM api_tokens
                WHERE token_hash = %s AND revoked_at IS NULL
                """,
                (token_hash,),
            )
            row = await cur.fetchone()
            if row:
                await conn.execute(
                    "UPDATE api_tokens SET last_used_at = now() WHERE id = %s",
                    (row["id"],),
                )
            return row

    # --------------------------------------------------- github installations
    async def upsert_installation(
        self,
        tenant_id: UUID | str,
        installation_id: int,
        account_login: str,
    ) -> dict[str, Any]:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                """
                INSERT INTO github_installations (installation_id, tenant_id, account_login)
                VALUES (%s, %s, %s)
                ON CONFLICT (installation_id)
                DO UPDATE SET tenant_id = EXCLUDED.tenant_id, account_login = EXCLUDED.account_login
                RETURNING *
                """,
                (installation_id, tenant_id, account_login),
            )
            return await cur.fetchone()

    async def get_installation_tenant(self, installation_id: int) -> str | None:
        async with self.db.system_transaction() as conn:
            cur = await conn.execute(
                "SELECT tenant_id FROM github_installations WHERE installation_id = %s",
                (installation_id,),
            )
            row = await cur.fetchone()
            return str(row["tenant_id"]) if row else None

    # --------------------------------------------------------- repositories
    async def upsert_repository(
        self,
        tenant_id: UUID | str,
        *,
        owner: str,
        name: str,
        installation_id: int | None = None,
        default_branch: str = "main",
        clone_url: str | None = None,
        enabled: bool = True,
        scanner_config: dict[str, Any] | None = None,
        sandbox_image: str | None = None,
        test_command: list[str] | None = None,
    ) -> dict[str, Any]:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                """
                INSERT INTO repositories (
                    tenant_id, provider, owner, name, installation_id,
                    default_branch, clone_url, enabled, scanner_config,
                    sandbox_image, test_command
                )
                VALUES (%s, 'github', %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (tenant_id, owner, name)
                DO UPDATE SET
                    installation_id = COALESCE(EXCLUDED.installation_id, repositories.installation_id),
                    default_branch = EXCLUDED.default_branch,
                    clone_url = COALESCE(EXCLUDED.clone_url, repositories.clone_url),
                    enabled = EXCLUDED.enabled,
                    scanner_config = EXCLUDED.scanner_config,
                    sandbox_image = EXCLUDED.sandbox_image,
                    test_command = EXCLUDED.test_command
                RETURNING *
                """,
                (
                    tenant_id,
                    owner,
                    name,
                    installation_id,
                    default_branch,
                    clone_url or f"https://github.com/{owner}/{name}.git",
                    enabled,
                    Jsonb(scanner_config or {}),
                    sandbox_image,
                    test_command,
                ),
            )
            return await cur.fetchone()

    async def list_repositories(self, tenant_id: UUID | str) -> list[dict[str, Any]]:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                "SELECT * FROM repositories WHERE tenant_id = %s ORDER BY owner, name",
                (tenant_id,),
            )
            return list(await cur.fetchall())

    async def get_repository(self, tenant_id: UUID | str, repository_id: UUID | str) -> dict[str, Any] | None:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                "SELECT * FROM repositories WHERE tenant_id = %s AND id = %s",
                (tenant_id, repository_id),
            )
            return await cur.fetchone()

    async def get_repository_by_name(
        self, tenant_id: UUID | str, owner: str, name: str
    ) -> dict[str, Any] | None:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                "SELECT * FROM repositories WHERE tenant_id = %s AND owner = %s AND name = %s",
                (tenant_id, owner, name),
            )
            return await cur.fetchone()

    async def get_case_by_pull_request(
        self, tenant_id: UUID | str, repository_id: UUID | str, number: int
    ) -> dict[str, Any] | None:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                """
                SELECT * FROM cases
                WHERE tenant_id = %s AND repository_id = %s AND pr_number = %s
                ORDER BY created_at DESC LIMIT 1
                """,
                (tenant_id, repository_id, number),
            )
            return await cur.fetchone()

    # ------------------------------------------------------------- findings
    async def upsert_finding(
        self,
        tenant_id: UUID | str,
        repository_id: UUID | str,
        *,
        scanner: str,
        rule_id: str,
        severity: str,
        title: str,
        description: str,
        path: str,
        start_line: int,
        end_line: int,
        fingerprint: str,
        raw: dict[str, Any],
    ) -> dict[str, Any]:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                """
                INSERT INTO findings (
                    tenant_id, repository_id, scanner, rule_id, severity, title,
                    description, path, start_line, end_line, fingerprint, sarif,
                    status, first_seen_at, last_seen_at
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'open', now(), now())
                ON CONFLICT (tenant_id, repository_id, fingerprint)
                DO UPDATE SET
                    severity = EXCLUDED.severity,
                    title = EXCLUDED.title,
                    description = EXCLUDED.description,
                    path = EXCLUDED.path,
                    start_line = EXCLUDED.start_line,
                    end_line = EXCLUDED.end_line,
                    sarif = EXCLUDED.sarif,
                    last_seen_at = now()
                RETURNING *
                """,
                (
                    tenant_id,
                    repository_id,
                    scanner,
                    rule_id,
                    severity,
                    title,
                    description,
                    path,
                    start_line,
                    end_line,
                    fingerprint,
                    Jsonb(raw),
                ),
            )
            return await cur.fetchone()

    async def get_finding(self, tenant_id: UUID | str, finding_id: UUID | str) -> dict[str, Any] | None:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                "SELECT * FROM findings WHERE tenant_id = %s AND id = %s",
                (tenant_id, finding_id),
            )
            return await cur.fetchone()

    async def list_findings(
        self,
        tenant_id: UUID | str,
        repository_id: UUID | str,
        *,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        async with self.db.transaction(tenant_id) as conn:
            query = "SELECT * FROM findings WHERE tenant_id = %s AND repository_id = %s"
            params: list[Any] = [tenant_id, repository_id]
            if status:
                query += " AND status = %s"
                params.append(status)
            query += " ORDER BY severity DESC, path, start_line"
            cur = await conn.execute(query, params)
            return list(await cur.fetchall())

    # ---------------------------------------------------------------- cases
    async def create_case_for_finding(
        self,
        tenant_id: UUID | str,
        repository_id: UUID | str,
        finding_id: UUID | str,
        *,
        title: str,
        tier: str = "T2",
        repro: dict[str, Any] | None = None,
        fix: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], bool]:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                """
                INSERT INTO cases (
                    tenant_id, repository_id, finding_id, state, tier, title, repro, fix
                )
                VALUES (%s, %s, %s, 'RECEIVED', %s, %s, %s, %s)
                ON CONFLICT (finding_id) DO NOTHING
                RETURNING *
                """,
                (
                    tenant_id,
                    repository_id,
                    finding_id,
                    tier,
                    title,
                    Jsonb(repro or {}),
                    Jsonb(fix or {}),
                ),
            )
            created = await cur.fetchone()
            if created:
                return created, True
            cur = await conn.execute(
                "SELECT * FROM cases WHERE tenant_id = %s AND finding_id = %s",
                (tenant_id, finding_id),
            )
            return await cur.fetchone(), False

    async def get_case(self, tenant_id: UUID | str, case_id: UUID | str) -> dict[str, Any] | None:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                "SELECT * FROM cases WHERE tenant_id = %s AND id = %s",
                (tenant_id, case_id),
            )
            return await cur.fetchone()

    async def get_case_by_finding(self, tenant_id: UUID | str, finding_id: UUID | str) -> dict[str, Any] | None:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                "SELECT * FROM cases WHERE tenant_id = %s AND finding_id = %s",
                (tenant_id, finding_id),
            )
            return await cur.fetchone()

    async def list_cases(
        self,
        tenant_id: UUID | str,
        *,
        state: str | None = None,
        repository_id: UUID | str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        async with self.db.transaction(tenant_id) as conn:
            query = "SELECT * FROM cases WHERE tenant_id = %s"
            params: list[Any] = [tenant_id]
            if state:
                query += " AND state = %s"
                params.append(state)
            if repository_id:
                query += " AND repository_id = %s"
                params.append(repository_id)
            query += " ORDER BY updated_at DESC LIMIT %s OFFSET %s"
            params.extend([limit, offset])
            cur = await conn.execute(query, params)
            return list(await cur.fetchall())

    async def set_case_state(
        self,
        tenant_id: UUID | str,
        case_id: UUID | str,
        state: str,
        **fields: Any,
    ) -> dict[str, Any]:
        invalid = set(fields) - CASE_MUTABLE_COLUMNS
        if invalid:
            raise ValueError(f"cannot mutate case columns: {sorted(invalid)}")
        assignments = [sql.SQL("state = %s"), sql.SQL("updated_at = now()"), sql.SQL("version = version + 1")]
        values: list[Any] = [state]
        for key, value in fields.items():
            assignments.append(sql.SQL("{} = %s").format(sql.Identifier(key)))
            values.append(_json(value) if key in JSON_COLUMNS else value)
        values.append(case_id)
        values.append(tenant_id)
        async with self.db.transaction(tenant_id) as conn:
            query = sql.SQL("UPDATE cases SET {} WHERE id = %s AND tenant_id = %s RETURNING *").format(
                sql.SQL(", ").join(assignments)
            )
            cur = await conn.execute(query, values)
            row = await cur.fetchone()
            if row:
                await conn.execute(
                    """
                    INSERT INTO audit_events (tenant_id, case_id, type, payload)
                    VALUES (%s, %s, %s, %s)
                    """,
                    (tenant_id, case_id, f"state:{state}", Jsonb({"reason": fields.get("reason")})),
                )
            return row

    async def get_case_detail(self, tenant_id: UUID | str, case_id: UUID | str) -> dict[str, Any] | None:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                "SELECT * FROM cases WHERE tenant_id = %s AND id = %s",
                (tenant_id, case_id),
            )
            case = await cur.fetchone()
            if not case:
                return None
            cur = await conn.execute("SELECT * FROM findings WHERE id = %s", (case["finding_id"],))
            finding = await cur.fetchone()
            cur = await conn.execute("SELECT * FROM repositories WHERE id = %s", (case["repository_id"],))
            repository = await cur.fetchone()
            cur = await conn.execute(
                "SELECT * FROM runs WHERE case_id = %s ORDER BY started_at DESC, id DESC LIMIT 200",
                (case_id,),
            )
            runs = list(await cur.fetchall())
            cur = await conn.execute(
                "SELECT * FROM audit_events WHERE case_id = %s ORDER BY created_at ASC, id ASC LIMIT 500",
                (case_id,),
            )
            events = list(await cur.fetchall())
            cur = await conn.execute(
                "SELECT * FROM approvals WHERE case_id = %s ORDER BY created_at ASC",
                (case_id,),
            )
            approvals = list(await cur.fetchall())
            cur = await conn.execute(
                "SELECT * FROM artifacts WHERE case_id = %s ORDER BY created_at ASC",
                (case_id,),
            )
            artifacts = list(await cur.fetchall())
            return {
                "case": case,
                "finding": finding,
                "repository": repository,
                "runs": runs,
                "events": events,
                "approvals": approvals,
                "artifacts": artifacts,
            }

    async def dashboard_counts(self, tenant_id: UUID | str) -> dict[str, int]:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                "SELECT state, COUNT(*)::int AS count FROM cases WHERE tenant_id = %s GROUP BY state",
                (tenant_id,),
            )
            return {row["state"]: row["count"] for row in await cur.fetchall()}

    # ----------------------------------------------------------------- runs
    async def start_run(
        self,
        tenant_id: UUID | str,
        case_id: UUID | str,
        station: str,
        *,
        attempt: int = 1,
    ) -> dict[str, Any]:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                """
                INSERT INTO runs (tenant_id, case_id, station, attempt, status, started_at)
                VALUES (%s, %s, %s, %s, 'running', now())
                RETURNING *
                """,
                (tenant_id, case_id, station, attempt),
            )
            return await cur.fetchone()

    async def finish_run(
        self,
        tenant_id: UUID | str,
        run_id: int,
        *,
        status: str,
        detail: str = "",
        log_uri: str | None = None,
    ) -> None:
        async with self.db.transaction(tenant_id) as conn:
            await conn.execute(
                """
                UPDATE runs
                SET status = %s, detail = %s, log_uri = %s, ended_at = now()
                WHERE id = %s AND tenant_id = %s
                """,
                (status, detail, log_uri, run_id, tenant_id),
            )

    # --------------------------------------------------------------- events
    async def add_event(
        self,
        tenant_id: UUID | str,
        *,
        case_id: UUID | str | None,
        event_type: str,
        payload: dict[str, Any] | None = None,
        actor: str | None = None,
    ) -> None:
        async with self.db.transaction(tenant_id) as conn:
            await conn.execute(
                """
                INSERT INTO audit_events (tenant_id, case_id, actor, type, payload)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (tenant_id, case_id, actor, event_type, Jsonb(payload or {})),
            )

    # ------------------------------------------------------------ approvals
    async def record_approval(
        self,
        tenant_id: UUID | str,
        case_id: UUID | str,
        *,
        actor_id: UUID | str | None,
        actor_email: str,
        decision: str,
        reason: str,
        policy_decision: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                """
                INSERT INTO approvals (
                    tenant_id, case_id, actor_id, actor_email, decision, reason, policy_decision
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                RETURNING *
                """,
                (
                    tenant_id,
                    case_id,
                    actor_id,
                    actor_email,
                    decision,
                    reason,
                    Jsonb(policy_decision or {}),
                ),
            )
            row = await cur.fetchone()
            await conn.execute(
                "UPDATE cases SET approval_id = %s, updated_at = now() WHERE id = %s AND tenant_id = %s",
                (row["id"], case_id, tenant_id),
            )
            return row

    # ------------------------------------------------------------- artifacts
    async def add_artifact(
        self,
        tenant_id: UUID | str,
        *,
        case_id: UUID | str | None,
        kind: str,
        uri: str,
        digest: str,
        size_bytes: int,
        content_type: str,
    ) -> dict[str, Any]:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                """
                INSERT INTO artifacts (tenant_id, case_id, kind, uri, digest, size_bytes, content_type)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                RETURNING *
                """,
                (tenant_id, case_id, kind, uri, digest, size_bytes, content_type),
            )
            return await cur.fetchone()

    async def list_artifacts(self, tenant_id: UUID | str, case_id: UUID | str) -> list[dict[str, Any]]:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                "SELECT * FROM artifacts WHERE tenant_id = %s AND case_id = %s ORDER BY created_at",
                (tenant_id, case_id),
            )
            return list(await cur.fetchall())

    async def get_artifact(self, tenant_id: UUID | str, artifact_id: UUID | str) -> dict[str, Any] | None:
        async with self.db.transaction(tenant_id) as conn:
            cur = await conn.execute(
                "SELECT * FROM artifacts WHERE tenant_id = %s AND id = %s",
                (tenant_id, artifact_id),
            )
            return await cur.fetchone()
