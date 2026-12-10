"""initial schema

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-10
"""
from __future__ import annotations

from alembic import op

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE EXTENSION IF NOT EXISTS pgcrypto;

        CREATE TABLE IF NOT EXISTS tenants (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            slug text NOT NULL UNIQUE,
            name text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now()
        );

        CREATE TABLE IF NOT EXISTS users (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            subject text NOT NULL,
            email text NOT NULL,
            name text,
            role text NOT NULL DEFAULT 'developer'
                CHECK (role IN ('admin', 'security_engineer', 'developer', 'auditor')),
            created_at timestamptz NOT NULL DEFAULT now(),
            UNIQUE (tenant_id, subject)
        );

        CREATE TABLE IF NOT EXISTS api_tokens (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            name text NOT NULL,
            token_hash text NOT NULL UNIQUE,
            scopes text[] NOT NULL DEFAULT '{}',
            created_by uuid REFERENCES users(id) ON DELETE SET NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            last_used_at timestamptz,
            revoked_at timestamptz
        );

        CREATE TABLE IF NOT EXISTS github_installations (
            installation_id bigint PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            account_login text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now()
        );

        CREATE TABLE IF NOT EXISTS repositories (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            provider text NOT NULL DEFAULT 'github',
            installation_id bigint REFERENCES github_installations(installation_id) ON DELETE SET NULL,
            owner text NOT NULL,
            name text NOT NULL,
            default_branch text NOT NULL DEFAULT 'main',
            clone_url text NOT NULL,
            enabled boolean NOT NULL DEFAULT true,
            scanner_config jsonb NOT NULL DEFAULT '{}'::jsonb,
            sandbox_image text,
            test_command text[],
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            UNIQUE (tenant_id, owner, name)
        );

        CREATE TABLE IF NOT EXISTS findings (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            repository_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
            scanner text NOT NULL,
            rule_id text NOT NULL,
            severity text NOT NULL DEFAULT 'medium',
            title text NOT NULL,
            description text NOT NULL DEFAULT '',
            path text NOT NULL DEFAULT '',
            start_line integer NOT NULL DEFAULT 0,
            end_line integer NOT NULL DEFAULT 0,
            fingerprint text NOT NULL,
            sarif jsonb NOT NULL DEFAULT '{}'::jsonb,
            status text NOT NULL DEFAULT 'open'
                CHECK (status IN ('open', 'patched', 'closed', 'ignored')),
            first_seen_at timestamptz NOT NULL DEFAULT now(),
            last_seen_at timestamptz NOT NULL DEFAULT now(),
            UNIQUE (tenant_id, repository_id, fingerprint)
        );

        CREATE TABLE IF NOT EXISTS cases (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            repository_id uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
            finding_id uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
            state text NOT NULL DEFAULT 'RECEIVED'
                CHECK (state IN (
                    'RECEIVED', 'TRIAGED', 'PROVING', 'PROVEN', 'PATCHING',
                    'VERIFYING', 'READY', 'APPROVED', 'MERGING', 'MERGED',
                    'ATTESTING', 'ATTESTED', 'NEEDS_HUMAN', 'NEEDS_REWORK',
                    'UNPROVEN', 'REJECTED', 'CLOSED_FALSE_POSITIVE', 'FAILED'
                )),
            tier text NOT NULL DEFAULT 'T2',
            title text NOT NULL,
            reason text NOT NULL DEFAULT '',
            repro jsonb NOT NULL DEFAULT '{}'::jsonb,
            fix jsonb NOT NULL DEFAULT '{}'::jsonb,
            baseline jsonb NOT NULL DEFAULT '{}'::jsonb,
            verification jsonb,
            policy jsonb NOT NULL DEFAULT '{}'::jsonb,
            patch_sha text,
            patch_path text,
            pr_number integer,
            pr_url text,
            merge_commit text,
            attestation_uri text,
            attestation_digest text,
            approval_id uuid,
            version integer NOT NULL DEFAULT 1,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            UNIQUE (finding_id)
        );

        CREATE TABLE IF NOT EXISTS runs (
            id bigserial PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            case_id uuid NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            station text NOT NULL,
            attempt integer NOT NULL DEFAULT 1,
            status text NOT NULL DEFAULT 'running',
            detail text NOT NULL DEFAULT '',
            log_uri text,
            started_at timestamptz NOT NULL DEFAULT now(),
            ended_at timestamptz
        );

        CREATE TABLE IF NOT EXISTS approvals (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            case_id uuid NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            actor_id uuid REFERENCES users(id) ON DELETE SET NULL,
            actor_email text NOT NULL,
            decision text NOT NULL CHECK (decision IN ('approve', 'reject', 'close_false_positive')),
            reason text NOT NULL DEFAULT '',
            policy_decision jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now()
        );

        CREATE TABLE IF NOT EXISTS artifacts (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            case_id uuid REFERENCES cases(id) ON DELETE CASCADE,
            kind text NOT NULL,
            uri text NOT NULL,
            digest text NOT NULL,
            size_bytes bigint NOT NULL DEFAULT 0,
            content_type text NOT NULL DEFAULT 'application/octet-stream',
            created_at timestamptz NOT NULL DEFAULT now()
        );

        CREATE TABLE IF NOT EXISTS audit_events (
            id bigserial PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            case_id uuid REFERENCES cases(id) ON DELETE CASCADE,
            actor text,
            type text NOT NULL,
            payload jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now()
        );

        CREATE INDEX IF NOT EXISTS cases_tenant_state_idx ON cases (tenant_id, state, updated_at DESC);
        CREATE INDEX IF NOT EXISTS cases_repository_idx ON cases (tenant_id, repository_id);
        CREATE INDEX IF NOT EXISTS findings_repository_idx ON findings (tenant_id, repository_id, status);
        CREATE INDEX IF NOT EXISTS runs_case_idx ON runs (tenant_id, case_id, started_at DESC);
        CREATE INDEX IF NOT EXISTS audit_events_case_idx ON audit_events (tenant_id, case_id, created_at);
        CREATE INDEX IF NOT EXISTS artifacts_case_idx ON artifacts (tenant_id, case_id, created_at);
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TABLE IF EXISTS audit_events;
        DROP TABLE IF EXISTS artifacts;
        DROP TABLE IF EXISTS approvals;
        DROP TABLE IF EXISTS runs;
        DROP TABLE IF EXISTS cases;
        DROP TABLE IF EXISTS findings;
        DROP TABLE IF EXISTS repositories;
        DROP TABLE IF EXISTS github_installations;
        DROP TABLE IF EXISTS api_tokens;
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS tenants;
        """
    )
