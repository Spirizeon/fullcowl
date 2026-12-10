"""tenant row level security

Revision ID: 0002_rls
Revises: 0001_initial
Create Date: 2026-12-10
"""
from __future__ import annotations

from alembic import op

revision = "0002_rls"
down_revision = "0001_initial"
branch_labels = None
depends_on = None

TENANT_TABLES = [
    "users",
    "api_tokens",
    "github_installations",
    "repositories",
    "findings",
    "cases",
    "runs",
    "approvals",
    "artifacts",
    "audit_events",
]


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
        ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenants_isolation ON tenants
            USING (
                id = nullif(current_setting('app.tenant_id', true), '')::uuid
                OR current_setting('app.system', true) = 'on'
            )
            WITH CHECK (
                id = nullif(current_setting('app.tenant_id', true), '')::uuid
                OR current_setting('app.system', true) = 'on'
            );
        """
    )
    for table in TENANT_TABLES:
        op.execute(
            f"""
            ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE {table} FORCE ROW LEVEL SECURITY;
            CREATE POLICY {table}_isolation ON {table}
                USING (
                    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
                    OR current_setting('app.system', true) = 'on'
                )
                WITH CHECK (
                    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
                    OR current_setting('app.system', true) = 'on'
                );
            """
        )


def downgrade() -> None:
    for table in TENANT_TABLES:
        op.execute(f"DROP POLICY IF EXISTS {table}_isolation ON {table};")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;")
    op.execute("DROP POLICY IF EXISTS tenants_isolation ON tenants;")
    op.execute("ALTER TABLE tenants DISABLE ROW LEVEL SECURITY;")
