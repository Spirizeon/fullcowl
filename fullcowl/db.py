"""Async Postgres access with tenant-local RLS context."""
from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncIterator
from uuid import UUID

from psycopg import AsyncConnection
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool


class Database:
    def __init__(self, dsn: str, *, min_size: int = 1, max_size: int = 10) -> None:
        self._pool = AsyncConnectionPool(
            conninfo=dsn,
            min_size=min_size,
            max_size=max_size,
            open=False,
            kwargs={"row_factory": dict_row},
        )

    async def open(self) -> None:
        await self._pool.open(wait=True)

    async def close(self) -> None:
        await self._pool.close()

    @asynccontextmanager
    async def transaction(self, tenant_id: UUID | str | None = None) -> AsyncIterator[AsyncConnection]:
        """Open a transaction and bind the tenant for RLS.

        The setting uses `is_local = true`, so it is discarded at commit. This
        makes it impossible for a pooled connection to leak tenant context into
        the next request.
        """
        async with self._pool.connection() as conn:
            async with conn.transaction():
                if tenant_id is not None:
                    await conn.execute(
                        "SELECT set_config('app.tenant_id', %s, true)",
                        (str(tenant_id),),
                    )
                yield conn

    @asynccontextmanager
    async def system_transaction(self) -> AsyncIterator[AsyncConnection]:
        """Cross-tenant transaction for bootstrap and webhook routing.

        RLS policies explicitly allow `app.system = 'on'` in addition to a
        matching tenant. The setting is local to this transaction, so it cannot
        leak through a pooled connection. Case data still uses
        `transaction(tenant_id)`.
        """
        async with self._pool.connection() as conn:
            async with conn.transaction():
                await conn.execute("SELECT set_config('app.system', 'on', true)")
                yield conn
