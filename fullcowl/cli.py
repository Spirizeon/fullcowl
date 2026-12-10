"""Command line entry point."""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from .auth import hash_token, new_api_token
from .observability import configure_logging
from .runtime import build_runtime, close_runtime
from .settings import get_settings


def _settings():
    settings = get_settings()
    configure_logging(settings)
    return settings


async def _seed(args: argparse.Namespace) -> int:
    settings = _settings()
    runtime = await build_runtime(settings)
    try:
        tenant = await runtime.store.get_tenant_by_slug(args.tenant)
        if not tenant:
            tenant = await runtime.store.create_tenant(args.tenant, args.tenant)
        token = new_api_token()
        row = await runtime.store.create_api_token(
            tenant["id"],
            args.name,
            hash_token(settings, token),
            args.scope,
            None,
        )
        print(json.dumps({"tenant": tenant, "token": token, "record": row}, default=str, indent=2))
        print("\nStore this token now; it cannot be recovered.", file=sys.stderr)
        return 0
    finally:
        await close_runtime(runtime)


async def _role(args: argparse.Namespace) -> int:
    settings = _settings()
    runtime = await build_runtime(settings)
    try:
        tenant = await runtime.store.get_tenant_by_slug(args.tenant)
        if not tenant:
            print(f"tenant {args.tenant!r} does not exist", file=sys.stderr)
            return 1
        user = await runtime.store.set_user_role(tenant["id"], args.email, args.role)
        if not user:
            print(f"no user with email {args.email!r} in tenant {args.tenant!r}", file=sys.stderr)
            return 1
        print(json.dumps({"user": user}, default=str, indent=2))
        return 0
    finally:
        await close_runtime(runtime)


async def _scan(args: argparse.Namespace) -> int:
    settings = _settings()
    runtime = await build_runtime(settings, with_temporal=True)
    try:
        from . import orchestration

        workflow_id = await orchestration.start_repository_scan(
            runtime, args.tenant, args.repository, args.ref
        )
        print(workflow_id)
        return 0
    finally:
        await close_runtime(runtime)


async def _case(args: argparse.Namespace) -> int:
    settings = _settings()
    runtime = await build_runtime(settings, with_temporal=True)
    try:
        from . import orchestration

        workflow_id = await orchestration.start_case(runtime, args.tenant, args.case)
        print(workflow_id)
        return 0
    finally:
        await close_runtime(runtime)


async def _attest(args: argparse.Namespace) -> int:
    settings = _settings()
    runtime = await build_runtime(settings)
    try:
        from . import services

        updated = await services.attest(runtime, args.tenant, args.case)
        print(json.dumps({"case": updated}, default=str, indent=2))
        return 0
    finally:
        await close_runtime(runtime)


async def _status(args: argparse.Namespace) -> int:
    settings = _settings()
    runtime = await build_runtime(settings, with_temporal=True)
    try:
        from . import orchestration

        print(json.dumps(await orchestration.case_status(runtime, args.case), indent=2))
        return 0
    finally:
        await close_runtime(runtime)


async def _verify(args: argparse.Namespace) -> int:
    settings = _settings()
    from .attest import Attestor

    attestor = Attestor(settings)
    verified = attestor.verify(Path(args.blob), Path(args.bundle))
    print(json.dumps({"verified": verified}))
    return 0 if verified else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="fullcowl")
    parser.add_argument("--version", action="version", version="fullcowl 0.2.0")
    sub = parser.add_subparsers(dest="command", required=True)

    api = sub.add_parser("api", help="run the FastAPI server")
    api.add_argument("--host", default="0.0.0.0")
    api.add_argument("--port", type=int, default=8000)

    sub.add_parser("worker", help="run the Temporal worker")
    sub.add_parser("migrate", help="apply database migrations")

    seed = sub.add_parser("seed", help="create a tenant and an API token")
    seed.add_argument("--tenant", default="default")
    seed.add_argument("--name", default="bootstrap")
    seed.add_argument("--scope", action="append", default=["admin"])

    role = sub.add_parser("role", help="set a user's role in a tenant")
    role.add_argument("--tenant", default="default")
    role.add_argument("--email", required=True)
    role.add_argument(
        "--role",
        required=True,
        choices=["admin", "security_engineer", "developer", "auditor"],
    )

    scan = sub.add_parser("scan", help="start a repository scan workflow")
    scan.add_argument("--tenant", required=True)
    scan.add_argument("--repository", required=True)
    scan.add_argument("--ref", default="main")

    case = sub.add_parser("case", help="start or resume a case workflow")
    case.add_argument("--tenant", required=True)
    case.add_argument("--case", required=True)

    status = sub.add_parser("status", help="query a case workflow")
    status.add_argument("--case", required=True)

    attest = sub.add_parser("attest", help="retry attestation for a merged case")
    attest.add_argument("--tenant", required=True)
    attest.add_argument("--case", required=True)

    verify = sub.add_parser("verify", help="verify a Sigstore evidence bundle")
    verify.add_argument("--bundle", required=True)
    verify.add_argument("--blob", required=True)

    args = parser.parse_args(argv)
    if args.command == "api":
        import uvicorn

        uvicorn.run("fullcowl.api:app", host=args.host, port=args.port)
        return 0
    if args.command == "worker":
        from .worker import main as worker_main

        asyncio.run(worker_main())
        return 0
    if args.command == "migrate":
        from alembic import command
        from alembic.config import Config

        command.upgrade(Config("alembic.ini"), "head")
        return 0
    if args.command == "seed":
        return asyncio.run(_seed(args))
    if args.command == "role":
        return asyncio.run(_role(args))
    if args.command == "scan":
        return asyncio.run(_scan(args))
    if args.command == "case":
        return asyncio.run(_case(args))
    if args.command == "status":
        return asyncio.run(_status(args))
    if args.command == "attest":
        return asyncio.run(_attest(args))
    if args.command == "verify":
        return asyncio.run(_verify(args))
    parser.error("unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
