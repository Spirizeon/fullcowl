"""Command line entry point: python3 -m fullcowl <command>."""
from __future__ import annotations

import argparse
import json
import sys
import time

from . import bundle, db, demo as demo_mod, pipeline, seed, web


def _print_cases(cases: list[dict]) -> None:
    if not cases:
        print("no cases")
        return
    print(f"{'case':<22} {'state':<20} {'repo':<12} title")
    for case in cases:
        print(f"{case['id']:<22} {case['state']:<20} {case['repo_id']:<12} {case['title']}")


def _active() -> list[dict]:
    return db.rows(
        "SELECT * FROM cases WHERE state IN ('QUEUED','RECEIVED','NEEDS_REWORK') ORDER BY rowid"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="fullcowl",
        description="Local vulnerability fix factory (Cedarline demo tenant).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("seed", help="create the Cedarline tenant, repos and findings")
    sub.add_parser("scan", help="scan enabled repos and ingest new findings")
    sub.add_parser("list", help="list cases")
    sub.add_parser("metrics", help="print case counts")
    sub.add_parser("demo", help="run the full Cedarline demo")
    sub.add_parser("work", help="process every queued case")

    run = sub.add_parser("run", help="run one case, or every queued case")
    run.add_argument("case_id", nargs="?")
    run.add_argument("--all", action="store_true")

    approve = sub.add_parser("approve", help="approve a READY case and attest it")
    approve.add_argument("case_id")
    approve.add_argument("--as", dest="actor", required=True)
    approve.add_argument("--reason", default="")

    reject = sub.add_parser("reject", help="reject a case")
    reject.add_argument("case_id")
    reject.add_argument("--as", dest="actor", required=True)
    reject.add_argument("--reason", default="")

    close = sub.add_parser("close", help="close an unproven case as a false positive")
    close.add_argument("case_id")
    close.add_argument("--as", dest="actor", required=True)
    close.add_argument("--reason", default="")

    verify = sub.add_parser("verify", help="verify a bundle offline")
    verify.add_argument("path")

    serve = sub.add_parser("serve", help="start the local web UI")
    serve.add_argument("--port", type=int, default=8080)

    args = parser.parse_args(argv)

    try:
        if args.command == "seed":
            print(json.dumps(seed.seed(), indent=2))
        elif args.command == "scan":
            created = pipeline.ingest_scan()
            print(json.dumps({"created": created}, indent=2))
        elif args.command == "list":
            _print_cases(db.rows("SELECT * FROM cases ORDER BY rowid"))
        elif args.command == "run":
            targets = _active() if args.all or not args.case_id else [
                db.one("SELECT * FROM cases WHERE id=?", (args.case_id,))
            ]
            if not targets or targets[0] is None:
                print("no matching case", file=sys.stderr)
                return 1
            for case in targets:
                result = pipeline.run_case(case["id"])
                print(f"{result['id']:<22} {result['state']:<20} {result.get('reason') or ''}")
        elif args.command == "work":
            while True:
                targets = _active()
                if not targets:
                    break
                for case in targets:
                    result = pipeline.run_case(case["id"])
                    print(f"{result['id']:<22} {result['state']:<20} {result.get('reason') or ''}")
                time.sleep(0.1)
        elif args.command == "approve":
            result = pipeline.approve_case(args.case_id, args.actor, args.reason)
            print(f"{result['id']} -> {result['state']} commit={result.get('commit_sha') or '-'}")
        elif args.command == "reject":
            result = pipeline.reject_case(args.case_id, args.actor, args.reason)
            print(f"{result['id']} -> {result['state']}")
        elif args.command == "close":
            result = pipeline.close_false_positive(args.case_id, args.actor, args.reason)
            print(f"{result['id']} -> {result['state']}")
        elif args.command == "verify":
            result = bundle.verify_bundle(args.path)
            print(json.dumps(result, indent=2))
            return 0 if result["valid"] else 1
        elif args.command == "metrics":
            print(json.dumps(pipeline.metrics(), indent=2))
        elif args.command == "demo":
            result = demo_mod.run()
            return 0 if result["bundles_valid"] else 1
        elif args.command == "serve":
            web.serve(args.port)
        else:
            parser.error("unknown command")
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
