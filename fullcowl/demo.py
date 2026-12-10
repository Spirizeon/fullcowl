"""End-to-end Cedarline demo: seed, run every case, approve, attest, verify."""
from __future__ import annotations

from . import bundle, db, pipeline, seed


def _line(char: str = "-", width: int = 72) -> str:
    return char * width


def run() -> dict:
    info = seed.seed()
    print(f"Seeded {info['company']}: {info['repos']} repos, {info['findings']} findings, {info['cases']} cases")
    print(_line())

    for case in db.rows("SELECT * FROM cases ORDER BY rowid"):
        result = pipeline.run_case(case["id"])
        print(f"  {result['id']:<20} {result['state']:<18} {result.get('reason') or ''}")

    print(_line())
    for case in db.rows("SELECT * FROM cases ORDER BY rowid"):
        if case["state"] == "READY" and case["expected"] == "attested":
            updated = pipeline.approve_case(case["id"], case["approver"], "demo approval")
            print(f"  approved {case['id']:<20} by {case['approver']:<8} -> {updated['state']}")
        elif case["state"] == "UNPROVEN":
            updated = pipeline.close_false_positive(case["id"], "priya", "demo triage")
            print(f"  closed   {case['id']:<20} by priya    -> {updated['state']}")

    print(_line())
    verified = []
    for row in db.rows("SELECT * FROM bundles ORDER BY created_at"):
        result = bundle.verify_bundle(row["path"])
        verified.append(result["valid"])
        print(f"  bundle   {row['id']:<20} valid={result['valid']} {result['reason']}")

    metrics = pipeline.metrics()
    print(_line())
    print(f"  states: {metrics['counts']}")
    print(f"  attested: {metrics['attested']}  closed: {metrics['closed']}  engineer-hours saved: {metrics['engineer_hours_saved']}")
    print(_line("="))
    print("Demo complete. Next: python3 -m fullcowl serve")
    return {"seed": info, "metrics": metrics, "bundles_valid": all(verified) if verified else False}
