"""Bundle assembly and Ed25519 attestation (OpenSSL), with an HMAC fallback."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from . import config, db


def _openssl() -> str | None:
    return shutil.which("openssl")


def ensure_key() -> dict:
    config.KEYS.mkdir(parents=True, exist_ok=True)
    key = config.KEYS / "attestation.key"
    pub = config.KEYS / "attestation.pub"
    if not key.exists() or not pub.exists():
        if _openssl():
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(pub)],
                check=True,
                capture_output=True,
            )
        else:
            key.write_bytes(__import__("os").urandom(32))
            pub.write_bytes(b"hmac-sha256-local")
        key.chmod(0o600)
    return {"key": key, "pub": pub, "alg": "Ed25519" if _openssl() else "HMAC-SHA256"}


def _sign(manifest_path: Path) -> dict:
    keys = ensure_key()
    if keys["alg"] == "Ed25519":
        sig_path = manifest_path.with_suffix(".sig")
        subprocess.run(
            [
                "openssl", "pkeyutl", "-sign",
                "-inkey", str(keys["key"]),
                "-rawin", "-in", str(manifest_path),
                "-out", str(sig_path),
            ],
            check=True,
            capture_output=True,
        )
        signature = sig_path.read_bytes()
        public_pem = keys["pub"].read_text()
    else:
        signature = hmac.new(keys["key"].read_bytes(), manifest_path.read_bytes(), hashlib.sha256).digest()
        public_pem = "hmac-sha256-local"
    return {
        "alg": keys["alg"],
        "public_key_pem": public_pem,
        "signature_b64": base64.b64encode(signature).decode(),
        "statement_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
    }


def write_bundle(
    case: dict,
    tenant: dict,
    finding: dict,
    verification: list[dict],
    lines: int,
    events: list[dict],
) -> tuple[Path, str]:
    bundle_dir = config.BUNDLES / case["id"]
    if bundle_dir.exists():
        shutil.rmtree(bundle_dir)
    bundle_dir.mkdir(parents=True)

    patch_src = config.PATCHES / f"{case['id']}.diff"
    patch_text = patch_src.read_text() if patch_src.exists() else ""
    (bundle_dir / "patch.diff").write_text(patch_text)
    patch_sha = hashlib.sha256(patch_text.encode()).hexdigest()

    approval = db.one(
        "SELECT * FROM approvals WHERE case_id=? ORDER BY id DESC LIMIT 1", (case["id"],)
    )
    manifest = {
        "schema": "fullcowl.bundle/v1",
        "case_id": case["id"],
        "tenant": {"id": tenant["id"], "name": tenant["name"]},
        "repo": {"id": case["repo_id"], "commit": case.get("commit_sha") or ""},
        "finding": {
            "rule_id": finding["rule_id"],
            "severity": finding["severity"],
            "file": finding["file"],
            "line": finding["line"],
            "message": finding["message"],
        },
        "repro": {"kind": case.get("repro_kind"), "path": case.get("repro_path")},
        "patch": {"path": "patch.diff", "sha256": patch_sha, "lines": lines},
        "verification": [
            {"name": r["name"], "passed": r["passed"], "detail": r["detail"]} for r in verification
        ],
        "policy": {"tier": case["tier"], "version": 1},
        "approval": {
            "actor": approval["actor"] if approval else "",
            "decision": approval["decision"] if approval else "",
            "at": approval["created_at"] if approval else "",
        },
        "variant_of": case.get("variant_of"),
        "created_at": db.now(),
        "events": [{"type": e["type"], "at": e["created_at"]} for e in events],
    }

    manifest_path = bundle_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")

    attestation = _sign(manifest_path)
    (bundle_dir / "attestation.json").write_text(json.dumps(attestation, indent=2) + "\n")
    (bundle_dir / "finding.json").write_text(json.dumps(finding, indent=2, sort_keys=True) + "\n")
    (bundle_dir / "verification.json").write_text(json.dumps(verification, indent=2) + "\n")

    readme = [
        f"# Fix bundle: {case['id']}",
        "",
        f"- Repository: `{case['repo_id']}`",
        f"- Finding: `{finding['rule_id']}` in `{finding['file']}:{finding['line']}`",
        f"- Approval: {manifest['approval']['actor'] or 'pending'}",
        f"- Changed lines: {lines}",
        "",
        "## Verification",
        "",
    ]
    for item in verification:
        mark = "PASS" if item["passed"] else "FAIL"
        readme.append(f"- [{mark}] {item['name']} — {item['detail']}")
    readme += ["", "Verify offline with:", "", "```", "python3 -m fullcowl verify " + str(bundle_dir), "```", ""]
    (bundle_dir / "README.md").write_text("\n".join(readme))

    digest = attestation["statement_sha256"]
    db.execute(
        "INSERT OR REPLACE INTO bundles (id, case_id, path, digest, created_at) VALUES (?,?,?,?,?)",
        (case["id"], case["id"], str(bundle_dir), digest, db.now()),
    )
    return bundle_dir, digest


def verify_bundle(bundle_dir: str | Path) -> dict:
    bundle_dir = Path(bundle_dir)
    manifest = bundle_dir / "manifest.json"
    attestation_path = bundle_dir / "attestation.json"
    if not manifest.exists() or not attestation_path.exists():
        return {"valid": False, "reason": "manifest.json or attestation.json missing", "checks": []}

    attestation = json.loads(attestation_path.read_text())
    data = manifest.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    checks = [{"name": "statement_sha256", "passed": digest == attestation.get("statement_sha256")}]

    if attestation.get("alg") == "Ed25519" and _openssl():
        sig = base64.b64decode(attestation["signature_b64"])
        with tempfile.TemporaryDirectory() as tmp:
            sig_path = Path(tmp) / "sig.bin"
            pub_path = Path(tmp) / "pub.pem"
            sig_path.write_bytes(sig)
            pub_path.write_text(attestation["public_key_pem"])
            proc = subprocess.run(
                [
                    "openssl", "pkeyutl", "-verify",
                    "-pubin", "-inkey", str(pub_path),
                    "-rawin", "-in", str(manifest),
                    "-sigfile", str(sig_path),
                ],
                capture_output=True,
                text=True,
            )
        checks.append(
            {
                "name": "ed25519_signature",
                "passed": proc.returncode == 0,
                "detail": (proc.stdout + proc.stderr).strip(),
            }
        )
    else:
        keys = ensure_key()
        expected = hmac.new(keys["key"].read_bytes(), data, hashlib.sha256).digest()
        checks.append(
            {
                "name": "hmac_signature",
                "passed": hmac.compare_digest(expected, base64.b64decode(attestation["signature_b64"])),
            }
        )

    return {
        "valid": all(c["passed"] for c in checks),
        "reason": "ok" if all(c["passed"] for c in checks) else "signature check failed",
        "checks": checks,
        "case_id": json.loads(data).get("case_id"),
    }
