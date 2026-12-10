"""In-toto / Sigstore evidence.

A case produces an evidence tarball. Cosign signs an in-toto attestation whose
subject is that tarball's sha256 digest and whose predicate is the Fullcowl case
record. Verification is offline with the public key, or keyless against a
Fulcio identity and OIDC issuer.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import subprocess
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .settings import Settings

IN_TOTO_STATEMENT_V1 = "https://in-toto.io/Statement/v1"


@dataclass
class AttestationResult:
    blob_digest: str
    bundle_path: Path
    bundle_digest: str
    statement_path: Path
    predicate_path: Path
    verified: bool


def file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_evidence_archive(path: Path, files: dict[str, bytes]) -> str:
    """Create a deterministic gzipped tar and return its sha256.

    Both the tar headers and the gzip header are pinned. ``tarfile.open(...,
    "w:gz")`` would otherwise write the current time into the gzip header and
    produce a different digest on every run.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as raw:
        with gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=9, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as archive:
                for name in sorted(files):
                    data = files[name]
                    info = tarfile.TarInfo(name=name)
                    info.size = len(data)
                    info.mtime = 0
                    info.uid = 0
                    info.gid = 0
                    info.uname = "root"
                    info.gname = "root"
                    info.mode = 0o644
                    archive.addfile(info, io.BytesIO(data))
    return file_digest(path)


def build_statement(blob: Path, predicate: dict[str, Any], predicate_type: str) -> dict[str, Any]:
    return {
        "_type": IN_TOTO_STATEMENT_V1,
        "subject": [
            {
                "name": blob.name,
                "digest": {"sha256": file_digest(blob)},
            }
        ],
        "predicateType": predicate_type,
        "predicate": predicate,
    }


class Attestor:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def _cosign(self) -> str:
        binary = self.settings.cosign_bin
        if os.path.sep in binary:
            if not Path(binary).is_file():
                raise RuntimeError(f"cosign not found at {binary}")
            return binary
        from shutil import which

        found = which(binary)
        if not found:
            raise RuntimeError(f"cosign not found in PATH ({binary})")
        return found

    def _signing_args(self) -> list[str]:
        if self.settings.cosign_keyless:
            return []
        if not self.settings.cosign_key:
            raise RuntimeError("cosign_keyless is false but FULLCOWL_COSIGN_KEY is not set")
        return ["--key", str(self.settings.cosign_key)]

    def attest(self, blob: Path, predicate: dict[str, Any], output_dir: Path) -> AttestationResult:
        output_dir.mkdir(parents=True, exist_ok=True)
        predicate_path = output_dir / "predicate.json"
        statement_path = output_dir / "statement.json"
        bundle_path = output_dir / "attestation.sigstore.json"
        predicate_json = json.dumps(predicate, indent=2, sort_keys=True, default=str) + "\n"
        predicate_path.write_text(predicate_json, encoding="utf-8")
        statement = build_statement(blob, predicate, self.settings.attestation_type)
        statement_path.write_text(
            json.dumps(statement, indent=2, sort_keys=True, default=str) + "\n",
            encoding="utf-8",
        )
        command = [
            self._cosign(),
            "attest-blob",
            "--yes",
            "--predicate",
            str(predicate_path),
            "--type",
            self.settings.attestation_type,
            "--bundle",
            str(bundle_path),
        ]
        command.extend(self._signing_args())
        command.append(str(blob))
        env = os.environ.copy()
        if self.settings.cosign_keyless and not env.get("SIGSTORE_ID_TOKEN"):
            # cosign will use its ambient OIDC providers when no token is set.
            pass
        proc = subprocess.run(command, capture_output=True, text=True, timeout=300, env=env)
        if proc.returncode != 0:
            raise RuntimeError(f"cosign attest-blob failed: {proc.stderr[-4000:]}")
        if not bundle_path.is_file():
            raise RuntimeError("cosign did not write the attestation bundle")
        verified = self.verify(blob, bundle_path, statement_path)
        return AttestationResult(
            blob_digest=file_digest(blob),
            bundle_path=bundle_path,
            bundle_digest=file_digest(bundle_path),
            statement_path=statement_path,
            predicate_path=predicate_path,
            verified=verified,
        )

    def verify(self, blob: Path, bundle: Path, statement: Path | None = None) -> bool:
        command = [
            self._cosign(),
            "verify-blob-attestation",
            "--bundle",
            str(bundle),
            "--type",
            self.settings.attestation_type,
        ]
        if self.settings.cosign_keyless:
            if not self.settings.cosign_identity or not self.settings.cosign_oidc_issuer:
                raise RuntimeError(
                    "keyless verification requires COSIGN_IDENTITY and COSIGN_OIDC_ISSUER"
                )
            command.extend(
                [
                    "--certificate-identity",
                    self.settings.cosign_identity,
                    "--certificate-oidc-issuer",
                    self.settings.cosign_oidc_issuer,
                ]
            )
        else:
            if not self.settings.cosign_pub:
                raise RuntimeError("FULLCOWL_COSIGN_PUB is required for key-based verification")
            command.extend(["--key", str(self.settings.cosign_pub)])
        command.append(str(blob))
        proc = subprocess.run(command, capture_output=True, text=True, timeout=120)
        return proc.returncode == 0
