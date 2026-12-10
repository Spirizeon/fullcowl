from __future__ import annotations

import json
from pathlib import Path

from fullcowl.attest import build_evidence_archive, build_statement, file_digest


def test_evidence_archive_is_deterministic(tmp_path: Path):
    one = tmp_path / "one.tar.gz"
    two = tmp_path / "two.tar.gz"
    files = {"b.json": b'{"b":1}\n', "a.json": b'{"a":1}\n'}
    digest_one = build_evidence_archive(one, files)
    digest_two = build_evidence_archive(two, files)
    assert digest_one == digest_two
    assert file_digest(one) == digest_one


def test_statement_subject_digest(tmp_path: Path):
    blob = tmp_path / "evidence.tar.gz"
    build_evidence_archive(blob, {"case.json": b"{}"})
    statement = build_statement(blob, {"x": 1}, "https://fullcowl.dev/attestation/v1")
    assert statement["_type"] == "https://in-toto.io/Statement/v1"
    assert statement["subject"][0]["digest"]["sha256"] == file_digest(blob)
    assert statement["predicate"] == {"x": 1}
    json.dumps(statement)
