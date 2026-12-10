from __future__ import annotations

from pathlib import Path

from fullcowl.sarif import parse_sarif


def sample_sarif() -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Semgrep",
                        "rules": [
                            {
                                "id": "python.lang.security.audit.eval",
                                "shortDescription": {"text": "Use of eval"},
                                "fullDescription": {"text": "eval can execute arbitrary code"},
                                "properties": {"security-severity": "9.1"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "python.lang.security.audit.eval",
                        "level": "error",
                        "message": {"text": "Avoid eval"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/app.py"},
                                    "region": {"startLine": 12, "endLine": 12, "snippet": {"text": "eval(x)"}},
                                }
                            }
                        ],
                        "partialFingerprints": {"primaryLocationLineHash": "abc123"},
                    }
                ],
            }
        ],
    }


def test_parse_sarif_normalizes_finding(tmp_path: Path):
    findings = parse_sarif(sample_sarif(), "semgrep", tmp_path)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.scanner == "semgrep"
    assert finding.rule_id == "python.lang.security.audit.eval"
    assert finding.severity == "critical"
    assert finding.path == "src/app.py"
    assert finding.start_line == 12
    assert finding.title == "Use of eval"


def test_fingerprint_is_stable_for_partial_fingerprint(tmp_path: Path):
    one = parse_sarif(sample_sarif(), "semgrep", tmp_path)[0]
    document = sample_sarif()
    document["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] = 99
    two = parse_sarif(document, "semgrep", tmp_path)[0]
    assert one.fingerprint == two.fingerprint
