package fullcowl

test_triage_allows_semgrep if {
    decision.allow with input as {
        "action": "triage",
        "finding": {"scanner": "semgrep", "severity": "high"},
        "case": {"state": "RECEIVED"},
        "repository": {"owner": "acme", "name": "api"},
    }
}

test_triage_blocks_secrets if {
    not decision.allow with input as {
        "action": "triage",
        "finding": {"scanner": "gitleaks", "severity": "high"},
        "case": {"state": "RECEIVED"},
        "repository": {"owner": "acme", "name": "api"},
    }
}

test_patch_blocks_large_diff if {
    not decision.allow with input as {
        "action": "patch",
        "finding": {"scanner": "semgrep", "severity": "high"},
        "case": {"state": "PROVEN"},
        "repository": {"owner": "acme", "name": "api"},
        "diff": {"lines": 10000, "paths": ["src/app.py"]},
    }
}

test_approve_allows_security_engineer if {
    decision.allow with input as {
        "action": "approve",
        "case": {"state": "READY"},
        "finding": {"scanner": "semgrep", "severity": "high"},
        "repository": {"owner": "acme", "name": "api"},
        "actor": {"id": "u1", "email": "sec@example.com", "role": "security_engineer"},
        "verification": {"passed": true, "oracles": [{"name": "rescan_clean", "passed": true}]},
    }
}

test_approve_blocks_developer if {
    not decision.allow with input as {
        "action": "approve",
        "case": {"state": "READY"},
        "finding": {"scanner": "semgrep", "severity": "high"},
        "repository": {"owner": "acme", "name": "api"},
        "actor": {"id": "u2", "email": "dev@example.com", "role": "developer"},
        "verification": {"passed": true, "oracles": [{"name": "rescan_clean", "passed": true}]},
    }
}
