package fullcowl

import future.keywords.if
import future.keywords.in

default allow := false

max_diff_lines := data.fullcowl.config.max_diff_lines
approver_roles := data.fullcowl.config.approver_roles

deny contains "secret findings require credential rotation, not a code patch" if {
    object.get(input.finding, "scanner", "") == "gitleaks"
}

deny contains "diff exceeds the configured line limit" if {
    input.action == "patch"
    input.diff.lines > max_diff_lines
}

deny contains sprintf("diff touches a path outside the allowlist: %s", [path]) if {
    input.action == "patch"
    some path in input.diff.paths
    not allowed_path(path)
}

deny contains "approver role is not permitted" if {
    input.action == "approve"
    not input.actor.role in approver_roles
}

deny contains "verification did not pass" if {
    input.action == "approve"
    not input.verification.passed
}

deny contains sprintf("verification oracle failed: %s", [oracle.name]) if {
    input.action == "approve"
    some oracle in input.verification.oracles
    not oracle.passed
}

deny contains "case is not awaiting approval" if {
    input.action == "approve"
    input.case.state != "READY"
}

deny contains "attestation requires a merged case" if {
    input.action == "attest"
    input.case.state != "MERGED"
}

allowed_path(path) if {
    count(data.fullcowl.config.allowed_paths) == 0
}

allowed_path(path) if {
    some prefix in data.fullcowl.config.allowed_paths
    startswith(path, prefix)
}

allow if {
    input.action == "triage"
    count(deny) == 0
}

allow if {
    input.action == "prove"
    count(deny) == 0
}

allow if {
    input.action == "patch"
    count(deny) == 0
}

allow if {
    input.action == "verify"
    count(deny) == 0
}

allow if {
    input.action == "approve"
    count(deny) == 0
}

allow if {
    input.action == "attest"
    count(deny) == 0
}

decision := {
    "allow": allow,
    "reasons": [reason | some reason in deny],
    "obligations": {
        "requires_human_approval": true,
        "requires_signed_evidence": true,
    },
}
