<div align="center">
<img width="500" alt="Gemini_Generated_Image_bks7cpbks7cpbks7-Photoroom" src="https://github.com/user-attachments/assets/f0529a6a-e281-49d9-90ff-0c9a6ede435e" />

# fullcowl

### Build security factories for AI-native teams

A local vulnerability fix factory: prove the finding, patch it, verify the fix, and sign the evidence.

</div>

---

## Quickstart

Fullcowl is implemented in Python and uses only the standard library. Git is required to create the demo repositories. OpenSSL is optional and enables Ed25519 attestations; without it, bundles fall back to a local HMAC key.

```sh
# Seed Cedarline Health, then prove, patch, verify, approve and attest
python3 -m fullcowl demo

# Open the local dashboard
python3 -m fullcowl serve

# Run the factory tests
python3 -m unittest discover -s tests -v
```

The demo writes to `data/` (ignored by Git) and leaves five signed bundles under `data/bundles/`. Verify one offline:

```sh
python3 -m fullcowl verify data/bundles/api-idor
```

## What it does

A scanner reports a vulnerability. Fullcowl does not trust the report. It runs a reproduction against the vulnerable commit and requires it to fail. If the issue cannot be reproduced, the case stops as `UNPROVEN` and never reaches a patch. If it can, the factory applies a known-good fix, runs five verification oracles, and waits for a human owner to approve. Approval merges the fix and emits a content-addressed bundle signed with Ed25519.

The bundle is the product: the finding, the repro, the patch hash, the verification results, the approval, and the signature in one directory that verifies offline and rejects tampering.

## Pipeline

```
TRIAGED -> PROVEN -> PATCHING -> VERIFYING -> READY -> APPROVED -> MERGED -> ATTESTED
                                                       |
     UNPROVEN / NEEDS_HUMAN / NEEDS_REWORK / REJECTED <+
```

| Station | What it does |
|---|---|
| Intake | Scans enabled repositories with built-in rules or a SARIF-shaped adapter |
| Triage | Maps the finding to a repro, a fix, an approver, and an expected outcome |
| Prove | Runs the reproduction on the vulnerable commit; it must fail |
| Patch | Applies the known-good fix in an isolated worktree and records the diff |
| Verify | Runs the five oracles below |
| Approve | A human with ownership of the repository signs off |
| Merge | Commits on a branch, merges to `main`, and records the commit |
| Attest | Writes and signs the bundle |

## Verification oracles

1. **Repro passes** — the test that failed before the fix now exits `0`.
2. **Rescan clean** — the original rule no longer matches.
3. **No new findings** — the post-fix fingerprint set is a subset of the baseline.
4. **No test regressions** — pre-existing failures are tolerated; new ones are not.
5. **Minimal diff** — at most 200 changed lines.

A fix that fails any oracle becomes `NEEDS_REWORK`. It is never auto-approved.

## The bundle

```
data/bundles/<case>/
├── manifest.json       # finding, repro, patch hash, verification, approval
├── manifest.sig        # raw Ed25519 signature
├── attestation.json    # algorithm, public key, signature, statement hash
├── finding.json
├── patch.diff
├── verification.json
└── README.md
```

Verification needs only the bundle directory and the public key embedded in `attestation.json`. Editing `manifest.json` makes the check fail.

## Cedarline Health

The demo tenant is a fictional healthcare scheduling company with four repositories, seven people, and seven cases. It exercises a fixed IDOR, a SQL injection, a path traversal with a variant in a second repository, a dependency upgrade, a secret that requires rotation instead of a patch, and a false positive that is closed rather than fixed.

See [demo/cedarline/README.md](demo/cedarline/README.md) for the people, policies, and case matrix. The AWS key in the fixture is AWS's published example value and grants nothing.

## Commands

| Command | Purpose |
|---|---|
| `python3 -m fullcowl seed` | Recreate the Cedarline tenant and repositories |
| `python3 -m fullcowl scan` | Scan enabled repositories and ingest new findings |
| `python3 -m fullcowl list` | List cases and states |
| `python3 -m fullcowl run --all` | Process every queued case |
| `python3 -m fullcowl approve <case> --as <user>` | Approve, merge, and attest |
| `python3 -m fullcowl reject <case> --as <user>` | Reject a case |
| `python3 -m fullcowl close <case> --as <user>` | Close as a false positive |
| `python3 -m fullcowl verify <bundle>` | Verify a bundle offline |
| `python3 -m fullcowl metrics` | Case counts and engineer-hours saved |
| `python3 -m fullcowl serve` | Local web UI and JSON API |
| `python3 -m fullcowl demo` | Full scripted demo |

## Development

The package has no third-party dependencies. Helpful commands from the repository root:

```sh
python3 -m compileall -q fullcowl tests
python3 -m unittest discover -s tests -v
python3 -m fullcowl list
```

`fullcowl/scanner.py`, `fullcowl/sandbox.py`, and `fullcowl/patcher.py` are the adapter seams. Semgrep, Trivy, Gitleaks, microVM isolation, and a model-based patcher can replace them without changing the pipeline.

## Design limits

This is a demonstration, not a production service.

- The sandbox is a process with CPU, memory, file-size, and process limits. It is not a security boundary and has no network namespace or microVM.
- The built-in scanner is regex-based so the demo runs with no installs.
- Patches come from known-good fixtures; a model-based patcher plugs into the same `fix_dir` contract.
- It is single-tenant, has no authentication, and the web UI is local-only.
- State lives in SQLite and the worker runs in-process.

## Responsible use

Use Fullcowl only on repositories you own or are authorized to test. Point the MVP at synthetic or disposable code: the process sandbox is not designed to contain hostile code. Validate any security decision in a controlled environment before acting on it.

## License

MIT. See [LICENSE](LICENSE).
