# Fullcowl

A locally deployable **vulnerability fix factory**. It takes security
findings, proves they are real, applies a known-good fix, verifies the fix
against five hard oracles, waits for a human approval, merges it, and emits a
signed evidence bundle.

The demo tenant is **Cedarline Health**, a fictional healthcare SaaS company
with four repositories and seven seeded cases. Everything runs on one machine
with Python and Git. No cloud account, no API key, no scanner install.

## Quick start

```bash
python3 -m fullcowl demo      # seed, run, approve, attest, verify
python3 -m fullcowl serve     # http://127.0.0.1:8080
python3 -m unittest discover -s tests -v
```

Requirements: Python 3.10+, Git, and OpenSSL (optional but recommended for
Ed25519 attestations). No third-party Python packages.

## What the demo shows

```
api-idor             READY -> ATTESTED   IDOR fixed, approved by Elena
worker-sqli          READY -> ATTESTED   SQL injection fixed, approved by Tom
shared-lib-pyyaml    READY -> ATTESTED   dependency bumped, approved by Priya
api-traversal        READY -> ATTESTED   path traversal fixed, approved by Elena
worker-traversal     READY -> ATTESTED   variant of api-traversal, approved by Tom
api-secret           NEEDS_HUMAN         credential rotation required, no patch
api-eval-fp          UNPROVEN            not attacker-reachable, closed as false positive
```

Five signed bundles, one escalation, one false positive. The factory knows
when *not* to act.

## Pipeline

```
RECEIVED -> TRIAGED -> PROVING -> PROVEN -> PATCHING -> VERIFYING -> READY
                                                                      |
                        APPROVED -> MERGED -> ATTESTED -> CLOSED       |
                                                                      |
     UNPROVEN / NEEDS_HUMAN / NEEDS_REWORK / REJECTED <----------------+
```

| Station | What it does |
|---|---|
| Intake | Built-in scanner (or SARIF later) finds issues in enabled repos |
| Triage | Maps the finding to a catalog entry: repro, fix, approver, expected outcome |
| Prove | Runs the repro test on the vulnerable commit; it **must fail** |
| Patch | Copies the known-good fix into an isolated worktree and records the diff |
| Verify | Five hard oracles, below |
| Approve | A human with the right ownership signs off |
| Merge | Commits on a branch and merges to `main`, recording the commit |
| Attest | Writes a content-addressed bundle and signs it with Ed25519 |

### Verification oracles

1. **Repro passes** — the test that failed before now exits 0.
2. **Rescan clean** — the original rule no longer matches.
3. **No new findings** — the fingerprint set is a subset of the baseline.
4. **No test regressions** — pre-existing failures are tolerated, new ones are not.
5. **Minimal diff** — at most 200 changed lines.

A fix that fails any oracle becomes `NEEDS_REWORK`; it is never auto-approved.

## The bundle

```
data/bundles/<case>/
├── manifest.json       # finding, repro, patch hash, verification, approval
├── manifest.sig        # raw Ed25519 signature
├── attestation.json    # alg, public key, signature, statement hash
├── finding.json
├── patch.diff
├── verification.json
└── README.md
```

Verify offline with only the bundle directory:

```bash
python3 -m fullcowl verify data/bundles/api-idor
```

Tampering with `manifest.json` makes verification fail.

## Architecture

```
CLI / web UI (stdlib http.server)
        │
        ▼
pipeline.py  ── state machine, events, approvals
        │
        ├── scanner.py   built-in rules (Semgrep/Trivy shape)
        ├── sandbox.py   subprocess + rlimits + timeouts
        ├── patcher.py   worktree apply / diff / commit / merge
        ├── verify.py    five oracles incl. differential test suite
        └── bundle.py    manifest + Ed25519 attestation (OpenSSL)
        │
        ▼
SQLite (data/fullcowl.db)  +  git repos (data/repos)  +  artifacts (data/)
```

The scanner, sandbox, and patcher are adapters. The pipeline does not care
whether findings come from the built-in regex rules or from Semgrep, Trivy,
Gitleaks, or a SARIF file.

## Commands

| Command | Purpose |
|---|---|
| `python3 -m fullcowl seed` | Recreate the Cedarline tenant and repos |
| `python3 -m fullcowl scan` | Scan enabled repos and ingest new findings |
| `python3 -m fullcowl list` | List cases and states |
| `python3 -m fullcowl run --all` | Process every queued case |
| `python3 -m fullcowl run api-idor` | Process one case |
| `python3 -m fullcowl approve api-idor --as elena` | Approve, merge, attest |
| `python3 -m fullcowl reject <case> --as <user>` | Reject a case |
| `python3 -m fullcowl close <case> --as priya` | Close as false positive |
| `python3 -m fullcowl verify <bundle>` | Verify a bundle offline |
| `python3 -m fullcowl metrics` | Case counts and hours saved |
| `python3 -m fullcowl serve` | Local web UI and JSON API |
| `python3 -m fullcowl demo` | Full scripted demo |

## Cedarline Health

See [`demo/cedarline/README.md`](demo/cedarline/README.md) for the people,
repositories, policies, and the seven cases. Everything is fake; the AWS key
is AWS's published example value and grants nothing.

## Design choices and limits

This is a **demonstration**, not a production service.

- **Process sandbox, not a security boundary.** Commands run with CPU, memory,
  file-size and process limits, a minimal environment, and a dead proxy. There
  is no network namespace or microVM. Do not point it at untrusted code.
- **Regex scanner.** The built-in rules exist so the demo has no dependencies.
  `scanner.py` is the seam for Semgrep/Trivy/Gitleaks/SARIF.
- **Known-good patches.** The patcher copies fixture fixes. A model-based
  patcher plugs into the same `fix_dir` contract.
- **Single tenant, no authentication.** The web UI is local-only.
- **SQLite and in-process workers.** The production design uses Postgres,
  a durable workflow engine, and isolated runners.

## Extending

| MVP | Next |
|---|---|
| Regex rules | Semgrep + Trivy + Gitleaks + SARIF ingest |
| Process sandbox | Docker → gVisor → Firecracker |
| Fixture patches | LLM patcher (LiteLLM/Ollama) with the same diff contract |
| SQLite | Postgres + a durable queue |
| Local git | GitHub App, branch-only write |
| Single tenant | Per-tenant keys and row-level security |
| Local Ed25519 key | KMS/HSM + transparency log |

## Tests

Twelve end-to-end tests cover seeding, scanning, the full IDOR loop,
attestation, offline verification, tamper rejection, escalation, false
positives, dependency upgrades, approval permissions, variant linkage,
idempotency, and metrics.

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT. See [LICENSE](LICENSE).
