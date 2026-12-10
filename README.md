<div align="center">
<img width="500" alt="Gemini_Generated_Image_bks7cpbks7cpbks7-Photoroom" src="https://github.com/user-attachments/assets/f0529a6a-e281-49d9-90ff-0c9a6ede435e" />

# fullcowl

### Build security factories for AI-native teams

A production vulnerability fix factory: prove the finding, patch it, verify the fix, require human approval, and attest the merge with Sigstore.

</div>

---

Fullcowl turns scanner output into durable remediation cases. Every case runs through a
Temporal workflow, executes untrusted code in a gVisor-backed container, verifies the
fix with independent oracles, waits for a human security engineer, merges through a
GitHub App, and emits a signed in-toto attestation over the evidence.

This is the production implementation. It assumes the stack described below is
available. It is not the earlier standard-library demo.

## Quickstart

```sh
cp .env.example .env
# fill in the GitHub App, OIDC, cosign, and session secrets

make runner          # build the gVisor runner image
docker compose up --build
```

| Service | URL |
|---|---|
| Console / API | http://localhost:8000 |
| Temporal UI | http://localhost:8080 |
| OPA | http://localhost:8181 |
| MinIO console | http://localhost:9001 |
| Jaeger | http://localhost:16686 |
| Prometheus | http://localhost:9090 |
| Grafana | http://localhost:3000 |

The host must have Docker and gVisor installed (`runsc install`). The worker talks to
Docker through a restricted socket proxy, not the raw socket. Set
`FULLCOWL_SANDBOX_RUNTIME=runc` only for development; `runc` is not a security boundary.

Create the first API token and tenant:

```sh
docker compose exec api python -m fullcowl seed --tenant default --name bootstrap --scope admin
```

After the first SSO login, give that human approval rights:

```sh
docker compose exec api python -m fullcowl role \
  --tenant default --email you@example.com --role security_engineer
```

Register a repository and trigger a scan:

```sh
curl -X POST http://localhost:8000/api/v1/repositories \
  -H "Authorization: Bearer fc_..." \
  -H "Content-Type: application/json" \
  -d '{
    "owner": "acme",
    "name": "api",
    "installation_id": 123456,
    "default_branch": "main",
    "test_command": ["pytest", "-q"]
  }'

curl -X POST http://localhost:8000/api/v1/scans \
  -H "Authorization: Bearer fc_..." \
  -H "Content-Type: application/json" \
  -d '{"repository_id":"<uuid>"}'
```

A finding can also be posted directly, with a reproduction and a known-good fix:

```sh
curl -X POST http://localhost:8000/api/v1/repositories/<uuid>/findings \
  -H "Authorization: Bearer fc_..." \
  -H "Content-Type: application/json" \
  -d '{
    "scanner": "semgrep",
    "rule_id": "python.lang.security.audit.eval",
    "severity": "critical",
    "title": "Use of eval",
    "path": "src/app.py",
    "start_line": 12,
    "fingerprint": "sha256:...",
    "repro": {"kind": "command", "cmd": ["pytest", "-q", "tests/test_eval.py"]},
    "fix": {"kind": "patch", "diff": "diff --git a/src/app.py b/src/app.py\n..."}
  }'
```

## What it does

A scanner reports a vulnerability. Fullcowl does not trust the report. It clones the
base commit, runs a reproduction, and requires the reproduction to fail before the fix.
If it cannot reproduce, the case becomes `UNPROVEN` and never reaches a patch. If it can,
the factory applies a supplied or generated fix, runs verification oracles, records a
policy decision, and waits for a human approval signal. Approval triggers a GitHub pull
request and merge; attestation builds an evidence tarball, signs it with cosign, and
stores the bundle with the case.

The evidence is the product: finding, reproduction, patch digest, verification report,
policy decisions, approval identity, merge commit, and a Sigstore bundle that verifies
offline.

## Pipeline

```
RECEIVED -> TRIAGED -> PROVING -> PROVEN -> PATCHING -> VERIFYING -> READY
                                                                      |
                                              APPROVED -> MERGING -> MERGED -> ATTESTING -> ATTESTED
                                                                      |
                         UNPROVEN / NEEDS_HUMAN / NEEDS_REWORK / REJECTED <+
```

| Station | Implementation |
|---|---|
| Intake | GitHub webhook or `POST /api/v1/repositories/{id}/findings` |
| Triage | OPA policy + secret escalation; `fullcowl.services.triage` |
| Prove | Reproduction in Docker/gVisor; must fail before the fix |
| Patch | Supplied diff, file replacement, dependency upgrade, or sandboxed command |
| Verify | Repro, rescan, no-new-findings, no-test-regressions, minimal diff |
| Approve | Human signal through the API/console; OPA role and verification checks |
| Merge | GitHub App branch, PR, check run, squash merge |
| Attest | in-toto predicate, deterministic tarball, `cosign attest-blob` |

Temporal owns the state machine. Each station is an activity with retries and timeouts;
the workflow only makes deterministic decisions and waits on signals.

## Verification oracles

1. **Repro passes** — the test or command that failed before the fix now exits `0`.
2. **Rescan clean** — the original SARIF fingerprint no longer matches.
3. **No new findings** — the post-fix finding set introduces no new fingerprints.
4. **No test regressions** — pre-existing failures are tolerated; new ones are not.
5. **Minimal diff** — at most `FULLCOWL_MAX_DIFF_LINES` changed lines (default 200),
   constrained by the OPA path allowlist.

A fix that fails any oracle becomes `NEEDS_REWORK`. It is never auto-approved.

## Components

| Component | Role | Contract |
|---|---|---|
| [Temporal](https://docs.temporal.io/develop/python) | Durable case workflow, retries, approvals | `CaseWorkflow`, signal handlers, `start_to_close_timeout` |
| [Postgres + psycopg3](https://www.psycopg.org/psycopg3/docs/advanced/pool.html) | Case state, audit events, approvals | Async pool, `%s` params, RLS via `app.tenant_id` |
| [Semgrep](https://semgrep.dev/docs/cli-reference) | SAST | `semgrep scan --config ... --sarif --output ...` |
| [Trivy](https://trivy.dev/latest/docs/configuration/reporting/) | Dependencies, secrets, IaC | `trivy fs --scanners ... --format sarif` |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Secret detection | `gitleaks dir ... --report-format sarif --exit-code 0` |
| [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) | Normalized findings | `runs[].results[]`, `partialFingerprints` |
| [Docker + gVisor](https://gvisor.dev/docs/user_guide/quick_start/docker/) | Untrusted execution | `docker run --runtime=runsc --network=none ...` |
| [OPA](https://www.openpolicyagent.org/docs/latest/rest-api/) | Policy decisions | `POST /v1/data/fullcowl/decision` |
| [Sigstore cosign](https://docs.sigstore.dev/cosign/signing/other_types/) | Evidence signing | `attest-blob`, `verify-blob-attestation` |
| [in-toto](https://in-toto.io/Statement/v1) | Attestation statement | subject digest + predicate |
| [GitHub App](https://docs.github.com/en/apps) | Repo auth, PRs, checks, webhooks | JWT -> installation token, HMAC webhooks |
| [OpenTelemetry](https://opentelemetry.io/docs/languages/python/) | Traces, metrics, logs | OTLP -> collector -> Jaeger/Prometheus |
| [MinIO / S3](https://min.io/docs/minio/linux/index.html) | Evidence and patch artifacts | `s3://bucket/tenants/...` |

The exact flags, API shapes, and documentation links are recorded in
[docs/PRODUCTION.md](docs/PRODUCTION.md).

## Evidence bundle

```
s3://fullcowl/tenants/<tenant>/cases/<case>/
├── patch/patch.diff
├── evidence/evidence.tar.gz          # deterministic tar of the case record
├── attestation/statement.json        # in-toto Statement v1
└── attestation/attestation.sigstore.json
```

The tarball contains `README.md`, `case.json`, `finding.json`, `patch.diff`,
`verification.json`, `approvals.json`, and `predicate.json`. The in-toto subject is the
sha256 of `evidence.tar.gz`; the predicate type is
`https://fullcowl.dev/attestation/v1`.

Verify offline:

```sh
cosign verify-blob-attestation \
  --bundle attestation.sigstore.json \
  --key cosign.pub \
  evidence.tar.gz
```

For keyless verification, set `FULLCOWL_COSIGN_KEYLESS=true` and provide
`FULLCOWL_COSIGN_IDENTITY` plus `FULLCOWL_COSIGN_OIDC_ISSUER`.

## Security model

- **Tenant isolation**: every table has `tenant_id`; Postgres RLS is forced and the
  application sets `app.tenant_id` locally per transaction.
- **Untrusted code**: no network, read-only root, dropped capabilities,
  `no-new-privileges`, PID/memory/CPU limits, gVisor runtime, disposable workspace.
- **Secrets**: Gitleaks findings escalate to `NEEDS_HUMAN` for rotation. They are never
  auto-patched.
- **Policy**: OPA is fail-closed. An OPA timeout or undefined decision blocks the case.
- **Approval**: a human OIDC identity with `admin` or `security_engineer` role. API tokens
  cannot approve. Approval verifies the verification report in Rego, not just the UI.
- **Evidence**: cosign signs a deterministic tarball; the bundle is verified immediately
  after signing and can be verified again offline.
- **Audit**: every state transition and run is recorded in Postgres.

See [docs/PRODUCTION.md](docs/PRODUCTION.md) and [docs/OPERATIONS.md](docs/OPERATIONS.md).

## GitHub App setup

Create a GitHub App with:

- Permissions: **Contents** read/write, **Pull requests** read/write, **Checks** read/write,
  **Metadata** read.
- Events: **Push**, **Pull request**, **Installation**, **Installation repositories**.
- Webhook URL: `https://<your-host>/webhooks/github`.
- Webhook secret: the value of `FULLCOWL_GITHUB_WEBHOOK_SECRET`.

Download the private key to `/run/secrets/github-app.pem` and set
`FULLCOWL_GITHUB_APP_ID`. GitHub's app JWT is RS256 with `iat`, `exp` (at most 10 minutes),
and `iss`; Fullcowl exchanges it for a short-lived installation token.

## Commands

| Command | Purpose |
|---|---|
| `fullcowl api` | Run the FastAPI server |
| `fullcowl worker` | Run the Temporal worker |
| `fullcowl migrate` | Apply Alembic migrations |
| `fullcowl seed` | Create a tenant and an API token |
| `fullcowl role --email ... --role ...` | Promote an OIDC user to `security_engineer` or `admin` |
| `fullcowl scan --tenant ... --repository ...` | Start a scan workflow |
| `fullcowl case --tenant ... --case ...` | Start or resume a case |
| `fullcowl status --case ...` | Query a case workflow |
| `fullcowl attest --tenant ... --case ...` | Retry attestation for a merged case |
| `fullcowl verify --bundle ... --blob ...` | Verify an evidence bundle |

## Development

The production stack is expected to be present. For unit checks:

```sh
pip install -e ".[dev]"
pytest -q
ruff check fullcowl tests
```

The package layout:

```
fullcowl/
  settings.py        typed environment configuration
  domain.py          states, findings, verification
  db.py              async Postgres + RLS context
  store.py           repository layer
  sarif.py           SARIF 2.1.0 normalization
  scanners.py        Semgrep, Trivy, Gitleaks
  sandbox.py         Docker + gVisor runner
  attest.py          in-toto + cosign
  policy.py          OPA client
  github.py          GitHub App, git, webhooks
  storage.py         S3/MinIO artifacts
  services.py        station implementations
  activities.py      Temporal activities
  workflows.py       durable case workflow
  worker.py          worker process
  api.py             FastAPI app and webhooks
  auth.py            OIDC sessions and API tokens
  cli.py             operator CLI
policies/            Rego policy and tests
migrations/          Alembic schema and RLS
deploy/              collector, Prometheus, Grafana, runner
```

## Design limits

- The fix source is pluggable. The production default accepts a known-good diff,
  file replacement, dependency upgrade, or a sandboxed patch command. A model-based
  patcher belongs behind the same `fix` contract; it is not assumed to be correct.
- Browser-driven UI is intentionally server-rendered and small. CI clients should use
  the JSON API with scoped tokens.
- The webhook receiver maps installations to tenants through
  `github_installations`; unknown installations are ignored.
- Firecracker is documented as a future isolation backend. The shipped backend is
  Docker with gVisor.

## Responsible use

Use Fullcowl only on repositories you own or are authorized to test. gVisor reduces the
risk of running untrusted code but is not a mathematical proof. Validate policy, scanner
rules, and evidence requirements for your environment before enabling automatic merge in
a production organization.

## License

MIT. See [LICENSE](LICENSE).
