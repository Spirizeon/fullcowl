# Production architecture and component contracts

This document records the upstream documentation used to design Fullcowl and the
contracts the implementation relies on. It is intentionally explicit: a change to any
of these contracts should be a reviewed change to this file and the adapter.

## Deployment shape

```
GitHub push / finding API
        |
        v
FastAPI (auth, webhooks, console)  ---> Temporal client
        |                                   |
        |                                   v
        |                            CaseWorkflow
        |                          /      |      \
        |                    activities  |   human signal
        |                          \      |      /
        v                           v     v     v
   Postgres (state, RLS) <--- services.py ---> OPA (decision)
                                      |
              +-----------------------+-----------------------+
              |                       |                       |
          scanners                Docker/gVisor            GitHub App
       Semgrep/Trivy/Gitleaks     sandbox runner          branch/PR/merge
              |                       |                       |
              +-----------------------+-----------------------+
                                      |
                              S3/MinIO + cosign/in-toto
```

The API and worker are separate processes built from the same image. The worker talks
to Docker through a restricted socket proxy. The API never executes repository code.

## Temporal

Documentation: <https://docs.temporal.io/develop/python>

Contracts used:

- Workflows are classes decorated with `@workflow.defn`; the entry point is
  `@workflow.run`.
- Activities are functions decorated with `@activity.defn`; they are invoked from
  workflows with `workflow.execute_activity(...)`.
- Every activity call has `start_to_close_timeout` and `schedule_to_close_timeout`.
  Long stations use a `RetryPolicy` with bounded attempts. Permanent validation errors
  are raised as `ApplicationError(..., non_retryable=True)`.
- Workflows must be deterministic. They do not perform I/O, call `time`, read
  environment configuration, or use randomness. The approval timeout is passed in the
  workflow input.
- Human decisions are signals (`approve`, `reject`, `close_false_positive`); current
  state is a query (`status`).
- The worker registers workflows and activities on a task queue. Fullcowl uses
  `fullcowl-cases` and `fullcowl-scans`.
- Case workflow IDs are deterministic: `case-<case_id>`. Scan workflow IDs include the
  repository and a nanosecond timestamp.

Implementation: `fullcowl/workflows.py`, `fullcowl/activities.py`,
`fullcowl/worker.py`, `fullcowl/orchestration.py`.

Why this shape: a scanner or GitHub outage must not lose a case. Temporal persists the
workflow state and retries activities without re-running the whole factory.

## PostgreSQL and psycopg 3

Documentation: <https://www.psycopg.org/psycopg3/docs/advanced/pool.html>

Contracts used:

- `AsyncConnectionPool(conninfo, open=False, kwargs={"row_factory": dict_row})`.
- `await pool.open(wait=True)` at process startup.
- Queries use `%s` placeholders, never string interpolation.
- JSONB values are wrapped in `psycopg.types.json.Jsonb`.
- Each transaction sets tenant context with
  `SELECT set_config('app.tenant_id', %s, true)`.
- Row-level security policies compare `tenant_id` to
  `nullif(current_setting('app.tenant_id', true), '')::uuid`. `FORCE ROW LEVEL SECURITY`
  prevents the table owner from bypassing the policy.
- Cross-tenant bootstrap/webhook lookups set `app.system = 'on'` locally. This is only
  used for installation-to-tenant mapping and seeding, never for case data.

Implementation: `fullcowl/db.py`, `fullcowl/store.py`,
`migrations/versions/0001_initial.py`, `migrations/versions/0002_rls.py`.

Why this shape: a missing tenant context must fail closed, not return every tenant's
rows. The local setting is discarded at transaction commit, so pooled connections cannot
leak context.

## SARIF 2.1.0

Documentation: <https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html>

Contracts used:

- A SARIF log has `version` and `runs[]`.
- Tool identity is `runs[].tool.driver.name`; rules are
  `runs[].tool.driver.rules[]` keyed by `id`.
- A result is `runs[].results[]` with `ruleId`, `level`, `message.text`,
  `locations[].physicalLocation.artifactLocation.uri`, and
  `locations[].physicalLocation.region.startLine/endLine`.
- `partialFingerprints` (for example `primaryLocationLineHash`) is preferred over a
  line-based hash. This keeps identity stable when the patch shifts line numbers.
- `properties["security-severity"]` is used when present. Otherwise `error` maps to
  high, `warning` to medium, and `note` to low.

Implementation: `fullcowl/sarif.py`.

## Semgrep

Documentation: <https://semgrep.dev/docs/cli-reference>

Command used:

```sh
semgrep scan \
  --config p/default \
  --sarif \
  --output <out.sarif> \
  --metrics=off \
  --disable-version-check \
  --no-git-ignore \
  --quiet <repo>
```

Exit code `0` means no findings and `1` means findings. Other codes are errors. Fullcowl
treats both `0` and `1` as a successful scan and parses the SARIF file. The rule config is
per-repository (`scanner_config.semgrep.config`) so teams can pin a local ruleset or a
registry pack.

Implementation: `fullcowl/scanners.py`.

## Trivy

Documentation: <https://trivy.dev/latest/docs/configuration/reporting/>

Command used:

```sh
trivy fs \
  --scanners vuln,secret,misconfig \
  --format sarif \
  --output <out.sarif> \
  --quiet --no-progress \
  --cache-dir <cache> \
  --timeout <seconds> \
  <repo>
```

Trivy's SARIF output is parsed with the same normalizer as Semgrep. The scanner list is
configurable per repository. Trivy's database update is allowed to use the network from
the scanner process; repository code is never executed.

Implementation: `fullcowl/scanners.py`.

## Gitleaks

Documentation: <https://github.com/gitleaks/gitleaks>

Command used:

```sh
gitleaks dir <repo> \
  --report-format sarif \
  --report-path <out.sarif> \
  --exit-code 0 \
  --no-banner \
  --redact \
  --log-level error \
  --max-target-megabytes 10
```

`--exit-code 0` keeps a leak from being confused with an execution failure; the SARIF
report is the source of truth. Fullcowl never patches a secret. A Gitleaks finding is
escalated to `NEEDS_HUMAN` with an instruction to rotate the credential.

Implementation: `fullcowl/scanners.py`, `fullcowl/services.py`.

## Docker and gVisor

Documentation: <https://gvisor.dev/docs/user_guide/quick_start/docker/>

Contracts used:

- gVisor registers a Docker runtime named `runsc`; containers opt in with
  `docker run --runtime=runsc`.
- The sandbox uses `--network=none`, `--read-only`, `--cap-drop=ALL`,
  `--security-opt=no-new-privileges`, `--pids-limit`, `--memory`, `--cpus`, a tmpfs for
  `/tmp`, and a non-root UID.
- A disposable host workspace is mounted at `/workspace`. The original clone is never
  the only copy; verification re-clones and re-applies the patch artifact.
- The worker is given a Docker socket proxy with only the APIs it needs
  (containers, images, exec, volumes, networks, info). It is not given the full socket.

Implementation: `fullcowl/sandbox.py`, `docker-compose.yml`, `deploy/runner/Dockerfile`.

Firecracker is not the shipped backend. If it is added, the same `SandboxSpec` contract
applies: disposable workspace, no ambient network, bounded time and resources, and no
access to the host Docker socket. See
<https://github.com/firecracker-microvm/firecracker/blob/main/docs/getting-started.md>
for the KVM and jailer requirements.

## OPA / Rego

Documentation: <https://www.openpolicyagent.org/docs/latest/rest-api/>

Contracts used:

- Decision query: `POST http://opa:8181/v1/data/fullcowl/decision`.
- Request body: `{"input": {...}}`.
- Response body: `{"result": {"allow": bool, "reasons": [string], "obligations": {...}}}`.
- An undefined result, an OPA timeout, or a non-2xx response is a denial. Fullcowl fails
  closed.
- The policy has separate actions: `triage`, `prove`, `patch`, `verify`, `approve`,
  `attest`.
- Secrets (`gitleaks`) are denied at triage. `approve` requires an allowed role, a
  `READY` case, and a passing verification report. `patch` enforces the diff line limit
  and optional path allowlist.

Implementation: `policies/fullcowl.rego`, `policies/data.json`,
`policies/fullcowl_test.rego`, `fullcowl/policy.py`.

Run policy tests:

```sh
opa test policies -v
```

## Sigstore cosign and in-toto

Documentation:

- <https://docs.sigstore.dev/cosign/signing/other_types/>
- <https://github.com/sigstore/cosign/blob/main/doc/cosign_attest-blob.md>
- <https://github.com/sigstore/cosign/blob/main/doc/cosign_verify-blob-attestation.md>
- <https://in-toto.io/Statement/v1>

Contracts used:

- The evidence tarball is deterministic: sorted file names, mtime `0`, uid/gid `0`,
  root ownership, mode `0644`.
- The in-toto statement has `_type = "https://in-toto.io/Statement/v1"`, a `subject`
  array with `name` and `digest.sha256`, a `predicateType`, and a `predicate` object.
- Signing uses `cosign attest-blob`:

  ```sh
  cosign attest-blob --yes \
    --key cosign.key \
    --predicate predicate.json \
    --type https://fullcowl.dev/attestation/v1 \
    --bundle attestation.sigstore.json \
    evidence.tar.gz
  ```

  For keyless signing, omit `--key` and provide an ambient OIDC token.

- Verification uses `cosign verify-blob-attestation`:

  ```sh
  cosign verify-blob-attestation \
    --bundle attestation.sigstore.json \
    --key cosign.pub \
    --type https://fullcowl.dev/attestation/v1 \
    evidence.tar.gz
  ```

  For keyless verification, use `--certificate-identity` and
  `--certificate-oidc-issuer`.

Implementation: `fullcowl/attest.py`.

The bundle is verified immediately after signing. A failed verification fails the
attestation activity rather than recording a false success.

## GitHub App

Documentation:

- <https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app>
- <https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation>
- <https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries>

Contracts used:

- The app JWT is RS256 with `iat`, `exp`, and `iss`. `exp` is at most 10 minutes in the
  future. Fullcowl uses `iat = now - 60`, `exp = now + 540`.
- The JWT is exchanged at
  `POST /app/installations/{installation_id}/access_tokens` for an installation token.
  Tokens are cached for 50 minutes.
- Pull requests use `POST /repos/{owner}/{repo}/pulls`; merge uses
  `PUT /repos/{owner}/{repo}/pulls/{number}/merge` with `merge_method: "squash"`.
- Check runs use `POST /repos/{owner}/{repo}/check-runs`.
- Webhooks are validated with `X-Hub-Signature-256`, an HMAC-SHA256 over the raw request
  body, compared in constant time.
- Git authentication uses `http.https://github.com/.extraheader` with a basic
  authorization value, so the token is not written into the repository remote.

Implementation: `fullcowl/github.py`, `fullcowl/api.py`.

## Authentication and tenancy

Documentation:

- <https://docs.authlib.org/en/latest/client/starlette.html>
- <https://www.starlette.io/middleware/#sessionmiddleware>

Contracts used:

- Browser users authenticate with OIDC through Authlib. The session stores the tenant,
  user id, subject, email, and role.
- CI clients use `Authorization: Bearer fc_...` or `X-API-Key`. Only
  `sha256(pepper + token)` is stored.
- Roles: `admin`, `security_engineer`, `developer`, `auditor`. Approval requires
  `admin` or `security_engineer`.
- API tokens cannot approve a case. A token can trigger scans and ingest findings; an
  approval must be attributable to a human identity.
- The default tenant is `FULLCOWL_DEFAULT_TENANT`; OIDC users are provisioned into it on
  first login.

Implementation: `fullcowl/auth.py`, `fullcowl/api.py`.

## OpenTelemetry

Documentation: <https://opentelemetry.io/docs/languages/python/>

Contracts used:

- A `TracerProvider` with a `BatchSpanProcessor` exports OTLP/gRPC to
  `FULLCOWL_OTEL_ENDPOINT` (the collector).
- FastAPI and httpx are auto-instrumented.
- The collector exports traces to Jaeger and metrics to Prometheus.
- `FULLCOWL_OTEL_ENABLED=false` disables export for restricted environments.

Implementation: `fullcowl/observability.py`, `deploy/otel-collector-config.yaml`.

## Object storage

Documentation: <https://min.io/docs/minio/linux/developers/python/API.html>

Contracts used:

- boto3 with path-style addressing and SigV4 works against MinIO and S3.
- Keys are content-addressed by tenant and case:
  `tenants/<tenant>/cases/<case>/<kind>/<name>`.
- The database stores the `s3://` URI and sha256 digest; the bundle remains in object
  storage.
- Downloads use short-lived presigned URLs.

Implementation: `fullcowl/storage.py`.

## Failure semantics

| Failure | Result |
|---|---|
| Scanner binary missing | Scan error recorded; case is not created from that scanner |
| Repro passes before fix | `UNPROVEN` |
| No fix configured | `NEEDS_HUMAN` |
| Patch does not apply | `NEEDS_HUMAN` |
| Diff too large / path denied | `NEEDS_REWORK` |
| Verification oracle fails | `NEEDS_REWORK` |
| OPA unavailable or undefined | `NEEDS_HUMAN` (fail closed) |
| Secret finding | `NEEDS_HUMAN` (rotate credential) |
| Approval timeout | `NEEDS_HUMAN` |
| Merge conflict or GitHub refusal | `NEEDS_HUMAN`; PR is left for a human |
| cosign verification fails | `NEEDS_HUMAN`; no attestation is recorded |

## Operational checks

- `GET /healthz` is liveness.
- `GET /readyz` checks Postgres.
- `GET /metrics` exposes Prometheus metrics.
- Temporal UI shows workflow history and pending approvals.
- Jaeger shows API and activity traces.
- MinIO holds patches and evidence; back up the bucket and Postgres together.

See [OPERATIONS.md](OPERATIONS.md) for runbooks.
