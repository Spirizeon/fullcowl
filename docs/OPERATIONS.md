# Operations

## First boot

1. Install Docker and gVisor on the worker host:

   ```sh
   # Follow the distribution instructions at https://gvisor.dev/docs/user_guide/install/
   sudo runsc install
   sudo systemctl restart docker
   docker info --format '{{json .Runtimes}}' | jq
   ```

   The output must contain `runsc`.

2. Build the runner image:

   ```sh
   make runner
   ```

3. Copy and edit the environment:

   ```sh
   cp .env.example .env
   ```

   At minimum set:

   - `FULLCOWL_SESSION_SECRET`
   - `FULLCOWL_API_TOKEN_PEPPER`
   - `FULLCOWL_GITHUB_APP_ID`
   - `FULLCOWL_GITHUB_PRIVATE_KEY_PATH`
   - `FULLCOWL_GITHUB_WEBHOOK_SECRET`
   - `FULLCOWL_OIDC_*`
   - `FULLCOWL_COSIGN_KEY` / `FULLCOWL_COSIGN_PUB` or keyless settings

4. Start:

   ```sh
   docker compose up --build
   ```

5. Create a bootstrap token:

   ```sh
   docker compose exec api python -m fullcowl seed --tenant default --name bootstrap --scope admin
   ```

6. Open <http://localhost:8000>, sign in with OIDC, and register a repository.

## Secrets

Do not commit `.env` or private keys. Mount secrets read-only:

```yaml
volumes:
  - /etc/fullcowl/github-app.pem:/run/secrets/github-app.pem:ro
  - /etc/fullcowl/cosign.key:/run/secrets/cosign.key:ro
  - /etc/fullcowl/cosign.pub:/run/secrets/cosign.pub:ro
```

The compose file uses development defaults for Postgres, MinIO, and Grafana. Replace
them in production and put the stack behind a TLS-terminating reverse proxy.

## Backups

Back up these together; a case is not recoverable from only one:

- Postgres (`pg_dump -Fc fullcowl`)
- The MinIO/S3 bucket (patches, evidence tarballs, Sigstore bundles)
- The cosign public key and, if used, the signing key

Test restore by verifying an old evidence bundle with the restored bucket and public key.

## Approval operations

- Pending cases are `READY` in the console and Temporal UI.
- Approvals are signals to `case-<case_id>`.
- If a workflow has already closed, use the API's reject/close fallback; the service
  records the approval and state directly.
- A `NEEDS_HUMAN` case has a `reason` in the case record and a `blocked` audit event.
  Resolve the cause, then start the case again:

  ```sh
  fullcowl case --tenant default --case <case_id>
  ```

## gVisor troubleshooting

- `runtime runsc is not registered`: `runsc install` did not update Docker, or Docker was
  not restarted.
- `permission denied` on the workspace: the worker and sandbox must use UID `10001`
  (`SandboxSpec.user`). Check volume ownership.
- Container exits before tests: inspect the activity's `runs.detail` and the container
  logs. The sandbox uses `--network=none`; tests that need the network must declare a
  network explicitly in the repro/fix spec, and that is a policy decision.
- `docker: Error response from daemon: ... pids`: increase
  `FULLCOWL_SANDBOX_PIDS_LIMIT` only after reviewing the test suite.

## Keyless Sigstore

For keyless signing, run the worker with access to an OIDC identity token and set:

```env
FULLCOWL_COSIGN_KEYLESS=true
FULLCOWL_COSIGN_IDENTITY=https://github.com/org/repo/.github/workflows/fullcowl.yml@refs/heads/main
FULLCOWL_COSIGN_OIDC_ISSUER=https://token.actions.githubusercontent.com
```

The identity and issuer are also required for verification. Without them, keyless
verification is refused.

## Scanner operations

- Semgrep registry configs require network access from the worker. Use a pinned local
  ruleset (`scanner_config.semgrep.config`) for air-gapped deployments.
- Trivy updates its vulnerability database through the cache directory. Persist
  `scannercache`.
- Gitleaks is run with `--redact`; raw secrets should not appear in logs. Rotate any
  credential that was exposed before the case was opened.

## Scaling

- Scale workers horizontally; Temporal distributes activities. Keep one worker per
  Docker host unless the socket proxy is shared.
- Sandbox concurrency is bounded by `max_concurrent_activities=4`; raise it only with
  CPU and memory headroom.
- Scans run on a separate task queue (`fullcowl-scans`) so long scans do not starve case
  stations.
- Postgres RLS is per transaction; do not use a shared session for tenant data.

## Incident checklist

1. Stop the worker (`docker compose stop worker`) to halt new sandbox execution.
2. Revoke the GitHub App installation token by rotating the app private key if it leaked.
3. Revoke API tokens by setting `revoked_at`.
4. Preserve Postgres and the evidence bucket before changing state.
5. For a bad merge, revert the merge commit in GitHub and open a new case for the
   regression. Do not delete the attestation.
