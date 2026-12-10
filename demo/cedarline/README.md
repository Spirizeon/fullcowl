# Cedarline Health (demo tenant)

A fictional healthcare scheduling company used to exercise the Fullcowl
fix factory end to end.

## People

| User | Role | Can approve |
|---|---|---|
| dana | CISO | policy only |
| priya | AppSec lead | api, worker, shared-lib |
| marcus | Platform engineer | no (runs the factory) |
| elena | Backend lead, api | api |
| tom | Backend lead, worker | worker |
| sam | SRE | no |
| auditor | External auditor | read-only |

## Repositories

| Repo | Language | In scope | Demo purpose |
|---|---|---|---|
| `api` | Python | yes | IDOR, path traversal, secret, false positive |
| `worker` | Python | yes | SQL injection, traversal variant |
| `shared-lib` | Python | yes | vulnerable dependency |
| `web` | TypeScript | no | shows scoping |

## The seven seeded cases

1. `api-idor` — fixed, approved by Elena.
2. `worker-sqli` — fixed, approved by Tom.
3. `shared-lib-pyyaml` — dependency bump, approved by Priya.
4. `api-traversal` — fixed, approved by Elena.
5. `worker-traversal` — variant of #4, approved by Tom.
6. `api-secret` — escalated, rotation required.
7. `api-eval-fp` — unproven, closed as a false positive.

Everything here is fake. The AWS key is AWS's published example value and
does not grant access. The pinned `PyYAML==5.1` in `shared-lib` is also
intentional: it is the vulnerable dependency the demo proves and upgrades.
GitHub may raise a Dependabot alert for it; that alert is the demo working as
intended.
