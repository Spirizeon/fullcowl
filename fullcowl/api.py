"""FastAPI application: API, webhook receiver, and server-rendered console."""
from __future__ import annotations

import json
import shlex
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from . import orchestration, services
from .auth import (
    Principal,
    build_oauth,
    csrf_token,
    hash_token,
    new_api_token,
    principal_from_request,
    session_user,
    verify_csrf,
)
from .github import verify_webhook
from .observability import configure_logging, configure_telemetry
from .runtime import Runtime, build_runtime, close_runtime
from .schemas import (
    DecisionRequest,
    FindingIngest,
    RepositoryCreate,
    ScanRequest,
    TokenCreate,
)
from .settings import get_settings

settings = get_settings()
configure_logging(settings)

PACKAGE_DIR = Path(__file__).parent
templates = Jinja2Templates(directory=str(PACKAGE_DIR / "templates"))


@asynccontextmanager
async def lifespan(app: FastAPI):
    runtime = await build_runtime(settings, with_temporal=True)
    app.state.runtime = runtime
    yield
    await close_runtime(runtime)


app = FastAPI(
    title="Fullcowl",
    version="0.2.0",
    description="Prove, patch, verify, approve, and attest vulnerability fixes.",
    lifespan=lifespan,
)
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.session_secret.get_secret_value(),
    same_site="lax",
    https_only=settings.is_production,
)
if settings.cors_origin_list:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
app.mount("/static", StaticFiles(directory=str(PACKAGE_DIR / "static")), name="static")
configure_telemetry(settings, app)
oauth = build_oauth(settings)

if settings.metrics_enabled:
    try:
        from prometheus_fastapi_instrumentator import Instrumentator

        Instrumentator().instrument(app).expose(app, endpoint="/metrics", include_in_schema=False)
    except ImportError:
        pass


def runtime_of(request: Request) -> Runtime:
    return request.app.state.runtime


async def current_principal(request: Request) -> Principal:
    cached = getattr(request.state, "principal", None)
    if cached:
        return cached
    principal = await principal_from_request(request, runtime_of(request).store, settings)
    request.state.principal = principal
    return principal


def require_decision_role(principal: Principal) -> None:
    if principal.is_api_token:
        if "admin" in principal.scopes or "security_engineer" in principal.scopes:
            return
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="token scope denied")
    if principal.role not in {"admin", "security_engineer"}:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="role denied")


def render(request: Request, name: str, **context):
    return templates.TemplateResponse(name, {"request": request, **context})


# ---------------------------------------------------------------------------
# Health and identity
# ---------------------------------------------------------------------------
@app.get("/healthz", include_in_schema=False)
async def healthz():
    return {"status": "ok"}


@app.get("/readyz", include_in_schema=False)
async def readyz(request: Request):
    runtime = runtime_of(request)
    try:
        async with runtime.db.transaction() as conn:
            await conn.execute("SELECT 1")
    except Exception as exc:
        return JSONResponse({"status": "not-ready", "error": str(exc)}, status_code=503)
    return {"status": "ready"}


@app.get("/api/v1/whoami")
async def whoami(principal: Principal = Depends(current_principal)):
    return {
        "tenant_id": principal.tenant_id,
        "subject": principal.subject,
        "email": principal.email,
        "role": principal.role,
        "scopes": list(principal.scopes),
        "api_token": principal.is_api_token,
    }


# ---------------------------------------------------------------------------
# Web console
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request, state: str | None = None, repository_id: str | None = None):
    try:
        principal = await current_principal(request)
    except HTTPException:
        return RedirectResponse("/login", status_code=303)
    runtime = runtime_of(request)
    counts = await runtime.store.dashboard_counts(principal.tenant_id)
    cases = await runtime.store.list_cases(
        principal.tenant_id,
        state=state,
        repository_id=repository_id,
        limit=50,
    )
    repositories = await runtime.store.list_repositories(principal.tenant_id)
    tokens = await runtime.store.list_api_tokens(principal.tenant_id) if principal.role == "admin" else []
    return render(
        request,
        "dashboard.html",
        principal=principal,
        counts=counts,
        cases=cases,
        repositories=repositories,
        tokens=tokens,
        selected_state=state or "",
        selected_repository=repository_id or "",
        error=request.query_params.get("error"),
        success=request.query_params.get("success") or request.session.pop("dashboard_success", None),
        new_api_token=request.session.pop("new_api_token", None),
        new_api_token_name=request.session.pop("new_api_token_name", None),
        csrf=csrf_token(request),
    )


@app.get("/demo", response_class=HTMLResponse)
async def dashboard_demo(request: Request):
    return render(request, "dashboard_demo.html", principal=None)


def _form_json(form, name: str, default: dict | None = None) -> dict:
    raw = str(form.get(name) or "").strip()
    if not raw:
        return default or {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"invalid JSON for {name}: {exc.msg}")
    if not isinstance(value, dict):
        raise HTTPException(status_code=400, detail=f"{name} must be a JSON object")
    return value


@app.post("/repositories")
async def repository_form(request: Request):
    principal = await current_principal(request)
    require_decision_role(principal)
    if principal.is_api_token:
        raise HTTPException(status_code=403, detail="repository management requires a human session")
    form = await request.form()
    verify_csrf(request, str(form.get("csrf") or ""))
    owner = str(form.get("owner") or "").strip()
    name = str(form.get("name") or "").strip()
    if not owner or not name:
        raise HTTPException(status_code=400, detail="owner and repository name are required")
    try:
        installation_id = int(str(form.get("installation_id") or "0"))
    except ValueError:
        raise HTTPException(status_code=400, detail="installation_id must be an integer")
    if installation_id <= 0:
        raise HTTPException(status_code=400, detail="installation_id is required")
    test_command_raw = str(form.get("test_command") or "").strip()
    test_command = shlex.split(test_command_raw) if test_command_raw else None
    runtime = runtime_of(request)
    existing = await runtime.store.get_repository_by_name(principal.tenant_id, owner, name)
    existing_config = dict(existing.get("scanner_config") or {}) if existing else {}
    scanner_config = dict(existing_config)
    for scanner in ("semgrep", "trivy", "gitleaks"):
        section = dict(scanner_config.get(scanner) or {})
        section["enabled"] = str(form.get(f"scanner_{scanner}") or "") == "on"
        scanner_config[scanner] = section
    await runtime.store.upsert_installation(principal.tenant_id, installation_id, owner)
    await runtime.store.upsert_repository(
        principal.tenant_id,
        owner=owner,
        name=name,
        installation_id=installation_id,
        default_branch=str(form.get("default_branch") or "main").strip() or "main",
        enabled=str(form.get("enabled") or "") == "on",
        scanner_config=scanner_config,
        sandbox_image=str(form.get("sandbox_image") or "").strip() or None,
        test_command=test_command,
    )
    return RedirectResponse("/#repositories", status_code=303)


@app.post("/scans")
async def scan_form(request: Request):
    principal = await current_principal(request)
    require_decision_role(principal)
    if principal.is_api_token:
        raise HTTPException(status_code=403, detail="scan management requires a human session")
    form = await request.form()
    verify_csrf(request, str(form.get("csrf") or ""))
    runtime = runtime_of(request)
    repository_id = str(form.get("repository_id") or "")
    repository = await runtime.store.get_repository(principal.tenant_id, repository_id)
    if not repository:
        return RedirectResponse("/?error=repository%20not%20found", status_code=303)
    workflow_id = await orchestration.start_repository_scan(
        runtime,
        principal.tenant_id,
        repository_id,
        str(form.get("ref") or repository["default_branch"]),
    )
    return RedirectResponse(f"/?success=scan%20started%3A%20{workflow_id}", status_code=303)


@app.post("/findings")
async def finding_form(request: Request):
    principal = await current_principal(request)
    require_decision_role(principal)
    if principal.is_api_token:
        raise HTTPException(status_code=403, detail="finding management requires a human session")
    form = await request.form()
    verify_csrf(request, str(form.get("csrf") or ""))
    runtime = runtime_of(request)
    repository_id = str(form.get("repository_id") or "")
    repository = await runtime.store.get_repository(principal.tenant_id, repository_id)
    if not repository:
        return RedirectResponse("/?error=repository%20not%20found", status_code=303)
    try:
        start_line = int(str(form.get("start_line") or "0") or 0)
    except ValueError:
        raise HTTPException(status_code=400, detail="start_line must be an integer")
    payload = {
        "scanner": str(form.get("scanner") or "ingest").strip() or "ingest",
        "rule_id": str(form.get("rule_id") or "").strip(),
        "severity": str(form.get("severity") or "medium").strip(),
        "title": str(form.get("title") or "").strip()
        or str(form.get("rule_id") or "").strip(),
        "description": str(form.get("description") or "").strip(),
        "path": str(form.get("path") or "").strip(),
        "start_line": start_line,
        "snippet": str(form.get("snippet") or "").strip(),
        "tier": str(form.get("tier") or "T2").strip(),
        "repro": _form_json(form, "repro"),
        "fix": _form_json(form, "fix"),
    }
    if not payload["rule_id"]:
        raise HTTPException(status_code=400, detail="rule_id is required")
    result = await services.ingest_finding(runtime, principal.tenant_id, repository_id, payload)
    if result["created"]:
        await orchestration.start_case(runtime, principal.tenant_id, str(result["case"]["id"]))
    return RedirectResponse("/?success=finding%20ingested", status_code=303)


@app.post("/tokens")
async def token_form(request: Request):
    principal = await current_principal(request)
    if principal.is_api_token:
        raise HTTPException(status_code=403, detail="token management requires a human session")
    if principal.role != "admin":
        raise HTTPException(status_code=403, detail="admin role required")
    form = await request.form()
    verify_csrf(request, str(form.get("csrf") or ""))
    name = str(form.get("name") or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="token name is required")
    scopes = [str(scope) for scope in form.getlist("scopes")]
    if not scopes:
        scopes = ["security_engineer"]
    runtime = runtime_of(request)
    token = new_api_token()
    await runtime.store.create_api_token(
        principal.tenant_id,
        name,
        hash_token(settings, token),
        scopes,
        principal.user_id,
    )
    request.session["new_api_token"] = token
    request.session["new_api_token_name"] = name
    return RedirectResponse("/#tokens", status_code=303)


@app.post("/tokens/{token_id}/revoke")
async def revoke_token_form(request: Request, token_id: str):
    principal = await current_principal(request)
    if principal.is_api_token or principal.role != "admin":
        raise HTTPException(status_code=403, detail="admin role required")
    form = await request.form()
    verify_csrf(request, str(form.get("csrf") or ""))
    await runtime_of(request).store.revoke_api_token(principal.tenant_id, token_id)
    return RedirectResponse("/#tokens", status_code=303)


@app.get("/cases/{case_id}", response_class=HTMLResponse)
async def case_page(request: Request, case_id: str):
    try:
        principal = await current_principal(request)
    except HTTPException:
        return RedirectResponse("/login", status_code=303)
    runtime = runtime_of(request)
    detail = await runtime.store.get_case_detail(principal.tenant_id, case_id)
    if not detail:
        raise HTTPException(status_code=404, detail="case not found")
    wf_status = await orchestration.case_status(runtime, case_id)
    return render(
        request,
        "case.html",
        principal=principal,
        detail=detail,
        wf_status=wf_status,
        csrf=csrf_token(request),
        error=request.query_params.get("error"),
    )


@app.post("/cases/{case_id}/decision")
async def case_decision_form(request: Request, case_id: str):
    principal = await current_principal(request)
    require_decision_role(principal)
    form = await request.form()
    verify_csrf(request, str(form.get("csrf") or ""))
    decision = str(form.get("decision") or "")
    reason = str(form.get("reason") or "")
    runtime = runtime_of(request)
    try:
        await _decide(runtime, principal, case_id, decision, reason)
    except Exception as exc:
        return RedirectResponse(f"/cases/{case_id}?error={str(exc)[:300]}", status_code=303)
    return RedirectResponse(f"/cases/{case_id}", status_code=303)


@app.get("/login", response_class=HTMLResponse)
async def login(request: Request):
    return render(request, "login.html", oidc_enabled=bool(settings.oidc_discovery_url))


@app.get("/auth/login")
async def auth_login(request: Request):
    if not settings.oidc_discovery_url:
        raise HTTPException(status_code=503, detail="OIDC is not configured")
    redirect_uri = str(request.url_for("auth_callback"))
    return await oauth.oidc.authorize_redirect(request, redirect_uri)


@app.get("/auth/callback", name="auth_callback")
async def auth_callback(request: Request):
    if not settings.oidc_discovery_url:
        raise HTTPException(status_code=503, detail="OIDC is not configured")
    token = await oauth.oidc.authorize_access_token(request)
    userinfo = token.get("userinfo") or {}
    if not userinfo:
        userinfo = await oauth.oidc.userinfo(token=token)
    subject = str(userinfo.get("sub") or "")
    if not subject:
        raise HTTPException(status_code=400, detail="OIDC response did not contain a subject")
    email = str(userinfo.get("email") or userinfo.get("preferred_username") or subject)
    name = str(userinfo.get("name") or email)
    runtime = runtime_of(request)
    tenant = await runtime.store.get_tenant_by_slug(settings.default_tenant)
    if not tenant:
        tenant = await runtime.store.create_tenant(settings.default_tenant, settings.default_tenant)
    user = await runtime.store.upsert_user(str(tenant["id"]), subject, email, name)
    request.session["user"] = session_user(user)
    request.session.pop("csrf", None)
    return RedirectResponse("/", status_code=303)


@app.get("/auth/logout")
async def auth_logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


# ---------------------------------------------------------------------------
# JSON API
# ---------------------------------------------------------------------------
@app.get("/api/v1/cases")
async def list_cases(
    request: Request,
    state: str | None = None,
    repository_id: str | None = None,
    limit: int = 100,
    offset: int = 0,
    principal: Principal = Depends(current_principal),
):
    runtime = runtime_of(request)
    cases = await runtime.store.list_cases(
        principal.tenant_id,
        state=state,
        repository_id=repository_id,
        limit=min(max(limit, 1), 500),
        offset=max(offset, 0),
    )
    return {"cases": cases}


@app.get("/api/v1/cases/{case_id}")
async def get_case(request: Request, case_id: str, principal: Principal = Depends(current_principal)):
    runtime = runtime_of(request)
    detail = await runtime.store.get_case_detail(principal.tenant_id, case_id)
    if not detail:
        raise HTTPException(status_code=404, detail="case not found")
    detail["workflow"] = await orchestration.case_status(runtime, case_id)
    return detail


@app.post("/api/v1/cases/{case_id}/decision", status_code=202)
async def decide_case(
    request: Request,
    case_id: str,
    body: DecisionRequest,
    principal: Principal = Depends(current_principal),
):
    require_decision_role(principal)
    runtime = runtime_of(request)
    result = await _decide(runtime, principal, case_id, body.decision, body.reason)
    return result


async def _decide(
    runtime: Runtime, principal: Principal, case_id: str, decision: str, reason: str
) -> dict:
    case = await runtime.store.get_case(principal.tenant_id, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="case not found")
    actor_id = principal.user_id or principal.subject
    if decision == "approve":
        if principal.is_api_token and principal.user_id is None:
            # An API token can carry a scope, but approvals must be attributable
            # to a human identity. Refuse rather than inventing an approver.
            raise HTTPException(status_code=403, detail="approval requires a human session")
        await orchestration.signal_approve(
            runtime, case_id, actor_id, principal.email, reason
        )
        return {"status": "signal-sent", "decision": "approve"}
    if decision == "reject":
        try:
            await orchestration.signal_reject(runtime, case_id, actor_id, principal.email, reason)
            return {"status": "signal-sent", "decision": "reject"}
        except Exception:
            updated = await services.reject(
                runtime, principal.tenant_id, case_id, actor_id, principal.email, reason
            )
            return {"status": "recorded", "case": updated}
    if decision == "close_false_positive":
        try:
            await orchestration.signal_close(runtime, case_id, actor_id, principal.email, reason)
            return {"status": "signal-sent", "decision": "close_false_positive"}
        except Exception:
            updated = await services.close_false_positive(
                runtime, principal.tenant_id, case_id, actor_id, principal.email, reason
            )
            return {"status": "recorded", "case": updated}
    raise HTTPException(status_code=400, detail="unknown decision")


@app.post("/api/v1/repositories", status_code=201)
async def create_repository(
    request: Request,
    body: RepositoryCreate,
    principal: Principal = Depends(current_principal),
):
    require_decision_role(principal)
    runtime = runtime_of(request)
    await runtime.store.upsert_installation(
        principal.tenant_id, body.installation_id, body.owner
    )
    repository = await runtime.store.upsert_repository(
        principal.tenant_id,
        owner=body.owner,
        name=body.name,
        installation_id=body.installation_id,
        default_branch=body.default_branch,
        enabled=body.enabled,
        scanner_config=body.scanner_config,
        sandbox_image=body.sandbox_image,
        test_command=body.test_command,
    )
    return {"repository": repository}


@app.get("/api/v1/repositories")
async def list_repositories(request: Request, principal: Principal = Depends(current_principal)):
    return {"repositories": await runtime_of(request).store.list_repositories(principal.tenant_id)}


@app.post("/api/v1/repositories/{repository_id}/findings", status_code=201)
async def ingest_finding(
    request: Request,
    repository_id: str,
    body: FindingIngest,
    principal: Principal = Depends(current_principal),
):
    runtime = runtime_of(request)
    result = await services.ingest_finding(
        runtime, principal.tenant_id, repository_id, body.model_dump()
    )
    if result["created"]:
        await orchestration.start_case(
            runtime, principal.tenant_id, str(result["case"]["id"])
        )
    return result


@app.post("/api/v1/scans", status_code=202)
async def start_scan(
    request: Request,
    body: ScanRequest,
    principal: Principal = Depends(current_principal),
):
    require_decision_role(principal)
    runtime = runtime_of(request)
    repository = await runtime.store.get_repository(principal.tenant_id, body.repository_id)
    if not repository:
        raise HTTPException(status_code=404, detail="repository not found")
    workflow_id = await orchestration.start_repository_scan(
        runtime,
        principal.tenant_id,
        body.repository_id,
        body.ref or repository["default_branch"],
    )
    return {"workflow_id": workflow_id}


@app.get("/api/v1/cases/{case_id}/artifacts/{artifact_id}/download")
async def download_artifact(
    request: Request,
    case_id: str,
    artifact_id: str,
    principal: Principal = Depends(current_principal),
):
    runtime = runtime_of(request)
    artifact = await runtime.store.get_artifact(principal.tenant_id, artifact_id)
    if not artifact or str(artifact.get("case_id")) != str(case_id):
        raise HTTPException(status_code=404, detail="artifact not found")
    key = artifact["uri"]
    prefix = f"s3://{runtime.settings.s3_bucket}/"
    if not key.startswith(prefix):
        raise HTTPException(status_code=500, detail="artifact URI is misconfigured")
    url = await runtime.artifacts.presign(key[len(prefix):])
    return RedirectResponse(url)


@app.post("/api/v1/tokens", status_code=201)
async def create_token(
    request: Request,
    body: TokenCreate,
    principal: Principal = Depends(current_principal),
):
    if not (principal.role == "admin" or "admin" in principal.scopes):
        raise HTTPException(status_code=403, detail="admin role required")
    runtime = runtime_of(request)
    token = new_api_token()
    row = await runtime.store.create_api_token(
        principal.tenant_id,
        body.name,
        hash_token(settings, token),
        body.scopes,
        principal.user_id,
    )
    return {"token": token, "record": row, "warning": "this token is shown once"}


# ---------------------------------------------------------------------------
# GitHub webhooks
# ---------------------------------------------------------------------------
@app.post("/webhooks/github")
async def github_webhook(request: Request):
    body = await request.body()
    secret = settings.github_webhook_secret.get_secret_value()
    if not secret:
        raise HTTPException(status_code=503, detail="GitHub webhook secret is not configured")
    signature = request.headers.get("x-hub-signature-256")
    if not verify_webhook(secret, body, signature):
        raise HTTPException(status_code=401, detail="invalid webhook signature")
    event = request.headers.get("x-github-event", "")
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="invalid JSON")
    if event == "ping":
        return {"ok": True}
    runtime = runtime_of(request)
    installation_id = (payload.get("installation") or {}).get("id")
    repository_payload = payload.get("repository") or {}
    if not installation_id or not repository_payload:
        return {"ok": True, "ignored": "no installation or repository"}
    tenant_id = await runtime.store.get_installation_tenant(int(installation_id))
    if not tenant_id:
        return {"ok": True, "ignored": "installation is not mapped to a tenant"}
    owner = (repository_payload.get("owner") or {}).get("login") or repository_payload.get("full_name", "/").split("/")[0]
    name = repository_payload.get("name") or repository_payload.get("full_name", "/").split("/")[-1]
    repository = await runtime.store.get_repository_by_name(tenant_id, owner, name)
    if not repository:
        return {"ok": True, "ignored": "repository is not registered"}

    if event == "push":
        ref = str(payload.get("ref") or "").removeprefix("refs/heads/")
        if not ref:
            return {"ok": True, "ignored": "no branch ref"}
        workflow_id = await orchestration.start_repository_scan(
            runtime, tenant_id, str(repository["id"]), ref
        )
        return {"ok": True, "workflow_id": workflow_id}
    if event == "pull_request":
        pr = payload.get("pull_request") or {}
        if pr.get("merged"):
            case = await runtime.store.get_case_by_pull_request(
                tenant_id, repository["id"], int(pr.get("number", 0))
            )
            if case:
                await runtime.store.add_event(
                    tenant_id,
                    case_id=case["id"],
                    event_type="pull_request_merged_externally",
                    payload={"pr": pr.get("html_url"), "merge_commit": pr.get("merge_commit_sha")},
                )
        return {"ok": True}
    return {"ok": True, "ignored": event}
