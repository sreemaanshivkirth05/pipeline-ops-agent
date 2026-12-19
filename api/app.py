"""
The HTTP API: sign in, read, decide, and ask for work.

This process holds two database logins. `api` reads and queues jobs.
`approver` records decisions, and the database accepts one only with the
live session of a user linked to an approver. It holds no investigator
or executor login: investigating and executing happen in api/worker.py.

Handlers that touch the database are plain functions, so FastAPI runs
them on its thread pool. Only the event stream is async.
"""

from __future__ import annotations

import asyncio
import json
import secrets
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import date, datetime
from typing import Annotated, Any, Literal
from uuid import UUID

import psycopg
from fastapi import (
    APIRouter,
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Path,
    Query,
    Request,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import MutableHeaders

from api import models as M
from api import passwords
from api.store import Store
from mcp_server import tools as T
from mcp_server.security import SecurityError
from warehouse import db, failures, settings

MAX_BODY = 64 * 1024
STREAM_POLL_SEC = 0.5
STREAM_KEEPALIVE_SEC = 15

_bearer = HTTPBearer(auto_error=False, description="The access_token from /auth/login")


# =====================================================================
#  Dependencies
# =====================================================================

def get_store(request: Request) -> Store:
    return request.app.state.store


StoreDep = Annotated[Store, Depends(get_store)]


def _unauthorized(detail: str = "not signed in") -> HTTPException:
    return HTTPException(401, detail, headers={"WWW-Authenticate": "Bearer"})


def get_token(creds: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)]) -> str:
    if creds is None:
        raise _unauthorized()
    return creds.credentials


TokenDep = Annotated[str, Depends(get_token)]


def get_user(store: StoreDep, token: TokenDep) -> dict:
    rows = store.query("SELECT * FROM app.resolve_session(%s)", (token,))
    if not rows:
        raise _unauthorized()
    return rows[0]


UserDep = Annotated[dict, Depends(get_user)]


def _one(rows: list[dict], what: str) -> dict:
    if not rows:
        raise HTTPException(404, f"no such {what}")
    return rows[0]


def _tool(fn, *args) -> dict:
    """Call a read tool as the API login. SecurityError means bad input."""
    if fn.tier != "read":
        raise RuntimeError(f"{fn.__name__} is not a read tool")
    try:
        with db.as_role("api"):
            return fn(*args)
    except SecurityError as exc:
        raise HTTPException(404 if "unknown" in str(exc) else 422, str(exc)) from exc


# =====================================================================
#  Sign in
# =====================================================================

public = APIRouter()
# Every route on v1 needs a live session. A new one cannot forget to ask.
v1 = APIRouter(dependencies=[Depends(get_user)])


@public.post("/auth/login", response_model=M.SessionOut, tags=["auth"])
def login(body: M.LoginIn, store: StoreDep):
    """Exchange a password for a session. Five wrong ones lock the account."""
    salt = store.query("SELECT app.login_challenge(%s) AS s", (body.username,))[0]["s"]
    token = "pos_" + secrets.token_urlsafe(32)
    rows = store.query("SELECT * FROM app.login(%s,%s,%s)",
                       (body.username, passwords.proof(body.password, salt), token))
    if not rows:
        raise _unauthorized("wrong username or password, or the account is locked")
    return {"access_token": token, "expires_at": rows[0]["session_expires_at"]}


@v1.get("/auth/me", response_model=M.UserOut, tags=["auth"])
def me(user: UserDep):
    return user


@v1.post("/auth/logout", status_code=204, tags=["auth"])
def logout(store: StoreDep, token: TokenDep) -> None:
    store.query("SELECT app.logout(%s)", (token,))


@v1.post("/auth/password", status_code=204, tags=["auth"])
def change_password(body: M.PasswordIn, store: StoreDep, token: TokenDep, user: UserDep) -> None:
    """Change your own password. Ends your other sessions."""
    old = store.query("SELECT app.login_challenge(%s) AS s", (user["username"],))[0]["s"]
    new = passwords.new_salt()
    changed = store.query(
        "SELECT app.change_password(%s,%s,%s,%s) AS ok",
        (token, passwords.proof(body.current_password, old), new,
         passwords.verifier(body.new_password, new)))[0]["ok"]
    if not changed:
        raise HTTPException(403, "the current password is wrong")


# =====================================================================
#  Platform
# =====================================================================

@v1.get("/platform/health", tags=["platform"])
def platform_health(logical_date: date | None = None) -> dict[str, Any]:
    """What the agent sees at triage: everything worth a look, ranked."""
    return _tool(T.get_platform_health, logical_date)


@v1.get("/pipelines", response_model=list[M.PipelineOut], tags=["platform"])
def pipelines(store: StoreDep, domain: str | None = None, owner_team: str | None = None):
    return store.query(
        "SELECT pipeline_name, domain, layer, target_table, schedule_cron, sla_tier, owner_team "
        "FROM meta.pipeline_definitions WHERE is_active "
        "AND (%s::text IS NULL OR domain=%s) AND (%s::text IS NULL OR owner_team=%s) "
        "ORDER BY pipeline_name", (domain, domain, owner_team, owner_team))


@v1.get("/pipelines/{name}", tags=["platform"])
def pipeline(name: str, logical_date: date | None = None) -> dict[str, Any]:
    return {"definition": _tool(T.get_pipeline_definition, name),
            "status": _tool(T.get_pipeline_status, name, logical_date)}


@v1.get("/pipelines/{name}/runs", tags=["platform"])
def pipeline_runs(name: str, days: Annotated[int, Query(ge=1, le=90)] = 14) -> dict[str, Any]:
    return _tool(T.get_run_history, name, days)


@v1.get("/pipelines/{name}/lineage", tags=["platform"])
def pipeline_lineage(name: str, logical_date: date | None = None) -> dict[str, Any]:
    return {"upstream": _tool(T.trace_upstream, name, logical_date),
            "downstream": _tool(T.trace_downstream, name),
            "consumers": _tool(T.get_affected_consumers, name)}


# =====================================================================
#  Incidents and actions
# =====================================================================

IncidentStatus = Literal["triaging", "diagnosed", "awaiting_approval", "executing",
                         "resolved", "escalated", "rejected"]
Severity = Literal["sev1", "sev2", "sev3", "none"]
ActionStatus = Literal["pending", "approved", "rejected", "expired", "executing",
                       "executed", "failed"]
Limit = Annotated[int, Query(ge=1, le=200)]
ActionId = Annotated[int, Path(ge=1, le=2**63 - 1)]


def _cursor(value: str | None) -> tuple[datetime | None, str | None]:
    if value is None:
        return None, None
    at, _, ident = value.partition("|")
    try:
        return datetime.fromisoformat(at), ident
    except ValueError as exc:
        raise HTTPException(422, "malformed cursor") from exc


@v1.get("/incidents", response_model=M.IncidentPage, tags=["incidents"])
def incidents(store: StoreDep, status: IncidentStatus | None = None,
              severity: Severity | None = None, limit: Limit = 50, cursor: str | None = None):
    """Newest first. Pass next_cursor back as cursor for the next page."""
    at, ident = _cursor(cursor)
    rows = store.query(
        "SELECT * FROM ops.incidents WHERE (%s::text IS NULL OR status::text=%s) "
        "AND (%s::text IS NULL OR severity::text=%s) "
        "AND (%s::timestamptz IS NULL OR (opened_at, incident_id) < (%s, %s)) "
        "ORDER BY opened_at DESC, incident_id DESC LIMIT %s",
        (status, status, severity, severity, at, at, ident, limit + 1))
    page, following = rows[:limit], None
    if len(rows) > limit:
        following = f"{page[-1]['opened_at'].isoformat()}|{page[-1]['incident_id']}"
    return {"items": page, "next_cursor": following}


@v1.get("/incidents/{incident_id}", response_model=M.IncidentDetail, tags=["incidents"])
def incident(incident_id: str, store: StoreDep):
    """An incident with its proposed actions and the agent's evidence trail."""
    row = _one(store.query("SELECT * FROM ops.incidents WHERE incident_id=%s",
                           (incident_id,)), "incident")
    return {**row,
            "actions": store.query("SELECT * FROM ops.agent_actions WHERE incident_id=%s "
                                   "ORDER BY action_id", (incident_id,)),
            "tool_calls": store.query("SELECT * FROM ops.tool_calls WHERE incident_id=%s "
                                      "ORDER BY call_id", (incident_id,))}


@v1.get("/actions", response_model=list[M.ActionSummary], tags=["actions"])
def actions(store: StoreDep, status: ActionStatus | None = None, limit: Limit = 50):
    return store.query("SELECT * FROM ops.agent_actions "
                       "WHERE (%s::text IS NULL OR approval_status::text=%s) "
                       "ORDER BY action_id DESC LIMIT %s", (status, status, limit))


@v1.get("/actions/{action_id}", response_model=M.ActionDetail, tags=["actions"])
def action(action_id: ActionId, store: StoreDep):
    row = _one(store.query("SELECT * FROM ops.agent_actions WHERE action_id=%s",
                           (action_id,)), "action")
    return {**row, "events": store.query("SELECT * FROM ops.action_events WHERE action_id=%s "
                                         "ORDER BY event_id", (action_id,))}


@v1.post("/actions/{action_id}/decision", response_model=M.DecisionOut, tags=["actions"])
def decide(action_id: ActionId, body: M.DecisionIn, store: StoreDep, token: TokenDep, user: UserDep):
    """Approve or reject, as yourself.

    The body has no username. ops.decide_action works out who is deciding
    from the session and checks their authority. Approving queues the
    execution in the same transaction.
    """
    if user["approver"] is None:
        raise HTTPException(403, "your account is not linked to an approver")
    job = None
    try:
        with store.approver_transaction() as conn:
            row = conn.execute("SELECT * FROM ops.decide_action(%s,%s,%s,%s)",
                               (action_id, body.decision, token, body.note)).fetchone()
            if row["outcome"] == "approved":
                job = conn.execute("SELECT app.enqueue_execution(%s,%s) AS id",
                                   (token, action_id)).fetchone()["id"]
    except psycopg.errors.RaiseException as exc:
        message = exc.diag.message_primary or "refused"
        code = (404 if "unknown action_id" in message else
                409 if "already" in message else
                401 if "approver token" in message else 403)
        raise HTTPException(code, message) from exc
    if row["outcome"] == "expired":
        raise HTTPException(409, "the proposal had expired; the incident was escalated")
    return {"action_id": action_id, "outcome": row["outcome"], "actor": row["actor"],
            "job_id": job}


@v1.get("/audit/verify", response_model=M.ChainOut, tags=["audit"])
def verify_audit(store: StoreDep):
    """Recompute both hash chains. ok=false means a record was altered."""
    a = store.query("SELECT * FROM ops.verify_audit_chain()")[0]
    e = store.query("SELECT * FROM ops.verify_event_chain()")[0]
    return {"ok": a["ok"] and e["ok"],
            "proposals_checked": a["checked"], "first_bad_action_id": a["first_bad_action_id"],
            "events_checked": e["checked"], "first_bad_event_id": e["first_bad_event_id"]}


# =====================================================================
#  Jobs
# =====================================================================

def _job(store: Store, job_id: UUID) -> dict:
    return _one(store.query("SELECT * FROM app.jobs WHERE job_id=%s", (job_id,)), "job")


@v1.post("/investigations", response_model=M.JobOut, status_code=202, tags=["jobs"])
def investigate(body: M.InvestigationIn, store: StoreDep, token: TokenDep,
                idempotency_key: Annotated[str | None, Header(max_length=100)] = None):
    """Queue an investigation. Needs the operator role.

    Repeating a request with the same Idempotency-Key returns the first job.
    """
    if body.scenario is not None:
        if settings.is_production():
            raise HTTPException(403, "scenarios are disabled in production")
        if body.scenario not in failures.SCENARIOS:
            raise HTTPException(422, f"unknown scenario {body.scenario!r}")
    job_id = store.query("SELECT app.enqueue_investigation(%s,%s,%s,%s) AS id",
                         (token, body.logical_date or date.today(), body.scenario,
                          idempotency_key))[0]["id"]
    return _job(store, job_id)


@v1.get("/jobs", response_model=list[M.JobOut], tags=["jobs"])
def jobs(store: StoreDep, limit: Limit = 50):
    return store.query("SELECT * FROM app.jobs ORDER BY created_at DESC, job_id DESC LIMIT %s",
                       (limit,))


@v1.get("/jobs/{job_id}", response_model=M.JobOut, tags=["jobs"])
def job(job_id: UUID, store: StoreDep):
    return _job(store, job_id)


@v1.get("/jobs/{job_id}/events", tags=["jobs"], response_class=StreamingResponse,
        responses={200: {"content": {"text/event-stream": {}}}})
async def job_events(job_id: UUID, store: StoreDep, token: TokenDep,
                     last_event_id: Annotated[int, Header(ge=0)] = 0):
    """Follow a job as server-sent events, ending when the job does.

    Events are stored, so a client that reconnects with Last-Event-ID
    misses nothing, whichever API process it reaches. Send the token in
    the Authorization header; it is never accepted in the URL.
    """
    await run_in_threadpool(_job, store, job_id)
    return StreamingResponse(_stream(store, token, job_id, last_event_id),
                             media_type="text/event-stream",
                             headers={"X-Accel-Buffering": "no"})


async def _stream(store: Store, token: str, job_id: UUID, last: int) -> AsyncIterator[str]:
    checked = time.monotonic()
    while True:
        # Status first: anything written before the job finished is then
        # certain to be in the read that follows.
        row = await run_in_threadpool(_job, store, job_id)
        events = await run_in_threadpool(
            store.query, "SELECT event_id, kind, data, created_at FROM app.job_events "
            "WHERE job_id=%s AND event_id > %s ORDER BY event_id", (job_id, last))
        for e in events:
            last = e["event_id"]
            data = json.dumps({**e["data"], "at": e["created_at"].isoformat()})
            yield f"id: {last}\nevent: {e['kind']}\ndata: {data}\n\n"
        if row["status"] in ("succeeded", "failed"):
            yield "event: end\ndata: {}\n\n"
            return
        if time.monotonic() - checked > STREAM_KEEPALIVE_SEC:
            checked = time.monotonic()
            # A stream must not outlive the session that opened it, and
            # must not keep that session alive either.
            if not await run_in_threadpool(
                    store.query, "SELECT 1 FROM app.resolve_session(%s,false)", (token,)):
                yield "event: signed_out\ndata: {}\n\n"
                return
            yield ": keepalive\n\n"
        await asyncio.sleep(STREAM_POLL_SEC)


@v1.get("/simulation/scenarios", response_model=list[M.ScenarioOut], tags=["jobs"])
def scenarios():
    if settings.is_production():
        raise HTTPException(404, "scenarios are disabled in production")
    return [{"id": s.id, "title": s.title, "family": s.family}
            for s in sorted(failures.SCENARIOS.values(), key=lambda s: s.id)]


# =====================================================================
#  Application
# =====================================================================

class Guard:
    """Refuse large bodies before reading them, and set response headers."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def send_with_headers(message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["Cache-Control"] = "no-store"
                headers["X-Content-Type-Options"] = "nosniff"
            await send(message)

        headers = dict(scope["headers"])
        length = headers.get(b"content-length", b"0")
        if b"transfer-encoding" in headers:
            app = JSONResponse({"detail": "send a Content-Length"}, 411)
        elif not length.isdigit() or int(length) > MAX_BODY:
            app = JSONResponse({"detail": "request body too large"}, 413)
        else:
            app = self.app
        await app(scope, receive, send_with_headers)


async def _database_error(request: Request, exc: psycopg.Error) -> JSONResponse:
    """Our own refusals carry their HTTP status as PAnnn. Others are a 500."""
    state = exc.sqlstate or ""
    if state.startswith("PA"):
        return JSONResponse({"detail": exc.diag.message_primary}, int(state[2:]))
    if isinstance(exc, psycopg.DataError):              # a NUL character, for one
        return JSONResponse({"detail": "a value is not valid text"}, 422)
    if isinstance(exc, psycopg.OperationalError):       # includes a pool timeout
        return JSONResponse({"detail": "the database is unavailable"}, 503)
    raise exc


def create_app() -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.store = Store()
        app.state.store.open()
        yield
        app.state.store.close()

    app = FastAPI(title="Pipeline Ops Agent", version="1", lifespan=lifespan,
                  openapi_url=None if settings.is_production() else "/openapi.json")
    origins = [o.strip() for o in (settings.get("API_CORS_ORIGINS") or "").split(",") if o.strip()]
    if origins:
        app.add_middleware(CORSMiddleware, allow_origins=origins,
                           allow_methods=["GET", "POST"],
                           allow_headers=["Authorization", "Content-Type", "Idempotency-Key",
                                          "Last-Event-ID"])
    app.add_middleware(Guard)
    app.add_exception_handler(psycopg.Error, _database_error)

    @app.get("/healthz", tags=["service"])
    def healthz() -> dict[str, str]:
        """The process is up."""
        return {"status": "ok"}

    @app.get("/readyz", tags=["service"])
    def readyz(store: StoreDep) -> dict[str, str]:
        """The database answers and has this version's schema."""
        if not store.query("SELECT 1 FROM meta.schema_migrations WHERE version='009_api'"):
            raise HTTPException(503, "migration 009_api has not been applied")
        return {"status": "ready"}

    app.include_router(public, prefix="/api/v1")
    app.include_router(v1, prefix="/api/v1")
    return app
