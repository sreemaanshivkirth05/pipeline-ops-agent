"""The HTTP API and its worker, run under least-privilege logins.

Everything here connects as the component it claims to be, so a missing
grant or an excess one fails a test. The worker runs in this process,
one job at a time, which keeps the order of events deterministic.
"""

from __future__ import annotations

import json
import secrets
import uuid
from datetime import timedelta

import psycopg
import pytest
from fastapi.testclient import TestClient

from api import app as api_app
from api import passwords, users
from api.worker import Worker
from mcp_server import tools as T
from warehouse import db, failures, roles, settings
from warehouse.catalog import SPINE

PASSWORD = "correct horse battery"
API = "/api/v1"


# =====================================================================
#  Fixtures
# =====================================================================

@pytest.fixture(scope="module", autouse=True)
def role_logins():
    if not db.query("SELECT rolsuper FROM pg_roles WHERE rolname=current_user")[0]["rolsuper"]:
        pytest.skip("provisioning test logins needs a superuser base connection")
    mp = pytest.MonkeyPatch()
    for role in settings.ROLES:
        login, pw = f"pipeline_apitest_{role}", secrets.token_urlsafe(18)
        roles.provision(role, login, pw)
        mp.setenv(f"PGUSER_{role.upper()}", login)
        mp.setenv(f"PGPASSWORD_{role.upper()}", pw)
    mp.setenv("PIPELINE_REQUIRE_DB_ROLES", "1")
    yield
    mp.undo()


@pytest.fixture(scope="module")
def client(role_logins):
    with TestClient(api_app.create_app()) as c:
        yield c


@pytest.fixture(autouse=True)
def _clean(role_logins):
    db.execute("TRUNCATE app.job_events, app.jobs, app.sessions, app.auth_events, app.users "
               "RESTART IDENTITY CASCADE")


def _approver(max_risk: str) -> str:
    return db.query("SELECT username FROM ops.approvers WHERE max_risk=%s AND is_active "
                    "ORDER BY username LIMIT 1", (max_risk,))[0]["username"]


def _sign_in(client, username: str, password: str = PASSWORD) -> dict:
    r = client.post(f"{API}/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _user(client, name: str, role: str = "viewer", approver: str | None = None) -> dict:
    users.create(name, name.title(), PASSWORD, role, approver)
    return _sign_in(client, name)


@pytest.fixture
def lead(client):
    return _user(client, "lead", "operator", _approver("high"))


@pytest.fixture
def viewer(client):
    return _user(client, "viewer")


def _propose(session_date, risk: str = "low") -> dict:
    inc = T.open_incident(session_date.isoformat(), None, "sev2")["incident_id"]
    a = T.propose_action(inc, "retry", {"nonce": uuid.uuid4().hex},
                         SPINE["ord_ingest"], risk, True, "api probe")
    return {"action_id": a["action_id"], "incident_id": inc}


def _decide(client, auth: dict, action_id: int, decision: str = "approve", **extra):
    return client.post(f"{API}/actions/{action_id}/decision", headers=auth,
                       json={"decision": decision, **extra})


def _status(action_id: int) -> str:
    return db.query("SELECT approval_status s FROM ops.agent_actions WHERE action_id=%s",
                    (action_id,))[0]["s"]


def _denied(role: str, sql: str, params=()) -> bool:
    with db.as_role(role):
        try:
            db.query(sql, params)
        except psycopg.Error:
            return True
    return False


def _expire_lease(job_id) -> None:
    db.execute("UPDATE app.jobs SET lease_until=now() - interval '1 second' WHERE job_id=%s",
               (job_id,))


def _events(text: str) -> list[tuple[str, dict]]:
    out = []
    for frame in text.strip().split("\n\n"):
        fields = dict(line.split(": ", 1) for line in frame.splitlines() if line[0] != ":")
        if fields:
            out.append((fields["event"], json.loads(fields["data"])))
    return out


# =====================================================================
#  Signing in
# =====================================================================

def test_every_v1_route_but_login_refuses_an_anonymous_caller(client):
    """Read from the OpenAPI document, so a new route is covered too."""
    checked = 0
    for path, methods in client.get("/openapi.json").json()["paths"].items():
        if not path.startswith(API) or path == f"{API}/auth/login":
            continue
        url = (path.replace("{job_id}", str(uuid.uuid4())).replace("{action_id}", "1")
               .replace("{incident_id}", "INC-1").replace("{name}", "x"))
        for method in methods:
            for headers in ({}, {"Authorization": "Bearer pos_" + "x" * 40}):
                r = client.request(method, url, headers=headers)
                assert r.status_code == 401, f"{method} {path}: {r.status_code}"
                checked += 1
    assert checked >= 30


def test_sign_in_me_and_sign_out(client, lead):
    me = client.get(f"{API}/auth/me", headers=lead).json()
    assert (me["username"], me["role"], me["approver"], me["max_risk"]) == (
        "lead", "operator", _approver("high"), "high")
    assert client.post(f"{API}/auth/logout", headers=lead).status_code == 204
    assert client.get(f"{API}/auth/me", headers=lead).status_code == 401


def test_unknown_user_and_wrong_password_look_the_same(client, viewer):
    def attempt(name):
        return client.post(f"{API}/auth/login", json={"username": name, "password": "x" * 12})
    wrong, unknown = attempt("viewer"), attempt("nobody")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()
    with db.as_role("api"):
        salts = [db.query("SELECT app.login_challenge(%s) s", (n,))[0]["s"]
                 for n in ("nobody", "nobody", "viewer")]
    assert salts[0] == salts[1] and len(salts[0]) == len(salts[2])


def test_five_wrong_passwords_lock_the_account(client, viewer):
    for _ in range(5):
        client.post(f"{API}/auth/login", json={"username": "viewer", "password": "wrong"})
    right = {"username": "viewer", "password": PASSWORD}
    assert client.post(f"{API}/auth/login", json=right).status_code == 401
    db.execute("UPDATE app.users SET locked_until=now() - interval '1 second'")
    assert client.post(f"{API}/auth/login", json=right).status_code == 200


@pytest.mark.parametrize("change", [
    "UPDATE app.sessions SET expires_at=now() - interval '1 second'",
    "UPDATE app.sessions SET last_seen_at=now() - interval '61 minutes'",
    "UPDATE app.users SET is_active=false",
])
def test_sessions_end(client, viewer, change):
    assert client.get(f"{API}/auth/me", headers=viewer).status_code == 200
    db.execute(change)
    assert client.get(f"{API}/auth/me", headers=viewer).status_code == 401


def test_changing_a_password_needs_the_old_one_and_ends_other_sessions(client, viewer):
    other = _sign_in(client, "viewer")
    new = "another long password"

    def change(current):
        return client.post(f"{API}/auth/password", headers=viewer,
                           json={"current_password": current, "new_password": new})
    assert change("not my password").status_code == 403
    assert change(PASSWORD).status_code == 204
    assert client.get(f"{API}/auth/me", headers=other).status_code == 401
    assert client.get(f"{API}/auth/me", headers=viewer).status_code == 200
    _sign_in(client, "viewer", new)


def test_guessing_the_old_password_with_a_stolen_session_ends_it(client, viewer):
    for _ in range(5):
        client.post(f"{API}/auth/password", headers=viewer,
                    json={"current_password": "guess", "new_password": "x" * 12})
    assert client.get(f"{API}/auth/me", headers=viewer).status_code == 401


# =====================================================================
#  What each login may do
# =====================================================================

def test_the_api_login_cannot_vouch_for_anyone(client, lead):
    stored = db.query("SELECT verifier FROM app.users WHERE username='lead'")[0]["verifier"]
    for sql in ("SELECT * FROM app.users", "SELECT * FROM app.sessions",
                "SELECT * FROM app.server_secret",
                "INSERT INTO app.sessions (token_hash,username,expires_at) "
                "VALUES ('x','lead',now()+interval '1 day')",
                "UPDATE app.users SET approver_username=NULL",
                "UPDATE ops.agent_actions SET approval_status='approved'",
                "SELECT * FROM ops.decide_action(1,'approve','x')",
                "SELECT * FROM app.claim_job('w')"):
        assert _denied("api", sql), sql
    # Knowing the stored verifier is not knowing the password.
    with db.as_role("api"):
        assert db.query("SELECT * FROM app.login('lead',%s,%s)",
                        (stored, "pos_" + "y" * 40)) == []


def test_the_agent_logins_cannot_sign_in_or_queue_work(client, lead):
    token = lead["Authorization"].split()[1]
    for role in ("investigator", "executor"):
        assert _denied(role, "SELECT app.login_challenge('lead')")
        assert _denied(role, "SELECT * FROM app.resolve_session(%s)", (token,))
        assert _denied(role, "SELECT ops.approver_for_token(%s)", (token,))
        assert _denied(role, "SELECT * FROM ops.decide_action(1,'approve',%s)", (token,))
        assert _denied(role, "SELECT app.enqueue_execution(%s,1)", (token,))


def test_the_agent_cannot_be_a_user():
    with pytest.raises(psycopg.errors.CheckViolation):
        users.create("pipeline-ops-agent", "Agent", PASSWORD, "operator")


def test_production_splits_the_logins_between_the_processes(monkeypatch):
    """Each refuses to start holding a login that belongs to the other."""
    from api import serve
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("PGPASSWORD", raising=False)
    with pytest.raises(SystemExit) as e:
        serve.enforce()
    assert "PGUSER_EXECUTOR is set" in str(e.value)
    for role in ("INVESTIGATOR", "EXECUTOR"):
        monkeypatch.delenv(f"PGUSER_{role}")
    serve.enforce()


# =====================================================================
#  Decisions
# =====================================================================

def test_approving_records_the_person_and_queues_one_execution(client, lead, session_date):
    a = _propose(session_date)
    r = _decide(client, lead, a["action_id"], note="looks right")
    assert r.status_code == 200 and r.json()["actor"] == _approver("high")
    job = client.get(f"{API}/jobs/{r.json()['job_id']}", headers=lead).json()
    assert (job["kind"], job["status"], job["requested_by"]) == ("execute", "queued", "lead")
    again = _decide(client, lead, a["action_id"])
    assert again.status_code == 409
    assert len(client.get(f"{API}/jobs", headers=lead).json()) == 1


def test_who_may_decide(client, lead, viewer, session_date):
    aid = _propose(session_date, "high")["action_id"]
    junior = _user(client, "junior", "operator", _approver("low"))
    assert _decide(client, viewer, aid).status_code == 403            # not an approver
    r = _decide(client, junior, aid)                                  # not enough authority
    assert r.status_code == 403 and "max_risk" in r.json()["detail"]
    assert _decide(client, lead, aid, username="someone").status_code == 422
    assert _decide(client, lead, 10**9).status_code == 404
    assert _status(aid) == "pending"


def test_rejecting_queues_nothing(client, lead, session_date):
    a = _propose(session_date)
    r = _decide(client, lead, a["action_id"], "reject", note="wrong partition")
    assert r.json()["outcome"] == "rejected" and r.json()["job_id"] is None
    detail = client.get(f"{API}/actions/{a['action_id']}", headers=lead).json()
    assert detail["rejection_note"] == "wrong partition"
    assert [e["event_type"] for e in detail["events"]] == ["proposed", "rejected"]
    assert client.get(f"{API}/jobs", headers=lead).json() == []


def test_an_expired_proposal_is_refused_and_recorded(client, lead, session_date):
    db.execute("UPDATE ops.policy SET value='-1 second' WHERE key='proposal_ttl_low'")
    try:
        a = _propose(session_date)
    finally:
        db.execute("UPDATE ops.policy SET value='24 hours' WHERE key='proposal_ttl_low'")
    assert _decide(client, lead, a["action_id"]).status_code == 409
    assert _status(a["action_id"]) == "expired"


def test_an_approval_that_cannot_be_queued_is_not_recorded(client, lead, session_date):
    a = _propose(session_date)
    db.execute("ALTER TABLE app.jobs ADD CONSTRAINT tmp CHECK (kind <> 'execute')")
    try:
        with pytest.raises(psycopg.errors.CheckViolation):
            _decide(client, lead, a["action_id"])
    finally:
        db.execute("ALTER TABLE app.jobs DROP CONSTRAINT tmp")
    assert _status(a["action_id"]) == "pending"


# =====================================================================
#  Investigations, end to end
# =====================================================================

def _start(client, auth, scenario="upstream_cascade", **headers):
    return client.post(f"{API}/investigations", headers={**auth, **headers},
                       json={"scenario": scenario})


def test_investigate_approve_execute(client, lead):
    """The whole loop over HTTP, with the worker on its own logins."""
    r = _start(client, lead)
    assert r.status_code == 202 and r.json()["status"] == "queued"
    assert Worker().run_one()
    job = client.get(f"{API}/jobs/{r.json()['job_id']}", headers=lead).json()
    assert job["status"] == "succeeded", job
    assert job["result"]["status"] == "awaiting_approval"

    inc = client.get(f"{API}/incidents/{job['incident_id']}", headers=lead).json()
    assert inc["status"] == "awaiting_approval" and inc["tool_calls"]
    assert [a["action_id"] for a in inc["actions"]] == [job["action_id"]]
    pending = client.get(f"{API}/actions?status=pending", headers=lead).json()
    assert [a["action_id"] for a in pending] == [job["action_id"]]

    d = _decide(client, lead, job["action_id"])
    assert d.status_code == 200, d.text
    assert Worker().run_one()
    execution = client.get(f"{API}/jobs/{d.json()['job_id']}", headers=lead).json()
    assert execution["status"] == "succeeded", execution
    inc = client.get(f"{API}/incidents/{job['incident_id']}", headers=lead).json()
    assert inc["status"] == "resolved"
    chain = client.get(f"{API}/audit/verify", headers=lead).json()
    assert chain["ok"] and chain["events_checked"] == 4

    # The stream replays from the start, and resumes from any event.
    url = f"{API}/jobs/{job['job_id']}/events"
    full = client.get(url, headers=lead)
    assert full.headers["content-type"].startswith("text/event-stream")
    events = _events(full.text)
    kinds = [k for k, _ in events]
    assert kinds[:2] == ["started", "scenario"] and kinds[-2:] == ["succeeded", "end"]
    nodes = [d["node"] for k, d in events if k == "node"]
    assert nodes[0] == "triage" and nodes[-1] == "propose"
    ids = [line[4:] for line in full.text.splitlines() if line.startswith("id: ")]
    rest = client.get(url, headers={**lead, "Last-Event-ID": ids[-3]})
    assert [line[4:] for line in rest.text.splitlines() if line.startswith("id: ")] == ids[-2:]


def test_starting_needs_the_operator_role(client, viewer):
    assert _start(client, viewer).status_code == 403
    assert _start(client, viewer, scenario="nope").status_code == 422


def test_an_idempotency_key_returns_the_first_job(client, lead):
    key = {"Idempotency-Key": "abc"}
    first, second = _start(client, lead, **key), _start(client, lead, **key)
    assert first.json()["job_id"] == second.json()["job_id"]
    assert _start(client, lead, "schema_drift", **key).status_code == 409


def test_one_person_cannot_flood_the_queue(client, lead):
    codes = [_start(client, lead).status_code for _ in range(21)]
    assert codes == [202] * 20 + [429]


def test_scenarios_are_refused_in_production(client, lead, monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    assert _start(client, lead).status_code == 403
    assert client.get(f"{API}/simulation/scenarios", headers=lead).status_code == 404
    with pytest.raises(RuntimeError):
        Worker()._inject({"scenario": "upstream_cascade"})


def test_a_stream_ends_when_its_session_does(client, lead, viewer, monkeypatch):
    monkeypatch.setattr(api_app, "STREAM_KEEPALIVE_SEC", 0)
    monkeypatch.setattr(api_app, "STREAM_POLL_SEC", 0.01)
    job = _start(client, lead).json()["job_id"]
    real = api_app._job

    def revoke_then_read(store, job_id):
        db.execute("UPDATE app.sessions SET revoked_at=now() WHERE username='viewer'")
        return real(store, job_id)
    monkeypatch.setattr(api_app, "_job", revoke_then_read)
    r = client.get(f"{API}/jobs/{job}/events", headers=viewer)
    assert _events(r.text) == [("signed_out", {})]


def test_checkpoints_belong_to_the_group_not_to_whoever_came_first():
    """A database first used as the superuser must still accept the worker."""
    from agent.graph import postgres_checkpointer
    with pytest.MonkeyPatch.context() as mp:
        mp.delenv("PIPELINE_REQUIRE_DB_ROLES")
        mp.delenv("PGUSER_INVESTIGATOR")
        db.execute("DROP SCHEMA workflow CASCADE")
        db.execute("CREATE SCHEMA workflow")
        db.execute("GRANT USAGE, CREATE ON SCHEMA workflow TO pipeline_investigator")
        postgres_checkpointer()[1].__exit__(None, None, None)
    postgres_checkpointer()[1].__exit__(None, None, None)
    owners = db.query("SELECT DISTINCT tableowner o FROM pg_tables WHERE schemaname='workflow'")
    assert [r["o"] for r in owners] == ["pipeline_investigator"]


# =====================================================================
#  Jobs survive workers
# =====================================================================

class Crash(BaseException):
    """Not an Exception, so nothing handles it: as if the process died."""


def test_a_crashed_investigation_continues_from_its_checkpoint(client, lead):
    job_id = _start(client, lead).json()["job_id"]
    dying = Worker()
    record = dying._progress

    def die_after_route(job, kind, data, *ids):
        record(job, kind, data, *ids)
        if data.get("node") == "route":
            raise Crash
    dying._progress = die_after_route
    with pytest.raises(Crash):
        dying.run_one()
    assert not Worker().run_one()             # still leased: nobody else may take it
    _expire_lease(job_id)
    assert Worker().run_one()

    job = client.get(f"{API}/jobs/{job_id}", headers=lead).json()
    assert job["status"] == "succeeded" and job["attempts"] == 2
    assert job["result"]["status"] == "awaiting_approval"
    assert db.query("SELECT count(*) n FROM ops.incidents")[0]["n"] == 1
    assert db.query("SELECT count(*) n FROM ops.agent_actions")[0]["n"] == 1
    kinds = [r["kind"] for r in db.query(
        "SELECT kind FROM app.job_events WHERE job_id=%s ORDER BY event_id", (job_id,))]
    assert kinds.count("scenario") == 1 and "requeued" in kinds


def _claim(worker: str) -> list[dict]:
    with db.as_role("investigator"):
        return db.query("SELECT * FROM app.claim_job(%s)", (worker,))


def test_a_worker_that_lost_its_job_cannot_write_to_it(client, lead):
    job_id = _start(client, lead).json()["job_id"]
    _claim("slow")
    _expire_lease(job_id)
    assert _claim("next")[0]["worker"] == "next"
    assert _denied("investigator", "SELECT app.finish_job(%s,'slow',true,'{}',NULL)", (job_id,))
    assert _denied("investigator", "SELECT app.job_progress(%s,'slow','node','{}')", (job_id,))
    with db.as_role("investigator"):
        assert db.query("SELECT app.heartbeat_job(%s,'slow') ok", (job_id,))[0]["ok"] is False
    _expire_lease(job_id)
    assert _claim("third") == []              # two attempts is the limit
    job = client.get(f"{API}/jobs/{job_id}", headers=lead).json()
    assert job["status"] == "failed" and "twice" in job["error"]


def test_a_scenario_runs_alone(client, lead, session_date):
    """It clears incident state, so nothing else may be running."""
    a = _propose(session_date)
    _decide(client, lead, a["action_id"])
    _start(client, lead)
    assert _claim("one")[0]["kind"] == "execute"
    assert _claim("two") == []


def test_an_action_without_a_paused_run_still_executes(client, lead, session_date):
    """As when it was proposed over MCP: there is no graph to resume."""
    a = _propose(session_date)
    job_id = _decide(client, lead, a["action_id"]).json()["job_id"]
    assert Worker().run_one()
    job = client.get(f"{API}/jobs/{job_id}", headers=lead).json()
    assert job["status"] == "succeeded" and job["result"]["incident_status"] == "resolved"


def test_an_execution_that_died_midway_is_not_repeated(client, lead, session_date, monkeypatch):
    a = _propose(session_date)
    job_id = _decide(client, lead, a["action_id"]).json()["job_id"]
    performed = []

    def die(action):
        performed.append(action["action_id"])
        raise Crash
    monkeypatch.setattr(T, "_perform", die)
    with pytest.raises(Crash):
        Worker().run_one()
    _expire_lease(job_id)
    assert Worker().run_one()
    job = client.get(f"{API}/jobs/{job_id}", headers=lead).json()
    assert performed == [a["action_id"]]
    assert job["status"] == "failed" and job["error"] == "the action is executing"


def test_authority_lost_after_approving_stops_the_execution(client, lead, session_date):
    a = _propose(session_date, "high")
    job_id = _decide(client, lead, a["action_id"]).json()["job_id"]
    who = _approver("high")
    db.execute("UPDATE ops.approvers SET max_risk='low' WHERE username=%s", (who,))
    try:
        assert Worker().run_one()
    finally:
        db.execute("UPDATE ops.approvers SET max_risk='high' WHERE username=%s", (who,))
    assert client.get(f"{API}/jobs/{job_id}", headers=lead).json()["status"] == "failed"
    assert _status(a["action_id"]) != "executed"


# =====================================================================
#  Reading, and the edges of the service
# =====================================================================

def test_platform_reads(client, viewer, session_date):
    failures.inject("upstream_cascade", session_date, session_date - timedelta(days=90))
    name = SPINE["ord_ingest"]
    active = db.query("SELECT count(*) n FROM meta.pipeline_definitions WHERE is_active")
    assert len(client.get(f"{API}/pipelines", headers=viewer).json()) == active[0]["n"] > 100
    for path in ("/platform/health", f"/pipelines/{name}", f"/pipelines/{name}/runs",
                 f"/pipelines/{name}/lineage", "/simulation/scenarios"):
        r = client.get(API + path, headers=viewer)
        assert r.status_code == 200 and r.json(), path
    assert client.get(f"{API}/pipelines/no_such_pipeline", headers=viewer).status_code == 404


def test_incident_pages_cover_everything_once(client, viewer, session_date):
    failures.clear_day(session_date)
    made = {_propose(session_date)["incident_id"] for _ in range(5)}
    seen, cursor = [], None
    while True:
        params = {"limit": 2, **({"cursor": cursor} if cursor else {})}
        page = client.get(f"{API}/incidents", headers=viewer, params=params).json()
        seen += [i["incident_id"] for i in page["items"]]
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert len(seen) == 5 and set(seen) == made
    bad = client.get(f"{API}/incidents?cursor=nonsense", headers=viewer)
    assert bad.status_code == 422


def test_large_bodies_are_refused_and_responses_are_not_cached(client):
    r = client.post(f"{API}/auth/login", content=b"x" * (api_app.MAX_BODY + 1))
    assert r.status_code == 413
    assert r.headers["cache-control"] == "no-store"
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/readyz").json() == {"status": "ready"}


def test_values_the_database_cannot_hold_are_refused(client, lead):
    assert client.post(f"{API}/auth/login",
                       json={"username": "a\x00b", "password": PASSWORD}).status_code == 422
    assert client.get(f"{API}/incidents/a%00b", headers=lead).status_code == 422
    assert client.get(f"{API}/actions/{2**63}", headers=lead).status_code == 422
    assert _decide(client, lead, 2**63).status_code == 422


def test_not_ready_when_the_database_is_down(monkeypatch):
    monkeypatch.setenv("PGPORT", "1")
    with TestClient(api_app.create_app()) as c:
        assert c.get("/healthz").status_code == 200
        assert c.get("/readyz").status_code == 503


def test_weak_passwords_are_refused():
    with pytest.raises(ValueError):
        users.create("short", "Short", "elevenchars")
    assert passwords.verifier("a" * 12, "s") != passwords.verifier("a" * 12, "t")
