-- =====================================================================
--  009_api.sql :: users, sessions and background jobs for the HTTP API
-- =====================================================================
--  docs/BATCH3_API.md explains the design. Three rules shape it:
--
--   * The API process cannot vouch for anyone. A session exists only
--     because THIS database checked a password proof, and an approval
--     is still written only by ops.decide_action, which now accepts a
--     live session of a user linked to an approver.
--   * The link from a user to an approver is made by an administrator
--     on the base connection. No API role can create or change it.
--   * The API asks for work; the worker does it. The API role can
--     enqueue but never claim, and the worker can claim but never
--     approve.
--
--  Errors raised for callers use SQLSTATE PA401/403/404/409/429, which
--  the API maps straight to the HTTP status.
-- =====================================================================

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pipeline_api') THEN
        CREATE ROLE pipeline_api NOLOGIN;
    END IF;
END
$$;

CREATE SCHEMA app;

INSERT INTO ops.policy (key, value, note) VALUES
  ('session_ttl',   '8 hours',    'a login session ends after this, whatever happens'),
  ('session_idle',  '1 hour',     'a login session unused for this long ends'),
  ('login_lockout', '15 minutes', 'five wrong passwords in a row lock the account for this'),
  ('job_lease',     '2 minutes',  'a running job without a heartbeat for this long is presumed crashed');


-- ---------------------------------------------------------------------
--  Users and sessions
-- ---------------------------------------------------------------------
--  The password never reaches the database. The API derives
--  proof = scrypt(password, salt) and sends that; `verifier` is
--  sha256(proof). Reading this table therefore yields neither a
--  password nor anything that can be replayed to log in.

CREATE TABLE app.users (
    username            TEXT PRIMARY KEY CHECK (username ~ '^[a-z][a-z0-9._-]{1,62}$'),
    display_name        TEXT NOT NULL,
    role                TEXT NOT NULL CHECK (role IN ('viewer', 'operator')),
    approver_username   TEXT UNIQUE REFERENCES ops.approvers(username),
    salt                TEXT NOT NULL,
    verifier            TEXT NOT NULL,
    is_active           BOOLEAN NOT NULL DEFAULT true,
    failed_logins       INTEGER NOT NULL DEFAULT 0,
    locked_until        TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    password_changed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT users_not_the_agent CHECK (username <> 'pipeline-ops-agent')
);

CREATE TABLE app.sessions (
    session_id   BIGSERIAL PRIMARY KEY,
    token_hash   TEXT NOT NULL UNIQUE,
    username     TEXT NOT NULL REFERENCES app.users(username),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    revoked_at   TIMESTAMPTZ
);
CREATE INDEX idx_sessions_user ON app.sessions (username);

--  Who logged in, who failed to, and when. `username` is what was
--  typed, so it has no foreign key.
CREATE TABLE app.auth_events (
    event_id   BIGSERIAL PRIMARY KEY,
    username   TEXT NOT NULL,
    event      TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

--  Makes the salt returned for an unknown user stable and unguessable,
--  so asking for a salt does not reveal which accounts exist.
CREATE TABLE app.server_secret (
    only_row BOOLEAN PRIMARY KEY DEFAULT true CHECK (only_row),
    value    TEXT NOT NULL
);
INSERT INTO app.server_secret (value)
VALUES (gen_random_uuid()::text || gen_random_uuid()::text);


CREATE FUNCTION app._require_role(p_role TEXT) RETURNS VOID
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT pg_has_role(session_user, p_role, 'MEMBER') THEN
        RAISE EXCEPTION 'database role % may not do this', session_user;
    END IF;
END;
$$;

CREATE FUNCTION app.login_challenge(p_username TEXT) RETURNS TEXT
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = app, pg_temp AS $$
DECLARE v_salt TEXT;
BEGIN
    PERFORM app._require_role('pipeline_api');
    SELECT salt INTO v_salt FROM app.users WHERE username = p_username;
    RETURN COALESCE(v_salt, (SELECT left(ops.token_hash(value || ':' || p_username), 32)
                             FROM app.server_secret));
END;
$$;

--  One row on success, none on failure. A failure is never raised: a
--  raise would roll back the failed-login count with it. Unknown,
--  inactive, locked and wrong-password all look the same to the caller.
CREATE FUNCTION app.login(p_username TEXT, p_proof TEXT, p_token TEXT)
RETURNS TABLE (session_expires_at TIMESTAMPTZ)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = app, pg_temp AS $$
DECLARE
    v_user    app.users%ROWTYPE;
    v_expires TIMESTAMPTZ;
BEGIN
    PERFORM app._require_role('pipeline_api');
    IF p_token IS NULL OR length(p_token) < 32 THEN
        RAISE EXCEPTION 'session tokens must be at least 32 characters';
    END IF;

    SELECT * INTO v_user FROM app.users WHERE username = p_username FOR UPDATE;
    IF NOT FOUND OR NOT v_user.is_active OR v_user.locked_until > now() THEN
        INSERT INTO app.auth_events (username, event)
        VALUES (left(p_username, 63), 'login_refused');
        RETURN;
    END IF;

    IF v_user.verifier IS DISTINCT FROM ops.token_hash(p_proof) THEN
        PERFORM app._count_failure(p_username);
        RETURN;
    END IF;

    UPDATE app.users SET failed_logins = 0, locked_until = NULL WHERE username = p_username;
    v_expires := now() + ops.policy_interval('session_ttl');
    INSERT INTO app.sessions (token_hash, username, expires_at)
    VALUES (ops.token_hash(p_token), p_username, v_expires);
    INSERT INTO app.auth_events (username, event) VALUES (p_username, 'login');
    RETURN QUERY SELECT v_expires;
END;
$$;

CREATE FUNCTION app._count_failure(p_username TEXT) RETURNS VOID
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE app.users
       SET locked_until  = CASE WHEN failed_logins + 1 >= 5
                                THEN now() + ops.policy_interval('login_lockout') END,
           failed_logins = CASE WHEN failed_logins + 1 >= 5 THEN 0 ELSE failed_logins + 1 END
     WHERE username = p_username;
    INSERT INTO app.auth_events (username, event) VALUES (p_username, 'wrong_password');
END;
$$;

--  The live session behind a token, or no row. p_touch counts this as
--  activity; an open event stream passes false, so leaving a tab open
--  does not keep a session alive.
CREATE FUNCTION app.resolve_session(p_token TEXT, p_touch BOOLEAN DEFAULT true)
RETURNS TABLE (username TEXT, display_name TEXT, role TEXT, approver TEXT,
               max_risk TEXT, expires_at TIMESTAMPTZ)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = app, pg_temp AS $$
#variable_conflict use_column
BEGIN
    PERFORM app._require_role('pipeline_api');
    IF p_touch THEN
        -- Once a minute is precise enough for an hour's idle limit.
        UPDATE app.sessions s SET last_seen_at = now()
         WHERE s.token_hash = ops.token_hash(p_token)
           AND s.revoked_at IS NULL AND s.expires_at > now()
           AND s.last_seen_at > now() - ops.policy_interval('session_idle')
           AND s.last_seen_at < now() - interval '1 minute';
    END IF;
    RETURN QUERY
    SELECT u.username, u.display_name, u.role, a.username, a.max_risk, s.expires_at
    FROM   app._live_session(p_token) s
    JOIN   app.users u ON u.username = s.username
    LEFT   JOIN ops.approvers a ON a.username = u.approver_username AND a.is_active;
END;
$$;

CREATE FUNCTION app._live_session(p_token TEXT) RETURNS SETOF app.sessions
LANGUAGE sql STABLE AS $$
    SELECT s.* FROM app.sessions s JOIN app.users u USING (username)
    WHERE  s.token_hash = ops.token_hash(p_token)
      AND  s.revoked_at IS NULL
      AND  s.expires_at > now()
      AND  s.last_seen_at > now() - ops.policy_interval('session_idle')
      AND  u.is_active
$$;

CREATE FUNCTION app.logout(p_token TEXT) RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = app, pg_temp AS $$
BEGIN
    PERFORM app._require_role('pipeline_api');
    INSERT INTO app.auth_events (username, event)
    SELECT username, 'logout' FROM app._live_session(p_token);
    UPDATE app.sessions SET revoked_at = now()
     WHERE token_hash = ops.token_hash(p_token) AND revoked_at IS NULL;
END;
$$;

--  Needs the current password as well as a session, so a stolen session
--  cannot take over the account. Guesses count towards the lockout, and
--  reaching it ends every session.
CREATE FUNCTION app.change_password(p_token TEXT, p_old_proof TEXT,
                                    p_new_salt TEXT, p_new_verifier TEXT)
RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER SET search_path = app, pg_temp AS $$
DECLARE v_user app.users%ROWTYPE;
BEGIN
    PERFORM app._require_role('pipeline_api');
    SELECT u.* INTO v_user FROM app.users u
    JOIN app._live_session(p_token) s USING (username) FOR UPDATE OF u;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'not signed in' USING ERRCODE = 'PA401';
    END IF;
    IF v_user.verifier IS DISTINCT FROM ops.token_hash(p_old_proof) THEN
        PERFORM app._count_failure(v_user.username);
        UPDATE app.sessions s SET revoked_at = now() FROM app.users u
         WHERE s.username = v_user.username AND s.revoked_at IS NULL
           AND u.username = s.username AND u.locked_until > now();
        RETURN false;
    END IF;
    UPDATE app.users SET salt = p_new_salt, verifier = p_new_verifier,
           failed_logins = 0, locked_until = NULL, password_changed_at = now()
     WHERE username = v_user.username;
    UPDATE app.sessions SET revoked_at = now()
     WHERE username = v_user.username AND revoked_at IS NULL
       AND token_hash <> ops.token_hash(p_token);
    INSERT INTO app.auth_events (username, event) VALUES (v_user.username, 'password_changed');
    RETURN true;
END;
$$;

--  The one change to the approval path: a token may now also be a live
--  session of a user linked to an approver. decide_action is untouched,
--  so expiry, authority and self-approval are checked exactly as before.
CREATE OR REPLACE FUNCTION ops.approver_for_token(p_token TEXT)
RETURNS TEXT
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ops, pg_temp AS $$
    SELECT c.username
    FROM   ops.approver_credentials c
    JOIN   ops.approvers a USING (username)
    WHERE  c.token_hash = ops.token_hash(p_token)
      AND  c.revoked_at IS NULL
      AND  c.expires_at > now()
      AND  a.is_active
    UNION ALL
    SELECT a.username
    FROM   app._live_session(p_token) s
    JOIN   app.users u ON u.username = s.username
    JOIN   ops.approvers a ON a.username = u.approver_username
    WHERE  a.is_active
    LIMIT  1
$$;


-- ---------------------------------------------------------------------
--  Jobs
-- ---------------------------------------------------------------------
--  No foreign keys into ops: dev_reset_agent_state truncates those
--  tables with CASCADE, and would take the running job with it.

CREATE TABLE app.jobs (
    job_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kind         TEXT NOT NULL CHECK (kind IN ('investigate', 'execute')),
    status       TEXT NOT NULL DEFAULT 'queued'
                 CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    logical_date DATE,
    scenario     TEXT,
    action_id    BIGINT,
    incident_id  TEXT,
    thread_id    TEXT,
    dedupe_key   TEXT UNIQUE,
    requested_by TEXT NOT NULL REFERENCES app.users(username),
    attempts     INTEGER NOT NULL DEFAULT 0,
    worker       TEXT,
    lease_until  TIMESTAMPTZ,
    result       JSONB,
    error        TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at   TIMESTAMPTZ,
    finished_at  TIMESTAMPTZ
);
CREATE INDEX idx_jobs_open ON app.jobs (created_at) WHERE status IN ('queued', 'running');
CREATE INDEX idx_jobs_recent ON app.jobs (created_at DESC, job_id DESC);

CREATE TABLE app.job_events (
    event_id   BIGSERIAL PRIMARY KEY,
    job_id     UUID NOT NULL REFERENCES app.jobs(job_id),
    kind       TEXT NOT NULL,
    data       JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_job_events_job ON app.job_events (job_id, event_id);

CREATE FUNCTION app.enqueue_investigation(
    p_token TEXT, p_logical_date DATE, p_scenario TEXT, p_client_key TEXT
) RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = app, pg_temp AS $$
DECLARE
    v_user TEXT;
    v_role TEXT;
    v_key  TEXT;
    v_job  app.jobs%ROWTYPE;
    v_id   UUID := gen_random_uuid();
BEGIN
    PERFORM app._require_role('pipeline_api');
    SELECT u.username, u.role INTO v_user, v_role
    FROM app._live_session(p_token) s JOIN app.users u ON u.username = s.username;
    IF v_user IS NULL THEN
        RAISE EXCEPTION 'not signed in' USING ERRCODE = 'PA401';
    END IF;
    IF v_role <> 'operator' THEN
        RAISE EXCEPTION 'starting an investigation needs the operator role'
            USING ERRCODE = 'PA403';
    END IF;

    PERFORM pg_advisory_xact_lock(hashtext('app.jobs:enqueue'), hashtext(v_user));
    v_key := 'user:' || v_user || ':' || p_client_key;      -- NULL without a key
    SELECT * INTO v_job FROM app.jobs WHERE dedupe_key = v_key;
    IF FOUND THEN
        IF v_job.logical_date IS DISTINCT FROM p_logical_date
           OR v_job.scenario IS DISTINCT FROM p_scenario THEN
            RAISE EXCEPTION 'that Idempotency-Key was used for a different request'
                USING ERRCODE = 'PA409';
        END IF;
        RETURN v_job.job_id;
    END IF;
    IF (SELECT count(*) FROM app.jobs
        WHERE requested_by = v_user AND status = 'queued') >= 20 THEN
        RAISE EXCEPTION 'you already have 20 jobs queued' USING ERRCODE = 'PA429';
    END IF;

    INSERT INTO app.jobs (job_id, kind, logical_date, scenario, thread_id, dedupe_key, requested_by)
    VALUES (v_id, 'investigate', p_logical_date, p_scenario, 'job-' || v_id, v_key, v_user);
    RETURN v_id;
END;
$$;

--  Called in the same transaction as decide_action, so there is never
--  an approval without its job, or a job without its approval. Keyed on
--  the approval EVENT: an action whose approval was revoked and given
--  again gets a new job.
CREATE FUNCTION app.enqueue_execution(p_token TEXT, p_action_id BIGINT) RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = app, pg_temp AS $$
DECLARE
    v_user   TEXT;
    v_action ops.agent_actions%ROWTYPE;
    v_event  BIGINT;
    v_key    TEXT;
    v_id     UUID;
BEGIN
    PERFORM app._require_role('pipeline_approver');
    SELECT username INTO v_user FROM app._live_session(p_token);
    SELECT * INTO v_action FROM ops.agent_actions WHERE action_id = p_action_id;
    IF v_user IS NULL OR v_action.approval_status IS DISTINCT FROM 'approved'
       OR v_action.approved_by IS DISTINCT FROM ops.approver_for_token(p_token) THEN
        RAISE EXCEPTION 'only the approver of an approved action may queue it'
            USING ERRCODE = 'PA403';
    END IF;
    SELECT max(event_id) INTO v_event FROM ops.action_events
    WHERE action_id = p_action_id AND event_type = 'approved';
    v_key := 'execute:' || v_action.idempotency_key || ':' || v_event;

    INSERT INTO app.jobs (kind, action_id, incident_id, thread_id, dedupe_key, requested_by)
    SELECT 'execute', p_action_id, i.incident_id, i.workflow_thread_id, v_key, v_user
    FROM   ops.incidents i WHERE i.incident_id = v_action.incident_id
    ON CONFLICT (dedupe_key) DO NOTHING
    RETURNING job_id INTO v_id;
    IF v_id IS NULL THEN
        SELECT job_id INTO v_id FROM app.jobs WHERE dedupe_key = v_key;
    END IF;
    RETURN v_id;
END;
$$;

--  Claim the oldest runnable job. First settles jobs whose worker died:
--  one retry (the graph continues from its last checkpoint, and
--  ops.claim_execution refuses a second execution), then failed.
--
--  A scenario job rewrites the day's platform data and clears incident
--  state, so it runs alone.
CREATE FUNCTION app.claim_job(p_worker TEXT) RETURNS SETOF app.jobs
LANGUAGE plpgsql SECURITY DEFINER SET search_path = app, pg_temp AS $$
DECLARE
    r    app.jobs%ROWTYPE;
    v_id UUID;
BEGIN
    PERFORM app._require_role('pipeline_investigator');
    PERFORM pg_advisory_xact_lock(hashtext('app.jobs:claim'));

    FOR r IN SELECT * FROM app.jobs
             WHERE status = 'running' AND lease_until < now() FOR UPDATE LOOP
        IF r.attempts >= 2 THEN
            UPDATE app.jobs SET status = 'failed', finished_at = now(), lease_until = NULL,
                   error = 'the worker stopped responding twice'
             WHERE job_id = r.job_id;
            INSERT INTO app.job_events (job_id, kind, data)
            VALUES (r.job_id, 'failed', '{"error": "the worker stopped responding twice"}');
        ELSE
            UPDATE app.jobs SET status = 'queued', worker = NULL, lease_until = NULL
             WHERE job_id = r.job_id;
            INSERT INTO app.job_events (job_id, kind, data)
            VALUES (r.job_id, 'requeued', '{"reason": "the worker stopped responding"}');
        END IF;
    END LOOP;

    SELECT j.job_id INTO v_id FROM app.jobs j
    WHERE  j.status = 'queued'
      AND  NOT EXISTS (SELECT 1 FROM app.jobs x WHERE x.status = 'running'
                       AND (x.scenario IS NOT NULL OR j.scenario IS NOT NULL))
    ORDER  BY j.created_at, j.job_id LIMIT 1 FOR UPDATE;
    IF v_id IS NULL THEN RETURN; END IF;

    INSERT INTO app.job_events (job_id, kind, data) VALUES (v_id, 'started', '{}');
    RETURN QUERY UPDATE app.jobs
        SET status = 'running', worker = p_worker, attempts = attempts + 1,
            started_at = COALESCE(started_at, now()),
            lease_until = now() + ops.policy_interval('job_lease')
        WHERE job_id = v_id RETURNING *;
END;
$$;

CREATE FUNCTION app.heartbeat_job(p_job UUID, p_worker TEXT) RETURNS BOOLEAN
LANGUAGE plpgsql SECURITY DEFINER SET search_path = app, pg_temp AS $$
BEGIN
    PERFORM app._require_role('pipeline_investigator');
    UPDATE app.jobs SET lease_until = now() + ops.policy_interval('job_lease')
     WHERE job_id = p_job AND worker = p_worker AND status = 'running';
    RETURN FOUND;
END;
$$;

--  Only the worker holding the job may write to it.
CREATE FUNCTION app._hold_job(p_job UUID, p_worker TEXT) RETURNS VOID
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM app._require_role('pipeline_investigator');
    PERFORM 1 FROM app.jobs WHERE job_id = p_job AND worker = p_worker
        AND status = 'running' FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'job % is not held by worker %', p_job, p_worker;
    END IF;
END;
$$;

CREATE FUNCTION app.job_progress(p_job UUID, p_worker TEXT, p_kind TEXT, p_data JSONB,
                                 p_incident TEXT DEFAULT NULL, p_action BIGINT DEFAULT NULL)
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = app, pg_temp AS $$
BEGIN
    PERFORM app._hold_job(p_job, p_worker);
    INSERT INTO app.job_events (job_id, kind, data) VALUES (p_job, p_kind, p_data);
    UPDATE app.jobs SET incident_id = COALESCE(p_incident, incident_id),
                        action_id   = COALESCE(p_action, action_id)
     WHERE job_id = p_job;
END;
$$;

CREATE FUNCTION app.finish_job(p_job UUID, p_worker TEXT, p_ok BOOLEAN,
                               p_result JSONB, p_error TEXT) RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = app, pg_temp AS $$
BEGIN
    PERFORM app._hold_job(p_job, p_worker);
    UPDATE app.jobs SET status = CASE WHEN p_ok THEN 'succeeded' ELSE 'failed' END,
           result = p_result, error = p_error, finished_at = now(), lease_until = NULL
     WHERE job_id = p_job;
    INSERT INTO app.job_events (job_id, kind, data)
    VALUES (p_job, CASE WHEN p_ok THEN 'succeeded' ELSE 'failed' END,
            COALESCE(p_result, '{}'::jsonb) || jsonb_strip_nulls(jsonb_build_object('error', p_error)));
END;
$$;


-- ---------------------------------------------------------------------
--  Grants
-- ---------------------------------------------------------------------

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA app FROM PUBLIC;

-- Checkpoint tables created before this migration belong to whichever
-- login started first. Hand them to the group; agent/graph.py now
-- creates them as the group.
DO $$
DECLARE t RECORD;
BEGIN
    FOR t IN SELECT tablename FROM pg_tables WHERE schemaname = 'workflow' LOOP
        EXECUTE format('ALTER TABLE workflow.%I OWNER TO pipeline_investigator', t.tablename);
    END LOOP;
END
$$;

GRANT USAGE ON SCHEMA app TO pipeline_api, pipeline_approver, pipeline_investigator;
GRANT USAGE ON SCHEMA meta, ops TO pipeline_api;

-- Reads what the pages show. Not app.users, sessions or credentials.
GRANT SELECT ON ALL TABLES IN SCHEMA meta TO pipeline_api;
GRANT SELECT ON ops.incidents, ops.agent_actions, ops.action_events, ops.tool_calls,
                ops.approvers, app.jobs, app.job_events TO pipeline_api;
GRANT EXECUTE ON FUNCTION
    app.login_challenge(TEXT), app.login(TEXT, TEXT, TEXT),
    app.resolve_session(TEXT, BOOLEAN), app.logout(TEXT),
    app.change_password(TEXT, TEXT, TEXT, TEXT),
    app.enqueue_investigation(TEXT, DATE, TEXT, TEXT) TO pipeline_api;

GRANT EXECUTE ON FUNCTION app.enqueue_execution(TEXT, BIGINT) TO pipeline_approver;

GRANT EXECUTE ON FUNCTION
    app.claim_job(TEXT), app.heartbeat_job(UUID, TEXT),
    app.job_progress(UUID, TEXT, TEXT, JSONB, TEXT, BIGINT),
    app.finish_job(UUID, TEXT, BOOLEAN, JSONB, TEXT) TO pipeline_investigator;

INSERT INTO meta.schema_migrations (version) VALUES ('009_api')
ON CONFLICT DO NOTHING;
