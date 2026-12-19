-- =====================================================================
--  008_security_hardening.sql :: identity, least privilege, two-phase
--  execution, expiry, and race-free hash chains
-- =====================================================================
--  docs/BATCH1_SECURITY.md lists the findings this migration closes.
--  The short version:
--
--   F1  An approver was a username the caller typed. Approval now
--       needs a personal token, verified HERE, and the generic event
--       function refuses to write 'approved' for anyone, the
--       superuser included.
--   F2  Every component ran as the superuser. Three group roles now
--       separate investigating, approving and executing, and each
--       role-specific write goes through a function that checks it.
--   F3  An incident could be marked resolved after a failed or locked
--       execution. A trigger now refuses that.
--   F4  The side effect ran inside a transaction that committed only
--       afterwards, so a crash between the two re-ran it. Execution is
--       now claim -> perform -> finish, with a lease.
--   F5  Concurrent appends read the same predecessor hash and forked
--       both chains. Appends are now serialised.
--   F6  Proposals and approvals never expired, and authority was not
--       re-checked at execution. Both are now policy, enforced here.
--
--  Nothing here changes what the agent decides. The eval numbers must
--  come out identical before and after.
-- =====================================================================


-- ---------------------------------------------------------------------
--  Roles (F2)
-- ---------------------------------------------------------------------
--  NOLOGIN group roles. Login users are created and granted these by
--  `python -m warehouse.roles --provision`, which reads their
--  passwords from the environment: a migration is committed to git and
--  must never contain one.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pipeline_investigator') THEN
        CREATE ROLE pipeline_investigator NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pipeline_approver') THEN
        CREATE ROLE pipeline_approver NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pipeline_executor') THEN
        CREATE ROLE pipeline_executor NOLOGIN;
    END IF;
END
$$;

-- Holds the LangGraph checkpoint tables, which the checkpointer
-- creates on first use. Kept out of `public` so its owner's rights
-- end at workflow state.
CREATE SCHEMA IF NOT EXISTS workflow;


-- ---------------------------------------------------------------------
--  Policy (F6)
-- ---------------------------------------------------------------------
--  Time limits live in a table, so changing one is an UPDATE that
--  leaves a trace, not a deploy.

CREATE TABLE ops.policy (
    key   TEXT PRIMARY KEY,
    value INTERVAL NOT NULL,
    note  TEXT NOT NULL
);

INSERT INTO ops.policy (key, value, note) VALUES
  ('proposal_ttl_low',    '24 hours',   'a pending low-risk proposal expires after this'),
  ('proposal_ttl_medium', '8 hours',    'a pending medium-risk proposal expires after this'),
  ('proposal_ttl_high',   '4 hours',    'a pending high-risk proposal expires after this'),
  ('approval_ttl',        '2 hours',    'an approval must start executing within this'),
  ('execution_lease',     '15 minutes', 'a claimed execution not finished by then is presumed crashed');

CREATE OR REPLACE FUNCTION ops.policy_interval(p_key TEXT)
RETURNS INTERVAL LANGUAGE plpgsql STABLE AS $$
DECLARE v INTERVAL;
BEGIN
    SELECT value INTO v FROM ops.policy WHERE key = p_key;
    IF v IS NULL THEN
        RAISE EXCEPTION 'missing policy %', p_key;
    END IF;
    RETURN v;
END;
$$;


-- ---------------------------------------------------------------------
--  Lifecycle vocabulary
-- ---------------------------------------------------------------------
--  New values are used only inside function bodies, which resolve them
--  at call time, after this migration has committed.

ALTER TYPE ops.approval_status   ADD VALUE IF NOT EXISTS 'executing';
ALTER TYPE ops.action_event_type ADD VALUE IF NOT EXISTS 'execution_started';
ALTER TYPE ops.action_event_type ADD VALUE IF NOT EXISTS 'approval_revoked';

ALTER TABLE ops.agent_actions
    ADD COLUMN expires_at            TIMESTAMPTZ,
    ADD COLUMN execution_worker      TEXT,
    ADD COLUMN execution_lease_until TIMESTAMPTZ;

UPDATE ops.agent_actions
   SET expires_at = proposed_at + ops.policy_interval('proposal_ttl_' || risk_level)
 WHERE expires_at IS NULL;

-- F7: a paused run is found from its incident, not from a terminal.
ALTER TABLE ops.incidents ADD COLUMN workflow_thread_id TEXT;
CREATE INDEX idx_incidents_thread ON ops.incidents (workflow_thread_id);


-- ---------------------------------------------------------------------
--  Race-free chains (F5)
-- ---------------------------------------------------------------------
--  Two fixes, both needed:
--
--   * a transaction-scoped advisory lock, so only one append at a time
--     reads "the latest hash"
--   * the id is taken INSIDE the lock. BIGSERIAL assigns it before the
--     trigger runs, so without this, ids could disagree with commit
--     order, and verification (which walks by id) would report a break.
--
--  The hashed fields are unchanged, so every existing row still
--  verifies.
--
--  The column defaults are dropped so the trigger is the only thing
--  that draws from the sequence. Otherwise every insert would consume
--  two ids and they would run 2, 4, 6. The sequences stay owned by the
--  columns, so TRUNCATE ... RESTART IDENTITY still resets them.

ALTER TABLE ops.agent_actions ALTER COLUMN action_id DROP DEFAULT;
ALTER TABLE ops.action_events ALTER COLUMN event_id DROP DEFAULT;

CREATE OR REPLACE FUNCTION ops.hash_action()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
    last_hash TEXT;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('ops.agent_actions:chain'));
    NEW.action_id := nextval(pg_get_serial_sequence('ops.agent_actions', 'action_id'));
    NEW.expires_at := COALESCE(NEW.expires_at,
        now() + ops.policy_interval('proposal_ttl_' || NEW.risk_level));

    SELECT row_hash INTO last_hash
    FROM ops.agent_actions ORDER BY action_id DESC LIMIT 1;

    NEW.prev_hash := last_hash;
    NEW.row_hash := encode(sha256(concat_ws('|',
        COALESCE(last_hash, 'GENESIS'),
        NEW.incident_id,
        NEW.idempotency_key,
        NEW.action_type,
        NEW.action_payload::text,
        COALESCE(NEW.target_pipeline, ''),
        NEW.risk_level,
        NEW.is_reversible::text,
        NEW.rationale,
        NEW.proposed_by
    )::bytea), 'hex');
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION ops.hash_action_event()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
    last_hash TEXT;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('ops.action_events:chain'));
    NEW.event_id := nextval(pg_get_serial_sequence('ops.action_events', 'event_id'));

    SELECT row_hash INTO last_hash
    FROM ops.action_events ORDER BY event_id DESC LIMIT 1;

    NEW.prev_hash := last_hash;
    NEW.row_hash := encode(sha256(concat_ws('|',
        COALESCE(last_hash, 'GENESIS'),
        NEW.action_id::text,
        NEW.event_type::text,
        NEW.actor,
        COALESCE(NEW.note, ''),
        NEW.payload::text
    )::bytea), 'hex');
    RETURN NEW;
END;
$$;

-- The expiry is part of what was proposed: freeze it with the rest.
CREATE OR REPLACE FUNCTION ops.guard_action_immutability()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.incident_id     IS DISTINCT FROM OLD.incident_id
    OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
    OR NEW.action_type     IS DISTINCT FROM OLD.action_type
    OR NEW.action_payload  IS DISTINCT FROM OLD.action_payload
    OR NEW.risk_level      IS DISTINCT FROM OLD.risk_level
    OR NEW.proposed_at     IS DISTINCT FROM OLD.proposed_at
    OR NEW.proposed_by     IS DISTINCT FROM OLD.proposed_by
    OR NEW.expires_at      IS DISTINCT FROM OLD.expires_at
    OR NEW.prev_hash       IS DISTINCT FROM OLD.prev_hash
    OR NEW.row_hash        IS DISTINCT FROM OLD.row_hash THEN
        RAISE EXCEPTION
          'agent_actions row % is append-only; cannot alter proposal or hash fields',
          OLD.action_id;
    END IF;
    RETURN NEW;
END;
$$;


-- ---------------------------------------------------------------------
--  Approver identity (F1)
-- ---------------------------------------------------------------------
--  The agent's own identity can never hold approval authority.

ALTER TABLE ops.approvers
    ADD CONSTRAINT approvers_not_the_agent CHECK (username <> 'pipeline-ops-agent');

--  A token is 256 random bits, generated by the issuing client. Only
--  its SHA-256 is stored. The token is unguessable, so an unsalted
--  hash is enough, and a leaked table reveals no usable credential.
CREATE TABLE ops.approver_credentials (
    credential_id BIGSERIAL PRIMARY KEY,
    username      TEXT NOT NULL REFERENCES ops.approvers(username),
    token_hash    TEXT NOT NULL UNIQUE,
    label         TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL,
    revoked_at    TIMESTAMPTZ,
    last_used_at  TIMESTAMPTZ
);

CREATE INDEX idx_approver_credentials_user ON ops.approver_credentials (username);

CREATE OR REPLACE FUNCTION ops.token_hash(p_token TEXT)
RETURNS TEXT LANGUAGE sql IMMUTABLE AS $$
    SELECT encode(sha256(convert_to(p_token, 'UTF8')), 'hex')
$$;

CREATE OR REPLACE FUNCTION ops.issue_approver_token(
    p_username TEXT, p_token TEXT, p_ttl INTERVAL, p_label TEXT DEFAULT NULL
) RETURNS BIGINT
LANGUAGE plpgsql AS $$
DECLARE v_id BIGINT;
BEGIN
    IF p_token IS NULL OR length(p_token) < 32 THEN
        RAISE EXCEPTION 'approver tokens must be at least 32 characters';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM ops.approvers
                   WHERE username = p_username AND is_active) THEN
        RAISE EXCEPTION 'unknown or inactive approver %', p_username;
    END IF;
    INSERT INTO ops.approver_credentials (username, token_hash, label, expires_at)
    VALUES (p_username, ops.token_hash(p_token), p_label, now() + p_ttl)
    RETURNING credential_id INTO v_id;
    RETURN v_id;
END;
$$;

--  Resolve a token to the approver it belongs to. NULL when the token
--  is unknown, expired or revoked: the caller learns nothing about
--  which of the three it was.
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
$$;


-- ---------------------------------------------------------------------
--  The one internal append, and the derived column it keeps in step
-- ---------------------------------------------------------------------
--  Granted to nobody. Every public entry point below decides whether
--  the caller may append this event, then calls this.

CREATE OR REPLACE FUNCTION ops._append_action_event(
    p_action_id  BIGINT,
    p_event_type ops.action_event_type,
    p_actor      TEXT,
    p_note       TEXT,
    p_payload    JSONB
) RETURNS BIGINT
LANGUAGE plpgsql AS $$
DECLARE v_event_id BIGINT;
BEGIN
    INSERT INTO ops.action_events (action_id, event_type, actor, note, payload)
    VALUES (p_action_id, p_event_type, p_actor, p_note, COALESCE(p_payload, '{}'::jsonb))
    RETURNING event_id INTO v_event_id;

    UPDATE ops.agent_actions
       SET approval_status = CASE p_event_type::text
               WHEN 'approved'          THEN 'approved'::ops.approval_status
               WHEN 'rejected'          THEN 'rejected'::ops.approval_status
               WHEN 'execution_started' THEN 'executing'::ops.approval_status
               WHEN 'executed'          THEN 'executed'::ops.approval_status
               WHEN 'execution_failed'  THEN 'failed'::ops.approval_status
               WHEN 'expired'           THEN 'expired'::ops.approval_status
               -- A revoked approval sends the action back for a fresh
               -- decision; the proposal's own expiry still applies.
               WHEN 'approval_revoked'  THEN 'pending'::ops.approval_status
               ELSE approval_status END,
           approved_by = CASE p_event_type::text
               WHEN 'approved' THEN p_actor
               WHEN 'approval_revoked' THEN NULL
               ELSE approved_by END,
           approved_at = CASE p_event_type::text
               WHEN 'approved' THEN now()
               WHEN 'approval_revoked' THEN NULL
               ELSE approved_at END,
           rejection_note = CASE WHEN p_event_type::text = 'rejected'
                                 THEN p_note ELSE rejection_note END,
           executed_at = CASE WHEN p_event_type::text = 'executed'
                              THEN now() ELSE executed_at END,
           execution_result = CASE WHEN p_event_type::text IN ('executed', 'execution_failed')
                                   THEN p_payload ELSE execution_result END,
           execution_worker = CASE WHEN p_event_type::text = 'execution_started'
                                   THEN p_payload ->> 'worker' ELSE execution_worker END,
           execution_lease_until = CASE
               WHEN p_event_type::text = 'execution_started'
                   THEN (p_payload ->> 'lease_until')::timestamptz
               WHEN p_event_type::text IN ('executed', 'execution_failed')
                   THEN NULL
               ELSE execution_lease_until END
     WHERE action_id = p_action_id;

    RETURN v_event_id;
END;
$$;

REVOKE ALL ON FUNCTION ops._append_action_event(BIGINT, ops.action_event_type, TEXT, TEXT, JSONB) FROM PUBLIC;


-- ---------------------------------------------------------------------
--  record_action_event: narrowed to the one event the agent may write
-- ---------------------------------------------------------------------
--  Same signature as 004, so callers that only record proposals keep
--  working. Every event that grants, consumes or ends authority now
--  has its own entry point, and this one refuses them, whoever calls.

CREATE OR REPLACE FUNCTION ops.record_action_event(
    p_action_id  BIGINT,
    p_event_type ops.action_event_type,
    p_actor      TEXT,
    p_note       TEXT DEFAULT NULL,
    p_payload    JSONB DEFAULT '{}'::jsonb
) RETURNS BIGINT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ops, pg_temp AS $$
DECLARE
    v_status ops.approval_status;
BEGIN
    SELECT approval_status INTO v_status
    FROM ops.agent_actions WHERE action_id = p_action_id;
    IF v_status IS NULL THEN
        RAISE EXCEPTION 'unknown action_id %', p_action_id;
    END IF;

    IF p_event_type::text IN ('approved', 'rejected') THEN
        RAISE EXCEPTION
          'cannot % action % here: decisions are recorded only by '
          'ops.decide_action with an approver token', p_event_type, p_action_id;
    END IF;

    IF p_event_type::text IN ('execution_started', 'executed', 'execution_failed') THEN
        RAISE EXCEPTION
          'action % is %, not approved for this path: execution events are '
          'recorded only by ops.claim_execution and ops.finish_execution',
          p_action_id, v_status;
    END IF;

    IF p_event_type::text IN ('expired', 'approval_revoked') THEN
        RAISE EXCEPTION
          'expiry and revocation are recorded only by ops.expire_stale_actions '
          'and ops.claim_execution';
    END IF;

    -- What remains is 'proposed', exactly once per action.
    IF NOT pg_has_role(session_user, 'pipeline_investigator', 'MEMBER') THEN
        RAISE EXCEPTION 'role % may not record proposals', session_user;
    END IF;
    IF EXISTS (SELECT 1 FROM ops.action_events WHERE action_id = p_action_id) THEN
        RAISE EXCEPTION 'action % already has a lifecycle', p_action_id;
    END IF;

    RETURN ops._append_action_event(p_action_id, p_event_type, p_actor, p_note, p_payload);
END;
$$;


-- ---------------------------------------------------------------------
--  decide_action: the only way an approval or rejection is written (F1, F6)
-- ---------------------------------------------------------------------

CREATE OR REPLACE FUNCTION ops.decide_action(
    p_action_id BIGINT,
    p_decision  TEXT,
    p_token     TEXT,
    p_note      TEXT DEFAULT NULL
) RETURNS TABLE (outcome TEXT, actor TEXT, event_id BIGINT)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ops, pg_temp AS $$
DECLARE
    v_actor    TEXT;
    v_action   ops.agent_actions%ROWTYPE;
    v_max_risk TEXT;
    v_rank     CONSTANT JSONB := '{"low":1,"medium":2,"high":3}'::jsonb;
    v_event    BIGINT;
BEGIN
    IF NOT pg_has_role(session_user, 'pipeline_approver', 'MEMBER') THEN
        RAISE EXCEPTION 'role % may not decide actions', session_user;
    END IF;
    IF p_decision NOT IN ('approve', 'reject') THEN
        RAISE EXCEPTION 'decision must be approve or reject, not %', p_decision;
    END IF;

    v_actor := ops.approver_for_token(p_token);
    IF v_actor IS NULL THEN
        RAISE EXCEPTION 'invalid, expired or revoked approver token';
    END IF;

    SELECT * INTO v_action FROM ops.agent_actions
    WHERE action_id = p_action_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unknown action_id %', p_action_id;
    END IF;
    IF v_action.approval_status <> 'pending' THEN
        RAISE EXCEPTION 'action % is already %, cannot decide it',
            p_action_id, v_action.approval_status;
    END IF;
    IF v_actor = v_action.proposed_by THEN
        RAISE EXCEPTION 'the proposer of action % cannot decide it', p_action_id;
    END IF;

    -- Expiry is recorded, not raised: a raise would roll the record
    -- back with it, and the next caller would meet the same stale row.
    IF v_action.expires_at IS NOT NULL AND v_action.expires_at < now() THEN
        v_event := ops._append_action_event(p_action_id, 'expired', 'policy',
            'proposal expired before a decision', jsonb_build_object(
                'expires_at', v_action.expires_at, 'attempted_by', v_actor));
        UPDATE ops.incidents
           SET status = 'escalated', escalated = true,
               escalation_reason = COALESCE(escalation_reason || E'\n', '')
                   || format('action %s expired without a decision', p_action_id)
         WHERE incident_id = v_action.incident_id
           AND status NOT IN ('resolved', 'rejected', 'escalated');
        UPDATE ops.approver_credentials SET last_used_at = now()
         WHERE token_hash = ops.token_hash(p_token);
        RETURN QUERY SELECT 'expired'::text, v_actor, v_event;
        RETURN;
    END IF;

    IF p_decision = 'approve' THEN
        SELECT max_risk INTO v_max_risk FROM ops.approvers WHERE username = v_actor;
        IF (v_rank ->> v_max_risk)::int < (v_rank ->> v_action.risk_level)::int THEN
            RAISE EXCEPTION
                'approver % has max_risk=% and cannot approve a %-risk action',
                v_actor, v_max_risk, v_action.risk_level;
        END IF;
        v_event := ops._append_action_event(p_action_id, 'approved', v_actor, p_note, '{}'::jsonb);
    ELSE
        v_event := ops._append_action_event(p_action_id, 'rejected', v_actor, p_note, '{}'::jsonb);
        UPDATE ops.incidents SET status = 'rejected'
         WHERE incident_id = v_action.incident_id;
    END IF;

    UPDATE ops.approver_credentials SET last_used_at = now()
     WHERE token_hash = ops.token_hash(p_token);

    RETURN QUERY SELECT (CASE WHEN p_decision = 'approve' THEN 'approved' ELSE 'rejected' END)::text,
                        v_actor, v_event;
END;
$$;


-- ---------------------------------------------------------------------
--  Two-phase execution (F3, F4, F6)
-- ---------------------------------------------------------------------
--  claim_execution commits BEFORE the side effect. After it returns
--  'claimed', the database says "executing, by this worker, until this
--  time", whatever happens to the process next.

CREATE OR REPLACE FUNCTION ops.claim_execution(p_action_id BIGINT, p_worker TEXT)
RETURNS TABLE (outcome TEXT, detail TEXT)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ops, pg_temp AS $$
DECLARE
    v_action   ops.agent_actions%ROWTYPE;
    v_approver ops.approvers%ROWTYPE;
    v_rank     CONSTANT JSONB := '{"low":1,"medium":2,"high":3}'::jsonb;
    v_lease    TIMESTAMPTZ;
BEGIN
    IF NOT pg_has_role(session_user, 'pipeline_executor', 'MEMBER') THEN
        RAISE EXCEPTION 'role % may not execute actions', session_user;
    END IF;
    IF p_worker IS NULL OR length(p_worker) = 0 THEN
        RAISE EXCEPTION 'a worker id is required';
    END IF;

    -- Row lock: concurrent claimers queue here and each sees the
    -- previous claimer's committed result.
    SELECT * INTO v_action FROM ops.agent_actions
    WHERE action_id = p_action_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unknown action_id %', p_action_id;
    END IF;

    IF v_action.approval_status = 'executed' THEN
        RETURN QUERY SELECT 'already_executed'::text, 'executed at ' || v_action.executed_at::text;
        RETURN;
    END IF;
    IF v_action.approval_status = 'executing' THEN
        RETURN QUERY SELECT 'in_progress'::text,
            format('claimed by %s until %s', v_action.execution_worker,
                   v_action.execution_lease_until);
        RETURN;
    END IF;
    IF v_action.approval_status <> 'approved' THEN
        RETURN QUERY SELECT 'not_approved'::text, v_action.approval_status::text;
        RETURN;
    END IF;

    -- An approval is a decision about the platform as it was. Past the
    -- TTL, it is a decision about a platform that no longer exists.
    IF v_action.approved_at + ops.policy_interval('approval_ttl') < now() THEN
        PERFORM ops._append_action_event(p_action_id, 'expired', 'policy',
            'approval expired before execution started', jsonb_build_object(
                'approved_at', v_action.approved_at, 'approved_by', v_action.approved_by));
        RETURN QUERY SELECT 'expired'::text, 'approval expired before execution started';
        RETURN;
    END IF;

    -- Re-check the approver as they are NOW, not as they were.
    SELECT * INTO v_approver FROM ops.approvers WHERE username = v_action.approved_by;
    IF NOT FOUND OR NOT v_approver.is_active
       OR (v_rank ->> v_approver.max_risk)::int < (v_rank ->> v_action.risk_level)::int THEN
        PERFORM ops._append_action_event(p_action_id, 'approval_revoked', 'policy',
            'approver no longer holds authority for this action', jsonb_build_object(
                'approved_by', v_action.approved_by,
                'active', COALESCE(v_approver.is_active, false),
                'max_risk', v_approver.max_risk));
        RETURN QUERY SELECT 'approval_revoked'::text,
            format('%s no longer has authority for a %s-risk action',
                   v_action.approved_by, v_action.risk_level);
        RETURN;
    END IF;

    v_lease := now() + ops.policy_interval('execution_lease');
    PERFORM ops._append_action_event(p_action_id, 'execution_started', p_worker,
        'claimed for execution', jsonb_build_object(
            'worker', p_worker, 'lease_until', v_lease,
            'idempotency_key', v_action.idempotency_key));
    UPDATE ops.incidents SET status = 'executing'
     WHERE incident_id = v_action.incident_id
       AND status NOT IN ('resolved', 'rejected');

    RETURN QUERY SELECT 'claimed'::text, v_lease::text;
END;
$$;


CREATE OR REPLACE FUNCTION ops.finish_execution(
    p_action_id BIGINT,
    p_worker    TEXT,
    p_ok        BOOLEAN,
    p_result    JSONB,
    p_verified  BOOLEAN
) RETURNS TEXT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ops, pg_temp AS $$
DECLARE
    v_action ops.agent_actions%ROWTYPE;
BEGIN
    IF NOT pg_has_role(session_user, 'pipeline_executor', 'MEMBER') THEN
        RAISE EXCEPTION 'role % may not execute actions', session_user;
    END IF;

    SELECT * INTO v_action FROM ops.agent_actions
    WHERE action_id = p_action_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unknown action_id %', p_action_id;
    END IF;
    -- Only the worker holding the claim may finish it. A worker whose
    -- lease was recovered from under it must not overwrite the record.
    IF v_action.approval_status <> 'executing'
       OR v_action.execution_worker IS DISTINCT FROM p_worker THEN
        RAISE EXCEPTION 'action % is not being executed by worker % (status %)',
            p_action_id, p_worker, v_action.approval_status;
    END IF;

    IF p_ok THEN
        PERFORM ops._append_action_event(p_action_id, 'executed', p_worker,
            'executed after approval', p_result);
    ELSE
        PERFORM ops._append_action_event(p_action_id, 'execution_failed', p_worker,
            'execution failed', p_result);
    END IF;

    -- Resolved only when the action succeeded AND recovery was
    -- verified. Anything less goes to a human.
    IF p_ok AND p_verified THEN
        UPDATE ops.incidents SET status = 'resolved', closed_at = now()
         WHERE incident_id = v_action.incident_id;
        RETURN 'resolved';
    END IF;

    UPDATE ops.incidents
       SET status = 'escalated', escalated = true,
           escalation_reason = COALESCE(escalation_reason || E'\n', '') ||
               CASE WHEN p_ok
                    THEN format('action %s executed but recovery was not verified', p_action_id)
                    ELSE format('action %s failed: %s', p_action_id,
                                left(COALESCE(p_result ->> 'error', 'no detail'), 500))
               END
     WHERE incident_id = v_action.incident_id;
    RETURN 'escalated';
END;
$$;


--  A claim whose lease ran out belongs to a worker that died, or hung,
--  at an unknown point. The side effect may or may not have happened,
--  so the honest record is "outcome unknown", and a human verifies the
--  platform before anything is re-proposed. Re-running it automatically
--  is exactly the double backfill that two-phase execution prevents.
CREATE OR REPLACE FUNCTION ops.recover_stale_executions()
RETURNS INTEGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ops, pg_temp AS $$
DECLARE
    r RECORD;
    n INTEGER := 0;
BEGIN
    IF NOT pg_has_role(session_user, 'pipeline_executor', 'MEMBER') THEN
        RAISE EXCEPTION 'role % may not recover executions', session_user;
    END IF;
    FOR r IN SELECT * FROM ops.agent_actions
             WHERE approval_status = 'executing'
               AND execution_lease_until < now()
             FOR UPDATE SKIP LOCKED LOOP
        PERFORM ops._append_action_event(r.action_id, 'execution_failed', 'policy',
            'worker lease expired; outcome unknown', jsonb_build_object(
                'reason', 'lease_expired', 'outcome', 'unknown',
                'worker', r.execution_worker,
                'lease_until', r.execution_lease_until));
        UPDATE ops.incidents
           SET status = 'escalated', escalated = true,
               escalation_reason = COALESCE(escalation_reason || E'\n', '') ||
                   format('action %s: executor lease expired, outcome unknown; '
                          'verify the platform before re-proposing', r.action_id)
         WHERE incident_id = r.incident_id;
        n := n + 1;
    END LOOP;
    RETURN n;
END;
$$;


--  Pending proposals past their expiry. Run by the executor's sweep;
--  decide_action also catches them one at a time.
CREATE OR REPLACE FUNCTION ops.expire_stale_actions()
RETURNS INTEGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ops, pg_temp AS $$
DECLARE
    r RECORD;
    n INTEGER := 0;
BEGIN
    IF NOT pg_has_role(session_user, 'pipeline_executor', 'MEMBER') THEN
        RAISE EXCEPTION 'role % may not expire actions', session_user;
    END IF;
    FOR r IN SELECT * FROM ops.agent_actions
             WHERE approval_status = 'pending' AND expires_at < now()
             FOR UPDATE SKIP LOCKED LOOP
        PERFORM ops._append_action_event(r.action_id, 'expired', 'policy',
            'proposal expired before a decision',
            jsonb_build_object('expires_at', r.expires_at));
        UPDATE ops.incidents
           SET status = 'escalated', escalated = true,
               escalation_reason = COALESCE(escalation_reason || E'\n', '') ||
                   format('action %s expired without a decision', r.action_id)
         WHERE incident_id = r.incident_id
           AND status NOT IN ('resolved', 'rejected', 'escalated');
        n := n + 1;
    END LOOP;
    RETURN n;
END;
$$;


-- ---------------------------------------------------------------------
--  Incident resolution guard (F3)
-- ---------------------------------------------------------------------
--  'resolved' means one of two things, and nothing else:
--    * the agent concluded nothing was wrong (root_cause no_incident)
--    * an action for this incident executed, and finish_execution
--      verified the recovery
--  Once resolved, an incident stays resolved. A later write that tries
--  to reopen or relabel it is refused instead of silently applied.

CREATE OR REPLACE FUNCTION ops.guard_incident_resolution()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status = 'resolved' AND NEW.status IS DISTINCT FROM 'resolved' THEN
        RAISE EXCEPTION 'incident % is resolved; it cannot move to %',
            OLD.incident_id, NEW.status;
    END IF;
    IF NEW.status = 'resolved' AND OLD.status IS DISTINCT FROM 'resolved' THEN
        IF COALESCE(NEW.root_cause_label, '') <> 'no_incident'
           AND NOT EXISTS (SELECT 1 FROM ops.agent_actions
                           WHERE incident_id = NEW.incident_id
                             AND approval_status = 'executed') THEN
            RAISE EXCEPTION
                'incident % cannot be resolved: no action for it has executed',
                NEW.incident_id;
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_guard_incident_resolution
BEFORE UPDATE ON ops.incidents
FOR EACH ROW EXECUTE FUNCTION ops.guard_incident_resolution();


-- ---------------------------------------------------------------------
--  dev reset covers the new state
-- ---------------------------------------------------------------------
--  Credentials are deliberately NOT cleared: they belong to people,
--  not to an eval run.

CREATE OR REPLACE FUNCTION ops.dev_reset_agent_state()
RETURNS TABLE (incidents_removed BIGINT, actions_removed BIGINT,
               events_removed BIGINT, tool_calls_removed BIGINT)
LANGUAGE plpgsql AS $$
DECLARE
    v_inc BIGINT; v_act BIGINT; v_evt BIGINT; v_tc BIGINT;
BEGIN
    SELECT count(*) INTO v_inc FROM ops.incidents;
    SELECT count(*) INTO v_act FROM ops.agent_actions;
    SELECT count(*) INTO v_evt FROM ops.action_events;
    SELECT count(*) INTO v_tc  FROM ops.tool_calls;

    ALTER TABLE ops.action_events DISABLE TRIGGER trg_block_event_update;
    ALTER TABLE ops.action_events DISABLE TRIGGER trg_block_event_delete;
    ALTER TABLE ops.agent_actions DISABLE TRIGGER trg_guard_action_immutability;

    TRUNCATE ops.action_events, ops.tool_calls, ops.agent_actions,
             ops.incidents RESTART IDENTITY CASCADE;

    ALTER TABLE ops.action_events ENABLE TRIGGER trg_block_event_update;
    ALTER TABLE ops.action_events ENABLE TRIGGER trg_block_event_delete;
    ALTER TABLE ops.agent_actions ENABLE TRIGGER trg_guard_action_immutability;

    RETURN QUERY SELECT v_inc, v_act, v_evt, v_tc;
END;
$$;


-- ---------------------------------------------------------------------
--  Grants (F2)
-- ---------------------------------------------------------------------
--  Functions are executable by PUBLIC unless revoked. Revoke every
--  function that writes, then grant each to the role that needs it.

REVOKE ALL ON FUNCTION ops.dev_reset_agent_state() FROM PUBLIC;
REVOKE ALL ON FUNCTION ops.issue_approver_token(TEXT, TEXT, INTERVAL, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION ops.approver_for_token(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION ops.record_action_event(BIGINT, ops.action_event_type, TEXT, TEXT, JSONB) FROM PUBLIC;
REVOKE ALL ON FUNCTION ops.decide_action(BIGINT, TEXT, TEXT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION ops.claim_execution(BIGINT, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION ops.finish_execution(BIGINT, TEXT, BOOLEAN, JSONB, BOOLEAN) FROM PUBLIC;
REVOKE ALL ON FUNCTION ops.recover_stale_executions() FROM PUBLIC;
REVOKE ALL ON FUNCTION ops.expire_stale_actions() FROM PUBLIC;

-- Every role reads the platform metadata, which is what an incident is about.
GRANT USAGE ON SCHEMA meta, warehouse, ops
    TO pipeline_investigator, pipeline_approver, pipeline_executor;
GRANT SELECT ON ALL TABLES IN SCHEMA meta, warehouse
    TO pipeline_investigator, pipeline_approver, pipeline_executor;

-- Investigator: open, diagnose, propose and escalate. Nothing that
-- approves or executes.
GRANT SELECT ON ops.incidents, ops.agent_actions, ops.action_events,
                ops.tool_calls, ops.approvers, ops.policy,
                ops.v_incident_cost, ops.v_action_timeline
    TO pipeline_investigator;
GRANT INSERT, UPDATE ON ops.incidents TO pipeline_investigator;
GRANT INSERT ON ops.agent_actions, ops.tool_calls TO pipeline_investigator;
GRANT USAGE ON SEQUENCE ops.agent_actions_action_id_seq,
                        ops.tool_calls_call_id_seq
    TO pipeline_investigator;
GRANT EXECUTE ON FUNCTION ops.record_action_event(BIGINT, ops.action_event_type, TEXT, TEXT, JSONB)
    TO pipeline_investigator;
GRANT USAGE, CREATE ON SCHEMA workflow TO pipeline_investigator;

-- Approver: read the evidence, then decide. No direct writes at all.
GRANT SELECT ON ops.incidents, ops.agent_actions, ops.action_events,
                ops.tool_calls, ops.approvers, ops.policy,
                ops.v_action_timeline
    TO pipeline_approver;
GRANT EXECUTE ON FUNCTION ops.decide_action(BIGINT, TEXT, TEXT, TEXT),
                          ops.approver_for_token(TEXT)
    TO pipeline_approver;

-- Executor: claim, finish, sweep. Every write is a checked function.
GRANT SELECT ON ops.incidents, ops.agent_actions, ops.action_events,
                ops.approvers, ops.policy
    TO pipeline_executor;
GRANT INSERT ON ops.tool_calls TO pipeline_executor;
GRANT USAGE ON SEQUENCE ops.tool_calls_call_id_seq TO pipeline_executor;
GRANT EXECUTE ON FUNCTION ops.claim_execution(BIGINT, TEXT),
                          ops.finish_execution(BIGINT, TEXT, BOOLEAN, JSONB, BOOLEAN),
                          ops.recover_stale_executions(),
                          ops.expire_stale_actions()
    TO pipeline_executor;


INSERT INTO meta.schema_migrations (version) VALUES ('008_security_hardening')
ON CONFLICT DO NOTHING;
