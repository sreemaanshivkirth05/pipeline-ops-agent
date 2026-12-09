-- =====================================================================
--  004_approval_events.sql :: make the lifecycle append-only
-- =====================================================================
--  FIXES A REAL DESIGN FLAW IN 003.
--
--  003 hash-chained ops.agent_actions over a payload that included
--  approval_status and approved_by. Those columns legitimately change
--  when a human approves an action, so every honest approval broke the
--  chain. verify_audit_chain() then reported tampering on normal use,
--  which makes the control worthless -- an alarm that fires constantly
--  gets switched off.
--
--  The mistake was modelling a LIFECYCLE as mutable state. Approval is
--  an event that happened at a point in time, by a named person. Events
--  are appended, never edited.
--
--  After this migration:
--
--    ops.agent_actions   the immutable proposal. Its hash covers only
--                        fields that must never change.
--    ops.action_events   the append-only lifecycle, hash-chained.
--                        UPDATE and DELETE are blocked outright.
--    agent_actions.approval_status  becomes a DERIVED convenience
--                        column, maintained by a trigger. Querying it
--                        is fine; it is not the source of truth.
--
--  Tampering is now detectable where it matters: you cannot forge an
--  approval without appending an event, and you cannot append one
--  without extending the chain.
-- =====================================================================

CREATE TYPE ops.action_event_type AS ENUM (
    'proposed', 'approved', 'rejected', 'executed',
    'execution_failed', 'expired'
);

CREATE TABLE ops.action_events (
    event_id    BIGSERIAL PRIMARY KEY,
    action_id   BIGINT NOT NULL REFERENCES ops.agent_actions(action_id),
    event_type  ops.action_event_type NOT NULL,
    actor       TEXT NOT NULL,          -- username, or 'pipeline-ops-agent'
    note        TEXT,
    payload     JSONB NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    prev_hash   TEXT,
    row_hash    TEXT NOT NULL
);

CREATE INDEX idx_action_events_action ON ops.action_events (action_id, event_id);
CREATE INDEX idx_action_events_type ON ops.action_events (event_type);


-- ---------------------------------------------------------------------
--  Chain the events
-- ---------------------------------------------------------------------

CREATE OR REPLACE FUNCTION ops.hash_action_event()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
    last_hash TEXT;
BEGIN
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

CREATE TRIGGER trg_hash_action_event
BEFORE INSERT ON ops.action_events
FOR EACH ROW EXECUTE FUNCTION ops.hash_action_event();


-- An event log you can edit is a diary, not an audit log.
CREATE OR REPLACE FUNCTION ops.block_event_mutation()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION
        'ops.action_events is append-only; % is not permitted', TG_OP;
END;
$$;

CREATE TRIGGER trg_block_event_update
BEFORE UPDATE ON ops.action_events
FOR EACH ROW EXECUTE FUNCTION ops.block_event_mutation();

CREATE TRIGGER trg_block_event_delete
BEFORE DELETE ON ops.action_events
FOR EACH ROW EXECUTE FUNCTION ops.block_event_mutation();


-- ---------------------------------------------------------------------
--  agent_actions hash no longer covers mutable approval fields
-- ---------------------------------------------------------------------
--  It now covers the PROPOSAL only: what was asked for, how risky it
--  was, and who proposed it. Those genuinely never change, so the hash
--  is stable for the row's whole life.

CREATE OR REPLACE FUNCTION ops.hash_action()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
    last_hash TEXT;
BEGIN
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


-- ---------------------------------------------------------------------
--  The only supported way to move an action through its lifecycle
-- ---------------------------------------------------------------------
--  Appends an event and syncs the derived column in one transaction,
--  so the two can never disagree. Authority is re-checked HERE as well
--  as in the CLI: defence in depth means the database refuses an
--  unauthorised approval even if application code forgets to.

CREATE OR REPLACE FUNCTION ops.record_action_event(
    p_action_id  BIGINT,
    p_event_type ops.action_event_type,
    p_actor      TEXT,
    p_note       TEXT DEFAULT NULL,
    p_payload    JSONB DEFAULT '{}'::jsonb
) RETURNS BIGINT
LANGUAGE plpgsql AS $$
DECLARE
    v_event_id    BIGINT;
    v_risk        TEXT;
    v_status      ops.approval_status;
    v_max_risk    TEXT;
    v_active      BOOLEAN;
    v_rank        CONSTANT JSONB := '{"low":1,"medium":2,"high":3}'::jsonb;
BEGIN
    SELECT risk_level, approval_status INTO v_risk, v_status
    FROM ops.agent_actions WHERE action_id = p_action_id;

    IF v_risk IS NULL THEN
        RAISE EXCEPTION 'unknown action_id %', p_action_id;
    END IF;

    IF p_event_type = 'approved' THEN
        IF v_status <> 'pending' THEN
            RAISE EXCEPTION 'action % is already %, cannot approve',
                p_action_id, v_status;
        END IF;
        SELECT max_risk, is_active INTO v_max_risk, v_active
        FROM ops.approvers WHERE username = p_actor;

        IF v_max_risk IS NULL THEN
            RAISE EXCEPTION 'unknown approver %', p_actor;
        END IF;
        IF NOT v_active THEN
            RAISE EXCEPTION 'approver % is not active', p_actor;
        END IF;
        IF (v_rank ->> v_max_risk)::int < (v_rank ->> v_risk)::int THEN
            RAISE EXCEPTION
                'approver % has max_risk=% and cannot approve a %-risk action',
                p_actor, v_max_risk, v_risk;
        END IF;
    END IF;

    IF p_event_type = 'executed' AND v_status <> 'approved' THEN
        RAISE EXCEPTION 'action % is %, not approved; cannot execute',
            p_action_id, v_status;
    END IF;

    INSERT INTO ops.action_events (action_id, event_type, actor, note, payload)
    VALUES (p_action_id, p_event_type, p_actor, p_note, p_payload)
    RETURNING event_id INTO v_event_id;

    -- Sync the derived column. 'proposed' leaves it at 'pending'.
    UPDATE ops.agent_actions
       SET approval_status = CASE p_event_type
               WHEN 'approved'         THEN 'approved'::ops.approval_status
               WHEN 'rejected'         THEN 'rejected'::ops.approval_status
               WHEN 'executed'         THEN 'executed'::ops.approval_status
               WHEN 'execution_failed' THEN 'failed'::ops.approval_status
               WHEN 'expired'          THEN 'expired'::ops.approval_status
               ELSE approval_status END,
           approved_by = CASE WHEN p_event_type='approved'
                              THEN p_actor ELSE approved_by END,
           approved_at = CASE WHEN p_event_type='approved'
                              THEN now() ELSE approved_at END,
           rejection_note = CASE WHEN p_event_type='rejected'
                                 THEN p_note ELSE rejection_note END,
           executed_at = CASE WHEN p_event_type='executed'
                              THEN now() ELSE executed_at END,
           execution_result = CASE WHEN p_event_type IN ('executed','execution_failed')
                                   THEN p_payload ELSE execution_result END
     WHERE action_id = p_action_id;

    RETURN v_event_id;
END;
$$;


-- ---------------------------------------------------------------------
--  Verification across both chains
-- ---------------------------------------------------------------------

CREATE OR REPLACE FUNCTION ops.verify_audit_chain()
RETURNS TABLE (ok BOOLEAN, checked BIGINT, first_bad_action_id BIGINT)
LANGUAGE plpgsql STABLE AS $$
DECLARE
    r RECORD; prev TEXT := NULL; expected TEXT;
    n BIGINT := 0; bad BIGINT := NULL;
BEGIN
    FOR r IN SELECT * FROM ops.agent_actions ORDER BY action_id LOOP
        expected := encode(sha256(concat_ws('|',
            COALESCE(prev,'GENESIS'), r.incident_id, r.idempotency_key,
            r.action_type, r.action_payload::text,
            COALESCE(r.target_pipeline,''), r.risk_level,
            r.is_reversible::text, r.rationale, r.proposed_by
        )::bytea),'hex');
        n := n + 1;
        IF expected IS DISTINCT FROM r.row_hash AND bad IS NULL THEN
            bad := r.action_id;
        END IF;
        prev := r.row_hash;
    END LOOP;
    RETURN QUERY SELECT (bad IS NULL), n, bad;
END;
$$;


CREATE OR REPLACE FUNCTION ops.verify_event_chain()
RETURNS TABLE (ok BOOLEAN, checked BIGINT, first_bad_event_id BIGINT)
LANGUAGE plpgsql STABLE AS $$
DECLARE
    r RECORD; prev TEXT := NULL; expected TEXT;
    n BIGINT := 0; bad BIGINT := NULL;
BEGIN
    FOR r IN SELECT * FROM ops.action_events ORDER BY event_id LOOP
        expected := encode(sha256(concat_ws('|',
            COALESCE(prev,'GENESIS'), r.action_id::text, r.event_type::text,
            r.actor, COALESCE(r.note,''), r.payload::text
        )::bytea),'hex');
        n := n + 1;
        IF expected IS DISTINCT FROM r.row_hash AND bad IS NULL THEN
            bad := r.event_id;
        END IF;
        prev := r.row_hash;
    END LOOP;
    RETURN QUERY SELECT (bad IS NULL), n, bad;
END;
$$;


--  Full lifecycle of one action, for an incident review.
CREATE VIEW ops.v_action_timeline AS
SELECT a.action_id, a.incident_id, a.action_type, a.target_pipeline,
       a.risk_level, a.is_reversible, a.approval_status,
       e.event_id, e.event_type, e.actor, e.note, e.created_at
FROM   ops.agent_actions a
LEFT   JOIN ops.action_events e USING (action_id)
ORDER  BY a.action_id, e.event_id;


INSERT INTO meta.schema_migrations (version) VALUES ('004_approval_events')
ON CONFLICT DO NOTHING;
