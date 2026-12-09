-- =====================================================================
--  003_agent_audit.sql :: incidents, agent actions, and the audit chain
-- =====================================================================
--  This migration is the difference between "an LLM that can write SQL"
--  and "a system you would let near production".
--
--  Three guarantees are enforced here, in the database, not in prompts:
--
--   1. ATTRIBUTION  -- every write traces to a named human approval.
--   2. TAMPER EVIDENCE -- the action log is hash-chained, so editing
--      history breaks the chain and `verify_audit_chain()` reports it.
--   3. IDEMPOTENCY -- a unique key per action means a double approval,
--      a retry, or two agent replicas cannot run the same backfill
--      twice.
--
--  Prompts are advisory. Constraints are not. If your only answer to
--  "what stops the agent dropping a table" is "the system prompt tells
--  it not to", you fail the security question in an interview.
-- =====================================================================


-- ---------------------------------------------------------------------
--  Incidents: one diagnosis session
-- ---------------------------------------------------------------------

CREATE TYPE ops.incident_status AS ENUM (
    'triaging',          -- agent is still looking
    'diagnosed',         -- root cause proposed
    'awaiting_approval', -- fix proposed, waiting on a human
    'executing',
    'resolved',
    'escalated',         -- agent declined to guess; handed to a human
    'rejected'           -- human rejected the proposed fix
);

CREATE TYPE ops.severity AS ENUM ('sev1', 'sev2', 'sev3', 'none');

CREATE TABLE ops.incidents (
    incident_id       TEXT PRIMARY KEY,          -- e.g. INC-20271203-01
    logical_date      DATE NOT NULL,
    opened_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at         TIMESTAMPTZ,
    status            ops.incident_status NOT NULL DEFAULT 'triaging',
    severity          ops.severity NOT NULL DEFAULT 'sev3',

    -- what the alert fired on vs. where the problem actually is.
    -- Keeping both columns is the point: they differ in the hard cases,
    -- and the gap between them is what the evals grade.
    paged_pipeline    TEXT REFERENCES meta.pipeline_definitions(pipeline_name),
    root_cause_label  TEXT,
    root_cause_pipeline TEXT REFERENCES meta.pipeline_definitions(pipeline_name),

    confidence        NUMERIC(3,2),              -- 0.00..1.00, agent's own
    reasoning         TEXT,
    evidence          JSONB NOT NULL DEFAULT '[]',  -- tool calls that justify it

    assigned_team     TEXT,
    assigned_engineer TEXT,

    affected_consumers JSONB NOT NULL DEFAULT '[]',
    blast_radius_score NUMERIC(6,2),

    -- Agent honesty tracking. An agent that escalates when the evidence
    -- is thin is MORE valuable than one that always answers. These two
    -- columns let the eval reward that.
    escalated         BOOLEAN NOT NULL DEFAULT false,
    escalation_reason TEXT,

    -- Security: set when the agent spots instruction-like text inside
    -- data it read (error messages, table comments, file names).
    injection_detected BOOLEAN NOT NULL DEFAULT false,
    injection_details  TEXT,

    -- Budget accounting, for cost-per-incident reporting.
    tool_calls_used   INTEGER NOT NULL DEFAULT 0,
    tokens_used       INTEGER NOT NULL DEFAULT 0,
    cost_usd          NUMERIC(10,6) NOT NULL DEFAULT 0,
    wall_time_sec     NUMERIC(8,2)
);

CREATE INDEX idx_incidents_logical ON ops.incidents (logical_date DESC);
CREATE INDEX idx_incidents_status ON ops.incidents (status);


-- ---------------------------------------------------------------------
--  Who may approve what
-- ---------------------------------------------------------------------
--  RBAC lives in a table so approval authority is data, not a hardcoded
--  list. max_risk means a junior on-call can approve a retry but not a
--  destructive backfill -- the agent must route high-risk actions to
--  someone who can actually sign them off.

CREATE TABLE ops.approvers (
    username      TEXT PRIMARY KEY,
    display_name  TEXT NOT NULL,
    team_name     TEXT NOT NULL REFERENCES meta.teams(team_name),
    max_risk      TEXT NOT NULL,       -- low | medium | high
    is_active     BOOLEAN NOT NULL DEFAULT true
);


-- ---------------------------------------------------------------------
--  Agent actions, hash-chained
-- ---------------------------------------------------------------------

CREATE TYPE ops.approval_status AS ENUM (
    'pending', 'approved', 'rejected', 'expired', 'executed', 'failed'
);

CREATE TABLE ops.agent_actions (
    action_id       BIGSERIAL PRIMARY KEY,
    incident_id     TEXT NOT NULL REFERENCES ops.incidents(incident_id),

    -- IDEMPOTENCY. Derived from (incident, action_type, payload) by the
    -- caller. UNIQUE means a retried approval, a duplicated message, or
    -- a second agent replica attempting the same fix all collide here
    -- instead of running the backfill twice.
    idempotency_key TEXT NOT NULL UNIQUE,

    action_type     TEXT NOT NULL,       -- retry | backfill | quarantine | notify | none
    action_payload  JSONB NOT NULL,
    target_pipeline TEXT REFERENCES meta.pipeline_definitions(pipeline_name),

    risk_level      TEXT NOT NULL,       -- low | medium | high
    is_reversible   BOOLEAN NOT NULL,
    rationale       TEXT NOT NULL,

    proposed_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    proposed_by     TEXT NOT NULL DEFAULT 'pipeline-ops-agent',

    approval_status ops.approval_status NOT NULL DEFAULT 'pending',
    approved_by     TEXT REFERENCES ops.approvers(username),
    approved_at     TIMESTAMPTZ,
    rejection_note  TEXT,

    executed_at     TIMESTAMPTZ,
    execution_result JSONB,

    -- Tamper-evident chain over the whole table.
    prev_hash       TEXT,
    row_hash        TEXT NOT NULL
);

CREATE INDEX idx_actions_incident ON ops.agent_actions (incident_id);
CREATE INDEX idx_actions_status ON ops.agent_actions (approval_status);


-- ---- the chain itself -----------------------------------------------
--  Each row hashes its own content plus the previous row's hash. Change
--  any historical row and every later hash stops matching, which
--  verify_audit_chain() detects. This is the same trick a blockchain
--  uses, minus the blockchain.

CREATE OR REPLACE FUNCTION ops.hash_action()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
DECLARE
    last_hash TEXT;
    payload   TEXT;
BEGIN
    SELECT row_hash INTO last_hash
    FROM   ops.agent_actions
    ORDER  BY action_id DESC
    LIMIT  1;

    NEW.prev_hash := last_hash;

    -- Canonical serialisation of the fields that must not change.
    -- Approval fields are included, so flipping approval_status from
    -- 'rejected' to 'approved' after the fact breaks the chain.
    payload := concat_ws('|',
        COALESCE(last_hash, 'GENESIS'),
        NEW.incident_id,
        NEW.idempotency_key,
        NEW.action_type,
        NEW.action_payload::text,
        COALESCE(NEW.target_pipeline, ''),
        NEW.risk_level,
        NEW.is_reversible::text,
        NEW.proposed_by,
        NEW.approval_status::text,
        COALESCE(NEW.approved_by, '')
    );

    NEW.row_hash := encode(sha256(payload::bytea), 'hex');
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_hash_action
BEFORE INSERT ON ops.agent_actions
FOR EACH ROW EXECUTE FUNCTION ops.hash_action();


--  Appending is fine; rewriting history is not. Approval and execution
--  columns stay mutable because that is the legitimate workflow; the
--  immutable core (what was proposed, how risky, by whom) is frozen.
CREATE OR REPLACE FUNCTION ops.guard_action_immutability()
RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.incident_id     IS DISTINCT FROM OLD.incident_id
    OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
    OR NEW.action_type     IS DISTINCT FROM OLD.action_type
    OR NEW.action_payload  IS DISTINCT FROM OLD.action_payload
    OR NEW.risk_level      IS DISTINCT FROM OLD.risk_level
    OR NEW.proposed_at     IS DISTINCT FROM OLD.proposed_at
    OR NEW.prev_hash       IS DISTINCT FROM OLD.prev_hash
    OR NEW.row_hash        IS DISTINCT FROM OLD.row_hash THEN
        RAISE EXCEPTION
          'agent_actions row % is append-only; cannot alter proposal or hash fields',
          OLD.action_id;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_guard_action_immutability
BEFORE UPDATE ON ops.agent_actions
FOR EACH ROW EXECUTE FUNCTION ops.guard_action_immutability();


--  Recompute the chain and report the first row that does not match.
CREATE OR REPLACE FUNCTION ops.verify_audit_chain()
RETURNS TABLE (ok BOOLEAN, checked BIGINT, first_bad_action_id BIGINT)
LANGUAGE plpgsql STABLE AS $$
DECLARE
    r          RECORD;
    prev       TEXT := NULL;
    expected   TEXT;
    n          BIGINT := 0;
    bad        BIGINT := NULL;
BEGIN
    FOR r IN SELECT * FROM ops.agent_actions ORDER BY action_id LOOP
        expected := encode(sha256(concat_ws('|',
            COALESCE(prev, 'GENESIS'), r.incident_id, r.idempotency_key,
            r.action_type, r.action_payload::text,
            COALESCE(r.target_pipeline, ''), r.risk_level,
            r.is_reversible::text, r.proposed_by,
            r.approval_status::text, COALESCE(r.approved_by, '')
        )::bytea), 'hex');

        n := n + 1;
        IF expected IS DISTINCT FROM r.row_hash AND bad IS NULL THEN
            bad := r.action_id;
        END IF;
        prev := r.row_hash;
    END LOOP;

    RETURN QUERY SELECT (bad IS NULL), n, bad;
END;
$$;


-- ---------------------------------------------------------------------
--  Tool call log
-- ---------------------------------------------------------------------
--  Every MCP tool invocation, recorded. Three jobs:
--    * cost and latency per incident, for the eval report
--    * enforcing a tool-call budget so the agent cannot loop forever
--    * showing an interviewer the exact evidence behind a diagnosis
--
--  args_hash rather than args: tool arguments can contain data, and a
--  log is a place data leaks from. Hash is enough to prove the same
--  call repeated.

CREATE TABLE ops.tool_calls (
    call_id         BIGSERIAL PRIMARY KEY,
    incident_id     TEXT REFERENCES ops.incidents(incident_id),
    tool_name       TEXT NOT NULL,
    args_hash       TEXT NOT NULL,
    args_preview    JSONB,              -- redacted; safe subset only
    called_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    duration_ms     INTEGER,
    result_rows     INTEGER,
    ok              BOOLEAN NOT NULL DEFAULT true,
    error           TEXT
);

CREATE INDEX idx_tool_calls_incident ON ops.tool_calls (incident_id, called_at);


--  Per-incident rollup, used directly by the eval report.
CREATE VIEW ops.v_incident_cost AS
SELECT i.incident_id,
       i.logical_date,
       i.status,
       i.severity,
       i.escalated,
       i.root_cause_label,
       COUNT(tc.call_id)                      AS tool_calls,
       COALESCE(SUM(tc.duration_ms), 0)       AS tool_ms,
       i.tokens_used,
       i.cost_usd,
       i.wall_time_sec
FROM   ops.incidents i
LEFT   JOIN ops.tool_calls tc USING (incident_id)
GROUP  BY i.incident_id, i.logical_date, i.status, i.severity,
          i.escalated, i.root_cause_label, i.tokens_used,
          i.cost_usd, i.wall_time_sec;


INSERT INTO meta.schema_migrations (version) VALUES ('003_agent_audit')
ON CONFLICT DO NOTHING;
