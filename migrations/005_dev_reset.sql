-- =====================================================================
--  005_dev_reset.sql :: an explicit, loud escape hatch for test resets
-- =====================================================================
--  THE PROBLEM 004 CREATED
--
--  Making ops.action_events append-only was right, but it collided with
--  something the eval harness genuinely needs: every scenario must start
--  from identical state, or case N inherits case N-1 and the scores
--  drift. Scenario reset tried to DELETE agent_actions and hit the
--  foreign key from action_events, whose rows cannot be deleted at all.
--
--  The wrong fixes, and why:
--
--    ON DELETE CASCADE on action_events
--        Makes the audit log deletable through a side door. The whole
--        point of append-only is that no ordinary operation removes
--        history.
--
--    Let clear_day() leave ops state behind
--        Then evals leak between cases, which is worse than useless
--        because the leak is invisible in the final score.
--
--  THE FIX
--
--  One function, named so nobody calls it by accident, that drops the
--  guard triggers, truncates every ops table, and puts the guards back.
--  It is an ADMINISTRATIVE operation, not a normal one, and it resets
--  the chains to genesis rather than leaving a hole in the middle --
--  deleting rows from inside a hash chain would break verification
--  permanently.
--
--  In production this function should not exist. The deployment notes
--  say to revoke it:
--      REVOKE EXECUTE ON FUNCTION ops.dev_reset_agent_state() FROM PUBLIC;
-- =====================================================================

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

    -- The guards exist to stop application code rewriting history.
    -- Lifting them here is deliberate, narrow and immediately undone.
    ALTER TABLE ops.action_events DISABLE TRIGGER trg_block_event_update;
    ALTER TABLE ops.action_events DISABLE TRIGGER trg_block_event_delete;
    ALTER TABLE ops.agent_actions DISABLE TRIGGER trg_guard_action_immutability;

    -- TRUNCATE rather than DELETE: it resets the identity sequences, so
    -- each eval run starts from action_id 1 and both chains restart at
    -- GENESIS. A partial delete would leave a verifiable chain with a
    -- hole in it, which verification would report as tampering forever.
    TRUNCATE ops.action_events, ops.tool_calls, ops.agent_actions,
             ops.incidents RESTART IDENTITY CASCADE;

    ALTER TABLE ops.action_events ENABLE TRIGGER trg_block_event_update;
    ALTER TABLE ops.action_events ENABLE TRIGGER trg_block_event_delete;
    ALTER TABLE ops.agent_actions ENABLE TRIGGER trg_guard_action_immutability;

    RETURN QUERY SELECT v_inc, v_act, v_evt, v_tc;
END;
$$;

COMMENT ON FUNCTION ops.dev_reset_agent_state() IS
    'DEVELOPMENT ONLY. Destroys all incident and audit history and resets '
    'both hash chains to genesis. Revoke this in any environment whose '
    'audit log is meant to be trustworthy.';


INSERT INTO meta.schema_migrations (version) VALUES ('005_dev_reset')
ON CONFLICT DO NOTHING;
