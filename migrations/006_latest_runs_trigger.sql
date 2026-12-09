-- =====================================================================
--  006_latest_runs_trigger.sql :: expose how a run was triggered
-- =====================================================================
--  meta.v_latest_runs omitted triggered_by, so triage could not tell a
--  scheduled run from a manual backfill. That gap causes a specific
--  false positive: a backfill reprocessing history legitimately writes
--  two or three times the usual rows, and without the trigger column
--  the only available conclusion is "unexplained volume spike".
--
--  CREATE OR REPLACE VIEW can add columns at the end of the select
--  list, so this is a non-breaking change: existing queries keep
--  working and no dependent object needs dropping.
-- =====================================================================

CREATE OR REPLACE VIEW meta.v_latest_runs AS
SELECT DISTINCT ON (r.pipeline_name, r.logical_date)
       r.run_id, r.pipeline_name, d.domain, d.layer, d.sla_tier,
       d.owner_team, d.target_table, r.logical_date, r.status,
       r.started_at, r.ended_at, r.duration_sec, d.sla_minutes,
       r.rows_written, r.attempt, r.error_message, r.worker_memory_pct,
       r.triggered_by
FROM   meta.pipeline_runs r
JOIN   meta.pipeline_definitions d USING (pipeline_name)
ORDER  BY r.pipeline_name, r.logical_date, r.attempt DESC, r.started_at DESC;


INSERT INTO meta.schema_migrations (version) VALUES ('006_latest_runs_trigger')
ON CONFLICT DO NOTHING;
