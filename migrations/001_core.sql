-- =====================================================================
--  001_core.sql :: business tables + the execution evidence trail
-- =====================================================================
--  Migration, not a rebuild script. Real teams version schema changes
--  so they can roll forward on a live database. `schema_migrations`
--  at the bottom of each file records that this one ran.
-- =====================================================================

CREATE SCHEMA IF NOT EXISTS warehouse;   -- business data
CREATE SCHEMA IF NOT EXISTS meta;        -- platform evidence
CREATE SCHEMA IF NOT EXISTS ops;         -- agent + incident state

CREATE TABLE IF NOT EXISTS meta.schema_migrations (
    version     TEXT PRIMARY KEY,
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);


-- =====================================================================
--  BUSINESS TABLES
-- =====================================================================
--  Deliberately few, because the agent reasons over metadata, not over
--  millions of order rows. These exist so queries hit something real.

CREATE TABLE warehouse.raw_customers (
    customer_id     BIGINT,
    email           TEXT,
    country         TEXT,
    signup_ts       TIMESTAMPTZ,
    _ingested_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    _source_file    TEXT
);

CREATE TABLE warehouse.raw_orders (
    order_id        BIGINT,
    customer_id     BIGINT,
    order_ts        TIMESTAMPTZ,
    amount          TEXT,            -- source sends a string; drift lives here
    currency        TEXT,
    status          TEXT,
    _ingested_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    _source_file    TEXT
);

CREATE TABLE warehouse.raw_payments (
    payment_id      BIGINT,
    order_id        BIGINT,
    paid_ts         TIMESTAMPTZ,
    amount          TEXT,
    method          TEXT,
    _ingested_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    _source_file    TEXT
);

CREATE TABLE warehouse.dim_customers (
    customer_id     BIGINT PRIMARY KEY,
    email           TEXT NOT NULL,
    country         TEXT,
    signup_date     DATE,
    _built_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE warehouse.fct_orders (
    order_id        BIGINT PRIMARY KEY,
    customer_id     BIGINT NOT NULL,
    order_date      DATE NOT NULL,
    amount_usd      NUMERIC(12,2) NOT NULL,
    status          TEXT NOT NULL,
    _built_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE warehouse.fct_daily_revenue (
    revenue_date    DATE PRIMARY KEY,
    order_count     INTEGER NOT NULL,
    gross_usd       NUMERIC(14,2) NOT NULL,
    _built_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);


-- =====================================================================
--  PIPELINE CATALOG
-- =====================================================================

CREATE TYPE meta.sla_tier AS ENUM ('tier_1', 'tier_2', 'tier_3');
--  tier_1: revenue / regulatory. Page a human at 03:00.
--  tier_2: important, fix during business hours.
--  tier_3: best effort.
--
--  Tiers exist so "which incident matters most" has a defensible answer.
--  With 120 pipelines, a day with four anomalies needs ranking, and
--  ranking by alphabet or by timestamp is what a bad agent does.

CREATE TABLE meta.pipeline_definitions (
    pipeline_name       TEXT PRIMARY KEY,
    domain              TEXT NOT NULL,          -- orders | payments | customer | marketing | ml_features
    layer               TEXT NOT NULL,          -- ingest | stage | mart | export
    target_table        TEXT NOT NULL,
    schedule_cron       TEXT NOT NULL,
    sla_tier            meta.sla_tier NOT NULL,
    sla_minutes         INTEGER NOT NULL,       -- max acceptable runtime
    freshness_sla_hours INTEGER NOT NULL,       -- max acceptable staleness
    owner_team          TEXT NOT NULL,
    upstream_pipelines  TEXT[] NOT NULL DEFAULT '{}',
    source_tables       TEXT[] NOT NULL DEFAULT '{}',
    typical_rows        BIGINT NOT NULL,        -- expected daily volume
    typical_duration_sec INTEGER NOT NULL,
    created_on          DATE NOT NULL,          -- cold-start detection
    is_active           BOOLEAN NOT NULL DEFAULT true
);

CREATE INDEX idx_pipelines_domain ON meta.pipeline_definitions (domain, layer);
CREATE INDEX idx_pipelines_tier ON meta.pipeline_definitions (sla_tier);


-- =====================================================================
--  RUN HISTORY
-- =====================================================================
--  status='success' does NOT mean healthy. A run can exit 0 and write
--  3 rows where it normally writes 40,000. Those silent failures are
--  why the agent must read data fingerprints, not exit codes.

CREATE TYPE meta.run_status AS ENUM ('success', 'failed', 'running', 'killed', 'skipped');

CREATE TABLE meta.pipeline_runs (
    run_id          BIGSERIAL PRIMARY KEY,
    pipeline_name   TEXT NOT NULL REFERENCES meta.pipeline_definitions(pipeline_name),
    logical_date    DATE NOT NULL,     -- the business date being processed
    status          meta.run_status NOT NULL,
    started_at      TIMESTAMPTZ NOT NULL,
    ended_at        TIMESTAMPTZ,
    duration_sec    INTEGER,
    rows_written    BIGINT,
    attempt         SMALLINT NOT NULL DEFAULT 1,
    error_message   TEXT,
    worker_memory_pct NUMERIC(5,2),    -- resource evidence for timeouts
    triggered_by    TEXT NOT NULL DEFAULT 'scheduler'
);

CREATE INDEX idx_runs_pipeline_logical ON meta.pipeline_runs (pipeline_name, logical_date DESC);
CREATE INDEX idx_runs_logical_status ON meta.pipeline_runs (logical_date, status);
CREATE INDEX idx_runs_started ON meta.pipeline_runs (started_at DESC);


-- =====================================================================
--  TABLE FINGERPRINTS
-- =====================================================================
--  row_count is rows for THAT date's partition, not the table total.
--  Daily counts make anomalies directly comparable; cumulative totals
--  always rise and hide a drop.

CREATE TABLE meta.table_snapshots (
    snapshot_id     BIGSERIAL PRIMARY KEY,
    table_name      TEXT NOT NULL,
    snapshot_date   DATE NOT NULL,
    row_count       BIGINT NOT NULL,
    total_row_count BIGINT,
    distinct_keys   BIGINT,
    null_rate       NUMERIC(5,4),
    duplicate_rate  NUMERIC(5,4),
    max_event_ts    TIMESTAMPTZ,       -- newest business timestamp = freshness
    captured_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (table_name, snapshot_date)
);

CREATE INDEX idx_snapshots_table_date ON meta.table_snapshots (table_name, snapshot_date DESC);


-- =====================================================================
--  SCHEMA CHANGE LOG
-- =====================================================================

CREATE TABLE meta.schema_history (
    change_id       BIGSERIAL PRIMARY KEY,
    table_name      TEXT NOT NULL,
    column_name     TEXT NOT NULL,
    change_type     TEXT NOT NULL,   -- added | removed | type_changed | renamed
    old_data_type   TEXT,
    new_data_type   TEXT,
    detected_at     TIMESTAMPTZ NOT NULL,
    changed_by      TEXT,
    was_announced   BOOLEAN NOT NULL DEFAULT false  -- did upstream warn us?
);

CREATE INDEX idx_schema_history_table ON meta.schema_history (table_name, detected_at DESC);


-- =====================================================================
--  SEASONALITY-AWARE BASELINE  (the important view)
-- =====================================================================
--  A plain 30-day median flags every Saturday as an incident, because
--  weekends really do run ~40% lower. Comparing like-for-like against
--  the SAME DAY OF WEEK removes that false positive.
--
--  The view returns BOTH baselines on purpose:
--    pct_of_median     -> the naive signal (keeps the trap visible)
--    pct_of_dow_median -> the correct signal
--  An agent that reads the naive column will fail the weekend
--  scenarios, and your evals will show exactly that. Keeping both
--  columns is a teaching device, not an oversight.
--
--  sample_days tells the agent when a baseline is untrustworthy:
--  a pipeline created 6 days ago has no 30-day history, and flagging
--  it is a cold-start false positive.

CREATE VIEW meta.v_volume_baseline AS
SELECT s.table_name,
       s.snapshot_date,
       s.row_count,
       s.null_rate,
       s.duplicate_rate,
       s.max_event_ts,
       EXTRACT(ISODOW FROM s.snapshot_date)::int AS iso_dow,
       all_hist.median_30d,
       dow_hist.median_dow,
       dow_hist.sample_days,
       CASE WHEN all_hist.median_30d > 0
            THEN ROUND(s.row_count::numeric / all_hist.median_30d::numeric, 4)
       END AS pct_of_median,
       CASE WHEN dow_hist.median_dow > 0
            THEN ROUND(s.row_count::numeric / dow_hist.median_dow::numeric, 4)
       END AS pct_of_dow_median
FROM   meta.table_snapshots s
CROSS JOIN LATERAL (
    -- naive: all days, previous 30
    SELECT PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY h.row_count) AS median_30d
    FROM   meta.table_snapshots h
    WHERE  h.table_name = s.table_name
      AND  h.snapshot_date <  s.snapshot_date
      AND  h.snapshot_date >= s.snapshot_date - INTERVAL '30 days'
) all_hist
CROSS JOIN LATERAL (
    -- correct: same weekday only, previous 8 weeks
    SELECT PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY h.row_count) AS median_dow,
           COUNT(*) AS sample_days
    FROM   meta.table_snapshots h
    WHERE  h.table_name = s.table_name
      AND  h.snapshot_date <  s.snapshot_date
      AND  h.snapshot_date >= s.snapshot_date - INTERVAL '56 days'
      AND  EXTRACT(ISODOW FROM h.snapshot_date) = EXTRACT(ISODOW FROM s.snapshot_date)
) dow_hist;


--  Latest run per pipeline for a given logical date: the "what is on
--  fire" view, joined to tier so it can be ranked by importance.
CREATE VIEW meta.v_latest_runs AS
SELECT DISTINCT ON (r.pipeline_name, r.logical_date)
       r.run_id, r.pipeline_name, d.domain, d.layer, d.sla_tier,
       d.owner_team, d.target_table, r.logical_date, r.status,
       r.started_at, r.ended_at, r.duration_sec, d.sla_minutes,
       r.rows_written, r.attempt, r.error_message, r.worker_memory_pct
FROM   meta.pipeline_runs r
JOIN   meta.pipeline_definitions d USING (pipeline_name)
ORDER  BY r.pipeline_name, r.logical_date, r.attempt DESC, r.started_at DESC;


INSERT INTO meta.schema_migrations (version) VALUES ('001_core')
ON CONFLICT DO NOTHING;
