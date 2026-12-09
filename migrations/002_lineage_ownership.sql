-- =====================================================================
--  002_lineage_ownership.sql :: who owns it, who is hurt by it
-- =====================================================================
--  Everything here exists to answer two questions the first migration
--  cannot:
--
--    "How bad is this?"   -> lineage to downstream consumers
--    "Who do I wake up?"  -> teams and on-call rotation
--
--  A diagnosis without these is incomplete. "fct_orders is stale" is
--  not an incident report; "fct_orders is stale, which breaks the CFO
--  revenue dashboard and the fraud model's feature store, owned by
--  analytics-eng, on-call Priya" is.
-- =====================================================================


-- ---------------------------------------------------------------------
--  Teams and on-call
-- ---------------------------------------------------------------------

CREATE TABLE meta.teams (
    team_name       TEXT PRIMARY KEY,
    slack_channel   TEXT NOT NULL,
    escalation_email TEXT NOT NULL,
    timezone        TEXT NOT NULL,              -- routing respects working hours
    page_after_hours BOOLEAN NOT NULL DEFAULT false
);

CREATE TABLE meta.on_call (
    rotation_id     BIGSERIAL PRIMARY KEY,
    team_name       TEXT NOT NULL REFERENCES meta.teams(team_name),
    engineer        TEXT NOT NULL,
    starts_on       DATE NOT NULL,
    ends_on         DATE NOT NULL,
    UNIQUE (team_name, starts_on)
);

CREATE INDEX idx_oncall_team_window ON meta.on_call (team_name, starts_on, ends_on);

--  Resolve "who is on call for this team right now".
--  A correct incident report names a person, not a team.
CREATE VIEW meta.v_current_on_call AS
SELECT o.team_name, o.engineer, t.slack_channel,
       t.escalation_email, t.timezone, t.page_after_hours
FROM   meta.on_call o
JOIN   meta.teams t USING (team_name)
WHERE  CURRENT_DATE BETWEEN o.starts_on AND o.ends_on;


-- ---------------------------------------------------------------------
--  Downstream consumers == blast radius
-- ---------------------------------------------------------------------
--  Pipelines are not the end of the graph. Dashboards, ML features and
--  reverse-ETL syncs read the tables, and THEY are what the business
--  notices. criticality + weekly_viewers let the agent rank two
--  incidents that look equally broken technically.

CREATE TYPE meta.consumer_kind AS ENUM (
    'dashboard', 'ml_feature', 'reverse_etl', 'report', 'api'
);

CREATE TABLE meta.data_consumers (
    consumer_id     TEXT PRIMARY KEY,
    consumer_name   TEXT NOT NULL,
    kind            meta.consumer_kind NOT NULL,
    source_tables   TEXT[] NOT NULL,        -- tables it reads
    owner_team      TEXT NOT NULL REFERENCES meta.teams(team_name),
    criticality     meta.sla_tier NOT NULL,
    weekly_viewers  INTEGER NOT NULL DEFAULT 0,
    is_external     BOOLEAN NOT NULL DEFAULT false,  -- customer-facing?
    notes           TEXT
);

CREATE INDEX idx_consumers_tables ON meta.data_consumers USING GIN (source_tables);


-- ---------------------------------------------------------------------
--  Column-level lineage
-- ---------------------------------------------------------------------
--  Table lineage answers "is this table affected". Column lineage
--  answers "does THIS schema change actually matter". When upstream
--  changes `amount`, only the consumers reading a column derived from
--  `amount` break. Without this, the agent over-reports blast radius
--  and every incident looks like a sev-1.

CREATE TABLE meta.column_lineage (
    lineage_id      BIGSERIAL PRIMARY KEY,
    source_table    TEXT NOT NULL,
    source_column   TEXT NOT NULL,
    target_table    TEXT NOT NULL,
    target_column   TEXT NOT NULL,
    transform       TEXT NOT NULL,          -- cast | rename | aggregate | passthrough
    UNIQUE (source_table, source_column, target_table, target_column)
);

CREATE INDEX idx_col_lineage_source ON meta.column_lineage (source_table, source_column);
CREATE INDEX idx_col_lineage_target ON meta.column_lineage (target_table);


-- ---------------------------------------------------------------------
--  Recursive impact: every table downstream of a given pipeline
-- ---------------------------------------------------------------------
--  Written as a recursive CTE because the DAG is 4 layers deep with
--  cross-domain edges: ml_features reads the orders mart, marketing
--  reads the customer mart. A one-hop lookup misses most of the blast
--  radius, and cross-team cascades are exactly the hard scenarios.

CREATE OR REPLACE FUNCTION meta.downstream_pipelines(root TEXT)
RETURNS TABLE (pipeline_name TEXT, depth INT, path TEXT[])
LANGUAGE sql STABLE AS $$
    WITH RECURSIVE down AS (
        SELECT d.pipeline_name, 0 AS depth, ARRAY[d.pipeline_name] AS path
        FROM   meta.pipeline_definitions d
        WHERE  d.pipeline_name = root

        UNION ALL

        SELECT c.pipeline_name, p.depth + 1, p.path || c.pipeline_name
        FROM   down p
        JOIN   meta.pipeline_definitions c
               ON p.pipeline_name = ANY (c.upstream_pipelines)
        WHERE  p.depth < 10                        -- cycle guard
          AND  NOT c.pipeline_name = ANY (p.path)  -- never revisit a node
    )
    SELECT pipeline_name, depth, path FROM down WHERE depth > 0;
$$;

--  And the reverse: walk UP to find the origin of a problem. This is
--  the function the agent leans on hardest, because the pipeline that
--  pages you is usually a victim, not the cause.
CREATE OR REPLACE FUNCTION meta.upstream_pipelines_recursive(leaf TEXT)
RETURNS TABLE (pipeline_name TEXT, depth INT, path TEXT[])
LANGUAGE sql STABLE AS $$
    WITH RECURSIVE up AS (
        SELECT d.pipeline_name, d.upstream_pipelines, 0 AS depth,
               ARRAY[d.pipeline_name] AS path
        FROM   meta.pipeline_definitions d
        WHERE  d.pipeline_name = leaf

        UNION ALL

        SELECT pu.pipeline_name, pu.upstream_pipelines, u.depth + 1,
               u.path || pu.pipeline_name
        FROM   up u
        JOIN   meta.pipeline_definitions pu
               ON pu.pipeline_name = ANY (u.upstream_pipelines)
        WHERE  u.depth < 10
          AND  NOT pu.pipeline_name = ANY (u.path)
    )
    SELECT pipeline_name, depth, path FROM up WHERE depth > 0;
$$;


--  Consumers affected by a pipeline, through the full downstream DAG.
--  Ordered so the worst thing is first: external and customer-facing
--  before internal, tier_1 before tier_3, many viewers before few.
CREATE OR REPLACE FUNCTION meta.affected_consumers(root TEXT)
RETURNS TABLE (
    consumer_id    TEXT,
    consumer_name  TEXT,
    kind           meta.consumer_kind,
    criticality    meta.sla_tier,
    weekly_viewers INTEGER,
    is_external    BOOLEAN,
    owner_team     TEXT,
    via_pipeline   TEXT
)
LANGUAGE sql STABLE AS $$
    WITH touched AS (
        SELECT root AS pipeline_name
        UNION
        SELECT dp.pipeline_name FROM meta.downstream_pipelines(root) dp
    ),
    touched_tables AS (
        SELECT d.pipeline_name, d.target_table
        FROM   meta.pipeline_definitions d
        JOIN   touched t USING (pipeline_name)
    )
    SELECT DISTINCT ON (c.consumer_id)
           c.consumer_id, c.consumer_name, c.kind, c.criticality,
           c.weekly_viewers, c.is_external, c.owner_team, tt.pipeline_name
    FROM   meta.data_consumers c
    JOIN   touched_tables tt ON tt.target_table = ANY (c.source_tables)
    ORDER  BY c.consumer_id, c.is_external DESC, c.criticality, c.weekly_viewers DESC;
$$;


INSERT INTO meta.schema_migrations (version) VALUES ('002_lineage_ownership')
ON CONFLICT DO NOTHING;
