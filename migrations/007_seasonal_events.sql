-- =====================================================================
--  007_seasonal_events.sql :: the promotional calendar
-- =====================================================================
--  FIXES AN UNFAIR SCENARIO.
--
--  The control_black_friday case injected a 3x volume spike and expected
--  the agent to dismiss it as seasonal. But nothing in the warehouse
--  said the day was special, so there was no discoverable reason to
--  dismiss it. The agent flagged it, was marked wrong, and was right to
--  flag it -- the scenario was unanswerable, which is the worst kind of
--  eval case because it punishes correct reasoning.
--
--  Real platforms solve this with a calendar. Marketing knows about the
--  sale a month ahead; the data platform needs that fact available at
--  diagnosis time, or every campaign becomes an incident.
--
--  Note the asymmetry this creates, which is realistic: on a day with
--  an expected 3x multiplier, NORMAL volume is itself suspicious. The
--  calendar does not only excuse spikes, it also raises expectations.
-- =====================================================================

CREATE TABLE meta.seasonal_events (
    event_id        BIGSERIAL PRIMARY KEY,
    event_name      TEXT NOT NULL,
    starts_on       DATE NOT NULL,
    ends_on         DATE NOT NULL,
    expected_multiplier NUMERIC(5,2) NOT NULL DEFAULT 1.00,
    affects_domains TEXT[] NOT NULL DEFAULT '{}',   -- empty = all domains
    source          TEXT NOT NULL,                  -- who told us
    notes           TEXT,
    CHECK (ends_on >= starts_on)
);

CREATE INDEX idx_seasonal_window ON meta.seasonal_events (starts_on, ends_on);


--  Events active on a date, with the strongest multiplier first.
CREATE OR REPLACE FUNCTION meta.seasonal_events_on(p_day DATE)
RETURNS TABLE (
    event_name TEXT, starts_on DATE, ends_on DATE,
    expected_multiplier NUMERIC, affects_domains TEXT[],
    source TEXT, notes TEXT
)
LANGUAGE sql STABLE AS $$
    SELECT event_name, starts_on, ends_on, expected_multiplier,
           affects_domains, source, notes
    FROM   meta.seasonal_events
    WHERE  p_day BETWEEN starts_on AND ends_on
    ORDER  BY expected_multiplier DESC, event_name;
$$;


INSERT INTO meta.schema_migrations (version) VALUES ('007_seasonal_events')
ON CONFLICT DO NOTHING;
