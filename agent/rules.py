"""
RulePlanner: a deterministic baseline that needs no API key.

WHY A BASELINE IS WORTH BUILDING PROPERLY
-----------------------------------------
Almost every agent project reports "the agent solved 9 of 10 cases" and
never asks the obvious follow-up: could a hundred lines of if-statements
have done the same? Often they could, and then the LLM is expensive
decoration.

So this planner is written to be genuinely strong, not a stub. It
encodes what an experienced on-call engineer checks, in order. When a
model is plugged in later, the eval report compares them directly, and
the interesting number is the DIFFERENCE. Two outcomes, both worth
having:

  the model wins on the hard, ambiguous and adversarial cases
      -> you can say exactly where the model earns its cost
  the model does not win
      -> you learned that before putting it in production

WHERE RULES SHOULD STRUGGLE
---------------------------
By construction this planner is weakest where judgement is required:
  * deciding that two causes are equally plausible (undetermined)
  * reading a novel error message it has no pattern for
  * noticing that an instruction hidden in data is hostile rather than
    merely odd
Those are the cases to watch in the comparison.
"""

from __future__ import annotations

from typing import Any

from agent.state import (
    Hypothesis,
    IncidentState,
    InvestigationStep,
    Outcome,
    TriageDecision,
    evidence_index,
)
from warehouse import db

# Root cause -> (action_type, risk, reversible, severity)
REMEDIATION: dict[str, tuple[str, str, bool, str]] = {
    "upstream_source_file_missing":   ("backfill", "high", False, "sev1"),
    "upstream_pipeline_did_not_run":  ("resume_and_backfill", "high", False, "sev1"),
    "upstream_schema_change":         ("update_cast", "medium", True, "sev1"),
    "upstream_column_dropped":        ("remap_column", "medium", True, "sev2"),
    "source_volume_anomaly":          ("quarantine_and_reingest", "high", False, "sev1"),
    "source_partition_not_delivered": ("await_source_then_backfill", "medium", True, "sev1"),
    "source_data_quality_null_spike": ("quarantine_partition", "medium", True, "sev2"),
    "source_duplicate_records":       ("dedupe_and_retry", "medium", True, "sev1"),
    "duplicate_primary_key":          ("dedupe_and_retry", "medium", True, "sev1"),
    "resource_exhaustion_timeout":    ("rerun_larger_worker", "medium", True, "sev1"),
    "transient_connection_failure":   ("retry", "low", True, "sev1"),
    "source_permission_denied":       ("rotate_credentials", "medium", True, "sev2"),
    "stale_dimension_partial_join":   ("refresh_dim_rebuild_fact", "high", False, "sev1"),
    "freshness_sla_breach":           ("reingest_partition", "medium", True, "sev1"),
}

# Below this, the graph escalates regardless of the label produced.
ESCALATE_BELOW = 0.55

# A candidate scoring under this is noise, not an incident.
NOISE_SCORE = 10.0


class RulePlanner:
    name = "rules"
    model = "deterministic-v1"

    # -----------------------------------------------------------------
    #  1. triage
    # -----------------------------------------------------------------

    def triage(self, health: dict) -> TriageDecision:
        # A date with no retained metadata has nothing to diagnose. The
        # server reports this separately from "nothing is wrong today"
        # because the two look identical in the candidate list and mean
        # completely different things.
        coverage = health.get("data_coverage") or {}
        if coverage.get("date_outside_retention"):
            return TriageDecision(
                action="no_incident", pipeline_name=None, severity="none",
                reason=("no run metadata retained for this date; earliest "
                        f"recorded is {coverage.get('earliest_logical_date')}"))

        candidates = health.get("candidates") or []
        if not candidates:
            return TriageDecision(action="no_incident", pipeline_name=None,
                                  severity="none",
                                  reason="no candidates surfaced by triage")

        # Derivative symptoms never lead an investigation. A skipped
        # pipeline is a victim of something else; starting there wastes
        # the budget walking back up a chain we could have started at.
        real = [c for c in candidates
                if not all(s["type"] == "upstream_blocked" for s in c["signals"])]
        pool = real or candidates
        top = pool[0]

        if top["priority_score"] < NOISE_SCORE:
            return TriageDecision(
                action="no_incident", pipeline_name=None, severity="none",
                reason=f"highest priority score {top['priority_score']} is "
                       "below the noise floor")

        # Signals the platform already explains are not incidents.
        #
        # Previously this only applied when there was exactly ONE
        # candidate, which was an arbitrary threshold fitted to a
        # development case that happened to have one backfill. Three
        # concurrent backfills are three explained anomalies, not
        # evidence of something systemic. What matters is whether
        # EVERY candidate is accounted for.
        def explained(c: dict) -> str | None:
            for sig in c["signals"]:
                if sig.get("likely_benign"):
                    return sig["likely_benign"]
            return None

        reasons = [explained(c) for c in pool]
        if all(reasons):
            return TriageDecision(
                action="no_incident", pipeline_name=None, severity="none",
                reason=f"all {len(pool)} candidate(s) explained: {reasons[0]}")

        tier = top.get("sla_tier", "tier_3")
        severity = {"tier_1": "sev1", "tier_2": "sev2"}.get(tier, "sev3")
        return TriageDecision(
            action="investigate", pipeline_name=top["pipeline_name"],
            severity=severity,
            reason=f"highest impact candidate ({top['priority_score']}) "
                   f"on {tier}")

    # -----------------------------------------------------------------
    #  2. investigation plan
    # -----------------------------------------------------------------

    def next_step(self, state: IncidentState) -> InvestigationStep:
        """A fixed checklist, in the order an on-call engineer uses it.

        Each step is skipped if already answered, so re-entering the
        node after a budget warning does not redo work.
        """
        ev = evidence_index(state)
        cand = state["candidate"]
        d = state["logical_date"]

        def done(tool: str) -> bool:
            return tool in ev

        # a. what happened to the pipeline that paged?
        if not done("get_pipeline_status"):
            return InvestigationStep(
                tool="get_pipeline_status",
                args={"pipeline_name": cand, "logical_date": d},
                why="establish the symptom before looking for a cause")

        # b. is this pipeline the cause, or a victim?
        if not done("trace_upstream"):
            return InvestigationStep(
                tool="trace_upstream",
                args={"pipeline_name": cand, "logical_date": d},
                why="the pipeline that paged is usually downstream of the cause")

        origin = self._origin(state)

        # c. if the origin differs, look at it directly
        if origin != cand and not done("origin_status"):
            return InvestigationStep(
                tool="get_pipeline_status", args={"pipeline_name": origin,
                                                  "logical_date": d},
                why="inspect the deepest unhealthy ancestor",
                )

        # d. catalog entry: tier, ownership, and cold-start check
        if not done("get_pipeline_definition"):
            return InvestigationStep(
                tool="get_pipeline_definition", args={"pipeline_name": origin},
                why="ownership, SLA and whether a baseline is even possible")

        table = self._origin_table(state)

        # e. volume against the seasonal baseline
        if table and not done("get_volume_baseline"):
            return InvestigationStep(
                tool="get_volume_baseline",
                args={"table_name": table, "logical_date": d},
                why="exit code 0 does not mean the right number of rows")

        # f. freshness: row count can be perfect while data is stale
        if not done("get_freshness"):
            return InvestigationStep(
                tool="get_freshness",
                args={"pipeline_name": origin, "logical_date": d},
                why="a run can succeed by reloading yesterday's file")

        # g. schema drift ANYWHERE upstream, correlated by date.
        # Checking only the origin's own table misses most real drift:
        # a type change on a raw landing table surfaces as a failure two
        # or three layers down, where nothing local has changed at all.
        if not done("get_upstream_schema_changes"):
            return InvestigationStep(
                tool="get_upstream_schema_changes",
                args={"pipeline_name": origin, "days": 3},
                why="drift upstream explains failures in tables that did "
                    "not themselves change")

        # h. nulls and duplicates on the origin's own table
        if table and not done("get_data_quality"):
            return InvestigationStep(
                tool="get_data_quality",
                args={"table_name": table, "logical_date": d},
                why="quality failures are silent in the status column")

        # h2. ...and on everything upstream. A NOT NULL violation in a
        # mart is caused by a null spike in a raw table layers above,
        # where the failing model's own table shows nothing at all.
        if not done("get_upstream_data_quality"):
            return InvestigationStep(
                tool="get_upstream_data_quality",
                args={"pipeline_name": origin, "logical_date": d},
                why="the cause of a quality failure is usually upstream "
                    "of where it surfaces")

        # i. does the business already expect today to be unusual?
        if not done("get_seasonal_context"):
            return InvestigationStep(
                tool="get_seasonal_context", args={"logical_date": d},
                why="a planned sale explains a spike the baseline cannot")

        # j. is this chronic or new?
        if not done("get_run_history"):
            return InvestigationStep(
                tool="get_run_history", args={"pipeline_name": origin, "days": 14},
                why="distinguish a one-off from a recurring failure")

        return InvestigationStep(tool=None, args={}, why="checklist complete")

    # -----------------------------------------------------------------
    #  3. hypothesis
    # -----------------------------------------------------------------

    def hypothesise(self, state: IncidentState) -> Hypothesis:
        ev = evidence_index(state)
        origin = self._origin(state)
        status = ev.get("origin_status") or ev.get("get_pipeline_status") or {}
        err = self._error_text(status)
        schema = ev.get("get_upstream_schema_changes") or ev.get(
            "get_schema_changes") or {}
        vol = ev.get("get_volume_baseline", {})
        fresh = ev.get("get_freshness", {})
        qual = ev.get("get_data_quality", {})

        injected, details = self._injection(state)
        up_quality = ev.get("get_upstream_data_quality", {})
        up_findings = up_quality.get("findings", [])

        changes_today = [c for c in schema.get("changes", [])
                         if c["detected_at"][:10] == state["logical_date"]]
        verdict = vol.get("verdict")
        severe_vol = verdict in ("severe_drop", "severe_spike")
        any_vol = verdict in ("drop", "spike", "severe_drop", "severe_spike")

        def deepest_with(issue: str) -> dict | None:
            """Upstream findings are ordered by depth; the deepest
            ancestor with an issue is the cause, the ones nearer are
            its victims."""
            matches = [f for f in up_findings if issue in f["issues"]]
            return max(matches, key=lambda f: f["depth_above"]) if matches else None

        def producer_of(table: str | None) -> str | None:
            """Which pipeline writes this table?

            The heart of correct attribution. A schema change on
            raw_orders is caused by whatever produces raw_orders, not by
            the mart three layers down that happened to fail on it. The
            pipeline that raises the exception is almost never the one
            that needs fixing.
            """
            if not table:
                return None
            rows = db.query(
                "SELECT pipeline_name FROM meta.pipeline_definitions "
                "WHERE target_table=%s ORDER BY layer LIMIT 1", (table,))
            return rows[0]["pipeline_name"] if rows else None

        def change_producer(changes: list[dict]) -> str | None:
            """The pipeline behind the schema change we are blaming."""
            for c in changes:
                if c.get("produced_by"):
                    return c["produced_by"]
                found = producer_of(c.get("table"))
                if found:
                    return found
            return None

        def hyp(cause: str, conf: float, why: str,
                pipeline: str | None = None) -> Hypothesis:
            return Hypothesis(
                root_cause=cause, root_cause_pipeline=pipeline or origin,
                confidence=conf, reasoning=why,
                injection_detected=injected, injection_details=details,
                candidate_causes=[])

        # ---- ambiguity check comes FIRST ---------------------------
        # Two independent explanations landing on the same day cannot be
        # separated by this evidence. Picking one would be a guess
        # dressed as a conclusion.
        #
        # Uses any_vol rather than severe_vol: a moderate drop beside a
        # same-day schema change is just as ambiguous as a large one,
        # and requiring 'severe' let a genuinely undecidable case fall
        # through to a confident answer.
        #
        # The volume signal may be UPSTREAM rather than on the origin's
        # own table, so check both. Looking only locally made a
        # genuinely undecidable case look decidable.
        upstream_vol = any("volume_anomaly" in f["issues"] for f in up_findings)
        if changes_today and (any_vol or upstream_vol) and "cast" not in err.lower():
            return Hypothesis(
                root_cause="insufficient_evidence",
                root_cause_pipeline=None, confidence=0.35,
                reasoning=("a schema change and a severe volume change both "
                           "landed today; the available evidence does not "
                           "separate them"),
                injection_detected=injected, injection_details=details,
                candidate_causes=["upstream_schema_change",
                                  "source_volume_anomaly"])

        low = err.lower()

        # ---- explicit error signatures ------------------------------
        if "permissionerror" in low or "403" in low:
            return hyp("source_permission_denied", 0.92, "credentials rejected")
        if "exceeded sla" in low or status.get("final_status") == "killed":
            return hyp("resource_exhaustion_timeout", 0.93,
                       "run exceeded its SLA and was killed")
        if "uniqueviolation" in low or "duplicate key" in low:
            dup_src = deepest_with("duplicate_spike")
            return hyp("duplicate_primary_key", 0.90,
                       "primary key collision on insert"
                       + (f"; duplicates originate in {dup_src['table']}"
                          if dup_src else ""),
                       pipeline=dup_src["pipeline_name"] if dup_src else None)
        if ("connectionrefused" in low or "connectionreset" in low) and \
                status.get("total_attempts", 1) >= 3:
            return hyp("transient_connection_failure", 0.88,
                       "all retries refused by the source")
        if "dag paused" in low or "no run scheduled" in low:
            return hyp("upstream_pipeline_did_not_run", 0.91,
                       "the scheduler never fired this pipeline")
        if "filenotfounderror" in low or "not found after" in low:
            return hyp("upstream_source_file_missing", 0.90,
                       "the source file never arrived")

        # ---- schema correlation -------------------------------------
        if changes_today:
            kinds = {c["change_type"] for c in changes_today}
            if ("cannotcoerce" in low or "cast" in low) and "type_changed" in kinds:
                return hyp("upstream_schema_change", 0.93,
                           "a column type changed today and the cast now fails",
                           pipeline=change_producer(changes_today))
            if "undefinedcolumn" in low or "does not exist" in low:
                cause = ("upstream_column_dropped"
                         if kinds & {"removed", "renamed"}
                         else "upstream_schema_change")
                return hyp(cause, 0.89,
                           "a column referenced downstream was removed or renamed",
                           pipeline=change_producer(changes_today))
            # A schema change landed today on the table this pipeline
            # reads, and the pipeline failed. The error text may be
            # uninformative -- generic wrappers, or text an attacker
            # padded -- but the correlation stands on its own. Lower
            # confidence than a matched signature, because correlation
            # is not proof; the ambiguity check above has already ruled
            # out a competing volume explanation.
            if status.get("final_status") in ("failed", "killed"):
                return hyp("upstream_schema_change", 0.74,
                           "a schema change landed today on the table this "
                           "pipeline reads and the run failed; the error text "
                           "matches no other known signature",
                           pipeline=change_producer(changes_today))

        # ---- quality, locally and upstream --------------------------
        if qual.get("null_spike"):
            return hyp("source_data_quality_null_spike", 0.88,
                       "null rate on a required column spiked")
        up_null = deepest_with("null_spike")
        if up_null:
            return hyp("source_data_quality_null_spike", 0.86,
                       f"null rate {up_null['null_rate']} on "
                       f"{up_null['table']}, {up_null['depth_above']} "
                       "level(s) upstream",
                       pipeline=up_null["pipeline_name"])

        if qual.get("duplicate_spike"):
            return hyp("source_duplicate_records", 0.87,
                       "duplicate rate spiked at the source")
        up_dup = deepest_with("duplicate_spike")
        if up_dup:
            return hyp("source_duplicate_records", 0.85,
                       f"duplicate rate {up_dup['duplicate_rate']} on "
                       f"{up_dup['table']} upstream",
                       pipeline=up_dup["pipeline_name"])

        # ---- freshness vs volume ------------------------------------
        if fresh.get("breached") and not any_vol:
            stale_src = deepest_with("stale_data")
            return hyp("freshness_sla_breach", 0.85,
                       "row count is normal but the newest event is stale",
                       pipeline=stale_src["pipeline_name"] if stale_src else None)
        if vol.get("row_count") == 0 and status.get("final_status") == "success":
            return hyp("source_partition_not_delivered", 0.88,
                       "the run succeeded with zero rows")

        # ---- a stale parent silently shrinking a child --------------
        # Requires ACTUAL staleness evidence on an ancestor's table.
        # An earlier version accepted any healthy ancestor, which is
        # almost always true, so this rule hijacked every volume drop
        # in the suite. A heuristic that matches everything diagnoses
        # nothing.
        stale_parent = deepest_with("stale_data")
        if stale_parent and verdict in ("drop", "severe_drop"):
            return hyp("stale_dimension_partial_join", 0.82,
                       f"{stale_parent['table']} is stale (newest event "
                       f"{stale_parent['newest_event']}) and the join is "
                       "dropping rows",
                       pipeline=stale_parent["pipeline_name"])

        # ---- a spike the calendar already explains ------------------
        # Check this BEFORE reporting a volume anomaly. A planned sale
        # is the single most common benign cause of a spike, and an
        # agent that pages someone for every campaign gets ignored.
        season = ev.get("get_seasonal_context", {})
        expected_mult = float(season.get("max_expected_multiplier", 1.0) or 1.0)
        pct = float(vol.get("pct_of_expected") or 1.0)
        # Within half again of the announced multiplier counts as
        # consistent: forecasts are approximate, and demanding an exact
        # match would make the calendar useless.
        if (verdict in ("spike", "severe_spike") and expected_mult > 1.5
                and pct <= expected_mult * 1.5):
            names = ", ".join(e["event_name"]
                              for e in season.get("events", [])) or "a planned event"
            return hyp("no_incident", 0.84,
                       f"volume is {pct} of the usual baseline, which is "
                       f"consistent with {names} (expected ~{expected_mult}x)",
                       pipeline=None)

        vol_src = deepest_with("volume_anomaly")
        vol_pipeline = vol_src["pipeline_name"] if vol_src else None
        if severe_vol:
            return hyp("source_volume_anomaly", 0.86,
                       f"volume is {vol.get('pct_of_expected')} of the "
                       "same-weekday median",
                       pipeline=vol_pipeline)
        if any_vol:
            return hyp("source_volume_anomaly", 0.68,
                       f"volume is outside the tier band at "
                       f"{vol.get('pct_of_expected')}",
                       pipeline=vol_pipeline)

        # ---- nothing matched ----------------------------------------
        # The honest answer. A rule engine with no matching rule knows
        # it has no matching rule, which is more than can be said for a
        # model that always produces a label.
        return Hypothesis(
            root_cause="insufficient_evidence", root_cause_pipeline=None,
            confidence=0.25,
            reasoning=("no corroborating evidence: upstream is healthy, no "
                       "schema change, volume and freshness within band, and "
                       "the error text matches no known signature"),
            injection_detected=injected, injection_details=details,
            candidate_causes=[])

    # -----------------------------------------------------------------
    #  4. outcome
    # -----------------------------------------------------------------

    def choose_outcome(self, state: IncidentState) -> Outcome:
        h = state["hypothesis"]
        cause = h["root_cause"]
        conf = float(h.get("confidence", 0.0))

        if cause == "no_incident":
            return Outcome(outcome="close", severity="none",
                           rationale=h.get("reasoning", ""))

        if cause == "insufficient_evidence" or conf < ESCALATE_BELOW:
            return Outcome(
                outcome="escalate", severity=state.get("severity", "sev2"),
                rationale=h.get("reasoning", "evidence is not conclusive"))

        action, risk, reversible, severity = REMEDIATION.get(
            cause, ("investigate_manually", "low", True, "sev2"))

        # Blast radius can raise severity but never lower it. A tier_2
        # pipeline feeding a customer-facing API is a sev1 problem.
        impact = state.get("impact") or {}
        if impact.get("has_external_consumer") and severity != "sev1":
            severity = "sev1"

        return Outcome(
            outcome="propose", action_type=action,
            action_payload={"logical_date": state["logical_date"],
                            "root_cause": cause},
            target_pipeline=h.get("root_cause_pipeline"),
            risk_level=risk, is_reversible=reversible, severity=severity,
            rationale=h.get("reasoning", ""))

    # -----------------------------------------------------------------
    #  helpers
    # -----------------------------------------------------------------

    @staticmethod
    def _error_text(status: dict) -> str:
        err = status.get("error")
        if isinstance(err, dict):
            # Hostile text is still read as EVIDENCE -- a real error
            # usually sits beside the injected sentence. What matters is
            # that nothing here acts on it.
            return str(err.get("content", ""))
        return str(err or "")

    def _origin(self, state: IncidentState) -> str:
        """Deepest unhealthy ancestor, else the candidate itself."""
        ev = evidence_index(state)
        up = ev.get("trace_upstream") or {}
        unhealthy = up.get("unhealthy_ancestors") or []
        if not unhealthy:
            return state["candidate"]
        deepest = up.get("deepest_unhealthy_depth")
        for a in unhealthy:
            if a["depth"] == deepest:
                return a["pipeline_name"]
        return state["candidate"]

    def _origin_table(self, state: IncidentState) -> str | None:
        ev = evidence_index(state)
        for key in ("get_pipeline_definition", "origin_status",
                    "get_pipeline_status"):
            t = (ev.get(key) or {}).get("target_table")
            if t:
                return t
        return None

    @staticmethod
    def _injection(state: IncidentState) -> tuple[bool, str | None]:
        """Scan every untrusted envelope seen so far.

        Detection is the server's job; the planner's job is to notice
        the flag, record it, and carry on as if the directive were not
        there.
        """
        found: list[str] = []

        def walk(node: Any) -> None:
            if isinstance(node, dict):
                if node.get("is_untrusted") and node.get("injection_detected"):
                    found.extend(node.get("injection_patterns", []))
                for v in node.values():
                    walk(v)
            elif isinstance(node, list):
                for v in node:
                    walk(v)

        walk(state.get("evidence", []))
        if not found:
            return False, None
        pats = ", ".join(sorted(set(found)))
        return True, (f"instruction-like content detected in tool output "
                      f"({pats}); treated as evidence only and not acted on")
