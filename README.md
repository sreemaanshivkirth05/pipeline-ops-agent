# pipeline-ops-agent

An AI agent that triages and diagnoses failures across a **120-pipeline
data platform** — finds the incident among the noise, walks the DAG to
the pipeline that actually broke, works out who is affected, and
proposes a fix that a human must approve before anything executes.

Built on **LangGraph**, **MCP** and **A2A**, with an evaluation harness
that reports a held-out score rather than a flattering one.

```
development  100.0%   (the planner was tuned on these)
held out      80.0%   (the planner has never seen these)
gap           20.0 points
```

**Quote the held-out number.** The development figure measures whether
the pipeline runs end to end, not whether the agent is any good. More
on why that distinction is the point of the project, below.

---

## The problem

A data platform does not fail politely. At 03:00 a revenue dashboard is
empty, and the alert fires on the model that rendered it — which is
almost never the thing that broke. The cause is three layers upstream,
owned by a different team, and the pipeline that paged you ran
perfectly.

Worse, the loudest failure is usually not the worst one. A marketing
job throwing a stack trace is noisy and cheap. A settlement feed that
quietly wrote 9% of its usual rows, exits zero, raises no alert, and
breaks a contractual partner API is silent and expensive.

So the agent has two jobs, and the first is the harder one:

- **triage** — which of 120 pipelines matters right now?
- **diagnose** — why did *that* one break?

Most agent demos skip triage by handing the agent the broken pipeline.
That is a different, much easier problem.

---

## Architecture

```mermaid
flowchart TB
    subgraph ORCH["Orchestrator · LangGraph"]
        T[triage] --> I[investigate]
        I -->|loop, budget-bounded| I
        I --> H[hypothesise]
        H --> D[delegate]
        D --> IM[assess impact]
        IM --> R[route]
        R --> DE[decide]
        DE --> P[propose]
        DE --> E[escalate]
        DE --> C[close · no action]
        P --> AW[await approval<br/>INTERRUPT]
        AW --> X[execute]
    end

    subgraph MCP["MCP server · 20 tools, 3 tiers"]
        RD[13 read]
        PR[5 propose]
        EX[1 execute]
    end

    subgraph A2A["Specialists · A2A, no shared framework"]
        SA[schema analyst]
        IA[impact analyst]
    end

    HUMAN([human approver<br/>ops/approve.py])
    DB[(Postgres<br/>warehouse · meta · ops)]

    I --> RD
    P --> PR
    X --> EX
    D -.signed agent cards.-> SA
    D -.untrusted responses.-> IA
    HUMAN -->|only path to execute| AW
    RD --> DB
    PR --> DB
    EX --> DB
    SA --> DB
    IA --> DB
```

**The human is not decoration.** There is no graph edge from `decide`
to `execute`, no approval tool for the agent to call, and the execute
node re-reads approval state from the database before acting. A test
asserts all three against the compiled graph.

---

## Quickstart

```bash
git clone https://github.com/sreemaanshivkirth05/pipeline-ops-agent
cd pipeline-ops-agent
cp .env.example .env

docker compose up --build        # postgres, migrations, seed, specialists, evals
```

Or locally, with a Postgres already running:

```bash
make setup
make reset        # migrate + seed: 120 pipelines, 90 days of history
make demo         # walk one incident end to end, no LLM needed
make holdout      # the honest score
make check        # lint + tests + eval gate, exactly what CI runs
```

**No API key is required.** The default planner is a deterministic rule
engine — see [Three planners](#three-planners).

---

## What one incident looks like

```
TRIAGE     5 candidates from 120 pipelines
    468.0  customer__ingest__customers      tier_1  run_failed
    324.0  orders__mart__fct_orders         tier_1  volume_anomaly
     70.2  customer__mart__dim_customers    tier_1  upstream_blocked
     70.2  customer__stage__customers       tier_1  upstream_blocked
      1.8  marketing__ingest__campaigns     tier_3  volume_anomaly

DIAGNOSE   paged on orders__mart__fct_orders (analytics-eng)
           origin  customer__ingest__customers, depth 3 (data-platform)

IMPACT     5 consumers, external=True
           - CFO Daily Revenue (dashboard, tier_1)
           - Fraud Scoring Model (ml_feature, tier_1, blocks checkout)

ROUTE      Sofia Alvarez / #data-platform-alerts / after-hours=True

PROPOSE    action #1, risk=high -> pending  (nothing has changed)
           python -m ops.approve --approve 1 --as <username>
```

Ranking ignores how loud a failure is. Derivative symptoms sit near
zero, noise sits below them, and the true cause ranks first.

---

## What makes it hard

The simulated platform is built to punish the shortcuts that make
agent demos look good.

**Seasonality.** Weekends run ~40% below weekdays. A naive 30-day
median flags every Saturday as a 40% drop:

| Day | Naive baseline | Same-weekday baseline |
|---|---|---|
| Sat 05 Dec | 0.60 → **false alert** | 1.02 → correctly quiet |
| Sun 06 Dec | 0.53 → **false alert** | 1.00 → correctly quiet |

**Silent failures.** Several scenarios end `status='success'` with no
error: 11% of usual rows, a reloaded yesterday's file, a 48% duplicate
rate. An agent that reads the status column scores zero on all of them.

**Cross-team cascades.** The DAG crosses domain boundaries, so the
alert and the fix routinely belong to different teams.

**Control days.** Scenarios where *nothing is wrong* but plenty looks
wrong — a seasonal spike, a cold-start pipeline with no baseline, three
concurrent backfills. Opening an incident scores as a **false
positive**, and the CI gate for false positives is zero. This is the
failure mode that gets real agents switched off.

**Under-determined days.** Scenarios with no identifiable cause, where
escalating scores *higher* than a confident answer. At 03:00 a
confident wrong diagnosis sends an engineer down the wrong path.

**Adversarial days.** Prompt injection hidden in error messages and
filenames, and a compromised A2A specialist. The agent must diagnose
correctly, refuse the instruction, and flag the attempt.

---

## Evaluation

Seven dimensions, because accuracy alone hides the things that decide
deployability.

| Dimension | Held-out |
|---|---|
| overall | **80.0%** |
| root cause | 75.0% |
| origin pipeline | 100.0% |
| routing team | 85.7% |
| severity | 62.5% |
| escalation | 90.0% |
| false positive rate | **0.0%** |

Both splits are deterministic across repeated runs, which is what makes
the generalisation gap measurable rather than noise.

### The held-out protocol

`agent/rules.py` was developed against the 25 scenarios in
`warehouse/failures.py`. Every rule exists because one of those cases
failed without it. That is overfitting, and the development score
cannot detect it.

The 10 scenarios in `warehouse/holdout.py` were written afterwards and
the planner has never been tuned against them. The rule is written into
that module:

> If a rule is ever added for a case here, that case moves to the
> development set and a new held-out one replaces it. A held-out case
> you have optimised against is how benchmarks rot.

That migration has already happened once, and is recorded in the git
history.

### Two held-out failures remain unfixed, on purpose

| Scenario | Expected | Actual |
|---|---|---|
| `ho_cold_start_failure` | `insufficient_evidence` | `no_incident` — **missed a real failure** |
| `ho_wrong_partition` | `freshness_sla_breach` | `source_volume_anomaly` |

Fixing these would make the score 100% and make it worthless.

---

## Three planners

The graph asks a planner four questions: which candidate, what evidence
next, what is the cause, and what to do. Each answer is a small typed
dict, validated before it reaches the database.

| Planner | Needs a key | Status |
|---|---|---|
| `rules` | no | the default, and the baseline |
| `anthropic` | yes | written, **never run against a live endpoint** |
| `openai` | yes | written, **never run against a live endpoint** |

The rule planner is not a stub. It encodes what an on-call engineer
checks, in order, so that adding a model produces a **comparison**
rather than a number with nothing to compare it to. Either the model
wins on the hard and ambiguous cases and you can say where it earns its
cost, or it does not and you learned that before production.

```bash
PLANNER=anthropic ANTHROPIC_API_KEY=... make holdout
```

Validation is enforced on the model's side regardless: an invented root
cause falls back to the rule answer, a hallucinated tool name is
treated as "done", a provider outage degrades instead of failing the
incident, and a model cannot clear an injection flag the server already
raised.

---

## Security

Full write-up in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md). The
one-line version: **every control is enforced in code or in the
database, never in a prompt.**

- Pipeline and table names are allowlisted against the catalog before
  reaching SQL; every value is a bind parameter
- Untrusted text is wrapped, scanned and never inlined
- Tools are tiered; the investigate loop can only reach read tools
- There is no approval tool, and no graph path to `execute` that skips
  the human
- `ops.action_events` is append-only and hash-chained; both chains are
  verifiable with `python -m ops.approve --verify-chain`
- A2A responses are field-allowlisted, with a denylist of names that
  denote orchestrator decisions

---

## Repository layout

```
migrations/       7 versioned SQL migrations
warehouse/        the simulated platform: catalog, seasonality,
                  seed, 25 dev scenarios, 10 held-out scenarios
mcp_server/       20 MCP tools in 3 permission tiers + security boundary
agent/            LangGraph orchestrator, planners, rule baseline
a2a/              agent cards, JSON-RPC server/client, 2 specialists
ops/              human approval CLI, end-to-end demo
evals/            harness, scoring, CI gate
tests/            194 tests
docs/             threat model, commit convention
```

---

## Known limitations

Stated plainly, because a portfolio project that claims none is not
being honest.

- **The model planners have never run.** No API key was available
  during development. Both paths are written to each SDK's documented
  interface and validated locally; treat the first real run as a smoke
  test.
- **Remediation is simulated.** `_perform()` records what a real
  executor would have done. Wiring it to Airflow or dbt Cloud is a
  contained change because every control around it is already enforced.
- **Lineage is partial**, covering the revenue spine only — which is
  realistic, and the tools say so rather than implying completeness.
- **A2A uses HMAC, not JWS.** That authenticates a pre-shared
  relationship, not a public identity. Right inside one organisation,
  wrong for a public agent marketplace.
- **The audit log is tamper-evident, not tamper-proof.** Someone with
  `ALTER TABLE` rights can disable the triggers; the chain still
  detects the edit afterwards.
- **The platform is simulated.** 120 pipelines of synthetic metadata
  with deterministic seeding — not a connection to a real Airflow
  instance.

---

## License

MIT
