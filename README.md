# pipeline-ops-agent

**An AI agent that does the 03:00 job: find which of 120 data pipelines
actually broke, work out who it hurts, and propose a fix that a human
must approve before anything runs.**

Built on **LangGraph**, **MCP** and **A2A**, with an evaluation harness
that reports a held-out score instead of a flattering one.

---

### In plain terms

A company's data moves through a chain of automated jobs: one copies
orders from the shop, the next cleans them, the next builds the report
the finance team opens in the morning. Here there are **120 such jobs**,
and they depend on each other like dominoes.

When the morning report is empty, the alarm goes off on *the report* —
but the report is fine. Something broke three dominoes back, in a job
owned by a different team. A human on call has to work backwards
through the chain at 3 a.m. to find it.

**This project is an AI agent that does that working-backwards.** It
looks at all 120 jobs, decides which problem actually matters, traces
the chain to the job that really broke, works out which dashboards and
customers are affected, and writes up a suggested fix.

Then it stops and waits for a person to say yes. **It is not allowed to
fix anything itself** — and that restriction is enforced by the
database, not by politely asking the AI to behave.

The other half of the project is the part most AI demos skip: a way to
**measure whether it is actually any good**, on problems it was never
shown.

| Term | Meaning here |
|---|---|
| **Pipeline** | One automated job that moves or transforms data |
| **Held-out score** | Its score on problems it was never tuned on — the honest one |
| **LangGraph** | The library that runs the agent's steps in order |
| **MCP / A2A** | Open standards for how an AI calls tools, and how two AI services talk |

---

### The numbers

| Split | Score | What it measures |
|---|---|---|
| Development | 100.0% | 25 scenarios the planner was tuned on |
| **Held out** | **80.0%** | 10 scenarios it has never seen |
| Real world | 83.3% | 12 scenarios from published NYC TLC data |

> **Quote the held-out number.** 100% on the development set only proves
> the machinery runs — those are the cases the rules were written
> against. The score that means something is the one on problems the
> agent has never seen. Why that gap is the whole point:
> [Evaluation](#evaluation).

**[▶ Watch a recorded run](https://claude.ai/artifact/VAWYev1FiGDGa98rAZuKSF)** —
step through a real incident, then see three planners compared on the
same scenarios.

---

## Contents

- [In plain terms](#in-plain-terms)

- [What it does](#what-it-does)
- [Quickstart](#quickstart)
- [The problem](#the-problem)
- [How it works](#how-it-works)
- [See it run](#see-it-run)
- [What makes it hard](#what-makes-it-hard)
- [Evaluation](#evaluation)
- [Planners, and a measured comparison](#planners-and-a-measured-comparison)
- [Security](#security)
- [Repository layout](#repository-layout)
- [Known limitations](#known-limitations)

---

## What it does

Given a platform where something has gone wrong, the agent:

| Step | In plain terms | Technically |
|---|---|---|
| **Triage** | Which problem actually matters right now? | Ranks 120 pipelines by SLA tier and downstream business impact, not by how loudly they failed |
| **Investigate** | Gather evidence, without changing anything | Walks the dependency graph using read-only tools only, under a call budget |
| **Diagnose** | Name the cause — or admit it cannot | Picks from a closed vocabulary; `insufficient_evidence` is a valid answer |
| **Assess impact** | Who is hurt by this? | Finds affected dashboards, ML models and external customers |
| **Route** | Who should be woken up? | Owning team and on-call engineer, aware of the time of day |
| **Propose** | Write up a fix — **and stop** | Inserts a `pending` action; nothing has changed yet |

**The last row is the point of the project.** The agent cannot approve
its own work. There is no approval tool for it to call, no path through
the graph from "decide" to "execute", and the execute step re-checks
with the database before doing anything. Approving takes a person's own
token, verified in SQL, and the agent's database login cannot approve
even if it tries. Every lock is tested; see [How it works](#how-it-works).

---

## Quickstart

**No API key required.** The default planner is a deterministic rule
engine.

```bash
git clone https://github.com/sreemaanshivkirth05/pipeline-ops-agent
cd pipeline-ops-agent
cp .env.example .env

docker compose up --build    # postgres, migrations, seed, specialists, evals
```

Or locally, against a running Postgres:

```bash
make setup
make reset      # migrate + seed: 120 pipelines, 90 days of history
make demo       # walk one incident end to end, no LLM needed
make holdout    # the honest score
make check      # lint + tests + eval gate — exactly what CI runs
```

**Useful targets**

| Command | What it does |
|---|---|
| `make demo` | One incident, start to finish, no model required |
| `make console` | Live operator console at `127.0.0.1:8900` |
| `make api` | HTTP API at `127.0.0.1:8000/docs`; run `make worker` beside it |
| `make holdout` | The held-out split — the number worth quoting |
| `make tlc` | The real-world split |
| `make gate` | Three repeats of every split, with CI thresholds |
| `make check` | Lint, tests and gate together |

---

## The problem

A data platform does not fail politely. At 03:00 a revenue dashboard is
empty and the alert fires on the model that rendered it — which is
almost never the thing that broke. The cause is three layers upstream,
owned by a different team, and the pipeline that paged you ran
perfectly.

Worse, **the loudest failure is rarely the worst one**:

| | Noisy and cheap | Silent and expensive |
|---|---|---|
| Symptom | Marketing job throws a stack trace | Settlement feed writes 9% of usual rows |
| Exit code | non-zero, alert fires | **zero, no alert** |
| Cost | a retry | breaks a contractual partner API |

So the agent has two jobs, and the first is harder:

1. **Triage** — which of 120 pipelines matters right now?
2. **Diagnose** — why did *that* one break?

Most agent demos skip step 1 by handing the agent the broken pipeline.
That is a different, much easier problem.

---

## How it works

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

    subgraph MCP["MCP server · 22 tools, 3 tiers"]
        RD[16 read]
        PR[5 propose]
        EX[1 execute]
    end

    subgraph A2A["Specialists · A2A, no shared framework"]
        SA[schema analyst]
        IA[impact analyst]
    end

    HUMAN([human approver<br/>ops/approve.py · ops/live.py])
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

**Independent locks on execution**, not one:

1. **Who** approves is proven by a personal token, checked inside
   `ops.decide_action`. A username typed at a prompt grants nothing,
   and the generic event function refuses `approved` for every caller,
   the superuser included.
2. **Which login** may do it: the investigator, approver and executor
   are separate Postgres roles. The agent's login has no right to
   decide or execute anything.
3. **Authority**: the approver's `max_risk` must cover the action's
   `risk_level`, checked in SQL at approval **and again at execution**.
   An approver deactivated in between stops the execution.
4. **Freshness**: proposals and approvals expire (`ops.policy`).
5. **Execution is two-phase**: `ops.claim_execution` commits
   "executing, by this worker, until this time" before any side
   effect. A crash leaves an "outcome unknown" record for a human,
   never a silent re-run.
6. **Resolved means verified**: a trigger refuses to resolve an
   incident unless no incident was found or an action for it
   executed and its recovery was verified.
7. `node_execute` re-reads `approval_status` before acting, so a forged
   resume signal wakes the graph into a refusal.

Tests assert each of these, some against the compiled graph and some
by connecting as each role's own login. Another test reads the tool
registry to assert that no tool can write an `approved` status. The
findings behind 1, 2 and 4–6 are written up in
[`docs/BATCH1_SECURITY.md`](docs/BATCH1_SECURITY.md).

---

## See it run

### One incident, end to end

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
           python -m ops.approve --approve 1      # with your APPROVER_TOKEN
```

Ranking ignores how loud a failure is. Derivative symptoms sit near
zero, noise below them, and the true cause ranks first.

### The live console

```bash
make console    # then open http://127.0.0.1:8900
```

`make console` starts the console with `--demo-identities`. It issues
short-lived tokens for the seeded approvers and keeps them in the
process, so the picker can choose whose token is used. This only works
on a loopback address and is refused with `APP_ENV=production`. Without
the flag, each operator pastes their own token.

Graph nodes stream in over SSE as they complete. At the proposal the
run blocks and hands you the decision — and the approval is real, not a
flag:

```
sofia.alvarez   max_risk=low    ->  REFUSED on a high-risk backfill
priya.raman     max_risk=high   ->  approved, graph resumes, action executes
```

The refused attempt appends **nothing** to the event log, and both hash
chains still verify afterwards. The approver picker deliberately lists
people whose authority is too low, because the refusal is the thing
worth seeing.

### The HTTP API

```bash
python -m api.users --create priya --role operator --approver priya.raman
make api        # http://127.0.0.1:8000/docs
make worker     # second terminal: runs the jobs the API queues
```

People sign in with a password, start investigations, follow them live
over SSE and approve as themselves. The API process can record a
decision but cannot execute; the worker can execute but cannot approve.
Design and endpoints: [`docs/BATCH3_API.md`](docs/BATCH3_API.md).

### Approving for real

```bash
python -m ops.approve --issue-token priya.raman   # admin, shown once
export APPROVER_TOKEN=poa_...                      # or be prompted
python -m ops.approve --list
python -m ops.approve --approve 1
python -m agent.run --resume-action 1              # the paused run, found from its action
python -m ops.approve --expire-stale --recover-stale
```

---

## What makes it hard

The simulated platform is built to punish the shortcuts that make agent
demos look good.

| Trap | What it punishes |
|---|---|
| **Seasonality** | Weekends run ~40% below weekdays. A naive 30-day median flags every Saturday. |
| **Silent failures** | `status='success'`, no error, 11% of usual rows. Reading the status column scores zero. |
| **Cross-team cascades** | The alert and the fix routinely belong to different teams. |
| **Control days** | Nothing is wrong but plenty looks wrong. Opening an incident is a **false positive**, and the CI gate for those is zero. |
| **Under-determined days** | No identifiable cause. Escalating scores *higher* than a confident answer. |
| **Adversarial days** | Prompt injection in error messages and filenames, plus a compromised A2A specialist. |

Seasonality, concretely:

| Day | Naive 30-day median | Same-weekday median |
|---|---|---|
| Sat 05 Dec | 0.60 → **false alert** | 1.02 → correctly quiet |
| Sun 06 Dec | 0.53 → **false alert** | 1.00 → correctly quiet |

Control days are the failure mode that gets real agents switched off.
Under-determined days matter because at 03:00 a confident wrong
diagnosis sends an engineer down the wrong path.

---

## Evaluation

Seven dimensions, because accuracy alone hides the things that decide
deployability.

| Dimension | Held out | Real world (TLC) |
|---|---|---|
| **overall** | **80.0%** | **83.3%** |
| root cause | 75.0% | 66.7% |
| origin pipeline | 100.0% | 80.0% |
| routing team | 85.7% | 80.0% |
| severity | 62.5% | 66.7% |
| escalation | 90.0% | 91.7% |
| **false positive rate** | **0.0%** | **0.0%** |

All three splits are deterministic across repeated runs, which is what
makes the generalisation gap measurable rather than noise. CI gates
every split it runs; development is deliberately *not* gated on overall
score, because the planner is tuned on it.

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

### The real-world split

Both other splits were written by the same person who wrote the
planner, which caps what they can prove. This one takes its events from
somewhere else entirely: `data/tlc_partitions.json` records what
actually happened to the City of New York's published taxi data between
2017 and 2025.

**How the data was collected.** A month of taxi data is ~50 MB and the
window spans 324 partitions — several GB to recover a few KB of column
names. Parquet stores its schema in a *footer*, so the collector reads
only the byte ranges it needs:

```
324 partitions · 13.8 GB of files · 324 range requests · ~8 seconds
```

Every magnitude in the split is read out of that JSON at import time
rather than typed in, and a missing event raises instead of defaulting.

**Half the split is controls**, because real platform history is mostly
benign change that looks alarming:

| Real event | Why it is *not* an incident |
|---|---|
| 2023-02: every dataset retypes `string`→`large_string` | A Parquet writer upgrade — three publishers do not coordinate |
| 2018: `congestion_surcharge` flips `double`→`null`→`double` | An all-null column being typed null |
| 2019-02: fhv loses 93% of rows, **worse than COVID** | High-volume rideshare moved to its own dataset |

The agent is not reading NYC's pipelines. The events are real and are
replayed into the same simulated estate, so the same tools can be
scored on them.

**The two failures are the useful part:**

- `tlc_fhv_dataset_split` → answered `source_volume_anomaly` when the
  correct answer is to escalate. Nothing in any tool it has could
  distinguish data loss from a planned re-partition.
- `tlc_recase_silent` → answered `no_incident`, because triage is
  driven by failures and volume, not schema history. A real gap in the
  architecture, not a bad scenario.

---

## Planners, and a measured comparison

The graph asks a planner four questions: which candidate, what evidence
next, what is the cause, what to do. Each answer is a small typed dict,
validated before it reaches the database.

| Planner | Needs a key | Status |
|---|---|---|
| `rules` | no | the default, and the baseline |
| `groq` | yes | **run against a live endpoint** — results below |
| `anthropic` | yes | written, never run against a live endpoint |
| `openai` | yes | written, never run against a live endpoint |

The rule planner is not a stub. It encodes what an on-call engineer
checks, in order, so adding a model produces a **comparison** rather
than a number with nothing to compare it to.

```bash
PLANNER=groq GROQ_API_KEY=... make holdout
```

### Results: same build, same ten held-out scenarios

| Planner | Held out | Per incident | Timed out |
|---|---|---|---|
| `rules` (hand-written) | **80.0%** 8/10 | 0.3s | 0 |
| `gpt-oss-120b` | **30.0%** 3/10 | 66.8s | 0 |
| `qwen3.8-27b` | **20.0%** 2/10 | 89.2s | **5** |

Only the decision-making component differs. The architecture, tools and
scenarios are identical.

**The two models fail differently, and that is the useful part.**

`gpt-oss-120b` *anchors*. It answered `upstream_source_file_missing` on
three unrelated scenarios — duplicate records, a five-day volume
decline, a clock-skew partition error. None involves a missing file. It
reaches for a familiar cause whenever data is absent or low instead of
reading the evidence. It also worked harder when wrong: **6.7 tool
calls on incorrect answers against 2.8 on correct ones**.

`qwen3.8-27b` mostly *does not answer*. Five of ten scenarios exceeded
the 180-second per-incident budget. The only two it passed are the
controls, where the correct behaviour is to do nothing and it made zero
tool calls. Every scenario requiring real investigation either timed
out or came back wrong. An agent that needs four minutes has failed the
job whatever it eventually concludes, so the deadline is scored, not
waived.

> **Why the held-out number is the one quoted:** qwen diagnoses
> `upstream_cascade` correctly in two tool calls, which demos
> beautifully. That scenario is in the *development* set. On the ten it
> has never seen, it scores 2/10.

This is two models on one task at one point in time, not a claim about
language models in general.

**Validation is enforced on the model's side regardless.** An invented
root cause falls back to the rule answer, a hallucinated tool name is
treated as "done", a provider outage degrades instead of failing the
incident, and a model cannot clear an injection flag the server already
raised.

---

## Security

Full write-up in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md). The
one-line version: **every control is enforced in code or in the
database, never in a prompt.**

| Control | Enforcement |
|---|---|
| Pipeline and table names | Allowlisted against the catalog before reaching SQL; every value a bind parameter |
| Untrusted text | Wrapped, scanned, never inlined |
| Tool permissions | Three tiers; the investigate loop can only reach read tools |
| Approval | No approval tool exists, and no graph path to `execute` skips the human |
| Approver identity | A personal token or a signed-in session, verified in `ops.decide_action`; both expire and can be revoked |
| API sign-in | scrypt proof checked in the database, which also creates the session and counts failures; five lock the account |
| Database roles | `pipeline_investigator`, `pipeline_approver`, `pipeline_executor`, `pipeline_api`; every privileged write is a role-checked function |
| Expiry | Proposals 4–24 h by risk, approvals 2 h, execution leases 15 min, all in `ops.policy` |
| Execution | Two-phase claim and finish with a lease; idempotency key passed to the executor; stale leases escalate as "outcome unknown" |
| MCP exposure | `read` and `propose` tiers by default; `execute` only with `--allow-execute` |
| Secrets | `NAME` or `NAME_FILE`; `APP_ENV=production` refuses development defaults |
| Audit log | `ops.action_events` is append-only and hash-chained — verify with `python -m ops.approve --verify-chain` |
| A2A responses | Field-allowlisted, with a denylist of names that denote orchestrator decisions |

---

## Repository layout

```
migrations/     9 versioned SQL migrations
warehouse/      the simulated platform: catalog, seasonality, seed,
                25 dev + 10 held-out + 12 real-world scenarios
data/           committed TLC partition metadata (324 partitions)
mcp_server/     22 MCP tools in 3 permission tiers + security boundary
agent/          LangGraph orchestrator, planners, rule baseline
a2a/            agent cards, JSON-RPC server/client, 2 specialists
api/            HTTP API, background worker, user admin
ops/            approval CLI, live console, demo, replay recorder
evals/          harness, scoring, CI gate
docs/replay/    the static replay page
tests/          424 tests across 12 files
```

---

## Known limitations

Stated plainly, because a portfolio project that claims none is not
being honest.

| Limitation | Detail |
|---|---|
| **The platform is simulated** | 120 pipelines of synthetic metadata with deterministic seeding — not a live Airflow instance |
| **Remediation is simulated** | `_perform()` records what a real executor would have done, and `_verify()` accepts that as recovery. Wiring them to Airflow or dbt Cloud is contained, because every control around them is already enforced. |
| **Sign-in is a password, not SSO** | The API has accounts and sessions but no second factor or SSO. The old console still has no login and takes a pasted approver token. |
| **Least privilege is opt-in** | With no `PGUSER_<ROLE>` set, every component uses the base connection, so a laptop keeps working with one superuser. Production refuses that (`APP_ENV=production`). |
| **Two planners never ran** | `anthropic` and `openai` are written to each SDK's documented interface and validated locally, but only `groq` has hit a live endpoint. Treat their first real run as a smoke test. |
| **Lineage is partial** | Covers the revenue spine only — which is realistic, and the tools say so rather than implying completeness |
| **A2A uses HMAC, not JWS** | Authenticates a pre-shared relationship, not a public identity. Right inside one organisation, wrong for a public marketplace. |
| **The audit log is tamper-evident, not tamper-proof** | Someone with `ALTER TABLE` rights can disable the triggers; the chain still detects the edit afterwards |

---

## License

MIT
