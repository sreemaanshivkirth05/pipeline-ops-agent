# Batch 1: audit findings and security hardening

This file records what the Batch 1 audit found, what was changed, and
why. The [threat model](THREAT_MODEL.md) remains the reference for the
overall design. This file covers the gaps found in it.

## Baseline before any change

Reproduced on Windows 11, Python 3.12.10, PostgreSQL 16.2 (`pgserver`,
because Docker Desktop was not running), `PLANNER=rules`:

| Check | Result |
|---|---|
| `ruff check .` | clean |
| `pytest tests/` | 342 passed (12 min 37 s) |
| `evals.run --split all --gate` | gate passed. Development 100.0%, held-out 80.0%, TLC 83.3%, false positives 0% on every split |

## Findings

Each finding lists where it lives and what it allows. Ordered by
severity.

### F1: approval identity is a string the caller supplies (critical)

`ops/approve.py --as priya.raman` and the console's
`POST /api/decide {"username": ...}` both accept any username. Nothing
proves the person typing it is that person. The database re-checks the
approver's *authority*, but not their *identity*.

The stronger version of the problem: every process, the agent included,
connects as the `postgres` superuser. The agent process can run
`SELECT ops.record_action_event(7, 'approved', 'priya.raman')`
directly. "There is no approval tool" holds only for code paths someone
remembered to restrict. The database itself does not prevent the agent
from approving its own work.

### F2: no least-privilege database roles (critical)

One superuser connection is used for migrations, seeding, the agent,
the approver CLI, the console and execution. Any SQL the agent can be
persuaded to run, it runs with full rights, including disabling the
audit triggers.

### F3: the incident is marked resolved when execution did not succeed (high)

`agent/graph.py:node_execute` sets `status="resolved"` whatever
`execute_approved_action` returned, including `locked` (another process
holds the action) and `already_executed`. `execute_approved_action`
sets the incident to `resolved` straight after `_perform()` returns,
with no check that the result was a success. If `_perform()` raises,
nothing is recorded: no `execution_failed` event, and the incident
stays `awaiting_approval`.

### F4: execution is not crash-safe (high)

`_perform()` runs inside an open transaction that holds the advisory
lock, and the `executed` event commits only afterwards. If the process
dies after the side effect but before the commit, the database still
says `approved`, and the next attempt runs the side effect again. That
is harmless for the simulated executor and a double backfill for a real
one.

### F5: concurrent appends fork both hash chains (high)

`ops.hash_action_event()` and `ops.hash_action()` read "the latest
row's hash" with a plain `SELECT ... ORDER BY id DESC LIMIT 1`. Two
concurrent transactions read the same predecessor, so both rows claim
the same `prev_hash`, and `verify_event_chain()` then reports
tampering on honest use. The id comes from the sequence before the
trigger runs, so commit order and id order can also disagree. This was
confirmed with a failing test before it was fixed (see the test
results).

### F6: approvals never expire, and authority is not re-checked at execution (medium)

A `pending` action can be approved a month later, against a platform
that has changed. An `approved` action can be executed after the
approver has been deactivated or demoted. `execute_approved_action`
re-checks authority in Python. The database does not.

### F7: workflow state does not survive the process (medium)

`postgres_checkpointer()` builds its connection string without
`PGPASSWORD`, so durable checkpoints fail on any password-protected
database, including the shipped `docker-compose.yml`. Incidents do not
record their LangGraph thread id, so a paused run can only be resumed
by someone who copied the thread id from the terminal.

### F8: the execute tier is exposed to every MCP client (medium)

`mcp_server/server.py` registers all 22 tools, `execute_approved_action`
among them. An external LLM client over MCP should investigate and
propose. Execution belongs to the executor component.

### F9: an MCP client can clear an injection flag (medium)

`record_diagnosis(injection_detected=False)` overwrites the column. The
graph path is protected (the rule result is OR-ed in), but a direct MCP
client can record a clean diagnosis after reading a flagged error
message.

### F10: secrets and environment (medium)

- Dev defaults (`postgres/postgres`, the A2A dev secret) are accepted
  silently in every environment. A2A warns, but nothing refuses.
- No support for file-mounted secrets (`*_FILE`, as Docker and
  Kubernetes provide them).
- `docker-compose.yml` hardcodes the database password.

## What Batch 1 changes

| # | Change | Where |
|---|---|---|
| F1 | Approver identity is proven by a personal token, verified **in SQL** by `ops.decide_action()`. `record_action_event()` now refuses `approved` and `rejected` outright, for every caller, the superuser included. `--as` remains, but only as an assertion that must match the token. | `migrations/008_*`, `ops/approve.py`, `ops/live.py` |
| F1 | Tokens are random 256-bit strings. Only their SHA-256 hash is stored. They expire, can be revoked, and are issued by an admin command. | `ops.approver_credentials` |
| F1 | The agent identity cannot be an approver (`CHECK`), and the approver must differ from the proposer. | migration 008 |
| F2 | Three group roles, `pipeline_investigator`, `pipeline_approver` and `pipeline_executor`, plus `pipeline_admin` for migrations. Each component connects with its own credentials when they are configured, and every role-specific write goes through a `SECURITY DEFINER` function that checks the caller's role. | migration 008, `warehouse/db.py`, `warehouse/roles.py` |
| F3 | `node_execute` reports the database's incident status, never an assumed one. A trigger refuses `resolved` unless the incident was closed as `no_incident` or has an executed action. Failed execution records `execution_failed` and escalates. | `agent/graph.py`, `mcp_server/tools.py`, migration 008 |
| F4 | Two-phase execution: `ops.claim_execution()` commits the `approved → executing` change and an `execution_started` event (with a lease) **before** the side effect, then `ops.finish_execution()` records the outcome. The executor gets the idempotency key, which real executors use as a dedupe id. Stale leases are recovered as "outcome unknown" and escalated to a human. They are never re-run blindly. | migration 008, `mcp_server/tools.py`, `ops/approve.py --recover-stale` |
| F5 | Chain appends take a transaction-scoped advisory lock and assign the id inside it, so chain order equals commit order. | migration 008 |
| F6 | Proposals expire (`low` 24 h, `medium` 8 h, `high` 4 h). An approval must start executing within 2 h. Approver activity and authority are re-checked **in SQL** at claim time. All of these live in the `ops.policy` table. | migration 008 |
| F7 | The checkpointer uses the full DSN, password included, and its own `workflow` schema. Incidents record `workflow_thread_id`, so `agent.run --resume-action <id>` works. | `agent/graph.py`, `agent/run.py` |
| F8 | The MCP server serves `read` and `propose` by default. Serving `execute` needs `--allow-execute`. | `mcp_server/server.py` |
| F9 | The injection flag is sticky in SQL (`OR`), and the MCP wrapper raises it on the incident as soon as a flagged envelope is returned. | `mcp_server/tools.py`, `mcp_server/server.py` |
| F10 | `warehouse/settings.py` reads `NAME` or `NAME_FILE`. With `APP_ENV=production`, entrypoints refuse to start on dev defaults. Compose reads the password from `.env`. | `warehouse/settings.py`, entrypoints, `docker-compose.yml` |

### Deliberately not in Batch 1

- No FastAPI service and no user login. That is Batch 3, which will map
  authenticated users onto the same `ops.decide_action()` function, so
  the check stays in the database.
- No real executor. `_perform()` stays simulated (that is Batch 9), but
  it now receives the idempotency key and must report `ok`.
- No change to the planner, the scenarios or the scoring. The eval
  numbers must come out identical.

## Results after Batch 1

Same machine, same database build. Each result below was measured. None
is an estimate.

### Tests

| Check | Before | After |
|---|---|---|
| `ruff check .` | clean | clean |
| `pytest tests/` | 342 passed | 387 passed (342 existing + 45 in `tests/test_batch1_security.py`) |

Four existing tests changed. They approved by calling
`record_action_event(..., 'approved', <any username>)`, which is the
F1 hole itself. They now approve through `tests/approvals.py`, which
issues a token and calls `ops.decide_action`, the path a person uses.
What they assert is unchanged.

Before migration 008 was applied,
`test_concurrent_distinct_proposals_keep_both_chains_valid` failed:
*"proposal chain broke at action 8"*. That confirmed F5 on the
original code.

### Evals: identical scores

| Split | Before | After, superuser connection | After, least-privilege logins |
|---|---|---|---|
| Development | 100.0% (25/25) | 100.0% | 100.0% |
| Held out | 80.0% (8/10) | 80.0% | 80.0% |
| TLC (real world) | 83.3% (10/12) | 83.3% | 83.3% |
| False positive rate | 0% on all three | 0% | 0% |
| Mean tool calls (dev / held-out / TLC) | 8.84 / 7.1 / 5 | 8.84 / 7.1 / 5 | 8.84 / 7.1 / 5 |
| Mean latency per incident (dev / held-out / TLC) | 3.29 / 2.80 / 2.20 s | 3.80 / 3.11 / 2.29 s | 3.46 / 2.84 / 2.43 s |

The same four scenarios fail before and after (`ho_cold_start_failure`,
`ho_wrong_partition`, `tlc_fhv_dataset_split`, `tlc_recase_silent`).
That is expected, because nothing the planner sees changed. Latency
rose by up to 0.5 s per incident. Each column is a single run, so part
of that is noise. The rest is the extra lock and queries on each
append.

The final check repeated the CI configuration exactly: a fresh
`migrate --reset` and seed, then `evals.run --split all --repeats 3
--gate` under least-privilege logins. The gate passed, and every split
was deterministic across the three repeats: development 75/75,
held-out 24/30, TLC 30/36, and 0 false positives in 36 control runs.

"Least-privilege logins" means every graph node connected as its own
login, with `PIPELINE_REQUIRE_DB_ROLES=1`, which is how CI now runs the
gate. The privilege matrix that `python -m warehouse.roles --check`
printed:

| | investigator | approver | executor |
|---|---|---|---|
| read platform metadata | yes | yes | yes |
| open / update incidents | yes | no | no |
| insert proposals | yes | no | no |
| write approval columns | no | no | no |
| insert lifecycle events directly | no | no | no |
| read approver token hashes | no | no | no |
| record a proposal event | yes | no | no |
| approve / reject (`decide_action`) | no | yes | no |
| claim an execution | no | no | yes |
| dev reset | no | no | no |

### Bugs the manual smoke test caught

All three were fixed and each now has a test:

1. The rewritten `ops/approve.py` had lost its `__main__` guard. Every
   command exited 0 with no output, so a refused approval looked like
   success.
2. The serial default and the chain trigger each took an id, so ids
   ran 2, 4, 6. Migration 008 now drops the defaults.
3. On Windows, `NUL` reports as a TTY and `getpass` reads the console
   directly, so the CLI with no token blocked on an invisible prompt.
   It now prompts only on a real terminal.

## Manual testing

```bash
make reset                                       # migrations 001-008 + seed
python -m agent.run --scenario upstream_cascade --durable
python -m ops.approve --issue-token priya.raman  # admin: prints the token once
export APPROVER_TOKEN=poa_...
python -m ops.approve --whoami
python -m ops.approve --approve 1
python -m agent.run --resume-action 1            # executes; incident -> resolved
python -m ops.approve --verify-chain
python -m ops.approve --expire-stale --recover-stale
python -m warehouse.roles --check                # privilege matrix
python -m warehouse.settings --check             # what production would refuse
make console                                     # http://127.0.0.1:8900, demo identities
```

To run everything as least-privilege logins, set `PGUSER_<ROLE>`,
`PGPASSWORD_<ROLE>` and `PIPELINE_REQUIRE_DB_ROLES=1`, then
`make roles` (see `.env.example`).

## Known limitations after Batch 1

- **Least privilege is opt-in locally.** With no role logins set, every
  component uses the base connection. The SQL refusals of F1 still
  apply then, but a superuser can of course write tables directly.
  `APP_ENV=production` refuses to run that way.
- **The live console has no login.** Anyone who can reach port 8900 can
  start runs. Approving still needs a valid token, unless the console
  runs in `--demo-identities` mode, which is loopback-only.
- **Approver tokens are bearer secrets.** A leaked token approves
  within that person's authority until it expires (30 days by default)
  or is revoked. Batch 3 adds user authentication in front of it.
- **Recovery is not verified for real.** `_verify()` accepts the
  simulated executor's result. Batch 9 replaces it.
- **Run state in the console process** (`RUNS`) is still in memory. A
  paused run survives a restart through the Postgres checkpointer and
  `agent.run --resume-action`, but the console page does not list it
  again.
- **The superuser can still disable triggers.** That is unchanged from
  the threat model: the chains detect the edit afterwards.
