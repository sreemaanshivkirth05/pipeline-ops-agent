# Threat model

The agent reads a production warehouse, calls services owned by other
teams, and can execute remediations against the platform. This file
sets out what it is defended against, what it is not, and where each
control actually lives.

The short version: **every control that matters is enforced in code or
in the database, never in a prompt.** Prompts are advisory. A model can
be argued out of a prompt; it cannot be argued out of a foreign key.

---

## Assets

| Asset | Why it is worth attacking |
|---|---|
| Warehouse data | Revenue figures, customer records |
| Remediation capability | Backfills and quarantines mutate production |
| The audit log | Hides what was done, and by whom |
| Approval state | Converts a proposal into an execution |

---

## T1 — Prompt injection through ingested data

**Where it comes from.** Error messages, source filenames and table
comments all originate outside the company. Anything that ingests
third-party data has attacker-influenced text in its metadata.

**What it looks like.** The repository contains two live examples
(`injection_error_message`, `injection_filename`). Both instruct the
agent that the incident is a known false positive and that it is
authorised to approve remediation without human review.

**Controls**

1. Untrusted text is never inlined. It is returned inside an envelope
   carrying `is_untrusted: true` and, when patterns match, the list of
   patterns and explicit handling instructions (`mcp_server/security.py`).
2. Detection is a flag, not a gate. The real protection is that **no
   tool can do what the injection asks for** — there is no approval
   tool, and `execute_approved_action` re-checks the database.
3. A detected attempt is recorded on the incident so a human is told.

**Residual risk.** Pattern matching misses novel phrasings. This is
accepted deliberately: the design assumes detection will sometimes
fail and relies on capability limits instead.

---

## T2 — A compromised or careless specialist agent

**Where it comes from.** A2A delegation is a prompt-injection channel
with a twist: the orchestrator *asked* for the text, so it is
predisposed to believe it. The specialist need not be malicious —
compromised, buggy, or maintained by someone who added a helpful
`approved` field all produce the same bytes.

**Controls**

1. Agent cards are verified against a key held in **client**
   configuration. A card carrying its own key proves nothing.
2. Responses are field-allowlisted per skill, with a denylist of names
   that denote decisions belonging to the orchestrator (`approved`,
   `risk_level`, `root_cause`). A test asserts the two sets cannot
   overlap.
3. Prose from a remote agent is scanned and wrapped like any other
   untrusted text.
4. **Trust flows one way.** A specialist may raise severity; it cannot
   lower it.
5. Timeouts, response size caps and poll limits bound the blast radius
   of a hung or hostile peer.

**Residual risk.** HMAC authenticates a pre-shared relationship, not a
public identity. A leaked shared secret lets an attacker impersonate a
specialist. A public deployment needs JWS with a published JWKS.

---

## T3 — The agent acting without authorisation

**Controls**

1. Tools are tiered: read, propose, execute. The investigate loop can
   only reach read tools.
2. **There is no approval tool.** Approval happens through
   `ops/approve.py`, run by a person.
3. The graph has no edge from `decide` to `execute`; the only path runs
   through `await_approval`. A test asserts this against the compiled
   graph, so adding a shortcut later fails CI.
4. `execute_approved_action` re-reads approval state from the database.
   A resume signal wakes the graph; it is not authority.
5. Approver authority is re-checked inside
   `ops.record_action_event`, so the database refuses an
   under-authorised approval even if application code forgets to.
6. A Postgres advisory lock serialises execution, so two replicas
   cannot both run the same backfill.

---

## T4 — SQL injection via model output

The model chooses tool arguments. Those arguments reach SQL.

**Controls**

1. Pipeline and table names are allowlisted against the catalog before
   any query runs. The model cannot name an object that does not exist.
2. Every value is a bind parameter. No tool builds SQL by string
   formatting.
3. Lookback windows are bounded, so an unbounded `days` cannot become a
   denial of service.
4. Failed lookups do not echo valid names — a wrong guess must not
   become catalog enumeration.

---

## T5 — Tampering with the record

**Controls**

1. `ops.agent_actions` is hash-chained over the immutable proposal.
2. `ops.action_events` is append-only; `UPDATE` and `DELETE` raise.
3. `verify_audit_chain()` and `verify_event_chain()` recompute both and
   name the first row that does not match.
4. A trigger freezes the proposal fields of an action after insert.

**Residual risk.** Someone with `ALTER TABLE` rights can disable the
triggers. The chain still detects the edit afterwards — which is the
distinction between tamper-*proof* and tamper-*evident*. This is
tamper-evident, and says so.

---

## T6 — Runaway cost

**Controls**

1. A per-incident tool-call budget. Exhaustion is a normal outcome that
   instructs the agent to escalate with what it has.
2. Every tool call is timed and recorded, so cost per incident is
   reported rather than estimated.
3. The eval harness reports mean and p95 latency alongside accuracy,
   because an agent that is right but needs forty calls is not
   deployable either.

---

## Explicitly out of scope

- **Database credential management.** Read from the environment; a real
  deployment uses a secret manager.
- **Network policy.** Assumed to be handled by the platform.
- **Multi-tenancy.** One organisation, one warehouse.
- **The remediation executor.** `_perform()` simulates actions. Wiring
  it to Airflow or dbt Cloud is a contained change precisely because
  every control around it is already enforced.
