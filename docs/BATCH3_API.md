# Batch 3: the HTTP API

What the API is, why it is built this way, what was measured, and what
it does not do yet. The [threat model](THREAT_MODEL.md) covers the
system as a whole, and [BATCH1_SECURITY.md](BATCH1_SECURITY.md) the
approval and role design this builds on.

## Shape

```
 browser / client
       │  HTTPS (your proxy), Authorization: Bearer pos_...
       ▼
 python -m api.serve            logins: api, approver
       │  reads, decides, queues jobs
       ▼
 Postgres  app.users  app.sessions  app.jobs  app.job_events  ops.*
       ▲
       │  claims jobs, investigates, executes
 python -m api.worker           logins: investigator, executor
```

The two processes split authority. The API can record a person's
decision but cannot run anything. The worker can propose and execute
but cannot approve. With `APP_ENV=production` each refuses to start if
it has been given a login that belongs to the other.

## Decisions

**The database checks the password.** The API derives
`proof = scrypt(password, salt)` and sends that. Postgres stores
`sha256(proof)`, compares, counts failures, and creates the session
itself. The API's login cannot read `app.users`, write `app.sessions`,
or get a session without the right proof. It does see passwords as
people type them, as any login server does.

**Approvals still have one path.** `ops.decide_action` is unchanged.
`ops.approver_for_token`, which it calls to find out who is deciding,
now also accepts the live session of a user linked to an approver.
Authority, expiry, self-approval and the audit chain work exactly as
they did, and CLI tokens still work.

**Linking a user to an approver is not an API feature.** It grants
approval authority, so only `python -m api.users`, on the administrator
connection, can do it.

**Approve and queue are one transaction.** There is never an approval
without its execution job, or the reverse. The worker then resumes the
paused graph, and `ops.claim_execution` checks everything again.

**The queue is a Postgres table.** The state it must agree with is
already there, so Redis or Celery would add a service and a consistency
problem. Jobs are leased and heartbeated. A dead worker's job is queued
once more and the graph continues from its last checkpoint.

**Server-sent events, not WebSocket.** Traffic is one-way. Events are
stored, so a client reconnects with `Last-Event-ID` and misses nothing.

**Opaque sessions, not JWT.** They can be ended at once, which matters
when a session can approve a change. They last 8 hours, or 1 hour idle
(`ops.policy`). They travel in the `Authorization` header, not a
cookie, so cross-site request forgery does not apply.

## Endpoints

Interactive docs are at `/docs`, outside production. Everything under
`/api/v1` except login needs a session, and a test checks that for every
route in the OpenAPI document.

| Endpoint | Who | |
|---|---|---|
| `POST /auth/login`, `/auth/logout`, `/auth/password`, `GET /auth/me` | anyone with an account | Five wrong passwords lock the account for 15 minutes |
| `GET /platform/health`, `/pipelines`, `/pipelines/{name}`, `.../runs`, `.../lineage` | viewer | The agent's own read tools |
| `GET /incidents`, `/incidents/{id}`, `/actions`, `/actions/{id}` | viewer | Evidence trail and lifecycle included |
| `POST /actions/{id}/decision` | linked approver | Approving returns the execution job |
| `POST /investigations` | operator | `202` and a job. Takes an `Idempotency-Key` |
| `GET /jobs`, `/jobs/{id}`, `/jobs/{id}/events` | viewer | The last is the event stream |
| `GET /audit/verify` | viewer | Recomputes both hash chains |
| `GET /simulation/scenarios` | viewer | Not in production |
| `GET /healthz`, `/readyz` (no prefix) | public | Process up; database and schema ready |

Starting an investigation with a `scenario` **clears all incident
history**, because that is what scenario injection has always done. It
runs alone in the queue and is refused in production.

## Trying it

```bash
python -m warehouse.migrate                # applies 009_api
python -m api.users --create priya --name "Priya Raman" --role operator --approver priya.raman
make api                                   # http://127.0.0.1:8000/docs
make worker                                # in a second terminal
```

In `/docs`: call `POST /api/v1/auth/login`, paste the `access_token`
into **Authorize**, then `POST /api/v1/investigations` with
`{"scenario": "upstream_cascade"}`. Follow the job, then approve the
action it proposes.

For separate logins, set `PGUSER_<ROLE>` and `PGPASSWORD_<ROLE>` for all
four roles (see `.env.example`) and run `make roles`.

## Results

Windows 11, Python 3.12, PostgreSQL 16.2, `PLANNER=rules`, on a freshly
migrated and seeded database.

| | Before (Batch 1) | After |
|---|---|---|
| Lint | clean | clean |
| Tests | 387 passed | 424 passed (37 new), 0 failed, 0 skipped |
| Development | 75/75 | 75/75 |
| Held-out | 24/30 | 24/30 |
| TLC (real world) | 30/36 | 30/36 |
| False positives | 0/36 | 0/36 |
| Mean tool calls (dev / held-out / TLC) | 8.84 / 7.1 / 5 | 8.84 / 7.1 / 5 |

Evals are three repeats under least-privilege logins, as in CI, and the
same four scenarios fail. The test files and eval splits ran side by
side, each on its own database, so their timings cannot be compared with
Batch 1 and are not quoted.

A separate check started real `api.serve` and `api.worker` processes,
each with only its own logins, and drove them over HTTP. It signed in
(0.41 s, nearly all of it the password hash), ran `upstream_cascade`
with 22 events arriving live, approved, and saw the incident resolved
with both hash chains intact. In two runs, `GET /incidents` took 6 and
10 ms at the median, 7 and 13 ms at p95: 50 requests, one at a time,
one incident in the table. That is not a load test.

### Bugs found on the way

1. **From Batch 1:** LangGraph's checkpoint tables belonged to whichever
   login started first, so a database first used as the superuser
   refused the component login later. The group role now owns them, and
   migration 009 hands over existing ones. Checked by upgrading a
   Batch 1 database.
2. A NUL character or an oversized action id returned a 500. Both are
   now a 422.

## Known limitations

- **No TLS.** The server speaks plain HTTP and binds to localhost. Put
  a TLS proxy in front of it anywhere else.
- **Lockout can be used against someone.** Anyone who knows a username
  can lock that account for 15 minutes at a time. There is no limit per
  address; that belongs in the proxy.
- **A stolen session can approve** within its owner's authority until it
  ends. There is no second factor and no SSO.
- **A crash in one narrow window leaves a spare incident.** If the
  worker dies after triage opens an incident and before that step is
  checkpointed, the retry opens another and the first stays `triaging`.
- **A rejected action leaves its graph paused** in the checkpoint table.
  Nothing cleans up old checkpoints, jobs or sessions yet.
- **Each open stream polls twice a second.** Fine for a team, not for
  thousands of viewers.
- **Every signed-in user sees every incident.** There is no per-team
  access.
- **Remediation is still simulated**, until Batch 9.
