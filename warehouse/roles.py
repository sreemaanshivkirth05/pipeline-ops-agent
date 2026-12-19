"""
Provision the component database logins.

Migrations 008 and 009 create four NOLOGIN group roles. This creates the login
users that belong to them, with passwords taken from the environment,
because a migration is committed to git and a password must never be.

    PGUSER_INVESTIGATOR=pipeline_agent     PGPASSWORD_INVESTIGATOR=...
    PGUSER_APPROVER=pipeline_approver_app  PGPASSWORD_APPROVER=...
    PGUSER_EXECUTOR=pipeline_executor_app  PGPASSWORD_EXECUTOR=...
    PGUSER_API=pipeline_api_app            PGPASSWORD_API=...

    python -m warehouse.roles --provision   # create or update the logins
    python -m warehouse.roles --check       # show who may do what

Each *_PASSWORD may also come from a *_PASSWORD_FILE.

Run it with the admin connection (the base PG* variables). It is
idempotent: re-running it rotates the passwords to the current values.
"""

from __future__ import annotations

import argparse
import re

from psycopg import sql

from warehouse import db, settings

GROUP_ROLE = {
    "investigator": "pipeline_investigator",
    "approver": "pipeline_approver",
    "executor": "pipeline_executor",
    "api": "pipeline_api",
}

_LOGIN_RE = re.compile(r"^[a-z_][a-z0-9_]{2,62}$")


def provision(role: str, login: str, password: str) -> None:
    """Create or update one login and grant it exactly one group role."""
    if not _LOGIN_RE.match(login):
        raise ValueError(f"login names must be lower_snake: {login!r}")
    if not password or len(password) < 12:
        raise ValueError(f"the password for {login} must be at least 12 characters")
    group = GROUP_ROLE[role]
    # Identifiers go through psycopg.sql, never string formatting. The
    # password is a literal because CREATE ROLE does not take a bind
    # parameter; sql.Literal quotes it.
    with db.connect() as conn:
        exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname=%s",
                              (login,)).fetchone()
        verb = "ALTER" if exists else "CREATE"
        conn.execute(sql.SQL(
            "{} ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT "
            "NOBYPASSRLS PASSWORD {}").format(
            sql.SQL(verb), sql.Identifier(login), sql.Literal(password)))
        # Exactly one membership. A login that is also a member of a
        # second group would pass that group's pg_has_role checks, so
        # any membership left over from an earlier provision is removed.
        for other in GROUP_ROLE.values():
            if other != group:
                conn.execute(sql.SQL("REVOKE {} FROM {}").format(
                    sql.Identifier(other), sql.Identifier(login)))
        conn.execute(sql.SQL("GRANT {} TO {}").format(
            sql.Identifier(group), sql.Identifier(login)))
        # Checkpoint tables are created with the investigator's search
        # path pointing at the workflow schema.
        if role == "investigator":
            conn.execute(sql.SQL("ALTER ROLE {} SET search_path = workflow, public")
                         .format(sql.Identifier(login)))


def provision_from_env() -> list[str]:
    done = []
    for role in settings.ROLES:
        creds = settings.role_credentials(role)
        if creds is None:
            continue
        login, password = creds
        provision(role, login, password or "")
        done.append(f"{role:<13} -> {login}")
    return done


def privilege_matrix() -> list[dict]:
    """What each group role may do, read back from the catalog."""
    checks = [
        ("read platform metadata", "SELECT", "meta.pipeline_runs"),
        ("open/update incidents", "UPDATE", "ops.incidents"),
        ("insert proposals", "INSERT", "ops.agent_actions"),
        ("write approval columns", "UPDATE", "ops.agent_actions"),
        ("insert lifecycle events", "INSERT", "ops.action_events"),
        ("read approver tokens", "SELECT", "ops.approver_credentials"),
        ("read user credentials", "SELECT", "app.users"),
    ]
    funcs = [
        ("record a proposal event", "ops.record_action_event(bigint,ops.action_event_type,text,text,jsonb)"),
        ("approve / reject", "ops.decide_action(bigint,text,text,text)"),
        ("claim an execution", "ops.claim_execution(bigint,text)"),
        ("check a password", "app.login(text,text,text)"),
        ("queue an investigation", "app.enqueue_investigation(text,date,text,text)"),
        ("claim a job", "app.claim_job(text)"),
        ("dev reset", "ops.dev_reset_agent_state()"),
    ]
    out = []
    for group in GROUP_ROLE.values():
        row = {"role": group}
        for label, priv, table in checks:
            row[label] = db.query("SELECT has_table_privilege(%s,%s,%s) ok",
                                  (group, table, priv))[0]["ok"]
        for label, sig in funcs:
            row[label] = db.query("SELECT has_function_privilege(%s,%s,'EXECUTE') ok",
                                  (group, sig))[0]["ok"]
        out.append(row)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="provision component database logins")
    ap.add_argument("--provision", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if args.provision:
        done = provision_from_env()
        if not done:
            print("no PGUSER_<ROLE> variables set; nothing to provision")
            return 1
        for line in done:
            print(f"  provisioned {line}")
    if args.check or not args.provision:
        for row in privilege_matrix():
            print(row.pop("role"))
            for k, v in row.items():
                print(f"    {'yes' if v else ' no'}  {k}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
