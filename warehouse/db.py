"""
Database connection helper.

One job: give every other module the same connection, configured from
environment variables so nothing is hardcoded. This is the boring file
that keeps credentials out of your code and out of your git history.

COMPONENT ROLES
---------------
The base PG* variables are the connection a process uses by default.
Code that acts as one component (the investigator, the approver, the
executor) wraps itself in ``as_role(...)``. When that role's login is
configured (PGUSER_EXECUTOR and so on, see warehouse/settings.py), the
connection uses it, and the database enforces what that role may do.
When it is not configured, the base connection is used, so a laptop
with one superuser keeps working unchanged.

Set PIPELINE_REQUIRE_DB_ROLES=1 (implied by APP_ENV=production) to make
a missing role login an error instead of a fallback.
"""

from __future__ import annotations

import contextvars
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import psycopg
from psycopg.rows import dict_row

from warehouse import settings

_ROLE: contextvars.ContextVar[str | None] = contextvars.ContextVar("db_role", default=None)


def _require_roles() -> bool:
    flag = (settings.get("PIPELINE_REQUIRE_DB_ROLES") or "").strip().lower()
    return flag in ("1", "true", "yes") or settings.is_production()


def _quote(value: str) -> str:
    """Quote a libpq key=value parameter so spaces and quotes survive."""
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def dsn(role: str | None = None, *, options: str | None = None) -> str:
    """Build a Postgres connection string from the environment.

    We read individual PG* variables rather than one DATABASE_URL so the
    same code works against a local socket (this sandbox) and a real
    host:port (Docker, cloud) with no change.

    `role` (or the active ``as_role``) picks a component login when one
    is configured.
    """
    host = settings.get("PGHOST", "/tmp")
    port = settings.get("PGPORT", "5433")
    user = settings.get("PGUSER", "postgres")
    name = settings.get("PGDATABASE", "postgres")
    password = settings.get("PGPASSWORD")

    role = role or _ROLE.get()
    if role:
        creds = settings.role_credentials(role)
        if creds is not None:
            user, password = creds
        elif _require_roles():
            raise RuntimeError(
                f"no database login configured for role {role!r} "
                f"(set PGUSER_{role.upper()} and PGPASSWORD_{role.upper()})")

    parts = [f"host={_quote(host)}", f"port={_quote(port)}",
             f"user={_quote(user)}", f"dbname={_quote(name)}"]
    if password:
        parts.append(f"password={_quote(password)}")
    if options:
        parts.append(f"options={_quote(options)}")
    return " ".join(parts)


def current_role() -> str | None:
    return _ROLE.get()


@contextmanager
def as_role(role: str) -> Iterator[None]:
    """Run the enclosed queries as one component's database login."""
    if role not in settings.ROLES:
        raise ValueError(f"unknown component role {role!r}")
    token = _ROLE.set(role)
    try:
        yield
    finally:
        _ROLE.reset(token)


@contextmanager
def connect(autocommit: bool = True) -> Iterator[psycopg.Connection]:
    """Yield a connection whose rows come back as dicts.

    dict_row matters later: the MCP server returns tool results as JSON,
    and dicts serialise directly. Tuples would need manual mapping.
    """
    conn = psycopg.connect(dsn(), autocommit=autocommit, row_factory=dict_row)
    try:
        yield conn
    finally:
        conn.close()


def query(sql: str, params: tuple[Any, ...] | dict[str, Any] | None = None) -> list[dict]:
    """Run a read query and return a list of dicts.

    Note `params` — every value is passed separately, never formatted
    into the SQL string. That is parameterised querying, and it is the
    reason an agent cannot talk us into SQL injection by writing a
    clever pipeline name.
    """
    with connect() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        if cur.description is None:
            return []
        return cur.fetchall()


def execute(sql: str, params: tuple[Any, ...] | dict[str, Any] | None = None) -> int:
    """Run a write statement and return the number of affected rows."""
    with connect() as conn, conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.rowcount


def executemany(sql: str, rows: list[tuple]) -> int:
    """Bulk insert helper for the seeder."""
    with connect() as conn, conn.cursor() as cur:
        cur.executemany(sql, rows)
        return cur.rowcount
