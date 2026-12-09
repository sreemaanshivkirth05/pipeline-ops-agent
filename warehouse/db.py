"""
Database connection helper.

One job: give every other module the same connection, configured from
environment variables so nothing is hardcoded. This is the boring file
that keeps credentials out of your code and out of your git history.
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from typing import Any, Iterator

import psycopg
from psycopg.rows import dict_row


def dsn() -> str:
    """Build a Postgres connection string from the environment.

    We read individual PG* variables rather than one DATABASE_URL so the
    same code works against a local socket (this sandbox) and a real
    host:port (Docker, cloud) with no change.
    """
    host = os.environ.get("PGHOST", "/tmp")
    port = os.environ.get("PGPORT", "5433")
    user = os.environ.get("PGUSER", "postgres")
    db = os.environ.get("PGDATABASE", "postgres")
    password = os.environ.get("PGPASSWORD")

    parts = [f"host={host}", f"port={port}", f"user={user}", f"dbname={db}"]
    if password:
        parts.append(f"password={password}")
    return " ".join(parts)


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
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            if cur.description is None:
                return []
            return cur.fetchall()


def execute(sql: str, params: tuple[Any, ...] | dict[str, Any] | None = None) -> int:
    """Run a write statement and return the number of affected rows."""
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            return cur.rowcount


def executemany(sql: str, rows: list[tuple]) -> int:
    """Bulk insert helper for the seeder."""
    with connect() as conn:
        with conn.cursor() as cur:
            cur.executemany(sql, rows)
            return cur.rowcount
