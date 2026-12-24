"""
Pooled database access for the API process.

warehouse.db opens a connection per query, which suits an agent run and
not a web server with open event streams. This keeps a small pool for
each of the two logins the API uses: `api` to read and queue work, and
`approver` to record a decision.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from warehouse import db

POOL_SIZE = {"api": 10, "approver": 2}


class Store:
    def __init__(self) -> None:
        self._pools = {
            role: ConnectionPool(
                db.dsn(role), min_size=1, max_size=size, open=False, timeout=5,
                check=ConnectionPool.check_connection,
                kwargs={"autocommit": True, "row_factory": dict_row})
            for role, size in POOL_SIZE.items()
        }

    def open(self) -> None:
        # Not waiting: the API starts, and /readyz says no, when the
        # database is down.
        for pool in self._pools.values():
            pool.open(wait=False)

    def close(self) -> None:
        for pool in self._pools.values():
            pool.close()

    def query(self, sql: str, params: tuple = ()) -> list[dict]:
        with self._pools["api"].connection() as conn:
            cur = conn.execute(sql, params)
            return cur.fetchall() if cur.description else []

    @contextmanager
    def approver_transaction(self) -> Iterator[psycopg.Connection]:
        with self._pools["approver"].connection() as conn, conn.transaction():
            yield conn
