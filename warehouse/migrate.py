"""
Migration runner.

Applies every migrations/*.sql not yet recorded in meta.schema_migrations,
in filename order, each inside a transaction. If one fails, that file is
rolled back and the run stops -- you never end up half-migrated.

    python -m warehouse.migrate            # apply pending
    python -m warehouse.migrate --status   # show what has run
    python -m warehouse.migrate --reset    # drop everything and re-apply

Why not just run one big schema.sql? Because a real database has data in
it. You cannot drop and recreate a warehouse at 09:00 on a Tuesday, so
teams version their changes. Shipping migrations instead of a rebuild
script is one of the cheapest credibility signals in a portfolio repo.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

import psycopg

from warehouse import db

MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"


def _available() -> list[tuple[str, Path]]:
    """All migration files, ordered by their numeric prefix."""
    files = sorted(MIGRATIONS_DIR.glob("*.sql"))
    out = []
    for f in files:
        if not re.match(r"^\d{3}_", f.name):
            raise ValueError(f"migration {f.name} must start with NNN_")
        out.append((f.stem, f))
    return out


def _applied() -> set[str]:
    """Versions already recorded. Empty if the table does not exist yet."""
    try:
        rows = db.query("SELECT version FROM meta.schema_migrations")
        return {r["version"] for r in rows}
    except psycopg.errors.UndefinedTable:
        return set()
    except psycopg.errors.InvalidSchemaName:
        return set()


def reset() -> None:
    """Drop all project schemas. Destructive; dev only."""
    with db.connect() as conn:
        conn.execute("DROP SCHEMA IF EXISTS app CASCADE")
        conn.execute("DROP SCHEMA IF EXISTS workflow CASCADE")
        conn.execute("DROP SCHEMA IF EXISTS ops CASCADE")
        conn.execute("DROP SCHEMA IF EXISTS meta CASCADE")
        conn.execute("DROP SCHEMA IF EXISTS warehouse CASCADE")
    print("  dropped schemas: warehouse, meta, ops, workflow, app")


def apply_pending() -> int:
    applied = _applied()
    count = 0
    for version, path in _available():
        if version in applied:
            continue
        sql = path.read_text()
        # autocommit=False -> the whole file is one transaction, so a
        # failure halfway leaves no partial schema behind.
        with psycopg.connect(db.dsn(), autocommit=False) as conn:
            try:
                conn.execute(sql)
                conn.commit()
            except Exception as exc:
                conn.rollback()
                raise RuntimeError(f"migration {version} failed: {exc}") from exc
        print(f"  applied {version}")
        count += 1
    if count == 0:
        print("  nothing to apply")
    return count


def status() -> None:
    applied = _applied()
    for version, _ in _available():
        mark = "x" if version in applied else " "
        print(f"  [{mark}] {version}")


def main() -> None:
    ap = argparse.ArgumentParser(description="Run SQL migrations")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--reset", action="store_true",
                    help="drop all schemas first (destructive)")
    args = ap.parse_args()

    if args.status:
        status()
        return
    if args.reset:
        reset()
    apply_pending()


if __name__ == "__main__":
    main()
