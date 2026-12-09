#!/usr/bin/env bash
# Ensure a development Postgres is running, and export connection vars.
#
#   source scripts/devdb.sh
#   python -m warehouse.migrate && python -m warehouse.seed
#
# Picks whichever Postgres is available, in order:
#   1. PGHOST already set and reachable  -> use it (docker-compose, cloud)
#   2. system Postgres under /usr/lib/postgresql/*/bin
#   3. the `pgserver` pip package, which ships its own binaries
#
# Why option 3 exists: some sandboxes have no sudo and no Docker daemon,
# so there is no way to install a database the normal way. `pip install
# pgserver` ships a self-contained PostgreSQL build that needs neither.
#
# On a normal workstation you will use docker-compose instead and never
# touch this script.

# Not 'set -e': this file is sourced, and killing the caller's shell on
# a failed probe would be rude.
set -uo pipefail

_pg_data="${PGDATA_DEV:-$HOME/pgdata-pipeline-ops}"
_pg_sock="${PGSOCK_DEV:-$HOME/pgsock}"
_pg_port="${PGPORT:-5432}"

_find_pgbin() {
    for d in /usr/lib/postgresql/*/bin; do
        [ -x "$d/pg_ctl" ] && { echo "$d"; return 0; }
    done
    local site
    site=$(python3 -c "import pgserver,os;print(os.path.dirname(pgserver.__file__))" 2>/dev/null)
    if [ -n "${site:-}" ] && [ -x "$site/pginstall/bin/pg_ctl" ]; then
        echo "$site/pginstall/bin"; return 0
    fi
    return 1
}

PGBIN=$(_find_pgbin) || {
    echo "devdb: no postgres binaries found." >&2
    echo "       install one with:  pip install --user pgserver" >&2
    return 1 2>/dev/null || exit 1
}

mkdir -p "$_pg_sock"

# initdb is only needed once; the cluster persists on disk even when the
# server process does not survive between shell invocations.
if [ ! -f "$_pg_data/PG_VERSION" ]; then
    "$PGBIN/initdb" -D "$_pg_data" -U postgres --auth=trust >/dev/null 2>&1 \
        || { echo "devdb: initdb failed" >&2; return 1 2>/dev/null || exit 1; }
fi

# listen_addresses='' keeps this socket-only: a dev database should not
# be reachable over the network, even on a sandbox.
if ! "$PGBIN/pg_ctl" -D "$_pg_data" status >/dev/null 2>&1; then
    "$PGBIN/pg_ctl" -D "$_pg_data" -l "$HOME/pg.log" \
        -o "-p $_pg_port -k $_pg_sock -c listen_addresses=''" \
        start >/dev/null 2>&1
fi

export PGHOST="$_pg_sock"
export PGPORT="$_pg_port"
export PGUSER=postgres
export PGDATABASE=postgres
export PATH="$PGBIN:$PATH"

# Wait for readiness rather than sleeping a fixed amount: start-up time
# varies, and a fixed sleep is either too slow or flaky.
for _ in $(seq 1 30); do
    if psql -h "$PGHOST" -p "$PGPORT" -U postgres -c 'select 1' >/dev/null 2>&1; then
        echo "devdb ready: host=$PGHOST port=$PGPORT"
        return 0 2>/dev/null || exit 0
    fi
    sleep 0.3
done

echo "devdb: server did not become ready; see $HOME/pg.log" >&2
return 1 2>/dev/null || exit 1
