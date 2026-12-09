#!/usr/bin/env bash
# Start / stop a local Postgres for development.
#
# On your own machine you will use docker-compose instead (see
# docker-compose.yml). This script exists because the dev sandbox has
# Postgres binaries but no Docker daemon, and the server needs to run
# as an unprivileged user.
set -euo pipefail

PGBIN=/usr/lib/postgresql/16/bin
PGDATA=${PGDATA:-/var/lib/pgdata}
PGPORT=${PGPORT:-5433}
SOCKET_DIR=${SOCKET_DIR:-/tmp}
LOGFILE=${LOGFILE:-/tmp/pg.log}

cmd=${1:-start}

case "$cmd" in
  init)
    mkdir -p "$PGDATA"
    chown postgres:postgres "$PGDATA"
    su postgres -c "$PGBIN/initdb -D $PGDATA -U postgres --auth=trust"
    ;;
  start)
    if su postgres -c "$PGBIN/pg_ctl -D $PGDATA status" >/dev/null 2>&1; then
      echo "postgres already running on port $PGPORT"
    else
      su postgres -c "$PGBIN/pg_ctl -D $PGDATA -l $LOGFILE \
        -o '-p $PGPORT -k $SOCKET_DIR' start"
    fi
    for _ in $(seq 1 20); do
      if psql -h "$SOCKET_DIR" -p "$PGPORT" -U postgres -c 'select 1' >/dev/null 2>&1; then
        echo "postgres ready: host=$SOCKET_DIR port=$PGPORT"
        exit 0
      fi
      sleep 0.3
    done
    echo "postgres did not become ready; see $LOGFILE" >&2
    tail -20 "$LOGFILE" >&2 || true
    exit 1
    ;;
  stop)
    su postgres -c "$PGBIN/pg_ctl -D $PGDATA stop -m fast" || true
    ;;
  status)
    su postgres -c "$PGBIN/pg_ctl -D $PGDATA status" || true
    ;;
  *)
    echo "usage: $0 {init|start|stop|status}" >&2
    exit 2
    ;;
esac
