#!/usr/bin/env bash
#
# An auth server with the Authority Tree on (#1728): the second server of the
# `wire-suite` CI job, which the wire suite's `authority-tree` project runs
# against. The first server of that job has every switch at its default and
# proves what such a deployment hides.
#
# It starts the image the job built, on a port, a database and a Redis database
# of its own, so nothing the two servers store meets. The Postgres, the Redis
# and the mail sink are the ones that run already.
#
# Usage:
#   scripts/authority-tree-server/server.sh start [docker run options]
#   scripts/authority-tree-server/server.sh env
#   scripts/authority-tree-server/server.sh logs
#   scripts/authority-tree-server/server.sh stop
#
# Commands:
#   start   create and migrate the database, make the clients' keys, seed the
#           clients of apps/wire-suite/seed/authority-tree.json, start the
#           server and wait until it is ready. What follows `start` goes to
#           `docker run` after the options below, so a caller adds a setting or
#           changes one, e.g. `start -e AGENT_TREE_MAX_LIVE_NODES=3`
#   env     print what the wire suite needs to find the server, a NAME=value a
#           line: append it to $GITHUB_ENV, or `export $(… env)`
#   logs    print the server's log
#   stop    remove the server's container; the database stays
#
# Environment (defaults in brackets):
#   SERVER_IMAGE               the auth-server image (required by `start`)
#   MIGRATION_IMAGE            the migration-runner image (required by `start`)
#   DATABASE_URL               a Postgres database whose role may create another:
#                              it is only asked to (required by `start`)
#   REDIS_URL                  the Redis server, without a database
#                              [redis://localhost:6379]
#   SMTP_HOST, SMTP_PORT       the mail sink [localhost, 1025]
#   AUTHORITY_TREE_PORT        the server's port on localhost [3001]
#   AUTHORITY_TREE_INTERNAL_PORT
#                              the port of its internal listener, where its metrics
#                              are; on the host's network the other server has the
#                              default one already [3444]
#   AUTHORITY_TREE_DATABASE    the database it creates [qauth_authority_tree]
#   AUTHORITY_TREE_REDIS_DB    its Redis database [1]
#   AUTHORITY_TREE_CONTAINER   the container's name [qauth-authority-tree]
#   AUTHORITY_TREE_WORK_DIR    the keys and secrets [tmp/authority-tree-server]
#
# Secrets reach the containers by variable NAME (`-e KEK`), so no `docker` command
# carries one. They stay in the work directory, which a second `start` reads: the
# database holds signing keys that only the same KEK opens. The clients' keys
# are new at each start.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PORT="${AUTHORITY_TREE_PORT:-3001}"
INTERNAL_PORT="${AUTHORITY_TREE_INTERNAL_PORT:-3444}"
DATABASE="${AUTHORITY_TREE_DATABASE:-qauth_authority_tree}"
REDIS_DB="${AUTHORITY_TREE_REDIS_DB:-1}"
CONTAINER="${AUTHORITY_TREE_CONTAINER:-qauth-authority-tree}"
WORK_DIR="${AUTHORITY_TREE_WORK_DIR:-$REPO_ROOT/tmp/authority-tree-server}"
REDIS_SERVER="${REDIS_URL:-redis://localhost:6379}"
BASE_URL="http://localhost:$PORT"
KEYS_FILE="$WORK_DIR/client-keys.json"

fail() {
  # An error annotation in CI, a plain line elsewhere.
  if [ -n "${CI:-}" ]; then
    printf '::error::%s\n' "$*" >&2
  else
    printf 'authority-tree-server: %s\n' "$*" >&2
  fi
  exit 1
}

# The server's own secrets, made once for the database they are used with.
load_secrets() {
  if [ ! -f "$WORK_DIR/kek" ]; then
    openssl rand -base64 32 >"$WORK_DIR/kek"
    openssl rand -base64 48 >"$WORK_DIR/session-cookie-secret"
  fi
  KEK="$(cat "$WORK_DIR/kek")"
  SESSION_COOKIE_SECRET="$(cat "$WORK_DIR/session-cookie-secret")"
  export KEK SESSION_COOKIE_SECRET
}

# The server must not share what Redis holds with another: the used assertions and
# proofs, the revoked tokens, the counts of an address. A URL with a database in
# it, such as the one of .env.example, would give it database 0 and no error.
check_redis() {
  [[ "$REDIS_SERVER" =~ ^rediss?://[^/?#]+/?$ ]] \
    || fail "REDIS_URL must name a server and no database (redis://host:port): AUTHORITY_TREE_REDIS_DB is the database."
  [[ "$REDIS_DB" =~ ^[0-9]+$ ]] || fail "AUTHORITY_TREE_REDIS_DB must be a number: $REDIS_DB"
}

create_database() {
  # It is put in SQL and in a URL as it is.
  [[ "$DATABASE" =~ ^[a-z_][a-z0-9_]*$ ]] \
    || fail "AUTHORITY_TREE_DATABASE must be a lower-case name: $DATABASE"
  # The same server and role, another database. A query stays at the end.
  local query=''
  case "$DATABASE_URL" in *\?*) query="?${DATABASE_URL#*\?}" ;; esac
  local server="${DATABASE_URL%%\?*}"
  TREE_DATABASE_URL="${server%/*}/$DATABASE$query"
  [ "$TREE_DATABASE_URL" != "$DATABASE_URL" ] \
    || fail "DATABASE_URL names $DATABASE itself: the server needs a database of its own."
  local found
  found="$(psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -tAc \
    "SELECT 1 FROM pg_database WHERE datname = '$DATABASE'")"
  [ "$found" = 1 ] \
    || psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qc "CREATE DATABASE $DATABASE"
}

# The realm first, since the seed command provisions clients into an existing
# one only. `--sync` gives a client of an earlier start its new key. No client
# here has a secret, so nothing the command prints is one.
seed_clients() {
  psql "$TREE_DATABASE_URL" -v ON_ERROR_STOP=1 -qc \
    "INSERT INTO realms (name) VALUES ('master') ON CONFLICT (name) DO NOTHING"
  node "$REPO_ROOT/scripts/authority-tree-server/keys.mjs" \
    "$REPO_ROOT/apps/wire-suite/seed/authority-tree.json" \
    "$WORK_DIR/seed.json" "$KEYS_FILE"
  (cd "$REPO_ROOT" && DATABASE_URL="$TREE_DATABASE_URL" \
    AUTHORITY_TREE_ENABLED=true DPOP_ENABLED=true \
    pnpm --dir apps/auth-server exec tsx src/seed-oauth-clients.ts \
    --sync --manifest="$WORK_DIR/seed.json")
}

wait_until_ready() {
  for _ in $(seq 1 90); do
    [ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER")" = true ] \
      || fail "The server with the Authority Tree on stopped before it was ready."
    case "$(curl -fsS --max-time 5 "$BASE_URL/ready" 2>/dev/null || true)" in
      *'"status":"ok"'*) return 0 ;;
    esac
    sleep 2
  done
  fail "The server with the Authority Tree on was not ready in time."
}

start() {
  : "${SERVER_IMAGE:?names the auth-server image}"
  : "${MIGRATION_IMAGE:?names the migration-runner image}"
  : "${DATABASE_URL:?names a Postgres database}"
  check_redis
  umask 077
  mkdir -p "$WORK_DIR"
  load_secrets
  create_database
  (
    export DATABASE_URL="$TREE_DATABASE_URL"
    docker run --rm --network host -e DATABASE_URL "$MIGRATION_IMAGE"
  )
  seed_clients

  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  # The settings of the job's first server, and beside them the switch with the
  # DPoP it needs. It listens on this machine alone: sign-up is open and the
  # limits are raised. Every request of the suite comes from one address, and most of
  # its token requests are refused on purpose, which the server counts for the
  # address at 30 a minute: TOKEN_RATE_LIMIT is raised above all a run sends, so
  # that no test waits. It raises the 600 a minute of the other requests too.
  (
    export DATABASE_URL="$TREE_DATABASE_URL" REDIS_URL="${REDIS_SERVER%/}/$REDIS_DB"
    docker run -d \
      --name "$CONTAINER" \
      --network host \
      -e NODE_ENV=production \
      -e HOST=127.0.0.1 \
      -e PORT="$PORT" \
      -e INTERNAL_PORT="$INTERNAL_PORT" \
      -e LOG_LEVEL=info \
      -e DATABASE_URL \
      -e REDIS_URL \
      -e JWT_ISSUER="$BASE_URL" \
      -e KEK \
      -e SESSION_COOKIE_SECRET \
      -e SESSION_COOKIE_SECURE=false \
      -e EMAIL_PROVIDER=smtp \
      -e SMTP_HOST="${SMTP_HOST:-localhost}" \
      -e SMTP_PORT="${SMTP_PORT:-1025}" \
      -e SMTP_SECURE=false \
      -e SMTP_USER=wire-suite \
      -e SMTP_PASSWORD=wire-suite \
      -e SMTP_ALLOW_PLAINTEXT=true \
      -e SMTP_ALLOWED_HOSTS="${SMTP_HOST:-localhost}" \
      -e EMAIL_FROM_ADDRESS=noreply@qauth.dev \
      -e EMAIL_BASE_URL="$BASE_URL" \
      -e ALLOW_SIGN_UP=true \
      -e RATE_LIMIT_MAX=10000 \
      -e REGISTRATION_RATE_LIMIT=100 \
      -e LOGIN_RATE_LIMIT=1000 \
      -e TOKEN_RATE_LIMIT=10000 \
      -e AUTHORIZE_RATE_LIMIT=10000 \
      -e INTROSPECT_RATE_LIMIT=1000 \
      -e DPOP_ENABLED=true \
      -e AUTHORITY_TREE_ENABLED=true \
      "$@" \
      "$SERVER_IMAGE" >/dev/null
  )
  wait_until_ready
  printf 'The server with the Authority Tree on is ready at %s.\n' "$BASE_URL" >&2
}

command="${1:-}"
[ $# -gt 0 ] && shift
case "$command" in
  start) start "$@" ;;
  env)
    printf 'QAUTH_WIRE_AUTHORITY_TREE_BASE_URL=%s\n' "$BASE_URL"
    printf 'QAUTH_WIRE_AUTHORITY_TREE_KEYS_FILE=%s\n' "$KEYS_FILE"
    ;;
  logs) docker logs "$CONTAINER" ;;
  stop) docker rm -f "$CONTAINER" >/dev/null ;;
  *)
    sed -n '2,/^set -euo pipefail/p' "${BASH_SOURCE[0]}" | sed -e '/^set -euo/d' -e 's/^# \{0,1\}//' >&2
    exit 2
    ;;
esac
