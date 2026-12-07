#!/bin/sh
#
# Create one Postgres login user per service role (ADR-019 Decision 9, #498),
# or set the password of one that exists. QAuth itself creates no user: the
# migration runner, or `pnpm nx run infra-db:db:grants`, then gives each user
# exactly the grants of its role (operate/topology#one-user-per-role).
#
# Usage, with psql's own variables naming the owner of the tables:
#
#   PGHOST=… PGUSER=qauth PGPASSWORD=… PGDATABASE=qauth \
#   QAUTH_DB_WEB_PASSWORD=… QAUTH_DB_API_PASSWORD=… QAUTH_DB_ADMIN_PASSWORD=… \
#   QAUTH_DB_SIGNER_PASSWORD=… QAUTH_DB_DELIVERY_PASSWORD=… \
#     scripts/create-db-users.sh [--grant]
#
# The Compose file runs it in the Postgres image before the migration runner,
# which grants the users after its migrations. From a checkout, `--grant`
# runs the same grants once the users exist: it needs pnpm and the
# repository, and the migrations applied.
#
# The users are qauth_web, qauth_api, qauth_admin, qauth_signer and
# qauth_delivery. The migration runner wants all five named, so all five are
# made, even where a role does not run yet. Each is a plain login role: no
# superuser, no CREATEDB, no CREATEROLE, no REPLICATION, no BYPASSRLS, which
# the grants refuse. The passwords are read by psql from the environment, so
# none appears on a command line.

set -eu

for role in WEB API ADMIN SIGNER DELIVERY; do
  eval "password=\${QAUTH_DB_${role}_PASSWORD:-}"
  if [ -z "$password" ]; then
    echo "create-db-users: QAUTH_DB_${role}_PASSWORD is not set" >&2
    exit 2
  fi
done

psql -v ON_ERROR_STOP=1 --no-psqlrc --quiet <<'SQL'
\getenv web_password QAUTH_DB_WEB_PASSWORD
\getenv api_password QAUTH_DB_API_PASSWORD
\getenv admin_password QAUTH_DB_ADMIN_PASSWORD
\getenv signer_password QAUTH_DB_SIGNER_PASSWORD
\getenv delivery_password QAUTH_DB_DELIVERY_PASSWORD

CREATE TEMPORARY TABLE qauth_role_users (name text PRIMARY KEY, password text NOT NULL);
INSERT INTO qauth_role_users VALUES
  ('qauth_web', :'web_password'),
  ('qauth_api', :'api_password'),
  ('qauth_admin', :'admin_password'),
  ('qauth_signer', :'signer_password'),
  ('qauth_delivery', :'delivery_password');

-- A user that is missing is created; one that exists keeps its name and gets
-- the password and the plain attributes again.
SELECT format('CREATE ROLE %I LOGIN', name)
  FROM qauth_role_users
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = name)
\gexec
SELECT format(
         'ALTER ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
         name, password)
  FROM qauth_role_users
\gexec
SQL

echo "create-db-users: qauth_web, qauth_api, qauth_admin, qauth_signer and qauth_delivery are ready" >&2

if [ "${1:-}" = "--grant" ]; then
  # The grants, from a checkout: DATABASE_URL is the owner's, from the psql
  # variables above, and the DB_USER_* variables name the users.
  repo="$(cd "$(dirname "$0")/../../../.." && pwd)"
  owner_url="postgresql://${PGUSER}:${PGPASSWORD}@${PGHOST:-localhost}:${PGPORT:-5432}/${PGDATABASE}"
  DATABASE_URL="$owner_url" \
    DB_USER_WEB=qauth_web DB_USER_API=qauth_api DB_USER_ADMIN=qauth_admin \
    DB_USER_SIGNER=qauth_signer DB_USER_DELIVERY=qauth_delivery \
    pnpm --dir "$repo" exec nx run infra-db:db:grants
fi
