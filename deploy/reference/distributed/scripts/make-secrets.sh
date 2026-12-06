#!/usr/bin/env bash
#
# Make the secrets of the distributed deployment (#543): the KEK, which only
# the signer receives, and one database password per user.
#
# Usage: scripts/make-secrets.sh [directory, default .]
#
# It writes, and never overwrites:
#   <directory>/secrets/kek   the KEK, base64 of 32 random bytes; the Compose
#                             file mounts it into the signer alone
#   <directory>/.env          QAUTH_DB_OWNER_PASSWORD and the five role users'
#                             passwords, which Compose reads from .env
#
# Both are written 0600, for the user that runs the script. The auth-server
# image runs as uid 1001: run the script as that user, or give
# secrets/kek to it (`sudo chown 1001 secrets/kek`) before you start the
# deployment. Keep the KEK as you keep a root key: whoever holds it and a copy
# of the database holds every private key (operate/keys).

set -euo pipefail

dir="${1:-.}"
command -v openssl >/dev/null || {
  echo "make-secrets: openssl is required" >&2
  exit 1
}
if [ -e "$dir/secrets/kek" ] || [ -e "$dir/.env" ]; then
  echo "make-secrets: $dir/secrets/kek or $dir/.env exists already; it is never overwritten" >&2
  exit 1
fi

umask 077
mkdir -p "$dir/secrets"
openssl rand -base64 32 >"$dir/secrets/kek"

# Hex passwords: they sit in the roles' DATABASE_URL and need no escaping.
password() { openssl rand -hex 24; }
{
  echo '# The database passwords of the distributed deployment (scripts/make-secrets.sh).'
  echo "QAUTH_DB_OWNER_PASSWORD=$(password)"
  for role in WEB API ADMIN SIGNER DELIVERY; do
    echo "QAUTH_DB_${role}_PASSWORD=$(password)"
  done
} >"$dir/.env"

echo "make-secrets: wrote $dir/secrets/kek and $dir/.env" >&2
