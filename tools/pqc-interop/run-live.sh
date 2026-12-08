#!/usr/bin/env bash
# Runs the independent ML-DSA-65 verifier (the Go program in this directory)
# against an auth-server container with hybrid signing on, for one of the two
# ML-DSA-65 backends the image can sign with:
#
#   native      the image as it is built: its native binding signs, and the
#               boot log has to say so, with the binding's checksum verified.
#   typescript  the binding removed before the boot, as on a host that has
#               none. Without ML_DSA_BACKEND the server must refuse to start
#               (#1197); with ML_DSA_BACKEND=typescript, @noble/post-quantum
#               signs.
#
# After the verifier ran, the server's metrics must count the signatures under
# the backend of the leg, and none under the other: the hybrid tokens the
# verifier got were signed by that backend.
#
# Usage: run-live.sh <native|typescript>
#
# The environment names everything else:
#   SERVER_IMAGE          the auth-server image
#   DATABASE_URL          a migrated database, reachable from a container on
#                         the host's network, holding the realm and the client
#                         of clients.json
#   REDIS_URL             a Redis, reachable the same way
#   QAUTH_PORT            the port to serve on; the issuer is
#                         http://localhost:$QAUTH_PORT
#   INTERNAL_PORT         optional, the internal listener's loopback port, where
#                         the metrics are read (3443 when unset)
#   PQC_INTEROP_KEYS      a directory with the run's material: ed25519.pem and
#                         ed25519.pub.pem (the realm's Ed25519 pair), mldsa-seed
#                         (its ML-DSA-65 seed, base64url), kek, session-secret
#                         and client-secret
#   PQC_INTEROP_VERIFIER  the verifier, built from this directory
#
# Both backends boot with the same keys, so they publish the same JWKS and
# the verifier checks each against the same keys. Secrets reach the container
# by variable name, never on its command line.
set -euo pipefail

fail() {
  if [ -n "${CI:-}" ]; then
    echo "::error::$*"
  else
    echo "error: $*" >&2
  fi
  exit 1
}

backend="${1:-}"
case "$backend" in
  native | typescript) ;;
  *)
    echo "usage: $0 <native|typescript>" >&2
    exit 2
    ;;
esac

: "${SERVER_IMAGE:?}" "${DATABASE_URL:?}" "${REDIS_URL:?}" "${QAUTH_PORT:?}"
: "${PQC_INTEROP_KEYS:?}" "${PQC_INTEROP_VERIFIER:?}"

issuer="http://localhost:${QAUTH_PORT}"
internal_port="${INTERNAL_PORT:-3443}"
container="pqc-interop-${backend}"
refused_container="pqc-interop-${backend}-refused"

# The server imports this Ed25519 + ML-DSA-65 pair as the default realm's
# token keys and keeps it, since a variable holds it (#1195). The mode names
# ML-DSA-65 and no hash-based set: under the default mode the boot would give
# the pair an SLH-DSA key, and its tokens would be v1-rc.1, which this
# verifier does not read.
JWT_PRIVATE_KEY="$(cat "$PQC_INTEROP_KEYS/ed25519.pem")"
JWT_PUBLIC_KEY="$(cat "$PQC_INTEROP_KEYS/ed25519.pub.pem")"
JWT_MLDSA_PRIVATE_KEY="$(cat "$PQC_INTEROP_KEYS/mldsa-seed")"
KEK="$(cat "$PQC_INTEROP_KEYS/kek")"
SESSION_COOKIE_SECRET="$(cat "$PQC_INTEROP_KEYS/session-secret")"
export DATABASE_URL REDIS_URL JWT_PRIVATE_KEY JWT_PUBLIC_KEY JWT_MLDSA_PRIVATE_KEY KEK SESSION_COOKIE_SECRET

# The image's entrypoint runs `tsx src/main.ts`. The typescript leg deletes
# the binding and its checksum sidecar first: a host without a binding keeps
# the TypeScript backend.
if [ "$backend" = typescript ]; then
  boot=(--entrypoint /bin/sh "$SERVER_IMAGE" -c
    'find /app/node_modules -path "*/@qauth-labs/crypto-native/qauth-crypto-native.*" -type f -delete && exec tsx src/main.ts')
else
  boot=("$SERVER_IMAGE")
fi

cleanup() {
  docker rm -f "$container" "$refused_container" >/dev/null 2>&1 || true
}
trap cleanup EXIT

server_env=(
  -e NODE_ENV=production \
  -e HOST=127.0.0.1 \
  -e PORT="$QAUTH_PORT" \
  -e INTERNAL_PORT="$internal_port" \
  -e LOG_LEVEL=info \
  -e DATABASE_URL \
  -e REDIS_URL \
  -e JWT_ISSUER="$issuer" \
  -e JWT_PRIVATE_KEY \
  -e JWT_PUBLIC_KEY \
  -e JWT_MLDSA_PRIVATE_KEY \
  -e KEK \
  -e SESSION_COOKIE_SECRET \
  -e SESSION_COOKIE_SECURE=false \
  -e EMAIL_PROVIDER=mock \
  -e EMAIL_FROM_ADDRESS='noreply@qauth.dev' \
  -e EMAIL_BASE_URL="$issuer" \
  -e HYBRID_SIGNING_ENABLED=true \
  -e SIGNING_ALGORITHM_MODE='ecdsa-p384+ml-dsa-65'
)

# Without the binding, a hybrid deployment's signer refuses to start unless
# ML_DSA_BACKEND names the TypeScript backend (#1197): it stops before it
# reaches the database, naming the setting.
if [ "$backend" = typescript ]; then
  docker run -d --name "$refused_container" --network host "${server_env[@]}" "${boot[@]}" >/dev/null
  stopped=''
  for _ in $(seq 1 60); do
    if [ "$(docker inspect -f '{{.State.Running}}' "$refused_container")" != true ]; then
      stopped=yes
      break
    fi
    sleep 2
  done
  refused_log="$(docker logs "$refused_container" 2>&1)"
  if [ -z "$stopped" ]; then
    printf '%s\n' "$refused_log" | tail -n 60
    fail "without the binding and without ML_DSA_BACKEND, the hybrid server did not refuse to start"
  fi
  if [ "$(docker inspect -f '{{.State.ExitCode}}' "$refused_container")" = 0 ]; then
    fail "without the binding and without ML_DSA_BACKEND, the hybrid server exited 0"
  fi
  if ! printf '%s\n' "$refused_log" | grep -F '"type":"MlDsaBackendBootError"' |
    grep -qF 'set ML_DSA_BACKEND=typescript'; then
    printf '%s\n' "$refused_log" | tail -n 60
    fail "the refusal does not name MlDsaBackendBootError and ML_DSA_BACKEND=typescript"
  fi
  docker rm -f "$refused_container" >/dev/null
  echo "without the binding and without ML_DSA_BACKEND, the hybrid server refused to start"
  server_env+=(-e ML_DSA_BACKEND=typescript)
fi

docker run -d --name "$container" --network host "${server_env[@]}" "${boot[@]}" >/dev/null

show_log() {
  echo "--- the last lines of the ${backend} server's log ---"
  docker logs "$container" 2>&1 | tail -n 60
}

healthy=''
for _ in $(seq 1 60); do
  if [ "$(docker inspect -f '{{.State.Running}}' "$container")" != true ]; then
    show_log
    fail "the ${backend} server stopped before it was healthy"
  fi
  body="$(curl -fsS --max-time 5 "http://127.0.0.1:${QAUTH_PORT}/health" 2>/dev/null || true)"
  case "$body" in
    *'"status":"ok"'*)
      healthy=yes
      break
      ;;
  esac
  sleep 2
done
if [ -z "$healthy" ]; then
  show_log
  fail "the ${backend} server did not report healthy"
fi

# pino writes one JSON object a line; the boot names the backend that signs.
line="$(docker logs "$container" 2>&1 | grep -F "\"msg\":\"ML-DSA-65 backend: ${backend}\"")" || line=''
if [ -z "$line" ]; then
  docker logs "$container" 2>&1 | grep -F 'ML-DSA-65 backend' || true
  fail "the boot log does not name the ${backend} ML-DSA-65 backend"
fi
if [ "$backend" = native ]; then
  case "$line" in
    *'"integrity":"verified"'*) ;;
    *) fail "the native ML-DSA-65 binding loaded without a verified checksum" ;;
  esac
fi
echo "server up with the ${backend} ML-DSA-65 backend"

if ! "$PQC_INTEROP_VERIFIER" live \
  -issuer "$issuer" \
  -client-id pqc-interop \
  -client-secret-file "$PQC_INTEROP_KEYS/client-secret" \
  -ed25519-key "$PQC_INTEROP_KEYS/ed25519.pem"; then
  show_log
  fail "the independent verifier failed against the ${backend} backend"
fi

# The process's own count of the ML-DSA-65 signatures each backend made
# (qauth_ml_dsa_signatures_total, #1197), from the metrics the single process
# serves in plain HTTP on its loopback internal listener (#500).
metrics="$(curl -fsS --max-time 5 "http://127.0.0.1:${internal_port}/internal/metrics")" ||
  fail "could not read the ${backend} server's metrics on port ${internal_port}"
signatures_by() {
  printf '%s\n' "$metrics" |
    awk -v series="qauth_ml_dsa_signatures_total{backend=\"$1\"," 'index($1, series) == 1 { print $2 }'
}
other=native
if [ "$backend" = native ]; then other=typescript; fi
signed="$(signatures_by "$backend")"
signed_by_other="$(signatures_by "$other")"
case "$signed" in
  '' | 0 | *[!0-9]*)
    printf '%s\n' "$metrics" | grep -F 'qauth_ml_dsa_' || true
    fail "the metrics count no ML-DSA-65 signature by the ${backend} backend"
    ;;
esac
if [ "$signed_by_other" != 0 ]; then
  printf '%s\n' "$metrics" | grep -F 'qauth_ml_dsa_' || true
  fail "the metrics count ML-DSA-65 signatures by the ${other} backend on the ${backend} leg"
fi
info="qauth_ml_dsa_backend_info{backend=\"${backend}\","
if ! printf '%s\n' "$metrics" | awk -v series="$info" \
  'index($1, series) == 1 && $1 ~ /signs="true"/ && $2 == 1 { found = 1 } END { exit !found }'; then
  printf '%s\n' "$metrics" | grep -F 'qauth_ml_dsa_' || true
  fail "the metrics do not name the ${backend} backend as the one this process signs with"
fi
echo "the ${backend} backend made the server's ${signed} ML-DSA-65 signatures"
