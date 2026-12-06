#!/usr/bin/env bash
#
# Make the certificates of the distributed deployment: a test CA, one
# certificate per role, and the realm host's certificate for the proxy
# (ADR-019 Decisions 8 and 9, #543).
#
# FOR A TEST DEPLOYMENT. In production, issue the role certificates from your
# own internal CA, a service mesh or a SPIFFE agent, and the realm host's from
# a public CA: the server reads them as files either way.
#
# Usage: scripts/make-certs.sh [output directory, default ./certs]
#
# Environment (defaults in brackets):
#   QAUTH_TRUST_DOMAIN  the trust domain of the roles' SPIFFE IDs [qauth.internal]
#   QAUTH_REALM_HOST    the realm's host, the host of JWT_ISSUER [auth.example.com]
#   QAUTH_CERT_DAYS     how long every certificate is valid [30]
#
# It writes:
#   internal-ca.crt     the CA of the internal listener, which every role trusts
#                       (INTERNAL_TLS_CA_PATH), and nothing else
#   signer.{crt,key}    spiffe://<domain>/signer, and DNS:signer
#   web.{crt,key}       spiffe://<domain>/web, shared by the web nodes
#   api.{crt,key}       spiffe://<domain>/api, shared by the api nodes
#   scraper.{crt,key}   spiffe://<domain>/scraper, a metrics scraper's client
#                       certificate (INTERNAL_PEER_ROLES maps it to metrics)
#   public-ca.crt       a stand-in for the public CA of the realm host
#   realm.{crt,key}     the realm host's certificate, which the proxy serves
#
# Each role is known by the URI SAN of its certificate: the signer maps it to
# the role it calls as (INTERNAL_PEER_ROLES), and every caller pins the
# signer's (SIGNER_SAN). The CAs' private keys are deleted once the
# certificates are issued, so nothing else can be issued under them; run the
# script again into an empty directory for a new set.
#
# Keys are written 0600, for the user that runs the script. The auth-server
# image runs as uid 1001: run the script as that user, or give the key files
# to it (`sudo chown 1001 certs/*.key`) before you start the deployment.

set -euo pipefail

out="${1:-./certs}"
domain="${QAUTH_TRUST_DOMAIN:-qauth.internal}"
realm_host="${QAUTH_REALM_HOST:-auth.example.com}"
days="${QAUTH_CERT_DAYS:-30}"

command -v openssl >/dev/null || {
  echo "make-certs: openssl is required" >&2
  exit 1
}
if [ -e "$out/internal-ca.crt" ]; then
  echo "make-certs: $out already holds certificates; remove it to make a new set" >&2
  exit 1
fi
mkdir -p "$out"
umask 077
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# A P-256 key: every TLS stack the roles and a scraper run accepts it.
new_key() {
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1"
}

# new_ca <name> <common name>
new_ca() {
  new_key "$work/$1.key"
  openssl req -x509 -new -key "$work/$1.key" -out "$out/$1.crt" -days "$days" -sha256 \
    -subj "/CN=$2" \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign'
}

# issue <ca> <name> <extended key usage> <subjectAltName>
issue() {
  local ca="$1" name="$2" usage="$3" san="$4"
  new_key "$out/$name.key"
  openssl req -new -key "$out/$name.key" -out "$work/$name.csr" -subj "/CN=$name"
  printf '%s\n' \
    'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature' \
    "extendedKeyUsage=$usage" \
    "subjectAltName=$san" >"$work/$name.ext"
  openssl x509 -req -in "$work/$name.csr" -out "$out/$name.crt" -days "$days" -sha256 \
    -CA "$out/$ca.crt" -CAkey "$work/$ca.key" -set_serial "0x$(openssl rand -hex 16)" \
    -extfile "$work/$name.ext"
}

new_ca internal-ca 'QAuth internal test CA'
# The signer serves the internal listener and is never a client of it.
issue internal-ca signer serverAuth "URI:spiffe://$domain/signer,DNS:signer"
# The web and api nodes call the signer and serve their own metrics.
issue internal-ca web 'serverAuth,clientAuth' "URI:spiffe://$domain/web"
issue internal-ca api 'serverAuth,clientAuth' "URI:spiffe://$domain/api"
issue internal-ca scraper clientAuth "URI:spiffe://$domain/scraper"

new_ca public-ca 'QAuth test public CA'
issue public-ca realm serverAuth "DNS:$realm_host"

chmod 0644 "$out"/*.crt
echo "make-certs: wrote the certificates for spiffe://$domain and $realm_host to $out" >&2
