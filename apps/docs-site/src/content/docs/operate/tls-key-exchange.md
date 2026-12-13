---
title: TLS Key Exchange
description: How QAuth runs the hybrid post-quantum key exchange X25519MLKEM768 on every TLS connection it makes or accepts, how to configure the TLS terminator in front of it, and how to check the result from outside.
sidebar:
  order: 10
lastVerified: '2026-12-04'
---

A signature protects a token only from the day someone can forge it. A key exchange is different:
TLS traffic recorded today can be decrypted on the day its key exchange breaks ("harvest now,
decrypt later"). Only a post-quantum key exchange protects that traffic, and only if it runs when
the traffic is sent.

QAuth runs the hybrid key exchange **X25519MLKEM768** (IANA TLS group `0x11EC`) wherever it can.
It combines the classical X25519 with ML-KEM-768 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final))
and derives the session keys from both, so a connection stays protected while either half holds.
QAuth names the TLS groups of every connection itself. It does not leave them to OpenSSL's default
list, which a Node.js update, an `OPENSSL_CONF` file or a library swap could change without a word.

## What QAuth sets

| Connection                                                              | Groups QAuth offers                                    | A peer without X25519MLKEM768                                             |
| ----------------------------------------------------------------------- | ------------------------------------------------------ | ------------------------------------------------------------------------- |
| Internal listener and its client (mutual TLS)                           | `X25519MLKEM768` alone                                 | Fails the handshake, unless the [downgrade](#the-internal-listener) is on |
| Egress: webhooks, client metadata, upstream OIDC, JWKS and status lists | `X25519MLKEM768`, then `X25519`, P-256, P-384, P-521   | Connects over a classical group; counted and logged                       |
| PostgreSQL                                                              | The same list, as the process default                  | Connects; the server logs a warning                                       |
| Redis on a `rediss://` URL                                              | The same list                                          | Connects; the server logs a warning                                       |
| SMTP                                                                    | The same list                                          | Connects; the server logs a warning naming the realm                      |
| KMS and Vault key adapters                                              | The same list                                          | Connects; the key provider warns, naming its address setting              |
| Public and admin listeners                                              | None: they speak plain HTTP behind your TLS terminator | [Your terminator's configuration](#the-tls-terminator) decides            |

Any other TLS client in the process that names no groups of its own, such as the OpenTelemetry
exporter, gets the egress list too: the server sets it as Node.js's default at boot.

## At boot

The server refuses to start when the OpenSSL that Node.js links is older than 3.5, or when it does
not know X25519MLKEM768, for example because it was built without ML-KEM. The error names the
OpenSSL version and what to change. Node.js 26.10, the oldest release QAuth supports, bundles
OpenSSL 3.5.8, which the official `node` image uses. A Node.js built against an older system
OpenSSL is refused. Check yours with:

```sh
node -p process.versions.openssl
```

At start, the server logs one line, `TLS key exchange: hybrid post-quantum X25519MLKEM768`. Its
fields are the OpenSSL version (`openssl`), the internal groups (`internalGroups`), the outbound
groups (`outboundGroups`) and the process default (`defaultGroups`).

## The internal listener

Both ends of internal traffic are QAuth: the signer service and its callers, and every process's
metrics ([Service roles](/operate/service-roles/#the-internal-listener)). So the listener and the
internal client offer X25519MLKEM768 alone. A peer that offers anything else fails the handshake.
The listener logs `Refused an internal TLS connection at the handshake: the peer offers no
X25519MLKEM768 key exchange`, at most once a minute.

The usual such peer is a metrics scraper whose TLS library predates ML-KEM: Go before 1.24, or
OpenSSL before 3.5. Go 1.24 and later offer X25519MLKEM768 by default
([Go 1.24 release notes](https://go.dev/doc/go1.24)). Upgrade the scraper.
Until you can, set `INTERNAL_TLS_ALLOW_X25519_DOWNGRADE=true` on every node. The listener then also
accepts X25519 from a peer that offers nothing else. A peer that can do the hybrid group still gets
it, even when its first key share is X25519. The server warns at boot while the downgrade is on.
Traffic over X25519 can be decrypted once X25519 is broken, so turn the downgrade off again when
the scraper is upgraded.

## Egress

The egress client offers X25519MLKEM768 first on every outbound call. A server without it still
answers, over X25519 or a NIST curve. Each connection is counted in
`qauth_egress_tls_key_exchanges_total`, by the call's `purpose` and the `group` its handshake
negotiated, and `post_quantum` is `true` for X25519MLKEM768 only
([Observability](/operate/observability/#metrics-get-internalmetrics)). A classical server is also logged at `info`,
once an hour for each purpose and host: `egress TLS key exchange is classical only: the server
offers no X25519MLKEM768`. The line holds the host, never the URL, its path or its query.

To see which remote servers are still classical:

```promql
sum by (purpose, group) (rate(qauth_egress_tls_key_exchanges_total{post_quantum="false"}[1h]))
```

## The TLS terminator

The public listener and the admin listener speak plain HTTP behind the TLS terminator you run in
front of them ([Reverse proxy](/operate/reverse-proxy/)). That terminator decides the key exchange
browsers and clients get. Configure it to offer X25519MLKEM768 first, then
[check it from outside](#check-it-from-outside), whatever its documentation says.

Each example below follows the terminator's own documentation, linked. Most of these documents
show the setting but do not name X25519MLKEM768 itself. The name works when the terminator's TLS
library knows it. The notes say which.

### nginx

The [reference configuration](/operate/reverse-proxy/#the-reference-configuration) already sets
it, in the `http` block:

```nginx
ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1:secp384r1;
```

[`ssl_ecdh_curve`](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve) takes
a list of curves separated by colons. nginx hands the list to OpenSSL, so it must be built against
OpenSSL 3.5 or later. The reference configuration's `nginx:1.30-alpine` image is. Check another
build with `nginx -V 2>&1 | grep -i openssl`. The default, `auto`, leaves OpenSSL's own list in
place. OpenSSL 3.5's list starts with X25519MLKEM768 today, but a later build or an `OPENSSL_CONF`
file can change it, so name the list.

The `/` is OpenSSL 3.5's syntax, not nginx's: it closes a tuple of groups the server ranks equally
([`SSL_CTX_set1_groups_list`](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)). With
X25519MLKEM768 alone in the first tuple, a client that supports it but sent only an X25519 key
share is asked again for X25519MLKEM768, at the cost of one round trip. Written with colons only,
the same list gives that client X25519. The reference proxy's CI test checks that such a client and
a browser-like client get X25519MLKEM768 through it, and that a classical client still connects.

### HAProxy

For every `bind` line, in the `global` section:

```haproxy
global
    ssl-default-bind-curves X25519MLKEM768/X25519:P-256:P-384
```

Or for one `bind` line: `bind :443 ssl crt /etc/haproxy/certs/ curves X25519MLKEM768/X25519:P-256:P-384`.
[The manual](https://docs.haproxy.org/3.2/configuration.html) documents both, `curves` as "a
colon-delimited list of curve name". It does not name X25519MLKEM768. HAProxy hands the names to
its SSL library, so it needs OpenSSL 3.5 or later, which also reads the `/` as it does for
[nginx](#nginx). Another SSL library may refuse the `/`: then use colons only, and a client that
sent only an X25519 key share gets X25519.

### Caddy

Caddy offers X25519MLKEM768 by default when it is built with Go 1.24 or later. Its documentation recommends that you leave the defaults alone. If you restrict the curves in
the [`tls` directive](https://caddyserver.com/docs/caddyfile/directives/tls), keep the hybrid
group, which Caddy calls `x25519mlkem768`:

```caddy
tls {
    curves x25519mlkem768 x25519 secp256r1 secp384r1
}
```

Go ignores the order of the list, so it chooses which groups are on, not which comes first.

### Traefik

Leave `curvePreferences` unset: Traefik then uses Go's defaults, which include X25519MLKEM768 from
Go 1.24 on. If you set it in a
[TLS option](https://doc.traefik.io/traefik/reference/routing-configuration/http/tls/tls-options/),
keep the hybrid group:

```yaml
tls:
  options:
    default:
      curvePreferences:
        - X25519MLKEM768
        - X25519
        - CurveP256
        - CurveP384
```

The documentation lists Go's curve names and the RFC names, but not this one. Traefik's source
accepts `X25519MLKEM768`, and a name it does not know fails the option. As with Caddy, Go ignores
the order.

### Envoy

On the listener's `DownstreamTlsContext`, under `common_tls_context.tls_params`:

```yaml
tls_params:
  ecdh_curves:
    - X25519MLKEM768
    - X25519
    - P-256
```

[`ecdh_curves`](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/common.proto)
has a documented default of X25519 and P-256 in non-FIPS builds, so a listener offers no hybrid
group until you set the field. The page does not name X25519MLKEM768. Envoy's BoringSSL knows it.

### A managed load balancer

Choose a TLS policy whose documentation lists X25519MLKEM768 or ML-KEM, and check it from outside.
A policy that lists only classical groups gives every browser a classical key exchange, whatever
the browser offers.

## Check it from outside

From a machine with OpenSSL 3.5 or later, offer the hybrid group alone:

```sh
openssl s_client -connect auth.example.com:443 -servername auth.example.com \
  -groups X25519MLKEM768 -brief </dev/null
```

A terminator that offers it prints `Negotiated TLS1.3 group: X25519MLKEM768`. One that does not
fails the handshake with `SSL alert number 40`. Run the same check against the admin API's address
when it has its own terminator, and with `-groups X25519` to see that classical clients still
connect.

curl gives the same answer: with OpenSSL 3.5,
`curl -sv --curves X25519MLKEM768 https://auth.example.com/health -o /dev/null` prints the group in
its `SSL connection using TLSv1.3 / … / X25519MLKEM768 / …` line.

## Backing services

QAuth offers X25519MLKEM768 to its backing services. Whether they take it depends on the server's
TLS library and settings:

- **PostgreSQL** 18 and later choose from
  [`ssl_groups`](https://www.postgresql.org/docs/18/runtime-config-connection.html), whose default
  is `X25519:prime256v1`, so a server offers no hybrid group until you set it, for example
  `ssl_groups = 'X25519MLKEM768:X25519:prime256v1'`, on a server built against OpenSSL 3.5 or later.
  PostgreSQL 17 and earlier take a single curve and cannot negotiate it. QAuth takes its TLS
  settings for PostgreSQL from `DATABASE_URL` (`sslmode`), and logs the group of its first
  connection: a classical one is a warning.
- **Redis** on a `rediss://` URL: the server uses its TLS library's default group list, which
  includes X25519MLKEM768 from OpenSSL 3.5 on. QAuth logs the group of its first connection, and
  warns of a classical one.
- **KMS and Vault**: the key adapters offer the hybrid group over HTTPS, and a classical answer is a
  warning that names `KEK_AWS_REGION` or `KEK_VAULT_ADDR`.
- **SMTP**: each realm's relay, over TLS from the start (port 465) or after STARTTLS (587). The
  relay takes the hybrid group when its TLS library has it. QAuth logs the group of a realm's first
  mail, again when the relay's answer changes, and again on the first mail after the realm's
  policies change; a classical one is a warning that names the realm (`SMTP relay of realm <id>`).
  To check a relay before it sends anything:
  `openssl s_client -connect mail.example.com:587 -starttls smtp -groups X25519MLKEM768 -brief </dev/null`.

The same check works for the others: `-starttls postgres` against PostgreSQL's port, or
`-connect` alone against a TLS port such as Redis's.

## See also

- [Reverse proxy](/operate/reverse-proxy/): the rules a proxy in front of QAuth follows.
- [Service roles](/operate/service-roles/#the-internal-listener): the internal listener.
- [Configuration](/operate/configuration/): `INTERNAL_TLS_ALLOW_X25519_DOWNGRADE`.
- The crypto inventory, `docs/security/crypto-inventory.md` in the repository: every TLS
  connection's key exchange and certificate, the kind of exposure and the replacement.
