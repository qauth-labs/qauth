---
title: Reverse Proxy
description: The rules a reverse proxy in front of QAuth follows, proxy-neutrally, and the reference nginx configuration in deploy/reference/proxy that implements them.
sidebar:
  order: 10
lastVerified: '2026-10-25'
---

QAuth runs behind a reverse proxy ([ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/),
Decisions 1, 5 and 8). The proxy terminates TLS, sends each realm host to the auth server, sends
`/ui/*` on the same host to the ceremony app, and sets the security headers of the ceremony pages.

The repository ships a reference configuration for nginx in `deploy/reference/proxy/`. The rules
below do not depend on nginx: another proxy that follows every one of them is a valid replacement.

:::caution[The ceremony app has not shipped yet]
Until the reference ceremony app ships, the auth server renders `/ui/*` itself and needs its
session cookie there. This configuration strips that cookie and sends `/ui/*` to the ceremony app,
so it is not yet a working front for browser sign-in. It fixes and tests the rules ahead of that
split. For the same reason the auth server refuses to boot with `INTERACTION_UI_ENABLED` on unless
`CEREMONY_APP_DEPLOYED` says a ceremony app serves the ceremony page `/ui/interaction/{id}`: the
server does not serve it, so without one every browser sign-in ends in a 404. The setting only
lifts that refusal; the auth server goes on serving its own `/ui` pages.
:::

## The rules

1. **Realm hosts only.** Every realm's host goes to the auth server. The match is case-insensitive
   and ignores the port. Any other host gets `421 Misdirected Request`, with no realm context. Only
   `/health` and `/ready` answer on every host. They go to the auth server.
2. **Route on the normalised path.** Merge repeated slashes, decode the percent-escapes of
   unreserved characters, and resolve `.` and `..` segments. Then match case-sensitively. Send the
   upstream the normalised path, not the raw request target, so it cannot read the path
   differently from the way it was routed. A proxy may decode more than that: nginx decodes every
   escape, so `%3B` reaches the upstream as `;`. Rules 3 and 9 then apply to the decoded path.
3. **Refuse path variants with 404.** The proxy answers by itself and neither upstream sees the
   request:
   - a disguised separator anywhere in the path, before the query: an encoded slash (`%2F`), or a
     backslash (`\` or `%5C`), which a WHATWG URL parser reads as a slash;
   - a path that looks like `/ui` but does not start with exactly `/ui/`. That is any path which,
     with every percent-escape decoded and compared case-insensitively, matches
     `^/ui(?:$|[^a-z0-9_-])`. Examples: `/ui` itself, a case variant such as `/UI/login`, a path
     parameter such as `/ui;x/login` or `/ui%3Bx/login`.
4. **Split by path.** `/ui/*` goes to the ceremony app. Every other path goes to the auth server.
5. **Strip cookies from `/ui/*`, both ways.** Remove the `Cookie` header from every request to
   `/ui/*`, including every separate `cookie` field of an HTTP/2 request, and drop every
   `Set-Cookie` from the answers. The ceremony app never sees QAuth's cookies and cannot set or
   overwrite one on the realm origin, so it can neither read nor mint a session-bound value.
6. **Set the ceremony headers.** On every `/ui/*` answer, replace whatever the app sent. This
   includes error answers and answers the proxy makes itself, such as a `502`.
   - `Content-Security-Policy: default-src 'self'; base-uri 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; form-action 'self'; object-src 'none'; frame-ancestors 'none'`
   - `Referrer-Policy: no-referrer`
   - `Cache-Control: no-store`, with one exception. A content-hashed asset gets
     `Cache-Control: public, max-age=31536000, immutable` when all of these hold: the answer is a
     `200` or `304` to a `GET` or `HEAD`, it sets no cookie, and the whole normalised path matches
     `^/ui/assets/(?:[A-Za-z0-9._-]+-)?[A-Za-z0-9_-]{8,}\.(?:js|mjs|css|woff2|woff|svg|png|jpg|jpeg|gif|webp|avif|ico)\z`.
     The pattern ends in `\z`, not `$`, because in most regular-expression engines `$` also
     matches before a final newline, which `%0A` decodes to.

     The pattern alone cannot tell a hashed name from a name such as `logo-standard.svg`. The
     ceremony app must therefore put nothing under `/ui/assets/` but files named by a hash of their
     content. Serve any other file outside that prefix, where it gets `no-store`. The reference
     app's build already does this.

   - One exception to the policy: a hosted bot-challenge provider's script hosts (ADR-019
     Decision 5). The list is empty by default, and the built-in proof of work needs none. When
     the auth server runs `BOT_CHALLENGE_PROVIDER=hosted`, the operator may name the provider's
     hosts, and the proxy adds them to `script-src` and `frame-src` on the interaction page,
     `/ui/interaction/*`, where a person signs in and signs up. No other path gets them, but a
     password reset, consent and the logout confirmation share that path, so they get them too. Accept
     only a list of `https` host sources separated by spaces, such as
     `https://challenges.cloudflare.com`, and drop any other value whole: a `;` in it would end
     the directive and add another. By naming hosts, the operator accepts that the provider's
     script runs where passwords are typed, as part of the realm's trusted computing base.
7. **Let no upstream steer the proxy.** Ignore every response header that asks the proxy to fetch
   another location or file internally: nginx's `X-Accel-Redirect` and the other `X-Accel-*`
   headers, or their equivalent in another proxy. Otherwise the ceremony app could have the proxy
   fetch an auth server page, with the client's cookies, and serve it under `/ui/*` without the
   ceremony headers.
8. **At the first hop, overwrite the forwarded headers.** This proxy is the one clients connect to.
   Set `X-Forwarded-For` to the address the proxy accepted the connection from, `X-Forwarded-Host`
   to the realm host and `X-Forwarded-Proto` to the scheme the client used, which is `https` on the
   only listener. Never pass on, or append to, what the client sent. Remove `Forwarded`,
   `X-Real-IP`, `X-Forwarded-Port`, `X-Forwarded-Prefix`, `X-Original-URL` and `X-Rewrite-URL`:
   QAuth reads none of them, and a web framework behind the proxy might. Then set the auth server's
   `TRUST_PROXY` to the proxy's address, so the auth server believes these headers from the proxy
   and from no one else.

   With another trusted hop in front, such as a load balancer, this proxy is no longer the first
   hop. It must then append the address it accepted the connection from to `X-Forwarded-For`
   (nginx: `$proxy_add_x_forwarded_for`), as [Docker](/operate/docker/#production-considerations)
   describes, and `TRUST_PROXY` must list every trusted hop. Overwriting there would make every
   client look like the hop in front of it. The first hop of the chain still overwrites.

9. **Keep internal paths internal.** Answer `404` on the public side for `/metrics`, `/internal/*`
   and their variants: every path which, with every percent-escape decoded and compared
   case-insensitively, matches `^/(?:metrics|internal)(?:$|[^a-z0-9_-])`.
10. **Mount certificates as files.** Automatic certificates (ACME) are not part of 1.0.
11. **Offer the hybrid post-quantum key exchange first.** Put `X25519MLKEM768` first in the TLS
    groups, with the classical groups after it for a client without it.
    [TLS key exchange](/operate/tls-key-exchange/) configures common proxies and checks the result
    from outside.

## The reference configuration

| File                       | Edit it? | What it holds                                                                                                              |
| -------------------------- | -------- | -------------------------------------------------------------------------------------------------------------------------- |
| `nginx.conf`               | No       | The `http` block: path normalisation, the separator, `Cache-Control` and CSP maps, and the default server (421, health).   |
| `qauth/realm.conf`         | No       | The rules of a realm host: path variants, internal paths, `/ui/*` and its headers, and everything else to the auth server. |
| `qauth/proxy-headers.conf` | No       | `Host`, the forwarded headers and the ignored `X-Accel-*` headers, for every proxied location.                             |
| `site/upstreams.conf`      | Yes      | The addresses of the auth server and the ceremony app.                                                                     |
| `site/realms.conf`         | Yes      | The realm hosts and their certificate paths. The hosts in it are examples.                                                 |
| `site/bot-challenge.conf`  | Yes      | A hosted bot-challenge provider's script hosts, per realm host. Empty by default.                                          |
| `test/`                    | No       | The CI test and its stub upstream.                                                                                         |

Inside the container the files sit at `/etc/nginx/nginx.conf`, `/etc/nginx/qauth/` and
`/etc/nginx/site/`. The certificate and its key are mounted at `/etc/nginx/certs/fullchain.pem`
and `/etc/nginx/certs/privkey.pem`. One certificate covers every realm host, and the default server
presents it too. For a certificate per host, copy the server block in `site/realms.conf` once per
host, with that host's `server_name` and certificate paths, and keep its `include`.

`site/realms.conf` names realm hosts only. An endpoint host, which server-to-server callers use
(Decision 1), usually stays on the internal network; through this proxy it gets `421`.

nginx resolves the upstream names once, at start, so the auth server and the ceremony app must be
resolvable when the proxy starts.

With the Compose stack, the proxy joins `qauth-network` with a fixed address below `<prefix>.128`,
as [Docker](/operate/docker/#production-considerations) describes for `TRUST_PROXY`:

```yaml
services:
  reverse-proxy:
    image: nginx:1.30-alpine
    ports:
      - '443:443'
    volumes:
      - ./deploy/reference/proxy/nginx.conf:/etc/nginx/nginx.conf:ro
      - ./deploy/reference/proxy/qauth:/etc/nginx/qauth:ro
      - ./proxy/site:/etc/nginx/site:ro # your copies of site/*.conf
      - ./proxy/certs:/etc/nginx/certs:ro # fullchain.pem and privkey.pem
    networks:
      qauth-network:
        ipv4_address: ${QAUTH_NETWORK_PREFIX:-172.30.80}.20
```

Then set `TRUST_PROXY=172.30.80.10,172.30.80.20` on the auth server: the developer portal's address
and the proxy's.

The auth server must then be reachable only through the proxy. `docker-compose.yml` publishes it on
host port `3000`; take that mapping away when you add the proxy, for example in your override file:

```yaml
services:
  auth-server:
    ports: !reset []
```

`!reset` needs Docker Compose 2.24 or later; with an older Compose, delete the `ports` entry of
`auth-server` instead. Otherwise a client can send a realm `Host` straight to port `3000` and skip
every rule above: the path refusals, the cookie stripping, the ceremony headers and the `404` on
`/metrics` and `/internal/*`.

The reference configuration leaves out a plain-HTTP listener and its redirect, and IPv6 listeners.
A hosted bot-challenge provider's script hosts go in `site/bot-challenge.conf`, by realm host:

```nginx
map $host $qauth_bot_challenge_hosts {
    auth.example.com  "https://challenges.cloudflare.com";
    default  "";
}
```

An existing `site/` directory from an earlier release needs this file, with the empty default,
or nginx refuses to start.

## The test

`pnpm nx run reference-proxy:test-integration` starts the configuration, unchanged, in the nginx
image, in front of a stub auth server and a stub ceremony app. The stubs echo the headers and
cookies they receive, and the test checks every rule above against them, including that a refused
request reaches neither stub. It needs Docker and `openssl`. CI's `integration` job runs it
whenever a file under `deploy/reference/proxy/` changes.
