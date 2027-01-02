---
title: Run QAuth behind a reverse proxy
description: The checklist and the rules a reverse proxy in front of QAuth follows, proxy-neutrally, the reference nginx configuration in deploy/reference/proxy that implements them, its Compose service, and the script that checks a deployment from outside.
sidebar:
  label: Reverse proxy
  order: 10
lastVerified: '2026-12-31'
---

QAuth runs behind a reverse proxy ([ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/),
Decisions 1, 5 and 8). The proxy terminates TLS, sends each realm host to the auth server, sends
`/ui/*` on the same host to the ceremony app, and sets the security headers of the ceremony pages.
The proxy enforces those headers, not the app: a replacement ceremony app cannot loosen them.

The repository ships a reference configuration for nginx in `deploy/reference/proxy/`, and
`docker-compose.yml` runs it as the `proxy` service. The rules below do not depend on nginx:
another proxy that follows every one of them is a valid replacement, and
[`scripts/check-proxy.mjs`](#check-a-deployment-from-outside) checks from outside the ones a
browser can see.

:::caution[Every browser sign-in needs the ceremony app]
The auth server sends each person who must act to `/ui/interaction/{id}` and serves nothing under
`/ui/` itself. Without a ceremony app behind `/ui/*`, every browser sign-in ends in a 404.
Everything outside `/ui/` goes to the auth server. A proxy that splits the auth server's roles
sends `/oauth/authorize`, the Interaction API and everything under `/auth/` to the nodes that hold
`web`. The pages of agents, `/agents/`, go to the nodes that hold `api`.
:::

## Checklist

Each item is a rule [below](#the-rules). The reference configuration meets every one.

- [ ] Every realm host goes to the auth server, and any other host gets `421`. Only `/health` and
      `/ready` answer on every host (rule 1).
- [ ] Routing reads the normalised path: escapes of unreserved characters decoded, repeated
      slashes merged, `.` and `..` resolved, then matched case-sensitively. The upstream receives
      that path, not the raw one (rule 2).
- [ ] An encoded slash, a backslash, and a path that looks like `/ui` but is not `/ui/` get `404`
      from the proxy. Neither upstream sees them (rule 3).
- [ ] `/ui/*` goes to the ceremony app, and every other path to the auth server (rule 4).
- [ ] No `Cookie` header reaches `/ui/*`, so no `__Host-qauth_*` cookie does, and no
      `Set-Cookie` comes back from it (rule 5).
- [ ] Every `/ui/*` answer, errors and the proxy's own included, carries the ceremony
      `Content-Security-Policy`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`
      in place of the app's. Only a content-hashed asset may be `immutable`, and only the
      interaction page may add a `frame-src`, the challenge host's origin (rule 6).
- [ ] No upstream can make the proxy fetch another location (rule 7).
- [ ] The first hop overwrites `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto`,
      removes the other forwarding headers, and `TRUST_PROXY` names the proxy (rule 8).
- [ ] `/metrics`, `/internal/*` and their variants get `404` (rule 9).
- [ ] Certificates are mounted as files (rule 10), and `X25519MLKEM768` comes first in the TLS
      groups (rule 11).
- [ ] A hosted bot challenge, if the auth server runs one, runs on a challenge host of its own,
      and no realm page names a provider's host (rule 12).
- [ ] The `400`, `403` and `429` answers of `POST /oauth/authorize-challenge` pass through
      unchanged: no error page in their place, no rewritten body (rule 13).
- [ ] One client can have only so many requests open, and only so long for a header and for a
      pause in a body. An IPv6 client counts by its `/64`, and the address counted is the client's
      own (rule 15).
- [ ] The auth server and the ceremony app are reachable only through the proxy.
- [ ] `node scripts/check-proxy.mjs https://<realm host>` passes.

## The rules

1. **Realm hosts only.** Every realm's host goes to the auth server. The match is case-insensitive
   and ignores the port. Any other host gets `421 Misdirected Request`, with no realm context. Only
   `/health` and `/ready` answer on every host. They go to the auth server. A hosted bot
   challenge's challenge host, when one is set up, has rules of its own (rule 12).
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

   A path that normalises to one under `/ui/` is no variant: `//ui/login` and `/ui/../ui/login`
   are `/ui/login`. They go to the ceremony app, which has no such page and answers its own `404`.

4. **Split by path.** `/ui/*` goes to the ceremony app. Every other path goes to the auth server.
   That includes `/assets/ui/*`, the stylesheet and fonts of the auth server's own pages, and
   `/agents/*`, the
   [public pages of agents](/integrate/agent-authorization/#the-public-page-of-an-agent).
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

   - One addition to the policy, on the interaction page, `/ui/interaction/*`, alone: the origin
     of a hosted bot challenge's challenge host as `frame-src` (rule 12, ADR-019 Decision 5). It
     is unset by default, and the built-in proof of work needs none. Nothing else is ever added,
     and no script source at all: a provider's script never runs on a realm host, so a password
     reset, consent and the logout confirmation, which share the path, run none either. Accept
     only one `https` origin, with no wildcard and no path, and drop any other value whole: a `;`
     in it would end the directive and add another.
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
   client look like the hop in front of it. The first hop of the chain still overwrites. A proxy
   that restores the client's address first, as rule 15 needs, overwrites with that address instead
   ([When the address is not the client's](#when-the-address-is-not-the-clients)).

9. **Keep internal paths internal.** Answer `404` on the public side for `/metrics`, `/internal/*`
   and their variants: every path which, with every percent-escape decoded and compared
   case-insensitively, matches `^/(?:metrics|internal)(?:$|[^a-z0-9_-])`.
10. **Mount certificates as files.** Automatic certificates (ACME) are not part of 1.0.
11. **Offer the hybrid post-quantum key exchange first.** Put `X25519MLKEM768` first in the TLS
    groups, with the classical groups after it for a client without it.
    [TLS key exchange](/operate/tls-key-exchange/) configures common proxies and checks the result
    from outside.
12. **Run a hosted bot challenge on a challenge host of its own.** Only when the auth server runs
    `BOT_CHALLENGE_PROVIDER=hosted` (ADR-019 Decision 5). The captcha step's page frames
    `/ui/challenge/` from the challenge host, and that document alone loads the provider's
    script, on an origin where no password, code or consent is typed and to which QAuth's
    `__Host-` cookies are never sent. The ceremony app's `CEREMONY_CHALLENGE_ORIGIN` names the
    same origin as the interaction page's `frame-src` (rule 6). It is one origin for every realm,
    so every realm host that runs a hosted challenge names that same one. The ceremony app frames
    none on a realm host's own origin. The challenge host:
    - sends `/ui/challenge/` and `/ui/assets/*` to the ceremony app, and answers every other path,
      health endpoints included, `404`. A realm host answers `/ui/challenge/*` `404`;
    - strips cookies both ways, as rule 5 does, and refuses rule 3's disguised separators;
    - sets on `/ui/challenge/`, replacing whatever the app sent,
      `Content-Security-Policy: default-src 'none'; base-uri 'none'; script-src 'self' <hosts>; style-src 'self' <hosts>; img-src 'self' data:; connect-src <hosts>; frame-src <hosts>; form-action 'none'; object-src 'none'; frame-ancestors <realm origins>`,
      `Referrer-Policy: strict-origin` (the provider checks the host its widget runs on) and
      `Cache-Control: no-store`. `<hosts>` are the provider's script hosts, `https` host sources
      separated by spaces, such as `https://challenges.cloudflare.com` for Turnstile or
      `https://hcaptcha.com https://*.hcaptcha.com` for hCaptcha, and `<realm origins>` the
      `https` origins of the realms whose pages frame it. Without a valid value for both, it
      answers `404`;
    - sets on `/ui/assets/*`
      `Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
      `Referrer-Policy: no-referrer` and rule 6's `Cache-Control`.

    Register the challenge host, not a realm host, with the provider: its widget runs there. Give
    the challenge host a domain of its own when you can. On a subdomain of a realm's domain it is
    the same site as the realm, and a browser sends the realm's `SameSite=Lax` session cookie with
    a request from the same site.

13. **Pass the authorization challenge endpoint's errors through unchanged.** While
    `FIRST_PARTY_LOGIN_ENABLED` is on, `POST /oauth/authorize-challenge` answers a native app's
    backend with more than a code ([First-party login](/integrate/first-party-login/#the-answer)).
    A `403` `insufficient_authorization` names the next step and carries the `auth_session` of the
    next round; a `403` `redirect_to_web` sends the app to a browser; a `429` throttles a round,
    with `Retry-After`, and carries the `auth_session` to retry with when the sign-in may go on; a
    `400` names a refusal. The backend reads each of them. Send every `400`, `403` and `429` of
    that path back as the auth server sent it: the body, its `Content-Type`, its
    `Cache-Control: no-store` and, on a `429`, its `Retry-After`. Put no error page of the proxy, a
    web application firewall or a CDN in their place (nginx: leave `proxy_intercept_errors` off),
    and neither rewrite nor cut the body. A proxy that replaces them stops a sign-in at its first
    step or its first throttled round, and one that caches them may hand one user's `auth_session`
    to another.

14. **Log no query string and no `Referer`.** A set-up or reset link, an authorization code, an ID
    token hint and an address travel in the query, and a link that was opened and not finished still
    works. Log the method, the path, the status and the time. In the path, censor the segment after
    `/interaction/<version>/`, `/ui/interaction/` and `/oid4vp/request/`: it is the id of a sign-in in
    progress, or the handle of a wallet request. The auth server leaves the same values out of its own
    log. Look at the error log too: nginx writes the whole request line beside each
    error of a request, so the reference configuration logs such errors from the level `crit` on, and
    its access log shows an upstream that did not answer as a `502` or a `504` with the upstream's
    address. A rarer error of that level can still hold a request line, so keep the error log private.
    For the text of such an error, lower the level of the `error_log` inside `http` for a
    short time, and delete that log afterwards.

15. **Limit what one client can hold open.** The auth server's rate limits count a request once it
    has arrived. Requests that arrive slowly, or that are open at the same time, are the proxy's to
    bound:
    - Limit the requests that one client has open at once, over all realm hosts. Answer `429` above
      the limit, and pass the request to neither upstream.
    - Count by the address the connection came from, and an IPv6 client by its `/64`: one device
      can use any address in it. The people behind one address share the limit, so set it for many
      browsers, each of which loads several files at once.
    - Bound the time for a request's header, for its body or each pause in it, and for each pause
      while the client reads the answer. Keep each long enough for a phone on a slow connection.
    - Let a health check be answered while the clients that share its address are at the limit.

    The limit works only while the proxy sees the client's own address
    ([When the address is not the client's](#when-the-address-is-not-the-clients)). The reference
    values are [below](#the-limits-of-one-client).

## Request bodies

Let the proxy read a request's whole body before it passes the request on, and bound how large a
body may be and how long the client may pause in it (rule 15). By default nginx reads the whole body first, and
refuses one over 1 MB (`proxy_request_buffering on`, `client_max_body_size 1m`). The reference
configuration leaves both as they are. Traefik passes
a body on as it arrives unless its `buffering` middleware is set on the auth server's routers.

## The reference configuration

| File                        | Edit it? | What it holds                                                                                                              |
| --------------------------- | -------- | -------------------------------------------------------------------------------------------------------------------------- |
| `nginx.conf`                | No       | The `http` block: the limits of one client, path normalisation, the separator, `Cache-Control` and CSP maps, the includes. |
| `qauth/default-server.conf` | No       | The answer to a host that is no realm host: `421`, and the health endpoints.                                               |
| `qauth/realm.conf`          | No       | The rules of a realm host: path variants, internal paths, `/ui/*` and its headers, and everything else to the auth server. |
| `qauth/proxy-headers.conf`  | No       | `Host`, the forwarded headers and the ignored `X-Accel-*` headers, for every proxied location.                             |
| `qauth/challenge.conf`      | No       | The rules of a hosted bot challenge's challenge host: the frame document, the assets, and `404` for everything else.       |
| `site/upstreams.conf`       | Yes      | The addresses of the auth server and the ceremony app.                                                                     |
| `site/realms.conf`          | Yes      | The realm hosts, their certificate paths and, if you change it, their limit. The hosts in it are examples.                 |
| `site/bot-challenge.conf`   | Yes      | A hosted bot challenge: its challenge host, the provider's hosts, and the host's server block. Empty by default.           |
| `test/`                     | No       | The two CI suites and their stub upstream ([The tests](#the-tests)).                                                       |

Inside the container the files sit at `/etc/nginx/nginx.conf`, `/etc/nginx/qauth/` and
`/etc/nginx/site/`. The certificate and its key are mounted at `/etc/nginx/certs/fullchain.pem`
and `/etc/nginx/certs/privkey.pem`. One certificate covers every realm host, and the default server
presents it too. For a certificate per host, copy the server block in `site/realms.conf` once per
host, with that host's `server_name` and certificate paths, and keep its `include`.

`site/realms.conf` names realm hosts only. An endpoint host, which server-to-server callers use
(Decision 1), usually stays on the internal network; through this proxy it gets `421`.

nginx resolves the upstream names once, at start, so the auth server and the ceremony app must be
resolvable when the proxy starts.

The reference configuration leaves out a plain-HTTP listener and its redirect, and IPv6 listeners.
A hosted bot challenge (rule 12) goes in `site/bot-challenge.conf`: the challenge host's origin per
realm host, the provider's script hosts and the realm origins per challenge host, and the
challenge host's server block, with a certificate that names it:

```nginx
map $host $qauth_bot_challenge_frame {
    auth.example.com  "https://challenge.example.net";
    default  "";
}

map $host $qauth_bot_challenge_hosts {
    challenge.example.net  "https://challenges.cloudflare.com";
    default  "";
}

map $host $qauth_bot_challenge_parents {
    challenge.example.net  "https://auth.example.com";
    default  "";
}

server {
    listen 443 ssl;
    http2 on;
    server_name challenge.example.net;

    ssl_certificate     /etc/nginx/certs/challenge-fullchain.pem;
    ssl_certificate_key /etc/nginx/certs/challenge-privkey.pem;

    include /etc/nginx/qauth/challenge.conf;
}
```

An existing `site/` directory from an earlier release needs this file as it ships now, with its
three maps, or nginx refuses to start. A file from 0.2, which named the provider's script hosts
per realm host, is one of them: copy the new file, then name the challenge host as above.

### The limits of one client

`nginx.conf` sets the values of rule 15, and room for them:

| Directive               | Value  | What it bounds                                                                                                |
| ----------------------- | ------ | ------------------------------------------------------------------------------------------------------------- |
| `limit_conn`            | `256`  | The requests one client has open at once, over all hosts. Each request of an HTTP/2 connection counts as one. |
| `client_header_timeout` | `20s`  | The TLS handshake and the whole header of a request.                                                          |
| `client_body_timeout`   | `20s`  | Each pause in a body, not the whole body. nginx has no limit for that; a slow body counts as an open request. |
| `send_timeout`          | `20s`  | Each pause the client makes while it reads an answer.                                                         |
| `worker_connections`    | `4096` | The connections of one worker process. nginx starts one for each CPU core.                                    |
| `worker_rlimit_nofile`  | `8192` | The files, connections included, that one worker process has open.                                            |

To change the first, set it in the server block of `site/realms.conf`. It replaces the 256 for the
hosts of that block:

```nginx
server {
    server_name auth.example.com login.example.org;
    limit_conn qauth_client_requests 1024;
    # … the rest of the block
}
```

A client has one count for all hosts, also where two blocks set different limits. Raise the limit
where more people than usual share one address, such as a large office or a mobile network. Look at
your servers too, because each is one client: a resource server that introspects tokens, the
backend of a native app, and an [SSF receiver](/operate/ssf-transmitter/#how-many-polls-may-wait),
whose every waiting poll is an open request. With `docker-compose.yml`, the ceremony app's server is
one too: it reads each step through the proxy. A hosted challenge host has a server block of its
own, in `site/bot-challenge.conf`: set the limit there too.

On a host that is no realm host, such as the proxy's own address, `/health` and `/ready` have a
count of their own, 32 for each client. Send health checks there: on a realm host they count with
everything else.

The access log shows a request the limit refused as a `429` with `"-" "-"` where the upstream's
address and status stand. A `429` of the auth server has both.

The limit counts requests, not connections. It does not count a connection that carries no request,
which nginx closes after 75 seconds (`keepalive_timeout`), or one whose header has not arrived. To
limit those per address as well, use a firewall.

A proxied request takes two connections, one to the client and one to the upstream. A connection
takes up to about 75 kB of memory, so allow 300 MB for each CPU core of the host. The proxy of
`docker-compose.yml` may use 1 GB, enough for three cores: raise its `mem_limit` for more. When the
system kills a worker process for its memory, the requests it had open stay in the count of their
clients. A reload does not clear them: restart the proxy then.

### When the address is not the client's

When nginx sees one address for everybody, all clients share one limit of 256 requests. The first
field of the access log tells: it then holds the same address, or one of a few, on every line.

**Another proxy, a load balancer or a CDN is in front.** Restore the client's address before you
rely on the limit. At the top of `site/realms.conf`, outside the server blocks:

```nginx
set_real_ip_from 192.0.2.10;    # the hop in front: one line for each address it connects from
real_ip_header X-Forwarded-For;
```

nginx then takes the last address of `X-Forwarded-For`. The restored address is also the one that
this proxy logs and sends on in `X-Forwarded-For`. So `qauth/proxy-headers.conf` stays as it is, and
`TRUST_PROXY` names this proxy and not the hop in front of it. The developer portal and the consoles
stay in that list.

- **Use this only when the hop writes the header itself.** A load balancer that passes TCP on adds no
  `X-Forwarded-For`, and nginx would believe the one the client sent: anyone could then choose the
  address that is counted, here and in the auth server's rate limits. Have such a load balancer
  send the PROXY protocol, and write `listen 443 ssl proxy_protocol;` in the server block and
  `real_ip_header proxy_protocol;` above it.
- **Name trusted hops alone.** Whoever connects from an address in the list can choose the client's
  address too.
- **With more than one hop in front,** such as a CDN and a load balancer, name the addresses of each
  hop and add `real_ip_recursive on;`. Otherwise nginx counts the CDN's address.

**The container network hides the address.** Docker relays a client from the network's gateway when
it comes over IPv6, and rootless Docker can do so for every client. A Kubernetes service does it
with `externalTrafficPolicy: Cluster`. No header holds the client's address then. Publish the port
in a way that keeps it, such as IPv4 alone, the host's network or `externalTrafficPolicy: Local`.
Where you cannot, lift the limit with nginx's highest number, in the server block, and in the
challenge host's if you have one:

```nginx
limit_conn qauth_client_requests 65535;
```

The auth server's own limits per address have the same problem there: everybody shares them.

### With Docker Compose

`docker-compose.yml` runs this configuration as the `proxy` service, in the `proxy` profile, so
`docker compose up` alone does not start it. The service mounts `nginx.conf` and `qauth/` from the
checkout, unchanged, and two directories of yours, which git ignores: `proxy/site/`, your copies
of the three site files, and `proxy/certs/`, the certificate and its key. From the checkout:

```bash
mkdir -p proxy/certs
cp -r deploy/reference/proxy/site proxy/site    # then name your realm hosts in proxy/site/realms.conf
cp /path/to/fullchain.pem /path/to/privkey.pem proxy/certs/
```

`QAUTH_PROXY_SITE_DIR` and `QAUTH_PROXY_CERTS_DIR` in `.env` name other directories.

Set `JWT_ISSUER` in `.env` to the realm origin, `https://auth.example.com` for the host above,
before the auth server first boots. The auth server answers only on the host of `JWT_ISSUER`, and
its first boot makes that value the realm's issuer for good: a later boot with another value
refuses to start ([Docker](/operate/docker/#environment-variables)).

The proxy joins `qauth-network` at a fixed address below `<prefix>.128`, `<prefix>.20`, where
`<prefix>` is `QAUTH_NETWORK_PREFIX` (`172.30.80` by default), as
[Docker](/operate/docker/#production-considerations) describes for `TRUST_PROXY`. Set
`TRUST_PROXY=<prefix>.10,<prefix>.20,<prefix>.50,<prefix>.60` for the auth server in `.env`: the
addresses of the developer portal, the proxy, the account console and the admin console.

The service publishes port `443` on IPv4 alone, as the configuration listens. A client that Docker
relayed from IPv6 would reach nginx from the network's gateway, so every such client would reach
the auth server as one address, and share one rate limit.

Set `CEREMONY_INTERACTION_API_URL` in `.env` to the realm's public origin, the same
`https://auth.example.com`, and `QAUTH_PROXY_REALM_HOST` to its host, `auth.example.com`. The
ceremony app reads each step there. The second setting makes the host lead straight to the proxy
inside the Compose network, so the reads come from the ceremony app's own address, which
`CEREMONY_APP_PEERS` names, and count per interaction. Without it they arrive from the network's
gateway, and every browser shares one limit. For more realm hosts, add each as a network alias of
`proxy` in your override file.
The default is for `http://localhost:3000` alone: with another issuer every page says that sign-in
is not available.

The auth server and the ceremony app must then be reachable only through the proxy.
`docker-compose.yml` publishes no port of the auth server, but it publishes port `3000` of its
local, plain-HTTP front, the [`realm-origin` service](/operate/docker/#realm-origin), and port
`3002` of the ceremony app. Take both mappings away when you add the proxy, for example in your
override file:

```yaml
services:
  realm-origin:
    ports: !reset []
  ceremony-app:
    ports: !reset []
```

`!reset` needs Docker Compose 2.24 or later; with an older Compose, delete the `ports` entries
instead. Otherwise a client can reach the realm over port `3000` with no TLS and with any `Host`,
and the ceremony app over port `3002` with none of the rules above.

Then start the stack with the proxy, and check it:

```bash
docker compose --profile proxy up -d
node scripts/check-proxy.mjs https://auth.example.com
```

nginx resolves `auth-server` and `ceremony-app` once, at start, and neither has a fixed address.
After a command that recreates either, such as the upgrade's
[`docker compose up -d --build auth-server`](/operate/upgrades/), restart the proxy:
`docker compose --profile proxy restart proxy`.

## Check a deployment from outside

`scripts/check-proxy.mjs` checks the rules a browser can see on `/ui/*`, from outside, against
your own deployment. It needs Node 22 or later and nothing else, so the one file runs on any
machine that reaches the realm host:

```bash
node scripts/check-proxy.mjs https://auth.example.com
```

It sends about thirty `GET` requests, one at a time and with no credential, and prints one line per
check: `PASS`, `FAIL` with the reason, or `SKIP`. It exits `0` when every check passes, `1` when
one fails, and `2` when the arguments are wrong or the realm host does not answer.

| Rule                             | What the script checks                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| -------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 6, the ceremony headers          | On `/ui/error`, on the interaction page `/ui/interaction/check-proxy`, on a `/ui/` path no page has, and on the stylesheet the page links: one `Content-Security-Policy` with exactly the directives and sources of the policy above (on the interaction page, a `frame-src` of one `https://` origin, the challenge host's, may be added, and nothing else; a directive given twice fails, since a browser applies the first), `Referrer-Policy: no-referrer`, `Cache-Control: no-store` (on a content-hashed asset, `no-store` or the `immutable` value), and no `Set-Cookie`. |
| 5, the cookie strip              | `/ui/error` and the interaction page, each with `__Host-qauth_session=…; other=y` and with a `__HOST-QAUTH_` cookie, answer as they do without. The reference ceremony app refuses a request that carries a QAuth cookie, in any case, with `400`, so another answer means the cookie reached it.                                                                                                                                                                                                                                                                                |
| 2 to 4, routing and the variants | `/%75i/error`, `//ui/error`, `/ui//error`, `/ui/./error`, `/ui/%2E/error` and `/x/../ui/error` answer as `/ui/error` does, under the ceremony headers, with the cookie stripped. `/ui/../.well-known/openid-configuration` answers as discovery does. An encoded slash, a backslash, `/UI/error`, `/Ui/error`, `/%55I/error`, `/ui;x/error` and `/ui` get `404`.                                                                                                                                                                                                                 |

It sees only what a browser sees. It cannot tell which upstream received a request or what that
upstream received (rule 8's forwarded headers), a `Set-Cookie` the app sends only in answers the
script does not ask for, the `X-Accel-*` headers (rule 7), the hosts and internal paths (rules 1
and 9), a challenge host (rule 12), the authorization challenge endpoint's answers (rule 13), or the
limits of one client (rule 15), which it leaves alone: it opens one connection at a time. It assumes the reference ceremony app behind `/ui/`: a replacement that does not refuse
QAuth cookies hides a proxy that passes them on. And a variant the auth server answers `404` looks
the same as one the proxy refused. The [tests](#the-tests) prove those rules for the reference
configuration.

Two options cover a deployment the script cannot reach by its name:

- `--ca <file>`: trust the certificates of a PEM file beside the system ones, for a private CA.
- `--connect <host>:<port>`: open the connections to that address, while the base URL still names
  the host and the TLS server name, as curl's `--connect-to` does. For example
  `--connect 127.0.0.1:8443` checks a proxy before its name points at it.

## The tests

Two suites run the configuration, unchanged, in the nginx image. Both need Docker and `openssl`.

- `pnpm nx run reference-proxy:test-integration` starts it in front of a stub auth server and a
  stub ceremony app. The stubs echo the headers and cookies they receive, and the suite checks every
  rule above against them, including that a refused request reaches neither stub. CI's
  `integration` job runs it whenever a file under `deploy/reference/proxy/` changes.
- `pnpm nx run reference-proxy:proxy-headers` starts it in front of the ceremony-app image, a stub
  auth server, and a hostile stub app that sends a weak CSP and `Cache-Control: public`. It shows
  the exact ceremony headers whatever the app sends, that no QAuth cookie reaches the app, that
  each path variant reaches its own side or neither, and that the ceremony app refuses the request
  with `400` once the cookie strip is taken out of `qauth/realm.conf`. `check-proxy.mjs` passes
  against the stack and fails with any one of five rules taken out. The suite builds the image
  from the checkout unless `QAUTH_CEREMONY_APP_IMAGE` names one. CI's `proxy-headers` job runs it
  on every pull request.
