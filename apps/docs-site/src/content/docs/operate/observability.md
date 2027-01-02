---
title: Observability Guide
description: QAuth's observability surface — structured logging, request-id tracking, auth events, failed sign-in throttling, health and readiness, Prometheus metrics, events as OpenTelemetry logs, and alerting.
sidebar:
  order: 3
lastVerified: '2026-12-31'
---

This guide covers QAuth's observability surface: structured logging, request-id
tracking, auth events, the throttling of failed sign-ins, health and
readiness, Prometheus metrics, events exported as OpenTelemetry logs, and
recommended alerting.

## Overview

| Capability                | Mechanism                                                         |
| ------------------------- | ----------------------------------------------------------------- |
| **Structured logging**    | pino (built into Fastify) with secret redaction                   |
| **Request-id tracking**   | `genReqId` + `REQUEST_ID_HEADER`, echoed on responses             |
| **Auth events**           | Every sign-in, sign-up and sign-out, in the event store           |
| **Failed sign-ins**       | Per-account waits, send caps and round limits, counted in Redis   |
| **Health and readiness**  | `GET /health` (liveness) and `GET /ready` (per-role checks)       |
| **Internal certificates** | Log lines about refused certificates and unreadable TLS files     |
| **Metrics**               | `GET /internal/metrics` on the internal listener, Prometheus text |
| **Event export**          | Every event as an OpenTelemetry log record, off by default        |
| **Background jobs**       | Periodic jobs, one node at a time under a Postgres advisory lock  |
| **Event delivery**        | Each event to each delivery destination, at least once            |
| **Alerting**              | Prometheus Alertmanager rules (see below)                         |

## Structured Logging

QAuth logs through Fastify's built-in [pino](https://getpino.io) logger. Output
is JSON by default — suitable for log shippers (Loki, Elasticsearch, Datadog,
CloudWatch, ...).

- `LOG_LEVEL` — `fatal | error | warn | info | debug | trace` (default `info`).
- `LOG_PRETTY` — when `true` **and** `NODE_ENV != production`, output is routed
  through [`pino-pretty`](https://github.com/pinojs/pino-pretty) for colourised,
  human-readable local development. Production always emits JSON.

### Secret redaction

The logger is configured with a pino `redact` allowlist that replaces sensitive
values with `[Redacted]`. The paths are `LOG_REDACT_PATHS` in
`apps/auth-server/src/config/logger.ts`, and they fall into three groups:

- **Credential-bearing headers** — `req.headers.authorization`,
  `req.headers.cookie`, `res.headers["set-cookie"]`.
- **Top-level plus one level of nesting** (each field also has a `*.field`
  twin) — `password`, `token`, `access_token`, `refresh_token`, `id_token`,
  `client_secret`, `secret`.
- **Top-level only** (no `*.` twin) — `newPassword`, `currentPassword`,
  `subject_token`, `actor_token`, `spawn_assertion`, `code`, `code_verifier`,
  `authorization`.

Two limits follow from that shape. A field in the last group is redacted only at
the root of a logged object: `log.info({ code_verifier })` is redacted,
`log.info({ body: { code_verifier } })` is not. And pino's `*` matches exactly
**one** level, so even a field with a `*.` twin is missed deeper down
(`{ a: { b: { password } } }`). No route logs a request body, so nothing reaches
a log sink today — read the list as the shape of the backstop, not as
full-depth coverage. A regression test (`logger.test.ts`) drives the real pino
config end to end and asserts that a payload carrying these fields (including
one nested level) is serialised with `[Redacted]` in their place.

> Callers must still avoid passing secrets into log payloads; redaction is a
> defence-in-depth backstop, not a license to log credentials.

## Request-ID Tracking

Every request gets a request id, surfaced as `reqId` on all of its log lines:

- The public listener takes the id that the caller sends in `REQUEST_ID_HEADER`
  (default `x-request-id`), so one id covers a proxy and the server. It takes an
  id of at most 128 characters, all of them printable ASCII, without a space,
  `"`, `<` or `>`.
- In place of any other id, and where the header is missing or empty, the server
  makes a UUID. A header that arrives twice counts as another id, because its two
  values are joined with a comma and a space.
- The admin listener and the internal listener take no id from the caller. They
  make a UUID for every request.
- The id is **echoed back** in the response's `REQUEST_ID_HEADER`, so a caller can
  correlate a response, and its server logs, with the request. It is also the
  `trace_id` of a problem document, the `request.traceId` of an event and the id
  an error page shows. An event leaves out an id that has the form of a token or
  a key.

**An id from the caller proves nothing about who sent the request.** Anyone can
send an id that fits, one that another request already had included. If your
searches need an id that only you give, have your proxy set the header itself
and drop the value it received.

## Auth Events

Every sign-in, sign-up and sign-out is an **event** in the event store, not a
log line: `user.signed_in`, `user.sign_in_failed`, `user.sign_in_step_passed`,
`user.registered` and `user.signed_out` among them. The
[event reference](/reference/events/) lists them all. A refused sign-in's
`reason` says why (`invalid_credentials`, `locked_out`,
`account_not_verified`), and `identifierHmac` lets you correlate attempts at one
identifier without its address. Read them in the admin console's event viewer,
through the admin API, or in your own log store through the
[OpenTelemetry export](#events-as-opentelemetry-logs).

The token endpoint records events too (`token.issued`, `token.request_failed`),
and logs none of them. Since 0.2.0 nothing writes the `audit_logs` table; it
stays read-only until a later release drops it.

The log carries the alerts that need an operator, such as a password the failure
ladder disabled, an address at its send ceiling and a crossed round limit; the
next section names each. The `authEvent` log lines (`user.login.failure` and the
like) came from the password routes that this release
[removed](/operate/upgrades/#the-password-routes-under-auth-are-gone), and went
with them.

## Failed Sign-Ins

Three counters in Redis slow whoever guesses:

- the per-account failure ladder, for guesses at one account, which a realm may
  make [stricter](#a-stricter-ladder-for-a-realm);
- the per-address send caps, for mailed codes;
- the round limits, for one client address or network.

The last two are not configurable.

### Per-account failure ladder

Every password attempt of a sign-in, on the hosted pages or at the
[first-party login](/integrate/first-party-login/) endpoint, and every check of
the current password when a person changes it through the account API, is
reserved on the per-account failure ladder (ADR-017 Decision 7).

- **Counted before the check.** One Redis script reads the account's wait,
  refuses an attempt inside it, and otherwise counts the attempt as a failure
  and sets the next wait, so parallel guesses meet the same ladder as guesses
  sent one at a time. A correct password clears the count.
- **The wait.** From 5 consecutive failures the next attempt waits
  2^(n−5) seconds, capped at 15 minutes, unless the realm
  [set stricter numbers](#a-stricter-ladder-for-a-realm). An attempt inside the wait gets
  `429 Too Many Requests` with `Retry-After`, and is neither verified nor
  counted; its `user.sign_in_failed` event has the reason `locked_out`.
- **Known IPs.** An end-user IP with a successful sign-in to any account of
  the realm in the last 30 days skips the wait, for every address alike, up to
  20 times a day over all of them, and while
  fewer than 20 of the run's counted failures came from such known IPs.
  Once 20 have, or its 20 for the day are used, its next attempt waits as any other address's does, so a
  shared address (a carrier or office NAT, a VPN exit, or a reverse proxy's
  own address while `TRUST_PROXY` is unset) cannot run free to the hard
  action: alone, it reaches the 100th failure only through the waits, in
  about 20 hours. Failures from an IP nobody signed in from never use the 20
  up. Somebody who can sign in to the realm, or who shares an address with
  somebody who did, can: the owner's password then waits as from a new
  address, up to the realm's longest wait at a time. A passkey or a password
  reset is the way past it. For a reset's mailed code each known IP has its own
  20 a day, which failures from elsewhere never use up; people behind one
  address share them, and a reset there may then wait too. Its attempts still count
  toward the hard action, and a correct password still ends the run.
- **No address in Redis.** The keys are
  `sign-in-ladder:{<realm id>:<identifier HMAC>}:password` and
  `…:known-ips`, and `sign-in-ladder:{<realm id>:ip:<IP HMAC>}:known` for an
  IP known in the realm: the identifier and each known IP are kept as keyed HMACs,
  derived from the realm's cookie HMAC secret. A rotation of that secret
  starts every account's count afresh within a minute. A run of failures is
  kept 2 days after its last counted failure while it has fewer than 5, and
  30 days after its last counted failure once it has reached a wait; a
  correct password ends it sooner. Both follow the count alone, the same
  whether or not an account holds the identifier.
- **Redis memory.** Every address tried, held by an account or not, keeps a
  small hash: 2 days after its last failure while it has fewer than 5, 30
  days after its last failure once it has reached a wait. Let `R` be a
  sustained rate of failed attempts a second at made-up addresses. If each
  address is tried fewer than 5 times, Redis holds about `R × 172,800`
  counters. If each is tried 5 times, so that its counter reaches a wait, it
  holds about `R × 518,400`: 30 days of a fifth of them. A campaign that also
  comes back to each such address before its 30 days run out keeps those
  counters alive. Over months it nears `R × 2,592,000`, the 30 days of
  attempts that a single 30-day retention held. The per-IP rate limits bound
  each client address's share of `R`. Size Redis for the campaign you expect,
  and alert on its memory use.
- **Run Redis with `maxmemory-policy noeviction`.** When Redis is full it
  then refuses new counts, and so every password sign-in (fail closed). An
  evicting policy (`volatile-*`, `allkeys-*`) would drop counts instead,
  which gives those accounts their free tries again. It would also drop the
  access-token revocation list and the client-assertion replay markers, which
  live in the same Redis.
- **Fail closed.** A Redis error, or a call slower than
  2 s, refuses the attempt with `503` and `Retry-After: 5` before any
  credential is checked, and logs `sign-in failure ladder unavailable` at
  `error`.
- **The hard action.** At 100 consecutive counted failures the password is
  disabled (`user_credentials.disabled_at`), the owner is notified and the
  operator alerted with the `error` log `password disabled by the failure
  ladder`. Every sign-in surface then refuses the password as a wrong one.
  The notice carries a single-use pass to the hosted password reset, which
  goes past the per-address send caps, so someone who keeps the address at
  its send ceiling cannot keep the owner out; the reset ends the disable.
  Only the attempt that disabled it alerts and notifies, not the failures
  after it. It is armed only while the deployment can
  send the password-disabled notice (a mail transport; the `mock` one only
  outside production). Otherwise every failure from the 100th on only logs
  the warning `password failure ladder reached its hard ceiling; the hard
  action is unarmed, so the password stays usable`, with the realm and the
  user. Armed, it reaches only a password whose address its mailbox proved:
  the reset by mail refuses any other, such as an account an operator
  verified, so that account keeps the waits alone, and each failure from the
  100th on logs a warning with `reason: "address_unproved"`. A mark found while the hard action is unarmed is ignored, and the
  next successful sign-in clears it and logs a warning.
- **Recovery codes.** Wrong recovery codes have a counter of their own, keyed
  on the account (`sign-in-ladder:{<realm id>:user:<user id>}:recovery_code`),
  so every transaction and address shares it and a right password does not
  clear it. From 5 failures each attempt waits as above, with no known-IP
  exemption. At 100 in a row the operator is alerted with the `error` log
  `an account's wrong recovery codes reached the ceiling`, with the realm and
  the user, the account is mailed and `user.recovery_codes_failed` is
  recorded, once a day per account; nothing is disabled. A realm that turned
  this notice off (`notices.recoveryCodesFailed`) is sent no mail; the alert
  and the event stay.

#### A stricter ladder for a realm

Two policies of the realm rule its ladder for passwords
([`bruteForce`](/reference/realm-policies/#bruteforce)). Set them on the admin
console's **Brute force** page, through the admin API or in the realm file. A
saved change reaches the next attempt, with no restart, and a shorter longest
wait also shortens the waits that run.

| Policy                      | What it rules                                                      | Range                             | Default |
| --------------------------- | ------------------------------------------------------------------ | --------------------------------- | ------- |
| `bruteForce.maxAttempts`    | The wrong passwords in a row from which each further attempt waits | 1 to 5                            | 5       |
| `bruteForce.lockoutSeconds` | The longest wait, where the doubling stops                         | 900 (15 minutes) to 86400 (a day) | 900     |

- **A realm can only be stricter.** A value past the range is refused with its
  name. Nothing turns the ladder off, and the first wait of 1 second, the
  known-IP exemption and the hard action at 100 are the same in every realm.
- **The bot challenge follows it.** From `maxAttempts` wrong passwords on, a
  sign-in for the address passes the
  bot challenge first, from every client: with 1, one wrong guess of a stranger
  is enough for its owner to meet it.
- **It says nothing about an account.** The numbers are the realm's, so an
  address no account has meets the same waits and answers.
- **It rules passwords alone.** Wrong mailed codes, authenticator app codes and
  recovery codes keep the ladder above, so a strict realm closes no way back to
  an account.
- **A long wait has a price.** Anyone who knows an address can make it wait. Its
  owner still signs in from an address they used lately, unless its skipped
  waits are used up (**Known IPs**), with a passkey, or after a password reset, which ends the count.
- **Redis keeps the counts as long as before:** 30 days from the 5th failure,
  also where the first wait comes sooner, and 2 days below that. Only a longest
  wait over 12 hours lengthens the 2 days, to 4 at most: size Redis for it.

### Per-address send caps

Every code the sign-in engine mails (a verification, confirmation or
recovery code) is counted in Redis before it is sent (ADR-017 Decision 5).
The tiers are fixed, not configurable, and count unknown addresses too:

| Tier                          | Limit             | At the limit                                   |
| ----------------------------- | ----------------- | ---------------------------------------------- |
| Address and end-user IP       | 3/15 min, 10/24 h | the same answer; the mail quietly dropped      |
| Address and FiPA client       | 10/24 h           | `429` with `Retry-After`                       |
| Address (the ceiling)         | 30/24 h           | `429` with `Retry-After`, the operator alerted |
| Address, after a first factor | 30/24 h           | `429` with `Retry-After`                       |
| End-user IP                   | 10/h              | `429` with `Retry-After`                       |
| FiPA client                   | 1,000/h           | `429` with `Retry-After`                       |

- **Known IPs.** From an end-user IP known in the realm, a full per-address
  tier answers every address as a send does, never `429`. The mail then goes
  out only to a verified account that itself signed in from that IP; for any
  other address it is quietly dropped, and at a tier that answers `429`
  elsewhere the account gets the notice below instead, once a day. A code mailed after a correct first
  factor skips the ceiling and counts on its own 30 per 24 hours.
- **The ceiling.** The first refusal at an address's ceiling logs
  `an address met the per-address send ceiling` at `error`, with the realm
  and the address's keyed HMAC (never the address), once per address per
  24 hours. It also mails the account, at most once a day, a notice with a
  single-use link (`GET /auth/pass`), valid 24 hours, that takes one reset
  past the per-address tiers; a registration start at an address with no
  account mails that address a registration link instead. The mailed code is
  still required. A realm cannot switch the notice off. As often, an account
  that exists and is enabled has `user.send_ceiling_reached` recorded, which
  its security log shows.
- **No address in Redis.** The keys start `send-caps:{<realm id>}:` and hold
  the address and the end-user IP as the same keyed HMACs as the ladder's.
  A pass is kept only as its SHA-256 hash.
- **Fail closed.** A Redis error, or a call slower than 2 s, fails the start
  rather than mailing uncounted.

### Round limits

Around the per-account ladder, the sign-in engine counts every round per
end-user IP and per network bucket in Redis (ADR-017 Decision 7). A
credential round (a password, a code, a recovery code or a WebAuthn response)
is counted as failed before its credential is checked, and taken back when
it was right. The Interaction API keys the end-user IP as its rate limits
do: an IPv6 client by its /64. The bucket is the IP's /24, or an IPv6
client's /48.

| Row         | At the soft threshold                                                                                         | At the hard limit                                      |
| ----------- | ------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------ |
| End-user IP | 10 failed rounds in 15 min: one credential round per 30 s, others `429`                                       | 30 failed rounds: every round `429` for 15 min, alerts |
| Bucket      | failures for more than 20 distinct identifiers in 15 min: each IP of it one credential round per 30 s, alerts |                                                        |

- **Alerts.** Crossing a row's threshold logs
  `a sign-in round limit was crossed` at `error`, once per key per window,
  with the realm, the alert (`end_user_ip_blocked`, `ip_bucket_identifiers`)
  and the IP's or the bucket's keyed HMAC, never an address. A client row
  for the first-party login endpoint adds `client_failure_ratio`,
  `client_failure_budget` and `client_rounds` with the client id, once that
  endpoint ships.
- **Development.** A client whose effective environment (the stricter of the
  client's and the realm's ceiling) is `development` meets ten times the
  counts and a tenth of the delays. `staging` keeps the production numbers.
- **No address in Redis.** The keys start `round-limits:{<realm id>}:` and
  hold the end-user IP and its bucket as keyed HMACs under the ladder's
  label. Every key expires with its window.
- **Fail closed.** A Redis error, or a call slower than 2 s, refuses the
  round with `503` and `Retry-After: 5` before any credential is checked.
- **Peer caps stay.** The engine's routes keep their `@fastify/rate-limit`
  caps on the TCP peer.

## Health and Readiness

Every process answers two probes on its public port, whatever its service
roles. Both answer on any host and carry no realm data, and each is
rate-limited per client address to `HEALTH_RATE_LIMIT_MAX` requests per
`HEALTH_RATE_LIMIT_WINDOW` seconds (1000 per 60 by default) unless
`RATE_LIMIT_ENABLED=false`. The counters are kept in the process's memory
rather than in Redis, so the probes answer while Redis does not.

- **`GET /health` is liveness.** It answers `200` while the process serves, with
  the service roles it runs, and checks no dependency:

  ```json
  {
    "status": "ok",
    "timestamp": "2026-11-02T09:00:00.000Z",
    "roles": ["web", "api", "admin", "signer", "delivery"]
  }
  ```

  Point a liveness probe at it. A process whose database is down is still
  alive, and restarting it would not bring the database back.

- **`GET /ready` is readiness.** It runs the checks of the process's roles at
  once, each within 2 seconds, and answers `200` when every one passes, with
  `"status": "ok"`, the roles and each check's result. When one fails it
  answers `503` with a problem document, as every route outside the OAuth
  protocol endpoints answers an error, whose `roles` and `checks` members say
  the same:

  ```json
  {
    "type": "https://docs.qauth.dev/reference/problem-types/#service-unavailable",
    "title": "Service unavailable",
    "status": 503,
    "detail": "A readiness check failed: redis.",
    "instance": "/ready",
    "code": "service_unavailable",
    "trace_id": "req-1a2b3c",
    "roles": ["api"],
    "checks": {
      "database": { "status": "ok" },
      "redis": { "status": "fail", "reason": "timeout" }
    }
  }
  ```

  Point a readiness probe, a load balancer's health check or a Compose
  `healthcheck` at it. The Compose file's `auth-server` service does.

| Check                | Runs on                                                                                      | Passes when                                                                                                                                                                                         |
| -------------------- | -------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `database`           | every role                                                                                   | Postgres answers `SELECT 1`.                                                                                                                                                                        |
| `config_digest`      | every role                                                                                   | This process is in the node list, so a booting node compares its settings with this one's: its last mark as seen is less than two minutes old, and a row it wrote back matches its release's nodes. |
| `redis`              | `web`, `api`, `admin`                                                                        | Redis answers `PING`. It still holds the rate limits and the single-use stores those roles use.                                                                                                     |
| `kek`                | `signer`                                                                                     | The KEK provider reports itself usable and unwraps one stored key for each KEK reference in use. A pass stands for 30 seconds and a failure for 5, as an unwrap may be a call to a KMS.             |
| `signer_certificate` | every process that calls the signer service, while `INTERNAL_TLS_DENIED_CERTIFICATES` is set | The signer service presents no certificate on that list. A signer that is down passes. A result stands for 5 seconds.                                                                               |
| `outbox`             | `delivery`                                                                                   | The event delivery queue can be read.                                                                                                                                                               |

A failed check gives a `reason`: `error` when the dependency refused or failed,
`timeout` when it gave no answer within 2 seconds. The error itself goes to the
log, never to the answer, which any caller can read: the warning
`A readiness check fails: GET /ready answers 503 until it passes` once when a
check starts failing, with the check's name and the error, and an info line
when it passes again. Requests that arrive while a check runs share its run,
and a request that stops waiting at the timeout leaves the run going: a check
runs again only once its last run settled, so a stalled dependency holds one
run of each check, whoever calls `/ready`.

`config_digest` checks this process's own place in the node list, not whether
its settings match the other nodes': a node whose settings differ from a
running node's refuses to boot instead
([Settings every node shares](/operate/service-roles/#settings-every-node-shares)).
It fails while the process cannot mark itself seen in the database, and the
log says so. It also fails when the process's row was removed while it ran,
it wrote the row back, and a node of its release whose settings differ had
joined meanwhile: the error log names the keys, and the check passes again
once the process restarts with the same values. Until the process could
compare with the running nodes after it wrote its row back, the check fails
too.

Whether the signer service is up is not a check of the processes that call it:
while it is down they stay ready, so their JWKS, token verification, `/userinfo` and
introspection keep serving, and what signs answers `503`
([The signer service](/operate/service-roles/#the-signer-service)). Watch
`qauth_signer_refusals_total` and the signer client's log lines instead. A signer
that presents a certificate you denied is another matter: `signer_certificate`
fails until it presents another one
([A leaked certificate](/operate/service-roles/#a-leaked-certificate)).

> ℹ️ **Changed in 0.2.** `/health` used to check Postgres and Redis and answer
> `503` when one was down. It is liveness now and always answers `200` while
> the process serves: move a probe that should take a process out of rotation
> to `/ready`.

## Internal Certificates

These lines are about the certificates of the
[internal listener](/operate/service-roles/#the-internal-listener) and of the
calls to the signer service. The lines of the listener carry
`"listener": "internal"`, and those of the signer client
`"component": "signer-client"`.

| Line                                                                                                            | Level  | Meaning                                                                                                                                                                                              |
| --------------------------------------------------------------------------------------------------------------- | ------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Refused an internal request: INTERNAL_TLS_DENIED_CERTIFICATES lists the peer certificate`                      | `warn` | A listed certificate is still in use. `peer` is its fingerprint and `sans` its names. At most one line a minute per certificate; `suppressed` counts the refusals since the last one.                |
| `A call to the signer service was not sent: INTERNAL_TLS_DENIED_CERTIFICATES lists the certificate it presents` | `warn` | Give the signer another certificate, or correct the list. Its `code` is `server_denied`.                                                                                                             |
| `The internal TLS files cannot be read; …`                                                                      | `warn` | Three reads in a row failed, about 15 seconds. `err.message` names the setting and the file. The process goes on with the certificate it has, which expires. Written once, until the files are back. |
| `The internal TLS files can be read again`                                                                      | `info` | The files are back.                                                                                                                                                                                  |

Alert on `The internal TLS files cannot be read`: once the certificate in use has
expired, the process reaches no other process and none reaches it. A process that
has both the listener and the signer client reads the files for each, so it writes
the last two lines twice.

## Metrics (`GET /internal/metrics`)

QAuth exposes Prometheus metrics in text exposition format at
`GET /internal/metrics` on the internal listener
(`apps/auth-server/src/app/internal/routes/metrics.ts`), never on the public
port. The endpoint includes the default process and runtime metrics of the
Prometheus Node.js client, `@prometheus-io/client` (CPU, memory, file
descriptors, event loop lag and utilization, heap, garbage collection, active
handles and the Node.js version), plus QAuth counters and gauges:

| Metric                                             | Type    | Labels                             | Meaning                                                                  |
| -------------------------------------------------- | ------- | ---------------------------------- | ------------------------------------------------------------------------ |
| `qauth_tokens_issued_total`                        | counter | `type`, `grant_type`               | Tokens issued by type and grant.                                         |
| `qauth_client_secret_checks_shed_total`            | counter | none                               | Client-secret checks refused with 503 because the Argon2 queue was full. |
| `qauth_job_runs_total`                             | counter | `job`, `result`                    | Background job runs by outcome.                                          |
| `qauth_events_oldest_unread_age_seconds`           | gauge   | none                               | Seconds the oldest committed event has been held back from readers.      |
| `qauth_events_telemetry_dropped_total`             | counter | `reason`                           | Event log records not exported; present only when the export is on.      |
| `qauth_events_pending`                             | gauge   | `kind`                             | Event deliveries not finished yet, by delivery route.                    |
| `qauth_events_delivery_lag_seconds`                | gauge   | none                               | Seconds the oldest event that waits for a delivery has waited.           |
| `qauth_events_delivery_attempts_total`             | counter | `kind`, `result`                   | Event delivery attempts by route and result.                             |
| `qauth_events_delivery_signer_held`                | gauge   | none                               | Deliveries this node holds because the signer is unavailable.            |
| `qauth_events_delivery_signer_held_oldest_seconds` | gauge   | none                               | Seconds since this node first held the oldest of them.                   |
| `qauth_events_retention_deleted_total`             | counter | `category`                         | Events the retention job deleted, by category.                           |
| `qauth_events_oldest_age_seconds`                  | gauge   | `category`                         | Seconds since each category's oldest stored event was written.           |
| `qauth_session_cache_lookups_total`                | counter | `result`                           | Browser session cache reads; `hit` over all is the cache hit rate.       |
| `qauth_session_postgres_reads_total`               | counter | `result`                           | Postgres reads of a browser session.                                     |
| `qauth_session_last_seen_writes_total`             | counter | `result`                           | Conditional writes of a browser session's last-seen time.                |
| `qauth_breached_password_checks_total`             | counter | `source`, `result`, `reason`       | Breach-list checks of a password: hits, misses and failed checks.        |
| `qauth_signer_refusals_total`                      | counter | `role`, `operation`, `reason`      | Signer calls the signer service refused a peer.                          |
| `qauth_internal_peer_refusals_total`               | counter | `reason`                           | Requests the internal listener refused a peer with no role.              |
| `qauth_first_party_steps_total`                    | counter | `step`, `outcome`                  | Requests the authorization challenge endpoint answered (experimental).   |
| `qauth_security_notices_total`                     | counter | `notice`, `result`                 | Security notices to the accounts' owners, by what became of each.        |
| `qauth_egress_tls_key_exchanges_total`             | counter | `purpose`, `group`, `post_quantum` | Outbound TLS connections by the key exchange group they negotiated.      |
| `qauth_ml_dsa_backend_info`                        | gauge   | `backend`, `integrity`, `signs`    | The ML-DSA backend of the process; always 1.                             |
| `qauth_ml_dsa_signatures_total`                    | counter | `backend`                          | ML-DSA signatures the process made, of either set, by backend.           |

Label values, as emitted today. The plugin
(`apps/auth-server/src/app/plugins/metrics.ts`) does not constrain them, so treat
each list as **open** — a new call site can add a value without a schema change.

- `type` is e.g. `access`, `refresh`, or `id_jag` (the ID-JAG assertion minted
  by the token-exchange grant). `grant_type` is e.g. `authorization_code`,
  `device_code`, `refresh_token`, `client_credentials`, `token-exchange`, or
  `jwt-bearer`.
- `qauth_client_secret_checks_shed_total` counts the client-secret checks at
  `/oauth/token`, `/oauth/introspect` and `/oauth/revoke` that were answered
  `503` with `Retry-After` before any hash, because `PASSWORD_HASH_QUEUE_LIMIT`
  client-secret checks were already waiting. A steady rise means the host checks
  secrets more slowly than clients present them; see
  [Production considerations](/operate/docker/#production-considerations)
  for `UV_THREADPOOL_SIZE` and the limit.
- `job` is a job's name, e.g. `purge-expired`. `result` is `success`, `failure`
  or `timeout`; see [Background jobs](#background-jobs).
- `reason` on `qauth_events_telemetry_dropped_total` is `queue_full` or
  `export_failed`; see
  [Events as OpenTelemetry logs](#events-as-opentelemetry-logs).
- `kind` is a delivery route, such as `webhook` or `ssf`. `result` on
  `qauth_events_delivery_attempts_total` is `delivered`, `retry` (failed, tried
  again later) or `failed` (failed for good); see
  [Event delivery](#event-delivery).
- `result` on `qauth_session_cache_lookups_total` is `hit`, `miss`, `revoked`
  (a recently ended session's tombstone) or `error` (Redis did not answer, and
  Postgres was read instead). On `qauth_session_postgres_reads_total` it is `ok`
  or `error`; with Postgres not answering, the session counts as absent. On
  `qauth_session_last_seen_writes_total` it is `written`, `skipped` (the stored
  time was recent, usually because another node wrote it first) or `error`.
  `last_seen_at` is written at most once per `SESSION_LAST_SEEN_INTERVAL`
  (60 seconds by default) per session.
- `source` on `qauth_breached_password_checks_total` is the realm's
  `password.breachListSource`, `local` or `k_anonymity` (a realm set to `off`
  checks nothing and counts nothing). `result` is `listed`, `not_listed` or
  `failed`; `reason` is empty but on a failure, where it is `not_configured`
  (the deployment did not set up the realm's source), `list_not_loaded` (the
  local list has not loaded), `lookup_blocked` (the egress client refused the
  range host), `lookup_failed` or `bad_response`. A failed check never blocks a
  sign-in, a password update or a registration; each one is also written as the
  `user.password_breach_check_failed` event.
- `qauth_signer_refusals_total` counts on the process that serves the signer
  service, while the roles are split. `role` is the caller's role, from its
  certificate: `web`, `api`, `delivery` or `admin`. `operation` is the signer
  operation, such as `signJws` or `getCookieSecrets`. `reason` is
  `not_allowed` (the role's grant does not cover the call), `rate_limited`
  (the peer called faster than its rate) or `in_flight` (the peer had as many
  calls running as one peer may). A rise of `not_allowed` means a
  process calls as another role than it serves: check that each certificate's
  SAN maps to its process's role in `INTERNAL_PEER_ROLES`.
- `qauth_internal_peer_refusals_total` counts the requests that the internal
  listener answered `403` because their peer has no role there. `reason` is
  `unknown` (no SAN of the certificate is in `INTERNAL_PEER_ROLES`), `ambiguous`
  (its SANs map to two roles), `denied` (`INTERNAL_TLS_DENIED_CERTIFICATES` lists
  the certificate) or `no_certificate` (without the internal TLS files, a request
  that does not come from a loopback address). A rise of `denied` means that
  somebody still uses a certificate you denied: a process that did not get its new
  one, or whoever has the leaked key.
- `qauth_security_notices_total` counts the
  [security notices](/operate/security-notices/). `notice` is the notice's name
  in the account API's notification preferences, such as `password_changed` or
  `new_device`. `result` is `sent` (the mail transport took the mail),
  `failed` (it refused it, or the server cannot send the realm's mail),
  `switched_off` (the realm turned this notice off) or `no_address` (the
  account has no contact address, so only its security log says it). A rise of
  `failed` means people are not told of changes to their accounts: check the
  realm's mail transport. Codes, and the other mails that are no notice, are not
  counted.
- `qauth_first_party_steps_total` counts the requests the experimental
  authorization challenge endpoint answered, while `FIRST_PARTY_LOGIN_ENABLED`
  is on (see [First-party login](/integrate/first-party-login/)). `step` is
  the step the request started or answered: `initial` for a request that
  starts a sign-in, the step's name (`password`, `email_code`, …) for one
  that names the step it answers, `continued` for any other that presents an
  `auth_session`. `outcome` is `code` for an issued code,
  `insufficient_authorization` for a next step or a rejected answer, and
  otherwise the answer's `error` code: `redirect_to_web`, `invalid_request`,
  `invalid_client`, `invalid_session`, `unauthorized_client`,
  `unsupported_response_type`, `invalid_scope`, `invalid_target`,
  `unmet_authentication_requirements`, `login_required` or
  `temporarily_unavailable` (a throttle, a client secret check shed while the
  password hashing queue is full, or a store the round needs unavailable). A
  rise of `redirect_to_web` against `code` means apps send users to the
  browser more than they sign them in.
- `qauth_egress_tls_key_exchanges_total` counts every TLS connection the
  egress client made (webhooks, client metadata documents, upstream OpenID
  Connect, JWKS and status-list fetches), by the call's `purpose` and the
  `group` its key exchange negotiated: `X25519MLKEM768`, `X25519`,
  `prime256v1`, `secp384r1`, `secp521r1`, `none` (TLS 1.2 RSA key transport),
  `unknown` or `other`. `post_quantum` is `true` for `X25519MLKEM768` only. A
  remote server without ML-KEM still answers and is counted under its
  classical group; the server logs each such host once an hour. See
  [TLS key exchange](/operate/tls-key-exchange/).
- `qauth_ml_dsa_backend_info` names the backend the boot chose: `backend` is
  `native` (the native binding) or `typescript` (`@noble/post-quantum`),
  `integrity` is the binding's checksum check, `verified` or `unverified`, or
  `none` for the TypeScript backend, and `signs` is `true` on a process that
  signs ML-DSA-65 (it holds the `signer` role and `SIGNING_ALGORITHM_MODE`
  enables ML-DSA-65). `qauth_ml_dsa_signatures_total` counts the signatures by
  the same `backend`, ML-DSA-65 and ML-DSA-87 ones together (#1198). A process that signs uses the TypeScript backend only
  with `ML_DSA_BACKEND=typescript`, so on a deployment that runs the image, a
  rise under `typescript` is worth an alert. Both are present only on a
  process started from the server's entry point.

### Who can read the metrics

The public port does not serve them: `GET /metrics` there answers `404`, on
every host. Each process serves its own metrics on its internal listener, which
runs on every process while `METRICS_ENABLED` is on (the default), on
`INTERNAL_HOST` and `INTERNAL_PORT` (`127.0.0.1`, port `3443`, by default). The
listener is not routed by host, so a scraper reaches each process by its
address and needs no realm host.

- **With the internal TLS files** (`INTERNAL_TLS_CERT_PATH`,
  `INTERNAL_TLS_KEY_PATH`, `INTERNAL_TLS_CA_PATH`), the listener serves mutual
  TLS only. Issue the scraper a client certificate from the internal CA and map
  its SAN to `metrics` in `INTERNAL_PEER_ROLES`, for example
  `{"spiffe://example.org/prometheus":"metrics"}`. A `metrics` peer may read
  the metrics and nothing else, and a peer with another role gets `403` there.
  A process whose service roles are split must have the files, and refuses to
  boot without a peer to admit: map a scraper, or set `METRICS_ENABLED=false`
  where no scraper reads that process.
- **Without them**, a single process (every role, the default) serves plain
  HTTP, and only on a loopback address. A request from a loopback address reads
  the metrics, and any other request is refused. A scraper on the same host, or
  in the same network namespace such as a sidecar, reads
  `http://127.0.0.1:3443/internal/metrics`. With `INTERNAL_HOST` set to any
  other address and no TLS files, the process refuses to boot. Loopback is the
  only proof of who calls here: a proxy on the host or in the pod that forwards
  outside traffic to a loopback address, as some service-mesh sidecars do, makes
  every caller it forwards a local one. Behind such a proxy, give the listener
  the TLS files and a `metrics` peer.

The route has no rate limit. The listener refuses every caller without a role
before any route, and a scraper polls at its own interval.
`METRICS_ENABLED=false` removes the route, and on a process that has no other
use for the internal listener, the listener too.

> ℹ️ **Under Docker Compose these reach the container, but only because they
> are listed.** The `auth-server` service in `docker-compose.yml` declares an
> explicit `environment:` map and no `env_file:`, so that map is an
> **allowlist**: only the variables named in it are forwarded. Every variable
> on this page is on it, as a bare `VAR:` entry, a null value that Compose
> resolves from `.env` (or the shell) and omits entirely when unset, so an
> unset variable still falls through to its schema default.
> `METRICS_ENABLED=false` in `.env` therefore does unregister
> `GET /internal/metrics`. By default the metrics answer on
> `http://127.0.0.1:3443/internal/metrics` inside the container only. A
> scraper in another container needs `INTERNAL_HOST`, the internal TLS files
> and `INTERNAL_PEER_ROLES` in `.env`, and an override file that mounts the
> TLS files. See [Docker](/operate/docker/#environment-variables).

### Event store lag

The event store hands an event to its readers only once every transaction
older than the event has ended, so a reader never skips an event that commits
late. The price is lag: a transaction left open holds back every event written
after it began, until it ends. That holds for any transaction that has written
something, on any database of the same Postgres server.

`qauth_events_oldest_unread_age_seconds` is how long the oldest event held back
this way has waited. It is read from the database at each scrape and is 0 in
normal operation. If the read fails, the gauge shows `NaN` and the auth server
logs a warning. A value that keeps growing points at a long-running
transaction; this query lists the open ones that hold readers back, oldest
first:

```sql
SELECT pid, datname, xact_start, state, query
FROM pg_stat_activity
WHERE backend_xid IS NOT NULL
ORDER BY xact_start;
```

### Event delivery

The delivery role hands every event to every destination of a delivery route,
such as a webhook subscription, at least once and with the event's own id. It
runs in the auth server, beside the other roles. Its routes are webhooks, the
[SSF transmitter](/operate/ssf-transmitter/)'s streams and back-channel logout.

A delivery that fails is tried again after 30 seconds, then after twice as long
each time, at most 6 hours, less up to 20% at random. After the last of its 12
attempts it ends `failed` and stays in the delivery history.
`EVENT_DELIVERY_MAX_ATTEMPTS`, `EVENT_DELIVERY_RETRY_INITIAL_DELAY` and
`EVENT_DELIVERY_RETRY_MAX_DELAY` change the schedule (see
[Configuration](/operate/configuration/)). A destination that is down holds
only its own deliveries: the others go on.

- `qauth_events_pending{kind}` counts the deliveries not finished yet. It grows
  while a destination fails and falls as the retries succeed or run out.
- `qauth_events_delivery_lag_seconds` is how long the oldest event that waits
  for a delivery has waited, the time before the role picked it up included.
  It is 0 while no route has a destination, and about a second in normal
  operation.
- `qauth_events_delivery_attempts_total{kind,result}` counts the attempts. A
  rising `result="failed"` rate means destinations that stay down past the last
  retry.
- `qauth_events_delivery_signer_held` counts the deliveries this node holds
  because the signer is unavailable, and
  `qauth_events_delivery_signer_held_oldest_seconds` is how long it has held
  the oldest. Such a hold spends no attempt, so it never ends in `failed`: the
  role warns at the first hold of a delivery and every 15 minutes while it
  lasts. Alert when the oldest stays above a few minutes.

The pending and lag gauges are read from the database at each scrape; a failed read shows
`NaN` and logs a warning. To see which destinations fail and why:

```sql
SELECT destination_kind, destination_id, status, count(*),
       max(attempt_count) AS attempts, max(last_status_code) AS last_status,
       max(last_error_class) AS last_error
FROM event_deliveries
WHERE status <> 'delivered'
GROUP BY 1, 2, 3
ORDER BY 4 DESC;
```

### Event retention

A realm keeps its user events 90 days and its admin events 365 days by
default. Admin events are never kept fewer than 90 days. Both values are realm
policy, stored on the realm row (`realms.user_event_retention_days`,
`realms.admin_event_retention_days`). `EVENT_RETENTION_USER_DAYS` and
`EVENT_RETENTION_ADMIN_DAYS` only seed a new realm's values: changing them
later leaves existing realms as they are (see
[Configuration](/operate/configuration/)). Change an existing realm's
retention on the admin console's **Event retention** page, or through the
admin API: `retention.userEventDays` and `retention.adminEventDays` of
`realms.policies.update` ([Realm policies](/reference/realm-policies/)).
Neither takes an admin retention below 90 days, and the row refuses one too.

The `event-retention` job runs every hour, on one node at a time. It deletes a
realm's events once they are older than the realm's retention and every
enabled delivery destination has finished them, as `delivered` or `failed`. A
destination that is down holds its events back only until its retries run out.
A disabled destination holds nothing back. Readers of the event API are not
waited for: one that falls behind retention has to start again. The job
deletes the oldest events first, at most 1000 per transaction. A trigger on
`events` moves the category's mark (`event_retention_marks`) forward to the
newest event each deleting statement removes, in its transaction, and the
event API answers a cursor before the mark 410 `cursor_expired`
([Reading events](/integrate/reading-events/)).

Admin events go only from the start of a realm's chain, and the newest one
always stays. Before the job deletes admin events, it checks each one against
the one before it. In the same transaction, it stores the last one it deletes
as the realm's chain anchor (`event_chain_anchors`). The chain check then
starts from the anchor. If an old admin event was changed, the job keeps it and
every admin event after it, and logs an error. The chain check reports the
change.

- `qauth_events_retention_deleted_total{category}` counts the events deleted.
- `qauth_events_oldest_age_seconds{category}` is how old each category's
  oldest event is. With the default retention it stays near 90 days for `user`
  and 365 days for `admin`. A value well past the retention means the job does
  not run, or a destination holds events back:
  `qauth_job_runs_total{job="event-retention"}` and the delivery metrics above
  tell which. It is read from the database at each scrape. A failed read shows
  `NaN` and logs a warning.

The database holds these limits too. Where each role has a
[database user of its own](/operate/topology/#one-user-per-role), no role may
delete from `events` or write `event_chain_anchors`. The `delivery` role reads
both and deletes through one function, `events_delete_expired`, which:

- takes the days from the realm's row, and never fewer than 90 for admin events
  and 1 for user events, also for a realm that no longer exists;
- counts them from the database's clock, so a node whose clock runs ahead deletes
  nothing early;
- takes admin events only from the start of the chain, each linked to the one
  before it, never the newest, and moves the anchor to the last one it deletes.

The function cannot check an event's content against its hash, or whether every
destination has finished it: the job does both before it calls the function.

The `delivery` role gets these rights with its others
([One user per role](/operate/topology/#one-user-per-role)). For a database user of
its own that only runs the job, `eventRetentionGrantStatements()` in
`@qauth-labs/infra-db` gives them. Do not apply that one to the `delivery` role's
user: it takes away the rights that delivery needs.

The function limits the role, not the owner of the tables. While a deployment runs every
role as one database user, that user is the owner and can delete any event, so
keep the chain's head outside the database
([Admin event chain](#admin-event-chain)).

### Approval retention

An approval for a security operation ([API conventions](/reference/api-conventions/#approvals))
expires 5 minutes after it is filed. Once it is closed (used, denied, withdrawn or expired) the
server keeps its row in `admin_approvals` for 90 days after that expiry, so an admin still finds a
past request in the approvals list. Then the `approval-purge` job deletes it
([Background jobs](#background-jobs)). The job never deletes an approval that is still open. The 90
days are a constant, the fewest days a realm may keep its admin events: no environment key and no
realm policy changes them.

**Deleting the account that filed an approval deletes the approval with it**, at once and whatever
its age. So does deleting that account's realm, or the realm the approval acts on. When you
investigate an account that filed requests, copy its rows out before you delete the account.

Once the row is gone, the admin audit log (`admin_audit_log`), from which no job deletes, still
holds:

- the filing: who asked, for which operation, with which path parameters and query, and the reason;
- each approval and denial: who decided and when, and the credential an approval was given with;
- the run: what it changed, with every secret masked, and the approval's `op_hash` as
  `request_digest`.

**What the approver was shown goes with the row.** The log holds neither `display`, the operation as
the approval page showed it, nor the request's body. For a request that was used, the run's own row
says what changed. For one that was denied, withdrawn or left to expire, what its body asked for,
such as the role a refused grant named, is then in no record. The admin API answers `display` only
while an approval is open, so read it from the table. If an investigation or a compliance rule needs
it for longer, copy the rows out before their 90 days are over.

### Admin event chain

An admin event records a change made by an administrator, a service account or
an operator on the server host: what changed, as a diff with every secret value
`***`, and the approvals the change ran on (see
[Admin events](/reference/events/#admin-events)). Admin events are always on; no
environment key and no realm setting turns them off. The
[admin API](/reference/admin-api/) writes most of them.

A realm's admin events form a hash chain: each stores the hash of the one
before it. Check a realm's chain from a host that holds the database
credentials:

```bash
DATABASE_URL=postgresql://qauth:pw@db:5432/qauth \
  pnpm --dir libs/infra/db exec tsx src/scripts/verify-event-chain.ts --realm=<realm name>
```

`pnpm nx run infra-db:events:verify-chain -- --realm=<realm name>` runs the same
check, but Nx reports every failure as exit code `1` and prints lines of its
own, so a monitor uses the command above.

The command only reads, so run it as a database role that may read the
`events` and `event_chain_anchors` tables, such as their owner; a role given
only the event writer's grants cannot. Once the retention job has deleted a
realm's oldest admin events, a full check starts from the realm's chain anchor
and prints it as the point it verified from. A kept head that retention has
since deleted is replaced by the anchor in the same way. `--realm-id=<uuid>` names a realm that no longer exists, and `--json`
prints the report as JSON. Its exit code tells a broken chain from a check
that could not run, so a monitor does not report a database outage as
tampering:

| Exit code | Meaning                                                                                                        |
| --------- | -------------------------------------------------------------------------------------------------------------- |
| `0`       | Every admin event verifies. It prints the chain's head.                                                        |
| `1`       | The chain breaks. It prints the first event that was changed, or that follows one that was removed.            |
| `2`       | A usage error: an unknown flag, a missing realm, or no `DATABASE_URL`. Nothing was read.                       |
| `3`       | The check could not run: the database is unreachable or failing, or no realm and no event has the realm given. |

With exit code `3` the reason is on standard error and nothing is on standard
output. The command waits 10 seconds for a connection.

The chain shows a changed or removed event, but not a chain rewritten from
some event to the end, or the newest events cut, by someone who can write the
database. Keep the head it prints somewhere outside the database, and run the
next check from it with `--from-seq=<seq> --from-hash=<hex>`. That run first
checks that the kept head is still there with the same hash, so it fails when
the chain was cut back to before the kept head or rewritten up to it. Then it
checks the events after the kept head, as a full check does. It does not read
the events before the kept head: one event changed there shows only in a full
check, without `--from-…`, so run both. And as in a full check, events after
the kept head that were rewritten to the end, or cut, leave no break: keep each
new head it prints.

### Example Prometheus scrape config

```yaml
scrape_configs:
  - job_name: qauth-auth-server
    scheme: https
    metrics_path: /internal/metrics
    tls_config:
      ca_file: /etc/prometheus/qauth-internal-ca.crt
      cert_file: /etc/prometheus/prometheus.crt
      key_file: /etc/prometheus/prometheus.key
    static_configs:
      - targets: ['auth-server:3443']
```

The scraper presents `prometheus.crt`, whose SAN `INTERNAL_PEER_ROLES` maps to
`metrics`, and checks the server's certificate against the internal CA. That
certificate must name the host the scraper dials, `auth-server` above, or set
`tls_config.server_name` to a name it does carry. For the scraper to reach
another container, `INTERNAL_HOST` must be an address it can reach, such as
`0.0.0.0`. A scraper beside a single process with no TLS files, in its network
namespace, needs only `targets: ['127.0.0.1:3443']` with the default
`scheme: http`.

## Events as OpenTelemetry Logs

QAuth can send every event it records to your own OpenTelemetry collector, as
one log record per event, over OTLP/HTTP. The
[event reference](/reference/events/) lists the event types. The export is off
by default.

It is telemetry, with no delivery guarantee. A record can be dropped, and a
crash between the moment an event commits and the moment it is sent loses that
record. The event itself is never lost: it stays in the event store either way.
Build anything that must see every event on the event store, not on this
export.

### Turning it on

Set the switch and point the exporter at your collector's OTLP/HTTP port:

```sh
OTEL_EVENTS_ENABLED=true
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318
# Optional:
OTEL_SERVICE_NAME=qauth-auth-server
OTEL_EXPORTER_OTLP_HEADERS=x-api-key=<URL-encoded key>
```

The export reads the standard OpenTelemetry exporter variables, with their
standard meaning. The
[configuration reference](/operate/configuration/#advanced-keys) lists each
one.

- `OTEL_EXPORTER_OTLP_ENDPOINT` is the collector's base URL, and the export
  appends `/v1/logs` to it. `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` is a full URL,
  used as it is. With neither set, the export sends to
  `http://localhost:4318/v1/logs`.
- `OTEL_EXPORTER_OTLP_HEADERS` holds headers such as a collector API key, as
  URL-encoded `name=value` pairs separated by commas. The configuration page
  treats it as a secret.
- `OTEL_EXPORTER_OTLP_TIMEOUT` is how long one export may take, its retries
  included: 10000 ms by default, an hour at most. `OTEL_EXPORTER_OTLP_COMPRESSION`
  is `gzip` or `none`.
- `OTEL_EXPORTER_OTLP_CERTIFICATE` names a PEM file of CA certificates for a
  collector behind TLS with a private CA. `OTEL_EXPORTER_OTLP_CLIENT_CERTIFICATE`
  and `OTEL_EXPORTER_OTLP_CLIENT_KEY` name the client certificate and key for
  mutual TLS.
- Each of these has a `LOGS_` form (`OTEL_EXPORTER_OTLP_LOGS_HEADERS` and so on)
  that wins over the general one. The two header lists are merged.
- `OTEL_SERVICE_NAME` sets the records' `service.name` (`qauth-auth-server` by
  default). `OTEL_RESOURCE_ATTRIBUTES` is not read.

When the export is on, the server checks these values at boot: a malformed
URL, header list, timeout or compression refuses to start, with the variable's
name in the error, and so does a TLS file the process cannot read, or a client
certificate set without its key or a key without its certificate. The
exporter would otherwise drop an unreadable CA file without a word and trust
the public CAs instead. The error never repeats a header value. When the
export is off, the server leaves them alone. They are process-wide, and another
OpenTelemetry component of yours may read them.

The records are JSON-encoded OTLP (`http/json`). `OTEL_EXPORTER_OTLP_PROTOCOL`
is not read, and gRPC is not supported. The OpenTelemetry Collector's `otlp`
receiver accepts JSON on its HTTP port:

```yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
exporters:
  debug: {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [debug]
```

The collector is your own, and it often sits on a private network. So the export
does not go through QAuth's SSRF-safe egress client, which guards the
destinations that clients and users register; ADR-019 Decision 8 records this
as its one exception. Its destination comes only from these variables, never
from a realm admin, a client or a user. Point the endpoint only at a collector
you run.

Under Docker Compose every variable above is forwarded to the `auth-server`
container. A certificate or key variable names a path inside the container, so
mount the file too.

### What a record holds

| Part of the record | Value                                                                                              |
| ------------------ | -------------------------------------------------------------------------------------------------- |
| Body               | The event envelope as a JSON string, the same document the event store holds.                      |
| Event name         | The event type, such as `urn:qauth:event:user.signed_in:v1-rc.0`.                                  |
| Timestamp          | The event's `time`.                                                                                |
| Severity           | The type's severity: `info` is INFO (9), `warning` is WARN (13), `critical` is ERROR2 (18).        |
| Severity text      | The type's severity as written in the registry: `info`, `warning` or `critical`.                   |
| Trace and span id  | Those of the span active when the event committed, when the process has one.                       |
| Resource           | `service.name` from `OTEL_SERVICE_NAME`, and the OpenTelemetry SDK's `telemetry.sdk.*` attributes. |
| Scope              | `qauth.events`.                                                                                    |

Every record carries these attributes:

| Attribute              | Value                                                                                             |
| ---------------------- | ------------------------------------------------------------------------------------------------- |
| `qauth.event.id`       | The event id, a UUIDv7. It is the same id on every route an event takes.                          |
| `qauth.event.type`     | The event type.                                                                                   |
| `qauth.event.category` | `user` or `admin`.                                                                                |
| `qauth.realm`          | The id of the realm the event happened in.                                                        |
| `qauth.subject.id`     | The subject's id, when the event has a subject.                                                   |
| `qauth.client.id`      | The `client_id` of the client the request came through, when there was one.                       |
| `qauth.request.id`     | The request id echoed on `REQUEST_ID_HEADER`, when no span is active and the event has a request. |

QAuth starts no traces itself. A record carries a trace id only when the
process runs an OpenTelemetry tracing setup of yours, such as the Node.js
auto-instrumentation loaded with `--require`, that made a span active for the
request. Otherwise `qauth.request.id` links the record to the request's log
lines (`reqId`) and to the `trace_id` of an error response.

A record holds what the event holds and nothing more. The event store refuses
an event that carries a password, a token, a key or a value shaped like one,
and the export checks every event against the same rules before it queues the
record. The export adds no masking of its own. On events that a person's own
request caused, the body includes the request's IP address and `User-Agent`,
as the event store does. An admin event's `diff` carries the before and after
values an admin changed, a contact address included, and a field an event type
declares as personal data goes out as it is stored. Your collector and the
storage behind it then hold that personal data, and how long they keep it is
yours to set: the event store's retention does not reach the exported copy.

### Queue, drops and limits

Export never fails a request, and a request never waits for the collector.
When an event commits, the request builds its record and puts it in a queue
in memory. The server sends the queue's records later, on its own:

- The queue holds up to 2048 records. When it is full, each new record pushes
  out the oldest one, so a collector that comes back receives the latest
  events.
- Records go out in batches of up to 512, one batch at a time. A batch leaves
  once 512 records wait, or a second after the first of them arrived. Records
  that arrive while a batch is out wait for it to end.
- A batch the collector refuses, or that cannot be sent before
  `OTEL_EXPORTER_OTLP_TIMEOUT`, is dropped after the exporter's own retries.
  It is not sent again. If an export has not reported 5 seconds after that
  timeout, its batch is given up and the next one goes out.
- When the server stops, it spends up to 5 seconds sending what is queued. It
  logs how many records were left unsent, and drops them.

`qauth_events_telemetry_dropped_total` counts the records the queue gives up.
`reason="queue_full"` counts records pushed out of a full queue, and
`reason="export_failed"` counts records in batches that failed or were given
up. The server logs two other losses instead of counting them: the records
left at shutdown (a warning), and an event that fails the event contract,
which the event store's own check already keeps out (an error). The counter
is in the metrics only while the export is on. A rule like this one tells you
when records keep being dropped for 15 minutes, as they are when the collector
falls behind or cannot be reached; a single burst, such as a collector
restart, does not fire it:

```yaml
- alert: QAuthEventExportDropping
  expr: increase(qauth_events_telemetry_dropped_total[5m]) > 0
  for: 15m
  labels:
    severity: warning
  annotations:
    summary: 'QAuth is dropping event log records'
    description: 'The OpenTelemetry collector refuses or does not answer QAuth exports.'
```

## Background Jobs

The auth server runs periodic jobs in its own process
(`apps/auth-server/src/app/jobs/`). Every node runs the jobs of its
[service roles](/operate/service-roles/), which are all of them unless you split
the roles, and each job runs on one node at a time. The exception is a run that keeps
going past its time limit (below): it can overlap the next node's run, which is
why every job must be safe to repeat.

| Job                      | Interval   | Time limit | What it does                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| ------------------------ | ---------- | ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `purge-expired`          | 1 hour     | 5 minutes  | Deletes expired authorization codes, email verification tokens and OID4VP requests, each refresh-token family whose every token has expired, and each CIMD client that obtained no token within a day of being stored and that nothing refers to.                                                                                                                                                                                                                                                                                                                                                                                                 |
| `event-retention`        | 1 hour     | 5 minutes  | Deletes each realm's events once they are older than the realm keeps them and every enabled delivery destination has finished them (see [Event retention](#event-retention)).                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `approval-expiry`        | 1 minute   | 1 minute   | Marks each approval for a security operation that expired unused as `expired`, and overwrites its nonce (see [Admin API](/reference/admin-api/#approvals)).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `approval-purge`         | 1 hour     | 5 minutes  | Deletes each closed approval for a security operation 90 days after it expired (see [Approval retention](#approval-retention)).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `ssf-subject-sweep`      | 1 hour     | 5 minutes  | Deletes each SSF user subject whose receiver is no longer related to the user, once every event about the user has reached the stream (see [SSF transmitter](/operate/ssf-transmitter/#register-a-receiver)).                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `ssf-poll-set-expiry`    | 1 hour     | 5 minutes  | Deletes each event of an SSF poll stream its receiver did not acknowledge within seven days, and logs a warning for each stream that lost any (see [SSF transmitter](/operate/ssf-transmitter/#poll-for-events)).                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `agent-ledger-purge`     | 1 hour     | 5 minutes  | Deletes the agent token ledger, the record of every token minted in an Authority Tree, `AGENT_LEDGER_RETENTION_DAYS` (90 by default) after each token expired: a tree that ended whole, and of one that goes on all but its first row and the rows above an unexpired token. It also deletes the records of what was ended in a tree, as long after they were written, those of the requests for a credential of another platform, as long after the credential expired or the request was refused, and what was reported of its agents' actions: with the tree, or as long after the report came. It runs with `AUTHORITY_TREE_ENABLED` off too. |
| `agent-denylist-repair`  | 10 seconds | 10 seconds | Puts every token of an Authority Tree that was ended and has not expired on the revocation denylist in Redis again, so a write that failed and a Redis that lost its data both heal. While Redis takes no write it fails, and is logged and counted, every ten seconds. It runs with `AUTHORITY_TREE_ENABLED` off too.                                                                                                                                                                                                                                                                                                                            |
| `agent-end-announcement` | 1 second   | 1 second   | Records the events `agent.tree_revoked` and `agent.node_revoked` for each end in an Authority Tree that nobody was told of yet (`announced_at` in `agent_tree_ends`), each once: a receiver of the [SSF transmitter](/operate/ssf-transmitter/) gets them as `session-revoked`. A request that ends a tree itself records them at once, and the job does the rest. Since it runs so often, the start and the end of a run are logged at `debug`. It runs with `AUTHORITY_TREE_ENABLED` off too.                                                                                                                                                   |
| `realm-sign-out`         | 1 minute   | 1 minute   | Takes over a [realm-wide sign-out](/reference/admin-api/#realm-sessions) that has not moved for a minute because its process stopped, and goes on with it.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `interaction-expiry`     | 1 minute   | 1 minute   | Records each browser ceremony that expired before it finished, as an `interaction.expired` event, and clears what Redis still holds of it.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `session-expiry`         | 5 minutes  | 5 minutes  | Marks each browser session past its end as expired or idle, so the apps it served hear of it.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `session-purge`          | 1 hour     | 5 minutes  | Deletes each browser session `SESSION_RETENTION_DAYS` (30 by default) after it ended.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| `key-rotation`           | 1 hour     | 5 minutes  | Creates each realm's next key when one is due, and switches to it once its window has run (see [The scheduled rotation](/operate/keys/#the-scheduled-rotation)).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `webhook-secret-overlap` | 1 minute   | 1 minute   | Ends the overlap of a rotated webhook secret once its time has come, so only the new secret signs (see [Rotating the secret](/integrate/webhooks/#rotating-the-secret)).                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |

How a run is placed:

- Runs are aligned to the interval on the wall clock: `purge-expired` runs once
  per clock hour. Each node wakes at a random point in the first 10% of the
  interval, at most 5 minutes in, so the nodes do not query the database
  together.
- The first node to wake takes a Postgres advisory lock named after the job, and runs the job. It keeps the lock until twice that
  wake window has passed (10 minutes past the hour for `purge-expired`), so the
  nodes that wake after it skip that interval. The second window allows for
  clock skew between nodes: keep their clocks synchronised (NTP). A node that
  only gets the lock after that time skips the interval too.
- The locks a node holds share one connection of the server's pool
  (`DB_POOL_MAX`, 20 by default), from the first lock taken until the last is
  released. The jobs' own queries use others. If that connection drops, every
  job running on it stops and runs again at its next interval. The server refuses to start with
  `DB_POOL_MAX` below 2, where the lock would leave no connection for requests.
- The lock is a session-level lock, so a connection pooler in transaction mode
  between QAuth and Postgres (for example PgBouncer with
  `pool_mode = transaction`) cannot hold it.

What happens when a run goes wrong:

- A run that fails or reaches its time limit is logged and counted, and runs
  again at the next interval. There is no retry queue: every job is safe to
  repeat. A run is told to stop at its limit; a database statement it has
  already sent runs until it ends or meets the
  [database's own limit](/operate/database-limits/).
- When a node dies or loses its database connection during a run, Postgres
  drops the lock, and another node takes the job at its next interval. Postgres
  notices at once when the node's process exits. A host that vanishes without
  closing its connection keeps the lock until the database server's TCP
  keepalive (`tcp_keepalives_idle` and the settings next to it) gives up on the
  connection.
- On `SIGTERM` or `SIGINT` the server tells running jobs to stop and waits up to
  5 seconds for them. Then it closes the database pool, which waits for a
  statement a job has already sent, so shutdown can take longer than that.

Each log line carries the job's name as `job`: `job run started`,
`job run finished` with `durationMs`, `job run failed` with `err`, and
`job run exceeded its time limit and was stopped`. A node that skips a run
because another node holds the lock logs `job run skipped: another node holds
its lock` at `debug`. `qauth_job_runs_total` counts the runs; a skipped run is
not counted, and a lock that cannot be taken, for example because the database
is unreachable, counts as a `failure`.

## Alerting (Optional)

QAuth does not ship an alerting stack. The following Prometheus Alertmanager
rules are recommended starting points; tune thresholds to your traffic. They
assume the `auth-server` is also instrumented for HTTP status codes (e.g. via a
proxy exporter or `http_requests_total`-style metric).

No metric counts sign-ins. For a spike of refused ones, a possible
credential-stuffing or brute-force attack, alert on:

- the `error` log line `a sign-in round limit was crossed`, which QAuth writes
  once per client address or network and window ([Round limits](#round-limits));
- the `error` log line `password disabled by the failure ladder`
  ([the failure ladder](#per-account-failure-ladder));
- the rate of `urn:qauth:event:user.sign_in_failed:v1-rc.0` against
  `urn:qauth:event:user.signed_in:v1-rc.0`, in the log store that receives the
  [event export](#events-as-opentelemetry-logs), where each record carries its
  type as `qauth.event.type`.

```yaml
groups:
  - name: qauth-auth-server
    rules:
      # Elevated server errors (requires an HTTP status metric at the proxy/app).
      - alert: QAuthHigh5xxRate
        expr: |
          sum(rate(http_requests_total{job="qauth-auth-server",status=~"5.."}[5m]))
            /
          clamp_min(sum(rate(http_requests_total{job="qauth-auth-server"}[5m])), 1) > 0.05
        for: 5m
        labels:
          severity: critical
        annotations:
          summary: 'High 5xx error rate on QAuth'
          description: 'More than 5% of requests are returning 5xx for 5 minutes.'

      # The scrape target is down.
      - alert: QAuthInstanceDown
        expr: up{job="qauth-auth-server"} == 0
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: 'QAuth auth-server is down'
          description: 'Prometheus cannot scrape {{ $labels.instance }}.'
```

### Wiring Alertmanager

1. Add the rules above to a file referenced by `rule_files:` in `prometheus.yml`.
2. Point Prometheus at Alertmanager under `alerting.alertmanagers:`.
3. Configure Alertmanager receivers (email, Slack, PagerDuty, ...) and routing.
4. Reload Prometheus (`SIGHUP` or `POST /-/reload`) and verify under
   **Status → Rules** and **Alerts**.

## See also

- [Docker](/operate/docker/) — running the stack this endpoint is served from.
- [Environment-Aware Authorization](/operate/environment-authorization/) — how `environment` affects rate limits referenced above.
