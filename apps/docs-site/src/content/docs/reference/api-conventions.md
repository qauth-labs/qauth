---
title: API conventions
description: The rules every route of the admin, account and developer APIs follows — paths, names, errors, paging, concurrency, OpenAPI extensions and versioning.
sidebar:
  order: 3
lastVerified: '2026-12-31'
---

QAuth has three API families: admin, account and developer
([ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/), Decision 7).
Every route of the three follows the rules on this page. The rules are part of the 1.0 stability
contract ([ADR-018 §5](/reference/records/adr/018-1-0-scope-and-stability/)), so they are fixed
before the families' first route. A test enforces them over the generated OpenAPI document
([Enforcement](#enforcement)).

The Interaction API (`/interaction/v1-rc.0`) reuses these rules, with the differences its own
page lists: its problem documents carry no prose, and its steps keep the names of the step grammar
([Interaction API](/reference/interaction-api/)). The OAuth protocol endpoints do not: they keep
the shapes their specifications define ([Errors](#errors)). The error format of [Errors](#errors)
is not limited to the families: every route that is not an OAuth protocol endpoint answers it.

## The three families

| Family    | Caller    | Path prefix          | Audience                          |
| --------- | --------- | -------------------- | --------------------------------- |
| admin     | Operator  | `/admin/v1-rc.0`     | `urn:qauth:aud:admin:v1-rc.0`     |
| account   | End user  | `/account/v1-rc.1`   | `urn:qauth:aud:account:v1-rc.1`   |
| developer | Developer | `/developer/v1-rc.1` | `urn:qauth:aud:developer:v1-rc.1` |

- The major version is in the path. Until QAuth 1.0.0 it is a release candidate, `v1-rc.<M>`, and
  nothing about it is promised ([Release candidates](#release-candidates)). A new major version is
  served under its own prefix, such as `/admin/v2`, beside the old one ([Versioning](#versioning)).
- Each token carries one audience, and a family accepts only its own. The audience identifiers
  carry a version, as ADR-018 §5 requires for every QAuth-defined identifier, and it is the same
  release candidate as the path's.
- The admin API's scopes are `qauth:admin:read`, `qauth:admin:write` and `qauth:admin:security`,
  in QAuth's reserved `qauth:` scope namespace, intersected with the caller's admin roles. The
  [admin permissions](/reference/admin-permissions/) page lists them with every permission and the
  built-in roles.
- The account and developer APIs have one scope per operation class, in the same namespace:
  `qauth:account:read` and `qauth:account:write`, `qauth:developer:read` and
  `qauth:developer:write` (#933). An operation needs its family's scope of its `x-qauth-class`, so
  a developer token with only the read scope lists and reads clients and API keys, validates a CIMD
  document, and gets 403 on create, update, delete, secret regeneration and API key changes. The two
  scopes are independent, as the admin scopes are: the write scope does not reach a read. No role
  is intersected with them, since the family's operations act on the token's own user, its account
  or the clients it owns ([Family tokens](#family-tokens)). Only an operator can give a client a
  family audience (`urn:qauth:aud:` is reserved, below), and the token endpoint issues a family's
  scopes only to such a client ([Issuing a family audience](#issuing-a-family-audience)). The
  developer portal's token carries both developer scopes.

### Family tokens

Every family route is guarded by `requireFamilyToken(family, options)` in
`apps/auth-server/src/app/helpers/family-token.ts`. A token passes when:

- its signature verifies and it has not expired or been revoked, as on every bearer-protected
  route;
- its protected header carries `typ: at+jwt` (RFC 9068 §2.1), whatever
  `requireAccessTokenTyp` is set to;
- its `iss` is one the family accepts. The check is a hook, `IssuerResolver`. By default it
  accepts only the token issuer of the request's realm (ADR-019 Decision 1): `JWT_ISSUER` as
  written for the realm whose issuer it is, and the realm's own issuer for any other realm. The
  admin family's hook accepts the issuer of an enabled realm, and only a token that verifies with
  that realm's keys ([Admin authority](#admin-authority));
- it carries `sub`, `exp` and `jti`, with `sub` and `jti` non-empty strings;
- its `aud` holds exactly one value, the family's audience. A token with several audiences is
  refused even when one of them is the family's;
- on the developer and admin families, it carries no `act` claim. A delegated token (RFC 8693)
  never manages a developer's clients, and never stands for an admin's passkey sign-in: automation
  reaches the admin API as a service account. The account family accepts one, and an account route
  that changes a credential, an identifier, the contact address or a linked account, or deletes the
  account, refuses it itself (ADR-019 Decision 7);
- its subject is one the route admits (the required `subjects` option: `user`, `client` or both)
  and is active in the realm of the request (ADR-019 Decision 1). A `client_credentials` token,
  whose `sub` is its own `client_id`, must name a client of that realm that is enabled and not
  suspended; any other token must name a user of that realm who is enabled;
- it carries every scope the route lists. An account or developer route lists its family's scope
  of its class (`familyOperation`, and `accountOperation` on the account API, which also applies
  the contract's rules), so the scope the guard checks and the `x-qauth-class` and
  `x-qauth-permission` the document shows are one value.

A family audience reads the same in every realm. Tokens are signed per realm (#491): a token
verifies only with the keys of the request's realm and, under the default issuer rule, only when
its `iss` is that realm's issuer, so a realm admits its own tokens and refuses every other
realm's. The subject is checked
in the request's realm as well, whatever issuer rule a family uses: a user's token is refused in
every realm but the user's, and a `client_credentials` token in every realm whose client of that
`client_id` is missing, disabled or suspended.

A request that presents no token is refused with 401 `unauthorized` and a challenge that names no
error, `WWW-Authenticate: Bearer realm="OAuth"`. A token that fails, its subject included, is
refused with 401 and `WWW-Authenticate: Bearer error="invalid_token"` (`invalid_access_token`, or
`access_token_expired`). A token that lacks a scope is refused with 403 `forbidden` and
`WWW-Authenticate: Bearer error="insufficient_scope"`, whose `scope` names the scopes the route
needs, as on every route a wider token would let through. All three follow RFC 6750 §3.1, and the
body is a problem document with the code named in parentheses. A request under the `DPoP` scheme
gets a `DPoP` challenge instead (RFC 9449 §7.1). A family route therefore lists 401 in its
`x-qauth-errors`, and 403 when it requires a scope.

What a route does for its subject beyond that, such as reading the user's row again or checking a
role, is its own.

### Admin authority

An admin route decides what the token may do to the realm it names with
`resolveAdminAuthority({ iss, sub, scopes, targetRealmId })` in
`apps/auth-server/src/app/helpers/admin-authority.ts`
([ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/), Decision 7). It
reads the admin grants and roles from the database on every request, never from token claims, so
a disabled account, a revoked grant or a disabled role counts from the next request, with the
same token.

1. The realm whose issuer is the token's `iss` must be enabled. Otherwise the token is refused
   with 401.
2. The subject must be an enabled account of that realm. Otherwise the token is refused with 401.
3. A token of the operator realm needs a live grant whose target is the requested realm or every
   realm.
4. Any other token is realm-local: the requested realm must be the issuer's own, with a live grant
   on it. The operator realm is never its target.
5. The permissions of the matching grants' roles, intersected with the token's scopes, are the
   permissions the request may use. The operation's own check answers 403 `forbidden` when the one
   it needs is missing.

A realm outside the caller's grants answers 404 `not_found`, exactly as a realm that does not
exist, so the answer never confirms that a realm exists.

Admin grants and custom admin roles live in `admin_grants` and `admin_roles`. A grant names a
built-in role or a custom role, and one realm or every realm. Only an account of the operator realm
holds a grant on every realm or on another realm than its own; the repository and the database
trigger `admin_grants_realm_rule` both refuse anything else. A custom role is defined in one realm
and granted only to that realm's accounts or for that realm. A grant is written live, at the
database's time (the trigger `admin_grants_insert_live`), revoked, never changed (the trigger
`admin_grants_revoke_only`), and a role is disabled, never deleted while a grant names it. A grant
is looked up by its id, or by its account's id, only within a realm: the realm it covers, or its
account's realm. It is revoked only from its account's realm, so a realm sees an operator-realm
admin's grant on it but cannot revoke it. A realm's operator flag, on which the rule rests, is written only by the realms
repository's `setOperator`, which the default realm's boot step calls.

Until each realm has its own issuer, the realm `JWT_ISSUER` names is the only realm whose tokens an
admin route accepts: `RealmIssuerDirectory` maps an issuer to its realm, and `IssuerKeyResolver`
verifies a token with that realm's keys, and both know only the deployment's issuer and today's
signing key.

### The admin listener

The admin API runs on its own internal listener, never on the public one
([ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/), Decisions 7 and
8). A process that holds the `admin` service role serves it on `ADMIN_API_HOST` and
`ADMIN_API_PORT`, `127.0.0.1`, port `3002`, by default, while `ADMIN_API_ENABLED` is on
([Configuration](/operate/configuration/)). It is off by default. Where it runs, `ADMIN_API_BASE_URL`, the URL clients address the admin API at, and
`DPOP_ENABLED=true` are required: every admin call carries a DPoP-bound admin token
([The DPoP check](#the-dpop-check-of-the-admin-listener)). The public listener
answers 404 `not_found` for every admin path, except a CORS preflight (`OPTIONS`), which it
answers as on any other path, naming nothing of the admin API. The admin OpenAPI document is
served on the admin listener only, at `/admin/v1-rc.0/openapi.json`, without a token: it
describes the operations and holds no realm data.

The listener grants nothing for a caller's network position: every other call, from loopback too,
needs an admin token. It never routes by host either. Every admin path names the realm it acts on,
`/admin/v1-rc.0/realms/{realmId}/...`, and the listener refuses to boot a route that does not.

Every admin route runs behind the same stages, in this order
(`apps/auth-server/src/app/admin/pipeline.ts`):

1. The request id, which the server makes for every call, never takes from the caller, echoes in
   the response and carries as `trace_id`.
2. The token guard ([Family tokens](#family-tokens)). The realm whose keys verify the token is
   the one its `iss` names. A call without a valid admin token gets 401 here, before any realm
   is read, and every such refusal reads the same, so the answer says nothing about realms.
3. The DPoP check (#520), inside the token guard, before the per-subject ceiling
   ([below](#the-dpop-check-of-the-admin-listener)).
4. The realm, from the path.
5. The authority from grants and scopes ([Admin authority](#admin-authority)). A realm outside
   the caller's grants answers 404 `not_found`.
6. The classification and the permission check ([Security operations](/reference/security-operations/)).
   A caller without a permission the request needs gets 403 `forbidden`, with an
   `insufficient_scope` challenge when the token's scopes, not the caller's roles, are what is
   missing.
7. The fresh sign-in, then the approval gate. A person's request classified `security`, filing
   and withdrawing an approval included, runs only on a token whose sign-in (`auth_time`) is at
   most 300 seconds old; any other answers 401 `insufficient_user_authentication` with
   `max_age` 300 and never runs. A service account has no sign-in, and passes
   ([Fresh sign-in](/reference/security-operations/#fresh-sign-in), #959). Then a request
   classified `security` runs only with the approval its `QAuth-Approval` header names, filed for
   exactly this request ([Approvals](#approvals)). Every other one answers 403
   `approval_required` and never runs. One exception: `users.delete` by a service account that
   holds `account-closer` on the realm runs with no approval, where the realm needs one for it
   ([Unattended account deletion](/reference/security-operations/#unattended-account-deletion)).
8. The handler, inside one database transaction. The transaction first consumes the approval
   stage 7 checked; a call that finds it used meanwhile answers 403 `approval_required`. An
   operation that names a lock of its own (`lockFirst`) takes it before that, so it never waits for
   the lock while it holds the approval. The
   handler answers by returning its body: a handler
   that sends or hijacks the reply itself fails, so no answer leaves before its change commits.
   The body is serialized inside the transaction, so one its response schema refuses fails the
   call and its change rolls back.
9. The audit row, in the admin audit log of the realm the request acts on.
10. The error, as a problem document.

A route's own `onRequest`, `preParsing` and `preValidation` hooks would run before stages 6 and
7, so the listener refuses to boot an admin route that has one, in its options or added by its
module: use a `preHandler` hook or the handler. A `preHandler` refuses by throwing, never by
sending the reply; one that sends or hijacks it fails the call.

The listener also has request ceilings of its own, 100 calls a minute each but the second one
below, whatever `RATE_LIMIT_MAX` and `RATE_LIMIT_WINDOW` say for the public listener, and answers
429 `too_many_requests` beyond them ([Limits](/reference/admin-api/#limits)). `RATE_LIMIT_ENABLED`
only chooses where the counts live: in Redis, or in memory while it is off.

- Per client address, every call the token guard refuses. Past that count, a call from the address
  that presents no token is refused before the token guard, and one whose token the guard refuses
  answers 429. A token under the `Bearer` scheme is no admin credential, so a call with one is
  refused before the guard too. A call that presents a token under the `DPoP` scheme still reaches
  the token guard, so a valid token is not held back by the refusals of others from the same
  address.
- Per client address, the calls the token guard refuses that present a token under the `DPoP`
  scheme: 1,000 a minute. Past that count, a call with such a token is refused before the token
  guard, a valid one included.
- Per token subject, every call, right after the token guard.
- Per client address, every call to the OpenAPI document, which needs no token, in a count of its
  own.

The address is the TCP peer, so all clients of a proxy share these counts, unless
`ADMIN_API_TRUST_PROXY` names that proxy ([Limits](/reference/admin-api/#limits)). Then it is the
client's, which the proxy reports in `X-Forwarded-For`. `TRUST_PROXY` names the proxies of the
public listener and changes nothing here.

#### The DPoP check of the admin listener

An admin token is bound to a DPoP key ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)): the
listener takes it only as `Authorization: DPoP <token>`, with a `DPoP` header holding a proof made
with the key its `cnf.jkt` names (ADR-019 Decision 7, ADR-014 §3). The proof must be for the
call's method (`htm`) and for `ADMIN_API_BASE_URL` followed by the call's path (`htu`), without
query or fragment, never a URL built from the request's `Host`; its `iat` within 60 seconds of the
server's clock; its `ath` the hash of the token; and its `jti` unused. A used proof is kept in
Redis for 181 seconds, in the store of the public listener's proofs, so a proof passes once
wherever it is shown. With Redis unavailable every proof is refused.

A token under the `Bearer` scheme, a token bound to no key, or a proof under another key is
refused as a token: 401 `invalid_access_token`, `WWW-Authenticate: DPoP error="invalid_token"`.
Any other refused proof, a missing one included, answers 401 `invalid_dpop_proof`,
`WWW-Authenticate: DPoP error="invalid_dpop_proof"`. Every challenge of the listener uses the
`DPoP` scheme and names the proof algorithms in `algs`. The proof is checked before the
per-subject ceiling, so a stolen token shown without its key counts against the caller's address,
never against the admin's own ceiling.

The token endpoint issues the admin audience, or a `qauth:admin:*` scope, only with a DPoP proof
([OAuth flow](/integrate/oauth-flow/)). An admin token lives at most the realm's
`tokens.adminAccessTokenLifespanSeconds` (600 seconds by default), and never more than 900 seconds.
The admin OpenAPI document names its scheme `dpopAuth`. When the server shuts down, the listener takes no new call, lets each call in
flight finish for up to 8 seconds, closes the connections still open, waits up to 1.5 seconds
more for the audit rows of their calls, and closes before the database.

**Audit rows.** Every call that reaches a realm within the caller's grants writes exactly one row
to that realm's chain, reads included. A call that succeeds writes `succeeded` in the
handler's transaction, with the change the handler recorded, its secret fields masked: the row
and the change commit together, or neither does, and the answer is serialized before they do, so
the answer and the row always agree. A call refused after that point, such as one
without the permission or the approval, or whose body does not parse, writes `denied`; one that
fails on the server, its handler or commit included, writes `failed`. Both are written in a new
transaction, with no diff. A `denied` or `failed` row that cannot be written is logged, not
retried, and the call has no row; its answer is the same refusal or failure. A
call refused before it reaches a realm within its grants writes no row: one without a valid
token, one over a request limit, and one that names a realm outside its grants, which is logged
with the caller instead, so a stranger cannot add rows to another realm's chain.

### Approvals

A security operation runs only with a fresh approval bound to that exact request (ADR-019
Decision 7), but for one unattended deletion
([Unattended account deletion](/reference/security-operations/#unattended-account-deletion)). The
approval engine lives in `apps/auth-server/src/app/admin/approvals/`.

1. The client calls the operation and gets 403 `approval_required`, or 409 `approval_unavailable`
   where the realm requires a second admin and none is eligible (below).
2. It files an approval: `POST /admin/v1-rc.0/realms/{realmId}/approvals` with the operation's id,
   its path parameters other than `realmId`, its query and its body, and an optional `reason`. The
   answer, 201, is the approval, `pending`, with `approvalUrl`: the approval page, on the auth
   server of the realm the requester's account lives in, built from that realm's row. Its path is
   `/approvals/{realmId}/{approvalId}`, naming the realm the approval acts on, where the page finds
   it: an operator-realm admin's approval for a tenant realm lives in the tenant realm.
3. An approver confirms on that page with a factor, or declines. There is no admin route for it.
   The page (#617) is the Interaction API's `approval` step: opened in a browser signed in to the
   realm, by an account that may decide the approval now, it starts an interaction whose step
   carries the factor's challenge, derived from `op_hash`, and whose personal data is the operation
   as the approval stored it, with the requester's note apart as a quote. `approve` answers with
   the factor's assertion, verified once; `deny` declines the approval for good. Every other start
   (no session, a malformed or unknown id, another realm's approval, one this account may not
   decide, one decided or expired) gets one answer, so ids cannot be probed. The page ends on the
   realm's ceremony error page when it names one, else on `GET /approvals/status`. It runs on the
   `web` role, which reads and decides approvals through migration 0093's functions alone. The
   factor is the passkey factor (#623), on while passkeys are (`WEBAUTHN_ENABLED`): the approver
   answers with a passkey of its own account in its own realm, created under that realm's RP ID,
   the user verified, and each challenge, derived from `op_hash`, the approval id, the approver
   and a server nonce, is answered once and never after the approval expires. The approval and
   its audit row name the passkey's credential id. A server with passkeys off has no factor and
   refuses every approval link. The test-only factor is built only in a test run (`VITEST` set or
   `NODE_ENV=test`), never under `NODE_ENV=production`, and is not in the image.
4. The client reads the approval, `GET /admin/v1-rc.0/realms/{realmId}/approvals/{approvalId}`,
   until its `status` is `approved`.
5. It repeats the original call, unchanged, with the header `QAuth-Approval: <approvalId>`. The
   admin pipeline checks the approval and consumes it in the transaction of the operation, so the
   operation runs once with it, under the requester's own authorization at that moment. A
   person's token must still hold a sign-in of the last 300 seconds: a call on an older one
   answers 401 `insufficient_user_authentication` and leaves the approval unused, so the client
   repeats it with a token of a new sign-in.

**What an approval binds.** The canonical request is the operation id, the method, every path
parameter, the query and the body, each as the operation's route parses it, the realm and the
requester, and, for an operation that reads state (one whose route requires `If-Match`), the
version of that state when the approval is filed, serialized with the JSON Canonicalization
Scheme (RFC 8785). `op_hash` is its SHA-256 with a nonce the server draws when the approval is
filed. The gate computes the `op_hash` of the retried call with the approval's nonce and refuses
the call when it differs, so a changed body, path parameter, query, realm or requester finds no
approval, and neither does a call after that state moved: one whose `If-Match` names the version
filed against is answered 412, and one that names the version standing now, or `*`, is classified
against that state. Still a security change, it is a changed request (403 `approval_required`),
and the client reads the state again and files again; a call the moved state makes a write needs
no approval, and runs as any write. An
operation that names the version it acts on in its body, such as `plugins.update`, binds it as
part of the body, and its handler answers a call after the state moved with 412. The challenge an
approver's factor signs is derived from `op_hash`, so an approval given for one filing approves
nothing else.

**What an approval keeps.** The operation's method, path parameters and query, what its approver
is shown (below), `op_hash` and the nonce, never the body, and no hash of the request without the
nonce, which would let anyone with a copy of the table test a guessed body against it. Once the
approval is consumed, cancelled, denied or expired, its nonce is overwritten with random bytes, so
neither its `op_hash` nor the audit log's copy of it can be tested against a guess any more. The
overwrite is a new row version: a dump, replica or WAL archive taken while the approval was open
still holds the old nonce beside `op_hash`, and with both a guessed body can still be tested. For a
secret that residual is closed: a security operation takes a secret only sealed (below), so the
body it binds holds a ciphertext, which no guess reaches, and never a password or a client secret
in the clear. The rest of a body, such as a plain config value, can still be tested against those
copies, and holds nothing secret.

**Secrets in a security operation's request.** A security operation that sets a secret declares
the members of its body that carry one, and each takes a sealed value, `{ "sealed": "v1.…" }`,
never the secret: the admin listener refuses to boot a security operation whose body schema holds
a declared secret member to any other schema. The [Security operations](/reference/security-operations/#operations)
page lists each operation's secret members. The client seals each value first:

1. `POST /admin/v1-rc.0/realms/{realmId}/secrets/seal` (`secrets.seal`) with the operation; the
   member, a JSON Pointer (RFC 6901, `~` written `~0` and `/` written `~1`) into the operation's
   body that the operation declares secret; `params`, the path parameters of the request the value
   is for but `realmId`, as that operation's route parses them; and the value. It needs the write
   permission `secrets.seal`, changes nothing and records no value.
2. The answer holds the value encrypted with the realm's `data_at_rest` key, bound to that
   operation, that member, those path parameters, what the operation's route binds beside them
   (for `plugins.update`, the package and type of the plugin installed under the name), and the
   realm. No response, audit row or log line holds the value.
3. The request carries `{ "sealed": … }` at the member, and is filed, approved and sent as any
   other.

```http
POST /admin/v1-rc.0/realms/{realmId}/secrets/seal
{ "operation": "plugins.update", "member": "/secrets/clientSecret",
  "params": { "plugin": "corp-sso" }, "value": "…" }
→ 200 { "operation": "plugins.update", "member": "/secrets/clientSecret", "sealed": "v1.…" }
```

The operation's handler opens a sealed value only for its own operation, that member, its own
path parameters and the realm: one sealed for another operation, member, resource or realm, or
changed, is refused with 400 `bad_request`. A handler that keeps the secret stores it sealed again under a context of
its own, so the value the approval bound never opens as a stored secret. The operation's renderer
names a secret member and never shows its sealed value; an approval whose renderer shows one is
never filed. The listener cannot tell a secret from a plain string by its schema: the operation
that sets a secret declares it, in its body; a security operation takes no secret in its path or
query.

**What a security operation's route and handler must do.** The admin listener refuses to boot a
security operation's route that cannot be bound this way: it needs a renderer, one method, a Zod
object schema for its path parameters naming every parameter of its URL, and a Zod body schema
under every method that carries a body; and every admin operation has exactly one route. Its
handler reads only the parsed path parameters, query and body, whose schemas are deterministic,
and makes an effect outside the database (a KMS or KEK call, a mail, an outbound request) only
through an outbox written in its transaction or after the commit, since an operation that rolls
back leaves its approval usable. The rules in full are on the
[Security operations](/reference/security-operations/#rules) page.

**Who approves.** A human requester's own fresh step-up is its first approval, and only the
requester gives it. Every security operation recommends a second admin's approval, and a realm
makes it mandatory for the operations its `admin.twoAdminMandatoryOperations` policy lists; while
that list is not empty, the self-protecting operations and every change to the list but an
addition need a second admin too. The 201 of filing answers `twoAdmin` (`recommended` or
`mandatory`) and `eligibleApprovers`, how many other admins could give the second approval: those
with a grant on the realm and, for a caller of the operator realm, those with a grant on every
realm. The second approval comes only from a different human account that held a grant giving
`approvals.approve` on the realm before the request was filed, was not created or granted a role
in the 7 days before it, whose credentials, identifier and contact address did not change in
those 7 days, and that approves with a credential not registered to the requester's account. A
change through the account API counts, and so does one through the admin API; the automatic
password disable of ADR-017 Decision 7 does not. Where the second approval is mandatory and no
admin is eligible, filing, and the call without an approval, answer 409 `approval_unavailable`:
nothing is filed or run, and the detail points at the
[runbook](/reference/security-operations/#when-no-admin-can-approve). An approval filed for one
approval does not approve a call the realm has since made mandatory (403 `approval_required`); the
client files again. The rules in full are on the
[Security operations](/reference/security-operations/#two-admin-approval) page. When the call
runs, each admin other than the requester who approved it must still be able to: an approval of
one who was disabled since, or lost the grant, runs nothing (403 `approval_required`), and the
client files again. Service accounts
(#522) have no passkey: a human admin will approve in their place. Until they ship, every admin
API caller is a human account.

**Who reads.** Filing (`approvals.create`) and withdrawing (`approvals.cancel`) take the
classification of the operation the approval is for: the caller needs every permission it
declares, and `qauth:admin:security`. Filing for an operation that reads state also needs the
read permission of its area, such as `realms.read`, since the approval shows the values it
replaces; `users.delete`, which shows its account masked, does not. Reading (`approvals.get`) needs `approvals.read`, and only
the requester, an account that gave one of its approvals and an account that may still give one
read an approval. Anyone else gets 404 `not_found`, exactly as for an id that does not exist.
Listing (`approvals.list`, #1321) needs `approvals.read` too and shows the approvals the caller
filed, approved or could approve, each with whether the caller may approve it and, if not, why
([Admin API](/reference/admin-api/#approvals)). An
approval's representation holds the operation's path parameters and query, never its body. Its `reason`, `params` and `query` are raw values, not display text; a page shows `display` instead, which is `null` once the approval is no longer open.

**How an approval ends.** It expires 5 minutes after it is filed, a constant. It is `consumed`
once the operation commits on it; an operation that fails or rolls back leaves it `approved`
until then. The requester withdraws it with
`POST /admin/v1-rc.0/realms/{realmId}/approvals/{approvalId}/cancel`, whose `If-Match` names the
version the approval's `ETag` gave (428 without one, 412 for another version, 409 for an approval
that is no longer open). An approver may decline it instead (`denied`). A consumed, expired,
cancelled or denied approval approves nothing. One that expires unused is shown `expired` from
then on; the `approval-expiry` job, every minute on the `admin` role, stores `expired` on it and
overwrites its nonce, which changes its version (so a withdrawal naming the old one answers 412).
A closed approval is kept for 90 days after it expired, a constant, and then the `approval-purge`
job, hourly on the `admin` role, deletes it; deleting the account that filed it, or its realm,
deletes it sooner. From then on it is in no list, and its id answers 404 `not_found`. The audit
rows below stay; what the approver was shown does not
([Approval retention](/operate/observability/#approval-retention)).

**What the approver is shown.** The operation, rendered from the request when the approval is
filed, never from text the requester wrote: every security operation registers a renderer, which
returns typed display data, never HTML, and the admin listener refuses to boot a security
operation without one. For an operation that reads state, the renderer also gets the state read
at filing, whose version the approval binds, and takes a field's `before`, the value a change
replaces, from that state, never from the request. The engine refuses the case it can tell: an
operation that reads no state shows no `before`, and an approval whose renderer shows one is
never filed. The approval stores what it rendered, and that is what every reader is
shown, the approval page included; an operation whose renderer fails on a request files nothing. The
requester's reason is shown apart, as quoted text. A change of the realm policies shows a list by the
entries it gains and loses, and a value longer than one line over several; one that needs more than
50 lines is refused (`422`) before it is filed, and by the preview: file it as smaller changes. A new
service account's keys are shown by their RFC 7638 thumbprints. Every string is length-capped, and a control,
bidirectional, format or other default-ignorable character in it is shown escaped (`\u{202E}`), as
is a private-use or unassigned code point and every space but U+0020, a
backslash doubled and a combining mark past the third on one character escaped, so the text can
neither hide nor reorder what the page shows, nor pass for an escape. Every reader of an approval
gets its display data, and the approval stores it, so a renderer must never show a secret value of
the request: nothing checks it.

**Audit rows.** Every state change writes the admin audit log of the approval's realm: filing and
withdrawing write the rows of `approvals.create` and `approvals.cancel`; approving and declining
write `approvals.approve` and `approvals.deny`, the first with the credential that approved and
the account that made the approver an admin; the operation's own `succeeded` row lists the
approvals it ran on, each with its credential and that account, and carries the approval's
`op_hash` as its request digest. A factor that refuses an approver's answer, and an answer the
two-admin rule refuses, write a `denied` row of `approvals.approve`.

### Approvals of account operations

An operation of the account API whose `x-qauth-approval` is `passkey` runs only with the person's
own approval of that exact call (#1665). It is another kind of approval than an admin's: it has a
table, a page and rules of its own, and its code is in
`apps/auth-server/src/app/account-approvals/`. No operation asks for one yet, and one that does is
registered only while `AUTHORITY_TREE_ENABLED` is on.

1. The client calls the operation and gets 403 `approval_required`. Nothing ran. The other rules of
   the operation come first: the token, its scope, an act-chain token, a fresh sign-in where it asks
   for one, and the validation of the request.
2. It files an approval, `POST /account/v1-rc.1/approvals`, with the operation's id, its path
   parameters, its query and its body, and sends the person to the `approvalUrl` of the answer.
3. The person approves with a passkey, or declines, at `/approvals/account/{approvalId}` on their
   realm, in any browser where they are signed in. Only the person who filed it can. No password,
   one-time code or recovery code approves, and neither does a passkey that is still in the waiting
   time of a factor added after a sign-in with the password alone.
4. The client reads the approval until its `status` is `approved`, and repeats the call, unchanged,
   with the header `QAuth-Approval: <approvalId>`.

Only a verified account files an approval, approves and declines
([who is one](/integrate/agent-authorization/#an-agents-owner-is-a-verified-account)): another gets
403 `account_not_verified`. An account with no passkey that can approve gets 409 `passkey_required`
when it files.

An approval counts for five minutes, a constant, and once. Its `op_hash` is made as an admin
approval's is, from the operation id, the method, the path parameters, the query, the body, the
realm, the person and the version of the resource the operation changes, with a nonce of the
server. A call in which any of them differs answers 403 `approval_required`, and so does one that
names another person's approval, or one that is not approved, used or expired: the answer never says
which, and the log does. The approval is used in the transaction of the change, with the resource
locked and read again, so a change that fails leaves it usable until it expires. It counts for
nothing once the passkey that gave it is removed or disabled, as an admin's approval does: whoever
removes a stolen passkey takes back what was approved with it.

It keeps `op_hash`, the nonce and what the person is shown, which QAuth's own renderer writes: no
path parameter, no query and no body, which may be a key. A renderer that shows a part of a member
its operation declares secret files nothing. Nothing of the text is cut: a call that does not fit
the page, more than 50 lines or 1000 characters in one, answers 400 when it is filed. Once the approval is closed its nonce is overwritten,
as an admin approval's is, and the `account-approval-sweep` job deletes it 30 days after it expired.

### Issuing a family audience

- A client gets a family audience only when an operator lists it in the client's `audience`. The
  client names it with the RFC 8707 `resource` parameter, at `/oauth/authorize` and at
  `/oauth/token`, and the token's `aud` is that value. A client that does not list it is refused
  with `invalid_target`, on every grant and before any consent screen. A client resolved from a
  Client ID Metadata Document or registered at `/oauth/register` lists none, whatever its row
  holds.
- On a user's grant (authorization code and refresh token) a family audience is issued only when a
  `resource` names it, in the request or bound to the code, so the consent the user gave covers
  it: a client's default audience leaves it out. A `client_credentials` token keeps the client's
  default.
- The admin audience is also issued only to an account whose live admin grants give a
  permission; otherwise the request is refused with `invalid_target`.
- An admin scope (`qauth:admin:read`, `qauth:admin:write`, `qauth:admin:security`) is issued only
  when the client lists the admin audience and the account holds a live admin grant whose role has
  a permission of that scope's class. Otherwise the token is issued without it, and the response's
  `scope` says so (RFC 6749 §3.3); when nothing is left of the scopes asked for, the request is
  refused with `invalid_scope`. Grants are read at every issuance, so the next refresh after a
  revocation no longer carries what the grant gave.
- A scope of the account or developer API (`qauth:account:read`, `qauth:developer:write`, ...) is
  issued only when the client lists that family's audience, and the token names a user. No grant
  is read and no DPoP proof is needed. It is withheld, as above, from a client that does not list
  the audience, from a `client_credentials` token, from an ID-JAG and from a token of the
  jwt-bearer grant. A delegated token of token exchange keeps one its subject token carried when
  the agent's own client lists the family's audience and the scope in its `scopes`, and withholds
  it otherwise: the account API refuses an act-chain token per operation, and the developer API
  refuses every one. The client asks for the scope like any
  other, so it must also hold it in its `scopes`, which only an operator writes: the developer API
  and dynamic registration refuse or drop a `qauth:` scope.
- No other scope of the reserved `qauth:` namespace is ever issued.
- Both are issued only with a DPoP proof (RFC 9449 §5, #520), and the token is bound to its key.
  Without one an admin scope is withheld, as above, and a request for the admin audience, or for
  nothing but admin scopes the grants would give, is refused with `invalid_dpop_proof`, the code
  left unspent; on a process with DPoP off, where no proof could help, with `invalid_target` or
  `invalid_scope`. The refresh token issued beside an admin token is bound to the same key,
  whatever the client, so it refreshes only with a proof of that key. A refresh token bound to no
  key, issued before admin tokens needed a proof, never refreshes into one: the admin audience is
  refused with `invalid_grant`, so the user signs in again, and the admin scopes are withheld and
  dropped from the rotated refresh token, so no later refresh of that family issues them. A
  token for the admin API lives at most 900 seconds, whatever
  `tokens.adminAccessTokenLifespanSeconds` says.
- Neither the admin audience nor an admin scope ever reaches a `client_credentials` token, which
  names no account, an ID-JAG that QAuth mints for another authorization server, or a token of the
  jwt-bearer grant, whose authority comes from another identity provider, or a delegated token of
  token exchange: an admin acts as itself, never through an agent, so a token exchange that names
  the admin audience is refused with `invalid_target` whatever grants the user holds.
- `/oauth/authorize` takes the user from the browser session only. Its legacy Bearer path, where
  the developer portal's token stood in for a sign-in with no consent screen, was retired by #524:
  an `Authorization` header there signs no one in.
- A family audience never makes a client authoritative at introspection: QAuth is the only
  resource server for it, so a client introspects a family token only when the token is its own.
- `urn:qauth:aud:` is reserved for the audiences QAuth defines, in any letter case, by the rule the
  reserved `qauth:` scopes follow: self-registration never obtains one. Dynamic registration and a
  Client ID Metadata Document ignore it in an `audience` or `resource` member, and register or
  resolve the client with the rest; neither stores those members. The seed manifest refuses it in
  a `cimd_clients` entry, the one place it would be stored. The rule is `isReservedAudience` in
  `@qauth-labs/shared-validation`.
- The system client's token, which the developer portal gets through `/oauth/authorize` since #710,
  carries the developer audience since #524, and both developer scopes since #933. The system client
  lists the audience from its creation, and one created before is given it the next time a node
  boots or reads it. The deprecated `/api/clients` routes (`assertManagementToken`) accept a
  system-client token with exactly that audience, and no longer one whose audience is the system
  client's id. The deprecated routes also accept, with the same audience, the token of a client the
  operator listed with the seed manifest's `management_api_access`, the CLI client for scripts
  (#656). Expand, then contract (ADR-018 §5): #509 made every node accept the audience before #524
  minted it.
- Each deprecated `/api/clients` route needs the developer scope of the
  operation it aliases, as that operation does (#933): `qauth:developer:read` to list or read,
  `qauth:developer:write` to create, change, delete, regenerate, add or retire a secret, or mint or
  revoke an API key. So does `POST /oauth/register` to attribute the client it registers to the
  developer whose token it carries: `qauth:developer:write`, or 403 `access_denied`.
- For the release of #933 only, the developer API, those routes and that attribution take a
  system-client token that names no scope at all, the portal token a node of the previous release
  mints, as carrying both developer scopes (`isPortalTokenBeforeScopes`). A developer whose portal
  session began before the upgrade, or on a node the rolling upgrade has not reached, keeps working.
  The next release removes it: expand, then contract (ADR-018 §5). Since #710 the migration
  runner gives the system client's row the portal's scopes, and the portal refreshes its tokens on
  its server; a token refreshed under a row that lists no scope reaches no developer operation once
  that grace is gone.

### Served routes

| Family    | Routes                                                                                                                                                                                                                     |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| account   | `GET /account/v1-rc.1/consents`, `DELETE /account/v1-rc.1/consents/{consentId}`                                                                                                                                            |
| developer | `/developer/v1-rc.1/clients` (list, create, read, update, delete, `regenerate-secret`), its `secrets` and `api-keys`, `/developer/v1-rc.1/cimd/validate`, `/developer/v1-rc.1/search`, `/developer/v1-rc.1/tokens/inspect` |

They replace `/api/clients`, which stays as a deprecated alias ([Deprecations](#deprecations)) and
shares their domain logic, so ownership, the realm's scope allowlist and the events cannot drift
between the two, and the old consent routes, which are gone (#691, #1497). Each route admits a user's
token only (`subjects: ['user']`), and looks its rows up in the request's realm again after the
guard. A developer's client representation names registered client metadata by its RFC 7591 name
(`client_id`, `client_name`, `redirect_uris`, `grant_types`, `response_types`,
`token_endpoint_auth_method`, `client_secret`); its `scopes` stay a list, which RFC 7591's
space-separated `scope` string is not. The account and developer operations are also in the
server's whole OpenAPI document, beside every other route, so their operation ids begin with the
family: `developer.clients.list`, `account.consents.delete`. Each family has a document of its own
too ([OpenAPI](#openapi)).

The account family's whole contract, with the operations the account console's backend will call,
is published ahead of their handlers on [Account API](/reference/account-api/).

## Names

- JSON members are `camelCase`: `createdAt`, `nextCursor`, `ownerId`.
- A member that carries a registered OAuth or OpenID Connect metadata value keeps its registered
  name: `redirect_uris`, `token_endpoint_auth_method`, `client_id`. The allowed names are listed,
  by IANA registry, in `apps/auth-server/src/app/api-conventions/registered-names.ts`. A name is
  added there only when a representation carries that registered value.
- `trace_id` in a problem document is another exception. ADR-019 Decision 7 fixed its name. So are
  the members of `authorization_details`, such as `caused_by`, which an API answers as the token has
  them (ADR-014 §5).
- Query and path parameters are `camelCase` too: `limit`, `cursor`, `realmId`.

## Ids and times

- `id`, and every reference to a resource by its id (`realmId`, `ownerId`), is an opaque UUID
  string. A client does not parse it or sort by it.
- A time is an RFC 3339 string in UTC, such as `2026-10-22T09:30:00Z`, never an epoch number. Its
  member name ends in `At`: `createdAt`, `updatedAt`, `expiresAt`.

## Requests and responses

- A request body is `application/json`, except a `PATCH` body ([Updates](#updates)).
- A request with an unknown member is refused with 400 `validation_error`. Request objects are
  closed (`additionalProperties: false`).
- A client ignores response members it does not know and enum values it does not know. Both may be
  added in a minor release.

## Paging

Every list pages by cursor.

| Query parameter | Meaning                                                                                |
| --------------- | -------------------------------------------------------------------------------------- |
| `limit`         | Items per page: an integer from 1 to 200, default 50. A larger value is refused (400). |
| `cursor`        | The `nextCursor` of the previous page. Opaque: a client never builds or changes one.   |

One list has another default, which its operation names: `account.agentSessions.nodeTokens.list`
gives 20 items a page.

The response is an object with exactly two members:

```json
{
  "items": [
    {
      "id": "0b9f7d4e-5c1a-4f7e-9d2b-3a6c8e1f0a42",
      "createdAt": "2026-10-22T09:30:00Z"
    }
  ],
  "nextCursor": "eyJwb3NpdGlvbiI6NDJ9"
}
```

- `nextCursor` is `null` on the last page.
- There is no offset, page number or total. A cursor stays correct while rows are added between two
  calls; an offset does not.
- A cursor that does not parse, or that belongs to another list, is refused with 400
  `invalid_cursor`.
- A `limit` above 200 is refused, not clamped, so a short page is never mistaken for the end of the
  list.

One exception: an event stream. The cursor-based event API (`events.list`,
[Reading events](/integrate/reading-events/)) uses the same query parameters and the same response
shape, but a stream has no last page, so its `nextCursor` is never `null`. A page with no event
still answers where to read on from, also when no newer event exists yet, and the reader comes back
to it later. Its cursor also takes two named starts, `earliest` and `latest`. A cursor of another
realm's stream is refused with 400 `invalid_cursor`, and one older than an event retention has
deleted with 410 `cursor_expired`. The conventions check accepts a `nextCursor` that is never
`null` on the stream operations only (`STREAM_OPERATION_IDS` in
`apps/auth-server/src/app/api-conventions/openapi-conventions.ts`), and requires it there. Its
response schema is `streamPageSchema(item)`.

The query schema and the response schema are shared: `pageQuerySchema` and `pageSchema(item)` in
`apps/auth-server/src/app/api-conventions/paging.ts`.

## Concurrency

Updates use optimistic concurrency (RFC 9110 §13.1.1).

- A read of one resource returns an `ETag`. It is a strong validator: a client compares it only for
  equality.
- `PATCH` and `PUT` require `If-Match` with that value.
- An update without `If-Match` is refused with 428 `precondition_required` (RFC 6585 §3).
- An update whose `If-Match` is stale is refused with 412 `precondition_failed`. The client reads
  the resource again and retries on the new representation.
- A successful update returns the new representation and its new `ETag`.
- A member that records use rather than configuration, such as a developer client's `lastUsedAt`,
  is left out of the `ETag`: no update writes it, and counting it would make every edit of a client
  in use stale.

## Updates

- `PATCH` takes a JSON Merge Patch (RFC 7396), sent as `application/merge-patch+json`.
- A member set to `null` is removed, or reset to its default. A member left out keeps its value. An
  array is replaced whole.
- The patch itself is a request body: an unknown member is refused with 400 `validation_error`.
  A body sent as another media type is refused with 415 `unsupported_media_type`.
- The merged result is checked against the resource's schema. A result that fails is refused with
  422 `unprocessable_content`, and `errors` names each failing field. A rule of the resource that a
  create checks too answers as the create does, such as a developer client's `invalid_redirect_uri`
  and `invalid_client_metadata` (400), so the same mistake gets the same code on both.

## Errors

Every route that is not an OAuth protocol endpoint answers an error with an RFC 9457 problem details
document, sent as `application/problem+json` (ADR-019 Decision 7, decided 2026-10-11).

```json
{
  "type": "https://docs.qauth.dev/reference/problem-types/#validation-error",
  "title": "Validation error",
  "status": 400,
  "detail": "The request is not valid.",
  "instance": "/developer/v1-rc.1/clients",
  "code": "validation_error",
  "trace_id": "req-7f3a",
  "errors": [
    { "pointer": "/limit", "message": "Too big: expected number to be <=200" }
  ]
}
```

| Member     | Meaning                                                                                                                                                                   |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `type`     | The problem type: a URI under [Problem types](/reference/problem-types/), one per code. Not for branching.                                                                |
| `title`    | The problem type's title, the same for every occurrence. Not for branching.                                                                                               |
| `status`   | The HTTP status, repeated.                                                                                                                                                |
| `detail`   | A sentence for a person, when there is one. Never on a 5xx. Not for branching.                                                                                            |
| `instance` | The path of the request, without its query.                                                                                                                               |
| `code`     | A stable, machine-readable name for the error, from [Problem types](/reference/problem-types/).                                                                           |
| `trace_id` | The id under which QAuth logged the request. An operator finds the failure by it.                                                                                         |
| `errors`   | Present on a validation failure. One entry per field: `pointer`, an RFC 6901 JSON Pointer into the body or the parameters, `message`, and for a profile value a `reason`. |

- A client branches on `code` and the status, never on `title` or `detail`, whose wording may
  change.
- A minor release may add codes. A client treats a code it does not know by its HTTP status.
- A 401 or 403 from a bearer-protected route also carries a `WWW-Authenticate` challenge (RFC 6750
  §3; the `DPoP` scheme of RFC 9449 §7.1 when the request used it): `invalid_token` for a token
  that was presented and is not valid (`invalid_access_token`, `access_token_expired`), and no
  error code for a request that presented none (`unauthorized`, RFC 6750 §3.1). A 403 says `insufficient_scope`, with the `scope`, only when a token with that
  scope would be let through; a refusal no scope can lift, such as the developer client limit,
  carries a challenge with no error code, so a client does not go back for a wider token.
- A refused new password (`weak_password`) lists why in `reasons` (`too_short`, `too_long`,
  `blocklisted`, `too_weak`; a minor release may add reasons), and a message for each, then any
  feedback, as `errors` under the pointer `/password`.
- A refused profile value (`unprocessable_content`) says why in its entry's `reason`: `required`,
  `unknown`, `read_only`, `too_short`, `too_long`, `invalid_format` or `not_allowed`. A minor
  release may add reasons, and send one for other fields. A form words its own message from the
  `reason`, in the person's language, and does not show `message`.
- The shared schema is `Problem` (`#/components/schemas/Problem` in the OpenAPI document), and a
  route declares its error responses with `problemResponses(...)` from
  `apps/auth-server/src/app/api-conventions/problem.ts`.

**OAuth protocol endpoints keep the shape their specification defines,** because the clients and
libraries written to that specification parse it. These are the authorization, token, revocation,
introspection, device authorization, dynamic registration and userinfo endpoints, the FiPA
authorization challenge endpoint and the wallet-facing OID4VP endpoints. They answer
`application/json` with `error`, and `error_description` where there is something to say, and no
other member: the token endpoint answers with the `error` of RFC 6749 §5.2, dynamic registration
with that of RFC 7591 §3.2.2, and a bearer-protected endpoint with the `WWW-Authenticate` challenge
of RFC 6750 §3 as well. Their schema in the OpenAPI document is `OAuthError`. Each route says which
format it answers in its `config.errorFormat`: `oauth` on these endpoints, unset (`problem`)
everywhere else.

### Error codes

The codes, with each one's problem type, status and title, are listed on
[Problem types](/reference/problem-types/). They are inside the 1.0 promise: a published code keeps
its meaning within a major version. Each is sent with the status listed for it. An error that has
no code of its own is sent with the code of its status, and a status with no code of its own with
`bad_request` (any 4xx) or `internal_error` (any 5xx), so those two are the only codes sent with
more than one status. Codes are lower-case `snake_case`, like the `error` values of OAuth.

Which code each domain error class of `@qauth-labs/shared-errors` answers, and which OAuth `error`
it answers on a protocol endpoint, is set once, in
`apps/auth-server/src/app/api-conventions/error-classes.ts`, as is the code of each error class a
route or a server library defines itself, such as the Shared Signals Framework transmitter's. A
test fails when a class has no entry, and a test keeps the problem types page equal to
`PROBLEM_CODES` in `apps/auth-server/src/app/api-conventions/problem.ts`.

## OpenAPI

Each family is published as OpenAPI 3.1, in a document of its own (#525). The listener that serves
the family serves it at `<prefix>/openapi.json`: `/admin/v1-rc.0/openapi.json` on the admin
listener, `/account/v1-rc.1/openapi.json` and `/developer/v1-rc.1/openapi.json` on the public one.
It is the family's operations cut from the listener's document, so an operation whose switch is off
is not in it (ADR-018 §5). It has its own `info`, with its contract version (`v1-rc.<M>`) as
`info.version`, a server entry, and the security schemes its operations take: `bearerAuth` and
`dpopAuth` (RFC 9449) on the account and developer APIs, `dpopAuth` alone on the admin API. The
docs site publishes each with every experimental switch on, as `openapi-<family>.json`
([Admin API](/reference/admin-api/#the-documents)), and `docs/api-baseline/` holds each under
default flags, the baseline the breaking-change check compares ([Enforcement](#enforcement)).

Every operation of a family carries:

- an `operationId` of the form `<resource>.<verb>`, unique in the document. The resource may have
  several segments: `realms.get`, `realms.list`, `realms.policies.update`. The verbs are `list`,
  `get`, `create`, `update` (`PATCH`), `replace` (`PUT`) and `delete`; any other verb names an
  action, such as `keys.rotate`;
- a security requirement. No family operation is anonymous;
- the five extensions below;
- error responses that reference the shared `Problem` schema, as `application/problem+json`.

Every other operation of the server lists its error responses too: a route names the statuses it
answers by design in `x-qauth-errors`, and the document adds 421, 429 and 500, which any operation
of a realm may answer (`/health` only 429), each referencing `Problem`, or `OAuthError` on an OAuth
protocol endpoint.

| Extension            | Values                             | Meaning                                                                                                                                                                                                                                                                                                                                                                                      |
| -------------------- | ---------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `x-qauth-class`      | `read`, `write`, `security`        | What the operation does. On the admin API it is the strictest class among the operation's permissions, and each permission needs its own class's scope: `qauth:admin:read`, `qauth:admin:write` or `qauth:admin:security`. On the account and developer APIs the operation needs its family's scope of its class, such as `qauth:developer:write`. `security` is used on the admin API only. |
| `x-qauth-permission` | a permission id, or a list of them | The permission the caller needs, such as `realms.read`. A list means the request decides which, for example a policy patch whose fields need `realms.policies.write`, `realms.policies.security` or both.                                                                                                                                                                                    |
| `x-qauth-effects`    | a list of effect tags              | Why an admin operation is a security operation ("defined by effect", ADR-019 Decision 7). Present and not empty exactly on security operations. The tags form a closed list, on [Security operations](/reference/security-operations/).                                                                                                                                                      |
| `x-qauth-two-admin`  | `recommended`                      | Set on every security operation: the admin console recommends a second admin's approval. A realm chooses where it is mandatory; that is realm policy, not part of the document.                                                                                                                                                                                                              |
| `x-qauth-stability`  | `stable`, `experimental`           | Where the operation stands under ADR-018 §5. Required on every operation of the server, not only the families.                                                                                                                                                                                                                                                                               |

An operation of the account API carries three more, which say what it asks of the person:
`x-qauth-fresh-authentication`, `x-qauth-act-chain` and `x-qauth-approval`. The last is `none`, or
`passkey` for one that runs only with the person's passkey approval of the exact call
([Approvals of account operations](#approvals-of-account-operations)). The
[account API's page](/reference/account-api/) has the rules of each.

On the developer and account APIs the scope an operation needs is its family's scope of its
`x-qauth-class`, `read` or `write` (#933): `clients.read`, `clients.apiKeys.read`,
`clients.secrets.read`, `clients.sessions.read`, `clients.tokens.read`, `cimd.read`, `realm.read`,
`resourceServers.read` and `search.read` need `qauth:developer:read`;
`clients.write`, `clients.apiKeys.write`, `clients.secrets.write`, `clients.sessions.write` and
`resourceServers.write` need `qauth:developer:write`; the account API's `profile.read` needs
`qauth:account:read` and its `password.write` `qauth:account:write`. A token without the scope gets
403 `forbidden` with an `insufficient_scope` challenge that names it.

On the admin API every id in `x-qauth-permission` is a permission of the
[admin catalog](/reference/admin-permissions/), and not a retired one, and `x-qauth-class` is the
strictest class among them (`read` < `write` < `security`). With one permission the operation
needs that class's scope. With a list, the request decides which scopes it needs: a policy patch
that changes only a write field needs `qauth:admin:write`, one that changes a security field needs
`qauth:admin:security`, and one that changes both needs both. The class still names the strictest
case, so a security operation never hides behind a write class and always carries its effects and
the two-admin marker.

Every admin operation is defined once, in the admin operation registry
([Security operations](/reference/security-operations/)), with its class, effects and permissions.
The document's `operationId` must name a registered operation, and its `x-qauth-class`,
`x-qauth-permission` and `x-qauth-effects` must be the registry's; the conventions check fails
otherwise. A route of the admin listener names its operation in its route config (`operation`) and
takes these members from the registry (`operationSchemaExtensions`), and the listener refuses to
boot a route that names no registered operation or whose members differ.

A request-dependent operation classifies each request (`classify`). By effect, a policy change
that lengthens an access-token, refresh-token or session lifetime or the key rotation interval, or
shortens or switches off audit-event retention, is `posture-loosening` and needs the security
class; shortening a lifetime or lengthening retention is a write. A field `classify` has no rule
for fails closed only when `classify` takes a merge patch's changed fields from the body with
`mergePatchLeafPaths(body)` and classifies them with `classifyByField`, which throws on a field its
table does not hold; a request-dependent merge-patch operation uses that pattern, since a
`classify` that reads only the fields it expects never sees the others.

An operation that reads the current state to classify (`loadState`) names the version of what it
read (`stateVersion`), which the route sends quoted as its `ETag`. The listener puts the version on
the classification and answers `428` when the request has no `If-Match` and `412` when it names
another version. The route still declares `If-Match` required in its header schema, so the
OpenAPI document says so; the listener checks for it before validation, so a request without it
gets `428`, not the `400` of a failed schema. The handler's write must be conditional on `classification.stateVersion` (an update that
matches the stored version, `412` when none does), or load, classify and write in one transaction
under `SELECT … FOR UPDATE`: otherwise a change made between the classification and the write runs
under a classification of other state.

An operation whose state is narrower than the resource its read answers may also give the version
in that read's `ETag` (`loadEntityVersion`), as `users.verify` and `users.delete` do. `If-Match` may
then name either version. A request that named the `ETag` carries it as
`classification.entityVersion`, and the handler's write must be conditional on it too. The approval
binds `stateVersion` alone.

A route declares all of it in its schema, and `@fastify/swagger` copies it onto the operation. On
the admin API the operation is defined once in the registry, and the route names it in its config
and spreads the registry's members into its schema:

```ts
// helpers/admin-operations.ts, listed in ADMIN_OPERATIONS
export const REALM_POLICIES_UPDATE = defineOperation({
  id: 'realms.policies.update',
  class: 'security',
  effects: [
    'credential-path',
    'token-content',
    'posture-loosening',
    'administration',
  ],
  permissions: ['realms.policies.write', 'realms.policies.security'],
  description: "Change a realm's policies.",
  loadState: loadRealmPolicies,
  stateVersion: (policies) => policies.version,
  classify: classifyByField({
    changedFields: (request) => mergePatchLeafPaths(request.body),
    fields: POLICY_FIELDS,
    unchanged: WRITE,
  }),
});

// the route, on the admin listener
fastify.patch(
  '/admin/v1-rc.0/realms/:realmId/policies',
  {
    config: { operation: REALM_POLICIES_UPDATE.id },
    schema: {
      // operationId, x-qauth-class, x-qauth-permission, x-qauth-effects and
      // x-qauth-two-admin, from the registry
      ...operationSchemaExtensions(REALM_POLICIES_UPDATE),
      security: [{ dpopAuth: [] }],
      'x-qauth-stability': 'stable',
      consumes: ['application/merge-patch+json'],
      params: z.object({ realmId: z.uuid() }),
      // Required, so the OpenAPI document says so. A request without it gets
      // 428 from the listener, which checks before validation, not 400.
      headers: z.looseObject({ 'if-match': z.string() }),
      body: realmPoliciesPatchSchema,
      response: {
        200: realmSchema,
        ...problemResponses(400, 401, 403, 404, 412, 422, 428),
      },
    },
  },
  handler
);
```

## Versioning

Inside a major version, changes are additive only:

- new endpoints;
- new optional request members;
- new response members.

Clients ignore unknown response members and unknown enum values. Requests with unknown members are
refused.

These are breaking changes, and only a new major version makes them:

- removing or renaming a member;
- changing a type;
- tightening validation;
- changing a status code;
- removing an endpoint.

**Deprecation.** A deprecation is announced in a minor release. The operation gets
`deprecated: true` in the OpenAPI document and its responses carry the `Deprecation` header (RFC
9745). A `Sunset` header (RFC 8594) is added once a date exists. Removal comes no sooner than 12
months after the announcement, and only in a new major release (ADR-018 §5).

**Major versions.** `v1` stays served for at least 12 months after `v2` ships, and until the next
major release.

### Release candidates

Before QAuth 1.0.0 nothing is promised, so no path or audience says `v1` yet. Each family is
served under `v1-rc.<M>`, today `v1-rc.0` for the admin API and `v1-rc.1` for the account and
developer APIs, and so is the Interaction API, at `v1-rc.0`. A breaking change before
1.0.0 raises `<M>`, so a prefix never names two contracts. The release that ships 1.0.0 serves
`v1`, and from then on the rules above apply. The same rule covers every QAuth-defined versioned
identifier (ADR-018 §5).

**Experimental operations.** An experimental operation sits behind a switch and carries
`x-qauth-stability: experimental`. It is absent from the published document while the switch is
off, and it may change in a minor release without a deprecation window (ADR-018 §5).

### Deprecations

| Operation                                         | Replacement                                                     | Deprecated in | Sunset |
| ------------------------------------------------- | --------------------------------------------------------------- | ------------- | ------ |
| `GET /api/clients`                                | `GET /developer/v1-rc.1/clients`                                | v0.2 (#524)   | —      |
| `POST /api/clients`                               | `POST /developer/v1-rc.1/clients`                               | v0.2 (#524)   | —      |
| `GET /api/clients/{id}`                           | `GET /developer/v1-rc.1/clients/{clientId}`                     | v0.2 (#524)   | —      |
| `PATCH /api/clients/{id}`                         | `PATCH /developer/v1-rc.1/clients/{clientId}`                   | v0.2 (#524)   | —      |
| `DELETE /api/clients/{id}`                        | `DELETE /developer/v1-rc.1/clients/{clientId}`                  | v0.2 (#524)   | —      |
| `POST /api/clients/{id}/regenerate-secret`        | `POST /developer/v1-rc.1/clients/{clientId}/regenerate-secret`  | v0.2 (#524)   | —      |
| `GET /api/clients/{clientId}/api-keys`            | `GET /developer/v1-rc.1/clients/{clientId}/api-keys`            | v0.2 (#524)   | —      |
| `POST /api/clients/{clientId}/api-keys`           | `POST /developer/v1-rc.1/clients/{clientId}/api-keys`           | v0.2 (#524)   | —      |
| `DELETE /api/clients/{clientId}/api-keys/{keyId}` | `DELETE /developer/v1-rc.1/clients/{clientId}/api-keys/{keyId}` | v0.2 (#524)   | —      |

Each answers as before, in its own shape, and carries `Deprecation: @1793404800` (2026-10-31) and
`Link: <https://docs.qauth.dev/reference/api-conventions/#deprecations>; rel="deprecation"` on every
response, errors included (`api-conventions/deprecation.ts`). No sunset date is set yet: before 1.0
nothing is promised, and the release-candidate cleanup removes these paths once their callers have
moved. The developer portal calls only the replacements.

Removed in v0.4 (#691, #1497, #1512), once the account console listed and revoked a person's connected apps:

| Removed operation                                        | Replacement                                    |
| -------------------------------------------------------- | ---------------------------------------------- |
| `GET /api/consents`                                      | `GET /account/v1-rc.1/consents`                |
| `DELETE /api/consents/{id}`                              | `DELETE /account/v1-rc.1/consents/{consentId}` |
| `GET /consents` (#1497)                                  | `GET /account/v1-rc.1/consents`                |
| `DELETE /consents/{id}`                                  | `DELETE /account/v1-rc.1/consents/{consentId}` |
| `GET /developer/v1-rc.0/consents` (#1512)                | `GET /account/v1-rc.1/consents`                |
| `DELETE /developer/v1-rc.0/consents/{consentId}` (#1512) | `DELETE /account/v1-rc.1/consents/{consentId}` |

The last two were operations of the developer API itself, so their removal raised that family to
`v1-rc.1` ([Release candidates](#release-candidates)).

The developer API's own `POST /developer/v1-rc.1/clients/{clientId}/regenerate-secret` is
deprecated since #606: a client holds two secrets, and its owner adds one with
`POST /developer/v1-rc.1/clients/{clientId}/secrets`, moves every deployment to it, then retires the
old one with `DELETE /developer/v1-rc.1/clients/{clientId}/secrets/{secretId}`. It keeps working for
one release: it adds a new secret and retires the client's others, as it always did, unless the
body says `"retireOlder": false`. It carries `Deprecation: @1797206400` (2026-12-14) and the same `Link`.

## Enforcement

- `apps/auth-server/src/app/api-conventions/openapi-conventions.ts` checks every operation under a
  family prefix: the `operationId`, the security requirement, the five extensions (an admin
  operation's permissions come from the admin catalog, and its class is the strictest class among
  them), the names, the id and time formats,
  closed request objects, the problem schema on error responses, cursor paging, Merge Patch
  bodies, and `If-Match` with its 412 and 428 answers. Its test runs the check
  over `stable-surface/openapi.json` and `apps/docs-site/public/openapi.json`, and
  `family-documents.test.ts` over each family's document. CI's stable-surface check regenerates
  every one of these files and fails when one differs from the committed copy, so the check reads
  what the server serves.
- Each family's document is a stable surface of its own (#525): `docs/api-baseline/openapi-<family>.json`,
  regenerated by `pnpm exec nx run auth-server:api-baseline`. The stable-surface check compares it
  with its copy at the last release through oasdiff and fails on a break no approval covers, so an
  additive change passes once the baseline is regenerated in the same pull request, and a breaking
  one needs an approval a reviewer sees. Each document validates against the OpenAPI 3.1 schema in
  its tests.
- The docs site's endpoint-coverage invariant (`apps/docs-site/src/invariants/endpoint-coverage.ts`)
  fails when a route of a family is not in its family's document, or an operation of the document
  is not on its docs page: [Admin API](/reference/admin-api/) for the admin API, and
  [API reference](/integrate/api-reference/) for the account and developer APIs.
- The stable-surface check also fails on an untagged operation, on a switch-gated operation that is
  not `experimental`, and on a break that no approval covers. Its rules are in
  [`stable-surface/README.md`](https://github.com/qauth-labs/qauth/blob/main/stable-surface/README.md).
- The error handler (`apps/auth-server/src/app/plugins/error-handler.ts`) builds the problem
  documents. Its tests, and the assembled-app tests in `error-handler-wiring.test.ts` and
  `error-format.integration.test.ts`, assert both formats on the wire.
