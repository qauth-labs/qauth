---
title: Admin API
description: Every operation of the admin API, /admin/v1-rc.0, with its operation id, and where the OpenAPI document of each API family is served and published.
sidebar:
  order: 4
lastVerified: '2026-12-31'
---

The admin API manages the deployment's realms and each realm: its hosts, its policies, its
clients and resource servers, its scope catalog, its accounts, its roles and groups, its AuthMethod
plugins, and the approvals of its security operations
([ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/), Decision 7). It
is served on the admin listener only, never on the public one. Every operation needs a DPoP-bound
admin access token, and a Bearer token is refused. A person's admin token comes only from a
sign-in with a passkey that verified the user (`amr` holds `pop`): a password sign-in gets no
admin scope and no admin audience, and an account with no passkey is pointed to its one-time
admin enrolment. Refreshing the token asks for no new passkey. The [API conventions](/reference/api-conventions/)
say how a request is authorized, which operations need an approval, and how errors, lists and
versions work.

The admin API is experimental. The admin listener runs only while `ADMIN_API_ENABLED` is on, and
it is off by default. Every operation is tagged `x-qauth-stability: experimental`, so it may change
in a minor release without a deprecation window
([Experimental features](/reference/experimental-features/)).

## The documents

Each API family has an OpenAPI 3.1 document of its own (#525), served by the listener that serves
the family:

| Family    | Served at                                             | Published as                                                              |
| --------- | ----------------------------------------------------- | ------------------------------------------------------------------------- |
| admin     | `GET /admin/v1-rc.0/openapi.json`, the admin listener | [`openapi-admin.json`](https://docs.qauth.dev/openapi-admin.json)         |
| account   | `GET /account/v1-rc.1/openapi.json`                   | [`openapi-account.json`](https://docs.qauth.dev/openapi-account.json)     |
| developer | `GET /developer/v1-rc.1/openapi.json`                 | [`openapi-developer.json`](https://docs.qauth.dev/openapi-developer.json) |

A document lists the operations of its family that the server serves. An operation whose switch is
off is not in it. The docs site publishes the documents of a server with every experimental switch
on, so they list every operation and tag each experimental one. Each document has its own `info`,
with its contract version (`v1-rc.0` here) as `info.version`, a server entry, and the security schemes
its operations take: `bearerAuth` and `dpopAuth` on the account and developer APIs, and `dpopAuth`
alone on the admin API. The documents are unauthenticated and cacheable.

The account API's whole contract, with the operations still to come, is a separate document:
[Account API](/reference/account-api/).

An admin operation carries the extensions of the
[API conventions](/reference/api-conventions/#openapi). `x-qauth-class` is `read`, `write` or
`security`. `x-qauth-permission` names the permissions it needs, listed on
[Admin permissions](/reference/admin-permissions/). A security operation also names its effects in
`x-qauth-effects` ([Security operations](/reference/security-operations/)) and carries
`x-qauth-two-admin: recommended`.

## Limits

The admin listener counts calls on its own, over one minute at a time, whatever the rate limit of
the public listener is. Past a count it answers 429 `too_many_requests`, with `Retry-After` in
seconds:

| Count                                                    | Allowed a minute | Past it                                                                                  |
| -------------------------------------------------------- | ---------------- | ---------------------------------------------------------------------------------------- |
| Refused calls of one address                             | 100              | A call with no DPoP token is refused before the token check. A valid token still passes. |
| Refused calls of one address that presented a DPoP token | 1,000            | Every call with a DPoP token is refused before the token check, a valid one too.         |
| Calls of one account, from any address                   | 100              | The account's calls are refused.                                                         |
| Calls of one address to the OpenAPI document             | 100              | The document is refused.                                                                 |

A refused call is one the token check answers 401: no token, a token that is not valid or has
expired, or a DPoP proof that does not fit. A refused DPoP token counts in the first two. Past the
first count alone it is still checked, and answered 429 instead of 401.

The second count is there because the server has to check each made-up DPoP token. It is ten times
as high as the first, so that the callers of one address do not hold each other back by accident:
the admin console calls the API from one address for all its users, and their expired sessions stay
far below it.

:::caution[Behind a proxy, all callers share the counts until you name it]
The address is the one that connects to the listener. Behind a proxy, such as the one that ends
TLS, that is the proxy's address, whoever calls. Anyone who can reach the proxy can then send 1,000
made-up tokens a minute, with no account, and keep every admin out for as long as they go on.
:::

**Name the proxy in `ADMIN_API_TRUST_PROXY`,** and each of its clients has counts of its own. The
listener then takes the client's address from the proxy's `X-Forwarded-For`, and an admin event
records that address in place of the proxy's. Nothing else changes: a DPoP proof is still checked
against `ADMIN_API_BASE_URL`, whatever `X-Forwarded-Host` and `X-Forwarded-Proto` say.

- **The proxy must write `X-Forwarded-For` itself.** It sets the header to the address that
  connected to it, or appends that address (nginx:
  `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`). The listener takes the last
  address that is not a listed one, so what a client put before it does not count. A proxy that
  passes the client's header on as it came lets each client choose its address.
- **The address alone, without a port.** Some load balancers write
  `X-Forwarded-For: 203.0.113.7:51234`, unless you set them not to. The listener does not read that
  as an address: all callers behind the proxy share the counts again, and an admin event has no
  address.
- **List the proxy's address alone.** Whoever connects from a listed address can choose the client's
  address, so it escapes the counts and an admin event names what it chose. A named range such as
  `uniquelocal`, or a whole container network, trusts every machine in it.
- **With more than one proxy in a row, list each,** and let each one behind the first append. One that
  sets the header there makes every client look like the proxy before it.
- **`TRUST_PROXY` is not read here.** It names the proxies of the public listener, which can be
  others.

Named or not, let only your admins' network and the admin console reach the proxy, and limit the
requests of each client there. The admin console calls from its own address for all its users, so
they share one count either way.

**A list or an object in a request** has a limit too, which the documents publish as `maxItems` or
`maxProperties`. The server counts the members before it reads one, so a list or an object that is
too long gets one error, which names it and none of its members. A filed approval names at most 32
members in `params` and 32 in `query`. The lists of a [realm file](/reference/realm-file/) have no
limit each: an import takes at most 5,000 entries in all.

## Realms

| Operation                                               | `operationId`             | What it does                                                                                                                                                           |
| ------------------------------------------------------- | ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /admin/v1-rc.0/realms/{realmId}`                   | `realms.get`              | Read a realm and its policies.                                                                                                                                         |
| `PATCH /admin/v1-rc.0/realms/{realmId}/policies`        | `realms.policies.update`  | Change a realm's policies ([Realm policies](/reference/realm-policies/)).                                                                                              |
| `POST /admin/v1-rc.0/realms/{realmId}/policies/preview` | `realms.policies.preview` | Preview a change of a realm's policies: what it changes and which approval it needs. Writes nothing.                                                                   |
| `POST /admin/v1-rc.0/realms/{realmId}/imports`          | `realms.imports.plan`     | Plan the import of a [realm file](/reference/realm-file/): every change and what it needs (`mode: "dry-run"`). Applies nothing.                                        |
| `POST /admin/v1-rc.0/realms/{realmId}/imports/apply`    | `realms.imports.apply`    | Apply the plan of a realm-file import the dry run answered, named by its digest, in one transaction ([Applying an import](/reference/realm-file/#applying-an-import)). |
| `GET /admin/v1-rc.0/realms/{realmId}/realm-file`        | `realms.export`           | Export the realm as a [realm file](/reference/realm-file/#the-export): its policies and operator clients, no secret.                                                   |

`realms.get` and `realms.policies.update` are the reference operations. A new admin operation is
built on them ([Adding an admin operation](/extend/adding-an-admin-operation/)). A realm's
representation shows its `issuer` and its `hosts`, the issuer host (`primary`) first.

### The brand logo

A realm's brand holds a logo for light mode and one for dark mode, apart from its policies, so that
no image is in a policy diff, an audit row or a realm file (#695). Reading them needs `realms.read`;
uploading and removing them, writes like the rest of the brand, need `realms.policies.write` and no
approval.

| Operation                                                     | `operationId`               | What it does                                                                                                             |
| ------------------------------------------------------------- | --------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `GET /admin/v1-rc.0/realms/{realmId}/brand/logos`             | `realms.brand.logos.list`   | List the realm's logos: for `light` and `dark`, the stored logo's dimensions, size and SHA-256, or `null`.               |
| `GET /admin/v1-rc.0/realms/{realmId}/brand/logos/{scheme}`    | `realms.brand.logos.get`    | Read one logo with its PNG in base64; its `ETag` is its SHA-256.                                                         |
| `PUT /admin/v1-rc.0/realms/{realmId}/brand/logos/{scheme}`    | `realms.brand.logos.put`    | Upload a logo, `{ "image": "<base64>" }`, under `If-Match`: the stored logo's SHA-256, `"none"` for a first one, or `*`. |
| `DELETE /admin/v1-rc.0/realms/{realmId}/brand/logos/{scheme}` | `realms.brand.logos.delete` | Remove a logo.                                                                                                           |

The server keeps only a PNG it wrote itself. It refuses an upload over 256 KiB (`413`) and anything
that is not a PNG, a malformed PNG, and a width or height outside 1 to 2048 pixels, read from the
PNG's header before any image data is inflated (`422`, with the reason at `/image`). It decodes the
pixels with a ceiling of exactly what the dimensions need and stores them re-encoded: 8-bit RGBA,
not interlaced, with no text, EXIF, colour profile or other ancillary chunk and nothing after the
image, at most 1 MiB. One picture is decoded at a time, the realms in turn; an upload that finds its
realm's few places taken answers `503` with `Retry-After`. The audit row records the scheme, size,
dimensions and SHA-256, never the image.

### The realm lifecycle

Only operator-realm admins add, disable and delete realms and change their hosts
([ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/), Decision 1,
#694). These operations need `realms.write` or `realms.security`, which a realm-local admin never
holds, whatever its role lists ([Admin permissions](/reference/admin-permissions/)). The realm list,
a new realm and the operator-realm split act on the deployment, so they sit under the operator
realm's path: their
`{realmId}` is the operator realm's id, and under another realm's path they answer `404`. The list
shows a realm only when one of the caller's grants covers it and gives `realms.read`: a grant on
every realm lists them all, and the list confirms no realm the caller could not read. The admin
console's `/realms` pages run these operations but the split, which `qauth realm split` runs.

| Operation                                             | `operationId`           | What it does                                                                                                                                           |
| ----------------------------------------------------- | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `GET /admin/v1-rc.0/realms/{realmId}/realms`          | `realms.list`           | List the realms the caller may read, newest first, a page at a time.                                                                                   |
| `POST /admin/v1-rc.0/realms/{realmId}/realms`         | `realms.create`         | Create a realm with its name and issuer. The issuer's host becomes its permanent issuer host. A security operation.                                    |
| `POST /admin/v1-rc.0/realms/{realmId}/disable`        | `realms.disable`        | Disable a realm: its hosts answer `421`, and its admins cannot sign in to the admin API. Never the operator realm.                                     |
| `POST /admin/v1-rc.0/realms/{realmId}/enable`         | `realms.enable`         | Enable a disabled realm again.                                                                                                                         |
| `DELETE /admin/v1-rc.0/realms/{realmId}`              | `realms.delete`         | Delete a realm with everything in it, against its `ETag`. A security operation. Never the operator realm, and never a live realm whose sandbox exists. |
| `POST /admin/v1-rc.0/realms/{realmId}/hosts`          | `realms.hosts.add`      | Add an endpoint host ([Topology](/operate/topology/#endpoint-hosts)).                                                                                  |
| `DELETE /admin/v1-rc.0/realms/{realmId}/hosts/{host}` | `realms.hosts.remove`   | Remove an endpoint host. The issuer host is never removed (`409`).                                                                                     |
| `POST /admin/v1-rc.0/realms/{realmId}/sandbox`        | `realms.sandbox.create` | Create the live realm's paired sandbox realm ([Sandbox realm](/operate/sandbox-realm/#creating-a-sandbox)). A security operation.                      |
| `GET /admin/v1-rc.0/realms/{realmId}/sandbox`         | `realms.sandbox.get`    | Read the realm's pairing: the live realm and its sandbox, or none.                                                                                     |
| `POST /admin/v1-rc.0/realms/{realmId}/split`          | `realms.operator.split` | Split the operator realm from the default realm, once, before any realm is added. A security operation.                                                |

- **Hosts.** A host belongs to one realm: a host any realm has, as its issuer host or an endpoint
  host, sandbox twins included, is refused with `409` (`already_exists`). A wildcard, or a value
  that is not a host, is refused with `422`, naming the member. A host is stored without its port:
  a port, when given, is dropped. An issuer host cannot be an IP address; an endpoint host can.
- **The issuer host is permanent.** A new realm's issuer is an origin, with no path (`422`
  otherwise). No operation takes an issuer for a realm that exists, and the issuer host is never
  removed. The answer of `realms.create` and `realms.sandbox.create` carries
  `notices` saying so, and saying that the operator sets up the host's DNS name and TLS certificate;
  QAuth does neither ([Topology](/operate/topology/#dns-and-tls-per-realm)).
- **Keys.** A new realm, and a new sandbox, get their own keys in the transaction that creates them.
  The process that answers must hold the signer role ([Service roles](/operate/service-roles/));
  any other answers `503` and creates nothing.
- **Deletion.** `realms.delete` takes the realm's accounts, clients, keys, sessions, grants,
  policies and secrets, and frees its hosts. Its audit log and events stay, and the deletion's
  `admin.change_applied` event joins the operator realm's chain. The approval binds the realm's
  `ETag`, its version, which moves with its policies, when it is disabled or enabled, and when its
  hosts change: an approval filed before such a change no longer runs (`412`). Four realms are not
  deleted, and the answer is `409` before an approval can be filed:
  - the operator realm;
  - the default realm, which the server creates at start when it is missing: it would come back
    empty, with new keys. To delete it, first set
    [`DEFAULT_REALM_NAME` and `JWT_ISSUER`](/operate/configuration/) to another realm and its
    issuer, and restart every node;
  - a live realm whose sandbox exists: delete the sandbox first;
  - the only realm beside the operator realm, which would undo the operator-realm split.

  A deletion waits for the approved operations of the realm that are running, and for the creation
  or deletion of another realm. When one of them runs longer than the server waits for a lock
  ([`DB_LOCK_TIMEOUT`](/operate/database-limits/), 10 seconds by default), the answer is `503` with
  `Retry-After`, and the approval can still be used. When two approved deletions of one realm run
  at once, one deletes it and the other answers `403` `approval_required`: its approval went with
  the realm.

- **Other nodes.** The node that makes a change forgets its cached hosts at once. Another node
  answers a host as it was for up to 30 seconds.
- **The operator-realm split comes first.** In simple mode the default realm is also the operator
  realm, and adding a second realm splits the two
  ([The operator realm](/operate/topology/#the-operator-realm)). While the operator realm is the
  deployment's only realm, `realms.create` answers `409`. `realms.operator.split`, under the
  operator realm's path, takes the new operator realm's `name` and `issuer` and, optionally,
  `enrolmentExpiresInMinutes` (1 to 1440, default 60). The caller holds `security-admin` on every
  realm, or every permission of it, as the first admin it enrols does; else it is `403`. In one
  transaction:
  - a realm with that name and issuer is created, on its permanent issuer host, with its own keys,
    the deployment's policy seeds and the two-admin set of the realm it splits from;
  - the operator flag moves to it, so its admins administer every realm from then on. The realm
    split from keeps its host, issuer, accounts, clients, keys and tokens;
  - the grants on every realm, or on another realm, that the former operator realm's accounts held
    are revoked, since they no longer grant anything. Its admins administer it alone through their
    grants on it;
  - the new operator realm's first admin is enrolled: an account with no credential, with the
    `security-admin` role on every realm. The answer's `enrolment.url` is its one-time enrolment URL,
    shown this once and never stored. Whoever opens it registers the account's first passkey. The
    account approves requests seven days after that registration, under the two-admin rule;
    `enrolment.approvesFrom` is the earliest time it could.

  The former operator realm's service accounts are left as they are, and are refused from then on,
  because a service account lives in the operator realm. The answer lists them in
  `stoppedServiceAccounts`, and its `notices` say what the operator does next. The split runs once:
  with a realm next to the operator realm it answers `409`. `qauth realm split` runs it from the
  operator CLI ([Realm files](/operate/realm-file/#split-the-operator-realm)), and the
  [upgrade guide](/operate/upgrades/#the-operator-realm) gives the steps around it.

## Keys

| Operation                                                | `operationId` | What it does                                                                                                    |
| -------------------------------------------------------- | ------------- | --------------------------------------------------------------------------------------------------------------- |
| `GET /admin/v1-rc.0/realms/{realmId}/keys`               | `keys.list`   | List the realm's keys by purpose, with each one's next planned rotation, the JWKS and the hybrid-signing state. |
| `GET /admin/v1-rc.0/realms/{realmId}/keys/{kid}`         | `keys.get`    | Read a key, its next rotation and what retiring it would end.                                                   |
| `POST /admin/v1-rc.0/realms/{realmId}/keys/{kid}/rotate` | `keys.rotate` | Start the rotation of an active key before it is due. A security operation.                                     |
| `POST /admin/v1-rc.0/realms/{realmId}/keys/{kid}/retire` | `keys.retire` | Retire a token-signing key that may be compromised, at once. A security operation.                              |

Reading needs `keys.read`, which every built-in role that reads holds; the other two need
`keys.security` and an approval filed for exactly that key, with its `ETag` in `If-Match`
([#1510](https://github.com/qauth-labs/qauth/issues/1510)). `qauth:admin:write` reaches neither.
No operation answers a private key, and the `admin` role holds none to answer.

- **The list** is one document, not pages. Each purpose says whether its keys are published and
  whether the schedule rotates them (`automaticRotation`); its `rotations` say when the next key is
  published and the earliest moment it signs. `jwks` is the JWKS the realm serves.
- **A rotation** publishes the next key at once and signs with it only after `KEY_PREPUBLISH_DAYS`.
  Every active key of the purpose rotates with the one named. A next key that waits already is
  answered with `created: false`, and calling again creates no second one. `409` for a key that is
  not active, and for one of a purpose no schedule rotates.
- **A retirement** takes the key, and the rest of its hybrid set, out of the JWKS at once; a new key
  signs in its place, and every token it signed is refused. `keys.get` says before, in
  `retirement`, how many sessions and refresh-token families end. The refresh tokens go in the
  call's transaction and the sessions after it: the answer's `sessionRevocation` is a
  [realm-wide sign-out](#realm-sessions) to follow. `409` for a key of another purpose than
  `token_signing` and `ml_dsa_token_signing`, and for one retired so already.
- **Both need the signer on the same process.** A new key is sealed under the KEK, so a process
  that runs `admin` without `signer` answers `503`, changes nothing, and leaves the approval unused.
- **The KEK's own rotation has no operation.** It is a
  [host command](/operate/keys/#rotating-the-kek-auth-serverkeysrewrap).

[Keys](/operate/keys/) explains the states, the windows and how fast a retired key stops working.

## Realm sessions

| Operation                                                                | `operationId`                   | What it does                                                                              |
| ------------------------------------------------------------------------ | ------------------------------- | ----------------------------------------------------------------------------------------- |
| `GET /admin/v1-rc.0/realms/{realmId}/sessions`                           | `realms.sessions.list`          | List the realm's live sessions, or with `state=ended` those that ended, a page at a time. |
| `POST /admin/v1-rc.0/realms/{realmId}/sessions/revoke-all`               | `realms.sessions.revokeAll`     | Sign the whole realm out, or everything used in it since a time. A security operation.    |
| `GET /admin/v1-rc.0/realms/{realmId}/session-revocations/{revocationId}` | `realms.sessionRevocations.get` | Read how far a realm-wide sign-out is.                                                    |

Reading needs `realms.sessions.read`, which every built-in role that reads holds; signing out needs
`realms.sessions.security` and an approval filed for exactly that bound
([#1510](https://github.com/qauth-labs/qauth/issues/1510)).

- **The list** names a session's user by id and display name, never by address, and does not show
  where it was used from: that is in `users.sessions.list`. An ended session stays until
  `SESSION_RETENTION_DAYS` removes it, and says when and why it ended.
- **Where each back-channel logout stands** is in an ended session's `end.logoutDeliveries`: one
  entry per client its end was told to, `queued`, `pending`, `delivered` or `failed`, with the
  attempts, the last status code and the last error class. A client without a
  `backchannel_logout_uri` is told nothing and has no entry.
- **Signing out** answers `202` with the sign-out, and its address in `Location`. In the call's own
  transaction every refresh token it covers is revoked and every unredeemed authorization code
  spent. The sessions then end in batches, each client a session signed in to told by
  [back-channel logout](/integrate/oauth-flow/#back-channel-logout). A device approved in one of
  those sessions collects no tokens. `activeSince`, an optional time that is not in the future,
  limits it to what was used at or after that time.
- **The progress** is `state` (`running` or `completed`), `total` and `ended`. A run whose server
  stops is taken over by another `admin` process within two minutes.
- **What it does not end.** An access token issued before stays valid until it expires, at most
  `ACCESS_TOKEN_LIFESPAN`; only `keys.retire` refuses those at once. A session that began more than a
  few seconds after the call is not ended. Someone who finished a sign-up or a password reset before
  the call, and had not yet answered the app's consent page, can still answer it. The admin who
  calls is signed out too when their account is in the realm.
- **Two admins** approve it where the realm's `admin.twoAdminMandatoryOperations` lists it, or lists
  `users.sessions.revokeAll` or `clients.sessions.revokeAll`.

Each session it ends is recorded as
[`user.session_revoked`](/reference/events/) with the reason `realm_signed_out`.

## Approvals

| Operation                                                            | `operationId`             | What it does                                              |
| -------------------------------------------------------------------- | ------------------------- | --------------------------------------------------------- |
| `POST /admin/v1-rc.0/realms/{realmId}/approvals`                     | `approvals.create`        | File an approval for one request of a security operation. |
| `GET /admin/v1-rc.0/realms/{realmId}/approvals/{approvalId}`         | `approvals.get`           | Read an approval request.                                 |
| `POST /admin/v1-rc.0/realms/{realmId}/approvals/{approvalId}/cancel` | `approvals.cancel`        | Withdraw an approval request the caller filed.            |
| `GET /admin/v1-rc.0/realms/{realmId}/approvals`                      | `approvals.list`          | List the approval requests the caller may read.           |
| `GET /admin/v1-rc.0/realms/{realmId}/security-operations`            | `securityOperations.list` | List the server's security operations.                    |

The [API conventions](/reference/api-conventions/) say how an approval is filed, approved and used.

`approvals.list` (`approvals.read`, #1321) lists the requests the caller may read and could approve
or did, newest first: the ones it filed, the ones it approved, and, when its grants made before a
request let it approve that request's operation, the ones another admin still has to approve. No
admin sees another admin's request unless it could approve it or did. `view=mine` keeps the caller's own requests, `view=waiting` the pending ones the
caller may approve now, and `status` one status as shown. Each item is the approval as
`approvals.get` answers it, with its rendered `display` while it is open and the requester's reason
as quoted text, never markup, and `caller`: `mayApprove`, and when it is false the `refusal` that
says why:

| `refusal`           | The caller may not approve because                                                                                                                           |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `own_request`       | it filed the request. A requester gives its own step-up on the approval page; `approvals` shows whether it is in.                                            |
| `already_approved`  | it gave the request an approval already.                                                                                                                     |
| `not_pending`       | the request waits for no approval any more: approved, used, denied, cancelled or expired.                                                                    |
| `recent_change`     | in the 7 days before the request its account was created, was granted a role, or had its credentials, identifier or contact address changed.                 |
| `requester_passkey` | every passkey it could approve with is registered to the requester's account too.                                                                            |
| `shared_passkey`    | none of its passkeys may approve the request, and at least one only because it gave the request an approval already or is registered to an account that did. |
| `no_passkey`        | the deployment's approval factor holds no passkey of its account.                                                                                            |
| `no_factor`         | the deployment has no approval factor (passkeys are off, `WEBAUTHN_ENABLED`), so its approval page takes no approval.                                        |

The two-admin rule decides `mayApprove` as the approval page does before it asks for the passkey
([Security operations](/reference/security-operations/#two-admin-approval)). The passkey checks
read the credentials the deployment's approval factor holds for the caller: the passkeys of its
account in its own realm. A server without a factor (passkeys off) takes no approval on its
approval page, so an admin the rule would let approve gets `no_factor` there, and `view=waiting`
lists nothing. A page may hold fewer items than
`limit` and still name a `nextCursor`: one page reads at most 1,000 approvals, and the next goes
on from where it stopped. A request that was used, denied, withdrawn or left to expire stays in the
list for 90 days after it expired, or until the account that filed it or its realm is deleted.
[Approval retention](/operate/observability/#approval-retention) says what the admin audit log keeps
after that, and what it does not.

`securityOperations.list` (`realms.read`) lists every security operation of the server's
registry: its id as `operation`, what it does as `description`, and its `effects`. Those are the
ids a realm's mandatory two-admin set, `admin.twoAdminMandatoryOperations`, names, which
`realms.policies.update` changes. The approval engine's own `approvals.create` and
`approvals.cancel` are not listed: no approval is asked for them.

## Clients

| Operation                                                                                  | `operationId`                        | What it does                                         |
| ------------------------------------------------------------------------------------------ | ------------------------------------ | ---------------------------------------------------- |
| `GET /admin/v1-rc.0/realms/{realmId}/clients`                                              | `clients.list`                       | List the clients of a realm.                         |
| `POST /admin/v1-rc.0/realms/{realmId}/clients`                                             | `clients.create`                     | Register a client.                                   |
| `GET /admin/v1-rc.0/realms/{realmId}/clients/{clientId}`                                   | `clients.get`                        | Read a client.                                       |
| `PATCH /admin/v1-rc.0/realms/{realmId}/clients/{clientId}`                                 | `clients.update`                     | Change a client.                                     |
| `DELETE /admin/v1-rc.0/realms/{realmId}/clients/{clientId}`                                | `clients.delete`                     | Delete a client.                                     |
| `POST /admin/v1-rc.0/realms/{realmId}/clients/{clientId}/preview`                          | `clients.preview`                    | Preview a change of a client. Writes nothing.        |
| `POST /admin/v1-rc.0/realms/{realmId}/clients/{clientId}/enable`                           | `clients.enable`                     | Enable a client.                                     |
| `POST /admin/v1-rc.0/realms/{realmId}/clients/{clientId}/disable`                          | `clients.disable`                    | Suspend a client.                                    |
| `GET /admin/v1-rc.0/realms/{realmId}/clients/{clientId}/secrets`                           | `clients.secrets.list`               | List a client's secrets, never their values.         |
| `POST /admin/v1-rc.0/realms/{realmId}/clients/{clientId}/secrets`                          | `clients.secrets.create`             | Add a secret, answered once.                         |
| `DELETE /admin/v1-rc.0/realms/{realmId}/clients/{clientId}/secrets/{secretId}`             | `clients.secrets.delete`             | Retire a secret.                                     |
| `GET /admin/v1-rc.0/realms/{realmId}/clients/{clientId}/refresh-families`                  | `clients.refreshFamilies.list`       | List a client's live refresh families.               |
| `DELETE /admin/v1-rc.0/realms/{realmId}/clients/{clientId}/refresh-families/{familyId}`    | `clients.refreshFamilies.delete`     | Revoke one refresh family.                           |
| `GET /admin/v1-rc.0/realms/{realmId}/clients/{clientId}/sessions`                          | `clients.sessions.list`              | List the sessions signed in to a client.             |
| `DELETE /admin/v1-rc.0/realms/{realmId}/clients/{clientId}/sessions/{sessionId}`           | `clients.sessions.delete`            | End a client's part of one session.                  |
| `POST /admin/v1-rc.0/realms/{realmId}/clients/{clientId}/sessions/revoke-all`              | `clients.sessions.revokeAll`         | Revoke every session and refresh family of a client. |
| `GET /admin/v1-rc.0/realms/{realmId}/clients/{clientId}/logo`                              | `clients.logo.get`                   | Read a client's logo, with its PNG in base64.        |
| `PUT /admin/v1-rc.0/realms/{realmId}/clients/{clientId}/logo`                              | `clients.logo.put`                   | Upload a client's logo, under `If-Match`.            |
| `DELETE /admin/v1-rc.0/realms/{realmId}/clients/{clientId}/logo`                           | `clients.logo.delete`                | Remove a client's logo.                              |
| `GET /admin/v1-rc.0/realms/{realmId}/clients/{clientId}/service-account-roles`             | `clients.serviceAccountRoles.list`   | List the roles a client holds as itself.             |
| `PUT /admin/v1-rc.0/realms/{realmId}/clients/{clientId}/service-account-roles/{roleId}`    | `clients.serviceAccountRoles.assign` | Give a client a role as itself.                      |
| `DELETE /admin/v1-rc.0/realms/{realmId}/clients/{clientId}/service-account-roles/{roleId}` | `clients.serviceAccountRoles.remove` | Take a role from a client.                           |

[Clients](/operate/clients/) explains each one, and which changes need an approval.

A client's `idTokenSignedResponseAlg` is the algorithm of its ID tokens and
of the logout tokens it is sent (#1241): `RS256`, `ES384`, `EdDSA`,
`ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`, one the realm signs ID tokens with,
else 422 at `/idTokenSignedResponseAlg`; `null` takes the realm's own. See
[Keys for plain ML-DSA tokens](/operate/keys/#keys-for-plain-ml-dsa-tokens).

A client's `signInPolicy` (#1511) is its own sign-in policy, `null` or a member
for each setting of the realm's `signIn` group, `null` where the client leaves
it to the realm. A member looser than the realm's is `422` at its pointer, such
as `/signInPolicy/mfa` ([A client's own sign-in policy](/operate/clients/#a-clients-own-sign-in-policy)).
A logo is a write with `clients.write`, and a service account role a security
operation with `roles.security`.

### Validating a client metadata document

| Operation                                            | `operationId`   | What it does                                                   |
| ---------------------------------------------------- | --------------- | -------------------------------------------------------------- |
| `POST /admin/v1-rc.0/realms/{realmId}/cimd/validate` | `cimd.validate` | Say what the realm would make of a client's metadata document. |

It takes `{ "url": "…" }`, the URL an MCP client would send as its `client_id`, and
answers what the developer API's `developer.cimd.validate` answers: the verdict
authorization would reach (`accepted`, `refused`, or `unavailable` while the document
cannot be read) and every finding, each with its code, severity, member and fix. It
applies the realm's CIMD policy, fetches the document through the egress client only
if the URL and the policy take it, never from an address that is not public, and
answers no part of the document. Nothing is stored. It needs `clients.read`, and
`qauth cimd validate` calls it in remote mode.

## Search and the token inspector

| Operation                                             | `operationId`    | What it does                               |
| ----------------------------------------------------- | ---------------- | ------------------------------------------ |
| `GET /admin/v1-rc.0/realms/{realmId}/search`          | `search.run`     | Search a realm.                            |
| `POST /admin/v1-rc.0/realms/{realmId}/tokens/inspect` | `tokens.inspect` | Say what the realm says of a pasted token. |

The admin console's search box and token inspector (#607). `search.run` takes `q` (1 to 256
characters) and `limit` (1 to 20, 5 by default) and answers the realm's results in groups: accounts
by name or address, with their primary identifier, and a session by its `sid`, with its account; a
caller who also holds `clients.read` gets the realm's clients by name or `client_id`, and a revoked
access token by its `jti`, from the denylist that holds it until it would have expired. It needs
`users.read`. A `q` that reads as a JWT is refused with `400`, so a token never reaches a URL, and
`q` is censored in logged URLs.

`tokens.inspect` takes `{ "token": "eyJ…" }`, at most 16 KiB, and needs `clients.read`. It verifies
the signature against the realm's keys, whatever their state, and the issuer against the realm's:
a token it did not issue is answered `{ "issuedByRealm": false }` and nothing more. Otherwise it
answers the token's type, the key that signed it (`kid`, algorithm, purpose and state), its
subject, client, audience, scopes, `jti`, `sid` and times, whether the token or its session was
revoked, and whether the realm still verifies tokens with its key: a key retired in a rotation does
until its window ends. A hybrid token is read by its classical signature. The token is never logged,
stored or answered, and each admin may inspect `TOKEN_INSPECT_RATE_LIMIT` tokens per
`TOKEN_INSPECT_RATE_WINDOW` seconds.

## Resource servers

| Operation                                                                          | `operationId`             | What it does                                           |
| ---------------------------------------------------------------------------------- | ------------------------- | ------------------------------------------------------ |
| `GET /admin/v1-rc.0/realms/{realmId}/resource-servers`                             | `resourceServers.list`    | List the resource servers of a realm.                  |
| `POST /admin/v1-rc.0/realms/{realmId}/resource-servers`                            | `resourceServers.create`  | Register a resource server.                            |
| `GET /admin/v1-rc.0/realms/{realmId}/resource-servers/{resourceServerId}`          | `resourceServers.get`     | Read a resource server.                                |
| `PATCH /admin/v1-rc.0/realms/{realmId}/resource-servers/{resourceServerId}`        | `resourceServers.update`  | Change a resource server.                              |
| `DELETE /admin/v1-rc.0/realms/{realmId}/resource-servers/{resourceServerId}`       | `resourceServers.delete`  | Delete a resource server.                              |
| `POST /admin/v1-rc.0/realms/{realmId}/resource-servers/{resourceServerId}/preview` | `resourceServers.preview` | Preview a change of a resource server. Writes nothing. |

A resource server's `accessTokenSigningAlg` is `RS256` when its access tokens
are signed with the realm's RS256 key, for a resource server that verifies RSA
signatures only (#1177), `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` when they are
plain ML-DSA tokens signed with the realm's key of that set (#1241), and `null`
when they take the realm's own algorithm.
`resourceServers.create` takes it, `resourceServers.update` sets it, or gives
back the realm's own with `null`, and the preview and the approval show it.
An algorithm is refused with 422, naming `accessTokenSigningAlg`, while the
realm holds no active key of it (`token_signing` for RS256,
`ml_dsa_token_signing` for an ML-DSA set). A token for such a resource is
issued only to a client whose `audience` lists it. See
[Access tokens for a resource that verifies RSA only](/operate/keys/#access-tokens-for-a-resource-that-verifies-rsa-only).

A resource server also has a `name`, an `owner` and a `status` (#605). `owner` is the developer
who registered it through the developer API, or `null` for one an operator registered (the admin
API, the realm file, the seed). `status` is `approved`, `pending`, `rejected` or `disabled`, and
only `approved` is in force: a resource server in any other status binds no scope. A request that
names a `disabled` one, or one out of force that an operator registered or an admin approved
before, is refused with `invalid_target`. One a developer registered that no admin has ever
approved changes nothing for its URL: a request that names it is answered as if no one had
registered it. An admin who wants no token issued for that URL disables it. One a
developer registers is `pending` while the realm's `resourceServers.approvalRequired` policy is
on, as it is by default, and `approved` otherwise; one an admin registers is `approved`.
`resourceServers.update` sets `status` and `name`, and a change of `status` goes through the
approval of a `security` change, which shows every scope, every consent text, the clients and the
algorithm of the resource server it approves. When a developer's resource server is approved or
rejected, its owner is told by mail (`resource_server_reviewed`); the mail names no URL.
`resourceServers.list` takes `?status=` to list the resource servers of one status alone, such as
`pending`, the queue an admin reviews (#705); the admin console's `/resource-servers` page leads
with it.

A developer cannot register a URL the realm registers, or one a client the developer does not own
names as its `audience`, an ID-JAG target or `client_id`, nor the realm's issuer or an endpoint
under it. A URL that clients name only in a request's `resource`, such as an MCP server the realm
does not register, is stored nowhere, so a developer can register it: read whose URL it is before
approving one. Register the realm's own resource servers (this API, the realm file or the seed), so
no developer can. A realm holds at most 1,000 pending ones; a developer who registers one more is
refused until some are reviewed. To remove a
registration that was not the developer's to make, and keep them from making it again, disable
their account, which the developer API refuses at once, then delete the registration with
`resourceServers.delete`; deleting the account instead leaves its resource servers to the operator
(`owner` becomes `null`).

## Scope catalog

| Operation                                                       | `operationId`    | What it does                                    |
| --------------------------------------------------------------- | ---------------- | ----------------------------------------------- |
| `GET /admin/v1-rc.0/realms/{realmId}/scopes`                    | `scopes.list`    | List the scopes of a realm's catalog.           |
| `POST /admin/v1-rc.0/realms/{realmId}/scopes`                   | `scopes.create`  | Add a scope to the catalog.                     |
| `GET /admin/v1-rc.0/realms/{realmId}/scopes/{scopeId}`          | `scopes.get`     | Read a scope of the catalog.                    |
| `PATCH /admin/v1-rc.0/realms/{realmId}/scopes/{scopeId}`        | `scopes.update`  | Change a scope's consent text, flag or clients. |
| `DELETE /admin/v1-rc.0/realms/{realmId}/scopes/{scopeId}`       | `scopes.delete`  | Remove a scope from the catalog.                |
| `POST /admin/v1-rc.0/realms/{realmId}/scopes/{scopeId}/preview` | `scopes.preview` | Preview a change of a scope. Writes nothing.    |

Each realm holds a scope catalog
([ADR-020](/reference/records/adr/020-ui-surfaces-and-acceptance-criteria/) §3, #702): each
scope's value, its consent text by BCP 47 locale (`en` always among them, shown when the user's
locales hold none of the others), whether it is sensitive, and the clients it is open to,
`any_client` or a list of `client_id`s. The catalog narrows a client's own `scopes`, never widens
them: a client gets a scope of the catalog at `/oauth/authorize` and at the token endpoint only
when its own list holds it and the catalog opens it to the client. A scope the catalog does not
hold keeps the client's list as its only rule. A scope a registered resource server defines keeps
the resource server's rule and text, and when the catalog holds it too, the catalog narrows that
rule as well: the client gets it only when both open it to the client. Discovery's
`scopes_supported` lists the system scopes and the catalog's scopes open to any client, without
the `agent:*` scopes and the reserved `qauth:` namespace: the name of a scope open only to listed
clients is not published.

Every realm's catalog holds the system scopes, `openid`, `profile`, `email`, `offline_access`,
`agent:readonly`, `agent:admin` and `agent:exec`, from its creation. A system scope keeps its
meaning: it is never sensitive, it is open to every client, and it is never removed (422); only its
consent text changes. A new scope's value is matched exactly: QAuth's own scopes, a `qauth:` scope
and a value with `*`, `{` or `}` are refused (there are no parameterized scopes). Every change of
the catalog is a security operation with the effect `token-content`: `scopes.create`,
`scopes.update` and `scopes.delete` need `qauth:admin:security`, the permission `scopes.security`
and an approval, and `qauth:admin:write` changes nothing. A change and a deletion name the
scope's ETag in `If-Match`. The realm file holds the catalog as its `scopes` section
([Realm file](/reference/realm-file/#scopes)).

## Token mappers

| Operation                                                   | `operationId`    | What it does                                                                                             |
| ----------------------------------------------------------- | ---------------- | -------------------------------------------------------------------------------------------------------- |
| `GET /admin/v1-rc.0/realms/{realmId}/mappers`               | `mappers.list`   | List the mappers of a client (`?client_id=`) or of a catalog scope (`?scope=`), in the order they apply. |
| `POST /admin/v1-rc.0/realms/{realmId}/mappers`              | `mappers.create` | Add a mapper to a client or a catalog scope.                                                             |
| `POST /admin/v1-rc.0/realms/{realmId}/mappers/dry-run`      | `mappers.dryRun` | Dry-run a mapper's document for an account: its claims, never a token. Writes nothing.                   |
| `GET /admin/v1-rc.0/realms/{realmId}/mappers/{mapperId}`    | `mappers.get`    | Read a mapper.                                                                                           |
| `PATCH /admin/v1-rc.0/realms/{realmId}/mappers/{mapperId}`  | `mappers.update` | Change a mapper's name or document.                                                                      |
| `DELETE /admin/v1-rc.0/realms/{realmId}/mappers/{mapperId}` | `mappers.delete` | Remove a mapper.                                                                                         |

A realm's [token mappers](/reference/token-mappers/) (#703, #704) turn an account's data into the
claims of its tokens. A mapper is attached to a client of the realm, named by its `client_id`, or
to a scope of its catalog, named by its value, and never moves; its `definition` is a document of
the mapper language. Adding, changing and removing a mapper are security operations with the
effect `token-content`: `mappers.create`, `mappers.update` and `mappers.delete` need
`qauth:admin:security`, the permission `mappers.security` and an approval, and
`qauth:admin:write` changes nothing. A mapper that writes a reserved claim is refused before an
approval is filed (400), and an audience mapper for a resource the realm has not registered and
approved at the write (422). A change and a deletion name the mapper's ETag in `If-Match`; a name
its client or scope already holds is 409. `mappers.dryRun` needs `mappers.read`, `users.read`,
`roles.read` and `groups.read`: it reads the account's attributes, roles and groups through the
claim step and answers the claims only.

The realm file holds the mappers of the clients the operator manages and of the catalog's scopes
in its [`mappers` section](/reference/realm-file/#mappers): the export writes them, and an import
plans each mapper it adds, changes or removes as the security change of `mappers.create`,
`mappers.update` or `mappers.delete`.

## Identity providers

| Operation                                                                    | `operationId`               | What it does                                                                           |
| ---------------------------------------------------------------------------- | --------------------------- | -------------------------------------------------------------------------------------- |
| `GET /admin/v1-rc.0/realms/{realmId}/upstream-providers`                     | `upstreamProviders.list`    | List the realm's identity providers, in the order of the sign-in page.                 |
| `POST /admin/v1-rc.0/realms/{realmId}/upstream-providers`                    | `upstreamProviders.create`  | Add a generic OpenID Connect provider.                                                 |
| `PUT /admin/v1-rc.0/realms/{realmId}/upstream-providers/order`               | `upstreamProviders.reorder` | Set the order of the providers. The body names every one once.                         |
| `GET /admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}`          | `upstreamProviders.get`     | Read a provider, with its redirect URI and how many accounts are linked to it.         |
| `PATCH /admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}`        | `upstreamProviders.update`  | Change a provider: a JSON Merge Patch.                                                 |
| `DELETE /admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}`       | `upstreamProviders.delete`  | Delete a provider with its settings, its secret, its icon, its mappers and every link. |
| `POST /admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}/enable`  | `upstreamProviders.enable`  | Turn a provider on.                                                                    |
| `POST /admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}/disable` | `upstreamProviders.disable` | Turn a provider off: nobody signs in through it, and its links and settings stay.      |
| `POST /admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}/test`    | `upstreamProviders.test`    | Run discovery and the address checks for a generic provider, and say what failed.      |

An identity provider is another service people may sign in to the realm with (#714, ADR-020 §3).
There are two kinds in one list. A generic OpenID Connect provider is added here; its type, which
`{provider}` names, is `oidc_` and its `alias`. An installed
[AuthMethod plugin](#authmethod-plugins-and-secrets) becomes a provider once `plugins.update` first
configures it; its type is the plugin's, its configuration and its secrets stay with `plugins.*`,
and the operations here set how it shows, turn it on and off, and remove it. The admin console has
the same under Identity providers.

Reading and testing need `upstreamProviders.read`. Every change is a security operation with the
effect `credential-path`, since a provider decides who signs in to an account: it needs
`qauth:admin:security`, the permission `upstreamProviders.security` and an approval, and
`qauth:admin:write` changes nothing. A change names the provider's ETag in `If-Match`, and a new
order the ETag of the list. A provider of another realm is 404. The accounts linked to a provider
may be admins': so where the realm makes any operation a
[two-admin one](/reference/security-operations/#two-admin-approval), a deletion and a change that unlinks accounts need a second
admin too.

**Settings.** `oidc` holds the `issuer`, the `client_id`, the `token_endpoint_auth_method`
(`client_secret_basic`, `client_secret_post` or `private_key_jwt`), the `scopes` (`openid`, `email`
and `profile` by default), and `endpoints` for a provider without a discovery document. `alias` is
the routing id and never changes. `redirectUri` is the address to register at the provider:
`<realm origin>/upstream/<type>/callback`. A realm holds 32 generic providers at most, and the
sign-in page lists the first 16 that are on and not hidden. An address is written with its host as
it is called: one in other letters, such as a Cyrillic look-alike, is refused (422), and an
internationalized name is written in its `xn--` form. A provider with `private_key_jwt` signs nobody
in yet: no operation makes the key its assertion needs, so the sign-in page leaves it out and
`upstreamProviders.enable` refuses it, as both do for a provider with no client secret.

**The client secret** is write-only. It is sealed with `secrets.seal` first, for the member
`/clientSecret` of the operation that stores it, and no answer, approval, event or log line shows
it: an answer says `clientSecretSet`. The stored secret is never sent to a new place, so a change of
the issuer, or of the token endpoint set by hand, needs it again (422 without it).

**Display.** `displayName` is the name on the button, `order` its place, and `hidden` leaves it off
the sign-in page, while an app can still send people to it with
[`qauth_upstream`](/integrate/oauth-flow/#routing-to-an-upstream-provider). `icon` is a built-in one
(`{ "builtin": "building" }`: `briefcase`, `building`, `globe`, `graduation-cap`, `key`, `landmark`,
`shield` or `users`) or a PNG in base64 (`{ "image": "…" }`), of at most 64 KiB and 512 by 512
pixels. The server decodes an uploaded PNG and stores only the one it wrote itself, as it does
[the brand logo](#the-brand-logo). The realm origin serves it to the sign-in page at
`GET /interaction/v1-rc.0/upstream/{type}/icon/{digest}`, whose `digest` is the SHA-256 of the image.
`marksVerified`, on by default, is the verified switch: an account created through the provider
counts as verified, and an email address the provider says is verified is stored as verified. With
it off, neither is. It also decides, at every read, whether QAuth asserts such an address: from the
moment it is turned off, the `email` and `email_verified` claims and the account's profile take
another verified source of the account, or leave the address out, and turning it on again brings the
address back. Tokens already issued keep their claims until they expire. Whether an account made
through the provider counts as verified stays as it was when the account was made. An address the
person proved by a code QAuth sent there stays asserted, whatever the switch says. Turning the
provider off or unlinking an account from it changes no address, and neither does deleting it with
the switch on. Deleting it with the switch off, or changing what its links stand on then, is final
for the addresses that rest on the provider alone: they stay out of the claims, also under a later
provider of the same alias.

**What a link stands on.** An account is linked to a provider by the subject the provider gives the
person. So a change of who gives that subject ends the links: another `issuer`, another key set or
token endpoint set by hand, or a switch between discovery and endpoints set by hand. While accounts
are linked, such a change is refused (422) unless it says `unlinkCredentials: true`, and then it
deletes every link in the same transaction. Deleting a provider always deletes them, so a later
provider of the same alias signs none of the old accounts in. Each unlinked account records
`user.upstream_unlinked`. No account is deleted, no open session ends and no mail is sent; an account
with no other way to sign in needs a set-up link from an admin
([Accounts](/operate/accounts/)). A plugin's configuration means nothing to the server, so a change
of it with `plugins.update` ends no link: delete the provider to end them.

A person may be at the provider, or have an identity it proved waiting to be linked, while an admin
changes it. Neither signs in nor is linked once the provider is off, deleted or another one. A
sign-in the provider already proved, which only waits for another step such as a second factor, goes
on to its end.

**The test** reads the stored settings, never an address of the request. It fetches the discovery
document through the egress client, or resolves the endpoints set by hand, signs nobody in and sends
no secret. It answers `ok` with the endpoints a sign-in would use, or the first `finding` with the
setting it is about (`target`):

| `finding`          | What it means                                                                      |
| ------------------ | ---------------------------------------------------------------------------------- |
| `invalid_config`   | The stored settings do not parse.                                                  |
| `address_refused`  | The host is, or resolves to, an address that is not public.                        |
| `host_unreachable` | The host does not resolve, or gives no answer.                                     |
| `discovery_failed` | The issuer's host answers, and not with a discovery document.                      |
| `issuer_mismatch`  | The document names another issuer than the settings.                               |
| `invalid_document` | The document fails another check, such as an endpoint or a method that is missing. |

A plugin has no test (422), and a server busy with other calls answers 503.

[The realm file](/reference/realm-file/) carries the generic providers in `identityProviders`,
without their client secrets.

## Identity-provider mappers

| Operation                                                                                 | `operationId`                      | What it does                                                       |
| ----------------------------------------------------------------------------------------- | ---------------------------------- | ------------------------------------------------------------------ |
| `GET /admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}/mappers`               | `upstreamProviders.mappers.list`   | List the mappers of an upstream provider, in the order they apply. |
| `POST /admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}/mappers`              | `upstreamProviders.mappers.create` | Add a mapper to an upstream provider.                              |
| `GET /admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}/mappers/{mapperId}`    | `upstreamProviders.mappers.get`    | Read a mapper.                                                     |
| `PATCH /admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}/mappers/{mapperId}`  | `upstreamProviders.mappers.update` | Change a mapper's name or document.                                |
| `DELETE /admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}/mappers/{mapperId}` | `upstreamProviders.mappers.delete` | Remove a mapper. The values it stored stay on their accounts.      |

An [identity-provider mapper](/reference/token-mappers/#identity-provider-mappers) (#713) copies a
claim of an upstream provider into an attribute of the accounts that sign in through it.
`{provider}` is the provider's type: `oidc_` and its alias for a generic OpenID Connect provider,
or the type of an installed AuthMethod plugin the realm has configured, whether the provider is
switched on or not. The list holds the mappers an admin added; the default ones, which every
provider starts with, are not in it.

Adding, changing and removing a mapper are security operations with the effect `credential-path`:
they need `qauth:admin:security`, the permission `upstreamProviders.mappers.security` and an
approval, and `qauth:admin:write` changes nothing. Reading needs `upstreamProviders.mappers.read`.
A mapper that writes an identifier, a role, a group or a verified flag is refused before an
approval is filed (400), and one whose attribute the realm's user profile schema does not hold with
422, for a change before its approval is filed. A change and a deletion name the mapper's ETag in
`If-Match`; a name its provider already holds is 409, and a provider or a mapper of another realm 404.

## Webhook subscriptions

| Operation                                                                                          | `operationId`                   | What it does                                                                                                      |
| -------------------------------------------------------------------------------------------------- | ------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `GET /admin/v1-rc.0/realms/{realmId}/webhooks`                                                     | `webhooks.list`                 | List the webhook subscriptions of a realm, each with where its newest delivery stands.                            |
| `POST /admin/v1-rc.0/realms/{realmId}/webhooks`                                                    | `webhooks.create`               | Create a subscription. The answer carries its signing secret, once.                                               |
| `GET /admin/v1-rc.0/realms/{realmId}/webhooks/{subscriptionId}`                                    | `webhooks.get`                  | Read a subscription, with where its newest delivery stands.                                                       |
| `PATCH /admin/v1-rc.0/realms/{realmId}/webhooks/{subscriptionId}`                                  | `webhooks.update`               | Change a subscription's URL, description, events or enabled flag.                                                 |
| `DELETE /admin/v1-rc.0/realms/{realmId}/webhooks/{subscriptionId}`                                 | `webhooks.delete`               | Delete a subscription and its signing secrets.                                                                    |
| `POST /admin/v1-rc.0/realms/{realmId}/webhooks/{subscriptionId}/rotate-secret`                     | `webhooks.rotateSecret`         | Rotate the signing secret, the old one signing beside it for an overlap. The answer carries the new secret, once. |
| `POST /admin/v1-rc.0/realms/{realmId}/webhooks/{subscriptionId}/test`                              | `webhooks.test`                 | Queue a `webhook.test` event for this subscription alone.                                                         |
| `GET /admin/v1-rc.0/realms/{realmId}/webhooks/{subscriptionId}/deliveries`                         | `webhooks.deliveries.list`      | List the subscription's deliveries, each with its event's type and its latest attempts, by result or event type.  |
| `POST /admin/v1-rc.0/realms/{realmId}/webhooks/{subscriptionId}/deliveries/{deliveryId}/redeliver` | `webhooks.deliveries.redeliver` | Send a finished delivery again, with the same `webhook-id`.                                                       |

Reading needs `webhooks.read`; every other operation is a security operation, with
`webhooks.security` and an approval. A subscription's URL is https, with no user name or
password, and must pass the egress client: a private address only when the deployment allowlist
names it. No answer but those of the creation and the rotation shows a secret, and the audit
row's diff shows it masked. The delivery history shows each event's type and each attempt's time,
result, status code, error class and at most the first 256 characters of the answer, never a
signature or a whole answer; `status` and `eventType` narrow it. A redelivery of a pending delivery, or to a disabled subscription, is 409.
[Receiving webhooks](/integrate/webhooks/) shows what a delivery carries and how to verify it.

## Events

| Operation                                             | `operationId`        | What it does                                                                                                      |
| ----------------------------------------------------- | -------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `GET /admin/v1-rc.0/realms/{realmId}/events`          | `events.list`        | Read the realm's events from a cursor, oldest first, and the cursor to read on from.                              |
| `GET /admin/v1-rc.0/realms/{realmId}/event-types`     | `eventTypes.list`    | List the event types QAuth records, each with its readable title, when QAuth emits it, its category and severity. |
| `GET /admin/v1-rc.0/realms/{realmId}/event-retention` | `eventRetention.get` | Read how many days the realm keeps its user and admin events, and the oldest event of each it still holds.        |

Each needs `events.read`, which every built-in role holds. The `nextCursor` of `events.list` is
never `null`, the one exception to the list shape. No operation changes or deletes an event. [Reading events](/integrate/reading-events/) shows the loop a reader
runs, and what each answer means.

## Server info

| Operation                                         | `operationId`    | What it does                                                                         |
| ------------------------------------------------- | ---------------- | ------------------------------------------------------------------------------------ |
| `GET /admin/v1-rc.0/realms/{realmId}/server-info` | `serverInfo.get` | Read the release, the deployment switches and the experimental features that are on. |

It needs `serverInfo.read`, which every built-in role that reads holds, and only an admin of the
operator realm may use it: the answer describes the whole deployment, and a realm-local admin
manages only their own realm. Their call on their own realm is refused (403), and on any other
realm it is answered 404, as every realm outside their grants is. A successful answer is the same
whichever realm the path names. It shows each `*_ENABLED` switch of the deployment, on or off, never a
secret, as the node that served the call runs it. The admin console's server-info screen shows
it.

## Accounts

| Operation                                                                              | `operationId`                  | What it does                                                             |
| -------------------------------------------------------------------------------------- | ------------------------------ | ------------------------------------------------------------------------ |
| `GET /admin/v1-rc.0/realms/{realmId}/users`                                            | `users.list`                   | List the accounts of a realm, searched and filtered.                     |
| `POST /admin/v1-rc.0/realms/{realmId}/users`                                           | `users.create`                 | Create an account by invitation, with no password.                       |
| `GET /admin/v1-rc.0/realms/{realmId}/users/{userId}`                                   | `users.get`                    | Read an account, its credentials, link, codes, attributes, profile.      |
| `PATCH /admin/v1-rc.0/realms/{realmId}/users/{userId}`                                 | `users.update`                 | Change an account's names and the profile values an admin edits.         |
| `POST /admin/v1-rc.0/realms/{realmId}/users/{userId}/disable`                          | `users.disable`                | Disable an account, ending its sessions, refresh tokens and codes.       |
| `POST /admin/v1-rc.0/realms/{realmId}/users/{userId}/enable`                           | `users.enable`                 | Enable a disabled account. A security operation, with an approval.       |
| `POST /admin/v1-rc.0/realms/{realmId}/users/{userId}/verification`                     | `users.verify`                 | Verify an account as the operator.                                       |
| `DELETE /admin/v1-rc.0/realms/{realmId}/users/{userId}`                                | `users.delete`                 | Delete an account.                                                       |
| `POST /admin/v1-rc.0/realms/{realmId}/users/{userId}/links/send`                       | `users.links.send`             | Mail a set-up or reset link to the account's own contact address.        |
| `POST /admin/v1-rc.0/realms/{realmId}/users/{userId}/links/copy`                       | `users.links.copy`             | Copy a one-time, short-lived set-up or reset link, answered once.        |
| `PUT /admin/v1-rc.0/realms/{realmId}/users/{userId}/identifiers`                       | `users.identifiers.update`     | Change the account's email address; the old address is told.             |
| `DELETE /admin/v1-rc.0/realms/{realmId}/users/{userId}/passkeys/{credentialId}`        | `users.passkeys.delete`        | Remove a passkey.                                                        |
| `DELETE /admin/v1-rc.0/realms/{realmId}/users/{userId}/totp`                           | `users.totp.delete`            | Remove the authenticator app (TOTP).                                     |
| `DELETE /admin/v1-rc.0/realms/{realmId}/users/{userId}/recovery-codes`                 | `users.recoveryCodes.delete`   | Remove the recovery codes.                                               |
| `DELETE /admin/v1-rc.0/realms/{realmId}/users/{userId}/linked-accounts/{credentialId}` | `users.linkedAccounts.delete`  | Unlink an upstream or wallet account.                                    |
| `POST /admin/v1-rc.0/realms/{realmId}/users/{userId}/id-jag-subjects`                  | `users.idJagSubjects.create`   | Link an enterprise ID-JAG subject (issuer and `sub`) to the account.     |
| `DELETE /admin/v1-rc.0/realms/{realmId}/users/{userId}/id-jag-subjects/{credentialId}` | `users.idJagSubjects.delete`   | Unlink an enterprise ID-JAG subject, whatever its issuer.                |
| `GET /admin/v1-rc.0/realms/{realmId}/users/{userId}/sessions`                          | `users.sessions.list`          | List the account's live sessions, each with the clients it signed in to. |
| `DELETE /admin/v1-rc.0/realms/{realmId}/users/{userId}/sessions/{sessionId}`           | `users.sessions.delete`        | End one session; each client it signed in to gets a back-channel logout. |
| `POST /admin/v1-rc.0/realms/{realmId}/users/{userId}/sessions/revoke-all`              | `users.sessions.revokeAll`     | Sign the account out everywhere. A security operation, with an approval. |
| `GET /admin/v1-rc.0/realms/{realmId}/users/{userId}/consents`                          | `users.consents.list`          | List the account's consents, each with its client and scopes.            |
| `DELETE /admin/v1-rc.0/realms/{realmId}/users/{userId}/consents/{consentId}`           | `users.consents.delete`        | Revoke one consent and the client's refresh tokens for the account.      |
| `GET /admin/v1-rc.0/realms/{realmId}/users/{userId}/linked-accounts`                   | `users.linkedAccounts.list`    | List the account's linked upstream and wallet accounts.                  |
| `GET /admin/v1-rc.0/realms/{realmId}/users/{userId}/export`                            | `users.export`                 | Export the account's data as JSON, with no secret.                       |
| `GET /admin/v1-rc.0/realms/{realmId}/users/{userId}/required-actions`                  | `users.requiredActions.list`   | List what the account must do at its next sign-in.                       |
| `POST /admin/v1-rc.0/realms/{realmId}/users/{userId}/required-actions`                 | `users.requiredActions.add`    | Require an action of the account at its next sign-in.                    |
| `DELETE /admin/v1-rc.0/realms/{realmId}/users/{userId}/required-actions/{action}`      | `users.requiredActions.delete` | Clear an action an admin required.                                       |
| `POST /admin/v1-rc.0/realms/{realmId}/id-jag-subjects/imports`                         | `idJagSubjects.imports.plan`   | Plan many enterprise subject links as one diff (a dry run).              |
| `POST /admin/v1-rc.0/realms/{realmId}/id-jag-subjects/imports/apply`                   | `idJagSubjects.imports.apply`  | Make the links of a plan, under one approval of the whole diff.          |

Reading, listing an account's sessions, consents, linked accounts and required actions, exporting
its data, and planning an import of enterprise subjects need `users.read`; creating, editing,
disabling, sending a link, ending one session, revoking one consent, and requiring or clearing an
action need `users.write`; enabling, verifying,
copying a link, changing the address, every removal, every link or unlink of an enterprise subject
and signing an account out everywhere need `users.security` and an approval. No admin sets a password, and no account is matched, merged or looked up by an
address. [Accounts](/operate/accounts/) explains each one.

A link goes to the account's own **contact address** alone: its password's address, or for an
account with no password the address its invitation holds; the send takes no address. A copied
link is in its answer once, for 60 minutes unless the call says otherwise (at most a day), and in
no later read, event or log line. Either replaces the account's earlier link; for an account with
a password it resets it, for any other it sets the account up. A send goes only to an address a
mailbox proved, or repeats an invitation while the account holds no credential. Every change but the send is told
to the account at its contact address, and each removal spends the account's codes, revokes its refresh tokens and ends every session
of the account. An
account that holds an admin grant is refused (409): an admin's credentials change through
`admins.credentials.update`. No operation links an account to an upstream or wallet account.

**Sessions, consents and the export** (#699). Ending one session spends its codes, revokes the
refresh tokens its sign-in opened and queues a logout token to each client it signed in to with a
`backchannel_logout_uri`; signing out everywhere does so for every session, revokes every refresh
token of the account and names the account's version (`If-Match`). The account stays enabled. A
session or a consent that is not the account's is 404. Ending one session or consent of an account
that holds an admin grant is refused (409): an admin is signed out through
`users.sessions.revokeAll`, which needs an approval. Each client is named by the client display
rules: what the server verified first, its declared name only as declared. The export
(`qauth-user-export/1-rc.0`) holds the account, its attributes, its profile, its credentials
without any secret (no password hash, one-time password secret, key or recovery code), its consents
and its linked accounts.

**Profile values** (#697). The realm's user profile schema (the `userProfile` group of its
[policies](/reference/realm-policies/#userprofile)) names the fields an account has beyond its
identifiers, and who edits each: the person or an admin. `users.get` answers every field of the
schema with the account's value and who wrote it (`self_reported` for the person, `admin_reported`
for an admin, `imported` for a value [a user import](/operate/importing-users/#attributes) brought
and nobody has edited since), and `users.update` takes `profile`, an object of field names and values, for the
fields an admin edits: `null` or an empty value clears one, and a field the person edits, a field
the schema does not have, or a value its validators refuse is 422, with a pointer to each field,
and nothing changes; a name no field could have (a letter, then up to 63 letters and digits) is a
malformed body, 400. A value is never verified; it reaches a token only through an attribute
[token mapper](/reference/token-mappers/) the realm attaches (#703), but for the field `name`, the
person's [display name](/integrate/hosted-ui/#the-display-name), which is the `name` claim (#1094). Removing a field from the
schema deletes no value: a field added again under the same name shows it.

**Required actions** (#700). An admin requires of an account what it must do at its next sign-in:
choose a new password (`update_password`), set up an authenticator app (`setup_mfa`), register a
passkey (`setup_passkey`) or look over their profile details (`complete_profile`, #1506). The sign-in
asks for it after every factor the account's sign-in needs and the verification of its address, and
before the offer of a passkey, but for the profile details, which come last; a person with no usable
second factor still sets one up, and is never asked for a code. An account that holds a usable
authenticator app or a passkey has done `setup_mfa`, one that holds a passkey has done
`setup_passkey`, and the sign-in clears either; an action leaves the list once the person has done
it. A required action adds a duty and takes no protection away, so it is a write. Requiring it
again keeps the first request. `complete_profile` is refused (409) until the realm's user profile
schema has a field the person edits, and `setup_passkey` while the server signs in with no passkey (`WEBAUTHN_ENABLED` off). An `update_password` the person asked for, reporting a sign-in that was not theirs, is
cleared only by a new password (409). An account that holds an admin grant, or a service account's,
is refused (409). For every member of a group at once, see `groups.requiredActionJobs.create`.

The one link an admin makes is an **enterprise ID-JAG subject**'s (ADR-011 gate 14): the issuer and
`sub` of an ID-JAG that the `jwt-bearer` grant redeems for a token whose subject is the account. The
issuer must be one `ID_JAG_TRUSTED_ISSUERS` lists, and a subject maps to one account at most. Many
links go in as one import: the dry run answers the diff and its digest, and the apply names that
digest, under one approval that shows every link whole and, where the realm's mandatory set lists
`users.idJagSubjects.create`, a second admin's. A link signs nobody in, so neither a link nor an
unlink ends a session.

### The agents of a realm

| Operation                                                       | `operationId`          | What it does                                                            |
| --------------------------------------------------------------- | ---------------------- | ----------------------------------------------------------------------- |
| `GET /admin/v1-rc.0/realms/{realmId}/users/{userId}/agents`     | `users.agents.list`    | List the agents a user owns, each with the number of its live sessions. |
| `GET /admin/v1-rc.0/realms/{realmId}/agents/{agentId}`          | `agents.get`           | Read an agent, with its owner and its public names on other platforms.  |
| `GET /admin/v1-rc.0/realms/{realmId}/agents/{agentId}/avatar`   | `agents.avatar.get`    | Read an agent's picture, as base64.                                     |
| `GET /admin/v1-rc.0/realms/{realmId}/agents/{agentId}/sessions` | `agents.sessions.list` | List the live sessions of an agent.                                     |
| `POST /admin/v1-rc.0/realms/{realmId}/agents/{agentId}/revoke`  | `agents.revoke`        | End every live session of an agent. A security operation.               |

All are experimental, and are served only while the operator has `AUTHORITY_TREE_ENABLED` on
([#1704](https://github.com/qauth-labs/qauth/issues/1704),
[#1730](https://github.com/qauth-labs/qauth/issues/1730)). An
[agent](/integrate/api-reference/#get-accountv1-rc1agents) is a record with an owner, in which a
session of a program that acts for that person may root.

- **The reads** need `agents.read`. They show an agent whose profile is private too.
- **A session** is one Authority Tree, named by its `tree_id`. The list has the live ones, newest
  first: the agent type that started it, as the admin API shows any client, when it started, how
  many of its nodes are live, and in `refreshFamily.endsAt` when its approval ends, unless the
  session ends before. What a node holds or is for, its scopes, its rights, its key and its
  `purpose`, is in none of these answers, nor is the `session_ref` the agent gave its own session:
  the owner alone reads them, in the
  [account API](/integrate/api-reference/#get-accountv1-rc1agent-sessions).
- **`caller.mayRevoke`** of `agents.get` says whether your role on the realm and your token let you
  run `agents.revoke`, so that a page offers it only to an admin who can. It grants nothing, and the
  operation still needs its approval.
- **Ending the sessions** needs `agents.security` under `qauth:admin:security`, and an approval filed
  for exactly that realm and agent. Filing it shows the agent, its owner and how many live sessions and
  nodes it had, so that needs `agents.read` too. Every live
  [Authority Tree](/integrate/agent-authorization/#the-tree_id-claim) that roots in the agent ends
  with its refresh token, and every authorization code for the agent that nobody has redeemed is
  spent. The agent and its owner's account stay as they are, and the owner can approve the agent
  again. `If-Match` is `*`: `428` without it. An approval filed before the agent changed hands is good for
  nothing: `403` `approval_required`.
- **The answer** is `200` with how many sessions and nodes ended, and when the last of their tokens
  expires, once that has committed. The cache that QAuth's own endpoints ask is told right after. Where
  it cannot be, a job does it within seconds of its return. An agent with no live session answers
  counts of 0.
- **Recorded** is the admin, in the audit row and as the actor of
  [`user.agent_authority_ended`](/reference/events/#useragent_authority_ended-v1-rc0). The owner's list
  of sessions says that an admin ended them, and not which one.

## Roles and groups

| Operation                                                                           | `operationId`                      | What it does                                                    |
| ----------------------------------------------------------------------------------- | ---------------------------------- | --------------------------------------------------------------- |
| `GET /admin/v1-rc.0/realms/{realmId}/roles`                                         | `roles.list`                       | List the roles of a realm, realm roles and client roles.        |
| `POST /admin/v1-rc.0/realms/{realmId}/roles`                                        | `roles.create`                     | Create a realm role, or a client role with `client_id`.         |
| `GET /admin/v1-rc.0/realms/{realmId}/roles/{roleId}`                                | `roles.get`                        | Read a role.                                                    |
| `PATCH /admin/v1-rc.0/realms/{realmId}/roles/{roleId}`                              | `roles.update`                     | Rename a role or change its description.                        |
| `DELETE /admin/v1-rc.0/realms/{realmId}/roles/{roleId}`                             | `roles.delete`                     | Delete a role and every assignment of it.                       |
| `GET /admin/v1-rc.0/realms/{realmId}/users/{userId}/roles`                          | `users.roles.list`                 | Read an account's groups and every role it holds.               |
| `PUT /admin/v1-rc.0/realms/{realmId}/users/{userId}/roles/{roleId}`                 | `users.roles.assign`               | Give an account a role.                                         |
| `DELETE /admin/v1-rc.0/realms/{realmId}/users/{userId}/roles/{roleId}`              | `users.roles.remove`               | Take a role from an account.                                    |
| `GET /admin/v1-rc.0/realms/{realmId}/groups`                                        | `groups.list`                      | List the groups of a realm.                                     |
| `POST /admin/v1-rc.0/realms/{realmId}/groups`                                       | `groups.create`                    | Create a group.                                                 |
| `GET /admin/v1-rc.0/realms/{realmId}/groups/{groupId}`                              | `groups.get`                       | Read a group and the roles it carries.                          |
| `PATCH /admin/v1-rc.0/realms/{realmId}/groups/{groupId}`                            | `groups.update`                    | Change a group's name, description, attributes or default flag. |
| `DELETE /admin/v1-rc.0/realms/{realmId}/groups/{groupId}`                           | `groups.delete`                    | Delete a group and its memberships.                             |
| `PUT /admin/v1-rc.0/realms/{realmId}/groups/{groupId}/roles/{roleId}`               | `groups.roles.assign`              | Make a group carry a role.                                      |
| `DELETE /admin/v1-rc.0/realms/{realmId}/groups/{groupId}/roles/{roleId}`            | `groups.roles.remove`              | Make a group stop carrying a role.                              |
| `GET /admin/v1-rc.0/realms/{realmId}/groups/{groupId}/members`                      | `groups.members.list`              | List a group's accounts.                                        |
| `PUT /admin/v1-rc.0/realms/{realmId}/groups/{groupId}/members/{userId}`             | `groups.members.add`               | Add an account to a group.                                      |
| `DELETE /admin/v1-rc.0/realms/{realmId}/groups/{groupId}/members/{userId}`          | `groups.members.remove`            | Take an account out of a group.                                 |
| `POST /admin/v1-rc.0/realms/{realmId}/groups/{groupId}/required-action-jobs`        | `groups.requiredActionJobs.create` | Require an action of every member of a group, as a job.         |
| `GET /admin/v1-rc.0/realms/{realmId}/groups/{groupId}/required-action-jobs/{jobId}` | `groups.requiredActionJobs.get`    | Read a job's progress and its result.                           |

A role is a **realm role** or a **client role**, which names the `client_id` of
a client of the realm; deleting the client deletes its roles. A realm role's
name is unique among the realm roles, a client role's among its client's roles
(409). A group is flat: it holds attributes (at most 20 names, each with one
string), the roles it carries, and whether it is a **default group**, which
every account created in the realm joins as it is created, by any path; a
service account's joins none. No role
holds another role and no group holds another group
([ADR-020](/reference/records/adr/020-ui-surfaces-and-acceptance-criteria/) §2 D).

Reading needs `roles.read` or `groups.read`. Creating a role needs `roles.write`
(`qauth:admin:write`): a role no account holds asserts nothing. Every other
change is a security operation with the effect `token-content`, which needs
`qauth:admin:security` and an approval: renaming or deleting a role
(`roles.security`), giving or taking a role (`roles.security`), and creating,
changing or deleting a group, its roles or its accounts (`groups.security`). A
role and a group take `If-Match` with their `ETag`; an assignment or a
membership takes the version of the state it changes, or `*`, and a `PUT` or
`DELETE` that finds it done already answers `changed: false`. A client role is
given only within its own realm, so a role of another realm's client is 404.

A **required-action job** (#700) requires an action of every member of a group
at the next sign-in. It needs `users.write` and `groups.read`, and it is a
write: it adds a duty and takes no protection away. The call answers 202 with
the job; the job reads the members in batches after it and asks the action of
each who does not owe it yet. A member who owes it already keeps the first
request, and a service account's account or one that holds an admin grant is
skipped. `groups.requiredActionJobs.get` reads how many members it read, asked,
found owing already and skipped, and whether it runs, completed or failed. Run
again, a job adds nothing it added; asked while the same job runs, the call
answers that job. A job no batch moved for a minute stopped with its process,
and the next call takes it over from where it stopped. A group of another realm
is 404.

`users.roles.list` answers the account's groups and every role it holds,
directly or through a group, once each: the read a mapper builds role and group
claims from ([#703](https://github.com/qauth-labs/qauth/issues/703),
[token mappers](/reference/token-mappers/)). No role or group reaches a token without one. A realm's roles and groups are also the
`roles` and `groups` sections of its [realm file](/reference/realm-file/),
which never names an account that holds a role or belongs to a group. A role a client holds as
itself is in it, with the client.

## Admins, admin roles and service accounts

| Operation                                                                          | `operationId`               | What it does                                                                   |
| ---------------------------------------------------------------------------------- | --------------------------- | ------------------------------------------------------------------------------ |
| `GET /admin/v1-rc.0/realms/{realmId}/admins`                                       | `admins.list`               | List the realm's admins, each with its grants and from when it may approve.    |
| `POST /admin/v1-rc.0/realms/{realmId}/admins`                                      | `admins.create`             | Create an admin account with one grant. The answer carries its enrolment link. |
| `DELETE /admin/v1-rc.0/realms/{realmId}/admins/{accountId}`                        | `admins.delete`             | Delete an admin account whose every grant is revoked.                          |
| `POST /admin/v1-rc.0/realms/{realmId}/admins/{accountId}/credentials`              | `admins.credentials.update` | Remove an admin's credentials, issue it a new enrolment link, or both.         |
| `POST /admin/v1-rc.0/realms/{realmId}/admins/{accountId}/grants`                   | `adminGrants.create`        | Grant an account of the realm an admin role.                                   |
| `DELETE /admin/v1-rc.0/realms/{realmId}/admins/{accountId}/grants/{grantId}`       | `adminGrants.delete`        | Revoke a grant.                                                                |
| `GET /admin/v1-rc.0/realms/{realmId}/admin-roles`                                  | `adminRoles.list`           | List the realm's custom admin roles.                                           |
| `POST /admin/v1-rc.0/realms/{realmId}/admin-roles`                                 | `adminRoles.create`         | Create a custom role from the permission catalog.                              |
| `PATCH /admin/v1-rc.0/realms/{realmId}/admin-roles/{roleId}`                       | `adminRoles.update`         | Change a custom role's permissions, or disable or enable it.                   |
| `DELETE /admin/v1-rc.0/realms/{realmId}/admin-roles/{roleId}`                      | `adminRoles.delete`         | Delete a custom role no grant ever named.                                      |
| `GET /admin/v1-rc.0/realms/{realmId}/service-accounts`                             | `serviceAccounts.list`      | List the operator realm's service accounts.                                    |
| `POST /admin/v1-rc.0/realms/{realmId}/service-accounts`                            | `serviceAccounts.create`    | Create a service account and its `private_key_jwt` client, from public keys.   |
| `DELETE /admin/v1-rc.0/realms/{realmId}/service-accounts/{serviceAccountId}`       | `serviceAccounts.delete`    | Delete a service account, its client and its account.                          |
| `POST /admin/v1-rc.0/realms/{realmId}/service-accounts/{serviceAccountId}/disable` | `serviceAccounts.disable`   | Disable a service account, ending every token issued to it.                    |
| `POST /admin/v1-rc.0/realms/{realmId}/service-accounts/{serviceAccountId}/enable`  | `serviceAccounts.enable`    | Enable a service account again.                                                |

Listing needs `admins.read`, `adminRoles.read` or `serviceAccounts.read`, which `viewer`,
`editor` and `security-admin` hold. Every other operation changes who administers, so it is a security operation with
the effect `administration`: it needs `admins.security`, `adminRoles.security` or
`serviceAccounts.security` under `qauth:admin:security`, and an approval. A token with
`qauth:admin:write` alone reaches none of them, whatever a custom role lists.
[Security operations](/reference/security-operations/) lists which are self-protecting: creating
an admin, changing its credentials, granting and revoking a role, and changing and deleting a
custom role need a second admin wherever the realm makes any operation mandatory.

- **An admin of a realm** is an account that lives in it and holds an admin grant: a
  realm-local admin in its realm, an operator admin in the operator realm. A realm's path names
  only its own accounts, so an admin never reads or changes another realm's admins. A grant
  covers the realm of the path, another realm (`targetRealmId`, for an account of the operator
  realm, with a built-in role), or every realm (`everyRealm: true`, with a built-in role). The
  API never grants `account-closer`: the operator grants it on the host, on one named realm.
- **No admin gives more than it holds.** A grant, a custom role it creates or widens, and a
  change of another admin's credentials give nothing the caller's own grants do not give it on
  the realm concerned, whatever its token's scopes; on every realm, only what its grants on every
  realm give. Anything more is `403` when the operation runs, and already when its approval is
  filed for every one but `adminRoles.create`. A disabled role, and the permissions only an
  operator admin uses in a realm-local admin's role, count for nothing.
- **Making an admin of an account that is not one needs authority over accounts.** Once a person's
  account holds an admin grant, `admins.credentials.update` and `admins.delete` act on it. So the
  first grant to such an account needs `users.security` and `users.delete` on the account's realm,
  beside `admins.security`; without them it is `403`, already when its approval is filed.
  `security-admin` holds all three. A service account, and an account that holds a grant not
  revoked, need `admins.security` alone.
- **An admin account has no password.** `admins.create` answers a one-time enrolment link, at
  which the person enrols a passkey; the link is in that answer alone, with
  `Cache-Control: no-store`, and no audit row, event or log keeps it.
  `admins.credentials.update` removes passkeys and authenticator apps and can issue a new link in
  place of any the account had (not for a disabled account). Either deletes the account's recovery
  codes and ends a link nobody used yet; the next sign-in shows new codes. A removal also ends every
  session, refresh token, unredeemed code and sign-in in progress of the account. A person's account that holds an admin grant changes its
  passkeys and authenticator apps through it; a password, which holds the sign-in address, is
  refused. Neither changes a sign-in or contact address yet.
- **`approvesFrom`** says from when the admin may give another admin's request its second
  approval: 7 days after its account was created, a grant was given or a credential or role it
  holds changed, or `null` while it is disabled or no grant lets it approve.
- **`admins.delete`** deletes an account whose every grant is revoked, so revoking
  `qauth:admin:security` always goes through the self-protecting `adminGrants.delete`; an
  account that still holds a grant is `409`.
- **A custom role** lists permissions of the catalog ([Admin permissions](/reference/admin-permissions/)),
  checked as the role is saved. A security permission in it still needs `qauth:admin:security`
  on the token that uses it. A role a grant ever named, a revoked one included, is disabled
  rather than deleted.
- **Service accounts** live in the operator realm; any other realm's path answers `404`. Their
  client authenticates with `private_key_jwt` alone, from public keys: a JWK with a private
  member is refused with `400`. A service account is created with no grant. Its security
  operations, like any service account's, run only after a human approves them.

[Service accounts](/operate/service-accounts/) and [Break-glass](/operate/break-glass/) describe
the host's commands for the same accounts.

## AuthMethod plugins and secrets

| Operation                                                             | `operationId`           | What it does                                                               |
| --------------------------------------------------------------------- | ----------------------- | -------------------------------------------------------------------------- |
| `GET /admin/v1-rc.0/realms/{realmId}/plugins`                         | `plugins.list`          | List the installed AuthMethod plugins and the realm's state of each.       |
| `GET /admin/v1-rc.0/realms/{realmId}/plugins/{plugin}`                | `plugins.get`           | Read an installed AuthMethod plugin and the realm's state of it.           |
| `POST /admin/v1-rc.0/realms/{realmId}/plugins/{plugin}/config`        | `plugins.update`        | Replace an AuthMethod plugin's configuration in the realm.                 |
| `POST /admin/v1-rc.0/realms/{realmId}/plugins/{plugin}/enable`        | `plugins.enable`        | Enable an AuthMethod plugin in the realm.                                  |
| `POST /admin/v1-rc.0/realms/{realmId}/plugins/{plugin}/disable`       | `plugins.disable`       | Disable an AuthMethod plugin in the realm.                                 |
| `POST /admin/v1-rc.0/realms/{realmId}/plugins/{plugin}/keys`          | `plugins.keys.import`   | Import a provider-issued private key as the plugin's client-assertion key. |
| `POST /admin/v1-rc.0/realms/{realmId}/plugins/{plugin}/keys/activate` | `plugins.keys.activate` | Switch the plugin's client assertions to its next key.                     |
| `POST /admin/v1-rc.0/realms/{realmId}/secrets/seal`                   | `secrets.seal`          | Seal a value for a security operation's secret member in the realm.        |

[The AuthMethod contract](/extend/auth-method-contract/) explains the plugins and the sealed
secrets, and [Keys](/operate/keys/) the plugin keys.
