---
title: Sandbox realm
description: The paired sandbox realm of a live realm — what it shares with the live realm, what it does not, and the rules the database holds.
sidebar:
  order: 14
lastVerified: '2026-12-06'
---

A live realm can have one **paired sandbox realm**. The sandbox is a realm in its own right, with
its own host, issuer, keys and passkey RP ID. Its environment ceiling is `staging`, so the developer
portal's flow test console works there while the live realm stays at `production`. The design is
[ADR-019 Decision 11](/reference/records/adr/019-deployment-topology-and-trust-boundaries/) and
[ADR-020 §4](/reference/records/adr/020-ui-surfaces-and-acceptance-criteria/).

## What the sandbox shares, and what it does not

The sandbox runs in the same deployment as its live realm. It shares what the deployment holds:

| Shared with the live realm            | Why                                                                                                                          |
| ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| The database                          | Every realm's rows live in one database; each row names its realm, and every read is scoped to one.                          |
| The KEK                               | The sandbox's keys are wrapped with the deployment's key-encryption key, as every realm's are ([Keys](/operate/keys/)).      |
| The signer role                       | The same signer process holds both realms' keys and signs for each with that realm's own keys.                               |
| The trust domain                      | Whoever operates the deployment operates the sandbox. A sandbox is for testing configuration, not for isolating an attacker. |
| The deployment's environment switches | Process-wide variables, such as the listeners and the KEK provider, apply to every realm.                                    |

It shares nothing that belongs to a realm:

| Its own                   | What that means                                                                                                                                                                                                                             |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Host                      | The sandbox has a primary host of its own. Hosts are unique across all realms, the sandbox twins included, so the sandbox's host is never the live realm's. You provision its DNS and TLS like any realm host.                              |
| Issuer                    | Its issuer is on its own host and is permanent, as every realm's is. Discovery and the JWKS at the sandbox host describe the sandbox.                                                                                                       |
| Keys                      | It gets its own token signing keys (RS256 as well, as a new realm does), cookie key, event signing key and data-at-rest key when it is created. No key of the live realm is copied or shared.                                               |
| Passkey RP ID             | Its RP ID is its own host. A passkey enrolled for the live realm does not work in the sandbox.                                                                                                                                              |
| Users and sessions        | It starts with no users. A user of the live realm cannot sign in to the sandbox: realm isolation keeps every account in the realm that created it. Create test users in the sandbox.                                                        |
| Clients, consents, grants | It starts with none. Register the clients you test with in the sandbox.                                                                                                                                                                     |
| Policies                  | It is seeded from the environment's defaults, like any new realm, and copies nothing from the live realm. Two values differ from the seeds: the environment ceiling is `staging`, and the mail transport is `mock`, which delivers nothing. |
| Secrets                   | None is copied. Live secrets stay on the live realm.                                                                                                                                                                                        |
| Upstream providers        | Configure them with test accounts of the provider. That is configuration, not code.                                                                                                                                                         |

## The environment ceiling

A sandbox's ceiling (`posture.maxEnvironmentLaxity`, see
[Environment-aware authorization](/operate/environment-authorization/)) is `staging` when it is
created. A client is always held to the stricter of its own environment and the ceiling, so:

- a sandbox client set to `development` runs with the `staging` profile: PKCE required, https
  redirect URIs only, no static API keys, refresh-token rotation, lenient rate limits;
- a sandbox client set to `staging` or `production` keeps its own profile.

The ceiling can be tightened to `production`, and set back to `staging`. It can never be
`development`: the database refuses the value whoever writes it, and the server's realm policy
update answers a request for it with `422` and the problem type
[`sandbox_ceiling`](/reference/problem-types/#sandbox-ceiling). The admin API operation that updates
a realm's policies, `realms.policies.update`, calls that update.

## Tokens

A token the sandbox issues names the sandbox's issuer and is signed with the sandbox's keys. A
resource server of the live realm checks the issuer, as every resource server must, so it refuses a
sandbox token. No claim marks a token as a sandbox token: a same-issuer sandbox flag was rejected,
because every resource server would have to check it, and one that forgot would accept sandbox
tokens.

## Rules the database holds

Migration 0056 adds `realms.sandbox_of_realm_id`, which names a sandbox's live realm. The rules
hold for every writer, a hand-written SQL statement included:

| Rule                                                                               | Held by                                                 |
| ---------------------------------------------------------------------------------- | ------------------------------------------------------- |
| A live realm has at most one sandbox.                                              | the unique index `idx_realms_sandbox_of_realm_id`       |
| A realm is not its own sandbox.                                                    | the CHECK `realms_sandbox_not_self`                     |
| A sandbox has no sandbox.                                                          | the trigger `realms_sandbox_pairing`                    |
| A sandbox's live realm exists before the sandbox, not later in the same statement. | the trigger, and the foreign key                        |
| The operator realm is no sandbox and has none.                                     | the CHECK `realms_sandbox_not_operator` and the trigger |
| The pairing is set when the sandbox is created and never changes.                  | the trigger                                             |
| A sandbox's ceiling is never `development`.                                        | the CHECK `realms_sandbox_ceiling`                      |
| A live realm cannot be deleted while its sandbox exists. Delete the sandbox first. | the foreign key, `ON DELETE RESTRICT`                   |

Because the operator realm has no sandbox, a deployment in single-realm simple mode, where the
default realm is also the operator realm, has none either. A sandbox needs a live realm of its own,
next to the operator realm
([ADR-019 Decision 1](/reference/records/adr/019-deployment-topology-and-trust-boundaries/)).

One check reads rows other than the one written: moving the operator flag onto a realm looks for
that realm's sandbox. In a `REPEATABLE READ` transaction it looks in the transaction's snapshot,
which a sandbox committed in the meantime is not in. Move the operator flag by hand only under
`READ COMMITTED`, as the server does, under its realm provisioning lock.

## Creating a sandbox

The server creates a sandbox in one transaction: the realm and its primary host from the issuer you
choose, the pairing and the `staging` ceiling, its policies with the test mail transport, and its
keys. Either all of it is stored, or none of it.

An operator-realm admin creates it on the live realm's page of the admin console (`/realms/<id>`),
or through the admin API, on the live realm's path, with its name and its issuer:

```json
POST /admin/v1-rc.0/realms/{liveRealmId}/sandbox

{ "name": "acme-sandbox", "issuer": "https://sandbox.acme.example.com" }
```

`realms.sandbox.create` is a security operation with the `realm-lifecycle` effect: it needs
`realms.security`, which only operator-realm admins hold, and an approval filed for this body
([Security operations](/reference/security-operations/)). The issuer's host becomes the sandbox's
issuer host, permanent from then on. A host any realm already has, the live realm's included, is
refused with `409`, and a wildcard, or a value that is not a host, with `422` at `/issuer`. A live
realm that already has a sandbox, a sandbox and the operator realm are refused with `409`. The
answer is the sandbox's realm representation, with `notices` that say the host is permanent and that
you set up its DNS name and TLS certificate. The process that answers must hold the signer, which
creates the sandbox's keys; any other answers `503`.

`GET /admin/v1-rc.0/realms/{realmId}/sandbox` (`realms.sandbox.get`, `realms.read`) reads the
pairing from either side: the live realm and its sandbox, each by id, name, issuer and whether it is
enabled, with `sandbox: null` for a live realm without one. The admin API's realm representation
(`realms.get`) shows the pairing as two read-only fields too: `sandboxOf`, the live realm's id on a
sandbox, and `sandbox`, the sandbox's id on a live realm; each is `null` otherwise.

A sandbox is deleted as any realm is, on its page of the admin console or with `realms.delete`, and
a live realm only once its sandbox is gone ([Admin API](/reference/admin-api/#realms)).

## Promotion

Configuration tested in the sandbox moves to the live realm as a **promotion**: an import into the
live realm whose source is the sandbox, not a file
([ADR-019 Decision 11](/reference/records/adr/019-deployment-topology-and-trust-boundaries/)). The
live realm's import routes take it in place of a file:

```json
POST /admin/v1-rc.0/realms/{liveRealmId}/imports

{
  "mode": "dry-run",
  "source": { "type": "sandbox", "realmId": "<the sandbox's id>", "select": [] }
}
```

The server exports the sandbox as `realms.export` writes it and plans that
[realm file](/reference/realm-file/) against the live realm, as for any import. The plan's changes,
its digest and its approval work as [for a file](/reference/realm-file/#applying-an-import).

- **Only the paired sandbox.** `source.realmId` must be the live realm's own sandbox, as `sandbox`
  in its `realms.get` representation names it. Any other realm is refused with `422` at
  `/source/realmId`, and so is a promotion into a realm that has no sandbox.
- **Allowed on both realms.** The caller needs the import's permissions on the live realm and
  `realms.export` on the sandbox. Without the latter, the answer is `403`. A realm-local admin acts
  on its own realm alone
  ([ADR-019 Decision 7](/reference/records/adr/019-deployment-topology-and-trust-boundaries/)), and
  the sandbox is another realm with its own issuer, so a promotion takes an operator-realm admin
  with grants on both.
- **Environment-bound values are withheld.** A value that describes where the sandbox runs does
  not move unless it is selected. The plan treats it as unchanged, and lists it in `withheld` with
  the reason. Even a promotion with `prune: true` does not delete a withheld value from the live
  realm. The withheld values are:

  | Value                                                                                                                                                 | Path in `withheld`                                                                                   |
  | ----------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
  | The environment ceiling                                                                                                                               | `/policies/posture/maxEnvironmentLaxity`                                                             |
  | Every mail setting: the transport, the server, the sender                                                                                             | `/policies/mail/...`, one path per field                                                             |
  | The domains whose CIMD clients the realm trusts                                                                                                       | `/policies/registration/cimd/trustedDomains`                                                         |
  | The CI issuers whose workload tokens the admin API accepts                                                                                            | `/policies/admin/workloadIssuers`                                                                    |
  | A client's `environment` and `backchannel_logout_uri`                                                                                                 | `/clients/<client_id>/<member>`                                                                      |
  | A client created or deleted whole whose environment is not `production`, or that has an `http` or loopback redirect URI, or a back-channel logout URI | `/clients/<client_id>`                                                                               |
  | A redirect URI or post-logout redirect URI that uses `http` or a loopback host                                                                        | `/clients/<client_id>/redirect_uris/<uri>` or `/clients/<client_id>/post_logout_redirect_uris/<uri>` |

  Each segment of a path is escaped as a JSON Pointer token: `~` as `~0` and `/` as `~1`, so
  `http://localhost:3000/cb` reads `http:~1~1localhost:3000~1cb`.

- **Select what should move.** Plan once without `select`, read `withheld`, and plan again with
  the paths to promote in `source.select`. A selected change is in the plan, marked
  `"selected": true`. A path that is not in `withheld` is refused with `422` at
  `/source/select/<index>`.
- **No secret is copied.** The sandbox's secrets are not read. The plan's `secretsToSet` names the
  secrets the live realm needs and lacks, such as `mail.smtp.password` when you promote an `smtp`
  transport. Set them on the live realm itself.
- **Apply with the same body.** `POST /admin/v1-rc.0/realms/{liveRealmId}/imports/apply` takes the
  same `source` and the plan's `digest`. The plan is made again from the sandbox as it stands.
  When a change in the sandbox changes what the plan applies, the answer is `409 plan_changed`,
  and so is a selected path the sandbox no longer offers. A change to a withheld value you did not
  select applies nothing, so it changes no digest. Each change is authorized as the operation it
  equals. A promotion with a security change needs an approval, bound to the plan digest.
- **Recorded.** The audit row names the live realm, the source and the sandbox, and the selected
  paths, beside every change. It records how many values were withheld, not which: those paths
  name the sandbox's clients and URIs. The row is in the live realm's audit log. The sandbox's own
  log does not record that a promotion read it.

Users, sessions, consents and keys are in no realm file, so a promotion never moves them. The
withheld list keeps an environment's values where they belong. It is a safety default, not a
security boundary: an admin allowed to import could send the same values in a file, and the
import's own authorization guards both.
