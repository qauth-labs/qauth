---
title: Admin permissions
description: The admin scopes, every permission of the admin API with its class, and the built-in admin roles, generated from the registry in apps/auth-server.
sidebar:
  order: 6
lastVerified: '2026-12-06'
---

<!-- Generated from apps/auth-server/src/app/helpers/admin-permissions.ts by its tests. Do not edit by hand: change the registry and run `pnpm nx test auth-server -- -u`. -->

The admin API is to authorize each request by scope and by role
([ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/), Decision 7).
A role grants permissions. The token's scopes decide which classes of those permissions this
token may use. This page lists the scopes, every permission and the built-in roles, and states
the rule the admin API will enforce. No admin API route reads the catalog yet, so the rule
protects nothing today; the `qauth:` scope namespace is already reserved, as listed below. The page is
generated from the registry in `apps/auth-server/src/app/helpers/admin-permissions.ts`.

## Scopes

| Scope                  | Allows               | Meaning                                                                                                                                                |
| ---------------------- | -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `qauth:admin:read`     | read permissions     | Reads configuration and state. Changes nothing.                                                                                                        |
| `qauth:admin:write`    | write permissions    | Changes display data and operational settings, with none of the effects of a security operation.                                                       |
| `qauth:admin:security` | security permissions | Performs a security operation, defined by its effect in ADR-019 Decision 7, such as changing what can authenticate an account or what a token asserts. |

- The three scopes are independent. No scope implies another: `qauth:admin:write` does not
  satisfy a read permission, and `qauth:admin:security` satisfies neither a read nor a write
  permission.
- A request that needs a write permission and a security permission needs both scopes.
- Scopes are matched exactly and case-sensitively (RFC 6749 §3.3).
- Every scope in the `qauth:` namespace, in any case, is QAuth's. A realm's dynamic
  registration allowlist cannot hold one, so dynamic registration drops one like any other scope
  outside the allowlist, and the developer API refuses one with `invalid_client_metadata`. A
  Client ID Metadata Document's `scope` is never stored, so one there is ignored. Discovery
  never lists one. Other servers' scopes such as `admin:org` are ordinary scopes.

## How a request is authorized

Under the rule the admin API will enforce, a permission is effective for a request when both
hold:

1. one of the caller's admin roles grants it, and
2. the token carries the scope of its class.

So a token with only `qauth:admin:write` never uses a security permission, whatever role the caller
holds. An admin API operation names the permission it needs in its `x-qauth-permission`
extension ([API conventions](/reference/api-conventions/#openapi)). An operation whose request
decides whether it is a security operation, such as a policy patch, names a write permission and
a security permission, and a request that touches both needs both.

The caller's roles come from its admin grants, which name a role and a realm, or every realm. They
are read from the database on every request, never from the token, so a revoked grant counts from
the next request ([Admin authority](/reference/api-conventions/#admin-authority)). The token
endpoint already applies the scope side: it issues an admin scope only to an account whose live
grants reach that scope's class, through a client that lists the admin API's audience.

## Permissions

| Permission                 | Class    | Scope                  | Resource          | Description                                                                                                                                                                                                                                                                                                                                                                         |
| -------------------------- | -------- | ---------------------- | ----------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `realms.read`              | read     | `qauth:admin:read`     | `realms`          | Read a realm's representation, with its settings and policies.                                                                                                                                                                                                                                                                                                                      |
| `realms.write`             | write    | `qauth:admin:write`    | `realms`          | Operator-realm admins only. Disable and enable a realm, and add and remove its endpoint hosts; never its issuer host, which is permanent (#694).                                                                                                                                                                                                                                    |
| `realms.security`          | security | `qauth:admin:security` | `realms`          | Operator-realm admins only. Create a realm on its permanent issuer host, create a live realm's paired sandbox realm, and delete a realm with everything in it (#694).                                                                                                                                                                                                               |
| `realms.export`            | read     | `qauth:admin:read`     | `realms`          | Export a realm's configuration as a realm file, which holds no secret value.                                                                                                                                                                                                                                                                                                        |
| `realms.import.plan`       | read     | `qauth:admin:read`     | `realms`          | Compute the dry-run plan of a realm-file import: every change it would make and the permissions each needs. It applies nothing.                                                                                                                                                                                                                                                     |
| `realms.policies.write`    | write    | `qauth:admin:write`    | `realms.policies` | Change a realm policy whose change is not a security operation, such as a token lifespan.                                                                                                                                                                                                                                                                                           |
| `realms.policies.security` | security | `qauth:admin:security` | `realms.policies` | Change a realm policy whose change is a security operation, such as loosening the sign-in methods or the password policy.                                                                                                                                                                                                                                                           |
| `plugins.read`             | read     | `qauth:admin:read`     | `plugins`         | Read the AuthMethod plugins installed in the deployment and a realm's state of each, never a secret value (#600).                                                                                                                                                                                                                                                                   |
| `plugins.security`         | security | `qauth:admin:security` | `plugins`         | Enable, configure and disable an AuthMethod plugin in a realm, and import and switch its provider-issued client-assertion key: each changes which upstream credentials sign users in (#600, #1073).                                                                                                                                                                                 |
| `secrets.seal`             | write    | `qauth:admin:write`    | `secrets`         | Seal a value for a security operation's secret member in a realm: it changes nothing, and the operation that sets the value still needs its own permission and an approval (#984).                                                                                                                                                                                                  |
| `users.read`               | read     | `qauth:admin:read`     | `users`           | List, search and read a realm's accounts, each with its credentials (never a secret), its invitation (never its link) and its attributes (#1322).                                                                                                                                                                                                                                   |
| `users.write`              | write    | `qauth:admin:write`    | `users`           | Create an account by invitation, with no password; edit its names; and disable it, which ends its sessions and refresh tokens (#1322); and mail a set-up or reset link to its own contact address (#1323). Never a service account's account, nor an admin's switch or credentials.                                                                                                 |
| `users.security`           | security | `qauth:admin:security` | `users`           | Verify an account as the operator, so it counts as verified for sign-in and for owning an agent and an unclaimed account is claimed (#1052); enable a disabled account, whose credentials authenticate it again (#1322); copy a one-time set-up or reset link, change an account's address, and remove its passkeys, authenticator app, recovery codes and linked accounts (#1323). |
| `users.delete`             | security | `qauth:admin:security` | `users`           | Delete an account at once, with its credentials, consents and sessions, each session ending with its back-channel logouts; never a service account or an admin (#681).                                                                                                                                                                                                              |
| `admins.read`              | read     | `qauth:admin:read`     | `admins`          | List a realm's admins: each account of the realm that holds an admin grant, with its grants, the id and type of each credential, and from when it may approve; never an enrolment link (#1320).                                                                                                                                                                                     |
| `admins.security`          | security | `qauth:admin:security` | `admins`          | Create and delete an admin account, change its credentials (remove one, or issue a new one-time enrolment link), and grant and remove admin roles: each changes who administers (#1320).                                                                                                                                                                                            |
| `adminRoles.read`          | read     | `qauth:admin:read`     | `adminRoles`      | List a realm's custom admin roles and the permissions each lists (#1320).                                                                                                                                                                                                                                                                                                           |
| `adminRoles.security`      | security | `qauth:admin:security` | `adminRoles`      | Create, change, disable and delete a realm's custom admin roles: a role's permissions decide what every grant of it gives (#1320).                                                                                                                                                                                                                                                  |
| `serviceAccounts.read`     | read     | `qauth:admin:read`     | `serviceAccounts` | Operator-realm admins only. List the operator realm's service accounts, each with its client and whether it is enabled, never a key (#1320).                                                                                                                                                                                                                                        |
| `serviceAccounts.security` | security | `qauth:admin:security` | `serviceAccounts` | Operator-realm admins only. Create a service account for the admin API from public keys alone, and disable, enable and delete one: each changes who administers (#1320).                                                                                                                                                                                                            |
| `clients.read`             | read     | `qauth:admin:read`     | `clients`         | List and read every client of a realm, whoever owns it, and preview a change of one; never a client's secret (#632).                                                                                                                                                                                                                                                                |
| `clients.write`            | write    | `qauth:admin:write`    | `clients`         | Change a client's settings whose change is not a security operation, such as its name or a shorter token lifetime, and suspend a client (#632).                                                                                                                                                                                                                                     |
| `clients.security`         | security | `qauth:admin:security` | `clients`         | Register and delete a client, lift a suspension, and change a client's settings whose change is a security operation, such as its redirect URIs, its authentication method or first-party trust (#632).                                                                                                                                                                             |
| `resourceServers.read`     | read     | `qauth:admin:read`     | `resourceServers` | List and read the resource servers (protected resources) of a realm, with their scopes, consent texts and who may ask for them, and preview a change of one (#1087).                                                                                                                                                                                                                |
| `resourceServers.security` | security | `qauth:admin:security` | `resourceServers` | Register, change and delete a resource server of a realm: its scopes, their consent texts and who may ask for them decide what a token for it asserts (#1087).                                                                                                                                                                                                                      |
| `roles.read`               | read     | `qauth:admin:read`     | `roles`           | List and read the roles of a realm, realm roles and client roles, and read what an account holds, directly and through its groups (#1324).                                                                                                                                                                                                                                          |
| `roles.write`              | write    | `qauth:admin:write`    | `roles`           | Create a realm role or a client role of a client of the realm: a role no account holds asserts nothing in a token (#1324).                                                                                                                                                                                                                                                          |
| `roles.security`           | security | `qauth:admin:security` | `roles`           | Change and delete a role, and assign a role to an account or take it away: a role an account holds reaches its tokens as a claim (#1324).                                                                                                                                                                                                                                           |
| `groups.read`              | read     | `qauth:admin:read`     | `groups`          | List and read the groups of a realm, with their attributes and the roles they carry, and list their members (#1324).                                                                                                                                                                                                                                                                |
| `groups.security`          | security | `qauth:admin:security` | `groups`          | Create, change and delete a group, make it carry a role or stop, and add or remove its members: a group and its roles reach its members’ tokens as claims, and a default group decides what every new account holds (#1324).                                                                                                                                                        |
| `webhooks.read`            | read     | `qauth:admin:read`     | `webhooks`        | List and read the webhook subscriptions of a realm: each destination URL, the events it receives, whether it is enabled and its delivery failures, never a signing secret (#537), and each delivery's attempts, status codes, error classes and the start of each answer, never a whole answer (#538).                                                                              |
| `webhooks.security`        | security | `qauth:admin:security` | `webhooks`        | Add, change and delete a webhook subscription of a realm, rotate its signing secret, send it a test event and send one of its deliveries again: a subscription receives the realm's events at a destination its admin chooses (#537, #538).                                                                                                                                         |
| `events.read`              | read     | `qauth:admin:read`     | `events`          | Read a realm's events from a cursor, in order: user events with their request IP and user agent, and admin events with their diff, every secret masked (#539).                                                                                                                                                                                                                      |
| `serverInfo.read`          | read     | `qauth:admin:read`     | `serverInfo`      | Operator-realm admins only. Read what describes the whole deployment: the QAuth release it runs, its deployment switches and the experimental features it turns on (#677).                                                                                                                                                                                                          |
| `approvals.read`           | read     | `qauth:admin:read`     | `approvals`       | Read the approval requests of security operations and where each one stands.                                                                                                                                                                                                                                                                                                        |
| `approvals.approve`        | security | `qauth:admin:security` | `approvals`       | Approve another admin's security operation, with a fresh passkey.                                                                                                                                                                                                                                                                                                                   |

A permission has exactly one class. A permission that performs a security operation has an id of
its own and the class `security`; it never shares an id with a write permission, so no custom
role reaches a security operation through `qauth:admin:write`.

A permission marked "Operator-realm admins only" manages the deployment's realms themselves: their
lifecycle and their hosts. Only an admin of the operator realm uses one. A realm-local admin's
grant may list it, through a built-in role or a custom role, and gives nothing by it, so a realm's
own admins never create, disable or delete a realm, nor change its hosts.

## Built-in roles

| Role             | Classes               | Permissions                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Description                                                                                                                                                                                                                                               |
| ---------------- | --------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `viewer`         | read                  | `realms.read`, `realms.export`, `realms.import.plan`, `plugins.read`, `users.read`, `admins.read`, `adminRoles.read`, `serviceAccounts.read`, `clients.read`, `resourceServers.read`, `roles.read`, `groups.read`, `webhooks.read`, `events.read`, `serverInfo.read`, `approvals.read`                                                                                                                                                                                                                                                                                                                                                                                                                   | Reads everything an admin can read.                                                                                                                                                                                                                       |
| `editor`         | read, write           | `realms.read`, `realms.write`, `realms.export`, `realms.import.plan`, `realms.policies.write`, `plugins.read`, `secrets.seal`, `users.read`, `users.write`, `admins.read`, `adminRoles.read`, `serviceAccounts.read`, `clients.read`, `clients.write`, `resourceServers.read`, `roles.read`, `roles.write`, `groups.read`, `webhooks.read`, `events.read`, `serverInfo.read`, `approvals.read`                                                                                                                                                                                                                                                                                                           | Reads, and makes every change that is not a security operation.                                                                                                                                                                                           |
| `security-admin` | read, write, security | `realms.read`, `realms.write`, `realms.security`, `realms.export`, `realms.import.plan`, `realms.policies.write`, `realms.policies.security`, `plugins.read`, `plugins.security`, `secrets.seal`, `users.read`, `users.write`, `users.security`, `users.delete`, `admins.read`, `admins.security`, `adminRoles.read`, `adminRoles.security`, `serviceAccounts.read`, `serviceAccounts.security`, `clients.read`, `clients.write`, `clients.security`, `resourceServers.read`, `resourceServers.security`, `roles.read`, `roles.write`, `roles.security`, `groups.read`, `groups.security`, `webhooks.read`, `webhooks.security`, `events.read`, `serverInfo.read`, `approvals.read`, `approvals.approve` | Reads, makes every change, and performs security operations.                                                                                                                                                                                              |
| `account-closer` | none                  | `users.delete`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | Deletes the realm's accounts, and nothing else. A service account that holds it on one realm deletes there with no approval, unless the realm makes a second admin mandatory for users.delete; for anyone else every deletion needs its approval (#1090). |

- Built-in roles are defined in code and cannot be edited. `viewer`, `editor` and
  `security-admin` are defined by class: a permission added to the catalog joins every one of
  its class. `account-closer` lists its one permission, `users.delete`, and holds no other.
- `account-closer` is the one role that lets an operation run with no approval. A service account
  that holds it on one realm runs `users.delete` there unattended, so that a relying party that
  closes an account on its side deletes it at once
  ([Account closing at a relying party](/operate/account-closing/)). It needs a grant on exactly
  that realm: a grant on every realm, a person and a service account whose client registered
  itself run every deletion with its approval. Where the realm makes a second admin mandatory for
  `users.delete`, the deletion needs its approvals from anyone. The host's `service-accounts`
  command grants it, on one named realm only.
- A custom role lists permission ids from the table above. An unknown id is refused, and so is a
  retired one. Its name is lower-case ASCII words joined by single hyphens, such as
  `realm-auditor`, and never reads as a built-in role's name.
- A custom role is defined in one realm, and granted only to that realm's accounts or for that
  realm. Disabling it takes its permissions from every grant at the next request.
- Admin roles are not the realm's application roles, which reach tokens as claims
  ([ADR-020](/reference/records/adr/020-ui-surfaces-and-acceptance-criteria/), fork D).

## Retired permissions

| Permission      | Class | Retired in | Description                                                                                                                                  |
| --------------- | ----- | ---------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `plugins.write` | write | v0.3.0     | Seal a value for an AuthMethod plugin's secret member (#600); secrets.seal, which seals for every security operation, took its place (#984). |

## Stability

The permission ids will be part of the admin API's contract, because custom roles store them.
Like every QAuth-defined identifier, they are promised from 1.0.0 on
([ADR-018 §5](/reference/records/adr/018-1-0-scope-and-stability/)); until then a release may still
rename one, and says so in its changelog. From 1.0.0:

- An id is never renamed and never reused for another meaning.
- A permission that is no longer needed is retired, not removed: it is listed under
  [Retired permissions](#retired-permissions), it grants nothing, and its id stays taken.
- A release may add permissions. A new permission joins the built-in roles of its class.

The stable-surface check compares the catalog's JSON Schema
(`apps/docs-site/public/schemas/admin-permissions.json`) with the latest release: a removed permission, or one whose
class changed, is a break it reports.
