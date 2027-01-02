---
title: Realm file
description: The declarative realm file, format urn:qauth:realm-file:v1-rc.0. Its top-level keys and sections, the natural keys an import matches by, what a file never holds, and the rules by which the format grows within version 1.
sidebar:
  order: 9
lastVerified: '2026-12-31'
---

A realm file describes one realm's configuration as a JSON document: its
[policies](/reference/realm-policies/), the clients the operator manages, the
scopes granted to Client ID Metadata Document (CIMD) clients, the protected
resources it registers, its scope catalog, its roles and groups, its token
mappers, its generic OpenID Connect identity providers, and the developer
portal's system client. It holds no secret value. The admin API exports and imports it, and the `qauth` command
line does both through the admin API
([Realm files from the command line](/operate/realm-file/)); an import first
shows a dry-run diff of every change, authorized change by change
([ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/),
Decision 11). The export, that dry run and applying an import are served now,
for the `policies`, `clients`, `resources`, `scopes`, `roles`, `groups`, `mappers` and `identityProviders` sections ([The export](#the-export),
[The import plan](#the-import-plan), [Applying an import](#applying-an-import)), and so is
promoting a sandbox realm's configuration to its live realm
([Promoting a sandbox](#promoting-a-sandbox)). The format itself is fixed now, and it is inside the 1.0
stability promise
([ADR-018](/reference/records/adr/018-1-0-scope-and-stability/), §5).

The seed manifest of `db:seed-oauth-clients` is a subset of the realm file,
and the seed reads it as one
([#533](https://github.com/qauth-labs/qauth/issues/533)): its `realm`,
`clients`, `cimd_clients`, `resources` and `system_client` are the file's,
with the same schemas, so a manifest written for an earlier release is a
realm file as it is. A realm file can say more: its `format`, its `policies`
and each client's `environment`, which the seed applies too. The format
refuses what a manifest used to let pass: a `client_id` listed twice, a
member of a key set beside `keys`, and a URL with a user name or password.

The seed applies a file directly on the database, a host-level action no API
reaches. Its `policies` and `clients` go through the same plan and apply as
[an import](#applying-an-import), in one transaction:

- Without a flag, it creates each client the realm lacks and skips each it
  holds. `--sync` converges each listed client the operator manages on its
  entry and keeps its secret; `--rotate` converges it and gives it a new
  secret, printed once with a fingerprint. Neither rewrites a client no realm
  file manages: such an entry is refused by name, and the rest is applied.
  An entry converges whole: a member it leaves out takes its default, so an
  entry without `environment` stores `production`. A client an entry moves
  off a secret-based method, or onto one, has its secrets retired: a hash no
  secret matches replaces them. The admin API's import does the same.
- A file with `policies` needs the realm's policies stored, which the auth
  server does when it boots: on a realm no server has booted against, the
  seed refuses it, since every field the file leaves out would take the seed
  host's environment rather than the server's.
- `--dry-run` prints the plan, in the text the CLI prints, and changes
  nothing.
- The file holds no secret: the seed generates each client secret, and the
  database keeps only its Argon2id hash.
- Each run writes one row to the realm's admin audit log: actor kind
  `host_operator`, the operating-system user and the host name, the
  arguments, and the plan, as `realms.imports.apply`, or
  `realms.imports.plan` for a dry run. A run that fails changes nothing and
  writes a `failed` row of its own, with who ran it and the name of the
  error.

`cimd_clients`, `resources` and `system_client` the seed applies as it
always did, each entry converged on the file: `cimd_clients` and
`system_client` an import does not plan yet, and the seed keeps its own step
for `resources`, which removes no resource. It refuses an entry whose
indicator a developer registered through the developer API. It also refuses a
client that lists `service_account_roles`, and leaves the roles a client holds
as itself as they are. A file that lists any scope of the catalog, role, group,
token mapper or identity provider the seed refuses, naming the section: a
realm's scope catalog, roles, groups, mappers and identity providers are
imported through the admin API, which authorizes each change. An empty
`scopes`, `roles`, `groups`, `mappers` or `identityProviders`, as the export
of a realm that never changed them writes it, the seed takes.

The JSON Schema (draft 2020-12) of the format is published at
[`/schemas/realm-file-v1-rc.0.json`](/schemas/realm-file-v1-rc.0.json). It is
generated from the parser's own schema.

## The file

| Key                 | Required | Holds                                                                                                                                                                   |
| ------------------- | -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `format`            | no       | `urn:qauth:realm-file:v1-rc.0`, which a file without the key is read as. A file of another format is refused, and the message names both.                               |
| `realm`             | yes      | The realm's name. It only advises: the caller of an import chooses the target realm, and another name there is a warning, so a sandbox's file can go to its live realm. |
| `policies`          | no       | The realm's policies.                                                                                                                                                   |
| `clients`           | no       | The operator-managed OAuth clients.                                                                                                                                     |
| `cimd_clients`      | no       | The operator's grants to CIMD clients.                                                                                                                                  |
| `resources`         | no       | The realm's protected resources.                                                                                                                                        |
| `scopes`            | no       | The realm's scope catalog: each scope's consent texts, whether it is sensitive, and the clients it is open to.                                                          |
| `roles`             | no       | The realm's roles: realm roles and client roles.                                                                                                                        |
| `groups`            | no       | The realm's flat groups, with their attributes and roles.                                                                                                               |
| `mappers`           | no       | The realm's token mappers, each attached to a client or to a scope of the catalog.                                                                                      |
| `identityProviders` | no       | The realm's generic OpenID Connect providers, each with its mappers, never a client secret.                                                                             |
| `system_client`     | no       | The developer portal's system client.                                                                                                                                   |

A section a file leaves out says nothing about what it describes. Within a
section, every member a file leaves out takes its default.

Every object is strict, but a JWK. A member the format does not name is
refused, with its path and, where the format has one, the reason it is not in a
file: a typo fails, a secret fails, and a section of a later release fails
instead of being skipped. So is `$schema`: point your editor at the published
schema by its own settings, such as VS Code's `json.schemas`, not from inside
the file. A JWK keeps members the format does not name, since
[RFC 7517](https://www.rfc-editor.org/rfc/rfc7517#section-4) leaves a key's
members open, and refuses its private ones.

## A full example

```json
{
  "format": "urn:qauth:realm-file:v1-rc.0",
  "realm": "notes",
  "policies": {
    "tokens": { "accessTokenLifespanSeconds": 600 },
    "accounts": { "allowSignUp": true },
    "password": { "minLength": 15, "breachListSource": "k_anonymity" },
    "registration": {
      "dynamicRegistrationAllowedScopes": ["openid", "profile"],
      "cimd": {
        "trustPolicy": "allowlist",
        "trustedDomains": ["apps.example.com"]
      }
    },
    "mail": {
      "provider": "smtp",
      "fromAddress": "no-reply@notes.example.com",
      "fromName": "Notes",
      "smtp": {
        "host": "smtp.example.com",
        "port": 587,
        "secure": true,
        "user": "mailer"
      }
    },
    "posture": { "maxEnvironmentLaxity": "production" }
  },
  "clients": [
    {
      "client_id": "notes-api",
      "name": "Notes API",
      "description": "The notes service: it manages its SSF stream as itself.",
      "grant_types": ["client_credentials"],
      "scopes": ["notes:sync", "ssf:stream"],
      "client_credentials_scopes": ["ssf:stream"],
      "audience": ["https://notes.example.com/api"],
      "token_endpoint_auth_method": "private_key_jwt",
      "jwks_uri": "https://notes.example.com/.well-known/jwks.json"
    },
    {
      "client_id": "notes-web",
      "name": "Notes",
      "grant_types": ["authorization_code", "refresh_token"],
      "response_types": ["code"],
      "scopes": ["email", "notes:read", "offline_access", "openid", "profile"],
      "redirect_uris": ["https://notes.example.com/callback"],
      "require_pkce": true,
      "token_endpoint_auth_method": "none",
      "environment": "production"
    },
    {
      "client_id": "research-agent",
      "name": "Research agent",
      "grant_types": ["urn:ietf:params:oauth:grant-type:token-exchange"],
      "scopes": ["agent:readonly", "notes:read"],
      "token_endpoint_auth_method": "private_key_jwt",
      "jwks": {
        "keys": [
          {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
            "kid": "research-agent-2026-11"
          }
        ]
      },
      "is_agent": true,
      "max_agent_mode": "readonly"
    }
  ],
  "cimd_clients": [
    {
      "client_id": "https://client.example.com/oauth/metadata.json",
      "scopes": ["notes:read", "offline_access"],
      "audience": ["https://notes.example.com/api"]
    }
  ],
  "resources": [
    {
      "resource": "https://mcp.notes.example.com/mcp",
      "scopes": [
        { "scope": "files:read", "text": { "en": "Read your notes' files" } },
        {
          "scope": "files:write",
          "text": { "en": "Change your notes' files" },
          "sensitive": true
        }
      ],
      "clients": "any_client"
    }
  ],
  "scopes": [
    {
      "scope": "openid",
      "text": { "en": "Prove who you are", "de": "Bestätigen, wer Sie sind" }
    },
    {
      "scope": "notes:read",
      "text": { "en": "Read your notes" },
      "sensitive": false,
      "clients": ["notes-web", "research-agent"]
    }
  ],
  "roles": [
    { "role": "editor", "description": "Edits every notebook" },
    { "role": "moderator", "client_id": "notes-web" }
  ],
  "groups": [
    {
      "group": "Editors",
      "description": "The content team",
      "default": false,
      "attributes": { "department": "content" },
      "roles": [
        { "role": "editor" },
        { "role": "moderator", "client_id": "notes-web" }
      ]
    },
    { "group": "Readers", "default": true, "attributes": {}, "roles": [] }
  ],
  "mappers": [
    {
      "client_id": "notes-web",
      "name": "Notes API audience",
      "definition": {
        "type": "audience",
        "resource": "https://mcp.notes.example.com/mcp"
      }
    },
    {
      "client_id": "notes-web",
      "name": "Roles",
      "definition": {
        "type": "role",
        "claim": ["roles"],
        "tokens": ["access_token", "id_token"],
        "client": "notes-web"
      }
    },
    {
      "scope": "notes:read",
      "name": "Department",
      "definition": {
        "type": "attribute",
        "attribute": "department",
        "claim": ["department"],
        "tokens": ["access_token"],
        "transform": "lowercase"
      }
    }
  ],
  "identityProviders": [
    {
      "alias": "corp",
      "display_name": "Corp",
      "icon": "building",
      "issuer": "https://id.corp.example.com",
      "client_id": "qauth",
      "token_endpoint_auth_method": "client_secret_basic",
      "scopes": ["openid", "profile", "email"],
      "mappers": [
        {
          "name": "Department",
          "definition": { "claim": ["department"], "attribute": "department" }
        }
      ]
    }
  ],
  "system_client": {
    "redirect_uris": ["https://portal.notes.example.com/auth/callback"],
    "jwks_uri": "https://portal.notes.example.com/.well-known/jwks.json"
  }
}
```

This file selects the `smtp` mail transport and holds no SMTP password. The
password is set on the target realm itself, and an import lists every secret
the realm still needs as `secretsToSet`.

## Sections

Each section has a natural key: the member an import matches the realm's state
by. A natural key names one item across every section that has it, so a
`client_id` appears once in a file, whether in `clients`, `cimd_clients` or
`system_client`. No id the server generates ever appears.

### `policies`

Natural key: none. Each field is matched by its path, such as
`tokens.accessTokenLifespanSeconds`.

The policies have the shape of the `policies` object of the admin API's realm
representation: groups of `camelCase` fields, as
[Realm policies](/reference/realm-policies/) lists them with their defaults. One
difference: the representation shows a secret field `<name>` as `<name>Set`,
and a realm file has neither. A file with `mail.smtp.password`,
`mail.resend.apiKey` or their `Set` flags is refused. A field the file leaves
out takes its default, and so does a field a later version of the policy
schema adds.

### `clients`

Natural key: `client_id`.

Each entry is a seed-manifest client, with its OAuth metadata names
([RFC 7591](https://www.rfc-editor.org/rfc/rfc7591)): `client_id`, `name`,
`description`, `grant_types`, `response_types`, `scopes`, `audience`,
`redirect_uris`, `require_pkce`, `token_endpoint_auth_method`, `is_agent`,
`max_agent_mode`, `jwks`, `jwks_uri`, `id_token_signed_response_alg`, and the other operator-set fields the
[seed manifest](/operate/docker/#first-party-clients-adr-017) takes, such as
`client_credentials_scopes`, `id_jag_targets` and the first-party profile. The
manifest's rules between fields hold here too: `jwks` or `jwks_uri` but not both,
a key set for `private_key_jwt`, and the rest. A key set, `jwks`, holds `keys`
and nothing else. An `id_token_signed_response_alg` the target realm does not
sign ID tokens with is refused, as the admin API refuses it. The format sets no
bound on how many scopes or redirect URIs a client lists; an import through the
admin API does ([the limits](#the-limits-an-import-is-held-to)).

`spawn_allowlist` lists the agent types an agent type may start
([ADR-014](/reference/records/adr/014-agent-authority-tree/) §11), by `client_id`:
at most 16, each once, the client itself among them when it may start its own type.
An import also holds it to the realm. The client must be an agent type (`is_agent`
with a `max_agent_mode`), and so must each entry be once the import is applied: a
client of the file, or one of the realm that the import leaves as it is, also one a
developer owns. Otherwise the file is refused, and nothing of it is stored. The seed
command checks the list of every client of the file, also of one it skips. Left out,
or `[]`, the client starts no agent.
[Which agents an agent type may start](/operate/clients/#which-agents-an-agent-type-may-start)
says what the list does.

`registered_rights` is the most an agent type may ever hold
([ADR-014](/reference/records/adr/014-agent-authority-tree/) §5). Its members are the
names of credential adapters, at most 16, each of 1 to 32 lower-case letters, digits
and hyphens, with no hyphen first. The value of each has `actions` and, if you bound
the places, `locations`: lists of at most 64 different strings of printable ASCII
characters without spaces, an action of up to 128 and a location of up to 512. A URL
with a user name or password is refused here as anywhere in a file, so a place an
agent writes as `ssh://git@host/path` cannot be listed. An import takes it only on an agent type, as it takes `spawn_allowlist`, and the seed
command checks it on every client of the file too. Left out, or `{}`, the type may
ask for no right at all.
[What an agent type may ever hold](/operate/clients/#what-an-agent-type-may-ever-hold)
says what it does.

`event_audiences` lists the resources a client may report the actions of agents for
([ADR-014](/reference/records/adr/014-agent-authority-tree/) §7): resource indicators,
by the rules of a [`resources`](#resources) entry, each exactly as the `aud` of a token
names it. An import refuses it on a public client (`token_endpoint_auth_method: none`), and
the seed command checks it on every client of the file, also on one it skips. Left out, or
`[]`, the client may report nothing.

A change of any of the three is a security change, whatever its direction. In the admin API they are
`spawnAllowlist`, `registeredRights` and `eventAudiences` of a
[client](/operate/clients/#change-a-client), held to the same rules.
[Who may report what an agent did](/operate/clients/#who-may-report-what-an-agent-did)
says what it is for.

Three fields are the realm file's own:

- `environment`: `development`, `staging` or `production`, the client's
  environment profile
  ([ADR-008](/reference/records/adr/008-environment-aware-authorization/)).
  Left out, the client is `production`, the fail-safe default, and the realm's
  `posture.maxEnvironmentLaxity` caps it. A sandbox realm's client says
  `staging`.
- `sign_in_policy`: the client's own sign-in policy (#1511), which can only be
  stricter than the realm's. Each member it leaves out is the realm's:
  `methods`, the only methods that sign a person in to the client; `mfa`,
  `off`, `optional`, `required_for_admins` or `required`; `passkey_first`; and
  `step_up.fresh_sign_in_seconds`. One looser than the realm's policies, once
  the import has applied them, is refused.
- `suspended`: `true` for a client that obtains no token. An export writes it
  for a client that is suspended or switched off, and an import that creates the
  client creates it suspended, until `clients.enable` lifts it. For a client the
  realm holds it is not read: an import neither suspends one nor lifts a
  suspension.
- `service_account_roles`: the roles the client holds as itself (#1511), each
  `role` with the `client_id` of its client when it is a client role, a role
  of the realm or of the file's `roles` section. A
  [role mapper](/reference/token-mappers/) puts them in the client's
  `client_credentials` tokens. A role is added only to a client with that
  grant.

Only clients the operator manages are in a file. A client a developer owns or
that registered itself (dynamic registration) is not: `developer_id` and
`dynamic_registered_at` are refused. No `client_secret` either: a client's secret
is set on the target realm, never copied.

### `cimd_clients`

Natural key: `client_id`, the URL of the client's metadata document.

Each entry is the operator's grant to a CIMD client: `scopes`,
`client_credentials_scopes` and `audience`
([Granting scopes to a CIMD client](/operate/docker/#granting-scopes-to-a-cimd-client)).
The client's document owns every other field, so the file holds none of them.

### `resources`

Natural key: `resource`, the resource indicator
([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)).

Each entry registers a protected resource: its `resource`, the `scopes` it
defines with their consent texts by locale, `clients`, `"any_client"` or a
list of `client_id`s, `access_token_signing_alg`, `RS256` or an ML-DSA set
when its access tokens are not the realm's own algorithm
([Registering a protected resource's scopes](/operate/docker/#registering-a-protected-resources-scopes)),
its `name`, what the consoles call it, and its `status` (#605): `approved`,
the only status in force, or `pending`, `rejected` or `disabled`, in which it
binds no scope and no token names it. An entry without a `name` has none, and
one without a `status` is approved: the export leaves both out then. An import
through the admin API refuses an `access_token_signing_alg` the realm holds no
active key of ([the limits](#the-limits-an-import-is-held-to)); the seed does not
check the key.

The section describes the resources the operator registers. A resource
server a developer registered through the developer API is never in a file,
as a developer's client is not: the export leaves it out, a file that lists
its indicator is refused, and a pruning import never removes it.

### `scopes`

Natural key: `scope`, the scope value, matched exactly.

Each entry is a scope of the realm's catalog
([ADR-020](/reference/records/adr/020-ui-surfaces-and-acceptance-criteria/) §3):
`scope`; `text`, its consent text by BCP 47 locale, `en` always among them
and shown when the user's locales hold none of the others; `sensitive`,
whether the consent step marks it (left out: `false`); and `clients`,
`"any_client"` or a list of `client_id`s (left out: `"any_client"`). The
catalog narrows a client's own `scopes`, never widens them: a client gets a
scope of the catalog only when its own list holds it and the scope is open
to it. A scope the catalog does not hold keeps the client's list as its only
rule. A scope a registered resource defines (`resources`) keeps the
resource's rule, which the catalog narrows too when it holds the scope.

A name is RFC 6749 §3.3 characters, at most 128, with no `*`, `{` or `}`:
there are no parameterized scopes. QAuth's own scopes and the reserved
`qauth:` namespace are refused, but for the **system scopes**: `openid`,
`profile`, `email`, `offline_access`, `agent:readonly`, `agent:admin` and
`agent:exec`. Every catalog holds them, and an entry for one sets its text
only: it is never `sensitive` and always open to `"any_client"`. A system
scope the file leaves out keeps its text, and none is ever removed.

### `roles`

Natural key: `role`, the role's name; a client role is matched by its
client's `client_id` and its name, written `<client_id>/<role>` in a plan.

Each entry is a role of the realm
([ADR-020](/reference/records/adr/020-ui-surfaces-and-acceptance-criteria/) §2 D): `role`,
its name, and `description`. A **realm role** has no `client_id`; a **client
role** names the `client_id` of a client of the realm the operator manages,
or of one the file's `clients` section creates; a client no realm file names
(a developer's, a self-registered or CIMD client, the system client, a
service account's) holds no role, and a file that gives it one is refused
(422). A realm role and a client role may share a name,
and two clients' roles may too; within the realm roles, or within one
client's roles, a name appears once. A name is 1 to 100 characters of
letters, digits, `.`, `_`, `:` and `-`, starting with a letter or a digit. A
mapper carries a role's name into a token; no role holds another, as there
are no composite roles.

Which account holds a role is never in a file.

### `groups`

Natural key: `group`, the group's name.

Each entry is a flat group of the realm: `group`, its name, unique in the
realm; `description`; `default`, whether every account created in the realm,
a service account's aside, joins it as it is created (left out: `false`); `attributes`, at most 20
names, each with one string a mapper may carry into the tokens of the
group's members (left out: none); and `roles`, the roles the group carries,
which its members hold, each `{ "role": … }` or
`{ "role": …, "client_id": … }` and listed once (left out: none). Each is a
role of the realm or of the file's `roles` section. No group names another:
there is no group hierarchy.

A group's members are never in a file.

### `mappers`

Natural key: `name`, the mapper's name, within what it is attached to; a
mapper is matched by its attachment and its name, written
`client:<client_id>/<name>` or `scope:<scope>/<name>` in a plan.

Each entry is a token mapper of the realm
([ADR-020](/reference/records/adr/020-ui-surfaces-and-acceptance-criteria/) §2 E,
[Token mappers](/reference/admin-api/#token-mappers)): `client_id`, the
client it is attached to, or `scope`, the scope of the catalog it is
attached to, exactly one of the two; `name`, 1 to 100 characters on one
line, unique among the mappers of its client or its scope; and
`definition`, in the mapper language: `type` (`attribute`, `role`, `group`,
`constant` or `audience`) and the members of its type, as the admin API
takes them. There are no script mappers.

A client mapper applies to every token of its client, and a scope mapper
to every token its scope is granted in. The client is one the operator
manages, or one the file's `clients` section creates; a client no realm file
names (a developer's, a self-registered or CIMD client, the system client, a
service account's) is outside the file, and so are its mappers. The scope is
one of the catalog, a system scope included, or one the file's `scopes`
section adds. A mapper never writes a claim QAuth sets itself, such as
`sub`, `aud`, `scope` or `cnf`; an `audience` mapper names a resource the
realm registers and approves once the file is applied, through its
`resources` section or not. A client or a scope holds at most 50 mappers.

Which account a mapper gives which claim is never in a file.

### `identityProviders`

Natural key: `alias`.

Each entry is a generic OpenID Connect provider of the realm
([Identity providers](/reference/admin-api/#identity-providers)), with the
members the admin API gives it under the file's names:

- `alias`, 1 to 58 lower-case letters, digits and `_`. The provider's type is
  `oidc_<alias>`: the routing id, and a part of the redirect URI to register
  at the provider;
- how its button looks and whether it is offered: `display_name`, `icon`
  (the name of a built-in one), `order`, `hidden` and `enabled`;
- `marks_verified`, whether an account created through the provider counts as
  verified, and an email address the provider says is verified is stored as
  verified;
- the client: `issuer`, `client_id`, `token_endpoint_auth_method`
  (`client_secret_basic`, `client_secret_post` or `private_key_jwt`),
  `token_endpoint_auth_signing_alg`, `scopes`, `endpoints` when they are set
  by hand and not discovered, `response_mode`, `id_token_signing_algorithms`
  and `fetch_userinfo`;
- `mappers`, its claim mappers
  ([Identity-provider mappers](/reference/token-mappers/#identity-provider-mappers)),
  each a `name` and a `definition`, in the order they apply. The list is the
  whole of them: a mapper it leaves out is removed.

**The client secret is never in a file**, and neither is whether one is set.
A provider an import creates has none, and one it points at another issuer,
or at another token endpoint set by hand, loses the stored one, which was
given for the old place. The plan names it in `secretsToSet` as
`identityProviders.<alias>.client_secret`. Until an admin sets it with
`upstreamProviders.update`, the provider signs nobody in and the sign-in page
leaves it out.

An icon an admin uploaded is not in a file either: an entry with no `icon`
keeps it. The providers of an AuthMethod plugin, with their config, are
outside the file. So are the accounts linked to a provider: a file never says
who signs in. A realm holds at most 32 generic providers.

### `system_client`

Natural key: `client_id`, `system` unless the file or `SYSTEM_CLIENT_ID` names
another.

The developer portal's system client, as the migration runner provisions it:
`redirect_uris`, `jwks` or `jwks_uri`, and optionally `client_id` and
`first_party_reason`.

## What a file never holds

- The realm's host, its endpoint hosts and its issuer.
- The realm's keys and its passkey RP ID.
- Users and sessions, and so which account holds a role, belongs to a group or
  is linked to an identity provider. An account made to try a provider is a user like any
  other, so no file and no promotion moves one.
- Secret values: a client's `client_secret`, a secret policy field such as the
  SMTP password, a JWK's private members (`d`, `p`, `q`, `dp`, `dq`, `qi`,
  `oth`, `k`, `priv`), an identity provider's client secret, and a user name or password in a URL, such as
  `https://user:password@keys.example.com/jwks.json`. No string of a file is
  such a URL, whatever member holds it. An import lists the secrets the target
  realm still needs as `secretsToSet`.
- Ids the server generates, and timestamps.
- Pictures: the realm's logos, a client's logo and an uploaded icon.
- The pairing of a sandbox realm with its live realm.
- Clients a developer owns and dynamically registered clients, and their
  token mappers.
- Resource servers a developer registered.
- AuthMethod plugins and their config.

## Validation

The parser refuses a file with every issue it has, up to the first 100 and how
many are left out, each with the path of the
member at fault, such as `/clients/0/client_secret`. A file that nests deeper than
32 levels, or names a member with more than 1,024 characters, is refused for that
alone. An import through the admin API takes at most 5,000 entries in all sections
together, with at most 20,000 items in the lists inside them, and makes at most
5,000 changes. No message quotes a value
that holds a secret. The published JSON Schema checks the shape: every member,
type, enum, length and range, that no other member appears, that no JWK holds
private material, and that no string is a URL with a user name or password in
its usual form, `scheme://user:password@host`. Some rules only the parser
checks, before any import:

- the rules between values: a `client_id`, a `resource`, a role (by its
  client and name), a group, a mapper (by its attachment and name) or an
  identity provider's alias listed once in a file, a provider's mapper listed
  once in its provider, a role listed once in a group or a client, a mapper
  attached to
  exactly one client or scope, and the seed manifest's rules between a
  client's fields, such as `jwks` or `jwks_uri` but not both;
- the rules on one value that no JSON Schema keyword states, such as a
  redirect URI the consent screen can show where the code goes to, the shape
  of a CIMD `client_id` and of a resource indicator, the members a JWK of each
  key type needs, the reserved `qauth:` scopes and `urn:qauth:aud:` audiences,
  a back-channel logout URI, a passkey origin and a verified domain, and the
  mapper language's own rules, such as a claim QAuth reserves or a claim
  path one of whose names it reserves;
- a URL with a user name or password in a form other than the usual one, as a
  URL parser reads `https:/user:password@host`.

The JSON Schema, in turn, reads a URL by RFC 3986, as JSON Schema's `uri`
format does, where the parser reads it as a URL parser does: an editor may flag
a URL with a host in Unicode or with a space, which the parser accepts.

## The export

`GET /admin/v1-rc.0/realms/{realmId}/realm-file` answers the realm as a realm
file (`realms.export`, a read: `qauth:admin:read` is enough). Its
`Content-Disposition` names it `<realm>.realm.json`, so a browser saves it.

- **What it holds**: `format`, `realm` (the realm's name), `policies` with
  every field, `clients`, every client the operator manages, `scopes`, every
  scope of the realm's catalog but a system scope at the text QAuth ships,
  `roles`, every role of the realm, and `groups`, every group with its
  `default`, `attributes` and `roles`, `resources`, every resource the
  operator registers, `mappers`, every token mapper of a client the
  operator manages or of a scope of the catalog, and `identityProviders`,
  every generic provider with its mappers; each list is `[]` when there is none,
  so the file describes the whole section. The other sections are written once the
  import plans them. No account is named: neither which account holds a role nor
  who belongs to a group nor who is linked to a provider.
- **No secret**: a secret policy field, such as `mail.smtp.password`, is left
  out, with no `Set` flag or other marker; no client's secret or private key
  member is in it, nor a provider's client secret or whether one is set. A client a developer owns, one that registered itself, a
  CIMD client, the system client and a service account's are left out, with
  their mappers, and so is a resource server a developer registered.
- **Where the realm runs**: fields bound to the environment stay, such as a
  client's `environment` and `posture.maxEnvironmentLaxity`. The file
  describes the realm as it is.
- **Canonical**: members in a fixed order, `clients` sorted by `client_id`,
  `resources` by indicator with each one's scopes by value,
  `scopes` by scope with each one's texts by locale, `roles` by name with
  client roles by `<client_id>/<role>`, `groups` by name, `mappers` by
  `client:<client_id>/<name>` or `scope:<scope>/<name>` with each one's
  definition in the mapper language's canonical form, `identityProviders` by
  alias with each one's mappers in the order they apply, every set sorted, two-space JSON with a final newline. Two exports of the
  same state are byte-identical, and an import of the file into the same
  realm plans no change. One exception: a `spawn_allowlist` that names a client
  which is no agent type any more is exported as it is stored, and an import refuses it
  until the file leaves that client out. So are a `spawn_allowlist` or `registered_rights` on
  a client that is no agent type, and `event_audiences` on a public client, where a statement
  by hand or an earlier release left one: the admin API takes them away with what the client was.
- **Refused** (422): a realm holding a value no realm file can hold, such as
  a stored URL with a user name or password, or a client the seed
  manifest's rules refuse, or an identity provider whose stored settings this
  release cannot read. Each issue names the item and member, never the
  value; no file is written in part.

## The import plan

`POST /admin/v1-rc.0/realms/{realmId}/imports` with `mode: "dry-run"` and the
file as `file` answers the plan of importing it into that realm
(`realms.imports.plan`, a read: `qauth:admin:read` is enough). It applies
nothing.

- **Each change** names its `section`, its item by the natural key (`key`, a
  client's `client_id`, a scope's value, a role's name or
  `<client_id>/<role>`, a group's name, a mapper's
  `client:<client_id>/<name>` or `scope:<scope>/<name>`, an identity
  provider's alias; `null` for `policies`), the field's `path`, its `op`
  (`create`, `update` or `delete`), the value `before` and `after`, its
  `direction` (`tightening`, `loosening` or `neutral`; an unknown direction
  counts as loosening), and the `class`, `effects`, `permissions` and
  `scopes` of the single operation it equals: a policy field as
  `realms.policies.update` judges it, a client field as `clients.update`
  does, and creating or deleting a client is a security change with the
  effect `token-content`, as `clients.create` and `clients.delete` are.
  A change of a client that holds a `qauth:admin:*` scope, or gets one, needs
  `admins.security` beside `clients.security`, and the apply is refused (403)
  when another admin of the realm holds more than the caller. So is one that
  adds or changes an entry of `admin.workloadIssuers` whose service account
  holds more than the caller, or no grant yet.
  A change of a client's `service_account_roles` is a security change with
  the effect `token-content` that needs `roles.security`, as
  `clients.serviceAccountRoles.assign` and `.remove` are; creating a client
  that lists one needs it beside `clients.security`.
  Every change of `resources` is a security change with the effect
  `token-content` (`resourceServers.security`), as the resource server
  operations are: a resource registered or removed, or a change of its
  `scopes` (replaced whole), `clients` (a set), `access_token_signing_alg`
  or `status`. A change of its `name` alone is a write, which decides
  nothing about a token.
  Every change of the scope catalog is a security change with the effect
  `token-content` (`scopes.security`), as the scope operations are: a scope
  added, removed, or a change of its `text` (replaced whole), `sensitive` or
  `clients` (a set).
  Creating a role is a write (`roles.write`), as `roles.create` is: no
  account holds it yet. Changing a role's `description` or deleting a role
  is a security change with the effect `token-content` (`roles.security`),
  and so is every change of a group (`groups.security`): created, deleted,
  or a change of its `description`, `default`, `attributes` (replaced
  whole) or `roles`.
  Every change of a token mapper is a security change with the effect
  `token-content` (`mappers.security`), as the mapper operations are: a
  mapper added, removed, or a change of its `definition`, replaced whole
  and compared in the mapper language's canonical form.
  Every change of an identity provider is a security change with the effect
  `credential-path` (`upstreamProviders.security`), as the provider operations
  are: a provider added, removed, or a change of one of its members. Each of
  its mappers is a change of its own at the path `mappers.<name>`, which needs
  `upstreamProviders.mappers.security`. A mapper that moves among the others
  is removed and added again, since a mapper's place is when it was added.
  `environmentBound` marks a value that describes where the realm runs
  (for `redirect_uris` and `post_logout_redirect_uris`, a change that adds
  or removes a URI that uses `http` or a loopback host; for a client
  created or deleted, one that is not `production`, has a back-channel
  logout URI, or has such a URI; for a resource registered or removed, one
  whose indicator uses `http` or a loopback host; for an identity provider,
  one created or deleted, and a change of its `issuer`, `client_id` or
  `endpoints`);
  `selected` marks such a value a [promotion](#promoting-a-sandbox)
  selected; `needsSecret` marks a change that leaves the realm needing a
  secret it does not hold.
- **A client field** tightens or loosens as its table says: fewer
  `redirect_uris`, `scopes`, `grant_types`, `response_types`, `audience`,
  `spawn_allowlist` or `event_audiences` entries is stricter; fewer actions, places or adapters in
  `registered_rights` are stricter, and so is a list of `locations` where there
  was none; `require_pkce: true` is stricter;
  `private_key_jwt` is stricter than the two secret methods, which are
  stricter than `none`; `is_agent: false` and a lower `max_agent_mode` are
  stricter; any change of `jwks` or `jwks_uri` loosens; an `environment`
  toward `production` is stricter, and toward `development` loosens with the
  effect `posture-loosening`; `name` and `description` are neutral.
- **The plan** is as strict as its strictest change: `security`, with an
  approval, once one change is. It lists every effect, permission and scope
  its changes need, the secrets the file's choices need and the realm lacks
  (`secretsToSet`), and a `digest`: the SHA-256, base64url, of the RFC 8785
  form of the realm id, the base `policies_version`, the prune flag and the
  changes. Anything the plan would do, and the base version, changes it.
- **Nothing is deleted** unless the request sets `prune: true`: a client, a
  resource, a scope of the catalog, a role, a group, a mapper or an identity provider the file leaves out stays, and a section the file leaves
  out says nothing. A role or a group is matched by its name, so renaming
  one in a file deletes it, with every assignment or membership, when the
  import prunes, and creates another; so is a mapper, by its attachment
  and name. A client a pruning import deletes takes its client roles and
  its mappers with it, and a scope its mappers, so they are no change of
  their own. **An identity provider a pruning import deletes ends the link of
  every account linked to it**, as `upstreamProviders.delete` does: the plan's
  `warnings` say how many. The mappers of a provider the file lists are the
  file's whether or not the import prunes.
- **What only the realm has**: `onlyInRealm` lists each item that the realm has
  and the file leaves out, in the sections the file has, by its `section` and its
  `key`. They are exactly the items the same import would delete with
  `prune: true`; when the import prunes, the list is empty and each is a change.
  The import leaves them as they are, so they are not in `changes`, and the
  `digest` does not cover them. A user name and password of a URL in a `key` show
  as `***`. An item no realm file describes is never listed, such as a client a
  developer owns, one that registered itself or a service account's
  ([the whole list](/operate/realm-file/#what-only-the-realm-has)), and neither is
  a system scope, whose text stays as it is. A [promotion](#promoting-a-sandbox)
  lists no item that it would withhold from deletion, since that item describes
  the live realm's environment.
- **A scope's direction**: a scope added or removed loosens, and so does a
  change of its text, which is what users consent to; `sensitive` turned
  on tightens and turned off loosens; `clients` loosens when it opens the
  scope to any client or lists a client more, and tightens when it only
  takes clients away. A system scope is never removed, even when the import
  prunes.
- **A resource's direction**: a resource registered or removed loosens
  (removing it lifts the binding of its scopes to it); `scopes` loosens
  when it adds a scope, changes a consent text or clears a sensitive flag,
  and tightens when it only removes scopes or flags them; `clients` as a
  scope's; `status` loosens when it becomes `approved`, tightens when an
  approved resource leaves it, and is neutral between the other three;
  `access_token_signing_alg` and `name` are neutral.
- **A role's direction**: a role created is neutral, a role deleted
  tightens. A group created tightens nothing and is neutral, unless it is a
  default group, which loosens; a role added to a group, or `default`
  turned on, loosens; roles removed only, or `default` turned off, tighten;
  a change of `attributes` counts as loosening. A role added to a client's
  `service_account_roles` loosens, and roles removed only tighten.
- **A mapper's direction** is never known: what a claim or an audience
  means is the relying party's, which may grant on it or refuse on it. Every
  change of a mapper counts as loosening.
- **An identity provider's direction**: a provider created loosens, one
  deleted tightens; `enabled` and `marks_verified` loosen when turned on and
  tighten when turned off; `display_name`, `icon`, `order` and `hidden` are
  neutral; every other member, and every change of a mapper, counts as
  loosening.
- **Its source**: `source` is `{ "type": "file", "realmId": null, "select": [] }`
  for a file, and names the sandbox for a promotion; `withheld` lists what a
  promotion left as the realm holds it, and is empty for a file.
- **Refused** (422, each issue a pointer into the request's `file`): a file
  the parser refuses; a file that holds `cimd_clients` or `system_client`,
  which the import does not plan yet; a file whose `resources` lists the
  indicator of a resource server a developer registered; and a file whose
  `clients` names a client no realm file manages: a developer's, one that
  registered itself, a CIMD client, the system client or a service
  account's, or would create one under the system client's `client_id` or
  a CIMD `client_id`; a client role whose `client_id` is no client of the
  realm and none the file creates, or is one the import deletes; and a
  group or a client that carries a role the realm will not hold once the
  import's roles are applied; a role added to a client without the
  `client_credentials` grant; and a mapper attached to a client no realm file manages, to
  a client or a scope the realm will not hold, or to one the import
  deletes, an `audience` mapper whose resource the realm will not register
  and approve once the file is applied, and a client or a scope left with
  more than 50 mappers; and an identity provider that
  - changes what the provider trusts while accounts are linked to it: its
    `issuer`, its key set or token endpoint set by hand, or whether its
    endpoints are set by hand. A file cannot say that those accounts lose
    their link: `upstreamProviders.update` can, with `unlinkCredentials`;
  - has a mapper of an attribute the realm's user profile schema will not hold
    once the file's policies are applied;
  - would leave the realm with more than 32 generic providers; or
  - names the alias of a provider whose stored settings this release cannot
    read. No import changes or deletes that one.

  A file past [the limits](#the-limits-an-import-is-held-to) of the single
  operations is refused too.

No plan holds a secret: a secret policy field shows only `set` or `not set`,
and a URL the realm stores with a user name or password shows them as `***`.

### The limits an import is held to

An import is held to two limits of the admin API's own calls. The dry run and the
apply both answer 422 for a file past one, with every such problem in one answer,
each at its place in the file, such as `/file/clients/0/scopes/3`:

- **The values of a client** are held to the rules of `clients.create`: at most
  50 `scopes`, `client_credentials_scopes`, `redirect_uris` and
  `post_logout_redirect_uris` each, a scope of at most 255 characters that is a
  scope token (printable ASCII with no space, `"` or `\`), a URI of at most 2048,
  and at most 32 members in a key of `jwks`.
  A value that a list repeats counts once. A list that is too long is named
  alone, without the entries in it.
- **The key of a resource**: the realm must hold an active key of its
  `access_token_signing_alg`, as `resourceServers.create` needs it. Without one
  the token endpoint would refuse every token for the resource. The message names
  the key and the `keys:create` command that makes it. The apply checks the key
  again in its transaction, since it may have been retired after the dry run or
  the approval.

Only what the import writes is checked: a client it creates, the members it
changes of a client the realm holds, a resource it registers, and one whose
algorithm it changes. A client that holds 60 scopes from before can still be
renamed by a file that lists them all.

The format has none of these limits, and the seed command reads it on the host:
`db:seed-oauth-clients` takes a file past them, as before.

## Applying an import

`POST /admin/v1-rc.0/realms/{realmId}/imports/apply` applies the plan a dry
run answered (`realms.imports.apply`). Its body is the dry run's with
`mode: "apply"` and the plan's `digest` as `planDigest`, and `If-Match` names
the same digest, quoted.

- **The plan is made again**, in the transaction that applies it. When it is
  not the plan the request names, because the realm or the file changed
  since the dry run, the answer is 409 `plan_changed` and nothing is
  applied: plan the import again. An `If-Match` naming another digest than
  the body is 412.
- **Each change is authorized** with the permissions and scopes the plan
  lists for it, and the request needs them all, with the dry run's
  (`realms.import.plan`, `realms.read`, `clients.read`,
  `resourceServers.read`, `scopes.read`, `roles.read`, `groups.read`,
  `mappers.read`, `upstreamProviders.read`,
  `upstreamProviders.mappers.read`): a caller lacking one is refused (403) for the whole
  import. A plan of neutral client fields
  alone, such as `name`, is a write (`qauth:admin:write`) with no approval;
  a plan that changes nothing is a read.
- **A plan with a security change** needs `qauth:admin:security` and an
  approval: file it on `POST /admin/v1-rc.0/realms/{realmId}/approvals` with
  the operation `realms.imports.apply` and the same body, then send the
  apply with `qauth-approval: <id>`. The approval binds to the body, so to
  the digest. Its effects are those of the plan's changes and `import`, and
  while the realm's mandatory two-admin set
  (`admin.twoAdminMandatoryOperations`) is not empty a second admin must
  approve. The approver is shown every line of the plan; a plan that does
  not fit the approval page whole (more than 50 lines, or a value longer
  than 1000 characters) is refused (422), and is applied in smaller files.
- **The clients it leaves** are checked as `clients.create` and
  `clients.update` check theirs; a refusal (422) points at the file's
  client and member, and at the item of a list where the file has it. A member no admin operation writes yet (`audience`,
  `id_jag_targets`, `webauthn_allowed_origins`, `hosted_flows`,
  `registration_challenge`, `management_api_access`) is not changed through
  the admin API either:
  a change of one, or a created client that sets one, is refused (422).
  The seed manifest sets them on the host.
- **The identity providers it leaves** are checked as
  `upstreamProviders.create` and `.update` check theirs: an address the server
  may not call, such as a private one, is refused (422) at its member.
- **One transaction**: the policies first, as one change conditional on the
  plan's base `policies_version`, then the clients, then the resources, then
  the scope catalog, then the roles, then those the clients hold as themselves, then the groups, then the mappers, then the identity providers, each in the plan's
  order. Each resource, scope, role or group the plan changes or deletes is
  locked and must still hold what the plan replaces, or the answer is 409
  `plan_changed`; a mapper is changed or removed only at the version the
  transaction read, and its mappers are removed before any is changed or
  added, so a file that replaces one of a client's 50 mappers applies; so is a resource a developer registered meanwhile. An identity provider must still hold what the plan replaces too, and have no account linked since when the plan changes what it trusts. A failure anywhere rolls back every change.
- **A created client** belongs to no developer, is provisioned by the
  operator and is enabled, or suspended where the file says `suspended`. Its
  `client_id` may not be a resource indicator the realm or the file registers, a
  name in `urn:qauth:` or the id of an account of the realm (422). One whose `token_endpoint_auth_method` is
  `client_secret_basic` or `client_secret_post` gets a new secret, answered
  once in `createdClientSecrets` (`id`, `client_id`, `clientSecret`); only
  its Argon2id hash is stored, and no log line, event or audit row holds it.
  A realm file never sets a secret.
- **A registered resource** belongs to no developer, and has the entry's
  `name` and `status`: none and `approved` when the entry leaves them out,
  and a change sets them as it sets the rest.
- **Recorded**: one audit row holds the digest, the realm's id, the source
  (for a promotion, the sandbox's id and the selected paths) and how many
  values were withheld, the prune flag, every change with its values masked as the plan
  masks them, and the `client_id` of each client given a secret. Each client created, changed or deleted also
  records the event its admin operation records, and each account a deleted
  identity provider unlinks records `user.upstream_unlinked`; a role, group,
  mapper or identity provider change, and a role given to a client or taken
  from it, is recorded by that audit row alone.

The same file applied again plans nothing, and its apply changes nothing.

## Promoting a sandbox

A live realm's [paired sandbox](/operate/sandbox-realm/) is where its
configuration is tried. A **promotion** moves it to the live realm: both
import routes take `source` in place of `file`, such as
`{ "mode": "dry-run", "source": { "type": "sandbox", "realmId": "<the sandbox's id>", "select": [] } }`,
and plan the sandbox's own realm file, as `realms.export` answers it,
against the live realm (ADR-019 Decision 11, ADR-020 §4). A body names
`file` or `source`, never both (400).

- **The paired sandbox only**: `source.realmId` must be the sandbox of the
  realm in the path (422 at `/source/realmId` otherwise), and the caller
  needs `realms.export` on it (403). A realm-local admin acts on its own
  realm alone, so a promotion takes an operator-realm admin.
- **Environment-bound values are withheld** unless `source.select` names
  them: each section declares its own. They are the policy fields marked
  environment-bound (`posture.maxEnvironmentLaxity`, every `mail` field,
  `registration.cimd.trustedDomains`, `admin.workloadIssuers`), a client's
  `environment` and `backchannel_logout_uri`, a client created or deleted
  whole that is environment-bound, a resource registered or removed whose
  indicator uses `http` or a loopback host, each redirect URI or post-logout
  redirect URI that uses `http` or a loopback host, weighed one by one, an
  identity provider created or deleted whole, and the `issuer`, `client_id` and
  `endpoints` of one both realms hold. A
  withheld value is planned as unchanged, never as a delete, even with
  `prune: true`. The plan lists each in `withheld`, as a path and a reason:
  `/policies/<field path>`, `/clients/<client_id>`, `/resources/<resource>`,
  `/clients/<client_id>/<member>`, `/clients/<client_id>/<member>/<uri>`,
  `/identityProviders/<alias>` or `/identityProviders/<alias>/<member>`, each segment escaped as a JSON
  Pointer token.
- **Selecting** a path from `withheld` puts its change in the plan, marked
  `selected`. A dry run refuses a path that is not in `withheld` (422 at
  `/source/select/<index>`); an apply answers 409 `plan_changed` for it, as
  the sandbox or the realm moved since the dry run that offered it.
- **No secret is copied**: none is read from the sandbox. `secretsToSet`
  names the live realm's own missing secrets, and the client secret a promoted
  identity provider needs.
- **Applied as any import**, with the same `source` and the plan's digest:
  the plan is made again from the sandbox as it stands, each change
  authorized as its single operation, a security change approved against
  the digest. A refusal of the sandbox's file points under `/source`, a
  client named by its `client_id` and a resource by its indicator; an index
  within a client's list counts in the list as the plan would write it.

## How the format grows

The format grows within version 1 by these rules:

- A later minor release may add an optional section, such as agent types or
  brand. The
  area that builds the feature adds its section.
- A section is added with its schema, its natural key and its diff rules. No
  section is added without them.
- A server that reads a file with a section it does not know refuses the file
  and names the section. It never skips it.
- A field is added to a section only as an optional field with a default.
- Before QAuth 1.0.0, a breaking change raises the release-candidate number:
  `urn:qauth:realm-file:v1-rc.1`. From 1.0.0 the format is
  `urn:qauth:realm-file:v1`, and a breaking change needs
  `urn:qauth:realm-file:v2`.
- Arrays that are sets are written in a canonical order, so files compare
  cleanly.

A file QAuth writes is in canonical order: `format` and `realm` first, then
the sections in the order above. Each list of entries is sorted by its natural
key, and each set is sorted with each value once: a client's grant types,
scopes, audience and redirect URIs, a resource's scopes, a mapper's tokens, an
identity provider's scopes and algorithms, and each policy field
that [Realm policies](/reference/realm-policies/) marks "fewer entries" or "more
entries". A scope's texts are sorted by locale, and an agent type's registered
rights by adapter, those named with digits alone first, by number. Strings sort by UTF-16 code
unit, as [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) sorts object
members. A key set keeps its keys in the order written, and each key's
members are sorted. A mapper's claim path keeps its order, which names the
claim, and so do the items of a constant's list; the members of a
constant's object are sorted. An identity provider's mappers keep their order,
which is the order they apply in. A file a person writes may be in any
order.
