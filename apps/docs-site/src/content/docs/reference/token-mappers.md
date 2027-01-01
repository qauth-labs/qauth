---
title: Token mappers
description: How a realm turns an account's data into the claims of its tokens, the five mapper types, the claims no mapper writes, when a mapper applies, and how an upstream provider's claims become an account's attributes.
sidebar:
  order: 8
lastVerified: '2026-12-23'
---

A realm turns an account's data into the claims of its tokens with **token mappers**
([ADR-020](/reference/records/adr/020-ui-surfaces-and-acceptance-criteria/) §2 E). A mapper is a
document, never code: there are no script mappers, because a script would run an administrator's
code in the process that signs tokens. Custom logic is written as a plugin instead.

An admin adds, changes and removes mappers through the admin API and the admin console, carries
them in the realm file's `mappers` section, and dry-runs one for an account before it is saved
([Managing mappers](#managing-mappers)).

## Where a mapper is attached

A mapper is attached to one client or to one scope of the realm's
[scope catalog](/reference/admin-api/), never both:

- A **client's** mapper applies to every token the client is issued that names an account.
- A **scope's** mapper applies only to a token that scope was granted to, whichever client asked
  for it.

A client or a scope holds at most 50 mappers, each with a name unique among them. Deleting the
client or the scope deletes its mappers.

## The five types

| Type        | What it adds                                                                                                                                                                                           |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `attribute` | The account's value of a field of the realm's [user profile schema](/reference/realm-policies/#userprofile), as a claim.                                                                               |
| `role`      | The names of the account's realm roles, or of its roles of one client (`client`), held directly or through a group, as a list. For a `client_credentials` token, the roles the client holds as itself. |
| `group`     | The names of the account's groups, as a list.                                                                                                                                                          |
| `constant`  | One JSON value: a string, a number, a boolean, a list or an object. `null` is not a value.                                                                                                             |
| `audience`  | A resource the realm registered and approved, added to the access token's `aud`.                                                                                                                       |

Every type but `audience` names where it writes:

- `claim`: the claim path, a list of one to four member names. `["roles"]` writes the claim
  `roles`; `["resource_access", "orders-app", "roles"]` writes the member `roles` of the member
  `orders-app` of the claim `resource_access`. A name may hold a dot, as
  `["https://example.com/roles"]` does.
- `tokens`: the tokens it writes to, one or more of `access_token`, `id_token` and `userinfo` (the
  userinfo response).

An `attribute` mapper may change the value with one `transform`: `trim`, `lowercase`, `uppercase`
or `first` (the first item of a list). A role or group list is written in name order, each name
once.

```json
{ "type": "role", "claim": ["roles"], "tokens": ["access_token", "id_token"] }
{ "type": "attribute", "claim": ["department"], "tokens": ["id_token", "userinfo"], "attribute": "department", "transform": "trim" }
{ "type": "constant", "claim": ["tier"], "tokens": ["access_token"], "value": "gold" }
{ "type": "audience", "resource": "https://api.example.com/orders" }
```

## The claims no mapper writes

A mapper never writes a claim the server sets itself: `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`,
`jti`, `typ`, `token_use`, `sid`, `tree_id`, `act`, `may_act`, `cnf`, `client_id`, `client_name`,
`azp`, `scope`, `scp`, `authorization_details`, `amr`, `acr`, `auth_time`, `nonce`, `at_hash`,
`c_hash`, `s_hash`, `email`, `email_verified`, `name`, `phone_number_verified`, `events`,
`_claim_names`, `_claim_sources` and `qauth_upstream`, nor any name of QAuth's own namespace (one that starts with `qauth` or `urn:qauth:`). The names are
compared without case, `_` or `-`, so `Email` and `auth-time` are refused too. An `attribute`
mapper may not copy `email` either. The profile field `name` needs no mapper: the server releases it
as the [`name` claim](/integrate/oauth-flow/#the-name-claim) under the `profile` scope.

The rule holds twice: a mapper that breaks it is refused when it is saved, and a stored one is
checked again each time it applies, so one saved before the list grew adds nothing.

An `attribute` mapper reads the value of the field's editor only. A field the person edits gives a
claim the person typed, never verified: map one only into a claim no resource reads as a grant. A
value the person wrote before an admin took the field over is not read.

An `audience` mapper adds only a resource the realm registered and approved, and never a QAuth
API's audience. A resource the realm removes, or no longer approves, stops being added.

## When a mapper applies

The authorization code, device code, refresh, token exchange and JWT bearer grants apply the
mappers once their own claims are decided, and the userinfo endpoint applies them to every
response. The client credentials grant applies the role mappers alone, for the roles the client
holds as itself ([Service account roles](/operate/clients/#service-account-roles), #1511): the other
types describe a person's account or the tokens of the people who sign in. The workload token
exchange (the admin API's CI tokens) and an admin service account's tokens apply none, and userinfo
adds none for the developer portal's token. A user's token for
one of QAuth's own APIs, the admin API's included, gets the mappers' claims but never an added
audience.

- The mappers are read again each time, so a changed role, group or attribute reaches the next
  token, and the userinfo response at once.
- A mapper only adds. A claim the server set, or an earlier mapper set, is kept: the client's
  mappers apply first, then the scopes', each in the order it was created. Two lists at one path
  are joined.
- A mapper that fails its check when it applies adds nothing and is logged; the token is still
  issued.
- An account with no value for a mapper (no such attribute, no role, no group) gets no claim.

An audience mapper adds its resource to the access token of the authorization code, device code
and refresh grants, after the token's own audience, only when the request (or, for a refresh,
the grant it continues) named no resource. A token whose request named a resource with the RFC
8707 `resource` parameter is for that resource alone, as the user consented. The mapper adds
nothing either when the resource is open only to other clients, when the resource or the token
is signed with another algorithm than the realm's own, when the resource defines one of the
token's scopes (that scope was granted to the client, never to the resource), or when the token
is for one of QAuth's own APIs. The token exchange keeps the audience it narrowed to, and the JWT
bearer grant the assertion's one resource. The consent step lists the resources the mappers of
the client and of the scopes asked for add, beside the client's own audience, so the screen
still names every place the token may be used. Where the approval starts an
[Authority Tree](/operate/clients/#agent-clients-and-the-authority-tree) for an agent without an
audience of its own, it names the agent beside them.

No mapper output is used to find or match an account: every claim QAuth reads back from a token
to find an account, a session or a client is one no mapper writes.

## Managing mappers

The admin API lists, reads, adds, changes and removes a realm's mappers (#704,
[Admin API](/reference/admin-api/#token-mappers)): `mappers.list` names the client by its
`client_id` or the scope by its value, and every other operation names a mapper by its id. A mapper
decides what every matching token asserts, so adding, changing and removing one are security
operations with the effect `token-content`: `mappers.create`, `mappers.update` and
`mappers.delete` need `qauth:admin:security`, the permission `mappers.security` and an approval,
and `qauth:admin:write` reaches none of them, whatever role holds it. The approver is shown what
the mapper is attached to, its name and every member of its document in full; a change with a
value too long to show whole is refused before an approval is filed.

The server checks every mapper itself, whoever calls it: a mapper that writes a
[reserved claim](#the-claims-no-mapper-writes) is refused before an approval is filed for it (400),
and an audience mapper for a resource the realm has not registered and approved is refused at the
write (422). What a mapper is attached to never changes: another client or scope takes another
mapper. A mapper, a client, a scope or an account of another realm is not found (404).

`mappers.dryRun` runs one mapper's document for an account of the realm through the claim step
itself, as a token issued now would, and answers the claims it adds to the access token, the ID
token and the userinfo response, and the resource an audience mapper names when the realm
registered and approved it. It answers claims only: it issues, signs and writes nothing. A real
token gets what the dry run shows only where the server and the mappers that apply before it set
nothing, and an access token gets the resource only where it fits the token's client, algorithm
and scopes ([When a mapper applies](#when-a-mapper-applies)): the dry run names no client.

The admin console shows a client's mappers and a scope's mappers on a Mappers tab of their pages,
with an editor that refuses a reserved claim before it calls the API, showing the list, and a
dry run for an account. The realm file holds a realm's mappers in its `mappers` section
([Realm file](/reference/realm-file/#mappers)).

## Identity-provider mappers

The same language runs in the other direction for the identity-provider mappers (#713): an
upstream provider's claim, read at a claim path and changed by the same transforms, written as
an attribute of the account that signs in through it.

```json
{ "claim": ["org", "unit"], "attribute": "department", "transform": "trim" }
```

A mapper belongs to one upstream provider of the realm: a generic OpenID Connect provider or an
installed AuthMethod plugin. A provider holds at most 50, each with a name unique among them, and
removing the provider removes them.

**The default mappers.** Every provider starts with one for each standard OpenID Connect claim
below. A default one applies while the realm's
[user profile schema](/reference/realm-policies/#userprofile) holds its attribute as a field, and
until a mapper of the provider names the same attribute, which then takes its place.

| Claim         | Attribute    | Transform |
| ------------- | ------------ | --------- |
| `name`        | `name`       | `trim`    |
| `given_name`  | `givenName`  | `trim`    |
| `family_name` | `familyName` | `trim`    |
| `picture`     | `picture`    | none      |
| `locale`      | `locale`     | none      |

**What a mapper may write.** Only a field of the realm's user profile schema, and only a value the
field's type and validators take. Never `sub`, `email` or another name of
[the claims no mapper writes](#the-claims-no-mapper-writes) except `name`; never a role or a
group, which come only from QAuth's own records; never a name that says `verified`. The names are
compared without case, `_` or `-`. The address keeps its own rule: it is stored when the account
is created, and is verified only when the provider vouches for it and its verified switch is on.

**When it is written.** At every sign-in through the provider: with the account when the sign-in
creates it; once the identity is linked when it joins an existing account; and for an account that
already holds the identity once the sign-in accepted the provider's answer, also when the account is
then asked for a further factor, such as a passkey. A claim the provider did not send, or a value
the field refuses, writes nothing, so the attribute keeps the value of an earlier sign-in. A mapper
never decides whether a person signs in: one that cannot be read or written is logged, and the
sign-in goes on.

**How it is stored.** Under the provider's type as its source (`oidc_google`), never verified. A
value of one source never replaces another's, so a mapper changes neither what the person or an
admin entered nor what another provider sent. Under its own source it takes the place of an
attribute of the same name that the provider's sign-in method stored, and is not verified even where
that one was. An admin sees it with its source among the account's attributes. The account filter of
the admin API (`users.list` with `attribute`) matches a value of any source, a mapped one included:
read the source before you give a role by it. The token mappers and the profile pages read the value
of the field's editor only, so a mapped value reaches no token.

No mapper finds or matches an account: the account is found by the provider and its subject before
a mapper runs.

The admin API manages the mappers of a provider
([Admin API](/reference/admin-api/#identity-provider-mappers)): each change is a security operation
with an approval. The admin console has them on the Mappers tab of a provider, and the
[realm file](/reference/realm-file/) on its `identityProviders` entry.
