---
title: Token mappers
description: How a realm turns an account's data into the claims of its tokens, the five mapper types, the claims no mapper writes, and when a mapper applies.
sidebar:
  order: 8
lastVerified: '2026-12-20'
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

| Type        | What it adds                                                                                                                   |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------ |
| `attribute` | The account's value of a field of the realm's [user profile schema](/reference/realm-policies/#userprofile), as a claim.       |
| `role`      | The names of the account's realm roles, or of its roles of one client (`client`), held directly or through a group, as a list. |
| `group`     | The names of the account's groups, as a list.                                                                                  |
| `constant`  | One JSON value: a string, a number, a boolean, a list or an object. `null` is not a value.                                     |
| `audience`  | A resource the realm registered and approved, added to the access token's `aud`.                                               |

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
mapper may not copy `email` either.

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
response. The client credentials grant, the workload token exchange (the admin API's CI tokens)
and the developer portal's sign-in token (`/auth/login`) apply none, and userinfo adds none to
that sign-in token either. A user's token for one of QAuth's own APIs, the admin API's included,
gets the mappers' claims but never an added audience.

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
still names every place the token may be used.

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
an account's attribute.
