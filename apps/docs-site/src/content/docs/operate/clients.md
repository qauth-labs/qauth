---
title: Clients
description: How an admin lists, registers, changes, suspends and deletes any client of a realm through the admin API, and which changes need an approval.
sidebar:
  order: 15
lastVerified: '2027-01-01'
---

The admin API manages every client of a realm, whoever owns it: a
developer's, one the operator provisioned, one that registered itself. The
developer API still lists and changes a developer's own clients only. Every
route below is experimental and lives on the admin listener
([Service roles](/operate/service-roles/)).

| Route                                                                                  | Operation                            | Needs                              |
| -------------------------------------------------------------------------------------- | ------------------------------------ | ---------------------------------- |
| `GET /admin/v1-rc.0/realms/<realm id>/clients`                                         | `clients.list`                       | `clients.read`                     |
| `GET /admin/v1-rc.0/realms/<realm id>/clients/<id>`                                    | `clients.get`                        | `clients.read`                     |
| `POST /admin/v1-rc.0/realms/<realm id>/clients`                                        | `clients.create`                     | `clients.security` and an approval |
| `PATCH /admin/v1-rc.0/realms/<realm id>/clients/<id>`                                  | `clients.update`                     | by field, as the table below says  |
| `POST /admin/v1-rc.0/realms/<realm id>/clients/<id>/preview`                           | `clients.preview`                    | `clients.read`                     |
| `DELETE /admin/v1-rc.0/realms/<realm id>/clients/<id>`                                 | `clients.delete`                     | `clients.security` and an approval |
| `POST /admin/v1-rc.0/realms/<realm id>/clients/<id>/disable`                           | `clients.disable`                    | `clients.write`, or as below       |
| `POST /admin/v1-rc.0/realms/<realm id>/clients/<id>/enable`                            | `clients.enable`                     | `clients.security` and an approval |
| `GET /admin/v1-rc.0/realms/<realm id>/clients/<id>/secrets`                            | `clients.secrets.list`               | `clients.read`                     |
| `POST /admin/v1-rc.0/realms/<realm id>/clients/<id>/secrets`                           | `clients.secrets.create`             | `clients.security` and an approval |
| `DELETE /admin/v1-rc.0/realms/<realm id>/clients/<id>/secrets/<secret id>`             | `clients.secrets.delete`             | `clients.write`, or as below       |
| `GET /admin/v1-rc.0/realms/<realm id>/clients/<id>/refresh-families`                   | `clients.refreshFamilies.list`       | `clients.read`                     |
| `DELETE /admin/v1-rc.0/realms/<realm id>/clients/<id>/refresh-families/<family id>`    | `clients.refreshFamilies.delete`     | `clients.write`                    |
| `GET /admin/v1-rc.0/realms/<realm id>/clients/<id>/sessions`                           | `clients.sessions.list`              | `clients.read`                     |
| `DELETE /admin/v1-rc.0/realms/<realm id>/clients/<id>/sessions/<session id>`           | `clients.sessions.delete`            | `clients.write`                    |
| `POST /admin/v1-rc.0/realms/<realm id>/clients/<id>/sessions/revoke-all`               | `clients.sessions.revokeAll`         | `clients.security` and an approval |
| `GET /admin/v1-rc.0/realms/<realm id>/clients/<id>/logo`                               | `clients.logo.get`                   | `clients.read`                     |
| `PUT /admin/v1-rc.0/realms/<realm id>/clients/<id>/logo`                               | `clients.logo.put`                   | `clients.write`                    |
| `DELETE /admin/v1-rc.0/realms/<realm id>/clients/<id>/logo`                            | `clients.logo.delete`                | `clients.write`                    |
| `GET /admin/v1-rc.0/realms/<realm id>/clients/<id>/service-account-roles`              | `clients.serviceAccountRoles.list`   | `roles.read`                       |
| `PUT /admin/v1-rc.0/realms/<realm id>/clients/<id>/service-account-roles/<role id>`    | `clients.serviceAccountRoles.assign` | `roles.security` and an approval   |
| `DELETE /admin/v1-rc.0/realms/<realm id>/clients/<id>/service-account-roles/<role id>` | `clients.serviceAccountRoles.remove` | `roles.security` and an approval   |

`<id>` is the client's `id`, a UUID, not its `client_id`. A client of another
realm answers `404`, as one that does not exist. No answer carries the
client's secret or its hash, and a key set shows its public members only: a
change or registration that sends a private member of a key (`d`, `p`, `k`
and the rest) answers `400`.

## Read the clients

`clients.list` answers every client of the realm, newest first, one page at a
time (`limit`, `cursor`). `q` keeps the clients whose `client_id` or name
holds the text, case ignored, and `agentType=true` the agent types, `agentType=false` every other
client. `clients.get` answers one client with its
`ETag`, which a change, a suspension, a deletion and lifting a suspension
name in `If-Match`.

### Agent clients and the Authority Tree

The Authority Tree
([ADR-014](/reference/records/adr/014-agent-authority-tree/)) asks more of agent
clients, and most of an **agent type**: one whose `maxAgentMode` is set, which
only an operator or an admin can do. It is being built. `AUTHORITY_TREE_ENABLED`,
off by default, turns on what is there: how an agent type proves itself, which
grants it may use, the key its tokens are bound to, what it may ask a person for, what names the approval an
agent's tokens come from, and which scopes an agent may delegate. This command says which clients of a realm the
switch would stop, while it is still off:

```bash
qauth realm check-authority-tree --realm <realm id>
```

It reads `clients.list` and changes nothing
([how the CLI connects](/operate/realm-file/#connect-it)). It names by `client_id`:

- the **agent types**;
- the **agent clients without a mode**, those that registered themselves among
  them;
- under each client, on a line marked `!`, what turning the switch on would stop.
  A client without a mode can have only the last of these lines:

| Line                      | What it means                                                                                                           | What to do                                                                                                                                                                                                                                                |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `agent-type-auth-method`  | The agent type authenticates with a secret, or as a public client.                                                      | Set `tokenEndpointAuthMethod` to `private_key_jwt`.                                                                                                                                                                                                       |
| `agent-type-key-set`      | The agent type has no key set its assertions could be checked with.                                                     | Set `jwks` or `jwksUri`.                                                                                                                                                                                                                                  |
| `agent-type-grants`       | The agent type holds a grant no tree uses, such as `client_credentials`.                                                | Remove every grant but `authorization_code`, `refresh_token` and token exchange.                                                                                                                                                                          |
| `agent-type-dpop`         | The agent type is registered as a client that may send no DPoP proof, and each of its token requests will need one.     | Have its program send a proof, then set `dpopBoundAccessTokens` to `true`. If it calls a resource that takes only `Bearer`, wait with both until you turn the switch on ([why](/operate/upgrades/#turning-the-authority-tree-on-stops-some-agent-types)). |
| `exchange-without-scopes` | The client may exchange tokens and is registered for no scope, so its exchange of a token with scopes would be refused. | If you know the client, add the scopes it delegates to its `scopes`. Nothing, if registered resources open to it define all of them.                                                                                                                      |

With `--exit-code` it exits 4 while a client has a line marked `!`.

While registration is open, anyone can register a client with an
`exchange-without-scopes` line. Give no scope to one you do not know: its
exchanges are then refused, as they should be.

The report does not see an agent that is registered for some scopes and
exchanges tokens with others: before you turn the switch on, compare each
agent's `scopes` with what it delegates.

While the switch is off and there is such a client, each boot of a server that
serves the token endpoint logs one warning with the number of them. While it is
on:

- each such boot names the agent types that have one of the first four lines,
  by realm and `client_id`: the server refuses what breaks the rule;
- `clients.create`, `clients.update` and applying a realm-file import answer
  `422` for a client that would have one of these four, and name the member. The
  dry run of an import does not make these checks. The developer API answers a
  developer's change of their own agent type `400 invalid_client_metadata` for one
  of the first three: a developer cannot set `dpopBoundAccessTokens`. The
  seed command refuses the entry, writes the rest and exits 1, when
  `AUTHORITY_TREE_ENABLED` is set in its own environment as in the server's;
- a new agent type that does not name `dpopBoundAccessTokens`, or
  `dpop_bound_access_tokens` in a file, is stored with `true`. So is a client that
  a change makes an agent type, and one stored with `false` at the next change of
  its authentication method, keys, grants or agent fields;
- an agent with the line `exchange-without-scopes` is stored, and no boot names
  it: only its exchanges of a token with scopes are refused.

**Leave the switch off until a release says that the tree is built.** Turned on
now, it names each tree and nothing can end one by that name yet, and a later
release's rules would stop a client without the count that a boot gives while
the switch is off.

Turned on, it does this so far:

- An agent type proves itself by a strict client assertion alone, and uses only
  the grants of a tree
  ([what it has to send](/integrate/agent-authorization/#an-agent-type-while-the-authority-tree-is-on)).
- Each token request of an agent type carries a DPoP proof with a nonce, and every
  token it gets is bound to that key, so a copied token is of no use alone where
  the proof is checked. A resource server that refuses a bound token no longer takes the agent's: turn its
  DPoP check on, or list the resource in `AGENT_BEARER_LEAF_RESOURCES`. An agent
  type that exchanges its own token, under the same key, for one for such a
  resource alone then gets it as `Bearer`, and **a copy of that one works until it
  expires**
  ([the two rules](/integrate/agent-authorization/#the-key-an-agent-types-tokens-are-bound-to)).
  What it gets for a code or a refresh stays bound, for a listed resource too.
- Each time a person approves an agent on the consent screen, a tree starts. The
  access token carries its `tree_id`, and so does every token a refresh or an
  exchange makes of it, also when the client stops saying that it is an agent
  right after the approval. A device's approval starts none
  ([what an integrator sees](/integrate/agent-authorization/#the-tree_id-claim)).
- The account API, the developer API and the admin API refuse a token that carries
  `tree_id`, whatever scopes it holds.
- A person creates and changes agents of their own through the account API's
  [`/account/v1-rc.1/agents`](/integrate/api-reference/#get-accountv1-rc1agents).
  No tree names one yet. While a person owns an agent, neither they nor an admin can
  delete the account, also after the switch is off again.
- The consent screen of an agent shows all that its tree may do: the agents it may
  start, how deep, every right and when it ends. A request whose tree it cannot show
  whole is refused before anyone signs in, and when you change what the tree may do
  while a person reads, they are asked again
  ([what the person sees](/integrate/agent-authorization/#what-the-person-sees-of-your-agent)).
- An agent type may say in its authorization request what it asks to do and where.
  The person sees all of it on the consent screen, apart from what the agent says
  of itself, and the agent's tokens carry it
  ([what it may send](/integrate/agent-authorization/#say-what-the-agent-is-going-to-do)).
  The server logs the agent's `purpose` and `task` with each such request. It may
  ask only for what you registered its type for, and **without
  `registered_rights` for nothing at all**
  ([what an agent type may hold](#what-an-agent-type-may-ever-hold)).
- The account's owner gets a mail about each such approval, unless the realm
  switched it off, and their security log marks it
  ([the notice](/operate/security-notices/#a-new-agent-grant)).
- A refresh of such a grant issues no audience that the approval did not. One
  you add to the client's `audience`, or with a token mapper, waits for the next
  approval, and one you remove is gone at the next refresh, unless the client
  named it itself with `resource`. When none is left,
  the refresh is refused with `invalid_grant`, and the same refresh token works
  again once the client has one back. That happens too to a client that had no
  `audience` when it was approved, whose tokens name the client itself, once you
  give it one.
- A token exchange gives an agent only scopes it is registered for
  ([Agent Authorization](/integrate/agent-authorization/#ask-for-less-than-the-subject-token-holds)).
- An agent type with a `spawn_allowlist` gets itself and the agent types of that
  list in the `aud` of the token a person's approval gives it, and of each refresh:
  no agent that the `aud` leaves out may exchange the token
  ([which agents it may start](#which-agents-an-agent-type-may-start)).
- An agent type starts an agent of its list under a DPoP key of that one's own, by
  signing a statement that names it. Without one, a token that is bound to a key
  never goes to another
  ([how an agent does it](/integrate/agent-authorization/#start-another-agent)).
- A tree goes at most four agents deep, and has at most
  [`AGENT_TREE_MAX_LIVE_NODES`](/operate/configuration/) live nodes, 200 by default.
  A node is an agent under a key of its own, or one token that was asked for with no
  key. **An agent without a mode that sends no DPoP proof uses one place for each
  exchange** until that token expires. What the tree does not take is refused with
  `invalid_request`, and the event has the reason `spawn_too_deep` or
  `spawn_too_many_nodes`.
- Every access token of a tree lives at most 300 seconds, or 900 for a `development`
  client, whatever longer lifetime the realm or the client has. So an agent refreshes
  more often, and one whose approval was not remembered works for that long alone. A
  resource you list in
  [`AGENT_RESOURCE_REVOCATION_WINDOWS`](/operate/configuration/) gets tokens that live
  shorter still ([how long a revocation takes](/operate/token-checks/#the-window-of-an-agents-token)).
- A DPoP key belongs to one client in a tree, and to the children of one agent. An
  exchange under a key that another client of the tree proved is refused.
- Each token of a tree, and each ID-JAG made from one, gets a row in the table
  `agent_token_ledger`: what it is for, the token it was made from, and the DPoP
  key its request proved. The row holds no token and no secret, and is kept for
  `AGENT_LEDGER_RETENTION_DAYS` after the token expired. A token whose row cannot
  be written is not handed out: the agent gets `500 server_error` and can send
  the same request again.
- Introspection reads that table. A token of a tree whose row is revoked, or that
  has no row, is answered `{ "active": false }`. The answer about an active one
  says which tree and node it belongs to and which tokens it comes from
  ([what a resource server sees](/operate/token-checks/#what-the-answer-says-of-an-agents-token)).
  The keys and the scopes of those tokens are only for an agent of the same tree
  [that proves itself](/integrate/agent-authorization/#see-the-key-and-the-scopes-of-each-token-above-yours).
- A client that revokes an access token of a tree ends its node with every node below
  it, and with the root's node the whole tree and its refresh token
  ([what ends](/integrate/agent-authorization/#end-an-agent-and-everything-it-started)).
  A node ends itself or one below it
  [by its name](/integrate/agent-authorization/#end-an-agent-by-its-name), with a token and
  a key of its own. No node ends one above it or beside it.
  The rows are marked in `agent_token_ledger` with when, by whom and why, and each end
  is one row of `agent_tree_ends`, which is kept for `AGENT_LEDGER_RETENTION_DAYS`. The
  tokens then go on the denylist in Redis. Where Redis does not take them, the
  [`agent-denylist-repair` job](/operate/observability/#background-jobs) writes them
  within ten seconds of its coming back.
- A tree ends with the refresh token of the agent the person approved, whoever revokes it:
  the person, an admin, a replay, a script of yours or an `UPDATE` by hand
  ([what does](/integrate/agent-authorization/#when-the-approval-ends)). The database does
  it as the revocation commits, or the revocation fails. Its record in `agent_tree_ends`
  has `ended_by` `system`, and as `reason` the `revoked_reason` of the refresh token, or
  `unknown` where it has none. Who withdraws a consent for the person is named there: an
  admin (`admin:<id>`), or an agent (`client:<client_id>`). Only the client's own revocation
  and a consent the person withdraws write the denylist themselves. For every other end the
  job does it, so a check that asks Redis alone may take a token for up to ten seconds more.
- Deleting or suspending a client ends its nodes, and a lower agent mode those above it
  ([what ends](#what-ends-the-nodes-of-a-client)).
- Each end is told of once, whatever caused it: as the event
  [`agent.tree_revoked`](/reference/events/#agenttree_revoked-v1-rc0) for a tree and
  [`agent.node_revoked`](/reference/events/#agentnode_revoked-v1-rc0) for a node, within about
  two seconds. A resource server that
  [receives shared signals](/operate/token-checks/#signals-shorten-the-window) then stops
  taking the tokens before they expire. `announced_at` in `agent_tree_ends` says when.
- Grants from before the switch, and those of a client that says it is an agent
  only since the approval, stay as they are: no `tree_id`, and an audience that
  follows the client's. An agent approved in the five minutes before the switch,
  whose code is redeemed after it, does get a tree: one with no rights and no agent
  to start, since the screen showed none. Nobody is mailed about it.

Turned off again, a tree ends when its agent next refreshes, with
`invalid_grant`, and it stays ended when you turn the switch on again: the
person approves the agent anew. A tree whose agent refreshed nothing in the
meantime goes on once the switch is on again, and its access tokens work until
they expire. So the switch does not end an agent's access at once:
[suspending the client](#suspend-enable-and-delete) does.

**Change the switch on every node at once, once all of them run this release.** A
node that has it off ends the trees it is asked to refresh, also while another
has it on. A node of an earlier release that refreshes the grant of a tree ends the
tree: the access token it gives has no `tree_id` and works until it expires, the
refresh token it gives is refused with `invalid_grant`, and the person approves the
agent anew. And a tree that started on a release that did not write
`agent_token_ledger` yet is not in it: its access tokens are inactive at
introspection, its next refresh is refused with `invalid_grant`, and the person
approves the agent anew.

#### Which agents an agent type may start

An agent starts another one by having it exchange its token, and a token exchange
takes a token only from a client the token's `aud` names. `spawn_allowlist` is
where you say which agent types those may be. It is asked again at each start: the
agent that starts another signs for it, and the server takes that only for a type on
the list ([how](/integrate/agent-authorization/#start-another-agent)).
You set it as `spawnAllowlist` of `clients.create` and `clients.update`, on the client's
**Agent** tab in the admin console, which offers the realm's agent types by name, or as a member
of a client in the [realm file](/reference/realm-file/#clients), which an import and the
[seed command](/operate/docker/#first-party-clients-adr-017) write. Every change needs
`clients.security` and an approval, one that takes a type off too. The approver of a
`clients.update` reads each type by its `client_id` and name, and of a `clients.create` or an
import by its `client_id`.

```json
{
  "client_id": "lead",
  "name": "Lead",
  "is_agent": true,
  "max_agent_mode": "exec",
  "spawn_allowlist": ["reviewer", "tester"]
}
```

- **Each entry is the `client_id` of an agent type** of the realm or of the same
  file, and there are at most 16. A type that may start its own type names itself.
- **The person sees them.** The consent screen names each, by its `client_id` and its
  name, and the agent gets only those it named. When you change the list while the
  screen is open, the person is asked again on a new one. One you add after the
  approval waits for the next.
- **An agent that is started gets only the types on its own list** in its token, of
  those its starter's token names. So a type that is to run two levels down goes on
  the list of each type above it: with `lead` to start `reviewer` and `reviewer` to
  start `tester`, `tester` is on both lists.
- **One you take off is not started any more**, nor is one that runs renewed: both are
  refused with `actor_unauthorized`. It leaves the `aud` at the agent's next refresh.
- **An entry that is no agent type any more gives nothing.** It stays in the list
  and is left out of each token, until it is an agent type again. A file that
  still names it is refused, and so is a `spawnAllowlist` you send with it: take it off. Any
  other change of the client goes through. Refused too is one that names a client of the file which the
  seed command skips or refuses, unless the realm holds it as an agent type.
- **Without a list nothing changes**, and the agent starts nobody that its
  `audience` does not name. It cannot exchange its own token for a narrower one
  either, unless its `audience` names it: a list does that too.

#### What an agent type may ever hold

The person approves what an agent asks to do, but the agent writes what the person
reads. `registered_rights` is your bound on it: for each credential adapter, the
`actions` an agent of this type may ever hold and, if you want, the `locations` it
may hold them at. A request for more is refused before the person sees it. It is a
member of a client in the [realm file](/reference/realm-file/#clients), `registeredRights` in the
admin API, and a group of fields for each adapter on the client's **Agent** tab, with one action
or location on each line. As with `spawn_allowlist`, every change needs `clients.security` and an
approval, whose page lists each action and location it adds or takes away.

A patch merges adapter by adapter: `null` takes an adapter away, and `"locations": null` lifts the
bound on its places. A list you name replaces the one there is.

```json
{
  "registeredRights": {
    "github": { "actions": ["contents:read"] },
    "linear": null
  }
}
```

Here is the whole of it in a realm file:

```json
{
  "client_id": "release-agent",
  "name": "Release agent",
  "is_agent": true,
  "max_agent_mode": "exec",
  "registered_rights": {
    "github": {
      "actions": ["contents:read", "pull_requests:write"],
      "locations": ["https://git.example.com/acme/widgets"]
    },
    "linear": { "actions": ["issues:read"] }
  }
}
```

- **An adapter you do not name gives nothing.** A type without the member may ask
  for no right at all. Its requests without `authorization_details` still work.
- **One adapter must hold all of an object**: every action it asks for, and every
  place. `release-agent` above may not read issues at the repository and change a
  pull request there in one object. It sends an object for each.
- **Leave `locations` out to set no bound on the places.** An empty list allows
  none.
- **Every string is compared as it is.** There is no wildcard and no prefix: to
  allow ten repositories, list ten.
- **QAuth does not check the name of an adapter**, as it does not know which ones
  there are. The person reads it on the consent screen, above the rights it gives. It takes a misspelled name, and that entry lets a request through like
  any other.
- **A right you take away is gone from the next approval**, also when the person is
  reading the consent screen right then. A code or a token that has it already keeps
  it, and so does each refresh. To end that, [suspend the
  client](#suspend-enable-and-delete).
- **Every token exchange is held to it too**, by the type of the agent that gets the
  token. An agent that is started gets no right its own type may not hold, though the one
  that starts it does. And a right you take away from a type goes into no further token
  that an exchange gives an agent of it: not into a narrower one, and not at the renewal
  of a started agent
  ([what an exchange passes on](/integrate/agent-authorization/#name-what-each-new-token-may-do)).
  **The type that passes a right on is not asked.** An agent whose token has the right can
  still start one of another type with it, as long as that type is registered for it. To
  stop that, take the right from both types, or suspend the client.
- **To see what was refused**, read the event
  [`authorization.failed`](/reference/events/#authorizationfailed-v1-rc0) with the
  reason `outside_registered_rights`. It names the rights that were asked for beyond
  these. The agent is told only that it asked for too much. For a token exchange it is
  the event [`token.request_failed`](/reference/events/#tokenrequest_failed-v1-rc0), with
  the same reason and without the rights.
- **Write nothing secret in a location.** Whoever knows the client's `client_id` and
  redirect URI can send requests and learn from the answers which guess was right.

#### What ends the nodes of a client

What you take from a client, you take from its agents that run now, in the trees of other
clients too. A node ends with everything it started, and a node that is the root of a tree
ends the whole tree:

- **Deleting the client** ends every live node it has (`client_deleted`).
- **Suspending it** does the same (`client_suspended`). Enabling it again brings none back.
- **Lowering `max_agent_mode`, or clearing `is_agent`,** ends the nodes that hold an `agent:`
  scope above the mode that is left (`agent_mode_lowered`): with `exec` lowered to
  `readonly`, one that holds `agent:exec` ends and one that holds `agent:readonly` goes on.
  The root ends for what its refresh token gives too, also when its access token holds less.
  A higher mode ends nothing.
- **Deleting an account** ends every tree of that person (`account_deleted`).

The database does it in the transaction of the write, or the write fails and nothing
changes. So it holds for the admin API, a realm-file import, the seed, the developer API,
`db:suspend-oauth-client` and a statement by hand alike. The word in brackets is the
`reason` in `agent_tree_ends`, where `ended_by` is `system`. As for every end you start, the
[`agent-denylist-repair` job](/operate/observability/#background-jobs) writes the denylist,
so a check that asks Redis alone may take a token for up to ten seconds more.

Before you lower a mode, `clients.preview` says how many live nodes end, as
`endingAgentNodes`, and the plan of an import says it in a warning. The number is of the
moment you ask.

These end no node:

- a smaller `spawn_allowlist`, `registered_rights` or list of scopes. A node keeps its token,
  and its next renewal is refused, within 300 seconds;
- `enabled: false`, a developer's own switch;
- a CIMD client's document that stops declaring `is_agent`. The trees the client is the root
  of end when [their person signs out](/integrate/agent-authorization/#when-the-approval-ends).
  Its `max_agent_mode`, which you set, counts as any other's.

A token request that was under way as you took something from the client is refused
(`invalid_grant`, or `invalid_request` for an exchange) unless its token is within what is
left. Only a statement by hand leaves a gap: it takes no lock that such a request waits for,
so one under way may still get an access token, which expires within 300 seconds.

#### Who may report what an agent did

A resource server that an agent calls is to tell QAuth what the agent did there, in an
[event it signs](/reference/agent-action-event/), and QAuth will keep that for the
person the agent acts for. **No endpoint takes such an event yet**
([#1708](https://github.com/qauth-labs/qauth/issues/1708)), so what you set here does
nothing until then.

`event_audiences` is where you say which resources a client may report about. It is a
member of a client in the [realm file](/reference/realm-file/#clients), `eventAudiences` in the
admin API, and **Resources it may report on** on the client's **Access** tab. Every change needs
`clients.security` and an approval.

```json
{
  "client_id": "notes-api",
  "name": "Notes API",
  "grant_types": ["client_credentials"],
  "token_endpoint_auth_method": "private_key_jwt",
  "jwks_uri": "https://notes.example.com/.well-known/jwks.json",
  "event_audiences": ["https://notes.example.com/api"]
}
```

- **Write each resource exactly as the token's `aud` has it.** It is the name of the
  resource, and no address that the client sends from.
- **List only what this client serves.** A report is to be taken when the `aud` of the
  agent's token holds one of the entries. So a client with a resource of another server on
  its list could report on the tokens that were meant for that one.
- **Without the member a client may report nothing**, and it is refused on a public client,
  which proves nothing by its `client_id`. When you make a client public in the admin console or
  with `clients.update`, its list goes in the same change, and the review and the approval show
  it.
- **A report is its sender's word.** QAuth will check who signed it and which token it is
  about, and nothing else in it, and will decide nothing by it. It is no event of the event
  store, so no webhook, SSF stream or telemetry export sends it on.

## Change a client

A change is a JSON Merge Patch (RFC 7396) with `Content-Type:
application/merge-patch+json` and the client's `ETag` in `If-Match`. `null`
gives a field its default; `name`, `tokenEndpointAuthMethod` and
`grantTypes` have none. The change is judged field by field, on the client
the patch makes:

| A change of                                                          | Needs                              |
| -------------------------------------------------------------------- | ---------------------------------- |
| the name, the description, `backchannelLogoutSessionRequired`        | `clients.write`                    |
| `idTokenSignedResponseAlg`, the algorithm of the client's ID tokens  | `clients.write`                    |
| a scope removed or added¹, a grant type or response type removed     | `clients.write`                    |
| a stricter environment, PKCE or DPoP switched on, a shorter lifetime | `clients.write`                    |
| a lower introspection budget                                         | `clients.write`                    |
| a sign-in policy of its own that asks for more                       | `clients.write`                    |
| the redirect URIs, the post-logout redirect URIs                     | `clients.security` and an approval |
| the authentication method, `jwks`, `jwksUri`                         | `clients.security` and an approval |
| first-party trust, the verified domain, the agent fields²            | `clients.security` and an approval |
| `eventAudiences`, the resources the client may report about          | `clients.security` and an approval |
| a grant or response type added, a `qauth:` scope added               | `clients.security` and an approval |
| a back-channel logout URI set, the `client_credentials` list widened | `clients.security` and an approval |
| a laxer environment, PKCE or DPoP switched off, a longer lifetime    | `clients.security` and an approval |
| an introspection budget raised, set first, or given back (`null`)    | `clients.security` and an approval |
| a sign-in policy of its own that asks for less, or given back        | `clients.security` and an approval |

¹ A scope added to a first-party client needs `clients.security` and an
approval, since no person is asked to consent to it, and so does one that
widens what the client gets with `client_credentials`.

² `isAgent`, `maxAgentMode`, [`spawnAllowlist`](#which-agents-an-agent-type-may-start) and
[`registeredRights`](#what-an-agent-type-may-ever-hold). The last two are an agent type's alone: a
patch that leaves the client none, with `isAgent: false` or `maxAgentMode: null`, takes them away
too, unless it names them and is refused (`422`).

A patch of both kinds needs both permissions, and one approval. Every patch
needs `clients.read` too: it answers the client.

A client that holds a `qauth:admin:*` scope obtains admin tokens: whoever
changes it changes who administers the realm. Every change of one, a
narrowing too, needs `clients.security`, `admins.security` and an approval, and
is refused (`403`) when another admin of the realm holds a permission the
caller does not: the realm's admins sign in through that client. The same holds
for a patch that gives a client its first `qauth:admin:*` scope, and for an
import. Where the realm makes any operation a
[two-admin one](/reference/security-operations/#two-admin-approval), a second
admin approves the change too. Suspending such a client needs `clients.security` and an approval.

A member the patch does not name is left as stored, even where the rules of
a new registration would write it otherwise. A member the patch names may
change another: removing first-party trust clears its policy and reason, and
making a client `native_backend` switches DPoP on for it unless the patch says
`dpopBoundAccessTokens: false`. With `AUTHORITY_TREE_ENABLED` on, so does making a
client an agent type, or changing the authentication method, keys, grants or agent
fields of one, for which `false` is refused. The preview and the audit row
show that change. The approval does not, and it shows `null` as `false` there: the
server binds an agent type's tokens whatever is stored.
Each such change is judged as its own. The generated
[security operations](/reference/security-operations/) page lists each
operation's effects.

`clients.preview` takes the same patch and answers what the save would
change and need, without saving it: each field before and after, which way
it moves, its class, and whether the save needs an approval. File the
approval with the client's id in `params` and the patch as the body, then
send the patch with the approval:

```http
POST /admin/v1-rc.0/realms/<realm id>/approvals
Content-Type: application/json

{ "operation": "clients.update", "params": { "clientId": "<id>" },
  "body": { "redirectUris": ["https://app.example.com/callback"] },
  "reason": "The app moved to its new host." }
```

```http
PATCH /admin/v1-rc.0/realms/<realm id>/clients/<id>
Content-Type: application/merge-patch+json
If-Match: "<etag>"
QAuth-Approval: <approval id>

{ "redirectUris": ["https://app.example.com/callback"] }
```

The approval holds only for the client as it stood when it was filed: any
change in between answers `412`.

An approver is shown every change whole: a list as each entry it removes and
adds, the rights of an agent type as each action and location, a key set as each key, any other field beside the value it replaces.
A change that needs approval and cannot be shown that way answers `422`
before it is filed: a value longer than one line of an approval shows (about
1000 characters), or more lines than the 50 an approval holds, the
client's name and owner among them. File it as smaller changes.
A `spawnAllowlist`, `registeredRights` or `eventAudiences` that the change empties is one line where
its entries do not fit, so you can always take them away at once.
A registration answers `400` for the same reason. Removing first-party trust revokes every
refresh token of the client.

### Token lifetimes

`accessTokenLifespanSeconds` and `refreshTokenLifespanSeconds` give a client
lifetimes of its own, shorter than the realm's (`422` for a longer one);
`null` takes the realm's. A move to another environment is checked against
the lifetimes of that environment's tier. The token endpoint issues the shorter of the two,
so a client never outlives a realm whose lifetimes were shortened after it.
An agent's token of an Authority Tree lives shorter than both where
[the tree allows less](/operate/token-checks/#the-window-of-an-agents-token).

### The introspection budget

`introspectionRateLimit` gives a resource server's client a budget of its own
at `POST /oauth/introspect`: 1 to 1,000,000 calls per `INTROSPECT_RATE_WINDOW`,
counted for the client whatever address it calls from. `null` takes the
deployment's `INTROSPECT_CLIENT_RATE_LIMIT` (600 by default). Lowering it is a
write; raising it, setting a first one or giving it back is a security change,
as the deployment's budget may be higher or lower than the client's. A realm
file does not carry it ([Token checks](/operate/token-checks/#the-introspection-budget)).

### A client's own sign-in policy

A client may ask more of the people who sign in to it than its realm does.
`signInPolicy` holds the settings of the realm's
[`signIn` policy](/reference/realm-policies/#signin), each `null` where the
client leaves it to the realm:

| Member                      | What it asks for                                       | Stricter when        |
| --------------------------- | ------------------------------------------------------ | -------------------- |
| `methods`                   | The only methods that sign a person in to this client  | fewer of them        |
| `mfa`                       | `off`, `optional`, `required_for_admins` or `required` | closer to `required` |
| `passkeyFirst`              | Whether a sign-in starts at a passkey                  | `true`               |
| `stepUp.freshSignInSeconds` | How long a sign-in counts as fresh, 60 to 3600 seconds | lower                |

```json
{
  "signInPolicy": { "mfa": "required", "stepUp": { "freshSignInSeconds": 60 } }
}
```

A patch changes only the members it names, and `"signInPolicy": null` gives
them all back to the realm.

- **It is never looser than the realm's.** A member that asks for less answers
  `422`, naming it (`/signInPolicy/mfa`). When the realm asks for more later,
  the client's value stays stored and the server applies the stricter of the
  two on every step of a sign-in.
- **Asking for more is a write, asking for less a security change** with an
  approval. Giving a member back to the realm asks for less.
- **A browser that is signed in already is held to it too.** A session made for
  another client goes on to this one only when it proved a method this client
  allows, and MFA where this client requires it; else the person signs in
  again. The same holds for a device code's approval, and for a registration or
  a password reset, which proves no second factor: where the client or the
  realm requires MFA, neither gives a code, and the person signs in after it. Refresh tokens the
  client holds already keep working: revoke them
  ([below](#sessions-and-refresh-families)) to have everyone sign in under the
  new policy.
- **An account with none of the client's methods cannot sign in to it**, and
  can still sign in to the realm's other clients. The same holds for an account
  that signs in only through an upstream provider, where the client requires MFA
  and does not allow passkeys: a passkey is
  [the second factor it can set up](/integrate/hosted-ui/#upstream-providers).
- **A client that may ask for an admin scope keeps `passkey`**, since admins
  sign in with nothing else: a list without it answers `422`.

The admin console has it on the client's Settings tab, and a realm file carries
it as `sign_in_policy`.

### A client's logo

`clients.logo.put` stores one picture for the client, sent as base64:
`{ "image": "<base64>" }`, with `If-Match` naming the logo it replaces: its
`ETag`, `"none"` for a first one, or `*`. It takes a PNG of at most 256 KiB
(`413` above that) and 1024 by 1024 pixels, and answers `422` at `/image` for
anything else. The server stores a PNG it re-encodes itself, with nothing but
the pixels, of at most 512 KiB.

The logo shows on the client's page in the admin console, and nowhere else: no
sign-in or consent page shows a client's logo. The realm's own host serves it
at the `path` the answer names,
`/interaction/v1-rc.0/client/<id>/logo/<sha256>`, to anyone who knows that
address. A realm file does not carry it.

### A CIMD client

A client registered from a Client ID Metadata Document takes its settings
from that document, and every resolution rewrites them. A change, a preview
and a deletion of one answer `409`, naming the document: change the
document. So does a logo or a service account role for one. A CIMD client can
still be suspended and enabled.

## Register a client

`clients.create` registers a client no developer owns, provisioned by the
operator: the server makes its `id` and `client_id`, and for
`client_secret_basic` and `client_secret_post` its secret, which the answer
carries once, as `clientSecret`. The body takes the same fields as a patch;
`name`, `tokenEndpointAuthMethod` and `grantTypes` are required. The checks
of every registration path apply, the first-party rules and the lifetimes
too.

## Rotate a secret

A client that authenticates with `client_secret_basic` or
`client_secret_post` holds one or two secrets, and either authenticates it, so
its secret changes with no downtime (#606): add a second secret, move every
deployment of the app to it, watch the old one's last use stop, then retire
the old one.

During the upgrade to the release that brings this, finish the upgrade before
you move a deployment to a second secret. A node of the previous release
accepts only the client's first secret, and the last use this table records
does not show requests that such a node authenticated. A deployment already
moved goes back to the first secret, which every node accepts.

`clients.secrets.list` answers each secret with its `id`, its label, when it
was added and when it last authenticated the client (to the minute), newest
first, never its value or its hash. `clients.secrets.create` adds one, with an
optional `label` (1 to 64 characters, no control characters; `Secret` and the
day when left out), and answers its value once, as `clientSecret`, with
`Cache-Control: no-store`. Whoever holds the value obtains the client's
tokens, so adding one is a security operation: it needs an approval and names
the client's `ETag` in `If-Match`. A third secret answers `409`, and a client
that takes no secret `400`. `clients.secrets.delete` retires one, naming the
client's `ETag` in `If-Match` too: it only takes a credential away, so it is a
write and needs no approval, unless the client holds an admin scope
(`qauth:admin:*`), when it is a security operation with the effect
`administration`, as a suspension of that client is. From then on the secret
answers `invalid_client`, as any wrong secret does. A
client's only secret is not retired (`409`): add another first.

The developer API offers the same three operations for a developer's own
clients (`/developer/v1-rc.1/clients/{clientId}/secrets`), with no approval,
and the developer portal shows them as the client's Credentials. Each change
records `client.secret_added` or `client.secret_retired`, with the secret's
`id`, in the change's own transaction.

## Service account roles

A client with the `client_credentials` grant acts as itself, with no person
behind it. `clients.serviceAccountRoles.assign` gives it a role of the realm,
a realm role or a client role, and `clients.serviceAccountRoles.remove` takes
one away. Both are security operations with the effect `token-content` that
need `roles.security` and an approval, as giving a role to an account does
([Roles and groups](/reference/admin-api/#roles-and-groups)). Each takes
`If-Match`: the version of the state it changes, or `*`.

A role reaches the client's tokens only through a
[role mapper](/reference/token-mappers/) of the client or of a scope the token
was granted:

```json
{ "type": "role", "claim": ["roles"], "tokens": ["access_token"] }
```

The next `client_credentials` token then carries
`"roles": ["invoices.export"]`. A token already issued keeps what it says until
it expires.

An assignment answers `409` for a client that could not use the role: one
without the `client_credentials` grant, a CIMD client, and the client of a
[service account](/operate/service-accounts/) of the admin API, whose rights
are its admin role's. A client holds at most 100 roles: one more answers `422`.
A client that loses the grant keeps its roles in no token, until it has the
grant again or an admin takes them away.

## Sessions and refresh families

A client's users stay signed in to it through two things: the browser
sessions that signed them in to it, and the refresh families its grants
started (a family is a grant's refresh token and every rotation of it). Ending
them is how a client's access is taken back without suspending it (#625).

`clients.refreshFamilies.list` answers the client's live families, newest
first, one page at a time (`limit`, `cursor`): each family's `familyId`, its
user, its scopes, when it was granted, when the client last refreshed it
(`lastUsedAt`, `null` before its first refresh) and when it expires.
`clients.sessions.list` answers the browser sessions that signed a user in to
the client, newest first, with when the user signed in, when
the session first served the client and when it ends. Each answer names a user
by their `id` and their profile's display name (`null` without one), never by
address, and carries no token, no hash, no address the session was used from
and no other client it served.

`clients.refreshFamilies.delete` revokes every token of one family: its next
refresh answers `invalid_grant`. `clients.sessions.delete` ends the client's
part of one session: the session no longer serves the client, the client's
codes of it not yet redeemed are spent, the client's families of that sign-in
are revoked, and a client with a `backchannel_logout_uri` is sent a logout
token (`user.client_session_ended`, reason `admin`). The user stays signed in
to every other client of the session. Both only take access away, so they are
writes and need no approval. A family or session the client no longer holds
live answers `404`. A revocation takes the refresh tokens away at once; an
access token already issued runs out within its lifetime, as after a
consent's revocation.

`clients.sessions.revokeAll` does all of it at once: it spends the client's
codes not yet redeemed, revokes every refresh token of the client and ends
its part of every session, each with its logout token, and answers how many
refresh tokens it revoked and how many sessions it ended. Every user of the
client must sign in to it again, so it is a security operation with the
effect `bulk-revocation`: it needs an approval with a fresh passkey and names
the client's `ETag` in `If-Match`. It takes the reserved entry of that name.

The developer API offers the same five operations for a developer's own
clients (`/developer/v1-rc.1/clients/{clientId}/refresh-families` and
`…/sessions`), with no approval, and names a user there only when they shared
their profile with the client (their consent holds `profile`): there the revocation of all needs the
client's `client_id` typed in its body as `confirm`, and the developer portal
shows them as the client's Sessions. Each revocation records
`client.access_revoked`, with what it revoked and how many, in its own
transaction.

## Suspend, enable and delete

`clients.disable` suspends the client: it obtains no token, and its owner
cannot lift the suspension. Every refresh token, authorization code and access
token the client was issued before the suspension is refused from then on,
also once the suspension is lifted. The suspension also revokes the client's
refresh tokens and spends its authorization codes not yet redeemed, in the
same transaction, and ends [its nodes in Authority
Trees](#what-ends-the-nodes-of-a-client), so lifting it brings none of them back: the
client's users sign in through it again ([Clients and realms](/operate/accounts/#clients-and-realms)).
`clients.enable` ends, as it lifts the suspension, whatever of the client a
suspension by hand left.
It only takes tokens away, so it needs no
approval, unless the client obtains admin tokens (above). It names the
client's `ETag` in `If-Match`, so the approval of such a suspension holds for
the client it was filed for. `clients.enable` lifts the suspension, and
switches on a client no developer owns; a developer's own switch stays
theirs. It needs an approval, as `clients.delete` does, which removes the
client with its authorization codes, refresh tokens, consents and API keys.
Its access tokens end with it, suspended before or not: QAuth refuses a token
whose client the realm no longer holds, and introspection answers it inactive.
A resource server that checks tokens by signature alone accepts one until it
expires.

A service account's client ([Service accounts](/operate/service-accounts/)) is
neither changed nor deleted on its own: `clients.update`, `clients.preview` and
`clients.delete` answer `409`, and the database refuses the deletion too.
Disable or delete the service account instead. Suspending it with
`clients.disable` ends every admin token its service account holds, so lifting
the suspension brings none of them back.

The seed manifest writes a client it provisions again on each run, and the
server gives each realm's system client what it needs as it boots: change
such a client in the manifest, or the next run may undo an admin's change.

Each change records the client's events with the admin as their actor:
`client.created` (registration `admin_api`), `client.updated`,
`client.deleted`, `client.suspended`, `client.suspension_lifted`,
`client.first_party_changed`, `client.verified_domain_changed`,
`client.secret_added` and `client.secret_retired`
([Events](/reference/events/)).
