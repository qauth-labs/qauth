# Changelog

All notable changes to QAuth are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **`AUTHORITY_TREE_ENABLED`, the switch of the Authority Tree** ([#1660],
  ADR-014). It is off by default, and changes nothing while it is: a test holds
  the answers of the token and introspection endpoints to a recording made before
  any of the tree was built. It needs `DPOP_ENABLED=true`; without it the server
  refuses to start. Every node of a deployment sets the same value.
- **With `AUTHORITY_TREE_ENABLED` on, an agent type's key alone gets no token**
  ([#1673], ADR-014 §1, ADR-015 Decision 4). An agent type, an agent client whose
  `max_agent_mode` an operator set, authenticates by a client assertion with
  `typ: client-authentication+jwt`, an `iat` and at most 60 seconds of life, at
  every endpoint that authenticates a client. It uses `authorization_code`,
  `refresh_token` and token exchange alone, and gets no ID-JAG. While Redis cannot
  say whether its assertion was used, it is answered `503` with `Retry-After`. The
  admin API, a realm-file import, the seed command and the developer API store no
  agent type that breaks these rules, and a boot names those stored already. **Turning the switch
  on stops an agent type that uses a secret or `client_credentials`**: the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#turning-the-authority-tree-on-stops-some-agent-types)
  says how to find and change them. An agent client without a mode authenticates
  and uses its grants as before.
- **With `AUTHORITY_TREE_ENABLED` on, every token of an agent type is bound to its
  DPoP key** ([#1691], ADR-014 §3, ADR-015 Decision 5). Each token request of an agent
  type needs a DPoP proof that carries a nonce of the server, whatever
  `dpop_bound_access_tokens` of its client says, and every token it gets is bound to
  that key. Without a proof the answer is `invalid_dpop_proof`, without a nonce
  `use_dpop_nonce`: the second request then needs a new proof and a new client
  assertion. While Redis cannot say whether a proof was used, an agent type is
  answered `503` with `Retry-After`. A new agent type is stored with
  `dpop_bound_access_tokens: true`, an explicit `false` is refused, and the
  readiness report and each boot name one stored with `false`.
  **`AGENT_BEARER_LEAF_RESOURCES`**, empty by default, lists the resources that take
  only `Bearer`: an agent type that narrows its own token to one of them alone gets
  it without a key, so **a copy of that token works until it expires**. **Turning the
  switch on stops an agent type that sends no proof**, and a resource server that
  refuses bound tokens no longer takes its tokens:
  [the two rules](https://docs.qauth.dev/integrate/agent-authorization/#the-key-an-agent-types-tokens-are-bound-to).
  With the switch off, its default, nothing changes.
- **`qauth realm check-authority-tree` lists the agent clients of a realm**
  ([#1660], ADR-014): the agent types, which have a `max_agent_mode`, and the
  agent clients without one, and under each what turning the switch on would
  stop: what an agent type may not be registered with ([#1673], [#1691]), and an agent
  that may exchange tokens and is registered for no scope ([#753]).
  `--exit-code` exits 4 while there is such a client, and a boot with the switch
  off logs how many there are.
  [Agent clients and the Authority Tree](https://docs.qauth.dev/operate/clients/#agent-clients-and-the-authority-tree)
  shows it.
- **With the Authority Tree on, an agent delegates only scopes it is registered
  for** ([#753], ADR-014 §4(d)). A token exchange takes the scopes of the subject
  token, also those that the agent is not registered for. With the switch on, one
  such scope refuses the exchange with `invalid_scope`, and none is dropped: the
  agent sends `scope` when it wants less than the subject token holds. A scope
  that a registered resource defines counts by that resource's rule. With the
  switch off, its default, an exchange answers as before.
  [Agent Authorization](https://docs.qauth.dev/integrate/agent-authorization/#ask-for-less-than-the-subject-token-holds)
  has the rule.
- **A table for the agent token ledger, and how long it is kept** ([#1672],
  ADR-014 §2). The ledger will record every token minted in an Authority Tree.
  Migration 0148 adds its table, and to `refresh_tokens` the tree a family belongs
  to and the audience its grant issued.
  `AGENT_LEDGER_RETENTION_DAYS`, 90 by default and from 1 to 3650, is how long a
  row is kept after its token expired. The new hourly job `agent-ledger-purge`
  deletes older ones, but never what a tree that goes on still needs. The migration
  makes requests that use a refresh token wait while it runs, and where you apply
  the roles' grants by hand, the `api` role needs a new one
  ([upgrade note](https://docs.qauth.dev/operate/upgrades/#the-agent-token-ledger)).
- **An agent's access tokens name the approval they come from** ([#1679], ADR-014
  §1, ADR-015 Decision 2). With `AUTHORITY_TREE_ENABLED` on, an access token from
  a person's approval of an agent carries `tree_id`, and every token a refresh or
  an exchange makes of it carries the same one. A token exchanged from one without
  it starts a new tree. A refresh of such a grant issues no audience the approval
  did not: an audience added to the client since waits for the next approval, and
  when none is left the refresh is `invalid_grant`. With the switch turned off
  again, a refresh ends its tree for good. Change it on every node at once. With
  the switch off, its default, no token changes.
  [Agent clients and the Authority Tree](https://docs.qauth.dev/operate/clients/#agent-clients-and-the-authority-tree)
  has the details.
- **Tables for the agents a person owns** ([#1654], ADR-014 §13). An agent will
  be a record in a realm with an owner, which a tree can root in and a platform
  identity can be bound to. Migration 0152 adds the tables of the agents, their
  avatars, their bindings and the handles no agent of a realm gets again. The
  database holds the rules: a handle is unique in its
  realm and stays as it is from the agent's first binding on, and an account that owns an
  agent is not deleted under it. Deleting a realm deletes its agents. Where you
  apply the roles' grants by hand, the `web`, `api` and `admin` roles need new ones
  ([upgrade note](https://docs.qauth.dev/operate/upgrades/#the-tables-of-a-realms-agents)).
- **A person keeps their agents through the account API** ([#1664], ADR-014 §13,
  ADR-015 Decisions 3, 6 and 8). With `AUTHORITY_TREE_ENABLED` on, the account API
  serves `/account/v1-rc.1/agents`: list, create, read, change, deactivate and
  reactivate. An agent has a handle, a display name, a description, a profile
  visibility and a root ceiling, the most a tree that starts in it may ever ask for. Only a
  verified account creates one, after a fresh sign-in with its strongest factor, and
  a person owns at most 100. A
  change may lower the root ceiling and never raise it. Each creation, change,
  deactivation and reactivation is an event. The six operations are marked
  `experimental` in the contract, which now names the stability of each operation.
  While the switch is off, its default, they answer as a path that does not exist.
- **A person gives a program access as an agent of their own** ([#1696], ADR-014 §1,
  §13, ADR-015 Decision 8). With `AUTHORITY_TREE_ENABLED` on, an agent type names an
  agent in its authorization request with the new `agent_id`, by handle or by id. The
  consent screen says which one it is, such as "Release bot, owned by you", with its
  picture, and introspection returns it in `qauth_delegation.agent` for every token of
  the tree. Only the agent's owner can allow it, with a verified account, while the
  agent is active, and only for scopes of its root ceiling. All of that is checked again
  when the person answers and when the code is redeemed. **A client is not told why an
  agent is none the person can give access to**: an unknown, a foreign and an inactive
  one are the same `invalid_request`, and the event `authorization.failed` has the
  reason. A scope beyond the ceiling is `invalid_scope`. The picture is served at the new
  `GET /interaction/v1-rc.0/agent/{agentId}/avatar/{digest}`. In the Interaction API the
  consent step has the new member `agent.tree.principal`, which a ceremony app of your
  own shows. Migration 0161 adds a nullable `agent_id` to `authorization_codes` and
  `refresh_tokens` ([upgrade note](https://docs.qauth.dev/operate/upgrades/#the-agent-a-grant-is-for)).
  With the switch off, its default, the parameter is ignored and nothing changes.
  [Name the person's own agent](https://docs.qauth.dev/integrate/agent-authorization/#name-the-persons-own-agent)
  has the details.
- **An agent's root ceiling bounds the rights asked for it** ([#1705], ADR-014 §5, §11,
  §13). A request that names an agent in `agent_id` may say in `authorization_details` what
  the agent is to do, and asks only for the actions and places of that agent's root
  ceiling. What an operator registered the agent type for holds as well, and neither adds
  to the other: one credential adapter must hold all of an object in both, and the consent
  screen names those that do. More is `invalid_authorization_details` after the sign-in and
  before the consent screen, also when the owner takes a right away while the screen is
  open or before the code is redeemed. The client is not told which right was too much: the
  events `authorization.failed`, `consent.denied` and `token.request_failed` say it in
  `outsideRights`, with the reason `outside_root_ceiling`. **An agent whose root ceiling has
  no rights can be given none.** A grant that is already there keeps its rights, whether the
  ceiling is lowered or raised, and a request that names no agent works as before.
  [Name the person's own agent](https://docs.qauth.dev/integrate/agent-authorization/#name-the-persons-own-agent)
  has the details.
- **Every token of an Authority Tree is in the ledger, or it is not handed out**
  ([#1686], ADR-014 §2, §6). With `AUTHORITY_TREE_ENABLED` on, each code grant,
  refresh and exchange in a tree writes one row in the transaction that issues the
  token, and so does an ID-JAG made from a token of a tree. The row says what the
  token is for, which token it was made from and under which key. When it cannot be
  written, the answer is `500 server_error` with no token, and the code or the
  refresh token stays usable. Once the row a token comes from is marked revoked, or
  when there is none, an exchange is `invalid_request` and a refresh
  `invalid_grant`. Where you apply the roles' grants by hand, no agent gets a token
  of a tree without
  [the `api` role's grant on the table](https://docs.qauth.dev/operate/upgrades/#the-agent-token-ledger).
  With the switch off, its default, no row is written and nothing changes.
- **An operator says which agent types an agent type may start** ([#1687], ADR-014
  §1, §11). A realm file's client takes `spawn_allowlist`, up to 16 `client_id`s of
  agent types of the realm, its own among them when it may start its own type. With
  `AUTHORITY_TREE_ENABLED` on, the access token of a type with a list names the type
  and its list in `aud`, after the resources it is for, since a token exchange takes
  a token only from a client its `aud` names. The consent screen shows the same
  values, and the agent gets no type added since: that one waits for the next
  approval. A file whose list names no agent type, one twice or a 17th is refused,
  and so is a list on another client. The seed command writes the list, and the plan
  of an import shows every change of it as a security change. An app that registers
  itself, a metadata document and the developer API cannot set one.
  **A resource server can no longer introspect such a token**, as not every `aud`
  value is its own: [exchange it for one that names the resource
  alone](https://docs.qauth.dev/integrate/agent-authorization/#the-agents-an-agent-may-start).
  A ceremony app of your own shows the consent step's `audience` beside `resources`
  now ([upgrade note](https://docs.qauth.dev/operate/upgrades/#the-agents-an-agent-may-start)).
  Migration 0149 adds the list, empty for every client, and to an authorization code
  the agents its consent screen showed. Without a list, and with the switch off, its
  default, no token changes.
- **`act` names the agents a token came through, from the first one on** ([#1700],
  ADR-014 §3, §4). With `AUTHORITY_TREE_ENABLED` on, the access token of an agent's
  approval and each refresh of it name that agent in `act`, with the realm's issuer
  (`iss`) and the `sub_profile` `ai_agent`. Before, the first agent was gone from the
  chain at the first exchange. An exchange adds an actor only when another agent takes
  over: an agent that narrows its own token and one that starts an agent of its own
  type leave `act` as it is, so the limit of four actors counts agents and not
  exchanges, the approved one among them. An agent may narrow a token eight times in a
  row, and starts again once it is renewed. An `actor_token` with an `act` of its own is
  refused. The `aud` of a started agent names only the agent types on its own
  `spawn_allowlist`. **What refuses a token with `act` refuses every token of a tree
  now**, a resource server with `allowDelegation: false` among it. With the switch off,
  its default, nothing changes
  ([upgrade note](https://docs.qauth.dev/operate/upgrades/#the-actors-of-an-agents-tokens)).
- **An agent starts another under a key of that one's own** ([#1694], ADR-014 §4). A
  token that is bound to a DPoP key went to no other key, so no agent could start one
  that has its own. With `AUTHORITY_TREE_ENABLED` on, the token exchange takes
  `spawn_assertion`: a JWT, signed with the key of the token, that names the agent type
  to start, its key and the most it may have. It is good once and for a minute. The new
  agent's token is in the same tree, one deeper, expires no later than the token it came
  from, and is renewed by another assertion for the same key. Its row in the ledger
  keeps what was signed, never the signed text. An agent type that the operator does not
  let the other start is refused with the new error `actor_unauthorized`, and every
  other fault of the assertion or the tree is `invalid_request`, each with a reason of
  its own in the event. While Redis cannot say whether an assertion was used, the answer
  is `503` with `Retry-After`. **A tree goes four agents deep and has at most
  `AGENT_TREE_MAX_LIVE_NODES` live nodes**, 200 by default and from 1 to 1000. Both
  hold for every exchange in a tree: an agent that proves no key uses one place for each
  token it exchanges until that one expires. Nor do two clients of a tree share a key any
  more. With the switch off, its default, `spawn_assertion` is ignored and nothing changes
  ([upgrade note](https://docs.qauth.dev/operate/upgrades/#agents-that-start-agents)).
  [Start another agent](https://docs.qauth.dev/integrate/agent-authorization/#start-another-agent)
  has every claim and every refusal.
- **An agent passes on a part of what it may do, and names it each time** ([#1710],
  ADR-014 §4, §5, RFC 9396). With `AUTHORITY_TREE_ENABLED` on, a token from an exchange had
  no `authorization_details`. Now an agent names them: for one it starts in the claim
  `authorization_details` of the spawn assertion, and for a narrower token of its own in
  the parameter of that name. One object of the token it holds must have all the
  `locations` and all the `actions` of each, as the same strings, and the operator must
  have registered the type of the agent that gets the token for them. Anything else is
  refused with the new error of the token endpoint `invalid_authorization_details`, with
  no token and the assertion unused. **An exchange that names none gives a token with
  none**, which still has its scopes. QAuth writes `caused_by` on what a started agent has: the `jti` of the token that
  started it. Nobody else may write it. The answer, the token, its row in the ledger and
  introspection say the same, and the row keeps what the parent signed. A right an operator
  takes away from an agent type stays on its tokens until they expire, and no exchange
  gives an agent of the type another with it. With the switch off, its default, nothing
  changes
  ([upgrade note](https://docs.qauth.dev/operate/upgrades/#what-an-exchange-passes-on-of-an-agents-rights)).
  [Name what each new token may do](https://docs.qauth.dev/integrate/agent-authorization/#name-what-each-new-token-may-do)
  has the rules.
- **The access tokens of an Authority Tree live at most five minutes** ([#1703], ADR-014 §6, ADR-008
  §5). A resource that checks a token by itself accepts it until it expires, so its
  lifetime is the time a revocation may take there. With `AUTHORITY_TREE_ENABLED` on,
  every access token that carries `tree_id` lives at most 300 seconds, or 900 for a
  `development` client. A shorter lifetime of the realm, the client or the subject token
  still wins. **`AGENT_RESOURCE_REVOCATION_WINDOWS`**, empty by default, lists the
  resources that need less, as in `https://r.example|60`, from 10 to 900 seconds or 300
  without a number: a token of a tree whose `aud` names one lives at most that long, in
  every environment. **An agent whose own token names such a resource renews that often**,
  since everything it makes of that token ends with it. A token of an ordinary client
  keeps its lifetime. With the switch off, its default, nothing changes
  ([upgrade note](https://docs.qauth.dev/operate/upgrades/#a-trees-access-tokens-live-at-most-five-minutes)).
  [Token checks](https://docs.qauth.dev/operate/token-checks/#the-window-of-an-agents-token)
  says how long a revocation takes, and what to know before you list a resource.
- **Revoking an agent's token ends the agent with everything it started** ([#1702],
  ADR-014 §6, ADR-015 Decision 1). With `AUTHORITY_TREE_ENABLED` on, `/oauth/revoke`
  takes an access token that carries `tree_id` for its node: every token got under the
  same key in the tree ends, and so does every agent below it. A token of the agent the
  person approved ends the whole tree and its refresh token. The tokens are inactive at
  introspection at once, and nothing is exchanged or refreshed from them. **An agent that
  revokes a token it narrowed for itself ends itself**, since that one is of its own node.
  Where the tokens have ended in the database and Redis then takes no entry of the
  denylist, the answer is `503` with `Retry-After: 5`, and the client sends the request
  again. The new job `agent-denylist-repair` writes the denylist every ten
  seconds from what the ledger has ended. Each end is one row of the new table
  `agent_tree_ends`, kept for `AGENT_LEDGER_RETENTION_DAYS`. Migration 0153 adds the table
  and the function `agent_tree_end`; where you apply the roles' grants by hand, apply
  [the new ones](https://docs.qauth.dev/operate/upgrades/#ending-an-agent-with-everything-it-started).
  With the switch off, its default, nothing changes.
  [End an agent and everything it started](https://docs.qauth.dev/integrate/agent-authorization/#end-an-agent-and-everything-it-started)
  has the details.
- **A person sees the agent sessions that act for them, and ends one** ([#1713],
  ADR-014 §2, §6, ADR-015 Decision 3). With `AUTHORITY_TREE_ENABLED` on, the account API
  serves `/account/v1-rc.1/agent-sessions`: the list, the live ones first; one session with
  its nodes, what each may do and its newest tokens; and every token of a node. Two calls
  end something: a whole session, or the node of a token with every node below it. The
  answer says how many nodes ended and when the last of their tokens expires. None of the
  five asks for a fresh sign-in, and none takes a token of an agent or an admin's act-chain
  token. An end records the new event `user.agent_session_ended`, with the number of nodes
  and no token's id. When a session has ended and Redis takes no entry of the denylist, the
  answer is `503` with `Retry-After`. The five operations are `experimental`, and while the
  switch is off, its default, they answer as a path that does not exist. Migration 0154 adds
  three indexes to the ledger and drops one
  ([upgrade note](https://docs.qauth.dev/operate/upgrades/#a-persons-agent-sessions-in-the-account-api)).
- **A person ends all of their agents with one call** ([#1727], ADR-014 §6, ADR-015
  Decisions 1 and 6). With `AUTHORITY_TREE_ENABLED` on,
  `POST /account/v1-rc.1/agent-sessions/revoke-all` ends every live agent session of the
  person, and every refresh token that an agent holds in none. It asks for no fresh
  sign-in, and no rate limit counts or refuses it. **What an agent was given before starts
  nothing afterwards**: its authorization code or device code is `invalid_grant`, and the
  exchange of a token from before that is in no session is `invalid_request`, until the
  person approves the agent anew or the app gets a newer token. The answer has how many
  sessions and nodes ended and when the last of their tokens expires, and the new event
  `user.agent_sessions_ended` has the counts. `503` with `Retry-After` means that Redis
  could not be read, or took no entry of the denylist: only a `200` says that all has
  ended. An access token of an agent in no session works until it expires. The operation is `experimental`, and while
  the switch is off, its default, it answers as a path that does not exist. Migration 0157
  adds one nullable column to `users`
  ([upgrade note](https://docs.qauth.dev/operate/upgrades/#ending-every-agent-of-a-person-at-once)).
- **The owner of an agent, or an admin, ends every session of it at once** ([#1704],
  ADR-014 §6, §13, ADR-015 Decision 3). With `AUTHORITY_TREE_ENABLED` on,
  `POST /account/v1-rc.1/agents/{agentId}/revoke` ends every live Authority Tree that roots
  in the agent, with its refresh token, and spends every authorization code for the agent
  that nobody has redeemed. It asks for no fresh sign-in. The sessions of other agents go
  on, and the agent starts a new one once its owner approves it again. An admin of the realm
  does the same with the security operation `agents.revoke`, which needs the new permission
  `agents.security` and an approval, and lists the agents of a user with `users.agents.list`,
  which needs the new `agents.read`. **Deactivating an agent now ends its live sessions too**, and a
  reactivation brings none back. An agent in the account API has the new member
  `liveSessions`. Each call that ended something records the new event
  `user.agent_authority_ended`. All of it is `experimental`, and while the switch is off, its
  default, the new paths do not exist. Migration 0162 adds an index to the ledger and the
  functions that do it; where you apply the roles' grants by hand, apply
  [the new ones](https://docs.qauth.dev/operate/upgrades/#every-session-of-an-agent-ends-at-once).
- **The admin console shows the agents of a user, and ends every session of one** ([#1730],
  ADR-014 §13, ADR-020). With `AUTHORITY_TREE_ENABLED` on, an account's page has an Agents tab:
  each agent's picture, names and state, how many live sessions it has, and whether its profile is
  private. An agent's page adds its public names on other platforms and its live sessions, each
  with its agent type, its start, its end and how many nodes are live. From there an admin with
  `agents.security` ends them all, with a passkey and, where the realm asks for it, a second admin,
  who now sees the live nodes as well. Three reads of the admin API are behind it, under
  `agents.read`: `agents.get`, `agents.avatar.get` and `agents.sessions.list`. None says what a
  session holds or is for. All of it is `experimental`, and with the switch off, its default, neither
  the tab nor the reads exist. Migration 0164 adds two functions; where you apply the roles' grants
  by hand, apply
  [the new ones](https://docs.qauth.dev/operate/upgrades/#the-admin-console-shows-a-users-agents).
- **An agent's tree ends with the approval it grew from** ([#1711], ADR-014 §6, ADR-015
  Decision 1). Whatever revokes the refresh token of the agent a person approved now ends
  the whole Authority Tree with it, every token of every agent in it: the client's own
  revocation, a withdrawn consent, a replayed refresh token or code, a changed or reset
  password, a removed linked account or new passkey, "this wasn't me", an admin's
  sign-out, a disabled account, a suspended client, a retired key and an `UPDATE` by
  hand. The database does it as the revocation commits, and where it cannot, nothing is
  revoked. `agent_tree_ends` says why. A refresh ends nothing. **A node of 0.4.0 or earlier that refreshes such an agent ends
  its tree**, since it knows none. `/oauth/revoke` and the withdrawal of a consent at the
  account API answer `503` with `Retry-After: 5` when all has ended and Redis takes no
  entry of the denylist. Migration 0155 adds a trigger on `refresh_tokens`, and no grant is
  needed. Each database connection of the server now works in `READ COMMITTED`, whatever
  default the database has. A deployment that never turned `AUTHORITY_TREE_ENABLED` on has no tree, and
  nothing changes
  ([upgrade note](https://docs.qauth.dev/operate/upgrades/#an-agents-tree-ends-with-its-approval)).
  [When the approval ends](https://docs.qauth.dev/integrate/agent-authorization/#when-the-approval-ends)
  lists what does it.
- **A client that is deleted, suspended or given a lower agent mode loses its agents at
  once** ([#1725], ADR-014 §6, ADR-015 Decisions 1 and 2). Deleting or suspending a client
  ends every live node it has in an Authority Tree, in the trees of other clients too, each
  with everything it started, and the whole tree where the client is its root. Lowering
  `max_agent_mode`, or clearing `is_agent`, ends the nodes that hold an `agent:` scope above
  the mode that is left; a node within it goes on, and a higher mode ends nothing. Deleting
  an account ends every tree of that person. The database does it in the transaction of the
  write, whoever makes it: the admin API, a realm-file import, the seed, the developer API,
  `db:suspend-oauth-client` or a statement by hand. Where it cannot, nothing is written. A
  suspension that is lifted brings none back. `agent_tree_ends` has the new reasons
  `client_deleted`, `agent_mode_lowered` and `account_deleted`, which the account API
  gives as `endReason`. The preview of a client's change has the new member
  `endingAgentNodes`, the plan of an import says the number in a warning, and the admin
  console shows both. A refresh at the same moment no longer makes the deletion or the
  suspension of a client, or the deletion of an account, fail with a deadlock, and a code or
  an exchange at that moment gives the client no new node. Migration 0158 adds the triggers,
  an index and one function the `admin` role needs a grant for, and the `web` and `api` roles
  need one for `users_lock_for_change`
  ([upgrade note](https://docs.qauth.dev/operate/upgrades/#a-client-that-is-deleted-suspended-or-lowered-loses-its-agents)).
  A Client ID Metadata Document that stops declaring `is_agent` ends nothing until the
  person signs out. A deployment that never turned `AUTHORITY_TREE_ENABLED` on has no tree,
  and nothing else changes.
- **A person who signs out keeps their agents** ([#1726], ADR-014 decision 1, ADR-015
  Question 1). With `AUTHORITY_TREE_ENABLED` on, ending one session, signing out
  everywhere and the end-session endpoint leave an agent's Authority Tree alone, and its
  next refresh works. An ordinary app's refresh token ends as before, and so do an agent's
  that belongs to no tree and the tree of a client whose metadata document no longer says
  `is_agent`. The account console says so beside both sign-outs, and where to remove an
  agent's access. An admin's sign-out, one of the whole realm and "this wasn't me" still
  end the person's agents, and so does a sign-out an admin makes while acting for them.
  With the switch off, its default, a sign-out ends every refresh token as before
  ([upgrade note](https://docs.qauth.dev/operate/upgrades/#a-person-who-signs-out-keeps-their-agents)).
- **A receiver of shared signals hears that an agent's session ended** ([#1736], ADR-014
  §6). Each end in an Authority Tree, whatever caused it, is a new event once, within about two
  seconds: `agent.tree_revoked` for a whole tree, and `agent.node_revoked` for each live token
  of an agent that ended with everything it started. The SSF transmitter sends both as CAEP
  `session-revoked`, with who ended it and why. The subject of a tree is the person with the
  `tree_id` as the session, and that of an agent in it is `jwt_id` with the `jti` of its token.
  They reach each stream that asked for `session-revoked` and added the person. **A receiver
  that takes the `session` of a subject for a `sid` meets a `tree_id` there now**
  ([what to do with it](https://docs.qauth.dev/operate/token-checks/#signals-shorten-the-window)).
  The new job `agent-end-announcement` looks every second for ends nobody was told of.
  Migration 0159 adds an index; where you apply the roles' grants by hand, the `api` role
  needs [a new one](https://docs.qauth.dev/operate/upgrades/#receivers-hear-that-an-agents-session-ended).
  Where an admin, or an agent with the person's delegated token, withdraws the consent an
  agent's tree grew from, `agent_tree_ends` and the account API now name them, and no longer
  say `system`.
- **An agent repeats a refresh whose answer was lost** ([#1729], ADR-015 Decision 2). With
  `AUTHORITY_TREE_ENABLED` on, the agent a person approved sends the same refresh token again
  within 60 seconds, under the same DPoP key, and gets a new pair. Before, that ended the
  whole Authority Tree as theft. The repeat passes every check of a refresh, and gives no
  more scope than the first one left. The pair that never arrived is dead. Once anything came of it, a
  refresh, another agent or a narrowed token, a repeat is a replay and ends the tree, and so
  it is after the minute, under another key or without a proof. The new event
  `token.refresh_repeated` names the family and the seconds since the first refresh.
  Migration 0156 adds a nullable column to `refresh_tokens`, and no grant is needed
  ([upgrade note](https://docs.qauth.dev/operate/upgrades/#an-agent-may-repeat-a-refresh-whose-answer-was-lost)).
  With the switch off, its default, and for every other client, nothing changes.
  [When the answer of a refresh is lost](https://docs.qauth.dev/integrate/agent-authorization/#when-the-answer-of-a-refresh-is-lost)
  says what an agent does.
- **An agent ends itself, or one it started, by its name** ([#1712], ADR-014 §6, ADR-015
  Decisions 3, 4 and 6). With `AUTHORITY_TREE_ENABLED` on,
  `POST /agent/v1-rc.0/tokens/{jti}/revoke` ends the agent that has the access token `jti`
  with everything below it, when it is the caller or below the caller, and
  `POST /agent/v1-rc.0/sessions/{tree_id}/revoke` ends the whole tree for the agent the
  person approved. So the program that runs a tree can cut an agent whose process is gone,
  without the token it never held. A request carries a client assertion of the agent's
  type, one of its own access tokens under `DPoP` and a proof of that token's key; a
  secret, a `Bearer` token and a request without a proof are `401`. **Every agent that
  proves itself is answered the same empty `200`**, also for an id that is unknown or not
  below it, which ends nothing. Each route takes 60 calls a minute from an address and 30
  from the agents of one type in one tree. Both are experimental, and `404` with the switch
  off, its default.
  [End an agent by its name](https://docs.qauth.dev/integrate/agent-authorization/#end-an-agent-by-its-name)
  has the request.
- **An agent sees the key and the scopes of each token above its own** ([#1724], ADR-014
  §2, ADR-015 Decision 3). With `AUTHORITY_TREE_ENABLED` on, each entry of
  `qauth_delegation.chain` at `/oauth/introspect` also has `jkt` and `scope` for an agent of
  the same tree that proves itself, with its client assertion, one of its own access tokens
  under `DPoP` and a proof of that token's key. Everybody else is answered without them: a
  resource server, an agent of another tree, and a client of the same type that shows no
  token of its own. Which tokens a caller may ask about does not change. **An agent client
  that sends `Authorization: DPoP` or a `DPoP` header is held to both**, and is answered
  `401` when they do not prove one of its agents; before, they were ignored. From a client
  that is no agent they still are. With the switch off, its default, nothing changes
  ([upgrade note](https://docs.qauth.dev/operate/upgrades/#an-agent-that-proves-itself-sees-the-keys-above-its-token)).
  [See the key and the scopes of each token above yours](https://docs.qauth.dev/integrate/agent-authorization/#see-the-key-and-the-scopes-of-each-token-above-yours)
  has the request.
- **Introspection says where an agent's token comes from** ([#1690], ADR-014 §2,
  §6). With `AUTHORITY_TREE_ENABLED` on, the answer about an active token that
  carries `tree_id` has five more members: `jti`, `tree_id`, `token_use`, the
  token's own `act`, and `qauth_delegation`, which holds the token's node, its
  depth and a `chain` of the tokens above it, root first. `chain` and `act` are for
  audit and display, never for an access decision. A token whose row in the ledger
  is revoked, or that has no row, is answered `{ "active": false }`, whatever the
  denylist in Redis says. With the switch off, and for every other token, the
  answer is what it was.
  [Token checks](https://docs.qauth.dev/operate/token-checks/#what-the-answer-says-of-an-agents-token)
  says how a resource server reads it.
- **An agent says what it is going to do, and the person sees it before they
  approve** ([#1695], ADR-014 §5, §11, RFC 9396). With `AUTHORITY_TREE_ENABLED` on,
  `/oauth/authorize` takes `authorization_details` from an agent type: up to eight
  objects of the one type `https://schemas.qauth.dev/agent-task/v1-rc.0`, each with
  the `actions` it asks for, the `locations` it asks them at, a `purpose` and a
  `task` label. The consent screen shows every action and every place, and the
  agent's own words in a box that says the app wrote them. The token response, the
  access token, its row in the ledger and introspection then carry the same
  objects, also after each refresh. A `session_ref` is shown and recorded in the
  ledger, and is in no token. Any other client, type or value is refused with
  `invalid_authorization_details` before anyone signs in, and the token endpoint
  refuses the parameter with a code or a refresh token with `invalid_request`.
  Discovery lists the type in `authorization_details_types_supported`. With
  the switch off, its default, the parameter is ignored and nothing changes.
  Migration 0150 adds three empty columns
  ([upgrade note](https://docs.qauth.dev/operate/upgrades/#what-an-agent-asks-to-do)).
  [Say what the agent is going to do](https://docs.qauth.dev/integrate/agent-authorization/#say-what-the-agent-is-going-to-do)
  has every member and its limits.
- **The event that reports what an agent did has a type and test vectors** ([#1658],
  ADR-014 §7, §9). `https://schemas.qauth.dev/secevent/agent-action/v1-rc.0` is what a
  resource, or a node of an Authority Tree, is to send QAuth in a Security Event Token: the
  action, what it was done to, whether it was allowed and how it ended, and a digest of its
  arguments in place of the arguments. `test-vectors/agent/action-event.json` has a case for
  each rule, for whoever builds a sender. **No endpoint takes the event yet**, and QAuth sends none.
  [Agent action event](https://docs.qauth.dev/reference/agent-action-event/)
  lists the members and says which are only the sender's claim.
- **A table for what agents did, and who may report it** ([#1678], ADR-014 §7, §9).
  `agent_actions` will hold each event that a resource server or a node of an Authority
  Tree reports, once: with its tree, its agent and its person from QAuth's own ledger, and
  the rest as the sender says it. **Nothing writes the table yet**: the endpoint comes with
  [#1708]. A client of the seed manifest takes `event_audiences`, the resources it may
  report about, each as a token's `aud` names it. An entry that is no absolute URI is
  refused, and so is the member on a public client. An app that registers itself, a metadata
  document, the developer API and an import through the admin API cannot set it.
  `AGENT_EVENT_WINDOW`, 300 seconds by default and from 60 to 3600, will be how old such an
  event may be. The hourly `agent-ledger-purge` deletes the actions of a tree with the tree,
  and the others `AGENT_LEDGER_RETENTION_DAYS` after they came. Migration 0160 adds the
  table and the column, and where you apply the roles' grants by hand, the `api` role needs
  a new one, or that job fails
  ([upgrade note](https://docs.qauth.dev/operate/upgrades/#what-agents-did-as-others-report-it)).
- **An operator says the most an agent type may ever hold** ([#1701], ADR-014 §4(d),
  §5). An agent writes the request the person reads, so the person's approval alone
  is no bound. A realm file's client takes `registered_rights`: for each credential
  adapter the `actions`, and the `locations` where they are bounded. With
  `AUTHORITY_TREE_ENABLED` on, `authorization_details` beyond it are refused with
  `invalid_authorization_details` before the person sees them, and also when the
  operator takes a right away while the consent screen is open. One adapter must
  hold all of an object. **A type without `registered_rights` may ask for no right at
  all**; a request without `authorization_details` works as before. The client is not
  told which right was too much: the event `authorization.failed` says it, in the new
  member `outsideRights`, with the reason `outside_registered_rights`. The seed
  command writes the member, the plan of an import shows every change of it as a
  security change, and a file that sets it on a client that is no agent type is
  refused. An app that registers itself, a metadata document and the developer API
  cannot set it. Migration 0151 adds the column, `{}` for every client
  ([upgrade note](https://docs.qauth.dev/operate/upgrades/#what-an-agent-type-may-ever-hold)).
- **The consent screen shows the whole tree an agent's approval starts** ([#1714],
  ADR-014 §1, §11, ADR-020 §3). With `AUTHORITY_TREE_ENABLED` on, it names the agents
  the agent may start, says how deep they may start one another and until when the
  agent may work, for both answers to "Remember this decision", and puts each right
  under the credential adapters that give it. Where a token mapper adds a resource to
  the tokens of an agent without an `audience`, it names the agent itself beside that
  resource, as the token does ([#1887]). An agent type may send the new
  `qauth_binding_code` to `/oauth/authorize`, up to eight characters of `A-Z` and
  `0-9` that its session shows too, and the person compares the two. From another
  client or in another form it is `invalid_request`. **A tree the screen cannot show
  whole is refused at the `redirect_uri` before anyone signs in**, and a change of
  what the tree may do while the person reads asks them again instead of granting
  what they read. While the
  realm sets a limit, no refresh family ends later than the screen said. In the
  Interaction API, `agent.tree` of the consent step is there for every agent whose
  approval starts a tree, and a ceremony app of your own shows all of it
  ([upgrade note](https://docs.qauth.dev/operate/upgrades/#what-a-person-sees-of-an-agents-tree)).
  With the switch off, its default, nothing changes.
  [What the person sees of your agent](https://docs.qauth.dev/integrate/agent-authorization/#what-the-person-sees-of-your-agent)
  has the details.
- **A person is told by mail of a new agent with access to their account**
  ([#1688], ADR-020 §3, ADR-014 §1). With `AUTHORITY_TREE_ENABLED` on, each
  approval of an AI agent on the consent screen sends the new notice
  `new_agent_grant` to the account's contact address: which agent, when, and the
  browser and approximate location it was approved from. The mail links to the
  account console's page that removes the access, through the new
  `GET /auth/agents`, when the realm sets `accounts.consoleUrl`. A refresh, a token
  exchange and a device's approval send nothing. The realm policy
  `notices.newAgentGrant`, on by default, switches the mail off, also on the admin
  console's Login settings page. The approval's `consent_granted` entry in the
  security log is marked `newAgentGrant` either way, which the account console
  shows as "AI agent allowed", and its `consent.granted` event carries
  `startsTree`. With the Authority Tree off, its default, no mail goes out and no
  entry is marked. The account API's list of notices names the new one, and its
  OpenAPI document now declares that list as one that may grow. A proxy that lists
  the paths of the `web` role adds `/auth/agents`.
- **An SSF receiver without a public address polls for its events** ([#1659],
  RFC 8936, ADR-014 §6). A poll stream has an address of QAuth's own,
  `/ssf/poll/{stream_id}`. Each event is given with every poll until the
  receiver acknowledges it, for seven days at most, and a poll with nothing to
  return waits up to 20 seconds. `SSF_POLL_MAX_WAITING`, 200 by default, bounds
  the polls that wait in one process.
  [Poll for events](https://docs.qauth.dev/operate/ssf-transmitter/#poll-for-events)
  says how many processes a number of receivers needs. Migration 0143 adds the
  table of the waiting events. Where you apply the roles' grants by hand, apply
  [the new ones](https://docs.qauth.dev/operate/upgrades/#a-stream-without-delivery-is-a-poll-stream)
  before the new version starts, also with the transmitter off.
- **The admin API's listener can name the proxies in front of it** ([#1931],
  ADR-019 Decisions 7 and 8). It counts refused calls by the address that
  connects, so all callers behind a proxy shared one count, and one of them could
  keep every admin out. With the proxy's address in `ADMIN_API_TRUST_PROXY` the
  listener takes the client's address from `X-Forwarded-For`: each client has
  counts of its own, and an admin event records its address, not the proxy's.
  The setting takes what `TRUST_PROXY` takes, and never falls back to it. Unset,
  the default, nothing changes. **Upgrading:** where a proxy is in front of the
  admin listener, name it. The
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#the-admin-listener-counts-each-client-of-a-proxy-you-name)
  says what the proxy has to send.
- **An internal certificate can be refused before it expires** ([#1859],
  ADR-019 Decision 8). In a split deployment a new certificate did not end the
  old one, which kept its role until it expired. `INTERNAL_TLS_DENIED_CERTIFICATES`
  lists certificates by SHA-256 fingerprint. The internal listener gives a listed
  one no role, whatever its name, and no process calls a signer that presents one:
  such a process also fails its `/ready`, with the new check `signer_certificate`.
  The new metric `qauth_internal_peer_refusals_total` counts what the listener
  refuses a peer with no role, by reason. Unset, the default, no certificate is
  refused.
  [A leaked certificate](https://docs.qauth.dev/operate/service-roles/#a-leaked-certificate)
  says what to do, in which order.
- **A process says when it cannot read its internal TLS files** ([#1859], ADR-019
  Decision 8). When a renewed certificate, its key or the CA file stayed missing or
  unreadable, the log said nothing until the certificate in use had expired. It now
  says so once, after three failed reads in a row, and names the setting. It says
  once more when the files are back.
- **A published contract for credential adapters** ([#1657], ADR-014 §9, ADR-018
  §3 and §4). A credential adapter teaches QAuth one outside platform, such as a
  code host, so that an agent gets a short-lived credential there that can do only
  what the agent may. It lives in a repository of its own.
  `@qauth-labs/plugin-sdk` has two new entry points for it: `/credential-adapter`,
  the contract `qauth-credential-adapter/1-rc.0`, and
  `/testing/credential-adapter`, a kit that runs an adapter on a platform you bring
  and names each rule it breaks. The entry points for sign-in plugins are as they
  were. It is experimental, as the plugin API is, and no server loads an adapter
  yet.
  [The credential adapter contract](https://docs.qauth.dev/extend/credential-adapter-contract/)
  is the guide.
- **An example credential adapter to start from** ([#1668], ADR-014 §9).
  `libs/sdk/plugin-sdk/examples/minimal-credential-adapter` is a whole adapter for a
  code host that does not exist, built on the published entry points alone, with a
  mock of that host. The mock also runs as a program, with an API over https, `git`
  and a control path that makes it fail. Neither is in the npm package or in an
  image of the server.

### Changed

- **With `AUTHORITY_TREE_ENABLED` on, a token of a tree manages nothing** ([#1664],
  ADR-015 Decision 3). An access token with `tree_id` is an agent's, also when it
  names only the person. The account API, the developer API with its older `/api/*`
  paths, and the admin API refuse it with `401`, whatever scopes it holds. Until now
  an agent that had the scope and the audience could call an account operation that
  takes a delegated token. With the switch off, the claim is not read.
- **An account is deleted with the agents it owns** ([#1715], [#1664], ADR-014 §13). A
  person deactivates their agents first: while one is active,
  `POST /account/v1-rc.1/deletion` answers `409` with the new code `active_agents` and
  removes nothing. `GET /account/v1-rc.1/deletion` has the new members `agents` and
  `activeAgents`, and the account console says what to do. An admin's deletion,
  `users.delete` or `admins.delete`, takes active agents too: its approval says how many
  go and holds for that many alone, and their live sessions end in the same
  transaction. Each agent is an event, `user.agent_deleted`. The handle of an agent that
  is gone stays taken in its realm, with nothing kept of the person. All of it holds
  whatever `AUTHORITY_TREE_ENABLED` says. Migration 0163 replaces the two functions that
  delete an account; where you apply the roles' grants by hand, `api` and `admin` need
  that of `agents_lock` for every deletion, and `admin` that of `agent_trees_end`,
  with the switch off too
  ([upgrade note](https://docs.qauth.dev/operate/upgrades/#an-account-is-deleted-with-its-agents)).
- **An SSF stream created or replaced without `delivery` is a poll stream**
  ([#1659]), as SSF 1.0 says. Such a request was refused before. A `PUT` that
  leaves `delivery` out turns a push stream into a poll stream: read the
  [upgrade note](https://docs.qauth.dev/operate/upgrades/#a-stream-without-delivery-is-a-poll-stream).
- **A retired event signing key stays published for at least eight days**
  ([#1659]) instead of one, since a Security Event Token may wait a week for its
  receiver. The default retention, 14 days, is unchanged.
- **The `delivery` role deletes only events whose retention has ended** ([#1866],
  ADR-019 §7 and §8, ADR-020 §3). Its database user could delete any event and
  move the point from which a realm's admin event chain is checked, so only the
  retention job's code kept admin events for at least 90 days. Now the database
  does: the role deletes through the function `events_delete_expired`
  (migration 0147) alone. It takes the days from the realm, never fewer than 90
  for admin events, and counts them from the database's clock. **Upgrading:** a
  deployment with one database user sees no difference. Where each role has its
  own, a `delivery` node of the previous release deletes no event once the
  migration runner has set the new rights, and its job logs an error each hour
  until the node runs the new version. No event is lost. Where you apply the
  grants by hand, apply the
  [new one and take the old ones back](https://docs.qauth.dev/operate/upgrades/#the-delivery-role-deletes-only-events-whose-retention-has-ended).
- **CI replays the protocol flows on the job's own machine** ([#568], ADR-021
  §3). `@delurio/cli` moves from 0.32.0 to 0.32.1, whose `delurio replay --here`
  also walks a flow with no screen. The `wire-suite` job uses it, so no replay
  waits for a place at delur.io any more. Only the state gallery still runs there.
- **`auth-server:keys:create` records each key it creates** ([#1842], ADR-019
  Decision 7): an `admin.change_applied` event per key and a row in the realm's
  admin audit log, by the operating-system user, in the transaction that stores
  the keys. It stores no key it cannot record, so where the roles have database
  users of their own, run it as the tables' owner, not as the signer
  ([upgrade guide](https://docs.qauth.dev/operate/upgrades/)).
- **Breaking: the auth-server image runs in production mode by default**
  ([#1843], ADR-019 Decision 9). It set no `NODE_ENV`, so a container started
  without the variable ran in development mode: without a KEK the server started
  all the same, and wrapped its keys with the development KEK that this
  repository publishes. The image now sets `NODE_ENV=production`, as the other
  server images did already. QAuth's Compose files set the variable themselves,
  so nothing changes there, nor for a run from source.
  **Upgrading:** a container that sets neither `NODE_ENV` nor a KEK does not start
  any more, and its error names `KEK`. For a trial, set `NODE_ENV=development`.
  Otherwise make a KEK and move the stored keys to it once. One that sets a KEK
  and no `NODE_ENV` starts, but allows no browser origin unless `CORS_ORIGIN`
  lists it, among other changes. The
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#the-auth-server-image-runs-in-production-mode)
  has the steps and the whole list.
- **The consoles and the developer portal tell browsers to use `https`**
  ([#1855], ADR-019 Decision 5, ADR-020 §5). Each has a host of its own, and the
  auth server's header covers only its own host and the hosts below it. They now
  send
  `Strict-Transport-Security: max-age=31536000` on every answer when their public
  URL is `https` and names no loopback host, without `includeSubDomains` and
  `preload`. `SECURITY_HSTS_ENABLED` and `SECURITY_HSTS_MAX_AGE`, the auth
  server's settings, hold for them too, and `docker-compose.yml` passes both on.
  The two consoles also send `X-Frame-Options: DENY`. **Upgrading:** browsers
  remember the header. One that opened a console over `https` does not open that
  host over plain `http`, on any port, for a year or for the time you set. Before
  you upgrade, look for plain `http` on the same host name, and for a proxy that
  adds the header itself. The
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#the-consoles-and-the-portal-tell-browsers-to-use-https)
  says how to start with a short time and how to take the rule back.
- **The consent screen also marks a new app that is known by its URL** ([#1870],
  ADR-019 Decision 6). Only an app that registered itself was marked as new. A
  client of a Client ID Metadata Document now is too, on the consent screen and in
  the account and admin consoles, for `DYNAMIC_CLIENT_BADGE_DAYS` days (30 by
  default) after the realm first stored it. Reading its document again does not
  start the count again, and nobody is asked for consent again because of the
  mark. An app that registered itself is still asked about again while it is
  marked. The notice now says that the service first saw the app a short while
  ago, which is true of both, and `newClient` in the Interaction API and the
  account API means the same. **Upgrading:** more consent screens have the notice;
  `0` turns it off, and with it the repeated questions about an app that
  registered itself. Pages of your own that show `newClient` should not say that
  the app registered itself. See the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#the-consent-screen-also-marks-new-apps-known-by-their-url).
- **CI checks the Rust advisories every day** ([#1812]). The crates of the
  native post-quantum addon were checked when a change touched it, at a release
  and by hand, so an advisory published in between went unseen. Now the daily
  dependency audit runs `cargo audit` and `cargo deny` on `main` too, and keeps
  one issue of the advisories and yanked crates it finds.
- **The images' programs cannot change themselves, and Compose takes away what
  they do not need** ([#1844], ADR-019 Decision 8). In five of the six images the
  program belonged to the user that runs it, so a fault in the process could
  change the code it runs. It belongs to root now, as the migration runner's did.
  `docker-compose.yml` and the reference distributed deployment start each QAuth
  service with a read-only file system, `/tmp` in memory, no Linux capability and
  no way to gain one. With `docker-compose.consoles.yml` the two consoles keep a
  writable file system, because Compose puts no key from `.env` into a read-only
  container. **Upgrading:** an image of your own that writes below `/app`, when
  it is built or when it runs, now fails. With the repository's Compose file,
  `docker compose cp` into a QAuth container fails too, and so does a secret
  that your override file takes from a variable. A `docker-compose.yml` you
  copied works as before, without the new settings. See the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#the-images-files-belong-to-root-and-compose-starts-them-read-only)
  and, for another orchestrator,
  [What a QAuth container can do](https://docs.qauth.dev/operate/docker/#what-a-qauth-container-can-do).
- **A release signs only in jobs that build nothing, and releases only commits of
  `main`** ([#1858], ADR-018 §6). The jobs that built the images and the native
  post-quantum binding also held the identity that signs them, so a fault in a
  build tool could have signed anything in QAuth's name. Another job now signs
  what they built, by its digest, and builds nothing. The three workflows of a
  release refuse a tag whose commit is not on `main`, and the images are built
  with one named BuildKit version. The commands that
  [verify an image](https://docs.qauth.dev/operate/images/#verify-before-you-run)
  stay the same.
- **A release says what qauth.dev has to add, and its site job is green only
  once the site shows it** ([#1837], ADR-018 §2). `release-npm` lists in its
  summary the features that are new, gone or changed since the latest release,
  and `RELEASING.md` gives the command for the same list before the tag.
  `site-rebuild` waits up to 20 minutes for the site to name the new release,
  and otherwise fails and says which one the site still shows.
- **The docs say which signatures `@qauth-labs/node` checks** ([#1871], ADR-022).
  QAuth signs an ID token and a logout token with a classical signature and, by
  default, with two post-quantum ones. The SDK checks the classical one only, and
  nothing said so. Its README, the
  [node page](https://docs.qauth.dev/sdks/node/#the-signatures-of-a-hybrid-token)
  and the verifier guide now do, and say how an app has a post-quantum signature
  checked today: with ID tokens signed in ML-DSA alone, on Node.js 24.7.0 or
  later. The SDK itself is unchanged.
- **The docs name the versions of QAuth's provider plugins that run on 0.4**:
  `0.2.0` of each. [Published images](https://docs.qauth.dev/operate/images/#qauths-provider-plugins),
  the preset page and the upgrade guide say so.
- **The admin API refuses two more faults of a sign-in plugin's configuration**
  ([#1840]), with `400`, when it is saved and when the plugin is enabled: a member
  the plugin's schema does not name, and, for an upstream provider preset, a
  member that contains the value of a secret one. Both were stored and shown in
  the clear. A provider that is on stays on until somebody saves or enables it
  again. The plugin SDK's test kits find the first in a scenario's config. The
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#plugin-configurations-are-checked-further-when-you-save-or-enable-them)
  says what to look for.
- **The reference proxy limits what one client can hold open** ([#1861], ADR-019
  Decision 8). `nginx.conf` set no limit on the requests of one client, and gave
  each 60 seconds for a header and for every pause in a body. It now answers
  `429` above 256 open requests of one client, an IPv6 client counted by its
  `/64`, and gives each 20 seconds. A worker process may have 4096 connections
  open instead of 1024, and `docker-compose.yml` lets the proxy use 1 GB of memory
  for them instead of 128 MB. **Upgrading:** people behind one address share the
  limit. Where another proxy or the container network hides the clients'
  addresses, everybody does: restore the address first, or lift the limit in
  `site/realms.conf`. An existing `site/` directory works unchanged. The
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#the-reference-proxy-limits-the-requests-of-one-client)
  says what to look at.

### Removed

- **The development seed, `pnpm nx run infra-db:db:seed`** ([#1865]). It emptied
  the realms, the clients and every table that refers to them, users included, in
  whatever database `DATABASE_URL` named, and asked nothing. It then failed: the
  library that made up the rest of its rows, `drizzle-seed`, gave them values the
  database refuses. The server creates the default realm at its first start, and
  `db:seed-oauth-clients` adds clients and deletes nothing. The
  [database library's README](https://github.com/qauth-labs/qauth/blob/main/libs/infra/db/README.md#a-client-for-local-work)
  has a small file for a client on `localhost`.

### Security

- **QAuth accepts a plain ML-DSA access token only for a resource that asked for
  it** ([#1850], ADR-022). Such a token has no classical signature, and QAuth
  issues one only for a registered resource that asked for its algorithm. But
  userinfo, the account, developer and admin APIs, introspection, revocation and
  token exchange took one for any audience, so the realm's ML-DSA key alone was
  enough to make a token for all of them. Now every audience of the token must
  be an approved resource that asks for exactly its algorithm, and a QAuth API
  never is. When the registrations cannot be read, the token is refused. Hybrid
  and classical tokens are checked as before. Userinfo also refuses a token whose
  client the realm does not hold when its `act` claim names an admin.
  **Upgrading:** QAuth issued no token that this refuses, except for a resource
  that changed since: once it gets another algorithm, or is disabled or deleted,
  its earlier ML-DSA access tokens are inactive. See the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#a-resource-that-changes-its-algorithm-ends-its-ml-dsa-access-tokens).

### Fixed

- **New recovery codes are shown after a new sign-in, whatever the page's
  address was** ([#1838], ADR-020 §1). When the account console asked for a new
  sign-in first and the page's address was long or had an unusual character, the
  person came back to the overview page: the new codes were made, the old ones
  stopped working, and nobody saw the new ones. The sign-in now comes back to
  the page that shows the codes, and no other page makes them. The key of an
  authenticator app's set-up is kept to its page in the same way.
- **Every answer of the auth server carries the security headers** ([#1854],
  ADR-020 §3). The `404` of an unknown path, the `400` and `414` of a path the
  router refuses, the `421` of a host that names no realm, the answer to a
  request that cannot be read and the Swagger UI had no
  `Content-Security-Policy`, `Strict-Transport-Security`,
  `X-Content-Type-Options`, `X-Frame-Options` or `Referrer-Policy`, and nor did
  the same answers of the admin listener. The Swagger UI under `/docs`, off in
  production by default, now gets the relaxed policy meant for it, and a rate
  limit per client address: `HEALTH_RATE_LIMIT_MAX` requests per
  `HEALTH_RATE_LIMIT_WINDOW` seconds, counted in the process's memory. A proxy
  that adds these headers to error answers itself now sends them twice, unless it
  replaces them.
- **An admin whose session ended while a page of the admin console loaded is
  sent to sign in, on every page** ([#1834]). The webhook, client, scope,
  identity provider, user, group and realm sessions pages could say that the
  admin API could not answer, with no way to sign in.
- **Breaking: the realm drift check also counts what only the realm has**
  ([#1839], ADR-019 Decision 11). `qauth realm diff --exit-code` said that the
  file matches the realm, and exited 0, while the realm held a client that
  somebody had added by hand. It now exits 4 for every item that the realm has
  and the file leaves out, in the sections the file has. The plan of an import
  names these items in the new member `onlyInRealm` of `AdminImportPlan`, by
  section and key, and its text lists them under a heading of their own, in
  `qauth realm import` too. They are what the same import would delete with
  `prune: true`; without it they stay, and the plan's digest does not cover them.
  The new flag `--partial` prints them and does not count them, for a file that
  describes only a part of the realm. Against a server that does not send the
  member, `--exit-code` says so on standard error and counts the changes alone.
  **Upgrading:** a scheduled check that is green today turns red when the realm
  holds an item its file lacks. Delete an item that does not belong in the realm.
  For one that does, put it in the file, leave its whole section out, or pass
  `--partial`. See the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#the-realm-drift-check-counts-what-only-the-realm-has).
- **Breaking: `@qauth-labs/resource-guard` follows no redirect of its
  introspection call, and warns about plain `http`** ([#1857], ADR-022 §4). The
  call carries the access token and the guard's client secret. A `307` or `308`
  sent the token on to an address nobody had set, and the answer to any redirect
  counted as QAuth's. A redirect is now an `IntrospectionError`, `503` from the Fastify
  plugin. An address of QAuth that is neither `https` nor `http` on a loopback
  name logs one warning when the guard, `JwtValidator` or
  `IntrospectionValidator` is made, and works as before. The new option
  `dangerouslyAllowPlainHttp` says that `http` is intended, as on a container
  network, and turns the warning off. The two validators take a `logger` too. A
  `pqc_signature_endpoint` in the server's metadata is held to the same rule. The
  message of an `IntrospectionError` no longer repeats the platform's error, which
  could show a password in the address to the client: it is the error's `cause`.
  **Upgrading:** a guard whose introspection address redirects, such as from
  `http` to `https`, answers `503` until you set the final address. The
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#resource-guard-follows-no-redirect-and-warns-about-plain-http)
  has a command that finds out.
- **The admin console never reviews an SMTP password the admin discarded**
  ([#1845], ADR-020 §5). On a realm's email settings, "Review the change" first
  has a new password encrypted. The page could still be edited meanwhile: after
  "Undo my edits" the review opened all the same, with the discarded password, and
  a save stored it. Now the fields, Review and Undo are locked from the press of
  Review on, on every settings screen. When the password cannot be encrypted, the
  page says so and can be edited again, with what was typed still there. A new
  password is reviewed only for the SMTP server the page shows: when another admin
  changed the server since the page loaded, the page says so instead.
- **The admin console never saves an old list of workload issuers** ([#1845],
  ADR-019 Decision 7). The service accounts page adds or removes a trusted issuer
  by saving the whole list, made from the one it loaded. When another admin had
  changed the list meanwhile, an issuer they removed could come back, and one
  they added could go away. Now the page says that another admin changed the
  issuers, opens no review, and asks to be loaded again.
- **A save that gets no answer says so** ([#1833]). When the admin console sent a
  change and no answer came back, the change may have run or not. The review
  says that now, under the changes, until the next save is sent; before, it
  looked as if nothing had been saved. The same holds when the admin API gave
  the console no answer it could read, which the console called a refusal. A new
  client whose answer is lost or cannot be read is no longer called "not
  created": the add-app wizard and the full form, in the admin console and in
  the developer portal, say that the client may already exist and lead to the
  client list.
- **No cache keeps an error or a redirect of `/oauth/authorize`** ([#1847],
  ADR-013). `/.well-known/jwks.json` and the SSF configuration document allowed
  public caching before they read their keys. When that read failed, a shared
  cache could go on answering the error for up to five minutes, or an hour, after
  the server worked again. Now only the document itself may be cached. Errors
  carry `Cache-Control: no-store`, the `404` of an unknown path and the answers
  to a request the server cannot read included, and so does every redirect of
  `/oauth/authorize`, such as the one with the code.
- **A cookie that does not decode counts as no session** ([#1847]). A session
  cookie or a wallet cookie with broken percent-encoding, such as `%zz`, gave the
  browser a `500` on every page that read it, until the person deleted the
  cookie. It is now treated like one with a wrong signature: the person is signed
  out, and the session cookie is cleared.
- **The admin and developer APIs count an object's members before they read them,
  and the admin API stops an address that sends very many bad DPoP tokens**
  ([#1867], ADR-019 Decision 8). A request with thousands of wrong members in an
  object, such as the consent texts of a scope, made one error for each, which
  kept the server busy. Now an object past its limit gets one error, and none of
  its members is read, as a list already did. An approval is filed with at most 32
  members in `params` and 32 in `query`, which had no limit. A few other objects of
  the admin API get one too, and the OpenAPI documents publish the limits on
  objects as `maxProperties`. The admin API also counts the refused calls with a
  DPoP token of each address: after 1,000 in a minute it answers `429` with
  `Retry-After` before it checks another one, a valid one included. The limit of
  100 refused calls stays, and still lets a valid token through. **Upgrading:**
  callers behind a proxy share one address, so one of them can keep the admins
  out: name a proxy in front of the admin listener in `ADMIN_API_TRUST_PROXY`
  ([#1931]), and limit each client there. See the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#the-admin-and-developer-apis-count-before-they-read).
- **The second of two deletions of a realm is refused** ([#1836], ADR-019
  Decision 7). When two approved `realms.delete` calls of one realm ran at the
  same time, each could wait for the other in the database, and one answered
  `500`. Now one deletes the realm and the other answers `403`
  `approval_required`. A deletion also waits for an approved operation of the
  realm that is running, its sandbox's creation among them, where the two could
  end the same way. A deletion or a sandbox's creation that waits longer than
  `DB_LOCK_TIMEOUT` for another change of a realm answers `503` with
  `Retry-After`, not `500`, and its approval can still be used.
- **The realm the server creates at start is not deleted** ([#1836], ADR-019
  Decision 1). `realms.delete` of the realm that `DEFAULT_REALM_NAME` names now
  answers `409`, before an approval can be filed. Once the operator realm was
  split from it, it could be deleted, and the next start created it again, empty
  and with new keys, or did not start when another realm had taken its host. To
  delete it, first point `DEFAULT_REALM_NAME` and `JWT_ISSUER` at another realm
  and restart the server
  ([upgrade guide](https://docs.qauth.dev/operate/upgrades/#the-default-realm-is-not-deleted)).
- **Every change through the admin API writes an admin event** ([#1841], ADR-020
  §3), in the transaction of the change. Most operations wrote only their audit
  row, so a webhook or an event reader missed changes of scopes, roles, groups,
  clients, resource servers, webhooks, plugins, admin roles, service accounts,
  logos, realm policies and more. Readers of admin events and webhooks get more
  events; those of today stay as they are, but for one of a mapper's patch, or
  of an order of the identity providers, that changes nothing. A change of more
  than 1,024 fields no longer fails for its event: `data.omittedChanges` says
  how many the diff leaves out.
  [Upgrade guide](https://docs.qauth.dev/operate/upgrades/#every-change-through-the-admin-api-writes-an-admin-event).
- **The cursor of the event API no longer shows the server's own counters**
  ([#1868], ADR-019 Decision 8). The `nextCursor` of `events.list` was plain
  base64url text: whoever decoded it read a transaction number and a sequence
  number of the whole server, which grow with the activity of every realm. It is
  now encrypted with the realm's `data_at_rest` key and opens only in its realm.
  The order of the events and the filters are the same, and a cursor stored before
  the upgrade still works. Nothing authenticates an old cursor, so one made up
  could still have found the counters by trial: migration 0146 records the
  transaction it runs in, and an old cursor that names a later one gets
  `400 invalid_cursor`.
  **Upgrading:** stop what reads your events before the migration runs, and start
  it again when every node runs the new release. A reader that goes on may get
  an old cursor after the migration, which no new node takes: it then has to read
  again from `earliest`. A new cursor has about 240 characters, up to 512, where
  an old one had 107 at most. Where you apply the roles' grants by hand, apply the
  new one of the `admin` role. `events.list` now needs the signer, and
  answers `503` while it does not answer, and a `data_at_rest` key in the realm:
  one made outside the admin API may lack it. The
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#the-event-apis-cursor-is-sealed)
  has the grant, and a query that finds such a realm.
- **An SSF event names the admin who acted on a person's account** ([#1842],
  ADR-019 Decision 8). When an admin revokes a consent, removes a passkey or an
  authenticator app, or signs a person out with an act-chain token, the event a
  receiver gets has the `initiating_entity` `admin`. It said `user`. A receiver
  that reads the member sees the changed value.
- **An admin event that an operation writes itself names who approved it**
  ([#1890], ADR-019 Decision 7). `admin.change_applied` names the approvals a
  change ran on, but an operation with an event of its own writes no such event:
  when two admins deleted an account, `user.deleted` did not say who approved it,
  and only the admin audit log did. Ten types now have the optional member
  `data.approvals`, in the same form: `user.deleted`, `user.session_revoked`,
  `user.enabled`, `user.verified`, `key.next_created`, `key.emergency_retired`,
  `client.suspended`, `client.suspension_lifted`, `client.first_party_changed`
  and `client.verified_domain_changed`. It is absent when the change ran on no
  approval. Shared Signals receivers do not get it.
  [Upgrade guide](https://docs.qauth.dev/operate/upgrades/#more-admin-events-name-their-approvals).
- **The admin console gives the keyboard focus back when a review closes**
  ([#1846], ADR-020 §5). After "Back to editing" the focus fell to the start of
  the page, so a person who uses a keyboard or a screen reader began again from
  the top. It now goes to the button that opened the review, or to the heading of
  its section where that button is gone or disabled. When the console closes a
  review because the page is out of date, the focus goes to the message that says
  so. Every review takes the focus when it opens; on the admins, admin roles,
  approvals, service accounts, two-admin, users and realm settings pages it did
  not. After a logo is removed, the focus goes to its upload field.
- **The account console tells two connected apps on one host apart** ([#1856],
  ADR-019 Decision 6). An app known by the address of its published details was
  shown with its host alone, unless the host was known as shared hosting, though
  many people can publish on one host. A person who wanted to remove one of two
  such apps could not see which was which. The list, the question before the
  removal and the message after it now show the app's whole address as its App
  ID, on a host of the realm's allowlist too. An app that an admin registered with
  a verified domain still shows no App ID, unless the domain is on shared hosting.
  The message after the removal of an app on shared hosting, which named the host
  alone, now names the App ID too.
- **New recovery codes wait encrypted, and Redis forgets expired access tokens**
  ([#1869], ADR-017 Decisions 8 and 10). The codes of a new set waited in Redis
  in clear until the page or the download showed them. They now wait encrypted
  with the realm's `data_at_rest` key, for that account alone, and are shown once
  as before. Also, the list of access tokens that QAuth keeps for each
  authorization code, device code and refresh token family, to revoke them on a
  replay, never lost an entry while its family was in use. It now loses the
  expired ones whenever a new token joins it. **Upgrading:** where the `signer`
  role runs on nodes of its own, upgrade those first: see the
  [upgrade note](https://docs.qauth.dev/operate/upgrades/#new-recovery-codes-wait-encrypted).
- **A linked wallet follows its account to a new address** ([#1853], ADR-009
  §1). After a person or an admin changed the address an account signs in with,
  its linked wallet signed in only under the old one, and the next owner of the
  old address could not link a wallet of their own. The wallet's row now moves
  with the address. A wallet that an issuer's claim names is not affected.
  Migration 0144 moves the rows that earlier changes left behind, and what
  writes a credential waits while it runs: read the
  [upgrade note](https://docs.qauth.dev/operate/upgrades/#a-linked-wallet-follows-its-accounts-address).
  Wallet sign-in is experimental, and off by default.
- **The status list of a wallet credential is fetched through the egress client**
  ([#1860], ADR-004, ADR-019 Decision 8). It was the one fetch with a connection
  of its own, so a list on an allowed host that resolves to a private address was
  fetched, though the docs said that it is refused. Now it is refused, unless the
  egress allowlist opens the host for the realm, and the metrics and logs name
  these calls `status_list`. A list signed with a certificate for TLS server or
  client authentication alone is refused too: a web server's certificate names the
  list's host as well, and does not make its holder a status issuer. The guides now
  say that a status list anchor should issue no TLS certificates. Wallet sign-in is
  experimental, and off by default. **Upgrading:** with it on, a credential whose
  list is on a private address, or is signed with such a certificate, is refused
  from now on. The
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#status-lists-go-through-the-egress-client)
  says how to check both and how to allow a private host.
- **Deleting or verifying an account through the admin API takes the account's
  `ETag`** ([#1835]). `users.delete` and `users.verify` ask for `If-Match`, and
  answered `412` to the `ETag` that `users.get` gave: only `*` worked. Send the
  `ETag` now to act on the account only as you read it. Once the account
  changed, the call answers `412` and changes nothing; so does a deletion once
  the account is gone. The caller needs `users.read` with `qauth:admin:read`, as
  for reading the account, and is answered `412` without it. `If-Match: *` works
  as before, and an approval still holds only for the account as it stood when
  the approval was filed.
- **The report of `qauth migrate keycloak` names a sign-in flow of your own and apps
  that registered themselves, and says less in an app's part** ([#1872]). A flow of
  your own counted as Keycloak's when it had the built-in name, such as `browser`, so
  no line said to check `signIn.mfa` when its second factor was a step the converter
  does not know. The export's own mark now decides, for each flow the realm uses. A
  client that looks as if it registered itself has a new `needs-operator` line, since
  an import stores it as one you set up: check its redirect URIs, or leave it out of
  `realm.json`. An address of an app that holds a password or a secret of the export
  now has the same words in the app's part, and the reason is in the realm's part
  alone. One with such a URL inside it, in its query for example, went into
  `realm.json` with the password: it stays out now. With `--strict`, the new lines
  count. The
  [migration guide](https://docs.qauth.dev/operate/keycloak-migration/#3-read-the-report-and-set-the-secrets)
  says how to find an app that no line names.
- **A click on the real input of a checkbox or a switch turns it on or off**
  ([#1849], ADR-020 §6). In `libs/ui` the input was one hidden pixel beside the
  box it draws, so a browser test or another tool that clicked the input hit
  something else. It now lies over its whole label, unseen. Nothing looks
  different, and a press on the label works as before. The one page that shows
  such a checkbox today is the account console's sessions page: a test of yours
  that clicks the words "Stay signed in on this browser" finds the checkbox by
  its role instead, since the input now covers them.
- **A token of another issuer is held to post-quantum algorithms QAuth does not
  know, too** ([#1852], ADR-022 §4). An issuer can name, in `pqc_algs` on its
  classical key, the algorithms that sign beside it. For an ID-JAG assertion and
  for an upstream provider's ID token, QAuth left the names it did not know out.
  A list of only such names, `["SLH-DSA-SHA2-256f"]` for example, then required
  nothing, and the token passed on its classical signature. Now a list that names
  any algorithm requires the ML-DSA signature, and an SLH-DSA name the hash-based
  one too, as in `@qauth-labs/resource-guard`. Where the token is refused because
  the issuer names an algorithm that QAuth cannot check, the log says so.
  **Upgrading:** a token of such an issuer that carries no ML-DSA signature is
  refused now. See the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#another-issuers-unknown-post-quantum-algorithms-count).
- **`auth-server:keys:rewrap` never moves keys to the published development KEK**
  ([#1852], ADR-019 Decision 9). Outside production, a host without `KEK` wraps
  under the development KEK that this repository publishes. With the variable
  forgotten, the command moved every stored key to it, which left the keys as good
  as unprotected. It now refuses that KEK as the new one in every environment,
  before it records the run or moves a key, and exits `1`. A move away from the
  development KEK works as before, and so does `--status`.
- **`auth-server:service-accounts` and `db:seed-oauth-clients` print no SQL when the
  database refuses a query** ([#1852]). They printed the failed query with its
  values, and the seed its stack too. They now say what the database answered, as
  `auth-server:keys:create`, `keys:rewrap` and `keys:retire` do, and one function
  writes that text for all of them.
- **The log says why a provider preset's configuration fails at sign-in**
  ([#1840]), such as an issuer off the preset's origins, where it said
  `(root): custom`. The text of a plugin's own check stays out of the log, since
  it may hold a value.
- **A realm-file import stores nothing that the single operations refuse**
  ([#1851], ADR-019 Decision 11). An import through the admin API could create a
  client with more than 50 scopes or redirect URIs, or with a space in a scope,
  which no request can name. It could also register a resource server whose
  access token algorithm the realm has no active key of: the token endpoint then
  answered `server_error` for each of its tokens. The dry run and the apply now
  answer `422` to both, a promotion from a sandbox included. They name every
  problem at its place in the file, and for a missing key the command that makes
  it. Only what the import writes is checked, so a client that is past a limit
  already can still be renamed. `db:seed-oauth-clients` does not change.
  **Upgrading:** correct such a file before you import it again. See the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#a-realm-file-import-is-held-to-the-limits-of-the-single-operations).
- **The caller's request id and the text of a validation error have a limit**
  ([#1863], ADR-019 §7). The public server took any id from `REQUEST_ID_HEADER`,
  of any length, into its answer and its log, while its events cut the id and its
  pages left it out. It now takes an id of at most 128 printable ASCII characters
  without a space, `"`, `<` or `>`, and makes a UUID in place of any other, so a
  request has one id everywhere. A validation error also named an unknown member
  of the body in full, however long its name. The `pointer` and the `message` of
  each problem are now cut at 500 characters, in the answer and in the log.
  **Upgrading:** a proxy that sends longer ids, or ids with other characters,
  gets the server's own id back. See the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#the-server-takes-a-request-id-of-at-most-128-characters).
- **A person whose provider sends an unusual email address gets tokens that
  work** ([#1848], ADR-002). A sign-in through an upstream provider keeps the
  address as the provider sent it, for example with a letter outside ASCII before
  the `@`, and QAuth put it into the access token. Its own check of a token takes
  only a well-formed address, so userinfo, introspection, revocation and token
  exchange refused every token of that person. Both sides now use one rule. An
  address outside it stays on the account, and the access token, the ID token and
  userinfo have neither `email` nor `email_verified`. An app that read such an
  address from the ID token no longer gets it, and finds the person by `iss` and
  `sub`. Nothing changes for an address that a token could carry before. The
  [OAuth flow guide](https://docs.qauth.dev/integrate/oauth-flow/#which-addresses-email-carries)
  has the rule.
- **The start log is right about four settings that a realm keeps for itself, and
  warns about two weak ones** ([#1864], ADR-019 §10). `ALLOW_SIGN_UP`,
  `PASSWORD_BREACH_LIST_SOURCE`, `EVENT_RETENTION_USER_DAYS` and
  `EVENT_RETENTION_ADMIN_DAYS` only seed a new realm. The log said of a set one
  that the server still applies it: an operator who set `ALLOW_SIGN_UP=false` on a
  running deployment read that, while sign-up stayed open. It now warns that the
  key is ignored, and also when its value is stricter than the realm's. Do not
  remove the two retention keys for that: they still set how long the events of a
  deleted realm are kept, and the log says so. For
  `REDIRECT_URI_CUSTOM_SCHEMES`, which the server does still apply, the log had no
  line, and now says so. Two warnings are new. One is for a `PASSWORD_MEMORY_COST`
  and `PASSWORD_TIME_COST` below OWASP's minimum for Argon2id. The other, in
  production, is for a `DATABASE_URL` with a password that QAuth's example files
  published; the
  [Docker guide](https://docs.qauth.dev/operate/docker/#postgresql) has the steps
  to change it. The server starts with both.
- **The admin console says that an empty agent mode permits no agent scope**
  ([#1811], ADR-007 §2). A client's page said that an empty "Agent mode ceiling"
  sets no ceiling beyond the client's scopes, and called the empty choice "No
  ceiling". The server does the opposite, and always did: it refuses such a
  client every `agent:*` scope. The page now says so, and that the client's other
  scopes are not limited. The empty choice reads "No agent mode", also as the
  field's default, in the review of a change before the save, and in the plan of
  a realm file's import. Only the text changed. An agent that needs an `agent:*`
  scope needs a mode that covers it.
- **The BFF example limits its sign-in routes** ([#1871], ADR-018 §6). Anyone may
  start a sign-in, and each start takes a place in the store of pending sign-ins.
  The README of `@qauth-labs/node` asks for a limit, and the example had none. It
  now takes ten requests a minute from one address on each of the two routes. An
  app made from the example, or from the Fastify code of the README, should add
  the same, and behind a proxy
  [name that proxy](https://docs.qauth.dev/sdks/node/#sign-in) in `trustProxy`.
- **An account that a sign-in plugin created may own an agent whichever process
  answers** ([#1656], ADR-015 Decision 8, ADR-020 §3). A process that serves
  only the `api` role loads no plugin, so it refused such an account with
  `access_denied` where a process with the `web` role accepted it. The check now
  reads the realm's stored settings of the plugin: it is on, and its verified
  switch is on. The `api` role reads one more column for it, with no migration.
  Where you apply the roles' grants by hand, apply it first
  ([upgrade guide](https://docs.qauth.dev/operate/upgrades/#the-api-role-reads-whether-a-sign-in-plugin-is-on)).
  The accounts of a plugin removed from the deployment, which every process
  refused before, count while the realm's settings of it are on: the guide says
  how to turn off one you no longer trust.
- **The database takes only a JSON list in a client's four older list columns**
  ([#1865], ADR-018 §5): `redirect_uris`, `scopes`, `grant_types` and
  `response_types`. The newer list columns had this check already. In a string,
  the server found every part of the text and not the entries of a list, and an
  object or a JSON `null` made it fail. QAuth writes only lists there, so only a
  row written by hand can hold another value. **Upgrading:** migration 0145 stops
  at such a row, names the client and the column, and changes nothing; the new
  version does not start until the row is corrected. Correct a `redirect_uris`
  that holds a string at once: a part of its text passed for a registered address.
  The
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#a-clients-list-columns-hold-only-lists)
  has the query that finds such rows, and the correction.

## [0.4.0] - 2026-12-30

The account console manages a person's profile, address, sign-in methods,
sessions, connected apps and security log. The admin console manages a realm's
settings, clients, scopes, token mappers, identity providers, webhooks, keys,
events and brand. The developer portal gains an add-app wizard, resource
server registration and a flow test console. QAuth serves the device
authorization grant, imports users and realms from Keycloak, and mails
security notices. First-party login on a native app's own screens is
experimental and off by default. Every image a deployment runs, and the
`qauth` command, now come with the release. It has migrations 0106 to 0142,
and security fixes, listed under Security and Fixed. Read the
[upgrade guide](https://docs.qauth.dev/operate/upgrades/) before you upgrade:

- **Breaking**: every browser sign-in runs on the ceremony app ([#709]). Run
  one behind every realm's origin, and send `/ui/*` to it, before the upgrade:
  without it every browser sign-in ends in a `404`. The auth server serves no
  page under `/ui/` any more.
- **Breaking**: the server does not start while a removed setting is set.
  Take `INTERACTION_UI_ENABLED`, `CEREMONY_APP_DEPLOYED` ([#709]),
  `ACCOUNT_CHOOSER_ENABLED` ([#658]) and the nine rate-limit keys of the
  removed routes ([#711]) out of the environment, and out of a
  `docker-compose.yml` you copied. The
  [configuration page](https://docs.qauth.dev/operate/configuration/) lists
  every removed setting.
- **Breaking**: the password routes under `/auth/` ([#711]), the old consent
  routes ([#691]) and wallet linking's JSON API ([#1497]) are gone, with the
  metric `qauth_login_attempts_total`. Move scripts to an operator-listed CLI
  client ([#656]) or a service account, and alerts to the
  `user.sign_in_failed` event.
- **Breaking**: the developer API moves to `/developer/v1-rc.1` and the
  audience `urn:qauth:aud:developer:v1-rc.1` ([#1512]). Run the migration
  runner and start the auth server back to back.
- **Breaking**: `docker-compose.yml` needs `DB_PASSWORD` and `REDIS_PASSWORD`,
  and publishes PostgreSQL and Redis on `127.0.0.1` alone. Set both, and change
  the password PostgreSQL's volume was made with, before you start it.
- **Breaking**: the auth-server image runs a bundle, so an operator command is
  `node <command>.js` in it ([#1549]), and the images are built on Debian 13
  ([#1550]).
- **Breaking** for the experimental plugin API: a plugin ships a manifest, and
  the contract is `qauth-auth-method/1-rc.1` ([#950]). A plugin built for
  `1-rc.0` stops the boot.
- **Breaking**: the realm's brute-force settings rule the sign-in failure
  ladder, within a new range ([#1603]).
- **Breaking**: an account API operation that needs a fresh sign-in needs its
  session too, so call it with the token of the sign-in's code exchange.
- **Breaking** for custom admin roles: changing a client that holds an admin
  scope needs `admins.security` too, and adding a workload issuer needs the
  permissions of the service account it names ([#526]).
- Tokens leave `auth_time` out when QAuth does not know when the person signed
  in, which can be so after a sign-in with only an upstream provider. An app
  that requires a recent sign-in asks for one then.
- The migrations can meet running nodes in a deadlock, and several hold writes
  for a moment. Where the roles have database users of their own, apply the new
  grants before the new version starts.

### Added

- **The realm's brand and its own texts on the sign-in pages, and the texts in
  the account console** ([#1599], ADR-019 Decision 5, ADR-020 forks C and F).
  What an admin saves on the Brand and Localization screens shows from the next
  page on. Every step read of the Interaction API carries the realm's logo,
  colours, font, links, strings and dark mode in `brand`; a member the realm did
  not set is left out. The logo is served from the realm's own origin at
  `/interaction/v1-rc.0/brand/logo/{sha256}`, so a changed one has a new address
  and no cache keeps the old. The realm's sign-in heading
  (`brand.strings.title`) replaces "Sign in" on the first page. The new step read
  member `textOverrides` and the new account API operation
  `GET /account/v1-rc.1/text-overrides` carry the realm's texts by locale and
  message key; a page shows QAuth's own message for one it cannot format. The
  consent, sign-out, approval and device confirmation steps carry no text
  override, and their pages ignore one. The `localization.overrides` policy also
  refuses a text for the device confirmation page or for the lines of the
  account console's connected apps that say who runs an app and whether that was
  verified, and a text no page would be sent: one with a space before or after
  it, an invisible character, or a tag QAuth's messages do not have. The error
  pages with no interaction and the account console's
  signed-out page keep QAuth's texts, and the reference pages do not apply a
  background colour or a font other than the system one yet. **Upgrading:** a
  realm that already saved a brand or an override shows it as soon as the server,
  the ceremony app and the account console are upgraded.
- **Time limits on the database's work** ([#1548]). Postgres now ends a
  statement of the auth server after 30 seconds, a wait for a lock after 10 and
  a transaction left idle after 60, so a stuck query no longer holds a pool
  connection for good: `DB_STATEMENT_TIMEOUT`, `DB_LOCK_TIMEOUT` and
  `DB_IDLE_IN_TRANSACTION_SESSION_TIMEOUT`, in milliseconds, `0` for none. Work
  on a whole table, realm or client, such as the purge of expired rows, a
  realm's deletion or sign-out and a client's suspension, gets an hour, and so
  does the end of a person's sessions. A
  connection lost inside a transaction is now logged; before, it ended the
  process. The migration runner has longer limits of its own: an hour for a
  statement, two minutes for a lock and ten for an idle transaction
  (`DB_MIGRATION_STATEMENT_TIMEOUT`, `DB_MIGRATION_LOCK_TIMEOUT`,
  `DB_MIGRATION_IDLE_IN_TRANSACTION_SESSION_TIMEOUT`). `DB_APPLICATION_NAME`
  names the server's connections in `pg_stat_activity`, `qauth-auth-server`
  unless set. **Upgrading:** a connection pooler such as PgBouncer may refuse
  the new settings, and limits set on the database or its user no longer apply
  to the server; see
  [Database time limits](https://docs.qauth.dev/operate/database-limits/).
- **A display name a person gives, as the `name` claim** ([#1094], ADR-020 §2 E).
  The claim came from the first and last name alone, which only an admin or an
  import writes, so an account made with an address and a password had none. A new
  realm's user profile schema now starts with the field `name`: optional, the
  person's to edit, at most 100 characters, one line of plain text, stored in NFC.
  Sign-up asks for it and takes it empty, a realm that sets it `required` asks an
  account with no name once at its next sign-in, and the account console's profile
  changes it. The ID token and userinfo release it under `profile` from their next
  issue on, before the first and last name, which stay the claim until the person
  gives a name. `user.profile_changed` is recorded at the hosted pages too, so the
  realm's webhooks hear of every change a person makes. The realm policy schema steps to
  `1-rc.6`: **a realm that exists keeps the profile schema it has**, with no field
  where it had none, and a realm file that leaves `policies.userProfile` out takes
  the new default. A profile field already named `name` becomes the claim. See the
  upgrade guide.
- **Experimental: `@qauth-labs/node/first-party`, sign-in on a native app's own
  screens** ([#717], ADR-017 Decision 13, ADR-018 §4). `createFirstPartyClient`
  runs a sign-in at the authorization challenge endpoint from the app's backend:
  a password sign-in, a registration, a password reset, the steps in between, a
  leg in the system browser, refresh and sign-out. It refuses to start on a
  server that does not advertise the endpoint, takes the user's address from the
  backend's own connection, allows one round at a time per app session, compares
  `iss` before it redeems a code, and never retries. With it come a JSON Schema
  of every step view, an English message for every step and error, a JSON Schema
  of the wire, three vector files under `test-vectors/first-party/` and a guide
  for backends in other languages. It is outside the stability promise until FiPA
  is an RFC, and the rest of the package never imports it. See
  [First-party sign-in](https://docs.qauth.dev/sdks/first-party/).
- **Every image a deployment runs, and the `qauth` command, with each release**
  ([#1513], ADR-018 §2, ADR-019 Decision 5). A release publishes the images
  `ceremony-app`, `account-console`, `admin-console` and `developer-portal`
  beside `auth-server` and `migration-runner`, each pushed by digest, signed,
  and attested with its provenance and an SBOM. Each reads every address when it
  starts, so one image serves any realm host. The release verifies every digest
  with the documented commands, signs people in on the reference distributed
  deployment made of the published images alone, and only then tags them; it
  never moves a version that is already tagged. The documented commands now
  name the version, so they refuse an image of another release, workflow or
  branch. The `qauth`
  command is `qauth.cjs` on the release's page, one file that Node.js 26 runs
  alone, with its SHA-256 and provenance, and `qauth --version` says which
  release it is. See
  [Published images](https://docs.qauth.dev/operate/images/) and
  [Install it](https://docs.qauth.dev/operate/realm-file/#install-it).
- **A realm's keys, and a realm-wide sign-out, in the admin API and the admin
  console** ([#1510], ADR-019 Decisions 7 and 9, ADR-020 Appendix). The **Keys**
  page, `keys.list` and `keys.get` show a realm's keys by purpose, each with its
  state, algorithm, `kid`, dates and next planned rotation, the JWKS the realm
  serves and the hybrid-signing state; never a private key. `keys.rotate` starts
  a rotation before it is due: the next key is published at once and signs only
  after `KEY_PREPUBLISH_DAYS`, and calling again answers the same next key.
  `keys.retire` retires a token-signing key that may be compromised at once, and
  says before what it ends. The **Sessions** page and `realms.sessions.list` show
  a realm's live and ended sessions, with where each client's back-channel logout
  stands. `realms.sessions.revokeAll` signs the whole realm out, or everything
  used in it since a time: the refresh tokens and unredeemed codes go at once,
  the sessions end in batches, and `realms.sessionRevocations.get` reads the
  progress. A device approved in a session the sign-out ended collects no tokens.
  Each of the three is a security operation with an approval that names exactly
  what it does, and needs two admins where the realm requires them; a realm that
  lists `keys.rotate` or a bulk sign-out now needs two for a retirement too, and
  one that lists either bulk sign-out of an account or a client needs two for the
  realm's. A rotation and a retirement run where `admin` and `signer` run in one
  process; an `admin` process without the signer still holds no private key and
  answers 503. The KEK rotation stays a host command. `user.session_revoked` has
  the new reason `realm_signed_out`. Migration 0127; with database users granted
  by hand, see the upgrade guide.
- **The person's own profile, in the account API and the account console**
  ([#698], ADR-020 §2 E and §3, ADR-019 Decision 7). The account API serves
  `GET /account/v1-rc.1/profile`, which answers the fields of the realm's user
  profile schema with the person's values, each field's rules and who edits it,
  and the person's groups; and `PATCH /account/v1-rc.1/profile`, which writes the
  values the person edits, whole or not at all, only while the profile is as the
  `ETag` in `If-Match` says. The schema's own validators check them, and each
  refused field comes back with its `reason`. A field an admin edits, a value the
  server verified, an identifier, a contact address and every claim the server
  sets itself, such as `sub` and `email`, are refused; values are stored as
  `self_reported`, never verified. A change records the new event
  `user.profile_changed`: the fields that changed, never their values, and the
  app or agent that acted. The console's profile page builds its form
  from the schema: each field's control by its type, its required mark, its help
  text and its rule, with what is wrong said under the field; it says what is
  saved and what is not, keeps what was typed when a save fails, and has the
  browser ask before the page goes with unsaved changes. The fields the person
  does not edit and their groups are read only, and each block shows only when it
  has something in it. A language picker joins the page once the console has more
  than one language, and the server keeps the choice for the person until it
  restarts. Problem details' `errors` items may carry a `reason`, in every API.
  With per-service database users, run the migration runner again: the API role
  now writes profile values. **Upgrade the auth server before the console**, whose
  profile page reads the new operation.
- **Security notices by email** ([#693], ADR-020 §3, ADR-017 Decision 7). A person is
  told at their contact address of changes to how their account signs in, now also
  when an admin deletes the account, when a passkey is set through an admin's link and
  when a sign-in asked for a new password (which records `user.password_changed` from
  now on), and of a sign-in from a browser the account had not been used in. Two notices can be
  switched off per realm, the new-device one and the one about 100 wrong recovery
  codes, with the new realm policies `notices.newDevice` and
  `notices.recoveryCodesFailed`, on the admin console's Login settings page too; the
  others always go out, and naming one is refused. A person reads what their account
  gets at `GET /account/v1-rc.1/notification-preferences`. An account with no contact
  address gets no mail and has the entry in its security log, which now also shows a
  password or authenticator app disabled after too many attempts
  (`user.credential_disabled`) and codes requested past the send ceiling
  (`user.send_ceiling_reached`). An account with no password that has a proved contact
  address gets these notices from now on. A realm that sets the new policy
  `accounts.consoleUrl` has its notices link to the security log, through
  `GET /auth/security-log` on the realm's host. Every mail takes the realm's light
  logo and colours and its English name and footer, and falls back to QAuth's own.
  `qauth_security_notices_total` counts the notices. **Every realm sends the
  new-device notice after the upgrade.** With per-service database users, run the
  migration runner again. The new docs page is `operate/security-notices.md`.

- **A client's own sign-in policy, logo and service-account roles** ([#1511],
  ADR-020 §2 B, §2 D and Appendix "Clients").
  - _Sign-in policy._ `signInPolicy` on a client holds the realm's four
    `signIn` settings (the allowed methods, MFA, passkey first and the step-up
    window), each left at the realm's or stricter. A looser one is a 422 that
    names the member. The sign-in applies the stricter of the two on every step,
    on the hosted pages, at `POST /oauth/authorize-challenge` and in the device
    flow. A browser session made for another client goes on to this one only when
    it proved a method the client allows, and MFA where the client requires it;
    refresh tokens keep working. Asking for more is a write; asking for less, or
    giving a member back to the realm, needs `qauth:admin:security` and an
    approval. A client that may ask for an admin scope keeps `passkey`.
  - _Service-account roles._ `clients.serviceAccountRoles.list`, `.assign` and
    `.remove` read and change the roles a client holds as itself. A
    `client_credentials` token carries them where a role mapper of the client or
    of a granted scope puts them. Assigning and removing are security operations
    with `roles.security`; a client without the grant, one registered from its
    metadata document and an admin service account take none (409). The
    approval of a role's deletion says how many clients hold it.
  - _Logo._ `clients.logo.get`, `.put` and `.delete` keep one PNG for a client,
    at most 256 KiB and 1024 by 1024 pixels, re-encoded by the server and served
    from the realm's host at
    `GET /interaction/v1-rc.0/client/{clientId}/logo/{digest}`. It shows on the
    client's page of the admin console alone: no sign-in or consent page shows
    a client's logo.

  The admin console has all three on a client's page. The realm file carries the
  policy as `sign_in_policy` and the roles as `service_account_roles`, and
  leaves the logo out, as it does the realm's. A client's web origins leave
  ADR-020's list and the console: no endpoint reads any, since browser apps use a
  BFF. Migration 0126 adds two tables and one nullable column. With per-service
  database users, run the migration runner's grants again: the roles read and
  write the new tables. During a rolling upgrade, nodes of the previous release
  apply the realm's policy alone, so set a client's own once every node runs
  this one.

- **Webhook screens in the admin console** ([#1509], ADR-020 §4 and Appendix,
  ADR-019 Decision 8). `/webhooks` lists a realm's webhooks with the event types,
  the state and the last result of each. An admin adds one, picks its event types
  from the published catalog and copies its signing secret, shown once; changes
  it, turns it on or off, sends it a test event and sees the answer, makes it a new
  secret and chooses how long the old one stays valid, and deletes it. A
  destination the egress check refuses shows its reason on the field. The
  Deliveries tab lists each delivery with its attempts and its next one, filters
  them by result and event type, and sends a finished one again. Every change runs
  through its diff and the step-up. New in the admin API:
  `GET /admin/v1-rc.0/realms/{realmId}/webhooks/{subscriptionId}/deliveries` takes
  `status` and `eventType`, which may be repeated, and answers each delivery's
  `eventType`; `webhooks.list` and `webhooks.get` answer `lastDelivery`, where the
  newest delivery stands, which moves no `ETag`. Migration 0125 adds the function
  `event_deliveries_read_history` and changes no table: a deployment that grants
  its database users by hand gives the admin role `EXECUTE` on it. **Upgrade the
  auth server before the console**, which needs the new members.
- **A guide for migrating from Keycloak** ([#1345]). The new docs page
  `operate/keycloak-migration.md` takes an operator from a running Keycloak to a
  QAuth realm in ten steps, from the export to turning Keycloak off, and tells each
  app's owner what changes: the issuer and the discovery URL, the client secret, the
  `sub`, the scopes to request, and the grants that are gone. It lists what does not
  carry over, with the reasons. Its tables of what becomes of each Keycloak setting
  are generated from the rules of `qauth migrate keycloak`, and a test fails when the
  page and the rules disagree.
- **Linked sign-ins in the account console** ([#1507], ADR-020 §1 and §3). A
  page under Sign-in and security, `/security/linked-sign-ins`, lists the
  accounts at the realm's upstream providers and the wallets that sign the
  person in, links another and removes one. A link runs on the realm's pages
  after a fresh sign-in and comes back to the console with the result; a removal
  asks first, needs a recent sign-in with the account's strongest factor, and is
  refused for the account's last way to sign in, with what to add first. While
  wallet sign-in is off, nothing about wallets shows. New on the server: an
  authorization request with `qauth_action=link_wallet` links a wallet and
  returns to the client, for a client of the account API's audience alone; the
  account API lists and removes wallets (`GET /account/v1-rc.1/wallets`,
  `DELETE /account/v1-rc.1/wallets/{walletId}`), gives each linked account a
  `label` (what identifies it at the provider, kept from the next link on), and
  says in `GET /account/v1-rc.1/sign-in-methods` which providers can be linked
  and whether wallets can (`linkedAccounts.providers`, `wallets`).
  `user.wallet_unlinked` is recorded for a person's own removal too, and the
  account's owner is told by email when a wallet is linked or removed. **A wallet
  link now needs a sign-in at most five minutes old**:
  `GET /interaction/v1-rc.0/wallet/link` sends an older session to sign in again
  first. **Upgrade the auth server before the
  console**, which needs the new members.
- **The person's profile details, at sign-up and at sign-in** ([#1506], ADR-020
  §2 E, §3 and Appendix). The hosted pages ask for the fields of the realm's user
  profile schema that the person edits, with the new step
  `urn:qauth:ia:profile:v1-rc.0` of the Interaction API: at sign-up, at the first
  sign-in through an upstream provider, whose claims the page starts with, once at
  a sign-in while a required field has no value, and when an admin asks. It comes
  last, before the app gets its code. An optional field can stay empty. The answer
  is checked by the schema's own validators and stored as `self_reported`, never
  verified; a refused one stores nothing and comes back with `profile_rejected` and
  each refused field. A field an admin edits is never shown, and an answer for it
  is refused. An admin may now require `complete_profile` of an account, or of every
  member of a group, once the realm's schema has a field the person edits; until
  then it is still a 409. The ceremony app's "Your details" page works without
  JavaScript. `POST /oauth/authorize-challenge` does not serve the step: it answers
  `redirect_to_web`. A realm with no such field asks nothing. With per-service
  database users, run the migration runner again: the web role now writes profile
  values.
- **Realm screens in the admin console** ([#1505], ADR-019 Decisions 1 and 11,
  ADR-020 §3). An operator-realm admin manages the deployment's realms without
  calling the admin API: `/realms` lists them, with a search and a state
  filter; `/realms/new` creates one, and says before anything is saved that the
  issuer host is permanent and that its DNS and TLS are the operator's to set
  up; a realm's page adds and removes endpoint hosts, creates the paired
  sandbox and links the two realms to each other, disables and enables the
  realm, and deletes it once its name is typed. Creating a realm or a sandbox
  and deleting a realm go through the step-up and an approval; the rest is
  saved at once after its review. A host the admin API refuses, a wildcard or
  one another realm has, comes back to its field with the reason. The operator
  realm's page offers no sandbox, no disable and no delete. In simple mode the
  pages explain the operator-realm split and show the `qauth realm split`
  command. A realm-local admin does not see the section.
- **More than a password in `db:import-users` and `qauth migrate keycloak`**
  ([#1343], ADR-017 F1d). A record may now hold the key of an authenticator app,
  the person's identities at the realm's upstream providers, required actions,
  roles, groups and values of the realm's user profile fields. All are optional.
  A record with an upstream identity needs no password: that person signs in
  through the provider, to the imported account. What the realm has no place for
  is left out and named in the report's new `left_out`, and the command then
  exits `1`; a record that would leave nobody a way in is refused. An
  authenticator app's key is sealed as the server seals its own, so a file with
  one needs the server's `KEK`. Each batch that gives roles or groups writes one
  `admin.access_imported` event with the counts, a new event type. Imported
  profile values have a source of their own, `imported`, until somebody edits
  them. The converter fills all of it from a Keycloak realm's people: composite
  roles are taken apart and groups flattened as `realm.json` has them, and a
  person whose second factor does not carry over must set one up at the next
  sign-in. Passkeys, recovery codes and consents are counted in the report and
  not imported. Migration 0123 lets the edit of a profile value replace an
  imported one.
- **Import of PBKDF2 password hashes, replaced at the first sign-in** ([#1342],
  ADR-017 F1d and question 5). `db:import-users` takes over `pbkdf2-sha1`,
  `pbkdf2-sha256` and `pbkdf2-sha512` hashes of 10,000 to 2,000,000 iterations
  beside Argon2id ones, as `$pbkdf2-sha256$i=<iterations>[,pad=<n>]$<salt>$<hash>`,
  so the old provider need not stay up for everyone who has not signed in since
  it changed its hash. A sign-in whose password was right replaces a hash weaker
  than the server's own with Argon2id: every PBKDF2 one, and an Argon2id one with
  less memory, fewer passes or fewer lanes than `PASSWORD_MEMORY_COST`,
  `PASSWORD_TIME_COST` and `PASSWORD_PARALLELISM`. **Raising one of the three now
  also moves every account to the new cost at its next sign-in.** The new hash is
  of the password's NFC form and is written only while the old one is still
  stored; the new event `user.password_rehashed` names the old format and holds
  no hash. QAuth never writes a PBKDF2 hash. The admin API names an imported
  format in a credential's new `importedHashFormat`. With
  `db:import-users --retire-imported-hashes` an operator replaces the PBKDF2
  hashes that are left with ones no password matches, so those people reset
  their password; each is recorded as `user.imported_password_retired`. Until one
  is replaced or retired, a wrong password for its account takes that hash's
  time, which shows that the account exists. Migration 0122 adds a function the
  admin role reads the format through.
- **The realm's sign-in methods, passkey-first and step-up window are applied**
  ([#1504], ADR-020 §2 B, ADR-017 Decision 4). The sign-in reads the realm's
  whole `signIn` policy on every step, on the hosted pages, at
  `POST /oauth/authorize-challenge` and in the passkey, upstream and wallet
  sign-ins. A method left out of `signIn.methods` is not offered, and an answer
  that uses one is refused, also in a sign-in that began before the change; no
  reset, sign-up, set-up link or passkey offer adds one. The first step stays
  the same for every address. `signIn.passkeyFirst: false` starts at the
  address. `signIn.stepUp.freshSignInSeconds` replaces the fixed two minutes a
  sign-in counted as fresh for `prompt=login` and a dangerous scope: from 60 to
  3600 seconds, 120 by default; `max_age` keeps its own value. Turning a method
  off deletes nothing: an account whose only method it is cannot sign in until
  the realm allows it again, and an account with a password and a passkey, in a
  realm without passkeys, needs a recovery code beside its password. The admin
  console says so before the change is saved. The operator realm keeps
  `passkey`, since its admins sign in with nothing else: a change that takes it
  away is a 422. The step a sign-in refuses for its method is audited as
  `method_not_allowed`. The realm policy schema steps to `1-rc.5`: a stored
  `signIn.stepUp.freshSignInSeconds` under 60, which nothing read, becomes 60 at
  the first boot.
- **Identity providers in the admin API, the admin console and the realm file**
  ([#714], ADR-020 §3, ADR-019 Decisions 7 and 12). An admin lists, adds,
  changes, orders, turns on and off, tests and deletes the upstream identity
  providers of a realm (`upstreamProviders.*`): generic OpenID Connect ones, and
  each AuthMethod plugin the realm configured. Until now a provider was a row an
  operator wrote. Every change is a security operation with the effect
  `credential-path`: it needs `qauth:admin:security`, the new permission
  `upstreamProviders.security` and an approval. The client secret is write-only,
  sealed before it is sent, and asked for again when the issuer or the token
  endpoint set by hand changes. A change of what a provider trusts (its issuer,
  or its key set or token endpoint set by hand) is refused while accounts are
  linked unless the same change unlinks them, and a deletion always does; each
  account records `user.upstream_unlinked`. Since the accounts may be admins',
  both need a second admin where the realm makes any operation a two-admin one.
  `upstreamProviders.test` runs discovery through the egress client and says
  what failed, and signs nobody in.
  A provider's button has a name, a place, and an icon: a built-in one, or a PNG
  the server re-encodes and the realm origin serves
  (`GET /interaction/v1-rc.0/upstream/{type}/icon/{digest}`), which the
  `upstream` step carries as `icon`. The admin console has the list with its
  order, the provider's form with the redirect URI to register, its test, its
  mappers and the installed plugins. The realm file gains `identityProviders`,
  without the client secrets; a promotion leaves a provider's issuer, client id
  and endpoints as the live realm has them until they are chosen. A provider
  that authenticates with `private_key_jwt` signs nobody in yet, and the
  sign-in page does not offer it: no operation makes its key. Migration 0124.
- **Identity-provider mappers** ([#713], ADR-020 §2 E, ADR-019 Decision
  7). A realm copies the claims an upstream provider sends into the
  attributes of the accounts that sign in through it, with the language
  of the token mappers in the other direction: a claim path, an
  attribute and one transform of the fixed list
  (`upstream_provider_mappers`, migration 0121). Every provider starts
  with mappers for `name`, `given_name`, `family_name`, `picture` and
  `locale`. They apply at each sign-in, a new account's, a known one's
  and that of an account the identity joins: a mapped value is stored
  under the provider's type as its source, never verified, and only
  where the realm's user profile schema takes it, so it replaces no
  value of the person, an admin or another provider. No mapper writes
  `sub`, `email`, a role, a group or a verified flag, and no mapped
  value finds an account. The admin API lists, reads, adds, changes and
  removes the mappers of a provider (`upstreamProviders.mappers.*`):
  each change is a security operation with the effect `credential-path`,
  which needs `qauth:admin:security`, the new permission
  `upstreamProviders.mappers.security` and an approval. Each is recorded
  as `admin.change_applied`, whose `operation` now takes a camelCase id,
  as the permission catalog does. The admin console has them on a
  provider's page, and the realm file in `identityProviders` ([#714]).
- **People in `qauth migrate keycloak`, and accounts that keep their `sub`**
  ([#1341], ADR-017 F1d). The converter writes `users.jsonl`, a file for
  `db:import-users` that only its owner can read, with a record for each person
  QAuth can import: the address and whether it was verified, the names, the
  hash of the password and whether the account is disabled. Each keeps the id
  they have in Keycloak as their `sub`, so an app changes the issuer alone;
  `--new-ids` gives them new ones. Argon2id and PBKDF2 hashes carry over,
  a PBKDF2 one with the padding of `--keycloak-max-padding-length` ([#1342]). The report has a line for everyone who
  is not in the file: no address, a shared one, a directory's account, no
  password, or a hash QAuth does not take. A client whose `client_id` is a person's id is not
  converted. For any source, a record of
  `db:import-users` may now carry `id`, `first_name`, `last_name` and
  `enabled`. An `id` that an account of any realm has, that a deleted account of
  the realm had, or that is an app's `client_id`, is refused as `id_in_use`. A
  job that requires an action of every member of a group now also reads the
  accounts that join while it runs with an id that comes before the ones it
  has read.
- **Identity providers in `qauth migrate keycloak`** ([#1339], ADR-020 §3). The
  converter fills the realm file's `identityProviders`: each provider of the type
  `oidc` or `keycloak-oidc`, with its issuer, client id, scopes, name, place and
  verified switch, and the mappers that copy a claim to an attribute, with the
  profile fields they write. The client secret stays in the export, and the report
  gives the redirect URI to register at each provider. A provider that Keycloak may
  keep people out of by a rule QAuth does not have, such as `linkOnly`,
  `filteredByClaim` or a first sign-in flow of your own, is written turned off. One
  without an issuer, with several or at a private address stays out with the reason.
  Google, Microsoft, Apple and GitHub are left to their plugins, and SAML and other
  types are reported. So are the mappers that give a role, a group or a fixed value,
  which no mapper of a provider writes. The links of people whose id at the provider
  a mapper replaced (`BROKER_ID`) no longer carry over, since it is not their `sub`.
- **Client scopes and protocol mappers in `qauth migrate keycloak`** ([#1340],
  ADR-020 §2 E). The converter fills the realm file's `scopes` and `mappers`,
  and each client's `scopes`. The client scopes of the export become entries of
  the catalog with their consent text, open to the clients that had them;
  Keycloak's internal ones are dropped, each with its reason. The attribute,
  property, group, role and hardcoded claim mappers become token mappers, with
  the profile fields they read. Script mappers, audience mappers and those that
  write a claim QAuth keeps for itself are reported and not converted. The report
  tells each client which scopes its app must now ask for: Keycloak gave its
  default client scopes without a request, and QAuth grants only what is
  requested.
- **Roles and groups in `qauth migrate keycloak`** ([#1338], ADR-020 §2 D).
  The realm file it writes now has `roles` and `groups` sections. A composite
  role becomes a plain role, and each group that carries it carries every role
  within it. The default roles become the default group `default-roles`, and
  Keycloak's default groups stay default ones. A group of Keycloak's tree
  becomes a flat group named by its path with a `:` for each `/`, so
  `/staff/admins` is `staff:admins`, with its single-valued attributes: an app
  that checks a group's name must learn the new one. The report has a line for
  each, and names what nobody gets: a name QAuth does not take, or a role of a
  client that is not in the file. People are not converted yet.
- **DPoP at the first-party endpoint, on by default** ([#716], ADR-017
  Decisions 10 and 14, phase F3). With `DPOP_ENABLED` on,
  `POST /oauth/authorize-challenge` takes a `DPoP` proof instead of refusing the
  header. The `auth_session`, the code and the access tokens of a
  `native_backend` client are bound to the proof's key: another key can neither
  go on with the sign-in nor redeem the code, the access token carries `cnf.jkt`
  and `token_type` is `DPoP`. A proof of such a client carries a nonce of the
  realm, there and at `/oauth/token`: without a current one the answer is the new
  error `use_dpop_nonce`, with the nonce in `DPoP-Nonce`. A refresh token stays
  bound to the client. The seed manifest, an import and the admin API mark a
  `native_backend` client `dpop_bound_access_tokens` unless the operator says
  `false`, a security operation recorded in `client.first_party_changed`
  (`dpopBound`) with the written reason. Each boot names the `native_backend`
  clients whose tokens are Bearer tokens, all of them while `DPOP_ENABLED` is
  off. A client already stored keeps its setting, but a manifest that does not
  name the member now switches it on: see
  [the upgrade notes](https://docs.qauth.dev/operate/upgrades/#first-party-native-backends-use-dpop-by-default).
- **Import of users from another identity provider** ([#648], ADR-017
  Decision 12). `db:import-users` creates password accounts in a realm from a
  file of JSON records, directly on the database, and takes over their Argon2id
  hashes, so people sign in with the password they already have. A record with
  any other hash is refused and listed in the report; that person signs in
  through upstream OpenID Connect. The address is verified only when the record
  says the source proved the account's identity; without it the account is
  unclaimed. The report maps the source subject of each imported account to its
  new `sub`, and never names the account of an address registered here before.
  The accounts are written in batches of one transaction each, each account with
  a new admin event, `user.imported`, that holds the source subject and never
  the address or the hash. `--dry-run` writes only the report. One import runs
  in a realm at a time. A rerun changes no account, skips a record whose account still holds
  its address, and reports a record that now says otherwise about the identity's
  proof. An account that was deleted or changed its address is recognised only by
  its source subject, for as long as the realm keeps its admin events. The guide
  is "Migrating users".
- **`qauth migrate keycloak`** ([#1337], ADR-018 §5). Converts an export of a
  Keycloak 24, 25 or 26 realm into a realm file with its `policies` and
  `clients`, and a report, `report.md` and `report.json`, that says what
  became of every element of the export: `mapped`, `changed`, `dropped`,
  `unsupported`, `needs-secret` or `needs-operator`, grouped by client. It
  works offline, on a file or a directory of `kc.sh export` or on a partial
  export of the admin console. No secret reaches a file: the report names
  each one. Wildcard redirect URIs are refused, since QAuth compares redirect
  URIs exactly. `--strict` exits with the new code 5 when something is
  `unsupported` or `needs-operator`. Identity providers and users are reported,
  not converted yet.
- **The ceremony app's device code screens** ([#661], ADR-020 §3, ADR-019
  Decision 6). The bundled ceremony app can now approve a device
  authorization. "Enter the code from your device" takes the code in one
  field, in any case, with or without the dash, and gives a wrong, an expired
  and a used code one message. "Is this your device?" is always asked, also
  after `verification_uri_complete`: it warns first, then shows the code, the
  app as the consent page does, and when and where the request came from, or
  that the location is unknown. "Continue" stays off until the page has
  loaded that, also when the load failed. The consent page follows every
  time, and the result pages say how it ended. The two steps' interactions
  no longer expire with the device's codes, so an answer given just after
  they did ends on the page that says so, not in a `410`. No page has the code
  in its URL, and all of them work without JavaScript: a new read,
  `GET /interaction/v1-rc.0/{interactionId}/device-details`, serves the
  location, the network and the user agent as plain text to the browser that
  holds the flow cookie.
- **The ceremony app's account chooser** ([#658], ADR-020 §3, ADR-019
  Decisions 3 and 6). `prompt=select_account` shows "Choose an account": the
  accounts signed in on this browser, each with whether the browser used it
  last. Choosing one goes on with the request, with no password asked. "Sign
  out of this account" beside each one ends that account's session in this
  browser, records `user.signed_out` and shows the list again with the
  others, or the sign-in when none is left. "Use another account" starts the
  sign-in and ends no session. The page's script reads the list with the flow
  cookie, so the app's server never has it; without JavaScript the page says
  so and offers "Use another account". An answer to the `select_account` step
  of the Interaction API takes `decision`, `select` (the default) or
  `sign_out`.
- **Wallet sign-in and wallet link on the ceremony app** ([#620],
  ADR-019 Decisions 5 and 6, ADR-013). The wallet pages are steps of the
  Interaction API (`wallet`, `wallet_link`, `wallet_presentation` and
  `wallet_result`, all `v1-rc.0`), which the ceremony app draws with the
  words they had. The sign-in's first page offers "Sign in with your
  wallet" while wallet federation is on, a verifier profile is selected
  and a credential type is set. A page asks how the wallet stands at
  `GET /interaction/v1-rc.0/{interactionId}/wallet-status`, and
  `GET /interaction/v1-rc.0/{interactionId}/qr-code` also draws the
  request's QR code, for a request of up to 1,059 bytes (2,331 before; one
  sent by value takes about 700). The wallet brings the browser back to
  `GET /interaction/v1-rc.0/wallet/return`, with the Response Code and the
  `__Host-qauth_wallet_flow` cookie as before, and
  `GET /interaction/v1-rc.0/wallet/link` starts a link for a signed-in
  person. No wallet page has a return address in its URL.
- **Deleting one's own account** ([#692], ADR-018 §3, ADR-020 §3,
  ADR-019 Decision 7). The account console's sign-in and security
  section links to a page that says what goes with the account (its
  sessions, connected apps and ways of signing in and, for a developer,
  the apps and API keys it owns) and what stays. The person types a
  word and confirms in a dialog, after a recent sign-in with the
  account's strongest factor; the browser then ends on a signed-out
  page that says the account is deleted. The account API serves it as
  `GET` and `POST /account/v1-rc.1/deletion`. One transaction ends every
  session, queues a back-channel logout to each app that has a logout
  URI and deletes the account with every row keyed to it, its refresh
  tokens included, and the developer clients and API keys it owns; a
  resource server it registered stays, with no owner. Audit records and
  events keep the account's id, `user.deleted` names the person as its
  actor, and a last "your account was deleted" mail goes to the
  account's address, if it has one. An act-chain token is refused, and so
  is one whose browser session has ended since the sign-in. A new
  realm policy, `accounts.allowSelfDeletion` (**on by default**, for
  existing realms too), keeps deletions for an admin when off: the
  operation answers `403 disabled_by_realm` and the page says to ask the
  administrator. An admin's account, and one that owns the client of a
  service account, are never deleted this way (`409 conflict`). Migration
  0120 adds the two database functions that hold the rule and the
  deletion.
- **The account console's connected apps** ([#691], ADR-020 §1 and §3,
  ADR-019 Decision 6). The page lists the apps the person let use their
  account, the newest first, 50 a page. Each leads with what the server
  verified, as the consent screen does: the app's host, its registrable
  domain in bold, or "Unverified app"; the name the app gave itself
  comes after and is marked as such, with a warning on a shared hosting
  address and a notice on an app that registered itself recently. It
  says what the app may do and when it was last allowed. "Remove
  access", behind a confirmation dialog, ends the consent with the
  refresh tokens the app holds for the account; an access token it
  already holds works until it runs out. No recent sign-in is asked, as
  the change only takes access away. `GET /account/v1-rc.1/consents`
  now carries the app's display data as `client`, by the client display
  rules: how it was registered (`kind`), its verified domain, the name
  it declared and whether it is new.
- **Changing the sign-in address and the contact address** ([#690],
  ADR-020 §3, ADR-017 Decision 5, ADR-002). The account console's
  profile shows the address the person signs in with and their contact
  address, and its address page changes either after a recent sign-in
  with the account's strongest factor. An 8-digit code goes to the new
  address alone, through the capped sender, and the old address stays
  shown until the code is checked. A new address that is another
  account's sign-in address gets the same answer, in body and in
  timing, as a free one; that account's owner gets the "account
  already exists" notice and no code goes out, and accounts are never
  matched or linked by address. Once the code is checked, a password
  account's new address replaces the old one in one transaction,
  verified on the password and on its email attribute, with the old
  address's verification tokens and any set-up or reset link (the
  `users_change_own_password_identifier` function, migration 0119);
  its other sessions and refresh tokens end, the one the change was
  made in staying, and the old address gets a notice no realm switches
  off. An account without a password adds or replaces a verified
  contact address the same way, which is no identifier and ends no
  session; a set-up or reset link an admin sent to the old address
  stops with it. The account API and the admin API read the contact
  address by one rule: the password's address, else the address of the
  account's set-up or reset link, else the one the person proved
  (`users_own_contact_address` and `users_change_own_contact_address`,
  migration 0119). The account API serves it as `GET /account/v1-rc.1/addresses`,
  `POST /account/v1-rc.1/address-change` and `POST
  /account/v1-rc.1/address-change/confirm`; the fifth wrong code ends a
  change, and an address another account's password took meanwhile is
  `conflict`. A new realm policy, `accounts.allowIdentifierChange` (on
  by default), keeps sign-in address changes for an admin when off;
  the contact address stays the person's to change. An admin changes
  their own address this way too, and then approves nothing for 7
  days. `user.identifier_changed` now records the person's change as
  well as an admin's.
- **The account console's security log, device recognition and "This
  wasn't me"** ([#689], ADR-018 §3, ADR-020 §3). The security log page
  lists the person's own sign-ins, new devices, wrong authenticator
  codes after a right password, ended sessions and security changes,
  the newest first, 20 a page, with a filter by kind; each entry the
  person caused says when, the device its browser named, the
  approximate location from the server's offline location database and
  the app it concerns, never the address, and one an admin caused names
  no admin's browser or place. It keeps the realm's user event
  retention, 90 days by default. The account API serves it as `GET
  /account/v1-rc.1/security-log`, built from the event store through
  the contract's allowlist of event types. Every browser sign-in now
  recognises the browser by a signed `__Host-qauth_device` cookie that
  holds a random device id; the account keeps only a SHA-256 of the id
  bound to the account, and a browser it has not seen is a "new device"
  entry (`user.new_device_seen`). "This wasn't me" on a sign-in, behind
  a confirmation dialog, ends the session it started with the refresh
  tokens its sign-in opened, found by the sign-in's time even once the
  session is purged, makes the account's next sign-in ask for a new
  password, and records `user.sign_in_reported` (`POST
  /account/v1-rc.1/security-log/{entryId}/report`); the sign-in the
  console's own token came from, by its `sid` or, once refreshed, its
  `auth_time`, is not reportable. The new password is asked
  at every browser sign-in. An account with no
  address sees its log too. `user.signed_in` now names the session it
  started (`sid`) and when the person proved who they are
  (`authenticatedAt`), and `user.sign_in_failed` the refused step
  (`step`).

- **The account console's authenticator app and recovery codes**
  ([#687], ADR-020 §3, ADR-017 Decision 8). The authenticator app page
  sets up an app after a recent sign-in with the account's strongest
  factor: it shows a QR code, which the console draws on its server
  from the enrolment's `otpauth://` URI and the page shows inline, the
  key as text with a copy button, and a field for the first code; the
  account API binds the app only once that code is checked, so a wrong
  code binds nothing, and sends the "authenticator app added" notice.
  An account's first factor beyond its password is shown its first
  recovery codes, once. Remove asks first in an alert dialog; the
  account API refuses the last second factor the realm requires and
  sends the "authenticator app removed" notice. The recovery codes
  page says how many codes are left and when they were made, warns
  when few or none are left, and makes a new set behind an alert
  dialog: the old codes stop working at once, the new ones are shown
  once, to copy, download or print, and the "recovery codes
  regenerated" notice is sent. The secret and the codes travel only in
  the console's `no-store` action answers and stay in the page's
  memory, never in an address, a server-rendered page or a log. A
  first code is never kept across a new sign-in: a confirmation whose
  sign-in grew too old is refused, and the page offers to start again.
  A change kept for a new sign-in, on every page of the console, is now
  resumed only in the browser that kept it, never by another session
  of the same person's.
  No mailed code is asked for a first factor, as ADR-017's amendment
  of 2026-11-08 has it.

- **The account console's passkeys** ([#686], ADR-020 §1 and §3,
  ADR-017 Decision 8). The passkeys page lists the person's passkeys,
  the newest first: each one's name, whether it syncs to their other
  devices, where it is kept when the realm knows it, when it was added
  and when it last signed in. "Add a passkey" sends the person to the
  realm's passkey set-up through the console's sign-in with
  `qauth_action=setup_passkey`: the realm signs them in afresh, has
  their device create the passkey, shows the account's first recovery
  codes when it is its first factor beyond its password, and sends the
  "passkey added" notice; back on the page, the new passkey is named,
  or the page says none was added. An unclaimed account adds none.
  Rename opens a dialog and asks for a sign-in of the last five minutes
  with the account's strongest factor, which the console reads from its
  ID token, then renames under the passkey's entity tag. Remove asks
  first in an alert dialog; the account API asks for the recent sign-in
  itself, refuses the account's last way to sign in and the last second
  factor the realm requires, and sends the "passkey removed" notice.
  Both dialogs keep the focus while open and give it back when they
  close. No mailed code is asked for a first passkey, as ADR-017's
  amendment of 2026-11-08 has it.

- **The account console's sessions, and sign out everywhere** ([#688],
  ADR-020 §3). The sessions section lists where the person is signed
  in, the most recently used first: each session's device, its
  approximate location (or Unknown), when it signed in and when it was
  last active, with this browser's session marked. One session ends at
  once; "Sign out everywhere" asks first in a dialog that keeps the
  focus and gives it back, and can keep this browser signed in. None of
  them asks for a recent sign-in. Signing out everywhere ends every
  session and every refresh token of the account, tells each app with a
  back-channel logout URI, and signs the console out; keeping this
  browser, the console signs in again through it. The account API's
  session list gains each session's approximate `location` (`country`
  and, where known, `region`), read from the offline database
  `DEVICE_LOCATION_DB_PATH` names, which the device code-entry page
  already reads; the address stays out of the answer.

- **The account console's sign-in methods overview and password change**
  ([#685], ADR-020 §3, ADR-017 Decision 8, ADR-019 Decision 7). The
  sign-in and security section shows every way the person signs in,
  each with its status and an action: the password with when it last
  changed, passkeys (an empty state that suggests adding one where the
  realm offers them), the authenticator app and the recovery codes, the
  last three linking to their own pages, which stay empty until #686
  and #687. A passkey-only account has no password block. The password
  change takes the current password and a new one, shows the realm's
  length rule first, and says a wrong current password, or each reason
  a new one was refused (too short or long, listed, too weak, breached),
  under its field. A change signs the person out everywhere else and
  ends every refresh token of the account, the console's own too, so
  the console signs in again through the realm's session and then says
  the password changed. The account API's sign-in methods read gains
  the realm's password length rule (`password.minLength`,
  `password.maxLength`) and whether the realm offers passkeys
  (`passkeys.available`).

- **Token mapper operations and screens** ([#704], ADR-020 §2 E,
  ADR-019 Decision 7). The admin API lists, reads, adds, changes and
  removes a realm's token mappers (`mappers.*`): a mapper is attached
  to a client by its `client_id` or to a catalog scope by its value,
  and never moves. Adding, changing and removing one are security
  operations with the effect `token-content`, which need
  `qauth:admin:security`, the permission `mappers.security` and an
  approval that shows the mapper whole; `qauth:admin:write` reaches
  none of them, through a custom role either. The server refuses a
  reserved claim itself, before an approval is filed, whoever calls.
  `mappers.dryRun` runs one mapper for an account of the realm through
  the claim step and answers the claims it adds, never a token. The
  admin console edits a client's and a scope's mappers on a Mappers
  tab, refusing a reserved claim before the call with the list shown,
  through a diff and a passkey approval, and dry-runs one for an
  account; the realm file holds them in its `mappers` section.

- **The resource server approval queue in the admin console** ([#705],
  ADR-020 §3, ADR-019 Decision 7). `/resource-servers` lists a realm's
  resource servers, leading with the queue of those waiting for an
  admin, each with its status and the developer who registered it, and
  filters them by status; `resourceServers.list` takes `?status=` for
  it. A resource server's page approves or rejects one waiting,
  disables one in force or approves one again, changes its name, its
  scopes and who may ask for them, and deletes it, each through its
  diff and the passkey approval of a security change; the developer is
  told by mail when theirs is approved or rejected. Its resource
  indicator stays as registered. `/settings/resource-servers` edits the
  realm's `resourceServers.approvalRequired` policy: turning it off is a
  loosening security change.

- **Token mappers** ([#703], ADR-020 §2 E). A realm turns an account's
  data into the claims of its tokens with mappers attached to a client,
  for every token of the client, or to a scope of its catalog, for a
  token that scope was granted to (`token_mappers`, migration 0117).
  Five types: an attribute of the user profile schema, the account's
  realm or client roles, its groups, a constant value, and an audience
  mapper, which adds a resource the realm registered and approved to
  the access token's `aud` when the request named no resource, and
  which the consent step lists. The authorization code, device code,
  refresh, token exchange and JWT bearer grants and the userinfo
  response apply them through one claim step, reading the mappers and
  the account again each time. A mapper never writes a claim the
  server sets itself (`sub`, `email`, `sid`, `aud`, `scp`, `events`
  and the rest),
  checked when it is saved and again when it applies, never replaces a
  claim the server set, and no mapper output is used to find an
  account. There are no script mappers. The mapper language,
  `@qauth-labs/shared-claim-mappers`, also holds the direction the
  identity-provider mappers (#713) need.

- **A flow test console in the developer portal** ([#715], ADR-008,
  ADR-019 Decision 11). `/flow-test` runs the authorization code flow
  with PKCE against one of the developer's own clients, a step at a
  time: the request, the realm's answer with its `state` and `iss`
  checks, the code exchange, and the access and ID tokens, decoded in
  the browser and labelled as test tokens. The portal's server runs the
  flow and refuses a client whose effective environment the realm does
  not let the console run, at the start and again before the exchange:
  a live realm runs development and staging clients, its paired sandbox
  production clients too, so the console never mints a live realm's
  production tokens. `state` and the code verifier stay on the portal's
  server, a confidential client's secret is pasted for one run and kept
  nowhere, and the tokens go to the page once. The developer API's new
  `developer.realm.get` (`GET /developer/v1-rc.1/realm`) reads the
  developer's realm: its issuer, whether it is a sandbox, its pair and
  `flowTestEnvironments`. `PORTAL_TWIN_URL` names the other realm's
  portal, which the page's Sandbox/Live switch links to.
- **One search box and a token inspector in the admin console and the
  developer portal** ([#607], ADR-020 §5 criterion 3, ADR-019 Decision 9).
  The admin API's `search.run` (`GET
  /admin/v1-rc.0/realms/{realmId}/search?q=`, `users.read`) finds a realm's
  accounts by name or address, a session by its `sid`, and, for a caller
  with `clients.read`, its clients by name or `client_id` and a revoked
  access token by its `jti`; `tokens.inspect` (`POST
  /admin/v1-rc.0/realms/{realmId}/tokens/inspect`, `clients.read`) reads a
  pasted JWT: its type, the realm key that signed it (`kid`, algorithm,
  purpose, state), its subject, client, audience, scopes, `jti`, `sid`,
  times, whether it or its session was revoked, and whether the realm still
  verifies tokens with its key. The signature
  is verified against the realm's own keys, retired and compromised ones
  included, and the issuer must be the realm's: any other token is answered
  `{ "issuedByRealm": false }` and nothing of what it claims. The developer
  API's `developer.search.run` (`GET /developer/v1-rc.1/search`) and
  `developer.tokens.inspect` (`POST /developer/v1-rc.1/tokens/inspect`)
  answer the same for the caller's own clients alone; any other token,
  another developer's or another realm's, is 404. Inspection is limited per
  caller (`TOKEN_INSPECT_RATE_LIMIT`, 30, over `TOKEN_INSPECT_RATE_WINDOW`,
  60 seconds), and a query that reads as a JWT is refused, so a token never
  reaches a URL; the raw token is never logged, stored or answered, and the
  `q` parameter is censored in logged URLs. The denylist entry of a revoked
  access token now names its realm and client, which the search reads; an
  entry written before this release is still honoured, and not found by the
  search. `@qauth-labs/ui/interactive` gains `CommandPalette`, on React Aria
  Components, opened with Ctrl+K or ⌘K, used with the keyboard alone, its
  results grouped and announced, and `TokenInspector`, a paste box and its
  result panel, with a slot for the Authority Tree ([#723]). The console's
  and the portal's headers carry the palette, a link to their `/search`
  page without JavaScript, and their `/token-inspector` page.
- **The authorization challenge endpoint of OAuth 2.0 for First-Party
  Applications, experimental** ([#646], ADR-017). `POST
  /oauth/authorize-challenge` serves an operator-flagged `native_backend`
  client, server to server, while `FIRST_PARTY_LOGIN_ENABLED` is on, and
  discovery lists it as `authorization_challenge_endpoint` only then; off, the
  route does not exist. Every request authenticates its client, with a
  `private_key_jwt` assertion that carries `iat`, lives at most 60 seconds and
  names the end user's address in `qauth_end_user_ip`; a browser's request, a
  `DPoP` or `OAuth-Client-Attestation` header and a repeated parameter are
  refused, and any other client is `unauthorized_client`. Its rounds drive
  the sign-in engine ([#665]), and the switch boots in any environment since
  the end-to-end suite of ADR-017's first phase passes ([#666]).
  `FIRST_PARTY_BACKEND_PEERS` and
  `FIRST_PARTY_BACKEND_PEER_RATE_LIMIT` give the listed first-party backends
  a per-minute cap of their own at the endpoint, `/oauth/token` and
  `/oauth/revoke`. Three event types (`authorize_challenge.*`) and the
  `qauth_first_party_steps_total` counter record its answers. See
  [First-party login](https://docs.qauth.dev/integrate/first-party-login/).
- **The `auth_session` handle of the authorization challenge endpoint,
  experimental** ([#647], ADR-017 Decision 6). The rounds of one first-party
  sign-in are linked by a 256-bit handle that QAuth stores only as its
  SHA-256 in Redis. A round takes it once (`GETDEL`), only for the client it
  is bound to, and its answer binds a new one: another client's handle is
  `invalid_session` and leaves the owner's sign-in alive, a spent handle
  replayed by its own client while the sign-in is live ends it, and one of a
  completed or expired sign-in is `invalid_session` with no replay alarm. A
  sign-in lives `FIRST_PARTY_AUTH_SESSION_TTL` seconds from its first round
  (600 by default, at most 900), takes at most 10 rounds and 3 wrong answers
  per step (5 per email code), and a password reset or the end of an unclaimed
  account ends every live one of the account. The endpoint takes a presented
  handle after the end-user address, answers `503 temporarily_unavailable`
  when the store fails, and, until it drives the sign-in engine ([#665]),
  ends the taken sign-in and answers `redirect_to_web`; only a `403
  insufficient_authorization` or a `429` may carry a handle. No answer hands
  one out before those steps, and `FIRST_PARTY_AUTH_SESSION_TTL` takes
  effect from then. Two event types,
  `authorize_challenge.session_rejected` (by reason, `replay` among them) and
  `authorize_challenge.end_user_ip_changed`, record what happens to it, by a
  transaction id, never the handle; `auth_session`, `new_password` and
  `webauthn_response` join the logger's redacted fields.
- **The OAuth 2.0 device authorization grant** ([#659], RFC 8628, ADR-018
  §3). `POST /oauth/device_authorization` starts a device authorization for a
  client that holds `urn:ietf:params:oauth:grant-type:device_code`, public
  clients included; any other client is `unauthorized_client`. It answers a
  device code of 256 random bits, a user code of 8 characters of
  `BCDFGHJKLMNPQRSTVWXZ` shown as `XXXX-XXXX`, the realm's `{issuer}/device`
  as the verification URI, `expires_in` (`DEVICE_CODE_LIFETIME`, 300 seconds
  by default) and `interval` (`DEVICE_CODE_INTERVAL`, 5 by default). QAuth
  stores both codes in Redis only as their SHA-256, with the request's
  address, user agent and start time. The token endpoint's device grant
  answers `authorization_pending`, `slow_down` (the interval 5 seconds longer
  for that poll and every later one), `access_denied` and `expired_token`; an
  approval issues its tokens once, and a device code presented again while
  its record is kept, until 15 minutes after the codes expire, revokes the
  refresh family it started (`token.family_revoked`, reason
  `device_code_replay`) and puts the access tokens recorded for it on the
  denylist, best-effort: one whose recording failed stays valid until it
  expires. A device code a refusal spent,
  which issued nothing, is `invalid_grant` with reason `device_code_spent`.
  The endpoint is rate-limited per address (`DEVICE_AUTHORIZATION_RATE_LIMIT`)
  and per confidential client (`DEVICE_AUTHORIZATION_CLIENT_RATE_LIMIT`) over
  `DEVICE_AUTHORIZATION_RATE_WINDOW`; a public client is counted per address
  alone, since anyone may send its `client_id`. Operators give a client the grant
  through the admin API and developers in the developer portal; dynamic
  registration and CIMD documents cannot, for the remote phishing of RFC 8628
  §5.4. A client that holds it with `refresh_token` and without
  `authorization_code` needs no redirect URI; the developer portal sends no
  response type for such a client.
  Discovery lists `device_authorization_endpoint` and the grant. Migration
  `0108` adds the grant to the `grant_type` type. The code-entry page that
  approves a device authorization is the next entry ([#660]).
- **The device code entry at `{issuer}/device`, with the device-code phishing
  controls** ([#660], RFC 8628 §3.3, §5.4, ADR-020 §3). The verification URI
  starts an Interaction API interaction and answers `303` to its ceremony page
  with the interaction id alone: the `user_code` of `verification_uri_complete`
  moves into the interaction and is never in a ceremony URL, and the page
  sends no `Referer`; `user_code` joins the logger's redacted query
  parameters. A browser with no session signs in first, carrying the code.
  The new steps are `device_code`, where an unknown, an expired and a used
  code get the same `invalid_user_code`, and `device_confirm`, always asked,
  after `verification_uri_complete` too: it shows the code to compare with the
  device, when the device asked, its user agent, and the approximate location
  and network of its address, read from offline MaxMind DB files the operator
  names (`DEVICE_LOCATION_DB_PATH`, `DEVICE_NETWORK_DB_PATH`, unset by
  default) with no call to an outside service; without them the location is
  unknown. DB-IP's IP to City Lite and IP to ASN Lite, under CC BY 4.0 with a
  credit to DB-IP, are the databases documented and tested against. The
  consent step follows every time, even for a client that may skip consent
  elsewhere. Code entry has hard stops over 15 minutes: 5 entries of one code,
  and 10 failed entries per browser session, 20 per account and 20 per address
  (an IPv6 address by its /64), refused with `429` and `Retry-After`; each
  entry is counted before the code is looked up, so entries sent at once
  cannot pass a limit together. An approval or a denial uses the code once and
  unblocks the polling device; a cancel decides nothing. Every outcome is
  audited: `consent.granted` or `consent.denied` for a decision, with
  `step_up.required` and `step_up.elevated` as at the authorization endpoint,
  `authorization.failed` for a refusal (reasons such as `user_code_invalid`,
  `user_code_entry_throttled`, `device_authorization_ended`,
  `device_client_unusable` and `consent_scope_mismatch`), and
  `interaction.cancelled` for a cancel. A decision is published to the polling
  device only once its events, and for an approval the remembered grant, are
  committed, so a device never acts on a decision whose records are missing.
  The browser ends on `GET /device/status`, or on the realm's ceremony error
  page with the new code `device_finished`; the interaction events carry the new
  purpose `device`. The code entry runs on a ceremony app that serves
  `/ui/interaction/{id}`, as the reference proxy routes it; the bundled ceremony app's screens for both
  steps are the entry of [#661] above. The distributed reference deployment's proxy sends
  `/device` and `/device/status` to the web nodes.
- **Developer tokens for scripts through an operator-listed CLI client**
  ([#656], ADR-017 Decision 12). `POST /auth/login` is removed ([#711]), and
  this is what scripts use in its place: a public client on the code flow with
  PKCE and a loopback redirect, which the operator lists in the seed manifest
  with the developer API's audience and `management_api_access: true`. The
  script names the developer API's audience as the `resource` of its
  authorization request. The developer API reads that audience; the
  deprecated `/api/clients` and `/api/consents` and a dynamic registration's
  attribution (`assertManagementToken`) also need the flag, with every other
  check they make of the portal's: the developer API's audience alone, no
  delegated token, an enabled user, and a client that is enabled and not
  suspended. The consent screen shows at every sign-in through such a
  client, a remembered decision included, and `prompt=none` is answered
  with `consent_required`: any program on the machine could name a public
  loopback client (draft-ietf-oauth-v2-1@17 §7.3.1). The seed requires the
  `authorization_code` grant and the developer API's audience with the
  flag, allows no grant but `authorization_code` and `refresh_token` beside
  it, and refuses it on an agent and a first-party client; only the seed
  manifest writes it, and the admin API's realm-file import refuses a change
  of it. Migration 0107 adds the nullable `oauth_clients.management_api_access`
  column and the CHECK `oauth_clients_management_api_access_operator_only`,
  which keeps the flag off dynamic, CIMD, agent, developer-owned and
  first-party clients and requires the `authorization_code` grant with
  nothing beside it but `refresh_token`; the developer API's audience is the
  seed's check alone. See
  [Tokens for scripts and CI](https://docs.qauth.dev/integrate/api-reference/#tokens-for-scripts-and-ci).
- **Codes of the authorization challenge endpoint, at the token endpoint**
  ([#664], ADR-017 Decisions 2 and 10). Migration 0109 adds
  `authorization_codes.issued_via` (`authorize`, the default, or
  `authorization_challenge`) and `challenge_redirect_uri`, makes
  `redirect_uri`, `code_challenge` and `code_challenge_method` nullable, and
  adds four CHECKs, each `NOT VALID` so rows of a running release stay: a code
  has a `redirect_uri` exactly when the redirect flow issued it, only a
  challenge code carries a `challenge_redirect_uri`, only a challenge code may
  lack a `code_challenge`, and a `code_challenge_method` stands exactly beside
  a `code_challenge`. A challenge code lives 60 seconds; a browser code keeps
  five minutes. At `/oauth/token` a browser code still needs its
  `redirect_uri`, and a challenge code takes it absent or identical to the one
  its challenge request carried; anything else is `invalid_grant`. Its tokens
  carry the `amr` and `auth_time` of its sign-in, kept across refreshes, and
  none for a registration or a reset. For a `native_backend` client whose
  operator set `pkce_required` false, the code may be minted without PKCE and
  is then redeemed without a `code_verifier`, bound to the client alone, while
  its policy still says so; every other token request without a
  `code_verifier` is refused as before, byte for byte. Each boot of a server
  that serves `/oauth/token` logs a warning naming every such client. The
  endpoint mints these codes once it drives the sign-in engine ([#665]).
- **A sign-in at the authorization challenge endpoint leaves a logout-only
  session, and its code starts a refresh family, experimental** ([#665],
  ADR-017 Decision 10, amended 2026-12-18). Until now such a code named no
  session, since no browser holds one there, so `/oauth/token` gave it an
  access token but no refresh token: a code the administrative consent let
  through starts a family only while a live session stands behind it
  ([#958]). The app had to ask for the password again whenever the access
  token expired, while a registration or a reset at the same endpoint, which
  leaves a logout-only session since [#1144], got one. Now the mint writes a
  session of the new kind `app_sign_in` (migration 0110 widens
  `sessions_kind_valid`, `NOT VALID`). It records the sign-in's `amr`,
  `auth_time` and upstream provider, a recovery code it took and the new
  credentials it bound or proved. Like the other logout-only kinds, no cookie
  names it and it never answers an authorization request. The ID token
  carries its `sid`, the client is recorded on it, and the refresh family
  (for a client that holds the `refresh_token` grant) is linked to it and
  lives no longer than it: the realm's browser session lifetime.
  RP-initiated logout with the app's ID token ends it and its family while
  the token's signatures verify (with hybrid signing on, an expired ID token
  no longer does), as does every ending of the account's sessions, each sending its
  clients a back-channel logout token. Removing a new factor it proved ends
  it too. The account console names it "A sign-in in an app", and the admin
  API's session `kind` gains `app_sign_in`. It is not the recent sign-in an
  account API operation reads, as before. Registrations and resets are
  unchanged.
- **First-party login's end-to-end suite, and `FIRST_PARTY_LOGIN_ENABLED`
  boots outside the test suites, experimental** ([#666], ADR-017 Phasing F1,
  ADR-018 §4). One suite drives the authorization challenge endpoint as a
  native app's backend does, with a raw-HTTP client that signs its
  assertions and keeps one `auth_session` per sign-in: sign-up with the
  mailed code that verifies the address, sign-in, reset and sign-out with no
  browser; the browser fallback to a loopback redirect URI; the rows of
  ADR-017's status table the endpoint's own suite left; alike answers, in
  body and time, at the reset and registration starts; a listed backend at
  its volume and an unlisted peer at the route caps; 200 parallel wrong
  passwords; the client's failure ratio, counting each account once, and its
  absolute budget; a third party spending an address's send tiers, up to its
  ceiling across three apps; the disable ceiling while its hard action is unarmed; an MFA policy that a
  password-only account cannot meet, changed during a sign-in; and the end
  of an unclaimed account at the first mailbox proof. Discovery with the
  switch off is held to the stored snapshot, and the conformance matrix
  gains the endpoint's FiPA draft-04 requirements. The server no longer
  refuses `FIRST_PARTY_LOGIN_ENABLED=true` unless `NODE_ENV` is `test`: the
  switch boots anywhere and logs the experimental item's warning while it
  is on. The endpoint stays experimental. The reverse-proxy checklist gains
  a rule: the endpoint's `400`, `403` and `429` answers pass through unchanged.

- **The realm settings screens of the admin console** ([#695], ADR-020).
  Login sets sign-up and the verified-account requirement; Sessions and
  tokens sets the session lifetimes and the token lifetimes, and says that
  refresh-token rotation is always on, not a setting; Email sets the mail
  transport and sender, where every change is a security operation that
  asks for a passkey and the SMTP password is write-only; Event retention
  sets how long user events (90 days by default) and admin events (365
  days, never under 90) are kept; Brand sets a logo for light and dark
  mode, colours refused under 4.5:1 contrast, a font from a safe list,
  dark mode, footer links and strings by locale, all writes; Localization
  overrides the sign-in pages' and account console's strings by locale;
  Security headers lists the fixed headers, read-only. Every screen shows
  the diff before it saves. The realm policies gain the `sessions`,
  `retention`, `brand` and `localization` groups; the session limits and
  the retention periods are realm columns their policy writes keep in
  step (migration 0111), and shortening retention or lengthening a
  session is a security operation. The admin API gains
  `realms.brand.logos.*`: the server refuses anything but a PNG of at
  most 256 KiB and 2048 by 2048 pixels and stores it re-encoded, without
  metadata, in `realm_brand_logos` (migration 0112). The sign-in pages
  and the account console show them since [#1599].
- **The sign-in policy, environment and self-registration screens of the
  admin console** ([#696], ADR-020). Sign-in methods sets the methods a
  realm allows, passkey-first, the MFA policy (off, optional, required for
  admins or required) and the step-up window; the sign-in engine reads them
  on every round ([#1504]).
  Password policy sets the shortest password (15 by default, at least 8),
  the lowest strength score and the breach list, with no composition rule
  and no expiry. Brute force sets the failed sign-in thresholds and the bot
  challenge. Environment sets the laxest environment profile a client may
  get. Self-registration sets the dynamic-registration switch, its scope
  ceiling and the CIMD allowed and denied domains, all stored on the realm.
  The passkey relying party and its lock, the authenticator app values, the
  brute-force floor, the failure ladder and the bot challenge provider show
  read-only. Tightening a setting saves at once; loosening one is a
  security operation, with the diff and a passkey. The realm policies gain
  the `signIn` group, `registration.dynamicRegistrationEnabled` (a realm
  that switches it off answers `POST /oauth/register` with 403
  `access_denied` and leaves `registration_endpoint` out of discovery) and
  `registration.cimd.deniedDomains` (a denied host is refused whatever the
  trust policy says, written with a trailing dot or without). The admin
  API's realm gains `passkeyRelyingParty` and `botChallenge`, read-only. **Upgrading:** the bounds of the
  brute-force thresholds are those of [#1603], under **Changed**. While nodes of the previous release still run,
  they ignore the `signIn` group, `registration.dynamicRegistrationEnabled` and
  `registration.cimd.deniedDomains`: finish the roll before relying on them.
- **The user profile schema, with its admin console screen** ([#697],
  ADR-020). The realm policies gain the `userProfile` group: the fields a
  realm's accounts have beyond their identifiers, each with a name, a label,
  help text, a type (text, date or choice), validators (length, mail
  address, web address, date range and options), whether it is required,
  and who edits it, the person or an admin. A field named after a claim the
  server sets (`sub`, `email`, `auth_time` and the rest, in any case or
  spelling with or without underscores) is refused, and so is a regular
  expression validator, which the schema does not have. One check of a
  value, `@qauth-labs/shared-user-profile`, reads the schema for the server
  and the consoles. A value is a `user_attributes` row, `self_reported` for
  the person and `admin_reported` for an admin, written through one
  database function (migration 0113) and never verified, so no token
  carries it; `admin_reported` is reserved, so no plugin's auth method may
  take the name. The admin API's `users.get` and `users.export` answer an
  account's profile, each field with its value and who wrote it, and
  `users.update` edits the fields an admin edits (`profile`), refusing one
  the person edits with 422. The admin console's user profile screen lists,
  adds, edits, orders and removes fields, tries a value against a field
  before it is saved, and asks before it removes a field accounts hold
  values of; removing a field deletes no value, and a field added again
  under the same name shows them. An account's page edits the fields an
  admin edits. The realm file carries the schema.
- **Each realm's scope catalog, with consent texts** ([#702], ADR-020 §3,
  ADR-019 Decision 7). A realm holds its scopes in a catalog (migration
  0114): each scope's value, its consent text by locale (English always
  among them, and shown when the user's locales hold none of the others),
  whether it is sensitive, and the clients it is open to. Every realm holds
  the system scopes, `openid`, `profile`, `email`, `offline_access` and the
  `agent:*` scopes, which keep their meaning and are never removed; only
  their text changes. The catalog narrows a client's own `scopes` list and
  never widens it: at `/oauth/authorize`, the device grant and every grant
  of the token endpoint, a client gets a scope of the catalog only when the
  catalog opens it to the client, whether its own list or a registered
  resource grants it. Discovery's `scopes_supported` (the system scopes and
  those open to any client), the consent page and the Interaction API's
  consent step read the catalog, so a seeded catalog advertises and shows
  what QAuth did before. Under
  `/admin/v1-rc.0/realms/{realmId}/scopes`, `scopes.*` lists, adds, changes
  and removes scopes; every change is a security operation with the effect
  `token-content` (`scopes.security`, an approval), a `qauth:` scope, one of
  QAuth's own and a parameterized one are refused. The realm file holds the
  catalog as its `scopes` section, which the import diffs by scope and the
  export writes. The admin console lists the catalog and edits a scope's
  texts, flag and clients.
- **Realm file export and import screens in the admin console** ([#707],
  ADR-020 fork G, ADR-019 Decision 11). `/realm-file` downloads the realm's
  file as the admin API exports it and says what it holds and leaves out: no
  secret value, host, key, user or id. `/realm-file/import` runs a file's
  dry run and shows the plan as a table, each change with which way it moves,
  its class and the permissions it needs; deletions are shown apart and
  planned only when the admin asks for a prune, and each secret the import
  cannot carry links to the screen where it is set. Apply runs through the
  console's step-up: a plan with a security change files an approval bound to
  the plan's digest (sent in the body and as `If-Match`), a plan of writes
  alone runs at once, and a plan that moved since the review is refused and
  planned again. The header's Sandbox/Live switch moves between a live realm
  and its paired sandbox, and Promote to live opens the same review for the
  sandbox, every value that describes its environment unselected until the
  admin selects it. The approvals inbox marks a request a service account
  filed, such as an import from CI.
- **Client screens in the admin console** ([#701], ADR-020 §3 and §5).
  `/clients` lists a realm's clients with a search box and filters by kind
  and status that work without JavaScript; a realm with none shows the next
  step and a copyable snippet. `/clients/new` creates one with the same
  add-app wizard as the developer portal, offering the realm's environments
  within its ceiling and the settings only an admin sets (DPoP, the agent
  flag, keys), or with the full form. A client's page shows the effective
  environment, the stricter of the client's and the realm's ceiling, and has
  six tabs: Settings (names, the verified domain of a client the operator
  manages, the logout URIs, the token lifetimes, which the form refuses
  longer than the realm's before any call, the agent mode and the
  introspection budget), Access (redirect and post-logout URIs, the grants,
  the device grant and ID-JAG only when the server advertises them,
  first-party trust, scopes and DPoP), Credentials (secrets rotated two at a
  time, or `private_key_jwt` keys and `jwks_uri`), Sessions (the client's
  sessions and refresh tokens, one revoked at once or all after an
  approval), Roles, and a danger zone that suspends, enables and deletes it
  behind its `client_id` typed. Every setting has its explanation and a docs
  link. A security change shows the admin API's own diff and goes through
  the step-up, a fresh passkey and an approval, under the ETag the page read
  (`If-Match`). A client registered from its metadata document is read-only
  and links to it. The secrets and sessions components are shared with the
  developer portal (`@qauth-labs/ui/client-access`). The admin API holds no
  logo, web origins, per-client sign-in policy, PAR or JAR requirement or
  service-account roles for a client yet, and the screens say so.
- **Resource server registration in the developer portal and the developer
  API, with an admin's approval** ([#605], ADR-020 §3, ADR-012). A developer
  registers an MCP server, or any API that takes the realm's tokens, by its
  resource indicator, with a name and the scopes it defines, each with the
  words a user is asked to allow: `developer.resourceServers.*`
  (`/developer/v1-rc.1/resource-servers`, permissions `resourceServers.read`
  and `resourceServers.write`) registers, lists the developer's own, reads,
  changes and deletes them, and another developer's answers 404. The
  indicator is an absolute `https` URL with no fragment and no trailing
  slash (an `http` URL of a loopback host in a development realm), unique in
  the realm and no audience the realm's tokens already name for a client the
  developer does not own; none of its scopes is one the realm already holds
  for someone else (its scope catalog, another party's resource server or
  client); a developer registers at most 20. A protected resource now has a `name`, an `owner` and
  a `status` (`pending`, `approved`, `rejected`, `disabled`; migration 0116),
  and only an approved one is in force: any other binds no scope, and a
  request that names it is refused with `invalid_target` at
  `/oauth/authorize`, the device and challenge endpoints and every grant of
  `/oauth/token`, with the failure reason `resource_not_approved`. The new
  realm policy `resourceServers.approvalRequired` (on by default; turning it
  off is a loosening, `token-content` change) starts a developer's resource
  server pending; an admin sets `status` through `resourceServers.update`,
  behind the approval of a `security` change, and the owner is told by mail
  when it is approved or rejected. A change that grants more returns an
  approved one to pending, and one an admin disabled is frozen for its
  developer. The portal's `/resource-servers` pages list them with their
  status, register one, and show its RFC 9728 metadata and the
  `@qauth-labs/resource-guard` configuration that publishes it, and the
  add-app wizard's MCP server answer leads there. The realm file's
  `resources` section imports and exports the operator's resource servers,
  with their natural key the indicator, now with their `name` and `status`;
  a developer's is neither exported nor taken over by an import or the
  seed.
- **A CIMD validator in the developer portal, the developer and admin APIs
  and the CLI** ([#604], ADR-020 §3). A developer pastes the URL of a
  client's Client ID Metadata Document on the portal's `/cimd` page and sees
  what the realm would make of it: the verdict authorization would reach
  (`accepted`, `refused`, or `unavailable` while the document cannot be read)
  and every finding, grouped by severity, each with its code, the member it
  is about and how to fix it. Authorization and the validator now read a
  document through one list of rules (`@qauth-labs/shared-validation`), so
  they reach the same verdict: the URL's form and `client_id`, the required
  members, the redirect URI rules, the grant types and authentication
  methods QAuth ignores, `jwks` or `jwks_uri`, the size limit and the realm's
  CIMD switch, reserved identifiers, trust policy, allow list and deny list.
  The document is fetched through the egress client as authorization fetches
  it, never from an address that is not public, and neither stored nor
  answered: the answer holds findings, not the document or its headers.
  `developer.cimd.validate` (`POST /developer/v1-rc.1/cimd/validate`,
  signed-in developers only) is limited per address
  (`CIMD_VALIDATE_RATE_LIMIT`, 30) and per developer
  (`CIMD_VALIDATE_USER_RATE_LIMIT`, 10) over `CIMD_VALIDATE_RATE_WINDOW`
  (60 seconds). The admin API's `cimd.validate` (`clients.read`) answers the
  same for a realm, and `qauth cimd validate <url>` calls it with `--realm`;
  without it the CLI runs the rules that need no realm's policy on its own
  guarded fetch. It exits 1 on an error finding.
- **A type-first add-app wizard in the developer portal** ([#603], ADR-020
  §3). `/clients/new` asks what the developer is building: a web app with a
  backend, a single-page app, a mobile or desktop app, an MCP server, an
  agent or a machine client. The answer sets the client type, its token
  endpoint authentication method, its redirect URIs' form, PKCE and DPoP: a
  single-page app is a public client with a note that a backend for frontend
  is the recommended pattern, an agent authenticates with `private_key_jwt`
  alone, and a machine client gets `client_credentials` and no redirect URI.
  A browser-based app's redirect URIs are `https`, and the wizard takes a
  loopback one only for a development client, which the portal does not
  make; the server still accepts one in any environment under ADR-008's
  loopback carve-out, and the full form registers it. The review names what the realm's admin sets, which
  the developer API does not (DPoP, the agent flag, the client's keys), and
  the last step shows the client, its secret once when it authenticates with
  one, and a snippet for what was built. An MCP server's answer makes no
  client: it says an MCP server is registered as a resource server, and leads
  to that registration ([#605]).
  `?form=advanced` keeps the full form. The wizard is
  `@qauth-labs/ui/client-wizard`, and the admin console's client screens
  show the same one ([#701]).
- **Required actions, for one account or every member of a group** ([#700],
  ADR-020 §3 and Appendix, ADR-017 Decision 8). An admin requires of an
  account what it must do at its next sign-in: a new password
  (`update_password`), an authenticator app (`setup_mfa`) or a passkey
  (`setup_passkey`), and clears one an admin asked for
  (`users.requiredActions.*`, writes); `groups.requiredActionJobs.create`
  asks it of every member of a group as a job whose progress and result
  `groups.requiredActionJobs.get` reads, idempotent when run again. Who
  asked and when are stored with each action (migration 0106 adds the
  requester columns and the `required_action_jobs` table). The sign-in
  engine asks for `setup_mfa` and `setup_passkey` after every factor and
  the forced update, before the optional passkey offer: the TOTP set-up,
  never a code, and a passkey registration with no skip; an action the
  account has met is cleared. An admin's account and a service account's
  are refused and skipped by a job; `complete_profile` is refused until a
  realm has a profile schema ([#697]), and `setup_passkey` while passkey
  sign-in is off. The console's account page has a
  Required actions tab and a group's page a bulk dialog with the job's
  progress; the pages are registered in the UI checks, and graphs draw the
  sign-in's stretch and the screens.

### Changed

- **A public client revokes its own tokens.** `/oauth/revoke` takes a client
  registered with `token_endpoint_auth_method` `none` by its `client_id` alone,
  and `revocation_endpoint_auth_methods_supported` lists `none`. Other clients
  authenticate as before, and introspection takes no public client.
- **Signing out of a native app by `/oauth/revoke` ends its session too.** When
  the last live refresh token of the sign-in is revoked, its logout-only session
  ends as a sign-out: it leaves the account's list of sessions, and the other
  clients on it get a back-channel logout. A browser's session stays.
- **The consent screen for native apps.** A public client that signs in with a
  loopback or private-use redirect URI shows the consent screen at every
  authorization request, also when a stored consent covers it, and
  `prompt=none` answers `consent_required` (draft-ietf-oauth-v2-1-17 §7.3.1).
  Claimed `https` redirect URIs and clients that authenticate are as before.
- **New CIMD clients are bounded, and unused ones are deleted.** Under
  `accept-any-https` one registrable domain adds at most 50 new CIMD clients to a
  realm in an hour; the next answers `503`. The hourly purge deletes a CIMD
  client that obtained no token within a day and that nothing refers to.
  Migration 0139 adds `oauth_clients.unused_since`.
- **Fetches of the hosts clients name have their own share of the egress
  processes**: at most 4 of the 8, and 32 of the 64 places in the queue. The
  other calls keep the rest.
- **At most 15 codes of address changes are compared for an account in 24
  hours**, over all its changes. Past that, `account.addressChange.create` and
  `account.addressChange.confirm` answer `429` `too_many_requests`.
- **Ending all of a person's sessions takes time in proportion to their
  number.**
- **The first grant of an account needs authority over accounts.** Making an
  admin of an account that is none takes `users.security` and `users.delete` in
  the realm, beside what the grant already needs. `security-admin`
  holds both. **Upgrading:** give both to a role of your own whose holders make
  admins.
- **A realm holds at most 50 webhook subscriptions**, disabled ones among them;
  one more answers `422`. A realm that holds more keeps them.
- **The remote signer shares its connections between the realms.** At most 8 of
  a realm's calls are in flight and 128 wait, for a second at most; one more
  answers `503`. A realm's slow calls open a circuit of its own.
- **Uploaded pictures are decoded on a thread of their own**, one at a time, with
  the realms in turn. An upload that finds its realm's few places taken answers
  `503` with `Retry-After`.
- **A realm's policies are at most 524,288 characters long together, as JSON.**
  An update past that answers `422`, unless it makes longer ones shorter. A
  process checks a stored document once, until it changes.
- **BREAKING: `docker-compose.yml` asks for `DB_PASSWORD` and `REDIS_PASSWORD`,
  and publishes PostgreSQL and Redis on `127.0.0.1` alone.** `docker compose`
  stops while one of the two is unset. `REDIS_PASSWORD` is now Redis's password
  too, and `REDIS_DB` takes effect. **Upgrading:** set both in `.env` first.
  PostgreSQL keeps the password its volume was made with, so change it there as
  well: see the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#compose-asks-for-the-stores-passwords).
- **The operator-realm split needs `security-admin` on every realm.**
  `realms.operator.split` is refused (`403`) for a caller who does not hold every
  permission of the role it gives the new operator realm's first admin, as
  `admins.create` is. **Upgrading:** nothing for a split that follows the guide.
- **An approval shows a policy change and a service account's keys in full.** A
  policy list is shown by the entries it gains and loses, and a long value over
  several lines. A security change of the policies that needs more than 50 lines
  is refused (`422`) before it is filed, and by the preview: file it as smaller
  changes. A new service account's keys are shown by their RFC 7638 thumbprints,
  and its `jwksUri` may take 1,000 characters.
- **BREAKING: an account API operation that needs a fresh sign-in needs its
  session too.** The session the token names in `sid` must be live and newer
  than the account's last password reset, for every operation whose
  `x-qauth-fresh-authentication` is not `none`; before, only the account's
  deletion asked. Otherwise the call gets the step-up challenge with
  `max_age="0"`. **Upgrading:** a refreshed token names no session, so make such
  a call with the token of the sign-in's code exchange.
  `request.account_operation_refused` gains the reason `session_ended`.
- **A wallet link asks the person to confirm the credential** (experimental;
  ADR-013, amended 2026-12-26). When the wallet brings the browser back, the auth
  server shows the credential's issuer, type and disclosed claims and the account
  it would be added to. "Link this credential" links it and "Don't link it" drops
  it, at the new `POST /interaction/v1-rc.0/wallet/link/confirm`. A script that
  finishes a link by following the wallet's `redirect_uri` now also has to post
  that page's form. Wallet sign-in is unchanged.
- **An authorization error after the sign-in is shown on the issuer, for a client
  no operator provisioned** (RFC 9700 §4.11.2). `/oauth/authorize` already shows
  such a client's errors on its own page, with a link to the redirect URI. An
  error the request ends in once the person signed in now gets the same page, at
  `/interaction/v1-rc.0/authorization-error/{errorId}`. A cancel and the answer
  to a consent still go straight to the redirect URI, and so does every error of
  a client an operator provisioned.
- **An upstream provider's verified switch decides at every read** (ADR-020
  §3). `marksVerified` decided only how an email address the provider verified
  was stored. It now also decides whether QAuth asserts it: while the switch is
  off, the `email` and `email_verified` claims and the account's profile take the
  account's next verified source, or leave the address out. An address the person
  proved by an emailed code stays asserted, and deleting a provider whose switch
  is off ends what rested on the provider alone. **Upgrading:** where
  the roles have database users of their own, apply the grants before the new
  version starts; the migration runner does it when it knows the users. See the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#a-providers-verified-switch-decides-at-every-read).
- **Who changes the clients the realm's admins and service accounts use**
  (ADR-019 Decision 7). **Breaking.** `clients.update`, and a realm-file import
  that changes a client, need `admins.security` beside `clients.security` for a
  client that holds a `qauth:admin:*` scope, or gets one, and are refused (`403`)
  when another admin of the realm holds a permission the caller does not.
  `clients.update` and `clients.preview` answer `409` for a service account's
  client. **Upgrading:** a custom role whose holders change such a client needs
  `admins.security` too. To change the keys of a service account whose keys are
  inline, create a new one with the new keys, or give it a `jwksUri` when you
  create it.
- **Who trusts a workload issuer for a service account** ([#526], ADR-019
  Decision 7). **Breaking.** `realms.policies.update` and a realm-file import
  that add or change an entry of `admin.workloadIssuers` are refused (`403`)
  when the service account it names holds a permission the caller does not, or
  holds no grant yet and the caller does not hold `security-admin` on every
  realm. **Upgrading:** create a service account, with its grants, before the
  entry that names it,
  and read the entries the operator realm already has: they stay as they are.
- **The domain graph's tables and request schemas are generated from the code**
  ([#563], ADR-021 §2). `graphs/domain/entities.generated.yaml` holds every
  Drizzle table and `schemas.generated.yaml` every exported Zod schema of the
  auth server's `app/schemas/` and of `@qauth-labs/shared-validation`, written
  by delurio 0.29.0, which `@delurio/cli` moves to. CI runs `graphs:domain-drift`, which prints the
  difference and fails when a table or a schema changed and the files did not.
  `graphs:check` holds the screens to five more rules with that release, so the
  account console's graphs draw the confirmation dialog as it stays open while
  its change runs.
- **The domain graph says which columns are secret, who the callers are and which
  scopes they hold** ([#564], ADR-021 §2, ADR-019 Decision 7). Every column that
  holds a secret, or a hash or a ciphertext of one, is `sensitivity: credential`,
  and `graphs/domain/actors.yaml` names `admin`, `account` and `developer` with
  their scopes. `graphs:check` fails when a policy's read list, an example, a
  screen or a response gives a secret, when a column whose name reads like a
  secret's says nothing of it, when an overlay names a field no column generates,
  and when a policy needs a scope its actor does not hold.
- **The protocol flows' graphs are bound to a running QAuth, for delurio's replay
  over HTTP** ([#565], ADR-021 §3). `nx run graphs:replay` has delurio send each
  walk of a flow's binding as requests, and fails on a state whose answer is not
  the graph's. It refuses to start without `QAUTH_GRAPH_ALLOW_WRITES=1`.
  `graphs/bindings/server.binding.yaml` holds what every flow shares: the server,
  a client for each way of authenticating, the account and its sign-in.
- **CI checks the flow graphs, replays the ones that are bound and says which
  states nothing reaches** ([#568], ADR-021 §3 and §4). `nx affected -t verify`
  runs `graphs:check`, `graphs:kit-check` and `graphs:domain-drift` as one
  target, `graphs:verify`, and shows each finding on the line it names; a push
  to `main` also lists them in code scanning. The `wire-suite` job has delurio
  replay every protocol flow with a binding, `ui-checks-replay` every UI flow
  with one, each with the job's short-lived token, so the repository stores no
  key. `graphs-coverage` fails on every state and transition no replay reached,
  with no list of exceptions, and its summary has one row per flow and the
  difference of each changed graph. A pull request that
  changes neither a graph nor the server replays nothing. delurio replays no
  pull request from a fork; the push to `main` replays then. What no replay can bring about, such as
  a store or a signer that fails, a lost race or a background delivery, is walked
  by tests on the real code, which the `flow-tests` job runs and whose reports
  `graphs-coverage` counts too. The upgrade test's target `verify` is
  now `verify-upgrade`. The shared browser binding named its data file by a path
  delurio does not read it from, and the token flow's `scopesWithheld` scenario
  asked for a scope the client's sign-in could not withhold; both are fixed. The
  bindings sign in and spend a rate limit with a command of their own
  (`scripts/graph-bindings/`), since a replay through delur.io cannot hand a
  command a value it kept from an answer. The replay of the protocol flows waits
  up to ten minutes for a place at delur.io; that of the UI flows runs delurio's
  engine on the job's own machine.
- **A gallery of every state of the UI flows** ([#567], ADR-021 §3).
  `nx run ui-checks:gallery` has delurio, whose `@delurio/cli` moves to 0.32.0,
  capture each state of every bound UI graph on the running app, in light and dark
  at 360 and 1280 pixels, and scan it for WCAG 2.2 AA. It fails on a state that is
  not reached, and names the graph and the state; the findings go to `a11y.json`
  by graph and state. A run of every flow does not pass yet
  (`apps/ui-checks/README.md`, "The state gallery"). A flow whose binding names
  `gallery.baseline` is held to the pictures there. Only the fixture page's does,
  so the apps' pages add no screenshots to the repository.
- **CI takes the state gallery and keeps its pictures** ([#1633], ADR-021 §3,
  ADR-020 §5). When a change touches a graph or the UI checks, the
  `ui-checks-replay` job runs `ui-checks:gallery` before the replay, on the flows
  whose gallery passes whole: the fixture page's so far. It fails on a state that
  is not reached and on a capture that is not its baseline any more, and names
  the graph and the state in the job summary. The artifact `graphs-gallery` has
  the captures, the accessibility findings and, for a capture that changed, the
  expected picture and the difference. A pull request from a fork gets no
  gallery, and the summary says so.
- **The graphs mark every action that opens a destructive question** ([#561],
  ADR-020 §5, ADR-021 §2). The buttons that open the question or the review of
  such an action are `intent: destructive` in 36 graphs, so `graphs:check` fails
  one that runs before it was confirmed. A test fails on an action drawn as
  dangerous that carries no mark, and `graphs/README.md` says what no rule holds.
- **The realm's brute-force settings rule the sign-in failure ladder** ([#1603],
  ADR-017 Decision 7, ADR-020 §3). **Breaking.** They ruled the lockout of the
  removed password routes alone. `bruteForce.maxAttempts` is now the number of
  wrong passwords in a row from which each further attempt at an address waits,
  1 to 5, and `bruteForce.lockoutSeconds` the longest that wait gets, 15 minutes
  to a day; it still starts at 1 second and doubles. The numbers every sign-in
  had, 5 and 15 minutes, are the defaults and the floor: a realm can be
  stricter, and nothing turns the ladder off or moves the disable at 100. They
  hold for every password a person types, on the hosted pages, at the
  first-party login endpoint and in the account API, whether or not an account
  has the address; wrong mailed, authenticator app and recovery codes keep the
  ladder they had. `bruteForce.enabled` and `bruteForce.windowSeconds` mean
  nothing on the ladder and are removed, from the admin API, the realm file and
  the console's **Brute force** page too. `qauth migrate keycloak` carries
  `failureFactor` and `maxFailureWaitSeconds` over within the new range and says
  what became of the rest. The realm policy schema steps to `1-rc.7`.
  **Upgrading:** a realm that saved values keeps them, those the environment
  seeded included, and they start to work; one looser than the floor reads as
  the floor. Unset
  `FAILED_LOGIN_TRACKING_ENABLED` and `FAILED_LOGIN_WINDOW`, and set
  `FAILED_LOGIN_MAX_ATTEMPTS` to at most 5 and `FAILED_LOGIN_LOCKOUT_DURATION`
  to at least 900, or the server does not start. Take the two removed settings
  out of realm files and scripts. Stop the previous release's nodes first. See
  the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#the-realms-brute-force-settings-rule-the-failure-ladder).
- **The auth-server image runs a bundle** ([#1549]). **Breaking** for a
  deployment that runs operator commands in the image or adds a KEK adapter to
  it. The image held the TypeScript sources of the server and its libraries and
  compiled them with `tsx` at every start. It now holds Node and the server's
  build output: no `tsx`, no TypeScript, no development tool, and the image
  build fails when one reaches it. The server starts several times faster and
  its files take about a quarter of the space. **Upgrading:** in the image, run
  `node <command>.js` where you ran `tsx src/<command>.ts`, such as
  `node keys-create.js`, and install a KEK adapter from its build output, not
  from source. See
  [the upgrade notes](https://docs.qauth.dev/operate/upgrades/#the-auth-server-image-runs-a-bundle).
- **The images are built on Debian 13, not Alpine** ([#1550]). The auth server
  runs on `node:26-trixie-slim`. The migration runner, the ceremony app, the
  consoles and the developer portal run on distroless Node, with no shell and no
  package manager. Native addons are built and tested mostly for glibc, which
  every image now has. The user stays uid 1001; its group is 1001 (`nodejs`),
  and was 65533. The native ML-DSA binding of the auth server's image is
  `linux-x64-gnu` or `linux-arm64-gnu`, and the `crypto-native` workflow builds
  and attests those two through the image, and none for musl any more.
  **Upgrading:** a healthcheck or script of your own that calls `wget` in any of
  the images, or a shell in one of the five, calls `node` instead, and an image
  of your own on `auth-server` uses `apt-get` and builds its native addons
  again. See
  [the upgrade notes](https://docs.qauth.dev/operate/upgrades/#the-images-are-built-on-debian-not-alpine).
- **One check says whether a pull request may merge** ([#1543]). CI's new `ci-ok`
  job passes when every CI job did, and every other workflow that ran on the pull
  request's head commit; the ruleset of `main` requires it. The new
  `other-workflows` job waits for those workflows, and `scripts/ci-gate` holds
  the rules. Two integration tests that failed at random no longer do.
- **Closed approvals are deleted after 90 days** ([#903], ADR-019 Decision 7). An
  approval for a security operation that was used, denied, withdrawn or left to
  expire stayed in the database for good. The new `approval-purge` job, hourly on
  the `admin` role, deletes it 90 days after it expired, a constant; it leaves the
  approvals list then, and its id answers `404`. An open approval is never deleted.
  The admin audit log keeps what was filed, decided and run, but not what the
  approver was shown, nor what a request that never ran asked for in its body.
  Migration 0128 adds the index the job reads, and one for the approvals a realm's
  accounts filed, which deleting that realm read the whole table to find.
  **Upgrading:** the first run deletes every closed approval already past the 90
  days, so copy the table first if you must keep them. With database users granted
  by hand, the `admin` role needs `DELETE` on `admin_approvals`
  ([upgrade notes](https://docs.qauth.dev/operate/upgrades/#closed-approvals-are-deleted-after-90-days-migration-0128)).
- **A malformed authorization request goes back to the client** ([#1402],
  ADR-019 Decision 7, OAuth 2.1 §4.1.2.1). `/oauth/authorize` checks the client,
  then its redirect URI, then the rest of the request. Once the first two check
  out, a parameter that is missing, repeated, malformed or over its bound, such
  as no `code_challenge`, a `code_challenge_method` other than `S256` or an
  unknown `response_type`, sends the browser to the client with
  `error=invalid_request`, a description that names the parameter, `state` and
  `iss`; it left the person on a `400` in JSON. For a client the operator did
  not provision, the error is shown on the "Sign-in not completed" page, as its
  other errors are. In every realm, with an error page or without. A request
  whose `client_id` or `redirect_uri` is missing, unknown or not registered is
  answered as before and never redirected, and so is one over the rate limit,
  which is counted before any client is looked up. The error is recorded as
  `authorization.failed` with the reason `request_malformed`
  ([upgrade notes](https://docs.qauth.dev/operate/upgrades/#a-malformed-authorization-request-goes-back-to-the-client)).
- **The developer API moves to `v1-rc.1`** ([#1512], ADR-018 §5). **Breaking.**
  `GET` and `DELETE /developer/v1-rc.0/consents` are gone (under Removed), and
  before 1.0.0 removing an operation raises the release candidate: the
  developer API is served at `/developer/v1-rc.1` to tokens whose audience is
  `urn:qauth:aud:developer:v1-rc.1`, and its contract is published at
  `/developer/v1-rc.1/openapi.json`. Nothing is served at `/developer/v1-rc.0`
  any more, and its other operations are the same. **Upgrading:** a script calls
  the new path and asks for the new audience, and the operator lists
  `urn:qauth:aud:developer:v1-rc.1` in its client's `audience`, beside the old
  value until the upgrade is done; no migration rewrites it. The developer
  portal's own client gets it from the migration runner or as the auth server
  starts, so run the two back to back, and a developer signed in to the portal
  then signs in again
  ([upgrade notes](https://docs.qauth.dev/operate/upgrades/#the-developer-api-moves-to-v1-rc1)).
- **The developer portal's first pages lead somewhere** ([#1512], ADR-020 §1).
  The portal's address, `/`, sends a signed-in developer to the dashboard and
  anyone else to the sign-in page; it showed a button that did nothing. The
  dashboard has a card for each tool: OAuth clients, API keys, resource servers,
  the CIMD validator and the token inspector. Its API keys card no longer calls
  a shipped feature "coming soon".
- **A plugin package ships a manifest, and the plugin contract is
  `qauth-auth-method/1-rc.1`** ([#950], ADR-018 §4). **Breaking** for the
  experimental plugin API. A package now carries `qauth-plugin.json` beside its
  code: its id, type and contract version, the JSON Schema of its config and its
  secret members. `authMethodPluginManifest` of `@qauth-labs/plugin-sdk` makes it
  as the last step of the package's build, and both test kits check it.
  `secretDestinationMembers`, the list of the config members that decide where a
  secret is sent, replaces the `secretDestination()` hook, and a preset whose
  client signs with the signer's key names its client in `clientAssertions`.
  **Upgrading:** install the version of each plugin that is built for this
  release; one built for `1-rc.0` stops the boot. See
  [the upgrade notes](https://docs.qauth.dev/operate/upgrades/#provider-plugins-ship-a-manifest).
- **Every browser sign-in runs on the ceremony app** ([#709], ADR-019
  Decisions 5 and 6). **Breaking.** `/oauth/authorize` always starts an interaction where a
  person must act and answers `302` to `/ui/interaction/{id}`, with no switch
  to turn on. **Upgrading:** run a ceremony app behind every realm's origin
  before the upgrade, the bundled one or your own, and send `/ui/*` to it:
  without one every browser sign-in ends in a `404`. A sign-in under way
  during the upgrade starts again. Discovery always lists `select_account`,
  and the sign-up, reset, MFA policy, breach list and required actions of the
  hosted sign-in apply to every realm, as does the disable of a password
  after 100 wrong attempts in a row.
- **An upstream provider starts at
  `GET /interaction/v1-rc.0/upstream/{type}/start`** ([#709]), and a sign-in
  or a wallet link no app started ends on
  `GET /interaction/v1-rc.0/account/status`, or on the realm's ceremony error
  page with the new code `account_finished`. An identity no account holds
  always asks first whether it starts a new account or joins an existing one.

- **TypeScript 7 is the only TypeScript in the workspace** ([#1557]). Every
  type check runs the `tsc` of `typescript` 7.1, in place of `tsgo` from the
  last build of `@typescript/native-preview`, and TypeScript 6 is gone from the
  lockfile. The docs site checks its `.astro` files with the same `tsc`, through
  Astro's content mapper, in place of `astro check`; the tests and scripts that
  read source code use TypeScript 7.1's own API; Nx is 24.2.1, the first line
  that runs on it; and `@swc-node/register`, which cannot load on TypeScript 7,
  is removed. The published SDKs and the native crypto addon are the same bytes
  as before.

  **Action for contributors**: run `pnpm install`, and set your editor to the
  workspace's TypeScript.

- **ESLint is gone** ([#1560]). The two rules that still needed it have
  replacements in the repository. `pnpm dependency-checks`
  (`scripts/dependency-checks`) checks that every package.json declares what its
  project's shipped source imports, with ranges from the catalog or the
  workspace, and CI's lint job runs it; it replaces the `dependency-checks`
  target. The module boundaries are now
  `qauth/enforce-module-boundaries`, a rule of the local Oxlint plugin that
  makes the checks Nx's rule made, with the same messages, inside `lint` as
  before.

  **Action for contributors**: run `pnpm install`, and use
  `pnpm nx affected -t lint` and `pnpm dependency-checks` where you ran
  `pnpm nx affected -t lint dependency-checks`.

- **`graphs:check` runs delurio 0.28.0** (ADR-021). `@delurio/cli` moves from
  0.24.0 to 0.28.0, and no graph changes for it. The binding schema takes more
  of what [#565]'s draft bindings ask for since 0.26.0, so 189 of their 412
  findings are gone from the two baselines, and each now fails if it returns.

- **Newer signature libraries.** `@noble/post-quantum`, which
  `@qauth-labs/resource-guard` verifies ML-DSA with, moves from 0.7.1 to 0.8.0:
  its release notes name a much faster ML-DSA and fixes of minor issues. The
  native ML-DSA binding is built from `aws-lc-rs` 1.20.0 (1.18.2 before), with
  the same formally verified `mldsa-native` sources, and `jose` is at least
  6.3.1. Stored keys, key ids and tokens do not change.

### Removed

- **CI no longer builds the native ML-DSA binding for macOS and Windows.** The
  `crypto-native` workflow builds and attests `linux-x64-gnu` and
  `linux-arm64-gnu`, the platforms the auth-server image runs on; a release has
  no attested `darwin-arm64` or `win32-x64-msvc` binding any more. The build
  script still builds for the host it runs on.
- **The developer portal's consents page, and the developer API's consents**
  ([#1512], ADR-020 §3). A person's connected apps are in the account console,
  for every user, since [#691]. The portal's `/consents` and its link in the
  header are gone, and so are `GET /developer/v1-rc.0/consents` and
  `DELETE /developer/v1-rc.0/consents/{consentId}`: all of them answer `404`. A
  program calls the account API's `/account/v1-rc.1/consents`.
- **The developer portal's build argument `VITE_AUTH_SERVER_URL`** and the
  Compose variable that set it, `PORTAL_PUBLIC_AUTH_SERVER_URL` ([#1513]).
  Nothing in the portal read it any more: the browser calls the portal's own
  server, which reads `AUTH_SERVER_URL` when it starts. **Upgrading:** nothing
  to do; a value left in `.env` is ignored.
- **The password routes under `/auth/`** ([#711], ADR-017 Decision 12).
  **Breaking.** Sign-in, sign-up and email verification happen on the hosted
  pages only, and these routes answer `404`:
  - `POST /auth/login`: a person signs in at `/oauth/authorize`, the code
    flow with PKCE; a script uses the CLI client ([#656]) or a service
    account;
  - `POST /auth/register`: `prompt=create` at `/oauth/authorize`, or "Create
    account" on the hosted sign-in, while the realm's `accounts.allowSignUp`
    is on and the client's `hosted_flows` name `register`;
  - `GET /auth/verify` with its form (`POST /ui/verify` in 0.3.1),
    `POST /auth/verify` and `POST /auth/resend-verification`: the hosted
    pages mail an 8-digit code, and "Send a new code" mails another;
  - `POST /auth/logout`: `/oauth/end-session` signs a browser out,
    `POST /account/v1-rc.1/sessions/end-all` ends every session, and
    `POST /oauth/revoke` revokes one token.

  The developer portal's `/register` leads to the realm's hosted sign-up, and
  its sign-in page links to it only while the realm offers one; its `/verify`
  page is gone. The migration runner gives the portal's client the `register`
  flow. The realm policies `mail.verificationTokenExpirySeconds` and
  `mail.invalidateExistingTokensOnResend` have no effect any more, and the
  `bruteForce` ones rule the failure ladder ([#1603]).
  **Upgrading:** a verification link mailed before the upgrade answers `404`;
  its owner signs in with their password and gets a code by mail. Run the
  migration runner with its `SYSTEM_CLIENT_*` variables, or the portal's
  sign-up is refused. The
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#the-password-routes-under-auth-are-gone)
  has each step.

- **Nine rate-limit keys of those routes** ([#711]). **Breaking.**
  `VERIFICATION_RATE_LIMIT`, `VERIFICATION_RATE_WINDOW`,
  `RESEND_VERIFICATION_RATE_LIMIT`, `RESEND_VERIFICATION_RATE_WINDOW`,
  `RESEND_VERIFICATION_EMAIL_LIMIT`, `RESEND_VERIFICATION_EMAIL_WINDOW`,
  `RESEND_VERIFICATION_MIN_INTERVAL`, `LOGOUT_RATE_LIMIT` and
  `LOGOUT_RATE_WINDOW`. **Upgrading:** take them out of the environment,
  whatever their value, also out of a `docker-compose.yml` copied from an
  earlier release, which sets all nine; the server does not start while one
  is set.
- **The metric `qauth_login_attempts_total`**, the `authEvent` log lines and
  the `password` value of `grant_type` on `qauth_tokens_issued_total`
  ([#711]). **Breaking.** **Upgrading:** alert on the
  `urn:qauth:event:user.sign_in_failed:v1-rc.0` event instead, through the
  OpenTelemetry export, a webhook or the admin API.
- **The auth server's pages under `/ui/`** ([#709], ADR-019 Decision 5).
  **Breaking.** Gone are
  `/ui/login`, `/ui/consent`, `/ui/resume/{handle}`, the passkey,
  authenticator app, recovery code and upstream pages, and `/ui/account` with
  everything under it. Each path answers `404`. **Upgrading:** a person
  changes their password, passkeys, authenticator app, recovery codes and
  sessions in the account console, or in an app on the account API. An
  upstream account is linked with `qauth_link=<type>` and unlinked with
  `DELETE /account/v1-rc.1/linked-accounts/{id}`, and a wallet is linked at
  `/interaction/v1-rc.0/wallet/link`; the account console has no screen for
  these three yet.
- **The switches `INTERACTION_UI_ENABLED` and `CEREMONY_APP_DEPLOYED`**
  ([#709]). **Breaking.** **Upgrading:** take both out of the environment, whatever their
  value, `false` included; the server does not start while either is set.
- **The environment policy's `t3SecurityEnforced`** ([#709], ADR-008). It
  relaxed the style policy of the consent page for a `development` client,
  and that page is gone. No client's environment changes a page's security
  headers.
- **The switch `ACCOUNT_CHOOSER_ENABLED`** ([#658]). The Interaction API
  always serves the account chooser, and discovery lists `select_account`. **Upgrading:** take the key out of
  the environment, whatever its value; the server does not start while it is
  set. Deploy the ceremony app of this release once every auth server node
  runs it: a v0.3.1 node would take the chooser's sign-out for a choice of
  that account. An older ceremony app, or one of your own without the
  `select_account` step, has no screen for `prompt=select_account`.
- **The auth server's own wallet pages** ([#620], ADR-019 Decision 5).
  `/ui/wallet-login`, `/ui/wallet-link` and every path under them are gone,
  and the ceremony app draws these pages now. **Upgrading:** a deployment
  with `WALLET_FEDERATION_ENABLED` on needs the ceremony app for wallet sign-in
  and for linking a wallet. A link to `/ui/wallet-link` becomes
  `/interaction/v1-rc.0/wallet/link`. A wallet sign-in or link in progress
  during the upgrade, six minutes at most, starts again. Opening a wallet on
  the same device, which every link does, now needs JavaScript; the QR code
  does not.
- **The old consent routes** ([#691], ADR-020 §3). The account console
  lists and disconnects a person's connected apps through the account
  API, so three routes deprecated since v0.2 are gone and answer `404`:
  `DELETE /consents/{id}`, `GET /api/consents` and
  `DELETE /api/consents/{id}`. A script calls the account API's
  `/account/v1-rc.1/consents` with a token for that API, and reads another
  representation (the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#the-old-consent-routes-are-gone)
  has the names).
- **`GET /consents` and wallet linking's JSON API** ([#1497], ADR-020 §3).
  **Breaking.** `GET /consents`, the last of the old consent routes, stayed only
  for the CSRF token `POST /auth/link/wallet` took from it. Nothing in QAuth
  called that API any more, so `POST /auth/link/wallet` and
  `GET /auth/link/wallet/{handle}` go with it, and all three answer `404`.
  Linking on the hosted pages stays as it was, each step with a CSRF value of its
  own. **Upgrading:** an app that called the JSON API links to
  `/interaction/v1-rc.0/wallet/link`. One that manages people's accounts may
  send the browser to `/oauth/authorize` with `qauth_action=link_wallet`
  instead, whose code comes back whether or not a wallet was linked. Both need
  the ceremony app. A person's connected apps are at
  `GET /account/v1-rc.1/consents`.

### Security

- **Sign-ins and client secrets wait in queues of their own for a password
  check.** The two, and the server's other password hashing, are served in
  turn, so a rush of one delays the others by one turn at most.
  `PASSWORD_SIGN_IN_QUEUE_LIMIT` (64) bounds the sign-ins that wait: past it a
  sign-in is answered that the service is busy, and can be tried again.
- **A password a sign-in asks for ends what the old one opened.** When a sign-in
  sets a new password, because the old one is on the breach list or a required
  action asks for it, the account's other sessions, its refresh tokens, its
  unredeemed codes, its other sign-ins in progress and an unused reset link end,
  as after a change in the account console. The sign-in itself goes on.
- **Unlinking an account ends the sign-ins through it.** After a person unlinks
  an upstream account, the sessions, codes and refresh tokens of sign-ins
  through that provider end; after a wallet, every other session, code and
  refresh token of the account does, as none names the wallet. Both end the
  sign-ins in progress. The session the request came from stays.
- **An account keeps its claim when an admin changes its proved address.** Until
  the new address is proved, no registration or password reset at it ends or
  resets the account. The person signs in with their password, or opens a reset
  link an admin copied. Migration 0138 marks the accounts changed earlier
  ([upgrade notes](https://docs.qauth.dev/operate/upgrades/#an-account-keeps-its-claim-when-an-admin-changes-its-address)).
- **Changing an admin's credentials ends everything that signed in with them.**
  When `admins.credentials.update` removes a credential, it now also revokes the
  account's refresh tokens, spends its unredeemed codes and stops its sign-ins in
  progress, as a removal on a user's account does. A removal and a new enrolment
  link both delete the account's recovery codes and end an enrolment link nobody
  used. The approval shows it. The admin role needs two new grants
  ([upgrade notes](https://docs.qauth.dev/operate/upgrades/#the-admin-role-needs-two-new-grants-for-admin-credentials)).
- **A realm's MFA policy holds after a registration and a password reset.** Where
  the realm's `signIn.mfa` asks a second factor of the account, neither ends in an
  authorization code: the person signs in with the new password and proves or sets
  up the factor, as a client that requires MFA of its own already asked. At the
  authorization challenge endpoint the answer is `redirect_to_web`.
- **A resource server a developer registers changes nothing for its URL until an
  admin approves it** ([#605], ADR-020 §3). A token request that names it is
  answered as if no one had registered it; it was refused. One an admin disabled,
  or approved before, is still refused with `invalid_target`. The realm's issuer
  and its endpoints cannot be registered, nor a URL a client names as an ID-JAG
  target, and a realm holds at most 1,000 pending ones. Each request reads only
  the registered resources it names or whose scopes it asks for. **Upgrading:**
  disable a pending or rejected one whose URL should get no token. See the
  upgrade guide.
- **A deleted client's access tokens end with it.** Introspection answers them
  inactive, and the userinfo and token endpoints and QAuth's own APIs refuse
  them, as they refuse a suspended client's.
- **The emergency retirement takes `ml_dsa_token_signing` keys** too, in the
  admin API, the admin console and `auth-server:keys:retire`. A new key of the
  same parameter set signs in its place, and `key.emergency_retired` names the
  key's purpose.
- **A realm file import is bounded.** One import through the admin API takes at
  most 5,000 entries and makes at most 5,000 changes, and a refused file is
  answered with its first 100 problems. A file that nests deeper than 32 levels
  is refused. **Upgrading:** split a larger import into several files.
- **The admin API checks more of a request as it runs.** A change of a client that
  holds a `qauth:admin:*` scope, or gets one, needs a second admin where the realm
  makes any operation a two-admin one, and `clients.preview` says so. An approval
  counts only while the passkey it was given with is registered. A token that
  expires or is revoked, or whose signing key is retired in an emergency, while the
  body of its request arrives is refused. The
  deletion of a service account waits for a change of the realm's policies in
  progress, so an `admin.workloadIssuers` entry saved at the same moment is seen.
- **The public endpoints bound and count a request before they read it.** A body
  is at most 128 KiB unless its route says otherwise, and 64 KiB at the token,
  introspection, revocation, device authorization and userinfo endpoints; it was
  1 MiB. `INTROSPECT_RATE_LIMIT` now counts every introspection request an
  address has refused, a malformed one included, and past it the address is
  answered `429` before its body is read. A client that keeps calling past its
  budget is refused there too, once its address has as many `429` answers as
  `INTROSPECT_CLIENT_RATE_LIMIT`. The Interaction API counts every post of an
  address before it reads it, and at most 10 new passwords a minute per address are checked.
  The authorization challenge endpoint counts the requests it refuses for their
  headers. A `client_secret` is at most 1024 characters, a `code` 512 and an
  introspected or revoked `token` 32768. A form has at most 1000 fields.
- **Clients that registered themselves share one introspection count per
  address.** Those that authenticate with a secret make at most
  `INTROSPECT_RATE_LIMIT` introspection calls per window from one address, all
  of them together. **Upgrading:** give a resource server that registered itself
  a budget of its own (`introspectionRateLimit` in the admin API), or have it
  authenticate with `private_key_jwt`; either takes it out of that count.
- **A new password's strength is read from its first 50 characters**, not 100,
  and a set of recovery codes shown again in one sign-in counts on the sign-in's
  round limits.
- **fastify raised to 5.12.10.**
- **A sign-in with a wallet follows the realm's MFA policy** (ADR-017 Decision
  4). Where the realm asks for a second factor, the person proves a passkey or an
  authenticator app's code after the credential, or sets one up. **Upgrading:** a
  realm whose `signIn.mfa` is `off` sees no change. See the upgrade guide.
- **A request that needs a new sign-in asks an upstream provider for one**, with
  `prompt=login` and `max_age=0`, and takes the provider's answer alone only when
  its `auth_time` shows it. A plugin's `start()` gets `freshSignIn`, and its
  identity may carry `authenticatedAt`. **Upgrading:** check that your providers
  send `auth_time`. See the upgrade guide.
- **Tokens carry `auth_time` only when QAuth knows when the person signed in.**
  After a sign-in with only an upstream provider whose answer did not show it, the
  ID token and the access token leave it out, and so do refreshed ones, in
  families from before the upgrade too (migration 0142). **Upgrading:** an app
  that requires a recent sign-in asks such a person for one. See the upgrade
  guide.
- **The page that links an upstream account shows the domain of an address only
  when the provider verified it** (`a…@example.com`); any other account shows as
  its first character (`a…`), in the notice mail too.
- **Callbacks of an upstream provider that belong to no sign-in of the browser
  are counted apart** from those of the sign-ins it started, each against
  `LOGIN_RATE_LIMIT`. A `form_post` answer has the general request limit, one
  count for each sign-in, under a ceiling of ten times that limit for an address.
- **An SSF stream hears nothing new about a user once the hourly sweep has seen
  the relation end**, also while it is paused or its deliveries are failing.
  Events already queued are still sent, the one that tells of the end among
  them. **Upgrading:** where the roles have database users of their own, apply
  the grants before the new version starts; the migration runner does it when it
  knows the users. See the upgrade guide.
- **An SSF stream update checks the type and the size of every member.** `iss`,
  `aud`, `events_supported`, `events_delivered`, `min_verification_interval` and
  `inactivity_timeout` must have the types SSF 1.0 gives them; another type is
  now a `validation_error` instead of a `bad_request`. A receiver that sends
  back what it read sees no change.
- **A passkey registration carries no attestation certificate.** QAuth asks for
  `attestation: "none"`, for which a browser removes one, and now refuses a
  statement other than `none` or `packed` without a certificate. Passkeys already
  registered keep working.
- **An encrypted wallet response is read within bounds.** The protected header
  may take 4096 characters, and its `epk` must be a P-256 public key. A response
  that is not so is refused like any other that does not decrypt. A wallet that
  follows HAIP 1.0 sees no change.
- **A remembered consent keeps at most 100 resources**, and about 64 KiB of
  them. An approval is always remembered; past the bound others of the same
  person and client are forgotten, and the person is asked again when the client
  next names one. **Upgrading:** the migration locks `oauth_consents` until
  it is done, so sign-ins that read a consent wait, and it empties the remembered resources of a
  consent that holds more than 1 MiB of them.
- **The delivery role finds a back-channel logout client by the event that
  names it.** It no longer lists every client with a `backchannel_logout_uri` in
  each cycle, so its work follows the sessions that end. What a client receives
  is unchanged. **Upgrading:** the migration builds an index on `oauth_clients`;
  registering or changing a client waits until it is done.
- **What ends a person's access ends it everywhere.** A sign-out everywhere, a
  new password, a person's own change of sign-in address, a withdrawn consent
  and the end of a session also end a device approval the device has not
  collected. A password change or reset, or a credential's removal, ends a
  sign-in or a token request under way at that moment. A password change or reset ends the account's unused reset
  link, and a disablement ends any unused link of the account. See the upgrade
  guide for migrations 0132 and 0133.
- **A code and a device approval are held to the client's scopes as they are
  now.** A scope taken off the client since the person's consent is refused with
  `invalid_scope`, as at a refresh.
- **A wallet's Disclosures must be canonical base64url.** A presentation with a
  Disclosure in any other spelling, padded or with a character outside the
  alphabet, is refused before its claims are read. SD-JWT encodes them so
  already, and a wallet that follows it sees no change.
- **The operator commands receive their arguments as typed.** The Nx targets
  `db:*`, `events:verify-chain`, `keys:*`, `service-accounts` and
  `migration-runner:migrate` start their script directly, with the arguments of
  the command line unchanged. The commands and their options stay the same.
- **minimatch 11 raised to 11.0.25.** It fixes GHSA-p9q2-3w37-w9wr, a denial of
  service: compiling one crafted glob pattern of a few KB holds the event loop
  for seconds. The auth server's image ships minimatch under `@fastify/static`,
  which matches no pattern a caller sends.
- **testcontainers and postcss-selector-parser raised, and the glob and
  minimatch acceptances gone**. testcontainers 12.2.3 replaces archiver with
  tar-fs, which takes glob 10 and the older minimatch copies out of the tree.
  The four advisories accepted for them, GHSA-3g3m-2fjr-6pw4,
  GHSA-c6wh-w8c3-cv3g, GHSA-g3hv-75wg-m249 and GHSA-c859-jr93-m5j4, leave
  `pnpm-workspace.yaml`, as do the cross-spawn and brace-expansion 2.x floors,
  which nothing asks for any more. It reaches only the integration-test
  harness; undici 8 moves to 8.14.1 with it, the version it asks for.
  postcss-selector-parser moves to 7.2.1, past the 7.1.8 fix for
  GHSA-67xj-gfww-g738 (CVE-2026-144684), a denial of service on crafted
  selectors. It reaches only the docs site's build, through the code
  highlighter, on the site's own CSS. Neither package is in a published
  image.
- **Every container image is pinned by digest** ([#1547]). The Dockerfiles, the
  Compose files and the workflows named their images by tag alone, so the same
  checkout could build on, or run, other content the next day. Each now carries
  `tag@sha256:…`, and Dependabot proposes the newer digest of the same tag once
  it is 7 days old. **Upgrading:** `docker compose pull` brings no newer PostgreSQL, Redis or
  nginx build any more; a newer checkout does, or an override file that names one
  ([Docker guide](https://docs.qauth.dev/operate/docker/#overview)).
- **The consent screen shows a CIMD client's whole `client_id` URL when its host
  is not on the realm's allowlist** ([#917], ADR-019 Decision 6). With the
  default `accept-any-https` trust policy, anyone who can publish a file on a
  host that serves many people's files was shown under that host alone. The
  screen now also shows the URL, with its port, path and query, under the host,
  as text and never as a link. In a realm whose `allowlist` policy accepts the
  host, the screen shows the host alone, as before. The Interaction API's
  `ClientDisplay` carries the URL in the new optional member `clientIdUrl`, on
  every step that names a client. **Upgrading:** a ceremony app of your own has
  to show it under `verifiedDomain`; until it does, its consent screen shows
  what it showed before.
- **The admin API runs no plugin code** ([#950]). A process of the `admin` role
  imported every package of `AUTH_METHOD_PLUGINS`, only to read what the plugin
  is, and ran the plugin's own schema on a config with its secrets opened. That
  process also holds the KEK and every signing key when it runs the `signer`
  role, which configuring a plugin needs. It now reads the package's manifest and
  checks a config against the JSON Schema in it; only a process of the `web` role
  imports a plugin, and refuses to boot when the code and the manifest differ in
  anything but that JSON Schema. A rule a plugin has only in its code, such as a
  Zod refinement, is no longer checked at the configure: a config that breaks it
  is stored, and refused at sign-in.
- **A mailed pass now takes its owner past the send ceiling**
  ([#637], ADR-017 Decisions 5 and 7). A third party who sends an address
  30 codes a day holds it at its per-address send ceiling, so the owner's
  own reset code stops too; the owner then gets the send-ceiling or
  password-disabled notice, whose link carries a single-use pass. The page
  that link opens (`GET /auth/pass`) could be read but not answered, so the
  owner had no way past the ceiling for 24 hours. It now runs the reset or
  registration the pass carries on the hosted pages, for no client, and
  mails only the address the pass is bound to. Every code of that start goes
  past the per-address send caps while the pass lives: a send no longer
  spends the pass, so a lost or refused mail leaves the owner a way through.
  The start spends it once it finishes. A registration needs the
  realm to offer sign-up. When it finishes,
  nobody is signed in, and the browser goes on to a sign-in
  with the address filled in. A registration whose address an account holds
  by then creates nothing and goes on to that sign-in once the code proves
  the mailbox. A cancel spends nothing.
- **A password is disabled after 100 wrong attempts in a row** ([#615], ADR-017 Decision 7, NIST SP 800-63B-4
  §3.2.2). The per-account failure ladder already made each attempt wait
  from the fifth failure, up to 15 minutes; its hard action, which disables
  the password at the 100th consecutive counted failure, now runs where the
  owner has a way back that a third party cannot block. In a
  realm that can send mail, the 100th
  failure marks the password disabled (`user_credentials.disabled_at`),
  logs the operator alert `password disabled by the failure ladder` and
  mails the owner the password-disabled notice, whose pass takes the
  hosted reset past the per-address send caps. Until the reset, every
  sign-in surface refuses the password as a wrong one, and the reset ends
  the disable. It reaches only a password whose address its mailbox
  proved: the reset by mail refuses any other, such as an account an
  operator verified, so that account keeps the waits alone. In a
  realm that cannot send the notice nothing changes: the 100th failure only
  logs a warning, as before. An upgrade brings the disable at once; a password guessed at for weeks may be disabled by its next
  wrong attempt.
- **User event and admin event viewers in the admin console** ([#706],
  ADR-020 §3, ADR-019 Decision 7). `/user-events` lists a realm's user
  events, filtered by user, client, IP address, type and days;
  `/admin-events` lists its admin events, filtered by the admin who acted,
  the target, the type and days. Both are tables, oldest first and paged by
  the events API's one cursor, with a filter form that works without
  JavaScript, a detail drawer that shows everything an event recorded, and
  an empty state that says what QAuth records. An admin change shows its
  diff, always, with every secret masked, and its approvals: the requester,
  each approver and the passkey credential of each. Each page says how long
  the realm keeps the category and the oldest event it holds. Nothing on
  them changes or deletes an event. The admin API gains what they read:
  `events.list` filters by `actor`, `ip` (compared as an address), `target`
  (admin events only) and `to` (migration 0115); `eventTypes.list` lists
  every event type with the readable title the registry now requires of
  each (a type without one fails the build); and `eventRetention.get`
  answers each category's retention and its oldest event. All three need
  `events.read`.
- **A `private_key_jwt` client made through the developer API gets no
  client secret** ([#603]). The create, and the deprecated `/api/clients`
  that shares it, minted a working secret for every
  method but `none` and returned it, though a key client never authenticates
  with it; the secret then sat in the answer and in whatever saw it, and
  started to authenticate the client if its owner switched it to
  `client_secret_basic` or `client_secret_post`. Such a client now stores the
  hash of a value no one is given, as a public client does, and the answer
  carries no `client_secret`; after a switch to a secret method, the owner
  makes one under `/developer/v1-rc.1/clients/{clientId}/secrets`. Clients
  made before keep what they hold.
- **Dependency advisories: css-what and protobufjs fixed, the development
  tooling's glob and minimatch acceptances checked again**. css-what moves to
  8.1.0, which fixes GHSA-2xp8-p559-r942 and GHSA-9j36-46c5-8qff (deeply
  nested selectors overflow the stack in `parse()` and `stringify()`) and
  GHSA-4x64-245j-54h4 (raw `{`, `}`, `@` and `(` accepted at the start of a
  name and written back out). It reaches only the docs site's build, through
  svgo, whose SVG optimizer the site does not enable. The 7.x line has no
  fix, so this takes the 8.x major, whose one breaking change is that the
  package is an ES module only. protobufjs moves to 7.6.6, which fixes
  GHSA-vr58-973w-rrxh (unbounded recursion in `Any.fromObject`) and
  GHSA-85hq-9rm8-3w8q (malformed input decoded across field and message
  boundaries); it reaches only the integration-test harness, through
  testcontainers. The four glob and minimatch acceptances stay until
  2027-01-06, checked again: the newer releases of jest, test-exclude and
  archiver-utils still ask for a glob or minimatch in range. The picomatch
  and deepmerge acceptances leave `pnpm-workspace.yaml`, as both advisories,
  GHSA-fc5q-39xc-vjpf and GHSA-gcqx-w48m-w2h4, were withdrawn.
- **semver floored to its patched releases**. semver 6.3.2 and 7.8.6 fix
  GHSA-rfgr-cjwv-66j6 (CVE-2026-137201), a regular-expression denial of
  service when parsing a version range, and the lockfile held 6.3.1 and
  7.8.5. The 6.x line reaches only the build and test tooling, through
  Babel. Of the 7.x consumers only fastify ships: it checks each plugin's
  declared `fastify` range at boot, and those ranges come from the plugins'
  code, never from a request.
- **parse5 moved to 8.1.1 under the docs site**. parse5 8.1.1 fixes
  GHSA-wp8c-jm64-5g84, a high-severity denial of service in its HTML
  parser, and the 7.x line has no fix. The lockfile's one 7.x copy,
  parse5 7.3.0, came through hast-util-raw 9.1.0 (docs site → Astro's
  markdown pipeline → rehype-raw); hast-util-raw 9.2.2 asks for parse5
  `^8.1.0`, so it moves to 9.2.2 and takes the fixed release. The parser
  reaches only the docs site's build, where it reads the repository's own
  Markdown; no QAuth server ships it.
- **domutils moved to 4.1.2 and es-toolkit to 1.53.2**. domutils 4.1.0 fixes
  two high-severity denials of service, GHSA-67qx-9g9r-35qr in `getFeed()`
  and GHSA-42h4-gpjh-8xhf in `removeSubsets()`, and the 3.x line has no fix,
  so an override takes it across the major. The auth server ships it: its
  mail templates become plain text through htmlparser2, which calls neither
  function, so no released version is exposed through QAuth. The docs site's
  svgo brought it too, through css-select, which moves to 7.0.0, the release
  for domutils 4. es-toolkit 1.53.1 fixes GHSA-mc5p-3gj7-h877, code injection
  through its `template()`; only commitlint, development tooling that does
  not call it, held an older copy.

### Fixed

- **"Not you?", "Use another account" and "Use another address" offer the
  passkey again.** They started the sign-in over at the address, also in a realm
  whose sign-ins start with the passkey.
- **The device confirmation page holds "Continue" for a second**, from when the
  details of the request are on the page, and again each time the page loses the
  focus, as the consent page holds "Allow". "Deny" always works.
- **The notice of a disabled password is sent again.** When the mail that tells
  the owner that too many attempts disabled their password could not go out, the
  next failed attempt sends it. The attempts disable only the password they were
  made against, so one that replaced it meanwhile stays usable. Migration 0141
  adds `user_credentials.disabled_notice_at`.
- **Sessions, factors and recovery codes, small corrections.** A sign-in begun
  less than a second after a password change, a reset or another change that ends
  the sign-ins in progress starts over. Such a change is refused while Redis is
  unavailable. A sign-in that makes the owner choose a new password goes on
  when the realm also asks for profile details. Ending a client's part of a session also
  spends a code of the client that nobody redeemed yet.
- **Known IP addresses, one rule for every address.** An IP address somebody
  signed in from in the last 30 days is now known in the realm, not to one
  account. It skips the wait after wrong passwords and wrong reset codes for
  every address alike, up to 20 times a day over all of them; for a password,
  still within 20 failures of one run. Somebody who can sign in to the realm can
  use up those 20 for another account, whose password then waits as from a new
  address; a passkey or a password reset goes past it. When an address has had all the mailed codes it may get,
  a request from such an IP is answered as any other and never with `429`; the
  mail goes only to an account that itself signed in from there, and any other
  enabled account at its ceiling gets the notice with a link instead, at most
  once a day. Known IPs count from the first
  sign-in after the upgrade.
- **Clients, tokens and registration, small corrections.** A client moved onto a
  secret method, or off one, keeps none of its secrets. Its owner cannot add
  `client_credentials` to a client that holds a scope or an audience an
  administrator gave it, and an update through `/api/clients/{id}` is checked
  against the client as it is when it is written. A client holds at most 100
  static API keys that work, and `GET /api/clients/{id}/api-keys` answers at most 500. A replayed code or refresh token also ends the access tokens an agent
  exchanged for the grant's. A CIMD agent exchanges another client's token only
  when that client's configured audience lists it. A CIMD client whose host does
  not resolve or has no public address is `503` `temporarily_unavailable`, and
  one suspended while its document is fetched is refused at once. A CIMD
  `client_id` with a raw `\`, `^`, `|`, `` ` ``, `{` or `}` in its query is
  refused: its developer writes the character percent-encoded. A client's
  registration computes a hash only for a secret, and too many at once answer
  `503`. `/oauth/revoke` answers `503`, not `200`, when it cannot check a token's
  signing key. A body over the size limit does not count against
  `TOKEN_RATE_LIMIT` or `INTROSPECT_RATE_LIMIT` at `/oauth/token` and
  `/oauth/revoke`, nor a fault of the server at `/oauth/introspect`.
  **Upgrading:** see the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#clients-secrets-the-client-credentials-grant-and-api-keys).
- **Sign-in requests, upstream providers and wallets, small corrections.** The
  page that links an upstream account, and the notice email after it, name the
  account at the provider in a short form (`a…@gmail.com`); a `qauth_link`
  request shows that page too. A request a client may not make is refused before `/oauth/authorize` reads the
  browser's accounts, and one whose consent screen cannot be shown ends on a
  QAuth page. A person who signs in to another account than the one the request's
  `id_token_hint` names gets `login_required`, not a code. Opened device links
  have hard stops of their own, apart from those of typed codes. The choice
  between a new account and an existing one after an upstream sign-in follows the
  provider's trust as it is when the person answers. `emailCodeAfterPassword` is
  refused as `true` until the check exists, and a client that stores `true` is not
  first-party. A wallet is linked only by a sign-in with the account's strongest
  factor. A credential that discloses `key_storage` selectively is
  refused, a status list without `exp` is taken for at most
  `OID4VP_STATUS_LIST_MAX_AGE` seconds (new, two days), one list that fails no
  longer stops the others of its host, and a certificate chain with an unknown
  critical extension or a path longer than its issuer allows is refused.
  **Upgrading:** see the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#sign-in-requests-first-party-apps-and-wallets).
- **The admin API, small corrections.** `plugins.update` and `plugins.enable` need
  `If-Match`, and their approver sees the whole change. The approver of a new
  sign-in address sees it unmasked. A scope added to a first-party client is a
  security change. Filing an approval that shows stored values needs the
  permission to read them. The caller's grants are read again once its request
  has arrived, and an approval counts only while the admin who gave it may still
  give it. An id in an admin path is read in lower case. An import creates no
  client named like a protected resource, a QAuth name or an account, keeps a
  suspended client suspended (`suspended` in the realm file), and takes at most
  20,000 items in the lists of its entries; a client named like a registered
  resource gets no token for it unless its `audience` lists it. A plugin's kept
  secrets are held to each URL member by its exact path. A service account that
  `admin.workloadIssuers` still names is not deleted (`409`), and the preview of a
  realm's policies refuses what the save refuses.
  **Upgrading:** see the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#the-admin-api-approvals-plugins-imports-and-service-accounts).
- **Keys, limits, logs and mail, small corrections.** A connection to the internal
  listener belongs to the TLS files it was opened under, and at most 256
  connections, 128 from one address, wait for their handshake at once. Each
  service role has a queue of its own for a realm's SLH-DSA signatures. The admin
  API makes at most 12 emergency key retirements an hour for a realm (`429`), and
  nodes read the key denylist of the last 30 days. `HEAD` counts with `GET` in
  every route's rate limit, and `/oauth/authorize`, `/oauth/userinfo` and
  `/oauth/end-session` have one limit for all their methods. The ceremony app
  counts the sign-in pages other sites open apart from the person's own. The log
  censors `attributeValue` and the handle of a wallet request object. The `mock`
  mail provider shows a mail in the log only with `NODE_ENV=development`, and a
  production server names each realm that uses it at boot. Resend sends each mail,
  also one with the text of an earlier one.
  **Upgrading:** see the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#keys-limits-logs-and-mail).
- **The consoles, the developer portal and the consent page, small corrections.**
  The portal answers every page with a Content Security Policy that names its own
  scripts by a nonce. Both consoles send `Cross-Origin-Opener-Policy:
  same-origin`. A change in the account console that waited for a new sign-in is
  named on the page and made once the person confirms it. The admin console takes
  the realm's logout notice at `/auth/backchannel-logout`, and a signed-in page
  that another site opens leads on through a link. It marks a client whose name
  nobody verified, and shows each member of a group by an identifier or its id. A
  secret or a link shown once leaves the page with the browser. The texts that say
  what a confirmation in the account console does cannot be replaced through
  `localization.overrides`; the realm policy document is `1-rc.8`. "Allow" on the
  consent page waits until the page has been in front of the person for a second.
  **Upgrading:** see the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#the-consoles-the-portal-and-the-consent-page).
- **The Node SDK, the seed, the reference deployments and the CLI, small
  corrections.** `@qauth-labs/node` starts no session for a sign-in whose `sid`
  ended while it was completing, binds a pending login to its issuer and client,
  and reports a failed store as `store_unavailable` without the store's own error.
  Its Redis store prunes a long index in parts, and the first-party memory store
  counts sign-ins in progress apart from records with tokens. Through Nx,
  `db:seed-oauth-clients` writes new secrets to a file its owner alone can read
  (`--secrets-file`). The reference proxy logs no query string and no `Referer`, and
  the distributed deployment publishes its port on IPv4 alone. The `qauth` CLI
  treats a CI job as no terminal, and `qauth migrate` asks a person whose only second
  factor was recovery codes for a new one.
  **Upgrading:** see the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#the-node-sdk-the-seed-the-reference-proxy-and-the-cli).
- **The account API and the sign-in pages, small corrections.** The current
  password is refused as the new one, with the reason `blocklisted`. New
  recovery codes answer `409` `conflict` to a sign-in with the password alone
  while a second factor is new. Every start of an address change counts on the
  account's ten an hour, and the owner of a taken address is told once a day.
  The account API counts `RATE_LIMIT_MAX` for each client a sign-in uses. An
  action an admin asked for that the person then reports is listed as reported.
  A sign-out that leaves other accounts signed in says so. After a password
  reset, an account that owes `setup_mfa` or `setup_passkey` signs in and sets
  it up before an app gets a code. A page of the account security log reads only
  the events it lists. **Upgrading:** migration 0140 adds an index on `events`;
  see the [upgrade guide](https://docs.qauth.dev/operate/upgrades/#an-index-for-the-account-security-log).
- **An upstream OIDC preset plugin's `upstreamConfig` and `identityClaims` may
  read `this`** ([#1555]). They were called apart from their preset, so one that
  read a member of the preset failed, for every config or at every sign-in.
- **A registered ML-DSA backend whose `verify` rejects refuses the token**
  ([#1555]), as one that throws does. No backend QAuth ships returns a promise.
- **The admin API looks up the hosts a request names before it opens a
  transaction**, so a slow name server holds no database connection.
- **`@qauth-labs/admin` cleans a server's error text in time that grows with its
  length and no faster.**
- **Rate limits for backends that serve many people from one address.** The
  account API counts `RATE_LIMIT_MAX` for each sign-in, not for each address. At
  `/oauth/token` and `/oauth/revoke`, a client that proves its credential has 600
  requests a window for each address, or the route's limit where that is higher;
  `TOKEN_RATE_LIMIT` and `INTROSPECT_RATE_LIMIT` count the other requests:
  refused ones, public clients and clients that registered themselves. The
  developer portal and both consoles report the visitor's address with every
  request to the realm, and a browser may finish 20 sign-ins a minute, as it may
  start. **Upgrading:** name the consoles' addresses in `TRUST_PROXY` beside the
  portal's. `docker-compose.yml` gives them fixed ones (`<prefix>.50` and `.60`)
  and names them by default. With its `proxy` service, set
  `QAUTH_PROXY_REALM_HOST` to the realm's host.

- **The public documents and the post-quantum signatures have rate limits of
  their own.** The discovery documents, the JWKS and the shared-signals key set
  answer 300 requests a minute each, and `GET /pqc/signature` 600, for each realm
  and client address. They no longer count under `RATE_LIMIT_MAX`.

- **SMTP mail is sent from a process of its own.** The name lookup and the SMTP
  session of each mail run in a short-lived Node process with an empty
  environment, `smtp-session.js` in the image. A mail that is not sent within 60
  seconds, its wait included, fails and its process is killed. At most 12 run at
  once and 4 to one relay's domain; further mails wait, up to 100 to one domain
  and 400 in all. **Upgrading:** each process takes about 60 MB while it sends.

- **`@qauth-labs/resource-guard` takes one spelling of a token.** A JWT whose
  parts are not canonical base64url, as RFC 7515 writes them, is refused with
  `401`. In `introspection` mode the answer for a token the guard verified
  itself is kept under its header and payload, so it is asked about once
  however its signature is written.

- **Event deliveries share their slots by owner too.** The back-channel logout
  notices of clients that set their own `backchannel_logout_uri` take turns by
  the person whose session ended: one person's notices hold no more slots at a
  time than one destination may, and all of them together at most half of a
  node's. Destinations an admin set, webhooks and SSF streams keep the rest.

- **Docker Compose turns on the admin API, passkeys and both consoles**
  ([#1601], ADR-019 Decision 7). `docker-compose.yml` passed the auth server a
  fixed list of settings, and many were missing from it, so `ADMIN_API_ENABLED`,
  `WEBAUTHN_ENABLED`, `FIRST_PARTY_LOGIN_ENABLED`, the `SMTP_*` settings and
  others did nothing in `.env`. Every setting an operator makes now arrives, and
  a test fails when a new one does not. `docker-compose.consoles.yml` puts the
  consoles where they reach the admin API, which stays off every published
  port, `scripts/console-clients.mjs` makes their keys and clients, and
  [Consoles](https://docs.qauth.dev/operate/consoles/) goes from an empty
  checkout to an admin signed in with a passkey. **Upgrading:** a setting that
  has been in your `.env` without effect takes effect now; see the
  [upgrade guide](https://docs.qauth.dev/operate/upgrades/#compose-passes-every-setting-on).
- **The admin console's sign-in and sign-out reach the realm in every browser**
  ([#1601]). Chromium and WebKit apply `form-action` to the redirect after a
  form, so with the realm on another origin the "Sign in" button did nothing;
  the policy now names the realm's origin. The sign-out was refused with `403`,
  because its form carries `Origin: null`: `Sec-Fetch-Site` now decides whether
  a post comes from the console's own pages, as in the account console.
- **A page in a right-to-left language mirrors** ([#1559], ADR-020 fork F). The
  components of `libs/ui` and the pages of the admin console put margins,
  borders and text on the left or the right by name, so a language added as
  [the guide](https://docs.qauth.dev/extend/add-a-language/) says, such as
  Arabic, kept lists, tables and the switch on the wrong side. They now name the
  start and the end, and a lint rule and a browser check keep it so. The
  developer portal does the same, for when it is translated. Pages in English
  look the same.
- **An account that signs in only through an upstream provider can meet a
  required MFA policy** ([#1466], ADR-017 Decision 4). Where `signIn.mfa`, the
  realm's or the client's, required a second factor of such an account, its
  sign-in ended with nothing to set up, and the account stayed locked out until
  the policy was lowered. The sign-in now asks the person to set up a passkey,
  with no way to skip it, and then to use it, so the tokens' `amr` is
  `["pop","mfa"]`. This needs passkeys: where the policy does not allow them, or
  the server has them off (`WEBAUTHN_ENABLED`), such an account still cannot
  finish signing in. The admin console now says what the policy asks of these
  accounts beside it, before the change is saved.
- **A split deployment's `web` nodes mail their codes** ([#711], ADR-019
  Decisions 8 and 9). The `web` role serves the hosted sign-up, sign-in and
  password reset, but could not read a realm's SMTP password or Resend API
  key: each code failed with "`mail.smtp.password` is not set", unless the
  process held the `api` or `signer` role too. Its database user may now read
  `realm_secrets`, which holds ciphertext, and the signer opens a mail secret
  for it, as it already allowed. **Upgrading:** the migration runner gives the
  grant to the roles' database users it is told of. A deployment that grants
  by hand runs
  `GRANT SELECT ON TABLE "realm_secrets" TO <web_role>;` before the new
  version starts.
- **The consent after a sign-in that a recovery code completed says the code
  was used** ([#650]). The step read's `notice` `recovery_code_used` reached
  only the step after the code; a code that completed the sign-in left it to
  the mail, and an account with no email address heard nothing. It now goes
  to the request's next interaction, such as the consent after the sign-in:
  that interaction's first step read carries it once, and the ceremony app
  shows it above the consent. "Print the codes" prints the codes black on
  white in a dark theme too, and the hosted UI guide now says that a reload
  of the codes page is `200` without the codes, while a later personal read
  or download is `410` `already_shown`.
- **The Docker setup test no longer deletes an install's database.**
  `scripts/test-docker.sh`, which the Docker guide recommends, ran
  `docker-compose down -v` on the project of the checkout, without a question.
  It now runs as a Compose project of its own, `qauth-docker-test`, and stops
  without changing anything where QAuth containers exist or an earlier test left
  data (`--reset` deletes that data). It needs `docker compose`, not
  `docker-compose`. **Do not run the script of an earlier release beside an
  install.**
- **The background jobs hold one database connection for their locks, not one
  each.** Eleven jobs run on a node with every role and keep their locks for up
  to 10 minutes past the hour, so with the `DB_POOL_MAX` of 10 that
  `docker-compose.yml` sets, they could hold the whole pool, and requests failed
  until a lock was released. If the shared connection drops, every running job
  stops and runs again at its next interval.
- **The name of a copy button follows its text.** For two seconds after a copy,
  the button in the consoles and the developer portal shows "Copied" while
  assistive technology still read "Copy", so voice control did not find it
  (WCAG 2.5.3). `@qauth-labs/ui` no longer has the message
  `ui.copy-field.copy-label`.

- **What a mode without the hash-based signature does, corrected.** A
  `SIGNING_ALGORITHM_MODE` without `+slh-dsa-sha2-128f` stops new SLH-DSA keys
  only for a realm whose key set has none; a realm that has one keeps it through
  every rotation the server makes. The boot warning, the post-quantum runbook and
  ADR-022 said or implied otherwise. The runbook now says how to take a realm
  off it: [Leaving the hash-based signature](https://docs.qauth.dev/operate/pqc-runbook/#leaving-the-hash-based-signature).

## [0.3.1] - 2026-12-17

The admin console manages a realm's users, how they sign in and recover,
their sessions, consents, linked accounts and data export, its roles and
groups, its admins, admin roles and service accounts, and has an approvals
inbox and a two-admin rule screen. A security operation is approved with a
passkey, and an admin token needs a passkey sign-in. The developer portal,
the account console and the admin console sign in through `/oauth/authorize`.
A client holds two secrets while it moves to a new one. `@qauth-labs/admin`,
the typed client of the admin API, is in its first release. It has
migrations 0102 to 0105. Read the
[upgrade guide](https://docs.qauth.dev/operate/upgrades/) before you upgrade:

- **Breaking**: a person's token gets an admin scope (`qauth:admin:*`) or the
  admin API's audience only after a sign-in with a passkey that verified the
  user ([#623]). Before you upgrade, make sure each person who uses the admin
  API holds a passkey of their realm (`WEBAUTHN_ENABLED=true`). An admin with
  no passkey cannot approve a security operation. Service accounts keep their
  own rule.
- **Breaking** for the developer portal ([#710]): it signs developers in
  through the realm's `/oauth/authorize` as the system client. Set
  `PORTAL_ISSUER`, `PORTAL_CLIENT_KEY_FILE` and `PORTAL_URL` on it, and
  `PORTAL_CLIENT_ID` where `SYSTEM_CLIENT_ID` is not `system`, and run the
  migration runner with the system client's settings. `PORTAL_SESSION_SECRET`
  and `PORTAL_SESSION_TTL` are removed: set on the portal or the auth server,
  either stops it from starting. Every developer signs in once more, and a
  portal of more than one instance needs sticky sessions.
- **Breaking**: an unclaimed account, a password account whose address nobody
  proved and no operator verified, ends at the first registration or password
  reset that proves its mailbox, with everything it holds, a developer's
  clients and API keys included ([#641]). Before you upgrade, ask the owners
  of unverified accounts, developers first, to sign in and confirm their
  address.
- **Breaking** for `@qauth-labs/resource-guard` ([#667]): it refuses, in every
  mode, a token whose `act` chain is deeper than `maxActDepth` (4) or has a
  link that names no actor, and `ValidatedToken` gains a required `actors`
  list.
- A deployment that applies grants by hand adds, before the new version
  starts, the grants of migrations 0102, 0104 and 0105 that the guide lists,
  and gives the `admin` role `SELECT, UPDATE` on `oauth_consents` and
  `SELECT` on `session_refresh_families`. The migration runner applies them
  for every other deployment.
- Migration 0102 holds back writes to `oauth_clients` and `realms`, 0103
  holds back sign-ins, codes and refreshes, and 0104 writes to `audit_logs`
  and `users`, each until the migration run commits: run it when no long
  transaction holds those tables. Migration 0103 can deadlock with a code
  exchange; if Postgres ends the runner, nothing was applied: run it again.
- `regenerate-secret` records `client.secret_added` and
  `client.secret_retired` in place of `client.secret_rotated`, and its
  developer API route is deprecated: use `/clients/{clientId}/secrets`.
- During a rolling upgrade, tokens from a session, a code or a refresh that a
  node of the previous release serves name no upstream provider in
  `qauth_upstream`, and the session cache's entries are read once from
  Postgres.

### Added

- **An account's sessions, consents, linked accounts and data export in
  the admin API and console** ([#699], ADR-020 §3 and Appendix). The admin
  API lists an account's live sessions, its consents and its linked
  upstream and wallet accounts, ends one session or revokes one consent
  (`qauth:admin:write`), and signs the account out everywhere
  (`users.sessions.revokeAll`, a security operation with an approval and
  `If-Match`). A session that ends sends back-channel logout to the apps
  it signed in to, and its refresh tokens are revoked; `user.session_revoked`
  gains the reasons `admin_revoked` and `admin_signed_out`. `users.export`
  answers one account's profile, attributes, credentials, consents and
  links as JSON (`qauth-user-export/1-rc.0`) with no password hash,
  one-time password secret, key or recovery code. The console's account
  page has Sessions, Consents and Linked accounts tabs, each app named by
  what the server verified, never by its declared name alone ([#900]), and
  its overview downloads the export. The pages are registered in the UI
  checks, an end-to-end test revokes a consent and downloads the export,
  and a graph draws the tabs and their confirmations.

- **The admin console manages a realm's roles and flat groups** ([#683],
  ADR-020 §2 D). `/roles` lists the realm roles and client roles, narrowed
  to one client's by a `GET` form, and creates one, a write, since no
  account holds it yet; a role's page renames it and deletes it behind a
  typed confirmation. `/groups` lists the groups with the roles each
  carries and creates one with its attributes and its default flag; a
  group's page changes its settings, adds and takes away the roles it
  carries, lists its members, adds one with a member picker that searches
  the realm's accounts, takes one out, and deletes the group. An account's
  page has Roles and Groups tabs: every role it holds, directly or through
  a group, the assignment and removal of a direct role, and joining and
  leaving a group. Every change but a new role shows its diff and runs
  through the step-up with a passkey approval; a role's and a group's
  change name the version the page read. Roles and groups still reach no
  token until the mapper engine ([#703]) carries them. The pages are
  registered in the UI checks, an end-to-end test creates a group, makes it
  carry a role and adds a member, each through its diff and a passkey
  approval, and graphs draw each change.

- **The admin console changes how an account signs in and recovers**
  ([#682], ADR-019 Decision 7, ADR-020 §3). An account's page has two tabs:
  the overview, and `?tab=credentials`, which shows its sign-in methods,
  recovery codes, set-up or reset link, email address and enterprise
  subjects. It removes a passkey, the authenticator app or the recovery
  codes and unlinks an upstream, wallet or enterprise account, each behind a
  confirmation, its diff and the step-up; it mails a link to the account's
  own contact address (a write, which the console's step-up function now
  runs), save to an account a mailed link cannot serve (a password guarded
  by a passkey or an authenticator app), or copies a one-time link, shown
  once and only to the admin who
  copied it; it changes the account's email address; and it links an
  enterprise ID-JAG subject ([#432]) for an issuer the server trusts. No
  admin sets or removes a password, and nothing links an upstream or wallet
  account. The tab is registered in the UI checks, an end-to-end test
  removes an authenticator app through its diff and a passkey approval, and
  graphs draw each change.

- **The admin console lists, invites, edits, disables and deletes a realm's
  users** ([#681], ADR-020 §3). `/users` lists the accounts of the realm the
  pages act on, newest first, with a search box (names, sign-in address,
  set-up address or id) and filters (state, sign-in method, realm role,
  attribute, and the days an account was created and last signed in), all a
  `GET` form that works without JavaScript, and an empty state for a realm
  with none. Invite a user creates an account with no password through its
  diff, a write that needs no approval, and the admin API mails one set-up
  link to the contact address given. `/users/<id>` shows an account's sign-in
  methods, set-up link, recovery codes and attributes without a secret; it
  edits the first and last name, disables the account with the enabled
  switch (enabling it is a security operation, with an approval) and deletes
  it behind a typed confirmation, its diff and the step-up. An edit names the
  account's ETag, so a change made since is refused. The console's step-up
  function now runs these three writes (`users.create`, `users.update`,
  `users.disable`) besides the security operations, and still refuses any
  other operation. The pages are registered in the UI checks, an end-to-end
  test invites a user, finds them by search and disables them, and the
  `users`, `user-invite` and `user-delete` graphs draw them.

- **The admin console has an approvals inbox and a two-admin rule screen**
  ([#680], ADR-019 Decision 7, ADR-020 §4). `/approvals` lists the realm's
  approval requests in two tabs: the admin's own, by status, and those
  waiting for their approval, under which come the other admins' requests
  the two-admin rule keeps them from approving, each with why (their own
  request, a role or credential change in the 7 days before it, or a passkey
  registered to the requester). Each request shows its operation as the
  admin API rendered it, its requester, status, expiry and approvals given of
  those needed, and the requester's note as quoted text. Approve opens the
  request's approval page in the ceremony app; the requester withdraws a
  pending request through its diff and the step-up. `/two-admin` edits the
  realm's mandatory two-admin set (`admin.twoAdminMandatoryOperations`) from
  the server's security operations, says whether a change takes one admin or
  two, and saves it through the admin API's preview and the step-up. Both
  warn, with a link to the break-glass runbook, when fewer than two admins
  may approve on the realm. The pages are registered in the UI checks, an
  end-to-end test makes a passkey removal two-admin on a realm, has one admin
  ask for one and give their own approval, and another give the second from
  Waiting for me, and the `approvals` and `two-admin` graphs draw them.

- **The admin console manages admins, admin roles and service accounts**
  ([#679], ADR-019 Decision 7, ADR-020 §3 and §4). Three pages join the
  console's navigation. `/admins` lists a realm's admin accounts, each with
  its kind, its credentials, its roles and where each applies, and from when
  it may approve another admin's request (7 days after it was added or given
  a role), in UTC; it adds an admin, grants and removes a role, and deletes an
  account once it holds none. A new admin's one-time enrolment link is shown
  once, in the outcome of the change that made it. `/admin-roles` shows the
  built-in roles and edits the realm's custom roles with a permission picker,
  the admin API's catalog by class, without retired permissions and, outside
  the operator realm, without the permissions only an operator-realm admin
  uses; `@qauth-labs/shared-admin-settings` now carries that catalog,
  generated from the auth server's registry. `/service-accounts`, for an
  operator-realm admin, lists the service accounts with the grants of their
  own accounts, creates one from its public keys (pasted, from a file or a
  JWKS URL; a private key member is refused in the page and never sent),
  grants it a role, disables, enables and deletes it, and adds or removes the
  workload issuers CI tokens are exchanged against. Every change shows its
  diff and runs through the step-up with a passkey approval. A change of the
  workload issuers shows the admin API's own preview, which the step-up
  function now answers (`action: "preview"`, for the operations the admin API
  previews alone), and its save names the ETag that preview read. The three
  pages are registered in the UI checks, an end-to-end test adds a
  realm-local admin through its diff and a passkey approval, and the
  `admins`, `admin-roles` and `service-accounts` graphs draw them.

- **An operator links an enterprise ID-JAG subject to an account** ([#432],
  ADR-011 gate 14, ADR-019 Decisions 7 and 11). The `jwt-bearer` grant
  redeems an ID-JAG for the account its `(iss, sub)` is linked to, and until
  now nothing but a row written by hand made that link. The admin API makes
  it: `users.idJagSubjects.create` links one subject to an account the
  operator names, for an issuer `ID_JAG_TRUSTED_ISSUERS` lists (whether
  `ID_JAG_ENABLED` is on or not), and `users.idJagSubjects.delete` removes one,
  whatever its issuer. Many go in as one import: `idJagSubjects.imports.plan`
  answers the diff and its digest, and `idJagSubjects.imports.apply` makes
  every link of it in one transaction, under one approval that shows each
  link whole. Each but the dry run is a security operation (`users.security`
  and an approval), so `qauth:admin:write` reaches none of them. A link and an
  unlink need a second admin where the realm's mandatory set lists their own
  id; an import's apply needs one where it lists the apply's id or
  `users.idJagSubjects.create`.
  No address and no assertion is read; a subject maps to one account, and a
  service account's or an admin's account, an unclaimed account and one whose
  mailed invitation is open are refused. The admin audit log
  names the operator, the account, the issuer and the `sub`; the account
  records `user.id_jag_subject_linked` or `user.id_jag_subject_unlinked`, sees
  it in its security log and is told by email. A link signs nobody in, so it
  is never an account's last way in and ends no session. Migration 0105 adds
  the two functions the `admin` role writes through; a deployment that grants
  by hand grants them ([Upgrades](https://docs.qauth.dev/operate/upgrades/)).

- **The account console signs people in, with its shell** ([#684], ADR-020
  §1, §5 and §6, ADR-019 Decisions 3 and 5). The console signs a person in
  through their realm's `/oauth/authorize` with `@qauth-labs/node`, as a
  `private_key_jwt` client with the `web_redirect` profile and a key file of
  its own (`ACCOUNT_CONSOLE_CLIENT_KEY_FILE`), asking for the account API's
  audience; the tokens stay in its server-side session store and the browser
  holds an opaque session id in an `HttpOnly` cookie. Signing out revokes the
  refresh token and sends the browser to the realm's end-session endpoint. The
  shell, phone first, gains the navigation of the account's sections (Profile,
  Sign-in and security, Sessions, Security log, Connected apps), the slot of
  the Authority Tree section, a dark mode that follows the system or the
  person's choice, and each section's empty, loading and error states, the
  error with its trace id. A section's change runs through `POST
  /actions/account`: when the account API asks for a fresh sign-in, the
  console keeps the change for that person, sends them to sign in again with
  the `max_age` asked for, and runs it once they are back. The migration
  runner provisions the console's client from `ACCOUNT_CONSOLE_CLIENT_JWKS_URI`
  or `ACCOUNT_CONSOLE_CLIENT_JWKS` and `ACCOUNT_CONSOLE_URL`, and exits `7`
  when it cannot, or `2`, before it touches the database, when the console's
  client id names the system client of the same realm. Without its three sign-in settings the console starts with
  sign-in not set up, as before.

- **The admin console's settings components** ([#678], ADR-020 §5
  criteria 1 and 2, ADR-019 Decision 7). `@qauth-labs/ui` adds `SettingRow`
  (a setting with its one-sentence explanation, its docs.qauth.dev link and a
  mark, with the default, when the value is not the default),
  `DiffBeforeSave` (the admin API's change preview: each changed setting's
  current and new value side by side, marked as tightening, loosening or
  neither and as a security change or an ordinary one), `StepUpDialog` (the
  step-up of a security change, with an optional note the approval page
  quotes, and "waiting for a second admin" when the preview makes one
  mandatory), `ConfirmDialog` with a typed confirmation, a `DataTable` sorted,
  filtered and paged by links and a GET form, `Tabs` and `KeyValueList`.
  Every one shows a secret as set or not set, never its value. Save opens the
  step-up only when the preview says the save needs an approval: a component
  never decides what is a security change. The admin console renders a
  realm policy setting from the generated settings metadata (#589), and its
  tests fail when a setting a screen renders has no explanation or docs link
  there. The gallery shows every component in every state, with visual
  baselines, and the `admin.settings-change` and `admin.typed-confirmation`
  graphs draw their pending, failed and waiting-for-approval states.
- **The admin console signs admins in and shows the server info** ([#677],
  ADR-020 §1, §3 and §6, ADR-019 Decisions 5 and 7). The console signs an
  admin in through the operator realm's `/oauth/authorize` with
  `@qauth-labs/node`, as a `private_key_jwt` client with a key file of its
  own (`ADMIN_CONSOLE_CLIENT_KEY_FILE`), and keeps the tokens, bound by DPoP
  to a key of the session's, in its server-side session store: the browser
  holds an opaque session id in an `HttpOnly` cookie and no token. Its pages
  load on the server and call the admin API through `@qauth-labs/admin`, with
  a proof of the session's key on every call. The shell gains the navigation
  by section, the operator admin's realm selector, the slot of the
  Sandbox/Live switch and a sign-out form; the server info page shows the
  version, the deployment switches, the experimental features that are on,
  and empty states for the plugins and the role health. `POST
  /actions/step-up` runs a security operation, files its approval on
  `approval_required`, waits for the decision and retries with
  `QAuth-Approval`. The admin API adds `serverInfo.get`
  (`GET /realms/{realmId}/server-info`, permission `serverInfo.read`, for
  operator-realm admins alone), and `@qauth-labs/admin` takes a signed-in
  admin's token as `auth: { method: 'access_token', accessToken }` with the
  session's `dpopKey`. Without its five sign-in settings the console starts
  with sign-in not set up, as before.
- **`@qauth-labs/admin`, a typed client of the admin API** ([#669], ADR-018
  §6, ADR-019 Decision 7). The operations, their requests and their answers
  are generated from the admin API's published OpenAPI document
  (`nx run admin:generate`), and the package's tests fail while the committed
  client differs from what the generator writes. `createAdminClient({ baseUrl,
  auth })` signs in as a service account, by `private_key_jwt` or by
  exchanging a CI platform's workload token (RFC 8693); binds every token to
  a DPoP key of its own and sends a fresh proof with each request, taking a
  server's nonce once and following no redirect; pages through lists with
  `pages` and `paginate`; and throws typed errors that carry the problem's
  code and trace id, from which every credential of the request and anything
  shaped like a JWT is removed. A security operation the API holds for a
  human answers `pendingApproval` with the approval the client filed for
  exactly that request; `waitForApproval` reads it until a human approves,
  and rejects with `ApprovalError` (`timeout`, `denied`, …) otherwise. The
  package carries QAuth's version and names the API's in `ADMIN_API_VERSION`.
  It runs the `client/private-key-jwt` vectors and the new `client/dpop-proof`
  family, and `examples/ci-realm-import` is a CI job that applies a realm file
  and waits for the approval.
- **A client's sessions and refresh families, listed and revoked** ([#625],
  ADR-020 §3, ADR-019 Decisions 3 and 7). The developer API adds `GET`
  under `/clients/{clientId}/refresh-families` and `/clients/{clientId}/sessions`
  (`clients.sessions.read`), `DELETE` of one family and of one session, and
  `POST /clients/{clientId}/sessions/revoke-all` (`clients.sessions.write`),
  whose body's `confirm` must be the client's `client_id`. The admin API adds
  `clients.refreshFamilies.list`, `clients.refreshFamilies.delete`,
  `clients.sessions.list`, `clients.sessions.delete` and
  `clients.sessions.revokeAll` on the same service, which checks the realm
  and the owner; the revocation of all is a security operation
  (`bulk-revocation`), run once approved, and takes its reserved entry. A
  family is listed with its id, user, scopes, creation, last refresh and
  expiry; a session with its user, sign-in, first use by the client and end;
  a user as an opaque id and the profile's display name, never an address, a
  token or a hash; a developer sees the name only of a user whose consent to
  the client holds `profile`. A revoked family's refresh token answers
  `invalid_grant`; access tokens already issued run out within their
  lifetime.
  Ending a session ends only the client's part of it: the client's registry
  entry, its unused codes and its refresh families of that sign-in, with the
  client's back-channel logout (`user.client_session_ended`, reason `admin`
  or `client_owner`); the user stays signed in to other clients. Revoking all
  spends the client's codes, revokes its refresh tokens and ends its part of
  every session. Each revocation records the new event
  `client.access_revoked` (what was revoked, and how many). The admin
  database role may read `session_refresh_families`. The developer portal's
  client page gets a Sessions section, which asks before each revocation and
  needs the client ID typed before the revocation of all, and the portal's
  signed-in pages join the UI checks. The flow graph
  `developer.client-sessions` draws it.
- **Client secret rotation with two active secrets** ([#606], ADR-020 §3,
  ADR-012). A confidential client holds one or two secrets, and the token,
  introspection and revocation endpoints accept either, checking each stored
  hash in argon2id's constant time, the newest first. The secret that matched
  gets its last use recorded, at most once a minute. The developer API adds
  `GET`, `POST` and `DELETE` under `/clients/{clientId}/secrets`
  (`clients.secrets.read`, `clients.secrets.write`), and the admin API
  `clients.secrets.list`, `clients.secrets.create` and
  `clients.secrets.delete` on the same service. Adding a secret in the admin
  API is a security operation (`token-content`), run once approved: it takes
  the reserved `clients.secret.rotate` entry under its new name. A list shows
  each secret's id, label, creation and last use, never its value or hash;
  the value is in the answer that adds it, once. A third secret, and the
  retirement of a client's only one, are refused (409); a client of another
  developer or realm is 404. Events `client.secret_added` and
  `client.secret_retired` (data: the secret's id) are written in the
  change's transaction. The developer portal's client page gets a
  Credentials section with both secrets, their last use, add, retire and a
  one-time reveal, in place of its Regenerate button. Migration 0102 adds
  `oauth_client_secrets`, copies each client's secret into it, and keeps
  `oauth_clients.client_secret_hash` in step with a trigger while nodes of the
  previous release run; the column goes in a later release. The flow graph
  `developer.client-secret-rotation` draws it.
- **The ceremony app's approval and admin enrolment pages** ([#622], ADR-020
  §3, ADR-019 Decision 7). The approval step shows the operation as its
  renderer showed it when the approval was filed: its headline, each line
  with the value it replaces, and the operation's name, all set as text from
  the personal read. It says whether the reader filed the request or another
  admin or a service account did, quotes the requester's note apart from the
  operation, says how many approvals the operation needs, and counts down to
  its expiry. "Approve with a passkey" stays disabled until the operation is
  on the page and once the request has expired; "Decline" and "Decide later"
  are plain forms that work without JavaScript. `/ui/admin-enrolment`, the
  page the break-glass CLI's link opens, takes the token out of the fragment
  and the address bar and posts it to the auth server's start only when the
  person presses Continue; it and the step's page, which registers the
  passkey, say first that the account cannot approve another admin's request
  for 7 days. `/ui/error` gets a page for each way an approval or an
  enrolment ends. The flows `core.approval` and `core.admin-enrolment` get
  their UI graphs.
- **The account chooser for `prompt=select_account`** ([#657], ADR-019
  Decision 3, ADR-020 §3). With `INTERACTION_UI_ENABLED` and the new
  experimental switch `ACCOUNT_CHOOSER_ENABLED` on, the
  authorization endpoint answers `prompt=select_account` with an interaction
  at the `select_account` step, which lists every account the browser holds
  a live session for, one or several, the one it acts as first. The list is
  the step's personal data, read only with the flow cookie and as the
  browser holds its accounts at that read: each account by
  its sign-in identifier (else its `sub`), whether the browser acts as it,
  and an opaque reference derived from the session id under the
  interaction's own key, never a session id or a token. An answer names a
  reference, which the server resolves against the sessions the browser's
  session cookie lists when the answer arrives: the account's session is
  used, with no password asked, the request goes on for it, and the browser
  acts as it from then on; a reference the list never held, or an account
  signed out since, shows the chooser again with `account_unavailable` while
  the browser holds another account; with none left, it starts the sign-in.
  "Use another account" is the step's `identifier` alternative, the switch
  to the request's sign-in, which ends no session. A browser with no account
  starts at the sign-in. Discovery's `prompt_values_supported` lists
  `select_account` while the chooser is served. The server-rendered
  pages still lead `prompt=select_account` to the sign-in page. The switch
  is off by default, and the prompt then starts the sign-in as before: the
  bundled ceremony app has no screen for this step until its chooser
  ([#658]) ships, which removes the switch. Turn it on only with a ceremony
  app of your own that shows the step. The flow graph `core.select-account`
  draws it.
- **`@qauth-labs/resource-guard` accepts DPoP-bound tokens and reads the
  `act` chain** ([#667], ADR-018 §6, ADR-014 §3). A new `dpop` option:
  `off`, the default, refuses every bound token and the `DPoP` scheme as
  before; `accept` takes a DPoP-bound token under the `DPoP` scheme once the
  request's proof verifies under the token's `cnf.jkt` (RFC 9449 §4.3), and
  refuses one sent as `Bearer` (§7.2), while bearer tokens pass; `required`
  refuses the `Bearer` scheme. A certificate-bound token is refused in every
  mode. The guard has its own proof verifier, as the SDK depends on `jose`
  alone; it and the server's pass the same `dpop/proof` vectors. A replayed
  proof is refused through a pluggable store (`dpopReplayStore`), bounded and
  in memory by default; the README shows the Redis pattern for several
  instances. `dpopNonces` requires a nonce of the resource's own, answered
  `401 use_dpop_nonce` with a `DPoP-Nonce` header (§9). The challenge names
  both schemes in `accept` mode and `DPoP` alone in `required` mode, with
  `algs`, and the metadata document lists `dpop_signing_alg_values_supported`,
  and `dpop_bound_access_tokens_required` in `required` mode. A validated token
  carries `cnf` once its proof verified, and `actors`, its RFC 8693 `act`
  chain, the current actor first; `maxActDepth` (default 4, what the server
  mints) and `allowDelegation` bound it, and a link that names no actor is
  refused. The `dpop/proof` vectors gain cases with the key an access token
  is bound to, and move to `qauth-vectors/1-rc.1`.
- **`qauth_upstream`: the upstream provider of a sign-in, on its tokens**
  ([#1176], ADR-017 as amended 2026-12-15, ADR-020 §3). A sign-in completed
  with an upstream provider's proof now gives an ID token and a JWT access
  token that name the provider's type in `qauth_upstream`, with the value the
  authorization request's `qauth_upstream` parameter takes (`oidc_<alias>`
  for a generic OpenID Connect provider, or an AuthMethod plugin's type), so
  a relying party that routes its users to a provider can require it: route
  with the parameter, then check the claim. The browser session stores the
  provider, the code copies it at mint time and the refresh family at the
  code exchange (new columns `sessions.upstream`,
  `authorization_codes.upstream` and `refresh_tokens.upstream`, migration
  0103), and every refresh keeps it. A second client served by the same
  session gets it too. Every other sign-in names none, and so does one routed
  to a provider but cancelled there and finished another way. `amr` does not
  change: the provider's sign-in adds no value, and a passkey given after it
  adds `["pop","mfa"]` beside the claim. Discovery lists `qauth_upstream` in
  `claims_supported`, and an event token never carries it. The session
  cache's entries change layout, so an entry of the previous release is read
  once from Postgres. During a rolling upgrade, a session, a code or a
  refresh that a node of the previous release serves names no provider.
- **Security operations are approved with a passkey** ([#623], ADR-019
  Decision 7, ADR-014 §14). While passkeys are on (`WEBAUTHN_ENABLED`), the
  approval page verifies an approver with the passkey factor: the
  challenge is derived from the approval's `op_hash`, its id, the approver
  and a server nonce; the answer must come from a passkey of the
  approver's own account in its own realm, under that realm's RP ID, with
  the user verified; each challenge is answered once, never after the
  approval expires. The approval and its `approvals.approve` audit row
  name the passkey's credential id. An admin with no passkey cannot
  approve (`no_passkey` on `approvals.list`). The WebAuthn provider gains
  an `approval` ceremony for it. The image no longer carries `src/testing`,
  the test support with the test-only approval factor.

### Changed

- **The developer portal signs in through `/oauth/authorize` and keeps the
  tokens on its server** ([#710], ADR-017 phase F0 and Decision 12, ADR-019
  Decision 3). The portal no longer posts a password to `/auth/login` or
  keeps tokens in its cookie. It signs a developer in through the realm's
  `/oauth/authorize` with `@qauth-labs/node`, as the system client, a
  `private_key_jwt` client with the `web_redirect` profile, with PKCE,
  `state` and `nonce`; its callback checks `state` and `iss` and redeems the
  code with a client assertion. The tokens stay in the portal's server-side
  session store, the access token is refreshed there, and
  `__Host-qauth_portal_session` holds a session id and nothing else. Signing
  out (now a same-origin `POST /auth/logout`) revokes the refresh token at
  `/oauth/revoke`, clears the cookie and sends the browser to the realm's
  end-session endpoint, so the next sign-in asks for the password. The
  migration runner's system client now also gets the sign-out page
  `<origin>/login` of each callback's origin, the developer API's audience
  and the scopes the portal asks for (`openid`, `email`,
  `qauth:developer:read`, `qauth:developer:write`); a row provisioned before
  keeps its scopes until the runner runs again. **Upgrade:** set
  `PORTAL_ISSUER` (the realm's `https` issuer), `PORTAL_CLIENT_KEY_FILE` (the
  private JWK whose public half the system client's row names) and
  `PORTAL_URL` (the portal's public origin) on the portal, and
  `PORTAL_CLIENT_ID` if `SYSTEM_CLIENT_ID` is not `system`; run the migration
  runner with the system client's settings. Without the three settings the
  portal starts with sign-in not set up. With them, it checks the system
  client's row before it listens and refuses to start when the row does not
  take its key or does not list its callback. `PORTAL_SESSION_SECRET` and
  `PORTAL_SESSION_TTL` are removed: unset them, as the portal, and an auth
  server whose environment sets either, refuses to start, naming it. A portal session
  lasts 8 hours at most, and every developer signs in once more after the
  upgrade. The session store is in memory: a
  portal of more than one instance needs sticky sessions.

- **An unclaimed account ends at the first mailbox proof** ([#641], ADR-017
  Decision 8). Owners of unverified accounts, developers first, should sign
  in and confirm their address before anyone resets it: an unclaimed account
  is a password account whose address nobody ever proved and that no operator
  verified, and the right code of a registration or a password reset of its
  address on the hosted pages now ends it, once the new password that follows
  passes, just before the new account is written. In one transaction the end
  revokes every session of the account, which queues a back-channel logout for its
  `sub` to each app it signed in to, then deletes the account with its
  credentials of every kind, recovery codes, consents, refresh tokens,
  sessions, and the clients and API keys it owns as a developer, and records
  `client.deleted` for each client and the new `user.unclaimed_ended`, which
  names the ended account and the id of its successor (RISC `account-purged`
  over SSF). The registration or the reset goes on as the registration of a
  new address, whatever the realm's sign-up switch says: a new password, and a
  new account with a new `sub`, never linked to the old one. A person who
  leaves before the password ends nothing. A reset now mails the code to an
  unclaimed account's address, where it mailed nothing. An
  account an admin made, or a wallet, a passkey or an upstream provider
  created, is never unclaimed, and an operator's verification claims one. Until
  its address is proved, an unclaimed account gets `403` from `/ui/account`,
  and a passkey binding refuses it as the authenticator app's already did.
  Migration 0104 drops the foreign key of `audit_logs.user_id`, so an audit row
  keeps its account's id after any deletion, and adds the functions
  `users_lock_unclaimed` and `users_end_unclaimed`, executed by the `web`
  role's database user; a deployment that grants by hand applies the two
  `GRANT EXECUTE` lines in the upgrade guide.
- **`@qauth-labs/resource-guard` checks the `act` chain in every mode**
  ([#667]). A token whose chain is deeper than `maxActDepth` (4 by default),
  or has a link that is not an object naming its actor in `sub`, is refused
  with `401 invalid_token`, with `dpop: 'off'` too and by the standalone
  `JwtValidator` and `IntrospectionValidator`, where 0.2 accepted it; QAuth
  mints neither. In introspection mode, an answer that names another chain
  than the token carries is refused. `ValidatedToken` gains a required
  `actors` list, so code that builds one itself adds `actors: []`, and
  `BearerErrorCode` gains `invalid_dpop_proof` and `use_dpop_nonce`.
- **`regenerate-secret` can keep the old secret** ([#606]).
  `POST /developer/v1-rc.0/clients/{clientId}/regenerate-secret` and the
  deprecated `POST /api/clients/:id/regenerate-secret` still replace the
  secret in one step: the new one is added and the client's others are
  retired in the same transaction. A body of `{"retireOlder": false}` adds the
  new secret beside the old one instead, which keeps working; a client that
  holds two secrets is then refused (409). The developer API's route is
  deprecated (`Deprecation: @1797206400`): use
  `POST /developer/v1-rc.0/clients/{clientId}/secrets` and `DELETE` on the
  old secret. It records `client.secret_added` and `client.secret_retired`
  instead of `client.secret_rotated`.

### Security

- **An admin token needs a passkey sign-in** ([#623], ADR-019 Decision 7).
  A person's token gets a `qauth:admin:*` scope or the admin API's audience
  only when its code or refresh family records `pop` in `amr`, which only
  a passkey assertion with the user-verification flag adds. A password
  sign-in gets the token without them; a request left with only admin
  scopes, or one for the admin audience, is refused (`invalid_scope` or
  `invalid_target`), and an account with no passkey is pointed to its
  one-time admin enrolment. A refresh asks for no new passkey. Service
  accounts keep their own rule. See _Upgrades_.

- **`@qauth-labs/node` reads a `__Host-` cookie only under its exact name**
  ([#710]). The SDK stripped a cookie name with `trim()`, which also removes
  U+00A0, the character Node decodes the byte 0xA0 into. A browser keeps that
  byte as part of the name, so it does not treat the cookie as a `__Host-`
  one, and a sibling host may set it with `Domain=`. The SDK read such a
  cookie as its session or login cookie, so a sibling host could plant its own
  session id in an app that signs in with the SDK, such as the account console
  and the developer portal. It now strips only the spaces and tabs a browser
  strips (RFC 6265 §5.2), as the portal's own cookie code did before it moved
  to the SDK.

### Fixed

- **`keys:retire` reads a kid that starts with a dash** ([#551], ADR-019
  Decision 9). A base64url kid starts with `-` about once in 64, and the
  break-glass command refused `--kid -abc` as a usage error (exit 2), so an
  operator retiring a compromised key had to know to write `--kid=-abc`. Both
  forms now name the kid.

## [0.3.0] - 2026-12-16

The admin API now manages a realm's accounts, how they sign in, and its roles
and groups, and lists approvals and the security operations. The reference
ceremony app gets its screens for sign-in, sign-up, consent, sign-out,
passkeys, the authenticator app, recovery codes and password reset, and an
interaction can be shown in a language chosen for it. It has migrations 0097
to 0101. Read the
[upgrade guide](https://docs.qauth.dev/operate/upgrades/) before you upgrade:

- **Breaking**: the account API moves to `/account/v1-rc.1` and the audience
  `urn:qauth:aud:account:v1-rc.1`; nothing is served at `/account/v1-rc.0`.
  An account console's backend calls the new path, and the operator puts the
  new audience in its client's `audience`: no migration rewrites it.
- Replace `site/bot-challenge.conf` of the reference proxy: nginx refuses to
  start with a copy from 0.2. A hosted bot challenge now runs on a challenge
  host of its own, which `CEREMONY_CHALLENGE_ORIGIN` names.
- Migration 0097 locks `sessions`, 0098 holds back writes to `users`, and
  0099 holds back reads of `oauth_clients`, each until the migration run
  commits: with many rows, run it at a quiet hour. Migration 0099 fails where
  a realm has two roles of one name: rename one first.
- A deployment that applies grants by hand adds, before the new version
  starts, the grants of migrations 0098, 0099, 0100 and 0101 that the guide
  lists. The migration runner applies them for every other deployment.
- The Redis client is ioredis 6, which opens each connection with `HELLO 3`.
  A proxy in front of Redis that refuses `HELLO` with an error other than
  `NOPROTO` or an unknown command fails the connection.
- A session ended because its account is disabled or gone records
  `account_disabled`, not `admin`, and the `reason` of
  `user.client_session_ended` carries it.
- A page built on the Interaction API gets a new recovery-code set's codes
  once: a second read answers `410` with `already_shown`.
- A realm that sets `ceremonyApp.errorPage` gets a `303` to that page, in
  place of the JSON error or the `429`, for an authorization request that is
  refused before any sign-in and cannot be answered to the client.

### Added

- **The ceremony app's sign-in screens: identifier first, then the
  password** ([#619], ADR-020 §3, ADR-017 Decision 4). The identifier step
  asks for the email address in one field (`autocomplete="username
  webauthn"`), and the password step for the password
  (`autocomplete="current-password"`, pasting allowed), with an unnamed,
  hidden username input so a password manager fills both. Both pages are
  drawn from the step read alone, so a known and an unknown address get the
  same page and the same markup, and a wrong password the same message for
  any account. Both work without JavaScript, the last answer included (see
  Changed). A small script from the realm origin fills in the request's
  `login_hint` and the account the password page names from the personal
  read, and sends the two credential forms as JSON once: a throttled answer
  then shows the wait its `Retry-After` names and an unavailable service its
  own message, both keeping what was typed, and a sign-in that started again
  shows why; without JavaScript a throttled or unavailable answer comes back
  to the same step, which shows the wait or the outage (see Changed).
  "Create account", "Forgot password?",
  "Use another account" and "Try another way" (each offered method's own
  form, strongest first; never the password beside the identifier step) show
  only while the step read offers them, and a sign-in the app asked for again
  has its own copy. The sign-in pages' size budget allows 2,120 bytes of
  script (two files) and 8 requests, 10 with a refused password. The flow
  graph `core.sign-in` gets its UI graph.
- **The ceremony app's consent screen** ([#630], ADR-020 §3, ADR-019
  Decision 6). The consent step of the Interaction API is drawn from the
  step read's typed client display and the step's params alone. The client
  block's first text says who asks: the verified domain in its ASCII
  (`xn--`) form, its registrable part highlighted only at a label boundary
  and a shared-hosting suffix flagged, or "Unverified app". Then where the
  answer goes (the redirect host, "this device" with a warning for a
  loopback redirect, or a native app's scheme), and only after that the name
  the client declared, marked as given by the app, with the "Newly
  registered app" badge while it applies. No client logo is loaded. The
  scopes are listed with their texts, a dangerous one marked "High risk" in
  words, then where the tokens can be used; an AI agent is named as one in
  QAuth's words, with how long it may keep working. "Remember this
  decision" is checked as the read says, and Allow and Deny are two
  same-size submit buttons of one plain form, so the screen works without
  JavaScript; the sign-in script names the signed-in account on it. Every
  value from the read is shown as text, its control and bidirectional
  characters written out. The device grant reuses the screen ([#661]). The
  consent page's size budget is that of the sign-in pages, and the flow
  graph `core.consent` gets its UI graph.
- **The ceremony app's sign-up, email-code, new-password and bot-challenge
  screens** ([#644], ADR-020 §3, ADR-017 Decision 8). The steps of a
  registration ([#640]), of an unverified account's verification after its
  first right password ([#638]) and the bot challenge ([#643]) get their
  pages. Sign-up stays off by default: the sign-up start is the identifier
  screen when the step read offers "I have an account" beside it, and it
  adds a line that links the realm's terms of service. The email-code page
  asks for the 6 or 8 digits the step names (`autocomplete="one-time-code"`)
  and offers "Send a new code", which a script of its own keeps disabled
  until the step's `resend_after`; a new address and one an account holds
  get the same page. The new-password page, which [#645] reuses for the
  reset and the forced update, shows the length rule and the reasons the
  engine refused a password for (too short, too long, listed, too weak),
  and checks nothing itself. Both work without JavaScript. The bot
  challenge's built-in proof of work is solved by a script of the realm
  origin, so the strict policy needs no exception, and Continue stays
  disabled until it has a token: without JavaScript nobody passes. A
  registration that starts with a passkey shows the same start with a slot
  for the passkey control ([#652]). The flow graphs `core.sign-up` and
  `core.account-verification` get their UI graphs; ui-checks lets a
  bot-challenge page need JavaScript (`requiresJsFor: "bot-challenge"`).
  The code page's size budget allows 2,912 bytes of script (three files)
  and the challenge's 1,752 (two).
- **The ceremony app's sign-out confirmation, and its error and info pages
  with a trace id** ([#708], ADR-020 §3 and §5). The confirm step of an
  RP-initiated logout asks "Sign out of this account?", names the app only by
  the domain the server verified for it, and offers "Sign out", "Sign out of
  all accounts on this browser" and "Stay signed in" in one plain form; a
  script fills in the account from the personal read and hides "all accounts"
  on a browser with one. Every error and info page is one design: a heading,
  one sentence, one next action and the trace id, which a copy button copies
  where the browser allows it. The step pages show the trace id the
  Interaction API's problem carried, the id the auth server logged the request
  under. `/ui/error` gets a page for each code the auth server sends: an
  expired sign-in (go back to the app and start again), a refused
  authorization request (the client, or the request), a refused sign-out,
  signed out, signed out of all accounts and still signed in. It shows every
  member of its query as text, a `host` only when it is a host, and builds no
  link, form or redirect from any of them. The flow graph `core.logout` gets
  its UI graph, and ui-checks now fails a ceremony page that shows a stack
  frame, an error's raw message, SQL, a client secret, a private key or a
  token. The error and unknown-step pages' size budget allows 1,440 bytes of
  script (the theme switch and the copy button).
- **The ceremony app's recovery-code screens** ([#650], ADR-020 §3, ADR-017
  Decision 8). "Use a recovery code" asks for one code in one field, with its
  format under it (four groups of four letters and digits; capitals, spaces
  and dashes do not matter), and says before the code is sent that it works
  once and that a mail says it was used, if the account has an email address;
  a refused code gets the same message for every reason. The step after a
  taken code (the set-up of a new second factor, a forced password update)
  says above it, once, that the code was used and that a new second factor may
  be needed: the step read's `notice` gains the value `recovery_code_used`. A
  code that completes the sign-in leaves no page, and the mail alone says it.
  Its form is a way under "Try another way" beside the sign-in's first step,
  where a code finds an account with no address whose passkey was lost
  ([#655]), and beside a second factor. "Save your recovery codes" shows the
  ten codes of a new set once, with copy, print (the codes alone) and a
  download that works without JavaScript, and goes on only once the person
  ticks that they saved them: nothing skips it. A reload shows no code: it
  says the codes were shown, with the confirmation and "Cancel sign-in". The
  page's own script reads the codes; the sign-in script never runs there. The
  flow graph `core.recovery-code` gets its UI graph. The codes page's size
  budget allows 1,920 bytes of script (the theme switch and its own).
- **The ceremony app's password reset and forced-update screens** ([#645],
  ADR-020 §3, ADR-017 Decision 8). "Forgot password?" beside the password
  (offered only while the realm lets the client reset) sends the code to the
  address the sign-in holds; a reset that starts with no address shows
  "Reset your password", one address field. The reset's code page says a
  code went out only if an account uses the address, so a known and an
  unknown address get the same page and the same text. An account with a
  passkey or an authenticator app is then asked for it, with a recovery code
  under "Try another way" and never an email code; the passkey's own control
  is the passkey screens' ([#652]). The new-password page says before
  the password is saved that saving it signs the account out everywhere else,
  since the sign-in goes on to the app with no page between. A forced update
  ([#635]) says why it is due, from the step's new `cause` (see Changed), and
  offers nothing but the new password and "Not you? Sign out". Every page
  works without JavaScript. The reset's start, code and new-password pages
  are titled "Reset your password"; the factor page keeps the sign-in's
  title, since the account page's sign-in shows it too. The flow graph `core.password-reset` gets its UI graph, and the
  sign-in's UI graph draws the forced update's page.
- **The ceremony app's passkey screens** ([#652], ADR-020 §3, ADR-017
  Phasing F2b, ADR-019 Decision 2). The `webauthn_get` and `webauthn_create`
  steps get their screens. The passkey-first sign-in shows "Use a passkey",
  then the address form, whose field lists the realm's passkeys in the
  browser's autofill (conditional mediation); the page is the same for every
  account. A passkey-bound account is asked for its passkey after its
  password, with "Not you? Sign out" and the other ways under "Try another
  way", which lists the passkey on the other sign-in pages too. After a
  password sign-in a passkey is offered with an optional name and "Not now";
  a required one (after a recovery code stood in for a lost passkey) has no
  skip, only "Cancel sign-in". A registration that starts with a passkey
  shows "Create account with a passkey", which creates the account and goes
  on to its recovery codes ([#655]), and the reset's factor page gets the
  passkey's control. A small script from the realm origin
  (`enhance/passkey.js`, no inline script) detects WebAuthn, runs the
  ceremony with the engine's options as the read holds them, and sends the
  response encoded as `PublicKeyCredential.toJSON()` would; it shows each
  state (waiting, cancelled, timed out, failed) and what to do next. Without
  JavaScript or WebAuthn the passkey controls stay hidden, a note says so,
  and the other ways stay: a passkey page is never a dead end. The passkey
  pages' size budget allows 5,000 bytes of script (three files). The flow
  graphs `core.passkey` and `core.passkey-sign-up` get their UI graphs.
- **The ceremony app's TOTP screens** ([#654], ADR-020 §3, ADR-017 Phasing
  F2c). A sign-in's `totp` step asks for the six digits of the account's
  authenticator app (`inputmode="numeric"`, `autocomplete="one-time-code"`),
  names the account from the personal read, offers "Not you? Sign out" and
  lists a recovery code under "Try another way". A refused code says what
  helps both for a wrong code and for one already used, which the engine
  does not tell apart ([#653]). The `totp_setup` step shows "Set up an
  authenticator app": the QR code, the key as text for manual entry, and the
  field for the first code, with no choice of algorithm, digits or period
  and no control that skips it, only "Cancel"; its copy fits both a set-up
  the account needs and one asked for on the account page ([#844]). A first
  enrolment goes on to its recovery codes. The page's server never reads
  the secret (ADR-019 Decision 6): the QR code is an image the auth server
  draws and, without JavaScript, the key is a link to the auth server's
  plain-text key read (see the Interaction API's reads below); with it, the
  sign-in script shows the key on the page. Nothing before the first factor says an account
  has an authenticator app. The set-up's three parts are one component, for
  the account console to reuse. The flow graph `core.totp` gets its UI
  graph. The set-up page's size budget allows 147,456 bytes, the QR code
  included, and 9 requests.
- **The Interaction API's QR and key reads** ([#654], ADR-019 Decision 6).
  `GET /interaction/v1-rc.0/{interactionId}/qr-code`
  (`interactions.qrCode.get`) answers the `totp_setup` step's `otpauth://`
  URI as an SVG image, and `GET …/{interactionId}/totp-key`
  (`interactions.totpKey.get`) its key as plain text, for a page without
  JavaScript: with the flow cookie, from the realm origin only (`403`
  otherwise), `Cache-Control: no-store`, and `410` `already_shown` at any
  other step. Their paths hold the interaction id alone. The contract pins
  the image to a pattern that admits the QR code's modules and nothing else
  (no text, script, style or link), and the key to the 32 base32 characters
  and a line feed.
- **"Not you? Sign out" and "Use another account" on the ceremony pages**
  ([#619], [#964], [#548]). The Interaction API's answer route makes the
  account switch for an answer whose `type` is the `identifier` step offered
  beside a later step ("Not you?", which signs the browser out of the
  account the screen shows) or the `add_account` marker ("Use another
  account", which ends no session), after every check an answer gets, the
  flow cookie and the CSRF value included. The result is the ceremony page of
  a new interaction for the same request. `identifier` is offered once a
  sign-in holds an identifier, after someone signed in during the
  interaction, and beside the consent; `add_account` beside the consent and
  beside every step of a sign-in the app asked for again over a signed-in
  browser, whose identifier step pre-fills the signed-in account. Before a
  factor succeeds neither depends on the account, so the alternatives are
  the same for everyone. The identifier step's published answer schema
  accepts the switch answer, which carries no `login_hint`.

- **QAuth logs the TLS key exchange each realm's SMTP relay negotiates**
  ([#1210], ADR-005). Since [#1188] an SMTP connection offers the hybrid
  post-quantum X25519MLKEM768 first, but the mail library opened and
  upgraded its connections itself, so the group the relay chose went
  unrecorded and the TLS key exchange guide sent operators to
  `openssl s_client`. Each mail now goes out over the mail library's own
  SMTP client, whose socket QAuth reads once the session is set up, over
  TLS from the start (port 465) and after STARTTLS (587) alike. The group of
  a realm's first mail is logged, again when the relay's answer changes, and
  again on the first mail after the realm's policies change; a classical one
  is a warning that names the realm. The certificate check, the group list,
  the STARTTLS requirement and the address checks are unchanged.
- **Listing approvals and the security operations in the admin API**
  ([#1321], ADR-019 Decision 7, ADR-020 §4). `approvals.list`
  (`GET /admin/v1-rc.0/realms/{realmId}/approvals`, `approvals.read`) pages
  through the approval requests the caller may read, newest first: its own,
  the ones it approved, and the ones another admin still has to approve when
  its grants made before the request let it approve that operation, so an
  admin that could not approve another admin's request, and did not, sees
  nothing of it. `view=mine` keeps the caller's own requests,
  `view=waiting` the pending ones it may approve now, and `status` one
  status as shown. Each item is the approval as `approvals.get` answers it,
  with the operation as rendered when it was filed and the requester's
  reason as quoted text, and `caller.mayApprove` with, when it is false,
  `caller.refusal`: its own request, an approval it gave already, a request
  that waits for none, or the two-admin rule's reason (a change of the
  account in the 7 days before the request, a passkey registered to the
  requester or shared with an earlier approver, no passkey at all, or no
  approval factor on the server, whose approval page then takes none),
  judged by the same checks the approval page makes. The approval factor
  now names the credentials an account could approve with, for that
  passkey check. `securityOperations.list`
  (`GET /admin/v1-rc.0/realms/{realmId}/security-operations`,
  `realms.read`) lists the server's security operations with what each does
  and its effects: the ids a realm's mandatory two-admin set names. Both are
  experimental, as the whole admin API is.
- **Users in the admin API: list, read, invite, edit, disable and enable**
  ([#1322], the API half of [#681], ADR-020 §3, ADR-017 Decision 8,
  ADR-002). Under `/admin/v1-rc.0/realms/{realmId}/users`: `users.list`
  pages a realm's accounts newest first by cursor, searched by name,
  password address, invitation address or id, and filtered by attribute,
  switch, role, credential type, creation and last sign-in; `users.get`
  reads one with its `ETag`. An account shows its credentials (never a
  hash, a key or a secret), its invitation (never its link) and, read alone,
  its attributes. Both need the new `users.read`. `users.create` creates an
  account by invitation with `users.write`: no admin sets a password, the
  account has no credential, and with an `email` one set-up mail goes to
  that address alone after the commit, its link good once for 72 hours and
  kept in the database only as a hash, in no answer, event, audit row or
  log line. No account is matched, merged or looked up by an address. The
  page the link opens is [#1388]'s (below). `users.update` changes the
  first and last name (a JSON Merge Patch, `users.write`). `users.disable`
  (`users.write`) disables the account and, in the same transaction, ends
  its browser sessions, revokes its refresh tokens and spends its codes, as
  `db:disable-user` does;
  `users.enable` is a security operation with the effect `credential-path`
  (`users.security`, an approval that shows the account and its credentials
  masked). The changes need `If-Match`, and refuse a service account's
  account and, for a switch, an account that holds an admin grant (`409`).
  Copying a set-up link and changing an address are [#1323]'s (below).
  Migration 0098 adds `user_invitations`, four `SECURITY DEFINER` functions and an
  index of `users` that locks its writes while it builds
  ([Upgrades](https://docs.qauth.dev/operate/upgrades/#managing-accounts-needs-migration-0098s-grants-and-locks-users-writes)).
  The `admin` nodes now load the mail transport; one whose roles are split
  from `api` cannot open a realm's mail secret and refuses an invitation
  with an address (`409`).
- **A user's sign-in in the admin API: links, the address and removals**
  ([#1323], ADR-019 Decision 7, ADR-020 §3 and Appendix). Under
  `/admin/v1-rc.0/realms/{realmId}/users/{userId}`: `users.links.send`
  (`users.write`) mails a set-up or reset link to the account's own contact
  address (its password's address, or its invitation's), takes no address,
  and replaces the account's earlier link; it reaches only whoever a
  self-service reset reaches (a proved address, or an invitation repeated
  while the account holds no credential), so it needs no approval. Every other one is a
  security operation with the effect `credential-path` (`users.security`
  and an approval, a second admin where the realm's mandatory set lists
  it): `users.links.copy` answers a one-time link once, for 60
  minutes unless the call says otherwise (at most a day), and no later
  read, event, audit row or log line has it; `users.identifiers.update`
  changes the address a password signs in with, unconfirmed until its
  mailbox proves it (where the realm requires a verified account, the next
  sign-in asks for a code first), or for an account with no password mails a
  set-up link to the new address, and tells the old one; `users.passkeys.delete`,
  `users.totp.delete`, `users.recoveryCodes.delete` and
  `users.linkedAccounts.delete` remove a passkey, the authenticator app,
  the recovery codes and an upstream or wallet link, and, as a disablement
  does, spend the account's codes, revoke its refresh tokens and end every
  session. An address change and a removal then stop every sign-in in
  progress, best effort: a stop that cannot be written is logged. Each change tells the account at its contact address and
  records its event with the admin as the actor: `user.setup_link_issued`,
  `user.identifier_changed`, `user.credential_removed`,
  `user.recovery_codes_removed`, `user.upstream_unlinked` and
  `user.wallet_unlinked`; all four new ones show in the account security log,
  the link as the new kind `setup_link_issued` (under Changed). An account
  that holds an admin grant is refused (`409`): an admin's credentials
  change through `admins.credentials.update`. No admin operation links an
  upstream or wallet account. `users.get` now shows the account's recovery
  codes (when
  issued and how many are unused, never a code) and how its link was
  delivered. The account API's, the account page's and the admin API's
  removals share one implementation. Migration 0100 adds five
  `SECURITY DEFINER` functions and lets a link have no address
  ([Upgrades](https://docs.qauth.dev/operate/upgrades/#changing-a-users-sign-in-needs-migration-0100s-grants)).
- **Roles and groups in the admin API and the realm file** ([#1324], the
  API half of [#683], ADR-020 §2 D, ADR-019 Decision 7). Under
  `/admin/v1-rc.0/realms/{realmId}`: `roles.*` creates, reads, lists,
  renames and deletes realm roles and client roles (a client role names a
  client of the realm and is deleted with it); `groups.*` does the same for
  flat groups, each with up to 20 attributes, the roles it carries and a
  default flag; `groups.roles.assign`/`remove` and
  `groups.members.add`/`remove` change a group's roles and accounts;
  `users.roles.assign`/`remove` give and take an account's roles; and
  `users.roles.list` and `groups.members.list` read them. Creating a role is
  a write (`roles.write`, `qauth:admin:write`); every other change is a
  security operation with the effect `token-content` (`roles.security`,
  `groups.security`, an approval), and deleting a role or a group deletes
  its assignments and memberships, recorded in the admin audit log. No role
  or group nests another. Every account created in a realm joins its default
  groups, by any path; a service account's joins none. `users.roles.list` answers an account's groups and
  every role it holds, directly or through a group: the read the mapper
  engine ([#703]) will build claims from; no token carries a role or a group
  yet. The realm file gets `roles` (natural key `role`, a client role as
  `<client_id>/<role>`) and `groups` (natural key `group`) sections, which
  the import plans and applies and the export writes; no file names an
  account. `db:seed-oauth-clients` refuses a file with either section.
  Migration 0099 adds the tables, two triggers and a constraint whose build
  holds back reads of `oauth_clients` until the run commits
  ([Upgrades](https://docs.qauth.dev/operate/upgrades/#roles-and-groups-need-migration-0099s-grants-and-lock-oauth_clients-briefly)).
- **The page an account's set-up link opens** ([#1388], ADR-019 Decision 7,
  ADR-020 §3, ADR-017 Decision 5). The link an admin mails or copies for an
  account created with no credential (`/auth/pass?pass=…`) now starts the
  Interaction API's new `account_setup` step: the account's first password,
  whose sign-in address is the one the link went to, or its first passkey
  while passkey sign-in is on. Opening the link spends nothing, so a mail
  scanner leaves it working; the transaction that stores the credential
  spends it once, through the database. A password goes through the realm's
  one password policy and breach list, shared with the reset and the
  registration; a passkey through the WebAuthn provider. A mailed link proves
  the address (the password's `email_verified` and the `email` attribute), so
  no code is mailed; a copied one proves none itself, and keeps a proof the
  address already has. The link of an account that holds a password resets
  it on the same page path: the `new_password` step with the purpose
  `reset`, its password written through the sign-in engine's own reset,
  which spends the link in its transaction and ends what the old password
  opened (sessions, refresh tokens, sign-ins in progress, unexchanged codes),
  tells the account and records `user.password_reset`. A copied reset link
  works whatever the account holds; a mailed one only while it holds no
  passkey and no authenticator app (ADR-017 Decision 8). A used, expired,
  replaced, damaged or other realm's link, one whose account is disabled or
  an admin's, a mailed set-up link of an account that holds a credential and
  a mailed reset link of an account that holds a passkey or an authenticator
  app get the one page of a link no longer valid. The set-up signs nobody in: the browser goes on to the account
  page's sign-in. The token, the link and the address are in no event, log,
  redirect or answer. Setting up records `user.account_set_up` (and a
  passkey `user.credential_added`); `interaction.created` names the new
  `account_setup` purpose. The ceremony app shows the step, the password
  without JavaScript; the flow graph is `core.account-setup`. Migration 0101
  adds three `SECURITY DEFINER` functions the `web` role runs
  ([Upgrades](https://docs.qauth.dev/operate/upgrades/#opening-a-set-up-link-needs-migration-0101s-grants)).
- **A language chosen for one interaction** ([#1365], ADR-019 Decisions 5
  and 6, ADR-020 fork F). The Interaction API gains
  `POST /interaction/v1-rc.0/{id}/locale` (`interactions.locale.set`), which
  keeps one BCP 47 tag on the interaction with the step's CSRF value, from a
  form post (`303` back to the ceremony page) or JSON, and answers no step:
  the step, its CSRF value and the expiry stay as they were. Every step read
  returns it in the new optional member `chosenLocale`, absent until a person
  chooses; a malformed tag gets `400`, a wrong or missing CSRF value `403`, a
  finished or expired interaction `410`, and none of them writes anything.
  Both are additions to `v1-rc.0`. The choice holds for every later step of
  the interaction and for the interaction that continues the same sign-in
  once it finishes (its consent), and ends with it: a new interaction, and the
  sign-in a user switch starts again, start from `Accept-Language`, and it is
  no setting of the account. The new page with a new set of recovery codes,
  shown once, draws no picker, so a language choice cannot lose the codes. The ceremony page takes it first, when it has
  that language installed, then `Accept-Language` and English
  (`resolveLocale`'s new `chosen`); an address still chooses nothing.
  `LanguagePicker` of `@qauth-labs/ui/i18n` becomes a form with a button per
  installed locale that posts to the new operation, with no script, and the
  ceremony app draws it under every step's page; with one locale installed,
  as in 1.0, there is no picker and no form. The interaction record's new
  optional `locale` joins record version 2, so no migration runs; during a
  rolling upgrade, a node from before this release reads an interaction that
  holds a choice as ended, as it does a record with the other optional
  fields that joined version 2.

### Changed

- **`graphs:check` enforces all five structural rules** ([#560], ADR-021).
  `@delurio/cli` moves from 0.11.0 to 0.24.0, which also fails, under
  `--strict`, a transition no situation takes (`transition-never-taken`), a
  step with no success or no failure path (`effect-needs-failure`) and two
  exits that answer alike (`duplicate-exit-response`). The flow graphs move
  with it: the inline verification's two ends of a transaction say the `cause`
  the engine returns since [#1081], a TOTP proved and one just bound say which
  steps the transaction verified, and the registration's dispatch after a
  refused send says why no walk takes it (`neverTaken`). Three anchors that
  refactors left past their file's end point at their code again. delurio
  holds every `binding.yaml` to its binding schema since 0.12.0; the four
  bindings are [#565]'s drafts of the HTTP replay, so their findings are read
  from `graphs/bindings-baseline.sarif` until [#565] rewrites them.
- **The account API moves to `v1-rc.1`** ([#1323], ADR-018 §5). **Breaking.**
  The security log gains the kind `setup_link_issued`: an admin issued a
  one-time link that sets up or resets how the account signs in, so an account
  with no contact address, which no mail reaches, still sees a copied link in
  its log. The kinds are a closed set a console may branch on, and before
  1.0.0 adding to one raises the release candidate: the account API is served
  at `/account/v1-rc.1` to tokens whose audience is
  `urn:qauth:aud:account:v1-rc.1`, its contract is published at
  `/account/v1-rc.1/openapi.json`, and an admin's act-chain token carries the
  new audience. Nothing is served at `/account/v1-rc.0` any more. An account
  console's backend calls the new path and asks for the new audience, and its
  client lists `urn:qauth:aud:account:v1-rc.1` in its `audience` in place of
  the old value; no migration rewrites it
  ([upgrade notes](https://docs.qauth.dev/operate/upgrades/#the-account-api-moves-to-v1-rc1)).
  The notification preferences add the notice `setup_link_issued`, which no
  realm switches off.
- **A passkey enrolment can name its new passkey** ([#652]). The
  `webauthn_create` answer takes an optional `nickname` beside
  `webauthn_response`: display text of at most 64 characters, which
  the passkey keeps so the person can tell it apart on their account page.
  It is read only with a response; without one the passkey has no name, as
  before. The step's schema adds the optional member, which a client that
  does not know it never sends.
- **The `new_password` step names why a forced update is due** ([#645]).
  With the purpose `update_required`, its params carry an optional `cause`:
  `breached` (the password the sign-in proved is on the realm's breach
  list), `admin` (an admin's `update_password` required action) or
  `user_report` (the person's own report of a sign-in that was not theirs),
  a listed password named first. The engine reads who asked from the
  required action's `source`; an action another sign-in already cleared, or
  a source it does not know, names no cause. The step's schema adds the
  optional member, which a client that does not know it ignores.
- **A new recovery-code set's codes are shown once** ([#650], ADR-019
  Decision 6). The first read with the flow cookie takes them: the
  `recovery_codes` step's personal read, the new
  `GET /interaction/v1-rc.0/{interactionId}/recovery-codes` (a `text/plain`
  attachment, `recovery-codes.txt`, of the ten codes one per line and
  nothing else, for a page without JavaScript) or the hosted
  `/ui/recovery-codes/{interactionId}` page. The interaction keeps them no
  longer. A later read, such as after a reload, gets `410` with the new
  problem code `already_shown`, and the step's params carry `shown: true`;
  the step and its CSRF value stay, so the confirmation is the same answer.
  A `HEAD` takes nothing. The download needs the flow cookie and refuses a
  request another site sent (`403`), as the personal read does, and both are
  sent with `Cache-Control: no-store`. A page built on the Interaction API
  that read the codes twice, or read them on every load, now finds them gone
  after the first read.

- **A form post to the Interaction API whose answer leaves the realm origin
  gets a page that leads on, not a `303`** ([#619], ADR-020 Follow-ups,
  ADR-019 as amended). The reference proxy gives every ceremony page
  `form-action 'self'`, and Chromium and WebKit apply it to the redirects
  after a form post, so with JavaScript off the `303` to the client after
  the last answer, a cancel's `access_denied`, an upstream provider or a
  post-logout URI was blocked. Such an answer is now `200`, a page of the
  realm origin with a refresh and a link to the same destination, no script,
  `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. A result that
  stays on the realm origin keeps the `303`, and a JSON answer is unchanged.
  A page built on the Interaction API that posts forms needs no change.

- **The authorization endpoint's schema and rate-limit refusals go to the
  realm's error page too** ([#1374], ADR-019 Decision 7, ADR-020 §3).
  Fastify answers them before the route runs, so #708's page never saw them:
  with `ceremonyApp.errorPage` set, a request over the authorize rate limit
  now gets a `303` to that page with the new code `too_many_requests` (and no
  `Retry-After`) in place of the `429`, and the ceremony app shows "Too many
  attempts" for it. A request the schema refuses gets a `303` with
  `code=authorization_refused&reason=request` when its `client_id` or
  `redirect_uri` is what the schema refuses; when both pass, the endpoint
  checks the client and the redirect URI as for any request and sends a
  refusal there as #708 does. A request whose client and redirect URI check
  out keeps its `400`, since its error could go back to the client. A realm
  with no error page, and the token, introspection and revocation endpoints,
  answer as before.

- **An authorization request refused before any sign-in, whose answer
  cannot go back to the client, goes to the realm's error page when it names
  one** ([#708], RFC 6749 §4.1.2.1). A `client_id` that names no client this
  realm lets use the authorization endpoint (unknown, a refused Client ID
  Metadata Document, disabled, suspended, or not registered for the code flow)
  and a `redirect_uri` the client did not register, or that its environment
  does not permit, got the JSON error body; with `ceremonyApp.errorPage` set
  they now get a `303` to that page with `code=authorization_refused`, the
  request's `trace_id` and `reason=client` or `reason=request`. Nothing is
  redirected to the client either way, a realm with no error page keeps the
  JSON answer, and a client whose metadata document cannot be fetched now
  keeps its `503`. A confirmed sign-out that has no app to go back to ends on
  the error page in place of the status page when it says more than the
  status page can: `accounts=all`, the new member of its query, for every
  account on the browser, and `signed_out=false&accounts=one` for one account
  while another stays signed in, which the status page showed as "still
  signed in".

- **The Redis client moves to ioredis 6** ([#799]). Each connection now opens
  with `HELLO 3`, which carries the password, and speaks RESP3. It falls
  back to RESP2 when the server answers `NOPROTO` or an unknown command, but
  a proxy in front of Redis that refuses `HELLO` with another error fails
  the connection. The Redis 7.0 QAuth needs speaks RESP3, and the replies QAuth
  reads keep their RESP2 shapes. Reconnection backs off exponentially from
  50 ms to at most 5 s, with up to 199 ms of jitter (it was 50 ms more per
  attempt, at most 2 s), and TCP keep-alive probes start after 30 s of
  quiet. A server that sends maintenance notices, such as Redis Enterprise
  or Redis Cloud, can move the client to a new endpoint before planned
  maintenance; a server that does not refuses the registration and nothing
  changes. An error no longer carries the password of the command it names.
  A node that shuts down while Redis is unreachable now drops the connection
  at once; it used to wait out the reconnect backoff and, with commands
  queued, fail its shutdown.
- **The metrics client moves from the deprecated `prom-client` to
  `@prometheus-io/client` 0.16.1** ([#801]). It is the same library, now
  published by the Prometheus project; prom-client 15.1.3 was its last
  release. `GET /internal/metrics` serves every metric name, type and label
  it served before, with the same content type and default `app` label, and a
  failed read still shows `Nan`. Two default runtime metrics are new:
  `nodejs_eventloop_utilization_summary` (a summary) and
  `nodejs_eventloop_utilization_histogram` (a histogram), how much of its time
  the event loop was busy, sampled every 100 ms. Dashboards and alerts need no
  change.
- **A session ended because its account was disabled or deleted says so**
  ([#913]). The auth server records `account_disabled`, not `admin`, when it
  meets a session whose account is disabled or gone, and so does
  `db:disable-user` for each session it ends; the `user.client_session_ended`
  event's `reason` carries the same value. Migration 0097 adds the reason to
  the `sessions` CHECK and two partial indexes, so the lapsed-session sweep
  (every five minutes) and the purge no longer read the whole `sessions`
  table. It locks `sessions` while it builds them
  ([Upgrades](https://docs.qauth.dev/operate/upgrades/#migration-0097-locks-sessions-while-it-builds-two-indexes)).
- **A throttled or unavailable sign-in answer shows on the page without
  JavaScript** ([#1369], ADR-017 Decision 4, ADR-019 Decision 6). A form post
  that the Interaction API's answer route refuses with `429` (its rate limit
  or the sign-in engine's throttle) or `503` (a store the engine needs) now
  gets `303` back to the ceremony page instead of the problem document, once
  it comes from the realm origin and the flow cookie and the step's CSRF
  value prove it, and while the interaction store can keep the refusal. The
  refusal is kept on
  the interaction, and the next step read carries it once: the `notice` gains
  `throttled` and `unavailable`, and the read gains the optional `retryAfter`,
  the wait in seconds the refused answer's `Retry-After` named (at most a
  day). The step, its CSRF value and the expiry stay as they were. Both are
  additions to `v1-rc.0`. The ceremony app shows the same message its sign-in
  script shows after a JSON answer, above whichever step the form answered,
  with the wait in the page's language. A JSON answer, and a form post the
  cookie and CSRF value do not prove, still get the problem document. A known
  and an unknown address get the same page. Without JavaScript the address
  typed on the first step is not filled in again: the step read carries no
  personal data. The interaction record's new optional `noticeRetryAfter`
  joins record version 2, so no migration runs; during a rolling upgrade, a
  node from before this release reads an interaction that holds a refusal as
  ended until its next step, as it does a record with the other optional
  fields that joined version 2.

### Fixed

- **An `id_token_hint` ends the browser's session at logout again, with
  hybrid signing on** ([#1235], ADR-022 §5, amended 2026-12-11). Since 0.2.11,
  nearly every app-initiated logout asked the person to confirm. Two hints
  now count again, as OpenID Connect RP-Initiated Logout 1.0 §2 asks:
  - A hint signed by a key that belongs to no set, RS256 included, counts
    as fully verified, expired or not. That key makes no signature beside
    its classical one: the realm JWKS publishes it with `pqc_algs: []`, and
    its access tokens are accepted the same way. A realm signs its ID tokens
    with such a key until it moves to its key set (`KEY_PREPUBLISH_DAYS`
    after the upgrade).
  - An expired hint of a key set, whose post-quantum signatures are no
    longer kept, ends the session its `sid` names when that session is the
    browser's own, live, session of the hint's account, and the client it
    was issued to may still be used. It names nothing else: no logout-only
    session, and no account for the confirm step.

  A hint of a key set that has not expired still needs its post-quantum
  signatures to verify, as in 0.2.11.

- **The developer portal's `/consents` names each app by what the server
  verified** ([#915], ADR-019 Decision 6). The page led each grant with the
  name the app declared about itself, so a lookalike of a verified domain, or
  a name a bidirectional control reorders, read as the app's identity. It now
  draws each app as the consent screen does ([#593]): the verified host with
  its registrable domain in bold, or "Unverified app", then the declared name
  in its own labelled line. `GET /developer/v1-rc.0/consents` gains the
  `client` member it draws from: `kind`, `verifiedDomain`, the stripped and
  capped `declaredName`, and `newClient`. `client_name` stays; the account
  API's consents are unchanged.

### Security

- **A hosted bot challenge's script runs on a challenge host of its own,
  never where a secret is typed** ([#1021], ADR-019 Decision 5, ADR-017
  Decision 7). Since [#643] the reference proxy added a hosted provider's
  script hosts to `script-src` and `frame-src` of every `/ui/interaction/*`
  page, which a password reset, consent, the logout confirmation and a
  forced update share with sign-in and sign-up. The ceremony app now frames
  the `captcha` step's challenge from the origin its new
  `CEREMONY_CHALLENGE_ORIGIN` names: `/ui/challenge/`, a document of its
  own that loads Turnstile's or hCaptcha's script, renders the widget and
  hands the token to the page with `postMessage`. The page takes it from
  that frame and origin alone, and the frame is sandboxed without top
  navigation or forms. The reference app thereby runs a hosted Turnstile or
  hCaptcha challenge; until now it showed the step's error state, as it
  still does for another provider, without a challenge host or with one on
  the page's own host. The
  reference proxy's new `qauth/challenge.conf` serves the challenge host:
  the frame document, whose CSP alone names the provider's hosts and lets
  only the named realm origins frame it, with `Referrer-Policy:
  strict-origin`, and the app's assets; every other path is `404`, and a
  realm host refuses `/ui/challenge/`. The interaction page's CSP gains the
  challenge host as its one `frame-src`, and no script source.
  `site/bot-challenge.conf` now holds three maps (the challenge host's
  origin per realm host; the provider's hosts and the realm origins per
  challenge host) and an example server block for the challenge host.
  **Replace the file:** nginx refuses to start with a copy from 0.2, which
  named the script hosts per realm host. `scripts/check-proxy.mjs` now fails
  an interaction page whose policy names a script host, or frames the
  realm's own host.
- **The docs site moves to Astro 7.4.14 and Starlight 0.42.11, and the
  workspace to Vite 8.4.1** ([#797]). Astro 7.4.14 fixes three medium
  advisories that the advisory database does not carry yet:
  GHSA-r7x2-725f-h4m9 (object values rendered unescaped in JSX and MDX
  elements), GHSA-c335-jqf9-8wmc (a data URI with an allow-listed host
  passing the image endpoint's check, in astro and
  `@astrojs/internal-helpers`) and GHSA-3285-4h5r-3q5x (middleware sees
  another action than the one that runs when the action's name is
  percent-encoded twice). `@astrojs/markdown-remark` moves to 7.3.10, so
  every copy of `@astrojs/internal-helpers` is the fixed 0.13.3 and
  `@astrojs/prism` the fixed 4.1.2 (GHSA-ff38-p3qj-4pmf). None is reachable
  from the docs site, a static build with no server adapter, image endpoint
  or actions, and none is in the auth-server image. Astro 7.4.14 asks for
  Vite 8.4, so the workspace's one Vite moves from 8.3.8 to 8.4.1, with
  Rolldown 1.3.4; Vite builds the developer portal and the ceremony app and
  runs vitest.
- **The workspace takes its pending minor and patch releases** ([#802]):
  jose 6.3.0, Nx 24.1.1, `@simplewebauthn/server` 14.1.0, fastify 5.12.8
  with its plugins, nodemailer 10.6.3 and the rest of the server, UI and
  tooling packages. Four advisories are fixed on the way, none reachable
  from QAuth: GHSA-3qgw-9275-xf8w in fastify (a streamed reply outlasting
  a nonzero `handlerTimeout`, which QAuth does not set),
  GHSA-w5r8-mmxv-957g in nodemailer (one message's attachments carried
  into later ones through a transporter's shared defaults; QAuth builds a
  transport and an attachment list for each message),
  GHSA-j7qm-jhpc-mj26 in `@fastify/swagger-ui` (its UI hooks skipped on the
  static route when `baseDir` is set; QAuth sets neither) and
  GHSA-8c3j-mm64-257c in `@fastify/cors` (a preflight crash with the
  `onSend` hook, which QAuth does not use). jose now refuses a negative
  clock tolerance, maximum token age or key-set cache duration and stops
  inflating a JWE at its output limit, and SimpleWebAuthn checks an
  android-key attestation's root before its chain. The two release-age
  exceptions that have matured leave `pnpm-workspace.yaml`.

## [0.2.11] - 2026-12-11

Hybrid signing is on by default from this release: once a realm has moved to
its new key set, every token it signs carries an ML-DSA-87 and an
SLH-DSA-SHA2-128f signature beside the classical ES384 one. The release also
brings the administration of admins, admin roles and service accounts in the
admin API, the realm lifecycle and the paired sandbox, signed webhooks, the
approval page, several accounts in one browser, the first versions of the
reference ceremony app and of the account and admin consoles, the `qauth`
operator command line, and `@qauth-labs/node`, the SDK for server-side apps,
in its first release. It has migrations 0085 to 0096. Read the
[upgrade guide](https://docs.qauth.dev/operate/upgrades/) before you upgrade:

- **Breaking**: hybrid signing is on by default (`HYBRID_SIGNING_ENABLED`).
  Before you upgrade the server, update every `@qauth-labs/resource-guard`,
  and every verifier of your own, to a release that verifies ES384, ML-DSA-87
  and SLH-DSA-SHA2-128f: the first boot publishes the new keys. A host that
  sets `allowedAlgorithms` adds `ES384`. Each realm moves to the new key set
  once, `KEY_PREPUBLISH_DAYS` (7 days) after it is published. A
  `JWT_PRIVATE_KEY` that holds the realm's only token key stops the boot.
  Every process that signs needs the native ML-DSA binding, which the image
  ships; a build from source sets `ML_DSA_BACKEND=typescript`. Size Redis for
  about 29 KB per live access token. To keep classical tokens, set
  `HYBRID_SIGNING_ENABLED=false`.
- **Breaking** only with hybrid signing on: ID tokens, logout tokens, ID-JAGs
  and Security Event Tokens are hybrid too, and the RS256 key and the event
  keys get key sets of their own. The token response and the back-channel
  logout request grow by about 29 KB, and an expired `id_token_hint` no
  longer skips the logout confirmation.
- **Breaking** for an operator's first-party client whose users remembered a
  consent for it: its refresh tokens now end with the browser session
  (migration 0095).
- `PQC_TOKEN_DELIVERY` is removed. Set to any value that is not blank, it
  stops the boot: unset it.
- Where the previous release ran with hybrid signing on, its nodes refuse
  the access tokens a new node issues, since the signature store moves to the
  token's digest: replace every node at once, or keep the rollout short. The
  guide lists, migration by migration, what else a rolling upgrade meets.
- A deployment that applies grants by hand adds, before the new version
  starts, the grants of migrations 0087, 0088, 0093, 0094 and 0096 that the
  guide lists. The migration runner applies them for every other deployment.
- Each client has its own introspection budget, `INTROSPECT_CLIENT_RATE_LIMIT`
  (600 a window). `INTROSPECT_RATE_LIMIT` now counts only failed client
  authentication: a deployment that raised it for its resource servers moves
  that value to the new setting.
- A person's admin API security operation needs a sign-in of the last five
  minutes, so admin tooling that refreshes an older token signs in again.
- CIMD clients are read by draft `-03`: a document that declares
  `private_key_jwt` without keys, or only methods QAuth does not support, is
  refused. A redirect URI whose query carries an authorization response
  parameter is refused; `db:list-unshowable-redirect-uris` names the stored
  clients that hold one.
- An import plan or an import approval made before the upgrade is made again.

### Added

- **Admins, admin roles and service accounts in the admin API** ([#1320],
  the API half of [#679], ADR-019 Decision 7, ADR-020 §3 and §4). Under
  `/admin/v1-rc.0/realms/{realmId}/`: `admins.list`, `admins.create`,
  `admins.delete`, `admins.credentials.update`, `adminGrants.create` and
  `adminGrants.delete` (`…/admins`), `adminRoles.list`, `create`, `update`
  and `delete` (`…/admin-roles`), and `serviceAccounts.list`, `create`,
  `delete`, `disable` and `enable` (`…/service-accounts`, the operator realm
  only). Each change is a security operation with the effect
  `administration`, registered as its reserved entry says, so
  `qauth:admin:write` reaches none of them whatever a custom role lists; the
  self-protecting ones need a second admin wherever the realm makes any
  operation mandatory ([#521]). An admin account has no password:
  `admins.create` answers a one-time enrolment link, in that answer alone
  (`Cache-Control: no-store`), never in an audit row, an event or a log, and
  `admins.credentials.update` removes the named passkeys and authenticator
  apps, issues a new link, or both.
  `admins.delete` deletes only an account whose every grant is revoked. A
  grant covers the path's realm, another realm (`targetRealmId`) or every
  realm (`everyRealm: true`) under the realm rule of [#510], never with
  `account-closer`, which the operator grants on the host, and a custom role
  only on its own realm. No admin gives more than its own grants give it: a
  grant, a role it creates or widens, or a change of another admin's
  credentials beyond them is `403`. Removing an admin's credentials ends
  every session of the account (`user.session_revoked`, reason
  `credentials_removed`) and records `user.credential_removed`. A custom role is
  checked against the permission catalog, and one a grant ever named is
  disabled rather than deleted. A service account authenticates with
  `private_key_jwt` from public keys only: a JWK with a private member is
  refused. Every answer about an admin carries `approvesFrom`, from when the
  two-admin rule lets it approve. New permissions `admins.read`,
  `admins.security`, `adminRoles.read`, `adminRoles.security`,
  `serviceAccounts.read` and `serviceAccounts.security` (the last two
  operator-realm only); viewer and editor gain the read ones. Migration 0096
  adds the `SECURITY DEFINER` functions these operations, the break-glass
  `enrol-admin` command and the `service-accounts` command write through, so
  the `admin` role reads those tables and writes none of them; a deployment
  that applies grants by hand needs the new ones
  ([Upgrades](https://docs.qauth.dev/operate/upgrades/#administering-admins-needs-migration-0096s-grants)).
  Changing an admin's sign-in or contact address waits for [#690].

- **Signed webhooks in the Standard Webhooks format** ([#538], ADR-018 §3,
  ADR-019 Decisions 8 and 9, ADR-020 §4). The `delivery` role now sends each
  event a webhook subscription takes to its URL: a `POST` of the event
  envelope as JSON with `webhook-id` (the event id), `webhook-timestamp` and
  `webhook-signature` (`v1,` and the base64 HMAC-SHA256 of
  `id.timestamp.body`), two signatures during a rotation's overlap. The body
  is serialized once and those bytes are signed and sent; the signer role
  signs, and the delivery code has no import path to key-loading code. Every
  attempt goes through the egress client, which checks the destination's
  address again (a refused one fails with the class `destination_blocked`),
  follows no redirect, gives 10 seconds and reads at most 64 KiB of the
  answer; a `2xx` is delivered. A retry keeps the `webhook-id` with a new
  timestamp and signature. After `WEBHOOK_DISABLE_AFTER_FAILURES` events in a
  row (10 by default) fail for good, the subscription is disabled with the
  reason `consecutive_failures` and the new admin event
  `webhook.subscription_disabled` is recorded; only the receiver's failures
  count. Each attempt is kept, with its status code, error class and at most
  256 characters of the answer: `webhooks.deliveries.list`
  (`GET …/webhooks/{subscriptionId}/deliveries`, `webhooks.read`) pages them,
  never with a signature or a whole answer, and
  `webhooks.deliveries.redeliver`
  (`POST …/deliveries/{deliveryId}/redeliver`, a security operation with
  `webhooks.security`) sends a finished delivery again with the same
  `webhook-id`. Migration 0094 adds `event_delivery_attempts` and three
  `SECURITY DEFINER` functions, through which `delivery` counts failures and
  writes the one event it may, and `admin` redelivers, with no `UPDATE` on
  either table and no `INSERT` on `events`; a deployment that
  applies grants by hand needs the new ones
  ([Upgrades](https://docs.qauth.dev/operate/upgrades/#webhook-delivery-needs-migration-0094s-grants)).
  The new page _Receiving webhooks_ shows how to verify a delivery with the
  `standardwebhooks` library and with plain OpenSSL.
- **The approval page: approvals for security operations through the
  Interaction API** ([#617], ADR-019 Decision 7, ADR-020 §3). An approval's
  `approvalUrl`, `GET /approvals/{realmId}/{approvalId}` on the requester's
  realm, opened in a browser signed in to that realm by an account that may
  give the approval now, starts an interaction at the new `approval` step
  (`urn:qauth:ia:approval:v1-rc.0`). Its params are WebAuthn request options
  whose challenge the approval factor derives from the approval's `op_hash`,
  so an assertion approves that one operation, once. Its personal data is
  read from the stored approval at every read: the operation as its renderer
  showed it, and the requester's note apart, as a quote. `approve` carries the
  assertion, verified once by the factor; a refused one comes back with
  `invalid_credentials` and a new challenge. `deny` declines the approval for
  good. The requester gives at most their own first approval, never the
  second. A browser with no session gets a page that asks it to sign in;
  every other start that cannot go on (a malformed, unknown, foreign,
  expired or decided approval, one this account may not decide, a server with
  no factor) gets one page, the same for each, so ids cannot be probed. The
  interaction ends on `GET /approvals/status`, or on the realm's ceremony
  error page with the new codes `approval_refused` and `approval_finished`.
  Interaction events gain the `approval` purpose. The `web` role reads and
  decides approvals through four `SECURITY DEFINER` functions of migration
  0093, and holds no grant on `admin_approvals` or `admin_audit_log`: a
  read that leaves out the approved request and its nonce, an approval that
  the database itself checks against the requester and two-admin rules the
  rows decide, a decline, and an audit append that takes only a row matching
  the approval. The passkey assertion and the approve permission remain the
  `web` process's word.
  A deployment that applies grants by hand needs the new `EXECUTE` grants
  (see _Upgrades_). Until the passkey factor (#623) ships, a production
  server has no factor and refuses every approval link; tests boot with the
  test factor. Approving needs JavaScript; declining works without it.
- **The shared component set and gallery of `libs/ui`** ([#556], ADR-020 §5
  and §6). `libs/ui` has two entry points. `@qauth-labs/ui` renders native
  elements only and imports no component library, for a page that never
  hydrates; it adds `Alert` (info, success, warning and error, as a `status`
  or `alert` region), `ErrorPage` (what happened, what to do and the trace
  id, as text only), `Link`, `VisuallyHidden`, `Heading`, `Text`, `PageShell`
  (one column, phone first), `CopyField` and a loading state on `Button`.
  `@qauth-labs/ui/interactive` wraps React Aria Components: `Checkbox`,
  `Switch`, `Select`, `Dialog` (with an `alertdialog` variant) and
  `SecretReveal`. Every form control shows its label, value and error in the
  server's HTML. React Aria's hidden inputs are hidden by a focusable
  `sr-only` stylesheet rule, as the proxy's policy refuses inline styles, and
  the checkbox and switch draw their state from the real input, so they are
  right with JavaScript off. A gallery (`nx run ui:gallery`, never shipped)
  shows every export in every state, in light and dark, and a test keeps it
  in step with the exports. The developer portal's dialog, copy field and
  one-time secret now come from `libs/ui`, and its delete, regenerate and
  revoke confirmations are alert dialogs.
- **Browser checks for accessibility, phone layout and visual regression**
  ([#557], ADR-020 §5, ADR-021 §3). A new project, `apps/ui-checks`, runs
  five Playwright suites in Chromium on every page and state a UI project
  registers in `apps/ui-checks/pages.json`: axe-core's WCAG 2.0, 2.1 and 2.2
  A and AA rules in light and dark (a known exception only in
  `a11y-allowlist.json`, with its reason), a keyboard pass (every control
  reached, focus visible, no trap), the phone layout at 360 and 320 px (no
  sideways scroll, targets of 24 by 24 px, nothing cut off at 200% text), a
  screenshot per page in light and dark at 360 and 1280 px against
  baselines in the repository, and a check that every linked page is
  registered. The `libs/ui` gallery is registered and passes. CI's
  `ui-checks` job runs the affected projects' checks in Playwright's
  container image and uploads the report and the screenshot diffs;
  `nx run ui-checks:update-snapshots` makes the baselines in the same
  image. The JSX of `libs/ui` and of every app is linted with Oxlint's
  `jsx-a11y` rules. In `libs/ui`, `Button` wraps a label too long for its
  container instead of running past it, and `code`, `kbd` and `samp` break a
  long identifier instead of widening the page.
- **Ceremony pages checked without JavaScript and against a size budget**
  ([#572], ADR-020 §5 criterion 5, ADR-019 Decisions 5 and 6). Two new
  suites of `apps/ui-checks` run on the pages of an app `pages.json` marks
  `ceremony`. `no-js` opens each page with JavaScript off, and runs the
  flows of `apps/ui-checks/flows/*.json` (goto, fill, submit and expect
  steps) so: every page must stay on its origin and show its heading, and
  every form must post, URL-encoded with `method="post"`, to an operation
  of the Interaction API that takes a form post (a step's answer or its
  cancel) on the page's origin, carrying exactly one hidden input of the
  API's CSRF member. The operations and the member's name and shape are
  read from the API's published contract. `size` loads each page with
  JavaScript on and a cold cache and holds its bytes (as a compressing
  proxy sends them), script bytes and requests to its budget in
  `apps/ui-checks/size-budget.json`, by page or by state; a failure names
  the page, the size and the budget. Both fail a page that requests
  another origin, sends the browser to one or holds inline script. A page
  marked `requiresJs`, allowed only for a passkey or the wallet's QR code,
  skips `no-js`; `size` still measures it and checks its forms, a
  `<noscript>` one included. The ceremony app's pages are budgeted at what
  they measure plus 20%: 125 KiB in at most 6 requests, and 160 KiB in 9
  for the error page's `en-XA` state, which loads the fonts' Latin
  Extended subsets, each with 1 KiB of script. The checks' own tests run a
  fixture password step against a stub Interaction API.
- **The reference ceremony app, first version** ([#571], ADR-019 Decisions
  5 and 6, ADR-020 §1 and §6). A new app, `apps/ceremony-app`, serves the
  sign-in pages under `/ui/` of a realm origin. It is a TanStack Start app
  that renders on the server only: no hydration, no framework script and no
  inline script, under the proxy's `script-src 'self'`. Its start page,
  `/ui/interaction/{id}`, reads the current step from the Interaction API at
  `INTERACTION_API_URL` with the interaction id alone, through the generated
  client, and ignores every query parameter; it names the step and holds no
  form yet. Its error page, `/ui/error`, shows the trace id the auth server
  sent, as text. A request that carries a `__Host-qauth_*` cookie gets a
  `400` page and a log line, since the proxy must strip them; a body declared
  over 1 MiB gets `413`; any method but `GET` and `HEAD` gets `405`; hashed files
  under `/ui/assets/` are served `immutable` and a missing one is a `404`
  nothing caches; `/health` answers outside `/ui/`. The app holds no secret
  and no key, and its server honours `CEREMONY_TRUST_PROXY`. It has an
  image, a `ceremony-app` service in `docker-compose.yml` and a CI boot
  smoke job (`ceremony-smoke`), and its two pages are registered with the
  browser checks. A new lint rule, `qauth/ui-static-entry`, with the Nx tag
  `type:ceremony`, keeps it on the static entry of `libs/ui`. Not shipped:
  no sign-in reaches it until the cut-over, and the auth server goes on
  serving its own `/ui` pages.
- **The reference ceremony app on the Interaction API** ([#618], ADR-019
  Decisions 5 and 6, ADR-020 §5 and §6). The start page renders the screen
  registered for the current step (`src/screens/registry.ts`) in the realm's
  page shell, or the error page for a step the app has no screen for (`200`,
  with a log line naming the step). A screen's form, `StepForm`, posts the
  answer straight to the auth server as a plain URL-encoded form with the
  step's name and CSRF value; `CancelForm` posts the cancel. No screen is
  registered yet: each comes with the pull request that builds it. The
  shell draws the step read's brand block: the realm's logo (from the
  page's own host only) or name, its footer notice and its terms, privacy
  and help links, in the first of the interaction's `uiLocales` the realm
  has strings for. Dark mode follows the system and has a switch, a script
  file under `/ui/assets/` that keeps the choice in localStorage; a realm
  with `darkMode: disabled` stays light on the pages of a step read (a page
  with none cannot know the realm). The pages use the contract's
  `system` font, and the brand's primary colour of each mode through a
  stylesheet of the realm origin, `/ui/brand/<light>-<dark>.css`, made from
  its path (the policy allows no inline style), with links shaded to keep
  AA contrast; the brand's background and the other fonts are not applied
  yet, no language picker is shown, and the state gallery of the screen
  graphs waits on [#567]. The app limits the step reads it
  makes for each browser address to 60 a minute ([#982]): past it, the
  rate-limited page with `Retry-After`, and no read; a page answers a
  navigation only (`Sec-Fetch-Dest`), so another site cannot spend a
  browser's reads by loading pages as images or frames. `src/server/config.ts`
  is the one place the app reads its settings, none a secret. A new
  `csp` suite of `apps/ui-checks` loads every ceremony page under the
  reference proxy's policy and fails on any violation the browser reports
  or any script error; the ceremony app's checks gain a branded realm, a
  realm with dark mode off and a step with no screen. `nx dev ceremony-app`
  runs the built server's request handler, and `docker-compose.dev.yml`
  runs it as a `ceremony-app` service; behind the reference proxy, name the
  realm hosts in `CEREMONY_DEV_ALLOWED_HOSTS`, or Vite's dev server refuses
  their pages. The visual check masks a trace id
  (`[data-trace-id]`, which `libs/ui`'s `ErrorPage` now sets), since it is
  new on each request.
- **The reverse proxy's `/ui/*` rules, checked end to end and from outside**
  ([#575], ADR-019 Decisions 5 and 6, ADR-020 §1). `docker-compose.yml` runs
  the reference nginx configuration as the `proxy` service, in the `proxy`
  profile, with your site files and certificate in `proxy/` (ignored by git)
  and a fixed address, `<prefix>.20`, for `TRUST_PROXY`.
  `scripts/check-proxy.mjs <base-url>`, with Node built-ins alone, checks an
  operator's own deployment from outside: the ceremony headers on `/ui/*`
  answers, that a `__Host-qauth_*` cookie does not reach the ceremony app
  (whose `400` would show it did), and that path variants of `/ui/` are
  routed on the normalised path or refused with `404`. It exits `1` when a
  check fails. A new CI job, `proxy-headers`, runs the configuration in front
  of the ceremony-app image, a stub auth server and a hostile stub app that
  sends a weak CSP and `Cache-Control: public`: the `/ui/*` answers carry the
  exact policy, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`
  (a content-hashed asset `immutable`), no QAuth cookie reaches the app, each
  path variant reaches its own side or neither, the app refuses the request
  once the cookie strip is taken out, and the script fails against a stack
  with any one of five rules taken out. The operator page is now "Run QAuth
  behind a reverse proxy", with the rules as a checklist.
- **The account console and the admin console, first version** ([#573],
  ADR-019 Decisions 3 and 5, ADR-020 §1, §5 and §6). Two new apps,
  `apps/account-console` and `apps/admin-console`, each a separate,
  replaceable client of public APIs that holds no key. Each is a TanStack
  Start app that hydrates, on the developer portal's srvx entry, and sets its
  own headers: a strict `Content-Security-Policy` whose `script-src` allows
  the origin and a nonce made for each answer (Start writes it on every
  inline script), with `frame-ancestors 'none'`, plus `Referrer-Policy:
  no-referrer` and `X-Content-Type-Options: nosniff`, on every answer. Sign-in
  is not set up yet, so no request has a session: every protected route
  redirects to `/signed-out`, which says so; a path no route matches gets
  the not-found page, and a route that fails the error page, its cause kept
  in the server's log and out of the page. Each requires its own session
  secret at start (`ACCOUNT_CONSOLE_SESSION_SECRET`,
  `ADMIN_CONSOLE_SESSION_SECRET`, 32 characters or more), which nothing reads
  until the sessions area builds the session; the developer portal's
  token-carrying cookie is not copied. A body
  declared over 1 MiB gets `413`; any method but `GET` and `HEAD` gets `405`;
  hashed files under `/assets/` are served `immutable` and a missing one is a
  `404` nothing caches; `/health` answers for the health check. Each has an
  image, a service in `docker-compose.yml` behind the `consoles` profile
  (ports 3003 and 3004) and a leg of the new CI job `console-smoke`, and its
  signed-out page is registered with the browser checks. A new Nx tag,
  `type:console`, lets them import `libs/ui` and no other workspace library. `libs/ui` gains `AppShell`: a
  skip link, a header, a navigation slot, the content and a footer, each in
  its landmark, phone first for the account console and desktop first for
  the admin console.
- **`@qauth-labs/node`: redirect login for server-side apps** ([#598],
  ADR-018 §6). A new SDK for server-side apps and backends for frontends.
  `createClient` takes the issuer, the client, its redirect URI, scopes, a
  client authentication and a store for pending logins, and reads the
  issuer's metadata, whose `issuer` must equal the configured one, into a
  bounded cache. `login.start` builds the authorization request with PKCE
  S256, `state` and `nonce` (and `resource`, `prompt`, `max_age` and
  `login_hint` when given), keeps the verifier, `state`, `nonce` and a
  relative `returnTo` in a single-use pending login that expires in minutes,
  and answers with the redirect and a `__Host-` login cookie that carries the
  pending login's key. `login.callback` checks the cookie, `state` and the
  `iss` response parameter against the pinned issuer (a missing `iss` is
  refused when the issuer advertises it), handles error responses, redeems
  the code with `client_secret_basic`, `client_secret_post`,
  `private_key_jwt` (a fresh `jti` and a 60-second life for each assertion)
  or PKCE alone, and validates the ID token: signature, `iss`, `aud`, `azp`,
  `exp`, `nonce`, and `auth_time` when `max_age` was sent; it keeps `sid`.
  An absolute or protocol-relative `returnTo` is refused, and no error or log
  line carries a secret, a code, a state or a token. The SDK depends on
  `jose` alone, works on Web `Request` and `Response`, and has a Fastify
  (`/fastify`) and an Express (`/express`) adapter that import neither
  framework at run time. It runs `pkce/s256`, `client/redirect-response`,
  `client/private-key-jwt` and the new `client/id-token` vectors.

- **`@qauth-labs/node`: server-side sessions, refresh, logout and token
  exchange** ([#676], ADR-018 §6). `createSessionManager` keeps an app's
  sessions on the server: the browser holds only a random id in a cookie,
  `__Host-qauth-session` by default, which changes at every sign-in, and the
  access, refresh and ID tokens stay in a store, in memory or on Redis (an
  ioredis-shaped `get` and `eval` suffice). A record names its issuer and
  client, so apps that share a store never touch each other's sessions.
  `getAccessToken` refreshes ahead of expiry, one refresh at a time per
  session, across instances too, and ends the session on `invalid_grant`.
  `logout` revokes the refresh token, drops the session and gives the
  RP-initiated logout redirect; `backchannelLogout` validates a logout token and ends
  the sessions of its `sid`. `exchangeToken` runs RFC 8693 token exchange
  with typed errors, and `session.fetch` presents the session's token, as
  `Bearer` or, with the optional DPoP key per sign-in, as `DPoP`. The client
  gains `refresh`, `revoke`, `exchangeToken`, `endSessionUrl` and
  `verifyLogoutToken`. The SDK still depends on `jose` alone, and now runs the
  `client/logout-token` and `client/token-exchange-request` vectors.

- **Realms and the paired sandbox on the admin API** ([#694], ADR-019
  Decisions 1 and 11). Operator-realm admins list, create, disable, enable and
  delete realms, add and remove a realm's endpoint hosts, and create and read a
  live realm's paired sandbox realm. The list and a new realm sit under the
  operator realm's path (`/admin/v1-rc.0/realms/{operatorRealmId}/realms`).
  A new realm's issuer host comes from its issuer and is permanent: no
  operation changes it, and it is never removed. A host any realm has, sandbox
  twins included, is refused with `409`, and a wildcard with `422`. The answer
  of a creation carries `notices` that say the host is permanent and that the
  operator sets up its DNS name and TLS certificate. A new realm and a new
  sandbox get their own keys in the transaction that creates them, from the
  signer; a process without the signer answers `503`. Creating a realm or a
  sandbox and deleting a realm are security operations (`realm-lifecycle`)
  that need `realms.security`, `qauth:admin:security` and an approval; a
  deletion is refused for the operator realm and for a live realm whose
  sandbox exists, before an approval can be filed. Disabling, enabling and the
  endpoint hosts need `realms.write`. The two new permissions are
  operator-realm permissions: a realm-local admin never holds them, whatever
  its role lists, and never gives the second approval of such an operation,
  on its own realm either. Where the operator realm makes a second admin
  mandatory for one of them, it is mandatory on every realm, whatever that
  realm's own set says. Each change writes an `admin.change_applied` event.
  The realm representation now shows the realm's `issuer` and `hosts`, and
  its `ETag`, the realm's version, now moves when the realm is disabled or
  enabled or its hosts change, as well as with its policies: an approval
  filed against the realm before such a change, a deletion's included, no
  longer runs. A new realm's issuer is an origin: one with a path is refused
  with `422`.
- **The operator-realm split** ([#694], ADR-019 Decision 1). In simple mode
  the default realm is also the operator realm, and adding a second realm
  splits the two: until the split, `realms.create` answers `409`. The
  security operation `realms.operator.split`, which `qauth realm split` runs,
  creates the operator realm on a permanent host of its own, with its own
  keys and the two-admin set of the realm it splits from, and moves the
  operator flag to it in one transaction. The default realm keeps its host,
  issuer, users, clients, keys and tokens. The grants on every realm its
  admins held are revoked, since they no longer grant anything, and its
  service accounts are refused from then on, until they are created again in
  the operator realm. The new operator realm's first admin, a
  `security-admin` on every realm, is enrolled by a one-time URL the answer
  carries once. The break-glass CLI's `enrol-admin` takes `--every-realm` to
  enrol more operator-realm admins. The split runs once: `realms.delete`
  keeps a realm beside the operator realm from then on. The admin role
  deletes a realm and makes these changes through definer functions
  (migration 0088): its database user still deletes no realm and writes no
  account or admin grant through a table grant, and a trigger keeps any role
  but the tables' owner from clearing the operator flag. The upgrade guide
  gives the steps.
- **Several accounts in one browser** ([#548], ADR-019 Decision 3). The
  session cookie lists up to five sessions of the realm, one per account,
  the account the browser acts as first. A sign-in adds its account and keeps
  the others signed in; the same account signed in again gets a new session
  and its older one ends as `reset`, and a sixth account ends the least
  recently used session as `browser_limit`. Sessions that ended, or belong to
  another realm, drop out of the cookie when it is read. `/oauth/authorize`
  decides which account a request is for before anything else: a `login_hint`
  naming the identifier an account signed in with or its `sub`, or a verified
  `id_token_hint` issued to the client (new on the endpoint), picks one of the
  browser's accounts and never signs anyone in; an `id_token_hint` that does
  not verify, or was issued to another client, names none; without a hint,
  the account the browser acts as, which changes only once a code is issued
  for another account or the consent page shows it. It accepts `prompt=select_account`, which never issues a
  code silently and leads to the sign-in page until the account chooser ships
  ([#657], [#658]); discovery does not list it yet. `prompt=none` with several
  accounts and no hint is answered `account_selection_required` on the
  redirect URI with `iss` and `state`, and a hint that names no signed-in
  account `login_required`, as is a hinted account that needs a sign-in, a
  consent or another interaction, or for which the request is refused, so a guess tells a client nothing about
  the browser's accounts; both are recorded as `step_up.required`. The
  Interaction API defines the `add_account` path marker, "Use another
  account" beside a consent or a sign-in asked for again, which ends no
  session; the route that serves it with "Not you?" is [#619]'s.

- **A client can ask for ML-DSA-signed ID tokens, and a resource for
  ML-DSA-signed access tokens** ([#1241], ADR-022 as amended 2026-12-06). The
  OpenID Foundation's post "Post-Quantum OpenID Connect" describes the move
  of ID tokens to post-quantum signatures as each relying party's choice, made
  when its own software verifies them. A client may now register
  `id_token_signed_response_alg` (OpenID Connect Dynamic Client Registration
  1.0 §2) through dynamic registration, the admin API
  (`idTokenSignedResponseAlg`) and the realm file, stored in
  `oauth_clients.id_token_signed_response_alg` (migration 0087): `RS256`,
  `ES384`, `EdDSA`, `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`. A value the
  realm does not sign ID tokens with is refused, as `invalid_client_metadata`
  at registration: a registration that named one, such as a client
  library's default `RS256` against a realm without an RS256 key, was
  registered before with the member ignored, and is now refused. The client's ID tokens, and the logout tokens it is sent,
  are signed in it; an ML-DSA value gives a plain ML-DSA JWS (RFC 9964),
  signed by the realm's ML-DSA key alone, with no classical signature. A
  client that registers none gets the ID token it got before. A registered
  resource may ask for `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` access tokens
  beside `RS256` ([#1177]); migration 0087 widens the column's check. Plain
  tokens are signed with keys of a new purpose, `ml_dsa_token_signing`, one
  per parameter set and apart from a hybrid pair's ML-DSA key: the operator
  creates the first with
  `keys:create --purpose=ml_dsa_token_signing --algorithm=ML-DSA-65`, the
  rotation job rotates it, and the realm JWKS publishes it with its `alg`.
  Every `SIGNING_ALGORITHM_MODE` that names an ML-DSA set enables ML-DSA-44
  too, which signs only plain tokens. A realm without the key a client or a
  resource asked for refuses the token with `server_error` before the code is
  spent, and never signs it with another key. Discovery's
  `id_token_signing_alg_values_supported` lists the ML-DSA sets the realm
  holds a key of. Introspection, revocation and the server's other checks
  verify a plain ML-DSA access token with its key, and no detached signature
  applies to it. `@qauth-labs/resource-guard` accepts one once
  `allowedAlgorithms` names its set, with `pqcVerified: true`. The default
  does not change, and a token with no classical signature is the client's
  or the resource's own choice: it holds only while ML-DSA holds.

- **Shared post-quantum test vectors for `AKP` keys and the composite profile,
  cross-checked by an independent implementation** ([#1200], ADR-018 §6 and
  §7). `test-vectors/pqc/akp-jwk.json` holds ML-DSA-44, -65 and -87 public
  keys as RFC 9964 `AKP` JWKs, with their thumbprints, the RFC's three example
  keys, and keys refused for a `priv` member, a `pub` of the wrong length or
  encoding (padded, or with unused bits set), or an unknown `alg`.
  `test-vectors/pqc/composite-jws.json`, experimental, holds composite ML-DSA
  tokens of `draft-ietf-jose-pq-composite-sigs-07` for the draft's five JOSE
  algorithms, the draft's own examples, and tokens refused at each step;
  QAuth's server signs no composite. `parallel-hybrid-jws.json` gains a case
  whose signed `pqc_kid` names another ML-DSA key of the set (42 cases). Every
  case of the three files is checked with OpenSSL through `node:crypto` and
  with Go's standard library in `tools/pqc-interop` ([#1201]). The native
  ML-DSA backend checks the ML-DSA-65 and ML-DSA-87 `AKP` keys and the
  parallel hybrid cases that rest on the ML-DSA signature, and no composite
  case: a composite's ML-DSA signature takes a context string, which it does
  not. Each file's `source` records which implementation checks which cases,
  and where it runs; each of those checks fails when the record stops naming
  it. The Go and native checks run in their own workflows, which now also run
  on every change to a file under `test-vectors/pqc/`.

- **A registered resource can ask for RS256 access tokens** ([#1177],
  ADR-001 as amended 2026-12-06). A resource server that verifies RSA
  signatures only, such as a third-party API reached through workload
  identity federation, could not take the realm's EdDSA or ES384 access
  tokens. A protected resource's registration now carries the algorithm:
  `access_token_signing_alg: "RS256"` in the `resources` section of the seed
  manifest and the realm file format, `accessTokenSigningAlg` in the admin API's
  `resourceServers.*` operations, whose preview and approval show it, and
  `protected_resources.access_token_signing_alg` (migration 0086), empty for
  the realm's own algorithm. Every grant signs a token whose audience is such
  a resource with the realm's active RS256 `token_signing` key, the one that
  signs its ID tokens, with `typ: at+jwt`, hybrid with that key's own set
  while hybrid signing is on ([#1235]). Such a token is
  issued only to a client whose `audience` lists the resource (the JWT bearer
  grant: its ID-JAG targets), and any other client is refused with
  `invalid_target`. A request whose
  audiences take different algorithms is refused with `invalid_target`, at
  `/oauth/authorize` before sign-in and at the token endpoint, and a token for
  the resource while the realm holds no active RS256 key with `server_error`,
  never signed with another key. The admin API refuses RS256 without that key
  (422). QAuth's own APIs refuse an RS256 access token, introspection
  answers `active: false` for one, and `/oauth/revoke` does not reach one.
  [Keys](https://docs.qauth.dev/operate/keys/#access-tokens-for-a-resource-that-verifies-rsa-only)
  and the
  [integration guide](https://docs.qauth.dev/integrate/oauth-flow/#access-tokens-for-a-resource-server-that-verifies-rsa-only)
  describe it.

- **A host KEK rotation is announced as a critical security event**
  ([#1137], ADR-019 Decision 7). Before `auth-server:keys:rewrap` moves any
  key, in the transaction that uses its own approval up and writes its admin
  audit rows, it now emits the new critical `key.kek_rotated` event
  (`urn:qauth:event:key.kek_rotated:v1-rc.0`) once in every realm that holds
  a stored key, naming the two KEK references (never a KEK), the
  operating-system user and the approval id, which the realm's audit row
  carries as its trace id. Every route that reads the event store sends it:
  the event API, and SSF streams as the QAuth-defined
  `urn:qauth:secevent:kek-rotated:v1-rc.0` about the realm, which the
  transmitter's `events_supported` now lists. A run whose event cannot be
  written moves no key, writes no audit row and exits `1`. The emergency key
  retirement and the KEK rotation record through one host path, which
  refuses an announcement that is not a critical security event by the
  host's operator. A rotation that an admin API route starts, once one
  exists, will be recorded as that operation's admin event instead.
  [Keys](https://docs.qauth.dev/operate/keys/#rotating-the-kek-auth-serverkeysrewrap)
  describes it.

- **A sandbox realm's configuration promotes to its live realm** ([#555],
  ADR-019 Decision 11, ADR-020 §4). The import routes of the admin API,
  `POST /admin/v1-rc.0/realms/{realmId}/imports` and `/imports/apply`, take
  `source: { "type": "sandbox", "realmId", "select" }` in place of a file:
  the paired sandbox's realm file, as `realms.export` answers it, is planned
  against the live realm and applied as any import, each change authorized
  as its single operation and a security change approved against the plan's
  digest. Only the live realm's own sandbox is a source (422 otherwise), and
  the caller needs `realms.export` on it (403). Each import section now
  declares the values that describe the environment, and the planner takes
  them as `withheld`: unless `select` names it, a promotion leaves each as
  the live realm holds it, never deleting one even with `prune`, and lists
  it in the plan's new `withheld` member with its reason. They are the
  environment ceiling, every mail setting, the CIMD trust list, the CI
  workload issuers, a client's `environment` and back-channel logout URI, a
  client created or deleted whole that is bound to its environment, and
  each `http` or loopback redirect URI. A change that promotes a selected
  one is marked `selected`. No secret is read from the sandbox, so none is
  copied; `secretsToSet` names the live realm's own. The plan's new `source`
  member names where it came from (`file` for a file), and the audit row
  records the source, both realms, the selected paths and how many values
  were withheld. Only an operator-realm admin promotes: a realm-local admin
  acts on its own realm alone.
  [Sandbox realm](https://docs.qauth.dev/operate/sandbox-realm/#promotion)
  describes it.

- **The `qauth` operator command line, with realm file commands** ([#532],
  ADR-018 §5, ADR-019 Decision 7, ADR-020 fork G). The new private app
  `apps/cli` builds one file, `dist/apps/cli/qauth.js` (`pnpm nx build cli`),
  with no dependency beside it. It is a client of the admin API: it gets an
  admin token as a service account, with a client assertion signed by the
  service account's key file (`private_key_jwt`) or by exchanging a CI
  workload token (`QAUTH_WORKLOAD_TOKEN`, exchanged once), bound to a DPoP
  key it makes for each run, and sends every call with a fresh proof.
  `qauth realm export` writes a realm's realm file; `qauth realm diff`
  prints the dry run's plan, each change marked tightening, loosening or
  neutral, or with `--json` the plan as the API answers it, and with
  `--exit-code` exits 4 when the plan is not empty; `qauth realm import`
  runs the dry run, prints the plan and applies it by its digest. A plan
  with a security change files its approval, prints the approval page's URL
  and exits 3; `--approval <id>` applies once it is approved, and `--wait`
  reads the approval until it is approved, declined or expired. The secret
  of a client the import creates is printed once, to standard output, in a
  labeled block, and written to no file; when standard output is not a
  terminal, such as a CI log, a plan that creates such a client is refused
  before anything is applied, unless `--print-secrets` is given. Exit codes: 0 success, 1 error,
  2 usage, 3 approval needed, 4 changes pending. The admin and issuer URLs
  must be `https`, or `http` to this machine
  ([Realm files from the command line](https://docs.qauth.dev/operate/realm-file/)).
- **A standard for checking tokens at resource servers** ([#1226],
  ADR-014 §6). A resource server verifies a QAuth access token locally on
  reads, so a revoked token works there until it expires, and introspects on
  writes and
  actions that cannot be undone, with the answer cached at most 60 seconds
  and never past the token's `exp`. A failed introspection refuses the write.
  The new page says what each window is today, how the SSF signals shorten
  it, what QAuth records about introspection, and that an operator who needs
  `audit_logs` history older than the event retention exports the table
  before 1.0 drops it ([#1224])
  ([Token checks at resource servers](https://docs.qauth.dev/operate/token-checks/)).
  ADR-014 §6 notes what a resource server's cache adds to the revocation
  window.

- **A hybrid token's ML-DSA-65 signature by reference, with no credentials**
  ([#1232], ADR-022 §2; only with `HYBRID_SIGNING_ENABLED`, which is off by
  default). `GET /pqc/signature?digest=<d>` on each realm's issuer, where
  `<d>` is the base64url SHA-256 of the token's JWS Signing Input (43
  characters, unpadded), answers `pqc_signature` and `pqc_alg` with
  `Cache-Control: public, max-age=<seconds until the token expires>,
  immutable`. A resource server behind an MCP client, which receives the
  bearer token and nothing else, checks the post-quantum half without
  introspection credentials. A digest the realm keeps nothing for, another
  realm's token's or an expired token's included, answers `404`; a missing
  or malformed one `400`; a signature store that cannot be read `503`. It is
  not a status endpoint: a revoked token's signature stays available until
  the token expires. It is served under the server's per-address rate limit
  and answers with hybrid signing off too, so a token signed while it was on
  keeps its signature. The authorization server metadata, the OpenID Connect
  discovery document and the SSF configuration name it
  `pqc_signature_endpoint` while hybrid signing is on.
  [API reference](https://docs.qauth.dev/integrate/api-reference/#get-pqcsignature)
  describes it.

- **A hybrid access token's ML-DSA signature beside it in the token
  response** ([#1233], ADR-022 §3; only with `HYBRID_SIGNING_ENABLED`,
  which is off by default). Every response that hands out a hybrid access
  token carries its detached signature as `access_token_pqc_signature`,
  base64url without padding: the token endpoint for every grant, token
  exchange (RFC 8693) and `jwt-bearer` included, and `POST /auth/login`. It
  is the signature the reference endpoint serves for the token. A classical
  token's response has no such member, the `access_token` itself is
  unchanged, and a client that does not know the member ignores it (RFC 6749
  §5.1). A client may pass the signature to a resource server in the
  `PQC-Signature` request header, a Structured Field Byte Sequence (RFC
  9651), so the resource server need not fetch it; it should send the header
  only to resource servers that accept the larger header section, about
  4.4 KB more per request for ML-DSA-65 and 6.2 KB for ML-DSA-87. The server
  never sets the signature in a cookie or a URL. A token response grows by
  about 4.4 KB, or 6.2 KB with an ML-DSA-87 partner. The ID token's
  signatures and an ID-JAG's come with [#1235];
  `@qauth-labs/resource-guard` reads the header with [#1234].
  [PQC verifier guide](https://docs.qauth.dev/operate/pqc-verifier-guide/#the-pqc-signature-request-header)
  describes it.

- **`@qauth-labs/resource-guard` checks the post-quantum half without
  introspection credentials** ([#1234], ADR-022 §4). In `jwt` mode, for a
  token whose signed header asserts a post-quantum signature, the guard takes
  the detached signature from the first of: the request's `PQC-Signature`
  header, a Structured Field Byte Sequence (RFC 9651) that signs the access
  token in `Authorization`; the signature it keeps for the token, now keyed by
  the SHA-256 digest of the JWS Signing Input; introspection, when
  `introspectionClient` is set; and the issuer's reference endpoint,
  `pqc_signature_endpoint` from its RFC 8414 metadata, else
  `<issuer>/pqc/signature`. A header that does not parse or does not verify
  refuses the request (`invalid_token`) with no fallback to another source;
  it is not read in `introspection` mode, for a token that asserts no
  post-quantum signature, or without an access token. The Fastify plugin
  reads the header, and `ResourceGuard.authenticate` takes it as a third
  argument, `{ pqcSignature }`. Each source is asked once per token: what it
  answers is kept until the token expires and verified on every request, so a
  token whose signature no source had, or whose signature does not verify, is
  refused until then without asking again, and concurrent requests share one
  call. A `404` from the endpoint refuses the token as missing its signature,
  and is not kept when it came from `<issuer>/pqc/signature` while the
  metadata could not be read; an endpoint that cannot be reached, any other
  status, a body without a signature or a 5-second timeout throws an
  `IntrospectionError`, as an introspection outage does. `IntrospectionError`
  now carries `statusCode` 503, the status ADR-022 §4 gives an outage of the
  authorization server, so a Fastify host answers an introspection or
  signature-endpoint outage with `503` where it answered `500`. So `pqc: 'accept'` and `'required'` start without
  `introspectionClient`, and a guard with `pqc` unset and no credentials
  verifies a hybrid issuer's tokens instead of refusing them; the "no
  signature source" refusal and its log line are gone. The guard's
  security-event receiver requires the post-quantum half of a SET once the
  transmitter's JWKS publishes an ML-DSA key, whatever `pqc` says of tokens,
  and fetches its signature by reference: a SET whose signature is missing or
  does not verify is refused with `invalid_key`, and an endpoint outage
  answers `503`. The refusal reason for a signature reported under another
  algorithm is now `post-quantum algorithm reported with the signature does
  not match the token`. The guard runs the `pqc/parallel-hybrid-jws` vectors
  by reference too.
  [The guard's README](https://github.com/qauth-labs/qauth/blob/main/libs/sdk/resource-guard/README.md#hybrid-post-quantum-tokens)
  and the
  [PQC verifier guide](https://docs.qauth.dev/operate/pqc-verifier-guide/#5-verifying-with-resource-guard)
  describe it.

- **Every token the server signs is hybrid** ([#1235], ADR-022 §5; only
  with `HYBRID_SIGNING_ENABLED`, on by default). ID tokens, RS256 ones
  included, back-channel logout tokens, ID-JAG assertions and Security Event
  Tokens, the verification event's included, and the RS256 access tokens
  of a resource that registered RS256 ([#1177]), carry `pqc_ver`, `pqc_alg` and
  `pqc_kid` (and `pqc_hbs_alg` and `pqc_hbs_kid` for a set with an SLH-DSA
  key) beside the access tokens. Each token's detached signatures are kept
  under the digest of its signing input until its `exp`, a SET's for 24
  hours from each delivery attempt, and the reference endpoint serves them.
  The token response carries `id_token_pqc_signature` and
  `id_token_pqc_hbs_signature` beside `id_token`, about 29 KB with the
  default set; the back-channel logout request
  `logout_token_pqc_signature` and `logout_token_pqc_hbs_signature` beside
  `logout_token`; the token exchange that mints an ID-JAG
  `access_token_pqc_signature`. Every ID token carries a random `jti`. A
  token signed by a key outside any set, and a client's plain ML-DSA ID
  token ([#1241]), stay as they were. The SSF configuration names the SETs'
  versions in `pqc_ver_values_supported`: `v1-rc.0`, and `v1-rc.1` once the
  SSF JWKS publishes an SLH-DSA key. The size bench measures the realm JWKS
  with an EdDSA and an RS256 pair (6256 bytes, 12502 through a rotation's
  retention), the SSF JWKS (2901) and the store per sign-in (9150, with
  ML-DSA-65 partners).
  [PQC verifier guide](https://docs.qauth.dev/operate/pqc-verifier-guide/#the-other-tokens-id-tokens-logout-tokens-id-jag-assertions-and-sets)
  describes where each token's signatures travel.

- **Discovery names the version of the hybrid carrier** ([#1199], ADR-018
  §3, ADR-005; only with `HYBRID_SIGNING_ENABLED`, which is off by default).
  The authorization server metadata and the OpenID Connect discovery
  document carry `pqc_ver_values_supported`, the `pqc_ver` values of the
  server's hybrid tokens: `["urn:qauth:jws:parallel-hybrid:v1-rc.0"]`. A
  verifier learns from it which version of the carrier the issuer speaks
  before it sees a token. It does not say that every token is hybrid, and a
  verifier's requirement of the post-quantum signature stays its own
  configuration. The SSF configuration does not carry it: the realm's
  Security Event Tokens are classical. Like the carrier's other names, it is
  QAuth's own until IANA registers it. The shared vectors gain
  `unassigned-pqc-ver-pqc-required`, an unknown version at a verifier that
  requires the post-quantum signature, which is refused. Its unknown version,
  `urn:qauth:jws:parallel-hybrid:unassigned`, is never assigned; the case
  `unknown-pqc-ver` is retired and `unassigned-pqc-ver` replaces it, since
  its `v1-rc.1` is the version ADR-022 gives the carrier with the hash-based
  signature ([#1247]). No carrier member
  is renamed: the binding `pqc_ver` header member, the breaking part,
  shipped in 0.2.10 ([#740]).
  [PQC verifier guide](https://docs.qauth.dev/operate/pqc-verifier-guide/)
  describes it.

- **A realm may pair its token key with ML-DSA-87** ([#1198], ADR-005).
  ML-DSA-87 (FIPS 204, category 5) joins ML-DSA-65 as the post-quantum half
  of a hybrid `token_signing` pair. `pnpm nx run auth-server:keys:create
  --purpose=token_signing --status=next --companion=ML-DSA-87` creates such a
  pair as the realm's next pair; the rotation switches the whole pair and
  keeps its partner from then on, so a partner never changes in place. `SIGNING_ALGORITHM_MODE=ed25519+ml-dsa-65`
  enables both sets, and ML-DSA-65 stays the partner of every pair that names
  none. The signed `pqc_alg` names the set: the server's own check,
  `verifyHybrid`, the JWKS export and `@qauth-labs/resource-guard` verify
  either, refuse a key of another set than the one it names, and refuse a
  set they do not know rather than read the token as classical. Both ML-DSA
  backends sign and verify it and verify each other's signatures. The JWKS
  publishes the key as `AKP` with `alg: "ML-DSA-87"`. Its signature is 6170
  base64url characters against 4412, so the introspection answers, the
  reference endpoint's answer and each signature store entry grow by 1758
  bytes, and the JWKS by 853 bytes per pair; ADR-005 has the measured table
  and the new budgets. The parallel hybrid vectors gain ML-DSA-87 cases, and
  `unsupported-pqc-alg-ml-dsa-44` replaces `unsupported-pqc-alg`, whose
  unknown set was ML-DSA-87. The federation keys take no ML-DSA key until
  OpenID Federation names one.

- **A realm may sign with ES384, on a P-384 key** ([#1245], ADR-005,
  ADR-022 §5). ECDSA over P-384 with SHA-384 joins Ed25519 as the classical
  algorithm of `token_signing` and `event_signing` keys, alone or as the
  classical half of a hybrid pair with ML-DSA-65 or ML-DSA-87.
  `SIGNING_ALGORITHM_MODE` takes `ecdsa-p384`, `ecdsa-p384+ml-dsa-65` and
  `ecdsa-p384+ml-dsa-87`, which give a realm's first keys P-384, and every
  mode enables both classical algorithms, so a realm keeps signing with the
  keys it has; the default stays `ed25519`, and no existing realm's keys
  move (#1195 moves them). A realm signs with one classical algorithm: the
  key factory refuses an active or next ES384 key beside an active or next
  EdDSA one of the same purpose, and the other way round
  (`CLASSICAL_ALGORITHM_CONFLICT`). `keys:create --algorithm=ES384` creates
  one, and `JWT_PRIVATE_KEY` may hold a P-384 key, which then replaces the
  realm's active Ed25519 token key as any changed key there does. The JWKS
  publishes the key as `kty: "EC"`, `crv: "P-384"`, `alg: "ES384"`; the
  token, ID token, logout token and ID-JAG of such a realm carry
  `alg: "ES384"`, and its hybrid tokens keep the same carrier
  (`urn:qauth:jws:parallel-hybrid:v1-rc.0`). The server's own check, the JWT
  plugin, the `id_token_hint` check, `verifyHybrid` and
  `@qauth-labs/resource-guard` accept ES384 before any realm signs with it,
  and an ES384 header never verifies with an Ed25519 key or the other way
  round. A token is 42 bytes longer and the JWKS 89 bytes per pair; ADR-005
  has the measured table. The parallel hybrid vectors gain ES384 cases from
  a throwaway P-384 key, and keep their id and format. A client may register
  `id_token_signed_response_alg=ES384` ([#1241]). With wallet federation on, a default realm that signs
  with P-384 boots only with the OID4VP verifier certificate chain, as the
  `oid4vp-1.0-base` profile's boot check counts an Ed25519 token key and not
  a P-384 one.
- **A reference distributed deployment, and its end-to-end test** ([#543],
  ADR-019 Decisions 8 and 9). `deploy/reference/distributed/` runs the
  service roles apart with Docker Compose: one signer, two web and two api
  nodes, the migration runner, Postgres, Redis, the reference proxy and a
  stub ceremony app. Each role has its own database user and certificate;
  only the signer holds the KEK. Its scripts make a test CA with a
  certificate per role, the database users, and the KEK and passwords. The
  new `distributed-e2e` project starts it and checks it from outside: a
  sign-in at one web node and the session at the other, the code exchanged
  at api and the tokens verified against every node's JWKS, byte-identical
  discovery and JWKS, the database grants, the signer's grants to each role,
  the boot refusals, a signer outage and its recovery, `/metrics` and an
  unknown host at the proxy, and a key rotation that keeps old tokens and
  sessions valid. Its `test-integration` target runs in CI's integration
  job when what it covers changes. For that test, `KEY_ROTATION_TEST_DAY_SECONDS`
  shortens the day of the three rotation windows to seconds; it is refused
  unless `NODE_ENV` is `test`.
- **A hash-based second signature in the hybrid JWS, `v1-rc.1`, in
  `@qauth-labs/core-crypto`** ([#1247], ADR-022, the 2026-12-05 amendment).
  The library signs and verifies SLH-DSA-SHA2-128f (FIPS 205) over
  `node:crypto`: pure SLH-DSA with the empty context, never HashSLH-DSA,
  resolved through the `getSignatureBackend` allowlist. `@noble/post-quantum`
  only verifies it, in tests, and the native backend stays ML-DSA only. A
  public key is an `AKP` JWK with `alg: "SLH-DSA-SHA2-128f"` and a 32-byte
  `pub` (`exportPublicSlhDsaJwk`, `importPublicSlhDsaJwk`). `signHybrid`
  takes an optional SLH-DSA key and its key id, signs with it
  asynchronously, and returns `pqcHbsSignature` and `pqcHbsAlg`; such a
  token carries the signed `pqc_hbs_alg` and `pqc_hbs_kid` and `pqc_ver`
  `urn:qauth:jws:parallel-hybrid:v1-rc.1`, and every other token keeps
  `v1-rc.0`. `verifyHybrid` accepts both versions, refuses a `v1-rc.0`
  header with a hash-based member, checks the hash-based signature after the
  ML-DSA one, and with its new `requirePqcHbs` option refuses a token whose
  header carries no `pqc_hbs_alg`; its new `pqcVersions` option names the
  versions a verifier accepts. No `SIGNING_ALGORITHM_MODE` enables SLH-DSA,
  so the server signs and publishes nothing new, and its own check, which
  passes `pqcVersions`, still accepts `v1-rc.0` alone; #1248 gives its key
  sets an SLH-DSA key. The parallel hybrid vectors gain 30
  `v1-rc.1` cases and name the format `qauth-vectors/1-rc.1`, which has the
  members of `1-rc.0` and its own JSON Schema; OpenSSL through `node:crypto`,
  `verifyHybrid` with `@noble/post-quantum`, and the Go verifier with
  CIRCL's `sign/slhdsa` v1.6.5 check every case.
- **Hybrid key sets with an SLH-DSA-SHA2-128f key, a signing pool, and the
  hash-based signature in every answer that carries the ML-DSA one**
  ([#1248], ADR-022, the 2026-12-05 amendment). `SIGNING_ALGORITHM_MODE`
  takes `ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f` and
  `ecdsa-p384+ml-dsa-65+slh-dsa-sha2-128f`; neither is a default. Under such a
  mode a new hybrid set has three keys under one `pair_id`, sealed under the
  KEK, published, activated, rotated and retired together; no key joins a set
  that exists, and the key boot step refuses an active set without its SLH-DSA
  key (`HYBRID_PAIR_INCOMPLETE`). The JWKS publishes the key as `AKP` with
  `alg` `SLH-DSA-SHA2-128f`. A token of such a set carries `pqc_ver`
  `v1-rc.1`, `pqc_hbs_alg` and `pqc_hbs_kid`, and its SLH-DSA signature is
  made on a pool of worker threads of the `signer` role, sized by the new
  `PQC_HBS_SIGNING_THREADS` (default the available parallelism minus one, at
  least 1). Each realm queues at most 32 signatures per thread, served in
  turn, and a signature waits at most 1 s for a thread; with its queue full,
  or past that wait, a token request is answered `503` with `Retry-After` and
  no token, and the signer logs
  `pqc_hbs_signing_queue_full`. Shutdown drains the pool. The signature store
  keeps the hash-based signature in the same entry, base64url, about 29 KB with
  an ML-DSA-87 partner; entries written before keep reading. Introspection and
  `GET /pqc/signature` answer `pqc_hbs_signature` and `pqc_hbs_alg` beside
  `pqc_signature` and `pqc_alg`; no request header and no token response member
  carries it. The server's own check finds the token's key set from its `kid`
  and refuses a token of a set with an SLH-DSA key whose hash-based signature
  is missing or does not verify. Discovery lists `v1-rc.1` in
  `pqc_ver_values_supported` while a realm publishes an SLH-DSA key. Migration
  0090 copies each published key's `pair_id` into `realm_public_keys`, filled
  by a trigger, so every role can find a token's set. The authorization code
  grant signs the access token and the ID token at once, and the code and
  refresh token grants now sign before their transaction opens rather than
  inside it, so a token waiting on the pool holds no database connection or
  row lock. A token that cannot be signed still leaves the code or the
  refresh token usable and records no `token.issued`; a request that loses a
  concurrent redemption or rotation discards the token it signed. With no new
  setting, nothing else changes.
- **`@qauth-labs/resource-guard` requires and verifies the hash-based
  signature** ([#1249], ADR-022, the 2026-12-05 amendment). The guard accepts
  the carrier's `v1-rc.1` beside `v1-rc.0`, refuses a `v1-rc.0` header with a
  `pqc_hbs_*` member, and checks a header that names a hash-based signature
  in the order of the shared vectors: both members, `pqc_hbs_alg`
  `SLH-DSA-SHA2-128f`, a signature of 17,088 bytes, the algorithm a source
  reports with it, exactly one `AKP` key with that `alg` for `pqc_hbs_kid`,
  and the signature over the JWS Signing Input. With `pqc` unset or
  `'required'`, it requires the hash-based signature once the issuer's JWKS
  publishes an SLH-DSA key, and refuses a token whose header names none, a
  `v1-rc.0` token included; `'accept'` does not require it. The SET receiver
  follows the same rule with the transmitter's JWKS. The signature comes from
  introspection when the guard has credentials and its answer carries it,
  else from the reference endpoint, about 29 KB once per token;
  `PQC-Signature` still carries the ML-DSA signature alone. It is verified
  with `node:crypto` where the runtime has SLH-DSA, and with
  `@noble/post-quantum` otherwise (Node.js 22). The guard now keeps the
  outcome of checking a token's signatures until `exp`, with the `kid`,
  `alg` and public-key digest each verified with, instead of the signatures,
  and checks those keys against the deny-list and the JWKS on every request,
  so a key retired or replaced refuses the token at once; a refusal for want
  of a key asks again once the JWKS publishes it. `introspection` mode now
  checks the signatures once per token too. `claims.pqcVerified` is `true`
  when every post-quantum signature the header asserts verified. The guard
  runs every case of the `pqc/parallel-hybrid-jws` vectors again, the
  hash-based signature with both implementations. Update the guard before a
  realm switches to a key set with an SLH-DSA key ([#1195]): an earlier
  guard refuses every `v1-rc.1` token.
- **`private_key_jwt` at `/oauth/revoke` and `/oauth/introspect`** ([#626],
  ADR-017 Decision 14, ADR-011 §7). A client registered for `private_key_jwt`
  now revokes and introspects its tokens with a client assertion, by the
  token endpoint's rules: `aud` is the issuer as its only value, the `jti` is
  spent once across the token, revocation and introspection endpoints, a
  request carries one authentication method, and a client uses only the
  method it registered. A refusal is the bare `invalid_client`; its reason
  goes to the server log. Introspection takes only a client stored by
  registration or by the operator: a client identified by its metadata
  document (CIMD) is refused there, and its document is not fetched. The
  introspection budgets ([#750]) are checked before the assertion's
  signature, as before a secret's hash. Discovery adds
  `private_key_jwt` to `revocation_endpoint_auth_methods_supported` and
  `introspection_endpoint_auth_methods_supported`, and publishes
  `revocation_endpoint_auth_signing_alg_values_supported` and
  `introspection_endpoint_auth_signing_alg_values_supported` with the token
  endpoint's algorithms. Secret-based clients authenticate as before, but a
  request that adds `client_assertion` or `client_assertion_type` to a secret
  is now refused with `invalid_client` instead of having them ignored.

### Changed

- **`graphs:check` fails an unreachable state and a dead end** ([#560],
  ADR-021). `@delurio/cli` moves from 0.5.3 to 0.11.0, which fails, under
  `--strict`, a state no situation reaches (`state-unreachable`), a state that
  is not final and has no way out (`state-no-way-out`), a `source:` anchor whose
  file or line is gone (`source-unresolved`), an invoked action or failure code
  the domain does not have, and a graph that uses YAML anchors. The flow graphs
  move with it: a response two exits share is written out on each, a store error
  of a domain action is the transport code `5xx`, `AuthorizationCode.mint` names
  its refusals `session_ended` and `consent_withdrawn`, a user deleted between
  the sign-in's read and its `lastLoginAt` write ends in the 404 the code
  answers (`not_found.account_gone`) rather than the 500 exit, the anchors the
  change touches point at their code again and eight states that named none now
  do, and five exits and six transitions that no situation reached are reached
  now that the approval page, the passkey binding, the plugin disable and the
  password reset may find changed what the code reads again. The check also
  hashes `apps/auth-server/` and `libs/`, whose files the anchors name. The
  other three structural rules (a transition never taken, an effect without a
  failure path, two exits with one response) wait on delurio and stay review
  items; every flow meets them.
- **A first-party client gets a refresh token for a code its administrative
  consent let through** ([#958], ADR-017 Decision 9, amended 2026-12-09).
  **Breaking** for an operator's first-party client whose users remembered a
  consent for it. Until now `/oauth/token` asked such a code for a stored consent, which the
  waiver never writes, so an operator's `web_redirect` or `native_backend`
  client got the access token alone. The code now records what authorized it
  (`authorization_codes.consent_basis`, `user` or `administrative`), and an
  administrative code starts a refresh family, for a client whose
  `grant_types` list `refresh_token`, only while the client's first-party
  profile still resolves, none of its scopes is dangerous or a reserved
  `qauth:admin:*` scope, and the browser session behind the code is live. A stored consent never stands in for it:
  a user who remembered a consent for such a client used to get a family
  bound by that consent alone, and now gets the session-bound family below,
  or none when the profile or the session has gone by the exchange.
  The family records the same basis (`refresh_tokens.consent_basis`) through
  every rotation, ends no later than that session even in a realm without
  `sso_max_lifespan`, and its next refresh fails with `invalid_grant` and
  revokes it once the session has ended or the profile no longer resolves
  (`token.request_failed` reasons `refresh_family_session_ended` and
  `administrative_consent_lapsed`). `/consents` lists no row for it: the
  person ends it by ending the session, which the account pages' session
  list does at once ([A first-party client](https://docs.qauth.dev/integrate/hosted-ui/#a-first-party-client)).
  Migration 0095 adds the two columns and an index of
  `session_refresh_families` by family: existing codes and families read
  `user` and keep their behaviour. A previous release, during a rolling
  upgrade or after a rollback that leaves the migration in place, still
  starts and rotates a user family (a trigger fills the column). Two of its
  writes fail with a server error instead, since it would check none of an
  administrative family's bounds: starting a family from a code the waiver
  let through, which leaves the code for a current release to redeem, and
  refreshing an administrative family, after which the client signs the
  user in again.

- **An expired `id_token_hint` no longer skips the logout confirmation while
  hybrid signing is on** ([#1235], ADR-022 §5). **Breaking.** At the
  end-session endpoint, a hint ends the session at once only when its
  post-quantum signatures verify against the ones the server kept for it. A
  hint that passes the classical check alone, because it expired, was signed
  before hybrid signing was on or is forged, only names its client, as
  `client_id` does: the return URI must be one that client registered, the
  person confirms the logout, and the hint selects no session. With hybrid
  signing off nothing changes.

- **The RS256 token key and the event keys lead key sets of their own**
  ([#1235], ADR-022 §5). **Breaking** with hybrid signing on. Each is
  created with an ML-DSA key, and an SLH-DSA key where the mode names one,
  and the set is published ahead and rotated together; no ML-DSA key is
  shared or added to a key that exists. A realm whose RS256 or event key has
  no set gets a new one once, published ahead for `KEY_PREPUBLISH_DAYS` and
  switched to by the scheduled rotation, and the event key moves from EdDSA
  to the mode's classical algorithm, P-384, with it. An RS256 key that
  `JWT_RS256_PRIVATE_KEY` holds stays classical, with a warning at every
  boot. The realm JWKS marks the RS256 key's set in `pqc_algs`, and the SSF
  JWKS the event keys'; the realm JWKS never publishes a SET key. Migration
  0091 counts a set's ML-DSA and SLH-DSA keys per set, not per realm
  ([Upgrades](https://docs.qauth.dev/operate/upgrades/#every-token-is-hybrid-rs256-and-event-keys-included)).

- **QAuth requires the post-quantum half of the tokens it consumes**
  ([#1235], ADR-022 §4). Once the issuer's JWKS publishes an ML-DSA key, an
  ID-JAG from a trusted issuer (ADR-011) and an upstream provider's ID token
  ([#601]) are accepted only with valid post-quantum signatures: those the
  `pqc_algs` of the verifying key names or, for a key without the member,
  every post-quantum algorithm the JWKS publishes. The signatures come from
  `id_token_pqc_signature` in an upstream token response, else from the
  issuer's `pqc_signature_endpoint`, else `<issuer>/pqc/signature`. An
  ID-JAG is refused (`invalid_grant`, recorded as `pqc_signature_missing`,
  `pqc_signature_invalid` or `pqc_signature_unavailable`) before its `jti`
  is spent. A published key carrying `priv` refuses the issuer's JWKS.

- **Hybrid signing is on by default** ([#1195], ADR-018 §3 as amended by
  [#1191], ADR-005 and ADR-022, the 2026-12-05 amendments). **Breaking.**
  `HYBRID_SIGNING_ENABLED` defaults to `true`, and `SIGNING_ALGORITHM_MODE`,
  unset, follows it: `ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f` with hybrid
  signing on, `ecdsa-p384` with it off. A realm's new token key set is a P-384
  key, an ML-DSA-87 key and an SLH-DSA-SHA2-128f key under one `pair_id`, and
  its access tokens are ES384 JWSs with `pqc_ver`
  `urn:qauth:jws:parallel-hybrid:v1-rc.1` and two detached post-quantum
  signatures. The node list's configuration digest ([#499]) covers both
  settings as before, so a node whose values differ is refused.
  - **The modes.** A hybrid mode without `+slh-dsa-sha2-128f` is accepted
    with a boot warning that points to ADR-022. `ed25519` and
    `ed25519+ml-dsa-65`, the values of before, are accepted with a boot
    warning that points to ADR-005, and read as `ecdsa-p384` and the default
    hybrid mode: QAuth keeps no realm on Ed25519. Hybrid signing on with a
    mode that names no ML-DSA set stops the boot, and so does
    `SIGNING_ALGORITHM_MODE=ed25519` with `HYBRID_SIGNING_ENABLED` unset: set
    `HYBRID_SIGNING_ENABLED=false` to keep signing classical tokens.
  - **Each realm moves once.** A realm whose token key is not the mode's
    set, an Ed25519 key alone or an Ed25519 + ML-DSA-65 pair, gets a new set
    from the key boot step (the default realm) and the hourly key rotation
    (every realm). The set is published at once as `next` and signs
    `KEY_PREPUBLISH_DAYS` (7 days) later; the old keys then retire like
    rotated keys, and the tokens they signed keep verifying. An old key
    outside any set stays published only as long as the tokens it signed
    live (a day), not for the retention: its tokens carry no post-quantum
    signature, and whoever holds the key could mint them as long as it is
    published. The boot logs a warning that names the
    new keys and the time they sign from. No new key is ever paired with a
    key that exists. Until the switch, a realm whose key has no set signs
    classical access tokens with it, and the server's own check accepts
    them: the signer refuses a hybrid signature with the new reason
    `NO_HYBRID_SET`, and the token endpoint issues a classical token. With
    hybrid signing off, a realm on Ed25519 moves to a P-384 key alone.
    Retiring the old key in an emergency (`keys.retire`, [#551]) ends the
    wait: the new set signs from that moment.
  - **A key a variable holds is never moved.** With hybrid signing on, a
    `JWT_PRIVATE_KEY` that holds the realm's lone Ed25519 or P-384 key stops
    the boot, and the message says what to do: remove the variable, whose
    key the key store holds since 0.2 ([#485]), and the realm moves to a set
    it generates; or set `HYBRID_SIGNING_ENABLED=false`. A deployment whose
    key only the variable holds, an upgrade from 0.1, is told to boot once
    with `HYBRID_SIGNING_ENABLED=false`, which imports it, before it removes
    the variable. A pair imported
    through `JWT_PRIVATE_KEY` and `JWT_MLDSA_PRIVATE_KEY` is kept, with a
    warning at every boot.
  - **The JWKS names each classical token key's set.** Every EdDSA and ES384
    key of the realm JWKS carries `pqc_algs`, the post-quantum algorithms of
    its set: `["ML-DSA-87", "SLH-DSA-SHA2-128f"]` for a new set, `[]` for a
    key outside any set. `@qauth-labs/resource-guard` with `pqc` unset reads
    it from the key that verified the token: it requires the ML-DSA
    signature when the member names an ML-DSA set, the hash-based one when it
    names SLH-DSA, and neither for `[]`, so the classical tokens of the
    pre-publication window pass. Without the member it keeps the whole-JWKS
    rule. `pqc: 'required'` is unchanged and refuses those tokens.
  - **Upgrade** ([upgrade note](https://docs.qauth.dev/operate/upgrades/#hybrid-signing-is-on-by-default)):
    1. Update every `@qauth-labs/resource-guard`, and every verifier of your
       own, to a release that verifies ES384 ([#1245]), ML-DSA-87 ([#1198])
       and SLH-DSA-SHA2-128f ([#1249]) before you upgrade the server: the new
       keys are published at the first boot. A guard of an earlier release
       finds an ML-DSA key in the JWKS and requires a post-quantum signature
       that the window's classical tokens do not have. A host that sets
       `allowedAlgorithms` adds `ES384`. A guard set to `pqc: 'required'`
       (the target of [#741]) refuses the window's classical tokens: leave
       `pqc` unset until the realm has switched. Test each classical-only
       verifier against a JWKS with `AKP` keys: some JOSE libraries refuse a
       whole JWKS that holds a key type they do not know.
    2. Remove `JWT_PRIVATE_KEY` and `JWT_MLDSA_PRIVATE_KEY` once the key
       store holds their keys, or set `HYBRID_SIGNING_ENABLED=false`.
    3. Every process that signs now signs ML-DSA and refuses to start
       without the native binding ([#1197]), which the published image
       ships. A build from source, or a platform the binding is not built
       for, sets `ML_DSA_BACKEND=typescript` or turns hybrid signing off.
    4. Size Redis for the signature store: about 29 KB per live access token
       with an SLH-DSA key, 278 MiB for 10 000 live tokens, against about
       4.5 KB with a pair ([#1194], [#1248]).
    5. Each verifier gets the post-quantum signatures without credentials
       (ADR-022, [#1192]): the ML-DSA one from the token response's
       `access_token_pqc_signature`, which a client passes in the
       `PQC-Signature` request header, and both from introspection or the
       reference endpoint `GET /pqc/signature`, which the guard fetches by
       itself ([#1234]). The
       [PQC verifier guide](https://docs.qauth.dev/operate/pqc-verifier-guide/)
       says how.

    To keep classical tokens, set `HYBRID_SIGNING_ENABLED=false`; a realm's
    Ed25519 key then moves to a P-384 key alone. A realm that already holds a
    hybrid set keeps it, and its JWKS keeps naming the set: set `pqc` to
    `'accept'` on each guard first, as the runbook's "Turning it off" says. A client that registers
    `id_token_signed_response_alg=EdDSA` while its realm waits for the switch
    gets `server_error` at the token endpoint once the realm has switched:
    register `ES384`. A realm without an active RS256 key signs its ID tokens
    with its classical key, ES384 once it has switched.

- **CIMD clients are read by draft `-03` of the Client ID Metadata Document
  specification** ([#1178]). The citation stays at `-00`, which MCP
  2026-07-28 still names; what changes for a client:
  - A document's client authentication comes from
    `token_endpoint_auth_methods_supported`, else `token_endpoint_auth_method`,
    else `none`. QAuth picks `private_key_jwt` when the document offers it,
    and then the document must publish `jwks` or `jwks_uri`. A document that
    declares `private_key_jwt` without keys, or only methods QAuth does not
    support (such as `client_secret_basic`), is now refused with
    `invalid_client` at the authorization and token endpoints; before, it
    became a public client. A document whose `token_endpoint_auth_method` is
    not one of its `token_endpoint_auth_methods_supported` is refused too. A
    client already stored is re-read on its next request: a public client
    whose document offers `private_key_jwt` with keys becomes a
    `private_key_jwt` client, and its requests without an assertion, a public
    refresh included, get `invalid_client`.
  - `/oauth/authorize` answers a refused document `invalid_client` (HTTP
    `400`) instead of `invalid_request`; the consent step still answers a
    `400` problem document whose `code` is `invalid_request`. Both answer a
    document that cannot be fetched now `503` with `Retry-After`. Neither
    redirects to the client. An unknown `client_id` is still
    `invalid_request`.
  - A fetch that fails for a reason that may pass (a timeout, a network
    error, a `429`, a `5xx`) no longer refuses the client: the last valid copy
    of its document is served, for up to `CIMD_CACHE_MAX_TTL` past its own
    cache lifetime, and without one the token endpoint answers `503` instead
    of `invalid_client`.
  - A `client_id` that is not already in the form QAuth fetches (an
    upper-case host, the default port `:443`, a dot segment, an empty
    userinfo, a trailing `#`) is no longer a CIMD client: QAuth does not
    normalise it. The seed manifest's `cimd_clients` refuses one the same way.
  - A client assertion whose `typ` names another kind of JWT (`at+jwt`, a
    DPoP proof, a logout token) is refused, for every client. `JWT`,
    `client-authentication+jwt` (RFC 10070) and no `typ` are accepted.

- **"Remember this decision" now decides an AI agent's refresh token**
  ([#916], migration 0089). An agent client sees the consent screen on every
  request (ADR-015 Decision 11), so a consent stored on an earlier visit gave
  it a refresh token even when the box was left unticked. Each authorization
  code now records whether its approval was remembered
  (`authorization_codes.remembered`) and whether the client was an agent
  when it was approved (`authorization_codes.agent_client`), and
  `/oauth/token` issues a code that was approved for an agent, or whose
  client is one now, a refresh token only when the code is remembered, still
  under a stored consent that covers it. When a stored consent already covers
  the agent's request, its consent page shows no box: it says the earlier
  consent keeps working until revoked, and allowing it counts as remembered.
  The `consent.granted` event's `remembered` says the same. The Interaction API's
  consent step records its `remember` answer the same way. Clients that are
  not agents are unchanged. An agent's code issued before the migration, or
  by the previous release during a rolling upgrade, gets no refresh token.

- **A sign-out ends only the accounts it names** ([#548]). With several
  accounts on one browser, RP-initiated logout with a valid `id_token_hint`
  ends the session of the account it names, active or not; its confirmation
  step lists the browser's accounts, and "sign out of all accounts" ends every
  account on the browser, each recorded as its own `user.signed_out`. The
  hosted account page, `POST /auth/logout` and "Not you?" ([#964]) end only
  their account's sessions, and the session cookie is cleared only when no
  account is left on it. A session cookie lists at most five sessions, down
  from eight; no earlier release wrote more than one. Signing in again to an
  account the browser holds, for a `prompt=login`, a `max_age` or a
  dangerous scope, ends its older session as `reset`, which sends a
  back-channel logout to each app that session signed in to.

- **`PQC_PARALLEL_HYBRID_ID` names `v1-rc.1`** ([#1247]). In
  `@qauth-labs/core-crypto` the constant is now the carrier with the
  hash-based signature; `PQC_PARALLEL_HYBRID_ID_V1_RC_0` is the earlier
  one, which the server keeps signing and listing in
  `pqc_ver_values_supported`, and `PQC_HEADER_MEMBERS` lists `pqc_hbs_alg`
  and `pqc_hbs_kid` too.

- **`@qauth-labs/resource-guard` accepts ES384 by default** ([#1245]). The
  default `allowedAlgorithms` is `['EdDSA', 'ES384']`, and for Security
  Event Tokens `['EdDSA', 'RS256', 'ES384']`, so a guard of this release
  accepts the tokens of a realm that moves to P-384. A guard whose operator
  set `allowedAlgorithms` (or `securityEvents.allowedAlgorithms`) keeps that
  list and refuses ES384 until `ES384` is added to it, which the guard's
  README asks for before the issuer's realm switches.

- **An ID-JAG is signed with the realm's classical token key** ([#1245],
  ADR-005), EdDSA or ES384, rather than always EdDSA, and an ES384 ID-JAG
  or workload token from a trusted issuer is accepted. Discovery's
  `id_token_signing_alg_values_supported` names `ES384` for a realm that has
  a P-384 token key, after RS256 and before EdDSA while an Ed25519 key it
  replaced still verifies; it names only algorithms the realm's JWKS has a
  key for, so an Ed25519 realm's document does not change.

- **The post-quantum signature store is keyed by the token's digest**
  ([#1232], ADR-022 §2). Each hybrid access token's ML-DSA-65 signature is
  kept under `pqc-signature:<digest>`, the SHA-256 of its JWS Signing Input,
  not under its `jti`, and the entry names its realm and the token's `exp`,
  about 70 bytes more per live token (4575 bytes measured). Introspection
  and the server's check of its own tokens read the digest and, for a token
  issued before the upgrade, the `jti` entry until it expires. During a
  rolling upgrade with hybrid signing on, a node of the previous release
  does not find the signature of a token a new node issued and refuses it
  ([Upgrades](https://docs.qauth.dev/operate/upgrades/#the-post-quantum-signature-store-moves-to-the-tokens-digest)).

- **An import plan's `environmentBound` mark on a client's redirect URIs
  is precise** ([#555]). A change of `redirect_uris` or
  `post_logout_redirect_uris` is marked when it adds or removes a URI that
  uses `http` or a loopback host, not whenever either list holds an `http`
  one, and a loopback host over `https` counts too. Each plan change also
  carries `selected`, so the digest of a plan differs from the one an
  earlier release gave for the same file: a dry run made before the
  upgrade answers 409 `plan_changed` at its apply, and an import approval
  filed before the upgrade is filed again.

- **`token.introspected` is recorded once per token and introspecting
  client** ([#1225]). Every successful `/oauth/introspect` call wrote the event, so a
  resource server that introspects on each request filled the `events` table
  with copies of one fact: on one deployment they were nine rows in ten. Now
  a resource server's first introspection of a token records it, and a
  repeat while the token lives records nothing; another client introspecting
  the same token records its own. A Redis marker
  (`introspected:<realm>:<jti>:<client>`, hashed, set with `SET NX` for the
  token's remaining lifetime) says the event is written. When Redis does not
  answer, or the token has no `jti`, the event is recorded as before, and an
  event that could not be written leaves no marker. A subscriber or an
  export that counts `token.introspected` events counts introspected tokens
  per resource server now, not calls; `token.introspection_failed` is
  unchanged and still recorded every time.

### Removed

- **`PQC_TOKEN_DELIVERY`** ([#1232], ADR-022 §6). Its only value was
  `reference`, and every way a verifier gets the signature is now always on,
  so it chose nothing. It is a removed key.
  **Action for operators**: set to any value that is not blank, `reference`
  included, it stops the boot with a message that names introspection and
  `GET /pqc/signature`. Unset it; `docker-compose.yml` forwards it blank.

### Fixed

- **Registration refuses a redirect URI whose query carries an authorization
  response parameter** ([#929], OAuth 2.1 `draft-ietf-oauth-v2-1-17` §2.3).
  A registered `https://app.example/cb?state=a` or `?error=e` made the
  response ambiguous: the server replaces a parameter it sends, but one it
  does not send stays, such as a registered `error` beside the `code` of a
  success. Dynamic registration, `/api/clients`, the admin API, CIMD
  documents, the seed manifest and `SYSTEM_CLIENT_REDIRECT_URI` now refuse a
  redirect URI whose query carries `code`, `state`, `iss`, `error`,
  `error_description` or `error_uri`, with
  `invalid_redirect_uri` where the path answers RFC 7591 codes. A query of
  other parameters, such as `?tab=1`, still registers. A CIMD client whose
  document lists such a URI no longer resolves at its next fetch.
  `db:list-unshowable-redirect-uris` and the boot's warning now name the
  stored clients that hold one
  ([Upgrades](https://docs.qauth.dev/operate/upgrades/#redirect-uris-whose-query-carries-a-response-parameter)).

- **A provider plugin's imported or switched-to client-assertion key signs
  at once** ([#1122], ADR-019 Decision 9). The signer reads a realm's key
  list at most once a minute, and kept an empty one as well, so after
  `plugins.keys.import` a sign-in through the plugin could fail with
  `method_fault` ("no active key") for up to a minute: an exchange just
  before the import had left the signer no key. After
  `plugins.keys.activate`, the old key went on signing for that minute.
  Once either has committed, and before it answers, the signer of the
  process that ran it now reads the plugin's keys again, so its next client
  assertion uses the new key. A signer on any other process still reads them
  within a minute; [Keys](https://docs.qauth.dev/operate/keys/#a-provider-issued-client-assertion-key)
  says so. Nothing was weakened: an exchange without a key signed nothing.

### Security

- **Admin sign-ins are never waived and always fresh** ([#959], ADR-017
  Decision 9, ADR-019 Decision 7). Every reserved admin scope
  (`qauth:admin:*`) is now a dangerous scope: an operator-flagged first-party
  client's administrative consent never covers one, so such a client shows the
  consent screen for it, and `/oauth/authorize` issues a code for one only on
  a sign-in of the last two minutes, as for `write:*`, `agent:admin` and
  `agent:exec` (relaxed, as they are, for a `development`-profile client).
  Before, a first-party client listing the admin audience and
  `qauth:admin:security` would have got admin codes off a browser session of
  any age, with no screen. The admin API now checks the sign-in itself, too,
  whatever the client or its profile: a person's request classified
  `security`, filing and withdrawing an approval included, is refused with
  `401 insufficient_user_authentication` (`max_age` 300, and the challenge
  `DPoP error="insufficient_user_authentication", max_age="300"`) when the
  token's `auth_time` is more than 300 seconds old, the window the account API
  gives its own sensitive changes, or missing. A token refreshed from an older
  sign-in keeps its `auth_time` and is refused. The check runs before the
  approval gate, so a refused call leaves its approval unused. A service
  account has no sign-in and passes: a human admin's fresh approval stands in
  for its own (ADR-019 Decision 7). The hosted UI, agent authorization, API
  conventions and security operations pages say so.
- **An approver sees the value a change replaces only as it is stored**
  ([#902], ADR-020 §5). Where an approval shows, beside a changed value, the
  value it replaces (`before`), the renderer takes it from the state the
  operation reads (`loadState`), read when the approval is filed, whose
  version the approval binds. The approval engine now files nothing for an
  operation that reads no state whose renderer shows a `before`: such a value
  could only repeat what the requester sent. No shipped renderer does, so no
  filing changes. For an operation that reads state, a retry with an approval
  after the state moved runs on no approval: `412` when its `If-Match` names
  the version filed against. When it names the version standing now or `*`,
  it is classified against that state: still a security change, it is
  refused with `403 approval_required`; one the moved state makes a write
  needs no approval and runs as any write. The API conventions and the
  security operations page now say so.
- **Each resource server has its own introspection budget, and the resource
  guard caches introspection answers** ([#750], GHSA-6qmv-hg2c-5gwc).
  `POST /oauth/introspect` allowed 30 requests a minute per realm and client
  address, so the resource servers behind one address shared one bucket, and
  a caller holding real tokens could spend it and make their introspection
  fail. The endpoint now authenticates the client first and counts its
  request against the client's own budget: `introspectionRateLimit`, which an
  admin sets (migration 0092; raising it is a security change), or the new
  `INTROSPECT_CLIENT_RATE_LIMIT`, 600 per `INTROSPECT_RATE_WINDOW` by default.
  `INTROSPECT_RATE_LIMIT` (30) now counts, per address, only the requests
  whose client authentication fails; past it the address is refused with
  `429` before any secret is checked, as is a client past its budget.
  `@qauth-labs/resource-guard` keeps each introspection answer under the
  SHA-256 of the token for at most 60 seconds (`introspectionCacheTtlMs`, `0`
  to keep nothing) and never past the token's `exp`, so a repeated token
  makes no call, and a revocation reaches a guard in `introspection` mode
  within 60 seconds by default rather than at once. A deployment that raised
  `INTROSPECT_RATE_LIMIT` for its resource servers moves that value to
  `INTROSPECT_CLIENT_RATE_LIMIT`, or to the client's `introspectionRateLimit`:
  past the new key's 600, a resource server is now refused.
  [Token checks](https://docs.qauth.dev/operate/token-checks/#the-introspection-budget)
  documents the budget and the cache.
- **A CIMD client whose document stops naming its own URL loses its refresh
  tokens, and a `client_id` that names a trusted party is refused**
  ([#1178], CIMD `-03` §6.1 and §10.1). When the document at a CIMD client's
  URL comes back with another `client_id`, the refresh tokens of the client
  stored under that URL are revoked (`cimd_client_id_mismatch`), as the
  binding they rest on is gone; a transient fetch failure revokes nothing. A
  `client_id` equal to the realm's issuer, to a trusted ID-JAG issuer while
  ID-JAG is on, or to a protected resource registered in the realm is refused
  before any fetch, so no token issued to a client names one of them in `aud`.
  A document QAuth refuses is no longer cached, and a terminal failure drops
  every cached copy of it.
- **A private key read from a key variable or imported is zeroed where it
  was exported, not in a copy of it** ([#1112], ADR-019 Decision 9). A key
  from `JWT_PRIVATE_KEY`, `JWT_RS256_PRIVATE_KEY` or
  `OID4VP_VERIFIER_SIGNING_KEY`, or a provider's key imported into the key
  store, was exported as PKCS#8 DER and copied, and only the copy was zeroed
  once the key was sealed: the export kept the key's bytes until the garbage
  collector reused its memory. The export is now the material itself, and a
  test refuses a copy of a private key's export anywhere in
  `libs/server/keys`. A value sealed for an admin operation (`secrets.seal`)
  arrives as a string, which JavaScript cannot zero; the one buffer it is
  converted to is now zeroed once it is sealed. Reading the leftover bytes
  takes access to the process's memory, so this is defence in depth.
- **What a client held before its suspension stays refused once the
  suspension lifts, its access tokens included** ([#1111], ADR-012). A
  suspension by the tool or the admin API revoked the client's refresh tokens
  and spent its codes ([#893]), but its access tokens worked until they
  expired, during the suspension too, and a suspension lifted by hand brought
  its refresh tokens back. Migration 0085 adds `oauth_clients.not_valid_before`,
  which triggers set to the commit of the transaction that suspends the
  client, however it is suspended, and which no lift clears. Wherever a
  credential is checked against its account's `not_valid_before` ([#748]), it
  is now checked against its client's too, with the refusal reason
  `issued_before_client_suspension`: the code and refresh grants
  (`invalid_grant`), the ID-JAG assertion of the `jwt-bearer` grant, token
  exchange's subject and actor tokens, introspection (`active: false`),
  userinfo, the server's own APIs that take an access token (sign-out
  excepted, as for a disabled account), the admin API's caller and act
  sessions, and the SSF receiver's token. Where no client authentication runs
  first, an access token of a client suspended now is refused too
  (`client_suspended`). A refresh token from before the suspension no longer relates its
  user to a Shared Signals stream. A browser session is the account's, not
  the client's, and is not ended. Disabling a realm stays a pause: enabling it
  brings back what it held
  ([Accounts](https://docs.qauth.dev/operate/accounts/#clients-and-realms)).
  Read the [upgrade guide](https://docs.qauth.dev/operate/upgrades/) for a
  client whose suspension was lifted before the upgrade.
- **The auth-server image ships the native ML-DSA-65 binding, checked before
  it loads, and the boot log names the backend that signs** ([#1196],
  ADR-005). The `crypto-native` workflow builds the binding for six
  targets, `linux-x64-gnu`, `linux-arm64-gnu`, `linux-x64-musl`,
  `linux-arm64-musl`, `darwin-arm64` and `win32-x64-msvc`, all
  through one build recipe (`libs/core/crypto-native/scripts/build-addon.mjs`),
  and loads each on its own platform against OpenSSL. A rebuild into another
  target directory must be byte-identical on the four Linux targets; on macOS
  and Windows its result is recorded in the run's summary. Every target waits
  for `cargo audit` and `cargo deny`, and a `v*` tag now runs the workflow and
  attests its bindings. The image's builder stage builds the binding for the
  image's platform with the same recipe and ships it beside its SHA-256
  sidecar. At boot the server compares the two before it loads the binding
  (`QAUTH_NATIVE_ADDON_INTEGRITY`, `enforce` unless set), registers it as the
  ML-DSA-65 backend and logs `ML-DSA-65 backend: native` with its digest; a
  binding that does not match its sidecar, or fails to load, stops the boot.
  A host without a binding, such as a development checkout, keeps the
  TypeScript backend and logs `ML-DSA-65 backend: typescript`. Building the
  image from source now installs the pinned Rust toolchain and fetches the
  crate's locked dependencies, which adds minutes to a cold build. Hybrid
  signing stays default-off, and item 8 of the post-quantum review stays open
  until a release tag's attestation is verified from outside the build
  ([Published images](https://docs.qauth.dev/operate/images/#the-native-ml-dsa-65-binding)).
- **A process that signs ML-DSA-65 signs with the native backend, and refuses
  to start without it** ([#1197], ADR-005). The native binding signs wherever
  it loads. A process that holds the `signer` role while
  `SIGNING_ALGORITHM_MODE=ed25519+ml-dsa-65` and finds no binding stops the
  boot with `MlDsaBackendBootError`, where it used to sign with
  `@noble/post-quantum` and say so in one log line. The new setting
  `ML_DSA_BACKEND=typescript` (default `native`) lets it start on the
  TypeScript backend, the weaker choice, with a warning at every boot; a
  process that only verifies keeps that backend without it. `keys:create`,
  `keys:retire` and break-glass `retire-key`, which make keys, choose the
  backend the same way. The published
  image ships the binding, so this changes nothing there; a deployment run
  from source with ML-DSA-65 on must build the binding
  (`pnpm nx run crypto-native:build-native`) or set the variable. Two new
  metrics show the choice: `qauth_ml_dsa_backend_info` names each process's
  backend, and `qauth_ml_dsa_signatures_total` counts the ML-DSA-65 signatures
  by backend. ADR-005 now records what is machine-checked about each backend:
  the pinned crate builds ML-DSA from `mldsa-native` v2.0.0, whose C code is
  checked for memory safety with CBMC and whose assembly is proved correct in
  HOL-Light, while `@noble/post-quantum` has not been independently audited and
  claims no constant-time execution
  ([Configuration](https://docs.qauth.dev/operate/configuration/),
  [PQC runbook](https://docs.qauth.dev/operate/pqc-runbook/#the-ml-dsa-65-backend)).
- **The post-quantum security review's checklist is re-checked against the
  code** ([#1193], ADR-005, ADR-018 §3). The pre-default-on checklist in
  `docs/security/005-pqc-hybrid-signing-review.md` still listed items 5 to 11
  as open, though #279 had closed most of them, and item 2 as done before
  [#1187] did it. Its §8 is now a table: each item names its code and the
  test that proves it, or the issue that tracks what is left.
  - **Done:** items 2 to 7, 9 and 10.
  - **Open:** item 1 (an independent verifier, [#1201]), item 8 (native
    builds on every platform and an attestation run on a release tag,
    [#1196]) and item 11 (the operator runbook, [#1202]). Hybrid signing
    stays default-off.
  - **The per-realm keys and the signer**, which the review of 2026-07-18
    predates, get a section of their own. It finds nothing high or critical.
    It records that turning hybrid signing on finds no pair in a realm made
    while it was off: the default realm refuses to boot, and every other
    realm's hybrid signing fails, until the realm's token keys are a pair,
    imported through both key variables (the default realm only, with no
    overlap for the old key) or rotated in. Turning it on by default
    ([#1195]) has to answer that.

- **The hybrid sizes are measured again, on the per-realm signer path**
  ([#1194], ADR-005). The size bench measured the JWT library's own hybrid
  helpers with fixed test keys, a path no route uses since the realm signer.
  It is now `apps/auth-server/src/app/token-size.bench.test.ts` and measures
  what a realm with hybrid signing on sends and keeps: the user access token
  (1007 bytes), an agent token with an `act` chain (970), the EdDSA and RS256
  ID tokens (704 and 960), the detached ML-DSA-65 signature (4412), the
  introspection response with `pqc_signature` (about 4.7 KB), the realm JWKS
  with one active and one retired hybrid pair (5742), and the store entry
  each live access token keeps (4502 bytes: 42.9 MiB for 10 000 live tokens,
  429.3 MiB for 100 000, before Redis's own overhead). Each number has a
  budget, and the bench fails when one is passed. ADR-005 has the dated
  table beside the 2026-07-18 one; the ML-DSA-87 row is the FIPS 204 size
  until [#1198] lets the realm signer use it.

- **An independent verifier checks a running server's ML-DSA-65 keys and
  hybrid tokens** ([#1201], ADR-005, ADR-018 §3). QAuth's two ML-DSA-65
  backends agreed with each other, and nothing else had read a running
  server's `AKP` key: item 1 of the post-quantum review's checklist.
  `tools/pqc-interop` is a Go program on the standard library alone
  (`crypto/mldsa` for FIPS 204, `crypto/ed25519`), sharing no code with
  `@noble/post-quantum` or the native binding. The `independent-verifier` job
  of the new `pqc interop` workflow runs it against the auth-server image with
  hybrid signing on, once with the native binding signing and once with the
  TypeScript backend. It requires the published `AKP` key to have the RFC 9964
  shape, two issued tokens to verify by the key their signed `pqc_kid` names,
  with the detached signature from introspection, and the ML-DSA-65 half alone
  to refuse a tampered payload, another token's signature, a `pqc_kid` that
  names another key and a key set that publishes another key under the
  token's `pqc_kid`. A JWKS whose `AKP` entry loses `pub`, gains `priv` or
  changes `alg` fails the job. It runs on changes to the code that makes the
  keys, the signatures, the JWKS and the introspection response. Item 1 is
  done; items 8 and 11 stay open, and hybrid signing stays default-off.

- **The PQC operator runbook** ([#1202], ADR-005, ADR-018 §3). Item 11 of the
  post-quantum review's checklist asked for one, and the PQC Verifier Guide
  is written for resource servers. The new
  [PQC Operator Runbook](https://docs.qauth.dev/operate/pqc-runbook/) takes a
  deployment from classical to hybrid signing and back: the two settings and
  the order to change them across nodes and roles; the keys the boot step
  makes; `HYBRID_PAIR_INCOMPLETE` on a deployment whose realms predate the
  switch, and the two ways out (a `next` pair the scheduled rotation
  activates, or a pair imported at boot for the default realm); the
  resource servers' policy, where `pqc: 'required'` is the target and
  `'accept'` a downgrade for a bounded window; the Redis memory per live
  token (4575 bytes, 43.6 MiB for 10 000), the JWKS and introspection sizes
  and the introspection load to plan for, with its per-address rate limit;
  rotation, the retired-key window and emergency retirement of a pair; the
  TLS terminator; turning hybrid signing off, and what becomes of the tokens
  and stored signatures already issued; and the log lines and events to
  watch. A docs check holds every setting the page names to the
  configuration registry, every event type to the event registry, and every
  identifier in its inline code, guard mode and listed log line to the file
  that defines it. Item 11 is done; item 8 stays open, and hybrid signing
  stays default-off.

- **A fetch process serves one origin only** ([#934]). The egress client's
  pool handed an idle fetch process to the next exchange whatever its host,
  so a process that one host had taken over, the threat [#857] bounds, could
  answer a later exchange with another host, with a forged JWKS or CIMD
  document for instance. A process now runs only the exchanges of the origin
  it was started for (`https`, host and port). When the pool is full and no
  idle process serves a call's origin, an idle process of another origin is
  ended for it and the call runs in a fresh one; waiting calls get that room
  in the order they came, so a busy origin cannot hold off the calls to
  another. A process starts at the lowest CPU priority. The pool no longer
  takes a `timeout` from a process, which only its own deadlines give, nor a
  `size` failure reported before the end of the TLS handshake; after it,
  `network` or `size` is still the process's word, as only the process sees
  the bytes. Reuse for one origin keeps an exchange at about 15 ms; a fresh
  process for every exchange would cost about 230 ms.
- **New RSA keys have 3072 bits, and the boot warns about shorter ones in
  use** ([#1251], ADR-005). QAuth generated RSA keys of 2048 bits, the
  default of `jose`. CNSA 1.0 and the Chrome Root Program name at least 3072
  bits as the interim classical size. Every RSA key QAuth generates now has
  3072 bits: a fresh realm's RS256 `token_signing` key, and the RS256
  event-signing, federation, trust anchor, upstream client-assertion and
  upstream identity keys it makes. A configured or imported RSA key still
  needs 2048 bits, and one shorter than 3072 is still accepted. At every
  boot the signer logs one warning for each published RSA key under 3072
  bits that is `active` or `next`, in every realm. The line names the key's
  realm, purpose, `kid` and length, and its variables when a key variable
  set it. After 20 such lines, one more counts the rest. Upstream identity
  keys are never published, so the warning does not cover them.
  **Action for operators**: none for the upgrade. To clear a warning,
  rotate the key, which makes a 3072-bit one, or configure or import a key
  of at least 3072 bits. The `token_signing` keys rotate on their own. A
  later release may refuse keys under 3072 bits; that is decided on its own.
- **Dependency advisories: fixed where a release on our lines fixes them,
  accepted with a reason and a date where none does** ([#1184]). The
  auth-server image's `@fastify/static`, which serves the `/docs` UI (off by
  default in production), moves to 10.1.12. It carries the fixes of the
  package's own advisories GHSA-423g-23ch-w7c6 (high), GHSA-r799-r9gc-m956,
  GHSA-p497-qc9q-9hgx and GHSA-7533-p376-8gg5, route guard bypasses and a
  dot-directory listing that the UI's registration does not reach, and takes
  glob 14.0.6 and minimatch 11.0.10. That clears GHSA-3g3m-2fjr-6pw4,
  GHSA-qxr8-q827-836c and GHSA-c6wh-w8c3-cv3g on its glob, and
  GHSA-g3hv-75wg-m249, GHSA-c859-jr93-m5j4 and GHSA-3924-r96c-gp9w on its
  minimatch; static globs only when told to (`wildcard: false`), which
  nothing in QAuth does. A 403 for a forbidden path under `/docs` now carries
  `code: "FST_STATIC_FORBIDDEN_PATH"`. minimatch 11.0.10, the fix of
  GHSA-3924, is taken a day before it is a week old, as
  `minimumReleaseAgeExclude` allows for an advisory's fix. The docs site
  moves to Astro 7.4.12 (GHSA-r3h5-4585-7x3w, GHSA-mh32-jxcr-mh9f). It asks
  for a later Vite, so the workspace moves from Vite 8.3.4 to 8.3.8, which
  also fixes GHSA-p4f5-76q4-ffq7 (critical, not in the advisory database):
  one request runs code in a Vite dev server that can be reached, as the
  developer portal's in `docker-compose.dev.yml` can. vitest moves from
  5.0.5 to 5.1.2 with it, as 5.0.5 prints a Vite error in place of the
  message of an error raised in a global setup under Vite 8.3.5 and later.
  cross-spawn, development tooling only, moves to 7.1.2, which also undoes
  7.1.0's regression for batch files found in `PATH`.
  Four moderate advisories have no release on the lines the development
  tooling asks for: GHSA-3g3m-2fjr-6pw4 on glob 10, GHSA-c6wh-w8c3-cv3g on
  glob 7 and 10, and GHSA-g3hv-75wg-m249 and GHSA-c859-jr93-m5j4 on
  minimatch 9 and 10. They stay accepted in `pnpm-workspace.yaml` until
  2027-01-06, each with what was checked: none ships, and every pattern
  those copies match comes from code or repository configuration.

## [0.2.10] - 2026-12-04

A security release: upgrade every deployment. It fixes two High advisories,
GHSA-738x-43m3-vv75 and GHSA-4c68-38qp-83xp, through which a caller with no
account could stall the event loop in the default configuration (see
Security). It also brings the realm file export and import, webhook
subscriptions, the cursor-based event API, the act-chain tokens of the admin
API and the post-quantum check of `@qauth-labs/resource-guard`, with
migrations 0082 to 0084, which are safe during a rolling upgrade. Read the
[upgrade guide](https://docs.qauth.dev/operate/upgrades/) before you upgrade:

- The server refuses to start when the OpenSSL that Node.js links is older
  than 3.5 or lacks X25519MLKEM768. Node.js 26.10 bundles OpenSSL 3.5.8.
- The `web` role's database user needs `SELECT` and `UPDATE` on
  `admin_enrolments`; the migration runner applies the grant, and a
  deployment that applies grants by hand adds it.
- The realm policy schema steps to `1-rc.3`, and the first boot drops each
  `admin.workloadIssuers` entry that is an issuer URL alone.
- **Breaking** only with hybrid signing on (`HYBRID_SIGNING_ENABLED`, off by
  default): an access token issued while it was off, or by an earlier
  release, is refused, and so is a hybrid token without `pqc_ver` in a
  verifier built on `verifyHybrid`.
- **Breaking** for a host of `@qauth-labs/resource-guard` that sets
  `jwksCacheTtlMs` above 300000: the guard refuses to start.

### Added

- **`@qauth-labs/resource-guard` verifies the post-quantum half of a hybrid
  token** ([#741], ADR-005, ADR-018 §6). The new `pqc` option, `'off'`,
  `'accept'` or `'required'`, checks the detached ML-DSA-65 signature over
  the token's signing input. Left unset it follows the issuer: `'required'`
  while the AS JWKS publishes an `AKP` key, `'off'` only while it publishes
  none, so a guard pointed at a classical issuer validates exactly as before
  and one pointed at a hybrid issuer refuses a token signed with Ed25519
  alone. `'accept'` takes such tokens during a migration and is logged once
  at start as a downgrade; a token that asserts a post-quantum signature is
  held to it in every mode but `'off'`. The signature comes from
  introspection, where QAuth delivers it, so the check needs
  `introspectionClient` in either validation mode; in `jwt` mode the guard
  introspects only the tokens whose post-quantum half it checks, once per
  token, and keeps the signature until the token expires; concurrent
  requests with a new token share one call. An introspection call now fails
  with an `IntrospectionError` after 5 seconds, in either validation mode. The ML-DSA
  key is picked from the JWKS by the signed `pqc_kid`, under the same cache
  rule and deny-list as the Ed25519 key. A validated token carries
  `pqcVerified`, and the guard takes a `logger`. Verification goes through
  `@noble/post-quantum`, now a dependency of the package, behind one module
  that the verify half of QAuth's post-quantum library ([#1203]) replaces.
  The guard runs the `pqc/parallel-hybrid-jws` vectors in both validation
  modes.
- **Every SDK runs the shared test vectors** ([#597], ADR-018 §6). An SDK
  lists the vector families it runs in `vectors/claims.json`
  (`qauth-vector-claims/1-rc.0`) and runs them through an adapter, one
  function per family; a test fails an SDK without a claims file, one that
  claims a family its adapter has no function for, and each failing case,
  named by its id with the values that differ. `@qauth-labs/resource-guard`
  runs `jwt/access-token` and three new resource server sets: Bearer
  challenges for 401 and 403, RFC 9728 metadata documents and scope checks
  with step-up. Three client sets wait for the Node SDK: the `state`,
  `iss` and `nonce` checks of redirect login, `private_key_jwt` assertion
  claims and token exchange request bodies. `test-vectors:validate` now
  scans every file, compact JWS headers and payloads included, for a key
  that is not a throwaway test key, and `test-vectors/SDKS.md` says how to
  add an SDK or a vector in any language.
- **`@qauth-labs/resource-guard` follows the JWKS cache rule and drops
  retired keys** ([#668], ADR-019 Decision 9). The guard caches the JWKS for
  at most 5 minutes, fetches it again for an unknown `kid` at most once a
  minute, and replaces the whole set at every fetch, so a key the
  authorization server unpublished stops verifying at the next fetch. The
  rule's numbers are the defaults: `jwksCacheTtlMs` and
  `jwksUnknownKidCooldownMs` may be lowered, and a cache above 5 minutes is
  refused unless `dangerouslyAllowJwksCacheAboveFiveMinutes` is set. A token
  whose `kid` (or a hybrid token's `pqc_kid`) is on the guard's deny-list is
  refused before any fetch; `deniedKids` seeds it and `denyKid` adds to it.
  With `securityEvents` set, the guard takes the `key-emergency-retired`
  security event a stream of the authorization server pushes (RFC 8935): it
  checks the event's signature against the SSF JWKS, its issuer and
  audience, and denies the event's `kid` at once. `handleSecurityEventPush`
  answers the push for any framework, and the Fastify plugin's
  `securityEventsPath` mounts it at a route. The new vector family
  `resource/jwks-cache` runs the rule on a fake clock. **Breaking** for a
  host that set `jwksCacheTtlMs` above 300000: the guard refuses to start
  until it is lowered or the loud option is set. `JwtValidator`'s `fetch`
  option is now the guard's `FetchLike`.
- **Shared test vectors for the parallel hybrid JWS** ([#740]).
  `test-vectors/pqc/parallel-hybrid-jws.json` holds 22 cases, the test-vector
  appendix of `draft-ayan-jose-parallel-hybrid-jws-00`: hybrid and classical
  tokens under both verifier policies, and one failure for each verification
  rule. `libs/core/crypto` signs them from fixed-seed throwaway keys
  (`pnpm exec nx run core-crypto:vectors-export`); `verifyHybrid`, OpenSSL's
  ML-DSA-65 and the native backend check them.
- **A CI job exchanges its workload token for a service account's admin
  token, with no stored credential** ([#526], ADR-019 Decision 7). At the
  operator realm, an RFC 8693 token exchange whose `subject_token_type` is
  `urn:ietf:params:oauth:token-type:jwt` takes a CI platform's workload
  token, with a DPoP proof, `resource` the admin API's audience and no
  client authentication. The realm policy `admin.workloadIssuers` decides
  which tokens are trusted: each entry names an `issuer` (matched byte for
  byte), an `audience` the token's `aud` must hold, a `subject` (exact, or a
  prefix of at least two segments ending in `:` or `/` and then `*`, the only
  wildcard) and the `serviceAccount` it acts
  as; the most specific entry wins, and a tie between two service accounts
  refuses. The issuer's keys come from its discovery document and JWK Set
  through the egress client, as the ID-JAG issuer keys do (the resolver is
  now shared, its ID-JAG behaviour unchanged); a token older than ten
  minutes since `iat`, or whose `jti` was seen, is refused, and a `cnf` binding
  is honoured only as `jkt` under the request's proof key. The answer is
  the service account's admin token as `client_credentials` gives it: its
  account as `sub`, its client's `client_id`, bound to the proof's key, the
  realm's admin token lifetime, the admin scopes its grants allow, no
  refresh token. A disabled service account gets none, and every refusal of
  the token or the account answers the same `invalid_request`; the
  `token.request_failed` event names the reason (`workload_*`). Every other
  token exchange is the agent exchange, unchanged. Entries of
  `admin.workloadIssuers` become objects, and the realm policy schema steps
  to `1-rc.3`: the first boot removes a stored issuer URL alone, which named
  no service account and was read by nothing; a node of the previous
  release refuses a realm's policies once an entry is added
  ([CI token exchange](https://docs.qauth.dev/operate/ci-token-exchange/)).
- **A realm-file import applies, authorized change by change** ([#531],
  ADR-018 §5, ADR-019 Decisions 7 and 11). The admin API's new
  `POST /admin/v1-rc.0/realms/{realmId}/imports/apply` takes the dry run's
  body with `mode: "apply"` and the plan's digest as `planDigest` (and in
  `If-Match`), makes the plan again in its transaction, and answers 409
  `plan_changed`, applying nothing, when it is not the plan the request
  names. Each change needs its own permissions, and a caller lacking one is
  refused for the whole import. A plan with a security change needs
  `qauth:admin:security` and an approval that binds to the digest (a second
  admin's too while the realm's mandatory two-admin set is not empty), and
  shows the approver every line of the plan; a plan the approval page
  cannot show whole is refused. The policies apply first, through the
  policy store against the plan's base version, then the clients, in one
  transaction. A member no admin operation writes yet (`audience`, the
  ID-JAG targets, the passkey origins, the hosted flows, the registration
  challenge) is not changed through it. A created client belongs to no
  developer; one that
  authenticates with a client secret gets a new one, answered once in
  `createdClientSecrets` and stored only as its hash, in no log line, event
  or audit row. One audit row lists every change, masked. The same file
  applied again changes nothing. `applyPlan(tx, plan, actor, dependencies)`
  applies a plan without HTTP, for a host tool such as the seed script. The
  new problem type `plan-changed` names the 409.
  [Realm file](https://docs.qauth.dev/reference/realm-file/#applying-an-import)
  describes it.
- **A realm exports as a realm file** ([#530], ADR-018 §5, ADR-019 Decision
  11, ADR-020 fork G). The admin API's new
  `GET /admin/v1-rc.0/realms/{realmId}/realm-file` answers the realm's
  configuration as a realm file: `format`, `realm` (its name), its policies
  with every field and no secret (a secret field such as
  `mail.smtp.password` is left out, with no marker), and the clients the
  operator manages, without a client secret or a private key member. A
  client a developer owns, a self-registered or CIMD client, the system
  client and a service account's are left out; fields bound to the
  environment, such as a client's `environment`, stay. The text is
  canonical (members in a fixed order, `clients` by `client_id`, every set
  sorted), so two exports of the same state are byte-identical, and it
  imports back with an empty plan. `Content-Disposition` names it
  `<realm>.realm.json`. It is the read operation `realms.export`
  (`qauth:admin:read`), audited as every admin call is; a realm holding a
  value no realm file can hold, such as a stored URL with a user name or
  password, is refused (422) naming the client and member, never the value.
  A section of the import plan now also writes its part of the export, so
  an area adds its section to both at once.
  [Realm file](https://docs.qauth.dev/reference/realm-file/#the-export)
  describes it.
- **An import of a realm file shows its plan first** ([#518], ADR-019
  Decisions 7 and 11, ADR-020 fork G). The admin API's new
  `POST /admin/v1-rc.0/realms/{realmId}/imports`, with `mode: "dry-run"`,
  answers every change importing the file would make to the realm's
  policies and to the clients the operator manages: each with its section,
  item, field, value before and after, whether it tightens or loosens, and
  the class, effects, permissions and scopes of the single operation it
  equals. The plan is as strict as its strictest change, names the secrets
  the file's choices need and the realm lacks (`secretsToSet`, such as
  `mail.smtp.password` once the file selects `smtp`), and carries a SHA-256
  digest over the RFC 8785 form of the realm, the base policies version,
  the prune flag and the changes, which the approval of the import will
  bind to. Nothing is deleted unless the request prunes. It is the read
  operation `realms.imports.plan` (`qauth:admin:read`) and applies nothing;
  a file holding `cimd_clients`, `resources` or `system_client`, or naming
  a client no realm file manages, is refused. A text rendering for the CLI
  and the approval page marks each loosening change and shows no secret.
  [Realm file](https://docs.qauth.dev/reference/realm-file/#the-import-plan)
  describes the plan.

- **Each release carries a status feed, which qauth.dev reads.** The draft
  release a tag starts holds `qauth-status.json` (format
  `qauth-status/1-rc.0`): every feature of the docs site's status data by a
  stable id, with its state and the flag that gates it. Publishing a release
  `X.Y.Z` asks the site to rebuild from that feed (the `site-rebuild`
  workflow and its `SITE_BUILD_HOOK` secret), so the site no longer keeps a
  hand-made copy that falls behind; every pull request builds the feed as a
  dry run. The status data gains a stable id per feature, a `planned` state
  for work in the 1.0 plan, the first-party provider plugins, and three
  planned entries: the admin console, My Number Card sign-in and OpenID
  certification. The issue-state check now reads its summaries too, so an
  entry that lists a closed issue as open work, a planned one included,
  fails CI. A `partial` entry, like a `planned` one, must list an open issue
  after `Open:`, so it becomes `shipped` once the last one closes, and each
  entry's flag is checked against the config schema's default.

- **Each API family publishes an OpenAPI document of its own, and a break
  in one fails CI** ([#525], ADR-018 §5, ADR-019 Decision 7). The admin
  listener serves the admin API's document at `/admin/v1-rc.0/openapi.json`,
  and the public listener the account and developer APIs' at
  `/account/v1-rc.0/openapi.json` and `/developer/v1-rc.0/openapi.json`:
  each the family's operations the server serves, with the family's own
  `info`, its contract version `v1-rc.0` as `info.version` (the admin
  document said `1.0.0`), a server entry, and the security schemes its
  operations take. The account and developer operations now state the
  DPoP alternative to Bearer that their guard already accepted, as the new
  `dpopAuth` scheme; the admin API's takes DPoP only. The OpenAPI export
  writes each document under default flags to `docs/api-baseline/` (the new
  `auth-server:api-baseline` target regenerates them) and with every
  experimental switch on beside the docs site's `openapi.json`, as
  `openapi-<family>.json`. The stable-surface check guards the six files
  as it guards `openapi.json`: drift, stability tags, and breaks against
  the last release through oasdiff. It no longer counts a security
  requirement added beside the ones an operation keeps as a break. The new
  [Admin API](https://docs.qauth.dev/reference/admin-api/) page lists every
  admin operation, and the docs site's endpoint-coverage check fails when a
  family route is missing from its document or its docs page.
- **An admin the break-glass CLI enrolled registers its first passkey with
  the URL it was given** ([#621], ADR-019 Decision 7). The ceremony app's
  page `/ui/admin-enrolment` posts the URL's token to the new
  `POST /auth/admin-enrolment`, which starts the Interaction API's new
  `admin_enrolment` step (`urn:qauth:ia:admin_enrolment:v1-rc.0`): a
  discoverable passkey that must verify the user, under the realm's RP ID.
  Starting reads the token and spends nothing. One transaction stores the
  passkey, spends the token once and before it expires, and records
  `user.credential_added` and the new `admin.enrolment_completed`, so the
  account cannot approve another admin's request for 7 days. The step sets
  no password and signs nobody in. An unknown, used, expired or damaged
  token gets one answer and starts nothing, as does every URL while passkey
  sign-in (`WEBAUTHN_ENABLED`) is off. The enrolment ends on the new
  `GET /auth/admin-enrolment/status`, or on the realm's ceremony app error
  page with the new codes `admin_enrolment_finished` and
  `admin_enrolment_refused`. The `web` role's database user gets `SELECT`
  and `UPDATE` on `admin_enrolments`, which the migration runner applies
  ([Break-glass access](https://docs.qauth.dev/operate/break-glass/)).
- **An admin acts for a user only with an act-chain token, which only an
  approved security operation mints** ([#523], ADR-019 Decision 7, ADR-020
  §3). `mintActChainToken(authorizedOperation, params)` takes as its first
  argument a capability that only the admin pipeline issues, while the
  handler of an approved `issue-for-other` operation runs, and spends it
  once. The token's `sub` is the user and its `act` names the admin with
  `sub`, `iss` and `client_id`; its only audience is
  `urn:qauth:aud:account:v1-rc.0`, it lives at most ten minutes, is bound to
  the admin's DPoP key and carries no `auth_time`, `amr` or `sid`. It reads
  the account unless the approval names `qauth:account:write`. The new
  `admin_act_sessions` table (migration 0082) records each token in the
  operation's transaction, beside its audit row; `listAdminAccess` lists who
  acted for a user, when and on which approval. The HTTP operation that
  mints one comes later. On the account API, a family route now refuses a
  token with an `act` claim unless it declares it takes one (403
  `delegated_token_refused`); the account operations declare it and hold an
  admin's token to its record on every call, so revoking the admin's grant
  or disabling the admin stops it on its next use (401 `invalid_token`).
  Every call made with one appends an admin audit row with the full act
  chain, refused calls included once the token's record is found, and a
  successful call whose row cannot be written answers 503. A verified access
  token now keeps an actor's `iss` and `client_id` in `act`.
  `requireFreshAuthentication(request)` refuses an act-chain token. The
  signer lets the `admin` role sign `at+jwt` tokens of this profile and no
  other. The `api` role's database user gets `SELECT` on
  `admin_act_sessions` and on the `id`, `realm_id` and `status` of
  `admin_approvals`, and `EXECUTE` on the two functions of migration 0082
  that append a call's audit row, whose actor and act chain they take from
  the token's record and whose time is the database's, no later than ten
  minutes after the token ends; it holds nothing on `admin_audit_log`. The `admin`
  role's gets `SELECT` and `INSERT` on `admin_act_sessions`. The migration
  runner applies them.
- **The declarative realm file has a fixed format,
  `urn:qauth:realm-file:v1-rc.0`** ([#515], ADR-018 §5). One JSON document
  describes a realm's configuration with no secret value: `format`
  (optional), `realm`, which only advises, and the sections `policies` (the
  realm representation's shape without the `<name>Set` flags), `clients`
  (a seed-manifest client with an optional `environment`), `cimd_clients`,
  `resources` and `system_client`. A seed manifest is a realm file as it is,
  unless it lists a `client_id` twice, puts a member beside `keys` in a key
  set or names a URL with a user name or password, which a realm file refuses.
  Every object but a JWK is strict: an unknown member, a section of a later
  release, a `client_secret`, a secret policy field, a private JWK member and
  a URL with a user name or password are each refused with their path, and no
  message quotes a secret. A `client_id` and a `resource` appear once in a
  file. The JSON Schema is generated from the parser's schema and published at
  `/schemas/realm-file-v1-rc.0.json` as a stable surface; the page states the
  natural keys, what a file never holds and how the format grows
  ([Realm file](https://docs.qauth.dev/reference/realm-file/)). Export and
  import through the admin API and the CLI come later.
- **Webhook subscriptions in the admin API** ([#537], ADR-019 Decisions 7
  to 9, ADR-020 §4). Under `/admin/v1-rc.0/realms/{realmId}/webhooks` an
  admin lists and reads a realm's subscriptions (`webhooks.list`,
  `webhooks.get`, permission `webhooks.read`, scope `qauth:admin:read`) and
  creates, changes, deletes, rotates the secret of and tests one
  (`webhooks.create`, `.update`, `.delete`, `.rotateSecret`, `.test`), each a
  security operation with an approval (permission `webhooks.security`, scope
  `qauth:admin:security`); a subscription of another realm is 404. A
  subscription names an https URL with no user name, password or fragment
  (400 otherwise), the event categories it receives (`user`, `admin`), the
  registered event types among them or `all`, and whether it is enabled. Its
  URL passes the egress client as an admin-set destination of the realm, so
  only a public address is taken unless the deployment allowlist names it
  (422, one answer for a private and an unresolvable host); a change of the
  URL is checked before it is filed and again when it runs. The signing
  secret, `whsec_` and the base64 of 32 bytes in the Standard Webhooks form,
  is made and kept by the signer as the subscription's `webhook_signing`
  key: `webhooks.create` and `webhooks.rotateSecret` answer it once, and no
  read, list, event or log shows it; the audit row's diff holds `***`. A
  rotation keeps the old secret signing beside the new one for its overlap,
  24 hours unless `overlapSeconds` says otherwise (0 replaces it now, at most 7 days; a signer node sees a rotation within the minute it caches a subscription's keys), and stores when it ends (`previousSecretExpiresAt`); the new
  `signer`-role job `webhook-secret-overlap` ends each overlap when its time
  comes. `webhooks.test` emits the new event type `webhook.test` (subject
  type `webhook_subscription`) and queues it for that subscription alone; a
  disabled one is refused with 409. Sending the queued deliveries is [#538]; until a release serves the `webhook` delivery kind, a queued test event waits, and the realm's event retention keeps every event from it on. A
  process without the signer answers the operations that make or delete a
  secret 503. The routes are `experimental`, as every admin route is.
- **Schema**: migration 0083 adds `webhook_subscriptions` ([#537]): the
  realm, the URL (https only, checked by the database too), a description,
  the event types (`null` for all) and categories, the enabled flag and why
  it is off, the current secret's `kid`, when the previous secret stops
  signing, the delivery failure counters, who created it and a version. A new
  empty table: nothing is rewritten, and a release before this one never
  reads it, so it is safe during a rolling upgrade. The `admin` role's
  database user gets `SELECT`, `INSERT`, `UPDATE` and `DELETE` on it and
  `SELECT` and `INSERT` on `event_deliveries`; the `signer` role's gets
  `SELECT` and `UPDATE`. The migration runner applies them.
- **The cursor-based event API** ([#539], ADR-018 §3, ADR-019 Decisions 7
  and 8, ADR-020 §4). `GET /admin/v1-rc.0/realms/{realmId}/events`
  (`events.list`, permission `events.read`, scope `qauth:admin:read`)
  answers a realm's events after a cursor, oldest first, as their envelopes
  (an admin event's diff with every secret masked), and `nextCursor`, the
  position to read on from. It is never `null`: the one exception to the list
  shape, which the conventions check accepts on this operation only. `cursor`
  takes a `nextCursor`, `earliest` (the default: after the newest deleted
  event of the categories the read covers) or `latest`; `limit` 1 to 200,
  default 50; the filters `type` (repeatable), `category`, `subject`,
  `client` and `from` narrow a page and never move the cursor. A page holds
  only events below the oldest transaction still open, so a cursor never
  passes an event that commits later. One call looks at no more than 5000
  events after its cursor, so a filtered page may be short, or empty, while
  more follow. A cursor that does not parse or that another realm's read
  answered is 400 `invalid_cursor`; one before a deleted event of a category
  the read covers is 410 `cursor_expired`, a new problem code. Another realm
  needs an operator-realm grant (404 otherwise), and the admin listener's
  per-subject ceiling counts each call. `events.read` is a read permission,
  so every existing `viewer`, `editor` and `security-admin` grant can read
  the realm's events, request IPs and user agents included, from this
  release on. The read is shared, so the account API's security log can serve
  it too. The route is `experimental`, as every admin route is
  ([Reading events](https://docs.qauth.dev/integrate/reading-events/)).
- **Schema**: migration 0084 adds `event_retention_marks`, the functions
  `events_read_page` and `events_read_window_end`, and a trigger on `events`
  ([#539]). A mark is, per realm and category, the position of the newest
  event deleted; the trigger moves it forward, as the table's owner, in every
  statement that deletes events, so a retention job of the previous release
  moves it too during a rolling upgrade. The functions read one page of a
  realm, below their own snapshot's horizon and within a window of 5000 rows,
  as the table's owner, so the `admin` role's database user, which holds only
  `INSERT` on `events`, gets `EXECUTE` on them and `SELECT` on the marks; no
  role writes the marks. A new empty table, new functions and a trigger that
  writes only that table: nothing is rewritten, and a release before this one
  never names them, so the migration is safe during a rolling upgrade. The
  migration runner applies the grants.

### Changed

- **A hybrid token names its construction's version in a signed `pqc_ver`
  header member** ([#740], ADR-005, ADR-018 §5). With hybrid signing on, the
  protected header of every hybrid access token carries
  `pqc_ver: urn:qauth:jws:parallel-hybrid:v1-rc.0` beside `pqc_alg` and
  `pqc_kid`; the token grows by 66 bytes. The Internet-Draft
  `draft-ayan-jose-parallel-hybrid-jws-00` defines the three members, which
  stay private to QAuth until IANA registers them. `verifyHybrid`
  (`@qauth-labs/core-crypto`) reads any of the three as a post-quantum
  assertion and binds it as a whole: a header with a missing or unknown
  `pqc_ver`, or a missing or unsupported `pqc_alg`, is refused instead of
  read as classical. **Breaking** for a verifier built on `verifyHybrid`, or
  written from the verifier guide, that checks a hybrid token signed before
  this release: such a token has no `pqc_ver` and is refused. Introspection
  still returns its detached signature. Hybrid signing stays off by default
  ([PQC verifier guide](https://docs.qauth.dev/operate/pqc-verifier-guide/)).

### Security

- **Two security advisories are fixed: an unauthenticated caller could stall
  the event loop.** Both are open in the default configuration. Upgrade to
  this release.
  - High: [GHSA-738x-43m3-vv75](https://github.com/qauth-labs/qauth/security/advisories/GHSA-738x-43m3-vv75)
    — the request-line log censor took time quadratic in the length of the
    URL. A 16 KB request line that repeats an Interaction API prefix cost
    about 60 ms before any rate limit, so about ten requests a second
    stalled every route of the process. The check now reads the URL once,
    and it censors the same URLs as before. Affected: `v0.2.0-rc.0` to
    `v0.2.9`.
  - High: [GHSA-4c68-38qp-83xp](https://github.com/qauth-labs/qauth/security/advisories/GHSA-4c68-38qp-83xp)
    — `POST /oauth/authorize` took `dpop_jkt` in any shape from a JSON body
    and rebuilt its URL with `String()`. An array nested a few thousand
    levels deep held the event loop for a second or more per request. The
    rebuilt URL now carries only strings, numbers and flat lists of them.
    `dpop_jkt` is accepted as a string or repeated up to 10 times, on
    `/oauth/authorize` and `/ui/consent`, which is all a query string or a
    form body can carry. A JSON body with any other `dpop_jkt` is now
    answered `400`. Affected: `v0.1.4-rc.0`, and `v0.2.0-rc.0` to `v0.2.9`.

- **Every TLS connection QAuth makes or accepts names its key exchange, and
  runs the hybrid post-quantum X25519MLKEM768 where the other side can**
  ([#1188], ADR-005). Traffic recorded today can be decrypted once its key
  exchange breaks; only a post-quantum key exchange protects it. QAuth got
  X25519MLKEM768 so far only from OpenSSL 3.5's default list, which a Node.js
  update, an `OPENSSL_CONF` file or a library swap could change silently.
  - **Internal traffic is pinned.** The internal mTLS listener and its
    client offer X25519MLKEM768 alone: a peer without it fails the handshake,
    and the listener logs why. `INTERNAL_TLS_ALLOW_X25519_DOWNGRADE` (off)
    also lets in a peer that offers only X25519, such as a metrics scraper
    built with a Go older than 1.24, and the server warns at boot while it is
    on.
  - **Every other connection prefers it.** Egress, PostgreSQL, Redis, SMTP
    and the KMS and Vault key adapters offer X25519MLKEM768 first, then
    X25519 and the NIST curves, and so does every other TLS client in the
    process through Node's default. A server without ML-KEM still connects.
    `qauth_egress_tls_key_exchanges_total` counts outbound connections by
    purpose and negotiated group, and a classical server is logged by host,
    once an hour. PostgreSQL and Redis log the group of their first
    connection, and the key adapters warn of a classical one.
  - **The boot check.** The server refuses to start when the OpenSSL that
    Node.js links is older than 3.5 or lacks X25519MLKEM768, and logs the
    OpenSSL version and the group lists at start. Node.js 26.10 bundles
    OpenSSL 3.5.8; a build against an older system OpenSSL is refused.
  - **The TLS terminator.** The reference nginx configuration sets
    `ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1:secp384r1`, and a new
    operator guide, [TLS key exchange](https://docs.qauth.dev/operate/tls-key-exchange/),
    configures nginx, HAProxy, Caddy, Traefik and Envoy in front of the
    public and admin listeners, with an `openssl s_client` check from
    outside. PostgreSQL 18 offers the hybrid group only once `ssl_groups`
    names it. `docs/security/crypto-inventory.md` starts with the TLS rows.

- **The crypto inventory lists every use of RSA and elliptic-curve
  cryptography** ([#1189], ADR-005). `docs/security/crypto-inventory.md` had
  the TLS rows of #1188. It now also has OID4VP response encryption, the
  long-lived signing keys (OpenID Federation, the OID4VP verifier, upstream
  client assertions, release tags), the tokens QAuth signs, and the keys of
  clients, passkeys, wallets, credential issuers and upstream providers that
  QAuth checks. Each row names its code location, its exposure, its
  replacement and that replacement's standard, what blocks it, and its issue.
  It records that ID tokens are RS256 on a realm with an RS256 key, which the
  default realm gets at its first boot unless a key variable supplies its
  token key, and are never hybrid. It flags the planned RS256 access tokens of
  #1177, and the TLS 1.2 RSA key transport that Node's default cipher list
  still allows on outbound connections. ADR-005 and the design records page
  link it.

- **With hybrid signing on, the server requires the ML-DSA-65 half of its own
  access tokens** ([#1187], ADR-005). Until now, introspection, revocation,
  logout, token exchange and the admin API's authority check verified the
  server's own tokens under Ed25519 alone. So hybrid signing protected
  nothing against an attacker who can forge Ed25519: a forged token with no
  `pqc_alg` passed all of them, the admin API included. Introspection even
  handed out the stored `pqc_signature` beside an `active: true` decided on
  Ed25519.
  - **The new check.** `jwtUtils.verifyOwnAccessToken` reads the signature
    stored under the token's `jti` and verifies both halves. These routes
    use it, and so do `requireJwt` and `verifyRequestAccessToken`, which
    guard userinfo and every API family. A token without a valid stored
    signature is refused: introspection reports it `active: false`.
  - **Store outages.** A signature store that cannot be read fails closed.
    Introspection answers `active: false`, and the other routes answer `503`.
    Each outage writes an error-level `pqc_signature_store_unavailable` log
    line.
  - **A test** fails on any new production caller of the classical check.
  - **What stays classical.** ID tokens, logout tokens and Security Event
    Tokens; ADR-005 records why.
  - **Breaking** with hybrid signing on:
    - an access token issued while hybrid signing was off is refused;
    - a hybrid token of a previous release, which has no `pqc_ver`, is
      refused;
    - `/auth/logout` refuses an expired access token.

    Clients refresh. Hybrid signing stays off by default
    ([upgrade note](https://docs.qauth.dev/operate/upgrades/#hybrid-signing-checks-the-post-quantum-half-of-the-servers-own-tokens)).

## [0.2.9] - 2026-11-16

A patch release with no breaking change of the stable surface, no migration
and no new setting. A relying party that closes an account on its side can
now delete it on the realm with no approval: the new built-in admin role
`account-closer`, granted to its service account on one realm, runs
`users.delete` there unattended, and every other security operation still
needs its approval. Grant the role only once every `admin` node runs this
release ([upgrade guide](https://docs.qauth.dev/operate/upgrades/)).

### Added

- **A relying party's service account deletes the accounts it closed, with
  no approval** ([#1090], ADR-019 Decision 7, amended 2026-11-16). The new
  built-in admin role `account-closer` holds `users.delete` alone. Granted to
  a service account on one realm, by the host's `service-accounts create
  --grant account-closer@<realm name>` (which refuses it on every realm), it
  lets that service account run `users.delete` there with no approval, so a
  relying party that closes an account on its side deletes it on the realm
  the moment the person confirms: every session ends, each client with a
  back-channel logout URI is sent a logout token per session, and a retry
  for a `sub` already deleted answers `204` as the first call did. Every
  other security operation still needs its approval, and so does the
  deletion for a person who holds the role, for a grant on every realm, for
  a service account whose client registered itself, and on a realm whose
  `admin.twoAdminMandatoryOperations` lists `users.delete`, which one admin
  can always add. The audit row names the service account and lists no
  approval; the events name its client as the actor
  ([Account closing at a relying party](https://docs.qauth.dev/operate/account-closing/)).

## [0.2.8] - 2026-11-16

A patch release with no breaking change of the stable surface. **A client
that gets admin tokens with a client secret, or as a public client, stops
getting them:** the admin API's audience and the admin scopes now go only to
a client that authenticates with `private_key_jwt`, so switch such a client
before you upgrade. It has four non-destructive migrations: 0078
(`service_accounts` and `users.is_service_account`), 0079
(`admin_enrolments`), 0080 (the two functions an admin's account deletion
runs) and 0081 (`protected_resources`). A deployment that applies its
database grants by hand grants them before it starts the new version
([upgrade guide](https://docs.qauth.dev/operate/upgrades/)). There are no new
settings. Automation reaches the admin API as a service account, a break-glass
CLI enrols the first admin and retires a key when no admin can act, and an
admin can delete an account, which ends every session with its back-channel
logouts. A realm can register a protected resource's scopes, open to any
client the user brings, and `@qauth-labs/resource-guard` advertises the scopes
of every operation. A realm's mail on Resend is tried again when Resend is
busy.

### Added

- **Service accounts for the admin API** ([#522], ADR-019 Decision 7).
  Automation reaches the admin API as a service account of the operator
  realm: a `users` row with no credential, its OAuth client and a row of the
  new `service_accounts` table (migration 0078), which binds the two, names
  the account and switches it. Its admin grants attach to the user row, as a
  person's do. Its client authenticates with `private_key_jwt` only, has the
  `client_credentials` grant only and is DPoP-bound: a token request with an
  assertion and a DPoP proof gets an admin token whose `sub` is the service
  account's user id, not the `client_id`, for the admin API's audience
  alone, with the realm's admin token lifetime (at most 900 seconds) and no
  refresh token. A disabled service account, or one whose account or client
  is disabled, gets no token (`invalid_client`), and its tokens make no
  admin call from the next request on; the admin API also takes its token
  only from its own client. Disabling a service account disables its account
  too, so a token issued before stays refused once it is enabled again, and
  the admin API's `clients.disable` ends every admin token of a service
  account's client it suspends. A service account's client is not deleted
  while the service account binds it (`clients.delete` answers `409`, and the
  foreign key refuses it), and being a service account is a lasting fact of
  the account (`users.is_service_account`, which a trigger keeps): a marked
  account whose binding is gone is refused, never taken for a person's. A
  service account never takes the system client's id, and the system
  client's provisioner never rewrites a service account's client. A service account may file and read approvals
  for its own requests, but never gives one and never counts as one of two
  admins: every approval of its security operations comes from a human
  admin, and a request no human could approve fails closed
  (`approval_unavailable`). Its admin audit rows name the actor kind
  `service_account` and its user id; the events of its operations name it
  as the `client` acting for itself. The host command `pnpm nx run
  auth-server:service-accounts -- create|disable|enable|list` creates one
  with its public keys and built-in role grants, and records each creation,
  disable and enable in the operator realm's admin audit log as
  `serviceAccounts.create`, `serviceAccounts.disable` or
  `serviceAccounts.enable` by the operating-system user (the two new ids are
  reserved security operations of the admin API, beside
  `serviceAccounts.create`); no secret is made or printed
  ([Service accounts](https://docs.qauth.dev/operate/service-accounts/)).
- **The break-glass CLI** ([#602], ADR-019 Decisions 7 and 9). `tsx
  src/break-glass.ts` of the auth server is the way in when no admin can
  act, run on a host that holds the database credentials and the KEK, and
  has exactly two commands: `enrol-admin --realm <name> --role <role>` creates an admin
  account with no password and no credential, its built-in role grant on
  the realm and a one-time enrolment URL on the realm's issuer, printed once;
  `retire-key --realm <name> --kid <kid> --confirm` runs the emergency key
  retirement of `keys:retire`. No command sets a password or imports a key.
  It starts only when `DATABASE_URL` is set and the KEK opens a stored key
  (exit code 4 otherwise), registers no route and never listens, and has no
  Nx target: Nx keeps a task's output on disk, so `enrol-admin` refuses to
  run under Nx. The
  enrolment token is 32 random bytes, stored only as its SHA-256 hash in the
  new `admin_enrolments` table (migration 0079), single use, valid an hour
  by default (`--expires-in`, up to a day), and carried in the URL's
  fragment. The enrolled admin cannot approve another admin's request for 7
  days, by the two-admin rule. Before a run changes anything, and in its
  transaction, it writes an admin audit row of the realm
  (`breakGlass.enrolAdmin` or `breakGlass.retireKey`, actor kind
  `break_glass_operator`, with the operating-system user and uid, the audit
  login uid, the reported sudo user, the host name, the command and its
  arguments) and the new critical `admin.break_glass_used` event, which
  every route that reads the event store sends (the event API, webhooks,
  and SSF streams as `urn:qauth:secevent:break-glass-used:v1-rc.0`; the
  CLI exports nothing to OpenTelemetry); if either fails, nothing changes. The page that turns the URL into a first passkey is
  [#621]
  ([Break-glass](https://docs.qauth.dev/operate/break-glass/)).
- **`@qauth-labs/resource-guard` advertises the scopes of every operation**
  ([#1088], ADR-007). The new `scopesSupported` option, of the core and of
  the Fastify plugin, lists every scope a resource understands, for a resource
  whose operations each need their own scope, such as an MCP server with one
  scope per tool. The guard's RFC 9728 document, which the plugin's metadata
  route serves, lists them as `scopes_supported`, and the credential-absent
  `401` of a call that passes no per-operation scopes names them in `scope`
  (MCP 2026-07-28, "Scope Selection Strategy"); a call that passes some still
  names those and `requiredScopes`. They are advertised, never required: a
  token is checked against `requiredScopes` and the per-call scopes only. The
  option defaults to `requiredScopes` and must hold every entry of it
  (`ResourceGuardConfigError` otherwise), so a guard without it serves the
  same document and challenges as before.
- **An admin deletes an account through the admin API** ([#681], ADR-020
  §3). `DELETE /admin/v1-rc.0/realms/{realmId}/users/{userId}`
  (`users.delete`, experimental) is a security operation with the effect
  `credential-path`: it needs the new permission `users.delete`, which a
  role can grant alone, and an approval, which a service account may file
  and a person gives; its id is reserved. The deletion is immediate and
  runs in one transaction: it locks the account, so nothing is added to it
  until it commits, then ends every session the account holds, browser and
  logout-only alike, through the same path as every session revocation
  ([#624], [#893], [#1144]), each queuing one back-channel logout token per
  client with a logout URI, then deletes the account with its credentials,
  recovery codes, consents, attributes, upstream identities, refresh tokens
  and codes (migration 0080 adds the two functions the admin role locks and
  deletes through; no role deletes an account through a table grant). Its
  access tokens no longer introspect, and the browser that held its session
  signs in again at the next authorization request. It is idempotent by id:
  an id the realm does not hold, whether unknown, deleted already or another
  realm's, answers `204` as a deletion does, changes nothing and records no
  event. A service account's account, and an account that holds an admin
  grant, the caller's own included, are refused with `409`. It records a
  `user.session_revoked` per session it ended, with the new reason
  `account_deleted`, and the new admin event `user.deleted`, sent to Shared
  Signals receivers as RISC `account-purged`; its audit row keeps the
  account's id, creation time and credential types, never an identifier,
  and its approver is shown, and its approval keeps, each credential's
  identifier masked to its first and last character
  ([Accounts](https://docs.qauth.dev/operate/accounts/#delete-an-account)).
  A deployment that applies its database grants by hand grants the admin
  role the new functions and its session grants first
  ([Upgrades](https://docs.qauth.dev/operate/upgrades/#an-admin-deletes-accounts-through-migration-0080s-functions)).

- **A realm registers a protected resource's scopes, open to any client the
  user brings** ([#1087], ADR-007, ADR-019 Decision 7, ADR-020 §3). An MCP
  server whose clients are whatever CIMD or dynamically registered client
  its users bring could not get them its scopes: a CIMD client starts with
  none, a dynamic client keeps only the realm-wide scopes it registered
  with, so the MCP step-up (`403 insufficient_scope`, then authorize with
  the challenged scope) never ended. A realm now holds protected resources
  (the `protected_resources` table, migration 0081): a resource indicator
  (RFC 8707, matched exactly), the scopes it defines with a consent text per
  locale (English always among them) and a `sensitive` flag, and who may ask
  for them, `any_client` or a list of `client_id`s. A scope a registered
  resource defines is granted only when the authorization request names that
  resource, and then to any client the resource is open to, whatever the
  client's own `scopes` hold; asked for without it, or with another, it is
  dropped, and a request that names several resources gets it only when
  each of them grants it, so a token's `aud` and its resource scopes always
  agree. Every other scope keeps the client's list as its ceiling. The user
  still consents, recorded per resource: a first-party client's
  administrative consent does not cover a scope its own list does not hold.
  The token endpoint applies the rule again when it redeems a code and on
  every refresh, so a resource closed since keeps its scopes out of the next
  token; a refresh that still carries a scope removed from its resource is
  refused, as one carrying a scope taken off the client's list is.
  `client_credentials`, token exchange and the JWT bearer grant keep the
  client's own list. The consent page and the
  Interaction API's consent step show the resource's text in the first
  locale of the request's new `ui_locales` parameter it has one for, else
  English. Discovery's `scopes_supported` is unchanged. A resource is
  registered from the seed manifest's new `resources` section (the realm
  file's subset today), and listed, previewed, created, changed and removed
  through the admin API's `resourceServers.*` operations
  (`/admin/v1-rc.0/realms/{realmId}/resource-servers`); every write is a
  security operation of the `token-content` class, with a dry-run diff, and
  needs the new `resourceServers.security` permission, reads
  `resourceServers.read`. Register a resource only once every node runs this
  release: a node of an earlier release grants by the client's list alone
  ([Docker](https://docs.qauth.dev/operate/docker/#registering-a-protected-resources-scopes),
  [MCP quickstart](https://docs.qauth.dev/integrate/mcp-quickstart/#register-the-mcp-servers-scopes)).

### Changed

- **The admin API's audience needs a client that authenticates with
  `private_key_jwt`** ([#522], ADR-019 Decision 7). No client that
  authenticates with a shared secret (`client_secret_basic`,
  `client_secret_post`) or as a public client (`none`) gets the admin
  audience or an admin scope any more, on any grant, whatever its `audience`
  lists: the token endpoint answers `invalid_target` (event reason
  `admin_audience_requires_private_key_jwt`), and the authorization endpoint
  and the consent step refuse the admin audience as a `resource`. The seed
  manifest refuses a `clients` entry that lists the admin audience with
  another method, and a `--rotate` entry for a service account's client. A
  static developer API key of a client that lists the admin audience is
  neither minted nor accepted. **Breaking** for a client set up to get admin
  tokens with a secret or as a public client: give it `private_key_jwt` and
  its public keys before upgrading
  ([Upgrades](https://docs.qauth.dev/operate/upgrades/#service-accounts-and-the-admin-audience-needs-private_key_jwt)).

### Fixed

- **A realm's mail on Resend is tried again when Resend is busy** ([#1093]).
  The Resend SDK answers a refused or failed request as an error result and
  never throws for one, so the provider's retry, which waited for a thrown
  error, never ran: a mail the account's rate limit turned away
  (`429 rate_limit_exceeded`, 10 requests a second per account by default,
  shared by every sender on it), a `5xx`, a `409 concurrent_idempotent_requests`
  or a request that got no answer failed at once, and the person waited for
  a sign-up, verification or reset code that never came. These are now
  tried again up to three times, after 2, 4 and 8 seconds or the longer
  wait a `Retry-After` asks for (up to 10 seconds; a longer one ends the
  send), always with the same idempotency key, so the mail goes out at most
  once. Every other answer is final, the daily and monthly quotas
  (`daily_quota_exceeded`, `monthly_quota_exceeded`) among them. An attempt
  is aborted after 10 seconds and counts as no answer. A failure names
  Resend's status and error name, never its message, which can quote an
  address.

## [0.2.7] - 2026-11-15

A patch release with no breaking change of the stable surface. It has three
non-destructive migrations: 0075 (`sessions.kind` and
`session_refresh_families`), 0076 (`realm_key_denylist`) and 0077
(`deployment_nodes`). A deployment that applies its database grants by hand
grants the new tables before it starts the new version
([upgrade guide](https://docs.qauth.dev/operate/upgrades/)). There are two
new settings, `CONFIG_DIGEST_ROLLOUT` and `SIGNER_SAN`, and
`NEW_FACTOR_WINDOW_DAYS` now takes 0. A node refuses to boot when its
deployment-wide settings differ from those of a running node of the same
release. With split roles, every process signs through the signer over mutual
TLS, and an operator can retire a key in an emergency. A realm's mail is named
after its sender, access tokens carry the client's declared name, a sign-up or
reset session can be ended by back-channel logout, and an address past its
free password failures is no longer locked out by the bot challenge.

### Added

- **A configuration digest check at boot** ([#499], ADR-019 Decision 8).
  Every node takes a SHA-256 digest of its deployment-wide settings, per key
  and over all of them, and compares it with every node seen in the last two
  minutes in the new node list, the `deployment_nodes` table (migration
  0077). A node of the same release whose digest differs refuses to boot,
  and the error names the keys that differ and the running nodes, never a
  value. A node of another release, as during a rolling upgrade, is only
  warned of, and `CONFIG_DIGEST_ROLLOUT=true` turns the refusal into a
  warning for the window of a planned change. Each key of the configuration
  key registry now has a digest class (`shared`, `node`, `secret` or
  `realm-seed`), and a unit test fails when one has none: only `shared` keys
  are compared, never a secret, and a key only some roles read only between
  nodes holding one of them (`KEK_PROVIDER` and the key rotation windows on
  `signer`, the event delivery retries on `delivery`, the admin listener's
  switch and URL on `admin`, the plugin keys on `web` and `admin`, a route's
  own rate limits on `web`, `api` and `admin`). A key that seeds a realm is
  not compared, unless the server still reads it at run time:
  `EMAIL_VERIFICATION_TOKEN_EXPIRY`,
  `EMAIL_VERIFICATION_INVALIDATE_EXISTING_ON_RESEND` and
  `REDIRECT_URI_CUSTOM_SCHEMES` are. The configuration page lists the shared
  keys. The node
  compares read-only before any other boot step writes, and again when it
  joins the list once its boot succeeded, under a lock so that two nodes
  booting at once compare with each other. It marks itself seen every 30
  seconds and leaves the list when it shuts down cleanly or a listener fails
  to bind after it joined; a row not seen for
  two minutes stops counting and is removed at the next boot. Every role
  gains the readiness check `config_digest`, which fails while the node is
  not in the list, or when a row it wrote back after it was removed meets a
  node of its release whose settings differ. No role's database user reads
  or writes the table: every role calls four `SECURITY DEFINER` functions,
  whose times come from the database's clock, and only the database user
  that registered a row marks it seen or removes it. A deployment that
  applies the database grants by hand grants `EXECUTE` on them first
  ([Upgrades](https://docs.qauth.dev/operate/upgrades/#every-node-registers-in-the-node-list)).
- **Emergency key retirement, with a `kid` denylist** ([#551], ADR-019
  Decisions 7 and 9). The operator command `auth-server:keys:retire
  --kid=<kid> --yes` retires a token-signing key that may be compromised at
  once, on a host that holds the database credentials and the KEK. In one
  transaction the key, and its hybrid partner, are marked `compromised` and
  leave the JWKS, their `kid`s go on the new `realm_key_denylist` table
  (migration 0076), a new key signs in place of an active one with no
  pre-publication, every refresh-token family of the realm created or used
  since the key may have signed (its activation time less the activation
  delay) is revoked, a critical `key.emergency_retired`
  event names each `kid` (an admin event and an SSF security event), and the
  run is recorded in the realm's admin audit log as `keys.retire` by the
  operating-system user. Then the realm's browser sessions used since then are
  ended, with back-channel logout; running the command again for a key
  retired already ends them again, changes no key, and is recorded and
  announced too. Every node keeps a copy of the denylist, read every 2
  seconds, mostly through a 5-second Redis snapshot, and from the database at
  least every 8 seconds and whenever Redis has none or does not answer; only
  a database read takes a `kid` off the copy. Every token verification checks
  it once the signature verified, an expired token's included, so
  introspection answers `active: false` and userinfo `401`, and the signer and
  the JWKS drop the key, within 10 seconds on every node rather than after the
  60-second key refresh. When the retiring host cannot write to Redis, that
  takes up to 13 seconds while the database answers each node within 5
  seconds. A node that cannot read the denylist for 30 seconds refuses every
  token. In the key library, `retireNow({ realmId, kid,
  approval })` runs only under an `ApprovedOperation` of `keys.retire`, for
  the SHA-256 of the canonical record `{ op, realm, kid, requester, nonce }`;
  only `token_signing` keys are retired this way. No admin API route starts it
  yet.

- **The signer service: roles sign through the signer over mutual TLS**
  ([#497], ADR-019 Decision 9). A process that holds `signer` while the roles
  are split serves the signer on its internal listener, one `POST` route per
  operation under `/internal/signer/v1-rc.0/`, and every process without the
  signer calls it through a remote signer with the in-process signer's
  interface: `api` issues tokens, `web` signs its cookies and wallet requests,
  and `delivery` signs its webhooks and event tokens with no KEK and no key
  variable. The signer takes the caller's role from its certificate's SAN in
  `INTERNAL_PEER_ROLES` and holds each call to that role's grant: only `web`
  gets the cookie keys, and `api` gets what it needs of them without them,
  keys derived from the cookie key for its failure ladder and emailed-code
  digests and a signer-side check of the session cookie at `/auth/logout`, so
  `api` signs in, verifies and signs out with no cookie key; `web` opens the
  secrets sign-in needs (TOTP, upstream and plugin client secrets, mail
  transport secrets) and signs upstream client assertions, so every sign-in
  works on a split deployment. Each refusal is
  logged and counted in the new
  `qauth_signer_refusals_total{role,operation,reason}`. Calls are capped at
  64 KiB, or 2 MiB for claims, messages and data (`413`); each peer
  certificate at 2,000 tokens a second after a burst of 4,000, a token per
  16 KiB of body, and 128 calls in flight (`429`); and the internal listener
  at 256 connections per peer certificate. The caller
  gives each attempt 2 seconds, tries a read or a decryption once more, and
  answers at once for 5 seconds after 5 outages in a row, then recovers by
  itself; while the signer is down, what signs answers `503` and the JWKS,
  token verification, `/userinfo` and introspection keep working, as they read
  the realm's published keys. The new `SIGNER_SAN` names the SAN the signer's
  certificate must hold: `SIGNER_URL`'s host name when unset, required when
  that host is an IP address. A process without the signer that holds two
  roles warns at boot, since it calls as the one role its certificate maps
  to. [Service roles](https://docs.qauth.dev/operate/service-roles/#the-signer-service)
  has the details and a deployment with every role apart.
- **Access tokens carry the client's declared `client_name`** ([#1148]),
  beside `client_id`, so a resource server can name the app or agent to the
  person instead of showing an opaque id. It is the name the client
  declared, which QAuth did not verify: show it as declared, as the consent
  page does (ADR-019 Decision 6). It is cleaned and cut to 64 characters as
  the consent page shows it. ID tokens and introspection are unchanged.
- **A realm can turn the new-factor window off** ([#1143]).
  `accounts.newFactorWindowDays` (and `NEW_FACTOR_WINDOW_DAYS`, which seeds
  it) now takes 0. With 0, a passkey or authenticator app bound after a
  sign-in that proved only the password counts at once: the password alone
  no longer signs in or removes it. The owner can then no longer undo, with
  the password alone, a factor that an intruder with the password bound.
  The default stays 7 days. A realm that already booted changes it through
  the policy update, a security operation.
- **A sign-up or a password reset leaves a logout-only session**
  ([#1144], ADR-017 Decisions 8 and 10, amended 2026-11-15). A
  registration or a reset that finishes an authorization request still signs
  nobody in, and its code still carries no `amr`, `auth_time` or `acr`. But
  its ID token now has a `sid`, the id of a session no browser holds and
  that never satisfies an authorization request. "Sign out everywhere", a
  later reset, disabling the account, ending it on the account page (shown
  as "A sign-up" or "A password reset") and RP-initiated logout with that ID
  token end it. Each ending sends a logout token naming it, so an app that
  sets `backchannel_logout_session_required` no longer keeps the session a
  sign-up started. It ends at the session lifetime; the realm's idle limit
  does not apply, since no browser uses it. Ending it alone revokes the
  refresh families its codes started. Migration 0075 adds `sessions.kind`
  and the `session_refresh_families` table, which links such a session to
  its families; refresh rows still name no session. It rewrites no table,
  and the previous release keeps working on it during a rolling upgrade.

### Changed

- **The sign-in page and the account pages name the realm's host.** Their
  headings said only "QAuth", so a person with accounts on several QAuth
  servers could not tell whose account it was. The sign-in page now says
  "Sign in to auth.example.com" and the account overview "Your account on
  auth.example.com", where `auth.example.com` is the host of the realm's
  issuer; every account page's title carries it too. A realm has no display
  name or logo yet; the brand settings bring them ([#695]).

### Fixed

- **An address past its free password failures is no longer locked out by
  the bot challenge** ([#1147]). When the address arrived as an identifier
  answer, with no `login_hint`, the challenge it made due was offered, but
  its answer named no address, so it was never checked and the identifier
  step raised the challenge again, without end: neither the password step
  nor "Forgot your password?" was reached. A challenge the engine offered
  stays due until it is answered, so its answer is checked, and a right one
  lets the address through to the password step.
- **A realm's mail is named after its sender, not QAuth.** Since 0.2.6
  every mail showed QAuth's name and logo, and the verification and
  "account exists" mails said "QAuth" in their text, even for a realm that
  sends as another name (`mail.fromName`, seeded by `EMAIL_FROM_NAME`). The
  mail now takes the realm's sender name: the name its `From` header
  already shows names the header, the text and the footer. QAuth's mark
  shows only for a realm whose sender name is `QAuth`, the default. A realm
  has no display name or logo of its own yet; the brand settings bring them
  ([#695]).
- **QAuth's logo in a mail reads in dark mode.** The wordmark's black letters
  vanished on the dark background of a mail client's dark mode (Gmail on
  Android). The mail now carries the mark alone, which has no black, and
  writes the name beside it as text, which the client recolours like the
  rest of the mail.

### Security

- **The seed issues and prints no secret for a `private_key_jwt` or public
  client** ([#1138]). `db:seed-oauth-clients` issued a secret for every
  `clients` entry, whatever its `token_endpoint_auth_method`, stored its hash
  and printed it under "Store these plaintext secrets securely", on creation
  and on every `--rotate`. The auth server refuses that secret while the
  client's method is `private_key_jwt` or `none`, but the admin API's
  `clients.update` may change the method and leaves the hash as it is:
  switched to `client_secret_basic`, the client would accept a secret that
  had sat in terminals and logs since the seed. Such an entry now gets the
  hash no secret matches that the admin API, the system client and CIMD
  clients already hold, and the report names it on one line,
  `<client_id>: created, no secret (authenticates with private_key_jwt)`,
  with no `secret:` or `fingerprint:` line. An entry with
  `client_secret_basic`, `client_secret_post` or no method gets its secret as
  before, in the same block. **If 0.2.6 or earlier seeded a
  `private_key_jwt` or `none` client, run its entry once more with
  `--rotate`:** the rotation replaces the hash, and the secret printed then
  verifies nowhere.

## [0.2.6] - 2026-11-15

A patch release with no breaking change, no migration and no new setting.
Every mail the server sends now has QAuth's look, and a realm that set no
brand shows QAuth's logo, carried in the mail itself, so opening a mail
fetches nothing. The key library can rotate a realm's key before it is due,
under an approval of that rotation; no route calls it yet. CI
refuses a migration that would break the previous release.

### Added

- **Manual key rotation, as a security operation** ([#544], ADR-019
  Decisions 7 and 9). The key library's `rotateNow` starts a rotation of one
  of a realm's rotating key purposes before it is due: it creates the `next`
  key at once, published at once, with its hybrid companion when hybrid
  signing is on. The key carries the moment it may sign as its `activate_at`,
  and the scheduled rotation switches to it then: once it has been published
  for `KEY_PREPUBLISH_DAYS`, however much of the active key's period is left.
  Any other `next` key (the job's own, or one `auth-server:keys:create
  --status next` made) still waits for the period too. A `next` key that waits
  already is returned, on its own schedule, and no second one is made. It
  runs only under an `ApprovedOperation` of `keys.rotate`, an interface the
  admin API's approvals implement: a call without one does not compile and is
  refused at run time. The approval is consumed in the transaction that
  creates the key, for the SHA-256 of the canonical record `{ op, realm,
  purpose, scope, requester, nonce }` in its RFC 8785 form, and consumes
  itself only for the record it rebuilds from what its approver approved. An
  audit hook is called once per operation with the actor and the approval
  id, and an event hook for each key created. No route calls it yet: the
  admin API route, whose approval implements the interface, and the
  break-glass CLI come later, and a key variable that holds a new signing key
  keeps replacing the stored key at boot until emergency retirement ([#551])
  ships too.

- **KEK rotation: re-wrap every stored key under a new KEK** ([#545],
  ADR-019 Decisions 7 and 9). The operator command `auth-server:keys:rewrap`
  moves the stored keys from the old key-encryption key to the new one without
  an outage. On a host that holds both, the new KEK as `KEK` and the old one as
  `KEK_PREVIOUS` (or a key service adapter that opens both), `keys:rewrap
  --from=<old kek_ref>` unwraps each key's data key under the old reference and
  wraps it under the KEK the host wraps under (or `--to`); the encrypted
  material, its IV and `aad_version` are not touched, and each new wrap is
  checked to open to the same data key before it is written. One key moves per
  write, which matches only the row as it was read, so a run that stops can be
  run again and resumes, and two hosts at once never write over each other.
  Signing and verification go on throughout on signer nodes that hold both
  KEKs. The command prints the stored keys per `kek_ref`, with whether the host
  opens a key of each one; it says when it is safe to remove `KEK_PREVIOUS`,
  and exits `3` without saying so while any key is on a reference other than
  the new one (a mistyped `--from` included) or did not open. `--status` prints the counts
  alone. In the key library, `rewrapAll({ from, to })` runs only under an
  `ApprovedOperation` of `kek.rotate`, consumed with the audit hook before any
  key moves, for the SHA-256 of the canonical record `{ op, from, to,
  requester, nonce }`: the admin API's start will need its approvers'
  approval, and the command, on a host that already holds both KEKs, makes one
  of its own by the operating-system user, and records the run in the admin
  audit log of every realm that holds a key (actor `break_glass_operator`), in
  that transaction, so nothing moves unrecorded. No admin API route starts it
  yet.
  The realm keys repository gains `countByKekRef`, `listByKekRef` and
  `replaceWrappedDek`; none of them reads wrapped material.

- **A migration policy check** ([#473], ADR-018 §5). CI now refuses a
  migration added since the last release tag that drops a table, column or
  constraint, changes a column's type, renames, truncates or deletes rows,
  sets or adds a `NOT NULL` column with no default, drops with `CASCADE`, runs
  SQL it cannot read, or raises an exception at migration time, the
  precondition that made migration 0011 a manual step. It
  also refuses any change to a migration a release has shipped, and a journal
  that does not only grow, with each new entry dated after the one before.
  Until 1.0 a refused statement passes when
  `libs/infra/db/drizzle/policy-exceptions.json` lists it with a reason and
  an issue; the list starts empty, and once its `frozen` flag is set, by the
  1.0 release candidate, it may not grow. The target is
  `infra-db:migration-policy`, which the affected typecheck leg runs, with
  the exceptions in the job summary. The new
  [migration policy](https://docs.qauth.dev/extend/migration-policy/) page
  says how to write a change as expand, then switch, with no drop within
  1.x.

### Changed

- **Mail in QAuth's design system.** Every mail the server sends, the engine
  mail and the registration verification and "account exists" mails alike,
  now has the look of `@qauth-labs/ui` in place of a stock template: a square
  card with a hairline edge on the muted page, Instrument Serif for the
  heading, DM Sans for text, JetBrains Mono for a code, and the terracotta
  primary for a button. Mail clients read no OKLCH and seldom load web fonts,
  so the colours are the light-mode tokens as `#rrggbb` (an auth-server test
  checks each against its token) and each face falls back to the nearest
  system one. A realm that set no brand shows QAuth's logo, carried in the
  mail as an inline image (`cid:`) rather than loaded from a server, so
  opening a mail fetches nothing. A realm named otherwise shows its name, or
  the logo it uploaded. The default mail brand's colours change with it, from
  `#2563eb` on `#f6f9fc` to `#b44723` on `#f5f5f4`. `EmailOptions` gains
  `inlineImages`, which the SMTP and Resend providers send as inline parts.

## [0.2.5] - 2026-11-14

A patch release with no breaking change. A deployment can now seed each
realm's ceremony app error page from `CEREMONY_APP_ERROR_PAGE`, and the first
boot fills it once in every realm 0.2.4 left at `null`; the realm policy
schema moves to `1-rc.2`. Keys rotate on a schedule: from the first start, the
`signer` role's `key-rotation` job publishes each realm's next key and
switches to it, with an overlap. A realm can make a second admin's approval
mandatory for the operations it lists. Migration 0074 adds a database
function, which the `web`, `api` and `admin` database users execute, and the
signer's database user writes events; a deployment that applies its grants by
hand applies them before the upgrade (see the upgrade notes).

### Added

- **A realm can make a second admin's approval mandatory** ([#521], ADR-019
  Decision 7, ADR-020 §4). The operations a realm lists in its
  `admin.twoAdminMandatoryOperations` policy now need two approvals: the
  requester's own step-up and one from another admin. While that list is not
  empty, so do the self-protecting operations (creating an admin, granting or
  removing an admin role, changing or deleting a custom role, changing an
  admin's credentials, identifier or contact address, and a realm import;
  reserved, registered by the admin console work) and every change to the
  list but an addition: one admin can add an operation, never remove one. On
  the operator realm a self-protecting operation needs a second admin while
  any realm's list is not empty. The second approver must be a different
  human account that held `approvals.approve` on the realm before the
  request, was not created or granted a role and had no credential,
  identifier or contact address change in the 7 days before it, whoever made
  the change, and approves with a credential not registered to the requester.
  The automatic password disable does not count as a change. Filing an approval answers `twoAdmin`
  (`recommended` or `mandatory`) and `eligibleApprovers`. Where the second
  approval is mandatory and no admin is eligible, filing and the call answer
  `409 approval_unavailable`, a new problem code, and nothing runs; the
  [security operations](https://docs.qauth.dev/reference/security-operations/#when-no-admin-can-approve)
  page has the runbook. Every approval in the admin events names the account
  that made its approver an admin. Migration 0074 adds the database function
  that records a change; it rewrites nothing.

- **Keys rotate on a schedule, with an overlap** ([#542], ADR-019 Decision 9).
  A new `key-rotation` job on the `signer` role rotates every realm's token
  signing, event signing, cookie, data-at-rest, OID4VP response and agent
  wrapping keys. Once the active key has served `KEY_ROTATION_PERIOD_DAYS`
  (90) less `KEY_PREPUBLISH_DAYS` (7), it creates and publishes the `next`
  key; once the period has run and the `next` key has been published for the
  whole window, it switches. A retired key stays published and verifying for
  `KEY_RETIRED_RETENTION_DAYS` (14), or longer while a token, cookie or
  ciphertext it made may live: a cookie key for the realm's longest browser
  session, a data-at-rest key for good. A hybrid pair switches in one
  transaction. The switch is written two key-cache refresh intervals ahead,
  so every process verifies with a new key before any signs with it. A job
  that was down creates the `next` key and waits the whole window; many nodes
  rotate once. Each step writes a `key.next_created` or `key.rotated` admin
  event. The three settings are advanced keys of the configuration registry,
  and a period shorter than the pre-publication window refuses the boot. The
  signer's database user may now write events; the grants map applies it at
  deploy.

- **The environment seeds a realm's ceremony app error page** ([#1118],
  ADR-019 Decision 7). A realm's `ceremonyApp.errorPage` ([#1106]) could be
  set only through the admin API's policy update, after the first boot, and a
  deployment that runs no admin listener could not set it at all, since no
  first admin can be enrolled yet ([#602]). The new `CEREMONY_APP_ERROR_PAGE`
  seeds it for a new realm, and for a realm whose stored policies lack it, as
  `PASSKEY_OFFER_AFTER_SIGN_IN` seeds its policy. 0.2.4 stored `null` in
  every realm it booted, so the first boot of this release fills that `null`
  from the key, once; after that the realm row owns the policy, and a later
  change of the key changes no realm (for the default realm, the boot warns
  that the key differs from the stored value). Unset or blank seeds `null`,
  which keeps the auth server's own pages. A value the policy refuses,
  anything but a path under `/ui/` of unreserved characters with no query or
  fragment, stops the boot, naming the key. The realm policy schema version
  is now `1-rc.2`. The configuration, realm policies, hosted UI and upgrades
  pages say so. **Upgrading:** the first boot of this release stores every
  realm's policies upgraded to `1-rc.2`, and a realm whose
  `ceremonyApp.errorPage` is `null` takes `CEREMONY_APP_ERROR_PAGE` when the
  key is set. That includes a realm whose `null` an admin set on purpose
  through the admin API: if you meant it, leave the key unset for that boot,
  or set the policy back to `null` afterwards. A stored path is kept. Give
  every node the same value for that boot; the first node to boot writes it.
  During a rolling upgrade a 0.2.4 node reads the filled page, as it reads any
  document of a later version, and refuses to write the policies (a policy
  update through it fails) until it is replaced; a realm it creates stores
  `null` under `1-rc.1`, which a 0.2.5 node reads as the key's page and its
  next boot stores so.

- **The docs list QAuth's Apple plugin** ([#1076]). `@qauth-labs/plugin-apple`
  `0.1.0`, a preset plugin in its own repository, is in the provider plugins
  table of the published images page, with its redirect URI. It needs QAuth
  `0.2.4` or later, whose signer imports the key Apple issues, and the page
  links the operator's steps for that key.

### Removed

- `@qauth-labs/server-jwt` no longer exports `exportPublicKeyPem` ([#359]).
  It exported a key with `jose`, which fails for every private key `jose`
  imports, since those are not extractable: the trap behind the boot failure
  without `JWT_PUBLIC_KEY`. Nothing called it. Use
  `derivePublicKeyPemFromPrivate` to derive a public key from a private-key
  PEM.

## [0.2.4] - 2026-11-14

A patch release that carries a breaking change, as a 0.x release may (see the
**Action for operators** under Removed): a deployment that sets
`PQC_TOKEN_DELIVERY=self-contained` or `PQC_SELF_CONTAINED_ACK` no longer
boots. A relying party's own ceremony app can now draw every ending of a
sign-in, the provider callback's refusals included, and a realm can name the
ceremony app's error page. The account API serves the sign-in methods, the
password change, passkeys, the authenticator app, recovery codes and sessions,
so a backend can draw its own account pages. The admin API manages every
client of a realm. The owner can undo a factor bound after a password-only
sign-in, disabling an account ends what it holds at once, and a provider-issued
client-assertion key can be imported. The `api`, `web`, `admin` and signer
database users get new grants; see the upgrade notes.

### Added

- **The account API lists the sessions and signs out everywhere** ([#1110],
  ADR-017 Decision 8, ADR-019 Decisions 3 and 7, ADR-020 §3). A backend that
  draws its own account pages can now call `GET /account/v1-rc.0/sessions`
  (the user's live sessions, most recently used first, each with a device
  label read from its user agent, when it started and was last used, and
  `current` on the one the token's `sid` names),
  `DELETE /account/v1-rc.0/sessions/{sessionId}` and
  `POST /account/v1-rc.0/sessions/end-all` (an optional `keepCurrent` keeps
  the token's own session), as the account contract states them, on the
  session service and the hosted account page's logic. Ending a session
  stops its cookie, ends the refresh-token families its sign-in opened and
  sends a back-channel logout token to each app it signed in to; signing out
  everywhere ends every session and revokes every unredeemed code and
  refresh-token family of the user. None needs a fresh sign-in, and each
  takes an act-chain token. Another user's session is `404`. Ending one
  session on the hosted account page now ends its refresh-token families too.
  The OpenAPI document marks a request body optional where the route takes
  none, as on this operation and the wallet link start.
- **The account API manages the authenticator app and the recovery codes**
  ([#1109], ADR-017 Decision 8, ADR-020 §3, ADR-019 Decision 7). A backend
  that draws its own account pages can now call
  `POST /account/v1-rc.0/totp/enrollment` (a new secret, answered once as
  text and as an `otpauth://` URI), `POST /account/v1-rc.0/totp/enrollment/confirm`
  (binds it only after a valid first code, else `invalid_code`, and answers
  the account's first recovery codes once), `DELETE /account/v1-rc.0/totp`,
  `GET /account/v1-rc.0/recovery-codes` (how many are left, never the codes)
  and `POST /account/v1-rc.0/recovery-codes/regenerate` (a new set, answered
  once, which stops the old one), as the account contract states them, on
  the sign-in engine's and the hosted account page's logic. The changes need
  a fresh sign-in and refuse an act-chain token; a verified account binds its
  first second factor with no mailed code, an unclaimed one binds none, an
  app bound after a password-only sign-in is new for the realm's window, and
  removing the last second factor the realm requires answers
  `second_factor_required`. No secret, code or URI is logged, and every
  answer carries `Cache-Control: no-store`. The contract's `emailCode` is now
  always `not_required`. The `api` role's database user gets `INSERT` and
  `UPDATE` on `user_recovery_codes` (see the upgrade notes).
- **The account API manages passkeys, and an authorization request can add
  one** ([#1108], ADR-020 §1 and §3, ADR-017 Decision 8, ADR-019 Decision 7).
  A backend that draws its own account pages can now call
  `GET /account/v1-rc.0/passkeys` (each passkey's nickname, creation time,
  last use and whether it syncs, newest first, by cursor),
  `GET /account/v1-rc.0/passkeys/{passkeyId}` (with its `ETag`),
  `PATCH /account/v1-rc.0/passkeys/{passkeyId}` (a rename, as a JSON Merge
  Patch under `If-Match`) and `DELETE /account/v1-rc.0/passkeys/{passkeyId}`,
  as the account contract states them, on the hosted account page's logic.
  The rename needs no fresh sign-in; the removal needs one with the
  account's strongest factor or a recovery code, takes the password alone
  for a passkey still new, and answers `last_credential` and the new
  `second_factor_required`; both refuse an act-chain token. Because a
  passkey belongs to the realm's host, a console adds one by sending the
  person to the authorization endpoint with the new
  `qauth_action=setup_passkey`: only a client whose audience lists the
  account API may ask, the person signs in again whatever session the
  browser has, the hosted pages ask for the passkey, and the code returns
  to the client's redirect URI. The `api` and `web` roles' database users
  get `DELETE` on `user_credentials`, which every removal and unlink needs,
  and `api` gets `DELETE` on `user_recovery_codes` (see the upgrade notes).
- **The account API reads the sign-in methods and changes the password**
  ([#1107], ADR-020 §3, ADR-017 Decision 8, ADR-019 Decision 7). A backend
  that draws its own account pages can now call
  `GET /account/v1-rc.0/sign-in-methods` (whether a password is set and when,
  the passkey count, whether TOTP is on, the recovery codes left, the linked
  accounts, whether there is a contact address, and the factor a fresh sign-in
  must hold) and `POST /account/v1-rc.0/password/change`, as the account
  contract states them. Both run on the hosted account page's logic. The
  change needs a fresh sign-in with the account's strongest factor, refuses an
  act-chain token, counts a wrong current password on the failure ladder
  (`invalid_current_password`), applies the realm's password policy and breach
  list (`weak_password`, whose `reasons` now include `breached`), ends the
  account's other browser sessions and its refresh tokens while keeping the
  session the token names in `sid`, records `user.password_changed` with the
  calling client and sends the "password changed" notice. A password set from
  now on records its set time in its credential (`password_set_at`); one set
  before reads `changedAt: null`. Every account API answer now carries
  `Cache-Control: no-store`, errors included, as the contract states. The
  `api` role's database user gets `SELECT` on `user_recovery_codes` and
  `DELETE` on `user_required_actions` (see the upgrade notes).
- **A factor bound after a password-only sign-in is new for a window, and the
  owner can undo it with the password** ([#1064], ADR-017 Decision 8, ADR-020
  §3). Since [#1052] the first passkey or TOTP of a verified password-only
  account binds without a mailed code, so someone who knew only the password
  could bind a factor of their own and the owner's reset could not pass it. A
  passkey or authenticator app bound after a sign-in that proved only the
  password is now _new_ for the realm's `accounts.newFactorWindowDays`
  (default 7, from 1 to 30; `NEW_FACTOR_WINDOW_DAYS` seeds it). While new it
  signs in as usual, but the downgrade rule, the TOTP owed after the first
  factor, a reset, a forced password update and the fresh authentication a
  change needs read the account without it, and the password alone, after a
  fresh sign-in, removes it. Removing it ends the sessions whose sign-in bound
  or proved it, revokes their refresh-token families and unused authorization
  codes (ended sessions' too, while `SESSION_RETENTION_DAYS` keeps them),
  deletes the account's recovery codes, which the binding may have shown to
  whoever bound it, ends every sign-in in progress of the account, and
  records `user.credential_removed` with `whileNew`. After the window it is a
  full factor. A factor bound after a sign-in that proved a settled factor
  beyond the password is never new, and a recovery code counts as one, in a
  reset or a forced password update too, only on an account that holds no
  new factor. Changing the window either way is a
  security operation (`credential-path`). The owner learns of every
  binding through the account's own channels: `user.credential_added` and
  `user.credential_removed` now name the authenticator (`platform`,
  `roaming` or `app`) and go to every Shared Signals stream subscribed to the
  user as a CAEP `credential-change` ([#410]); the account page shows the
  binding to the account's other sessions, with "Not you? Remove it" while
  the factor is new; mail is one more channel. Migration 0072 adds
  `user_credentials.new_until` and `sessions.new_credential_ids` without
  rewriting either table; a factor an older release binds is never new.
- **A realm can turn off the passkey offer after a password sign-in**
  ([#1083], ADR-017 Decisions 4 and 8, ADR-020 §3). With passkeys on
  (`WEBAUTHN_ENABLED`), the sign-in engine offers to add a passkey
  (`webauthn_create`, `optional: true`) after a password sign-in of a
  verified account whose only factor is that password ([#651]). A realm that
  adds passkeys from the account page only had no way to stop it: a ceremony
  app had to draw the page or decline it with a script. The new realm policy
  `passkeys.offerAfterSignIn`, on by default, says whether the offer is
  made; off, a password sign-in completes with no `webauthn_create` step, and
  an answer to an offer made before the switch binds nothing. A passkey the
  person adds from the account page ([#844]) still runs. The new
  `PASSKEY_OFFER_AFTER_SIGN_IN` seeds it for a new realm, and for an existing
  realm at the first boot of this release; after that the realm row owns it.
  The server reads it from the realm row on the round that would make the
  offer. No change of it is a security operation: it changes neither which
  credentials can sign in nor what a token says.
- **The Interaction API contract states the built-in proof of work, and how a
  replacement ceremony app gets a typed client** ([#1082], ADR-017 Decision 7,
  ADR-019 Decisions 5 and 6). A replacement app ([#618]) could not pass the
  bot challenge without reading QAuth's source: the `captcha` step's `pow`
  params named a `challenge` and a `difficulty`, and nothing said what is
  hashed. The step's description and its `pow` params in the published
  contract (`/interaction/v1-rc.0/openapi.json`) now state the rule: the
  answer is a nonce of 1 to 16 ASCII digits with no sign and no leading zero,
  and the engine accepts it when the SHA-256 digest of the UTF-8 bytes of
  `<challenge>:<nonce>` starts with at least `difficulty` zero bits. The
  step's example answer is now a solution of its puzzle. A new shared test
  vector file, `test-vectors/interaction/proof-of-work.json`, holds the rule's
  edges, and both the engine's check and the reference solver run it. The
  Interaction API reference says how a replacement app gets its client: it
  generates one from the published document. QAuth's own client and solver
  stay internal to the reference ceremony app, not published as a package; the
  SDKs QAuth publishes are those of ADR-018 §6. The check itself did not
  change.
- **A sign-in can turn into a registration and back** ([#1079], ADR-017
  Decision 8, ADR-019 Decision 6, ADR-020 §3). With the Interaction API on,
  the first step of an authorization request's sign-in offers the `register`
  path marker, "Create an account", while the realm allows sign-up
  (`accounts.allowSignUp`), the client's `hosted_flows` name `register` and
  the request carries no `max_age` and no `prompt=login`: the rules of
  `prompt=create`, but for the `openid` scope. It is offered before anyone is
  named and reads no account. Answering it starts the registration
  `prompt=create` starts, in the same interaction and for the same request,
  the bot challenge first where it is required, and the registration ends in
  a code for that request. The registration's address step offers the
  `sign_in` marker, "I have an account", back to the sign-in until the
  address is given. The rules are read on every round, so a marker answered
  once they no longer hold is refused with `invalid_answer`. A sign-in to link
  an upstream account ([#670]) offers neither. Both steps are in the published
  Interaction API contract (`/interaction/v1-rc.0/openapi.json`); the FiPA
  endpoint does not serve them.
- **The admin API manages every client of a realm** ([#632], ADR-020 §3,
  ADR-019 Decision 7, ADR-012, experimental routes). Under
  `/admin/v1-rc.0/realms/{realmId}/clients`, `clients.list` lists every
  client of the realm, whoever owns it, with a search on its `client_id` or
  name, and `clients.get` reads one with its `ETag`; the developer API still
  lists a developer's own clients only. `clients.create` registers a client
  no developer owns, provisioned by the operator, answering its secret once;
  `clients.update` takes a JSON Merge Patch, `clients.preview` answers what
  that patch would change and need (the `AdminChangePreview` of [#589]),
  `clients.delete` deletes the client, `clients.disable` suspends it and
  `clients.enable` lifts the suspension. Three permissions, `clients.read`,
  `clients.write` and `clients.security`, back them. An update is classified
  field by field from a table that gives every member of the client
  representation a class, so a member added without one fails the build:
  the redirect URIs, the post-logout redirect URIs, the authentication
  method and keys, first-party trust ([#631]), the verified domain, the
  agent fields, an added grant type or `qauth:` scope, a back-channel
  logout URI, a laxer environment, PKCE or DPoP switched off and a longer
  token lifetime are security changes, which need `qauth:admin:security`
  and an approval; the rest, a stricter environment included, are writes. A
  patch of both needs both scopes. Any change of a client that holds a
  `qauth:admin:*` scope is a security change, and so is a scope added to a
  `client_credentials` client with no scope list of its own. Registering,
  deleting and re-enabling a client are security operations; suspending one
  is a write, unless it holds an admin scope, and names the client's `ETag`.
  An approver is shown every change whole, a list one entry per line: a
  security change that cannot be answers `422` before it is filed. A CIMD
  client is read-only: a change, its preview and a deletion answer `409`,
  naming its document. No answer carries `client_secret_hash`. A client may
  now have token lifetimes of its own, shorter than the realm's
  (`oauth_clients.access_token_lifespan_seconds` and
  `refresh_token_lifespan_seconds`, migration 0071, NULL for the realm's):
  the token endpoint and the password login issue the shorter of the two.
  `client.created` gains the registration `admin_api`, and the client
  events name the admin as their actor. The admin role's database user may
  now insert, update and delete `oauth_clients` rows and revoke refresh
  tokens (removing first-party trust revokes a client's refresh tokens),
  and the `admin` role builds the password hasher. The new **Clients**
  page of the operator guide describes the routes.

- **The docs list QAuth's provider plugins** ([#1074], [#1075]).
  `operate/images` names each plugin in its own repository (GitHub, Google
  and Microsoft) with its package and the redirect URI to register at the
  provider. `extend/auth-method-contract` links the two preset plugins beside
  the GitHub one.

- **A provider plugin's client-assertion key can come from the provider, and
  the signer reads whose client it signs for** ([#1073], ADR-019 Decisions 9
  and 12). Sign in with Apple accepts a client secret only when the key it
  issued signed it, and the signer could neither hold that key nor say whose
  client it signed for: its repository store found no upstream client, so no
  client assertion was ever signed. The admin API's `plugins.keys.import`
  takes the provider's private key, sealed with `secrets.seal`, under the
  provider's key id, checks it against the algorithm the realm's configuration
  of the plugin asks for (ES256 for Apple), and hands it to the signer, which
  seals it under the KEK like a generated key; a second key waits as `next`
  until `plugins.keys.activate` switches to it, as soon as the switch is
  approved: the provider already holds the key's public half, so no
  pre-publication window applies.
  Both are security operations under `plugins.security`, and no response,
  approval display, audit row or log line holds the key. A preset's
  `signed_client_secret` takes `assertionIssuer` (at most 255 characters,
  such as Apple's Team ID), an additive change to `qauth-auth-method/1-rc.0`
  that `checkUpstreamOidcPreset` checks. `plugins.update` and
  `plugins.enable` store the client id, the assertion issuer and the
  algorithm a preset makes for the realm's config beside it (migration
  0073), and the signer reads them, or a generic `oidc_*` provider's own
  row, with column grants that show it nothing else. A plugin enabled before
  this release has no record until it is configured again (an enable of a
  plugin already on writes nothing). The
  keys page of the operator guide gives the steps for Apple. There is no
  command or realm-file path for the import: a realm file never carries a
  secret value (ADR-019 Decision 11).

### Changed

- **Disabling an account ends what it holds at once, and each of its sessions
  is signalled; a client's suspension ends its tokens for good** ([#893]).
  Since [#748] a disabled account's sessions and tokens were refused at their
  next use, but nothing ended them: no Shared Signals receiver heard of the
  sessions, and the refresh tokens stayed live rows that related the user to
  receivers. `db:disable-user` now ends, in the disabling transaction, the
  account's browser sessions (each client a session signed in to with a
  back-channel logout URI is sent a logout token), its refresh tokens
  (`account_disabled`) and its unredeemed authorization codes, and records a
  new admin event, `user.session_revoked`, for each session it ended, which
  the SSF transmitter sends as a CAEP `session-revoked` naming the session,
  beside the RISC `account-disabled` of `user.disabled`. The refusal at next
  use stays the authority, for what the transaction does not see and for an
  account disabled by hand, which still ends nothing at once and sends no
  signal. Suspending a client, with `db:suspend-oauth-client` or the admin
  API's `clients.disable`, now revokes every refresh token the client holds
  (`client_suspended`) and spends its unredeemed codes in the same
  transaction, so lifting the suspension brings none of them back; lifting
  one with the tool or `clients.enable` revokes what a suspension by hand, or
  one made before this release, left. Disabling a realm by hand stays a
  pause: enabling it again brings back what it held. `operate/accounts` and
  the SSF transmitter guide say what each switch ends and sends.
- **The sign-in that links an upstream account may go through a provider the
  account already holds** ([#1080], ADR-020 §3, ADR-017 Decision 4). An
  account made through one upstream provider holds no password and, until its
  owner adds one, no passkey, so it could never link a second provider. The
  sign-in to the account an identity joins ([#670]), after "I already have an
  account" at the `upstream_link` step, from `qauth_link` or from the hosted
  account page, now offers the realm's upstream providers beside its first
  step, never the one being linked. Such a provider proves the account only
  through an identity the account already holds: one no account holds signs
  in to nothing and creates nothing, recorded as `user.sign_in_failed` with
  the reason `unknown_identity`, and no account is ever found by an email
  address. A passkey the account holds is still asked for after the provider,
  and the MFA policy still applies. The identity joins the account only once
  that sign-in completes, in the same browser and interaction, as before. The
  owner is mailed at the address of the account's password, as after every
  link; an account with no password, such as one made through a provider, has
  the security log alone. The published descriptions of the `upstream` and
  `upstream_link` steps and of `user.upstream_linked` say so.
- **The ceremony page reads a provider's refusal, a refused link and a
  restarted sign-in from the interaction** ([#1081], ADR-019 Decisions 5 and
  6, ADR-020 §3). With the Interaction API on, a replacement ceremony app
  could not draw three outcomes, which reached only the auth server's own
  pages, in English, or nothing. A cancel, `access_denied` or another error
  at an upstream provider now sends the browser back to the ceremony page,
  whose step read makes the `upstream` step current with the new errors
  `provider_declined` or `provider_error` and names the provider in its
  params (`error_provider`), beside the other ways in; nothing reaches the
  client. A refused link ([#670]) comes back as the `upstream_link` step with
  its reason as `error` (`already_linked`, `provider_linked`,
  `account_unavailable`), where the sign-in had finished the interaction as
  the first step of the request's next one; it offers only the cancel, and
  `/ui/upstream-link-refused` is no longer used. When the engine ends a
  transaction (the fifth wrong code, another account, its age) and the
  sign-in starts again at its first step, the interaction carries a `notice`
  (`code_burned`, `subject_mismatch` or `expired`) once: in the result of a
  JSON answer, or, after a form post, in the next step read. The notice names
  no account and reads the same for every identifier. The server-rendered
  pages keep their own pages until the cut-over ([#709]). The published
  Interaction API contract (`/interaction/v1-rc.0/openapi.json`) and its
  docs page say so.
- **Every refusal of an upstream provider's callback goes back to the
  ceremony page with its trace id, and a realm can name its ceremony app's
  error page** ([#1106], ADR-019 Decisions 5, 6 and 7, ADR-020 §3). With the
  Interaction API on, only a cancel or an error at the provider reached the
  ceremony page ([#1081]); every other refusal of the callback showed the auth
  server's own error page. Now each one that leaves the interaction live
  sends the browser back to it, the `upstream` step current and refused with
  a code of a closed set: `provider_declined`, `provider_error`, and the new
  `provider_unavailable`, `unknown_identity`, `too_many_requests` and
  `service_unavailable`. No code says anything about an account the person
  has not proved: an identity no account holds, a disabled credential and a
  disabled account all answer `unknown_identity`. A refused step carries
  `trace_id`, the id the refusing request is logged under. A transaction the
  engine ended starts the sign-in again with its restart notice. A callback
  with no interaction left, and the pages an RP-initiated logout ends on (the
  refusal, the signed-out page, the page that offers an unvetted app's return
  URI, and `/oauth/end-session/status`), go to the realm's new
  `ceremonyApp.errorPage` policy when it is set: a path on the realm's origin
  under `/ui/`, never another origin, answered `303` with `code`, `trace_id`
  and, for a logout, `signed_out` and the app's host as text. Unset, the
  default, the auth server keeps its own pages. The server-rendered pages
  (`INTERACTION_UI_ENABLED` off) keep theirs for a refusal with an
  interaction. The published Interaction API contract, its docs page and the
  realm policies page say so.

### Fixed

- **The code exchange gives a refresh token only to a client registered for
  the `refresh_token` grant** ([#1078], ADR-006). `/oauth/token` minted one on
  `authorization_code` whenever a stored consent covered the code ([#633]),
  whatever the client's `grant_types`, while the `refresh_token` grant refuses
  a client without that grant with `unauthorized_client`. A client registered
  for `authorization_code` alone thus received a refresh token it could never
  use, and its family stayed in the database until it expired or the consent
  was withdrawn. Such a client now gets the access token, and the ID token
  under `openid`, with no `refresh_token` member, and no refresh token is
  stored; a client with the grant gets one under a covering consent, as
  before. Requesting `offline_access` still changes nothing either way. The
  rule is in `integrate/oauth-flow`.

  **Action for operators**: refresh tokens an earlier release issued to such a
  client are left in place. The refresh grant refuses them while the client's
  `grant_types` lack `refresh_token`, but adding the grant to the client later
  makes every one of them that has not expired usable at once. Before you add
  `refresh_token` to a client registered without it, revoke the refresh tokens
  it holds:

  ```sql
  UPDATE refresh_tokens
     SET revoked = true,
         revoked_at = (extract(epoch FROM clock_timestamp()) * 1000)::bigint,
         revoked_reason = 'refresh_grant_added'
   WHERE oauth_client_id = '<the client row id>' AND NOT revoked;
  ```

### Removed

- **`PQC_TOKEN_DELIVERY=self-contained` and `PQC_SELF_CONTAINED_ACK`, which
  did nothing** ([#875], ADR-005; only with `HYBRID_SIGNING_ENABLED`, which is
  off by default). The configuration accepted `self-contained`, behind the
  acknowledgement `PQC_SELF_CONTAINED_ACK=true`, but the server never built a
  way to carry a hybrid token's ML-DSA-65 signature with the token: it stored
  the signature under the token's `jti` and returned it from introspection as
  `pqc_signature` whatever the setting said, with no warning. `reference` is
  now the only value `PQC_TOKEN_DELIVERY` accepts, and the configuration page
  says what it does. The token and introspection responses do not change.

  **Action for operators**: a deployment that sets
  `PQC_TOKEN_DELIVERY=self-contained` no longer starts; unset it or set it to
  `reference`, the delivery it already had. `PQC_SELF_CONTAINED_ACK` is a
  removed key: set to any value that is not blank, `false` included, it stops
  the boot with a message that names `PQC_TOKEN_DELIVERY=reference`. Unset it.

## [0.2.3] - 2026-11-12

A patch release that carries a breaking change, as a 0.x release may (see the
**Action for operators** under Fixed). A provider plugin can now live in its
own repository and build on the server's OpenID Connect client through the
plugin SDK alone. The admin API previews a realm policy change before it is
saved, an operator can verify an account on a deployment without mail, and a
CIMD client gets no token without a user unless the operator lists its scopes.

### Added

- **The admin API previews a realm policy change before it is saved**
  ([#589], ADR-020 §5, experimental route). `POST
  /admin/v1-rc.0/realms/{realmId}/policies/preview`
  (`realms.policies.preview`, class `read`, permission `realms.read`) takes
  the merge patch `realms.policies.update` takes and answers what the save
  would be: per changed field the value before and after, the direction,
  the class, the effects and the scopes it needs; for the patch, whether it
  needs an approval, whether a second admin is recommended or mandatory,
  how many other admins could give a second approval (the grants on the
  realm, and for an operator-realm caller the grants on every realm), and
  the realm's current `ETag`. It classifies with
  the update's own code, refuses what the update refuses before it writes,
  the policy rules included (the new `policyStore.check`), writes nothing
  but its audit row, and shows a secret field only as `set` or `not set`. The answer's shape
  (`AdminChangePreview`) is the one later previews reuse. The new
  `@qauth-labs/shared-admin-settings` library holds a metadata file
  generated from the realm policy schema (path, one-sentence explanation,
  docs link, default, direction and the class of a change in each
  direction) for the admin console; `pnpm nx test server-realm-policy -- -u`
  regenerates it, and a field without an explanation, a docs link or a
  default fails the generation.
- **Upstream OpenID Connect presets in the plugin SDK** ([#671], ADR-018 §3,
  experimental). A provider plugin in its own repository can now build on the
  server's generic OpenID Connect client through `@qauth-labs/plugin-sdk`
  alone: its package exports an `upstreamOidcPreset`, made with
  `defineUpstreamOidcPreset`, and the plugin loader builds the method on the
  server's client, so discovery, PKCE, the ID token checks and the token
  request stay the server's. The SDK adds the preset's types, its limits, the
  export name and `checkUpstreamOidcPreset` under `/testing`, which checks a
  preset's config schema, its secret mark, the provider config it makes and
  its claim rules without the server; the contract stays
  `qauth-auth-method/1-rc.0`. Such a package loads only when
  `AUTH_METHOD_PLUGINS` names it and `PLUGIN_API_ENABLED` is on, and the boot
  logs how each plugin's method was built. A preset may set what a realm's
  admin cannot: a client secret the signer role signs
  (`signed_client_secret`, with the issuer the provider's client record names,
  `assertionIssuer`), a multi-tenant issuer template, response members its
  `form_post` bounce carries (at most 1024 characters, censored in the request
  log), identity claims that never set `sub`, an ID-token-only claim or a
  claim the provider vouches for, and attribute rules. A claim a preset sets
  never makes an attribute verified: a rule's `verified` sees only the
  provider's claims. In claim resolution, the rows a method built from a
  preset writes rank with `oidc_*`, by the provenance the sign-in records on
  them, on every role; a plugin that exports its own `authMethod` keeps an
  unknown rank, and the loader refuses any plugin type that starts with
  `oidc_`. The Google, Microsoft and Apple
  plugins are presets in their own repositories ([#1074], [#1075], [#1076]);
  Apple sign-in also needs the signer to hold the key Apple issues ([#1073]).
- **An operator can verify an account** ([#1052], ADR-015 Decision 8 as
  amended 2026-11-08, experimental route). A deployment that cannot send mail
  had no way to verify a password account but a hand-written database update.
  `POST /admin/v1-rc.0/realms/{realmId}/users/{userId}/verification`
  (`users.verify`) is a security operation: effect `credential-path`, the new
  permission `users.security`, and an approval ([#512]). Its approver sees the
  account, its credentials and the proof each holds, and the approval holds
  only for the account as it stood when it was filed. The verification is
  recorded on the account (`users.operator_verified_at` and
  `operator_verified_by`, migration 0070) and counts beside the proof of its
  primary identity: in the sign-in gate of every path ([#1051]), and in the
  verified-owner check of an agent ([#846]). It claims an unclaimed account,
  and never sets `email_verified`; a password reset by mail stays closed while
  the address is unconfirmed (audited as `address_unproved`). Where no admin
  API is set up, the migration runner's `verify-account --realm <name> --user
  <id>` records the same verification on the host, as the operating-system
  user that ran it. It refuses a disabled or missing account (exit 6), and runs only on a current
  database. Both paths record the new admin event
  `urn:qauth:event:user.verified:v1-rc.0`, whose `method` is `operator` or
  `operator_cli`. The pair of operations stays reserved for the admin
  console's user screen ([#682]). The admin role's database user gains the
  event writer's grants and EXECUTE on two functions of migration 0070:
  `user_credential_proofs`, which returns what an account's credentials prove
  and nothing secret, and `users_record_operator_verification`, which writes
  the verification's columns alone. It holds no SELECT on `user_credentials`
  and no UPDATE on `users`. An
  admin operation may now read state without `classify`, only to show it to
  the approver and bind the approval to it; it then needs its declaration on
  every request.

### Changed

- CI's integration suites run on three runners, and a pull request that
  changes only docs runs none of them ([#1044]). `nx affected`, in CI as
  locally, now runs the tasks whose inputs a change reaches (`affected.legacy`
  is off), not every target of each project a change touches and of its
  dependents. A target that reads a file outside its project and its
  dependencies must name it among its inputs; the integration suites' inputs
  are the new `integration` named input in `nx.json`, plus what a suite reads
  beyond it, named in its `project.json`. The `integration` check now
  passes when the three `integration (shard N/3)` jobs do, each running one
  shard of every affected project's `*.integration.test.ts` files
  (`QAUTH_INTEGRATION_SHARD`, read by `vitest.integration.config.mts`), so
  every file runs once. The checks that compare the docs with the code of
  `server-realm-policy`, `shared-stability` and `server-config` moved to a
  new project, `docs-checks` (`apps/docs-checks`), which nothing may depend
  on: with the docs among those libraries' inputs, a docs edit marked the
  auth server affected and ran its integration suite. They run on every pull
  request in the `coverage` job, as before.

  **Action for contributors**: regenerate `reference/realm-policies.md`,
  `reference/experimental-features.md` and `operate/configuration.md` with
  `pnpm nx test docs-checks -- -u`, which replaces the libraries' own
  `test -- -u`. Run `pnpm install` once, for the new project.

### Fixed

- **A CIMD client gets no token without a user unless the operator allowed
  it** ([#956]). A CIMD client's grant types are its metadata document's, so
  a document with `private_key_jwt` and a key set gave its client
  `client_credentials`, chosen by the document's host, while its `scopes` are
  the operator's grant for its users. With no `client_credentials_scopes`
  ([#891]) that grant issued any of them in a token whose `sub` is the
  client's `client_id` and that names no user, and only a hand-written SQL
  update could narrow it. For a CIMD client NULL now issues nothing: the
  token endpoint refuses every scope on `client_credentials` with
  `invalid_scope` (for a scope in `scopes`, event reason
  `scope_not_allowed_for_grant`). A `cimd_clients` entry of the seed manifest
  takes `client_credentials_scopes`, a non-empty list out of its `scopes`, and
  every seeder run writes it, or NULL for an entry without it, printing the
  list it removed; a CIMD resolution writes NULL on a new row and never
  changes the list of an existing one. Other clients keep NULL as any
  scope of `scopes`. The CIMD section of the Docker guide and the **SSF
  transmitter** page say how to set the list.

  **Action for operators**: a CIMD client without a list that gets
  `client_credentials` tokens today gets `invalid_scope` from a node of this
  release; a list a row already holds keeps its scopes. If such a client
  should keep its tokens, add the scopes it needs as itself to its
  `cimd_clients` entry's `client_credentials_scopes` and run this release's
  `db:seed-oauth-clients`, the first that accepts the field, before the first
  node of this release serves requests: until that run, the client's
  requests to such a node fail with `invalid_scope`. A CIMD client
  whose row holds a list set by hand needs it in the entry too, before that
  run: an entry without the list removes it. A node of the
  previous release already narrows a client's grant to its list ([#891]), so
  the list holds on every node once it is written. Until every node runs
  this release, a node of the previous release still issues every scope of
  `scopes` to a CIMD client without the list.

## [0.2.2] - 2026-11-08

A patch release that carries breaking changes, as a 0.x release may (see the
**Upgrading** notes below). A sign-in no longer waits on a mailed code that
cannot arrive, and a first passkey or TOTP binds to a verified account with no
mailed code, so a deployment without mail can add passkeys. The sign-in pages
return the browser to the client in Chromium and WebKit. `INTERACTION_UI_ENABLED`
needs `CEREMONY_APP_DEPLOYED`, and the realm's verified-account gate decides
again. It adds the admin API's realm and policy operations.

### Added

- **A plugin names where its secrets go, and a preset's kept secret is
  bound to its issuer and token endpoint** ([#1031], experimental
  `plugin-api`, ADR-019 Decision 12). The AuthMethod contract has a new
  optional member, `secretDestination(config)`: a stable string that names
  where a parsed config sends the secret members. `plugins.update` calls it
  for the stored config, with the secrets it was stored with, and for the
  new one, with those the realm will hold, and refuses with 400 a configure
  that keeps a stored secret while the two differ, or while either cannot be
  told (a stored value that does not open, a stored config the plugin's
  schema no longer takes, a hook that throws): the
  secret is sealed again with `secrets.seal`. Every plugin is still held to
  the rule as before, which compares the origins of the URLs among its plain
  members: the member only adds a refusal. A preset on the generic upstream OpenID Connect client
  (`createUpstreamOidcPresetMethod`) implements it with the issuer and the
  token endpoint set by hand that its config makes, as the digest the
  generic client binds its own stored secret to, so a configure that
  changes the tenant in the issuer's path, or the path of a token endpoint
  on the same origin, no longer keeps the secret set for the old one. The
  contract version stays `qauth-auth-method/1-rc.0`: a method without the
  member is unchanged.

- **The admin API reads a realm and changes its policies** ([#517],
  ADR-019 Decisions 7 and 10, experimental routes). `GET
  /admin/v1-rc.0/realms/{realmId}` (`realms.get`, `realms.read`) answers the
  realm: `id`, `name`, `enabled`, `operator`, `createdAt`, `updatedAt`, the
  sandbox pairing (`sandboxOf`, `sandbox`), `policySchemaVersion` and every
  policy group, each secret field only as `<name>Set`; its `ETag` is the
  policy version. `PATCH /admin/v1-rc.0/realms/{realmId}/policies`
  (`realms.policies.update`) takes a JSON Merge Patch
  (`application/merge-patch+json`) against the version `If-Match` names (428
  without it, 412 when the policies moved). Each changed field is judged on
  the merged document by its policy annotation: a change the annotation
  makes a security change (any change of a secret, or a loosening, such as a
  lower password score or a longer token lifetime, or a `null` that gives a
  field a looser default) needs `realms.policies.security`,
  `qauth:admin:security` and an approval, which shows each changed field
  beside the value it replaces; any other needs `realms.policies.write`, and
  a patch of both needs both and one approval. Every patch needs
  `realms.read` too, since it answers the realm. A member the policies do not
  have, or `null` on a whole group, is 400 `validation_error`; a merged
  document the policy schema or a rule refuses is 422
  `unprocessable_content` naming each field, before an approval is filed
  when the schema refuses it. A secret field takes only a value sealed with
  `secrets.seal` for this operation and its member, or `null` to clear it,
  and is refused with 422 on a server without a secret store. The policies,
  their version and the audit row, which holds the changed fields with each
  secret masked, commit together. The steps every later admin operation
  follows are on the new docs page _Adding an admin operation_.
- **An admin operation that reads state checks a permission first, and its
  approval is bound to that state** ([#517]). A caller who holds none of
  the operation's permissions is refused with 403 before the resource is
  read, so it can no longer tell 404 or 412 from 403. An approval for such
  an operation binds the state version it was filed against: a call after
  the state moved does not run on it. Filing or withdrawing an approval
  needs the security permissions the operation declares, no longer every
  permission it declares: what else a call needs is checked when it runs.
- **An admin handler reaches the database only through its transaction**
  ([#517]). Inside the handler of an admin route, a call to
  `request.server.repositories` that does not pass `adminTransaction(request)`
  throws, so the call fails with 500 and rolls back, and its audit row is
  `failed`: such a call took a second connection from the pool the public
  listener serves from, and committed outside the audited transaction.

### Changed

- **The brute-force window and lockout are at most a day** ([#517]).
  `FAILED_LOGIN_WINDOW` and `FAILED_LOGIN_LOCKOUT_DURATION` above 86400 stop
  the boot, and the realm policies `bruteForce.windowSeconds` and
  `bruteForce.lockoutSeconds` refuse such a value with 422: anyone who knows
  an identifier can lock it out, so a longer lockout kept an account out for
  days. The realm policy schema version is now `1-rc.1`. **Upgrading:** the
  first boot of this release stores every realm's policies upgraded from
  `1-rc.0` ([#908]), and a realm that stores a longer window or lockout gets
  86400 instead. A shorter lockout is a loosening, the one an upgrade of the
  policies may make, as this bound asks; set the value you want, up to
  86400, with `realms.policies.update`. Set the two environment keys to 86400
  or less before you start this release.
- **A sign-in never waits on a mailed code that cannot arrive, and binding a
  factor never asks for one** ([#1051], ADR-017 Decision 8 amended
  2026-11-08). The account decides, never a channel.
  - The first passkey or TOTP of a verified password-only account binds
    after the fresh sign-in the binding needs, with no mailed code. Until
    now a code to the account's address came first, so a deployment with no
    mail transport could bind neither. An unclaimed account (its identifier
    never verified) binds none, as before.
  - The realm's `accounts.requireVerifiedAccount` decides again whether an
    unverified account may finish a sign-in. With it off, the account signs
    in with no code. With it on, the code is mailed only where the realm can
    send mail. Where it cannot (no transport, or `mock` in production), the
    correct password is refused as a wrong one, as an engine without codes
    refuses it.
  - A password reset is not offered, and a forced password update of a
    password-only account is not available, where no code can arrive.
  - **Upgrading:** a deployment with the gate off no longer verifies an
    unverified account's address at sign-in. The case the binding's mailed
    code guarded, someone who knows only the password binding a factor of
    their own, is closed through the account's own channels in [#1064].

- **`INTERACTION_UI_ENABLED` needs `CEREMONY_APP_DEPLOYED`.** The switch
  sends every browser sign-in to the ceremony page `/ui/interaction/{id}`,
  which the auth server does not serve: until the reference ceremony app
  ships, a deployment that turned it on with no page there answered every
  sign-in with a 404, and the boot said only that the switch is
  experimental. The boot now refuses the switch unless the new
  `CEREMONY_APP_DEPLOYED=true` says a ceremony app serves that page on every
  realm host (operate/reverse-proxy.md); the server cannot see a reverse
  proxy's routes. The setting only lifts the refusal: the auth server goes
  on serving its own `/ui` pages (account, passkey, TOTP, recovery codes). **Upgrading:** a deployment with `INTERACTION_UI_ENABLED`
  on and no ceremony app turns it off; one with a ceremony app sets
  `CEREMONY_APP_DEPLOYED=true`.

### Fixed

- **A sign-in that finishes on a QAuth page returns to the client in
  Chromium and WebKit.** The server-rendered sign-in, consent, passkey, TOTP,
  recovery-code and upstream-link pages carried `form-action 'self'`, and a
  form answer that finishes the authorization redirects the browser to the
  client's `redirect_uri`. Chromium and WebKit check `form-action` on the
  redirects after a form post, so the browser stayed on QAuth's page instead
  of returning to the app (Firefox does not check them). With the hosted
  pages on, every client sign-in of an account that holds a passkey ended
  there. Each of these pages now allows the one client the checked
  authorization request names: its `redirect_uri`'s origin, or a native app's
  scheme. The Interaction API's step read carries the same source as
  `formAction`, so a ceremony app's page can allow it too.

## [0.2.1] - 2026-11-08

A patch release that carries breaking changes, as a 0.x release may (see
the **Upgrading** notes below): `POST /auth/register` now follows the
realm's sign-up switch, the plugin API takes secrets only sealed, and a
realm's plugins are off after the upgrade until they are configured again.
It adds migrations 0068 and 0069.

### Added

- **An agent's owner is a verified account** ([#846], ADR-015 Decision 8
  and question 13, ADR-020 §3). Every account now marks its primary
  identity: `user_credentials.is_primary` (migration 0068) is set on the
  credential that created the account, in the same call that creates it, at
  most one per account; it never moves to another credential, and an
  authenticator app is never one. The migration marks the credential each
  existing account was created with, the one that carries the account's own
  creation time, and no other: an account that removed it before the upgrade
  has none. A database trigger marks the credential an older release writes
  with a new account during a rolling upgrade, and no credential written
  later. An account whose primary
  credential is deleted has none. An account is a verified owner when that
  identity is proved: a password whose mailbox code was entered, a passkey
  whose registration checked user verification (now stored as
  `user_verified`; a passkey registered before has no such key, and every
  such registration required the flag), a wallet credential, or an upstream
  account whose provider the realm still offers with its verified switch
  on. No later credential counts, and
  `REQUIRE_VERIFIED_ACCOUNT` is not read. `POST /oauth/register` refuses an
  agent client (`is_agent: true`) registered with the token of a developer
  whose account is not a verified owner, with `403 access_denied`, and
  records the new user event `user.agent_ownership_refused` with the reason
  (`account_not_verified`, or `no_primary_identity`) and the primary
  identity's kind. An anonymous registration is unchanged.

- **A security operation takes a secret only sealed** ([#984], ADR-019
  Decision 7). An approval keeps `op_hash` and its nonce until it closes
  (#901), so a copy of the approvals table taken while one is open, or the
  audit log's `request_digest`, let a guessed secret be tested offline. An
  admin operation's definition now declares the members of its body that
  carry a secret (`secretMembers`, JSON Pointers with `*` for every member of
  a record or item of an array), and the admin listener refuses to boot a
  security operation whose body schema holds a declared member to anything
  but the one sealed-value schema, `{ "sealed": "v1.…" }`: not a string, a
  union with one, a refined or transformed copy. The new operation
  `secrets.seal` (`POST /admin/v1-rc.0/realms/{realmId}/secrets/seal`, under
  the new write permission `secrets.seal`) encrypts a value with the realm's
  `data_at_rest` key, bound to one operation, one of its declared members
  and the path parameters of the request it is for (`params`, parsed by
  that operation's route), with what the route binds beside them
  (`config.sealScope`), changes nothing and records no value; the
  operation's handler opens it only for its own operation, that member, its
  own path parameters and the realm, and answers 400 `bad_request` to any
  other. An approval whose renderer shows a sealed
  value is never filed. The signer's `admin` caller now encrypts and
  decrypts the contexts `admin-sealed-value:` and nothing else.

### Changed

- **`POST /auth/register` follows the realm's sign-up switch**
  (`accounts.allowSignUp`). The legacy registration route did not read it,
  so a realm whose sign-up was closed still let anyone create a password
  account there. While the switch is off, the route now refuses every
  request with `403 forbidden` ("Sign-up is closed in this realm"), before
  the password or the address is checked, so the answer says only what
  discovery already says. The developer portal's sign-up page shows that
  message. **Upgrading:** the switch is off by default, so a deployment whose
  people sign up through the portal or this route turns it on for their
  realm (`ALLOW_SIGN_UP=true` seeds a new realm; an existing realm changes
  `accounts.allowSignUp` through its policies). That also opens the hosted
  sign-up and new accounts from upstream sign-in: one switch now answers
  whether a person may create an account.

- **A realm's plugin state belongs to the plugin that wrote it** ([#949],
  experimental `plugin-api`). Each realm's state of an AuthMethod plugin now
  records the npm package and the type of the plugin that wrote it
  (`realm_auth_method_plugins.plugin_package` and `plugin_type`, migration
  0069), and a plugin secret is sealed under a context that names both. A
  deployment that puts another package behind the same plugin id, or a
  version of a package that changes its type, inherits nothing in any realm:
  the plugin's routes answer 404, its stored secrets do not open, and
  `plugins.enable` is refused until a configure under the installed plugin
  seals its secrets again; an approved enable then turns it on.
  `plugins.get` and `plugins.list` say why, with the new members
  `configuredBy` and `mismatch`. A new version of the same package, under the
  same id and type, needs nothing. **Upgrading:** a plugin state written by
  0.2 records no package, so every plugin a realm had on is off after the
  upgrade (`mismatch: package_unrecorded`) until it is configured, with its
  secrets sealed again, and enabled again. During a rolling upgrade, such a
  plugin stays on at the nodes of 0.2; configure no plugin until every node
  runs the new release.

- **`plugins.update` takes its secrets sealed by `secrets.seal`** ([#984],
  experimental `plugin-api`). `plugins.secrets.seal` and its route
  `POST /admin/v1-rc.0/realms/{realmId}/plugins/{plugin}/secrets/seal` are
  removed: a client seals each secret with `secrets.seal`, for the operation
  `plugins.update`, the member `/secrets/<path>` and the params
  `{ "plugin": "<id>" }`, and sends it under `secrets` as before. The value
  is bound, as the removed route bound it, to the plugin and the package and
  type installed under it: it opens for no other plugin, and not once
  another package or type is installed under the same id (#949). A value
  sealed by the removed route does not open.
  The configure handler opens each value and stores it sealed again under
  the plugin's context, so the value an approval bound never opens as a
  stored secret; secrets already stored are unchanged. The permission
  `plugins.write`, which only the removed operation needed, is retired in
  0.3.0: a custom role that lists it keeps its other permissions and no
  longer seals, and a change to the role's permissions must leave
  `plugins.write` out. **Upgrading:** a client of the plugin API calls
  `secrets.seal` in place of the removed route, and a custom role that
  sealed plugin secrets is given `secrets.seal` in place of `plugins.write`.
  During a rolling upgrade, a value sealed at a node of one release does not
  open at a node of the other, and an approval of a configure filed before
  the upgrade fails at its retry: configure plugins once every node runs the
  new release, and file such an approval again.

- **An unverified account's refused sign-in is recorded as
  `account_not_verified`** ([#966], ADR-017 Decision 5). The verified-account
  gate (`accounts.requireVerifiedAccount`) is about the account, which may
  have no email address, so `POST /auth/login`, `POST /ui/login` and the
  sign-in engine record its refusal in the `user.sign_in_failed` event with
  the reason `account_not_verified`, and `POST /auth/login` writes the same
  reason in its `user.login.failure` log line; it was `email_not_verified`.
  The answer is unchanged: the same `401 invalid_credentials` as a wrong
  password. Events recorded before the upgrade keep `email_not_verified`. The event type stays
  `urn:qauth:event:user.sign_in_failed:v1-rc.0`: its schema publishes
  `reason` as an open `snake_case` code and lists no values. The problem
  type `email_not_verified` (`403`, "Email address not verified"), which no
  route has answered since 0.1.0 refused an unverified account like a wrong
  password, is removed from the OpenAPI documents and the problem types
  page, with its class `EmailNotVerifiedError` in
  `@qauth-labs/shared-errors`. **Upgrading:** a log query, alert or event
  consumer that matches `email_not_verified` must match `account_not_verified`
  as well, and keep the old value for the events recorded before.

## [0.2.0] - 2026-11-07

### Added

- **The hosted account pages** ([#844], ADR-017 Decision 8, ADR-020 §3).
  `/ui/account` gives a signed-in person their own account on the hosted
  pages, in the current server-rendered style, until the design-system
  account console replaces it (#685–#688): the sign-in methods, a password
  change under the realm's password policy, passkeys (add, rename, remove),
  the authenticator app (set up, turn off), a new set of recovery codes
  shown once, linked upstream accounts (link by signing in, unlink) and the
  sessions (sign one out, sign out everywhere). A browser with no session
  signs in first and comes back. Every form works without JavaScript and is
  refused from another site or without the session's CSRF value; every
  change asks for the fresh authentication the account API asks of the same
  operation (#663), and a refused one offers "Confirm it's you". Adding a
  passkey or an authenticator app runs the sign-in engine's own enrolment
  step after that fresh sign-in. A removal never leaves the account without
  a way to sign in, nor without a second factor the realm requires, and a
  removed passkey or authenticator app mails the owner (`passkey_removed`,
  `totp_removed`, which no realm can switch off). Ending a
  session tells every relying party with a back-channel logout URI. The
  changes are recorded as the new user events `user.password_changed`,
  `user.credential_added`, `user.credential_removed`,
  `user.passkey_renamed` and `user.recovery_codes_regenerated`, which the
  security log shows (the rename aside). The pages exist while
  `INTERACTION_UI_ENABLED` is on, and their routes are experimental.
- **Linking an upstream account to an existing one** ([#670], ADR-020 §3).
  On the Interaction API's ceremony page, the first upstream sign-in of an
  identity no account holds now asks at the new `upstream_link` step: "I
  already have an account", or a new account when the realm allows one. A
  signed-in person links one from an operator-flagged first-party client
  with `qauth_link=<type>` on the authorization request. Either way the
  identity joins the account only after a fresh sign-in to it with its own
  factors and its MFA policy, in the same browser and interaction; a session
  is not enough, and nothing is matched by email. An identity another account
  holds, or a second one of the same provider, is refused on its own page
  (`/ui/upstream-link-refused`). The account API lists the linked accounts
  (`GET /account/v1-rc.0/linked-accounts`) and unlinks one
  (`DELETE /account/v1-rc.0/linked-accounts/{linkedAccountId}`) after a fresh
  sign-in with the strongest factor, refusing the last way to sign in with
  `409 last_credential`. A link and an unlink mail the owner and record
  `user.upstream_linked` and `user.upstream_unlinked`, which the security
  log shows; a refused link records `user.upstream_link_failed`. With the
  server-rendered pages an unknown identity still creates its account at
  once.
- **Design tokens and theming in `libs/ui`** ([#472], ADR-020 §5). QAuth's
  own UIs now share the design system of the qauth.dev website: square corners,
  flat surfaces with hairline edges, DM Sans, Instrument Serif and JetBrains
  Mono, self-hosted. The values live in one token file in the Design Tokens
  Community Group format (`libs/ui/src/tokens/tokens.json`), and the CSS
  custom properties and the Tailwind v4 theme are generated from it. The
  theme follows the system's light or dark setting; `data-theme` on the root
  overrides it. Every text colour declares the backgrounds it is drawn on, and
  a test checks each pair against WCAG AA (4.5:1 for text, 3:1 for a field's
  edge and the focus ring) in both modes. This raised the default button,
  placeholder, muted text and field edges to AA. `applyBrand` checks a realm's
  brand settings (primary and accent colours, a font from a fixed list, dark
  mode on or off) and returns its theme stylesheet; it refuses a colour below
  AA, a font outside the list, and any value containing `url(`, `;`, `{` or
  `}`. The five primitives use the tokens, and the developer portal loads the
  design system.
- **Preset plugins on the generic upstream OpenID Connect client,
  experimental** ([#951], ADR-019 Decisions 9 and 12). A preset is a plugin
  for one named provider that runs the generic client's code (discovery, PKCE
  with S256, the ID token and callback checks) under its own id, type and
  config: `createUpstreamOidcPresetMethod` of
  `@qauth-labs/server-upstream-oidc` builds its `authMethod`, so the plugin
  loader takes it as any plugin, from the first-party list with
  `PLUGIN_API_ENABLED` off too. Its client secret is a `writeOnly` member of
  its own config, sealed under the plugin's context like any plugin secret;
  a config whose client secret is not such a member's value is refused, as
  it would be stored in the clear. The preset names the `https` origins its
  provider answers on: a config whose issuer or an endpoint set by hand
  leaves them is refused at the configure and at every use, and a discovery
  document that names an endpoint off them is refused before any call to it,
  so a realm's admin cannot send the stored secret to another host. Within
  those origins the secret is not bound to a tenant, unlike the generic
  client's. A config that carries a secret member's value anywhere but in the
  client secret is refused too. The plugin runtime's
  secret-member reader now takes a `writeOnly` mark inside a union of objects,
  such as a discriminated union of client authentication methods, when every
  branch with a member at that path marks it; the generic client's own
  config reads as one secret member, `clientAuthentication.clientSecret`.

- **Scopes for the account and developer APIs** ([#933], ADR-019 Decision 7).
  Each family has a read and a write scope in QAuth's reserved `qauth:`
  namespace: `qauth:developer:read` and `qauth:developer:write`,
  `qauth:account:read` and `qauth:account:write`. An operation needs its
  family's scope of its `x-qauth-class`, which is the class of its
  `x-qauth-permission`; the two scopes are independent. A token without it is
  refused with 403 `forbidden` and an `insufficient_scope` challenge naming
  the scope, so a developer token with only the read scope lists and reads
  clients, API keys and consents, and cannot create, update, delete or
  regenerate a client's secret, mint or revoke an API key, or revoke a
  consent. Every operation of both families now lists 403 in its OpenAPI
  responses. The token endpoint issues a family's scopes only to a client
  whose `audience` an operator set to that family's audience, for a token
  that names a user (never `client_credentials`, an ID-JAG or the jwt-bearer
  grant; a delegated token of token exchange keeps one its subject token
  carried when the agent's own registration lists the scope), with no admin
  grant and no DPoP proof; a refresh carries them
  forward. The developer portal's token from `POST /auth/login` carries both
  developer scopes. The deprecated `/api/clients` and `/api/consents` routes
  need the scope of the operation each aliases, and `POST /oauth/register`
  attributes a client to a developer only with `qauth:developer:write`. For
  this release only, a portal token that names no scope, minted by a node of
  the previous release, counts as carrying both developer scopes, so portal
  sessions survive the rolling upgrade. The account API contract states the
  rule and publishes `ACCOUNT_API_SCOPES`.
- **Fresh authentication with the strongest factor for account changes**
  ([#663], ADR-017 Decision 8, ADR-019 Decision 7, ADR-020 §3). One guard
  stands in front of every account API operation (`/account/v1-rc.0`) and
  applies the rules the contract gives it. An operation that changes a
  credential, an identifier, the contact address or a linked account, or
  deletes the account, needs a sign-in at most 5 minutes old (`auth_time`)
  whose `amr` holds the account's strongest bound factor: `pop` with a
  passkey, else `otp` with an authenticator app, else `pwd`. Otherwise it
  answers 401 `insufficient_user_authentication` with the RFC 9470 §3
  challenge, `Bearer error="insufficient_user_authentication",
  max_age="300"` for a sign-in too old or `max_age="0"` for one without the
  factor (the `DPoP` scheme for a DPoP-bound token), and `max_age` in the
  problem document. An act-chain token (RFC 8693 `act`) is refused with 403
  `delegated_token_refused` on those operations, before any challenge. A
  sign-in that used a recovery code in place of a lost factor passes only
  on the rebind operations (removing a passkey or the authenticator app,
  binding a new one): the browser session records it (new column
  `sessions.recovery_code_used`, migration 0067), and the account API's
  access token from the code exchange names that session in a new `sid`
  claim, which no other access token carries. A failed read of the
  account's factors or of the session refuses the call with 503. Every
  refusal is recorded as the new `request.account_operation_refused` event,
  which the security log leaves out. The two account operations served
  today, `account.consents.list` and `account.consents.delete`, run behind
  the guard with the contract's rules (neither asks for fresh
  authentication) and now publish `x-qauth-fresh-authentication` and
  `x-qauth-act-chain`. The new guide `integrate/account-api-backend` tells a
  backend for frontend how to answer the challenge.
- **Sign-up with a passkey alone, and `WEBAUTHN_ENABLED` switched on**
  ([#655], ADR-017 Decision 8 and phase F2b, ADR-018 §3;
  `graphs/flows/core/passkey-sign-up`). `WEBAUTHN_ENABLED=true` now boots:
  the environment schema no longer refuses it, and it turns on passkey
  sign-in, the offer to add a passkey after a password sign-in, and a new
  registration path. Where the realm and the client allow sign-up, the hosted
  pages offer a passkey first at registration, with the email address beside
  it: the ceremony (user verification required, no account named, the
  passkey named `account-` and the start of its user handle) creates a
  `users` row and a `webauthn` credential with no email attribute and no
  password, in one transaction with `user.registered` (method `passkey`).
  The account counts as verified by the ceremony; the registration carries
  no `amr` or `auth_time`. A recovery set is shown at once, and no code is
  issued until the person confirms the codes are saved. No mail is ever sent
  to such an account: its notices are its security log. It has no password
  reset; on the hosted pages a recovery code is offered beside the first
  sign-in step, for every account alike, and finds an account whose
  credentials are all passkeys by the code alone, through a per-realm
  Argon2id lookup digest of each code of its set (new column
  `user_recovery_codes.lookup_digest`, migration 0066). The code then binds
  a new passkey within 5 minutes in place of the lost one (the account's
  other passkeys are disabled in the same write), which the next round signs
  in with; a code alone never signs in. A registration by passkey counts against the realm's
  registration cap, and each answer is a credential round on the sign-in
  limiters.
- **TOTP as a second factor, with its own failure ladder** ([#653], ADR-017
  Decisions 7 and 8, ADR-020 §3; `graphs/flows/core/totp`). The sign-in
  engine gains the `totp` step (answered with `otp`) after the first factor of
  an account that holds an authenticator app, and the `totp_setup` step, which
  an MFA policy needing a second factor the account lacks asks for instead of
  sending a code. The parameters are fixed: SHA-1, six digits, a 30-second
  step, one step of tolerance either way. The secret is stored in
  `user_credentials`, sealed under the realm's `data_at_rest` key with a
  context bound to the account (only the `api` signer role may open it), and
  an accepted time step, or any earlier one, is never accepted again. The
  interaction record keeps no secret during the set-up: each read of the
  step opens the sign-in's ciphertext again. A secret
  is bound only after a first valid code, within 5 minutes of the
  transaction's strongest factor, for a claimed account only, after a mailed
  code for the first second factor of a password-only account whose mailbox
  this sign-in did not prove, and the first binding issues a recovery set.
  Password then code gives `amr` `["pwd","otp","mfa"]`. Wrong codes count per
  account across transactions, clients and IP addresses, with no known-IP
  exemption, and a password never clears them; from 5 failures the ladder
  makes each attempt wait, and an early one gets `429` unchecked and
  uncounted. Three mails no realm can switch off: `totp_added`,
  `second_factor_failed` (a wrong code after a right password, at most once a
  day) and `second_factor_disabled` (100 wrong codes in a row, only while the
  hosted pages are on and the account keeps an unused code of a recovery set
  it confirmed, or another usable second factor). A recovery code that stands
  in for a disabled app leads to its set-up before the sign-in completes,
  whatever the MFA policy. Two server-rendered pages serve the steps:
  `GET /ui/totp/{interactionId}` and `GET /ui/totp-setup/{interactionId}`,
  with a QR code and the text secret. No MFA policy is stored yet, so a first
  set-up is reachable only once its storage exists.

- **Passkey sign-in steps, passkey-first order and the downgrade rule**
  ([#651], ADR-017 Decisions 4 and 10; `graphs/flows/core/passkey`). The
  sign-in engine gains the `webauthn_get` step (request options with user
  verification required and no `allowCredentials`, answered with
  `webauthn_response`) and the optional `webauthn_create` enrolment step.
  With no `login_hint` the first response asks for a discoverable passkey and
  offers the password and the identifier; with one, it asks for the password
  and offers the passkey, the same for every account. On the hosted pages
  `/oauth/authorize` starts a sign-in with no `login_hint` at the passkey. A login completes only
  after the account's strongest bound factor, a disabled passkey included:
  after a right password a passkey-bound account is asked for the passkey,
  and an email code never stands in for it. An assertion without the UV flag
  in its signed authenticator data is refused. `amr` is `["pop","mfa"]` for
  a passkey and `["pwd","pop","mfa"]` for a password then a passkey. After a
  password sign-in on the hosted pages the engine offers to add a passkey: a
  fresh password (5 minutes), a mailbox proved by an 8-digit code when this
  sign-in did not prove it, then a recovery set shown once; the new
  `passkey_added` mail tells the owner, and `user.signed_in` and
  `user.sign_in_failed` name the new `passkey` method. `/auth/login` and
  `/ui/login` refuse a right password of a passkey-bound account as a wrong
  one. The FiPA mapper answers `redirect_to_web` for a client that did not
  list `webauthn_get`. Two pages in the current `/ui` style run the
  ceremonies: `GET /ui/passkey/{id}` and `GET /ui/passkey-enrolment/{id}`.
  Passkey sign-in is on while `WEBAUTHN_ENABLED` is (#655).
- **`amr` and `auth_time` on the tokens of browser sign-ins** ([#662],
  ADR-017 Decision 10 as amended 2026-11-06, ADR-020 §3; RFC 9068 §2.2.1,
  RFC 8176). A browser session now stores the methods its sign-in proved
  (`["pwd"]` for a password, on the hosted pages and on `/ui/login`). The
  code copies them and the session's authentication time at mint time, the
  refresh family at the code exchange (new columns `authorization_codes.amr`,
  `refresh_tokens.auth_time` and `refresh_tokens.amr`, migration 0065), and
  the ID token and the JWT access token carry `amr` and `auth_time`, unchanged
  across every refresh of the family. The access token carried neither
  before; the ID token already carried `auth_time`. A registration or reset
  code still yields neither claim, and a session created before this release
  (or by a wallet or upstream sign-in) yields no `amr`. Discovery lists `amr`
  and `auth_time` in `claims_supported`. During a rolling upgrade, a refresh
  served by a node of the previous release drops both claims from that family
  for good.
- **Recovery codes for a lost second factor** ([#649], ADR-017 Decisions 7
  and 8, ADR-018 §3; `graphs/flows/core/recovery-code`). A set is 10 codes of
  80 bits each from the CSPRNG, shown once as `xxxx-xxxx-xxxx-xxxx` and
  stored only as salted Argon2id hashes from the password hasher in the new
  `user_recovery_codes` table (migration 0064). A code is checked against
  every unused hash of the set, padded to 10, and taken in one conditional
  write, so it works once; a new set replaces the old one, every code of
  which stops working. On the hosted pages alone, two Interaction-API-only
  steps serve them: `recovery_codes` shows a new set once and needs the
  person's confirmation that it is saved, when a sign-in proved a factor
  beyond the password of an account with no confirmed set (one nobody
  confirmed is replaced); `recovery_code` redeems a
  code in place of the factor rule 8 asks for after the password. A code
  adds no `amr` value and never `mfa`, so an MFA policy still asks for a
  second factor after it; the FiPA endpoint answers `redirect_to_web`. Wrong
  codes count on a new `recovery_code` counter of the failure ladder keyed
  on the account (`sign-in-ladder:{<realm>:user:<user>}:recovery_code`),
  shared by every transaction and end-user IP and never cleared by a right
  password: from 5 failures the bot challenge comes first and each attempt
  waits up to 15 minutes, with no known-IP exemption. At 100 in a row the
  operator is alerted (`an account's wrong recovery codes reached the
  ceiling`) and the account mailed, once a day. Three new engine mails, none
  of which a realm can switch off: `recovery_code_used` (with the codes
  left), `recovery_codes_regenerated` and `recovery_codes_failed`; two new
  events, `user.recovery_code_used` and `user.recovery_codes_failed`. The
  pages are server-rendered in the current `/ui` style,
  `GET /ui/recovery-code/{id}` and `GET /ui/recovery-codes/{id}`, posting to
  the Interaction API's answer endpoint. Regenerating a set from the
  account API (ACC-02) and redemption for a passkey-only account follow in
  their own issues.
- **A provider-neutral bot challenge in the sign-in engine** ([#643], ADR-017
  Decisions 4 and 7, ADR-019 Decision 5). The engine's rule 5 asks for the
  `captcha` step while a soft threshold holds: of the round limits (an
  end-user IP, its bucket or a client past its free failures) or of the
  failure ladder (the round's identifier past the password's or the email
  code's free failures), in addition to the delay; and before a registration
  when the realm's new `botChallenge.requiredAtSignUp` policy or the client's
  new operator-set `registration_challenge` (migration 0063, the seed
  manifest's `registration_challenge`) requires it. A right answer resumes the
  pending step; a wrong one is refused with `captcha_failed` and counted as a
  failed round on the limiters. No provider, or one that cannot be reached,
  refuses the round as unavailable: the challenge is never waved through, and
  never answered with a redirect. A transport that does not serve the step (a
  FiPA client that did not list it) still meets the delay and the 429. The
  default provider is a built-in proof of work (SHA-256, the realm's
  `botChallenge.difficulty`, 18 leading zero bits by default) whose solver the
  interaction client ships, so the strict CSP needs no exception.
  `BOT_CHALLENGE_PROVIDER=hosted` checks a hosted provider's token instead,
  with one form POST to `BOT_CHALLENGE_HOSTED_VERIFY_URL` through the egress
  client (no redirect, 5 seconds, 16 KiB), for sign-in and registration; a
  password reset still gets the proof of work. A `success: false` whose
  `error-codes` blame the secret, the site key or the provider refuses the
  round instead of counting the visitor. The reference proxy's new
  `site/bot-challenge.conf` names such a provider's script hosts per realm
  host, empty by default; they are added to `script-src` and `frame-src` of
  the interaction page alone (`/ui/interaction/*`, which a password reset,
  consent and the logout confirmation share). `captcha_token` is redacted
  from the logs and
  never audited.
- **Password reset inside the sign-in engine, and the session epoch** ([#642],
  ADR-017 Decisions 7, 8 and 10, ADR-019 Decision 3). With
  `INTERACTION_UI_ENABLED` on, the Interaction API's password step offers
  `password_reset` beside the password, to every usable client; a request with
  `prompt=login` or `max_age` offers none. The reset asks for an 8-digit
  `recovery` code with the same step and timing for every address (only an
  enabled account with a password and a verified address is mailed; an
  unclaimed account, whose address was never verified, gets no mail and no
  change until [#641] ends such an account at the first mailbox proof), then
  for any other authenticator
  the account holds (a disabled one included; email never stands in for it),
  then `new_password` with `purpose: "reset"` under the realm's password policy
  and breach list. One database transaction then replaces the password
  through the credential repository's new `updatePassword`, marks the address
  verified, clears the password's disabled mark and a pending
  `update_password`, revokes every refresh token of the user, invalidates
  every authorization code of the user not yet exchanged, advances the user's
  session epoch and records `user.password_reset` (sent over SSF as a
  CAEP credential change). After it the password's failure counter is cleared
  (a second factor's is not), every browser session of the user ends, and the
  owner gets a "password changed" mail. The session epoch is the new
  `user_session_epochs` table (migration 0062; the `web` role's database user
  is granted it), cached in Redis for up to 60 seconds: a browser session
  created before it (or within a second after it, the margin for the clocks of
  two nodes) is treated as absent and its cookie cleared, and a sign-in that
  began before it ends. A reset signs nobody in: no browser session, and the
  code and the ID token carry no `auth_time` and no `amr`. A registration or a
  reset that waits at its consent screen is no longer decided for the account
  once a later reset has advanced its epoch: it asks for a sign-in instead. Until the
  passkey and TOTP steps are served, an account that holds one cannot finish a
  reset on these pages. The flow is graphed in
  `graphs/flows/core/password-reset`.
- **Registration with `prompt=create`** ([#640], ADR-017 Decisions 3, 8 and
  10, ADR-020 §3, OpenID Connect Prompt Create 1.0). `/oauth/authorize`
  accepts `prompt=create`, which starts a registration interaction in the
  Interaction API instead of a sign-in. It is off unless both the realm and the
  client allow it: the realm's `accounts.allowSignUp` (seeded by
  `ALLOW_SIGN_UP`, off by default; the same switch upstream sign-up reads) and
  the client's new `hosted_flows` list naming `register`. `hosted_flows` is the
  nullable column `oauth_clients.hosted_flows` (migration 0061), which only
  the `db:seed-oauth-clients` manifest writes; no client can set its own. The
  request needs the `openid` scope and no `max_age`, else `invalid_request`; a
  client not allowed gets `unauthorized_client`, a realm that does not allow
  sign-up `invalid_request`; each refusal is recorded as `authorization.failed`.
  The sign-in engine registers the account in this order: the address, then an
  8-digit `verify_account` code with the same step and timing for every
  address (a new address gets the code, an existing account's address the
  code and an "account exists" notice, a disabled user's address no mail), then
  `new_password` with `purpose: "register"` under the realm's password policy
  and breach list. Only then is the account created, in one database
  transaction with its verified password credential, its verified email
  attribute and `user.registered`; an address taken meanwhile ends the
  transaction. An address an account already holds is helped to sign in to it
  instead (an unclaimed account too, until [#641]). A registration signs nobody
  in: no browser session, and the code and the ID token carry no `auth_time`,
  no `amr` and no session. Discovery's OpenID Provider metadata gains
  `prompt_values_supported` (`none`, `login`, `consent`, and `create` only while
  the realm allows sign-up and the Interaction API is on). The flow is graphed
  in `graphs/flows/core/sign-up`, and `graphs/flows/core/authorization` gains
  the `prompt=create` checks.
- **Breached-password check and the forced password update** ([#635],
  ADR-020 §3, ADR-017 Decisions 4 and 8, NIST SP 800-63B-4 §3.1.1.2). A realm
  chooses in the new policy `password.breachListSource` which breach list
  passwords are checked against: `off` (the default, seeded from
  `PASSWORD_BREACH_LIST_SOURCE`; nothing changes), `local` (the operator's
  file of SHA-1 digests at `BREACHED_PASSWORD_LIST_PATH`, at most 5,000,000,
  loaded at boot and again within 30 seconds of the file changing) or `k_anonymity` (a range lookup at
  `BREACHED_PASSWORD_RANGE_URL`, such as Have I Been Pwned's, that sends only
  the first five hex characters of the password's SHA-1, padded, through the
  egress client, with no redirect and a three-second limit). `POST
  /auth/register` refuses a listed password as `blocklisted`. In the
  Interaction API, a correct password on the list, or an account holding the
  new `update_password` required action (table `user_required_actions`,
  migration 0059: `update_password`, `setup_mfa`, `setup_passkey`,
  `complete_profile`), does not complete the sign-in: an account with a second
  factor proves it first, a password-only account an 8-digit `recovery` code
  to its address (a `verify_account` code the sign-in already took counts),
  and then the `new_password` step with `purpose: "update_required"` asks for
  a new password that meets the realm's policy and is not on the list. Until
  it is set, no code or session is issued. A check that fails (a list that
  did not load, a lookup that failed or was refused) never blocks a sign-in, a
  password update or a registration: it is counted on
  `qauth_breached_password_checks_total` with its reason and written as the
  new `user.password_breach_check_failed` event. The check at sign-in and the
  forced update run only in the Interaction API, which `/oauth/authorize`
  uses while `INTERACTION_UI_ENABLED` is on; the legacy `/auth/login` and
  `/ui/login`, the default browser path, check neither the list nor
  `update_password` until they move onto the sign-in engine ([#709]). No route
  writes `update_password` yet: the admin API ([#700]) and the account's
  "this wasn't me" ([#689]) will.
- **Back-channel logout** ([#624], OpenID Connect Back-Channel Logout 1.0,
  ADR-019 Decisions 4, 8 and 9, ADR-017 F0). A client may register
  `backchannel_logout_uri` and `backchannel_logout_session_required` through
  dynamic registration, a client metadata document or the seed manifest
  (migration 0058). The URI must be an absolute `https` URI without a fragment
  or user information, and a URI the client registers must resolve only to
  public addresses: the egress client checks it at registration, and a
  refused one is `invalid_client_metadata` (a document drops it; a check that
  failed rather than refused, such as a name that did not resolve now, keeps a
  document's URI, since delivery checks again). Only a URI an admin sets, through the seed manifest, may
  use the egress allowlist. Whenever a session ends (RP-initiated logout,
  `POST /auth/logout`, sign out everywhere, a password reset, an admin, a
  retired key, the session limit or the session lapsing), the session
  revocation writes one `user.client_session_ended` event for each client the
  session served that has a URI, in its own transaction. The `delivery` role
  turns each into a logout token for that client (`typ: logout+jwt`; `iss`,
  `aud` = `client_id`, `iat`, `exp` two minutes later, `jti` = the delivery id,
  `events`, `sub` and `sid`; no `nonce`), signed by the signer with the
  key and in the algorithm of the realm's ID tokens (§2.4: `RS256` while the realm holds an RS256
  token key, else `EdDSA`), and POSTs it as the `logout_token` form
  parameter through the egress client, which checks the address again at
  every attempt. The signer holds every event token, a Security Event Token or a logout token,
  to its kind: no
  `scope`, `client_id`, `nonce` or other grant claim, an `events` object, no
  `sub` or `exp` in a Security Event Token, and for a logout token the
  back-channel logout event alone, an `aud`, a `jti`, a `sub` or `sid`, at most two
  minutes of life and no claim but `aud`, `iat`, `exp`, `jti`, `events`, `sub` and `sid`
  (`LOGOUT_TOKEN_CLAIMS`); anything else is refused (`INVALID_CLAIMS`). A delivery
  route may now ask the delivery role to start a realm's first fan-out a set
  time back rather than at the horizon (`DeliveryRoute.backfillMs`, at most 30
  days); back-channel logout starts a day back, so a notice committed before
  the role first listed the realm is sent late rather than lost. A `5xx`, `408`, `429`, timeout or network failure is retried
  on the delivery schedule with the same `jti`; any other answer is final. A
  failed delivery never holds a sign-out back: it is recorded on the delivery
  row and counted in `qauth_events_delivery_attempts_total` under the kind
  `backchannel_logout`. A client that needs `sid` gets no token without one.
  Discovery lists `backchannel_logout_supported` and
  `backchannel_logout_session_supported`. `logout+jwt` is now a `token_signing` type
  (`JWS_TYP_BY_PURPOSE`), so a relying party verifies a logout token at `jwks_uri` with the keys
  it verifies ID tokens with; the realm JWKS and `/ssf/jwks.json` are unchanged. The signer's
  grants name token types (`SIGNER_POLICY`): the `delivery` role may have a `logout+jwt` signed
  with the token key and a `secevent+jwt` with the event key, and no access token, ID token or
  ID-JAG; the `api` role signs no logout token, and `signHybrid` none at all. ADR-019 Decision 9
  is amended for this. The `delivery` role's database user reads the client
  columns the route needs, and the role loads the egress plugin. New
  libraries `@qauth-labs/server-backchannel-logout` and
  `@qauth-labs/fastify-plugin-backchannel-logout`; conformance rows in
  `docs/conformance/requirements/oidc-backchannel-1_0.json`.

- **RP-initiated logout** ([#675], OpenID Connect RP-Initiated Logout 1.0,
  ADR-017 phase F0, ADR-019 Decision 4). `GET` and `POST /oauth/end-session`,
  listed in discovery as `end_session_endpoint`, sign the browser out at an
  app's request. An `id_token_hint` must verify with the realm's token keys and
  issuer; an expired one is accepted. `client_id` must be the hint's audience.
  `post_logout_redirect_uri` must be one of the client's new
  `post_logout_redirect_uris` (migration 0057; the seed manifest, dynamic
  registration and CIMD documents take it), matched exactly; any other value
  gets an information page and never a redirect. Only a valid hint that names
  the signed-in account and, by its `sid`, the session ends the session at
  once; any other signed-in browser gets the `logout_confirm` step (an
  interaction of purpose `logout`, or a plain form while
  `INTERACTION_UI_ENABLED` is off), so a cross-site request ends nothing. A
  client the operator did not set up is not redirected to before the browser
  has seen a QAuth page: the signed-out page links to its return URI instead.
  The session ends through the session service, which tells its listeners for
  back-channel logout (#624); no refresh token is revoked. Request logs censor
  `id_token_hint` and `logout_hint`.
  `GET /oauth/end-session/status` says whether the browser is still signed in.
  `user.signed_out` gains `sid`, and its CAEP `session-revoked` SET then names
  the user and the session as a complex subject; `interaction.created` gains the
  `logout` purpose. The `web` role now loads the JWT plugin to verify the hint.

- **A database user for each service role** ([#498], ADR-019 Decisions 8 and
  9). A declarative grants map
  (`libs/infra/db/src/lib/database-users/grants-map.ts`) says which role may
  `SELECT`, `INSERT`, `UPDATE` or `DELETE` each table, the columns `delivery`
  reads of tables it may not read whole, and the definer functions each role
  may execute. `realm_keys` is the signer's alone; every role reads
  `realm_public_keys` and only the signer writes it; no role writes
  `audit_logs`; no role user holds `TRUNCATE`, `REFERENCES` or `TRIGGER`,
  creates a table in the schema, or alters or drops one. The new `nx run infra-db:db:grants` command,
  and the migration runner after its migrations, apply it to the users named by
  `DB_USER_WEB`, `DB_USER_API`, `DB_USER_ADMIN`, `DB_USER_SIGNER` and
  `DB_USER_DELIVERY`, as the owner of the tables, in one transaction under the
  migration lock: each user's grants on the schema are revoked, the map's
  granted, and the run commits only once every user holds exactly them, through
  `PUBLIC` and every role the user can reach (`SET ROLE` included) counted. A
  superuser, the owner, a member of the owner, a missing user, and a user with
  `REPLICATION`, `CREATEROLE`, `BYPASSRLS`, a predefined role that reads past
  the grants or `CREATE` on the database are refused, as is a `SECURITY
  DEFINER` function `PUBLIC` may execute. It creates no user and sets no password,
  and with no `DB_USER_*` set (a single deployment) it does nothing. A partial
  set exits `2`; grants the runner could not apply exit `5` with the
  migrations applied. `--check` reports drift; `--print` prints the SQL.
  Migration 0055 adds `ssf_subject_events_pending`, a `SECURITY DEFINER`
  function the SSF subject sweep calls instead of reading `events`, granted to
  `api` alone.
- **Published container images** (ADR-018 §6). A release tag now publishes
  `ghcr.io/qauth-labs/qauth/auth-server` and
  `ghcr.io/qauth-labs/qauth/migration-runner` for `linux/amd64`, pushed by
  digest, signed with cosign (keyless) and carrying build-provenance and SPDX
  SBOM attestations (the new `release-images.yml` workflow). A stable `vX.Y.Z`
  is tagged `X.Y.Z` and `X.Y`, a release candidate only its own version, and
  there is no `latest` before 1.0. The publish jobs wait for a maintainer in the
  `release` environment. The developer portal is not published: its build bakes
  in the auth server's public URL. The docs site's new **Published images**
  page (`operate/images`) shows how to pin the digests and verify them.
- The auth-server image installs `tsx` at the exact version the lockfile
  resolves (4.23.15), not the floating `tsx@4`.
- **npm releases of the SDK packages** ([#596], ADR-018 §6). The SDK packages
  carry QAuth's own version: the release tag `vX.Y.Z` or `vX.Y.Z-rc.N` that
  publishes the images also packs every SDK in `libs/sdk/` at that version (the
  workspace `package.json` files stay at `0.0.0`; the job writes the version in
  before packing). Each tarball is checked: it may hold only `package.json`,
  `README.md`, `LICENSE` and compiled `dist/`, with no environment, test,
  source-map or source file, no private key or build-machine path, and complete
  metadata. It is then installed into an empty project, where every entry point
  must import and type-check. Last, it is staged on npm through trusted
  publishing, with no stored token and with provenance, in the `npm`
  environment, and goes live only when a maintainer approves it with 2FA. A
  release candidate goes to the `next` dist-tag and a release to `latest`;
  before 1.0 the versions are `0.x`. The SDK release notes are QAuth's CHANGELOG
  section, attached to the draft release as `release-notes-<version>.md`; the
  release body only links that section, so a long CHANGELOG cannot exceed the
  repository host's 125,000-character limit on a release body ([#1012]). Every
  pull request runs the same stamp, pack, check and install as a dry run, and
  builds the release body and notes. `@qauth-labs/resource-guard` is the first package: ESM with type
  declarations, an `exports` map, `engines` and its licence. `RELEASING.md` is
  the maintainer guide for both the images and the packages: release, rollback
  (deprecate, never unpublish) and the version rule.
- **`@qauth-labs/plugin-sdk`: write a plugin in its own repository** ([#1009],
  ADR-018 §4 and §6). The AuthMethod contract, the experimental item
  `plugin-api`, is now the SDK package `@qauth-labs/plugin-sdk`, which depends
  on no other QAuth package and takes Zod as a peer. Its main entry point holds
  what a plugin imports: the `AuthMethod` interface and the types it uses (the
  context, the egress client and the `CredentialProvider` half), the contract's
  constants with `AUTH_METHOD_PLUGIN_EXPORT`, its errors and its static checks.
  `/testing` holds the contract test kit, `checkAuthMethod`, and `/host` the
  engine and context the server builds around a method. The server imports the
  contract from the SDK and declares none of it again; a test fails on a
  second copy. Like `resource-guard`, the package has an `api-report.md` that
  CI checks and an Experimental README, and it is released through the npm
  release workflow: the first publish is `0.2.0-rc.1`, on the `next` dist-tag.
  The release dry run now builds and tests the SDK's example plugin
  (`libs/sdk/plugin-sdk/examples/minimal-plugin`) against the packed tarball in
  an empty project. The AuthMethod contract page gains _Write a plugin in your
  own repository_. The `testing` entry point of
  `@qauth-labs/server-federation`, a workspace package that was never
  published, is gone: import the kit from `@qauth-labs/plugin-sdk/testing`.
  The container image now deploys workspace packages with all their files
  (`deployAllFiles`), since the image runs the server from source.
- **First-party plugins in their own repositories, and a plugin added to the
  server image** ([#672], ADR-018 §3). ADR-018 §3 is amended: a first-party
  plugin is one QAuth makes and releases, and it may live in its own
  repository, on its own version line, depending only on the published plugin
  SDK. The GitHub provider plugin, `@qauth-labs/plugin-github`, is the first,
  built and released from `qauth-labs/plugin-github`; it is not on
  `FIRST_PARTY_AUTH_METHOD_PLUGINS`, so it loads only with
  `PLUGIN_API_ENABLED=true`, like any package the operator installs. The
  _Published images_ page gains _Add a plugin to the image_: a Dockerfile that
  installs a plugin package with npm from a lockfile the operator has read
  (nested, without its peer dependencies, so it takes the server's Zod) and
  copies it into `/app/node_modules` of the
  published `auth-server` image. The AuthMethod contract page names the plugin
  as its example of a plugin in its own repository. The server itself is
  unchanged: it loads such a package as it is.
- **A registry of configuration keys** ([#449], ADR-018 §5). Every environment
  key the auth server and the developer portal read has one entry in
  `libs/server/config/src/lib/registry/`: a tier (stable, advanced or
  experimental), a role (deployment or realm seed), a default and one sentence.
  The docs site's new **Configuration** page (`operate/configuration`) is
  generated from it, and tests fail when the registry, the env schemas, the page
  and `.env.example` disagree. Stable keys follow the deprecation policy, an
  advanced key may change in a minor release, and an experimental key may change
  at any time.
- **A typed, versioned schema for realm policies** ([#514], ADR-019 Decisions 7
  and 10, ADR-018 §5). The new library `libs/server/realm-policy` defines the
  realm policies once, at schema version `1-rc.0`, as groups of fields made with
  `policyField`: each field carries the environment key that seeds it, its
  default, which way is stricter (`lower-is-stricter` to `opaque`), when a change
  is a security operation (`never`, `loosening` or `any-change`) and with which
  effects, whether it is a secret or environment-bound, and one sentence with a
  docs link. Eight groups ship: `tokens`, `accounts`, `password`, `bruteForce`,
  `registration`, `mail`, `posture` and `admin`; other areas add theirs with
  `registerPolicyGroup`, and a name is taken once. `diffPolicies` marks each
  changed field as tightening, loosening or neutral with its class and effects,
  and a change it cannot place counts as a loosening. `defaultsFromEnv` gives a
  new realm's policies, and `toJsonSchema` the JSON Schema of the stored
  document, a write and the realm representation, where a secret such as the
  SMTP password appears only as `passwordSet`. The docs site's new **Realm
  policies** page (`reference/realm-policies`) is generated from the schema.
  Nothing reads the policies from the realm row yet.
- **Realm policies on the realm row** ([#516], ADR-019 Decision 10, ADR-020
  §2). Migration 0046 adds `realms.policies` (jsonb), `policy_schema_version`
  and `policies_version`, the counter the admin API will use as `ETag` and
  `If-Match`. Four existing columns stay the storage of their fields
  (`access_token_lifespan`, `refresh_token_lifespan`,
  `dynamic_registration_allowed_scopes`, `max_environment_laxity`); every other
  field is in the document, and a secret field never is. A new realm stores
  `defaultsFromEnv` of the environment the server runs with. At the first boot
  after the upgrade the default realm's boot step fills each realm that has no
  policies yet with the environment's values, keeping the environment ceiling
  and a non-empty dynamic registration allowlist its row held, with an
  `UPDATE ... WHERE policies_version = 0`, so the first node wins; from then on
  an environment key changes no existing realm. Each boot names every seed key
  still set, once: a warning ("only seeds new realms and is ignored") for a
  policy the server reads from the row (the dynamic registration allowlist, the
  environment ceiling), and an info line for any other: the server still
  applies the key, a change of it never reaches the stored value, and the
  stored value applies once that area reads the row. `/oauth/register` and the
  clients API no longer write `DEFAULT_DYNAMIC_REGISTRATION_SCOPES` into a
  realm's allowlist: they read the realm's list, or for a realm with no
  policies yet the list its fill will hold. A plain realm create or update
  writes no policy, the four column-backed fields included. The new
  `fastify.policyStore` (`@qauth-labs/fastify-plugin-realm-policy`) reads a
  realm's policies off its row with no query and updates them only with the
  expected `policies_version`; the trigger `realms_policies_version` raises the
  counter on every change of the policies, whoever writes them. The interface
  `RealmSecretStore` names where secret fields go; the store itself comes with
  [#529], and until then a write that sets a secret is refused. The flows still
  read the environment until they move to the row ([#527], [#528], [#529],
  [#534]); the token lifetimes moved with [#527], the sign-in policy with [#528],
  the mail transport and sender with [#529] and CIMD with [#534] (below). See
  **Realm policies move onto the realm row** in `operate/upgrades`.
- **Stored realm policies of an earlier schema version are upgraded** ([#908],
  ADR-018 §5). A release that changes `REALM_POLICY_SCHEMA_VERSION` ships an
  upgrade from the version before it in `REALM_POLICY_UPGRADES` (none yet: the
  version is still `1-rc.0`). The policy store reads a document stored under an
  older `policy_schema_version` through those upgrades, an update stores the
  upgraded document under the current version, and the boot writes it once
  (`realm policies of an earlier schema version upgraded to this release's`).
  A document of an older version that no upgrade reaches is refused on read
  and on write rather than read with the new schema, where a renamed field
  would read as its possibly looser seed, and the boot warns about it. A document of a
  later version, during a rolling upgrade, is still read and never written.
  `version.ts` lists what a version change ships, and a contract test fails
  while the upgrades do not lead from `1-rc.0` to the current version.
- **Each realm sends its mail through its own transport and sender** ([#529],
  ADR-019 Decisions 7, 9 and 10). The mail sender reads a realm's `mail.*`
  policies (transport, sender address and name, SMTP host, port, TLS and user)
  from its row for every mail, and builds the realm's provider on its first
  mail after a change, keyed by realm id and `policies_version`, so a change
  reaches the next mail without a restart; app.ts no longer builds one provider
  for the process. The SMTP password and the Resend API key go to the new
  realm secret store: migration 0049 adds `realm_secrets`, which holds each
  value encrypted with the realm's data-at-rest key by the signer, under a
  context that names the field, and CHECKs refuse anything but that ciphertext.
  The representation (`policyStore.representation`) shows only `passwordSet`
  and `apiKeySet`; logs, errors and the audit diff never carry a value. Only
  the mail sender is handed the store's reader of a value (no decorator holds
  one), and the signer lets the `api` role decrypt only a context under
  `realm_secrets:mail.`. The first boot that can encrypt stores
  `SMTP_PASSWORD` or `RESEND_API_KEY` in the default realm, once, and records
  an unset one, unless the realm's stored transport needs it: then a later
  boot whose environment sets it still stores it. Every other realm whose
  stored transport is the environment's and needs the secret (as the
  upgrade's fill leaves each realm) gets it too, and nothing is recorded
  there; `SMTP_PASSWORD` goes to no realm whose stored SMTP host, port or user
  is not `SMTP_HOST`, `SMTP_PORT` and `SMTP_USER`, which is logged as an error.
  Later boots ignore both keys for a realm that has the secret and warn while
  they are set. A policy update that selects `smtp` without its host, port,
  user, sender address and password, or `resend` without its sender address
  and API key, is refused (422 `unprocessable_content`, with a JSON Pointer
  per refused field in `errors`), and so is one that selects `smtp` or changes
  its host, port or TLS mode without giving the password again; an update
  that changes nothing of `mail` is not checked, and a gap the realm already
  had does not refuse an update. The boot no longer refuses an incomplete
  environment, and warns for each setting or secret the default realm's
  stored transport lacks. Until the admin API's policy update ([#517]) ships, a mail secret is
  replaced by deleting its `realm_secrets` row and restarting with the new
  value, as `operate/upgrades` describes. Mail is
  sent from `EMAIL_FROM_NAME <EMAIL_FROM_ADDRESS>`, as the realm stores them.
  Each boot also warns when a seed key of a policy the server reads from the row
  is stricter than the stored value, or, for a policy with no order, differs
  from it. See **Mail secrets move into the realm** in `operate/upgrades`.
- The auth-server logs a warning at boot for each experimental key or value that
  is set. A key or value that switches on an experimental feature warns through
  that feature instead (below).
- **The experimental-feature registry** ([#476], ADR-018 §4 and §5).
  `libs/shared/stability` lists the six experimental items of ADR-018 §4, each
  with its switch, the spec it implements and the four conditions it must meet
  to become stable, with their evidence. Only the `oid4vp-1.0-base` verifier
  profile is built today. The docs site's new **Experimental features** page
  (`reference/experimental-features`) is generated from it, and
  `node scripts/experimental-status.mjs` prints each item's conditions;
  `--check-stable` fails when an item marked stable lacks evidence.
- The auth-server logs one warning at boot for each experimental feature that is
  on, with the feature's id, "may change in a minor release" and its docs link:
  `oid4vp-1.0-base` with `WALLET_FEDERATION_ENABLED=true` and
  `OID4VP_VERIFIER_PROFILE=oid4vp-1.0-base`, which ADR-018 §4 marks
  experimental; the setting works as before. With wallet sign-in off the base
  profile does not run, and nothing is logged for it.
- **Experimental items stay out of discovery and the default API** ([#477],
  ADR-018 §5). Each registry item lists the discovery members it adds, and the
  discovery documents carry them only while the item is on: absent, never
  `null` or `false`, while it is off. Each built item names the docs page that
  documents it; a page whose frontmatter sets `experimental: true` shows an
  "Experimental" banner, and the registry's tests hold flagged pages and items
  one to one (the wallet sign-in page is the base profile's). The stable-surface
  check now fails on an experimental operation in the default-flag OpenAPI
  export, and the exporter refuses a default surface with an experimental item
  on or a maximal one that leaves a built item off. The wire suite checks that a
  default deployment answers every experimental operation as a route that does
  not exist and lists no experimental discovery member.
- **Background jobs** ([#452], ADR-019 Decision 8). The auth-server runs
  periodic jobs in-process. A Postgres advisory lock keeps each job to one node
  per interval when several nodes share the database, and a job whose node dies
  moves to another node at the next interval. Runs are logged and counted in
  `qauth_job_runs_total`, and on `SIGTERM` a running job is told to stop and
  given up to 5 seconds. The first job, `purge-expired`, runs hourly and deletes expired
  authorization codes, refresh tokens, email verification tokens and OID4VP
  request states, which nothing removed before. Refresh tokens are deleted by
  family, once the family's newest token has expired, so replaying a rotated
  token still revokes its family for as long as the family has a live token.
  The docs site's observability page (`operate/observability`) describes the
  jobs.

- **Schema**: migration 0024 adds the tables that will hold each realm's keys
  ([#461], ADR-019 Decision 9). `realm_keys` stores a key per realm and
  purpose, envelope-encrypted, with its lifecycle status (`next`, `active`,
  `retired`, `compromised`) and times; one `active` key per realm, purpose,
  scope and algorithm, and `kid` unique per realm. `realm_public_keys` holds
  the public JWK of each published key, so roles that may not read
  `realm_keys` can still serve the JWKS and verify tokens. The migration is
  additive and needs no special deploy ordering. Nothing writes the tables
  yet: keys are still read from the environment until key generation lands.

- **Envelope encryption for stored keys** ([#462], ADR-019 Decision 9). The new
  library `@qauth-labs/server-keys` encrypts key material with a random 256-bit
  data key and AES-256-GCM, and wraps the data key with a key-encryption key
  (KEK) from a pluggable provider. The associated data binds each key to its
  realm, purpose, scope, `kid` and algorithm, so a row copied to another realm
  does not open. The default provider (`KEK_PROVIDER=local`) reads `KEK` or
  `KEK_PATH`, plus `KEK_PREVIOUS` or `KEK_PREVIOUS_PATH` during a KEK rotation;
  any other `KEK_PROVIDER` value loads the optional package
  `@qauth-labs/keys-<name>`. The five keys are stable and listed on the
  configuration page. The auth-server reads them since the key import at
  first boot ([#485]): `NODE_ENV=production` refuses an unset KEK and the
  published development KEK.

- **The KEK in AWS KMS** ([#577], ADR-019 Decision 9). The optional package
  `@qauth-labs/keys-aws-kms` keeps the key-encryption key in a symmetric KMS key:
  `KEK_PROVIDER=aws-kms` makes the signer load it, and it sends data keys to KMS
  `Encrypt` and `Decrypt` with the key's associated data as the encryption
  context. Signing stays local. `KEK_AWS_KMS_KEY_ID` names the key by its ARN
  (an alias is refused) and `KEK_AWS_REGION`, optional, must match it;
  credentials come only from the default AWS credential chain. `kekRef` is the
  key ARN and the key material that wrapped the row. KMS calls are tried at most
  3 times, with connection and request timeouts. The auth server does not depend
  on the package and its image does not carry it; the package's README shows
  how to add it, the IAM policy of the signer role (`kms:Encrypt` and
  `kms:Decrypt` on the one key) and what happens during a KMS outage.

- **The KEK in a Vault Transit key** ([#578], ADR-019 Decision 9). The optional
  package `@qauth-labs/keys-vault` keeps the key-encryption key in a key of
  Vault's Transit engine: `KEK_PROVIDER=vault` makes the signer load it, and it
  sends data keys to Transit `encrypt` and `decrypt` with the key's associated
  data as the Transit `context`. Signing stays local. The key must be created
  with `derived=true`: Vault ignores the context of a key that is not derived,
  so the provider refuses one, and every wrap is decrypted once more under
  another context, which Vault must refuse. A key that can leave Vault
  (`exportable`, `allow_plaintext_backup`) or be deleted (`deletion_allowed`)
  wraps nothing; unwraps go on with a warning, so the stored keys still open
  until the KEK rotation ([#545]) moves them. An imported key only warns.
  `kekRef` is the key's path and version (`vault:transit/keys/qauth-kek#v2`), so
  a Transit key rotation shows which rows to re-wrap. Settings are
  `KEK_VAULT_ADDR` (`https` only), `KEK_VAULT_TRANSIT_KEY`, and optionally
  `KEK_VAULT_TRANSIT_MOUNT`, `KEK_VAULT_NAMESPACE` and `KEK_VAULT_CA_CERT_FILE`;
  the provider logs in with a token from `KEK_VAULT_TOKEN_FILE` or with AppRole
  (`KEK_VAULT_ROLE_ID`, `KEK_VAULT_SECRET_ID_FILE`), never with a credential in
  a variable. It renews the token before it expires and logs in again at its
  maximum TTL, revoking the AppRole token it replaces; a revoked token fails
  with `KEK_ACCESS_DENIED`, and a root token or one that never expires logs a
  warning. `KekProvider` gains an optional `close()`, which the signer calls
  when the server closes, so the token stops renewing. The auth server does not
  depend on the package and its image does not carry it; the package's README
  gives the exact Vault policy of the signer role, which the new container suite
  applies to a Vault dev server.

- **The KEK in an HSM, through PKCS#11** ([#579], ADR-019 Decision 9). The
  optional package `@qauth-labs/keys-pkcs11` keeps the key-encryption key in a
  hardware security module: `KEK_PROVIDER=pkcs11` makes the signer load the
  vendor's PKCS#11 library (`KEK_PKCS11_MODULE`), log in to the token in
  `KEK_PKCS11_SLOT` with the PIN from `KEK_PKCS11_PIN_PATH`, and wrap data keys
  with the AES-256 key labelled `KEK_PKCS11_KEY_LABEL`, which never leaves the
  HSM. It wraps with `CKM_AES_GCM` and the key's associated data;
  `KEK_PKCS11_MECHANISM=aes-key-wrap` uses `CKM_AES_KEY_WRAP` for an HSM without
  AES-GCM, binding the associated data with a digest wrapped beside the data
  key. Unwraps read both formats. Each version of the KEK is a key with the
  label and its own `CKA_ID`; the highest wraps, and `kekRef` is
  `pkcs11:<label>#<CKA_ID>`. A key that is not AES-256 or can leave the HSM wraps
  nothing. The PIN is never read from a variable and never logged. Each provider
  keeps one session and reopens it, logging in again, when the HSM drops it. The
  binding, pkcs11js, is compiled by the package's `binding` target rather than
  at install. HSMs that draw the AES-GCM IV themselves in FIPS mode are not
  supported yet. The auth server does not depend on the package and its image
  does not carry it; the package's README covers SoftHSM for tests and a real
  HSM, and CI runs the KEK provider contract against SoftHSM.

- **Schema**: migration 0025 gives every realm an issuer and hosts ([#470],
  ADR-019 Decision 1). `realms.issuer` holds the realm's issuer: an `https`
  URL (plain `http` only on `localhost`, for development) without a trailing
  slash, white space, control characters or a backslash. `realms.is_operator`
  marks the operator realm, of which
  there is at most one. The new `realm_hosts` table maps each host to one
  realm, as its `primary` host (at most one per realm, never an IP literal) or
  as an `endpoint` host for server-to-server callers. A host exists once across
  every realm and both kinds. Once set, a realm's issuer and primary host
  cannot change: database triggers refuse it. Existing realms keep a NULL
  issuer and no host, and nothing reads the new columns yet, so the upgrade
  changes no behaviour. A later boot step fills the default realm from
  `JWT_ISSUER`. `normaliseRealmHost()` in `@qauth-labs/shared-validation` is the
  one function that writes the stored form: lower case, punycode, no port and
  no trailing dot. It refuses wildcards, white space, empty labels and hosts
  over 253 characters.

- **The default realm at boot** ([#484], ADR-019 Decision 1). Before it
  listens, the auth-server finds the realm named by `DEFAULT_REALM_NAME`, or
  creates it, and gives it `JWT_ISSUER` as its issuer, without a trailing
  slash, and that URL's host as its primary host. When no realm is the
  operator realm, the default realm becomes it: in simple mode the two are one.
  The new stable key `DEFAULT_REALM_ENDPOINT_HOSTS` (comma-separated) adds
  endpoint hosts to the default realm, such as `auth-server`, the name the
  developer portal reaches the server by; the Compose file sets it, and a boot
  never removes one. The step runs in one transaction under a Postgres advisory
  lock, so nodes that start together create one realm. It logs one line,
  `default realm ready`, with the realm, issuer, host and operator flag, and
  warns when `JWT_ISSUER` has a trailing slash or a path. A realm from before
  migration 0025 keeps its id, users and clients, and only gains its issuer
  and host, so existing clients and tokens keep working. `DEFAULT_REALM_NAME`
  and `JWT_ISSUER` are documented as the single-realm settings.

- **Routing by host** ([#486], ADR-019 Decisions 1 and 8). A request belongs
  to the realm whose primary host or endpoint host equals the request's host,
  compared case-insensitively without the port or a trailing dot.
  `X-Forwarded-Host` counts only from a `TRUST_PROXY` address. Hosts are cached
  in-process: a known host for 30 seconds, an unknown one for at most 5. Every
  route names the hosts it answers on in `config.surface`: `browser` routes,
  which use the session cookie (`/oauth/authorize`, `/ui/*`, `/consents`,
  `/auth/link/wallet`), answer only on the realm host; `api` and `meta` routes
  also answer on its endpoint hosts; `/health` answers on any host. The server
  refuses to start when a route has no class. Every handler takes its realm
  from the one resolved ([#487], below). Problem documents gain the code
  `misdirected_request` (421).

- **Schema**: migration 0026 adds the admin audit log ([#448], ADR-019
  Decision 7, ADR-020 §3). `admin_audit_log` keeps one hash chain per target
  realm: each row carries a `seq` without a gap, the previous row's hash and
  its own, SHA-256 over the chain format's id (`qauth-admin-audit-chain/1-rc.0`,
  a release candidate until 1.0.0), that hash and the RFC 8785 canonical JSON
  of the row.
  A row records the actor and its kind (human admin, service account,
  break-glass operator or host operator), the full act chain when the actor
  acted for a user, the operation id, class, effects and outcome, the diff with
  every secret field masked, the approvals, the request digest and the trace
  id. Database triggers refuse `UPDATE` and `TRUNCATE`, accept a row only as
  the next link of its realm's chain, and accept a `DELETE` only of rows a
  checkpoint covers. `admin_audit_log_prune()` writes that checkpoint in
  `admin_audit_log_checkpoints` and removes a realm's oldest rows; a trigger
  accepts the checkpoint only over an unbroken run of rows at least 90 days
  old, so the chain still verifies after a prune. A table owner can still
  disable a trigger: the per-role database users (#498) are what keep the
  application from being one. In
  `@qauth-labs/infra-db`, `createAdminAuditLogRepository` gives
  `appendAdminAudit(tx, entry)`, which writes in the caller's transaction and
  calls an outbox hook after the insert, and `verifyAdminAuditChain(realmId)`,
  which reports the first row that breaks the chain;
  `adminAuditLogWriterGrantStatements()` grants a writing role `INSERT` and
  `SELECT` only. The migration is additive. Nothing writes the log yet: the
  admin API that will is still to come.

- **The event contract** ([#456], ADR-018 §3 and §5, ADR-019 Decision 8). The
  new library `@qauth-labs/shared-events` defines what an event looks like on
  every delivery route: an envelope (`id`, a UUIDv7 kept across routes and
  retries; `type`; `time`; `realm`; `category`, `user` or `admin`; `actor`;
  `subject`; `client`; `request`; `data`) and a registry of 33 event types,
  named `urn:qauth:event:<name>:v<N>-rc.<M>`, each with a payload schema, a category,
  a severity and the release it appeared in. Every event the auth server
  records today has a type, and a map from each earlier audit or log name to
  its type is ready for copying the audit log into the event store. A scanner
  enforces the payload rules of ADR-011 §8 and ADR-017 §11 (ids, not names or
  addresses; never a password, code, OTP, token, key, assertion or link;
  hidden identifiers as keyed HMACs) over every type's schema and every event.
  The JSON Schema of the envelope and of each type is published under
  `/schemas/events/` on the docs site and registered with the stable-surface
  guard, so a new required member fails CI and a new optional one passes. The
  docs site's new **Events** page (`reference/events`) is generated from the
  registry. Every type is a release candidate (`:v1-rc.0`) until QAuth 1.0.0:
  nothing about it is promised before then, a breaking change raises the
  candidate number, and 1.0.0 drops the suffix. The auth server emits them
  since [#458].

- **Admin events, with a diff, masked secrets and a hash chain** ([#459],
  ADR-020 §3, ADR-019 Decision 7). Every admin change becomes one
  `admin.change_applied` event, written in the transaction of the change with
  `emitAdminEvent(tx, { realm, actor, operation, target, before, after,
  approvals })` from `@qauth-labs/infra-db`. Its `data.diff` lists the changed
  fields by JSON Pointer with their old and new values: unchanged fields are
  left out, nested objects are diffed, arrays are shown whole. A secret field
  holds `***`: one the operation marks, and one whose name looks like a secret
  by the payload rules, marked or not; a token- or key-shaped string is masked
  wherever it sits. `data.approvals` records both approvals of a two-admin
  operation, each with the approver, the passkey credential id and who created
  the approver's account. A command-line tool on the server host records itself
  as an `operator_cli` actor with the operating-system user
  (`operatorCliActor()`). Admin events are always on: no environment key and no
  realm setting turns them off. Tests fail when a configuration key, a realm
  column or a member a realm `jsonb` column's type declares names events
  (`event`, `audit`, `log`, `sink`, …) and no allow list says why it turns
  nothing off ([#827]). Today only the client suspension
  command writes admin events, which now join the chain; the admin API that
  will write the rest is still to come.
- **Schema**: migration 0032 chains admin events by hash ([#459]). Each admin
  row of `events` stores the hash of the realm's admin row before it as
  `prev_hash`, and its own `hash` is SHA-256 over the chain format's id
  (`qauth-event-chain/1-rc.0`, a release candidate until 1.0.0), `prev_hash`,
  the row's `xid` and the RFC 8785 canonical JSON of the envelope. The `xid` decides where a
  reader of the stream finds the row, so a row whose `xid` was moved breaks the
  chain at that row ([#827]). Every event of an admin type joins the chain,
  through `emit` as well: the writer takes the realm's advisory transaction
  lock, and a unique index on `(realm_id, prev_hash)` keeps a writer that raced
  it from forking the chain. `verifyChain(realmId, from?)` and the command
  `pnpm --dir libs/infra/db exec tsx src/scripts/verify-event-chain.ts --realm=<name>`
  report the first
  admin event that was changed, or that follows one that was removed; run from
  a head kept outside the database, they also fail when the chain was cut back
  to before that head. The command exits 0 when the chain verifies, 1 when it
  breaks, 2 on a usage error and 3 when the check could not run, such as with
  the database unreachable or the realm not found, so a monitor does not report
  an outage as a tampered chain ([#827]). The Nx target
  `infra-db:events:verify-chain` runs the same script, but Nx reports every
  failure as 1. A second trigger refuses an admin row that does not
  follow the realm's head or sets its own `seq`. A trigger now refuses every
  `UPDATE` on `events`, the owner's included. The migration adds two nullable columns, checks, two indexes and the
  trigger; the check that admin rows are chained is added `NOT VALID`, so rows
  written before it, such as the client suspensions migration 0031 copied from
  `audit_logs`, are left as they are.
- **Schema**: migration 0033 adds the two functions a role that writes events
  reads through ([#827], ADR-019 Decision 7): `events_admin_chain_head`, the
  realm's chain head, and `events_own_row`, the row the calling transaction
  wrote. Both are `SECURITY DEFINER`, with `EXECUTE` revoked from `PUBLIC`.
  `eventsWriterGrantStatements()` grants a writing role `INSERT` on `events`
  and `EXECUTE` on the two functions, and no `SELECT`, so a writer cannot read
  any realm's events, request IPs, user agents or admin diffs. `verifyChain`
  and `events:verify-chain` run as a role that may read the table. A new
  trigger, `events_xid_from_transaction`, refuses any row whose `xid` is not
  the inserting transaction's, so a role that can insert cannot put a row,
  admin or user, behind a reader's position. The migration only creates the
  functions and the trigger.

- **Passkeys: the WebAuthn provider and the relying-party settings** ([#467],
  ADR-017 Decision 14, ADR-019 Decision 2). One WebAuthn `CredentialProvider`
  (`provider_type` `webauthn`, `external_sub` the credential id) that sign-in,
  account pages, admin sign-in and the Authority Tree approval will share. It
  asks for `attestation: "none"`, accepts EdDSA, ES256 and RS256 keys only,
  binds each single-use challenge to its transaction, requires user
  verification for sign-in and flags a sign counter that goes backwards.
  SimpleWebAuthn (`@simplewebauthn/server` 14.0.3, pinned) does the
  cryptography behind a `WebAuthnVerifier` port. Nothing calls the provider
  yet: `WEBAUTHN_ENABLED` is refused at boot until phase F2b is complete.
  `WEBAUTHN_RP_ID` defaults to the realm host; a parent domain needs
  `WEBAUTHN_RP_ID_ALLOW_PARENT_DOMAIN=true` and logs a warning at every boot.
  Migration 0028 adds `realms.webauthn_rp_id`, the RP ID lock that the realm's
  first passkey enrolment writes and a trigger keeps permanent, and the
  operator-set `oauth_clients.webauthn_allowed_origins` for native apps, set in
  the `db:seed-oauth-clients` manifest. While the RP ID is the realm host, the
  server serves `/.well-known/apple-app-site-association` and
  `/.well-known/assetlinks.json` from `WEBAUTHN_APPLE_APP_IDS` and
  `WEBAUTHN_ANDROID_APPS`; with neither set, both paths stay 404.

- **The DPoP proof verifier** ([#479], RFC 9449, ADR-014 §3, ADR-017
  Decision 14). `@qauth-labs/server-dpop` is the one verifier the token
  endpoint, the admin API, `resource-guard` and the Authority Tree will share.
  It takes the `DPoP` header, the request's method and URL and, at a protected
  resource, the access token, and returns the RFC 7638 thumbprint of the
  proof's key. It checks `typ` (`dpop+jwt`), an asymmetric algorithm from an
  allowlist (`none` and MAC algorithms can never be on it), a public `jwk`
  with no private members, `htm` and `htu` against the values the caller
  passes, `iat` within 60 seconds, `jti`, `ath` and, when an endpoint asks for
  one, a server-provided nonce, answered with `use_dpop_nonce`. Used proofs are
  recorded in Redis for the window; with Redis unavailable, every proof is
  refused. The library imports only `jose` and `node:crypto`, no Fastify.
  `test-vectors/dpop/proof.json` holds the RFC's example proofs and one
  failing case per check. The token endpoint uses it from [#480] (below).

- **DPoP-bound tokens at the token endpoint** ([#480], RFC 9449, ADR-014 §3,
  ADR-017 phase F3), behind `DPOP_ENABLED` (default `false`), which is no longer
  refused at boot. With it on:
  - a token request's `DPoP` proof binds the access token to the proof's key,
    whatever the grant: `cnf.jkt` in the token and `token_type: DPoP` in the
    response. The ID-JAG mint stays `N_A` and unbound.
  - `oauth_clients.dpop_bound_access_tokens` (migration 0037) marks a client
    that always uses DPoP; its token requests without a proof are refused with
    `invalid_dpop_proof`. Only the `db:seed-oauth-clients` manifest sets it
    (`dpop_bound_access_tokens: true`); dynamic registration, CIMD documents
    and `/api/clients` cannot.
  - `/oauth/authorize` reads `dpop_jkt` and binds the code to that key
    (`authorization_codes.dpop_jkt`), so the code is redeemed only with a proof
    under it. A public client's refresh token is bound to its proof key
    (`refresh_tokens.cnf_jkt`) and every rotation keeps it; a confidential
    client's refresh token is not bound. While DPoP is off, a code or refresh
    token bound while it was on is refused with `invalid_grant`.
  - discovery publishes `dpop_signing_alg_values_supported`, and introspection
    returns `cnf` and `token_type: DPoP` for a bound token.
  - `userinfo` and the other routes that read an access token from the
    `Authorization` header accept the `DPoP` scheme with a valid proof (its
    `ath` the token's hash), and refuse a DPoP-bound token sent as Bearer
    (`401 invalid_token`). A refusal under the `DPoP` scheme carries a
    `WWW-Authenticate: DPoP` challenge with the accepted algorithms.
  - a token exchange whose subject token is DPoP-bound needs a proof under
    that token's key; another key is refused with `invalid_request` until
    ADR-014's spawn assertion exists.
  - a proof's `htu` must name the endpoint URL discovery publishes, built from
    `JWT_ISSUER` (path included), also for a request sent to one of
    `DEFAULT_REALM_ENDPOINT_HOSTS`.

  With `DPOP_ENABLED` off the server reads no `DPoP` header and no `dpop_jkt`,
  and every response is the one it gave before. `token_type` in the token and
  introspection responses gains the value `DPoP`, an approved break of the
  stable surface.

- **The signer** ([#464], ADR-019 Decision 9). `@qauth-labs/server-keys`
  defines `Signer`, the one interface for private-key work: sign a JWS, sign
  the ADR-005 hybrid carrier, hand out the cookie HMAC secrets, encrypt and
  decrypt with the `data_at_rest` key, and read the verification keys and the
  realm JWKS. The signer sets `iss` from the realm row and `kid` from the
  active key; a caller can set neither. `token_signing` signs only `at+jwt`
  and ID tokens (and, since [#624], logout tokens), `event_signing` only
  `secevent+jwt`. Every
  call names its caller's role (`local`, `web`, `api`, `delivery`, `admin`),
  and a policy table decides what each may call. No operation returns a
  private key. The in-process signer unwraps a key on first use, keeps it in a
  bounded cache and re-reads the active key once a minute, so a signature with
  a warm cache runs no database query; a missing key is an error, never a new
  key. The KEK provider, envelope encryption and key factory move to the
  `@qauth-labs/server-keys/custody` entry point, and a lint rule lets only the
  signer's wiring, the new `@qauth-labs/fastify-plugin-signer`, import it.
  The auth-server registers the plugin for the key import at first boot
  ([#485]), and every token is signed through it ([#491]).

- **Schema**: migration 0029 adds the event store ([#457], ADR-019 Decision 8,
  ADR-018 §3). One append-only table, `events`, is both the transactional
  outbox and the event log: an event is written in the transaction of the
  change it records, so both commit or neither does. Each row is one envelope,
  plus `seq` and `xid`, the writing transaction's id. In
  `@qauth-labs/infra-db`, `createEventsRepository` gives `emit(tx, event)`,
  which checks the event against the registry and throws on an unknown type or
  a bad payload, and `emitInOwnTransaction(event)` for a caller without a
  transaction. `readAfter(realmId, position, limit, filters)` returns a realm's
  events in `(xid, seq)` order and only those older than every open
  transaction, so a reader never skips one that commits late; its position is
  opaque and names its realm. Every read needs a realm id. The price is lag: a
  transaction left open holds back the events written after it began, and the
  new gauge `qauth_events_oldest_unread_age_seconds` on `/metrics` shows how
  long. The migration only creates the table and its indexes. The auth server
  writes its events there since [#458]; the delivery role and the event API
  come next.

- **Events as OpenTelemetry logs** ([#541], ADR-018 §3, ADR-019 Decision 8).
  With `OTEL_EVENTS_ENABLED=true` (off by default) the auth-server sends every
  event it commits to the operator's OpenTelemetry collector as a log record,
  over OTLP/HTTP with JSON encoding. The body is the event envelope as JSON;
  the attributes are `qauth.event.id`, `qauth.event.type`,
  `qauth.event.category`, `qauth.realm`, `qauth.subject.id` and
  `qauth.client.id`; the severity is the type's; an active span gives the
  trace and span id, else the record carries `qauth.request.id`. The export
  reads `OTEL_SERVICE_NAME` and the standard `OTEL_EXPORTER_OTLP_*` variables
  of the logs signal, all advanced keys; with the export on, the boot refuses
  a malformed one.
  It is telemetry with no delivery guarantee: records wait in a bounded queue
  that drops the oldest when full, export never fails or slows a request, and
  `qauth_events_telemetry_dropped_total` on `/metrics` counts what was not
  sent. In `@qauth-labs/infra-db`, `createEventsRepository` takes a
  `telemetry` sink that it hands each event to once its transaction commits.
  The observability page (`operate/observability`) describes the setup.

- **The delivery role** ([#460], ADR-019 Decisions 8 and 9). A worker in the
  auth-server hands every event to every matching destination of a delivery
  route, at least once and with the event's own id, so a receiver drops a
  duplicate. Migration 0035 adds `event_deliveries`, one row per destination
  and event, and `event_delivery_positions`, the fan-out's place in each
  realm's stream per route kind; it is expand-only. The fan-out reads each
  realm below the event store's horizon, one node at a time per realm and
  kind, and a node moves only the positions of the kinds it has routes for. Workers claim
  deliveries with `FOR UPDATE SKIP LOCKED` and a lease, so a worker that dies
  leaves its deliveries to another, and a destination that is down holds only
  its own deliveries. A failed attempt is retried with exponential backoff and
  jitter (`EVENT_DELIVERY_MAX_ATTEMPTS`, `EVENT_DELIVERY_RETRY_INITIAL_DELAY`
  and `EVENT_DELIVERY_RETRY_MAX_DELAY`, advanced keys); after the last one the
  delivery ends `failed` and stays queryable. At shutdown the role waits for
  its attempts in flight and releases the rest. `/metrics` gains
  `qauth_events_pending`, `qauth_events_delivery_lag_seconds` and
  `qauth_events_delivery_attempts_total`. The new
  `@qauth-labs/server-event-delivery` exports `startDeliveryRole()` and the
  route interface the webhook and SSF routes will plug into; it holds no key,
  signs only through a signer handle, and an Nx constraint and a test keep
  every import path to key-loading code out of it.
  `@qauth-labs/fastify-plugin-event-delivery` runs it in-process, and
  `minOffered(realmId)` on the queue gives the retention job the lowest
  position every destination has finished. No route exists yet, so the role
  does nothing but publish its metrics.

- **Event retention** ([#536], ADR-020 §3, ADR-019 Decisions 7 and 10). A realm
  keeps its user events 90 days and its admin events 365 days by default, and
  never fewer than 90 days of admin events. Migration 0036 stores both on the
  realm row (`user_event_retention_days`, `admin_event_retention_days`, whose
  CHECKs refuse an admin value below 90), and `EVENT_RETENTION_USER_DAYS` and
  `EVENT_RETENTION_ADMIN_DAYS` seed a new realm's values; the realms
  repository applies the seeds to every realm it creates and refuses a value
  out of range. The hourly `event-retention` job, on one node at a time,
  deletes a realm's oldest events once they are past its retention and every
  enabled delivery destination has finished them, `delivered` or `failed`; a
  disabled destination holds nothing back, and cursor readers are not waited
  for. It deletes in batches of 1000, each a short transaction under the
  realm's lock, so two instances never delete a row twice. Admin events go
  only from the start of the chain, never its head, and only while each
  verifies; the last one deleted becomes the realm's anchor in the new
  `event_chain_anchors` table, written in the same transaction, and
  `verifyChain` starts from it. A changed old admin event stops the deletions
  and is logged. `eventRetentionGrantStatements()` gives the retention role
  the only `DELETE` on `events`. `/metrics` gains
  `qauth_events_retention_deleted_total` and
  `qauth_events_oldest_age_seconds`. The migration replaces
  `idx_events_time`, which no query used, with
  `idx_events_retention (realm_id, category, time)`.

- **The migration runner is one small command** ([#474], ADR-018 §5). The
  `migration-runner` image holds Node and one bundled program,
  `dist/apps/migration-runner/main.js`, with the migrations beside it, and no
  pnpm, nx or drizzle-kit; its build fails when one of them reaches the image.
  The runner takes a Postgres advisory lock, so a second runner waits and then
  finds nothing to do. It applies the pending migrations in one transaction,
  logs each with its duration, and exits `0` when the database is current, `1`
  when a migration failed (the run rolled back), `2` on a usage error and `3`
  when it could not start. `--check` lists the pending migrations, exits `1`
  when there are any and changes nothing. From a checkout,
  `pnpm nx run migration-runner:migrate` builds and runs it. The upgrade guide
  (`operate/upgrades`) now opens with the procedure every upgrade follows: back
  up, run the runner, start the new version.
- The auth server checks the schema at boot ([#474]). When the database lacks
  migrations of its release, it waits up to `DB_MIGRATION_WAIT_MS` (an advanced
  key, 60 seconds by default) for the migration runner, then exits non-zero
  naming them. A database ahead of the release is accepted with a warning, as
  during a rolling upgrade. `@qauth-labs/infra-db/migrations` exports the
  runner's work and the check; `awaitDatabaseMigrations` in
  `@qauth-labs/fastify-plugin-db` runs the check.

- **Schema**: migration 0030 reshapes the `sessions` table for browser sessions
  ([#468], ADR-019 Decision 3). Each row is one account signed in on one
  browser, tied to a realm and a user, and its `id` is the session's `sid`. It
  holds the authentication (`auth_time`, `amr`, `assurance_level`), the address
  and user agent at creation, `last_seen_at`, the absolute end `expires_at`, and
  `revoked_at` with a `revoked_reason`. A new unique constraint on
  `users (id, realm_id)` backs a composite foreign key, so the database refuses
  a session whose realm is not its user's. The token-session columns
  (`access_token_hash`, `refresh_token_hash`, `oauth_client_id`, `revoked`) and
  `last_activity_at` are dropped. The new `session_clients` table records which
  clients a session served, for back-channel logout. No code ever wrote the
  old table, so the migration deletes any rows it holds. Nothing reads or
  writes the new tables yet: browser sessions stay in Redis until the session
  service lands.

- **The browser session service** ([#469], ADR-019 Decision 3). The new
  `@qauth-labs/server-sessions` library creates, reads and ends browser
  sessions with Postgres as the source of truth and Redis as a cache in front
  of it, and the auth-server decorates it as `fastify.sessionService` through
  `@qauth-labs/fastify-plugin-sessions`. A read takes the realm and the `sid`,
  goes to Redis first and to Postgres on a miss, and fills Redis for at most
  60 seconds, never past the session's end. A session is absent when it is
  revoked, past its absolute end, past the realm's idle limit or in another
  realm. The realm row's `sso_max_lifespan` and `sso_idle_timeout` set the
  absolute end and the idle limit; without them the end is
  `SESSION_COOKIE_TTL` after creation and there is no idle limit.
  `last_seen_at` is written at most once per `SESSION_LAST_SEEN_INTERVAL`
  (a new advanced key, 60 seconds by default) per session, by one conditional
  `UPDATE`, so several nodes do not all write. A revocation updates Postgres
  and leaves a short Redis tombstone. With Redis down, reads go to Postgres,
  and a Redis call is given up after 250 ms; with Postgres down, a session
  that needs it is absent and a cached one is served no longer than the cache
  time. `/metrics` counts cache reads,
  Postgres reads and last-seen writes. The browser sign-in and the session
  lookup use it ([#488], under Changed).

- **`sid` on ID tokens** ([#549], ADR-019 Decisions 3 and 4). The ID token from
  the authorization code exchange carries `sid`, the id of the browser session
  the user signed in with (the `sessions` row the session cookie names), which
  back-channel logout will name. Migration 0042 adds
  `authorization_codes.session_id`, a nullable foreign key to `sessions` that a
  deleted session sets to null. `/oauth/authorize` and the consent form store
  it on the code and, in the same transaction, record the client in
  `session_clients`, once per session and client. The sessions repository
  looks that registry up by session, by user and by client, listing live
  sessions only, and revoking a session deletes its rows and returns them: the
  clients back-channel logout will notify. Revoking a session also spends the
  codes minted under it that are not yet redeemed, so none becomes an ID token
  naming an ended session; a later redemption of one is refused as a replay
  that revokes nothing. A code from the legacy Bearer path
  of `/oauth/authorize` has no browser session and its ID token no `sid`, nor
  does a code minted before the upgrade. Access tokens, introspection
  responses, refresh tokens and discovery are unchanged. If a sign-out commits
  while a code is being minted for that session, no code is issued: the
  browser goes back to the sign-in page, or the client gets `login_required`
  under `prompt=none`, and a consent the user asked to remember is not stored
  either: it commits with the code. The migration is additive; it locks
  `sessions` and then `authorization_codes` while it runs (see the upgrade
  guide). During a rolling upgrade the previous release writes codes without a
  session, and a session it revokes keeps its registry rows, which the lookups
  skip, and its codes unspent.
- **Session lists and revocations** ([#550], ADR-019 Decisions 3 and 4). The
  session service lists a user's sessions, or the sessions that served a
  client, newest first in cursor pages (a cursor of another list is refused),
  each with its clients, address, user agent, `auth_time`, `last_seen_at` and
  state (`live`, `idle`, `expired` or `revoked`). It ends one session (a second
  call reports `already_ended` and changes nothing), a user's sessions (but one,
  or only those created before a time, for a password reset), and a realm's
  sessions in batches of 500 (at most 5,000), each its own transaction, for key
  retirement and bulk revocation. Every revocation names its actor, returns the
  ended sessions with the clients they served, writes a cache tombstone for
  each, and then tells the listeners registered with `onSessionsEnded`, once
  per session, in the process that revoked, after the commit. Refresh-token
  families and Authority Trees are left to the caller. Two jobs run on the
  `web` role. `session-expiry`, every five minutes, marks the sessions past
  their absolute end or their realm's idle limit (which no read accepted
  already) as `expired` or `idle`, so their clients leave the registry and the
  listeners hear of the end. `session-purge`, hourly, deletes the rows that
  ended or expired more than `SESSION_RETENTION_DAYS` ago (a new advanced key,
  30 by default). The single revocation now passes on the clients the session
  served, which the store adapter used to drop. No HTTP route is added; the
  account and admin APIs will add them.

- **The key variables move into the key store at first boot** ([#485],
  ADR-019 Decision 9 and its answer on existing issuers). At every boot, after
  the default realm's step and under an advisory lock on the realm, the
  auth-server imports each key variable the default realm's encrypted key
  store lacks: `JWT_PRIVATE_KEY` as the Ed25519 signing key,
  `JWT_RS256_PRIVATE_KEY` as the RS256 one, `JWT_MLDSA_PRIVATE_KEY` (with
  `HYBRID_SIGNING_ENABLED`) as the ML-DSA-65 key of a hybrid pair with the
  Ed25519 key, and `SESSION_COOKIE_SECRET`, when set, as the first cookie HMAC
  key. Each `_PATH` variable counts as its variable. The public keys are
  derived from the private keys with `node:crypto`. A key keeps
  `JWT_RS256_KID` or `JWT_MLDSA_KID` as its `kid` when set, and otherwise gets
  the RFC 7638 thumbprint, so the Ed25519 key has a `kid` for the first time.
  The step then creates every standard key the realm still lacks
  (`event_signing` and `data_at_rest`, and `token_signing` and `cookie_hmac`
  on a fresh deployment), and gives a fresh realm an RS256 signing key too.
  It is one transaction, so two nodes that boot together import once. A
  warning at every boot names each key variable that is still set ([#491] and
  [#493] change what it says, above). Until rotation through the store ships, a signing
  variable that holds a new key replaces the stored key of its algorithm, as
  changing the variable replaced the key before: the stored key is retired and
  leaves the JWKS at once, and the boot warns with both `kid`s.
- `/.well-known/jwks.json` publishes the Ed25519 key with its thumbprint `kid`,
  and the RS256 key with its thumbprint `kid` when `JWT_RS256_KID` is unset;
  ID tokens signed with RS256 carry that `kid` ([#485]). The keys themselves
  are unchanged, and tokens signed before the upgrade still verify.
- **`auth-server:keys:create`** ([#485]): an operator command that creates one
  key for a realm, purpose and algorithm on a host that holds the KEK, for
  example an RS256 signing key for an OpenID Foundation run:
  `pnpm nx run auth-server:keys:create --purpose=token_signing --algorithm=RS256`.
  In the auth-server image it runs as `tsx src/keys-create.ts` with the same
  arguments.

- **A guard on the stable surface** ([#451], ADR-018 §5). Every OpenAPI
  operation carries `x-qauth-stability` (`stable` or `experimental`; the wallet
  federation routes, which a switch registers, are experimental). The OpenAPI
  export now runs twice: under default flags to `stable-surface/openapi.json`,
  the stable surface, and with every route switch on to the docs site's
  `openapi.json`. A new CI job regenerates every surface registered in
  `stable-surface/surfaces.json` and fails on drift from the committed file, on
  a missing stability tag, and on a break since the latest release tag that
  `stable-surface/approved-breaks.json` does not approve. Release candidates
  are skipped: a break an rc shipped is measured against the last release until
  its own release is tagged. See `stable-surface/README.md`.

- **Shared test vectors** ([#478], ADR-018 §6 and §7). The new top-level
  `test-vectors/` directory holds language-neutral vector files that every SDK
  and the server's own tests run. A file is plain JSON in the `qauth-vectors/1-rc.0`
  format (`test-vectors/schema/vector-file.schema.json`): a header and cases of
  `input` and `expected`. The first files cover PKCE S256 (with RFC 7636
  Appendix B), Standard Webhooks signatures (generated with the reference
  library `standardwebhooks@1.1.1`), `act` chain flattening with the delegation
  depth cap of 4, and the access token checks of RFC 9068 §4.
  `pnpm exec nx run test-vectors:validate` checks every file and runs in CI's
  unit job; `@qauth-labs/shared-test-vectors` gives TypeScript tests
  `loadVectors(id)`. Vectors are append-only: changing a case's expected result
  takes a new case id. See `test-vectors/README.md`.

- **An upgrade test in CI** ([#475], ADR-018 §5). The new `upgrade-test` job
  runs once per release tag in `upgrade-baselines.json` (today `v0.1.3`;
  releases only, never release candidates).
  It builds that release's images from its tag, writes data through its HTTP
  API (verified users, clients, a code flow with PKCE and its tokens, a
  consent, an API key), runs this commit's migration runner and nothing else,
  and checks on the new server that the old access token still introspects,
  the refresh token rotates, the consent and the API key are still there and
  the passwords still sign in; the wire suite runs on the upgraded database
  too. Then the released server runs again on the migrated database: the
  rolling-upgrade leg, which reports a failure without failing the job until
  the 1.0 release candidate. It runs on pull requests that touch the
  migrations, the runner or the auth server, and on every push to `main`.
  `scripts/upgrade-test/upgrade-test.sh all` runs it locally. See
  `apps/upgrade-test/README.md`, and the new "Upgrading within 1.x" section of
  the upgrade guide.
- **A wire test for every stable operation** ([#535], ADR-018 §5). A wire test
  now names the operation it checks in its `describe` or `it` title, as the
  OpenAPI document lists it: `[POST /oauth/token]`. The new
  `scripts/wire-coverage.mjs` reads the document and the wire suite's report and
  fails when a stable operation has no passing test that tags it; `pnpm
  spec-matrix` runs it after the joiner, so CI's `conformance-matrix` job checks
  it, and `pnpm wire-coverage` runs it alone. Experimental operations are
  exempt. The 37 stable operations with no wire test today are listed in
  `apps/wire-suite/exempt-operations.json`, each with a reason and an issue, and
  the list may only shrink: `wire-suite:exempt-operations`, which `lint` depends
  on, fails when it names an operation the base branch's list does not. The
  conformance matrix blanks a tag out before it reads citations, so a path in a
  title takes no section from its spec. `CONTRIBUTING.md` has a new "How the
  wire suite grows" section, and the repository has a pull request template
  with three checks: a changed stable route and its wire test, an added event
  type and its registration, an added migration that is non-destructive.
- **Reference reverse-proxy configuration** ([#482], ADR-019 Decisions 1, 5 and
  8). `deploy/reference/proxy/` holds an nginx configuration that sends every
  realm host to the auth server and `/ui/*` on the same host to the ceremony
  app. It routes on the normalised path and sends both upstreams that path. It
  answers 404 for an encoded slash or a backslash and for any `/ui` look-alike
  that is not `/ui/` (`/UI/`, `/ui;x`, `/ui`), 421 for a host that is not a
  realm host (only `/health` and `/ready` pass), and 404 for `/metrics` and
  `/internal/*`. On `/ui/*` it strips the `Cookie` header, drops any
  `Set-Cookie` the app sends, and replaces the CSP,
  `Referrer-Policy` and `Cache-Control` the app sends; `Cache-Control` is
  `no-store` except on content-hashed assets. It overwrites `X-Forwarded-For`,
  `X-Forwarded-Host` and `X-Forwarded-Proto`, removes `Forwarded` and the other
  client-sent proxy headers, and ignores `X-Accel-*` answers, so no upstream can
  make nginx fetch another location. Certificates are mounted files. A container
  test runs the configuration, unchanged, in front of stub upstreams and checks
  each rule (`reference-proxy:test-integration`, in CI's `integration` job). The
  docs site's new **Reverse Proxy** page (`operate/reverse-proxy`) lists the
  rules proxy-neutrally, with the file layout. The ceremony app has not shipped
  yet, so the configuration is not yet a working front for browser sign-in.
- **A Shared Signals Framework transmitter** ([#410], ADR-018 §3, ADR-019
  Decisions 8 and 9). Experimental and off by default: with
  `SSF_TRANSMITTER_ENABLED=true`, a realm whose new `ssf_transmitter_enabled`
  column is on serves `/.well-known/ssf-configuration` (SSF 1.0 §7) and stream
  management under `/ssf/` (§8.1): one push stream per receiver, its status,
  subjects and verification. A realm whose own switch is off answers the `404`
  of a route that does not exist. A receiver is an OAuth client using its own
  `client_credentials` token with the `ssf:stream` scope and the realm's issuer
  as audience; a token whose audience also names another realm's issuer, or
  whose client no longer holds the scope, is refused. Security Event Tokens
  come out of the event store through the delivery role (RFC 8935 push, retried
  on its schedule; a `400` ends a delivery only with a known SET error); the
  signer signs them with the realm's `event_signing` key, and the `jti` is the
  event id on every retry. The SET keys are published apart, at
  `/ssf/jwks.json`, the metadata's `jwks_uri`; the realm JWKS at
  `/.well-known/jwks.json` holds only token keys, and so does the signer's
  `getJwks` (`REALM_JWKS_PURPOSES` is `token_signing` alone), so a verifier
  that skips the `typ` check cannot take a SET for an access token. A paused
  stream's events are held without spending attempts and sent within 30
  seconds of it being enabled: delivery routes gain a `hold` outcome for that.
  `endpoint_url` is checked through the egress client at registration and at
  every delivery; the receiver's `authorization_header` is stored encrypted
  with the realm's `data_at_rest` key, and the delivery role's signer grant
  gains `decrypt` for a `delivery:` context only, to send it. The delivery role
  reads only the event subject of each stream subject, not the subject the
  receiver sent.
  `GET /ssf/status` adds `delivery_status`, the pending deliveries and the latest
  failed attempt; a refused and an unreachable endpoint both read
  `destination_unreachable` there. With `SSF_TRANSMITTER_ENABLED` off, SSF
  deliveries left from when it was on hold back no event retention. The docs
  site's new **SSF transmitter** page (`operate/ssf-transmitter`) walks through
  a receiver and the verification event.
- **Security events on SSF streams** ([#540], ADR-018 §3, ADR-019 Decision 8).
  The event registry marks every type that records a security change, and each
  declares the SSF event it is sent as, or `ssf: 'none'`; the registry test
  fails a security type that declares neither. A sign-out is CAEP 1.0
  `session-revoked`, a withdrawn consent `token-claims-change`, a client
  secret, API key or wallet credential change `credential-change`; RFC 7009
  revocation and emergency key retirement get QAuth-defined events,
  `urn:qauth:secevent:<name>:v1-rc.0`, release candidates until 1.0.0. Step-up
  elevation and a client's suspension or deletion have none: no standard event
  says what they are. Each SET carries the event's members with
  `event_timestamp` and `initiating_entity`, and a `sub_id` naming a user as
  `iss_sub` under the realm's issuer and a client by #410's rules. A withdrawn
  consent, a revocation, a replay's family revocation and a client's own
  credential change reach only the stream of the client concerned. Two types are new: `token.family_revoked`, recorded
  beside `token.request_failed` when a code or refresh-token replay revokes
  refresh tokens, and `key.emergency_retired`, which emergency retirement will
  emit for a published key only. `token.revoked` now names the user whose token was revoked,
  and commits in the transaction that revokes a refresh token's family; a refresh token whose
  family was revoked already names no one, so a second revocation sends no second SET. A receiver
  may add a user as a subject only when the user holds an active consent for
  its client or a live refresh token it was issued, or a live refresh token
  whose audience names the receiver as a resource server (a value of its
  `audience`, never a `urn:qauth:aud:` value or the realm's issuer); any other
  user is refused with `403`, and a disabled user is related to no receiver.
  A user subject lasts as long as that relation: the new `ssf-subject-sweep`
  job (hourly, on `api`) deletes it once the relation has ended and every event
  about the user has reached the stream, so the SET of the withdrawal that
  ended it is still sent. The delivery role now
  reads `realms.issuer`, for the `iss_sub` subjects. Each delivery attempt reads
  the stream as it is then: a held or retried delivery of an event the receiver
  no longer requests, or about a subject it has removed, is not sent. The docs
  site's new **SSF events** page (`reference/ssf-events`) is generated from the
  registry, and a test fails when it differs.

  **Action for operators**: a deployment that runs the delivery role as its
  own database user grants that user `SELECT` on `realms.issuer` before it
  upgrades, by applying `eventDeliveryGrantStatements(<role>)` of
  `@qauth-labs/infra-db` again, or `GRANT SELECT ("issuer") ON TABLE "realms"
  TO <role>`. Nothing checks the grants at boot: without this one every SSF
  delivery attempt fails with `permission denied for table realms` (SQLSTATE
  `42501`) until its attempts run out. A delivery role that uses the server's
  own database user needs nothing. See the upgrade guide (`operate/upgrades`).

- **Schema**: migration 0039 adds `ssf_streams`, `ssf_stream_subjects`,
  `realms.ssf_transmitter_enabled` (default off) and an index on
  `event_deliveries` that finds a destination's latest failed delivery ([#410]).
  Expand-only; the index build holds back delivery writes while it runs.
- **The egress allowlist** ([#481], ADR-019 Decision 8). `EGRESS_ALLOWLIST_PATH`
  names a JSON file of hosts and CIDR ranges, each for the realms it lists, that
  the egress client may reach although they are not public. An entry applies
  only to a destination the operator or a realm admin set, for a realm it names;
  a destination that a client, an end user or a fetched document supplies never
  uses it, and no entry opens an unspecified or multicast address or a cloud
  metadata endpoint. A `cidr` entry may be no wider than `/8` (IPv4) or `/32`
  (IPv6) and may not overlap a translation range (IPv4-mapped, NAT64, 6to4,
  Teredo). The server reads the file once at boot: a file that cannot be read,
  does not validate or others can write stops the boot, and one its group can
  write, or that neither root nor the server's user owns, gives a warning. The
  list is not in the database and no API edits it. A KEK custody adapter's calls
  to its key service stay outside the egress client (ADR-019 amendment of
  2026-10-27): their destination is deployment-wide, with no realm for the list
  to name. Every egress call now names who set its destination (`source`), and
  tests reach a local fixture server through `createTestEgressClient`, which
  exists only under `NODE_ENV=test`. The configuration page lists removed keys.

- **Admin scopes, the admin permission catalog and the built-in admin roles**
  ([#507], ADR-019 Decision 7). The admin API's scopes are `qauth:admin:read`,
  `qauth:admin:write` and `qauth:admin:security`, one per permission class, and
  no scope implies another. A permission registry (`definePermission`) gives
  each permission id exactly one class; a security permission never shares an
  id with a write permission. The built-in roles `viewer`, `editor` and
  `security-admin` follow the catalog by class and cannot be edited, and a
  custom role may not take a name that reads as one of theirs (compared after
  folding case, white space, dashes and compatibility forms).
  `effectivePermissions` keeps a role's permission only when the token carries
  its class's scope, and `validateCustomRole` refuses an unknown or retired id.
  The catalog starts with `realms.read`, `realms.export`, `realms.import.plan`,
  `realms.policies.write`, `realms.policies.security`, `approvals.read` and
  `approvals.approve`. A removed permission is retired and keeps its id; like
  every QAuth-defined identifier, the ids are promised from 1.0.0 on (ADR-018
  §5). The docs site's new **Admin permissions** page
  (`reference/admin-permissions`) is generated from the registry, and so is a
  new stable surface, `apps/docs-site/public/schemas/admin-permissions.json`
  (`auth-server:admin-permissions-export`): the stable-surface check reports a
  removed permission or a changed class as a break. The API conventions check
  refuses an admin operation whose `x-qauth-permission` names a permission the
  catalog cannot grant, or whose `x-qauth-class` is not the strictest class
  among them. No admin API route reads the catalog yet.

- **One audience per API family, and a token guard for each** ([#509], ADR-019
  Decision 7). The admin, account and developer APIs have the audiences
  `urn:qauth:aud:admin:v1-rc.0`, `urn:qauth:aud:account:v1-rc.0` and
  `urn:qauth:aud:developer:v1-rc.0`, and `requireFamilyToken(family, options)`
  guards a family route: it requires `typ: at+jwt` whatever
  `requireAccessTokenTyp` says, an `iss` its `IssuerResolver` hook accepts (by
  default only `JWT_ISSUER`), `sub`, `exp` and a non-empty `jti`, an `aud`
  holding exactly the family's audience, and, on the developer family, no
  `act` claim. Its required `subjects` option names the subjects a route
  admits, and the guard resolves the subject in the realm of the request
  (ADR-019 Decision 1): a user of that realm who is enabled, or for a
  `client_credentials` token a client of that realm that is enabled and not
  suspended, so a user's token is refused in every other realm. It answers a
  problem document, as every family route does ([#513]): a request with no
  token gets 401 `unauthorized` with a challenge that names no error, a refused
  token 401 `invalid_access_token` (or `access_token_expired`) with the RFC 6750
  `invalid_token` challenge, and a token that lacks a route's scope 403
  `forbidden` with the `insufficient_scope` challenge, whose `scope` names the
  scopes. `ForbiddenError`'s `requiredScope` takes a list for that, joined with
  spaces in the challenge. The developer and account routes moved under their
  prefixes in [#524], behind these guards. The token endpoint issues
  an audience in the reserved `urn:qauth:aud:` namespace only to a client whose
  `audience` lists it, on every grant (`invalid_target` otherwise, at
  `/oauth/authorize` and `/ui/consent` too); a code refused this way is not
  spent. A client resolved from a Client ID Metadata Document or registered at
  `/oauth/register` lists none, whatever its row holds. On a user's grant
  (authorization code and refresh token) a family audience is issued only when a
  `resource` names it, so a client's default audience leaves it out there. The
  Bearer path of `/oauth/authorize`, retired since by [#524], refused
  `access_denied` when the request or the client's default audience held one,
  and a family audience never makes a
  client authoritative at introspection. Self-registration never obtains one,
  by the rule the reserved `qauth:` scopes follow: dynamic registration and a
  Client ID Metadata Document ignore it in `audience` or `resource` metadata,
  and the seed manifest refuses it in a `cimd_clients` entry's `audience`. The
  JWT plugin's new `verifyRequestAccessToken(request, policy)` runs
  `requireJwt`'s checks under a route's issuer rule and `typ` requirement.

- **Admin roles and grants, with the issuer-bound realm rule** ([#510], ADR-019
  Decision 7). Migration 0043 adds `admin_roles` (a realm's custom roles: a
  name and permission ids from the catalog, checked with `validateCustomRole`)
  and `admin_grants` (an account, a built-in or custom role, one target realm
  or every realm, who created it, and when it was created, revoked and last
  changed in what it gives). Only an account of the operator realm holds a
  grant on every realm or on another realm than its own, and a custom role is
  granted only within its realm: the repositories refuse anything else, and so
  does the trigger `admin_grants_realm_rule` for every writer. A grant is
  revoked, never changed (the trigger `admin_grants_revoke_only`), and written
  live at the database's time, never already revoked or dated back (the
  trigger `admin_grants_insert_live`); a role is disabled, never deleted while
  a grant names it. A grant is looked up by its id or its account's id only
  within a realm ([#489]): the realm it covers, or its account's realm, and
  revoked only from its account's realm. The
  operator flag a realm carries, on which the realm rule rests, is written only
  by the realms repository's `setOperator`, no longer by `update`. `resolveAdminAuthority({ iss, sub, scopes, targetRealmId })` decides what
  an admin token may do to a realm, reading the grants on every request, never
  from the token: an operator-realm admin needs a grant on the realm or on every
  realm, a realm-local admin acts only on its own realm and never on the
  operator realm, a realm outside the grants answers 404 exactly as a missing
  one, and the grants' permissions are intersected with the token's scopes. So
  a disabled account, a revoked grant or a disabled role counts from the next
  request, with the same token. `RealmIssuerDirectory` (issuer to realm) and
  `IssuerKeyResolver` are the seams per-realm issuers and keys replace
  ([#491]); the defaults know only `JWT_ISSUER`, its realm and today's signing
  key. No admin route uses them yet; the admin listener comes with [#511].
- **The Interaction API v1 contract** ([#590], ADR-019 Decision 6, ADR-017
  Decision 3, ADR-018 §5). The API sign-in pages will use to reach the engine is
  written down before its handlers: one OpenAPI 3.1 document for
  `/interaction/v1-rc.0` and one JSON Schema per step, published on the docs
  site under `/interaction/v1-rc.0/` and served by the auth server at
  `GET /interaction/v1-rc.0/openapi.json`. It has four operations: read the
  current step with the interaction id alone (no personal data), read the step's
  personal data with the flow cookie, answer the step as JSON or as a plain form
  post with the flow cookie and the step's CSRF value, and cancel. It reserves
  `/interaction/v1-rc.0/wallet/` for the wallet return leg. Its 17 steps are the
  nine of ADR-017 and eight only the Interaction API serves, each named
  `urn:qauth:ia:<name>:v1-rc.0`, with its params, answer fields, closed error
  set, `amr` and an example. Every step read carries the realm's brand block.
  Errors are problem documents with a `code` and a `trace_id` and no prose,
  whose `type` and `title` are their code's entry on the problem types page; the
  registry gains `invalid_answer` (400) and `interaction_expired` (410).
  The versioning rules are in the document and on the new **Interaction API**
  reference page. A typed client generated from the document lives in
  `libs/shared/interaction-client`. The operations themselves are not served
  yet.
  - Every params, personal-data and envelope object is closed
    (`additionalProperties: false`); only the two maps keyed by step name and
    the problem document stay open, and a test holds every schema a response
    reaches to that. The versioning rules say so: a later version may add
    members, so a client never validates a response strictly against an older
    schema.
  - Before a first factor succeeds, an identifier comes back exactly as the
    person gave it, after the one normalisation; the form the account holds
    appears only after authentication.
  - A reset of an unknown address gets a phantom `email_code` with the same
    `expires_in`, `resend_after` and error sequence as a real one.
  - `email_code`'s purpose `verify_address` is `verify_account`, here and in
    ADR-017.
  - A `consent` step always names its client, and an `unverified` client's
    `redirect`; `params` always holds the current step's own params;
    `alternatives` holds no step twice.
  - `ClientDisplay` refuses another kind's members: `federation` on a `cimd`
    or `admin_registered` client, `verifiedDomain` on a `federation` one.
  - Answer and cancel name the same-origin check: `Sec-Fetch-Site:
    same-origin`, or, without it, an `Origin` equal to the realm origin (`null`
    refused). The personal-data read gains a 403 for a `Sec-Fetch-Site` or an
    `Origin` that names another origin, and allows a request with neither.
  - The step read's `alternatives` after a first factor are documented as an
    accepted exposure (methods, not identity), and a device's network name is
    marked as declared.
  - The typed client rejects a redirect a browser hides from `fetch` with
    `UnexpectedRedirectError` rather than as status 0.

- **The step grammar library** ([#591], ADR-017 Decision 3, ADR-019 Decision
  6). `libs/server/step-grammar` (`@qauth-labs/server-step-grammar`) holds the
  17 steps of the Interaction API contract as Zod schemas, the single source of
  their params, personal-data and answer types, with each step's URN, closed
  error set and `amr`. The JSON Schema generated from the Zod schemas must
  equal the step files the contract publishes, and a unit test compares all 17.
  One mapper per transport turns the engine's next step into its envelope: the
  Interaction API's step-read members (`step`, `error`, `alternatives`,
  `params`), and the FiPA endpoint's `403 insufficient_authorization` with
  `interaction_type_required`, `qauth_interaction_types_offered`,
  `qauth_interaction_params` and `qauth_interaction_error`. The steps a
  transport serves are its configuration. The FiPA mapper cannot emit a step
  only the Interaction API serves: as the required step it answers
  `403 redirect_to_web`, as an alternative it is left out, and no
  configuration can list one. Neither mapper sends prose: an offer with an
  undeclared member, an out-of-schema value or an error outside the step's set
  is refused, and a bot challenge is offered alone. The Zod schemas check
  `uri` and `date-time` formats with ajv-formats, as the published schemas'
  validator does. A step added without a mapper on each transport fails the
  type check. Nothing serves the mappers yet; the engine and the two endpoints use
  them in later issues. The contract's step examples are published as shared
  test vectors, `test-vectors/interaction/steps.json`, with each transport's
  answer.

- **The interaction record and the flow cookie** ([#592], ADR-019 Decision 6,
  ADR-017 Decision 6). The server side of one browser ceremony of the
  Interaction API, for its routes to build on ([#616], [#628]); no route serves
  it yet. An interaction is a Redis record keyed by the realm and the SHA-256 of
  a 32-byte random id, so the id is stored nowhere, holding a bounded snapshot of
  the validated authorization request (at most 16 KiB, as the
  pending-authorization stash holds, and at most 32 KiB with the first step;
  refused with `invalid_request` above), the engine transaction, the current
  step and its personal data, the hash of the flow secret, the creation time and
  an absolute expiry: `INTERACTION_TTL`, a new advanced key, 30 minutes by
  default (60 to 7200 seconds). Starting an interaction takes no account, so one
  nobody answers lives only 10 minutes: its record, turn and expiry-index entry
  are written with that deadline, and the first answer the server processes
  (which needs the flow cookie) moves them to the absolute expiry, which never
  moves. The `__Host-qauth_flow` cookie (`HttpOnly`, `Secure`,
  `SameSite=Lax`, `Path=/`, no `Domain`) carries the flow secret; a browser
  holds up to four, one per ceremony. The id alone reads the step's display
  data. The personal data, an answer, a cancel and a user switch need the
  cookie. An answer takes the interaction's turn with `GETDEL`, now in the cache
  utilities (`takeValue`, `takeSession`, `takeCache`), reads the record again
  and writes the next state, so of two concurrent answers exactly one is
  processed while the step stays readable; a failure before the next state is
  written gives the turn back. Authentication creates a new browser session (a
  new `sid`) and rotates the flow secret; a browser that loses that response
  retries with the old secret and gets `interaction_expired`, so the ceremony
  transport ([#616]) must submit credential steps by `fetch` or guard a form
  against a double submit. A user switch ends the interaction and starts a new
  one for the same request at the identifier step, with nothing proved carried
  over and the request's absolute expiry kept. "Not you?", a switch at any step
  but the account chooser, also signs the browser out of the account the screen
  shows, and of no other, as a sign-out by that account; its label says that it
  signs out. The account shown is the one a sign-in during the interaction
  proved, the user a consent is for or, while nobody has signed in during it,
  the account the identifier the person gave names. Its sessions that end: the
  one a sign-in during the interaction started ([#896]); the session the
  browser was already signed in with when `/oauth/authorize` started the
  interaction, for a consent or a sign-in the client asked for again, which the
  interaction records as carried in, when it is that account's ([#964]); and
  the session the browser's cookie names when it is a later one of the same
  account (a sign-in again in another tab). It clears the cookie when it names
  one of them, and `interaction.cancelled` records it with `sessionEnded: true`,
  about that account. Another account's session stays, and when the cookie
  keys cannot be read only the sessions the interaction holds end. "Use another
  account", the switch at the account chooser, ends no session: the accounts it
  lists stay signed in. An unknown, expired or finished
  interaction and a wrong cookie get one
  `interaction_expired` answer (410), the same bytes whatever the cause, and so
  does a finish after the session its sign-in started has ended, by a sign-out
  in another tab, a revoke or its own end ([#963]): no request completes under
  a session that was signed out, and the interaction stays at its step. Every
  problem document on an `/interaction/<version>/` path, `404` included, carries
  no `instance`, `detail` or `errors`. Four new events, `interaction.created`,
  `.answered`, `.cancelled` and `.expired`, name an interaction by a random
  reference, never by its id or cookie; a sweep job on the `web` role audits
  each expiry once, the 10-minute one of an unanswered interaction included,
  claiming each in one Redis transaction so a dropped connection cannot lose
  one, and a finish or cancel the sweep beat is answered as expired. The
  request log now censors the interaction id in an `/interaction/<version>/`
  path, plain or percent-encoded (once or twice), whatever else in the URL is
  malformed, and a Redis error in the log names its command but no longer
  carries the command's arguments.
- **The sign-in engine core** ([#614], ADR-017 Decisions 4 and 7, ADR-019
  Decision 6). `libs/server/sign-in-engine`
  (`@qauth-labs/server-sign-in-engine`) is the one engine both sign-in
  transports will call, the Interaction API ([#616]) and the FiPA endpoint
  ([#646]); no route calls it yet. Its entry point,
  `advance(transaction, answer, context)`, answers the next step, a completed
  sign-in (subject, `amr`, `auth_time`; the transport mints the session or the
  code), a redirect or a refusal, and runs ADR-017's rules in order: the realm's
  and client's MFA policy, read on every round through an interface (a policy
  that cannot be read refuses the round; until it has storage, no second factor
  is required), hooks for the limiters, the transport's request checks, the bot
  challenge and the per-account ladder, the identifier, then the password.
  Until a factor succeeds it reads only what the password check needs of the
  account the identifier names, and answers an unknown, password-only,
  passkey-only, disabled or locked account alike, with one Argon2id
  computation per password (against a dummy hash when none is usable) and a
  500 ms floor on every round. An answer counts only when its step is the next
  one. A second identifier, another user's proof, or a passkey that proves
  another account than the identifier names ends the transaction as
  `subject_mismatch`. The transaction carries its realm, its client and when
  it began, and one of another realm or client, or older than two hours, ends;
  it is not sealed, so the transports keep it server-side. Every refusal is
  audited, a limiter's, the request checks' and a malformed answer's included,
  and a production server builds the engine only with a per-account ladder. A disabled user gets the ordinary invalid-credentials
  answer and no subject; an unverified account under `REQUIRE_VERIFIED_ACCOUNT`
  still does too. After a password, the downgrade rule (a disabled factor still
  counts as bound) and the MFA policy answer a redirect until the steps that
  meet them exist. Later steps (passkeys, TOTP, the email code) join through a
  step-handler interface. `libs/fastify/plugins/sign-in-engine` holds the auth
  server's adapters: the account directory over the repositories, Argon2id with
  the dummy verification, an identifier HMAC keyed from the realm's cookie
  secret, and the mapping of the engine's audit records onto events. A new
  event, `user.sign_in_step_passed`, records each accepted step; refusals stay
  `user.sign_in_failed`, with the person named by the identifier HMAC until a
  user is resolved. The sign-in graph `graphs/flows/core/sign-in` now describes
  the engine (proposed), and the captured graph of the `/ui/login` page moved
  to `graphs/flows/core/sign-in-page`.
- **Round limits per end-user IP, per network bucket and per client**
  ([#636], ADR-017 Decision 7, ADR-008 §5). Around the per-account ladder,
  every Interaction API round is counted in Redis per end-user IP (an IPv6
  client by its /64) and per bucket (its /24, or its /48). A credential round
  (a password, any `otp`, a recovery code, a WebAuthn response, an email
  code) is counted as failed before its credential is checked and before the
  ladder, and taken back when it was right, so parallel guesses meet the same
  limits as guesses sent one at a time. From 10 failed rounds of an IP in 15
  minutes, or failures for more than 20 distinct identifiers from its bucket,
  the IP gets one credential round per 30 seconds and `429`
  with `Retry-After` for the others, neither verified nor counted; at 30
  failures every round of the IP gets `429` for 15 minutes. Crossing a
  threshold logs `a sign-in round limit was crossed` at `error` with the
  key's HMAC. A client whose effective environment is `development` meets ten
  times the counts; `staging` keeps production's. A Redis error or a call
  slower than 2 s refuses the round with `503` before any credential is
  checked, and a production server refuses to build a sign-in engine without
  the limits. The client row (a failure ratio above 50 % over 200 rounds, a
  failure budget of a tenth of `FIRST_PARTY_CLIENT_MAX_ROUNDS`, 600 rounds a
  minute) and the registration-start caps (`REGISTRATION_RATE_LIMIT` per IP,
  1,000 an hour per client) are in the library, for the first-party login
  endpoint and the registration steps that will use them.
- **The per-account failure ladder** ([#615], ADR-017 Decisions 5 and 7,
  ADR-020 §3, NIST SP 800-63B-4 §3.2.2). Wrong passwords are counted per
  account in Redis, before the password is checked: one Redis script reads the
  account's wait, refuses an attempt that falls inside it, and otherwise counts
  the attempt and sets the next wait, so 200 guesses sent in parallel reach the
  password check no more often than the same guesses sent one at a time. From
  5 consecutive failures the next attempt waits 2^(n−5) seconds, capped at 15
  minutes; an attempt inside the wait gets `429` with `Retry-After`, is not
  verified and is not counted. A correct password clears the password's
  counter and no other. An end-user IP with a successful sign-in to the
  account in the last 30 days (up to 16 per account) skips the wait while
  fewer than 20 of the run's counted failures came from such known IPs, and
  from then on waits as any other address does ([#968]): many clients can
  share one address, which must not guess its way to the hard action within
  seconds, and failures from elsewhere never use the 20 up. Its attempts still
  count toward the hard action. A run of failures is kept 2 days after its
  last counted failure while it has fewer than 5, and 30 days after its last
  counted failure once it has reached a wait ([#969]). Both follow the count
  alone, the same whether or not an account holds the identifier. A spray
  that tries each made-up address a few times so ages out of Redis within 2
  days, while an account under attack keeps its run. The observability page
  sizes Redis for the sprays that last longer, and asks for
  `maxmemory-policy noeviction`. The counter is keyed on a keyed HMAC of the realm and
  the normalised identifier, whether or not an account holds it, and known IPs
  are kept as keyed HMACs too, so no Redis key or value holds an address; both
  keys are derived with HKDF from the realm's cookie HMAC secret under labels
  of their own (`urn:qauth:key-use:end-user-ip-hmac:v1-rc.0` for the IPs), and
  no new secret is added. A rotation of that secret starts every run afresh. A
  Redis error or a call slower than 2 s refuses the attempt with `503` and
  `Retry-After: 5` before any credential is checked. `POST /auth/login` and
  `POST /ui/login`, and the password check of the email verification
  (`POST /auth/verify`, `POST /ui/verify`), reserve and count on the ladder
  beside their own lock (the realm's `bruteForce` policy, unchanged), and the
  sign-in engine's `ladder` hook is the same ladder. At 100 consecutive counted
  failures the hard action disables the password
  (`user_credentials.disabled_at`, migration `0052`), alerts the
  operator (the error log `password disabled by the failure ladder`) and
  notifies the owner, but only while it is armed: while the realm's hosted
  password reset is on ([#642]) and the deployment can send the notice
  ([#637]), asked at run time. Neither ships yet, so the hard action stays
  unarmed: each failure from the 100th on logs a warning, the credential
  lookup ignores a disabled mark, and the next successful sign-in clears it.
  The notice is sent without being awaited, so a slow mail transport cannot
  tell, by the answer's timing, an account from a made-up address. The two
  sign-in flow graphs (`graphs/flows/core/sign-in-page`, `sign-in-token`)
  draw the reservation, the wait and the unavailable store.
- **Service roles and a role switch** ([#495], ADR-019 Decisions 8 and 9).
  `SERVICE_ROLES` (stable) starts the auth server as `all`, the default and
  unchanged single process, or as a comma-separated list of `web`, `api`,
  `admin`, `signer` and `delivery`. A route manifest
  (`apps/auth-server/src/app/route-manifest.ts`) replaces the folder autoload:
  it names every route module with its roles, and a process registers only
  the routes, plugins, repositories and jobs of its roles. `web` serves the
  browser-session endpoints; `api` token, introspection, revocation,
  userinfo, registration, discovery, JWKS, the account and developer APIs,
  SSF and the legacy `/auth` routes, and runs `purge-expired`; `delivery`
  runs the event delivery reader and event retention; every role answers
  `/health` and `/metrics`. A read of a repository its roles leave unbuilt
  throws, naming it, and the boot is refused for a route without a role.
  Only a process with the `signer` role holds the KEK and the private keys:
  any other refuses to boot when `KEK`, `KEK_PATH`, a KEK provider adapter, a
  `JWT_*_PRIVATE_KEY*` or an `OID4VP_VERIFIER_SIGNING_KEY*` variable is set,
  naming it, and needs `SIGNER_URL` and `INTERNAL_TLS_CERT_PATH`,
  `INTERNAL_TLS_KEY_PATH` and `INTERNAL_TLS_CA_PATH` (advanced). The key
  variables are refused before the configuration reads any key file. Until
  the signer service ships, such a process answers a request that needs a
  signature with `503` `temporarily_unavailable`, and its event deliveries wait
  without spending attempts (the delivery role now holds a delivery whose
  signer is unavailable). It verifies a realm's tokens, and serves its JWKS,
  from the realm's published public keys (`realm_public_keys`), which it reads
  without a KEK through the new `realmPublicKeys` repository, which every
  role builds ([#491]): no public key variable is needed, and the
  verification keys and JWKS are the signer's own. `HYBRID_SIGNING_ENABLED`
  describes what the deployment's signer issues, so every process of a
  hybrid deployment sets it: one without the signer verifies hybrid tokens
  with the realm's published ML-DSA-65 keys and answers `503` when asked to
  sign one. `@fastify/autoload` is no longer a
  dependency. The docs site's new **Service roles** page
  (`operate/service-roles`) describes the split that works today. The egress
  client (`fastify.egress`) is registered where a route makes an outbound call
  (`web` and `api`); `GET /auth/verify`, the email verification page, and
  `POST /ui/verify` are `web` routes, while `POST /auth/verify` stays on `api`.
  A route tagged only with roles the process does not hold refuses the boot.
  `SESSION_COOKIE_SECRET` is required in production only on a process holding
  `web` or `api`, and the Swagger UI under `/docs` is served only on one
  holding `api`. A delivery held because the signer is unavailable is logged at
  `warn` when first held and every 15 minutes while it lasts, and the new
  gauges `qauth_events_delivery_signer_held` and
  `qauth_events_delivery_signer_held_oldest_seconds` show such holds.

- **The Interaction API's operations** ([#616], ADR-019 Decision 6, ADR-017
  Decisions 6 and 7). The auth server now serves the four operations of
  `/interaction/v1-rc.0`: the step read, the personal read, the answer and the
  cancel. Every answer and cancel needs the realm origin (`Sec-Fetch-Site`,
  `Origin`), the flow cookie and the CSRF value of the step read, checked in
  that order, and the sign-in engine runs only once all three pass; another
  origin or a wrong value gets one generic `403`, audited as
  `request.csrf_rejected` with the new `form: interaction`. The CSRF value is
  derived from a per-interaction key, the revision and the step, so it answers
  its step view once and never another step; it travels in the body, never in
  a URL. An answer is JSON or a plain HTML form post: a form post gets `303` to
  the ceremony page, `/ui/interaction/{id}`, or to the final redirect, so the
  password step needs no JavaScript. Bodies are bounded (16 KiB, 64 KiB for
  `webauthn_create`, a repeated form field refused), every answer is
  `Cache-Control: no-store` with no CORS header, and a throttled sign-in is
  `429` with `Retry-After`. An answer that carries a credential spends the
  sign-in form's rate limit (`LOGIN_RATE_LIMIT`), as one form post to
  `/ui/login` does; any other answer and the cancel spend the authorization
  endpoint's. The step read counts per address at the authorization
  endpoint's budget too, except from the ceremony app server's egress
  addresses, which make it for every browser ([#982]): the operator lists them
  in the new `CEREMONY_APP_PEERS` (addresses and CIDR ranges, empty by
  default), and a listed address's reads count per interaction, under the new
  `CEREMONY_APP_PEER_RATE_LIMIT` reads a minute. The two are set together; a
  boot that sets one without the other is refused. A deployment whose ceremony
  app reads the step from its server must list it, or everyone signing in
  shares that server's one address bucket. The engine shares the legacy
  sign-in forms' per-account failure ladder. The redirect comes from the
  interaction record and the realm, never the request; a finished sign-in goes
  on with its authorization request ([#628]). The interaction record is now
  version 2 (an interaction of the previous release reads as expired).

- **`/oauth/authorize` can start an interaction** ([#628], ADR-019 Decision 6).
  With the new, temporary `INTERACTION_UI_ENABLED` switch on (default off),
  where the endpoint sent the person to `/ui/login` or `/ui/consent` it now
  creates an interaction holding the validated request, at most 16 KiB, and
  redirects to the ceremony page `/ui/interaction/{id}` with the id only, so no
  URL carries the request's parameters again (a 2048-character `state` no
  longer makes a long `Location`). An interaction is created only after every
  check that needs no user, `client_id`, `redirect_uri` and PKCE included,
  and the endpoint runs those checks and its decision unchanged in both modes:
  a request refused today is refused the same way. When the sign-in finishes,
  the request is checked and decided again for the session the interaction
  holds, and only then is the code minted (`mintAuthorizationCode`, under the
  consent and the session) and the browser sent to the client with `code`,
  `state` and `iss`; a consent it still needs starts a consent interaction, and
  an error is redirected to the client. A finish the expiry sweep beat, and a
  replayed answer, issue no code. `prompt=none` starts no interaction. The
  person can cancel the consent step, which redirects with
  `error=access_denied` once the request is checked again, as a finish is, and
  answer it ([#629]). The endpoint takes
  `login_hint` (OpenID Connect Core 1.0 §3.1.2.1, at most 254 bytes in UTF-8,
  longer is `invalid_request`), which the identifier step offers as its
  pre-fill, in the step's personal data; the request log censors it, and the
  interaction id of the ceremony page path. The flow graph `core.authorization`
  draws the endpoint in both modes.

- **The consent step of the Interaction API can be answered** ([#629],
  ADR-019 Decision 6). With `INTERACTION_UI_ENABLED` on, the decision
  `/ui/consent` makes is now the `consent` step, which the ceremony app only
  renders. Its read names the client through `client` ([#593]), lists the
  requested scopes the client may have (QAuth's own text for `openid`,
  `profile`, `email` and `offline_access`, and a mark on each dangerous one),
  the resources, or else the `aud` the token gets from the audience an operator
  configured for the client (the new `audience` param), and, for an AI agent,
  the new `agent` param, from
  which the screen says in QAuth's words that the app is an AI agent and how
  long it may keep working (the realm's `sso_max_lifespan`). "Remember this
  decision" starts checked, and the step's personal data is the identifier the
  person signed in with. The answer carries `decision` (`allow` or `deny`) and
  `remember` and nothing else, so it cannot add a scope or a resource. The
  interaction finishes first, then the request is checked again: `deny`
  redirects with `error=access_denied`, `state` and `iss` (`consent.denied`);
  `allow` checks the account, the agent scope cap, the QAuth API audiences,
  whether the client is still the kind the step showed, the shown scopes
  against the client's allowlist and the step-up gate (a dangerous scope on a
  stale sign-in, `prompt=login`, `max_age` or a native first-party profile
  starts a fresh sign-in interaction, `step_up.required`), and then one
  transaction mints the code for exactly the shown scopes and resources, saves
  the grant when "remember" is set, and records `step_up.elevated` and
  `consent.granted`. An AI agent never skips the step. The `/ui/consent` page
  is unchanged; its graph is now `core.consent-page`, and `core.consent` is
  the proposed graph of the step. ADR-015 Decision 11 now says which flows it
  covers.

- **Security operations, defined by effect, as an enforced classification**
  ([#508], ADR-019 Decision 7). The eleven effect tags (`credential-path`,
  `token-content`, `issue-for-other`, `administration`, `import`,
  `federation-operator`, `key-custody`, `realm-lifecycle`,
  `authority-tree-power`, `posture-loosening`, `bulk-revocation`) are a closed
  list in `@qauth-labs/shared-validation`. Every admin operation is defined once
  with `defineOperation` (id, class, effects, permissions); the registry refuses
  a `write` or `read` operation with an effect, a `security` operation without
  one, a class other than the strictest class of its permissions and an unknown
  member. An operation whose request decides what it needs declares the
  security case and a pure `classify`; a `classify` that throws, meets an
  unknown field or returns an unknown member, effect, class or permission, or
  more than the declaration, gives the request the declared security
  classification. The admin pipeline's classification stage
  (`plugins/admin-operations.ts`, for the admin listener) loads only before any
  route, refuses at boot a route that names no registered operation or whose
  OpenAPI members differ from the registry, and on every request hands the
  handler a frozen classification it cannot lower and freezes the parameters,
  query and body it classified. A reserved table names, for each effect, the
  operation ids later areas register; the registry refuses one registered with
  a weaker classification, a case variant of one, and a `classify` on one whose
  entry does not say the request decides. The API conventions check fails when
  an admin operation of the OpenAPI document disagrees with the registry, and
  the docs site's new **Security operations** page
  (`reference/security-operations`) is generated from it. No admin operation is
  registered yet.
  - Each request-dependent reserved entry (`realms.policies.update`,
    `clients.update`, `realms.imports.apply`) lists security cases; the registry
    runs the operation's `classify` on them at boot and refuses one that gives a
    case less than its effects or fails closed on it, so a `classify` that
    answers `write` for everything cannot take the entry. By effect, lengthening
    a token or session lifetime or the key rotation interval, and shortening or
    switching off audit-event retention, are `posture-loosening`.
    `mergePatchLeafPaths(body)` gives a merge patch's changed fields from the
    body's own keys.
  - An operation with `loadState` names the version of the state it read
    (`stateVersion`); the classification carries it, the stage answers 428
    (the new `PreconditionRequiredError`, `precondition_required`) when the
    request has no `If-Match` and 412 (the new `PreconditionFailedError`,
    `precondition_failed`) when it names another version, and the handler's
    write must be conditional on it. The `posture-loosening` tag now names
    lifetimes, the key rotation interval and audit-event retention.
    The classification also carries the SHA-256 digest of a binary body
    (`bodyDigest`), which cannot be frozen.
  - The stage requires an `authorize(request, classification)` option and calls
    it on every request right after classifying.
  - Every admin route runs under a request ceiling: a listener that registers
    the server's rate limit before the stage keeps it, and one that does not
    gets the stage's own (`@fastify/rate-limit`, 100 requests a minute by
    default, the `rateLimit` option).
  - The reserved table adds realm roles and groups and their role mappings,
    credentials an admin sets for an account (password, passkey, other
    credential), and rotating a client's secret or registration access token.

- **The admin API's own listener and request pipeline** ([#511], ADR-019
  Decisions 7 and 8). A process that holds the `admin` role runs a second HTTP
  server for the admin API, on `ADMIN_API_HOST` and `ADMIN_API_PORT`
  (`127.0.0.1`, port `3002`, by default) once `ADMIN_API_ENABLED=true` turns it
  on: it is off by default until the first admin operations ([#517]) ship. It
  binds before the public port and closes with the server. The public listener
  answers 404 for every admin path, but for a CORS preflight, which it answers
  as on any other path, and refuses to boot an admin route. The
  listener grants nothing for a caller's network position: every admin route
  runs behind the same stages, in order: the request id, the admin family's
  token guard (with the keys of the realm the token's issuer names, and one
  answer for every refusal), the DPoP proof check ([#520]), the realm from the path
  (`/admin/v1-rc.0/realms/{realmId}/...`, never the host), the authority from
  the caller's grants and scopes, the classification and permission check, an
  approval gate, the handler inside one database transaction, and the audit
  row. A request classified `security` that carries no approval bound to it
  ([#512]) answers the new `approval_required` problem code (403) and never
  runs. A call that reaches a realm within the caller's grants writes
  exactly one admin audit row, reads included: `succeeded` in the handler's
  transaction, or `denied` or `failed` in a new one with no diff (a `denied`
  or `failed` row that cannot be written is logged instead). A realm
  outside the grants answers 404, is logged, and adds no row to that realm's
  chain. The listener has request ceilings of its own, 100 calls a minute each,
  whatever `RATE_LIMIT_MAX` and `RATE_LIMIT_WINDOW` say (`RATE_LIMIT_ENABLED`
  only chooses Redis or memory for the counts): per client address (the TCP
  peer: the listener trusts no proxy), the calls the token guard refuses, past
  which a call without a token is refused before the guard and a refused token
  answers 429, while a valid token is never held back; per token subject, every
  call after the guard; and per address, every call to the OpenAPI document.
  Every request id is the server's own. A handler answers by returning its
  body, serialized inside its transaction, so a body its response schema
  refuses fails the call and rolls its change back; a route's own preHandler
  refuses by throwing, never by sending the reply; and an admin route may not
  have hooks that would run before authorization. The admin OpenAPI document is
  served on the listener only, at `/admin/v1-rc.0/openapi.json`, without a
  token. No admin operation ships yet ([#517] adds the first).
- **Admin tokens are DPoP-bound and short-lived** ([#520], ADR-019 Decision 7,
  ADR-014 §3). The admin listener takes an access token only under the `DPoP`
  scheme, bound to a key (`cnf.jkt`), with a proof (RFC 9449 §7.1) made with
  that key for the call's method and for the new `ADMIN_API_BASE_URL` followed
  by the call's path, never a URL built from the request; its `iat` within 60
  seconds of the server's clock, its `ath` the token's hash, and its `jti`
  used once (kept in Redis for 181 s, the proofs of the public listener's
  store). A token under the `Bearer` scheme, a token bound to no key, or a
  proof under another key is refused with 401 and a `DPoP`
  `error="invalid_token"` challenge, any other refused proof with
  `invalid_dpop_proof`; every challenge of the listener is a `DPoP` one. The
  proof is checked inside the token guard, before the per-subject ceiling, so
  a stolen token without its key counts against the caller's address, not the
  admin's. The token endpoint issues the admin audience, or an admin scope,
  only with a DPoP proof: without one an admin scope the account's grants
  would give is withheld (RFC 6749 §3.3), and a request for the admin
  audience, or for nothing but such scopes, is refused with
  `invalid_dpop_proof` (`invalid_target` or `invalid_scope` on a process with
  DPoP off, where no proof could help). The answers to an account without a
  grant are unchanged. The refresh token issued beside an admin token is
  bound to the proof's key whatever the client, so a confidential client
  refreshes it only with that key. A token for the admin API never lives
  longer than 900 s, whatever `tokens.adminAccessTokenLifespanSeconds` says. Where the admin listener runs (`ADMIN_API_ENABLED=true` on a process
  with the `admin` role), the boot now requires `ADMIN_API_BASE_URL` (the
  absolute http(s) URL clients address the admin API at) and
  `DPOP_ENABLED=true`, and the production rule that `ADMIN_API_HOST` be
  loopback is lifted: the listener may sit behind a load balancer that
  terminates TLS. In production `ADMIN_API_BASE_URL` must be `https`, unless
  both it and `ADMIN_API_HOST` name loopback. A refresh token issued bound to
  no DPoP key never refreshes into an admin token: the admin audience is
  refused with `invalid_grant` (sign in again) and the admin scopes are
  withheld and dropped from the rotated refresh token, so a later refresh
  of that family never issues them either, even once a public client's
  rotation binds it to a key. The token endpoint's processes need
  `DPOP_ENABLED=true` too, to
  issue admin tokens.
  The admin OpenAPI document names the `dpopAuth` security scheme.
- **An internal listener with mutual TLS** ([#496], ADR-019 Decision 8). A
  process that holds the `signer` role while the roles are split runs one more
  HTTP server, on `INTERNAL_HOST` and `INTERNAL_PORT` (`127.0.0.1`, port
  `3443`, by default; advanced keys), for the other roles' calls to the signer
  service ([#497] adds its routes). A single process runs none. It serves
  HTTP/1.1 over TLS 1.3 only and requires a client certificate that
  `INTERNAL_TLS_CA_PATH` issued: a client with none, or one from another CA,
  gets no HTTP answer. A CA file that holds a public root CA, as a system
  bundle does, is refused, and one with no `CA:TRUE` certificate, or a key file
  its group or others may read, is warned of. The new `INTERNAL_PEER_ROLES`
  maps a subject alternative name of the peer's certificate (a DNS name, or a
  URI such as a SPIFFE ID) to the role it calls as, `request.peerRole`, and
  refuses `signer`, which never calls as a peer; a peer whose SANs it does not
  map, or map to two roles, gets `403` `forbidden` on every path. Each internal
  route module names the peer roles that may call it, and a peer of another
  role gets `403` on its routes. A request on a connection whose peer
  certificate has expired since the handshake, or that was made before the TLS
  files were last reloaded, gets `403` too; every `403` closes its connection,
  so the peer connects again. The certificate, key and CA files are read again
  every five seconds and applied with no restart once a rotation is complete.
  The listener holds at most 1024 connections at once. Its routes register by
  role from an internal route manifest, all under `/internal/`, which the
  public listener refuses to register. Such a process refuses to start without
  the three TLS files and `INTERNAL_PEER_ROLES`, naming each, before it waits
  for the database. The listener is not routed by host, shares the app's
  database pool, cache and signer, and closes at the same time as the admin
  listener. The admin API keeps its own listener and its own rule: a peer
  certificate grants nothing there. `createInternalClient`
  (`apps/auth-server/src/app/internal/client.ts`) is how the other roles call
  it: `https` only, the server known by `expectedServerSan` rather than its
  host name, every request kept below the base URL's path, a keep-alive pool
  (a request whose pooled connection the server had just closed is sent once
  more on a new one), a deadline and a cap on each answer, and credentials
  that can be reloaded.
- **Client display data and the verified domain** ([#593], ADR-019 Decision 6).
  One function in the auth server says who a client is from the server's own
  records, as the Interaction API's `ClientDisplay`: the host of a CIMD client's
  client id URL in its `xn--` form, or the domain an admin set on a client the
  operator provisioned, each with its registrable domain and a flag for a host
  under a shared-hosting suffix (the Public Suffix List's private section);
  any other client is unverified. A loopback redirect is "this device". The
  name a client declares is capped at 64 characters and stripped of control,
  bidirectional, zero-width and markup characters and of stacked combining
  marks; a client-supplied logo or link is never returned. Migration 0047 adds
  the nullable `oauth_clients.verified_domain`, which only the
  `db:seed-oauth-clients` manifest (`verified_domain`) and, since [#914],
  `db:set-client-verified-domain` write until the admin API's `clients.update`
  does, as a security operation.
- **Operator commands for the clients #593 changed** ([#914]). A redirect URI
  the consent screen cannot show breaks a client stored before #593, and an
  operator-provisioned client shows as unverified until its verified domain is
  set. `db:list-unshowable-redirect-uris` lists, per realm (or for one
  `--realm`), the clients holding such a URI, why each URI fails and who can
  replace it; it only reads, runs against a 0.1 database before the upgrade,
  and exits `1` when it lists any. Every boot of a process with the `web` role
  names such clients as `warn` lines too, up to 20 with a count of the rest,
  within a 2-second scan that says when it stopped early; the boot waits for
  it at most 3 seconds and never fails for it. `db:set-client-verified-domain`
  sets or clears an operator-provisioned client's `verified_domain` without
  issuing it a new secret, refusing a value the manifest refuses, a public
  suffix included, and refusing a CIMD client or one that is not
  operator-provisioned. Each change is recorded as the new
  `client.verified_domain_changed` event (`admin`, `warning`), with the domain
  before and after. `redirectTargetRefusal` in
  `@qauth-labs/shared-validation` names why `redirectTarget` refuses a URI.

- **Approvals for security operations, bound to the exact request** ([#512],
  ADR-019 Decision 7). The admin pipeline's approval gate, which refused every
  security operation, now lets one run with the approval its `QAuth-Approval`
  header names. The client files the approval with
  `POST /admin/v1-rc.0/realms/{realmId}/approvals` (the operation's id, path
  parameters, query and body, and an optional reason), reads it with
  `GET …/approvals/{approvalId}` and may withdraw it with
  `POST …/approvals/{approvalId}/cancel` (`If-Match` on the version its `ETag`
  gave). Migration 0045 adds `admin_approvals`, and 0054 ([#901]) takes the
  request body out of it. An approval binds the canonical request (operation
  id, method, path parameters, query, body, realm and requester, RFC 8785)
  through `op_hash`, its SHA-256 with a nonce the server draws: the gate
  computes the retried call's `op_hash` with the stored nonce and compares the
  two, and an approver's factor signs a challenge derived from it. The
  approval keeps the method, path parameters and query, never the body, which
  may hold a secret, and no hash of the request without the nonce. The retry
  consumes the approval with one conditional update in its own transaction, so
  it runs once, and an operation that rolls back leaves the approval usable
  until it expires, five minutes after it was filed. Filing and withdrawing take the
  classification of the operation they name, reading needs `approvals.read`,
  and anyone but the requester and an eligible approver gets 404. A human
  requester's own fresh step-up is the one approval an operation needs today;
  the engine counts a required second approval only from a different account
  that holds `approvals.approve`, which the two-admin rule ([#521]) will
  require where a realm asks, with ADR-019's other eligibility rules. Approving
  happens through a factor (the `ApprovalFactor` interface), never through an
  admin route. Neither the passkey factor nor the approval page has shipped,
  so no code a deployment runs gives an approval; the one factor that exists is
  for tests and is built only in a test run, never under
  `NODE_ENV=production`. The answer
  carries `approvalUrl`, `/approvals/{realmId}/{approvalId}` on the requester
  realm's issuer, built from its row. Every security
  operation registers a renderer, and the admin listener refuses to boot one
  without it: the approver sees typed display data rendered from the request
  when the approval is filed and stored with it, every string length-capped
  with its control, bidirectional, format and other default-ignorable
  characters, private-use and unassigned code
  points and spaces other than U+0020 shown escaped and its backslashes
  doubled, and the requester's reason apart, as quoted text. A consumed,
  cancelled, denied or expired approval has its nonce overwritten with random
  bytes, so neither its `op_hash` nor the audit log's copy of it can be tested
  against a guessed body (a dump, replica or WAL archive taken while it was
  open still holds both, so a secret that can be guessed is safe in a body
  only as long as those copies are); the `approval-expiry` job, every minute on the
  `admin` role, stores `expired` on one that expired unused. No job removes
  approvals.
  Filing, approving, declining, withdrawing and consuming each write the admin
  audit log; the operation's own row lists the approvals it ran on.
- **Operator-set first-party client profiles** ([#631], ADR-017 Decision 2).
  Migration 0048 adds `oauth_clients.first_party_profile` (`web_redirect`,
  `native_backend`), `first_party_policy` and `first_party_reason`, nullable
  with no default, and six CHECKs: no profile on a dynamic, CIMD, agent or
  developer-owned client; a profile only with `private_key_jwt`; a policy
  exactly on `native_backend`; `native_backend` only with the
  `authorization_code` grant; a written reason (at most 1000 characters)
  exactly with a profile; a policy that is a JSON object. `resolveFirstPartyProfile` in shared-validation
  reads a row and fails closed on an unknown profile or a policy that does not
  parse; the strict policy is `flows` (default `login`),
  `email_code_after_password` (default `false`) and `pkce_required` (default
  `true`). The `db:seed-oauth-clients` manifest sets the three fields, the
  reason required; a native profile also needs the backend's keys, the
  `authorization_code` grant and an `https`, private-use or loopback browser-leg
  redirect URI. Dynamic registration, `/api/clients` and CIMD never write them.
  A change is recorded as the new `client.first_party_changed` event, and
  removing a profile revokes every refresh token of the client not yet revoked.
  The consent waiver reads the profile ([#633]); the authorization challenge
  endpoint comes later.
- **The system client is provisioned from operator configuration** ([#631],
  ADR-017 phase F0). The migration runner reads `SYSTEM_CLIENT_REDIRECT_URI`,
  `SYSTEM_CLIENT_JWKS_URI` or `SYSTEM_CLIENT_JWKS`, `SYSTEM_CLIENT_ID` and
  `DEFAULT_REALM_NAME`, and after the migrations makes the system client a
  `private_key_jwt` client with the `web_redirect` profile and the portal's
  callback, keeping its id, scopes, audience and suspension. A realm the auth
  server has not created yet is reported and skipped; a row that cannot be
  first party exits `4`. The seed manifest's new `system_client` section does
  the same.
- **Administrative consent for first-party clients, and a fresh login for
  native profiles** ([#633], ADR-017 Decision 9). `/oauth/authorize` issues a
  code without the consent screen to a client whose operator-set first-party
  profile resolves, when none of the requested scopes is dangerous and the
  request does not carry `prompt=consent`. No consent row is written: unless
  the user once remembered a consent for the client on the consent screen, it
  is not listed under `/consents` and `/oauth/token` returns no
  `refresh_token` for such a code. Every such code is recorded as the new
  `consent.administrative` event (the profile, the scopes, the resource
  indicators, the endpoint) in the transaction that mints it. A dangerous scope
  or `prompt=consent` shows the screen even under a stored consent. Every
  request of a `native_backend` client counts as `prompt=login`, on
  `/oauth/authorize` and on `POST /ui/consent`, whatever it says: a session
  signed in more than two minutes earlier meets the login page (the window
  `prompt=login` gives every client), and `prompt=none` answers
  `login_required`; the request's own `prompt=consent` still shows the screen.
  A client without a profile is unaffected; no client has one until an
  operator sets it. The system client is the first an upgrade reaches: once
  the operator provisions it from `SYSTEM_CLIENT_*` or the seed manifest's
  `system_client` section ([#631]), which give it the `web_redirect` profile,
  its `/oauth/authorize` requests skip the screen too.

- **The AuthMethod contract, experimental** ([#599], ADR-003 as amended,
  ADR-018 §4, ADR-019 Decision 12). The plugin API for sign-in methods, such as
  an upstream OpenID Connect provider, versioned `qauth-auth-method/1-rc.0`
  and outside the 1.0 stability promise (the experimental item `plugin-api`).
  An AuthMethod extends `CredentialProvider` with an id, display data, a config
  schema, the upstream step, the routes it mounts under `/upstream/<type>` and
  `start(request, context)`, which takes its arguments in the order a route's
  `handle(request, context)` does. The engine checks every answer of a method: the redirect, the
  transaction and its binding, which the host compares in constant time
  before it takes the pending transaction, the identity (its assurance level
  capped, `low` by default) and every attribute, whose source must be the
  method's type. A method is handed its config, the egress client, the signer
  role and a logger, never a database handle or a key, and `resolve(type)`
  answers a fail-closed stand-in for it. The contract test kit
  (`@qauth-labs/server-federation/testing`) checks a method against all of
  it, PKCE with S256 included. The plugin runtime ([#600], below) loads
  methods into a running server; the upstream sign-in flow is [#639].

- **The plugin runtime for AuthMethod plugins, experimental** ([#600],
  ADR-019 Decision 12, ADR-018 §4 and §5). A plugin is an npm package the
  operator installs with the deployment and lists in `AUTH_METHOD_PLUGINS`
  (package names only: a path or URL stops the boot). At boot a process that
  serves the sign-in pages or the admin API imports each one, checks the
  contract version its `authMethod` export declares, holds it to the whole
  contract and registers it; a package that is not installed, exports no
  method, is built for another contract version or repeats another plugin's
  id or type stops the boot. A plugin outside the first-party list, a fixed
  list in the server's code that is empty until the first-party plugins ship,
  loads only while `PLUGIN_API_ENABLED=true`, the switch of the experimental
  item `plugin-api`, which now warns at boot while on; with it off the
  package is never imported and the boot logs why. Each realm keeps its state
  of each plugin in `realm_auth_method_plugins` (migration 0050): off by
  default, its config's plain members, and each secret member (marked
  `writeOnly` in the plugin's schema) as a ciphertext under the realm's
  `data_at_rest` key. The admin API lists and reads the installed plugins
  (`plugins.list`, `plugins.get`, the permission `plugins.read`), seals a
  secret value for one member (`plugins.secrets.seal`, under the new write
  permission `plugins.write`; it changes nothing) and configures, enables and
  disables one per realm (`plugins.update`, `plugins.enable`,
  `plugins.disable`, each of which names in its body the version of the
  state it acts on, so an approval binds it): security operations with
  `credential-path`, under the new permission `plugins.security`, so they need
  `qauth:admin:security` and an approval. A configure carries only sealed
  values, so the request an approval stores never holds a secret in the
  clear. A config must pass the plugin's own schema; secrets are write-only
  and never shown in a response, an audit row or a log. A disabled plugin's routes
  under `/upstream/<type>` answer the `not_found` document of a path no route
  serves, and plugin routes are left out of the OpenAPI documents. A plugin's
  context holds its realm config, the egress client, the signer bound to the
  realm and the plugin, and a logger: no database handle and no key.

- **The generic upstream OpenID Connect client, experimental** ([#601],
  ADR-018 §3, ADR-019 Decisions 8 and 9). The new library
  `libs/server/upstream-oidc` is the first AuthMethod: one per configured
  provider type `oidc_<alias>`, with its own callback,
  `/upstream/oidc_<alias>/callback`, so a response for one provider cannot be
  replayed at another. It reads the provider's discovery document through the
  egress client (its `issuer` must match byte for byte, and every URL it names
  goes out as a `remote_document` destination, which the egress allowlist
  never opens) or takes the endpoints set by hand for a provider on a private
  address. It sends the code flow with `state`, `nonce` and PKCE S256, checks
  the RFC 9207 `iss` parameter, accepts the callback as `GET` and as
  `form_post` (bounced to the `GET` callback so the `SameSite=Lax` flow cookie
  comes along), redeems the code with `client_secret_basic`,
  `client_secret_post` or a `private_key_jwt` assertion the signer role signs,
  validates the ID token against the provider's cached key set and an
  allowlist of asymmetric algorithms (`iss`, `aud`, `azp`, `exp`, `iat`,
  `nonce`), and reads userinfo when configured. Every call follows no
  redirect and has its own deadline and size cap. A stored client secret is
  sealed with the realm's data-at-rest key and never shown, and a
  registration check runs discovery and the egress address checks for the
  provider administration ([#714]). It makes no account decision: the
  upstream sign-in flow is [#639]. The AuthMethod contract's egress request
  gains `redirect: 'error'`, the one cap a method may set (no redirect
  followed), which the client uses on every call. The signer lets the `api`
  role decrypt a provider's client secret (a context under
  `upstream-oidc:client-secret:`) as well as a realm's mail secret, so the
  host opens a stored config as `api`. The stored secret is bound to where it
  is sent: after the issuer or a token endpoint set by hand changes, it no
  longer opens and must be entered again.

- **The developer API and the account API's consents, under versioned
  prefixes** ([#524], ADR-019 Decision 7, ADR-018 §5). `/developer/v1-rc.0`
  serves a developer's clients (list, create, read, merge-patch update,
  delete, `regenerate-secret`), their static API keys and the developer's own
  consents; `/account/v1-rc.0` serves the user's consents (list and revoke).
  Each route is guarded by its family's token guard ([#509]) and follows the API
  conventions: RFC 7591 names for registered client metadata, RFC 3339 times,
  lists as `{ items, nextCursor }` with `limit` and `cursor` (`invalid_cursor`
  for a cursor another list issued), an `ETag` on each read of a client and a
  JSON Merge Patch update that needs `If-Match` (428 without it, 412 for a stale
  one, 415 for another media type, 422 for `client_name` set to `null`), and
  problem documents. A client of another developer is 404, as before. The
  domain logic is shared with the deprecated paths, which keep their shapes.

- **`graphs:check`, delurio's check of the flow graphs** ([#560], ADR-021).
  `graphs/` is now an Nx project, `graphs`, whose `check` target runs
  `delurio check graphs --strict` with `@delurio/cli`, a root development
  dependency pinned to 0.5.0: a graph that cannot be loaded, a graph file that
  does not follow its kind's JSON Schema (which holds every state but an exit to
  camelCase), a broken assertion or a main story that cannot be walked fails
  it. The five `graphs/domain/*.yaml` files are read as one domain and checked
  too. It needs no server and no database, and is cached on `graphs/**`; no app
  or lib depends on delurio, and no shipped image carries it. `graphs/README.md` now states QAuth's flow
  conventions: an effect ends in `DONE` or `FAIL.<class>`, a protocol flow has
  one exit per cause, named `<error>.<cause>`, every protocol exit declares its
  response, and every flow is complete (no unreachable state, no transition
  never taken, no dead end, no effect without a failure path). delurio does not
  enforce those structural rules yet, so they are review items until it does.
  `flows/admin/plugin-enable` now names its exits that way too, one exit per
  cause for a refused enable and a refused disable alike. CI does not run the
  target yet; [#568] will.
- **The upgrade guide from 0.1 to 0.2** ([#501]). `operate/upgrades` gains
  _Upgrading from 0.1 to 0.2_: back up first, no downgrade, a numbered upgrade
  procedure, a table of every new host, key, session and role setting with its
  default, and what to do about the permanent issuer, the endpoint hosts, the
  KEK, the key import and its boot warnings, the key variables left over,
  `/health`, `/ready` and the internal metrics, the removed private-address
  switches and the operator realm. `operate/keys` is rewritten for the key
  store: the KEK, the boot import, the rotation windows, adding a key with
  `auth-server:keys:create`, and how a relying party caches the JWKS. The new
  **Topology** page (`operate/topology`) gives the layout ADR-019 fixes: one
  host and issuer per realm, a dedicated host, DNS and TLS per realm, endpoint
  hosts, service roles and mutual TLS, database users and the proxy rules. The
  OIDF certification runbook adds the RS256 key in the key store. The key
  import's acceptance of a PKCS#1 RSA key, which the docs used to call refused,
  is now pinned by a test.

### Changed

- **BREAKING (resource servers on `@qauth-labs/resource-guard`): a
  sender-constrained token is refused** (RFC 9449 §7.2). A token bound to a
  key, which QAuth issues with `DPOP_ENABLED=true` (`cnf.jkt` in the token,
  `token_type: DPoP` and `cnf` in the introspection answer), was accepted as a
  plain Bearer token, because neither validator read the binding: anyone who
  copied such a token could use it at a resource server on the SDK until it
  expired. The SDK verifies no proof of possession of any kind, so both
  validators now refuse every sender-constrained token after verification,
  with `401` and `WWW-Authenticate: Bearer error="invalid_token"`. JWT mode
  refuses any token whose payload carries `cnf`, DPoP-bound or
  certificate-bound (`x5t#S256`) alike; introspection mode refuses an answer
  with a `cnf` member, or whose `token_type` is present and not `Bearer`,
  compared ignoring case (`DPoP`, and any bound type another authorization
  server names differently). A
  request under the `DPoP` authorization scheme still gets the bare `Bearer`
  challenge, as before, and the thrown `MissingTokenError` now says the scheme
  is not supported. An integration that sends a DPoP-bound token as Bearer to
  such a resource server stops working: its client sends no `DPoP` proof to
  the token endpoint, so its tokens stay unbound, and a public client whose
  refresh token is already bound to a key authorizes again without one. Three
  kinds of token are always bound, so they cannot be used at such a resource
  server until the SDK verifies proofs: the tokens of a client marked
  `dpop_bound_access_tokens`, a token exchanged from a DPoP-bound subject
  token, and an access token issued for a `cnf`-bound ID-JAG. Verifying DPoP
  proofs in the SDK is planned as a feature of its own.
- **Linking a wallet to an account is same-device only** (ADR-013, amended
  2026-11-07). A wallet credential is linked only from a browser on the same
  device as the wallet, and a cross-device link is refused: the link completes
  on the same-device return leg, with its single-use Response Code.
  `/ui/wallet-link` shows one button, **Use a
  wallet on this device**, and the "Open my wallet" link; it no longer shows a
  QR code. `POST /ui/wallet-link` and `POST /auth/link/wallet` accept `device`
  `this` or no `device` at all, and refuse `device=other` with `400`
  `validation_error`, whose `errors` names `/device`. A link flow started
  cross-device before the upgrade is answered `rejected` when it is polled,
  and nothing is linked. Wallet sign-in is unchanged and still offers both
  devices. **Action:** a client that started links with no `device` and
  rendered the invocation URI as a QR code must render it as a link that opens
  a wallet on the same device; a person whose wallet is on their phone signs
  in on the phone to link it.
- **`issuer-scoped-claim` wallet sign-in checks the asserted identifier**
  (ADR-009 §2, amended 2026-11-07). With
  `OID4VP_SUBJECT_RESOLUTION=issuer-scoped-claim`, a presentation's
  `(validated issuer, claim)` subject still finds the account its wallet is
  linked to, and the identifier typed on `/ui/wallet-login` must now name that
  same account. It is normalized and looked up exactly as under
  `asserted-lookup`. An identifier that names another account, or none, gets
  the same refusal as any other non-match, after the same lookups, and a
  sign-in with no usable identifier is refused. The fallback to
  `asserted-lookup` and `asserted-lookup` itself are unchanged. **Action:**
  none for accounts that hold a password; their owners type their own
  identifier as before. An account that wallet sign-in created under
  `issuer-scoped-claim` before the 2026-10-19 change holds no credential on a
  typed identifier, so it can no longer sign in with its wallet.
- **docs.qauth.dev and the developer portal use the design system** ([#472]).
  The portal's pages name the tokens of `libs/ui` instead of Tailwind's
  palette. The docs site maps Starlight's theme onto the same tokens and
  fonts. Both follow the system's light or dark setting and draw one focus
  outline, in the teal accent, on every control.
- **The auth server's `/ui` pages use the design system** ([#472]). Sign-in,
  consent, the second-factor, passkey, recovery-code and wallet pages, e-mail
  verification and sign-out link one stylesheet: the tokens and fonts of
  `libs/ui`, served by the auth server itself under `/assets/ui/` with
  content-hashed names, a year's immutable cache and a rate-limit bucket of
  their own. Square corners, flat
  cards, DM Sans and Instrument Serif, light and dark after the system's
  setting, and the teal focus outline on every control.
- **A process whose only role is `delivery` skips the default realm's boot
  step** ([#498]). The step creates and updates the realm row, which the
  delivery role's database user may not write; any other role's process runs
  it as before.
- **`POST /auth/register` applies one password policy, with a minimum of 15
  characters** ([#634], ADR-017 Decision 8, NIST SP 800-63B-4 §3.1.1.2). This
  is the announced change of ADR-017's first phase: every deployment refuses,
  from this release, a new password the policy does not meet. In order: the
  length as typed (at most 256 UTF-16 code units, `too_long`, before anything
  else runs; on this route the request schema refuses a longer password
  first, with the `400` `validation_error` it answered before); Unicode NFC
  normalisation, after which a password lengthened past 256 is `too_long` too;
  a minimum length counted in code points, 15 by default (`too_short`); a
  whole-password blocklist of zxcvbn's dictionaries and the context words (the
  address, its local part and the part before a `+` tag, its domain and the
  domain's labels, the realm's mail sender name and the realm's name),
  compared ignoring case and the spaces around the password, and never as a
  substring (`blocklisted`); and the zxcvbn score floor `password.minScore`, 2
  by default (`too_weak`, also the answer for an unpaired UTF-16 surrogate,
  which is not text and would be hashed as U+FFFD). There are no composition
  rules and no periodic change. The `422` `weak_password` problem document
  gains a `reasons` member listing every reason found, and `errors` carries a
  message for each under `/password`, then zxcvbn's feedback. The new realm
  policy `password.minLength` (8 to 64) holds the minimum; the new
  `PASSWORD_MIN_LENGTH` (default 15) seeds it in a new realm and in a realm
  stored without it, at the first boot of this release. A value below 8 fails
  the boot, and one below 15 boots with a warning: NIST allows a shorter
  minimum only for a password used within multi-factor authentication, while a
  password can still be the only factor here. New passwords are hashed after
  NFC normalisation, and their credential records it as
  `credential_data.password_normalization: "nfc"`; the password sign-ins
  (`/auth/login`, `/ui/login`), the email verification and the sign-in engine
  verify such a credential on the presented password in NFC, so two spellings
  of the same text sign in. Existing passwords are kept: a credential without
  the marker is verified on the password as typed, as before, and no existing
  password is checked against the policy. The developer portal marks its
  address field as the username and shows a message for each reason.

  **Action for operators**: tell users who register through
  `POST /auth/register` that a password needs at least 15 characters (a
  passphrase of a few words meets it). To keep a shorter minimum, set
  `PASSWORD_MIN_LENGTH` (8 or more) before the first boot of this release, or
  change the realm's `password.minLength` afterwards; read the rolling upgrade
  note in the upgrade guide first.

- **`/health` is liveness, `/ready` is new, and the metrics move to the
  internal listener** ([#500], ADR-019 Decisions 1 and 8). `GET /health`
  answers `200` while the process serves, with the service roles it runs
  (`roles`), and checks no dependency: the `services` field and the `503
  unhealthy` answer are gone. `GET /ready` runs the readiness checks of the
  process's roles at once, each within 2 seconds: `database` on every role,
  `redis` on `web`, `api` and `admin`, `kek` on `signer` (the KEK unwraps one
  stored key per KEK reference in use) and `outbox` on `delivery`. It answers
  `200` when every one passes, and otherwise `503` with a
  `service_unavailable` problem document whose `checks` member holds each
  check's result, a failure naming its reason (`error` or `timeout`) and never
  the error, which is logged. A role's plugin adds its own check through `fastify.readiness`.
  Both answer on any host, carry no realm data and keep
  `HEALTH_RATE_LIMIT_MAX` per `HEALTH_RATE_LIMIT_WINDOW`, now counted per
  client address in the process's memory, so they answer while Redis does not.
  `GET /metrics` leaves the public port: every process serves its metrics as
  `GET /internal/metrics` on the internal listener while `METRICS_ENABLED` is
  on, to a peer whose certificate `INTERNAL_PEER_ROLES` maps to the new
  `metrics` role, and in a single process without the internal TLS files, in
  plain HTTP to loopback callers only. The Compose healthcheck calls `/ready`;
  the image's `HEALTHCHECK` stays on `/health`.

  **Action for operators**: point a probe that should take a process out of
  rotation at `/ready`, since `/health` no longer fails for a database or Redis
  outage. Move the Prometheus scrape to `INTERNAL_HOST:INTERNAL_PORT`
  (`/internal/metrics`): issue the scraper a client certificate from the
  internal CA and map its SAN to `metrics`, or scrape `127.0.0.1:3443` from
  beside a single process. A process whose roles are split now runs the
  internal listener for its metrics too, and refuses to boot without the
  internal TLS files and `INTERNAL_PEER_ROLES`: map a scraper there, or set
  `METRICS_ENABLED=false` on a process no scraper reads.

- **The OID4VP verifier key moves into the key store** ([#546], ADR-019
  Decision 9). `OID4VP_VERIFIER_SIGNING_KEY` (or its `_PATH` form) is imported
  once, like the JWT keys, as the default realm's ES256
  `oid4vp_request_signing` key; a later boot that still sets it warns, and a
  different key in it replaces the stored one. The signer signs every request
  object with the request realm's key (`signRequestObject`, `typ`
  `oauth-authz-req+jwt`, `x5c` from the configured chain), as the `web` role,
  and refuses a chain whose leaf names another key. The certificate chain and
  its anchors stay public configuration. At boot the chain is compared with the
  stored key's published half, so the boot stops when it names no stored key,
  on processes without the key too, and the capability descriptor claims
  `ES256` only for a stored key the chain names. Each per-request response
  encryption key is now sealed by the signer with the realm's `data_at_rest`
  key, bound to its row's `kid` (`web` seals, `api` opens), and the row records
  the sealing key's `kid` in the new `response_encryption_sealing_kid` column
  (migration 0053) in place of the scheme marker. A row the previous release
  wrote keeps opening, with its marker and `OID4VP_RESPONSE_KEY_SECRET`, until
  it expires (at most 15 minutes). During a rolling upgrade a node of the
  previous release cannot redeem a row a new node sealed: the wallet's
  response there answers 500 and leaves the row live, so the wallet can retry,
  and a retry that reaches a new node completes the sign-in. Keys are kept per
  realm and the import lands in the default realm only, so under a profile
  that signs its requests (`haip-1.0`) a realm whose own store holds no
  request key the chain names offers no wallet login on its sign-in and
  account-linking pages; the unsigned `oid4vp-1.0-base` profile is offered in
  every realm as before.
- **CIMD comes from the realm row** ([#534], ADR-019 Decisions 1 and 10,
  ADR-007). Whether a realm accepts an HTTPS URL as a `client_id`, its trust
  policy and its trusted domains are the realm's `registration.cimd` policy, so
  two realms of one deployment can accept Client ID Metadata Document clients
  differently. Client resolution at the authorization, consent and token
  endpoints (client assertions included) reads it off the realm row the request
  resolved to, with no query of its own, and the realm's discovery documents
  advertise `client_id_metadata_document_supported` from it. A realm with CIMD
  off treats a URL `client_id` as an unknown client; a realm with the
  `allowlist` trust policy and no trusted domains accepts no CIMD client. The
  realm's switch and trust policy are checked before the document cache is
  read, so a document one realm resolved never lets its client into a realm
  that refuses its host. `CIMD_ENABLED`, `CIMD_TRUST_POLICY` and
  `CIMD_TRUSTED_DOMAINS` now only seed a new realm, and a realm that had no
  policies at the first boot after the upgrade ([#516]): a later change of them
  leaves an existing realm as it is, and the boot warns that each one set is
  ignored. `CIMD_CACHE_DEFAULT_TTL`, `CIMD_CACHE_MAX_TTL`,
  `CIMD_MAX_DOCUMENT_BYTES` and `CIMD_FETCH_TIMEOUT_MS` stay deployment
  settings. A stored policy the schema refuses fails the realm's client
  resolution and discovery with a server error rather than guess. Until the
  admin API's realm policy update ([#517]) ships, `operate/docker` shows the
  SQL that changes a realm's CIMD policy. `POST /oauth/register` already holds a
  registration to the realm's own dynamic registration allowlist and drops a
  scope outside it ([#516]); a new integration suite proves both against real
  containers, and a test refuses any read of a migrated seed key outside the
  boot steps.
- **The verified-account gate, the password score and the failed-login lockout
  come from the realm row** ([#528], ADR-019 Decision 10). Each realm's
  `accounts.requireVerifiedAccount`, `password.minScore` and `bruteForce`
  policies apply to it, so two realms of one deployment can differ: one may
  let an unverified account sign in while another refuses it, accept a weaker
  new password, or lock an address out after another number of failures, or
  never. `POST /auth/login`, `POST /ui/login` and the email verification read
  the gate and the lockout off the realm row the realm resolver already loaded,
  with no query of their own, and `POST /auth/register` checks a new password
  against the realm's lowest score. The failed-login counters and lockouts were
  already kept per realm ([#487]), so the failures of one realm never lock the
  same address in another. `REQUIRE_VERIFIED_ACCOUNT` (and its old name
  `REQUIRE_EMAIL_VERIFIED`), `PASSWORD_MIN_SCORE` and the four
  `FAILED_LOGIN_*` keys now only seed a new realm, and a realm that had no
  policies at the first boot after the upgrade ([#516]): a later change of them
  leaves an existing realm as it is, and the boot warns that each one set is
  ignored. In particular `REQUIRE_VERIFIED_ACCOUNT=false` set on a deployment
  that already ran this release no longer lets the existing realms' unverified
  accounts sign in. A realm a node of the previous release created during a
  rolling upgrade runs on the keys until a node of this release boots again
  and fills it. A realm policy change reaches the realm's next request once the
  realm resolver reads the row again (its cache time, 30 s), without a restart.
  With the seeded defaults nothing changes. The password plugin
  (`@qauth-labs/fastify-plugin-password`) no longer takes a `validationConfig`:
  it decorates `fastify.passwordValidators`, whose `forMinScore(score)` builds a
  validator per score on first use and keeps it (`createPasswordValidators` of
  `@qauth-labs/shared-validation`), in place of `fastify.passwordValidator`.
- **Token lifetimes come from the realm row** ([#527], ADR-019 Decision 10,
  ADR-008 §5). The access, development access and refresh token lifetimes are
  each realm's `tokens` policies, so two realms of one deployment can issue
  tokens that live differently long. The token endpoint reads them off the
  realm row it already loads for the environment policy, with no query of its
  own; the ADR-008 tiers are unchanged (`short` is the realm's
  `tokens.accessTokenLifespanSeconds`, `long` its
  `tokens.developmentAccessTokenLifespanSeconds`), an ID token gets the
  realm's access lifetime, and a new or rotated refresh token its
  `tokens.refreshTokenLifespanSeconds`. The legacy `POST /auth/login` signs
  with the realm's access lifetime, which its `expires_in` names, and gives
  its refresh token the realm's refresh lifetime. `ACCESS_TOKEN_LIFESPAN`,
  `DEV_ACCESS_TOKEN_LIFESPAN` and `REFRESH_TOKEN_LIFESPAN` now only seed a new
  realm, and a realm that had no policies at the first boot after the upgrade
  ([#516]): a later change of them leaves an existing realm's tokens as they
  are, and the boot warns that each one set is ignored. A realm a node of the
  previous release created during a rolling upgrade runs on the keys until a
  node of this release boots again and fills it. A realm policy change reaches
  the realm's next token once the realm resolver reads the row again (its
  cache time, 30 s), without a restart; until the admin API's realm policy
  update ([#517]) ships, no route changes them. `signIdToken` of
  `@qauth-labs/fastify-plugin-jwt` takes an `expiresInOverride`, as
  `signAccessToken` does; the plugin's `accessTokenLifespan` and
  `refreshTokenLifespan` stay the fallback. Each lifetime is bounded, in the
  realm policies and in the keys that seed them: an access token (and so an ID
  token) and a development access token at a day, so a token always expires
  well inside the 14 days a retired signing key stays published, and a
  refresh token at 90 days. A key above its bound refuses to boot; a realm row
  written by hand above it is refused like any invalid policy, so the realm's
  token requests fail rather than issue it. A token whose audience is the
  admin API lives at most the realm's `tokens.adminAccessTokenLifespanSeconds`
  (ADR-019 Decision 7, at most 900 s), whatever its client's tier gives. A
  delegated token of token exchange is capped at its subject token's `exp`
  when it is signed (`signAccessToken`'s new `expiresNotAfter`), not only
  when its lifetime is computed.

- **BREAKING (operators): SMTP needs TLS and a public host, unless the operator
  allows otherwise** ([#529]). A realm's smtp transport whose `mail.smtp.secure`
  is off now requires STARTTLS (nodemailer `requireTLS`), with the certificate
  checked against the host name, and connects only to a public unicast address
  its host resolves to, never to `localhost`, a private, loopback, link-local,
  unique-local or cloud metadata address; each mail resolves the host, checks
  the address and dials that address with the host name as its TLS server name,
  so DNS cannot point the connection elsewhere. A policy update that names
  `localhost` or such an IP address as `mail.smtp.host` is refused. Two
  operator-only keys, which no realm policy can change, relax this:
  `SMTP_ALLOW_PLAINTEXT=true` lets a transport send without STARTTLS, and
  `SMTP_ALLOWED_HOSTS` lists the hosts a realm may name and reach although they
  are not public (a metadata address never). **Action for operators**: a local
  plaintext SMTP relay, such as Mailpit on `localhost:1025` or a relay
  container on a private network, needs `SMTP_ALLOW_PLAINTEXT=true` and its
  host in `SMTP_ALLOWED_HOSTS`, or its mail fails, logged with the refused
  host. Each boot logs an error, and still serves, for every realm whose
  stored SMTP host is `localhost`, a non-public IP address not in
  `SMTP_ALLOWED_HOSTS` or a cloud metadata address, or a listed relay that
  starts in the clear while `SMTP_ALLOW_PLAINTEXT` is off, naming the realm,
  the host and the key to set; a host name is checked when a mail connects,
  not at boot. See **Mail secrets move into the realm** in `operate/upgrades`.
- **BREAKING (operators): the token lifetime keys are bounded** ([#527]).
  `ACCESS_TOKEN_LIFESPAN` and `DEV_ACCESS_TOKEN_LIFESPAN` above 86400 s (a day),
  or `REFRESH_TOKEN_LIFESPAN` above 7776000 s (90 days), now refuse to boot.
  Lower them before upgrading; a realm row above the same bounds is refused
  like any invalid policy (see the entry above).
- **The developer portal's token carries the developer audience** ([#524]).
  The system client is created with `urn:qauth:aud:developer:v1-rc.0`, and a
  boot step gives it to the system client of every realm that has one, so
  `POST /auth/login` mints the developer audience and the token reaches the
  developer API. `/auth/logout` and the deprecated `/api/clients` and
  `/api/consents` accept exactly that audience on a system-client token, but
  for the sign-out grace of this release (under **Removed**).

  **Action for operators**: developers sign in to the portal again when the
  first node of this release boots: a portal token minted before carries the
  system client's id as its audience, which no node of this release accepts any
  more, except to sign out. This release carries both steps, accepting the new
  token ([#509]) and minting it, so during a rolling upgrade from v0.1.x a
  developer is signed out of the portal whenever a request reaches a node of
  the other version, until the roll ends (a portal session lasts
  `PORTAL_SESSION_TTL`, 15 minutes by default). A single-node deployment, or
  one upgraded stop-start, is unaffected. See **Upgrades**
  (`operate/upgrades`).

- **The developer portal calls the developer API** ([#524]). Its server
  functions reach `/developer/v1-rc.0` for clients, API keys and consents, read
  each list page by page, and name the client's `ETag` in `If-Match` when they
  save it, so an edit to a client changed in another tab is refused ("this
  client was changed since you opened it") rather than overwriting it. A
  secret regeneration changes the client too, and the page takes the `ETag`
  its answer carries, so the next save is not refused as stale.

- **The auth server no longer creates a secret-based system client** ([#631],
  ADR-017 phase F0). When a realm has no system client yet, the first sign-in
  creates a placeholder that holds no secret and no key (`private_key_jwt`
  with no key set, no redirect URI, no first-party profile), instead of a
  `client_secret_post` row with a random secret nobody held. An existing row is
  read as it is, so management tokens keep working.
- **An agent client always sees the consent screen** ([#845], ADR-015
  Decision 11, ADR-014 §11). A stored consent that covers the request no
  longer skips `/ui/consent` for a client with `is_agent`: every browser
  authorization of an agent shows the screen, which says the client is an AI
  agent and how long it may keep working. `prompt=none` from an agent answers
  `consent_required`, with no code, whenever no fresh login is needed; a
  fresh-login requirement still answers `login_required` first. The legacy
  Bearer path of `/oauth/authorize`, which cannot show the screen, answers an
  agent with `access_denied`. An agent integration that relied on a remembered
  consent to get a code without a page now gets the page, or the error, each
  time.
- **The consent screen leads with what the server verified about the client**
  ([#593]). Its heading and title name the verified domain, or say "An
  unverified app", never the client's own name, which now appears below,
  labelled as declared by the app. Every client an operator provisioned shows
  as unverified until its `verified_domain` is set. A loopback redirect warns
  for every client, not only CIMD ones.
- **BREAKING (clients): a redirect URI the consent screen cannot show is
  refused** ([#593]). Dynamic registration, `/api/clients`, CIMD documents and
  the seed manifest refuse one (a host that is not a DNS name of valid labels,
  such as one with an underscore; an IPv6 address that is not loopback; a
  scheme over 64 characters) with `invalid_redirect_uri`. A client stored
  before the upgrade that holds one breaks in three ways. A CIMD client whose
  document lists one no longer resolves once the server fetches the document
  again, at the consent screen and at the token endpoint alike, where its
  refresh answers `invalid_client`. A seed manifest that names one is refused
  whole, so running it again changes no client. A client registered
  dynamically, through `/api/clients` or by the manifest keeps working for a
  user whose stored consent covers the request, but the consent screen answers
  a new user `invalid_request` (400). `db:list-unshowable-redirect-uris`
  ([#914]) lists such clients, before the upgrade too; the upgrade guide
  (`operate/upgrades`) shows how.
- **A split process holding the signer needs the internal listener's TLS
  files** ([#496]). A process whose `SERVICE_ROLES` names `signer` but not every
  role, such as `api,admin,signer,delivery`, now refuses to start unless
  `INTERNAL_TLS_CERT_PATH`, `INTERNAL_TLS_KEY_PATH`, `INTERNAL_TLS_CA_PATH` and
  `INTERNAL_PEER_ROLES` are set, and listens on `INTERNAL_PORT` (`3443` by
  default) besides `PORT`. A single process (`SERVICE_ROLES=all`, the default)
  is unchanged and binds nothing new.
- **The request log censors `code`, `id_token` and `access_token` in logged
  URLs** ([#599]), as it censors `response_code` and `token`: an upstream
  provider's authorization code rides in an AuthMethod's callback URL, and a
  `form_post` bounce may carry a provider's tokens there.
- **A process binds a second port only once the admin listener is turned
  on** ([#511]). An existing deployment binds nothing new: the listener is off
  by default. A process with `ADMIN_API_ENABLED=true` and the `admin` role
  (`SERVICE_ROLES=all`, the default, holds it) also listens on
  `127.0.0.1:3002` (`ADMIN_API_HOST` and `ADMIN_API_PORT`), and refuses to start
  when that port is taken: two such processes in one network namespace, such as
  a blue/green pair on one host or containers on the host network, need a
  distinct `ADMIN_API_PORT` each.
- **BREAKING (relying parties and resource servers): tokens are signed and
  verified per realm, through the signer** ([#491], ADR-019 Decisions 1 and 9).
  The JWT plugin holds no key any more. Every access token, ID token, hybrid
  token and ID-JAG is signed by the signer with the keys of the realm it is
  issued in: its `iss` is the realm's issuer, as discovery publishes it, and its
  protected header names the signing key in `kid` (a hybrid token names its
  ML-DSA-65 key in `pqc_kid` too). Each realm's `/.well-known/jwks.json` lists
  its own keys, and the server verifies a token only with the keys of the
  request's realm and only under that realm's issuer, so a token one realm
  issued is refused by another outright: `requireJwt`, the API family guards,
  the SSF stream routes, introspection, revocation, logout, userinfo, the
  token-exchange subject and actor tokens and the Bearer path of
  `/oauth/authorize`. A token issued before the upgrade carries no `kid`: it
  still verifies, but only against the Ed25519 key that `JWT_PRIVATE_KEY` (or
  `JWT_PUBLIC_KEY` on a process without the signer role) holds, never against
  a key the store generated; keep the variable set until those tokens expire.
  This path goes away in the next release. The key boot step refuses to import
  a key variable that holds a key another realm already stores, naming it. A
  token's `typ` is checked before its expiry is reported, so logout's
  expired-token path accepts an expired access token only, never an expired ID
  token or ID-JAG; a hybrid token must be an access token (`typ: at+jwt`) too;
  and the Bearer path of `/oauth/authorize` answers `access_denied` only for a
  refused token, a key store or denylist failure failing the request closed
  instead. A deployment whose
  `JWT_ISSUER` ends with a slash: its access and ID tokens now name the issuer
  without it, as discovery already did, so a relying party that compares `iss`
  with the slashed form must drop the slash. During a rolling upgrade the nodes
  of the previous release refuse the new tokens and the new nodes refuse the
  access tokens the old ones issued, until they expire
  (`ACCESS_TOKEN_LIFESPAN`): upgrade such a deployment all at once.
- **BREAKING (browser sessions): the browser cookies are signed with the realm
  cookie key** ([#493], ADR-019 Decisions 3 and 9). The session, login-CSRF and
  wallet-flow cookies are no longer signed with `SESSION_COOKIE_SECRET` but with
  the realm's `cookie_hmac` key, which the signer hands the browser-facing role;
  each process keeps a realm's current and previous cookie keys in memory and
  reads them again every 60 seconds. Each value is `<kid>.<payload>.<mac>`: it
  names the key that signed it, so after a rotation a cookie of the previous key
  keeps verifying while it is the previous key, and its HMAC-SHA256 covers
  the cookie's name and the realm id, so a value never passes for another
  cookie or for a cookie of another realm. The session payload lists the
  session ids and the active one (`{ s: [sid], a: sid }`). The MAC is compared
  in constant time, and a cookie that does not verify is now cleared, as one
  whose session is gone already was. The session cookie's `Max-Age` is the time
  left until the session's absolute end (the realm's `sso_max_lifespan`, or
  `SESSION_COOKIE_TTL` without one) instead of `SESSION_COOKIE_TTL`. A cookie an
  earlier release signed does not verify, so every user signed in to the hosted
  pages signs in once more after the upgrade (sessions are not moved anyway).
  During a rolling upgrade a browser whose requests reach old and new nodes in
  turn is asked to sign in at each switch, not once: an old node refuses the
  new cookie and sets one of the old format, which a new node clears. Send the
  browser traffic to the new nodes only, or route each browser to one node,
  until the roll ends (see **Upgrades**).
  `SESSION_COOKIE_SECRET` is now optional: the key boot step imports it into
  the default realm's store, and a value that differs from the stored cookie key
  (compared in constant time, after opening the stored key with the KEK)
  replaces it. The replaced key stays the realm's previous cookie key, so
  nobody is signed out, until the next replacement: a time limit comes with
  rotation through the store ([#542]), so a leaked secret is cut off by
  replacing it twice. A value that matches a retired key changes nothing.
  `NODE_ENV=production` refuses the values QAuth's examples published (the
  `.env.example` development value and the old `.env.docker.example` one) on
  every process, and no longer refuses an unset one. A process without the
  signer role answers `503` on the browser routes that read or set a signed
  cookie until it can call the signer service ([#497]): a split deployment
  keeps `web` with the signer for now, and `/auth/logout` there still ends
  everything but leaves the cookie for the next page to clear.
- ID tokens are signed with RS256 when the realm's key store holds an RS256
  key, and discovery's `id_token_signing_alg_values_supported` lists what each
  realm holds: `["RS256","EdDSA"]` or `["EdDSA"]`. A fresh deployment generates
  an RS256 key ([#485]); one upgraded without `JWT_RS256_PRIVATE_KEY` keeps
  EdDSA ID tokens until it imports or creates one.
- **The key variables are optional** ([#491]). `JWT_PRIVATE_KEY` (or its
  `_PATH`) is no longer required, and `HYBRID_SIGNING_ENABLED=true` no longer
  requires `JWT_MLDSA_PRIVATE_KEY`: once the realm's key store holds the keys,
  the server boots with no key variable, and a fresh deployment generates them
  (the hybrid pair too, with hybrid signing on). The key boot step still
  imports a variable the store lacks, and a signing variable that holds a new
  key still replaces the stored key until rotation through the store ships. A
  deployment with hybrid signing on whose realm holds an Ed25519 signing key
  without its ML-DSA-65 key refuses to start. The boot warning for a token key
  variable now says the boot step reads it only to replace the stored key.
  Without `JWT_PUBLIC_KEY`, the boot no longer fails ([#359]): the key step
  derives the public key, and nothing else imports the private one.
- `@qauth-labs/fastify-plugin-jwt` takes `signer` and `requestRealm` instead of
  `privateKey`, `publicKey`, `issuer`, `keyId`, the `rs256*` and `mlDsa*`
  options and the retired keys; `signAccessToken`, `signIdToken`,
  `signHybridAccessToken`, `verifyAccessToken`, `verifyHybridAccessToken`,
  `getJwks` and `getIdTokenSigningAlgValuesSupported` take the realm, and
  `getIssuer` is gone. The wallet verifier's crypto capability gate reads the
  default realm's stored token keys, not the key variables.
- **BREAKING (clients that hold `qauth:admin:*` scopes or the admin audience)**:
  the token endpoint issues an admin scope only when the client lists the admin
  API's audience and the account holds a live admin grant whose role has a
  permission of that scope's class, and the admin audience only to an account
  that holds a live admin grant ([#510]), on the grants that sign an account
  in at QAuth: authorization code and refresh token. A scope that fails is left out of the token
  and the response's `scope` says so; when nothing is left of the scopes asked
  for, the request is refused with `invalid_scope`. The audience is refused with
  `invalid_target`. Grants are read at every issuance, so the refresh after a
  revocation no longer carries what the grant gave. Neither ever reaches a
  `client_credentials` token, which names no account (until service accounts
  exist, [#522]), an ID-JAG minted for another authorization server, a token
  of the jwt-bearer grant, whose authority comes from another identity
  provider, or a delegated token of token exchange: an admin acts as itself,
  never through an agent. `/auth/login` leaves the admin audience out of its token, whatever
  the system client lists. No other scope of the reserved `qauth:` namespace is
  ever issued. The admin family's
  token guard also refuses a delegated token (an RFC 8693 `act` claim), as the
  developer family's does; the account family accepts one, and its routes
  decide per operation. **Action for operators**: no route needs these tokens
  yet. Before the admin API ships, give each account that will use it an admin
  grant.

- **BREAKING (clients of the non-OAuth routes)**: every route that is not an
  OAuth protocol endpoint answers an error with an RFC 9457 problem document,
  `application/problem+json` ([#513], ADR-019 Decision 7): `type`, `title`,
  `status`, `detail`, `instance`, a stable lower-case `code` and `trace_id`
  (the request id), plus `errors[]` with a `pointer` and a `message` for a
  validation failure and for weak-password feedback under `/password`. The old
  `{ error, statusCode, code, feedback, details }` body is gone, from the
  `/auth`, `/api`, `/consents` and `/ui` routes, the well-known documents, the
  wallet-link API, the 404 for a path no route serves, the router's own refusals
  (a path that is not valid percent-encoding, 400; an over-long path parameter,
  414 `uri_too_long`) and a request that cannot be read (400, 408
  `request_timeout`, 431 `request_header_fields_too_large`). Each code has its own
  problem type, listed on the docs site's new **Problem types** page
  (`reference/problem-types`), and one registry maps every class of
  `@qauth-labs/shared-errors`, and every error class a route defines, to its
  code. A 401 or 403 on a bearer-protected route also carries a
  `WWW-Authenticate` challenge; a 403 says `insufficient_scope` only when a
  wider token would be let through. A request that presents no credentials
  answers `unauthorized`, and its challenge names no error (RFC 6750 §3.1); a
  token that was presented and refused answers `invalid_access_token` or
  `access_token_expired`, with `error="invalid_token"` in the challenge. A
  one-time email verification token that is refused answers
  `invalid_verification_token`, and a duplicate `already_exists`.
  `POST /api/clients` and `PATCH /api/clients/{id}` refuse client metadata
  with the codes dynamic registration answers: `invalid_client_metadata` for a
  scope outside the realm's allowlist, a grant and response type that do not
  fit together or a public `client_credentials` client, and
  `invalid_redirect_uri` for a missing `redirect_uris`. The root's own answers
  carry the request id in `X-Request-Id` (`REQUEST_ID_HEADER`) too, as its
  `trace_id`, and a missing Swagger UI file under `/docs` answers the
  `not_found` document. `GET /consents` and `DELETE
  /consents/{id}` answer a request without a browser session with the 401
  `unauthorized` problem document too, with no challenge (they answered
  `{ "consents": [] }` and an empty body). The SSF transmitter's routes
  ([#410]) answer problem documents as well, SSF 1.0 defining no error body:
  a realm that does not run the transmitter gets the `not_found` document of a
  path no route serves, and a token without `ssf:stream` a 403 whose challenge
  names that scope.
- **BREAKING (OAuth clients that read QAuth's own members)**: the OAuth protocol
  endpoints (token, authorize, introspect, revoke, register, userinfo and the
  wallet-facing OID4VP endpoints) answer only the members their specification
  defines, `error` and `error_description` ([#513]). `code`, `statusCode`,
  `feedback` and `retryAfter` are gone; the `Retry-After` and
  `WWW-Authenticate` headers stay. Two shapes are fixed on the way: an unknown
  `grant_type` answers `unsupported_grant_type` (RFC 6749 §5.2) instead of a
  validation error, and dynamic registration answers `invalid_client_metadata`
  or `invalid_redirect_uri` bare in `error`, with the text in
  `error_description` (RFC 7591 §3.2.2), also for a body its schema refuses. A
  validation failure answers `invalid_request`, the rate limiter's 429
  `temporarily_unavailable`, and a 5xx `server_error`. At `/oauth/authorize`, a
  `client_id` that names no client answers `invalid_request` (it was
  `invalid_client`). Redeeming a code whose user has been deleted answers 400
  `invalid_grant`, as for a disabled user (it was a 404 naming the user's id),
  and so does a code or refresh token another request spent or revoked first
  (it was a 404 `invalid_request`). The `authorization.failed` event of a
  `client_id` that names no client records `error: "invalid_request"`, the
  code the caller is answered (it recorded `invalid_client`). More shapes that
  change at these endpoints:
  - userinfo answers every 401 with `error: "invalid_token"` (it was prose in
    `error`); a request without a token gets a challenge with no error code;
  - `/oauth/register` answers a developer token that is not valid with 401
    `invalid_token`, and the developer's client limit with 403
    `access_denied` (both were prose in `error`); RFC 7591 defines no error
    for the limit;
  - a 421 (a host no realm answers for) answers `invalid_request`, as do a body
    too large (413), an unsupported media type (415) and any other refusal
    Fastify raises before the route runs;
  - a validation failure carries no `details[]` any more; `error_description`
    names the fields.
- A refusal that several routes raise now reads one way everywhere ([#513]): an
  access token whose subject is not an active user answers `invalid_access_token` on a
  problem route and `invalid_token` at userinfo, in one wording that does not
  say whether the account was deleted or disabled; a `subject_token` naming no
  active user answers `invalid_request` in one wording; the consent page refuses
  an unknown client, a refused redirect URI and a malformed `dpop_jkt` with the
  same code as `/oauth/authorize`, and a disabled or suspended client with
  `unauthorized_client` (it was `invalid_client`); a CSRF mismatch answers
  `invalid_csrf_token`.
- The OpenAPI documents list each operation's error responses, referencing the
  shared `Problem` schema, or `OAuthError` on an OAuth protocol endpoint
  ([#513]). Neither schema refuses members it does not name: RFC 9457 §3.2
  and RFC 6749 §5.2 let a type or an extension add some, and a client ignores
  those it does not know.

  **Action for clients**: branch on `code` and the status of a problem document,
  or on `error` and the status of an OAuth body, never on `title`, `detail` or
  `error_description`. The developer portal ships updated with this release.

- **The developer portal's token: the developer audience is accepted** ([#509]).
  `/api/clients`, `/api/consents`, `/auth/logout`, the Bearer path of
  `/oauth/authorize` and userinfo accept a system-client token whose `aud` is
  the developer API's audience, `urn:qauth:aud:developer:v1-rc.0`, beside
  the token of before, whose `aud` is the system client's id. [#524] mints it
  and retires the old token in the same release (above), so the two steps of
  ADR-018 §5 ship together: see that entry for what a rolling upgrade from
  v0.1.x does to portal sessions, and **Upgrades** (`operate/upgrades`).

- **`@qauth-labs/mcp-guard` is now `@qauth-labs/resource-guard`** ([#595],
  ADR-018 §6). It has never been published, so there is no alias. It moved to
  `libs/sdk/resource-guard`, and its names follow: `ResourceGuard`,
  `resourceGuardPlugin`, `ResourceGuardConfig`, `ResourceGuardError`,
  `ResourceGuardConfigError` and the `resourceGuard` Fastify decorator. The root
  entry is the framework-agnostic core and never imports Fastify. The plugin
  moved to `@qauth-labs/resource-guard/fastify`, and `fastify` became an
  optional peer dependency (`jose` stays a dependency). `api-report.md` lists the
  public API, and a test keeps it in step with both entry points. A new
  `scope:sdk` boundary rule lets an SDK library import no workspace library.
  Behaviour is unchanged.
- **BREAKING (operators with scopes in the `qauth:` namespace)**: every scope
  that starts with `qauth:`, in any case, is QAuth's own ([#507]); the admin
  API's scopes live there. Other servers' `admin:` scopes, such as `admin:org`,
  are ordinary scopes. A realm's dynamic registration allowlist cannot hold a
  `qauth:` scope: the boot refuses `DEFAULT_DYNAMIC_REGISTRATION_SCOPES` when it
  names one, and the realms repository refuses one with `400`. So dynamic
  registration drops one like any scope outside the allowlist and registers the
  client with the rest; a Client ID Metadata Document's `scope` is never stored,
  so one there is ignored; the developer API (`POST /api/clients`,
  `PATCH /api/clients/{id}`) refuses one as a scope the realm does not allow,
  with the 400 `invalid_client_metadata` problem document ([#513]); discovery
  never lists one in `scopes_supported`; and the seed manifest refuses one in a
  `cimd_clients` entry's `scopes`. Migration 0040 removes such entries from
  every realm's `dynamic_registration_allowed_scopes`, keeping the others in
  their order, then adds the CHECK
  `realms_dynamic_registration_scopes_not_qauth`. An empty allowlist is filled
  from `DEFAULT_DYNAMIC_REGISTRATION_SCOPES` at the next registration, so where
  the removal would leave a list empty, or the value is not a list, the
  migration stops before changing anything and names the realms. Clients that
  already hold such a scope keep it.

  **Action for operators**: none unless a scope of yours starts with `qauth:`.
  Rename it. Remove it from `DEFAULT_DYNAMIC_REGISTRATION_SCOPES` before the
  upgrade, or the new release does not boot. If migration 0040 stops, set each
  realm it names to the list of scopes dynamic registration should allow, as
  its hint shows, and run the migrations again.

- `PATCH /api/clients/{id}` checks only the scopes it adds against the realm's
  allowlist ([#507]). A client keeps a scope the realm no longer allows, or one
  an operator gave it, while its owner renames it or sends its scopes back
  unchanged; before, such a request was refused.

- **BREAKING (operators who read `audit_logs`)**: the auth server records what
  a person or a client did as events in the event store ([#458], ADR-019
  Decision 8) and writes no `audit_logs` row. One emitter, `emitUserEvent`,
  replaces the 89 writes in `apps/auth-server` and the client-suspension tool's:
  it fills the realm, the request id as trace id, the client address and
  `User-Agent`, the subject, the client and the actor, with the RFC 8693
  delegation chain of a delegated request. Where a change has a transaction,
  its event commits in it: a registration (now recorded too, as
  `user.registered`), an authorization code's issue and redemption, a refresh
  rotation, a consent revocation and a wallet link. A redemption and a
  rotation sign their tokens in that transaction too, after the code or the
  refresh token is spent and before the event, so a token that cannot be
  signed rolls them back: the code or the refresh token stays usable, and no
  `token.issued` records a token that was never made. Every other write is
  awaited and fails the request when it fails, as the audit write did; the
  developer API's client and API key events stay best-effort. A failure event
  carries the OAuth `error` and a `reason` code instead of an exception
  message, and an event no longer holds the address a failed sign-in typed, a
  session id or a token subject. What a refused client or identity assertion
  said about itself goes to the server log. The structured log lines of
  `logAuthEvent` are unchanged.

  Migration 0031 copies every `audit_logs` row into `events`, with the type the
  event contract's map gives its name, its time, and the realm of its user, its
  client or the default realm. `data` keeps only the members the type
  declares; a required member an old row cannot supply gets a fixed value
  (`unknown` for a code). The table stays, read-only, until a contract
  migration drops it after one release.

  **Action for operators**: move any query, export or alert that reads
  `audit_logs` to `events`; the Events page (`reference/events`) maps each old
  name to its type. Rows a previous release writes while the upgrade rolls out,
  after migration 0031 has run, stay in `audit_logs`; the copy is idempotent, so
  running its statement again picks them up.

- `REQUIRE_EMAIL_VERIFIED` is now an alias in the key registry, resolved by the
  same mechanism every future rename uses, instead of code of its own. It
  behaves as before: the old name alone works and logs a deprecation warning,
  and the two names set to different values fail the boot, naming both.
  `resolveRequireVerifiedAccount` is removed from `@qauth-labs/server-config`;
  `readConfiguredEnv` and `applyKeyAliases` replace it.

- The auth-server refuses to start when the default realm's passkeys are
  bound to another RP ID than `WEBAUTHN_RP_ID` gives ([#467]), and the
  `default realm ready` line names the passkey RP ID. A realm has a lock only
  after its first passkey enrolment, which no release can make yet, so no
  existing deployment is affected.
- The passkey RP ID is now a setting on each realm, with a lock of its own
  ([#553], ADR-019 Decision 2). `realms.webauthn_rp_id` holds the RP ID, NULL
  for the realm host; the boot step stores `WEBAUTHN_RP_ID` there while the
  realm has no passkey. Migration 0034 adds `realms.webauthn_rp_id_locked_at`,
  which the first passkey enrolment sets in the transaction that stores the
  passkey; from then on a trigger refuses any change of the RP ID or of the
  lock. A realm that migration 0028 had locked stays locked under the same
  RP ID. A parent-domain RP ID that is a public suffix (`co.uk`, or a
  private-section entry of the Public Suffix List) is now refused even with
  `WEBAUTHN_RP_ID_ALLOW_PARENT_DOMAIN=true`; before, only a single label was.
- **BREAKING**: the auth-server refuses to start when the default realm's
  stored issuer differs from `JWT_ISSUER` ([#484]). A realm's issuer and its
  host are permanent, and the error names both values. It also refuses a
  `JWT_ISSUER` that cannot be a realm issuer (plain `http` off `localhost`, an
  IP address as the host, a query or a fragment), and a `JWT_ISSUER` host or a
  `DEFAULT_REALM_ENDPOINT_HOSTS` name that another realm already has. The step
  needs the database, so a server that cannot reach it no longer starts.

  **Action for operators**: keep `JWT_ISSUER` as it is at the first boot after
  the upgrade, and make it an `https` URL on a host name (`http://localhost`
  serves development). A trailing slash or a path keeps working, with a boot
  warning: the realm stores the issuer without the slash, while tokens carry
  `JWT_ISSUER` as written.

- **BREAKING**: the auth-server needs a key-encryption key (KEK) ([#485]).
  `NODE_ENV=production` refuses to start without `KEK` or `KEK_PATH` (or a
  `KEK_PROVIDER` adapter), and in every environment the boot stops, naming the
  variables, when a key variable must be imported and the KEK is the published
  development KEK. The boot also stops when `JWT_PUBLIC_KEY` or
  `JWT_RS256_PUBLIC_KEY` is not the public half of its private key, when
  `JWT_RS256_PRIVATE_KEY` is shorter than 2048 bits, when a new key comes
  with a `JWT_RS256_KID` or `JWT_MLDSA_KID` that already names a stored key,
  and, with hybrid signing on, when only one key of the pair is new.

  **Action for operators**: before upgrading, set `KEK` or `KEK_PATH` to the
  base64 of 32 random bytes (`openssl rand -base64 32`) and keep a copy where
  you keep backups: every stored key is wrapped with it, and without it the
  keys cannot be read. Docker Compose passes `KEK`, `KEK_PATH` and their
  `_PREVIOUS` forms through. Leave the key variables as they are.

- **BREAKING**: the auth-server answers `421 Misdirected Request` for any host
  that is not a realm's host or endpoint host ([#486]). In simple mode those are
  the host of `JWT_ISSUER` and the names in `DEFAULT_REALM_ENDPOINT_HOSTS`. A
  disabled realm gets 421 too, and an endpoint host answers 421 for the
  browser-session routes. The 421 carries no cookie and no realm data, and
  there is no fallback to the default realm. Only `/health` answers on every
  host; a request for a route that does not exist still gets 404.

  **Action for operators**: list in `DEFAULT_REALM_ENDPOINT_HOSTS` every other
  name or address a server-side caller uses to reach the auth-server: the
  developer portal's `AUTH_SERVER_URL` host (the Compose file sets
  `auth-server`), resource servers that call introspection or the JWKS
  through an internal name, and the Prometheus scrape target of `/metrics`.
  A reverse proxy must keep the client's `Host`, or set `X-Forwarded-Host`
  itself from an address listed in `TRUST_PROXY`. For local development, set
  `JWT_ISSUER=http://localhost:3000`.

- **Every handler takes the realm of the request's host** ([#487], ADR-019
  Decision 1). `getOrCreateDefaultRealm` is gone: the token, introspection,
  revocation, registration, sign-in, consent and wallet routes and the
  management API use the realm the host named, and `DEFAULT_REALM_NAME` only
  names the default realm at boot (a lint rule refuses any other read). A
  deployment with one realm behaves as before. With a second realm:
  - clients and accounts are found in the host's realm only, so the same
    `client_id` in two realms names two clients;
  - `POST /auth/register` creates the account in the host's realm, and a body
    `realmId` that names another realm answers 400;
  - a developer-portal management token works only at the host of its user's
    realm, and is refused with 401 elsewhere;
  - failed-login counters and lockouts, and every rate-limit bucket, are kept
    per realm: the same address and source in two realms count apart.

  Realm settings read on the request path (the environment ceiling of ADR-008
  and the rate-limit tier it sets) come from the row the host lookup cached, so
  an operator's change applies within the host cache time (30 seconds) rather
  than on the next request; the dynamic registration scope list is still read
  from the database. The failed-login and rate-limit counters start from zero
  after the upgrade, as their Redis keys now carry the realm id.

- **BREAKING (deployments whose `EMAIL_BASE_URL` is not `JWT_ISSUER`)**: the
  link in a verification mail starts at the issuer of the account's realm
  ([#490], ADR-019 Decisions 1 and 6), `<issuer>/auth/verify?token=…`, never at
  `EMAIL_BASE_URL`. For the default realm that issuer is `JWT_ISSUER` without a
  trailing slash, so a deployment that set `EMAIL_BASE_URL` to another base sees
  its links move, and the boot logs a warning saying so. With the shipped
  defaults the two are equal and the link is unchanged.
  - The link now lands on the auth server's own `GET /auth/verify` page (see
    Fixed below). Only an operator's own page or proxy that answered
    `GET /auth/verify` on the `EMAIL_BASE_URL` host made the old link work, and
    such a deployment now gets QAuth's page instead.
  - `EMAIL_BASE_URL` is optional and no longer read. It is still accepted, and
    the boot warns when it is set to another base than `JWT_ISSUER`.
  - The verification token of such a link is censored in every log line, the
    request line and the unknown-route line included.
  - The mail library's `sendVerificationEmail` takes the link base with each
    mail instead of from its configuration.

- **Every URL comes from the realm row** ([#490], ADR-019 Decision 1). The
  issuer and endpoint URLs in discovery and in the SSF transmitter metadata,
  the RFC 9207 `iss` of an authorization response, the userinfo audience, the
  client-assertion audience, both sides of ID-JAG, the wallet `response_uri`,
  `request_uri` and same-device return URI, the link in a verification mail and
  the base a DPoP proof's `htu` is checked against are built on the issuer of
  the realm the request's host named. After boot nothing reads `JWT_ISSUER`,
  `EMAIL_BASE_URL` or the `Host` header to build a URL. A lint rule refuses
  reading the request's authority outside the realm resolver, through type
  assertions too: `request.host`, `.hostname`, `.port`, `.protocol` and
  `.rawHeaders`, the `Host`, `:authority` and `Forwarded` headers,
  `X-Forwarded-*` and a socket's `encrypted`. A deployment with one realm sees
  the same URLs as before, mail links aside (above).

  The issuer pins of introspection, revocation, logout, the token-exchange
  subject token, the Bearer path of `/oauth/authorize` and the API family
  guards (`requireFamilyToken`) name the request realm's issuer, which since
  [#491] is the `iss` of every token the realm issues (below).

- **Discovery and the JWKS are the same on every node** ([#494], ADR-019
  Decisions 1, 8 and 9). `/.well-known/oauth-authorization-server`,
  `/.well-known/openid-configuration` and `/.well-known/jwks.json`, served per
  realm since [#490] and [#491], are built from the realm's row, its published
  keys (`realm_public_keys`) and the deployment's settings, and from nothing
  else a node holds. So every node that serves them (the `api` role), with the
  signer or without ([#495]), answers the same bytes for the same realm under
  the same settings; after a key change a node may serve its previous key list
  for up to a minute. The JWKS lists the realm's active keys, a next key from
  its publication, before it signs, and a retired key while it stays published
  ([#492]); `id_token_signing_alg_values_supported` follows its active keys. A
  host that names no realm gets 421 for all three ([#486]). An endpoint host
  gets its realm's documents unchanged, with the realm's issuer inside: a
  server-side caller that fetches them there must configure that issuer
  explicitly, since RFC 8414 §3.3 expects the issuer of the URL it fetched.
  `CIMD_ENABLED`, `ID_JAG_ENABLED` and `DPOP_ENABLED` stay deployment
  settings, which every realm advertises alike. The caching is unchanged:
  `public, max-age=300` on the JWKS and `public, max-age=3600` on the
  discovery documents.

- **An id from another realm is an unknown id** ([#489], ADR-019 Decision 1).
  The lookups by an id that a request, a token or a code carries now take the
  realm of the request's host: users, clients, consents, API keys,
  credentials, refresh tokens, authorization codes, email verification tokens
  and a wallet's OID4VP state, encryption `kid` and Response Code. Browser
  sessions, whose id a cookie carries, are not scoped yet ([#493]). The
  repository methods take the realm id as a required first argument;
  refresh tokens, codes and verification tokens, which have no realm column,
  are found through their client's or credential's realm. A value of another
  realm gets the answer an unknown value gets, leaves the same events and
  changes nothing in its own realm:
  - an authorization code or a refresh token issued in another realm answers
    `invalid_grant`; presenting the refresh token there, or revoking it, revokes
    no family;
  - another realm's access token is `active: false` at introspection and 401
    at userinfo, and revocation and `/auth/logout` ignore or refuse it: these
    routes and token exchange check the token's `iss` against the request
    realm's token issuer, and since [#491] verify it only with the request
    realm's keys;
  - a consent, client or API key id of another realm answers 404 at the
    management API, and a verification token mailed for another realm's
    account is an invalid token;
  - a management token whose user belongs to another realm is now refused as a
    token for an unknown user is ("Access token subject is not an active
    user"), no longer with "Access token was not issued in this realm".

  The verification-mail counters of `POST /auth/resend-verification` and
  `POST /auth/register` (`rate-limit:resend:*`, `last-email-sent:*`) carry the
  realm id, so an address has an allowance in each realm; they start from zero
  after the upgrade, and during a rolling upgrade old and new nodes count
  apart for one window. A deployment with one realm behaves as before. Tokens
  are signed per realm ([#491], above), so each realm's host accepts its own
  realm's tokens only: a `client_credentials` token of a same-named client in
  another realm is `active: false` at the default realm's introspection, and
  its revocation there denylists nothing.

- **Browser sessions are stored in Postgres** ([#488], ADR-019 Decision 3).
  `POST /ui/login` and the wallet sign-in create the session through the
  session service ([#469]): one `sessions` row with the realm, the user,
  `auth_time`, the assurance level a wallet credential established, and the
  sign-in request's address and `User-Agent`. Every route that reads the
  session cookie (`/oauth/authorize`, the consent screen, `/consents`, wallet
  linking) finds the session through the service, in the realm of the
  request's host: a cookie of another realm names no session there, and a
  realm's `sso_max_lifespan` and `sso_idle_timeout` now end its sessions. The
  consent screen's CSRF token and the scopes and resources it showed, the
  consent API's CSRF token and the address shown as "Signed in as" are kept in
  a Redis record beside the session, which expires with it and never reaches
  Postgres. `/oauth/token` and `POST /auth/login` no longer write a session:
  nothing read those. `POST /auth/logout` revokes the user's sessions through
  the service, and a session of a disabled user is revoked when its cookie is
  next used.

  **Action for operators**: none, but the sessions the previous version kept
  in Redis are not moved. Everyone signed in to the hosted pages signs in once
  more after the upgrade; tokens and consents are unaffected (see the upgrade
  guide).

- **BREAKING (realms that set `sso_max_lifespan`)**: the realm's
  `sso_max_lifespan` now caps its refresh-token families too ([#552], ADR-019
  Decision 3). A family is every refresh token descended from one code
  exchange or `POST /auth/login`; the new `refresh_tokens.family_created_at`
  (migration 0038) records when it started, and every rotation keeps it. A
  family also ends no later than the browser session that backed its code: the
  code records the session's absolute end (`authorization_codes.session_expires_at`)
  and the family keeps it (`refresh_tokens.family_session_expires_at`), so a
  silent re-authorization just before the session's end starts a family that
  ends with the session. A family no browser session started (`POST /auth/login`)
  has only its start plus the limit. A token issued in the family expires no
  later than that end, and a refresh at or past it revokes the whole family and
  answers `invalid_grant` (the `token.request_failed` event's reason is
  `refresh_family_expired`). Replay detection runs first, as before. The limit
  is read from the realm at each refresh, within the host cache time, so
  lowering it ends older families at their next refresh. A realm with no
  `sso_max_lifespan` keeps the sliding `REFRESH_TOKEN_LIFESPAN`, and the
  session's end does not cap its families either. Families that exist at the
  upgrade have no recorded session end, so their start plus the limit caps them
  alone. During a rolling upgrade the previous release does not write the new
  columns: a trigger gives its insert the start and session end of the family
  the token joins, or the current time and no session end for a new family.
- **BREAKING (realms with `sso_max_lifespan` or `sso_idle_timeout` of zero or
  less)**: a realm's `sso_max_lifespan` and `sso_idle_timeout` must now each be
  null (no limit) or a positive number of seconds ([#552]). Migration 0038
  turns a value of zero or less into null, then adds the CHECKs
  `realms_sso_max_lifespan_positive` and `realms_sso_idle_timeout_positive`;
  the realms repository refuses such a value with `400` before it reaches the
  database. Before, a maximum of zero ended every session and every
  refresh-token family at its start, and an idle timeout of zero ended every
  session at its first request after sign-in.
- **Migration 0038 pauses refresh-token traffic** ([#552]). It fills
  `family_created_at` for every row of `refresh_tokens` in one statement,
  inside the runner's transaction, with the table locked until it commits.
  Measured on a 12-vCPU virtual machine against a default `postgres:18-alpine`
  container: 5.7 s for 100,000 rows, 100 s for 1,000,000. It first locks
  `authorization_codes` and then `refresh_tokens`, the order a code redemption
  takes them in, so a redemption in flight waits for it instead of deadlocking
  with it; minting and redeeming codes wait for the same pause. A database
  that ran 0038 from `main` before its locks moved to the start is unaffected:
  the change only reorders its locks. See the upgrade guide
  (`operate/upgrades`) before upgrading a large deployment.

  **Action for operators**: none for a realm without `sso_max_lifespan`. In a
  realm that sets it, a family already older than the limit ends at its next
  refresh after the upgrade, and its client sends the user through
  `/oauth/authorize` again. Nodes of the previous release do not enforce the
  limit, so it applies once the last of them is gone.

- **A replayed authorization code revokes the tokens it issued** ([#627],
  ADR-017 Decision 10). A second redemption of a code was refused with
  `invalid_grant` but revoked nothing, because the token endpoint could not
  tell a spent code from an unknown one. It now reads spent codes too, and a
  second redemption that is otherwise a valid request (the code's own client,
  its `redirect_uri`, the right `code_verifier`, the DPoP key the code is bound
  to, a `resource` inside its binding) answers `invalid_grant` and revokes
  every refresh token descended from the first redemption, rotations included,
  and every access token issued from the code or in that family (OAuth 2.1
  §4.1.3, RFC 6749 §4.1.2). Each access token's `jti` and `exp` are recorded
  in Redis when it is issued; the replay puts the unexpired ones on the
  revocation denylist, so userinfo, introspection, token exchange and the
  bearer-protected routes refuse them. An access token issued while Redis
  could not record it, or a replay while Redis cannot be written, leaves the
  token valid until it expires; both are logged, and issuance does not wait on
  a Redis failure to succeed. The `token.request_failed` event's reason is
  `code_replay`; its new optional members `refreshFamilyId` and
  `revokedRefreshCount` name the family and how many of its tokens the replay
  revoked, and the event commits in the transaction of that revocation. A
  replay that fails
  any of those checks answers `invalid_grant` as before, with that check as its
  reason, and revokes nothing, so whoever saw a code without the client's
  credentials or verifier cannot end the client's tokens (OAuth 2.1 §7.5.3). A
  redemption that loses the race to a concurrent one is the same replay, and
  revokes the family the winner started. A refusal that burns the code (user
  disabled, agent scope cap) and loses that race keeps its own answer,
  `invalid_grant` or `invalid_scope`. A replay is recognised until the hourly
  purge job deletes the code, at the
  earliest when it expires (`AUTHORIZATION_CODE_TTL_MS`, 5 minutes); after
  that the code is unknown and revokes nothing. `code_replay` is also the
  reason for a code that a logout, a consent revocation or a refused
  redemption (user disabled, agent scope cap) had spent: the server records no
  difference, and such a code started no family, so nothing is revoked for it.
  Migration 0041 adds the link that makes
  this possible, `refresh_tokens.authorization_code_id` (nullable, set on the
  first token of each family, `ON DELETE SET NULL` when the purge job deletes
  the code). Families started before the upgrade, or by a node of the previous
  release during a rolling upgrade, have no link, so a replay of their code is
  refused but revokes nothing. The conformance matrix's RFC 9700 waiver for
  this becomes a covered row, beside new OAuth 2.1 and RFC 6749 rows.
  Migration 0041 locks `authorization_codes` and then `refresh_tokens` before
  it changes them, the order a redemption takes them in, so a redemption in
  flight during the upgrade waits for it instead of deadlocking with it.
- **A replayed refresh token also revokes the access tokens of its family**
  ([#627]). Presenting a refresh token that is no longer live revoked the
  family's refresh tokens (RFC 9700 §4.14.2); every access token issued in the
  family that has not expired is now put on the denylist too, as for a
  replayed code. The `token.request_failed` event (reason `refresh_replay`)
  carries `refreshFamilyId` and `revokedRefreshCount`, and commits with the
  revocation.
- **`POST /oauth/token`: an authorization code presented without
  `redirect_uri` answers `invalid_grant`** ([#627], ADR-017 Decision 10). The
  request schema required the parameter, so a missing one was refused as a
  malformed request (`400 VALIDATION_ERROR` in v0.1, `invalid_request` with
  the RFC 6749 error bodies of [#513]). Every code QAuth issues came through a
  browser redirect and still needs the URI the authorization request named, so
  a missing or empty value is now a mismatch: `400 invalid_grant`, like a
  different value, with the `error_description` `redirect_uri is required for
  this code`, and the code is not spent. A client that follows OAuth 2.1 alone,
  which drops the parameter, is still refused, and the description tells it
  what to send.
- Every authorization code is minted by one helper, `mintAuthorizationCode`
  ([#627], ADR-017 Decision 10), which refuses to write a code without an S256
  PKCE challenge of 43 to 128 unreserved characters (RFC 7636 §4.2) in every
  environment. `/oauth/authorize` validated the challenge that way already. The
  consent screen's form checked only its length, so a hand-built
  `POST /ui/consent` with a challenge outside that character set was given a
  code that could never be redeemed; it now answers a `400` `validation_error`
  problem document ([#513]). A consent screen the server rendered always
  carries a valid challenge, so nothing a browser sends changes. The published
  OpenAPI document gains the same `pattern` on that form's `code_challenge`, an
  approved stable-surface break.

- **BREAKING**: the auth-server refuses to start when `DB_POOL_MAX` is below 2
  ([#452]). A running background job holds one pool connection for its lock,
  so a pool of one would leave requests waiting until the job ends. The error
  names the variable.

  **Action for operators**: set `DB_POOL_MAX` to 2 or more, or leave it unset
  (the default is 20).

- **BREAKING (security)**: the auth-server refuses to start when `NODE_ENV` is
  `production` and `CIMD_ALLOW_PRIVATE_ADDRESSES` or
  `ID_JAG_ALLOW_PRIVATE_ADDRESSES` is `true` ([#435]). Both switches turn the
  SSRF guard off on outbound fetches so tests can use a localhost server. The
  error names the variable. `development` and `test` accept both as before.

  **Action for operators**: unset both switches in production. Docker Compose
  defaults `NODE_ENV` to `production`, so a local stack that needs one sets
  `NODE_ENV=development` in `.env`.

- **BREAKING (security)**: `CIMD_ALLOW_PRIVATE_ADDRESSES` and
  `ID_JAG_ALLOW_PRIVATE_ADDRESSES` are removed ([#481]). Set to any value, in
  any `NODE_ENV`, either one stops the boot with a message that names
  `EGRESS_ALLOWLIST_PATH`. The CIMD document, client `jwks_uri` and ID-JAG
  issuer fetches go through the egress client (ADR-019 Decision 8) instead of
  the auth server's own fetcher. A metadata document or `jwks_uri` never reaches
  a private address. A trusted ID-JAG issuer's discovery URL may, through an
  allowlist entry naming the realm, but the `jwks_uri` its document names may
  not, so an issuer whose keys are on a private network cannot be used yet. The
  fetches now also refuse documentation and other reserved ranges
  (`203.0.113.0/24` and the rest of the egress address table), send
  `User-Agent: qauth-egress`, and run in the egress client's fetch processes: up
  to 8, about 70 MB each while busy, exiting after a minute idle.

  **Action for operators**: remove both variables. An operator-set private
  destination goes into the allowlist file.

- **BREAKING (ID-JAG; only with `ID_JAG_ENABLED`, which is off by default)**:
  a client's ID-JAG targets have a column of their own, `oauth_clients.id_jag_targets`
  (migration 0027, [#434], [ADR-011](./docs/adr/011-enterprise-managed-authorization.md)
  §3). Minting reads it for the `audience` and `resource` a client may name, and
  the `jwt-bearer` grant reads it for the `resource` an assertion may be redeemed
  for. Both used to read `oauth_clients.audience`, which also bounds
  `client_credentials`, so listing a foreign authorization server for ID-JAG let
  the client request QAuth access tokens naming it. `audience` now grants no
  ID-JAG target, and `id_jag_targets` grants no `client_credentials` audience.
  An empty list denies both sides. Only the seed manifest's `clients` entries
  set the column; dynamic registration, `POST /api/clients`, CIMD documents and
  `cimd_clients` entries cannot. The migration copies nothing from `audience`.

  **Action for operators**: for each client that mints or redeems ID-JAGs, add
  `id_jag_targets` to its manifest entry and re-run it with `--rotate`, which
  also issues a new secret, or set the column by hand. See the operator guide
  (`operate/docker`, "Provisioning a client for ID-JAG").

- **BREAKING (only where `ID_JAG_JWKS_CACHE_TTL` is set above 3600)**: the
  ID-JAG issuer key resolver bounds how often it dials an issuer ([#433],
  [ADR-011](./docs/adr/011-enterprise-managed-authorization.md) §4). An
  assertion whose `kid` is not in the cached key set forces a refresh of the
  issuer's discovery document and JWKS at most once per issuer per
  `ID_JAG_JWKS_REFRESH_COOLDOWN` (default 30 seconds); inside the cooldown it is
  refused without a fetch. Before, every such assertion cost the issuer two
  fetches, and the refresh runs before the signature is checked. A failed fetch
  is now remembered for `ID_JAG_JWKS_NEGATIVE_CACHE_TTL` (default 30 seconds),
  during which nothing is fetched from that issuer, and requests that arrive
  together in one process share the fetch already running, so an outage costs
  one attempt per window instead of two fetches, each up to
  `ID_JAG_FETCH_TIMEOUT_MS`, on every token request. Both new settings take 1 to
  300 seconds. The cooldown bounds forced refreshes only: with
  `ID_JAG_JWKS_CACHE_TTL=0` nothing is cached and every assertion still costs
  the issuer two fetches. `ID_JAG_JWKS_CACHE_TTL` now has a ceiling of 3600 seconds, as
  `CIMD_CACHE_MAX_TTL` does for CIMD, and the auth-server refuses to start with
  a larger value; the error names the variable.

  **Action for operators**: set `ID_JAG_JWKS_CACHE_TTL` to 3600 or less, or
  leave it unset (the default is 300). An identity provider that rotates its
  signing key should publish the new key in its JWKS at least one cooldown
  before it signs with it; otherwise an assertion under the new key can be
  refused for up to one cooldown.

- **BREAKING (operators who run commands through the migration-runner
  image)**: the image no longer holds the workspace, pnpm or nx ([#474]), so
  `docker compose run --entrypoint pnpm migration-runner nx run …` no longer
  works. Its entrypoint is `node /app/main.js`, and arguments after the image
  name go to the runner, such as `--check`.

  **Action for operators**: run operator commands such as
  `db:seed-oauth-clients` from a checkout with pnpm installed, against the
  deployment's `DATABASE_URL`; `apps/wire-suite/README.md` shows the seed
  against the compose database.

- The images and CI run on Node.js 26 and pnpm 12.14.0, up from Node.js 24 and
  pnpm 11. Node 26 no longer ships corepack, so each image installs pnpm from
  npm at that exact version while it builds. The migration-runner image no
  longer downloads pnpm each time it runs, which also made it fail whenever
  the npm registry was slow. `engines` now asks for Node.js ≥ 26.10.0 and
  pnpm ≥ 12.14.0.

  **Action for contributors**: install Node.js 26 (`nvm use` reads `.nvmrc`)
  and `npm install --global pnpm@12.14.0`.

- Lint and formatting run on Oxc. Oxlint checks the rules ESLint checked,
  through the same `lint` target, and Oxfmt formats what Prettier formatted,
  with the same options and Tailwind class order. ESLint keeps one rule,
  `@nx/dependency-checks` on package.json files, as the new `dependency-checks`
  target. CI now checks the formatting of every file, Markdown and YAML
  included, in a new `format` job; before, it checked only the files ESLint
  linted. `.prettierrc` and `.prettierignore` are gone: the settings are in
  `.oxlintrc.json` and `.oxfmtrc.json`, and `pnpm format` and the pre-commit
  hook run Oxfmt. The switch reformats 28 files once; `.git-blame-ignore-revs`
  lists that commit.

  **Action for contributors**: run `pnpm install`, then point your editor's
  linter and formatter at Oxlint and Oxfmt. A Prettier extension left on would
  format with Prettier's defaults, since the repository no longer has a
  Prettier config.

- Type-checking runs on TypeScript 7. Every `typecheck` target but the docs
  site's runs `tsgo`, TypeScript 7's native compiler from
  `@typescript/native-preview`, in place of `tsc`, and so do the ui and
  mcp-guard builds, which emit the same JavaScript as before. Nx's plugins,
  `astro check` and the auth server's esbuild build, which type-checks before
  it bundles, keep the `typescript` 6.0 package. `tsconfig.base.json` resolves
  modules with `"bundler"`, because TypeScript 7 removed `"node"`, and no
  longer sets `ignoreDeprecations`.

  **Action for contributors**: run `pnpm install`. Typecheck targets now run
  tsgo, while an editor checks with the TypeScript it is set to. Point it at
  the workspace's TypeScript 6.0 or at TypeScript 7: TypeScript 5 rejects
  `"bundler"` with the libraries' `module: commonjs` (TS5095).

- CI's `affected` legs use a self-hosted Nx remote cache ([#960]), a server
  speaking Nx's HTTP cache spec. A push to main reads and writes it with a
  write token only main can reach (the `protected` environment); every other
  run reads at most, with a token the server refuses to store with, so a pull
  request replays what main built and checked and never stores its own
  results. Nx talks to the server through a local proxy
  (`.github/actions/nx-remote-cache`) that turns an unreachable or failing
  server into cache misses, so losing the cache makes CI slower and never red.
  The docs site's `build` is now cacheable, with the docs records and the
  root-level Markdown files as declared inputs.

  **Action for contributors**: nothing. Local runs do not use the remote cache.

- A newer push to the same pull request or branch now cancels the CI run of
  the push it supersedes. Merging a stack pushes main once per pull request,
  and each push started a full run; together they filled the account's
  concurrent-job limit, so the last run, the one whose result counts, waited
  for runners.

[#359]: https://github.com/qauth-labs/qauth/issues/359
[#410]: https://github.com/qauth-labs/qauth/issues/410
[#432]: https://github.com/qauth-labs/qauth/issues/432
[#433]: https://github.com/qauth-labs/qauth/issues/433
[#434]: https://github.com/qauth-labs/qauth/issues/434
[#435]: https://github.com/qauth-labs/qauth/issues/435
[#448]: https://github.com/qauth-labs/qauth/issues/448
[#449]: https://github.com/qauth-labs/qauth/issues/449
[#451]: https://github.com/qauth-labs/qauth/issues/451
[#452]: https://github.com/qauth-labs/qauth/issues/452
[#456]: https://github.com/qauth-labs/qauth/issues/456
[#457]: https://github.com/qauth-labs/qauth/issues/457
[#458]: https://github.com/qauth-labs/qauth/issues/458
[#459]: https://github.com/qauth-labs/qauth/issues/459
[#460]: https://github.com/qauth-labs/qauth/issues/460
[#461]: https://github.com/qauth-labs/qauth/issues/461
[#462]: https://github.com/qauth-labs/qauth/issues/462
[#464]: https://github.com/qauth-labs/qauth/issues/464
[#467]: https://github.com/qauth-labs/qauth/issues/467
[#468]: https://github.com/qauth-labs/qauth/issues/468
[#469]: https://github.com/qauth-labs/qauth/issues/469
[#470]: https://github.com/qauth-labs/qauth/issues/470
[#473]: https://github.com/qauth-labs/qauth/issues/473
[#474]: https://github.com/qauth-labs/qauth/issues/474
[#475]: https://github.com/qauth-labs/qauth/issues/475
[#476]: https://github.com/qauth-labs/qauth/issues/476
[#477]: https://github.com/qauth-labs/qauth/issues/477
[#478]: https://github.com/qauth-labs/qauth/issues/478
[#479]: https://github.com/qauth-labs/qauth/issues/479
[#480]: https://github.com/qauth-labs/qauth/issues/480
[#481]: https://github.com/qauth-labs/qauth/issues/481
[#482]: https://github.com/qauth-labs/qauth/issues/482
[#484]: https://github.com/qauth-labs/qauth/issues/484
[#485]: https://github.com/qauth-labs/qauth/issues/485
[#486]: https://github.com/qauth-labs/qauth/issues/486
[#487]: https://github.com/qauth-labs/qauth/issues/487
[#488]: https://github.com/qauth-labs/qauth/issues/488
[#489]: https://github.com/qauth-labs/qauth/issues/489
[#490]: https://github.com/qauth-labs/qauth/issues/490
[#491]: https://github.com/qauth-labs/qauth/issues/491
[#493]: https://github.com/qauth-labs/qauth/issues/493
[#494]: https://github.com/qauth-labs/qauth/issues/494
[#495]: https://github.com/qauth-labs/qauth/issues/495
[#496]: https://github.com/qauth-labs/qauth/issues/496
[#497]: https://github.com/qauth-labs/qauth/issues/497
[#498]: https://github.com/qauth-labs/qauth/issues/498
[#499]: https://github.com/qauth-labs/qauth/issues/499
[#500]: https://github.com/qauth-labs/qauth/issues/500
[#501]: https://github.com/qauth-labs/qauth/issues/501
[#507]: https://github.com/qauth-labs/qauth/issues/507
[#508]: https://github.com/qauth-labs/qauth/issues/508
[#509]: https://github.com/qauth-labs/qauth/issues/509
[#510]: https://github.com/qauth-labs/qauth/issues/510
[#511]: https://github.com/qauth-labs/qauth/issues/511
[#512]: https://github.com/qauth-labs/qauth/issues/512
[#513]: https://github.com/qauth-labs/qauth/issues/513
[#514]: https://github.com/qauth-labs/qauth/issues/514
[#515]: https://github.com/qauth-labs/qauth/issues/515
[#516]: https://github.com/qauth-labs/qauth/issues/516
[#517]: https://github.com/qauth-labs/qauth/issues/517
[#518]: https://github.com/qauth-labs/qauth/issues/518
[#520]: https://github.com/qauth-labs/qauth/issues/520
[#521]: https://github.com/qauth-labs/qauth/issues/521
[#523]: https://github.com/qauth-labs/qauth/issues/523
[#522]: https://github.com/qauth-labs/qauth/issues/522
[#524]: https://github.com/qauth-labs/qauth/issues/524
[#525]: https://github.com/qauth-labs/qauth/issues/525
[#526]: https://github.com/qauth-labs/qauth/issues/526
[#527]: https://github.com/qauth-labs/qauth/issues/527
[#528]: https://github.com/qauth-labs/qauth/issues/528
[#529]: https://github.com/qauth-labs/qauth/issues/529
[#530]: https://github.com/qauth-labs/qauth/issues/530
[#531]: https://github.com/qauth-labs/qauth/issues/531
[#532]: https://github.com/qauth-labs/qauth/issues/532
[#534]: https://github.com/qauth-labs/qauth/issues/534
[#535]: https://github.com/qauth-labs/qauth/issues/535
[#536]: https://github.com/qauth-labs/qauth/issues/536
[#537]: https://github.com/qauth-labs/qauth/issues/537
[#538]: https://github.com/qauth-labs/qauth/issues/538
[#539]: https://github.com/qauth-labs/qauth/issues/539
[#540]: https://github.com/qauth-labs/qauth/issues/540
[#541]: https://github.com/qauth-labs/qauth/issues/541
[#542]: https://github.com/qauth-labs/qauth/issues/542
[#543]: https://github.com/qauth-labs/qauth/issues/543
[#544]: https://github.com/qauth-labs/qauth/issues/544
[#545]: https://github.com/qauth-labs/qauth/issues/545
[#546]: https://github.com/qauth-labs/qauth/issues/546
[#548]: https://github.com/qauth-labs/qauth/issues/548
[#549]: https://github.com/qauth-labs/qauth/issues/549
[#550]: https://github.com/qauth-labs/qauth/issues/550
[#551]: https://github.com/qauth-labs/qauth/issues/551
[#552]: https://github.com/qauth-labs/qauth/issues/552
[#553]: https://github.com/qauth-labs/qauth/issues/553
[#555]: https://github.com/qauth-labs/qauth/issues/555
[#556]: https://github.com/qauth-labs/qauth/issues/556
[#557]: https://github.com/qauth-labs/qauth/issues/557
[#560]: https://github.com/qauth-labs/qauth/issues/560
[#561]: https://github.com/qauth-labs/qauth/issues/561
[#563]: https://github.com/qauth-labs/qauth/issues/563
[#564]: https://github.com/qauth-labs/qauth/issues/564
[#565]: https://github.com/qauth-labs/qauth/issues/565
[#567]: https://github.com/qauth-labs/qauth/issues/567
[#568]: https://github.com/qauth-labs/qauth/issues/568
[#571]: https://github.com/qauth-labs/qauth/issues/571
[#572]: https://github.com/qauth-labs/qauth/issues/572
[#573]: https://github.com/qauth-labs/qauth/issues/573
[#575]: https://github.com/qauth-labs/qauth/issues/575
[#577]: https://github.com/qauth-labs/qauth/issues/577
[#578]: https://github.com/qauth-labs/qauth/issues/578
[#579]: https://github.com/qauth-labs/qauth/issues/579
[#589]: https://github.com/qauth-labs/qauth/issues/589
[#590]: https://github.com/qauth-labs/qauth/issues/590
[#591]: https://github.com/qauth-labs/qauth/issues/591
[#592]: https://github.com/qauth-labs/qauth/issues/592
[#593]: https://github.com/qauth-labs/qauth/issues/593
[#595]: https://github.com/qauth-labs/qauth/issues/595
[#596]: https://github.com/qauth-labs/qauth/issues/596
[#597]: https://github.com/qauth-labs/qauth/issues/597
[#598]: https://github.com/qauth-labs/qauth/issues/598
[#599]: https://github.com/qauth-labs/qauth/issues/599
[#600]: https://github.com/qauth-labs/qauth/issues/600
[#601]: https://github.com/qauth-labs/qauth/issues/601
[#602]: https://github.com/qauth-labs/qauth/issues/602
[#603]: https://github.com/qauth-labs/qauth/issues/603
[#604]: https://github.com/qauth-labs/qauth/issues/604
[#605]: https://github.com/qauth-labs/qauth/issues/605
[#606]: https://github.com/qauth-labs/qauth/issues/606
[#607]: https://github.com/qauth-labs/qauth/issues/607
[#614]: https://github.com/qauth-labs/qauth/issues/614
[#615]: https://github.com/qauth-labs/qauth/issues/615
[#616]: https://github.com/qauth-labs/qauth/issues/616
[#617]: https://github.com/qauth-labs/qauth/issues/617
[#618]: https://github.com/qauth-labs/qauth/issues/618
[#619]: https://github.com/qauth-labs/qauth/issues/619
[#620]: https://github.com/qauth-labs/qauth/issues/620
[#621]: https://github.com/qauth-labs/qauth/issues/621
[#622]: https://github.com/qauth-labs/qauth/issues/622
[#623]: https://github.com/qauth-labs/qauth/issues/623
[#624]: https://github.com/qauth-labs/qauth/issues/624
[#625]: https://github.com/qauth-labs/qauth/issues/625
[#626]: https://github.com/qauth-labs/qauth/issues/626
[#627]: https://github.com/qauth-labs/qauth/issues/627
[#628]: https://github.com/qauth-labs/qauth/issues/628
[#629]: https://github.com/qauth-labs/qauth/issues/629
[#630]: https://github.com/qauth-labs/qauth/issues/630
[#631]: https://github.com/qauth-labs/qauth/issues/631
[#632]: https://github.com/qauth-labs/qauth/issues/632
[#633]: https://github.com/qauth-labs/qauth/issues/633
[#634]: https://github.com/qauth-labs/qauth/issues/634
[#635]: https://github.com/qauth-labs/qauth/issues/635
[#636]: https://github.com/qauth-labs/qauth/issues/636
[#637]: https://github.com/qauth-labs/qauth/issues/637
[#639]: https://github.com/qauth-labs/qauth/issues/639
[#640]: https://github.com/qauth-labs/qauth/issues/640
[#641]: https://github.com/qauth-labs/qauth/issues/641
[#642]: https://github.com/qauth-labs/qauth/issues/642
[#643]: https://github.com/qauth-labs/qauth/issues/643
[#645]: https://github.com/qauth-labs/qauth/issues/645
[#646]: https://github.com/qauth-labs/qauth/issues/646
[#647]: https://github.com/qauth-labs/qauth/issues/647
[#648]: https://github.com/qauth-labs/qauth/issues/648
[#649]: https://github.com/qauth-labs/qauth/issues/649
[#650]: https://github.com/qauth-labs/qauth/issues/650
[#651]: https://github.com/qauth-labs/qauth/issues/651
[#652]: https://github.com/qauth-labs/qauth/issues/652
[#653]: https://github.com/qauth-labs/qauth/issues/653
[#654]: https://github.com/qauth-labs/qauth/issues/654
[#655]: https://github.com/qauth-labs/qauth/issues/655
[#656]: https://github.com/qauth-labs/qauth/issues/656
[#657]: https://github.com/qauth-labs/qauth/issues/657
[#658]: https://github.com/qauth-labs/qauth/issues/658
[#659]: https://github.com/qauth-labs/qauth/issues/659
[#660]: https://github.com/qauth-labs/qauth/issues/660
[#661]: https://github.com/qauth-labs/qauth/issues/661
[#662]: https://github.com/qauth-labs/qauth/issues/662
[#663]: https://github.com/qauth-labs/qauth/issues/663
[#664]: https://github.com/qauth-labs/qauth/issues/664
[#665]: https://github.com/qauth-labs/qauth/issues/665
[#666]: https://github.com/qauth-labs/qauth/issues/666
[#667]: https://github.com/qauth-labs/qauth/issues/667
[#668]: https://github.com/qauth-labs/qauth/issues/668
[#669]: https://github.com/qauth-labs/qauth/issues/669
[#670]: https://github.com/qauth-labs/qauth/issues/670
[#671]: https://github.com/qauth-labs/qauth/issues/671
[#682]: https://github.com/qauth-labs/qauth/issues/682
[#683]: https://github.com/qauth-labs/qauth/issues/683
[#699]: https://github.com/qauth-labs/qauth/issues/699
[#698]: https://github.com/qauth-labs/qauth/issues/698
[#697]: https://github.com/qauth-labs/qauth/issues/697
[#672]: https://github.com/qauth-labs/qauth/issues/672
[#675]: https://github.com/qauth-labs/qauth/issues/675
[#676]: https://github.com/qauth-labs/qauth/issues/676
[#1866]: https://github.com/qauth-labs/qauth/issues/1866
[#677]: https://github.com/qauth-labs/qauth/issues/677
[#678]: https://github.com/qauth-labs/qauth/issues/678
[#684]: https://github.com/qauth-labs/qauth/issues/684
[#685]: https://github.com/qauth-labs/qauth/issues/685
[#686]: https://github.com/qauth-labs/qauth/issues/686
[#687]: https://github.com/qauth-labs/qauth/issues/687
[#688]: https://github.com/qauth-labs/qauth/issues/688
[#689]: https://github.com/qauth-labs/qauth/issues/689
[#681]: https://github.com/qauth-labs/qauth/issues/681
[#689]: https://github.com/qauth-labs/qauth/issues/689
[#694]: https://github.com/qauth-labs/qauth/issues/694
[#695]: https://github.com/qauth-labs/qauth/issues/695
[#696]: https://github.com/qauth-labs/qauth/issues/696
[#1504]: https://github.com/qauth-labs/qauth/issues/1504
[#1506]: https://github.com/qauth-labs/qauth/issues/1506
[#1505]: https://github.com/qauth-labs/qauth/issues/1505
[#1509]: https://github.com/qauth-labs/qauth/issues/1509
[#1871]: https://github.com/qauth-labs/qauth/issues/1871
[#1507]: https://github.com/qauth-labs/qauth/issues/1507
[#1510]: https://github.com/qauth-labs/qauth/issues/1510
[#1511]: https://github.com/qauth-labs/qauth/issues/1511
[#1860]: https://github.com/qauth-labs/qauth/issues/1860
[#1512]: https://github.com/qauth-labs/qauth/issues/1512
[#1513]: https://github.com/qauth-labs/qauth/issues/1513
[#1865]: https://github.com/qauth-labs/qauth/issues/1865
[#1858]: https://github.com/qauth-labs/qauth/issues/1858
[#1846]: https://github.com/qauth-labs/qauth/issues/1846
[#1842]: https://github.com/qauth-labs/qauth/issues/1842
[#1890]: https://github.com/qauth-labs/qauth/issues/1890
[#1851]: https://github.com/qauth-labs/qauth/issues/1851
[#1868]: https://github.com/qauth-labs/qauth/issues/1868
[#1845]: https://github.com/qauth-labs/qauth/issues/1845
[#1847]: https://github.com/qauth-labs/qauth/issues/1847
[#1854]: https://github.com/qauth-labs/qauth/issues/1854
[#1673]: https://github.com/qauth-labs/qauth/issues/1673
[#1543]: https://github.com/qauth-labs/qauth/issues/1543
[#1838]: https://github.com/qauth-labs/qauth/issues/1838
[#1853]: https://github.com/qauth-labs/qauth/issues/1853
[#1863]: https://github.com/qauth-labs/qauth/issues/1863
[#1547]: https://github.com/qauth-labs/qauth/issues/1547
[#1856]: https://github.com/qauth-labs/qauth/issues/1856
[#1869]: https://github.com/qauth-labs/qauth/issues/1869
[#1844]: https://github.com/qauth-labs/qauth/issues/1844
[#1549]: https://github.com/qauth-labs/qauth/issues/1549
[#1550]: https://github.com/qauth-labs/qauth/issues/1550
[#1872]: https://github.com/qauth-labs/qauth/issues/1872
[#1849]: https://github.com/qauth-labs/qauth/issues/1849
[#1859]: https://github.com/qauth-labs/qauth/issues/1859
[#1931]: https://github.com/qauth-labs/qauth/issues/1931
[#1555]: https://github.com/qauth-labs/qauth/issues/1555
[#1557]: https://github.com/qauth-labs/qauth/issues/1557
[#1855]: https://github.com/qauth-labs/qauth/issues/1855
[#1559]: https://github.com/qauth-labs/qauth/issues/1559
[#1835]: https://github.com/qauth-labs/qauth/issues/1835
[#1857]: https://github.com/qauth-labs/qauth/issues/1857
[#1657]: https://github.com/qauth-labs/qauth/issues/1657
[#1668]: https://github.com/qauth-labs/qauth/issues/1668
[#1560]: https://github.com/qauth-labs/qauth/issues/1560
[#1870]: https://github.com/qauth-labs/qauth/issues/1870
[#1654]: https://github.com/qauth-labs/qauth/issues/1654
[#1658]: https://github.com/qauth-labs/qauth/issues/1658
[#1659]: https://github.com/qauth-labs/qauth/issues/1659
[#1660]: https://github.com/qauth-labs/qauth/issues/1660
[#753]: https://github.com/qauth-labs/qauth/issues/753
[#1664]: https://github.com/qauth-labs/qauth/issues/1664
[#1672]: https://github.com/qauth-labs/qauth/issues/1672
[#1678]: https://github.com/qauth-labs/qauth/issues/1678
[#1679]: https://github.com/qauth-labs/qauth/issues/1679
[#1686]: https://github.com/qauth-labs/qauth/issues/1686
[#1687]: https://github.com/qauth-labs/qauth/issues/1687
[#1688]: https://github.com/qauth-labs/qauth/issues/1688
[#1690]: https://github.com/qauth-labs/qauth/issues/1690
[#1691]: https://github.com/qauth-labs/qauth/issues/1691
[#1694]: https://github.com/qauth-labs/qauth/issues/1694
[#1695]: https://github.com/qauth-labs/qauth/issues/1695
[#1696]: https://github.com/qauth-labs/qauth/issues/1696
[#1700]: https://github.com/qauth-labs/qauth/issues/1700
[#1887]: https://github.com/qauth-labs/qauth/issues/1887
[#1701]: https://github.com/qauth-labs/qauth/issues/1701
[#1702]: https://github.com/qauth-labs/qauth/issues/1702
[#1710]: https://github.com/qauth-labs/qauth/issues/1710
[#1711]: https://github.com/qauth-labs/qauth/issues/1711
[#1712]: https://github.com/qauth-labs/qauth/issues/1712
[#1703]: https://github.com/qauth-labs/qauth/issues/1703
[#1704]: https://github.com/qauth-labs/qauth/issues/1704
[#1705]: https://github.com/qauth-labs/qauth/issues/1705
[#1708]: https://github.com/qauth-labs/qauth/issues/1708
[#1713]: https://github.com/qauth-labs/qauth/issues/1713
[#1736]: https://github.com/qauth-labs/qauth/issues/1736
[#1727]: https://github.com/qauth-labs/qauth/issues/1727
[#1726]: https://github.com/qauth-labs/qauth/issues/1726
[#1714]: https://github.com/qauth-labs/qauth/issues/1714
[#1715]: https://github.com/qauth-labs/qauth/issues/1715
[#1725]: https://github.com/qauth-labs/qauth/issues/1725
[#1724]: https://github.com/qauth-labs/qauth/issues/1724
[#1729]: https://github.com/qauth-labs/qauth/issues/1729
[#1730]: https://github.com/qauth-labs/qauth/issues/1730
[#1811]: https://github.com/qauth-labs/qauth/issues/1811
[#1837]: https://github.com/qauth-labs/qauth/issues/1837
[#1848]: https://github.com/qauth-labs/qauth/issues/1848
[#1843]: https://github.com/qauth-labs/qauth/issues/1843
[#1850]: https://github.com/qauth-labs/qauth/issues/1850
[#1864]: https://github.com/qauth-labs/qauth/issues/1864
[#700]: https://github.com/qauth-labs/qauth/issues/700
[#701]: https://github.com/qauth-labs/qauth/issues/701
[#702]: https://github.com/qauth-labs/qauth/issues/702
[#1833]: https://github.com/qauth-labs/qauth/issues/1833
[#703]: https://github.com/qauth-labs/qauth/issues/703
[#704]: https://github.com/qauth-labs/qauth/issues/704
[#705]: https://github.com/qauth-labs/qauth/issues/705
[#706]: https://github.com/qauth-labs/qauth/issues/706
[#707]: https://github.com/qauth-labs/qauth/issues/707
[#708]: https://github.com/qauth-labs/qauth/issues/708
[#709]: https://github.com/qauth-labs/qauth/issues/709
[#710]: https://github.com/qauth-labs/qauth/issues/710
[#711]: https://github.com/qauth-labs/qauth/issues/711
[#713]: https://github.com/qauth-labs/qauth/issues/713
[#714]: https://github.com/qauth-labs/qauth/issues/714
[#715]: https://github.com/qauth-labs/qauth/issues/715
[#716]: https://github.com/qauth-labs/qauth/issues/716
[#717]: https://github.com/qauth-labs/qauth/issues/717
[#723]: https://github.com/qauth-labs/qauth/issues/723
[#740]: https://github.com/qauth-labs/qauth/issues/740
[#741]: https://github.com/qauth-labs/qauth/issues/741
[#750]: https://github.com/qauth-labs/qauth/issues/750
[#797]: https://github.com/qauth-labs/qauth/issues/797
[#799]: https://github.com/qauth-labs/qauth/issues/799
[#801]: https://github.com/qauth-labs/qauth/issues/801
[#802]: https://github.com/qauth-labs/qauth/issues/802
[#827]: https://github.com/qauth-labs/qauth/issues/827
[#844]: https://github.com/qauth-labs/qauth/issues/844
[#845]: https://github.com/qauth-labs/qauth/issues/845
[#846]: https://github.com/qauth-labs/qauth/issues/846
[#857]: https://github.com/qauth-labs/qauth/issues/857
[#875]: https://github.com/qauth-labs/qauth/issues/875
[#891]: https://github.com/qauth-labs/qauth/issues/891
[#893]: https://github.com/qauth-labs/qauth/issues/893
[#896]: https://github.com/qauth-labs/qauth/issues/896
[#901]: https://github.com/qauth-labs/qauth/issues/901
[#902]: https://github.com/qauth-labs/qauth/issues/902
[#903]: https://github.com/qauth-labs/qauth/issues/903
[#908]: https://github.com/qauth-labs/qauth/issues/908
[#913]: https://github.com/qauth-labs/qauth/issues/913
[#914]: https://github.com/qauth-labs/qauth/issues/914
[#915]: https://github.com/qauth-labs/qauth/issues/915
[#929]: https://github.com/qauth-labs/qauth/issues/929
[#916]: https://github.com/qauth-labs/qauth/issues/916
[#917]: https://github.com/qauth-labs/qauth/issues/917
[#472]: https://github.com/qauth-labs/qauth/issues/472
[#933]: https://github.com/qauth-labs/qauth/issues/933
[#934]: https://github.com/qauth-labs/qauth/issues/934
[#949]: https://github.com/qauth-labs/qauth/issues/949
[#950]: https://github.com/qauth-labs/qauth/issues/950
[#951]: https://github.com/qauth-labs/qauth/issues/951
[#956]: https://github.com/qauth-labs/qauth/issues/956
[#958]: https://github.com/qauth-labs/qauth/issues/958
[#959]: https://github.com/qauth-labs/qauth/issues/959
[#960]: https://github.com/qauth-labs/qauth/issues/960
[#963]: https://github.com/qauth-labs/qauth/issues/963
[#964]: https://github.com/qauth-labs/qauth/issues/964
[#966]: https://github.com/qauth-labs/qauth/issues/966
[#968]: https://github.com/qauth-labs/qauth/issues/968
[#969]: https://github.com/qauth-labs/qauth/issues/969
[#982]: https://github.com/qauth-labs/qauth/issues/982
[#984]: https://github.com/qauth-labs/qauth/issues/984
[#1840]: https://github.com/qauth-labs/qauth/issues/1840
[#1852]: https://github.com/qauth-labs/qauth/issues/1852
[#1009]: https://github.com/qauth-labs/qauth/issues/1009
[#1012]: https://github.com/qauth-labs/qauth/issues/1012
[#1021]: https://github.com/qauth-labs/qauth/issues/1021
[#1031]: https://github.com/qauth-labs/qauth/issues/1031
[#1834]: https://github.com/qauth-labs/qauth/issues/1834
[#1044]: https://github.com/qauth-labs/qauth/issues/1044
[#1051]: https://github.com/qauth-labs/qauth/issues/1051
[#1052]: https://github.com/qauth-labs/qauth/issues/1052
[#1064]: https://github.com/qauth-labs/qauth/issues/1064
[#1073]: https://github.com/qauth-labs/qauth/issues/1073
[#1074]: https://github.com/qauth-labs/qauth/issues/1074
[#1075]: https://github.com/qauth-labs/qauth/issues/1075
[#1076]: https://github.com/qauth-labs/qauth/issues/1076
[#1078]: https://github.com/qauth-labs/qauth/issues/1078
[#1079]: https://github.com/qauth-labs/qauth/issues/1079
[#1861]: https://github.com/qauth-labs/qauth/issues/1861
[#1080]: https://github.com/qauth-labs/qauth/issues/1080
[#1081]: https://github.com/qauth-labs/qauth/issues/1081
[#1867]: https://github.com/qauth-labs/qauth/issues/1867
[#1082]: https://github.com/qauth-labs/qauth/issues/1082
[#1083]: https://github.com/qauth-labs/qauth/issues/1083
[#1087]: https://github.com/qauth-labs/qauth/issues/1087
[#1088]: https://github.com/qauth-labs/qauth/issues/1088
[#1090]: https://github.com/qauth-labs/qauth/issues/1090
[#1093]: https://github.com/qauth-labs/qauth/issues/1093
[#1094]: https://github.com/qauth-labs/qauth/issues/1094
[#1106]: https://github.com/qauth-labs/qauth/issues/1106
[#1107]: https://github.com/qauth-labs/qauth/issues/1107
[#1108]: https://github.com/qauth-labs/qauth/issues/1108
[#1109]: https://github.com/qauth-labs/qauth/issues/1109
[#1110]: https://github.com/qauth-labs/qauth/issues/1110
[#1111]: https://github.com/qauth-labs/qauth/issues/1111
[#1112]: https://github.com/qauth-labs/qauth/issues/1112
[#1118]: https://github.com/qauth-labs/qauth/issues/1118
[#1122]: https://github.com/qauth-labs/qauth/issues/1122
[#1137]: https://github.com/qauth-labs/qauth/issues/1137
[#1138]: https://github.com/qauth-labs/qauth/issues/1138
[#1143]: https://github.com/qauth-labs/qauth/issues/1143
[#1144]: https://github.com/qauth-labs/qauth/issues/1144
[#1147]: https://github.com/qauth-labs/qauth/issues/1147
[#1148]: https://github.com/qauth-labs/qauth/issues/1148
[#1176]: https://github.com/qauth-labs/qauth/issues/1176
[#1177]: https://github.com/qauth-labs/qauth/issues/1177
[#1178]: https://github.com/qauth-labs/qauth/issues/1178
[#1184]: https://github.com/qauth-labs/qauth/issues/1184
[#1187]: https://github.com/qauth-labs/qauth/issues/1187
[#1188]: https://github.com/qauth-labs/qauth/issues/1188
[#1189]: https://github.com/qauth-labs/qauth/issues/1189
[#1191]: https://github.com/qauth-labs/qauth/issues/1191
[#1192]: https://github.com/qauth-labs/qauth/issues/1192
[#1193]: https://github.com/qauth-labs/qauth/issues/1193
[#1194]: https://github.com/qauth-labs/qauth/issues/1194
[#1195]: https://github.com/qauth-labs/qauth/issues/1195
[#1196]: https://github.com/qauth-labs/qauth/issues/1196
[#1197]: https://github.com/qauth-labs/qauth/issues/1197
[#1198]: https://github.com/qauth-labs/qauth/issues/1198
[#1199]: https://github.com/qauth-labs/qauth/issues/1199
[#1200]: https://github.com/qauth-labs/qauth/issues/1200
[#1201]: https://github.com/qauth-labs/qauth/issues/1201
[#1202]: https://github.com/qauth-labs/qauth/issues/1202
[#1203]: https://github.com/qauth-labs/qauth/issues/1203
[#1210]: https://github.com/qauth-labs/qauth/issues/1210
[#1224]: https://github.com/qauth-labs/qauth/issues/1224
[#1225]: https://github.com/qauth-labs/qauth/pull/1225
[#1226]: https://github.com/qauth-labs/qauth/pull/1226
[#1232]: https://github.com/qauth-labs/qauth/issues/1232
[#1233]: https://github.com/qauth-labs/qauth/issues/1233
[#1234]: https://github.com/qauth-labs/qauth/issues/1234
[#1235]: https://github.com/qauth-labs/qauth/issues/1235
[#1241]: https://github.com/qauth-labs/qauth/issues/1241
[#1245]: https://github.com/qauth-labs/qauth/issues/1245
[#1247]: https://github.com/qauth-labs/qauth/issues/1247
[#1248]: https://github.com/qauth-labs/qauth/issues/1248
[#1249]: https://github.com/qauth-labs/qauth/issues/1249
[#1251]: https://github.com/qauth-labs/qauth/issues/1251
[#1321]: https://github.com/qauth-labs/qauth/issues/1321
[#1322]: https://github.com/qauth-labs/qauth/issues/1322
[#1324]: https://github.com/qauth-labs/qauth/issues/1324
[#1323]: https://github.com/qauth-labs/qauth/issues/1323
[#1388]: https://github.com/qauth-labs/qauth/issues/1388
[#1365]: https://github.com/qauth-labs/qauth/issues/1365
[#1337]: https://github.com/qauth-labs/qauth/issues/1337
[#1339]: https://github.com/qauth-labs/qauth/issues/1339
[#1340]: https://github.com/qauth-labs/qauth/issues/1340
[#1341]: https://github.com/qauth-labs/qauth/issues/1341
[#1342]: https://github.com/qauth-labs/qauth/issues/1342
[#1343]: https://github.com/qauth-labs/qauth/issues/1343
[#1345]: https://github.com/qauth-labs/qauth/issues/1345
[#1338]: https://github.com/qauth-labs/qauth/issues/1338
[#1374]: https://github.com/qauth-labs/qauth/issues/1374
[#1402]: https://github.com/qauth-labs/qauth/issues/1402
[#1836]: https://github.com/qauth-labs/qauth/issues/1836
[#1369]: https://github.com/qauth-labs/qauth/issues/1369

### Deprecated

- **`OID4VP_RESPONSE_KEY_SECRET`** ([#546]). It is read only to open the
  response keys a release before this one stored with it, and a set value warns
  at boot. Remove it once every node runs this release and 15 minutes have
  passed; a later release removes it.
- **`/api/clients`, `/api/consents` and the cookie-authenticated `/consents`**
  ([#524]). Each operation is `deprecated: true` in the OpenAPI document, and
  every answer, errors included, carries the RFC 9745 `Deprecation` header and
  a `Link` to the API conventions page, whose Deprecations table names each
  replacement under `/developer/v1-rc.0` or `/account/v1-rc.0`. They keep their
  shapes until the release-candidate cleanup removes them.

### Removed

- **The Bearer path of `/oauth/authorize`** ([#524]). The developer portal's
  access token no longer stands in for a sign-in there: an `Authorization`
  header signs no one in, a request without a browser session goes to the
  login page, and `prompt=none` answers `login_required`. Nothing QAuth ships
  used it. A web-only process no longer loads the JWT plugin.
- **The system client's id as a portal token's audience** ([#524]). Its
  acceptance had no end date at `/auth/logout`, where an expired token still
  passed. One grace stays for this release only: `/auth/logout` still takes a
  live portal token that carries it, so a developer who signs out while the
  upgrade rolls still has their refresh tokens, sessions and codes ended. An
  expired one is refused, and the next release removes the grace.

### Fixed

- **A browser-based client's refresh family no longer slides** ([#928],
  ADR-019 Decision 3). RFC 10017 (OAuth 2.0 for Browser-Based Applications)
  §6.3.2.3, which OAuth 2.1 (draft-ietf-oauth-v2-1-17 §9.3.2) imports, says a
  rotated refresh token of a browser-based application must not outlive the
  family's first token. Every rotation gave the new token the realm's refresh
  lifetime (`tokens.refreshTokenLifespanSeconds`, seeded from
  `REFRESH_TOKEN_LIFESPAN`, a week by default) from the refresh, so unless the
  realm set `sso_max_lifespan` a client that kept refreshing kept its family
  alive for ever, and so did whoever stole a token and kept using it. A public
  client with a redirect URI that is not a native app's, in practice an
  `https` one, now gets a rotated token that expires no later than the one it
  replaces: its family ends when its first token expires, and a refresh then
  answers `invalid_grant` (the `token.request_failed` event's reason is
  `refresh_token_expired`). A shorter `sso_max_lifespan` or browser session
  still ends it sooner. Confidential clients and native apps, whose every
  redirect URI is an `http` loopback or private-use scheme one, keep the
  sliding expiry. A native app that calls back on a claimed `https` URI is
  treated as browser-based. The client is classified from its registration at
  each refresh. A browser-based client's family that is live at the upgrade
  ends when its current token expires, within a refresh lifetime of the
  upgrade. No migration.

- **An ID-JAG bound to a DPoP key needs a proof under that key** ([#927],
  ADR-011 gate 16; only with `ID_JAG_ENABLED`, which is off by default). An
  identity provider may bind the ID-JAG it mints to the client's DPoP key with
  `cnf.jkt`, and `draft-ietf-oauth-identity-assertion-authz-grant-04`
  §9.8.1.2 then requires a DPoP proof under that key at the token endpoint.
  The `jwt-bearer` grant never read `cnf`, so a bound assertion was redeemed
  without one. It is now refused with `invalid_grant` without a proof (the
  description says a proof is required, and the assertion is not spent), with a
  proof under another key, or while `DPOP_ENABLED` is off; a `cnf` naming any
  confirmation method but `jkt` is refused too. With the matching proof the
  access token is bound to that key (`cnf.jkt`, `token_type: DPoP`). An
  assertion without `cnf` is handled as before. The grant type stays
  `jwt-bearer`; `-06`'s `jwt-dpop` waits for the EMA extension to name a later
  revision.

- **No CORS at the authorization endpoint** ([#930]). `@fastify/cors` answered
  for every route, so with `CORS_ORIGIN` set, or in any environment but
  production, `/oauth/authorize` answered CORS preflights and sent
  `Access-Control-Allow-Origin` like the token endpoint. OAuth 2.1
  (draft-ietf-oauth-v2-1-17 §3.1) says CORS MUST NOT be supported there: the
  client sends the user agent to it and never calls it. The authorization
  endpoint and the other `browser` routes (the `/ui/*` sign-in, consent and
  wallet pages, `/consents`, `/auth/link/wallet` and the verification page
  `GET /auth/verify`) now send no `Access-Control-*` header in any
  environment, and a preflight for one of them gets the `404` of a path no
  route serves. No cross-origin caller needs them: a page is navigated to, and
  a call the session cookie authorizes could not be made cross-origin before
  either, since the CORS answers never allowed credentials. Every other route
  keeps CORS as before, and a browser-based client's origin still goes in
  `CORS_ORIGIN`, for its calls to the token endpoint.

- **A client key set that carries an RSA private key is refused** ([#935]).
  The key sets a client publishes, in its Client ID Metadata Document's `jwks`
  or at its `jwks_uri`, were refused only for a `d` or `k` member. An RSA key
  carrying its primes or CRT values (`p`, `q`, `dp`, `dq`, `qi`, `oth`)
  without `d`, or an ML-DSA key's `priv`, had those members dropped and was
  trusted, although the client had published its private key. Such a set is
  now refused, and so is a key of a known type without the public members it
  needs (EC `crv`, `x` and `y`; OKP `crv` and `x`; RSA `n` and `e`). This is
  the seed manifest's rule, now `publicJwkProblem` in
  `@qauth-labs/shared-validation`, which both use. The token endpoint still
  answers a bare `invalid_client`; the operator's log names the key, its
  private members and that the client must rotate it. Keys fetched before the
  upgrade are trusted until their cache entry expires.

- **Signing out everywhere ends every session, whatever Redis has lost**
  ([#912], found in the review of [#550]). `/auth/logout` found the user's
  browser sessions through a per-user index in Redis, so a session the index
  no longer named (an eviction, a restart without persistence, a failover)
  survived the sign-out. It now ends them in Postgres, in one transaction,
  through the session service's `revokeAllForUser`, then drops their side
  records; the authorization codes and refresh tokens are swept after it as
  before. A Redis failure while the side records are dropped is logged and
  no longer stops the sweep. Nothing needs the index any more, so sign-in no
  longer writes it: an index an earlier version left in Redis is never read
  and expires on its own.

- **A refresh token needs a stored consent for its resources too** ([#633]).
  `/oauth/token` minted a refresh token for an authorization code whenever the
  active consent covered the code's scopes, whatever RFC 8707 resources the
  code was bound to. So a user who remembered `read:x` at one resource server,
  and later approved `read:x` at another without **Remember this decision** or
  under a first-party client's administrative consent, gave the client a
  refresh family at the second: standing access that no stored consent
  records. A refresh token is now minted only when the stored consent covers
  the code's scopes at every resource the family is bound to (the ones a
  narrowing `resource` on the token request names, if it has one), the rule
  the consent skip already applies; otherwise the client gets the access token,
  and the ID token when `openid` was granted, without one. A code bound to no
  resource is unaffected.

- **A client that signs users in can be kept from minting tokens with no user
  for its users' scopes** ([#891]). `client_credentials` granted any scope in
  a client's `scopes`, so a relying party given the grant to manage its SSF
  stream could also get a token whose `sub` is its own `client_id` for a scope
  its users grant it (`notes:read`, say), which a resource server that did not
  check `sub` acted on app-wide. Migration 0051 adds
  `oauth_clients.client_credentials_scopes`, the scopes that grant may issue,
  out of `scopes`; the seed manifest's `client_credentials_scopes` is the only
  way to set it, and no owner route can change it. With a list, the token
  endpoint refuses any other scope on `client_credentials` with `invalid_scope`
  (event reason `scope_not_allowed_for_grant`); without one the grant is as
  before. The manifest refuses a listed scope `scopes` does not hold, an empty
  list, and the list on a client without the grant, and `--rotate` refuses an
  entry without the list for a client whose row has one, so a rotation cannot
  lift it unnoticed. The admin API's reserved `clients.update` cases count
  lifting or widening the list as `token-content`. The **SSF transmitter**
  page's receiver example now lists `["ssf:stream"]` there, and its warning
  covers only a client without the list.

  **Action for operators**: give every client that signs users in and holds
  `client_credentials` a `client_credentials_scopes`, an SSF receiver's
  `["ssf:stream"]`, in its manifest entry, and keep an SSF receiver's
  `audience` to the realm's issuer alone: the list narrows the token's scopes,
  not its `aud`. The seeder writes an existing client only with `--rotate`;
  without rotating, also set the column with an `UPDATE` (see the SSF
  transmitter page and the upgrade guide). The list takes effect on a node
  once that node runs this release; until every node does, a node of the
  previous release, which ignores the column, still issues every scope of
  `scopes`. Setting it during the roll does no harm, since such a node's
  writes leave the column as it is. Rolling back to an earlier release without
  restoring the backup lifts every list, because older code ignores the
  column; the column and its values are kept, and the lists apply again after
  upgrading.

- **A fetch process can no longer exhaust the server's memory** ([#857]). The
  egress client's fetch processes answer over a plain socket of size-capped
  frames instead of Node's IPC channel, which deserialized a message whole
  before any check ran. Each frame's cap depends on the process's state, a
  frame over its cap is refused before its payload is read, and every header,
  `location` and failure message is bounded before it is decoded. A process
  that sends what it may not is killed and its call fails.
- **A token signed by a retired key keeps verifying until the key's retention
  ends** ([#492], ADR-019 Decision 9, ADR-001). The server picks a token's key
  by its `kid` and `alg` together (`selectJwksKey`) among the realm's
  verification set: its active keys and its retired keys still inside their
  retention. A `kid` that names a key of another algorithm, a `next` key or a
  `compromised` key finds none, and the token is refused. A hybrid token's
  ML-DSA-65 key is found the same way, by its signed `pqc_kid`, among the active
  and retired keys. A token without a `kid`, from before the upgrade, keeps
  verifying against the imported key after that key retires. Every check of the
  server uses the set: `requireJwt`, userinfo, introspection, revocation,
  `/auth/logout` and the token-exchange subject and actor tokens. So a rotation
  through the key store (scheduled #542, manual #544) will not make anyone sign
  in again; replacing a key through its variable still unpublishes the old key
  at once. ADR-001's and ADR-019's notes on the three retired-key gaps now say
  they are closed. The OAuth 2.1 flow page states the JWKS cache rule for
  relying parties: cache it for at most 5 minutes, fetch it again for an unknown
  `kid` at most once a minute, and drop the keys it no longer lists.

- **Enabling an account again no longer brings back what it held before it
  was disabled** ([#748], the case [GHSA-vw34-9q55-2vg3](https://github.com/qauth-labs/qauth/security/advisories/GHSA-vw34-9q55-2vg3)
  left open). Since 0.1.0 a disabled account's sessions and tokens are refused
  where they are used, but a browser session or a refresh token nobody used
  while the account was disabled worked again once it was enabled, so whoever
  held it came back without signing in. Migration 0044 adds
  `users.not_valid_before`: triggers set it from the database's clock whenever
  `enabled` turns false, by any `UPDATE`, to the commit of that transaction,
  and nothing can clear it or move it back. An account already disabled when
  the migration runs gets the time of the migration. Every browser session,
  refresh token, authorization code, access token and ID-JAG assertion of the
  user issued before it is refused, a refresh token by the start of its family,
  a code by the sign-in behind it, and an ID-JAG assertion as issued
  `ID_JAG_CLOCK_SKEW_LEEWAY` before its `iat`, the clock skew its validation
  allows the identity provider. A sign-in and a code exchange take the issue
  time of the session or the refresh family they start before they read the
  account, so one that read it before the disabling commit counts as issued
  before it. Where such a credential is used, the hosted pages send the
  browser to sign-in, the token endpoint answers `invalid_grant`,
  introspection reports the token inactive, and userinfo, token exchange, the
  developer API, the API families, the admin API and the `/oauth/authorize`
  Bearer path refuse it as they refuse a disabled account's. Such a token cannot sign the owner out
  either. The refusal `reason` in events is `issued_before_disablement`. The
  new operator tool `db:disable-user` disables an account or, with `--enable`,
  enables it again, and writes the new admin events `user.disabled` and
  `user.enabled` in the same transaction; SSF streams receive them as RISC 1.0
  `account-disabled` and `account-enabled` ([#540]). A refresh token issued
  before the disablement no longer relates the user to an SSF receiver
  either. The operator guide's new **Accounts** page (`operate/accounts`)
  describes both, what to undo after a takeover before enabling the account,
  and the bounds of the margin; the upgrade guide says why to enable an
  account disabled for a takeover only once every node runs this release.

  **Action for operators**: an account disabled and enabled again before the
  upgrade gets no time, so what the previous release brought back when it was
  enabled keeps working. For each account enabled again after a takeover,
  once every node runs this release, run `db:disable-user`, take the steps
  the Accounts page lists after a takeover, and run `db:disable-user --enable`:
  disabling records the time now and ends every session and token the account
  holds.

- **A blank `PASSWORD_MIN_SCORE` no longer means score 0.** The schema read
  `''` as the number `0`, the weakest zxcvbn score, so a deployment that set
  the variable blank (`PASSWORD_MIN_SCORE=`, or an orchestrator that passes an
  absent variable as `''`) accepted a password of any strength. Blank is now
  unset and takes the default, `2`. `docker-compose.yml` forwards
  `${PASSWORD_MIN_SCORE:-2}` and was not affected. `EMAIL_FROM_NAME`,
  `SMTP_HOST` and `SMTP_USER` read blank as unset too, as the other keys that
  seed a realm's policies do (#514); `EMAIL_FROM_NAME` then takes its default,
  `QAuth`.
- **The OpenAPI document no longer claims version 1.0.0.** `info.version` was
  a fixed `1.0.0` from the first Swagger UI (2026-02-28), which read as the 1.0
  stability promise QAuth has not made. A release image now carries its own
  version (`release-images.yml` passes the tag's `X.Y.Z` or `X.Y.Z-rc.N` as
  `QAUTH_VERSION`); every other build, the committed
  `stable-surface/openapi.json` and the docs site's copy among them, says
  `0.0.0-dev`. The stable-surface check is unchanged: it compares release
  tags, not this field.
- **The verification email's link works again.** Since 42c4d1e4 (2026-09-25)
  the auth server verified an account only on `POST /auth/verify`, with the
  token and the account's password in a JSON body, but the mail still links to
  `/auth/verify?token=…`, which a mail client opens with GET.
  That GET was a `404`, and with `REQUIRE_VERIFIED_ACCOUNT` on by default a new
  password account could not verify from the mail and so could not sign in.
  `GET /auth/verify` is now a server-rendered page: it holds the token in a
  hidden field and asks for the password, and its form posts to the new
  `POST /ui/verify`, which verifies through the same code as
  `POST /auth/verify` and answers each outcome with the same status. Opening
  the link changes nothing and reads nothing from the database, so a link
  scanner or a prefetch still cannot verify an account. The page sends
  `Cache-Control: no-store` and `Referrer-Policy: no-referrer`, and the form has
  the login pages' CSRF check and the JSON route's rate limit. The link
  verifies only at a host of its account's realm, whose issuer it names
  ([#490]): at another realm's host its token is unknown ([#489]).
  `POST /auth/verify` is unchanged. This page is interim: the email-code step
  ([#638]) and the hosted account verification UI ([#644]) replace link
  verification.

### Security

- **Two security advisories are fixed in this release.** Every earlier
  version is affected, from `v0.1.0` to `v0.2.0-rc.2`, and so is
  `@qauth-labs/resource-guard` before `0.2.0`: upgrade to `v0.2.0`. What
  each fix changes, and what an integration has to do about it, is under
  **Changed** above.
  - Medium: [GHSA-jw7g-6qgq-pw38](https://github.com/qauth-labs/qauth/security/advisories/GHSA-jw7g-6qgq-pw38) — `@qauth-labs/resource-guard` accepted a sender-constrained access token as a plain Bearer token
  - Medium: [GHSA-85h3-2x3x-8gg3](https://github.com/qauth-labs/qauth/security/advisories/GHSA-85h3-2x3x-8gg3) — Wallet federation: a cross-device account link could bind a relayed credential to another account

[#492]: https://github.com/qauth-labs/qauth/issues/492
[#638]: https://github.com/qauth-labs/qauth/issues/638
[#644]: https://github.com/qauth-labs/qauth/issues/644
[#748]: https://github.com/qauth-labs/qauth/issues/748
[#912]: https://github.com/qauth-labs/qauth/issues/912
[#927]: https://github.com/qauth-labs/qauth/issues/927
[#928]: https://github.com/qauth-labs/qauth/issues/928
[#930]: https://github.com/qauth-labs/qauth/issues/930
[#935]: https://github.com/qauth-labs/qauth/issues/935
[#1841]: https://github.com/qauth-labs/qauth/issues/1841

## [0.1.3] - 2026-10-21

One addition backported from `main` to the 0.1 line, so that native apps that
call back on a scheme without a period, such as the Cursor desktop app, can
sign in to a deployment that lists that scheme.

### Added

- **Redirect URI schemes without a period, when the operator lists them**
  ([#774]). Since 0.1.0 a redirect URI has had to be `https`, loopback `http`
  or a reverse-domain private-use scheme (`com.example.app:`), which shut out
  native apps that call back on a bare scheme: the Cursor desktop app's
  `cursor://anysphere.cursor-mcp/oauth/callback` could neither register nor
  authorize. `REDIRECT_URI_CUSTOM_SCHEMES` (empty by default) names the
  bare schemes a deployment accepts, such as `cursor`. A listed scheme is
  accepted by dynamic client registration, `POST /api/clients`, CIMD documents
  and the authorization-time gate in `/oauth/authorize` and the consent screen;
  matching stays exact. PKCE, required for every client, protects the code at
  either kind of custom scheme (RFC 8252 §8.1). The server refuses to start
  when an entry is not a scheme name or names one a browser or the operating
  system acts on itself (`http`, `https`, `javascript`, `data`, `file`,
  `intent`, `mailto` and the like), and refuses such schemes at authorization
  whatever the list holds. With the variable unset, behaviour is unchanged.

[#774]: https://github.com/qauth-labs/qauth/issues/774

## [0.1.2] - 2026-10-21

One addition backported from `main` to the 0.1 line, so that a deployment on
0.1 can grant scopes to its CIMD clients from the seed manifest instead of
writing the rows by hand.

### Added

- **Scopes for CIMD clients from the seed manifest** ([#770]). A CIMD client
  starts with no scopes, and until now only a hand-written database row could
  give it any. The seed manifest's new `cimd_clients` section sets a CIMD
  client's `scopes` and `audience` and nothing else: the client's metadata
  document still supplies every other field, and re-resolving it never changes
  the grant. An entry has no secret, so the seed prints none for it and every
  run sets the row to the entry's values. The seed refuses an entry whose
  `client_id` belongs to a client that is not a CIMD client. `clients` is now
  optional, so a manifest may hold only CIMD entries; existing manifests work
  as before. The Docker guide's CIMD section describes it.

[#770]: https://github.com/qauth-labs/qauth/issues/770

## [0.1.1] - 2026-10-21

Fixes backported from `main` to the 0.1 line. One of them changes what the ID
token carries; see Changed.

### Changed

- **BREAKING**: ID tokens now carry `name` only when the granted scope
  includes `profile`, the rule userinfo already follows (OIDC Core §5.4)
  ([#755]). Before, the `authorization_code` grant put the user's name in the
  ID token whatever was granted, so a client that asked only for `openid` got
  it. The ID token and userinfo now resolve the claim through one helper and
  release the same profile claims for the same grant. No other grant signs an
  ID token, and access tokens never carried `name`.

  **Who is affected**: a client that reads `name` from the ID token without
  requesting `profile`. **Action**: request the `profile` scope, which shows
  on the consent screen. Userinfo behaves as before.

### Fixed

- The auth server no longer exits when PostgreSQL closes an idle pooled
  connection, as a restart, a failover or `pg_terminate_backend` does
  ([#746]). pg-pool emits that error on the pool after it has dropped the
  client, and with no listener Node threw it and ended the process. The pool
  now logs the error and opens a fresh connection on the next query.

- `/oauth/userinfo` answers a token whose subject is not a user with 401
  `invalid_token` and a `WWW-Authenticate: Bearer` challenge, on GET and POST
  ([#754], OIDC Core §5.3.3, RFC 6750 §3.1). A `client_credentials` token
  carries its `client_id` as `sub`, and with no `resource` and no client
  `audience` its `aud` is the `client_id` too, so it passed the audience check
  and failed with 500: the user lookup, then the failure audit, sent the
  `client_id` to PostgreSQL as a user id. A token whose user no longer exists
  gets the same 401 instead of 404. Token exchange refuses such a token as
  `subject_token` with `invalid_request` before any lookup, and the users
  repository answers "no such user" for an id that is not a UUID without
  querying. `/auth/logout` had the same failure audit: a sign-out with the
  token of a deleted user answered 500. It now answers 401 `invalid_token`
  instead of the intended 404.

[#746]: https://github.com/qauth-labs/qauth/pull/746
[#754]: https://github.com/qauth-labs/qauth/issues/754
[#755]: https://github.com/qauth-labs/qauth/issues/755

## [0.1.0] - 2026-10-19

### Added

- **Wallet federation (T4, [ADR-004](./docs/adr/004-wallet-agnostic-federation.md)) —
  browser wallet sign-in.** QAuth can now generate an OID4VP 1.0 authorization
  request, take back a `direct_post` response, validate an SD-JWT VC presentation,
  resolve the account, and mint a session — a complete browser sign-in. Wallet
  sign-in never creates an account; a wallet is linked from a signed-in account
  (see **Changed**). Covered end-to-end against a mock wallet: the refusal of an
  identifier with no account, sign-in with a linked wallet, the ADR-009 §1
  takeover attempt, untrusted-issuer refusal, account linking, and `acr`
  presence/absence.

  **Off by default.** Nothing below changes how an existing email/password or
  OAuth client behaves — the routes are not even registered unless
  `WALLET_FEDERATION_ENABLED=true`. Validated so far only on the
  `oid4vp-1.0-base` profile against a mock wallet; the HAIP profile (#377) and a
  real-wallet interoperability pass (#376) remain open.

  Note: `WalletProvider.verify()` still throws unconditionally and is required to
  keep doing so (#232) — the wallet login path does not go through the generic
  `CredentialProvider` registry.
  - OID4VP 1.0 request generation + `direct_post` intake ([#233])
  - `VerifierProfile` abstraction for configurable deployment profiles ([#299])
  - SD-JWT VC presentation validation ([#234])
  - Static per-realm issuer trust registry ([#236])
  - ES256 + JWE (ECDH-ES / A\*GCM) crypto prerequisites for HAIP ([#298])
  - Credential revocation via Token Status List, HAIP §6.1 ([#297])
  - Interoperable Key Attestations validation, HAIP §9.2 ([#308])
  - VC claims normalization into `user_attributes` ([#235])
  - Configurable `SubjectResolutionStrategy` ([#300], [ADR-009](./docs/adr/009-wallet-account-resolution.md))
  - Account linking — attach a wallet credential to an existing user ([#238])
  - `acr` claim propagation from assurance level ([#237], [ADR-010](./docs/adr/010-acr-assurance-mapping.md))
  - Wallet sign-in flow in the login screens ([#239])
  - E2E integration suite against a reference mock wallet ([#240])

  **New operator configuration** (all optional; the feature is off by default):
  `WALLET_FEDERATION_ENABLED`, `OID4VP_VERIFIER_PROFILE`, `OID4VP_REQUESTED_VCT`,
  `OID4VP_SUBJECT_RESOLUTION`, `OID4VP_SUBJECT_CLAIM`,
  `OID4VP_SUBJECT_CLAIM_ISSUERS`, `OID4VP_SUBJECT_BINDING_CLAIMS`,
  `OID4VP_STATUS_LIST_TRUST_ANCHORS` (or `_PATH`),
  `OID4VP_STATUS_LIST_URI_ALLOWLIST`, `OID4VP_WALLET_INVOCATION_ENDPOINT`,
  `OID4VP_ISSUER_JWKS`, `OID4VP_TRUSTED_ISSUERS`, `OID4VP_ISSUER_ASSURANCE`,
  `ACR_VALUE_STYLE`.

- **Post-quantum hybrid signing (T4, [ADR-005](./docs/adr/005-pqc-hybrid-signing.md))
  — implemented and off by default.** Detached-parallel ML-DSA-65 + Ed25519
  signing, a mixed `AKP` + `OKP` JWKS, a napi-rs native backend over `aws-lc-rs`
  and a `@noble/post-quantum` fallback. **No behavior changes unless enabled**:
  `SIGNING_ALGORITHM_MODE` defaults to `ed25519` and `HYBRID_SIGNING_ENABLED` to
  `false`, so tokens remain Ed25519-only and classical verifiers need no action.
  Enabling hybrid by default is gated on the pre-default-on checklist in the
  [security gate review](./docs/security/005-pqc-hybrid-signing-review.md)
  (CONDITIONAL PASS). See the
  [verifier guide](./docs/hybrid-signing-verifier-guide.md).
  ([#242], [#243], [#244], [#245], [#246], [#247], [#248], [#249])

  **New operator configuration:** `SIGNING_ALGORITHM_MODE`,
  `HYBRID_SIGNING_ENABLED`, `JWT_MLDSA_PRIVATE_KEY` (or `_PATH`),
  `JWT_MLDSA_KID`, `PQC_TOKEN_DELIVERY`, `PQC_SELF_CONTAINED_ACK`.

[#232]: https://github.com/qauth-labs/qauth/issues/232
[#233]: https://github.com/qauth-labs/qauth/issues/233
[#234]: https://github.com/qauth-labs/qauth/issues/234
[#235]: https://github.com/qauth-labs/qauth/issues/235
[#236]: https://github.com/qauth-labs/qauth/issues/236
[#237]: https://github.com/qauth-labs/qauth/issues/237
[#238]: https://github.com/qauth-labs/qauth/issues/238
[#239]: https://github.com/qauth-labs/qauth/issues/239
[#240]: https://github.com/qauth-labs/qauth/issues/240
[#242]: https://github.com/qauth-labs/qauth/issues/242
[#243]: https://github.com/qauth-labs/qauth/issues/243
[#244]: https://github.com/qauth-labs/qauth/issues/244
[#245]: https://github.com/qauth-labs/qauth/issues/245
[#246]: https://github.com/qauth-labs/qauth/issues/246
[#247]: https://github.com/qauth-labs/qauth/issues/247
[#248]: https://github.com/qauth-labs/qauth/issues/248
[#249]: https://github.com/qauth-labs/qauth/issues/249
[#297]: https://github.com/qauth-labs/qauth/issues/297
[#298]: https://github.com/qauth-labs/qauth/issues/298
[#299]: https://github.com/qauth-labs/qauth/issues/299
[#300]: https://github.com/qauth-labs/qauth/issues/300
[#308]: https://github.com/qauth-labs/qauth/issues/308

### Changed

- **BREAKING**: access tokens now carry `email`/`email_verified` only when the
  granted scope includes `email`, the rule ID tokens (#259) and userinfo
  (#229) already follow. This holds on every grant that mints a user access
  token: `authorization_code`, `refresh_token`, RFC 8693 token exchange and
  the RFC 7523 `jwt-bearer` grant. A refresh or an exchange that narrows
  `email` out of the scope drops the claims. The first-party `/auth/login`
  token is granted no scope and no longer carries them. `client_credentials`
  never did. Before, every user access token carried the user's verified
  address whatever was granted. The client could read it from the JWT in the
  same response whose ID token withheld it, so the `email` scope and the
  consent screen line for it controlled nothing (ANT-2026-2O0T72HY).

  **Who is affected**: a resource server that reads `email` from access tokens
  issued without the `email` scope. **Action**: have the client request the
  `email` scope, which shows on the consent screen. ID tokens and userinfo
  behave as before.

- **BREAKING**: `/oauth/userinfo` (GET and POST) now checks the access token's
  audience, as [`docs/security/threat-model.md`](./docs/security/threat-model.md)
  promises for every token. A token is accepted only when its `aud` contains
  the token's own `client_id` or the `userinfo_endpoint` URL that discovery
  publishes. Every other token gets `401` with
  `WWW-Authenticate: Bearer error="invalid_token"`. Before, any live token this
  server issued was accepted, so a resource server could read the claims of
  the user whose token it had been handed.

  **Who is affected**: an OIDC client that runs the code flow without
  `resource` gets `aud` = its `client_id` and keeps working, and so does the
  developer portal's `/auth/login` token. A client that binds its grant to a
  resource server with RFC 8707 `resource`, or whose operator configured an
  `audience` for it, and then calls UserInfo with that token is refused.
  **Action**: read identity from the ID token, or add the UserInfo URL as
  another `resource` at `/oauth/authorize` (an operator can add it to the
  client's `audience` instead).

- **BREAKING (ID-JAG mint; only with `ID_JAG_ENABLED`, which is off by
  default)**: an ID-JAG minted through RFC 8693 token exchange now carries only
  scopes that are in the agent client's registered `scopes`. This is the ceiling
  `client_credentials` and the `jwt-bearer` consume side already apply
  ([ADR-011](./docs/adr/011-enterprise-managed-authorization.md) §3, amended
  2026-10-19). Before, the mint copied the subject token's scope unchecked, so
  an agent could carry a scope it is not registered for to a partner's server
  (ANT-2026-L66R3GFR). A scope outside the list is refused with
  `invalid_scope`, not dropped; the agent sends `scope` to ask for less.

  **Action for operators**: an agent provisioned with an empty `scopes` list
  can no longer mint a scoped assertion. List in its `scopes` every scope it
  should be able to carry to a partner. The delegation branch of token exchange
  (`requested_token_type` access token) is unchanged.

- **BREAKING (security)**: `POST /auth/register` no longer reveals whether an
  address already has an account (ANT-2026-SPEMY9GU). It answered `409` for a
  registered address and `201` with the new user for a free one, so any caller
  could test any address.
  - Every address now gets `202 Accepted` with the same body,
    `{ "message": "Registration received. Check your inbox for an email with the next step." }`,
    the same headers (`Cache-Control: no-store`) and the same work on the
    request path (the password is hashed and the insert attempted either way,
    under a 500 ms floor). The body has **no `id`, `email`, `emailVerified`,
    `realmId`, `createdAt` or `updatedAt`** any more, and the route never
    answers `409`.
  - What happened goes to the mailbox. A free address gets its account and a
    verification link. The owner of a verified account gets a new "someone
    tried to register with your address" notice, with no link. An account that
    is still unverified gets its verification link again, which verifies only
    with the password chosen at the first registration. Mail to an existing
    account counts toward the `RESEND_VERIFICATION_*` per-address caps, and
    every registration claims the minimum interval there, so a resend straight
    after a registration answers `429`. No mail is awaited by the request.
  - `POST /auth/login` and `POST /ui/login` refuse an account whose address is
    not verified exactly as they refuse a wrong password: `401 INVALID_CREDENTIALS`
    (it was `403 EMAIL_NOT_VERIFIED`) and the same login page. The
    `qauth_login_attempts_total` metric counts it as `invalid_credentials`; the
    log line and audit row keep `email_not_verified`.
  - The developer portal shows the same "check your inbox" screen for both
    cases and no longer has an "Email already registered" error.

  **Action for clients**: treat any `2xx` from `/auth/register` as "check your
  inbox" and stop reading a user id from it. Do not branch on `409` or on
  `EMAIL_NOT_VERIFIED`.

- **BREAKING (security)**: `REQUIRE_VERIFIED_ACCOUNT` now defaults to **`true`**
  (maintainer decision, 2026-10-19). Without it, registering an address with a
  password of one's choice and then logging in with it told a free address
  (`200`) from a registered one (`401`). An unset or blank value of the
  variable, or of its deprecated alias `REQUIRE_EMAIL_VERIFIED`, now means
  `true`.

  **Action for operators**: existing accounts whose address was never verified
  can no longer sign in with a password until they verify (they can request a
  new link through `POST /auth/resend-verification` or the portal). A stack on
  `EMAIL_PROVIDER=mock` delivers no mail, so its sign-ups cannot be verified:
  configure `smtp` or `resend`. Set `REQUIRE_VERIFIED_ACCOUNT=false` only
  knowingly; it gives the register-then-login answer back.

- **BREAKING (wallet federation, `WALLET_FEDERATION_ENABLED=true` only)**: a
  first wallet presentation no longer creates an account. From `v0.1.0-rc.1` to
  `v0.1.0-rc.3`, presenting a valid credential on `/ui/wallet-login` with an
  identifier that had no account enrolled a new account on that identifier,
  bound to the presenter's credential, while an identifier with an account was
  refused. Anyone holding a credential from a trusted issuer could therefore
  learn which identifiers have accounts (including wallet-only accounts) and
  claim identifiers that belong to other people. Wallet sign-in now signs in
  only an account the credential is already bound to; an identifier with no
  account gets the same refusal as a taken one (same status, body, headers and
  cookies) and nothing is written.
  ([ADR-009](./docs/adr/009-wallet-account-resolution.md) §1, amended
  2026-10-19; ANT-2026-NCX3VXDP)

  **Action for operators**: accounts that wallet sign-in created before this
  release keep signing in. A new person gets wallet sign-in by creating an
  account, signing in to it, and linking the wallet at `/ui/wallet-link` (or
  `POST /auth/link/wallet`). Wallet-first sign-up arrives with the hosted
  sign-up pages ([ADR-017](./docs/adr/017-first-party-login.md)). No
  configuration or migration is involved.

- **BREAKING**: ID tokens now release `email`/`email_verified` only when the
  granted scope includes `email`, matching the userinfo endpoint's gating
  (OIDC Core §5.4 data minimization). Clients requesting only `openid` no
  longer receive the user's email in the ID token — request the `email`
  scope. Access-token convenience claims and userinfo behavior are
  unchanged. ([#259]) _Superseded in part on 2026-10-19: access tokens now
  follow the same `email` scope rule (see the access-token entry above)._

[#259]: https://github.com/qauth-labs/qauth/issues/259

- **BREAKING (schema)**: migration 0011 completes ADR-002 — it **drops**
  `users.email`, `users.email_normalized`, and `users.password_hash` (and
  their indexes), drops `email_verification_tokens.user_id`, and promotes
  `email_verification_tokens.credential_id` to NOT NULL. `users` is now a
  pure identity anchor; all credential data lives in `user_credentials`, and
  the `(realm_id, provider_type, external_sub)` unique index is the sole
  duplicate-registration guard. ([#230], Epic #224)

  **Deploy ordering (enforced)**: the previous release (#228/#229 dual-write)
  must be fully deployed — with no pre-#228 app instances still running —
  before applying this migration. Migration 0011 opens with an in-SQL guard
  that **aborts atomically** (zero DDL applied) if any user's identity data
  exists only in the legacy columns, printing remediation instructions.
  Conversely, apply migration 0011 (`pnpm nx run infra-db:db:migrate`)
  before starting any instance of this release — the new binary writes only
  the ADR-002 tables; this direction has no in-SQL guard.
  Upgrading from a pre-#229 deployment is a two-hop path: first deploy the
  previous release — the last one containing the `db:backfill-identity`
  target, which is commit **`00c23f04`** ("Merge pull request #260 …",
  2026-07-18), the immediate parent of `29abe4a` and therefore the newest
  state of `main` that still has the tool and does _not_ yet have migration
  0011 — run its backfill runbook (`--refresh`, then `--verify-only`; both
  exit 0), then upgrade to this release. **No tag names that commit yet**;
  giving the hop a pinnable tag is tracked in [#362]. `v0.1.0-rc.0`
  (2026-07-25) is **not** it — that tag postdates 0011 and already contains
  the destructive migration, so starting the two-hop path from it is exactly
  the mistake this note exists to prevent. Note: that script's help says `--refresh` is
  "PRE-CUTOVER ONLY" — the warning does not apply on that release, because
  its binary dual-writes the legacy columns in the same transactions,
  keeping them equal to the authoritative tables; `--refresh` is safe there.

  **Rollback**: there is **no rollback after 0011**. Dropped columns cannot
  be reconstructed (password hashes are unrecoverable by design). Take a
  database backup immediately before applying; restoring it is the only undo
  and discards all post-migration writes.

  **Minor operational notes**: in-flight verification tokens minted without a
  `credential_id` are re-pointed where resolvable and otherwise deleted (the
  affected user clicks resend once). For accounts created before #228, a few
  user-visible strings (verification response, consent-screen address, logs)
  now show the normalized lowercase email — the original-case string ceased
  to exist with the column. `users.email_verified`/`email_verified_at`
  survive as vestigial columns (no writers; one sanctioned reader — the
  register 201 response's default surface); their drop is tracked in
  [#261].

[#230]: https://github.com/qauth-labs/qauth/issues/230
[#362]: https://github.com/qauth-labs/qauth/issues/362
[#261]: https://github.com/qauth-labs/qauth/issues/261

- **BREAKING**: `email` and `email_verified` claims — in ID tokens, userinfo
  responses, **and** the non-standard access-token convenience claims — now
  resolve exclusively from **verified** `user_attributes` rows using the
  ADR-002 trust order (`wallet > oidc_* > self_reported`, expiry-aware). When
  a user has **no verified email attribute, both claims are omitted entirely**
  — never `null`, never present-with-`false`. When `email` is present,
  `email_verified` is always `true`: presence is the verification signal
  (OIDC Core 1.0 §5.1). There is **no compatibility flag** — this is the
  OIDC-correct behavior; the previous always-emit behavior was a documented
  MVP shortcut. ([#229], ADR-002)

  **Migration for operators**: claim emission now depends entirely on
  `user_attributes` rows. Before deploying this release against a database
  that predates the ADR-002 identity backfill (#226) — or whose backfill may
  be partial — run:

  ```bash
  pnpm nx run infra-db:db:backfill-identity -- --refresh
  pnpm nx run infra-db:db:backfill-identity -- --verify-only
  ```

  Both must exit 0. `--verify-only` confirms every user has a
  `(self_reported, email)` attribute row; without it, existing users —
  **including those with a verified email** — silently lose the
  `email`/`email_verified` claims on token, refresh, and userinfo responses.

  **Migration for integrators**: treat `email` as optional everywhere.

  ```js
  // Before — unsafe after this release:
  const { sub, email } = await userinfo(accessToken); // email may be absent!

  // After:
  const { sub, email } = await userinfo(accessToken);
  if (email === undefined) {
    // No verified email on record — collect one, or proceed without.
  }
  ```

  Clients that require an email for account linking should request the
  `email` scope AND handle its absence; an absent claim means QAuth has no
  _verified_ address for that user, not that the user has no address.

[#229]: https://github.com/qauth-labs/qauth/issues/229
[#1320]: https://github.com/qauth-labs/qauth/issues/1320
[#679]: https://github.com/qauth-labs/qauth/issues/679
[#680]: https://github.com/qauth-labs/qauth/issues/680
[#690]: https://github.com/qauth-labs/qauth/issues/690
[#691]: https://github.com/qauth-labs/qauth/issues/691
[#692]: https://github.com/qauth-labs/qauth/issues/692
[#693]: https://github.com/qauth-labs/qauth/issues/693
[#1466]: https://github.com/qauth-labs/qauth/issues/1466
[#1497]: https://github.com/qauth-labs/qauth/issues/1497
[#900]: https://github.com/qauth-labs/qauth/issues/900
[#1548]: https://github.com/qauth-labs/qauth/issues/1548
[#1599]: https://github.com/qauth-labs/qauth/issues/1599
[#1601]: https://github.com/qauth-labs/qauth/issues/1601
[#1603]: https://github.com/qauth-labs/qauth/issues/1603
[#1633]: https://github.com/qauth-labs/qauth/issues/1633
[#1656]: https://github.com/qauth-labs/qauth/issues/1656
[#1812]: https://github.com/qauth-labs/qauth/issues/1812
[#1839]: https://github.com/qauth-labs/qauth/issues/1839

- **Schema**: migration 0012 drops the vestigial
  `users.email_verified`/`email_verified_at` columns kept out of 0011's
  issue-literal scope. No behavior change: they had no writers since #230,
  and the register 201 response's `emailVerified: false` is now a literal
  (byte-identical wire value). No guard or special deploy ordering needed.
  ([#261])

- **Schema**: migrations 0013–0016 support the OIDC and T4 work above. All four
  are additive and require no special deploy ordering or backfill.
  - `0013` — adds `authorization_codes.auth_time`, carrying the authentication
    instant through to the ID token's `auth_time` claim.
  - `0014` — widens `authorization_codes.nonce` and `.state` from `varchar` to
    `text`. Clients that previously had long values rejected now succeed; no
    existing row changes.
  - `0015` — adds the `oid4vp_request_states` table (realm-scoped, with a unique
    `state_hash`, the DCQL query, expiry and single-use `redeemed_at`), backing
    OID4VP request/response correlation. Unused unless wallet federation is on.
  - `0016` — adds `authorization_codes.assurance_level`, constrained to
    `substantial` / `high` or NULL, feeding the `acr` mapping in ADR-010.

### Deprecated

- **`REQUIRE_EMAIL_VERIFIED` is renamed `REQUIRE_VERIFIED_ACCOUNT`.** Email is a
  user attribute, not the trust gate. The gate is a verified account.
  **The rename alone changes no behaviour**: for a password account, the proof
  is still the confirmed address. (The default changed separately, to `true`;
  see Changed above.)
  - The old name keeps working as an alias through the 1.x deprecation window
    of at least 12 months.
  - A deployment that sets only the old name logs a deprecation warning at
    boot.
  - Setting both names to different values fails the boot with a message that
    names both.
  - `docker-compose.yml` forwards both names, so a deployment that still sets
    only the old one keeps its gate.
  - A blank value of either name now reads as unset, instead of failing the
    boot. This lets compose forward both names when they are unset.

  **Action for operators**: rename the variable to `REQUIRE_VERIFIED_ACCOUNT`.

### Security

- **66 security advisories are fixed in this release.** 65 come from a private
  report by Anthropic's OSS Scanner (scan `qauth-20261015-005`, 2026-10-15);
  one was found while fixing them. Every release candidate, `v0.1.0-rc.0` to
  `v0.1.0-rc.3`, is affected: upgrade to `v0.1.0`. Each advisory names its fix
  commits and anything the fix does not cover.
  - Critical: [GHSA-cvh4-23vc-5f3v](https://github.com/qauth-labs/qauth/security/advisories/GHSA-cvh4-23vc-5f3v) — Resource validation bypass in OAuth authorize lets clients set aud to system
  - High: [GHSA-442q-jwq9-p5g4](https://github.com/qauth-labs/qauth/security/advisories/GHSA-442q-jwq9-p5g4) — Oversized request arrays get one Zod error per element: unauthenticated DoS
  - High: [GHSA-5gvj-7cjh-2rmx](https://github.com/qauth-labs/qauth/security/advisories/GHSA-5gvj-7cjh-2rmx) — ssrfSafeGet(): idle timeout lets a client_id host hold fetches open (DoS)
  - High: [GHSA-6fcc-mxv4-c4mq](https://github.com/qauth-labs/qauth/security/advisories/GHSA-6fcc-mxv4-c4mq) — max_age coercion: nested JSON arrays let anyone block the event loop
  - High: [GHSA-87qh-m945-hhvv](https://github.com/qauth-labs/qauth/security/advisories/GHSA-87qh-m945-hhvv) — Unbounded client size and count let any account crash auth-server (heap OOM)
  - High: [GHSA-98f5-2857-ggjf](https://github.com/qauth-labs/qauth/security/advisories/GHSA-98f5-2857-ggjf) — Unauthenticated ReDoS in normalizeInternalAuthorizeUrl via # in request URL
  - High: [GHSA-9f5r-frxp-952q](https://github.com/qauth-labs/qauth/security/advisories/GHSA-9f5r-frxp-952q) — Deeply nested typ array in unsigned SD-JWT VC blocks the event loop
  - High: [GHSA-9hr7-g6qj-pchf](https://github.com/qauth-labs/qauth/security/advisories/GHSA-9hr7-g6qj-pchf) — Quadratic check on unbounded refresh_token scope blocks the event loop
  - High: [GHSA-c4qp-jrqq-g428](https://github.com/qauth-labs/qauth/security/advisories/GHSA-c4qp-jrqq-g428) — Crafted CIMD JWK member names block the event loop via localeCompare
  - High: [GHSA-p5hg-342x-frxj](https://github.com/qauth-labs/qauth/security/advisories/GHSA-p5hg-342x-frxj) — Event loop blocked by non-ASCII resource URLs parsed before length cap
  - High: [GHSA-r7r3-r5xx-ghmq](https://github.com/qauth-labs/qauth/security/advisories/GHSA-r7r3-r5xx-ghmq) — ssrfSafeGet(): TLS handshake lets a client_id host block the event loop
  - High: [GHSA-rpfh-v75p-mp6p](https://github.com/qauth-labs/qauth/security/advisories/GHSA-rpfh-v75p-mp6p) — Deeply nested key_ops in a client JWK blocks the event loop pre-auth
  - High: [GHSA-wwwm-6wr3-qmg5](https://github.com/qauth-labs/qauth/security/advisories/GHSA-wwwm-6wr3-qmg5) — auth-server OOM crash: stalled POSTs to unknown routes skip rate limiting
  - High: [GHSA-x3h3-q45q-qwc7](https://github.com/qauth-labs/qauth/security/advisories/GHSA-x3h3-q45q-qwc7) — Stale consent page can grant newly allowlisted scopes it never showed
  - Medium: [GHSA-2659-cfr9-8m7c](https://github.com/qauth-labs/qauth/security/advisories/GHSA-2659-cfr9-8m7c) — Slow client_id DNS starves all other DNS lookups, blocking CIMD clients
  - Medium: [GHSA-2vrf-hhqc-26w9](https://github.com/qauth-labs/qauth/security/advisories/GHSA-2vrf-hhqc-26w9) — Per-IP failed-login lockout bypass: own-account login resets the counter
  - Medium: [GHSA-3x89-8vq5-mjp9](https://github.com/qauth-labs/qauth/security/advisories/GHSA-3x89-8vq5-mjp9) — refresh_token grant keeps minting scopes removed from the client
  - Medium: [GHSA-45rm-3wwq-cwj3](https://github.com/qauth-labs/qauth/security/advisories/GHSA-45rm-3wwq-cwj3) — CIMD allows non-loopback http redirect URIs, auth codes sent in cleartext
  - Medium: [GHSA-4j52-qf49-36jx](https://github.com/qauth-labs/qauth/security/advisories/GHSA-4j52-qf49-36jx) — Refresh token revocation racing a rotation leaves the new token valid
  - Medium: [GHSA-5vr7-c5hq-ghp6](https://github.com/qauth-labs/qauth/security/advisories/GHSA-5vr7-c5hq-ghp6) — Anyone registering a wallet-only user's email permanently locks them out
  - Medium: [GHSA-67hx-hp5c-gg7j](https://github.com/qauth-labs/qauth/security/advisories/GHSA-67hx-hp5c-gg7j) — SSRF guard treats NAT64 and site-local IPv6 addresses as public
  - Medium: [GHSA-6fqv-hjx9-jgj2](https://github.com/qauth-labs/qauth/security/advisories/GHSA-6fqv-hjx9-jgj2) — zxcvbn l33t matcher blocks event loop for 7 s despite the length cap
  - Medium: [GHSA-6qmv-hg2c-5gwc](https://github.com/qauth-labs/qauth/security/advisories/GHSA-6qmv-hg2c-5gwc) — mcp-guard: junk tokens exhaust shared introspection rate limit (DoS)
  - Medium: [GHSA-6x6v-r7rf-xqgq](https://github.com/qauth-labs/qauth/security/advisories/GHSA-6x6v-r7rf-xqgq) — Wallet sign-in as another holder: binding claims above 2^53 collide
  - Medium: [GHSA-7773-2gx7-gpch](https://github.com/qauth-labs/qauth/security/advisories/GHSA-7773-2gx7-gpch) — private_key_jwt uses stale CIMD row: removed keys accepted, CIMD off ignored
  - Medium: [GHSA-7fxx-3c59-jx98](https://github.com/qauth-labs/qauth/security/advisories/GHSA-7fxx-3c59-jx98) — Argon2 client-secret checks exhaust the thread pool, stalling JWT verification
  - Medium: [GHSA-7hqm-pq5g-m4j4](https://github.com/qauth-labs/qauth/security/advisories/GHSA-7hqm-pq5g-m4j4) — readCookie() trims NBSP, bypassing the __Host- prefix (login CSRF)
  - Medium: [GHSA-7rw4-gmrr-w8w3](https://github.com/qauth-labs/qauth/security/advisories/GHSA-7rw4-gmrr-w8w3) — Consent screen resets session TTL, so stolen sessions never expire
  - Medium: [GHSA-86p7-gc4h-mr29](https://github.com/qauth-labs/qauth/security/advisories/GHSA-86p7-gc4h-mr29) — Status-list fetch crashes auth-server by leaving an error body unread
  - Medium: [GHSA-8hhv-hgc6-x8gp](https://github.com/qauth-labs/qauth/security/advisories/GHSA-8hhv-hgc6-x8gp) — One-time consent yields a refresh token the user cannot list or revoke
  - Medium: [GHSA-8qcr-q895-p5p3](https://github.com/qauth-labs/qauth/security/advisories/GHSA-8qcr-q895-p5p3) — Failed-login lockout race lets concurrent guesses exceed the limit
  - Medium: [GHSA-9xvv-wmw4-rxxw](https://github.com/qauth-labs/qauth/security/advisories/GHSA-9xvv-wmw4-rxxw) — Auth codes still mint refresh tokens after consent revocation or logout
  - Medium: [GHSA-c9jp-4m3g-mfxx](https://github.com/qauth-labs/qauth/security/advisories/GHSA-c9jp-4m3g-mfxx) — Operator-disabled client can be re-enabled by its owner via PATCH
  - Medium: [GHSA-ccg3-88g5-42w3](https://github.com/qauth-labs/qauth/security/advisories/GHSA-ccg3-88g5-42w3) — Explicit-curve keys in Status List Token x5c block the event loop
  - Medium: [GHSA-cmf7-wjxq-4pch](https://github.com/qauth-labs/qauth/security/advisories/GHSA-cmf7-wjxq-4pch) — Unbounded client_id and email let anyone grow audit_logs and Redis
  - Medium: [GHSA-f656-4x94-rwcx](https://github.com/qauth-labs/qauth/security/advisories/GHSA-f656-4x94-rwcx) — Logout accepts any client's token, revoking all the user's refresh tokens
  - Medium: [GHSA-h45w-5rh3-4jfc](https://github.com/qauth-labs/qauth/security/advisories/GHSA-h45w-5rh3-4jfc) — Wallet email marked verified if holder withholds email_verified false
  - Medium: [GHSA-hhf6-7jxh-56mg](https://github.com/qauth-labs/qauth/security/advisories/GHSA-hhf6-7jxh-56mg) — ID-JAG mint via token exchange ignores the agent's scope allowlist
  - Medium: [GHSA-hqvc-gxfj-5jfc](https://github.com/qauth-labs/qauth/security/advisories/GHSA-hqvc-gxfj-5jfc) — Bearer path on OAuth authorize skips consent, even for DCR clients
  - Medium: [GHSA-hr63-jxw4-gwp8](https://github.com/qauth-labs/qauth/security/advisories/GHSA-hr63-jxw4-gwp8) — mcp-guard: child-scope guard accepts tokens for the parent's resource
  - Medium: [GHSA-j6vv-jh87-x5p9](https://github.com/qauth-labs/qauth/security/advisories/GHSA-j6vv-jh87-x5p9) — Race in OAuth authorize: code issued after consent is revoked
  - Medium: [GHSA-m48p-6v3q-gr97](https://github.com/qauth-labs/qauth/security/advisories/GHSA-m48p-6v3q-gr97) — Open redirect via authorize errors for anonymously registered clients
  - Medium: [GHSA-m96q-3554-9vmg](https://github.com/qauth-labs/qauth/security/advisories/GHSA-m96q-3554-9vmg) — Revoked wallet credential's email still emitted as a verified claim
  - Medium: [GHSA-mv5p-wm66-jj74](https://github.com/qauth-labs/qauth/security/advisories/GHSA-mv5p-wm66-jj74) — Token endpoint leaks internal IPs via private_key_jwt failure reasons
  - Medium: [GHSA-qr96-hx7r-rqw5](https://github.com/qauth-labs/qauth/security/advisories/GHSA-qr96-hx7r-rqw5) — OAuth revoke silently ignores refresh tokens hinted as access_token
  - Medium: [GHSA-rwcf-7xw4-vw87](https://github.com/qauth-labs/qauth/security/advisories/GHSA-rwcf-7xw4-vw87) — private_key_jwt and ID-JAG replay: jti TTL short by one clock-skew leeway
  - Medium: [GHSA-vpf6-9vgr-6rj4](https://github.com/qauth-labs/qauth/security/advisories/GHSA-vpf6-9vgr-6rj4) — Consent ignores RFC 8707 resource: client gets tokens for any audience
  - Medium: [GHSA-vv57-g568-5vx9](https://github.com/qauth-labs/qauth/security/advisories/GHSA-vv57-g568-5vx9) — Access tokens and unredeemed auth codes survive grant revocation
  - Medium: [GHSA-vw34-9q55-2vg3](https://github.com/qauth-labs/qauth/security/advisories/GHSA-vw34-9q55-2vg3) — Disabled users keep using existing browser sessions and management tokens
  - Medium: [GHSA-w4jp-r6vp-v3qj](https://github.com/qauth-labs/qauth/security/advisories/GHSA-w4jp-r6vp-v3qj) — Any anchored certificate can sign any status list (revocation bypass)
  - Medium: [GHSA-w5x8-p2qg-mg6f](https://github.com/qauth-labs/qauth/security/advisories/GHSA-w5x8-p2qg-mg6f) — CIMD re-resolution race lets a client undo an operator's disable
  - Low: [GHSA-2rcm-rp7j-h3xf](https://github.com/qauth-labs/qauth/security/advisories/GHSA-2rcm-rp7j-h3xf) — Account enumeration via 409 on registration, contrary to threat model
  - Low: [GHSA-4g89-vhr5-8r96](https://github.com/qauth-labs/qauth/security/advisories/GHSA-4g89-vhr5-8r96) — Logout does not end browser session; old cookie still gets new tokens
  - Low: [GHSA-8gmh-6wp5-xxv6](https://github.com/qauth-labs/qauth/security/advisories/GHSA-8gmh-6wp5-xxv6) — Hosted login page: content spoofing via the error query parameter
  - Low: [GHSA-935x-3jwv-755g](https://github.com/qauth-labs/qauth/security/advisories/GHSA-935x-3jwv-755g) — Unknown key_storage entry lets a basic grade pass the haip-1.0 floor
  - Low: [GHSA-c46j-f88j-9hcf](https://github.com/qauth-labs/qauth/security/advisories/GHSA-c46j-f88j-9hcf) — Email verification password check skips failed-login lockout
  - Low: [GHSA-chc6-vw6m-mr8h](https://github.com/qauth-labs/qauth/security/advisories/GHSA-chc6-vw6m-mr8h) — Account enumeration via wallet login: unknown identifiers are enrolled
  - Low: [GHSA-g6cw-g5qq-2pqp](https://github.com/qauth-labs/qauth/security/advisories/GHSA-g6cw-g5qq-2pqp) — Race in resend-verification interval check allows email enumeration
  - Low: [GHSA-p97w-p94p-4f8v](https://github.com/qauth-labs/qauth/security/advisories/GHSA-p97w-p94p-4f8v) — authorization_code grant ignores max_agent_mode lowered after consent
  - Low: [GHSA-prxf-g4px-38hw](https://github.com/qauth-labs/qauth/security/advisories/GHSA-prxf-g4px-38hw) — Account enumeration via login timing once Argon2id jobs queue up
  - Low: [GHSA-rg3w-mqm8-m8x8](https://github.com/qauth-labs/qauth/security/advisories/GHSA-rg3w-mqm8-m8x8) — Access tokens leak user email to clients without the email scope
  - Low: [GHSA-rjh9-w9rr-vxw4](https://github.com/qauth-labs/qauth/security/advisories/GHSA-rjh9-w9rr-vxw4) — Client registration accepts javascript: and data: redirect URIs
  - Low: [GHSA-rrw7-9pwv-vxm6](https://github.com/qauth-labs/qauth/security/advisories/GHSA-rrw7-9pwv-vxm6) — Duplicate registration logs password hash via Drizzle SQL params
  - Low: [GHSA-w26w-8h69-7h5w](https://github.com/qauth-labs/qauth/security/advisories/GHSA-w26w-8h69-7h5w) — Wallet login DoS: pinned but untrusted issuer trips status-list breaker
  - Low: [GHSA-wx9c-x6qf-24jr](https://github.com/qauth-labs/qauth/security/advisories/GHSA-wx9c-x6qf-24jr) — Timing-based email enumeration in resend-verification via slow mail send
  - Low: [GHSA-xh4j-6p3v-qqw4](https://github.com/qauth-labs/qauth/security/advisories/GHSA-xh4j-6p3v-qqw4) — Skipped key attestation stating basic storage still clears haip-1.0 floor
- **BREAKING, from the other advisory fixes** (each advisory has the detail):
  - Consent now covers RFC 8707 resources: an existing consent asks once more
    for a request that names a `resource`. Migration 0021 adds
    `oauth_consents.resource_scopes`.
  - The `/oauth/authorize` Bearer path needs a consent that covers the
    request, and `unauthorized_client` is answered with HTTP 400.
  - A one-time approval no longer gets a refresh token, and a refresh into a
    scope the client no longer has is refused.
  - `SESSION_COOKIE_TTL` is an absolute lifetime, and logout ends the
    user's hosted browser sessions.
  - `http://` redirect URIs to a host that is not a loopback address are
    refused in every environment.
  - `private_key_jwt` failures carry no `error_description`.
  - Requests are refused that carry URIs with raw Unicode or spaces, URIs or
    `client_id`s over 2048 characters, email addresses over 254 characters,
    or a `max_age` that is not all digits.
  - A wallet email counts as verified only with a disclosed
    `email_verified: true`, or when its issuer is in
    `OID4VP_EMAIL_VERIFYING_ISSUERS`. Migration 0022 adds
    `user_attributes.provenance`.
  - A status list served from another host needs a matching SAN or an entry
    in `OID4VP_STATUS_LIST_SIGNERS`.
  - `haip-1.0` grades key storage more strictly, and DSA and DH keys in
    `x5c` are refused.
  - Two `mcp-guard` instances registered on one plugin scope no longer boot.
- **New configuration from the advisory fixes**: `MAX_CLIENTS_PER_DEVELOPER`
  (default 100), `REQUEST_TIMEOUT_MS` (default 60000),
  `OID4VP_EMAIL_VERIFYING_ISSUERS` and `OID4VP_STATUS_LIST_SIGNERS` (both
  unset), and `mcp-guard`'s `introspectionLocalCheck` option (default `true`).
- **BREAKING**: `/oauth/authorize` and `GET /ui/consent` redirect an
  authorization error automatically only to a client an operator provisioned
  (RFC 9700 §4.11.2, ANT-2026-O8U3P920). Every other client, including one a
  developer account creates through `POST /api/clients`, gets the error on an
  issuer page (HTTP 400) with a link to its redirect URI. Migration 0023 adds
  `oauth_clients.provisioned_by_operator` (default `false`) and sets it for the
  system client and the clients the seed scripts created; the
  `db:seed-oauth-clients` manifest sets it on create and on `--rotate`. An
  owner who changes the redirect URIs of a marked client loses the marker.
  OIDF conformance `prompt=none` modules need an operator-provisioned client
  (see `docs/oidf-op-certification-runbook.md`).
- **Operator suspension separate from `enabled`** (ANT-2026-DR5XI3LV).
  `oauth_clients.enabled` is the client owner's switch again:
  `PATCH /api/clients/{id}` may set it either way (it no longer answers `403`
  to `"enabled": true`). An operator keeps a client off with the new
  `oauth_clients.suspended` / `suspended_at` (migration 0023), which no route
  writes and a CIMD re-resolution never touches; a suspended client is refused
  wherever a disabled one is, with the same error. New operator tooling:
  `pnpm nx run infra-db:db:suspend-oauth-client -- --realm=<name>
  --client-id=<client_id> [--lift]`. The management API returns a read-only
  `suspended` field. **Upgrade note**: migration 0023 suspends every client that
  is disabled when it runs; one its owner had disabled stays off until an
  operator lifts the suspension, after which the owner re-enables it.
- **BREAKING**: a Client ID Metadata Document is refused whole when any of its
  `redirect_uris` fails the check Dynamic Client Registration applies
  (ANT-2026-D0XJAT8S follow-up). Such URIs were dropped and the rest accepted;
  now the client does not resolve (`invalid_client` at `/oauth/authorize` and
  `/oauth/token`), including a client already in use whose document lists one.
- **BREAKING**: redirect URIs are limited to `https`, `http` to a loopback host,
  and RFC 8252 §7.1 private-use schemes (a reverse domain name such as
  `com.example.app:/callback`). Dynamic Client Registration,
  `POST /api/clients` (create and update) and CIMD documents refuse any other
  scheme, including `javascript:`, `data:`, `file:` and schemes without a period
  such as `myapp:`, with `invalid_redirect_uri`. `/oauth/authorize` and the
  consent screen refuse such a URI on a client stored earlier
  (`redirect_uri not permitted for this environment`). Re-register a native
  app that used a scheme without a period under a reverse-domain scheme.

[Unreleased]: https://github.com/qauth-labs/qauth/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/qauth-labs/qauth/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/qauth-labs/qauth/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/qauth-labs/qauth/compare/v0.2.11...v0.3.0
[0.2.11]: https://github.com/qauth-labs/qauth/compare/v0.2.10...v0.2.11
[0.2.10]: https://github.com/qauth-labs/qauth/compare/v0.2.9...v0.2.10
[0.2.9]: https://github.com/qauth-labs/qauth/compare/v0.2.8...v0.2.9
[0.2.8]: https://github.com/qauth-labs/qauth/compare/v0.2.7...v0.2.8
[0.2.7]: https://github.com/qauth-labs/qauth/compare/v0.2.6...v0.2.7
[0.2.6]: https://github.com/qauth-labs/qauth/compare/v0.2.5...v0.2.6
[0.2.5]: https://github.com/qauth-labs/qauth/compare/v0.2.4...v0.2.5
[0.2.4]: https://github.com/qauth-labs/qauth/compare/v0.2.3...v0.2.4
[0.2.3]: https://github.com/qauth-labs/qauth/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/qauth-labs/qauth/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/qauth-labs/qauth/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/qauth-labs/qauth/compare/v0.1.3...v0.2.0
[0.1.3]: https://github.com/qauth-labs/qauth/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/qauth-labs/qauth/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/qauth-labs/qauth/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/qauth-labs/qauth/releases/tag/v0.1.0
