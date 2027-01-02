---
title: Token checks at resource servers
description: When a resource server verifies a QAuth access token itself and when it asks QAuth, how long a revoked token keeps working under each, the introspection cache rule, and what QAuth records.
sidebar:
  order: 6
lastVerified: '2027-01-01'
---

A resource server in front of QAuth checks each access token in one of two
ways. It verifies the token itself, against QAuth's JWKS, or it asks QAuth at
`POST /oauth/introspect`
([Token introspection](/integrate/oauth-flow/#token-introspection-rfc-7662)).
The choice decides the **revocation window**: how long a token that QAuth has
revoked, or whose account it has disabled, still works at that server.

QAuth's standard is to use both, by what the operation does.

## The rule

| Operation                                                                                  | Check                                                                                      | Revocation window                                           |
| ------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------ | ----------------------------------------------------------- |
| A read                                                                                     | Verify the JWT locally: signature against the JWKS, `iss`, `aud`, `exp`. No call to QAuth. | The token's remaining lifetime                              |
| A write, or an action that cannot be undone (it deletes, sends, pays, grants or publishes) | Introspect before acting, with the answer cached [as below](#the-introspection-cache).     | The cache: at most 60 seconds, never past the token's `exp` |

The resource server decides which of its operations are writes. When it is not
sure, it introspects.

A read takes no round trip, and its window is one QAuth already accepts for
every token it issues: a token lives for its lifetime. A write is where an
attacker with a stolen token does harm that outlasts the token, so a write
learns of a revocation within a minute.

## The windows today

A read's window is the access token's lifetime, which the realm and the client
set ([Clients → Token lifetimes](/operate/clients/#token-lifetimes)):

- `staging` and `production` clients: the realm's
  `tokens.accessTokenLifespanSeconds`, 900 seconds unless the realm changed it
  (`ACCESS_TOKEN_LIFESPAN` seeds it);
- `development` clients: the realm's
  `tokens.developmentAccessTokenLifespanSeconds`, 8 hours by default
  (`DEV_ACCESS_TOKEN_LIFESPAN`);
- a client with an `accessTokenLifespanSeconds` of its own: the shorter of its
  own and the realm's.

To shorten the window on reads, shorten the lifetime of the clients whose
tokens the resource server accepts. A cache cannot shorten it: a server that
verifies locally accepts the token until `exp`, whatever it caches.

### The window of an agent's token

With the Authority Tree on
([`AUTHORITY_TREE_ENABLED`](/operate/clients/#agent-clients-and-the-authority-tree),
off by default), an agent's token that carries
[`tree_id`](/integrate/agent-authorization/#the-tree_id-claim) lives at most **300
seconds**, or 900 for a `development` client, and shorter where the realm or the
client says so ([ADR-014](/reference/records/adr/014-agent-authority-tree/) §6). So a
server that verifies it locally takes a revoked one for that long at most. One that
introspects takes it for as long as it keeps the answer, as for every other token.

That is for a token that was ended: revoking one
[ends its agent and every agent below it](/integrate/agent-authorization/#end-an-agent-and-everything-it-started)
too. Where the approval gave the agent a refresh token, a withdrawn consent, the
revocation of that token and whatever else
[ends the approval](/integrate/agent-authorization/#when-the-approval-ends) end every
token of the tree. The access tokens of an ordinary client are not reached by those
([what a revocation reaches](/integrate/oauth-flow/#what-revocation-reaches)): they work
until they expire, also where they are introspected.

**A server that needs less asks its operator for a window of its own.** The operator
lists the server's resource indicator in
[`AGENT_RESOURCE_REVOCATION_WINDOWS`](/operate/configuration/), with the seconds after
a `|`, from 10 to 900, or 300 without them:

```bash
AGENT_RESOURCE_REVOCATION_WINDOWS="https://api.example.com/payments|60 https://api.example.com/notes"
```

Every token of a tree whose `aud` names the resource then lives at most that long, in
`development` too. Before you list one:

- **Write it exactly as the token's `aud` has it**, a slash at the end included. The
  server does not start with an entry that is no absolute URI, has a fragment, is the
  audience of one of QAuth's APIs (`urn:qauth:aud:`), comes twice or has another
  number. It cannot tell that an entry matches no token: read the `aud` of one.
- **It shortens the agent's own token too**, when that names the resource, and with it
  every token the agent makes of it, for other resources as well. The agent then
  renews that often: with a window of 60 seconds at least once a minute, for itself and
  for each agent it started.
- **It is for tokens with a `tree_id` alone.** Every other token that names the
  resource keeps the lifetime of its client: an ordinary client's, any agent's while the
  Authority Tree is off, and with it on also an agent's
  - from an approval before you turned it on, for as long as the agent refreshes that
    grant;
  - from a device's approval, an administrator's consent, `client_credentials` or the
    JWT-bearer grant.

  If you promise the window for those too, shorten
  [that client's lifetimes](/operate/clients/#token-lifetimes). An ID-JAG made from a
  token of a tree keeps its own lifetime too, and the server that takes it decides how
  long its token lives.

- A window never makes a token live longer: one of 900 does nothing in `production`,
  where a tree allows 300.

A token issued before you add an entry keeps its lifetime.

## The introspection cache

A resource server may cache an introspection answer. The rule:

- An answer is cached for **at most 60 seconds**, and **never past the
  token's `exp`**: the entry lives for the shorter of 60 seconds and the
  token's remaining lifetime.
- The cache is keyed by the token, stored as a hash, never by `sub` or
  `client_id` alone: two tokens of one user are two entries.
- An `active: false` answer may be cached the same way. It only refuses, so
  caching it can refuse for longer but never accept.
- An error is not an answer. When QAuth does not answer, or answers `429` or
  `5xx`, the write is refused. The server does not fall back to local
  verification for a write, because that would stretch the write's window to
  the token's lifetime without anyone deciding it.

So a write sees a revocation within 60 seconds of it, and the server asks
QAuth about each token at most once a minute.

## The introspection budget

QAuth counts introspection calls per resource server: each authenticated
client has a budget of its own, whatever address it calls from, and one
resource server's calls never spend another's. The budget is
`INTROSPECT_CLIENT_RATE_LIMIT` requests (600 by default) per
`INTROSPECT_RATE_WINDOW` (60 seconds), or the client's own
`introspectionRateLimit`, which an operator sets through the
[admin API](/operate/clients/#the-introspection-budget)
([Configuration](/operate/configuration/)). A call past it is refused with
`429` and a `Retry-After` header, for that client only, before its secret is
checked. Only a call that authenticates as the client spends its budget. An
address with `INTROSPECT_CLIENT_RATE_LIMIT` such refusals in a window has its
further calls refused before their body is read. An address may also have at
most 500 calls whose body is still arriving, per server process.

Per realm and client address, QAuth counts only the calls it refuses as
malformed and those whose client authentication fails: `INTROSPECT_RATE_LIMIT`
(30 by default) per window. Past that count, every introspection call from the
address is refused with `429` before its body is read, until the window ends. A
resource server whose calls are right is never counted there, but it shares the
refusal with the callers that fail behind the same address.

A client that registered itself through dynamic client registration and
authenticates with a secret also counts per address: all such clients of one
address share `INTROSPECT_RATE_LIMIT` calls per window. To give a resource
server that registered itself a full budget, set its `introspectionRateLimit`,
or have it authenticate with `private_key_jwt`.

Size a resource server's budget for the calls its guards make in a window,
with headroom. With the cache below, each guard process asks about a token
at most once a minute, but every process that introspects as the client
spends the same budget: two processes that each see the same 300 tokens make
600 calls. A process asks again about a token whose answer it dropped to stay
within its 1,000 answers, and every time with `introspectionCacheTtlMs: 0`.
So a budget of 600 covers 600 distinct tokens a minute for one process that
sees at most 1,000 at a time; multiply by the processes. The budget is the
server's own, so the tokens its callers present still spend
it: a caller holding more distinct real tokens for the server than its budget
in a window can make its introspection refuse, which the guard answers with
`503`, failing closed.

`@qauth-labs/resource-guard` runs either check: `validationMode: 'jwt'` for
reads and `validationMode: 'introspection'` for writes. In `introspection`
mode it verifies the bearer locally first, so a token QAuth never signed is
refused without an introspection call, and it caches the answers by the rule
above:

- Each answer is kept under the SHA-256 of the token's signing input (its
  header and payload), once the guard has verified the signature itself. Where
  it has not, because the JWKS cannot be fetched or `introspectionLocalCheck`
  is `false`, the key is the SHA-256 of the whole token. The guard's own
  verification refuses a JWT whose parts are not written in canonical base64url.
- An answer is kept for at most `introspectionCacheTtlMs` (60,000 milliseconds by default, and at most
  that; `0` keeps nothing), and never past the token's `exp`. An active
  answer without a numeric `exp` is not kept.
- An `active: false` answer is kept the same way; a failed call, a `429` or
  a `5xx` is not.
- Concurrent checks of one token share one call. A guard process keeps up to
  1,000 answers and drops the oldest first.

A server that wants a shorter window sets `introspectionCacheTtlMs` lower;
one that caches in its own code does it by the same rule.

## What the answer says of an agent's token

With the Authority Tree on
([`AUTHORITY_TREE_ENABLED`](/operate/clients/#agent-clients-and-the-authority-tree),
off by default), an agent's token that carries
[`tree_id`](/integrate/agent-authorization/#the-tree_id-claim) is active only
while QAuth's ledger of these tokens says so. Once its row there is revoked, or
when it has none, the answer is `{ "active": false }`.

Your server is answered about a token only when every value of its `aud` is one of
your server's own. The token an agent that may start others gets from its approval,
or by a refresh, also names those agents
([why](/integrate/agent-authorization/#the-agents-an-agent-may-start)), so the
answer about it is `{ "active": false }`. That is meant: such a token is not for a
resource server. The agent exchanges it for one that names your server alone.

The answer about an active one also names where the token comes from: `tree_id`,
its `jti`, its `act`, and `qauth_delegation` with its node, its depth and the
tokens above it
([API reference](/integrate/api-reference/#introspection-response-post-oauthintrospect-200-ok)
has every member). Write them to your audit log, and you can later say which
agent did something, in which tree, and through which agents it got there. When the
person gave access to
[an agent of their own](/integrate/agent-authorization/#name-the-persons-own-agent),
`qauth_delegation.agent` names it, by its `id` and its handle. Log the `id`: the owner
can change the handle.

- **`chain` and `act` are for audit and display, never for an access decision.**
  Decide by the token's `scope`, `aud` and `sub`.
- **They do not match by position.** `chain` has an entry for each token, root
  first. `act` names actors, newest first, and the two can differ in length: only
  another type of agent adds an actor, while every token adds an entry. An agent
  that narrows its token, and one that starts an agent of its own type, adds an
  entry alone ([the shape of `act`](/integrate/agent-authorization/#the-act-claim-shape)).
- **A refreshed root starts the chain.** When an agent refreshes the first token
  of its tree and then makes a token of it, the chain of that one starts at the
  refresh. Two tokens of one tree may so have chains that start at different
  tokens: compare `tree_id`, not the first entry.

The answer to you names no key of a token above, and no scope of one. Only an agent of
the same tree is told those, when it
[proves which one it is](/integrate/agent-authorization/#see-the-key-and-the-scopes-of-each-token-above-yours).

If your server's client is itself an agent, do not pass on the `Authorization: DPoP` and
`DPoP` headers of the request you ask about. QAuth would take them for your own proof, and
answer `401`. From a client that is no agent it ignores them.

It also has `authorization_details` when the person approved the agent for
certain actions at certain places
([what an agent asks for](/integrate/agent-authorization/#say-what-the-agent-is-going-to-do)),
or when an exchange named a part of them for the token
([what an exchange passes on](/integrate/agent-authorization/#name-what-each-new-token-may-do)).
The token itself carries the same. QAuth checks neither its `actions` nor its
`locations` when the agent calls you: a resource server that knows them may hold
the agent to them, beside `scope` and `aud` and never in their place.

**If you hold agents to the member, refuse a token that has `tree_id` and no
`authorization_details`.** It was approved with none, or it came from an
exchange that named none: an agent can exchange its own token and get
one without the member, with the same `scope` and `aud`.

Show `purpose` and `task` as the agent's own words, and
decide nothing by them. `caused_by` is QAuth's: the `jti` of the token that
started the agent, which the `chain` has too. It is for audit, and says nothing of what
the agent may do.

## Signals shorten the window

With the [SSF transmitter](/operate/ssf-transmitter/) on (experimental, off
by default), a resource server that runs a receiver hears of an end before its
window runs out:

- CAEP `session-revoked`: a sign-out, a session an operator ended, a refresh
  family the replay policy revoked, and the end of an agent's tree or of a part of one;
- RISC `account-disabled`: an account disabled.

**An agent's tree is named, so end that alone.** The event of one has the person and, as the
`session` of its subject, the `tree_id` that every token of the tree carries: drop what you
cached for the tokens with that `tree_id`, and refuse them. The event of a part of a tree has
a `jwt_id` instead, which names one token of the agent that ended: refuse the token with that
`jti`, and each token whose `qauth_delegation.chain` at introspection names it. The rest of
the tree goes on. Keep the `jti`s of a chain beside the answer you cache, or you cannot tell
which ones to drop. A server that only verifies tokens itself sees no chain: for the agents below
the one that ended, it waits until their tokens expire.

On any other, the server drops its cached introspection answers for the subject
and, on reads, refuses the subject's tokens issued (`iat`) before the event's
`event_timestamp`. An access token of an ordinary app carries no session
id, so the subject is the finest key the server has. A client whose own session is still live
gets a new token by refreshing it, and so does an agent whose person signed out, which
[goes on](/integrate/agent-authorization/#when-the-approval-ends).
[SSF events](/reference/ssf-events/) lists each mapping and the streams it
reaches.

The signals shorten the window; they do not set it. A receiver that misses an
event, or runs none, still has the windows above.

## What QAuth records

QAuth records introspections as user events in its event store
([Events](/reference/events/)):

- `token.introspection_failed` is recorded every time QAuth refuses an
  introspection. Its `reason` says why: `authority_tree_token_revoked` and
  `authority_tree_token_unknown` are the two of
  [an agent's token](#what-the-answer-says-of-an-agents-token). They can also be of the
  token by which an agent
  [proves which one it is](/integrate/agent-authorization/#see-the-key-and-the-scopes-of-each-token-above-yours),
  which was then answered `401`. `authority_tree_key_mismatch`, `token_of_another_client`
  and every reason that starts with `dpop_` are of that proof alone.
- `token.introspected` is recorded **once per token and introspecting
  client**, at that client's first introspection of the token. A repeat while
  the token lives records nothing. Another resource server introspecting the
  same token records its own. When the token has no `jti` or `exp`, or Redis
  does not answer, the event is recorded as before, at every call.

So the events a deployment keeps grow with the tokens its resource servers
check, not with their calls.

Both are user events, kept for the realm's user event retention, 90 days by
default, and then deleted by the `event-retention` job
([Observability → Event retention](/operate/observability/#event-retention)).

The `audit_logs` table holds what QAuth recorded before 0.2. Nothing writes to
it since then. Migration 0031 copied its rows into `events`, where retention
deletes them like any other user event, so for history older than the
retention `audit_logs` is the only copy. QAuth 1.0 drops the table
([#1224](https://github.com/qauth-labs/qauth/issues/1224)). An operator who
needs that history exports the table before upgrading to 1.0, for example with
`pg_dump --table=audit_logs`.

## See also

- [ADR-014](/reference/records/adr/014-agent-authority-tree/) §6: the
  revocation window as a policy parameter, and what a resource server's cache
  adds to it.
- [Token introspection](/integrate/oauth-flow/#token-introspection-rfc-7662):
  the request and its answer.
- [Accounts → What disabling does](/operate/accounts/#what-disabling-does): what a
  disabled account's tokens can still do, and where.
