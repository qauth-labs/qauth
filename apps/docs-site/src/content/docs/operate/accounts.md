---
title: Accounts
description: How an admin lists, invites, edits, disables and enables accounts through the admin API, how to disable a user account and enable it again with the operator tool, what disabling ends at once and for good, what suspending a client or disabling a realm ends, how an operator verifies an account that cannot confirm its address, what ends an unclaimed account, how an admin deletes an account, and what goes when a person deletes their own.
sidebar:
  order: 13
lastVerified: '2026-12-25'
---

An operator disables an account to stop whoever holds it, for example after
the account was taken over: through the admin API
([Manage accounts through the admin API](#manage-accounts-through-the-admin-api)),
or with the operator tool, which talks to the database directly, where no
admin API is set up. An admin also lists, invites and edits accounts through
the admin API. An operator also verifies an account that cannot confirm its address
([Verify an account](#verify-an-account)): through the admin API, or on the
server host where no admin API is set up. An admin deletes an account through
the admin API ([Delete an account](#delete-an-account)), and a person deletes
their own, unless the realm switches that off
([When a person deletes their own account](#when-a-person-deletes-their-own-account)).

## What disabling does

A disabled account cannot sign in and is issued no token. Everything it
already holds stops working at its next use:

- its browser sessions: the hosted pages send the browser to sign-in;
- its refresh tokens and authorization codes: `/oauth/token` answers
  `invalid_grant`;
- its access tokens: introspection reports them inactive, `/oauth/userinfo`
  answers `401`, and the developer API and token exchange refuse them.

The tool ([Disable or enable an account](#disable-or-enable-an-account)) and
the admin API's `users.disable` also end what the account holds at once, in the transaction that disables
it, rather than at its next use:

- every live browser session of the account ends. Each is recorded as a
  `user.session_revoked` event, which the
  [SSF transmitter](/operate/ssf-transmitter/) sends as a CAEP
  `session-revoked` naming the session. Each client a session signed in to
  that registered a back-channel logout URI is sent a logout token;
- every live refresh token of the account is revoked, as `account_disabled`;
- every authorization code of the account not yet redeemed is spent.

Neither reaches the access tokens already issued. Each stays valid until it
expires (15 minutes by default) unless it is revoked by value, at
`/oauth/revoke`, by a replay of the grant it came from, or with the
[agent](/integrate/agent-authorization/#end-an-agent-and-everything-it-started) it belongs to. QAuth's own endpoints
refuse one all the same, as above. A resource server that verifies access tokens
itself, without introspection, accepts one until it expires, unless it acts on
the account's signals: `account-disabled` and the `session-revoked` of each
session ([Token checks at resource servers](/operate/token-checks/)).

The account keeps its credentials, consents and clients. Signing out still
works.

The rule that refuses what the account held at its next use stays the
authority: it also refuses what is issued while the disabling transaction is
still open, which that transaction does not see, and what an account disabled
by hand holds. An `UPDATE` by hand ends nothing at once and records nothing,
so no receiver hears of it ([Disable or enable an account](#disable-or-enable-an-account)).

## After a takeover

Disabling ends what the account holds, not what whoever took it changed or
added. Enabling the account gives that back with it. So give an account that
was taken over back in this order:

1. Find what the account did since the takeover. Its events name it, such as
   `wallet.linked`, `client.created`, `client.secret_rotated`,
   `client.secret_added` and `api_key.created` ([Events](/reference/events/)):

   ```sql
   SELECT to_timestamp(time / 1000.0) AS at, type, subject_type, subject_id, client_id
   FROM events
   WHERE actor_id = '<user id>' AND time >= <takeover time, epoch ms>
   ORDER BY time;
   ```

2. Remove every credential added since the takeover, such as a linked wallet.
   List the account's credentials and delete those you did not expect:

   ```sql
   SELECT id, provider_type, to_timestamp(created_at / 1000.0) AS added
   FROM user_credentials
   WHERE user_id = '<user id>'
   ORDER BY created_at;

   DELETE FROM user_credentials WHERE id = '<credential id>';
   ```

3. Suspend every client the account created since the takeover, and every
   client whose secret it rotated, to which it added a secret beside the one
   the owner holds, or to which it added an API key. A client lives on while
   its developer is disabled, and its secrets and keys with it:

   ```sql
   SELECT c.client_id, to_timestamp(c.created_at / 1000.0) AS created
   FROM oauth_clients c
   WHERE c.developer_id = '<user id>'
   ORDER BY c.created_at;

   SELECT c.client_id, s.label, to_timestamp(s.created_at / 1000.0) AS added
   FROM oauth_client_secrets s
   JOIN oauth_clients c ON c.id = s.client_id
   WHERE c.developer_id = '<user id>'
   ORDER BY s.created_at;

   SELECT c.client_id, k.name, to_timestamp(k.created_at / 1000.0) AS created
   FROM api_keys k
   JOIN oauth_clients c ON c.id = k.client_id
   WHERE k.developer_id = '<user id>' AND k.revoked_at IS NULL
   ORDER BY k.created_at;
   ```

   ```bash
   DATABASE_URL=postgresql://qauth:pw@db:5432/qauth \
     pnpm nx run infra-db:db:suspend-oauth-client -- '--realm=<realm name>' '--client-id=<client_id>'
   ```

   Keep the single quotes: a `client_id` may be a URL its owner chose, and your
   shell reads what is not quoted. Write a single quote inside the value as
   `'\''`, or suspend the client in the admin console.

   Once the owner has signed in again, they replace the secret, every other
   one retired at once, the one added since the takeover included
   (`POST /developer/v1-rc.1/clients/{clientId}/regenerate-secret`, whose
   default retires them), and revoke the keys
   (`DELETE /api/clients/:clientId/api-keys/:keyId`) through the developer
   API, or delete a client they did not create. Then lift the suspension of
   the clients they keep, with `--lift`.

4. Enable the account last, with the owner at hand, and replace its password at
   once. Until then the old password signs in, and a disabled account can
   neither ask for a reset nor open a reset link.
   [Copy a reset link](#manage-accounts-through-the-admin-api)
   (`users.links.copy`) and give it to the owner. The approval it needs can only
   be asked for once the account is enabled, so where the realm wants a second
   admin's, have them at hand too. Without the admin API, the owner uses "Forgot
   password?" on the sign-in page, which mails a code: only when the mailbox is
   theirs alone.

   For an account that holds an admin grant, `users.links.copy` answers `409`.
   Once it is enabled, `admins.credentials.update` removes its passkeys,
   authenticator apps and recovery codes and issues a new enrolment link
   ([Admins](/reference/admin-api/#admins-admin-roles-and-service-accounts)).
   If it has a password too, its owner replaces that with "Forgot password?".

   The new password ends every session and refresh token of the account. It
   does not remove a passkey, an authenticator app, a linked account or a client
   that whoever knew the old password added meanwhile: repeat steps 1 to 3 for
   the time since you enabled the account.

## Enabling an account again

Enabling an account lets its holder sign in again. It does not bring back what
was issued before the account was disabled: every browser session, refresh
token, authorization code and access token from before stays refused, whether
or not anyone used it while the account was disabled. Whoever held one,
the account's owner or someone who took it, must sign in. A refresh token
counts from the start of its family, the code exchange or sign-in that issued
its first token, so a rotation does not make it newer; an authorization code
counts from the sign-in behind it. An access token from before cannot sign the
owner out of the sessions started since.

The account records the time it was last disabled, `users.not_valid_before`
(epoch milliseconds, from the database's clock). Disabling sets it to the
time the disabling transaction commits: until then the account still reads as
enabled, and what it is issued meanwhile counts as issued before. The time is
taken just before the commit, so a commit that then waits, for a synchronous
standby for example, leaves the account readable as enabled a little longer
than the time says. Enabling
never clears it, and the database refuses an update that clears it or moves
it back. A session or token issued up to one second after that time counts
as issued before it, and an access token, whose issue time is kept to the
whole second, up to two seconds after. The margin allows for times kept to
the second and for a skew between the auth server's clock and the database's
of less than a second. Nothing is issued to a disabled account, so the margin
only matters for an account enabled again within those seconds.

Keep every auth server node's clock and the database's synchronised, for
example with NTP. A browser session's issue time is the node's clock, and the
disablement's time the database's: on a node whose clock runs more than a
second ahead of the database, a session issued just before the disablement
counts as issued after it, and survives the account being enabled again.

An ID-JAG assertion (the `jwt-bearer` grant) carries the issue time of the
identity provider that signed it, whose clock may run up to
`ID_JAG_CLOCK_SKEW_LEEWAY` (60 seconds by default) ahead of QAuth's, as its
validation allows. It counts as issued that much before its `iat`: an
assertion issued within that leeway after the disablement is refused too.

The margin bounds what slips through. A sign-in or a code exchange takes the
issue time of the session or the refresh family it starts before it reads
the account, so one whose read came before the disabling commit counts as
issued before it. An access token is signed after that read: one whose request
read the account as enabled before the commit, and was signed more than two
seconds after the time, survives the account being enabled again, until it
expires. A commit that waits more than a second for a synchronous standby
has the same effect on what is issued meanwhile. A database superuser or the
owner of the `users` table can turn the triggers off; QAuth does not guard
against them.

### Accounts from before the upgrade

Migration 0044 adds the column. An account that is disabled when it runs was
disabled at a time nothing recorded, so it gets the time of the migration:
nothing is issued to a disabled account, so everything it holds is older, and
stays refused once the account is enabled.

An account that was disabled and enabled again before the upgrade gets no
time: the migration finds it enabled, and nothing recorded that it was ever
disabled. The previous release brought back every browser session and refresh
token that nobody used while it was disabled, and they keep working after the
upgrade. For each account you enabled again after a takeover before
upgrading, once every node runs this release, disable the account with the
tool (`db:disable-user`), take the steps of [After a takeover](#after-a-takeover),
and enable it again (`db:disable-user --enable`). Disabling records the time
now and ends every session and token the account holds: whoever holds one,
its owner included, signs in again.

During a rolling upgrade, a node of the previous release still checks only
whether the account is enabled. Once the account is enabled again, such a node
accepts the account's old browser sessions and access tokens. Nodes of this
release refuse the refresh tokens it rotates from an old family and the codes
it mints from an old session. But from an old session it can also run a whole
code exchange, and the new refresh family that starts works at every node
until it ends, as does any access token such a node mints until it expires.
Enable an account that was disabled for a takeover only after every node runs
this release.

## Disable or enable an account

Find the user's id. For a password account, by the address it signs in with:

```sql
SELECT c.user_id
FROM user_credentials c
JOIN realms r ON r.id = c.realm_id
WHERE r.name = '<realm name>'
  AND c.provider_type = 'password'
  AND c.external_sub = lower('<address>');
```

From a checkout of the release you run, with dependencies installed, on a host
that holds the database credentials:

```bash
DATABASE_URL=postgresql://qauth:pw@db:5432/qauth \
  pnpm nx run infra-db:db:disable-user -- '--realm=<realm name>' '--user-id=<user id>'
```

Add `--enable` to enable the account again. The tool changes the account and
writes the event in one transaction; a disablement ends in it what the account
holds ([What disabling does](#what-disabling-does)). It prints how many
browser sessions it ended, and the time before which sessions and tokens stay
refused. It changes nothing for an account that is already in the state you
ask for, or for a realm or a user it does not find, and says so. Enabling
ends nothing.

| Event                                                                            | When                                                       |
| -------------------------------------------------------------------------------- | ---------------------------------------------------------- |
| [`user.disabled`](/reference/events/#userdisabled-v1-rc0) (`warning`)            | The tool disabled an account                               |
| [`user.session_revoked`](/reference/events/#usersession_revoked-v1-rc0) (`info`) | The disablement ended one of its sessions, one per session |
| [`user.enabled`](/reference/events/#userenabled-v1-rc0) (`info`)                 | The tool enabled it again                                  |

All three are admin events, in the realm's hash chain, with the
operating-system user who ran the tool as the actor. The
[SSF transmitter](/operate/ssf-transmitter/) sends them as RISC 1.0
`account-disabled`, CAEP 1.0 `session-revoked` (naming the session) and RISC
1.0 `account-enabled` to each stream that requested them and has the user as
a subject ([SSF events](/reference/ssf-events/)). Each client sent a logout
token for an ended session has its own `user.client_session_ended`.

`UPDATE users SET enabled = false WHERE id = '<user id>'` by hand disables the
account just as well, and the database records the time the same way, so
everything the account holds is refused at its next use. But it ends nothing
at once, no event is written and no signal is sent: a receiver acting on
signals does not hear of it, and the account's refresh tokens stay unrevoked
rows until they expire. Use the tool.

## Manage accounts through the admin API

The admin API serves a realm's accounts under
`/admin/v1-rc.0/realms/<realm id>/users` ([Admin API](/reference/admin-api/#accounts)).
Every call reads and writes the realm it names: an account of another realm
answers `404`, as an unknown one does.

**List and read** (`users.list`, `users.get`; `users.read`, which every
built-in role holds). The list is newest first, a page at a time: read on with
the page's `nextCursor`. `q` searches the first and last name, the address a
password signs in with, the address an invitation went to, and the account id;
`enabled`, `attribute` (with `attributeValue`), `role`, `credentialType`,
`createdAfter`/`createdBefore` and `lastSignInAfter`/`lastSignInBefore`
narrow it. The search finds accounts for an admin: QAuth never matches,
merges or looks up an account by an address, and two accounts may hold one.
An account shows its credentials (each one's type, whether it is the primary
identity or disabled, a password's address, and, in `importedHashFormat`, the
format of a PBKDF2 hash [an import](/operate/importing-users/) took over and no
sign-in has replaced yet; never a hash, a key or a secret), its live set-up or reset link (never the link itself) and, read
alone, its recovery codes (when issued and how many are unused, never a code)
and its attributes. Its
`ETag` is the version a change names in `If-Match`; a sign-in does not move
it.

**Invite** (`users.create`; `users.write`). No admin sets a password: the
account is created with no credential.

```http
POST /admin/v1-rc.0/realms/<realm id>/users
Content-Type: application/json

{ "firstName": "Grace", "lastName": "Hopper", "email": "grace@example.com" }
```

With an `email`, one invitation mail goes to that address, and to no other,
once the account is created. Its set-up link works once and for 72 hours. The
link is in no answer, event, audit row or log line, and the database keeps
only a hash of it. Leave `email` out for an account with no address, such as
one that will sign in with a passkey alone: no mail is sent. A realm that
cannot send mail refuses an `email` with `409`, and so does an `admin` node
whose roles are split from `api`: the `admin` role may not decrypt a stored
secret, so it cannot open the realm's SMTP password or Resend key.

The set-up link is `<issuer>/auth/pass?pass=<token>`, on the realm's own host.
It opens the hosted page that sets the account up: a password, whose sign-in
address is the one the link went to, and a passkey while passkey sign-in is on
(`WEBAUTHN_ENABLED`). Opening the link spends nothing, so a mail gateway that
opens it first leaves it working; storing the password or the passkey spends
it, once. A mailed link proves the address, so no code is mailed. The person
is not signed in by the set-up: the page goes on to a sign-in, where
they sign in with what they set up. A link that was used,
expired, replaced or damaged, or whose account was disabled or holds an admin
role, opens one page that says the link is no longer valid; so does a mailed
set-up link of an account that holds a passkey already. A link copied with `users.links.copy` opens the same page, but proves
no address itself: unless a mailbox proved the address before, where the
realm requires a verified account, the first sign-in with its password asks
for a code sent to the address. The step is the Interaction API's
`account_setup` ([reference](/reference/interaction-api/)); setting the
account up records `user.account_set_up`.

The link of an account that holds a password resets it, on the same path: the
page asks for a new password (the `new_password` step with the purpose
`reset`), checked by the same policy and breach list. Saving it replaces the
password as a self-service reset does: every session and refresh token of the
account ends, so does every sign-in in progress, the account is told at its
address, and `user.password_reset` is recorded; the link is spent in the same
transaction. A passkey or an authenticator app the account holds stays. A
copied reset link works whatever the account holds, since whoever an admin
handed it to chooses how the account signs in, and proves no address. A
mailed reset link works only while the account holds no passkey and no
authenticator app (ADR-017 Decision 8: a mailbox never stands in for them);
otherwise it opens the page of a link no longer valid and is not spent.
Copy a link for such an account instead. The person is not signed in by the
reset either: they sign in with the new password next. An unused reset link
stops when the account's password is changed or reset another way, and any
unused link of an account stops when the account is disabled: send or copy a
new one after you enable it again.

**Edit** (`users.update`; `users.write`). A JSON Merge Patch of the first and
last name, with `Content-Type: application/merge-patch+json` and the
account's `ETag` in `If-Match`: a member sets the name, `null` clears it.
Apps receive the two, joined, as the [`name` claim](/integrate/oauth-flow/#the-name-claim)
until the person gives a [display name](/integrate/hosted-ui/#the-display-name) of
their own, which then takes their place.

**Disable** (`users.disable`; `users.write`). It only takes away, so it needs
no approval. Send it with the account's `ETag` in `If-Match` and no body. In
one transaction it disables the account and ends what it holds, as the tool
does ([What disabling does](#what-disabling-does)), and records
`user.disabled` and a `user.session_revoked` per ended session, with the
admin as the actor.

**Enable** (`users.enable`; `users.security`). Enabling gives the account's
credentials back their power to sign in, so it is a security operation, with
an approval ([security operations](/reference/security-operations/)). File
it with the account in `params`; the approver sees the account, that it is
disabled, and each credential with its identifier masked:

```http
POST /admin/v1-rc.0/realms/<realm id>/approvals
Content-Type: application/json

{ "operation": "users.enable", "params": { "userId": "<user id>" },
  "reason": "The person proved the account is theirs again." }
```

Once it is approved, send the enable with the account's `ETag` and the
approval:

```http
POST /admin/v1-rc.0/realms/<realm id>/users/<user id>/enable
If-Match: "<etag>"
QAuth-Approval: <approval id>
```

What was issued before the account was disabled stays refused
([Enabling an account again](#enabling-an-account-again)). It records
`user.enabled`.

**Send a link** (`users.links.send`; `users.write`). It mails a one-time
link to the account's own **contact address**: the address its password signs
in with, or for an account with no password the address its invitation holds.
It takes no address, and a body that names one is refused with `400`. For an
account with a password the link resets it; for any other it sets the account
up. It works once, for 72 hours, and replaces the account's earlier link. It
reaches only whoever a self-service reset reaches, so it is not a security
operation and needs no approval: it goes to a password's address only once a
mailbox proved it, and to an invitation's address only while the account holds
no credential, where it repeats the invitation. Any other address, a disabled
account, an account with no contact address and a realm that cannot send mail
from this server are refused with `409`: copy a link instead.

**Copy a link** (`users.links.copy`; `users.security`). For a person who cannot
read the contact address: the link is in the answer once, for 60 minutes
unless `expiresInMinutes` says otherwise (5 to 1440), and in no later read,
event, audit row or log line. Hand it to the person yourself. It replaces the
account's earlier link, and the account is told at its contact address.

**Change the address** (`users.identifiers.update`; `users.security`). A `PUT`
of `{ "email": "<address>" }` to `…/users/<user id>/identifiers`. For an
account with a password, the password signs in with the new address, which
counts as unconfirmed until its mailbox proves it: where the realm requires a
verified account, the next sign-in on the hosted pages asks for a code sent to
it first, and [verifying the account](#verify-an-account) attests it instead.
An account whose old address was proved stays the person's: until the new one
is proved, no password reset reaches it, and no proof of the new mailbox
[ends it](#unclaimed-accounts). If the person has lost the password too, copy
a reset link for them.
Any link, and every sign-in or reset in progress, stops working. For an
account with no password, a new set-up link goes to the new address. The old
address is told. An address another account's password signs in with is
refused with `409`. The approver sees the new address whole, and the old one
masked; the approval keeps both so for [90 days](/operate/observability/#approval-retention).

**Remove a credential** (`users.passkeys.delete`, `users.totp.delete`,
`users.recoveryCodes.delete`, `users.linkedAccounts.delete`;
`users.security`). A `DELETE` of `…/passkeys/<credential id>`, `…/totp`,
`…/recovery-codes` or `…/linked-accounts/<credential id>`, an upstream identity
or a wallet binding. Unlike the person's own removal, it does not refuse the
account's last way in: the person sets the account up again through a link.
As a disablement does, it spends the account's unredeemed codes, revokes its
refresh tokens and ends every session, each with a `user.session_revoked`;
every sign-in in progress stops at its next round once the change committed
(a stop that cannot be written is logged, and a sign-in under way may then
finish), and the account is told. A notice the realm cannot mail is logged. An access token
already issued works until it expires. No admin operation links an account to
an upstream or wallet account.

**Link an enterprise subject** (`users.idJagSubjects.create` and
`users.idJagSubjects.delete`, `users.security`; many at once with
`idJagSubjects.imports.apply`, which needs `users.read` and `users.security`,
after its dry run `idJagSubjects.imports.plan`, which needs only `users.read`
and no approval, as it changes nothing). The one link an admin
makes: an enterprise identity provider's issuer and `sub`, which the
`jwt-bearer` grant redeems an ID-JAG for as the account
([Linking enterprise subjects to accounts](/operate/docker/#linking-enterprise-subjects-to-accounts)).
Nobody signs in with it: it is never the account's last way in, and neither a
link nor an unlink ends a session. The account is told, and records
`user.id_jag_subject_linked` or `user.id_jag_subject_unlinked`.

Each of these but the send and an import's dry run is a security operation,
filed and approved as an enable is; where the realm's mandatory set lists the
operation, a second admin approves, and without one it is refused. An
import's apply needs one also where the set lists
`users.idJagSubjects.create`. Each records its event on the
account (`user.setup_link_issued`, `user.identifier_changed`,
`user.credential_removed`, `user.recovery_codes_removed`,
`user.upstream_unlinked`, `user.wallet_unlinked`) with the admin as the
actor; the last two also record what a person removes in the account console,
with the person as the actor. Deleting an identity provider, or pointing it at
another issuer or key set, unlinks every account linked to it and records
`user.upstream_unlinked` on each
([Identity providers](/reference/admin-api/#identity-providers)). That mails
nobody and ends no session, and an account left with no way to sign in needs a
set-up link. An account that holds an admin grant is refused with `409`: an admin's
credentials change through `admins.credentials.update`.

A change of an account but a send answers `428` without `If-Match` and `412`
when the account changed since you read it. A service account's account is refused
with `409`, for every change: it is managed through its own path
([Service accounts](/operate/service-accounts/)). An account that holds an
admin grant is refused with `409` by a disable or an enable: an admin is
switched through the admin operations, under the two-admin rule. Disabling an
account already disabled, or enabling one already enabled, changes nothing
and answers it as it is.

**Require an action at the next sign-in** (`users.requiredActions.add`,
`users.requiredActions.delete`, `users.write`; `users.requiredActions.list`,
`users.read`). An admin requires of an account what it must do at its next
sign-in: choose a new password (`update_password`), set up an authenticator
app (`setup_mfa`) or register a passkey (`setup_passkey`).

```http
POST /admin/v1-rc.0/realms/<realm id>/users/<user id>/required-actions
Content-Type: application/json

{ "action": "setup_mfa" }
```

The sign-in asks for it after every factor the account's sign-in needs and the
verification of its address, and before the offer of a passkey: a new
password after the password and any second factor (on an account whose only
factor is its password, after a code mailed to its address), the
authenticator app's set-up, or a passkey registration with no skip. A person
with no usable second factor sets one up, and is never asked for a code in its
place. An account that holds a usable authenticator app or a passkey has done
`setup_mfa`, and one that holds a passkey has done `setup_passkey`: the
sign-in clears it and asks nothing. An action leaves the account's list once
the person has done it. A new password asked for this way ends the account's
other sessions, its refresh tokens and its unused reset link, as any change of
the password does, and the sign-in goes on. The current password is not taken as
the new one. A sign-in on a client that cannot show the step, such
as the first-party login endpoint's set-up, is sent to the hosted pages.

A required action adds a duty and takes no protection away, so it is a write:
no approval, no `If-Match`. Requiring an action the account owes already keeps
the first request and answers `changed: false`. The list shows each action
once, with who asked first (an admin, or the person reporting a sign-in that
was not theirs) and when; an action an admin asked for that the person then
reported too is listed as reported. Clearing one an admin asked for answers `204`; an
`update_password` the person asked for is cleared only by a new password
(`409`). `complete_profile` shows the person the
[profile details](/integrate/hosted-ui/#the-profile-details) that are theirs to
edit, with what the account has, last in the sign-in; it is refused with `409`
until the realm's user profile schema has a field the person edits.
`setup_passkey` is refused while the server signs in with no passkey
(`WEBAUTHN_ENABLED` off): no sign-in could register one. Turning
`WEBAUTHN_ENABLED` off while accounts owe `setup_passkey` stops their sign-ins
at that step until it is cleared or passkey sign-in is on again. An account that holds an admin grant, and a service account's,
are refused with `409`. Each add and clear writes an admin audit row of the
realm, with the action before and after it.

**For every member of a group** (`groups.requiredActionJobs.create`, which
needs `users.write` and `groups.read`). The call answers `202` with a job and
its address in `Location`; the job asks the action of each member who does
not owe it yet, in batches after the call, and
`groups.requiredActionJobs.get` reads how many members it read, asked, found
owing already and skipped (a service account's account, or an admin's), and
whether it runs, completed or failed. Run again, it adds nothing it added;
asked while the same job runs, the call answers that job. A job that stopped
with its node (a restart, a crash) is taken over by the next call from where
it stopped, once no batch moved it for a minute. A group of another realm is
`404`. Each call writes one admin audit row, naming its job and group.
An account that joins the group while the job runs is asked too; one that joins
once it has completed is not, so call it after an
[import](/operate/importing-users/) has ended.

During a rolling upgrade, a node of the previous release has none of these
operations: replace the `admin` nodes before you use them.

## Clients and realms

An operator also switches off a client or a whole realm. Whether what it held
comes back when it is switched on again differs:

- **A suspended client** (`db:suspend-oauth-client`, or `clients.disable` of
  the admin API, [Clients](/operate/clients/#suspend-enable-and-delete)) is
  cut off for good, as a disabled account is, however it was suspended: with
  the tool, the admin API or by hand
  (`UPDATE oauth_clients SET suspended = true …`). Suspending it records when
  (`oauth_clients.not_valid_before`, the time the suspending transaction
  commits), and from then on QAuth refuses every refresh token, authorization
  code and access token the client was issued before that time, wherever it is
  presented: the token endpoint answers `invalid_grant`, introspection answers
  `active: false`, and userinfo, token exchange and the APIs that take the
  client's tokens refuse them. Lifting the suspension leaves the time as it
  is, so none of them comes back: the client's users sign in through it again.
  Their browser sessions are their accounts', not the client's, so a
  suspension does not end them, and a user still signed in gets a new code at
  once. The tool and `clients.disable` also revoke, in the suspending
  transaction, every refresh token the client holds (as `client_suspended`)
  and spend its authorization codes not yet redeemed; a suspension by hand
  leaves them to be refused at their next use (as
  `issued_before_client_suspension`). Each of the three ends the client's
  [nodes in Authority Trees](/operate/clients/#what-ends-the-nodes-of-a-client). Lifting the suspension with the tool or
  `clients.enable` revokes whatever of the client is still live. A credential
  issued within a second after the suspension (two for an access token, whose
  `iat` is in whole seconds) counts as issued before it, so one issued that
  soon after a lift is refused too. A suspension sends no Shared Signals
  event: neither CAEP 1.0 nor RISC 1.0 has one for a client, so a resource
  server that verifies the client's access tokens itself, without
  introspection, accepts them until they expire. A suspension by hand records
  no event either: use the tool or the admin API. The time is kept on the
  client's row, so deleting the client deletes it too: QAuth then accepts the
  client's access tokens until they expire, as it did before. Delete a
  suspended client only once they have.
- **A disabled realm** (`realms.disable`, or **Disable realm** on the realm's
  page of the admin console) is paused, not cut off, and records no time. While it is off,
  every request to its hosts is refused with `421`, so nothing of it is used.
  Enabling it again brings back every browser session and token of the realm
  that has not expired meanwhile, and no signal is sent either way. That is
  deliberate: disabling a realm takes the whole realm out of service for a
  while, for maintenance or a migration, say, and a cut-off there would end,
  with no way back, every session and token of every account and client of
  the realm. An operator who means to cut something off names it: disable the
  realm's accounts with the tool, or suspend its clients, as above. Both stay
  in force when the realm is enabled again.

## Verify an account

A realm that requires verified accounts (`accounts.requireVerifiedAccount`)
signs a password account in only once its address is confirmed, by the code
mailed to it. A deployment that cannot send mail, or an account whose mailbox
is gone, has another way: an operator verifies the account
([ADR-015](/reference/records/adr/015-agent-tree-hardening/), Decision 8, as
amended 2026-11-08). The verification:

- counts wherever QAuth asks for a verified account: signing in where the
  realm requires one, and owning an agent;
- claims the account if it is unclaimed: it is the operator's attestation, so
  another person's later mailbox proof of the address no longer ends the
  account;
- leaves `email_verified` as it is. The address stays unconfirmed, and QAuth
  asserts no address it did not confirm;
- does not open a password reset by mail while the address stays
  unconfirmed: the operator attested the account, not the address, so the
  mailbox's holder need not be the person verified. A reset code for it is
  answered as a wrong one;
- is recorded on the account with the operator who made it, and kept: an
  account an operator verified is not verified again;
- is refused for a disabled account, and for an account the realm does not
  hold (a deleted one).

### Through the admin API

`users.verify` is a security operation: it needs the permission
`users.security`, so a token with `qauth:admin:security`, and an approval,
whose filing needs `users.read` and `qauth:admin:read` too
([security operations](/reference/security-operations/)). File the approval
with the account in `params` and an empty body. The approver sees the
account, its credentials with the proof each holds, and the reason you give:

```http
POST /admin/v1-rc.0/realms/<realm id>/approvals
Content-Type: application/json

{ "operation": "users.verify", "params": { "userId": "<user id>" }, "body": {},
  "reason": "No mail transport; the owner confirmed by phone." }
```

Once it is approved, send the verification with the approval:

```http
POST /admin/v1-rc.0/realms/<realm id>/users/<user id>/verification
Content-Type: application/json
If-Match: *
QAuth-Approval: <approval id>

{}
```

It answers the verification, with you as `verifiedBy`.

`If-Match` is required: a call without it is refused with `428`. `*` acts on
the account as it stands. The account's `ETag`, as `users.get` answers it,
acts on it only as you read it: once the account changed, its name included,
the call is refused with `412` and changes nothing. Only a caller that may
read the account may name its `ETag`: it holds `users.read`, and its token
`qauth:admin:read`. Any other is answered `412` too. A deletion takes the
same two values, and [its example](#deleting-through-the-admin-api) sends the
`ETag`.

Whichever you send, the approval holds
only for the account as it stood when the approval was filed: when a
credential is added, removed or proved in between, it no longer matches, and
you file a new one. A disabled account, and one an operator already verified,
are refused with `409`.

### On the server host

A deployment with no admin API set up yet (no admin listener, or no admin
with a passkey to approve with) runs the migration runner's `verify-account`
command, on a host that holds the database credentials, as it runs the
[migrations](/operate/upgrades/):

```bash
docker compose run --rm migration-runner verify-account --realm <realm name> --user <user id>
```

The command runs only on a database whose migrations are all applied. It
records the verification and its event in one transaction, with the
operating-system user that ran it as the operator, and prints what it did.

| Exit | Meaning                                                                             |
| ---- | ----------------------------------------------------------------------------------- |
| `0`  | The account is verified now, or an operator verified it before (that is kept)       |
| `1`  | Migrations are pending: run the migration runner first. Nothing was changed         |
| `2`  | The arguments are wrong, or `DATABASE_URL` is not set                               |
| `3`  | The command could not run: the database unreachable, or the migrations unreadable   |
| `6`  | The realm holds no such account, there is no such realm, or the account is disabled |

| Event                                                                 | When                            |
| --------------------------------------------------------------------- | ------------------------------- |
| [`user.verified`](/reference/events/#userverified-v1-rc0) (`warning`) | An operator verified an account |

It is an admin event, in the realm's hash chain. Its `method` is `operator`
for `users.verify`, with the admin as its actor, and `operator_cli` for the
command, with the operating-system user as its actor.

During a rolling upgrade from 0.2, a node of 0.2 does not read the
verification: it still asks the account for its mailbox code. Verify accounts
once every node runs this release.

## Unclaimed accounts

An unclaimed account is a password account nobody has confirmed: its password
created it, nobody ever proved its address with a mailed code or link, and no
operator [verified](#verify-an-account) it. Anyone may have created it, the
address's owner or someone else. Its address belongs to whoever proves the
mailbox first ([ADR-017](/reference/records/adr/017-first-party-login/),
Decision 8; [#641](https://github.com/qauth-labs/qauth/issues/641)). An
account [imported from another provider](/operate/importing-users/) that had
not proved its identity is one too.

The first proof of the address's mailbox on the hosted pages ends the account:
the 8-digit code of a [registration](/integrate/oauth-flow/#registration-promptcreate)
of the address, or of a [password reset](/integrate/oauth-flow/#password-reset).
The person who proved it then sets a password, and once it passes the account is
ended, just before the new one is written. In one transaction, the end:

- ends every session of the account, and queues one back-channel logout token
  per session to every client it signed in to that has a back-channel logout
  URI, for the account's old `sub`;
- deletes the account and everything keyed to it: its credentials of every
  kind, recovery codes, consents, attributes, refresh tokens, unredeemed codes
  and sessions, and the clients and API keys it owns as a developer;
- keeps the account's audit rows, with its id;
- records `client.deleted` for each client it deleted and
  `user.unclaimed_ended`, which names the ended account and `successor`, the
  id of the new account. Shared Signals receivers get the end as RISC
  `account-purged` about the old account.

The person who proved the mailbox gets a new account with a new `sub`, never
linked to the old one. The realm's sign-up switch does not apply: a reset goes
on as a registration all the same. If the person leaves before the password
passes, nothing is ended: the old account stays as it was, and the next proof
of the mailbox ends it.

Some accounts are never ended this way, whatever their address's proof:

- an account an admin made, or one a wallet, a passkey or an upstream provider
  created, even when a password was added later;
- an account an operator verified, which claims it;
- an account whose proved address an admin
  [changed](#manage-accounts-through-the-admin-api), while the new address is
  unproved;
- a disabled account, a service account, an account with a live admin grant,
  and one that owns a client a service account is bound to.

Until its address is proved, no passkey and no authenticator app binds to an
unclaimed account. The owner signs in and enters the code mailed
to the address, which confirms the account and claims it. A sign-in mails that code only while the realm requires
verified accounts (`accounts.requireVerifiedAccount`, on by default); in a
realm that does not, an operator [verifies](#verify-an-account) the accounts
to keep.

To list a realm's unclaimed accounts, and the clients each one owns:

```sql
SELECT u.id, c.external_sub AS address, u.created_at,
       (SELECT count(*) FROM oauth_clients o WHERE o.developer_id = u.id) AS clients
  FROM users u
  JOIN user_credentials c ON c.user_id = u.id
 WHERE u.realm_id = '<realm id>'
   AND u.enabled
   AND u.operator_verified_at IS NULL
   AND u.claimed_at IS NULL
   AND c.provider_type = 'password'
   AND c.is_primary
   AND c.credential_data -> 'email_verified' IS DISTINCT FROM 'true'::jsonb;
```

## Delete an account

An admin deletes an account through the admin API's `users.delete`
([ADR-020](/reference/records/adr/020-ui-surfaces-and-acceptance-criteria/) §3).
The deletion is immediate and cannot be undone. In one transaction, it:

- ends every session the account holds: each browser session, and each
  logout-only session a sign-up, a password reset or an app's sign-in at the
  authorization challenge endpoint left. Every client a
  session signed in to that has a back-channel logout URI is queued one logout
  token per session, in that same transaction, so no session survives the
  deletion and no notice is lost. The delivery role sends the tokens after the
  commit, as for any other session that ends;
- ends what each active [agent](/integrate/api-reference/#get-accountv1-rc1agents)
  the account owns may do, as `agents.revoke` does, and deletes its agents, active
  or not. Their handles [stay taken](#the-handle-of-an-agent-that-is-gone);
- deletes the account, and with it everything that hangs off it: its
  credentials (password, passkeys, authenticator app, upstream and wallet
  identities), recovery codes, consents, attributes, refresh tokens,
  unredeemed codes and required actions. Its access tokens stop working
  wherever QAuth checks them: introspection answers `active: false` and
  `/oauth/userinfo` refuses them. A resource server that verifies access
  tokens itself accepts one until it expires;
- records the admin events: a `user.session_revoked` for each session it
  ended, then `user.deleted`, the admin as their actor, and the call's audit
  row, which keeps the account's id, its creation time, the id and type of
  each credential and how many agents went, never an address. The account's earlier rows in
  `audit_logs` keep its id too (from migration 0104).

Once it is committed, the person is told by the mail "Your account was
deleted", at the account's contact address if it had one; the mail says that an
admin did it ([Security notices](/operate/security-notices/)).

The browser that held the account's session signs in again at the next
authorization request: no app is signed in to without a prompt.

### Deleting through the admin API

`users.delete` is a security operation: it needs the permission
`users.delete`, so a token with `qauth:admin:security`, and an approval
([security operations](/reference/security-operations/)). A role can grant
`users.delete` alone. A service account may file the approval; a person
approves it. A service account that holds the built-in role `account-closer`
on the realm deletes with no approval, as a relying party that owns account
closing needs ([Account closing at a relying party](/operate/account-closing/)). File it with the account in `params` and no body. The approver
sees the account's id, when it was created, whether it is enabled, what the
deletion ends, how many agents go with it and each credential with the proof it
holds. A credential's
identifier is shown masked, only its first and last character
(`identifier d***m, proved`), and the approval keeps only that: it outlives
the account, for [90 days](/operate/observability/#approval-retention). An account with no identifier, such as one that signs in with a
passkey alone, is told by its id, its creation time and its credentials:

```http
POST /admin/v1-rc.0/realms/<realm id>/approvals
Content-Type: application/json

{ "operation": "users.delete", "params": { "userId": "<user id>" },
  "reason": "The person closed the account at the relying party." }
```

Once it is approved, send the deletion with the approval:

```http
DELETE /admin/v1-rc.0/realms/<realm id>/users/<user id>
If-Match: *
QAuth-Approval: <approval id>
```

It answers `204` with no body. The approval holds only for the account as it
stood when it was filed: when a credential is added, removed or proved in
between, or its person creates an agent, it no longer matches, and you file a new
one.

`If-Match` is required: a call without it is refused with `428`. `*` deletes
the account as it stands. To delete it only as you read it, send the `ETag`
that `users.get` answered:

```http
GET /admin/v1-rc.0/realms/<realm id>/users/<user id>
```

```http
HTTP/1.1 200 OK
ETag: "<the account's ETag>"
```

```http
DELETE /admin/v1-rc.0/realms/<realm id>/users/<user id>
If-Match: "<the account's ETag>"
QAuth-Approval: <approval id>
```

The `ETag` covers more than the approval does. Once the account changed after
you read it, its name included, the call is refused with `412`
`precondition_failed` and nothing is deleted. Read the account again and send
its new `ETag`; the approval still holds while the account's credentials, the
number of its agents, and whether it is enabled, are as its approver was shown
them. The `ETag` does not
replace the approval.

The call that names the `ETag` needs what reading it needs: `users.read`, and a
token with `qauth:admin:read` beside `qauth:admin:security`. Any other caller,
such as a service account with `account-closer` alone, is answered `412` to
every `ETag`, and sends `*`.

**It is idempotent by id.** An id the realm does not hold answers `204` too,
whether the account is unknown, was deleted already, or belongs to another
realm: the call changes nothing and records no event, and its approver is
shown that nothing is deleted. A caller that keeps an account in a retry table
until QAuth confirms the deletion can send the same call again with
`If-Match: *` and gets the same answer. An approval is used once, so a retry
needs an approval of its own, as the first call did. A call that names the account's
`ETag` in `If-Match` instead answers `412` once the account is gone, as any
conditional request on a changed resource does: send a retry with `*`.

Two accounts are refused with `409`, before anything is filed:

- a service account's account: disable the service account with
  `pnpm nx run auth-server:service-accounts -- disable`
  ([Service accounts](/operate/service-accounts/)), and remove it through its
  own path;
- an account that holds an admin grant that is not revoked: removing an admin
  goes through the admin operations, under the two-admin rule, which deleting
  the account would bypass. The caller's own account is one.

| Event                                                                             | When                                             |
| --------------------------------------------------------------------------------- | ------------------------------------------------ |
| [`user.session_revoked`](/reference/events/#usersession_revoked-v1-rc0) (`info`)  | Each session the deletion ended                  |
| [`user.agent_deleted`](/reference/events/#useragent_deleted-v1-rc0) (`info`)      | Each agent that went with the account            |
| [`user.deleted`](/reference/events/#userdeleted-v1-rc0) (`warning`)               | The account was deleted                          |
| [`user.client_session_ended`](/reference/events/#userclient_session_ended-v1-rc0) | Each client a session signed in to, with its URI |

`user.session_revoked` and `user.deleted` are admin events, in the realm's
hash chain, and reach Shared Signals receivers as CAEP `session-revoked` and
RISC `account-purged`
([SSF transmitter](/operate/ssf-transmitter/)).

During a rolling upgrade, a node of the previous release has no
`users.delete`: replace the `admin` nodes before you delete accounts.

### When a person deletes their own account

A person deletes their own account in the account console, or through the
account API's
[`POST /account/v1-rc.1/deletion`](/integrate/api-reference/#post-accountv1-rc1deletion)
([#692](https://github.com/qauth-labs/qauth/issues/692)). They sign in afresh
with their strongest factor and type a confirmation; an app or an agent that
acts for them cannot do it. No admin approves it, and it cannot be undone. So
the browser session of that sign-in must still be live: after the person signs
out everywhere, or changes their password, an access token of an ended session
deletes nothing, though it works elsewhere until it expires.

It does what an admin's deletion does, at once and in one transaction, with
these differences:

- the clients the account owns as a developer are deleted with it, and their
  API keys stop working. An admin's deletion leaves those clients in the
  realm, without an owner. Resource servers the person registered stay in
  both cases, without an owner, for an operator to keep or remove;
- the agents the account owns go with it only once each is inactive (below);
- the person is the actor of the events: one `user.signed_out` that covers
  every session, a `client.deleted` per client, a `user.agent_deleted` per agent,
  then `user.deleted`;
- the mail "Your account was deleted" does not name an admin.

The realm policy `accounts.allowSelfDeletion` lets a person do this, and it is
on by default ([Realm policies](/reference/realm-policies/)). Off, the account
API answers `403` `disabled_by_realm` and the console tells the person to ask
an admin.

Some accounts only an admin deletes, whatever the policy says: one that holds
an admin grant that is not revoked, and one that owns the client of a service
account. The account API answers `409` `conflict` for them. Revoke the grant,
or remove the service account, first.

A person deactivates their [agents](/integrate/api-reference/#get-accountv1-rc1agents)
before they delete the account
([#1715](https://github.com/qauth-labs/qauth/issues/1715)): an agent never outlives
its owner silently. While one is active the account API answers `409`
`active_agents` and deletes nothing, and the console says so. Deactivating an agent
ends everything it may do. An admin deletes the account with its agents as they are.

The rule holds whatever `AUTHORITY_TREE_ENABLED` says. With the switch off the
account API serves no operation on agents, so a person who still owns an active one
asks an admin to delete the account.

An account whose only ways in are linked accounts and wallets has no factor of
its own that a fresh sign-in could prove, so its person cannot delete it either:
the console tells them to ask an admin. Once they add a passkey, they can.

#### The handle of an agent that is gone

The handle of an agent that went with its owner's account stays taken in the realm.
Old commits and links still name it, so no later agent may have it: whoever asks for
it is told that it is taken, as for the handle of an agent that is there. The realm
keeps the handle and when it was retired, and nothing about the agent or its owner.
Nothing frees one again but the deletion of the realm.
