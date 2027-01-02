# Admin console

The console of a realm's administrators: realms, clients, users, sign-in policy, events and,
for a federation-operator deployment, the federation section (ADR-020 §1 and §3, ADR-019
Decisions 5 and 7). Its first version (#573) built the app, its shell and the rules every request
meets; #677 signs admins in, keeps their session on the server, calls the admin API and shows the
server info. The federation section is part of this app, not an app of its own.

The console is a separate, replaceable client of public APIs. It holds no signing key and no key
of a realm. It is a client of the operator realm (the default realm in simple mode) that
authenticates with `private_key_jwt`, the only kind of client the admin audience goes to (#522),
so it holds its own client key, in a file. Its tokens are DPoP-bound to a key of the session's
and stay on its server with that key (ADR-019 Decision 3): the browser holds an opaque session
id. Security operations take a passkey approval on the realm's approval page (ADR-019
Decision 7).

The app is a TanStack Start app that hydrates, on the developer portal's srvx entry
(`src/node-entry.ts`). It sets its own headers, so each answer carries a script nonce of its own
(ADR-020 §6, "Spike result": Start's hydration writes inline script).

## Pages

| Path                         | What it shows                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/signed-out`                | The signed-out page, with a button that starts the sign-in (`?failed=true`: after one that failed). With sign-in not set up (below) it says so and offers nothing.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `/`                          | The overview: the realm the pages act on (`?realm=<id>`, an operator admin's pick), and whether it is the operator realm.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `/users`                     | The realm's accounts (`users.list`), newest first, with a search box and filters (state, sign-in method, realm role, attribute, created and last signed in), all a `GET` form, and an empty state for a realm with none. Invite a user creates an account with no password, and the admin API mails one set-up link to the contact address given.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `/users/<id>`                | An account (`users.get`), in eight tabs, and a ninth, Agents, while `AUTHORITY_TREE_ENABLED` is on. The overview: its facts and attributes, never a secret; edit its first and last name, disable or enable it with the switch, delete it behind a typed confirmation, and download its data as JSON. The credentials tab (`?tab=credentials`): its sign-in methods, recovery codes, set-up or reset link, email address and enterprise subjects; remove or unlink each, mail or copy a link, change the address and link an enterprise subject. The Required actions tab (`?tab=required-actions`): what its next sign-in asks of the person (`users.requiredActions.list`), who asked for each and when; require a new password, an authenticator app or a passkey, and clear one an admin asked for. The Sessions tab (`?tab=sessions`): its live sessions (`users.sessions.list`); end one, or sign it out everywhere. The Consents tab (`?tab=consents`): the apps it consented to (`users.consents.list`); revoke one. The Linked accounts tab (`?tab=linked-accounts`): its upstream and wallet accounts (`users.linkedAccounts.list`), read only. The Roles tab (`?tab=roles`): every role it holds, directly or through a group (`users.roles.list`); assign a role and remove a direct one. The Groups tab (`?tab=groups`): the groups it belongs to; join or leave one. The Agents tab (`?tab=agents`): the agents it owns (`users.agents.list`), a private one marked, each linked to its page. An id the realm does not hold is not found. |
| `/agents/<id>`               | An agent of an account (`agents.get`), linked from the account's Agents tab: its picture, its names and description, whether it is active, whether its profile is private, its public name on each other platform, and its live sessions (`agents.sessions.list`), each with its agent type, its start, when its approval ends and how many nodes are live. An admin with `agents.security` ends every session of it (`agents.revoke`). An id the realm does not hold is not found, and with the switch off no agent is.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `/roles`                     | The realm's roles (`roles.list`), realm roles and client roles, newest first, narrowed to one client's (`?client_id=`) by a `GET` form, and an empty state for a realm with none. New role creates one, a write: no account holds it yet.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `/roles/<id>`                | A role (`roles.get`): its facts, a link to the accounts that hold a realm role directly, its name and description, and its deletion behind a typed confirmation. A client role keeps its client. An id the realm does not hold is not found.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `/groups`                    | The realm's flat groups (`groups.list`), newest first, each with the roles it carries and whether it is a default group. New group creates one with its attributes and its default flag.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `/groups/<id>`               | A group (`groups.get`): its settings, the roles it carries (add one from the realm's roles, take one away), its members a page at a time (`groups.members.list`, each named from `users.get`; take one out), the member picker (`?q=`, a `GET` form: `users.list`, each account marked when it belongs already), and its deletion behind a typed confirmation. An action required of every member (`groups.requiredActionJobs.create`), behind a confirmation, and the job's progress (`?job=<id>`, `groups.requiredActionJobs.get`), read again from a link.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `/sessions`                  | The realm's sessions (`realms.sessions.list`), in two tabs. Live: whose each is, linked to the account's Sessions tab, when it began, was last used and ends, and the apps it signed in to. Ended (`?state=ended`): when and why each ended, and where each app's back-channel logout stands (queued, being delivered with its attempts and next try, delivered, given up). Neither shows an address or a browser. The Live tab signs the whole realm out, or only what was used since a time in UTC (`realms.sessions.revokeAll`), behind the realm's name typed; `?revocation=<id>` shows how far a sign-out is (`realms.sessionRevocations.get`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `/scopes`                    | The realm's scope catalog (`scopes.list`), newest first, the system scopes marked, each with its English consent text, whether it is sensitive and the clients it is open to. New scope adds one, with its consent texts by language and its clients.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `/scopes/<id>`               | A scope (`scopes.get`), in two tabs. Settings: its facts, its consent texts by language as plain text, the form of its texts, sensitive flag and clients (a system scope's changes its texts alone), and, for a scope that is not a system scope, its removal behind a typed confirmation. Mappers (`?tab=mappers`): its token mappers (`mappers.list`), with their editor and preview. An id the realm's catalog does not hold is not found.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `/resource-servers`          | The realm's resource servers (`resourceServers.list`): whether the realm asks an admin to approve a developer's new one, the queue of those waiting for approval (`?status=pending`), then every one, newest first, filtered by status (`?status=`, a `GET` form), each with its status, who registered it (a developer's account, linked, or an operator) and when.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `/resource-servers/<id>`     | A resource server (`resourceServers.get`): its facts, its decision (Approve and Reject for one waiting, Disable for one in force, Approve again for one rejected or disabled), the form of its name, its scopes with their English consent texts and sensitive flags, and who may ask for them, and its deletion behind a typed confirmation of its resource indicator. An id the realm does not hold is not found.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `/identity-providers`        | The realm's identity providers (`upstreamProviders.list`), generic OpenID Connect ones and configured plugins, in the order of the sign-in page, each with its kind, its issuer or type and whether it is on and listed; Up and Down move one, and the new order is one change (`upstreamProviders.reorder`). Under it, the AuthMethod plugins the deployment installed (`plugins.list`), each with where it stands in the realm. A realm with none shows the SDK code that adds the first (UPS-07).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `/identity-providers/new`    | A new generic OpenID Connect provider (`upstreamProviders.create`): its name and alias, the redirect URI to register at it, which follows the alias and copies with a button, its issuer, client and client authentication, its scopes, its endpoints when set by hand, its icon and its switches.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| `/identity-providers/<type>` | An identity provider (`upstreamProviders.get`), in two tabs. Settings: its facts with its redirect URI and how many accounts are linked to it, its form, its test (`upstreamProviders.test`), its on and off switch, and its deletion behind a typed confirmation; a plugin's page has its display settings alone. Mappers (`?tab=mappers`): which of its claims become attributes of its accounts (`upstreamProviders.mappers.list`), with their editor. A type the realm does not hold is not found.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `/user-events`               | The realm's user events (`events.list`), oldest first, a page at a time, each by the readable title of its type (`eventTypes.list`) and its raw type, with its user, client and IP address; filters by user, client, IP address, type and days, a `GET` form. An event opens in the detail drawer (`?event=<id>`), which shows all it recorded. The page says how long the realm keeps its user events and the oldest it holds (`eventRetention.get`), and a realm with none says what QAuth records.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `/admin-events`              | The realm's admin events, as `/user-events` shows user events, with who made each change, its target and its operation; filters by the admin, the target, the type and days. The drawer shows a change's diff, always, every secret masked as the admin API answers it, and its approvals: the requester, each approver and the passkey credential of each. Nothing on either page changes or deletes an event.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `/webhooks`                  | The realm's webhooks (`webhooks.list`): each with its destination, its event types, whether it is on, and where its newest delivery stands. A realm with none is told what a webhook is for.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `/webhooks/new`              | A new webhook (`webhooks.create`): its destination, its description, its event types, picked from the published catalog (`eventTypes.list`) or every one of a category, and whether it is on. Its signing secret is shown once, in a dialog, when it is made.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `/webhooks/<id>`             | A webhook (`webhooks.get`), in two tabs. Settings: its facts, its form, a test event (`webhooks.test`), its secret's rotation with how long the old one stays valid (`webhooks.rotateSecret`), and its deletion behind a typed confirmation. Deliveries (`?tab=deliveries`): its history (`webhooks.deliveries.list`), newest first, with filters by result and event type, each attempt with its time, status and next one due, and "Send again" (`webhooks.deliveries.redeliver`). An id the realm does not hold is not found.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `/keys`                      | The realm's keys by purpose (`keys.list`), each with its `kid`, algorithm, state and dates, and the next planned rotation; the JWKS the realm serves, in a fold; and, read-only, the hybrid-signing state and the rotation windows. It says that the KEK is rotated on the host, with `auth-server:keys:rewrap`, and by no page.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `/keys/<kid>`                | A key (`keys.get`): its facts, its next rotation, Rotate now (`keys.rotate`) for an active key a schedule rotates, and, for a key that signs tokens, the emergency retirement (`keys.retire`) behind the realm's name typed. Before it, the page says what it ends: the keys that go, since when they signed, and how many live sessions and refresh-token families end. A kid the realm does not hold is not found.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `/approvals`                 | The approval requests of the realm (`approvals.list`), in two tabs: the admin's own (`?tab=mine`, by `?status=`) and those waiting for their approval (`?tab=waiting`), under which come the other admins' requests the two-admin rule keeps them from approving, each with why. Each shows its operation as rendered when it was filed and the requester's note as quoted text. Approve opens the request's approval page; the requester withdraws a pending request.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| `/admins`                    | The realm's admin accounts (`admins.list`): each one's kind, credentials, roles and where each applies, and from when it may approve another admin's request, in UTC. Add an admin, grant and remove a role, and delete an account that holds none.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `/admin-roles`               | The built-in roles, read-only, and the realm's custom roles (`adminRoles.list`) with the permission picker: create, edit, disable, enable and delete a custom role.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `/two-admin`                 | The realm's two-admin rule (`admin.twoAdminMandatoryOperations`): the security operations a second admin must approve, picked from `securityOperations.list`. It says before the review whether a change takes one admin (it only adds operations) or two (it removes any), and shows the admin API's preview.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `/realm-file`                | The realm file (#707): what an export of the realm holds and leaves out (no secret value, host, key, user or id), Download, which saves the realm's file as `realms.export` answers it (`/realm-file/download`), and the links to the import and, on a realm paired with a sandbox, to its promotion.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| `/realm-file/import`         | Review diff and import: a realm file picked in the browser, its dry run (`realms.imports.plan`) as a table of changes, each with which way it moves, its class and the permissions it needs, deletions apart and only with the prune on, and the secrets to set; Apply runs `realms.imports.apply` through the step-up, bound to the plan's digest. With `?source=sandbox`, the promotion of the realm's paired sandbox, each value that describes the sandbox's environment unselected until it is selected (`?select=<path>`, a `GET` form).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `/realms`                    | The deployment's realms (`realms.list`), newest first, each with its kind (the operator realm, a live realm, or the sandbox of one), whether it is enabled, its issuer and its endpoint hosts, searched by name, id, issuer or host (`?q=`) and narrowed by state (`?state=`), a `GET` form. `realms.list` has no search, so a search reads five pages at a time. While the operator realm is the only realm listed, the page explains the operator-realm split, with the `qauth realm split` command. An admin of another realm is told the realms are the operator realm's to manage.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `/realms/new`                | A new realm: its name and its issuer, whose host is permanent. The form says so before the review, and that the operator sets up its DNS and TLS. While the operator realm is the only realm listed, the split stands in place of the form, with a link that opens it (`?form=open`) for an admin whose role does not show them every realm.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `/realms/<id>`               | A realm (`realms.get`, `realms.sandbox.get`), whatever realm the selector has picked: its facts and its issuer host, read-only, its endpoint hosts (add and remove), its paired sandbox (create it, or the link to the other realm of the pair), disable and enable, and its deletion behind its name typed. A live realm is not deleted before its sandbox. The operator realm's page offers no sandbox, no disable and no delete. An id no realm the admin sees has is not found.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `/service-accounts`          | The operator realm's service accounts (`serviceAccounts.list`) with their roles, and the workload issuers (`admin.workloadIssuers`): create one with its public keys, grant it a role, disable, enable and delete it, and add or remove a workload issuer. On another realm it says service accounts live in the operator realm.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| `/server-info`               | The server info (`serverInfo.get`): the version, the deployment switches (read-only), the experimental features that are on, and empty states for the plugins and the role health. An admin of another realm than the operator realm is told it is not theirs.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |

Every page under `src/routes/_signed-in` loads on the server alone (`src/server/console-data.ts`):
the layout route reads the admin the session cookie names and their realm, and with no session, or
one that ended, it redirects (`307`) to `/signed-out`. The browser keeps what the server loaded
and the navigation's links load whole pages, so no loader runs in the browser and no token,
key or API client leaves the server.

The shell (`src/components/console-shell.tsx`) carries the navigation by section (the realms, the service
accounts and the server info only for an operator-realm admin), the realm selector of an operator-realm admin, the
Sandbox/Live switch (ADM-06, #707: on a live realm paired with a sandbox, or on the sandbox, an operator-realm admin's Live
and Sandbox links to the same section for each realm of the pair, and Promote to live; `environmentSwitch` puts another in
its place), who is signed in and the sign-out form. A realm's page acts on the realm its address names, so its shell has
neither the selector nor the switch (`ownRealm`). Each
control is a native link, button or select in a form: it works by keyboard alone and without
JavaScript.

A path no route matches gets the not-found page (`404`), and a page that fails gets the error page
(`500`). Both are `libs/ui`'s `ErrorPage` with the request's trace id, which the log lines carry
too, wherever the route sits in the tree (the router's default error and not-found pages). A
route whose guard or loader fails keeps its cause out of the page: the router writes only an
error with no message into the page's state for the browser, and the cause goes to the log
(`src/router.tsx`). Every page is `libs/ui`'s `AppShell`, desktop first; it still works on a 360 px phone (ADR-020
§5, criterion 7).

## Sign-in and sessions

`src/server/console-auth.ts`, with `@qauth-labs/node`:

- `GET /auth/login` sends the browser to the realm's `/oauth/authorize` (PKCE S256, `state`,
  `nonce`, the scopes `openid qauth:admin:read qauth:admin:write qauth:admin:security`,
  `resource=urn:qauth:aud:admin:v1-rc.0`). `?returnTo=<path>` is where the sign-in comes back to,
  a path of the console only; `?fresh` asks the realm for a new sign-in (`max_age=0`), which a
  security operation needs when the last one is older than five minutes. The realm asks for the
  passkey.
- `GET /auth/callback` redeems the code with a client assertion of the console's key and a DPoP
  proof, checks the ID token, and keeps the session in the store: the tokens and the session's
  DPoP key. The browser gets `__Host-qauth-session` (`HttpOnly`, `Secure`, `SameSite=Lax`; plain
  `qauth-session` on a loopback `http` origin) holding the session's id. A sign-in that fails
  lands on `/signed-out?failed=true`.
- `POST /auth/logout`, from the console's own pages with the session's check value
  (`csrf`, an HMAC of the session id under the session secret), revokes the refresh token, drops
  the session and sends the browser to the realm's end-session endpoint.

- `POST /auth/backchannel-logout`, from the realm's server, drops the session its logout token names
  (OpenID Connect Back-Channel Logout 1.0): the admin signed out elsewhere, or an admin ended the
  session. The token's signature, issuer, audience and age are checked, and it needs a `sid`. The
  client registers the route as its `backchannel_logout_uri`, with
  `backchannel_logout_session_required`; `scripts/console-clients.mjs` does so for an `https`
  console. The realm calls public `https` addresses alone, so a console it cannot reach, such as
  one on `http://localhost`, keeps a session until the realm refuses its tokens.

A post comes from the console's own pages when the browser's `Sec-Fetch-Site` says `same-origin`,
or, from a browser that sends none, its `Origin` is the console's: the rule the auth server keeps
for its own pages (ADR-019 Decision 6). `Sec-Fetch-Site` decides alone because a form post from a
page with no referrer, as the console's are, carries `Origin: null`.

A session lives eight hours; its access token is refreshed as it runs out. The store is this
process's memory, so several instances of the console need sticky sessions.

Every admin API call goes through `@qauth-labs/admin` with the session's token
(`auth: { method: 'access_token' }`) and its DPoP key: the client refuses that method without a
key, so no call leaves without a proof.

## The step-up function

`POST /actions/step-up` (`src/server/step-up.ts`) runs a security operation for the signed-in
admin, and the writes of the console's screens (`WRITE_OPERATIONS`: `users.create`,
`users.update` and `users.disable`, #681, `users.links.send`, #682, `roles.create`, #683, and
`users.sessions.delete` and `users.consents.delete`, #699, and `users.requiredActions.add`,
`users.requiredActions.delete` and `groups.requiredActionJobs.create`, #700, and
`realms.disable`, `realms.enable`, `realms.hosts.add` and `realms.hosts.remove`, #1505),
and nothing else: any other operation is refused `400
not_a_security_operation`, so it is no proxy to the admin API. A write asks for no approval: the
admin API runs it at once and the answer is `done` or `refused`; it keeps no request waiting and
is not counted against the 20 below. It takes JSON of 128 KiB at most (an identity
provider's icon is 64 KiB before its base64, #714), from the console's own pages, with the check
value:

- `{ "action": "start", "operation": "<operation id>", "request": { "path": {…}, "body": … }, "reason"?: "…" }`
  sends the operation. When the admin API answers `403 approval_required`, the admin SDK files the
  approval of exactly that request, and the answer is `{ "kind": "approval" }` with the approval
  page's URL (the ceremony app's, where the admin approves with a passkey), whether a second admin
  is `recommended` or `mandatory`, and how many other admins could approve (0: the single-admin
  warning). An admin keeps 20 requests waiting at most; past that, a start is refused `429
  too_many_waiting`.
- `{ "action": "continue", "approvalId": "…" }` waits up to 20 s for the decision. Approved, it
  sends the same request with `QAuth-Approval` and answers `done`; still pending, `approval`
  again; declined, withdrawn, used or expired, `closed`. The request is the admin's, not the
  session's: an approval another admin filed reads as unknown, and a new session of the same
  admin continues it. It is kept until it ran or its approval closed, so a retry the admin API
  refuses (which uses no approval) can be continued again, after the fresh sign-in it may ask for.

- `{ "action": "preview", "operation": "<operation id>", "request": { "path": {…}, "body": … } }`
  asks the admin API for the preview of a change before the page starts it, and answers
  `{ "kind": "preview", "preview": … }`: each change, its class, what the save needs and the ETag
  the save names. Only an operation whose change the admin API previews is taken
  (`realms.policies.update`, through `realms.policies.preview`, `scopes.update`, through
  `scopes.preview`, #702, and `resourceServers.update`, through `resourceServers.preview`, #705);
  any other is refused `400 bad_request` and nothing is sent. A preview
  runs nothing and files no approval.

It answers `signInAgain` with a `/auth/login?fresh` URL when the admin API wants a fresh sign-in
(and, from a continue, the `approvalId` to continue after it),
`signedOut` when it no longer takes the session's token (any other `401`), as the pages read it,
`refused` with `400 bad_request` for a request the admin SDK cannot build (a malformed path
parameter: nothing is sent), `refused` with `502` when the admin API cannot be reached or answers
what its document does not declare (logged), and `refused` with the API's code otherwise. A body
that is not a JSON object is refused `400` before its check value is read. `src/components/step-up.tsx` is the browser side:
`useSecurityOperation` and the notice that shows the approval.

## Administration

The admins, admin roles and service accounts pages (#679) share `src/components/administration.tsx`
and their loaders, `src/server/administration.ts`. Every change on them is a security operation:
it shows its diff first (`libs/ui`'s `DiffBeforeSave`), and Save runs it through the step-up
function, with a fresh passkey and an approval. These operations have no preview in the admin
API, so the page describes each change itself and takes its class from the admin API's document;
a change of the workload issuers shows the admin API's own preview, and its save names the ETag
the preview read, so a realm changed since is refused, never overwritten.

- While a change runs or waits for its approval, Back to editing stays disabled and the
  approval's notice, with its link, stays under the diff once the dialog is closed: the change can
  still run, and its answer (a new admin's enrolment link) is shown only while its review is there.
- Edit permissions loads the page again (`?edit=<role id>`), so the role editor and its diff start
  from the role as the admin API holds it now: an edit sends the role's whole permission list, and
  the admin API answers no single role's ETag to send in place of `*`.
- From when an admin may approve (`approvesFrom`: 7 days after it was added or given a role) is
  shown in words and in UTC, so the server and the browser agree on it.
- A new admin's enrolment link is in the change's answer alone: the page shows it once, in the
  outcome, and no list or server-rendered page holds it.
- The role editor's picker is the permission catalog of `@qauth-labs/shared-admin-settings`,
  generated from the auth server's registry, by class and without retired permissions. A
  permission only an operator-realm admin uses (`operatorRealmOnly`) is offered on the operator
  realm alone, unless the role already lists it.
- A service account's roles are its own account's grants (its `userId`). Its key set is read in the
  page first: a private key member is refused there and never sent.
- The forms use native selects and checkboxes: React Aria's press handling adds a `<style>` element
  to the page, which the policy below (`style-src 'self'`) refuses.

### Users

The users pages (#681, ADR-020 §3) load through `src/server/users.ts` and share
`src/components/users.tsx`.

- The search and the filters are a `GET` form to `/users`, so they work without JavaScript and a
  filtered list has an address. Each value is checked as the admin API takes it, and one it would
  refuse is left out rather than sent: a day is typed `YYYY-MM-DD` and sent as the start of that
  day in UTC, "on or before" as before the next day. The role filter offers the realm roles alone
  (`roles.list`, `client_id` null, the first 1,000 roles of the realm and its clients); a role it
  does not name stays chosen by its id, and a failed read of the roles hides the filter, not the
  list. The admin API has no group filter.
- Invite a user (`users.create`) asks for the names and a contact address, each optional, and shows
  its diff; Save runs it at once, as the write it is. The account has no password: the admin API
  mails one set-up link to the address given, and to no other, and no answer the console reads
  holds the link.
- An account's page names the account's version as it read it (`If-Match`, the ETag of
  `users.get`) in an edit, a disable and an enable, so a change made since is refused, never
  overwritten: the page then says the account changed and changes nothing until it is loaded
  again. Once a change ran the page loads again (`?done=<what it did>`): a disablement
  answers no ETag, so only a fresh read holds the next one.
- Editing the names and disabling are writes. Enabling and deleting are security operations,
  through the step-up dialog. Deleting asks for the account's name, as the page heads it, in a
  typed confirmation first, then shows its diff; it names `If-Match: *`, since the approval binds
  the account as it stood when it was filed, and the users page then loads with `?done=deleted`.
- The attributes are read-only, and the profile form edits the first and last name alone, until
  the realm's profile schema says what an admin edits (#697). A service account's account shows a
  notice and no change: its service account changes it.
- The enabled switch is a native checkbox with the `switch` role: pressing it opens the review, and
  it shows the new state only once the change ran.
- The credentials tab (#682, ADR-019 Decision 7, ADR-020 §3) is a link to the same page with
  `?tab=credentials`, so it works without JavaScript; `src/components/user-credentials.tsx` draws
  it. Removing a passkey, the authenticator app or the recovery codes, and unlinking an upstream,
  wallet or enterprise account, ask to confirm in an alert dialog first, then show their diff and
  run through the step-up. No admin sets or removes a password, and nothing links an upstream or
  wallet account: a person links one by signing in.
- Mail a link (`users.links.send`) is a write: the admin API mails the set-up or reset link to the
  account's own contact address, and the console sends no address. Copy a one-time link
  (`users.links.copy`) is a security operation; its answer holds the link once, which the page
  shows from its memory alone, never in its address or a log line, and Done loads the page again
  without it.
- Every change of the tab but the mailed link names the account's version (`If-Match`). Once one
  ran the page loads again on the tab (`?tab=credentials&done=<what it did>`). An admin's account
  is refused by the admin API, and the page shows the refusal: an admin's credentials change
  through the admins page.
- The Sessions, Consents and Linked accounts tabs (#699, ADR-020 §3) are links to the same page
  with `?tab=sessions`, `?tab=consents` and `?tab=linked-accounts`; `src/components/user-data.tsx`
  draws them, each list 200 to a page with a next-page link (`?cursor=`). Ending one session
  (`users.sessions.delete`) and revoking one consent (`users.consents.delete`) are writes; Sign
  out everywhere (`users.sessions.revokeAll`) is a security operation that names the account's
  version (`If-Match`). Each asks to confirm in an alert dialog first, then shows its diff. The
  Linked accounts tab changes nothing: an upstream or wallet account is unlinked on the
  credentials tab.
- The Required actions tab (#700) is a link to the same page with `?tab=required-actions`;
  `src/components/required-actions.tsx` draws it. It lists what the account's next sign-in asks of
  the person, oldest first, with what each asks and who asked for it first: the person, reporting
  a sign-in that was not theirs; the signed-in admin ("you"); another admin's account or a service
  account's client, by id; or an admin no record names. Requiring an action
  (`users.requiredActions.add`) and clearing one (`users.requiredActions.delete`) are writes,
  which run at once with no step-up: a required action adds a duty and takes no protection away.
  The form offers the actions the account does not owe yet, of `update_password`, `setup_mfa` and
  `setup_passkey`; profile completion waits for the realm's profile schema (#697). Clearing asks to
  confirm in an alert dialog first, then shows its diff. An action the person reported shows
  "Only a new password clears it." in place of the button, and a service account's account offers
  no change. An admin's account is refused by the admin API, and the review shows the refusal.
  Requiring an action the account owes already loads the page with `?done=required-action-owed`:
  its first request stands.
- The Agents tab (#1730) and the page of an agent, `/agents/<id>`, load through
  `src/server/agents.ts` and share `src/components/agents.tsx`. Each load of an account's page asks
  `users.agents.list` for one agent: a `404` says the operator has the Authority Tree off, and the tab
  is left out. A page has 20 agents, since each picture is a call of its own to an API that takes a
  hundred a minute. Revoke this agent's sessions (`agents.revoke`) is a security operation, offered
  only where `agents.get` says the admin may run it. It asks to confirm in an alert dialog, shows
  its diff and names `If-Match: *`, since its approval binds the agent and its owner. The page then
  says whether anything was live, and that the owner can start the agent again unless their account
  or the agent type is disabled, with a link to each. No page shows a key, a scope, a purpose or
  the id an agent gave its own session: the admin API answers none.
- Each app a session signed in to, or a consent names, is shown as the admin API's display rules
  name it (#900): the host the server verified, or "Unverified app", then how it was verified, a
  shared-hosting or new-app warning, the name it declared, labelled as declared, and its client
  ID. A declared name never names a button or a diff.
- The overview's Download the data (JSON) is a link to `/users/<id>/export` with the `download`
  attribute. The console's request handler answers it (rule 7 below) with `users.export` as one
  JSON file, `Content-Disposition: attachment` and `no-store`: the account's profile, attributes,
  credentials, consents and linked accounts, never a password hash, a one-time password secret, a
  key or a recovery code.

### Roles and groups

The roles and groups pages and the Roles and Groups tabs (#683, ADR-020 §2 D) load through
`src/server/roles-groups.ts` and share `src/components/roles-groups.tsx`; the tabs are drawn by
`src/components/user-access.tsx`. Roles and groups are flat: no role holds another, no group
another group. They reach a token only through a mapper (#703), set on the Mappers tab of a client or a scope
(#704).

- A new role is a write (`roles.create`): no account holds it, so it asserts nothing in a token,
  and Save runs it at once. Every other change is a security operation, through its diff and the
  step-up: renaming or deleting a role, assigning or removing one, and every change of a group,
  its roles and its members.
- A role's and a group's change and deletion name the version the page read (`If-Match`, the ETag
  of `roles.get` or `groups.get`), so a change made since is refused, never overwritten: the page
  then says the role or group changed and changes nothing until it is loaded again. An assignment
  (a role given or taken, a member added or taken out) names the state as it is (`If-Match: *`):
  its approval binds the state it was filed against.
- Each form checks its values as the admin API takes them (names, descriptions, attributes), so a
  value it would refuse never reaches a review. A group's attributes are sent whole once any of
  them changes, as merge-patch replaces them.
- The diff of an assignment shows the set it changes, before and after: the roles a group carries,
  an account's direct roles, an account's groups; one member added or taken out shows the member.
  Giving a role, or a group that carries roles, loosens; taking one away tightens.
- A role held through a group is shown with the groups that give it, and is taken away on the
  group's page: the Roles tab removes direct roles alone.
- The member picker is a `GET` form to the group's page (`?q=`), so it works without JavaScript and
  its results have an address. It shows the first 10 accounts `users.list` finds, each marked when
  `users.roles.list` says it belongs to the group already.
- Once a change ran the page loads again (`?done=<what it did>`), on the tab or with the picker's
  search it was made from.
- A group's page requires an action of every member (#700, `src/components/required-actions.tsx`):
  the action picked, a confirmation that says what it does (every member is asked at their next
  sign-in, a member who owes it already keeps the first request, service accounts' and admins'
  accounts are skipped), then its diff. It is a write (`groups.requiredActionJobs.create`), which
  the admin API answers at once with a job it runs in batches, or with the job that runs already
  for the same action. The page then loads on the job (`?job=<id>&done=job-started`) and shows it
  as `groups.requiredActionJobs.get` read it once: its state, the members it read of the group's
  total, and how many it asked, found owing it already and skipped. The page does not refresh
  itself: Read the job again loads it again.

### Keys and realm sessions

The keys pages (#1510, ADR-019 Decisions 7 and 9) load through `src/server/realm-keys.ts` and are
drawn by `src/components/realm-keys.tsx`; the realm sessions page (#1510, ADR-020 Appendix) loads
through `src/server/realm-sessions.ts` and is drawn by `src/components/realm-sessions.tsx`.

- The admin API answers a key's metadata alone, so no page holds a private key, a wrapped one or
  anything of the KEK. The hybrid-signing state and the rotation windows are the server's
  environment, shown and never set.
- `keys.rotate`, `keys.retire` and `realms.sessions.revokeAll` are security operations, through
  their diff and the step-up. The two of a key name its version (`If-Match`, the ETag of
  `keys.get`): a key that changed since is refused, and the page asks to be loaded again. A server
  that does not run the signer answers them with 503 and leaves the approval unused; the page says
  so, with a link to the keys guide.
- A next key that waits already stands in place of Rotate now: rotating again would answer it and
  make no other.
- A sign-out runs in batches after its answer, so the page that follows shows its record: its
  state, the sessions it ended of those it covered, and the refresh-token families it revoked. A
  key's retirement starts one too, and the key's page links to it. The page does not refresh itself.
- The sign-out's time field is empty for every session. A time half typed, or in the future, is
  refused on the page, never read as "every session".

### Scope catalog

The scope catalog page and a scope's page (#702, ADR-020 §3) load through `src/server/scopes.ts`
and share `src/components/scopes.tsx`. A scope of the catalog gives the consent step its text and
narrows which clients get the scope: a client gets it only when its own scopes hold it and the
scope is open to it. The catalog never widens a client's list.

- Every change of the catalog is a security operation (`scopes.security`), through its diff and the
  step-up: adding a scope, changing it and removing it. A removal loosens: every client whose own
  scopes hold the scope may get it again, and the consent step shows its value in place of a text.
- A change is the admin API's own diff: Review the change asks `scopes.preview` through the step-up
  function's preview, and the review splits the consent texts into one row per language. The save
  names the ETag the preview read, which is the version the page read (`If-Match`); a preview that
  read another version, or a save refused with 412, leaves the page saying the scope changed, and it
  changes nothing until it is loaded again. An addition and a removal have no preview operation:
  the page describes their diff itself.
- A system scope (`openid`, `profile`, `email`, `offline_access` and the agent modes
  `agent:readonly`, `agent:admin` and `agent:exec`) keeps its meaning: its form changes its consent
  texts alone, and its page offers no removal.
- The form checks the value, the texts and the clients as the admin API takes them, so a value it
  would refuse never reaches a review: English is always given and cannot be removed, each other
  language once, by its BCP 47 tag, as plain text of up to 280 characters. The console does not
  import the server's validation library; the admin API refuses anything the form lets through.
- The client picker filters the realm's clients in the browser: the page reads up to 1,000 of them
  (`clients.list`) and the search never reloads the page, which would drop the form. Any client_id
  can be typed too, such as the https URL of a client registered from a Client ID Metadata
  Document, which `clients.list` does not hold. A realm whose clients cannot be read, or that holds
  more, says so; the typed field still works.
- Consent texts are shown as the plain text they are stored as, in the list, on a scope's page and
  in the diff, never as markup.
- Once a change ran the page loads again (`?done=<what it did>`): the new scope's page after an
  addition, the catalog after a removal.

### Resource servers

The resource server pages (#705, ADR-020 §3) load through `src/server/resource-servers.ts` and
share `src/components/resource-servers.tsx`; the approval setting has a page of its own,
`/settings/resource-servers`. A resource server is an MCP server or an API that takes the realm's
tokens, registered by its resource indicator. Only one `approved` is in force: one `pending`,
`rejected` or `disabled` binds no scope and is the audience of no token.

- While the realm's `resourceServers.approvalRequired` policy is on, as it is by default, a
  developer's new resource server waits for an admin, and the list page leads with the queue of
  those waiting. Turning the policy off is a loosening security change, through the passkey;
  turning it on saves at once.
- Every change of a resource server is a security operation (`resourceServers.security`), through
  its diff and the step-up: an approval, a rejection, a disablement, a change of its name, its
  scopes or who may ask for them, and a deletion. A change is the admin API's own diff, asked with
  `resourceServers.preview`, and names the version the page read (`If-Match`); a preview that read
  another version, or a save refused with 412, leaves the page saying the resource server changed,
  and it changes nothing until it is loaded again. A deletion has no preview: the page describes
  its diff itself, as a loosening: the indicator is then one no one registered, which a request may
  name again, and its scopes no longer keep to the clients it was open to. Disabling one keeps it out
  of every token; deleting it does not.
- When a developer's resource server is approved or rejected, the admin API tells its developer by
  mail; the review says so before the save. An operator's resource server has no developer.
- The resource indicator stays as registered: the admin API refuses a change of it, and the form
  offers none. The form changes the English consent text of each scope and keeps its texts in
  other languages as they are; the access token algorithm is shown, and changed through the admin
  API or the realm file.
- The form checks the name, the scopes and the clients as the admin API takes them, so a value it
  would refuse never reaches a review: one to 64 scopes, each once, none of QAuth's own, each text
  of up to 280 characters, and one to 100 client_ids.

### Token mappers

The Mappers tab of a client's page (`/clients/<id>?tab=mappers`) and of a scope's page
(`/scopes/<id>?tab=mappers`) (#704, ADR-020 §2 E) load through `src/server/mappers.ts` and share
`src/components/mappers.tsx`. A mapper adds a claim, or an audience, to the tokens of its client
that name an account, or to every token its scope is granted to, whichever client asked (#703).
Mappers are documents, never code.

- The tab lists the mappers in the order the claim step applies them, each with what it writes,
  where, and from what. A claim the server or an earlier mapper set already is kept.
- The editor takes the mapper's name; its type and source: an attribute (a field of the realm's
  user profile schema, with an optional transform), the realm roles or one client's roles, the
  groups, a constant (one JSON value) or an audience (a resource the realm registered and
  approved, from `resourceServers.list`); the claim path it writes, one to four names; and the
  tokens it writes to (access token, ID token, userinfo).
- The editor checks the mapper with the mapper language itself
  (`@qauth-labs/shared-claim-mappers`), as the admin API does, so a mapper it would refuse never
  reaches a review. A claim the server sets itself is refused before any call, compared as the
  server compares it (no case, `_` or `-`: `Email` and `auth-time` too), and the list of those
  claims and QAuth's own prefixes is shown.
- Every change is a security operation (`mappers.security`), through its diff and the step-up:
  adding a mapper, changing it and removing it. The page describes each diff itself, as the admin
  API previews none. A relying party may grant or refuse on any claim, so every change of what a
  mapper writes loosens, its removal too, as the server counts it; only a renaming is neutral. A
  change and a removal name the version the page read
  (`If-Match`); one refused with 412 or 404 leaves the tab saying the mapper changed, and it
  changes nothing until it is loaded again.
- The preview runs a mapper, the one in the editor or a saved one, for an account of the realm:
  `POST /actions/mapper-preview` (8 KiB at most, from the console's own pages, with the check
  value) finds accounts by name or address (`{ realmId, q }`: `users.list`, the first 10, service
  accounts left out), and dry-runs the mapper for the one picked (`{ realmId, userId, definition }`:
  `mappers.dryRun`). It shows the claims the mapper would add to the access token, the ID token and
  userinfo, and the audience it names (a token gets it only where the resource fits its client and
  scopes): claims, never a token, and nothing is written. The
  preview needs `users.read`, `roles.read` and `groups.read` as well as `mappers.read`, and needs
  JavaScript.
- Once a change ran the tab loads again (`?tab=mappers&done=<what it did>`).

### Identity providers

The identity provider pages (#714, ADR-020 §3) load through `src/server/identity-providers.ts` and
share `src/components/identity-providers.tsx`; what the form checks and sends is
`src/components/identity-provider-draft.ts`, and the Mappers tab is
`src/components/upstream-mappers.tsx`.

- Every change is a security operation (`upstreamProviders.security`), through its diff and the
  step-up: adding a provider, changing it, turning it on or off, deleting it, and a new order. The
  page describes each diff itself, as the admin API previews none, and names the version it read
  (`If-Match`): the provider's, or the order's for a new order. One refused with 412 or 404 leaves
  the page saying the provider changed, and it changes nothing until it is loaded again.
- The client secret is write-only. The page shows whether one is set, never its value; a new one is
  sealed for the operation that stores it (`secrets.seal`, a write) before the review opens, so the
  change, its diff and its approval never carry it. The form asks for it again when a change sends
  it to another issuer or to another token endpoint set by hand, as the admin API does.
- A change that makes a provider with linked accounts another one (its issuer, its key set or token
  endpoint set by hand, or a switch between discovery and endpoints set by hand) says how many
  accounts it unlinks, and is reviewed only once the admin ticks that.
- `POST /actions/provider-test` tests a provider as it is stored: `{ csrf, realmId, provider }`,
  4 KiB at most, from the console's own pages. It takes no address, so the server calls none that
  an approval did not put there. The page shows the endpoints a sign-in uses, or the first check
  that failed. It signs nobody in, and a plugin has no test.
- An icon is a built-in one, by its name, or a PNG of at most 64 KiB, checked in the browser first.
  The admin API re-encodes an uploaded one, and the realm's origin serves it: the page links it
  there and draws none, since its policy takes pictures of its own origin alone (`img-src 'self'`).
- A plugin's own config and secrets are not on these pages: `plugins.update` of the admin API sets
  them. A plugin the realm never configured is no provider yet, so its line says so.
- The mapper editor checks a mapper with the mapper language itself
  (`@qauth-labs/shared-claim-mappers`), as the admin API does: a claim path of one to four names
  into a field of the realm's user profile schema, never an identifier, a role, a group or a
  verified flag. The default mappers are listed with the ones the provider's own replace.

### Webhooks

The webhook pages (#1509, ADR-020 §4, ADR-019 Decision 8) load through `src/server/webhooks.ts` and
share `src/components/webhooks.tsx`; what the form checks and sends is
`src/components/webhook-draft.ts`, and the deliveries tab is
`src/components/webhook-deliveries.tsx`.

- Every change is a security operation (`webhooks.security`), through its diff and the step-up, a
  test event and "Send again" included. The page describes each diff itself, and an edit and a
  deletion name the version it read (`If-Match`): one refused with 412 or 404 leaves the page
  saying the webhook changed, and it changes nothing until it is loaded again.
- The signing secret is in the answer of a creation and of a rotation alone. The page shows it from
  its memory, in a dialog only its button closes, and then loads the webhook's page, which holds
  none. However the page is left, the secret goes first (`pagehide`), so a page the browser keeps
  for Back holds none and says so. No diff, approval, address or later read has it.
- The sender reads the webhook at each attempt, so a change applies to the deliveries that wait too:
  the review of a new destination says that they go there.
- A destination the admin API refuses says why on its field, and the form keeps what was typed. An
  edit is refused before its approval is asked; a new webhook's destination is resolved only once
  the approval is given, so its refusal comes after it.
- With event types picked one by one, the categories follow from them. Every event of a category is
  the other choice, which takes the types to come too. An admin without `events.read` is offered
  every event alone, and may take away a type picked before.
- After a test event the page opens the deliveries tab with `?test=<event id>`. Its loader waits up
  to about 5 s for the first attempt and shows what the destination answered; after that it says
  that it still waits, with a link that looks again.
- "Send again" shows the destination the webhook has now, and comes back to the same page of the
  history. A history of one result no longer holds the delivery, which waits: the page says so and
  links to every result.
- One call of `webhooks.deliveries.list` looks at a bounded number of deliveries, so a narrowed page
  reads on, three calls at most, and says when older ones are left to read.

### Realm file

The realm file screens (#707, ADR-020 fork G, ADR-019 Decision 11, ADR-018 §5) load through
`src/server/realm-file.ts` and share `src/components/realm-file.tsx`.

- Download is a link to `/realm-file/download` with the `download` attribute. The console's request
  handler answers it (rule 7 below) with the realm's file as `realms.export` answers it,
  `Content-Disposition: attachment` and `no-store`. The admin API writes no secret into a realm
  file, nor the realm's hosts, keys, users or ids.
- `POST /actions/realm-import` runs two operations and no other: the dry run (`plan`,
  `realms.imports.plan`, a read) and the apply (`apply`, `realms.imports.apply`, through the step-up
  function). It takes the same checks as the step-up function, with JSON of 1 MiB at most. A file
  the admin API refuses comes back with each issue under the member it names, such as a section the
  format does not have.
- The apply names the digest of the plan the page shows, in its body and as `If-Match`. Importing
  is no privilege of its own: the admin API authorizes each change as the operation it equals. A
  plan with a security change files an approval, bound to the request and so to the digest; a plan
  of writes alone runs at once, with no passkey. A plan that moved since the review is refused
  (`409 plan_changed`) and nothing is applied: the page plans again, and the new plan needs a new
  approval. A client the import creates with a secret has it shown once.
- A promotion (`?source=sandbox`) is planned on the server as the page loads. Each value that
  describes the sandbox's environment (the environment ceiling, a client's environment, an `http`
  or loopback redirect URI) is withheld until the admin selects it in the page's `GET` form, one by
  one; the live realm keeps its own meanwhile. The selection and the prune are taken only from the
  page's own form (`Sec-Fetch-Site: same-origin`): a link of another page, or an address pasted,
  opens the promotion with nothing selected and no prune, and says the link asked for them.
- The approvals inbox marks a request a service account filed, such as an import from CI: a
  person's approval runs it.

### Approvals and the two-admin rule

The approvals and two-admin rule pages (#680, ADR-019 Decision 7, ADR-020 §4) load through
`src/server/approvals.ts` and share `src/components/approvals.tsx`.

- The console approves nothing. Approve links the request's approval page, the ceremony app's,
  where the admin approves with a passkey; the page links it only over `https`, or `http` on a
  loopback host.
- A request's operation is shown as the admin API rendered it when the request was filed (its
  `display`: a title and typed lines), never from its raw parameters; a closed request no longer
  carries it. The requester's note is quoted text, never markup.
- Withdrawing a request (`approvals.cancel`) shows its diff, then runs through the step-up: it
  needs a sign-in of the last five minutes but no approval, and names the request's version as
  the list read it (`If-Match: "<status>.<approvals given>"`), so a request that moved on since
  is refused.
- The two-admin rule's page says what a change takes before the review, by the rule's own
  protection: only adding operations takes the admin's own approval; removing any takes a second
  admin's too while the set holds any. The admin API's preview, which the diff shows, is what
  decides.
- Both pages warn when fewer than two admins may approve another admin's request on the realm
  now, with a link to the break-glass runbook. The count reads `approvesFrom` from `admins.list`:
  the realm's own admins, and on another realm the operator-realm admins whose grants cover it on
  every realm or on that one. An operator-realm admin who approves on that realm alone is not
  counted, so the warning may show where it could be spared, never the other way round.

## Request rules

`src/server/handler.ts`, in this order:

1. A body declared larger than 1 MiB (`Content-Length`) gets `413`, and the connection closes.
2. A `POST` is taken at `/auth/logout`, `/auth/backchannel-logout`, `/actions/step-up`, `/actions/brand-logo`,
   `/actions/realm-import`, `/actions/search`, `/actions/inspect-token`,
   `/actions/mapper-preview` and `/actions/provider-test` alone; any other method but `GET` and `HEAD` gets `405`.
3. `GET /health` answers `200`, for the container's health check.
4. `/assets/*` is the client build, each file named by a hash of its content and served
   `max-age=31536000, immutable`; a missing one is a `404` page with `no-store`.
5. A path under `/_serverFn` gets the `404` page: Start's endpoint for server functions is never
   reached.
6. `GET /auth/login` and `GET /auth/callback` (a `404` page with sign-in not set up). A browser
   address starts 20 sign-ins a minute at most (`src/server/sign-in-limit.ts`; an IPv6 address
   counts by its /64), then gets `429` with `Retry-After`: each start keeps a pending login in a
   store that holds 10 000, so a client that starts them without end cannot push the admins'
   own out. The address is the TCP peer, or the `X-Forwarded-For` of a proxy named in
   `ADMIN_CONSOLE_TRUST_PROXY`.
7. `GET /users/<id>/export` downloads an account's data (`src/server/user-export.ts`), only for
   a request the console's own pages made (`Sec-Fetch-Site: same-origin`, or `none` for an
   address typed): any other gets `403` and reads nothing. A browser with no session is sent to
   the signed-out page; an account the realm does not hold gets the `404` page.
   `GET /realm-file/download` downloads the realm's file (`src/server/realm-file.ts`, #707) under
   the same rules; a realm the admin may not export gets the `404` page. `GET /agents/<id>/avatar`
   is an agent's picture (`src/server/agent-avatar.ts`, #1730) under them too. The browser alone keeps
   it, for five minutes.
8. A page that another site opened (`Sec-Fetch-Site: cross-site` or `same-site`), for a browser with a session, is
   preceded by a page with a link to it, which calls no API (`src/server/arrival.ts`). The link
   says `opened-by=another-site`, so a page that takes a choice from its address only from a form of
   its own still knows where the address came from. The callback
   sets the one-time cookie `__Host-qauth-arrival` for a minute, so the page a sign-in returns to
   opens at once. `/auth/login` opened that way with a session is led on from the same page. The
   signed-out page opens as it is.
9. Every page is `no-store`. A page that fails to render gets a `500` error page and a log line.

Every answer carries these headers (`src/server/headers.ts`), whichever rule gave it:

| Header                       | Value                                                                                                                                                                                                                                       |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Content-Security-Policy`    | `default-src 'none'; script-src 'self' 'nonce-<new for each answer>'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self' <realm origin>; base-uri 'none'; object-src 'none'; frame-ancestors 'none'` |
| `Referrer-Policy`            | `no-referrer`                                                                                                                                                                                                                               |
| `Cross-Origin-Opener-Policy` | `same-origin`                                                                                                                                                                                                                               |
| `X-Content-Type-Options`     | `nosniff`                                                                                                                                                                                                                                   |
| `X-Frame-Options`            | `DENY`                                                                                                                                                                                                                                      |
| `Strict-Transport-Security`  | `max-age=31536000`, or the seconds of `SECURITY_HSTS_MAX_AGE`: only when `ADMIN_CONSOLE_URL` is `https` and names no loopback host                                                                                                          |

`form-action` names the realm's origin when sign-in is set up and the realm is on another origin:
Chromium and WebKit apply it to the redirects that follow a form submission too, and the signed-out
page's sign-in form goes on to the realm's `/oauth/authorize`, the sign-out post to its
end-session endpoint.

Start writes the nonce on every inline script it renders (the router's state and the hydration)
and in a `<meta property="csp-nonce">`, where the router reads it in the browser. No answer is
stored by a cache, so no nonce is ever served twice.

A request must arrive within 30 s, its headers within 15 s.

## Settings

| Variable                        | Default          | What it does                                                                                                                                                                                                                                                                    |
| ------------------------------- | ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ADMIN_CONSOLE_SESSION_SECRET`  | required         | The console's own session secret, 32 characters or more (`openssl rand -base64 48`). It keys the check value of the console's posts.                                                                                                                                            |
| `ADMIN_CONSOLE_ISSUER`          | sign-in          | The issuer of the realm the console signs admins in to, exactly as its discovery document names it. `https`, or `http` on a loopback host.                                                                                                                                      |
| `ADMIN_CONSOLE_REALM_ID`        | sign-in          | That realm's id (a UUID).                                                                                                                                                                                                                                                       |
| `ADMIN_CONSOLE_CLIENT_KEY_FILE` | sign-in          | A file holding the console client's private JWK (EC, OKP or RSA) with the `alg` it signs with (`ES256`, `EdDSA`, `PS256`, …; a key Node or jose exports has none, so add it), whose public half the client's registration holds. Mount it as a secret, readable by the console. |
| `ADMIN_CONSOLE_URL`             | sign-in          | The console's public origin, with no path. The client's redirect URI is `<origin>/auth/callback`, and a post must come from this origin.                                                                                                                                        |
| `ADMIN_CONSOLE_ADMIN_API_URL`   | sign-in          | The admin API's base URL (the admin listener).                                                                                                                                                                                                                                  |
| `ADMIN_CONSOLE_CLIENT_ID`       | `admin-console`  | The console's client id at the realm.                                                                                                                                                                                                                                           |
| `ADMIN_CONSOLE_TRUST_PROXY`     | none             | The proxies whose `X-Forwarded-For`, `-Host` and `-Proto` srvx believes: single IP addresses, comma-separated. `true`, hop counts and ranges are refused.                                                                                                                       |
| `SECURITY_HSTS_ENABLED`         | `true`           | `false` sends no `Strict-Transport-Security`. The auth server's own setting, as the next one is, with the same checks.                                                                                                                                                          |
| `SECURITY_HSTS_MAX_AGE`         | `31536000`       | How long, in seconds, a browser keeps to `https` on the console's host after each visit: a whole number. With `0`, or a blank value, it forgets the rule.                                                                                                                       |
| `PORT`, `HOST`                  | `3000`, every IP | Where the server listens.                                                                                                                                                                                                                                                       |

The five sign-in settings are given together or not at all. With none of them the console starts
with sign-in not set up: it signs nobody in, and its signed-out page says so. An invalid or
missing setting stops the server before it listens. `src/environment.test.ts` reads every use of
the environment in the app's code and fails if it finds another variable, or one whose name says
it holds a key other than the client key's file.

The console's client is registered at the realm as a confidential client with
`token_endpoint_auth_method` `private_key_jwt`, the public JWK, the redirect URI above, the
post-logout redirect URI `<origin>/signed-out`, the grant types `authorization_code` and
`refresh_token`, the admin API's audience `urn:qauth:aud:admin:v1-rc.0`, and the scopes the console
asks for: `openid` (without it the realm issues no ID token, and the sign-in fails) and the three
admin scopes. `scripts/console-clients.mjs` writes that client, with a new key, as a seed manifest.

## Run, build, check

```bash
pnpm nx build admin-console        # dist/apps/admin-console: server/index.mjs and public/
ADMIN_CONSOLE_SESSION_SECRET="$(openssl rand -base64 48)" pnpm nx start admin-console
pnpm nx test admin-console           # the routes, sign-in, sessions and step-up, against a fake realm
pnpm nx lint admin-console
pnpm nx ui-checks admin-console    # axe, keyboard, phone and links (apps/ui-checks)
```

The unit tests render the app's own routes through the router's server renderer, behind the same
request handler (`src/testing/render.ts`). A parser reads every page they render: each script
carries the answer's nonce, and nothing is inline style or of another origin. The signed-in
tests (`src/console.test.ts`) sign in to a fake operator realm (`src/testing/fake-operator-realm.ts`)
through both SDKs as they ship: its token endpoint checks the client assertion and binds the
tokens to the session's DPoP key, and its admin API refuses a call without the token and a proof
of that key. They cover the sign-in, the pages, the tokens kept out of every page and cookie,
sign-out and the step-up through to the retry; `src/administration.test.ts` covers the
administration pages and their changes, the fake realm answering their operations and serving an
approval page (`src/testing/fake-administration.ts`). The realm signs the admin in at once: the passkey
ceremony is the realm's and the ceremony app's, and their own suites test it.

The browser checks build the app and serve it with `checks/serve.mts`: the console signed in to
the fake realm, behind a front that sends that session's cookie. The front also answers
`POST /__checks/sign-in`, which signs the console in again: a security operation needs a sign-in
of the last five minutes, and the end-to-end test of the admins page runs one, through its diff,
the step-up dialog and the fake realm's approval page.
CI's `console-smoke` job builds the image and checks its answers.

In `docker-compose.yml` the `admin-console` service sits behind the `consoles` profile, on port 3004:
set `ADMIN_CONSOLE_SESSION_SECRET` in `.env`, then `docker compose --profile consoles up -d admin-console`.
It starts with sign-in not set up until the sign-in settings are given too.
Without a service name the command starts both consoles, and the other one needs its own secret.
[Consoles](https://docs.qauth.dev/operate/consoles/) sets both up with sign-in, step by step, with
`docker-compose.consoles.yml` on top of that file; `apps/consoles-e2e` runs its commands.

## Imports

The console imports `libs/ui` and the published SDKs, `@qauth-labs/node` (sign-in and sessions)
and `@qauth-labs/admin` (the admin API), as any client of QAuth would: the Nx tag `type:console`
allows `scope:ui` and `scope:sdk`, and no server library. It may use the interactive entry
(`@qauth-labs/ui/interactive`), since its pages hydrate.
