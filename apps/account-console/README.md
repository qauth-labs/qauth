# Account console

The signed-in person's own account: their profile, how they sign in, their sessions, their
security log, the apps connected to their account and, later, the agents they own (ADR-020 §1
and §3, ADR-019 Decision 5). Its first version (#573) built the app and the rules every request
meets; #684 signs people in, keeps their session on the server, and gives every section a home in
the shell. The sections themselves come with their issues (ACC-04 to ACC-12: #685 to #692, #698).

The console is a separate, replaceable client of public APIs, and a client of the realm it
serves (ADR-019 Decision 3), not of the operator realm. It authenticates with `private_key_jwt`,
so it holds its own client key, in a file, and no signing key or key of a realm. Its tokens stay
on its server (ADR-019 Decision 3): the browser holds an opaque session id. It calls the account
API (`/account/v1-rc.1` on the realm's origin) with the person's token as a Bearer token.

The app is a TanStack Start app that hydrates, on the developer portal's srvx entry
(`src/node-entry.ts`). It sets its own headers, so each answer carries a script nonce of its own
(ADR-020 §6, "Spike result": Start's hydration writes inline script).

## Pages

| Path                       | What it shows                                                                                                                                                                                                               |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/signed-out`              | The signed-out page, with a button that starts the sign-in (`?failed=true`: after one that failed; `?deleted=true`: after the person deleted their account). With sign-in not set up (below) it says so and offers nothing. |
| `/`                        | The overview: each section, with a line on what it holds.                                                                                                                                                                   |
| `/profile`                 | Profile (#698, #690): the person's own details as a form, the ones they cannot change, the account's email address with the link to change it, their groups, and the language choice once there is one. See below.          |
| `/profile/address`         | The email address page (#690): the change of the address, with a code mailed to the new one. See below.                                                                                                                     |
| `/security`                | Sign-in and security (#685): every way the person signs in, each with its status and an action, and the password change. See below.                                                                                         |
| `/security/…`              | The pages of the passkeys (#686), the authenticator app and the recovery codes (#687; `authenticator-app`, `recovery-codes`) and the linked sign-ins (#1507; `linked-sign-ins`). See below.                                 |
| `/security/delete-account` | Account deletion (#692): what goes with the account, and its deletion. See below.                                                                                                                                           |
| `/sessions`                | Sessions (#688): where the person is signed in, the end of one session, and sign out everywhere. See below.                                                                                                                 |
| `/security-log`            | Security log (#689): the account's recent sign-ins and changes, by kind and a page at a time, and "This wasn't me" on a sign-in. See below.                                                                                 |
| `/connected-apps`          | Connected apps (#691): the apps the person let use their account, a page at a time, and the removal of one's access. See below.                                                                                             |

A section route renders its loading state while its loader runs and its error state (`libs/ui`'s
`ErrorPage`, with the request's trace id) when it fails, both inside the shell, so the navigation
stays.

Every page under `src/routes/_signed-in` loads on the server alone (`src/server/console-data.ts`):
the layout route reads the person the session cookie names, and with no session, or one that
ended, it redirects (`307`) to `/signed-out`. The browser keeps what the server loaded and the
navigation's links load whole pages, so no loader runs in the browser and no token or API client
leaves the server.

The shell (`src/components/console-shell.tsx`), phone first, carries the navigation by section
(the current one marked `aria-current="page"`), the slot of the Authority Tree section, which its
beta fills (`authorityTree`), who is signed in, the sign-out form and the dark mode switch. Each
control is a native link or button: it works by keyboard alone and at 360 px.

Dark mode follows the system (`prefers-color-scheme`). The switch, a toggle button the page's
script shows, picks the other mode: the choice is kept in the browser's `localStorage`
(`qauth-ui-theme`), and `src/theme/theme.js`, a script file of the console's own origin, puts it
on the page before its first paint. A choice that matches the system is not kept.

A path no route matches gets the not-found page (`404`), and a page that fails gets the error page
(`500`). Both are `libs/ui`'s `ErrorPage` with the request's trace id, which the log lines carry
too. A route whose guard or loader fails keeps its cause out of the page: the router writes only
an error with no message into the page's state for the browser, and the cause goes to the log
(`src/router.tsx`). Every page is `libs/ui`'s `AppShell`, phone first (ADR-020 §5, criterion 7).
The messages are `libs/ui/locales/en.json`'s `account.*`, English only.

A realm may write its own text for one of them, or for a `ui.*` message of the components the
console shares (#1599). The root route reads the texts on the server for each page
(`src/server/text-overrides.ts`), from the account API with the person's own token
(`account.textOverrides.get`), and gives those of the page's locale to `I18nProvider`; the browser
gets them with the page and asks for nothing. A text that cannot be formatted shows the catalog's
message. A page with nobody signed in, the signed-out page above all, has no token to ask with and
shows the catalog's messages, and so does a page whose read fails, which logs one warning.

## Profile and email address

`/profile` (`src/components/profile.tsx`) reads `account.profile.get` and `account.addresses.get` on
the server (`src/server/profile.ts`, `src/server/addresses.ts`) and shows a block for each thing
there is something of:

- **Your details** (#698; `src/components/profile-details.tsx`): the fields of the realm's profile
  schema that the person edits, in the realm's order, each with the control of its type (one line of
  text, a date, a list), its mark when it is required, the realm's help text and its length rule.
  **Save details** checks what was changed with the check the servers run (`profileValueProblem` of
  `@qauth-labs/shared-user-profile`), says what is wrong under each field and moves to the first;
  otherwise the `profile.update` action sends the changed values alone (`account.profile.update`),
  with the version the page read (`If-Match`). It asks for no recent sign-in. The account API checks
  every value again: a refusal (`422`) names the fields and why, which the page words under each.
  A profile that changed meanwhile (`412`) is not overwritten: the page says so and offers to open
  the current one. The form needs the page's script; Save is disabled until it runs, and no detail
  is ever put in a URL or the console's log.
- The page says **"You have unsaved changes."** beside the button while there are, and the browser
  asks before the page goes (`beforeunload`: the console's links load whole pages, so it covers every
  way out). Safari on iOS never fires that event: there the line on the page is the warning.
- **Set by your organization** (#698): the fields an administrator edits and the values the server
  verified, such as one from a wallet, as text.
- **Email address** (#690): the address the account signs in with, with "Change your email address";
  for a passkey-only account, its contact address, with "Change your contact address", or that it has
  none, so its notices reach it only in its security log, with "Add a contact address". A realm that
  lets only an admin change a sign-in address (`signInAddressChange: blocked`) says so, with no link;
  a contact address is the person's alone.
- **Your groups** (#698): the names of the person's groups, up to the 200 the account API lists, as
  text: an administrator manages them.
- **Language** (#698, ADR-020 fork F): `libs/ui`'s `LanguagePicker`, once the console has more than
  one language installed, so not in 1.0. It posts to `POST /actions/language` (from the console's own
  pages, with the session's check value), and the server keeps the choice for the person in memory, as
  it keeps their session (`src/server/language.ts`): no cookie and no address chooses a language.

`/profile/address` (`src/components/address-change.tsx`) shows the current address, which stays as
it is until the change is done, and a form for a new one. It needs the page's script; Send code is
disabled until it runs, and the new address and the code are posted to the action route as JSON,
never put in a URL, another page or the console's log.

- **Send code** runs `addressChange.start`. What is no email address once its spaces are taken out
  is said under the field and never sent. The action asks for a sign-in of the last two minutes
  (`FreshSignInNeeded`), so the person has three of the API's five minutes left to type the code;
  it reads the account's addresses for which address the change is for (its sign-in address, else
  its contact address), so the page sends the new address alone, and `account.addressChange.create`
  mails an eight-digit code to it, which works for ten minutes. The answer is the same whether or
  not another account signs in with the address: that account's owner is told, and no code goes
  out. The address the account has already (`409`), one the API cannot use (`400`), too many codes
  (`429`) and a realm that blocks the change (`403 disabled_by_realm`) are each said on the form.
- **The code step** asks for the code: its field is numeric, with `autocomplete="one-time-code"`,
  and takes the focus. A code that is not eight digits once its spaces and dashes are taken out is
  said under the field and never sent. `addressChange.confirm` sends it: a wrong code (`400
  invalid_code`) is said under the field, which is emptied; a change that lapsed, or that its fifth
  wrong code ended (`404`), and an address another account took meanwhile (`409`) offer to start
  again; "Use another address" goes back to the form.
- **Done:** a new sign-in address is said as the address the person now signs in with; the API told
  the old one and ended the account's other sessions and every refresh token, the console's own too,
  so the action renews the console's sign-in first (`renewsSignIn` as a function of the answer:
  see "Account actions and the fresh sign-in"). A contact address is said as the account's contact address now.

A confirmation the account API asks a new sign-in for is kept and resumed (not `refusedOnChallenge`,
as an authenticator app's first code is): the mailed code works for ten minutes, as long as the
action runner keeps an action, it is kept for the person and the console session alone and run
once, and asking for a new one would mail again through a capped sender. A resume after the code
lapsed answers `404`, and the page offers to start again.

## Sign-in and security

`/security` (`src/components/sign-in-methods.tsx`) reads the account API's
`account.signInMethods.get` on the server (`src/server/sign-in-methods.ts`) and shows each way the
person signs in, with its status and an action. It handles the four account states: password only,
with passkeys, with an authenticator app, and passkey only.

- **Password**, while the account has one: when it was last changed (a date in the reader's time
  zone once the page runs, in UTC in the server's render), and the change below. A passkey-only
  account has no password block: setting a first password is no account API operation.
- **Passkeys**: how many, with a link to their page. With none, where the realm offers passkeys
  (`passkeys.available`), the entry is an empty state that suggests adding one; where it does
  not, there is no entry.
- **Authenticator app**: on or off, with a link to its page.
- **Recovery codes**: how many are left, once the account has a passkey or an app.

The password change takes the current password and a new one. The realm's length rule
(`password.minLength` and `maxLength` of the read) stands under the new password before anything
is sent, and the form says first what a change ends: the person's sign-ins on other browsers and
devices, and every app's renewals (an access an app already holds runs out on its own). It is the
`password.change` action (below): a wrong current password is said under its field, and a refused
new password lists its reasons under it (`too_short`, `too_long`, `blocklisted`, `too_weak`,
`breached`; a reason the console does not know is left out), each field marked `aria-invalid` and
focused. Without JavaScript the form posts to the action route, which takes JSON alone, so a
password never reaches a URL.

A change ends every refresh-token family of the account, the console's own too (RFC 9700
§4.14.2). The action therefore renews the console's sign-in once it is done (below): the realm's
browser session, which the change kept, signs the browser in again without a page, and the page
then says the password is changed.

## Sessions

`/sessions` (`src/components/sessions.tsx`) reads the account API's `account.sessions.list` on the
server (`src/server/sessions.ts`), up to 100, the most recently used first, and lists each: its
device, read from its user agent, its approximate location (a region and its country, or Unknown,
from the realm's offline location database; never the address), when it signed in and when it
was last active (dates in the reader's time zone once the page runs, in UTC in the server's
render). The session this browser signed in through is marked "This session": the one the API
marks `current`, or, when the token names none (a refreshed access token carries no `sid`), the
one the console's own ID token named. Beyond 100, the page says only the most recent are shown.

None of the section's changes asks for a recent sign-in: they only take access away.

- **End session**, on every session but this browser's (whose sign-out is the header's): the
  `sessions.end` action, which takes a session id alone. The session leaves the list and the page
  says its device is signed out, or that it was already (`404`); the focus moves to what it says.
- **Sign out everywhere…** opens an alert dialog, which keeps the focus inside while it is open,
  cannot be closed while its change is on its way, and gives the focus back to the button when
  it closes. It opens afresh each time, with "Stay signed in on this browser" off.
  - Off, the `sessions.endAll` action ends every session, this browser's too, and every
    refresh-token family of the account. The page then posts the console's own sign-out, which
    goes through the realm's end-session endpoint to `/signed-out`.
  - On, the `sessions.endOthers` action keeps this browser's session, which the API finds by the
    token's `sid`: when the console's token names none, the action first renews the console's
    sign-in (below) so that its token does, and runs once the browser is back. The end ends the
    console's own refresh token too, so the console signs in again through the kept session, and
    the page says every other browser and device was signed out.

Apps that use the account are told of each end (back-channel logout) and can no longer renew
their access; an access an app already holds runs out on its own, which the page says.

While the realm's server has `AUTHORITY_TREE_ENABLED` on, neither sign-out stops the AI agents the
person allowed (#1726). The page and the dialog say that an agent _may_ go on, since the console
cannot tell whether the switch is on, and send the person to `/connected-apps` to remove its access.

## Security log

`/security-log` (`src/components/security-log.tsx`) reads the account API's
`account.securityLog.list` on the server (`src/server/security-log.ts`), 20 entries a page, the
newest first, and lists each: what happened (one of the contract's closed list of kinds), when,
and what its event recorded of it: the device, read from its user agent, the approximate
location (a city, a region and a country from the realm's offline location database; the API
never sends an address), the app it concerns (the name it declared, else its `client_id`, as
text), and the credential of a credential's change. An entry an admin, a realm policy or QAuth
itself caused says so, as does one an admin or an agent made acting for the person. The log
keeps the realm's retention window (90 days by default).

- **The filter** is a form that loads the page again with `?kind=`, every kind in the
  contract's order, and **Show older** a link to the next page with the API's `nextCursor`
  (`?cursor=`); both work without JavaScript. A cursor the API refuses, as one past its time,
  starts again from the newest page of the same kind.
- **This wasn't me**, on each entry the API marks `reportable` (a sign-in not yet reported, never
  the one of the session the console runs through), opens an alert dialog that says what a report
  does, keeps the focus inside while it is open, and gives it back to the button when it closes.
  The `securityLog.report` action takes an entry id alone and asks for no recent sign-in. The
  report ends the session the sign-in started with its refresh-token families, and the account's
  next sign-in on the hosted pages asks for a new password, so the dialog and the answer say the person may be asked for one and to change a
  password someone else may know; the dialog closes, the entry is marked reported, and the
  focus moves to what the page says, with a link to the sessions page. An entry gone from the log
  (`404`) leaves the list, and one reported already (`409`) is marked so.

The console keeps its own copy of the log's kinds and credentials (`security-log-data.ts`), as
it reaches no contract library, only the design system and the plain profile checks; a test holds
them to the OpenAPI document the contract publishes.

## Connected apps

`/connected-apps` (`src/components/connected-apps.tsx`) reads the account API's
`account.consents.list` on the server (`src/server/connected-apps.ts`), 50 apps a page, by when
each was first allowed, the newest first, with **Show more** a link to the next page
(`?cursor=`). A cursor the API refuses starts again from the first page.

Each app is named as the consent screen names it (ADR-019 Decision 6), from the `client` member
the auth server's display rules build, never from the raw `client_name`: its verified host first,
the registrable domain in bold, or "Unverified app"; how the host was verified, or that nothing
was; a warning on a shared hosting address; the name the app gave itself, marked as such; and a
notice on an app that is new to the realm. Three kinds of app also show their client ID, as text and never as
a link, so two that look the same can be told apart: an unverified app, which may give any name; one
on a shared hosting address, which has many tenants; and one that publishes its details, whose client
ID is the whole address of those details. The list shows that address on a host of the realm's
allowlist too, where the consent screen shows the host alone, because the person chooses here which
app to remove. The message after a removal names the same ID. An app whose `client` the page cannot read is shown as unverified, and nothing an app chose (a name, a
scope) fails the page, so an app cannot keep the person from removing it. Under it, what the app
may do and when the person last allowed it. QAuth's own scopes are in the words QAuth ships, and any
other scope is its value as asked for: the account API sends the scopes alone, so a text the realm's
scope catalog or a registered resource gives a scope on the consent screen does not show here.

- **Remove access** opens an alert dialog that says what the removal does and shows the app again,
  keeps the focus inside while it is open, and gives it back to the button when it closes. The
  `connectedApps.remove` action takes a consent id alone and asks for no recent sign-in. The
  removal ends the consent with every refresh token and unredeemed code the app holds for the
  account; an access token it holds works until it runs out, which the page says. The app then
  leaves the list, and the focus moves to what the page says. An entry that was gone before (`404`)
  leaves the list too, and the page says it was out of date, not that the app has no access: an app
  allowed again since has a new consent, which a reload shows.

An app the operator trusts as first party asks the person for no consent, so it is not on the list;
its access ends with the session it came from. The console itself is one, as the migration runner
provisions it (`web_redirect`). So the page never says that no app has access, only that none the
person allowed keeps it.

## Passkeys

`/security/passkeys` (`src/components/passkeys.tsx`) reads the account API's
`account.passkeys.list` and `account.signInMethods.get` on the server (`src/server/passkeys.ts`):
up to 100 passkeys, the newest first, each with its name, whether it syncs to the person's other
devices (or stays on the one that made it), where it is kept when the realm knows it, when it was
added and when it last signed in (or Never). The only passkey of an account with no password says
it is the only way in. Beyond 100, the page says only the newest are shown.

- **Add a passkey** is no account API operation: a passkey belongs to the realm's host
  (ADR-020 §1), so the realm's own pages create it. The `passkeys.add` action refuses a realm that
  offers no passkeys (`409 passkeys_unavailable`), then notes the ids of the passkeys the account
  has and whether a new one would be its first factor beyond its password (no passkey and no
  authenticator app yet), and answers `setUpPasskey` (below): the console's sign-in with
  `?action=setup_passkey`, which asks the realm for `qauth_action=setup_passkey`. The realm signs
  the person in afresh with the account's strongest factor, has their device create the passkey,
  shows the account's first recovery codes when it is its first factor, sends the "passkey added"
  notice, and refuses to bind one to an unclaimed account (a password account whose address
  nobody proved, #641). Back on the page, the passkeys listed that the action did not note are the
  new ones: the page names them, and for a first factor says to keep the recovery codes it was
  shown; with none, it says no passkey was added. The button is disabled until the page's script
  runs, and a browser without it reads why. No mailed code is asked for a first passkey (ADR-017,
  amended 2026-11-08): a passkey bound after a password-only sign-in is new for a window instead.
- **Rename** opens a dialog with the passkey's name, checked as the account contract's display text
  (1 to 64 characters once trimmed, no angle bracket, nothing that renders as nothing) before it is
  sent. The account API takes a rename after any sign-in, since a name is no credential; the
  `passkeys.rename` action asks for the recent sign-in with the account's strongest factor the
  other credential changes need (ACC-02) itself, from the session's ID token: an `auth_time` older
  than five minutes, missing, or more than a minute ahead asks for one at most five minutes old,
  and an `amr` without the factor `account.signInMethods.get` names (`freshAuthenticationFactor`)
  asks for one now (`FreshSignInNeeded`, below). It then reads the passkey with its `ETag` and
  renames it with a JSON Merge Patch under `If-Match`; a passkey changed meanwhile is refused
  `412 precondition_failed`. The dialog gives the focus back to Rename when it closes.
- **Remove** asks first in an alert dialog. The `passkeys.remove` action deletes the passkey: the
  account API asks for the recent sign-in itself, refuses the account's last way to sign in
  (`409 last_credential`) and the last second factor the realm requires of it
  (`409 second_factor_required`), each said in the dialog, and sends the "passkey removed" notice.
  On success the dialog closes first, so the focus returns to Remove before the passkey leaves the
  list, then moves to what the page says. A passkey already gone (`404`) says so.

A rename or removal that waited for a new sign-in runs when the person is back; the shell's resume
answers it, and the page claims it (`useResumedResult`): the list, read before the answer, shows the
new name or drops the passkey, and the page says the outcome. A passkey still new (ADR-017
Decision 8) ends the sessions its sign-in opened when it is removed, so removing one from the
browser that added it may sign the console out.

## Linked sign-ins

`/security/linked-sign-ins` (`src/components/linked-sign-ins.tsx`, #1507) lists the accounts at the
realm's upstream providers and the wallets that sign the person in. It reads the account API's
`account.signInMethods.get`, `account.linkedAccounts.list` and, while the realm offers wallet
sign-in, `account.wallets.list` on the server (`src/server/linked-sign-ins.ts`). Each account shows
its provider, what the person knows it by there (the account API's `label`) and when it was linked;
each wallet, the credential it presented, that credential's issuer and when it was linked. A provider
has no icon yet (#714): the page draws the first letter of its name. The page says in words what a
link allows: whoever can use the linked account or wallet can sign in to this account.

- **Link an account**, one button for each provider the realm offers and the account has none of,
  and **Add a wallet** are no account API operations: the realm proves both sides on its own pages.
  `linkedAccounts.add` and `wallets.add` note what the account has and send the person there
  (`?link=<type>`, `?action=link_wallet`). Back on the page, a link that was not noted is
  the new one, and a wallet linked since at another time took the place of the one before it: an
  account keeps one wallet by default, which the page says beside **Add a wallet** too. With neither,
  the page says nothing was linked. A provider the
  realm does not offer (`provider_unavailable`) or the account already has (`provider_linked`), and a
  wallet for an account with no password (`password_required`), are refused before the person leaves.
- **Remove** asks first in an alert dialog. The account API asks for the recent sign-in with the
  account's strongest factor itself and refuses the account's last way to sign in
  (`last_credential`), which the dialog says with what to add first. What is left can be linked and
  removed at once, with no reload. An account with no password, no
  passkey and no authenticator app cannot give that sign-in, so it has no Remove: the page says to
  add a passkey first.
- **While the realm offers no wallet sign-in** the page says nothing about wallets, asks for none,
  and `/security` leaves them out of its count. The account API still lists and removes them.

The realm and the account API write each link and removal to the security log.

## Authenticator app and recovery codes

`/security/authenticator-app` (`src/components/authenticator-app.tsx`) reads
`account.signInMethods.get` on the server (`src/server/authenticator-app.ts`) and says whether the
account has an authenticator app (ADR-020 §3: SHA-1, six digits, 30 seconds, no choice offered).

- **Set up** needs the page's script, and is disabled until it runs. The `totp.enrol` action asks
  for a sign-in of the last two minutes (`FreshSignInNeeded`, from the ID token's `auth_time`), so
  the person has three of the API's five minutes left to type the first code; the account API asks
  for one with the strongest factor itself. It starts a pending enrolment (ten minutes, nothing
  bound), checks the answer, and draws the QR code from its `otpauth://` URI on the console's
  server (`src/server/qr-code.ts`, the auth server's encoder, copied: an app cannot import an app).
  The page gets the secret, the QR code as an SVG path and when the set-up lapses, never the URI.
  It shows them as the realm's set-up does (CER-05): the QR code inline, dark on white in both modes
  (the console's policy allows no image from elsewhere and no `data:` image); the key as text,
  wrapped anywhere, with "Copy the key" where the browser lets the page use the clipboard; and the
  code's field. A code that is not six digits once its spaces are taken out is said under the
  field and never sent. `totp.confirm` sends it: a wrong one binds nothing and is said under the
  field, with the same key; a lapsed set-up (`404`) or a sign-in grown too old (`refusedOnChallenge`,
  above) offers to start again. No mailed code is asked for a first factor (ADR-017, amended
  2026-11-08): the API answers `emailCode: not_required`.
- Once the code is checked, the API binds the app and sends the "authenticator app added" notice;
  for the account's first factor beyond its password it answers the first recovery codes, which
  the page shows once (below).
- **Remove** asks first in an alert dialog. The `totp.remove` action deletes the app: the API asks
  for the recent sign-in itself, refuses the last second factor the realm requires
  (`409 second_factor_required`), said in the dialog, and sends the "authenticator app removed"
  notice. A removal ends the sessions an app still new opened (ADR-017 Decision 8), which may sign
  the console out.

`/security/recovery-codes` (`src/components/recovery-codes.tsx`) reads `account.recoveryCodes.get`
and `account.signInMethods.get` (`src/server/recovery-codes.ts`): how many codes are left and when
the set was made, with a warning at three or fewer and at none. The count is account data; a code
is never shown again once its set is made. An account with no passkey and no authenticator app has
no codes, and the page links to the pages that add one. **Make new codes** asks first in an alert
dialog, since every code of the old set stops working at once; the `recoveryCodes.regenerate`
action asks the API for a new set, which asks for the recent sign-in with the strongest factor
itself and sends the "recovery codes regenerated" notice.

A new set, and the first one an app comes with, is shown once (`src/components/recovery-code-sheet.tsx`,
as the realm's CER-07 page): the ten codes, Copy (where the clipboard is allowed), Download (a text
file the page makes itself, one code a line) and Print (the list alone, black on white:
`styles/app.css`), then "I have saved my recovery codes" and Done. The codes and the set-up's key
travel only in the action route's `no-store` JSON and stay in the page's memory: never in an
address, a server-rendered page or a log. Done forgets them once the box is ticked, and `pagehide`
forgets them before the browser's back-forward cache keeps the page.

## Account deletion

`/security/delete-account` (`src/components/account-deletion.tsx`), linked from the end of the
sign-in and security section, reads the account API's `account.deletion.preview` on the server
(`src/server/account-deletion.ts`) and says what goes with the account: how many browsers and
devices are signed in, connected apps and ways of signing in it has and, for a developer alone, the
apps and API keys they own. It also says what stays: the service's record of past activity, what
an app was given, and the access an app already holds until it runs out.

- **The typed confirmation:** the page asks for one word, in its own language (`delete` in
  English), and reads it whatever its letter case and the spaces around it. Another word is said
  under the field, and nothing opens. What the console sends is the contract's one value
  (`delete-account`), only after the word was typed.
- **Delete account…** then opens an alert dialog, which keeps the focus inside while it is open,
  cannot be closed while the deletion is on its way, and gives the focus back to the button when it
  closes. It says that nobody can undo this, and that the deletion goes on by itself after a new
  sign-in.
- The `account.delete` action deletes the account. The account API asks for a recent sign-in with
  the account's strongest factor: the console keeps the confirmed deletion for it, as any
  challenged action (below), and the resume runs it once.
- **Once it is done** the console's session ends with the answer (`ended`, below), and the browser
  goes to `/signed-out?deleted=true`, which says the account is deleted.
- **An account only an admin deletes** (`allowed: false`: the realm turned
  `accounts.allowSelfDeletion` off, or the account holds an admin role or owns the client of a
  service account; the API does not say which) shows no list and no form, only to ask the
  organization's administrator. A refusal that says so after the page was loaded (`403
  disabled_by_realm`, `409 conflict`) shows the same.
- Any other refusal is said above the list, and one that may have come after the account was
  deleted says to reload the page: a deleted account's session leads to the signed-out page.

## Sign-in and sessions

`src/server/console-auth.ts`, with `@qauth-labs/node`:

- `GET /auth/login` sends the browser to the realm's `/oauth/authorize` (PKCE S256, `state`,
  `nonce`, the scopes `openid qauth:account:read qauth:account:write`,
  `resource=urn:qauth:aud:account:v1-rc.1`). `?returnTo=<path>` is where the sign-in comes back to,
  a path of the console only. `?maxAge=<seconds>` (a whole number up to 86400; anything else is
  ignored) asks the realm for a sign-in at most that old (`max_age`), which the account API asks
  of a change. `?action=setup_passkey` adds `qauth_action=setup_passkey`, the realm's passkey
  set-up, `?action=link_wallet` adds `qauth_action=link_wallet`, its wallet link, and `?link=<type>`
  adds `qauth_link=<type>`, the link of an account at that provider; each always signs the person in
  afresh. Any other `action`, and a `link` that is no provider type, is ignored.
- `GET /auth/callback` redeems the code with a client assertion of the console's key, checks the
  ID token, and keeps the session in the store. The browser gets `__Host-qauth-session`
  (`HttpOnly`, `Secure`, `SameSite=Lax`; plain `qauth-session` on a loopback `http` origin)
  holding the session's id. A sign-in that replaces a session of the same browser revokes the old
  session's refresh token. A sign-in that fails lands on `/signed-out?failed=true`, except one of
  the three above that the person gave up or the realm refused, once its `state` and `iss` are
  checked: the console's session is untouched, so the browser goes back to the page it left, which
  says that nothing was added.
- `POST /auth/logout`, from the console's own pages with the session's check value
  (`csrf`, an HMAC of the session id under the session secret), revokes the refresh token, drops
  the session and sends the browser to the realm's end-session endpoint, which sends it back to
  `/signed-out`.

A post comes from the console's own pages when the browser's `Sec-Fetch-Site` says `same-origin`,
or, from a browser that sends none, its `Origin` is the console's: the rule the auth server keeps
for its own pages (ADR-019 Decision 6). `Sec-Fetch-Site` decides alone because a form post from a
page with no referrer, as the console's are, carries `Origin: null`.

A session lives eight hours; its access token is refreshed as it runs out. The store is this
process's memory, so several instances of the console need sticky sessions.

## Account actions and the fresh sign-in

`POST /actions/account` (`src/server/account-actions.ts`) runs a change of a section for the
signed-in person, and only the changes the sections register (`src/server/actions.ts`:
`password.change`, `sessions.end`, `sessions.endOthers`, `sessions.endAll`, `passkeys.add`,
`passkeys.rename`, `passkeys.remove`, `linkedAccounts.add`, `linkedAccounts.remove`, `wallets.add`,
`wallets.remove`, `totp.enrol`, `totp.confirm`, `totp.remove`, `recoveryCodes.regenerate`, `securityLog.report`, `addressChange.start`, `addressChange.confirm`,
`connectedApps.remove` and `account.delete` so far): it is no
proxy to the account API. It takes JSON of 64 KiB at most, from the
console's own pages, with the check value:

- `{ "action": "run", "name": "<action>", "input": … }` runs the action. When the account API
  answers the fresh-authentication challenge (`401 insufficient_user_authentication` with
  `max_age`), or the action asks for a recent sign-in itself (`FreshSignInNeeded`, from the
  sign-in the session's ID token dates: its `auth_time` and `amr`), the console keeps the action
  for that person and the browser they ran it from, for ten minutes and one use (ten per person at
  most), and answers
  `{ "kind": "signInAgain", "url": … }`: the console's sign-in with that `maxAge`, coming back to
  the page with `?resume=<id>`. An input larger than 8 KiB as JSON
  is refused (`413`), before the action runs.
- `{ "action": "resume", "id": "…" }` asks for the kept action, back on the page after the new
  sign-in: the shell does it (`src/components/account-action.tsx`). An action that waited for a
  challenge is not run by the sign-in: it answers `{ "kind": "confirm", "id": …, "name": … }` (with
  `detail`, such as the new address of an address change), and the shell says what the change is and
  asks. `"confirmed": true`, the person's word, runs it once; `{ "action": "cancel", "id": "…" }`
  drops it and answers `cancelled`. An id that is unknown, expired, used, another person's or
  another browser's answers `closed`.

`returnTo`, in each post, is the page's own path and query: where a sign-in the action waits for comes
back to. An address of more than 512 characters, or with a character outside printable ASCII, is used
without its query, and a value whose path is no path of the console (another site, `//host`, a
backslash) is `/`.

An action whose answer is shown once names the one page that shows it (`page`:
`recoveryCodes.regenerate` and `totp.enrol`). The sign-in it waits for comes back to that page,
whatever `returnTo` said, and a resume from any other page runs nothing and asks nothing: it answers
`{ "kind": "openPage", "url": … }`, that page with the same `?resume=<id>`, which the shell follows. Its
`confirm` carries the same address as `page`: on a page that could not load, so that nobody would see
the answer, the shell links to it again and does not ask.

A kept action, or a kept result, belongs to the console session that kept it. The sign-in callback
moves it to the session that replaces that one in the same browser (`src/server/console-auth.ts`),
so the resume finds it after the new sign-in; another session of the same person's never does. A
sign-in left open elsewhere, too old for a change, cannot keep the change and send the person a
link whose fresh sign-in would make it.

An action that needs a token from a new sign-in before it changes anything (`sessions.endOthers`,
whose token must name this browser's session) throws `SignInRenewalNeeded`: the console keeps it
as it keeps a challenged one and answers `renewSignIn` with `?resume=<id>`, the console's sign-in
with no `maxAge`, and the resume runs it unasked, since the realm's own session signs the same
person in. A resumed run that needs one again is refused
(`409 sign_in_not_renewed`), never sent round again.

An action whose operation needs the person's passkey for that one change (#1665) is answered
`403 approval_required` by the account API, which changes nothing. No section has one yet. Such an
action declares the operation it calls (`approval`), and names the approval it is handed in its call.
Both come from one function, so that what the person approves and what is sent cannot differ:

```ts
const change = (input: unknown) => {
  const { agentId, ceiling } = input as RootCeilingChange;
  return { params: { agentId }, body: { ceiling } };
};

export const ROOT_CEILING_UPDATE: AccountAction = {
  input: rootCeilingChangeOf,
  approval: (input) => ({
    operation: 'account.agents.rootCeiling.update',
    ...change(input),
  }),
  run: async (api, input, { approval }) => {
    const { params, body } = change(input);
    const path = `/agents/${encodeURIComponent(params.agentId)}/root-ceiling`;
    return (await api.call('PUT', path, body, { approval })).data;
  },
};
```

The console then files an approval of exactly that operation (`POST /approvals`,
`src/server/approvals.ts`), keeps the action for the person and their browser as it keeps a challenged
one, until a minute past the approval's end, and answers
`{ "kind": "approve", "id": …, "name": …, "url": …, "expiresAt": … }`. `url` is QAuth's approval page;
an address that is not on the realm's origin is never handed on. The page shows it and posts `resume`
every three seconds, and each `resume` reads the approval:

- pending, or not readable at the moment: `approve` again.
- approved: the action is no longer kept, and runs once with the approval. The person is not asked to
  confirm it: their passkey was their word on it. When the API or the console asks for a sign-in
  first, the approval is kept with the action, and serves the run after the sign-in if it still
  lasts.
- declined: `refused` with `403 approval_declined`. Expired, withdrawn or unknown:
  `410 approval_expired`. Used by another request: `409 approval_used`. Nothing ran.

`cancel` drops the action and withdraws the approval (`DELETE /approvals/{approvalId}`); it answers
`cancelled` whether or not the account API took the withdrawal. A run with an approval that is
answered `approval_required` again, because what it changes has changed since, is refused with that
code, never sent round again. An approval that cannot be filed is refused with the API's code:
`passkey_required` when the account has no passkey that can approve yet, `account_not_verified` when
nobody confirmed whose it is. With no usable answer it is `502 approval_unavailable`, which is logged:
nothing was changed.

An action that sends the person to a set-up on the realm (`setUp`: `passkeys.add`,
`linkedAccounts.add` and `wallets.add`) changes nothing itself: the console keeps its result as below
and answers `{ "kind": "setUpPasskey", "url": … }`, or `link` for a link, the console's sign-in with
the set-up's parameter, coming back to the page with `?renewed=<id>`, where the page reads it. An action may refuse with a status
and code of its own (`ActionRefused`), answered as the API's refusals are.

An action whose input would go stale over a new sign-in (`refusedOnChallenge`, `totp.confirm`: an
authenticator app's code lasts 30 seconds) is never kept: a challenge, the API's or its own, is
answered `refused` with `401 insufficient_user_authentication`, and the page offers to start again.

An action that ends the console's own refresh token (`renewsSignIn`, the password change and
`sessions.endOthers`; or a function of the action's answer, as for `addressChange.confirm`, whose
answer says whether it changed the address the account signs in with, which ends it, or only a
contact address, which ends nothing) does not answer `done` at once: the console keeps the result for that person, for ten minutes and one
read, and answers `{ "kind": "renewSignIn", "url": … }`, the console's sign-in with no `maxAge`,
coming back to the page with `?renewed=<id>`. The page follows it at once, and so does the shell
when a resumed action answers it; back on the page, the resume answers the kept result. The
action's input (the passwords) is not kept past the action. A result that is gone by then (past its
ten minutes, or kept by another instance of the console) is no change "not made": the change ran
before the sign-in, so the shell says it may have been made and to check the page.

An action that ends the person's account (`endsSignIn`, `account.delete`) leaves nobody to be signed
in: once it is done, the console drops its session, revokes its refresh token, and answers
`{ "kind": "ended", "name": …, "url": … }` with the `Set-Cookie` that removes the session cookie.
The page follows the URL, a page open to a browser with no session, and so does the shell when a
resumed action answers it. The browser is not sent to the realm's end-session endpoint: the realm
ended its own session with the account.

A kept action holds its input, the passwords of a password change among them, in the console's
memory while its sign-in, or its approval, is on its way: past its time it is cleared within a minute,
whether or not anything else is kept or run.

It answers `done` with the action's name and the API's data, `signedOut` when the account API no
longer takes the session's token (any other `401`), `refused` with `502 account_api_unavailable`
when the API cannot be reached (logged), and `refused` with the API's status, code, trace id and,
for `weak_password`, its `reasons` otherwise, with the action's `name`. A
body that is not a JSON object is refused `400` before its check value is read.
`useAccountAction` is the browser side. While an approval is waited for, its state is still `running`,
with the approval in it, and `run` resolves with the answer that ends the wait: a section whose action
declares an approval renders `<ActionApproval state={state} />` beside its outcome, which shows what
waits, the link to the approval page (opened in a new tab, never by itself) and the cancel button. The
shell does the same for a resumed action. A page that is left stops asking: the action then never
runs, and is cleared with its approval's end.

In the browser, a refusal the shell's resume reads goes to the page whose form started the action
when that page claims it (`useResumedRefusal`): the password change says a wrong or refused password
under its field, as for its own post, and the shell says nothing of it. A refusal that may have come
after the change reached the account (`account_api_unavailable`, the page's own
`account_console_unreachable`, or a `5xx` with no problem of the API's, such as a proxy's timeout)
never says the change was not made: it says it may have been, and to reload the page and check.

## Request rules

`src/server/handler.ts`, in this order:

1. A body declared larger than 1 MiB (`Content-Length`) gets `413`, and the connection closes.
2. A `POST` is taken at `/auth/logout`, `/actions/account` and `/actions/language` alone; any other
   method but `GET` and `HEAD` gets `405`.
3. `GET /health` answers `200`, for the container's health check.
4. `/assets/*` is the client build, each file named by a hash of its content and served
   `max-age=31536000, immutable`; a missing one is a `404` page with `no-store`.
5. A path under `/_serverFn` gets the `404` page: Start's endpoint for server functions is never
   reached.
6. `GET /auth/login` and `GET /auth/callback` (a `404` page with sign-in not set up). A browser
   address starts 20 sign-ins a minute at most (`src/server/sign-in-limit.ts`; an IPv6 address
   counts by its /64), then gets `429` with `Retry-After`: each start keeps a pending login in a
   store that holds 10 000, so a client that starts them without end cannot push other people's
   out. The address is the TCP peer, or the `X-Forwarded-For` of a proxy named in
   `ACCOUNT_CONSOLE_TRUST_PROXY`.
7. Every page is `no-store`. A page that fails to render gets a `500` error page and a log line.

Every answer carries these headers (`src/server/headers.ts`), whichever rule gave it:

| Header                       | Value                                                                                                                                                                                                                                       |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Content-Security-Policy`    | `default-src 'none'; script-src 'self' 'nonce-<new for each answer>'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; form-action 'self' <realm origin>; base-uri 'none'; object-src 'none'; frame-ancestors 'none'` |
| `Referrer-Policy`            | `no-referrer`                                                                                                                                                                                                                               |
| `Cross-Origin-Opener-Policy` | `same-origin`                                                                                                                                                                                                                               |
| `X-Content-Type-Options`     | `nosniff`                                                                                                                                                                                                                                   |
| `X-Frame-Options`            | `DENY`                                                                                                                                                                                                                                      |
| `Strict-Transport-Security`  | `max-age=31536000`, or the seconds of `SECURITY_HSTS_MAX_AGE`: only when `ACCOUNT_CONSOLE_URL` is `https` and names no loopback host                                                                                                        |

`form-action` names the realm's origin when sign-in is set up and the realm is on another origin:
Chromium and WebKit apply it to the redirects that follow a form submission too, and the sign-out
post goes on to the realm's end-session endpoint, the signed-out page's sign-in form to its
`/oauth/authorize`.

Start writes the nonce on every inline script it renders (the router's state and the hydration)
and in a `<meta property="csp-nonce">`, where the router reads it in the browser. No answer is
stored by a cache, so no nonce is ever served twice.

A request must arrive within 30 s, its headers within 15 s.

## Settings

| Variable                          | Default           | What it does                                                                                                                                                                                                                                                                    |
| --------------------------------- | ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ACCOUNT_CONSOLE_SESSION_SECRET`  | required          | The console's own session secret, 32 characters or more (`openssl rand -base64 48`). It keys the check value of the console's posts.                                                                                                                                            |
| `ACCOUNT_CONSOLE_ISSUER`          | sign-in           | The issuer of the realm the console serves, exactly as its discovery document names it. `https`, or `http` on a loopback host. The account API is `/account/v1-rc.1` on its origin.                                                                                             |
| `ACCOUNT_CONSOLE_CLIENT_KEY_FILE` | sign-in           | A file holding the console client's private JWK (EC, OKP or RSA) with the `alg` it signs with (`ES256`, `EdDSA`, `PS256`, …; a key Node or jose exports has none, so add it), whose public half the client's registration holds. Mount it as a secret, readable by the console. |
| `ACCOUNT_CONSOLE_URL`             | sign-in           | The console's public origin, with no path. The client's redirect URI is `<origin>/auth/callback` and its post-logout redirect URI `<origin>/signed-out`, and a post must come from this origin.                                                                                 |
| `ACCOUNT_CONSOLE_CLIENT_ID`       | `account-console` | The console's client id at the realm.                                                                                                                                                                                                                                           |
| `ACCOUNT_CONSOLE_TRUST_PROXY`     | none              | The proxies whose `X-Forwarded-For`, `-Host` and `-Proto` srvx believes: single IP addresses, comma-separated. `true`, hop counts and ranges are refused.                                                                                                                       |
| `SECURITY_HSTS_ENABLED`           | `true`            | `false` sends no `Strict-Transport-Security`. The auth server's own setting, as the next one is, with the same checks.                                                                                                                                                          |
| `SECURITY_HSTS_MAX_AGE`           | `31536000`        | How long, in seconds, a browser keeps to `https` on the console's host after each visit: a whole number. With `0`, or a blank value, it forgets the rule.                                                                                                                       |
| `PORT`, `HOST`                    | `3000`, every IP  | Where the server listens.                                                                                                                                                                                                                                                       |

The three sign-in settings are given together or not at all. With none of them the console
starts with sign-in not set up: it signs nobody in, and its signed-out page says so. An invalid
or missing setting stops the server before it listens. `src/environment.test.ts` reads every use
of the environment in the app's code and fails if it finds another variable, or one whose name
says it holds a key other than the client key's file.

The console's client is a client of the realm the issuer names, with `token_endpoint_auth_method`
`private_key_jwt`, the public JWK, the redirect and post-logout redirect URIs above, the grant
types `authorization_code` and `refresh_token`, PKCE, the first-party profile `web_redirect`, the
audience `urn:qauth:aud:account:v1-rc.1` and the scopes `openid`, `qauth:account:read` and
`qauth:account:write`. The audience and the scopes are QAuth's reserved values, which only an
operator gives a client. The migration runner writes that row from the console's public keys
(`ACCOUNT_CONSOLE_CLIENT_JWKS_URI` or `ACCOUNT_CONSOLE_CLIENT_JWKS`, with `ACCOUNT_CONSOLE_URL`
and `ACCOUNT_CONSOLE_CLIENT_ID`, in the realm `ACCOUNT_CONSOLE_REALM`, by default the default
realm): see the docs site's Docker guide, "The account console's client". The seed manifest can
write it as a `clients` entry instead.

## Run, build, check

```bash
pnpm nx build account-console        # dist/apps/account-console: server/index.mjs and public/
ACCOUNT_CONSOLE_SESSION_SECRET="$(openssl rand -base64 48)" pnpm nx start account-console
pnpm nx test account-console         # the routes, sign-in, sessions, passkeys and actions, against a fake realm
pnpm nx lint account-console
pnpm nx ui-checks account-console    # axe, keyboard, phone and links (apps/ui-checks)
```

The unit tests render the app's own routes through the router's server renderer, behind the same
request handler (`src/testing/render.ts`). A parser reads every page they render: each script
carries the answer's nonce, and nothing is inline style or of another origin. The signed-in
tests (`src/console.test.ts`) sign in to a fake realm (`src/testing/fake-account-realm.ts`)
through the node SDK as it ships: its token endpoint checks the client assertion and PKCE, and
its account API refuses a call without the token and answers a change with the
fresh-authentication challenge when the sign-in is older than five minutes. They cover the
sign-in, the pages, the tokens kept out of every page, script, cookie and action answer,
sign-out and the challenge through to the repeated action. The realm signs the person in at
once: the sign-in ceremony is the realm's, and its own suites test it.

The browser checks build the app in the checks' mode (`vite build --mode checks`, where
`?state=loading` and `?state=error` show a section's other states; a production build drops
that code) and serve it with `checks/serve.mts`: the console signed in to the fake realm, behind
a front that sends that session's cookie. A check that changes an account signs in a person of its
own instead (the front keeps the cookies of a browser that holds `qauth-checks-own-browser`, and
the fake realm signs in the person its cookie `fake-realm-person` names): the passkey add goes
through the realm's set-up page, where Chromium's virtual authenticator creates the passkey. CI's `console-smoke` job builds the image and checks
its answers.

In `docker-compose.yml` the `account-console` service sits behind the `consoles` profile, on port 3003:
set `ACCOUNT_CONSOLE_SESSION_SECRET` in `.env`, then `docker compose --profile consoles up -d account-console`.
It starts with sign-in not set up until the sign-in settings are given too.
Without a service name the command starts both consoles, and the other one needs its own secret.
[Consoles](https://docs.qauth.dev/operate/consoles/) sets both up with sign-in, step by step, with
`docker-compose.consoles.yml` on top of that file; `apps/consoles-e2e` runs its commands.

## Imports

The console imports `libs/ui` and the published SDK `@qauth-labs/node` (sign-in, sessions and
the account API's calls), as any client of QAuth would: the Nx tag `type:console` allows
`scope:ui` and `scope:sdk`, and no server library. It may use the interactive entry
(`@qauth-labs/ui/interactive`), since its pages hydrate.
