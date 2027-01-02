---
title: Hosted UI
description: How a browser sign-in runs on the Interaction API and the ceremony app, which screens a person meets, and what your own ceremony app must do.
sidebar:
  order: 3
lastVerified: '2026-12-23'
---

`authorization_code` + PKCE ([OAuth 2.1 Flow, step 2](/integrate/oauth-flow/#2-redirect-the-user-to-oauthauthorize))
sends the browser to QAuth itself for a stretch. Two programs serve that
stretch, both on the realm's origin:

- the **auth server** decides every step, checks every answer and sets every
  cookie. It serves nothing under `/ui/`;
- the **ceremony app** draws the pages, under `/ui/`. It holds no key and no
  secret, and its server receives no password, cookie or code: the forms post
  to the auth server. Its pages are trusted all the same, as a script on one
  could read what a person types. QAuth ships a reference app,
  `apps/ceremony-app`, and a deployment may
  [replace it](#replacing-the-reference-app).

They speak the [Interaction API](/reference/interaction-api/). Your app does
not: it sends the browser to `/oauth/authorize` and gets it back at its
`redirect_uri`, whatever happened in between. An operator must run a ceremony
app behind the realm's origin; without one, no person can sign in with a
browser ([Reverse proxy](/operate/reverse-proxy/)).

## How a sign-in runs

1. **`/oauth/authorize` checks the request.** The client, the redirect URI and
   the response type come first: a request that fails them is never redirected
   to the client
   ([errors](/integrate/oauth-flow/#2-redirect-the-user-to-oauthauthorize)). A
   signed-in browser whose stored consent covers the request gets its code at
   once and sees no page, except for
   [some clients](#a-stored-consent-that-does-not-skip-the-screen).
2. **It starts an interaction.** When a person must act, the server keeps the
   checked request in a new interaction and answers `302` to
   `/ui/interaction/{id}`. The URL holds the interaction's id and no parameter
   of the request. The same answer sets the flow cookie, which binds the
   interaction to this browser.
3. **The ceremony app reads the step.** Its server calls
   `GET /interaction/v1-rc.0/{id}` with the id alone and no cookie. The answer
   names the current step, the other ways on, the step's parameters, its CSRF
   value and the realm's brand, and holds no personal data. What is personal,
   such as the account's address, is read by the page's own script, in the
   browser, with the flow cookie.
4. **The page's form posts to the auth server.** Its action is
   `/interaction/v1-rc.0/{id}/answer`, on the same origin, so an answer never
   passes through the ceremony app. The server checks the origin, the flow
   cookie, the CSRF value and the step before it reads the answer.
5. **The server answers with the next page.** A form post gets `303` to
   `/ui/interaction/{id}`, where the next step is read, until the interaction
   ends.
6. **The browser goes back to the app.** The request is checked and decided
   again when the interaction ends, then the code (or the error) goes to the
   client's `redirect_uri`. The pages allow a form to lead to their own origin
   only (`form-action 'self'`), so a form post whose end is on another origin
   gets a small page of the auth server that leads on at once, with a
   "Continue" link for a browser that does not follow it. A page that answers
   as JSON gets the location instead.

An interaction ends at the latest `INTERACTION_TTL` after it started, and after
ten minutes when nobody has answered it. An unknown, expired or finished
interaction, and an answer from a browser that does not hold its flow cookie,
all get the same `410` `interaction_expired`: the page asks the person to start
again from the app. A browser may have up to four interactions under way, so a sign-in in a
second tab does not end the first.

`prompt=none` never starts an interaction: what would need a person is an
error at the `redirect_uri`.

The [Interaction API reference](/reference/interaction-api/) holds the
operations, every step with its parameters and answers, and the errors.

## The steps a person meets

Which step comes next is the server's decision, from the account, the realm's
policies and the request. The names below stand for
`urn:qauth:ia:<name>:v1-rc.0`; each links to its contract.

| Step                                                                                                                                                                               | What the person does                                                                                                               |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| [`identifier`](/reference/interaction-api/#identifier)                                                                                                                             | Gives the email address. The request's `login_hint` fills it in                                                                    |
| [`password`](/reference/interaction-api/#password)                                                                                                                                 | Gives the password                                                                                                                 |
| [`webauthn_get`](/reference/interaction-api/#webauthn_get)                                                                                                                         | Uses a passkey                                                                                                                     |
| [`webauthn_create`](/reference/interaction-api/#webauthn_create)                                                                                                                   | Adds a passkey, offered or asked for                                                                                               |
| [`totp`](/reference/interaction-api/#totp), [`totp_setup`](/reference/interaction-api/#totp_setup)                                                                                 | Gives the authenticator app's code, or sets the app up                                                                             |
| [`recovery_code`](/reference/interaction-api/#recovery_code), [`recovery_codes`](/reference/interaction-api/#recovery_codes)                                                       | Uses a recovery code, or saves a new set                                                                                           |
| [`email_code`](/reference/interaction-api/#email_code)                                                                                                                             | Types the 8-digit code mailed to the address                                                                                       |
| [`new_password`](/reference/interaction-api/#new_password), [`password_reset`](/reference/interaction-api/#password_reset)                                                         | Sets a password, or starts a reset                                                                                                 |
| [`captcha`](/reference/interaction-api/#captcha)                                                                                                                                   | Passes the bot challenge                                                                                                           |
| [`upstream`](/reference/interaction-api/#upstream), [`upstream_link`](/reference/interaction-api/#upstream_link)                                                                   | Picks an upstream provider, and says what a new identity is for                                                                    |
| [`wallet`](/reference/interaction-api/#wallet) and the other wallet steps                                                                                                          | Signs in with a wallet, or links one ([Wallet login](/integrate/wallet-login/))                                                    |
| [`select_account`](/reference/interaction-api/#select_account)                                                                                                                     | Picks one of the browser's accounts                                                                                                |
| [`consent`](/reference/interaction-api/#consent)                                                                                                                                   | Allows or denies the app's request                                                                                                 |
| [`device_code`](/reference/interaction-api/#device_code), [`device_confirm`](/reference/interaction-api/#device_confirm)                                                           | Enters a device's code, and confirms the device                                                                                    |
| [`profile`](/reference/interaction-api/#profile)                                                                                                                                   | Fills in, or looks over, the realm's profile details                                                                               |
| [`logout_confirm`](/reference/interaction-api/#logout_confirm)                                                                                                                     | Confirms a sign-out an app asked for                                                                                               |
| [`account_setup`](/reference/interaction-api/#account_setup), [`admin_enrolment`](/reference/interaction-api/#admin_enrolment), [`approval`](/reference/interaction-api/#approval) | Sets up an invited account, enrols an admin's first passkey, approves a security operation or a change to the person's own account |

Three more names, `register`, `sign_in` and `add_account`, are ways from one
path to another rather than pages.

## Signing in

The first step asks for the email address, with the realm's other ways in
beside it. While passkeys are on (`WEBAUTHN_ENABLED`) and the request has no
`login_hint`, it asks for a passkey first and offers the address beside it. A
realm with passkey-first off (`signIn.passkeyFirst`) asks for the address first
and offers the passkey beside it.

- **One answer for every address.** The steps, the messages and the errors of
  an address that has an account and one that has none are the same, up to the
  point where the person proved something. A wrong password is
  `invalid_credentials`, whatever the account's state.
- **The strongest factor decides.** An account that holds a passkey gives it
  after the password; otherwise an account with an authenticator app gives its
  code; otherwise the realm's MFA policy may ask the person to set a second
  factor up before the sign-in completes.
- **Too many wrong answers** make the next one wait. The page says until when.
  The limits are the operator's
  ([Observability](/operate/observability/#per-account-failure-ladder)).

### The realm's sign-in methods

A realm allows one or more of the password, the passkey, the wallet and the
upstream providers (`signIn.methods`, every one of them by default; the admin
console's "Sign-in methods" screen). The policy is read on every step, so a
change reaches the sign-ins that are under way.

- **A method the realm does not allow is not offered and not accepted**, on the
  hosted pages and at the
  [authorization challenge endpoint](/integrate/first-party-login/) alike. An
  answer that uses one is not checked, however right it is, and the person gets
  a step the realm allows. A sign-in that already used the method ends, and the
  person starts again.
- **Nothing sets one up either.** Without passwords there is no password reset,
  and a sign-up makes a passkey alone. Without passkeys no passkey is offered
  after a sign-in. A realm that allows neither takes no sign-up but the one
  an upstream provider starts.
- **The accounts keep what they have.** Turning a method off deletes no
  password, passkey or link. An account whose only method is turned off cannot
  sign in until the realm allows it again. An account that holds a passkey still
  has to prove more than its password: in a realm that turned passkeys off, it
  signs in with the password and a recovery code. The console says so before the
  change is saved. On the account page, that sign-in may remove the passkey, which
  no longer signs in; until it does, the changes that ask for the passkey, such as a
  new password or new recovery codes, stay closed to it.
- **The operator realm keeps passkeys.** Its admins sign in and approve with
  nothing else, so a change that takes the passkey away there is refused.

Turning a method off ends no session and no token: a person who signed in with
it stays signed in until the session ends.

An app may ask for more than the realm: an admin gives its client a
[sign-in policy of its own](/operate/clients/#a-clients-own-sign-in-policy) (#1511),
with fewer methods, a second factor, passkey first or a shorter step-up window.
The hosted pages then follow the stricter of the two at every step, and a
browser session that does not meet it leads to a sign-in, not to a code.

### The session

The sign-in sets the session cookie `__Host-qauth_session` with a new session
id. The session lives until its absolute end: `SESSION_COOKIE_TTL` from the
sign-in, or the realm's `sso_max_lifespan` when it sets one. Use does not
extend it, and `sso_idle_timeout` can end it sooner.
"Sign out everywhere", in the account console or through
[`POST /account/v1-rc.1/sessions/end-all`](/integrate/api-reference/#post-accountv1-rc1sessionsend-all),
ends every browser session of the user. With the Authority Tree on, it leaves the
[agents they allowed](/integrate/agent-authorization/#when-the-approval-ends) running.

### Step-up

A request asks for a sign-in although the browser has a session when it carries
`prompt=login`, when the session's sign-in is older than its `max_age`, or when
it asks for a dangerous scope (`write:*`, `agent:admin`, `agent:exec`, every
`qauth:admin:*`) and the sign-in is older than the realm's step-up window. The
person signs in again to the account of the session, whose address is filled in,
and the request goes on. The same rule is checked again when the code is issued:
a consent left open too long leads to a sign-in, not to a code.

The step-up window is the realm's `signIn.stepUp.freshSignInSeconds`: two
minutes by default, from one minute to one hour. A sign-in inside it also
answers `prompt=login`. An app that needs an exact age sends `max_age`, which
the window never widens.

### Several accounts, and the account chooser

A browser can hold up to five signed-in accounts. A request goes on with the
one it used last, or with the one its `login_hint` or `id_token_hint` names.
`prompt=select_account` shows the
[account chooser](/integrate/oauth-flow/#several-accounts-on-one-browser): the person picks a
signed-in account, signs one out, or uses another.

A screen that shows an account offers two ways out of it. "Not you? Sign out"
ends that account's session in this browser and starts the sign-in again. "Use
another account" starts a sign-in and ends no session. Both start at the
passkey, with the other ways beside it, where the realm or the client asks for
it first, else at the address; the request's `login_hint` is not used again.

### Passkeys

The `webauthn_get` step names no account in its options, and a refused passkey
gets the same answer whatever was wrong. An authenticator that did not verify
its user is refused. After a password sign-in, the hosted pages may offer to
add a passkey, unless the realm turned the offer off
(`passkeys.offerAfterSignIn`). A client can ask for one with
[`qauth_action=setup_passkey`](/integrate/oauth-flow/#adding-a-passkey-qauth_actionsetup_passkey).
Passkeys need JavaScript.

### Authenticator app

An authenticator app (TOTP) is a second factor. The set-up step shows the new
secret as a QR code and as text, and binds it only once the first code is
right. The secret is personal data: only the browser that holds the flow cookie
reads it, as an image from `…/qr-code`, as text from `…/totp-key` or in the
step's personal read. A verified account sets one up after a fresh sign-in; an
[unclaimed account](/operate/accounts/#unclaimed-accounts) sets up none. The
first second factor comes with a set of recovery codes. Wrong codes count per
account. At 100 in a row the app is turned off, while the account keeps an
unused recovery code or another usable second factor.

### Recovery codes

A recovery code stands in for a lost second factor, and works on these pages
only: the first-party login endpoint answers `redirect_to_web` instead. A code
is `xxxx-xxxx-xxxx-xxxx`; capitals, spaces and dashes do not matter. Each works
once, adds no `amr` value and never meets an MFA policy. A used code is mailed
to the owner, and the next step says that it was used.

A new set of ten is shown once. The first read with the flow cookie takes it,
the page's script or the text-file download alike; a later read gets `410`
`already_shown`. The person confirms that the codes are saved before the
sign-in goes on. One who did not save them cancels, and the next sign-in shows
a new set.

## Creating an account from the sign-in

A person creates an account on the hosted pages; no route takes a registration
from an app's own form, but for the experimental [first-party
login](/integrate/first-party-login/). An app starts one with `prompt=create`,
or the person picks it here. The sign-in offers "Create account" beside its
first step (#1079), so a person without an account need not go back to the
client for a [`prompt=create`](/integrate/oauth-flow/#registration-promptcreate)
request. It is offered while the realm allows sign-up (`accounts.allowSignUp`),
the client's operator-set `hosted_flows` name `register`, and the request
carries no `max_age` and no `prompt=login`. It is offered before anyone is named
and reads no account, so it is the same for every person.

Picking it turns the sign-in into the registration `prompt=create` starts, in
the same interaction and for the same request: the bot challenge first where
the realm or the client requires one, then the address, its mailed code and a
new password, or a passkey while passkeys are on. The registration ends in a
code with no `amr` and no `auth_time`, and starts no browser session. Its
address step offers "I have an account", which leads back to the sign-in.

The rules are read again on every answer: once the realm or the client stops
allowing sign-up, picking "Create account" is refused, and the sign-in stays
where it was. A sign-in to
[link an upstream account](#linking-an-upstream-account-to-an-existing-one)
never offers it.

## The profile details

A realm may keep more about its people than how they sign in: the fields of its
[user profile schema](/reference/realm-policies/#userprofile), each edited by the
person or by an admin. The hosted pages ask for the person's own fields with the
`profile` step (#1506). It comes last, after every factor, the recovery codes and
anything else the sign-in owes, and before the app gets its code:

- **At sign-up**, once the account is created. An optional field can stay empty.
- **At the first sign-in through an upstream provider**, once its account is
  created. The page starts with what the provider sent for the fields, through its
  [claim mappers](/reference/token-mappers/#identity-provider-mappers), and the person checks it. It never
  names, matches or links another account.
- **At a later sign-in**, when a required field of theirs has no value. The answer
  is stored, so the next sign-in does not ask.
- **When an admin asked for it** with the
  [required action](/operate/accounts/#manage-accounts-through-the-admin-api) `complete_profile`.

An answer is checked against the schema as it is then. A refused one stores
nothing, and the step comes back with `profile_rejected`, each refused field and
why. A field only an admin edits is never in the step, and an answer that names one
is refused. An accepted value is the person's own word: it is stored as
`self_reported`, never as verified, and a token carries it only through a
[token mapper](/reference/token-mappers/), but for the
[display name](#the-display-name). It records
[`user.profile_changed`](/reference/events/#userprofile_changed-v1-rc0) when it
changed a value. The values already known are personal
data, which the step's personal read answers to the browser that holds the flow
cookie. The page works without JavaScript, but then it cannot show them: it says so,
and a field left empty keeps what the account has.

A person who cancels gets no code, and the app gets `access_denied`. The account
stays, and its next sign-in asks again while a required field has no value.

A sign-in with a [wallet](/integrate/wallet-login/) does not ask for the details,
as it asks for no other required action: a missing field and a `complete_profile`
wait for the person's next sign-in another way.

The [first-party login endpoint](/integrate/first-party-login/) does not serve this
step: where the details are due, it answers `redirect_to_web`, and the person gives
them on the hosted pages. A registration there gets the same answer from its first
request, before anything is created, while the realm requires a field the person
edits.

### The display name

A new realm's schema has one field, `name`: the person's display name, which apps
receive as the [`name` claim](/integrate/oauth-flow/#the-name-claim). It is
optional, so a sign-up shows the page and the person may leave it empty
([#1094](https://github.com/qauth-labs/qauth/issues/1094)).

```json
{
  "name": "name",
  "label": "Name",
  "help": "The apps you sign in to may show it to other people.",
  "type": "text",
  "required": false,
  "editor": "user",
  "validators": [{ "kind": "length", "min": 1, "max": 100 }]
}
```

It is a field like any other, edited on the admin console's user profile screen or
in the realm file's `policies.userProfile.fields`:

- **Require it** with `"required": true`. An account with no name is then asked
  once, at its next sign-in, before the app gets its code. One whose first and last
  name an admin or an import gave has a name, and is not asked.
- **Give it to your admins** with `"editor": "admin"`. The person then sees it and
  does not change it. A name the person gave before is not the claim any more: the
  first and last name are, until an admin writes the field.
- **Remove it**, and nobody is asked. The claim is then the first and last name
  alone.

A person replaces a first and last name an admin gave, and cannot remove them: with
the field emptied, those are the name again. An admin does not change the name a
person gave while the field is the person's.

A realm from before this field keeps the schema it has, without it: add the field
above to ask for names there. A realm that already had a field of its own named
`name` now releases that one's value as the claim.

## Resetting a password

The password step offers "Forgot password?" to every client the realm serves,
except on a request that asks for a fresh sign-in. The
[OAuth 2.1 flow](/integrate/oauth-flow/#password-reset) describes what the
reset asks for and what it ends. An account that also holds a passkey or an
authenticator app proves it before the new password.

## The consent

The consent step shows what the app asks for: each scope with its text, the
resources the token is for, the client and the signed-in account. The person
picks "Allow" or "Deny". A denial is `access_denied` at the `redirect_uri`.

"Remember this decision" is ticked by default. It stores the consent, which
lets later requests for the same scopes and resources skip the step, and lists
the client among the person's connected apps in the account console. Unticked,
the approval is for this once: nothing is stored, and `/oauth/token` returns no
`refresh_token` for that code.

An approval grants the scopes the step showed, which the server kept; the
answer names none. When the client may no longer have one of them, the app gets
`invalid_scope` and no code.

The screen names the client by what the server verified about it, never by the
name the client gives itself
([ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/)
Decision 6):

- A client whose `client_id` is a Client ID Metadata Document URL is shown by
  that URL's host, in its ASCII (`xn--`) form, with the registrable domain in
  bold. A host under a shared-hosting suffix (the private section of the Public
  Suffix List) is flagged. With the default `accept-any-https` trust policy, a
  document anyone can publish on a host that serves anyone's files appears
  under that host, so the screen shows the whole URL under it, as text: its
  path says whose document it is. In a realm whose `allowlist` trust policy
  accepts the host, the host stands alone. A deployment that accepts
  third-party agents should give each realm the `allowlist` trust policy
  ([CIMD](/operate/docker/#what-the-consent-screen-shows-for-a-cimd-client)).
- A client the operator provisioned is shown by the domain the operator set on
  it: `verified_domain` in the `db:seed-oauth-clients` manifest, or
  `db:set-client-verified-domain` for a client that exists already.
- Any other client, a dynamically registered or developer-portal one included,
  is shown as an unverified app, with the host that receives the code.

A redirect to a loopback address is shown as "this device", with a warning. The
name the client declared comes after all of this, labelled as declared, cut to
64 characters and stripped of control and bidirectional characters. No logo or
link the client supplied is shown.

A client that is new to the realm gets a notice that says so, for
`DYNAMIC_CLIENT_BADGE_DAYS` days (30 by default): one that registered itself,
and one known by its Client ID Metadata Document URL, from when the realm first
stored it ([CIMD](/operate/docker/#what-the-consent-screen-shows-for-a-cimd-client)).
Any other client, one that the operator or a developer registered, never gets it.

Since the screen always says where the code goes, registration refuses a
redirect URI it could not show: a host that is not a DNS name of valid labels
(an underscore, an empty label), an IPv6 address other than loopback, or a
private-use scheme longer than 64 characters.

### An AI agent client

For an agent client (one with `is_agent`, see
[Agent Authorization](/integrate/agent-authorization/#1-agent-client-type-is_agent)),
the screen adds two lines after the "Signed in as" line. They are QAuth's own
text, never anything the client declared:

- **"This app is an AI agent."** The name the client declared stays in its
  own line, labelled as declared.
- **How long the agent may keep working.** In a realm without
  `sso_max_lifespan`: "It may keep working until you revoke it." In a realm
  that sets one: "It may keep working until you revoke it, or until &lt;the
  limit&gt; after you signed in, whichever comes first." The limit is written
  as an exact duration that names every unit it holds: `3600` is "1 hour",
  `5400` "1 hour and 30 minutes".

The second line is the end of the agent's refresh-token family. Without a
limit each refresh moves the family's end forward, until the user revokes the
consent in the account console, except for a browser-based agent (a public client
with an `https` redirect URI), whose family ends when its first refresh token
expires. With one, the family ends no later than its start
plus the limit and the end of the browser session behind the code, and that
session ends the limit after the sign-in
([Refresh Token](/integrate/oauth-flow/#refresh-token-rotation)). Three things
the line leaves to this description:

- **The family needs a remembered approval and a stored consent.** The code
  exchange issues an agent a refresh token only for an approval that was
  remembered, and only under a stored consent that covers the code. An
  approval with **Remember this decision** unticked yields no refresh token,
  even under a consent the user remembered on an earlier visit or in another
  tab since: the agent stops when its access token expires. Unticking the box
  does not remove that earlier consent (revoke it in the account console). A
  client whose metadata stops naming it an agent before it redeems the code
  is held to the same rule: the code records that it was approved for an
  agent.
- **An access token outlives both ends.** Revoking the consent and the
  family's end stop refreshes; an access token already issued works until it
  expires, after the realm's access token lifetime
  (`tokens.accessTokenLifespanSeconds`, 15 minutes by default) or, for a
  `development` client, its `tokens.developmentAccessTokenLifespanSeconds`. With
  the Authority Tree on, an agent's token that carries `tree_id` lives at most 300
  seconds, or 900 in `development`. One without it, such as from an approval before
  the tree was turned on, keeps the realm's lifetime
  ([which ones](/operate/token-checks/#the-window-of-an-agents-token)).
- **The limit is the one the screen states.** It is the realm's limit when
  the consent step starts. A limit the operator changes later applies
  to the family as the Refresh Token section describes, not as the screen said.
  A browser session keeps the end it was given at sign-in, so after a realm
  raises `sso_max_lifespan`, a family started from a session signed in before
  the change ends at the earlier of its start plus the new limit and that
  session's own end, which the old limit set.

#### A stored consent that does not skip the screen

A stored consent never skips the screen for these clients: every authorization
request shows it, and `prompt=none` answers `consent_required` with no code.

- An agent client (ADR-015 Decision 11).
- A public client (`token_endpoint_auth_method` `none`) whose request names a
  redirect URI that is not `https`: a loopback address such as
  `http://127.0.0.1/callback`, or a private-use scheme such as
  `com.example.app:/callback`. Nothing about such a request says which program
  sent it (draft-ietf-oauth-v2-1-17 §7.3.1). A native app that uses a claimed
  `https` redirect URI is not asked again, and a refresh token spares the
  others the question.
- A client that registered itself less than `DYNAMIC_CLIENT_BADGE_DAYS` days ago
  (30 by default), so that the person sees the notice at each request while the
  client is new. A client known by its Client ID Metadata Document URL gets the
  same notice but is not asked about again because of it: the server verified
  the address the client comes from, and that address is what the person allowed.

The decision is taken for the screen the user saw. A client whose `is_agent`
changes between the screen and the decision (a Client ID Metadata Document can
change it) gets nothing from that decision: the request is decided again, and the person
sees the screen the client needs now.

### A first-party client

An operator can mark a client as first party: the seed manifest's
`first_party_profile` ([Docker](/operate/docker/)), which no registration path
can set
([ADR-017](/reference/records/adr/017-first-party-login/) Decisions 2
and 9). For such a client the operator's decision stands in for the user's
consent, an administrative consent:

- `/oauth/authorize` issues a code without this screen when none of the
  requested scopes is dangerous (`write:*`, `agent:admin`, `agent:exec` and
  every reserved admin scope, `qauth:admin:*`) and the request does not carry
  `prompt=consent`. Under `prompt=none` it issues the code too, for a
  `web_redirect` client.
- The waiver never covers an admin sign-in (#959). A first-party client that
  asks for a `qauth:admin:*` scope, such as an admin console asking for
  `qauth:admin:security`, shows this screen every time, and the code needs a
  sign-in inside the realm's step-up window, as for any dangerous scope below. The admin
  API checks the sign-in itself as well, whatever the client: it runs a
  security operation only on a token whose sign-in is at most 300 seconds old
  ([Security operations](/reference/security-operations/#fresh-sign-in)).
- The waiver stores nothing for the user: unless the user once remembered a
  consent for the client on this screen, the client is not listed among their
  connected apps. The code records that the waiver let it through, and
  `/oauth/token` holds it to the waiver's rule, never to a stored consent
  (#958). It returns a `refresh_token` for such a code, to a client whose
  `grant_types` list `refresh_token`, only when three things hold at the
  exchange: the client's profile still holds, none of the code's scopes is
  dangerous or a reserved admin scope (`qauth:admin:*`), and the browser
  session the code was issued in is still live.
  Otherwise it returns the access token (and ID token) alone, even when the
  user once remembered a consent that covers the request: for a waived code
  that consent decides nothing. A code the user approved on this screen is
  left to the stored consent, as for any client.
- A refresh-token family the waiver started has no consent to revoke, so
  the user ends it through the browser session it came from, and the
  operator through the client's profile:
  - **The browser session ends.** Signing out of QAuth
    ([RP-initiated logout](/integrate/oauth-flow/#rp-initiated-logout)),
    ending the session or every session in the account console, a
    password change or reset, disabling the account, and the session's own
    end all end it: its absolute end, or the realm's `sso_idle_timeout` when
    the session sits idle. So does a new sign-in of the same account in that
    browser, which replaces the session (any `prompt=login`, `max_age` or
    fresh sign-in for a dangerous scope, at any client, including the login a
    `native_backend` client's requests ask for), and a sixth account signing
    in there, which
    pushes out the least recently used one. The client then runs
    `/oauth/authorize` again, silently with `prompt=none` while the browser is
    signed in, for a code that starts a new family. Ending the session in the
    account console, and a
    password change, revoke the family at once; on any other path its next
    refresh fails with `invalid_grant` and revokes it.
  - **The operator removes the profile.** Removing it through the admin API
    revokes every refresh family of the client (#631); a family that is still
    live, because the profile was taken off another way or stopped holding,
    fails its next refresh the same way.
  - **Its lifetime runs out.** The family never outlives the session's end,
    even in a realm that sets no `sso_max_lifespan`, nor its start plus
    `sso_max_lifespan` when the realm sets one.
  - **An access token outlives it.** One already issued works until it
    expires, as after any revocation.
- Every such code is recorded as a
  [`consent.administrative`](/reference/events/#consentadministrative-v1-rc0)
  event: the profile it rests on, the scopes and resource indicators it
  covered, and the endpoint.
- A dangerous scope or `prompt=consent` shows this screen, as for any client,
  even when a stored consent covers the request. Under `prompt=none` such a
  request answers `login_required` when a fresh sign-in is due (a dangerous
  scope on a sign-in older than the realm's step-up window), else
  `consent_required`.
- A client whose profile is `native_backend`, the backend of a native app, has
  every request treated as `prompt=login`, whatever the request says: a
  browser that already holds a session meets the sign-in unless its sign-in
  is inside the realm's step-up window, and `prompt=none` answers `login_required`
  however recent the sign-in. Allowing the consent step for such a client asks for
  the same fresh sign-in. So a native app's browser leg completes only on a
  sign-in inside that window, the one `prompt=login` gives every
  client, never on an older session. Its own `prompt=consent` still shows this
  screen.

A client whose profile does not hold, because its row breaks one of the
profile's rules or its policy does not parse, is treated as a client without
one.

## Upstream providers

The sign-in's first step lists the realm's upstream identity providers, in the
realm's order, a hidden one left out (#639). A client can send the person
straight to one with
[`qauth_upstream=<type>`](/integrate/oauth-flow/#routing-to-an-upstream-provider).
The auth server shows a short page of its own on the way, "Continuing to your
sign-in provider", which leads on at once. The provider sends the browser back
to `/upstream/{type}/callback` on the realm host.

Each provider in the step has the name an admin gave it and, when it has one,
an `icon`: an absolute URL on the realm host, which serves the PNG at
`GET /interaction/v1-rc.0/upstream/{type}/icon/{digest}` (#714). The icon only
decorates the button, so a page that shows none loses nothing.

Only the browser that started may complete the sign-in, once. The account is
found by the provider's subject under its issuer, never by email.

A callback that refuses brings the browser back to the `upstream` step, with
the other ways in beside it, the provider in `error_provider`, the refusal in
`error` and the `trace_id` the server logged it under (#1081, #1106). Nothing
goes to the client. The `error` is one of a closed set, and each is the same for
every account (ADR-017 Decision 4):

| `error`                | When                                                                                                                      |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `provider_declined`    | The person cancelled or refused at the provider.                                                                          |
| `provider_error`       | The provider answered another error, or an answer that failed its checks.                                                 |
| `provider_unavailable` | The provider could not be reached or used.                                                                                |
| `unknown_identity`     | The identity the provider proved signs in to no account here: no account holds it, or the account cannot sign in with it. |
| `too_many_requests`    | The realm's sign-in limits held the attempt back.                                                                         |
| `service_unavailable`  | A store the sign-in needs could not answer.                                                                               |

A callback with no interaction left (it expired or moved on, or the browser is
not the one that started it) goes to the
[ceremony app's error page](#the-ceremony-apps-error-page) when the realm names
one, and otherwise shows the auth server's own error page, with the trace id.

The provider proves the account as a password does. An account that holds a
passkey gives it after the provider, or a recovery code in its place; the
realm's MFA policy applies; and where the realm requires verified accounts, an
account the provider left unverified has its address verified with a mailed
code.

The provider's sign-in is no second factor, and an authenticator app after it
does not complete one (#1466). So where the MFA policy requires a second factor
of an account that signs in only through a provider, the sign-in asks the person
to set up a passkey, with no way to skip it, and then to use it. From then on
the account gives that passkey after the provider. This needs passkeys: where
the realm or the client does not allow them, or the server has them off
(`WEBAUTHN_ENABLED`), such an account cannot finish signing in while the policy
stands; nor can an unverified account whose address no code can verify, since it
binds no passkey. The admin console's "Sign-in methods" screen says what the
realm's MFA policy asks of these accounts, before a change is saved.

### Linking an upstream account to an existing one

An identity no account holds does not create an account at once (#670). The
[`upstream_link`](/reference/interaction-api/#upstream_link) step asks first: "I
already have an account", or a new account, which it offers only when the realm
allows sign-up and the new account can be verified. The step names the provider
and, in its [personal data](/reference/interaction-api/#upstream_link), the
account at that provider in a short form (`a…@gmail.com` for an address the
provider verified, `a…` for anything else), so a person whose
browser is signed in there as someone else sees it and cancels. The page shows it
with JavaScript, and tells the person to cancel if the account is not theirs with
or without it. The step names no
QAuth account, and QAuth never looks an account up by an email address.

"I already have an account" goes on to a sign-in to that account in the same
interaction, under its MFA policy: the password or the passkey, then the
second factor the account or the realm asks for. No password reset is offered
during it. The realm's other upstream providers are, beside its first step,
never the one being linked (#1080), so an account made through one provider
links a second by signing in with the first. Such a provider proves the
account only through an identity the account already holds: one no account
holds signs in to nothing and creates nothing, whatever address the provider
gives, and a passkey the account holds is still asked for after it. Once that
sign-in completes, the identity joins the account it proved, the security log
records the link, and the owner gets an email notice, which names the account at
the provider in the same short form, at the account's contact address (an
account with none has the security log alone); the authorization request goes on as after any sign-in. An identity another account holds, or
took meanwhile, or an account that already has an identity of that provider,
is refused, and nothing reaches the client: the ceremony page shows the
`upstream_link` step again with the reason as its `error` (`already_linked`,
`provider_linked`, `account_unavailable`), where the sign-in had finished the
interaction as the first step of the request's next one (#1081). The step
takes no answer; its cancel ends the request with `access_denied`.

A signed-in account links a provider through an authorization request with
[`qauth_link=<type>`](/integrate/oauth-flow/#linking-an-upstream-account): the
provider first, then the same step with no new account to start, then the same
fresh sign-in.

## The device pages

The code entry of the
[device authorization grant](/integrate/oauth-flow/#device-authorization-grant-rfc-8628)
(#660, #661; ADR-020 §3) runs on the same interactions: `GET /device`
starts it, and the ceremony app's `/ui/interaction/{interactionId}` shows its
steps. They work without JavaScript,
and no page has the code in its URL.

- **"Enter the code from your device"**, for the `device_code` step: one
  field, which takes the code in capitals or not, with or without the dash. A
  wrong, an expired and a used code get the same message, and a throttled
  entry shows how long to wait.
- **"Is this your device?"**, for the `device_confirm` step, always asked, also
  after a link that holds the code: "Only continue if you started this on a
  device in front of you. Nobody else should have given you this code.", the
  code to compare, the app as the consent page shows it, and where the
  request came from: when it started, the approximate location, the network
  and the user agent, each shown as unknown when QAuth knows nothing of it.
  Nothing goes on until the person presses "Continue" or "Deny", and
  "Continue" always leads to the consent page. It stays off while the page
  could not load where the request came from, with "Try again" beside it.
- **The end**: "Return to your device" after an approval, and a page for a
  denial, a code that expired, a request that can no longer be approved and
  one left undecided, on the realm's error page (`code=device_finished`) or,
  in a realm that names none, on `GET /device/status`. An answer given after
  the code expired, on the confirmation or on the consent page, ends there
  too, while the page's interaction lives (`INTERACTION_TTL`, and ten minutes
  at most before its first answer).

The location, the network and the user agent are personal data, which the
ceremony app's server never reads (ADR-019 Decision 6). The page's script reads
them with the flow cookie; without JavaScript, "See the location, network and
device" links to `GET /interaction/v1-rc.0/{interactionId}/device-details`, the
same three as plain text, read with the flow cookie, refused from another
origin (`403`) and sent with `Cache-Control: no-store`. Another step gets `410`
`already_shown`. Its words are for a person to read and may be translated: a
program reads the step's personal data.

## The ceremony app's error page

Some endings leave no interaction for a ceremony page to read, and no app to
go back to; the table below lists them. A realm may name a page of its ceremony app for them, in its
[`ceremonyApp.errorPage`](/reference/realm-policies/#ceremonyapp) policy
(#1106). The value is a path on the realm's own origin under `/ui/`, which the
ceremony app serves as it serves `/ui/interaction/{id}`, such as `/ui/error`;
the policy refuses anything else, a URL of another origin included, so the
setting can never send the browser off the realm. The environment key
[`CEREMONY_APP_ERROR_PAGE`](/operate/configuration/) seeds it for a new realm
(#1118), the only way to name the page for a deployment that runs no admin
listener; a value the policy refuses stops the boot. The first boot of 0.2.5
also fills, once, the `null` a realm stored under 0.2.4
([Upgrades](/operate/upgrades/#the-ceremony-apps-error-page-fills-once-from-ceremony_app_error_page)).
Once the realm has the
policy, the key no longer changes it: set it with the admin API's
`PATCH /admin/v1-rc.0/realms/{realmId}/policies`, a JSON merge patch such as
`{"ceremonyApp": {"errorPage": "/ui/error"}}` with the realm's `ETag` in
`If-Match`; a change needs `qauth:admin:write`. `null`, the default, keeps the
auth server's own pages.

With it set, the auth server answers `303 See Other` to the page and renders
none of its own:

| Ending                                                                                                                                                                   | Query                                                                                                                     |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------- |
| An upstream provider's callback with no interaction left                                                                                                                 | `code=interaction_expired`, `trace_id`                                                                                    |
| An authorization request refused for its client (unknown, disabled, not registered for the code flow, ...)                                                               | `code=authorization_refused`, `trace_id`, `reason=client`                                                                 |
| An authorization request refused for its `redirect_uri` (not registered, or not permitted for the environment)                                                           | `code=authorization_refused`, `trace_id`, `reason=request`                                                                |
| An authorization request the endpoint's schema refuses, whose answer cannot go back to the client                                                                        | `code=authorization_refused`, `trace_id`, `reason=request` or `client`                                                    |
| An authorization request over the endpoint's rate limit (`AUTHORIZE_RATE_LIMIT`)                                                                                         | `code=too_many_requests`, `trace_id`                                                                                      |
| A refused sign-out request (a return URI the app did not register, a client that is not the hint's audience, ...)                                                        | `code=logout_refused`, `trace_id`                                                                                         |
| A sign-out with no app to send the browser back to, or an app the operator did not set up                                                                                | `code=logout_finished`, `trace_id`, `signed_out=true`, `host`                                                             |
| A sign-out of every account on the browser, with no app to send the browser back to                                                                                      | `code=logout_finished`, `trace_id`, `signed_out=true`, `accounts=all`                                                     |
| A sign-out of one of the browser's accounts while another stays, with no app to send the browser back to                                                                 | `code=logout_finished`, `trace_id`, `signed_out=false`, `accounts=one`                                                    |
| The sign-out status page, `/oauth/end-session/status`                                                                                                                    | `code=logout_finished`, `trace_id`, `signed_out=true\|false`                                                              |
| The end of an account ceremony with no app to go back to (a sign-in no app started, a mailed set-up or reset link, a wallet link), `/interaction/v1-rc.0/account/status` | `code=account_finished`, `trace_id`, `result=signed_in\|closed\|cancelled\|refused`                                       |
| The end of a device's code entry, `/device/status`                                                                                                                       | `code=device_finished`, `trace_id`, `result`                                                                              |
| An approval link that opens nothing                                                                                                                                      | `code=approval_refused`, `trace_id`, `signed_in`                                                                          |
| The end of an approval, `/approvals/status`                                                                                                                              | `code=approval_finished`, `trace_id`, `result`                                                                            |
| An approval link of a change a person asked for on their own account, `/approvals/account/{approvalId}`, that opens nothing                                              | `code=approval_refused`, `trace_id`, `signed_in`, `operation_of=account`                                                  |
| The same link, for an account with no passkey that can approve, or one that is not verified                                                                              | `code=approval_refused`, `trace_id`, `signed_in`, `operation_of=account`, `reason=passkey_required\|account_not_verified` |
| The end of an approval of a change a person asked for on their own account, `/approvals/status?…&operation_of=account`                                                   | `code=approval_finished`, `trace_id`, `result`, `operation_of=account`                                                    |
| An admin enrolment link that opens nothing                                                                                                                               | `code=admin_enrolment_refused`, `trace_id`                                                                                |
| The end of an admin enrolment, `/auth/admin-enrolment/status`                                                                                                            | `code=admin_enrolment_finished`, `trace_id`, `enrolled`                                                                   |

A request the authorization endpoint's schema refuses (a parameter missing,
repeated, malformed or over its bound) goes to the page with `reason=request`
when its `client_id` or `redirect_uri` is what the schema refuses. When both
pass, the endpoint checks the client and the redirect URI as for any request:
one it refuses goes to the page as the first two rows say. When they check out,
the browser never comes to this page: the error goes back to the client, in
every realm ([Errors](/integrate/oauth-flow/#errors), #1402). A request over the
rate limit goes to the page, never to the client, and with no `Retry-After`,
which on a redirect would ask the browser to wait before it shows the page.

`host` is the app's host, for an app the operator did not set up whose return
URI is a web URL: text for the page to show, never a link. Anyone can write the
same URL, so the page treats every member of the query as display data, builds
no link or redirect from any of them, and reads no interaction. The
[Interaction API reference](/reference/interaction-api/#error-page) holds the
codes and the rules a page that serves them follows. The reference ceremony
app's `/ui/error` shows a page for each code, with the trace id and a button
that copies it.

## What the auth server still draws

These pages are the auth server's own, outside `/ui/`. They stand where the
browser is between two origins, or where no interaction is left to read.

| Page                                                        | When                                                                                                                                   |
| ----------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| The leave page                                              | A form post finished an interaction whose end is on another origin                                                                     |
| "Continuing to your sign-in provider"                       | On the way to an upstream provider                                                                                                     |
| The upstream error page                                     | A provider's callback with no interaction left                                                                                         |
| The authorization error page                                | An error for a client the operator did not set up: the person sees where the link goes before the browser leaves QAuth                 |
| `GET /auth/pass`, when refused                              | A mailed link that is used, expired or damaged                                                                                         |
| `GET /interaction/v1-rc.0/account/status`                   | The end of a sign-in, or of a wallet link, that no app started. Its `result` is `signed_in`, `closed`, `cancelled` or `refused`        |
| `GET /interaction/v1-rc.0/wallet/return`                    | The wallet's return to the browser ([Wallet login](/integrate/wallet-login/))                                                          |
| `POST /interaction/v1-rc.0/wallet/link/confirm`             | The end of a wallet link, once the person confirmed the credential the return showed                                                   |
| `GET /oauth/end-session/status`, and the sign-out pages     | A sign-out with no app to go back to, or a refused one                                                                                 |
| `GET /device/status`                                        | The end of a device's code entry                                                                                                       |
| `GET /approvals/status`, `GET /auth/admin-enrolment/status` | The end of an approval, or of an admin enrolment. With `operation_of=account` the first speaks of a change to the person's own account |

The status pages, the upstream error page and the refusals give way to the
ceremony app's error page when the realm names one.

## Branding and texts

Every step read carries the realm's `brand`: the logo, the colours for light and
dark, the font, the footer links and the realm's own texts
([the brand block](/reference/interaction-api/#brand)). It is the realm's
[`brand` policy](/reference/realm-policies/) and its logos as an admin last saved
them: the next page shows a change. A realm that set nothing gets the system
font with dark mode on.

The reference app draws the logo or the realm's name, the sign-in heading, the
footer notice, the terms, privacy and help links, the primary colours and dark
mode. With dark mode off its pages stay light. It does not apply a background
colour or another font yet. Its texts come from one catalog, and a page is shown
in the language the person chose for the interaction, else in the first language
of `Accept-Language` the app has. It has English only.

A realm may put its own text in place of a message of these pages, in its
[`localization` policy](/reference/realm-policies/) or on the admin console's
Localization screen. The step read carries the texts
([text overrides](/reference/interaction-api/#text-overrides)), and the page
shows QAuth's own message for one it cannot format. The account console shows
the realm's texts for its messages the same way. Five things keep QAuth's words
whatever the realm wrote:

- the consent, sign-out, approval and device confirmation pages, where a person
  decides on another party's request;
- the lines of the account console's Connected apps page that say who runs an
  app, whether that was verified and what the app may do;
- the account console's questions before a security change, such as removing a
  passkey or deleting the account;
- the error and end pages that belong to no interaction, such as an expired
  request's, which also show no brand;
- the account console's signed-out page, since the console reads the texts with
  the token of a signed-in person.

Most pages work without JavaScript. Passkeys, a wallet on the same device, the
bot challenge and the account chooser's list need it.

## Replacing the reference app

A ceremony app of your own is a supported setup (#618). It is a web app the
reverse proxy serves under `/ui/` on the realm's origin.

It must serve:

- `/ui/interaction/{id}`: read the step with the id of the path, show it, and
  post the answer to the auth server. Show an error page for a step it does not
  know and for `410`, and ignore members it does not know. Name the client
  by its `client` display data: the verified domain first, and on the consent
  step a `clientIdUrl`, when the read carries one, whole and as text under it;
- `/ui/admin-enrolment`, when admins enrol with the break-glass CLI: take the
  token from the URL's fragment and post it to
  [`POST /auth/admin-enrolment`](/integrate/api-reference/#post-authadmin-enrolment);
- the [error page](#the-ceremony-apps-error-page), when the realm names one.

It must never:

- read or set a `__Host-qauth_*` cookie. The proxy strips them on the way in
  ([Reverse proxy](/operate/reverse-proxy/)), and the reference app refuses a
  request that carries one;
- receive an answer, or read a step's personal data on its server. Both go
  between the browser and the auth server;
- build a link, a form or a redirect from a query parameter;
- run a third-party script on the realm's origin. A hosted bot challenge runs in
  a frame on a host of its own.

The contract is [openapi.json](/interaction/v1-rc.0/openapi.json), with the
rules in the [Interaction API reference](/reference/interaction-api/#replacement-apps).
Generate a typed client from it: QAuth publishes no client package. The path's
`v1-rc.0` is a release candidate, so generate the client again when it changes.
The [reference app's README](https://github.com/qauth-labs/qauth/blob/main/apps/ceremony-app/README.md)
says how it does each of these.

## Where a person manages the account

The account console (`apps/account-console`) and the
[account API](/integrate/api-reference/#account-api-account-family-v1-rc1) behind it: the password,
passkeys, the authenticator app, recovery codes, linked sign-ins, sessions,
addresses, connected apps and the security log. To link an upstream account or a
wallet, the console sends the person through an authorization request with
[`qauth_link`](/integrate/oauth-flow/#linking-an-upstream-account) or
[`qauth_action=link_wallet`](/integrate/oauth-flow/#linking-a-wallet-qauth_actionlink_wallet).

## Cookies

The auth server sets every one of them; the ceremony app sets none. Each has the
`__Host-` prefix, `HttpOnly`, `SameSite=Lax` and `Path=/`
([Browser security](/operate/browser-security/)).

| Cookie                     | What it holds                                                                                 |
| -------------------------- | --------------------------------------------------------------------------------------------- |
| `__Host-qauth_session`     | The signed ids of the browser's sessions, one per signed-in account                           |
| `__Host-qauth_flow`        | A random secret for each interaction under way, up to four. The server keeps only its SHA-256 |
| `__Host-qauth_device`      | A random device id, so a sign-in from a known browser is recognised. It grants nothing        |
| `__Host-qauth_wallet_flow` | Binds a wallet's presentation to the browser that asked for it                                |

## See also

- [OAuth 2.1 Flow](/integrate/oauth-flow/) — the `authorization_code` + PKCE
  walkthrough these screens sit inside.
- [Interaction API](/reference/interaction-api/) — the contract between a
  ceremony app and the auth server.
- [API Reference → Hosted UI](/integrate/api-reference/#hosted-ui) — the routes.
- [Account API from a backend](/integrate/account-api-backend/) — how a person
  changes their sign-in methods, sessions and connected apps.
