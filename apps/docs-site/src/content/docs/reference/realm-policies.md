---
title: Realm policies
description: Every realm policy field with its default, the environment key that seeds it, which way is stricter and when a change is a security operation, generated from the schema in libs/server/realm-policy.
sidebar:
  order: 8
lastVerified: '2026-12-24'
---

<!-- Generated from libs/server/realm-policy by its tests. Do not edit by hand: change the schema and run `pnpm nx test docs-checks -- -u`. -->

A realm's policies are its own settings: token lifetimes, the sign-in and password rules, client
registration, mail and the environment posture
([ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/), Decision 10).
They are defined once, as a typed schema with a version, in `libs/server/realm-policy`. The admin API's
realm representation, the realm file, the diff of two configurations and the rule that decides
which changes are security operations all come from it, and so does this page.

They live on the realm row: the access, development access and refresh token
lifetimes, the verified-account and password policy, the environment ceiling, the
scopes a dynamically registered client may hold, whether and from which hosts the realm accepts a
Client ID Metadata Document, the mail transport and sender, whether the hosted sign-in offers a
passkey after a password sign-in, the ceremony app's error page, whether a resource server a
developer registers waits for an admin's approval, whether a person may change the address
their account signs in with or delete their account, where the realm's account console is, and
which of the security notices a realm may switch off still go out. Every other security notice
always goes out, and has no field here. The `bruteForce` group sets how strict the realm's
[failure ladder](/operate/observability/#per-account-failure-ladder) for passwords is. Two fields are
stored and have no effect: the verification link's lifetime and resend rule, which only password
routes QAuth has removed read
([The password routes under `/auth/` are gone](/operate/upgrades/#the-password-routes-under-auth-are-gone)). The
`admin` group, which no environment key seeds, is read from the realm row as well: the two-admin
rule reads its operations, and the operator realm's token endpoint its trusted workload issuers,
whose tokens a CI job exchanges for a service account's admin token
([CI token exchange](/operate/ci-token-exchange/)). Once a policy lives on the realm row, the
environment only seeds the fields that row lacks: a new realm takes every seed, and an existing
realm takes the seed of each field its stored policies lack at boot, as after a schema upgrade
that drops a stored value.
The realm row owns each stored value from then on.

A secret field, such as the SMTP password, is never in the policies: the realm keeps its value in
its secret store, encrypted with the realm's data-at-rest key, and the representation shows only
whether it is set (`passwordSet`). The environment seeds the first realm's secrets once, at the
first boot that can encrypt them. A policy update that selects the `smtp` transport without its
host, port, user, sender address and password, or `resend` without its sender address and API key,
is refused, and so is one that selects `smtp` or changes its host, port or TLS mode without giving
the password again, or that names `localhost`, a non-public IP address or a cloud metadata address as
its SMTP host when the operator's `SMTP_ALLOWED_HOSTS` does not list it (a metadata address never).

Schema version: `1-rc.8`.

## How a change is classified

Each field says which way is stricter:

- **lower** or **higher**: a number, such as a lifetime or a threshold.
- `true` or `false`: a flag.
- **closer to** a value: an enum with an explicit order, from the loosest value to the strictest.
- **fewer entries**: a set of allowed values, such as scopes or trusted domains.
- **more entries**: a set of required values.
- **not ordered**: a change is neither a tightening nor a loosening.

A change is a tightening when it moves toward stricter, a loosening when it moves the other way,
and neutral when the field is not ordered. A change the schema cannot place counts as a loosening,
so an unknown direction fails closed: a value outside an enum's order, a set change that both adds
and removes an allowed value, and a direction the schema does not know.

The Class column says when a change needs `qauth:admin:security` instead of `qauth:admin:write`
([ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/), Decision 7):
never, only when it loosens, or on any change, in either direction. A security change carries the
[effects](/reference/security-operations/#effects) that make it one. A change of several fields
needs what its strictest change needs.

## Defaults and seeding

- The Default column is the value of a realm whose environment does not set the key in Seeded
  from. The environment only seeds: changing a key later changes no value a realm has stored. A
  field the stored policies lack takes the key's value at the next boot, as a field does that a
  schema upgrade drops (1-rc.2 drops a stored `null` of `ceremonyApp.errorPage`, once). 1-rc.3
  removes a stored `admin.workloadIssuers` entry that is an issuer URL alone: an entry names the
  issuer, audience and subject of a workload token and its service account, which a URL does not.
  1-rc.4 raises a stored brute-force value past the floor to the floor: at most 100 attempts, a
  window and a lockout of at least 60 seconds. 1-rc.5 raises a stored
  `signIn.stepUp.freshSignInSeconds` under 60 to 60. 1-rc.6 gives a new realm the profile field
  `name`; a realm that stored no `userProfile.fields` is written down as having none. 1-rc.7 moves a
  stored `bruteForce.maxAttempts` above 5 to 5 and a stored `bruteForce.lockoutSeconds` under 900 to
  900, and removes `bruteForce.enabled` and `bruteForce.windowSeconds`. 1-rc.8 removes a stored
  `localization.overrides` text of a message that says what a connected app may do or asks the
  person to confirm a security change.
- A field added within a schema version always has a default, so a stored document that predates
  it still parses.
- **Secret** fields, such as the SMTP password, are write-only. Their value is never stored in the
  policy document and never returned: the realm representation shows only whether one is set, as
  `<name>Set`, and the realm file never holds one. A write sets one with its value and clears it
  with `null`; leaving it out keeps it, and a `<name>Set` sent back from the representation
  changes nothing. Setting or clearing a secret is always a security operation.
- **Environment-bound** fields describe the environment a realm runs in, such as its mail transport
  or a trust list. Promoting a sandbox configuration to a live realm leaves them out unless each is
  selected ([ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/),
  Decision 11).

## Groups

### `tokens`

| Field                                          | Default  | Seeded from                 | Stricter when | Class                                                        | Description                                                                                                                                                                                                                                                        |
| ---------------------------------------------- | -------- | --------------------------- | ------------- | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `tokens.accessTokenLifespanSeconds`            | `900`    | `ACCESS_TOKEN_LIFESPAN`     | lower         | `security` when loosened (`posture-loosening`), else `write` | How long an access token for a staging or production client is valid, in seconds, at most 86400 (a day).                                                                                                                                                           |
| `tokens.developmentAccessTokenLifespanSeconds` | `28800`  | `DEV_ACCESS_TOKEN_LIFESPAN` | lower         | `security` when loosened (`posture-loosening`), else `write` | How long an access token for a development client is valid, in seconds, at most 86400 (a day); no staging or production client receives it.                                                                                                                        |
| `tokens.refreshTokenLifespanSeconds`           | `604800` | `REFRESH_TOKEN_LIFESPAN`    | lower         | `security` when loosened (`posture-loosening`), else `write` | How long a refresh token is valid, in seconds, at most 7776000 (90 days), from its issue; a browser-based client's rotated token (a public client with an `https` redirect URI) never outlives the one it replaces, so its family ends with its first (RFC 10017). |
| `tokens.adminAccessTokenLifespanSeconds`       | `600`    | none                        | lower         | `security` when loosened (`posture-loosening`), else `write` | How long an access token for the admin API is valid, in seconds, at most 900, so a token whose audience is the admin API never lives longer, whatever the other lifetimes say (ADR-019 Decision 7: admin tokens are short-lived).                                  |

### `sessions`

| Field                         | Default | Seeded from | Stricter when | Class                                                        | Description                                                                                                                            |
| ----------------------------- | ------- | ----------- | ------------- | ------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------- |
| `sessions.maxLifespanSeconds` | none    | none        | lower         | `security` when loosened (`posture-loosening`), else `write` | The longest a browser session of the realm lasts, in seconds, counted from sign-in, or null for the deployment’s `SESSION_COOKIE_TTL`. |
| `sessions.idleTimeoutSeconds` | none    | none        | lower         | `security` when loosened (`posture-loosening`), else `write` | How long a browser session of the realm lasts without being used, in seconds, or null for no idle limit.                               |

### `accounts`

| Field                             | Default | Seeded from                | Stricter when | Class                                                      | Description                                                                                                                                                                                                                                                 |
| --------------------------------- | ------- | -------------------------- | ------------- | ---------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `accounts.requireVerifiedAccount` | `true`  | `REQUIRE_VERIFIED_ACCOUNT` | `true`        | `security` when loosened (`credential-path`), else `write` | Whether a sign-in verifies an unverified account before it completes: it mails a code after the password, and refuses the account with the answer a wrong password gets where no mail can reach it; with this off, the account signs in unverified.         |
| `accounts.allowSignUp`            | `false` | `ALLOW_SIGN_UP`            | `false`       | `security` when loosened (`credential-path`), else `write` | Whether a person may create a new account through the hosted sign-in, from an unknown upstream identity (#639) or with `prompt=create` (#640, for a client whose `hosted_flows` name `register`).                                                           |
| `accounts.allowIdentifierChange`  | `true`  | none                       | `false`       | `security` when loosened (`credential-path`), else `write` | Whether a person may change the address their account signs in with through the account API, after a fresh sign-in and a code mailed to the new address; off, only an admin changes it, and a contact address stays the person's to change.                 |
| `accounts.allowSelfDeletion`      | `true`  | none                       | `false`       | `write`                                                    | Whether a person may delete their own account through the account API, after a fresh sign-in with their strongest factor and a typed confirmation; off, only an admin deletes it, as is always so for an account that administers the realm.                |
| `accounts.newFactorWindowDays`    | `7`     | `NEW_FACTOR_WINDOW_DAYS`   | not ordered   | `security` on any change (`credential-path`)               | How many days, 0 to 30, a passkey or authenticator app bound after a sign-in that proved only the password stays new: the password alone may remove it, and it does not count as the account's strongest factor for a reset or a change; 0 means no window. |
| `accounts.consoleUrl`             | none    | none                       | not ordered   | `security` on any change (`credential-path`)               | The origin the realm’s account console is served at, such as `https://account.example.com`: the security notices QAuth mails then link to the person’s security log; none leaves that link out. Environment-bound.                                          |

### `signIn`

| Field                              | Default                                     | Seeded from | Stricter when                                                                  | Class                                                      | Description                                                                                                                                                                                     |
| ---------------------------------- | ------------------------------------------- | ----------- | ------------------------------------------------------------------------------ | ---------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `signIn.methods`                   | `password`, `passkey`, `wallet`, `upstream` | none        | fewer entries                                                                  | `security` when loosened (`credential-path`), else `write` | The sign-in methods the realm allows, at least one of password, passkey, wallet and upstream; one left out is neither offered nor accepted, and an account with no other method cannot sign in. |
| `signIn.mfa`                       | `off`                                       | none        | closer to `required` (`off` < `optional` < `required_for_admins` < `required`) | `security` when loosened (`credential-path`), else `write` | Whether a sign-in must prove a second factor after the first: off, optional (the person may add one), required, or required of realm admins only; the sign-in engine reads it every round.      |
| `signIn.passkeyFirst`              | `true`                                      | none        | `true`                                                                         | `security` when loosened (`credential-path`), else `write` | Whether the hosted sign-in asks for a passkey first, with the address and password beside it, while passkeys are allowed; when off, it starts at the address, with the passkey beside it.       |
| `signIn.stepUp.freshSignInSeconds` | `120`                                       | none        | lower                                                                          | `security` when loosened (`credential-path`), else `write` | How many seconds, 60 to 3600, a sign-in counts as fresh when a dangerous scope or `prompt=login` asks for one; an older one is sent to sign in again.                                           |

### `password`

| Field                       | Default | Seeded from                   | Stricter when                                             | Class                                                      | Description                                                                                                                                                                                                                                                                               |
| --------------------------- | ------- | ----------------------------- | --------------------------------------------------------- | ---------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `password.minLength`        | `15`    | `PASSWORD_MIN_LENGTH`         | higher                                                    | `security` when loosened (`credential-path`), else `write` | The fewest characters (Unicode code points, after NFC normalisation) a new password may have, from 8 to 64; below 15 is a recorded deviation from NIST SP 800-63B-4 while a password can be the only factor.                                                                              |
| `password.minScore`         | `2`     | `PASSWORD_MIN_SCORE`          | higher                                                    | `security` when loosened (`credential-path`), else `write` | The lowest zxcvbn strength score, from 0 to 4, a new password may have.                                                                                                                                                                                                                   |
| `password.breachListSource` | `off`   | `PASSWORD_BREACH_LIST_SOURCE` | closer to `k_anonymity` (`off` < `local` < `k_anonymity`) | `security` when loosened (`credential-path`), else `write` | Which breach list new and presented passwords are checked against: off (the default), a list the operator supplies, or a k-anonymity range lookup through the egress client that sends only the first five hex characters of the password's SHA-1; a failed check never blocks a sign-in. |

### `bruteForce`

| Field                       | Default | Seeded from                     | Stricter when | Class                                                      | Description                                                                                                                                                                                                                                     |
| --------------------------- | ------- | ------------------------------- | ------------- | ---------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `bruteForce.maxAttempts`    | `5`     | `FAILED_LOGIN_MAX_ATTEMPTS`     | lower         | `security` when loosened (`credential-path`), else `write` | How many wrong passwords in a row an address has before each further attempt waits, from 1 to 5 (the floor), whether or not an account has the address.                                                                                         |
| `bruteForce.lockoutSeconds` | `900`   | `FAILED_LOGIN_LOCKOUT_DURATION` | higher        | `security` when loosened (`credential-path`), else `write` | The longest an attempt waits after repeated wrong passwords, in seconds, from 900 (the floor) to 86400 (a day): the wait starts at 1 second and doubles with each further one, for the owner of an account too when someone else guesses at it. |

### `botChallenge`

| Field                           | Default | Seeded from                         | Stricter when | Class                                                      | Description                                                                                                                                                                                                       |
| ------------------------------- | ------- | ----------------------------------- | ------------- | ---------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `botChallenge.requiredAtSignUp` | `false` | `BOT_CHALLENGE_REQUIRED_AT_SIGN_UP` | `true`        | `security` when loosened (`credential-path`), else `write` | Whether every `prompt=create` registration passes the bot challenge before its address is asked for, whatever the client; it then needs JavaScript, and a client that cannot serve the challenge cannot register. |
| `botChallenge.difficulty`       | `18`    | `BOT_CHALLENGE_DIFFICULTY`          | higher        | `security` when loosened (`credential-path`), else `write` | How many leading zero bits the built-in proof of work asks for; each one doubles the work of the page that solves it, and 18 takes a browser a second or two.                                                     |

### `passkeys`

| Field                       | Default | Seeded from                   | Stricter when | Class   | Description                                                                                                                                                                                                                                                  |
| --------------------------- | ------- | ----------------------------- | ------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `passkeys.offerAfterSignIn` | `true`  | `PASSKEY_OFFER_AFTER_SIGN_IN` | `true`        | `write` | Whether the hosted sign-in offers to add a passkey after a password sign-in, to a verified account whose only factor is that password, while passkeys are on (`WEBAUTHN_ENABLED`); a passkey an app asks for (`qauth_action=setup_passkey`) is not affected. |

### `ceremonyApp`

| Field                   | Default | Seeded from               | Stricter when | Class   | Description                                                                                                                                                                                                                                                        |
| ----------------------- | ------- | ------------------------- | ------------- | ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `ceremonyApp.errorPage` | none    | `CEREMONY_APP_ERROR_PAGE` | not ordered   | `write` | The path on the realm origin, under `/ui/`, of the ceremony app’s page for the endings that leave no interaction to show (a provider callback whose sign-in has ended, a logout, an account ceremony no app started), or null to keep the auth server’s own pages. |

### `registration`

| Field                                           | Default                                        | Seeded from                           | Stricter when                                            | Class                                                    | Description                                                                                                                                                                                                                                      |
| ----------------------------------------------- | ---------------------------------------------- | ------------------------------------- | -------------------------------------------------------- | -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `registration.dynamicRegistrationEnabled`       | `true`                                         | none                                  | `false`                                                  | `security` when loosened (`token-content`), else `write` | Whether a client may register itself at `POST /oauth/register` (RFC 7591 dynamic client registration); off, the endpoint refuses every registration and discovery no longer names it.                                                            |
| `registration.dynamicRegistrationAllowedScopes` | `openid`, `profile`, `email`, `offline_access` | `DEFAULT_DYNAMIC_REGISTRATION_SCOPES` | fewer entries                                            | `security` when loosened (`token-content`), else `write` | The scopes a dynamically registered client may hold; a scope outside the list is dropped from the registration, and no scope of the reserved qauth: namespace can be listed.                                                                     |
| `registration.cimd.enabled`                     | `true`                                         | `CIMD_ENABLED`                        | `false`                                                  | `security` when loosened (`token-content`), else `write` | Whether an HTTPS URL is accepted as a client_id, its metadata fetched from that URL (Client ID Metadata Documents).                                                                                                                              |
| `registration.cimd.trustPolicy`                 | `accept-any-https`                             | `CIMD_TRUST_POLICY`                   | closer to `allowlist` (`accept-any-https` < `allowlist`) | `security` when loosened (`token-content`), else `write` | Which hosts a metadata-document client_id may have: any HTTPS host, or only the trusted domains.                                                                                                                                                 |
| `registration.cimd.trustedDomains`              | empty                                          | `CIMD_TRUSTED_DOMAINS`                | fewer entries                                            | `security` when loosened (`token-content`), else `write` | The hosts the allowlist policy accepts, stored in lower case; an entry `*.example.com` accepts every subdomain of `example.com` but not `example.com` itself. Environment-bound.                                                                 |
| `registration.cimd.deniedDomains`               | empty                                          | none                                  | more entries                                             | `security` when loosened (`token-content`), else `write` | The hosts a metadata-document client_id may never have, whatever the trust policy and the allowlist say, stored in lower case; an entry `*.example.com` denies every subdomain of `example.com` but not `example.com` itself. Environment-bound. |

### `resourceServers`

| Field                              | Default | Seeded from | Stricter when | Class                                                    | Description                                                                                                                                                                    |
| ---------------------------------- | ------- | ----------- | ------------- | -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `resourceServers.approvalRequired` | `true`  | none        | `true`        | `security` when loosened (`token-content`), else `write` | Whether a resource server a developer registers through the developer API waits for an admin to approve it before any token names it; off, it is in force as it is registered. |

### `mail`

| Field                                   | Default | Seeded from                                        | Stricter when | Class                                                        | Description                                                                                                                                                                                                |
| --------------------------------------- | ------- | -------------------------------------------------- | ------------- | ------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mail.provider`                         | `mock`  | `EMAIL_PROVIDER`                                   | not ordered   | `security` on any change (`credential-path`)                 | Which transport sends the realm mail: mock (delivers nothing), resend or smtp. Environment-bound.                                                                                                          |
| `mail.fromAddress`                      | none    | `EMAIL_FROM_ADDRESS`                               | not ordered   | `security` on any change (`credential-path`)                 | The address the realm mail is sent from. Environment-bound.                                                                                                                                                |
| `mail.fromName`                         | `QAuth` | `EMAIL_FROM_NAME`                                  | not ordered   | `security` on any change (`credential-path`)                 | The sender name the realm mail shows. Environment-bound.                                                                                                                                                   |
| `mail.smtp.host`                        | none    | `SMTP_HOST`                                        | not ordered   | `security` on any change (`credential-path`)                 | The SMTP server the smtp transport connects to. Environment-bound.                                                                                                                                         |
| `mail.smtp.port`                        | none    | `SMTP_PORT`                                        | not ordered   | `security` on any change (`credential-path`)                 | The port of the SMTP server. Environment-bound.                                                                                                                                                            |
| `mail.smtp.secure`                      | `true`  | `SMTP_SECURE`                                      | not ordered   | `security` on any change (`credential-path`)                 | Whether the SMTP connection uses TLS from its start. Environment-bound.                                                                                                                                    |
| `mail.smtp.user`                        | none    | `SMTP_USER`                                        | not ordered   | `security` on any change (`credential-path`)                 | The user name the smtp transport signs in with. Environment-bound.                                                                                                                                         |
| `mail.smtp.password`                    | none    | `SMTP_PASSWORD`                                    | not ordered   | `security` on any change (`credential-path`)                 | The password the smtp transport signs in with. Secret: write-only, never stored in the policy document, shown as `passwordSet`. Environment-bound.                                                         |
| `mail.resend.apiKey`                    | none    | `RESEND_API_KEY`                                   | not ordered   | `security` on any change (`credential-path`)                 | The API key the resend transport sends with. Secret: write-only, never stored in the policy document, shown as `apiKeySet`. Environment-bound.                                                             |
| `mail.verificationTokenExpirySeconds`   | `86400` | `EMAIL_VERIFICATION_TOKEN_EXPIRY`                  | lower         | `security` when loosened (`posture-loosening`), else `write` | Has no effect now, because the server mails no verification link and a sign-in proves an address with an emailed code; it set how long a link was valid, in seconds, at least one hour. Environment-bound. |
| `mail.invalidateExistingTokensOnResend` | `true`  | `EMAIL_VERIFICATION_INVALIDATE_EXISTING_ON_RESEND` | `true`        | `write`                                                      | Has no effect now, because the server mails no verification link; it set whether a new link made the earlier ones invalid. Environment-bound.                                                              |

### `notices`

| Field                         | Default | Seeded from | Stricter when | Class   | Description                                                                                                                                                                              |
| ----------------------------- | ------- | ----------- | ------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `notices.newDevice`           | `true`  | none        | `true`        | `write` | Whether a person is told by email when their account is signed in to from a browser it had not been used in before; off, only their security log says so.                                |
| `notices.newAgentGrant`       | `true`  | none        | `true`        | `write` | Whether a person is told by email when an AI agent is given access to their account, while `AUTHORITY_TREE_ENABLED` is on; off, only their security log says so.                         |
| `notices.recoveryCodesFailed` | `true`  | none        | `true`        | `write` | Whether a person is told by email, at most once a day, when 100 wrong recovery codes in a row were tried on their account; off, only their security log and the operator’s alert say so. |

### `posture`

| Field                          | Default      | Seeded from | Stricter when                                                     | Class                                                        | Description                                                                                                                                                              |
| ------------------------------ | ------------ | ----------- | ----------------------------------------------------------------- | ------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `posture.maxEnvironmentLaxity` | `production` | none        | closer to `production` (`development` < `staging` < `production`) | `security` when loosened (`posture-loosening`), else `write` | The laxest environment profile a client of the realm may get; a client set to a laxer one gets this one. Environment-bound. [More](/operate/environment-authorization/). |

### `retention`

| Field                      | Default | Seeded from                  | Stricter when | Class                                                        | Description                                                                                                                                                       |
| -------------------------- | ------- | ---------------------------- | ------------- | ------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `retention.userEventDays`  | `90`    | `EVENT_RETENTION_USER_DAYS`  | higher        | `security` when loosened (`posture-loosening`), else `write` | How many days the realm keeps its user events, from 1 to 36500, before the retention job deletes them, once every enabled delivery destination has finished them. |
| `retention.adminEventDays` | `365`   | `EVENT_RETENTION_ADMIN_DAYS` | higher        | `security` when loosened (`posture-loosening`), else `write` | How many days the realm keeps its admin events, never fewer than 90 and at most 36500, before the retention job deletes the oldest of them.                       |

### `brand`

| Field                 | Default  | Seeded from | Stricter when | Class   | Description                                                                                                                                                     |
| --------------------- | -------- | ----------- | ------------- | ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `brand.colors.light`  | none     | none        | not ordered   | `write` | The primary and background colours of the sign-in pages in light mode, set together and at least 4.5:1 apart (WCAG 2.2 AA), or null for the ceremony app’s own. |
| `brand.colors.dark`   | none     | none        | not ordered   | `write` | The primary and background colours of the sign-in pages in dark mode, set together and at least 4.5:1 apart (WCAG 2.2 AA), or null for the ceremony app’s own.  |
| `brand.font`          | `system` | none        | not ordered   | `write` | The font of the sign-in pages, from the safe list the ceremony app serves from the realm origin; `system` loads none and uses the platform’s interface font.    |
| `brand.darkMode`      | `true`   | none        | not ordered   | `write` | Whether the sign-in pages follow the system’s dark mode and offer a switch; off keeps them light.                                                               |
| `brand.links.terms`   | none     | none        | not ordered   | `write` | The https link to the terms of service the sign-in pages show in their footer.                                                                                  |
| `brand.links.privacy` | none     | none        | not ordered   | `write` | The https link to the privacy notice the sign-in pages show in their footer.                                                                                    |
| `brand.links.help`    | none     | none        | not ordered   | `write` | The https link to help the sign-in pages show in their footer.                                                                                                  |
| `brand.strings`       | `{}`     | none        | not ordered   | `write` | The realm’s own service name, sign-in heading and footer notice, by locale, which the sign-in pages and the realm mail show in place of QAuth’s.                |

### `localization`

| Field                    | Default | Seeded from | Stricter when | Class   | Description                                                                                                                       |
| ------------------------ | ------- | ----------- | ------------- | ------- | --------------------------------------------------------------------------------------------------------------------------------- |
| `localization.overrides` | `{}`    | none        | not ordered   | `write` | The realm’s own text for messages of its sign-in pages and account console, by locale and message key, shown in place of QAuth’s. |

### `userProfile`

| Field                | Default | Seeded from | Stricter when | Class   | Description                                                                                                                                                          |
| -------------------- | ------- | ----------- | ------------- | ------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `userProfile.fields` | `name`  | none        | not ordered   | `write` | The fields a realm’s accounts have beyond their identifiers, each with its type, its validators, whether it is required and whether the person or an admin edits it. |

### `admin`

| Field                               | Default | Seeded from | Stricter when | Class                                       | Description                                                                                                                                                                     |
| ----------------------------------- | ------- | ----------- | ------------- | ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `admin.twoAdminMandatoryOperations` | empty   | none        | more entries  | `security` on any change (`administration`) | The admin operations that need a second admin approval in this realm, by operation id.                                                                                          |
| `admin.workloadIssuers`             | empty   | none        | fewer entries | `security` on any change (`administration`) | The CI issuers whose workload tokens the operator realm exchanges for a service account admin token, with the audience, subject and service account of each. Environment-bound. |

## Versions

The schema version is a string. Until QAuth 1.0.0 it is `1-rc.<M>`, and nothing about it is
promised: a breaking change raises `<M>`
([ADR-018 §5](/reference/records/adr/018-1-0-scope-and-stability/)). From the release that ships
1.0.0 it is `1`, and inside version 1 every change is additive: a new field comes with a default,
and no field is removed. Other areas add their groups to the same schema, such as upstream
providers; a group's name is taken once.

A realm keeps its policies under the schema version they were written in. A release that changes
the version reads a document of an older one through an upgrade it ships, which never reads a
field looser than stored, and its first boot stores the document under the new version. A
document of a later version, which a newer node wrote during a rolling upgrade, is read with the
older node's schema and never written by it.

The effects named above are the closed list of 11 effect tags on
[Security operations](/reference/security-operations/).
