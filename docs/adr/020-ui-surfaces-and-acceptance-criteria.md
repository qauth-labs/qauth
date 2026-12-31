# ADR-020: 1.0 UI Surfaces and Acceptance Criteria

**Status:** Accepted 2026-10-11 — records the maintainer's decisions of 2026-10-09 and 2026-10-10, together with the other 1.0 records. Amended 2026-10-19: the component foundation (§6). Amended 2026-10-23: every passkey ceremony runs on the realm origin (§1). Amended 2026-11-12: the sign-in that links an upstream account may use a provider the account already holds (§3); a factor bound after a password-only sign-in is new for a window, with "Not you? Remove it" on the account console (§3). Amended 2026-12-08: the stack spike's result; the ceremony app stays on TanStack Start and renders its pages on the server only (§6). Amended 2026-12-11: a ceremony page's size budget starts from the ceremony app's measured pages, not from the spike's (§6). Amended 2026-12-16: a BFF surface holds its own client key, never a realm key (§1). Amended 2026-12-23: what a sign-in method the realm turns off means for the accounts that use it (§2 B). Amended 2026-12-24: a client has no web origins; its own sign-in policy, its logo and its service-account roles (§2 B and D, Appendix). Amended 2026-12-31: agent transfer and the live tree stream come with the federation beta (§7, Appendix); the real input of a checkbox and a switch lies over its label (§6).  
**Date:** 2026-10-10  
**Authors:** QAuth Team

> When this record was accepted, nothing below was built except the developer portal's srvx entry
> (§6). The ceremony app, the account console and the admin console have been built in part since;
> the status page of docs.qauth.dev says what ships. This record answers the open question of
> [ADR-018](./018-1-0-scope-and-stability.md): which screens 1.0 ships. It names
> the UI surfaces, records seven design choices, lists what each surface contains and sets the bar
> a screen must meet before it counts as done.
> [ADR-019](./019-deployment-topology-and-trust-boundaries.md) Decision 5 already fixes how the
> UIs are deployed; this record does not restate it.
>
> Some decisions here change ADR-018's scope or ADR-019's topology: the device authorization
> grant, account selection, event delivery, the plugin API and the paired sandbox realm. Those
> records carry the changes. This one names them so the UI scope reads whole.
>
> **Amended 2026-10-19:** an Authority Tree's identifier is `tree_id`, not `sid` (ADR-014's
> amendment of that date). The claims a mapper never writes and the search box of UX criterion 3
> name `tree_id` beside the browser session's `sid`.
>
> **Amended 2026-10-23:** every passkey ceremony runs in the ceremony app, on the realm origin
> (§1). A console on another host hands the person to it by an authorization request. The record
> said where enrolment lives but not how a console on another host reaches it.
>
> **Amended 2026-11-12** (the maintainer's decision of that day, #1080): the sign-in that links an
> upstream account may go through another upstream provider the account already holds (§3,
> "First sign-in through an upstream"). The record said only that an account is linked when the
> user signs in to it, and the first build (#670) read that as the account's own factors alone, so
> an account made through one provider could never link a second.
>
> **Amended 2026-11-12** (#1064): a passkey or TOTP bound after a password-only sign-in is new for
> the realm's window, and the account console shows it to the other sessions with "Not you? Remove
> it" (§3, "Account console"; the catalogue's passkey and TOTP rows). The first such factor no
> longer needs a mailed code, which ADR-017 dropped on 2026-11-08.
>
> **Amended 2026-12-08** (#471): the stack spike's result (§6, "Spike result"). Start's hydration
> needs inline script, which the proxy's policy refuses, and React Router's framework mode needs it
> too, so the ceremony app does not move: it stays on TanStack Start and renders its pages on the
> server only, without hydration.
>
> **Amended 2026-12-11** (the maintainer's decision of that day, #572): a ceremony page's size
> budget (§6, "Spike result"). The 52 KiB recorded on 2026-12-08 is the spike's password page plus
> 20%, and that page loads one font. The ceremony app's pages load the design system's three fonts
> and measure 106 KB, so their budget starts from that measurement: 125 KiB, at most 1 KiB of it
> script, in at most 6 requests. The fonts stay.
>
> **Amended 2026-12-16** (the maintainer's decision of that day, #677): §1 said no surface holds a
> private key, yet the table gives the account console, the admin console and the developer portal
> a BFF that keeps tokens server-side, and such a BFF is a confidential client. Each authenticates
> to the token endpoint with `private_key_jwt`, so it holds that client's key
> (`ACCOUNT_CONSOLE_CLIENT_KEY_FILE`, `ADMIN_CONSOLE_CLIENT_KEY_FILE`, `PORTAL_CLIENT_KEY_FILE`).
> §1 now reads: no surface holds a realm key, and a BFF surface holds only its own
> client key. The admin audience still goes only to `private_key_jwt` clients (#522). ADR-019
> Decision 5's "the console holds no keys" is about the federation signer's keys and stands.
>
> **Amended 2026-12-23** with #1504, which applies the realm's whole sign-in policy: turning a method
> off deletes nothing and lowers nothing. An account whose only method is off cannot sign in until
> the realm allows it again, and the console warns of that before the save. The operator realm keeps
> passkeys (§2 B; ADR-017 Decision 4 has the rules).
>
> **Amended 2026-12-24** with #1511, the client settings that were still missing:
>
> - Web origins leave the Appendix's "Clients" row. Nothing would read them: ADR-018 §6 ships no
>   browser token SDK and browser apps use a BFF, so no endpoint answers a browser app by its
>   client, and the one CORS setting is the deployment's (`CORS_ORIGIN`). An endpoint that a browser
>   app calls directly would bring them back with a decision of its own.
> - A client's own sign-in policy (§2 B) holds the realm's four settings, each left at the realm's
>   or stricter. A looser one is refused, and the engine applies the stricter of the two on every
>   round, so a realm tightened later still bounds the client. A browser session made for another
>   client is held to the client's own allowed methods and MFA before it answers for it.
> - Service-account roles (§2 D) reach a `client_credentials` token through the role mappers alone.
>   Assigning one is a security operation, as for an account. A metadata document's client and an
>   admin service account take none.
> - A client's logo shows on the client's page of the admin console and nowhere else. The consent
>   step shows none; one there needs its own decision (ADR-019 Decision 6).
>
> **Amended 2026-12-31** with the maintainer's decision of 2026-12-29 on the scope of v0.5, the
> Authority Tree beta, and for what has shipped since this record was accepted (#1663). Each changed
> place is marked.
>
> - To v0.6, the federation beta: the agent transfer offers and the live stream of the tree (§7,
>   Appendix). Both stay in 1.0.
> - To 1.x: the AuthZEN decision API and the agents' read-only SCIM projection (Appendix).
> - §4: a credential adapter is a plugin too, as ADR-018 §3 now says.
> - "What exists today" and the Appendix's "QAuth today" column are of 2026-10-10. The PQC row says
>   that hybrid signing is on by default.
> - No other screen moved, and no rule of this record changed.
>
> **Amended 2026-12-31** (#1849): the real input of a checkbox and a switch is no longer one hidden
> pixel beside the drawn box. It lies over its whole label, unseen (§6), so a tool that clicks the
> input itself turns it on or off, as a person who presses the label always could.

## Context

### What exists today (checked 2026-10-10)

_Amended 2026-12-31:_ As of 2026-10-10. The status page of docs.qauth.dev says what ships now.

- The auth server renders five HTML pages itself: `/ui/login`, `/ui/consent`, `/ui/resume`,
  `/ui/wallet-login` and `/ui/wallet-link`.
- The developer portal (`apps/developer-portal`) is built on TanStack Start, React and Tailwind. It
  has sign-in, sign-up, verification, a dashboard, client management with API keys, and a consents
  page.
- `libs/ui` holds five primitives: Button, Card, Input, Label and FormField.
- There is no admin console and no account console. Most realm policy lives in environment
  variables, as if there were one realm.

### The bar

The 1.0 goal is at least the breadth of an established open-source identity server, with good
UX. Keycloak is the reference for breadth: its admin console, account console, login theme pages
and email templates. The reference release is Keycloak 26.8.0 of 1 October 2026
([release notes](https://www.keycloak.org/2026/10/keycloak-2680-released)). Its 26.7 and 26.8
releases also moved into QAuth's area: an experimental OID4VP verifier, the receiving side of
ID-JAG, and token-exchange delegation for agents in preview
([26.7.0](https://www.keycloak.org/2026/07/keycloak-2670-released)). QAuth's own surfaces, such
as the Authority Tree, OpenID Federation and PQC keys, have no Keycloak counterpart.

The maintainer went through the comparison in two passes. The seven forks (A to G below) were
answered on 2026-10-09. Every remaining proposal was reviewed one by one on 2026-10-10. The full
table is the [Appendix](#appendix-inventory).

## Decision

### 1. Five surfaces

No surface holds a realm key, none of the keys ADR-019 Decision 9 keeps per realm. A surface with a
BFF (the account console, the admin console and the developer portal) holds one private key, its
own client key: the `private_key_jwt` key it authenticates to the token endpoint with, read from a
file. Amended 2026-12-16 (maintainer). Each surface is a separate, replaceable client of public
APIs, as ADR-019 Decision 5 requires.

| Surface          | API                                                                         | Session                                                                 | Runs                                                 |
| ---------------- | --------------------------------------------------------------------------- | ----------------------------------------------------------------------- | ---------------------------------------------------- |
| Ceremony app     | Interaction API (`/interaction/v1-rc.<M>` until 1.0.0)                      | None of its own; the realm's `__Host-` session cookie, same origin      | On the realm host under `/ui/*`, deployed separately |
| Account console  | account API                                                                 | BFF, tokens server-side                                                 | Any host                                             |
| Admin console    | admin API (`qauth:admin:read`, `qauth:admin:write`, `qauth:admin:security`) | BFF, a client of the operator realm, DPoP-bound tokens, passkey step-up | Any host                                             |
| Developer portal | developer API                                                               | BFF, signs in through `/oauth/authorize` (ADR-017 F0)                   | Any host                                             |
| Emails           | Rendered by the auth server                                                 | —                                                                       | —                                                    |

**Every passkey ceremony runs in the ceremony app, on the realm origin.** Decided 2026-10-23
(maintainer). A passkey's RP ID is the realm host, so a console on another host cannot create or
use one itself.

- Adding a passkey from the account console: the console sends the person through an authorization
  request on the realm host that asks for the `setup_passkey` required action (§3). The ceremony
  app signs the person in if needed, runs the enrolment and returns to the console's redirect URI.
  The issue that builds it names the request parameter.
- A fresh passkey that a console needs, such as for deleting a passkey or for an
  `qauth:admin:security` operation: a new authorization request on the realm host that asks for
  re-authentication, as step-up already works.
- WebAuthn Related Origin Requests are not used in 1.0. A `/.well-known/webauthn` file on the realm
  host would let a listed console origin run the ceremony itself. Support is recent: Chrome and
  Edge from 128, Safari from 18, Firefox from 152 with an extra consent prompt. Older browsers
  refuse with `SecurityError`, so the redirect is needed anyway. Every listed origin could also ask
  for the realm's passkeys, so a flaw in a console would reach the realm. An operator opt-in may
  come in 1.x.

Placement rules that follow from earlier decisions:

- The ceremony app is the reference implementation. An operator may replace it with any app built
  on the Interaction API. A replacement shares the realm origin, so it joins the realm's trusted
  computing base, as the reference app is (ADR-019 Decision 5).
- The CIBA approval page of ADR-014 §14 is a ceremony-app page, because approval happens only on
  QAuth's origin.
- "The portal" in ADR-014 means the account console. An agent's owner is a human account, and the
  owner's actions belong to the account API. ADR-019 Decision 5's "Authority Tree screens" are a
  section of the account console.
- The consents page moves from the developer portal to the account console. Consents belong to the
  user, not to a client's developer.
- The OpenID Federation operator screens are a section of the admin console, not a separate app.
  The section opens when the console connects to a federation-operator deployment's admin API.
  That deployment's signer role signs; the console never sees the trust-anchor key.

### 2. Seven forks (decided 2026-10-09)

**A. Where settings live.** Settings are split.

- Deployment-wide switches stay in environment variables. Examples: `WALLET_FEDERATION_ENABLED`,
  `AUTHORITY_TREE_ENABLED`, the signing mode, `HYBRID_SIGNING_ENABLED` and experimental features.
- Realm policy lives in Postgres on the realm row. The admin console and the admin API change it.
  Examples: sign-up, the verified-account requirement (`REQUIRE_VERIFIED_ACCOUNT`), password and
  MFA policy, session and token lifetimes, branding, identity providers, the email sender,
  brute-force thresholds, the self-registration policy and event retention.
- Environment variables only seed a new realm's defaults.

**B. Sign-in flows.** 1.0 has a policy screen, not a flow editor.

- Per realm and per client: the allowed methods (password, passkey, wallet, upstream), MFA (off,
  optional, required, required for admins), passkey first, and step-up rules.
- The engine reads this policy on every round and enforces it after the first factor on every
  transport. An account without a usable second factor gets the set-up step, never a code (ADR-017
  Decision 4).
- A method that is not allowed is neither offered nor accepted, before the first factor too. The
  accounts keep it, unused, and one with no other method cannot sign in: the policy screen warns of
  that before it saves (amended 2026-12-23).
- The step grammar of ADR-017 Decision 3 stays fixed, so the stability promise stays narrow.
- New methods arrive through the AuthMethod contract.
- A Keycloak-style flow editor comes in 1.x.

**C. Appearance.** Brand settings only.

- Logo, colours, a font from a safe list, per-locale strings, links and dark mode.
- No uploaded templates, custom CSS or custom JavaScript. Each would weaken the strict CSP and open
  a surface outside the promise. Email templates are fixed too; their logo, colours and strings come
  from the brand settings.
- Full control means replacing the ceremony app, the second and third tiers of ADR-019 Decision 5.

**D. Roles, groups and organizations.**

- Realm roles and client roles. No composite roles.
- Flat groups: members, attributes, roles and default groups. Groups carry roles. Both reach tokens
  as claims, so assigning a role or a group is a security operation (ADR-019 Decision 7).
- Group hierarchy and organizations (domains, members, invitations, per-organization identity
  providers) come in 1.x. Realms already isolate tenants.

**E. User profile and claim mapping.** Two separate systems, as in Keycloak.

- A user profile schema: fields, types, validators, required fields, and who may edit each field
  (the user or an admin). It drives sign-up, profile completion, the account console and the admin
  console's user screens.
- A mapper system with Keycloak's breadth of types: attribute to claim, role or group to claim,
  audience, constant values. Identity-provider mappers use the same language in the other
  direction, from an upstream claim to an attribute.
- No script mappers. A script mapper runs administrator-written code inside the process that signs
  tokens. Custom logic is written as a plugin (§4).
- No mapper output is ever used to match accounts.
- A mapper never writes a claim the server sets itself, among them `iss`, `sub`, `exp`, `iat`,
  `nbf`, `jti`, `sid`, `tree_id`, `act`, `cnf`, `client_id`, `scope`, `amr`, `acr`, `auth_time`,
  `nonce`, `azp`, `at_hash`, `c_hash`, `email` and `email_verified`. An audience mapper only adds a
  resource registered in the realm to `aud`.
- Creating or changing a mapper changes what tokens assert, so it is a security operation (ADR-019
  Decision 7).

**F. Languages.** 1.0 ships in English only.

- The translation infrastructure and per-locale string overrides ship in 1.0. The community adds
  languages.
- The language picker appears once a deployment has more than one language.

**G. Configuration as code.** In 1.0.

- A declarative realm file that leaves out secret values.
- Export and import through the admin API and the CLI. A dry run shows the diff before anything is
  applied.
- Each change in the diff is authorized as the single operation it equals, and the strictest change
  gates the import (ADR-019 Decision 11).
- The admin console has "Export" and "Review diff and import".
- Today's seed manifest becomes a subset of this file.
- The file format is inside the 1.0 stability promise.

### 3. Per-surface decisions (reviewed 2026-10-10)

**Ceremony app**

- Sign-in asks for the identifier first. An unknown account gets the same next step as a known one,
  so the page does not reveal whether an account exists.
- After the first factor, "try another way" lists the user's other methods, and the strongest is
  the default. Before it, the page offers only what the uniform first step offers every account
  (a recovery code included; ADR-017 Decision 4).
- `prompt=select_account` is in 1.0: several accounts can stay signed in in one browser. This
  widens the session model, which ADR-019 records.
- The OAuth 2.0 device authorization grant ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628))
  is in 1.0, with a code-entry page. ADR-018 records the scope change. The page shows the client's
  verified domain (ADR-019 Decision 6). That guards against an impersonated client; on its own it
  does not stop device-code phishing, where a real client's code is passed to the victim (RFC 8628
  §5.4). Against that:
  - the page always asks for an explicit confirmation, also when the user arrives through
    `verification_uri_complete`;
  - it warns that nobody else should have given the user the code, and asks the user to continue
    only for a device in front of them;
  - it shows where the request came from: the requesting device's approximate location, network,
    user agent and start time;
  - a user code lives 5 minutes by default and is single use. Code entry is rate-limited per code,
    per session and per IP address;
  - the consent screen is always shown, even for a client that may skip consent elsewhere.
- A forced password update comes when an admin asks for it or when the password appears on a
  breach list. The list's source, a local list or a k-anonymity lookup, is a realm setting. A
  lookup goes through the egress client of ADR-019 Decision 8. There is no periodic expiry.
- First sign-in through an upstream never merges accounts automatically. Email is only an attribute
  by default. An account is linked only when the user signs in to the existing account. The one exception is an
  enterprise ID-JAG subject, which an operator links (ADR-011 gate 14, ADR-019 Decision 7).
- That sign-in may go through another upstream provider the account already holds (decided
  2026-11-12, #1080). It offers the realm's upstream providers beside its first step, except the
  provider being linked. A provider sign-in there proves the account only through an identity the
  account already holds: it never creates an account, and it never links anything else while that
  sign-in runs, so an identity no account holds signs in to nothing. The downgrade rule and the MFA
  policy apply as to every sign-in: an account with a passkey still gives it after the provider
  (ADR-017 Decision 4), and its second factor still applies. The new identity joins the account
  only once that sign-in completes, in the same browser and interaction, under the account's row
  lock, and the owner is told as after every link: by email at the address of the account's
  password. An account with no password, such as one made through a provider, has the security
  log alone, as for every security notice. The reason: an account made through one provider holds no
  password and, until its owner adds one, no passkey, so its own factors alone could never link a
  second provider, and the only other choice, a new account, is the duplicate the no-merge rule
  exists to avoid. A sign-in through a provider already linked to the account is a sign-in to that
  account, proved by that provider's subject, never by an attribute (NIST SP 800-63C-4 §5.4).
- Error, info and expired pages share one design. Each says what happened and what to do, and
  shows a trace id. None reveals detail an attacker could use.
- Sign-in with an X.509 client certificate and versioned terms acceptance come in 1.x. In 1.0 the
  sign-up page only links to the terms.

**Account console**

- The user changes identifiers and the contact address after fresh authentication. A new address is
  verified by code, and the old one is notified. A realm can block username changes.
- A security log shows the last 90 days: sign-ins, new devices and security changes. A "this
  wasn't me" button ends that session and asks for new credentials.
- A passkey or TOTP bound after a sign-in that proved only the password is new for the realm's
  window (ADR-017 Decision 8, amended 2026-11-12; #1064). The account's other live sessions show
  the binding as a notice, with "Not you? Remove it" while the factor is new: the password alone,
  after a fresh sign-in, removes it, and the removal ends the sessions it opened and voids the
  recovery codes, which its binding may have shown to whoever bound it. The passkey and
  TOTP rows say until when the factor is new. The same binding reaches the user's Shared Signals
  receivers as a CAEP `credential-change`. Mail is only one more channel.
- A user can delete the account immediately, after fresh authentication and a typed confirmation.
  A realm can turn self-deletion off; then only an admin deletes.
- "Download my data" comes in 1.x. In 1.0 the admin API has a user export endpoint.

**Admin console**

- Every operation that ADR-019 Decision 7 defines as a security operation needs
  `qauth:admin:security` and a fresh passkey, wherever it sits in the console, and follows the
  two-admin rule (§4). Examples on the screens below: the mail transport and sender, upstream
  providers, every mapper, role and group assignment, the scope catalog, a client's redirect URIs
  and first-party trust, admin roles, a realm-file import that holds any of these and every
  federation-operator action. Criterion 1 (§5) applies to each.
- Environment posture ([ADR-008](./008-environment-aware-authorization.md)) is edited in the
  console. It lives in the database: the realm ceiling `max_environment_laxity` and each client's
  `environment`. Tightening is free. Loosening needs `qauth:admin:security`, a fresh passkey and,
  where the realm requires it, a second admin. Each change lands in the admin events with its diff.
- Security headers are fixed. The console shows them read-only.
- Brute-force thresholds are set per realm, with an increasing delay. There is no permanent
  lockout, because that would let an attacker lock anyone out. A floor keeps the thresholds safe.
  The disable after 100 consecutive failures in ADR-017 Decision 7 is not a permanent lockout: it
  ends at the owner's next self-service reset or recovery code, and it is armed only while no third
  party can block that path.
- There is no client-policy engine. PAR, JAR, DPoP and algorithm requirements are client settings.
- There is no workflow engine. Automation is built outside QAuth on the event delivery of §4.
- A type-first wizard adds an app. It asks what is being built: a web app with a backend, a
  single-page app, a mobile or desktop app, an MCP server, an agent, or a machine client. The
  client type, authentication method, redirect form and DPoP follow. The developer portal uses the
  same wizard.
- Clients get the device grant capability in 1.0. General CIBA, for any client, comes in 1.x on the
  same approval infrastructure. mTLS client authentication (RFC 8705) comes in 1.x.
- A client secret rotates with an overlap: at most two secrets are active, and use of the old one
  is visible.
- A client's token lifetimes can only be shorter than the realm's.
- The client screen lists the client's sessions and refresh-token families, with single and bulk
  revocation. Bulk revocation needs `qauth:admin:security` and a passkey.
- A self-registration screen holds the dynamic-registration switch, the scope ceiling and the CIMD
  allow and deny lists, on the realm row.
- A scope catalog per realm holds each scope's per-locale consent text, a sensitivity flag and the
  clients it is open to. System scopes such as `openid`, `profile` and `agent:*` cannot be deleted
  and keep their meaning. There are no parameterized scopes; fine-grained rights use RAR, whose
  types and consent texts the console manages.
- An admin never sets a user's password. The admin sends a set-up or reset link, or copies a
  one-time, short-lived link. A sent link goes only to the account's own contact address. Copying a
  link, or changing that address, is a security operation: it needs `qauth:admin:security` and a
  fresh passkey, the user is notified, and the admin events record it (ADR-019 Decision 7).
- An admin may delete a user's passkey or TOTP: it needs `qauth:admin:security` and a fresh passkey,
  the user is notified, and the admin events record it.
- Required actions (renew password, set up MFA, set up a passkey, complete the profile) are
  assigned per user or in bulk to a group.
- A user-event viewer filters by user, client, IP, type and time.
- Admin events are always on and show a diff with secret values masked.
- Retention: user events 90 days by default; admin events one year by default and never less than
  90 days. Retention removes only the oldest admin events, after the event routes have offered
  them; the admin log stays append-only (ADR-019 Decision 7).
- TOTP is fixed at SHA-1, six digits, 30 seconds and one step of tolerance. Other values break
  common authenticator apps without a real security gain.
- An account created through an upstream counts as a verified account. A per-provider switch turns
  that off; QAuth then asks for its own verification. Upstream claims are stored as attributes with
  their source.
- Each upstream provider has a name, an icon, an order and a "hide on login page" switch. A hidden
  provider is still reachable through a direct-routing parameter.
- A server-info screen shows the version, the switches, experimental features, installed plugins
  and role health. Only operator-realm admins see it: it describes the whole deployment, and a
  realm-local admin manages only their own realm (ADR-019 Decision 7). In simple mode the default
  realm is the operator realm, so its admins see it.
- Console import of users comes in 1.x. In 1.0 the `db:import-users` CLI of ADR-017 F1d does it.
  Inbound SCIM provisioning comes in 1.x, together with organizations.

**Developer portal**

- A CIMD validator fetches a Client ID Metadata Document, runs every rule QAuth applies (realm
  policy included) and explains how to fix each problem. It is in the portal and the CLI, for
  signed-in users only, rate-limited, with the same SSRF-safe fetch as registration.
- A developer can register an MCP server as a resource server, define its scopes and copy its
  protected-resource metadata and its `mcp-guard` configuration. Admin approval of a new resource
  is a realm setting. (Note, #595: the package is now `@qauth-labs/resource-guard`, so the copied
  configuration is a `resource-guard` configuration.)
- A flow test console runs a real authorization-code flow with PKCE step by step and decodes the
  token in the browser. It works for development and staging clients. In production it runs only
  in the paired sandbox realm (§4).

**Federation section** (admin console)

- A trust-chain resolver shows a chain step by step: entity configuration, authority hints, each
  subordinate statement, the signature checks, metadata policy, trust marks and the resulting
  metadata. It marks the step that breaks. It is also on the identity-provider screen and in the
  CLI.
- Every federation-operator action is a security operation (ADR-019 Decision 7): the entity
  configuration and authority hints, subordinates, metadata policy and constraints, trust marks,
  explicit registration and the federation keys. The resolver only reads.

**Emails**

- Security notices go out for a new-device sign-in, a password change, a password or TOTP disabled
  after too many attempts, a passkey or TOTP added or removed, a recovery code used, recovery codes
  regenerated or failed 100 times, codes requested past the per-address send ceiling, a wrong second
  factor after a correct password, an identifier change and a new agent grant. They are on by
  default. A realm may turn some off, but never the ones about credential changes or the ones that
  carry a reset pass: the send-ceiling and password-disable notices always go out (ADR-017 Decisions
  5 and 7), and so does the notice of a wrong second factor after a correct password (ADR-017
  Decision 7). An account with no contact address sees them only in its security log.

### 4. Cross-cutting decisions

**Paired sandbox realm.** Each live realm can have a sandbox twin.

- The twin has its own host, issuer and keys, and its own test users.
- Its environment ceiling is staging, so the flow test console works there.
- The consoles have a Sandbox/Live switch.
- Settings move from sandbox to live through the realm-file diff of fork G. Fields that describe
  the sandbox's environment, such as its ceiling, `http` redirect URIs, test upstreams and test
  webhook receivers, move only when selected one by one (ADR-019 Decision 11).
- Upstream providers in the sandbox use test accounts.
- A sandbox token never passes at a live resource server, because the issuer differs. A
  same-issuer `sandbox` claim was rejected: it would depend on every resource server checking it.
- ADR-019 records the topology.

**Two-admin approval.** Every `qauth:admin:security` operation recommends a second admin's approval.
A realm chooses where it is mandatory. A deployment with a single admin sees a warning. Once any
operation is mandatory, changing the mandatory set, creating an admin, granting or removing
`qauth:admin:security`, and changing an admin's credentials, identifier or contact address through
the admin API take two admins too; one admin alone can only add to the mandatory set. An admin's
change to its own account through the account API takes one admin, and that admin cannot approve for
the next 7 days. ADR-019 Decision 7 says who may approve and how an approval is bound to the
operation.

**Event delivery.** QAuth runs no automation itself, but every event is usable for automation. 1.0
delivers events four ways:

- signed webhooks in the [Standard Webhooks](https://www.standardwebhooks.com/) format, with
  retries, per-type subscriptions and a delivery history in the console;
- a cursor-based events API, so a consumer can resume where it stopped;
- Shared Signals (SSF) and CAEP streams for security events, which the Authority Tree's CAEP
  transmitter is a part of;
- OpenTelemetry logs, for the operator's own collector.

Event types and their payload schema are inside the 1.0 stability promise. ADR-018 records this.
Webhook and SSF deliveries go through the egress client of ADR-019 Decision 8, which checks each
destination when it is registered and again at every delivery.

**Plugins.** The core stays provider-agnostic.

- The core ships generic OIDC upstream only.
- Google, Microsoft and Apple presets, GitHub (which is not an OIDC provider) and My Number are
  plugins. They are ready with 1.0.
- Other providers become plugins on demand.
- The plugin API (the AuthMethod contract of
  [ADR-003](./003-credential-provider-interface.md) as ADR-018 extends it) is public and
  experimental in 1.0. It becomes stable in 1.x. ADR-018 records the change.
- _Amended 2026-12-31:_ A credential adapter, which gives an agent its credential at one platform
  (ADR-014 §9), is a plugin too, on the same plugin API (ADR-018 §3 and §4). The server's code names
  no platform.

### 5. UX acceptance criteria

A screen is not done until it meets every criterion below. Those marked CI are measured in CI, so
a regression fails the build.

1. **Diff before save.** A security operation, as ADR-019 Decision 7 defines it, shows the old and
   new values side by side before it is saved, then asks for `qauth:admin:security` and a fresh
   passkey.
2. **A reason on every setting.** Each setting has a one-sentence explanation and a link to
   docs.qauth.dev. A value that differs from the default is marked.
3. **Command palette and token inspector.** One search box finds users, clients, sessions, `jti`,
   `sid`, `tree_id` and agents. A pasted token shows its realm, its signing key, its revocation
   state and its place in the Authority Tree.
4. **Empty states that work.** The first client, provider or agent screen shows the next step and
   a copyable SDK snippet.
5. **Sign-in without JavaScript (CI).** The password, TOTP and email-code steps work with
   JavaScript off. Each form carries the step's CSRF value from the Interaction API (ADR-019
   Decision 6). Passkeys and the wallet QR code use JavaScript. Each ceremony page has a size
   budget.
6. **Accessibility (CI).** [WCAG 2.2](https://www.w3.org/TR/WCAG22/) AA: full keyboard use,
   screen readers and contrast, with automated checks.
7. **Phone first.** The ceremony app and the account console are designed for phones first. The
   admin console is desktop-first but does not break on a phone.
8. **One design system (CI).** `libs/ui` grows into the shared token and component library of all
   surfaces. The brand settings change its tokens. Components are documented and pass visual
   regression tests.
9. **Type-first wizard.** Adding an app starts from what is being built (§3).
10. **Dark mode everywhere.** It follows the system setting and can be switched by hand. A realm
    may turn it off on its login pages.
11. **One error-page design** with a trace id (§3).

### 6. Stack

- All four apps use TanStack Start, React, Tailwind and `libs/ui`.
- A short spike checks that the ceremony app's forms work without JavaScript (criterion 5), and
  that the app runs with no inline script under the CSP the proxy sets (ADR-019 Decision 5).
- If the spike fails, only the ceremony app moves to React Router's framework mode. The components
  stay shared. The spike ran (#471, "Spike result" below): Start's hydration failed under the
  policy, but React Router's needs inline script as well, so the ceremony app stays on Start and
  renders its pages on the server only.
- The developer portal is served by a small [srvx](https://srvx.h3.dev/) entry around TanStack
  Start's server handler, with no Nitro. The maintainer chose this on 2026-10-10. The entry is
  built: `apps/developer-portal/src/node-entry.ts`.
- Each flow and screen is first written as a graph, which this stack implements
  ([ADR-021](./021-flows-and-ui-as-semantic-graphs.md)).
- **Component foundation (decided 2026-10-19).** The interactive components of `libs/ui`
  (checkbox, switch, select, combobox, dialog, menu, tabs, table, the command palette) are built on
  React Aria Components. It wraps real `<input>` and `<select>` elements, so a control still
  submits when JavaScript fails. It ships an accessible data table, which most admin console
  screens need. It carries internationalisation and right-to-left support.
- `libs/ui` has two entry points. The static entry renders native elements only and imports no
  component library. The interactive entry wraps React Aria Components. Apps import `libs/ui`,
  never the library itself, so the library can be replaced later.
- The ceremony app imports the static entry only, and an Nx tag rule enforces it. Its forms must
  work without JavaScript (criterion 5), and native elements meet that with nothing to hide.
- React Aria Components render the hidden form input of a checkbox, switch or select with an
  inline `style` attribute, which the proxy's policy blocks. `libs/ui` hides those inputs with
  stylesheet rules that keep them focusable, never with `display: none`, which would take the real
  input out of the focus order and the accessibility tree. A checkbox's and a switch's input lies
  over its whole label at `opacity: 0`, so a click aimed at the input itself reaches it; a
  select's is hidden as `sr-only` hides (amended 2026-12-31, #1849). The component tests and the
  visual regression checks catch a library update that breaks a rule's selector.
- A checkbox shows its checked state from the real input's `:checked` state, not from a data
  attribute that JavaScript sets, so it renders correctly with JavaScript off.
- React Aria's toast is not stable yet. Until it is, `libs/ui` uses its own `Alert` region.

#### Spike result (#471, 2026-12-08)

The fixture is `apps/ceremony-spike`: TanStack Start 1.169, React 19.3 and Vite 8.3 on the srvx
entry. It runs behind a proxy that sets ADR-019 Decision 5's rules on every `/ui/*` answer
(scripts from the origin only, `frame-ancestors 'none'`), with a strict policy around them:
`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`
and a `report-uri` that collects the violations. It sends `Referrer-Policy: no-referrer`, and
`Cache-Control: no-store` except on the hashed files under `/ui/assets/`, as Decision 5 allows.
Its forms post to a stub Interaction API. Playwright 1.65 drives Chromium. Two copies of the app run: the **server-only**
copy renders each page on the server and never hydrates; the **hydrating** copy is Start's
default, with `<Scripts />`.

| Check                                                                            | Server-only                    | Hydrating                                            |
| -------------------------------------------------------------------------------- | ------------------------------ | ---------------------------------------------------- |
| JavaScript off: the identifier step, the password step, the redirect to the app  | pass                           | pass                                                 |
| JavaScript off: a wrong password shows the error and the form, password emptied  | pass                           | pass                                                 |
| JavaScript on: no CSP violation                                                  | pass                           | **fail**: two inline scripts refused                 |
| JavaScript on: hydration completes                                               | never hydrates, by design      | **fail**: the client throws and React drops the page |
| JavaScript on, the scripts fail to load: the forms still post                    | pass                           | pass                                                 |
| Inline `<script>` in the server's HTML of six pages                              | none                           | two on every page (below)                            |
| The wallet QR page's poller loads as a file from the origin and ends the sign-in | pass, no violation             | not run                                              |
| React Aria `Checkbox`: `sr-only` hides its input, the label ticks it, it posts   | pass, JavaScript off and on    | the page loses its form, as above                    |
| React Aria's inline `style` attributes                                           | two refused (`style-src-attr`) | two refused                                          |
| React Aria `Select` opens                                                        | no, it needs hydration         | only without the policy                              |
| The password page, cold cache, JavaScript on, compressed                         | 44.3 KB in 5 requests          | 167 KB in 11 requests                                |

The hydrating copy's two inline scripts:

1. `<script data-tsr-stream-part>`: Start's `$_TSR` runtime and the router's state for the client.
   It carries the step's data, so it differs on every answer and no hash can allow it.
2. `document.currentScript.remove();/*$tsr-stream-boundary*/`: the end of the stream.

Both come from hydration. `<Scripts />` writes them, and Start's server handler writes the first
into every page through its HTML transform even without `<Scripts />`: a third copy of the
fixture, with no `<Scripts />` but Start's own handler, shows it. No setting removes them.
`ssr.nonce` needs a nonce per answer, which the proxy's static policy cannot carry. The router
has a `disableHydration()`, but Start 1.169's handler does not call it.

The server-only copy writes none. Three choices keep them out:

- its server entry (`src/server.tsx`) renders the page without Start's HTML transform, and its
  root renders no `<Scripts />`;
- its router leaves `scrollRestoration` off, which writes an inline script;
- its Vite build sets `assetsInlineLimit` to 0. By default a script under 4 KiB becomes a `data:`
  URL, which the policy refuses.

Its root also leaves out the client entry's `modulepreload` links. They are not script, but a page
that never hydrates would download the entry for nothing.

React Router 8.5's framework mode was checked by hand, outside the repository: `react-router` and
`@react-router/dev`, `node` and `serve` 8.5.3, React 19.3.1 and Vite 8.3.8, one route with the
identifier form, behind the spike's proxy and policy, read with the spike's parser and opened in
Chromium. `<Scripts />` writes four inline scripts (`window.__reactRouterContext`, the module that
imports the route and hydrates, and the stream's two writes). The browser refuses all four, and the
page keeps its form but does not hydrate. Without `<Scripts />` it writes none, like Start's
server-only copy. Its hydration needs inline script too, so moving would not change the result.

**Decision:** the ceremony app stays on TanStack Start and renders its pages on the server only,
without hydration, loading the scripts a step needs (passkeys, the proof of work, the wallet
poller) as module files from the realm origin.

**Size budget** (#572): the password page measured 44.3 KB (KB here are 1,000 bytes) on a cold
cache with JavaScript on. That counts the bodies of its answers, compressed as a proxy sends them
(gzip; the font as it is), and leaves out headers and the browser's favicon request, which the
fixture answers with a 404. It is 1.2 KB of HTML, 5.4 KB of CSS, 0.6 KB of script, one 36.9 KB
font file and the 0.1 KB read of who is signing in, in 5 requests. Those numbers plus 20%, as
#572 sets its budgets, are 52 KiB (53,248 bytes), at most 1 KiB of it script, in at most 6
requests. Start's hydrating copy measured 167 KB, 123 KB of it script.

The spike's 52 KiB is not the ceremony app's budget (amended 2026-12-11, the maintainer's
decision). The spike's page loads one font file. The ceremony app's pages (#571) load the three
fonts of the design system in `libs/ui`: DM Sans for text, Instrument Serif for headings and
JetBrains Mono for code and trace ids, 98 KB together. Measured the same way, its start page and
its error page are 106 KB in 5 requests, with no script. Their budget starts from that
measurement plus 20%: **125 KiB (128,000 bytes), at most 1 KiB of it script, in at most 6
requests**. A state of a page that loads more than the page does has a budget of its own: the
error page in a locale that needs the fonts' Latin Extended subsets measures 136 KB in 7 requests
and is budgeted at 160 KiB (163,840 bytes) and 9 requests. #572 keeps the budgets in
`apps/ui-checks/size-budget.json`, and a pull request that changes one says why.

The fonts stay. Which fonts a page loads is the design system's choice and a realm's brand
setting, and cutting them to fit 52 KiB would change how every ceremony page looks. The cost is
about 60 KB more on a first visit than the spike's page. The font files carry a hash in their
names and are served as immutable for a year, so the pages after the first do not fetch them
again.

Follow-ups:

- The ceremony app (#571) starts from the fixture's server entry, root and Vite settings.
- The reference proxy already sets `form-action 'self'` on every `/ui/*` answer
  (`deploy/reference/proxy/qauth/realm.conf`), and #575's policy lists it too. Chromium then
  refuses the `303` to the client after the last answer; the fixture shows it. The Interaction
  API's `formAction` member names the source a page must allow, but the proxy's policy is static
  and the app cannot loosen it. This is settled before the ceremony app answers a last step behind
  that proxy: #575 decides between leaving `form-action` out and ending the last answer on a page
  of the origin that leads on to the client. **Settled 2026-12-11 (#619):** the proxy keeps
  `form-action 'self'`, and the Interaction API answers a form post whose answer leaves the realm
  origin (the client's `redirect_uri`, an upstream provider, a post-logout URI) with a page of the
  origin that leads on there: a refresh and a link, no script, `no-store` and `no-referrer`
  (`apps/auth-server/src/app/helpers/leave-page.ts`). A JSON answer is unchanged.
- Without JavaScript the password page cannot say who is signing in. The step read carries no
  personal data, and the read that does needs the flow cookie, which the proxy strips from
  `/ui/*`. With JavaScript, a script file from the origin reads it.
- React Aria's `Select`, and any control that needs hydration, cannot work in the ceremony app.
  That confirms the rule above: the ceremony app imports the static entry of `libs/ui` only. The
  spike imported React Aria Components directly, because `libs/ui` has no interactive entry yet
  (#556).
- The budget holds only when the proxy compresses its answers.

### 7. Delivery

Each area's screens ship with that area's 0.x beta (ADR-018 §2):

1. the core: the ceremony app, the account console, the core sections of the admin console, and
   the developer portal;
2. the Authority Tree: the agent screens of the account console and the admin console, and the
   approval page;
3. federation: the federation section and the federation upstream. _Amended 2026-12-31:_ also the
   agent transfer offers and the live stream of the tree (v0.6).

Wallet and PQC screens ship in the beta that carries their back end.

## Consequences

### Positive

- The UI scope is written down row by row, so the betas and the audit can check it.
- The UX bar is testable. Three of the eleven criteria are measured in CI.
- Realm policy can differ per realm, which custom domains and the sandbox twin need.
- A sandbox token cannot pass at a live resource server, by construction.
- Operators can automate on events without QAuth growing a workflow engine.
- The core stays provider-agnostic, while the common providers still ship with 1.0.

### Negative

- The scope is large. Four apps, a design system and four event channels are mostly unbuilt.
- Several items widen the promise: the realm-file format, the event schema and the device grant.
- Multiple accounts in one browser and the sandbox twin complicate the session and realm models.
- Five plugins must be ready with 1.0, on an API that is still experimental.
- English only at 1.0 leaves non-English users waiting for community translations.
- Without a flow editor, some Keycloak migrations will not map one to one in 1.0.

### Neutral

- Keycloak is the breadth reference, not the design reference. Rows marked "No" are deliberate.
- The ceremony app is a reference. A replacement app on the Interaction API is a supported setup,
  and it is part of the realm's trusted computing base.
- The stack choice is reversible for the ceremony app until the spike runs.

## Alternatives considered

- **Base UI for the consoles.** Rejected on 2026-10-19. It has no data table, and its checkbox is
  an element with a checkbox role that cannot be ticked with JavaScript off. Its stable toast and
  smaller API did not outweigh those.
- **No component library.** Rejected on 2026-10-19. The project would write and maintain an
  accessible table, combobox, dialog and menu itself.
- **A flow editor in 1.0.** Rejected for 1.0. It would put every flow shape inside the promise and
  reproduce Keycloak's hardest screen. It comes in 1.x.
- **Template overrides or custom CSS.** Rejected. Both weaken the CSP and create an unpromised
  surface. Replacing the ceremony app gives full control instead.
- **Organizations in 1.0.** Rejected for 1.0. Realms already isolate tenants; organizations come in
  1.x with inbound SCIM.
- **Script mappers, sandboxed or not.** Rejected. Code in the token-signing process is the largest
  surface of all. Plugins cover custom logic.
- **A same-issuer sandbox claim.** Rejected. Safety would depend on every resource server checking
  the claim.
- **A separate federation app.** Rejected. One console gives one design, one session model and one
  sign-in.
- **All UIs in the first beta.** Rejected. The first beta would wait for every area.
- **All settings in environment variables.** Rejected. Per-realm policy is impossible that way.
- **Three end-user languages in 1.0.** Rejected. Each language is a standing maintenance cost; the
  infrastructure ships instead.

## Related

- [ADR-003](./003-credential-provider-interface.md) — the CredentialProvider interface that
  AuthMethod extends
- [ADR-008](./008-environment-aware-authorization.md) — environment posture
- [ADR-014](./014-agent-authority-tree.md) — the Authority Tree, its approval page and dashboard
- [ADR-018](./018-1-0-scope-and-stability.md) — the 1.0 scope; this record answers its open
  question
- [ADR-019](./019-deployment-topology-and-trust-boundaries.md) — UI deployment, the Interaction API
  and the API families
- ADR-015 and ADR-016 — Authority Tree hardening and platform bindings
- ADR-017 — first-party login: the step grammar, hosted pages and the phases F0 to F2b
- [Keycloak 26.8.0 release notes](https://www.keycloak.org/2026/10/keycloak-2680-released) — the
  parity reference

## Appendix: inventory

Every row compares one Keycloak feature with QAuth. "1.0" is in 1.0; "1.x" comes later; "No" is a
deliberate omission. "Decision" rows follow an earlier record or one of the forks A to G; "Row
review" rows were decided one by one on 2026-10-10. "QAuth only" marks a feature with no Keycloak
counterpart. Keycloak locations are admin-console paths or login-theme template names.
_Amended 2026-12-31:_ "QAuth today" is as of 2026-10-10. The status page of docs.qauth.dev says what
ships now.

### Ceremony app

| Area                  | Feature                                                                | Keycloak location                    | QAuth today                              | 1.0 | Basis      | Note                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| --------------------- | ---------------------------------------------------------------------- | ------------------------------------ | ---------------------------------------- | --- | ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Sign-in               | Username and password                                                  | Login theme · login.ftl              | `/ui/login`, server-rendered HTML        | 1.0 | Decision   | Through the Interaction API. A password user whose account is not yet verified gets an email-code step (ADR-017).                                                                                                                                                                                                                                                                                                                                                                           |
| Sign-in               | Identifier first                                                       | Authentication · Browser flow        | —                                        | 1.0 | Row review | For passkey-only accounts and later routing by domain. An unknown account gets the same next step.                                                                                                                                                                                                                                                                                                                                                                                          |
| Sign-in               | Passkey sign-in (conditional and modal)                                | Login theme · webauthn-authenticate  | —                                        | 1.0 | Decision   | ADR-017 F2b, `WEBAUTHN_ENABLED`. The RP ID is the realm host.                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Sign-in               | Passkey enrolment                                                      | webauthn-register                    | —                                        | 1.0 | Decision   | The RP ID locks at the first enrolment. Recovery codes are issued with the first second factor, passkey or TOTP (ADR-017 Decision 8). Bound after a password-only sign-in, it is new for the realm's window: see the account console's "Not you? Remove it" (ADR-017 Decision 8).                                                                                                                                                                                                           |
| Sign-in               | TOTP sign-in and set-up                                                | login-otp, login-config-totp         | —                                        | 1.0 | Decision   | ADR-018, human accounts.                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Sign-in               | Sign-in with a recovery code                                           | login-recovery-authn-code-input      | —                                        | 1.0 | Decision   | ADR-018.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Sign-in               | Try another way (method choice)                                        | select-authenticator                 | —                                        | 1.0 | Row review | The strongest method is the default; after the first factor the user can pick passkey, TOTP or a recovery code. Before it, only what the first step offers every account, which on the hosted pages includes a recovery code (ADR-017 Decision 4).                                                                                                                                                                                                                                          |
| Sign-in               | Step-up (re-authentication)                                            | Authentication · ACR / LoA           | Fresh browser sign-in (`evaluateStepUp`) | 1.0 | Decision   | With a passkey. Follows the ADR-008 posture.                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| Sign-in               | Bot challenge                                                          | Registration flow · reCAPTCHA        | —                                        | 1.0 | Decision   | ADR-017 F1b, provider-neutral.                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| Sign-in               | Account selection (`prompt=select_account`)                            | —                                    | —                                        | 1.0 | Row review | Several accounts in one browser. The session model widens; ADR-019 records it.                                                                                                                                                                                                                                                                                                                                                                                                              |
| Sign-in               | Device code entry (RFC 8628)                                           | login-oauth2-device-verify-user-code | —                                        | 1.0 | Row review | Added to the 1.0 scope (ADR-018). The verified domain, explicit confirmation, the requesting device's context and a passed-on-code warning (§3).                                                                                                                                                                                                                                                                                                                                            |
| Sign-in               | Sign-in with an X.509 client certificate                               | login-x509-info                      | —                                        | 1.x | Row review | Through the AuthMethod contract if enterprise demand appears.                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Sign-up and recovery  | Sign-up                                                                | register.ftl                         | Portal `/register` → `/auth/register`    | 1.0 | Decision   | Hosted sign-up page, off by default (ADR-017 F2a). `/auth/register` is removed in F1c.                                                                                                                                                                                                                                                                                                                                                                                                      |
| Sign-up and recovery  | `prompt=create`                                                        | —                                    | —                                        | 1.0 | Decision   | ADR-017 F2a.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| Sign-up and recovery  | Forgot password                                                        | login-reset-password                 | None                                     | 1.0 | Decision   | ADR-017 F2a. Always on while hosted pages are on.                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| Sign-up and recovery  | Forced password update                                                 | login-update-password                | —                                        | 1.0 | Row review | When an admin asks for it, or when the password appears on a breach list. No periodic expiry.                                                                                                                                                                                                                                                                                                                                                                                               |
| Sign-up and recovery  | Account verification                                                   | login-verify-email                   | Portal `/verify`, by link                | 1.0 | Decision   | ADR-017 `email_code` step. The text says "verified account".                                                                                                                                                                                                                                                                                                                                                                                                                                |
| Sign-up and recovery  | Profile completion                                                     | login-update-profile                 | —                                        | 1.0 | Decision   | Asked when a required profile-schema field is missing (fork E).                                                                                                                                                                                                                                                                                                                                                                                                                             |
| Sign-up and recovery  | Terms acceptance                                                       | terms.ftl                            | —                                        | 1.x | Row review | 1.0 has only a link on the sign-up page.                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Consent               | OAuth consent screen                                                   | login-oauth-grant                    | `/ui/consent`                            | 1.0 | Decision   | Typed data from the server's own records only. The verified domain leads; an unverified client is marked so, with its redirect host.                                                                                                                                                                                                                                                                                                                                                        |
| Consent               | Agent root grant: ceiling, modes, `agent:request`, rights (QAuth only) | —                                    | —                                        | 1.0 | Decision   | ADR-014 §11. The root's `locations` and `actions` from QAuth's typed record, escaped, one per line, never summarised by the purpose; the audience, the refresh family's expiry, the depth cap and the binding code. A root beyond its type's registered rights or its agent's root ceiling never reaches the screen. A resumed session's root is bound to the new process only after this screen is approved again (ADR-014 §1). Keycloak 26.8 has a `delegation:client` consent (preview). |
| Consent               | Remote approval page (CIBA, passkey) (QAuth only)                      | —                                    | —                                        | 1.0 | Decision   | ADR-014 §14. Only on QAuth's origin. Binding code, typed delta, approve for a while, mute, always block.                                                                                                                                                                                                                                                                                                                                                                                    |
| Upstream and wallet   | Upstream IdP buttons                                                   | Login theme · social providers       | —                                        | 1.0 | Decision   | Upstream OIDC, including My Number.                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| Upstream and wallet   | First upstream sign-in: review profile, link account                   | First broker login flow              | Wallet linking exists                    | 1.0 | Row review | No automatic merge. Email is only an attribute by default; linking happens when the user signs in to the existing account.                                                                                                                                                                                                                                                                                                                                                                  |
| Upstream and wallet   | Wallet sign-in (OID4VP)                                                | 26.8: OID4VP verifier, experimental  | `/ui/wallet-login`                       | 1.0 | Decision   | HAIP 1.0 is stable. The DC API comes in 1.1. Redesigned.                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Upstream and wallet   | Wallet linking (QAuth only)                                            | —                                    | `/ui/wallet-link`                        | 1.0 | Decision   | Redesigned.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| Upstream and wallet   | Upstream OP choice through federation (QAuth only)                     | —                                    | —                                        | 1.0 | Decision   | OpenID Federation RP side. A list of OPs with validated trust chains.                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Upstream and wallet   | Organization selection                                                 | select-organization                  | —                                        | 1.x | Decision   | Organizations come in 1.x (fork D).                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| Logout and appearance | Logout confirmation (RP-initiated logout)                              | logout-confirm                       | —                                        | 1.0 | Decision   | ADR-017 F0. No front-channel logout.                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Logout and appearance | Error, info and expired pages                                          | error.ftl, info.ftl                  | Scattered                                | 1.0 | Row review | One design: what happened, what to do, a trace id.                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Logout and appearance | Language choice and dark mode                                          | Realm settings · Themes              | —                                        | 1.0 | Row review | Dark mode everywhere; a realm may disable it on its login pages. The language picker appears once more than one language is installed.                                                                                                                                                                                                                                                                                                                                                      |
| Logout and appearance | Theme                                                                  | Themes · login                       | —                                        | 1.0 | Decision   | Through brand settings. Full control means replacing the ceremony app (fork C).                                                                                                                                                                                                                                                                                                                                                                                                             |

### Account console

| Area                   | Feature                                                             | Keycloak location                | QAuth today          | 1.0 | Basis      | Note                                                                                                                                                                                                                                                                                                                                                                               |
| ---------------------- | ------------------------------------------------------------------- | -------------------------------- | -------------------- | --- | ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Profile                | Personal info                                                       | Account console · Personal info  | —                    | 1.0 | Decision   | Fields come from the profile schema (fork E).                                                                                                                                                                                                                                                                                                                                      |
| Profile                | Identifiers and contact address                                     | Update email                     | —                    | 1.0 | Row review | The user changes them with fresh authentication. A new address is verified by code, and the old one is notified. A realm can block username changes.                                                                                                                                                                                                                               |
| Profile                | Language                                                            | Account console · language       | —                    | 1.0 | Decision   | 1.0 is English only. The picker appears once more than one language is installed (fork F).                                                                                                                                                                                                                                                                                         |
| Security               | Change password                                                     | Signing in · Password            | —                    | 1.0 | Decision   | —                                                                                                                                                                                                                                                                                                                                                                                  |
| Security               | Passkeys: add, rename, delete                                       | Signing in · Passkeys            | —                    | 1.0 | Decision   | Adding runs on the realm host (§1). Deleting needs fresh authentication.                                                                                                                                                                                                                                                                                                           |
| Security               | Set up and remove TOTP                                              | Signing in · Authenticator app   | —                    | 1.0 | Decision   | Enrolment is confirmed by a first code; removal needs a fresh authentication with the strongest bound factor (ADR-017 Decision 8). Bound after a password-only sign-in, it is new for the realm's window: see the account console's "Not you? Remove it" (ADR-017 Decision 8).                                                                                                     |
| Security               | Regenerate recovery codes                                           | Signing in · Recovery codes      | —                    | 1.0 | Decision   | Needs a fresh authentication with the strongest bound factor; the old set stops working (ADR-017 Decision 8).                                                                                                                                                                                                                                                                      |
| Security               | Device activity and sign out everywhere                             | Device activity                  | —                    | 1.0 | Decision   | ADR-017 F2a question 9. Sessions live in Postgres, with Redis as a cache.                                                                                                                                                                                                                                                                                                          |
| Security               | Security log: recent sign-ins, new devices, changes                 | —                                | `audit_logs` (no UI) | 1.0 | Row review | The last 90 days, with a "this wasn't me" button.                                                                                                                                                                                                                                                                                                                                  |
| Security               | Delete account                                                      | Delete account (required action) | —                    | 1.0 | Row review | Immediate, with fresh authentication. A realm can turn it off.                                                                                                                                                                                                                                                                                                                     |
| Security               | Download my data                                                    | —                                | —                    | 1.x | Row review | 1.0 has a user export endpoint in the admin API.                                                                                                                                                                                                                                                                                                                                   |
| Links and applications | Linked upstream accounts                                            | Linked accounts                  | —                    | 1.0 | Decision   | —                                                                                                                                                                                                                                                                                                                                                                                  |
| Links and applications | Wallets (QAuth only)                                                | —                                | `/ui/wallet-link`    | 1.0 | Decision   | —                                                                                                                                                                                                                                                                                                                                                                                  |
| Links and applications | Applications and consents, revoke                                   | Applications                     | Portal `/consents`   | 1.0 | Decision   | Moves from the developer portal to the account console.                                                                                                                                                                                                                                                                                                                            |
| Links and applications | Groups and organizations                                            | Groups, Organizations            | —                    | 1.0 | Decision   | Groups are visible. Organizations come in 1.x (fork D).                                                                                                                                                                                                                                                                                                                            |
| Links and applications | Resource sharing (UMA)                                              | Resources                        | —                    | No  | Decision   | UMA is not planned (ADR-018).                                                                                                                                                                                                                                                                                                                                                      |
| My agents              | Agents: list, profile, disable, revoke (QAuth only)                 | —                                | —                    | 1.0 | Decision   | ADR-014 §13.                                                                                                                                                                                                                                                                                                                                                                       |
| My agents              | Live tree: sessions, nodes, actions (QAuth only)                    | —                                | —                    | 1.0 | Decision   | ADR-014 P3. _Amended 2026-12-31:_ The live stream comes in v0.6.                                                                                                                                                                                                                                                                                                                   |
| My agents              | Approvals: pending, open windows, mutes, always-blocks (QAuth only) | —                                | —                    | 1.0 | Decision   | ADR-014 §14.                                                                                                                                                                                                                                                                                                                                                                       |
| My agents              | Raise the root ceiling (QAuth only)                                 | —                                | —                    | 1.0 | Decision   | ADR-014 decision 17, with a passkey.                                                                                                                                                                                                                                                                                                                                               |
| My agents              | Notification channels: web push, webhook (QAuth only)               | —                                | —                    | 1.0 | Decision   | ADR-014 decision 16. No email.                                                                                                                                                                                                                                                                                                                                                     |
| My agents              | Platform bindings (for example GitHub) (QAuth only)                 | —                                | —                    | 1.0 | Decision   | ADR-016. The upstream identity is assigned to the owner in configuration, or its key is uploaded by the owner with a passkey (ADR-014 §13). No route returns an uploaded key. A binding vends nothing once its upstream identity is no longer assigned to the agent's owner (a reassignment or a transfer), and an upload of a configured identity's key is refused (ADR-014 §13). |
| My agents              | Agent transfer offers (QAuth only)                                  | —                                | —                    | 1.0 | Decision   | ADR-015. _Amended 2026-12-31:_ In v0.6.                                                                                                                                                                                                                                                                                                                                            |

### Admin console

| Area                         | Feature                                                                                        | Keycloak location                                        | QAuth today                                                      | 1.0 | Basis      | Note                                                                                                                                                                         |
| ---------------------------- | ---------------------------------------------------------------------------------------------- | -------------------------------------------------------- | ---------------------------------------------------------------- | --- | ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Realm                        | Create, list and switch realms                                                                 | Realm selector · Create realm                            | `realms` table, no UI                                            | 1.0 | Decision   | Operator-realm admins. Each realm has its own host.                                                                                                                          |
| Realm                        | Host and custom domain                                                                         | Realm settings · Frontend URL                            | —                                                                | 1.0 | Decision   | ACME and DNS verification come later, with the hosted service.                                                                                                               |
| Realm                        | Environment posture                                                                            | Realm settings · Require SSL                             | DB: `realms.max_environment_laxity`, `oauth_clients.environment` | 1.0 | Row review | Tightening is free. Loosening needs `qauth:admin:security`, a passkey and, if the realm requires it, a second admin.                                                         |
| Realm                        | Paired sandbox realm and Sandbox/Live switch (QAuth only)                                      | —                                                        | —                                                                | 1.0 | Row review | Own host, issuer and keys; staging ceiling. Settings move to live through the realm-file diff.                                                                               |
| Realm                        | Login settings: sign-up, verified-account requirement                                          | Realm settings · Login                                   | env (`REQUIRE_VERIFIED_ACCOUNT`)                                 | 1.0 | Decision   | Stored on the realm row, changed from the console and the admin API. env only seeds new realms (fork A).                                                                     |
| Realm                        | Email: SMTP and sender                                                                         | Realm settings · Email                                   | env                                                              | 1.0 | Decision   | Stored on the realm row, changed from the console and the admin API. env only seeds new realms (fork A). A change needs `qauth:admin:security` and a passkey.                |
| Realm                        | Session lifetimes                                                                              | Realm settings · Sessions                                | env                                                              | 1.0 | Decision   | Stored on the realm row, changed from the console and the admin API. env only seeds new realms (fork A).                                                                     |
| Realm                        | Token lifetimes                                                                                | Realm settings · Tokens                                  | env                                                              | 1.0 | Decision   | Stored on the realm row, changed from the console and the admin API. env only seeds new realms (fork A).                                                                     |
| Realm                        | Turning refresh-token rotation off                                                             | Tokens · Revoke refresh token                            | Always on                                                        | No  | Decision   | OAuth 2.1. Not a setting.                                                                                                                                                    |
| Realm                        | Themes and branding                                                                            | Realm settings · Themes                                  | —                                                                | 1.0 | Decision   | Logo, colours, a safe font list, per-locale strings, links, dark mode. No templates, custom CSS or JS (fork C).                                                              |
| Realm                        | Localization and strings                                                                       | Realm settings · Localization                            | —                                                                | 1.0 | Decision   | Translation infrastructure and per-locale string overrides. 1.0 ships English only; the community adds languages (forks F and C).                                            |
| Realm                        | Security headers (CSP, HSTS)                                                                   | Security defenses · Headers                              | Fixed (security-headers plugin)                                  | No  | Row review | Fixed; the console shows them read-only.                                                                                                                                     |
| Realm                        | Brute-force protection                                                                         | Security defenses · Brute force                          | ADR-017 disable ceiling                                          | 1.0 | Row review | Thresholds per realm, increasing delay. No permanent lockout: the ADR-017 disable at 100 ends at the owner's self-service reset.                                             |
| Realm                        | Client policies and profiles (FAPI)                                                            | Realm settings · Client policies                         | —                                                                | No  | Row review | No policy engine. PAR, JAR and DPoP requirements are client settings.                                                                                                        |
| Realm                        | User profile schema                                                                            | Realm settings · User profile                            | `user_attributes` table                                          | 1.0 | Decision   | Fields, validators, who may edit (fork E).                                                                                                                                   |
| Realm                        | Export and import                                                                              | Realm settings · Partial export/import                   | Seed manifest, `db:import-users`                                 | 1.0 | Decision   | A declarative realm file without secret values. Admin API and CLI, with a dry-run diff. The seed manifest is its subset (fork G).                                            |
| Realm                        | Workflows (automation)                                                                         | Workflows (GA in 26.6)                                   | —                                                                | No  | Row review | Not QAuth's job. Every event is delivered outward; automation is built outside.                                                                                              |
| Keys                         | Keys: active, next, retired; JWKS preview                                                      | Realm settings · Keys                                    | env, key file                                                    | 1.0 | Decision   | Per realm and purpose, envelope-encrypted, 90 days. A manual rotation needs `qauth:admin:security` and a passkey.                                                            |
| Keys                         | PQC mode and hybrid-signing state (QAuth only)                                                 | —                                                        | env                                                              | 1.0 | Decision   | _Amended 2026-12-31:_ The hybrid key set, on by default (#1195).                                                                                                             |
| Clients                      | Client list, search, create                                                                    | Clients                                                  | Portal shows only the developer's own clients                    | 1.0 | Decision   | —                                                                                                                                                                            |
| Clients                      | Type-first "what are you building?" wizard                                                     | Create client                                            | —                                                                | 1.0 | Row review | The same wizard in the admin console and the developer portal.                                                                                                               |
| Clients                      | Redirect and post-logout URIs                                                                  | Client · Access settings                                 | Portal: redirect URIs                                            | 1.0 | Decision   | —                                                                                                                                                                            |
| Clients                      | Flows: code + PKCE, `client_credentials`, token exchange, ID-JAG                               | Client · Capability config                               | —                                                                | 1.0 | Decision   | No ROPC or implicit. PKCE S256 cannot be turned off, except ADR-017's single exception.                                                                                      |
| Clients                      | General CIBA                                                                                   | Capability config                                        | —                                                                | 1.x | Row review | 1.x, on the same approval infrastructure. The device grant is in 1.0 (separate row).                                                                                         |
| Clients                      | Device grant capability (RFC 8628)                                                             | Capability config · OAuth 2.0 Device Authorization Grant | —                                                                | 1.0 | Row review | Ships with the code-entry page in the ceremony app (ADR-018).                                                                                                                |
| Clients                      | Client secret and `private_key_jwt` (JWKS, `jwks_uri`)                                         | Client · Credentials, Keys                               | Portal: client secret                                            | 1.0 | Decision   | Agent types use `private_key_jwt` only.                                                                                                                                      |
| Clients                      | Client secret rotation with two secrets                                                        | Client secret rotation (GA in 26.8)                      | —                                                                | 1.0 | Row review | At most two active secrets; use of the old one is visible.                                                                                                                   |
| Clients                      | mTLS client authentication (RFC 8705)                                                          | Credentials · X509                                       | —                                                                | 1.x | Row review | —                                                                                                                                                                            |
| Clients                      | Consent required, first-party trust                                                            | Client · Login settings                                  | `canSkipConsent`                                                 | 1.0 | Decision   | ADR-017 `first_party_policy`; writing it is a `qauth:admin:security` operation (ADR-019 Decision 7).                                                                         |
| Clients                      | Display name, logo, verified domain                                                            | Client · Display on screen                               | —                                                                | 1.0 | Decision   | Interaction API display rule.                                                                                                                                                |
| Clients                      | Back-channel logout URL                                                                        | Client · Logout settings                                 | —                                                                | 1.0 | Decision   | Back-Channel Logout 1.0. No front channel.                                                                                                                                   |
| Clients                      | Per-client token lifetimes                                                                     | Client · Advanced                                        | —                                                                | 1.0 | Row review | Only shorter than the realm value.                                                                                                                                           |
| Clients                      | PAR, JAR and DPoP requirements; ID token algorithm                                             | Client · Advanced                                        | —                                                                | 1.0 | Decision   | PAR and JAR come with federation.                                                                                                                                            |
| Clients                      | Allowed scopes                                                                                 | Client · Client scopes                                   | `validateScopes`                                                 | 1.0 | Decision   | —                                                                                                                                                                            |
| Clients                      | Client roles, service-account roles                                                            | Client · Roles, Service account roles                    | —                                                                | 1.0 | Decision   | Fork D.                                                                                                                                                                      |
| Clients                      | Authorization tab (UMA resource server)                                                        | Client · Authorization                                   | —                                                                | No  | Decision   | _Amended 2026-12-31:_ RAR instead. The AuthZEN decision API comes in 1.x.                                                                                                    |
| Clients                      | The client's sessions and refresh families                                                     | Client · Sessions                                        | —                                                                | 1.0 | Row review | List, single and bulk revoke. Bulk revoke needs `qauth:admin:security` and a passkey.                                                                                        |
| Clients                      | DCR policies, CIMD allow and deny lists                                                        | Client registration policies                             | env (`CIMD_*`)                                                   | 1.0 | Row review | On the realm row, changed from the console. MCP 2026-07-28: CIMD is recommended and DCR is deprecated.                                                                       |
| Clients                      | Agent types: `is_agent`, `max_agent_mode`, `spawn_allowlist`, `registered_rights` (QAuth only) | —                                                        | Seed manifest                                                    | 1.0 | Decision   | ADR-014 §1, §5. Only the grants a tree uses; with `AUTHORITY_TREE_ENABLED` on, no `client_credentials`, JWT-bearer or device grant.                                          |
| Scopes and resources         | Scope catalog, per-locale consent text                                                         | Client scopes                                            | Fixed list                                                       | 1.0 | Row review | Per realm. System scopes cannot be deleted and keep their meaning.                                                                                                           |
| Scopes and resources         | Protocol mappers                                                                               | Client scopes · Mappers                                  | —                                                                | 1.0 | Decision   | A mapper system separate from the profile schema, with Keycloak's breadth of types. No script mappers, because they run arbitrary code in the authorization server (fork E). |
| Scopes and resources         | Parameterized scopes                                                                           | 26.8 preview                                             | —                                                                | No  | Row review | RAR (`authorization_details`) instead.                                                                                                                                       |
| Scopes and resources         | Resource servers: audience, RFC 9728, Bearer leaf, approval-only (QAuth only)                  | —                                                        | env                                                              | 1.0 | Decision   | ADR-014 and ADR-016.                                                                                                                                                         |
| Scopes and resources         | STS adapters and policies (for example `github`) (QAuth only)                                  | —                                                        | —                                                                | 1.0 | Decision   | ADR-014 P0, ADR-016.                                                                                                                                                         |
| Scopes and resources         | Remote approval settings (QAuth only)                                                          | CIBA policy                                              | —                                                                | 1.0 | Decision   | `REMOTE_APPROVAL_*` (ADR-014 §14).                                                                                                                                           |
| Roles, groups, organizations | Realm roles                                                                                    | Realm roles                                              | `roles`, `user_roles` tables                                     | 1.0 | Decision   | No composite roles. Flat groups carry roles (fork D).                                                                                                                        |
| Roles, groups, organizations | Groups: members, attributes, roles, default groups                                             | Groups                                                   | —                                                                | 1.0 | Decision   | Flat groups. Hierarchy comes in 1.x (fork D).                                                                                                                                |
| Roles, groups, organizations | Organizations: domains, members, invitations, IdPs                                             | Organizations                                            | —                                                                | 1.x | Decision   | Fork D.                                                                                                                                                                      |
| Users                        | User list, search, filter                                                                      | Users                                                    | —                                                                | 1.0 | Decision   | —                                                                                                                                                                            |
| Users                        | Create a user (no password, by invitation)                                                     | Users · Add user                                         | —                                                                | 1.0 | Decision   | ADR-017: the admin API creates users without a password.                                                                                                                     |
| Users                        | Admin sets a password (temporary password)                                                     | Users · Credentials · Reset password                     | —                                                                | No  | Row review | An admin only sends a set-up or reset link, or copies one. Copying needs `qauth:admin:security` and a passkey.                                                               |
| Users                        | Credentials: delete passkey and TOTP, labels                                                   | Users · Credentials                                      | —                                                                | 1.0 | Row review | `qauth:admin:security`, a passkey, a notice to the user. A second admin's approval is recommended, and a realm can require it.                                               |
| Users                        | Required actions: renew password, set up MFA                                                   | Users · Required user actions                            | —                                                                | 1.0 | Row review | Per user and in bulk for a group.                                                                                                                                            |
| Users                        | Attributes                                                                                     | Users · Attributes                                       | `user_attributes`                                                | 1.0 | Decision   | Follow the profile schema (fork E).                                                                                                                                          |
| Users                        | Consents, linked IdPs, wallets, sessions                                                       | Users · Consents, Identity provider links, Sessions      | —                                                                | 1.0 | Decision   | —                                                                                                                                                                            |
| Users                        | The user's agents; revoke by agent (QAuth only)                                                | —                                                        | —                                                                | 1.0 | Decision   | ADR-014 §13, owner-or-admin rule.                                                                                                                                            |
| Users                        | Disable and delete                                                                             | Users · Enabled, Delete                                  | —                                                                | 1.0 | Decision   | —                                                                                                                                                                            |
| Users                        | Impersonation                                                                                  | Users · Impersonate                                      | —                                                                | No  | Decision   | Act-chain delegation instead.                                                                                                                                                |
| Users                        | Bulk import                                                                                    | Partial import                                           | `db:import-users` (ADR-017 F1d, CLI)                             | 1.x | Row review | The CLI exists in 1.0.                                                                                                                                                       |
| Users                        | Inbound SCIM provisioning                                                                      | SCIM API (GA in 26.8)                                    | Read-only projection for agents                                  | 1.x | Row review | Together with organizations. _Amended 2026-12-31:_ The agents' read-only projection too.                                                                                     |
| Sessions and events          | Active sessions, sign-out, revoke all                                                          | Sessions                                                 | Sessions only in Redis                                           | 1.0 | Decision   | Postgres is the source of truth, Redis a cache. Back-channel logout delivery status is visible.                                                                              |
| Sessions and events          | User events                                                                                    | Events · User events                                     | `audit_logs`, no UI                                              | 1.0 | Row review | Filtered list with readable descriptions.                                                                                                                                    |
| Sessions and events          | Admin events: who changed what, with a diff                                                    | Events · Admin events                                    | —                                                                | 1.0 | Row review | Always on. Secret values are masked.                                                                                                                                         |
| Sessions and events          | Event retention                                                                                | Realm settings · Events                                  | —                                                                | 1.0 | Row review | User events 90 days; admin events 1 year, at least 90 days.                                                                                                                  |
| Sessions and events          | Event delivery: signed webhook, cursor API, SSF/CAEP, OpenTelemetry                            | Event listeners                                          | —                                                                | 1.0 | Row review | All four in 1.0. Event types and payload schema are inside the 1.0 promise.                                                                                                  |
| Sessions and events          | Agent actions (SET events) (QAuth only)                                                        | —                                                        | —                                                                | 1.0 | Decision   | ADR-014 P3 `agent_actions`.                                                                                                                                                  |
| Authentication               | Flow editor                                                                                    | Authentication · Flows                                   | —                                                                | 1.x | Decision   | 1.0 has the policy screen; the editor comes in 1.x (fork B).                                                                                                                 |
| Authentication               | MFA requirement and allowed methods                                                            | Required actions, Conditional OTP                        | —                                                                | 1.0 | Decision   | Per realm and per client: allowed methods, MFA, passkey first, step-up (fork B).                                                                                             |
| Authentication               | Password policy                                                                                | Policies · Password policy                               | zxcvbn and length                                                | 1.0 | Decision   | NIST SP 800-63B-4: at least 15 characters, lowerable to 8. No composition rules and no expiry.                                                                               |
| Authentication               | OTP policy                                                                                     | Policies · OTP policy                                    | —                                                                | No  | Row review | Fixed at SHA-1, 6 digits, 30 seconds.                                                                                                                                        |
| Authentication               | WebAuthn policy                                                                                | Policies · WebAuthn (passwordless)                       | —                                                                | 1.0 | Decision   | RP ID and its lock state are read-only. User verification is required. An AAGUID allow list comes in 1.x.                                                                    |
| Authentication               | Bot challenge provider                                                                         | Registration flow · reCAPTCHA                            | —                                                                | 1.0 | Decision   | ADR-017 F1b.                                                                                                                                                                 |
| Identity providers           | Generic OIDC upstream                                                                          | Identity providers · OpenID Connect                      | —                                                                | 1.0 | Decision   | Through the AuthMethod contract.                                                                                                                                             |
| Identity providers           | My Number (Digital Agency authentication app) (QAuth only)                                     | —                                                        | —                                                                | 1.0 | Decision   | A plugin, ready with 1.0; the core stays provider-agnostic. Needs `private_key_jwt`.                                                                                         |
| Identity providers           | OIDC presets: Google, Microsoft, Apple                                                         | Identity providers · Social                              | —                                                                | 1.0 | Row review | Not in the core; plugins ready with 1.0. The core has only generic OIDC.                                                                                                     |
| Identity providers           | GitHub (not OIDC)                                                                              | Identity providers · Social                              | —                                                                | 1.0 | Row review | A plugin ready with 1.0. Other providers become plugins on demand.                                                                                                           |
| Identity providers           | SAML upstream                                                                                  | Identity providers · SAML                                | —                                                                | 1.x | Decision   | ADR-018.                                                                                                                                                                     |
| Identity providers           | OpenID Federation upstream (QAuth only)                                                        | —                                                        | —                                                                | 1.0 | Decision   | ADR-018.                                                                                                                                                                     |
| Identity providers           | Wallet verifier: HAIP, trusted issuers, status lists                                           | 26.8 OID4VP, experimental                                | env (`WALLET_*`)                                                 | 1.0 | Decision   | —                                                                                                                                                                            |
| Identity providers           | IdP mappers (claim to attribute)                                                               | Identity providers · Mappers                             | —                                                                | 1.0 | Row review | The same language as the mapper system. Never used to match accounts.                                                                                                        |
| Identity providers           | Counting an upstream account as verified                                                       | First login flow, Trust email                            | —                                                                | 1.0 | Row review | An upstream sign-in makes the account a verified account; a per-IdP switch turns this off. Upstream claims are kept as attributes with their source.                         |
| Identity providers           | Hide on login page, order, icon                                                                | Identity providers · Display                             | —                                                                | 1.0 | Row review | Name, icon, order, hide; a direct-routing parameter.                                                                                                                         |
| Identity providers           | LDAP and Active Directory                                                                      | User federation · LDAP                                   | —                                                                | 1.x | Decision   | An extension of the AuthMethod contract.                                                                                                                                     |
| Identity providers           | Kerberos                                                                                       | User federation · Kerberos                               | —                                                                | No  | Decision   | —                                                                                                                                                                            |
| Admins and server            | Admins and their permissions                                                                   | Fine-grained admin permissions v2                        | —                                                                | 1.0 | Decision   | Operator and realm admins. `qauth:admin:read`, `qauth:admin:write` and `qauth:admin:security`, intersected with the role catalog.                                            |
| Admins and server            | Two-admin approval (QAuth only)                                                                | —                                                        | —                                                                | 1.0 | Row review | Recommended for every `qauth:admin:security` operation; the realm picks where it is mandatory. A warning on single-admin deployments.                                        |
| Admins and server            | Server info: version, switches, experimental features                                          | Server info                                              | —                                                                | 1.0 | Row review | Operator-realm admins only. Installed plugins and role health are shown too.                                                                                                 |

### Developer portal

| Area   | Feature                                                                        | Keycloak location | QAuth today                     | 1.0 | Basis      | Note                                                                                         |
| ------ | ------------------------------------------------------------------------------ | ----------------- | ------------------------------- | --- | ---------- | -------------------------------------------------------------------------------------------- |
| Portal | Sign-in and sign-up                                                            | —                 | `/auth/login`, `/auth/register` | 1.0 | Decision   | Sign-in through `/oauth/authorize` (ADR-017 F0); sign-up redirects to the hosted page (F2a). |
| Portal | My clients: create, edit, rotate secrets                                       | DCR               | Exists                          | 1.0 | Decision   | —                                                                                            |
| Portal | Static API keys                                                                | —                 | Exists                          | 1.0 | Decision   | ADR-008: non-production clients only.                                                        |
| Portal | CIMD document validator (QAuth only)                                           | —                 | —                               | 1.0 | Row review | In the portal and the CLI, with SSRF-safe fetching.                                          |
| Portal | MCP server registration: resource and protected-resource metadata (QAuth only) | —                 | —                               | 1.0 | Row review | Admin approval is a realm setting.                                                           |
| Portal | Flow test console: code + PKCE, token decoder                                  | —                 | —                               | 1.0 | Row review | Development and staging clients. In production it runs in the paired sandbox realm.          |

### Admin console — federation section

| Area       | Feature                                                 | Keycloak location | QAuth today | 1.0 | Basis      | Note                                                         |
| ---------- | ------------------------------------------------------- | ----------------- | ----------- | --- | ---------- | ------------------------------------------------------------ |
| Federation | Entity configuration and authority hints (QAuth only)   | —                 | —           | 1.0 | Decision   | Leaf.                                                        |
| Federation | Subordinates, metadata policy, constraints (QAuth only) | —                 | —           | 1.0 | Decision   | Trust anchor and intermediate roles.                         |
| Federation | Trust marks: types, issuance, revocation (QAuth only)   | —                 | —           | 1.0 | Decision   | —                                                            |
| Federation | Explicit registration requests (QAuth only)             | —                 | —           | 1.0 | Decision   | —                                                            |
| Federation | Trust chain resolver (QAuth only)                       | —                 | —           | 1.0 | Row review | In the federation section, on the IdP screen and in the CLI. |
| Federation | Federation keys (QAuth only)                            | —                 | —           | 1.0 | Decision   | The trust-anchor key lives in a separate deployment.         |

### Emails

| Area   | Feature                                                        | Keycloak location                    | QAuth today       | 1.0 | Basis      | Note                                                                                                                                                                             |
| ------ | -------------------------------------------------------------- | ------------------------------------ | ----------------- | --- | ---------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Emails | Verification code, reset, invitation and set-up                | Email templates                      | Verification link | 1.0 | Decision   | —                                                                                                                                                                                |
| Emails | Security notices: new sign-in, password changed, passkey added | Event · login error, update password | —                 | 1.0 | Row review | On by default. Notices about credential changes, those that carry a reset pass, and the notice of a wrong second factor after a correct password cannot be turned off (ADR-017). |
| Emails | Template editing                                               | Themes · email                       | —                 | No  | Decision   | Templates are fixed. Logo, colours and strings come from brand settings (fork C).                                                                                                |
