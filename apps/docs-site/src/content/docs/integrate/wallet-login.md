---
title: Wallet sign-in (OID4VP)
description: The browser wallet-login flow — the asserted-identifier step, the same-device / cross-device choice and the Response Code return leg, fail-closed gating, account linking, and how to turn the flow on.
sidebar:
  order: 7
lastVerified: '2026-12-31'
experimental: true
---

How an end user signs in with a wallet credential, what the server does at each
step, and what is deliberately not built yet. Implements
[ADR-004](/reference/records/adr/004-wallet-agnostic-federation/) and
[ADR-009](/reference/records/adr/009-wallet-account-resolution/) (issue #239).

> **Experimental.** Wallet sign-in is off by default, and every route it adds is
> tagged `x-qauth-stability: experimental` in the API reference. The verifier
> profile it has been validated on, `oid4vp-1.0-base`, is an
> [experimental item](/reference/experimental-features/#oid4vp-10-base): it may
> change in a minor release without a deprecation window, and the server logs a
> warning at boot while it is on.

> **Status (updated by #238): the sign-in completes, and a wallet credential can
> be linked to an existing account.** Presentation validation (#234), issuer
> trust (#236) and subject resolution (#300) are now wired end to end — see
> [The authentication seam](#the-authentication-seam) and
> [Account linking](#account-linking-238). A deployment additionally has to
> configure `OID4VP_ISSUER_JWKS` (whose key each issuer signs with) and
> `OID4VP_SUBJECT_BINDING_CLAIMS` (the entitlement check). Since #379 the second
> of those is a **boot requirement**, not a runtime one: a deployment with
> `WALLET_FEDERATION_ENABLED=true` and no usable subject-resolution
> configuration now **refuses to start**, naming the variable to set. It
> previously started and then refused every presentation.
>
> Claims normalization into `user_attributes` (#235) landed too: a validated
> credential's claims become `source='wallet'` attribute rows at every wallet
> sign-in.
>
> **Behaviour change (ANT-2026-NCX3VXDP, breaking).** `v0.1.0-rc.1` to
> `v0.1.0-rc.3` created an account when a wallet was presented on an identifier
> that had none. Wallet sign-in no longer creates accounts
> ([ADR-009](/reference/records/adr/009-wallet-account-resolution/) §1, amended
> 2026-10-19): that presentation is refused exactly like one on a taken
> identifier. Accounts created that way keep signing in. To give someone wallet
> sign-in, they sign in to their account and link the wallet
> ([Account linking](#account-linking-238)). Wallet-first sign-up arrives with
> the hosted sign-up pages
> ([ADR-017](/reference/records/adr/017-first-party-login/)).
>
> The whole flow is covered end to end against real containers and a mock wallet
> (#240) — see [End-to-end tests](#end-to-end-tests-and-the-mock-wallet-240).
> Interoperability with a REAL wallet remains **unverified**.
>
> **Since #405 the user says where the wallet is.** A sign-in started with
> **Use a wallet on this device** is finished on a browser return leg — the
> Response Endpoint hands the wallet a `redirect_uri` carrying a single-use
> Response Code (OID4VP 1.0 §8.2 / §14.2, HAIP 1.0 §5.1) and only the browser
> that started the flow can spend it; a sign-in started with **Scan with a
> wallet on another device** completes in the tab that shows the code. See
> [The flow](#the-flow) and [ADR-013](/reference/records/adr/013-same-device-return-leg/).
>
> **Behaviour change (2026-11-07): linking is same-device only.** A wallet is
> linked to an account only from a browser on the same device as the wallet.
> The linking page has no QR code, and a request for the cross-device mode
> (`device=other`) is refused with `400` `invalid_answer`. A link flow started
> cross-device before the upgrade links nothing. Wallet sign-in keeps both
> modes. See [Account linking](#account-linking-238).

## Where it lives

The pages are the [ceremony app](/integrate/hosted-ui/)'s, and the flow behind
them is the [Interaction API](/reference/interaction-api/)'s, like every other
sign-in page (#620). A page's URL holds the interaction's id and nothing else:
no return URL, no handle and nothing of the wallet's request.

The steps, all under `urn:qauth:ia:<name>:v1-rc.0`:

| Step                  | What the page shows                                                                                            |
| --------------------- | -------------------------------------------------------------------------------------------------------------- |
| `wallet`              | The account identifier and where the wallet is. The sign-in's first step offers it when the flow can be served |
| `wallet_link`         | **Signed-in only.** The confirmation of a link (#238), for a wallet on this device alone                       |
| `wallet_presentation` | The wait: "Open my wallet" for `device=this`, a QR code for `device=other`                                     |
| `wallet_result`       | How it ended, as a closed `outcome`                                                                            |

And the routes, all on the auth server:

| Path                                            | What it does                                                                                                                                                                     |
| ----------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /interaction/v1-rc.0/wallet/link`          | Starts a link for the browser's session and shows its page; a browser with no sign-in of the last five minutes with the account's strongest factor signs in first and comes back |
| `GET /interaction/v1-rc.0/wallet/return`        | The same-device **return leg** — the `redirect_uri` the wallet brings the browser back to, carrying the Response Code (#405)                                                     |
| `POST /interaction/v1-rc.0/wallet/link/confirm` | The answer to the page the return leg shows for a link: `link` adds the credential it showed, `cancel` drops it                                                                  |
| `GET /interaction/v1-rc.0/<id>/wallet-status`   | The one place a page asks how the wallet stands: `pending`, `ready` or `moved`. It completes nothing                                                                             |
| `GET /interaction/v1-rc.0/<id>/qr-code`         | The QR code of the request, for a wallet on another device; none for a request longer than 1,059 bytes                                                                           |
| `POST /oid4vp/response`                         | The `response_uri` the **wallet** posts to (issue #233) — not a browser surface; answers `{ redirect_uri }` for a same-device flow                                               |
| `GET /oid4vp/request/:handle`                   | The `request_uri` a **wallet** fetches a signed request object from (#377)                                                                                                       |

The return leg, its confirmation and the link's start stand outside `/ui/`
because the reverse proxy strips QAuth's cookies from every `/ui/` request, and
they need them.

## The flow

1. **The user asserts an account.** The identifier field is REQUIRED. ADR-009
   Decision §1: `asserted-lookup` is the universal default because no
   protocol-guaranteed stable wallet subject identifier exists, so **there is no
   usernameless wallet login**. The user says which account they mean; the
   presentation proves entitlement to it. The identifier is normalized exactly as
   the password provider normalizes an email, because it lands in the same
   `user_credentials.external_sub` column.

   It is never looked up at this step. Every submission leads to the page that
   waits — a QR code or a deep link — whether or not the account exists, so the
   screen is not an account oracle.

   The identifier must belong to an account the wallet was linked to. A
   presentation on an identifier with no account is refused exactly like one on
   an account the wallet is not bound to, and creates nothing, so the field can
   neither reveal which accounts exist nor claim one.

2. **The user says where the wallet is.** The identifier form has two submit
   buttons on the one form — **Use a wallet on this device** (`device=this`) and
   **Scan with a wallet on another device** (`device=other`). An answer with an
   identifier and no device is refused (`invalid_answer`). The
   choice is written atomically with the request: `same_device` on the
   request-state row and `sameDevice` on the flow record. A boolean names no
   browser, so the wallet-side row still cannot.

3. **The server issues a presentation request.** An OID4VP 1.0 Authorization
   Request (`response_type=vp_token`, `response_mode=direct_post`) is built under
   the active `VerifierProfile`, its `state` digest is persisted, and the
   `wallet_presentation` step offers **exactly one** affordance for the wallet
   invocation URI: the **Open my wallet** deep link — a plain user-gesture
   `href` — for a same-device flow, the QR code for a cross-device one. Both
   carry **Start again**, which ends this request and asks again, and **Cancel
   and sign in with a password**. The URI is **opaque to the UI**: under
   `oid4vp-1.0-base` it carries the request inline; under a profile that
   mandates signed requests it is a `request_uri` reference to a signed JAR the
   wallet fetches from `GET /oid4vp/request/:handle` (#377). Which form it is
   follows from the Client Identifier Prefix rather than from a setting.

   The deep link is personal data of the step: only the browser that holds the
   interaction's cookie reads it, so the ceremony app's server never sees it and
   the page's script puts it on the button. Without JavaScript the QR code still
   shows and "Check whether your wallet has responded" still works; the
   same-device button does not.

4. **The wallet responds.** It posts the Authorization Response to
   `POST /oid4vp/response`, which redeems the single-use `state` and publishes a
   transport signal. That signal says a structurally valid `vp_token` came back —
   nothing about who presented it. The endpoint answers `200` with a JSON object
   (OID4VP 1.0 §8.2): `{}` for a cross-device flow, and for a same-device flow
   `{ "redirect_uri": "<issuer>/interaction/v1-rc.0/wallet/return?response_code=…" }` — a
   fresh, single-use Response Code minted in the same statement that redeemed
   the row, on the accepted path **and** on a wallet-reported error (§8.2
   permits the member "for Error Responses"; HAIP 1.0 §5.1's MUST has no
   success qualifier).

5. **The browser is told — two ways.** While it waits, the page's script asks
   `GET /interaction/v1-rc.0/<id>/wallet-status` at the interval the step names
   (three seconds). The status completes nothing; once it is `ready` the page
   answers the step, and that answer, with its CSRF value, does the work.
   - **Cross-device:** the answer validates the presentation, mints the session
     and finishes the interaction, so the browser goes on to the client. A
     failure leads to `wallet_result`, which shows one fixed sentence.
   - **One more step.** The credential counts as the first factor. Where the
     realm's or the client's MFA policy asks for a second one (`signIn.mfa`), or
     the account owes something else, the interaction goes on with that step: a
     passkey, an authenticator app's code, or the set-up of one. The session
     starts once it is proved. On a wallet on this device, the page the wallet
     opens then says "One more step" instead, and the tab where the person
     started shows it. A realm whose policy is `off` signs the person in with
     the credential alone. A client whose own policy asks a second factor of
     everyone offers no wallet.
   - **Same-device:** the wallet follows the `redirect_uri`, in a **new** tab,
     to `GET /interaction/v1-rc.0/wallet/return`. The route spends the code
     first (one guarded `UPDATE` — unknown, expired, replayed and cross-device
     codes all fail it identically), then matches the row against the flows this
     browser's signed binder cookie names and against the interaction its flow
     cookie holds, and only then runs the one state machine. The session is
     minted and a "You're signed in" page tells the user to go back to the tab
     where they started. That tab finds the interaction at `wallet_result` with
     `signed_in` (the status says `moved`) and goes on by itself, so the OAuth
     client's `state` and PKCE verifier are still in the tab that continues. A
     wallet that declined, or a credential that is refused, sends the browser to
     the interaction's page, which says so. An answer from the waiting page
     **never** completes a same-device flow: the step stays as it is after the
     presentation arrives, and if the redirect has not landed within 180 s (the
     code's own lifetime) the presentation is rejected outright, with a reason in
     the log. A landing in a browser that does not hold the flow's binder and its
     interaction — a different browser, an in-app browser with its own cookie
     jar, a replayed code — spends the code, discards the parked presentation,
     and the tab that started is told `rejected`; the page it renders is one
     refusal page for every such case, with no "Try again".

## Scope decision — QR / deep link only

OID4VP 1.0 offers two ways to reach a wallet: the cross-device QR / same-device
deep link (the two `device` choices above), and the browser-native **Digital
Credentials API**, whose `origin:` Client Identifier Prefix is reserved for it.

**This ships QR/deep-link only.** The DC API path needs the `origin:` prefix,
which QAuth's client-identifier module does not implement. Signed requests are no
longer the blocker — #377 wired the ES256/JAR crypto from #298 into the request
path — but the missing prefix still is. Shipping half of it would mean an entry point
that works in one browser build and fails everywhere else. Because the invocation
URI is treated as opaque throughout, adding the DC API later changes what the
backend produces, not the structure of these screens.

## Fail-closed gating

The wallet entry point appears only when the deployment can actually serve the
flow. Every one of these turns it off — with no button rendered, rather than a
button that fails:

- `WALLET_FEDERATION_ENABLED` is off (default). The routes are not registered at
  all: the paths 404.
- No `VerifierProfile` is selected, or the selected one is not provisioned. There
  is never a fallback to the more capable profile (#296, LOCKED).
- The profile mandates SIGNED requests and the deployment provisioned no verifier
  signing material. Signing itself is built (#377): a deployment that configures
  the verifier's certificate chain, and holds the ES256 key the chain names in
  its key store, signs an `x509_hash`-identified request through the signer and
  delivers it by `request_uri`. Set `OID4VP_VERIFIER_SIGNING_KEY` for one boot
  of a process with the signer role and it is imported into the default
  realm's store (#546); the boot stops when the chain names no stored key.
  What is refused is the profile mandating signing with nothing to sign with.
- The profile signs its requests and the request's realm holds no active
  `oid4vp_request_signing` key the chain names. Keys are kept per realm, and
  the import lands in the default realm only, so under `haip-1.0` another
  realm's sign-in page offers no wallet login (#546). The unsigned
  `oid4vp-1.0-base` profile reads no key and is offered in every realm.
- The profile's response posture contradicts its permitted modes — a table
  entry requiring encryption while listing only plain `direct_post`, say. An
  encrypted response itself is never a reason: `direct_post.jwt` is built (#377
  Phase C) and needs nothing provisioned, because the ECDH-ES key is minted per
  request, published in `client_metadata.jwks`, and the private half rides the
  request-state row until the wallet's JWE arrives — and no longer: the same
  statement that consumes the row erases the key, so a consumed row can never
  decrypt its response again. While the row is live the stored key is sealed
  by the signer with the realm's `data_at_rest` key, bound to the row's `kid`
  (#546), so it opens only through the signer. `OID4VP_RESPONSE_KEY_SECRET`
  is read only to open rows a release before 0.2 wrote with it.
- The profile does not permit `dc+sd-jwt`, the one credential format QAuth ships
  an adapter for.
- `OID4VP_REQUESTED_VCT` is unset. A DCQL query with no type constraint asks a
  wallet for any credential it holds, which OID4VP 1.0 §15.6 warns Verifiers
  against.

## Configuration

| Variable                            | Default        | Notes                                                             |
| ----------------------------------- | -------------- | ----------------------------------------------------------------- |
| `WALLET_FEDERATION_ENABLED`         | `false`        | Registers the wallet provider and these routes                    |
| `OID4VP_VERIFIER_PROFILE`           | _(none)_       | `oid4vp-1.0-base`, or `haip-1.0` once fully provisioned (#377)    |
| `OID4VP_REQUESTED_VCT`              | _(none)_       | Comma-separated `vct` values; **no wallet flow without it**       |
| `OID4VP_WALLET_INVOCATION_ENDPOINT` | `openid4vp://` | The wallet Authorization Endpoint the QR and deep link target     |
| `OID4VP_VERIFIER_SIGNING_KEY`       | _(none)_       | ES256 request key, imported once into the key store (#546)        |
| `OID4VP_VERIFIER_CERTIFICATE_CHAIN` | _(none)_       | `x5c` chain, leaf first, **anchor excluded** (#377)               |
| `OID4VP_VERIFIER_TRUST_ANCHORS`     | _(none)_       | Anchors QAuth's OWN chain must terminate at (#377)                |
| `OID4VP_RESPONSE_KEY_SECRET`        | _(none)_       | Opens response keys stored before 0.2 only; remove after (#546)   |
| `OID4VP_TRUSTED_ISSUERS`            | _(empty)_      | Per-realm issuer allowlist (#236) — the opposite trust direction  |
| `OID4VP_ISSUER_JWKS`                | _(empty)_      | Issuer public JWKs (#234) — **nothing verifies without it**       |
| `OID4VP_SUBJECT_RESOLUTION`         | _(profile)_    | Account-resolution strategy (#300); defaults to `asserted-lookup` |
| `OID4VP_SUBJECT_BINDING_CLAIMS`     | _(none)_       | The entitlement check (#300) — **required to BOOT when enabled**  |
| `OID4VP_ISSUER_ASSURANCE`           | _(empty)_      | Per-realm issuer → eIDAS LoA (#237); drives the `acr` claim       |
| `OID4VP_ATTESTING_ISSUERS`          | _(empty)_      | Issuance chains that attest key storage (#308/#379)               |
| `OID4VP_EMAIL_VERIFYING_ISSUERS`    | _(none)_       | Issuers whose email is verified without `email_verified: true`    |
| `ACR_VALUE_STYLE`                   | `eidas-uri`    | Vocabulary the `acr` value is written in (#237)                   |

### Subject resolution is required to BOOT when wallet federation is on (#379)

`WALLET_FEDERATION_ENABLED=true` with **no** `OID4VP_SUBJECT_*` variables used to
start. It is now refused at startup, beside the issuer-allowlist and
credential-status gates, with the resolver's own message naming the variable.

This is a deliberate breaking change and it takes nothing away. The profile
default is `asserted-lookup`, and `asserted-lookup` with no binding claims has
nothing to match a presentation against — [ADR-009](/reference/records/adr/009-wallet-account-resolution/)
§1 calls that a total authentication bypass, so the server already rejected every
presentation. What changes is only where the operator finds out: a failed start
instead of a 100% login-failure rate. Set `OID4VP_SUBJECT_BINDING_CLAIMS` (and,
for `issuer-scoped-claim`, `OID4VP_SUBJECT_CLAIM` and
`OID4VP_SUBJECT_CLAIM_ISSUERS`), or turn `WALLET_FEDERATION_ENABLED` off —
which remains a clean boot with no wallet configuration present at all.

The **request path is unchanged**. A half-configured deployment that still
reaches it logs at `error` and returns the same uniform refusal a forged
credential gets; the boot gate replaces the operator's discovery channel and
changes nothing an anonymous caller can observe.

### Status lists (#297)

`OID4VP_STATUS_LIST_TRUST_ANCHORS` and `OID4VP_STATUS_LIST_URI_ALLOWLIST`, set
together, turn on the revocation check: a credential that names a status list is
accepted only when the list says that it is valid. The list has to be signed under
one of the anchors, by a certificate that names the host serving it, or the signer
that `OID4VP_STATUS_LIST_SIGNERS` names for it.

- **Choose an anchor that issues status signing certificates and no TLS
  certificates.** A TLS certificate of the list's host carries the same name, so
  whoever runs that web server could otherwise sign the list. QAuth refuses a
  certificate for TLS server or client authentication alone, but cannot tell one
  that its CA issued without an extended key usage.
- **The list's host has to resolve to public addresses.** The fetch goes through
  the egress client, which refuses a private one unless the
  [egress allowlist](/operate/docker/#outbound-calls-and-the-egress-allowlist)
  opens it for the realm. Each realm keeps the lists it fetched for itself.

A list that cannot be fetched or checked refuses the credential. The variables are
in [the Docker guide](/operate/docker/#wallet-federation-oid4vp-t4).

### Key-storage assurance (#308/#379)

An `OID4VP_ISSUER_ASSURANCE` entry may demand a minimum holder key storage with
`requiresKeyStorage: "hardware"`, optionally with a
`requiresKeyStorageAttackPotential` floor. Omitting the floor selects the strict
reading (`iso_18045_high`), because an unqualified `"hardware"` is asking for
eIDAS `high`'s secure cryptographic device.

The floor is refused unless `requiresKeyStorage` is `"hardware"`. It decides only
whether graded evidence reads as `hardware` or as `software`, and a `"software"`
requirement accepts either reading — so under `"software"` every floor in the
§D.2 vocabulary admits exactly the same evidence, and an operator who stated one
demanded nothing by it. A configuration that reads like a requirement and imposes
none is refused rather than ignored, the same way a floor stated with no
`requiresKeyStorage` at all is.

The evidence comes from `OID4VP_ATTESTING_ISSUERS` — the operator's record of
which issuance chains validate a wallet's key attestation per HAIP §4.5.1, and at
what grade. Recording an issuer there produces evidence, never a level: the realm
still has to name the issuer in its own `OID4VP_ISSUER_ASSURANCE` and accept it in
its own `OID4VP_TRUSTED_ISSUERS`.

**The recorded grade must clear the selected profile's own floor.** A profile
declaring `keyStorageAssurance: required` usually declares a minimum too —
`haip-1.0` requires `iso_18045_high` — and a deployment whose
`OID4VP_ATTESTING_ISSUERS` records nothing stronger than `iso_18045_basic` would
start and then refuse every presentation for attack potential below the minimum.
That is refused at startup instead, naming both the profile's floor and the
strongest grade recorded. The comparison takes the strongest, not the weakest: a
registry pairing a strong ecosystem with a weak one is a working deployment with
one ecosystem that will not reach the floor.

The recorded grade is a **cap**, not a default result. A recorded issuer may
lower it for one credential with an issuer-signed `key_storage` claim, and may
never raise it. A `key_storage` claim that cannot be ranked (an unknown value,
a bare string, an empty list, `null`) establishes no grade at all, so under
`haip-1.0` that credential is refused for attack potential below the minimum.

The claim must be a plain claim of the credential. A credential that makes
`key_storage`, or a part of it, selectively disclosable is refused. A holder who
does not disclose it leaves only a digest, as any undisclosed claim does, and QAuth
then applies the recorded grade. So before you record an issuer, make sure that it
does not issue `key_storage` that way; for one that does, record the lowest grade
it gives.

Key attestations conveyed **into a presentation** need wallet-provider trust
anchors, which have no configuration surface yet. Until they do, a conveyed
attestation is skipped rather than refused and the credential falls through to
the transitive path above — a wallet doing the more conformant thing must not be
worse off than one conveying nothing. It grants no more than the operator's
recorded claim, and the evidence still reports its source as `issuer-attested`.
The grade the skipped attestation states, and a `key_storage` claim beside it,
are still read (unverified) and can only lower that record: an attestation
stating `iso_18045_basic` does not clear the `haip-1.0` floor. One that cannot
be read, or states a grade that cannot be ranked, establishes no grade.

Note that `oid4vp-1.0-base` declares `keyStorageAssurance: forbidden`, so on the
base profile this machinery establishes nothing and changes no behaviour. It is
reachable under `haip-1.0`, whose posture is `required` at `iso_18045_high`, and
which boots once the verifier identity, an attesting-issuer registry and the
status-list pair are all provisioned (#377, #379). See
[ADR-010](/reference/records/adr/010-acr-assurance-mapping/) §5.

Three variables answer three different questions and must not be conflated:
`OID4VP_VERIFIER_PROFILE` is _who are we, to a wallet?_, `OID4VP_TRUSTED_ISSUERS`
is _which issuers does a realm accept?_, and `OID4VP_ISSUER_JWKS` is _which key
does an issuer sign with?_. Configuring a key grants no trust, and allowlisting
an issuer with no configured key can never verify anything — both directions fail
closed.

The `response_uri` is built on the issuer of the realm the sign-in page was
served for, so it is always the same origin that realm publishes as its issuer
identifier. So are the `request_uri` and the same-device return URI, for the same
reason. No request header decides any of them.

The three `OID4VP_VERIFIER_*` variables are a FOURTH question, and the only one
pointing outward: _how does QAuth prove who IT is to a wallet?_ Each has a
`_PATH` sibling. They are not token-issuance keys — the key configured here is
published nowhere, never reaches the JWT plugin, and cannot sign an access or ID
token, which `verifier-key-isolation.integration.test.ts` asserts. Unset all
three and the deployment runs the unsigned `redirect_uri` path, which is the
default; set SOME of them and the boot refuses, because a half-provisioned
verifier identity would otherwise fall back silently to a weaker one.

`OID4VP_WALLET_INVOCATION_ENDPOINT` accepts any wallet scheme — `openid4vp://`,
`haip://`, a vendor's `eudi-wallet://` or its `https://` universal link — but
**refuses to boot on a script-capable one** (`javascript:`, `data:`,
`vbscript:`, including case- and HTML-entity-encoded spellings). The value is
rendered into an `href`, so such a scheme would be a stored XSS payload served
to everyone who opens the sign-in screen; the render path re-checks it too.

## Assurance level and the `acr` claim

A wallet sign-in can tell a downstream application **how strong** the
authentication was. QAuth carries that as the OIDC `acr` (Authentication Context
Class Reference) claim of the ID token it issues to the client. The full decision
— including the research showing that no registered `acr` value for an eIDAS
Level of Assurance exists — is [ADR-010](/reference/records/adr/010-acr-assurance-mapping/).

### What a downstream application sees

| Authentication                                        | `acr` in the ID token                    |
| ----------------------------------------------------- | ---------------------------------------- |
| Password login                                        | **absent**                               |
| Wallet login, issuer not in `OID4VP_ISSUER_ASSURANCE` | **absent**                               |
| Wallet login, issuer assured `substantial`            | `http://eidas.europa.eu/LoA/substantial` |
| Wallet login, issuer assured `high`                   | `http://eidas.europa.eu/LoA/high`        |

(Values shown for the default `eidas-uri` style; under `loa-name` they are the
bare strings `substantial` and `high`.)

**The absence of `acr` is the signal for "no higher assurance was established".**
It is never emitted with a "low" value, so an RP may treat presence alone as "this
session came from an assured credential" and compare the value when it needs a
specific level:

```js
// Require an eIDAS "high" wallet credential for a sensitive operation.
if (idTokenClaims.acr !== 'http://eidas.europa.eu/LoA/high') {
  // Re-authenticate, or refuse.
}
```

`acr` is bound to the authorization code at `/oauth/authorize` time and rendered
at `/oauth/token`, so it reflects the authentication that actually backs the code
— not the moment the token was requested. Refresh rotation and RFC 8693 token
exchange issue no ID token, so neither can launder an `acr` value.

### Where the level comes from

Not from the wallet. OID4VP 1.0 §5 fixes the response type to `vp_token`, so
there is no wallet-signed assertion for a level to travel in, and HAIP 1.0 §1
states that the profile alone does not reach LoA `high`. The level is a property
of the **issuer**: which issuer signed the credential, under which trust anchor,
and which credential type it is. An operator states that in
`OID4VP_ISSUER_ASSURANCE`, per realm, and QAuth evaluates it against the
credential #234 validated — **after** the #236 trust gate has already refused an
untrusted issuer.

Listing an issuer in `OID4VP_ISSUER_ASSURANCE` does **not** make it trusted. The
two variables answer different questions and an issuer must appear in both.

### Reachable as of #240

`resolveWalletPresentation` now returns an authenticated user, so a completed
wallet login does produce a level and the resulting ID token carries `acr`. The
E2E suite asserts both its presence and its absence, and that the password login
still carries no `acr` with wallet federation on or off.

This requires `WALLET_FEDERATION_ENABLED=true`; with the flag off the routes are
never registered and no wallet login exists to produce a level.

## Security properties

- **Login CSRF.** Every step's answer carries the CSRF value of that step of the
  interaction and comes from the realm's own origin, both checked before any
  presentation request is minted.
- **Browser binding.** A flow handle is unguessable, but unguessable is not bound:
  a handle can be mailed. A separate signed `__Host-qauth_wallet_flow` cookie is
  minted on the answer that creates the flow and required, beside the
  interaction's own `__Host-qauth_flow` cookie, wherever the flow moves on, so an
  attacker cannot start a flow, present their own credential and hand the victim a
  URL that signs the victim in as the attacker.
- **Single use, and short.** The presentation request expires in five minutes and
  its `state` redeems exactly once, in one guarded `UPDATE`. Every terminal
  outcome deletes the flow record and the wallet signal, so nothing can be polled
  or replayed afterwards.
- **Session fixation.** A fresh session id is minted on every successful
  authentication, exactly as the password login does.
- **Response Code / same-device session binding.** For a flow started with
  `device=this`, the Response Endpoint's `redirect_uri` carries a fresh 32-byte
  Response Code whose SHA-256 digest is written in the same statement that
  redeems the request (only the digest is stored); the return route spends it
  in one guarded `UPDATE` **before** looking at the browser, then requires the
  flow's binder cookie as well — two cryptographically random values, one
  managing state with the wallet and one proving the browser, which is OID4VP
  1.0 §14.3.3's second option. The waiting page never completes such a flow
  (§14.2: the frontend MUST pass the Response Code), so the page and the return
  leg cannot race. A code that lands anywhere is dead everywhere: a return in a
  different browser or user session spends it and discards the presentation
  (HAIP 1.0 §5.1), and a redirect never followed rejects it at the 180 s
  deadline. The code rides a query parameter so the return works without
  JavaScript; in return every response of the route is `Cache-Control: no-store`
  and `Referrer-Policy: no-referrer`, both terminal pages scrub it from the
  address bar with a nonced `history.replaceState`, and the request log
  redacts `response_code`. The cross-device sign-in flow has no equivalent —
  §14.2 says the technique is not applicable there — and leans on the browser
  binder and the asserted identifier instead. Linking is same-device only. See
  [ADR-013](/reference/records/adr/013-same-device-return-leg/).
- **One refusal.** Expired request, wallet-reported error, unvalidatable
  presentation, untrusted issuer, unknown account and disabled account all render
  the same sentence. "Unknown account" includes an identifier with no account at
  all, which is never enrolled. #236 requires that an untrusted issuer be indistinguishable
  from a malformed presentation; on a login screen, distinguishing "no such
  account" from "credential rejected" would hand any anonymous visitor an account
  oracle. The specific reason is logged server-side only.
- **CSP.** The pages run under the ceremony app's strict policy: their script is
  a file of the realm origin, with no inline script and no style relaxation. The
  QR code is an SVG image the auth server draws.

## Accessibility and language

The pages follow the ceremony app's other pages: labelled fields, refusals in
`role="alert"`, a polite status region for the wait, a text alternative on the QR
code, and every sentence from the message catalog, so they are translated with
the rest of the sign-in. They are checked for WCAG 2.2 AA in light and dark mode
with every change (`apps/ui-checks`).

## The authentication seam

`apps/auth-server/src/app/helpers/wallet-presentation.ts` is the single point
where a presentation becomes a session or a linked credential. Five gates run,
in this order, and none of them is optional:

1. **#234 — presentation validation.** Issuer signature, every Disclosure digest,
   the validity window, and the Key Binding JWT bound to this request's `nonce`
   and this Verifier's `client_id`.
2. **#236 — issuer trust.** A validated credential from an issuer the realm does
   not trust is a forgery with extra steps.
3. **#237 — assurance.** The realm's `OID4VP_ISSUER_ASSURANCE` policy is read
   AFTER the trust gate, never before: an untrusted issuer and an unassured
   trusted issuer both resolve to `low`, so reading a level first would say
   "authenticated at low assurance" where the answer is "not authenticated".
4. **#300 — subject resolution.** ADR-009 §1 requires verifying that the presented
   credential matches the binding stored for the **asserted** account; without
   that check anyone holding any valid credential could sign in as anyone.
5. **#235 — the account and its claims.** `helpers/wallet-account.ts` signs in
   the account the strategy matched — never a new one — and writes the
   credential's claims as attributes.

Steps 1 and 2 are composed in one function, `verifyWalletPresentations`
(`@qauth-labs/fastify-plugin-federation`), precisely so a caller cannot wire up
only the first — the first produces a plausible-looking `ValidatedCredential`
with claims in it, which is exactly the object someone in a hurry would use.
The trust question is asked inside validation, as soon as the issuer's
signature has verified and BEFORE the key-storage and credential-status gates
act on what the issuer wrote. An issuer whose key is pinned in
`OID4VP_ISSUER_JWKS` but whom the realm does not trust therefore never gets a
status-list URI fetched, nor a failed fetch counted against the status endpoint
breaker that every other issuer's users share.

### Where the bytes come from, and what they are checked against

The wallet posts to an endpoint nobody authenticated (`POST /oid4vp/response`,
OID4VP 1.0 §8.2 — a wallet has no client credentials). That endpoint decides
nothing: it redeems the single-use `state`, structurally parses the `vp_token`,
and **parks** the presented bytes under the `state` digest. Validation then runs
on the cookie-bound answer of the waiting page — or, for a same-device flow, on the
cookie-bound return leg that also carries the Response Code — where the session
and the asserted identifier exist, and where the expensive signature work is not
on an anonymous surface.

Everything a presentation is CHECKED AGAINST — the `nonce`, the `client_id`, the
DCQL query, the realm — lives on the browser-side flow record. A wallet can
choose what it presents and nothing about what makes a presentation acceptable.

## Account linking (#238)

An existing user (typically a password account) can attach a wallet credential to
the account they are **already signed in to**, producing a second
`user_credentials` row (`provider_type='wallet'`) under the same `users.id`. That
is ADR-004's account-linking model and ADR-009 §5's `session-binding` strategy.

It has to be a separate, session-bound flow because ADR-009 §1's second bootstrap
case forbids the alternative:

> An account already exists without a wallet binding (typically a password
> account on the same email) — the presentation MUST NOT silently create one.
> Allowing it would let any holder of any trusted credential claim an existing
> account by asserting its email.

So `asserted-lookup` **refuses** such an account at login, and linking is how its
owner — proven by their session, not by the presentation — opts in.

Linking is also the only way a wallet gets an account today. Wallet sign-in
never creates one (ADR-009 §1, amended 2026-10-19), so a person who has only a
wallet first creates an account, signs in, and links the wallet here. Wallet-first
sign-up arrives with the hosted sign-up pages (ADR-017).

Two entry points:

- an authorization request with
  [`qauth_action=link_wallet`](/integrate/oauth-flow/#linking-a-wallet-qauth_actionlink_wallet)
  (#1507), which signs the person in again, runs the hosted pages (confirmation →
  open the wallet → outcome) and returns the browser to the app. The account
  console's **Add a wallet** uses it;
- the hosted pages alone, started at `/interaction/v1-rc.0/wallet/link` from the
  browser's session, which end on a page that says you are done. The session's
  sign-in must be at most five minutes old and have proved the account's
  strongest factor: a passkey, else the authenticator app, else the password. A
  recovery code used at that sign-in stands in for it. Any other session signs in
  that way first, and comes back.

Both are steps of the [Interaction API](/reference/interaction-api/), so both
need the ceremony app. The JSON API under `/auth/link/wallet` is gone (#1497):
the [upgrade guide](/operate/upgrades/#wallet-linkings-json-api-is-gone) says
what to use instead.

The account console lists the linked wallets and removes one, on the account
API's [`/wallets`](/integrate/api-reference/#get-accountv1-rc1wallets). Removing
one signs the person out everywhere else and ends the account's refresh tokens;
the session they removed it in stays. The console shows
nothing about wallets while the account API says wallet sign-in is off. **With
[service roles](/operate/topology/), give the process that serves the account
API the same `WALLET_FEDERATION_ENABLED` and `OID4VP_*` settings as `web`**: it
answers from its own configuration.

### Same device only

A wallet is linked only from a browser on the **same device** as the wallet
([ADR-013](/reference/records/adr/013-same-device-return-leg/), amended
2026-11-07). Wallet sign-in still offers both devices; linking does not.

- The confirmation page has one button, **Use a wallet on this device**
  (`device=this`). The page that waits shows the **Open my wallet** deep link
  and no QR code.
- The wallet answers `POST /oid4vp/response` and is handed a `redirect_uri`
  carrying a single-use Response Code, which brings the **same browser**, signed
  in as the same account, back to `GET /interaction/v1-rc.0/wallet/return`.
- That page shows the credential the wallet sent (its issuer, its type and the
  claims it disclosed) and the account it would be added to, and asks. The link
  completes when the person answers **Link this credential**; **Don't link it**
  drops the credential, and the link can be tried again. The page is the auth
  server's own and works without JavaScript.
- A page that waits never completes a link: it learns how the link ended. It
  gives up three minutes after the wallet's response, and an answer after that
  links nothing.
- An answer to the `wallet_link` step that asks for the cross-device mode
  (`device=other`) is refused with `400` `invalid_answer`.
- A link flow started cross-device before the upgrade links nothing.

A person whose wallet is on their phone signs in on the phone and links it
there. After that, wallet sign-in works from any device, the QR included.

### What gets written

| Column            | Value                                                                |
| ----------------- | -------------------------------------------------------------------- |
| `user_id`         | the session's `users.id`                                             |
| `provider_type`   | `wallet`                                                             |
| `external_sub`    | the identifier the account already owns — read from its password row |
| `credential_data` | `{ wallet_binding, issuer, vct }`                                    |

`external_sub` is deliberately the same value `PasswordProvider` fills (ADR-009
§1), which is what makes a later wallet login resolve back to **this** account:
both credentials key on one identifier, so either sign-in mints a token with the
identical `sub`. Under `issuer-scoped-claim` it is instead the digest of
`(validated issuer, disclosed claim)`.

The row follows a change of the account's address. When the person changes the
address they sign in with, or an admin changes it, `external_sub` changes with
it in the same transaction: the wallet signs in under the new address and no
longer under the old one, and the next owner of the old address can link a
wallet of their own. Three rows stay as they are:

- A row that holds the digest of an issuer's claim. The wallet signs in under
  the new address all the same.
- The row of an account without a password. Such an account changes only its
  contact address, which is no identifier.
- A row whose new address another wallet row in the realm holds already. The
  change of the address still goes through, and the wallet goes on signing in
  under the old address.

`wallet_binding` is a digest over the validated issuer, the `vct` and the
configured `OID4VP_SUBJECT_BINDING_CLAIMS` values — never the claim values in the
clear. It is what a later `asserted-lookup` login re-derives and compares in
constant time.

A binding claim (or the `issuer-scoped-claim` subject claim) that is a JSON
**number** takes part only when it is an integer within ±(2^53 − 1). Larger
integers and fractions are rounded when the credential is parsed, so two
holders' different numbers could become one. Such a claim is treated as withheld.
An issuer with longer identifiers must sign them as strings. An account enrolled
on such a value before this rule no longer matches. Each refusal for this reason
logs a `warn` line that names the claim (never its value).

Re-linking a re-issued credential **updates** the row the account already owns; a
row belonging to a different account is never overwritten. Under
`asserted-lookup`, the default, an account has one such row, so linking a
credential from another wallet **replaces** the one before it: the account
console says so before and after. The owner is told by email each time a
credential is linked or removed, at the account's contact address.

### Duplicate detection is strategy-scoped, and usually unavailable

#238 originally asked for "reject linking a wallet already bound to a different
`users.id`". ADR-009's Negative consequences record that this lost its premise:
there is no stable, unique per-wallet identifier. So the check runs **only** under
`issuer-scoped-claim`, where `(validated issuer, disclosed claim)` supplies one.
Under `asserted-lookup` it is not performed, not approximated and not asserted —
a check that keyed on the asserted account identifier would tell an operator
their wallets are unique when they are not.

The shipped `uniqueIndex(realm_id, provider_type, external_sub)` still prevents
two rows sharing an `external_sub` under either strategy. That is a key
collision, not wallet duplicate detection.

### Security properties specific to linking

- **A session is the entire authority.** Every linking surface requires a live
  `__Host-qauth_session` cookie; there is no identifier field, because the account
  is the session's and a second answer could disagree with the cookie.
- **A recent sign-in.** A link starts only on a sign-in at most five minutes old
  (ADR-017 Decision 8, #1507). The hosted start sends an older session to sign in
  again, and a confirmation page left open past it says the request expired.
- **The session is re-read at completion**, and must be the SAME user who started
  the flow — a handle captured from a shared screen cannot be finished by a
  different signed-in user.
- **Modes do not cross.** A flow is `login` or `link`, and each completion path
  refuses the other's handle. Completing a link flow on the login path would sign
  a browser in as the linking user with no credential of that account checked.
- **Same device only.** A link needs the Response Code the wallet brought back
  to the signed-in browser. A link flow
  not recorded as same-device is refused by the state machine and again by the
  writer, before the presentation is read (see [Same device only](#same-device-only)).
- **The person confirms the credential itself.** The return leg is a navigation
  and links nothing. The page it shows posts a token of one flow, from the
  realm's own origin (`Sec-Fetch-Site`, or `Origin` where a browser does not send
  it), and the binder, the interaction and the session are checked again before
  the credential is linked. Anything else gets the return leg's one refusal
  page.
- **CSRF.** The confirmation that starts a link is an answer to the `wallet_link` step, so it needs
  that step's CSRF value, the browser's flow cookie and the realm's own origin,
  like every other answer
  ([Browser security](/operate/browser-security/#csrf-protection)). A missing or
  wrong value is refused with `403`, and no link starts.
- **One exception to the uniform refusal.** `conflict` is reported distinctly,
  because the caller is authenticated and acting on their own account, so it
  enumerates nothing they could not already establish. Every other failure renders
  the same sentence.

### Subject resolution (#300) and the account store

`@qauth-labs/server-federation`'s `subject/` module ships the
`SubjectResolutionStrategy` seam ADR-009 specifies: `asserted-lookup` (the
default), `issuer-scoped-claim` (opt-in per named issuer, with the mandatory
fallback), and `session-binding` (the linking path, #238). `key-thumbprint` and
`rp-pseudonym` are reserved ids that refuse with the gate that blocks them.

A deployment selects one with `OID4VP_SUBJECT_RESOLUTION` and configures the
entitlement check with `OID4VP_SUBJECT_BINDING_CLAIMS`; unset means "the active
`VerifierProfile`'s default", which is `asserted-lookup` for both shipped
profiles. `resolveSubjectResolution` folds the fail-closed assertions in, so a
half-configured selection throws rather than quietly building a weaker strategy —
and the seam turns that throw into the same uniform refusal, logging the reason.

#238 supplied the inputs the strategy was waiting for: `resolve()` consumes a
`ValidatedCredential` (now produced by the verification seam above) and a
`SubjectAccountLookup` — the account-store port that answers "which accounts in
this realm does this asserted identifier resolve to, and what wallet binding does
each carry". The adapter over `user_credentials` is
`apps/auth-server/src/app/helpers/wallet-account-lookup.ts`.

Two properties of that adapter are load-bearing. It returns rows across **every**
provider type, so a password account with no wallet binding stays visible and is
refused as an account that exists, rather than looking like "no account". And it
lets a database failure propagate, because the strategy contains it and turns it
into the same uniform refusal — swallowing it here would turn a broken database
into "no such account".

When the identifier resolves to several accounts and at least one carries a
wallet binding, `asserted-lookup` sets aside the accounts that carry none before
it looks for the sole account. A hosted sign-up, or an operator, can add an
unbound password account on a wallet-only user's email. Counting that account
would lock the wallet owner out. Two bound accounts, or several unbound ones,
are still `ambiguous`, and the remaining account still has to pass the binding
comparison.

Under `issuer-scoped-claim` the asserted identifier still names the account
(ADR-009 §2, amended 2026-11-07). The `(validated issuer, claim)` subject finds
the account the holder's wallet is linked to, and the identifier the user typed
must name that same account, normalized and looked up exactly as
`asserted-lookup` does. An identifier that names another account, or none, is
refused with the same answer as any other non-match, after the same lookups.
No credential claim is used to find an account. A sign-in with no usable
identifier is refused before any lookup.

Note the boot posture, deliberately unchanged: selecting a strategy is **not** a
startup gate. A deployment that names a strategy and omits its settings fails at
`resolveSubjectResolution` on the request path — logged as an operator error and
rendered as a refusal, never as a distinct status an anonymous caller could
drive.

The login path **never** enrols (ADR-009 §1, amended 2026-10-19). `no-match` —
no account for the asserted identifier — is refused exactly like `ambiguous` and
`rejected`, after the same single lookup, and writes nothing
(`helpers/wallet-account.ts`). Until that amendment it enrolled: the presentation
established a new account, bound to whoever presented, on the identifier they
typed. That answered "free" differently from "taken", which revealed wallet-only
accounts to any holder of a trusted credential, and it let that holder claim
someone else's identifier (ANT-2026-NCX3VXDP). `rejected` still carries ADR-009's
second bootstrap case, an account that exists for the identifier with no
matching wallet binding; signing in there would be the account takeover the ADR
names.

The same seam also resolves the assurance level (#237) — it returns an optional
`assuranceLevel` alongside the user, and everything downstream of it (the browser
session, the authorization code, the ID token's `acr` claim) is already wired for
it.

## VC claims normalization (#235)

A validated credential's claims become `user_attributes` rows with
`source='wallet'`, `verified=true`, and `expires_at` taken from the credential's
own `exp` (NULL when it carries none, so an attribute never outlives the
credential asserting it). `'wallet'` is the top of ADR-002's trust order, so a
verified wallet email outranks any `self_reported` one in
`helpers/email-claims.ts`.

The **email row is the exception**. It is written `verified=true` only when the
presentation discloses `email_verified: true`, or when the credential's issuer
is listed in `OID4VP_EMAIL_VERIFYING_ISSUERS`. A disclosed
`email_verified: false` always leaves it unverified. An absent flag does not
count as verified: in SD-JWT VC the holder chooses the Disclosures, so a missing
flag may be an `email_verified: false` the holder left out. An unverified email
row is never emitted as an `email` claim.

> **Behaviour change (ANT-2026-BGP7XCR2).** Earlier releases treated an absent
> `email_verified` as verified. An issuer that signs no flag at all (typical for
> a PID) now yields no `email` claim downstream unless the operator lists it in
> `OID4VP_EMAIL_VERIFYING_ISSUERS`. List only issuers that never issue an
> unverified address. Rows already stored as verified are rewritten at the
> user's next wallet sign-in.

Three properties are worth knowing before extending it:

- **The mapping is per credential format.** SD-JWT VC and ISO mdoc use different
  names for the same attribute — the EUDI PID's SD-JWT VC encoding carries
  `birthdate`, its mdoc encoding `birth_date` (ADR-009 Finding 1) — so
  `libs/server/federation/src/claims/` carries a claim-adapter registry with one
  adapter per format. `mso_mdoc` is deliberately absent and is REFUSED rather
  than served by the SD-JWT path.
- **The claim table is an allowlist.** `SD_JWT_VC_ATTRIBUTE_CLAIMS` names every
  claim that may become an attribute; anything else produces no row. Issuer trust
  bounds who may write, the table bounds what they may write. Claims left out on
  purpose — `nationalities` (an array), `address` (structured), `portrait` (a
  biometric), the attestation metadata — are recorded with their reason in
  `SD_JWT_VC_UNMAPPED_CLAIMS`.
- **`external_sub` is never derived from the credential.** It is whatever the
  subject-resolution strategy resolved. The wallet `credential_data` row records
  the format, the validated issuer, the credential type and the wallet binding —
  a digest, so the account is matchable without a second copy of the person's
  attributes sitting in the column.

### What a wallet attribute rests on, and when it is withdrawn

Each `source='wallet'` row records its **provenance** in
`user_attributes.provenance` (migration 0022): the validated issuer and the
issuer-signed `status` reference of the credential that wrote it. Two rules use
it.

- **At every emission** (token grants, userinfo, password sign-in), a wallet row
  is asserted only while the account's realm still trusts its issuer. Removing
  an issuer from `OID4VP_TRUSTED_ISSUERS`, or turning `WALLET_FEDERATION_ENABLED`
  off, stops its attributes from being emitted at once. The next source in the
  trust order answers instead, or the claim is omitted. This check is local; it
  makes no outbound request. Wallet rows written before migration 0022 carry no
  provenance and are withheld until the account's next wallet sign-in rewrites
  them.
- **At the account's next wallet sign-in**, every verified wallet row that the
  presentation did not rewrite is checked again against the same gates a
  presentation meets: issuer trust and credential status. A row whose credential
  no longer reads `VALID` on its status list is set `verified=false`, and so is
  a row whose issuer is no longer trusted. That covers a revoked credential
  whose replacement the holder presents without the old claim. A status list
  that cannot be read counts as a failure (fail-closed).

**Not covered:** credential status is not re-checked on the token or userinfo
paths, because that would put a status-list fetch on every token grant. After an
issuer revokes a credential, the attributes it wrote keep being emitted (through
a password sign-in or a refresh token) until the account's next wallet sign-in,
the credential's own `exp`, or the operator removing the issuer from trust,
whichever comes first. Tokens already issued are not affected.

## End-to-end tests and the mock wallet (#240)

The whole stack is exercised against a real Postgres, a real Redis and a mock
wallet in `apps/auth-server/src/app/wallet-federation.integration.test.ts`, run
by `pnpm nx test-integration auth-server` (Docker required) and by CI's
`integration` job. It covers the refusal of a presentation on an identifier with
no account (identical to one on a taken identifier, and creating nothing), a
linked wallet's first and returning sign-ins, the ADR-009 §1 takeover attempt,
untrusted-issuer rejection (including an issuer removed from trust), account
linking, `acr` presence and absence, the password-login regression, the
fail-closed posture with no `VerifierProfile`, and the `vp_token`-keyed-by-DCQL-id
contract. Every scenario that signs a wallet in links it to a password account
first, through `linkWalletToNewAccount` in `src/testing/e2e-harness.ts`.

The wallet is `apps/auth-server/src/testing/mock-wallet.ts`. It is built on
`@qauth-labs/core-crypto` and `jose` and imports nothing from the verifier, so
the E2E is an interoperability test rather than a round trip through QAuth's own
encoder. It parses the authorization request off the wire, evaluates the DCQL
query, and dispatches presentation building through a per-format table with
`dc+sd-jwt` present and `mso_mdoc` deliberately absent — so an mdoc wallet is a
new table entry, not a rewrite.

The mock wallet also verifies a SIGNED request the way a real one would (#377):
it parses the `request_uri` reference, fetches the JAR, checks the `x5c` chain
against a trust anchor it holds **out of band** — never one the request carried —
and checks `client_id` against the digest of the leaf before verifying the
signature. That path is exercised by `helpers/wallet-login-request.test.ts`.

A `haip-1.0` suite runs alongside it (`wallet-federation-haip.integration.test.ts`,
#377 Phase C): the same wallet fetches and verifies the signed JAR, reads the
per-request encryption key out of its `client_metadata`, encrypts the whole
Authorization Response to it with `jose` directly, and posts one `response`
parameter — which the intake finds by the JWE `kid`, consumes, decrypts and
carries through to a session. It also proves what the encrypted mode adds: a
replayed `response` is refused because its row was consumed, a response
encrypted to a key QAuth never published is refused after consuming the row,
and the same presentation posted in the clear is refused. The boot-gate half
still asserts that a half-provisioned `haip-1.0` takes the deployment DOWN,
naming the key-storage assurance count rather than any count #377 cleared.

Both suites also drive the same-device return leg (#405) on their profile: a
sign-in started with `device=this` whose mock wallet parses the `redirect_uri`
out of the acknowledgement and follows it with the initiating browser's cookie
jar, landing on the signed-in page and proving the session through the original
jar once its interaction has gone on; a wrong or replayed code
refused; a landing from a fresh cookie jar refused, with the interaction that
started it at `rejected` and no session minted; a redirect never followed, with
the interaction waiting until the deadline and rejected after it; a cross-device
sign-in (`device=other`) acknowledged with `{}` and completed by the answer of
the waiting page; and the link flow, which is same-device only: the base suite also
pins that a cross-device link is refused at both starts, and that a
cross-device link flow left from before the upgrade is refused on its poll. The
suites drive the Interaction API in the ceremony app's place; `apps/ui-checks`
drives the ceremony app's pages in a browser. The
mock wallet's acknowledgement parser is I/O-free and imports nothing from the
verifier.

Interoperability with a REAL wallet is unverified, and which wallets implement
HAIP 1.0 is an open research question. The procedure for a manual pass — and the
place to record findings — is
[docs/wallet-interop-manual-validation.md](https://github.com/qauth-labs/qauth/blob/main/docs/wallet-interop-manual-validation.md).
