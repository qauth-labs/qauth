# Manual validation against a real wallet

A checklist for validating QAuth's OID4VP verifier against a **real** wallet, and
a record of what is and is not known about which wallets can do it today. Issue
#240; complements the automated suites in
`apps/auth-server/src/app/wallet-federation.integration.test.ts` and
`apps/auth-server/src/app/wallet-federation-status.integration.test.ts` (the
revocation path, #297/#378).

> **This procedure has not been executed.** Nothing below is a report of a
> successful interop run. It is the procedure to follow when someone does one,
> plus the open questions that have to be answered first. Treat any claim of
> real-wallet interoperability that is not backed by a completed run of this
> checklist as unverified.

## Open research question — which wallets implement HAIP 1.0?

**Unresearched, as of 2026-07-20 and still open.** ADR-004 and issue #240 both
record this as an open question rather than an assumption:

- No wallet has been confirmed to implement **HAIP 1.0** (Final, 2025-12-24).
- [`waltid-identity`](https://github.com/walt-id/waltid-identity) is a candidate
  reference implementation to **evaluate**. Its HAIP 1.0 conformance is
  unverified; do not assume it.
- The EUDI Wallet reference implementation is the other obvious candidate and is
  equally unverified here.

Two things follow, and both are load-bearing:

1. A **base-profile** (`oid4vp-1.0-base`) manual pass is possible today: unsigned
   request, `redirect_uri` Client Identifier Prefix, unencrypted `direct_post`.
   That is the pass described below.
2. A **HAIP-profile** pass is possible against the mock wallet since #377
   (Phases A–C): QAuth signs a request JAR under `x509_hash`, delivers it by
   `request_uri`, publishes a per-request encryption key in `client_metadata`
   and decrypts the `direct_post.jwt` response. It has not been attempted
   against a real wallet. See
   `apps/auth-server/src/app/wallet-federation-haip.integration.test.ts` for
   what the automated pass covers, and the HAIP checklist below for what a
   manual one adds.

When someone evaluates a wallet, record the finding here: wallet, version, date,
which profile it negotiated, and what failed. A "we tried X and it did not work"
entry is worth as much as a success.

| Wallet       | Version | Date | Profile attempted | Outcome |
| ------------ | ------- | ---- | ----------------- | ------- |
| _(none yet)_ |         |      |                   |         |

## Before you start

Wallets are phone applications and QAuth's `response_uri` must be reachable from
the phone. `localhost` is not. Either deploy to a host the phone can reach, or
tunnel — and make sure `JWT_ISSUER` matches the externally reachable origin,
because the `response_uri` is derived from it.

You also need a credential the wallet actually holds. QAuth is a **Verifier**,
not an Issuer: it asks for a credential, it does not create one. Obtain an
SD-JWT VC from whatever issuance service the wallet supports, then configure
QAuth with that issuer's identifier and public key.

## Deployment configuration

```bash
WALLET_FEDERATION_ENABLED=true
OID4VP_VERIFIER_PROFILE=oid4vp-1.0-base
OID4VP_REQUESTED_VCT=<the vct of the credential the wallet holds>
OID4VP_WALLET_INVOCATION_ENDPOINT=openid4vp://      # or the wallet's own scheme
OID4VP_ISSUER_JWKS={"<issuer>":[{...public JWK...}]}
OID4VP_TRUSTED_ISSUERS={"master":["<issuer>"]}
OID4VP_SUBJECT_RESOLUTION=asserted-lookup
OID4VP_SUBJECT_BINDING_CLAIMS=<claims the credential always discloses>
# Optional, for the acr checks:
OID4VP_ISSUER_ASSURANCE={"master":{"<issuer>":{"level":"substantial"}}}
# Optional under this profile, for the revocation checks (#297). Both or
# neither — setting exactly one fails the boot:
OID4VP_STATUS_LIST_TRUST_ANCHORS_PATH=/etc/qauth/status-list-anchors.pem
OID4VP_STATUS_LIST_URI_ALLOWLIST=https://<issuer host>/statuslists
# Only when the list is served from a host the status signer's certificate
# does not name (a CDN): which status issuer signs the lists under that prefix.
# OID4VP_STATUS_LIST_SIGNERS={"https://<cdn host>/<path>":"https://<status issuer>"}
```

A Status List Token is accepted only when its signing certificate's `dNSName`
SAN covers the host the list is served from, or that list's URI prefix is
delegated to the signer in `OID4VP_STATUS_LIST_SIGNERS`. Record which hosts the
real status issuer's certificate names and where its lists are served from.

Four variables answer four different questions and configuring one does not
imply another: `OID4VP_VERIFIER_PROFILE` is _who are we, to a wallet?_,
`OID4VP_ISSUER_JWKS` is _which key does an issuer sign with?_,
`OID4VP_TRUSTED_ISSUERS` is _which issuers does this realm accept?_, and the
`OID4VP_STATUS_LIST_*` pair is _which CA may vouch for a status issuer, and
where may status lists be fetched from?_.

Leaving the status pair unset means no revocation checking, which is what every
release before #378 did. `haip-1.0` declares `requireCredentialStatus: true` and
refuses to START without both.

## Checklist — base profile

Each item is pass/fail. Record the wallet's behaviour even when it matches.

### Before you start: an account the wallet is linked to

Wallet sign-in never creates an account (ADR-009 §1, amended 2026-10-19). A
presentation on an identifier with no account is refused, so every sign-in
below needs an account the wallet was linked to first:

- [ ] Register a password account, sign in with it **on the device the wallet
      is on**, open `/interaction/v1-rc.0/wallet/link` and complete a link with the wallet (see
      [Account linking](#account-linking)).
      Use that account's email as the asserted identifier in every sign-in
      below.

### Request construction

- [ ] Start a sign-in at a client: the first page offers **Sign in with your
      wallet**, whose page asks for an account identifier. There
      is no usernameless wallet login (ADR-009 §1) — if the field is missing, the
      deployment is not on the shipped UI.
- [ ] The identifier form offers two submit buttons — **Use a wallet on this
      device** and **Scan with a wallet on another device** (#405). Submitting
      with the second renders a QR code and no deep link; submitting with the
      first renders an "Open my wallet" deep link and no QR code. Both encode
      the same invocation URI, and both pages carry a "Start again" link.
- [ ] Decode the QR (cross-device) or the deep link's `href` (same-device). The URI carries `client_id`, `response_type=vp_token`,
      `response_mode=direct_post`, `response_uri`, `nonce`, `state`,
      `dcql_query`, `client_metadata` — and **no** `redirect_uri`
      (OID4VP 1.0 §8.2 forbids it alongside `response_uri`).
- [ ] `client_id` carries the `redirect_uri:` Client Identifier Prefix.
- [ ] `dcql_query` names exactly one Credential Query, with the `vct` from
      `OID4VP_REQUESTED_VCT`.

### Wallet behaviour

- [ ] The wallet opens from the QR / deep link without an error. For a wallet
      invoked by an `https://` universal link (`OID4VP_WALLET_INVOCATION_ENDPOINT`),
      confirm the same-device button opens the wallet app rather than its web
      fallback — the button is a plain anchor, never a server-side redirect.
- [ ] The wallet shows a consent screen naming QAuth (from `client_metadata`)
      and the claims being requested.
- [ ] The wallet lets the user decline. Declining POSTs an `error` to
      `response_uri` (§8.2) and the browser shows the standard refusal.

### Response and sign-in

- [ ] Approving posts to `response_uri`, form-encoded, and the endpoint answers
      HTTP 200 with a JSON object: `{}` for a flow started with **Scan with a
      wallet on another device**, and
      `{ "redirect_uri": "https://<issuer>/interaction/v1-rc.0/wallet/return?response_code=…" }`
      (43 base64url characters) for one started with **Use a wallet on this
      device** (OID4VP 1.0 §8.2; #405). Declining answers the same shape.
- [ ] The `vp_token` is a JSON object **keyed by DCQL Credential Query id**, each
      value an **array** of presentations (§8.1). A wallet emitting a bare string,
      or a draft-era `presentation_submission` envelope, is refused — record it,
      it is an interop finding rather than a QAuth bug.
- [ ] **Cross-device:** the waiting browser page advances on its own within one
      poll interval (three seconds) and lands on `return_to`.
- [ ] **Same-device:** the wallet follows the `redirect_uri` in the **same
      browser** the flow started in. A "You're signed in" page opens (usually in
      a new tab) telling the user to go back to the tab where they started; that
      tab advances to `return_to` on its own within one poll interval. Record
      which browser the wallet opened — the default browser, a Custom Tab, or an
      in-app web view — because that decides the next item.
- [ ] **Same-device, wrong browser:** start again, and this time make the
      wallet return into a browser that does not hold the flow (a private
      window, a different browser, or the wallet's in-app web view where it has
      its own cookie jar). The landing renders "Finish signing in where you
      started" with no "Try again", the original tab reports the standard
      refusal within one poll interval, no session cookie is set anywhere, and
      opening the same `redirect_uri` afterwards in the original browser renders
      the same page (the code was spent by the first landing).
- [ ] **Same-device, redirect not followed:** approve in the wallet but do not
      let it return (or close the tab it opens before it loads). The original
      tab stays "waiting" and then reports the standard refusal within three
      minutes; no session is minted.
- [ ] The session cookie is set and the user is signed in (happy paths only).

- [ ] **Link:** the page the wallet brings the browser back to shows the
      credential's issuer, type and disclosed claims and the account, and nothing
      is linked until **Link this credential** is pressed. Record any claim the
      page cuts or shows badly.

### What was written

- [ ] The link wrote exactly ONE new `user_credentials` row:
      `provider_type='wallet'`, `external_sub` equal to the account's
      **normalized identifier** — not a wallet key, a JWK thumbprint or a DID.
      The sign-in wrote no `users` or `user_credentials` row at all.
- [ ] `credential_data` contains no `cnf`, no `kty`, no `did:` and no claim
      values in the clear. It carries a binding **digest**.
- [ ] `user_attributes` has `source='wallet'`, `verified=true` rows for the
      claims the credential disclosed, and `expires_at` matching the credential's
      `exp` (NULL when it has none). The `email` row is the exception: it is
      `verified=true` only when the wallet disclosed `email_verified: true`, or
      when the issuer is listed in `OID4VP_EMAIL_VERIFYING_ISSUERS`. Record
      whether the real issuer signs `email_verified` at all.

### Credential status, as the real issuer publishes it (#297/#378)

Record what the issuer actually does, not only whether QAuth accepts it. This is
an interoperability finding in its own right: a verifier that checks revocation
against issuers who publish none has bought nothing.

- [ ] Does the presented credential carry a `status` claim at all? If it does,
      is it a `status_list` (HAIP §6.1 requires that when `status` is present),
      and what is `status_list.uri`?
- [ ] Is that URI reachable over HTTPS and does it serve
      `application/statuslist+jwt`? A wallet ecosystem that publishes lists
      behind an interactive login or an unauthenticated-but-HTML endpoint cannot
      be revocation-checked at all.
- [ ] Whose certificate signs the Status List Token, and does it chain to a CA
      you can obtain and put in `OID4VP_STATUS_LIST_TRUST_ANCHORS`? Note the
      status issuer need not be the credential issuer. Does that CA issue TLS
      certificates too, and what does the signer's extended key usage name? One
      for TLS alone is refused.
- [ ] With both `OID4VP_STATUS_LIST_*` variables set, a live credential still
      signs in and the server log shows exactly one `credential status check`
      audit line per sign-in, with `cacheHit` `false` then `true`.
- [ ] Setting exactly ONE of the two variables makes the server refuse to
      **start**, and the message names the one that is missing.

### Returning user

- [ ] Signing in a second time with the same wallet and the same asserted
      identifier succeeds and creates **no** second account.
- [ ] Signing in with a **different person's** credential from the same issuer,
      asserting the first user's identifier, is **refused** — and writes nothing.
      This is ADR-009 §1's total-authentication-bypass case; if it succeeds, stop
      and file a security issue.

### Refusals (all must render the same single sentence)

- [ ] Asserting an identifier that has **no account**, with the linked wallet,
      is refused exactly like asserting another person's account, and writes
      nothing: no `users` row, no `user_credentials` row, no session cookie.
      If it signs in, stop and file a security issue — it means sign-in can be
      used to find out which accounts exist and to claim identifiers.
- [ ] An issuer not in `OID4VP_TRUSTED_ISSUERS` is refused.
- [ ] An expired credential is refused.
- [ ] With the `OID4VP_STATUS_LIST_*` pair configured: a credential whose Token
      Status List bit is `INVALID` or `SUSPENDED` is refused (#297), and so is
      one whose status endpoint is unreachable or serves a token that will not
      verify. Fail-closed is the contract — none of these may pass. The precise
      reason appears only in the server log, on the `credential status check`
      audit line, and never on the wire.
- [ ] A status refusal writes **nothing**: no `user_credentials` row, no
      `user_attributes` rows, no session cookie. Check the database, not just the
      rendered page — this is the criterion #378 exists to establish.
- [ ] Every status check, **including the ones that pass**, produces one audit
      line. A revocation-rejection count with no denominator cannot tell "we
      started rejecting everything" from "traffic grew".
- [ ] Re-posting the same `state` a second time is refused (single use).
- [ ] Replaying a `vp_token` captured from an earlier flow against a **new**
      request is refused (the Key Binding JWT's `nonce` no longer matches).
- [ ] Opening the flow's URL in a **different browser** does not complete it (the
      wallet-flow binder cookie).
- [ ] None of the above is distinguishable from the others on the wire. Compare
      status codes and bodies, not just the rendered copy.

### Tokens

- [ ] `/oauth/authorize` → `/oauth/token` on the wallet session yields an ID
      token whose `sub` is the `users.id` of the account the wallet was linked
      to.
- [ ] With `OID4VP_ISSUER_ASSURANCE` configured for the issuer, the ID token
      carries the expected `acr` (see
      [ADR-010](./adr/010-acr-assurance-mapping.md) for the vocabulary).
- [ ] Without it, the ID token carries **no** `acr` at all.
- [ ] A password login on the same deployment carries **no** `acr`, whatever
      `OID4VP_ISSUER_ASSURANCE` says.

### Account linking

- [ ] Sign in with a password, visit `/interaction/v1-rc.0/wallet/link`, and
      complete a link with the wallet. A second `user_credentials` row appears under the same
      `users.id`.
- [ ] The confirmation screen offers one button, **Use a wallet on this
      device**, and no QR code: linking is same-device only (ADR-013, amended
      2026-11-07). The link completes on the wallet's return into the same
      browser ("Wallet credential linked"), and the original tab reports
      `linked` once.
- [ ] A link answered by a wallet on another device does not complete: the
      wallet's browser lands on the refusal page, the original tab reports
      `rejected`, and no `user_credentials` row is written.
- [ ] A later wallet sign-in resolves to that same account, and its ID token's
      `sub` equals the password session's.

## Checklist — HAIP profile

`haip-1.0` boots only when every mandate is provisioned: the verifier identity
(the chain and anchors, and the ES256 key the chain names in the key store,
imported once from `OID4VP_VERIFIER_SIGNING_KEY`), an attesting-issuer registry
(`OID4VP_ATTESTING_ISSUERS`) and the status-list pair (`OID4VP_STATUS_LIST_*`).
Response encryption needs nothing configured — the key is minted per request —
so the fail-closed half is still worth confirming first:

- [ ] Setting `OID4VP_VERIFIER_PROFILE=haip-1.0` with any of the above missing
      makes the server refuse to start, and the message names the missing
      capability rather than falling back to the base profile.

With everything provisioned, the additional items are:

- [ ] The request is delivered as a **signed** JAR referenced by `request_uri`.
- [ ] `client_id` carries the `x509_hash` prefix, and the wallet validates the
      `x5c` chain against a trust anchor **not** present in the header.
- [ ] The response arrives as `direct_post.jwt`, encrypted with ECDH-ES over
      P-256 and A128GCM or A256GCM, to the encryption key QAuth published in
      `client_metadata.jwks`, with that key's `kid` echoed in the JWE protected
      header (OID4VP 1.0 §8.3). A response whose header names no published
      `kid` is refused, as is the same response posted twice.
- [ ] The same presentation posted in the clear (`state` + `vp_token`) against
      a request built under `haip-1.0` is refused: required encryption is not
      preferred encryption.
- [ ] A JWE posted with a stray cleartext `state` beside it (OID4VP 1.0 is
      silent on whether a wallet may send both) is routed by the JWE and the
      login completes; the cleartext copy is ignored.
- [ ] A wallet that cannot encrypt and declines in the clear (`state` +
      `error`, OID4VP 1.0 §8.3.1) is acknowledged, the browser is told the
      wallet declined, and the request is consumed. A cleartext `error` that
      carries a `vp_token` beside it is still refused.
- [ ] After any of the above, the request-state row carries no
      `response_encryption_private_jwk`: the key is erased by the redemption
      itself.
- [ ] A credential carrying **no** `status` claim is refused, because
      `haip-1.0` declares `requireCredentialStatus: true`. Under the base profile
      the same credential is accepted.
- [ ] A key attestation (#308) is present and validated, and a credential
      without one is refused under `keyStorageAssurance: 'required'`.
- [ ] The same-device leg (HAIP 1.0 §5.1; #405) behaves as under the base
      profile: a flow started with **Use a wallet on this device** is answered
      with `redirect_uri` on the encrypted `direct_post.jwt` path (and on a
      wallet-reported error, encrypted or in the clear), the wallet follows it in
      the same browser and the sign-in completes there; a landing in a different
      browser is refused and the original tab reports the refusal; a redirect
      never followed is rejected within three minutes; and a flow started with
      **Scan with a wallet on another device** is acknowledged with `{}` and
      completes by polling. Note in the wallet table whether the wallet follows
      `redirect_uri` at all and which browser it opens — HAIP makes following
      it a MUST, and QAuth rejects a same-device presentation whose redirect
      does not come back.

## Reporting

File findings as issues against `qauth-labs/qauth`, linked to epic #231, and add
a row to the wallet table above. Include the wallet's build number: OID4VP
behaviour has changed between drafts and a version-less report cannot be acted
on.
