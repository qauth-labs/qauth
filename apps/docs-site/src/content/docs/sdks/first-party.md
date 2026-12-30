---
title: First-party sign-in
description: The /first-party subpath of @qauth-labs/node — sign users in inside a native app's own screens, from the app's backend. Experimental.
sidebar:
  order: 5
lastVerified: '2026-12-24'
experimental: true
---

> **Package:** the `/first-party` subpath of `@qauth-labs/node`, item `node-first-party` of the
> [experimental-feature registry](/reference/experimental-features/#node-first-party).
> **Stability:** experimental. It may change in a minor release without a deprecation window, and
> stays so until the specification it implements is an RFC. The rest of `@qauth-labs/node` never
> imports it.

A native app (iOS, Android, desktop) that wants its own sign-in screens, rather than a browser
window, signs in through the authorization challenge endpoint of OAuth 2.0 for First-Party
Applications, an IETF draft ("FiPA"). The app never talks to QAuth: it sends each answer to its
own backend, and the backend runs the sign-in with `@qauth-labs/node/first-party`. The client's
key, the abuse controls and the tokens stay on the server.

It is for your own apps only. A web app signs in with the redirect flow through its BFF, as the
[node guide](/sdks/node/) shows, and so does a third-party app, an MCP client or an agent.

## Before you start

- The operator turns the endpoint on with `FIRST_PARTY_LOGIN_ENABLED` and gives the client the
  `native_backend` profile, with the flows it may use. [First-party login](/integrate/first-party-login/)
  describes both, and every rule of the endpoint.
- The client signs in with `private_key_jwt`; its private key is on your backend.
- The app has a session of its own with your backend: an unguessable id, given to one app instance
  and checked on every request. The SDK calls it the `sessionKey`. Tokens never leave the backend.

## Create the client

```ts
import {
  createFirstPartyClient,
  createRedisFirstPartyStore,
} from '@qauth-labs/node/first-party';

const qauth = await createFirstPartyClient({
  issuer: 'https://auth.example.com',
  clientId: 'my-native-app',
  signingKey: JSON.parse(process.env.QAUTH_CLIENT_JWK!),
  steps: ['password', 'password_reset', 'email_code', 'new_password', 'totp'],
  redirectUri: 'https://app.example.com/auth/callback',
  store: createRedisFirstPartyStore(redis),
});
```

It reads the server's metadata, checks that its `issuer` is yours, and throws when there is no
`authorization_challenge_endpoint`: the endpoint is off there.

| Option                                                                                                           | Default              | Meaning                                                                                                                                                                                                |
| ---------------------------------------------------------------------------------------------------------------- | -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `issuer`, `clientId`, `signingKey`                                                                               | required             | The realm's issuer, the client, and its private key as a JWK or a `CryptoKey` (`signingAlgorithm` and `signingKeyId` when the key does not name them)                                                  |
| `steps`                                                                                                          | required             | The steps your app has a screen for. A sign-in that needs another one goes on in the system browser. List `captcha` if the realm uses one: without it, a challenged sign-in waits and gets `throttled` |
| `redirectUri`                                                                                                    | required             | Where the system browser returns: your app's own claimed `https` URL, private-use scheme or loopback address, as the client registered it. A call may name another                                     |
| `store`                                                                                                          | memory               | Sign-ins and tokens. The memory store fits one instance; share `createRedisFirstPartyStore` between several. It keeps 100 000 records with tokens and as many sign-ins in progress (`maxEntries`)      |
| `scopes`                                                                                                         | `['openid']`         | The scopes of a call that names none                                                                                                                                                                   |
| `dpop`                                                                                                           | as the server offers | `true`, `false` or `{ algorithm }`. By default on when the metadata lists the DPoP algorithms                                                                                                          |
| `sessionTtlSeconds`                                                                                              | 30 days              | How long tokens are kept from their last use here                                                                                                                                                      |
| `idTokenSigningAlgorithms`, `clockToleranceSeconds`, `discoveryCacheSeconds`, `httpTimeoutMs`, `fetch`, `logger` |                      | As for [`createClient`](/sdks/node/)                                                                                                                                                                   |

## Sign in

```ts
const result = await qauth.signInWithPassword({
  sessionKey: appSession.id,
  identifier: body.email,
  password: body.password,
  endUser: {
    peerAddress: req.socket.remoteAddress,
    forwardedFor: req.headers['x-forwarded-for'],
    trustedProxies: ['10.0.0.0/8'],
  },
});

switch (result.kind) {
  case 'tokens': // signed in: keep result.tokens here, answer the app "done"
  case 'step': // send result.step to the app; it shows that screen
  case 'redirect_to_web': // the app opens result.url in the system browser
  case 'failed': // result.reason says why
}
```

`endUser` is required, in the types and at run time. Every user reaches QAuth from your backend's
address, so QAuth counts its limits by the address you name here. The SDK derives it: the peer of
the app's connection or, behind your own proxies, the last address of `X-Forwarded-For` that is not
one of `trustedProxies`. A free-form string is not accepted.

The app answers a step, and the backend passes the answer on:

```ts
const next = await qauth.signIn.continue({
  sessionKey: appSession.id,
  answer: { type: 'totp', code: body.code },
  endUser,
});
```

| Function                                        | What it does                                                                              |
| ----------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `signIn.start`                                  | Starts a sign-in, with or without the email address                                       |
| `signIn.continue`                               | Answers the step the last result showed, or one of its `alternatives`                     |
| `signInWithPassword`                            | Starts and answers the password step in one request                                       |
| `register.start`, `reset.start`                 | Start a registration or a password reset; both go on with `signIn.continue`               |
| `redirectToWeb.start`, `redirectToWeb.complete` | A sign-in in the system browser, and its end                                              |
| `tokens.refresh`                                | A new access token from the session's refresh token; calls that overlap share one refresh |
| `signOut`                                       | Revokes the refresh token, then drops everything kept for the `sessionKey`                |

### What a call returns

Results are values:

- **`tokens`**: the access token, its expiry and scope, the ID token and its verified `claims`. The
  refresh token stays in the store.
- **`step`**: a `StepView`. A wrong password is a `step` with an `error`, not a failure.
- **`redirect_to_web`**: a URL for the system browser.
- **`failed`**, with a `reason`: `session_expired` (start again), `throttled` (with `retryAfter`),
  `unavailable`, `invalid_input` (the address or the password cannot be one as written; nothing was
  sent) or `web_refused` (the browser came back without a code). For `throttled` and `unavailable`,
  `resumable` says whether the same call may be made again. When it is `false`, start a new sign-in
  and keep what the user typed on screen. A sign-in goes on after a throttle, never after an outage.
  `tokens.refresh` keeps the tokens through an outage, but the next call may still answer
  `session_expired`: when QAuth had replaced the refresh token and its answer was lost, it takes the
  old one for a replay and ends the session.

Only a mistake in your code, a client that is set up wrongly or an answer that must not be trusted
throws a `FirstPartyError`, with a stable `code`: `round_in_flight`, `invalid_end_user`,
`invalid_answer`, `state_mismatch`, `iss_mismatch`, `request_refused` (with the server's
`oauthError`), `store_unavailable` and others. Its message never holds a password, a token or an
address. A failure of your store is not passed on, because a store's own error may hold the record
it was writing: log it in the store's client.

**One round at a time.** Two calls that overlap for one `sessionKey` are refused, on every instance
that shares the store: a handle sent twice ends the sign-in at QAuth. **Nothing is retried.** After a
network failure the sign-in is over, because the server may have used the handle. The one request
that goes out again is the one QAuth answers with `use_dpop_nonce`, which it refuses before it looks
at the handle.

## Show a step

A `StepView` is plain JSON with no handle and no secret, so send it to the app as it is:

```json
{
  "type": "email_code",
  "purpose": "recovery",
  "length": 8,
  "expiresIn": 600,
  "resendAfter": 60,
  "alternatives": [],
  "error": "invalid_credentials"
}
```

| `type`            | What its screen gets                                                         | The answer                                                          |
| ----------------- | ---------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| `identifier`      |                                                                              | `identifier`                                                        |
| `password`        |                                                                              | `password`, and `identifier` if the app has not given it yet        |
| `email_code`      | `purpose`, `length`, `expiresIn`, `resendAfter`                              | `code`, or `resend: true`                                           |
| `new_password`    | `purpose`, `minLength`, `maxLength`, `cause`, and the `reasons` of a refusal | `newPassword`                                                       |
| `password_reset`  |                                                                              | nothing: choosing it starts the reset                               |
| `captcha`         | `provider`, then `challenge` and `difficulty`, or `name` and `siteKey`       | `token`                                                             |
| `webauthn_get`    | `options`, for the platform's passkey API                                    | `response`                                                          |
| `webauthn_create` | `optional`, `options` (without `user` and `excludeCredentials`)              | `response` and a `nickname`, or `decline: true` when it is optional |
| `totp`            | `length`                                                                     | `code`                                                              |

`alternatives` are the steps the person may choose instead, such as "forgot password".
`error` says why the last answer was not accepted. `invalid_format` is the SDK's own: a code with a
letter in it, say, which QAuth would answer by ending the sign-in, so it is never sent.

- **[step-view.json](/first-party/v1-rc.0/step-view.json)** is the JSON Schema of `StepView`
  (`STEP_VIEW_JSON_SCHEMA` in the package): generate the app's types from it.
- **[messages.en.json](/first-party/v1-rc.0/messages.en.json)** is an English message for every step
  and error (`FIRST_PARTY_MESSAGES`, and `firstPartyMessage(view)` to pick them). Translate it by its
  keys.

## The browser leg

Some sign-ins need a browser: a step the app did not list, a consent, a method only a page can
offer. The result is then `redirect_to_web`, with a URL for a new sign-in:

1. The app opens the URL in the system browser (`ASWebAuthenticationSession`, Custom Tabs, or the
   desktop's browser), never in a web view.
2. The browser returns to the app's redirect URI. The app sends its `code`, `state`, `iss` and
   `error` to your backend, **over the same app session**.
3. The backend finishes it:

```ts
const result = await qauth.redirectToWeb.complete({
  sessionKey: appSession.id,
  response: { code, state, iss, error },
});
```

A `state` of another session is refused with `state_mismatch`, and nothing is redeemed: that is what
stops one person's sign-in from landing in another's app. `iss` is compared before the code is sent.

## Tokens and signing out

`tokens.refresh({ sessionKey })` returns the new access token; a refresh token the server refuses is
`session_expired`. With DPoP on, `tokens.dpopKey` is the key the access token is bound to, and
`dpopProof` makes the proof an API call needs. Keep both on the backend.

`signOut({ sessionKey })` revokes the refresh token and drops the session, also when the server
cannot be reached (`revoked` says which). A sign-in that completes while the session has tokens
takes their place, and the SDK revokes the old ones. To end the session at QAuth too, send the ID
token to [RP-initiated logout](/integrate/first-party-login/#signing-out).

## Over raw HTTP, from another language

A backend in another language speaks the same wire. Three files say exactly what goes over it:

- **[wire.json](/first-party/v1-rc.0/wire.json)**, a JSON Schema of every request and answer of the
  endpoint, step by step, and of the client assertion's claims;
- **the first-party vectors** in the repository's
  [`test-vectors/first-party/`](https://github.com/qauth-labs/qauth/tree/main/test-vectors/first-party):
  `challenge-request` (an action and the request it sends), `challenge-response` (an answer and what
  it means) and `end-user-ip` (a connection and the address it gives). Each file's `description` is
  enough to write the check from; [`SDKS.md`](https://github.com/qauth-labs/qauth/blob/main/test-vectors/SDKS.md)
  explains how to run them;
- **[First-party login](/integrate/first-party-login/)**, the endpoint's own page: what each
  parameter and error means.

A sign-in, in order:

1. **Read the metadata** at `<issuer>/.well-known/openid-configuration`. Check `issuer`, take
   `authorization_challenge_endpoint` and `token_endpoint` from it, and stop when the first is
   missing.
2. **For every request, sign a new client assertion**: header `typ` `client-authentication+jwt`;
   claims `iss` and `sub` the client id, `aud` the issuer and nothing else, `iat` now, `exp` at most
   60 seconds later, a random `jti`, and `qauth_end_user_ip`, the user's address as `end-user-ip`
   derives it. Send it as a form with `client_assertion_type`.
3. **Start** with the authorization request: `response_type=code`, a fresh PKCE challenge, `scope`,
   `nonce`, `login_hint`, and `interaction_types_supported`, the steps your app can show.
4. **Read the answer by its `error`**, not by the status, after you compared `iss` with the issuer.
   On `insufficient_authorization`, keep the new `auth_session` on the server, under the app's
   session, and send the app only what the step's screen needs.
5. **Answer** with `auth_session`, `qauth_interaction_type` and the step's fields, and no parameter
   of step 3. Send each handle once, one request at a time, and never again after a network failure
   or a `5xx`. Check what the user typed first, as `challenge-request` does: a malformed answer, a
   mistyped address included, ends the sign-in.
6. **Redeem the code** of the endpoint at the token endpoint within 60 seconds, with the
   `code_verifier` and no `redirect_uri`, and check the ID token as
   [Raw HTTP](/sdks/raw-http/#sign-users-in-from-a-server) describes.
7. **On `redirect_to_web`**, start a new authorization request in the system browser, with a new
   verifier, `state` and `nonce`, `prompt=login` and your `redirect_uri`, and keep them under the
   app's session. The app sends back the `code`, `state`, `iss` and `error` it got. Take the
   request you kept out of that same app session, so it is used once; compare `state` with it,
   then `iss` with the issuer, on an `error` too, as the `client/redirect-response` vectors do.
   Only then redeem the code, this time with the `redirect_uri` you sent.

With DPoP on, every request to both endpoints carries a proof under one key, with the nonce of the
last `DPoP-Nonce` header. On `use_dpop_nonce`, send the request again with a new proof and a new
assertion.

## Which part is stable

The sign-in engine behind the endpoint is the one the hosted pages use. The endpoint, this subpath,
the three published files and the first-party vectors are experimental together:
[Experimental features](/reference/experimental-features/) lists the conditions under which they
become stable.
