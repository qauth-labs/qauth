---
title: First-party sign-in
description: The /first-party subpath of @qauth-labs/node, for a native app's own sign-in screens. Experimental, and planned.
sidebar:
  order: 5
lastVerified: '2026-12-15'
experimental: true
---

> **Package:** the `/first-party` subpath of `@qauth-labs/node`, item `node-first-party` of the
> [experimental-feature registry](/reference/experimental-features/). **Stability:** experimental,
> and stays so until the specification it implements is an RFC. **Status:** planned, in #717; this
> page describes what [ADR-017](/reference/records/adr/017-first-party-login/) decided it will do.

A native app (iOS, Android, desktop) that wants its own sign-in screens, rather than a browser
window, signs in through the authorization challenge endpoint of OAuth 2.0 for First-Party
Applications, an IETF draft ("FiPA"). The app never talks to QAuth directly: its backend relays
each step with `@qauth-labs/node/first-party`, so the abuse controls and the client's credentials
stay on the server.

Web front-ends do not use it: a web app signs in with the redirect flow, through its BFF, as the
[node guide](/sdks/node/) shows.

## What it will offer

- `createFirstPartyClient`, which reads QAuth's metadata, checks its `issuer`, and refuses to start
  without an `authorization_challenge_endpoint`;
- `signIn.start` and `signIn.continue`, which run one step at a time, `register.start`,
  `reset.start`, `tokens.refresh()` and `signOut()`;
- `redirectToWeb.start` and `.complete`, for the steps that need a browser;
- a typed union of the steps, with a JSON Schema and an English message catalogue, so the app
  renders each step with its own screens;
- the checks built in: PKCE, the end user's IP address as a required typed field, one round in
  flight per session, and the issuer compared before a code is redeemed.

## The switch

The endpoint it calls is experimental behind `FIRST_PARTY_LOGIN_ENABLED`, off by default, and a
client signs in on it only when the operator gives it a first-party profile:
[First-party login](/integrate/first-party-login/) describes it. Its front door is built (#646): it
answers every request that passes its checks with `redirect_to_web` until the sign-in steps follow
(#665), and the server refuses the switch outside the test suites until then. ADR-017 has the whole
design, and [Experimental features](/reference/experimental-features/) the conditions under which
both become stable.

For other backend languages, the same work publishes a JSON Schema of the wire, test vectors and a
raw-HTTP guide; until then, [Raw HTTP](/sdks/raw-http/) covers the redirect flow.
