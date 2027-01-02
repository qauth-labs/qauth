/**
 * The single source for QAuth's delivery status: what shipped, what is
 * flag-gated, and what is still open work. Two consumers read this file —
 * the Reference lane's status page (`content/docs/reference/status.mdx`,
 * which renders it) and, as prose vocabulary only, the drift guard in
 * `src/invariants/status-claims.ts` (which does NOT import this module —
 * see that file's `FEATURE_EVIDENCE` table for why: it detects "shipped" by
 * checking whether evidence paths exist on disk, not by trusting a declared
 * status.
 *
 * UNIFICATION: settled 2026-08-31, and the answer is NO (#399). The two are
 * kept separate on purpose, because they answer different questions and a
 * merged one would answer neither well. This file is a CURATED narrative — what
 * a reader should be told about delivery status, in what order, with the
 * caveats that matter. The guard is a FALSIFIER — a small set of claims that
 * can be mechanically disproved against the tree and against GitHub. Feeding
 * this file into the guard would make the guard trust exactly the thing it
 * exists to check; deriving this file from the guard would reduce a status page
 * to a list of paths that happen to exist. What #399 added instead is a second
 * falsifier — issue-state claims resolved against the GitHub API — so more of
 * this file's claims are checkable without either side absorbing the other.
 * `#379` is why: it went stale in this file within 24 hours of closing, and no
 * amount of unification would have caught that. An API lookup does.)
 *
 * Plain data with types only: no rendering, no filesystem access. Every
 * claim below must stay true of the tree at HEAD — update this file, not a
 * hand-typed copy on a content page, when status changes.
 */

/** A named window of related work, as tracked in README.md's roadmap (T0–T5). */
export type TrackState = 'shipped' | 'partial';

export interface DeliveryTrack {
  /** The track identifier used throughout README.md and docs/README.md, e.g. `T3`. */
  id: string;
  name: string;
  state: TrackState;
  summary: string;
}

/**
 * `shipped` — the described capability's code is complete and present in
 * the tree, in full. `partial` — only some of the described capability
 * shipped; the rest is open work, named in `summary` after `Open:` with at
 * least one issue. When the last of those issues closes, the entry moves to
 * `shipped` (`scripts/site-status/export.mts` refuses a `partial` entry with
 * no open issue).
 *
 * This says nothing about whether the feature is reachable by default: that
 * is a separate axis, carried by the optional `flag` field below. A feature
 * can be `shipped` and still be off by default behind a flag (wallet
 * federation) — that is not a lesser degree of "shipped", it is an operator
 * decision layered on top of complete code. Do not read `shipped` as
 * "enabled" or `partial` as "flag-gated"; check `flag` for gating and
 * `state` for completeness, independently.
 *
 * `planned` — in the 1.0 plan (the `v0.2` … `v1.0` milestones, ADR-018) and
 * not built yet. Its summary names the tracking issue after `Open:`, so the
 * issue-state guard (`scripts/check-issue-state-claims.mts`) fails CI once
 * that issue closes and the entry has not moved on. Work planned after 1.0
 * is not listed here.
 *
 * A `flag`'s `default` must match the schema in `libs/server/config`
 * (`scripts/site-status/flag-defaults.test.ts`).
 */
export type FeatureState = 'shipped' | 'partial' | 'planned';

export interface FeatureFlag {
  /** The environment variable name, as declared in `apps/auth-server/src/config/env.ts`. */
  name: string;
  default: 'on' | 'off';
}

export interface FeatureStatus {
  /**
   * A stable kebab-case key. The status feed each release carries
   * (`qauth-status.json`, `scripts/site-status/export.mts`) publishes it,
   * and qauth.dev keys its copy by it: never rename or reuse one. A feature
   * that goes away drops its entry.
   */
  id: string;
  /** Matches a `feature` name in `status-claims.ts`'s `FEATURE_EVIDENCE` table where one exists. */
  feature: string;
  state: FeatureState;
  summary: string;
  /** Set when a boolean environment flag gates whether the feature is reachable at runtime. */
  flag?: FeatureFlag;
}

export interface ReleaseInfo {
  version: string;
  stage: 'pre-release' | 'pre-1.0' | 'ga';
  /** ISO date (`YYYY-MM-DD`) this version was cut. */
  date: string;
}

export const CURRENT_RELEASE: ReleaseInfo = {
  version: 'v0.4.0',
  stage: 'pre-1.0',
  date: '2026-12-30',
};

/**
 * The near-term roadmap (T0–T3, T5) is complete; T4 — the long-term
 * federation + post-quantum platform — is partially shipped. See
 * `FEATURE_STATUS` below for the feature-level detail behind the T4 row.
 */
export const DELIVERY_TRACKS: DeliveryTrack[] = [
  {
    id: 'T0',
    name: 'Trust floor',
    state: 'shipped',
    summary:
      'Real-DB (testcontainers) repository tests, logout endpoint test, CI typecheck + coverage gate.',
  },
  {
    id: 'T1',
    name: 'MCP productization',
    state: 'shipped',
    summary:
      '`@qauth-labs/resource-guard` (RFC 9728 metadata + token validation + step-up scope challenges), Client ID Metadata Documents (CIMD) support, MCP quickstart + example, RFC 7009 revocation.',
  },
  {
    id: 'T2',
    name: 'Agent-native authorization',
    state: 'shipped',
    summary:
      'Agent client type, RFC 8693 on-behalf-of token exchange, scope modes (ReadOnly / Admin / Exec), step-up, per-agent audit.',
  },
  {
    id: 'T3',
    name: 'OIDC conformance + hardening',
    state: 'shipped',
    summary:
      'Security headers, CSRF, secure cookies, OIDC ID token/nonce/claims, structured logging + Prometheus metrics, throttling of failed sign-ins.',
  },
  {
    id: 'T5',
    name: 'Environment-aware authorization',
    state: 'shipped',
    summary:
      '`environment` (development / staging / production) as a fail-safe policy dimension; `resolveEnvironmentPolicy` drives token TTLs, PKCE, localhost redirects, rate-limit tier, agent step-up; environment-gated developer API keys.',
  },
  {
    id: 'T4',
    name: 'Federation + PQC (long-term platform)',
    state: 'partial',
    summary:
      'Identifier abstraction, the gate this track waited on, shipped and closed. Wallet federation completes a browser sign-in end to end behind a default-off flag — HAIP profile wiring (#377) and the same-device return leg (#405) both landed 2026-09-11 — with the real-wallet interoperability pass still open. PQC hybrid signing shipped behind a default-off flag, and is on by default since #1195. See the feature rows below.',
  },
];

/**
 * Feature-level status. Names mirror `status-claims.ts`'s `FEATURE_EVIDENCE`
 * table where that guard also tracks the feature, so a reader can cross
 * reference the two — the two lists are not code-linked (see the module
 * doc comment above).
 */
export const FEATURE_STATUS: FeatureStatus[] = [
  {
    id: 'identifier-abstraction',
    feature: 'Identifier abstraction (ADR-002)',
    state: 'shipped',
    summary:
      'Epic #224 closed. Migrations 0010–0012 shipped, including the destructive 0011 that dropped `users.email`, `users.email_normalized`, and `users.password_hash`. `users` is now a pure identity anchor; credentials live in `user_credentials`. Not a gate for anything else — done.',
  },
  {
    id: 'pqc-hybrid-signing',
    feature: 'PQC / hybrid signing',
    state: 'shipped',
    summary:
      "Epic #241 closed. Hybrid ML-DSA-65 + Ed25519 signing, mixed AKP+OKP JWKS, a native aws-lc-rs backend via napi-rs, and an attested reproducible build channel all shipped. The native binding is built for six platforms, byte-for-byte reproducible on the four Linux ones, attested on release tags, shipped in the auth-server image and registered at boot once it matches its checksum (#1196). It signs wherever it loads: a process that signs ML-DSA-65 refuses to start without it unless `ML_DSA_BACKEND=typescript` names the weaker TypeScript backend, and the metrics count the signatures by backend (#1197). `@qauth-labs/resource-guard` verifies the ML-DSA half of a hybrid token (#741): by default it requires the signatures the set of the token's key names in the JWKS (`pqc_algs`, #1195), and, for a key without that member, the ML-DSA one once the issuer publishes an ML-DSA key, with the detached signature taken from the `PQC-Signature` header, introspection or the reference endpoint, so it needs no credentials (#1234). A realm may pair its token key with ML-DSA-87 instead of ML-DSA-65 (#1198), and every verifier QAuth ships checks either. Every hybrid token names the carrier version in a signed `pqc_ver` (#740), and the discovery documents list it as `pqc_ver_values_supported` while hybrid signing is on (#1199). Hybrid signing is on by default (#1195): a realm's new token key set is a P-384, an ML-DSA-87 and an SLH-DSA-SHA2-128f key, and a realm on Ed25519, alone or paired with ML-DSA-65, moves to one once, published ahead for the pre-publication window and then switched to, its old keys retiring like rotated keys, an old key outside any set published only as long as its tokens live. A key a variable holds is never moved, and the realm JWKS names each classical token key's set (`pqc_algs`), which `@qauth-labs/resource-guard` reads to require the signatures of that set alone.",
    flag: { name: 'HYBRID_SIGNING_ENABLED', default: 'on' },
  },
  {
    id: 'pqc-signature-delivery',
    feature: 'PQC / signature delivery to every verifier',
    state: 'shipped',
    summary:
      "ADR-022 (#1192): every verifier gets the ML-DSA-65 signature of a hybrid token without credentials, and every token the server signs becomes hybrid. Shipped: the reference endpoint `GET /pqc/signature`, keyed by the SHA-256 digest of the JWS Signing Input, unauthenticated and cacheable until the token expires, named `pqc_signature_endpoint` in the discovery documents and the SSF configuration while hybrid signing is on; the store keeps each signature under that digest, and `PQC_TOKEN_DELIVERY` is a removed key (#1232); every response that hands out a hybrid access token carries its signature beside it as `access_token_pqc_signature`, which a client may pass to a resource server in the `PQC-Signature` request header (#1233). `@qauth-labs/resource-guard` takes the signature from that header, its cache, introspection or the endpoint, so it needs no credentials, and its security-event receiver fetches the signature of a SET by reference (#1234). Every token the server signs is hybrid while hybrid signing is on (#1235): ID tokens, RS256 ones included, the RS256 access tokens of a resource that registered RS256 (#1177), back-channel logout tokens, ID-JAG assertions and Security Event Tokens, the RS256 token key and the event key each leading a key set of their own, created, published ahead and rotated together, the event set published in the SSF JWKS alone. The token response carries `id_token_pqc_signature` and `id_token_pqc_hbs_signature`, the back-channel logout request `logout_token_pqc_signature` and `logout_token_pqc_hbs_signature`, and the SSF configuration names the SETs' `pqc_ver_values_supported`. At logout, an `id_token_hint` is held to the signatures of the set of its own key: one of a key outside any set needs only its classical signature, an expired one of a key set ends only the browser's own session its `sid` names, and one of a key set whose post-quantum signatures do not verify before its `exp` only names its client: the person confirms. QAuth requires the post-quantum signatures of a consumed ID-JAG and of an upstream provider's ID token once the issuer's JWKS publishes an ML-DSA key.",
    flag: { name: 'HYBRID_SIGNING_ENABLED', default: 'on' },
  },
  {
    id: 'pqc-hash-based-signature',
    feature: 'PQC / hash-based second signature (SLH-DSA)',
    state: 'shipped',
    summary:
      "ADR-022, the 2026-12-05 hash-based amendment: a hybrid token gets a second detached post-quantum signature by default, SLH-DSA-SHA2-128f (FIPS 205), beside its ML-DSA one, under the carrier identifier `urn:qauth:jws:parallel-hybrid:v1-rc.1`, and a verifier requires both for a token whose key's set has an SLH-DSA key (`pqc_algs`, #1195), or, for a key without that member, once the issuer publishes one. It is on by default: hybrid signing is on, and the default `SIGNING_ALGORITHM_MODE` names the set (#1195). `SIGNING_ALGORITHM_MODE` picks it: `ecdsa-p384+ml-dsa-87` or `ecdsa-p384+ml-dsa-65` gives a realm with no SLH-DSA key yet sets without one, while a realm whose set has one keeps it through every rotation; `HYBRID_SIGNING_ENABLED=false` turns hybrid signing off with it. Shipped: the carrier in `@qauth-labs/core-crypto`, an SLH-DSA backend over `node:crypto`, `signHybrid` with an SLH-DSA key and `verifyHybrid` with the `v1-rc.1` rules and its `requirePqcHbs` policy, and the shared vectors, which three independent implementations check (#1247); key sets of three keys under the `ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f` and `ecdsa-p384+ml-dsa-65+slh-dsa-sha2-128f` modes, their SLH-DSA signatures made on a pool of worker threads (`PQC_HBS_SIGNING_THREADS`) that answers `503` with `Retry-After` when a realm's queue is full, the hash-based signature in the store, introspection and the reference endpoint, and the server's own check requiring it for a token of such a set (#1248); `@qauth-labs/resource-guard` requiring and verifying it for a token whose key's set names SLH-DSA, or, for a key without `pqc_algs`, once the issuer's JWKS publishes an SLH-DSA key, with `node:crypto` or `@noble/post-quantum`, fetched by reference once per token when it has no introspection credentials (#1249).",
    flag: { name: 'HYBRID_SIGNING_ENABLED', default: 'on' },
  },
  {
    id: 'pqc-tls-key-exchange',
    feature: 'PQC / hybrid TLS key exchange',
    state: 'shipped',
    summary:
      "Every TLS connection QAuth makes or accepts names its key exchange groups (#1188). The internal mTLS listener and its client pin X25519MLKEM768 alone, with `INTERNAL_TLS_ALLOW_X25519_DOWNGRADE` (off) for a peer without it; egress, Postgres, Redis, SMTP and the KMS and Vault key adapters prefer it and fall back to classical groups. Egress counts every connection by negotiated group and logs a classical host once an hour; Postgres, Redis and each realm's SMTP relay log the group they get, on implicit TLS and after STARTTLS alike, and the key adapters warn of a classical one. The server refuses to start on an OpenSSL older than 3.5 or one without ML-KEM. The TLS terminator in front of the public and admin listeners is the operator's: the TLS key exchange guide configures it and checks it from outside.",
  },
  {
    id: 'wallet-federation',
    feature: 'Wallet federation / OID4VP',
    state: 'partial',
    summary:
      "Merged: `VerifierProfile` (#299), OID4VP 1.0 request generation and `direct_post` intake (#233), the per-realm issuer trust allowlist (#236), ES256 + JWE crypto (#298), SD-JWT VC presentation validation (#234), Token Status List revocation (#297), the wallet sign-in UI (#239), whose pages are the ceremony app's since #620, and the end-to-end mock-wallet suite (#240, `apps/auth-server/src/app/wallet-federation.integration.test.ts`). A browser completes a wallet sign-in — account linking, sign-in with a linked wallet, and `acr` — once the flag is on and a `VerifierProfile` is named; since 2026-10-19 wallet sign-in creates no accounts (ADR-009 §1, amended), so a wallet is linked from a signed-in account first, in the account console or through an authorization request with `qauth_action=link_wallet` (#1507); with the flag on and no profile named the deployment refuses to start rather than falling back to a default posture. Validated so far only against a mock wallet, on both profiles. HAIP profile wiring (#377) closed 2026-09-11 with Phase C (encrypted `direct_post.jwt`), so `haip-1.0` boots when provisioned; the same-device return leg (#405, ADR-013) landed the same day — the user picks the device on the sign-in form, a same-device flow is answered with an OID4VP 1.0 §8.2 `redirect_uri` carrying a single-use Response Code and completes only in the browser that started it, and the cross-device QR flow is unchanged. Open: the real-wallet interoperability pass (#376). Key-storage assurance into the assurance policy (#379) closed 2026-08-26.",
    flag: { name: 'WALLET_FEDERATION_ENABLED', default: 'off' },
  },
  {
    id: 'agent-native-authorization',
    feature: 'Agent-native authorization',
    state: 'shipped',
    summary:
      'Agent client type, RFC 8693 on-behalf-of token exchange (`act` claim), scope modes (ReadOnly / Admin / Exec), step-up before dangerous operations, per-agent audit.',
  },
  {
    id: 'environment-aware-authorization',
    feature: 'Environment-aware authorization',
    state: 'shipped',
    summary:
      '`environment` selects a fail-safe policy profile across token TTLs, PKCE, localhost redirects, rate-limit tier, and agent step-up.',
  },
  {
    id: 'rs256-access-tokens',
    feature: 'RS256 access tokens for a registered resource',
    state: 'shipped',
    summary:
      "A registered protected resource may ask for RS256 access tokens (#1177), for a resource server that verifies RSA signatures only, such as a third-party API reached through workload identity federation: every grant signs a token for it with the realm's active RS256 `token_signing` key, the key of its ID tokens, with `typ: at+jwt`, hybrid with that key's own set while hybrid signing is on (#1235). It is set per resource, as `access_token_signing_alg` in the seed manifest and the realm file or `accessTokenSigningAlg` in the admin API, which refuses RS256 while the realm holds no such key. A token for such a resource is issued only to a client whose `audience` lists it, a request whose audiences take different algorithms is refused with `invalid_target`, and QAuth's own APIs and introspection take no RS256 access token.",
  },
  {
    id: 'ml-dsa-tokens-on-request',
    feature: 'ML-DSA ID tokens and access tokens on request',
    state: 'shipped',
    summary:
      "A client may register `id_token_signed_response_alg` (OpenID Connect Dynamic Client Registration 1.0 §2) through dynamic registration, the admin API and the realm file, and its ID tokens and logout tokens are signed in it: `RS256`, `ES384` or `EdDSA` with the realm's key of it, or `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` as a plain ML-DSA JWS (RFC 9964) with no classical signature (#1241, ADR-022 as amended 2026-12-06). A registered resource may ask for the same ML-DSA sets for its access tokens, beside RS256 (#1177). The realm refuses a value it does not sign with, discovery lists the algorithms it signs ID tokens with, the server's own checks and introspection verify a plain ML-DSA access token with its key, only while every audience of it is a registered resource that asks for its algorithm (#1850), and `@qauth-labs/resource-guard` takes one once `allowedAlgorithms` names its set. Plain tokens are signed only with keys of their own, one per set, which the operator creates (`keys:create --purpose=ml_dsa_token_signing`) under a `SIGNING_ALGORITHM_MODE` that names an ML-DSA set. The hybrid default does not change.",
  },
  {
    id: 'rp-initiated-logout',
    feature: 'RP-initiated logout',
    state: 'shipped',
    summary:
      "OpenID Connect RP-Initiated Logout 1.0 at `/oauth/end-session` (GET and POST), listed in discovery as `end_session_endpoint`. A valid `id_token_hint` whose `sid` is the session of an account signed in on the browser, from a client still in use, ends that account's session at once and keeps the browser's other accounts; any other signed-in browser confirms first, to sign out of one account or of all of them. The browser goes back only to a `post_logout_redirect_uris` entry the client registered, matched exactly. There is no front-channel logout (ADR-018).",
  },
  {
    id: 'several-accounts-per-browser',
    feature: 'Several accounts in one browser',
    state: 'shipped',
    summary:
      'One browser holds up to five accounts of a realm at once, each with its own session, `sid`, back-channel logout and sign-out, in the one session cookie (#548, ADR-019 Decision 3). A sign-in adds its account; the same account signed in again ends its older session, and a sixth ends the least recently used one. The authorization endpoint picks the account a request is for: `login_hint` (the identifier the account signed in with, or its `sub`) or a verified `id_token_hint` picks one among the browser\'s accounts, and one that names no signed-in account asks for a sign-in (`login_required` under `prompt=none`); without a hint, the account the browser acts as is used; `prompt=none` with several accounts and no hint is `account_selection_required`. Every sign-out ends only the accounts it names. The ceremony pages offer "Not you? Sign out" and "Use another account" (`add_account`), which the Interaction API\'s answer route serves (#619). `prompt=select_account` shows the account chooser, which lists every account the browser holds, one or several, and uses the session of the one chosen with no password asked, and discovery lists `select_account` (#657); the ceremony app\'s chooser screen also signs out of one account of the list and keeps the others (#658).',
  },
  {
    id: 'back-channel-logout',
    feature: 'Back-channel logout',
    state: 'shipped',
    summary:
      'OpenID Connect Back-Channel Logout 1.0: a client registers `backchannel_logout_uri` (an `https` URI on public addresses), and whenever a session ends, by any path, each client it served gets a signed `logout+jwt` logout token at that URI. The token is queued in the transaction that ends the session and sent by the delivery role through the SSRF-safe egress client, with retries; a failed delivery never holds a sign-out back. Discovery lists `backchannel_logout_supported` and `backchannel_logout_session_supported` (#624).',
  },
  {
    id: 'device-authorization-grant',
    feature: 'Device authorization grant',
    state: 'shipped',
    summary:
      "The OAuth 2.0 device authorization grant (RFC 8628, #659) for a client on a device with no browser or no keyboard, public clients included: `POST /oauth/device_authorization` answers a device code of 256 random bits, a user code of 8 characters of `BCDFGHJKLMNPQRSTVWXZ` shown as `XXXX-XXXX`, the realm's `{issuer}/device` as the verification URI, `expires_in` (`DEVICE_CODE_LIFETIME`, 5 minutes by default) and `interval` (`DEVICE_CODE_INTERVAL`). Both codes are stored only as hashes, with the request's address, user agent and start time. The device polls the token endpoint with `urn:ietf:params:oauth:grant-type:device_code` and is told `authorization_pending`, `slow_down` (its interval 5 seconds longer from then on), `access_denied` or `expired_token`; an approval issues its tokens once, and a device code redeemed again while its record is kept (until 15 minutes after the codes expire) revokes the refresh family it started and puts the access tokens recorded for it on the denylist, which is best-effort: one whose recording failed stays valid until it expires. The endpoint is rate-limited per address and, for a confidential client, per client. Operators set the grant through the admin API, developers in the developer portal; dynamic registration and CIMD documents cannot. Discovery lists `device_authorization_endpoint` and the grant. The person approves at `{issuer}/device` (#660): they sign in, enter the code (`device_code`; an unknown, an expired and a used code get the same answer, and entry has hard stops per code, per browser session, per account and per address) and always confirm it (`device_confirm`), after `verification_uri_complete` too, seeing the code, when the device asked, its user agent and, from offline IP databases the operator names, its approximate location and network; the consent step follows every time. The user code never appears in a ceremony URL, and an approval or a denial uses it once. The reference ceremony app has the pages (#661, ADR-020 §3): one field that takes the code in any case, with or without the dash, one message for every code that does not work, and a confirmation that warns first and shows the app as the consent does and where the request came from; they work without JavaScript, where that data is read as plain text.",
  },
  {
    id: 'signed-webhooks',
    feature: 'Signed webhooks',
    state: 'shipped',
    summary:
      "A realm's events sent to the webhook subscriptions an admin creates in the admin console (#1509) or through the admin API (#537, #538): one `POST` per event, signed in the Standard Webhooks format by the signer role, with both signatures during a secret rotation. The delivery role sends them through the SSRF-safe egress client, which checks the destination's address again at every attempt, retries with the same `webhook-id` and a new signature, and disables a subscription after `WEBHOOK_DISABLE_AFTER_FAILURES` events in a row fail, with an admin event. The delivery history lists each subscription's deliveries and attempts, by result and by event type, never a signature or a whole answer, and a finished delivery can be sent again. The signing secret is shown once, when it is created or rotated.",
    flag: { name: 'ADMIN_API_ENABLED', default: 'off' },
  },
  {
    id: 'ssf-poll-delivery',
    feature: 'Shared Signals poll delivery',
    state: 'shipped',
    summary:
      'A receiver of the Shared Signals transmitter with no public address polls for its events (RFC 8936, #1659): a stream created without `delivery` is a poll stream, at an address QAuth sets. The delivery role signs each Security Event Token and keeps it, and the receiver gets it with every poll until it acknowledges it, for seven days at most. A poll with nothing to return waits up to 20 seconds for an event; `SSF_POLL_MAX_WAITING` bounds the polls that wait in one process, and one over it is answered at once.',
    flag: { name: 'SSF_TRANSMITTER_ENABLED', default: 'off' },
  },
  {
    id: 'upstream-oidc-sign-in',
    feature: 'Upstream OpenID Connect sign-in',
    state: 'shipped',
    summary:
      "A person signs in, or signs up when the realm allows it (`ALLOW_SIGN_UP`, off by default), through one of the realm's upstream OpenID Connect providers (#639): the `upstream` step of the Interaction API, a button per listed provider on the sign-in's first page, or `qauth_upstream=<type>` on the authorization request, hidden providers included. The account is found by `(realm, provider type, sub)` and tied to the ID token's issuer, never matched by email; a new one gets the provider's claims as attributes, verified unless the provider's verified switch is off. An unknown identity first asks whether it starts a new account or joins an existing one, which links it only after a fresh sign-in to that account; a signed-in person links one with `qauth_link=<type>`, the account API lists and unlinks them (#670), and the account console has a screen for it (#1507). The tokens of a sign-in completed through a provider name it in `qauth_upstream`, so a relying party can require one (#1176). A button shows the name and the icon an admin gave its provider. An account that holds a passkey is asked for it while passkeys are on (`WEBAUTHN_ENABLED`) and refused otherwise. Where the MFA policy requires a second factor of an account that has none and signs in only through a provider, the sign-in has it set up a passkey and use it (#1466); without passkeys it cannot finish. A new account is shown the realm's profile fields with what the provider sent, before the client gets anything (#1506).",
  },
  {
    id: 'idp-mappers',
    feature: 'Identity-provider mappers',
    state: 'shipped',
    summary:
      "The mapper language of the token mappers in the other direction (#713, ADR-020 §2 E): a claim an upstream provider sends, read at a path, changed by a fixed transform and copied into an attribute of the account at each sign-in through it. Every provider starts with mappers for `name`, `given_name`, `family_name`, `picture` and `locale`. A mapper writes only a field of the realm's user profile schema, under the provider's type as its source and never verified, so no provider replaces another source's value; it never writes `sub`, `email`, a role, a group or a verified flag, checked when it is saved and again each time it applies, and no mapped value finds an account or reaches a token. Admins list, add, change and remove the mappers of a provider through the admin API, behind its flag, each change a security operation with an approval; the admin console edits them on the provider's page, and the realm file carries them with their provider (#714).",
    flag: { name: 'ADMIN_API_ENABLED', default: 'off' },
  },
  {
    id: 'identity-provider-administration',
    feature: 'Identity provider administration',
    state: 'shipped',
    summary:
      "An admin manages the upstream identity providers of a realm through the admin API, behind its flag, and on the admin console's screens (#714, ADR-020 §3): a generic OpenID Connect provider with its issuer, client, scopes and, for one without a discovery document, its endpoints, or an installed AuthMethod plugin the realm configured. Each has a name, a place in the sign-in page's order, a built-in or an uploaded icon, which the server re-encodes and the realm origin serves, a switch that hides it and the verified switch. The client secret is write-only, and is asked for again when it would go to another issuer or token endpoint. A test runs discovery through the egress client and says what failed, and signs nobody in. Every change is a security operation with a diff and an approval, which `qauth:admin:write` cannot reach. A change of what a provider trusts is refused while accounts are linked unless it unlinks them, and a deletion always does. The realm file carries the generic providers without their secrets, and a promotion withholds what describes the environment. A generic provider that authenticates with `private_key_jwt` is stored, and signs nobody in: no operation makes its key.",
    flag: { name: 'ADMIN_API_ENABLED', default: 'off' },
  },
  {
    id: 'ceremony-sign-in',
    feature: 'Sign-in pages of the ceremony app',
    state: 'shipped',
    summary:
      'The reference ceremony app (#618) shows the sign-in the Interaction API runs: the identifier step, then the password (#619, ADR-020 §3). Every address, known or not, gets the same page and the same markup, and a wrong password the same message (ADR-017 Decision 4). Both pages work without JavaScript; a small script from the realm origin fills in the request\'s `login_hint` and the account the password page names, and shows a throttled answer\'s wait or an unavailable service in place; without JavaScript a throttled or unavailable answer comes back to the same step, which shows the wait or the outage above it (#1369). A sign-in the app asked for again has its own copy, "Not you? Sign out" and "Use another account" switch the account, and "Create account", "Forgot password?" and "Try another way" show only while the step offers them. The recovery-code screens (#650): "use a recovery code", which "Try another way" lists beside the first step and a second factor, and a new set shown once, with copy, print and a download that works without JavaScript, and a confirmation nothing skips. The password reset (#645): "Forgot password?" beside the password, "Reset your password" for a reset that starts with no address, the same code page for every address, and a page that asks an account with a passkey or an authenticator app for it, with a recovery code beside it and never an email code. The passkey screens (#652): "Use a passkey" first on a sign-in with no `login_hint`, the realm\'s passkeys in the address field\'s autofill, a passkey-bound account\'s passkey after its password, and a passkey offered after a sign-in with an optional name and "Not now", or required with no skip; a script from the realm origin runs each ceremony with the engine\'s options and says when it is cancelled, timed out or failed, and without JavaScript the other ways stay. The TOTP screens (#654): a sign-in\'s code from an authenticator app, with a recovery code under "Try another way", and the required set-up, whose QR code the auth server draws so it shows without JavaScript. Once a second language is installed, every step\'s page has a language picker that works without JavaScript: the choice is kept on the interaction, before the browser\'s `Accept-Language`, and ends with it (#1365); 1.0 installs English alone. "Sign in with your wallet" shows on the first page while the realm can take a wallet\'s credential, and leads to the wallet pages (#620).',
  },
  {
    id: 'ceremony-consent',
    feature: 'Consent page of the ceremony app',
    state: 'shipped',
    summary:
      'The reference ceremony app shows the consent step of the Interaction API (#630, ADR-020 §3, ADR-019 Decision 6), drawn from the step read\'s typed client display alone. Its first text says who asks: the verified domain in ASCII (`xn--`) form, its registrable part highlighted and a shared-hosting host flagged, with the whole `client_id` URL of a Client ID Metadata Document client under it unless the realm\'s allowlist holds the host (#917), or "Unverified app" with the host that gets the answer ("this device", with a warning, for a loopback redirect). The name the app declared comes only after that, marked as the app\'s own, with a badge for an app that is new to the realm, one that registered itself or one known by its URL (#1870); no client logo is loaded. The scopes are listed with their texts and a dangerous one marked in words, then where the tokens can be used, and an AI agent is named as one. "Remember this decision" and the Allow and Deny buttons post a plain form, so the page works without JavaScript. The device grant\'s code entry and confirmation lead to the same page (#661).',
  },
  {
    id: 'ceremony-sign-up',
    feature: 'Sign-up and verification pages of the ceremony app',
    state: 'shipped',
    summary:
      "The reference ceremony app shows the steps of a registration (#640), of an unverified account's verification after its first right password (#638) and the bot challenge (#643) (#644, ADR-020 §3, ADR-017 Decision 8). Sign-up stays off until a realm and its client allow it; the sign-up start then links the realm's terms of service and \"I have an account\". The email-code page asks for the 6 or 8 digits the step names (`autocomplete=\"one-time-code\"`) and offers \"Send a new code\", disabled until the step's `resend_after`; a new address and one an account holds get the same page. The new-password page shows the length rule and the reasons the engine refused a password for (too short, too long, listed, too weak). Both work without JavaScript. The bot challenge's built-in proof of work is solved by a script of the realm origin under the strict policy, and nobody passes it without a token; a hosted Turnstile or hCaptcha challenge runs in a frame on a challenge host of the operator's, so the provider's script never runs on a realm page (#1021). A reset's new password says before it is saved that saving it signs the account out everywhere else, and a forced update says why it is due: a password on the breach list, an admin's request or the person's own report (#645). A registration that starts with a passkey offers \"Create account with a passkey\" above the address, which creates the account and shows its recovery codes (#652). The code of a registration or a reset of an address an unclaimed account holds (a password account whose address nobody proved) ends that account once the new password passes, and the address is registered anew with a new `sub` (#641).",
  },
  {
    id: 'ceremony-sign-out-and-error-pages',
    feature: 'Sign-out and error pages of the ceremony app',
    state: 'shipped',
    summary:
      'The reference ceremony app shows the confirmation of an RP-initiated logout, "Sign out of this account?", with "Sign out", "Sign out of all accounts on this browser" and "Stay signed in" in one form that works without JavaScript; the app that asked is named only by the domain the server verified for it (#708, ADR-020 §3). Every error and info page is one design: a heading, one sentence, one next action and a trace id the person can copy: the id the auth server logged the request under, the Interaction API\'s included, or, when no request reached the auth server, the id the ceremony app logged its own under. A realm that names its error page (`ceremonyApp.errorPage`) gets it for an expired sign-in, an authorization request refused for its client or its redirect URI, or refused by the endpoint\'s schema when its answer cannot go back to the client (never redirected to the client; #1374), an authorization request over the endpoint\'s rate limit ("Too many attempts", #1374), a refused sign-out, signed out, signed out of all accounts and still signed in; the page builds no link, form or redirect from its query.',
  },
  {
    id: 'ceremony-approval-and-admin-enrolment',
    feature: 'Approval and admin enrolment pages of the ceremony app',
    state: 'shipped',
    summary:
      'The reference ceremony app shows the approval step of a security operation (#622, ADR-019 Decision 7, ADR-020 §3): the operation as its renderer showed it when the approval was filed (a headline, each line with the value it replaces, the operation\'s name), whether the reader filed the request or another admin or a service account did, the requester\'s note as a quotation apart from the operation, how many approvals it needs and when it expires, counted down. The operation reaches the page only through the personal read and is set as text; "Approve with a passkey" stays disabled until it is shown and once the request has expired, while "Decline" and "Decide later" are plain forms that work without JavaScript. The admin enrolment link opens `/ui/admin-enrolment`, whose script takes the token from the fragment and out of the address bar and posts it to the auth server only when the person presses Continue; it and the step\'s page, which registers the passkey, say first that the account cannot approve another admin\'s request for 7 days. The error page says how an approval or an enrolment ended, or that its link cannot be used. An enrolment starts only while passkeys are on (`WEBAUTHN_ENABLED`).',
  },
  {
    id: 'passkey-sign-in',
    feature: 'Passkey sign-in',
    state: 'shipped',
    summary:
      'Built (#651): the sign-in engine\'s `webauthn_get` and `webauthn_create` steps, passkey-first order with no `login_hint`, the downgrade rule (a login completes only after the account\'s strongest bound factor, a disabled passkey included), an assertion refused without the user-verification flag, `amr` `["pop","mfa"]` or `["pwd","pop","mfa"]`, the optional enrolment after a password sign-in with a recovery set at the first one. Sign-up with a passkey alone (#655): an account with no email address and no password, verified by the ceremony, whose recovery set is shown before the code is issued; no mail is ever sent to it, its notices are in the security log, and a recovery code offered beside the first sign-in step finds it, then binds a new passkey in place of the lost one. The ceremony app\'s passkey screens (#652) serve the steps on the hosted pages: passkey-first, after a password, the enrolment with a name for the new passkey, and the passkey-only sign-up. The admin passkey (#623, ADR-019 Decision 7): a person\'s token gets an admin scope or the admin API\'s audience only from a passkey sign-in that verified the user, a refresh asks for no new passkey, and an account with no passkey is pointed to its one-time admin enrolment; the approval page approves a security operation only with a passkey of the approver\'s own account in its own realm, the user verified, against a challenge derived from the operation\'s `op_hash` and answered once, and the approval and its audit row name the credential id. The FiPA endpoint offers `webauthn_get` and `webauthn_create` to an app that lists them (#665); what needs a recovery set continues in a browser.',
    flag: { name: 'WEBAUTHN_ENABLED', default: 'off' },
  },
  {
    id: 'totp-second-factor',
    feature: 'Authenticator app (TOTP) second factor',
    state: 'shipped',
    summary:
      'Built (#653): the sign-in engine\'s `totp` step after the first factor of an account that holds one (SHA-1, six digits, 30 seconds, one step of tolerance, a time step never accepted twice), `amr` `["pwd","otp","mfa"]` for a password then a code, and the `totp_setup` step that binds a new secret to a verified account after a first valid code and a fresh factor, with no mailed code, and issues a recovery set at the first binding. The secret is sealed under the realm\'s `data_at_rest` key. Wrong codes count per account on their own failure ladder, a password never clears them, and at 100 in a row the app is turned off only while the account keeps another way in; three notices no realm can switch off. The account API enrols and removes an app on the same logic (#1109). The reference ceremony app shows both steps with the design system (#654), the set-up\'s QR code drawn by the auth server\'s Interaction API read. The FiPA endpoint offers the `totp` step to an app that lists it (#665), and sends a set-up on to a browser. The realm\'s MFA policy (`signIn.mfa`: off, optional, required for admins or required), which the admin console edits, is read on every sign-in round and asks for the set-up of an account that needs a second factor and holds none (#696).',
  },
  {
    id: 'fipa-challenge-endpoint',
    feature: 'First-party sign-in endpoint (FiPA)',
    state: 'shipped',
    summary:
      "Built (#646): `POST /oauth/authorize-challenge`, the authorization challenge endpoint of OAuth 2.0 for First-Party Applications, experimental (ADR-017). Only an operator-flagged `native_backend` client may use it, server to server, authenticating on every request with a `private_key_jwt` assertion that carries `iat`, lives at most 60 seconds and names the end user's address in `qauth_end_user_ip`. A browser's request, an attestation header, a body that is not a form and a repeated parameter are refused, every other client is `unauthorized_client`, a CIMD client without its document being fetched, and each answer is an event. First-party backends listed in `FIRST_PARTY_BACKEND_PEERS` count under a cap of their own there and at `/oauth/token` and `/oauth/revoke`. The `auth_session` handle links a sign-in's rounds (#647): stored only as its hash, taken once per round and only by its own client, ended by a replay, a spent budget (10 rounds, 3 wrong answers per step) or a password reset, and alive at most `FIRST_PARTY_AUTH_SESSION_TTL` seconds from its first round. The rounds drive the sign-in engine (#665): round 0 checks and freezes the authorization request, the steps are negotiated from `interaction_types_supported`, each is a 403 `insufficient_authorization` with a new `auth_session`, a rejected answer adds `qauth_interaction_error`, an eager password is a code in one call, `prompt=create` registers and the reset step resets as the client's `flows` allow, and a dangerous scope, `prompt=consent`, a step the app did not list or a request that lists none continue in a browser with `redirect_to_web`, never a throttle. Every answer carries `iss` and no prose. A sign-in's code names a logout-only session of its own (`app_sign_in`), which records the sign-in; for a client that also holds the `refresh_token` grant, it starts a refresh family that ends with that session, which the app's RP-initiated logout with a still-valid ID token ends with it. With `DPOP_ENABLED` on, the sign-in, its code and the access tokens are bound to the backend's DPoP key by default (#716): every request carries a proof with a nonce of the server, another key can neither go on with the sign-in nor redeem the code, and an operator may switch it off for one client, which each boot then names, as it names every such client while `DPOP_ENABLED` is off. An end-to-end suite drives sign-up, verification, sign-in, reset and sign-out through it with no browser, the browser fallback and the abuse controls (#666); since it passes, the switch boots outside the test suites, with the experimental item's warning.",
    flag: { name: 'FIRST_PARTY_LOGIN_ENABLED', default: 'off' },
  },
  {
    id: 'security-notices',
    feature: 'Security notices by email',
    state: 'shipped',
    summary:
      "QAuth emails a person at their contact address when the password, a passkey, the authenticator app, the recovery codes, an address, a linked account or the account itself changes, when a credential is disabled after too many attempts, when a wrong second factor follows the right password, when codes are asked for past the send ceiling, when a new browser signs in (#693), and, with the Authority Tree on, when an AI agent is given access (#1688). A realm may switch off three of them, the new-device notice, the one about a new agent and the one about 100 wrong recovery codes; no setting stops the others. An account with no address has the entry in its security log alone. Each is a fixed English template drawn with the realm's logo, colours and name, whose links are built from the realm's issuer and which carries no secret except the reset link of the two notices that need one; with the account console's address set (`accounts.consoleUrl`) it links to the person's security log. The account API lists which notices an account gets.",
  },
  {
    id: 'hosted-account-pages',
    feature: 'Account self-service',
    state: 'shipped',
    summary:
      "A person manages their own account in the account console, on the account API: the sign-in methods overview and the password change under the realm's password policy (#685), passkeys (#686), the authenticator app and the recovery codes (#687), the linked upstream accounts and wallets (#1507) and the sessions, one or everywhere, which tells each relying party with a back-channel logout URI (#688). A change of a sign-in method asks for a recent sign-in with the account's strongest factor, a removal never leaves the account without a way in, and each change is a user event. Another app's account pages use the same API (#1107, #1108, #1109, #1110); an app adds a passkey through an authorization request with `qauth_action=setup_passkey` (#1108), which signs the person in on the ceremony app. An unclaimed account, a password account whose address nobody proved, binds no passkey and no authenticator app until it proves its address (#641). An app links an upstream account with `qauth_link=<type>` (#670) and a wallet with `qauth_action=link_wallet` (#1507), and lists and unlinks both through the account API; a wallet is also linked at `/interaction/v1-rc.0/wallet/link` (#620). The auth server serves no account page of its own (#709).",
  },
  {
    id: 'api-keys',
    feature: 'API keys',
    state: 'shipped',
    summary:
      'Environment-gated developer API keys (backend + portal UI), governed by the same environment-aware authorization policy rather than a standalone flag.',
  },
  {
    id: 'client-secret-rotation',
    feature: 'Client secret rotation',
    state: 'shipped',
    summary:
      "A confidential client holds one or two secrets, and either authenticates it, so a secret is rotated with no downtime (#606): add a second, move the app to it, see the old one's last use stop, retire it. Each secret is listed with its label, creation and last use, never its value or hash; a new value is shown once. A third secret, and the retirement of the only one, are refused. The developer API and the portal's Credentials section manage a developer's own clients; the admin API manages every client of a realm, where adding a secret is a security operation that runs once approved, and the admin console's Credentials tab of a client shows the same secrets component as the portal (#701). The developer API's `regenerate-secret` still replaces the secret in one step, retiring the older ones, unless its body says `retireOlder: false`; it is deprecated.",
  },
  {
    id: 'client-sessions',
    feature: "A client's sessions and refresh tokens",
    state: 'shipped',
    summary:
      "A client's live refresh families and the browser sessions signed in to it are listed, each user by an opaque id and the profile's display name, which a developer sees only when the user shared their profile with the client, never a token, a hash or an address (#625). One family is revoked, after which its refresh token answers `invalid_grant`; one session ends for that client only, which is told by back-channel logout while the user stays signed in to other clients; or all of them at once. The developer API and the portal's Sessions section manage a developer's own clients, where revoking all needs the client's `client_id` typed; the admin API manages every client of a realm, where revoking all is a security operation that runs once approved, and the admin console's Sessions tab of a client shows the same sessions component as the portal (#701).",
  },
  {
    id: 'client-sign-in-policy',
    feature: "A client's own sign-in policy",
    state: 'shipped',
    summary:
      "A client may ask more of the people who sign in to it than its realm does (#1511, ADR-020 §2 B): fewer sign-in methods, a second factor, passkey first, or a shorter time for which a sign-in counts as fresh. It is never looser: a value that asks for less than the realm's is refused, and the sign-in applies the stricter of the two at every step, so a realm tightened later still bounds the client. A browser already signed in for another client is held to it too, as is the approval of a device code; refresh tokens the client holds keep working. Admins set it through the admin API, behind its flag, on the client's page of the admin console and in the realm file: asking for more is saved at once, asking for less is a security operation with an approval.",
    flag: { name: 'ADMIN_API_ENABLED', default: 'off' },
  },
  {
    id: 'client-service-account-roles',
    feature: "Roles of a client's service account",
    state: 'shipped',
    summary:
      "A client with the `client_credentials` grant holds roles as itself (#1511, ADR-020 §2 D), and the token it obtains carries them where a role mapper of the client or of a granted scope puts them. Admins assign and remove them through the admin API, behind its flag, on the client's Roles tab of the admin console and in the realm file, each change a security operation with an approval. A client registered from its metadata document and a service account of the admin API take none.",
    flag: { name: 'ADMIN_API_ENABLED', default: 'off' },
  },
  {
    id: 'add-app-wizard',
    feature: 'Add-app wizard',
    state: 'shipped',
    summary:
      "The developer portal creates a client from what the developer is building (#603, ADR-020 §3): a web app with a backend, a single-page app, a mobile or desktop app, an MCP server, an agent or a machine client. Each answer sets the client type, its token endpoint authentication method, the form of its redirect URIs, PKCE and DPoP: a single-page app is a public client, with a note that a backend for frontend is the recommended pattern; an agent authenticates with `private_key_jwt` alone and is never offered a secret; a machine client gets `client_credentials` and no redirect URI. A browser-based app's redirect URIs are `https`: the wizard takes a loopback URL only for a development client, which the portal does not make, though the server accepts one in any environment under ADR-008's loopback carve-out and the full form registers it. The review names what the realm's admin sets, which the developer API does not: DPoP, the agent flag and the client's keys. The last step shows the client ID, its secret once when it authenticates with one, and a snippet for what was built; the full form stays for a developer who knows what they want. The wizard is a component of the design system (`@qauth-labs/ui/client-wizard`), and the admin console's client screens show the same one, offering the realm's own environments within its ceiling and the settings only an admin sets, each creation through the console's diff and step-up (#701). An MCP server's answer makes no client: it leads to the portal's resource server registration (#605).",
  },
  {
    id: 'cimd-validator',
    feature: 'CIMD validator',
    state: 'shipped',
    summary:
      "A developer checks a client's Client ID Metadata Document before an MCP client sends its URL as `client_id` (#604, ADR-020 §3): the developer portal's `/cimd` page, the developer API's `developer.cimd.validate`, the admin API's `cimd.validate` and `qauth cimd validate <url>` answer the verdict authorization would reach and every finding, grouped by severity, each with its fix. Authorization and the validator read a document through one list of rules, so they agree. The document is fetched through the egress client, never from an address that is not public, and is neither stored nor answered. The developer operation is for signed-in developers alone and limited per address and per developer. Without a server, the CLI runs the rules that need no realm's policy on its own guarded fetch, and exits 1 on an error finding.",
  },
  {
    id: 'resource-server-registration',
    feature: 'Resource server registration',
    state: 'shipped',
    summary:
      "A developer registers an MCP server, or any API that takes the realm's tokens, as a resource server (#605, ADR-020 §3): the developer portal's `/resource-servers` pages and the developer API's `developer.resourceServers.*` register one by its resource indicator, with a name and the scopes it defines, list the developer's own with their status, change their scopes and delete them; another developer's answers 404 (ADR-012). The indicator is an `https` URL with no fragment and no trailing slash (an `http` URL of a loopback host in a development realm), unique in the realm, and no audience the realm's tokens already name for a client the developer does not own; none of its scopes is one the realm already holds for someone else. While the realm's `resourceServers.approvalRequired` policy is on, as it is by default, a new resource server is pending until an admin approves it through the admin API or the admin console's queue (#705), and the developer is told by mail when it is approved or rejected; a pending, rejected or disabled resource server binds no scope and is the audience of no token, so a request that names it is refused with `invalid_target`. A server's page shows the RFC 9728 metadata it publishes and the `@qauth-labs/resource-guard` configuration that publishes it. The realm file's `resources` section holds the operator's resource servers; a developer's stays out of it.",
  },
  {
    id: 'search-and-token-inspector',
    feature: 'Search and token inspector',
    state: 'partial',
    summary:
      "One search box and a token inspector in the admin console and the developer portal (#607, ADR-020 §5 criterion 3, ADR-019 Decision 9). The admin API's `search.run` finds a realm's accounts by name or address, a session by its `sid`, and, with `clients.read`, its clients and a revoked access token by its `jti`; `tokens.inspect` reads a pasted JWT: its type, the realm key that signed it and that key's state, its claims, and whether it, its session or its key was revoked. The signature is verified against the realm's own keys and the issuer must be the realm's: any other token gets one generic answer and none of its claims. The developer API's `developer.search.run` and `developer.tokens.inspect` answer the same for the caller's own clients alone, and 404 for any other token. Inspection is limited per caller; a token is never searched, logged, stored or answered. The console's and the portal's headers carry the command palette (Ctrl+K or ⌘K, keyboard alone, grouped and announced results), with a search page that works without JavaScript and a token inspector page. Open: the Authority Tree's position and agent results in the palette and the inspector, which the Authority Tree beta fills (#723).",
  },
  {
    id: 'flow-test-console',
    feature: 'Flow test console',
    state: 'shipped',
    summary:
      "The developer portal's `/flow-test` runs the authorization code flow with PKCE against one of the developer's own clients and shows each step: the request, the realm's answer with its `state` and `iss` checks, the code exchange, and the access and ID tokens decoded in the browser, labelled as test tokens (#715, ADR-020 §3). The portal's server runs the flow and refuses a client whose effective environment the realm does not let the console run, at the start and again before the exchange: a live realm runs development and staging clients and its paired sandbox production clients too (ADR-019 Decision 11), so the console never makes a live realm's production tokens. `state` and the code verifier stay on the portal's server, a confidential client's secret is pasted for one run and kept nowhere, and the tokens reach the page once. The developer API's `developer.realm.get` reads the developer's realm, and the page's Sandbox/Live switch links to the other realm's portal.",
  },
  {
    id: 'developer-portal-sign-in',
    feature: 'Developer portal sign-in',
    state: 'shipped',
    summary:
      "The developer portal signs a developer in through the realm's `/oauth/authorize` as the system client, a `private_key_jwt` client with the `web_redirect` profile, with PKCE, `state` and `nonce`, and redeems the code with a client assertion (#710, ADR-017 phase F0). It keeps the tokens on its server, refreshes the access token there, and leaves the browser a session id alone; signing out asks the realm to revoke the refresh token and sends the browser to the realm's end-session endpoint, where the realm ends its own session. The migration runner provisions the system client with the portal's callback, sign-out page, the developer API's audience and the portal's scopes, and the portal refuses to start when the row does not take its key or list its callback. The portal has no registration page of its own: while the realm offers sign-up, its sign-in page links to the realm's hosted registration (`prompt=create`), for which the runner gives the system client the `register` flow (#711).",
  },
  {
    id: 'scripted-management-tokens',
    feature: 'Developer tokens for scripts',
    state: 'shipped',
    summary:
      "A script gets its developer token through a public client the operator lists for it in the seed manifest with the developer API's audience and `management_api_access` (#656, ADR-017 Decision 12): the code flow with PKCE at `/oauth/authorize`, the developer API's audience as the `resource`, and a loopback redirect on any port. The consent screen shows at every sign-in through the client, a remembered decision included, since any program on the machine could name a public loopback client. The developer API reads the audience; the deprecated `/api/clients` and a dynamic registration's attribution also need the flag, with every other check they make of the portal's (the developer API's audience alone, no delegated token, an enabled user and client). Only the seed manifest sets the flag: dynamic registration, a CIMD document, the developer API and the admin API's realm-file import cannot, and the database refuses it on a dynamic, CIMD, agent, developer-owned or first-party client and beside any grant but `authorization_code` and `refresh_token`.",
  },
  {
    id: 'provider-plugins',
    feature: 'First-party provider plugins',
    state: 'shipped',
    summary:
      "Sign-in presets for well-known providers, each released as a package from a repository of its own (`qauth-labs/plugin-*`, #672, #1076), on its own version line and built on the published plugin SDK; most are presets on the generic OpenID Connect client. None is on the server's first-party list, so each loads only with the plugin API on, like any package the operator installs; the _Published images_ page shows how to add one to the server image.",
    flag: { name: 'PLUGIN_API_ENABLED', default: 'off' },
  },
  {
    id: 'realm-file',
    feature: 'Realm file',
    state: 'shipped',
    summary:
      "A realm's policies, the clients its operator manages, its scope catalog (#702), its roles and groups (#1324), its token mappers (#704) and its generic identity providers (#714) as one declarative file (`urn:qauth:realm-file:v1-rc.0`), through the admin API: an export with no secret in it (#530), the dry-run plan of an import with what each change needs (#518), and the import itself (#531), each change authorized as the single operation it equals, a security change approved against the plan's digest, everything in one transaction, and a new client's secret answered once; the `qauth` command line exports, diffs and imports a realm file through the admin API, from a laptop with a service account's key or from CI with a workload token (#532); the `db:seed-oauth-clients` seed reads its manifest as a realm file and applies it through the same import on the host, recorded in the admin audit log, with `--sync` and `--dry-run` beside `--rotate` (#533); and a sandbox realm's configuration promotes to its live realm as an import whose source is the paired sandbox, each value that describes the sandbox's environment withheld unless selected, and no secret copied (#555). The admin console exports a realm's file and reviews and applies an import or a promotion (#707).",
  },
  {
    id: 'realm-lifecycle',
    feature: 'Realms and the paired sandbox',
    state: 'shipped',
    summary:
      "Operator-realm admins add, list, disable, enable and delete realms through the admin API, add and remove a realm's endpoint hosts, and create and read a live realm's paired sandbox realm (#694, ADR-019 Decisions 1 and 11). A new realm's issuer host comes from its issuer and is permanent; hosts are unique across every realm, sandbox twins included, and a wildcard is refused. Creating a realm or a sandbox and deleting a realm are security operations that need `qauth:admin:security` and an approval; a realm-local admin does none of them, and the operator realm is never disabled or deleted. In simple mode the default realm is also the operator realm, and the operator-realm split comes before any other realm: one security operation (`qauth realm split`) gives the operator realm a permanent host of its own, moves the operator flag to it, revokes the default realm's admins' grants on every realm and enrols the operator realm's first admin by a one-time URL. The admin console's Sandbox/Live switch moves an operator-realm admin between a live realm and its sandbox, and promotes the sandbox (#707). The admin console's realm screens cover the rest of the lifecycle for an operator-realm admin: the realm list with its search, a new realm, whose form says before saving that the issuer host is permanent and that its DNS and TLS are the operator's to set up, and a realm's page, which adds and removes endpoint hosts, creates the paired sandbox, disables, enables and deletes the realm behind its name typed; in simple mode they explain the split and show its command (#1505).",
    flag: { name: 'ADMIN_API_ENABLED', default: 'off' },
  },
  {
    id: 'realm-key-administration',
    feature: "A realm's keys in the admin API",
    state: 'shipped',
    summary:
      "Admins see a realm's keys through the admin API and the admin console's Keys page (#1510, ADR-019 Decision 9): by purpose, each with its state, algorithm, `kid`, dates and next planned rotation, beside the JWKS the realm serves and the hybrid-signing state, read only; never a private key. `keys.rotate` starts a key's rotation before it is due, and the next key signs only after the pre-publication window; calling it again answers the same next key. `keys.retire` retires a token-signing key that may be compromised at once: it leaves the JWKS, every token it signed is refused, and the refresh tokens and sessions it served end, with what will end said before. Both are security operations that need `qauth:admin:security` and an approval naming the key, and two admins where the realm requires them. They run on a process that holds the signer; an `admin` process without it answers 503, and the host commands stay. The KEK's rotation stays a host command.",
    flag: { name: 'ADMIN_API_ENABLED', default: 'off' },
  },
  {
    id: 'realm-sessions',
    feature: 'Realm sessions and realm-wide sign-out',
    state: 'shipped',
    summary:
      "Admins list a realm's live and ended sessions through the admin API and the admin console's Sessions page, each ended one with why it ended and where each client's back-channel logout stands, and sign the whole realm out, or everything used in it since a time (#1510, ADR-020 §3). The sign-out is a security operation that needs `qauth:admin:security` and an approval, and two admins where the realm requires them. It revokes the refresh tokens and spends the unredeemed codes at once, ends the sessions in batches with a back-channel logout to each client, and reports its progress; another process goes on with a run whose server stops. Access tokens issued before stay valid until they expire.",
    flag: { name: 'ADMIN_API_ENABLED', default: 'off' },
  },
  {
    id: 'admin-administration',
    feature: 'Admins, admin roles and service accounts',
    state: 'shipped',
    summary:
      "Admins of a realm create and delete admin accounts, grant and revoke admin roles, change an admin's credentials, and manage custom admin roles and, in the operator realm, service accounts through the admin API (#1320, ADR-019 Decision 7). Each change is a security operation that needs `qauth:admin:security` and an approval, and the self-protecting ones need a second admin wherever the realm makes any operation mandatory. An admin account has no password: it enrols a passkey at a one-time link shown once. Every answer about an admin says from when the two-admin rule lets it approve. A service account signs in with `private_key_jwt` from public keys only. The host's `break-glass` and `service-accounts` commands write through the same database functions. The admin console's admins, admin roles and service accounts screens make each of these changes through its diff and the step-up, and show from when each admin may approve (#679). An admin, who has no password and so no sign-in address, adds or changes their own contact address in the account console with a code mailed to it, as any person does: the change takes that admin alone, who then approves nothing for 7 days (#690).",
    flag: { name: 'ADMIN_API_ENABLED', default: 'off' },
  },
  {
    id: 'admin-user-accounts',
    feature: 'User accounts in the admin API',
    state: 'shipped',
    summary:
      "Admins list, search and read a realm's accounts, create one by invitation, edit its names, and disable and enable it through the admin API (#1322, ADR-020 §3). The list is realm-scoped, newest first and paged by cursor, filtered by attribute, switch, role, credential type, creation and last sign-in; an account shows its credentials without a secret and its invitation without its link. No admin sets a password: an invited account has no credential, and one set-up link goes to its contact address alone, its token kept only as a hash and in no answer, event or log. Disabling ends the account's sessions, refresh tokens and codes in the same transaction; enabling it is a security operation that needs `users.security` and an approval. A service account's account, and an admin's switch, are refused. They also send a set-up or reset link to the account's contact address, copy a one-time link answered once, change its address, and remove its passkeys, authenticator app, recovery codes and upstream or wallet links (#1323): each but the send is a security operation, each tells the account, and an admin's account is refused. The set-up link opens a hosted page where the person sets the account's password or passkey; opening it spends nothing, and a mailed link proves the address (#1388). They link an enterprise ID-JAG subject (issuer and `sub`) to an account, one at a time or many as one import under one approval, and unlink it: the one link an admin makes, refused for an issuer `ID_JAG_TRUSTED_ISSUERS` does not list, so the `jwt-bearer` grant redeems that subject's assertions for the account (#432, ADR-011 gate 14). The admin console's users screens list, search and filter a realm's accounts, invite one, edit its names, switch it off and on and delete it behind a typed confirmation, each change through its diff (#681); an account's credentials tab removes and unlinks its credentials behind a confirmation, mails or copies its link, changes its address and links an enterprise subject, through the same diff and step-up (#682). The admin API lists an account's sessions, consents and linked upstream and wallet accounts, ends one session or revokes one consent (writes), signs the account out everywhere (a security operation with an approval), each ending session telling the apps it signed in to by back-channel logout, and exports one account's data as JSON that holds no password hash, one-time password secret or key; the console's account page shows them on its Sessions, Consents and Linked accounts tabs, each app named by what the server verified, and downloads the export from its overview (#699). Admins require of an account a new password, an authenticator app or a passkey at its next sign-in, and clear one an admin asked for, as writes; a job asks one of every member of a group, idempotent, with its progress and result readable; who asked and when are stored with each action. The sign-in asks for the set-up after every factor and before the optional passkey offer, never a code in its place, and clears an action once met. The console's account page has a Required actions tab and a group's page a bulk dialog with the job's progress (#700).",
    flag: { name: 'ADMIN_API_ENABLED', default: 'off' },
  },
  {
    id: 'user-import',
    feature: 'User import from another identity provider',
    state: 'shipped',
    summary:
      "An operator moves accounts in from another identity provider with `db:import-users` (#648, ADR-017 Decision 12), on a host that holds the database credentials. It takes over Argon2id and PBKDF2 hashes, so people sign in with the password they already have; a record with any other hash is listed in the report, and that person signs in through upstream OpenID Connect. The first sign-in replaces a PBKDF2 hash, or an Argon2id one below the server's cost, with Argon2id at that cost and is recorded as `user.password_rehashed`; the admin API says which accounts still hold a PBKDF2 one, and `--retire-imported-hashes` replaces those with hashes no password matches, so their owners reset (#1342). An address counts as verified only when the source proved the account's identity. A record may name the UUID the account keeps as its `sub`, so an app changes the issuer alone, the person's names, and that the account is disabled (#1341). It may also carry an authenticator app's key, sealed with the server's own, identities at the realm's upstream providers, with which a person without a password signs in, required actions, roles, groups and profile values (#1343); what the realm has no place for is left out and listed in the report, and the roles and groups of each batch are counted in an `admin.access_imported` event. The report maps the source subject of each imported account to its `sub`, each account is recorded as `user.imported`, `--dry-run` writes nothing to the database, and one import runs in a realm at a time. A rerun changes no account and skips a record whose account still holds its address; an account that was deleted or changed its address is recognised only by its source subject, for as long as the realm keeps its admin events.",
  },
  {
    id: 'admin-roles-groups',
    feature: 'Roles and groups',
    state: 'shipped',
    summary:
      "Admins manage a realm's roles and flat groups through the admin API (#1324, ADR-020 §2 D): realm roles and client roles, groups with attributes, the roles they carry and default groups that every new account joins, and which account holds a role or belongs to a group. Creating a role is a write; renaming or deleting a role, giving or taking one, and every group change are security operations with an approval. No role or group nests another. The realm file holds the roles and groups, never who holds or belongs to one, and imports, exports and diffs them. A read answers an account's groups and every role it holds. The admin console lists and edits roles and groups, the roles a group carries and its members with a member picker, and shows on an account's Roles and Groups tabs what it holds and how, each change through its diff and the step-up (#683). Role and group mappers carry them into tokens (#703). A client holds roles as itself too (#1511).",
    flag: { name: 'ADMIN_API_ENABLED', default: 'off' },
  },
  {
    id: 'user-profile-schema',
    feature: 'User profile schema',
    state: 'shipped',
    summary:
      "A realm defines the fields its accounts have beyond their identifiers, as the `userProfile` group of its policies (#697, ADR-020 §2 E): each field has a name, a label, help text, a type (text, date or a choice of options), validators (length, mail address, web address, date range, options), whether it is required, and who edits it, the person or an admin. No field may take the name of a claim the server sets, such as `sub` or `email`. One check of a value, which reads the schema, serves the server and the consoles alike. Values are stored as `user_attributes` rows, `self_reported` for the person, `admin_reported` for an admin and `imported` for one a user import brought (#1343), until somebody edits it, never verified; a value reaches a token only through an attribute mapper the realm attaches (#703), but for the person's display name: a new realm starts with the field `name`, optional and the person's to edit, whose value is the `name` claim under the `profile` scope, before the first and last name an admin or an import gave (#1094). The admin console's user profile screen edits the schema, tries a value against a field before it is saved and asks before it removes a field accounts hold values of; removing one deletes no value. An admin edits the fields an admin edits on an account's page, through `users.update`, and never one the person edits. The hosted pages ask the person for theirs (#1506): at sign-up, at the first sign-in through an upstream provider, with what it sent shown, once at a sign-in while a required field has no value, and when an admin asks with the required action `complete_profile`; the first-party login endpoint sends the app to the browser for it, and a wallet sign-in does not ask. The account console's profile page shows a person every field and lets them edit theirs, through the account API's `account.profile.get` and `account.profile.update`; a value the server verified, an admin's field and every claim the server sets are refused (#698). The realm file carries the schema.",
    flag: { name: 'ADMIN_API_ENABLED', default: 'off' },
  },
  {
    id: 'token-mappers',
    feature: 'Token mappers',
    state: 'shipped',
    summary:
      "A realm turns an account's data into the claims of its tokens with mappers (#703, ADR-020 §2 E), attached to a client, for every token of the client, or to a scope of its catalog, for a token that scope was granted to. Five types: an attribute of the realm's user profile schema to a claim, with a fixed transform (trim, lower case, upper case, first item); the account's realm roles or one client's roles to a claim; its groups to a claim; a constant JSON value; and an audience mapper, which adds a resource the realm registered and approved to the access token's `aud` when the request named no resource, and which the consent step lists. Each claim mapper names the tokens it writes to: the access token, the ID token, the userinfo response. A mapper never writes a claim the server sets itself (`sub`, `email`, `sid`, `aud` and the rest), checked when it is saved and again each time it applies, and never replaces one the server set; no mapper output is used to find an account. There are no script mappers. The mapper language is a library the identity-provider mappers share. Admins list, add, change and remove mappers through the admin API, behind its flag, each change a security operation with an approval, and dry-run one for an account, which answers claims and never a token (#704); the admin console edits them on a client's and a scope's Mappers tab and refuses a reserved claim before it calls the API, and the realm file holds them in its `mappers` section.",
    flag: { name: 'ADMIN_API_ENABLED', default: 'off' },
  },
  {
    id: 'scope-catalog',
    feature: 'Scope catalog',
    state: 'shipped',
    summary:
      "Each realm holds its scopes in a catalog (#702, ADR-020 §3): each scope's value, its consent text by locale with English as the fallback, whether it is sensitive, and the clients it is open to. Every realm holds the system scopes (`openid`, `profile`, `email`, `offline_access` and the `agent:*` scopes), which keep their meaning and are never removed; only their text changes. The catalog narrows a client's own scope list, and a registered resource's grant of a scope it also holds, and never widens either, at the authorization endpoint, the device grant and every grant of the token endpoint; this rule is always on. Discovery's `scopes_supported` (the system scopes and those open to any client), the consent page and the Interaction API's consent step read it. Admins list, add, change and remove scopes through the admin API, behind its flag, each change a security operation with an approval, and in the admin console; the realm file holds the catalog and imports, exports and diffs it. Scopes are matched exactly: there are no parameterized scopes.",
    flag: { name: 'ADMIN_API_ENABLED', default: 'off' },
  },
  {
    id: 'node-sdk',
    feature: 'Node SDK',
    state: 'shipped',
    summary:
      '`@qauth-labs/node` signs users in to a server-side app or a backend for frontend (ADR-018 §6, #598): redirect login with PKCE S256, `state` and `nonce`, a single-use pending login bound to the browser by a cookie, the `iss` response parameter checked against the pinned issuer, the ID token validated (signature, `iss`, `aud`, `azp`, `exp`, `nonce`, and `auth_time` when `max_age` was sent), and the code redeemed with `client_secret_basic`, `client_secret_post`, `private_key_jwt` or PKCE alone. Its server-side sessions (#676) keep the tokens in a store, in memory or on Redis, behind an opaque `__Host-` cookie whose id changes at every sign-in; refresh the access token once at a time per session, across instances too; sign out with revocation and RP-initiated logout; end sessions by `sid` on a back-channel logout token; exchange tokens (RFC 8693) with typed errors; and bind tokens to a DPoP key per session. It depends on `jose` alone, works on Web `Request` and `Response`, has Fastify and Express adapters, and passes the shared client vectors. Its `/first-party` subpath (#717) is experimental, outside the stability promise: it signs users in on a native app’s own screens through the app’s backend, at the authorization challenge endpoint, which is off by default.',
  },
  {
    id: 'admin-sdk',
    feature: 'Admin SDK',
    state: 'shipped',
    summary:
      "`@qauth-labs/admin` is a typed client of the admin API (ADR-018 §6, ADR-019 Decision 7, #669), for scripts and CI jobs that act as a service account. Its operations, requests and answers are generated from the admin API's OpenAPI document, and CI fails while the committed client differs from it. It signs in by `private_key_jwt` or by exchanging a CI workload token (RFC 8693), binds every token to a DPoP key it holds and sends a fresh proof with each call, pages through lists, and throws typed errors with the trace id and no token or proof in them. A security operation held for a human answers `pendingApproval`, and `waitForApproval` waits until a human approves it, or rejects with a typed error at its timeout. It depends on `jose` alone, carries QAuth's version, and passes the shared client assertion and DPoP proof vectors. It needs a server whose admin API is on (`ADMIN_API_ENABLED`).",
    flag: { name: 'ADMIN_API_ENABLED', default: 'off' },
  },
  {
    id: 'resource-guard-dpop',
    feature: 'DPoP-bound tokens at resource servers',
    state: 'shipped',
    summary:
      "`@qauth-labs/resource-guard` accepts DPoP-bound access tokens (RFC 9449, #667) once its `dpop` option is `accept` or `required`: a token bound to a key (`cnf.jkt`) comes under the `DPoP` scheme with a proof the guard verifies by its own verifier, which passes the shared proof vectors as the server's does, and a bound token sent as `Bearer` is refused. A replayed proof is refused by a replay store, in memory by default and shared through Redis across instances, and a resource may require a nonce of its own. The challenges name both schemes, and the resource's metadata the proof algorithms. A validated token carries its `act` chain as a list of actors, the current one first, refused past four actors or `maxActDepth`, or at all with `allowDelegation: false`. `off`, the default, keeps refusing every bound token, and a certificate-bound token is refused in every mode.",
  },
  {
    id: 'admin-console',
    feature: 'Admin console',
    state: 'shipped',
    summary:
      "The design-system admin console and the admin API operations its screens need. Admins sign in through the operator realm with a passkey; the console keeps their DPoP-bound tokens on its server and the browser holds a session id alone. The shell with its navigation and an operator admin's realm selector, the server info screen (`serverInfo.get`, operator-realm admins alone) and the step-up function that files a security operation's approval and retries it once approved ship (#677), and so do the components its settings screens are built from: a setting with its explanation, docs link and default mark, the diff of a change before its save, the step-up dialog with a note to the approvers, a typed confirmation, a data table, tabs and a key-value list, each masking secrets (#678). The admins, admin roles and service accounts screens ship: a realm's admins with from when each may approve, the custom role editor with its permission picker, and the service accounts with their public keys and the workload issuers, each change through its diff and the step-up (#679). The approvals inbox ships, with an admin's own requests and those waiting for their approval, each with why they may not approve it, and so does the two-admin rule screen, which edits the operations a second admin must approve; both warn when fewer than two admins may approve (#680). The users screens ship: a realm's accounts with a search box and filters that work without JavaScript, the invitation, which creates an account with no password and mails one set-up link to the address given, and an account's page with its sign-in methods, attributes, the enabled switch and a deletion behind a typed confirmation (#681). The realm settings screens ship: sign-up and the verified-account requirement, the session and token lifetimes (refresh-token rotation is always on, not a setting), the mail transport and sender, whose every change is a security operation and whose SMTP password is write-only, event retention (admin events at least 90 days), the brand (a logo for light and dark mode, which the server re-encodes, colours refused under 4.5:1 contrast, a font from a safe list, strings by locale, footer links and dark mode), string overrides by locale, and the fixed security headers, read-only; the realm mail reads the brand's light logo, light colours, name and footer (#693), and the sign-in pages show the brand and the overrides, and the account console the overrides, from the next page after a save; the reference pages do not apply a background colour or another font yet, and an override never shows on the consent, sign-out or approval page (#695, #1599). The sign-in policy screens ship: the sign-in methods, passkey-first, the MFA policy and the step-up window, which every sign-in follows from its next step (#1504), with a warning before a save that turns a method off about who can no longer sign in; the password policy (at least 8 characters, 15 by default, no composition rule and no expiry, and the breach list); how strict the realm's password failure ladder is, from 1 to 5 wrong passwords before the wait and from 15 minutes to a day for the longest wait (#1603), and the bot challenge; the environment ceiling; and self-registration, with the dynamic-registration switch, its scope ceiling and the CIMD allowed and denied domains, stored on the realm. The passkey relying party, the authenticator app values, the floor, the failure ladder and the bot challenge provider show read-only. Tightening any of them saves at once; loosening one is a security operation (#696). The user profile screen ships: the realm's profile fields, each with its type, validators, whether it is required and who edits it, a value tried against a field before it is saved, and a question before a field accounts hold values of is removed; an account's page edits the fields an admin edits (#697). The event viewers ship: a realm's user events, filtered by user, client, IP address, type and days, and its admin events, filtered by the admin who acted, the target, the type and days, each type shown by its readable title beside the raw type, an event opened in a detail drawer, an admin change with its diff, every secret masked, and its approvals, and the realm's retention with the oldest event it holds; nothing on them changes or deletes an event (#706). The realm file screens ship: the export, which downloads the realm's file and says what it leaves out, and the review of an import before it runs, each change with which way it moves, its class and the permissions it needs, deletions apart and only on a prune, and the secrets to set linked to their screen; Apply runs through the step-up, bound to the plan's digest, and a plan of writes alone applies at once. The Sandbox/Live switch moves between a live realm and its paired sandbox, and Promote to live opens the same review for the sandbox, each value that describes its environment unselected until the admin selects it (#707). The search box ships in the header, with a search page, and so does the token inspector (#607). The client screens ship: a realm's clients with a search box and filters by kind and status that work without JavaScript, and an empty realm's next step with a copyable snippet; the add-app wizard and the full form; and a client's page with its settings (token lifetimes no longer than the realm's, checked in the form), its access (redirect and post-logout URIs, grants, the device grant only when the server advertises it, first-party trust, scopes and DPoP), its credentials (secrets rotated two at a time, or its `private_key_jwt` keys or `jwks_uri`), its sessions and refresh tokens, its roles, and its suspension and deletion behind a typed confirmation. Each security change shows its diff and goes through the step-up; the effective environment shown is the stricter of the client's and the realm's ceiling; and a client registered from its metadata document is read-only, with a link to that document. The page also sets a client's own sign-in policy, never looser than the realm's, uploads its logo, which shows on that page alone, and assigns the roles its service account holds, which a role mapper puts in its `client_credentials` tokens (#1511). The admin API does not hold PAR and JAR requirements yet, so the page says so (#701). The resource server screens ship: a realm's resource servers, led by the queue of those waiting for an admin and filtered by status, and a resource server's page, which approves, rejects, disables or approves again, changes its name, its scopes and who may ask for them, and deletes it, each through its diff and the step-up, the developer told by mail of an approval or a rejection; and the approval setting's own page, where turning approval off is a loosening (#705). The identity provider screens ship: a realm's providers in the order of the sign-in page, a new one with the redirect URI to register at it, a provider's page with its settings, its test, its mappers, its switch and its deletion, and the installed plugins (#714). The realm screens ship, for operator-realm admins alone: the realm list, a new realm, and a realm's page with its hosts, its paired sandbox, disable, enable and delete (#1505). The webhook screens ship: a realm's webhooks with the last result of each, a new one with its event types picked from the published catalog, and a webhook's page with its settings, a test event and its answer, its signing secret, shown once, with how long the old one stays valid, its deletion, and its delivery history, filtered by result and event type, from which a finished delivery is sent again (#1509). The keys and realm sessions screens ship: a realm's keys by purpose with a JWKS preview and the hybrid-signing state, a key's page with its rotation and its emergency retirement, which says what it ends first, and the live and ended sessions with each back-channel logout's delivery, where the whole realm is signed out behind a typed confirmation and its progress is followed (#1510).",
    flag: { name: 'ADMIN_API_ENABLED', default: 'off' },
  },
  {
    id: 'account-console',
    feature: 'Account console',
    state: 'shipped',
    summary:
      "The design-system account console, phone first, where a person manages their own account through the account API. It signs the person in through the realm's `/oauth/authorize` as a `private_key_jwt` client with the `web_redirect` profile, keeps the tokens on its server and leaves the browser a session id alone; it signs out through the end-session endpoint, revoking the refresh token. The shell with its navigation, dark mode, the sections' loading and error states, the re-authentication the account API asks of a change, and the migration runner's provisioning of its client ship (#684). The sign-in and security section ships: every way the person signs in, each with its status and an action, a passkey suggested where the realm offers them, and the password change, with the realm's length rule shown first and each reason a refused password was refused said under its field; a change signs the person out everywhere else, and the console signs in again through the realm's session (#685). The sessions section ships: where the person is signed in, each session with its device, its approximate location from the server's offline location database (or Unknown), when it signed in and when it was last active, this browser's marked; one session ended at once; and sign out everywhere, behind a confirmation dialog that can keep this browser, which ends every session and every app's renewals, but not those of an AI agent in an Authority Tree (#1726), with no fresh sign-in asked (#688). The passkeys section ships: each passkey with its name, whether it syncs, where it is kept, when it was added and last used; add through the realm's passkey set-up (`qauth_action=setup_passkey`), which shows the first recovery codes with an account's first factor and refuses an unclaimed account; rename after a recent sign-in with the strongest factor; and remove behind a confirmation dialog, never the account's last way in (#686). The authenticator app and recovery codes ship: an app is set up after a recent sign-in with the strongest factor, from a QR code the console draws or its key as text, and bound only once its first code is checked, with the account's first recovery codes shown once when it is its first factor; it is removed behind a confirmation dialog, never as the last second factor the realm requires; and the recovery codes page says how many are left and when they were made, and makes a new set behind a confirmation dialog, shown once, every code of the old set stopping at once (#687). The linked sign-ins ship: the accounts at the realm's upstream providers and the wallets that sign the person in, each account with its provider and what identifies it there when the server keeps it, each wallet with the credential it presented and its issuer, and when it was linked; another is linked through the realm (`qauth_link`, and `qauth_action=link_wallet` while wallet sign-in is on), which signs the person in again; and one is removed behind a confirmation dialog after a recent sign-in with the strongest factor, never the account's last way in; a provider shows the first letter of its name until it has an icon (#1507). The security log ships: the person's own sign-ins, new devices, wrong authenticator codes after a right password, ended sessions and security changes from the realm's user event window (90 days by default), each with its device, approximate location and app, never the address, filtered by kind and a page at a time; every browser sign-in recognises the browser by a signed device cookie whose id the account keeps only hashed, and a browser it has not seen is a new device; “This wasn’t me” on a sign-in, behind a confirmation dialog, ends its session and refresh tokens and makes the next sign-in on the sign-in engine's pages ask for a new password (#689). The addresses ship: the profile shows the address the person signs in with and their contact address, and a change, after a recent sign-in with the strongest factor, sends an 8-digit code to the new address alone, the old address shown until the code is checked; a new address that is another account's is answered as a free one is, and that account's owner is told instead of sent a code; once the code is checked the new sign-in address replaces the old one, every other session and every app's renewals end, and the old address is told; an account without a password adds or changes a contact address the same way, which is no identifier and ends no session, and a set-up or reset link an admin sent to the old address stops; a realm may keep sign-in address changes for an admin (`accounts.allowIdentifierChange`) (#690). The profile ships: the fields of the realm's user profile schema, the person's own as a form with each field's rule and what is wrong with a value said under it, the page saying what is saved and the browser asking before it goes with unsaved changes; an admin's fields, verified values and the person's groups read only; and a language picker once the console has more than one language (#698). The connected apps section ships: the apps the person let use their account, each led by what the server verified, its domain or “Unverified app”, then the name it gave itself marked as such, what it may do and when it was last allowed; an app's access is removed behind a confirmation dialog, with no fresh sign-in asked, which ends the consent and the app's refresh tokens at once (#691). Account deletion ships: a page says what goes with the account, for a developer its apps and API keys too, and what stays; the person types a word, confirms in a dialog and signs in again with the strongest factor when their sign-in is not recent; the account, its sessions, consents, credentials and refresh tokens go at once, each app is told by its back-channel logout, audit records stay, a last mail goes to the account's address and the browser ends signed out; a realm may keep deletions for an admin (`accounts.allowSelfDeletion`), and an account that holds an admin role is always an admin's to delete (#692). A signed-in person's page shows the realm's own text for a message an admin overrode, and QAuth's where the text cannot be formatted (#1599).",
  },
  {
    id: 'my-number-card',
    feature: 'My Number Card sign-in',
    state: 'planned',
    summary:
      "Sign-in with Japan's My Number Card through the Digital Agency's authentication app, as a first-party provider plugin. Open: the plugin (#673) and the API access it needs (#594).",
  },
  {
    id: 'authority-tree',
    feature: 'Authority Tree',
    state: 'planned',
    summary:
      'Delegation between agents as a tree that starts at a person’s consent (ADR-014): every token of the tree names its root, a child never holds more than its parent, and ending a node ends everything under it. The switch is in place, with the report of the clients it would stop (`qauth realm check-authority-tree`). Behind it so far: an agent type authenticates by a strict client assertion alone, uses only the grants of a tree and proves a DPoP key at each token request, and its tokens are bound to that key but for one it narrows to a single resource of `AGENT_BEARER_LEAF_RESOURCES` (#1691); the account’s owner is told by mail of each agent’s approval (#1688); the access tokens of an agent’s approval carry one `tree_id` through refresh and exchange, and a refresh issues no audience added since the approval (#1679); the tokens of the approval itself and of its refreshes name in their audience the agent types an operator lets that agent start, as the consent screen showed them (#1687); and a token exchange gives an agent only scopes it is registered for. Each token of a tree has one row in a ledger, and a token whose row cannot be written is not handed out (#1686). Introspection answers a token of a tree with its place in the tree and the tokens it comes from, and one whose row is revoked or missing as inactive (#1690); a node of the tree that proves itself also sees the key and the scope of each of those tokens (#1724). An agent type says in `authorization_details` what it asks to do and where; the person sees it all on the consent screen, and the tokens, the ledger and introspection carry it (#1695). It may ask only for what an operator registered its type for, which is nothing until they do (#1701). The consent screen shows the whole tree an approval starts, with a code to compare with the agent’s session, and asks again when it changed while the person read (#1714). An agent starts another of the types an operator lets it start, under a key of that one’s own, with a statement it signs; a tree goes four agents deep and has at most `AGENT_TREE_MAX_LIVE_NODES` live nodes (#1694). An access token of a tree lives at most 300 seconds, 900 in development, and shorter for a resource that `AGENT_RESOURCE_REVOCATION_WINDOWS` lists (#1703). The `act` of every token of a tree names the agents it came through, from the one the person approved on; an agent that narrows its own token, at most eight times in a row, adds none, and neither does one that starts an agent of its own type (#1700). An agent names in the statement by which it starts another, and in each exchange of its own token, what the new token may do: a part of what its own may, within what the type is registered for. A token it names nothing for has no `authorization_details`, and still has its scopes (#1710). A token of a tree manages nothing: the account, developer and admin APIs refuse it. A verified account keeps agents of its own through the account API, each with a handle and a root ceiling that only shrinks, and is not deleted while it owns one (#1664); no tree names such an agent yet. A client that revokes an access token of a tree ends its node with every node below it, and with the root’s node the whole tree and its refresh token (#1702). A node ends itself or one below it by the `jti` of a token, and the root its tree by `tree_id`, with a client assertion, a token of its own and a proof of its key (#1712). A person sees in the account API every session of an agent that acts for them, and ends one, or a part of it (#1713), or all of them with one call that no rate limit refuses, after which no older code or token of an agent starts another (#1727). No page shows them yet. A tree ends with the refresh token of the agent the person approved, whatever revokes that one: a withdrawn consent, a replay, a changed password, an admin’s sign-out, a disabled account, a suspended client (#1711). A client that is deleted, suspended or given a lower agent mode loses its nodes in every tree at once, each with what it started, and a deleted account its trees (#1725). A person who signs out keeps their agents (#1726). The agent the person approved may send a refresh token once more within a minute, under the same key, when the answer was lost and nothing came of it (#1729). A receiver of shared signals hears of every end of a tree or a node as `session-revoked`, within about two seconds (#1736). Open: the rest of the tree (#718).',
    flag: { name: 'AUTHORITY_TREE_ENABLED', default: 'off' },
  },
  {
    id: 'account-operation-approval',
    feature: 'Passkey approval of an account operation',
    state: 'partial',
    summary:
      'Built (#1665): an operation of the account API can ask for the person’s passkey approval of that exact call, and its contract says so in `x-qauth-approval`. The caller files the approval, the person approves or declines it on QAuth’s own page, and the repeated call uses it once, within five minutes. Only a verified account files and answers one, and no password, one-time code, recovery code, admin or agent can approve. The account console runs the whole round by itself. No operation asks for one yet. Open: the first one, which raises an agent’s root ceiling (#1723).',
    flag: { name: 'AUTHORITY_TREE_ENABLED', default: 'off' },
  },
  {
    id: 'openid-certification',
    feature: 'OpenID Foundation certification',
    state: 'planned',
    summary:
      'OpenID Provider certification before 1.0. Open: the certification account and the test plans (#744).',
  },
  {
    id: 'keycloak-migration',
    feature: 'Migration from Keycloak',
    state: 'shipped',
    summary:
      "Moving a realm over from another identity server, for example Keycloak 24 to 26. `qauth migrate keycloak` reads a realm export offline, writes a realm file with the realm's policies, clients, roles and groups, and reports what became of every element of the export, naming each secret and copying none (#1337, #1338); it converts the client scopes and the protocol mappers too (#1340), and the OpenID Connect identity providers with their mappers (#1339). It writes the people as a file for `db:import-users`, each with the id they had and the hash of their password (#1341); the import takes over PBKDF2 hashes too, and a first sign-in replaces them (#1342). Each person's authenticator app, links to identity providers, required actions, roles, groups and attributes come with their record (#1343). An end-to-end test runs the whole route on the export of a real Keycloak 26 realm (#1344). The guide, Migrating from Keycloak, has every step (#1345).",
  },
];
