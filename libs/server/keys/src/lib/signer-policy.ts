import type { SignerOperation } from './signer';
import { JWS_TYPS, type JwsTyp } from './signer-typ';

/**
 * Who may call which signer operation (ADR-019 Decision 9, issue #464).
 *
 * Every call to the signer names the role it is made for. In a single
 * deployment the code that calls it says so; the remote signer (#497) takes
 * the role from the caller's client certificate instead, and never accepts
 * `local` from a peer.
 */

/**
 * The roles that call the signer.
 *
 * - `local` — a caller inside the signer's own process. In a single deployment
 *   every role shares one process and one trust domain (ADR-019 Decision 9),
 *   so `local` may call every operation.
 * - `web` — the browser-facing role: authorize, the ceremony UI, end-session.
 * - `api` — the API role: token, introspection, revocation, userinfo.
 * - `delivery` — the role that sends events and webhooks (ADR-019 Decision 8).
 * - `admin` — the admin API.
 *
 * The names follow the deployment roles of `SERVICE_ROLES` (#495); `signer`
 * itself never calls the signer.
 */
export const SIGNER_CALLERS = Object.freeze([
  'local',
  'web',
  'api',
  'delivery',
  'admin',
] as const);

/** A role that calls the signer. See {@link SIGNER_CALLERS}. */
export type SignerCaller = (typeof SIGNER_CALLERS)[number];

/** What one role may call. */
export interface SignerGrant {
  /**
   * The token types the role may sign through `signJws`. Each type belongs to
   * one purpose (`JWS_TYP_BY_PURPOSE`), so the grant names the key and the
   * kind of token together: `delivery` may have a logout token signed with
   * the token key, and no access token or ID token (#624).
   */
  readonly signJws: readonly JwsTyp[];
  readonly signHybrid: boolean;
  readonly signWebhook: boolean;
  readonly signClientAssertion: boolean;
  readonly signRequestObject: boolean;
  readonly getCookieSecrets: boolean;
  /** A key derived from the cookie secret for a digest, which makes no cookie (#497). */
  readonly getCookieDerivedKey: boolean;
  /** Checking a cookie's MAC with the cookie key, which hands out no key (#497). */
  readonly verifyCookieMac: boolean;
  /**
   * `true`: with any `context`. A list: only with a `context` that starts with
   * one of these prefixes, so a role that stores one kind of secret cannot
   * make ciphertexts for the others.
   */
  readonly encrypt: boolean | readonly string[];
  /**
   * `true`: any `data_at_rest` ciphertext. A list: only ciphertexts whose
   * `context` starts with one of these prefixes, so a role that needs one kind
   * of stored secret cannot decrypt the others.
   */
  readonly decrypt: boolean | readonly string[];
  readonly getVerificationKeys: boolean;
  readonly getJwks: boolean;
  readonly getUpstreamJwks: boolean;
}

/** Public keys only: what every role may read. */
const PUBLIC_READS = {
  getVerificationKeys: true,
  getJwks: true,
  getUpstreamJwks: true,
} as const;

/**
 * The `context` prefix of a secret a delivery destination stores, such as an
 * SSF receiver's `Authorization` header (#410): the only `data_at_rest`
 * ciphertexts the `delivery` role may decrypt. Any other stored secret must
 * use a context outside it.
 */
export const DELIVERY_SECRET_CONTEXT_PREFIX = 'delivery:';

/**
 * The `context` prefix of a realm's mail transport secret, the SMTP password
 * or the Resend API key (`realm_secrets:mail.<field>`, #529): one of the two
 * kinds of `data_at_rest` ciphertext the `api` role may decrypt, for the
 * realm's mail sender. `@qauth-labs/server-realm-policy` makes the context
 * (`realmSecretContext`); this library may not import it, so both pin the
 * string in their tests.
 */
export const REALM_MAIL_SECRET_CONTEXT_PREFIX = 'realm_secrets:mail.';

/**
 * The `context` prefix of an upstream OpenID Provider's client secret
 * (`upstream-oidc:client-secret:<realm id>:<provider type>:<destination>`,
 * #601): another kind of `data_at_rest` ciphertext the `api` role may
 * decrypt, so the host can open a provider's stored config for the code
 * exchange, as it already signs that provider's client assertions (#547).
 * `@qauth-labs/server-upstream-oidc` builds its contexts from this constant.
 */
export const UPSTREAM_CLIENT_SECRET_CONTEXT_PREFIX =
  'upstream-oidc:client-secret:';

/**
 * The `context` prefix of an AuthMethod plugin's secret config member
 * (`auth-method-plugin:<plugin id>:<package>:<type>:<path>`, #600, #949): the third kind of
 * `data_at_rest` ciphertext the `api` role may decrypt, so the host can open a
 * realm's plugin config for the plugin's context, which signs that plugin's
 * client assertions as `api` too. The auth server builds its contexts from
 * this constant (`authMethodPluginSecretContext`).
 */
export const AUTH_METHOD_PLUGIN_SECRET_CONTEXT_PREFIX = 'auth-method-plugin:';

/**
 * The `context` prefix of an OID4VP request state's ephemeral response key
 * (`oid4vp-response-key:<kid>`, #546): the private half of the per-request
 * ECDH-ES pair a wallet encrypts its response to (HAIP 1.0 §5), sealed with
 * the realm's `data_at_rest` key in `oid4vp_request_states`. The `web` role,
 * which serves the wallet sign-in pages and mints the pair, may encrypt only
 * with this prefix; the `api` role, which serves `/oid4vp/response` and opens
 * the key, may decrypt it. The auth server builds its contexts from this
 * constant.
 */
export const OID4VP_RESPONSE_KEY_CONTEXT_PREFIX = 'oid4vp-response-key:';

/**
 * The `context` prefix of a TOTP secret (`totp-secret:<realm id>:<user id>`,
 * #653): the shared secret of an account's authenticator app, sealed with the
 * realm's `data_at_rest` key in `user_credentials` (ADR-017 Decision 8). It
 * is reversible by design, as RFC 6238 needs it in clear to check a code.
 * The sign-in engine seals a new one at its set-up and opens it for each
 * code; it runs where the `api` role's mail sender does, so it calls as
 * `api`, which may decrypt this prefix and no other role. The auth server
 * builds its contexts from this constant (`totpSecretContext`).
 */
export const TOTP_SECRET_CONTEXT_PREFIX = 'totp-secret:';

/**
 * The `context` prefix of a new recovery-code set's codes
 * (`recovery-codes:<realm id>:<user id>`, #1869): the codes of the
 * `recovery_codes` step, sealed with the realm's `data_at_rest` key in the
 * interaction record until the one read that shows them (ADR-017 Decision 8).
 * The `web` role serves the Interaction API, which writes the record and
 * shows the codes, so it alone seals and opens them. The auth server builds
 * its contexts from this constant (`recoveryCodesContext`).
 */
export const RECOVERY_CODES_CONTEXT_PREFIX = 'recovery-codes:';

/**
 * The `context` prefix of a value sealed for one secret member of one admin
 * operation (`admin-sealed-value:<operation id>:<member>`, #984): a secret a
 * security operation's request carries, encrypted with the realm's
 * `data_at_rest` key before the request is filed, so the approval that binds
 * the request never holds it in the clear. The `admin` role seals such a value
 * (`secrets.seal`) and opens it in the handler of the operation it was sealed
 * for, and encrypts and decrypts nothing else but the cursor of the events
 * read (`admin-sealed-value:events.list:cursor`, #1868), which that role alone
 * answers and reads back. The auth server builds its contexts from this
 * constant (`sealedValueContext`, `EVENT_CURSOR_CONTEXT`).
 */
export const ADMIN_SEALED_VALUE_CONTEXT_PREFIX = 'admin-sealed-value:';
const NOTHING_ELSE = {
  signJws: [],
  signHybrid: false,
  signWebhook: false,
  signClientAssertion: false,
  signRequestObject: false,
  getCookieSecrets: false,
  getCookieDerivedKey: false,
  verifyCookieMac: false,
  encrypt: false,
  decrypt: false,
} as const;

/**
 * The policy table: what each role may call.
 *
 * - `web` gets the cookie HMAC secrets, the one secret ADR-019 Decision 9 hands
 *   to a role outside the signer, and the keys derived from them for its
 *   digests (`getCookieDerivedKey`, #497). It never signs a token. It serves the wallet
 *   sign-in pages, so it signs OID4VP request objects with the
 *   `oid4vp_request_signing` key and seals each request's ephemeral response
 *   key with the `data_at_rest` key (#546). It serves the sign-in itself (the
 *   Interaction API, the hosted pages, the upstream and plugin sign-ins), so
 *   it opens what those need, as `api` does where the same code runs (#497):
 *   an account's TOTP secret, which it also seals when an authenticator app
 *   is bound ({@link TOTP_SECRET_CONTEXT_PREFIX}); an upstream provider's
 *   client secret and an AuthMethod plugin's secret, which its code exchange
 *   sends, and a client assertion toward that provider; and a realm's mail
 *   transport secret, which its mail sender sends with. It also seals the
 *   codes of a new recovery-code set while they wait to be shown, and opens
 *   them for the read that shows them ({@link RECOVERY_CODES_CONTEXT_PREFIX},
 *   #1869), which `api` never does. It encrypts nothing else, and decrypts no
 *   other kind of secret.
 * - `api` signs access tokens, ID tokens and ID-JAGs (`token_signing`, hybrid
 *   included), but no logout token. It never gets the cookie secrets, which
 *   would let it make a browser session cookie: it gets the keys derived from
 *   them for the failure ladder's and the emailed codes' digests
 *   (`getCookieDerivedKey`). It may have the signer check a cookie's MAC
 *   (`verifyCookieMac`, #497): no node of this release asks, since #711
 *   removed the route that did, but one of the previous release still does
 *   during a rolling upgrade. REMOVE THE OPERATION IN THE NEXT RELEASE. It signs
 *   client assertions toward upstream providers (#547), and encrypts with the
 *   `data_at_rest` key. It decrypts only five kinds of stored secret: a
 *   realm's mail transport secret ({@link REALM_MAIL_SECRET_CONTEXT_PREFIX}),
 *   which its mail sender sends with (#529); an upstream provider's client
 *   secret ({@link UPSTREAM_CLIENT_SECRET_CONTEXT_PREFIX}), which the code
 *   exchange with that provider sends (#601); and an AuthMethod plugin's
 *   secret member ({@link AUTH_METHOD_PLUGIN_SECRET_CONTEXT_PREFIX}), which
 *   the plugin's context is built with (#600); and an OID4VP request state's
 *   ephemeral response key ({@link OID4VP_RESPONSE_KEY_CONTEXT_PREFIX}), which
 *   `/oid4vp/response` decrypts the wallet's response with (#546); and an
 *   account's TOTP secret ({@link TOTP_SECRET_CONTEXT_PREFIX}), which the
 *   sign-in engine checks a code with (#653). Nothing
 *   else of the role decrypts, and it signs no request object: the request is
 *   signed when the `web` role builds it. The two roles that serve sign-in,
 *   `api` and `web`, share the prefixes of the secrets sign-in opens
 *   ({@link SIGN_IN_SECRET_CONTEXT_PREFIXES}); apart from those, no granted
 *   prefix is the start of another role's, so no grant reaches another role's
 *   secrets.
 * - `delivery` signs Security Event Tokens (`event_signing`), logout tokens
 *   (`logout+jwt`, with the `token_signing` key that signs the ID tokens, as
 *   OpenID Connect Back-Channel Logout 1.0 §2.4 asks, #624) and webhook
 *   messages (#547), and no other token of either key: the signer holds both
 *   kinds of event token to their claims (`eventTokenClaimsProblem`). While
 *   hybrid signing is on, it has both signed hybrid (`signHybrid`, ADR-022
 *   §5, #1235), held to the same two types. It
 *   holds no secret: it
 *   sends the message to the signer and gets the signature header back. It
 *   may decrypt, never encrypt, and only a ciphertext whose `context` starts
 *   with {@link DELIVERY_SECRET_CONTEXT_PREFIX}: a destination's secret, such
 *   as an SSF receiver's `Authorization` header that the api role stored
 *   encrypted and that each push sends (#410).
 * - `admin` signs one kind of access token, an act-chain token for an admin
 *   who acts for a user (`at+jwt` with the `token_signing` key, hybrid
 *   included, #523): the signer holds every access token the role asks for
 *   to the act-chain profile (`actChainTokenClaimsProblem`): the account
 *   API's audience and scopes only, the admin as the one actor, bound to a
 *   DPoP key, at most ten minutes, and no sign-in claim. It reads public
 *   keys, and encrypts and decrypts only a value sealed
 *   for an admin operation's secret member
 *   ({@link ADMIN_SEALED_VALUE_CONTEXT_PREFIX}, #984): it seals one for a
 *   caller, and opens it in the handler of the operation it was sealed for;
 *   and the cursor of the events read, under the same prefix (#1868). The
 *   key operations of the admin API (rotation and retirement, #544 and #551)
 *   add their own grants.
 * - Every role may read the realm's public keys, which hold no secret.
 *
 * A role that is not in this table may call nothing.
 */
/**
 * The kinds of stored secret sign-in opens, wherever it runs: `api` and `web`
 * both decrypt them (#497), and no other role but `local` does. A realm's mail
 * transport secret, an upstream provider's client secret, an AuthMethod
 * plugin's secret member and an account's TOTP secret.
 */
export const SIGN_IN_SECRET_CONTEXT_PREFIXES: readonly string[] = Object.freeze(
  [
    REALM_MAIL_SECRET_CONTEXT_PREFIX,
    UPSTREAM_CLIENT_SECRET_CONTEXT_PREFIX,
    AUTH_METHOD_PLUGIN_SECRET_CONTEXT_PREFIX,
    TOTP_SECRET_CONTEXT_PREFIX,
  ]
);

export const SIGNER_POLICY: Readonly<Record<SignerCaller, SignerGrant>> =
  freezePolicy({
    local: {
      signJws: JWS_TYPS,
      signHybrid: true,
      signWebhook: true,
      signClientAssertion: true,
      signRequestObject: true,
      getCookieSecrets: true,
      getCookieDerivedKey: true,
      verifyCookieMac: true,
      encrypt: true,
      decrypt: true,
      ...PUBLIC_READS,
    },
    web: {
      ...NOTHING_ELSE,
      signClientAssertion: true,
      signRequestObject: true,
      getCookieSecrets: true,
      getCookieDerivedKey: true,
      encrypt: [
        OID4VP_RESPONSE_KEY_CONTEXT_PREFIX,
        TOTP_SECRET_CONTEXT_PREFIX,
        RECOVERY_CODES_CONTEXT_PREFIX,
      ],
      decrypt: [
        ...SIGN_IN_SECRET_CONTEXT_PREFIXES,
        RECOVERY_CODES_CONTEXT_PREFIX,
      ],
      ...PUBLIC_READS,
    },
    api: {
      ...NOTHING_ELSE,
      signJws: ['at+jwt', 'JWT', 'oauth-id-jag+jwt'],
      signHybrid: true,
      signClientAssertion: true,
      getCookieDerivedKey: true,
      verifyCookieMac: true,
      encrypt: true,
      decrypt: [
        REALM_MAIL_SECRET_CONTEXT_PREFIX,
        UPSTREAM_CLIENT_SECRET_CONTEXT_PREFIX,
        AUTH_METHOD_PLUGIN_SECRET_CONTEXT_PREFIX,
        OID4VP_RESPONSE_KEY_CONTEXT_PREFIX,
        TOTP_SECRET_CONTEXT_PREFIX,
      ],
      ...PUBLIC_READS,
    },
    delivery: {
      ...NOTHING_ELSE,
      signJws: ['secevent+jwt', 'logout+jwt'],
      // The same two types as hybrid tokens (ADR-022 §5, #1235).
      signHybrid: true,
      signWebhook: true,
      decrypt: [DELIVERY_SECRET_CONTEXT_PREFIX],
      ...PUBLIC_READS,
    },
    admin: {
      ...NOTHING_ELSE,
      signJws: ['at+jwt'],
      signHybrid: true,
      encrypt: [ADMIN_SEALED_VALUE_CONTEXT_PREFIX],
      decrypt: [ADMIN_SEALED_VALUE_CONTEXT_PREFIX],
      ...PUBLIC_READS,
    },
  });

function freezePolicy(
  policy: Record<SignerCaller, SignerGrant>
): Readonly<Record<SignerCaller, SignerGrant>> {
  for (const grant of Object.values(policy)) {
    Object.freeze(grant.signJws);
    if (Array.isArray(grant.encrypt)) Object.freeze(grant.encrypt);
    if (Array.isArray(grant.decrypt)) Object.freeze(grant.decrypt);
    Object.freeze(grant);
  }
  return Object.freeze(policy);
}

/** Whether `value` is a role in {@link SIGNER_CALLERS}. */
export function isSignerCaller(value: unknown): value is SignerCaller {
  return (
    typeof value === 'string' &&
    (SIGNER_CALLERS as readonly string[]).includes(value)
  );
}

/**
 * Whether `caller`'s grant names `operation` at all: some token type for
 * `signJws`, some context (or any) for `encrypt` and `decrypt`, `true` for
 * the others. The signer service (#497) checks it before it reads a
 * request's body, so a role with no grant for an operation is refused before
 * any of its claims are parsed; {@link isSignerCallAllowed} then decides the
 * call itself. An unknown role or operation has no grant.
 */
export function hasSignerGrant(
  caller: unknown,
  operation: SignerOperation
): boolean {
  if (!isSignerCaller(caller)) return false;
  const grant: SignerGrant = SIGNER_POLICY[caller];
  if (!Object.hasOwn(grant, operation)) return false;
  const granted: unknown = grant[operation];
  return Array.isArray(granted) ? granted.length > 0 : granted === true;
}

/**
 * Whether `caller` may call `operation`. For `signJws`, `detail` names the
 * token type (`typ`) to sign, and the call is allowed only when the role's
 * grant lists it; a purpose is not a type, and is never allowed, so no caller
 * authorizes a key on its purpose alone (#624). For `encrypt` and `decrypt`, `detail` is the
 * ciphertext's `context`: a role whose grant is a list of prefixes may encrypt
 * or decrypt only with a context that starts with one of them, and is refused
 * when none is given. An unknown role, operation, type or purpose is never
 * allowed.
 */
export function isSignerCallAllowed(
  caller: unknown,
  operation: SignerOperation,
  detail?: string
): boolean {
  if (!isSignerCaller(caller)) return false;
  const grant: SignerGrant = SIGNER_POLICY[caller];
  if (!Object.hasOwn(grant, operation)) return false;
  if (operation === 'signJws') {
    return (
      detail !== undefined &&
      (grant.signJws as readonly string[]).includes(detail)
    );
  }
  if (operation === 'encrypt' || operation === 'decrypt') {
    const allowed = grant[operation];
    if (!Array.isArray(allowed)) return allowed === true;
    const context = detail;
    return (
      context !== undefined &&
      (allowed as readonly string[]).some((prefix) =>
        context.startsWith(prefix)
      )
    );
  }
  return grant[operation] === true;
}
