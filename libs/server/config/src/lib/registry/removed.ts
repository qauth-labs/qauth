import type { RawEnv } from './aliases';

/**
 * A configuration key QAuth no longer reads. Setting one fails the boot with
 * a message that names what replaces it, so a deployment never runs believing
 * a setting it relies on still applies.
 */
export interface RemovedConfigKey {
  /** The variable name. */
  readonly name: string;
  /** The release that removed it. */
  readonly removedIn: string;
  /** What replaces it, in one sentence that names the variable or tool to use. */
  readonly replacement: string;
}

/**
 * Every removed key. A pull request that removes a key from the registry adds
 * it here, unless it is renamed (an alias, `KeyAlias`) instead.
 */
export const REMOVED_CONFIG_KEYS: readonly RemovedConfigKey[] = Object.freeze([
  {
    name: 'CIMD_ALLOW_PRIVATE_ADDRESSES',
    removedIn: '0.2.0',
    replacement:
      'A metadata document or client jwks_uri never reaches a private address now; list an operator-set private destination in the file EGRESS_ALLOWLIST_PATH names, and reach a test server through createTestEgressClient.',
  },
  {
    name: 'ID_JAG_ALLOW_PRIVATE_ADDRESSES',
    removedIn: '0.2.0',
    replacement:
      "A trusted issuer's discovery URL on a private address is listed, for its realms, in the file EGRESS_ALLOWLIST_PATH names; the jwks_uri its discovery document names never reaches a private address. Tests reach a local issuer through createTestEgressClient.",
  },
  {
    name: 'PQC_SELF_CONTAINED_ACK',
    removedIn: '0.2.4',
    replacement:
      "It acknowledged PQC_TOKEN_DELIVERY=self-contained, which was never built: a hybrid token's ML-DSA-65 signature reaches a verifier through introspection and the reference endpoint GET /pqc/signature, and no setting chooses how.",
  },
  {
    // ADR-022 §6 (#1232): every way a verifier gets the signature is always
    // on, so the setting no longer chooses anything.
    name: 'PQC_TOKEN_DELIVERY',
    removedIn: '0.2.11',
    replacement:
      "A hybrid token's ML-DSA-65 signature reaches a verifier through every way at once, and no setting chooses among them: introspection returns it as pqc_signature, and GET /pqc/signature on the realm's issuer serves it by the digest of the token's JWS Signing Input (ADR-022).",
  },
  {
    // #710 (ADR-019 Decision 3): the portal keeps its sessions on its server,
    // and its cookie carries a session id, signed by nothing.
    name: 'PORTAL_SESSION_SECRET',
    removedIn: '0.3.1',
    replacement:
      'The developer portal keeps its sessions on its own server and its cookie holds a session id alone, so no secret signs it; the portal signs in as the system client with PORTAL_ISSUER, PORTAL_CLIENT_ID, PORTAL_CLIENT_KEY_FILE and PORTAL_URL.',
  },
  {
    name: 'PORTAL_SESSION_TTL',
    removedIn: '0.3.1',
    replacement:
      "A developer portal session lasts eight hours at most and no setting changes it, while the access token inside it is refreshed on the portal's server as it falls due.",
  },
  {
    // #658: the bundled ceremony app shows the chooser, so nothing waits for it.
    name: 'ACCOUNT_CHOOSER_ENABLED',
    removedIn: '0.4.0',
    replacement:
      'The account chooser is always served, and the bundled ceremony app shows it, so no switch turns it on; a ceremony app of your own must show the select_account step.',
  },
  {
    // #709 (ADR-019 Decision 5): the interaction is the only path.
    name: 'INTERACTION_UI_ENABLED',
    removedIn: '0.4.0',
    replacement:
      'Every browser sign-in runs as an interaction on the ceremony page /ui/interaction/{id} now, and the auth server serves no page under /ui/, so no switch turns it on or off; a ceremony app must serve /ui/ on every realm host, as the bundled one behind the reference proxy does (operate/reverse-proxy.md).',
  },
  {
    // #709: it only lifted the boot refusal of the switch above.
    name: 'CEREMONY_APP_DEPLOYED',
    removedIn: '0.4.0',
    replacement:
      'It acknowledged a ceremony app while INTERACTION_UI_ENABLED could turn one on; every browser sign-in needs one now (operate/reverse-proxy.md), and the auth server no longer asks.',
  },
  // #711 (ADR-017 Decision 12): the limits of the removed /auth routes.
  {
    name: 'VERIFICATION_RATE_LIMIT',
    removedIn: '0.4.0',
    replacement:
      'POST /auth/verify is gone: an address is proved with an emailed code inside the hosted sign-in, whose answers count under LOGIN_RATE_LIMIT and LOGIN_RATE_WINDOW.',
  },
  {
    name: 'VERIFICATION_RATE_WINDOW',
    removedIn: '0.4.0',
    replacement:
      'POST /auth/verify is gone: an address is proved with an emailed code inside the hosted sign-in, whose answers count under LOGIN_RATE_LIMIT and LOGIN_RATE_WINDOW.',
  },
  {
    name: 'RESEND_VERIFICATION_RATE_LIMIT',
    removedIn: '0.4.0',
    replacement:
      'POST /auth/resend-verification is gone: the hosted sign-in mails a code, and its send caps are fixed per address.',
  },
  {
    name: 'RESEND_VERIFICATION_RATE_WINDOW',
    removedIn: '0.4.0',
    replacement:
      'POST /auth/resend-verification is gone: the hosted sign-in mails a code, and its send caps are fixed per address.',
  },
  {
    name: 'RESEND_VERIFICATION_EMAIL_LIMIT',
    removedIn: '0.4.0',
    replacement:
      'POST /auth/resend-verification is gone: the hosted sign-in mails a code, and its send caps are fixed per address.',
  },
  {
    name: 'RESEND_VERIFICATION_EMAIL_WINDOW',
    removedIn: '0.4.0',
    replacement:
      'POST /auth/resend-verification is gone: the hosted sign-in mails a code, and its send caps are fixed per address.',
  },
  {
    name: 'RESEND_VERIFICATION_MIN_INTERVAL',
    removedIn: '0.4.0',
    replacement:
      'POST /auth/resend-verification is gone: the hosted sign-in mails a code, and its send caps are fixed per address.',
  },
  {
    name: 'LOGOUT_RATE_LIMIT',
    removedIn: '0.4.0',
    replacement:
      'POST /auth/logout is gone: an app ends its session at the end-session endpoint (/oauth/end-session), and a person signs out everywhere in the account console.',
  },
  {
    name: 'LOGOUT_RATE_WINDOW',
    removedIn: '0.4.0',
    replacement:
      'POST /auth/logout is gone: an app ends its session at the end-session endpoint (/oauth/end-session), and a person signs out everywhere in the account console.',
  },
  // #1603 (ADR-017 Decision 7): the two of the four lockout settings that mean
  // nothing on the failure ladder.
  {
    name: 'FAILED_LOGIN_TRACKING_ENABLED',
    removedIn: '0.4.0',
    replacement:
      'Every sign-in counts its wrong passwords on the per-account failure ladder, which nothing turns off; FAILED_LOGIN_MAX_ATTEMPTS and FAILED_LOGIN_LOCKOUT_DURATION seed how strict a new realm makes it.',
  },
  {
    name: 'FAILED_LOGIN_WINDOW',
    removedIn: '0.4.0',
    replacement:
      'The per-account failure ladder counts wrong passwords in a row, not those of a window; FAILED_LOGIN_MAX_ATTEMPTS and FAILED_LOGIN_LOCKOUT_DURATION seed how strict a new realm makes it.',
  },
]);

/**
 * Removed keys that are set. The boot fails, naming every one at once.
 */
export class RemovedConfigKeyError extends Error {
  readonly keys: readonly string[];

  constructor(keys: readonly string[], messages: readonly string[]) {
    super(messages.join(' '));
    this.keys = keys;
    this.name = 'RemovedConfigKeyError';
  }
}

/**
 * Refuse an environment that sets a removed key. Unset and blank are the same,
 * as for an alias: `docker-compose.yml` forwards a variable in the `${VAR:-}`
 * form. Any other value, `false` included, is refused: the key does nothing
 * any more, and the operator should know which setting replaces it.
 *
 * @throws RemovedConfigKeyError naming each removed key that is set and its replacement
 */
export function refuseRemovedKeys(
  env: RawEnv,
  removed: readonly RemovedConfigKey[] = REMOVED_CONFIG_KEYS
): void {
  const set = removed.filter(({ name }) => {
    const value = env[name];
    return value !== undefined && value.trim() !== '';
  });
  if (set.length === 0) return;
  throw new RemovedConfigKeyError(
    set.map(({ name }) => name),
    set.map(
      ({ name, removedIn, replacement }) =>
        `${name} was removed in ${removedIn} and is set. ${replacement} Unset ${name}.`
    )
  );
}
