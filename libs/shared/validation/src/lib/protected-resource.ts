import { z } from 'zod';

import { boundedArray, boundedRecord } from './bounded';
import { isLoopbackHost } from './redirect-target';
import { isReservedAudience } from './reserved-audiences';
import { isReservedQauthScope } from './reserved-scopes';

/**
 * THE RULES OF A PROTECTED RESOURCE (#1087): what the admin API and the seed
 * manifest accept as a realm's protected resource, so neither stores what the
 * other refuses, nor what the consent step could not show.
 *
 * A protected resource is a resource indicator (RFC 8707), the scopes it
 * defines, each with its consent text by BCP 47 locale (English always among
 * them: the fallback), and who may ask for them: every client of the realm
 * (`any_client`) or a list of `client_id`s.
 */

/** The bounds of a protected resource. */
export const PROTECTED_RESOURCE_LIMITS = Object.freeze({
  /** The longest resource indicator, as `/oauth/authorize` bounds `resource`. */
  resourceMaxLength: 2048,
  /** The most scopes one resource defines: as many as the consent step lists. */
  scopes: 64,
  /** The longest scope value the consent step shows. */
  scopeMaxLength: 128,
  /** The most locales one scope's text is given in. */
  locales: 16,
  /** The longest consent text, as the consent step bounds a scope's `text`. */
  textMaxLength: 280,
  /** The most clients one resource is open to by name. */
  clients: 100,
  /** The longest `client_id`, as the client table stores it. */
  clientIdMaxLength: 255,
});

/** The locale every scope's consent text is given in, and the one shown when no other matches. */
export const PROTECTED_RESOURCE_FALLBACK_LOCALE = 'en';

/** Who may ask for a resource's scopes when it is open to every client of the realm. */
export const ANY_CLIENT = 'any_client';

/**
 * RFC 6749 §3.3 scope characters (%x21 / %x23-5B / %x5D-7E), without `<` and
 * `>`: the consent step's scope alphabet, spelled out character by character.
 * The scope catalog (#702) takes its names from the same alphabet.
 */
export const SCOPE_VALUE_PATTERN =
  /^[!#$%&'()*+,\-./0-9:;=?@A-Z[\]^_`a-z{|}~]+$/;

/** A BCP 47 language tag, as the Interaction API's `uiLocales` carries one. */
export const LOCALE_TAG_PATTERN = /^[a-z]{2,3}(?:-[A-Za-z0-9]{1,8})*$/;

/** The longest BCP 47 tag a text is keyed by. */
const LOCALE_TAG_MAX_LENGTH = 35;

/**
 * A display value, as the Interaction API's `DISPLAY_TEXT_PATTERN` holds it:
 * no `<` or `>`, no Unicode Other character (controls, bidirectional
 * overrides, zero-width spaces), no line or paragraph separator and no Hangul
 * filler, spaces only between other characters. The auth server's tests hold
 * it equal to the contract's, so a stored text is one the consent step shows.
 */
export const CONSENT_TEXT_PATTERN =
  '^[^<>\\p{C}\\p{Z}\\u115F\\u1160\\u3164\\uFFA0](?:[^<>\\p{C}\\p{Zl}\\p{Zp}\\u115F\\u1160\\u3164\\uFFA0]*[^<>\\p{C}\\p{Z}\\u115F\\u1160\\u3164\\uFFA0])?$';

const CONSENT_TEXT = new RegExp(CONSENT_TEXT_PATTERN, 'u');

/** QAuth's own OpenID Connect and refresh scopes, which a resource never defines. */
const QAUTH_STANDARD_SCOPES: ReadonlySet<string> = new Set([
  'openid',
  'profile',
  'email',
  'offline_access',
]);

/**
 * Whether `scope` is one of QAuth's own: `openid`, `profile`, `email`,
 * `offline_access`, an agent mode (`agent:*`) or one of the reserved `qauth:`
 * namespace, its ASCII letters in any case. A protected resource never
 * defines one: their meaning and their consent text are QAuth's, and the
 * rules that grant them (the agent scope cap, the admin grants) are not a
 * resource's to widen.
 */
export function isQauthOwnScope(scope: string): boolean {
  const folded = scope.toLowerCase();
  return (
    QAUTH_STANDARD_SCOPES.has(folded) ||
    folded.startsWith('agent:') ||
    isReservedQauthScope(scope)
  );
}

/** Printable ASCII without the space: every character RFC 3986 allows in a URI. */
const URI_CHARACTERS = /^[\x21-\x7E]+$/;

/**
 * What is wrong with `value` as a protected resource's indicator, or
 * `undefined`: an absolute URI (RFC 8707 §2) of printable ASCII, with no
 * fragment, at most {@link PROTECTED_RESOURCE_LIMITS.resourceMaxLength}
 * characters, and never a QAuth API audience (`urn:qauth:aud:`), whose
 * tokens a client gets only when its own `audience` lists it. It is matched
 * exactly against the authorization request's `resource`, so it is stored as
 * written.
 */
export function protectedResourceIndicatorProblem(
  value: string
): string | undefined {
  if (value.length === 0) return 'is empty';
  if (value.length > PROTECTED_RESOURCE_LIMITS.resourceMaxLength) {
    return `is longer than ${PROTECTED_RESOURCE_LIMITS.resourceMaxLength} characters`;
  }
  if (!URI_CHARACTERS.test(value))
    return 'holds a character a URI does not, such as a space';
  if (value.includes('#'))
    return 'has a fragment, which a resource indicator never has (RFC 8707 §2)';
  try {
    new URL(value);
  } catch {
    return 'is not an absolute URI (RFC 8707 §2)';
  }
  if (isReservedAudience(value)) {
    return 'is a QAuth API audience (urn:qauth:aud:), which a client gets only when its own audience lists it';
  }
  return undefined;
}

/** A protected resource's indicator ({@link protectedResourceIndicatorProblem}). */
export const protectedResourceIndicatorSchema = z
  .string()
  .superRefine((value, ctx) => {
    const problem = protectedResourceIndicatorProblem(value);
    if (problem !== undefined)
      ctx.addIssue({ code: 'custom', message: `resource ${problem}` });
  });

/**
 * One scope's consent text by locale: at least English, each one a display
 * value. The locales are counted before any text is read ({@link boundedRecord}).
 */
export const protectedResourceScopeTextSchema = boundedRecord(
  z.record(
    z
      .string()
      .max(LOCALE_TAG_MAX_LENGTH)
      .regex(
        LOCALE_TAG_PATTERN,
        'a locale is a BCP 47 language tag, such as en or pt-BR'
      ),
    z
      .string()
      .min(1)
      .max(PROTECTED_RESOURCE_LIMITS.textMaxLength)
      .regex(
        CONSENT_TEXT,
        'a consent text holds no < or >, no control or invisible character, and no space at its start or end'
      )
  ),
  PROTECTED_RESOURCE_LIMITS.locales,
  `a scope's consent text is given in at most ${PROTECTED_RESOURCE_LIMITS.locales} locales`
).refine((text) => Object.hasOwn(text, PROTECTED_RESOURCE_FALLBACK_LOCALE), {
  message: `a scope's consent text is given in English (${PROTECTED_RESOURCE_FALLBACK_LOCALE}) at least: it is shown when no other locale matches`,
});

/** One scope a protected resource defines. */
export const protectedResourceScopeSchema = z.strictObject({
  scope: z
    .string()
    .min(1)
    .max(PROTECTED_RESOURCE_LIMITS.scopeMaxLength)
    .regex(
      SCOPE_VALUE_PATTERN,
      'a scope is printable ASCII with no space, ", <, > or \\ (RFC 6749 §3.3)'
    )
    .refine((scope) => !isQauthOwnScope(scope), {
      error: (issue) =>
        `"${String(issue.input)}" is one of QAuth's own scopes (openid, profile, email, offline_access, agent:*, qauth:*), which a protected resource never defines`,
    }),
  text: protectedResourceScopeTextSchema,
  sensitive: z.boolean().optional(),
});

/**
 * The scopes a protected resource defines: one entry per scope value, counted
 * before any entry is read ({@link boundedArray}).
 */
export const protectedResourceScopesSchema = boundedArray(
  z
    .array(protectedResourceScopeSchema)
    .min(1, { message: 'a protected resource defines one scope at least' }),
  PROTECTED_RESOURCE_LIMITS.scopes
).superRefine((entries, ctx) => {
  const seen = new Set<string>();
  entries.forEach((entry, index) => {
    if (seen.has(entry.scope)) {
      ctx.addIssue({
        code: 'custom',
        message: `"${entry.scope}" is listed twice`,
        path: [index, 'scope'],
      });
    }
    seen.add(entry.scope);
  });
});

/**
 * Who may ask for a protected resource's scopes: `any_client`, every client
 * of the realm (CIMD and dynamically registered ones included), or the
 * `client_id`s listed, one at least, each once.
 */
export const protectedResourceClientsSchema = z.union([
  z.literal(ANY_CLIENT),
  boundedArray(
    z
      .array(z.string().min(1).max(PROTECTED_RESOURCE_LIMITS.clientIdMaxLength))
      .min(1, {
        message: `list one client at least, or "${ANY_CLIENT}": a resource open to no client grants nothing`,
      })
      .refine((ids) => new Set(ids).size === ids.length, {
        message: 'a client is listed twice',
      }),
    PROTECTED_RESOURCE_LIMITS.clients
  ),
]);

/**
 * The algorithms a protected resource may have its access tokens signed with
 * in place of the realm's own (#1177): `RS256`, with the realm's active RS256
 * `token_signing` key, the one its ID tokens are signed with, for a resource
 * server that verifies RSA signatures only; or (#1241) `ML-DSA-44`,
 * `ML-DSA-65` or `ML-DSA-87`, a plain ML-DSA JWS (RFC 9964) signed with the
 * realm's `ml_dsa_token_signing` key of the set, for a resource server that
 * verifies ML-DSA: a token with no classical signature. Without one (`null`,
 * or left out of a manifest entry), the resource's tokens are signed as every
 * access token is: with the realm's classical key, EdDSA, or ES384 on a realm
 * whose key is P-384.
 */
export const protectedResourceAccessTokenAlgSchema = z.enum([
  'RS256',
  'ML-DSA-44',
  'ML-DSA-65',
  'ML-DSA-87',
]);

/** An algorithm {@link protectedResourceAccessTokenAlgSchema} takes. */
export type ProtectedResourceAccessTokenAlg = z.infer<
  typeof protectedResourceAccessTokenAlgSchema
>;

/** The algorithms {@link protectedResourceAccessTokenAlgSchema} takes, in its order. */
export const PROTECTED_RESOURCE_ACCESS_TOKEN_ALGS: readonly ProtectedResourceAccessTokenAlg[] =
  Object.freeze([...protectedResourceAccessTokenAlgSchema.options]);

/**
 * Where a protected resource's registration stands (#605): a resource a
 * developer registers through the developer API waits for an admin
 * (`pending`) when the realm's `resourceServers.approvalRequired` policy says
 * so, and is `approved` otherwise; an admin approves it, rejects it
 * (`rejected`), or turns any resource off (`disabled`). Only an `approved`
 * resource is in force: one in any other state binds no scope and is the
 * audience of no token (`invalid_target`). Every resource an operator
 * registers (the admin API, the realm file) is `approved`.
 */
export const PROTECTED_RESOURCE_STATUSES = Object.freeze([
  'pending',
  'approved',
  'rejected',
  'disabled',
] as const);

/** A status of {@link PROTECTED_RESOURCE_STATUSES}. */
export type ProtectedResourceStatus =
  (typeof PROTECTED_RESOURCE_STATUSES)[number];

/** A status of {@link PROTECTED_RESOURCE_STATUSES}. */
export const protectedResourceStatusSchema = z.enum(
  PROTECTED_RESOURCE_STATUSES
);

/** The longest name of a resource server, as the column holds it (#605). */
export const PROTECTED_RESOURCE_NAME_MAX_LENGTH = 200;

/**
 * A resource server's name (#605): what the developer portal and the admin
 * console show for it, a display value as a consent text is (no `<` or `>`,
 * no control or invisible character, no space at its start or end).
 */
export const protectedResourceNameSchema = z
  .string()
  .min(1)
  .max(PROTECTED_RESOURCE_NAME_MAX_LENGTH)
  .regex(
    CONSENT_TEXT,
    'a name holds no < or >, no control or invisible character, and no space at its start or end'
  );

/**
 * What is wrong with `value` as the indicator of a resource server a
 * developer registers (#605), beyond {@link protectedResourceIndicatorProblem}:
 * it is an `https` URL, or, in a development realm only (`loopbackAllowed`),
 * a plain `http` URL of a loopback host, where a developer runs a server on
 * their own machine. `undefined` when nothing is.
 */
export function developerResourceIndicatorProblem(
  value: string,
  options: { readonly loopbackAllowed: boolean }
): string | undefined {
  const problem = protectedResourceIndicatorProblem(value);
  if (problem !== undefined) return problem;
  const url = new URL(value);
  if (url.protocol === 'http:' && isLoopbackHost(url.hostname)) {
    if (!options.loopbackAllowed) {
      return 'is a plain http URL, which only a development realm takes, and only for a loopback host: use https';
    }
  } else if (url.protocol !== 'https:') {
    return options.loopbackAllowed
      ? 'is not an https URL, nor an http URL of a loopback host (localhost, 127.0.0.1, ::1)'
      : 'is not an https URL';
  }
  // @qauth-labs/resource-guard takes a trailing slash off its `resource`, and
  // accepts only a token whose audience is the value without it.
  if (value.endsWith('/')) {
    return 'ends with a slash: write it without one (https://mcp.example.com, not https://mcp.example.com/), as @qauth-labs/resource-guard serves it';
  }
  return undefined;
}

/** A scope a protected resource defines, as the schemas above take it. */
export type ProtectedResourceScopeInput = z.infer<
  typeof protectedResourceScopeSchema
>;

/** Who may ask for the scopes, as {@link protectedResourceClientsSchema} takes it. */
export type ProtectedResourceClients = z.infer<
  typeof protectedResourceClientsSchema
>;

/**
 * The text of a scope for the first of `locales` (in order) it holds, by its
 * exact tag and then by its language alone (`pt-BR` falls back to `pt`), and
 * otherwise its English text. Case is ignored, as BCP 47 tags compare.
 */
export function consentTextFor(
  text: Readonly<Record<string, string>>,
  locales: readonly string[]
): string | undefined {
  const byTag = new Map<string, string>();
  for (const [tag, value] of Object.entries(text))
    byTag.set(tag.toLowerCase(), value);
  for (const locale of locales) {
    const tag = locale.toLowerCase();
    const exact = byTag.get(tag);
    if (exact !== undefined) return exact;
    const [primary = tag] = tag.split('-');
    const language = byTag.get(primary);
    if (language !== undefined) return language;
  }
  return byTag.get(PROTECTED_RESOURCE_FALLBACK_LOCALE);
}
