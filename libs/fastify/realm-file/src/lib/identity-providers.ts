import {
  checkUpstreamClaimMapper,
  CLAIM_TRANSFORMS,
  MAX_CLAIM_NAME_LENGTH,
  MAX_CLAIM_PATH_DEPTH,
  MAX_UPSTREAM_MAPPERS_PER_PROVIDER,
} from '@qauth-labs/shared-claim-mappers';
import { z } from 'zod';

/**
 * An `identityProviders` entry (ADR-020 §3, #714): a generic OpenID Connect
 * provider of the realm, matched by its `alias`.
 *
 * It has the members of the admin API's provider under the file's snake_case
 * names, but for three things:
 *
 * - **No client secret.** A file holds none. A provider the import creates,
 *   or sends to another issuer or token endpoint, has none until an admin
 *   sets it (`upstreamProviders.update`), and signs nobody in until then.
 * - **No uploaded icon.** `icon` names a built-in one. Left out, a provider
 *   keeps an icon an admin uploaded.
 * - **No plugin.** A plugin's config is its own, and is not in a file.
 *
 * The enumerations and limits are the upstream OpenID Connect client's and
 * the admin API's, written out here: this library is part of the CLI, which
 * takes no server code for them. The auth server checks each entry again
 * with the client's own schema when it plans an import, and its tests hold
 * the two lists to each other.
 */

/** The most characters of a URL of a provider. */
const MAX_URL_LENGTH = 2048;

/** The most generic providers one realm holds. */
export const IDENTITY_PROVIDERS_MAX = 32;

/** How QAuth authenticates at a provider's token endpoint. */
export const IDENTITY_PROVIDER_AUTH_METHODS = Object.freeze([
  'client_secret_basic',
  'client_secret_post',
  'private_key_jwt',
] as const);

/** The algorithms of the client assertions of `private_key_jwt`. */
export const IDENTITY_PROVIDER_ASSERTION_ALGORITHMS = Object.freeze([
  'RS256',
  'ES256',
  'EdDSA',
] as const);

/** The algorithms a provider's ID tokens may be signed with. */
export const IDENTITY_PROVIDER_ID_TOKEN_ALGORITHMS = Object.freeze([
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'ES512',
  'EdDSA',
] as const);

/** The built-in icons of a provider's button, by name. */
export const IDENTITY_PROVIDER_ICONS = Object.freeze([
  'briefcase',
  'building',
  'globe',
  'graduation-cap',
  'key',
  'landmark',
  'shield',
  'users',
] as const);

/** One line of text: no control character and no line or paragraph separator. */
const ONE_LINE = /^(?!\s)[^\p{Cc}\u2028\u2029]+(?<!\s)$/u;

/** An absolute `https` URL with a host and no fragment. */
const HTTPS_URL = /^https:\/\/[^/?#\s\\]+(?:[/?][^#\s]*)?$/u;

/** The same with no query, as an issuer identifier is. */
const HTTPS_ISSUER = /^https:\/\/[^/?#\s\\]+(?:\/[^?#\s]*)?$/u;

/** A scope token (RFC 6749 §3.3): printable ASCII but space, `"` and `\`. */
const SCOPE_TOKEN = /^[\x21\x23-\x5b\x5d-\x7e]{1,128}$/;

const endpointUrl = z
  .string()
  .max(MAX_URL_LENGTH)
  .regex(HTTPS_URL, { message: 'is an absolute https URL with no fragment' });

/** The endpoints of a provider, set by hand. */
const endpointsSchema = z.strictObject({
  authorization: endpointUrl.describe("The provider's authorization endpoint."),
  token: endpointUrl.describe("The provider's token endpoint."),
  jwks: endpointUrl.describe(
    "The provider's key set, which signs its ID tokens."
  ),
  userinfo: endpointUrl
    .optional()
    .describe(
      "The provider's userinfo endpoint, needed when fetch_userinfo is true."
    ),
  iss_parameter_supported: z
    .boolean()
    .optional()
    .describe(
      'Whether the provider sends iss in its authorization response (RFC 9207): a response without it is then refused. Left out: false.'
    ),
});

/** A mapper of a provider: one claim it sends, copied to one attribute. */
const providerMapperSchema = z.strictObject({
  name: z
    .string()
    .min(1)
    .max(100)
    .regex(ONE_LINE, {
      message: 'is one line of text, with no white space around it',
    })
    .describe(
      'What an admin calls the mapper: 1 to 100 characters of one line, with no white space around it, unique among the mappers of its provider.'
    ),
  definition: z
    .strictObject({
      claim: z
        .array(z.string().min(1).max(MAX_CLAIM_NAME_LENGTH))
        .min(1)
        .max(MAX_CLAIM_PATH_DEPTH)
        .describe(
          'Where the value is in the claims the provider sends: the names from the outermost object to the claim.'
        ),
      attribute: z
        .string()
        .min(1)
        .max(64)
        .describe(
          "The attribute it is copied to: a field of the realm's user profile schema once the file is applied. Never sub, email, a role, a group or a verified flag."
        ),
      transform: z
        .enum(CLAIM_TRANSFORMS)
        .optional()
        .describe(
          'How the value is changed before it is written: trim, lowercase, uppercase, or first, the first item of a list. Left out: as it is.'
        ),
    })
    .superRefine((definition, ctx) => {
      // The realm is not known here: the import checks the attribute
      // against its profile schema.
      const check = checkUpstreamClaimMapper(definition);
      if (check.ok) return;
      for (const problem of check.problems) {
        ctx.addIssue({
          code: 'custom',
          path: [...problem.path],
          message: problem.message,
        });
      }
    }),
});

/** Refuse a list that names one item twice. */
const once =
  (what: string) =>
  (
    items: readonly string[],
    ctx: z.core.$RefinementCtx<readonly string[]>
  ): void => {
    items.forEach((item, index) => {
      if (items.indexOf(item) !== index) {
        ctx.addIssue({
          code: 'custom',
          path: [index],
          message: `names a ${what} twice`,
        });
      }
    });
  };

/** An `identityProviders` entry. Matched by its `alias`. */
export const realmFileIdentityProviderSchema = z
  .strictObject({
    alias: z
      .string()
      .regex(/^[a-z0-9][a-z0-9_]{0,57}$/)
      .describe(
        "The provider's alias, unique in the realm: 1 to 58 lower-case letters, digits and _. Its type, oidc_ and the alias, is the routing id (qauth_upstream) and part of the redirect URI to register at the provider."
      ),
    display_name: z
      .string()
      .min(1)
      .max(64)
      .regex(ONE_LINE, {
        message: 'is one line of text, with no white space around it',
      })
      .describe(
        'The name on its button of the sign-in page: 1 to 64 characters of one line, with no white space around it.'
      ),
    icon: z
      .enum(IDENTITY_PROVIDER_ICONS)
      .optional()
      .describe(
        'The built-in icon of its button, by name. Left out: none, but a provider keeps an icon an admin uploaded, which a file never holds.'
      ),
    order: z
      .int()
      .min(0)
      .max(9999)
      .optional()
      .describe(
        "Its place among the realm's providers, lowest first. Left out: 0."
      ),
    hidden: z
      .boolean()
      .optional()
      .describe(
        'Whether the sign-in page leaves it out. An authorization request still reaches it with qauth_upstream. Left out: false.'
      ),
    enabled: z
      .boolean()
      .optional()
      .describe('Whether anyone can sign in through it. Left out: true.'),
    marks_verified: z
      .boolean()
      .optional()
      .describe(
        'The verified switch: whether an account created through the provider counts as verified, and whether an email address the provider says is verified is stored as verified. Left out: true.'
      ),
    issuer: z
      .string()
      .max(MAX_URL_LENGTH)
      .regex(HTTPS_ISSUER, {
        message: 'is an absolute https URL with no query and no fragment',
      })
      .describe(
        "The provider's issuer identifier, exactly as it writes it. Describes the environment: a promotion from a sandbox holds it back unless it is selected."
      ),
    client_id: z
      .string()
      .min(1)
      .max(255)
      .describe(
        'The client id QAuth is registered under at the provider. Describes the environment, as the issuer does.'
      ),
    token_endpoint_auth_method: z
      .enum(IDENTITY_PROVIDER_AUTH_METHODS)
      .describe(
        "How QAuth authenticates at the provider's token endpoint. The client secret of client_secret_basic and client_secret_post is never in a file: an import names it in secretsToSet, and an admin sets it on the realm."
      ),
    token_endpoint_auth_signing_alg: z
      .enum(IDENTITY_PROVIDER_ASSERTION_ALGORITHMS)
      .optional()
      .describe(
        'The algorithm of the assertions of private_key_jwt, and of no other method.'
      ),
    scopes: z
      .array(z.string().regex(SCOPE_TOKEN))
      .min(1)
      .max(32)
      .superRefine(once('scope'))
      .optional()
      .describe(
        'The scopes to ask for, openid among them. Left out: openid, email and profile.'
      ),
    endpoints: endpointsSchema
      .optional()
      .describe(
        "The provider's endpoints, set by hand. Left out: those of the issuer's discovery document. They describe the environment, as the issuer does."
      ),
    response_mode: z
      .enum(['query', 'form_post'])
      .optional()
      .describe(
        'How the provider sends its authorization response back. Left out: query.'
      ),
    id_token_signing_algorithms: z
      .array(z.enum(IDENTITY_PROVIDER_ID_TOKEN_ALGORITHMS))
      .min(1)
      .max(IDENTITY_PROVIDER_ID_TOKEN_ALGORITHMS.length)
      .superRefine(once('algorithm'))
      .optional()
      .describe(
        'The algorithms an ID token may be signed with. Left out: RS256, PS256, ES256 and EdDSA.'
      ),
    fetch_userinfo: z
      .boolean()
      .optional()
      .describe(
        'Whether to read the userinfo endpoint after the code exchange. Left out: false.'
      ),
    mappers: z
      .array(providerMapperSchema)
      .max(MAX_UPSTREAM_MAPPERS_PER_PROVIDER)
      .optional()
      .describe(
        'The mappers of the provider, in the order they apply: of two that write one attribute, the first that gives a value wins. The whole list: a mapper the realm has and the list leaves out is removed. Left out: none but the default ones.'
      ),
  })
  .superRefine((entry, ctx) => {
    if (entry.scopes !== undefined && !entry.scopes.includes('openid')) {
      ctx.addIssue({
        code: 'custom',
        path: ['scopes'],
        message: 'must include openid',
      });
    }
    if (
      entry.token_endpoint_auth_signing_alg !== undefined &&
      entry.token_endpoint_auth_method !== 'private_key_jwt'
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['token_endpoint_auth_signing_alg'],
        message: 'belongs to private_key_jwt alone',
      });
    }
    if (
      entry.fetch_userinfo === true &&
      entry.endpoints !== undefined &&
      entry.endpoints.userinfo === undefined
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['endpoints', 'userinfo'],
        message:
          'is required by fetch_userinfo when the endpoints are set by hand',
      });
    }
    const names = (entry.mappers ?? []).map(({ name }) => name);
    names.forEach((name, index) => {
      const first = names.indexOf(name);
      if (first === index) return;
      ctx.addIssue({
        code: 'custom',
        path: ['mappers', index, 'name'],
        message: `"${name}" is the name of mappers.${first} already: a name is one mapper's of its provider`,
      });
    });
  });
