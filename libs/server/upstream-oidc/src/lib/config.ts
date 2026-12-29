import {
  MAX_UPSTREAM_ASSERTION_ISSUER_LENGTH,
  UPSTREAM_ASSERTION_ALGORITHMS,
  UPSTREAM_ID_TOKEN_ALGORITHMS,
  UPSTREAM_SIGNED_CLIENT_SECRET,
  UPSTREAM_TENANT_PLACEHOLDER,
  type UpstreamIdTokenAlgorithm,
} from '@qauth-labs/server-federation';
import { z } from 'zod';

// The preset's provider config is the plugin SDK's (#671): its algorithms,
// its signed client secret and its tenant placeholder are declared there, so
// a preset written against the SDK alone and the schema below describe one
// shape (`config-shape.test.ts`).
export {
  MAX_UPSTREAM_ASSERTION_ISSUER_LENGTH,
  UPSTREAM_ASSERTION_ALGORITHMS,
  UPSTREAM_ID_TOKEN_ALGORITHMS,
  UPSTREAM_SIGNED_CLIENT_SECRET,
  UPSTREAM_TENANT_PLACEHOLDER,
};
export type { UpstreamIdTokenAlgorithm };

/**
 * The config of one upstream OpenID Connect provider in one realm (#601):
 * what an admin sets, parsed by the method's `configSchema`.
 *
 * Two ways to name the provider's endpoints:
 *
 * - **Discovery** (no `endpoints`): the client reads
 *   `<issuer>/.well-known/openid-configuration` (OpenID Connect Discovery 1.0
 *   §4). The document's `issuer` must equal the configured one, and every URL
 *   it names is a `remote_document` destination: the deployment's egress
 *   allowlist never applies to it, so a discovered endpoint never reaches a
 *   private or loopback address (ADR-019 Decision 8).
 * - **By hand** (`endpoints`): for a provider on a private address. The
 *   endpoints are `admin` destinations, which an allowlist entry that names
 *   the realm may open. No discovery document is read.
 */

/** The longest URL the config or a discovery document may name. */
export const MAX_UPSTREAM_URL_LENGTH = 2048;

/** The longest client id. */
export const MAX_UPSTREAM_CLIENT_ID_LENGTH = 255;

/** The longest client secret. */
export const MAX_UPSTREAM_CLIENT_SECRET_LENGTH = 1024;

/**
 * How QAuth authenticates to the provider's token endpoint (OpenID Connect
 * Core 1.0 §9).
 *
 * - `client_secret_basic`: HTTP Basic with the client id and secret, each
 *   form-urlencoded first (RFC 6749 §2.3.1);
 * - `client_secret_post`: the client id and secret in the form body;
 * - `private_key_jwt`: a client assertion (RFC 7523) the signer role signs
 *   with the realm's `upstream_client_assertion` key for this provider
 *   (ADR-019 Decision 9). The library never holds that key.
 *
 * `none` is not offered: QAuth is a confidential client.
 */
export const UPSTREAM_CLIENT_AUTHENTICATION_METHODS = Object.freeze([
  'client_secret_basic',
  'client_secret_post',
  'private_key_jwt',
] as const);

export type UpstreamClientAuthenticationMethod =
  (typeof UPSTREAM_CLIENT_AUTHENTICATION_METHODS)[number];

/** The ID token algorithms a provider's config allows unless it names its own. */
export const DEFAULT_UPSTREAM_ID_TOKEN_ALGORITHMS: readonly UpstreamIdTokenAlgorithm[] =
  Object.freeze(['RS256', 'PS256', 'ES256', 'EdDSA']);

/** The scopes an authorization request asks for unless the config names its own. */
export const DEFAULT_UPSTREAM_SCOPES: readonly string[] = Object.freeze([
  'openid',
  'email',
  'profile',
]);

/** A scope token (RFC 6749 §3.3): printable ASCII but space, `"` and `\`. */
const SCOPE_TOKEN = /^[\x21\x23-\x5b\x5d-\x7e]{1,128}$/;

/** What a URL is written in: printable ASCII but the space and the backslash. */
const URL_CHARACTERS = /^[\x21-\x5b\x5d-\x7e]+$/;

/** The host and port of an `https` URL, as they are written. */
const WRITTEN_AUTHORITY = /^https:\/\/([^/?#]+)/i;

/**
 * Why `value` cannot be an endpoint URL, or `undefined` when it can: an
 * absolute `https` URL with a host, no credentials and no fragment, at most
 * {@link MAX_UPSTREAM_URL_LENGTH} characters. A query is allowed (RFC 6749
 * §3.1 and §3.2).
 *
 * The host is written as it is called: a parser also takes one in other
 * letters (a Cyrillic "o" in a known name), behind a backslash or in another
 * number base, and an admin who approves the address would read another host
 * than the one QAuth calls. An internationalized name is written in its ASCII
 * form (`xn--`).
 */
export function upstreamUrlProblem(value: unknown): string | undefined {
  if (typeof value !== 'string') return 'is not a string';
  if (value.length > MAX_UPSTREAM_URL_LENGTH) {
    return `is longer than ${MAX_UPSTREAM_URL_LENGTH} characters`;
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return 'is not an absolute URL';
  }
  if (url.protocol !== 'https:') return 'is not https';
  if (url.hostname === '') return 'has no host';
  if (!URL_CHARACTERS.test(value)) return 'has a character no URL has';
  if (url.username !== '' || url.password !== '') return 'carries credentials';
  if (value.includes('#')) return 'has a fragment';
  const written = WRITTEN_AUTHORITY.exec(value)?.[1]?.toLowerCase();
  if (written !== url.host && written !== `${url.host}:443`) {
    return `does not write its host as it is called: ${url.host}`;
  }
  return undefined;
}

/**
 * Why `value` cannot be an issuer identifier, or `undefined` when it can: an
 * endpoint URL ({@link upstreamUrlProblem}) with no query either (OpenID
 * Connect Discovery 1.0 §2, RFC 8414 §2).
 */
export function upstreamIssuerProblem(value: unknown): string | undefined {
  const problem = upstreamUrlProblem(value);
  if (problem !== undefined) return problem;
  if ((value as string).includes('?')) return 'has a query';
  return undefined;
}

const endpointUrl = z.string().superRefine((value, context) => {
  const problem = upstreamUrlProblem(value);
  if (problem !== undefined)
    context.addIssue({ code: 'custom', message: `the URL ${problem}` });
});

const issuerUrl = z.string().superRefine((value, context) => {
  const problem = upstreamIssuerProblem(value);
  if (problem !== undefined)
    context.addIssue({ code: 'custom', message: `the issuer ${problem}` });
});

/** A client secret: write-only, so an admin API never returns it. */
export const upstreamClientSecretSchema = z
  .string()
  .min(1)
  .max(MAX_UPSTREAM_CLIENT_SECRET_LENGTH)
  .meta({ writeOnly: true });

/**
 * Why `value` cannot be a client id, or `undefined` when it can: a non-empty
 * string of at most {@link MAX_UPSTREAM_CLIENT_ID_LENGTH} characters.
 */
export function upstreamClientIdProblem(value: unknown): string | undefined {
  if (typeof value !== 'string') return 'is not a string';
  if (value.length === 0) return 'is empty';
  if (value.length > MAX_UPSTREAM_CLIENT_ID_LENGTH) {
    return `is longer than ${MAX_UPSTREAM_CLIENT_ID_LENGTH} characters`;
  }
  return undefined;
}

/**
 * Why `value` cannot be a signed client secret's `assertionIssuer`, or
 * `undefined` when it can: a non-empty string of at most
 * {@link MAX_UPSTREAM_ASSERTION_ISSUER_LENGTH} characters, no control
 * character.
 */
export function upstreamAssertionIssuerProblem(
  value: unknown
): string | undefined {
  if (typeof value !== 'string') return 'is not a string';
  if (value.length === 0) return 'is empty';
  if (value.length > MAX_UPSTREAM_ASSERTION_ISSUER_LENGTH) {
    return `is longer than ${MAX_UPSTREAM_ASSERTION_ISSUER_LENGTH} characters`;
  }
  // eslint-disable-next-line no-control-regex -- refusing control characters is the point
  if (/[\u0000-\u001f\u007f]/u.test(value)) return 'holds a control character';
  return undefined;
}

/** A signed client secret's `iss`, when it is not the client id (#1073). */
const upstreamAssertionIssuerSchema = z
  .string()
  .superRefine((value, context) => {
    const problem = upstreamAssertionIssuerProblem(value);
    if (problem !== undefined) {
      context.addIssue({
        code: 'custom',
        message: `the assertion issuer ${problem}`,
      });
    }
  });

/** How the client authenticates at the token endpoint. */
export const upstreamClientAuthenticationSchema = z.discriminatedUnion(
  'method',
  [
    z.strictObject({
      method: z.literal('client_secret_basic'),
      clientSecret: upstreamClientSecretSchema,
    }),
    z.strictObject({
      method: z.literal('client_secret_post'),
      clientSecret: upstreamClientSecretSchema,
    }),
    z.strictObject({
      method: z.literal('private_key_jwt'),
      /** The algorithm of the key registered with the provider. */
      signingAlgorithm: z.enum(UPSTREAM_ASSERTION_ALGORITHMS).default('RS256'),
    }),
  ]
);

/**
 * How a preset plugin's client authenticates at the token endpoint: the
 * generic client's methods, and {@link UPSTREAM_SIGNED_CLIENT_SECRET}, a
 * client secret the signer role signs for each token request, which only a
 * preset may name.
 */
export const upstreamPresetClientAuthenticationSchema = z.discriminatedUnion(
  'method',
  [
    ...upstreamClientAuthenticationSchema.options,
    z.strictObject({
      method: z.literal(UPSTREAM_SIGNED_CLIENT_SECRET),
      /** The algorithm of the key registered with the provider. */
      signingAlgorithm: z.enum(UPSTREAM_ASSERTION_ALGORITHMS).default('ES256'),
      /**
       * The `iss` of the signed client secret when it is not the client id
       * (#1073), such as Sign in with Apple's Team ID: the realm's admin sets
       * it through the preset's config, and the signer role reads it from the
       * realm's stored record of the provider, never from a signing request.
       */
      assertionIssuer: upstreamAssertionIssuerSchema.optional(),
    }),
  ]
);

/**
 * A tenant id as an issuer template takes it: letters, digits and `-`, as a
 * GUID is, 1 to 64 characters. Never `/`, `.` or `%`, so a tenant id cannot
 * reach past its path segment.
 */
export const UPSTREAM_TENANT_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/;

/**
 * Why `template` cannot be a tenant issuer template, or `undefined` when it
 * can: an issuer identifier ({@link upstreamIssuerProblem}) once a tenant id
 * takes the place of its one {@link UPSTREAM_TENANT_PLACEHOLDER}, which lies
 * in its path, so the tenant never names the host.
 */
export function upstreamTenantIssuerProblem(
  template: unknown
): string | undefined {
  if (typeof template !== 'string') return 'is not a string';
  const at = template.indexOf(UPSTREAM_TENANT_PLACEHOLDER);
  if (at < 0 || template.indexOf(UPSTREAM_TENANT_PLACEHOLDER, at + 1) >= 0) {
    return `does not hold ${UPSTREAM_TENANT_PLACEHOLDER} once`;
  }
  const sample = template.replace(UPSTREAM_TENANT_PLACEHOLDER, 'tenant');
  const problem = upstreamIssuerProblem(sample);
  if (problem !== undefined) return problem;
  if (at <= new URL(sample).origin.length)
    return 'holds the tenant id outside its path';
  return undefined;
}

/**
 * The issuer of a multi-tenant provider (#671), whose shared endpoints
 * serve many tenants: the discovery document names the template (e.g.
 * `https://idp.example.com/{tenantid}/v2.0`), and
 * each ID token the template with its own tenant id, the value of its
 * `tenantClaim`. A token is accepted only when its `iss` is the template
 * with that tenant id in place: never a token whose issuer names one tenant
 * and whose tenant claim another.
 */
export const upstreamTenantIssuerSchema = z.strictObject({
  template: z.string().superRefine((value, context) => {
    const problem = upstreamTenantIssuerProblem(value);
    if (problem !== undefined) {
      context.addIssue({
        code: 'custom',
        message: `the issuer template ${problem}`,
      });
    }
  }),
  /** The ID token claim that names the tenant, such as `tid`. */
  tenantClaim: z.string().regex(/^[a-z][a-z0-9_]{0,31}$/),
});

/** A multi-tenant provider's issuer template, parsed. */
export type UpstreamTenantIssuer = z.output<typeof upstreamTenantIssuerSchema>;

/** The provider's endpoints, set by hand: no discovery document is read. */
export const upstreamEndpointsSchema = z.strictObject({
  authorization: endpointUrl,
  token: endpointUrl,
  jwks: endpointUrl,
  userinfo: endpointUrl.optional(),
  /**
   * Whether the provider sends `iss` in its authorization response
   * (RFC 9207), as `authorization_response_iss_parameter_supported` says in
   * a discovery document. When `true`, a response without it is refused.
   */
  issParameterSupported: z.boolean().default(false),
});

/** The config's members, each checked on its own. */
const upstreamOidcConfigMembers = z.strictObject({
  /** The provider's issuer identifier, compared byte for byte. */
  issuer: issuerUrl,
  /** The client id QAuth is registered under at the provider. */
  clientId: z.string().min(1).max(MAX_UPSTREAM_CLIENT_ID_LENGTH),
  clientAuthentication: upstreamClientAuthenticationSchema,
  /** The scopes to ask for; `openid` among them. */
  scopes: z
    .array(z.string().regex(SCOPE_TOKEN))
    .min(1)
    .max(32)
    .default([...DEFAULT_UPSTREAM_SCOPES])
    .refine((scopes) => scopes.includes('openid'), {
      message: 'scopes must include openid',
    })
    .refine((scopes) => new Set(scopes).size === scopes.length, {
      message: 'scopes must not repeat',
    }),
  /** The endpoints by hand; without them, discovery. */
  endpoints: upstreamEndpointsSchema.optional(),
  /**
   * How the provider returns the authorization response: `query` (a `GET` to
   * the callback) or `form_post` (a cross-site `POST`, which the method
   * bounces to the `GET` callback so the browser brings the flow cookie).
   */
  responseMode: z.enum(['query', 'form_post']).default('query'),
  /** The algorithms an ID token may be signed with. Never `none` or `HS*`. */
  idTokenSigningAlgorithms: z
    .array(z.enum(UPSTREAM_ID_TOKEN_ALGORITHMS))
    .min(1)
    .max(UPSTREAM_ID_TOKEN_ALGORITHMS.length)
    .default([...DEFAULT_UPSTREAM_ID_TOKEN_ALGORITHMS])
    .refine((algorithms) => new Set(algorithms).size === algorithms.length, {
      message: 'algorithms must not repeat',
    }),
  /** Whether to read the userinfo endpoint after the code exchange. */
  fetchUserinfo: z.boolean().default(false),
});

/**
 * The config schema of the generic upstream OIDC client. A config that could
 * never sign anyone in is refused here, so the registration check reports it
 * as `invalid_config` rather than each `start()` failing: userinfo reads
 * with endpoints set by hand that name no userinfo endpoint.
 */
export const upstreamOidcConfigSchema =
  upstreamOidcConfigMembers.superRefine(userinfoReachable);

/**
 * The provider config a preset plugin's `upstreamConfig` makes (#671): the
 * generic client's, with what only a preset may set, since the preset's own
 * code, not a realm's admin, chooses it:
 * {@link UPSTREAM_SIGNED_CLIENT_SECRET} among the client authentication
 * methods, and a `tenantIssuer` for a multi-tenant provider.
 */
export const upstreamOidcClientConfigSchema = upstreamOidcConfigMembers
  .extend({
    clientAuthentication: upstreamPresetClientAuthenticationSchema,
    tenantIssuer: upstreamTenantIssuerSchema.optional(),
  })
  .superRefine(userinfoReachable);

/**
 * A generic provider's config without its client secret (#714): what an
 * admin sets, reads and tests. The secret is write-only, travels sealed and
 * is stored beside the settings (`stored-config.ts`), and it plays no part in
 * discovery, so nothing that only checks a provider needs it.
 */
export const upstreamOidcSettingsSchema = upstreamOidcConfigMembers
  .extend({
    clientAuthentication: z.discriminatedUnion('method', [
      z.strictObject({ method: z.literal('client_secret_basic') }),
      z.strictObject({ method: z.literal('client_secret_post') }),
      z.strictObject({
        method: z.literal('private_key_jwt'),
        /** The algorithm of the key registered with the provider. */
        signingAlgorithm: z
          .enum(UPSTREAM_ASSERTION_ALGORITHMS)
          .default('RS256'),
      }),
    ]),
  })
  .superRefine(userinfoReachable);

/** Refuse userinfo reads with endpoints set by hand that name no userinfo endpoint. */
function userinfoReachable(
  config: {
    readonly fetchUserinfo: boolean;
    readonly endpoints?: { readonly userinfo?: string };
  },
  context: z.RefinementCtx
): void {
  if (
    config.fetchUserinfo &&
    config.endpoints !== undefined &&
    config.endpoints.userinfo === undefined
  ) {
    context.addIssue({
      code: 'custom',
      path: ['endpoints', 'userinfo'],
      message:
        'fetchUserinfo needs a userinfo endpoint among the endpoints set by hand',
    });
  }
}

/** A provider's config as the method reads it, after parsing. */
export type UpstreamOidcConfig = z.output<typeof upstreamOidcConfigSchema>;

/** A provider's config as an admin writes it, before parsing. */
export type UpstreamOidcConfigInput = z.input<typeof upstreamOidcConfigSchema>;

/**
 * The config the client runs on: the generic client's, or the one a preset
 * plugin makes ({@link upstreamOidcClientConfigSchema}), parsed.
 */
export type UpstreamOidcClientConfig = z.output<
  typeof upstreamOidcClientConfigSchema
>;

/** A preset plugin's provider config, before parsing. */
export type UpstreamOidcClientConfigInput = z.input<
  typeof upstreamOidcClientConfigSchema
>;

/** A generic provider's settings, parsed: its config without the client secret. */
export type UpstreamOidcSettings = z.output<typeof upstreamOidcSettingsSchema>;

/** A generic provider's settings, before parsing. */
export type UpstreamOidcSettingsInput = z.input<
  typeof upstreamOidcSettingsSchema
>;

/**
 * What the provider's metadata is read and checked against: a config with or
 * without its client secret.
 */
export type UpstreamOidcMetadataConfig = Omit<
  UpstreamOidcClientConfig,
  'clientAuthentication'
> & {
  readonly clientAuthentication:
    | { readonly method: 'client_secret_basic' | 'client_secret_post' }
    | {
        readonly method:
          | 'private_key_jwt'
          | typeof UPSTREAM_SIGNED_CLIENT_SECRET;
        readonly signingAlgorithm: (typeof UPSTREAM_ASSERTION_ALGORITHMS)[number];
      };
};

/**
 * What a provider's links stand on (#714): its issuer and, with the
 * endpoints set by hand, where its keys and its tokens come from. Whoever
 * answers for these decides which subject an ID token names, so an account
 * linked under one trust is not to be signed in under another.
 */
export interface UpstreamOidcTrust {
  readonly issuer: string;
  /** The key set and token endpoint set by hand; `null` when discovery names them. */
  readonly endpoints: { readonly jwks: string; readonly token: string } | null;
}

/** The trust of a config, stored, parsed or as an admin set it. */
export function upstreamOidcTrust(config: {
  readonly issuer: string;
  readonly endpoints?:
    | { readonly jwks: string; readonly token: string }
    | null
    | undefined;
}): UpstreamOidcTrust {
  return {
    issuer: config.issuer,
    endpoints: config.endpoints
      ? { jwks: config.endpoints.jwks, token: config.endpoints.token }
      : null,
  };
}

/**
 * Whether two configs trust the same provider. A switch between discovery
 * and endpoints set by hand is a change, whatever the endpoints are: the
 * document is the issuer's own word, the endpoints the admin's.
 */
export function sameUpstreamOidcTrust(
  left: UpstreamOidcTrust,
  right: UpstreamOidcTrust
): boolean {
  return (
    left.issuer === right.issuer &&
    left.endpoints?.jwks === right.endpoints?.jwks &&
    left.endpoints?.token === right.endpoints?.token
  );
}

/**
 * The discovery document URL of an issuer: the issuer with a terminating `/`
 * removed, then `/.well-known/openid-configuration` (OpenID Connect
 * Discovery 1.0 §4).
 */
export function discoveryUrl(issuer: string): string {
  return `${issuer.endsWith('/') ? issuer.slice(0, -1) : issuer}/.well-known/openid-configuration`;
}
