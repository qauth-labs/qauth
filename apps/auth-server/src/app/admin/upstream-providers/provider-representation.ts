import { createHash } from 'node:crypto';

import type {
  RealmAuthMethodPlugin,
  RealmUpstreamProvider,
} from '@qauth-labs/fastify-plugin-db';
import {
  type DescribedAuthMethodPlugin,
  MAX_UPSTREAM_CLIENT_ID_LENGTH,
  MAX_UPSTREAM_URL_LENGTH,
  UPSTREAM_ASSERTION_ALGORITHMS,
  UPSTREAM_CLIENT_AUTHENTICATION_METHODS,
  UPSTREAM_ID_TOKEN_ALGORITHMS,
  upstreamClientSecretMissing,
  UpstreamOidcConfigError,
  upstreamOidcRedirectUri,
  type UpstreamOidcSettings,
  upstreamOidcSettingsOf,
} from '@qauth-labs/fastify-plugin-federation';
import { z } from 'zod';

import { rfc3339 } from '../../api-conventions/time';
import {
  buttonName,
  compareUpstreamProviders,
  MAX_PROVIDER_NAME_LENGTH,
  showable,
} from '../../helpers/upstream-provider-display';
import {
  BUILT_IN_UPSTREAM_PROVIDER_ICON_NAMES,
  upstreamProviderIconDigest,
  upstreamProviderIconUrl,
} from '../../helpers/upstream-provider-icons';
import {
  iconUploadProblem,
  PROVIDER_ICON_MAX_BASE64_LENGTH,
  PROVIDER_ICON_MAX_DIMENSION,
  PROVIDER_ICON_MAX_UPLOAD_BYTES,
} from './provider-icon';

/**
 * THE REPRESENTATION OF AN UPSTREAM IDENTITY PROVIDER (ADR-020 §3, issue
 * #714): a provider of a realm as an admin reads it, and the state its
 * operations render and bind an approval to.
 *
 * A provider is a generic OpenID Connect provider, a row of
 * `realm_upstream_providers`, or an installed AuthMethod plugin the realm has
 * configured, its row of `realm_auth_method_plugins`. Both are named by their
 * type and carry the same display settings; the settings a generic one signs
 * people in with are its `oidc` member. A plugin's own config is the plugin
 * API's (`../plugins/`), and is not shown here.
 *
 * It never holds a client secret: `clientSecretSet` says whether one is
 * stored. It imports no environment, as the operation registry imports it.
 */

/** The highest display order. */
export const MAX_PROVIDER_ORDER = 9999;

/** The most characters of an alias: a type is `oidc_` and it. */
export const MAX_PROVIDER_ALIAS_LENGTH = 58;

const isoTime = z.iso.datetime();

/** A provider's alias, as a create names it. */
export const providerAliasSchema = z
  .string()
  .regex(/^[a-z0-9][a-z0-9_]{0,57}$/)
  .meta({
    description: `The provider's alias, unique in the realm: 1 to ${MAX_PROVIDER_ALIAS_LENGTH} lower-case letters, digits and _. It is the routing id: an authorization request names the provider with qauth_upstream, and its type, oidc_ and the alias, is part of its redirect URI and the source of what it sends. It never changes.`,
  });

/** The name of a provider's button. */
export const providerNameSchema = z
  .string()
  .min(1)
  .max(MAX_PROVIDER_NAME_LENGTH)
  .refine((name) => buttonName(name) === name && showable(name), {
    message:
      'is one line of text the sign-in page can show, with no white space around it and no control or bidirectional character',
  })
  .meta({
    description: `The name on the provider's button, after "Sign in with": 1 to ${MAX_PROVIDER_NAME_LENGTH} characters of one line, with no white space around it.`,
  });

/** A provider's place in the list. */
export const providerOrderSchema = z.int().min(0).max(MAX_PROVIDER_ORDER).meta({
  description:
    'The provider’s place among the realm’s, lowest first. Among equals the OpenID Connect ones come first, each kind by its type.',
});

/** What a request sets an icon to. */
export const providerIconInputSchema = z
  .union([
    z.strictObject({
      builtin: z.enum(BUILT_IN_UPSTREAM_PROVIDER_ICON_NAMES).meta({
        description: 'A built-in icon, by name.',
      }),
    }),
    z.strictObject({
      image: z
        .base64()
        .max(PROVIDER_ICON_MAX_BASE64_LENGTH)
        .superRefine((image, context) => {
          const problem = iconUploadProblem(image);
          if (problem !== undefined)
            context.addIssue({ code: 'custom', message: problem });
        })
        .meta({
          description: `An icon to upload: a PNG of at most ${PROVIDER_ICON_MAX_UPLOAD_BYTES} bytes and ${PROVIDER_ICON_MAX_DIMENSION} by ${PROVIDER_ICON_MAX_DIMENSION} pixels, as base64. The server re-encodes it and stores only the re-encoded image.`,
        }),
    }),
  ])
  .meta({
    id: 'AdminUpstreamProviderIconChange',
    description:
      'The icon of the provider’s button: a built-in one, or a PNG to upload.',
  });

/** What a request sets an icon to, parsed. */
export type ProviderIconInput = z.infer<typeof providerIconInputSchema>;

/** A provider's icon, as the API shows it. */
const providerIconSchema = z
  .object({
    kind: z.enum(['builtin', 'uploaded']).meta({
      description:
        'builtin: one of the built-in icons. uploaded: a PNG an admin uploaded.',
    }),
    name: z.string().nullable().meta({
      description: 'The built-in icon’s name; null for an uploaded one.',
    }),
    sha256: z.string().nullable().meta({
      description:
        'The lower-case hex SHA-256 of the PNG; null for a built-in icon this server does not know.',
    }),
    url: z.string().nullable().meta({
      description:
        'Where the realm serves it, on its own origin; null while the realm has no issuer.',
    }),
  })
  .meta({ id: 'AdminUpstreamProviderIcon' });

const shownUrl = z.string().max(MAX_UPSTREAM_URL_LENGTH);

/** The endpoints of a provider, set by hand. */
const shownEndpointsSchema = z
  .object({
    authorization: shownUrl,
    token: shownUrl,
    jwks: shownUrl,
    userinfo: shownUrl.nullable(),
    issParameterSupported: z.boolean().meta({
      description:
        'The provider sends iss in its authorization response (RFC 9207): a response without it is refused.',
    }),
  })
  .meta({ id: 'AdminUpstreamProviderEndpoints' });

/** The settings of a generic OpenID Connect provider, as the API shows them. */
const providerOidcSchema = z
  .object({
    issuer: shownUrl.meta({
      description: 'The provider’s issuer identifier, compared byte for byte.',
    }),
    client_id: z.string().max(MAX_UPSTREAM_CLIENT_ID_LENGTH).meta({
      description: 'The client id QAuth is registered under at the provider.',
    }),
    token_endpoint_auth_method: z
      .enum(UPSTREAM_CLIENT_AUTHENTICATION_METHODS)
      .meta({
        description:
          'How QAuth authenticates at the provider’s token endpoint.',
      }),
    token_endpoint_auth_signing_alg: z
      .enum(UPSTREAM_ASSERTION_ALGORITHMS)
      .nullable()
      .meta({
        description:
          'The algorithm of the client assertions of private_key_jwt; null otherwise.',
      }),
    clientSecretSet: z.boolean().meta({
      description:
        'Whether a client secret is stored. Its value is never shown. A provider that authenticates with one and holds none signs nobody in and cannot be turned on.',
    }),
    scopes: z
      .array(z.string())
      .meta({ description: 'The scopes QAuth asks the provider for.' }),
    endpoints: shownEndpointsSchema.nullable().meta({
      description:
        'The provider’s endpoints, set by hand; null when QAuth reads them from the issuer’s discovery document.',
    }),
    responseMode: z.enum(['query', 'form_post']).meta({
      description: 'How the provider sends its authorization response back.',
    }),
    idTokenSigningAlgorithms: z
      .array(z.enum(UPSTREAM_ID_TOKEN_ALGORITHMS))
      .meta({
        description: 'The algorithms an ID token may be signed with.',
      }),
    fetchUserinfo: z.boolean().meta({
      description:
        'Whether QAuth reads the provider’s userinfo endpoint after the code exchange.',
    }),
  })
  .meta({ id: 'AdminUpstreamProviderOidc' });

/** The settings of a generic provider, as the API shows them. */
export type AdminUpstreamProviderOidc = z.infer<typeof providerOidcSchema>;

const providerMembers = {
  provider: z.string().meta({
    description:
      'The provider’s type, which names it in this API, in qauth_upstream and in its redirect URI: oidc_ and its alias, or the type of the plugin’s AuthMethod. Never changes.',
  }),
  kind: z.enum(['oidc', 'plugin']).meta({
    description:
      'oidc: a generic OpenID Connect provider. plugin: an installed AuthMethod plugin the realm has configured.',
  }),
  alias: z.string().nullable().meta({
    description: 'The alias of a generic provider; null for a plugin.',
  }),
  plugin: z.string().nullable().meta({
    description:
      'The plugin’s name, by which plugins.get and plugins.update read and set its config; null for a generic provider.',
  }),
  displayName: z.string().meta({
    description:
      'The name on its button. A plugin’s own name until an admin sets one.',
  }),
  icon: providerIconSchema
    .nullable()
    .meta({ description: 'The icon on its button, or null.' }),
  order: z.int().meta({
    description:
      'Its place among the realm’s providers, lowest first. The sign-in page lists the first 16 that are on and not hidden.',
  }),
  hidden: z.boolean().meta({
    description:
      'Left out of the sign-in page. An authorization request still reaches it with qauth_upstream.',
  }),
  enabled: z
    .boolean()
    .meta({ description: 'Whether anyone can sign in through it.' }),
  marksVerified: z.boolean().meta({
    description:
      'The verified switch (ADR-020 §3): an account created through the provider counts as verified, and an email address the provider says is verified is stored as verified. Off, neither is.',
  }),
  oidc: providerOidcSchema.nullable().meta({
    description:
      'The settings of a generic provider. null for a plugin, and for a row whose stored settings this server cannot read: an update that sets every required one replaces them.',
  }),
  redirectUri: z.string().nullable().meta({
    description:
      'The redirect URI to register at the provider. null for a plugin that is no OpenID Connect provider, whose own documentation names it, and while the realm has no issuer.',
  }),
  version: z.int().min(1).meta({
    description:
      'Raised by one with every change. The ETag names it together with createdAt, so one deleted and created again has another. A plugin’s is the version of the realm’s state of it, which its config shares.',
  }),
  createdAt: isoTime,
  updatedAt: isoTime,
};

/** A provider, as the list shows it. */
export const adminUpstreamProviderSchema = z
  .object(providerMembers)
  .meta({ id: 'AdminUpstreamProvider' });

/** A provider, as the operations on it alone show it. */
export const adminUpstreamProviderDetailSchema = z
  .object({
    ...providerMembers,
    linkedCredentials: z.int().min(0).meta({
      description:
        'How many accounts are linked to the provider. They sign in through it, and a change of what it trusts, or its deletion, ends each link.',
    }),
  })
  .meta({ id: 'AdminUpstreamProviderDetail' });

/** A provider, as the admin API lists it. */
export type AdminUpstreamProvider = z.infer<typeof adminUpstreamProviderSchema>;

/** A provider with how many accounts are linked to it: what its operations read and bind to. */
export type AdminUpstreamProviderDetail = z.infer<
  typeof adminUpstreamProviderDetailSchema
>;

/** A generic provider's settings, as the library holds them, in the API's form. */
export function oidcViewOf(
  settings: UpstreamOidcSettings,
  clientSecretSet: boolean
): AdminUpstreamProviderOidc {
  const { clientAuthentication, endpoints } = settings;
  return {
    issuer: settings.issuer,
    client_id: settings.clientId,
    token_endpoint_auth_method: clientAuthentication.method,
    token_endpoint_auth_signing_alg:
      clientAuthentication.method === 'private_key_jwt'
        ? clientAuthentication.signingAlgorithm
        : null,
    clientSecretSet,
    scopes: [...settings.scopes],
    endpoints:
      endpoints === undefined
        ? null
        : {
            authorization: endpoints.authorization,
            token: endpoints.token,
            jwks: endpoints.jwks,
            userinfo: endpoints.userinfo ?? null,
            issParameterSupported: endpoints.issParameterSupported,
          },
    responseMode: settings.responseMode,
    idTokenSigningAlgorithms: [...settings.idTokenSigningAlgorithms],
    fetchUserinfo: settings.fetchUserinfo,
  };
}

/** The settings a row stores, in the API's form; `null` for ones this server cannot read. */
function storedOidcView(config: unknown): AdminUpstreamProviderOidc | null {
  let settings: UpstreamOidcSettings;
  try {
    settings = upstreamOidcSettingsOf(config);
  } catch (error) {
    if (error instanceof UpstreamOidcConfigError) return null;
    throw error;
  }
  return oidcViewOf(
    settings,
    settings.clientAuthentication.method !== 'private_key_jwt' &&
      !upstreamClientSecretMissing(config)
  );
}

/** The columns both kinds of row hold. */
type DisplayColumns = Pick<
  RealmUpstreamProvider,
  | 'displayOrder'
  | 'hidden'
  | 'enabled'
  | 'marksVerified'
  | 'iconName'
  | 'iconSha256'
  | 'version'
  | 'createdAt'
  | 'updatedAt'
>;

/** What the realm a provider is shown in gives it: the origin of its URLs. */
export interface ProviderRealm {
  readonly issuer: string | null;
}

function shownColumns(realm: ProviderRealm, type: string, row: DisplayColumns) {
  const builtIn = row.iconSha256 === null;
  return {
    icon:
      row.iconName === null && row.iconSha256 === null
        ? null
        : {
            kind: builtIn ? ('builtin' as const) : ('uploaded' as const),
            name: builtIn ? row.iconName : null,
            sha256: upstreamProviderIconDigest(row) ?? null,
            url:
              realm.issuer === null
                ? null
                : (upstreamProviderIconUrl(realm.issuer, type, row) ?? null),
          },
    order: row.displayOrder,
    hidden: row.hidden,
    enabled: row.enabled,
    marksVerified: row.marksVerified,
    version: row.version,
    createdAt: rfc3339(row.createdAt),
    updatedAt: rfc3339(row.updatedAt),
  };
}

const redirectUriOf = (realm: ProviderRealm, type: string): string | null =>
  realm.issuer === null
    ? null
    : upstreamOidcRedirectUri(new URL(realm.issuer).origin, type);

/** A generic provider, as the admin API shows it. */
export function genericProviderOf(
  realm: ProviderRealm,
  row: RealmUpstreamProvider
): AdminUpstreamProvider {
  return {
    provider: row.type,
    kind: 'oidc',
    alias: row.type.slice('oidc_'.length),
    plugin: null,
    displayName: row.displayName,
    oidc: storedOidcView(row.config),
    redirectUri: redirectUriOf(realm, row.type),
    ...shownColumns(realm, row.type, row),
  };
}

/** The installed plugin's provider in a realm, whose state of it is `row`. */
export function pluginProviderOf(
  realm: ProviderRealm,
  plugin: Pick<
    DescribedAuthMethodPlugin,
    'id' | 'type' | 'displayName' | 'kind'
  >,
  row: RealmAuthMethodPlugin
): AdminUpstreamProvider {
  return {
    provider: plugin.type,
    kind: 'plugin',
    alias: null,
    plugin: plugin.id,
    displayName: row.displayName ?? plugin.displayName,
    oidc: null,
    // A preset runs on the server's own client, whose callback this is.
    redirectUri:
      plugin.kind === 'upstream-oidc-preset'
        ? redirectUriOf(realm, plugin.type)
        : null,
    ...shownColumns(realm, plugin.type, row),
  };
}

/** `providers` in the realm's order, as the sign-in page lists them. */
export function inOrder(
  providers: readonly AdminUpstreamProvider[]
): AdminUpstreamProvider[] {
  return [...providers].sort((left, right) =>
    compareUpstreamProviders(
      { type: left.provider, order: left.order },
      { type: right.provider, order: right.order }
    )
  );
}

/**
 * The version of a provider, as the opaque value of its `ETag`: its row
 * version, with when the row was created. An alias is free again once its
 * provider is deleted, and a new row starts at version 1: an approval given
 * for the old provider must not run on the new one.
 */
export function adminUpstreamProviderVersion(
  provider: Pick<AdminUpstreamProvider, 'version' | 'createdAt'>
): string {
  return `${provider.version}.${Date.parse(provider.createdAt)}`;
}

/**
 * The version of the realm's order of its providers: a digest of which there
 * are and where each stands, so a change of a provider's name, say, leaves an
 * order an admin is arranging as it is.
 */
export function providerOrderVersion(
  providers: readonly Pick<AdminUpstreamProvider, 'provider' | 'order'>[]
): string {
  return createHash('sha256')
    .update(
      JSON.stringify(providers.map(({ provider, order }) => [provider, order])),
      'utf8'
    )
    .digest('base64url');
}
