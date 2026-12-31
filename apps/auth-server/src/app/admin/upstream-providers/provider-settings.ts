import {
  MAX_UPSTREAM_CLIENT_ID_LENGTH,
  MAX_UPSTREAM_URL_LENGTH,
  sameUpstreamOidcTrust,
  UPSTREAM_ASSERTION_ALGORITHMS,
  UPSTREAM_CLIENT_AUTHENTICATION_METHODS,
  UPSTREAM_ID_TOKEN_ALGORITHMS,
  upstreamClientSecretDestination,
  type UpstreamOidcSettings,
  upstreamOidcSettingsSchema,
  upstreamOidcTrust,
} from '@qauth-labs/fastify-plugin-federation';
import { boundedArray } from '@qauth-labs/shared-validation';
import { z } from 'zod';

import { UnprocessableContentError } from '../../helpers/api-request-errors';
import { mergePatch } from '../clients/fields';
import { SEALED_VALUE_SCHEMA } from '../secrets/secret-members';
import { iconUploadProblem, reencodedIcon } from './provider-icon';
import {
  type ProviderChangeLines,
  providerChangeLines,
  providerCreateLines,
  type ShownProviderIcon,
} from './provider-lines';
import {
  type AdminUpstreamProvider,
  type AdminUpstreamProviderDetail,
  type AdminUpstreamProviderOidc,
  oidcViewOf,
  providerAliasSchema,
  type ProviderIconInput,
  providerIconInputSchema,
  providerNameSchema,
  providerOrderSchema,
} from './provider-representation';

/**
 * WHAT A REQUEST SETS OF AN UPSTREAM PROVIDER (#714): the bodies of
 * `upstreamProviders.create` and `.update`, and what a JSON Merge Patch
 * (RFC 7396) makes of a provider.
 *
 * The settings of a generic provider are the upstream OpenID Connect
 * library's to check (`upstreamOidcSettingsSchema`): the bodies hold each
 * member to its type, and {@link checkOidcDocument} runs the library's schema
 * over the whole, naming what it refuses by its place in the body.
 *
 * Two rules stand on what the provider trusts, its issuer and the key set and
 * token endpoint set by hand:
 *
 * - **Its links end with it.** A change of the trust, a switch between
 *   discovery and endpoints set by hand included, is refused while accounts
 *   are linked, unless the same request unlinks them (`unlinkCredentials`).
 * - **Its client secret does not move.** The stored secret is sealed for the
 *   issuer, or for the token endpoint set by hand (#601). A change of either
 *   needs the secret again.
 */

/** The message of a refused change of a provider. */
export const PROVIDER_REFUSED_MESSAGE =
  'The change of the upstream provider was refused.';

/** One refused member: a JSON Pointer into the body, and why. */
export interface ProviderProblem {
  readonly pointer: string;
  readonly message: string;
}

const urlInput = z.string().min(1).max(MAX_UPSTREAM_URL_LENGTH);

/** The members of a generic provider's settings, as a request writes them. */
const oidcMembers = {
  issuer: urlInput.meta({
    description:
      'The provider’s issuer identifier: an absolute https URL with no query and no fragment, exactly as the provider writes it.',
  }),
  client_id: z.string().min(1).max(MAX_UPSTREAM_CLIENT_ID_LENGTH).meta({
    description: 'The client id QAuth is registered under at the provider.',
  }),
  token_endpoint_auth_method: z
    .enum(UPSTREAM_CLIENT_AUTHENTICATION_METHODS)
    .meta({
      description:
        'How QAuth authenticates at the provider’s token endpoint: with a client secret (client_secret_basic, client_secret_post), or with an assertion the signer signs with the realm’s key for this provider (private_key_jwt).',
    }),
  token_endpoint_auth_signing_alg: z.enum(UPSTREAM_ASSERTION_ALGORITHMS).meta({
    description:
      'The algorithm of the assertions of private_key_jwt, RS256 by default.',
  }),
  scopes: boundedArray(z.array(z.string().max(128)).min(1), 32).meta({
    description:
      'The scopes to ask for, openid among them; openid, email and profile by default.',
  }),
  responseMode: z.enum(['query', 'form_post']).meta({
    description:
      'How the provider sends its authorization response back; query by default.',
  }),
  idTokenSigningAlgorithms: boundedArray(
    z.array(z.enum(UPSTREAM_ID_TOKEN_ALGORITHMS)).min(1),
    UPSTREAM_ID_TOKEN_ALGORITHMS.length
  ).meta({
    description:
      'The algorithms an ID token may be signed with; RS256, PS256, ES256 and EdDSA by default.',
  }),
  fetchUserinfo: z.boolean().meta({
    description:
      'Whether to read the userinfo endpoint after the code exchange; false by default.',
  }),
};

const endpointMembers = {
  authorization: urlInput,
  token: urlInput,
  jwks: urlInput,
  userinfo: urlInput,
  issParameterSupported: z.boolean().meta({
    description:
      'The provider sends iss in its authorization response (RFC 9207): a response without it is refused; false by default.',
  }),
};

const ENDPOINTS_DESCRIPTION =
  'The provider’s endpoints, set by hand, for a provider with no discovery document or on an address only the deployment’s egress allowlist opens. Left out, QAuth reads them from the issuer’s discovery document.';

/** The settings of a new provider. */
const oidcInputSchema = z
  .strictObject({
    issuer: oidcMembers.issuer,
    client_id: oidcMembers.client_id,
    token_endpoint_auth_method: oidcMembers.token_endpoint_auth_method,
    token_endpoint_auth_signing_alg: oidcMembers.token_endpoint_auth_signing_alg
      .nullable()
      .optional(),
    scopes: oidcMembers.scopes.optional(),
    endpoints: z
      .strictObject({
        authorization: endpointMembers.authorization,
        token: endpointMembers.token,
        jwks: endpointMembers.jwks,
        userinfo: endpointMembers.userinfo.nullable().optional(),
        issParameterSupported: endpointMembers.issParameterSupported.optional(),
      })
      .nullable()
      .optional()
      .meta({ description: ENDPOINTS_DESCRIPTION }),
    responseMode: oidcMembers.responseMode.optional(),
    idTokenSigningAlgorithms: oidcMembers.idTokenSigningAlgorithms.optional(),
    fetchUserinfo: oidcMembers.fetchUserinfo.optional(),
  })
  .meta({ id: 'AdminUpstreamProviderOidcSettings' });

/** The settings a patch names. */
const oidcPatchSchema = z
  .strictObject({
    issuer: oidcMembers.issuer.nullable().optional(),
    client_id: oidcMembers.client_id.nullable().optional(),
    token_endpoint_auth_method: oidcMembers.token_endpoint_auth_method
      .nullable()
      .optional(),
    token_endpoint_auth_signing_alg: oidcMembers.token_endpoint_auth_signing_alg
      .nullable()
      .optional(),
    scopes: oidcMembers.scopes.nullable().optional(),
    endpoints: z
      .strictObject({
        authorization: endpointMembers.authorization.nullable().optional(),
        token: endpointMembers.token.nullable().optional(),
        jwks: endpointMembers.jwks.nullable().optional(),
        userinfo: endpointMembers.userinfo.nullable().optional(),
        issParameterSupported: endpointMembers.issParameterSupported
          .nullable()
          .optional(),
      })
      .nullable()
      .optional()
      .meta({
        description: `${ENDPOINTS_DESCRIPTION} null returns the provider to discovery.`,
      }),
    responseMode: oidcMembers.responseMode.nullable().optional(),
    idTokenSigningAlgorithms: oidcMembers.idTokenSigningAlgorithms
      .nullable()
      .optional(),
    fetchUserinfo: oidcMembers.fetchUserinfo.nullable().optional(),
  })
  .meta({ id: 'AdminUpstreamProviderOidcPatch' });

/** The body member each member of the library's settings is written as. */
const BODY_PATH: ReadonlyMap<string, readonly string[]> = new Map([
  ['clientId', ['client_id']],
  ['clientAuthentication', ['token_endpoint_auth_method']],
  ['clientAuthentication.method', ['token_endpoint_auth_method']],
  [
    'clientAuthentication.signingAlgorithm',
    ['token_endpoint_auth_signing_alg'],
  ],
]);

/** What the library makes of a document of settings. */
export type OidcDocumentCheck =
  | { readonly ok: true; readonly settings: UpstreamOidcSettings }
  | { readonly ok: false; readonly problems: readonly ProviderProblem[] };

/** `value` without the members that are `null`: a member left out has its default. */
function withoutNulls(
  value: Readonly<Record<string, unknown>>
): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(value).filter(
      ([, member]) => member !== null && member !== undefined
    )
  );
}

const recordOf = (value: unknown): Record<string, unknown> | undefined =>
  typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;

/** The value at `path` of `document`. */
function valueAt(document: unknown, path: readonly PropertyKey[]): unknown {
  return path.reduce<unknown>(
    (value, part) =>
      (value as Record<PropertyKey, unknown> | undefined)?.[part],
    document
  );
}

/**
 * Check the settings of a generic provider written as the API writes them
 * (`document`, the `oidc` member), with the library's own schema. A problem
 * names the member by its place in the body and never repeats its value.
 */
export function checkOidcDocument(
  document: Readonly<Record<string, unknown>>,
  at = '/oidc'
): OidcDocumentCheck {
  const {
    client_id: clientId,
    token_endpoint_auth_method: method,
    token_endpoint_auth_signing_alg: signingAlgorithm,
    endpoints,
    ...rest
  } = withoutNulls(document);
  const problems: ProviderProblem[] = [];
  if (
    signingAlgorithm !== undefined &&
    method !== undefined &&
    method !== 'private_key_jwt'
  ) {
    problems.push({
      pointer: `${at}/token_endpoint_auth_signing_alg`,
      message:
        'token_endpoint_auth_signing_alg belongs to private_key_jwt alone',
    });
  }
  const endpointsByHand = recordOf(endpoints);
  const parsed = upstreamOidcSettingsSchema.safeParse({
    ...rest,
    clientId,
    clientAuthentication: {
      method,
      ...(method === 'private_key_jwt' && signingAlgorithm !== undefined
        ? { signingAlgorithm }
        : {}),
    },
    ...(endpointsByHand === undefined
      ? {}
      : { endpoints: withoutNulls(endpointsByHand) }),
  });
  if (!parsed.success) {
    for (const issue of parsed.error.issues) {
      const path = BODY_PATH.get(issue.path.join('.')) ?? issue.path;
      const missing = valueAt(document, path) == null;
      problems.push({
        pointer: `${at}${path.map((part) => `/${String(part)}`).join('')}`,
        message:
          missing && issue.code !== 'custom'
            ? `${path.join('.')} is required and has no default`
            : `${path.join('.')} ${issue.message}`,
      });
    }
  }
  return parsed.success && problems.length === 0
    ? { ok: true, settings: parsed.data }
    : { ok: false, problems };
}

/** A generic provider's settings as a patch reads them: each default written out, no `null`. */
function documentOf(
  view: AdminUpstreamProviderOidc | null
): Record<string, unknown> {
  if (view === null) return {};
  const { endpoints } = view;
  return {
    // Whether a secret is set is no setting: the request's clientSecret is.
    ...withoutNulls({
      ...view,
      clientSecretSet: undefined,
      endpoints: undefined,
    }),
    ...(endpoints === null ? {} : { endpoints: withoutNulls(endpoints) }),
  };
}

/** Whether the method sends a client secret. */
const sendsSecret = (
  method: AdminUpstreamProviderOidc['token_endpoint_auth_method']
): boolean => method !== 'private_key_jwt';

/** The endpoints of a view as the library's rules read them. */
const libraryForm = (view: AdminUpstreamProviderOidc) => ({
  issuer: view.issuer,
  ...(view.endpoints === null ? {} : { endpoints: view.endpoints }),
});

/** What a change of an icon stores and shows. */
export interface ProviderIconChange {
  /** The columns of the provider's row. */
  readonly columns: {
    readonly iconName: string | null;
    readonly iconSha256: string | null;
  };
  /** The picture to store, for an upload. */
  readonly image?: ReturnType<typeof reencodedIcon>;
  readonly shown: ShownProviderIcon | null;
}

/** What `input` makes of a provider's icon; `null` removes it. */
export function iconChangeOf(
  input: ProviderIconInput | null
): ProviderIconChange {
  if (input === null) {
    return { columns: { iconName: null, iconSha256: null }, shown: null };
  }
  if ('builtin' in input) {
    return {
      columns: { iconName: input.builtin, iconSha256: null },
      shown: { kind: 'builtin', name: input.builtin },
    };
  }
  const image = reencodedIcon(input.image);
  return {
    columns: { iconName: null, iconSha256: image.sha256 },
    image,
    shown: {
      kind: 'uploaded',
      sha256: image.sha256,
      width: image.width,
      height: image.height,
      size: image.image.length,
    },
  };
}

/** Whether `input` uploads a picture the server refuses. */
const refusedPicture = (input: ProviderIconInput | null | undefined): boolean =>
  input != null &&
  'image' in input &&
  iconUploadProblem(input.image) !== undefined;

const addIssues = (
  context: z.RefinementCtx,
  problems: readonly ProviderProblem[]
): void => {
  for (const { pointer, message } of problems) {
    context.addIssue({
      code: 'custom',
      message,
      path: pointer
        .slice(1)
        .split('/')
        .map((part) => (/^\d+$/.test(part) ? Number(part) : part)),
    });
  }
};

/**
 * The body of `upstreamProviders.create`: a generic OpenID Connect provider.
 * What the library refuses of its settings, a client secret its method does
 * not send, one its method needs and the body lacks, and a provider an
 * approver could not be shown in full are refused here (400), before an
 * approval is filed for it.
 */
export const providerCreateBodySchema = z
  .strictObject({
    alias: providerAliasSchema,
    displayName: providerNameSchema,
    icon: providerIconInputSchema.nullable().optional(),
    order: providerOrderSchema.optional().meta({
      description:
        'Its place among the realm’s providers, lowest first; last by default.',
    }),
    hidden: z.boolean().default(false).meta({
      description:
        'Leave it out of the sign-in page. An authorization request still reaches it with qauth_upstream.',
    }),
    enabled: z
      .boolean()
      .default(true)
      .meta({ description: 'Whether anyone can sign in through it.' }),
    marksVerified: z.boolean().default(true).meta({
      description:
        'The verified switch (ADR-020 §3): an account created through the provider counts as verified, and an email address the provider says is verified is stored as verified. Off, neither is, and an address stored as verified before is asserted no more while it stays off.',
    }),
    oidc: oidcInputSchema,
    clientSecret: SEALED_VALUE_SCHEMA.optional(),
  })
  .superRefine((body, context) => {
    const check = checkOidcDocument(body.oidc);
    if (!check.ok) {
      addIssues(context, check.problems);
      return;
    }
    const method = check.settings.clientAuthentication.method;
    if (sendsSecret(method) && body.clientSecret === undefined) {
      addIssues(context, [
        {
          pointer: '/clientSecret',
          message: `clientSecret is required for ${method}`,
        },
      ]);
    }
    if (!sendsSecret(method) && body.clientSecret !== undefined) {
      addIssues(context, [
        { pointer: '/clientSecret', message: NO_SECRET_MESSAGE },
      ]);
    }
    // A picture that is refused has been, by the icon's own schema.
    const shown = refusedPicture(body.icon) ? { ...body, icon: null } : body;
    addIssues(context, createLinesOf(shown).problems);
  })
  .meta({ id: 'AdminUpstreamProviderCreateRequest' });

/** The body of a creation, parsed. */
export type ProviderCreateBody = z.output<typeof providerCreateBodySchema>;

const NO_SECRET_MESSAGE =
  'private_key_jwt sends no client secret: leave clientSecret out, or choose another method';

/** The settings of a creation the body schema took. */
export function createdSettingsOf(
  body: Pick<ProviderCreateBody, 'oidc'>
): UpstreamOidcSettings {
  const check = checkOidcDocument(body.oidc);
  if (!check.ok) {
    throw new UnprocessableContentError(
      check.problems,
      PROVIDER_REFUSED_MESSAGE
    );
  }
  return check.settings;
}

/** The lines an approver is shown of a creation. */
export function createLinesOf(
  body: Omit<ProviderCreateBody, 'hidden' | 'enabled' | 'marksVerified'> &
    Partial<Pick<ProviderCreateBody, 'hidden' | 'enabled' | 'marksVerified'>>
): ProviderChangeLines {
  return providerCreateLines({
    provider: `oidc_${body.alias}`,
    displayName: body.displayName,
    icon: iconChangeOf(body.icon ?? null).shown,
    order: body.order ?? null,
    hidden: body.hidden ?? false,
    enabled: body.enabled ?? true,
    marksVerified: body.marksVerified ?? true,
    oidc: oidcViewOf(createdSettingsOf(body), body.clientSecret !== undefined),
  });
}

/**
 * The body of `upstreamProviders.update`: a JSON Merge Patch (RFC 7396) of
 * the provider's display settings, its verified switch and, for a generic
 * one, its settings. `clientSecret` and `unlinkCredentials` are no members of
 * the provider: the first replaces the secret nobody can read, the second
 * says that the accounts linked to the provider lose their link.
 */
export const providerPatchBodySchema = z
  .strictObject({
    displayName: providerNameSchema.nullable().optional().meta({
      description:
        'The name on its button. null returns a plugin’s to the plugin’s own name; a generic provider has none to return to (422).',
    }),
    icon: providerIconInputSchema.nullable().optional().meta({
      description: 'The icon on its button, replaced whole; null removes it.',
    }),
    order: providerOrderSchema.optional(),
    hidden: z.boolean().optional().meta({
      description:
        'Leave it out of the sign-in page. An authorization request still reaches it with qauth_upstream.',
    }),
    marksVerified: z.boolean().optional().meta({
      description:
        'The verified switch: whether an account created through the provider from now on counts as verified, and the email address the provider says is verified with it. An account that exists keeps its state.',
    }),
    oidc: oidcPatchSchema.optional(),
    clientSecret: SEALED_VALUE_SCHEMA.optional(),
    unlinkCredentials: z.literal(true).optional().meta({
      description:
        'Unlink every account linked to the provider with this change. Needed to change what a provider with linked accounts trusts: its issuer, its key set or token endpoint set by hand, or whether its endpoints are set by hand; refused with any other change.',
    }),
  })
  .meta({ id: 'AdminUpstreamProviderPatch' });

/** A patch, parsed. */
export type ProviderPatch = z.output<typeof providerPatchBodySchema>;

/** What a patch makes of a provider. */
export interface ProviderUpdate {
  /** The name to store, `null` for a plugin's own; `undefined` when the patch leaves it. */
  readonly displayName: string | null | undefined;
  readonly icon: ProviderIconChange | undefined;
  readonly order: number;
  readonly hidden: boolean;
  readonly marksVerified: boolean;
  /** A generic provider's settings after the change, in the API's form. */
  readonly oidc: AdminUpstreamProviderOidc | null;
  /** The settings to store; `undefined` when the patch leaves them as they are. */
  readonly settings: UpstreamOidcSettings | undefined;
  /** The sealed client secret the patch sets. */
  readonly sealedSecret: string | undefined;
  /** Whether what the provider trusts changes. */
  readonly trustChanges: boolean;
  /**
   * Whether the change ends every link: what the provider trusts changes, and
   * the patch says so. One that does not say so is refused once an account is
   * linked, when it is filed and when it runs.
   */
  readonly unlinks: boolean;
}

/** Whether `after` trusts another provider than `before`, whose settings may be unreadable. */
function trustChanged(
  before: AdminUpstreamProviderOidc | null,
  after: AdminUpstreamProviderOidc
): boolean {
  return (
    before === null ||
    !sameUpstreamOidcTrust(
      upstreamOidcTrust(libraryForm(before)),
      upstreamOidcTrust(libraryForm(after))
    )
  );
}

/** Whether the secret stored under `before` still opens under `after`. */
function secretStays(
  before: AdminUpstreamProviderOidc | null,
  after: Pick<AdminUpstreamProviderOidc, 'issuer' | 'endpoints'>
): boolean {
  return (
    before !== null &&
    sendsSecret(before.token_endpoint_auth_method) &&
    upstreamClientSecretDestination(libraryForm(before)) ===
      upstreamClientSecretDestination(
        libraryForm(after as AdminUpstreamProviderOidc)
      )
  );
}

/** What the patch changes of a generic provider's settings, or what is wrong with it. */
function patchedOidc(
  state: AdminUpstreamProviderDetail,
  patch: ProviderPatch,
  problems: ProviderProblem[]
): Pick<ProviderUpdate, 'oidc' | 'settings' | 'trustChanges'> {
  const before = state.oidc;
  const kept = { oidc: before, settings: undefined, trustChanges: false };
  if (state.kind === 'plugin') {
    if (patch.oidc !== undefined) {
      problems.push({
        pointer: '/oidc',
        message: 'the provider is a plugin: set its config with plugins.update',
      });
    }
    if (patch.clientSecret !== undefined) {
      problems.push({
        pointer: '/clientSecret',
        message:
          'the provider is a plugin: set its secrets with plugins.update',
      });
    }
    return kept;
  }
  if (patch.oidc === undefined && patch.clientSecret === undefined) return kept;

  const document = mergePatch(documentOf(before), patch.oidc ?? {}) as Record<
    string,
    unknown
  >;
  // The algorithm goes with the method that used it, unless the patch names it.
  if (
    document['token_endpoint_auth_method'] !== 'private_key_jwt' &&
    patch.oidc?.token_endpoint_auth_signing_alg === undefined
  ) {
    delete document['token_endpoint_auth_signing_alg'];
  }
  const check = checkOidcDocument(document);
  if (!check.ok) {
    problems.push(...check.problems);
    return kept;
  }
  const after = oidcViewOf(check.settings, false);
  const stays = secretStays(before, after);
  const sends = sendsSecret(after.token_endpoint_auth_method);
  if (!sends && patch.clientSecret !== undefined) {
    problems.push({ pointer: '/clientSecret', message: NO_SECRET_MESSAGE });
  }
  if (sends && !stays && patch.clientSecret === undefined) {
    problems.push({
      pointer: '/clientSecret',
      message:
        before !== null && sendsSecret(before.token_endpoint_auth_method)
          ? 'clientSecret is required: the stored one was set for another issuer or token endpoint, and is never sent to this one'
          : `clientSecret is required for ${after.token_endpoint_auth_method}`,
    });
  }
  return {
    oidc: {
      ...after,
      clientSecretSet:
        sends &&
        (patch.clientSecret !== undefined ||
          (stays && before?.clientSecretSet === true)),
    },
    settings: check.settings,
    trustChanges: trustChanged(before, after),
  };
}

/** What `body`, a patch the route's schema parsed, makes of `state`, and what is wrong with it. */
export function applyProviderPatch(
  state: AdminUpstreamProviderDetail,
  body: unknown
): {
  readonly update: ProviderUpdate;
  readonly problems: readonly ProviderProblem[];
} {
  const patch = (recordOf(body) ?? {}) as ProviderPatch;
  const problems: ProviderProblem[] = [];
  if (patch.displayName === null && state.kind === 'oidc') {
    problems.push({
      pointer: '/displayName',
      message: 'displayName is required and has no default',
    });
  }
  const oidc = patchedOidc(state, patch, problems);
  if (
    oidc.trustChanges &&
    state.linkedCredentials > 0 &&
    patch.unlinkCredentials !== true
  ) {
    problems.push({
      pointer: '/unlinkCredentials',
      message: `${state.linkedCredentials} accounts are linked to the provider as it is: a change of its issuer, of its key set or token endpoint set by hand, or between discovery and endpoints set by hand must unlink them. Send unlinkCredentials true to unlink them with this change`,
    });
  }
  if (
    !oidc.trustChanges &&
    patch.unlinkCredentials === true &&
    problems.length === 0
  ) {
    problems.push({
      pointer: '/unlinkCredentials',
      message:
        'the change leaves what the provider trusts as it is, so it unlinks nobody',
    });
  }
  return {
    update: {
      displayName: patch.displayName,
      icon: patch.icon === undefined ? undefined : iconChangeOf(patch.icon),
      order: patch.order ?? state.order,
      hidden: patch.hidden ?? state.hidden,
      marksVerified: patch.marksVerified ?? state.marksVerified,
      ...oidc,
      unlinks: oidc.trustChanges && patch.unlinkCredentials === true,
      sealedSecret: patch.clientSecret?.sealed,
    },
    problems,
  };
}

/** The lines an approver is shown of a patch of `state`. */
export function patchLinesOf(
  state: AdminUpstreamProviderDetail,
  update: ProviderUpdate
): ProviderChangeLines {
  return providerChangeLines(state, {
    displayName: update.displayName,
    icon: update.icon === undefined ? undefined : update.icon.shown,
    order: update.order,
    hidden: update.hidden,
    marksVerified: update.marksVerified,
    oidc: update.oidc,
    secretChanges: update.sealedSecret !== undefined,
    unlinks: update.unlinks,
  });
}

/**
 * Refuse a patch of `state` that `upstreamProviders.update` refuses, and
 * answer what it makes of it.
 *
 * @throws UnprocessableContentError naming each refused member
 */
export function assertProviderUpdate(
  state: AdminUpstreamProviderDetail,
  body: unknown
): ProviderUpdate {
  const { update, problems } = applyProviderPatch(state, body);
  if (problems.length > 0)
    throw new UnprocessableContentError(problems, PROVIDER_REFUSED_MESSAGE);
  const shown = patchLinesOf(state, update).problems;
  if (shown.length > 0)
    throw new UnprocessableContentError(shown, PROVIDER_REFUSED_MESSAGE);
  return update;
}

/**
 * The providers of a new order (`upstreamProviders.reorder`), each with the
 * place it gets.
 *
 * @throws UnprocessableContentError when `body` does not name each provider
 *   of the realm once
 */
export function assertProviderOrder(
  state: readonly AdminUpstreamProvider[],
  body: unknown
): readonly { readonly provider: string; readonly order: number }[] {
  const named = ((recordOf(body) ?? {})['providers'] ??
    []) as readonly string[];
  const held = new Set(state.map(({ provider }) => provider));
  const problems: ProviderProblem[] = [];
  const seen = new Set<string>();
  named.forEach((provider, index) => {
    if (!held.has(provider)) {
      problems.push({
        pointer: `/providers/${index}`,
        message: `the realm has no provider ${provider}`,
      });
    } else if (seen.has(provider)) {
      problems.push({
        pointer: `/providers/${index}`,
        message: `${provider} is named twice`,
      });
    }
    seen.add(provider);
  });
  const missing = [...held].filter((provider) => !seen.has(provider));
  if (missing.length > 0) {
    problems.push({
      pointer: '/providers',
      message: `name every provider of the realm once: ${missing.join(', ')} ${missing.length === 1 ? 'is' : 'are'} missing`,
    });
  }
  if (problems.length > 0)
    throw new UnprocessableContentError(problems, PROVIDER_REFUSED_MESSAGE);
  return named.map((provider, order) => ({ provider, order }));
}
