import type { AdminSchemas } from '@qauth-labs/admin';

/**
 * WHAT THE FORM OF AN IDENTITY PROVIDER HOLDS AND SENDS (#714): its fields,
 * what is wrong with them, the body of a new provider and the JSON Merge
 * Patch of a stored one.
 *
 * Two rules of the admin API are read here too, so the form asks for what a
 * change needs before it is sent; the admin API holds them all the same:
 *
 * - **The client secret is entered again** when the change sends it somewhere
 *   else: another issuer, or another token endpoint set by hand. The stored
 *   one is sealed for the old place and never goes to the new one.
 * - **The links end** when the change makes the provider another one: another
 *   issuer, another key set or token endpoint set by hand, or a switch
 *   between discovery and endpoints set by hand. While accounts are linked,
 *   the change says so itself (`unlinkCredentials`).
 */

type Oidc = AdminSchemas.AdminUpstreamProviderOidc;
export type AuthMethod = Oidc['token_endpoint_auth_method'];
export type SigningAlgorithm = NonNullable<
  Oidc['token_endpoint_auth_signing_alg']
>;
export type IdTokenAlgorithm = Oidc['idTokenSigningAlgorithms'][number];
export type BuiltInIcon = Extract<
  AdminSchemas.AdminUpstreamProviderIconChangeInput,
  { readonly builtin: unknown }
>['builtin'];

/** How QAuth authenticates at a provider's token endpoint, the usual one first. */
export const AUTH_METHODS: readonly AuthMethod[] = [
  'client_secret_basic',
  'client_secret_post',
  'private_key_jwt',
];
/** The algorithms of an assertion of `private_key_jwt`, the default first. */
export const SIGNING_ALGORITHMS: readonly SigningAlgorithm[] = [
  'RS256',
  'ES256',
  'EdDSA',
];
/** The algorithms an ID token may be signed with. */
export const ID_TOKEN_ALGORITHMS: readonly IdTokenAlgorithm[] = [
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
];
/** The ones a new provider takes. */
const DEFAULT_ID_TOKEN_ALGORITHMS: readonly IdTokenAlgorithm[] = [
  'RS256',
  'PS256',
  'ES256',
  'EdDSA',
];
const DEFAULT_SCOPES: readonly string[] = ['openid', 'email', 'profile'];

/** The built-in icons, by the names the admin API gives them. */
export const BUILT_IN_ICONS: readonly BuiltInIcon[] = [
  'briefcase',
  'building',
  'globe',
  'graduation-cap',
  'key',
  'landmark',
  'shield',
  'users',
];

/** The bounds of the admin API. */
export const NAME_MAX_LENGTH = 64;
export const ALIAS_MAX_LENGTH = 58;
export const URL_MAX_LENGTH = 2048;
export const CLIENT_ID_MAX_LENGTH = 255;
export const SECRET_MAX_LENGTH = 1024;
export const SCOPES_MAX = 32;

const ALIAS = /^[a-z0-9][a-z0-9_]{0,57}$/;
/** Whether `alias` is one the admin API takes. */
export const isAlias = (alias: string): boolean => ALIAS.test(alias);
/** One line of text: no control, format, private or unpaired character, no line or paragraph separator. */
const ONE_LINE = /^[^\p{C}\p{Zl}\p{Zp}]+$/u;
/** A scope token (RFC 6749 §3.3): printable ASCII but space, `"` and `\`. */
const SCOPE_TOKEN = /^[\x21\x23-\x5b\x5d-\x7e]{1,128}$/;
/** What a client secret never holds: a control character. */
const CONTROL = /\p{Cc}/u;

/** What the form does with the icon. */
export type IconChoice =
  /** The one it has, an uploaded one or none. */
  | { readonly kind: 'keep' }
  | { readonly kind: 'none' }
  | { readonly kind: 'builtin'; readonly name: BuiltInIcon }
  /** An upload whose file is still to be chosen. */
  | { readonly kind: 'pending' }
  /** A PNG chosen in the form, as base64. */
  | { readonly kind: 'upload'; readonly image: string; readonly file: string };

/** What the form holds. */
export interface ProviderDraft {
  /** A new provider's alias; a stored one's never changes. */
  readonly alias: string;
  readonly displayName: string;
  readonly icon: IconChoice;
  readonly hidden: boolean;
  readonly marksVerified: boolean;
  /** Whether a new provider is on at once; a stored one is switched on its own. */
  readonly enabled: boolean;
  readonly issuer: string;
  readonly clientId: string;
  readonly method: AuthMethod;
  readonly signingAlgorithm: SigningAlgorithm;
  /** A new client secret; empty to keep the stored one. */
  readonly secret: string;
  /** The scopes, separated by spaces. */
  readonly scopes: string;
  /** Whether the endpoints are set by hand. */
  readonly manual: boolean;
  readonly authorization: string;
  readonly token: string;
  readonly jwks: string;
  readonly userinfo: string;
  readonly issParameterSupported: boolean;
  readonly responseMode: Oidc['responseMode'];
  readonly idTokenAlgorithms: readonly IdTokenAlgorithm[];
  readonly fetchUserinfo: boolean;
}

/** A new provider's form, with the admin API's defaults. */
export const NEW_PROVIDER: ProviderDraft = {
  alias: '',
  displayName: '',
  icon: { kind: 'none' },
  hidden: false,
  marksVerified: true,
  enabled: true,
  issuer: '',
  clientId: '',
  method: 'client_secret_basic',
  signingAlgorithm: 'RS256',
  secret: '',
  scopes: DEFAULT_SCOPES.join(' '),
  manual: false,
  authorization: '',
  token: '',
  jwks: '',
  userinfo: '',
  issParameterSupported: false,
  responseMode: 'query',
  idTokenAlgorithms: DEFAULT_ID_TOKEN_ALGORITHMS,
  fetchUserinfo: false,
};

/** The form of a stored provider. One whose settings nobody can read starts them from nothing. */
export function draftOf(
  provider: AdminSchemas.AdminUpstreamProvider
): ProviderDraft {
  const { oidc } = provider;
  return {
    ...NEW_PROVIDER,
    alias: provider.alias ?? '',
    displayName: provider.displayName,
    icon: { kind: 'keep' },
    hidden: provider.hidden,
    marksVerified: provider.marksVerified,
    enabled: provider.enabled,
    ...(oidc === null
      ? {}
      : {
          issuer: oidc.issuer,
          clientId: oidc.client_id,
          method: oidc.token_endpoint_auth_method,
          signingAlgorithm: oidc.token_endpoint_auth_signing_alg ?? 'RS256',
          scopes: oidc.scopes.join(' '),
          manual: oidc.endpoints !== null,
          authorization: oidc.endpoints?.authorization ?? '',
          token: oidc.endpoints?.token ?? '',
          jwks: oidc.endpoints?.jwks ?? '',
          userinfo: oidc.endpoints?.userinfo ?? '',
          issParameterSupported: oidc.endpoints?.issParameterSupported ?? false,
          responseMode: oidc.responseMode,
          idTokenAlgorithms: oidc.idTokenSigningAlgorithms,
          fetchUserinfo: oidc.fetchUserinfo,
        }),
  };
}

/** `draft` as it is sent: no space around a typed value. */
export function trimmed(draft: ProviderDraft): ProviderDraft {
  return {
    ...draft,
    alias: draft.alias.trim(),
    displayName: draft.displayName.trim(),
    issuer: draft.issuer.trim(),
    clientId: draft.clientId.trim(),
    authorization: draft.authorization.trim(),
    token: draft.token.trim(),
    jwks: draft.jwks.trim(),
    userinfo: draft.userinfo.trim(),
  };
}

/** The scopes the form names, each once. */
export const scopesOf = (draft: Pick<ProviderDraft, 'scopes'>): string[] => [
  ...new Set(draft.scopes.split(/[\s,]+/).filter((scope) => scope !== '')),
];

/** Whether the method sends a client secret. */
export const sendsSecret = (method: AuthMethod): boolean =>
  method !== 'private_key_jwt';

/** Why the change needs the client secret, or `null` when it needs none. */
export type SecretNeed =
  /** The provider had none to keep. */
  | 'none-stored'
  /** The stored one was set for another issuer or token endpoint. */
  | 'moved';

/**
 * Whether, and why, `draft` needs a client secret entered, as the admin API asks for one. A
 * provider whose secret is still to be entered, such as an imported one, may change without it.
 */
export function secretNeedOf(
  before: Oidc | null,
  draft: ProviderDraft
): SecretNeed | null {
  if (!sendsSecret(draft.method)) return null;
  if (before === null || !sendsSecret(before.token_endpoint_auth_method))
    return 'none-stored';
  const token = draft.manual ? draft.token : null;
  return before.issuer === draft.issuer &&
    (before.endpoints?.token ?? null) === token
    ? null
    : 'moved';
}

/** Whether `draft` makes the stored provider another one, which ends its links. */
export function trustChanges(
  before: Oidc | null,
  draft: ProviderDraft
): boolean {
  if (before === null) return true;
  const { endpoints } = before;
  if (before.issuer !== draft.issuer || (endpoints !== null) !== draft.manual)
    return true;
  return (
    endpoints !== null &&
    (endpoints.jwks !== draft.jwks || endpoints.token !== draft.token)
  );
}

/** What is wrong with a field of the form. */
export type DraftProblem =
  | 'alias'
  | 'alias-taken'
  | 'name'
  | 'url'
  | 'issuer'
  | 'client-id'
  | 'secret'
  | 'secret-needed'
  | 'secret-moved'
  | 'scopes'
  | 'algorithms'
  | 'icon';

/** The fields of the form a problem may name. */
export type DraftField =
  | 'alias'
  | 'displayName'
  | 'issuer'
  | 'clientId'
  | 'secret'
  | 'scopes'
  | 'authorization'
  | 'token'
  | 'jwks'
  | 'userinfo'
  | 'idTokenAlgorithms'
  | 'icon';

/**
 * Whether `value` is an address the admin API takes: absolute `https`, no credentials, no
 * fragment, and its host written as it is called, so one in look-alike letters is refused before
 * its review and not after its approval.
 */
export function isHttpsAddress(value: string): boolean {
  if (value.length > URL_MAX_LENGTH || !/^[\x21-\x5b\x5d-\x7e]+$/.test(value))
    return false;
  if (value.includes('#')) return false;
  const written = /^https:\/\/([^/?#]+)/i.exec(value)?.[1]?.toLowerCase();
  try {
    const { host } = new URL(value);
    return host !== '' && (written === host || written === `${host}:443`);
  } catch {
    return false;
  }
}

/** Whether `name` is one the sign-in page can show on a button. */
const nameOk = (name: string): boolean =>
  name !== '' && name.length <= NAME_MAX_LENGTH && ONE_LINE.test(name);

/** What is wrong with the display fields, which a plugin's form has alone. */
export function displayProblems(
  draft: ProviderDraft
): Partial<Readonly<Record<DraftField, DraftProblem>>> {
  return {
    ...(nameOk(draft.displayName) ? {} : { displayName: 'name' }),
    ...(draft.icon.kind === 'pending' ? { icon: 'icon' } : {}),
  };
}

/**
 * What is wrong with the form of a generic provider, by field: a stored one's (`before`), or a
 * new one's, whose alias must be free (`taken`). `draft` is trimmed.
 */
export function draftProblems(
  draft: ProviderDraft,
  context: { readonly before: Oidc | null; readonly taken?: readonly string[] }
): Partial<Readonly<Record<DraftField, DraftProblem>>> {
  const problems: Partial<Record<DraftField, DraftProblem>> = {
    ...displayProblems(draft),
  };
  if (context.taken !== undefined) {
    if (!isAlias(draft.alias)) problems.alias = 'alias';
    else if (context.taken.includes(`oidc_${draft.alias}`))
      problems.alias = 'alias-taken';
  }
  if (!isHttpsAddress(draft.issuer) || draft.issuer.includes('?'))
    problems.issuer = 'issuer';
  if (draft.clientId === '' || draft.clientId.length > CLIENT_ID_MAX_LENGTH) {
    problems.clientId = 'client-id';
  }
  const need = secretNeedOf(context.before, draft);
  if (sendsSecret(draft.method)) {
    if (draft.secret === '') {
      if (need !== null)
        problems.secret = need === 'moved' ? 'secret-moved' : 'secret-needed';
    } else if (
      draft.secret.length > SECRET_MAX_LENGTH ||
      CONTROL.test(draft.secret)
    ) {
      problems.secret = 'secret';
    }
  }
  const scopes = scopesOf(draft);
  if (
    !scopes.includes('openid') ||
    scopes.length > SCOPES_MAX ||
    !scopes.every((scope) => SCOPE_TOKEN.test(scope))
  ) {
    problems.scopes = 'scopes';
  }
  if (draft.manual) {
    for (const endpoint of ['authorization', 'token', 'jwks'] as const) {
      if (!isHttpsAddress(draft[endpoint])) problems[endpoint] = 'url';
    }
    if (draft.userinfo !== '' && !isHttpsAddress(draft.userinfo))
      problems.userinfo = 'url';
  }
  if (draft.idTokenAlgorithms.length === 0)
    problems.idTokenAlgorithms = 'algorithms';
  return problems;
}

/** The icon member of a body, or `undefined` when the form leaves the icon as it is. */
function iconOf(
  choice: IconChoice
): AdminSchemas.AdminUpstreamProviderIconChangeInput | null | undefined {
  switch (choice.kind) {
    case 'keep':
    case 'pending':
      return undefined;
    case 'none':
      return null;
    case 'builtin':
      return { builtin: choice.name };
    case 'upload':
      return { image: choice.image };
  }
}

/** The algorithms the form names, in the admin API's order. */
const algorithmsOf = (draft: ProviderDraft): IdTokenAlgorithm[] =>
  ID_TOKEN_ALGORITHMS.filter((algorithm) =>
    draft.idTokenAlgorithms.includes(algorithm)
  );

/** The body of a new provider (`upstreamProviders.create`), its client secret sealed first. */
export function createBodyOf(
  draft: ProviderDraft,
  sealedSecret: string | null
): AdminSchemas.AdminUpstreamProviderCreateRequestInput {
  const icon = iconOf(draft.icon);
  return {
    alias: draft.alias,
    displayName: draft.displayName,
    ...(icon === undefined || icon === null ? {} : { icon }),
    hidden: draft.hidden,
    enabled: draft.enabled,
    marksVerified: draft.marksVerified,
    oidc: {
      issuer: draft.issuer,
      client_id: draft.clientId,
      token_endpoint_auth_method: draft.method,
      ...(sendsSecret(draft.method)
        ? {}
        : { token_endpoint_auth_signing_alg: draft.signingAlgorithm }),
      scopes: scopesOf(draft),
      ...(draft.manual
        ? {
            endpoints: {
              authorization: draft.authorization,
              token: draft.token,
              jwks: draft.jwks,
              ...(draft.userinfo === '' ? {} : { userinfo: draft.userinfo }),
              issParameterSupported: draft.issParameterSupported,
            },
          }
        : {}),
      responseMode: draft.responseMode,
      idTokenSigningAlgorithms: algorithmsOf(draft),
      fetchUserinfo: draft.fetchUserinfo,
    },
    ...(sealedSecret === null
      ? {}
      : { clientSecret: { sealed: sealedSecret } }),
  };
}

const same = (a: unknown, b: unknown): boolean =>
  JSON.stringify(a) === JSON.stringify(b);

/** The settings a patch sets of a generic provider: the members the form changes, or `undefined`. */
function oidcPatchOf(
  before: Oidc | null,
  draft: ProviderDraft
): AdminSchemas.AdminUpstreamProviderOidcPatchInput | undefined {
  const patch: AdminSchemas.AdminUpstreamProviderOidcPatchInput = {};
  if (before?.issuer !== draft.issuer) patch.issuer = draft.issuer;
  if (before?.client_id !== draft.clientId) patch.client_id = draft.clientId;
  if (before?.token_endpoint_auth_method !== draft.method) {
    patch.token_endpoint_auth_method = draft.method;
  }
  if (
    !sendsSecret(draft.method) &&
    before?.token_endpoint_auth_signing_alg !== draft.signingAlgorithm
  ) {
    patch.token_endpoint_auth_signing_alg = draft.signingAlgorithm;
  }
  const scopes = scopesOf(draft);
  if (!same(before?.scopes, scopes)) patch.scopes = scopes;
  if (draft.manual) {
    const held = before?.endpoints ?? null;
    const endpoints: NonNullable<
      AdminSchemas.AdminUpstreamProviderOidcPatchInput['endpoints']
    > = {
      ...(held?.authorization === draft.authorization
        ? {}
        : { authorization: draft.authorization }),
      ...(held?.token === draft.token ? {} : { token: draft.token }),
      ...(held?.jwks === draft.jwks ? {} : { jwks: draft.jwks }),
      ...((held?.userinfo ?? '') === draft.userinfo
        ? {}
        : { userinfo: draft.userinfo === '' ? null : draft.userinfo }),
      ...((held?.issParameterSupported ?? false) === draft.issParameterSupported
        ? {}
        : { issParameterSupported: draft.issParameterSupported }),
    };
    if (Object.keys(endpoints).length > 0) patch.endpoints = endpoints;
  } else if (before?.endpoints != null) {
    patch.endpoints = null;
  }
  if ((before?.responseMode ?? 'query') !== draft.responseMode) {
    patch.responseMode = draft.responseMode;
  }
  const algorithms = algorithmsOf(draft);
  if (
    !same(
      [...(before?.idTokenSigningAlgorithms ?? [])].sort(),
      [...algorithms].sort()
    )
  ) {
    patch.idTokenSigningAlgorithms = algorithms;
  }
  if ((before?.fetchUserinfo ?? false) !== draft.fetchUserinfo) {
    patch.fetchUserinfo = draft.fetchUserinfo;
  }
  return Object.keys(patch).length === 0 ? undefined : patch;
}

/**
 * The JSON Merge Patch that takes `provider` to `draft` (`upstreamProviders.update`): the members
 * the form changes, the client secret it sets aside (`needsSeal`), which is sealed before the
 * patch is sent, and, when the change makes a provider with linked accounts another one, that
 * they are unlinked with it. A plugin's settings are not the form's: its patch has none.
 */
export function patchOf(
  provider: AdminSchemas.AdminUpstreamProviderDetail,
  draft: ProviderDraft
): {
  readonly patch: AdminSchemas.AdminUpstreamProviderPatchInput;
  readonly needsSeal: boolean;
  readonly unlinks: boolean;
} {
  const patch: AdminSchemas.AdminUpstreamProviderPatchInput = {};
  if (draft.displayName !== provider.displayName)
    patch.displayName = draft.displayName;
  const icon = iconOf(draft.icon);
  const held = provider.icon?.kind === 'builtin' ? provider.icon.name : null;
  if (
    icon !== undefined &&
    !(icon === null && provider.icon === null) &&
    !(icon !== null && 'builtin' in icon && icon.builtin === held)
  ) {
    patch.icon = icon;
  }
  if (draft.hidden !== provider.hidden) patch.hidden = draft.hidden;
  if (draft.marksVerified !== provider.marksVerified)
    patch.marksVerified = draft.marksVerified;
  if (provider.kind === 'plugin')
    return { patch, needsSeal: false, unlinks: false };
  const oidc = oidcPatchOf(provider.oidc, draft);
  if (oidc !== undefined) patch.oidc = oidc;
  const unlinks =
    oidc !== undefined &&
    trustChanges(provider.oidc, draft) &&
    provider.linkedCredentials > 0;
  if (unlinks) patch.unlinkCredentials = true;
  return {
    patch,
    needsSeal: sendsSecret(draft.method) && draft.secret !== '',
    unlinks,
  };
}

/** The redirect URI a provider of `type` has on the realm of `issuer`: what the operator registers. */
export function redirectUriOf(
  issuer: string | null,
  type: string
): string | null {
  if (issuer === null) return null;
  try {
    return `${new URL(issuer).origin}/upstream/${type}/callback`;
  } catch {
    return null;
  }
}
