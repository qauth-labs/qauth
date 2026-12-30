/**
 * TEST SUPPORT: a realm's identity providers (#714) as the fake operator realm
 * (`fake-operator-realm.ts`, through `fake-administration.ts`) answers them:
 * `upstreamProviders.*` with their claim mappers, and `plugins.list`. The
 * operator realm holds a workforce provider with accounts linked, a hidden one
 * with endpoints set by hand and no client secret yet, as an import leaves
 * one, and a configured plugin; Acme holds one provider with a mapper, since
 * its profile schema has fields, and one that is off and has none; Globex holds
 * none. The dates are fixed, so a screen reads the same on every run.
 *
 * The rules are the admin API's, kept to what a screen shows. Every write is a
 * security operation. What the request's shape and its classification read is
 * refused before an approval is asked, and again once approved: a body it does
 * not take, a provider or a mapper the realm does not hold, If-Match missing
 * or naming an old version, a change that ends links without saying so, and a
 * new destination without the client secret. What only its handler reads is
 * refused once approved: an alias or a name taken. A client secret is held as
 * whether one is set alone, and is taken only sealed for this very operation
 * and provider. The test answers by the host's name (`.invalid` does not
 * answer) and calls nothing. Erasable TypeScript only, for Node's type
 * stripping. Never shipped.
 */

import { createHash } from 'node:crypto';

import { isClaimPath } from '@qauth-labs/shared-claim-mappers/src/lib/claim-path.ts';
import { isReservedClaim } from '@qauth-labs/shared-claim-mappers/src/lib/reserved-claims.ts';
import { isClaimTransform } from '@qauth-labs/shared-claim-mappers/src/lib/transforms.ts';

import type { AdministrationRoute } from './fake-administration.ts';

interface FakeEndpoints {
  readonly authorization: string;
  readonly token: string;
  readonly jwks: string;
  readonly userinfo: string | null;
  readonly issParameterSupported: boolean;
}

interface FakeOidc {
  readonly issuer: string;
  readonly client_id: string;
  readonly token_endpoint_auth_method: string;
  readonly token_endpoint_auth_signing_alg: string | null;
  readonly clientSecretSet: boolean;
  readonly scopes: readonly string[];
  readonly endpoints: FakeEndpoints | null;
  readonly responseMode: string;
  readonly idTokenSigningAlgorithms: readonly string[];
  readonly fetchUserinfo: boolean;
}

interface FakeIcon {
  readonly kind: 'builtin' | 'uploaded';
  readonly name: string | null;
  readonly sha256: string | null;
}

interface FakeProvider {
  readonly realmId: string;
  readonly provider: string;
  readonly kind: 'oidc' | 'plugin';
  readonly plugin: string | null;
  displayName: string;
  icon: FakeIcon | null;
  order: number;
  hidden: boolean;
  enabled: boolean;
  marksVerified: boolean;
  oidc: FakeOidc | null;
  linkedCredentials: number;
  /** Raised by one with every change: its ETag names it. */
  version: number;
  readonly createdAt: string;
  updatedAt: string;
}

interface FakeUpstreamMapper {
  readonly id: string;
  readonly realmId: string;
  readonly provider: string;
  name: string;
  definition: Record<string, unknown>;
  version: number;
  readonly createdAt: string;
  updatedAt: string;
}

export interface FakeUpstreamProviders {
  /** The provider, mapper or plugin request `method` `rest` is, on `realmId`, or `undefined`. */
  route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers
  ): AdministrationRoute | undefined;
  /**
   * Seal a client secret for `operation` on `provider`, as `secrets.seal` does, or `undefined`
   * when the operation takes no such secret.
   */
  seal(
    realmId: string,
    operation: string,
    member: string,
    params: unknown
  ): string | undefined;
}

export interface FakeUpstreamProvidersOptions {
  readonly operatorRealmId: string;
  readonly tenantRealmId: string;
  /** The realm's issuer, which its redirect URIs and icons stand on. */
  readonly issuerOf: (realmId: string) => string;
  /** The names of the fields of the realm's user profile schema. */
  readonly profileFields: (realmId: string) => readonly string[];
}

/** The operator realm's workforce provider, with accounts linked. */
export const WORKFORCE_PROVIDER = 'oidc_workforce';
/** The operator realm's hidden provider, with endpoints set by hand and no client secret. */
export const PARTNERS_PROVIDER = 'oidc_partners';
/** The operator realm's configured plugin. */
export const CAMPUS_PROVIDER = 'campus';
/** Acme's provider, with a mapper. */
export const ACME_PROVIDER = 'oidc_staff';
/** Acme's provider that is turned off, with no mapper. */
export const ACME_OFF_PROVIDER = 'oidc_contractors';
/** Acme's provider's mapper: the department. */
export const UPSTREAM_MAPPER_ID = 'f7000000-0000-4000-8000-000000000001';

const BUILT_IN_ICONS = [
  'briefcase',
  'building',
  'globe',
  'graduation-cap',
  'key',
  'landmark',
  'shield',
  'users',
];
const METHODS = [
  'client_secret_basic',
  'client_secret_post',
  'private_key_jwt',
];
const ALIAS = /^[a-z0-9][a-z0-9_]{0,57}$/;
const ATTRIBUTE = /^[a-z][a-zA-Z0-9]{0,63}$/;
/** The attributes no provider writes, beside the reserved claims: a role, a group, a verified flag. */
const RESERVED_ATTRIBUTE = /^(?:roles?|groups?|.*verified.*)$/i;
// oxlint-disable-next-line no-control-regex -- the control characters are what it refuses
const NAME = /^(?!\s)[^\u0000-\u001f\u007f-\u009f\u2028\u2029]{1,100}(?<!\s)$/;
const MAX_GENERIC = 32;
const SEEDED = '2026-11-20T09:00:00.000Z';

/** What the approval page calls each security operation of the providers. */
const SECURITY_TITLES: Readonly<Record<string, string>> = {
  'upstreamProviders.create':
    'Add an identity provider: people can sign in to the realm through it',
  'upstreamProviders.update': 'Change an identity provider',
  'upstreamProviders.enable': 'Turn on an identity provider',
  'upstreamProviders.disable': 'Turn off an identity provider',
  'upstreamProviders.delete':
    'Remove an identity provider, and every link to it',
  'upstreamProviders.reorder':
    'Change the order of the identity providers on the sign-in page',
  'upstreamProviders.mappers.create':
    'Add an identity-provider mapper: a claim of the provider stored on its accounts',
  'upstreamProviders.mappers.update':
    'Change an identity-provider mapper: what it reads, what it writes, or its name',
  'upstreamProviders.mappers.delete': 'Remove an identity-provider mapper',
};

/** The approval page's title of a provider operation, or `undefined`. */
export function upstreamProvidersTitleOf(
  operation: string
): string | undefined {
  return Object.hasOwn(SECURITY_TITLES, operation)
    ? SECURITY_TITLES[operation]
    : undefined;
}

const problem = (status: number, code: string, title: string): Response =>
  new Response(
    JSON.stringify({
      type: 'about:blank',
      title,
      status,
      code,
      traceId: 'fake-trace-0714',
    }),
    { status, headers: { 'content-type': 'application/problem+json' } }
  );

const json = (
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json',
      'cache-control': 'no-store',
      ...headers,
    },
  });

const missing = () => problem(404, 'not_found', 'Not Found');
const badRequest = () => problem(400, 'invalid_request', 'Bad Request');
const unprocessable = (code = 'unprocessable_content') =>
  problem(422, code, 'Unprocessable Content');
const taken = () => problem(409, 'already_exists', 'Conflict');

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const onlyMembers = (
  value: Record<string, unknown>,
  known: readonly string[]
) => Object.keys(value).every((member) => known.includes(member));

/** Whether `value` is an https address with no user name and no fragment. */
function isAddress(value: unknown): value is string {
  if (typeof value !== 'string' || !URL.canParse(value)) return false;
  const url = new URL(value);
  return (
    url.protocol === 'https:' && url.username === '' && !value.includes('#')
  );
}

const DISPLAY_MEMBERS = [
  'displayName',
  'icon',
  'order',
  'hidden',
  'marksVerified',
];
const OIDC_MEMBERS = [
  'issuer',
  'client_id',
  'token_endpoint_auth_method',
  'token_endpoint_auth_signing_alg',
  'scopes',
  'endpoints',
  'responseMode',
  'idTokenSigningAlgorithms',
  'fetchUserinfo',
];

/** What a generic provider's settings are when a request leaves a member out. */
const OIDC_DEFAULTS: FakeOidc = {
  issuer: '',
  client_id: '',
  token_endpoint_auth_method: 'client_secret_basic',
  token_endpoint_auth_signing_alg: null,
  clientSecretSet: false,
  scopes: ['openid', 'email', 'profile'],
  endpoints: null,
  responseMode: 'query',
  idTokenSigningAlgorithms: ['RS256', 'PS256', 'ES256', 'EdDSA'],
  fetchUserinfo: false,
};

/** The settings `patch` leaves `before` with, or `undefined` when the admin API does not take them. */
function settingsOf(before: FakeOidc, patch: unknown): FakeOidc | undefined {
  if (!isObject(patch) || !onlyMembers(patch, OIDC_MEMBERS)) return undefined;
  const { endpoints, ...plain } = patch;
  let held = before.endpoints;
  if (endpoints === null) held = null;
  else if (endpoints !== undefined) {
    if (!isObject(endpoints)) return undefined;
    held = {
      ...(before.endpoints ?? {
        authorization: '',
        token: '',
        jwks: '',
        userinfo: null,
        issParameterSupported: false,
      }),
      ...endpoints,
    } as FakeEndpoints;
    if (![held.authorization, held.token, held.jwks].every(isAddress))
      return undefined;
    if (held.userinfo !== null && !isAddress(held.userinfo)) return undefined;
  }
  const after = { ...before, ...plain, endpoints: held } as FakeOidc;
  return isAddress(after.issuer) &&
    typeof after.client_id === 'string' &&
    after.client_id !== '' &&
    METHODS.includes(after.token_endpoint_auth_method) &&
    Array.isArray(after.scopes) &&
    after.scopes.includes('openid') &&
    Array.isArray(after.idTokenSigningAlgorithms) &&
    after.idTokenSigningAlgorithms.length > 0
    ? after
    : undefined;
}

/** What a provider trusts to say who signs in: a change of it makes it another provider. */
const trustOf = (oidc: FakeOidc | null) =>
  JSON.stringify([
    oidc?.issuer,
    oidc?.endpoints === null
      ? null
      : [oidc?.endpoints.jwks, oidc?.endpoints.token],
  ]);

/** Where the client secret goes. */
const destinationOf = (oidc: FakeOidc | null) =>
  JSON.stringify([oidc?.issuer, oidc?.endpoints?.token ?? null]);

const sendsSecret = (oidc: FakeOidc | null) =>
  oidc !== null && oidc.token_endpoint_auth_method !== 'private_key_jwt';

/** The icon a request sets, or `undefined` when the admin API does not take it. */
function iconOf(change: unknown): FakeIcon | null | undefined {
  if (change === null) return null;
  if (!isObject(change) || Object.keys(change).length !== 1) return undefined;
  if (
    typeof change['builtin'] === 'string' &&
    BUILT_IN_ICONS.includes(change['builtin'])
  ) {
    return { kind: 'builtin', name: change['builtin'], sha256: null };
  }
  if (typeof change['image'] === 'string') {
    const bytes = Buffer.from(change['image'], 'base64');
    if (bytes.subarray(1, 4).toString('latin1') !== 'PNG') return undefined;
    return {
      kind: 'uploaded',
      name: null,
      sha256: createHash('sha256').update(bytes).digest('hex'),
    };
  }
  return undefined;
}

/** Whether `body` sets only display members, each of its type; `name` is whether it must name one. */
function displayOk(body: Record<string, unknown>): boolean {
  const { displayName, order } = body;
  return (
    (displayName === undefined ||
      displayName === null ||
      (typeof displayName === 'string' &&
        NAME.test(displayName) &&
        displayName.length <= 64)) &&
    (order === undefined ||
      (typeof order === 'number' && order >= 0 && order <= 9999)) &&
    ['hidden', 'marksVerified', 'enabled'].every(
      (member) =>
        body[member] === undefined || typeof body[member] === 'boolean'
    ) &&
    (body['icon'] === undefined || iconOf(body['icon']) !== undefined)
  );
}

const etagOf = (held: { readonly version: number }) =>
  `"${String(held.version)}"`;

function versionRefusal(headers: Headers, etag: string): Response | undefined {
  const value = headers.get('if-match');
  if (value === null)
    return problem(428, 'precondition_required', 'Precondition Required');
  if (value !== etag)
    return problem(412, 'precondition_failed', 'Precondition Failed');
  return undefined;
}

/** Whether `definition` is an upstream mapper's document as the mapper language takes it. */
function definitionOk(
  definition: unknown
): definition is Record<string, unknown> {
  if (!isObject(definition)) return false;
  if (!onlyMembers(definition, ['claim', 'attribute', 'transform']))
    return false;
  const { claim, attribute, transform } = definition;
  return (
    isClaimPath(claim) &&
    typeof attribute === 'string' &&
    ATTRIBUTE.test(attribute) &&
    !RESERVED_ATTRIBUTE.test(attribute) &&
    // `name` is a reserved claim, and an ordinary attribute.
    (attribute === 'name' || !isReservedClaim(attribute)) &&
    (transform === undefined || isClaimTransform(transform))
  );
}

export function createFakeUpstreamProviders(
  options: FakeUpstreamProvidersOptions
): FakeUpstreamProviders {
  const { operatorRealmId, tenantRealmId } = options;
  const provider = (
    fields: Pick<
      FakeProvider,
      'realmId' | 'provider' | 'displayName' | 'order'
    > &
      Partial<FakeProvider>
  ): FakeProvider => ({
    kind: 'oidc',
    plugin: null,
    icon: null,
    hidden: false,
    enabled: true,
    marksVerified: true,
    oidc: null,
    linkedCredentials: 0,
    version: 1,
    createdAt: SEEDED,
    updatedAt: SEEDED,
    ...fields,
  });
  const providers: FakeProvider[] = [
    provider({
      realmId: operatorRealmId,
      provider: WORKFORCE_PROVIDER,
      displayName: 'Example Workforce',
      order: 10,
      icon: { kind: 'builtin', name: 'briefcase', sha256: null },
      oidc: {
        ...OIDC_DEFAULTS,
        issuer: 'https://login.workforce.example',
        client_id: 'qauth-operator',
        clientSecretSet: true,
      },
      linkedCredentials: 2,
      version: 3,
      updatedAt: '2026-12-01T14:30:00.000Z',
    }),
    provider({
      realmId: operatorRealmId,
      provider: CAMPUS_PROVIDER,
      displayName: 'Example Campus',
      order: 20,
      kind: 'plugin',
      plugin: 'example-campus',
      icon: { kind: 'builtin', name: 'graduation-cap', sha256: null },
    }),
    provider({
      realmId: operatorRealmId,
      provider: PARTNERS_PROVIDER,
      displayName: 'Partner network',
      order: 30,
      hidden: true,
      marksVerified: false,
      oidc: {
        ...OIDC_DEFAULTS,
        issuer: 'https://partners.example',
        client_id: 'qauth-partners',
        token_endpoint_auth_method: 'client_secret_post',
        endpoints: {
          authorization: 'https://partners.example/authorize',
          token: 'https://partners.example/token',
          jwks: 'https://partners.example/keys',
          userinfo: null,
          issParameterSupported: false,
        },
      },
    }),
    provider({
      realmId: tenantRealmId,
      provider: ACME_PROVIDER,
      displayName: 'Acme staff',
      order: 0,
      oidc: {
        ...OIDC_DEFAULTS,
        issuer: 'https://staff.acme.example',
        client_id: 'qauth-acme',
        clientSecretSet: true,
      },
    }),
    provider({
      realmId: tenantRealmId,
      provider: ACME_OFF_PROVIDER,
      displayName: 'Acme contractors',
      order: 10,
      enabled: false,
      oidc: {
        ...OIDC_DEFAULTS,
        issuer: 'https://contractors.acme.example',
        client_id: 'qauth-acme-contractors',
        clientSecretSet: true,
      },
    }),
  ];
  const mappers: FakeUpstreamMapper[] = [
    {
      id: UPSTREAM_MAPPER_ID,
      realmId: tenantRealmId,
      provider: ACME_PROVIDER,
      name: 'Department',
      definition: {
        claim: ['org', 'department'],
        attribute: 'department',
        transform: 'lowercase',
      },
      version: 1,
      createdAt: SEEDED,
      updatedAt: SEEDED,
    },
  ];
  /** The values `seal` issued, with the realm, operation and provider each opens for. */
  const sealed = new Map<string, string>();
  const sealKey = (realmId: string, operation: string, type: string | null) =>
    JSON.stringify([realmId, operation, type]);

  const find = (realmId: string, type: string | undefined) =>
    providers.find(
      (entry) => entry.realmId === realmId && entry.provider === type
    );
  const inOrder = (realmId: string) =>
    providers
      .filter((entry) => entry.realmId === realmId)
      .sort(
        (a, b) =>
          a.order - b.order ||
          (a.kind === b.kind ? 0 : a.kind === 'oidc' ? -1 : 1) ||
          (a.provider < b.provider ? -1 : 1)
      );
  const orderEtag = (realmId: string) =>
    `"${createHash('sha256')
      .update(
        JSON.stringify(
          inOrder(realmId).map((entry) => [entry.provider, entry.order])
        )
      )
      .digest('hex')
      .slice(0, 32)}"`;

  const view = (held: FakeProvider) => {
    const origin = new URL(options.issuerOf(held.realmId)).origin;
    return {
      provider: held.provider,
      kind: held.kind,
      alias: held.kind === 'oidc' ? held.provider.slice('oidc_'.length) : null,
      plugin: held.plugin,
      displayName: held.displayName,
      icon:
        held.icon === null
          ? null
          : {
              ...held.icon,
              url:
                held.icon.sha256 === null
                  ? null
                  : `${origin}/interaction/v1-rc.0/upstream/${held.provider}/icon/${held.icon.sha256}`,
            },
      order: held.order,
      hidden: held.hidden,
      enabled: held.enabled,
      marksVerified: held.marksVerified,
      oidc: structuredClone(held.oidc),
      redirectUri:
        held.kind === 'oidc'
          ? `${origin}/upstream/${held.provider}/callback`
          : null,
      version: held.version,
      createdAt: held.createdAt,
      updatedAt: held.updatedAt,
    };
  };
  const detail = (held: FakeProvider, status = 200) =>
    json(
      status,
      { ...view(held), linkedCredentials: held.linkedCredentials },
      { etag: etagOf(held) }
    );
  const touch = (held: FakeProvider | FakeUpstreamMapper) => {
    held.version += 1;
    held.updatedAt = new Date().toISOString();
  };

  /** What an update leaves the provider with, or why the admin API refuses it. */
  function updated(
    held: FakeProvider,
    body: unknown
  ): { readonly oidc: FakeOidc | null; readonly unlinks: boolean } | Response {
    if (
      !isObject(body) ||
      !onlyMembers(body, [
        ...DISPLAY_MEMBERS,
        'oidc',
        'clientSecret',
        'unlinkCredentials',
      ]) ||
      !displayOk(body)
    ) {
      return badRequest();
    }
    const secret = body['clientSecret'];
    if (held.kind === 'plugin') {
      return body['oidc'] === undefined && secret === undefined
        ? { oidc: null, unlinks: false }
        : unprocessable();
    }
    if (body['displayName'] === null) return unprocessable();
    const after =
      body['oidc'] === undefined
        ? held.oidc
        : (settingsOf(held.oidc ?? OIDC_DEFAULTS, body['oidc']) ?? undefined);
    if (after === undefined) return badRequest();
    if (secret !== undefined) {
      const value = isObject(secret) ? String(secret['sealed']) : '';
      const key = sealKey(
        held.realmId,
        'upstreamProviders.update',
        held.provider
      );
      if (sealed.get(value) !== key)
        return unprocessable('invalid_sealed_value');
      if (!sendsSecret(after)) return unprocessable();
    } else if (
      sendsSecret(after) &&
      (!sendsSecret(held.oidc) ||
        destinationOf(held.oidc) !== destinationOf(after))
    ) {
      return unprocessable();
    }
    const trustChanges = trustOf(held.oidc) !== trustOf(after);
    if (
      body['unlinkCredentials'] === true
        ? !trustChanges
        : trustChanges && held.linkedCredentials > 0
    ) {
      return unprocessable();
    }
    return {
      oidc:
        after === null
          ? null
          : {
              ...after,
              clientSecretSet:
                sendsSecret(after) &&
                (secret !== undefined || after.clientSecretSet),
            },
      unlinks: trustChanges,
    };
  }

  function applyDisplay(
    held: FakeProvider,
    body: Record<string, unknown>
  ): void {
    if (body['displayName'] !== undefined) {
      held.displayName =
        body['displayName'] === null
          ? 'Example Campus'
          : (body['displayName'] as string);
    }
    if (body['icon'] !== undefined) held.icon = iconOf(body['icon']) ?? null;
    if (body['order'] !== undefined) held.order = body['order'] as number;
    if (body['hidden'] !== undefined) held.hidden = body['hidden'] as boolean;
    if (body['marksVerified'] !== undefined)
      held.marksVerified = body['marksVerified'] as boolean;
  }

  /** What the check of a provider finds: `.invalid` hosts do not answer, every other one does. */
  function tested(oidc: FakeOidc) {
    const checkedAt = '2026-12-05T09:30:00.000Z';
    const host = new URL(oidc.issuer).hostname;
    if (oidc.endpoints === null && host.endsWith('.invalid')) {
      return {
        ok: false,
        finding: 'host_unreachable',
        target: 'issuer',
        detail: `${host} did not answer`,
        endpoints: null,
        checkedAt,
      };
    }
    return {
      ok: true,
      finding: null,
      target: null,
      detail: null,
      endpoints:
        oidc.endpoints === null
          ? {
              source: 'discovery',
              authorization: `${oidc.issuer}/authorize`,
              token: `${oidc.issuer}/token`,
              jwks: `${oidc.issuer}/jwks`,
              userinfo: `${oidc.issuer}/userinfo`,
            }
          : {
              source: 'manual',
              authorization: oidc.endpoints.authorization,
              token: oidc.endpoints.token,
              jwks: oidc.endpoints.jwks,
              userinfo: oidc.endpoints.userinfo,
            },
      checkedAt,
    };
  }

  const read = (
    operation: string,
    run: () => Response
  ): AdministrationRoute => ({
    operation,
    security: false,
    params: {},
    title: operation,
    run,
  });
  /** A security operation: `check` refuses before the approval, and again before `run`. */
  const security = (
    operation: string,
    params: Record<string, string>,
    check: () => Response | undefined,
    run: () => Response
  ): AdministrationRoute => ({
    operation,
    security: true,
    params,
    title: SECURITY_TITLES[operation] ?? operation,
    check,
    run: () => check() ?? run(),
  });

  function mapperRoute(
    method: string,
    realmId: string,
    type: string,
    mapperId: string | undefined,
    body: unknown,
    headers: Headers
  ): AdministrationRoute | undefined {
    const shown = (mapper: FakeUpstreamMapper) => ({
      id: mapper.id,
      provider: mapper.provider,
      name: mapper.name,
      definition: structuredClone(mapper.definition),
      version: mapper.version,
      createdAt: mapper.createdAt,
      updatedAt: mapper.updatedAt,
    });
    const siblings = () =>
      mappers.filter(
        (entry) => entry.realmId === realmId && entry.provider === type
      );
    const held = siblings().find((entry) => entry.id === mapperId);
    const definitionRefusal = (definition: unknown) =>
      !definitionOk(definition)
        ? badRequest()
        : options
              .profileFields(realmId)
              .includes(definition['attribute'] as string)
          ? undefined
          : unprocessable();
    if (mapperId === undefined && method === 'GET') {
      return read('upstreamProviders.mappers.list', () =>
        find(realmId, type) === undefined
          ? missing()
          : json(200, { items: siblings().map(shown), nextCursor: null })
      );
    }
    if (mapperId === undefined && method === 'POST') {
      const request = isObject(body) ? body : {};
      const check = () => {
        if (
          !onlyMembers(request, ['name', 'definition']) ||
          typeof request['name'] !== 'string' ||
          !NAME.test(request['name']) ||
          !definitionOk(request['definition'])
        ) {
          return badRequest();
        }
        return find(realmId, type) === undefined
          ? missing()
          : definitionRefusal(request['definition']);
      };
      return security(
        'upstreamProviders.mappers.create',
        { provider: type },
        check,
        () => {
          if (siblings().some((entry) => entry.name === request['name']))
            return taken();
          const now = new Date().toISOString();
          const added: FakeUpstreamMapper = {
            id: crypto.randomUUID(),
            realmId,
            provider: type,
            name: request['name'] as string,
            definition: structuredClone(
              request['definition'] as Record<string, unknown>
            ),
            version: 1,
            createdAt: now,
            updatedAt: now,
          };
          mappers.push(added);
          return json(201, shown(added), { etag: etagOf(added) });
        }
      );
    }
    if (mapperId === undefined) return undefined;
    const params = { provider: type, mapperId };
    if (method === 'PATCH') {
      const request = isObject(body) ? body : {};
      const check = () => {
        if (held === undefined) return missing();
        if (
          !onlyMembers(request, ['name', 'definition']) ||
          Object.keys(request).length === 0 ||
          (request['name'] !== undefined &&
            (typeof request['name'] !== 'string' ||
              !NAME.test(request['name'])))
        ) {
          return badRequest();
        }
        return (
          versionRefusal(headers, etagOf(held)) ??
          (request['definition'] === undefined
            ? undefined
            : definitionRefusal(request['definition']))
        );
      };
      return security('upstreamProviders.mappers.update', params, check, () => {
        const mapper = held as FakeUpstreamMapper;
        if (
          siblings().some(
            (entry) => entry !== mapper && entry.name === request['name']
          )
        ) {
          return taken();
        }
        if (request['name'] !== undefined)
          mapper.name = request['name'] as string;
        if (request['definition'] !== undefined) {
          mapper.definition = structuredClone(
            request['definition'] as Record<string, unknown>
          );
        }
        touch(mapper);
        return json(200, shown(mapper), { etag: etagOf(mapper) });
      });
    }
    if (method === 'DELETE') {
      const check = () =>
        held === undefined ? missing() : versionRefusal(headers, etagOf(held));
      return security('upstreamProviders.mappers.delete', params, check, () => {
        mappers.splice(mappers.indexOf(held as FakeUpstreamMapper), 1);
        return new Response(null, { status: 204 });
      });
    }
    return undefined;
  }

  function route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers
  ): AdministrationRoute | undefined {
    const [resource, type, sub, subId] = rest;
    if (resource === 'plugins' && type === undefined && method === 'GET') {
      return read('plugins.list', () => {
        const campus = find(realmId, CAMPUS_PROVIDER);
        const plugin = (fields: Record<string, unknown>) => ({
          contract: '1-rc.0',
          enabled: false,
          config: {},
          secrets: [],
          configuredBy: null,
          mismatch: null,
          version: 0,
          ...fields,
        });
        return json(200, {
          items: [
            plugin({
              name: 'example-campus',
              type: CAMPUS_PROVIDER,
              package: '@example/qauth-campus',
              firstParty: false,
              displayName: 'Example Campus',
              ...(campus === undefined
                ? {}
                : {
                    enabled: campus.enabled,
                    version: campus.version,
                    configuredBy: {
                      package: '@example/qauth-campus',
                      type: CAMPUS_PROVIDER,
                    },
                  }),
            }),
            plugin({
              name: 'example-directory',
              type: 'directory',
              package: '@qauth-labs/plugin-example-directory',
              firstParty: true,
              displayName: 'Example Directory',
            }),
          ],
          nextCursor: null,
        });
      });
    }
    if (resource !== 'upstream-providers') return undefined;

    if (type === undefined && method === 'GET') {
      return read('upstreamProviders.list', () =>
        json(
          200,
          { items: inOrder(realmId).map(view), nextCursor: null },
          { etag: orderEtag(realmId) }
        )
      );
    }
    if (type === undefined && method === 'POST') {
      const request = isObject(body) ? body : {};
      const settings = settingsOf(OIDC_DEFAULTS, request['oidc']);
      const created = `oidc_${String(request['alias'])}`;
      const check = () => {
        if (
          !onlyMembers(request, [
            ...DISPLAY_MEMBERS,
            'alias',
            'enabled',
            'oidc',
            'clientSecret',
          ]) ||
          typeof request['alias'] !== 'string' ||
          !ALIAS.test(request['alias']) ||
          typeof request['displayName'] !== 'string' ||
          !displayOk(request) ||
          settings === undefined
        ) {
          return badRequest();
        }
        const secret = request['clientSecret'];
        if ((secret !== undefined) !== sendsSecret(settings))
          return unprocessable();
        if (secret === undefined) return undefined;
        const key = sealKey(realmId, 'upstreamProviders.create', null);
        return isObject(secret) && sealed.get(String(secret['sealed'])) === key
          ? undefined
          : unprocessable('invalid_sealed_value');
      };
      return security('upstreamProviders.create', {}, check, () => {
        if (find(realmId, created) !== undefined) return taken();
        const held = providers.filter((entry) => entry.realmId === realmId);
        if (
          held.filter((entry) => entry.kind === 'oidc').length >= MAX_GENERIC
        ) {
          return unprocessable();
        }
        const now = new Date().toISOString();
        const added = provider({
          realmId,
          provider: created,
          displayName: request['displayName'] as string,
          order: Math.min(
            9999,
            Math.max(-10, ...held.map((entry) => entry.order)) + 10
          ),
          enabled: request['enabled'] !== false,
          oidc: {
            ...(settings as FakeOidc),
            clientSecretSet: request['clientSecret'] !== undefined,
          },
          createdAt: now,
          updatedAt: now,
        });
        applyDisplay(added, request);
        providers.push(added);
        return detail(added, 201);
      });
    }
    if (type === 'order' && sub === undefined && method === 'PUT') {
      const named =
        isObject(body) && Array.isArray(body['providers'])
          ? body['providers']
          : null;
      const check = () => {
        if (named === null) return badRequest();
        const held = inOrder(realmId).map((entry) => entry.provider);
        return (
          versionRefusal(headers, orderEtag(realmId)) ??
          (named.length === held.length &&
          held.every((entry) => named.includes(entry))
            ? undefined
            : unprocessable())
        );
      };
      return security('upstreamProviders.reorder', {}, check, () => {
        for (const [index, entry] of (named as string[]).entries()) {
          const held = find(realmId, entry);
          if (held !== undefined && held.order !== index * 10) {
            held.order = index * 10;
            touch(held);
          }
        }
        return json(
          200,
          {
            items: inOrder(realmId).map((entry) => ({
              provider: entry.provider,
              order: entry.order,
            })),
          },
          { etag: orderEtag(realmId) }
        );
      });
    }
    if (type === undefined) return undefined;
    if (sub === 'mappers')
      return mapperRoute(method, realmId, type, subId, body, headers);
    const held = find(realmId, type);
    const params = { provider: type };
    const versioned = () =>
      held === undefined ? missing() : versionRefusal(headers, etagOf(held));
    if (sub === undefined && method === 'GET') {
      return read('upstreamProviders.get', () =>
        held === undefined ? missing() : detail(held)
      );
    }
    if (sub === undefined && method === 'PATCH') {
      const check = () => {
        const refused = versioned();
        if (refused !== undefined || held === undefined) return refused;
        const change = updated(held, body);
        return change instanceof Response ? change : undefined;
      };
      return security('upstreamProviders.update', params, check, () => {
        const target = held as FakeProvider;
        const change = updated(target, body) as Exclude<
          ReturnType<typeof updated>,
          Response
        >;
        target.oidc = change.oidc;
        if (change.unlinks) target.linkedCredentials = 0;
        applyDisplay(target, body as Record<string, unknown>);
        touch(target);
        return detail(target);
      });
    }
    if (sub === undefined && method === 'DELETE') {
      return security('upstreamProviders.delete', params, versioned, () => {
        providers.splice(providers.indexOf(held as FakeProvider), 1);
        for (const mapper of mappers.filter(
          (entry) => entry.realmId === realmId && entry.provider === type
        )) {
          mappers.splice(mappers.indexOf(mapper), 1);
        }
        return new Response(null, { status: 204 });
      });
    }
    if ((sub === 'enable' || sub === 'disable') && method === 'POST') {
      return security(`upstreamProviders.${sub}`, params, versioned, () => {
        const target = held as FakeProvider;
        target.enabled = sub === 'enable';
        touch(target);
        return detail(target);
      });
    }
    if (sub === 'test' && method === 'POST') {
      return read('upstreamProviders.test', () => {
        if (held === undefined) return missing();
        return held.oidc === null
          ? unprocessable()
          : json(200, tested(held.oidc));
      });
    }
    return undefined;
  }

  return {
    route,
    seal(realmId, operation, member, params) {
      if (member !== '/clientSecret') return undefined;
      let type: string | null;
      if (operation === 'upstreamProviders.create') type = null;
      else if (operation === 'upstreamProviders.update' && isObject(params)) {
        type = String(params['provider']);
      } else return undefined;
      const value = `v1.fake-sealed-${crypto.randomUUID()}`;
      sealed.set(value, sealKey(realmId, operation, type));
      return value;
    },
  };
}
