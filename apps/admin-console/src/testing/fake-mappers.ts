/**
 * TEST SUPPORT: a realm's token mappers (#703) as the fake operator realm
 * (`fake-operator-realm.ts`, through `fake-administration.ts`) answers them,
 * for the console's Mappers tabs (#704): `mappers.*`, with the dry run. A
 * mapper is attached to a client of `fake-clients.ts` or a scope of
 * `fake-scopes.ts`; an audience mapper names a resource `fake-resource-servers.ts`
 * holds approved; the dry run reads the account's attributes from
 * `fake-users.ts`, and its roles and groups from `fake-roles-groups.ts`. The
 * operator realm's `docs-app` and `invoices:read` hold a mapper each, with
 * fixed dates, so a screen reads the same on every run.
 *
 * The rules are the admin API's, kept to what a screen shows: every write is
 * a security operation. As the admin API does, it refuses what the request's
 * shape and its classification read before it asks an approval (a body it
 * does not take, a reserved claim, a mapper the realm does not hold, If-Match
 * missing or naming an old version, a change's audience the realm has not
 * approved), and again once approved; what only its handler reads (a name
 * taken, an addition's client or scope, its audience) only once approved.
 * Another realm's mapper is 404, as one that does not exist. The claim rules
 * are the mapper language's own, read from its import-free modules. Erasable
 * TypeScript only, for Node's type stripping. Never shipped.
 */

import {
  isClaimName,
  isClaimPath,
} from '@qauth-labs/shared-claim-mappers/src/lib/claim-path.ts';
import { isReservedClaim } from '@qauth-labs/shared-claim-mappers/src/lib/reserved-claims.ts';
import {
  applyClaimTransform,
  isClaimTransform,
} from '@qauth-labs/shared-claim-mappers/src/lib/transforms.ts';

import type { AdministrationRoute } from './fake-administration.ts';

interface FakeMapper {
  readonly id: string;
  readonly realmId: string;
  readonly clientId: string | null;
  readonly scope: string | null;
  name: string;
  definition: Record<string, unknown>;
  /** Raised by one with every change: its ETag names it. */
  version: number;
  readonly createdAt: string;
  updatedAt: string;
}

export interface FakeMappers {
  /** The token mapper request `method` `rest` is, on `realmId`, or `undefined`. */
  route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers,
    query: URLSearchParams
  ): AdministrationRoute | undefined;
}

export interface FakeMappersOptions {
  readonly operatorRealmId: string;
  /** Whether the realm holds a client of this client_id. */
  readonly clientExists: (realmId: string, clientId: string) => boolean;
  /** Whether the realm's catalog holds this scope. */
  readonly scopeExists: (realmId: string, scope: string) => boolean;
  /** The resource indicators the realm registered and approved. */
  readonly approvedResources: (realmId: string) => readonly string[];
  /** The account's attributes by key, or `undefined` when the realm does not hold it. */
  readonly attributesOf: (
    realmId: string,
    userId: string
  ) => Readonly<Record<string, string>> | undefined;
  /** The names of the account's groups. */
  readonly groupsOf: (realmId: string, userId: string) => readonly string[];
  /** The names of the account's realm roles, or of its roles of one client. */
  readonly rolesOf: (
    realmId: string,
    userId: string,
    clientId: string | null
  ) => readonly string[];
}

/** The operator realm's `docs-app` mapper: the account's department, in its access and ID tokens. */
export const DEPARTMENT_MAPPER_ID = 'f6000000-0000-4000-8000-000000000001';
/** The operator realm's `docs-app` mapper: the realm roles, under `app.roles`, in its access token. */
export const ROLES_MAPPER_ID = 'f6000000-0000-4000-8000-000000000002';
/** The operator realm's `invoices:read` mapper: a constant billing tier, in the access token. */
export const TIER_MAPPER_ID = 'f6000000-0000-4000-8000-000000000011';

const TYPES = ['attribute', 'role', 'group', 'constant', 'audience'];
const TARGETS = ['access_token', 'id_token', 'userinfo'];
const MEMBERS: Readonly<Record<string, readonly string[]>> = {
  attribute: ['type', 'claim', 'tokens', 'attribute', 'transform'],
  role: ['type', 'claim', 'tokens', 'client'],
  group: ['type', 'claim', 'tokens'],
  constant: ['type', 'claim', 'tokens', 'value'],
  audience: ['type', 'resource'],
};
const ATTRIBUTE = /^[a-z][a-zA-Z0-9]{0,63}$/;
const PRINTABLE = /^[\x21-\x7e]{1,2048}$/;
const RESOURCE = /^[A-Za-z][A-Za-z0-9+.-]*:[\x21-\x22\x24-\x7e]+$/;
// oxlint-disable-next-line no-control-regex -- the control characters are what it refuses
const NAME = /^(?!\s)[^\u0000-\u001f\u007f-\u009f\u2028\u2029]{1,100}(?<!\s)$/;
const UUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const MAX_PER_ATTACHMENT = 50;
const MAX_VALUE_LENGTH = 1024;
const MAX_VALUE_DEPTH = 4;

/** What the approval page calls each security operation of the mappers. */
const SECURITY_TITLES: Readonly<Record<string, string>> = {
  'mappers.create':
    'Add a token mapper: a claim or an audience every matching token gets',
  'mappers.update': 'Change a token mapper: what it writes, where, or its name',
  'mappers.delete': 'Remove a token mapper',
};

/** The approval page's title of a token mapper operation, or `undefined`. */
export function mappersTitleOf(operation: string): string | undefined {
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
      traceId: 'fake-trace-0704',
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
const unregistered = () =>
  problem(422, 'unprocessable_content', 'Unprocessable Content');

/** Whether `value` is a plain JSON object. */
const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** Whether `value` is a constant a mapper writes: JSON other than null, within its limits. */
function constantOk(value: unknown): boolean {
  const within = (item: unknown, depth: number): boolean => {
    if (typeof item === 'string' || typeof item === 'boolean') return true;
    if (typeof item === 'number') return Number.isFinite(item);
    if (depth >= MAX_VALUE_DEPTH) return false;
    if (Array.isArray(item))
      return item.every((entry) => within(entry, depth + 1));
    if (isObject(item)) {
      return Object.entries(item).every(
        ([name, entry]) => isClaimName(name) && within(entry, depth + 1)
      );
    }
    return false;
  };
  return within(value, 0) && JSON.stringify(value).length <= MAX_VALUE_LENGTH;
}

/** Whether `definition` is a mapper's document as the mapper language takes it, whatever the realm holds. */
function definitionOk(
  definition: unknown
): definition is Record<string, unknown> {
  if (!isObject(definition)) return false;
  const type = definition['type'];
  if (typeof type !== 'string' || !TYPES.includes(type)) return false;
  const members = MEMBERS[type] ?? [];
  if (Object.keys(definition).some((member) => !members.includes(member)))
    return false;
  if (type === 'audience') {
    const resource = definition['resource'];
    return (
      typeof resource === 'string' &&
      RESOURCE.test(resource) &&
      !resource.toLowerCase().startsWith('urn:qauth:')
    );
  }
  const claim = definition['claim'];
  const tokens = definition['tokens'];
  if (!isClaimPath(claim) || isReservedClaim(claim[0] as string)) return false;
  if (
    !Array.isArray(tokens) ||
    tokens.length === 0 ||
    new Set(tokens).size !== tokens.length ||
    tokens.some(
      (target) => typeof target !== 'string' || !TARGETS.includes(target)
    )
  ) {
    return false;
  }
  switch (type) {
    case 'attribute': {
      const attribute = definition['attribute'];
      const transform = definition['transform'];
      return (
        typeof attribute === 'string' &&
        ATTRIBUTE.test(attribute) &&
        !isReservedClaim(attribute) &&
        (transform === undefined || isClaimTransform(transform))
      );
    }
    case 'role': {
      const client = definition['client'];
      return (
        client === undefined ||
        (typeof client === 'string' && PRINTABLE.test(client))
      );
    }
    case 'constant':
      return constantOk(definition['value']);
    default:
      return true;
  }
}

/** Whether `definition`, a document the language takes, names a resource the realm has not approved. */
const unapproved = (
  definition: Record<string, unknown>,
  approved: readonly string[]
) =>
  definition['type'] === 'audience' &&
  !approved.includes(definition['resource'] as string);

export function createFakeMappers(options: FakeMappersOptions): FakeMappers {
  const op = options.operatorRealmId;
  const SEEDED = '2026-11-20T09:00:00.000Z';
  const seeded = (
    id: string,
    attachment: { readonly clientId: string } | { readonly scope: string },
    name: string,
    definition: Record<string, unknown>
  ): FakeMapper => ({
    id,
    realmId: op,
    clientId: 'clientId' in attachment ? attachment.clientId : null,
    scope: 'scope' in attachment ? attachment.scope : null,
    name,
    definition,
    version: 1,
    createdAt: SEEDED,
    updatedAt: SEEDED,
  });
  const mappers: FakeMapper[] = [
    seeded(DEPARTMENT_MAPPER_ID, { clientId: 'docs-app' }, 'Department', {
      type: 'attribute',
      claim: ['department'],
      tokens: ['access_token', 'id_token'],
      attribute: 'department',
    }),
    seeded(ROLES_MAPPER_ID, { clientId: 'docs-app' }, 'Realm roles', {
      type: 'role',
      claim: ['app', 'roles'],
      tokens: ['access_token'],
    }),
    seeded(TIER_MAPPER_ID, { scope: 'invoices:read' }, 'Billing tier', {
      type: 'constant',
      claim: ['billing_tier'],
      tokens: ['access_token'],
      value: 'standard',
    }),
  ];

  const view = (mapper: FakeMapper) => ({
    id: mapper.id,
    client_id: mapper.clientId,
    scope: mapper.scope,
    name: mapper.name,
    definition: structuredClone(mapper.definition),
    version: mapper.version,
    createdAt: mapper.createdAt,
    updatedAt: mapper.updatedAt,
  });
  const etagOf = (mapper: FakeMapper) => `"${String(mapper.version)}"`;
  const siblings = (
    mapper: Pick<FakeMapper, 'realmId' | 'clientId' | 'scope'>
  ) =>
    mappers.filter(
      (entry) =>
        entry.realmId === mapper.realmId &&
        entry.clientId === mapper.clientId &&
        entry.scope === mapper.scope
    );

  function versionRefusal(
    headers: Headers,
    held: FakeMapper
  ): Response | undefined {
    const value = headers.get('if-match');
    if (value === null)
      return problem(428, 'precondition_required', 'Precondition Required');
    if (value !== etagOf(held))
      return problem(412, 'precondition_failed', 'Precondition Failed');
    return undefined;
  }

  /** What the mapper adds for the account, as the claim step's dry run answers it. */
  function dryRun(
    realmId: string,
    userId: string,
    definition: Record<string, unknown>
  ) {
    const claims: Record<string, Record<string, unknown>> = {
      access_token: {},
      id_token: {},
      userinfo: {},
    };
    const audiences: string[] = [];
    if (definition['type'] === 'audience') {
      audiences.push(definition['resource'] as string);
    } else {
      let value: unknown;
      switch (definition['type']) {
        case 'attribute': {
          const attributes = options.attributesOf(realmId, userId) ?? {};
          const attribute = definition['attribute'] as string;
          value = applyClaimTransform(
            Object.hasOwn(attributes, attribute)
              ? attributes[attribute]
              : undefined,
            definition['transform'] as Parameters<typeof applyClaimTransform>[1]
          );
          break;
        }
        case 'role': {
          const client = definition['client'];
          const names = options.rolesOf(
            realmId,
            userId,
            typeof client === 'string' ? client : null
          );
          value = names.length > 0 ? [...new Set(names)].sort() : undefined;
          break;
        }
        case 'group': {
          const names = options.groupsOf(realmId, userId);
          value = names.length > 0 ? [...new Set(names)].sort() : undefined;
          break;
        }
        default:
          value = definition['value'];
      }
      if (value !== undefined) {
        const path = definition['claim'] as string[];
        for (const target of definition['tokens'] as string[]) {
          let node = claims[target] as Record<string, unknown>;
          for (const name of path.slice(0, -1)) {
            node[name] ??= {};
            node = node[name] as Record<string, unknown>;
          }
          node[path[path.length - 1] as string] = structuredClone(value);
        }
      }
    }
    return {
      accessToken: claims['access_token'],
      idToken: claims['id_token'],
      userinfo: claims['userinfo'],
      audiences,
    };
  }

  function route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers,
    query: URLSearchParams
  ): AdministrationRoute | undefined {
    const [resource, id, sub] = rest;
    if (resource !== 'mappers') return undefined;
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

    if (id === undefined && method === 'GET') {
      return read('mappers.list', () => {
        const clientId = query.get('client_id');
        const scope = query.get('scope');
        // Exactly one attachment, which the realm holds; the mappers in the order they apply.
        if ((clientId === null) === (scope === null)) return badRequest();
        if (clientId !== null && !options.clientExists(realmId, clientId))
          return missing();
        if (scope !== null && !options.scopeExists(realmId, scope))
          return missing();
        return json(200, {
          items: siblings({ realmId, clientId, scope }).map(view),
          nextCursor: null,
        });
      });
    }
    if (id === 'dry-run' && sub === undefined && method === 'POST') {
      return read('mappers.dryRun', () => {
        if (!isObject(body)) return badRequest();
        const { userId, definition } = body;
        if (
          Object.keys(body).some(
            (member) => member !== 'userId' && member !== 'definition'
          ) ||
          typeof userId !== 'string' ||
          !UUID.test(userId) ||
          !definitionOk(definition)
        ) {
          return badRequest();
        }
        if (unapproved(definition, options.approvedResources(realmId)))
          return unregistered();
        if (options.attributesOf(realmId, userId) === undefined)
          return missing();
        return json(200, dryRun(realmId, userId, definition));
      });
    }
    if (id === undefined && method === 'POST') {
      const request = isObject(body) ? body : {};
      const check = () => {
        const known = new Set(['client_id', 'scope', 'name', 'definition']);
        const clientId = request['client_id'];
        const scope = request['scope'];
        const name = request['name'];
        return !isObject(body) ||
          Object.keys(request).some((member) => !known.has(member)) ||
          (clientId === undefined) === (scope === undefined) ||
          (clientId !== undefined &&
            (typeof clientId !== 'string' || !PRINTABLE.test(clientId))) ||
          (scope !== undefined &&
            (typeof scope !== 'string' || scope === '')) ||
          typeof name !== 'string' ||
          !NAME.test(name) ||
          !definitionOk(request['definition'])
          ? badRequest()
          : undefined;
      };
      return security('mappers.create', {}, check, () => {
        const clientId =
          typeof request['client_id'] === 'string'
            ? request['client_id']
            : null;
        const scope =
          typeof request['scope'] === 'string' ? request['scope'] : null;
        // Only its handler reads the realm: a creation has no state to classify.
        if (clientId !== null && !options.clientExists(realmId, clientId))
          return missing();
        if (scope !== null && !options.scopeExists(realmId, scope))
          return missing();
        const definition = request['definition'] as Record<string, unknown>;
        if (unapproved(definition, options.approvedResources(realmId)))
          return unregistered();
        const others = siblings({ realmId, clientId, scope });
        if (others.some((entry) => entry.name === request['name'])) {
          return problem(409, 'already_exists', 'Conflict');
        }
        if (others.length >= MAX_PER_ATTACHMENT) return unregistered();
        const now = new Date().toISOString();
        const created: FakeMapper = {
          id: crypto.randomUUID(),
          realmId,
          clientId,
          scope,
          name: request['name'] as string,
          definition: structuredClone(definition),
          version: 1,
          createdAt: now,
          updatedAt: now,
        };
        mappers.push(created);
        return json(201, view(created), { etag: etagOf(created) });
      });
    }
    if (id === undefined || sub !== undefined) return undefined;
    const held = mappers.find(
      (entry) => entry.id === id && entry.realmId === realmId
    );
    if (method === 'GET') {
      return read('mappers.get', () =>
        held === undefined
          ? missing()
          : json(200, view(held), { etag: etagOf(held) })
      );
    }
    if (method === 'PATCH') {
      const patch = isObject(body) ? body : {};
      const check = () => {
        if (held === undefined) return missing();
        const refused = versionRefusal(headers, held);
        if (refused !== undefined) return refused;
        if (
          !isObject(body) ||
          Object.keys(patch).some(
            (member) => member !== 'name' && member !== 'definition'
          ) ||
          (patch['name'] !== undefined &&
            (typeof patch['name'] !== 'string' || !NAME.test(patch['name']))) ||
          (patch['definition'] !== undefined &&
            !definitionOk(patch['definition']))
        ) {
          return badRequest();
        }
        // The classification reads the realm's resources, so a change's audience is refused here.
        const definition = patch['definition'];
        return isObject(definition) &&
          unapproved(definition, options.approvedResources(realmId))
          ? unregistered()
          : undefined;
      };
      return security('mappers.update', { mapperId: id }, check, () => {
        const mapper = held as FakeMapper;
        const name =
          typeof patch['name'] === 'string' ? patch['name'] : mapper.name;
        if (
          name !== mapper.name &&
          siblings(mapper).some((entry) => entry.name === name)
        ) {
          return problem(409, 'already_exists', 'Conflict');
        }
        const definition = isObject(patch['definition'])
          ? structuredClone(patch['definition'])
          : mapper.definition;
        if (
          name !== mapper.name ||
          JSON.stringify(definition) !== JSON.stringify(mapper.definition)
        ) {
          mapper.name = name;
          mapper.definition = definition;
          mapper.version += 1;
          mapper.updatedAt = new Date().toISOString();
        }
        return json(200, view(mapper), { etag: etagOf(mapper) });
      });
    }
    if (method === 'DELETE') {
      const check = () => {
        if (held === undefined) return missing();
        return versionRefusal(headers, held);
      };
      return security('mappers.delete', { mapperId: id }, check, () => {
        mappers.splice(mappers.indexOf(held as FakeMapper), 1);
        return new Response(null, { status: 204 });
      });
    }
    return undefined;
  }

  return { route };
}
