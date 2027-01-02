import {
  ADMIN_DIFF_SECRET_MARKER,
  shortenedAdminDiff,
} from '@qauth-labs/shared-events';
import Fastify, { type RouteOptions } from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { describe, expect, it, vi } from 'vitest';

// The routes of the agents are served only while the Authority Tree is on (#1704).
vi.mock('../../config/env', () => ({
  env: { NODE_ENV: 'test', AUTHORITY_TREE_ENABLED: true },
}));

import {
  createOperationRegistry,
  defineOperation,
  OPERATION_REGISTRY,
  type OperationRegistry,
} from '../helpers/admin-operations';
import {
  changeEventSides,
  OPERATIONS_WITHOUT_CHANGE_EVENT,
  type RecordedAdminChange,
  sidesDiffer,
} from './applied-change';

/**
 * The event of an admin change (#1841): what it shows of the change a handler
 * recorded, and which operation writes one.
 */

const MASK = ADMIN_DIFF_SECRET_MARKER;

/** The diff of the event of a recorded change. */
const diffOf = (
  recorded: Pick<RecordedAdminChange, 'change' | 'hidden' | 'fields'>
) => {
  const { before, after, secretFields } = changeEventSides(recorded);
  return shortenedAdminDiff(before, after, { secretFields });
};

describe('the diff of an admin event', () => {
  it('masks a changed secret as the audit row does, a flag of one included', () => {
    const { changes } = diffOf({
      change: {
        change: {
          before: { name: 'a', relay: 'old', hook: { set: false }, kept: 1 },
          after: { name: 'b', relay: 'new', hook: { set: true }, kept: 1 },
        },
        annotations: { relay: 'secret', 'hook.set': 'secret' },
      },
    });
    expect(changes).toEqual([
      { path: '/hook/set', before: MASK, after: MASK },
      { path: '/name', before: 'a', after: 'b' },
      { path: '/relay', before: MASK, after: MASK },
    ]);
  });

  it('masks what the audit row masks through a wildcard and in a value shown whole', () => {
    const { changes } = diffOf({
      change: {
        change: {
          before: null,
          after: { hooks: [{ url: 'https://a.example', relay: 'x' }] },
        },
        annotations: { 'hooks.*.relay': 'secret' },
      },
    });
    expect(changes).toEqual([
      { path: '/hooks', after: [{ url: 'https://a.example', relay: MASK }] },
    ]);
  });

  it('lists a field that moved behind an equal mask, and shows neither value', () => {
    const recorded = {
      change: {
        change: {
          before: { userId: 'u', firstName: 'A***' },
          after: { userId: 'u', firstName: 'A***' },
        },
        annotations: {},
      },
      hidden: ['firstName', 'issuedTokens'],
    };
    expect(sidesDiffer(changeEventSides(recorded))).toBe(true);
    expect(diffOf(recorded).changes).toEqual([
      { path: '/firstName', before: MASK, after: MASK },
      { path: '/issuedTokens', before: MASK, after: MASK },
    ]);
    // The recorded change itself, which the audit row stores, is untouched.
    expect(recorded.change.change.after).toEqual({
      userId: 'u',
      firstName: 'A***',
    });
  });

  it('keeps two masks that differ as the audit row shows them', () => {
    expect(
      diffOf({
        change: {
          change: { before: { name: 'A***' }, after: { name: 'B***' } },
          annotations: {},
        },
        hidden: ['name'],
      }).changes
    ).toEqual([{ path: '/name', before: 'A***', after: 'B***' }]);
  });

  it('lists the fields a handler gives in place of the sides, each at its own path', () => {
    const { changes } = diffOf({
      change: {
        change: { before: { version: 1 }, after: { version: 2, list: [] } },
        annotations: {},
      },
      fields: [
        { path: ['policies', 'password.minScore'], before: 2, after: 3 },
        { path: ['policies', 'mail.smtp.relay'], hidden: true },
        { path: ['roles', '__proto__'], after: { name: '__proto__' } },
        { path: ['roles', 'gone'], before: { name: 'gone' } },
      ],
    });
    expect(changes).toEqual([
      { path: '/policies/mail.smtp.relay', before: MASK, after: MASK },
      { path: '/policies/password.minScore', before: 2, after: 3 },
      { path: '/roles/__proto__', after: { name: '__proto__' } },
      { path: '/roles/gone', before: { name: 'gone' } },
    ]);
    expect({}).not.toHaveProperty('name');
  });

  it('is the JSON the audit row stores, so a value it takes never fails the event', () => {
    expect(
      diffOf({
        change: {
          change: {
            before: null,
            after: { at: new Date(0), gone: undefined },
          },
          annotations: {},
        } as never,
      }).changes
    ).toEqual([{ path: '/at', after: '1970-01-01T00:00:00.000Z' }]);
  });
});

/** The methods whose routes read, and so write no event. */
const READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * The reads served under a method that may change something, since they take a
 * body. A new one is added here once its reviewer has seen that it writes
 * nothing: an operation that changes something is no read.
 */
const READS_WITH_A_BODY: readonly string[] = [
  'cimd.validate',
  'clients.preview',
  'idJagSubjects.imports.plan',
  'mappers.dryRun',
  'realms.imports.plan',
  'realms.policies.preview',
  'resourceServers.preview',
  'scopes.preview',
  'tokens.inspect',
  'upstreamProviders.test',
];

/** What stands between a route of `routes` and its admin event, one line each. */
function eventGaps(
  routes: readonly Pick<RouteOptions, 'method' | 'url' | 'config'>[],
  registry: OperationRegistry
): string[] {
  return routes.flatMap((route) => {
    const methods = [route.method].flat().map(String);
    if (methods.every((method) => READ_METHODS.has(method))) return [];
    const id = String(route.config?.operation);
    const operation = registry.get(id);
    const where = `${methods.join(',')} ${route.url} (${id})`;
    if (operation?.class === 'read') {
      return READS_WITH_A_BODY.includes(id)
        ? []
        : [`${where} is a read this test does not know`];
    }
    const listed = OPERATIONS_WITHOUT_CHANGE_EVENT.has(id);
    if (operation?.changes === undefined && !listed)
      return [`${where} names nothing it changes, and is no listed exception`];
    if (operation?.changes !== undefined && listed)
      return [`${where} writes its event, and is listed as writing none`];
    return [];
  });
}

/** Every route the admin listener serves, as its modules register them behind the pipeline. */
async function adminRouteTable(): Promise<RouteOptions[]> {
  const { ADMIN_ROUTE_MODULES } = await import('./listener');
  const { adminPipeline } = await import('./pipeline');
  const { authMethodPluginDescriptions } =
    await import('../helpers/auth-method-plugins');
  const routes: RouteOptions[] = [];
  const app = Fastify({ logger: false });
  try {
    app.setValidatorCompiler(validatorCompiler);
    app.setSerializerCompiler(serializerCompiler);
    const uncounted = async () => ({
      isAllowed: true as const,
      key: 'uncounted',
    });
    app.decorate(
      'authMethodPluginDescriptions',
      authMethodPluginDescriptions([])
    );
    await app.register(adminPipeline, {
      registry: OPERATION_REGISTRY,
      refusalsByAddress: uncounted,
      tokenRefusalsByAddress: uncounted,
      callsBySubject: uncounted,
      routes: async (scope) => {
        scope.addHook('onRoute', (route) => {
          routes.push(route);
        });
        for (const module of ADMIN_ROUTE_MODULES) await scope.register(module);
      },
    });
    await app.ready();
  } finally {
    await app.close();
  }
  return routes;
}

describe('which admin route writes an event', () => {
  // The acceptance criterion of #1841. A route that names what it changes
  // fails every call that does not record it (`writeAppliedChange`), so none
  // that passes here changes something in silence.
  it('is every one that changes something, but the listed exceptions', async () => {
    const routes = await adminRouteTable();
    expect(eventGaps(routes, OPERATION_REGISTRY)).toEqual([]);

    const served = new Set(routes.map((route) => route.config?.operation));
    const unserved = OPERATION_REGISTRY.all
      .map(({ id }) => id)
      .filter((id) => !served.has(id));
    expect(unserved).toEqual([]);
    // No entry outlives what it stands for.
    expect([
      ...[...OPERATIONS_WITHOUT_CHANGE_EVENT.keys()].filter(
        (id) => !served.has(id)
      ),
      ...READS_WITH_A_BODY.filter(
        (id) => OPERATION_REGISTRY.get(id)?.class !== 'read'
      ),
    ]).toEqual([]);
    // Registering every admin module takes seconds under a loaded runner.
  }, 30_000);

  it('finds a route that changes something and names nothing', () => {
    const silent = defineOperation({
      id: 'fixtureThings.create',
      class: 'write',
      effects: [],
      permissions: ['realms.policies.write'],
      description: 'Create a thing (fixture).',
    });
    const read = defineOperation({
      id: 'fixtureThings.list',
      class: 'read',
      effects: [],
      permissions: ['realms.read'],
      description: 'List the things (fixture).',
    });
    const registry = createOperationRegistry([silent, read], { reserved: [] });
    const url = '/admin/v1-rc.0/realms/:realmId/things';
    expect(
      eventGaps(
        [
          { method: 'GET', url, config: { operation: read.id } },
          { method: 'POST', url, config: { operation: silent.id } },
          { method: 'PUT', url, config: { operation: read.id } },
        ],
        registry
      )
    ).toEqual([
      `POST ${url} (fixtureThings.create) names nothing it changes, and is no listed exception`,
      `PUT ${url} (fixtureThings.list) is a read this test does not know`,
    ]);
  });

  it('gives each exception its reason, in a sentence', () => {
    for (const reason of OPERATIONS_WITHOUT_CHANGE_EVENT.values())
      expect(reason).toMatch(/^It .+\.$/);
    expect(OPERATIONS_WITHOUT_CHANGE_EVENT.size).toBeLessThanOrEqual(3);
  });
});
