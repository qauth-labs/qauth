import { defined } from '@qauth-labs/shared-testing/defined';
import { describe, expect, it } from 'vitest';

import { STREAM_OPERATION_IDS } from '../../api-conventions/openapi-conventions';
import { OPERATION_REGISTRY } from '../../helpers/admin-operations';
import { PERMISSION_REGISTRY } from '../../helpers/admin-permissions';
import { BUILT_IN_ROLES } from '../../helpers/admin-roles';
import { scopesOf } from '../change-preview';
import type { AdminRateLimitCheck } from '../pipeline';
import { EVENT_OPERATION_DEFINITIONS, EVENT_OPERATION_IDS } from './operations';
import {
  eventQuerySchema,
  eventTypeQuerySchema,
  filtersOf,
  recordedAddress,
} from './routes';

/**
 * The event operations (#539, #706): reads that need events.read, which
 * every built-in role holds, so a token with qauth:admin:read alone reads;
 * the events' query takes the filters the event viewers need; and the routes
 * pass the API conventions, with a `nextCursor` of the events that is never
 * `null`, which the check accepts on it alone. No operation writes an event.
 */

const EVENTS_PATH = '/admin/v1-rc.0/realms/{realmId}/events';
const EVENT_TYPES_PATH = '/admin/v1-rc.0/realms/{realmId}/event-types';
const EVENT_RETENTION_PATH = '/admin/v1-rc.0/realms/{realmId}/event-retention';

type Doc = {
  paths: Record<string, Record<string, Record<string, unknown>>>;
  components?: { schemas?: Record<string, Record<string, unknown>> };
};

/** The admin OpenAPI document with the event route alone. */
async function eventDocument(): Promise<Doc> {
  const [
    { default: Fastify },
    { default: swagger },
    zod,
    { adminOpenapiOptions },
    pipeline,
  ] = await Promise.all([
    import('fastify'),
    import('@fastify/swagger'),
    import('fastify-type-provider-zod'),
    import('../openapi-options'),
    import('../pipeline'),
  ]);
  const { eventRoutes } = await import('./routes');

  const app = Fastify({ logger: false });
  try {
    app.setValidatorCompiler(zod.validatorCompiler);
    app.setSerializerCompiler(zod.serializerCompiler);
    await app.register(swagger, adminOpenapiOptions);
    const uncounted: AdminRateLimitCheck = async () => ({
      isAllowed: true,
      key: 'uncounted',
    });
    await app.register(pipeline.adminPipeline, {
      registry: OPERATION_REGISTRY,
      refusalsByAddress: uncounted,
      tokenRefusalsByAddress: uncounted,
      callsBySubject: uncounted,
      routes: async (scope) => {
        await scope.register(eventRoutes);
      },
    });
    await app.ready();
    return structuredClone(app.swagger()) as unknown as Doc;
  } finally {
    await app.close();
  }
}

async function conventionViolations(document: Doc) {
  const { checkApiConventions } =
    await import('../../api-conventions/openapi-conventions');
  return checkApiConventions(document, { operations: OPERATION_REGISTRY });
}

describe('the event operations (#539, #706)', () => {
  it.each(Object.values(EVENT_OPERATION_IDS))(
    '%s is a read that needs events.read, under qauth:admin:read',
    (id) => {
      const operation = OPERATION_REGISTRY.get(id);
      expect(operation).toMatchObject({
        class: 'read',
        effects: [],
        permissions: ['events.read'],
      });
      expect(PERMISSION_REGISTRY.get('events.read')?.class).toBe('read');
      expect(
        scopesOf(operation?.permissions ?? [], PERMISSION_REGISTRY)
      ).toEqual(['qauth:admin:read']);
    }
  );

  // Acceptance criterion of #706: no operation updates or deletes an event.
  // The admin log is append-only (ADR-019 Decision 7): no operation of the
  // registry needs a permission on events beyond reading them, and the
  // catalog holds none.
  it('lets no operation change or delete an event: events.read is the one permission on events', () => {
    const onEvents = PERMISSION_REGISTRY.all.filter(
      (permission) => permission.resource === 'events'
    );
    expect(onEvents.map((permission) => permission.id)).toEqual([
      'events.read',
    ]);
    // An approval's operations need every permission, the one on events too:
    // they gate any operation, and write no event themselves.
    const touching = OPERATION_REGISTRY.all.filter(
      (operation) =>
        operation.permissions.length > 0 &&
        operation.permissions.every((permission) =>
          permission.startsWith('events.')
        )
    );
    expect(touching.map((operation) => operation.id).sort()).toEqual(
      EVENT_OPERATION_DEFINITIONS.map((definition) => definition.id).sort()
    );
    for (const operation of touching)
      expect(operation.class, operation.id).toBe('read');
  });

  it('is open to every built-in role that reads, the viewer included', () => {
    for (const role of Object.values(BUILT_IN_ROLES)) {
      if (!role.classes.includes('read')) continue;
      expect(role.permissionIds, role.name).toContain('events.read');
    }
    expect(BUILT_IN_ROLES.viewer.permissionIds).toContain('events.read');
  });

  it('is the one stream operation the conventions check knows', () => {
    expect([...STREAM_OPERATION_IDS]).toEqual([EVENT_OPERATION_IDS.list]);
  });

  describe('its query', () => {
    it('takes limit and cursor as every list does, earliest by default', () => {
      expect(eventQuerySchema.parse({})).toEqual({ limit: 50 });
      expect(
        eventQuerySchema.parse({ limit: '200', cursor: 'latest' })
      ).toEqual({
        limit: 200,
        cursor: 'latest',
      });
      expect(eventQuerySchema.safeParse({ limit: '201' }).success).toBe(false);
      expect(eventQuerySchema.safeParse({ limit: '0' }).success).toBe(false);
      expect(eventQuerySchema.safeParse({ cursor: '' }).success).toBe(false);
      expect(
        eventQuerySchema.safeParse({ cursor: 'x'.repeat(513) }).success
      ).toBe(false);
    });

    it('takes one type or several, each a whole event type identifier', () => {
      const signedIn = 'urn:qauth:event:user.signed_in:v1-rc.0';
      const signedOut = 'urn:qauth:event:user.signed_out:v1-rc.0';
      expect(eventQuerySchema.parse({ type: signedIn }).type).toEqual([
        signedIn,
      ]);
      expect(
        eventQuerySchema.parse({ type: [signedIn, signedOut] }).type
      ).toEqual([signedIn, signedOut]);
      expect(
        eventQuerySchema.safeParse({ type: 'user.signed_in' }).success
      ).toBe(false);
      expect(eventQuerySchema.safeParse({ type: [] }).success).toBe(false);
      expect(
        eventQuerySchema.safeParse({
          type: Array.from({ length: 51 }, () => signedIn),
        }).success
      ).toBe(false);
    });

    it('takes a category, a subject, a client and an RFC 3339 time', () => {
      expect(
        eventQuerySchema.parse({
          category: 'admin',
          subject: 'a-user',
          client: 'notes-app',
          from: '2026-12-01T10:00:00+09:00',
        })
      ).toMatchObject({
        category: 'admin',
        subject: 'a-user',
        client: 'notes-app',
        from: '2026-12-01T10:00:00+09:00',
      });
      expect(eventQuerySchema.safeParse({ category: 'system' }).success).toBe(
        false
      );
      expect(
        eventQuerySchema.safeParse({ subject: 's'.repeat(256) }).success
      ).toBe(false);
      expect(eventQuerySchema.safeParse({ client: '' }).success).toBe(false);
      expect(
        eventQuerySchema.safeParse({ from: '1800000000000' }).success
      ).toBe(false);
      expect(eventQuerySchema.safeParse({ from: '2026-12-01' }).success).toBe(
        false
      );
    });

    // #706: the filters the event viewers need and the read lacked.
    it('takes an actor, an IP address, a target and an end time', () => {
      const query = eventQuerySchema.parse({
        actor: 'an-admin',
        ip: '2001:DB8::1',
        target: 'notes-app',
        from: '2026-12-01T00:00:00Z',
        to: '2026-12-02T00:00:00+09:00',
      });
      expect(query).toMatchObject({ actor: 'an-admin', target: 'notes-app' });
      expect(filtersOf(query)).toEqual({
        actorId: 'an-admin',
        requestIp: '2001:db8::1',
        targetId: 'notes-app',
        fromTime: Date.parse('2026-12-01T00:00:00Z'),
        toTime: Date.parse('2026-12-01T15:00:00Z'),
      });
      expect(eventQuerySchema.safeParse({ ip: '203.0.113.7' }).success).toBe(
        true
      );
      for (const refused of [
        { ip: 'not-an-address' },
        { ip: '203.0.113.300' },
        { ip: '203.0.113.7/24' },
        { actor: '' },
        { actor: 'a'.repeat(256) },
        { target: '' },
        { target: 't'.repeat(256) },
        { to: '2026-12-01' },
        { to: '1800000000000' },
      ]) {
        expect(
          eventQuerySchema.safeParse(refused).success,
          JSON.stringify(refused)
        ).toBe(false);
      }
    });

    it('reads an address as events record it: an IPv4-mapped one in its IPv4 form, in lower case', () => {
      expect(recordedAddress('::ffff:203.0.113.7')).toBe('203.0.113.7');
      expect(recordedAddress('::FFFF:203.0.113.7')).toBe('203.0.113.7');
      // Every spelling of an IPv4-mapped address: hex groups, written out in full, upper case.
      expect(recordedAddress('::ffff:cb00:7107')).toBe('203.0.113.7');
      expect(recordedAddress('0:0:0:0:0:ffff:203.0.113.7')).toBe('203.0.113.7');
      expect(recordedAddress('0000:0000:0000:0000:0000:FFFF:CB00:7107')).toBe(
        '203.0.113.7'
      );
      expect(recordedAddress('::ffff:0:0')).toBe('0.0.0.0');
      // Not mapped: an IPv4-compatible address, and a mapped prefix with more after it.
      expect(recordedAddress('::203.0.113.7')).toBe('::203.0.113.7');
      expect(recordedAddress('::1:ffff:cb00:7107')).toBe('::1:ffff:cb00:7107');
      expect(recordedAddress('2001:DB8::1')).toBe('2001:db8::1');
      expect(recordedAddress('203.0.113.7')).toBe('203.0.113.7');
    });

    it('lists the types of one category, a page at a time', () => {
      expect(eventTypeQuerySchema.parse({})).toEqual({ limit: 50 });
      expect(
        eventTypeQuerySchema.parse({ category: 'admin', limit: '200' })
      ).toEqual({
        category: 'admin',
        limit: 200,
      });
      expect(
        eventTypeQuerySchema.safeParse({ category: 'system' }).success
      ).toBe(false);
    });
  });

  describe('in the admin OpenAPI document', () => {
    it('serves every event path with GET alone: nothing writes an event (#706)', async () => {
      const document = await eventDocument();
      expect(Object.keys(document.paths).sort()).toEqual(
        [EVENTS_PATH, EVENT_RETENTION_PATH, EVENT_TYPES_PATH].sort()
      );
      for (const [path, item] of Object.entries(document.paths)) {
        expect(Object.keys(item), path).toEqual(['get']);
      }
    });

    it('lists the event types and reads the retention, each experimental and paged as lists are', async () => {
      const document = await eventDocument();
      expect(document.paths[EVENT_TYPES_PATH]?.['get']).toMatchObject({
        operationId: EVENT_OPERATION_IDS.listTypes,
        'x-qauth-class': 'read',
        'x-qauth-permission': 'events.read',
        'x-qauth-stability': 'experimental',
      });
      expect(document.paths[EVENT_RETENTION_PATH]?.['get']).toMatchObject({
        operationId: EVENT_OPERATION_IDS.getRetention,
        'x-qauth-class': 'read',
        'x-qauth-permission': 'events.read',
        'x-qauth-stability': 'experimental',
      });
      expect(document.components?.schemas?.['AdminEventType']).toMatchObject({
        required: expect.arrayContaining([
          'type',
          'title',
          'description',
          'category',
          'severity',
        ]),
      });
      expect(
        document.components?.schemas?.['AdminEventRetention']
      ).toMatchObject({
        required: ['user', 'admin'],
      });
    });

    it('is a read of the realm’s events, experimental, with a nextCursor that is never null', async () => {
      const document = await eventDocument();
      const get = defined(document.paths[EVENTS_PATH]?.['get']);
      expect(get).toMatchObject({
        operationId: EVENT_OPERATION_IDS.list,
        'x-qauth-class': 'read',
        'x-qauth-permission': 'events.read',
        'x-qauth-stability': 'experimental',
      });
      expect(Object.keys(get['responses'] as object)).toEqual(
        expect.arrayContaining(['200', '400', '401', '403', '404', '410'])
      );
      expect(
        JSON.stringify(document.components?.schemas?.['AdminEvent'])
      ).toContain('https://docs.qauth.dev/schemas/events/envelope.json');
      const page = document.components?.schemas?.['AdminEventPage'];
      expect(page).toMatchObject({
        required: ['items', 'nextCursor'],
        properties: { nextCursor: { type: 'string' } },
      });
      const report = await conventionViolations(document);
      expect(report.violations).toEqual([]);
      expect(report.checkedOperations).toBe(3);
    });

    it('MUTATION: a nextCursor that may be null fails the paging rule on the stream', async () => {
      const document = await eventDocument();
      const page = document.components?.schemas?.['AdminEventPage'] as {
        properties: Record<string, unknown>;
      };
      page.properties['nextCursor'] = { type: ['string', 'null'] };
      const report = await conventionViolations(document);
      expect(report.violations.map((violation) => violation.rule)).toEqual([
        'paging',
      ]);
    });
  });
});
