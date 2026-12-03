import { describe, expect, it } from 'vitest';

import { STREAM_OPERATION_IDS } from '../../api-conventions/openapi-conventions';
import { OPERATION_REGISTRY } from '../../helpers/admin-operations';
import { PERMISSION_REGISTRY } from '../../helpers/admin-permissions';
import { BUILT_IN_ROLES } from '../../helpers/admin-roles';
import { scopesOf } from '../change-preview';
import type { AdminRateLimitCheck } from '../pipeline';
import { EVENT_OPERATION_IDS } from './operations';
import { eventQuerySchema } from './routes';

/**
 * The event operation (#539): a read that needs events.read, which every
 * built-in role holds, so a token with qauth:admin:read alone reads; its
 * query takes the filters; and its route passes the API conventions, with a
 * `nextCursor` that is never `null`, which the check accepts on it alone.
 */

const EVENTS_PATH = '/admin/v1-rc.0/realms/{realmId}/events';

type Doc = {
  paths: Record<string, Record<string, Record<string, unknown>>>;
  components?: { schemas?: Record<string, Record<string, unknown>> };
};

/** The admin OpenAPI document with the event route alone. */
async function eventDocument(): Promise<Doc> {
  const [{ default: Fastify }, { default: swagger }, zod, { adminOpenapiOptions }, pipeline] =
    await Promise.all([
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
    const uncounted: AdminRateLimitCheck = async () => ({ isAllowed: true, key: 'uncounted' });
    await app.register(pipeline.adminPipeline, {
      registry: OPERATION_REGISTRY,
      refusalsByAddress: uncounted,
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
  const { checkApiConventions } = await import('../../api-conventions/openapi-conventions');
  return checkApiConventions(document, { operations: OPERATION_REGISTRY });
}

describe('the event operation (#539)', () => {
  it('is a read that needs events.read, under qauth:admin:read', () => {
    const operation = OPERATION_REGISTRY.get(EVENT_OPERATION_IDS.list);
    expect(operation).toMatchObject({ class: 'read', effects: [], permissions: ['events.read'] });
    expect(PERMISSION_REGISTRY.get('events.read')?.class).toBe('read');
    expect(scopesOf(operation?.permissions ?? [], PERMISSION_REGISTRY)).toEqual([
      'qauth:admin:read',
    ]);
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
      expect(eventQuerySchema.parse({ limit: '200', cursor: 'latest' })).toEqual({
        limit: 200,
        cursor: 'latest',
      });
      expect(eventQuerySchema.safeParse({ limit: '201' }).success).toBe(false);
      expect(eventQuerySchema.safeParse({ limit: '0' }).success).toBe(false);
      expect(eventQuerySchema.safeParse({ cursor: '' }).success).toBe(false);
      expect(eventQuerySchema.safeParse({ cursor: 'x'.repeat(513) }).success).toBe(false);
    });

    it('takes one type or several, each a whole event type identifier', () => {
      const signedIn = 'urn:qauth:event:user.signed_in:v1-rc.0';
      const signedOut = 'urn:qauth:event:user.signed_out:v1-rc.0';
      expect(eventQuerySchema.parse({ type: signedIn }).type).toEqual([signedIn]);
      expect(eventQuerySchema.parse({ type: [signedIn, signedOut] }).type).toEqual([
        signedIn,
        signedOut,
      ]);
      expect(eventQuerySchema.safeParse({ type: 'user.signed_in' }).success).toBe(false);
      expect(eventQuerySchema.safeParse({ type: [] }).success).toBe(false);
      expect(
        eventQuerySchema.safeParse({ type: Array.from({ length: 51 }, () => signedIn) }).success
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
      expect(eventQuerySchema.safeParse({ category: 'system' }).success).toBe(false);
      expect(eventQuerySchema.safeParse({ subject: 's'.repeat(256) }).success).toBe(false);
      expect(eventQuerySchema.safeParse({ client: '' }).success).toBe(false);
      expect(eventQuerySchema.safeParse({ from: '1800000000000' }).success).toBe(false);
      expect(eventQuerySchema.safeParse({ from: '2026-12-01' }).success).toBe(false);
    });
  });

  describe('in the admin OpenAPI document', () => {
    it('is a read of the realm’s events, experimental, with a nextCursor that is never null', async () => {
      const document = await eventDocument();
      expect(Object.keys(document.paths)).toEqual([EVENTS_PATH]);
      const get = document.paths[EVENTS_PATH]['get'];
      expect(get).toMatchObject({
        operationId: EVENT_OPERATION_IDS.list,
        'x-qauth-class': 'read',
        'x-qauth-permission': 'events.read',
        'x-qauth-stability': 'experimental',
      });
      expect(Object.keys(get['responses'] as object)).toEqual(
        expect.arrayContaining(['200', '400', '401', '403', '404', '410'])
      );
      expect(JSON.stringify(document.components?.schemas?.['AdminEvent'])).toContain(
        'https://docs.qauth.dev/schemas/events/envelope.json'
      );
      const page = document.components?.schemas?.['AdminEventPage'];
      expect(page).toMatchObject({
        required: ['items', 'nextCursor'],
        properties: { nextCursor: { type: 'string' } },
      });
      const report = await conventionViolations(document);
      expect(report.violations).toEqual([]);
      expect(report.checkedOperations).toBe(1);
    });

    it('MUTATION: a nextCursor that may be null fails the paging rule on the stream', async () => {
      const document = await eventDocument();
      const page = document.components?.schemas?.['AdminEventPage'] as {
        properties: Record<string, unknown>;
      };
      page.properties['nextCursor'] = { type: ['string', 'null'] };
      const report = await conventionViolations(document);
      expect(report.violations.map((violation) => violation.rule)).toEqual(['paging']);
    });
  });
});
