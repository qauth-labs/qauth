import { createHash } from 'node:crypto';

import type { DeliveryRoute } from '@qauth-labs/fastify-plugin-event-delivery';
import { getEventType } from '@qauth-labs/shared-events';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  realmKeyProvisioner,
  REQUIRED_TEST_ENVIRONMENT,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * A HOST KEK ROTATION ANNOUNCES ITSELF (ADR-019 Decision 7, issue #1137),
 * against a real Postgres and Redis.
 *
 * `auth-server:keys:rewrap` approves its own run on a host that holds both
 * KEKs, so every run is recorded and announced: before any key moves, in the
 * transaction that uses the run's approval up, each realm that holds a stored
 * key gets one critical `key.kek_rotated` security event, naming both KEK
 * references, the operating-system user and the approval id, beside the
 * run's admin audit row. The event store is the outbox every event route
 * reads; a delivery route of the suite's own, with a destination in every
 * realm, stands for them and shows what each route is handed. A run whose
 * event cannot be written moves no key, writes no row, and can run again.
 *
 * The command runs through its own wiring (`keysRewrapDependencies`) over a
 * booted server's database, with the new KEK as `KEK` and the old one as
 * `KEK_PREVIOUS`; the server runs with the old KEK as `KEK` and the new one
 * as `KEK_PREVIOUS`, the first pass of a rotation. App modules are imported
 * after each boot, so they are the instances the server loaded.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const OPERATOR = 'kek-rotation-operator';
const OLD_KEK = REQUIRED_TEST_ENVIRONMENT['KEK'] as string;
const NEW_KEK = Buffer.alloc(32, 0xb2).toString('base64');
const KEK_ROTATED = 'urn:qauth:event:key.kek_rotated:v1-rc.0';
const ROUTE_KIND = 'announcements';

/** A KEK's `kek_ref` under the default provider: the first 8 bytes of its SHA-256, in hex. */
function kekRefOf(kek: string): string {
  return createHash('sha256')
    .update(Buffer.from(kek, 'base64'))
    .digest()
    .subarray(0, 8)
    .toString('hex');
}

const OLD_REF = kekRefOf(OLD_KEK);
const NEW_REF = kekRefOf(NEW_KEK);

/** One event a route was handed. */
interface Handed {
  readonly realm: string;
  readonly type: string;
  readonly data: unknown;
}

describe('a host KEK rotation announces itself on every event route (#1137)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let dockerUp = false;
  let booted: BootedAuthServer | undefined;
  /** The realms the suite's route has a destination in. */
  let routeRealms: string[] = [];
  const handed: Handed[] = [];

  /** A route that takes every event of each realm, as the event API does. */
  const everyEvent: DeliveryRoute = {
    kind: ROUTE_KIND,
    destinations: async () =>
      routeRealms.map((realmId) => ({ id: `all-${realmId}`, realmId })),
    async deliver(_delivery, event) {
      handed.push({ realm: event.realm, type: event.type, data: event.data });
      return { ok: true, statusCode: 200 };
    },
  };

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
  }, 240_000);

  afterAll(async () => {
    await infra?.teardown();
  });

  beforeEach((ctx) => {
    if (!dockerUp) ctx.skip();
  });

  afterEach(async () => {
    await booted?.close();
    booted = undefined;
    routeRealms = [];
    handed.length = 0;
  });

  /**
   * Boot a server that holds the old KEK as `KEK` and the new one as
   * `KEK_PREVIOUS`, with the store emptied and the default realm's keys made
   * again; the store holds the keys, as no key variable is set.
   */
  async function boot(): Promise<FastifyInstance> {
    if (!infra || !jwt) throw new Error('infrastructure not started');
    const environment: Record<string, string> = {
      ...baseEnvironment(infra, jwt),
      KEK_PREVIOUS: NEW_KEK,
    };
    delete environment['JWT_PRIVATE_KEY'];
    delete environment['JWT_PUBLIC_KEY'];
    booted = await bootAuthServer(environment, {
      eventDeliveryRoutes: [everyEvent],
    });
    await resetE2eState(booted.app);
    return booted.app;
  }

  async function realmIdOf(
    app: FastifyInstance,
    name: string
  ): Promise<string> {
    const realm = await app.repositories.realms.findByName(name);
    if (!realm) throw new Error(`no realm ${name}`);
    return realm.id;
  }

  /** A second realm, with the keys a new realm gets when `withKeys`. */
  async function newRealm(
    app: FastifyInstance,
    name: string,
    withKeys: boolean
  ): Promise<string> {
    const { realm } = await app.repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${name}.example.com`, enabled: true },
      `${name}.example.com`
    );
    if (withKeys) {
      const provision = realmKeyProvisioner(app);
      await app.db.transaction(async (tx) => provision(realm, tx));
    }
    return realm.id;
  }

  /** Wait until the delivery role fans out for the suite's route in each realm: from then on it is handed what they commit. */
  async function routeStarted(
    app: FastifyInstance,
    realms: readonly string[]
  ): Promise<void> {
    routeRealms = [...realms];
    await vi.waitFor(
      async () => {
        const { rows } = await app.dbPool.query<{ realm_id: string }>(
          `SELECT realm_id::text AS realm_id FROM event_delivery_positions WHERE destination_kind = $1`,
          [ROUTE_KIND]
        );
        expect(rows.map((row) => row.realm_id).sort()).toEqual(
          [...realms].sort()
        );
      },
      { timeout: 15_000, interval: 100 }
    );
  }

  /** The stored keys per `kek_ref`. */
  async function keysPerRef(
    app: FastifyInstance
  ): Promise<Record<string, number>> {
    const { rows } = await app.dbPool.query<{ kek_ref: string; n: number }>(
      'SELECT kek_ref, count(*)::int AS n FROM realm_keys GROUP BY kek_ref'
    );
    return Object.fromEntries(rows.map((row) => [row.kek_ref, row.n]));
  }

  /** The command's wiring over the server's database, by default with both KEKs, as the host runs it. */
  async function command(
    app: FastifyInstance,
    kekEnv: Record<string, string> = {
      NODE_ENV: 'test',
      KEK: NEW_KEK,
      KEK_PREVIOUS: OLD_KEK,
    }
  ) {
    const { keysRewrapDependencies, runKeysRewrap } =
      await import('./helpers/keys-rewrap');
    const out: string[] = [];
    const err: string[] = [];
    const deps = keysRewrapDependencies(app, {
      kekEnv,
      operatingSystemUser: () => OPERATOR,
      out: (line) => out.push(line),
      err: (line) => err.push(line),
    });
    return { run: () => runKeysRewrap([`--from=${OLD_REF}`], deps), out, err };
  }

  async function announcements(app: FastifyInstance) {
    const { rows } = await app.dbPool.query<{
      realm_id: string;
      category: string;
      actor_type: string;
      actor_id: string;
      data: Record<string, unknown>;
    }>(
      `SELECT e.realm_id::text AS realm_id, e.category, e.actor_type, e.actor_id, e.data
         FROM events e WHERE e.type = $1 ORDER BY e.realm_id`,
      [KEK_ROTATED]
    );
    return rows;
  }

  /**
   * The `kek.rotate` rows of the admin audit log in `realms`. The reset
   * between tests cannot truncate the log, so each test reads only the
   * realms it made: the rows of the tests before it stay.
   */
  async function auditRows(app: FastifyInstance, realms: readonly string[]) {
    const { rows } = await app.dbPool.query<{
      realm_id: string;
      actor_kind: string;
      actor_id: string;
      trace_id: string;
    }>(
      `SELECT a.realm_id::text AS realm_id, a.actor_kind, a.actor_id, a.trace_id::text AS trace_id
         FROM admin_audit_log a
        WHERE a.operation_id = 'kek.rotate' AND a.realm_id = ANY($1::uuid[])
        ORDER BY a.realm_id`,
      [realms]
    );
    return rows;
  }

  it('puts one critical security event naming both references and the operating-system user on every route of each realm that holds a key', async () => {
    const app = await boot();
    const master = await realmIdOf(app, E2E_REALM_NAME);
    const beta = await newRealm(app, 'beta', true);
    const empty = await newRealm(app, 'empty', false);
    const holders = [master, beta].sort();
    expect(Object.keys(await keysPerRef(app))).toEqual([OLD_REF]);
    await routeStarted(app, [master, beta, empty]);

    const { run, out, err } = await command(app);
    expect(await run()).toBe(0);
    expect(err).toEqual([]);
    expect(out).toContain(
      'Recorded in the admin audit log of 2 realms, and announced in each as key.kek_rotated.'
    );

    // A critical security event of the admin category: the type the
    // registry defines, with its SSF event.
    expect(getEventType(KEK_ROTATED)).toMatchObject({
      category: 'admin',
      severity: 'critical',
      security: true,
    });

    // One event in each realm that holds a key, none in the realm that
    // holds none, by the operating-system user, naming both references and
    // the approval its audit rows carry as their trace id.
    const audit = await auditRows(app, [master, beta, empty]);
    expect(audit.map((row) => row.realm_id)).toEqual(holders);
    const approvalId = audit[0]?.trace_id;
    expect(audit.every((row) => row.trace_id === approvalId)).toBe(true);
    expect(
      audit.every((row) => row.actor_kind === 'break_glass_operator')
    ).toBe(true);
    const data = {
      fromKekRef: OLD_REF,
      toKekRef: NEW_REF,
      operatingSystemUser: OPERATOR,
      approvalId,
    };
    expect(await announcements(app)).toEqual(
      holders.map((realmId) => ({
        realm_id: realmId,
        category: 'admin',
        actor_type: 'operator_cli',
        actor_id: OPERATOR,
        data,
      }))
    );

    // The route is handed it in each of those realms, once, and in no other.
    const ofRun = () =>
      handed
        .filter((event) => event.type === KEK_ROTATED)
        .sort((a, b) => (a.realm < b.realm ? -1 : 1));
    await vi.waitFor(() => expect(ofRun()).toHaveLength(holders.length), {
      timeout: 15_000,
      interval: 100,
    });
    expect(ofRun()).toEqual(
      holders.map((realm) => ({ realm, type: KEK_ROTATED, data }))
    );

    // And the keys moved, after the announcement.
    expect(await keysPerRef(app)).toEqual({ [NEW_REF]: expect.any(Number) });
  }, 180_000);

  it('moves no key and records nothing on a host with no KEK set, which wraps under the published development KEK (#1852)', async () => {
    const app = await boot();
    const master = await realmIdOf(app, E2E_REALM_NAME);
    const before = await keysPerRef(app);
    expect(Object.keys(before)).toEqual([OLD_REF]);

    const { run, out, err } = await command(app, {
      NODE_ENV: 'development',
      KEK_PREVIOUS: OLD_KEK,
    });

    expect(await run()).toBe(1);
    expect(err[0]).toMatch(/^keys:rewrap: .*published development KEK/);
    expect(out).toEqual([]);
    expect(await keysPerRef(app)).toEqual(before);
    expect(await announcements(app)).toEqual([]);
    expect(await auditRows(app, [master])).toEqual([]);
  }, 180_000);

  it('moves no key and records nothing when the event of one realm cannot be written, and runs again once it can', async () => {
    const app = await boot();
    const master = await realmIdOf(app, E2E_REALM_NAME);
    const beta = await newRealm(app, 'beta', true);
    // The run writes realm by realm in realm id order: the later realm's
    // event fails after the earlier realm's event and row were written in
    // the same transaction.
    const [first, refused] = [master, beta].sort();
    const before = await keysPerRef(app);
    expect(Object.keys(before)).toEqual([OLD_REF]);

    // Postgres refuses the event in one realm, as a store that cannot write
    // it would.
    await app.dbPool.query(`
      CREATE FUNCTION kek_rotation_test_refuse_event() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        RAISE EXCEPTION 'the event store refused the event (test)';
      END $$`);
    await app.dbPool.query(
      `CREATE TRIGGER kek_rotation_test_refuse_event BEFORE INSERT ON events FOR EACH ROW
         WHEN (NEW.type = '${KEK_ROTATED}' AND NEW.realm_id = '${refused}'::uuid)
         EXECUTE FUNCTION kek_rotation_test_refuse_event()`
    );
    const { run, out, err } = await command(app);
    try {
      expect(await run()).toBe(1);
    } finally {
      await app.dbPool.query(
        'DROP TRIGGER kek_rotation_test_refuse_event ON events'
      );
      await app.dbPool.query('DROP FUNCTION kek_rotation_test_refuse_event()');
    }
    expect(err[0]).toMatch(
      /^keys:rewrap: .*the event store refused the event \(test\)/
    );
    expect(err).toContain('Stored keys per kek_ref:');
    expect(out).toEqual([]);

    // Nothing of the run is left: no event and no audit row, in the realm
    // written before the failure either, and every key is where it was.
    expect(await announcements(app)).toEqual([]);
    expect(await auditRows(app, [master, beta])).toEqual([]);
    expect(await keysPerRef(app)).toEqual(before);

    // Once the event can be written, the same command records, announces
    // and moves.
    const again = await command(app);
    expect(await again.run()).toBe(0);
    expect((await announcements(app)).map((row) => row.realm_id)).toEqual([
      first,
      refused,
    ]);
    expect(
      (await auditRows(app, [master, beta])).map((row) => row.realm_id)
    ).toEqual([first, refused]);
    expect(await keysPerRef(app)).toEqual({ [NEW_REF]: before[OLD_REF] });
  }, 180_000);
});
