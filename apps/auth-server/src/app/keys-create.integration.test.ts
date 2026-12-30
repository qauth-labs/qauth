import { randomUUID } from 'node:crypto';

import { databasePlugin } from '@qauth-labs/fastify-plugin-db';
import {
  requireDockerOrSkip,
  type StartedPostgres,
  startPostgresContainer,
} from '@qauth-labs/shared-testing';
import Fastify, { type FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  createRecordedRealmKey,
  keysCreateDependencies,
  type KeysCreateSettings,
} from './helpers/keys-create';

/**
 * A KEY MADE ON THE HOST IS RECORDED (ADR-019 Decision 7, issue #1842),
 * against a real Postgres.
 *
 * `auth-server:keys:create` stores a realm's new key and records it in one
 * transaction: one `admin.change_applied` event per key, whose target is the
 * key, and one row of the realm's admin audit log that names every key of the
 * run, both by the operating-system user. A key that cannot be recorded is
 * not stored, and a refused run records nothing.
 *
 * The command runs through its own wiring (`keysCreateDependencies`) over the
 * database plugin, as `keys-create.ts` registers it. The audit log refuses
 * `TRUNCATE`, so each test makes a realm of its own.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const OPERATOR = 'keys-create-operator';
const CHANGE_APPLIED = 'urn:qauth:event:admin.change_applied:v1-rc.0';

const CLASSICAL: KeysCreateSettings = {
  kekEnv: {
    KEK: Buffer.alloc(32, 0xc4).toString('base64'),
    NODE_ENV: 'test',
  },
  enabledSignatureAlgorithms: ['ES384'],
  hybridSigning: false,
  operatingSystemUser: OPERATOR,
};
/** The default mode, `ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f`, with hybrid signing on. */
const HYBRID: KeysCreateSettings = {
  ...CLASSICAL,
  enabledSignatureAlgorithms: [
    'ES384',
    'ML-DSA-87',
    'SLH-DSA-SHA2-128f',
    'ML-DSA-65',
  ],
  hybridSigning: true,
};

interface AuditRow {
  readonly actor_kind: string;
  readonly actor_id: string;
  readonly operation_id: string;
  readonly operation_class: string;
  readonly outcome: string;
  readonly masked_diff: unknown;
}

interface EventRow {
  readonly category: string;
  readonly actor_type: string;
  readonly actor_id: string;
  readonly data: {
    readonly operation: string;
    readonly target: { readonly type: string; readonly id: string };
    readonly diff: readonly { readonly path: string }[];
    readonly approvals: readonly unknown[];
  };
}

describe('a key made on the host is recorded (#1842)', () => {
  let postgres: StartedPostgres | undefined;
  let host: FastifyInstance | undefined;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    postgres = await startPostgresContainer({ schema: 'migrated' });
    host = Fastify({ logger: false });
    await host.register(databasePlugin, {
      config: {
        connectionString: postgres.connectionString,
        pool: { max: 2, min: 0 },
      },
    });
    await host.ready();
  }, 240_000);

  afterAll(async () => {
    await host?.close();
    await postgres?.stop();
  });

  beforeEach((ctx) => {
    if (!dockerUp) ctx.skip();
  });

  function server(): FastifyInstance {
    if (!host) throw new Error('database not started');
    return host;
  }

  async function newRealm(): Promise<{ id: string; name: string }> {
    const name = `keys-${randomUUID().slice(0, 8)}`;
    const { realm } = await server().repositories.realms.createWithPrimaryHost(
      { name, issuer: `https://${name}.example.com`, enabled: true },
      `${name}.example.com`
    );
    return { id: realm.id, name };
  }

  function create(
    realmName: string,
    algorithm?: string,
    settings: KeysCreateSettings = CLASSICAL
  ) {
    return createRecordedRealmKey(keysCreateDependencies(server(), settings), {
      realmName,
      purpose: 'token_signing',
      ...(algorithm === undefined ? {} : { algorithm }),
    });
  }

  async function storedKids(realmId: string): Promise<string[]> {
    const { rows } = await server().dbPool.query<{ kid: string }>(
      'SELECT kid FROM realm_keys WHERE realm_id = $1 ORDER BY kid',
      [realmId]
    );
    return rows.map((row) => row.kid);
  }

  async function auditRows(realmId: string): Promise<AuditRow[]> {
    const { rows } = await server().dbPool.query<AuditRow>(
      `SELECT actor_kind, actor_id, operation_id, operation_class, outcome, masked_diff
         FROM admin_audit_log WHERE realm_id = $1 ORDER BY seq`,
      [realmId]
    );
    return rows;
  }

  async function changes(realmId: string): Promise<EventRow[]> {
    const { rows } = await server().dbPool.query<EventRow>(
      `SELECT category, actor_type, actor_id, data FROM events
        WHERE realm_id = $1 AND type = $2 ORDER BY seq`,
      [realmId, CHANGE_APPLIED]
    );
    return rows;
  }

  /** The realm's audit chain and its event chain verify, over the rows given. */
  async function expectChains(
    realmId: string,
    rows: { readonly audit: number; readonly events: number }
  ): Promise<void> {
    const { adminAuditLog, events } = server().repositories;
    expect(await adminAuditLog.verifyAdminAuditChain(realmId)).toMatchObject({
      ok: true,
      rowsChecked: rows.audit,
    });
    expect(await events.verifyChain(realmId)).toMatchObject({
      ok: true,
      rowsChecked: rows.events,
    });
  }

  /**
   * Run `work` while Postgres refuses every insert into `table` for the
   * realm, as a database user without the grant would find it.
   */
  async function refusing(
    table: 'admin_audit_log' | 'events',
    realmId: string,
    work: () => Promise<void>
  ): Promise<void> {
    const { dbPool } = server();
    await dbPool.query(`
      CREATE FUNCTION keys_create_test_refuse() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        RAISE EXCEPTION 'the record was refused (test)';
      END $$`);
    try {
      await dbPool.query(
        `CREATE TRIGGER keys_create_test_refuse BEFORE INSERT ON ${table} FOR EACH ROW
           WHEN (NEW.realm_id = '${realmId}'::uuid)
           EXECUTE FUNCTION keys_create_test_refuse()`
      );
      await work();
    } finally {
      await dbPool.query('DROP FUNCTION keys_create_test_refuse() CASCADE');
    }
  }

  it('writes one audit row and one matching event that name the operating-system user and the key', async () => {
    const realm = await newRealm();
    const [key, ...rest] = await create(realm.name, 'RS256');
    if (key === undefined) throw new Error('no key was created');
    expect(rest).toEqual([]);
    expect(await storedKids(realm.id)).toEqual([key.kid]);

    const recorded = {
      kid: key.kid,
      purpose: 'token_signing',
      algorithm: 'RS256',
      status: 'active',
    };
    expect(await auditRows(realm.id)).toEqual([
      {
        actor_kind: 'host_operator',
        actor_id: OPERATOR,
        operation_id: 'keys.create',
        operation_class: 'security',
        outcome: 'succeeded',
        masked_diff: { before: null, after: { keys: [recorded] } },
      },
    ]);
    const events = await changes(realm.id);
    expect(events).toEqual([
      {
        category: 'admin',
        actor_type: 'operator_cli',
        actor_id: OPERATOR,
        data: {
          operation: 'keys.create',
          target: { type: 'key', id: key.kid },
          diff: expect.arrayContaining(
            Object.entries(recorded).map(([name, after]) => ({
              path: `/${name}`,
              after,
            }))
          ),
          approvals: [],
        },
      },
    ]);
    expect(events[0]?.data.diff).toHaveLength(Object.keys(recorded).length);
    await expectChains(realm.id, { audit: 1, events: 1 });
  }, 60_000);

  it('records every key of a hybrid set', async () => {
    const realm = await newRealm();
    const keys = await create(realm.name, undefined, HYBRID);
    expect(keys.map((key) => key.algorithm)).toEqual([
      'ES384',
      'ML-DSA-87',
      'SLH-DSA-SHA2-128f',
    ]);
    const kids = keys.map((key) => key.kid);
    expect(await storedKids(realm.id)).toEqual([...kids].sort());

    const audit = await auditRows(realm.id);
    expect(audit).toEqual([
      expect.objectContaining({
        actor_id: OPERATOR,
        outcome: 'succeeded',
        masked_diff: {
          before: null,
          after: {
            keys: keys.map(({ kid, purpose, algorithm, status }) => ({
              kid,
              purpose,
              algorithm,
              status,
            })),
          },
        },
      }),
    ]);
    expect((await changes(realm.id)).map((event) => event.data.target)).toEqual(
      kids.map((id) => ({ type: 'key', id }))
    );
    await expectChains(realm.id, { audit: 1, events: 3 });
  }, 60_000);

  it.each(['admin_audit_log', 'events'] as const)(
    'stores no key and records nothing when %s refuses the record, and works once it takes it',
    async (table) => {
      const realm = await newRealm();
      await refusing(table, realm.id, async () => {
        await expect(create(realm.name, 'RS256')).rejects.toMatchObject({
          name: 'KeysCreateRecordError',
          message: expect.stringMatching(
            /so it was not stored: .*the record was refused \(test\)/
          ),
        });
      });
      expect(await storedKids(realm.id)).toEqual([]);
      expect(await auditRows(realm.id)).toEqual([]);
      expect(await changes(realm.id)).toEqual([]);

      const [key] = await create(realm.name, 'RS256');
      expect(await storedKids(realm.id)).toEqual([key?.kid]);
      await expectChains(realm.id, { audit: 1, events: 1 });
    },
    60_000
  );

  it('records nothing for a run it refuses: an algorithm the server does not allow, a second active key', async () => {
    const realm = await newRealm();
    await expect(create(realm.name, 'EdDSA')).rejects.toMatchObject({
      code: 'KEY_CREATION_REFUSED',
    });
    expect(await storedKids(realm.id)).toEqual([]);
    expect(await auditRows(realm.id)).toEqual([]);
    expect(await changes(realm.id)).toEqual([]);

    await create(realm.name, 'RS256');
    await expect(create(realm.name, 'RS256')).rejects.toMatchObject({
      code: 'ACTIVE_KEY_CONFLICT',
    });
    expect(await auditRows(realm.id)).toHaveLength(1);
    expect(await changes(realm.id)).toHaveLength(1);
  }, 60_000);
});
